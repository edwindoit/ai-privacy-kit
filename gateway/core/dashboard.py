"""Privacy Shield Analytics & Blocked-Egress Dashboard (Python 3 stdlib only).

Turns metadata-only `gateway_audit.v2` records from `AuditLedger` into:
1. Structured protection & blocked-egress analytics (`compute_dashboard_analytics`),
   quantifying everything hard-blocked, permanently stripped, reversibly masked,
   or kept 100% local (no egress, no real rows sent).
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
import importlib.metadata
import ipaddress
import json
import os
import re
import stat
import tomllib
import urllib.parse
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
    sanitize_tool_decisions,
    sanitize_tool_sink_decisions,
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
    "outbound_leak_blocked": "Leak Check Stopped It",
    "outbound_sha256_mismatch": "Manifest SHA-256 Mismatch Blocked",
    "local_only_policy": "Local-Only Preset Blocked Cloud",
    "sql_policy_violation": "Unsafe SQL Blocked Locally",
    "vault_security_error": "Symlink / Path Boundary Refused",
    "upstream_egress_blocked": "Unknown Cloud Address Blocked",
    "local_egress_blocked": "Blocked by Your Local-Only Rule",
    "private_chat_refused": "Private Chat Policy Refused",
    "budget_exceeded": "Spend Budget Cap Blocked",
    "approval_not_found": "Approval Expired or Unknown",
    "invalid_vault_target_model": "Disallowed Target Model Blocked",
    "strict_tier_blocked": "Sensitive File Kept from the Cloud",
    "image_policy_blocked": "Image Stopped by Privacy Policy",
    "remote_image_url_blocked": "Remote Image Link Stopped",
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
    tool_sink_totals: Counter[str] = Counter()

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
    total_tool_calls = 0
    total_tool_calls_restored = 0
    total_tool_calls_kept_masked = 0
    total_images_processed_local = 0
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

        ev_tool_total = _safe_int(item.get("tool_calls_total", 0))
        ev_tool_restored = _safe_int(item.get("tool_calls_restored", 0))
        ev_tool_kept = _safe_int(item.get("tool_calls_kept_masked", 0))
        ev_tool_sinks = sanitize_tool_sink_decisions(item.get("tool_sink_decisions"))
        ev_images_local = _safe_int(item.get("images_processed_local", 0))
        ev_tool_decisions = sanitize_tool_decisions(item.get("tool_decisions"))
        total_tool_calls += ev_tool_total
        total_tool_calls_restored += ev_tool_restored
        total_tool_calls_kept_masked += ev_tool_kept
        total_images_processed_local += ev_images_local
        for dec_k, dec_v in ev_tool_sinks.items():
            tool_sink_totals[dec_k] += dec_v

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
                "tool_calls_total": ev_tool_total,
                "tool_calls_restored": ev_tool_restored,
                "tool_calls_kept_masked": ev_tool_kept,
                "tool_sink_decisions": ev_tool_sinks,
                "images_processed_local": ev_images_local,
                "tool_decisions": ev_tool_decisions,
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
            "tool_calls_total": total_tool_calls,
            "tool_calls_restored": total_tool_calls_restored,
            "tool_calls_kept_masked": total_tool_calls_kept_masked,
            "images_processed_local": total_images_processed_local,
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
        "tool_sink_decisions": dict(tool_sink_totals.most_common()),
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
            "selected_model": "masked-sonnet",
            "provider_ids": [],
            "entities_masked_counts": {},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 420.5,
            "fallback_policy": "none",
            "leaves_machine_summary": "Nothing left this computer. The leak check found a secret and stopped the request.",
            "status": "blocked_leak",
            "error_code": "outbound_leak_blocked",
            "leak_guard_passed": False,
            "warnings": ["Stopped before anything was sent."],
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
            "leaves_machine_summary": "Only the table layout and 3 made-up rows were sent. No real rows left, and the totals were worked out here.",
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
            "selected_model": "local-reader",
            "provider_ids": ["local-llm"],
            "entities_masked_counts": {"PHONE": 5, "EMAIL": 9},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 18400.0,
            "fallback_policy": "none",
            "leaves_machine_summary": "Nothing left this computer. The daily summary was made here, without your personal chats.",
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
            "trace_id": "demo_0004_waits_for_review",
            "timestamp": _ts(1, 14, 12),
            "request_id": "req_demo_004",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier1_local",
            "sensitivity": "high",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "masked-sonnet",
            "provider_ids": ["local-vault-gate"],
            "entities_masked_counts": {"PERSON": 7, "EMAIL": 4, "AMOUNT": 6, "DATE": 5, "LOC": 3},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 4120.0,
            "fallback_policy": "none",
            "leaves_machine_summary": "Nothing left this computer. The masked text waits for your OK.",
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
            "trace_id": "demo_0005_word_strip",
            "timestamp": _ts(1, 14, 13),
            "request_id": "req_demo_005",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier1_local",
            "sensitivity": "high",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "masked-sonnet",
            "provider_ids": ["local-vault-gate"],
            "entities_masked_counts": {"PERSON": 7, "EMAIL": 4, "AMOUNT": 6, "DATE": 5, "LOC": 3},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 28.4,
            "fallback_policy": "none",
            "leaves_machine_summary": "Nothing left this computer. Your Blocked words were removed before approval.",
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
            "trace_id": "demo_0006_masked_send",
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
            "leaves_machine_summary": "Only the masked text you approved was sent. Real details were put back on this computer.",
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
            "selected_model": "masked-opus",
            "provider_ids": [],
            "entities_masked_counts": {},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 12.1,
            "fallback_policy": "none",
            "leaves_machine_summary": "Nothing left this computer. Your local-only setting refused the cloud.",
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
            "leaves_machine_summary": "No real rows left this computer. An unsafe table query was stopped.",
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
            "leaves_machine_summary": "Nothing left this computer. Work messages were searched and masked here.",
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
            "leaves_machine_summary": "Nothing left this computer. You chose an answer from your Local LLM.",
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
            "trace_id": "demo_0011_masked_cloud",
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
            "leaves_machine_summary": "Only masked text was sent. 27 hidden details were put back on this computer.",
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
            "leaves_machine_summary": "Nothing left this computer. A question about a private chat was refused.",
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

    def _call(tool: str, kept: str, counts: dict[str, int], *, sent: int = 0, blocked: bool = False) -> dict[str, Any]:
        return {
            "tool_name": tool,
            "status": "blocked" if blocked else "ok",
            "kept_local_summary": kept,
            "hidden_counts": counts,
            "bytes_outbound": sent,
            "blocked": blocked,
            "model_used": "",
        }

    return [
        {
            "event_id": "demo_event_4",
            "timestamp": "2026-12-22T13:25:00Z",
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
            "tool_calls": [
                _call("search_comms", "Searched messages locally (12 hits; masked before cloud)", {"PERSON": 4, "EMAIL": 2, "LOC": 1}),
                _call("web_search", "Cleaned query locally before cookie-free public search", {"PERSON": 1, "LOC": 1}, sent=34),
                _call("web_browse", "Opened page locally in private browser (cookies kept on-device)", {"EMAIL": 1}),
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
                _item("IBAN", "NL91••••4300"),
            ],
            "tool_calls": [
                _call("analyze_table", "Ran calculation locally (482 real rows kept on-device; schema only sent)", {"PERSON": 1, "IBAN": 1}, sent=210),
                _call("read_image", "Read image locally on-device (0 raw pixels sent)", {"ORG": 1, "AMOUNT": 3}),
                _call("spawn_subagent", "Ran read-only subagent on masked mirror", {"PERSON": 1}, sent=400),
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
                _item("NATIONAL_ID", "•••••4321"),
            ],
            "tool_calls": [
                _call("read_image", "Read image locally on-device (0 raw pixels sent)", {"PERSON": 1, "NATIONAL_ID": 1}),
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
                _item("SECRET", "sk-...9f2a"),
            ],
            "tool_calls": [
                _call("search_comms", "Searched messages locally (31 hits; masked before cloud)", {"PERSON": 6, "PHONE": 2}),
                _call("desktop_act", "Inspected screen locally on-device (0 raw screenshots sent)", {"PERSON": 1, "SECRET": 1}),
                _call("desktop_act", "Stopped before it opened a password manager", {}, blocked=True),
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
    "csrf_token",
    "x_privacy_control_token",
    "x-privacy-control-token",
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
    "demo_lists",
    "activity",
    "tool_calls",
    "threads",
    "thread_details",
    "thread_key",
    "thread_id",
    "session_id",
    "turns",
    "queries",
    "original",
    "originals",
    "source_path",
    "source_dir",
})

# Made-up files of each demo folder, with the reason code of the ones that are Sensitive.
SYNTHETIC_DEMO_FILES: Mapping[str, tuple[tuple[str, str], ...]] = {
    "demo-notes": (
        ("archive/2019/old-intake-form.md", "clinical_terms"),
        ("archive/2019/reading-list.md", ""),
        ("archive/2020/garden-plan.md", ""),
        ("energy/2026/meter-readings.md", ""),
        ("energy/2026/supplier-contract.md", "iban"),
        ("energy/heat-pump-comparison.md", ""),
        ("energy/insulation-quotes.md", ""),
        ("energy/solar-panels.md", ""),
        ("health/annual-blood-panel.md", "blood_dosage"),
        ("health/sleep-log-2026.md", "clinical_terms"),
        ("inbox/scan-0412.md", "national_id"),
        ("inbox/ideas.md", ""),
        ("journal/personal-reflections.md", "personal_note"),
        ("projects/kitchen-plan.md", ""),
        ("projects/office-move/checklist.md", ""),
        ("projects/office-move/floor-plan-notes.md", ""),
        ("projects/team-agreement.md", "explicit_strict_tag"),
        ("reports/2026/quarter-1.md", ""),
        ("reports/2026/quarter-2.md", ""),
        ("reports/2026/quarter-3.md", ""),
        ("tax/2026-draft-summary.md", "tax_finance"),
        ("vault/door-codes.md", "strict_folder"),
        ("welcome.md", ""),
    ),
    "demo-travel": (
        ("bookings/hotel-options.md", ""),
        ("bookings/rail-pass.md", "payment_card"),
        ("packing-list.md", ""),
        ("routes/coast-walk.md", ""),
    ),
    "demo-web-shop": (
        ("README.md", ""),
        ("docs/release-notes.md", ""),
        ("src/basket.py", ""),
        ("src/totals.py", ""),
        ("tests/test_totals.py", ""),
    ),
}

SYNTHETIC_DEMO_STRICT_EXCLUDED_FILES: tuple[str, ...] = tuple(
    sorted(path for files in SYNTHETIC_DEMO_FILES.values() for path, reason in files if reason)
)

# The same groups as in the gateway. A path word decides for the reasons that are not in this list.
_SYNTHETIC_DEMO_GROUPS: Mapping[str, str] = {
    "blood_dosage": "health",
    "clinical_terms": "health",
    "tax_finance": "tax_payroll",
    "iban": "tax_payroll",
    "payment_card": "tax_payroll",
    "national_id": "legal_hr",
    "personal_note": "personal",
}


# The same public default as in `control_center`, which this module does not import (a test compares them).
# The page gets this list in its data, so the script holds no second copy.
DEFAULT_DESKTOP_BLOCKED_APPS = (
    "Bitwarden",
    "1Password",
    "Keychain Access",
    "Passwords",
    "Terminal",
    "Finder",
    "System Settings",
    "Obsidian",
)

SYNTHETIC_DEMO_CAPABILITIES: Mapping[str, Any] = {
    "browser_driver_available": True,
    "browser_driver": {"available": True, "name": "OpenCode Browse", "version": "1.0.0", "install_command": ""},
    # Not ready yet, so the demo shows the guided setup. Its re-check button then finds the driver.
    "desktop_driver": {
        "available": False,
        "name": "macOS Desktop Driver",
        "permissions_hint": "Allow Screen Recording and Accessibility.",
        "screen_recording_granted": False,
        "accessibility_granted": False,
        "grant_target_name": "Python",
        "can_request_permission": True,
    },
    "web_search": {"backend": "duckduckgo", "backends": ["duckduckgo", "searxng", "brave"]},
    "ner_backends": {"stdlib": True, "newmean_pii": True, "gliner": True},
    "gliner_learner": {
        "installed": True,
        "scheduled": True,
        "last_run_at": "2026-12-22T02:30:00Z",
        "learned_count": 451,
        "can_run_now": True,
    },
    "pseudonym_security": {
        "encryption_available": True,
        "keystore_backend": "macos_keychain",
        "cipher": "AES-256-GCM",
        "pq_level": "NIST Level 5 (128-bit quantum symmetric)",
    },
    "tee_provider": "tinfoil",
    "tee_proxy_url": "http://127.0.0.1:3301/v1",
    "tee_trust_level": "verified_e2ee_proxy",
    "tee_verified": True,
    "recommended_tee_model": "gemma4-31b",
    "curated_tee_providers": {
        "tinfoil": {
            "id": "tinfoil",
            "name": "Tinfoil (tinfoil-proxy)",
            "badge": "Recommended · Verified E2EE TEE · Pay-as-you-go $0/mo",
            "trust_level": "verified_e2ee_proxy",
            "tee_verified": True,
            "requires_local_proxy": True,
            "default_proxy_url": "http://127.0.0.1:3301/v1",
            "default_model": "gemma4-31b",
            "models": ["gemma4-31b", "deepseek-v4-1-flash", "glm-5-3", "kimi-k3-1-pro", "gpt-oss-120b"],
        },
        "maple": {
            "id": "maple",
            "name": "Maple (maple-proxy)",
            "badge": "Alternative · Verified E2EE TEE · $20/mo Pro plan",
            "trust_level": "verified_e2ee_proxy",
            "tee_verified": True,
            "requires_local_proxy": True,
            "default_proxy_url": "http://127.0.0.1:8080/v1",
            "default_model": "deepseek-v4-1-flash",
            "models": ["deepseek-v4-1-flash", "glm-5-3-flash", "gemma4-31b", "kimi-k3-1-pro"],
        },
        "openrouter_tee": {
            "id": "openrouter_tee",
            "name": "OpenRouter :tee",
            "badge": "Fallback · Provider-declared TEE · Pay-as-you-go",
            "trust_level": "provider_declared_tee",
            "tee_verified": False,
            "requires_local_proxy": False,
            "default_proxy_url": "",
            "default_model": "google/gemma-4-31b-it:tee",
            "models": [
                "google/gemma-4-31b-it:tee",
                "deepseek/deepseek-v4.1-flash-1214:tee",
                "z-ai/glm-5.3",
                "deepseek/deepseek-v4-pro",
                "moonshotai/kimi-k3.1-pro",
            ],
        },
        "custom_tee_proxy": {
            "id": "custom_tee_proxy",
            "name": "Custom Local E2EE TEE Proxy",
            "badge": "Custom local E2EE TEE proxy",
            "trust_level": "verified_e2ee_proxy",
            "tee_verified": True,
            "requires_local_proxy": True,
            "default_proxy_url": "http://127.0.0.1:3301/v1",
            "default_model": "",
            "models": [],
        },
    },
    "tee_models": [
        {
            "id": "google/gemma-4-31b-it:tee",
            "tee_verified": False,
            "tee_trust_level": "provider_declared_tee",
            "recommended": True,
            "summary": "Provider-declared TEE via OpenRouter (:tee); OpenRouter terminates HTTPS before the enclave",
        },
        {
            "id": "deepseek/deepseek-v4.1-flash-1214:tee",
            "tee_verified": False,
            "tee_trust_level": "provider_declared_tee",
            "recommended": False,
            "summary": "Fast provider-declared TEE via OpenRouter (:tee)",
        },
        {"id": "z-ai/glm-5.3", "tee_verified": False, "tee_trust_level": "policy_zdr", "recommended": False, "summary": "Fast daily balance (Policy ZDR)"},
        {"id": "deepseek/deepseek-v4-pro", "tee_verified": False, "tee_trust_level": "policy_zdr", "recommended": False, "summary": "Strongest reasoning (Policy ZDR)"},
        {"id": "moonshotai/kimi-k3.1-pro", "tee_verified": False, "tee_trust_level": "policy_zdr", "recommended": False, "summary": "Best for long documents (Policy ZDR)"},
    ],
}


# Example providers for the demo. The texts are the same as in the catalog of `diagnostics`, which this module does
# not import (a test compares them). Which tools are found, and what is done, is made up.
SYNTHETIC_DEMO_CLOUD_RETENTION: Mapping[str, Any] = {
    "schema_version": "cloud_retention.v1",
    "connected_provider_ids": ["claude", "openai", "openrouter"],
    "providers": [
        {
            "id": "claude",
            "name": "Claude / Anthropic",
            "connected": True,
            "detected_via": ["local_cli_dir"],
            "checked": False,
            "auto_enforced": False,
            "impact_level": "high",
            "default_retention_summary": (
                "Up to 5 years and used for model training when 'Help improve Claude' is ON."
            ),
            "recommended_summary": (
                "30 days after delete, zero model training (API does not train by default); "
                "Claude Code local telemetry disabled."
            ),
            "links": [
                {"label": "Claude Data Privacy Controls", "url": "https://claude.ai/settings/data-privacy-controls"},
                {"label": "Anthropic Console Privacy Controls", "url": "https://console.anthropic.com"},
            ],
            "steps": [
                "Open https://claude.ai/settings/data-privacy-controls",
                'Turn OFF "Help improve Claude" ("Help improve our AI models") — cuts retention '
                "from up to 5 years to 30 days after delete, no training. (API users: "
                "https://console.anthropic.com -> Settings -> Privacy Controls; API does not train by default.)",
                "Mark done.",
            ],
            "cli_check": {
                "supported": True,
                "config_display": "~/.claude/settings.json",
                "status": "needs_fix",
                "can_auto_fix": True,
                "summary": "~/.claude/settings.json does not set Claude Code telemetry disable flags yet.",
            },
            "proxy_auto_enforced": [],
        },
        {
            "id": "openai",
            "name": "ChatGPT, Codex & OpenAI API",
            "connected": True,
            "detected_via": ["local_cli_dir"],
            "checked": False,
            "auto_enforced": False,
            "impact_level": "high",
            "default_retention_summary": (
                "ChatGPT trains on chats by default unless opted out; OpenAI API may store request logs unless store=false."
            ),
            "recommended_summary": (
                "Model training OFF in ChatGPT & API Data Controls; proxy enforces store=false for "
                "api.openai.com; Codex prompt telemetry verified OFF."
            ),
            "links": [
                {"label": "ChatGPT Data Controls", "url": "https://chatgpt.com/#settings/DataControls"},
                {
                    "label": "OpenAI API Data Controls",
                    "url": "https://platform.openai.com/settings/organization/data-controls",
                },
                {"label": "OpenAI Privacy Portal", "url": "https://privacy.openai.com"},
            ],
            "steps": [
                "Open https://chatgpt.com/#settings/DataControls",
                'Turn OFF "Improve the model for everyone" (API orgs: '
                "https://platform.openai.com/settings/organization/data-controls — keep data sharing OFF; "
                "extra opt-outs at https://privacy.openai.com).",
                "Mark done.",
            ],
            "cli_check": {
                "supported": True,
                "config_display": "~/.codex/config.toml",
                "status": "verified",
                "can_auto_fix": False,
                "summary": "~/.codex/config.toml does not enable [otel].log_user_prompt.",
            },
            "proxy_auto_enforced": [
                'Privacy Shield enforces "store": false on OpenAI API calls to api.openai.com and never logs prompts.',
            ],
        },
        {
            "id": "openrouter",
            "name": "OpenRouter ZDR",
            "connected": True,
            "detected_via": ["zdr_enabled"],
            "checked": True,
            "auto_enforced": True,
            "impact_level": "medium",
            "default_retention_summary": (
                "May route to non-ZDR hosts or retain prompt logs unless account privacy settings are locked down."
            ),
            "recommended_summary": (
                "Zero Data Retention (ZDR) endpoints only ON, input/output logging & training OFF; "
                "proxy enforces provider.zdr=true and data_collection=deny."
            ),
            "links": [{"label": "OpenRouter Privacy Settings", "url": "https://openrouter.ai/settings/privacy"}],
            "steps": [
                "Open https://openrouter.ai/settings/privacy",
                'Turn ON "Enable Zero Data Retention (ZDR) endpoints only", and turn OFF '
                '"Private Input & Output Logging" and "OpenRouter Use of Inputs/Outputs".',
                "Mark done.",
            ],
            "cli_check": {"supported": False, "config_display": "", "status": "manual_only", "can_auto_fix": False, "summary": ""},
            "proxy_auto_enforced": [
                'Privacy Shield enforces provider.zdr: true and data_collection: "deny" on every OpenRouter request.',
            ],
        },
        {
            "id": "cursor",
            "name": "Cursor IDE",
            "connected": False,
            "detected_via": [],
            "checked": False,
            "auto_enforced": False,
            "impact_level": "medium",
            "default_retention_summary": (
                "Code context and usage telemetry may be retained unless Privacy Mode is enabled."
            ),
            "recommended_summary": "Privacy Mode ON (zero training, ZDR with model hosts).",
            "links": [{"label": "Cursor Privacy Settings", "url": "https://cursor.com/dashboard?tab=settings"}],
            "steps": [
                "Open Cursor Settings -> Privacy (or https://cursor.com/dashboard?tab=settings).",
                "Switch Privacy Mode to ON (zero training, ZDR with model hosts).",
                "Mark done.",
            ],
            "cli_check": {"supported": False, "config_display": "", "status": "manual_only", "can_auto_fix": False, "summary": ""},
            "proxy_auto_enforced": [],
        },
    ],
    "summary": {"connected_total": 3, "connected_done": 1, "cli_needs_fix_count": 1},
}


def build_synthetic_demo_lists() -> dict[str, Any]:
    """Return made-up folders, pending edits and note texts, so the public demo can show the full loop."""

    def _file(relpath: str, diff: str, *, project_id: str, conflict: str = "") -> dict[str, Any]:
        lines = diff.splitlines()
        return {
            "project_id": project_id,
            "relpath": relpath,
            "action": "modified",
            "file_mode": 0o644,
            "added_lines": sum(1 for line in lines if line.startswith("+") and not line.startswith("+++")),
            "removed_lines": sum(1 for line in lines if line.startswith("-") and not line.startswith("---")),
            "has_conflict": bool(conflict),
            "conflict_reason": conflict,
            "unified_diff": diff,
        }

    def _mirror(project_id: str, profile: str, locked: int, synced: str, **extra: Any) -> dict[str, Any]:
        reasons = {path: reason for path, reason in SYNTHETIC_DEMO_FILES[project_id] if reason}
        groups: dict[str, list[str]] = {}
        for path, reason in reasons.items():
            groups.setdefault(_SYNTHETIC_DEMO_GROUPS.get(reason, "other"), []).append(path)
        return {
            "project_id": project_id,
            "profile": profile,
            "mode": "persistent",
            "encrypted": bool(extra.get("encrypted", False)),
            "generation": int(extra.get("generation", 1)),
            "tracked_files": len(SYNTHETIC_DEMO_FILES[project_id]) - len(reasons),
            "strict_excluded_count": len(reasons),
            "locked_secret_files_count": locked,
            "strict_groups": groups,
            "strict_reasons": reasons,
            "pending_diffs": extra.get("pending_diffs", 0),
            "last_sync_at": synced,
            "status": extra.get("status", "ready"),
        }

    return {
        "mirrors": [
            _mirror("demo-notes", "vault", 1, "2026-12-22T12:58:00Z", pending_diffs=1),
            _mirror("demo-web-shop", "code", 2, "2026-12-19T09:10:00Z", pending_diffs=1, status="stale"),
            _mirror("demo-travel", "vault", 0, "2026-12-22T12:58:00Z"),
        ],
        "proposals": [
            {
                "proposal_id": "prop_demo0001",
                "project_ids": ["demo-notes"],
                "file_count": 1,
                "created_at": "2026-12-22T13:26:00Z",
                "expires_at": "2026-12-23T13:26:00Z",
                "diff_risk": {"risk_level": "low", "flag_count": 0, "flags": []},
                "ai_reviewed": True,
                "not_ai_reviewed": False,
                "review_status": "ok",
                "review_summary": {"status": "ok", "verdict": "clean", "summary": "Local review clean.", "ai_reviewed": True, "not_ai_reviewed": False, "spotlight_bullets": []},
                "spotlight_bullets": [],
                "files": [
                    _file(
                        "projects/kitchen-plan.md",
                        "--- a/projects/kitchen-plan.md\n+++ b/projects/kitchen-plan.md\n@@ -3,3 +3,4 @@\n # Kitchen plan\n"
                        "-Delivery: not planned yet\n+Delivery: Tuesday morning\n+Contact: Alex Rivera\n",
                        project_id="demo-notes",
                    )
                ],
            },
            {
                "proposal_id": "prop_demo0002",
                "project_ids": ["demo-web-shop"],
                "file_count": 1,
                "created_at": "2026-12-22T10:44:00Z",
                "expires_at": "2026-12-23T10:44:00Z",
                "diff_risk": {
                    "risk_level": "high",
                    "flag_count": 1,
                    "flags": [
                        {
                            "code": "new_network_egress",
                            "severity": "high",
                            "path": "src/totals.py",
                            "line": 10,
                            "title": "Totals calculation changed with active conflict",
                            "detail": "Edit changes totals calculation while a local conflict is present.",
                            "snippet": "+    return round(sum(rows), 2)",
                        }
                    ],
                },
                "ai_reviewed": True,
                "not_ai_reviewed": False,
                "review_status": "ok",
                "review_summary": {
                    "status": "ok",
                    "verdict": "warnings",
                    "summary": "Check rounding precision against your local edit before applying.",
                    "ai_reviewed": True,
                    "not_ai_reviewed": False,
                    "spotlight_bullets": ["src/totals.py:10 — Verify rounding matches your local change."],
                },
                "spotlight_bullets": ["src/totals.py:10 — Verify rounding matches your local change."],
                "files": [
                    _file(
                        "src/totals.py",
                        "--- a/src/totals.py\n+++ b/src/totals.py\n@@ -8,3 +8,3 @@\n def total(rows):\n"
                        "-    return sum(rows)\n+    return round(sum(rows), 2)\n",
                        project_id="demo-web-shop",
                        conflict="real_file_modified_since_sync",
                    )
                ],
            },
            {
                "proposal_id": "prop_demo0003",
                "project_ids": ["demo-travel"],
                "file_count": 1,
                "created_at": "2026-12-22T09:15:00Z",
                "expires_at": "2026-12-23T09:15:00Z",
                "diff_risk": {"risk_level": "low", "flag_count": 0, "flags": []},
                "ai_reviewed": False,
                "not_ai_reviewed": True,
                "review_status": "not_ai_reviewed",
                "review_summary": None,
                "spotlight_bullets": [],
                "files": [
                    _file(
                        "packing-list.md",
                        "--- a/packing-list.md\n+++ b/packing-list.md\n@@ -1,2 +1,3 @@\n # Packing list\n - Rain jacket\n+- Trail map\n",
                        project_id="demo-travel",
                    )
                ],
            },
        ],
        "files": {
            project_id: [{"path": path, "reason": reason} for path, reason in files]
            for project_id, files in SYNTHETIC_DEMO_FILES.items()
        },
        "notes": {
            "health/annual-blood-panel.md": "# Annual blood panel\n\nThis is a made-up note for the demo.\n\n- Result A: normal\n- Result B: ask at the next visit\n",
            "tax/2026-draft-summary.md": "# Tax draft 2026\n\nThis is a made-up note for the demo.\n",
        },
    }


# A web address inside a sentence, without the bracket or the full stop that follows it.
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>()]*[^\s\"'<>().,;:!?]", re.IGNORECASE)


def _is_loopback_url(url: str) -> bool:
    """Return True only for a plain HTTP(S) address on this computer (no userinfo, query or fragment)."""
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url) or any(ch in url for ch in "@?#\\"):
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").rstrip(".")
        _ = parsed.port
        if parsed.scheme not in ("http", "https"):
            return False
        if host == "localhost":
            return True
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


def _sanitize_exported_text(value: str, key_name: str) -> str:
    """Hide every address that is not on this computer, so a shared copy never shows your private network."""
    key = key_name.strip().lower()
    if key == "url" or key.endswith("_url"):
        return value if _is_loopback_url(value) else ""
    return _URL_IN_TEXT_RE.sub(lambda m: m[0] if _is_loopback_url(m[0]) else "hidden address", value)


def _sanitize_exported_value(value: Any, *, key_name: str = "") -> Any:
    """Recursively strip tokens, custom_strip_terms, file labels/reasons, private addresses, and raw shield originals for shareable exports."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for raw_k, raw_v in value.items():
            k = str(raw_k)
            k_low = k.strip().lower()
            if k_low in _EXPORT_STRIPPED_SECRET_KEYS or k_low in _EXPORT_STRIPPED_LIVE_KEYS:
                continue
            if k_low in (
                "custom_strip_terms",
                "mirror_strict_allowlist",
                "mirror_strict_additions",
                "strict_excluded_files",
                "browser_blocked_domains",
                "desktop_blocked_apps",
                "browser_allowed_domains",
                "desktop_allowed_apps",
                "cloud_retention_checked_providers",
            ):
                out[k] = []
                continue
            if k_low == "strict_reasons":
                out[k] = {}
                continue
            if k_low == "cloud_retention":
                # Which AI tools and accounts you have is private, so a shared copy keeps only the empty shape.
                out[k] = {
                    "schema_version": "cloud_retention.v1",
                    "connected_provider_ids": [],
                    "providers": [],
                    "summary": {"connected_total": 0, "connected_done": 0, "cli_needs_fix_count": 0},
                }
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
    if isinstance(value, str):
        return _sanitize_exported_text(value, key_name)
    return value


def _sanitize_exported_control_state(raw_state: Mapping[str, Any]) -> dict[str, Any]:
    cleaned = _sanitize_exported_value(dict(raw_state))
    return cleaned if isinstance(cleaned, dict) else {}


# A link to the thread in your own agent app. The page checks the address again before it makes a link.
_THREAD_URL_RE = re.compile(r"(?:https?|t3-thread)://[^\s\x00-\x1f\x7f-\x9f\"'<>@]{1,480}")

# The project page ends up in a link and in shell commands that you copy, so only plain characters are allowed.
_REPO_URL_RE = re.compile(r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{1,5})?(?:/[A-Za-z0-9._~-]+)*/?")


_PYPROJECT_FALLBACK_PATH = Path(__file__).resolve().parents[2] / "pyproject.toml"
_MAX_PYPROJECT_BYTES = 64 * 1024


def _resolve_repo_url_from_pyproject(pyproject_path: Path | None = None) -> str:
    """Read validated Repository/Homepage URL from a local checkout's `pyproject.toml`."""
    target = pyproject_path if pyproject_path is not None else _PYPROJECT_FALLBACK_PATH
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_PYPROJECT_BYTES:
            return ""
        raw = os.read(fd, _MAX_PYPROJECT_BYTES + 1)
        if len(raw) > _MAX_PYPROJECT_BYTES:
            return ""
    except OSError:
        return ""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        parsed = tomllib.loads(raw.decode("utf-8"))
    except Exception:
        return ""
    project = parsed.get("project")
    if not isinstance(project, Mapping):
        return ""
    urls = project.get("urls")
    if not isinstance(urls, Mapping):
        return ""
    found: dict[str, str] = {}
    for key, val in urls.items():
        if isinstance(key, str) and isinstance(val, str):
            found.setdefault(key.strip().lower(), val.strip())
    for label in ("repository", "homepage"):
        url = found.get(label, "")
        if _REPO_URL_RE.fullmatch(url):
            return url.rstrip("/")
    return ""


def _resolve_repo_url() -> str:
    """Return the project page from installed package metadata, falling back to local `pyproject.toml`."""
    try:
        entries = importlib.metadata.metadata("ai-privacy-kit").get_all("Project-URL") or ()
    except Exception:
        return _resolve_repo_url_from_pyproject()
    found: dict[str, str] = {}
    for entry in entries:
        label, _, url = str(entry).partition(",")
        found.setdefault(label.strip().lower(), url.strip(" "))
    for label in ("repository", "homepage"):
        url = found.get(label, "")
        if _REPO_URL_RE.fullmatch(url):
            return url.rstrip("/")
    return ""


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
        session_id = _text(event.get("session_id"), 128)
        tool_name = _text(event.get("tool_name"), 40)
        thread_url = _text(event.get("thread_url"), 513)
        tool_facts: dict[str, Any] = {}
        if tool_name:
            raw_counts = event.get("hidden_counts")
            tool_facts = {
                "tool_name": tool_name,
                "status": _text(event.get("status"), 32),
                "kept_local_summary": _text(event.get("kept_local_summary"), 240),
                "hidden_counts": {
                    str(label)[:32]: _safe_int(count)
                    for label, count in list(raw_counts.items())[:MAX_SHIELD_ITEMS]
                } if isinstance(raw_counts, Mapping) else {},
                "blocked": event.get("blocked") is True,
                "model_used": _text(event.get("model_used"), 64),
            }
        events.append(
            {
                **({"session_id": session_id} if session_id else {}),
                **tool_facts,
                "event_id": _text(event.get("event_id"), 64),
                "timestamp": _text(event.get("timestamp"), 40),
                "product": _text(event.get("product"), 32),
                "summary": _text(event.get("summary"), 280),
                "model": _text(event.get("model"), 64),
                "bytes_outbound": _safe_int(event.get("bytes_outbound")),
                "hidden_items": norm_items,
                "tool_decisions": sanitize_tool_decisions(event.get("tool_decisions")),
                "images_processed_local": _safe_int(event.get("images_processed_local")),
                **({"thread_url": thread_url} if _THREAD_URL_RE.fullmatch(thread_url) else {}),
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
/* Grayscale. Purple marks the active stage, a switch, a choice, progress, and the one main action. A colored dot marks a live status that was checked. */
:root {
  --bg: #f7f7f9; --surface: #ffffff; --surface-2: #f2f2f5; --border: #e4e4e8; --line: var(--border); --text: #111114; --muted: #52525b; --faint: #71717a;
  --accent: #5b21b6; --accent-hover: #4c1d95; --accent-ink: #ffffff; --danger: #b91c1c;
  /* A status has two tones: one for its word, which must stay readable, and a brighter one for its dot. */
  --green: #15803d; --yellow: #a16207; --orange: #c2410c; --green-dot: #16a34a; --yellow-dot: #eab308; --orange-dot: #ea580c;
  --edge: #8e8e99; --off: #8e8e99; --wire: #d4d4d8; --knob: #ffffff; --knob-on: #ffffff; --pressed: #ffffff; --pressed-ring: 0 0 0 1px #e4e4e8, 0 1px 2px rgba(0,0,0,.06);
  --tape: #111114; --tape-ink: #ffffff; --float: 0 10px 32px rgba(0,0,0,.14); --deep: 0 24px 70px rgba(0,0,0,.24); --scrim: rgba(17,17,20,.45);
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
  color-scheme: light;
}
:root[data-theme="dark"] {
  --bg: #0d0d10; --surface: #16161b; --surface-2: #1f1f26; --border: #2c2c35; --text: #f4f4f6; --muted: #a1a1aa; --faint: #8e8e99;
  --accent: #a78bfa; --accent-hover: #b9a3fb; --accent-ink: #16161b; --danger: #f87171;
  --green: #4ade80; --yellow: #facc15; --orange: #fb923c; --green-dot: #4ade80; --yellow-dot: #facc15; --orange-dot: #fb923c;
  --edge: #71717a; --off: #6b6b76; --wire: #3f3f4a; --knob-on: #16161b; --pressed: #34343e; --pressed-ring: none;
  --tape: #f4f4f6; --tape-ink: #111114; --float: 0 12px 36px rgba(0,0,0,.6); --deep: 0 24px 80px rgba(0,0,0,.75); --scrim: rgba(0,0,0,.68); color-scheme: dark;
}
* { box-sizing: border-box; min-width: 0; }
[hidden] { display: none !important; }
html { scroll-padding-top: 62px; scrollbar-gutter: stable; -webkit-text-size-adjust: 100%; }
html.locked { overflow: hidden; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 15px; line-height: 1.45; -webkit-font-smoothing: antialiased; }
h1, h2, h3, h4, p, dl, dd, ul { margin: 0; }
h1, h2, h3, h4 { letter-spacing: -0.01em; line-height: 1.25; }
h1 { font-size: 20px; } h2 { font-size: 18px; } h3 { font-size: 15px; font-weight: 650; } h4 { font-size: 14px; }
button, input, select { font: inherit; color: inherit; }
button { cursor: pointer; } button:disabled { cursor: default; }
a { color: var(--text); }
code { font-family: var(--mono); font-size: .9em; overflow-wrap: anywhere; }
:focus-visible { outline: 3px solid var(--text); outline-offset: 2px; }
h1:focus, h2:focus, h3:focus { outline: none; }
.wrap { max-width: 1280px; margin: 0 auto; padding: 14px 20px 56px; }
.i { flex: none; width: 17px; height: 17px; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
.i .solid { fill: currentColor; stroke: none; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }

/* ---- Header, buttons, tabs ---- */
header.top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 14px; margin-bottom: 6px; padding-bottom: 12px; border-bottom: 1px solid var(--border); }
.brand { display: flex; align-items: center; gap: 10px; margin-right: auto; } .brand > .i { width: 28px; height: 28px; color: var(--text); }
.brand-t { display: flex; align-items: center; gap: 9px; } .subtitle { color: var(--muted); font-size: 13px; }
.header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }
/* A live status is a solid dot and a word. A rule or a choice that you made is a quiet gray tag, `.badge`. */
.lv { display: inline-flex; align-items: baseline; gap: 6px; font-size: 12.5px; font-weight: 400; line-height: 1.4; color: var(--muted); white-space: nowrap; } .lv > span > b { font-weight: 600; }
.dot { position: relative; top: -1px; flex: none; display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: var(--off); }
.lv.green b { color: var(--green); } .lv.yellow b { color: var(--yellow); } .lv.orange b { color: var(--orange); }
.lv.green .dot { background: var(--green-dot); } .lv.yellow .dot { background: var(--yellow-dot); } .lv.orange .dot { background: var(--orange-dot); }
.btn, .btn-primary, .btn-quiet { display: inline-flex; align-items: center; justify-content: center; gap: 7px; min-height: 34px; padding: 4px 13px; border-radius: 8px; font-size: 13.5px; font-weight: 600; white-space: nowrap; text-decoration: none; border: 1px solid var(--wire); background: var(--surface); color: var(--text); transition: background .15s, border-color .15s, color .15s; }
.btn:hover { border-color: var(--edge); background: var(--surface-2); }
.btn-primary { background: var(--text); color: var(--surface); border-color: transparent; } .btn-primary:not(:disabled):hover { opacity: .86; } .btn-primary:disabled, .btn:disabled { opacity: .6; }
.btn-quiet { border-color: transparent; background: none; color: var(--text); padding: 4px 9px; } .btn-quiet:hover { background: var(--surface-2); }
.btn .i, .btn-primary .i, .btn-quiet .i { width: 15px; height: 15px; }
.btn.sm { min-height: 29px; padding: 2px 10px; font-size: 12.5px; border-radius: 7px; }
.btn-agent { display: inline-flex; align-items: center; justify-content: center; gap: 7px; min-height: 36px; padding: 4px 14px; border: 1px solid transparent; border-radius: 8px; background: var(--accent); color: var(--accent-ink); font-size: 13.5px; font-weight: 650; white-space: nowrap; transition: background .15s; }
.btn-agent:hover { background: var(--accent-hover); } .btn-agent .i { width: 16px; height: 16px; }
.icon-btn { display: inline-grid; place-items: center; flex: none; width: 34px; height: 34px; padding: 0; border: 0; border-radius: 9px; background: none; color: var(--muted); }
.icon-btn:hover { color: var(--text); background: var(--surface-2); }
.link-btn { min-height: 24px; border: 0; background: none; padding: 0; font-size: 13px; text-align: left; }
.link-btn, .api-l a { color: var(--text); font-weight: 500; text-decoration: underline; text-decoration-color: var(--edge); text-underline-offset: 3px; } .link-btn:hover { text-decoration-color: currentColor; }
/* Tabs, filters and modes: a white pill on a soft track. */
.tab-nav { display: flex; align-items: center; gap: 4px; height: 40px; margin: 3px 0 11px; padding: 3px; border-radius: 10px; background: var(--surface-2); box-shadow: inset 0 0 0 1px var(--line); }
.tab-btn { flex: 1 1 auto; min-height: 34px; padding: 3px 14px; border: 0; border-radius: 8px; background: none; color: var(--muted); font-size: 14.5px; font-weight: 600; white-space: nowrap; transition: background .15s, color .15s; }
.tab-btn:hover, .filters button:hover { color: var(--text); } .stage-nav a:hover { background: var(--surface-2); color: var(--text); }
.tab-btn[aria-selected="true"], .filters button[aria-pressed="true"], .seg button[aria-pressed="true"] { background: var(--pressed); color: var(--text); box-shadow: var(--pressed-ring); }
.tab-btn:focus-visible { outline-offset: -3px; }
.banner { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 12px; margin-top: 10px; padding: 9px 14px; border-radius: 10px; background: var(--surface-2); color: var(--muted); font-size: 13.5px; } .banner > span { flex: 1 1 260px; }

/* ---- One grid for all three tabs. The tabs and a summary stay in view on the left. ---- */
.workbench { display: grid; grid-template-columns: 430px minmax(0, 1fr); gap: 20px; align-items: start; }
.rail { position: sticky; top: 0; } #rail { max-height: calc(100vh - 62px); overflow-y: auto; }
.side { margin: 0; border: 1px solid var(--border); border-radius: 12px; background: var(--surface); }
/* The first row on the right is as high as the tabs, so both columns start their cards on one line. */
.top-row { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 14px; min-height: 46px; margin-bottom: 8px; }

/* ---- Configuration: map and stages ---- */
.loop { margin: 0; padding: 0; }
svg.arch { display: block; width: 100%; height: auto; max-height: calc(100vh - 118px); min-height: 420px; margin-inline: auto; font: 12.5px var(--sans); }
.arch text { fill: var(--text); pointer-events: none; }
.arch .h { font-weight: 650; font-size: 13px; } .arch .s, .arch .e { fill: var(--muted); }
.arch .j { font-weight: 650; font-size: 13px; } .arch .x { fill: var(--muted); }
.arch .n { fill: var(--muted); font-weight: 700; font-size: 11.5px; } .nb { fill: var(--surface); stroke: var(--wire); }
.dg-g { fill: var(--green-dot); } .dg-y { fill: var(--yellow-dot); } .dg-o { fill: var(--orange-dot); }
.frame { fill: var(--surface-2); stroke: var(--wire); stroke-width: 1.2; }
.tag { fill: var(--surface); }
.bx { fill: var(--surface); stroke: var(--wire); stroke-width: 1.2; transition: stroke .15s, fill .15s; } .bx.dim { stroke-dasharray: 4 4; fill: none; }
.jail { fill: color-mix(in srgb, var(--text) 4%, var(--surface-2)); stroke: var(--edge); stroke-width: 1.2; stroke-dasharray: 5 4; }
.sp { fill: var(--surface-2); }
.g { fill: none; stroke: var(--muted); stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; pointer-events: none; }
.g.o { opacity: .6; } .g.w { stroke-width: 2.2; }
.ln { fill: none; stroke: var(--wire); stroke-width: 1.35; } .wire { pointer-events: none; }
.wire.now .ln { stroke: var(--muted); stroke-width: 1.5; } .arch .wire.now .e { fill: var(--text); }
/* A line inside a box of the map that has its own link. */
.pend { fill: transparent; } .node:hover .pend { fill: var(--surface-2); } .node:focus-visible .pend { stroke: var(--text); stroke-width: 2; }
.mk-dim { fill: var(--edge); } .mk-now { fill: var(--muted); }
.node { cursor: pointer; outline: none; }
.node:hover .bx, .node:hover .frame { stroke: var(--edge); }
/* Only the active stage has a solid badge. */
.node.now .nb { fill: var(--accent); stroke: var(--accent); } .arch .node.now .n { fill: var(--accent-ink); } .wire.now .nb { stroke: var(--muted); } .wire.now .g.w { stroke: var(--text); }
.node.now .bx, .node.now .frame, .node.now .jail { stroke: var(--accent); stroke-width: 1.6; }
/* The boxes of stage 4 that are inside, or outside, its own frame stay quiet. */
.node.now .jail ~ .bx:not(:nth-of-type(4)), .node.now[data-act="retention"] .bx { stroke: var(--wire); stroke-width: 1.2; }
.node:focus-visible .bx, .node:focus-visible .frame, .node:focus-visible .jail { stroke: var(--text); stroke-width: 3; }
.status-strip { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 2px 12px; margin-top: 6px; padding: 6px 4px 0; border-top: 1px solid var(--line); font-size: 12.5px; color: var(--muted); }

.stage-bar { position: sticky; top: 0; z-index: 8; margin: 0 0 8px; padding: 6px 0; background: var(--bg); }
/* On a phone the links wrap to two rows, so nothing hides behind a sideways scroll. */
.stage-nav { display: flex; flex-wrap: wrap; gap: 4px; }
.stage-nav a { flex: 1 1 auto; display: inline-flex; align-items: center; justify-content: center; gap: 7px; min-height: 34px; padding: 3px 10px 3px 8px; border-radius: 8px; color: var(--muted); font-size: 13px; font-weight: 600; text-decoration: none; white-space: nowrap; transition: background .15s, color .15s; }
/* The active stage is a solid pill, and its number is inverted. */
.stage-nav a[aria-current="true"], .stage-nav a[aria-current="true"]:hover { background: var(--accent); color: var(--accent-ink); }

.stage, .card { border: 1px solid var(--border); border-radius: 12px; background: var(--surface); padding: 9px 18px 4px; }
.stage + .stage { margin-top: 10px; } .card { padding-top: 0; }
.stage-head { display: flex; align-items: center; gap: 9px; min-height: 34px; margin-bottom: 5px; }
.num { flex: none; display: grid; place-items: center; width: 24px; height: 24px; border: 1px solid var(--wire); border-radius: 50%; background: var(--surface); color: var(--muted); font-size: 13px; font-weight: 650; transition: background .15s, color .15s; }
.num.now, .sr.next .num { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); } .stage-nav a[aria-current="true"] .num { background: var(--accent-ink); border-color: transparent; color: var(--accent); } .stage-nav .num { width: 20px; height: 20px; font-size: 11.5px; }

/* One setting is one row. */
.row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 5px 18px; align-items: center; padding: 10px 0; border-top: 1px solid var(--line); }
.stage-body > .row:first-child, .card > .row:first-child, .stage-body > .fold-c:first-child { border-top-color: transparent; }
.ttl { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 7px; } .ttl > .i { color: var(--muted); }
.d { font-size: 13px; color: var(--muted); } .row .d { margin-top: 2px; } .row > .full, .full { grid-column: 1 / -1; }
.d b, .rule b { font-weight: 650; color: var(--text); }
.gap { margin-top: 7px; }
.tags { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 5px; }
.etag { font-size: 12.5px; padding: 1px 8px; border: 1px solid var(--line); border-radius: 6px; background: var(--surface); color: var(--muted); }
.etag.rev, .stage-body .row:first-child .etag { background: var(--surface-2); } .etag.rev { color: var(--text); }
.badge { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; padding: 0 8px; border: 1px solid var(--line); border-radius: 6px; background: var(--surface-2); color: var(--muted); font-size: 12px; font-weight: 500; line-height: 1.55; } .badge .i { width: 12px; height: 12px; stroke-width: 2.2; }
.b-warn { border-color: var(--wire); color: var(--text); font-weight: 650; }
.note { display: flex; align-items: flex-start; gap: 7px; font-size: 13px; color: var(--muted); } .note .i { width: 15px; height: 15px; margin-top: 2px; } .note.ask > .i { color: var(--orange); }

.info { position: relative; flex: none; display: inline-grid; place-items: center; width: 18px; height: 18px; padding: 0; border: 1.2px solid var(--off); border-radius: 50%; background: none; color: var(--muted); font: italic 700 11.5px/1 Georgia, serif; }
.info::before { content: ""; position: absolute; inset: -10px; } .info:hover { border-color: var(--text); color: var(--text); background: var(--surface-2); }
.pop { position: fixed; inset: auto; margin: 0; max-width: min(360px, calc(100vw - 24px)); padding: 11px 14px; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); color: var(--text); box-shadow: var(--float); font-size: 13.5px; }
.pop b { font-weight: 650; } .pop .trade { display: block; margin-top: 7px; padding-top: 7px; border-top: 1px solid var(--line); color: var(--muted); }

/* Model status */
.eng { display: inline-flex; align-items: center; gap: 7px; min-height: 30px; max-width: 100%; padding: 2px 10px 2px 4px; border: 0; border-radius: 8px; background: var(--surface-2); color: var(--text); font-size: 13px; font-weight: 600; line-height: 1.2; white-space: nowrap; transition: background .15s, opacity .15s; }
.eng:hover, .eng[aria-expanded="true"] { background: var(--line); }
.tile { flex: none; display: grid; place-items: center; width: 22px; height: 22px; border-radius: 6px; background: var(--surface-2); color: var(--muted); } .eng .tile { background: none; } .tile .i { width: 14px; height: 14px; }
.eng .ch { width: 11px; height: 11px; color: var(--muted); stroke-width: 2.6; } .eng:hover .ch { color: var(--text); } .eng[aria-expanded="true"] .ch { transform: rotate(90deg); }

.seg { display: flex; gap: 2px; padding: 3px; border-radius: 8px; background: var(--surface-2); }
.seg button { flex: 1 1 auto; min-height: 28px; padding: 2px 10px; border: 0; border-radius: 6px; background: transparent; color: var(--muted); font-size: 13px; font-weight: 600; line-height: 1.2; white-space: nowrap; transition: background .15s, color .15s; }
.seg button:not([aria-pressed="true"]):not(:disabled):hover { color: var(--text); }
.seg button:disabled, .switch:disabled { opacity: .55; }
.seg.sm { padding: 2px; } .seg.sm button { min-height: 24px; padding: 1px 9px; font-size: 12.5px; }
.switch { flex: none; position: relative; width: 42px; height: 25px; padding: 0; border: 0; border-radius: 99px; background: var(--off); transition: background .18s; }
.switch::before { content: ""; position: absolute; inset: -9px; }
.switch::after { content: ""; position: absolute; top: 3.5px; left: 3.5px; width: 18px; height: 18px; border-radius: 50%; background: var(--knob); transition: transform .18s; }
.switch[aria-checked="true"] { background: var(--accent); } .switch[aria-checked="true"]::after { background: var(--knob-on); transform: translateX(17px); }

.radio { flex: none; display: block; width: 16px; height: 16px; border: 1.5px solid var(--edge); border-radius: 50%; background: var(--surface); }
[aria-checked="true"] > .radio { border: 5px solid var(--accent); }
/* A list inside a card has hairlines, not a second box. Its tint reaches past the text, so all text keeps one left edge. */
.routes { margin-inline: -10px; } .route, .ag { position: relative; padding-inline: 10px; border-radius: 8px; }
.route + .route::before, .ag + .ag::before { content: ""; position: absolute; inset: 0 10px auto; border-top: 1px solid var(--line); }
.route { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 3px 10px; transition: background .15s; }
/* A choice is a white card. Yours has a purple border. */
.routes[role="radiogroup"] { display: grid; gap: 8px; margin-inline: 0; } .routes[role="radiogroup"] .route { border-radius: 10px; background: var(--surface); box-shadow: inset 0 0 0 1px var(--line); } .routes[role="radiogroup"] .route::before { content: none; }
.routes[role="radiogroup"] .route:hover { box-shadow: inset 0 0 0 1px var(--edge); } .routes[role="radiogroup"] .route.on { box-shadow: inset 0 0 0 1.5px var(--accent); }
.route-b { display: grid; grid-template-columns: 16px minmax(0, 1fr); align-items: center; gap: 10px; min-height: 42px; padding: 6px 0; border: 0; background: none; text-align: left; }
.route-s { display: grid; grid-template-columns: 22px minmax(0, 1fr); align-items: center; gap: 10px; min-height: 42px; padding: 6px 0; } .route.off .tile { background: var(--surface-2); color: var(--muted); }
.route-t { display: flex; flex-wrap: wrap; align-items: center; gap: 1px 8px; font-size: 13px; color: var(--muted); } .route-t > b { font-size: 14px; font-weight: 650; color: var(--text); } .route-t > b.m { font-family: var(--mono); font-size: 13px; }
.route > .seg, .route > .btn { justify-self: end; } .route > .full { padding: 0 0 9px 32px; }
/* Settings that belong to the switch above them. */
.nest { margin: 11px 0 2px 7px; padding-left: 16px; border-left: 1px solid var(--line); } .nest > .mini { margin-top: 0; }

.tokens { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; width: 100%; min-height: 36px; padding: 4px 4px 4px 6px; border: 1px solid var(--wire); border-radius: 8px; background: var(--surface); } .tokens:focus-within { outline: 3px solid var(--text); outline-offset: 1px; }
.tokens input { flex: 1 1 130px; min-height: 26px; padding: 0 5px; border: 0; outline: none; background: none; font-size: 13.5px; } .tokens input::placeholder, .line-in::placeholder { color: var(--faint); opacity: 1; }
.word { display: inline-flex; align-items: center; max-width: 100%; padding: 0 1px 0 9px; border-radius: 6px; background: var(--surface-2); font-size: 13px; overflow-wrap: anywhere; } .word.pat { font-family: var(--mono); font-size: 12.3px; }
.word button { position: relative; min-width: 24px; min-height: 24px; padding: 3px 8px; border: 0; background: none; color: var(--muted); font-size: 15px; line-height: 1; } .word button:hover { color: var(--text); } .word button::before { content: ""; position: absolute; inset: -4px -2px; }
.line-in { width: 100%; min-height: 32px; padding: 2px 10px; border: 1px solid var(--wire); border-radius: 8px; background: var(--surface); font-family: var(--mono); font-size: 12.5px; }
.add-form { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; } .add-form .line-in { flex: 1 1 220px; width: auto; }

/* Folders */
.fold-c { padding: 10px 0; border-top: 1px solid var(--line); }
.fold-h { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 9px; font-size: 13.5px; } .fold-h > .i { width: 16px; height: 16px; color: var(--muted); } .fold-h .end { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 4px 8px; margin-left: auto; font-size: 12.5px; color: var(--muted); }
.fold-n { min-height: 26px; padding: 0; border: 0; background: none; font-size: 14px; font-weight: 650; text-align: left; overflow-wrap: anywhere; } .fold-n:hover { text-decoration: underline; text-underline-offset: 3px; }
.fold-h .icon-btn { width: 28px; height: 28px; } .fold-h .icon-btn .i { width: 14px; height: 14px; }
.cnts { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 6px; margin-top: 7px; }
.cnt { display: flex; align-items: center; gap: 8px; min-height: 36px; padding: 4px 11px; border: 0; border-radius: 8px; background: var(--surface-2); font-size: 13px; color: var(--muted); text-align: left; transition: background .15s; } .cnt b { font-weight: 650; color: var(--text); font-variant-numeric: tabular-nums; } .cnt .line { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cnt:hover, .cnt[aria-expanded="true"] { background: var(--line); } .cnt .ch { width: 11px; height: 11px; margin-left: auto; stroke-width: 2.6; transition: transform .15s; } .cnt[aria-expanded="true"] .ch { transform: rotate(90deg); }
.cnt .i:first-child { width: 14px; height: 14px; }
.explorer { margin: 6px 0 2px; padding: 8px 12px 4px; border-radius: 9px; background: var(--surface); box-shadow: inset 0 0 0 1px var(--line); }
.ex-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; margin-bottom: 4px; } .ex-bar form { flex: 1 1 180px; display: flex; gap: 6px; }
.files { max-height: 420px; padding: 0; overflow-y: auto; list-style: none; }
.files li { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 2px 12px; min-height: 38px; font-size: 13px; } .files li + li { border-top: 1px solid var(--border); } .files code { font-size: 12.5px; } .files em { margin-left: 8px; font-style: normal; color: var(--muted); }

/* Safe Tools: every tool has the same row. */
.tool { display: grid; grid-template-columns: 34px minmax(0, 1fr) auto; gap: 2px 12px; align-items: start; padding: 12px 0; border-top: 1px solid var(--line); }
.tool-i { display: grid; place-items: center; width: 34px; height: 34px; border-radius: 9px; background: var(--surface-2); color: var(--muted); }
.tool-h { display: flex; flex-wrap: wrap; align-items: center; gap: 5px 8px; min-height: 34px; } .tool-h h3 { margin-right: 2px; } .tool .d { margin-top: -4px; } .tool.off .eng { color: var(--muted); }
.rule { display: flex; align-items: flex-start; gap: 7px; margin-top: 4px; font-size: 13px; color: var(--muted); } .rule .i { width: 14px; height: 14px; margin-top: 3px; }
.tool .seg { margin-top: 1px; } .tool > .badge { margin-top: 7px; } .tool-x { grid-column: 2 / -1; } .tool-p { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; margin: 5px 0 2px; } .tool-x .d { margin-top: 2px; }
.lead { font-size: 13.5px; color: var(--text); } .setup .lead { margin: 0 0 8px; } .stage-body > .lead { padding: 1px 0 10px; }

/* Guided setup and commands */
.guide { grid-column: 1 / -1; display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 6px 14px; align-items: center; margin: 6px 0 8px; padding: 10px 12px 11px; border-radius: 10px; background: var(--surface-2); box-shadow: inset 0 0 0 1px var(--line); font-size: 13px; }
.guide b { font-weight: 650; font-size: 13.8px; } .guide .d, .tool .guide .d { margin-top: 1px; } .guide > .icon-btn { width: 28px; height: 28px; align-self: start; } .guide > .icon-btn .i { width: 15px; height: 15px; }
.guide-r { grid-column: 1 / -1; display: flex; flex-wrap: wrap; align-items: center; gap: 7px 10px; } .guide-r .end { margin-left: auto; } .guide-r > .full { flex: 1 1 100%; } .route > .guide { margin: 0 0 10px; }
.cmd { display: inline-flex; align-items: center; gap: 8px; max-width: 100%; min-height: 34px; padding: 3px 3px 3px 11px; border-radius: 8px; background: var(--surface-2); font-family: var(--mono); font-size: 12px; line-height: 1.45; } .guide .cmd { background: var(--surface); box-shadow: inset 0 0 0 1px var(--line); } .cmd > span { overflow-wrap: anywhere; } .cmd .btn { flex: none; font-family: var(--sans); }
.cmds { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; }
/* A connected private cloud is one live status. Its commands stay behind the small toggle. */
.route > .tee-on { padding-left: 26px; } .tee-on { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 12px; } .tee-on .lv { white-space: normal; overflow-wrap: anywhere; } .tee-on .link-btn { display: inline-flex; align-items: center; gap: 6px; } .tee-on .ch { width: 11px; height: 11px; stroke-width: 2.6; transition: transform .15s; } .tee-on [aria-expanded="true"] .ch { transform: rotate(90deg); }
.fields { grid-column: 1 / -1; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 12px; } .fields label { display: grid; gap: 3px; font-size: 12.5px; font-weight: 600; color: var(--muted); } .fields .wide { grid-column: 1 / -1; }
.need-s { display: inline-flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 5px 8px; }
.steps { display: grid; gap: 5px; } .steps > div { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 4px 12px; min-height: 32px; }
.bar { grid-column: 1 / -1; height: 5px; border-radius: 99px; background: var(--line); overflow: hidden; } .bar i { display: block; height: 100%; width: 38%; border-radius: 99px; background: var(--accent); animation: slide 1.1s ease-in-out infinite; }
/* The gateway knows how far it is: a still bar that grows. */
.bar.at i { width: 0; min-width: 5px; animation: none; transition: width .6s ease-out; } .fold-c > .bar { margin: 7px 0 2px; } .sync, .fold-h .lv { font-variant-numeric: tabular-nums; }
.sync-e { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 8px; margin-top: 5px; font-size: 13px; color: var(--muted); } .sync-e > .i { width: 15px; height: 15px; color: var(--orange); } .sync-e > span { flex: 1 1 200px; } .sync-e code { color: var(--muted); }
@keyframes slide { from { transform: translateX(-100%); } to { transform: translateX(270%); } }
.prompt { margin: 8px 0 0; padding: 10px 13px; max-height: 340px; overflow: auto; border: 1px solid var(--border); border-radius: 9px; background: var(--bg); font-family: var(--mono); font-size: 12.3px; line-height: 1.55; white-space: pre-wrap; overflow-wrap: anywhere; user-select: all; }

/* Cloud provider privacy: one short checklist for each AI provider, and one line when it is done. A tick is quiet, and an empty box is what is left. */
.ret { padding: 9px 0 8px; } .ret + .ret { border-top: 1px solid var(--line); } .ret h4 { font-size: 14px; font-weight: 650; }
.cks { margin: 1px 0 0; padding: 0; list-style: none; font-size: 13.5px; } .cks > li { display: flex; flex-wrap: wrap; align-items: flex-start; gap: 0 10px; } .cks .ck { margin-top: 7.5px; } .ck-t, .ck-b > span + span { padding: 6px 0; line-height: 20px; } .cks .btn { margin-top: 1.5px; } .cks .d { white-space: nowrap; } .cks .hint { display: block; white-space: normal; overflow-wrap: anywhere; } .cks .ck-n { flex: 1 1 100%; margin: -3px 0 6px 27px; }
.ck { flex: none; display: grid; place-items: center; width: 17px; height: 17px; border: 1.5px solid var(--edge); border-radius: 5px; background: var(--surface); color: transparent; transition: background .15s, border-color .15s; } .ck .i { width: 11px; height: 11px; stroke-width: 3.2; }
.ck.auto, [aria-checked="true"] > .ck { border-color: var(--wire); background: var(--surface-2); color: var(--muted); }
.ck-t { flex: 1 1 150px; } .ck-b { flex: 1 1 230px; display: flex; align-items: flex-start; gap: 10px; padding: 0; border: 0; background: none; text-align: left; } .ck-b:not(:disabled):hover > .ck { border-color: var(--text); }
.ret > summary { display: flex; align-items: center; gap: 10px; min-height: 28px; cursor: pointer; list-style: none; font-size: 13px; } .ret > summary .ok { flex: none; color: var(--muted); font-weight: 500; } .ret-x { flex: none; display: inline-flex; align-items: center; gap: 6px; margin-left: auto; font-weight: 600; color: var(--muted); } .ret > summary:hover .ret-x { color: var(--text); }
.ret-d > summary, .ret-more > summary { display: inline-flex; align-items: center; gap: 6px; min-height: 28px; cursor: pointer; list-style: none; font-size: 13px; font-weight: 600; color: var(--muted); } .ret-d > summary:hover, .ret-more > summary:hover { color: var(--text); }
.ret-d { margin-left: 27px; } .ret-d ul { display: grid; gap: 5px; margin: 1px 0 4px; padding: 0; list-style: none; font-size: 13px; color: var(--muted); overflow-wrap: anywhere; } .ret-more { padding: 5px 0; border-top: 1px solid var(--line); }
.ret-u { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 10px; } .ret-u > .note { flex: 1 1 200px; } .mini.ret-m { align-items: center; margin-top: 14px; padding-top: 11px; border-top: 1px solid var(--line); } .ret-m .btn-quiet, #retention .btn-quiet { margin-left: auto; } .btn-quiet.sm { min-height: 26px; padding: 2px 9px; font-size: 12.5px; }

/* Pending edits: one bordered card for each edit. Green and red mark only the changed lines of a diff. */
.ed { margin-top: 9px; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); } .ed.hit { border-color: var(--text); } #proposals .btn-quiet { margin-left: auto; } #proposals .banner { margin-top: 9px; }
.ed-h, .ed-fh { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 9px; font-size: 13px; color: var(--muted); } .ed-h { min-height: 44px; padding: 7px 8px 7px 13px; } .ed-h > code { font-weight: 650; color: var(--text); } .ed-n { font-variant-numeric: tabular-nums; }
.ed-b { padding: 3px 13px 13px; border-top: 1px solid var(--line); } .ed-f { margin-top: 10px; } .ed-fh > code { color: var(--text); }
.ed-l { display: grid; gap: 5px; margin-top: 6px; padding: 0; list-style: none; font-size: 13px; color: var(--muted); overflow-wrap: anywhere; } .ed-l b { font-weight: 650; color: var(--text); } .ed-l > li > code { display: block; }
.ed-w { margin-top: 10px; padding: 10px 12px 11px; border-radius: 8px; background: var(--surface-2); box-shadow: inset 0 0 0 1px var(--wire); font-size: 13px; overflow-wrap: anywhere; } .ed-w > .d { margin-top: 3px; }
.diff { max-height: 420px; margin: 6px 0 0; padding: 7px 0; overflow: auto; border: 1px solid var(--line); border-radius: 8px; background: var(--bg); font-family: var(--mono); font-size: 12.3px; line-height: 1.55; white-space: pre; tab-size: 4; }
.diff span { display: block; width: max-content; min-width: 100%; padding: 0 12px; }
.diff .add { background: color-mix(in srgb, var(--green-dot) 14%, transparent); } .diff .del { background: color-mix(in srgb, var(--danger) 12%, transparent); } .diff .hunk { color: var(--faint); }

/* Agents */
.ag { display: grid; grid-template-columns: 34px minmax(0, 1fr) auto; gap: 3px 12px; align-items: center; padding-block: 10px; } .ag .cmds { grid-column: 2 / -1; margin-top: 3px; } .ag h4 { font-size: 14px; font-weight: 650; }

/* Activity and Advanced */
.side { overflow: hidden; } .side-h { display: flex; align-items: center; justify-content: space-between; gap: 10px; min-height: 46px; padding: 6px 10px 6px 16px; } .side-h h2 { font-size: 16px; }
.side > .d { padding: 9px 16px 11px; text-wrap: balance; } .side-h + .d { padding-top: 0; } .side-n { padding: 0 16px 11px; }
.stats { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1px; border-block: 1px solid var(--line); background: var(--line); }
.stats > span { padding: 12px 16px 13px; background: var(--surface); font-size: 13px; line-height: 1.3; } .stats b { display: block; font-size: 24px; font-weight: 700; line-height: 1.2; font-variant-numeric: tabular-nums; } .stats .none b { color: var(--muted); }
.facts { display: grid; gap: 0 28px; padding: 5px 16px; border-block: 1px solid var(--line); } .facts > div { display: flex; align-items: center; justify-content: space-between; gap: 10px; min-height: 32px; font-size: 13px; } .facts dt { color: var(--muted); }
.jumps { display: grid; gap: 2px; padding: 8px; } .jumps a { display: block; padding: 6px 8px 7px; border-radius: 8px; color: var(--text); font-size: 14px; font-weight: 600; line-height: 1.35; text-decoration: none; transition: background .15s; } .jumps a .d { display: block; font-size: 12.5px; font-weight: 400; }
.jumps a:hover { background: var(--surface-2); } .jumps a[aria-current="true"] { background: var(--surface-2); color: var(--text); }
.adv + .adv { margin-top: 14px; } .adv .top-row h3 { font-size: 17px; }
.sub-head { margin: 18px 0 7px; font-size: 13px; font-weight: 650; color: var(--faint); letter-spacing: 0; } .top-row + .sub-head { margin-top: 0; }
.filters { display: flex; flex-wrap: wrap; gap: 5px; padding: 3px; border-radius: 10px; background: var(--surface-2); box-shadow: inset 0 0 0 1px var(--line); } .filters button { min-height: 32px; padding: 3px 12px; border: 0; border-radius: 8px; background: none; color: var(--muted); font-size: 13px; font-weight: 600; transition: background .15s, color .15s; }
.feed { padding: 0; list-style: none; } .feed > li { display: grid; grid-template-columns: 62px minmax(0, 1fr) auto; gap: 2px 14px; align-items: start; padding: 11px 0; } .feed > li + li { border-top: 1px solid var(--line); }
.feed .t { padding-top: 1px; color: var(--faint); font-size: 13px; font-variant-numeric: tabular-nums; } .feed h3 { overflow-wrap: anywhere; } .feed .end { display: grid; justify-items: end; gap: 4px; }
.feed .outs { display: flex; flex-wrap: wrap; gap: 2px 12px; margin-top: 3px; font-size: 13px; } .feed .outs span { display: inline-flex; align-items: center; gap: 5px; } .feed .outs .i { width: 14px; height: 14px; color: var(--muted); } .feed .outs .bad .i { color: var(--text); }
.feed .day { display: block; padding: 11px 0 5px; font-size: 12.5px; font-weight: 650; color: var(--faint); }
.feed details { margin-top: 4px; } .feed summary { display: inline-flex; align-items: center; gap: 6px; min-height: 26px; cursor: pointer; list-style: none; font-size: 12.8px; font-weight: 600; color: var(--muted); } .feed summary:hover { color: var(--text); }
.feed .hid { padding: 2px 0 4px; list-style: none; font-size: 12.8px; color: var(--muted); } .feed .hid li { padding: 2px 0; }
summary::-webkit-details-marker { display: none; } summary .ch { width: 11px; height: 11px; stroke-width: 2.6; transition: transform .15s; } [open] > summary .ch { transform: rotate(90deg); }
.empty { display: grid; justify-items: center; gap: 6px; padding: 42px 20px 46px; text-align: center; color: var(--muted); } .empty .i { width: 30px; height: 30px; color: var(--text); } .empty b { font-size: 15px; color: var(--text); }

.modes { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin-top: 8px; }
.mode { display: grid; grid-template-columns: 16px minmax(0, 1fr); gap: 3px 9px; align-content: start; padding: 11px 13px 12px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface); font-size: 13px; color: var(--muted); text-align: left; } .mode b { font-size: 14px; font-weight: 650; color: var(--text); } .mode > span:last-child { grid-column: 2; } .mode .radio { margin-top: 2px; }
.mode:hover { border-color: var(--edge); } .mode[aria-checked="true"] { border-color: var(--accent); box-shadow: inset 0 0 0 .5px var(--accent); }
.lists { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr)); gap: 12px 18px; } .lists h4 { display: flex; align-items: center; gap: 7px; margin-bottom: 4px; font-size: 13px; font-weight: 650; } .lists .tokens input { flex-basis: 84px; }
.more-card > summary { display: flex; align-items: center; gap: 8px; min-height: 46px; cursor: pointer; list-style: none; font-weight: 650; } .more-card > summary .d { font-weight: 400; } .more-card form { padding: 2px 0 14px; } .more-card + .more-card { margin-top: 10px; }
.api-l { display: grid; gap: 10px; padding: 2px 0 14px; list-style: none; font-size: 13px; color: var(--muted); overflow-wrap: anywhere; } .api-l b, .api-l span { display: block; } .api-l b { color: var(--text); font-weight: 650; }
.dg { padding: 12px 0 8px; border-top: 1px solid var(--line); } .dg:first-child { border-top: 0; } .dg-h { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 9px; } .dg-h > .i { color: var(--muted); } .dg .d { margin-top: 2px; } .dg-a { display: flex; flex-wrap: wrap; gap: 7px; margin: 9px 0 4px; } .dg .bar { margin: 9px 0 6px; }
.dg details { margin-top: 2px; } .dg summary { display: inline-flex; align-items: center; gap: 7px; min-height: 32px; cursor: pointer; list-style: none; font-size: 13px; font-weight: 600; color: var(--muted); } .dg summary:hover { color: var(--text); }
.checks { display: grid; padding: 0 0 6px 19px; list-style: none; font-size: 13px; } .checks li { display: flex; gap: 8px; padding: 3px 0; } .checks .i { width: 14px; height: 14px; margin-top: 3px; color: var(--muted); stroke-width: 2.4; } .checks .bad .i { color: var(--orange); } .checks .maybe .i { color: var(--yellow); }

/* ---- Setup modal ---- */
.veil { position: fixed; inset: 0; z-index: 40; display: grid; place-items: center; padding: 18px 20px; background: var(--scrim); opacity: 0; visibility: hidden; transition: opacity .2s ease, visibility 0s .2s; }
.veil.open { opacity: 1; visibility: visible; transition: opacity .2s ease; }
.setup { display: flex; flex-direction: column; width: min(1180px, 100%); max-height: 100%; border: 1px solid var(--border); border-radius: 16px; background: var(--surface); box-shadow: var(--deep); overflow: hidden; transform: translateY(14px) scale(.985); transition: transform .24s cubic-bezier(.2,.8,.3,1); }
.veil.open .setup { transform: none; }
.setup-h { display: flex; align-items: center; gap: 12px; padding: 10px 14px 9px 22px; } .setup-h > .i { width: 28px; height: 28px; color: var(--text); } .setup-h h2 { font-size: 20px; } #setup-sum { margin-right: auto; } #setup-sum .badge { font-size: 13px; } .setup-h .icon-btn .i { width: 20px; height: 20px; }
.setup-b { flex: 1 1 auto; overflow-y: auto; overscroll-behavior: contain; border-block: 1px solid var(--line); --tint: color-mix(in srgb, var(--surface-2) 60%, var(--surface)); }
.heads, .sr { display: grid; grid-template-columns: minmax(0, 1.06fr) minmax(0, 1fr); }
.heads { position: sticky; top: 0; z-index: 2; border-bottom: 1px solid var(--line); font-size: 13px; font-weight: 650; } .heads span { padding: 6px 22px; background: var(--surface); color: var(--muted); } .heads span + span { background: var(--tint); border-left: 1px solid var(--line); }
.sr + .sr { border-top: 1px solid var(--line); }
.sr-l { padding: 14px 22px 15px; } .sr-r { padding: 14px 22px 15px; background: var(--tint); border-left: 1px solid var(--line); }
.sr.next .sr-h .b-main { border-color: var(--edge); background: var(--surface); color: var(--text); }
.sr.next .sr-l { box-shadow: inset 3px 0 0 var(--accent); }
.sr-h { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 9px; min-height: 26px; margin-bottom: 8px; } .sr-h .num .i { width: 14px; height: 14px; stroke-width: 3; } .sr:not(.next):not(.done) .num { background: var(--surface-2); color: var(--muted); }
.sr-r h3 { min-height: 22px; font-size: 16px; } .sr-r p { margin-top: 4px; font-size: 13.6px; line-height: 1.48; } .sr-r p b { font-weight: 650; }
.sr-r .live { color: var(--muted); font-size: 13px; } .sr-r .live.ask::before { content: ""; position: relative; top: -1px; display: inline-block; width: 7px; height: 7px; margin-right: 7px; border-radius: 50%; background: var(--yellow-dot); }
.sr .routes { margin-top: 0; } .cta { min-height: 40px; padding: 6px 18px; font-size: 14.5px; white-space: normal; }
.do { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; margin: 8px 0 2px; } .do > b { font-size: 13px; font-weight: 650; }
.mini { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0 7px; margin: 12px 0 4px; font-size: 13px; } .mini b { font-weight: 650; } .mini span:not(.badge) { color: var(--muted); } .sr-h + .mini { margin-top: 0; }
.tl { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 4px 14px; margin: 0 0 4px; padding: 0; list-style: none; font-size: 13.5px; } .tl li { display: flex; align-items: center; gap: 8px; } .tl .i { width: 16px; height: 16px; color: var(--muted); }
.dirs { display: grid; margin: 0 0 8px; padding: 0; list-style: none; } .dirs li { display: flex; flex-wrap: wrap; align-items: center; gap: 3px 9px; min-height: 34px; padding: 3px 0; font-size: 13.5px; } .dirs li + li { border-top: 1px solid var(--line); } .dirs .i { width: 15px; height: 15px; color: var(--muted); } .dirs .d { margin-left: auto; } .dirs .i.ask { color: var(--orange); } .dirs .bar { flex: 1 1 100%; margin-bottom: 4px; } .dirs .sync-e { flex: 1 1 100%; margin: 0 0 4px 24px; } .dirs .sync-e > .i { display: none; } .dirs + .d { margin: -2px 0 8px; }
/* The proof line: a small worked example that follows your choices. */
.proof { margin-top: 8px; padding: 6px 12px; border-radius: 8px; background: var(--surface); font-size: 12.8px; line-height: 1.75; }
.ex { display: grid; grid-template-columns: 88px minmax(0, 1fr); gap: 0 10px; } .ex dt { color: var(--muted); }
.hl { padding: 1px 3px; border-radius: 4px; background: var(--surface-2); }
.tok { display: inline-block; padding: 0 6px; border: 1px solid var(--line); border-radius: 5px; background: var(--surface-2); color: var(--text); font-family: var(--mono); font-size: 11.3px; line-height: 1.6; white-space: nowrap; } .tok.gone { background: none; border: 1px dashed currentColor; color: var(--muted); font-family: var(--sans); font-weight: 600; }
.leak { border-bottom: 2px solid var(--orange); color: var(--orange); font-weight: 600; }
.hop { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 9px; } .hop span { display: inline-flex; align-items: center; gap: 6px; } .hop .i { width: 15px; height: 15px; color: var(--muted); } .hop .no, .hop .ar { color: var(--muted); }
.setup-f { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 8px; padding: 11px 22px 12px; box-shadow: 0 -8px 18px -12px rgba(0,0,0,.28); z-index: 3; } .setup-f .btn, .setup-f .btn-primary { min-height: 40px; padding: 5px 18px; font-size: 14.5px; }

dialog.askbox { width: min(460px, calc(100vw - 28px)); padding: 18px 20px 16px; border: 1px solid var(--border); border-radius: 14px; background: var(--surface); color: var(--text); box-shadow: var(--deep); } dialog.askbox::backdrop { background: var(--scrim); }
.askbox h2 { display: flex; align-items: center; gap: 9px; } .askbox h2 .i { color: var(--orange); } .askbox p { margin-top: 8px; font-size: 14px; } .askbox .do { justify-content: flex-end; margin-top: 14px; } .btn-danger, .btn-danger:hover { background: var(--danger); color: var(--surface); border-color: transparent; }
.toast { position: fixed; left: 50%; bottom: 22px; z-index: 80; max-width: calc(100vw - 32px); padding: 9px 16px; border-radius: 10px; background: var(--tape); color: var(--tape-ink); font-size: 13.5px; font-weight: 600; box-shadow: var(--float); opacity: 0; transform: translate(-50%, 10px); pointer-events: none; transition: opacity .18s, transform .18s; } .toast.show { opacity: 1; transform: translate(-50%, 0); }
.foot { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 4px 16px; margin-top: 26px; padding-top: 10px; border-top: 1px solid var(--line); font-size: 12.5px; color: var(--faint); }

@media (max-width: 1180px) { .cnt .line { white-space: normal; } .cnt .ch { flex: none; } }
@media (max-width: 1100px) { .workbench { grid-template-columns: 360px minmax(0, 1fr); gap: 16px; } .modes { grid-template-columns: minmax(0, 1fr); } .stage-nav { gap: 2px; } .stage-nav a { gap: 5px; padding: 3px 5px 3px 4px; } }
/* One column: the tabs stay on top, then the summary, then the content. Nothing sticks over the page. */
@media (max-width: 979px) {
  .workbench { grid-template-columns: minmax(0, 1fr); gap: 12px; } .rail { position: static; } #rail { max-height: none; overflow: visible; } svg.arch { max-height: 640px; }
  .tab-btn { flex: none; } .stats { grid-template-columns: repeat(4, minmax(0, 1fr)); } .facts, .jumps { grid-template-columns: repeat(2, minmax(0, 1fr)); } .modes { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@media (max-width: 920px) {
  .modes { grid-template-columns: minmax(0, 1fr); }
  /* The modal becomes one column. Each action stays directly above what it protects. */
  .veil { padding: 10px; } .heads { display: none; } .sr { grid-template-columns: minmax(0, 1fr); } .sr-r { border-left: 0; border-top: 1px solid var(--line); }
}
@media (max-width: 640px) {
  .veil { padding: 8px 6px 0; place-items: end center; } .setup { border-radius: 14px 14px 0 0; }
  .wrap { padding: 12px 14px 48px; } .stage, .card { padding-left: 13px; padding-right: 13px; }
  .tab-btn { flex: 1 1 auto; padding: 4px; font-size: 14px; } .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); } .facts { grid-template-columns: minmax(0, 1fr); } .jumps a .d { display: none; }
  .header-actions { width: 100%; } .header-actions .btn-agent { flex: 1 1 auto; }
  .setup-h { flex-wrap: wrap; padding: 11px 10px 9px 14px; } .setup-h > .i { display: none; } .setup-h h2 { margin-right: auto; } #setup-sum { order: 2; flex: 1 1 100%; } .setup-h .btn-agent { order: 3; flex: 1 1 100%; } .sr-l, .sr-r { padding-left: 14px; padding-right: 14px; } .setup-f { padding: 10px 14px; } .setup-f > * { flex: 1 1 auto; }
  .ttl > h3 { max-width: calc(100% - 26px); } .ex, .tl, .fields, .cnts { grid-template-columns: minmax(0, 1fr); }
  .tool { grid-template-columns: 34px minmax(0, 1fr); } .tool > .seg, .tool-x { grid-column: 1 / -1; } .tool > .seg { margin-top: 7px; } .tool > .badge { grid-column: 2; justify-self: start; }
  .route { grid-template-columns: minmax(0, 1fr); } .route-s { padding-bottom: 2px; } .route > .seg, .route > .btn, .route > .eng { justify-self: start; margin: 0 0 9px 32px; } .route > .eng { margin-left: 26px; } .need-s { justify-content: flex-start; }
  .lv { white-space: normal; } .dirs .d.sync { margin-left: 24px; }
  .row.stackable { grid-template-columns: minmax(0, 1fr); } .row.stackable > .seg { width: 100%; flex-wrap: wrap; }
  .ck-b { flex-basis: 100%; } .ck-b + .btn { margin: 0 0 6px 27px; }
  .ag { grid-template-columns: 34px minmax(0, 1fr); } .ag > .badge { grid-column: 2; justify-self: start; } .ag .cmds { grid-column: 1 / -1; }
  .feed > li { grid-template-columns: minmax(0, 1fr); } .feed .end { justify-items: start; grid-auto-flow: column; justify-content: start; align-items: center; gap: 12px; }
  .guide-r .btn-primary { flex: 1 1 100%; min-height: 38px; } .fold-h .end { flex-basis: 100%; margin-left: 0; }
}
@media (max-width: 600px) { html { scroll-padding-top: 84px; } }  /* The stage bar has two rows. */
@media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation: none !important; transition: none !important; } .bar:not(.at) i { width: 100%; opacity: .6; } }
"""

_DASHBOARD_JS = r"""
(function () {
  "use strict";
  var ICONS = {"sun":"M12 8a4 4 0 100 8 4 4 0 000-8zM12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4","moon":"M20 14.5A8.5 8.5 0 019.5 4 8.5 8.5 0 1020 14.5z","shield":"M12 3l7.5 3v5.5c0 4.6-3.2 8-7.5 9.5-4.3-1.5-7.5-4.9-7.5-9.5V6zM8.8 12l2.2 2.2 4.2-4.4","folder":"M3 18.5V6a1.5 1.5 0 011.5-1.5H9l2.2 2.5h8.3A1.5 1.5 0 0121 8.5v10a1.5 1.5 0 01-1.5 1.5h-15A1.5 1.5 0 013 18.5z","mirror":"M5 4h7a2 2 0 0 1 2 2v10a2 2 0 0 1 -2 2h-7a2 2 0 0 1 -2 -2v-10a2 2 0 0 1 2 -2zM17.5 7H19a2 2 0 012 2v9a2 2 0 01-2 2h-7M6.5 9h4M6.5 13h4","plug":"M9 3v5M15 3v5M6 8h12v3a6 6 0 01-12 0zM12 17v4","loop":"M20 11.5A8 8 0 006 6.6L3.5 9M3.5 4v5h5M4 12.5a8 8 0 0014 4.9l2.5-2.4M20.5 20v-5h-5","lock":"M7 11h10a2 2 0 0 1 2 2v5.5a2 2 0 0 1 -2 2h-10a2 2 0 0 1 -2 -2v-5.5a2 2 0 0 1 2 -2zM8 11V7.5a4 4 0 018 0V11M12 15v2","user":"M8 8a4 4 0 1 0 8 0a4 4 0 1 0 -8 0M4.5 20.5a7.5 7.5 0 0115 0","box":"M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9","table":"M5 4.5h14a2 2 0 0 1 2 2v11a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-11a2 2 0 0 1 2 -2zM3 9.5h18M3 14.5h18M9.5 4.5v15","term":"M5 4.5h14a2 2 0 0 1 2 2v11a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-11a2 2 0 0 1 2 -2zM7 9.5l3 2.7-3 2.8M12.5 15.5H17","image":"M5 4.5h14a2 2 0 0 1 2 2v11a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-11a2 2 0 0 1 2 -2zM6.8 9.5a1.7 1.7 0 1 0 3.4 0a1.7 1.7 0 1 0 -3.4 0M4 17.5l5-4.5 3 2.5 4-4 4.5 4","find":"M4 10.5a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0 -13 0M15.5 15.5L21 21","web":"M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-12a2 2 0 0 1 2 -2zM3 9h18M6.5 6.5h.01M9.5 6.5h.01","desk":"M5 4h14a2 2 0 0 1 2 2v8.5a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-8.5a2 2 0 0 1 2 -2zM8.5 20.5h7M12 16.5v4M10 7.5l5 2.5-2.2.8-.8 2.2z","chip":"M8 6h8a2 2 0 0 1 2 2v8a2 2 0 0 1 -2 2h-8a2 2 0 0 1 -2 -2v-8a2 2 0 0 1 2 -2zM10 10h4v4h-4zM9.5 3v3M14.5 3v3M9.5 18v3M14.5 18v3M3 9.5h3M3 14.5h3M18 9.5h3M18 14.5h3","cloud":"M7 18.5a4.5 4.5 0 01-.5-9 6 6 0 0111.5 1.2 4 4 0 01-.5 7.8z","stop":"M8.3 3h7.4L21 8.3v7.4L15.7 21H8.3L3 15.7V8.3zM9 9l6 6M15 9l-6 6","note":"M6 3h8l5 5v11.5a1.5 1.5 0 01-1.5 1.5h-11.5A1.5 1.5 0 014.5 19.5v-15A1.5 1.5 0 016 3zM14 3v5h5M8 13h8M8 17h5","check":"M5 12.5l4.5 4.5L19 7.5","close":"M6 6l12 12M18 6L6 18","right":"M9 5l7 7-7 7","plus":"M12 5v14M5 12h14","warn":"M12 4l9 15.5H3zM12 10v4M12 16.8v.01","sparkle":"M11 3.5l1.9 5.6 5.6 1.9-5.6 1.9L11 18.5l-1.9-5.6L3.5 11l5.6-1.9zM18.5 15.5v5M16 18h5","tee":"M12 3l7.5 3v5.5c0 4.6-3.2 8-7.5 9.5-4.3-1.5-7.5-4.9-7.5-9.5V6zM9 11.5h6v4.2H9zM10.2 11.5V10a1.8 1.8 0 013.6 0v1.5","filelock":"M18.5 9V8L13.5 3H6A1.5 1.5 0 004.5 4.5v15A1.5 1.5 0 006 21h4M13.5 3v5h5M13.5 14.5h6a1 1 0 011 1V20a1 1 0 01-1 1h-6a1 1 0 01-1-1v-4.5a1 1 0 011-1zM14.5 14.5V13a2 2 0 014 0v1.5","act":"M3.5 6a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M3.5 18a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M15.5 9a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M6 8.5v7M18 11.5c0 3.5-6 2-10.5 4.5","gate":"M4 21V7l8-4 8 4v14M4 11h16M9 21v-6h6v6","chat":"M4 5h16a1.5 1.5 0 011.5 1.5v9A1.5 1.5 0 0120 17h-8l-4.5 4v-4H4a1.5 1.5 0 01-1.5-1.5v-9A1.5 1.5 0 014 5zM7.5 9.5h9M7.5 12.5h5.5","branch":"M4.5 5.5a2.2 2.2 0 1 0 4.400 0a2.2 2.2 0 1 0 -4.400 0M4.5 18.500a2.2 2.2 0 1 0 4.400 0a2.2 2.2 0 1 0 -4.400 0M15.100 7.500a2.2 2.2 0 1 0 4.400 0a2.2 2.2 0 1 0 -4.400 0M6.700 7.700v8.600M17.300 9.700c0 3.800-4 4.300-8.200 6.800"};
  var MARKS = {"gemma":["","M12 1.8c.7 6 4.2 9.5 10.2 10.2-6 .7-9.5 4.2-10.2 10.2-.7-6-4.2-9.5-10.2-10.2 6-.7 9.5-4.2 10.2-10.2z"],"qwen":["M12 3l7.8 4.5v9L12 21l-7.8-4.5v-9zM4.2 7.5h11.7M19.8 7.5l-5.85 10.13M12 21L6.15 10.87",""],"gliner":["M7.5 4.5H4v15h3.5M16.5 4.5H20v15h-3.5","M8.5 9.3h7a.8.8 0 01.8.8v3.8a.8.8 0 01-.8.8h-7a.8.8 0 01-.8-.8v-3.8a.8.8 0 01.8-.8z"],"holo":["M12 3a9 9 0 100 18 9 9 0 000-18zM9 8v8M15 8v8M9 12h6",""],"opencode":["M5.5 3.5h13v17h-13z","M9 9.5h6v7.5H9z"],"macos":["M12 3a9 9 0 100 18 9 9 0 000-18zM7.6 10.1c2.9.8 5.9.8 8.8 0M12 10.7v3.1M12 13.8l-1.9 3.9M12 13.8l1.9 3.9","M12 6.1a1.3 1.3 0 100 2.6 1.3 1.3 0 000-2.6z"]};

  // ---- Data in this page. A live page also has a control token; without it this is a preview and nothing is sent. ----
  function byId(id) { return document.getElementById(id); }
  function all(sel, root) { return [].slice.call((root || document).querySelectorAll(sel)); }
  function has(obj, key) { return Object.prototype.hasOwnProperty.call(obj || {}, key); }
  function obj(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : {}; }
  function list(x) { return Array.isArray(x) ? x : []; }
  // Looks up a value from the gateway in a fixed list of words, so a name like `toString` finds nothing.
  function lookup(map, key, other) { return has(map, key) ? map[key] : other; }
  function num(x) { return Math.max(0, Math.floor(Number(x) || 0)); }

  var D = {};
  try { D = obj(JSON.parse(byId("dashboard-data").textContent)); } catch (e) { D = {}; }
  var meta = document.querySelector('meta[name="privacy-control-token"]');
  var TOKEN = (meta && meta.getAttribute("content")) || D.control_token || "";
  var BASE = D.control_api_base || "/v1/control", DIAG = BASE.replace(/\/control$/, "/diagnostics");
  var LIVE = Boolean(TOKEN && D.control_api_base);
  var C = obj(D.control_state);
  C.settings = obj(C.settings); C.capabilities = obj(C.capabilities); C.model_health = obj(C.model_health);

  // The project page comes from the installed package. A checkout that is not installed has none, so the text then stays general.
  var REPO = /^https:/.test(safeUrl(D.repo_url)) ? safeUrl(D.repo_url).replace(/\/$/, "") : "";
  var AGENT_PROMPT = "Install and start Privacy Shield using `" + (REPO ? REPO + "/blob/main/llms-install.md`" : "llms-install.md` in the `ai-privacy-kit` folder") + ". Explain how it works in plain English, show me one quick checklist of the folders, models, safe tools, and AI apps you can set up for me, and wait for my choices before downloading anything or changing my setup. Then set up everything I approve, and give me the Dashboard link when it is ready.";
  var HOSTNAME = (typeof location !== "undefined" && location && typeof location.hostname === "string") ? location.hostname.toLowerCase() : "";
  var REMOTE = Boolean(HOSTNAME && HOSTNAME !== "127.0.0.1" && HOSTNAME !== "localhost" && HOSTNAME !== "::1" && HOSTNAME !== "[::1]");
  var THIS_MAC = REMOTE ? "the host Mac" : "this Mac";
  var ON_HOST = "on " + THIS_MAC;
  var RUN_ON_HOST = REMOTE ? " Run on the host Mac running Privacy Shield." : "";

  function cfg(key) { return C.settings[key]; }
  function terms(key) { return list(C.settings[key]).filter(function (x) { return typeof x === "string"; }); }
  function cap(key) { return obj(C.capabilities[key]); }

  // View state. `folders` and `files` hold what the gateway told us; everything else is only about this page.
  var folders = { state: LIVE ? "loading" : "ready", items: [], error: "" };
  var files = Object.create(null), work = Object.create(null), diags = Object.create(null);
  // `edits` holds the edits that wait for you. `want` is the edit that a link asked for, or `*` for the first one. `open` is what you opened or closed.
  var edits = { state: LIVE ? "loading" : "ready", items: LIVE ? [] : list(obj(D.demo_lists).proposals).filter(isEdit), error: "", want: "", open: Object.create(null), work: Object.create(null), blocks: Object.create(null), done: null };
  var feed = { state: LIVE ? "loading" : "ready", threads: [], error: "" };
  var U = { tab: "config", spy: 1, modal: false, guide: "", adding: "", filter: "all", copied: "", errors: Object.create(null), busy: Object.create(null), prompt: false, tools: false, skip: false, agent: "t3", notice: "", bug: null, touched: false, tee: "", teeShut: false, probed: false, perm: "" };

  // ---- Safe text. Every value from the gateway goes through escHtml before it becomes markup. ----
  function escHtml(s) { return String(s === undefined || s === null ? "" : s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); }
  function rich(s) { return escHtml(s).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>"); }
  function safeUrl(raw) {
    var text = typeof raw === "string" ? raw.trim() : "", m = /^([a-z][a-z0-9+.-]*):\/\/[^\s\u0000-\u001f\u007f]+$/i.exec(text), scheme = m ? m[1].toLowerCase() : "";
    if (scheme === "t3-thread") return text;
    if (scheme !== "https" && scheme !== "http") return "";
    try { var u = new URL(text); return u.username || u.password ? "" : u.href; } catch (e) { return ""; }
  }
  function link(url, text, cls) {
    var safe = safeUrl(url);
    return safe ? '<a class="' + (cls || "link-btn") + '" href="' + escHtml(safe) + '" target="_blank" rel="noopener noreferrer">' + escHtml(text) + "</a>" : "";
  }
  function plain(text) { return String(text || "").replace(/\b0 (?:bytes (?:left|out|sent)|cloud bytes(?: (?:left|out|sent))?)\b/gi, "Nothing left"); }
  function plural(n, a, b) { return num(n).toLocaleString("en-US") + " " + (n === 1 ? a : b); }
  function listing(a) { return a.length < 2 ? a.join("") : a.length === 2 ? a.join(" and ") : a.slice(0, -1).join(", ") + ", and " + a[a.length - 1]; }
  function when(iso) { var d = new Date(iso || ""); return isNaN(d.getTime()) ? null : d; }
  function ago(iso) {
    var d = when(iso); if (!d) return "";
    var m = Math.round((Date.now() - d.getTime()) / 60000);
    if (m < 1) return "just now"; if (m < 60) return m + " min ago"; if (m < 1440) return Math.round(m / 60) + " h ago";
    return plural(Math.round(m / 1440), "day", "days") + " ago";
  }

  // ---- Small building blocks ----
  function ic(name, cls) {
    var m = MARKS[name], open = '<svg class="i' + (cls ? " " + cls : "") + '" viewBox="0 0 24 24" aria-hidden="true">';
    return open + (m ? (m[0] ? '<path d="' + m[0] + '"></path>' : "") + (m[1] ? '<path class="solid" d="' + m[1] + '"></path>' : "") : '<path d="' + ICONS[name] + '"></path>') + "</svg>";
  }
  function act(name, v, extra) { return ' data-act="' + escHtml(name) + '"' + (v !== undefined ? ' data-v="' + escHtml(v) + '"' : "") + (extra ? " " + extra : ""); }
  // A live status is a dot and a word, never a check mark. A configured rule is a neutral tag.
  function lv(tone, word, detail, extra) { return '<span class="lv ' + tone + '"' + (extra || "") + '><i class="dot"></i><span><b>' + escHtml(word) + "</b>" + (detail ? " \u00b7 " + escHtml(detail) : "") + "</span></span>"; }
  function tone(st) { return /^(Loading|Checking|Applying|Restart)/.test(st[1]) ? "yellow" : st[1] === "Not checked yet" ? "idle" : st[0] === "ask" ? "orange" : st[0] ? "idle" : "green"; }
  function badge(cls, text, icon) { var live = lookup({ live: "green", part: "yellow", ask: "orange" }, cls, ""); if (live) return lv(live, text); return '<span class="badge b-' + cls + '">' + (icon ? ic(icon) : "") + escHtml(text) + "</span>"; }
  // A setting that Lock all prompts holds in place cannot change until the lock is off.
  var LOCKED = ["web_search_policy_mode", "image_policy_mode", "comms_personal_mode", "browser_interaction_mode", "desktop_control_mode", "sandbox_git_mode", "sandbox_allow_subagents", "sandbox_subagent_max_parallel", "sandbox_allow_edits", "sandbox_allow_exec", "sandbox_action_approval", "private_files_mode", "mask_third_party_details"];
  function held(key) { return cfg("lockdown") === true && LOCKED.indexOf(key) >= 0; }
  function seg(label, name, cur, opts, cls) {
    var off = held(name.replace(/^(set|num):/, "")) || U.busy[name] ? " disabled" : "";
    return '<div class="seg' + (cls ? " " + cls : "") + '" role="group" aria-label="' + escHtml(label) + '">' + opts.map(function (o) {
      return '<button type="button"' + act(name, o[0]) + (o[2] ? ' data-tone="' + o[2] + '"' : "") + ' aria-pressed="' + (cur === o[0]) + '"' + off + ">" + escHtml(o[1]) + "</button>";
    }).join("") + "</div>";
  }
  function sw(label, key, on, name) { return '<button class="switch" type="button" role="switch" aria-checked="' + Boolean(on) + '" aria-label="' + escHtml(label) + '"' + act(name || "flip", key) + (held(key) ? " disabled" : "") + "></button>"; }
  function info(id, label, tip) {
    var text = typeof tip === "string" ? [tip] : tip;
    return '<button class="info" type="button" popovertarget="pop-' + id + '" aria-label="More about ' + escHtml(label) + '">i</button><div class="pop" id="pop-' + id + '" popover>' + rich(text[0]) + (text[1] ? '<span class="trade"><b>Trade-off:</b> ' + rich(text[1]) + "</span>" : "") + "</div>";
  }
  function tags(items, cls) { return items.map(function (t) { return '<span class="etag ' + cls + '">' + escHtml(t) + "</span>"; }).join(""); }
  function note(cls, icon, text) { return '<div class="note ' + cls + ' gap">' + ic(icon) + "<span>" + rich(text) + "</span></div>"; }
  function row(o) {
    return '<div class="row ' + (o.cls || "") + '"' + (o.id ? ' id="' + o.id + '"' : "") + '><div><div class="ttl">' + (o.ico ? ic(o.ico) : "") + "<h3>" + escHtml(o.t) + "</h3>" + (o.tip ? info(o.id, o.t, o.tip) : "") + (o.b || "") + "</div>" + (o.d ? '<div class="d">' + rich(o.d) + "</div>" : "") + "</div>" + (o.ctl || "") + (o.full ? '<div class="full">' + o.full + "</div>" : "") + "</div>";
  }
  function cmdBox(c) {
    var done = U.copied === c;
    return '<span class="cmd"><span>' + escHtml(c) + '</span><button type="button" class="btn sm"' + act("copy", c) + ' aria-label="Copy command">' + (done ? ic("check") + "Copied" : "Copy") + "</button></span>";
  }
  function errorOf(key) { return U.errors[key] ? '<div role="alert">' + note("ask", "warn", U.errors[key]) + "</div>" : ""; }
  // An editable list: each word has its own remove button.
  function tokens(items, key, ph, label, cls) {
    return '<form class="tokens" data-form="list:' + key + '">' + items.map(function (w) { return '<span class="word ' + (cls || "") + '">' + escHtml(w) + '<button type="button"' + act("rm:" + key, w) + ' aria-label="Remove ' + escHtml(w) + '">\u00d7</button></span>'; }).join("") +
      '<input type="text" name="q" maxlength="200" autocomplete="off" spellcheck="false" placeholder="' + escHtml(ph) + '" aria-label="' + escHtml(label) + '"><button type="submit" class="btn sm">Add</button></form>' + errorOf(key);
  }

  // ---- What is ready on this Mac ----
  function health(kind) {
    var url = cfg("local_" + kind + "_url"), h = obj(C.model_health["local_" + kind]), s = h.status;
    if (!url || s === "unconfigured") return ["ask", "Not set up yet"];
    if (U.busy.probe) return ["idle", "Checking\u2026"];
    if (s === "online") return ["", "Running"];
    if (s === "loading") return ["", "Loading"];
    if (s === "degraded") return ["ask", "Model not loaded"];
    if (!s) return ["idle", "Not checked yet"];
    return ["ask", s === "blocked" ? "Address not allowed" : "Not running"];
  }
  var TEES = {
    tinfoil: { name: "Tinfoil", box: "a Tinfoil enclave", d: "Pay as you go. Your Mac checks the enclave and encrypts prompts before they leave. Save your API key in `~/.config/tinfoil/api-key`." + RUN_ON_HOST, key: "~/.config/tinfoil/api-key", cmds: ["curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh | sh", "chmod 600 ~/.config/tinfoil/api-key", "tinfoil-proxy"] },
    maple: { name: "Maple", box: "a Maple enclave", d: "The same check on your Mac. A good choice if you already use Maple. Save your API key in `~/.config/maple/api-key`." + RUN_ON_HOST, key: "~/.config/maple/api-key", cmds: ["chmod 600 ~/.config/maple/api-key", "maple-proxy"] },
    custom_tee_proxy: { name: "Custom proxy", box: "your own enclave", d: "Your own encrypting proxy, " + ON_HOST + " or on your private Tailscale network.", cmds: [] },
    openrouter_tee: { name: "OpenRouter", box: "OpenRouter", d: "", cmds: [] }
  };
  function teeId() { return has(TEES, cfg("tee_provider")) ? cfg("tee_provider") : "tinfoil"; }
  function teeKey() { return teeId() + "|" + (cfg("tee_proxy_url") || ""); }
  function legacyTee() { return teeId() === "openrouter_tee"; }
  // The gateway looks at the proxy and the key of the provider you use now. Without that look, only Doctor can say that the proxy answers.
  function teeHealth() { var h = obj(C.model_health.tee); return h.status && (!h.provider || h.provider === teeId()) ? h : null; }
  function teeNoKey() { var h = teeHealth(); return Boolean(h && h.status === "online" && h.key_configured !== true && TEES[teeId()].key); }
  function teeState() {
    if (legacyTee()) return ["ask", "Not verified E2EE"];
    var h = teeHealth();
    if (h ? h.status === "online" && !teeNoKey() : U.tee === "ok|" + teeKey()) return h && h.verified === false ? ["", "Connected"] : ["", "Verified E2EE"];
    if (U.busy.doctor || U.busy.probe) return ["idle", "Checking\u2026"];
    if (h) return ["ask", teeNoKey() ? "API key missing" : h.status === "unconfigured" ? "Not set up yet" : "Not running"];
    return ["ask", U.tee === "down|" + teeKey() ? "Not running" : LIVE ? "Not checked yet" : "Not set up yet"];
  }
  function teeModel() { var h = teeHealth() || {}; return [h.model, cfg("openweight_zdr_model"), obj(obj(C.curated_tee_providers)[teeId()]).default_model].filter(function (m) { return typeof m === "string" && m; })[0] || ""; }
  function permission(key) { return cap("desktop_driver")[key + "_granted"] === true; }
  function ready(id) {
    var ner = cap("ner_backends");
    if (id === "newmean") return ner.newmean_pii === true;
    if (id === "gliner") return ner.gliner === true || cap("gliner_learner").installed === true;
    if (id === "chat" || id === "vision") return health(id)[0] === "";
    if (id === "browser") return cap("browser_driver").available === true || C.capabilities.browser_driver_available === true;
    if (id === "perm") return U.perm !== "restart" && (cap("desktop_driver").available === true || (permission("screen_recording") && permission("accessibility")));
    if (id === "tee") return teeState()[0] === "";
    return false;
  }
  function modelName(id) { return id === "tee" ? teeModel() || "private model" : cfg("local_" + id + "_model") || "local model"; }
  function markOf(name) { var m = /gemma|qwen|gliner|holo/i.exec(name); return m ? m[0].toLowerCase() : "chip"; }
  function browserModel() { return list(obj(C.model_health.local_vision).models).filter(function (m) { return /holo/i.test(m); })[0] || modelName("vision"); }
  var APPLYING = "Applying permission\u2026";
  var PARTS = {
    chat: function () { return [modelName("chat"), health("chat"), markOf(modelName("chat"))]; },
    vision: function () { return [modelName("vision"), health("vision"), markOf(modelName("vision"))]; },
    eyes: function () { return [browserModel(), health("vision"), markOf(browserModel())]; },
    browser: function () { var b = cap("browser_driver"); return ready("browser") ? [b.name || "Browser driver", ["", "Live"], "web"] : ["Browser driver", ["ask", "Not installed"], "web"]; },
    perm: function () { return ["macOS", U.perm === "applying" ? ["idle", APPLYING] : ready("perm") ? ["", "Allowed"] : U.perm === "restart" ? ["idle", "Restart needed"] : ["ask", "Permission needed"], "lock"]; },
    tee: function () { return [modelName("tee"), teeState(), "tee"]; }
  };
  // One guide is open at a time. The setup of Private Cloud AI also opens by itself, but only when it is your choice and the check found a missing part.
  function shown(key) { return U.guide === key || (/^tee\|/.test(key) && U.probed && !U.teeShut && privMode() === "tee" && !legacyTee() && Boolean(teeHealth()) && !ready("tee")); }
  // The status of a model, driver or permission. Select it to open its setup right there.
  function pill(id, where) {
    var p = PARTS[id](), key = (id === "eyes" ? "vision" : id) + "|" + where, st = p[1];
    return '<button type="button" class="eng"' + act("guide", key) + ' aria-expanded="' + shown(key) + '" title="Status and setup"><span class="tile">' + ic(p[2]) + '</span>' + lv(tone(st), st[1], p[0]) + ic("right", "ch") + "</button>";
  }

  // Connected: one green line. The commands and the other providers stay behind the toggle.
  function teeOn(where) {
    var key = "tee|" + where, model = teeModel();
    return '<div class="full tee-on">' + lv("green", TEES[teeId()].name + " connected", model) + '<button type="button" class="link-btn"' + act("guide", key) + ' aria-expanded="' + shown(key) + '">Setup &amp; switch provider' + ic("right", "ch") + "</button></div>";
  }

  // ---- Guided setup: one short step for every part that can be missing ----
  // Without a project page, the command installs your local copy. It never falls back to a package with the same name on a public index.
  function installCmd(tool, extras) { return tool + (REPO ? ' "ai-privacy-kit[' + extras + "] @ git+" + REPO + '.git"' : ' "./ai-privacy-kit[' + extras + ']"'); }
  var INSTALL_AT = (REPO ? "" : " Run it in the folder that holds `ai-privacy-kit`.") + RUN_ON_HOST;
  var LOCAL_APPS = [["Ollama", "http://127.0.0.1:11434"], ["LM Studio", "http://127.0.0.1:1234"], ["llama-server / MLX", "http://127.0.0.1:8080"]];
  function field(name, label, value, ph, cls) { return "<label" + (cls ? ' class="' + cls + '"' : "") + ">" + escHtml(label) + '<input class="line-in" type="text" name="' + name + '" value="' + escHtml(value || "") + '" placeholder="' + escHtml(ph || "") + '" autocomplete="off" spellcheck="false"></label>'; }
  function endpointForm(kind) {
    var h = obj(C.model_health["local_" + kind]), found = list(h.models).slice(0, 8), key = "local_" + kind;
    return '<form class="full" data-form="endpoint:' + kind + '"><div class="cmds">' + cmdBox("ollama pull gemma4:12b") + '<span class="d">or use a model you already run.' + escHtml(RUN_ON_HOST) + '</span></div><div class="cmds gap"><span class="d">Fill in for:</span>' + LOCAL_APPS.map(function (a) { return '<button type="button" class="btn sm"' + act("fill:" + kind, a[1]) + ">" + a[0] + "</button>"; }).join("") + '</div><div class="fields gap">' +
      field("url", "Address " + ON_HOST, cfg(key + "_url"), "http://127.0.0.1:11434") + field("model", "Model name", cfg(key + "_model"), "gemma4:12b") + "</div>" + (found.length ? '<div class="cmds gap"><span class="d">Found:</span>' + found.map(function (m) { return '<button type="button" class="btn sm"' + act("pickmodel:" + kind, m) + ">" + escHtml(m) + "</button>"; }).join("") + "</div>" : "") +
      errorOf(key) + '<div class="guide-r gap">' + lv(tone(health(kind)), health(kind)[1], "", ' role="status"') + '<button type="submit" class="btn-primary end"' + (U.busy.probe ? " disabled" : "") + ">Save and check</button></div></form>";
  }
  function recheck(id, label) { return '<button type="button" class="btn-primary end"' + act("recheck", id) + (U.busy.caps ? " disabled" : "") + ">" + (U.busy.caps ? "Checking\u2026" : label || "Check again") + "</button>"; }
  var GUIDES = {
    newmean: function () { return ["Install newmean-pii", "One small download (11 MB). It runs " + ON_HOST + ". Use one of these commands, then restart Privacy Shield." + INSTALL_AT, cmdBox(installCmd("uv tool install", "recommended")) + cmdBox(installCmd("pip install", "recommended")) + recheck("newmean")]; },
    gliner: function () { return ["Install GLiNER", "Optional, about 1 GB. It learns new names from your notes, " + ON_HOST + ". Run this, then restart Privacy Shield." + INSTALL_AT, cmdBox(installCmd("uv tool install", "recommended,gliner")) + recheck("gliner")]; },
    chat: function () { return ["Local AI model", "Reads sensitive files " + ON_HOST + ", and scans edits before you apply them.", endpointForm("chat")]; },
    vision: function () { return ["Local vision model", "Looks at images, screenshots, websites, and apps " + ON_HOST + ".", endpointForm("vision")]; },
    browser: function () { return ["Browser driver", "Opens websites in a browser " + ON_HOST + ". Privacy Shield looks for OpenCode Browse first, then for Playwright. If you have neither, run this, then check again." + RUN_ON_HOST, cmdBox(cap("browser_driver").install_command || "npm install -g playwright && playwright install chromium") + recheck("browser")]; },
    perm: function () {
      // From another computer, the question of macOS would open unseen on the screen of the host. So you get the steps, and no button.
      var d = cap("desktop_driver"), target = "**" + (d.grant_target_name || "Python") + "**";
      return ["Allow Desktop Control in macOS", REMOTE ? "Open System Settings \u2192 Privacy & Security on the host Mac (for example via Screen Sharing), turn on " + target + " under Screen Recording and Accessibility, then select **Check again** below." : "In System Settings \u203a Privacy & Security, turn on " + target + " for both, then select **Check again**.", '<div class="full steps">' + [["screen_recording", "Screen Recording"], ["accessibility", "Accessibility"]].map(function (p) {
        var waits = p[0] === "screen_recording" && U.perm;
        return "<div><span>" + p[1] + "</span>" + (waits ? lv("yellow", U.perm === "applying" ? APPLYING : "Restart needed", "", ' role="status"') : permission(p[0]) ? badge("live", "Allowed") : REMOTE ? badge("ask", "Permission needed") : '<button type="button" class="btn sm go"' + act("permit", p[0]) + (d.can_request_permission === false ? " disabled" : "") + ">Allow in macOS</button>") + "</div>";
      }).join("") + "</div>" + (U.perm === "restart" ? '<div class="full d" role="status">' + rich("Screen Recording is allowed \u2014 restart `privacy-kit serve` once to activate it.") + "</div>" : "") + recheck("perm")];
    },
    tee: function () {
      var id = teeId(), t = TEES[id], opts = [["tinfoil", "Tinfoil"], ["maple", "Maple"], ["custom_tee_proxy", "Custom proxy"]].concat(legacyTee() ? [["openrouter_tee", "OpenRouter", "ask"]] : []);
      return ["Private Cloud AI (TEE)", legacyTee() ? "OpenRouter can read the text before it reaches the enclave. Pick Tinfoil or Maple for sensitive files." : t.d, '<div class="full">' + seg("Private Cloud AI provider", "provider", id, opts, "sm") + (t.cmds.length ? '<div class="cmds gap">' + t.cmds.map(cmdBox).join("") + "</div>" : "") +
        (id === "custom_tee_proxy" ? '<form class="add-form gap" data-form="teeurl"><input class="line-in" type="text" name="q" value="' + escHtml(cfg("tee_proxy_url") || "") + '" placeholder="http://127.0.0.1:3301/v1" aria-label="Proxy address" autocomplete="off" spellcheck="false"><button type="submit" class="btn sm">Save</button></form>' : "") + errorOf("tee") + '</div>' + lv(tone(teeState()), teeState()[1], "", ' role="status"') +
        (legacyTee() ? "" : '<button type="button" class="btn-primary end"' + act("teecheck") + (U.busy.doctor || U.busy.probe ? " disabled" : "") + ">" + (U.busy.doctor || U.busy.probe ? "Checking\u2026" : "Check again") + "</button>")];
    }
  };
  function guideBox(id, key) {
    var g = GUIDES[id]();
    return '<div class="guide" role="group"' + (key ? ' data-guide="' + escHtml(key) + '"' : "") + ' aria-label="' + escHtml(g[0]) + '"><div><b>' + escHtml(g[0]) + '</b><div class="d">' + rich(g[1]) + "</div></div>" + (key ? '<button type="button" class="icon-btn"' + act("guide", key) + ' aria-label="Close this guide">' + ic("close") + "</button>" : "") + '<div class="guide-r">' + g[2] + "</div></div>";
  }
  function guide(id, where) { var key = id + "|" + where; return shown(key) ? guideBox(id, key) : ""; }
  function goBtn(id, where, text) { var key = id + "|" + where; return '<button type="button" class="btn sm go"' + act("guide", key) + ' aria-expanded="' + (U.guide === key) + '">' + escHtml(text) + "</button>"; }

  // ---- Masking: secrets are always blocked. Auto-mask holds the built-in rules and two optional, independent local detectors. ----
  var ONOFF = [["off", "Off", "off"], ["on", "On"]];
  function autoMask() { return cfg("mask_third_party_details") !== false; }
  function detOn(id) { return cfg(id === "newmean" ? "newmean_pii_enabled" : "gliner_auto_learn_enabled") === true; }
  function runs(id) { return autoMask() && ready(id) && detOn(id); }
  function finds() { return runs("newmean") || runs("gliner"); }
  function gliner() {
    var g = cap("gliner_learner"), busy = U.busy.gliner || g.status === "running", last = ago(g.last_run_at);
    var bits = !ready("gliner") ? ["~1 GB", "learns names from your notes"] : [num(g.learned_count) ? plural(g.learned_count, "name", "names") + " learned" : "learns names from your notes"];
    bits.push(g.scheduled ? "nightly local scan" : "local scan");
    return { text: bits.join(" \u00b7 "), last: last ? "Last run " + last : "", run: g.can_run_now === true || busy, busy: busy };
  }
  // What the gateway found: missing, installed, in use, or scanning now. With auto-mask off a detector does not run, so it is only installed.
  function detLive(id) {
    if (id === "gliner" && gliner().busy) return lv("yellow", "Scanning\u2026");
    return ready(id) ? lv("green", runs(id) ? "Active" : "Installed") : lv("orange", "Not installed");
  }
  function detRow(id, where) {
    var nm = id === "newmean", name = nm ? "newmean-pii" : "GLiNER", g = nm ? null : gliner();
    return '<div class="route static' + (runs(id) ? "" : " off") + '" data-item="' + id + '"><div class="route-s"><span class="tile">' + ic(nm ? "user" : "gliner") + '</span><div class="route-t"><b' + (nm ? ' class="m"' : "") + ">" + name + "</b>" + detLive(id) + (nm ? badge("main", "Recommended") : badge("off", "Optional")) + "<span>" + (nm ? "11 MB \u00b7 catches unlabeled names, companies &amp; places" : escHtml(g.text)) + "</span></div></div>" +
      (ready(id) ? seg(name, "det:" + id, detOn(id) ? "on" : "off", ONOFF, "sm") : goBtn(id, where, nm ? "Install 11 MB" : "Install ~1 GB")) +
      (g && ready(id) && g.run ? '<div class="full"><button type="button" class="btn sm"' + act("gliner") + (g.busy || !autoMask() ? " disabled" : "") + ">" + (g.busy ? "Learning names\u2026" : "Run now") + "</button>" + (g.last ? ' <span class="d">' + escHtml(g.last) + "</span>" : "") + errorOf("gliner") + "</div>" : "") + guide(id, where) + "</div>";
  }
  function detectors() {
    return '<div class="nest" role="group" aria-label="Extra local detectors"><div class="mini"><b>Extra local detectors</b><span>' + (autoMask() ? "Optional \u2014 boosts built-in rules " + ON_HOST + " to catch unlabeled people, companies, and places." : "Auto-mask is off, so extra local detectors are paused.") + '</span></div><div class="routes">' + detRow("newmean", "s1") + detRow("gliner", "s1") + "</div></div>";
  }
  function blocklist(ph) { return tokens(terms("custom_strip_terms"), "custom_strip_terms", ph, "Add to your personal blocklist"); }

  function stage1() {
    var kinds = !autoMask() ? ["Blocklist only", "Names, Companies, Emails, Phones, Places, Dates, Amounts"] :
      finds() ? ["Names, Companies, Emails, Phones, Places", "Dates, Amounts"] : ["Labeled names, Emails, Phones", "Other names, Companies, Places, Dates, Amounts"];
    return row({ ico: "lock", t: "Secrets", ctl: badge("good", "Always blocked", "lock"), full: '<div class="tags">' + tags(["Passwords", "API keys", "Encoded secrets", "IBANs", "National IDs", "Cards"], "") + "</div>" }) +
      row({ ico: "user", t: "Auto-mask names, companies & contacts", ctl: sw("Auto-mask names, companies and contacts", "mask_third_party_details", autoMask()), full: '<div class="tags">' + tags(["Masked: " + kinds[0]], "rev") + tags(["Plain: " + kinds[1]], "") + "</div>" + detectors() }) +
      row({ ico: "stop", t: "Personal blocklist", b: badge("off", plural(terms("custom_strip_terms").length, "entry", "entries")), d: "Always masked, even when auto-mask is off. Great for nicknames, clients, or project codenames.", full: '<div class="gap">' + blocklist("Add a nickname, client, or codename") + "</div>" });
  }

  // ---- Folders and the live file explorer ----
  var REASONS = Object.assign(Object.create(null), {
    blood_dosage: "Medical", clinical_terms: "Medical", iban: "Bank account", national_id: "National ID", payment_card: "Payment card", tax_finance: "Tax and finance", legal_hr: "Legal and HR",
    personal_note: "Personal diary", strict_folder: "Sensitive folder", explicit_strict_tag: "Tagged as sensitive", manual_sensitive: "Marked by you", sensitive_content: "Sensitive content"
  });
  function reasonText(code) { return REASONS[code] || REASONS.sensitive_content; }
  function privMode() { return cfg("private_files_mode") === "tee_or_zdr" ? "tee" : "local"; }
  function privReady() { return ready(privMode() === "tee" ? "tee" : "chat"); }
  function privName() { return privMode() === "tee" ? "Private Cloud AI" : "Local AI"; }
  function counts(m) { return { normal: num(m.tracked_files), private: num(m.strict_excluded_count), blocked: num(m.locked_secret_files_count) }; }
  function totalPrivate() { return folders.items.reduce(function (n, m) { return n + num(m.strict_excluded_count); }, 0); }
  function folderBy(id) { return folders.items.filter(function (m) { return m.project_id === id; })[0]; }

  // Background sync: the gateway counts the files, and the row of that folder shows the count. Nothing else on the page waits for it.
  function progress(m) { return obj(obj(m).sync_progress); }
  function syncing(m) { return progress(m).state === "syncing"; }
  function stopped(m) { return progress(m).state === "error"; }
  function syncDone(p) { return num(p.total_files) ? Math.min(100, num(p.percent)) : 0; }
  function syncText(p) {
    var total = num(p.total_files);
    return !total ? "Scanning folder\u2026" : (p.phase === "committing" ? "Finishing " : "Syncing ") + syncDone(p) + "% \u00b7 " + Math.min(num(p.processed_files), total).toLocaleString("en-US") + " / " + total.toLocaleString("en-US") + " files";
  }
  function syncLive(p) { var t = syncText(p).split(" \u00b7 "); return lv("yellow", t[0], t[1]); }
  function syncBar(m) {
    var p = progress(m), done = syncDone(p), counted = num(p.total_files) > 0;
    return '<div class="bar' + (counted ? " at" : "") + '" role="progressbar" aria-label="Sync of ' + escHtml(m.project_id) + '" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + done + '" aria-valuetext="' + escHtml(syncText(p)) + '"><i' + (counted ? ' style="width:' + done + '%"' : "") + "></i></div>";
  }
  function retry(id) { return '<button type="button" class="btn sm"' + act("resync", id) + (work[id] ? " disabled" : "") + ">Retry</button>"; }
  function syncError(m) {
    var code = progress(m).error_code;
    return '<div class="sync-e" role="status">' + ic("warn") + "<span>The sync stopped before it was done. Your own files did not change." + (typeof code === "string" && code ? " <code>" + escHtml(clip(code, 60)) + "</code>" : "") + "</span>" + retry(m.project_id) + "</div>";
  }
  function foundText(m) { return "**" + m.project_id + "**: " + plural(num(m.tracked_files), "file", "files") + " masked, " + plural(num(m.strict_excluded_count), "sensitive file", "sensitive files") + " found"; }

  // Your own choice for one exact file wins over a pattern, and a pattern wins over the scan.
  function markedAs(f) {
    if (terms("mirror_strict_additions").indexOf(f.path) >= 0) return "sensitive";
    if (terms("mirror_strict_allowlist").indexOf(f.path) >= 0) return "normal";
    return f.manual_sensitive ? "sensitive" : f.manual_normal ? "normal" : f.is_sensitive ? "sensitive" : "normal";
  }
  function fileRows(m, x) {
    var known = Object.create(null), rows = [];
    list(x.files).forEach(function (f) { if (f && typeof f.path === "string" && !known[f.path]) { known[f.path] = true; rows.push(f); } });
    // The gateway lists at most 200 files at a time, but it always knows every sensitive file.
    var why = obj(m.strict_reasons), q = (x.q || "").toLowerCase();
    list(m.strict_excluded_files).forEach(function (p) {
      if (typeof p !== "string" || known[p] || why[p] === "hard_secret" || why[p] === "hard_floor_secret_blocked" || (q && p.toLowerCase().indexOf(q) < 0)) return;
      rows.push({ path: p, is_sensitive: true, reason: has(why, p) ? why[p] : "" });
    });
    return rows.filter(function (f) { return x.show === "all" || (markedAs(f) === "sensitive") === (x.show === "private"); });
  }
  function explorer(m) {
    var x = files[m.project_id]; if (!x || !x.show) return "";
    var id = m.project_id;
    if (x.show === "blocked") return '<div class="explorer">' + note("", "lock", "Files with passwords, keys, and recovery codes are always blocked. No AI reads them, so they are not listed here.") + "</div>";
    var rows = fileRows(m, x), shown = rows.slice(0, 200);
    return '<div class="explorer" data-folder="' + escHtml(id) + '"><div class="ex-bar">' + seg("Show files", "show:" + id, x.show, [["private", "Sensitive"], ["normal", "Normal"], ["all", "All"]], "sm") + '<form data-form="find:' + escHtml(id) + '"><input class="line-in" type="search" name="q" maxlength="120" placeholder="Find a file" aria-label="Find a file in ' + escHtml(id) + '" autocomplete="off" spellcheck="false"><button type="submit" class="btn sm">Find</button></form></div>' +
      (x.state === "loading" && !rows.length ? '<div class="note">Reading the file list\u2026</div>' : x.state === "error" ? note("ask", "warn", x.error) : !rows.length ? '<div class="note">' + (x.q ? "No file matches." : "No files here.") + "</div>" :
        '<ul class="files">' + shown.map(function (f) {
          var to = markedAs(f);
          return "<li><span><code>" + escHtml(f.path) + "</code>" + (to === "sensitive" ? "<em>" + escHtml(reasonText(f.is_sensitive ? f.reason : "manual_sensitive")) + "</em>" : "") + "</span>" + seg("Handling of " + f.path, "file:" + id + "\n" + f.path, to, [["sensitive", "Sensitive"], ["normal", "Normal"]], "sm") + "</li>";
        }).join("") + "</ul>") + (rows.length >= 200 ? '<div class="d gap">Showing 200 files. Use Find to see others.</div>' : "") + '<div class="d gap">A change here applies to files with the same path in every folder, after a short sync.</div></div>';
  }
  function folderBlock(m) {
    var id = m.project_id, c = counts(m), x = files[id], show = x && x.show, w = work[id], live = syncing(m), off = w ? " disabled" : "", name = { normal: "Normal", private: "Sensitive", blocked: "Blocked" };
    var to = { normal: "masked copy", private: privReady() ? privName() : "", blocked: "never read by AI" };
    var state = live ? syncLive(progress(m)) : w === "sync" ? lv("yellow", "Syncing\u2026") : escHtml(m.last_sync_at ? "Synced " + ago(m.last_sync_at) : "Not synced yet");
    return '<div class="fold-c" data-key="f-' + escHtml(id) + '"><div class="fold-h">' + ic("folder") + '<button type="button" class="fold-n"' + act("explore", id + "\nall") + ' title="Show the files">' + escHtml(id) + "</button>" + (m.encrypted ? badge("good", "Encrypted", "lock") : "") + '<span class="end">' + state +
      // While a folder syncs, its row shows only the count. The buttons come back after that.
      (live || stopped(m) ? "" : '<button type="button" class="btn sm"' + act("resync", id) + off + ">Resync</button>") + (live ? "" : '<button type="button" class="icon-btn"' + act("unsync", id) + off + ' aria-label="Stop syncing ' + escHtml(id) + '" title="Stop syncing">' + ic("close") + "</button>") + "</span></div>" + (live ? syncBar(m) : stopped(m) ? syncError(m) : "") +
      // A folder that is new has no numbers yet.
      ((live || stopped(m)) && !m.last_sync_at ? "" : '<div class="cnts">' + ["normal", "private", "blocked"].map(function (k) {
        return '<button type="button" class="cnt ' + k + '" aria-expanded="' + (show === k) + '"' + act("explore", id + "\n" + k) + ">" + ic(k === "normal" ? "mirror" : k === "private" ? "filelock" : "lock") + '<span class="line">' + name[k] + " <b>" + c[k].toLocaleString("en-US") + "</b>" + (to[k] ? " \u00b7 " + to[k] : "") + "</span>" + ic("right", "ch") + "</button>";
      }).join("") + "</div>") + errorOf("folder:" + id) + explorer(m) + "</div>";
  }
  function addFolder(where) {
    if (U.adding !== where) return '<button type="button" class="btn-quiet"' + act("adding", where) + ">" + ic("plus") + "Add folder</button>";
    return '<form class="add-form" data-form="folder"><input class="line-in" type="text" name="q" autocomplete="off" spellcheck="false" placeholder="~/Projects/my-folder" aria-label="Folder path"' + (U.busy.onboard ? " disabled" : "") + '><button type="submit" class="btn-primary"' + (U.busy.onboard ? " disabled" : "") + ">" + (U.busy.onboard ? "Scanning\u2026" : "Add") + '</button><button type="button" class="icon-btn"' + act("adding", "") + ' aria-label="Cancel">' + ic("close") + "</button></form>";
  }
  function folderNote() {
    if (folders.state === "loading") return '<div class="fold-c note">Loading your folders\u2026</div>';
    if (folders.state === "off") return '<div class="fold-c">' + note("ask", "warn", "Folder sync is not set up in this Privacy Shield. Run `privacy-kit setup` once, then reload this page.") + "</div>";
    if (folders.state === "error") return '<div class="fold-c">' + note("ask", "warn", folders.error) + "</div>";
    return folders.items.length ? "" : '<div class="fold-c d">' + (LIVE || D.is_demo ? "No folders yet. Your AI sees no files until you add one." : "A shared copy does not show folders.") + "</div>";
  }
  var PRIV_BLOCKED = "Sensitive files stay blocked from cloud until you connect Private Cloud AI (TEE) or Local AI.";
  // Private Cloud AI comes first: it is strong enough for good answers, and it stays encrypted. The default is still Local AI until you choose.
  var TEE_COST = { tinfoil: " $0/mo, pay as you go.", maple: " Included in Maple Pro ($20/mo)." };
  function privList(where) {
    var mode = privMode(), off = held("private_files_mode") ? " disabled" : "";
    return '<div class="routes gap" role="radiogroup" aria-label="Sensitive file handling">' + [
      ["tee", "Private Cloud AI (TEE)", legacyTee() ? "OpenRouter can read the text first. Pick Tinfoil or Maple." : "Strong enough to keep full quality. " + (REMOTE ? "The host Mac" : "This Mac") + " encrypts sensitive files first, and only " + TEES[teeId()].box + " can read them." + lookup(TEE_COST, teeId(), ""), "tee"],
      ["local", "Local AI only", "Sensitive files stay strictly " + ON_HOST + ". Quality depends on your local model.", "chat"]
    ].map(function (r) {
      var on = mode === r[0];
      return '<div class="route' + (on ? " on" : "") + '"><button type="button" class="route-b" role="radio" aria-checked="' + on + '"' + act("priv:" + where, r[0]) + off + '><span class="radio"></span><span class="route-t"><b>' + r[1] + "</b>" + (r[0] === "tee" && !legacyTee() ? badge("main", "Recommended") : "") + "<span>" + escHtml(r[2]) + "</span></span></button>" + (r[0] === "tee" && ready("tee") ? teeOn(where) : pill(r[3], where)) + guide(r[3], where) + "</div>";
    }).join("") + "</div>" + (legacyTee() && mode === "tee" ? note("ask", "warn", "**Not verified E2EE.** OpenRouter only declares its enclave; " + THIS_MAC + " cannot check it. Pick Tinfoil or Maple.") : "");
  }
  function stage2() {
    return '<div class="row"><div><div class="ttl">' + ic("folder") + '<h3>Synced folders</h3></div><div class="d">Your AI works on a masked copy. Select a folder to see its files.</div></div>' + (U.adding === "dash" ? "" : addFolder("dash")) + (U.adding === "dash" ? '<div class="full">' + addFolder("dash") + "</div>" : "") + (U.modal ? "" : '<div class="full">' + errorOf("folder") + "</div>") + "</div>" +
      folderNote() + folders.items.map(folderBlock).join("") +
      row({ ico: "filelock", t: "Sensitive file handling", b: badge("main", plural(totalPrivate(), "sensitive file", "sensitive files")), d: privReady() ? "Health, tax, banking, and legal files never go to regular cloud AI, not even masked." : PRIV_BLOCKED, full: privList("s2") });
  }

  // ---- Safe Tools: six rows with the same shape. A row without `opts` has no switch, only a quiet tag. ----
  var TOOLS_WHY = "Inside the sandbox, your AI cannot use your regular internet or MCP tools\u2014those could leak your files or cookies. Pick which privacy-checked replacements to give it instead.";
  var TOOLS = [
    { k: "web", ico: "find", t: "Public Web Search", set: "web_search_policy_mode", opts: [["off", "Off", "off"], ["confirm_first", "Ask each time", "ask"], ["auto_minimize", "Auto"]], pills: [], needs: [], keeps: "web search" },
    { k: "image", ico: "image", t: "Image & Screenshot Reader", set: "enable_ocr_fallback", opts: ONOFF, pills: ["vision"], needs: [], keeps: "image reading" },
    { k: "docs", ico: "note", t: "Document & Archive Reader", pills: [], needs: [], keeps: "document reading" },
    { k: "sheets", ico: "table", t: "Safe Spreadsheets & Tables", set: "sandbox_prefer_deterministic_tables", opts: ONOFF, pills: [], needs: [], keeps: "spreadsheets" },
    { k: "browser", ico: "web", t: "Browser Control", set: "browser_interaction_mode", opts: [["off", "Off", "off"], ["read_only", "View only"], ["interactive_confirm", "Click, ask first", "ask"]], pills: ["browser", "eyes"], needs: ["browser", "vision"] },
    { k: "desktop", ico: "desk", t: "Desktop Control", set: "desktop_control_mode", opts: [["off", "Off", "off"], ["inspect", "View only"], ["interactive_confirm", "Use, ask first", "ask"]], pills: ["vision", "perm"], needs: ["perm", "vision"] }
  ];
  function toolNow(t) { return t.k === "docs" ? (cfg("lockdown") === true ? "off" : "on") : t.k === "image" ? (cfg(t.set) === true ? "on" : "off") : t.k === "sheets" ? (cfg(t.set) !== false ? "on" : "off") : cfg(t.set) || "off"; }
  function toolsOn() { return TOOLS.filter(function (t) { return toolNow(t) !== "off"; }); }
  function missing(t) { return toolNow(t) === "off" ? [] : t.needs.filter(function (n) { return !ready(n); }); }
  function toolText(t) {
    var now = toolNow(t);
    if (t.k === "web") return "Searches and reads public pages logged-out, with no cookies or accounts. " + (now === "off" ? "Now off." : now === "confirm_first" ? "You see each cleaned query and approve it first." : "Private details leave each query first, then the search runs.");
    // The switch is only for offline text recognition (OCR). The vision model has its own status and setup next to it.
    if (t.k === "image") return "Reads images and screenshots " + ON_HOST + ", before anything reaches cloud AI. " + (now === "on" ? ready("vision") ? "The vision model reads them, and offline text recognition (OCR) is the backup." : "Offline text recognition (OCR) works now. The vision model also understands pictures." : "Offline text recognition (OCR) is off. " + (ready("vision") ? "The vision model still reads images." : "Images are read only when the vision model runs."));
    if (t.k === "docs") return "Reads .pdf, .docx, .pptx, .odt, .odp, .rtf, and .eml files, and .zip and .tar.gz archives, " + ON_HOST + ". Private details are masked before cloud AI sees them. For scanned PDFs, it uses the vision model or OCR of the Image Reader.";
    if (t.k === "sheets") return "Runs SQL " + ON_HOST + " for CSV, TSV, Excel, ODS, and read-only SQLite tables. Cloud AI sees only column structure and synthetic sample rows.";
    if (t.k === "browser") return "Lets your local model view or click websites.";
    return "Lets your local model view or use the Mac apps you allow.";
  }
  var RULES = {
    browser: "Your folders disconnect while Browser Control runs, so websites cannot reach your files.",
    desktop: "Your folders disconnect while Desktop Control runs. Password managers, Terminal, and Finder stay blocked."
  };
  function stage3() {
    return '<p class="lead">' + escHtml(TOOLS_WHY) + "</p>" + (cfg("lockdown") === true ? note("ask", "lock", "Lock all prompts is on, so web, document, browser, and desktop tools stay off. You can change that in Advanced.") : "") + TOOLS.map(function (t) {
      var where = "s3-" + t.k, now = toolNow(t), opts = !t.opts ? null : now === "interactive_auto" ? t.opts.concat([["interactive_auto", "Automatic", "ask"]]) : t.opts;
      return '<div class="tool' + (now === "off" ? " off" : "") + '" data-tool="' + t.k + '"><span class="tool-i">' + ic(t.ico) + '</span><div><div class="tool-h"><h3>' + escHtml(t.t) + '</h3></div><div class="d">' + escHtml(toolText(t)) + "</div>" + (t.set ? errorOf(t.set) : "") + "</div>" + (opts ? seg(t.t, "set:" + t.set, now, opts) : now === "off" ? badge("off", "Off in Lockdown", "lock") : badge("good", "Always on", "lock")) +
        (t.pills.length ? '<div class="tool-x"><div class="tool-p">' + t.pills.map(function (p) { return pill(p, where); }).join("") + "</div>" + ["vision", "browser", "perm"].map(function (g) { return guide(g, where); }).join("") + (RULES[t.k] ? '<div class="rule">' + ic("shield") + "<span><b>Safety rule:</b> " + RULES[t.k] + "</span></div>" : "") + "</div>" : "") + "</div>";
    }).join("");
  }

  // ---- Agents, guard, review ----
  var MCP_JSON = '{"mcpServers":{"ai-privacy-kit":{"command":"privacy-kit","args":["mcp"]}}}';
  var AGENTS = {
    t3: { t: "T3 Code", d: "Connect once in T3 Code via Safe Tools MCP + Private Airlock", ico: "chat", cmds: ["privacy-kit mcp"] },
    term: { t: "Claude Code / Codex / OpenCode / Antigravity", d: "Connect via Safe Tools MCP + Masked Mirror sandbox", ico: "term", cmds: ["claude mcp add ai-privacy-kit -- privacy-kit mcp", "codex mcp add ai-privacy-kit -- privacy-kit mcp", MCP_JSON] }
  };
  // A thread in the log is the only proof that an agent works through the shield.
  function lastSeen() { return feed.threads.reduce(function (t, x) { return x.last_at && x.last_at > t ? x.last_at : t; }, ""); }
  function stage4() {
    var seen = lastSeen();
    return row({ ico: "term", t: "Connected agents", b: seen ? badge(/just now|min ago/.test(ago(seen)) ? "live" : "off", "Last active " + ago(seen)) : badge("ask", "No agent seen yet"), d: "Every agent works in the Full Sandbox. It sees only the masked copy and the Safe Tools.", full: '<div class="routes gap">' + ["t3", "term"].map(function (k) {
      var a = AGENTS[k];
      return '<div class="ag"><span class="tool-i">' + ic(a.ico) + "</span><div><h4>" + escHtml(a.t) + '</h4><div class="d">' + escHtml(a.d) + "</div></div>" + badge("good", "Full Sandbox", "shield") + '<div class="cmds">' + a.cmds.map(cmdBox).join("") + "</div></div>";
    }).join("") + "</div>" }) +
    row({ ico: "box", t: "Offline macOS sandbox", d: "Seatbelt, the sandbox built into macOS, closes off the internet and all your other files.", ctl: badge("good", "Always on", "lock") }) +
    row({ ico: "shield", t: "Final Outbound Guard", d: "The last local check before anything leaves " + THIS_MAC + ". It blocks any surviving secret, IBAN, national ID, or encoded token.", ctl: badge("good", "Always on", "lock") }) +
    '<div class="row" id="retention" role="group" aria-labelledby="ret-t"><div class="full"><div class="ttl">' + ic("cloud") + '<h3 id="ret-t" tabindex="-1">Cloud provider privacy</h3>' + retBadge() + retCheck() + '</div><div class="d">Stop AI providers from training on your chats. You do this once for each account.</div></div><div class="full">' + retList() + "</div></div>";
  }
  function scanOn() { return cfg("reconciler_review_mode") !== "off"; }
  function scanModel() { return ready("chat") ? "Instant local risk rules and `" + modelName("chat") + "` check each edit." : "Instant local risk rules work now. The model scan joins when Local AI runs."; }
  // Pending edits. The names, the diffs and the findings come from an AI or from your files, so each of them is plain, escaped text here.
  function isEdit(p) { return Boolean(p) && typeof p === "object" && typeof p.proposal_id === "string" && /^prop_[A-Za-z0-9_-]{1,64}$/.test(p.proposal_id); }
  function editBy(id) { return edits.items.filter(function (p) { return p.proposal_id === id; })[0]; }
  function editFiles(p) { return list(p.files).filter(function (f) { return f && typeof f === "object"; }); }
  function editDirs(p) { var ids = texts(p.project_ids); return ids.length ? ids : texts([p.project_id]); }
  function editOpen(p, i) { return has(edits.open, p.proposal_id) ? edits.open[p.proposal_id] : edits.items.length === 1 || edits.want === p.proposal_id || (edits.want === "*" && i === 0); }
  // A warning belongs to the version of the edit that was checked. The agent can stage a new version under the same name.
  function editSig(p) { return JSON.stringify([p.created_at, p.files]); }
  function waitingText(n) { return plural(n, "edit", "edits") + " waiting"; }
  function changed(add, del) { return '<span class="ed-n">+' + num(add).toLocaleString("en-US") + " / \u2212" + num(del).toLocaleString("en-US") + "</span>"; }
  var CONFLICTS = {
    real_file_modified_since_sync: "Your own file changed after the AI got its copy.", real_file_modified_since_staging: "Your own file changed after the AI made this edit.",
    real_file_deleted_since_sync: "Your own file was deleted after the AI got its copy.", real_file_deleted_since_staging: "Your own file was deleted after the AI made this edit.",
    real_file_created_since_staging: "You now have a file with this name.", unresolved_placeholders: "A stand-in could not be changed back to the real value.", strict_excluded_file: "This is a Sensitive file, so the edit stays blocked."
  };
  function risk(p) {
    if (!p.diff_risk || typeof p.diff_risk !== "object") return badge("off", "Not scanned");
    var r = p.diff_risk, flags = list(r.flags), high = r.risk_level === "high" || flags.some(function (f) { return obj(f).severity === "high"; });
    return high ? badge("ask", "High risk") : r.risk_level === "medium" || flags.length ? badge("part", "Medium risk") : badge("good", "Clean", "check");
  }
  // One list for the instant risk rules (`title`, `detail`) and for the local model (`summary`, `suggestion`).
  function findingList(items) {
    var rows = list(items).filter(function (f) { return f && typeof f === "object"; }).map(function (f) {
      var level = lookup({ high: ["orange", "High"], blocker: ["orange", "Blocker"], medium: ["yellow", "Medium"], warning: ["yellow", "Warning"] }, f.severity, ["idle", "Note"]);
      var at = f.path ? f.path + (num(f.line) ? ":" + num(f.line) : "") : "", more = f.detail || f.suggestion;
      return "<li>" + lv(level[0], level[1]) + " <b>" + rich(shownText(f.title || f.summary || f.code)) + "</b>" + (at ? " \u00b7 " + escHtml(shownText(at)) : "") + (more ? "<div>" + rich(shownText(more)) + "</div>" : "") + (f.snippet ? "<code>" + escHtml(shownText(f.snippet)) + "</code>" : "") + "</li>";
    });
    return rows.length ? '<ul class="ed-l">' + rows.join("") + "</ul>" : "";
  }
  function plainList(items) { var rows = texts(items); return rows.length ? '<ul class="ed-l">' + rows.map(function (t) { return "<li>" + escHtml(shownText(plain(t))) + "</li>"; }).join("") + "</ul>" : ""; }
  function fileList(title, items) { var rows = texts(items); return rows.length ? '<div class="d"><b>' + title + "</b> " + rows.map(function (f) { return "<code>" + escHtml(shownText(f)) + "</code>"; }).join(", ") + "</div>" : ""; }
  // Marks that turn the reading direction can make a line look different from what it is, so they show as their code.
  function shownText(s) { return String(s === undefined || s === null ? "" : s).replace(/[\u202a-\u202e\u2066-\u2069]/g, function (c) { return "<U+" + c.charCodeAt(0).toString(16).toUpperCase() + ">"; }); }
  function diffBox(f) {
    var text = typeof f.unified_diff === "string" ? f.unified_diff : "", hunk = false, seen = 0, all = num(f.added_lines) + num(f.removed_lines);
    if (!text) return '<div class="d gap">There is no text diff for this file.</div>';
    var lines = text.replace(/\n$/, "").split("\n").map(function (l) {
      var cls = "", c = l.charAt(0);
      if (/^@@/.test(l)) { hunk = true; cls = "hunk"; }
      else if (!hunk && /^(---|\+\+\+)/.test(l)) cls = "hunk";
      else if (c === "+" || c === "-") { seen += 1; cls = c === "+" ? "add" : "del"; }
      return "<span" + (cls ? ' class="' + cls + '"' : "") + ">" + (escHtml(shownText(l)) || " ") + "</span>";
    });
    return '<pre class="diff" tabindex="0" role="region" aria-label="Changes in ' + escHtml(f.relpath) + '">' + lines.join("") + "</pre>" + (seen < all ? note("ask", "warn", "This diff is cut off. It shows " + seen.toLocaleString("en-US") + " of " + plural(all, "changed line", "changed lines") + ", but **Apply** uses the full edit.") : "");
  }
  function fileBlock(f) {
    var why = typeof f.conflict_reason === "string" ? f.conflict_reason : "";
    return '<div class="ed-f"><div class="ed-fh"><code>' + escHtml(shownText(f.relpath)) + "</code>" + badge("main", lookup({ added: "Added", modified: "Modified", deleted: "Deleted" }, f.action, "Changed")) + changed(f.added_lines, f.removed_lines) + (f.has_conflict === true ? badge("ask", "Conflict") : "") + "</div>" +
      (f.has_conflict === true ? '<div class="d gap">' + escHtml(lookup(CONFLICTS, why, why || "This edit does not fit your own file.")) + "</div>" : "") + diffBox(f) + "</div>";
  }
  // What the local model said about an edit. Its short list and its findings can both be there.
  function reviewText(r) {
    r = obj(r);
    return (r.summary ? '<div class="d">' + escHtml(shownText(plain(r.summary))) + "</div>" : "") + (r.error ? '<div class="d">' + escHtml(shownText(r.error)) + "</div>" : "") + findingList(r.findings) + plainList(r.spotlight_bullets);
  }
  function reviewBox(p) {
    var r = obj(p.review_summary), said = reviewText(Object.assign({ spotlight_bullets: p.spotlight_bullets }, r));
    if (p.ai_reviewed === true) return '<div class="gap"><div class="ttl"><h4>Local AI review</h4>' + (r.verdict === "clean" ? badge("good", "Clean", "check") : r.verdict === "warnings" ? badge("part", "Warnings") : badge("ask", "Blocked")) + "</div>" + said + "</div>";
    return '<div class="d gap">' + rich(scanOn() ? "The local model has not reviewed this edit yet. **Apply** scans it first." : "The model scan is off. Only the instant risk rules checked this edit.") + "</div>" + said;
  }
  function blockBox(b) {
    var d = b.data, r = obj(d.review_result), byScan = d.blocked_by_review === true, strict = texts(d.strict_blocked_files).length > 0;
    var body = (byScan ? reviewText(r) + (r.not_ai_reviewed === true ? '<div class="d">The local model did not finish a review of this edit.</div>' : "") : "") +
      fileList("Not applied, because of a conflict:", d.conflict_files) + fileList("Sensitive, so always blocked:", d.strict_blocked_files) + fileList("Already applied:", texts(d.applied_files).concat(texts(d.deleted_files))) + plainList(d.warnings);
    return '<div class="ed-w" role="alert"><div class="ttl">' + badge("ask", byScan ? "The safety scan stopped this edit" : "This edit was not fully applied") + "</div>" + (body || '<div class="d">' + escHtml(shownText(b.text)) + "</div>") +
      '<div class="d">' + (byScan ? "<b>Apply anyway</b> ignores this warning. It also replaces your own file when there is a conflict." : "<b>Apply anyway</b> replaces your own version of the files with a conflict.") + (strict ? " Sensitive files stay blocked, also then." : "") + "</div></div>";
  }
  function editCard(p, i) {
    var id = p.proposal_id, files = editFiles(p), open = editOpen(p, i), job = edits.work[id], off = !LIVE || job ? " disabled" : "", block = edits.blocks[id];
    function total(key) { return files.reduce(function (n, f) { return n + num(f[key]); }, 0); }
    var head = '<div class="ed-h"><code>' + escHtml(id) + "</code>" + editDirs(p).map(function (d) { return badge("main", d); }).join("") + "<span>" + plural(files.length, "file", "files") + "</span>" + changed(total("added_lines"), total("removed_lines")) + (ago(p.created_at) ? "<span>" + escHtml(ago(p.created_at)) + "</span>" : "") + risk(p) +
      '<button type="button" class="btn-quiet sm"' + act("edit", id) + ' aria-expanded="' + open + '" aria-label="' + (open ? "Hide" : "Inspect") + " diff of " + escHtml(id) + '">' + (open ? "Hide diff" : "Inspect diff") + "</button></div>";
    if (!open) return '<div class="ed' + (edits.want === id ? " hit" : "") + '" data-key="ed-' + escHtml(id) + '">' + head + (job ? '<div class="ed-b"><div class="d gap" role="status">' + (job === "reject" ? "Discarding\u2026" : "Applying\u2026") + "</div></div>" : "") + "</div>";
    var flags = findingList(obj(p.diff_risk).flags);
    return '<div class="ed' + (edits.want === id ? " hit" : "") + '" data-key="ed-' + escHtml(id) + '">' + head + '<div class="ed-b">' + (flags ? '<div class="gap"><h4>Instant risk rules</h4>' + flags + "</div>" : "") + (block ? "" : reviewBox(p)) + files.map(fileBlock).join("") + (block ? blockBox(block) : "") + errorOf("edit:" + id) +
      '<div class="cmds gap"><button type="button" class="btn-agent"' + act("apply", id) + off + ">" + (job === "apply" ? "Scanning &amp; applying\u2026" : "Apply") + "</button>" + (block ? '<button type="button" class="btn"' + act("force", id) + off + ">" + (job === "force" ? "Applying\u2026" : "Apply anyway") + "</button>" : "") +
      '<button type="button" class="btn"' + act("discard", id) + off + ">" + (job === "reject" ? "Discarding\u2026" : "Discard") + "</button></div></div></div>";
  }
  function pendingEdits() {
    var n = edits.items.length, copy = !LIVE && !D.demo_lists, lost = edits.state === "ready" && /^prop_/.test(edits.want) && !editBy(edits.want);
    var status = n ? lv("yellow", n.toLocaleString("en-US") + " waiting") : edits.state === "loading" ? lv("yellow", "Loading") : edits.state === "error" ? lv("orange", "Not loaded") : lv("idle", copy ? "Not in this copy" : "None waiting");
    return '<div class="row" id="proposals" role="group" aria-labelledby="prop-t"><div class="full"><div class="ttl">' + ic("note") + '<h3 id="prop-t" tabindex="-1">Pending edits</h3>' + status + '<button type="button" class="btn-quiet sm"' + act("reload-edits") + (!LIVE || U.busy.edits ? " disabled" : "") + ">" + (U.busy.edits ? "Refreshing\u2026" : "Refresh") + "</button></div>" +
      '<div class="d">' + (copy ? "A shared copy does not show the edits that wait for you." : n ? "Read the changes, then apply or discard them. Your real files stay the same until then." : "When your AI prepares an edit, it waits here for you.") + "</div>" +
      (edits.done ? '<div class="banner" role="status"><span>' + escHtml(edits.done.text) + "</span>" + (edits.done.more.length ? '<div class="full">' + plainList(edits.done.more) + "</div>" : "") + "</div>" : "") +
      (edits.state === "error" ? '<div role="alert">' + note("ask", "warn", edits.error) + "</div>" : "") +
      (lost && !copy ? note("", "note", "`" + edits.want + "` does not wait here anymore. It was applied, discarded, or it expired.") : "") +
      edits.items.map(editCard).join("") + (!LIVE && n ? note("", "shield", "These are examples, so you cannot apply or discard them.") : "") + "</div></div>";
  }
  function stage5() {
    return row({ ico: "loop", t: "Review & Apply", ctl: cfg("sandbox_allow_edits") === false ? badge("off", "Paused: no edits") : badge("good", "Always on", "lock"), d: "Your AI edits a safe copy first. You approve before real files change\u2014edits are never auto-applied." }) +
      pendingEdits() +
      row({ ico: "check", cls: "stackable", t: "Safety scan before you apply", ctl: seg("Safety scan before you apply", "scan", scanOn() ? "on" : "off", [["off", "Off", "off"], ["on", "On (Recommended)"]]), full: '<div class="d">Before you approve edits, ' + THIS_MAC + ' automatically scans for hidden prompt injections\u2014such as secret grabs, unexpected uploads, or edits outside your request. Instant local risk rules always run, even if no local model is running.</div><div class="tool-p gap">' + pill("chat", "s5") + "</div>" + guide("chat", "s5") + (scanOn() ? "" : note("ask", "warn", "The model scan is off. Only the instant risk rules check your edits.")) });
  }

  // ---- Cloud provider privacy: one short checklist for each AI provider, in stage 4 and in the setup ----
  // The gateway sends the facts and the links. These are the short words for them. `todo` is the setting that only you can change, and `at` is its
  // place when the link cannot open it. `auto` is what Privacy Shield adds to each request, and `cli` is what the local check proves.
  // `hint` is one line under that setting. `more` is only for API keys and developer tools, so it is in Advanced: its first notes belong to the second
  // and later links. An unknown provider shows the steps from the gateway.
  var RET = {
    claude: { todo: 'Turn off "Help improve Claude"', more: ["Anthropic API account: look at Settings \u203a Privacy Controls. The API does not train on your data by default."] },
    openai: { todo: 'Turn off "Improve the model for everyone"', auto: "API log opt-out (`store: false`)", cli: "Local CLI prompt telemetry off", more: ["OpenAI API organization: keep data sharing off.", "More opt-outs for your account:"] },
    google: { todo: 'Turn off "Gemini Apps Activity" (or "Gemini History")', hint: "Workspace accounts may show this greyed out as Off \u2014 that means it is already off.", more: ["Gemini API and AI Studio: link paid billing, so your prompts are never used for training.", "Antigravity IDE: turn off Settings \u203a Account \u203a Enable Telemetry."] },
    openrouter: { todo: 'Turn on "Zero Data Retention endpoints only", and turn off both logging options', auto: "Zero-data-retention flag (`zdr: true`)", more: [] },
    cursor: { todo: 'Turn on "Privacy Mode"', more: ["You can also find it in the app: Cursor Settings \u203a Privacy. It stops training, and the model hosts keep nothing."] },
    grok: { todo: 'Turn off "Improve the model", personalization, and link sharing', at: "Profile \u203a Settings \u203a Data Controls", more: ["These settings are for the Grok app. An xAI API account has its own data settings."] }
  };
  function texts(x) { return list(x).filter(function (s) { return typeof s === "string" && s; }); }
  // Only the provider knows its account settings, so this tick is your own note. The check of the local tool is real.
  function retDone(p) { return LIVE ? terms("cloud_retention_checked_providers").indexOf(p.id) >= 0 : p.checked === true; }
  function retCli(p) { var c = obj(p.cli_check); return c.supported === true && c.status !== "not_installed" ? c : null; }
  function retOk(p) { var c = retCli(p); return retDone(p) && (!c || c.status === "verified"); }
  function retention() {
    var every = list(obj(C.cloud_retention).providers).filter(function (p) { return p && typeof p === "object" && typeof p.id === "string" && p.id; });
    var mine = every.filter(function (p) { return p.connected === true; });
    return { known: every.length > 0, mine: mine, others: every.filter(function (p) { return p.connected !== true; }), done: mine.filter(retOk).length };
  }
  function retReady() { var r = retention(); return r.known && r.done === r.mine.length; }
  function retBadge() { var r = retention(); return !r.mine.length ? "" : retReady() ? badge("good", "All set", "check") : badge("part", retLeft(r)); }
  // The same status in a few words, for the map. It is empty when no provider is connected.
  function retLeft(r) { return plural(r.mine.length - r.done, "setting left", "settings left"); }
  function retShort() { var r = retention(); return !r.mine.length ? "" : retReady() ? "all set" : retLeft(r); }
  // Saving, fixing and checking need the gateway, so these buttons are off in a preview.
  function retOff() { return !LIVE || U.busy.retcheck || U.busy.retfix ? " disabled" : ""; }
  function retCheck() { return retention().mine.length ? '<button type="button" class="btn-quiet sm"' + act("retcheck") + retOff() + ">" + (U.busy.retcheck ? "Checking\u2026" : "Recheck") + "</button>" : ""; }
  // The settings page of a provider: only https, always in a new tab.
  function webLink(url, text, cls) { return /^https:/.test(safeUrl(url)) ? link(url, text, cls) : ""; }
  // A step can name an address. The address becomes a short link, and all other text is escaped.
  function retStep(text) {
    var s = text.replace(/ -> /g, " \u203a "), re = /https:\/\/[^\s"'<>()]*[^\s"'<>().,;:!?]/g, out = "", at = 0, m;
    while ((m = re.exec(s))) { out += rich(s.slice(at, m.index)) + (webLink(m[0], m[0].replace(/^https:\/\//, "")) || escHtml(m[0])); at = m.index + m[0].length; }
    return out + rich(s.slice(at));
  }
  // A box that Privacy Shield ticks by itself. You cannot change it, so it is a picture and not a button.
  function autoBox(ok) { return '<span class="ck ' + (ok ? "auto" : "need") + '" role="img" aria-label="' + (ok ? "Checked" : "Not done yet") + '">' + (ok ? ic("check") : "") + "</span>"; }
  function retDot(text) { return '<span class="d">\u00a0\u00b7</span> <span class="d">' + escHtml(text) + "</span>"; }
  function autoRow(ok, text, how, end) { return "<li>" + autoBox(ok) + '<span class="ck-t">' + rich(text) + (how ? retDot(how) : "") + "</span>" + (end || "") + "</li>"; }
  function cliRow(p, k) {
    var c = retCli(p), text = k.cli || "Local CLI telemetry off"; if (!c) return "";
    if (c.status === "verified") return autoRow(true, text, "Auto-checked");
    if (c.status === "needs_fix" && c.can_auto_fix === true) return autoRow(false, text, "", '<button type="button" class="btn sm go"' + act("retfix", p.id) + ' title="Changes ' + escHtml(c.config_display || "the settings of this tool") + '"' + retOff() + ">" + (U.busy.retfix ? "Fixing\u2026" : "Fix") + "</button>");
    return "<li>" + autoBox(false) + '<span class="ck-t">' + escHtml(text) + '<span class="d hint">' + rich(c.summary || "Change this in the settings of the tool.") + "</span></span></li>";
  }
  function retSteps(p) {
    var rows = texts(p.steps).filter(function (s) { return !/^mark done/i.test(s); }).map(function (s) { return "<li>" + retStep(s) + "</li>"; });
    return rows.length ? '<details class="ret-d"><summary>' + ic("right", "ch") + 'Show the steps</summary><ul role="list">' + rows.join("") + "</ul></details>" : "";
  }
  function retChecks(p) {
    var k = lookup(RET, p.id, {}), sent = texts(p.proxy_auto_enforced);
    return '<ul class="cks" role="list">' + (k.auto && sent.length ? [k.auto] : sent).map(function (t) { return autoRow(true, t, "Automatic"); }).join("") + cliRow(p, k) +
      '<li><button type="button" class="ck-b" role="checkbox" aria-checked="' + retDone(p) + '"' + act("retdone", p.id) + (LIVE ? "" : " disabled") + '><span class="ck">' + ic("check") + "</span><span>" + escHtml(k.todo || "Turn off training and data sharing") + (k.at ? retDot(k.at) : "") + "</span></button>" + webLink(obj(list(p.links)[0]).url, "Open setting \u2197", "btn sm go") + (k.hint ? '<span class="d hint ck-n">' + escHtml(k.hint) + "</span>" : "") + "</li></ul>" + (k.todo ? "" : retSteps(p));
  }
  // A provider that is done is one line. Its checklist stays one click away.
  function retBlock(p) {
    var key = ' class="ret" data-key="ret-' + escHtml(p.id) + '"', name = "<h4>" + escHtml(p.name || p.id) + "</h4>";
    return retOk(p) ? "<details" + key + "><summary>" + autoBox(true) + name + '<span class="ok">All set</span><span class="ret-x">Details ' + ic("right", "ch") + "</span></summary>" + retChecks(p) + "</details>" : "<div" + key + ">" + name + retChecks(p) + "</div>";
  }
  function retList() {
    var r = retention();
    if (!LIVE && !D.is_demo) return note("", "lock", "A shared copy does not show which AI providers you use.");
    if (!r.known) return '<div class="ret-u">' + note("ask", "warn", "Privacy Shield could not look for your AI providers. Check again, or restart Privacy Shield.") + '<button type="button" class="btn sm"' + act("retcheck") + retOff() + ">" + (U.busy.retcheck ? "Checking\u2026" : "Check again") + "</button></div>" + errorOf("retention");
    return errorOf("retention") + (r.mine.length ? r.mine.map(retBlock).join("") : note("good", "check", "No cloud AI providers found " + ON_HOST + ". Nothing to do.")) +
      (r.others.length ? '<details class="ret-more" data-key="ret-more"><summary>Show ' + plural(r.others.length, "other provider", "other providers") + " " + ic("right", "ch") + "</summary>" + r.others.map(retBlock).join("") + "</details>" : "") +
      (r.mine.length ? note("", "shield", "Short-term abuse logs still apply; masking your details first stays important." + (LIVE ? "" : " This is an example, so you cannot change these boxes.")) : "");
  }

  // ---- The flow map ----
  var STAGES = [null,
    { short: "Masking", title: "Masking", info: "Stand-ins look like `PERSON_1`. Your real names come back " + ON_HOST + " when the answer returns." },
    { short: "Folders", title: "Folders & Sensitive Files", info: "Your AI works on a masked copy of each folder. Sensitive and blocked files are never in that copy." },
    { short: "Safe Tools", title: "Safe Tools", info: "Each tool runs " + ON_HOST + " or logged-out. Results are masked before cloud AI sees them." },
    { short: "Agents & Guard", title: "Agents & Final Guard", info: "Every agent works in the same offline sandbox. The Final Outbound Guard checks each request one last time." },
    { short: "Review & Apply", title: "Review & Apply", info: "Edits are made in the safe copy. Real names are restored only when you approve." }
  ];
  var BODY = [null, stage1, stage2, stage3, stage4, stage5];
  var EDGE_STAGE = { copy: 2, conn: 3, work: 4, ask: 4, reply: 4, cloud: 4, enclave: 4, ret: 5, home: 5 };
  function clip(s, n) { return s.length > n ? s.slice(0, n - 1) + "\u2026" : s; }
  // Where normal prompts go: masked to Frontier AI, or only to a private engine.
  function route() { return cfg("lockdown") === true || cfg("default_engine") === "local_only" ? "local" : cfg("default_engine") === "tee_or_zdr" ? "tee" : "off"; }
  function mapSvg() {
    function T(x, y, c, t, anchor) { return '<text x="' + x + '" y="' + y + '" class="' + c + '"' + (anchor ? ' text-anchor="' + anchor + '"' : "") + ">" + escHtml(t) + "</text>"; }
    function R(r, c, rx) { return '<rect class="' + c + '" x="' + r[0] + '" y="' + r[1] + '" width="' + r[2] + '" height="' + r[3] + '" rx="' + (rx || 8) + '"></rect>'; }
    function G(n, x, y, z, c) { return '<path class="g ' + (c || "") + '" d="' + ICONS[n] + '" transform="translate(' + x + " " + y + ") scale(" + z / 24 + ')"></path>'; }
    function L(x, y, t) { return Array.isArray(t) ? '<circle class="dg-' + t[0].charAt(0) + '" cx="' + (x + 3.5) + '" cy="' + (y - 4.2) + '" r="3.5"></circle>' + T(x + 12, y, "s", t[1]) : T(x, y, "s", t); }
    function N(n, r) { return '<circle class="nb" cx="' + (r[0] + 1) + '" cy="' + (r[1] + 1) + '" r="9.5"></circle>' + T(r[0] + 1, r[1] + 5.2, "n", String(n), "middle"); }
    function B(r, i, title, lines, n, c) { return R(r, "bx " + (c || "")) + G(i, r[0] + 9, r[1] + 10, 15, "m") + T(r[0] + 28, r[1] + 22, "h", title) + lines.map(function (t, k) { return L(r[0] + 12, r[1] + 41 + k * 16, t); }).join("") + (n ? N(n, r) : ""); }
    var now = U.spy;
    function spot(n, action, label, parts) { return '<g class="node' + (n === now ? " now" : "") + '" role="link" tabindex="0"' + action + ' aria-label="' + escHtml(label) + '">' + parts + "</g>"; }
    function node(n, label, parts) { return spot(n, act("stage", n), "Go to stage " + n + ", " + STAGES[n].short + ". " + label, parts); }
    function wire(k, d, t, b, both) {
      var hot = EDGE_STAGE[k] === now, m = "url(#mk-" + (hot ? "now" : "dim") + ")";
      return '<g class="wire' + (hot ? " now" : "") + '"><path class="ln" d="' + d + '" marker-end="' + m + '"' + (both ? ' marker-start="' + m + '"' : "") + "></path>" + (t ? T(t[0], t[1], "e", t[2], t[3]) : "") + (b ? '<circle class="nb" cx="' + b[0] + '" cy="' + b[1] + '" r="10"></circle>' + G(b[2], b[0] - 6.5, b[1] - 6.5, 13, "w") : "") + "</g>";
    }
    var on = folders.items.map(function (m) { return m.project_id; }), dirs = !on.length ? "no folders yet" : on.length > 2 ? on[0] + ", + " + (on.length - 1) + " more" : on.join(", ");
    var ok = privReady(), tee = privMode() === "tee" && ok, lane = route(), words = terms("custom_strip_terms").length, canEdit = cfg("sandbox_allow_edits") !== false, held5 = edits.items.length;
    var web = lookup({ off: "off", confirm_first: "ask each time", auto_minimize: "auto" }, toolNow(TOOLS[0]), "off");
    var where = !ok ? "Wait " + ON_HOST : tee ? "Private Cloud AI" : "Local AI only", masked = !autoMask() ? "names plain" : finds() ? "names masked" : "labeled names masked";
    function hand(i, name) { var m = missing(TOOLS[i])[0]; return toolNow(TOOLS[i]) === "off" ? name + ": off" : !m ? ["green", name + ": live"] : ["orange", name + (m === "perm" ? ": needs OK" : ": needs setup")]; }
    var moving = folders.items.filter(syncing)[0];
    var waiting = toolsOn().filter(function (t) { return missing(t).length; }).length, count = toolsOn().length;
    var cloud = lane === "off" ? retShort() : "", tall = cloud ? 66 : 54;  // The cloud box is higher when it has a second line.
    var P = [29, 128, 186, 42], small = [20, 598, 186, tall], right = [214, 598, 186, tall], wide = [20, 598, 380, tall], out = "", front = "", wires = "", head = "Secrets blocked \u00b7 " + masked + " \u00b7 " + words + " on list";
    if (lane === "local") out = B(tee ? right : wide, "cloud", tee ? "Regular cloud AI: off" : "Cloud AI: off", ["prompts stay " + ON_HOST], 0, "dim");
    else if (lane === "tee") out = B(wide, "tee", "Private Cloud AI (TEE)", [ready("tee") ? "all prompts, encrypted " + ON_HOST : legacyTee() ? "all prompts, not verified by " + THIS_MAC : "not checked yet"], 0);
    else front = spot(4, act("retention"), "Go to Cloud provider privacy in stage 4. Frontier (Masked) sees stand-ins only." + (cloud ? " Cloud privacy: " + cloud + "." : ""), B(tee ? right : wide, "cloud", "Frontier (Masked)", ["sees stand-ins only"].concat(!cloud ? [] : retReady() ? "cloud privacy: all set \u2713" : [["yellow", cloud]]), 0) + G("right", 376, 609, 13));
    if (tee && lane !== "tee") { out += B(small, "tee", "Private Cloud (TEE)", ["sensitive files, encrypted"].concat(cloud ? [["green", TEES[teeId()].name + " connected"]] : []), 0); wires += wire("enclave", "M190 544V595", [181, 575, "sensitive files", "end"], null, 1); }
    if (lane !== "local") wires += wire("cloud", "M300 544V595", [311, 575, lane === "tee" ? "masked" : "stand-ins only"], null, 1);
    return '<svg class="arch" viewBox="0 0 420 ' + (606 + tall) + '" role="group" aria-label="Privacy Shield flow with five stages"><defs>' + ["dim", "now"].map(function (k) { return '<marker id="mk-' + k + '" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path class="mk-' + k + '" d="M0 0L10 5L0 10z"></path></marker>'; }).join("") + "</defs>" +
      node(1, "Secrets always blocked, " + words + " on your blocklist", R([11, 11, 398, 508], "frame", 14) + G("shield", 26, 19, 18, "m") + T(50, 33, "h", "Privacy Shield \u00b7 " + ON_HOST) + R([24, 41, 34 + head.length * 6.15, 23], "tag", 11) + G("lock", 31, 45, 14, "m") + T(50, 57, "s", head) + N(1, [11, 11])) +
      node(2, dirs + ". Sensitive files: " + where, B([20, 74, 204, 104], "folder", "Your folders", [clip(dirs, moving ? 14 : 29)], 2) + (moving ? L(129, 115, ["yellow", syncText(progress(moving)).split(" \u00b7 ")[0]]) : "") + R(P, "sp", 10) + G(tee ? "tee" : ok ? "chip" : "lock", 38, 141, 16, "m") + T(61, 145, "s", "Sensitive files") + T(61, 162, "h", where)) +
      node(4, "Your AI agent in an offline sandbox, then the Final Outbound Guard",
        R([20, 306, 380, 110], "jail", 12) + G("box", 54, 313, 16, "b") + T(75, 326, "j", "Full Sandbox, offline") + T(236, 326, "x", "\u2715 internet") + B([30, 338, 196, 66], "term", "Your AI agent", ["works on a masked copy", cfg("sandbox_allow_subagents") !== false ? "subagents allowed" : "no subagents"], 0) + N(4, [20, 306]) +
        B([20, 456, 96, 56], "user", "You", ["your prompt"], 0) + B([164, 456, 236, 84], "gate", "Final Outbound Guard", ["last check " + ON_HOST, "blocks any surviving secret", "always on"], 0) + out) +
      node(3, count + " of " + TOOLS.length + " on", B([238, 74, 162, 104], "plug", "Safe Tools", [], 3) + T(390, 96, "s", waiting ? count - waiting + " ready" : count + " on", "end") + TOOLS.map(function (t, i) { return G(t.ico, 250 + i * 24, 103, 18, toolNow(t) === "off" || missing(t).length ? "o" : "m"); }).join("") + T(250, 139, "s", "Web: " + web) + L(250, 154, hand(4, "Browser")) + L(250, 169, hand(5, "Desktop")) + B([236, 338, 154, 66], "plug", "Tool results", ["local or logged-out,", "then masked"], 0)) +
      node(5, "Safety scan " + (scanOn() ? "on" : "off") + (held5 ? ". " + waitingText(held5) : ""), B([20, 208, 170, 70], "loop", "Review & Apply", [held5 ? "" : canEdit ? "you approve first" : "read-only mode", canEdit ? "safety scan: " + (scanOn() ? "On" : "Off") : held5 ? "read-only mode" : "no edits"], 5)) +
      (held5 ? spot(5, act("proposals"), "Go to pending edits in stage 5. " + waitingText(held5), R([27, 237, 156, 17], "pend", 5) + L(32, 249, ["yellow", waitingText(held5)])) : "") + front +
      T(20, 539, "s", "Outside " + THIS_MAC) +
      wire("copy", "M208 178V335", [224, 232, "masked copy"], [208, 228, "shield"]) + wire("conn", "M350 178V335", [334, 264, "masked", "end"], [350, 260, "shield"]) +
      (canEdit ? wire("ret", "M46 338V281", [55, 297, "edits"]) + wire("home", "M46 208V181", [55, 198, "real names back"]) : "") +
      wire("ask", "M116 476H161", [138, 448, "prompt", "middle"], [137, 476, "shield"]) + wire("reply", "M164 503H119", null, [144, 503, "loop"]) +
      wire("work", "M300 453V407", [311, 440, "masked work"], null, 1) + wires + "</svg>";
  }
  // Each tab has two parts: `...Rail` is the sticky left column, the view itself is the right column.
  function configRail() {
    var t = today(), h = health("chat");
    return '<figure class="loop" aria-label="Flow map">' + mapSvg() +
      '<div class="status-strip">' + lv(tone(h), "Local AI: " + h[1].toLowerCase()) + '<span>Today: ' + t.items.toLocaleString("en-US") + " masked, " + t.blocked + ' blocked</span></div></figure>';
  }
  function config() {
    return '<div class="stage-bar"><nav class="stage-nav" id="stage-nav" aria-label="Go to stage">' + [1, 2, 3, 4, 5].map(function (n) {
        return '<a href="#stage-' + n + '"' + act("stage", n) + (U.spy === n ? ' aria-current="true"' : "") + '><span class="num">' + n + "</span> " + escHtml(STAGES[n].short) + "</a>";
      }).join("") + "</nav></div>" +
      [1, 2, 3, 4, 5].map(function (n) {
        return '<section class="stage" data-stage="' + n + '" id="stage-' + n + '" aria-labelledby="stage-t-' + n + '"><div class="stage-head"><span class="num' + (U.spy === n ? " now" : "") + '" aria-hidden="true">' + n + '</span><h2 id="stage-t-' + n + '" tabindex="-1">' + escHtml(STAGES[n].title) + "</h2>" + info("s" + n, STAGES[n].short, STAGES[n].info) + '</div><div class="stage-body">' + BODY[n]() + "</div></section>";
      }).join("");
  }

  // ---- Setup modal: five steps. Left is what you do, right is what it protects. ----
  function sample() {
    return [["t", "Ask "], ["n", "Jordan Vale", "PERSON_1"], ["t", " at "], ["n", "Harbor Clinic", "ORG_1"], ["t", " to rotate key "], ["k", "sk-demo-7f3a"], ["t", "."]].map(function (p) {
      if (p[0] === "t") return [p[1], p[1]];
      if (p[0] === "k") return ['<span class="hl">' + p[1] + "</span>", '<span class="tok gone">blocked</span>'];
      var hit = finds() || terms("custom_strip_terms").some(function (w) { return w.toLowerCase() === p[1].toLowerCase(); });
      return ['<span class="hl">' + p[1] + "</span>", hit ? '<span class="tok">' + p[2] + "</span>" : '<span class="leak">' + p[1] + "</span>"];
    });
  }
  function recommended() { return cfg("web_search_policy_mode") !== "off" && cfg("sandbox_prefer_deterministic_tables") !== false && toolNow(TOOLS[4]) !== "off" && toolNow(TOOLS[5]) !== "off"; }
  function toolGaps() { return ["browser", "vision", "perm"].filter(function (g) { return !ready(g); }); }
  function stepsDone() { return [finds(), folders.items.length > 0 && privReady(), U.skip || (recommended() && !toolGaps().length), scanOn(), Boolean(lastSeen()) && retReady()]; }
  // "Skip for now" lets you go on, but it is not the same as set up.
  function skipped() { return U.skip && !(recommended() && !toolGaps().length); }
  function setupSummary() {
    var done = stepsDone(), all = done.length, left = done.filter(function (d) { return !d; }).length, skip = skipped() ? 1 : 0, ok = all - left - skip;
    if (ok === all) return badge("good", "All " + all + " steps set up", "check");
    if (left === all) return badge("main", all + " quick steps");
    return badge(left ? "part" : "good", ok + " of " + all + " set up" + (skip ? " \u00b7 1 skipped" : "") + (left ? " \u00b7 " + left + " left to finish" : ""), left ? "" : "check");
  }
  function setupRows() {
    var done = stepsDone(), next = done.indexOf(false), arrow = '<span class="ar">\u2192</span>';
    function hop(icon, text, cls) { return "<span" + (cls ? ' class="' + cls + '"' : "") + ">" + ic(icon) + escHtml(text) + "</span>"; }
    // One pill for each step. Any detail next to it is plain text, so it never competes with the pill.
    function step(n, title, detail, left, pay, body, live, proof) {
      var ok = done[n - 1], skip = n === 3 && skipped(), pill = skip ? badge("off", "Skipped") : ok ? badge("good", "Set up", "check") : badge("main", next === n - 1 ? "Do this next" : "Left to do");
      return '<section class="sr' + (ok ? " done" : "") + (next === n - 1 ? " next" : "") + '" data-step="' + n + '" aria-labelledby="sr-' + n + '"><div class="sr-l"><div class="sr-h"><span class="num" aria-hidden="true">' + (ok && !skip ? ic("check") : n) + '</span><h3 id="sr-' + n + '">' + title + "</h3>" + pill + (detail ? '<span class="d">' + escHtml(detail) + "</span>" : "") + "</div>" + left + '</div><div class="sr-r"><h3>' + pay + "</h3><p>" + rich(body) + "</p>" + (live ? '<p class="live ' + live[0] + '">' + rich(live[1]) + "</p>" : "") + '<div class="proof">' + proof + "</div></div></section>";
    }
    var ex = sample(), tee = privMode() === "tee", ok = privReady(), soft = !autoMask() ? "and entries on your blocklist" : finds() ? "emails, and names" : "emails, and clearly labeled names";
    var one = !ready("newmean") ? '<div class="do"><button type="button" class="' + (finds() ? "btn" : "btn-primary cta") + '"' + act("guide", "newmean|setup") + ' aria-expanded="' + (U.guide === "newmean|setup") + '">Install newmean-pii (11 MB)</button><span class="d">Recommended extra local detector. Catches unlabeled names, companies, and places.</span></div>' + guide("newmean", "setup") :
      runs("newmean") ? '<div class="do"><b>newmean-pii</b>' + detLive("newmean") + '<button type="button" class="link-btn"' + act("det:newmean", "off") + ">Turn off</button></div>" : '<div class="do"><button type="button" class="btn-primary cta"' + act("det:newmean", "on") + '>Turn on newmean-pii</button><span class="d">' + (autoMask() ? "Installed extra local detector. Catches unlabeled names, companies, and places." : "Installed. This also turns on auto-mask.") + "</span></div>";
    // Folders that sync or need you come first, so the short list never hides them.
    var dirs = folders.items.filter(function (m) { return syncing(m) || stopped(m); }), rest = folders.items.filter(function (m) { return dirs.indexOf(m) < 0; });
    var found = folders.items.length ? '<ul class="dirs">' + dirs.concat(rest).slice(0, 6).map(function (m) {
      var c = counts(m), live = syncing(m), bad = stopped(m);
      return '<li data-key="d-' + escHtml(m.project_id) + '">' + ic(live ? "loop" : bad ? "warn" : "check", bad ? "ask" : "") + "<b>" + escHtml(m.project_id) + "</b>" +
        (bad ? syncError(m) : '<span class="d' + (live ? " sync" : "") + '">' + (live ? syncLive(progress(m)) : work[m.project_id] ? "Syncing\u2026" : plural(c.normal, "file", "files") + " masked \u00b7 Sensitive " + c.private.toLocaleString("en-US") + (ok ? " \u00b7 " + privName() : "")) + "</span>" + (live ? syncBar(m) : "")) + errorOf("folder:" + m.project_id) + "</li>";
    }).join("") + (folders.items.length > 6 ? '<li><span class="d">and ' + (folders.items.length - 6) + " more</span></li>" : "") + "</ul>" + (dirs.some(syncing) ? '<div class="d">This runs in the background. You can go on with the next step.</div>' : "") : "";
    var two = found + (folders.state === "off" ? folderNote() : folders.items.length && U.adding !== "modal" ? addFolder("modal") : '<form class="add-form" data-form="folder"><input class="line-in" type="text" name="q" autocomplete="off" spellcheck="false" placeholder="~/Projects/my-folder" aria-label="Folder path"' + (U.busy.onboard ? " disabled" : "") + '><button type="submit" class="btn-primary"' + (U.busy.onboard ? " disabled" : "") + ">" + (U.busy.onboard ? "Scanning\u2026" : "Add folder") + "</button></form>") + errorOf("folder") +
      '<div class="mini"><b>Sensitive file handling</b><span>Health, tax, banking, and legal files are found for you.</span></div>' + privList("setup");
    var gaps = toolGaps(), on = toolsOn(), clicks = cfg("browser_interaction_mode") === "interactive_confirm" || cfg("desktop_control_mode") === "interactive_confirm", hands = toolNow(TOOLS[4]) !== "off" || toolNow(TOOLS[5]) !== "off";
    var keeps = on.filter(function (t) { return t.keeps; }).map(function (t) { return t.keeps; }).concat(hands ? [clicks ? "local viewing and clicking" : "local viewing"] : []);
    var three = '<p class="lead">The sandbox cuts off your regular internet and MCP tools, so they cannot leak your files. These six safe replacements take their place:</p><ul class="tl">' + [["find", "Web search, logged-out"], ["image", "Images, read " + ON_HOST], ["note", "Documents & archives, masked locally"], ["table", "Spreadsheets, local SQL"], ["web", "Websites, view only"], ["desk", "Mac apps, view only"]].map(function (t) { return "<li>" + ic(t[0]) + "<span>" + escHtml(t[1]) + "</span></li>"; }).join("") + "</ul>" +
      (recommended() ? '<div class="do"><b>Recommended Safe Tools are on</b>' + (gaps.length && !U.tools ? '<button type="button" class="btn-primary cta"' + act("safetools") + ">Finish local setup (" + gaps.length + ")</button>" : "") + "</div>" : '<div class="do"><button type="button" class="btn-primary cta"' + act("safetools") + (cfg("lockdown") === true ? " disabled" : "") + ">Set up recommended Safe Tools (download local models)</button>" + (U.skip ? "" : '<button type="button" class="btn-quiet"' + act("skiptools") + ">Skip for now</button>") + "</div>") +
      (U.tools ? gaps.length ? gaps.map(function (g) { return guideBox(g); }).join("") : note("good", "check", "All local parts are ready.") : "");
    var four = '<div class="do">' + (scanOn() ? "<b>On, automatic</b>" : badge("off", "Model scan off") + '<button type="button" class="btn-primary cta"' + act("scan", "on") + ">Turn on</button>") + '</div><div class="d">' + rich(tee ? "Nothing to choose here. Instant local risk rules always run. The model scan uses only Local AI " + ON_HOST + ", so your edits never go to the enclave." : "Nothing to choose here. It uses the Local AI from Step 2, and instant local risk rules always run.") + "</div>";
    var a = AGENTS[U.agent], five = seg("Connect your agent", "agent", U.agent, [["t3", "T3 Code"], ["term", "Terminal / MCP agents"]], "sm") + '<div class="d gap">' + (U.agent === "t3" ? "Add this command once as an MCP server in T3 Code. The Private Airlock then masks what your agent reads and sends." : "Run the line for your agent. For OpenCode or Antigravity, add the last one to the MCP settings." + RUN_ON_HOST) + '</div><div class="cmds gap">' + a.cmds.map(cmdBox).join("") + "</div>" +
      '<div class="mini ret-m"><b>Cloud provider privacy</b><span>Once for each AI account.</span>' + retBadge() + retCheck() + "</div>" + retList();
    return step(1, "Smart Name Masking", "", '<div class="mini"><b>Auto-mask names, companies &amp; contacts</b><span>' + (autoMask() ? "On" : "Off") + "</span></div>" + one + '<div class="mini"><b>Personal blocklist</b><span>Optional. Always masked, everywhere.</span></div>' + blocklist("Add a name, client, or codename"),
      "Full-strength AI, without your real details", "Your agent keeps its full strength. Passwords, API keys, IBANs, " + soft + " are blocked or swapped for safe stand-ins before anything leaves " + THIS_MAC + ".",
      finds() ? ["", "Names are found " + ON_HOST + ", also without a label."] : ["ask", autoMask() ? "Auto-mask is on with built-in rules. An extra local detector also catches unlabeled names, companies, and places." : "Auto-mask is off, so only secrets and your blocklist are masked."],
      '<dl class="ex"><dt>You write</dt><dd>' + ex.map(function (p) { return p[0]; }).join("") + "</dd><dt>Cloud AI sees</dt><dd>" + ex.map(function (p) { return p[1]; }).join("") + "</dd></dl>") +
    step(2, "Folders &amp; Sensitive File Handling", folders.items.length ? "Sensitive " + totalPrivate().toLocaleString("en-US") : "", two,
      "Sensitive files never reach regular cloud AI", "Health, tax, banking, and legal files never go to regular cloud AI\u2014not even masked. " + (tee && ok ? "**" + (REMOTE ? "The host Mac" : "This Mac") + " encrypts them first, and only " + TEES[teeId()].box + " can read them.**" : ok ? "**Local AI reads them " + ON_HOST + ".**" : "Use Private Cloud AI for full-quality answers from a verified enclave, or keep them " + ON_HOST + " with Local AI."),
      ok ? null : ["ask", legacyTee() && tee ? "OpenRouter is not verified by " + THIS_MAC + ". Pick Tinfoil or Maple." : PRIV_BLOCKED],
      '<div class="hop">' + hop("note", "tax.md") + arrow + (!ok ? hop("lock", "Waits " + ON_HOST) : tee ? hop("lock", "Encrypted") + arrow + hop("tee", TEES[teeId()].box.replace(/^an? /, "")) : hop("chip", "Local AI " + ON_HOST)) + hop("close", "Never regular cloud AI", "no") + "</div>") +
    step(3, "Safe Tools", "", three,
      "Useful tools, no way into your files", keeps.length ? "Your AI keeps " + listing(keeps) + ". No website, cookie, or third-party MCP gets access to your real folders." : "All Safe Tools are off. Your AI works only with your prompts and the masked copy of your folders.",
      hands && gaps.length ? ["ask", "Browser and desktop viewing start after the local setup."] : null,
      '<div class="hop">' + (hands ? hop("web", "Browser or desktop in use") + arrow + hop("lock", "Folders disconnect") : hop("find", "Public pages only") + arrow + hop("lock", "No cookies, no accounts")) + "</div>") +
    step(4, "Safety Checks", "", four,
      "You approve before real files change", "Your AI edits a safe copy first. " + (scanOn() ? "Before you approve, " + THIS_MAC + " automatically scans for hidden prompt injections\u2014like secret grabs, unexpected uploads, or edits outside your request." : "Instant local risk rules still check each edit before you approve it."),
      scanOn() ? ["", scanModel()] : ["ask", "The model scan is off. Hidden prompt injections are harder to spot."],
      '<div class="hop">' + hop("check", "No secret grabs") + hop("check", "No surprise uploads") + hop("check", "Only what you asked for") + "</div>") +
    step(5, "Connect your agent", lastSeen() ? "Last active " + ago(lastSeen()) : "", five,
      "One offline sandbox for every agent", "Your agent works on the masked copy, with no regular internet and no way to your other files. The Final Outbound Guard checks each request one last time. With cloud provider privacy, AI providers also do not train on your chats, and they keep them for less time.", null,
      '<div class="hop">' + hop("term", "Your agent") + arrow + hop("box", "Full Sandbox") + arrow + hop("shield", "Final Outbound Guard") + "</div>");
  }

  // ---- Activity: what was protected, per thread ----
  var KINDS = Object.assign(Object.create(null), { SECRET: ["secret", "secrets"], IBAN: ["IBAN", "IBANs"], NATIONAL_ID: ["national ID", "national IDs"], CARD: ["card number", "card numbers"], LOCAL_PATH: ["local path", "local paths"], CUSTOM_REDACTED: ["blocklist entry", "blocklist entries"], PERSON: ["name", "names"], ORG: ["company", "companies"], EMAIL: ["email", "emails"], PHONE: ["phone number", "phone numbers"], LOC: ["place", "places"], DATE: ["date", "dates"], AMOUNT: ["amount", "amounts"] });
  var TOOL_NAMES = Object.assign(Object.create(null), { read_image: "Image read " + ON_HOST, analyze_table: "Table calculated " + ON_HOST, search_comms: "Messages searched " + ON_HOST, web_search: "Web search cleaned first", web_browse: "Website viewed locally", desktop_act: "App viewed locally", spawn_subagent: "Helper ran in the sandbox", sandbox_exec: "Code ran in the sandbox" });
  var APPS = Object.assign(Object.create(null), { sandbox: "Sandbox", vault_airlock: "Private Airlock", private_connector: "Safe Tools", connector: "Safe Tools", safe_tool: "Safe Tools", schema_sql: "Safe Spreadsheets", private_ops: REMOTE ? "On the host Mac" : "On this Mac", ops: REMOTE ? "On the host Mac" : "On this Mac" });
  function sum(map) { return Object.keys(obj(map)).reduce(function (n, k) { return n + num(map[k]); }, 0); }
  function kinds(map) {
    var keys = Object.keys(obj(map)).filter(function (k) { return num(map[k]); }).sort(function (a, b) { return num(map[b]) - num(map[a]); }), top = keys.slice(0, 3).map(function (k) { var w = KINDS[k] || ["other detail", "other details"]; return plural(num(map[k]), w[0], w[1]); });
    var more = keys.slice(3).reduce(function (n, k) { return n + num(map[k]); }, 0);
    return listing(more ? top.concat(plural(more, "other", "others")) : top);
  }
  // Without the gateway log, each event in this page counts as its own thread.
  function fromPage() {
    var shields = list(D.shield_events).map(function (e) {
      var perm = {}, rev = {}; list(e.hidden_items).forEach(function (i) { if (!i || typeof i !== "object") return; var m = i.action === "stripped" ? perm : rev; m[i.label] = num(m[i.label]) + 1; });
      return { thread_key: e.event_id, label: e.summary, last_at: e.timestamp, permanently_removed: perm, reversibly_masked: rev, kept_local_turns: num(e.bytes_outbound) ? 0 : 1, products: [e.product], images_processed_local: e.images_processed_local, tool_calls: list(e.tool_calls), hidden: list(e.hidden_items), thread_url: e.thread_url };
    });
    return shields.concat(list(obj(D.analytics).recent_events).map(function (e) {
      return { thread_key: e.trace_id, label: e.summary, last_at: e.timestamp, permanently_removed: e.permanently_removed, reversibly_masked: e.reversibly_masked, kept_local_turns: e.verdict === "kept_local" || e.verdict === "schema_sql" ? 1 : 0, blocked_turns: e.verdict === "blocked" ? 1 : 0, products: [e.product], images_processed_local: e.images_processed_local, table_rows_kept_local: e.table_rows_kept_local, private_messages_filtered: e.private_messages_filtered, tool_calls: [] };
    })).sort(function (a, b) { return String(b.last_at).localeCompare(String(a.last_at)); });
  }
  function threads() { return feed.threads.length || LIVE && feed.state === "ready" ? feed.threads : fromPage(); }
  // Work that a tool did on this Mac. The log can count an image twice: as a total and as a tool call.
  function localWork(calls, images) {
    function n(names) { return calls.filter(function (c) { return !c.blocked && names.indexOf(c.tool_name) >= 0; }).length; }
    return n(["analyze_table", "search_comms"]) + Math.max(num(images), n(["read_image"]));
  }
  function outcome(t) {
    var perm = sum(t.permanently_removed), rev = sum(t.reversibly_masked), calls = list(t.tool_calls), outs = [], bad = num(t.blocked_turns) + calls.filter(function (c) { return c.blocked; }).length;
    if (perm) outs.push(["lock", kinds(t.permanently_removed) + " blocked"]);
    if (rev) outs.push(["user", kinds(t.reversibly_masked) + " masked"]);
    if (num(t.blocked_turns)) outs.push(["stop", plural(num(t.blocked_turns), "request", "requests") + " stopped " + ON_HOST, 1]);
    if (num(t.kept_local_turns)) outs.push(["chip", plural(num(t.kept_local_turns), "answer", "answers") + " made " + ON_HOST]);
    if (num(t.images_processed_local)) outs.push(["image", plural(num(t.images_processed_local), "image", "images") + " read " + ON_HOST]);
    if (num(t.table_rows_kept_local)) outs.push(["table", plural(num(t.table_rows_kept_local), "table row", "table rows") + " kept " + ON_HOST]);
    if (num(t.private_messages_filtered)) outs.push(["chat", plural(num(t.private_messages_filtered), "private message", "private messages") + " left out"]);
    var seen = Object.create(null);
    calls.forEach(function (c) { var name = String(c.tool_name || ""), text = c.blocked ? "Blocked: " + (plain(c.kept_local_summary) || name) : TOOL_NAMES[name]; if (text && !seen[text]) { seen[text] = true; outs.push([c.blocked ? "stop" : "plug", text, c.blocked]); } });
    return { outs: outs, items: perm + rev, blocked: bad, local: num(t.kept_local_turns) + localWork(calls, t.images_processed_local), kind: bad ? "blocked" : num(t.kept_local_turns) && !num(t.sent_turns) ? "local" : perm + rev ? "masked" : "checked" };
  }
  function dayKey(iso) { var d = when(iso); return d ? d.toDateString() : ""; }
  // A preview has fixed example dates, so its newest day counts as today.
  function todayKey() { var rows = LIVE ? [] : threads(); return LIVE ? new Date().toDateString() : rows.length ? dayKey(rows[0].last_at) : ""; }
  function today() {
    var key = todayKey(), t = { threads: 0, items: 0, local: 0, blocked: 0 };
    threads().forEach(function (x) {
      if (dayKey(x.last_at) !== key) return;
      var evs = list(x.events), o = outcome(x);
      t.threads += 1;
      if (!evs.length) { t.items += o.items; t.local += o.local; t.blocked += o.blocked; return; }
      var images = 0, calls = list(x.tool_calls).filter(function (c) { return dayKey(c.timestamp) === key; });
      evs.forEach(function (e) {
        if (dayKey(e.timestamp) !== key) return;
        t.items += num(e.items_protected); images += num(e.images_processed_local); t.local += e.verdict === "kept_local" || e.verdict === "schema_sql" ? 1 : 0; t.blocked += e.verdict === "blocked" ? 1 : 0;
      });
      t.local += localWork(calls, images); t.blocked += calls.filter(function (c) { return c.blocked; }).length;
    });
    return t;
  }
  function hiddenOf(t) {
    var items = list(t.hidden), seen = Object.create(null);
    list(t.events).forEach(function (e) { items = items.concat(list(e.hidden_items)); });
    return items.filter(function (i) { if (!i || typeof i !== "object") return false; var k = i.label + "|" + i.placeholder; if (seen[k]) return false; seen[k] = true; return true; }).slice(0, 30);
  }
  function threadLink(t) { return [t.thread_url, t.url].concat(list(t.events).map(function (e) { return e.thread_url; })).map(safeUrl).filter(Boolean)[0] || ""; }
  function activityRail() {
    var t = today();
    function stat(n, text, cls) { return '<span class="' + (n ? cls : "none") + '"><b>' + n.toLocaleString("en-US") + "</b>" + text + "</span>"; }
    return '<section class="side" aria-labelledby="side-t"><div class="side-h"><h2 id="side-t">Protected today</h2><button type="button" class="btn sm"' + act("reload-activity") + (U.busy.activity || !LIVE ? " disabled" : "") + ">" + (U.busy.activity ? "Loading\u2026" : "Refresh") + "</button></div>" +
      '<div class="stats">' + stat(t.threads, t.threads === 1 ? "protected thread" : "protected threads", "") + stat(t.items, "details masked or removed", "") + stat(t.local, "kept " + ON_HOST, "") + stat(t.blocked, t.blocked === 1 ? "leak blocked" : "leaks blocked", "blocked") + '</div><p class="d">Secrets are never written to this log.</p></section>';
  }
  function activity() {
    var rows = threads().map(function (x) { return [x, outcome(x)]; }), shown = rows.filter(function (r) { return U.filter === "all" || r[1].kind === U.filter || (U.filter === "masked" && r[1].items); }).slice(0, 100), day = "", now = todayKey();
    var BADGES = { blocked: ["warn", "Blocked"], local: ["good", "Kept local"], masked: ["info", "Masked"], checked: ["off", "Checked"] };
    return '<h2 class="sr-only">Activity</h2><div class="top-row"><div class="filters" role="group" aria-label="Filter activity">' + [["all", "All"], ["blocked", "Blocked"], ["masked", "Masked"], ["local", "Kept local"]].map(function (f) { return '<button type="button"' + act("filter", f[0]) + ' aria-pressed="' + (U.filter === f[0]) + '">' + f[1] + "</button>"; }).join("") + "</div></div>" +
      (feed.state === "error" ? note("ask", "warn", feed.error) : "") +
      (!rows.length ? '<div class="card"><div class="empty">' + ic("shield") + "<b>" + (feed.state === "loading" ? "Loading your activity\u2026" : "Nothing to show yet") + "</b><span>Start a chat in your agent. Everything Privacy Shield protects shows up here.</span></div></div>" :
      '<div class="card"><ul class="feed">' + (shown.length ? shown.map(function (r) {
        var x = r[0], o = r[1], b = BADGES[o.kind], d = when(x.last_at), key = dayKey(x.last_at), head = key !== day ? '<li class="day">' + (key && key === now ? "Today" : d ? escHtml(d.toLocaleDateString("en-US", { weekday: "long", month: "long", day: "numeric" })) : "Earlier") + "</li>" : "", hid = hiddenOf(x), url = threadLink(x), app = list(x.products).map(function (p) { return APPS[p] || p; }).filter(Boolean)[0];
        day = key;
        return head + '<li data-key="t-' + escHtml(x.thread_key) + '"><span class="t">' + (d ? escHtml(d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })) : "") + "</span><div><h3>" + escHtml(clip(plain(x.label) || "Thread", 160)) + '</h3><div class="outs">' + (o.outs.length ? o.outs.map(function (p) { return "<span" + (p[2] ? ' class="bad"' : "") + ">" + ic(p[0]) + escHtml(p[1]) + "</span>"; }).join("") : "<span>" + ic("check") + "Checked, nothing to hide</span>") + "</div>" +
          (hid.length ? "<details><summary>" + ic("right", "ch") + plural(hid.length, "stand-in", "stand-ins") + '</summary><ul class="hid">' + hid.map(function (i) { return "<li>" + escHtml((KINDS[i.label] || ["detail"])[0]) + (i.action === "stripped" ? " removed" : " \u2192 <code>" + escHtml(i.placeholder) + "</code>") + "</li>"; }).join("") + "</ul></details>" : "") + '</div><span class="end">' + badge(b[0], b[1]) + (url ? link(url, "Open thread \u2197") : app ? '<span class="d">' + escHtml(app) + "</span>" : "") + "</span></li>";
      }).join("") : '<li class="day">Nothing in this group.</li>') + "</ul></div>");
  }

  // ---- Advanced ----
  var CORE_APPS = ["Bitwarden", "1Password", "Keychain Access", "Passwords", "Terminal", "System Settings"];
  var DEFAULT_APPS = list(D.default_desktop_blocked_apps).length ? D.default_desktop_blocked_apps : CORE_APPS;
  function same(a, b) { return String(a).toLowerCase() === String(b).toLowerCase(); }
  function permanent(app) { return DEFAULT_APPS.concat(list(C.sensitive_system_apps_blocklist)).some(function (a) { return same(a, app); }); }
  function comms() {
    var flags = ["comms", "comms_connector", "personal_chats"].filter(function (k) { return has(C.capabilities, k); });
    if (flags.length) return flags.some(function (k) { var v = C.capabilities[k]; return v === true || obj(v).available === true || obj(v).installed === true; });
    return has(C.settings, "comms_personal_mode");
  }
  function flip(o) { return row({ id: "adv-" + o.k, ico: o.ico, t: o.t, tip: o.tip, d: o.d, b: o.b, ctl: sw(o.t, o.k, o.not ? cfg(o.k) === false : cfg(o.k) !== false && cfg(o.k) !== undefined, o.not ? "unflip" : "flip"), full: (o.full || "") + errorOf(o.k) }); }
  function pick(o) { return row({ id: "adv-" + o.k, ico: o.ico, cls: "stackable", t: o.t, tip: o.tip, d: o.d, ctl: seg(o.t, "set:" + o.k, cfg(o.k), o.opts), full: errorOf(o.k) }); }
  function wordList(title, key, ph, tip) { return "<div><h4>" + title + info("l-" + key, title, tip) + "</h4>" + tokens(terms(key), key, ph, "Add to " + title.toLowerCase()) + "</div>"; }
  function accessCard() {
    var mode = cfg("browser_desktop_access_mode") || "ask_first", open = mode === "allowlist_only" && !terms("browser_allowed_domains").length && !terms("desktop_allowed_apps").length;
    return '<div class="card"><div class="row"><div><div class="ttl">' + ic("web") + "<h3>What your AI may open</h3>" + info("access", "Browser and Desktop access", ["Sets which websites and apps Browser Control and Desktop Control may open. Sensitive apps stay blocked in all three modes.", "`Ask first` interrupts you for new places. `Blocklist` is faster but opens everything you did not list."]) + '</div><div class="d">For Browser Control and Desktop Control in Stage 3.</div></div><div class="full"><div class="modes" role="radiogroup" aria-label="Browser and Desktop access">' + [
      ["ask_first", "Ask first (Recommended)", "Asks for your OK for new websites and apps."],
      ["blocklist", "Blocklist", "Opens normal websites and apps. Blocks sensitive apps and the ones you list."],
      ["allowlist_only", "Allowlist only", "Opens only the websites and apps you list."]
    ].map(function (m) { return '<button type="button" class="mode" role="radio" aria-checked="' + (mode === m[0]) + '"' + act("set:browser_desktop_access_mode", m[0]) + '><span class="radio"></span><b>' + m[1] + "</b><span>" + m[2] + "</span></button>"; }).join("") + "</div>" + (open ? note("ask", "warn", "Both allowed lists are empty, so your AI cannot open anything.") : "") + "</div></div>" +
      '<div class="row"><div><div class="ttl">' + ic("stop") + "<h3>Always blocked apps</h3>" + info("blockedapps", "Always blocked apps", ["Your AI can never see or use these apps, in any mode. Password managers, Terminal, and system tools are also on a permanent safety list.", "Your AI cannot help you inside these apps."]) + '</div></div><button type="button" class="btn sm"' + act("restoreapps") + '>Restore defaults</button><div class="full gap">' + tokens(terms("desktop_blocked_apps"), "desktop_blocked_apps", "Add an app", "Add an always blocked app") + "</div></div>" +
      '<div class="row"><div class="full"><div class="lists">' + wordList("Blocked websites", "browser_blocked_domains", "Add a website", ["Your AI never opens these websites, in any mode.", "Links to these sites fail, also when you ask for them."]) + wordList("Allowed websites", "browser_allowed_domains", "Add a website", ["`Ask first` opens these without a question. `Allowlist only` opens nothing else.", "Your AI can open every page on a site you add."]) + wordList("Allowed apps", "desktop_allowed_apps", "Add an app", ["`Ask first` uses these without a question. `Allowlist only` uses nothing else. You cannot add a sensitive app.", "Your local model can see everything in the window of an app you add."]) + "</div></div></div></div>";
  }
  function unencrypted() { return folders.items.filter(function (m) { return m.encrypted === false; }).length; }
  function encryptRow() {
    var sec = cap("pseudonym_security"), on = cfg("encrypt_pseudonym_maps") === true, plainMaps = unencrypted(), can = sec.encryption_available === true, store = lookup({ macos_keychain: "macOS Keychain", secret_tool: "secret-tool", linux_secret_tool: "secret-tool" }, sec.keystore_backend, "system keychain");
    return row({ id: "adv-encrypt", ico: "lock", cls: "stackable", t: "Encrypt saved maps (AES-256-GCM)", tip: ["The maps turn stand-ins back into your real names. Encryption turns on automatically with `ai-privacy-kit[recommended]`: the key goes to macOS Keychain, or to `secret-tool` on Linux. You do nothing extra.", "Without the key in your keychain, the maps cannot be read. Then you sync the folders again."],
      d: on && !plainMaps ? "On. The key stays in your " + store + "." : can ? on ? plural(plainMaps, "folder still has", "folders still have") + " an unencrypted map." : "Off. The maps are readable for anyone who can read your files." : "Not available yet. Install `ai-privacy-kit[recommended]`." + INSTALL_AT,
      ctl: on && !plainMaps ? '<span class="need-s">' + badge("good", "Encrypted", "lock") + '<button type="button" class="link-btn"' + act("encrypt", "off") + (U.busy.encrypt ? " disabled" : "") + ">Turn off</button></span>" : can ? '<button type="button" class="btn-primary"' + act("encrypt", "on") + (U.busy.encrypt ? " disabled" : "") + ">" + (U.busy.encrypt ? "Encrypting\u2026" : "Encrypt now") + "</button>" : badge("part", "Not encrypted"),
      full: errorOf("encrypt") + (can || on ? "" : '<div class="cmds gap">' + cmdBox(installCmd("uv tool install", "recommended")) + "</div>") });
  }
  function choose(name, label, value, opts) { return "<label>" + label + '<select class="line-in" name="' + name + '">' + opts.map(function (o) { return '<option value="' + o[0] + '"' + (o[0] === value ? " selected" : "") + ">" + o[1] + "</option>"; }).join("") + "</select></label>"; }
  function endpointsCard() {
    return '<details class="card more-card" id="adv-endpoints"><summary>' + ic("right", "ch") + 'Custom model endpoints <span class="d">Addresses and model names</span></summary><form data-form="endpoints"><div class="d">' + info("endpoints", "Custom model endpoints", ["Points Privacy Shield to your own local models, enclave proxy, and search service. Local addresses must be " + ON_HOST + " or on your private Tailscale network.", "A wrong address stops that part until you correct it. Sensitive files then wait " + ON_HOST + "."]) + ' Local addresses only: ' + THIS_MAC + ' or your Tailscale network.</div><div class="fields gap">' +
      field("local_chat_url", "Local chat address", cfg("local_chat_url")) + field("local_chat_model", "Local chat model", cfg("local_chat_model")) + field("local_vision_url", "Local vision address", cfg("local_vision_url")) + field("local_vision_model", "Local vision model", cfg("local_vision_model")) +
      choose("tee_provider", "Private Cloud AI provider", teeId(), [["tinfoil", "Tinfoil"], ["maple", "Maple"], ["custom_tee_proxy", "Custom proxy"], ["openrouter_tee", "OpenRouter :tee (not verified E2EE)"]]) + field("tee_proxy_url", "Private Cloud AI proxy address", cfg("tee_proxy_url")) + field("openweight_zdr_model", "Private Cloud AI model", cfg("openweight_zdr_model")) +
      choose("web_search_backend", "Web search service", cfg("web_search_backend"), [["duckduckgo", "DuckDuckGo"], ["searxng", "SearXNG"], ["brave", "Brave"]]) + field("searxng_url", "SearXNG address", cfg("searxng_url"), "", "wide") + "</div>" + errorOf("endpoints") + '<div class="guide-r gap"><button type="submit" class="btn-primary end">Save endpoints</button></div></form></details>';
  }
  // Optional account settings for API keys and developer tools. The checklist in stage 4 has only what matters for everyone.
  function apiCard() {
    var r = retention(), rows = r.mine.concat(r.others).map(function (p) {
      var k = lookup(RET, p.id, {}), links = k.todo ? list(p.links).slice(1) : [], notes = k.more || [], out = "";
      for (var i = 0; i < Math.max(links.length, notes.length); i += 1) out += "<span>" + retStep(notes[i] || "") + " " + webLink(obj(links[i]).url, (obj(links[i]).label || "Open") + "\u00a0\u2197") + "</span>";
      return out ? "<li><b>" + escHtml(p.name || p.id) + "</b>" + out + "</li>" : "";
    }).join("");
    return rows ? '<details class="card more-card" id="adv-api"><summary>' + ic("right", "ch") + 'API &amp; IDE privacy links <span class="d">Optional, for API keys and developer tools</span></summary><ul class="api-l" role="list">' + rows + "</ul></details>" : "";
  }
  var CHECKS = { pass: ["check", ""], fail: ["close", "bad"], warn: ["warn", "maybe"], info: ["note", "idle"], skipped: ["right", "idle"] };
  function diag(id, ico, title, d, tip) {
    var r = diags[id], busy = U.busy[id], cmd = "privacy-kit " + id, done = U.copied === cmd, fails = r ? num(r.failed) : 0, warns = r ? num(r.warn) : 0;
    return '<section class="dg" aria-labelledby="diag-' + id + '"><div class="dg-h">' + ic(ico) + '<h3 id="diag-' + id + '">' + title + "</h3>" + info("diag-" + id, title, tip) + '<span role="status">' + (busy ? badge("part", "Running\u2026") : r ? badge(fails ? "ask" : warns ? "part" : "live", fails ? plural(fails, "check", "checks") + " failed" : num(r.passed) + " passed" + (warns ? ", " + plural(warns, "warning", "warnings") : ""), fails ? "close" : "check") : badge("off", "Not run yet")) + '</span></div><div class="d">' + d + '</div><div class="dg-a"><button type="button" class="btn-primary"' + act("diag", id) + (busy ? " disabled" : "") + ">" + (busy ? "Running\u2026" : "Run now") + '</button><button type="button" class="btn"' + act("copy", cmd) + ' title="' + cmd + '">' + (done ? ic("check") + "Copied" : "Copy command") + "</button></div>" + (busy ? '<div class="bar"><i></i></div>' : "") + errorOf(id) +
      (r ? "<details" + (fails ? " open" : "") + "><summary>" + ic("right", "ch") + "Show the checks</summary>" + '<ul class="checks">' + list(r.checks).map(function (c) { var k = lookup(CHECKS, c.status, CHECKS.info); return '<li class="' + k[1] + '">' + ic(k[0]) + "<span>" + escHtml(plain(c.summary || c.id)) + "</span></li>"; }).join("") + "</ul></details>" : "") + "</section>";
  }
  function bugCard() {
    var b = U.bug, issue = b ? link(b.url, "Open GitHub Issue \u2197", "btn") : "";
    return '<section class="dg" aria-labelledby="diag-bug"><div class="dg-h">' + ic("note") + '<h3 id="diag-bug">Safe bug report</h3>' + info("diag-bug", "Safe bug report", ["Runs both checks and writes a short report without names, paths, addresses, or secrets. Nothing is sent: you decide where it goes.", "It takes a little longer, because both checks run first."]) + '</div><div class="d">A cleaned report that you can share.</div><div class="dg-a"><button type="button" class="btn-primary"' + act("bug") + (U.busy.bug ? " disabled" : "") + ">" + (U.busy.bug ? "Writing the report\u2026" : "Copy safe bug report") + "</button>" + (b ? '<button type="button" class="btn"' + act("copy", b.markdown) + ">" + (U.copied === b.markdown ? ic("check") + "Copied" : "Copy again") + "</button>" : "") + issue + "</div>" + (U.busy.bug ? '<div class="bar"><i></i></div>' : "") + errorOf("bug") + (b ? '<pre class="prompt" tabindex="0" aria-label="Bug report">' + escHtml(b.markdown) + "</pre>" : "") + "</section>";
  }
  // The parts of Advanced, in page order. The left column links to them.
  var PLACES = [["access", "Access & Blocked Apps", "Websites and apps your AI may open"], ["power", "Power Controls", "Agents, folders, sandbox, and saved data"], ["endpoints", "Local & TEE Endpoints", "Your own models and search service"], ["diagnostics", "Diagnostics & Bug Report", "Self-test, Doctor, and a safe report"]];
  function place(n, body) { var p = PLACES[n - 1]; return '<section class="adv" id="part-' + p[0] + '" aria-labelledby="part-t-' + p[0] + '"><div class="top-row"><h3 class="part-t" id="part-t-' + p[0] + '" tabindex="-1">' + escHtml(p[1]) + "</h3></div>" + body + "</section>"; }
  function advancedRail() {
    var on = cfg("encrypt_pseudonym_maps") === true, plainMaps = unencrypted(), n = folders.items.length;
    var facts = [
      ["Engine", lookup({ local: ["good", "Local AI only"], tee: ["main", "Private Cloud AI (TEE)"] }, route(), ["info", "Frontier (Masked)"])],
      ["Access mode", lookup({ blocklist: ["off", "Blocklist"], allowlist_only: ["off", "Allowlist only"] }, cfg("browser_desktop_access_mode"), ["off", "Ask first"])],
      ["Encryption", on ? plainMaps ? ["part", plural(plainMaps, "folder", "folders") + " not encrypted"] : ["good", "Encrypted"] : ["part", "Not encrypted"]],
      ["Masked folders", !LIVE && !D.is_demo ? ["off", "Not in this copy"] : folders.state === "loading" ? ["part", "Loading\u2026"] : folders.state === "off" ? ["ask", "Not set up"] : folders.state === "error" && !n ? ["ask", "Not available"] : n ? ["off", plural(n, "folder", "folders")] : ["part", "None yet"]]
    ];
    return '<section class="side" aria-labelledby="side-t"><div class="side-h"><h2 id="side-t">Your settings now</h2></div><p class="d">The defaults are safe. Change these only if you need to.</p>' + (LIVE || D.is_demo ? "" : '<div class="side-n">' + note("", "lock", "A shared copy does not show your lists of words, websites, apps, and files.") + "</div>") + '<dl class="facts">' + facts.map(function (f) { return "<div><dt>" + f[0] + "</dt><dd>" + badge(f[1][0], f[1][1]) + "</dd></div>"; }).join("") + "</dl>" +
      '<nav class="jumps" aria-label="Go to a part of Advanced">' + PLACES.map(function (p, i) { return '<a href="#part-' + p[0] + '"' + act("jump", i + 1) + (U.spy === i + 1 ? ' aria-current="true"' : "") + ">" + escHtml(p[1]) + '<span class="d">' + escHtml(p[2]) + "</span></a>"; }).join("") + "</nav></section>";
  }
  function advanced() {
    var adds = terms("mirror_strict_additions"), lock = cfg("lockdown") === true, engine = cfg("default_engine");
    return '<h2 class="sr-only">Advanced</h2>' +
      place(1, accessCard()) +
      place(2, '<h4 class="sub-head">Agents and prompts</h4><div class="card">' +
      flip({ k: "sandbox_allow_subagents", ico: "user", t: "Allow subagents", d: "Your agent can start helpers in the same offline sandbox.", tip: ["Helpers work at the same time, on the same masked copy, with the same limits.", "Faster on large tasks, but it uses more of your AI plan."], full: cfg("sandbox_allow_subagents") !== false ? '<div class="tool-p"><span class="d">Max at the same time</span>' + seg("Max parallel subagents", "num:sandbox_subagent_max_parallel", String(cfg("sandbox_subagent_max_parallel")), [["1", "1"], ["2", "2"], ["3", "3"], ["4", "4"], ["5", "5"]], "sm") + "</div>" : "" }) +
      flip({ k: "sandbox_allow_edits", not: true, ico: "lock", t: "Read-only mode", d: "Your AI can read the masked copy, but it cannot prepare file edits.", tip: ["Your AI only answers. Review & Apply has nothing to show.", "Safest, but you make every change yourself."] }) +
      row({ id: "adv-lockdown", ico: "gate", t: "Lock all prompts to Local AI / TEE", tip: ["Sends every prompt to Local AI " + ON_HOST + ". Cloud AI, web search, browser, desktop, code, edits, and subagents all stop. For Private Cloud AI (TEE) instead, run `privacy-kit config set default_engine=tee_or_zdr`.", "Nothing reaches cloud AI, but answers are less strong, and nothing works until Local AI runs."], d: lock ? "On. All prompts stay " + ON_HOST + "." : engine === "local_only" ? "Your default engine is already Local AI." : engine === "tee_or_zdr" ? "Your default engine is Private Cloud AI (TEE)." : "Off. Prompts go to Frontier AI with stand-ins.", ctl: sw("Lock all prompts to Local AI", "lockdown", lock, "lock"), full: (lock && !ready("chat") ? note("ask", "warn", "Local AI is not running, so prompts wait.") + '<div class="tool-p">' + pill("chat", "adv") + "</div>" + guide("chat", "adv") : "") + errorOf("lockdown") }) + "</div>" +
      '<h4 class="sub-head">Folders and files</h4><div class="card">' +
      flip({ k: "mirror_auto_onboard_projects", ico: "mirror", t: "Auto-mirror new folders", d: "Makes a masked copy when you start a chat in a new project folder.", tip: ["You do not have to add each project folder yourself.", "Less setup, but you do not pick each folder first."] }) +
      row({ id: "adv-patterns", ico: "filelock", t: "Mark files by pattern", b: badge("main", plural(adds.length, "entry", "entries")), tip: ["Files that match are always handled as Sensitive, in every folder. `*` matches any text, for example `**/taxes/**` or `*medical*.md`.", "A wide pattern also hides normal files from your AI."], d: "Matching files are always Sensitive, in every folder. Files you mark as Sensitive in Folders are listed here too.", full: '<div class="gap">' + tokens(adds, "mirror_strict_additions", "Add a pattern, like **/contracts/**", "Add a file pattern", "pat") + "</div>" }) + "</div>" +
      '<h4 class="sub-head">Inside the sandbox</h4><div class="card">' +
      flip({ k: "sandbox_allow_exec", ico: "term", t: "Let your AI run code & tests", d: "Runs only in the offline sandbox, on the masked copy.", tip: ["Your AI can test its own work. The code has no internet and cannot see your real files.", "When off, your AI cannot check if its edits work."] }) +
      pick({ k: "sandbox_action_approval", ico: "check", t: "Built-in actions", d: "Running tests and checks, and creating or updating tasks.", tip: ["`Auto` runs these safe actions without a question. Commits, pushes, and other actions you cannot undo always ask.", "`Ask each time` gives more control, but it stops your AI more often."], opts: [["off", "Off", "off"], ["ask_always", "Ask each time", "ask"], ["auto_safe", "Auto"]] }) +
      pick({ k: "sandbox_git_mode", ico: "branch", t: "Git inside sandbox", d: cfg("sandbox_git_mode") === "disabled" ? "Your AI cannot propose commits or pushes." : "Your AI can propose a commit or push. It happens only after your OK.", tip: ["A commit or push never happens without your approval.", "`Off` is the strictest, but you do all Git work yourself."], opts: [["disabled", "Off", "off"], ["ask", "Ask each time", "ask"]] }) + "</div>" +
      '<h4 class="sub-head">Tools and saved data</h4><div class="card">' +
      pick({ k: "image_policy_mode", ico: "image", t: "Image cloud fallback", d: cfg("image_policy_mode") === "ask" ? "If " + THIS_MAC + " cannot read an image, you decide for that one image." : "If " + THIS_MAC + " cannot read an image, it stops there.", tip: ["Images are always read " + ON_HOST + " first. `Ask` lets you approve one image for cloud AI when that fails.", "An image that you approve goes to cloud AI as it is, without masking."], opts: [["local_only", "Local only"], ["ask", "Ask before cloud", "ask"]] }) +
      (comms() ? pick({ k: "comms_personal_mode", ico: "chat", t: "Personal Chats", d: lookup({ off: "Your AI cannot search your personal chats.", ask_first: "It asks you before each lookup. Names are masked " + ON_HOST + " first.", on_demand: "It searches when needed. Names are masked " + ON_HOST + " first." }, cfg("comms_personal_mode"), ""), tip: ["Needs a local chat connector " + ON_HOST + ". Your AI gets masked results, not the original messages.", "`Allow` is faster, but masked parts of your chats can reach cloud AI without a question."], opts: [["off", "Off", "off"], ["ask_first", "Ask each time", "ask"], ["on_demand", "Allow (masked)"]] }) : "") +
      flip({ k: "schema_exec_alias_columns", ico: "table", t: "Safe Spreadsheets column aliasing", d: "Cloud AI sees `col_1`, `col_2` instead of your real column names.", tip: ["Hides column names that say too much, such as a diagnosis or a client name.", "Your AI understands the table less well, so an answer can need a second try."] }) +
      encryptRow() + "</div>") +
      place(3, endpointsCard() + apiCard() + note("", "plug", "Do you want to connect your own script or API?").replace("</span></div>", " " + (REPO ? link(REPO + "/blob/main/docs/custom-tools.md", "Adding your own safe tools \u2197") : rich("See `docs/custom-tools.md` in your `ai-privacy-kit` folder.")) + "</span></div>")) +
      place(4, '<div class="card">' +
      diag("selftest", "shield", "Self-test", "Does a test secret get out?", ["Sends made-up secrets through the shield and looks for them on the other side (Wall 2).", "It uses only test data. It takes a few seconds."]) +
      diag("doctor", "box", "Doctor", "Can anything break out of the sandbox?", ["Tries to escape from the sandbox in many ways, and checks your setup (Wall 3).", "It starts real sandbox processes, so it can take up to a minute."]) + bugCard() + "</div>");
  }

  // ---- Drawing. Views are strings with escaped values; `morph` changes only what is different, so focus and typing stay. ----
  function keyOf(n) { return n.nodeType === 1 ? n.id || n.getAttribute("data-key") || n.getAttribute("data-form") || "" : ""; }
  function sync(have, want) {
    if (have.nodeType !== 1) { if (have.data !== want.data) have.data = want.data; return; }
    [].slice.call(want.attributes).forEach(function (a) {
      if (have.getAttribute(a.name) === a.value || (a.name === "open" && have.nodeName === "DETAILS")) return;
      have.setAttribute(a.name, a.value);
      if (a.name === "value" && have.nodeName === "INPUT") have.value = a.value;
      if (a.name === "selected") have.selected = true;
    });
    [].slice.call(have.attributes).forEach(function (a) {
      if (!want.hasAttribute(a.name) && !(a.name === "open" && have.nodeName === "DETAILS") && !(a.name === "style" && have.hasAttribute("popover"))) have.removeAttribute(a.name);
    });
    morph(have, want);
  }
  function morph(from, to) {
    var keyed = Object.create(null), cur = from.firstChild, next;
    [].slice.call(from.childNodes).forEach(function (n) { var k = keyOf(n); if (k && !keyed[k]) keyed[k] = n; });
    [].slice.call(to.childNodes).forEach(function (want) {
      var k = keyOf(want), have = null;
      if (k) { have = keyed[k] || null; delete keyed[k]; } else for (have = cur; have && (keyOf(have) || have.nodeName !== want.nodeName); ) have = have.nextSibling;
      if (have && have.nodeName !== want.nodeName) have = null;
      if (!have) { from.insertBefore(document.importNode(want, true), cur); return; }
      if (have === cur) cur = cur.nextSibling; else from.insertBefore(have, cur);
      sync(have, want);
    });
    while (cur) { next = cur.nextSibling; from.removeChild(cur); cur = next; }
  }
  var drawn = Object.create(null);
  function draw(id, markup) {
    if (drawn[id] === markup) return;
    drawn[id] = markup;
    var root = byId(id), box = document.createElement("template"), was = document.activeElement, from = was && was.selectionStart, to = was && was.selectionEnd;
    box.innerHTML = markup;
    morph(root, box.content);
    if (was && was !== document.activeElement && root.contains(was)) { was.focus({ preventScroll: true }); if (typeof from === "number") was.setSelectionRange(from, to); }
  }
  var TABS = [["config", "Configuration", config, configRail], ["activity", "Activity", activity, activityRail], ["advanced", "Advanced", advanced, advancedRail]];
  function promptBox() { return U.prompt ? '<div class="note gap"><span>Copy this text and paste it into your AI agent.</span></div><pre class="prompt" tabindex="0" aria-label="Setup prompt">' + escHtml(AGENT_PROMPT) + "</pre>" : ""; }
  function render() {
    var dark = document.documentElement.getAttribute("data-theme") === "dark";
    draw("header-actions", '<button type="button" class="btn" id="setup-open"' + act("setup") + '>Quick-start</button><button type="button" class="btn-agent"' + act("agentprompt") + ">" + ic("sparkle") + (U.copied === AGENT_PROMPT ? "Prompt copied" : "Set up with my AI agent") + '</button><button type="button" class="icon-btn"' + act("theme") + ' aria-label="Use the ' + (dark ? "light" : "dark") + ' theme" title="Light or dark">' + ic(dark ? "sun" : "moon") + "</button>");
    draw("notice", (U.notice ? '<div class="banner" role="alert"><span>' + escHtml(U.notice) + '</span><button type="button" class="btn sm"' + act("reload") + ">Reload</button></div>" : "") + (U.modal ? "" : promptBox()));
    draw("tabs", TABS.map(function (t) { var on = U.tab === t[0]; return '<button type="button" class="tab-btn" role="tab" id="tab-' + t[0] + '" aria-controls="rail view-' + t[0] + '" aria-selected="' + on + '"' + (on ? "" : ' tabindex="-1"') + act("tab", t[0]) + ">" + t[1] + "</button>"; }).join(""));
    TABS.forEach(function (t) { var on = U.tab === t[0]; byId("view-" + t[0]).hidden = !on; if (on) { draw("rail", t[3]()); draw("view-" + t[0], t[2]()); } });
    if (U.modal) {
      draw("setup-prompt", promptBox());
      draw("setup-sum", setupSummary());
      draw("setup-rows", setupRows());
      draw("setup-foot", '<button type="button" class="btn"' + act("customize") + '>Full configuration \u2192</button><button type="button" class="btn-primary"' + act("start") + ">Start using Privacy Shield</button>");
    }
    byId("app").inert = U.modal; byId("veil").inert = !U.modal;
    byId("veil").classList.toggle("open", U.modal); document.documentElement.classList.toggle("locked", U.modal);
  }
  function set(patch) { Object.assign(U, patch); render(); }

  // ---- Small helpers for the page ----
  var toastTimer, copyTimer;
  function toast(text) {
    var box = byId("toast"); draw("toast", rich(text));
    // The setup dialog has its buttons at the bottom, so there the message stays above them.
    box.style.bottom = U.modal ? Math.max(22, Math.round(window.innerHeight - byId("setup-foot").getBoundingClientRect().top) + 12) + "px" : "";
    box.classList.add("show"); clearTimeout(toastTimer); toastTimer = setTimeout(function () { box.classList.remove("show"); }, 3600);
  }
  function kept(key, value) {
    try { if (value === undefined) return localStorage.getItem("privacy-shield-" + key) || ""; localStorage.setItem("privacy-shield-" + key, value); } catch (e) { /* Private windows can block storage. */ }
    return "";
  }
  function copyText(text, name) {
    function old() {
      var a = document.createElement("textarea"), back = document.activeElement, ok = false;
      a.value = text; a.setAttribute("readonly", ""); byId("copy-host").appendChild(a); a.select();
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      a.remove(); if (back && back.focus) back.focus({ preventScroll: true });
      return ok;
    }
    function done(ok) {
      if (!ok) { if (text === AGENT_PROMPT) set({ prompt: true }); toast(name === "report" ? "The report is ready. Select **Copy again**." : "This browser blocks copying. Select the text and copy it."); return; }
      set({ copied: text }); toast(text === AGENT_PROMPT ? "Prompt copied. Paste it into your AI agent." : name === "report" ? "Safe bug report copied" : "Copied: `" + clip(text, 80) + "`");
      clearTimeout(copyTimer); copyTimer = setTimeout(function () { set({ copied: "" }); }, 2000);
    }
    // Setup dialog and page are inert in turn, so the helper field lives outside both.
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(old()); }); else done(old());
  }
  // One question with a safe default. Closing it in any way means no.
  var onYes = null;
  function ask(title, text, yes, then) {
    var box = byId("ask"); onYes = then;
    draw("ask-body", "<h2>" + ic("warn") + escHtml(title) + "</h2><p>" + rich(text) + '</p><div class="do"><button type="button" class="btn" id="ask-no"' + act("no") + '>Cancel</button><button type="button" class="btn btn-danger"' + act("yes") + ">" + escHtml(yes) + "</button></div>");
    if (!box.open) box.showModal();
    byId("ask-no").focus();
  }

  // ---- The gateway. A preview has no token, so `request` never runs there. ----
  function request(path, body) {
    var opts = { method: body ? "POST" : "GET", cache: "no-store", headers: { "X-Privacy-Control-Token": TOKEN } };
    if (body) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    return fetch(path, opts).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        data = obj(data);
        if (res.status === 202) data.accepted = true;  // The work goes on in the background.
        if (res.ok) return data;
        var err = new Error(typeof data.error === "string" ? data.message || data.error : obj(data.error).message || "Privacy Shield returned error " + res.status + ".");
        err.status = res.status; err.data = data; err.code = typeof data.error === "string" ? data.error : obj(data.error).code || "";
        if (err.code === "invalid_control_token") U.notice = "This page is out of date, so changes are not saved. Reload it to continue.";
        throw err;
      });
    }, function () { throw new Error("Privacy Shield does not answer. Check that it is running."); });
  }
  // `truth` is what the gateway saved last. `pending` holds changes that are on their way, so a slow answer never undoes a newer click.
  var truth = C.settings, pending = [], queue = Promise.resolve();
  function settle() { C.settings = pending.reduce(function (all, p) { return Object.assign(all, p); }, Object.assign({}, truth)); }
  function absorb(state) {
    Object.keys(state).forEach(function (k) { if (k !== "settings") C[k] = state[k]; });
    C.capabilities = obj(C.capabilities); C.model_health = obj(C.model_health);
    if (state.settings) truth = obj(state.settings);
    settle();
  }
  function pretend(patch) {
    var next = Object.assign({}, truth, patch);
    if (patch.lockdown === true) Object.assign(next, { default_engine: "local_only", private_files_mode: "local_only", mask_third_party_details: true, image_policy_mode: "local_only", browser_interaction_mode: "off", desktop_control_mode: "off", web_search_policy_mode: "off", comms_personal_mode: "off", sandbox_git_mode: "disabled", sandbox_allow_subagents: false, sandbox_allow_edits: false, sandbox_allow_exec: false, sandbox_action_approval: "ask_always" });
    if (patch.lockdown === false) Object.assign(next, { default_engine: "frontier_masked", web_search_policy_mode: "auto_minimize", image_policy_mode: "ask", comms_personal_mode: "on_demand", sandbox_git_mode: "ask", sandbox_allow_subagents: true, sandbox_allow_edits: true, sandbox_allow_exec: true, sandbox_action_approval: "auto_safe" });
    return Promise.resolve({ settings: next });
  }
  // Saves one or more settings. The page shows the new value at once and goes back to the saved value when the gateway refuses it.
  function save(patch, text, slot) {
    if (slot) delete U.errors[slot];
    pending.push(patch); settle(); render();
    function end() { pending.splice(pending.indexOf(patch), 1); }
    var job = queue.then(function () { return LIVE ? request(BASE + "/settings", patch) : pretend(patch); }).then(function (state) {
      end(); absorb(state); if (text) toast(text); render(); return true;
    }, function (e) {
      end(); settle(); if (slot) U.errors[slot] = e.message; else toast("Not saved. " + e.message); render(); return false;
    });
    queue = job;
    return job;
  }
  // The gateway names a list by its setting. In an error under that list, "this list" is clearer.
  function saveList(key, items) {
    var patch = {}; patch[key] = items;
    return save(patch, "", key).then(function (ok) { if (!ok && U.errors[key]) { U.errors[key] = U.errors[key].split(key).join("this list"); render(); } return ok; });
  }
  // Runs one longer action: shows it is busy, then its result or its error in the same place.
  function run(busy, slot, call, then) {
    if (U.busy[busy]) return Promise.resolve(false);
    U.busy[busy] = true; delete U.errors[slot]; render();
    return call().then(function (r) { delete U.busy[busy]; if (then) then(r); render(); return r; }, function (e) { delete U.busy[busy]; U.errors[slot] = e.message; render(); return false; });
  }
  function preview(result) { return function () { return new Promise(function (done) { setTimeout(function () { done(result); }, 700); }); }; }

  var loads = 0, pollTimer = 0;
  function loadFolders() {
    if (!LIVE) { if (!folders.items.length) folders.items = list(obj(D.demo_lists).mirrors).slice(); return Promise.resolve(true); }
    var mine = ++loads;  // An older answer never replaces a newer one.
    return request(BASE + "/mirrors").then(function (r) {
      if (mine !== loads) return false;
      var was = folders.items.filter(syncing).map(function (m) { return m.project_id; });
      folders = { state: r.configured === false ? "off" : "ready", items: list(r.mirrors).filter(function (m) { return m && typeof m.project_id === "string"; }), error: "" };
      folders.items.forEach(function (m) { if (was.indexOf(m.project_id) >= 0 && !syncing(m) && !stopped(m)) { toast(foundText(m)); freshFiles(m.project_id); } });
      poll(); render(); return true;
    }, function (e) {
      if (mine !== loads) return false;
      folders = { state: e.status === 503 || e.status === 501 ? "off" : "error", items: folders.items, error: e.message }; poll(); render(); return folders.state === "off";
    });
  }
  // One small question every two seconds, and only while a folder syncs. A preview never asks, and a hidden tab waits until you look again.
  function poll() {
    clearTimeout(pollTimer); pollTimer = 0;
    if (LIVE && !document.hidden && !U.notice && folders.state !== "off" && folders.items.some(syncing)) pollTimer = setTimeout(loadFolders, 2000);
  }
  // The gateway answers 202 when it syncs in the background, and 200 when the sync is done. Returns true for the first one.
  function goesOn(r, id) {
    var p = obj(obj(r).sync_progress || progress(obj(r).project));
    if (!obj(r).accepted && p.state !== "syncing") return false;
    if (p.state !== "syncing") p = { state: "syncing" };
    if (id && !folderBy(id)) folders.items = folders.items.concat({ project_id: id });
    folders.items.forEach(function (m) { if (m.project_id === id) m.sync_progress = p; });
    loads += 1; poll(); render(); return true;
  }
  function freshFiles(id) { if (LIVE && files[id] && files[id].show && files[id].show !== "blocked") loadFiles(id, files[id].show); }
  function loadActivity() {
    if (!LIVE) return Promise.resolve();
    return request(BASE + "/activity?limit=100").then(function (r) { feed = { state: "ready", threads: list(r.threads).filter(function (t) { return t && typeof t === "object"; }), error: "" }; render(); }, function (e) { feed.state = "error"; feed.error = e.message; render(); });
  }
  var editLoads = 0, doneTimer = 0;
  function loadEdits() {
    if (!LIVE) return Promise.resolve();
    var mine = ++editLoads;  // An older answer never brings back an edit that you just applied.
    return request(BASE + "/proposals").then(function (r) {
      if (mine !== editLoads) return;
      edits.items = list(r.proposals).filter(isEdit); edits.state = "ready"; edits.error = "";
      Object.keys(edits.blocks).forEach(function (id) { var p = editBy(id); if (!p || editSig(p) !== edits.blocks[id].sig) delete edits.blocks[id]; });
      render();
    }, function (e) { if (mine === editLoads) { edits.state = "error"; edits.error = e.message; render(); } });
  }
  // The result stays for a moment. When it has a warning, it stays until your next action.
  function editDone(text, more) {
    var said = edits.done = { text: text, more: more || [] };
    clearTimeout(doneTimer); if (!said.more.length) doneTimer = setTimeout(function () { if (edits.done === said) { edits.done = null; render(); } }, 8000);
  }
  // Applies or discards one edit. A 409 answer is a warning: it stays in the card, and only then you can choose to apply anyway.
  function sendEdit(id, kind, force) {
    var p = editBy(id), dirs = p ? listing(editDirs(p)) : "";
    if (!LIVE || !p || edits.work[id] || (force && !edits.blocks[id])) return Promise.resolve();
    edits.work[id] = force ? "force" : kind; edits.done = null; delete U.errors["edit:" + id]; if (!force) delete edits.blocks[id]; render();
    return request(BASE + "/proposals/" + encodeURIComponent(id) + "/" + kind, kind === "apply" ? { force: force } : {}).then(function (r) {
      var wrote = texts(r.applied_files).length, gone = texts(r.deleted_files).length, scan = obj(r.review_result);
      delete edits.work[id]; delete edits.blocks[id]; delete edits.open[id];
      if (r.proposal_deleted !== false) edits.items = edits.items.filter(function (x) { return x.proposal_id !== id; });
      if (edits.want === id) edits.want = "";
      if (kind === "reject") editDone("Discarded " + id + ".");
      else editDone([wrote || !gone ? "Applied " + plural(wrote, "file", "files") + " to " + dirs + "." : "", gone ? "Deleted " + plural(gone, "file", "files") + " in " + dirs + "." : ""].join(" ").trim(), texts(r.warnings).concat(scan.verdict === "warnings" ? texts([scan.summary]) : []));
      render(); focusOn("#prop-t"); loadEdits(); if (kind === "apply") loadFolders();
    }, function (e) {
      delete edits.work[id];
      if (e.status === 409 && kind === "apply") { edits.blocks[id] = { sig: editSig(p), text: e.message, data: obj(e.data) }; edits.open[id] = true; loadEdits(); loadFolders(); }
      else if (e.status === 404 && e.code === "proposal_not_found") { editDone(id + " does not wait here anymore. It was applied, discarded, or it expired."); if (edits.want === id) edits.want = ""; loadEdits(); }
      else { U.errors["edit:" + id] = e.message; edits.open[id] = true; }
      render();
    });
  }
  function loadHealth() {
    if (!LIVE) return Promise.resolve();
    U.busy.probe = true; render();
    // The check of the private cloud proxy can come with the state, so a probe without it never removes it.
    return request(BASE + "/models/probe").then(function (r) {
      return has(r, "tee") ? r : request(BASE + "/state?slim=1").then(function (s) { return Object.assign({}, obj(s.model_health), r); }, function () { return Object.assign({}, C.model_health, r); });
    }).then(function (h) { C.model_health = h; }, function () { /* The status then stays as it was. */ }).then(function () { delete U.busy.probe; U.probed = true; render(); });
  }
  // A new provider or address: the old answer about the proxy says nothing about it.
  function newModels(ok) { if (!ok || !LIVE) return; delete C.model_health.tee; loadHealth(); }
  function keepRetention(r) { if (list(obj(r).providers).length) C.cloud_retention = r; }
  function loadCaps(fresh) { return LIVE ? request(BASE + "/capabilities" + (fresh === true ? "?refresh=1" : "")).then(function (r) { C.capabilities = r; }) : preview()(); }
  // macOS gives Screen Recording only to a process that starts after you allow it. The gateway looks with a new process, and restarts itself when that is
  // all that is missing. The page then waits for it. A gateway that you started by hand cannot do this, so the page asks you. An older one only looks.
  function checkDesktop() {
    if (!LIVE) return preview()();
    U.perm = "";
    return request(BASE + "/desktop/check", {}).catch(function (e) { if (e.status === 404 || e.status === 405) return {}; throw e; }).then(function (r) {
      if (r.restarting === true) { U.perm = "applying"; render(); return pause(700).then(function () { return comesBack(6); }); }
      if (r.restart_required === true) U.perm = "restart";
      return loadCaps(true);
    });
  }
  function pause(ms) { return new Promise(function (done) { setTimeout(done, ms); }); }
  // Asks again every half second while the gateway restarts. A gateway that refuses the token of this page is the new one.
  function comesBack(tries) {
    return loadCaps(true).then(function () { return permission("screen_recording") || tries === 1; }, function (e) {
      if (e.code === "invalid_control_token") return true;
      if (tries === 1) { U.perm = ""; throw new Error("Privacy Shield is still starting. Wait a moment, then select **Check again**."); }
      return false;
    }).then(function (back) {
      if (!back) return pause(500).then(function () { return comesBack(tries - 1); });
      U.perm = ""; render();
      // The new gateway has a new token. The activity needs the token, so its answer says if this page must load again before it can save.
      return (U.notice ? Promise.resolve() : loadActivity()).then(function () { return U.notice ? loadAgain() : true; });
    });
  }
  // Loads the page again in the same place.
  function loadAgain() { kept("resume", U.modal ? "setup" : U.guide || "page"); if (U.modal) history.replaceState(null, "", "#setup"); U.notice = ""; location.reload(); return new Promise(function () { /* This page ends here. */ }); }
  function loadFiles(id, show, q) {
    var x = files[id] || (files[id] = { files: [], q: "", seq: 0, show: "" }), mine = ++x.seq;
    x.show = show; x.q = q === undefined ? x.q : q; x.state = "loading"; x.error = "";
    if (!LIVE) {
      x.files = list(obj(obj(D.demo_lists).files)[id]).filter(function (f) { return f.path.toLowerCase().indexOf(x.q.toLowerCase()) >= 0; }).map(function (f) { return { path: f.path, is_sensitive: Boolean(f.reason), reason: f.reason }; });
      x.state = "ready"; render(); return;
    }
    render();
    request(BASE + "/mirrors/files?limit=200&project=" + encodeURIComponent(id) + (x.q ? "&q=" + encodeURIComponent(x.q) : "")).then(function (r) { if (x.seq === mine) { x.files = list(r.files); x.state = "ready"; render(); } }, function (e) { if (x.seq === mine) { x.state = "error"; x.error = e.message; render(); } });
  }
  function syncFolder(id, text) {
    delete U.errors["folder:" + id]; work[id] = "sync"; render();
    (LIVE ? request(BASE + "/mirrors/sync", { project_id: id, background: true }) : preview()()).then(function (r) {
      delete work[id];
      if (goesOn(r, id)) return true;
      if (text) toast(text);
      if (!LIVE) folders.items.forEach(function (m) { if (m.project_id === id) m.last_sync_at = new Date().toISOString(); });
      return loadFolders().then(function () { freshFiles(id); render(); });
    }, function (e) { delete work[id]; U.errors["folder:" + id] = e.message; render(); });
  }
  var later = Object.create(null);
  // A choice for one file is a setting. It takes effect after the next sync, so the folder syncs shortly after your last click.
  function markFile(id, path, to) {
    var x = files[id] || { files: [] }, f = x.files.filter(function (y) { return y.path === path; })[0] || { is_sensitive: true };
    var other = function (p) { return p !== path; }, add = terms("mirror_strict_additions").filter(other), ok = terms("mirror_strict_allowlist").filter(other);
    var scan = f.manual_sensitive || f.manual_normal ? "" : f.is_sensitive ? "sensitive" : "normal";
    if (to !== scan) (to === "sensitive" ? add : ok).push(path);
    save({ mirror_strict_additions: add, mirror_strict_allowlist: ok }, to === "sensitive" ? "Sensitive now: `" + clip(path, 60) + "`" : "Normal now: cloud AI can see a masked copy of `" + clip(path, 60) + "`").then(function (saved) {
      if (!saved) return;
      clearTimeout(later[id]); later[id] = setTimeout(function () { syncFolder(id); }, 1500);
    });
  }
  function addNewFolder(path, input) {
    var known = folders.items.map(function (m) { return m.project_id; });
    run("onboard", "folder", LIVE ? function () { return request(BASE + "/mirrors/onboard", { source_path: path, profile: "auto", background: true }); } : preview({}), function (r) {
      if (!LIVE) folders.items.push({ project_id: clip(path.replace(/\/+$/, "").split("/").pop() || path, 60), tracked_files: 22, strict_excluded_count: 1, locked_secret_files_count: 1, strict_excluded_files: [], strict_reasons: {}, last_sync_at: new Date().toISOString() });
      input.value = ""; U.adding = "";
      var id = obj(r.project).project_id || r.project_id, name = typeof id === "string" ? id : "", later = goesOn(r, name);
      if (later) toast((name ? "**" + name + "**" : "Your folder") + " syncs in the background. You can keep working.");
      if (later && name) return;
      loadFolders().then(function () {
        if (later) return;
        var added = folders.items.filter(function (m) { return known.indexOf(m.project_id) < 0; })[0];
        toast(added ? foundText(added) : "Folder synced"); render();
      });
    });
  }
  function teeCheck(r) { return list(r.checks).filter(function (c) { return obj(c).id === "tee-proxy-reachability"; })[0]; }
  function diagnose(id) {
    var demo = { ok: true, passed: id === "doctor" ? 14 : 8, failed: 0, checks: [{ status: "pass", summary: "Example result. Run this in your own Privacy Shield for a real check." }] };
    return run(id, id, LIVE ? function () { return request(DIAG + "/" + id, {}); } : preview(demo), function (r) {
      diags[id] = r;
      var tee = teeCheck(r);
      if (tee || !LIVE) { U.tee = (tee && tee.status !== "pass" ? "down|" : "ok|") + teeKey(); if (LIVE) { kept("tee", U.tee); kept("tee-at", String(Date.now())); } }
    });
  }
  function refresh() {
    if (!LIVE) return;
    // In line with the saves, so an older answer never replaces a newer setting.
    queue = queue.then(function () { return request(BASE + "/state?slim=1"); }).then(function (s) { absorb(s); render(); }, function () { render(); });
    loadFolders(); loadActivity(); loadEdits();
  }

  // ---- Moving around ----
  function smooth() { return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"; }
  function focusOn(sel) { var n = document.querySelector(sel); if (n) n.focus({ preventScroll: true }); }
  function openSetup() { if (U.modal) return; set({ modal: true, adding: "", guide: "", prompt: false }); byId("setup-scroll").scrollTop = 0; byId("setup-title").focus({ preventScroll: true }); }
  function closeSetup() {
    if (!U.modal) return;
    kept("setup-dismissed", "1");
    if (location.hash === "#setup") try { history.replaceState(null, "", location.pathname + location.search); } catch (e) { /* A saved file can refuse this. */ }
    set({ modal: false, adding: "", guide: "", prompt: false }); focusOn("#setup-open");
  }
  // The parts that the left column or the stage bar marks. While a link scrolls the page, the chosen part stays marked.
  var SPOTS = { config: ".stage", advanced: ".adv" }, pinned = false, pinTimer;
  function unpinSoon() { clearTimeout(pinTimer); pinTimer = setTimeout(function () { pinned = false; }, 180); }
  function showStage(n, how) {
    set({ tab: "config", spy: n }); pinned = true; unpinSoon();
    byId("stage-" + n).scrollIntoView({ block: "start", behavior: how || smooth() });
  }
  // Cloud provider privacy is a part of stage 4 with its own address, `#retention`.
  function showRetention(how) {
    if (U.modal) closeSetup();
    set({ tab: "config", spy: 4 }); pinned = true; unpinSoon();
    byId("ret-t").focus({ preventScroll: true }); byId("retention").scrollIntoView({ block: "start", behavior: how || smooth() });
  }
  // Pending edits are a part of stage 5: `#proposals`, or `#proposals/<id>` for one edit. Only an address with a valid name counts.
  function editLink() { var m = /^#proposals(?:\/(prop_[A-Za-z0-9_-]{1,64}))?$/.exec(location.hash); return m ? m[1] || "*" : ""; }
  function showEdits(want, how) {
    var i = want === "*" ? 0 : edits.items.map(function (p) { return p.proposal_id; }).indexOf(want), p = edits.items[i];
    if (U.modal) closeSetup();
    edits.want = want; if (p) delete edits.open[p.proposal_id];
    set({ tab: "config", spy: 5 }); pinned = true; unpinSoon();
    byId("prop-t").focus({ preventScroll: true });
    // A card further down gets the scroll itself, so the edit you asked for is in view.
    (i > 0 && all("#proposals .ed")[i] || byId("proposals")).scrollIntoView({ block: "start", behavior: how || smooth() });
  }
  function showPlace(n) {
    set({ spy: n }); pinned = true; unpinSoon();
    var part = byId("part-" + PLACES[n - 1][0]), more = part.querySelector(".more-card"); if (more) more.open = true;
    part.querySelector(".part-t").focus({ preventScroll: true }); part.scrollIntoView({ block: "start", behavior: smooth() });
  }
  function openGuide(key) {
    var open = !shown(key); if (/^tee\|/.test(key)) U.teeShut = !open && !ready("tee");
    set({ guide: open ? key : U.guide === key ? "" : U.guide });
    var g = open && all((U.modal ? "#setup" : "#app") + " .guide").filter(function (x) { return x.offsetParent && x.getAttribute("data-guide") === key; })[0]; if (!g) return;
    var first = g.querySelector(".guide-r button, .guide-r input"); if (first) first.focus({ preventScroll: true });
    g.scrollIntoView({ block: "nearest", behavior: smooth() });
  }
  function setTheme(v) { document.documentElement.setAttribute("data-theme", v === "dark" ? "dark" : "light"); }

  // ---- Actions: every button names one of these in `data-act` ----
  var ACTS = {
    setup: openSetup, close: closeSetup,
    start: function () { closeSetup(); set({ tab: "config" }); toast(privReady() ? "Privacy Shield is ready" : "Privacy Shield is ready. Sensitive files wait " + ON_HOST + " until you connect a model."); },
    customize: function () { closeSetup(); showStage(1, "auto"); focusOn("#stage-t-1"); },
    theme: function () { var v = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark"; setTheme(v); kept("theme", v); render(); },
    agentprompt: function () { copyText(AGENT_PROMPT); },
    reload: function () { location.reload(); },
    // The new tab starts at its top, but the tabs stay where you clicked them.
    tab: function (v) { set({ tab: v, guide: "", spy: 1 }); window.scrollTo(0, Math.min(window.scrollY, byId("workbench").offsetTop)); if (v === "activity") loadActivity(); },
    stage: function (v, k, node, e) { if (e) e.preventDefault(); showStage(Number(v)); },
    retention: function (v, k, node, e) { if (e) e.preventDefault(); showRetention(); },
    proposals: function (v, k, node, e) { if (e) e.preventDefault(); showEdits("*"); },
    edit: function (id) { edits.items.forEach(function (p, i) { if (p.proposal_id === id) edits.open[id] = !editOpen(p, i); }); render(); },
    apply: function (id) { sendEdit(id, "apply", false); },
    force: function (id) { sendEdit(id, "apply", true); },
    discard: function (id) { sendEdit(id, "reject", false); },
    "reload-edits": function () { if (LIVE) { edits.done = null; run("edits", "edits", loadEdits); } },
    jump: function (v, k, node, e) { e.preventDefault(); showPlace(Number(v)); },
    copy: function (v) { copyText(v, U.bug && v === U.bug.markdown ? "report" : ""); },
    guide: openGuide,
    agent: function (v) { set({ agent: v }); }, filter: function (v) { set({ filter: v }); },
    adding: function (v) { delete U.errors.folder; set({ adding: v }); if (v) focusOn((U.modal ? "#setup" : "#app") + ' [data-form="folder"] input'); },
    skiptools: function () { kept("tools-skipped", "1"); set({ skip: true, tools: false }); },
    "reload-activity": function () { run("activity", "activity", function () { return loadActivity(); }); },
    yes: function () { var f = onYes; byId("ask").close(); if (f) f(); }, no: function () { byId("ask").close(); },

    set: function (v, k) {
      var patch = {}; patch[k] = k === "sandbox_prefer_deterministic_tables" || k === "enable_ocr_fallback" ? v === "on" : v; save(patch, "", k);
    },
    num: function (v, k) { var patch = {}; patch[k] = Number(v); save(patch); },
    flip: function (k, x, node) { var patch = {}; patch[k] = node.getAttribute("aria-checked") !== "true"; save(patch, "", k); },
    unflip: function (k, x, node) { var patch = {}; patch[k] = node.getAttribute("aria-checked") === "true"; save(patch, "", k); },
    lock: function () {
      if (cfg("lockdown") === true) { save({ lockdown: false }, "Unlocked. Browser and Desktop Control stay off until you turn them on.", "lockdown"); return; }
      ask("Lock all prompts to " + THIS_MAC + "?", "Cloud AI, web search, Browser and Desktop Control, code, edits, and subagents stop now. When you unlock, these settings go back to their defaults.", "Lock all prompts", function () { save({ lockdown: true }, "Locked. All prompts stay " + ON_HOST + ".", "lockdown"); });
    },
    det: function (v, k) {
      var patch = {}; patch[k === "newmean" ? "newmean_pii_enabled" : "gliner_auto_learn_enabled"] = v === "on";
      if (v === "on") patch.mask_third_party_details = true;
      save(patch, (k === "newmean" ? "newmean-pii" : "GLiNER") + (v === "on" ? " is on" : " is off"));
    },
    gliner: function () { run("gliner", "gliner", LIVE ? function () { return request(BASE + "/gliner/run", {}); } : preview({ new_names_added: 3 }), function (r) { toast(plural(num(r.new_names_added), "new name", "new names") + " learned"); loadCaps().then(render, render); }); },
    scan: function (v) { save({ reconciler_review_mode: v === "on" ? "auto" : "off" }); },
    priv: function (v, where) {
      save({ private_files_mode: v === "tee" ? "tee_or_zdr" : "local_only" }).then(function (ok) { var key = (v === "tee" ? "tee|" : "chat|") + where; if (ok && !privReady() && !shown(key)) openGuide(key); });
    },
    provider: function (v) {
      var patch = { tee_provider: v }; if (v === "custom_tee_proxy") patch.tee_proxy_url = cfg("tee_proxy_url") || "http://127.0.0.1:3301/v1";
      save(patch, "", "tee").then(newModels);
    },
    teecheck: function () {
      delete U.errors.tee;
      loadHealth().then(function () { return teeHealth() ? true : diagnose("doctor"); }).then(function (r) {
        if (!r) U.errors.tee = U.errors.doctor;
        // Doctor looks at the proxy only when a setting uses it.
        else if (LIVE && !teeHealth() && !teeCheck(r)) U.errors.tee = privMode() === "tee" ? "Doctor did not check the proxy. Check again, or run Doctor in Advanced to see why." : "Switch Sensitive file handling to Private Cloud AI (TEE) first, then select Check again.";
        else if (teeNoKey()) U.errors.tee = "The proxy runs, but it has no API key yet. Save your key in `" + TEES[teeId()].key + "`, then check again.";
        else if (teeState()[0]) U.errors.tee = "The proxy does not answer yet. Start it, then check again.";
        else { U.teeShut = false; if (/^tee\|/.test(U.guide)) U.guide = ""; toast(TEES[teeId()].name + " is connected"); }
        render();
        if (!U.errors.tee) focusOn((U.modal ? "#setup" : "#app") + " .tee-on button");
      });
    },
    recheck: function (id) { run("caps", "caps", id === "perm" ? checkDesktop : loadCaps, function () { if (id === "perm" && U.perm === "restart") return; toast(ready(id) ? "Ready" : LIVE ? "Not found yet. Finish the step, then check again." : "A preview cannot check your Mac."); if (ready(id)) U.guide = ""; }).then(function () { if (U.errors.caps) { toast(U.errors.caps); delete U.errors.caps; } }); },
    permit: function (v) { if (!LIVE) { toast("A preview cannot ask macOS."); return; } request(BASE + "/desktop/request-permission", { permission: v }).then(function () { toast("Follow the question from macOS, then select **Check again**."); return loadCaps().then(render); }).catch(function (e) { toast(e.message); }); },
    fill: function (v, kind, node) { var f = node.closest("form"); f.elements.url.value = v; if (/:11434$/.test(v) && !f.elements.model.value) f.elements.model.value = "gemma4:12b"; f.elements.model.focus(); },
    pickmodel: function (v, kind, node) { node.closest("form").elements.model.value = v; },
    safetools: function () {
      var show = function () { set({ tools: true, skip: false }); loadHealth(); };
      if (recommended()) { show(); return; }
      save({ web_search_policy_mode: "auto_minimize", sandbox_prefer_deterministic_tables: true, browser_interaction_mode: "read_only", desktop_control_mode: "inspect" }, "Recommended Safe Tools are on").then(function (ok) { if (ok) show(); });
    },

    retdone: function (id) {
      if (!LIVE) return;
      var ids = terms("cloud_retention_checked_providers"), on = ids.indexOf(id) >= 0;
      save({ cloud_retention_checked_providers: on ? ids.filter(function (x) { return x !== id; }) : ids.concat(id) }, on ? "Not marked as done" : "Marked as done", "retention").then(function (ok) { if (!ok) stay(); });
      // The last tick folds the checklist into one line, and a removed tick opens it again. The keyboard focus stays with this provider.
      function stay() { var at = (U.modal ? "#setup" : "#app") + " [data-key=" + JSON.stringify("ret-" + id) + "] "; focusOn(at + "> summary, " + at + "[role=checkbox]"); }
      stay();
    },
    retcheck: function () { if (LIVE) run("retcheck", "retention", function () { return request(BASE + "/retention"); }, function (r) { keepRetention(r); toast("Checked " + ON_HOST); }); },
    retfix: function (id) {
      if (LIVE) run("retfix", "retention", function () { return request(BASE + "/retention/apply-cli", { provider_id: id }); }, function (r) {
        var n = list(r.applied).length; keepRetention(r.updated_status);
        toast(n ? "Telemetry is off in " + plural(n, "local tool", "local tools") + ". Restart open sessions to use this." : "Nothing to fix");
      });
    },

    explore: function (v) { var p = v.split("\n"), x = files[p[0]]; if (x && x.show === p[1]) { x.show = ""; render(); } else if (p[1] === "blocked") { files[p[0]] = Object.assign(x || { files: [], q: "", seq: 0 }, { show: "blocked" }); render(); } else loadFiles(p[0], p[1], ""); },
    show: function (v, id) { files[id].show = v; render(); },
    file: function (v, k) { var cut = k.indexOf("\n"); markFile(k.slice(0, cut), k.slice(cut + 1), v); },
    resync: function (id) { syncFolder(id, "**" + id + "** is in sync"); },
    unsync: function (id) {
      ask("Stop syncing " + id + "?", "This removes the masked copy, so your AI no longer sees this folder. Your own files do not change.", "Stop syncing", function () {
        delete U.errors["folder:" + id]; work[id] = "remove"; render();
        (LIVE ? request(BASE + "/mirrors/remove", { project_id: id }) : preview()()).then(function () { delete work[id]; delete files[id]; folders.items = folders.items.filter(function (m) { return m.project_id !== id; }); toast("**" + id + "** is no longer synced"); loadFolders(); render(); }, function (e) { delete work[id]; U.errors["folder:" + id] = e.message; render(); });
      });
    },
    rm: function (word, key) {
      function go() { saveList(key, terms(key).filter(function (w) { return w !== word; })); focusOn((U.modal ? "#setup" : "#app") + ' [data-form="list:' + key + '"] input'); }
      if (key !== "desktop_blocked_apps" || !CORE_APPS.some(function (a) { return same(a, word); })) { go(); return; }
      ask("Remove " + word + " from Always blocked?", "This app can show your passwords or control your Mac." + (permanent(word) ? " It is also on a permanent safety list, so your AI still cannot use it." : " Your AI could then see it.") + " We recommend that you keep it in this list.", "Remove " + word, go);
    },
    restoreapps: function () { var own = terms("desktop_blocked_apps").filter(function (a) { return !DEFAULT_APPS.some(function (b) { return same(a, b); }); }); save({ desktop_blocked_apps: DEFAULT_APPS.concat(own) }, "The default apps are blocked again" + (own.length ? ". Your own entries stay." : ""), "desktop_blocked_apps"); },
    encrypt: function (v) {
      function go() {
        run("encrypt", "encrypt", LIVE ? function () { return request(BASE + "/mirrors/encrypt", { enable: v === "on" }); } : preview({ encrypt_pseudonym_maps: v === "on" }), function (r) {
          truth = Object.assign({}, truth, { encrypt_pseudonym_maps: r.encrypt_pseudonym_maps === true }); settle();
          if (!LIVE) folders.items.forEach(function (m) { m.encrypted = v === "on"; });
          if (r.ok === false) U.errors.encrypt = "Some folders were not changed. Resync them, then try again."; else toast(v === "on" ? "Saved maps are encrypted" : "Saved maps are no longer encrypted");
          loadFolders();
        });
      }
      if (v === "on") go(); else ask("Turn off encryption?", "The maps then hold your real names as plain text " + ON_HOST + ".", "Turn off", go);
    },
    diag: function (id) { diagnose(id); },
    bug: function () {
      var demo = { markdown: "# Privacy Shield bug report (example)\n\n- Self-test: 8 passed\n- Doctor: 14 passed\n", github_issue_url: REPO && REPO + "/issues/new" };
      run("bug", "bug", LIVE ? function () { return request(DIAG + "/bug-report", {}); } : preview(demo), function (r) { U.bug = { markdown: plain(r.markdown), url: r.github_issue_url }; copyText(U.bug.markdown, "report"); });
    }
  };

  // ---- Forms ----
  var FORMS = {
    list: function (f, key) {
      var input = f.elements.q, v = input.value.trim().replace(/\s+/g, " "); if (!v) { input.focus(); return; }
      if (terms(key).some(function (w) { return same(w, v); })) { input.value = ""; toast("Already in the list"); return; }
      input.value = "";
      saveList(key, terms(key).concat(v)).then(function (ok) { if (!ok && !input.value) input.value = v; });
    },
    folder: function (f) { var v = f.elements.q.value.trim(); if (v) addNewFolder(v, f.elements.q); else f.elements.q.focus(); },
    find: function (f, id) { loadFiles(id, files[id].show, f.elements.q.value.trim()); },
    endpoint: function (f, kind) {
      var patch = {}, key = "local_" + kind; patch[key + "_url"] = f.elements.url.value.trim(); patch[key + "_model"] = f.elements.model.value.trim();
      save(patch, "", key).then(function (ok) {
        if (!ok) return;
        if (!LIVE) { toast("A preview does not check your Mac."); return; }
        loadHealth().then(function () { var h = health(kind); toast(h[0] ? "Saved. Status: " + h[1].toLowerCase() + "." : "Saved. The model is ready."); });
      });
    },
    teeurl: function (f) { save({ tee_provider: "custom_tee_proxy", tee_proxy_url: f.elements.q.value.trim() }, "Proxy address saved", "tee").then(newModels); },
    endpoints: function (f) {
      var patch = {}; all("[name]", f).forEach(function (n) { var v = n.value.trim(); if (v !== String(cfg(n.name) || "")) patch[n.name] = v; });
      if (!Object.keys(patch).length) { toast("Nothing changed"); return; }
      save(patch, "Endpoints saved", "endpoints").then(newModels);
    }
  };

  // ---- Listeners: a few on the page, none in the markup ----
  function split(name) { var cut = name.indexOf(":"); return cut > 0 ? [name.slice(0, cut), name.slice(cut + 1)] : [name, ""]; }
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-act]"); U.touched = true;
    if (!b) { if (e.target === byId("veil")) closeSetup(); return; }
    var p = split(b.getAttribute("data-act")); if (has(ACTS, p[0])) ACTS[p[0]](b.getAttribute("data-v"), p[1], b, e);
  });
  document.addEventListener("submit", function (e) { e.preventDefault(); var p = split(e.target.getAttribute("data-form") || ""); if (has(FORMS, p[0])) FORMS[p[0]](e.target, p[1]); });
  document.addEventListener("keydown", function (e) {
    var at = e.target && e.target.closest ? e.target : document.body, node = at.closest("g.node");
    U.touched = true;
    if (node && (e.key === "Enter" || e.key === " ")) { ACTS[node.getAttribute("data-act")](node.getAttribute("data-v"), "", node, e); return; }
    if (e.key === "Escape") {
      if (byId("ask").open || document.querySelector(".pop:popover-open")) return;
      if (U.adding) set({ adding: "" }); else if (U.guide) set({ guide: "" }); else if (U.prompt) set({ prompt: false }); else if (U.modal) { e.preventDefault(); closeSetup(); }
      return;
    }
    var step = lookup({ ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }, e.key, 0), group = step && at.matches("[role=tab], [role=radio]") && at.closest("[role=tablist], [role=radiogroup]");
    if (!group) return;
    e.preventDefault();
    var items = all("[role=tab], [role=radio]", group), next = items[(items.indexOf(at) + step + items.length) % items.length];
    next.focus(); next.click();
  });
  document.addEventListener("toggle", function (e) {
    var p = e.target; if (!p.matches || !p.matches(".pop") || e.newState !== "open") return;
    var r = document.querySelector('[popovertarget="' + p.id + '"]').getBoundingClientRect(), below = r.bottom + 9;
    p.style.left = Math.max(12, Math.min(r.left - 14, window.innerWidth - p.offsetWidth - 12)) + "px";
    p.style.top = Math.max(8, below + p.offsetHeight > window.innerHeight ? r.top - p.offsetHeight - 9 : below) + "px";
  }, true);
  window.addEventListener("scroll", function () {
    if (pinned) { unpinSoon(); return; }
    if (!SPOTS[U.tab] || U.modal) return;
    var found = 1, spots = all(SPOTS[U.tab]);
    spots.forEach(function (s, i) { if (s.getBoundingClientRect().top < window.innerHeight * 0.35) found = i + 1; });
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4) found = spots.length;
    if (found !== U.spy) set({ spy: found });
  }, { passive: true });
  window.addEventListener("hashchange", function () { if (location.hash === "#setup") openSetup(); if (location.hash === "#retention") showRetention(); openEditLink(); });
  // The page can be open already when your agent makes an edit, so a link to an edit also asks for the newest list.
  function openEditLink() {
    var want = editLink(); if (!want) return;
    var known = want === "*" ? edits.items.length : editBy(want);
    showEdits(want); loadEdits().then(function () { if (!known && U.spy === 5 && editLink() === want) showEdits(want); });
  }
  var seenAt = Date.now();
  document.addEventListener("visibilitychange", function () { poll(); if (!document.hidden && Date.now() - seenAt > 15000) { seenAt = Date.now(); refresh(); } });

  // ---- Start ----
  setTheme(kept("theme") || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  U.tee = LIVE && Date.now() - Number(kept("tee-at")) < 864e5 ? kept("tee") : "";  // One day; then check again.
  U.skip = LIVE && kept("tools-skipped") === "1";
  // The page loaded itself again after a restart of the gateway: go on where you were.
  var back = LIVE ? kept("resume") : "";
  if (back) { kept("resume", ""); if (back === "setup") U.tools = true; else if (back !== "page" && !(ready("perm") && /^perm\|/.test(back))) U.guide = back; }
  render();
  if (back && ready("perm")) toast("Ready");
  if (location.hash === "#setup") openSetup();
  if (location.hash === "#retention") showRetention("auto");
  if (editLink()) showEdits(editLink(), "auto");
  function editsAgain() { if (editLink() && U.spy === 5 && !U.touched) showEdits(editLink(), "auto"); }
  loadFolders().then(function (known) {
    render();
    // This link goes to one part. The folders above it just changed the page height, so go there again unless you moved on.
    if (location.hash === "#retention") { if (U.spy === 4 && !U.touched) showRetention("auto"); return; }
    if (editLink()) { editsAgain(); return; }
    // A new install has no folders yet. The setup then opens once, unless you closed it before or already started.
    if (LIVE && known && !folders.items.length && !U.touched && !kept("setup-dismissed")) openSetup();
  });
  loadEdits().then(editsAgain); loadActivity(); loadHealth();
  if (LIVE) loadCaps().then(render, function () { /* The page keeps the capabilities it came with. */ });
})();
"""


def _default_preview_control_state() -> dict[str, Any]:
    """Static read-only dashboard preview metadata used when rendering offline exports."""
    recs: list[dict[str, Any]] = [
        {
            "id": "open_live_control_center",
            "severity": "info",
            "category": "setup",
            "title": "Open the dashboard in your own Privacy Shield to save changes",
            "detail": "Start Privacy Shield and open /dashboard. There you can save settings, check local models and test text.",
            "impact": "All controls work, and everything stays on your computer.",
            "action_label": None,
            "patch": None,
        }
    ]
    return {
        "settings": {
            "default_engine": "frontier_masked",
            "private_files_mode": "local_only",
            "mask_third_party_details": True,
            "schema_exec_alias_columns": True,
            "execution_lane": "masked_mirror",
            "lockdown": False,
            "custom_strip_terms": [],
            "extra_system_prompt": "",
            "local_chat_url": "http://127.0.0.1:8080",
            "local_chat_model": "local-reader",
            "local_vision_url": "http://127.0.0.1:8788",
            "local_vision_model": "gemma-4-12b-vision",
            "default_cloud_target": "frontier-airlock",
            "mirror_mode": "persistent",
            "mirror_auto_onboard_projects": True,
            "mirror_strict_allowlist": [],
            "mirror_strict_additions": [],
            "encrypt_pseudonym_maps": False,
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
            "browser_interaction_mode": "off",
            "desktop_control_mode": "off",
            "desktop_allowed_apps": [],
            "sandbox_allow_edits": True,
            "sandbox_preflight_approval": False,
            "sandbox_max_turns": 8,
            "sandbox_max_wall_seconds": 900,
            "sandbox_inherit_workspace_rules": True,
            "image_policy_mode": "ask",
            "enable_ocr_fallback": True,
            "web_search_policy_mode": "auto_minimize",
            "web_search_backend": "duckduckgo",
            "searxng_url": "",
            "browser_desktop_access_mode": "ask_first",
            "browser_allowed_domains": [],
            "browser_blocked_domains": [],
            "desktop_blocked_apps": list(DEFAULT_DESKTOP_BLOCKED_APPS),
            "openweight_zdr_model": "gemma4-31b",
            "tee_provider": "tinfoil",
            "tee_proxy_url": "http://127.0.0.1:3301/v1",
            "gliner_auto_learn_enabled": True,
            "newmean_pii_enabled": True,
        },
        "advisor": {
            "active_option": "frontier_masked",
            "summary_headline": (
                "Choose the engine that fits each task: Local AI for Sensitive files and offline work, "
                "Private Cloud AI (TEE) when you need a confidential hardware enclave or contractual zero data retention, "
                "and Frontier AI (Masked) for complex multi-file coding and synthesis."
            ),
            "options": [
                {
                    "id": "local_only",
                    "rank": 1,
                    "title": "Local AI",
                    "badge": "Local only",
                    "privacy_label": "Local only",
                    "leaves_machine": "Runs strictly on this computer. Files, screenshots, web synthesis, and Sensitive files stay local.",
                    "best_for": [
                        "Sensitive files: personal, health, finance & HR notes",
                        "Web Search synthesis & PII-scrubbed fact lookup",
                        "Vision/OCR document reading on this computer",
                        "Optional local Browser & Desktop add-on (Lane 2)",
                    ],
                    "tradeoff": "Lower multi-file coding/reasoning ceiling than frontier models; ideal for Sensitive files and Safe Tools.",
                    "settings_patch": {"default_engine": "local_only", "private_files_mode": "local_only"},
                    "active": False,
                },
                {
                    "id": "tee_or_zdr",
                    "rank": 2,
                    "title": "Private Cloud AI (TEE)",
                    "badge": "Private Cloud (TEE)",
                    "privacy_label": "Private Cloud (TEE)",
                    "leaves_machine": "Hard-stripped task context sent to a verified local E2EE TEE proxy (tinfoil-proxy / maple-proxy) or fallback OpenRouter :tee / Policy ZDR model.",
                    "best_for": [
                        "Opt-in Sensitive file handling when Local AI is not strong enough (use Tinfoil or Maple Verified E2EE)",
                        "Fast self-contained prose, editing & launch copy",
                        "Backup when frontier subscription quota is limited",
                    ],
                    "tradeoff": "Trails Frontier AI on complex multi-file debugging; OpenRouter :tee terminates HTTPS before the enclave while Tinfoil/Maple verify attestation locally.",
                    "settings_patch": {"default_engine": "tee_or_zdr"},
                    "active": False,
                },
                {
                    "id": "frontier_masked",
                    "rank": 3,
                    "title": "Frontier AI (Masked)",
                    "badge": "Frontier (Masked)",
                    "privacy_label": "Frontier (Masked)",
                    "leaves_machine": "Only masked stand-ins from the Masked Mirror leave (secrets, bank accounts, IDs, cards, local paths, and Sensitive files stay blocked); real details are restored locally.",
                    "best_for": [
                        "Complex multi-repo coding, debugging & architecture reviews",
                        "Cross-note knowledge vault synthesis & project planning",
                        "Nuanced multilingual reasoning with OS-sandboxed mirror edits",
                    ],
                    "tradeoff": "Higher latency per multi-turn run than single-shot cloud; Sensitive files stay on Local AI (or opt-in Private Cloud AI (TEE)).",
                    "settings_patch": {"default_engine": "frontier_masked"},
                    "active": True,
                },
            ],
            "benchmarks": [
                {"surface": "Sensitive files (health, tax, diary)", "local": "Local only", "openweight_zdr": "Opt-in Private Cloud (TEE)", "masked_frontier": "Blocked (stays Local only)", "winner": "local_only", "winner_label": "Local AI", "guidance": "Sensitive files stay on Local AI by default, or opt into Private Cloud AI (TEE). Never sent to Frontier."},
                {"surface": "Multi-Repo Coding & Infra", "local": "Local only", "openweight_zdr": "Private Cloud (TEE)", "masked_frontier": "Frontier (Masked) · ~140s", "winner": "frontier_masked", "winner_label": "Frontier AI (Masked)", "guidance": "Frontier (Masked) leads on complex multi-file debugging; Private Cloud (TEE) works well on single-file edits."},
                {"surface": "Vault & Knowledge Synthesis", "local": "Local only", "openweight_zdr": "Private Cloud (TEE) · ~46s", "masked_frontier": "Frontier (Masked) · ~145s", "winner": "frontier_masked", "winner_label": "Frontier AI (Masked)", "guidance": "The Masked Mirror keeps third-party names, contacts, and places masked while Dates & Amounts stay plain."},
                {"surface": "Web Search & Fact Fetch", "local": "90% · 8.0s · Local only", "openweight_zdr": "80–90% · 10.6s", "masked_frontier": "90% · +masking", "winner": "local_only", "winner_label": "Local AI", "guidance": "Logged-out public web search cleans PII from queries before sending and uses zero cookies."},
                {"surface": "Interactive Web Browse (Optional Add-on)", "local": "83% (100% forms) · 6.6s · Local only", "openweight_zdr": "67% · 6.3–12.3s", "masked_frontier": "Blocked in Lane 1", "winner": "local_only", "winner_label": "Lane 2 · Local Hands", "guidance": "Off by default; runs locally in Lane 2 with 1-click confirmation before pay, send, submit, delete, or upload."},
                {"surface": "Vision & Document OCR", "local": "100% recall · 0.2–14s · Local only", "openweight_zdr": "Ask before cloud", "masked_frontier": "Local OCR first", "winner": "local_only", "winner_label": "Local AI", "guidance": "Local OCR and local Vision read images first; cloud vision runs only when you explicitly approve."},
                {"surface": "Desktop Control (Optional Add-on)", "local": "100% (AX+SoM, 1.6s) · Local only", "openweight_zdr": "100% SoM (1.0s)", "masked_frontier": "Lane 3 single-app opt-in", "winner": "local_only", "winner_label": "Lane 2 · Local Hands", "guidance": "Off by default with zero Screen Recording or Accessibility permissions needed for core setup; sensitive system apps are always blocked."},
            ],
        },
        "hard_locked_entities": ["SECRET", "IBAN", "NATIONAL_ID", "CARD", "LOCAL_PATH"],
        "tunable_entities": ["PERSON", "EMAIL", "PHONE", "ORG", "LOC", "DATE", "AMOUNT"],
        "locked_invariants": [
            {"id": "hard_secret_redaction", "label": "Secrets, IBANs, National IDs, Cards & Local Paths", "status": "LOCKED · Always Strip", "detail": "Permanently removed before any cloud handoff."},
            {"id": "outbound_leak_guard", "label": "Leak check before every send", "status": "LOCKED · Always On", "detail": "A second scan stops the request locally if a secret is still in it."},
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


# Ledger notes can state egress as a byte count. The page says it in plain words.
_ZERO_EGRESS_RE = re.compile(r"\b0 (?:bytes (?:left|out|sent)|cloud bytes(?: (?:left|out|sent))?)\b", re.IGNORECASE)

_SHIELD_ICON = (
    '<svg class="i" viewBox="0 0 24 24" aria-hidden="true">'
    '<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8-7.5 9.5-4.3-1.5-7.5-4.9-7.5-9.5V6zM8.8 12l2.2 2.2 4.2-4.4"></path></svg>'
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
    """Render the self-contained, CSP-hardened dashboard (Configuration, Activity, Advanced and Setup).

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
        else _default_preview_control_state()
    )
    state_shield_events = eff_control_state.pop("shield_events", None)
    eff_control_state.pop("analytics", None)  # already in the payload once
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
                key: {"status": "online", "latency_ms": latency, "models": list(models)}
                for key, latency, models in (
                    ("local_chat", 38, ("qwen4-q4", "gemma-4-12b", "local-reader")),
                    ("local_vision", 41, ("gemma-4-12b-vision", "holo-3.1-9b")),
                )
            },
        )
        eff_control_state.setdefault("capabilities", dict(SYNTHETIC_DEMO_CAPABILITIES))
        if not safe_ctrl_token:
            eff_control_state["cloud_retention"] = dict(SYNTHETIC_DEMO_CLOUD_RETENTION)
        if not isinstance(control_state, Mapping):
            # The export filter empties every app list. This one is the public default, not a user's own.
            eff_control_state["settings"] = {
                **eff_control_state["settings"],
                "local_chat_model": "qwen4-q4",
                "desktop_blocked_apps": list(DEFAULT_DESKTOP_BLOCKED_APPS),
            }
        eff_control_state.setdefault(
            "shadow_ab_summary",
            {
                "total_runs": 24,
                "mean_vault_recall_pct": 92,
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
        "repo_url": _resolve_repo_url(),
        "default_desktop_blocked_apps": list(DEFAULT_DESKTOP_BLOCKED_APPS),
    }
    if is_demo and not safe_ctrl_token:
        payload["demo_lists"] = build_synthetic_demo_lists()
    csp = dashboard_csp_header()
    safe_title = html.escape(title, quote=True)
    safe_sub = html.escape(subtitle, quote=True)
    data_json = _ZERO_EGRESS_RE.sub("Nothing left", _escape_json_for_script_tag(payload))
    # Without a control token nothing can be saved, so the page says that it is a preview.
    preview_badge = (
        ""
        if safe_ctrl_token
        else (
            f'<span class="badge b-off" title="{"Synthetic Demo Data" if is_demo else "Saved copy"}. '
            'Nothing you change here is saved.">Preview</span>'
        )
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{html.escape(csp, quote=True)}">
<title>{safe_title}</title>
<link rel="icon" href="data:,">
<style>{_DASHBOARD_CSS}</style>
</head>
<body>
<div class="wrap" id="app">
  <header class="top">
    <div class="brand">{_SHIELD_ICON}<div><div class="brand-t"><h1>{safe_title}</h1>{preview_badge}</div><div class="subtitle">{safe_sub}</div></div></div>
    <div class="header-actions" id="header-actions"></div>
  </header>
  <div id="notice"></div>
  <main class="workbench" id="workbench">
    <div class="rail">
      <nav class="tab-nav" id="tabs" role="tablist" aria-label="Privacy Shield sections"></nav>
      <div id="rail"></div>
    </div>
    <div>
      <div id="view-config" role="tabpanel" aria-labelledby="tab-config"></div>
      <div id="view-activity" role="tabpanel" aria-labelledby="tab-activity" hidden></div>
      <div id="view-advanced" role="tabpanel" aria-labelledby="tab-advanced" hidden></div>
    </div>
  </main>
  <noscript><p>This page needs JavaScript. It loads nothing from the internet.</p></noscript>
  <footer class="foot"><span>AI Privacy Kit ({DASHBOARD_SCHEMA_VERSION})</span><span>This page loads nothing from the internet.</span></footer>
</div>
<div class="veil" id="veil">
  <div class="setup" id="setup" role="dialog" aria-modal="true" aria-labelledby="setup-title">
    <div class="setup-h">{_SHIELD_ICON}<h2 id="setup-title" tabindex="-1">Set up Privacy Shield</h2><span id="setup-sum"></span><button type="button" class="btn-agent" data-act="agentprompt"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M11 3.5l1.9 5.6 5.6 1.9-5.6 1.9L11 18.5l-1.9-5.6L3.5 11l5.6-1.9zM18.5 15.5v5M16 18h5"></path></svg>Set up with my AI agent</button><button type="button" class="icon-btn" data-act="close" aria-label="Close setup"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"></path></svg></button></div>
    <div class="setup-b" id="setup-scroll" tabindex="-1">
      <div id="setup-prompt"></div>
      <div class="heads" aria-hidden="true"><span>What you do</span><span>What this protects</span></div>
      <div id="setup-rows"></div>
    </div>
    <div class="setup-f" id="setup-foot"></div>
  </div>
</div>
<dialog class="askbox" id="ask" aria-labelledby="ask-body"><div id="ask-body"></div></dialog>
<div class="sr-only" id="copy-host"></div>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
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
