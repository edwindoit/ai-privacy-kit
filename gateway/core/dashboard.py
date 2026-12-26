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
            "leaves_machine_summary": "0 bytes left this computer. The leak check found a secret and stopped the request.",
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
            "leaves_machine_summary": "0 bytes left this computer. The daily summary was made here, without your personal chats.",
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
            "leaves_machine_summary": "0 bytes left this computer. The masked text waits for your OK.",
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
            "leaves_machine_summary": "0 bytes left this computer. Your Blocked words were removed before approval.",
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
            "leaves_machine_summary": "0 bytes left this computer. Your local-only setting refused the cloud.",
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
            "leaves_machine_summary": "0 bytes left this computer. Work messages were searched and masked here.",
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
            "leaves_machine_summary": "0 bytes left this computer. You chose an answer from your Local LLM.",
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
            "leaves_machine_summary": "0 bytes left this computer. A question about a private chat was refused.",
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
            "tracked_files": len(SYNTHETIC_DEMO_FILES[project_id]),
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


def _sanitize_exported_value(value: Any, *, key_name: str = "") -> Any:
    """Recursively strip tokens, custom_strip_terms, file labels/reasons, and raw shield originals for shareable exports."""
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
            ):
                out[k] = []
                continue
            if k_low == "strict_reasons":
                out[k] = {}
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
        session_id = _text(event.get("session_id"), 128)
        tool_name = _text(event.get("tool_name"), 40)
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
  --bg: #ffffff; --surface: #ffffff; --surface-2: #eef3f1; --border: #cbd8d4; --text: #1d2b29; --muted: #526661;
  --accent: #1c6b5a; --accent-ink: #ffffff; --accent-soft: #e3efeb;
  --marker: #ffe39a; --marker-ink: #4a3500; --tape: #1d2b29; --tape-ink: #ffffff;
  --good: #1c6b5a; --good-soft: #dfeeea; --info: #2b5f8f; --info-soft: #e0ebf6; --ask: #805000; --ask-soft: #fbf0d8;
  --warn: #a33a2c; --warn-soft: #fbe7e3; --violet: #6a4fa3; --violet-soft: #ebe5f7;
  --c1: #0b9478; --c2: #e8930c; --c3: #257de0; --c4: #d8432f; --knob: #ffffff;
  --lift: 0 1px 1px rgba(29,43,41,.10); --lift-2: 0 3px 10px rgba(29,43,41,.16); --float: 0 10px 32px rgba(0,0,0,.20);
  --r: 10px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #141c1d; --surface: #1a2325; --surface-2: #232f31; --border: #3d4f51; --text: #e8efed; --muted: #a6b7b3;
    --accent: #7fd0b8; --accent-ink: #10231e; --accent-soft: #21383a;
    --marker: #5c4a17; --marker-ink: #ffe9b0; --tape: #e8efed; --tape-ink: #141c1d;
    --good: #8bd6bf; --good-soft: #213d38; --info: #9cc5ec; --info-soft: #20374b; --ask: #f0c675; --ask-soft: #3b3220;
    --warn: #f3a598; --warn-soft: #452a26; --violet: #c5b2ee; --violet-soft: #372e4d;
    --c1: #00a888; --c2: #d28e05; --c3: #338ced; --c4: #e25a4a; --knob: #10231e;
    --lift: 0 1px 1px rgba(0,0,0,.35); --lift-2: 0 3px 12px rgba(0,0,0,.45); --float: 0 12px 36px rgba(0,0,0,.55);
  }
}
* { box-sizing: border-box; min-width: 0; }
[hidden] { display: none !important; }
html { scroll-padding-top: 62px; -webkit-text-size-adjust: 100%; }
html, body {
  margin: 0; padding: 0; background: var(--bg); color: var(--text);
  font-family: var(--sans); font-size: 15px; line-height: 1.45; -webkit-font-smoothing: antialiased;
}
h1, h2, h3, h4, h5, p, dl, dd, ul, ol { margin: 0; }
h1, h2, h3, h4 { letter-spacing: -0.01em; line-height: 1.25; }
h1 { font-size: 20px; } h2 { font-size: 18px; } h3 { font-size: 15px; font-weight: 650; } h4 { font-size: 14px; }
button, input, select, textarea { font: inherit; color: inherit; }
button { cursor: pointer; }
button:disabled { cursor: not-allowed; }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
h2:focus, h3:focus { outline: none; }
.wrap { max-width: 1280px; margin: 0 auto; padding: 14px 20px 40px; }
.muted { color: var(--muted); } .small { font-size: 13px; } .mono { font-family: var(--mono); font-size: 12.5px; } .num-t { font-variant-numeric: tabular-nums; }
.grow { flex: 1 1 auto; } .push { flex: 1 1 0; }
.stack > * + * { margin-top: 14px; }
.i { flex: none; width: 17px; height: 17px; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
.i .solid { fill: currentColor; stroke: none; } .i.dots { stroke-width: 3.4; }

.bare { display: contents; } .end { margin-left: auto; }

/* ---- Top bar ---- */
header.top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 14px; }
.brand { display: flex; align-items: center; gap: 10px; margin-right: auto; }
.brand .i { width: 28px; height: 28px; color: var(--accent); }
.subtitle { color: var(--muted); font-size: 13px; }
.header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }
.pill { display: inline-flex; align-items: center; gap: 6px; padding: 3px 10px; border-radius: 99px; font-size: 12.5px; background: var(--surface-2); color: var(--muted); }
.pill.live { color: var(--good); background: var(--good-soft); }
.pill.demo { color: var(--ask); background: var(--ask-soft); }
.dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; display: inline-block; flex: none; }
.preview-note { margin-top: 6px; font-size: 13px; color: var(--muted); }
.level { display: inline-flex; align-items: center; gap: 6px; min-height: 34px; padding: 3px 9px 3px 10px; border: 1px solid color-mix(in srgb, currentColor 40%, var(--border)); border-radius: 99px; background: var(--good-soft); color: var(--good); font-size: 13px; font-weight: 650; white-space: nowrap; }
.level:hover { border-color: currentColor; } .level .i { width: 15px; height: 15px; } .level .ch { width: 11px; height: 11px; stroke-width: 2.6; }
.level[data-level="lockdown"] { background: var(--info-soft); color: var(--info); } .level[data-level="fast"] { background: var(--ask-soft); color: var(--ask); }

.btn, .btn-primary, .btn-quiet, .btn-warn {
  display: inline-flex; align-items: center; justify-content: center; gap: 7px; min-height: 34px; padding: 4px 13px; border-radius: 9px;
  font-size: 13.5px; font-weight: 600; white-space: nowrap; text-decoration: none; border: 1px solid var(--border); background: transparent; color: var(--text); transition: background .15s, border-color .15s;
}
.btn:hover:not(:disabled) { border-color: var(--accent); }
.btn[aria-pressed="true"] { background: var(--accent-soft); color: var(--accent); }
.btn-primary { background: var(--accent); color: var(--accent-ink); border-color: transparent; }
.btn-primary:hover:not(:disabled) { filter: brightness(1.08); }
.btn-quiet { border-color: transparent; color: var(--accent); padding: 4px 9px; }
.btn-quiet:hover:not(:disabled) { background: var(--accent-soft); }
.btn-warn { border-color: currentColor; color: var(--warn); }
.btn-warn:hover:not(:disabled) { background: var(--warn-soft); }
.btn:disabled, .btn-primary:disabled, .btn-quiet:disabled, .btn-warn:disabled { opacity: .5; }
.btn .i, .btn-primary .i, .btn-quiet .i { width: 15px; height: 15px; }
.icon-btn { display: inline-grid; place-items: center; flex: none; width: 34px; height: 34px; padding: 0; border: 1px solid transparent; border-radius: 9px; background: none; color: var(--muted); }
.icon-btn:hover, .icon-btn.open { color: var(--accent); background: var(--accent-soft); }
[aria-disabled="true"] { opacity: .5; cursor: progress; }
.link-btn { min-height: 24px; border: 0; background: none; padding: 0; color: var(--accent); font-weight: 600; font-size: 13.5px; text-align: left; text-decoration: none; }
.link-btn:hover { text-decoration: underline; text-underline-offset: 3px; }
p .link-btn { min-height: 0; font-size: inherit; }

/* ---- To-do strip ---- */
.todo { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; margin-top: 10px; padding: 6px 12px; border-radius: var(--r); background: var(--surface-2); font-size: 13.5px; }
.todo > .i { color: var(--accent); } .todo h2 { margin-right: 4px; font-size: 13.5px; font-weight: 650; }
.todo-item { display: inline-flex; align-items: center; max-width: 100%; border: 1px solid var(--border); border-radius: 99px; background: var(--surface); font-size: 13px; }
.todo-item:hover { border-color: var(--accent); }
.todo-go { display: inline-flex; align-items: center; gap: 7px; min-height: 30px; padding: 2px 11px; border: 0; border-radius: 99px; background: none; text-align: left; }
.todo-go em { font-style: normal; font-weight: 600; color: var(--accent); white-space: nowrap; }
.todo-x { align-self: stretch; margin-left: -6px; padding: 0 10px 0 4px; border: 0; border-radius: 99px; background: none; color: var(--muted); font-size: 16px; line-height: 1; } .todo-x:hover { color: var(--text); }

.tab-nav { display: flex; gap: 4px; margin: 8px 0 12px; border-bottom: 1px solid var(--border); }
.tab-btn { position: relative; min-height: 40px; padding: 4px 14px; border: 0; background: none; color: var(--muted); font-size: 15px; font-weight: 600; }
.tab-btn:hover { color: var(--text); }
.tab-btn[aria-selected="true"] { color: var(--accent); }
.tab-btn[aria-selected="true"]::after { content: ""; position: absolute; left: 8px; right: 8px; bottom: -1px; height: 3px; border-radius: 3px 3px 0 0; background: var(--accent); }
.tab-btn:focus-visible { outline-offset: -3px; }
.tab-count { display: inline-block; min-width: 19px; margin-left: 6px; padding: 0 6px; border-radius: 99px; background: var(--ask-soft); color: var(--ask); font-size: 12px; line-height: 19px; }

/* ---- Overview: the map on the left, settings on the right ---- */
.workbench { display: grid; grid-template-columns: 430px minmax(0, 1fr); gap: 20px; align-items: start; }
.workbench.no-map { grid-template-columns: minmax(0, 1fr); } .workbench.no-map .loop { display: none; } .workbench.no-map #stages { width: 100%; max-width: 900px; margin-inline: auto; }
.loop { position: sticky; top: 10px; margin: 0; padding: 8px 10px; border: 1px solid var(--border); border-radius: 12px; background: var(--surface); }
svg.arch { display: block; width: 100%; height: auto; max-height: max(560px, calc(100vh - 92px)); margin-inline: auto; font: 12.5px var(--sans); }
.arch text { fill: var(--text); pointer-events: none; }
.arch .h { font-weight: 650; font-size: 13px; } .arch .s, .arch .e { fill: var(--muted); }
.arch .j { fill: var(--info); font-weight: 650; font-size: 13px; } .arch .x { fill: var(--warn); }
.arch .n { fill: var(--accent-ink); font-weight: 700; font-size: 12px; } .arch .w8 { fill: var(--ask); font-weight: 650; }
.nb { fill: var(--accent); }
.frame { fill: color-mix(in srgb, var(--surface-2) 55%, transparent); stroke: color-mix(in srgb, var(--accent) 60%, var(--border)); stroke-width: 1.75; }
.tag { fill: color-mix(in srgb, var(--accent) 13%, var(--bg)); }
.bx { fill: var(--surface); stroke: var(--border); stroke-width: 1.25; transition: stroke .15s, fill .15s; }
.jail { fill: color-mix(in srgb, var(--info) 8%, transparent); stroke: var(--info); stroke-width: 2; stroke-dasharray: 7 4; }
.sp { fill: color-mix(in srgb, var(--good) 13%, var(--bg)); stroke: color-mix(in srgb, var(--good) 45%, transparent); }
.risk .sp { fill: color-mix(in srgb, var(--ask) 15%, var(--bg)); stroke: color-mix(in srgb, var(--ask) 55%, transparent); }
.shut .sp { fill: color-mix(in srgb, var(--warn) 13%, var(--bg)); stroke: color-mix(in srgb, var(--warn) 55%, transparent); }
.g { fill: none; stroke: var(--muted); stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; pointer-events: none; }
.g.m { stroke: var(--accent); } .g.a { stroke: var(--ask); } .g.r { stroke: var(--warn); } .g.b { stroke: var(--info); } .g.o { opacity: .28; } .g.w { stroke: var(--accent-ink); stroke-width: 2.4; }
.ln { fill: none; stroke: var(--muted); stroke-width: 1.7; } .wire { pointer-events: none; }
.wire.now .ln { stroke: var(--accent); stroke-width: 2.3; } .arch .wire.now .e { fill: var(--accent); }
.node { cursor: pointer; outline: none; }
.node:hover .bx, .node:hover .frame { stroke: var(--accent); }
.node.now .bx { stroke: var(--accent); stroke-width: 2; fill: color-mix(in srgb, var(--accent) 9%, var(--bg)); }
.node.now .frame { stroke: var(--accent); stroke-width: 3; fill: color-mix(in srgb, var(--accent) 7%, var(--bg)); }
.node.now .tag { fill: color-mix(in srgb, var(--accent) 24%, var(--bg)); }
.node.now .jail { stroke-width: 3.25; fill: color-mix(in srgb, var(--info) 14%, transparent); }
.node:focus-visible .bx, .node:focus-visible .frame, .node:focus-visible .jail { stroke: var(--accent); stroke-width: 3.5; }
.status-strip { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 2px 12px; margin-top: 6px; padding: 6px 4px 0; border-top: 1px solid var(--border); font-size: 12.5px; color: var(--muted); }
.status-strip span { display: inline-flex; align-items: center; gap: 6px; }
.is-good { color: var(--good); } .is-ask { color: var(--ask); } .is-warn { color: var(--warn); } .is-idle { color: var(--muted); }

.stage-bar { position: sticky; top: 0; z-index: 8; display: flex; align-items: center; gap: 4px; margin: 0 0 8px; padding: 6px 0; background: var(--bg); }
.stage-nav { flex: 1 1 auto; display: flex; flex-wrap: wrap; gap: 4px; }
.stage-nav button { flex: 1 1 auto; min-height: 32px; padding: 3px 7px; border: 1px solid var(--border); border-radius: 99px; background: var(--bg); color: var(--muted); font-size: 12.5px; font-weight: 600; white-space: nowrap; }
.stage-nav button:hover { color: var(--text); border-color: var(--accent); }
.stage-nav button.spy { color: var(--accent); border-color: var(--accent); }
.stage-nav button[aria-pressed="true"] { background: var(--accent); border-color: transparent; color: var(--accent-ink); }
.stage-nav button:focus-visible { outline-offset: -3px; }
.stage-bar .btn-quiet { min-height: 32px; padding: 3px 8px; font-size: 12.5px; }
.stage-bar .icon-btn { width: 32px; height: 32px; } #map-btn[aria-pressed="true"] { color: var(--accent); }

.stage { border: 1px solid var(--border); border-radius: 12px; background: var(--surface); padding: 9px 18px 4px; }
.stage + .stage { margin-top: 10px; }
.stage-head { display: flex; align-items: center; gap: 9px; min-height: 34px; margin-bottom: 5px; }
.stage-head .num { flex: none; display: grid; place-items: center; width: 24px; height: 24px; border-radius: 50%; background: var(--accent); color: var(--accent-ink); font-size: 13px; font-weight: 700; }
.stage-sum { flex: 1 1 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 13px; color: var(--muted); text-align: right; }
.stage-head .fold { margin-left: auto; } .fold .i { transition: transform .15s; } .fold[aria-expanded="true"] .i { transform: rotate(90deg); }
.stage.folded .stage-body, .stage.folded .stage-head > .badge { display: none; } .stage.folded .stage-head { margin-bottom: 4px; } .stage:not(.folded) .stage-sum { display: none; }

/* One setting is one row: the name and its engine on the left, the control on the right. */
.row { position: relative; display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 378px); gap: 5px 18px; align-items: center; padding: 9px 0; border-top: 1px solid var(--border); }
.row.wide { grid-template-columns: 172px minmax(0, 1fr); } .row.auto { grid-template-columns: minmax(0, 1fr) auto; } .row.full { grid-template-columns: minmax(0, 1fr); }
.row-t { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 7px; }
.ttl { display: flex; align-items: center; gap: 7px; } .ttl > .i { color: var(--accent); }
.pills { display: flex; flex-wrap: wrap; align-items: center; gap: 5px 6px; } .row-l > .pills { margin-top: 5px; }
.row-r { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 6px 10px; } .row-r > .seg { flex: 1 1 auto; }
.row-n { grid-column: 1 / -1; font-size: 13px; color: var(--muted); }
.row-b { grid-column: 1 / -1; }
.risk-line { grid-column: 1 / -1; display: flex; align-items: flex-start; gap: 7px; font-size: 13px; color: var(--ask); } .risk-line .i { width: 15px; height: 15px; margin-top: 2px; }
.sub-line { grid-column: 1 / -1; display: flex; flex-wrap: wrap; align-items: center; gap: 4px 9px; margin-top: -1px; font-size: 13px; color: var(--muted); }
.sub-line .sep::before { content: "\\00b7"; }

/* The (i) button and its popover. Both use the browser's own popover, so Escape and a click outside close them. */
.info { position: relative; flex: none; display: inline-grid; place-items: center; width: 18px; height: 18px; padding: 0; border: 1.4px solid var(--muted); border-radius: 50%; background: none; color: var(--muted); font: italic 700 11.5px/1 Georgia, serif; vertical-align: middle; }
.info::before { content: ""; position: absolute; inset: -10px; }
.info:hover, .info.open { border-color: var(--accent); color: var(--accent); background: var(--accent-soft); }
.pop { position: absolute; z-index: 30; inset: auto; margin: 0; width: max-content; max-width: min(372px, calc(100vw - 24px)); padding: 11px 14px; border: 1px solid var(--border); border-radius: var(--r); background: var(--bg); color: var(--text); box-shadow: var(--float); font: 400 13.5px/1.45 var(--sans); text-align: left; white-space: normal; letter-spacing: 0; }
.pop p + p, .pop dl + p, .pop p + dl { margin-top: 7px; } .pop b { font-weight: 650; }
.pop dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 5px 12px; } .pop dt { max-width: 130px; font-weight: 650; } .pop dd { color: var(--muted); }
.menu { min-width: 172px; padding: 5px; } .menu button { display: flex; align-items: center; gap: 9px; width: 100%; min-height: 36px; padding: 4px 10px; border: 0; border-radius: 7px; background: none; font-size: 13.5px; text-align: left; }
.menu button:hover, .menu button:focus-visible { background: var(--surface-2); outline: none; } .menu button .i { width: 15px; height: 15px; color: var(--muted); } .menu .bad, .menu .bad .i { color: var(--warn); }

/* Engine pill: one look for every model, tool and driver */
.eng { display: inline-flex; align-items: center; gap: 7px; min-height: 30px; max-width: 100%; padding: 2px 7px 2px 4px; border: 1px solid var(--border); border-radius: 99px; background: var(--surface); color: var(--text); font-size: 13px; font-weight: 600; line-height: 1.2; white-space: nowrap; box-shadow: var(--lift); vertical-align: middle; transition: border-color .15s, box-shadow .15s, transform .1s; }
.eng:hover { border-color: var(--accent); box-shadow: var(--lift-2); } .eng:active { transform: translateY(1px); box-shadow: none; }
.tile { flex: none; display: grid; place-items: center; width: 22px; height: 22px; border-radius: 50%; background: var(--good-soft); color: var(--good); } .tile .i { width: 14px; height: 14px; }
.w-web .tile, .tile.w-web { background: var(--info-soft); color: var(--info); } .w-tee .tile, .tile.w-tee { background: var(--violet-soft); color: var(--violet); } .w-os .tile, .tile.w-os { background: var(--surface-2); color: var(--text); }
.eng .nm { overflow: hidden; text-overflow: ellipsis; } .nm.m { font-family: var(--mono); font-size: 12.3px; letter-spacing: -.01em; }
.st { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; } .st.good { color: var(--good); } .st.ask { color: var(--ask); } .st.idle { color: var(--muted); }
.eng .ch { width: 11px; height: 11px; color: var(--muted); stroke-width: 2.6; transition: transform .15s; } .eng:hover .ch { color: var(--accent); transform: translateX(1.5px); }
.eng.need { border-color: color-mix(in srgb, var(--ask) 55%, var(--border)); }
.eng.sm { min-height: 25px; gap: 5px; padding: 1px 5px 1px 3px; font-size: 12.5px; } .eng.sm .tile { width: 19px; height: 19px; } .eng.sm .tile .i { width: 12px; height: 12px; } .eng.sm .nm.m { font-size: 11.8px; } .eng.sm:not(.need) .stw, .eng.sm .ch { display: none; } .eng.sm { padding-right: 8px; }
.safe { padding: 6px 12px 7px; border-radius: var(--r); background: var(--good-soft); }
.flow { font-size: 13px; line-height: 2.05; } .flow + .flow { line-height: 1.5; color: var(--muted); } .safe .eng { padding-right: 7px; font-size: 12px; } .safe .eng .nm.m { font-size: 11.3px; }

.badge { display: inline-block; white-space: nowrap; padding: 0 8px; border-radius: 99px; font-size: 12px; font-weight: 600; line-height: 1.65; }
.b-good, .b-local { background: var(--good-soft); color: var(--good); }
.b-masked, .b-cloud { background: var(--info-soft); color: var(--info); }
.b-ask, .b-error { background: var(--ask-soft); color: var(--ask); }
.b-schema, .b-tee { background: var(--violet-soft); color: var(--violet); }
.b-warn, .b-blocked { background: var(--warn-soft); color: var(--warn); }
.b-off, .b-idle { background: var(--surface-2); color: var(--muted); }

.seg { display: flex; gap: 2px; padding: 3px; border-radius: 9px; background: var(--surface-2); }
.seg button { flex: 1 1 auto; min-height: 29px; padding: 2px 9px; border: 0; border-radius: 7px; background: transparent; color: var(--muted); font-size: 13px; font-weight: 600; line-height: 1.2; white-space: nowrap; }
.seg button:not([aria-pressed="true"]):hover:not(:disabled) { color: var(--text); }
.seg button[aria-pressed="true"] { background: var(--accent); color: var(--accent-ink); }
.seg button[data-tone="ask"][aria-pressed="true"] { background: var(--ask); color: var(--bg); }
.seg button:disabled { opacity: .5; }
.seg.seg-s { flex: none; } .seg.seg-s button { min-height: 25px; padding: 1px 9px; font-size: 12.5px; }
.switch { flex: none; position: relative; width: 42px; height: 25px; padding: 0; border: 0; border-radius: 99px; background: var(--muted); transition: background .18s; }
.switch::before { content: ""; position: absolute; inset: -9px; }
.switch::after { content: ""; position: absolute; top: 3.5px; left: 3.5px; width: 18px; height: 18px; border-radius: 50%; background: #fff; transition: transform .18s; }
.switch[aria-checked="true"] { background: var(--accent); } .switch[aria-checked="true"]::after { background: var(--knob); transform: translateX(17px); }
.switch:disabled { opacity: .45; }

/* Choices with an explanation */
.radio { flex: none; display: block; width: 16px; height: 16px; border: 1.5px solid var(--muted); border-radius: 50%; background: var(--bg); }
[aria-pressed="true"] > .radio, [aria-pressed="true"] > b > .radio { border: 5px solid var(--accent); }
.picks { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin-top: 2px; }
.pick { display: block; padding: 9px 11px 10px; border: 1px solid var(--border); border-radius: var(--r); background: none; font-size: 13px; color: var(--muted); line-height: 1.42; text-align: left; }
.pick:hover:not(:disabled) { border-color: var(--accent); } .pick:disabled, .route-b:disabled, .mod:disabled { opacity: .5; }
.pick b { display: flex; align-items: flex-start; gap: 8px; margin-bottom: 4px; font-size: 13.5px; font-weight: 650; line-height: 1.3; color: var(--text); } .pick b .radio { margin-top: 1px; }
.pick[aria-pressed="true"] { border-color: var(--accent); box-shadow: inset 0 0 0 1px var(--accent); background: color-mix(in srgb, var(--accent) 7%, var(--bg)); }
.routes { margin-top: 3px; border: 1px solid var(--border); border-radius: var(--r); overflow: hidden; }
.route { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 3px 10px; padding-right: 11px; } .route + .route { border-top: 1px solid var(--border); }
.route:hover { background: color-mix(in srgb, var(--surface-2) 55%, transparent); } .route.on-pick { background: color-mix(in srgb, var(--accent) 7%, var(--bg)); box-shadow: inset 3px 0 0 var(--accent); }
.route-b { display: grid; grid-template-columns: 16px minmax(0, 1fr); align-items: center; gap: 10px; min-height: 42px; padding: 5px 0 5px 11px; border: 0; background: none; text-align: left; } .route-b:focus-visible { outline-offset: -3px; }
.route-t { display: flex; flex-wrap: wrap; align-items: center; gap: 0 9px; font-size: 13px; color: var(--muted); } .route-t b { font-size: 14px; font-weight: 650; color: var(--text); }

.field-label { display: flex; align-items: center; gap: 7px; margin-bottom: 4px; font-size: 13.5px; font-weight: 600; }
.field-label > output { margin-left: auto; font-weight: 400; }
.field-help, .card-hint { font-size: 13px; color: var(--muted); } .field-help { margin-top: 4px; }
.text-input, .select-input, .textarea-input { width: 100%; min-height: 36px; padding: 5px 11px; border-radius: 9px; background: var(--bg); border: 1px solid var(--border); font-size: 14px; }
.text-input::placeholder, .textarea-input::placeholder, .tokens input::placeholder { color: var(--muted); opacity: 1; }
.select-input { appearance: none; padding-right: 32px; background-image: linear-gradient(45deg, transparent 50%, var(--muted) 50%), linear-gradient(135deg, var(--muted) 50%, transparent 50%); background-position: right 17px center, right 12px center; background-size: 5px 5px; background-repeat: no-repeat; }
.textarea-input { min-height: 84px; resize: vertical; }
.range-input { width: 100%; accent-color: var(--accent); }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 230px), 1fr)); gap: 11px 22px; }
.inline-form, .line { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; } .line > .grow { flex: 1 1 0; } .line > div.grow { flex-basis: 240px; } .line.tight { flex-wrap: nowrap; } .line.tight > .grow { flex: 1 1 0; }
.inline-form .text-input, .inline-form .select-input { flex: 1 1 200px; width: auto; }
.with-btn { position: relative; } .with-btn .text-input { padding-right: 98px; }
.in-btn { position: absolute; top: 3px; right: 3px; bottom: 3px; display: inline-flex; align-items: center; gap: 6px; padding: 0 10px; border: 0; border-radius: 7px; background: var(--accent-soft); color: var(--accent); font-size: 13px; font-weight: 600; }
.in-btn:hover:not(:disabled) { background: var(--accent); color: var(--accent-ink); } .in-btn .i { width: 15px; height: 15px; } .in-btn:disabled { opacity: .5; }
.tokens { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; width: 100%; min-height: 36px; padding: 3px 4px 3px 6px; border: 1px solid var(--border); border-radius: 9px; background: var(--bg); } .tokens:focus-within { outline: 3px solid var(--accent); outline-offset: 2px; }
.tokens input { flex: 1 1 150px; min-height: 26px; padding: 0 5px; border: 0; outline: none; background: none; font-size: 14px; } .tokens > span { display: contents; }
.word-chip { display: inline-flex; align-items: center; max-width: 100%; padding: 0 1px 0 10px; border-radius: 99px; background: var(--marker); color: var(--marker-ink); font-size: 13px; overflow-wrap: anywhere; }
.word-chip button, .rule-chip button { position: relative; min-width: 24px; min-height: 24px; border: 0; background: none; padding: 3px 8px; font-size: 15px; line-height: 1; } .word-chip button::before, .rule-chip button::before { content: ""; position: absolute; inset: -5px -3px; }
.tags { display: flex; flex-wrap: wrap; gap: 5px; }
.etag { font-size: 12.5px; padding: 1px 8px; border-radius: 6px; background: var(--surface-2); white-space: nowrap; }
.etag.perm { background: var(--warn-soft); color: var(--warn); } .etag.rev { background: var(--good-soft); color: var(--good); } .etag.local-data { background: var(--violet-soft); color: var(--violet); }

/* Entity Masker: each row shows what the AI gets */
.mask-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 2px 26px; margin-top: 3px; }
.ent { display: grid; grid-template-columns: minmax(0, 1fr) auto 70px; align-items: center; gap: 8px; min-height: 37px; font-size: 13.5px; font-weight: 600; }
.ent .name { display: flex; align-items: center; gap: 7px; } .ent .name .i { width: 15px; height: 15px; color: var(--muted); } .ent .seg button { padding: 1px 6px; }
.tok { justify-self: start; padding: 1px 6px; border-radius: 5px; background: var(--tape); color: var(--tape-ink); font-family: var(--mono); font-size: 11.5px; font-weight: 500; white-space: nowrap; }
.tok.gone { background: none; border: 1px dashed currentColor; color: var(--warn); font-family: var(--sans); } .tok.real { background: var(--marker); color: var(--marker-ink); font-family: var(--sans); }

/* Masked folders */
.tbl { width: 100%; border-collapse: collapse; font-size: 13.5px; }
.tbl th { padding: 3px 10px 5px 0; text-align: left; font-size: 12.5px; font-weight: 600; color: var(--muted); white-space: nowrap; border-bottom: 1px solid var(--border); } .tbl th > span { display: inline-flex; vertical-align: bottom; align-items: center; gap: 5px; } .tbl th > span > .i { width: 13px; height: 13px; }
.tbl td { height: 38px; padding: 4px 10px 4px 0; border-bottom: 1px solid var(--border); } .tbl .r { text-align: right; padding-right: 20px; font-variant-numeric: tabular-nums; }
.tbl tbody td:last-child, .tbl thead th:last-child { width: 36px; padding-right: 0; text-align: right; }
.tbl tbody tr:hover td { background: color-mix(in srgb, var(--surface-2) 45%, transparent); }
.tbl .note td { height: auto; padding: 5px 0 7px; text-align: left; } .tbl .msg td { width: auto; padding: 8px 0; text-align: left; }
.tbl tfoot td { height: auto; padding: 0; border-bottom: 0; }
.fname { display: flex; flex-wrap: wrap; align-items: center; gap: 0 10px; font-weight: 650; overflow-wrap: anywhere; } .fname .nw { display: inline-flex; align-items: center; gap: 8px; } .fname .i { width: 15px; height: 15px; color: var(--muted); } .fsub { display: none; }
.sync-pill { display: inline-flex; align-items: center; gap: 6px; min-height: 26px; padding: 1px 10px; border: 1px solid color-mix(in srgb, var(--ask) 55%, var(--border)); border-radius: 99px; background: var(--surface); color: var(--ask); font-size: 12.5px; font-weight: 600; white-space: nowrap; } .sync-pill:hover { border-color: var(--ask); background: var(--ask-soft); }
.add-row { display: flex; align-items: center; gap: 8px; width: 100%; min-height: 38px; padding: 2px 0; border: 0; background: none; color: var(--accent); font-size: 13.5px; font-weight: 600; text-align: left; } .add-row:hover:not(:disabled) { background: var(--accent-soft); } .add-row .i { width: 15px; height: 15px; } .add-row:disabled { opacity: .5; }
.add-form { padding: 7px 0 4px; }
.stale-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 4px 14px; padding: 4px 0; color: var(--ask); font-size: 13px; }
.inline-note { font-size: 13px; color: var(--muted); overflow-wrap: anywhere; } .inline-note.bad { color: var(--warn); } .inline-note:empty { display: none; }

/* Sensitive Files */
.folder-tabs { display: flex; border-bottom: 1px solid var(--border); }
.folder-tab { flex: 0 1 auto; display: flex; align-items: baseline; gap: 6px; min-height: 34px; margin-bottom: -1px; padding: 5px 11px; border: 0; border-bottom: 3px solid transparent; background: none; color: var(--muted); font-size: 13.5px; font-weight: 600; white-space: nowrap; }
.folder-tab b { overflow: hidden; text-overflow: ellipsis; font-weight: inherit; } .folder-tab span { flex: none; font-size: 12.5px; font-weight: 400; font-variant-numeric: tabular-nums; }
.folder-tab:hover { color: var(--text); } .folder-tab[aria-selected="true"] { border-bottom-color: var(--accent); color: var(--accent); } .folder-tab:focus-visible { outline-offset: -3px; }
.strict-list { display: grid; grid-template-columns: minmax(0, 1fr); }
.strict-group-head { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 12px; min-height: 37px; padding: 2px 0; border-bottom: 1px solid var(--border); } .strict-group:last-child:not(.open) .strict-group-head { border-bottom: 0; }
.group-btn { display: flex; align-items: center; gap: 7px; width: 100%; min-height: 30px; padding: 0; border: 0; background: none; font-size: 13.5px; font-weight: 650; text-align: left; } .group-btn .i { width: 12px; height: 12px; stroke-width: 2.4; color: var(--muted); transition: transform .15s; } .group-btn[aria-expanded="true"] .i { transform: rotate(90deg); }
.group-btn em { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-style: normal; font-weight: 400; font-size: 12.5px; color: var(--muted); } .group-btn span { flex: none; }
.strict-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 12px; min-height: 37px; padding: 2px 0 2px 19px; border-bottom: 1px solid var(--border); }
.strict-row-info { display: flex; align-items: center; gap: 9px; } .strict-row-info > .i { width: 15px; height: 15px; color: var(--muted); }
.strict-path { font-family: var(--mono); font-size: 12.3px; overflow-wrap: anywhere; }
.strict-row .strict-path { display: block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
button.strict-path { padding: 3px 0; border: 0; background: none; color: var(--accent); font-weight: 600; text-align: left; } button.strict-path:hover { text-decoration: underline; text-underline-offset: 3px; }
.file-why { flex: 0 1 auto; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12.5px; color: var(--muted); }
.rule-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 7px; } .rule-chips:empty { display: none; }
.rule-chip { display: inline-flex; align-items: center; gap: 6px; max-width: 100%; padding: 0 1px 0 9px; border: 1px solid var(--border); border-radius: 7px; background: var(--surface-2); font-size: 12.5px; overflow-wrap: anywhere; }
.rule-chip em { font-style: normal; color: var(--muted); } .rule-chip button { color: var(--muted); } .rule-chip button:hover { color: var(--text); }

/* Pending edits */
.edits { display: grid; grid-template-columns: minmax(0, 1fr); }
.edit { padding: 8px 0; border-top: 1px solid var(--border); } .edit > * + * { margin-top: 6px; }
.edit-head { display: flex; flex-wrap: wrap; align-items: center; gap: 5px 10px; font-size: 13px; color: var(--muted); } .edit-head h4 { color: var(--text); overflow-wrap: anywhere; } .edit-a { display: flex; gap: 6px; margin-left: auto; }
.edit-files { display: grid; grid-template-columns: minmax(0, 1fr); gap: 4px; margin: 0; padding: 0; list-style: none; }
.edit-file { display: flex; flex-wrap: wrap; align-items: center; gap: 3px 9px; }
.line-counts { font-family: var(--mono); font-size: 12.5px; white-space: nowrap; }
.plus { color: var(--good); } .minus { color: var(--warn); }
.diff-box { max-height: 340px; margin-top: 5px; overflow: auto; border-radius: 8px; background: var(--surface-2); font-family: var(--mono); font-size: 12.5px; line-height: 1.55; }
.diff-lines { display: inline-block; min-width: 100%; padding: 7px 0; }
.diff-lines span { display: block; min-height: 1.55em; padding: 0 12px; white-space: pre; }
.diff-lines .add { background: var(--good-soft); color: var(--good); } .diff-lines .del { background: var(--warn-soft); color: var(--warn); } .diff-lines .hunk { color: var(--info); }
.diff-lines .hit { outline: 2px solid var(--ask); outline-offset: -2px; background: var(--ask-soft); }
.review-banner { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; padding: 7px 11px; border-radius: var(--r); font-size: 13px; font-weight: 600; }
.review-banner.clean { background: var(--good-soft); color: var(--good); border: 1px solid color-mix(in srgb, var(--good) 40%, var(--border)); }
.review-banner.flagged { background: var(--warn-soft); color: var(--warn); border: 1px solid color-mix(in srgb, var(--warn) 45%, var(--border)); }
.review-banner.unreviewed { background: var(--ask-soft); color: var(--ask); border: 1px solid color-mix(in srgb, var(--ask) 45%, var(--border)); }
.risk-flags, .spotlight-list { display: grid; gap: 5px; margin: 0; padding: 0; list-style: none; font-size: 13px; }
.risk-flag { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 8px; padding: 6px 10px; border-radius: 8px; background: var(--surface-2); border-left: 3px solid var(--warn); }
.spotlight-item { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 8px; padding: 5px 10px; border-radius: 8px; background: var(--surface-2); border-left: 3px solid var(--accent); }
.jump-link { border: 0; background: var(--accent-soft); color: var(--accent); border-radius: 6px; padding: 1px 7px; font-family: var(--mono); font-size: 12px; font-weight: 600; text-decoration: none; }
.jump-link:hover { background: var(--accent); color: var(--accent-ink); }
.swap-fp { font-family: var(--mono); font-size: 12px; background: var(--surface-2); color: var(--text); padding: 1px 7px; border-radius: 5px; }
.addons-box { margin-top: 6px; border: 1px solid var(--border); border-radius: var(--r); background: color-mix(in srgb, var(--surface-2) 35%, transparent); }
.addons-box > summary { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; padding: 9px 13px; cursor: pointer; font-weight: 650; font-size: 14px; list-style: none; }
.addons-box > summary::-webkit-details-marker { display: none; }
.addons-box > summary::before { content: ""; width: 6px; height: 6px; border: solid var(--muted); border-width: 0 2px 2px 0; transform: rotate(-45deg); transition: transform .15s; }
.addons-box[open] > summary::before { transform: rotate(45deg); }
.addons-note { font-size: 12.5px; font-weight: 400; color: var(--muted); margin-left: auto; }
.addons-inner { padding: 4px 13px 12px; border-top: 1px solid var(--border); }
.result-box { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; padding: 11px 13px; border-radius: var(--r); border: 1px solid var(--warn); font-size: 13.5px; overflow-wrap: anywhere; }
.result-box ul { display: grid; gap: 7px; margin: 0; padding: 0; list-style: none; } .result-box h5 { font-size: 14px; color: var(--warn); }
.empty { padding: 10px 0; color: var(--muted); font-size: 13.5px; }
.code { position: relative; } .code pre, .pre-box { margin: 0; padding: 10px 12px; border-radius: var(--r); background: var(--surface-2); font-family: var(--mono); font-size: 12.3px; line-height: 1.5; white-space: pre-wrap; overflow-wrap: anywhere; max-height: 330px; overflow-y: auto; }
.code pre { min-height: 40px; padding-right: 84px; } .code .btn { position: absolute; top: 6px; right: 6px; min-height: 28px; padding: 1px 10px; background: var(--bg); font-size: 12.5px; }
.spin { width: 13px; height: 13px; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: turn .8s linear infinite; }
@keyframes turn { to { transform: rotate(360deg); } }

/* Calm loading rows */
.skel { display: grid; gap: 8px; padding: 10px 0; }
.skel i { display: block; height: 10px; border-radius: 6px; background: var(--surface-2); animation: breathe 1.6s ease-in-out infinite; }
.skel i:nth-child(1) { width: 38%; } .skel i:nth-child(2) { width: 72%; }
@keyframes breathe { 50% { opacity: .45; } }

/* ---- Models ---- */
.page-head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; margin-bottom: 9px; } .page-head h2 { font-size: 20px; }
.key { display: flex; flex-wrap: wrap; gap: 3px 14px; margin-left: auto; font-size: 12.5px; color: var(--muted); } .key span { display: inline-flex; align-items: center; gap: 6px; } .key i { width: 11px; height: 11px; border-radius: 50%; background: var(--good); } .key .k-tee { background: var(--violet); }
.card { border: 1px solid var(--border); border-radius: 12px; background: var(--surface); padding: 2px 18px; }
.mrow { position: relative; display: grid; grid-template-columns: 345px minmax(0, 1fr) auto; align-items: center; gap: 6px 18px; min-height: 56px; padding: 9px 0; } .mrow + .mrow { border-top: 1px solid var(--border); }
.mrow .ctl { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 6px 9px; font-size: 13px; color: var(--muted); }
.mrow-below { grid-column: 1 / -1; display: grid; gap: 9px; padding-top: 4px; }
.tee-picks { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
.tee-pick-head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 5px; }
.tee-warn { display: flex; align-items: flex-start; gap: 8px; padding: 8px 11px; border-radius: var(--r); background: var(--ask-soft); color: var(--ask); font-size: 13px; line-height: 1.45; }
.tee-warn .i { flex: none; margin-top: 2px; }
.tee-note { padding: 8px 11px; border-radius: var(--r); background: var(--surface-2); font-size: 13px; line-height: 1.45; color: var(--text); }
@media (max-width: 720px) { .tee-picks { grid-template-columns: minmax(0, 1fr); } }

/* ---- Activity ---- */
.kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); margin-bottom: 12px; border: 1px solid var(--border); border-radius: 12px; }
.kpi { padding: 9px 16px; } .kpi + .kpi { border-left: 1px solid var(--border); }
.big-num { font-size: 21px; font-weight: 700; line-height: 1.3; letter-spacing: -.02em; font-variant-numeric: tabular-nums; }
.section-tools, .filters { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; } .view-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px 14px; margin-bottom: 8px; }
.inspector { display: grid; grid-template-columns: minmax(0, 372px) minmax(0, 1fr); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
.thread-side { display: flex; flex-direction: column; border-right: 1px solid var(--border); }
.thread-tools { display: grid; gap: 8px; padding: 9px; border-bottom: 1px solid var(--border); }
.thread-list { flex: 1 1 0; min-height: 440px; max-height: 620px; overflow-y: auto; }
.thread { display: grid; grid-template-columns: 1fr auto; gap: 2px 10px; width: 100%; padding: 8px 13px; border: 0; border-bottom: 1px solid var(--border); background: none; text-align: left; }
.thread:hover { background: var(--surface-2); } .thread[aria-expanded="true"] { background: var(--accent-soft); box-shadow: inset 3px 0 0 var(--accent); } .thread:focus-visible { outline-offset: -3px; }
.thread b { display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; overflow: hidden; font-size: 13.5px; font-weight: 650; line-height: 1.35; overflow-wrap: anywhere; }
.thread time { font-size: 12.5px; color: var(--muted); white-space: nowrap; }
.thread .meta { grid-column: 1 / -1; display: flex; flex-wrap: wrap; align-items: center; gap: 3px 10px; font-size: 12.5px; color: var(--muted); }
.thread-detail { padding: 14px 18px; overflow-wrap: anywhere; } .thread-detail > * + * { margin-top: 13px; } .thread-detail h3 { font-size: 16px; } .thread-detail h4 { margin-bottom: 6px; }
.thread-list > .thread-detail { border-bottom: 1px solid var(--border); background: var(--surface); }
.facts { display: flex; flex-wrap: wrap; gap: 2px 16px; font-size: 13px; color: var(--muted); } .facts strong { color: var(--text); font-variant-numeric: tabular-nums; }
.kept-label { font-size: 13.5px; color: var(--good); font-weight: 600; }
.kept { display: grid; gap: 9px; padding: 12px 14px; border: 1px solid color-mix(in srgb, var(--good) 45%, var(--border)); border-radius: var(--r); background: var(--good-soft); font-size: 13.5px; }
.kept h4 { display: flex; gap: 8px; margin: 0; color: var(--good); } .kept p { font-size: 13.5px; }
.kept dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 150px), 1fr)); gap: 8px 18px; } .kept dt { font-size: 12.5px; color: var(--muted); } .kept dd { font-weight: 600; overflow-wrap: anywhere; }
.tool-calls { margin: 0; padding: 0; list-style: none; border-top: 1px solid var(--border); }
.tool-call { display: grid; grid-template-columns: 124px minmax(0, 1fr); gap: 4px 12px; align-items: start; padding: 7px 0; border-bottom: 1px solid var(--border); font-size: 13.5px; }
.tool-call > .etag { justify-self: start; } .tool-call .tags { margin-top: 5px; }
.swap-list { display: grid; gap: 6px; list-style: none; margin: 0; padding: 0; }
.swap { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 9px; font-size: 13.5px; } .swap-kind { flex: 0 0 118px; font-size: 13px; color: var(--muted); }
.swap-original { background: var(--marker); color: var(--marker-ink); padding: 1px 8px; border-radius: 5px; font-weight: 600; font-size: 13px; overflow-wrap: anywhere; } .swap-original.blurred { letter-spacing: 2px; }
.swap-arrow { color: var(--muted); }
.swap-placeholder { font-family: var(--mono); font-size: 12px; background: var(--tape); color: var(--tape-ink); padding: 2px 7px; border-radius: 5px; overflow-wrap: anywhere; } .swap-placeholder.stripped { font-family: var(--sans); background: transparent; color: var(--warn); border: 1px dashed currentColor; padding: 1px 7px; }
.table-wrap { overflow-x: auto; }
table.log { width: 100%; border-collapse: collapse; font-size: 13.5px; }
table.log th { text-align: left; padding: 5px 10px 5px 0; font-size: 12.5px; color: var(--muted); font-weight: 600; border-bottom: 1px solid var(--border); white-space: nowrap; }
table.log td { padding: 7px 10px 7px 0; border-bottom: 1px solid var(--border); vertical-align: top; } table.log td.nowrap { white-space: nowrap; } table.log .link-btn { font-size: 13px; white-space: nowrap; }
.receipt { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 9px 18px; font-size: 13px; } .receipt dt { color: var(--muted); } .receipt dd { overflow-wrap: anywhere; }
.panels { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 22px 34px; } .panels > section > h3 { margin-bottom: 7px; } .panels .card-hint { margin-bottom: 8px; }
.legend { display: flex; flex-wrap: wrap; gap: 3px 13px; margin-bottom: 6px; font-size: 12.5px; color: var(--muted); } .legend span { display: inline-flex; align-items: center; gap: 6px; }
.swatch { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }
.c-local { background: var(--c1); fill: var(--c1); } .c-schema { background: var(--c2); fill: var(--c2); } .c-cloud { background: var(--c3); fill: var(--c3); }
.c-blocked { background: var(--c4); fill: var(--c4); } .c-error { background: var(--muted); fill: var(--muted); } .c-track { fill: var(--surface-2); }
.chart { width: 100%; height: auto; display: block; } .chart text { fill: var(--muted); font-size: 11px; font-family: var(--sans); } .chart line { stroke: var(--border); }
.bar-row { display: grid; width: 100%; grid-template-columns: 140px 1fr 40px; align-items: center; gap: 10px; min-height: 28px; padding: 3px 6px 3px 0; border: 0; border-radius: 6px; background: transparent; text-align: left; font-size: 13.5px; }
.bar-row:hover, .bar-row[aria-pressed="true"] { background: var(--accent-soft); }
.bar-track { height: 8px; background: var(--surface-2); border-radius: 0 4px 4px 0; overflow: hidden; } .bar-fill { height: 100%; border-radius: 0 4px 4px 0; }
.bar-num { text-align: right; font-variant-numeric: tabular-nums; font-weight: 600; }
.group-title { font-size: 13px; font-weight: 600; color: var(--muted); margin: 12px 0 4px; } .group-title:first-child { margin-top: 0; }
.stat-pair { display: flex; justify-content: space-between; gap: 12px; padding: 5px 0; font-size: 13.5px; border-bottom: 1px solid var(--border); } .stat-pair:last-child { border-bottom: 0; } .stat-v { font-weight: 600; font-variant-numeric: tabular-nums; text-align: right; overflow-wrap: anywhere; }
.toolbar { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; margin-bottom: 8px; } .toolbar .inline-form { flex-wrap: nowrap; }
.chip { min-height: 30px; padding: 2px 11px; border-radius: 99px; font-size: 13px; font-weight: 600; background: none; border: 1px solid var(--border); color: var(--muted); }
.chip:hover { color: var(--text); border-color: var(--accent); } .chip.active { background: var(--accent-soft); color: var(--accent); border-color: transparent; }
.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px 24px; }

/* ---- Advanced ---- */
.adv-title { margin: 14px 0 5px; font-size: 13px; font-weight: 650; color: var(--muted); }
.adv { border: 1px solid var(--border); border-radius: 12px; background: var(--surface); }
.adv-section + .adv-section { border-top: 1px solid var(--border); }
.adv-section > summary { display: flex; flex-wrap: wrap; align-items: center; gap: 0 10px; min-height: 40px; padding: 5px 14px; cursor: pointer; font-size: 14px; font-weight: 650; list-style: none; }
.adv-section > summary::-webkit-details-marker { display: none; }
.adv-section > summary::before { content: ""; width: 6px; height: 6px; margin-right: 3px; border: solid var(--muted); border-width: 0 2px 2px 0; transform: rotate(-45deg); transition: transform .15s; }
.adv-section[open] > summary::before { transform: rotate(45deg); }
.adv-section > summary span { font-weight: 400; font-size: 13px; color: var(--muted); } .adv-section > summary:hover { color: var(--accent); } .adv-section > summary:focus-visible { outline-offset: -3px; border-radius: 12px; }
.adv-body { padding: 2px 16px 14px 33px; } .adv-body > * + * { margin-top: 10px; }
.danger { margin-top: 14px; padding: 12px 18px 4px; border: 1px solid color-mix(in srgb, var(--warn) 55%, var(--border)); border-radius: 12px; } .danger h3 { color: var(--warn); }
.danger-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 18px; padding: 10px 0; border-top: 1px solid var(--border); } .danger-row:first-child { margin-top: 9px; } .danger-row > div:first-child { flex: 1 1 300px; }
.confirm { flex: 1 0 100%; padding: 11px 13px; border-radius: var(--r); background: var(--warn-soft); font-size: 13.5px; } .confirm ul { margin: 6px 0 0; padding-left: 18px; max-height: 190px; overflow-y: auto; } .confirm .filters { margin-top: 10px; }

/* ---- Windows over the page ---- */
dialog { width: min(var(--w, 540px), calc(100vw - 24px)); max-width: none; max-height: min(86vh, 760px); padding: 0; border: 1px solid var(--border); border-radius: 14px; background: var(--bg); color: var(--text); box-shadow: var(--float); overflow: hidden; }
dialog[open] { display: flex; flex-direction: column; }
dialog::backdrop { background: rgba(10, 18, 18, .5); }
.dh { display: flex; align-items: center; gap: 11px; padding: 13px 12px 11px 18px; border-bottom: 1px solid var(--border); } .dh > .tile { width: 34px; height: 34px; } .dh > .tile .i { width: 20px; height: 20px; }
.dh h2 { font-size: 16.5px; overflow-wrap: anywhere; } .dh h2.mono, #note-title { font-family: var(--mono); font-size: 14.5px; letter-spacing: 0; } .dh .icon-btn { margin-left: auto; } .dh-s { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 3px; } .dh-s:empty { display: none; }
.db { flex: 1 1 auto; overflow-y: auto; padding: 14px 18px 16px; font-size: 14px; } .db > * + * { margin-top: 12px; }
.df { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 10px 18px; border-top: 1px solid var(--border); font-size: 13px; color: var(--muted); } .df > .btn-primary { margin-left: auto; }
.dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 4px 14px; font-size: 13.5px; } .dl dt { color: var(--muted); } .dl dd { font-weight: 600; overflow-wrap: anywhere; }
.mods { border: 1px solid var(--border); border-radius: var(--r); overflow: hidden; }
.mod { display: grid; grid-template-columns: 16px minmax(0, 1fr) auto; align-items: center; gap: 2px 10px; width: 100%; min-height: 46px; padding: 6px 11px; border: 0; background: none; text-align: left; } .mods > * + * { border-top: 1px solid var(--border); }
.mod:hover:not(:disabled) { background: color-mix(in srgb, var(--surface-2) 55%, transparent); } .mod:focus-visible, .mods .add-row:focus-visible { outline-offset: -3px; } .mod b { display: block; font-weight: 650; overflow-wrap: anywhere; } .mod small { display: block; font-size: 12.5px; color: var(--muted); }
.mod + .mod { border-top: 1px solid var(--border); } .mods-l { max-height: 264px; overflow-y: auto; } .mods-l:empty { display: none; }
.mods .add-row { padding: 3px 11px; } .mod-form { display: grid; gap: 8px; padding: 10px 11px 12px; }
.care summary { display: inline-block; padding: 3px 0; cursor: pointer; color: var(--accent); font-weight: 600; font-size: 13.5px; }
.how { display: grid; gap: 9px; margin: 8px 0 0; padding: 0; list-style: none; counter-reset: n; font-size: 13.5px; } .how > li { display: grid; grid-template-columns: 22px minmax(0, 1fr); gap: 0 10px; counter-increment: n; } .how > li::before { content: counter(n); display: grid; place-items: center; width: 22px; height: 22px; border-radius: 50%; background: var(--surface-2); font-size: 12.5px; font-weight: 650; }
.how .filters { margin-top: 7px; } .how code { overflow-wrap: anywhere; } .how .code { margin-top: 6px; }
.ram { width: 100%; margin-top: 5px; border-collapse: collapse; font-size: 13px; } .ram th, .ram td { padding: 4px 10px 4px 0; border-top: 1px solid var(--border); text-align: left; vertical-align: top; } .ram th { white-space: nowrap; } .ram td { color: var(--muted); } .ram b { color: var(--text); font-weight: 600; }
.steps { display: grid; gap: 10px; margin-bottom: 0; padding: 0; list-style: none; } .step { display: grid; grid-template-columns: 26px minmax(0, 1fr); gap: 0 12px; padding: 12px 14px; border: 1px solid var(--border); border-radius: 12px; }
.step > .n { display: grid; place-items: center; width: 26px; height: 26px; border-radius: 50%; background: var(--surface-2); font-size: 13px; font-weight: 700; } .step.done > .n { background: var(--accent); color: var(--accent-ink); } .step .n .i { width: 15px; height: 15px; }
.step h3 { display: flex; flex-wrap: wrap; align-items: center; gap: 0 8px; line-height: 26px; } .step p { font-size: 13.5px; color: var(--muted); } .step .code { margin-top: 8px; }
.step-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 12px; } .step-row > div { flex: 1 1 240px; min-width: 0; } .step-manual { display: grid; gap: 8px; margin-top: 8px; }
.browse { display: grid; grid-template-columns: 218px minmax(0, 1fr); flex: 1 1 auto; min-height: 0; height: 430px; }
.tree { overflow-y: auto; padding: 8px; border-right: 1px solid var(--border); background: color-mix(in srgb, var(--surface-2) 45%, transparent); } .tree button { display: flex; align-items: center; gap: 7px; width: 100%; min-height: 31px; padding: 2px 8px; border: 0; border-radius: 7px; background: none; font-size: 13px; text-align: left; } .tree button .i { width: 15px; height: 15px; color: var(--muted); }
.tree button span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; } .tree button em { margin-left: auto; font-style: normal; font-size: 12px; font-weight: 600; color: var(--ask); } .tree button:hover { background: var(--surface-2); } .tree button[aria-current="true"] { background: var(--accent-soft); color: var(--accent); font-weight: 650; } .tree button:focus-visible { outline-offset: -3px; }
.browse-l { display: flex; flex-direction: column; min-height: 0; } .crumbs { display: flex; flex-wrap: wrap; align-items: center; gap: 2px 7px; min-height: 38px; padding: 5px 14px; border-bottom: 1px solid var(--border); font-size: 13px; color: var(--muted); } .crumbs .link-btn { font-size: 13px; }
.explorer-list { flex: 1 1 auto; overflow-y: auto; padding: 0 14px; } .explorer-list .card-hint { padding: 9px 0; } .explorer-list .strict-row { padding-left: 0; }
.browse-t { display: flex; flex-wrap: wrap; gap: 8px; padding: 10px 18px; border-bottom: 1px solid var(--border); } .browse-t .seg { flex: 0 1 auto; } .browse-t .select-input { flex: 0 1 220px; } .browse-t .text-input { flex: 1 1 200px; width: auto; }
.note-body { flex: 1 1 auto; overflow-y: auto; padding: 14px 18px 18px; font-size: 14px; overflow-wrap: anywhere; }
#note-body div { min-height: 1.5em; white-space: pre-wrap; } #note-body .n-head { margin-top: 6px; font-size: 16px; font-weight: 700; } #note-body .n-item { padding-left: 1.2em; text-indent: -.9em; } #note-body .n-code { font-family: var(--mono); font-size: 12.5px; color: var(--muted); }
#control-toast {
  position: fixed; inset: auto auto 20px 50%; z-index: 40; width: max-content; max-width: calc(100vw - 32px); margin: 0; display: flex; align-items: center; gap: 12px; padding: 9px 16px; border: 0; border-radius: 11px;
  background: var(--tape); color: var(--tape-ink); font-size: 14px; box-shadow: var(--float); opacity: 0; visibility: hidden; transform: translate(-50%, 12px); transition: opacity .2s, transform .2s, visibility .2s;
}
#control-toast.show { opacity: 1; visibility: visible; transform: translate(-50%, 0); }
#control-toast.err { background: var(--warn-soft); color: var(--warn); }
#control-toast button { border: 0; background: transparent; color: inherit; font-weight: 700; text-decoration: underline; padding: 4px; }
footer.foot { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 4px 20px; margin-top: 18px; color: var(--muted); font-size: 12.5px; }

@media (max-width: 1179px) { .workbench { grid-template-columns: 340px minmax(0, 1fr); gap: 16px; } .row { grid-template-columns: minmax(0, 1fr); } .row.auto { grid-template-columns: minmax(0, 1fr) auto; } .mrow { grid-template-columns: 230px minmax(0, 1fr) auto; } .mask-grid { grid-template-columns: minmax(0, 1fr); } }
@media (max-width: 899px) {
  .workbench { grid-template-columns: minmax(0, 1fr); gap: 10px; } .loop { position: static; } svg.arch { max-width: 600px; max-height: none; }
  .stage-nav { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); }
  .panels, .grid-2 { grid-template-columns: minmax(0, 1fr); }
  .mrow { grid-template-columns: minmax(0, 1fr) auto; } .mrow > .pills { grid-column: 1 / -1; grid-row: 2; }
  .inspector { grid-template-columns: minmax(0, 1fr); } .thread-side { border-right: 0; } .thread-list { flex: none; min-height: 0; max-height: none; overflow: visible; } .inspector > .thread-detail { display: none; }
}
@media (max-width: 640px) {
  .wrap { padding: 10px 14px 34px; } .header-actions { width: 100%; } .header-actions .btn, .level { min-height: 36px; padding: 4px 10px; font-size: 13px; } h2 { font-size: 16.5px; } .icon-btn { width: 38px; height: 38px; }
  .todo { padding: 8px 10px; } .todo-go { min-height: 36px; }
  .tab-btn { flex: 1 1 auto; padding: 4px 3px; font-size: 14.5px; }
  .stage-bar { position: static; flex-wrap: wrap; } .stage-nav { flex: 1 0 100%; } .stage-nav button { min-height: 36px; padding: 2px 3px; font-size: 11.8px; line-height: 1.15; white-space: normal; } .stage-bar .btn-quiet { margin-right: auto; }
  .stage { padding: 8px 13px 3px; } .stage-head > .badge { display: none; } .stage.folded .stage-head { flex-wrap: wrap; } .stage-sum { order: 5; flex: 1 0 calc(100% - 33px); margin: -4px 0 5px 33px; white-space: normal; text-align: left; }
  .row, .row.wide { grid-template-columns: minmax(0, 1fr); gap: 7px; } .row-r { justify-content: stretch; } .row.auto { grid-template-columns: minmax(0, 1fr) auto; } .row.auto .row-r { justify-content: flex-end; }
  .seg button { min-height: 36px; padding: 2px 6px; font-size: 12.8px; } .seg.seg-s button { min-height: 34px; padding: 1px 8px; } .btn, .btn-primary, .btn-quiet, .btn-warn, .text-input, .select-input, .tokens { min-height: 40px; } .text-input, .select-input, .textarea-input, .tokens input { font-size: 16px; } .eng { min-height: 36px; } .eng.sm { min-height: 28px; }
  .ent { grid-template-columns: minmax(0, 1fr) 70px auto; min-height: 44px; } .ent .name .i { display: none; } .ent .seg button { padding: 1px 7px; } .ent .tok { order: 2; } .ent .seg { order: 3; } .picks { grid-template-columns: minmax(0, 1fr); }
  .route { grid-template-columns: minmax(0, 1fr); padding: 0 11px 0 0; } .route > .pills { padding: 0 0 8px 37px; }
  .edit-a { width: 100%; margin-left: 0; } .edit-a > * { flex: 1 1 0; }
  .tbl .hide { display: none; } .fsub { display: block; white-space: nowrap; font-size: 12.5px; font-weight: 400; color: var(--muted); } .tbl .r { padding-right: 12px; } .tbl td { height: 50px; }
  .folder-tabs { overflow-x: auto; } .strict-row, .strict-group-head { min-height: 44px; } .strict-row { padding-left: 0; } .strict-row-info { flex-wrap: wrap; gap: 0 9px; } .group-btn { flex-wrap: wrap; gap: 0 7px; padding: 4px 0; } .group-btn em { flex: 1 0 calc(100% - 20px); margin-left: 19px; }
  .line > .half { flex: 1 1 140px; } .line > div.grow { flex-basis: 100%; } .sub-line { gap: 4px 7px; } .sub-line .ch, .mrow .ctl > [role="status"] { display: none; }
  .card { padding: 2px 12px; } .key { margin-left: 0; }
  .browse { grid-template-columns: minmax(0, 1fr); height: auto; } .tree { display: none; } .browse-t .seg, .browse-t .select-input { flex: 1 0 100%; } .browse-t .seg button { white-space: normal; }
  dialog { width: 100vw; max-height: 90vh; margin: auto 0 0; border-radius: 16px 16px 0 0; border-width: 1px 0 0; } .db, .df { padding-left: 16px; padding-right: 16px; }
  .kpis { grid-template-columns: 1fr 1fr; } .kpi { padding: 8px 12px; } .kpi:nth-child(3) { border-left: 0; } .kpi:nth-child(n+3) { border-top: 1px solid var(--border); }
  .bar-row { grid-template-columns: 112px 1fr 36px; } .tool-call { grid-template-columns: minmax(0, 1fr); } .thread-detail { padding: 13px; } .swap-kind { flex-basis: 100%; margin-bottom: -2px; }
  .danger-row .seg { width: 100%; display: grid; grid-template-columns: 1fr 1fr; } .adv-body { padding-left: 16px; }
}
@media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation: none !important; transition: none !important; } }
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
  var demoLists = !controlApiBase && state.is_demo && state.demo_lists ? state.demo_lists : null;
  var usesApiBase = controlApiBase === "/api";
  var STATE_URL = controlApiBase + (usesApiBase ? "/dashboard" : "/state");
  var SETTINGS_URL = controlApiBase + (usesApiBase ? "/settings" : "/config");

  var syncers = [];
  var missingRoutes = {};
  var saveQueue = Promise.resolve();
  var pendingSaves = 0;
  var stage = 0;
  var activeTab = "overview";
  var revealed = false;
  var filterVerdict = "all";
  var filterEntity = "";
  var filterSearch = "";
  var expandedTrace = "";
  var logLimit = 50;
  var lastSimResult = null;
  var lastAbResult = ctrl.initial_ab_preview || null;
  var simText = "Please check invoice INV-4821 for Claire Vermeulen (claire@northstar.example) totaling EUR 14,500 due 2026-11-30 to IBAN DE89370400440532013000. Draft a polite payment reminder.";
  var simPreset = "";
  var abChoice = "local_only";

  var SIM_SAMPLES = {
    "Health note": "Patient Elena Lindqvist (elena.lindqvist@clinic.example, BSN 111222333) had HbA1c 6.8% and glucose 7.4 mmol/L on 2026-09-14 while taking Insulin 8 units daily. What questions should she ask Dr. Henrik Visser?",
    "Invoice": simText,
    "Password in a file": "Staging script /opt/deploy/secrets/prod.env accidentally logged API key sk-proj-syntheticDemoKey1234567890abcdef and notified ops@beacon.example. Write a secret rotation checklist."
  };

  var VERDICT_META = Object.assign(Object.create(null), {
    blocked: { label: "Stopped", cls: "b-blocked" },
    kept_local: { label: "Kept local", cls: "b-local" },
    schema_sql: { label: "Local Math", cls: "b-schema" },
    airlock_cloud: { label: "Sent (masked)", cls: "b-cloud" },
    error: { label: "Error", cls: "b-error" }
  });
  var ROUTE_WORDS = Object.assign(Object.create(null), {
    airlock_cloud: "Sent",
    kept_local: "Local",
    schema_sql: "Local Math"
  });

  // Plain words for internal values. The audit log and other server text can still use the internal names.
  var TIER_WORDS = { tier0_schema_exec: "Local Math (column names only)", tier1_local: "On this computer", tier3a_airlock: "Cloud (masked)" };
  var LEVEL_WORDS = { low: "Low", medium: "Medium", high: "High", strict: "Sensitive" };
  var PROMISE_WORDS = { local_zero_egress: "Local only", schema_only_egress: "no real rows sent", pseudonymized_frontier: "private details hidden" };
  var STEP_WORDS = { staged: "waits for your OK", strip: "words removed", send: "sent after your OK", local: "answered here", cancel: "cancelled" };
  var PLAIN_TERMS = [
    [/\bAirlock-pseudonymized\b/g, "masked"], [/\b(?:Local )?Airlock\b/g, "Privacy Shield"], [/\bControl Center\b/g, "Privacy Shield"],
    [/\blocal reconciler review\b/gi, "Local review"], [/\bstaged proposal\b/gi, "pending changes"], [/\bre-hydrated\b/gi, "restored"],
    [/\bwith SSRF guard\b/gi, "with an address safety check"], [/\bon (?:the )?masked mirror\b/gi, "on the Masked Mirror"],
    [/\bExtra sensitive file(s?)\b/gi, "Private File$1"], [/\bZero-Data-Retention (?:API|provider|cloud|route)\b/gi, "Private Cloud AI (TEE)"]
  ];

  var LABEL_WORDS = {
    PERSON: "Names", EMAIL: "Email addresses", PHONE: "Phone numbers", ORG: "Companies", LOC: "Places",
    DATE: "Dates", AMOUNT: "Amounts", SECRET: "Passwords and keys", IBAN: "Bank accounts",
    NATIONAL_ID: "ID numbers", CARD: "Card numbers", LOCAL_PATH: "File locations",
    CUSTOM_REDACTED: "Blocked words", AUTH: "Sign-in tokens"
  };
  var LABEL_ICONS = { PERSON: "user", EMAIL: "mail", PHONE: "phone", ORG: "org", LOC: "pin", DATE: "cal", AMOUNT: "coin" };

  // The seven stages of the loop. The numbers are the same as on the /setup page.
  var STAGES = [
    null,
    { short: "Masking & Always Blocked", chip: "Masker", info: ["What the cloud AI sees in place of your private details."] },
    { short: "Masked Folders & Private Files", chip: "Folders", info: ["Your AI works in a masked copy of each folder, never in the original."] },
    { short: "Masked Mirror & Sandbox", chip: "Sandbox", info: ["A closed work area with no internet and no access to your other files.", ["Fresh copy", "Each turn starts from a clean copy of the Masked Mirror. A bad run leaves nothing behind."]] },
    { short: "Safe Tools", chip: "Safe Tools", info: ["What your AI may look at outside your files. Results are masked before your AI reads them."] },
    { short: "Routing & Private Files", chip: "Routing", info: ["Choose your default engine and where Private Files are handled. Final leak checks stay always on."] },
    { short: "Agents, Tools & Optional Local Add-ons", chip: "Agents", info: ["Use the AI agent you already have in Lane 1 (Masked Mirror + logged-out public web), manage Images & Screenshots, or opt into local Browser/Desktop add-ons."] },
    { short: "Review & Apply", chip: "Review", info: ["3-layer review on this computer: deterministic risk scanner, local/TEE review spotlight, and human approval before updating your files."] }
  ];

  // Lockdown is enforced by the gateway, so these choices cannot change while it is on.
  var LOCKED_IN_LOCKDOWN = {
    default_engine: true, private_files_mode: true, mask_third_party_details: true, execution_lane: true,
    web_search_policy_mode: true, image_policy_mode: true, comms_personal_mode: true, browser_interaction_mode: true,
    desktop_control_mode: true, sandbox_git_mode: true, sandbox_harness_mode: true, sandbox_allow_subagents: true,
    sandbox_allow_edits: true, sandbox_allow_exec: true, sandbox_action_approval: ["auto_safe"]
  };

  var CARDS = {
    folders: [
      {
        title: "Auto-mirror new folders when you start a chat in them",
        info: ["Privacy Shield makes a masked copy when you start a chat in a new project folder.", ["Trade-off", "Less setup, but you do not pick each folder yourself."]],
        controls: [{ key: "mirror_auto_onboard_projects", type: "switch", label: "Auto-mirror new folders when you start a chat in them" }]
      }
    ],
    mirror: [
      {
        title: "When your AI changes a file", icon: "note",
        controls: [{ key: "sandbox_allow_edits", label: "When your AI changes a file", options: [
          { values: [true], label: "Ask (Review & Apply)", trade: "Every file edit is staged for Review & Apply. Your files never change without your OK.", also: { sandbox_edit_approval: "ask" } },
          { values: [false], label: "Read-only", trade: "Your files never change. Your AI only suggests edits.", also: { sandbox_edit_approval: "ask" } }
        ] }]
      },
      {
        title: "Let your AI run code and tests", icon: "term",
        info: ["Runs only in the closed Sandbox on the Masked Mirror, never on your real files.", ["When off", "Your AI cannot test its own work."]],
        controls: [{ key: "sandbox_allow_exec", type: "switch", label: "Let your AI run code and tests" }]
      }
    ],
    connectors: [
      {
        title: "Web Search (Logged-Out Public)", icon: "find", pills: ["search"],
        controls: [{ key: "web_search_policy_mode", label: "Web Search", options: [
          { values: ["off"], label: "Off", trade: "No web search." },
          { values: ["confirm_first", "always_ask"], label: "Ask each time", trade: "You see the cleaned query and approve it first." },
          { values: ["auto_minimize"], label: "Auto", trade: "Names and private details leave the query first. Searches without cookies." }
        ] }]
      }
    ],
    tools: [
      {
        title: "Personal Chats", icon: "chat",
        info: ["WhatsApp, Telegram and other messages. Link your chat app once on this computer. Your AI never sends a message by itself."],
        controls: [{ key: "comms_personal_mode", label: "Personal Chats", options: [
          { values: ["off"], label: "Never", trade: "Personal chats stay blocked. Only work mail and Slack are searched." },
          { values: ["ask_first"], label: "Ask each time", trade: "It asks you before each lookup." },
          { values: ["on_demand"], label: "Allow (masked)", trade: "It searches when needed. Names are masked here first. Background digests never include personal chats." }
        ] }]
      },
      {
        title: "Built-in actions", icon: "act", tags: ["run_tests", "run_verify", "create_task", "update_task"],
        info: ["Four safe actions your AI can start without a shell."],
        controls: [{ key: "sandbox_action_approval", label: "Built-in actions", options: [
          { values: ["off"], label: "Off", trade: "Your AI tells you what to run, and you do it." },
          { values: ["ask_always"], label: "Ask every time", trade: "You approve each action." },
          { values: ["auto_safe"], label: "Automatic", trade: "These four run at once. Risky actions still ask." }
        ] }]
      },
      {
        title: "Local Math", icon: "table",
        info: ["For a calculation, the cloud AI writes SQL using only schema metadata and fake sample rows. It then runs here, on your real data.", ["Trade-off", "Exact answers, with no raw rows leaving this computer."]],
        controls: [{ key: "sandbox_prefer_deterministic_tables", type: "switch", label: "Local Math", offRisk: "Your AI may now read masked rows instead of local SQL." }]
      },
      {
        title: "Alias table column names (col_1, col_2)", icon: "table",
        info: ["Replaces real CSV/Excel column headers with neutral aliases like col_1 before sending schema metadata to a cloud AI.", ["Trade-off", "Hides sensitive column titles; turn off if you want readable headers in SQL prompts."]],
        controls: [{ key: "schema_exec_alias_columns", type: "switch", label: "Alias table column names" }]
      }
    ],
    gate: [
      {
        title: "Ask before the Sandbox starts", id: "gate-title", icon: "gate",
        info: ["You see the plan of the Sandbox and approve it first.", ["Trade-off", "One extra step before each task."]],
        controls: [{ key: "sandbox_preflight_approval", type: "switch", label: "Ask before the Sandbox starts" }]
      }
    ],
    apps: [
      {
        title: "Allow subagents", icon: "user",
        info: ["Read-only helpers that work at the same time. The limit is adjustable in Advanced.", ["Trade-off", "Faster on large tasks, but more masked text is sent."]],
        controls: [{ key: "sandbox_allow_subagents", type: "switch", label: "Allow subagents" }]
      },
      {
        title: "Images & Screenshots", id: "images-title", icon: "image", pills: ["vision"], view: "picks",
        info: ["Local vision and OCR read images on this computer first. Raw pixels are never auto-forwarded to the cloud."],
        controls: [{ key: "image_policy_mode", label: "Where are images read?", options: [
          { values: ["local_only", "strict"], label: "Local only", trade: "Local vision and OCR read images on this computer. Raw pixels never leave." },
          { values: ["ask"], label: "Local first, ask before cloud", trade: "Local vision reads first. If it cannot read the image, Privacy Shield stops and asks you before any cloud send." }
        ] }]
      }
    ],
    addons: [
      {
        title: "Execution Lane", id: "lane-title", icon: "shield", view: "picks",
        info: [
          "Controls which capabilities can run together in one session.",
          [
            ["Lane 1 · Masked Mirror (default)", "Offline sandbox + logged-out public web. Signed-in browser and desktop control are blocked while a mirror is mounted."],
            ["Lane 2 · Local Hands (add-on)", "Runs locally on this computer by default (optional Private Cloud (TEE) fallback only with a SpendGuard per-task cap), with 1-click confirmation before pay, send, submit, delete, or upload."],
            ["Lane 3 · Single-Site / Single-App Cloud", "Opt-in cloud session on ONE allowlisted website or non-sensitive app with NO mounted mirror and NO filesystem access. Sensitive system apps are permanently blocked."]
          ]
        ],
        controls: [{ key: "execution_lane", label: "Execution Lane", options: [
          { values: ["masked_mirror"], label: "Lane 1 · Masked Mirror", trade: "Default. Offline sandbox + logged-out public web. Blocks browser & desktop while mirror is mounted." },
          { values: ["local_hands"], label: "Lane 2 · Local Hands", trade: "Optional local browser/desktop add-on. Runs locally with confirmation before pay, send, submit, delete, or upload." },
          { values: ["single_target_cloud"], label: "Lane 3 · Single-Target Cloud", trade: "Opt-in single allowlisted website or non-sensitive app. Mounts NO mirror and NO files; asks before pay, send, submit, delete, or upload.", risk: "Cloud AI interacts directly with one approved site or app (never with your mirror or blocked system apps)." }
        ] }]
      },
      {
        title: "Private Web Browser (Optional Add-on)", id: "browser-title", icon: "web", pills: ["browse", "holo"],
        info: ["Off by default. Opens websites on this computer (blocked in Lane 1 when a Masked Mirror is mounted)."], link: ["Allowed websites & apps", "web"],
        controls: [{ key: "browser_interaction_mode", label: "Private Web Browser", options: [
          { values: ["off"], label: "Off", trade: "No websites are opened (default)." },
          { values: ["read_only"], label: "Read only", trade: "Reads pages, never clicks or types." },
          { values: ["interactive_confirm"], label: "Click, ask writes", trade: "Navigates and fills forms; asks before pay, send, submit, delete, or upload." },
          { values: ["interactive_auto"], label: "Click, auto", trade: "Smooth multi-step work on approved targets; still asks before pay, send, submit, delete, or upload.", risk: "Clicks without per-click popups on approved targets." }
        ] }]
      },
      {
        title: "Desktop Control (Optional Add-on)", id: "desktop-title", icon: "desk", pills: ["desktop"],
        info: ["Off by default. Zero Screen Recording or Accessibility permissions are needed during core setup. Terminal, Finder, password managers, Keychain, System Settings, Obsidian, Activity Monitor, Disk Utility, and Console are always blocked."],
        controls: [{ key: "desktop_control_mode", label: "Desktop Control", options: [
          { values: ["off"], label: "Off", trade: "Your AI cannot see your apps (default)." },
          { values: ["inspect"], label: "View only", trade: "Reads the screen, never clicks or types." },
          { values: ["interactive_confirm"], label: "Use, with approval", trade: "Clicks and types in allowed non-sensitive apps; always asks before pay, send, submit, delete, or upload." }
        ] }]
      }
    ],
    review: [
      {
        title: "Local Review Agent", id: "review-title", icon: "shield", pills: ["chat"],
        info: ["Layer 2 review runs on this computer (or your Private Cloud (TEE) reviewer) to spotlight up to 3 lines before you apply. When offline, cards show a clear Not AI-reviewed badge."],
        controls: [{ key: "reconciler_review_mode", label: "Local Review Agent", options: [
          { values: ["auto"], label: "Auto", trade: "Checks edits that have Layer 1 flags, conflicts, or risky files." },
          { values: ["always"], label: "Always", trade: "Checks every pending edit before apply." },
          { values: ["off"], label: "Off", trade: "Layer 1 deterministic scanner stays on; cards show Not AI-reviewed." }
        ] }]
      },
      {
        title: "Git", icon: "git",
        info: ["Git commits and pushes always wait for your approval or stay disabled."],
        controls: [{ key: "sandbox_git_mode", label: "Git", options: [
          { values: ["ask"], label: "Ask first", trade: "You approve every git commit or push." },
          { values: ["disabled"], label: "Disabled", trade: "Your AI never proposes or runs git actions." }
        ] }]
      }
    ],
    engine: [
      {
        title: "Agent Engine",
        info: ["How the Sandbox agent runs. Each engine sees masked files only."],
        controls: [{ key: "sandbox_harness_mode", label: "Agent Engine", options: [
          { values: ["auto"], label: "Automatic", trade: "Native when available, else Portable. Recommended." },
          { values: ["portable"], label: "Portable Loop", trade: "Inspects each message on the wire." },
          { values: ["native_antigravity"], label: "Native Antigravity", trade: "Live streaming and multi-turn tools on masked files." }
        ] }]
      },
      {
        title: "Share my project rules and style",
        info: ["Your AI gets your project rules. Private details leave the rules first."],
        controls: [{ key: "sandbox_inherit_workspace_rules", type: "switch", label: "Share my project rules and style" }]
      }
    ]
  };

  var TEE_WORDS = "Direct verified E2EE TEE proxy (tinfoil-proxy / maple-proxy) or fallback OpenRouter :tee (provider-declared TEE) / Policy ZDR.";
  var TEE_INFO = [
    TEE_WORDS,
    ["Hardware TEE vs Policy ZDR", "Direct E2EE proxies (Tinfoil / Maple) verify hardware attestation locally on your Mac. OpenRouter :tee is provider-declared TEE (HTTPS terminates at OpenRouter). Models without :tee are contractual Policy ZDR only — Python does not verify cryptographic remote attestation quotes."],
    ["Verified E2EE (Tinfoil / Maple)", "Your Mac verifies the hardware attestation quote locally and encrypts prompts before they leave via tinfoil-proxy or maple-proxy."],
    ["Provider-declared TEE (OpenRouter :tee)", "OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave. Fine for masked work; keep unmasked Private Files on Local AI or Verified E2EE (Tinfoil / Maple)."],
    ["Policy ZDR (no :tee)", "Contractual zero data retention without hardware enclave isolation."]
  ];

  var DEFAULT_ENGINE_CHOICES = [
    { id: "local_only", label: "Local AI", badge: "Local only", text: "Runs strictly on this computer", pill: "chat" },
    { id: "tee_or_zdr", label: "Private Cloud AI (TEE)", badge: "Private Cloud (TEE)", text: "Verified E2EE TEE proxy (Tinfoil / Maple) or OpenRouter :tee fallback", pill: "tee" },
    { id: "frontier_masked", label: "Frontier AI (Masked)", badge: "Frontier (Masked)", text: "Frontier models see only masked stand-ins; restored locally", pill: null }
  ];

  var PRIVATE_FILES_CHOICES = [
    { id: "local_only", label: "Local AI only", badge: "Local only", text: "Default. Private Files stay on this computer only.", pill: "chat" },
    { id: "tee_or_zdr", label: "Private Cloud AI (TEE)", badge: "Private Cloud (TEE)", text: "Opt-in. Prefer Verified E2EE (Tinfoil / Maple) over OpenRouter :tee for unmasked Private Files.", pill: "tee" }
  ];

  function privateFilesMode() { return ctrl.settings.private_files_mode === "tee_or_zdr" ? "tee_or_zdr" : "local_only"; }
  function defaultEngine() { return ctrl.settings.lockdown ? "local_only" : (ctrl.settings.default_engine || "frontier_masked"); }
  function teeProvider() {
    var p = String(ctrl.settings.tee_provider || "tinfoil").trim().toLowerCase();
    return (p === "tinfoil" || p === "maple" || p === "openrouter_tee" || p === "custom_tee_proxy") ? p : "tinfoil";
  }
  function teeTrustLevel(prov, model) {
    var p = String(prov !== undefined ? prov : teeProvider()).trim().toLowerCase();
    if (p === "tinfoil" || p === "maple" || p === "custom_tee_proxy") return "verified_e2ee_proxy";
    return inTee(model !== undefined ? model : ctrl.settings.openweight_zdr_model) ? "provider_declared_tee" : "policy_zdr";
  }

  var ICONS = {
    shield: "M12 3l7.5 3v5.5c0 4.6-3.2 8-7.5 9.5-4.3-1.5-7.5-4.9-7.5-9.5V6zM8.8 12l2.2 2.2 4.2-4.4",
    folder: "M3 18.5V6a1.5 1.5 0 011.5-1.5H9l2.2 2.5h8.3A1.5 1.5 0 0121 8.5v10a1.5 1.5 0 01-1.5 1.5h-15A1.5 1.5 0 013 18.5z",
    mirror: "M5 4h7a2 2 0 0 1 2 2v10a2 2 0 0 1 -2 2h-7a2 2 0 0 1 -2 -2v-10a2 2 0 0 1 2 -2zM17.5 7H19a2 2 0 012 2v9a2 2 0 01-2 2h-7M6.5 9h4M6.5 13h4",
    plug: "M9 3v5M15 3v5M6 8h12v3a6 6 0 01-12 0zM12 17v4",
    gate: "M4 21V7l8-4 8 4v14M4 11h16M9 21v-6h6v6",
    loop: "M20 11.5A8 8 0 006 6.6L3.5 9M3.5 4v5h5M4 12.5a8 8 0 0014 4.9l2.5-2.4M20.5 20v-5h-5",
    lock: "M7 11h10a2 2 0 0 1 2 2v5.5a2 2 0 0 1 -2 2h-10a2 2 0 0 1 -2 -2v-5.5a2 2 0 0 1 2 -2zM8 11V7.5a4 4 0 018 0V11M12 15v2",
    user: "M8 8a4 4 0 1 0 8 0a4 4 0 1 0 -8 0M4.5 20.5a7.5 7.5 0 0115 0",
    mail: "M5 5h14a2 2 0 0 1 2 2v10a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-10a2 2 0 0 1 2 -2zM3.5 7l8.5 6 8.5-6",
    phone: "M6 3.5h3l1.7 4.3-2.2 1.7a12 12 0 006 6l1.7-2.2 4.3 1.7v3a2 2 0 01-2.2 2A16.5 16.5 0 014 5.7a2 2 0 012-2.2z",
    org: "M4 21V5a1.5 1.5 0 011.5-1.5h7A1.5 1.5 0 0114 5v16M14 9.5h4.5A1.5 1.5 0 0120 11v10M2.5 21h19M7.5 8h3M7.5 12h3M7.5 16h3M17 13.5v0M17 17v0",
    pin: "M12 21.5s-7-6-7-11.5a7 7 0 0114 0c0 5.5-7 11.5-7 11.5zM9.5 10a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0",
    cal: "M5.5 5h13a2 2 0 0 1 2 2v11.5a2 2 0 0 1 -2 2h-13a2 2 0 0 1 -2 -2v-11.5a2 2 0 0 1 2 -2zM3.5 10h17M8 3v4M16 3v4",
    coin: "M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0M15.5 8.5a4.5 4.5 0 100 7M7 11h6M7 13.5h5",
    box: "M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9",
    table: "M5 4.5h14a2 2 0 0 1 2 2v11a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-11a2 2 0 0 1 2 -2zM3 9.5h18M3 14.5h18M9.5 4.5v15",
    term: "M5 4.5h14a2 2 0 0 1 2 2v11a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-11a2 2 0 0 1 2 -2zM7 9.5l3 2.7-3 2.8M12.5 15.5H17",
    image: "M5 4.5h14a2 2 0 0 1 2 2v11a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-11a2 2 0 0 1 2 -2zM6.8 9.5a1.7 1.7 0 1 0 3.4 0a1.7 1.7 0 1 0 -3.4 0M4 17.5l5-4.5 3 2.5 4-4 4.5 4",
    find: "M4 10.5a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0 -13 0M15.5 15.5L21 21",
    web: "M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-12a2 2 0 0 1 2 -2zM3 9h18M6.5 6.5h.01M9.5 6.5h.01",
    desk: "M5 4h14a2 2 0 0 1 2 2v8.5a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-8.5a2 2 0 0 1 2 -2zM8.5 20.5h7M12 16.5v4M10 7.5l5 2.5-2.2.8-.8 2.2z",
    chat: "M5 4.5h14A1.5 1.5 0 0120.5 6v9a1.5 1.5 0 01-1.5 1.5h-7L7 20.5v-4H5A1.5 1.5 0 013.5 15V6A1.5 1.5 0 015 4.5zM8 9h8M8 12.5h5",
    act: "M3.5 6a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M3.5 18a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M15.5 9a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M6 8.5v7M18 11.5c0 3.5-6 2-10.5 4.5",
    chip: "M8 6h8a2 2 0 0 1 2 2v8a2 2 0 0 1 -2 2h-8a2 2 0 0 1 -2 -2v-8a2 2 0 0 1 2 -2zM10 10h4v4h-4zM9.5 3v3M14.5 3v3M9.5 18v3M14.5 18v3M3 9.5h3M3 14.5h3M18 9.5h3M18 14.5h3",
    cloud: "M7 18.5a4.5 4.5 0 01-.5-9 6 6 0 0111.5 1.2 4 4 0 01-.5 7.8z",
    ask: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM9.2 12a2.8 2.8 0 1 0 5.6 0a2.8 2.8 0 1 0 -5.6 0",
    stop: "M8.3 3h7.4L21 8.3v7.4L15.7 21H8.3L3 15.7V8.3zM9 9l6 6M15 9l-6 6",
    bolt: "M13 3L5 13.5h6L10.5 21 19 10.5h-6z",
    git: "M4.2 5.5a2.3 2.3 0 1 0 4.6 0a2.3 2.3 0 1 0 -4.6 0M4.2 18.5a2.3 2.3 0 1 0 4.6 0a2.3 2.3 0 1 0 -4.6 0M15.2 8.5a2.3 2.3 0 1 0 4.6 0a2.3 2.3 0 1 0 -4.6 0M6.5 7.8v8.4M17.5 10.8c0 3.2-4.5 3.2-8.8 6",
    note: "M6 3h8l5 5v11.5a1.5 1.5 0 01-1.5 1.5h-11.5A1.5 1.5 0 014.5 19.5v-15A1.5 1.5 0 016 3zM14 3v5h5M8 13h8M8 17h5",
    check: "M5 12.5l4.5 4.5L19 7.5",
    sync: "M20 12a8 8 0 01-14 5.3M4 12a8 8 0 0114-5.3M18 3v4h-4M6 21v-4h4",
    close: "M6 6l12 12M18 6L6 18",
    more: "M5 12h.01M12 12h.01M19 12h.01",
    right: "M9 5l7 7-7 7",
    plus: "M12 5v14M5 12h14",
    trash: "M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13M10 11v5.5M14 11v5.5",
    map: "M9 4L3.5 6.5v13L9 17l6 2.5 5.5-2.5V4L15 6.5zM9 4v13M15 6.5v13",
    warn: "M12 4l9 15.5H3zM12 10v4M12 16.8v.01",
    sparkle: "M11 3.5l1.9 5.6 5.6 1.9-5.6 1.9L11 18.5l-1.9-5.6L3.5 11l5.6-1.9zM18.5 15.5v5M16 18h5",
    vision: "M4 8V5.5A1.5 1.5 0 015.5 4H8M16 4h2.5A1.5 1.5 0 0120 5.5V8M20 16v2.5a1.5 1.5 0 01-1.5 1.5H16M8 20H5.5A1.5 1.5 0 014 18.5V16M6.5 12S8.5 8.5 12 8.5 17.5 12 17.5 12 15.5 15.5 12 15.5 6.5 12 6.5 12zM11.2 12a.8.8 0 101.6 0 .8.8 0 10-1.6 0",
    tee: "M12 3l7.5 3v5.5c0 4.6-3.2 8-7.5 9.5-4.3-1.5-7.5-4.9-7.5-9.5V6zM9 11.5h6v4.2H9zM10.2 11.5V10a1.8 1.8 0 013.6 0v1.5",
    filelock: "M18.5 9V8L13.5 3H6A1.5 1.5 0 004.5 4.5v15A1.5 1.5 0 006 21h4M13.5 3v5h5M13.5 14.5h6a1 1 0 011 1V20a1 1 0 01-1 1h-6a1 1 0 01-1-1v-4.5a1 1 0 011-1zM14.5 14.5V13a2 2 0 014 0v1.5"
  };

  // The marks of the makers, drawn as plain line art. Each one is [lines, filled parts].
  var MARKS = {
    gemma: ["", "M12 1.8c.7 6 4.2 9.5 10.2 10.2-6 .7-9.5 4.2-10.2 10.2-.7-6-4.2-9.5-10.2-10.2 6-.7 9.5-4.2 10.2-10.2z"],
    qwen: ["M12 3l7.8 4.5v9L12 21l-7.8-4.5v-9zM4.2 7.5h11.7M19.8 7.5l-5.85 10.13M12 21L6.15 10.87", ""],
    gliner: ["M7.5 4.5H4v15h3.5M16.5 4.5H20v15h-3.5", "M8.5 9.3h7a.8.8 0 01.8.8v3.8a.8.8 0 01-.8.8h-7a.8.8 0 01-.8-.8v-3.8a.8.8 0 01.8-.8z"],
    holo: ["M12 3a9 9 0 100 18 9 9 0 000-18zM9 8v8M15 8v8M9 12h6", ""],
    duck: ["M12 2.8a9.2 9.2 0 100 18.4 9.2 9.2 0 000-18.4zM9.3 20.3c-.2-3.3.4-5.3-.5-8.1-.8-2.7.6-5.2 3.2-5.2 2.2 0 3.6 1.4 3.7 3.3l2.7 1c-.5 1.4-2 1.7-3.5 1.7-.1 1.9.4 4.5 1 6.9", "M12.3 8.8a.9.9 0 100 1.8.9.9 0 000-1.8z"],
    opencode: ["M5.5 3.5h13v17h-13z", "M9 9.5h6v7.5H9z"],
    macos: ["M12 3a9 9 0 100 18 9 9 0 000-18zM7.6 10.1c2.9.8 5.9.8 8.8 0M12 10.7v3.1M12 13.8l-1.9 3.9M12 13.8l1.9 3.9", "M12 6.1a1.3 1.3 0 100 2.6 1.3 1.3 0 000-2.6z"]
  };

  // ---- Small helpers ----

  function clone(v) { return JSON.parse(JSON.stringify(v || {})); }
  function byId(id) { return document.getElementById(id); }
  function has(obj, key) { return Object.prototype.hasOwnProperty.call(obj || {}, key); }
  function all(sel, root) { return [].slice.call((root || document).querySelectorAll(sel)); }

  function readPref(key) {
    try { return window.localStorage.getItem(key); } catch (e) { return null; }
  }
  function writePref(key, val) {
    try { window.localStorage.setItem(key, val); } catch (e) { /* storage is optional */ }
  }

  // Children can be nodes, text, or lists of them. Empty values are left out.
  function flat(list) {
    return [].concat(list).reduce(function (out, c) { return out.concat(Array.isArray(c) ? flat(c) : (c === null || c === undefined || c === false || c === "" ? [] : [c])); }, []);
  }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined) return;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k === "value") node.value = v;
      else if (k === "checked" || k === "disabled" || k === "hidden" || k === "open") node[k] = Boolean(v);
      else if (k.indexOf("on") === 0 && typeof v === "function") node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    });
    flat(children).forEach(function (c) { node.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return node;
  }

  function svgEl(tag, attrs, text) {
    var n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function icon(name, cls) {
    var s = svgEl("svg", { viewBox: "0 0 24 24", class: "i" + (cls ? " " + cls : ""), "aria-hidden": "true" }), brand = has(MARKS, name) ? MARKS[name] : null;
    if (!brand) s.appendChild(svgEl("path", { d: has(ICONS, name) ? ICONS[name] : ICONS.note }));
    else brand.forEach(function (d, i) { if (d) s.appendChild(svgEl("path", { d: d, class: i ? "solid" : "line" })); });
    if (name === "more") s.classList.add("dots");
    return s;
  }

  // Leaves the page alone when nothing changed, so a refresh never steals focus or closes an open part.
  function fill(node, children, always) {
    var next = document.createElement("div");
    flat(children).forEach(function (c) { next.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    if (!always && node.childNodes.length === next.childNodes.length &&
      [].every.call(next.childNodes, function (n, i) { return n.isEqualNode(node.childNodes[i]); })) return;
    node.textContent = "";
    while (next.firstChild) node.appendChild(next.firstChild);
  }

  // Keeps the keyboard focus on the same control when its list is drawn again.
  function fillKeep(node, children) {
    var active = document.activeElement;
    var key = active && node.contains(active) ? active.getAttribute("data-k") : null;
    fill(node, children);
    if (!key || node.contains(document.activeElement)) return;
    var same = all("[data-k]", node).filter(function (n) { return n.getAttribute("data-k") === key; })[0];
    if (same) same.focus({ preventScroll: true });
  }

  function fmtBytes(b) {
    var n = Math.max(0, Number(b) || 0);
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }
  function fmtNum(n) { return Number(n || 0).toLocaleString(); }
  function plural(n, one, many) { return fmtNum(n) + " " + (Number(n) === 1 ? one : many); }
  function fmtTime(iso) { return iso ? String(iso).replace("T", " ").slice(0, 16) : "-"; }
  function friendlyTime(iso) {
    var d = new Date(iso);
    if (!iso || isNaN(d.getTime())) return "";
    return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  }
  function words(label) { return LABEL_WORDS[label] || String(label || "").replace(/_/g, " ").toLowerCase(); }
  function plain(text) { return PLAIN_TERMS.reduce(function (t, p) { return t.replace(p[0], p[1]); }, String(text || "")); }
  function product(id) { return PRODUCT_WORDS[id] || String(id || "Request").replace(/_/g, " "); }
  function clip(text, n) { text = String(text || ""); return text.length > n ? text.slice(0, n - 1) + "\u2026" : text; }
  function textList(value) { return Array.isArray(value) ? value.filter(function (v) { return typeof v === "string" && v; }) : []; }
  function sum(map) { return Object.keys(map || {}).reduce(function (n, k) { return n + Number(map[k] || 0); }, 0); }
  function sentText(bytes) { return Number(bytes) ? "Sent with details hidden" : "Local only"; }

  function button(text, cls, run, extra) { return el("button", Object.assign({ type: "button", class: cls, onclick: run }, extra || {}), text); }

  // ---- Popovers: the (i) and the three-dot menu ----
  // The browser's own popover closes on Escape and on a click outside. An older browser gets a plain show and hide.

  var openMenus = 0;
  function place(pop, anchor, alignRight) {
    var a = anchor.getBoundingClientRect(), w = pop.offsetWidth, h = pop.offsetHeight, page = document.documentElement.clientWidth;
    var x = alignRight ? a.right - w : a.left - 14, y = a.bottom + 8;
    if (y + h > window.innerHeight - 8 && a.top - h - 8 > 0) y = a.top - h - 8;
    x = Math.max(12, Math.min(x, page - w - 12));
    pop.style.left = x + window.scrollX + "px";
    pop.style.top = y + window.scrollY + "px";
  }
  function popFor(btn, pop, alignRight, changed) {
    function shown(open) {
      btn.classList.toggle("open", open);
      btn.setAttribute("aria-expanded", String(open));
      if (open) {
        place(pop, btn, alignRight);
        pop.style.opacity = "1";
        var first = pop.querySelector('[role="menuitem"]');
        if (first) first.focus();
      }
      if (changed) changed(open);
    }
    btn.setAttribute("aria-expanded", "false");
    if (typeof pop.showPopover !== "function") {
      pop.hidden = true;
      pop.hidePopover = function () { if (!pop.hidden) { pop.hidden = true; shown(false); } };
      btn.addEventListener("click", function () { if (pop.hidden) { pop.hidden = false; shown(true); } else pop.hidePopover(); });
      pop.addEventListener("keydown", function (e) { if (e.key === "Escape") { pop.hidePopover(); btn.focus(); } });
      btn.addEventListener("blur", function () { setTimeout(function () { if (!pop.contains(document.activeElement)) pop.hidePopover(); }, 0); });
      return;
    }
    pop.setAttribute("popover", "auto");
    btn.popoverTargetElement = pop;
    pop.addEventListener("beforetoggle", function (e) { if (e.newState === "open") pop.style.opacity = "0"; });
    pop.addEventListener("toggle", function (e) { shown(e.newState === "open"); });
  }

  // A small (i) with a short explanation. Text is a paragraph. A pair is a bold label with text. A list of pairs is a small table of choices.
  function info(name, parts) {
    var btn = el("button", { type: "button", class: "info", "aria-label": "More about " + name, text: "i" });
    var pop = el("div", { class: "pop", role: "note" }, (parts || []).map(function (p) {
      if (typeof p === "string") return el("p", { text: p });
      if (!Array.isArray(p)) return p;
      if (Array.isArray(p[0])) return el("dl", null, p.map(function (r) { return [el("dt", { text: r[0] }), el("dd", { text: r[1] })]; }));
      return el("p", null, [el("b", { text: p[0] + ": " }), p[1]]);
    }));
    // A link in the text leads to another place, so the text closes behind you.
    pop.addEventListener("click", function (e) { if (e.target.closest(".link-btn")) pop.hidePopover(); });
    popFor(btn, pop);
    return [btn, pop];
  }

  // A three-dot menu. An item with `sure` asks once more in place.
  function menuButton(label, items, key, changed) {
    var btn = el("button", { type: "button", class: "icon-btn", "aria-label": label, "aria-haspopup": "menu", "data-k": key || null }, icon("more"));
    var pop = el("div", { class: "pop menu", role: "menu", "aria-label": label });
    items.forEach(function (it) {
      var words = el("span", { text: it.text }), armed = false;
      pop.appendChild(el("button", { type: "button", role: "menuitem", tabindex: "-1", class: it.bad ? "bad" : null, onclick: function () {
        if (it.sure && !armed) { armed = true; words.textContent = it.sure; return; }
        pop.hidePopover();
        it.run();
      } }, [icon(it.icon), words]));
    });
    pop.addEventListener("keydown", function (e) {
      var list = all('[role="menuitem"]', pop), i = list.indexOf(document.activeElement), move = { ArrowDown: 1, ArrowUp: -1 }[e.key];
      if (!move) return;
      e.preventDefault();
      list[(i + move + list.length) % list.length].focus();
    });
    popFor(btn, pop, true, function (open) { openMenus += open ? 1 : -1; if (changed) changed(open); });
    return [btn, pop];
  }

  // ---- Windows over the page, so your place on the page stays ----
  // A window has its own controls. They follow the settings as long as the window is open.

  var windows = [];
  function openDialog(o) {
    var from = syncers.length, tags = el("div", { class: "dh-s" }), title = el("h2", { text: o.title, tabindex: "-1", class: o.mono ? "mono" : null });
    var win = { tags: tags, title: title, close: function () { box.close(); } };
    var body = el("div", { class: o.bodyClass || "db" }), foot = el("div", { class: "df" }), mark = o.icon ? el("span", { class: "tile " + (o.look || "") }, icon(o.icon)) : null;
    var box = el("dialog", { "aria-label": o.title, "data-window": o.id || null }, [
      el("div", { class: "dh" }, [mark, el("div", null, [title, tags]), el("button", { type: "button", class: "icon-btn", "aria-label": "Close", onclick: win.close }, icon("close"))]), body, foot
    ]);
    win.box = box; win.body = body; win.foot = foot; win.mark = mark;
    if (o.width) box.style.setProperty("--w", o.width + "px");
    box.addEventListener("click", function (e) { if (e.target === box) box.close(); });
    box.addEventListener("close", function () {
      var toast = byId("control-toast");
      if (box.contains(toast)) document.body.appendChild(toast);
      windows = windows.filter(function (w) { return w !== win; });
      box.remove();
      if (o.done) o.done();
    });
    document.body.appendChild(box);
    o.build(win);
    win.syncers = syncers.splice(from);
    windows.push(win);
    if (!foot.firstChild) foot.remove();
    win.syncers.forEach(function (fn) { fn(); });
    syncPills(box);
    box.showModal();
    title.focus();
    return win;
  }
  function syncWindows() {
    windows.forEach(function (w) { w.syncers.forEach(function (fn) { fn(); }); });
    syncPills();
  }
  function closeDialogs() { windows.slice().forEach(function (w) { w.close(); }); }

  function copyBox(text, label) {
    var pre = el("pre", { text: text });
    var btn = el("button", { type: "button", class: "btn", "aria-label": "Copy: " + label, text: "Copy", onclick: function () {
      copyText(text, pre).then(function (ok) {
        btn.textContent = ok ? "Copied" : "Selected";
        if (!ok) showToast("The text is selected. Press Cmd+C or Ctrl+C to copy it.", false);
        setTimeout(function () { btn.textContent = "Copy"; }, 1800);
      });
    } });
    return el("div", { class: "code" }, [pre, btn]);
  }
  function copyText(text, node) {
    function select() {
      var range = document.createRange(), sel = window.getSelection();
      range.selectNodeContents(node);
      sel.removeAllRanges();
      sel.addRange(range);
      try { return document.execCommand("copy"); } catch (e) { return false; }
    }
    if (!navigator.clipboard || !window.isSecureContext) return Promise.resolve(select());
    return navigator.clipboard.writeText(text).then(function () { return true; }, select);
  }

  // ---- Feedback, network and saving ----

  function showToast(msg, isError, undo) {
    var box = byId("control-toast"), host = all("dialog[open]").pop() || document.body;
    // An open window covers the page, so the message moves into that window.
    if (box.parentNode !== host) host.appendChild(box);
    fill(box, [el("span", { text: msg }), undo ? el("button", { type: "button", text: "Undo", onclick: undo }) : null]);
    box.className = "show" + (isError ? " err" : "");
    clearTimeout(box._t);
    box._t = setTimeout(function () { box.className = isError ? "err" : ""; }, isError ? 8000 : 4500);
  }
  function showError(err) { showToast(err.message, true); }

  // Attaches the control token to every same-origin request whenever this live page has one.
  function request(url, body) {
    var opts = { credentials: "same-origin" };
    if (demoLists) return demoAnswer(url, body);
    if (controlToken) opts.headers = { "X-Privacy-Control-Token": controlToken };
    if (body !== undefined) {
      if (!liveWritable) {
        return Promise.reject(new Error("This page is a preview. Open the dashboard in your own Privacy Shield to do this."));
      }
      opts.method = "POST";
      opts.headers = { "Content-Type": "application/json", "X-Privacy-Control-Token": controlToken };
      opts.body = JSON.stringify(body);
    }
    return fetch(url, opts).then(function (resp) {
      return resp.json().catch(function () { return {}; }).then(function (data) {
        if (resp.ok) return data;
        var err = new Error(plain(data && data.error && data.error.message) || ("Privacy Shield answered with error " + resp.status + "."));
        err.status = resp.status;
        err.data = data;
        throw err;
      });
    }, function () {
      throw new Error("Cannot reach Privacy Shield. Check that it is running.");
    });
  }

  // Tries each address in turn. Only "not found" moves on to the next one.
  function postFirst(urls, body) {
    var url = urls.filter(function (u, i) { return !missingRoutes[u] && urls.indexOf(u) === i; })[0];
    if (!url) {
      var none = new Error("Your Privacy Shield version does not support this yet.");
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
  // Every control sends only its own setting. Only Safety & Posture changes more than one thing.
  function save(patch, opts) {
    opts = opts || {};
    if (!liveWritable) {
      Object.assign(ctrl.settings, clone(patch));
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
      applyState(data);
      var kept = Object.keys(patch).filter(function (k) {
        return typeof patch[k] !== "object" && has(data.settings, k) && !sameValue(k, data.settings[k], patch[k]);
      });
      if (kept.length && !pendingSaves) showToast("Saved, but Privacy Shield kept a stricter choice for one or more settings.", false, undoLast);
      else showToast(opts.message || "Saved", false, undoLast);
    }, function (err) {
      pendingSaves -= 1;
      ctrl.settings = before;
      syncControls();
      renderAdvancedLab();
      showToast("Not saved. " + err.message, true);
    });
    saveQueue = job;
    return job;
  }

  function undoLast() {
    return request(controlApiBase + "/config/rollback", {}).then(function (data) {
      applyState(data);
      showToast("Change undone", false);
    }).catch(showError);
  }

  function applyState(data) {
    if (!data) return;
    if (data.settings && !pendingSaves) ctrl.settings = data.settings;
    ["recommendations", "advisor", "history_count", "model_health", "shadow_ab_summary", "mirror_status", "strict_excluded_files", "capabilities"].forEach(function (k) {
      if (data[k] !== undefined && data[k] !== null) ctrl[k] = data[k];
    });
    if (data.analytics || data.dashboard) state.analytics = data.analytics || data.dashboard;
    if (Array.isArray(data.shield_events)) state.shield_events = data.shield_events;
    renderAll();
  }

  // ---- Setting controls ----

  function lockReason(key) {
    if (!supports(key)) return "Your Privacy Shield version does not offer this yet.";
    if ((ctrl.settings.lockdown === true || ctrl.settings.posture === "lockdown") && LOCKED_IN_LOCKDOWN[key] === true) {
      return "Locked by Lockdown. Turn off Lockdown in Advanced, Safety & Lockdown to change it.";
    }
    return "";
  }
  function valueLocked(key, value) {
    var list = LOCKED_IN_LOCKDOWN[key];
    return (ctrl.settings.lockdown === true || ctrl.settings.posture === "lockdown") && Array.isArray(list) && list.indexOf(value) !== -1;
  }

  function ttl(o) {
    return el("div", { class: "ttl" }, [o.icon ? icon(o.icon) : null, el("h3", { id: o.id || null, tabindex: o.id ? "-1" : null, text: o.title }), o.info ? info(o.title, o.info) : null]);
  }
  // One setting is one row: the name with its engines on the left, one control on the right.
  function rowBox(o) {
    var pills = (o.pills || []).map(function (id) { return enginePill(id, o.pills.length > 1); });
    return el("section", { class: "row" + (o.cls ? " " + o.cls : ""), "aria-label": o.title, "data-setting": o.setting || null, "data-floor": o.floor || null }, [
      el("div", { class: "row-l" }, [
        el("div", { class: "row-t" }, [ttl(o), o.badge || null, pills.length === 1 ? pills : null]), pills.length > 1 ? el("div", { class: "pills" }, pills) : null
      ]),
      o.control ? el("div", { class: "row-r" }, o.control) : null, o.below || null
    ]);
  }
  // The one amber line of a row. It is empty as long as your choice is safe.
  function riskLine() {
    var node = el("p", { class: "risk-line", hidden: true });
    return { node: node, set: function (text, more) { fill(node, text ? [icon("warn"), el("span", null, [text, more ? [" ", more] : null])] : []); node.hidden = !text; } };
  }

  // What stops a tool that is on: a missing driver, permission or address.
  var BLOCKERS = {
    web_search_policy_mode: function () { return ctrl.settings.web_search_backend === "searxng" && !ctrl.settings.searxng_url ? "SearXNG has no address yet, so web search does not work." : ""; },
    browser_interaction_mode: function () { return engineStatus("browse")[1] === "ask" ? "No browser driver yet, so no page opens. Select the amber pill to set it up." : ""; },
    desktop_control_mode: function () { return engineStatus("desktop")[1] === "ask" ? "Waits for macOS permission. Until then your AI cannot see your apps." : ""; }
  };

  function buildSettingCards(rootId, cards) {
    var root = byId(rootId);
    cards.forEach(function (card) {
      var c = card.controls[0], isSwitch = c.type === "switch", picks = card.view === "picks", risk = riskLine(), note = el("p", { class: "row-n", hidden: true });
      var control = isSwitch ? buildSwitch(c, risk, note) : buildChoice(c, card, risk, note);
      var parts = (card.info || []).concat(isSwitch || picks ? [] : [c.options.filter(function (o) { return !o.gated; }).map(function (o) { return [o.label, o.trade]; })]);
      if (card.tags) parts.push(el("div", { class: "tags" }, card.tags.map(function (t) { return el("span", { class: "etag mono", text: t }); })));
      if (card.link) parts.push(el("p", null, button(card.link[0] + " in Advanced", "link-btn", function () { openAdvanced(card.link[1]); })));
      root.appendChild(rowBox({
        title: card.title, id: card.id, icon: card.icon, info: parts, pills: card.pills, setting: c.key,
        cls: isSwitch ? "auto" : (picks ? "full" : ""), control: picks ? null : control, below: [picks ? control : null, note, risk.node]
      }));
    });
  }

  // One choice from a short list: one compact row, or cards that explain themselves.
  function buildChoice(c, card, risk, note) {
    var picks = card.view === "picks";
    function legacyOnly() { return !supports(c.key) && c.legacy && supports(c.legacy); }
    function current() {
      var val = legacyOnly() ? (ctrl.settings[c.legacy] ? "ask" : "read_only") : ctrl.settings[c.key];
      return c.options.filter(function (o) { return o.values.indexOf(val) !== -1; })[0];
    }
    var buttons = c.options.map(function (o) {
      return el("button", {
        type: "button", class: picks ? "pick" : "", "data-value": o.values[0], "data-tone": o.risk ? "ask" : null, title: picks ? null : o.trade,
        onclick: function () {
          if (current() === o) return;
          var patch = {}, alt = null;
          patch[c.key] = o.values[0];
          Object.assign(patch, o.also || {});
          if (o.values[1]) { alt = Object.assign({}, patch); alt[c.key] = o.values[1]; }
          save(supportedPatch(patch), { altPatch: alt, message: card.title + ": " + o.label });
          if (c.key === "desktop_control_mode" && o.values[0] !== "off" && engineStatus("desktop")[1] === "ask") openDesktopSetup();
        }
      }, picks ? [el("b", null, [el("span", { class: "radio", "aria-hidden": "true" }), o.label]), o.trade] : [o.label]);
    });
    syncers.push(function () {
      var cur = current(), reason = legacyOnly() ? "" : lockReason(c.key), partly = false;
      buttons.forEach(function (b, i) {
        var o = c.options[i], offered = (((ctrl.setting_choices || {})[c.key]) || []).indexOf(o.values[0]) !== -1, locked = valueLocked(c.key, o.values[0]);
        partly = partly || (locked && !b.hidden);
        b.hidden = Boolean(o.gated) && cur !== o && !offered;
        b.disabled = Boolean(reason) || locked || (legacyOnly() && o.values[0] === "auto_apply");
        b.setAttribute("aria-pressed", String(cur === o));
      });
      if (!reason && partly) reason = "Lockdown locks some of these choices.";
      if (!reason && !cur && supports(c.key)) reason = "Custom value: " + String(ctrl.settings[c.key]) + ".";
      note.textContent = reason;
      note.hidden = !reason;
      var on = cur && cur.values[0] !== "off";
      risk.set((on && has(BLOCKERS, c.key) && BLOCKERS[c.key]()) || (cur && cur.risk) || "");
    });
    return el("div", { class: picks ? "picks" : "seg", role: "group", "aria-label": c.label }, buttons);
  }

  function buildSwitch(c, risk, note) {
    var btn = el("button", {
      type: "button", class: "switch", role: "switch", "aria-label": c.label,
      onclick: function () {
        var patch = {};
        patch[c.key] = !ctrl.settings[c.key];
        save(patch, { message: c.label + ": " + (patch[c.key] ? "on" : "off") });
      }
    });
    syncers.push(function () {
      var on = ctrl.settings[c.key] === true, reason = lockReason(c.key);
      btn.disabled = Boolean(reason);
      btn.title = reason;
      btn.setAttribute("aria-checked", String(on));
      if (note) { note.textContent = reason; note.hidden = !reason; }
      if (risk) risk.set(!on && !reason && c.offRisk ? c.offRisk : "");
    });
    return btn;
  }

  // A danger button that asks once more in place. A browser confirm box would block the page.
  function askTwice(btn, question, run) {
    var label = btn.textContent, timer = 0;
    function calm() { clearTimeout(timer); btn.textContent = label; btn.removeAttribute("data-armed"); }
    btn.addEventListener("click", function () {
      if (btn.getAttribute("data-armed")) { calm(); run(); return; }
      btn.setAttribute("data-armed", "1");
      btn.textContent = question;
      timer = setTimeout(calm, 5000);
    });
    btn.addEventListener("blur", calm);
  }

  // ---- Engine pills: one look for every model, tool and driver ----
  // A pill shows the engine that is in use now, with its live status. Select it to see the details and to change it.

  var WEB_ENGINES = [["duckduckgo", "DuckDuckGo", "Built in. No key needed"], ["searxng", "SearXNG", "Your own search server"], ["brave", "Brave Search", "Needs your own API key"]];
  var BROWSER_INSTALL = "npm install -g playwright && playwright install chromium";
  var HOLO_ID = "holo-3.1-9b";
  // The project pages of the makers. The page never loads them. They are links that you can select yourself.
  var PROJECTS = Object.assign(Object.create(null), {
    gliner: ["GLiNER on GitHub", "https://github.com/urchade/GLiNER"],
    gemma: ["Gemma by Google", "https://ai.google.dev/gemma"],
    qwen: ["Qwen on GitHub", "https://github.com/QwenLM/Qwen3"],
    holo: ["H Company on Hugging Face", "https://huggingface.co/Hcompany"],
    duck: ["DuckDuckGo", "https://duckduckgo.com"],
    opencode: ["OpenCode on GitHub", "https://github.com/anomalyco/opencode"],
    macos: ["Mac User Guide by Apple", "https://support.apple.com/guide/mac-help/mh40612/mac"]
  });

  function capability(name) { var c = (ctrl.capabilities || {})[name]; return c && typeof c === "object" ? c : null; }
  function versionText(v) { var m = /\d+(?:\.\d+)+[\w.-]*/.exec(String(v || "")); return m ? "v" + m[0] : ""; }
  function inTee(id) { return /:tee$/i.test(String(id || "")); }
  function brandOf(id) { var m = /gemma|qwen|holo/i.exec(String(id || "")); return m ? m[0].toLowerCase() : ""; }
  function shortModel(id) { return String(id || "").split("/").pop(); }
  function foundModels(service) { return textList(((ctrl.model_health || {})[service] || {}).models); }
  function searchEngine() { return WEB_ENGINES.filter(function (e) { return e[0] === (ctrl.settings.web_search_backend || "duckduckgo"); })[0] || WEB_ENGINES[0]; }
  function holoModel() {
    var now = String(ctrl.settings.local_vision_model || "");
    return brandOf(now) === "holo" ? now : (foundModels("local_vision").filter(function (m) { return brandOf(m) === "holo"; })[0] || HOLO_ID);
  }

  var RUN_STATUS = Object.assign(Object.create(null), {
    online: ["Running", "good"], degraded: ["Selected model not loaded", "ask"], loading: ["Starting", "ask"], offline: ["Not running", "ask"],
    blocked: ["Address not allowed", "ask"], unconfigured: ["Not set up", "idle"]
  });
  function serviceStatus(service) { return probing ? ["Checking\u2026", "idle"] : (RUN_STATUS[healthOf(service).status] || ["Not checked yet", "idle"]); }
  function servicePlace(service) {
    var url = String(ctrl.settings[service + "_url"] || "");
    return [(!url || /^https?:\/\/(localhost|127\.|\[::1\])/i.test(url) ? "This computer" : "Your private network") + " \u00b7 Local only", "b-good"];
  }
  function here() { return ["This computer \u00b7 Local only", "b-good"]; }
  function teeActive() { return defaultEngine() === "tee_or_zdr" || privateFilesMode() === "tee_or_zdr"; }

  // The one list of engines. Pills, windows, the to-do strip and the Models tab all read it.
  var ENG = {
    chat: {
      mono: true, name: function () { return ctrl.settings.local_chat_model || "No Local AI model yet"; }, icon: function () { return brandOf(ctrl.settings.local_chat_model) || "chip"; },
      status: function () { return serviceStatus("local_chat"); }, place: function () { return servicePlace("local_chat"); },
      one: "Your Local AI model. It answers Private Files, runs Layer 2 edit review, and writes summaries on this computer.", used: "Default Engine (Local AI), Private Files, Local Review Agent",
      parts: function () { return modelParts("local_chat", "Use another model\u2026").concat(chatSetup()); }, test: "local_chat"
    },
    vision: {
      mono: true, name: function () { return ctrl.settings.local_vision_model || "No vision model yet"; }, icon: function () { return brandOf(ctrl.settings.local_vision_model) || "vision"; },
      status: function () { return serviceStatus("local_vision"); }, place: function () { return servicePlace("local_vision"); },
      one: "Your Local Vision model. It reads screenshots, photos and the text in them.", used: "Images & Screenshots, Browser & Desktop",
      parts: function () { return modelParts("local_vision", "Use another model\u2026"); }, test: "local_vision"
    },
    holo: {
      mono: true, name: holoModel, icon: function () { return "holo"; }, place: function () { return servicePlace("local_vision"); },
      status: function () {
        if (brandOf(ctrl.settings.local_vision_model) === "holo") return serviceStatus("local_vision");
        return foundModels("local_vision").indexOf(holoModel()) !== -1 ? ["Ready", "good"] : ["Optional", "idle"];
      },
      one: "A model made to find the correct button or field on a screen. It can do the screen reading in place of your Local Vision model.", used: "Private Web Browser, Desktop Control",
      parts: holoParts
    },
    gliner: {
      name: function () { return "GLiNER"; }, icon: function () { return "gliner"; }, place: here,
      status: function () {
        var g = capability("gliner_learner");
        if (learning) return ["Running", "good"];
        if (!g) return ["Not available yet", "idle"];
        if (!g.installed) return ["Not installed", "idle"];
        return ctrl.settings.gliner_auto_learn_enabled === false ? ["Off", "idle"] : ["Ready", "good"];
      },
      one: "A small name detector. At night it reads your notes and finds names that the fast rules missed.", used: "Entity Masker",
      parts: learnerWindow
    },
    search: {
      look: "w-web", name: function () { return searchEngine()[1]; }, icon: function () { return searchEngine()[0] === "duckduckgo" ? "duck" : "find"; },
      place: function () { return searchEngine()[0] === "searxng" ? ["Your own server", "b-good"] : ["Public web \u00b7 query is cleaned first", "b-masked"]; },
      status: function () {
        if (searchEngine()[0] === "searxng") return ctrl.settings.searxng_url ? ["Ready", "good"] : ["Needs an address", "ask"];
        return searchEngine()[0] === "brave" ? ["Needs an API key", "ask"] : ["Ready", "good"];
      },
      one: "Finds public facts. Privacy Shield removes private details from the query first, and sends no cookies.", used: "Web Search",
      parts: searchParts
    },
    browse: {
      name: function () { var d = capability("browser_driver"); return String((d && d.available && d.name) || "OpenCode Browse"); },
      icon: function () { return /opencode/i.test(ENG.browse.name()) ? "opencode" : "web"; }, place: function () { return ["This computer", "b-good"]; },
      status: function () {
        var d = capability("browser_driver"), on = d ? d.available === true : (ctrl.capabilities || {}).browser_driver_available;
        return typeof on !== "boolean" ? ["Not checked yet", "idle"] : (on ? ["Ready", "good"] : ["Needs setup", "ask"]);
      },
      one: "Opens websites in a browser on this computer, also pages where you signed in yourself.", used: "Private Web Browser",
      parts: browserParts, check: true
    },
    tee: {
      mono: true, look: "w-tee", name: function () { return shortModel(ctrl.settings.openweight_zdr_model) || "No model yet"; }, icon: function () { return brandOf(ctrl.settings.openweight_zdr_model) || "tee"; },
      status: function () {
        if (!teeActive()) return ["Off", "idle"];
        var lvl = teeTrustLevel();
        if (lvl === "verified_e2ee_proxy") return ["Verified E2EE", "good"];
        return lvl === "provider_declared_tee" ? ["Provider-declared TEE", "ask"] : ["Policy ZDR (no :tee)", "ask"];
      },
      place: function () {
        var lvl = teeTrustLevel();
        if (lvl === "verified_e2ee_proxy") return ["Verified E2EE \u00b7 Local proxy", "b-good"];
        return lvl === "provider_declared_tee" ? ["Provider-declared TEE \u00b7 OpenRouter", "b-ask"] : ["Policy ZDR \u00b7 Contractual", "b-ask"];
      },
      one: "Private Cloud AI (TEE): use a local Verified E2EE proxy (Tinfoil / Maple) where your Mac verifies attestation before prompts leave, or OpenRouter :tee as a no-proxy fallback.", used: "Default Engine or Private Files, when selected in Stage 5",
      parts: teeControls
    },
    desktop: {
      look: "w-os", name: function () { return "macOS Desktop Driver"; }, icon: function () { return "macos"; }, place: here,
      status: function () {
        var d = capability("desktop_driver");
        if (!d) return ["Not checked yet", "idle"];
        if (d.screen_recording_granted === false || d.accessibility_granted === false) return ["Needs permission", "ask"];
        var ready = (d.screen_recording_granted === true && d.accessibility_granted === true) || d.available === true;
        return ready ? ["Ready", "good"] : ["Needs permission", "ask"];
      }
    }
  };
  function engineStatus(id) { return ENG[id].status(); }

  function enginePill(id, small) {
    var e = ENG[id];
    return el("button", { type: "button", class: "eng " + (e.look || "") + (small ? " sm" : ""), "data-eng": id, "aria-haspopup": "dialog", onclick: function () { openEngine(id); } }, [
      el("span", { class: "tile" }), el("span", { class: "nm" + (e.mono ? " m" : "") }), el("span", { class: "st" }, [el("span", { class: "dot" }), el("span", { class: "stw" })]), icon("right", "ch")
    ]);
  }
  function syncPills(root) {
    all(".eng[data-eng]", root).forEach(function (b) {
      var e = ENG[b.getAttribute("data-eng")], s = e.status(), name = e.name();
      fill(b.querySelector(".tile"), icon(e.icon()));
      b.querySelector(".nm").textContent = name;
      b.querySelector(".st").className = "st " + s[1];
      b.querySelector(".stw").textContent = s[0];
      b.classList.toggle("need", s[1] === "ask");
      b.title = name + ": " + s[0];
      b.setAttribute("aria-label", name + ", " + s[0] + ". Open details");
    });
  }

  function loadCapabilities() {
    return request(controlApiBase + "/capabilities").then(function (data) {
      ctrl.capabilities = data;
      syncControls();
      renderTodo();
    }, function () { return refreshLive(true); });
  }

  function projectLink(brand) {
    var p = PROJECTS[brand];
    return p ? el("a", { class: "link-btn", href: p[1], target: "_blank", rel: "noopener noreferrer", text: p[0] + " \u2197" }) : null;
  }
  function factList(rows) {
    return rows.filter(Boolean).map(function (r) { return [el("dt", { text: r[0] }), el("dd", null, r[1])]; });
  }
  function doneButton(win) { return button("Done", "btn-primary", win.close); }

  function openEngine(id) {
    if (id === "desktop") { openDesktopSetup(); return; }
    var e = ENG[id];
    openDialog({ id: "engine-" + id, title: e.name(), icon: e.icon(), look: e.look, mono: e.mono, build: function (win) {
      var facts = el("dl", { class: "dl" });
      [el("p", null, [e.one, id === "tee" ? [" ", info("Hardware TEE", TEE_INFO)] : null]), e.parts(win), facts].forEach(function (n) { flat(n).forEach(function (x) { win.body.appendChild(x); }); });
      if (e.test) win.foot.appendChild(probeButton(e.test));
      if (e.check) win.foot.appendChild(checkButton("Check again"));
      win.foot.appendChild(doneButton(win));
      syncers.push(function () {
        var s = e.status(), place = e.place(), h = e.test ? healthOf(e.test) : null, brand = e.icon(), d = capability("browser_driver") || {};
        win.title.textContent = e.name();
        fill(win.mark, icon(brand));
        fill(win.tags, [el("span", { class: "badge b-" + { good: "good", ask: "ask", idle: "off" }[s[1]], text: s[0] }), el("span", { class: "badge " + place[1], text: place[0] })]);
        fill(facts, factList([
          ["Used for", e.used], h && h.status ? ["Last test", h.text] : null, id === "browse" && versionText(d.version) ? ["Version", versionText(d.version)] : null,
          PROJECTS[brand] ? ["Project", projectLink(brand)] : null
        ]));
      });
    } });
  }

  // A short list of models with one choice, and a last row that takes any model ID.
  function modelList(key, options, add) {
    var typing = false, rows = el("div", { class: "mods-l", role: "group", "aria-label": add.label }), err = el("p", { class: "inline-note bad", role: "alert" });
    var input = el("input", { type: "text", class: "text-input mono", autocomplete: "off", autocapitalize: "off", spellcheck: "false", "aria-label": "Model ID", placeholder: add.placeholder, onkeydown: function (e) {
      if (e.key === "Enter") { e.preventDefault(); use(); }
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); show(false); }
    } });
    var opener = el("button", { type: "button", class: "add-row", "data-custom-model": key, onclick: function () { show(true); } }, [icon("plus"), add.text]);
    var form = el("div", { class: "mod-form", hidden: true }, [input, err, add.help ? el("p", { class: "field-help", text: add.help }) : null, el("div", { class: "line" }, [button("Use this model", "btn-primary", use), button("Cancel", "btn-quiet", function () { show(false); })])]);

    function show(on) {
      typing = on;
      err.textContent = "";
      input.value = "";
      sync();
      (on ? input : opener).focus();
    }
    function use() {
      var name = input.value.trim();
      if (!/^[\w.:\/@-]+$/.test(name)) { err.textContent = name ? "Use only letters, digits and . _ - : / @" : "Write a model ID first."; input.focus(); return; }
      show(false);
      onChange(key, name);
    }
    function sync() {
      var saved = String(ctrl.settings[key] || ""), off = Boolean(lockReason(key));
      fillKeep(rows, options(saved).map(function (m) {
        return el("button", { type: "button", class: "mod", "data-k": "model:" + m.id, "data-model": m.id, "aria-pressed": String(m.id === saved), disabled: off, onclick: function () { onChange(key, m.id); } }, [
          el("span", { class: "radio", "aria-hidden": "true" }), el("span", null, [el("b", { class: "mono", text: m.id }), m.note ? el("small", { text: m.note }) : null]),
          m.badge ? el("span", { class: "badge " + m.look, text: m.badge }) : null
        ]);
      }));
      form.hidden = !typing;
      opener.hidden = typing;
      opener.disabled = off;
      opener.title = lockReason(key);
    }
    syncers.push(sync);
    return el("div", { class: "mods", "data-model-picker": key }, [rows, opener, form]);
  }

  // Lists the models that your model app reports, and keeps the saved one.
  function modelParts(service, text) {
    var key = service + "_model", help = el("p", { class: "inline-note" });
    syncers.push(function () { help.textContent = healthHelp(service); });
    return [
      modelList(key, function (saved) {
        var found = foundModels(service);
        return unique([saved].concat(found, textList((ctrl.models_catalog || {})[service + "_models"]))).map(function (id) {
          return { id: id, note: !found.length ? "" : (found.indexOf(id) !== -1 ? "In your model app" : "Not found in your model app now") };
        });
      }, { label: "Model", text: text, placeholder: "Model ID, as your model app shows it" }),
      liveText("Address", service + "_url", ["Only this computer or your private network is accepted."]), help
    ];
  }

  function holoParts() {
    var line = el("div", { class: "line" });
    syncers.push(function () {
      var id = holoModel(), now = String(ctrl.settings.local_vision_model || "");
      fill(line, now === id ? el("p", { class: "muted", text: "In use now. It is your Local Vision model." }) : [
        el("p", { class: "muted grow", text: "Optional. Load it in your model app first. It then replaces " + (now || "your Local Vision model") + ", also for images." }),
        el("button", { type: "button", class: "btn", id: "holo-use", disabled: Boolean(lockReason("local_vision_model")), text: "Use for screen reading", onclick: function () { onChange("local_vision_model", id); } })
      ]);
    });
    return [line];
  }

  function searchParts() {
    var rows = el("div", { class: "mods", role: "group", "aria-label": "Search engine" }), note = el("p", { class: "field-help", text: "Brave Search works only after you save your API key in your host setup on this computer. This page never shows the key." });
    var address = liveText("SearXNG address", "searxng_url", ["Only this computer or your private network is accepted."]);
    syncers.push(function () {
      var now = searchEngine()[0], offered = textList((capability("web_search") || {}).backends), off = Boolean(lockReason("web_search_backend"));
      fillKeep(rows, WEB_ENGINES.map(function (e) {
        return el("button", { type: "button", class: "mod", "data-k": "search:" + e[0], "data-value": e[0], "aria-pressed": String(now === e[0]), disabled: off || (Boolean(offered.length) && offered.indexOf(e[0]) === -1 && e[0] !== now), onclick: function () { onChange("web_search_backend", e[0]); } }, [
          el("span", { class: "radio", "aria-hidden": "true" }), el("span", null, [el("b", { text: e[1] }), el("small", { text: e[2] })])
        ]);
      }));
      address.hidden = now !== "searxng";
      note.hidden = now !== "brave";
    });
    return [rows, address, note];
  }

  function browserParts() {
    var box = el("div");
    syncers.push(function () {
      var d = capability("browser_driver") || {}, ready = engineStatus("browse")[1];
      fill(box, ready === "good" ? el("p", { class: "muted", text: "All set. Privacy Shield uses OpenCode Browse, or Playwright when that is the one you have." })
        : [el("p", { text: "Without a driver no page opens. Run this once in your terminal, then check again:" }), copyBox(String(d.install_command || BROWSER_INSTALL), "browser driver install command")]);
    });
    return [box];
  }

  function checkButton(text, after) {
    var busy = false, btn = el("button", { type: "button", class: "btn", "data-action": "recheck", text: text, onclick: function () {
      if (busy) return;
      busy = true;
      btn.setAttribute("aria-disabled", "true");
      loadCapabilities().catch(showError).then(function () {
        busy = false;
        btn.removeAttribute("aria-disabled");
        if (after) after(); else showToast("Checked. " + ENG.browse.name() + ": " + engineStatus("browse")[0].toLowerCase() + ".", false);
      });
    } });
    return btn;
  }

  // ---- Desktop driver: 1-click macOS permission setup ----

  var DESKTOP_STEPS = [
    { key: "screen_recording", field: "screen_recording_granted", title: "Screen Recording", grantLabel: "Grant Screen Recording", desc: "So your Local Vision model can see your open windows.", pane: "Privacy_ScreenCapture" },
    { key: "accessibility", field: "accessibility_granted", title: "Accessibility", grantLabel: "Grant Accessibility", desc: "So clicks and typing can reach the app you choose.", pane: "Privacy_Accessibility" }
  ];
  function openDesktopSetup() {
    openDialog({ id: "desktop-setup", title: "macOS Desktop Driver", icon: "macos", look: "w-os", width: 580, build: function (win) {
      var inFlight = Object.create(null);
      var lead = el("p"), steps = el("ol", { class: "steps" }), said = el("p", { class: "inline-note", role: "status" });
      var remoteHint = el("p", { class: "field-help", text: "If you opened this page from another device, the macOS prompt opens on the Mac running Privacy Shield." });
      var manual = el("details", { class: "care", id: "desktop-manual-cmds" }, [
        el("summary", { text: "Manual Terminal commands" }),
        el("div", { class: "step-manual" }, DESKTOP_STEPS.map(function (step) {
          return copyBox('open "x-apple.systempreferences:com.apple.preference.security?' + step.pane + '"', step.title);
        }))
      ]);
      var facts = el("dl", { class: "dl" }, factList([["Used for", "Desktop Control"], ["Project", projectLink("macos")]]));

      function targetName() {
        var d = capability("desktop_driver") || {};
        return plain(d.grant_target_name || "") || "Python";
      }
      function permState(d, step) {
        if (!d) return null;
        if (typeof d[step.field] === "boolean") return d[step.field];
        if (d.available === true) return true;
        return null;
      }

      var rows = DESKTOP_STEPS.map(function (step, i) {
        var num = el("span", { class: "n" }, String(i + 1));
        var pill = el("span", { class: "badge b-off", text: "Unknown" });
        var btn = el("button", { type: "button", class: "btn btn-primary", "data-desktop-perm": step.key, text: step.grantLabel, onclick: function () { requestPerm(step); } });
        var li = el("li", { class: "step" }, [
          num,
          el("div", { class: "step-row" }, [
            el("div", null, [
              el("h3", null, [step.title, pill]),
              el("p", { text: step.desc })
            ]),
            btn
          ])
        ]);
        steps.appendChild(li);
        return { step: step, index: i, li: li, num: num, pill: pill, btn: btn };
      });

      function syncModal() {
        var d = capability("desktop_driver") || {}, s = engineStatus("desktop"), ready = s[1] === "good", target = targetName();
        var canReq = d.can_request_permission !== false;
        fill(win.tags, [
          el("span", { class: "badge " + (ready ? "b-good" : (s[1] === "ask" ? "b-ask" : "b-off")), text: s[0] }),
          el("span", { class: "badge b-good", text: here()[0] })
        ]);
        fill(lead, ready
          ? ["All set for ", el("code", { class: "mono", text: target }), ". Password managers, the terminal and system settings stay blocked. Turn the two switches on again if a macOS update resets them."]
          : ["Turn on Screen Recording and Accessibility for ", el("code", { class: "mono", text: target }), " on the Mac running Privacy Shield."]);
        rows.forEach(function (r) {
          var granted = permState(d, r.step), busy = Boolean(inFlight[r.step.key]);
          r.li.className = "step" + (granted === true ? " done" : "");
          fill(r.num, granted === true ? icon("check") : String(r.index + 1));
          r.pill.className = "badge " + (granted === true ? "b-good" : (granted === false ? "b-ask" : "b-off"));
          r.pill.textContent = granted === true ? "Granted" : (granted === false ? "Missing" : "Unknown");
          r.btn.className = granted === true ? "btn" : "btn btn-primary";
          r.btn.textContent = busy ? "Opening\u2026" : (granted === true ? "Open Settings" : r.step.grantLabel);
          r.btn.disabled = busy || !canReq;
          r.btn.title = !canReq ? "Native desktop permission prompts are only supported on macOS." : "";
        });
        remoteHint.hidden = ready;
      }

      function requestPerm(step) {
        if (inFlight[step.key]) return;
        inFlight[step.key] = true;
        said.className = "inline-note";
        said.textContent = "";
        syncModal();
        request(controlApiBase + "/desktop/request-permission", { permission: step.key }).then(function (data) {
          inFlight[step.key] = false;
          if (data && typeof data === "object") {
            ctrl.capabilities = Object.assign({}, ctrl.capabilities || {});
            var cur = Object.assign({}, capability("desktop_driver") || {});
            if (typeof data.screen_recording_granted === "boolean") cur.screen_recording_granted = data.screen_recording_granted;
            if (typeof data.accessibility_granted === "boolean") cur.accessibility_granted = data.accessibility_granted;
            if (typeof data.grant_target_name === "string" && data.grant_target_name.trim()) cur.grant_target_name = data.grant_target_name.trim();
            if (typeof cur.screen_recording_granted === "boolean" && typeof cur.accessibility_granted === "boolean") {
              cur.available = cur.screen_recording_granted && cur.accessibility_granted;
            }
            ctrl.capabilities.desktop_driver = cur;
          }
          var t = plain((data && data.grant_target_name) || "") || targetName();
          said.className = "inline-note";
          said.textContent = data && data.already_granted === true
            ? ("Opened macOS System Settings for " + step.title + " on the Mac running Privacy Shield. " + step.title + " is already granted for " + t + ".")
            : ("Opened macOS System Settings for " + step.title + " on the Mac running Privacy Shield. Turn on " + t + ", then click Re-check status.");
          syncControls();
          renderTodo();
        }, function (err) {
          inFlight[step.key] = false;
          said.className = "inline-note bad";
          said.textContent = plain((err && err.message) || "") || "Could not open macOS System Settings.";
          syncModal();
        });
      }

      [lead, steps, said, remoteHint, manual, facts].forEach(function (n) { win.body.appendChild(n); });
      win.foot.appendChild(checkButton("Re-check status", function () {
        var d = capability("desktop_driver") || {};
        if (engineStatus("desktop")[1] === "good") {
          said.className = "inline-note";
          said.textContent = "";
          showToast("Desktop Control is ready", false);
        } else {
          var missing = DESKTOP_STEPS.filter(function (st) { return d[st.field] === false; }).map(function (st) { return st.title; });
          said.className = "inline-note";
          said.textContent = missing.length
            ? ("Still missing: " + missing.join(" and ") + " for " + targetName() + ". Turn on the switch in System Settings, then click Re-check status.")
            : ("Still not ready. Turn on both switches for " + targetName() + ", restart Privacy Shield if macOS asks, then click Re-check status.");
        }
      }));
      win.foot.appendChild(doneButton(win));
      syncers.push(syncModal);
    } });
  }

  // ---- Live lists: masked folders and pending edits ----

  // The gateway gives these lists only to this computer and your private Tailscale network. It decides, not this page.
  // A page on a public link gets no control token.
  var ON_THIS_COMPUTER = /^(localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(window.location.hostname);
  var NO_LIST = { preview: 1, remote: 1, unsupported: 1 };

  function newList() {
    var first = "loading";
    if (demoLists) return { state: "ready", items: [], error: "", busy: false, version: 0 };
    if (!liveWritable) first = controlApiBase && !ON_THIS_COMPUTER ? "remote" : "preview";
    else if (usesApiBase && !ctrl.capabilities) first = "unsupported";
    return { state: first, items: [], error: "", busy: false, version: 0 };
  }
  var live = { mirrors: newList(), proposals: newList() };
  var editUi = Object.create(null);
  var folderUi = Object.create(null);

  // `rescan` asks the gateway to look at the folders again, in place of its short-lived cache.
  function loadList(kind, rescan) {
    var list = live[kind];
    if (rescan) list.rescan = true;
    if (NO_LIST[list.state] || list.busy) return Promise.resolve();
    var version = list.version, query = list.rescan ? "?refresh=1" : "";
    list.busy = true;
    list.rescan = false;
    return request(controlApiBase + "/" + kind + query).then(function (data) {
      list.busy = false;
      // An apply, reject, sync or remove finished in the meantime, or you pressed Refresh, so this answer is old.
      if (version !== list.version || list.rescan) return loadList(kind);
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
        list.error = err.status === 403 ? "Privacy Shield restarted. Reload this page to connect again." : err.message;
      }
      renderLists();
    });
  }
  function loadLists() { loadList("mirrors"); loadList("proposals"); }
  function reloadList(kind) { live[kind].version += 1; return loadList(kind); }
  function renderLists() { renderPending(); renderFolders(); syncStrictFiles(); renderTodo(); renderSummaries(); syncWindows(); drawLoop(); }

  function skeleton() { return el("div", { class: "skel", role: "status", "aria-label": "Loading" }, [el("i"), el("i")]); }

  function emptyBox(text) { return el("div", { class: "empty", text: text }); }
  function listMessage(list, what) {
    return {
      preview: "Open the dashboard in your own Privacy Shield to see " + what + " here.",
      remote: "For your safety, " + what + " show only on this computer or over your private Tailscale network (not on public links).",
      unsupported: "Your Privacy Shield version does not show " + what + " yet.",
      off: "Privacy Shield has no storage set for " + what + ".",
      loading: "Loading\u2026",
      error: list.error
    }[list.state] || "";
  }

  // ---- Pending edits ----

  var EDIT_WORDS = Object.assign(Object.create(null), { added: "b-local", modified: "b-masked", deleted: "b-warn" });
  var CONFLICT_WORDS = Object.assign(Object.create(null), {
    strict_excluded_file: "This is a Sensitive File. The Sandbox can never change it.",
    real_file_modified_since_sync: "Your real file changed after the last sync.",
    real_file_deleted_since_sync: "Your real file was deleted after the last sync.",
    real_file_modified_since_staging: "Your real file changed after your AI made this edit.",
    real_file_deleted_since_staging: "Your real file was deleted after your AI made this edit.",
    real_file_created_since_staging: "A real file with this name was made after your AI made this edit.",
    real_file_already_exists: "A real file with this name already exists.",
    ambiguous_redacted_region_edited: "The edit touches a removed secret.",
    unresolved_placeholders: "The real details could not be put back for a stand-in."
  });

  function editState(id) { return editUi[id] || (editUi[id] = { open: Object.create(null), focusLine: Object.create(null), busy: "", result: null }); }
  function findEdit(id) { return live.proposals.items.filter(function (p) { return p.proposal_id === id; })[0]; }

  function diffBox(file, focusLine) {
    var text = String(file.unified_diff || "");
    if (!text) return el("p", { class: "inline-note", text: "No preview for this file." });
    var lines = el("div", { class: "diff-lines" }), newLine = 0;
    text.replace(/\n$/, "").split("\n").forEach(function (line) {
      var hunk = /^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/.exec(line);
      if (hunk) {
        newLine = Number(hunk[1]) || 0;
        lines.appendChild(el("span", { class: "hunk", text: line }));
        return;
      }
      var isHead = /^(\+\+\+|---)/.test(line);
      if (isHead) { lines.appendChild(el("span", { class: "hunk", text: line })); return; }
      var first = line.charAt(0), cls = first === "+" ? "add" : (first === "-" ? "del" : ""), lineNo = 0;
      if (first !== "-" && newLine > 0) { lineNo = newLine; newLine += 1; }
      var hit = Boolean(focusLine && lineNo && lineNo === Number(focusLine));
      lines.appendChild(el("span", { class: (cls + (hit ? " hit" : "")).trim() || null, "data-line": lineNo ? String(lineNo) : null, text: line }));
    });
    return el("div", null, [
      el("div", { class: "diff-box", tabindex: "0", role: "region", "aria-label": "Changes in " + file.relpath }, lines),
      text.length >= 16384 ? el("p", { class: "inline-note", text: "Only the first 16 KB is shown." }) : null
    ]);
  }

  function jumpToLine(id, path, line) {
    var p = findEdit(id), ui = editState(id), files = (p && Array.isArray(p.files)) ? p.files : [];
    var idx = -1;
    files.forEach(function (f, i) { if (idx === -1 && String(f.relpath || "") === String(path || "")) idx = i; });
    if (idx === -1 && files.length === 1) idx = 0;
    if (idx === -1) return;
    var file = files[idx], key = String(idx) + ":" + file.project_id + ":" + file.relpath;
    ui.open[key] = true;
    ui.focusLine[file.relpath] = Number(line) || 0;
    renderPending();
    setTimeout(function () {
      var card = Array.prototype.find.call(document.querySelectorAll("article[data-proposal]"), function (node) {
        return node.getAttribute("data-proposal") === String(id);
      });
      if (!card) return;
      var lineStr = Number(line) ? String(Number(line)) : "";
      var target = (lineStr ? Array.prototype.find.call(card.querySelectorAll(".diff-lines span.hit"), function (node) {
        return node.getAttribute("data-line") === lineStr;
      }) : null) || card.querySelector(".diff-box");
      if (target && typeof target.scrollIntoView === "function") target.scrollIntoView({ block: "center", behavior: smooth() });
    }, 0);
  }

  function lineCounts(files) {
    var plus = 0, minus = 0;
    files.forEach(function (f) { plus += Number(f.added_lines) || 0; minus += Number(f.removed_lines) || 0; });
    return el("span", { class: "line-counts", "aria-label": plural(plus, "line", "lines") + " added, " + fmtNum(minus) + " removed" }, [
      el("span", { class: "plus", text: "+" + fmtNum(plus) }), " ", el("span", { class: "minus", text: "\u2212" + fmtNum(minus) })
    ]);
  }
  function conflictText(file) {
    if (has(CONFLICT_WORDS, file.conflict_reason)) return CONFLICT_WORDS[file.conflict_reason];
    if (has(CONFLICT_WORDS, file.status)) return CONFLICT_WORDS[file.status];
    return String(file.conflict_reason || "This edit is in conflict with your real file.");
  }

  function editFile(id, file, index) {
    var ui = editState(id), key = String(index) + ":" + file.project_id + ":" + file.relpath, open = Boolean(ui.open[key]);
    var executable = file.action !== "deleted" && typeof file.file_mode === "number" && (file.file_mode & 73) !== 0;
    return el("li", null, [
      el("div", { class: "edit-file" }, [
        el("span", { class: "badge " + (has(EDIT_WORDS, file.action) ? EDIT_WORDS[file.action] : "b-off"), text: String(file.action || "changed") }),
        el("span", { class: "strict-path", text: String(file.relpath || "") }),
        lineCounts([file]),
        executable ? el("span", { class: "badge b-ask", title: "This file can run as a program.", text: "+x " + String(file.file_mode_octal || "0755") }) : null,
        file.has_conflict ? el("span", { class: "badge b-warn", text: "Conflict" }) : null,
        el("button", { type: "button", class: "link-btn small", "data-k": "diff:" + id + ":" + key, "aria-expanded": String(open), text: open ? "Hide changes" : "Show changes", onclick: function () { ui.open[key] = !open; renderPending(); } })
      ]),
      file.has_conflict ? el("p", { class: "risk-line" }, [icon("warn"), "Conflict: " + conflictText(file)]) : null,
      open ? diffBox(file, ui.focusLine[file.relpath] || 0) : null
    ]);
  }

  function plainWarning(text) {
    var code = Object.keys(CONFLICT_WORDS).filter(function (k) { return text.indexOf(k) !== -1; })[0];
    return code && has(CONFLICT_WORDS, code) ? CONFLICT_WORDS[code] : text.replace(/;\s*pass force_\w+=True to override/i, "");
  }

  // Turns a refused apply into plain words. Sensitive Files can never be forced.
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
      res.strict.length ? el("p", { text: "Sensitive Files, never changed: " + res.strict.join(", ") }) : null,
      res.notes.length ? el("ul", { class: "muted" }, res.notes.map(function (n) { return el("li", { text: n }); })) : null,
      res.canForce ? el("div", { class: "edit-head" }, [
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

  function jumpAnchor(id, path, line) {
    if (!path) return null;
    var loc = String(path) + (line ? ":" + Number(line) : "");
    return el("button", { type: "button", class: "jump-link", "data-k": "jump:" + id + ":" + loc, text: loc, onclick: function () { jumpToLine(id, path, line); } });
  }

  function proposalReviewState(p) {
    var files = Array.isArray(p && p.files) ? p.files : [];
    var risk = (p && p.diff_risk && typeof p.diff_risk === "object") ? p.diff_risk : { flag_count: 0, flags: [], severity: "clean" };
    var flags = Array.isArray(risk.flags) ? risk.flags : [];
    var flagCount = Number(risk.flag_count != null ? risk.flag_count : flags.length) || 0;
    var last = (p && p.review_summary && typeof p.review_summary === "object") ? p.review_summary : null;
    var verdict = String((last && last.verdict) || "").toLowerCase();
    var aiReviewed = p && (p.ai_reviewed === true || Boolean(last && last.ai_reviewed === true));
    var notAiReviewed = Boolean(p && p.not_ai_reviewed === true) || !aiReviewed;
    var bullets = (p && Array.isArray(p.spotlight_bullets) && p.spotlight_bullets.length)
      ? p.spotlight_bullets : (last && Array.isArray(last.spotlight_bullets) ? last.spotlight_bullets : []);
    var hasConflict = files.some(function (f) { return f && f.has_conflict; });
    var flagged = hasConflict || flagCount > 0 || verdict === "warnings" || verdict === "blockers" || verdict === "blocked";
    var clean = !flagged && aiReviewed && verdict === "clean";
    return { risk: risk, flags: flags, flagCount: flagCount, last: last, verdict: verdict, aiReviewed: aiReviewed, notAiReviewed: notAiReviewed, bullets: bullets.slice(0, 3), hasConflict: hasConflict, flagged: flagged, clean: clean };
  }

  function renderEdit(p) {
    var id = String(p.proposal_id || ""), ui = editState(id), files = Array.isArray(p.files) ? p.files : [];
    var projects = textList(p.project_ids).length ? textList(p.project_ids) : [String(p.project_id || "Folder")];
    var rv = proposalReviewState(p);
    var banner;
    if (rv.clean) {
      banner = el("div", { class: "review-banner clean", "data-review-state": "clean" }, [
        icon("check"), el("strong", { text: "0 static flags \u00b7 Local review clean" }),
        el("span", { class: "muted", text: "Ready for 1-click Apply." })
      ]);
    } else if (rv.flagged) {
      banner = el("div", { class: "review-banner flagged", "data-review-state": "flagged" }, [
        icon("warn"),
        el("strong", { text: (rv.flagCount ? plural(rv.flagCount, "static flag", "static flags") : "0 static flags") + (rv.hasConflict ? " \u00b7 Conflict" : "") }),
        rv.notAiReviewed ? el("span", { class: "badge b-ask", text: "Not AI-reviewed" }) : el("span", { class: "badge b-warn", text: "Local review: " + (rv.verdict || "flagged") })
      ]);
    } else {
      banner = el("div", { class: "review-banner unreviewed", "data-review-state": "not_ai_reviewed" }, [
        icon("warn"),
        el("span", { class: "badge b-ask", text: "Not AI-reviewed" }),
        el("span", { text: "0 static flags \u00b7 Local reviewer offline or disabled. Inspect diff before applying." })
      ]);
    }
    var flagsNode = rv.flags.length ? el("ul", { class: "risk-flags", "aria-label": "Layer 1 static risk flags" }, rv.flags.slice(0, 8).map(function (fl) {
      var titleText = String(fl.title || fl.message || fl.code || "Risk flag");
      var detailText = fl.detail && String(fl.detail) !== titleText ? " \u2014 " + String(fl.detail) : "";
      return el("li", { class: "risk-flag" }, [
        el("span", { class: "badge " + (fl.severity === "high" || fl.severity === "blocker" ? "b-warn" : "b-ask"), text: String(fl.severity || "flag") }),
        jumpAnchor(id, fl.path, fl.line),
        el("span", { text: titleText + detailText })
      ]);
    })) : null;
    var bulletsNode = rv.bullets.length ? el("ul", { class: "spotlight-list", "aria-label": "Layer 2 spotlight bullets" }, rv.bullets.map(function (b) {
      var text = typeof b === "string" ? b : String(b.summary || b.note || b.text || "");
      var path = typeof b === "object" && b ? b.path : "";
      var line = typeof b === "object" && b ? b.line : 0;
      if (!path && typeof b === "string") {
        var mLoc = /^([^\s:]+):(\d+)\b(?:\s*(?:\u2014|\u2013|-|:)\s*)?/.exec(b.trim());
        if (mLoc) {
          path = mLoc[1];
          line = Number(mLoc[2]);
          var rest = b.trim().slice(mLoc[0].length).trim();
          if (rest) text = rest;
        }
      }
      return el("li", { class: "spotlight-item" }, [jumpAnchor(id, path, line), el("span", { text: text })]);
    })) : null;
    function action(name, cls, label, busyLabel) {
      return el("button", {
        type: "button", class: cls, "data-k": name + ":" + id, "data-action": name, "aria-disabled": String(Boolean(ui.busy)),
        text: ui.busy === name ? busyLabel : label, onclick: function () { decideEdit(id, name, false); }
      });
    }
    return el("article", { class: "edit", "data-proposal": id, "data-review-layer": rv.clean ? "clean" : (rv.flagged ? "flagged" : "unreviewed"), "aria-label": "Pending edits in " + projects.join(", ") }, [
      el("div", { class: "edit-head" }, [
        el("h4", { text: projects.join(", ") }), el("span", { title: "Edit " + id, text: plural(files.length, "file", "files") }),
        friendlyTime(p.expires_at) ? el("span", { title: "Created " + (friendlyTime(p.created_at) || "-"), text: "Expires " + friendlyTime(p.expires_at) }) : null,
        el("div", { class: "edit-a" }, [action("apply", "btn-primary", rv.clean ? "1-click Apply" : "Apply", "Checking and applying\u2026"), action("reject", "btn", "Reject", "Rejecting\u2026")])
      ]),
      banner, flagsNode, bulletsNode,
      el("ul", { class: "edit-files" }, files.map(function (f, i) { return editFile(id, f, i); })),
      ui.result ? resultBox(id, ui.result) : (rv.last && rv.last.summary ? el("p", { class: "inline-note", text: "Local review: " + String(rv.last.summary) }) : null)
    ]);
  }

  function renderPending() {
    var list = live.proposals, n = list.items.length;
    byId("pending-refresh").disabled = Boolean(NO_LIST[list.state]);
    var nodes = list.state === "error" ? [el("p", { class: "inline-note bad", role: "alert", text: list.error })] : [];
    if (n) nodes = nodes.concat(list.items.map(renderEdit));
    else if (list.state === "ready") nodes.push(emptyBox("0 pending edits. A change by your AI shows here first."));
    else if (list.state === "preview") nodes.push(emptyBox("0 pending edits. " + listMessage(list, "edits from your AI")));
    else if (list.state === "loading") nodes.push(skeleton());
    else if (list.state !== "error") nodes.push(emptyBox(listMessage(list, "pending edits")));
    fillKeep(byId("pending-root"), nodes);

    var count = byId("tab-pending");
    count.hidden = !n;
    count.textContent = n ? String(n) : "";
    if (n) count.setAttribute("aria-label", plural(n, "pending edit", "pending edits"));
    byId("pending-count").hidden = !n;
    byId("pending-count").textContent = plural(n, "waiting", "waiting");
    syncWindows();
  }

  // ---- Folders ----

  // Masked copies keep the old choices until the next sync, so each folder remembers the choices it was synced with.
  function maskingChoices() {
    var s = ctrl.settings;
    return JSON.stringify([(s.mirror_strict_allowlist || []).slice().sort(), (s.mirror_strict_additions || []).slice().sort(), (s.custom_strip_terms || []).slice().sort(), s.mask_third_party_details !== false, privateFilesMode()]);
  }
  var firstChoices = maskingChoices();
  var syncedChoices = Object.create(null);
  function choicesChanged(id) { return (syncedChoices[id] || firstChoices) !== maskingChoices(); }
  function needsSync(m) { return choicesChanged(m.project_id) || !m.last_sync_at || /stale|outdated|needs_sync/.test(String(m.status || "")); }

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

  function syncFoldersEncryptionBadge() {
    var badge = byId("folders-enc-badge");
    if (!badge) return;
    var items = live.mirrors.items || [];
    var anyEnc = items.length > 0
      ? items.some(function (m) { return m.encrypted === true; })
      : ctrl.settings.encrypt_pseudonym_maps === true;
    badge.hidden = !anyEnc;
  }

  function openLabels(id) { strictFolder = id; syncStrictFiles(); goTo(2, "strict-title"); }

  // The word Blocked is the same as in Stage 1: these files never leave, and no label can change that.
  var BLOCKED_INFO = ["Passwords, .env files, keys, certificates and symlinks never enter a masked copy. No label can change this. The same rule as Always Blocked in Stage 1."];
  function folderRow(m) {
    var id = String(m.project_id || ""), ui = folderUi[id] || {}, extra = extraCount(m), tracked = fmtNum(m.tracked_files), blocked = fmtNum(m.locked_secret_files_count), sensitive;
    if (extra) sensitive = el("button", { type: "button", class: "link-btn num-t", "data-k": "label:" + id, "aria-label": plural(extra, "Private File", "Private Files") + " in " + id, text: fmtNum(extra), onclick: function () { openLabels(id); } });
    else sensitive = "0";
    var busyLabel = ui.busy === "sync" ? "Syncing\u2026" : "Removing\u2026";
    var when = ui.busy ? el("span", { class: "nw muted" }, [el("span", { class: "spin", "aria-hidden": "true" }), " " + busyLabel])
      : (needsSync(m) ? el("button", { type: "button", class: "sync-pill", "data-k": "sync:" + id, "data-action": "sync", "aria-label": "Sync now: " + id, title: m.last_sync_at ? "Last sync " + friendlyTime(m.last_sync_at) : "Not synced yet", onclick: function () { syncFolders(id); } }, [el("span", { class: "dot" }), "Sync now"])
        : el("span", { class: "muted num-t", text: friendlyTime(m.last_sync_at) }));
    var encBadge = m.encrypted === true ? el("span", { class: "badge b-local", title: "Pseudonym map encrypted at rest (AES-256-GCM)" }, [icon("lock"), "Encrypted"]) : null;
    return [
      el("tr", { "data-folder": id }, [
        el("td", null, [
          el("span", { class: "fname" }, [el("span", { class: "nw" }, [icon("folder"), id]), encBadge, m.pending_diffs > 0 ? el("button", { type: "button", class: "link-btn small", "data-k": "pending:" + id, text: plural(m.pending_diffs, "edit", "edits") + " waiting", onclick: function () { goTo(7, "pending-title"); } }) : null]),
          el("span", { class: "fsub", text: tracked + " tracked \u00b7 " + blocked + " blocked" })
        ]),
        el("td", { class: "r hide", text: tracked }), el("td", { class: "r hide", text: blocked }), el("td", { class: "r" }, sensitive), el("td", null, when),
        el("td", null, ui.busy ? null : menuButton("Actions for " + id, [
          { icon: "sync", text: "Sync mirror", run: function () { syncFolders(id); } },
          { icon: "trash", text: "Remove", bad: true, sure: "Really remove?", run: function () { removeFolder(id); } }
        ], "menu:" + id, function (open) { if (!open) setTimeout(renderFolders, 0); }))
      ]),
      ui.note && (ui.bad || !choicesChanged(id)) ? el("tr", { class: "note" }, el("td", { colspan: "6" }, el("p", { class: "inline-note" + (ui.bad ? " bad" : ""), role: "status", text: ui.note }))) : null
    ];
  }

  function renderFolders() {
    var list = live.mirrors, rows = [], body = byId("folder-rows");
    function line(node) { return el("tr", { class: "msg" }, el("td", { colspan: "6" }, node)); }
    syncFolderForm();
    syncFoldersEncryptionBadge();
    // An open menu stays open. The table is drawn again when it closes.
    if (openMenus) return;
    if (list.state === "error") rows.push(line(el("p", { class: "inline-note bad", role: "alert", text: list.error })));
    if (list.items.filter(needsSync).length > 1) {
      rows.push(line(el("div", { class: "stale-bar" }, [
        el("span", { text: "These masked copies still use older choices or files." }),
        el("button", { type: "button", class: "sync-pill", "data-k": "sync-all", onclick: function () { syncFolders(""); } }, [el("span", { class: "dot" }), "Sync all"])
      ])));
    }
    if (list.items.length) rows = rows.concat(list.items.map(folderRow));
    else if (list.state === "ready") rows.push(line(emptyBox("No folders yet. Add your first folder below.")));
    else if (list.state === "loading") rows.push(line(skeleton()));
    else if (list.state !== "error") rows.push(line(emptyBox(listMessage(list, "your folders"))));
    fillKeep(body, rows);
  }

  // The table of masked folders. Its last row adds a folder.
  var syncFolderForm = function () {};
  function buildFolderTable() {
    var busy = false, open = false, foot = el("td", { colspan: "6" });
    var note = el("p", { class: "inline-note", id: "folder-note", role: "status" });
    var input = el("input", {
      type: "text", class: "text-input mono", id: "folder-path", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "~/Documents/my-notes",
      "aria-label": "Folder path", "aria-describedby": "folder-note",
      onkeydown: function (e) {
        if (e.key === "Enter") { e.preventDefault(); addFolder(); }
        if (e.key === "Escape") { e.preventDefault(); show(false); }
      }
    });
    var addBtn = el("button", { type: "button", class: "btn-primary", id: "folder-add", text: "Add", onclick: addFolder });
    var opener = el("button", { type: "button", class: "add-row", id: "folder-open", onclick: function () { show(true); } }, [icon("plus"), "Add folder"]);
    var form = el("div", { class: "add-form", hidden: true }, [el("div", { class: "line" }, [el("div", { class: "grow" }, input), addBtn, button("Cancel", "btn-quiet", function () { show(false); })]), note]);

    function show(on) {
      open = on;
      form.hidden = !on;
      opener.hidden = on;
      if (on) { say("Write the full path, or start with ~/."); input.focus(); } else opener.focus();
    }
    function say(text, bad) { note.textContent = text; note.className = "inline-note" + (bad ? " bad" : ""); }
    function addFolder() {
      var path = input.value.trim();
      if (busy || addBtn.disabled) return;
      if (!path) { say("Write a folder path first.", true); input.focus(); return; }
      busy = true;
      addBtn.textContent = "Adding\u2026";
      addBtn.setAttribute("aria-disabled", "true");
      say("Privacy Shield makes a masked copy. A large folder can take a minute.");
      saveQueue.then(function () {
        var choices = maskingChoices();
        return request(controlApiBase + "/mirrors/onboard", { source_path: path, profile: "auto" }).then(function (data) {
          var p = data.project || {};
          syncedChoices[p.project_id] = choices;
          folderUi[p.project_id] = { note: ["Added. " + plural(p.tracked_files, "file", "files") + " in the masked copy."].concat(textList((data.sync || {}).warnings).slice(0, 4)).join(" ") };
          input.value = "";
          if (open) show(false);
          showToast("Folder added: " + p.project_id, false);
          reloadList("mirrors");
        });
      }).catch(function (err) { say("Not added. " + err.message, true); }).then(function () {
        busy = false;
        addBtn.textContent = "Add";
        addBtn.removeAttribute("aria-disabled");
      });
    }

    foot.appendChild(opener);
    foot.appendChild(form);
    function head(text, cls) { return el("th", { class: cls || null, scope: "col", text: text }); }
    byId("folders-root").appendChild(el("table", { class: "tbl", "aria-label": "Masked folders" }, [
      el("thead", null, el("tr", null, [
        head("Folder"), head("Tracked", "r hide"),
        el("th", { class: "r hide", scope: "col", "data-floor": "files" }, el("span", null, [icon("lock"), "Blocked", info("Blocked files", BLOCKED_INFO)])),
        head("Sensitive", "r"), head("Last sync"), el("th", { scope: "col", "aria-label": "Actions" })
      ])),
      el("tbody", { id: "folder-rows" }), el("tfoot", null, el("tr", null, foot))
    ]));
    syncFolderForm = function () {
      var off = live.mirrors.state !== "ready" && live.mirrors.state !== "error";
      input.disabled = addBtn.disabled = opener.disabled = off;
      opener.title = off ? listMessage(live.mirrors, "your folders") : "";
    };
  }

  // ---- Sensitive Files ----

  // Same groups and words as the gateway. They place files that the gateway does not group itself.
  var STRICT_GROUPS = [
    { id: "health", title: "Health", words: "apotheek bloedonderzoek blood clinic dental diagnose diagnosis doctor gezondheid health hospital huisarts lab labs medical medisch mental patient pharmacy prescription psych recept symptom tandarts therapie therapy wellbeing ziekenhuis" },
    { id: "tax_payroll", title: "Tax & Payroll", words: "1099 accounting bank banking belasting belastingaangifte boekhouding btw finance finances financial fiscaal fiscal hypotheek iban invoice irs loonstrook mortgage payroll payslip pensioen pension salaris salarisstrook salary tax taxes vat w2" },
    { id: "legal_hr", title: "Legal & HR", words: "advocaat bsn complaint compliance contract contracts court dispute employee employees gdpr hiring hr lawsuit lawyer legal nda notaris notary paspoort passport performance ssn termination visa will" },
    { id: "personal", title: "Personal", words: "birthday children dagboek diary familie family friends journal kids partner personal persoonlijk private prive reflection reflections relationship relationships vrienden" },
    { id: "other", title: "Other", words: "" }
  ];
  // Why a file is Sensitive: the reason code of the gateway, in plain words.
  var REASON_WORDS = Object.assign(Object.create(null), {
    blood_dosage: "Blood panel / dosage", clinical_terms: "Health terms", iban: "Bank account (IBAN)", national_id: "National ID (BSN)", payment_card: "Payment card",
    tax_finance: "Tax & finance", hard_secret: "Secret / key pattern", hard_floor_secret_blocked: "Secret / ID / card (locked)", legal_hr: "Legal & HR", personal_note: "Personal / diary", strict_folder: "Sensitive folder",
    explicit_strict_tag: "Tagged STRICT", manual_sensitive: "Marked by you", sensitive_content: "Sensitive content"
  });
  var REASON_GROUPS = Object.assign(Object.create(null), { blood_dosage: "health", clinical_terms: "health", tax_finance: "tax_payroll", iban: "tax_payroll", payment_card: "tax_payroll", legal_hr: "legal_hr", national_id: "legal_hr", hard_secret: "legal_hr", hard_floor_secret_blocked: "legal_hr", personal_note: "personal" });
  var MAX_LABELS = 1000;
  var knownFiles = Object.create(null);
  var openGroups = Object.create(null);
  var strictFolder = "";
  var syncStrictFiles = function () {};

  function reasonWords(code) { return REASON_WORDS[code] || REASON_WORDS.sensitive_content; }
  function groupOf(path) {
    var parts = path.toLowerCase().split(/[^a-z0-9]+/);
    return STRICT_GROUPS.filter(function (g) {
      var list = g.words.split(" ");
      return g.id === "other" || parts.some(function (p) { return p && list.indexOf(p) !== -1; });
    })[0].id;
  }
  // A rule names many files with a wildcard. An entry without a folder can match more than one file too.
  function isRule(entry) { return /[*?\[]/.test(entry); }
  function isPattern(entry) { return isRule(entry) || entry.indexOf("/") === -1; }
  var patternCache = Object.create(null);
  function patternRegex(pattern) {
    if (patternCache[pattern] !== undefined) return patternCache[pattern];
    var source = "", re = null;
    for (var i = 0; i < pattern.length; i += 1) {
      var ch = pattern.charAt(i), end = ch === "[" ? pattern.indexOf("]", i + (pattern.charAt(i + 1) === "!" ? 3 : 2)) : -1;
      if (ch === "*") { if (pattern.charAt(i - 1) !== "*") source += "[\\s\\S]*"; }
      else if (ch === "?") source += "[\\s\\S]";
      else if (end !== -1) {
        source += "[" + pattern.slice(i + 1, end).replace(/[\\\]\[^]/g, "\\$&").replace(/^!/, "^") + "]";
        i = end;
      } else source += ch.replace(/[.+^${}()|\\\[\]]/, "\\$&");
    }
    try { re = new RegExp("^" + source + "$"); } catch (e) { /* a broken pattern matches nothing */ }
    patternCache[pattern] = re;
    return re;
  }
  function patternMatches(pattern, path) {
    if (pattern.slice(-3) === "/**" && (path + "/").indexOf(pattern.slice(0, -2)) === 0) return true;
    var re = patternRegex(pattern);
    return Boolean(re) && (re.test(path) || (pattern.indexOf("/") === -1 && re.test(path.split("/").pop())));
  }

  // One list of labels, split once so that a long list stays fast.
  function labelList(list) {
    var exact = Object.create(null);
    list.forEach(function (p) { exact[p] = true; });
    return { exact: exact, patterns: list.filter(isPattern) };
  }
  function readLabels(allow, extra) {
    return { normal: labelList(allow || textList(ctrl.settings.mirror_strict_allowlist)), extra: labelList(extra || textList(ctrl.settings.mirror_strict_additions)) };
  }
  // The gateway uses file labels only in folders with notes. In a code folder every file counts as it is.
  function noLabels(m) { return Boolean(m) && m.profile === "code"; }
  function labelsOf(m) { return noLabels(m) ? readLabels([], []) : readLabels(); }
  function inList(path, list) { return list.exact[path] === true || list.patterns.some(function (entry) { return patternMatches(entry, path); }); }

  // How precise a rule is, the same as in the gateway: more fixed folders first, then more fixed letters, then a rule that is not `dir/**`.
  var ruleScores = Object.create(null);
  function ruleScore(rule) {
    if (ruleScores[rule] !== undefined) return ruleScores[rule];
    var parts = rule.split("/"), depth = 0, deep = rule === "**" || rule.slice(-3) === "/**";
    if (parts.length > 1) while (depth < parts.length && !/[*?\[\]]/.test(parts[depth])) depth += 1;
    var letters = (rule.slice(-3) === "/**" ? rule.slice(0, -3) : rule).replace(/\[[^\]]*\]/g, "").replace(/[\/*?\[\]]/g, "").length;
    return (ruleScores[rule] = depth * 1e6 + letters * 10 + (deep ? 0 : 1));
  }
  function bestRule(path, list) {
    if (list.exact[path]) return { rule: path, score: Infinity };
    return list.patterns.reduce(function (best, entry) {
      return patternMatches(entry, path) && ruleScore(entry) > best.score ? { rule: entry, score: ruleScore(entry) } : best;
    }, { rule: "", score: -1 });
  }
  // Your label for a path. The most precise one wins, and Sensitive wins when both are equal.
  function labelFor(path, labels) {
    var extra = bestRule(path, labels.extra), normal = bestRule(path, labels.normal);
    if (!extra.rule && !normal.rule) return { to: "", rule: "" };
    var best = extra.score >= normal.score ? extra : normal;
    return { to: best === extra ? "strict" : "allow", rule: best.rule === path ? "" : best.rule };
  }
  function isSensitive(row, labels) { var to = labelFor(row.path, labels).to; return to ? to === "strict" : row.found; }

  function remember(folder, path, reason) {
    var known = knownFiles[folder] || (knownFiles[folder] = Object.create(null));
    known[path] = { group: REASON_GROUPS[reason] || groupOf(path), reason: reason || "", found: Boolean(reason) && reason !== "manual_sensitive" };
    return known[path];
  }

  // The Sensitive Files of one folder. After a sync the gateway lists only the files it left out, so this page remembers the others while it is open.
  function folderRows(m, labels) {
    var id = String(m.project_id || ""), reasons = m.strict_reasons || {}, now = Object.create(null);
    var known = knownFiles[id] || (knownFiles[id] = Object.create(null));
    Object.keys(m.strict_groups || {}).forEach(function (g) {
      textList(m.strict_groups[g]).forEach(function (p) { now[p] = true; remember(id, p, String((has(reasons, p) && reasons[p]) || "sensitive_content")).group = g; });
    });
    if (live.mirrors.items.length === 1) Object.keys(labels.normal.exact).concat(Object.keys(labels.extra.exact)).forEach(function (p) { if (!isPattern(p) && !known[p]) remember(id, p, ""); });
    var keep = choicesChanged(m.project_id);
    return Object.keys(known).filter(function (p) { return now[p] || (keep && known[p].found) || labelFor(p, labels).to; }).sort().map(function (p) {
      return { path: p, group: known[p].group, reason: known[p].reason, found: known[p].found };
    });
  }
  // A long list is cut by the gateway. The files that it does not name are Sensitive too.
  function unlisted(m) {
    var named = Object.keys(m.strict_groups || {}).reduce(function (n, g) { return n + textList(m.strict_groups[g]).length; }, 0);
    return Math.max(0, (Number(m.strict_excluded_count) || 0) - named);
  }
  function extraCount(m) {
    var labels = labelsOf(m);
    return folderRows(m, labels).filter(function (row) { return isSensitive(row, labels); }).length + unlisted(m);
  }
  function listsHidden() { return false; }

  function cleanPath(raw) { return String(raw || "").trim().replace(/\\/g, "/"); }

  // Checks a path or rule the same way as the gateway. Returns null when it is not safe.
  function normalizePattern(raw) {
    var s = cleanPath(raw);
    if (!s) return "";
    if (s.charAt(0) === "/" || s.charAt(0) === "~" || /^[A-Za-z]:/.test(s)) return null;
    var parts = s.split("/").filter(function (p) { return p && p !== "."; });
    if (!parts.length || parts.indexOf("..") !== -1 || parts[0].toLowerCase() === ".git") return null;
    return parts.join("/");
  }

  // Labels files, folders or rules as Sensitive or Normal. A Sensitive rule also clears the Normal labels inside it.
  // A Normal rule keeps the Sensitive labels inside it, so it never opens a file that you marked yourself.
  function setLabels(rows, sensitive, name) {
    var allow = textList(ctrl.settings.mirror_strict_allowlist), extra = textList(ctrl.settings.mirror_strict_additions), before = JSON.stringify([allow, extra]);
    var paths = rows.map(function (row) { return row.path; }), mine = labelList(paths), kept = 0;
    mine.patterns = mine.patterns.filter(isRule);
    if (sensitive) allow = allow.filter(function (p) { return !inList(p, mine); });
    else {
      extra = extra.filter(function (p) { return !mine.exact[p]; });
      kept = extra.filter(function (p) { return inList(p, mine); }).length;
    }
    var next = readLabels(allow, extra);
    rows.forEach(function (row) {
      if (sensitive && !isSensitive(row, next)) extra = extra.concat(row.path);
      if (!sensitive && labelFor(row.path, next).to !== "allow") allow = allow.concat(row.path);
    });
    if (extra.length && !supports("mirror_strict_additions")) {
      showToast("Your Privacy Shield version cannot add Sensitive Files yet.", true);
      return false;
    }
    if (allow.length > MAX_LABELS || extra.length > MAX_LABELS) {
      showToast("Not saved. You can keep " + MAX_LABELS + " labels of each kind at most. Use a folder rule, such as reports/**.", true);
      return false;
    }
    if (JSON.stringify([allow, extra]) === before) showToast("This label is already on.", false);
    else {
      save(supportedPatch({ mirror_strict_allowlist: allow, mirror_strict_additions: extra }), {
        message: "Marked " + (sensitive ? "Sensitive: " : "Normal: ") + name + (kept ? ". " + plural(kept, "label inside it stays", "labels inside it stay") + " Sensitive" : "")
      });
    }
    return true;
  }
  function dropRule(entry) {
    function without(list) { return textList(list).filter(function (p) { return p !== entry; }); }
    save(supportedPatch({ mirror_strict_allowlist: without(ctrl.settings.mirror_strict_allowlist), mirror_strict_additions: without(ctrl.settings.mirror_strict_additions) }), { message: "Folder rule removed: " + entry });
  }

  // The Sensitive | Normal toggle. `now` is "strict", "allow", or "" when the files in it differ.
  function labelToggle(key, label, now, onpick, off) {
    return el("div", { class: "seg seg-s", role: "group", "aria-label": "Label: " + label }, [["strict", "Sensitive"], ["allow", "Normal"]].map(function (o) {
      return el("button", { type: "button", "data-k": o[0] + ":" + key, "data-value": o[0], "aria-pressed": String(now === o[0]), disabled: Boolean(off) || !supports("mirror_strict_allowlist"), text: o[1],
        onclick: function () { if (now !== o[0]) onpick(o[0] === "strict"); } });
    }));
  }

  // The words next to a file name say why the file has its label.
  function whyLabel(row, labels) {
    var found = row.found ? reasonWords(row.reason) : "", mine = labelFor(row.path, labels);
    if (mine.to === "allow") return (mine.rule ? "Normal by folder rule " + mine.rule : "Marked Normal by you") + (found ? " \u00b7 found: " + found : "");
    if (mine.to === "strict") return found || (mine.rule ? "Folder rule " + mine.rule : REASON_WORDS.manual_sensitive);
    return found;
  }

  // One file in two fixed columns: the name and the reason, then the toggle. The name is cut with dots, never wrapped.
  function fileRow(row, folder, labels, scope, off) {
    var canOpen = /\.(md|markdown|txt|rst)$/i.test(row.path) && (Boolean(folder) || !liveWritable), key = scope + row.path, why = whyLabel(row, labels), name = row.name || row.path;
    return el("div", { class: "strict-row", "data-strict-path": row.path }, [
      el("div", { class: "strict-row-info" }, [
        scope ? icon("note") : null,
        canOpen
          ? el("button", { type: "button", class: "strict-path", "data-k": "open:" + key, "aria-haspopup": "dialog", title: row.path, text: name, onclick: function () { openNote(folder, row.path, why); } })
          : el("span", { class: "strict-path", title: row.path, text: name }),
        why ? el("span", { class: "file-why", title: why, text: why }) : null
      ]),
      labelToggle(key, row.path, isSensitive(row, labels) ? "strict" : "allow", function (on) {
        if (folder && !has(knownFiles[folder], row.path)) remember(folder, row.path, row.reason);
        setLabels([row], on, row.path);
      }, off)
    ]);
  }

  // ---- Folder and file explorer ----

  var FILES_LIMIT = 60;
  var BROWSE_LIMIT = 200;
  // The text box is the only state: empty shows the top folder, `dir/**` opens a folder, and other text searches.
  function explorerQuery(raw) {
    var text = cleanPath(raw).replace(/^\.\//, ""), dir = /^([^*?\[]+?)\/(?:\*\*)?$/.exec(text);
    if (!text || dir) return { prefix: dir ? dir[1] : "", q: "", match: "" };
    if (!isRule(text)) return { prefix: "", q: text.slice(0, 120), match: "" };
    var words = text.replace(/\[[^\]]*\]/g, "*").split(/[*?]+/).sort(function (a, b) { return b.length - a.length; });
    return { prefix: "", q: words[0].slice(0, 120), match: text };
  }

  function buildExplorer(input) {
    var ex = { key: "", folder: "", data: null, error: "", ticket: 0, timer: 0 };
    var tree = el("nav", { class: "tree", "aria-label": "Folders" });
    var crumbs = el("div", { class: "crumbs" }), listEl = el("div", { class: "explorer-list", tabindex: "0", role: "region", "aria-label": "Folders and files" });
    var box = el("div", { class: "browse", id: "file-explorer" }, [tree, el("div", { class: "browse-l" }, [crumbs, listEl])]);

    function go(text) { input.value = text; listEl.scrollTop = 0; sync(ex.folder); }
    function mirror() { return live.mirrors.items.filter(function (m) { return m.project_id === ex.folder; })[0]; }

    function load(key, query) {
      var ticket = ++ex.ticket;
      if (ex.key.split("|")[0] !== key.split("|")[0]) ex.data = null;
      ex.key = key;
      ex.error = "";
      request(controlApiBase + "/mirrors/files?project=" + encodeURIComponent(ex.folder) + "&q=" + encodeURIComponent(query.q) + "&prefix=" + encodeURIComponent(query.prefix) + "&limit=" + (query.q ? FILES_LIMIT : BROWSE_LIMIT)).then(function (data) {
        if (ticket !== ex.ticket) return;
        ex.data = { query: query, folders: Array.isArray(data.folders) ? data.folders : [], files: Array.isArray(data.files) ? data.files : [] };
        if (!query.prefix && !query.q) knownDirs[ex.folder] = ex.data.folders;
        draw();
      }, function (err) {
        if (ticket !== ex.ticket) return;
        var code = ((err.data || {}).error || {}).code;
        ex.data = null;
        ex.error = code === "mirror_not_found" ? "Sync this folder first. Then its files show here." : (err.status === 404 ? "Your Privacy Shield version does not list files yet. You can still type a path in Stage 2." : err.message);
        draw();
      });
    }

    function sync(folder) {
      ex.folder = folder;
      if (!folder) return;
      var query = explorerQuery(input.value), key = [folder, String((mirror() || {}).last_sync_at || ""), query.prefix, query.q, query.match].join("|");
      if (key !== ex.key) load(key, query);
      draw();
    }

    function folderRow(f, name, labels) {
      var path = String(f.path || ""), count = Number(f.count) || 0, extra = Number(f.sensitive_count) || 0, now = labelFor(path, labels).to, rule = now ? "Folder rule: " + (now === "strict" ? "Sensitive" : "Normal") : "";
      if (!now) now = !extra ? "allow" : (extra >= count ? "strict" : "");
      var facts = plural(count, "file", "files") + " \u00b7 " + fmtNum(extra) + " sensitive" + (rule ? " \u00b7 " + rule : "");
      return el("div", { class: "strict-row folder", "data-explorer-folder": path }, [
        el("div", { class: "strict-row-info" }, [
          icon("folder"),
          el("button", { type: "button", class: "strict-path", "data-k": "dir:" + path, title: path, "aria-label": "Open folder " + path, text: name, onclick: function () { go(path); } }),
          el("span", { class: "file-why", title: facts, text: facts })
        ]),
        labelToggle("dir:" + path, "folder " + path, now, function (on) { setLabels([{ path: path }], on, path); }, noLabels(mirror()))
      ]);
    }

    // All folders of this masked copy, as one tree. The number is what the last sync found.
    function drawTree(now) {
      var dirs = (has(knownDirs, ex.folder) ? knownDirs[ex.folder] : []).map(function (f) { return { dir: String(f.path || "").replace(/\/\*\*$/, ""), extra: Number(f.sensitive_count) || 0 }; });
      dirs.sort(function (a, b) { return a.dir < b.dir ? -1 : 1; });
      fillKeep(tree, [{ dir: "", extra: 0 }].concat(dirs).map(function (d) {
        var depth = d.dir ? d.dir.split("/").length : 0;
        return el("button", { type: "button", "data-k": "tree:" + d.dir, "aria-current": d.dir === now ? "true" : null, title: d.dir || ex.folder, style: "padding-left:" + (8 + depth * 14) + "px", onclick: function () { go(d.dir ? d.dir + "/**" : ""); } }, [
          icon("folder"), el("span", { text: d.dir ? d.dir.split("/").pop() : ex.folder }), d.extra ? el("em", { title: fmtNum(d.extra) + " sensitive", text: fmtNum(d.extra) }) : null
        ]);
      }));
    }

    function draw() {
      var data = ex.data, labels = labelsOf(mirror()), query = data ? data.query : explorerQuery(input.value), nodes = [], trail = [];
      if (query.prefix) {
        trail.push(el("button", { type: "button", class: "link-btn", "data-k": "crumb:", text: ex.folder, onclick: function () { go(""); } }));
        query.prefix.split("/").forEach(function (part, i, parts) {
          var path = parts.slice(0, i + 1).join("/") + "/**";
          trail.push(el("span", { "aria-hidden": "true", text: "/" }), i === parts.length - 1 ? el("span", { text: part }) : el("button", { type: "button", class: "link-btn", "data-k": "crumb:" + path, text: part, onclick: function () { go(path); } }));
        });
      } else trail.push(el("span", { text: query.q || query.match ? "Search results in " + ex.folder : ex.folder }));
      fillKeep(crumbs, trail);
      drawTree(query.q || query.match ? null : query.prefix);

      if (ex.error) nodes.push(el("p", { class: "card-hint", role: "status", text: ex.error }));
      else if (!data) nodes.push(skeleton());
      else {
        var searching = Boolean(query.q || query.match), base = query.prefix ? query.prefix + "/" : "", needle = query.q.toLowerCase();
        var dirs = data.folders.map(function (f) { return { f: f, dir: String(f.path || "").replace(/\/\*\*$/, "") }; }).filter(function (d) {
          if (query.match) return patternMatches(query.match, d.dir) || query.match === d.f.path;
          return searching ? d.dir.toLowerCase().indexOf(needle) !== -1 : d.dir.indexOf(base) === 0 && d.dir.length > base.length && d.dir.indexOf("/", base.length) === -1;
        });
        if (searching) dirs = dirs.slice(0, 12);
        else dirs.sort(function (a, b) { return a.dir < b.dir ? -1 : 1; });
        var files = data.files.filter(function (f) {
          var path = String(f.path || "");
          return query.match ? patternMatches(query.match, path) : searching || (path.indexOf(base) === 0 && path.indexOf("/", base.length) === -1);
        });
        nodes = dirs.map(function (d) { return folderRow(d.f, searching ? d.f.path : d.dir.slice(base.length) + "/**", labels); }).concat(files.map(function (f) {
          var reason = String(f.reason || (f.is_sensitive ? "sensitive_content" : ""));
          return fileRow({ path: String(f.path), name: searching ? "" : String(f.path).slice(base.length), reason: reason, found: f.is_sensitive === true && reason !== "manual_sensitive" }, ex.folder, labels, "find:", noLabels(mirror()));
        }));
        if (!nodes.length) nodes.push(el("p", { class: "card-hint", role: "status", text: searching ? "Nothing found. You can still mark this path in Stage 2." : "No files here." }));
        if (data.files.length >= (query.q ? FILES_LIMIT : BROWSE_LIMIT) || data.folders.length >= 100) nodes.push(el("p", { class: "card-hint", text: "Not everything is shown. Type a longer name to find the rest." }));
      }
      fillKeep(listEl, nodes);
    }

    input.addEventListener("input", function () {
      clearTimeout(ex.timer);
      ex.timer = setTimeout(function () { listEl.scrollTop = 0; sync(ex.folder); }, 250);
    });
    return { node: box, sync: sync };
  }

  // The folder names of a masked copy, so a name such as "reports" can mean everything in it.
  var knownDirs = Object.create(null);
  function loadDirs(folder) {
    if (!folder || has(knownDirs, folder) || (!liveWritable && !demoLists)) return;
    knownDirs[folder] = [];
    request(controlApiBase + "/mirrors/files?project=" + encodeURIComponent(folder) + "&limit=1").then(function (data) { knownDirs[folder] = Array.isArray(data.folders) ? data.folders : []; }, function () { delete knownDirs[folder]; });
  }
  function isDir(folder, path) { return has(knownDirs, folder) && knownDirs[folder].some(function (f) { return f.path === path + "/**"; }); }

  // Folders and files of one masked copy, with the same labels as in Stage 2.
  function openBrowse(text) {
    var folder = strictFolder || String((live.mirrors.items[0] || {}).project_id || "");
    openDialog({ id: "browse", title: "Browse Folders & Files", width: 880, bodyClass: "bare", build: function (win) {
      var search = el("input", { type: "search", class: "text-input", id: "browse-search", maxlength: "260", autocomplete: "off", spellcheck: "false", "aria-label": "Search files", placeholder: "Search files", value: text || "" });
      var picker = el("div", { style: "display:contents" }), explorer = buildExplorer(search), ids = live.mirrors.items.map(function (m) { return String(m.project_id || ""); }).sort();
      function pick(id) { folder = id; search.value = ""; redraw(); }
      function redraw() {
        if (ids.length > 4) {
          fillKeep(picker, el("select", { class: "select-input", "data-k": "browse-folder", "aria-label": "Masked folder", onchange: function (e) { pick(e.target.value); } }, ids.map(function (id) { return el("option", { value: id, text: id }); })));
          picker.firstChild.value = folder;
        } else if (ids.length > 1) {
          fillKeep(picker, el("div", { class: "seg", role: "group", "aria-label": "Masked folder" }, ids.map(function (id) {
            return el("button", { type: "button", "data-k": "browse:" + id, "data-value": id, "aria-pressed": String(id === folder), text: id, onclick: function () { pick(id); } });
          })));
        }
        explorer.sync(folder);
      }
      win.body.appendChild(el("div", { class: "browse-t" }, [picker, search]));
      win.body.appendChild(folder ? explorer.node : el("div", { class: "db" }, emptyBox(live.mirrors.state === "ready" ? "Add a folder first." : listMessage(live.mirrors, "your files"))));
      win.foot.appendChild(el("span", { text: "Labels count at the next sync." }));
      win.foot.appendChild(doneButton(win));
      if (folder) syncers.push(redraw);
    } });
  }

  function buildStrictAllowlist() {
    var host = byId("strict-allowlist-root");
    var listEl = el("div", { class: "strict-list", id: "strict-files-list" });
    var chipsEl = el("div", { class: "rule-chips", id: "strict-patterns" });
    var foundEl = el("span", { class: "badge b-ask" }), switchEl = el("div", { id: "strict-folders" });
    var patInput = el("input", {
      id: "strict-pattern-input", type: "text", class: "text-input", maxlength: "260", autocomplete: "off", autocapitalize: "off", spellcheck: "false",
      "aria-label": "File or folder path", placeholder: "For example reports/** or notes/plan.md",
      onfocus: function () { loadDirs(strictFolder); }
    });
    var browse = el("button", { type: "button", class: "in-btn", id: "browse-files", "aria-haspopup": "dialog", onclick: function () { openBrowse(patInput.value.trim()); } }, [icon("folder"), "Browse"]);
    var markStrict = el("button", { type: "button", class: "btn half", id: "mark-sensitive", text: "Mark Sensitive", onclick: function () { mark(true); } });
    var markNormal = el("button", { type: "button", class: "btn half", id: "mark-normal", text: "Mark Normal", onclick: function () { mark(false); } });

    function mark(sensitive) {
      var raw = patInput.value.trim(), norm = normalizePattern(raw);
      if (!raw) { showToast("Type a path first, or select Browse.", false); patInput.focus(); return; }
      if (!norm) { showToast("Use a path inside your folder, such as reports/**. It cannot start with / or contain '..'.", true); return; }
      // A folder name means everything in it.
      if (!isRule(norm) && (/[\/\\]$/.test(raw) || isDir(strictFolder, norm) || norm.split("/").pop().indexOf(".") === -1)) norm += "/**";
      if (strictFolder && !isPattern(norm) && !has(knownFiles[strictFolder], norm)) remember(strictFolder, norm, "");
      if (setLabels([{ path: norm }], sensitive, norm)) patInput.value = "";
    }

    host.appendChild(rowBox({
      title: "Private Files", id: "strict-title", icon: "filelock", cls: "full", setting: "mirror_strict_allowlist", badge: foundEl, below: [switchEl, listEl],
      info: [el("p", { id: "strict-help" }, [
        "Label soft-detected Private Files. Choose where Private Files run in ",
        el("button", { type: "button", class: "link-btn", id: "open-strict-policy", text: "Stage 5", onclick: function () { goTo(5, "strict-policy-title"); } }), ". ",
        "Mark Normal applies only to soft-detected notes; files containing Always Blocked secrets, bank accounts, IDs, or cards stay blocked from Frontier."
      ]), "Select a file name to read the file."]
    }));
    host.appendChild(rowBox({
      title: "Manually select sensitive files", cls: "full", setting: "mirror_strict_additions",
      info: ["Your label counts at the next sync. A folder rule, such as reports/**, counts for all files in it, in all your masked folders with notes. The most precise label wins."],
      below: [el("div", { class: "line" }, [el("div", { class: "with-btn grow" }, [patInput, browse]), markStrict, markNormal]), chipsEl]
    }));

    function pickFolder(id) { strictFolder = id; patInput.value = ""; syncStrictFiles(); }

    // Up to 4 folders show as one row of tabs. More folders share one compact list.
    function folderSwitch(folders, now) {
      function count(f) { return f.hidden ? "" : fmtNum(f.extra); }
      if (folders.length >= 5) {
        var sel = el("select", { class: "select-input", "data-k": "folder-select", "aria-label": "Folder", onchange: function () { pickFolder(sel.value); } }, folders.map(function (f) {
          return el("option", { value: f.id, selected: f === now ? "selected" : null, text: f.id + (f.hidden ? "" : " \u2014 " + count(f) + " sensitive") });
        }));
        return sel;
      }
      return el("div", { class: "folder-tabs", role: "tablist", "aria-label": "Folder", onkeydown: function (e) {
        var move = e.key === "ArrowRight" ? 1 : (e.key === "ArrowLeft" ? -1 : 0), at = folders.map(function (f) { return f.id; }).indexOf(strictFolder || now.id);
        if (!move) return;
        e.preventDefault();
        pickFolder(folders[(at + move + folders.length) % folders.length].id);
        switchEl.querySelector('[aria-selected="true"]').focus();
      } }, folders.map(function (f) {
        return el("button", { type: "button", class: "folder-tab", role: "tab", "data-k": "folder:" + f.id, "data-strict-folder": f.id, title: f.id, tabindex: f === now ? "0" : "-1", "aria-selected": String(f === now), "aria-controls": "strict-files-list", onclick: function () { pickFolder(f.id); } }, [
          el("b", { text: f.id }), f.hidden ? null : el("span", { "aria-label": count(f) + " sensitive", text: count(f) })
        ]);
      }));
    }

    // The folder you chose, or else the first folder that has Sensitive Files.
    function currentFolder(folders) {
      var chosen = folders.filter(function (f) { return f.id === strictFolder; })[0];
      if (chosen) return chosen;
      var first = folders.filter(function (f) { return f.rows.length; })[0];
      strictFolder = first ? first.id : "";
      return first || folders[0];
    }

    function groupSection(id, title, rows, folder, labels, startOpen, toggle) {
      var key = folder + "|" + id, open = openGroups[key] === undefined ? startOpen : openGroups[key];
      var normal = rows.filter(function (row) { return !isSensitive(row, labels); }).length;
      var why = unique(rows.map(function (row) { return row.found ? reasonWords(row.reason) : ""; })).slice(0, 3).join(", ");
      return el("section", { class: "strict-group" + (open ? " open" : ""), "data-strict-group": id, "aria-label": title }, [
        el("div", { class: "strict-group-head" }, [
          el("button", { type: "button", class: "group-btn", "data-k": "group:" + id, "aria-expanded": String(open), onclick: function () { openGroups[key] = !open; syncStrictFiles(); } }, [
            icon("right"), el("span", { text: title }), el("em", { title: why || null, text: plural(rows.length, "file", "files") + (normal && toggle ? ", " + normal + " Normal" : "") + (why && why !== title ? " \u00b7 " + why : "") })
          ]),
          toggle ? labelToggle("group:" + id, "all " + title + " files", !normal ? "strict" : (normal === rows.length ? "allow" : ""), function (on) { setLabels(rows, on, title); }) : null
        ])
      ].concat(open ? rows.map(function (row) { return fileRow(row, folder, labels, ""); }) : []));
    }

    syncStrictFiles = function () {
      var labels = readLabels(), mine = textList(ctrl.settings.mirror_strict_allowlist).concat(textList(ctrl.settings.mirror_strict_additions)), nodes = [];
      var folders = live.mirrors.items.map(function (m) { return { id: String(m.project_id || ""), m: m, rows: folderRows(m, labelsOf(m)), extra: extraCount(m), hidden: listsHidden(m) }; });
      // Folders with Sensitive Files come first, then the order is alphabetical.
      folders.sort(function (a, b) { return Number(b.extra > 0) - Number(a.extra > 0) || a.id.localeCompare(b.id); });
      var now = folders.length ? currentFolder(folders) : null, rows = now ? now.rows : [];
      function plainRow(p) { return { path: p, group: groupOf(p), reason: "", found: false }; }
      // Without a folder list, the page still knows the names from its last full load.
      if (!now) {
        var listed = textList(ctrl.strict_excluded_files);
        rows = unique(listed.concat(mine.filter(function (p) { return !isPattern(p); }))).sort().map(function (p) { return listed.indexOf(p) === -1 ? plainRow(p) : { path: p, group: groupOf(p), reason: "sensitive_content", found: true }; });
      }
      foundEl.hidden = Boolean(now && now.hidden);
      foundEl.textContent = fmtNum(now ? now.extra : rows.filter(function (row) { return isSensitive(row, labels); }).length) + " sensitive";
      patInput.disabled = markNormal.disabled = browse.disabled = !supports("mirror_strict_allowlist");
      markStrict.disabled = !supports("mirror_strict_additions");
      markStrict.title = lockReason("mirror_strict_additions");
      switchEl.hidden = !now;
      fillKeep(switchEl, now ? folderSwitch(folders, now) : []);
      if (folders.length >= 5) switchEl.firstChild.value = now.id;
      STRICT_GROUPS.forEach(function (g) {
        var inGroup = rows.filter(function (row) { return row.group === g.id; });
        if (inGroup.length) nodes.push(groupSection(g.id, g.title, inGroup, now ? now.id : "", labels, false, true));
      });
      if (now && unlisted(now.m)) nodes.push(el("p", { class: "card-hint", text: plural(unlisted(now.m), "more file is", "more files are") + " Sensitive, but not in this list. Use Browse to find them." }));
      if (!nodes.length) {
        nodes.push(live.mirrors.state === "loading" ? skeleton() : el("p", { class: "card-hint", id: "strict-empty", text: !now ? (live.mirrors.state === "ready" ? "Add a folder first." : listMessage(live.mirrors, "your Sensitive Files"))
          : (now.hidden ? "Files in " + now.id + " cannot be listed while Auto-send is on in Stage 5. Choose another option there and sync this folder to label them." : (noLabels(now.m) ? now.id + " is a code project. Its files go into the Masked Mirror with names and secrets masked, and file labels do not count there." : "0 Sensitive Files found in " + now.id + ".")) }));
      }
      // A label of one file that no folder names yet stays here, so you can always change it back.
      var loose = now ? unique(mine.filter(function (p) { return !isRule(p) && !folders.some(function (f) { return has(knownFiles[f.id], p); }); })).sort() : [];
      if (loose.length) nodes.push(groupSection("loose", "Your labels for other files", loose.map(plainRow), "", labels, false, false));
      fillKeep(listEl, nodes);
      fillKeep(chipsEl, unique(mine.filter(isRule)).map(function (entry) {
        var kind = labels.extra.exact[entry] ? "Sensitive" : "Normal";
        return el("span", { class: "rule-chip", "data-rule": kind }, [el("span", { class: "mono", text: entry }), el("em", { text: kind }), el("button", {
          type: "button", "data-k": "rule:" + entry, "aria-label": "Remove the folder rule " + entry + " (" + kind + ")", text: "\u00d7", onclick: function () { dropRule(entry); }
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

  // The text of a private note is in the page only as long as its window is open.
  function openNote(folder, path, why) {
    var ticket = ++noteTicket, box = el("div", { class: "note-body", id: "note-body", tabindex: "0", role: "region", "aria-label": "Note text", text: "Loading\u2026" });
    var win = openDialog({ id: "note", title: path, mono: true, width: 760, bodyClass: "bare", done: function () { noteTicket += 1; box.textContent = ""; }, build: function (w) {
      w.body.appendChild(box);
      fill(w.tags, el("span", { class: "small muted", id: "note-state", role: "status", text: folder ? "From " + folder : "" }));
    } });
    if ((!liveWritable && !demoLists) || !folder) {
      box.textContent = "This is a preview page, so there is no note to read. In your own Privacy Shield, the text of the note shows here.";
      return;
    }
    request(controlApiBase + "/mirrors/preview?project=" + encodeURIComponent(folder) + "&path=" + encodeURIComponent(path)).then(function (data) {
      if (ticket !== noteTicket) return;
      fill(win.tags, el("span", { class: "small muted", id: "note-state", role: "status", text: "From " + folder + ". " + (data.is_allowlisted ? "Marked Normal: the masked copy gets this file, with names masked." : (data.is_strict ? "Sensitive File. You choose what happens with it in Stage 5." : "Normal file: the masked copy gets it, with names masked.")) +
        (why ? " Why: " + why + "." : "") + (data.truncated ? " Only the first 32 KB is shown." : "") }));
      fill(box, data.content ? noteLines(String(data.content)) : el("p", { class: "muted", text: "This note is empty." }), true);
      box.scrollTop = 0;
    }, function (err) {
      if (ticket === noteTicket) box.textContent = "Cannot show this note. " + err.message;
    });
  }

  // ---- Stage 1: Masking & Always Blocked ----

  function buildMasking() {
    var floorEl = el("div", { class: "tags" }), softEl = el("div", { class: "tags" }), chipsEl = el("span"), risk = riskLine(), maskNote = el("p", { class: "row-n", hidden: true }), note = el("p", { class: "row-n", hidden: true });
    var input = el("input", {
      type: "text", id: "strip-term-input", autocomplete: "off", "aria-label": "Add a person, client, or project name", placeholder: "Add a person, client, or project name",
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
        if (input.value.trim()) showToast(short ? "Use a word of 2 or more characters." : "This name is already on your list.", false);
        else input.focus();
        return;
      }
      if (list.length > 100) { showToast("Not saved. You can add 100 entries at most.", true); return; }
      input.value = "";
      save({ custom_strip_terms: list }, { message: plural(list.length - before, "entry is", "entries are") + " now blocked" });
    }

    var maskSwitch = buildSwitch({
      key: "mask_third_party_details",
      label: "Mask third-party names, contacts & places",
      offRisk: "Third-party names, companies, emails, phones, and places go plain to Frontier AI. Always Blocked secrets stay permanently blocked."
    }, risk, maskNote);

    var root = byId("masking-root"), learner = learnerParts();
    root.appendChild(rowBox({ title: "Always Blocked", icon: "lock", cls: "wide", floor: "values", info: ["Removed for good before anything leaves. No setting can turn this off."], control: el("div", { class: "grow" }, floorEl) }));
    root.appendChild(rowBox({
      title: "Third-party names, contacts & places", id: "mask-third-party-title", icon: "user", cls: "auto", setting: "mask_third_party_details",
      info: [
        "Replaces third-party names, companies, email addresses, phone numbers, and places with typed stand-ins (PERSON_1, ORG_1, EMAIL_1, PHONE_1, LOC_1) before Frontier AI sees them, then restores them locally.",
        ["Dates & Amounts", "Dates and amounts stay plain so schedules, budgets, and math remain accurate."]
      ],
      control: maskSwitch,
      below: [softEl, maskNote, risk.node]
    }));
    root.appendChild(rowBox({
      title: "People & Clients", id: "words-title", icon: "stop", cls: "wide", setting: "custom_strip_terms", below: note,
      info: ["Specific people, client names, or project code names that must never leave this computer. Separate entries with a comma.", ["Trade-off", "Your AI cannot read or repeat them."]],
      control: el("div", { class: "line tight grow" }, [el("div", { class: "tokens grow" }, [chipsEl, input]), addBtn])
    }));
    // Line 1 is the name and the switch. Line 2 is the engine, the result and the button.
    root.appendChild(rowBox({
      title: LEARNER_TITLE, id: "learner-title", icon: "sparkle", cls: "auto", setting: "gliner_auto_learn_enabled", info: [LEARNER_HELP], control: learner.toggle,
      below: el("div", { class: "sub-line" }, [enginePill("gliner"), learner.facts, learner.run])
    }));

    syncers.push(function () {
      var maskedOn = ctrl.settings.mask_third_party_details !== false, canStrip = supports("custom_strip_terms"), list = getWords();
      fill(floorEl, (ctrl.hard_locked_entities || ["SECRET", "IBAN", "NATIONAL_ID", "CARD", "LOCAL_PATH"]).map(function (lbl) { return el("span", { class: "etag perm", text: words(lbl) }); }));
      fill(softEl, [
        el("span", { class: "etag " + (maskedOn ? "rev" : ""), text: maskedOn ? "Masked: Names, Companies, Emails, Phones, Places" : "Plain: Names, Companies, Emails, Phones, Places" }),
        el("span", { class: "etag", text: "Plain: Dates, Amounts" })
      ]);
      input.disabled = addBtn.disabled = !canStrip;
      note.textContent = lockReason("custom_strip_terms");
      note.hidden = canStrip;
      fillKeep(chipsEl, list.map(function (term) {
        return el("span", { class: "word-chip" }, [el("span", { text: term }), el("button", {
          type: "button", "data-k": "word:" + term, "aria-label": "Remove " + term, text: "\u00d7",
          onclick: function () { save({ custom_strip_terms: getWords().filter(function (t) { return t !== term; }) }, { message: "Removed from People & Clients" }); }
        })]);
      }));
    });
  }

  // Optional local model that reads your notes at night and teaches the Entity Masker new names. Stage 1, the Models tab and the GLiNER window share these controls.
  var LEARNER_TITLE = "Auto-improve Entity Masker";
  var LEARNER_HELP = "Finds new names in your notes at night and adds them to the Entity Masker. A pre-installed local AI detector (GLiNER) does this on this computer (0 bytes leave).";
  var learning = false;
  function runLearner() {
    if (learning) return;
    learning = true;
    syncControls();
    request(controlApiBase + "/gliner/run", {}).then(function (data) {
      if (!data || data.ok === false) throw new Error("Name learning did not finish.");
      var added = Number(data.new_names_added || 0);
      showToast(added ? plural(added, "new name", "new names") + " learned" : "Name learning is done. No new names found.", false);
    }).catch(function (err) {
      if (err.status === 409) showToast("Name learning is already running. The status changes when it is done.", false);
      else if (err.status === 504) showToast("Still running in the background. Refresh in a minute to see newly learned names.", false);
      else showToast({ 404: "Your Privacy Shield version does not support this yet.", 501: "Local GLiNER is not set up on this computer yet." }[err.status] || err.message, true);
    }).then(loadCapabilities).catch(function () { /* the next refresh tries again */ }).then(function () {
      learning = false;
      syncControls();
    });
  }
  function learnerStatus(g) {
    if (!g) return "Not available in your Privacy Shield version yet";
    if (!g.installed) return "Optional. Your Entity Masker works without it";
    return Number(g.learned_count) || g.last_run_at ? plural(Number(g.learned_count || 0), "name", "names") + " learned" : "Never run";
  }
  function learnerParts() {
    var toggle = el("button", { type: "button", class: "switch", role: "switch", "aria-label": LEARNER_TITLE, onclick: function () {
      var next = ctrl.settings.gliner_auto_learn_enabled === false;
      save({ gliner_auto_learn_enabled: next }, { message: LEARNER_TITLE + ": " + (next ? "on" : "off") });
    } });
    var facts = el("span", { role: "status" }), btn = el("button", { type: "button", class: "link-btn", "data-action": "learn", text: "Run now", onclick: runLearner });
    syncers.push(function () {
      var g = capability("gliner_learner"), reason = lockReason("gliner_auto_learn_enabled");
      toggle.disabled = Boolean(reason);
      toggle.title = reason;
      toggle.setAttribute("aria-checked", String(!reason && ctrl.settings.gliner_auto_learn_enabled !== false));
      facts.textContent = learning ? "Reading your notes on this computer\u2026" : learnerStatus(g);
      btn.hidden = (!liveWritable && !demoLists) || !(learning || (g && g.can_run_now === true));
      btn.setAttribute("aria-disabled", String(learning));
      btn.textContent = learning ? "Running\u2026" : "Run now";
    });
    return { toggle: toggle, facts: facts, run: btn };
  }
  // The same switch and button in the window of the GLiNER pill, with the schedule.
  function learnerWindow() {
    var learner = learnerParts(), plan = el("p", { class: "muted small" });
    syncers.push(function () {
      var g = capability("gliner_learner") || {}, last = friendlyTime(g.last_run_at);
      plan.textContent = !g.installed ? "" : (g.scheduled ? "Runs every night." : "No schedule on this computer. Use Run now.") + (last ? " Last run " + last + "." : "");
    });
    return [el("div", { class: "line" }, [el("b", { class: "grow", text: "Run every night" }), learner.toggle]), el("div", { class: "line" }, [el("span", { class: "grow" }, learner.facts), learner.run]), plan];
  }

  // ---- Models ----

  var SERVICES = [
    { key: "local_chat", name: "Local LLM", url: "local_chat_url", model: "local_chat_model" },
    { key: "local_vision", name: "Image reader", url: "local_vision_url", model: "local_vision_model" }
  ];
  var HEALTH_WORDS = Object.assign(Object.create(null), {
    online: ["Online", "is-good"], degraded: ["Slow or partly working", "is-ask"], loading: ["Starting", "is-ask"], offline: ["Offline", "is-warn"],
    blocked: ["Address not allowed", "is-warn"], unconfigured: ["Not set up", "is-idle"], checking: ["Checking\u2026", "is-idle"]
  });
  var LOCAL_APPS = [["Ollama", "http://127.0.0.1:11434"], ["LM Studio", "http://127.0.0.1:1234"], ["llama.cpp", "http://127.0.0.1:8080"]];
  var RAM_ROWS = [["8 to 16 GB", "Qwen 3 8B (Q4)", "Or Gemma 4 12B (Q4) with 16 GB"], ["24 GB", "Gemma 4 27B (Q4)", ""], ["32 GB or more", "Muse Glimmer 1.5 30B (INT4)", "Or Qwen 4 35B-A3B (Q4)"]];
  var probing = false;

  function healthOf(key) {
    var h = (ctrl.model_health || {})[key] || {};
    var hk = probing ? "checking" : h.status;
    var w = (has(HEALTH_WORDS, hk) && HEALTH_WORDS[hk]) || ["Not checked yet", "is-idle"];
    return { status: h.status || "", text: w[0] + (!probing && h.status === "online" && h.latency_ms != null ? ", " + Math.round(h.latency_ms) + " ms" : ""), cls: w[1] };
  }
  function healthLine(key) {
    var h = healthOf(key);
    return el("span", { class: h.cls }, [el("span", { class: "dot" }), el("span", { text: h.text })]);
  }

  // Without a `key` both local models are tested, and the message names each one.
  function probeModels(quiet, key) {
    if (!controlApiBase) {
      if (!quiet) showToast(state.is_demo ? "Preview only. These are example results." : "Open the dashboard in your own Privacy Shield to test this.", false);
      return Promise.resolve();
    }
    probing = true;
    syncControls();
    renderHealth();
    // An address you just typed must be saved before the test uses it.
    return saveQueue.then(function () { return request(controlApiBase + "/models/probe"); }).then(function (data) {
      probing = false;
      ctrl.model_health = data;
      var tested = SERVICES.filter(function (s) { return !key || s.key === key; });
      if (!quiet) showToast(tested.map(function (s) { return s.name + ": " + healthOf(s.key).text.toLowerCase() + "."; }).join(" "), tested.some(function (s) { return healthOf(s.key).status !== "online"; }));
    }, function (err) { probing = false; if (!quiet) showError(err); }).then(function () { syncControls(); renderHealth(); renderTodo(); });
  }

  function renderHealth() {
    all("[data-probe]").forEach(function (b) { b.setAttribute("aria-disabled", String(probing)); });
    renderStatus();
  }
  function probeButton(key, text) {
    return el("button", { type: "button", class: "btn", "data-probe": key || "all", text: text || "Test Connection", onclick: function () { if (!probing) probeModels(false, key); } });
  }

  // What to do when a local model does not answer, and what happens until then.
  function healthHelp(service) {
    var status = healthOf(service).status;
    if (!status || probing || status === "online") return "";
    return ({
      unconfigured: "Choose a model and an address first.", blocked: "Use an address on this computer or your private network.",
      degraded: "Your model app does not list the chosen model. Choose another one, or load it in your model app."
    }[status] || "Start your model app, then test again.") + (service === "local_chat" ? " Until then Private Files stay blocked on this computer." : " Until then the backup text reader reads only the text in a picture.");
  }

  function chatSetup() {
    return el("details", { class: "care", id: "llm-setup", open: Boolean(healthOf("local_chat").status) && healthOf("local_chat").status !== "online" }, [el("summary", { text: "Set up in 3 steps" }), el("ol", { class: "how" }, [
      el("li", null, el("div", null, ["Pick a model that fits your memory.", el("table", { class: "ram" }, RAM_ROWS.map(function (r) {
        return el("tr", null, [el("th", { scope: "row", text: r[0] }), el("td", null, [el("b", { text: r[1] }), " ", r[2]])]);
      }))])),
      el("li", null, el("div", null, ["Start it in your model app. Select the app to fill in its usual address.", el("div", { class: "filters" }, LOCAL_APPS.map(function (a) {
        return el("button", { type: "button", class: "chip", text: a[0], onclick: function () { save({ local_chat_url: a[1] }, { message: a[0] + " address saved" }); } });
      }))])),
      el("li", null, el("div", null, ["Choose the model above, then select Test Connection."]))
    ])]);
  }

  // Direct E2EE TEE providers (Tinfoil / Maple) and OpenRouter :tee fallback with honest trust labels.
  var TEE_PROVIDERS = [
    {
      id: "tinfoil",
      name: "Tinfoil (tinfoil-proxy)",
      shortBadge: "Recommended \u00b7 Verified E2EE \u00b7 Pay-as-you-go",
      badgeLook: "b-good",
      trustLevel: "verified_e2ee_proxy",
      defaultUrl: "http://127.0.0.1:3301/v1",
      defaultModel: "gemma4-31b",
      models: [
        { id: "gemma4-31b", summary: "Strong daily model" },
        { id: "deepseek-v4-1-flash", summary: "Fast and low cost" },
        { id: "glm-5-3", summary: "Fast daily balance" },
        { id: "kimi-k3-1-pro", summary: "Long-context reasoning" },
        { id: "gpt-oss-120b", summary: "Large open-weight model" }
      ],
      why: "Your Mac verifies the hardware attestation quote and encrypts prompts before they leave ($0/mo, pennies per session).",
      installCmd: "curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh | sh",
      runCmd: "tinfoil-proxy",
      keyPath: "~/.config/tinfoil/api-key",
      keyCmd: "chmod 600 ~/.config/tinfoil/api-key"
    },
    {
      id: "maple",
      name: "Maple (maple-proxy)",
      shortBadge: "Verified E2EE \u00b7 $20/mo Pro",
      badgeLook: "b-tee",
      trustLevel: "verified_e2ee_proxy",
      defaultUrl: "http://127.0.0.1:8080/v1",
      defaultModel: "deepseek-v4-1-flash",
      models: [
        { id: "deepseek-v4-1-flash", summary: "Fast daily model" },
        { id: "glm-5-3-flash", summary: "Fast lightweight model" },
        { id: "gemma4-31b", summary: "Strong general model" },
        { id: "kimi-k3-1-pro", summary: "Long-context reasoning" }
      ],
      why: "Good if you already use Maple. Local verified E2EE proxy runs on http://127.0.0.1:8080/v1 ($20/mo Pro).",
      installCmd: "",
      runCmd: "maple-proxy",
      keyPath: "~/.config/maple/api-key",
      keyCmd: "chmod 600 ~/.config/maple/api-key"
    },
    {
      id: "openrouter_tee",
      name: "OpenRouter :tee",
      shortBadge: "No local proxy \u00b7 Provider-declared TEE",
      badgeLook: "b-ask",
      trustLevel: "provider_declared_tee",
      defaultUrl: "",
      defaultModel: "google/gemma-4-31b-it:tee",
      models: [
        { id: "google/gemma-4-31b-it:tee", summary: "Strong daily model (:tee)" },
        { id: "deepseek/deepseek-v4.1-flash-1214:tee", summary: "Fast and low cost (:tee)" },
        { id: "z-ai/glm-5.3", summary: "Policy ZDR (no :tee)" },
        { id: "deepseek/deepseek-v4-pro", summary: "Policy ZDR (no :tee)" },
        { id: "moonshotai/kimi-k3.1-pro", summary: "Policy ZDR (no :tee)" }
      ],
      why: "OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave. Fine for masked work; keep unmasked Private Files on Local AI or Verified E2EE (Tinfoil / Maple).",
      installCmd: "",
      runCmd: "",
      keyPath: "~/.config/openrouter/api-key",
      keyCmd: "chmod 600 ~/.config/openrouter/api-key"
    }
  ];
  var TEE_MODELS = [
    { id: "google/gemma-4-31b-it:tee", summary: "Strong daily model" },
    { id: "deepseek/deepseek-v4.1-flash-1214:tee", summary: "Fast and low cost" }
  ];
  function findTeeProvider(id) {
    var k = String(id || teeProvider()).trim().toLowerCase();
    return TEE_PROVIDERS.filter(function (p) { return p.id === k; })[0] || TEE_PROVIDERS[0];
  }
  function selectTeeProvider(prov) {
    var patch = { tee_provider: prov.id, openweight_zdr_model: prov.defaultModel };
    if (supports("tee_proxy_url") || prov.defaultUrl) patch.tee_proxy_url = prov.defaultUrl;
    save(supportedPatch(patch), { message: "Private Cloud AI (TEE): " + prov.name });
  }
  function teeOptions(saved) {
    var prov = teeProvider(), caps = ctrl.capabilities || {}, seen = Object.create(null);
    var curated = (caps.curated_tee_providers && caps.curated_tee_providers[prov]) || null;
    var built = findTeeProvider(prov);
    var best = (curated && curated.default_model) || (prov === "openrouter_tee" && caps.recommended_tee_model) || built.defaultModel || TEE_MODELS[0].id;
    var rawList = [];
    if (curated && Array.isArray(curated.models) && curated.models.length) {
      rawList = curated.models.map(function (id) {
        var found = built.models.filter(function (x) { return x.id === id; })[0];
        return { id: id, summary: found ? found.summary : "" };
      });
    } else if (prov === "openrouter_tee" && Array.isArray(caps.tee_models) && caps.tee_models.length) {
      rawList = caps.tee_models.filter(function (m) { return m && typeof m.id === "string" && m.id; });
    } else {
      rawList = built.models.slice();
    }
    return rawList.concat(saved ? [{ id: saved, summary: "Your own choice" }] : []).filter(function (m) {
      if (!m || typeof m.id !== "string" || !m.id || seen[m.id]) return false;
      seen[m.id] = true;
      return true;
    }).map(function (m) {
      var lvl = teeTrustLevel(prov, m.id);
      if (lvl === "verified_e2ee_proxy") {
        return { id: m.id, note: String(m.summary || m.label || "Verified E2EE via local attestation proxy"), badge: m.id === best ? "Recommended \u00b7 Verified E2EE" : "Verified E2EE", look: "b-good" };
      }
      if (lvl === "provider_declared_tee") {
        return { id: m.id, note: String(m.summary || m.label || "OpenRouter terminates HTTPS before forwarding to the enclave"), badge: m.id === best ? "Recommended \u00b7 Provider-declared TEE" : "Provider-declared TEE", look: "b-ask" };
      }
      return { id: m.id, note: "No :tee ending — contractual Policy ZDR only (no hardware enclave)", badge: "Policy ZDR", look: "b-ask" };
    });
  }

  function teeControls() {
    var statusLine = el("div", { class: "line" }), setupBox = el("div"), lastProv = "";
    var proxyField = liveText("Local TEE proxy URL", "tee_proxy_url", [
      "Loopback or Tailscale URL only (http://127.0.0.1:3301/v1 for Tinfoil, http://127.0.0.1:8080/v1 for Maple). Public hosts are blocked."
    ]);
    var setupDetails = el("details", { class: "care", id: "tee-setup", open: true }, [
      el("summary", { text: "1-minute setup steps" }),
      setupBox
    ]);
    syncers.push(function () {
      var active = teeActive(), prov = teeProvider(), lvl = teeTrustLevel();
      fill(statusLine, [
        el("span", { class: "badge " + (active ? (lvl === "verified_e2ee_proxy" ? "b-good" : "b-ask") : "b-off"), text: active ? (lvl === "verified_e2ee_proxy" ? "Verified E2EE \u00b7 Active" : (lvl === "provider_declared_tee" ? "Provider-declared TEE" : "Policy ZDR")) : "Not selected in Stage 5" }),
        el("span", { class: "grow small muted", text: active ? "Used when Private Cloud AI (TEE) is chosen." : "Select Private Cloud AI (TEE) in Stage 5 to use this provider." }),
        button("Stage 5 Routing", "btn-quiet", function () { goTo(5, "default-engine-title"); })
      ]);
      proxyField.hidden = prov === "openrouter_tee";
      if (prov !== lastProv) {
        lastProv = prov;
        fill(setupBox, teeSetupSteps(prov), true);
      }
    });
    return [
      statusLine,
      teeProviderButtons(),
      proxyField,
      modelList("openweight_zdr_model", teeOptions, { label: "Private Cloud AI (TEE)", text: "Use custom model\u2026", placeholder: "Model ID (e.g. gemma4-31b or vendor/model:tee)", help: "Tinfoil and Maple verify enclave attestation locally. OpenRouter :tee is provider-declared TEE; IDs without :tee are Policy ZDR." }),
      setupDetails
    ];
  }

  function teeSetupSteps(provId) {
    function code(text) { return el("code", { class: "mono", text: text }); }
    var p = findTeeProvider(provId);
    if (provId === "tinfoil") {
      return [
        el("div", { class: "tee-note" }, [el("b", { text: "Why Tinfoil: " }), "Your Mac verifies the hardware attestation quote and encrypts prompts before they leave ($0/mo, pennies per session)."]),
        el("ol", { class: "how" }, [
          el("li", null, el("div", null, ["Install ", code("tinfoil-proxy"), " (or download the Mac ", code(".pkg"), " from GitHub Releases):", copyBox(p.installCmd, "install tinfoil-proxy")])),
          el("li", null, el("div", null, ["Start the local E2EE proxy on ", code("http://127.0.0.1:3301/v1"), ":", copyBox("tinfoil-proxy", "run tinfoil-proxy")])),
          el("li", null, el("div", null, ["Save your Tinfoil API key with owner-only ", code("0600"), " permissions in ", code("~/.config/tinfoil/api-key"), ":", copyBox("chmod 600 ~/.config/tinfoil/api-key", "protect Tinfoil API key")]))
        ])
      ];
    }
    if (provId === "maple") {
      return [
        el("div", { class: "tee-note" }, [el("b", { text: "Good if you already use Maple: " }), "Local verified E2EE proxy on ", code("http://127.0.0.1:8080/v1"), " ($20/mo Pro plan)."]),
        el("ol", { class: "how" }, [
          el("li", null, el("div", null, ["Download ", code("maple-proxy"), " from ", code("MaplePrivacyLabs/Maple"), " Releases."])),
          el("li", null, el("div", null, ["Run ", code("maple-proxy"), " on ", code("http://127.0.0.1:8080/v1"), ":", copyBox("maple-proxy", "run maple-proxy")])),
          el("li", null, el("div", null, ["Save your Maple API key with owner-only ", code("0600"), " permissions in ", code("~/.config/maple/api-key"), ":", copyBox("chmod 600 ~/.config/maple/api-key", "protect Maple API key")]))
        ])
      ];
    }
    if (provId === "custom_tee_proxy") {
      return [
        el("div", { class: "tee-note" }, [el("b", { text: "Custom local E2EE TEE proxy: " }), "Point Privacy Shield at any loopback or Tailscale OpenAI-compatible E2EE proxy URL (public hosts are blocked)."])
      ];
    }
    return [
      el("div", { class: "tee-warn" }, [icon("warn"), el("div", null, [el("b", { text: "Honest warning (Provider-declared TEE): " }), "OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave. Fine for masked work; keep unmasked Private Files on Local AI or Verified E2EE (Tinfoil / Maple)."])]),
      el("ol", { class: "how" }, [
        el("li", null, el("div", null, ["Create an API key at ", el("b", { text: "OpenRouter" }), " (no local proxy required)."])),
        el("li", null, el("div", null, ["Save the key with owner-only ", code("0600"), " permissions in ", code("~/.config/openrouter/api-key"), ":", copyBox("chmod 600 ~/.config/openrouter/api-key", "protect OpenRouter API key")])),
        el("li", null, el("div", null, ["Pick a ", code(":tee"), " model above, and choose ", el("b", { text: "Private Cloud AI (TEE)" }), " in Stage 5."]))
      ])
    ];
  }

  function teeProviderButtons() {
    var grid = el("div", { class: "tee-picks", role: "group", "aria-label": "Private Cloud AI (TEE) provider" });
    var buttons = TEE_PROVIDERS.map(function (prov) {
      return el("button", {
        type: "button", class: "pick", "data-tee-provider": prov.id, "data-k": "tee-prov:" + prov.id,
        onclick: function () { if (teeProvider() !== prov.id) selectTeeProvider(prov); }
      }, [
        el("b", null, [el("span", { class: "radio", "aria-hidden": "true" }), prov.name]),
        el("div", { class: "tee-pick-head" }, el("span", { class: "badge " + prov.badgeLook, text: prov.shortBadge })),
        prov.why
      ]);
    });
    buttons.forEach(function (b) { grid.appendChild(b); });
    syncers.push(function () {
      var cur = teeProvider(), off = Boolean(lockReason("tee_provider"));
      buttons.forEach(function (b, i) {
        b.disabled = off;
        b.setAttribute("aria-pressed", String(TEE_PROVIDERS[i].id === cur));
      });
    });
    return grid;
  }

  function teeProviderPicker() {
    var setupWrap = el("div"), modelChips = el("div", { class: "filters" }), lastProv = "";
    var setupDetails = el("details", { class: "care", id: "models-tee-setup" }, [
      el("summary", { text: "1-minute setup steps & proxy details" }),
      setupWrap
    ]);
    syncers.push(function () {
      var prov = teeProvider(), savedModel = String(ctrl.settings.openweight_zdr_model || ""), off = Boolean(lockReason("openweight_zdr_model"));
      if (prov !== lastProv) {
        lastProv = prov;
        fill(setupWrap, teeSetupSteps(prov), true);
      }
      var opts = teeOptions(savedModel);
      fillKeep(modelChips, [el("span", { class: "small muted", text: "Model:" })].concat(opts.slice(0, 5).map(function (m) {
        return el("button", {
          type: "button", class: "chip" + (m.id === savedModel ? " active" : ""), "data-k": "tee-chip:" + m.id, "aria-pressed": String(m.id === savedModel), disabled: off,
          onclick: function () { if (m.id !== savedModel) onChange("openweight_zdr_model", m.id); }
        }, m.id);
      }), [button("Configure URL / custom\u2026", "btn-quiet", function () { openEngine("tee"); })]));
    });
    return el("div", { class: "mrow-below", "data-tee-picker": "1" }, [teeProviderButtons(), modelChips, setupDetails]);
  }

  // One row for each job: the name, its engines as pills, and one control at most. Everything else is in the window of a pill.
  function modelRow(o) {
    return el("section", { class: "mrow", "data-model-role": o.role, "aria-labelledby": o.id, "data-setting": o.setting || null }, [
      ttl(o), el("div", { class: "pills" }, o.pills.map(function (id) { return enginePill(id); })), el("div", { class: "ctl" }, o.control || null), o.below || null
    ]);
  }
  function buildModels() {
    var learner = learnerParts(), ocr = "enable_ocr_fallback", teeState = el("span", { class: "badge b-off" });
    syncers.push(function () {
      var active = teeActive(), lvl = teeTrustLevel();
      teeState.className = "badge " + (active ? (lvl === "verified_e2ee_proxy" ? "b-good" : "b-ask") : "b-off");
      teeState.textContent = active ? (lvl === "verified_e2ee_proxy" ? "Verified E2EE" : (lvl === "provider_declared_tee" ? "Provider-declared TEE" : "Policy ZDR")) : "Standby";
    });
    byId("models-root").appendChild(el("div", { class: "card" }, [
      { role: "local_vision_ocr", id: "vision-title", icon: "image", title: "Local Vision & OCR", pills: ["vision"], setting: ocr,
        info: ["Reads photos and screenshots on this computer.", ["Backup text reader (OCR)", "Reads the text in a picture when the vision model is off. When this is off too, pictures are skipped."]],
        control: ["Backup text reader", buildSwitch({ key: ocr, label: "Backup text reader (OCR)" })] },
      { role: "local_browser_desktop", id: "surface-models-title", icon: "desk", title: "Optional Local Browser & Desktop", pills: ["holo", "browse", "desktop"],
        info: ["Off by default. Configure in Stage 6 Optional Local Add-ons. Zero Screen Recording or Accessibility permissions are needed during core setup."] },
      { role: "local_chat_sensitive", id: "local-llm-title", icon: "chat", title: "Local AI Chat", pills: ["chat"],
        info: ["Answers Private Files, runs Layer 2 edit review, and writes summaries on this computer.", ["Without it", "Private Files stay blocked locally and Stage 7 shows a yellow Not AI-reviewed badge."]] },
      { role: "auto_improve_entity_masker", id: "learner-models-title", icon: "sparkle", title: LEARNER_TITLE + " (GLiNER)", pills: ["gliner"], setting: "gliner_auto_learn_enabled",
        info: [LEARNER_HELP + " The same switch as in Stage 1.", ["Without it", "The built-in rules still mask names, contact details and secrets."]],
        control: [learner.facts, learner.run, learner.toggle] },
      { role: "private_ai_tee", id: "tee-title", icon: "tee", title: "Private Cloud AI (TEE)", pills: ["tee"], setting: "openweight_zdr_model", info: TEE_INFO,
        control: [teeState, button("Routing", "btn-quiet", function () { goTo(5, "default-engine-title"); })], below: teeProviderPicker() }
    ].map(modelRow)));
    byId("models-tools").appendChild(probeButton("", "Test all"));
  }

  // ---- Stage 5: Routing & Private Files ----

  function buildStrictPolicy() {
    var engNote = el("p", { class: "row-n", hidden: true }), engRisk = riskLine();
    var privNote = el("p", { class: "row-n", hidden: true }), privRisk = riskLine();

    var engButtons = DEFAULT_ENGINE_CHOICES.map(function (c) {
      return el("button", { type: "button", class: "route-b", "data-value": c.id, onclick: function () {
        if (defaultEngine() !== c.id) save({ default_engine: c.id }, { message: "Default Engine: " + c.label });
      } }, [
        el("span", { class: "radio", "aria-hidden": "true" }),
        el("span", { class: "route-t" }, [el("b", null, [c.label, c.id === "tee_or_zdr" ? [" ", info("Private Cloud AI (TEE)", TEE_INFO)] : null]), c.text])
      ]);
    });
    var engRows = engButtons.map(function (b, i) {
      var c = DEFAULT_ENGINE_CHOICES[i];
      return el("div", { class: "route" }, [b, c.pill ? el("div", { class: "pills" }, enginePill(c.pill)) : el("div", { class: "pills" }, el("span", { class: "badge b-cloud", text: c.badge }))]);
    });

    var privButtons = PRIVATE_FILES_CHOICES.map(function (c) {
      return el("button", { type: "button", class: "route-b", "data-value": c.id, onclick: function () {
        if (privateFilesMode() !== c.id) save({ private_files_mode: c.id }, { message: "Private Files: " + c.label });
      } }, [
        el("span", { class: "radio", "aria-hidden": "true" }),
        el("span", { class: "route-t" }, [el("b", null, [c.label, c.id === "tee_or_zdr" ? [" ", info("Private Cloud AI (TEE)", TEE_INFO)] : null]), c.text])
      ]);
    });
    var privRows = privButtons.map(function (b, i) {
      var c = PRIVATE_FILES_CHOICES[i];
      return el("div", { class: "route" }, [b, el("div", { class: "pills" }, enginePill(c.pill))]);
    });

    byId("strict-policy-root").appendChild(rowBox({
      title: "Default Engine", id: "default-engine-title", icon: "shield", cls: "full", setting: "default_engine",
      info: [
        "Choose which AI engine handles ordinary work by default.",
        [
          ["Local AI", "Runs strictly on this computer."],
          ["Private Cloud AI (TEE)", TEE_WORDS],
          ["Frontier AI (Masked)", "Frontier models receive masked stand-ins only; real values are restored locally."]
        ]
      ],
      below: [el("div", { class: "routes", role: "group", "aria-label": "Default Engine" }, engRows), engNote, engRisk.node]
    }));

    byId("strict-policy-root").appendChild(rowBox({
      title: "Private Files", id: "strict-policy-title", icon: "filelock", cls: "full", setting: "private_files_mode",
      info: [
        el("p", null, ["Health, tax, legal, HR, and personal notes never go to Frontier AI. ", button("Label files in Stage 2", "link-btn", function () { goTo(2, "strict-title"); }), "."]),
        [
          ["Local AI only", "Default. Private Files are handled strictly on this computer."],
          ["Private Cloud AI (TEE)", TEE_WORDS]
        ],
        ["Override scope", "Mark Normal in Stage 2 applies only to soft-detected notes; files containing Always Blocked secrets, bank accounts, IDs, or cards stay blocked from Frontier."]
      ],
      below: [el("div", { class: "routes", role: "group", "aria-label": "Private Files" }, privRows), privNote, privRisk.node]
    }));

    syncers.push(function () {
      var s = ctrl.settings, curEng = defaultEngine(), curPriv = privateFilesMode(), llm = engineStatus("chat"), engLocked = Boolean(lockReason("default_engine")), privLocked = Boolean(lockReason("private_files_mode"));
      engButtons.forEach(function (b, i) {
        var c = DEFAULT_ENGINE_CHOICES[i], active = c.id === curEng;
        b.disabled = engLocked;
        b.setAttribute("aria-pressed", String(active));
        engRows[i].classList.toggle("on-pick", active);
      });
      engNote.textContent = lockReason("default_engine");
      engNote.hidden = !engNote.textContent;
      var teeLvl = teeTrustLevel(s.tee_provider, s.openweight_zdr_model);
      if (curEng === "tee_or_zdr" && teeLvl === "policy_zdr") engRisk.set("Selected OpenRouter model has no :tee suffix (Policy ZDR contractual protection only, no Hardware TEE enclave).");
      else if (curEng === "tee_or_zdr" && teeLvl === "provider_declared_tee") engRisk.set("OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave. Switch to Tinfoil or Maple for Verified E2EE.");
      else if (curEng === "local_only" && llm[1] === "ask") engRisk.set("Local AI model is not answering. Start your local model app or choose another engine.");
      else engRisk.set("");

      privButtons.forEach(function (b, i) {
        var c = PRIVATE_FILES_CHOICES[i], active = c.id === curPriv;
        b.disabled = privLocked;
        b.setAttribute("aria-pressed", String(active));
        privRows[i].classList.toggle("on-pick", active);
      });
      privNote.textContent = lockReason("private_files_mode");
      privNote.hidden = !privNote.textContent;
      if (curPriv === "tee_or_zdr" && teeLvl === "policy_zdr") privRisk.set("Selected OpenRouter model has no :tee suffix (Policy ZDR only). Keep unmasked Private Files on Local AI or Verified E2EE (Tinfoil / Maple).");
      else if (curPriv === "tee_or_zdr" && teeLvl === "provider_declared_tee") privRisk.set("OpenRouter terminates HTTPS before the enclave. Keep unmasked Private Files on Local AI or Verified E2EE (Tinfoil / Maple).");
      else if (curPriv === "local_only" && llm[1] === "ask") privRisk.set("Local AI model is not answering. Questions about Private Files stay blocked locally until it runs.");
      else privRisk.set("");
    });

    // This one has no switch, because no setting can turn it off.
    byId("gate-cards").appendChild(rowBox({
      title: "Outbound Leak Guard", icon: "lock", cls: "auto", floor: "leak", control: el("span", { class: "badge b-good", text: "Always on" }),
      info: ["A second scan checks the final text. If a secret is still in it, the request stops locally before anything leaves."]
    }));
  }

  // ---- Stage 6: Agents, Tools & Optional Local Add-ons ----

  var MCP_JSON = JSON.stringify({ mcpServers: { "ai-privacy-kit": { command: "privacy-gateway-v2", args: ["mcp"] } } }, null, 2);
  var APPS = [
    { id: "claude", name: "Claude Code", where: "Add this to .mcp.json in your project folder.", text: MCP_JSON },
    { id: "codex", name: "Codex", where: "Add this to ~/.codex/config.toml.", text: "[mcp_servers.ai-privacy-kit]\ncommand = \"privacy-gateway-v2\"\nargs = [\"mcp\"]" },
    { id: "opencode", name: "OpenCode", where: "Add this to opencode.json.", text: JSON.stringify({ mcp: { "ai-privacy-kit": { type: "local", command: ["privacy-gateway-v2", "mcp"], enabled: true } } }, null, 2) },
    { id: "t3", name: "T3 Code", where: "Add this in the MCP settings of T3 Code.", text: MCP_JSON }
  ];

  function buildApps() {
    var box = el("div"), current = APPS[0], open = false;
    var buttons = APPS.map(function (a) { return el("button", { type: "button", "data-app": a.id, text: a.name, onclick: function () { current = a; show(); } }); });
    var toggle = button("Show", "btn-quiet", function () { open = !open; show(); }), where = el("span", { class: "small muted grow" }), pre = null;
    var copy = button("Copy config", "btn", function () {
      if (!open) { open = true; show(); }
      copyText(current.text, pre.querySelector("pre")).then(function (ok) { showToast(ok ? "Copied: " + current.name + " config" : "The text is selected. Press Cmd+C or Ctrl+C to copy it.", false); });
    });
    function show() {
      buttons.forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-app") === current.id)); });
      where.textContent = current.where;
      toggle.textContent = open ? "Hide" : "Show";
      toggle.setAttribute("aria-expanded", String(open));
      pre = copyBox(current.text, current.name + " config");
      fill(box, open ? pre : [], true);
    }
    var laneBanner = el("div", { class: "row full" }, el("div", { class: "safe" }, [
      el("p", { class: "flow" }, [el("strong", { text: "Lane 1 \u00b7 Masked Mirror (default): " }), "Offline sandbox + logged-out public web search/fetch (zero cookies). Signed-in browser and desktop control are hard-blocked while a Masked Mirror is mounted."])
    ]));
    byId("apps-root").appendChild(laneBanner);
    var safety = riskLine();
    safety.set("Turn off the file and shell tools of your agent. If not, it can still read your real files.");
    byId("apps-root").appendChild(rowBox({
      title: "Connect your AI agent", icon: "plug", cls: "full", info: ["Your agent then works through Privacy Shield. You keep your own app, sign-in and model."],
      below: [el("div", { class: "seg", role: "group", "aria-label": "AI agent" }, buttons), el("div", { class: "line" }, [where, toggle, copy]), box, safety.node]
    }));
    show();
    buildSettingCards("apps-root", CARDS.apps);

    var addonsBadge = el("span", { class: "badge b-off", text: "Off by default" });
    var addonsWrap = el("details", { class: "addons-box", id: "optional-addons" }, [
      el("summary", null, [
        el("span", { text: "Optional Local Add-ons (Browser, Desktop & Single-Target Cloud)" }),
        addonsBadge,
        el("span", { class: "addons-note", text: "Zero Screen Recording or Accessibility permissions needed during core setup" })
      ]),
      el("div", { class: "addons-inner" }, [
        el("p", { class: "card-hint", text: "Off by default. Turn these on only when you want local browser/desktop automation (Lane 2) or an opt-in Single-Site / Single-App Cloud Session (Lane 3)." }),
        el("div", { id: "addon-cards" }),
        el("div", { class: "safe", id: "lane3-note" }, [
          el("p", { class: "flow" }, [el("strong", { text: "Lane 3 Single-Site / Single-App Cloud rules: " }), "Mounts NO Masked Mirror and NO filesystem access, requires at least one allowlisted domain or non-sensitive app, asks before pay/send/submit/delete/upload, and permanently blocks Terminal, iTerm2, Warp, Alacritty, Kitty, Finder, Bitwarden, 1Password, Keychain Access, Passwords, System Settings, Obsidian, Activity Monitor, Disk Utility, and Console."]),
          el("p", { class: "flow" }, button("Configure allowed websites & apps in Advanced", "link-btn", function () { openAdvanced("web"); }))
        ])
      ])
    ]);
    byId("apps-root").appendChild(addonsWrap);
    buildSettingCards("addon-cards", CARDS.addons);
    syncers.push(function () {
      var active = (ctrl.settings.execution_lane && ctrl.settings.execution_lane !== "masked_mirror") ||
        (ctrl.settings.browser_interaction_mode && ctrl.settings.browser_interaction_mode !== "off") ||
        (ctrl.settings.desktop_control_mode && ctrl.settings.desktop_control_mode !== "off");
      addonsBadge.className = "badge " + (active ? "b-ask" : "b-off");
      addonsBadge.textContent = active ? "Active" : "Off by default";
    });
  }

  var AGENT_COMMANDS = [
    "# Change my Privacy Shield settings with this tool.", "# Read the schema first. Change only what I ask. Show me the result.", "",
    "privacy-gateway-v2 config schema", "privacy-gateway-v2 config show", "privacy-gateway-v2 config set default_engine=frontier_masked", "privacy-gateway-v2 config set private_files_mode=local_only",
    "privacy-gateway-v2 config set mask_third_party_details=true", "privacy-gateway-v2 config strip add \"Project Falcon\"", "privacy-gateway-v2 config strict list", "privacy-gateway-v2 config strict allow \"notes/public-*.md\""
  ].join("\n");

  function buildAgentHelp() {
    byId("agent-btn").addEventListener("click", function () {
      openDialog({ id: "agent", title: "Let your AI agent edit this", icon: "chat", width: 640, build: function (win) {
        win.body.appendChild(el("p", { text: "Paste this in your AI agent and say what you want to change. The same safety rules apply: what is Always Blocked stays blocked." }));
        win.body.appendChild(copyBox(AGENT_COMMANDS, "commands for your AI agent"));
        win.foot.appendChild(el("span", { text: "Refresh this page to see the change. Undo is in Advanced, Rollback." }));
      } });
    });
  }

  // ---- Loop diagram ----
  // The same places and edges as on the /setup page, with your live settings in it.

  var WIDE = { w: 560, h: 616, dev: [11, 11, 538, 465], ttl: [28, 34], prot: [330, 19, 206, 23],
    proj: [24, 54, 248, 66], con: [288, 54, 248, 66], ico: function (i) { return [300 + i * 28, 90, 18]; },
    rec: [24, 150, 176, 84], jail: [24, 256, 512, 108], jt: [84, 277], jx: [252, 277], mir: [36, 288, 240, 64], res: [292, 288, 232, 64],
    you: [24, 402, 104, 56], gw: [196, 410, 340, 96], rule: [208, 445, 154, 50], pill: [370, 445, 154, 50], ag: [196, 554, 340, 54], out: [24, 500],
    e: { copy: ["M232 120V285", [250, 178, "masked copy"], [232, 174, "shield"]], conn: ["M440 120V285", [458, 194, "masked"], [440, 190, "shield"]],
      ret: ["M60 288V237", [69, 249, "edits"]], home: ["M60 150V123", [69, 140, "real names back"]],
      ask: ["M128 425H193", [158, 407, "prompt", "middle"], [155, 425, "shield"]], reply: ["M196 449H131", [161, 470, "reply", "middle"], [167, 449, "loop"]],
      work: ["M236 407V355", [246, 391, "edits"], null, 1], call: ["M440 407V355", [450, 391, "calls tools"], null, 1], cloud: ["M366 509V551", [378, 535, "stand-ins only"], null, 1] } };
  var SLIM = { w: 344, h: 704, dev: [11, 11, 322, 550], ttl: [26, 33], prot: [24, 41, 206, 23],
    proj: [20, 74, 164, 78], con: [196, 74, 128, 78], ico: function (i) { return [207 + (i % 4) * 28, 105 + (i >> 2) * 22, 17]; },
    rec: [20, 182, 140, 84], jail: [20, 284, 304, 108], jt: [54, 305], jx: [212, 305], mir: [30, 316, 154, 66], res: [192, 316, 122, 66],
    you: [20, 436, 80, 60], gw: [148, 440, 176, 148], rule: [157, 490, 158, 42], pill: [157, 538, 158, 42], ag: [20, 638, 304, 56], out: [20, 588],
    e: { copy: ["M173 152V313", [189, 222, "masked copy"], [173, 218, "shield"]], conn: ["M292 152V313", [276, 236, "masked", "end"], [292, 232, "shield"]],
      ret: ["M42 316V269", [51, 279, "edits"]], home: ["M42 182V155", [51, 172, "real names back"]],
      ask: ["M100 461H145", [120, 430, "prompt", "middle"], [119, 461, "shield"]], reply: ["M148 486H103", [124, 509, "reply", "middle"], [128, 486, "loop"]],
      work: ["M162 437V385", [171, 421, "edits"], null, 1], call: ["M268 437V385", [277, 421, "tools"], null, 1], cloud: ["M250 591V635", [239, 618, "stand-ins only", "end"], null, 1] } };
  // The rail next to the settings is between the two: the same places as the narrow one, with more room.
  var MID = { w: 420, h: 694, dev: [11, 11, 398, 544], ttl: [26, 33], prot: [24, 41, 212, 23],
    proj: [20, 74, 204, 78], con: [238, 74, 162, 78], ico: function (i) { return [250 + (i % 4) * 37, 105 + (i >> 2) * 22, 17]; },
    rec: [20, 182, 176, 84], jail: [20, 284, 380, 108], jt: [54, 305], jx: [246, 305], mir: [30, 316, 196, 66], res: [236, 316, 154, 66],
    you: [20, 436, 96, 60], gw: [164, 440, 236, 142], rule: [174, 488, 216, 40], pill: [174, 534, 216, 40], ag: [20, 630, 380, 54], out: [20, 582],
    e: { copy: ["M211 152V313", [227, 208, "masked copy"], [211, 204, "shield"]], conn: ["M350 152V313", [334, 242, "masked", "end"], [350, 238, "shield"]],
      ret: ["M46 316V269", [55, 279, "edits"]], home: ["M46 182V155", [55, 172, "real names back"]],
      ask: ["M116 461H161", [138, 430, "prompt", "middle"], [137, 461, "shield"]], reply: ["M164 486H119", [140, 511, "reply", "middle"], [144, 486, "loop"]],
      work: ["M196 437V385", [205, 421, "edits"], null, 1], call: ["M313 437V385", [322, 421, "calls tools"], null, 1], cloud: ["M282 585V627", [294, 611, "stand-ins only"], null, 1] } };
  var EDGE_STAGE = { copy: 3, conn: 4, ask: 5, work: 6, call: 6, cloud: 6, ret: 7, home: 7, reply: 7 };
  // What happens with Private Files / Default Engine: icon, title, note, look.
  var ROUTES = {
    local_only: ["chip", "Local only", "this computer", ""],
    tee_or_zdr: ["tee", "Private Cloud (TEE)", "enclave / ZDR", "risk"],
    frontier_masked: ["cloud", "Frontier (Masked)", "stand-ins only", ""]
  };
  var LANE_LABELS = {
    masked_mirror: "Lane 1 \u00b7 Masked Mirror",
    local_hands: "Lane 2 \u00b7 Local Hands",
    single_target_cloud: "Lane 3 \u00b7 Single-Target Cloud"
  };
  var drawnLoop = "";
  var spyStage = 1;

  function localOnly() { return ctrl.settings.lockdown === true || defaultEngine() === "local_only"; }
  function on(key) { return supports(key) && ctrl.settings[key] !== "off" && ctrl.settings[key] !== false; }

  function loopFacts(small) {
    var s = ctrl.settings, names = live.mirrors.items.map(function (m) { return String(m.project_id || ""); });
    if (!names.length && live.mirrors.state !== "ready") names = ((ctrl.mirror_status || {}).projects || []).map(function (p) { return String(p.name || p.project_id || "Folder"); });
    var max = small ? 20 : 32, waiting = live.proposals.items.length, extra = live.mirrors.items.reduce(function (n, m) { return n + extraCount(m); }, 0);
    var stale = live.mirrors.items.filter(needsSync).length, maskOn = s.mask_third_party_details !== false, route = privateFilesMode(), eng = defaultEngine();
    if (localOnly()) route = "local_only";
    return {
      small: small,
      folders: !names.length ? [live.mirrors.state === "loading" ? "loading\u2026" : "no folders yet"] : [names.length > 1 ? clip(names[0], max - 10) + ", + " + (names.length - 1) + " more" : clip(names[0], max)].concat(extra ? plural(extra, "Private File", "Private Files") : []),
      stale: stale,
      mirror: [maskOn ? "PERSON_1 · Dates plain" : "Soft details plain · Secrets blocked", "no Private Files"],
      tools: [on("sandbox_prefer_deterministic_tables"), on("sandbox_allow_exec"), on("image_policy_mode"), on("web_search_policy_mode"), on("browser_interaction_mode"), on("desktop_control_mode"), on("comms_personal_mode"), on("sandbox_action_approval")],
      route: route, engine: eng, llm: healthOf("local_chat").status, local: localOnly(), preflight: s.sandbox_preflight_approval === true,
      lane: s.execution_lane || "masked_mirror",
      agent: on("sandbox_allow_subagents") ? (small ? "+ up to " + (s.sandbox_subagent_max_parallel || 1) + " read-only subagents" : "works in your Sandbox, + up to " + (s.sandbox_subagent_max_parallel || 1) + " subagents") : (small ? "works in your Sandbox" : "works in your Sandbox"),
      extra: extra, edit: s.sandbox_allow_edits === false ? "read_only" : "ask", waiting: waiting, review: on("reconciler_review_mode"),
      words: textList(s.custom_strip_terms).length
    };
  }

  function drawLoop() {
    var host = byId("loop-svg"), width = host.clientWidth;
    if (!width && drawnLoop) return;
    var small = width > 0 && width < 460, L = !small ? WIDE : (width < 380 ? SLIM : MID), f = loopFacts(small), key = L.w + JSON.stringify(f);
    if (key === drawnLoop) { markLoop(); return; }
    drawnLoop = key;
    var focused = document.activeElement && host.contains(document.activeElement) ? document.activeElement.getAttribute("data-stage") : "";

    function rect(r, cls, rx) { return svgEl("rect", { class: cls, x: r[0], y: r[1], width: r[2], height: r[3], rx: rx || 8 }); }
    function txt(x, y, cls, text, anchor) { var a = { x: x, y: y, class: cls }; if (anchor) a["text-anchor"] = anchor; return svgEl("text", a, text); }
    function glyph(name, x, y, size, cls) { return svgEl("path", { d: ICONS[name], class: "g " + (cls || ""), transform: "translate(" + x + " " + y + ") scale(" + size / 24 + ")" }); }
    function num(n, r) { return [svgEl("circle", { class: "nb", cx: r[0] + 1, cy: r[1] + 1, r: 9.5 }), txt(r[0] + 1, r[1] + 5.2, "n", String(n), "middle")]; }
    function box(r, ico, title, lines, n) {
      return [rect(r, "bx"), glyph(ico, r[0] + 9, r[1] + 10, 15, "m"), txt(r[0] + 28, r[1] + 22, "h", title)].concat(lines.map(function (t, i) {
        return txt(r[0] + 12, r[1] + 41 + i * 16, Array.isArray(t) ? t[1] : "s", Array.isArray(t) ? t[0] : t);
      }), n ? num(n, r) : []);
    }
    function node(n, label, parts) {
      var g = svgEl("g", { class: "node", role: "button", tabindex: "0", "data-stage": n, "aria-label": "Stage " + n + ", " + STAGES[n].short + ". " + label });
      parts.forEach(function (p) { g.appendChild(p); });
      g.addEventListener("click", function (e) { e.stopPropagation(); selectStage(stage === n ? 0 : n, true); });
      g.addEventListener("keydown", function (e) {
        if (e.key !== "Enter" && e.key !== " ") return;
        e.preventDefault();
        selectStage(stage === n ? 0 : n, true);
      });
      return g;
    }

    var svg = svgEl("svg", { class: "arch", viewBox: "0 0 " + L.w + " " + L.h, role: "group", "aria-label": "Privacy Shield loop with seven stages" }), defs = svgEl("defs");
    [["loop-dim", "--muted"], ["loop-now", "--accent"]].forEach(function (m) {
      var mk = svgEl("marker", { id: m[0], viewBox: "0 0 10 10", refX: 8, refY: 5, markerWidth: 9, markerHeight: 9, markerUnits: "userSpaceOnUse", orient: "auto-start-reverse" });
      mk.appendChild(svgEl("path", { d: "M0 0L10 5L0 10z", style: "fill:var(" + m[1] + ")" }));
      defs.appendChild(mk);
    });
    svg.appendChild(defs);

    svg.appendChild(node(1, "Always Blocked, Blocked words and Entity Masker", [
      rect(L.dev, "frame", 14), glyph("shield", L.ttl[0], L.ttl[1] - 14, 18, "m"), txt(L.ttl[0] + 24, L.ttl[1], "h", "Privacy Shield \u00b7 on your device"),
      rect(L.prot, "tag", 11), glyph("lock", L.prot[0] + 7, L.prot[1] + 4, 14, "m"), txt(L.prot[0] + 26, L.prot[1] + 16, "s", "Always Blocked: " + (f.words ? "keys, " + plural(f.words, "word", "words") : "keys, IDs"))
    ].concat(num(1, L.dev))));
    svg.appendChild(node(2, "Folders: " + f.folders.join(", ") + (f.stale ? ". Sync needed" : ""), box(L.proj, "folder", "Your folders", f.folders, 2).concat(f.stale ? [txt(L.proj[0] + L.proj[2] - 11, L.proj[1] + (small ? 71 : 22), "w8", small ? "sync" : "sync needed", "end")] : [])));
    svg.appendChild(node(3, "Masked Mirror in a closed Sandbox", [
      rect(L.jail, "jail", 12), glyph("box", L.jt[0], L.jt[1] - 13, 16, "b"), txt(L.jt[0] + 21, L.jt[1], "j", "Sandbox"), txt(L.jx[0], L.jx[1], "x", small ? "\u2715 internet" : "\u2715 internet\u00a0\u00a0 \u2715 other files")
    ].concat(num(3, L.jail), box(L.mir, "mirror", "Masked Mirror", f.mirror))));
    // A small box in a stage that shows one of its choices.
    function pill(at, name, title, look, ico) {
      var mid = at[1] + at[3] / 2, g = svgEl("g", { class: look });
      [rect(at, "sp", 10), glyph(ico, at[0] + 9, mid - 8, 16, { risk: "a", shut: "r" }[look] || "m"), txt(at[0] + 32, mid - 4, "s", name), txt(at[0] + 32, mid + 13, "h", title)].forEach(function (t) { g.appendChild(t); });
      return g;
    }
    var r = ROUTES[f.route] || ROUTES.local_only;
    if (f.route === "local_only" && f.llm && f.llm !== "online" && f.llm !== "loading") r = ["chip", "Local AI offline", "blocked locally", "risk"];
    var ready = f.tools.filter(Boolean).length + " of " + f.tools.length + " on";
    svg.appendChild(node(4, ready, box(L.con, "plug", "Safe Tools", [], 4).concat(small ? [] : txt(L.con[0] + L.con[2] - 11, L.con[1] + 22, "s", ready, "end"),
      ["table", "term", "image", "find", "web", "desk", "chat", "act"].map(function (name, i) { var p = L.ico(i); return glyph(name, p[0], p[1], p[2], f.tools[i] ? "" : "o"); }),
      box(L.res, "plug", small ? "Results" : "Safe Tools results", small ? ["live data,", "masked"] : ["live data, masked the same way"]))));

    var engMeta = ROUTES[f.engine] || ROUTES.frontier_masked;
    var last = f.local ? ["Local only", "", ""] : (f.preflight ? ["pre-flight + leak", "you approve first", ""] : [engMeta[1], "leak guard on", ""]);
    svg.appendChild(node(5, "Private Files: " + r[1] + ", " + r[2] + ". Engine: " + engMeta[1], box(L.gw, "gate", "Routing & checks", small ? ["masks + leak-checks"] : [], 5).concat(small ? [] : [txt(L.gw[0] + 116, L.gw[1] + 22, "s", "masks + leak-checks every prompt")], [pill(L.rule, "Private Files", r[1], r[3], r[0]), pill(L.pill, "Default Engine", last[0], last[2], f.preflight ? "ask" : engMeta[0])])));
    svg.appendChild(node(6, "Your AI agent and execution lane", box(L.you, "user", "You", ["your agent"]).concat(f.local
      ? box(L.ag, "chip", "Local AI only", ["Runs strictly on this computer"], 6) : box(L.ag, "cloud", engMeta[1], [f.agent], 6))));
    svg.appendChild(node(7, f.waiting ? plural(f.waiting, "edit waits", "edits wait") + " for you" : "No edits wait", box(L.rec, "loop", "Review & Apply", [
      f.waiting ? [plural(f.waiting, "edit", "edits") + " waiting", "w8"] : (f.edit === "read_only" ? "read-only, no edits" : "restores real details"),
      f.review ? "local review on" : "local review off"
    ], 7)));
    svg.appendChild(txt(L.out[0], L.out[1], "s", "Outside your device"));

    Object.keys(L.e).forEach(function (k) {
      if ((k === "cloud" && f.local) || ((k === "ret" || k === "home") && f.edit === "read_only")) return;
      var e = L.e[k], t = e[1], b = e[2], g = svgEl("g", { class: "wire", "data-wire": EDGE_STAGE[k] }), line = { class: "ln", d: e[0], "marker-end": "url(#loop-dim)" };
      if (e[3]) line["marker-start"] = "url(#loop-dim)";
      g.appendChild(svgEl("path", line));
      g.appendChild(txt(t[0], t[1], "e", k === "work" && f.edit === "read_only" ? "reads" : t[2], t[3]));
      if (b) { g.appendChild(svgEl("circle", { class: "nb", cx: b[0], cy: b[1], r: 10 })); g.appendChild(glyph(b[2], b[0] - 6.5, b[1] - 6.5, 13, "w")); }
      svg.appendChild(g);
    });
    host.textContent = "";
    host.appendChild(svg);
    markLoop();
    if (focused) { var same = host.querySelector('.node[data-stage="' + focused + '"]'); if (same) same.focus({ preventScroll: true }); }
  }

  function markLoop() {
    var now = stage || spyStage;
    all("#loop-svg .node").forEach(function (g) {
      var n = Number(g.getAttribute("data-stage"));
      g.classList.toggle("now", n === now);
      g.setAttribute("aria-pressed", String(n === stage));
    });
    all("#loop-svg .wire").forEach(function (g) {
      var hot = Number(g.getAttribute("data-wire")) === now, line = g.querySelector(".ln"), ref = "url(#" + (hot ? "loop-now" : "loop-dim") + ")";
      g.classList.toggle("now", hot);
      line.setAttribute("marker-end", ref);
      if (line.hasAttribute("marker-start")) line.setAttribute("marker-start", ref);
    });
    all("#stage-nav button").forEach(function (b) {
      var n = Number(b.getAttribute("data-stage"));
      b.setAttribute("aria-pressed", String(n === stage));
      b.classList.toggle("spy", !stage && n === spyStage);
    });
  }

  function smooth() { return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"; }

  // Shows one stage, or all of them with 0, and brings it into view.
  function selectStage(n, scroll) {
    stage = n;
    all(".stage").forEach(function (s) { s.hidden = Boolean(n) && Number(s.getAttribute("data-stage")) !== n; });
    if (n) fold([n], false);
    markLoop();
    setHash(n ? "stage-" + n : "");
    if (!scroll) return;
    var top = byId("stages").getBoundingClientRect().top;
    if (top < 0 || top > window.innerHeight * 0.55) byId("stages").scrollIntoView({ block: "start", behavior: smooth() });
  }

  function spy() {
    if (stage || activeTab !== "overview") return;
    var found = 1;
    all(".stage").forEach(function (s) { if (s.getBoundingClientRect().top < window.innerHeight * 0.35) found = Number(s.getAttribute("data-stage")); });
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4) found = 7;
    if (found !== spyStage) { spyStage = found; markLoop(); }
  }

  // ---- Folded stages and the map ----
  // A folded stage still gives its status in one line. Your choice stays in this browser.

  var folded = Object.create(null);
  (function () {
    var saved = null;
    try { saved = JSON.parse(readPref("privacy-shield-folds") || "[]"); } catch (e) { /* an unreadable value means: nothing is folded */ }
    (Array.isArray(saved) ? saved : []).forEach(function (n) { if (STAGES[n] && n > 0) folded[n] = true; });
  })();

  function fold(list, shut) {
    list.forEach(function (n) { if (shut) folded[n] = true; else delete folded[n]; });
    writePref("privacy-shield-folds", JSON.stringify(Object.keys(folded).map(Number)));
    syncFolds();
  }
  function syncFolds() {
    all(".stage").forEach(function (s) {
      var n = s.getAttribute("data-stage"), shut = Boolean(folded[n]), btn = s.querySelector(".fold");
      s.classList.toggle("folded", shut);
      btn.setAttribute("aria-expanded", String(!shut));
      btn.title = shut ? "Expand" : "Fold";
    });
    byId("fold-all").textContent = Object.keys(folded).length === 7 ? "Expand all" : "Fold all";
  }
  function wireFolds() {
    all(".stage").forEach(function (s) {
      var n = Number(s.getAttribute("data-stage"));
      s.querySelector(".fold").addEventListener("click", function () { fold([n], !folded[n]); });
      // The title row of a folded stage is one large target.
      s.querySelector(".stage-head").addEventListener("click", function (e) { if (folded[n] && !e.target.closest("button, .pop")) fold([n], false); });
      flat(info(STAGES[n].short, STAGES[n].info)).forEach(function (x) { byId("stage-" + n + "-info").appendChild(x); });
    });
    byId("fold-all").addEventListener("click", function () { fold([1, 2, 3, 4, 5, 6, 7], Object.keys(folded).length < 7); });
    byId("map-btn").addEventListener("click", function () { writePref("privacy-shield-map", mapShown() ? "off" : "on"); syncMap(); });
    syncFolds();
    syncMap();
  }
  // On a phone the map starts closed, because the settings come first there.
  function mapShown() { var saved = readPref("privacy-shield-map"); return saved === "on" || saved === "off" ? saved === "on" : !narrow(); }
  function syncMap() {
    var shown = mapShown(), btn = byId("map-btn");
    byId("workbench").classList.toggle("no-map", !shown);
    btn.setAttribute("aria-pressed", String(shown));
    btn.setAttribute("aria-label", shown ? "Hide the map" : "Show the map");
    btn.title = shown ? "Hide the map" : "Show the map";
    drawLoop();
  }

  // The status of each stage in one line. Amber words need your attention.
  function renderSummaries() {
    var s = ctrl.settings, f = loopFacts(false), names = live.mirrors.items.length, need = engineStatus("desktop")[1] === "ask" && on("desktop_control_mode");
    var route = ROUTES[f.route] || ROUTES.local_only, eng = ROUTES[f.engine] || ROUTES.frontier_masked;
    function ask(text) { return el("span", { class: "is-ask", text: text }); }
    [
      [s.mask_third_party_details !== false ? "Masking on (Dates & Amounts plain)" : ask("Third-party details plain"), plural(f.words, "blocked entry", "blocked entries")],
      [plural(names, "folder", "folders"), f.stale ? ask(f.stale + " needs a sync") : (names ? "in sync" : ""), plural(f.extra, "Private File", "Private Files")],
      ["Edits: " + (f.edit === "read_only" ? "Read-only" : "Ask"), s.sandbox_allow_exec ? "code runs in the Sandbox" : "no code runs"],
      [f.tools.filter(Boolean).length + " of " + f.tools.length + " on", s.schema_exec_alias_columns !== false ? "column aliases on" : "column aliases off"],
      ["Default: " + eng[1], "Private Files: " + route[1], "leak guard on"],
      [LANE_LABELS[f.lane] || "Lane 1 \u00b7 Masked Mirror", need ? ask("desktop needs permission") : (on("sandbox_allow_subagents") ? "subagents on" : "subagents off")],
      [f.waiting ? ask(plural(f.waiting, "edit", "edits") + " waiting") : "0 edits waiting", f.review ? "local review on" : ask("Not AI-reviewed")]
    ].forEach(function (parts, i) {
      fill(byId("stage-" + (i + 1) + "-sum"), flat(parts).map(function (p, n) { return [n ? " \u00b7 " : "", p]; }));
    });
  }

  function renderStatus() {
    var a = state.analytics || {}, series = (a.daily_series || []).filter(function (d) { return d.day !== "unknown"; });
    var today = state.is_demo && series.length ? series[series.length - 1].day : new Date().toISOString().slice(0, 10);
    var hidden = series.reduce(function (n, d) { return d.day === today ? n + d.items_protected : n; }, 0);
    var leaks = (a.recent_events || []).filter(function (ev) { return !ev.leak_guard_passed && ev.bytes_outbound > 0; }).length;
    function item(name, text, cls) { return el("span", { class: cls }, [el("span", { class: "dot" }), el("span", { text: name + ": " + text })]); }
    var chat = healthOf("local_chat");
    fill(byId("status-strip"), [
      item("Local LLM", chat.text.split(",")[0].toLowerCase(), chat.cls), item("Hidden today", fmtNum(hidden), hidden ? "is-good" : "is-idle"),
      item("Leaks", fmtNum(leaks), leaks ? "is-warn" : "is-good")
    ]);
  }

  // ---- To do ----
  // One quiet strip above the tabs. It holds only things that wait for you, and it goes away when nothing waits.

  // Advice from the gateway may only change its own small setting. It can never switch a protection level or replace a list you made.
  var UNSAFE_TIP_KEYS = ["lockdown", "default_engine", "private_files_mode", "execution_lane", "posture", "default_preset", "preset", "preferred_privacy_option", "custom_strip_terms", "mirror_strict_allowlist", "mirror_strict_additions", "extra_system_prompt", "browser_allowed_domains", "desktop_allowed_apps"];

  function hiddenTips() { try { return JSON.parse(readPref("privacy-shield-tips") || "{}") || {}; } catch (e) { return {}; } }

  function safePatch(patch) {
    var keys = Object.keys(patch || {});
    if (!keys.length || keys.some(function (k) { return UNSAFE_TIP_KEYS.indexOf(k) !== -1 || !supports(k); })) return null;
    return clone(patch);
  }

  // The gateway also sends notes with nothing to do, and notes that this strip already gives itself.
  var NOT_A_TIP = /^(?:tighten_strict_pruning|leak_guard_stopped|review_leak_blocks|check_local_chat|strict_route_zdr|all_checks|open_live)/;
  var NOT_A_TIP_TITLE = /^\s*(?:raise strict pruning|leak guard stopped)/i;
  // Plain words for the advice that the gateway is known to send: title, now, with this change, button.
  var TIP_WORDS = {
    re_enable_direct_pii_masking: ["Names or contact details are not masked", "Some of these leave this computer as real values.", "The AI sees stand-ins, and you still get the real values back.", "Turn on masking"],
    enable_local_review_checker: ["No local check on AI edits", "No model checks AI edits before they reach your files.", "A model on this computer checks risky and large edits locally (Stays on this Mac).", "Turn on Auto review"],
    add_custom_strip_terms: ["No blocked words yet", "Your list of Blocked words is empty, so special names can be missed.", "These words never leave this computer.", "Add words"],
    shadow_unrestored_tokens: ["Some answers still show a stand-in", "A few stand-ins did not change back to the real value.", "Real values come back in each answer.", "Use labels"]
  };
  function firstSentence(text) { return (/^.*?[.!?](?=\s|$)/.exec(text) || [text])[0]; }

  // Advice in plain words: what happens now, and what gets better.
  function adviceOf(rec) {
    var known = has(TIP_WORDS, rec.id) ? TIP_WORDS[rec.id] : null, rawNow = plain(firstOf(rec, ["now", "current", "detail"]) || "").trim();
    var split = /^(?:Now:\s*)?([\s\S]*?)\s*(?:->|\u2192)\s*With this upgrade:\s*([\s\S]*)$/i.exec(rawNow);
    return {
      title: known ? known[0] : plain(rec.title || "Suggestion").replace(/\(s\)/g, /^1\b/.test(rec.title) ? "" : "s"),
      now: known ? known[1] : (split ? split[1] : firstSentence(rawNow)).replace(/^\s*Now:\s*/i, "").trim(),
      then: known ? known[2] : plain(firstOf(rec, ["upgrade", "with_upgrade"]) || (split && split[2].trim()) || rec.impact || "").replace(/^\s*(?:(?:->|\u2192)\s*)?With this upgrade:\s*/i, "").trim(),
      label: known ? known[3] : plain(rec.action_label || "Apply")
    };
  }
  function openAdvice(rec) {
    var tip = adviceOf(rec);
    openDialog({ id: "advice", title: tip.title, icon: "bolt", width: 520, build: function (win) {
      win.body.appendChild(el("dl", { class: "dl" }, [["Now", tip.now], ["With this change", tip.then]].filter(function (r) { return r[1]; }).map(function (r) { return [el("dt", { text: r[0] }), el("dd", { text: r[1] })]; })));
      win.foot.appendChild(button("Not now", "btn-quiet", function () { hideTip("rec:" + rec.id, tip.title); win.close(); }));
      win.foot.appendChild(button(tip.label, "btn-primary", function () { win.close(); save(safePatch(rec.patch), { message: tip.title }); }));
    } });
  }
  function hideTip(id, sig) {
    var d = hiddenTips();
    d[id] = sig;
    writePref("privacy-shield-tips", JSON.stringify(d));
    renderTodo();
  }

  // An edit is safe to apply from here when it only changes normal files: no conflict, no deleted file, no program.
  // You must also be able to see each change in full. A longer text is cut at 16 KB, so that edit goes to Review & Apply.
  function safeEdit(p) {
    var files = Array.isArray(p && p.files) ? p.files : [];
    var rv = proposalReviewState(p);
    if (rv.flagged || rv.notAiReviewed) return false;
    return files.length > 0 && files.every(function (f) {
      if (!f || typeof f !== "object") return false;
      var text = String(f.unified_diff || "");
      return text.length > 0 && text.length < 16384 && !f.has_conflict && (f.action === "modified" || f.action === "added") && typeof f.file_mode === "number" && isFinite(f.file_mode) && (f.file_mode & 73) === 0;
    });
  }

  // Shows the changes of the safe edits, and applies them from there. It can never force an edit.
  function openSafeEdits() {
    openDialog({ id: "safe-edits", title: "Safe edits from your AI", icon: "loop", width: 720, build: function (win) {
      var list = el("div", { class: "edits" }), seen = Object.create(null);
      win.body.appendChild(el("p", { class: "muted", text: "Your real files change only after you select Apply. The normal checks still run first." }));
      win.body.appendChild(list);
      win.foot.appendChild(button("Open Review & Apply", "btn-quiet", function () { win.close(); goTo(7, "pending-title"); }));
      win.foot.appendChild(doneButton(win));
      syncers.push(function () {
        var safeNow = live.proposals.items.filter(safeEdit);
        safeNow.forEach(function (p) { seen[String(p.proposal_id || "")] = true; });
        var items = live.proposals.items.filter(function (p) {
          var id = String((p && p.proposal_id) || "");
          return safeEdit(p) || Boolean(seen[id] && editUi[id] && editUi[id].result);
        });
        fillKeep(list, items.length ? items.map(function (p) {
          var id = String(p.proposal_id || ""), ui = editState(id), files = p.files, busy = Boolean(ui.busy), stillSafe = safeEdit(p);
          return el("article", { class: "edit", "data-safe-edit": id }, [
            el("div", { class: "edit-head" }, [
              el("h4", { text: textList(p.project_ids).join(", ") || String(p.project_id || "Folder") }), el("span", { text: plural(files.length, "file", "files") }), lineCounts(files),
              el("div", { class: "edit-a" }, stillSafe
                ? el("button", { type: "button", class: "btn-primary", "data-k": "safe:" + id, "data-action": "apply-safe", "aria-disabled": String(busy), text: busy ? "Checking and applying\u2026" : "Apply", onclick: function () { decideEdit(id, "apply", false); } })
                : button("Review in Stage 7", "btn", function () { win.close(); goTo(7, "pending-title"); }))
            ]),
            files.map(function (f) { return el("div", null, [el("p", { class: "strict-path small", text: String(f.relpath || "") }), diffBox(f)]); }),
            ui.result ? resultBox(id, Object.assign({}, ui.result, { canForce: false })) : null
          ]);
        }) : emptyBox("Done. No safe edits wait."));
      });
    } });
  }

  // Each item says what waits, and has one action.
  function computeTodo() {
    var out = [], s = ctrl.settings, edits = live.proposals.items, safe = edits.filter(safeEdit).length, rest = edits.length - safe;
    function add(id, text, label, run, hide) { out.push({ id: id, text: text, label: label, run: run, hide: hide }); }
    if (safe) add("safe-edits", plural(safe, "safe edit", "safe edits") + " waiting", "Preview", openSafeEdits);
    if (rest) add("edits", plural(rest, "edit needs", "edits need") + " your review", "Review", function () { goTo(7, "pending-title"); });

    var stale = live.mirrors.items.filter(needsSync).map(function (m) { return m.project_id; }), syncing = stale.some(function (id) { return (folderUi[id] || {}).busy; });
    if (stale.length) add("sync", stale.length === 1 ? clip(stale[0], 28) + " needs a sync" : plural(stale.length, "folder", "folders") + " need a sync", syncing ? "Syncing\u2026" : "Sync now", function () { syncFolders(stale.length === 1 ? stale[0] : ""); });

    var llm = healthOf("local_chat").status, locked = ctrl.settings.lockdown === true;
    if (llm === "offline" || llm === "blocked" || llm === "degraded") add("llm", llm === "degraded" ? "Local AI: model not loaded" : "Local AI is offline", "Fix", function () { openEngine("chat"); });
    if (teeActive() && teeTrustLevel(s.tee_provider, s.openweight_zdr_model) === "policy_zdr") add("tee", "OpenRouter model has no :tee suffix (Policy ZDR only)", "Check", function () { openEngine("tee"); });
    if (!locked && on("desktop_control_mode") && engineStatus("desktop")[1] === "ask") add("desktop", "Desktop Control needs permission", "Set up", openDesktopSetup);
    if (!locked && on("browser_interaction_mode") && engineStatus("browse")[1] === "ask") add("browser", "Private Web Browser needs a driver", "Set up", function () { openEngine("browse"); });
    if (!locked && on("web_search_policy_mode") && s.web_search_backend === "searxng" && !s.searxng_url) add("search", "Web Search has no address", "Set up", function () { openEngine("search"); });

    // Advice shows only when it is important and one click can do it.
    var dismissed = hiddenTips();
    (ctrl.recommendations || []).forEach(function (rec) {
      if (!rec || (rec.severity !== "high" && rec.severity !== "medium") || NOT_A_TIP.test(String(rec.id || "")) || NOT_A_TIP_TITLE.test(String(rec.title || "")) || !safePatch(rec.patch)) return;
      var id = "rec:" + rec.id, title = adviceOf(rec).title;
      if (dismissed[id] !== title) add(id, title, "Show", function () { openAdvice(rec); }, title);
    });
    return out;
  }

  function renderTodo() {
    var items = computeTodo(), box = byId("todo");
    box.hidden = !items.length;
    fillKeep(box, items.length ? [icon("bolt"), el("h2", { text: "To do" })].concat(items.map(function (t) {
      return el("div", { class: "todo-item", "data-todo": t.id }, [
        el("button", { type: "button", class: "todo-go", "data-k": "todo:" + t.id, onclick: t.run }, [el("span", { class: "dot is-ask" }), el("span", { text: t.text }), el("em", { text: t.label })]),
        t.hide ? el("button", { type: "button", class: "todo-x", "data-k": "hide:" + t.id, "aria-label": "Hide: " + t.text, text: "\u00d7", onclick: function () { hideTip(t.id, t.hide); } }) : null
      ]);
    })) : []);
  }

  // ---- Protection level in the top bar ----

  function syncLevel() {
    var chip = byId("level-chip"), locked = ctrl.settings.lockdown === true, eng = defaultEngine();
    var meta = locked
      ? ["lockdown", "lock", "Lockdown", "Lockdown is on. All work stays strictly on this computer."]
      : ({
        local_only: ["local_only", "chip", "Local AI", "Default Engine: Local AI (this computer only)."],
        tee_or_zdr: ["tee_or_zdr", "tee", "Private Cloud (TEE)", "Default Engine: Private Cloud AI (TEE)."],
        frontier_masked: ["frontier_masked", "shield", "Frontier (Masked)", "Default Engine: Frontier AI (Masked)."]
      }[eng] || ["frontier_masked", "shield", "Frontier (Masked)", "Default Engine: Frontier AI (Masked)."]);
    chip.setAttribute("data-level", meta[0]);
    fill(chip, [icon(meta[1]), meta[2], icon("right", "ch")]);
    chip.setAttribute("aria-label", "Mode: " + meta[2] + ". Open Safety & Lockdown");
    chip.title = meta[3];
  }

  // ---- Activity: threads ----

  var ACTIVITY_ROUTE = "/activity?limit=50";
  var SAME_THREAD_MS = 10 * 60 * 1000;
  var activity = { state: liveWritable ? "loading" : "embedded", threads: null, busy: false };
  var threadFilter = "all";
  var threadSearch = "";
  var selectedThread = "";
  var threadLimit = 30;
  var PRODUCT_WORDS = {
    sandbox: "Notes, code and files", connector: "Messages, web and apps", ops: "Background work", vault_airlock: "Notes", airlock_proxy: "Questions from your AI agent", private_connector: "Private messages",
    private_ops: "Background work", schema_sql: "Local Math", safe_tool: "Safe Tools"
  };

  // Newer gateways group the log themselves. Older ones answer "not found", and the page then groups its own copy.
  function loadActivity() {
    if (!liveWritable || activity.busy || activity.state === "embedded") return Promise.resolve();
    activity.busy = true;
    return request(controlApiBase + ACTIVITY_ROUTE).then(function (data) {
      activity.busy = false;
      activity.state = Array.isArray(data.threads) ? "ready" : "embedded";
      activity.threads = Array.isArray(data.threads) ? data.threads : null;
      activity.events = (data.analytics || {}).recent_events || [];
      if (data.analytics) state.analytics = mergeAnalytics(data.analytics);
      if (Array.isArray(data.shield_events)) state.shield_events = data.shield_events;
      renderActivity();
    }, function (err) {
      activity.busy = false;
      // Not found, or only for the gateway's own computer: the embedded copy always works.
      activity.state = err.status === 404 || err.status === 403 ? "embedded" : (activity.threads ? "ready" : "retry");
      renderActivity();
    });
  }

  // The activity answer has all totals, but only the newest requests. Older ones stay from the last full load.
  function mergeAnalytics(next) {
    var seen = Object.create(null);
    function key(ev) { return [ev.trace_id, ev.timestamp, ev.status].join("|"); }
    (next.recent_events || []).forEach(function (ev) { seen[key(ev)] = true; });
    return Object.assign({}, next, { recent_events: (next.recent_events || []).concat(((state.analytics || {}).recent_events || []).filter(function (ev) { return !seen[key(ev)]; })).slice(0, 1000) });
  }

  function countItems(items, action) {
    return items.reduce(function (out, it) { if ((it.action === "stripped") === (action === "stripped")) out[it.label] = (out[it.label] || 0) + 1; return out; }, {});
  }
  function hiddenList(raw) {
    return (Array.isArray(raw) ? raw : []).filter(function (it) { return it && typeof it === "object"; }).map(function (it) {
      return { label: String(it.label || ""), original: typeof it.original === "string" ? it.original : "", placeholder: String(it.placeholder || ""), action: it.action === "stripped" ? "stripped" : "masked" };
    });
  }
  function firstOf(obj, keys) { for (var i = 0; i < keys.length; i += 1) if (obj[keys[i]] !== undefined && obj[keys[i]] !== null && obj[keys[i]] !== "") return obj[keys[i]]; }

  var TOOL_DECISION_WORDS = Object.assign(Object.create(null), {
    restored: "restored",
    no_placeholders: "no placeholders",
    kept_masked_network_guard: "kept masked (network guard)",
    kept_masked_shell_evasion_guard: "kept masked (shell guard)",
    kept_masked_unsafe_shell_context: "kept masked (unsafe shell)",
    kept_masked_unknown_tool: "kept masked (unknown tool)",
    kept_masked_mcp_provenance: "kept masked (MCP provenance)",
    kept_masked_invalid_json: "kept masked (invalid JSON)",
    kept_masked_truncated_stream: "kept masked (truncated)"
  });
  function normalizeToolDecisions(raw) {
    return (Array.isArray(raw) ? raw : []).filter(function (d) { return d && typeof d === "object" && d.tool_name; }).slice(0, 64).map(function (d) {
      return {
        tool_name: String(d.tool_name || ""),
        decision: String(d.decision || "unknown"),
        sink_policy: d.sink_policy === "full" ? "full" : "none",
        restored_count: Math.max(0, Number(d.restored_count) || 0),
        blocked_count: Math.max(0, Number(d.blocked_count) || 0)
      };
    });
  }
  function toolDecisionLabel(code) {
    var k = String(code || "unknown");
    return has(TOOL_DECISION_WORDS, k) ? TOOL_DECISION_WORDS[k] : k.replace(/_/g, " ");
  }
  function toolRestoreSummary(obj) {
    var total = Math.max(0, Number(obj.toolCallsTotal !== undefined ? obj.toolCallsTotal : obj.tool_calls_total) || 0);
    var restored = Math.max(0, Number(obj.toolCallsRestored !== undefined ? obj.toolCallsRestored : obj.tool_calls_restored) || 0);
    var kept = Math.max(0, Number(obj.toolCallsKeptMasked !== undefined ? obj.toolCallsKeptMasked : obj.tool_calls_kept_masked) || 0);
    if (!total && !restored && !kept) return "";
    var parts = [];
    if (restored) parts.push(plural(restored, "tool call", "tool calls") + " restored");
    if (kept) parts.push((restored ? fmtNum(kept) : plural(kept, "tool call", "tool calls")) + " kept masked");
    if (!parts.length && total) parts.push(plural(total, "tool call", "tool calls"));
    return parts.join(" \u00b7 ");
  }
  function localImageSummary(count) {
    var n = Math.max(0, Number(count) || 0);
    return n > 0 ? plural(n, "local image OCR", "local images OCR") : "";
  }
  function toolDecisionTags(decisions) {
    return normalizeToolDecisions(decisions).map(function (d) {
      var cls = d.decision.indexOf("kept_masked_") === 0 ? "perm" : (d.decision === "restored" ? "rev" : "");
      return el("span", { class: "etag" + (cls ? " " + cls : ""), "data-tool-decision": d.decision, text: d.tool_name + ": " + toolDecisionLabel(d.decision) });
    });
  }

  // One request in one shape, from the audit log, the local shield log, or the gateway's own threads.
  function normalizeTurn(ev, facts) {
    var hidden = hiddenList(ev.hidden_items), perm = firstOf(ev, ["permanently_removed", "permanently_removed_counts"]), rev = firstOf(ev, ["reversibly_masked", "reversibly_masked_counts"]), more = facts[ev.trace_id] || {};
    if (!perm || typeof perm !== "object") perm = countItems(hidden, "stripped");
    if (!rev || typeof rev !== "object") rev = countItems(hidden, "masked");
    var bytes = Number(firstOf(ev, ["bytes_outbound", "bytes"]) || 0), latency = firstOf(ev, ["latency_ms"]);
    if (latency === undefined) latency = more.latency_ms;
    var tDecs = normalizeToolDecisions(Array.isArray(ev.tool_decisions) && ev.tool_decisions.length ? ev.tool_decisions : more.tool_decisions);
    var tTotal = Math.max(Number(firstOf(ev, ["tool_calls_total"]) || more.tool_calls_total || 0), tDecs.length);
    var tRestored = Number(firstOf(ev, ["tool_calls_restored"]) || more.tool_calls_restored || 0);
    var tKept = Number(firstOf(ev, ["tool_calls_kept_masked"]) || more.tool_calls_kept_masked || 0);
    if (!tRestored && !tKept && tDecs.length) {
      tRestored = tDecs.filter(function (d) { return d.restored_count > 0; }).length;
      tKept = tDecs.filter(function (d) { return d.decision.indexOf("kept_masked_") === 0; }).length;
    }
    var imgLocal = Number(firstOf(ev, ["images_processed_local"]) || more.images_processed_local || 0);
    return {
      trace: String(firstOf(ev, ["trace_id", "event_id"]) || ""), time: String(firstOf(ev, ["timestamp", "created_at"]) || ""), model: String(firstOf(ev, ["model", "selected_model"]) || more.selected_model || ""),
      verdict: String(ev.verdict || (bytes ? "airlock_cloud" : "kept_local")), bytes: bytes, latency: latency, product: String(ev.product || ""), summary: plain(ev.summary || ev.kept_local_summary || ev.status),
      items: Math.max(Number(ev.items_protected || 0), sum(perm) + sum(rev)), rows: Number(firstOf(ev, ["table_rows_kept_local"]) || more.table_rows_kept_local || 0), messages: Number(firstOf(ev, ["private_messages_filtered"]) || more.private_messages_filtered || 0),
      toolCallsTotal: tTotal, toolCallsRestored: tRestored, toolCallsKeptMasked: tKept, imagesLocal: imgLocal, toolDecisions: tDecs,
      level: [ev.sensitivity, more.sensitivity].filter(function (v) { return has(LEVEL_WORDS, v); })[0] || "", gate: String(ev.gate_action || more.gate_action || ""),
      question: String(ev.question || ""), code: String(ev.error_code || more.error_code || ""), leakOk: ev.leak_guard_passed !== false, perm: perm, rev: rev, hidden: hidden, tool: String(ev.tool_name || ""), calls: ev.tool_name ? [ev] : (Array.isArray(ev.tool_calls) ? ev.tool_calls : []), group: String(firstOf(ev, ["thread_key", "thread_id", "session_id"]) || "")
    };
  }

  // Safe Tool calls hold counts and a fixed sentence only. Equal calls become one row.
  function callList(raw) {
    var rows = [], seen = Object.create(null);
    (Array.isArray(raw) ? raw : []).slice(0, 50).forEach(function (c) {
      var name = c && typeof c === "object" ? String(c.tool_name || "") : "";
      if (!name) return;
      var row = { name: name, kept: plain(c.kept_local_summary), blocked: c.blocked === true || c.status === "blocked", failed: c.status === "error", bytes: c.bytes_outbound === undefined || c.bytes_outbound === null ? null : Math.max(0, Number(c.bytes_outbound) || 0), model: String(c.model_used || ""), counts: Object.create(null), times: 1 };
      Object.keys(c.hidden_counts && typeof c.hidden_counts === "object" ? c.hidden_counts : {}).forEach(function (k) { row.counts[k] = Math.max(0, Number(c.hidden_counts[k]) || 0); });
      var key = [name, row.kept, row.blocked, row.failed, row.model, row.bytes === null].join("|"), same = seen[key];
      if (!same) { seen[key] = row; rows.push(row); return; }
      same.times += 1;
      if (row.bytes !== null) same.bytes += row.bytes;
      Object.keys(row.counts).forEach(function (k) { same.counts[k] = (same.counts[k] || 0) + row.counts[k]; });
    });
    return rows;
  }

  function threadFrom(turns, given) {
    given = given || {};
    var rawCalls = Array.isArray(given.tool_calls) && given.tool_calls.length ? given.tool_calls : turns.reduce(function (list, t) { return list.concat(t.calls); }, []);
    var calls = callList(rawCalls), requests = turns.filter(function (t) { return !t.tool; });
    // A tool call is shown in its own list, so it is a turn only when the thread holds nothing else.
    if (requests.length) turns = requests;
    turns.sort(function (a, b) { return a.time < b.time ? -1 : (a.time > b.time ? 1 : 0); });
    var last = turns[turns.length - 1] || {}, perm = {}, rev = {}, models = [], leakOk = true, bytes = 0, items = 0, rows = 0, messages = 0, toolCallsTotal = 0, toolCallsRestored = 0, toolCallsKeptMasked = 0, imagesLocal = 0, toolDecisions = [];
    turns.forEach(function (t) {
      Object.keys(t.perm).forEach(function (k) { perm[k] = (perm[k] || 0) + Number(t.perm[k] || 0); });
      Object.keys(t.rev).forEach(function (k) { rev[k] = (rev[k] || 0) + Number(t.rev[k] || 0); });
      if (t.model && models.indexOf(t.model) === -1) models.push(t.model);
      if (!t.leakOk) leakOk = false;
      bytes += t.bytes;
      items += t.items;
      rows += t.rows;
      messages += t.messages;
      toolCallsTotal += t.toolCallsTotal || 0;
      toolCallsRestored += t.toolCallsRestored || 0;
      toolCallsKeptMasked += t.toolCallsKeptMasked || 0;
      imagesLocal += t.imagesLocal || 0;
      if (Array.isArray(t.toolDecisions) && t.toolDecisions.length) toolDecisions = toolDecisions.concat(t.toolDecisions);
    });
    if (Array.isArray(given.tool_decisions) && given.tool_decisions.length) toolDecisions = normalizeToolDecisions(given.tool_decisions);
    toolCallsTotal = Math.max(Number(given.tool_calls_total || 0), toolCallsTotal, toolDecisions.length);
    toolCallsRestored = Math.max(Number(given.tool_calls_restored || 0), toolCallsRestored);
    toolCallsKeptMasked = Math.max(Number(given.tool_calls_kept_masked || 0), toolCallsKeptMasked);
    imagesLocal = Math.max(Number(given.images_processed_local || 0), imagesLocal);
    bytes = Math.max(Number(firstOf(given, ["total_bytes_outbound"]) || bytes), calls.reduce(function (n, c) { return n + (c.bytes || 0); }, 0));
    perm = firstOf(given, ["permanently_removed", "permanently_removed_counts"]) || perm;
    rev = firstOf(given, ["reversibly_masked", "reversibly_masked_counts"]) || rev;
    var prod = last.product || textList(given.products)[0] || "";
    var sens = textList(given.sensitivities).map(function (v) { return v.toLowerCase(); });
    var level = ["strict", "high", "medium", "low"].filter(function (l) { return sens.indexOf(l) !== -1; })[0] || (has(LEVEL_WORDS, given.sensitivity) ? given.sensitivity : "");
    // The local log knows your question. The audit log has only a fixed sentence, so those threads get a short name instead.
    var asked = turns.filter(function (t) { return t.question; }).pop(), title = plain(firstOf(given, ["label", "title"]));
    if (asked) title = asked.question;
    else if (!title || turns.some(function (t) { return t.summary === title; })) {
      title = product(prod) + (last.code ? ": " + last.code.replace(/_/g, " ") : (last.model ? " with " + last.model : ""));
    }
    return {
      key: String(firstOf(given, ["thread_key", "thread_id"]) || (turns[0] || {}).group || (turns[0] || {}).trace || "thread"),
      label: title,
      start: String(given.started_at || (turns[0] || {}).time || ""), last: String(given.last_at || last.time || ""), count: Number(firstOf(given, ["request_count", "turn_count"]) || turns.length),
      bytes: bytes, calls: calls, perm: perm, rev: rev, items: Number(given.total_items_protected || 0) || Math.max(items, sum(perm) + sum(rev)),
      rows: Number(given.table_rows_kept_local || 0) || rows, messages: Number(given.private_messages_filtered || 0) || messages, level: level,
      toolCallsTotal: toolCallsTotal, toolCallsRestored: toolCallsRestored, toolCallsKeptMasked: toolCallsKeptMasked, imagesLocal: imagesLocal, toolDecisions: toolDecisions,
      models: textList(given.models).length ? textList(given.models) : models, product: prod, leakOk: given.leak_guard_passed === undefined ? leakOk : given.leak_guard_passed !== false, turns: turns
    };
  }

  function buildThreads() {
    var audit = ((state.analytics || {}).recent_events || []), facts = Object.create(null), questions = Object.create(null), out = [];
    audit.concat(activity.events || []).forEach(function (ev) { facts[ev.trace_id] = ev; });
    (state.shield_events || []).forEach(function (ev) { questions[ev.event_id] = ev.summary; });
    function turn(ev) { return normalizeTurn(Object.assign({}, ev, { question: questions[ev.trace_id || ev.event_id] }), facts); }
    if (activity.threads) {
      out = activity.threads.filter(function (t) { return t && typeof t === "object"; }).map(function (t) {
        return threadFrom((firstOf(t, ["events", "turns", "queries"]) || []).map(turn), t);
      });
    } else {
      var shield = Object.create(null), used = Object.create(null), groups = [], byKey = Object.create(null);
      (state.shield_events || []).forEach(function (ev) { shield[ev.event_id] = ev; });
      var turns = audit.map(function (ev) {
        var match = shield[ev.trace_id];
        if (match) used[ev.trace_id] = true;
        return turn(match ? Object.assign({}, ev, {
          hidden_items: match.hidden_items,
          tool_decisions: Array.isArray(ev.tool_decisions) && ev.tool_decisions.length ? ev.tool_decisions : match.tool_decisions,
          images_processed_local: Math.max(Number(ev.images_processed_local || 0), Number(match.images_processed_local || 0))
        }) : ev);
      }).concat((state.shield_events || []).filter(function (ev) { return !used[ev.event_id]; }).map(turn));
      turns.sort(function (a, b) { return a.time < b.time ? -1 : (a.time > b.time ? 1 : 0); });
      turns.forEach(function (t) {
        var key = t.group || "", at = new Date(t.time).getTime(), group = key ? byKey[key] : null;
        if (!key) group = groups.filter(function (g) { return !g.key && g.product === t.product && at - g.at <= SAME_THREAD_MS; }).pop();
        if (!group) { group = { key: key, product: t.product, turns: [] }; groups.push(group); if (key) byKey[key] = group; }
        group.at = at;
        group.turns.push(t);
      });
      out = groups.map(function (g) { return threadFrom(g.turns); });
    }
    return out.sort(function (a, b) { return a.last < b.last ? 1 : (a.last > b.last ? -1 : 0); });
  }

  function threadRoute(t) {
    if (t.turns.length && t.turns.every(function (x) { return x.verdict === "blocked"; })) return "blocked";
    if (t.bytes) return t.turns.length && t.turns.every(function (x) { return x.verdict === "schema_sql" || !x.bytes; }) ? "schema_sql" : "airlock_cloud";
    return "kept_local";
  }
  function threadMatches(t) {
    if (threadFilter === "hidden" && !t.items) return false;
    if (threadFilter === "sent" && !t.bytes) return false;
    if (threadFilter === "local" && t.bytes) return false;
    if (threadFilter === "stopped" && !t.turns.some(function (x) { return x.verdict === "blocked" || !x.leakOk; }) && !t.calls.some(function (c) { return c.blocked; })) return false;
    if (!threadSearch) return true;
    return [t.label, t.key, t.models.join(" "), t.calls.map(function (c) { return c.name + " " + c.kept; }).join(" "), (t.toolDecisions || []).map(function (d) { return d.tool_name + " " + d.decision; }).join(" "), PRODUCT_WORDS[t.product] || t.product, Object.keys(t.perm).concat(Object.keys(t.rev)).map(function (k) { return k + " " + words(k); }).join(" "),
      t.turns.map(function (x) { return x.summary + " " + x.trace + " " + x.hidden.map(function (h) { return h.placeholder; }).join(" "); }).join(" ")
    ].join(" ").toLowerCase().indexOf(threadSearch.toLowerCase()) !== -1;
  }

  function verdictBadge(v) { var m = (has(VERDICT_META, v) && VERDICT_META[v]) || VERDICT_META.kept_local; return el("span", { class: "badge " + m.cls, text: m.label }); }
  function routeBadge(v) { var m = (has(VERDICT_META, v) && VERDICT_META[v]) || VERDICT_META.kept_local; return el("span", { class: "badge " + m.cls, text: (has(ROUTE_WORDS, v) && ROUTE_WORDS[v]) || m.label }); }
  function leakBadge(t) {
    return t.leakOk ? el("span", { class: "is-good", text: "\u2713 leak check" })
      : el("span", { class: "is-warn", text: t.bytes ? "leak check failed" : "leak stopped" });
  }
  function countTags(map, cls) {
    return Object.keys(map).filter(function (k) { return Number(map[k]) > 0; }).map(function (k) { return el("span", { class: "etag " + cls, title: k, text: words(k) + " " + fmtNum(map[k]) }); });
  }

  var HARD_FLOOR_LABELS = Object.assign(Object.create(null), {
    SECRET: "API Key", IBAN: "IBAN", NATIONAL_ID: "ID number", CARD: "Card", LOCAL_PATH: "Local path",
    API_KEY: "API Key", PASSWORD: "Password", TOKEN: "Token", SSN: "ID number", BSN: "ID number", CREDIT_CARD: "Card", AUTH: "Sign-in token"
  });
  function safeFingerprintDisplay(raw) {
    var s = String(raw || "").trim();
    if (!s) return "\u2022\u2022\u2022\u2022";
    // Already masked (from Stream A telemetry / proxy defense-in-depth).
    if (s.indexOf("...") !== -1 || s.indexOf("\u2022\u2022") !== -1) return s;
    if (s.length <= 6) return "\u2022\u2022\u2022\u2022";
    return s.slice(0, 3) + "\u2022\u2022\u2022\u2022" + s.slice(-4);
  }
  function swapRow(it) {
    var lbl = String(it.label || "").toUpperCase(), stripped = it.action === "stripped", hardFloor = has(HARD_FLOOR_LABELS, lbl);
    // Hard-floor secrets ALWAYS render as safe masked fingerprints — never raw secrets even when Reveal is on.
    if (hardFloor || stripped) {
      var fp = it.original ? safeFingerprintDisplay(it.original) : null;
      var kind = hardFloor ? HARD_FLOOR_LABELS[lbl] : words(it.label);
      return el("li", { class: "swap", "data-hard-floor": hardFloor ? "1" : null }, [
        el("span", { class: "swap-kind", text: kind }),
        fp ? el("span", { class: "swap-fp", text: fp }) : null,
        el("span", { class: "swap-placeholder stripped", text: "blocked" })
      ]);
    }
    var original;
    // While hidden, the real text is not in the page at all, so it cannot be copied or guessed from its length.
    if (!it.original) original = null;
    else if (revealed) original = el("span", { class: "swap-original", text: it.original });
    else original = el("span", { class: "swap-original blurred", "aria-label": "Hidden value", text: "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" });
    return el("li", { class: "swap" }, [
      el("span", { class: "swap-kind", text: words(it.label) }), original, original ? el("span", { class: "swap-arrow", "aria-label": "became", text: "\u2192" }) : null,
      el("span", { class: "swap-placeholder", text: it.placeholder || "masked" })
    ]);
  }
  function uniqueItems(t, action) {
    var seen = Object.create(null), out = [];
    t.turns.forEach(function (x) {
      x.hidden.forEach(function (it) {
        var key = it.label + "|" + it.placeholder + "|" + it.original;
        if (it.action !== action || seen[key]) return;
        seen[key] = true;
        out.push(it);
      });
    });
    return out;
  }

  // ---- What stayed on this computer ----

  var TOOL_SOURCES = {
    search_comms: "Personal & work messages", search_threads: "Earlier AI conversations", read_image: "Images & Screenshots", web_search: "Web Search", web_fetch: "Web pages", web_browse: "Private Web Browser",
    desktop_act: "Desktop Control", sandbox_exec: "Sandbox", analyze_table: "Local Math", spawn_subagent: "Subagents", get_calendar: "Calendar", propose_action: "Built-in actions"
  };
  var KEPT_SOURCES = {
    private_connector: "Personal & work messages", connector: "Messages, web and apps", private_ops: "Background work", ops: "Background work", schema_sql: "Local Math", sandbox: "Sandbox", vault_airlock: "Notes"
  };
  // A gateway tool runs here, but your AI agent gets its masked result. So "100% on your device" would be wrong for it.
  function toolOf(x) { return x.tool || (/^MCP ([a-z_]+):/.exec(x.summary) || [])[1] || (x.model === "ai-privacy-kit-mcp" ? "tool" : ""); }
  function waits(x) { return /^(?:staged|strip|cancel)$/.test(x.gate); }
  function sourceOf(x) {
    if (x.product === "vault_airlock" && x.level === "strict") return "Sensitive Files";
    return TOOL_SOURCES[toolOf(x)] || KEPT_SOURCES[x.product] || product(x.product);
  }
  function unique(list) { return list.filter(function (v, i) { return v && list.indexOf(v) === i; }); }

  function keptWhy(x) {
    if (toolOf(x)) return "The tool ran on this computer and sent 0 bytes itself. Your AI agent got only the masked result.";
    if (x.verdict === "blocked") return "Privacy Shield stopped the last request before anything was sent.";
    if (x.verdict === "error") return "The request did not finish, and nothing was sent.";
    if (x.gate === "staged") return "The masked text waits for your OK. Until then nothing is sent.";
    if (x.gate === "strip") return "Your words were removed, and the text still waits for your OK.";
    if (x.gate === "cancel") return "You cancelled this request before anything was sent.";
    if (x.gate === "local") return "You chose an answer from your Local LLM, so no cloud AI was used.";
    if (x.rows || x.product === "schema_sql") return "The totals were worked out here. No real rows left this computer.";
    if (x.product === "private_connector") return "Your messages were searched and read here, so no cloud AI saw them.";
    if (x.messages) return "The work ran here, and your private messages were left out of the result.";
    if (x.level === "strict") return "This was marked Sensitive, so it was handled on this computer only.";
    if (/ops$/.test(x.product)) return "This background work ran fully on this computer.";
    return "It was handled on this computer, so no cloud AI was used.";
  }

  function localTags(t) {
    return [
      t.messages ? plural(t.messages, "private message", "private messages") + " stayed local" : "", t.rows ? plural(t.rows, "table row", "table rows") + " kept local" : "",
      t.items ? plural(t.items, "private detail", "private details") + " protected" : ""
    ].filter(Boolean).map(function (text) { return el("span", { class: "etag local-data", text: text }); });
  }

  function keptBox(t) {
    var last = t.turns[t.turns.length - 1] || { product: t.product, summary: "", model: "", gate: "", level: t.level, verdict: "kept_local" }, tool = t.turns.some(toolOf);
    var levels = ["strict", "high", "medium", "low"].filter(function (l) { return t.level === l || t.turns.some(function (x) { return x.level === l; }); });
    // Only a model that really ran here counts. A waiting request names the cloud model that was not called.
    var ran = unique(t.turns.filter(function (x) { return !waits(x) && !toolOf(x) && x.verdict !== "blocked" && x.verdict !== "error" && !/^none$|claude|sonnet|opus|haiku|gpt(?!-oss(?:\b|_))|gemini|frontier|neon/i.test(x.model); }).map(function (x) { return x.model === "local" ? "Local LLM" : x.model; }));
    var facts = [
      ["What it was", unique(t.turns.map(sourceOf)).join(", ") || product(t.product)],
      ["Handled by", ran.length ? ran.join(", ") : (tool ? "Privacy Shield tools on this computer" : "Privacy Shield, no AI model was called")],
      levels.length ? ["Sensitivity", LEVEL_WORDS[levels[0]]] : null
    ].filter(Boolean), tags = localTags(t);
    return el("section", { class: "kept", "data-part": "kept-local", "aria-label": "What stayed local" }, [
      el("h4", null, [icon("lock"), tool ? "Real values kept on your device \u00b7 Local only" : "Kept 100% on your device \u00b7 Stays on this Mac"]),
      el("dl", null, facts.map(function (f) { return el("div", null, [el("dt", { text: f[0] }), el("dd", { text: f[1] })]); })),
      tags.length ? el("div", { class: "tags" }, tags) : null,
      el("p", null, [el("b", { text: "Why it stayed local: " }), keptWhy(last)])
    ]);
  }
  // One line for a thread without counts. A thread that stayed here gets the box above in place of it.
  function noDetails(t) {
    return threadRoute(t) === "blocked" ? "Privacy Shield stopped this request." + (t.bytes ? "" : " 0 bytes left this computer.") : "No private details were found in this thread.";
  }

  // These tools contact a website, so "Local only" would not be the full story for them.
  var PUBLIC_WEB = { web_search: 1, web_fetch: 1, web_browse: 1 };
  function toolCalls(t) {
    if (!t.calls.length) return t.turns.some(toolOf) ? el("p", { class: "small muted", text: "This older thread has no list of Safe Tool calls." }) : null;
    return el("section", { "data-part": "tool-calls", "aria-label": "Safe Tools & what stayed hidden" }, [
      el("h4", { text: "Safe Tools & what stayed hidden" }),
      el("ul", { class: "tool-calls" }, t.calls.map(function (c) {
        var tags = countTags(c.counts, "rev");
        if (tags.length) tags.unshift(el("span", { class: "small muted", text: "Hidden:" }));
        if (c.blocked) tags.push(el("span", { class: "badge b-blocked", text: "Blocked" }));
        if (c.failed) tags.push(el("span", { class: "badge b-error", text: "Error" }));
        if (c.bytes === 0 && (c.blocked || !has(PUBLIC_WEB, c.name))) tags.push(el("span", { class: "badge b-local", title: "The tool sent nothing itself. Your AI gets only the masked result.", text: "Local only" }));
        else if (c.bytes) tags.push(el("span", { class: "badge b-cloud", text: fmtBytes(c.bytes) + " sent, cleaned first" }));
        return el("li", { class: "tool-call", "data-tool": c.name }, [
          el("span", { class: "etag mono", title: has(TOOL_SOURCES, c.name) ? TOOL_SOURCES[c.name] : "Safe Tool", text: c.name + (c.times > 1 ? " \u00d7" + c.times : "") }),
          el("div", null, [el("div", { text: c.kept || "Ran on this computer." }), tags.length ? el("div", { class: "tags" }, tags) : null])
        ]);
      }))
    ]);
  }

  function toolRestoreSection(t) {
    var toolSummary = toolRestoreSummary(t), imgSummary = localImageSummary(t.imagesLocal), badges = toolDecisionTags(t.toolDecisions);
    if (!toolSummary && !imgSummary && !badges.length) return null;
    var summaryTags = [];
    if (toolSummary) summaryTags.push(el("span", { class: "etag local-data", text: toolSummary }));
    if (imgSummary) summaryTags.push(el("span", { class: "etag local-data", text: imgSummary }));
    return el("section", { "data-part": "tool-restore", "aria-label": "Tool calls and local images" }, [
      el("h4", { text: "Tool calls & local images" }),
      summaryTags.length ? el("div", { class: "tags" }, summaryTags) : null,
      badges.length ? el("div", { class: "tags", style: summaryTags.length ? "margin-top:6px" : "" }, badges) : null
    ]);
  }

  function threadDetail(t) {
    if (!t) return [el("p", { class: "muted", text: "Select a thread to see what was hidden in it." })];
    var gone = uniqueItems(t, "stripped"), masked = uniqueItems(t, "masked"), nPerm = sum(t.perm), nRev = sum(t.rev), kept = threadRoute(t) === "kept_local", tags = localTags({ messages: t.messages, rows: t.rows });
    return [
      el("div", null, [
        el("h3", { id: "thread-title", tabindex: "-1", text: t.label }),
        el("div", { class: "facts" }, [
          el("span", { text: friendlyTime(t.start) + (t.count > 1 && t.start !== t.last ? " to " + friendlyTime(t.last) : "") }), el("span", { text: plural(t.count, "turn", "turns") }),
          el("span", { text: product(t.product) }), el("span", null, el("strong", { text: sentText(t.bytes) })), leakBadge(t)
        ])
      ]),
      kept ? keptBox(t) : null,
      toolCalls(t),
      toolRestoreSection(t),
      kept ? null : (nPerm || nRev || tags.length ? el("p", { class: "kept-label", text: "Kept on your device (never sent to cloud):" }) : el("p", { class: "muted small", text: noDetails(t) })),
      !kept && tags.length ? el("div", { class: "tags" }, tags) : null,
      !kept && !t.turns.some(function (x) { return x.question; }) && t.turns.length ? el("p", { class: "small", text: t.turns[t.turns.length - 1].summary }) : null,
      nPerm ? el("div", { "data-part": "stripped" }, [
        el("h4", { text: plural(nPerm, "item", "items") + " stripped for good" }), el("div", { class: "tags" }, countTags(t.perm, "perm")),
        gone.length ? el("ul", { class: "swap-list", style: "margin-top:9px" }, gone.map(swapRow)) : null
      ]) : null,
      nRev ? el("div", { "data-part": "masked" }, [
        el("h4", { text: plural(nRev, "item", "items") + " masked, then put back here" }), el("div", { class: "tags" }, countTags(t.rev, "rev")),
        masked.length ? el("ul", { class: "swap-list", style: "margin-top:9px" }, masked.map(swapRow)) : null
      ]) : null,
      nPerm + nRev && !gone.length && !masked.length ? el("p", { class: "small muted", text: "Only counts are stored for this thread. Privacy Shield keeps the values in memory for recent questions only." }) : null,
      el("div", null, [el("h4", { text: t.count > 1 ? "Turns" : "Request" }), el("div", { class: "table-wrap" }, el("table", { class: "log" }, [
        el("thead", null, el("tr", null, ["Time", "Model", "Result", "Hidden details", "Latency"].map(function (h) { return el("th", { text: h }); }))),
        el("tbody", null, t.turns.map(function (x) {
          return el("tr", { title: x.trace }, [
            el("td", { class: "nowrap", text: friendlyTime(x.time) }), el("td", { text: x.model || "none" }), el("td", null, verdictBadge(x.verdict)),
            el("td", { class: "nowrap", text: fmtNum(x.items) }), el("td", { class: "nowrap", text: x.latency == null ? "-" : fmtNum(Math.round(x.latency)) + " ms" })
          ]);
        }))
      ]))])
    ];
  }

  function narrow() { return window.matchMedia("(max-width: 899px)").matches; }

  function renderThreads() {
    var list = byId("thread-list"), pane = byId("thread-detail"), threads = buildThreads(), shown = threads.filter(threadMatches), slim = narrow();
    var any = threads.some(function (t) { return t.turns.some(function (x) { return x.hidden.some(function (h) { return h.original; }); }); });
    byId("blur-btn").hidden = !any;
    byId("blur-btn").setAttribute("aria-pressed", String(revealed));
    byId("blur-label").textContent = revealed ? "Hide real values" : "Reveal real values";
    byId("clear-shield-btn").hidden = !(Array.isArray(state.shield_events) && state.shield_events.length);
    byId("thread-count").textContent = shown.length === threads.length ? plural(threads.length, "thread", "threads") : shown.length + " of " + plural(threads.length, "thread", "threads");
    byId("thread-note").textContent = (activity.threads ? "Privacy Shield groups these by conversation." : "Grouped by app and time, because this log holds no conversation IDs.") +
      (any ? " Real values stay on this computer." : "");
    all("[data-thread-filter]").forEach(function (b) { b.classList.toggle("active", b.getAttribute("data-thread-filter") === threadFilter); b.setAttribute("aria-pressed", String(b.getAttribute("data-thread-filter") === threadFilter)); });

    var picked = shown.filter(function (t) { return t.key === selectedThread; })[0];
    if (!picked && !slim) picked = shown.filter(function (t) { return t.items; })[0] || shown[0];
    var nodes = [], at = list.scrollTop;
    if (activity.state === "loading" && !threads.length) nodes = [skeleton(), skeleton()];
    shown.slice(0, threadLimit).forEach(function (t) {
      var now = picked === t, toolSum = toolRestoreSummary(t), imgSum = localImageSummary(t.imagesLocal);
      nodes.push(el("button", {
        type: "button", class: "thread", "data-k": "thread:" + t.key, "data-thread": t.key, "aria-expanded": String(now), "aria-controls": "thread-detail",
        onclick: function () { selectedThread = now && narrow() ? "" : t.key; renderThreads(); }
      }, [
        el("b", { text: clip(t.label, 110) }), el("time", { datetime: t.last, text: friendlyTime(t.last) }),
        el("span", { class: "meta" }, [
          routeBadge(threadRoute(t)),
          el("span", { text: !t.items && t.messages ? plural(t.messages, "message", "messages") + " kept local" : (!t.items && t.rows ? plural(t.rows, "row", "rows") + " kept local" : plural(t.items, "item", "items") + " hidden") }),
          toolSum ? el("span", { class: "etag local-data", text: toolSum }) : null,
          imgSum ? el("span", { class: "etag local-data", text: imgSum }) : null,
          t.count > 1 ? el("span", { text: plural(t.count, "turn", "turns") }) : null,
          leakBadge(t)
        ])
      ]));
      if (slim && now) nodes.push(el("div", { class: "thread-detail" }, threadDetail(t)));
    });
    if (shown.length > threadLimit) nodes.push(el("button", { type: "button", class: "btn-quiet", "data-k": "threads-more", text: "Show more", onclick: function () { threadLimit += 30; renderThreads(); } }));
    if (!nodes.length) nodes.push(el("div", { class: "empty", text: threads.length ? "No threads match this search." : "Nothing yet. Ask your AI something that contains a name or an email address, and you see here what stayed private." }));
    fillKeep(list, nodes);
    list.scrollTop = at;
    fill(pane, slim ? null : threadDetail(picked));
  }

  function clearShieldLog() {
    function cleared(text) {
      state.shield_events = [];
      if (activity.threads) activity.threads.forEach(function (t) { t.tool_calls = []; (t.events || []).forEach(function (ev) { ev.hidden_items = []; }); });
      renderActivity();
      showToast(text, false);
    }
    if (!liveWritable) { cleared("Examples cleared. Reload the page to see them again."); return; }
    postFirst([controlApiBase + "/shield-events/clear", "/api/shield-events/clear"], {}).then(function () { cleared("Hidden values cleared from this computer\u2019s memory"); loadActivity(); })
      .catch(function (err) { showToast("Log not cleared. " + err.message, true); });
  }

  // ---- Activity: numbers, charts and the full log ----

  function statPair(k, v) {
    return el("div", { class: "stat-pair" }, [el("span", { class: "muted", text: k }), el("span", { class: "stat-v", text: v })]);
  }
  function kpi(label, value, sub) {
    return el("div", { class: "kpi" }, [el("div", { class: "small", text: label }), el("div", { class: "big-num", text: value }), el("div", { class: "card-hint", text: sub })]);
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
      g.appendChild(svgEl("title", {}, d.day + ": " + d.total + " requests, " + d.blocked + " stopped, " + d.kept_local + " kept local, " + d.airlock_cloud + " sent (masked), " + d.schema_sql + " Local Math, " + d.items_protected + " items hidden"));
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
    var groups = [["Stripped for good", a.permanently_removed_by_type || {}, "c-blocked"], ["Masked, then put back on this computer", a.reversibly_masked_by_type || {}, "c-local"]];
    var max = 1;
    groups.forEach(function (g) { Object.keys(g[1]).forEach(function (k) { max = Math.max(max, g[1][k]); }); });
    groups.forEach(function (g) {
      nodes.push(el("div", { class: "group-title", text: g[0] }));
      var keys = Object.keys(g[1]);
      if (!keys.length) nodes.push(el("div", { class: "card-hint", text: "Nothing yet." }));
      keys.forEach(function (k) {
        nodes.push(el("button", {
          type: "button", class: "bar-row", "data-k": "bar:" + k, "aria-pressed": String(filterEntity === k), title: k,
          onclick: function () { filterEntity = filterEntity === k ? "" : k; showActivity(filterEntity ? "log" : "charts"); }
        }, [
          el("span", { text: words(k) }),
          el("span", { class: "bar-track" }, el("div", { class: "bar-fill " + g[2], style: "width:" + Math.max(3, Math.round(g[1][k] / max * 100)) + "%" })),
          el("span", { class: "bar-num", text: fmtNum(g[1][k]) })
        ]));
      });
    });
    fillKeep(byId("entity-bars"), nodes);
  }

  function renderBreakdowns() {
    var a = state.analytics || {};
    var reasons = a.block_reasons || [];
    fill(byId("block-reasons"), reasons.length ? reasons.map(function (r) {
      return el("div", { class: "stat-pair" }, [
        el("button", { type: "button", class: "link-btn", text: r.label, onclick: function () {
          filterVerdict = "blocked"; filterSearch = r.code; byId("search-input").value = r.code; syncFilterChips(); showActivity("log");
        } }),
        el("span", { class: "stat-v", text: fmtNum(r.count) })
      ]);
    }) : el("p", { class: "muted small", text: "Nothing was stopped." }));

    var nodes = [];
    [["", a.by_tier, TIER_WORDS], ["By product", a.by_product, PRODUCT_WORDS], ["By sensitivity", a.by_sensitivity, LEVEL_WORDS], ["By provider", a.by_provider, {}]].forEach(function (g) {
      var keys = Object.keys(g[1] || {});
      if (!keys.length) return;
      if (g[0]) nodes.push(el("div", { class: "group-title", text: g[0] }));
      keys.forEach(function (k) { nodes.push(statPair(g[2][k] || k.replace(/_/g, " "), fmtNum(g[1][k]))); });
    });
    fill(byId("tier-breakdown"), nodes);

    var k = a.kpis || {};
    fill(byId("kpi-grid"), [
      kpi("Private items hidden", fmtNum(k.total_items_protected), fmtNum(k.permanently_removed_total) + " stripped, " + fmtNum(k.reversibly_masked_total) + " masked"),
      kpi("Kept local", fmtNum(k.zero_egress_requests) + " of " + fmtNum(k.total_requests), "Local only requests (Stays on this Mac)"),
      kpi("Sent to the cloud", fmtNum(Number(k.total_requests || 0) - Number(k.zero_egress_requests || 0)) + " of " + fmtNum(k.total_requests), "requests with private details hidden"),
      kpi("Stopped", fmtNum(k.hard_blocked_requests), (k.leak_guard_pass_pct == null ? 100 : k.leak_guard_pass_pct) + "% passed the leak check")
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
    byId("log-count").textContent = shown.length + " of " + plural(events.length, "request", "requests") + (filterEntity ? ", only with " + words(filterEntity).toLowerCase() : "");
    var rows = [];
    shown.slice(0, logLimit).forEach(function (ev) {
      var vm = (has(VERDICT_META, ev.verdict) && VERDICT_META[ev.verdict]) || VERDICT_META.kept_local;
      var tags = [];
      function add(map, cls) {
        Object.keys(map || {}).forEach(function (k) { tags.push(el("span", { class: "etag " + cls, title: k, text: words(k) + " " + map[k] })); });
      }
      add(ev.permanently_removed, "perm");
      add(ev.reversibly_masked, "rev");
      if (ev.table_rows_kept_local) tags.push(el("span", { class: "etag local-data", text: plural(ev.table_rows_kept_local, "row", "rows") + " kept here" }));
      if (ev.private_messages_filtered) tags.push(el("span", { class: "etag local-data", text: plural(ev.private_messages_filtered, "message", "messages") + " left out" }));
      var evToolSum = toolRestoreSummary(ev), evImgSum = localImageSummary(ev.images_processed_local);
      if (evToolSum) tags.push(el("span", { class: "etag local-data", text: evToolSum }));
      if (evImgSum) tags.push(el("span", { class: "etag local-data", text: evImgSum }));
      if (!tags.length) tags.push(el("span", { class: "etag", text: ev.error_code || "None" }));
      var open = expandedTrace === ev.trace_id;
      rows.push(el("tr", null, [
        el("td", null, el("button", {
          type: "button", class: "link-btn", "data-k": "log:" + ev.trace_id, "aria-expanded": String(open), text: fmtTime(ev.timestamp),
          onclick: function () { expandedTrace = open ? "" : ev.trace_id; renderLog(); }
        })),
        el("td", null, el("span", { class: "badge " + vm.cls, text: vm.label })),
        el("td", null, el("div", { class: "tags" }, tags)),
        el("td", { text: plain(ev.summary || ev.status) })
      ]));
      if (open) {
        var evDecBadges = toolDecisionTags(ev.tool_decisions);
        var receiptRows = [
          ["Trace ID", ev.trace_id], ["Sensitivity", LEVEL_WORDS[ev.sensitivity] || ev.sensitivity], ["Route and guarantee", (TIER_WORDS[ev.tier] || ev.tier) + ", " + (PROMISE_WORDS[ev.trust_guarantee] || ev.trust_guarantee || "none")],
          ["Model and providers", (ev.selected_model || "none") + ", " + ((ev.providers || []).join(", ") || "none")],
          ["Product and step", product(ev.product) + (ev.gate_action ? ", " + (STEP_WORDS[ev.gate_action] || ev.gate_action) : "")], ["Text sent", fmtBytes(ev.bytes_outbound)], ["Time taken", Math.round(ev.latency_ms || 0) + " ms"],
          ["Stop code", ev.error_code || "none"], ["Leak check", ev.leak_guard_passed ? "Passed" : "Failed, request stopped"],
          ["Notes", [].concat((ev.warnings || []).map(plain), Object.keys(ev.blocked_tiers || {}).map(function (k) { return (TIER_WORDS[k] || k) + ": " + String(ev.blocked_tiers[k]).replace(/_/g, " "); })).join("; ") || "none"]
        ].map(function (p) { return el("div", null, [el("dt", { text: p[0] }), el("dd", { text: String(p[1] || "-") })]); });
        if (evToolSum || evDecBadges.length) {
          receiptRows.push(el("div", null, [
            el("dt", { text: "Tool calls" }),
            el("dd", null, [evToolSum ? el("div", { text: evToolSum }) : null, evDecBadges.length ? el("div", { class: "tags", style: evToolSum ? "margin-top:4px" : "" }, evDecBadges) : null])
          ]));
        }
        if (evImgSum) {
          receiptRows.push(el("div", null, [el("dt", { text: "Local images" }), el("dd", { text: evImgSum })]));
        }
        rows.push(el("tr", null, el("td", { colspan: "4" }, el("dl", { class: "receipt" }, receiptRows))));
      }
    });
    if (!rows.length) rows.push(el("tr", null, el("td", { colspan: "4", class: "muted", text: "No requests match these filters." })));
    fillKeep(byId("log-body"), rows);
    byId("log-more").hidden = shown.length <= logLimit;
  }

  function syncFilterChips() {
    all(".chip[data-filter]").forEach(function (n) {
      var now = n.getAttribute("data-filter") === filterVerdict;
      n.classList.toggle("active", now);
      n.setAttribute("aria-pressed", String(now));
    });
  }

  // One view at a time: Threads, Charts or Audit log. A bar or a reason in Charts opens the log with that filter.
  var activityView = "threads";
  function showActivity(view) { activityView = view; renderActivity(); }

  // This tab is drawn only while it is open, and only the view that you see.
  function renderActivity() {
    if (activeTab !== "activity") return;
    all("[data-view]").forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-view") === activityView)); });
    all("[data-view-panel]").forEach(function (p) { p.hidden = p.getAttribute("data-view-panel") !== activityView; });
    renderBreakdowns();
    if (activityView === "threads") renderThreads();
    if (activityView === "charts") { renderTimeline((state.analytics || {}).daily_series); renderEntityBars(); }
    if (activityView === "log") renderLog();
    byId("generated-at").textContent = (state.analytics || {}).generated_at ? "Updated " + friendlyTime(state.analytics.generated_at) : "";
  }

  // ---- Advanced settings ----
  // Every control here saves at once, like the rest of the page.

  // A label above its control. The explanation is in the (i), which must stay outside the label itself.
  function field(label, control, help, valueEl) {
    control.id = control.id || "field-" + control.getAttribute("data-advanced");
    return el("div", null, [el("div", { class: "field-label" }, [el("label", { for: control.id, text: label }), help ? info(label, help) : null, valueEl || null]), control]);
  }
  function onChange(key, value) {
    var patch = {};
    patch[key] = value;
    if (JSON.stringify(value) !== JSON.stringify(ctrl.settings[key])) save(patch);
  }
  // Follows the saved value, but never while you are typing in it.
  function follow(node, key, show) {
    syncers.push(function () {
      node.disabled = Boolean(lockReason(key));
      node.title = lockReason(key);
      if (document.activeElement !== node) show(ctrl.settings[key]);
    });
  }
  function liveSelect(label, key, options, help) {
    var numeric = options.length > 0 && typeof options[0][0] === "number";
    var sel = el("select", { class: "select-input", "data-advanced": key, onchange: function () { onChange(key, numeric ? Number(sel.value) : sel.value); } },
      options.map(function (o) { return el("option", { value: String(o[0]), text: o[1] }); }));
    follow(sel, key, function (v) {
      var hit = options.filter(function (o) { return numeric ? Number(o[0]) === Number(v) : sameValue(key, o[0], v); })[0];
      if (!hit && numeric && typeof v === "number" && isFinite(v)) {
        var custom = sel.querySelector('option[data-custom="1"]');
        if (!custom) { custom = el("option", { "data-custom": "1" }); sel.appendChild(custom); }
        custom.value = String(v);
        custom.textContent = "Every " + v + " days (custom)";
        sel.value = String(v);
        return;
      }
      sel.value = hit ? String(hit[0]) : "";
    });
    return field(label, sel, help);
  }
  function liveRange(label, key, min, max, step, help, unit) {
    var out = el("output", { class: "mono" });
    var input = el("input", { type: "range", class: "range-input", "data-advanced": key, min: min, max: max, step: step,
      oninput: function () { out.textContent = input.value + (unit || ""); }, onchange: function () { onChange(key, Number(input.value)); } });
    syncers.push(function () {
      input.disabled = Boolean(lockReason(key));
      input.value = ctrl.settings[key];
      out.textContent = (ctrl.settings[key] === undefined ? "-" : ctrl.settings[key]) + (unit || "");
    });
    return field(label, input, help, out);
  }
  function liveText(label, key, help, options) {
    var isList = Array.isArray(ctrl.settings[key]);
    var input = el("input", { type: "text", class: "text-input", "data-advanced": key, autocomplete: "off", spellcheck: "false", onchange: function () {
      onChange(key, isList ? input.value.split(",").map(function (s) { return s.trim(); }).filter(Boolean) : input.value.trim());
    } });
    follow(input, key, function (v) { input.value = isList ? textList(v).join(", ") : (v || ""); });
    var node = field(label, input, help);
    if (options) {
      var list = el("datalist", { id: "dl-" + key });
      input.setAttribute("list", "dl-" + key);
      node.appendChild(list);
      syncers.push(function () {
        fill(list, options().filter(function (m, i, whole) { return typeof m === "string" && m && whole.indexOf(m) === i; }).map(function (m) { return el("option", { value: m }); }));
      });
    }
    return node;
  }
  function liveCheck(label, key, help) {
    var note = el("p", { class: "row-n", hidden: true });
    return el("div", null, [el("div", { class: "line", "data-setting": key }, [el("b", { class: "small", text: label }), info(label, help), el("span", { class: "grow" }), buildSwitch({ key: key, label: label }, null, note)]), note]);
  }

  function section(id, title, note, children) {
    return el("details", { class: "adv-section", id: "adv-" + id, "data-section": id }, [el("summary", null, [title, el("span", { text: note })]), el("div", { class: "adv-body" }, children)]);
  }

  function promptField() {
    var count = el("output", { class: "mono" }), key = "extra_system_prompt";
    var area = el("textarea", { class: "textarea-input", maxlength: "2000", "data-advanced": "extra_system_prompt",
      oninput: function () { count.textContent = area.value.length + " / 2000"; }, onchange: function () { onChange(key, area.value.trim()); } });
    follow(area, key, function (v) { area.value = v || ""; count.textContent = area.value.length + " / 2000"; });
    var snippets = [
      ["Keep health and legal here", "Never summarize personal health, medical, or legal disputes for cloud models; keep those details local."],
      ["Short, direct answers", "Keep replies concise, direct, and structured with clear next actions."],
      ["Never guess hidden values", "Preserve every <<...>> placeholder and [REDACTED] marker verbatim without guessing original values."]
    ];
    return [
      field("Instruction", area, ["This can make privacy stricter. It can never switch off the leak check. It is saved when you leave the box."], count),
      el("div", { class: "filters" }, snippets.map(function (s) {
        return el("button", { type: "button", class: "chip", text: "+ " + s[0], onclick: function () {
          if (area.value.indexOf(s[1]) !== -1 || lockReason(key)) return;
          onChange(key, (area.value.trim() + "\n" + s[1]).trim().slice(0, 2000));
        } });
      }))
    ];
  }

  function renderQuality() {
    var sh = ctrl.shadow_ab_summary, rows = (ctrl.advisor || {}).benchmarks || [];
    fill(byId("quality-box"), !sh || !(sh.total_runs > 0)
      ? el("p", { class: "muted small", text: "No background quality runs yet. When they run, you see here how masked answers compare with direct answers." })
      : [
        statPair("Notes found", (sh.mean_vault_recall_pct != null ? sh.mean_vault_recall_pct + "%" : "-") + " in " + plural(sh.total_runs, "run", "runs")),
        statPair("Runs that still showed a stand-in", String(sh.unrestored_placeholder_runs || 0))
      ]);
    fill(byId("bench-body"), rows.map(function (r) {
      return el("tr", null, [
        el("td", { text: r.surface || "" }), el("td", { text: r.local || "-" }), el("td", { text: r.openweight_zdr || "-" }), el("td", { text: r.masked_frontier || "-" }),
        el("td", null, [el("strong", { text: r.winner_label || r.winner || "" }), el("div", { class: "card-hint", text: plain(r.guidance) })])
      ]);
    }));
  }

  function simulatorView() {
    var area = el("textarea", { class: "textarea-input", "aria-label": "Text to test", value: simText, oninput: function () { simText = area.value; } });
    var route = el("select", { class: "select-input", "aria-label": "Route", onchange: function () { simPreset = route.value; } }, [
      el("option", { value: "", text: "Use my route" }), el("option", { value: "local", text: "This computer only" }),
      el("option", { value: "safe-frontier", text: "Masked cloud" }), el("option", { value: "auto", text: "Automatic" })
    ]);
    route.value = simPreset;
    var r = lastSimResult, result = null;
    if (r) {
      var counts = countTags(r.permanently_removed_counts || {}, "perm").concat(countTags(r.reversibly_masked_counts || {}, "rev"));
      result = el("div", { class: "stack" }, [
        el("div", null, [statPair("Route", TIER_WORDS[r.routed_tier] || r.routed_tier || "-"), statPair("Sensitivity", LEVEL_WORDS[r.detected_sensitivity] || r.detected_sensitivity || "-"), statPair("Would be sent (masked)", fmtBytes(r.outbound_bytes))]),
        el("div", { class: "tags" }, counts),
        el("div", { class: "grid-2" }, [
          el("div", null, [el("h4", { text: "What would leave this computer" }), el("div", { class: "pre-box", text: r.masked_outbound_preview || "Nothing" })]),
          el("div", null, [el("h4", { text: "What you would see" }), el("div", { class: "pre-box", text: r.restored_preview || "Nothing, the request was stopped" })])
        ])
      ]);
    }
    return [
      el("p", { class: "field-help", text: "Test any text with your current settings. The test itself sends 0 bytes to the cloud." }),
      el("div", { class: "filters" }, Object.keys(SIM_SAMPLES).map(function (name) {
        return el("button", { type: "button", class: "chip", text: name, onclick: function () { simText = area.value = SIM_SAMPLES[name]; } });
      })),
      area,
      el("div", { class: "inline-form" }, [route, el("button", { type: "button", class: "btn-primary", disabled: !liveWritable, text: "Test this text", onclick: function () {
        request(controlApiBase + "/sandbox", { text: simText, preset: simPreset || null, draft_settings: ctrl.settings }).then(function (data) {
          lastSimResult = data;
          renderAdvancedLab();
        }).catch(showError);
      } })]),
      result
    ];
  }

  function runAb(body) {
    return request(controlApiBase + "/ab-test", body).then(function (data) {
      lastAbResult = data;
      renderAdvancedLab();
    }).catch(showError);
  }

  function abChart(a, b) {
    var svg = svgEl("svg", { viewBox: "0 0 540 150", class: "chart", role: "img", "aria-label": "Comparison of current and candidate settings" });
    [["Kept local %", "local_only_pct", 100], ["Sensitive local %", "strict_kept_local_pct", 100], ["Secrets stopped %", "hard_secrets_blocked_pct", 100], ["Facts kept %", "facts_preserved_pct", 100]].forEach(function (m, i) {
      var y = 10 + i * 35;
      svg.appendChild(svgEl("text", { x: 126, y: y + 14, "text-anchor": "end" }, m[0]));
      [[a, "c-cloud", 0], [b, "c-local", 12]].forEach(function (s) {
        var v = Number(s[0][m[1]] || 0);
        svg.appendChild(svgEl("rect", { x: 136, y: y + s[2], width: 350, height: 9, rx: 3, class: "c-track" }));
        svg.appendChild(svgEl("rect", { x: 136, y: y + s[2], width: Math.max(2, Math.max(0, v) / m[2] * 350), height: 9, rx: 3, class: s[1] }));
        svg.appendChild(svgEl("text", { x: 492, y: y + s[2] + 8 }, String(v) + "%"));
      });
    });
    return svg;
  }

  function abView() {
    var sel = el("select", { class: "select-input", "aria-label": "Compare with", onchange: function () { abChoice = sel.value; } }, [
      ["local_only", "Local AI (Lockdown)"], ["tee_or_zdr", "Private Cloud AI (TEE)"], ["frontier_masked", "Frontier AI (Masked)"]
    ].map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
    sel.value = abChoice;
    var ab = lastAbResult, result = null;
    if (ab && ab.a && ab.b) {
      var d = ab.delta || {};
      result = el("div", { class: "stack" }, [
        el("p", null, [el("strong", { text: plain(ab.verdict) })]),
        el("div", { class: "legend" }, [el("span", null, [el("i", { class: "swatch c-cloud" }), ab.label_a || "Current"]), el("span", null, [el("i", { class: "swatch c-local" }), ab.label_b || "Candidate"])]),
        el("div", { class: "grid-2" }, [abChart(ab.a, ab.b), el("div", null, [
          statPair("Kept local change", (d.local_only_pct || 0) + "%"), statPair("Sensitive local change", (d.strict_kept_local_pct || 0) + "%"),
          statPair("Personal details exposed", (d.direct_pii_leak_pct || 0) + "%"), statPair("Average text sent", (d.avg_outbound_bytes || 0) + " B"),
          statPair("Items protected", ab.a.items_protected + " \u2192 " + ab.b.items_protected), statPair("Examples changed", (d.changed_scenarios || 0) + " of " + (ab.a.scenarios_run || 12))
        ])]),
        el("div", { class: "table-wrap" }, el("table", { class: "log" }, [
          el("thead", null, el("tr", null, ["Example", "Current", "Candidate", "Current leaks / protected", "Candidate leaks / protected"].map(function (t) { return el("th", { text: t }); }))),
          el("tbody", null, (ab.diffs || []).map(function (row) {
            var aLbl = row.a.egress_label || ((TIER_WORDS[row.a.tier] || row.a.tier) + ", " + fmtBytes(row.a.outbound_bytes));
            var bLbl = row.b.egress_label || ((TIER_WORDS[row.b.tier] || row.b.tier) + ", " + fmtBytes(row.b.outbound_bytes));
            return el("tr", null, [el("td", { text: row.title }), el("td", { text: aLbl }), el("td", { text: bLbl }),
              el("td", { text: (row.a.pii_leaked || 0) + " leaked \u00b7 " + (row.a.items_protected || 0) + " protected" }),
              el("td", { text: (row.b.pii_leaked || 0) + " leaked \u00b7 " + (row.b.items_protected || 0) + " protected" })]);
          }))
        ]))
      ]);
    }
    return [
      el("p", { class: "field-help", text: "Compare your settings with another set on 12 made-up examples. Runs on this computer." }),
      el("div", { class: "inline-form" }, [sel, el("button", { type: "button", class: "btn-primary", disabled: !liveWritable, text: "Compare", onclick: function () {
        runAb({ candidate_posture: abChoice, label_b: sel.options[sel.selectedIndex].text + " (B)" });
      } })]),
      result
    ];
  }

  // The simulator and the A/B lab are drawn again only for a new result, so your test text stays in place.
  function renderAdvancedLab() {
    if (!advancedBuilt) return;
    fill(byId("sim-root"), simulatorView(), true);
    fill(byId("ab-root"), abView(), true);
  }

  // Three groups: Tune, Test, and Safety & history. The switches of a model or a tool are in the window of its pill.
  var advancedBuilt = false;
  function buildAdvanced() {
    if (advancedBuilt) return;
    advancedBuilt = true;
    var groups = [
      ["Tune", [
        section("routing", "Cloud route", "Cloud target model (set Default Engine & Private Files in Stage 5)", [
          el("div", { class: "fields" }, [
            liveText("Cloud model", "default_cloud_target", ["Receives masked text only. Your own AI agent can also use the model you chose in that app."], function () { return (ctrl.models_catalog || {}).cloud_targets || []; })
          ]),
          el("p", { class: "field-help" }, button("Change Default Engine & Private Files in Stage 5", "link-btn", function () { goTo(5, "default-engine-title"); }))
        ]),
        section("prompt", "Extra instruction for your AI", "Added to each question", promptField()),
        section("engine", "Sandbox engine and work limits", "Time, turns and subagents", [
          el("div", { id: "engine-cards" }),
          el("div", { class: "fields" }, [
            liveSelect("Masked project copies", "mirror_mode", [["persistent", "One copy for each project"], ["ephemeral", "New copy for each question"]]),
            liveRange("Max parallel subagents", "sandbox_subagent_max_parallel", 1, 5, 1, ["It counts only while subagents are on in Stage 6.", ["Trade-off", "More helpers are faster on large tasks, and use more tokens and memory."]]),
            liveRange("Turns for each task", "sandbox_max_turns", 2, 16, 1, ["More turns give more depth and use more tokens."]),
            liveRange("Time for each task", "sandbox_max_wall_seconds", 30, 900, 30, ["Your AI stops cleanly at this limit and still gives an answer."], " s")
          ])
        ]),
        section("web", "Allowed websites & apps", "Allowlists for Lane 2 Local Hands and Lane 3 Single-Target Cloud", [
          el("div", { class: "fields" }, [
            liveText("Allowed websites", "browser_allowed_domains", ["Separate with commas. Required for Lane 3 browser sessions."]),
            liveText("Allowed desktop apps", "desktop_allowed_apps", ["Separate with commas. Sensitive system apps (Terminal, Finder, Bitwarden, 1Password, Keychain Access, System Settings, Obsidian, etc.) are permanently blocked even if listed here."])
          ])
        ])
      ]],
      ["Test", [
        section("simulator", "Privacy simulator", "See what would leave (Local only)", el("div", { id: "sim-root", class: "stack" })),
        section("ab", "A/B lab", "Compare settings on 12 made-up examples", el("div", { id: "ab-root", class: "stack" })),
        section("quality", "Answer quality", "Masked answers compared with direct answers", [
          el("div", { id: "quality-box" }),
          el("div", { class: "table-wrap" }, el("table", { class: "log" }, [
            el("thead", null, el("tr", null, ["Task", "Local AI", "Private Cloud (TEE)", "Frontier (Masked)", "Best choice"].map(function (t) { return el("th", { text: t }); }))), el("tbody", { id: "bench-body" })
          ]))
        ])
      ]],
      ["Safety & history", [
        section("keys", "Pseudonym map encryption", "AES-256-GCM at-rest encryption with separated OS Keychain / Keystore", [
          encryptPseudonymControl()
        ]),
        section("floor", "Protections that are always on", "No setting can change these", (ctrl.locked_invariants || []).map(function (inv) {
          return el("div", null, [el("strong", { text: plain(inv.label) }), el("div", { class: "field-help", text: plain(inv.detail) })]);
        })),
        section("rollback", "Rollback", "Go back up to 10 saved changes", rollbackView()),
        section("raw", "Raw config JSON", "Read-only", el("pre", { class: "pre-box", id: "raw-json", tabindex: "0", "aria-label": "Raw config JSON" }))
      ]]
    ];
    groups.forEach(function (g) {
      byId("advanced-root").appendChild(el("h3", { class: "adv-title", text: g[0] }));
      byId("advanced-root").appendChild(el("div", { class: "adv" }, g[1]));
    });
    byId("adv-raw").addEventListener("toggle", renderRaw);
    buildSettingCards("engine-cards", CARDS.engine);
    buildDanger();
    renderAdvancedLab();
  }

  function encryptPseudonymControl() {
    var busy = false, note = el("p", { class: "inline-note", role: "status", hidden: true });
    var help = [
      "Encrypts each folder's pseudonym map on disk with AES-256-GCM (256-bit NIST PQ Level 5) and keeps wrapping keys separated in your OS Keychain / Keystore.",
      ["Migration", "Turning this on or off migrates your registered mirrors cleanly with round-trip verification."]
    ];
    var btn = el("button", {
      type: "button", class: "switch", role: "switch", "aria-label": "Encrypt pseudonym maps at rest",
      onclick: function () {
        if (busy) return;
        var next = ctrl.settings.encrypt_pseudonym_maps !== true;
        var sec = capability("pseudonym_security") || {};
        if (!liveWritable) {
          save({ encrypt_pseudonym_maps: next }, { message: "Encrypt pseudonym maps at rest: " + (next ? "on" : "off") });
          if (state.is_demo && demoLists && Array.isArray(demoLists.mirrors)) {
            demoLists.mirrors.forEach(function (m) { m.encrypted = next; });
            live.mirrors.items.forEach(function (m) { m.encrypted = next; });
            renderFolders();
          }
          return;
        }
        if (next && sec.encryption_available === false) {
          note.textContent = "Install optional package: pip install cryptography (with OS Keychain/Keystore) to enable encryption at rest.";
          note.className = "inline-note bad";
          note.hidden = false;
          return;
        }
        busy = true;
        btn.disabled = true;
        note.textContent = next ? "Encrypting pseudonym maps (AES-256-GCM)\u2026" : "Switching pseudonym maps back to local 0600 JSON\u2026";
        note.className = "inline-note";
        note.hidden = false;
        request(controlApiBase + "/mirrors/encrypt", { enable: next }).then(function (data) {
          ctrl.settings.encrypt_pseudonym_maps = data && data.encrypt_pseudonym_maps !== undefined ? Boolean(data.encrypt_pseudonym_maps) : next;
          note.textContent = ctrl.settings.encrypt_pseudonym_maps
            ? "Pseudonym maps encrypted at rest (AES-256-GCM + OS Keystore)."
            : "Pseudonym map encryption turned off.";
          note.className = "inline-note";
          note.hidden = false;
          showToast(ctrl.settings.encrypt_pseudonym_maps ? "Pseudonym maps encrypted at rest" : "Pseudonym map encryption turned off", false);
          reloadList("mirrors");
          refreshLive();
        }, function (err) {
          note.textContent = err.message;
          note.className = "inline-note bad";
          note.hidden = false;
          showError(err);
        }).then(function () {
          busy = false;
          syncControls();
        });
      }
    });
    syncers.push(function () {
      var on = ctrl.settings.encrypt_pseudonym_maps === true;
      var sec = capability("pseudonym_security") || {};
      var unavailable = liveWritable && sec.encryption_available === false;
      var reason = lockReason("encrypt_pseudonym_maps");
      btn.setAttribute("aria-checked", String(on));
      btn.disabled = busy || Boolean(reason) || (unavailable && !on);
      btn.title = reason || (unavailable && !on ? "Install optional cryptography (pip install cryptography) with a supported OS keystore." : "");
      if (!busy && unavailable && !on) {
        note.textContent = "Unavailable on this host. Run pip install cryptography with a supported OS Keychain/Keystore to enable.";
        note.className = "inline-note";
        note.hidden = false;
      } else if (!busy && !note.classList.contains("bad") && !note.textContent) {
        note.hidden = true;
      }
    });
    return el("div", null, [
      el("div", { class: "line", "data-setting": "encrypt_pseudonym_maps" }, [
        el("b", { class: "small", text: "Encrypt pseudonym maps at rest" }),
        info("Encrypt pseudonym maps at rest", help),
        el("span", { class: "grow" }),
        btn
      ]),
      note
    ]);
  }

  function rollbackView() {
    var text = el("p", { class: "small" }), btn = el("button", { type: "button", class: "btn", id: "rollback-btn", text: "Undo the last change", onclick: undoLast });
    syncers.push(function () {
      var n = Math.min(10, Number(ctrl.history_count || 0));
      text.textContent = n ? "You can go back " + plural(n, "change", "changes") + ", one at a time." : "No saved changes to undo yet.";
      btn.disabled = !liveWritable || !n;
    });
    return [text, btn];
  }

  // ---- Safety & Lockdown ----
  // The only place that locks down or resets all settings at once. Nothing happens before you confirm.

  function resetDefaults() {
    if (!liveWritable) { showToast("Preview only. Nothing was reset.", false); return Promise.resolve(); }
    return request(controlApiBase + "/config/reset", {}).then(function (data) {
      applyState(data);
      showToast("Safe defaults are back", false, undoLast);
    }).catch(showError);
  }

  function buildDanger() {
    var box = el("div", { class: "confirm", role: "group", "aria-label": "Confirm", hidden: true });
    var resetRow = el("div", { class: "danger-row", id: "danger-reset" }), lockRow = el("div", { class: "danger-row", id: "danger-lockdown" });
    function confirmIn(row, title, effects, yes, run, back) {
      row.appendChild(box);
      fill(box, [
        el("strong", { text: title }), el("ul", null, effects.map(function (t) { return el("li", { text: t }); })),
        el("div", { class: "filters" }, [
          el("button", { type: "button", class: "btn-warn", id: "danger-yes", text: yes, onclick: function () { box.hidden = true; back.focus(); run(); } }),
          el("button", { type: "button", class: "btn", id: "danger-no", text: "Cancel", onclick: function () { box.hidden = true; back.focus(); } })
        ])
      ], true);
      box.hidden = false;
      byId("danger-no").focus();
    }
    var lockBtn = el("button", { type: "button", class: "btn-warn", id: "lockdown-btn", "data-advanced": "lockdown", text: "Turn on Lockdown", onclick: function () {
      var turningOn = ctrl.settings.lockdown !== true;
      var effects = turningOn
        ? [
          "Forces Default Engine and Private Files to Local AI only.",
          "Sets Images & Screenshots to Local only and turns off Browser, Desktop, Web Search, and Subagents.",
          "Locks third-party masking ON. Your People & Clients list and folders stay intact."
        ]
        : [
          "Unlocks Stage 5 Routing and Stage 6 settings so you can choose Private Cloud AI (TEE) or Frontier AI (Masked) again.",
          "Always Blocked secrets and Review & Apply stay protected."
        ];
      confirmIn(lockRow, turningOn ? "Turn on Lockdown (Local only)?" : "Turn off Lockdown?", effects, turningOn ? "Yes, turn on Lockdown" : "Yes, turn off Lockdown", function () {
        save({ lockdown: turningOn }, { message: turningOn ? "Lockdown is on (Local only)" : "Lockdown is off" });
      }, lockBtn);
    } });
    var reset = el("button", { type: "button", class: "btn-warn", id: "reset-btn", text: "Reset defaults", onclick: function () {
      var s = ctrl.settings, effects = ["Every setting on this page goes back to its safe default."];
      if (textList(s.custom_strip_terms).length) effects.push(plural(textList(s.custom_strip_terms).length, "People & Clients entry is", "People & Clients entries are") + " removed from your list.");
      if (textList(s.mirror_strict_allowlist).length) effects.push(plural(textList(s.mirror_strict_allowlist).length, "Normal label is", "Normal labels are") + " removed, so those files are Private again.");
      if (textList(s.mirror_strict_additions).length) effects.push(plural(textList(s.mirror_strict_additions).length, "Private label that you added is", "Private labels that you added are") + " removed.");
      if (s.extra_system_prompt) effects.push("Your extra instruction is removed.");
      confirmIn(resetRow, "Reset all settings?", effects.concat("Your folders, files, pending edits and log do not change. You can undo this in Rollback."), "Yes, reset all settings", resetDefaults, reset);
    } });
    [[lockRow, "Lockdown kill-switch", "Forces every engine, Private File, and image strictly onto this computer. You always confirm first.", lockBtn], [resetRow, "Reset defaults", "Sets every setting back to the safe default.", reset]].forEach(function (r) {
      r[0].appendChild(el("div", null, [el("h4", { text: r[1] }), el("p", { class: "small muted", text: r[2] })]));
      r[0].appendChild(r[3]);
      byId("danger-root").appendChild(r[0]);
    });
    syncers.push(function () {
      var on = ctrl.settings.lockdown === true;
      lockBtn.textContent = on ? "Turn off Lockdown" : "Turn on Lockdown";
      lockBtn.setAttribute("aria-pressed", String(on));
    });
  }

  function openAdvanced(id) {
    closeDialogs();
    switchTab("advanced");
    var target = id === "danger" ? byId("danger-title") : byId("advanced-root").querySelector('[data-section="' + id + '"]');
    if (target.tagName === "DETAILS") target.open = true;
    target.scrollIntoView({ block: "start", behavior: smooth() });
    (target.querySelector("summary") || target).focus({ preventScroll: true });
  }

  // Opens one model on the Models tab, and puts the focus on its heading.
  function openModels(id) {
    closeDialogs();
    switchTab("models");
    byId(id).scrollIntoView({ block: "start", behavior: smooth() });
    byId(id).focus({ preventScroll: true });
  }

  // ---- Demo data ----
  // The published demo has no gateway. These made-up lists let you try folders and pending edits.

  // A demo sync uses your labels, the same as a real sync.
  function demoLabels(m) {
    var labels = labelsOf(m), groups = Object.create(null), reasons = Object.create(null);
    ((demoLists.files && has(demoLists.files, m.project_id) && demoLists.files[m.project_id]) || []).forEach(function (f) {
      var row = { path: f.path, found: Boolean(f.reason) };
      if (!isSensitive(row, labels)) return;
      reasons[f.path] = f.reason || "manual_sensitive";
      var g = REASON_GROUPS[f.reason] || groupOf(f.path);
      groups[g] = (groups[g] || []).concat(f.path);
    });
    m.strict_groups = groups;
    m.strict_reasons = reasons;
    m.strict_excluded_count = Object.keys(reasons).length;
  }
  function demoFiles(url) {
    function param(name) { return decodeURIComponent((new RegExp("[?&]" + name + "=([^&]*)").exec(url) || [])[1] || ""); }
    var id = param("project"), q = param("q").toLowerCase(), prefix = param("prefix"), labels = readLabels(), dirs = Object.create(null);
    var reasons = (demoLists.mirrors.filter(function (m) { return m.project_id === id; })[0] || {}).strict_reasons || {}, files = (demoLists.files && has(demoLists.files, id) && demoLists.files[id]) || [];
    function inside(path) { return !prefix || path === prefix || path.indexOf(prefix + "/") === 0; }
    files.forEach(function (f) {
      f.path.split("/").slice(0, -1).forEach(function (part, i, parts) {
        var dir = parts.slice(0, i + 1).join("/");
        if (!inside(dir)) return;
        dirs[dir] = dirs[dir] || { path: dir + "/**", count: 0, sensitive_count: 0 };
        dirs[dir].count += 1;
        if (has(reasons, f.path) && reasons[f.path]) dirs[dir].sensitive_count += 1;
      });
    });
    return { ok: true, project_id: id, total_files: files.length,
      folders: Object.keys(dirs).sort().map(function (k) { return dirs[k]; }).sort(function (a, b) { return b.sensitive_count - a.sensitive_count; }),
      files: files.filter(function (f) { return inside(f.path) && f.path.toLowerCase().indexOf(q) !== -1; }).slice(0, Number(param("limit")) || 60).map(function (f) {
        var reason = has(reasons, f.path) && reasons[f.path] ? reasons[f.path] : null;
        return { path: f.path, is_sensitive: Boolean(reason), reason: reason, manual_sensitive: labelFor(f.path, labels).to === "strict", manual_normal: labelFor(f.path, labels).to === "allow" };
      }) };
  }

  function demoAnswer(url, body) {
    var path = url.split("?")[0], list = demoLists;
    function fail(status, message, data) { var e = new Error(message); e.status = status; e.data = data || {}; return Promise.reject(e); }
    function ok(data) { return new Promise(function (done) { setTimeout(function () { done(clone(data)); }, 220); }); }
    if (path === "/mirrors") return ok({ configured: true, mirrors: list.mirrors });
    // In the demo the first re-check finds the desktop driver, so you can see both states.
    if (path === "/capabilities") return ok(Object.assign({}, ctrl.capabilities, all('dialog[data-window="desktop-setup"]').length ? { desktop_driver: { available: true, name: "macOS Desktop Driver", screen_recording_granted: true, accessibility_granted: true, grant_target_name: "Python", can_request_permission: true } } : null));
    if (path === "/desktop/request-permission") {
      var perm = body && body.permission;
      if (perm !== "screen_recording" && perm !== "accessibility") return fail(400, "Invalid permission.");
      var curD = Object.assign({ screen_recording_granted: false, accessibility_granted: false, grant_target_name: "Python", can_request_permission: true }, capability("desktop_driver") || {});
      var already = perm === "screen_recording" ? curD.screen_recording_granted === true : curD.accessibility_granted === true;
      return ok({ ok: true, permission: perm, prompted: !already, opened_settings: true, already_granted: already, screen_recording_granted: curD.screen_recording_granted, accessibility_granted: curD.accessibility_granted, grant_target_name: curD.grant_target_name || "Python" });
    }
    if (path === "/gliner/run") {
      var g = capability("gliner_learner") || {};
      g.learned_count = Number(g.learned_count || 0) + 2;
      g.last_run_at = new Date().toISOString();
      return ok({ ok: true, new_names_added: 2 });
    }
    if (path === "/mirrors/files") return ok(demoFiles(url));
    if (path === "/proposals") return ok({ configured: true, proposals: list.proposals });
    if (path === "/mirrors/preview") {
      var file = decodeURIComponent((/[?&]path=([^&]*)/.exec(url) || [])[1] || "");
      return ok({ content: (list.notes && has(list.notes, file) && list.notes[file]) || "# Example note\n\nThis is made-up text for the demo.", is_strict: list.mirrors.some(function (m) { return has(m.strict_reasons, file); }), is_allowlisted: labelFor(file, readLabels()).to === "allow" });
    }
    if (path === "/mirrors/sync") {
      var hit = list.mirrors.filter(function (m) { return body.all || m.project_id === body.project_id; }), now = new Date().toISOString();
      hit.forEach(function (m) { m.last_sync_at = now; m.status = "ready"; demoLabels(m); });
      var done = hit.map(function (m) { return { project_id: m.project_id, synced_files: 3, unchanged_files: m.tracked_files - 3 }; });
      return ok(body.all ? { results: done } : done[0]);
    }
    if (path === "/mirrors/remove") {
      list.mirrors = list.mirrors.filter(function (m) { return m.project_id !== body.project_id; });
      return ok({});
    }
    if (path === "/mirrors/encrypt") {
      var en = Boolean(body && body.enable);
      list.mirrors.forEach(function (m) {
        if (!body.project_id || m.project_id === body.project_id) m.encrypted = en;
      });
      ctrl.settings.encrypt_pseudonym_maps = en;
      return ok({ ok: true, enabled: en, encrypt_pseudonym_maps: en, migrated_count: list.mirrors.length, results: list.mirrors.map(function (m) { return { project_id: m.project_id, encrypted: Boolean(m.encrypted), changed: true, generation: Number(m.generation || 1) }; }) });
    }
    var edit = /^\/proposals\/([^/]+)\/(apply|reject)$/.exec(path), item = edit && list.proposals.filter(function (p) { return p.proposal_id === decodeURIComponent(edit[1]); })[0];
    if (item) {
      var clash = item.files.filter(function (f) { return f.has_conflict; }).map(function (f) { return f.relpath; });
      if (edit[2] === "apply" && clash.length && !body.force) return fail(409, "Your real file changed.", { conflict_files: clash, warnings: ["real_file_modified_since_sync"] });
      list.proposals = list.proposals.filter(function (p) { return p !== item; });
      return ok({ applied_files: edit[2] === "apply" ? item.files.map(function (f) { return f.relpath; }) : [], proposal_deleted: true });
    }
    return fail(400, "This is a demo. Open the dashboard in your own Privacy Shield to do this.");
  }

  // ---- Page ----

  function syncControls() {
    syncers.forEach(function (fn) { fn(); });
    syncFoldersEncryptionBadge();
    syncWindows();
    syncLevel();
    renderStatus();
    renderSummaries();
    drawLoop();
  }

  function renderAll() {
    syncControls();
    renderPending();
    renderFolders();
    renderTodo();
    renderActivity();
    renderHealth();
    if (advancedBuilt) renderQuality();
    renderRaw();
  }

  function renderRaw() {
    if (advancedBuilt && byId("adv-raw").open) byId("raw-json").textContent = JSON.stringify(ctrl.settings, null, 2);
  }

  function setHash(name) {
    try { window.history.replaceState(null, "", name ? "#" + name : window.location.pathname + window.location.search); } catch (e) { /* a saved file may not allow it */ }
  }

  function switchTab(id, focus) {
    activeTab = id;
    if (id === "advanced" && !advancedBuilt) { buildAdvanced(); renderAll(); }
    all(".tab-btn[data-tab]").forEach(function (btn) {
      var now = btn.getAttribute("data-tab") === id;
      btn.setAttribute("aria-selected", String(now));
      btn.tabIndex = now ? 0 : -1;
      if (now && focus) btn.focus();
    });
    all(".tab-panel[data-panel]").forEach(function (p) { p.hidden = p.getAttribute("data-panel") !== id; });
    setHash(id === "overview" ? (stage ? "stage-" + stage : "") : id);
    if (id === "activity") { renderActivity(); loadActivity(); }
    if (id === "overview") drawLoop();
  }

  // Opens a stage from another place, and puts the focus on the right heading.
  function goTo(n, id) {
    closeDialogs();
    if (activeTab !== "overview") switchTab("overview");
    if (stage && stage !== n) selectStage(0, false);
    fold([n], false);
    byId(id).scrollIntoView({ block: "start", behavior: smooth() });
    byId(id).focus({ preventScroll: true });
  }

  // `slim` leaves out the log, because the Activity tab reads it from its own address.
  function refreshLive(slim) {
    return request(controlApiBase ? STATE_URL + (slim && !usesApiBase ? "?slim=1" : "") : state.live_api_path + "?limit=500").then(function (data) { applyState(data); });
  }

  function buildPage() {
    var nav = byId("stage-nav");
    STAGES.forEach(function (s, n) {
      nav.appendChild(el("button", { type: "button", "data-stage": n, "aria-pressed": "false", title: n ? s.short : "Show all stages", text: n ? n + " " + s.chip : "All", onclick: function () { selectStage(n, true); } }));
    });
    var tabs = all(".tab-btn[data-tab]");
    tabs.forEach(function (btn, i) {
      btn.addEventListener("click", function () { switchTab(btn.getAttribute("data-tab")); });
      btn.addEventListener("keydown", function (e) {
        var move = e.key === "ArrowRight" ? 1 : (e.key === "ArrowLeft" ? -1 : 0);
        if (!move) return;
        e.preventDefault();
        switchTab(tabs[(i + move + tabs.length) % tabs.length].getAttribute("data-tab"), true);
      });
    });
    buildMasking();
    buildFolderTable();
    buildSettingCards("folder-cards", CARDS.folders);
    buildStrictAllowlist();
    buildSettingCards("mirror-cards", CARDS.mirror);
    buildSettingCards("connector-cards", CARDS.connectors);
    buildSettingCards("tool-cards", CARDS.tools);
    buildModels();
    buildStrictPolicy();
    buildSettingCards("gate-cards", CARDS.gate);
    buildApps();
    buildSettingCards("review-cards", CARDS.review);
    [
      ["models", ["Which model does which job. Select a pill to see its details or to choose another one."]],
      ["activity", ["What your AI asked, what stayed here, and what was hidden. This log stays on this computer.", ["Stripped", "Gone for good."], ["Masked", "Put back on this computer after the answer."]]],
      ["advanced", ["Fine control for experts. The standard choices are safe for most people. Each change is saved at once."]]
    ].forEach(function (t) { fill(byId(t[0] + "-info"), info(t[0].charAt(0).toUpperCase() + t[0].slice(1), t[1])); });
    buildAgentHelp();
    wireFolds();
  }

  function wirePage() {
    all(".chip[data-filter]").forEach(function (chip) {
      chip.addEventListener("click", function () { filterVerdict = chip.getAttribute("data-filter"); logLimit = 50; syncFilterChips(); renderLog(); });
    });
    all("[data-thread-filter]").forEach(function (chip) {
      chip.addEventListener("click", function () { threadFilter = chip.getAttribute("data-thread-filter"); renderThreads(); });
    });
    byId("thread-search").addEventListener("input", function (e) { threadSearch = e.target.value.trim(); renderThreads(); });
    byId("search-input").addEventListener("input", function (e) { filterSearch = e.target.value.trim(); renderLog(); });
    byId("log-more").addEventListener("click", function () { logLimit += 50; renderLog(); });
    byId("clear-filters").addEventListener("click", function () {
      filterVerdict = "all"; filterEntity = ""; filterSearch = "";
      byId("search-input").value = "";
      syncFilterChips(); renderEntityBars(); renderLog();
    });
    byId("blur-btn").addEventListener("click", function () { revealed = !revealed; renderThreads(); });
    askTwice(byId("clear-shield-btn"), "Clear all hidden values?", clearShieldLog);
    all("[data-view]").forEach(function (b) { b.addEventListener("click", function () { showActivity(b.getAttribute("data-view")); }); });
    byId("level-chip").addEventListener("click", function () { openAdvanced("danger"); });
    byId("pending-refresh").addEventListener("click", function () {
      loadList("proposals").then(function () {
        if (live.proposals.state === "ready") showToast(plural(live.proposals.items.length, "pending edit", "pending edits"), false);
      });
    });
    var waiting = 0;
    window.addEventListener("scroll", function () { if (!waiting) waiting = requestAnimationFrame(function () { waiting = 0; spy(); }); }, { passive: true });
    var wasNarrow = narrow();
    window.addEventListener("resize", function () {
      drawLoop();
      if (wasNarrow !== narrow()) { wasNarrow = narrow(); renderActivity(); syncMap(); }
    });
    var refreshBtn = byId("refresh-btn");
    if (!refreshBtn) return;
    refreshBtn.addEventListener("click", function () {
      loadList("mirrors", true);
      loadList("proposals");
      if (activeTab === "activity") loadActivity();
      refreshLive().then(function () { showToast("Up to date", false); }).catch(showError);
    });
    setInterval(function () {
      if (document.hidden || pendingSaves) return;
      loadLists();
      var slim = activeTab === "activity" && activity.state === "ready";
      if (activeTab === "activity") loadActivity();
      refreshLive(slim).catch(function () { /* the next refresh tries again */ });
    }, 15000);
  }

  // First paint uses only the data in this page. The slower lists come after it.
  buildPage();
  wirePage();
  syncFilterChips();
  var start = /^#(?:(models|activity|advanced)|stage-([1-7]))$/.exec(window.location.hash) || [];
  switchTab(start[1] || "overview");
  renderAll();
  selectStage(Number(start[2] || 0), false);
  if (start[1]) setHash(start[1]);
  setTimeout(function () {
    loadLists();
    if (liveWritable && !(ctrl.model_health || {}).checked_at) probeModels(true);
  }, 0);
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
            "browser_allowed_domains": [],
            "openweight_zdr_model": "gemma4-31b",
            "tee_provider": "tinfoil",
            "tee_proxy_url": "http://127.0.0.1:3301/v1",
            "gliner_auto_learn_enabled": True,
        },
        "advisor": {
            "active_option": "frontier_masked",
            "summary_headline": (
                "Choose the engine that fits each task: Local AI for Private Files and offline work, "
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
                    "leaves_machine": "Runs strictly on this computer. Files, screenshots, web synthesis, and Private Files stay local.",
                    "best_for": [
                        "Private Files: personal, health, finance & HR notes",
                        "Web Search synthesis & PII-scrubbed fact lookup",
                        "Vision/OCR document reading on this computer",
                        "Optional local Browser & Desktop add-on (Lane 2)",
                    ],
                    "tradeoff": "Lower multi-file coding/reasoning ceiling than frontier models; ideal for Private Files and Safe Tools.",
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
                        "Opt-in Private Files handling when Local AI is not strong enough (use Tinfoil or Maple Verified E2EE)",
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
                    "leaves_machine": "Only masked stand-ins from the Masked Mirror leave (secrets, bank accounts, IDs, cards, local paths, and Private Files stay blocked); real details are restored locally.",
                    "best_for": [
                        "Complex multi-repo coding, debugging & architecture reviews",
                        "Cross-note knowledge vault synthesis & project planning",
                        "Nuanced multilingual reasoning with OS-sandboxed mirror edits",
                    ],
                    "tradeoff": "Higher latency per multi-turn run than single-shot cloud; Private Files stay on Local AI (or opt-in Private Cloud AI (TEE)).",
                    "settings_patch": {"default_engine": "frontier_masked"},
                    "active": True,
                },
            ],
            "benchmarks": [
                {"surface": "Private Files (health, tax, diary)", "local": "Local only", "openweight_zdr": "Opt-in Private Cloud (TEE)", "masked_frontier": "Blocked (stays Local only)", "winner": "local_only", "winner_label": "Local AI", "guidance": "Private Files stay on Local AI by default, or opt into Private Cloud AI (TEE). Never sent to Frontier."},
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


def _stage_markup(number: int, title: str, body: str, *, extra: str = "") -> str:
    """One foldable stage of the Overview: number, title, `(i)`, a one-line status and its settings."""
    sid = f"stage-{number}"
    return f"""
        <section class="stage" data-stage="{number}" aria-labelledby="{sid}-title">
          <div class="stage-head"><span class="num" aria-hidden="true">{number}</span><h2 id="{sid}-title" tabindex="-1">{title}</h2><span id="{sid}-info" class="bare"></span>{extra}<span id="{sid}-sum" class="stage-sum"></span><button class="icon-btn fold" type="button" aria-expanded="true" aria-controls="{sid}-body" aria-label="Show or hide {title}"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 5l7 7-7 7"></path></svg></button></div>
          <div class="stage-body" id="{sid}-body">{body}</div>
        </section>"""


_STAGES_MARKUP = "".join(
    (
        _stage_markup(1, "Masking &amp; Always Blocked", '<div id="masking-root"></div>'),
        _stage_markup(
            2,
            "Masked Folders &amp; Private Files",
            """
            <section class="row full" aria-labelledby="folders-title">
              <div class="ttl"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 18.5V6a1.5 1.5 0 011.5-1.5H9l2.2 2.500h8.300A1.5 1.5 0 0121 8.500v10a1.5 1.5 0 01-1.500 1.500h-15A1.5 1.5 0 013 18.500z"></path></svg><h3 id="folders-title" tabindex="-1">Masked folders</h3><span id="folders-enc-badge" class="badge b-local" hidden title="Pseudonym maps encrypted at rest (AES-256-GCM)"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 11h10a2 2 0 0 1 2 2v5.5a2 2 0 0 1 -2 2h-10a2 2 0 0 1 -2 -2v-5.5a2 2 0 0 1 2 -2zM8 11V7.5a4 4 0 018 0V11M12 15v2"></path></svg>Encrypted</span></div>
              <div id="folders-root"></div>
            </section>
            <div id="folder-cards"></div>
            <div id="strict-allowlist-root"></div>""",
        ),
        _stage_markup(3, "Masked Mirror &amp; Sandbox", '<div id="mirror-cards"></div>', extra='<span class="badge b-off">Fresh copy every turn</span>'),
        _stage_markup(
            4,
            "Safe Tools",
            """
            <div id="connector-cards"></div>
            <div id="tool-cards"></div>""",
        ),
        _stage_markup(5, "Routing &amp; Private Files", '<div id="strict-policy-root"></div><div id="gate-cards"></div>'),
        _stage_markup(6, "Agents, Tools &amp; Optional Local Add-ons", '<div id="apps-root"></div>'),
        _stage_markup(
            7,
            "Review &amp; Apply",
            """
            <section class="row full" aria-labelledby="pending-title">
              <div class="line"><h3 id="pending-title" tabindex="-1">Pending edits</h3><span id="pending-count" class="badge b-ask" hidden></span><span class="grow"></span><button id="pending-refresh" class="btn-quiet" type="button">Check for edits</button></div>
              <div id="pending-root" class="edits"></div>
            </section>
            <div id="review-cards"></div>""",
        ),
    )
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
    """Render the self-contained, CSP-hardened dashboard (Overview, Models, Activity, Advanced).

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
        if not isinstance(control_state, Mapping):
            eff_control_state["settings"] = {**eff_control_state["settings"], "local_chat_model": "qwen4-q4"}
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
    }
    if is_demo and not safe_ctrl_token:
        payload["demo_lists"] = build_synthetic_demo_lists()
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
    setup_link = f'<a id="setup-link" class="btn" href="{setup_href}">Setup Wizard (/setup)</a>' if setup_href else ""
    refresh_button = '<button id="refresh-btn" class="btn" type="button">Refresh</button>' if safe_live_path else ""
    preview_note = (
        ""
        if safe_ctrl_token
        else (
            '<p class="preview-note">This is a preview with example settings. Try every control. Nothing is saved.</p>'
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
      <svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7.500 3v5.500c0 4.600-3.200 8-7.500 9.500-4.300-1.500-7.500-4.900-7.500-9.500V6z"></path><path d="M8.800 12l2.200 2.200 4.200-4.400"></path></svg>
      <div>
        <h1>{safe_title}</h1>
        <div class="subtitle">{safe_sub}</div>
      </div>
    </div>
    <div class="header-actions">
      <button id="level-chip" class="level" type="button"></button>
      {mode_pill}
      <button id="agent-btn" class="btn" type="button">Edit with AI agent</button>
      {setup_link}
      {refresh_button}
    </div>
  </header>
  {preview_note}

  <section id="todo" class="todo" aria-label="To do" hidden></section>

  <nav class="tab-nav" role="tablist" aria-label="Privacy Shield sections">
    <button class="tab-btn" id="tab-overview" role="tab" aria-controls="panel-overview" aria-selected="true" data-tab="overview" type="button">Overview<span id="tab-pending" class="tab-count" hidden></span></button>
    <button class="tab-btn" id="tab-models" role="tab" aria-controls="panel-models" aria-selected="false" data-tab="models" type="button">Models</button>
    <button class="tab-btn" id="tab-activity" role="tab" aria-controls="panel-activity" aria-selected="false" data-tab="activity" type="button">Activity</button>
    <button class="tab-btn" id="tab-advanced" role="tab" aria-controls="panel-advanced" aria-selected="false" data-tab="advanced" type="button">Advanced</button>
  </nav>

  <main>
  <div class="tab-panel" id="panel-overview" role="tabpanel" aria-labelledby="tab-overview" data-panel="overview">
    <div class="workbench" id="workbench">
      <figure class="loop" aria-label="Privacy map">
        <div id="loop-svg"></div>
        <div id="status-strip" class="status-strip" role="group" aria-label="Live status"></div>
      </figure>

      <div id="stages">
        <div class="stage-bar">
          <div id="stage-nav" class="stage-nav" role="group" aria-label="Choose a stage"></div>
          <button id="fold-all" class="btn-quiet" type="button">Fold all</button>
          <button id="map-btn" class="icon-btn" type="button" aria-pressed="true" aria-label="Hide the map"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 4L3.500 6.500v13L9 17l6 2.500 5.500-2.500V4L15 6.500zM9 4v13M15 6.500v13"></path></svg></button>
        </div>
{_STAGES_MARKUP}
      </div>
    </div>
  </div>

  <div class="tab-panel" id="panel-models" role="tabpanel" aria-labelledby="tab-models" data-panel="models" hidden>
    <div class="page-head"><h2>Models</h2><span id="models-info" class="bare"></span><div class="key"><span><i></i>This computer</span><span><i class="k-tee"></i>Private Cloud (TEE)</span></div><span id="models-tools" class="bare"></span></div>
    <div id="models-root"></div>
  </div>

  <div class="tab-panel" id="panel-activity" role="tabpanel" aria-labelledby="tab-activity" data-panel="activity" hidden>
    <div class="page-head">
      <h2>Activity</h2><span id="activity-info" class="bare"></span>
      <div class="seg" role="group" aria-label="View">
        <button data-view="threads" type="button">Threads</button>
        <button data-view="charts" type="button">Charts</button>
        <button data-view="log" type="button">Audit log</button>
      </div>
      <span id="generated-at" class="small muted"></span>
      <button id="clear-shield-btn" class="btn-quiet end" type="button">Clear local log</button>
    </div>
    <div id="kpi-grid" class="kpis"></div>

    <section data-view-panel="threads" aria-label="Threads">
      <div class="view-head">
        <p id="thread-note" class="small muted"></p>
        <button id="blur-btn" class="btn" type="button" aria-pressed="false"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"></path><circle cx="12" cy="12" r="3"></circle></svg><span id="blur-label">Reveal real values</span></button>
      </div>
      <div class="inspector">
        <div class="thread-side">
          <div class="thread-tools">
            <input id="thread-search" class="text-input" type="search" aria-label="Search threads" placeholder="Search threads, models or PERSON_1">
            <div class="filters">
              <button class="chip" data-thread-filter="all" type="button">All</button>
              <button class="chip" data-thread-filter="hidden" type="button">Hidden items</button>
              <button class="chip" data-thread-filter="sent" type="button">Sent</button>
              <button class="chip" data-thread-filter="local" type="button">Kept local</button>
              <button class="chip" data-thread-filter="stopped" type="button">Stopped</button>
              <span id="thread-count" class="small muted" role="status"></span>
            </div>
          </div>
          <div id="thread-list" class="thread-list" role="group" aria-label="Threads"></div>
        </div>
        <div id="thread-detail" class="thread-detail" role="region" aria-label="Thread details"></div>
      </div>
    </section>

    <div class="panels" data-view-panel="charts" hidden>
      <section>
        <h3>Last 14 days</h3>
        <div class="legend">
          <span><i class="swatch c-local"></i>Kept local</span>
          <span><i class="swatch c-schema"></i>Local Math</span>
          <span><i class="swatch c-cloud"></i>Sent (masked)</span>
          <span><i class="swatch c-blocked"></i>Stopped</span>
          <span><i class="swatch c-error"></i>Error</span>
        </div>
        <div id="timeline-box"></div>
      </section>
      <section><h3>Why requests were stopped</h3><div id="block-reasons"></div></section>
      <section><h3>What was hidden</h3><p class="card-hint">Select a type to see its requests in the audit log.</p><div id="entity-bars"></div></section>
      <section><h3>Where requests went</h3><div id="tier-breakdown"></div></section>
    </div>

    <section data-view-panel="log" aria-label="Audit log" hidden>
      <div class="toolbar">
        <div class="filters">
          <button class="chip" data-filter="all" type="button">All</button>
          <button class="chip" data-filter="blocked" type="button">Stopped</button>
          <button class="chip" data-filter="kept_local" type="button">Kept local</button>
          <button class="chip" data-filter="perm_stripped" type="button">Stripped for good</button>
          <button class="chip" data-filter="airlock_cloud" type="button">Sent (masked)</button>
          <button class="chip" data-filter="schema_sql" type="button">Local Math</button>
          <button class="chip" data-filter="strict" type="button">Sensitive</button>
        </div>
        <div class="inline-form">
          <input id="search-input" class="text-input" type="search" aria-label="Search the log" placeholder="Search the log">
          <button id="clear-filters" class="btn" type="button">Clear filters</button>
        </div>
      </div>
      <p id="log-count" class="card-hint" role="status"></p>
      <div class="table-wrap">
        <table class="log">
          <thead><tr><th>Time (UTC)</th><th>Result</th><th>Hidden details</th><th>What left this computer</th></tr></thead>
          <tbody id="log-body"></tbody>
        </table>
      </div>
      <button id="log-more" class="btn-quiet" type="button" hidden>Show more</button>
    </section>
  </div>

  <div class="tab-panel" id="panel-advanced" role="tabpanel" aria-labelledby="tab-advanced" data-panel="advanced" hidden>
    <div class="page-head"><h2>Advanced</h2><span id="advanced-info" class="bare"></span></div>
    <div id="advanced-root"></div>
    <section class="danger" aria-labelledby="danger-title">
      <h3 id="danger-title" tabindex="-1">Safety &amp; Lockdown</h3>
      <div id="danger-root"></div>
    </section>
  </div>
  </main>

  <footer class="foot">
    <span>AI Privacy Kit ({DASHBOARD_SCHEMA_VERSION})</span>
    <span>This page loads nothing from the internet.</span>
  </footer>
</div>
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
