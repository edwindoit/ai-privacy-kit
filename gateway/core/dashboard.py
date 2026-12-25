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
            "selected_model": "local-digest-model",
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
            "leaves_machine_summary": "0 bytes left this computer. Your Never-Send Words were removed before approval.",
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
                _item("IBAN", "DEMO-BANK-ACCOUNT-0001"),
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
                _item("NATIONAL_ID", "DEMO-ID-0000"),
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
                _item("SECRET", "demo-password-not-real"),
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
    "desktop_driver": {"available": True, "name": "macOS Accessibility + Local Vision", "permissions_hint": ""},
    "web_search": {"backend": "duckduckgo", "backends": ["duckduckgo", "searxng", "brave"]},
    "gliner_learner": {
        "installed": True,
        "scheduled": True,
        "last_run_at": "2026-12-22T02:30:00Z",
        "learned_count": 451,
        "can_run_now": True,
    },
    "recommended_tee_model": "google/gemma-4-31b-it:tee",
    "tee_models": [
        {
            "id": "google/gemma-4-31b-it:tee",
            "tee_verified": True,
            "recommended": True,
            "summary": "Strong daily model in an encrypted enclave",
        },
        {"id": "deepseek/deepseek-v4-pro", "tee_verified": False, "recommended": False, "summary": "Strongest reasoning"},
        {"id": "z-ai/glm-5.3", "tee_verified": False, "recommended": False, "summary": "Fast daily balance"},
        {"id": "deepseek/deepseek-v4.1-flash-1214", "tee_verified": False, "recommended": False, "summary": "Fastest and lowest cost"},
        {"id": "moonshotai/kimi-k3.1-pro", "tee_verified": False, "recommended": False, "summary": "Best for long documents"},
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
            if k_low in ("custom_strip_terms", "mirror_strict_allowlist", "mirror_strict_additions", "strict_excluded_files"):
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
  --bg: #ffffff;
  --surface: #ffffff;
  --surface-2: #eef3f1;
  --border: #cbd8d4;
  --text: #1d2b29;
  --muted: #526661;
  --accent: #1c6b5a;
  --accent-ink: #ffffff;
  --accent-soft: #e3efeb;
  --marker: #ffe39a;
  --marker-ink: #4a3500;
  --tape: #1d2b29;
  --tape-ink: #ffffff;
  --good: #1c6b5a;
  --good-soft: #dfeeea;
  --info: #2b5f8f;
  --info-soft: #e0ebf6;
  --ask: #805000;
  --ask-soft: #fbf0d8;
  --warn: #a33a2c;
  --warn-soft: #fbe7e3;
  --violet: #6a4fa3;
  --violet-soft: #ebe5f7;
  --r: 10px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #141c1d;
    --surface: #1a2325;
    --surface-2: #232f31;
    --border: #3d4f51;
    --text: #e8efed;
    --muted: #a6b7b3;
    --accent: #7fd0b8;
    --accent-ink: #10231e;
    --accent-soft: #21383a;
    --marker: #5c4a17;
    --marker-ink: #ffe9b0;
    --tape: #e8efed;
    --tape-ink: #141c1d;
    --good: #8bd6bf;
    --good-soft: #213d38;
    --info: #9cc5ec;
    --info-soft: #20374b;
    --ask: #f0c675;
    --ask-soft: #3b3220;
    --warn: #f3a598;
    --warn-soft: #452a26;
    --violet: #c5b2ee;
    --violet-soft: #372e4d;
  }
}
* { box-sizing: border-box; min-width: 0; }
[hidden] { display: none !important; }
html { scroll-padding-top: 70px; }
html, body {
  margin: 0; padding: 0; background: var(--bg); color: var(--text);
  font-family: var(--sans); font-size: 15px; line-height: 1.5; -webkit-font-smoothing: antialiased;
}
h1, h2, h3, h4, h5, p, dl, dd { margin: 0; }
h1, h2, h3, h4 { letter-spacing: -0.01em; line-height: 1.25; text-wrap: balance; }
h3 { font-size: 16px; } h4 { font-size: 15px; }
button, input, select, textarea { font: inherit; color: inherit; }
button { cursor: pointer; }
button:disabled { cursor: not-allowed; }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
.wrap { max-width: 1280px; margin: 0 auto; padding: 18px 20px 56px; }
.muted { color: var(--muted); }
.small { font-size: 13.5px; }
.mono { font-family: var(--mono); font-size: 12.5px; }
.stack > * + * { margin-top: 14px; }
.i { flex: none; width: 18px; height: 18px; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }

header.top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px 20px; }
.brand { display: flex; align-items: center; gap: 11px; }
.brand .i { width: 30px; height: 30px; color: var(--accent); }
h1 { font-size: 20px; }
.subtitle { color: var(--muted); font-size: 13.5px; }
.header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 11px; border-radius: 99px; font-size: 13px; background: var(--surface-2); color: var(--muted); }
.pill.live { color: var(--good); background: var(--good-soft); }
.pill.demo { color: var(--ask); background: var(--ask-soft); }
.dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; display: inline-block; flex: none; }
.preview-note { margin-top: 8px; font-size: 13.5px; color: var(--muted); }

.btn, .btn-primary, .btn-quiet, .btn-warn {
  display: inline-flex; align-items: center; justify-content: center; gap: 7px; min-height: 38px; padding: 6px 14px; border-radius: var(--r);
  font-size: 14px; font-weight: 600; white-space: nowrap; text-decoration: none; border: 1px solid var(--border); background: transparent; color: var(--text); transition: background .15s, border-color .15s;
}
.btn:hover:not(:disabled) { border-color: var(--accent); }
.btn[aria-pressed="true"] { background: var(--accent-soft); color: var(--accent); }
.btn-primary { background: var(--accent); color: var(--accent-ink); border-color: transparent; }
.btn-primary:hover:not(:disabled) { filter: brightness(1.08); }
.btn-quiet { border-color: transparent; color: var(--accent); padding: 6px 9px; }
.btn-quiet:hover:not(:disabled) { background: var(--accent-soft); }
.btn-warn { border-color: currentColor; color: var(--warn); }
.btn-warn:hover:not(:disabled) { background: var(--warn-soft); }
.btn:disabled, .btn-primary:disabled, .btn-quiet:disabled, .btn-warn:disabled { opacity: .5; }
.btn .i, .btn-primary .i { width: 16px; height: 16px; }
[aria-disabled="true"] { opacity: .5; cursor: progress; }
.link-btn { border: 0; background: none; padding: 0; color: var(--accent); font-weight: 600; font-size: 14px; text-align: left; }
.link-btn:hover { text-decoration: underline; text-underline-offset: 3px; }

.tips { margin-top: 14px; padding: 10px 14px 12px; border-radius: var(--r); background: var(--surface-2); }
.tips-head { display: flex; align-items: center; gap: 8px; font-size: 13.5px; font-weight: 650; }
.tips-head .i { color: var(--accent); }
.tips-head .link-btn { margin-left: auto; font-size: 13.5px; }
.tip-list { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px 0; margin: 8px 0 0; padding: 0; list-style: none; }
.tip { position: relative; display: flex; flex-direction: column; align-items: flex-start; gap: 6px; padding: 0 34px 0 16px; border-left: 1px solid var(--border); font-size: 13.5px; }
.tip:nth-child(3n+1) { padding-left: 0; border-left: 0; }
.tip strong { display: flex; gap: 7px; font-size: 14px; line-height: 1.35; }
.tip strong .dot { margin-top: 6px; }
.tip-diff { display: grid; gap: 4px; line-height: 1.4; color: var(--muted); }
.tip-diff dt { display: inline; margin-right: 5px; font-weight: 650; } .tip-diff dd { display: inline; } .tip-diff .up dt { color: var(--good); } .tip-diff .up dd { color: var(--text); }
.tip-go { min-height: 32px; margin-top: auto; padding: 3px 12px; font-size: 13.5px; background: var(--surface); color: var(--accent); }
.tip-x { position: absolute; top: -6px; right: 2px; width: 32px; height: 32px; border: 0; border-radius: 50%; background: none; color: var(--muted); font-size: 18px; line-height: 1; }
.tip-x:hover { color: var(--text); background: var(--border); }

.tab-nav { display: flex; gap: 4px; margin: 14px 0 18px; border-bottom: 1px solid var(--border); }
.tab-btn { position: relative; min-height: 44px; padding: 6px 16px; border: 0; background: none; color: var(--muted); font-size: 15.5px; font-weight: 600; }
.tab-btn:hover { color: var(--text); }
.tab-btn[aria-selected="true"] { color: var(--accent); }
.tab-btn[aria-selected="true"]::after { content: ""; position: absolute; left: 8px; right: 8px; bottom: -1px; height: 3px; border-radius: 3px 3px 0 0; background: var(--accent); }
.tab-btn:focus-visible { outline-offset: -3px; }
.tab-count { display: inline-block; min-width: 20px; margin-left: 6px; padding: 0 6px; border-radius: 99px; background: var(--ask-soft); color: var(--ask); font-size: 12.5px; line-height: 20px; }

/* ---- Overview: loop on the left, settings on the right ---- */
.workbench { display: grid; grid-template-columns: minmax(0, 540px) minmax(0, 1fr); gap: 26px; align-items: start; }
.loop { position: sticky; top: 12px; margin: 0; padding: 10px; border: 1px solid var(--border); border-radius: var(--r); background: var(--surface); }
.loop figcaption { padding: 7px 4px 0; font-size: 13.5px; color: var(--muted); min-height: 3em; }
svg.arch { display: block; width: 100%; height: auto; max-height: calc(100vh - 150px); margin-inline: auto; font: 12.5px var(--sans); }
.arch text { fill: var(--text); pointer-events: none; }
.arch .h { font-weight: 650; font-size: 13px; } .arch .s, .arch .e { fill: var(--muted); }
.arch .j { fill: var(--info); font-weight: 650; font-size: 13px; } .arch .x { fill: var(--warn); }
.arch .n { fill: var(--accent-ink); font-weight: 700; font-size: 12px; } .arch .w8 { fill: var(--ask); font-weight: 650; }
.arch .t-good { fill: var(--good); } .arch .t-ask { fill: var(--ask); } .arch .t-warn { fill: var(--warn); }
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
.ln { fill: none; stroke: var(--muted); stroke-width: 1.7; }
.wire { pointer-events: none; }
.wire.now .ln { stroke: var(--accent); stroke-width: 2.3; } .arch .wire.now .e { fill: var(--accent); }
.node { cursor: pointer; outline: none; }
.node:hover .bx { stroke: var(--accent); }
.node:hover .frame { stroke: var(--accent); }
.node.now .bx { stroke: var(--accent); stroke-width: 2; fill: color-mix(in srgb, var(--accent) 9%, var(--bg)); }
.node.now .frame { stroke: var(--accent); stroke-width: 3; fill: color-mix(in srgb, var(--accent) 7%, var(--bg)); }
.node.now .tag { fill: color-mix(in srgb, var(--accent) 24%, var(--bg)); }
.node.now .jail { stroke-width: 3.25; fill: color-mix(in srgb, var(--info) 14%, transparent); }
.node:focus-visible .bx, .node:focus-visible .frame, .node:focus-visible .jail { stroke: var(--accent); stroke-width: 3.5; }
.status-strip { display: flex; flex-wrap: wrap; gap: 3px 16px; margin-top: 8px; padding: 9px 4px 0; border-top: 1px solid var(--border); font-size: 13px; color: var(--muted); }
.status-strip span { display: inline-flex; align-items: center; gap: 6px; }
.is-good { color: var(--good); } .is-ask { color: var(--ask); } .is-warn { color: var(--warn); } .is-idle { color: var(--muted); }

.stage-nav { position: sticky; top: 0; z-index: 8; display: grid; grid-template-columns: repeat(4, auto); gap: 4px; margin: 0 0 12px; padding: 8px 0; background: var(--bg); }
.stage-nav button { min-height: 34px; padding: 4px 7px; border: 1px solid var(--border); border-radius: 99px; background: var(--bg); color: var(--muted); font-size: 12.5px; font-weight: 600; white-space: nowrap; }
.stage-nav button:hover { color: var(--text); border-color: var(--accent); }
.stage-nav button[aria-pressed="true"] { background: var(--accent); border-color: transparent; color: var(--accent-ink); }
.stage-nav button.spy { color: var(--accent); border-color: var(--accent); }
.stage-nav button:focus-visible { outline-offset: -3px; }

.stage { border: 1px solid var(--border); border-radius: 12px; background: var(--surface); padding: 18px 20px 4px; }
.stage, .stage h2, .stage h3, .stage h4 { scroll-margin-top: 100px; }
.stage + .stage { margin-top: 18px; }
.stage-head { display: grid; grid-template-columns: 28px 1fr; gap: 0 11px; margin-bottom: 14px; }
.stage-head .num { display: grid; place-items: center; width: 28px; height: 28px; border-radius: 50%; background: var(--accent); color: var(--accent-ink); font-size: 14px; font-weight: 700; }
.stage-head h2 { font-size: 20px; line-height: 28px; }
.stage-head h2:focus, .set h3:focus, .set h4:focus { outline: none; }
.stage-head p { grid-column: 2; margin-top: 2px; font-size: 14px; color: var(--muted); }
.set { padding: 16px 0; border-top: 1px solid var(--border); }
.set-head { position: relative; display: flex; flex-wrap: wrap; align-items: center; gap: 4px 9px; }
.set-head > .btn, .set-head > .switch { margin-left: auto; }
.info > summary { position: relative; display: grid; place-items: center; width: 20px; height: 20px; border: 1.5px solid var(--muted); border-radius: 50%; color: var(--muted); font: italic 700 12.5px/1 Georgia, serif; cursor: pointer; list-style: none; }
.info > summary::-webkit-details-marker { display: none; } .info > summary::before { content: ""; position: absolute; inset: -9px; }
.info > summary:hover, .info[open] > summary { border-color: var(--accent); color: var(--accent); }
.info-pop { position: absolute; z-index: 6; top: calc(100% + 7px); left: 0; width: min(100%, 440px); padding: 11px 14px; border: 1px solid var(--border); border-radius: var(--r); background: var(--bg); box-shadow: 0 8px 28px rgba(0,0,0,.18); font-size: 13.5px; font-weight: 400; }
.set-desc { margin-top: 3px; font-size: 14px; color: var(--muted); max-width: 68ch; }
.set .control { margin-top: 10px; }
.set .control + .control { margin-top: 18px; }
.control-label { font-size: 14px; font-weight: 600; margin-bottom: 6px; }
.control-hint { margin-top: 7px; font-size: 13.5px; color: var(--muted); }
.control-hint b { color: var(--text); font-weight: 600; }
.trade { display: block; font-size: 13.5px; color: var(--muted); line-height: 1.42; }

.cue { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 2px 12px; font-size: 12.5px; color: var(--muted); }
.cue > span { display: inline-flex; align-items: center; gap: 3px; white-space: nowrap; }
.cue i { width: 7px; height: 7px; border-radius: 50%; border: 1.25px solid var(--muted); opacity: .55; }
.cue i.on { background: var(--accent); border-color: var(--accent); opacity: 1; }
.cue .conv i.on { background: var(--info); border-color: var(--info); }
.cue em { margin-right: 3px; font-style: normal; }

.badges { display: flex; flex-wrap: wrap; gap: 6px; }
.badge { display: inline-block; white-space: nowrap; padding: 1px 9px; border-radius: 99px; font-size: 12.5px; font-weight: 600; line-height: 1.6; }
.b-device, .b-local { background: var(--good-soft); color: var(--good); }
.b-masked, .b-cloud { background: var(--info-soft); color: var(--info); }
.b-ask, .b-error { background: var(--ask-soft); color: var(--ask); }
.b-auto, .b-schema { background: var(--violet-soft); color: var(--violet); }
.b-warn, .b-blocked { background: var(--warn-soft); color: var(--warn); }
.b-off { background: var(--surface-2); color: var(--muted); }

.seg { display: grid; grid-auto-flow: column; grid-auto-columns: 1fr; gap: 3px; padding: 3px; border-radius: var(--r); background: var(--surface-2); }
.seg button { min-height: 38px; padding: 5px 7px; border: 0; border-radius: 8px; background: transparent; color: var(--muted); font-size: 13.5px; font-weight: 600; line-height: 1.25; }
.seg button:hover:not(:disabled) { color: var(--text); }
.seg button[aria-pressed="true"] { background: var(--accent); color: var(--accent-ink); }
.seg button:disabled { opacity: .5; }
.seg.seg-s { flex: none; }
.seg.seg-s button { min-height: 32px; padding: 3px 10px; font-size: 13px; white-space: nowrap; }
.picks { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 178px), 1fr)); gap: 8px; }
.picks.two { grid-template-columns: repeat(auto-fit, minmax(min(100%, 250px), 1fr)); }
.pick { display: grid; grid-template-columns: 18px 1fr 18px; grid-template-rows: auto 1fr auto; gap: 4px 9px; align-items: start; padding: 11px 12px; text-align: left; border: 1px solid var(--border); border-radius: var(--r); background: var(--surface); }
.pick:hover:not(:disabled) { border-color: var(--accent); }
.pick .i { margin-top: 1px; color: var(--accent); }
.pick b { font-size: 14px; font-weight: 650; line-height: 1.4; }
.pick .trade, .pick .cue { grid-column: 1 / -1; }
.pick .cue { margin-top: 3px; }
.pick .radio { width: 17px; height: 17px; margin-top: 1px; border: 1.5px solid var(--muted); border-radius: 50%; }
.pick[aria-pressed="true"] { border-color: var(--accent); box-shadow: inset 0 0 0 1px var(--accent); background: color-mix(in srgb, var(--accent) 8%, var(--bg)); }
.pick[aria-pressed="true"] .radio { border: 5px solid var(--accent); }
.pick:disabled { opacity: .5; }
.pick.model { grid-template-columns: 1fr 18px; } .pick.model b { font-size: 12.5px; overflow-wrap: anywhere; } .steps .picks { margin-top: 8px; } .steps code { overflow-wrap: anywhere; }
.pick .badge { grid-column: 1 / -1; justify-self: start; }
.picks.one { grid-template-columns: minmax(0, 1fr); }
@media (min-width: 561px) {
  .picks.one > .pick { grid-template-columns: 18px minmax(0, 1fr) auto 18px; grid-template-rows: auto auto; }
  .picks.one > .pick .cue { grid-column: 3; grid-row: 1; margin-top: 2px; } .picks.one > .pick .radio { grid-column: 4; grid-row: 1; }
  .picks.one > .pick .trade, .picks.one > .pick .badge { grid-column: 2 / -1; }
}
.sub-picks { display: grid; gap: 8px; margin: 0 0 0 12px; padding-left: 14px; border-left: 2px solid var(--accent); }
.sub-picks .pick { grid-template-columns: 1fr 18px; }

.switch-row { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
.switch-row .control-label { margin: 0; }
.switch-row .control-hint { margin-top: 2px; }
.switch { flex: none; position: relative; width: 46px; height: 28px; padding: 0; border: 0; border-radius: 99px; background: var(--muted); transition: background .18s; }
.switch::before { content: ""; position: absolute; inset: -8px; }
.switch::after { content: ""; position: absolute; top: 4px; left: 4px; width: 20px; height: 20px; border-radius: 50%; background: #fff; transition: transform .18s; }
.switch[aria-checked="true"] { background: var(--accent); }
.switch[aria-checked="true"]::after { transform: translateX(18px); }
.switch:disabled { opacity: .45; }

.soft { padding: 12px 14px; border-radius: var(--r); background: var(--surface-2); font-size: 14px; }
.soft .set-head { font-weight: 650; } .soft .set-head .i { color: var(--accent); }
.soft p { margin-top: 3px; color: var(--muted); font-size: 13.5px; }
.why { margin-top: 10px; }
.why { background: var(--good-soft); } .why .set-head { color: var(--good); } .why p { color: var(--text); }
.engine { display: grid; grid-template-columns: minmax(0, 1fr); gap: 6px; margin-top: 11px; }
.engine-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 4px 10px; font-size: 14px; font-weight: 600; }
.engine-name { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 8px; font-size: 14px; } .engine-name .mono { color: var(--muted); }
.engine .engine, .engine .field-help, .engine .code { margin-top: 0; }
.engine .code pre { padding-top: 12px; }
.group-head { padding: 16px 0 0; border-top: 1px solid var(--border); } .group-head h3 { font-size: 17px; }
.surface { margin-top: 12px; padding: 14px 16px 16px; border: 1px solid var(--border); border-radius: 12px; } .surface:last-child { margin-bottom: 16px; }
.learner { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 14px; min-height: 38px; margin-top: 6px; } .learner .facts { align-items: center; }
.spin { width: 14px; height: 14px; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: turn .8s linear infinite; }
@keyframes turn { to { transform: rotate(360deg); } }
.soft.warn { background: var(--ask-soft); color: var(--ask); } .soft.warn p { color: inherit; }
.set > .soft + *, .set > .control + .soft, .set > .control + .soft[hidden] + .stale-bar { margin-top: 12px; }
.mask-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px 24px; margin-top: 14px; }
.mask-cell .name { display: flex; align-items: center; gap: 7px; margin-bottom: 5px; font-size: 14px; font-weight: 600; }
.mask-cell .name .i { width: 16px; height: 16px; color: var(--muted); }
.mask-cell .seg button { padding: 3px 6px; }
.mask-cell .seg button[data-value="allow"][aria-pressed="true"] { background: var(--ask); color: var(--bg); }
.legend-rows { display: grid; gap: 5px; margin-top: 12px; font-size: 13.5px; }
.legend-rows > div { display: grid; grid-template-columns: 46px 1fr auto; gap: 2px 10px; align-items: baseline; }
.legend-rows dt { font-weight: 650; } .legend-rows dd { color: var(--muted); }

.word-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 9px; }
.word-chip { display: inline-flex; align-items: center; gap: 2px; max-width: 100%; padding: 1px 3px 1px 11px; border-radius: 99px; background: var(--marker); color: var(--marker-ink); font-size: 13.5px; overflow-wrap: anywhere; }
.word-chip button { border: 0; background: none; font-size: 17px; line-height: 1; padding: 6px 8px; }
.care { margin-top: 9px; font-size: 13.5px; }
.care summary, .plain summary { display: inline-block; padding: 3px 0; cursor: pointer; color: var(--accent); font-weight: 600; font-size: 13.5px; }
.steps { display: grid; gap: 12px; margin: 12px 0 0; padding: 0; list-style: none; counter-reset: n; }
.steps > li { display: grid; grid-template-columns: 22px minmax(0, 1fr); gap: 0 10px; counter-increment: n; font-size: 14px; }
.steps > li::before { content: counter(n); display: grid; place-items: center; width: 22px; height: 22px; border-radius: 50%; background: var(--surface-2); font-size: 12.5px; font-weight: 650; }
.steps .filters { margin-top: 7px; }
.ram { width: 100%; margin-top: 6px; border-collapse: collapse; font-size: 13.5px; line-height: 1.45; }
.ram th, .ram td { padding: 6px 10px 6px 0; border-top: 1px solid var(--border); text-align: left; vertical-align: top; } .ram th { white-space: nowrap; } .ram td { color: var(--muted); } .ram b { display: block; color: var(--text); font-weight: 600; }
.svc { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 150px), 1fr)); gap: 8px 14px; margin-top: 12px; font-size: 13.5px; }
.svc > div > span { display: flex; align-items: center; gap: 6px; }

.feed { display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; }
.empty { padding: 20px 16px; border-radius: var(--r); background: var(--surface-2); color: var(--muted); text-align: center; font-size: 14px; }
.row-card { display: grid; grid-template-columns: minmax(0, 1fr); gap: 9px; padding: 13px 14px; border-radius: var(--r); border: 1px solid var(--border); }
.row-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px 14px; }
.row-title { display: flex; flex-wrap: wrap; align-items: center; gap: 5px 9px; }
.row-title h4 { overflow-wrap: anywhere; }
.facts { display: flex; flex-wrap: wrap; gap: 2px 16px; font-size: 13.5px; color: var(--muted); }
.facts strong { color: var(--text); font-variant-numeric: tabular-nums; }
.edit-files { display: grid; grid-template-columns: minmax(0, 1fr); margin: 0; padding: 0; list-style: none; border-top: 1px solid var(--border); }
.edit-files li { padding: 9px 0; border-bottom: 1px solid var(--border); }
.line-counts { font-family: var(--mono); font-size: 12.5px; white-space: nowrap; }
.line-counts .plus { color: var(--good); } .line-counts .minus { color: var(--warn); }
.conflict-note { margin-top: 4px; font-size: 13.5px; color: var(--warn); }
.diff-toggle > summary { display: inline-block; margin-top: 3px; padding: 4px 0; cursor: pointer; color: var(--accent); font-size: 13.5px; font-weight: 600; }
.diff-box { max-height: 340px; overflow: auto; border-radius: 8px; background: var(--surface-2); font-family: var(--mono); font-size: 12.5px; line-height: 1.55; }
.diff-lines { display: inline-block; min-width: 100%; padding: 8px 0; }
.diff-lines span { display: block; min-height: 1.55em; padding: 0 12px; white-space: pre; }
.diff-lines .add { background: var(--good-soft); color: var(--good); } .diff-lines .del { background: var(--warn-soft); color: var(--warn); } .diff-lines .hunk { color: var(--info); }
.result-box { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; padding: 12px 14px; border-radius: var(--r); border: 1px solid var(--warn); font-size: 14px; overflow-wrap: anywhere; }
.result-box ul { display: grid; gap: 7px; margin: 0; padding: 0; list-style: none; }
.result-box h5 { font-size: 14.5px; color: var(--warn); }
.inline-note { font-size: 13.5px; color: var(--muted); overflow-wrap: anywhere; } .inline-note.bad { color: var(--warn); }
.stale-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 14px; padding: 9px 13px; border-radius: var(--r); background: var(--ask-soft); color: var(--ask); font-size: 14px; }
#strict-help { margin-top: 10px; }
.folder-tabs { display: flex; border-bottom: 1px solid var(--border); }
#strict-folders { margin-top: 14px; }
.folder-tab { flex: 0 1 auto; display: flex; align-items: baseline; gap: 7px; min-height: 40px; margin-bottom: -1px; padding: 6px 13px; border: 0; border-bottom: 3px solid transparent; background: none; color: var(--muted); font-size: 14px; font-weight: 600; white-space: nowrap; }
.folder-tab b { overflow: hidden; text-overflow: ellipsis; font-weight: inherit; } .folder-tab span { flex: none; font-size: 13px; font-weight: 400; font-variant-numeric: tabular-nums; }
.folder-tab:hover { color: var(--text); } .folder-tab[aria-selected="true"] { border-bottom-color: var(--accent); color: var(--accent); } .folder-tab:focus-visible { outline-offset: -3px; }
.strict-list { display: grid; grid-template-columns: minmax(0, 1fr); gap: 4px; margin: 8px 0 18px; }
.strict-group { display: grid; grid-template-columns: minmax(0, 1fr); gap: 0; }
.strict-group-head { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 12px; padding: 5px 0; }
.strict-group-head .link-btn { min-height: 32px; color: var(--text); } .strict-group-head .link-btn span { color: var(--muted); font-size: 13px; font-weight: 400; }
.strict-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 12px; padding: 5px 0 5px 16px; border-top: 1px solid var(--border); }
.strict-path { font-family: var(--mono); font-size: 12.5px; overflow-wrap: anywhere; }
.strict-row .strict-path { display: block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
button.strict-path { padding: 3px 0 1px; border: 0; background: none; color: var(--accent); text-align: left; } button.strict-path:hover { text-decoration: underline; text-underline-offset: 3px; }
.file-why { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12.5px; color: var(--muted); }
.manual .inline-form { margin-top: 9px; } .manual .inline-form .text-input { flex: 1 0 100%; }
.explorer { margin-top: 12px; border: 1px solid var(--border); border-radius: var(--r); }
.explorer > summary { padding: 9px 13px; cursor: pointer; font-size: 13.5px; font-weight: 600; color: var(--accent); }
.crumbs { display: flex; flex-wrap: wrap; align-items: center; gap: 2px 7px; padding: 7px 13px; border-top: 1px solid var(--border); font-size: 13px; color: var(--muted); } .crumbs .link-btn { font-size: 13px; }
.explorer-list { max-height: 336px; overflow-y: auto; padding: 2px 13px; border-top: 1px solid var(--border); } .explorer-list .card-hint { padding: 9px 0; }
.explorer-list .strict-row { padding-left: 0; } .explorer-list .strict-row:first-child { border-top: 0; } .explorer-list .folder .strict-path { color: var(--text); font-weight: 650; }
.rule-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; } .rule-chips:empty { display: none; }
.rule-chip { display: inline-flex; align-items: center; gap: 7px; max-width: 100%; padding: 0 2px 0 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface-2); font-size: 13px; overflow-wrap: anywhere; }
.rule-chip em { font-style: normal; color: var(--muted); } .rule-chip button { border: 0; background: none; padding: 6px 8px; font-size: 16px; line-height: 1; color: var(--muted); } .rule-chip button:hover { color: var(--text); }

.inline-form { display: flex; flex-wrap: wrap; gap: 8px; }
.inline-form .text-input, .inline-form .select-input { flex: 1 1 200px; width: auto; }
.text-input, .select-input, .textarea-input { width: 100%; min-height: 40px; padding: 7px 11px; border-radius: var(--r); background: var(--bg); border: 1px solid var(--border); font-size: 14.5px; }
.select-input { appearance: none; padding-right: 34px; background-image: linear-gradient(45deg, transparent 50%, var(--muted) 50%), linear-gradient(135deg, var(--muted) 50%, transparent 50%); background-position: right 18px center, right 13px center; background-size: 5px 5px; background-repeat: no-repeat; }
.textarea-input { min-height: 96px; resize: vertical; line-height: 1.5; }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 230px), 1fr)); gap: 14px 22px; }
.field-label { display: flex; justify-content: space-between; gap: 10px; font-size: 14px; font-weight: 600; margin-bottom: 5px; }
.field-help, .card-hint { font-size: 13px; color: var(--muted); } .field-help { margin-top: 5px; }
.range-input { width: 100%; accent-color: var(--accent); }
.code { position: relative; margin-top: 8px; }
.code pre, .pre-box { margin: 0; padding: 12px 13px; border-radius: var(--r); background: var(--surface-2); font-family: var(--mono); font-size: 12.5px; line-height: 1.6; white-space: pre-wrap; overflow-wrap: anywhere; max-height: 330px; overflow-y: auto; }
.code pre { padding-right: 84px; }
.code .btn { position: absolute; top: 7px; right: 7px; min-height: 30px; padding: 2px 11px; background: var(--bg); font-size: 13px; }
.plain { margin-top: 18px; } .plain .code { margin-bottom: 4px; }

/* ---- Models ---- */
.model-line { display: flex; flex-wrap: wrap; align-items: baseline; gap: 3px 10px; font-size: 13.5px; color: var(--muted); } .model-line .mono { color: var(--text); font-weight: 600; overflow-wrap: anywhere; } .model-line .link-btn { font-size: 13.5px; }
.set > .model-line { margin-top: 9px; } .picks > .model-line { margin: -2px 0 6px 40px; }
.model-card { display: grid; grid-template-columns: minmax(0, 340px) minmax(0, 1fr); gap: 16px 40px; padding: 22px 0 24px; border-top: 1px solid var(--border); }
.model-card h3 { font-size: 17px; scroll-margin-top: 20px; } .model-card h3:focus { outline: none; } .model-about .set-head .i { color: var(--accent); }
.meter { margin-top: 11px; } .meter .cue { gap: 4px 18px; font-size: 13.5px; } .meter .cue i { width: 9px; height: 9px; }
.model-setup > * + * { margin-top: 14px; } .model-setup > :first-child, .model-setup > :first-child > .engine { margin-top: 0; } .model-setup .group-title { margin: 0 0 6px; } .model-setup .status-strip { margin: 9px 0 0; padding: 0; border: 0; } .model-setup .inline-note:empty { display: none; }
.model-setup .learner { margin-top: 10px; } .model-setup .legend-rows > div { grid-template-columns: 84px 1fr; } #tee-picks .control + .control { margin-top: 14px; } #tee-picks .field-help { margin: -4px 0 7px; }

/* Calm loading rows */
.skel { display: grid; gap: 9px; padding: 13px 14px; border-radius: var(--r); border: 1px solid var(--border); }
.skel i { display: block; height: 11px; border-radius: 6px; background: var(--surface-2); animation: breathe 1.6s ease-in-out infinite; }
.skel i:nth-child(1) { width: 38%; } .skel i:nth-child(2) { width: 72%; }
@keyframes breathe { 50% { opacity: .45; } }

/* ---- Activity ---- */
.page-head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 6px 20px; margin-bottom: 14px; }
.page-head h2 { font-size: 22px; } .page-head p { color: var(--muted); font-size: 14px; }
.kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); margin-bottom: 26px; border: 1px solid var(--border); border-radius: 12px; }
.kpi { padding: 13px 18px; } .kpi + .kpi { border-left: 1px solid var(--border); }
.big-num { font-size: 25px; font-weight: 700; line-height: 1.25; letter-spacing: -.02em; font-variant-numeric: tabular-nums; }
.section-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 16px; margin-bottom: 10px; }
.section-head h3 { font-size: 18px; }
.section-tools, .filters { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.inspector { display: grid; grid-template-columns: minmax(0, 400px) minmax(0, 1fr); margin-bottom: 30px; border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
.thread-side { display: flex; flex-direction: column; border-right: 1px solid var(--border); }
.thread-tools { display: grid; gap: 8px; padding: 12px; border-bottom: 1px solid var(--border); }
.thread-list { flex: 1 1 0; min-height: 440px; max-height: 620px; overflow-y: auto; }
.thread { display: grid; grid-template-columns: 1fr auto; gap: 3px 10px; width: 100%; padding: 11px 14px; border: 0; border-bottom: 1px solid var(--border); background: none; text-align: left; }
.thread:hover { background: var(--surface-2); }
.thread[aria-expanded="true"] { background: var(--accent-soft); box-shadow: inset 3px 0 0 var(--accent); }
.thread:focus-visible { outline-offset: -3px; }
.thread b { display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; overflow: hidden; font-size: 14px; font-weight: 650; line-height: 1.35; overflow-wrap: anywhere; }
.thread time { font-size: 12.5px; color: var(--muted); white-space: nowrap; }
.thread .meta { grid-column: 1 / -1; display: flex; flex-wrap: wrap; align-items: center; gap: 3px 10px; font-size: 13px; color: var(--muted); }
.thread-detail { padding: 16px 18px 20px; overflow-wrap: anywhere; }
.thread-detail > * + * { margin-top: 16px; }
.thread-detail h3 { font-size: 17px; }
.thread-detail h4 { margin-bottom: 7px; }
.thread-list > .thread-detail { border-bottom: 1px solid var(--border); background: var(--surface); }
.kept-label { font-size: 13.5px; color: var(--good); font-weight: 600; }
.kept { display: grid; gap: 10px; padding: 14px 16px; border: 1px solid color-mix(in srgb, var(--good) 45%, var(--border)); border-radius: var(--r); background: var(--good-soft); font-size: 14px; }
.kept h4 { display: flex; gap: 8px; margin: 0; color: var(--good); } .kept p { font-size: 13.5px; }
.kept dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 150px), 1fr)); gap: 8px 18px; } .kept dt { font-size: 12.5px; color: var(--muted); } .kept dd { font-weight: 600; overflow-wrap: anywhere; }
.tags { display: flex; flex-wrap: wrap; gap: 5px; }
.etag { font-size: 12.5px; padding: 1px 8px; border-radius: 6px; background: var(--surface-2); white-space: nowrap; }
.etag.perm { background: var(--warn-soft); color: var(--warn); } .etag.rev { background: var(--good-soft); color: var(--good); } .etag.local-data { background: var(--violet-soft); color: var(--violet); }
.tool-calls { margin: 0; padding: 0; list-style: none; border-top: 1px solid var(--border); }
.tool-call { display: grid; grid-template-columns: 124px minmax(0, 1fr); gap: 4px 12px; align-items: start; padding: 9px 0; border-bottom: 1px solid var(--border); font-size: 14px; }
.tool-call > .etag { justify-self: start; } .tool-call .tags { margin-top: 5px; }
.swap-list { display: grid; gap: 6px; list-style: none; margin: 0; padding: 0; }
.swap { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 9px; font-size: 14px; }
.swap-kind { flex: 0 0 118px; font-size: 13px; color: var(--muted); }
.swap-original { background: var(--marker); color: var(--marker-ink); padding: 1px 8px; border: 0; border-radius: 5px; font-weight: 600; font-size: 13.5px; text-align: left; overflow-wrap: anywhere; }
.swap-original.blurred { letter-spacing: 2px; }
button.swap-original:hover { filter: brightness(.95); }
.swap-arrow { color: var(--muted); }
.swap-placeholder { font-family: var(--mono); font-size: 12.5px; background: var(--tape); color: var(--tape-ink); padding: 2px 7px; border-radius: 5px; overflow-wrap: anywhere; }
.swap-placeholder.stripped { font-family: var(--sans); background: transparent; color: var(--warn); border: 1px dashed currentColor; padding: 1px 7px; }
.table-wrap { overflow-x: auto; }
table.log { width: 100%; border-collapse: collapse; font-size: 13.5px; }
table.log th { text-align: left; padding: 6px 10px 6px 0; font-size: 13px; color: var(--muted); font-weight: 600; border-bottom: 1px solid var(--border); white-space: nowrap; }
table.log td { padding: 8px 10px 8px 0; border-bottom: 1px solid var(--border); vertical-align: top; }
table.log td.nowrap { white-space: nowrap; } table.log .link-btn { font-size: 13.5px; white-space: nowrap; }
.receipt { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 9px 18px; font-size: 13px; }
.receipt dt { color: var(--muted); } .receipt dd { overflow-wrap: anywhere; }
.panels { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 26px 34px; margin-bottom: 28px; }
.panels > section > h3, .panel-title { margin-bottom: 9px; }
.legend { display: flex; flex-wrap: wrap; gap: 4px 13px; font-size: 13px; color: var(--muted); margin-bottom: 8px; }
.legend span { display: inline-flex; align-items: center; gap: 6px; }
.swatch { width: 11px; height: 11px; border-radius: 3px; display: inline-block; }
.c-local { background: var(--good); fill: var(--good); } .c-schema { background: var(--violet); fill: var(--violet); } .c-cloud { background: var(--info); fill: var(--info); }
.c-blocked { background: var(--warn); fill: var(--warn); } .c-error { background: var(--ask); fill: var(--ask); } .c-track { fill: var(--surface-2); }
.chart { width: 100%; height: auto; display: block; }
.chart text { fill: var(--muted); font-size: 11px; font-family: var(--sans); } .chart line { stroke: var(--border); }
.bar-row { display: grid; width: 100%; grid-template-columns: 140px 1fr 40px; align-items: center; gap: 10px; padding: 5px 6px 5px 0; border: 0; border-radius: 6px; background: transparent; text-align: left; font-size: 14px; }
.bar-row:hover, .bar-row[aria-pressed="true"] { background: var(--accent-soft); }
.bar-track { height: 8px; background: var(--surface-2); border-radius: 99px; overflow: hidden; } .bar-fill { height: 100%; border-radius: 99px; }
.bar-num { text-align: right; font-variant-numeric: tabular-nums; font-weight: 600; }
.group-title { font-size: 13px; font-weight: 600; color: var(--muted); margin: 12px 0 4px; } .group-title:first-child { margin-top: 0; }
.stat-pair { display: flex; justify-content: space-between; gap: 12px; padding: 6px 0; font-size: 14px; border-bottom: 1px solid var(--border); }
.stat-pair:last-child { border-bottom: 0; } .stat-v { font-weight: 600; font-variant-numeric: tabular-nums; text-align: right; overflow-wrap: anywhere; }
.toolbar .inline-form { flex-wrap: nowrap; } .panels .card-hint { margin-bottom: 8px; }
.toolbar { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
.chip { min-height: 32px; padding: 3px 11px; border-radius: 99px; font-size: 13px; font-weight: 600; background: none; border: 1px solid var(--border); color: var(--muted); }
.chip:hover { color: var(--text); border-color: var(--accent); }
.chip.active { background: var(--accent-soft); color: var(--accent); border-color: transparent; }
.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px 24px; }

/* ---- Advanced ---- */
.adv-section { border-top: 1px solid var(--border); }
.adv-section > summary { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0 10px; padding: 13px 2px; cursor: pointer; font-weight: 650; font-size: 15.5px; list-style: none; }
.adv-section > summary::-webkit-details-marker { display: none; }
.adv-section > summary::before { content: ""; width: 7px; height: 7px; margin: 0 4px 2px 2px; border: solid var(--muted); border-width: 0 2px 2px 0; transform: rotate(-45deg); transition: transform .15s; }
.adv-section[open] > summary::before { transform: rotate(45deg); }
.adv-section > summary span { font-weight: 400; font-size: 13.5px; color: var(--muted); }
.adv-section > summary:hover { color: var(--accent); }
.adv-body { padding: 2px 0 22px 20px; } .adv-body > * + * { margin-top: 16px; }
.danger { margin-top: 28px; border: 1px solid color-mix(in srgb, var(--warn) 55%, var(--border)); border-radius: 12px; padding: 16px 18px; }
.danger h3 { color: var(--warn); }
.danger-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 18px; padding: 13px 0; border-top: 1px solid var(--border); }
.danger-row:first-of-type { margin-top: 12px; }
.danger-row > div:first-child { flex: 1 1 300px; }
.confirm { flex: 1 0 100%; padding: 12px 14px; border-radius: var(--r); background: var(--warn-soft); font-size: 14px; }
.confirm ul { margin: 6px 0 0; padding-left: 18px; max-height: 190px; overflow-y: auto; } .confirm .filters { margin-top: 11px; }

dialog { width: min(660px, calc(100vw - 24px)); max-height: min(84vh, 780px); padding: 0; border: 1px solid var(--border); border-radius: 14px; background: var(--bg); color: var(--text); box-shadow: 0 18px 60px rgba(0,0,0,.3); overflow: hidden; }
dialog[open] { display: flex; flex-direction: column; }
dialog::backdrop { background: rgba(10, 18, 18, .55); }
.note-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; padding: 15px 18px 12px; border-bottom: 1px solid var(--border); }
.note-head h2 { font-size: 17px; overflow-wrap: anywhere; } #note-title { font-family: var(--mono); font-size: 14px; letter-spacing: 0; }
.note-body { flex: 1 1 auto; overflow-y: auto; padding: 15px 18px 20px; overflow-wrap: anywhere; }
#note-body div { min-height: 1.5em; white-space: pre-wrap; }
#note-body .n-head { margin-top: 6px; font-size: 17px; font-weight: 700; } #note-body .n-item { padding-left: 1.2em; text-indent: -.9em; } #note-body .n-code { font-family: var(--mono); font-size: 12.5px; color: var(--muted); }
#control-toast {
  position: fixed; left: 50%; bottom: 22px; z-index: 40; max-width: calc(100vw - 32px); display: flex; align-items: center; gap: 12px; padding: 10px 17px; border-radius: 12px;
  background: var(--tape); color: var(--tape-ink); font-size: 14.5px; box-shadow: 0 8px 30px rgba(0,0,0,.25);
  opacity: 0; visibility: hidden; transform: translate(-50%, 12px); transition: opacity .2s, transform .2s, visibility .2s;
}
#control-toast.show { opacity: 1; visibility: visible; transform: translate(-50%, 0); }
#control-toast.err { background: var(--warn-soft); color: var(--warn); }
#control-toast button { border: 0; background: transparent; color: inherit; font-weight: 700; text-decoration: underline; padding: 4px; }
footer.foot { margin-top: 30px; color: var(--muted); font-size: 13px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px 20px; }

@media (max-width: 1179px) { .workbench { grid-template-columns: 360px minmax(0, 1fr); gap: 20px; } }
@media (max-width: 899px) {
  .workbench { grid-template-columns: minmax(0, 1fr); gap: 14px; }
  .loop { position: static; } svg.arch { max-width: 600px; max-height: none; } .loop figcaption { min-height: 0; }
  .tip-list { grid-template-columns: minmax(0, 1fr); } .tip, .tip:nth-child(3n+1) { padding: 0 34px 0 0; border-left: 0; }
  .tip + .tip { padding-top: 9px; border-top: 1px solid var(--border); } .tip + .tip .tip-x { top: 3px; }
  .panels, .grid-2, .model-card { grid-template-columns: minmax(0, 1fr); }
  .kpis { grid-template-columns: 1fr 1fr; } .kpi:nth-child(3) { border-left: 0; } .kpi:nth-child(n+3) { border-top: 1px solid var(--border); }
  .inspector { grid-template-columns: minmax(0, 1fr); } .thread-side { border-right: 0; } .thread-list { flex: none; min-height: 0; max-height: none; overflow: visible; } .inspector > .thread-detail { display: none; }
}
@media (max-width: 560px) {
  .wrap { padding: 14px 16px 48px; }
  .header-actions .btn { min-height: 36px; padding: 5px 9px; font-size: 13px; }
  .tab-btn { flex: 1 1 auto; padding: 6px 4px; font-size: 14.5px; }
  .loop { padding: 6px; }
  .stage-nav button { padding: 4px 5px; font-size: 12px; line-height: 1.2; white-space: normal; }
  .stage { padding: 15px 14px 2px; }
  .mask-grid { grid-template-columns: minmax(0, 1fr); }
  .kpi { padding: 11px 12px; } .big-num { font-size: 21px; }
  .set .seg:not(.seg-s) { grid-auto-flow: row; } .set .seg:not(.seg-s) button { text-align: left; padding: 8px 11px; }
  .strict-row { padding-left: 0; } .folder-tab { padding: 6px 9px; }
  .legend-rows > div { grid-template-columns: 46px 1fr; } .legend-rows .cue { grid-column: 2; }
  .bar-row { grid-template-columns: 112px 1fr 36px; }
  .danger-row .seg { width: 100%; grid-auto-flow: row; grid-template-columns: 1fr 1fr; }
  .tool-call { grid-template-columns: minmax(0, 1fr); } .surface { padding: 12px 12px 14px; }
  .thread-detail { padding: 14px; } .swap-kind { flex-basis: 100%; margin-bottom: -2px; }
  .adv-body { padding-left: 0; }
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
  var abChoice = "strict";

  var SIM_SAMPLES = {
    "Health note": "Patient Elena Lindqvist (elena.lindqvist@clinic.example, BSN 111222333) had HbA1c 6.8% and glucose 7.4 mmol/L on 2026-09-14 while taking Insulin 8 units daily. What questions should she ask Dr. Henrik Visser?",
    "Invoice": simText,
    "Password in a file": "Staging script /opt/deploy/secrets/prod.env accidentally logged API key sk-proj-syntheticDemoKey1234567890abcdef and notified ops@beacon.example. Write a secret rotation checklist."
  };

  var VERDICT_META = {
    blocked: { label: "Stopped", cls: "b-blocked" },
    kept_local: { label: "Kept local", cls: "b-local" },
    schema_sql: { label: "Local Math", cls: "b-schema" },
    airlock_cloud: { label: "Sent (masked)", cls: "b-cloud" },
    error: { label: "Error", cls: "b-error" }
  };

  // Plain words for internal values. The audit log and other server text can still use the internal names.
  var TIER_WORDS = { tier0_schema_exec: "Local Math (column names only)", tier1_local: "On this computer", tier3a_airlock: "Cloud (masked)" };
  var LEVEL_WORDS = { low: "Low", medium: "Medium", high: "High", strict: "Sensitive" };
  var PROMISE_WORDS = { local_zero_egress: "0 bytes sent", schema_only_egress: "no real rows sent", pseudonymized_frontier: "private details hidden" };
  var STEP_WORDS = { staged: "waits for your OK", strip: "words removed", send: "sent after your OK", local: "answered here", cancel: "cancelled" };
  var PLAIN_TERMS = [
    [/\bAirlock-pseudonymized\b/g, "masked"], [/\b(?:Local )?Airlock\b/g, "Privacy Shield"], [/\bControl Center\b/g, "Privacy Shield"],
    [/\blocal reconciler review\b/gi, "Local review"], [/\bstaged proposal\b/gi, "pending changes"], [/\bre-hydrated\b/gi, "restored"],
    [/\bwith SSRF guard\b/gi, "with an address safety check"], [/\bon (?:the )?masked mirror\b/gi, "on the Masked Mirror"],
    [/\b(?:Private|Extra sensitive) file(s?)\b/gi, "Sensitive File$1"], [/\bZero-Data-Retention (?:API|provider|cloud|route)\b/gi, "Private AI Model (TEE)"]
  ];

  var LABEL_WORDS = {
    PERSON: "Names", EMAIL: "Email addresses", PHONE: "Phone numbers", ORG: "Companies", LOC: "Places",
    DATE: "Dates", AMOUNT: "Amounts", SECRET: "Passwords and keys", IBAN: "Bank accounts",
    NATIONAL_ID: "ID numbers", CARD: "Card numbers", LOCAL_PATH: "File locations",
    CUSTOM_REDACTED: "Your own words", AUTH: "Sign-in tokens"
  };
  var LABEL_ICONS = { PERSON: "user", EMAIL: "mail", PHONE: "phone", ORG: "org", LOC: "pin", DATE: "cal", AMOUNT: "coin" };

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
    sync: { text: "Sync needed", cls: "b-ask" }
  };

  // The seven stages of the loop. The numbers are the same as on the /setup page.
  var STAGES = [
    null,
    { short: "Entity Masker", chip: "Masker", cap: "The outer frame is Privacy Shield, on your own device. Stage 1 sets what it masks, strips or allows, and shows what is Always Blocked." },
    { short: "Masked Folders & Sensitive Files", chip: "Folders", cap: "Your AI gets a masked copy of these folders, never the originals. Here you label which files are Sensitive." },
    { short: "Masked Mirror & Sandbox", chip: "Sandbox", cap: "The AI works on the Masked Mirror in a closed Sandbox: no internet and no other files." },
    { short: "Safe Tools", chip: "Safe Tools", cap: "Safe Tools bring in private data too, masked before it enters the Sandbox. You choose when your AI may use each one." },
    { short: "Privacy Shield: final checks", chip: "Final checks", cap: "Here you choose what happens with Sensitive Files. Privacy Shield then masks and leak-checks everything that goes to the cloud. If a check fails, 0 bytes are sent." },
    { short: "Agents & Subagents", chip: "Agents", cap: "Your AI agent works through Privacy Shield. It sees placeholders for everything you mask." },
    { short: "Review & Apply", chip: "Review & Apply", cap: "Edits come back here. Real details are restored, and your files change only by the rule you choose." }
  ];

  // Lockdown is enforced by the gateway, so these choices cannot change while it is on.
  // `true` locks the full control. A list locks only those values.
  var LOCKED_IN_LOCKDOWN = {
    web_search_policy_mode: true, image_policy_mode: true, comms_personal_mode: true, browser_interaction_mode: true,
    desktop_control_mode: true, sandbox_git_mode: true, sandbox_harness_mode: true, browser_canvas_handoff_mode: true,
    default_preset: true, preferred_privacy_option: true, require_confirmation_gate: true, openweight_zdr_enabled: true, sandbox_allow_subagents: true,
    strict_file_policy: ["route_zdr", "ask_case_by_case", "allow_masked"], mirror_exclude_strict: [false],
    sandbox_edit_approval: ["auto_apply"], sandbox_action_approval: ["auto_safe"]
  };

  // Each option lists the value the gateway validates first, then accepted spellings from other gateway versions.
  // `p` and `c` are the Privacy and Convenience dots (1 to 3). `trade` is the cost of that choice.
  // `gated` options appear only when the gateway reports them.
  var CARDS = {
    folders: [
      {
        title: "New folders",
        controls: [
          { key: "mirror_auto_onboard_projects", type: "switch", label: "Set up new projects automatically",
            on: "A masked copy is made for any project folder you ask about. Trade-off: less setup, but you do not pick each folder yourself.",
            off: "You add each project folder yourself. Trade-off: full control, with one more step for each folder." }
        ]
      }
    ],
    mirror: [
      {
        title: "Edit approval", desc: "What happens when your AI changes a file in its masked copy.",
        controls: [{ key: "sandbox_edit_approval", label: "Edit approval", view: "picks", legacy: "sandbox_allow_edits", options: [
          { values: ["ask"], label: "Ask", icon: "ask", trade: "You see each change first. It waits for your OK.", p: 3, c: 2, also: { sandbox_allow_edits: true } },
          { values: ["auto_apply"], label: "Auto-apply", icon: "bolt", trade: "Safe edits go to your files at once. You read them later.", p: 2, c: 3, also: { sandbox_allow_edits: true } },
          { values: ["read_only"], label: "Read-only", icon: "book", trade: "Your files never change. You copy the work over yourself.", p: 3, c: 1, also: { sandbox_allow_edits: false } }
        ] }]
      },
      {
        title: "Let the frontier agent run code and tests inside the Masked Mirror",
        desc: "Runs inside the closed, no-internet Sandbox on the Masked Mirror only \u2014 never on your real files.",
        controls: [{ key: "sandbox_allow_exec", type: "switch", label: "Let the frontier agent run code and tests inside the Masked Mirror",
          on: "Better results, because your AI can test its own work.",
          off: "No code runs, so your AI cannot test its own work." }]
      }
    ],
    connectors: [
      {
        title: "Web Search", icon: "find", engine: "web", desc: "Public facts from the internet.",
        controls: [{ key: "web_search_policy_mode", says: true, label: "When may AI search the web?", options: [
          { values: ["off"], label: "Off", trade: "No web search.", p: 3, c: 1 },
          { values: ["confirm_first", "always_ask"], label: "Ask each time", trade: "Shows you the cleaned query and waits for your OK before searching.", p: 3, c: 2 },
          { values: ["auto_minimize"], label: "Auto (cleaned queries)", trade: "Removes names and private details from the query, then searches automatically with no cookies.", p: 2, c: 3 }
        ] }]
      }
    ],
    // Two cards under one "Browser & Desktop" heading. Each keeps its own choice.
    surfaces: [
      {
        title: "Private Web Browser", id: "browser-title", cls: "surface", icon: "web", engine: "browser", desc: "Opens websites for you, also pages where you signed in yourself.",
        why: ["Far safer than cloud browser use", "Your cookies, signed-in pages, and screenshots never leave this computer. Privacy Shield reads pages locally, strips secrets, and masks private details into stand-ins before the cloud AI plans a step."],
        controls: [{ key: "browser_interaction_mode", label: "What may it do on websites?", options: [
          { values: ["off"], label: "Off", trade: "No websites are opened.", p: 3, c: 1 },
          { values: ["read_only"], label: "Read only", trade: "It looks, but never clicks or types.", p: 3, c: 2 },
          { values: ["interactive_confirm"], label: "Click, ask first", trade: "It fills in forms, and asks before it sends or pays.", p: 2, c: 2 },
          { values: ["interactive_auto"], label: "Click, auto", trade: "Works alone, and still asks before payments and sends. Mistakes are possible.", p: 1, c: 3 }
        ] }]
      },
      {
        title: "Desktop Control", id: "desktop-title", cls: "surface", icon: "desk", engine: "desktop", desc: "Sees and uses the apps on this computer. Password managers, the terminal and system settings are always blocked.",
        why: ["Far safer than cloud computer use", "Screenshots never leave this computer. Your local vision and accessibility engine reads open windows on-device, strips secrets, and masks private details into stand-ins before the cloud AI plans a step. In \u201cUse, with approval\u201d, you also approve risky steps, such as send, pay, delete, passwords and the Enter key."],
        controls: [{ key: "desktop_control_mode", label: "What may it do in your apps?", options: [
          { values: ["off"], label: "Off", trade: "Your AI cannot see your apps.", p: 3, c: 1 },
          { values: ["inspect"], label: "View only", trade: "It reads the screen, but never clicks or types.", p: 2, c: 2 },
          { values: ["interactive_confirm"], label: "Use, with approval", trade: "It clicks and types in your apps, and asks before risky steps. It can see open windows.", p: 2, c: 3 }
        ] }]
      }
    ],
    tools: [
      {
        title: "Local Math (Calculations on your data)", icon: "table", desc: "Whenever a calculation needs to run on your numbers or tables, Privacy Shield asks the cloud AI to write the formula using only column names and fake sample rows \u2014 then runs the calculation on your real data locally on this computer. Your real rows never leave.",
        controls: [{ key: "sandbox_prefer_deterministic_tables", type: "switch", label: "Calculate on this computer",
          on: "Trade-off: exact answers, less free text about rows.",
          off: "Your AI may read masked rows. Trade-off: richer answers, but masked rows leave this computer." }]
      },
      {
        title: "Images & Screenshots", icon: "image", engine: "vision", desc: "What happens when you share a photo or screenshot.",
        controls: [{ key: "image_policy_mode", label: "Where are images read?", view: "picks", two: true, options: [
          { values: ["strict", "local_only"], label: "On this computer only", icon: "chip", trade: "The picture never leaves. Small text can be missed.", p: 3, c: 1 },
          { values: ["balanced"], label: "Here first, then ask", icon: "ask", trade: "Asks you before the original picture is sent.", p: 2, c: 2 },
          { values: ["redact_before_cloud"], label: "Hide details, then send", icon: "image", trade: "Private details are covered before the picture is sent.", p: 2, c: 3, gated: true },
          { values: ["permissive"], label: "Send if needed", icon: "cloud", trade: "If this computer cannot read it, the original picture is sent without asking.", p: 1, c: 3, badges: ["rawImage"] }
        ] }]
      },
      {
        title: "Personal Chats", icon: "chat", desc: "WhatsApp, Telegram and other messages. Link your chat app once on this computer. Your AI reads messages and never sends one by itself.",
        controls: [{ key: "comms_personal_mode", says: true, label: "When may AI read personal chats?", options: [
          { values: ["off"], label: "Never", trade: "Personal chats stay blocked. Only work mail/Slack are searched.", p: 3, c: 1 },
          { values: ["ask_first"], label: "Ask each time", trade: "The AI can request a lookup and pauses for your OK before reading.", p: 3, c: 2 },
          { values: ["on_demand"], label: "Allow (masked)", trade: "The AI can search personal chats when needed. Names and details are masked locally first, and background digests still exclude personal chats.", p: 2, c: 3 }
        ] }]
      },
      {
        title: "Built-in actions", icon: "act", desc: "Four safe actions your AI can start without a shell.", tags: ["run_tests", "run_verify", "create_task", "update_task"],
        controls: [{ key: "sandbox_action_approval", label: "Built-in actions", view: "picks", options: [
          { values: ["ask_always"], label: "Ask every time", icon: "ask", trade: "You approve each action. More clicks.", p: 3, c: 2 },
          { values: ["auto_safe"], label: "Permit automatically", icon: "bolt", trade: "These four run at once. Risky actions still ask.", p: 2, c: 3 },
          { values: ["off"], label: "Off", icon: "stop", trade: "Your AI tells you what to run, and you do it.", p: 3, c: 1 }
        ] }]
      }
    ],
    gate: [
      {
        title: "Before anything leaves", id: "gate-title", icon: "gate",
        floor: ["Outbound Leak Guard", "Always on. A second scan checks the final text. If a secret is still in it, the request stops with 0 bytes sent."],
        controls: [{ key: "require_confirmation_gate", type: "switch", label: "Preview before sending",
          on: "You see the masked text and approve it. Trade-off: one more step for each cloud question.",
          off: "Masked text goes out without a preview. The leak check still runs. Trade-off: faster, but you do not see the text first." }]
      }
    ],
    apps: [
      {
        title: "Subagents",
        desc: "Runs read-only helpers in parallel (capped automatically to prevent runaway token spikes or memory load; adjustable in Advanced).",
        controls: [{ key: "sandbox_allow_subagents", type: "switch", label: "Allow subagents",
          on: "Trade-off: faster on large tasks, and more masked text is sent.",
          off: "One model does all the work. Trade-off: less text is sent, but large tasks are slower." }]
      }
    ],
    review: [
      {
        title: "Local Review Agent", id: "review-title", desc: "A model on this device checks AI edits before Review & Apply changes your real files. It sends 0 bytes to the cloud.",
        controls: [{ key: "reconciler_review_mode", label: "When should it check edits?", view: "picks", options: [
          { values: ["auto"], label: "Auto", icon: "bot", trade: "Checks edits that are risky, large or in conflict. Small edits go faster.", p: 2, c: 3 },
          { values: ["always"], label: "Always", icon: "shield", trade: "Checks each edit. You wait a little longer.", p: 3, c: 2 },
          { values: ["off"], label: "Off", icon: "stop", trade: "No model check. Conflict, secret and Sensitive File protection stay on.", p: 1, c: 3 }
        ] }]
      },
      {
        title: "Git", desc: "Saves versions of the edits you apply.",
        controls: [{ key: "sandbox_git_mode", label: "Saving versions with git", options: [
          { values: ["off"], label: "Off", trade: "Your AI never uses git.", p: 3, c: 1 },
          { values: ["ask"], label: "Ask first", trade: "You approve each commit.", p: 3, c: 2 },
          { values: ["auto_commit"], label: "Commit", trade: "Versions are saved on this computer. An upload still needs you.", p: 2, c: 3 },
          { values: ["auto_commit_and_push"], label: "Commit & push", trade: "Versions are also uploaded to your git server without asking.", p: 1, c: 3 }
        ] }]
      }
    ],
    engine: [
      {
        title: "Agent Engine", desc: "How the Sandbox agent runs. Both engines see masked files only.",
        controls: [
          { key: "sandbox_harness_mode", label: "Agent Engine", view: "picks", options: [
            { values: ["portable"], label: "Portable Loop", icon: "shield", trade: "Inspects each message on the wire. Slower.", p: 3, c: 1 },
            { values: ["native_antigravity"], label: "Native Antigravity (Fast)", icon: "bolt", trade: "Live streaming, caching and 30+ tool turns on masked files.", p: 2, c: 3 },
            { values: ["auto"], label: "Auto (Recommended)", icon: "loop", trade: "Native when it is available on Gemini models, else Portable.", p: 2, c: 3 }
          ] },
          { key: "sandbox_preflight_approval", type: "switch", label: "Ask before the Sandbox starts to explore", on: "You approve the plan first.", off: "It starts at once." },
          { key: "sandbox_inherit_workspace_rules", type: "switch", label: "Share my project rules and style", on: "Your project rules are shared after private details are removed.", off: "Your AI does not see your project rules." }
        ]
      }
    ]
  };

  var TEE_WORDS = "Runs inside hardware-encrypted enclaves (TEE) with zero data retention. Strongly recommended when local models are not strong enough.";

  // What to do with Sensitive Files, from strict to open. Each choice saves its settings in one request, so they never disagree.
  var STRICT_CHOICES = [
    { id: "block_and_notify", label: "Block (never send)", icon: "stop", trade: "Sensitive Files are never sent to any AI.", p: 3, c: 1, patch: { mirror_exclude_strict: true, strict_file_policy: "block_and_notify" } },
    { id: "auto_local", label: "Local LLM", icon: "chip", trade: "Answered on this computer only. Trade-off: lower answer quality than Frontier AI.", p: 3, c: 2, patch: { mirror_exclude_strict: true, strict_file_policy: "auto_local" } },
    { id: "route_zdr", label: "Private AI Model (TEE)", icon: "zdr", trade: TEE_WORDS, p: 2, c: 3, badges: ["namesSent"], patch: { mirror_exclude_strict: true, strict_file_policy: "route_zdr" } },
    { id: "frontier", label: "Frontier AI (masked)", icon: "cloud", trade: "Names are replaced with stand-ins and secrets are always blocked before sending to your Frontier AI.", p: 1, c: 3 }
  ];
  // The two ways to use Frontier AI. The first one is the start choice.
  var FRONTIER_CHOICES = [
    { id: "ask_case_by_case", label: "Ask each time", trade: "Pauses and asks before sending a masked copy.", patch: { mirror_exclude_strict: true, strict_file_policy: "ask_case_by_case" } },
    { id: "auto_send", label: "Auto-send (masked)", trade: "Includes a masked copy in the Masked Mirror automatically.", patch: { mirror_exclude_strict: false } }
  ];
  // The active choice. An open Masked Mirror wins, because its files can then go out without a question.
  function strictRoute() { return ctrl.settings.mirror_exclude_strict === false ? "auto_send" : (ctrl.settings.strict_file_policy || "auto_local"); }

  // These match the presets that the gateway itself enforces. They live in the Danger Zone, because each one changes many settings.
  var PRESETS = [
    { id: "maximum_privacy", title: "Maximum Privacy", posture: "lockdown", desc: "Everything stays on this computer.",
      effects: ["Cloud AI, web search, personal chats, browser, desktop control, git and subagents go off.", "Your AI cannot change files or run code.", "Sensitive Files are blocked."] },
    { id: "balanced", title: "Balanced (Recommended)", posture: "balanced", desc: "Cloud AI helps you, and sees only stand-ins.",
      effects: ["Names, contact details, dates and amounts are masked.", "You approve file edits and git commits.", "Questions about Sensitive Files stay with your Local LLM."] },
    { id: "full_assistant", title: "Full Assistant", posture: "fast", desc: "Does the most for you.",
      effects: ["Cloud AI can read company names, places, dates and amounts.", "Safe edits and commits happen without asking.", "It may click in websites and apps, with your approval."] },
    { id: "strict", title: "Strict", posture: "strict", desc: "You confirm each cloud message.",
      effects: ["Email addresses and phone numbers are stripped for good.", "You approve each message before it goes to the cloud."] }
  ];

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
    find: "M4 10.5a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0 -13 0M15.5 15.5L21 21M4 10.5h13M10.5 4c2.7 3.5 2.7 9.5 0 13",
    web: "M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-12a2 2 0 0 1 2 -2zM3 9h18M6.5 6.5h.01M9.5 6.5h.01M10.5 13a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0 -3 0M9 17.5a3 3 0 016 0",
    desk: "M5 4h14a2 2 0 0 1 2 2v8.5a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-8.5a2 2 0 0 1 2 -2zM8.5 20.5h7M12 16.5v4M10 7.5l5 2.5-2.2.8-.8 2.2z",
    chat: "M5 4.5h14A1.5 1.5 0 0120.5 6v9a1.5 1.5 0 01-1.5 1.5h-7L7 20.5v-4H5A1.5 1.5 0 013.5 15V6A1.5 1.5 0 015 4.5zM8 9h8M8 12.5h5",
    act: "M3.5 6a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M3.5 18a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M15.5 9a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M6 8.5v7M18 11.5c0 3.5-6 2-10.5 4.5",
    chip: "M8 6h8a2 2 0 0 1 2 2v8a2 2 0 0 1 -2 2h-8a2 2 0 0 1 -2 -2v-8a2 2 0 0 1 2 -2zM10 10h4v4h-4zM9.5 3v3M14.5 3v3M9.5 18v3M14.5 18v3M3 9.5h3M3 14.5h3M18 9.5h3M18 14.5h3",
    cloud: "M7 18.5a4.5 4.5 0 01-.5-9 6 6 0 0111.5 1.2 4 4 0 01-.5 7.8z",
    zdr: "M7 17.5a4.3 4.3 0 01-.5-8.5A6 6 0 0118 10.2a3.8 3.8 0 012.5 4M12 14.5l5.5 6M17.5 14.5l-5.5 6",
    ask: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM9.2 12a2.8 2.8 0 1 0 5.6 0a2.8 2.8 0 1 0 -5.6 0",
    stop: "M8.3 3h7.4L21 8.3v7.4L15.7 21H8.3L3 15.7V8.3zM9 9l6 6M15 9l-6 6",
    bolt: "M13 3L5 13.5h6L10.5 21 19 10.5h-6z",
    book: "M12 6.5C10 5 7 4.5 3.5 4.5v13.5c3.5 0 6.5.5 8.5 2 2-1.5 5-2 8.5-2V4.5C17 4.5 14 5 12 6.5zM12 6.5V20",
    git: "M4.2 5.5a2.3 2.3 0 1 0 4.6 0a2.3 2.3 0 1 0 -4.6 0M4.2 18.5a2.3 2.3 0 1 0 4.6 0a2.3 2.3 0 1 0 -4.6 0M15.2 8.5a2.3 2.3 0 1 0 4.6 0a2.3 2.3 0 1 0 -4.6 0M6.5 7.8v8.4M17.5 10.8c0 3.2-4.5 3.2-8.8 6",
    push: "M12 15.5V4M7.5 8.5L12 4l4.5 4.5M4.5 15v3.5A1.5 1.5 0 006 20h12a1.5 1.5 0 001.5-1.5V15",
    note: "M6 3h8l5 5v11.5a1.5 1.5 0 01-1.5 1.5h-11.5A1.5 1.5 0 014.5 19.5v-15A1.5 1.5 0 016 3zM14 3v5h5M8 13h8M8 17h5",
    check: "M5 12.5l4.5 4.5L19 7.5",
    sync: "M20 12a8 8 0 01-14 5.3M4 12a8 8 0 0114-5.3M18 3v4h-4M6 21v-4h4"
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
    [].concat(children === undefined ? [] : children).forEach(function (c) {
      if (c === null || c === undefined) return;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function svgEl(tag, attrs, text) {
    var n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function icon(name) {
    var s = svgEl("svg", { viewBox: "0 0 24 24", class: "i", "aria-hidden": "true" });
    s.appendChild(svgEl("path", { d: ICONS[name] || ICONS.note }));
    return s;
  }

  // Leaves the page alone when nothing changed, so a refresh never steals focus or closes an open part.
  function fill(node, children, always) {
    var next = document.createElement("div");
    [].concat(children).forEach(function (c) { if (c) next.appendChild(c); });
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
  function badge(id) { return el("span", { class: "badge " + BADGES[id].cls, text: BADGES[id].text }); }
  function plain(text) { return PLAIN_TERMS.reduce(function (t, p) { return t.replace(p[0], p[1]); }, String(text || "")); }
  function product(id) { return PRODUCT_WORDS[id] || String(id || "Request").replace(/_/g, " "); }
  function clip(text, n) { text = String(text || ""); return text.length > n ? text.slice(0, n - 1) + "\u2026" : text; }
  function textList(value) { return Array.isArray(value) ? value.filter(function (v) { return typeof v === "string" && v; }) : []; }
  function sum(map) { return Object.keys(map || {}).reduce(function (n, k) { return n + Number(map[k] || 0); }, 0); }
  function sentText(bytes) { return Number(bytes) ? "Sent with details hidden" : "0 bytes sent"; }

  // Privacy and Convenience dots, with the same meaning in text for screen readers.
  function dots(name, n, cls) {
    return el("span", { class: cls }, [el("em", { text: name })].concat([1, 2, 3].map(function (i) { return el("i", { class: i <= n ? "on" : "" }); })));
  }
  function cue(p, c) {
    if (!p || !c) return null;
    return el("span", { class: "cue", role: "img", "aria-label": "Privacy " + p + " out of 3, convenience " + c + " out of 3" }, [dots("Privacy", p, "priv"), dots("Convenience", c, "conv")]);
  }
  // The same dots on the Models tab: how strong a model is, and how private.
  function strengthCue(s, p) {
    return el("span", { class: "cue", role: "img", "aria-label": "Strength " + s + " out of 3, privacy " + p + " out of 3" }, [dots("Strength", s, "conv"), dots("Privacy", p, "priv")]);
  }
  // A small (i) button that opens a short explanation. Escape or a click outside closes it.
  function infoPop(name, text) {
    var box = el("details", { class: "info", onkeydown: function (e) {
      if (e.key !== "Escape" || !box.open) return;
      e.stopPropagation();
      box.open = false;
      box.firstChild.focus();
    } }, [el("summary", { "aria-label": "More about " + name, text: "i" }), el("div", { class: "info-pop", text: text })]);
    document.addEventListener("click", function (e) { if (box.open && !box.contains(e.target)) box.open = false; });
    return box;
  }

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
    var box = byId("control-toast");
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
  // Every control sends only its own setting. Only the Danger Zone changes more than one thing.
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
    if (ctrl.settings.posture === "lockdown" && LOCKED_IN_LOCKDOWN[key] === true) {
      return "Locked by Maximum Privacy. Choose another protection level in Advanced, Danger Zone to change it.";
    }
    return "";
  }
  function valueLocked(key, value) {
    var list = LOCKED_IN_LOCKDOWN[key];
    return ctrl.settings.posture === "lockdown" && Array.isArray(list) && list.indexOf(value) !== -1;
  }

  function buildSettingCards(rootId, cards) {
    var root = byId(rootId);
    cards.forEach(function (card) {
      // A card with one switch of the same name shows that name once, next to the switch.
      var lead = card.controls[0].type === "switch" && card.controls[0].label === card.title;
      root.appendChild(el("section", { class: "set" + (card.cls ? " " + card.cls : ""), "aria-label": card.title }, [
        lead ? null : el("div", { class: "set-head" }, [card.icon ? icon(card.icon) : null, el(card.cls === "surface" ? "h4" : "h3", { id: card.id, tabindex: card.id ? "-1" : null, text: card.title })]),
        card.desc && !lead ? el("p", { class: "set-desc", text: card.desc }) : null,
        card.engine ? ENGINES[card.engine]() : null,
        card.floor ? el("div", { class: "soft", "data-floor": "leak", style: "margin-top:10px" }, [el("div", { class: "set-head" }, [icon("lock"), card.floor[0]]), el("p", { text: card.floor[1] })]) : null,
        card.why ? el("div", { class: "soft why" }, [el("div", { class: "set-head" }, [icon("shield"), card.why[0]]), el("p", { text: card.why[1] })]) : null,
        card.tags ? el("div", { class: "tags", style: "margin-top:7px" }, card.tags.map(function (t) { return el("span", { class: "etag mono", text: t }); })) : null
      ].concat(card.controls.map(function (c) { return c.type === "switch" ? buildSwitch(c, lead ? card : null) : buildChoice(c, card); }))));
    });
  }

  // ---- Engine, driver and model: the first thing on a Safe Tool card ----

  var OTHER_MODEL = "__other__";
  var TONES = { "is-good": "b-local", "is-ask": "b-ask", "is-warn": "b-warn", "is-idle": "b-off" };
  var RUN_WORDS = { online: "Running", degraded: "Selected model not loaded", offline: "Not running" };
  var WEB_ENGINES = [["duckduckgo", "DuckDuckGo", "built-in, no key"], ["searxng", "SearXNG", "self-hosted"], ["brave", "Brave Search", "API key"]];
  var BROWSER_INSTALL = "npm install -g playwright && playwright install chromium";

  function capability(name) { var c = (ctrl.capabilities || {})[name]; return c && typeof c === "object" ? c : null; }
  function setPill(node, text, tone) { node.className = "badge " + TONES[tone]; node.textContent = text; }
  function driverPill(node, available) {
    if (typeof available !== "boolean") setPill(node, "Not checked yet", "is-idle");
    else setPill(node, available ? "\u2713 Installed" : "Not installed", available ? "is-good" : "is-ask");
  }
  function versionText(v) { var m = /\d+(?:\.\d+)+[\w.-]*/.exec(String(v || "")); return m ? "v" + m[0] : ""; }
  function engineRow(label, pill, id) { return el("div", { class: "engine-head" }, [el(id ? "label" : "span", { "for": id || null, text: label }), pill]); }

  function loadCapabilities() {
    return request(controlApiBase + "/capabilities").then(function (data) {
      ctrl.capabilities = data;
      syncControls();
      renderTips();
    }, function () { return refreshLive(true); });
  }

  // Lists the models that your model app reports, and keeps the saved one. "Other model" takes any model ID.
  function modelPicker(label, key, service, help) {
    var typing = false, pill = el("span"), id = "pick-" + key;
    var other = el("input", { type: "text", class: "text-input", hidden: true, autocomplete: "off", spellcheck: "false", "aria-label": label + ", model ID", placeholder: "Model ID, as your model app shows it", onchange: function () {
      var name = other.value.trim();
      if (!name) return;
      typing = false;
      onChange(key, name);
      sync();
    } });
    var sel = el("select", { class: "select-input", id: id, "data-model-picker": key, onchange: function () {
      typing = sel.value === OTHER_MODEL;
      if (!typing && sel.value) onChange(key, sel.value);
      sync();
      if (typing) { other.value = ""; other.focus(); }
    } });
    function sync() {
      var reason = lockReason(key), saved = String(ctrl.settings[key] || ""), h = healthOf(service);
      var found = textList(((ctrl.model_health || {})[service] || {}).models), names = unique([saved].concat(found, textList((ctrl.models_catalog || {})[service + "_models"])));
      fill(sel, (saved ? [] : [el("option", { value: "", text: "Choose a model" })]).concat(names.map(function (n) {
        return el("option", { value: n, text: n + (found.length && found.indexOf(n) === -1 ? " (not found now)" : "") });
      }), el("option", { value: OTHER_MODEL, text: "Other model\u2026" })));
      sel.value = typing ? OTHER_MODEL : saved;
      sel.disabled = other.disabled = Boolean(reason);
      sel.title = reason;
      other.hidden = !typing;
      setPill(pill, (!probing && RUN_WORDS[h.status]) || h.text, h.cls);
    }
    syncers.push(sync);
    return el("div", { class: "engine", "data-engine": key }, [engineRow(label, pill, id), sel, other, help ? el("p", { class: "field-help", text: help }) : null]);
  }

  // One line that names the model in use, and leads to the Models tab. Set-up lives only there.
  var MODEL_LINES = {
    chat: { key: "local_chat_model", service: "local_chat", place: "local-llm-title", what: "Local LLM" },
    vision: { key: "local_vision_model", service: "local_vision", place: "vision-title", what: "Local Vision model" },
    tee: { key: "openweight_zdr_model", place: "tee-title", what: "Private AI Model (TEE)" }
  };
  function inTee(id) { return /:tee$/i.test(String(id || "")); }
  function modelLine(kind) {
    var line = MODEL_LINES[kind], name = el("span", { class: "mono" }), pill = el("span");
    syncers.push(function () {
      var id = String(ctrl.settings[line.key] || ""), h = line.service ? healthOf(line.service) : null;
      name.textContent = id || "no model yet";
      if (h) setPill(pill, (!probing && RUN_WORDS[h.status]) || h.text, h.cls);
      else if (ctrl.settings.openweight_zdr_enabled !== true) setPill(pill, "Off", "is-ask");
      else setPill(pill, inTee(id) ? "On \u00b7 TEE" : "On \u00b7 policy only, no TEE", inTee(id) ? "is-good" : "is-ask");
    });
    return el("div", { class: "model-line", "data-model-line": kind }, [
      el("span", null, ["Using ", name]), pill,
      el("button", { type: "button", class: "link-btn", "aria-label": "Change in Models: " + line.what, text: "Change in Models \u2192", onclick: function () { openModels(line.place); } })
    ]);
  }

  var ENGINES = {
    vision: function () { return modelLine("vision"); },
    web: function () {
      var pill = el("span"), note = el("p", { class: "field-help" }), address = liveText("SearXNG address", "searxng_url", "Only this computer or your private network is accepted.");
      var sel = el("select", { class: "select-input", id: "pick-web_search_backend", onchange: function () { onChange("web_search_backend", sel.value); } }, WEB_ENGINES.map(function (e) {
        return el("option", { value: e[0], text: e[1] + " (" + e[2] + ")" });
      }));
      syncers.push(function () {
        var now = ctrl.settings.web_search_backend || "duckduckgo", offered = textList((capability("web_search") || {}).backends), reason = lockReason("web_search_backend");
        [].forEach.call(sel.options, function (o) { o.disabled = Boolean(offered.length) && offered.indexOf(o.value) === -1 && o.value !== now; });
        sel.value = now;
        sel.disabled = Boolean(reason);
        sel.title = reason;
        address.hidden = now !== "searxng";
        note.hidden = now !== "brave";
        note.textContent = "Brave Search works only after you save your API key in your host setup on this computer.";
        if (now === "searxng") setPill(pill, ctrl.settings.searxng_url ? "Address saved" : "Needs an address", ctrl.settings.searxng_url ? "is-good" : "is-ask");
        else if (now === "brave") setPill(pill, "Needs an API key", "is-ask");
        else setPill(pill, "\u2713 Built-in", "is-good");
      });
      return el("div", { class: "engine", "data-engine": "web_search_backend" }, [engineRow("Search engine", pill, "pick-web_search_backend"), sel, address, note]);
    },
    browser: function () {
      var pill = el("span"), name = el("div", { class: "engine-name" }), missing = el("div", { class: "engine" }), handoff = el("p", { class: "field-help" });
      syncers.push(function () {
        var d = capability("browser_driver"), available = d ? d.available === true : (ctrl.capabilities || {}).browser_driver_available, version = versionText((d || {}).version);
        driverPill(pill, available);
        fill(name, [el("strong", { text: available ? String((d || {}).name || "Local browser driver") : "OpenCode Browse or Playwright" }), available && version ? el("span", { class: "mono", text: version }) : null]);
        fill(missing, available === false ? [
          el("p", { class: "field-help", text: "Without a driver no page opens. Run this once in your terminal:" }), copyBox(String((d || {}).install_command || BROWSER_INSTALL), "browser driver install command"),
          liveWritable ? el("div", null, el("button", { type: "button", class: "link-btn", text: "Check again", onclick: function () { loadCapabilities().catch(showError); } })) : null
        ] : []);
        missing.hidden = available !== false;
        // The one case where a page can go to a cloud AI without a question. It is a choice in Advanced.
        handoff.hidden = ctrl.settings.browser_canvas_handoff_mode !== "allow_frontier";
        handoff.textContent = "Exception: in Advanced you allow cloud help for visual pages, such as Google Docs and Miro.";
      });
      return el("div", { class: "engine", "data-engine": "browser_driver" }, [engineRow("Browser driver", pill), name, missing, handoff]);
    },
    desktop: function () {
      var pill = el("span"), name = el("div", { class: "engine-name" }), hint = el("p", { class: "field-help", text: "This works only with a desktop driver. On macOS, open System Settings \u2192 Privacy & Security and turn on Screen Recording and Accessibility for your terminal or AI app. Turn them on again if a macOS update resets them." });
      syncers.push(function () {
        var d = capability("desktop_driver"), version = versionText((d || {}).version);
        driverPill(pill, d ? d.available === true : undefined);
        fill(name, [el("strong", { text: "macOS Accessibility & Screen Recording" }), version ? el("span", { class: "mono", text: version }) : null]);
        hint.hidden = Boolean(d && d.available === true);
      });
      return el("div", null, [
        el("div", { class: "engine", "data-engine": "vision_line" }, [el("div", { class: "engine-head", text: "Local Vision model" }), modelLine("vision")]),
        el("div", { class: "engine", "data-engine": "desktop_driver" }, [engineRow("Desktop driver", pill), name, hint])
      ]);
    }
  };

  // One choice from a short list: large picks with their trade-off, or a compact row with the trade-off of the current choice.
  function buildChoice(c, card) {
    var hint = el("div", { class: "control-hint" }), picks = c.view === "picks";
    function legacyOnly() { return !supports(c.key) && c.legacy && supports(c.legacy); }
    function current() {
      var val = legacyOnly() ? (ctrl.settings[c.legacy] ? "ask" : "read_only") : ctrl.settings[c.key];
      return c.options.filter(function (o) { return o.values.indexOf(val) !== -1; })[0];
    }
    var buttons = c.options.map(function (o) {
      return el("button", {
        type: "button", class: picks ? "pick" : "", "data-value": o.values[0],
        onclick: function () {
          if (current() === o) return;
          var patch = {}, alt = null;
          patch[c.key] = o.values[0];
          Object.assign(patch, o.also || {});
          if (o.values[1]) { alt = Object.assign({}, patch); alt[c.key] = o.values[1]; }
          save(supportedPatch(patch), { altPatch: alt, message: card.title + ": " + o.label });
        }
      }, picks ? [
        icon(o.icon), el("b", { text: o.label }), el("span", { class: "radio", "aria-hidden": "true" }),
        el("span", { class: "trade", text: o.trade }), cue(o.p, o.c)
      ].concat((o.badges || []).map(badge)) : [o.label]);
    });
    syncers.push(function () {
      var cur = current(), reason = legacyOnly() ? "" : lockReason(c.key), partly = false;
      buttons.forEach(function (b, i) {
        var o = c.options[i], offered = (((ctrl.setting_choices || {})[c.key]) || []).indexOf(o.values[0]) !== -1, locked = valueLocked(c.key, o.values[0]);
        partly = partly || (locked && !b.hidden);
        b.hidden = Boolean(o.gated) && cur !== o && !offered;
        b.disabled = Boolean(reason) || locked || (legacyOnly() && o.values[0] === "auto_apply") || Boolean(c.needs && !ctrl.settings[c.needs]);
        b.setAttribute("aria-pressed", String(cur === o));
      });
      if (!reason && partly) reason = "Maximum Privacy locks some of these choices.";
      if (!reason && !cur && supports(c.key)) reason = "Custom value: " + String(ctrl.settings[c.key]) + (c.unit || "") + ".";
      fill(hint, reason ? el("span", { text: reason }) : (picks || !cur ? null : [el("span", { class: "trade" }, [c.says ? null : el("b", { text: "Trade-off: " }), cur.trade]), cue(cur.p, cur.c)]));
      hint.hidden = !hint.firstChild;
    });
    return el("div", { class: "control", "data-setting": c.key }, [
      c.label === card.title ? null : el("div", { class: "control-label", text: c.label }),
      el("div", { class: picks ? "picks" + (c.two ? " two" : "") : "seg", role: "group", "aria-label": c.label }, buttons), hint
    ]);
  }

  function buildSwitch(c, card) {
    var hint = el("div", { class: "control-hint" });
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
      btn.setAttribute("aria-checked", String(on));
      hint.textContent = reason || (on ? c.on : c.off);
    });
    return el("div", { class: "control", "data-setting": c.key }, el("div", { class: "switch-row" }, [
      el("div", null, [card ? el("h3", { id: card.id, tabindex: card.id ? "-1" : null, text: c.label }) : el("div", { class: "control-label", text: c.label }), card && card.desc ? el("p", { class: "set-desc", text: card.desc }) : null, hint]), btn
    ]));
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
  function renderLists() { renderPending(); renderFolders(); syncStrictFiles(); syncPolicyNote(); renderTips(); drawLoop(); }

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

  var EDIT_WORDS = { added: "b-local", modified: "b-masked", deleted: "b-warn" };
  var CONFLICT_WORDS = {
    strict_excluded_file: "This is a Sensitive File. The Sandbox can never change it.",
    real_file_modified_since_sync: "Your real file changed after the last sync.",
    real_file_deleted_since_sync: "Your real file was deleted after the last sync.",
    real_file_modified_since_staging: "Your real file changed after your AI made this edit.",
    real_file_deleted_since_staging: "Your real file was deleted after your AI made this edit.",
    real_file_created_since_staging: "A real file with this name was made after your AI made this edit.",
    real_file_already_exists: "A real file with this name already exists.",
    ambiguous_redacted_region_edited: "The edit touches a removed secret.",
    unresolved_placeholders: "The real details could not be put back for a stand-in."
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

  function plainWarning(text) {
    var code = Object.keys(CONFLICT_WORDS).filter(function (k) { return text.indexOf(k) !== -1; })[0];
    return code ? CONFLICT_WORDS[code] : text.replace(/;\s*pass force_\w+=True to override/i, "");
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
    else if (list.state === "loading") nodes.push(skeleton());
    else if (list.state !== "error") nodes.push(emptyBox(listMessage(list, "pending edits")));
    fillKeep(byId("pending-root"), nodes);

    var count = byId("tab-pending");
    count.hidden = !n;
    count.textContent = n ? String(n) : "";
    if (n) count.setAttribute("aria-label", plural(n, "pending edit", "pending edits"));
    byId("pending-count").hidden = !n;
    byId("pending-count").textContent = plural(n, "waiting", "waiting");
  }

  // ---- Folders ----

  // Masked copies keep the old choices until the next sync, so each folder remembers the choices it was synced with.
  function maskingChoices() {
    var s = ctrl.settings;
    return JSON.stringify([(s.mirror_strict_allowlist || []).slice().sort(), (s.mirror_strict_additions || []).slice().sort(), (s.custom_strip_terms || []).slice().sort(), s.mirror_exclude_strict,
      tunableLabels().map(function (lbl) { return (s.entity_policies || {})[lbl]; })]);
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

  function renderFolder(m) {
    var id = String(m.project_id || ""), ui = folderUi[id] || {}, extra = extraCount(m);
    function fact(n, one, many) { return el("span", null, [el("strong", { text: fmtNum(n) }), " " + (Number(n) === 1 ? one : many)]); }
    return el("article", { class: "row-card", "data-folder": id }, [
      el("div", { class: "row-head" }, [
        el("div", { class: "row-title" }, [
          el("h4", { text: id }),
          needsSync(m) ? badge("sync") : null,
          m.pending_diffs > 0 ? el("button", { type: "button", class: "link-btn", "data-k": "pending:" + id, text: plural(m.pending_diffs, "pending file edit", "pending file edits"), onclick: function () { goTo(7, "pending-title"); } }) : null
        ]),
        el("div", { class: "filters" }, [
          el("button", { type: "button", class: "btn", "data-k": "sync:" + id, "data-action": "sync", "aria-disabled": String(Boolean(ui.busy)), "aria-label": "Sync Mirror: " + id, text: ui.busy === "sync" ? "Syncing\u2026" : "Sync Mirror", onclick: function () { syncFolders(id); } }),
          el("button", { type: "button", class: "btn-quiet", "data-k": "remove:" + id, "data-action": "remove", "aria-disabled": String(Boolean(ui.busy)), "aria-label": "Remove: " + id, text: ui.busy === "remove" ? "Removing\u2026" : "Remove", onclick: function () { removeFolder(id); } })
        ])
      ]),
      el("div", { class: "facts" }, [
        fact(m.tracked_files, "file tracked", "files tracked"), fact(m.locked_secret_files_count, "secret file locked", "secret files locked"),
        extra ? el("button", { type: "button", class: "link-btn", "data-k": "label:" + id, text: plural(extra, "Sensitive File", "Sensitive Files"), onclick: function () { strictFolder = id; syncStrictFiles(); goTo(2, "strict-title"); } })
          : (listsHidden(m) ? null : fact(0, "", "Sensitive Files")),
        el("span", { text: m.last_sync_at ? "Last sync " + friendlyTime(m.last_sync_at) : "Not synced yet" })
      ]),
      ui.note && (ui.bad || ui.busy || !choicesChanged(id)) ? el("p", { class: "inline-note" + (ui.bad ? " bad" : ""), role: "status", text: ui.note }) : null
    ]);
  }

  function renderFolders() {
    var list = live.mirrors, nodes = [];
    if (list.state === "error") nodes.push(el("p", { class: "inline-note bad", role: "alert", text: list.error }));
    var stale = list.items.filter(needsSync);
    if (stale.length > 1 || stale.some(function (m) { return choicesChanged(m.project_id); })) {
      nodes.push(el("div", { class: "stale-bar" }, [
        el("span", { text: "Your masked copies still use older choices or files. Sync them to use the new ones." }),
        el("button", { type: "button", class: "btn", "data-k": "sync-all", text: "Sync all folders", onclick: function () { syncFolders(""); } })
      ]));
    }
    if (list.items.length) nodes = nodes.concat(list.items.map(renderFolder));
    else if (list.state === "ready") nodes.push(emptyBox("No folders yet. Add your first folder below."));
    else if (list.state === "loading") nodes.push(skeleton());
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
    var button = el("button", { type: "button", class: "btn-primary", id: "folder-add", text: "Add Folder", onclick: addFolder });

    function say(text, bad) { note.textContent = text; note.className = "inline-note" + (bad ? " bad" : ""); }
    function addFolder() {
      var path = input.value.trim();
      if (busy || button.disabled) return;
      if (!path) { say("Write a folder path first.", true); input.focus(); return; }
      busy = true;
      button.textContent = "Adding\u2026";
      button.setAttribute("aria-disabled", "true");
      say("Privacy Shield makes a masked copy. A large folder can take a minute.");
      saveQueue.then(function () {
        var choices = maskingChoices();
        return request(controlApiBase + "/mirrors/onboard", { source_path: path, profile: "auto" }).then(function (data) {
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
    byId("folder-form-root").appendChild(el("div", { class: "set" }, [
      el("div", { class: "control-label", text: "Add a folder" }),
      el("div", { class: "inline-form" }, [input, button]), note
    ]));
    syncFolderForm = function () {
      var off = live.mirrors.state !== "ready" && live.mirrors.state !== "error";
      input.disabled = button.disabled = off;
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
    tax_finance: "Tax & finance", hard_secret: "Secret / key pattern", legal_hr: "Legal & HR", personal_note: "Personal / diary", strict_folder: "Sensitive folder",
    explicit_strict_tag: "Tagged STRICT", manual_sensitive: "Marked by you", sensitive_content: "Sensitive content"
  });
  var REASON_GROUPS = Object.assign(Object.create(null), { blood_dosage: "health", clinical_terms: "health", tax_finance: "tax_payroll", iban: "tax_payroll", payment_card: "tax_payroll", legal_hr: "legal_hr", national_id: "legal_hr", hard_secret: "legal_hr", personal_note: "personal" });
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
    var keep = ctrl.settings.mirror_exclude_strict === false || choicesChanged(m.project_id);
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
  // With Auto-send on, a synced folder names no Sensitive Files. Then "0 files" would be wrong.
  function listsHidden(m) { return ctrl.settings.mirror_exclude_strict === false && m.profile === "vault" && !folderRows(m, labelsOf(m)).length; }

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

  // The line under a file name always says why the file has its label.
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
    var crumbs = el("div", { class: "crumbs" }), listEl = el("div", { class: "explorer-list", tabindex: "0", role: "region", "aria-label": "Folders and files" });
    var box = el("details", { class: "explorer", id: "file-explorer", open: true, ontoggle: function () { if (box.open) sync(ex.folder); } }, [el("summary", { text: "Browse folders and files" }), crumbs, listEl]);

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
        draw();
      }, function (err) {
        if (ticket !== ex.ticket) return;
        var code = ((err.data || {}).error || {}).code;
        ex.data = null;
        ex.error = code === "mirror_not_found" ? "Sync this folder first. Then its files show here." : (err.status === 404 ? "Your Privacy Shield version does not list files yet. You can still type a path above." : err.message);
        draw();
      });
    }

    function sync(folder) {
      ex.folder = folder;
      box.hidden = !folder;
      if (!folder || !box.open) return;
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
          el("button", { type: "button", class: "strict-path", "data-k": "dir:" + path, title: path, "aria-label": "Open folder " + path, text: name, onclick: function () { go(path); } }),
          el("span", { class: "file-why", title: facts, text: facts })
        ]),
        labelToggle("dir:" + path, "folder " + path, now, function (on) { setLabels([{ path: path }], on, path); }, noLabels(mirror()))
      ]);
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
        if (!nodes.length) nodes.push(el("p", { class: "card-hint", role: "status", text: searching ? "Nothing found. You can still mark this path above." : "No files here." }));
        if (data.files.length >= (query.q ? FILES_LIMIT : BROWSE_LIMIT) || data.folders.length >= 100) nodes.push(el("p", { class: "card-hint", text: "Not everything is shown. Type a longer name to find the rest." }));
      }
      fillKeep(listEl, nodes);
    }

    input.addEventListener("input", function () {
      clearTimeout(ex.timer);
      ex.timer = setTimeout(function () { listEl.scrollTop = 0; sync(ex.folder); }, 250);
    });
    return { node: box, sync: sync, folderNames: function () { return ex.data ? ex.data.folders.map(function (f) { return String(f.path || ""); }) : []; } };
  }

  function buildStrictAllowlist() {
    var host = byId("strict-allowlist-root");
    var listEl = el("div", { class: "strict-list", id: "strict-files-list" });
    var chipsEl = el("div", { class: "rule-chips", id: "strict-patterns" });
    var foundEl = el("span", { class: "badge b-off" }), switchEl = el("div", { id: "strict-folders" });
    var patInput = el("input", {
      id: "strict-pattern-input", type: "text", class: "text-input", maxlength: "260", autocomplete: "off", autocapitalize: "off", spellcheck: "false",
      "aria-label": "Search files or type a folder or path", placeholder: "Search files or type a folder/path, e.g. reports/** or notes/plan.md"
    });
    var markStrict = el("button", { type: "button", class: "btn", id: "mark-sensitive", text: "Mark Sensitive", onclick: function () { mark(true); } });
    var markNormal = el("button", { type: "button", class: "btn", id: "mark-normal", text: "Mark Normal", onclick: function () { mark(false); } });
    var explorer = buildExplorer(patInput);

    function mark(sensitive) {
      var raw = patInput.value.trim(), norm = normalizePattern(raw);
      if (!raw) { showToast("Type a folder or path first, or use the list below.", false); patInput.focus(); return; }
      if (!norm) { showToast("Use a path inside your folder, such as reports/**. It cannot start with / or contain '..'.", true); return; }
      // A folder name means everything in it.
      if (!isRule(norm) && (/[\/\\]$/.test(raw) || explorer.folderNames().indexOf(norm + "/**") !== -1 || norm.split("/").pop().indexOf(".") === -1)) norm += "/**";
      if (strictFolder && !isPattern(norm) && !has(knownFiles[strictFolder], norm)) remember(strictFolder, norm, "");
      if (setLabels([{ path: norm }], sensitive, norm)) { patInput.value = ""; explorer.sync(strictFolder); }
    }

    host.appendChild(el("section", { class: "set", "aria-label": "Sensitive Files", "data-setting": "mirror_strict_allowlist" }, [
      el("div", { class: "set-head" }, [icon("note"), el("h3", { id: "strict-title", tabindex: "-1", text: "Sensitive Files" }), foundEl]),
      el("div", { class: "soft", id: "strict-help" }, [
        el("p", null, [
          "Label which files are Sensitive. You decide what Privacy Shield does with Sensitive Files in ",
          el("button", { type: "button", class: "link-btn", id: "open-strict-policy", text: "Stage 5", onclick: function () { goTo(5, "strict-policy-title"); } }), "."
        ]),
        el("p", { text: "Normal files go into the Masked Mirror with names masked. Click a file name to read it." })
      ]),
      switchEl, listEl,
      el("section", { class: "manual", "aria-label": "Manually select sensitive files", "data-setting": "mirror_strict_additions" }, [
        el("h4", { text: "Manually select sensitive files" }),
        el("p", { class: "field-help", text: "Your label counts at the next sync. A path or folder rule counts for all your masked folders with notes, and the most precise label wins." }),
        el("div", { class: "inline-form" }, [patInput, markStrict, markNormal]),
        chipsEl, explorer.node
      ]),
      el("div", { class: "soft", "data-floor": "files", style: "margin-top:14px" }, [
        el("div", { class: "set-head" }, [icon("lock"), "Always Blocked"]),
        el("p", { text: "Passwords, .env files, keys, certificates and symlinks never enter a masked copy. No label can change this." })
      ])
    ]));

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
      var why = unique(rows.map(function (row) { return row.found ? reasonWords(row.reason) : ""; })).slice(0, 3).join(" \u00b7 ");
      return el("section", { class: "strict-group", "data-strict-group": id, "aria-label": title }, [
        el("div", { class: "strict-group-head" }, [
          el("div", null, [
            el("button", { type: "button", class: "link-btn", "data-k": "group:" + id, "aria-expanded": String(open), onclick: function () { openGroups[key] = !open; syncStrictFiles(); } }, [
              (open ? "\u25be " : "\u25b8 ") + title + " ", el("span", { text: plural(rows.length, "file", "files") + (normal && toggle ? ", " + normal + " Normal" : "") })
            ]),
            !open && why ? el("span", { class: "file-why", title: why, text: why }) : null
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
      patInput.disabled = markNormal.disabled = !supports("mirror_strict_allowlist");
      markStrict.disabled = !supports("mirror_strict_additions");
      markStrict.title = lockReason("mirror_strict_additions");
      switchEl.hidden = !now;
      fillKeep(switchEl, now ? folderSwitch(folders, now) : []);
      if (folders.length >= 5) switchEl.firstChild.value = now.id;
      STRICT_GROUPS.forEach(function (g) {
        var inGroup = rows.filter(function (row) { return row.group === g.id; });
        if (inGroup.length) nodes.push(groupSection(g.id, g.title, inGroup, now ? now.id : "", labels, rows.length <= 12, true));
      });
      if (now && unlisted(now.m)) nodes.push(el("p", { class: "card-hint", text: plural(unlisted(now.m), "more file is", "more files are") + " Sensitive, but not in this list. Use the search below to find them." }));
      if (!nodes.length) {
        nodes.push(live.mirrors.state === "loading" ? skeleton() : el("p", { class: "card-hint", id: "strict-empty", text: !now ? (live.mirrors.state === "ready" ? "Add a folder first." : listMessage(live.mirrors, "your Sensitive Files"))
          : (now.hidden ? "Files in " + now.id + " cannot be listed while Auto-send (masked) is on in Stage 5. Choose another option there and sync this folder to label them." : (noLabels(now.m) ? now.id + " is a code project. Its files go into the Masked Mirror with names and secrets masked, and file labels do not count there." : "0 Sensitive Files found in " + now.id + ".")) }));
      }
      // A label of one file that no folder names yet stays here, so you can always change it back.
      var loose = now ? unique(mine.filter(function (p) { return !isRule(p) && !folders.some(function (f) { return has(knownFiles[f.id], p); }); })).sort() : [];
      if (loose.length) nodes.push(groupSection("loose", "Your labels for other files", loose.map(plainRow), "", labels, false, false));
      fillKeep(listEl, nodes);
      fillKeep(chipsEl, unique(mine.filter(isRule)).map(function (entry) {
        var kind = labels.extra.exact[entry] ? "Sensitive" : "Normal";
        return el("span", { class: "rule-chip", "data-rule": kind }, [el("em", { text: "Folder rule: " + kind }), el("span", { class: "mono", text: entry }), el("button", {
          type: "button", "data-k": "rule:" + entry, "aria-label": "Remove the folder rule " + entry + " (" + kind + ")", text: "\u00d7", onclick: function () { dropRule(entry); }
        })]);
      }));
      explorer.sync(now ? now.id : "");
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

  function openNote(folder, path, why) {
    var ticket = ++noteTicket, box = byId("note-body"), stateEl = byId("note-state");
    byId("note-title").textContent = path;
    stateEl.textContent = folder ? "From " + folder : "";
    box.textContent = "Loading\u2026";
    if (!byId("note-modal").open) byId("note-modal").showModal();
    byId("note-close").focus();
    if ((!liveWritable && !demoLists) || !folder) {
      box.textContent = "This is a preview page, so there is no note to read. In your own Privacy Shield, the text of the note shows here.";
      return;
    }
    request(controlApiBase + "/mirrors/preview?project=" + encodeURIComponent(folder) + "&path=" + encodeURIComponent(path)).then(function (data) {
      if (ticket !== noteTicket) return;
      stateEl.textContent = "From " + folder + ". " + (data.is_allowlisted ? "Marked Normal: the masked copy gets this file, with names masked." : (data.is_strict ? "Sensitive File. You choose what happens with it in Stage 5." : "Normal file: the masked copy gets it, with names masked.")) +
        (why ? " Why: " + why + "." : "") +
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

  // ---- Stage 1: Entity Masker ----

  function tunableLabels() { return ctrl.tunable_entities || ["PERSON", "EMAIL", "PHONE", "ORG", "LOC", "DATE", "AMOUNT"]; }
  var MASK_CHOICES = [["mask", "Mask"], ["strip", "Strip"], ["allow", "Allow"]];
  var MASK_HELP = { mask: "PERSON_1", strip: "removed", allow: "real value" };

  function buildMasking() {
    var rowsEl = el("div", { class: "mask-grid" }), floorEl = el("div", { class: "tags" }), warnEl = el("span", { class: "badge b-warn" });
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
    function legend(name, text, p, c) {
      return el("div", null, [el("dt", { text: name }), el("dd", { text: text }), cue(p, c)]);
    }

    var root = byId("masking-root");
    root.appendChild(el("section", { class: "set", "aria-label": "Always Blocked" }, el("div", { class: "soft", "data-floor": "values" }, [
      el("div", { class: "set-head" }, [icon("lock"), "Always Blocked"]), el("p", { text: "These are removed for good before anything leaves. No setting can change this." }), el("div", { style: "height:8px" }), floorEl
    ])));
    root.appendChild(el("section", { class: "set", "aria-label": "Never-Send Words", "data-setting": "custom_strip_terms" }, [
      el("h3", { id: "words-title", tabindex: "-1", text: "Never-Send Words" }),
      el("p", { class: "set-desc", text: "Client names, project names or other words that must never leave this computer. Trade-off: your AI cannot read or repeat them." }),
      el("div", { class: "control" }, [el("div", { class: "inline-form" }, [input, addBtn]), chipsEl, countEl])
    ]));
    root.appendChild(el("section", { class: "set", "aria-label": "Entity Masker", "data-setting": "entity_policies" }, [
      el("div", { class: "set-head" }, [el("h3", { text: "Entity Masker" }), warnEl]),
      el("dl", { class: "legend-rows" }, [
        legend("Mask", "The AI sees a stand-in. The real value returns on this computer.", 2, 3),
        legend("Strip", "Gone for good. The AI cannot use it.", 3, 1),
        legend("Allow", "The cloud AI reads the real value.", 1, 3)
      ]),
      rowsEl
    ]));

    var learner = learnerParts(false);
    root.appendChild(el("section", { class: "set", "aria-label": LEARNER_TITLE, "data-part": "gliner", "data-setting": "gliner_auto_learn_enabled" }, [
      el("div", { class: "set-head" }, [icon("chip"), el("h3", { id: "learner-title", tabindex: "-1", text: LEARNER_TITLE }), infoPop(LEARNER_TITLE, LEARNER_HELP), learner.toggle]), learner.line
    ]));

    syncers.push(function () {
      var policies = ctrl.settings.entity_policies || {}, canMask = supports("entity_policies"), canStrip = supports("custom_strip_terms"), list = getWords();
      fillKeep(rowsEl, tunableLabels().map(function (lbl) {
        var cur = policies[lbl] || "mask";
        return el("div", { class: "mask-cell", "data-entity": lbl }, [
          el("div", { class: "name" }, [icon(LABEL_ICONS[lbl] || "user"), words(lbl)]),
          el("div", { class: "seg seg-s", role: "group", "aria-label": words(lbl) }, MASK_CHOICES.map(function (o) {
            return el("button", { type: "button", "data-k": lbl + ":" + o[0], "data-value": o[0], title: words(lbl) + ": " + MASK_HELP[o[0]], "aria-pressed": String(cur === o[0]), disabled: !canMask, text: o[1], onclick: function () {
              var next = Object.assign({}, ctrl.settings.entity_policies);
              if (next[lbl] === o[0]) return;
              next[lbl] = o[0];
              save({ entity_policies: next }, { message: words(lbl) + ": " + o[1].toLowerCase() });
            } });
          }))
        ]);
      }));
      var open = tunableLabels().filter(function (lbl) { return policies[lbl] === "allow"; });
      warnEl.hidden = canMask && !open.length;
      warnEl.textContent = !canMask ? BADGES.missing.text : "Cloud AI can read " + plural(open.length, "type", "types");
      fill(floorEl, (ctrl.hard_locked_entities || ["SECRET", "IBAN", "NATIONAL_ID", "CARD", "LOCAL_PATH"]).map(function (lbl) { return el("span", { class: "etag perm", text: words(lbl) }); }));
      input.disabled = addBtn.disabled = !canStrip;
      fillKeep(chipsEl, list.map(function (term) {
        return el("span", { class: "word-chip" }, [el("span", { text: term }), el("button", {
          type: "button", "data-k": "word:" + term, "aria-label": "Stop stripping " + term, text: "\u00d7",
          onclick: function () { save({ custom_strip_terms: getWords().filter(function (t) { return t !== term; }) }, { message: "Word removed from your list" }); }
        })]);
      }));
      countEl.textContent = !canStrip ? lockReason("custom_strip_terms") : (list.length ? list.length + " of 100 words" : "No words yet. Separate more than one word with a comma.");
    });
  }

  // Optional local model that reads your notes at night and teaches the Entity Masker new names. Stage 1 and the Models tab share these controls.
  var LEARNER_TITLE = "Auto-improve Entity Masker";
  var LEARNER_HELP = "Runs a pre-installed local AI detector (GLiNER) overnight on this computer (0 bytes leave). It checks your notes for names the fast rules missed and adds them automatically.";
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
    if (!g.installed) return "Not installed. Your Entity Masker works without it";
    var names = plural(Number(g.learned_count || 0), "name", "names") + " learned";
    if (ctrl.settings.gliner_auto_learn_enabled === false) return "Off \u00b7 " + names;
    if (!g.last_run_at) return "Never run";
    return (g.scheduled ? "Nightly \u00b7 " : "No schedule on this computer \u00b7 ") + names;
  }
  function learnerParts(full) {
    var toggle = el("button", { type: "button", class: "switch", role: "switch", "aria-label": LEARNER_TITLE, onclick: function () {
      var next = ctrl.settings.gliner_auto_learn_enabled === false;
      save({ gliner_auto_learn_enabled: next }, { message: LEARNER_TITLE + ": " + (next ? "on" : "off") });
    } });
    var facts = el("div", { class: "facts", role: "status" }), btn = el("button", { type: "button", class: "btn", id: full ? "gliner-run-models" : "gliner-run", text: "Run now", onclick: runLearner });
    syncers.push(function () {
      var g = capability("gliner_learner"), last = friendlyTime((g || {}).last_run_at), reason = lockReason("gliner_auto_learn_enabled");
      toggle.disabled = Boolean(reason);
      toggle.title = reason;
      toggle.setAttribute("aria-checked", String(!reason && ctrl.settings.gliner_auto_learn_enabled !== false));
      if (learning) fill(facts, [el("span", { class: "spin", "aria-hidden": "true" }), el("span", { text: "Reading your notes on this computer\u2026" })]);
      else fill(facts, [el("span", { text: learnerStatus(g) }), full && last ? el("span", { text: "Last run " + last }) : null]);
      btn.hidden = (!liveWritable && !demoLists) || !(learning || (g && g.can_run_now === true));
      btn.setAttribute("aria-disabled", String(learning));
      btn.textContent = learning ? "Running\u2026" : "Run now";
    });
    return { toggle: toggle, line: el("div", { class: "learner" }, [facts, btn]) };
  }

  // ---- Models ----

  var SERVICES = [
    { key: "local_chat", name: "Local LLM", url: "local_chat_url", model: "local_chat_model" },
    { key: "local_embed", name: "Search helper", url: "local_embed_url", model: "local_embed_model" },
    { key: "local_rerank", name: "Result sorter", url: "local_rerank_url", model: "local_rerank_model" },
    { key: "local_vision", name: "Image reader", url: "local_vision_url", model: "local_vision_model" }
  ];
  var HEALTH_WORDS = {
    online: ["Online", "is-good"], degraded: ["Slow or partly working", "is-ask"], loading: ["Starting", "is-ask"], offline: ["Offline", "is-warn"],
    blocked: ["Address not allowed", "is-warn"], unconfigured: ["Not set up", "is-idle"], checking: ["Checking\u2026", "is-idle"]
  };
  var LOCAL_APPS = [["Ollama", "http://127.0.0.1:11434"], ["LM Studio", "http://127.0.0.1:1234"], ["llama.cpp", "http://127.0.0.1:8080"]];
  var RAM_ROWS = [["8 to 16 GB", "Qwen 3 8B (Q4)", "Or Gemma 4 12B (Q4) with 16 GB"], ["24 GB", "Gemma 4 27B (Q4)", ""], ["32 GB or more", "Muse Glimmer 1.5 30B (INT4)", "Or Qwen 4 35B-A3B (Q4)"]];
  var probing = false;

  function healthOf(key) {
    var h = (ctrl.model_health || {})[key] || {};
    var w = HEALTH_WORDS[probing ? "checking" : h.status] || ["Not checked yet", "is-idle"];
    return { status: h.status || "", text: w[0] + (!probing && h.status === "online" && h.latency_ms != null ? ", " + Math.round(h.latency_ms) + " ms" : ""), cls: w[1], detail: probing ? "" : String(h.detail || "") };
  }
  function healthLine(key) {
    var h = healthOf(key);
    return el("span", { class: h.cls }, [el("span", { class: "dot" }), el("span", { text: h.text })]);
  }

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
      var h = healthOf(key || "local_chat"), name = SERVICES.filter(function (s) { return s.key === (key || "local_chat"); })[0].name;
      if (!quiet) showToast(h.status === "online" ? name + " answers. " + h.text + "." : name + ": " + h.text.toLowerCase() + ".", h.status !== "online");
    }, function (err) { probing = false; if (!quiet) showError(err); }).then(function () { syncControls(); renderHealth(); renderTips(); });
  }

  function renderHealth() {
    var chat = healthOf("local_chat"), checked = (ctrl.model_health || {}).checked_at;
    fill(byId("llm-status"), [healthLine("local_chat"), checked ? el("span", { text: "Checked " + friendlyTime(checked) }) : null]);
    byId("llm-help").textContent = !chat.status || probing || chat.status === "online" ? "" :
      ({ unconfigured: "Follow the steps below.", blocked: "Use an address on this computer or your private network.", degraded: "Your model app does not list the chosen model. Choose another one, or load it in your model app." }[chat.status] || "Start your model app, then test again. Until then questions about Sensitive Files stop, with 0 bytes sent.");
    all("[data-probe]").forEach(function (b) { b.setAttribute("aria-disabled", String(probing)); });
    if (advancedBuilt) fill(byId("health-grid"), SERVICES.slice(1, 3).map(function (s) {
      return el("div", null, [el("strong", { text: s.name }), healthLine(s.key)]);
    }));
    renderStatus();
  }

  // One model on the Models tab: what it is for, how strong and private it is, and what happens without it. The controls are next to it.
  function modelCard(o, controls) {
    var meter = el("div", { class: "meter" });
    syncers.push(function () { var n = o.level(); fill(meter, strengthCue(n[0], n[1])); });
    return el("section", { class: "model-card", "data-model-role": o.role, "aria-labelledby": o.id }, [
      el("div", { class: "model-about" }, [
        el("div", { class: "set-head" }, [icon(o.icon), el("h3", { id: o.id, tabindex: "-1", text: o.title }), o.info || null]),
        el("p", { class: "set-desc", text: o.use }), meter, el("p", { class: "control-hint" }, [el("b", { text: "Without it: " }), o.fallback])
      ]),
      el("div", { class: "model-setup" }, controls)
    ]);
  }
  function probeButton(id, key) {
    return el("button", { type: "button", class: "btn", id: id, "data-probe": key, text: "Test Connection", onclick: function () { if (!probing) probeModels(false, key); } });
  }

  function chatControls() {
    var setup = el("details", { class: "care", id: "llm-setup", open: Boolean(healthOf("local_chat").status) && healthOf("local_chat").status !== "online" }, [el("summary", { text: "Set up in 3 steps" }), el("ol", { class: "steps" }, [
      el("li", null, el("div", null, ["Pick a model that fits your memory.", el("table", { class: "ram" }, RAM_ROWS.map(function (r) {
        return el("tr", null, [el("th", { scope: "row", text: r[0] }), el("td", null, [el("b", { text: r[1] }), r[2]])]);
      }))])),
      el("li", null, el("div", null, ["Start it in your model app. Select the app to fill in its usual address.", el("div", { class: "filters" }, LOCAL_APPS.map(function (a) {
        return el("button", { type: "button", class: "chip", text: a[0], onclick: function () { save({ local_chat_url: a[1] }, { message: a[0] + " address saved" }); } });
      }))])),
      el("li", null, el("div", null, ["Choose the model in this card, then press Test Connection."]))
    ])]);
    return [
      el("div", { id: "local-llm-model" }, modelPicker("Model", "local_chat_model", "local_chat")),
      liveText("Address", "local_chat_url", "Only this computer or your private network is accepted."),
      el("div", { class: "learner" }, [el("div", { id: "llm-status", class: "status-strip", role: "status" }), probeButton("probe-btn", "local_chat")]),
      el("p", { id: "llm-help", class: "inline-note" }), setup
    ];
  }

  // The same list as in the gateway. A newer gateway sends its own list.
  var TEE_MODELS = [
    { id: "google/gemma-4-31b-it:tee", tee_verified: true, recommended: true, summary: "Strong daily model in an encrypted enclave" },
    { id: "deepseek/deepseek-v4-pro", summary: "Strongest reasoning" }, { id: "z-ai/glm-5.3", summary: "Fast daily balance" },
    { id: "deepseek/deepseek-v4.1-flash-1214", summary: "Fastest and lowest cost" }, { id: "moonshotai/kimi-k3.1-pro", summary: "Best for long documents" }
  ];
  function teeModels() {
    var list = (ctrl.capabilities || {}).tee_models;
    list = (Array.isArray(list) ? list : []).filter(function (m) { return m && typeof m.id === "string" && m.id; });
    return list.length ? list : TEE_MODELS;
  }

  function teeSummary(m) { return (TEE_MODELS.filter(function (t) { return t.id === m.id; })[0] || m).summary || String(m.label || ""); }

  function teeControls() {
    function code(text) { return el("code", { class: "mono", text: text }); }
    var picks = el("div", { id: "tee-picks" }), key = "openweight_zdr_model", lastRoute = "";
    var box = el("details", { class: "care", id: "zdr-setup" }, [el("summary", { text: "Set up your API key" }), el("ol", { class: "steps" }, [
      el("li", null, el("div", null, ["Create an API key at ", el("b", { text: "OpenRouter" }), " (with Zero Data Retention enabled) or ", el("b", { text: "Venice AI" }), "."])),
      el("li", null, el("div", null, ["Save the key on this computer (", code("chmod 600 ~/.config/openrouter/api-key"), ") or set ", code("AI_PRIVACY_KIT_ZDR_API_KEY"), ". Then restart Privacy Shield."])),
      el("li", null, el("div", null, ["Turn on ", el("b", { text: "Allow this model" }), " and choose Private AI Model (TEE) in Stage 5."]))
    ]), el("p", { class: "control-hint", text: "Privacy Shield saves your choice, but your host setup makes the call with this key. Until that works, questions about Sensitive Files stay blocked with 0 bytes sent." })]);
    function group(title, help, models) {
      if (!models.length) return null;
      return el("div", { class: "control" }, [
        el("div", { class: "control-label", text: title }), help ? el("p", { class: "field-help", text: help }) : null,
        el("div", { class: "picks two", role: "group", "aria-label": title }, models.map(function (m) {
          return el("button", { type: "button", class: "pick model", "data-k": "zdr:" + m.id, "data-zdr-model": m.id, disabled: Boolean(lockReason(key)), "aria-pressed": String(ctrl.settings[key] === m.id), onclick: function () { onChange(key, m.id); } }, [
            el("b", { class: "mono", text: m.id }), el("span", { class: "radio", "aria-hidden": "true" }), el("span", { class: "trade", text: teeSummary(m) }),
            m.tee_verified ? el("span", { class: "badge b-local", text: (m.recommended === true || m.id === (ctrl.capabilities || {}).recommended_tee_model) ? "Recommended \u00b7 TEE" : "TEE" }) : null
          ]);
        }))
      ]);
    }
    syncers.push(function () {
      var list = teeModels();
      fillKeep(picks, [
        group("Encrypted enclave (TEE)", "", list.filter(function (m) { return m.tee_verified === true; })),
        group("Zero retention by policy only", "No TEE. The provider promises not to keep your text, and you trust that promise.", list.filter(function (m) { return m.tee_verified !== true; }))
      ]);
      if (strictRoute() === "route_zdr" && lastRoute !== "route_zdr") box.open = true;
      lastRoute = strictRoute();
    });
    return [
      buildSwitch({ key: "openweight_zdr_enabled", type: "switch", label: "Allow this model",
        on: "It may receive text without passwords and ID numbers. Names can still be in it.",
        off: "It receives nothing." }),
      picks,
      liveText("Custom model ID", key, "An ID that ends with :tee runs in an enclave. Other IDs count as policy only.", function () { return ((ctrl.models_catalog || {}).openweight_zdr_models || []).concat(teeModels().map(function (m) { return m.id; })); }),
      box
    ];
  }

  function agentControls() {
    var facts = el("dl", { class: "legend-rows" });
    syncers.push(function () {
      var s = ctrl.settings, engine = { portable: "Portable Loop", native_antigravity: "Native Antigravity (Fast)", auto: "Auto" }[s.sandbox_harness_mode] || "Portable Loop";
      fill(facts, [["Sees", "Masked text only"], ["Engine", engine], ["Subagents", s.sandbox_allow_subagents ? "On, up to " + (s.sandbox_subagent_max_parallel || 1) + " at the same time" : "Off"]].map(function (f) {
        return el("div", null, [el("dt", { text: f[0] }), el("dd", { text: f[1] })]);
      }));
    });
    return [
      liveText("Cloud model", "default_cloud_target", "Receives masked text only. Your own AI agent can also use the model you chose in that app.", function () { return (ctrl.models_catalog || {}).cloud_targets || []; }),
      facts,
      el("div", { class: "filters" }, [
        el("button", { type: "button", class: "btn", id: "open-agents", text: "Connect agents in Stage 6", onclick: function () { goTo(6, "stage-6-title"); } }),
        el("button", { type: "button", class: "btn-quiet", text: "Engine and limits", onclick: function () { openAdvanced("engine"); } })
      ])
    ];
  }

  function buildModels() {
    var learner = learnerParts(true), root = byId("models-root");
    function local(key) { return function () { var size = /(\d+(?:\.\d+)?)\s*b(?![a-z])/i.exec(String(ctrl.settings[key] || "")); return [size && Number(size[1]) >= 24 ? 2 : 1, 3]; }; }
    [
      [{ role: "local_chat_sensitive", id: "local-llm-title", icon: "chip", title: "Sensitive Files & Local Chat", level: local("local_chat_model"),
        use: "Your Local LLM. It answers questions about Sensitive Files, checks AI edits and writes summaries on this computer.",
        fallback: "questions about Sensitive Files stop with 0 bytes sent. If you need stronger answers, use the Private AI Model (TEE)." }, chatControls()],
      [{ role: "private_ai_tee", id: "tee-title", icon: "zdr", title: "Private AI Model (TEE)", use: TEE_WORDS,
        level: function () { var id = String(ctrl.settings.openweight_zdr_model || ""); return [/pro\b/i.test(id) ? 3 : 2, inTee(id) ? 2 : 1]; },
        fallback: "Sensitive Files stay with your Local LLM, or stay blocked. You choose this in Stage 5." }, teeControls()],
      [{ role: "local_vision_ocr", id: "vision-title", icon: "image", title: "Local Vision & Screenshots", level: local("local_vision_model"),
        use: "Reads pictures on this computer: the read_image tool, images in your chats, and the screen for Desktop Control.",
        fallback: "the backup text reader (OCR) reads only the text in a picture." }, [
        modelPicker("Local Vision model", "local_vision_model", "local_vision"),
        liveText("Address", "local_vision_url", "Only this computer or your private network is accepted."),
        el("div", null, probeButton("probe-vision-btn", "local_vision")),
        buildSwitch({ key: "enable_ocr_fallback", type: "switch", label: "Backup text reader (OCR)", on: "Reads text in images on this computer when the image model is off.", off: "Images are skipped when the image model is off." })
      ]],
      [{ role: "auto_improve_entity_masker", id: "learner-models-title", icon: "shield", title: LEARNER_TITLE, info: infoPop(LEARNER_TITLE, LEARNER_HELP), level: function () { return [2, 3]; },
        use: "Finds new names in your notes at night, so your Entity Masker hides more. It is the same switch as in Stage 1.",
        fallback: "the fast built-in rules still mask names, contact details and secrets." }, [
        el("div", { class: "switch-row" }, [el("div", { class: "control-label", text: "Run every night" }), learner.toggle]), learner.line
      ]],
      [{ role: "frontier_agents_subagents", id: "agents-title", icon: "cloud", title: "Agents & Subagents (Frontier AI)", level: function () { return [3, localOnly() ? 3 : 2]; },
        use: "The strongest models, for code, research and long tasks. They see stand-ins in place of your private details.",
        fallback: "your Local LLM can still answer on this computer." }, agentControls()]
    ].forEach(function (c) { root.appendChild(modelCard(c[0], c[1])); });
  }

  // ---- Stage 5: Sensitive Files policy ----

  var syncPolicyNote = function () {};
  function buildStrictPolicy() {
    var hint = el("div", { class: "control-hint" }), warn = el("div", { class: "soft warn", id: "zdr-warning" }), stale = el("div", { class: "stale-bar", id: "strict-policy-sync" }, [
      el("span", { text: "Your masked copies still use older choices. Sync them to use the new ones." }), el("button", { type: "button", class: "btn", text: "Sync all folders", onclick: function () { syncFolders(""); } })
    ]);
    function button(c, run) {
      return el("button", { type: "button", class: "pick", "data-value": c.id, onclick: run }, [
        c.icon ? icon(c.icon) : null, el("b", { text: c.label }), el("span", { class: "radio", "aria-hidden": "true" }), el("span", { class: "trade", text: c.trade }), cue(c.p, c.c)
      ].concat((c.badges || []).map(badge)));
    }
    function choose(c) { if (strictRoute() !== c.id) save(supportedPatch(c.patch), { message: "Sensitive Files: " + c.label }); }
    function locked(c) { return Object.keys(c.patch).some(function (k) { return valueLocked(k, c.patch[k]); }) || (c.id === "auto_send" ? !supports("mirror_exclude_strict") : !supports("strict_file_policy")); }
    function isFrontier() { return !STRICT_CHOICES.some(function (c) { return c.id === strictRoute(); }); }
    var main = STRICT_CHOICES.map(function (c) { return button(c, function () { if (c.patch) choose(c); else if (!isFrontier()) choose(FRONTIER_CHOICES[0]); }); });
    var ways = FRONTIER_CHOICES.map(function (c) { return button(c, function () { choose(c); }); });
    var sub = el("div", { class: "sub-picks", id: "frontier-ways" }, [el("div", { class: "control-label", text: "When may a masked copy be sent?" }), el("div", { class: "picks two", role: "group", "aria-label": "When may a masked copy be sent?" }, ways)]);

    byId("strict-policy-root").appendChild(el("section", { class: "set", "aria-label": "What to do with Sensitive Files", "data-setting": "strict_file_policy" }, [
      el("div", { class: "set-head" }, [icon("shield"), el("h3", { id: "strict-policy-title", tabindex: "-1", text: "What to do with Sensitive Files" })]),
      el("p", { class: "set-desc" }, ["From strict to open. ", el("button", { type: "button", class: "link-btn", id: "open-strict-labels", text: "Label files in Stage 2", onclick: function () { goTo(2, "strict-title"); } })]),
      el("div", { class: "control" }, [el("div", { class: "picks one", role: "group", "aria-label": "What to do with Sensitive Files" }, [main[0], main[1], modelLine("chat"), main[2], modelLine("tee"), main[3], sub]), hint]),
      warn, stale
    ]));

    syncers.push(function () {
      var s = ctrl.settings, route = strictRoute(), frontier = isFrontier(), llm = healthOf("local_chat").status;
      main.forEach(function (b, i) {
        var c = STRICT_CHOICES[i];
        b.disabled = locked(c.patch ? c : FRONTIER_CHOICES[0]);
        b.setAttribute("aria-pressed", String(c.patch ? c.id === route : frontier));
      });
      ways.forEach(function (b, i) { b.disabled = locked(FRONTIER_CHOICES[i]); b.setAttribute("aria-pressed", String(FRONTIER_CHOICES[i].id === route)); });
      sub.hidden = !frontier;
      hint.textContent = lockReason("strict_file_policy") || (s.posture === "lockdown" ? "Maximum Privacy locks some of these choices."
        : (frontier && !FRONTIER_CHOICES.some(function (c) { return c.id === route; }) ? "An older setting is on (" + route + "). Choose one of the two ways above." : ""));
      hint.hidden = !hint.textContent;
      var zdrOff = route === "route_zdr" && s.openweight_zdr_enabled === false, noLlm = route === "auto_local" && llm && llm !== "online" && llm !== "loading";
      fill(warn, zdrOff ? [el("p", { text: "Questions about Sensitive Files are blocked now, because the Private AI Model (TEE) is off. " }), el("button", { type: "button", class: "link-btn", text: "Turn it on in Models \u2192", onclick: function () { openModels("tee-title"); } })]
        : (noLlm ? [el("p", { text: "Your Local LLM does not answer. Questions about Sensitive Files stop with 0 bytes sent until it runs. " }), el("button", { type: "button", class: "link-btn", text: "Fix it in Models \u2192", onclick: function () { openModels("local-llm-title"); } })] : []));
      warn.hidden = !zdrOff && !noLlm;
    });
    syncPolicyNote = function () { stale.hidden = !live.mirrors.items.some(function (m) { return choicesChanged(m.project_id); }); };
    syncers.push(function () { syncPolicyNote(); });
  }

  // ---- Stage 6: Agents ----

  var MCP_JSON = JSON.stringify({ mcpServers: { "ai-privacy-kit": { command: "privacy-gateway-v2", args: ["mcp"] } } }, null, 2);
  var APPS = [
    { id: "claude", name: "Claude Code", where: "Add this to .mcp.json in your project folder.", text: MCP_JSON },
    { id: "codex", name: "Codex", where: "Add this to ~/.codex/config.toml.", text: "[mcp_servers.ai-privacy-kit]\ncommand = \"privacy-gateway-v2\"\nargs = [\"mcp\"]" },
    { id: "opencode", name: "OpenCode", where: "Add this to opencode.json.", text: JSON.stringify({ mcp: { "ai-privacy-kit": { type: "local", command: ["privacy-gateway-v2", "mcp"], enabled: true } } }, null, 2) },
    { id: "t3", name: "T3 Code", where: "Add this in the MCP settings of T3 Code.", text: MCP_JSON }
  ];

  function buildApps() {
    var box = el("div"), current = APPS[0];
    var buttons = APPS.map(function (a) { return el("button", { type: "button", "data-app": a.id, text: a.name, onclick: function () { current = a; show(); } }); });
    function show() {
      buttons.forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-app") === current.id)); });
      fill(box, [el("p", { class: "control-hint", text: current.where }), copyBox(current.text, current.name + " config")], true);
    }
    byId("apps-root").appendChild(el("section", { class: "set", "aria-label": "Connect your AI agent" }, [
      el("h3", { text: "Connect your AI agent" }),
      el("p", { class: "set-desc", text: "Your agent then works through Privacy Shield. Turn off its own file and shell tools, or it can still read your real files." }),
      el("div", { class: "control" }, [el("div", { class: "seg", role: "group", "aria-label": "AI agent" }, buttons), box])
    ]));
    show();
    buildSettingCards("apps-root", CARDS.apps);
  }

  var AGENT_COMMANDS = [
    "# Change my Privacy Shield settings with this tool.", "# Read the schema first. Change only what I ask. Show me the result.", "",
    "privacy-gateway-v2 config schema", "privacy-gateway-v2 config show", "privacy-gateway-v2 config set sandbox_edit_approval=ask", "privacy-gateway-v2 config set entity_policies.ORG=strip",
    "privacy-gateway-v2 config strip add \"Project Falcon\"", "privacy-gateway-v2 config strict list", "privacy-gateway-v2 config strict allow \"notes/public-*.md\""
  ].join("\n");

  function buildAgentHelp() {
    var modal = byId("agent-modal");
    byId("agent-copy-root").appendChild(copyBox(AGENT_COMMANDS, "commands for your AI agent"));
    byId("agent-btn").addEventListener("click", function () { modal.showModal(); });
    byId("agent-close").addEventListener("click", function () { modal.close(); });
    modal.addEventListener("click", function (e) { if (e.target === modal) modal.close(); });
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
      work: ["M236 407V355", [246, 391, "edits"], null, 1], call: ["M440 407V355", [450, 391, "calls tools"], null, 1], cloud: ["M366 509V551", [378, 535, "placeholders only"], null, 1] } };
  var SLIM = { w: 344, h: 704, dev: [11, 11, 322, 550], ttl: [26, 33], prot: [24, 41, 206, 23],
    proj: [20, 74, 164, 78], con: [196, 74, 128, 78], ico: function (i) { return [207 + (i % 4) * 28, 105 + (i >> 2) * 22, 17]; },
    rec: [20, 182, 140, 84], jail: [20, 284, 304, 108], jt: [54, 305], jx: [212, 305], mir: [30, 316, 154, 66], res: [192, 316, 122, 66],
    you: [20, 436, 80, 60], gw: [148, 440, 176, 148], rule: [157, 490, 158, 42], pill: [157, 538, 158, 42], ag: [20, 638, 304, 56], out: [20, 588],
    e: { copy: ["M173 152V313", [189, 222, "masked copy"], [173, 218, "shield"]], conn: ["M292 152V313", [276, 236, "masked", "end"], [292, 232, "shield"]],
      ret: ["M42 316V269", [51, 279, "edits"]], home: ["M42 182V155", [51, 172, "real names back"]],
      ask: ["M100 461H145", [120, 430, "prompt", "middle"], [119, 461, "shield"]], reply: ["M148 486H103", [124, 509, "reply", "middle"], [128, 486, "loop"]],
      work: ["M162 437V385", [171, 421, "edits"], null, 1], call: ["M268 437V385", [277, 421, "tools"], null, 1], cloud: ["M250 591V635", [239, 618, "placeholders only", "end"], null, 1] } };
  var EDGE_STAGE = { copy: 3, conn: 4, ask: 5, work: 6, call: 6, cloud: 6, ret: 7, home: 7, reply: 7 };
  // What happens with Sensitive Files: icon, title, note, look.
  var ROUTES = {
    auto_local: ["chip", "Local LLM", "0 cloud bytes", ""], route_zdr: ["zdr", "Private AI (TEE)", "leaves device", "risk"], ask_case_by_case: ["ask", "Ask each time", "0 bytes until OK", "risk"],
    block_and_notify: ["stop", "Blocked", "0 bytes", "shut"], auto_send: ["cloud", "Auto-send", "masked, leaves device", "risk"], allow_masked: ["cloud", "Masked cloud", "leaves device", "risk"]
  };
  var drawnLoop = "";
  var spyStage = 1;

  function localOnly() { return ctrl.settings.posture === "lockdown" || ctrl.settings.default_preset === "local" || sameValue("preferred_privacy_option", ctrl.settings.preferred_privacy_option, "local_only"); }
  function on(key) { return supports(key) && ctrl.settings[key] !== "off" && ctrl.settings[key] !== false; }

  function loopFacts(small) {
    var s = ctrl.settings, names = live.mirrors.items.map(function (m) { return String(m.project_id || ""); });
    if (!names.length && live.mirrors.state !== "ready") names = ((ctrl.mirror_status || {}).projects || []).map(function (p) { return String(p.name || p.project_id || "Folder"); });
    var max = small ? 20 : 32, waiting = live.proposals.items.length, extra = live.mirrors.items.reduce(function (n, m) { return n + extraCount(m); }, 0);
    var stale = live.mirrors.items.filter(needsSync).length, person = (s.entity_policies || {}).PERSON || "mask", route = strictRoute();
    // The gateway blocks a cloud route when everything must stay local, or when the provider is off.
    if (route !== "auto_local" && (localOnly() || (route === "route_zdr" && s.openweight_zdr_enabled === false))) route = "block_and_notify";
    return {
      small: small,
      folders: !names.length ? [live.mirrors.state === "loading" ? "loading\u2026" : "no folders yet"] : [names.length > 1 ? clip(names[0], max - 10) + ", + " + (names.length - 1) + " more" : clip(names[0], max)].concat(extra ? plural(extra, "Sensitive File", "Sensitive Files") : []),
      stale: stale,
      mirror: [{ mask: "PERSON_1", strip: "names removed", allow: "names readable" }[person], (s.mirror_exclude_strict === false ? "+ Sensitive Files" : "no Sensitive Files")],
      tools: [on("sandbox_prefer_deterministic_tables"), on("sandbox_allow_exec"), on("image_policy_mode"), on("web_search_policy_mode"), on("browser_interaction_mode"), on("desktop_control_mode"), on("comms_personal_mode"), on("sandbox_action_approval")],
      route: route, llm: healthOf("local_chat").status, local: localOnly(), preview: s.require_confirmation_gate !== false,
      agent: on("sandbox_allow_subagents") ? (small ? "+ up to " + (s.sandbox_subagent_max_parallel || 1) + " read-only subagents" : "works in your Sandbox, + up to " + (s.sandbox_subagent_max_parallel || 1) + " subagents") : (small ? "works in your Sandbox" : "thinks in the cloud, works in your Sandbox"),
      edit: s.sandbox_edit_approval || (s.sandbox_allow_edits === false ? "read_only" : "ask"), waiting: waiting, review: on("reconciler_review_mode"),
      words: textList(s.custom_strip_terms).length
    };
  }

  function drawLoop() {
    var host = byId("loop-svg"), width = host.clientWidth;
    if (!width && drawnLoop) return;
    var small = width > 0 && width < 460, L = small ? SLIM : WIDE, f = loopFacts(small), key = JSON.stringify(f);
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

    svg.appendChild(node(1, "Always Blocked, Never-Send Words and Entity Masker", [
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
    var r = ROUTES[f.route] || ROUTES.auto_local;
    if (f.route === "auto_local" && f.llm && f.llm !== "online" && f.llm !== "loading") r = ["chip", "LLM offline", "0 bytes", "risk"];
    var ready = f.tools.filter(Boolean).length + " of " + f.tools.length + " on";
    svg.appendChild(node(4, ready, box(L.con, "plug", "Safe Tools", [], 4).concat(small ? [] : txt(L.con[0] + L.con[2] - 11, L.con[1] + 22, "s", ready, "end"),
      ["table", "term", "image", "find", "web", "desk", "chat", "act"].map(function (name, i) { var p = L.ico(i); return glyph(name, p[0], p[1], p[2], f.tools[i] ? "" : "o"); }),
      box(L.res, "plug", small ? "Results" : "Safe Tools results", small ? ["live data,", "masked"] : ["live data, masked the same way"]))));

    var last = f.local ? ["0 bytes to cloud", "", ""] : (f.preview ? ["you approve", "text shown first", ""] : ["no preview", "leak check only", "risk"]);
    svg.appendChild(node(5, "Sensitive Files: " + r[1] + ", " + r[2] + ". Before sending: " + last[0] + (last[1] ? ", " + last[1] : ""), box(L.gw, "gate", "Final checks", small ? ["masks + leak-checks"] : [], 5).concat(small ? [] : [txt(L.gw[0] + 116, L.gw[1] + 22, "s", "masks + leak-checks every prompt")], [pill(L.rule, "Sensitive Files", r[1], r[3], r[0]), pill(L.pill, "Before sending", last[0], last[2], "ask")])));
    svg.appendChild(node(6, "Your AI agent and its subagents", box(L.you, "user", "You", ["your agent"]).concat(f.local
      ? box(L.ag, "cloud", "Cloud agent not used", ["0 bytes leave this computer"], 6) : box(L.ag, "cloud", "Cloud Frontier Agent", [f.agent], 6))));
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
    byId("loop-caption").textContent = stage ? STAGES[stage].cap + " Select it again to see all stages." : "Select a part of the loop to see only its settings.";
  }

  function smooth() { return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"; }

  // Shows one stage, or all of them with 0, and brings it into view.
  function selectStage(n, scroll) {
    stage = n;
    all(".stage").forEach(function (s) { s.hidden = Boolean(n) && Number(s.getAttribute("data-stage")) !== n; });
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

  function renderStatus() {
    var a = state.analytics || {}, series = (a.daily_series || []).filter(function (d) { return d.day !== "unknown"; });
    var today = state.is_demo && series.length ? series[series.length - 1].day : new Date().toISOString().slice(0, 10);
    var hidden = series.reduce(function (n, d) { return d.day === today ? n + d.items_protected : n; }, 0);
    var leaks = (a.recent_events || []).filter(function (ev) { return !ev.leak_guard_passed && ev.bytes_outbound > 0; }).length;
    function item(name, text, cls) { return el("span", { class: cls }, [el("span", { class: "dot" }), el("span", { text: name + ": " + text })]); }
    var chat = healthOf("local_chat");
    fill(byId("status-strip"), [
      item("Local LLM", chat.text.toLowerCase(), chat.cls), item("Hidden today", plural(hidden, "item", "items"), hidden ? "is-good" : "is-idle"),
      item("Leak check", leaks ? plural(leaks, "leak", "leaks") : "0 leaks", leaks ? "is-warn" : "is-good")
    ]);
  }

  // ---- Tips & Optimizations ----

  // A tip may only change its own small setting. It can never switch a protection level or replace a list you made.
  var UNSAFE_TIP_KEYS = ["posture", "default_preset", "preset", "preferred_privacy_option", "custom_strip_terms", "mirror_strict_allowlist", "mirror_strict_additions", "extra_system_prompt", "browser_allowed_domains"];
  var showAllTips = false;

  function hiddenTips() { try { return JSON.parse(readPref("privacy-shield-tips") || "{}") || {}; } catch (e) { return {}; } }

  function safePatch(patch) {
    var keys = Object.keys(patch || {});
    if (!keys.length || keys.some(function (k) { return UNSAFE_TIP_KEYS.indexOf(k) !== -1 || !supports(k); })) return null;
    var out = clone(patch);
    // A tip for this policy sets both settings, the same as the card in stage 5.
    if (out.strict_file_policy && supports("mirror_exclude_strict")) out.mirror_exclude_strict = true;
    if (out.entity_policies) out.entity_policies = Object.assign({}, ctrl.settings.entity_policies, out.entity_policies);
    return out;
  }

  // Old gateways also send notes with nothing to set up. The bar shows only real improvements.
  var NOT_A_TIP = /^(?:tighten_strict_pruning|leak_guard_stopped|review_leak_blocks|check_local_chat|strict_route_zdr|all_checks|open_live)/;
  var NOT_A_TIP_TITLE = /^\s*(?:raise strict pruning|leak guard stopped)/i;
  // Plain "now" and "with this upgrade" words for the suggestions the gateway is known to send.
  var TIP_WORDS = {
    re_enable_direct_pii_masking: ["Mask names and contact details again", "Some of these leave this computer as real values.", "The AI sees stand-ins, and you still get the real values back.", "Turn on masking"],
    enable_confirm_gate_after_leaks: ["See the text before it is sent", "Masked text goes out without a preview.", "You check each text and approve it first.", "Turn on preview"],
    prefer_typed_token_mode: ["Use labels as stand-ins", "Fake names can be mistaken for real people.", "Labels are clear, and real values come back more reliably.", "Use labels"],
    add_custom_strip_terms: ["Add your private project and client names", "Your Never-Send Words list is empty, so special names can be missed.", "These words never leave this computer.", "Add words"],
    check_local_embed_offline: ["Turn on the search helper", "Search in your notes matches words only.", "It also finds notes by meaning.", "Open model settings"],
    check_local_rerank_offline: ["Turn on the result sorter", "Search results are in a rough order.", "The best notes come first.", "Open model settings"],
    shadow_unrestored_tokens: ["Fix stand-ins that stay in answers", "Some answers still show a stand-in.", "Real values come back in each answer.", "Use labels"],
    shadow_recall_noise_floor: ["Find more of the right notes", "Search leaves out some related notes.", "Answers use more of your notes.", "Include more notes"]
  };
  // Where a suggestion without its own setting leads to.
  var TIP_PLACES = [
    [/zdr|zero-data|tee\b|(?:private|sensitive) file|strict/i, function () { goTo(5, "strict-policy-title"); }], [/review/i, function () { goTo(7, "review-title"); }],
    [/browser/i, function () { goTo(4, "browser-title"); }], [/mirror|folder|project/i, function () { goTo(2, "folders-title"); }],
    [/word/i, function () { goTo(1, "words-title"); }], [/local_(?:embed|rerank)/i, function () { openAdvanced("models"); }], [/gliner|name learning/i, function () { goTo(1, "learner-title"); }], [/local_|model/i, function () { openModels("local-llm-title"); }], [/shadow|quality/i, function () { openAdvanced("quality"); }]
  ];
  function firstSentence(text) { return (/^.*?[.!?](?=\s|$)/.exec(text) || [text])[0]; }

  // Each tip says what happens now, and what gets better.
  function computeTips() {
    var tips = [], s = ctrl.settings, edits = live.proposals.items.length, locked = s.posture === "lockdown";
    var recs = (ctrl.recommendations || []).filter(function (rec) { return rec && !NOT_A_TIP.test(String(rec.id || "")) && !NOT_A_TIP_TITLE.test(String(rec.title || "")) &&
      !(strictRoute() === "auto_send" && has(rec.patch, "strict_file_policy")); });
    function add(id, tone, title, now, then, label, run, sig) { tips.push({ id: id, tone: tone, title: title, now: now, then: then, label: label, run: run, sig: String(sig === undefined ? title : sig) }); }
    // The gateway can already suggest the same thing. Then this page does not repeat it.
    function gap(open, key, id, title, now, then, label, run) {
      if (open && !locked && !recs.some(function (rec) { return has(rec.patch, key) || String(rec.id).indexOf(id) !== -1; })) add(id, "is-good", title, now, then, label, run);
    }

    if (edits) add("edits", "is-ask", plural(edits, "pending edit", "pending edits") + " waiting in Review & Apply", "Your real files do not have these changes yet.", "You approve the good edits, and your files are up to date.", "Review edits", function () { goTo(7, "pending-title"); }, live.proposals.items.map(function (p) { return p.proposal_id; }).join());

    var stale = live.mirrors.items.filter(needsSync).map(function (m) { return m.project_id; });
    if (stale.length) {
      add("sync", "is-ask", "Sync needed on " + plural(stale.length, "folder", "folders"), stale.length === 1 ? clip(stale[0], 40) + " still uses an older masked copy." : "These folders still use older masked copies.", "Your AI works with your newest files and choices.",
        "Sync now", function () { goTo(2, "folders-title"); if (stale.length === 1) syncFolders(stale[0]); else syncFolders(""); }, stale.join());
    }
    var llm = healthOf("local_chat").status, route = strictRoute(), zdrOff = route === "route_zdr" && s.openweight_zdr_enabled === false;
    if (llm === "offline" || llm === "blocked" || llm === "degraded") {
      add("llm", "is-warn", "Local LLM offline \u2014 fallback active", route === "auto_local" ? "Questions about Sensitive Files stop safely with 0 bytes sent." : "Work that needs your Local LLM stops safely with 0 bytes sent.",
        "You get these answers on this computer again.", "Fix connection", function () { openModels("local-llm-title"); }, llm);
    }
    if (zdrOff) {
      add("zdr", "is-ask", "Turn on your Private AI Model (TEE)", "The model is off, so questions about Sensitive Files are blocked.", "They get an answer with zero data retention.", "Open Models", function () { openModels("tee-title"); }, "off");
    }
    recs.forEach(function (rec) {
      var id = String(rec.id || ""), known = TIP_WORDS[id], patch = safePatch(rec.patch), tone = rec.severity === "high" ? "is-warn" : (rec.severity === "medium" ? "is-ask" : "is-good");
      var title = known ? known[0] : plain(rec.title || "Suggestion").replace(/\(s\)/g, /^1\b/.test(rec.title) ? "" : "s"), label = known ? known[3] : plain(rec.action_label || "Open settings");
      var rawNow = plain(firstOf(rec, ["now", "current", "detail"]) || "").trim();
      var split = /^(?:Now:\s*)?([\s\S]*?)\s*(?:->|\u2192)\s*With this upgrade:\s*([\s\S]*)$/i.exec(rawNow);
      var now = known ? known[1] : (split ? split[1] : firstSentence(rawNow)).replace(/^\s*Now:\s*/i, "").trim();
      var then = known ? known[2] : plain(firstOf(rec, ["upgrade", "with_upgrade"]) || (split && split[2].trim()) || rec.impact || "").replace(/^\s*(?:(?:->|\u2192)\s*)?With this upgrade:\s*/i, "").trim();
      var place = TIP_PLACES.filter(function (p) { return p[0].test(id + " " + (known ? "" : rec.title)); })[0];
      if (zdrOff && /zdr/i.test(id)) return;
      if (patch) add(id, tone, title, now, then, label, function () { save(safePatch(rec.patch), { message: title }); });
      else if (place) add(id, tone, title, now, then, label, place[1]);
      else if (rec.action_label) add(id, tone, title, now, then, label, function () { openAdvanced("routing"); });
    });

    gap(s.reconciler_review_mode === "off" && s.sandbox_edit_approval !== "read_only" && s.sandbox_allow_edits !== false, "reconciler_review_mode", "local_review", "Let this computer check AI edits first", "No model checks AI edits before they reach your files.", "A model on this computer checks risky and large edits, with 0 bytes sent.",
      "Turn on Auto Review", function () { goTo(7, "review-title"); save({ reconciler_review_mode: "auto" }, { message: "Local Review Agent: Auto" }); });
    gap(s.browser_interaction_mode && s.browser_interaction_mode !== "off" && (ctrl.capabilities || {}).browser_driver_available === false, "browser_interaction_mode", "browser_driver", "Add a browser driver", "Private Web Browser is on, but there is no driver, so no page opens.", "Your AI reads websites for you, with private details masked.",
      "Open browser setup", function () { goTo(4, "browser-title"); });
    gap(route === "block_and_notify", "strict_file_policy", "private_files", "Get answers about Sensitive Files too", "Questions about Sensitive Files get no answer.", "Your Local LLM can answer them here, with 0 bytes sent.",
      "Open Stage 5", function () { goTo(5, "strict-policy-title"); });
    gap(s.mirror_auto_onboard_projects === false, "mirror_auto_onboard_projects", "auto_mirrors", "Protect new projects automatically", "You add each new project folder yourself.", "A new project gets a masked copy when you first ask about it.",
      "Turn on Auto Mirrors", function () { goTo(2, "folders-title"); save({ mirror_auto_onboard_projects: true }, { message: "New projects are set up automatically" }); });
    if (locked) add("lockdown", "is-good", "Maximum Privacy is on", "Cloud AI and most Safe Tools are off.", "Another protection level gives you more help, with your details masked.", "Change protection level", function () { openAdvanced("danger"); }, "on");
    return tips;
  }

  function renderTips() {
    var dismissed = hiddenTips(), tips = computeTips(), open = tips.filter(function (t) { return dismissed[t.id] !== t.sig; }), hiddenCount = tips.length - open.length;
    var most = narrow() ? 2 : 3, shown = showAllTips ? open : open.slice(0, most);
    var link = open.length > most ? el("button", { type: "button", class: "link-btn", "data-k": "tips-all", text: showAllTips ? "Show fewer" : "Show all " + open.length, onclick: function () { showAllTips = !showAllTips; renderTips(); } })
      : (hiddenCount ? el("button", { type: "button", class: "link-btn", "data-k": "tips-back", text: "Show " + plural(hiddenCount, "hidden tip", "hidden tips"), onclick: function () { writePref("privacy-shield-tips", "{}"); renderTips(); } }) : null);
    fillKeep(byId("tips"), [
      el("div", { class: "tips-head" }, [icon(open.length ? "bolt" : "check"), el("h2", { style: "font-size:inherit", text: open.length ? "Tips & Optimizations" : "Tips & Optimizations: all good, no open tips" }), link]),
      shown.length ? el("ul", { class: "tip-list" }, shown.map(function (t) {
        return el("li", { class: "tip", "data-tip": t.id }, [
          el("strong", null, [el("span", { class: "dot " + t.tone }), el("span", { text: t.title })]),
          el("dl", { class: "tip-diff" }, [t.now ? el("div", null, [el("dt", { text: "Now" }), el("dd", { text: t.now })]) : null, t.then ? el("div", { class: "up" }, [el("dt", { text: "\u2192 With this upgrade" }), el("dd", { text: t.then })]) : null]),
          el("button", { type: "button", class: "btn tip-go", "data-k": "tip:" + t.id, text: t.label, onclick: t.run }),
          el("button", { type: "button", class: "tip-x", "data-k": "hide:" + t.id, "aria-label": "Hide tip: " + t.title, text: "\u00d7", onclick: function () {
            var d = hiddenTips();
            d[t.id] = t.sig;
            writePref("privacy-shield-tips", JSON.stringify(d));
            renderTips();
          } })
        ]);
      })) : null
    ]);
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

  // One request in one shape, from the audit log, the local shield log, or the gateway's own threads.
  function normalizeTurn(ev, facts) {
    var hidden = hiddenList(ev.hidden_items), perm = firstOf(ev, ["permanently_removed", "permanently_removed_counts"]), rev = firstOf(ev, ["reversibly_masked", "reversibly_masked_counts"]), more = facts[ev.trace_id] || {};
    if (!perm || typeof perm !== "object") perm = countItems(hidden, "stripped");
    if (!rev || typeof rev !== "object") rev = countItems(hidden, "masked");
    var bytes = Number(firstOf(ev, ["bytes_outbound", "bytes"]) || 0), latency = firstOf(ev, ["latency_ms"]);
    if (latency === undefined) latency = more.latency_ms;
    return {
      trace: String(firstOf(ev, ["trace_id", "event_id"]) || ""), time: String(firstOf(ev, ["timestamp", "created_at"]) || ""), model: String(firstOf(ev, ["model", "selected_model"]) || more.selected_model || ""),
      verdict: String(ev.verdict || (bytes ? "airlock_cloud" : "kept_local")), bytes: bytes, latency: latency, product: String(ev.product || ""), summary: plain(ev.summary || ev.kept_local_summary || ev.status),
      items: Math.max(Number(ev.items_protected || 0), sum(perm) + sum(rev)), rows: Number(firstOf(ev, ["table_rows_kept_local"]) || more.table_rows_kept_local || 0), messages: Number(firstOf(ev, ["private_messages_filtered"]) || more.private_messages_filtered || 0),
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
    var last = turns[turns.length - 1] || {}, perm = {}, rev = {}, models = [], leakOk = true, bytes = 0, items = 0, rows = 0, messages = 0;
    turns.forEach(function (t) {
      Object.keys(t.perm).forEach(function (k) { perm[k] = (perm[k] || 0) + Number(t.perm[k] || 0); });
      Object.keys(t.rev).forEach(function (k) { rev[k] = (rev[k] || 0) + Number(t.rev[k] || 0); });
      if (t.model && models.indexOf(t.model) === -1) models.push(t.model);
      if (!t.leakOk) leakOk = false;
      bytes += t.bytes;
      items += t.items;
      rows += t.rows;
      messages += t.messages;
    });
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
        return turn(match ? Object.assign({}, ev, { hidden_items: match.hidden_items }) : ev);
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
    return [t.label, t.key, t.models.join(" "), t.calls.map(function (c) { return c.name + " " + c.kept; }).join(" "), PRODUCT_WORDS[t.product] || t.product, Object.keys(t.perm).concat(Object.keys(t.rev)).map(function (k) { return k + " " + words(k); }).join(" "),
      t.turns.map(function (x) { return x.summary + " " + x.trace + " " + x.hidden.map(function (h) { return h.placeholder; }).join(" "); }).join(" ")
    ].join(" ").toLowerCase().indexOf(threadSearch.toLowerCase()) !== -1;
  }

  function verdictBadge(v) { var m = VERDICT_META[v] || VERDICT_META.kept_local; return el("span", { class: "badge " + m.cls, text: m.label }); }
  function routeBadge(v) { var m = VERDICT_META[v]; return el("span", { class: "badge " + m.cls, text: { airlock_cloud: "Sent", kept_local: "Local", schema_sql: "Local Math" }[v] || m.label }); }
  function leakBadge(t) {
    return t.leakOk ? el("span", { class: "is-good", text: "\u2713 leak check" })
      : el("span", { class: "is-warn", text: t.bytes ? "leak check failed" : "leak stopped" });
  }
  function countTags(map, cls) {
    return Object.keys(map).filter(function (k) { return Number(map[k]) > 0; }).map(function (k) { return el("span", { class: "etag " + cls, title: k, text: words(k) + " " + fmtNum(map[k]) }); });
  }

  function swapRow(it) {
    var stripped = it.action === "stripped", original;
    // While hidden, the real text is not in the page at all, so it cannot be copied or guessed from its length.
    if (!it.original) original = null;
    else if (revealed) original = el("span", { class: "swap-original", text: it.original });
    else original = el("span", { class: "swap-original blurred", "aria-label": "Hidden value", text: "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" });
    return el("li", { class: "swap" }, [
      el("span", { class: "swap-kind", text: words(it.label) }), original, original ? el("span", { class: "swap-arrow", "aria-label": "became", text: "\u2192" }) : null,
      el("span", { class: "swap-placeholder" + (stripped ? " stripped" : ""), text: stripped ? "stripped" : (it.placeholder || "masked") })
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
      el("h4", null, [icon("lock"), tool ? "Real values kept on your device \u00b7 0 bytes sent by the tool" : "Kept 100% on your device \u00b7 0 bytes sent to cloud"]),
      el("dl", null, facts.map(function (f) { return el("div", null, [el("dt", { text: f[0] }), el("dd", { text: f[1] })]); })),
      tags.length ? el("div", { class: "tags" }, tags) : null,
      el("p", null, [el("b", { text: "Why it stayed local: " }), keptWhy(last)])
    ]);
  }
  // One line for a thread without counts. A thread that stayed here gets the box above in place of it.
  function noDetails(t) {
    return threadRoute(t) === "blocked" ? "Privacy Shield stopped this request." + (t.bytes ? "" : " 0 bytes left this computer.") : "No private details were found in this thread.";
  }

  // These tools contact a website, so "0 bytes sent" would not be the full story for them.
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
        if (c.bytes === 0 && (c.blocked || !has(PUBLIC_WEB, c.name))) tags.push(el("span", { class: "badge b-local", title: "The tool sent nothing itself. Your AI gets only the masked result.", text: "0 bytes sent" }));
        else if (c.bytes) tags.push(el("span", { class: "badge b-cloud", text: fmtBytes(c.bytes) + " sent, cleaned first" }));
        return el("li", { class: "tool-call", "data-tool": c.name }, [
          el("span", { class: "etag mono", title: has(TOOL_SOURCES, c.name) ? TOOL_SOURCES[c.name] : "Safe Tool", text: c.name + (c.times > 1 ? " \u00d7" + c.times : "") }),
          el("div", null, [el("div", { text: c.kept || "Ran on this computer." }), tags.length ? el("div", { class: "tags" }, tags) : null])
        ]);
      }))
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
      var now = picked === t;
      nodes.push(el("button", {
        type: "button", class: "thread", "data-k": "thread:" + t.key, "data-thread": t.key, "aria-expanded": String(now), "aria-controls": "thread-detail",
        onclick: function () { selectedThread = now && narrow() ? "" : t.key; renderThreads(); }
      }, [
        el("b", { text: clip(t.label, 110) }), el("time", { datetime: t.last, text: friendlyTime(t.last) }),
        el("span", { class: "meta" }, [routeBadge(threadRoute(t)), el("span", { text: !t.items && t.messages ? plural(t.messages, "message", "messages") + " kept local" : (!t.items && t.rows ? plural(t.rows, "row", "rows") + " kept local" : plural(t.items, "item", "items") + " hidden") }), t.count > 1 ? el("span", { text: plural(t.count, "turn", "turns") }) : null, leakBadge(t)])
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
          onclick: function () { filterEntity = filterEntity === k ? "" : k; renderEntityBars(); renderLog(); }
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
          filterVerdict = "blocked"; filterSearch = r.code; byId("search-input").value = r.code; syncFilterChips(); renderLog();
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
      kpi("Kept local", fmtNum(k.zero_egress_requests) + " of " + fmtNum(k.total_requests), "requests with 0 bytes sent"),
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
          type: "button", class: "link-btn", "data-k": "log:" + ev.trace_id, "aria-expanded": String(open), text: fmtTime(ev.timestamp),
          onclick: function () { expandedTrace = open ? "" : ev.trace_id; renderLog(); }
        })),
        el("td", null, el("span", { class: "badge " + vm.cls, text: vm.label })),
        el("td", null, el("div", { class: "tags" }, tags)),
        el("td", { text: plain(ev.summary || ev.status) })
      ]));
      if (open) {
        rows.push(el("tr", null, el("td", { colspan: "4" }, el("dl", { class: "receipt" }, [
          ["Trace ID", ev.trace_id], ["Sensitivity", LEVEL_WORDS[ev.sensitivity] || ev.sensitivity], ["Route and guarantee", (TIER_WORDS[ev.tier] || ev.tier) + ", " + (PROMISE_WORDS[ev.trust_guarantee] || ev.trust_guarantee || "none")],
          ["Model and providers", (ev.selected_model || "none") + ", " + ((ev.providers || []).join(", ") || "none")],
          ["Product and step", product(ev.product) + (ev.gate_action ? ", " + (STEP_WORDS[ev.gate_action] || ev.gate_action) : "")], ["Text sent", fmtBytes(ev.bytes_outbound)], ["Time taken", Math.round(ev.latency_ms || 0) + " ms"],
          ["Stop code", ev.error_code || "none"], ["Leak check", ev.leak_guard_passed ? "Passed" : "Failed, request stopped"],
          ["Notes", [].concat((ev.warnings || []).map(plain), Object.keys(ev.blocked_tiers || {}).map(function (k) { return (TIER_WORDS[k] || k) + ": " + String(ev.blocked_tiers[k]).replace(/_/g, " "); })).join("; ") || "none"]
        ].map(function (p) { return el("div", null, [el("dt", { text: p[0] }), el("dd", { text: String(p[1] || "-") })]); })))));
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

  // This tab is drawn only while it is open.
  function renderActivity() {
    if (activeTab !== "activity") return;
    renderThreads();
    renderBreakdowns();
    renderTimeline((state.analytics || {}).daily_series);
    renderEntityBars();
    renderLog();
    byId("generated-at").textContent = (state.analytics || {}).generated_at ? "Updated " + friendlyTime(state.analytics.generated_at) : "";
  }

  // ---- Advanced settings ----
  // Every control here saves at once, like the rest of the page.

  function field(label, control, help, valueEl) {
    return el("div", null, [
      el("label", null, [el("span", { class: "field-label" }, [el("span", { text: label }), valueEl || null]), control]),
      help ? el("div", { class: "field-help", text: help }) : null
    ]);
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
    var sel = el("select", { class: "select-input", "data-advanced": key, onchange: function () { onChange(key, sel.value); } },
      options.map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
    follow(sel, key, function (v) { sel.value = (options.filter(function (o) { return sameValue(key, o[0], v); })[0] || [""])[0]; });
    return field(label, sel, help);
  }
  function liveRange(label, key, min, max, step, help, unit) {
    var out = el("span", { class: "mono" });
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
  function liveCheck(label, key, onText, offText) { return buildSwitch({ key: key, label: label, on: onText, off: offText }); }

  function section(id, title, note, children) {
    return el("details", { class: "adv-section", id: "adv-" + id, "data-section": id }, [el("summary", null, [title, el("span", { text: note })]), el("div", { class: "adv-body" }, children)]);
  }

  function promptField() {
    var count = el("span", { class: "mono" }), key = "extra_system_prompt";
    var area = el("textarea", { class: "textarea-input", maxlength: "2000", "data-advanced": "extra_system_prompt",
      oninput: function () { count.textContent = area.value.length + " / 2000"; }, onchange: function () { onChange(key, area.value.trim()); } });
    follow(area, key, function (v) { area.value = v || ""; count.textContent = area.value.length + " / 2000"; });
    var snippets = [
      ["Keep health and legal here", "Never summarize personal health, medical, or legal disputes for cloud models; keep those details local."],
      ["Short, direct answers", "Keep replies concise, direct, and structured with clear next actions."],
      ["Never guess hidden values", "Preserve every <<...>> placeholder and [REDACTED] marker verbatim without guessing original values."]
    ];
    return [
      field("Instruction", area, "This can make privacy stricter. It can never switch off the leak check. It is saved when you leave the box.", count),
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
        statPair("Complete / accurate, out of 10", (sh.mean_completeness != null ? sh.mean_completeness : "-") + " / " + (sh.mean_accuracy != null ? sh.mean_accuracy : "-")),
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
      if (r.clinical_guard_triggered) counts.push(el("span", { class: "etag local-data", text: "Health values protected" }));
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
    [["Privacy / 10", "privacy_score", 10], ["Usefulness / 10", "utility_score", 10], ["Secrets stopped %", "hard_secrets_blocked_pct", 100], ["Sensitive local %", "strict_kept_local_pct", 100]].forEach(function (m, i) {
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

  function abView() {
    var sel = el("select", { class: "select-input", "aria-label": "Compare with", onchange: function () { abChoice = sel.value; } }, [
      ["strict", "Strict"], ["lockdown", "Lockdown"], ["balanced", "Balanced"], ["fast", "Fast"], ["surrogate", "Realistic fake names"]
    ].map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
    sel.value = abChoice;
    var ab = lastAbResult, result = null;
    if (ab && ab.a && ab.b) {
      var d = ab.delta || {};
      result = el("div", { class: "stack" }, [
        el("p", null, [el("strong", { text: plain(ab.verdict) })]),
        el("div", { class: "legend" }, [el("span", null, [el("i", { class: "swatch c-cloud" }), ab.label_a || "Current"]), el("span", null, [el("i", { class: "swatch c-local" }), ab.label_b || "Candidate"])]),
        el("div", { class: "grid-2" }, [abChart(ab.a, ab.b), el("div", null, [
          statPair("Privacy change", String(d.privacy_score || 0)), statPair("Usefulness change", String(d.utility_score || 0)),
          statPair("Personal details exposed", (d.direct_pii_leak_pct || 0) + "%"), statPair("Average text sent", (d.avg_outbound_bytes || 0) + " B"),
          statPair("Items protected", ab.a.items_protected + " \u2192 " + ab.b.items_protected), statPair("Examples changed", (d.changed_scenarios || 0) + " of " + (ab.a.scenarios_run || 12))
        ])]),
        el("div", { class: "table-wrap" }, el("table", { class: "log" }, [
          el("thead", null, el("tr", null, ["Example", "Current route", "Candidate route", "Current privacy / use", "Candidate privacy / use"].map(function (t) { return el("th", { text: t }); }))),
          el("tbody", null, (ab.diffs || []).map(function (row) {
            return el("tr", null, [el("td", { text: row.title }), el("td", { text: (TIER_WORDS[row.a.tier] || row.a.tier) + ", " + fmtBytes(row.a.outbound_bytes) }), el("td", { text: (TIER_WORDS[row.b.tier] || row.b.tier) + ", " + fmtBytes(row.b.outbound_bytes) }),
              el("td", { text: row.a.privacy_score + " / " + row.a.utility_score }), el("td", { text: row.b.privacy_score + " / " + row.b.utility_score })]);
          }))
        ]))
      ]);
    }
    return [
      el("p", { class: "field-help", text: "Compare your settings with another set on 12 made-up examples. Runs on this computer." }),
      el("div", { class: "inline-form" }, [sel, el("button", { type: "button", class: "btn-primary", disabled: !liveWritable, text: "Compare", onclick: function () {
        if (abChoice === "surrogate") runAb({ candidate_patch: { airlock_mode: "plausible_surrogate" }, label_b: "Realistic fake names (B)" });
        else runAb({ candidate_posture: abChoice, label_b: sel.options[sel.selectedIndex].text + " (B)" });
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

  var advancedBuilt = false;
  function buildAdvanced() {
    if (advancedBuilt) return;
    advancedBuilt = true;
    var chat = ctrl.models_catalog || {};
    function known(service) { return function () { return (((ctrl.model_health || {})[service] || {}).models || []).concat(chat[service + "_models"] || []); }; }
    byId("advanced-root").appendChild(el("div", null, [
      section("routing", "Cloud route and stand-ins", "Where questions go, and what replaces a private detail", [
        el("div", { class: "fields" }, [
          liveSelect("Where questions go", "default_preset", [["local", "This computer only"], ["safe-frontier", "Masked cloud"], ["auto", "Automatic, by sensitivity"]], "Trade-off: this computer sends 0 bytes, the cloud gives stronger answers."),
          liveSelect("Preferred AI", "preferred_privacy_option", [["local_only", "Local LLM"], ["openweight_zdr", "Private AI Model (TEE)"], ["masked_frontier", "Masked frontier AI"]], "Local LLM keeps all work here, and 0 bytes go to the cloud. The other two set what the advice prefers."),
          liveSelect("Style of stand-ins", "airlock_mode", [["typed_token", "Labels, such as <<PERSON_1>>"], ["plausible_surrogate", "Realistic fake names"]], "Trade-off: labels are the safest, fake names read more naturally.")
        ]),
        liveCheck("Shift dates", "enable_date_perturbation", "Dates move a little before they leave. Medical results never change.", "Dates are masked by your Entity Masker choice only."),
        liveCheck("Scale amounts", "enable_numeric_perturbation", "Amounts change a little before they leave. Doses and lab values never change.", "Amounts are masked by your Entity Masker choice only.")
      ]),
      section("prompt", "Extra instruction for your AI", "Added to each question", promptField()),
      section("limits", "Detection limits", "When a text counts as too personal", el("div", { class: "fields" }, [
        liveRange("Sensitive Files cutoff", "strict_chunk_prune_threshold", 0, 0.5, 0.01, "Higher leaves out more loosely related Sensitive Files."),
        liveRange("Search match cutoff", "reranker_noise_floor", 0, 0.2, 0.001, "Higher keeps only closer matches."),
        liveRange("Warn after this many personal clues", "qi_warning_threshold", 1, 10, 1, "Small clues together can identify a person."),
        liveRange("Stop after this many personal clues", "qi_block_threshold", 2, 12, 1, "Must be higher than the warning number.")
      ])),
      section("engine", "Sandbox engine and work limits", "How the agent runs, its time, turns and subagents", [
        el("div", { id: "engine-cards" }),
        el("div", { class: "fields" }, [
          liveSelect("Masked project copies", "mirror_mode", [["persistent", "One copy for each project"], ["ephemeral", "New copy for each question"]]),
          liveRange("Max parallel subagents", "sandbox_subagent_max_parallel", 1, 5, 1, "Trade-off: more helpers are faster on large tasks, and use more tokens and memory. It counts only while subagents are on in stage 6."),
          liveRange("Turns for each task", "sandbox_max_turns", 2, 16, 1, "More turns give more depth and use more tokens."),
          liveRange("Time for each task", "sandbox_max_wall_seconds", 30, 900, 30, "Your AI stops cleanly at this limit and still gives an answer.", " s")
        ])
      ]),
      section("web", "Search and browser details", "Search service, websites and visual pages", el("div", { class: "fields" }, [
        liveSelect("Search service", "web_search_backend", [["duckduckgo", "DuckDuckGo"], ["searxng", "Your own SearXNG"], ["brave", "Brave Search"]]),
        liveText("SearXNG address", "searxng_url"),
        liveSelect("Visual pages, such as Google Docs and Miro", "browser_canvas_handoff_mode", [["ask_cloud_handoff", "Ask before cloud help"], ["local_only", "This computer only"], ["allow_frontier", "Allow cloud help"]]),
        liveText("Only allow these websites", "browser_allowed_domains", "Separate with commas. Leave empty to allow all public websites.")
      ])),
      section("models", "Other local models", "Search, sorting and daily summary", [
        el("div", { id: "health-grid", class: "svc" }),
        el("div", { class: "fields" }, SERVICES.slice(1, 3).reduce(function (list, s) {
          return list.concat([liveText(s.name + " address", s.url), liveText(s.name + " model", s.model, "", known(s.key))]);
        }, []).concat(liveText("Daily summary model", "local_digest_model", "", known("local_chat")))),
        el("p", { class: "field-help", text: "Only addresses on this computer or your private network are accepted. Your Local LLM and image reader are in the Models tab." })
      ]),
      section("quality", "Answer quality", "Masked answers compared with direct answers", [
        el("div", { id: "quality-box" }),
        el("div", { class: "table-wrap" }, el("table", { class: "log" }, [
          el("thead", null, el("tr", null, ["Task", "Local LLM", "Private AI (TEE)", "Masked frontier", "Best choice"].map(function (t) { return el("th", { text: t }); }))), el("tbody", { id: "bench-body" })
        ]))
      ]),
      section("simulator", "Privacy simulator", "See what would leave, with 0 bytes sent", el("div", { id: "sim-root", class: "stack" })),
      section("ab", "A/B lab", "Compare settings on 12 made-up examples", el("div", { id: "ab-root", class: "stack" })),
      section("floor", "Protections that are always on", "No setting can change these", (ctrl.locked_invariants || []).map(function (inv) {
        return el("div", null, [el("strong", { text: plain(inv.label) }), el("div", { class: "field-help", text: plain(inv.detail) })]);
      })),
      section("rollback", "Rollback", "Go back up to 10 saved changes", rollbackView())
    ]));
    buildSettingCards("engine-cards", CARDS.engine);
    buildDanger();
    renderAdvancedLab();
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

  // ---- Danger Zone ----
  // The only place that changes many settings at once. Nothing happens before you confirm.

  function choosePreset(preset) {
    var message = preset.title + " is on";
    if (!liveWritable) { save(previewPreset(preset)); return Promise.resolve(); }
    return postFirst([controlApiBase + "/presets", "/api/presets"], { preset: preset.id }).then(function (data) {
      if (!data.settings) return refreshLive();
      applyState(data);
    }).then(function () { showToast(message, false, undoLast); }).catch(function (err) {
      if (err.status === 404) return save({ posture: preset.posture }, { message: message });
      showError(err);
    });
  }
  // A real gateway sets these itself. The preview shows the main effects.
  function previewPreset(preset) {
    var base = (ctrl.posture_presets || {})[preset.posture] || {}, patch = {};
    Object.keys(base).forEach(function (k) { if (k !== "title" && k !== "tagline") patch[k] = base[k]; });
    patch.posture = preset.posture;
    patch.entity_policies = Object.assign({}, ctrl.settings.entity_policies, base.entity_policies);
    if (preset.id === "maximum_privacy") {
      Object.assign(patch, { preferred_privacy_option: "local_only", openweight_zdr_enabled: false, sandbox_allow_exec: false, sandbox_allow_edits: false, sandbox_edit_approval: "read_only", sandbox_allow_subagents: false,
        sandbox_git_mode: "off", sandbox_action_approval: "ask_always", strict_file_policy: "block_and_notify", comms_personal_mode: "off", browser_interaction_mode: "off", desktop_control_mode: "off",
        web_search_policy_mode: "off", image_policy_mode: "strict", browser_canvas_handoff_mode: "local_only" });
    }
    return supportedPatch(patch);
  }
  function resetDefaults() {
    if (!liveWritable) { showToast("Preview only. Nothing was reset.", false); return Promise.resolve(); }
    return request(controlApiBase + "/config/reset", {}).then(function (data) {
      applyState(data);
      showToast("Safe defaults are back", false, undoLast);
    }).catch(showError);
  }

  function buildDanger() {
    var levels = el("div", { class: "seg seg-s", role: "group", "aria-label": "Protection level", "data-advanced": "posture" }), box = el("div", { class: "confirm", role: "group", "aria-label": "Confirm", hidden: true });
    var resetRow = el("div", { class: "danger-row", id: "danger-reset" }), levelRow = el("div", { class: "danger-row" });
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
    var buttons = PRESETS.map(function (p) {
      var b = el("button", { type: "button", "data-preset": p.id, text: p.title.replace(" (Recommended)", ""), onclick: function () {
        confirmIn(levelRow, "Change many settings to " + p.title + "?", [p.desc].concat(p.effects, "Your Never-Send Words and folders stay. You can undo this in Rollback."), "Yes, use " + p.title.replace(" (Recommended)", ""), function () { choosePreset(p); }, b);
      } });
      levels.appendChild(b);
      return b;
    });
    var reset = el("button", { type: "button", class: "btn-warn", id: "reset-btn", text: "Reset defaults", onclick: function () {
      var s = ctrl.settings, effects = ["Every setting on this page goes back to its safe default."];
      if (textList(s.custom_strip_terms).length) effects.push(plural(textList(s.custom_strip_terms).length, "Never-Send Word is", "Never-Send Words are") + " removed from your list.");
      if (textList(s.mirror_strict_allowlist).length) effects.push(plural(textList(s.mirror_strict_allowlist).length, "Normal label is", "Normal labels are") + " removed, so those files are Sensitive again.");
      if (textList(s.mirror_strict_additions).length) effects.push(plural(textList(s.mirror_strict_additions).length, "Sensitive label that you added is", "Sensitive labels that you added are") + " removed.");
      if (s.extra_system_prompt) effects.push("Your extra instruction is removed.");
      confirmIn(resetRow, "Reset all settings?", effects.concat("Your folders, files, pending edits and log do not change. You can undo this in Rollback."), "Yes, reset all settings", resetDefaults, reset);
    } });
    [[resetRow, "Reset defaults", "Sets every setting back to the safe default.", reset], [levelRow, "Protection level", "Replaces many of your settings in one step.", levels]].forEach(function (r) {
      r[0].appendChild(el("div", null, [el("h4", { text: r[1] }), el("p", { class: "small muted", text: r[2] })]));
      r[0].appendChild(r[3]);
      byId("danger-root").appendChild(r[0]);
    });
    syncers.push(function () { buttons.forEach(function (b, i) { b.setAttribute("aria-pressed", String(ctrl.settings.posture === PRESETS[i].posture)); }); });
  }

  function openAdvanced(id) {
    switchTab("advanced");
    var target = id === "danger" ? byId("danger-title") : byId("advanced-root").querySelector('[data-section="' + id + '"]');
    if (target.tagName === "DETAILS") target.open = true;
    target.scrollIntoView({ block: "start", behavior: smooth() });
    (target.querySelector("summary") || target).focus({ preventScroll: true });
  }

  // Opens one model on the Models tab, and puts the focus on its heading.
  function openModels(id) {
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
    if (path === "/capabilities") return ok(ctrl.capabilities);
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
    renderStatus();
    drawLoop();
  }

  function renderAll() {
    syncControls();
    renderPending();
    renderFolders();
    renderTips();
    renderActivity();
    renderHealth();
    if (advancedBuilt) renderQuality();
    renderRaw();
  }

  function renderRaw() {
    if (byId("raw-config").open) byId("raw-json").textContent = JSON.stringify(ctrl.settings, null, 2);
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
    if (activeTab !== "overview") switchTab("overview");
    if (stage !== n) selectStage(n, false);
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
      nav.appendChild(el("button", { type: "button", "data-stage": n, "aria-pressed": "false", title: n ? s.short : "", text: n ? n + " " + s.chip : "All stages", onclick: function () { selectStage(n, true); } }));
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
    buildFolderForm();
    buildSettingCards("folder-cards", CARDS.folders);
    buildStrictAllowlist();
    buildSettingCards("mirror-cards", CARDS.mirror);
    buildSettingCards("connector-cards", CARDS.connectors);
    buildSettingCards("surface-cards", CARDS.surfaces);
    buildSettingCards("tool-cards", CARDS.tools);
    buildModels();
    buildStrictPolicy();
    buildSettingCards("gate-cards", CARDS.gate);
    buildApps();
    buildSettingCards("review-cards", CARDS.review);
    buildNoteModal();
    buildAgentHelp();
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
    byId("raw-config").addEventListener("toggle", renderRaw);
    byId("open-connector-details").addEventListener("click", function () { openAdvanced("web"); });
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
      if (wasNarrow !== narrow()) { wasNarrow = narrow(); renderActivity(); renderTips(); }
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
            "local_vision_model": "gemma-4-12b-vision",
            "default_cloud_target": "frontier-airlock",
            "mirror_mode": "persistent",
            "mirror_exclude_strict": True,
            "mirror_auto_onboard_projects": True,
            "mirror_strict_allowlist": [],
            "mirror_strict_additions": [],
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
            "openweight_zdr_model": "google/gemma-4-31b-it:tee",
            "gliner_auto_learn_enabled": True,
        },
        "advisor": {
            "active_option": "masked_frontier",
            "summary_headline": (
                "Choose the highest-privacy option that still meets your quality bar: "
                "Local 0 B for Sensitive Files & Safe Tools, Masked Frontier for complex multi-file coding & vault synthesis, "
                "and the Private AI Model (TEE) when your local model is not strong enough."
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
                        "Sensitive Files: personal, health, finance & HR notes",
                        "Web Search synthesis & PII-scrubbed fact lookup",
                        "Vision/OCR document reading (0 raw pixels out)",
                        "Interactive Web Browse & AX+SoM Desktop UI control",
                    ],
                    "tradeoff": "Lower multi-file coding/reasoning ceiling than frontier models; best for Safe Tools and private records.",
                    "settings_patch": {"preferred_privacy_option": "local_only", "posture": "lockdown", "openweight_zdr_enabled": False},
                    "active": False,
                },
                {
                    "id": "openweight_zdr",
                    "rank": 2,
                    "title": "Option 2 · Private AI Model (TEE)",
                    "badge": "TEE · No Training",
                    "privacy_grade": "Strong (7.5/10)",
                    "leaves_machine": "Hard-stripped task context (zero secrets/IBANs/IDs/paths; zero Sensitive Files, unless you choose that route) sent to a model in an encrypted enclave (TEE) with zero data retention.",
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
                    "title": "Option 3 · Masked Frontier",
                    "badge": "Privacy Shield + Sandbox",
                    "privacy_grade": "High (8.8/10)",
                    "leaves_machine": "Only masked text from the Masked Mirror leaves (0 raw secrets, 0 raw pixels, 0 Sensitive Files); real details are restored locally.",
                    "best_for": [
                        "Complex multi-repo coding, debugging & architecture reviews",
                        "Cross-note knowledge vault synthesis & project planning",
                        "Nuanced multilingual reasoning with OS-sandboxed mirror edits",
                    ],
                    "tradeoff": "Higher latency per multi-turn run than single-shot cloud; Sensitive Files go to Option 1 Local (0 B).",
                    "settings_patch": {"preferred_privacy_option": "masked_frontier", "posture": "balanced", "openweight_zdr_enabled": False},
                    "active": True,
                },
            ],
            "benchmarks": [
                {"surface": "Sensitive Files (health, tax, diary)", "local": "7.0/10 · 0 B · $0", "openweight_zdr": "Blocked, unless you allow it", "masked_frontier": "Goes to your Local LLM, 0 B", "winner": "local_only", "winner_label": "Option 1 · Local 0 B", "guidance": "By default Sensitive Files stay on this computer or are blocked. They go to a Private AI Model (TEE) only when you choose that route."},
                {"surface": "Multi-Repo Coding & Infra", "local": "3.5/10 · 0 B", "openweight_zdr": "5.0–5.3/10 · $0.005–0.05", "masked_frontier": "6.6–7.7/10 · ~140s", "winner": "masked_frontier", "winner_label": "Option 3 · Masked Frontier", "guidance": "Masked Frontier beats unmasked open-weight by +1.3 to +2.6/10 on complex multi-file debugging; budget open-weight shines on single-file edits."},
                {"surface": "Vault & Knowledge Synthesis", "local": "4.8/10 · 0 B", "openweight_zdr": "3.9–4.5/10 · ~46s", "masked_frontier": "6.9/10 · ~145s", "winner": "masked_frontier", "winner_label": "Option 3 · Masked Frontier", "guidance": "The Masked Mirror + local search hints beat direct open-weight while masking all personal identifiers."},
                {"surface": "Web Search & Fact Fetch", "local": "90% · 8.0s · 0 B LLM", "openweight_zdr": "80–90% · 10.6s", "masked_frontier": "90% · +masking", "winner": "local_only", "winner_label": "Option 1 · Local 0 B", "guidance": "Local synthesis matches cloud accuracy with 0 PII query leaks and $0 token cost; escalate to Web Browse only for JS-heavy pages."},
                {"surface": "Interactive Web Browse (SPAs)", "local": "83% (100% forms) · 6.6s · 0 B", "openweight_zdr": "67% · 6.3–12.3s", "masked_frontier": "Optional canvas handoff", "winner": "local_only", "winner_label": "Option 1 · Local 0 B", "guidance": "DOM-first local driver with step memory & deterministic safety brakes beats open-weight on forms/tables at 0 cloud bytes."},
                {"surface": "Vision & Document OCR", "local": "100% recall · 0.2–14s · 0 B", "openweight_zdr": "Raw pixels leave", "masked_frontier": "Uses local OCR pre-caption", "winner": "local_only", "winner_label": "Option 1 · Local 0 B", "guidance": "Local OCR (0.2s) + local VLM (14s) extract 100% of fields with zero raw pixels leaving your machine."},
                {"surface": "Computer Control / Desktop UI", "local": "100% (AX+SoM, 1.6s) vs 0% raw x,y", "openweight_zdr": "100% SoM (1.0s) vs 0% raw x,y", "masked_frontier": "Fallback for visual canvas only", "winner": "local_only", "winner_label": "Option 1 · Local AX+SoM", "guidance": "Raw pixel (x,y) guessing fails on both local 12B and cloud 235B models; AX tree + Set-of-Mark [ref] hits 100% locally in ~1.6s."},
            ],
        },
        "posture_presets": {
            "lockdown": {"title": "Lockdown (Local Only)", "tagline": "0 bytes to cloud. Everything stays strictly on your own hardware.", "default_preset": "local", "airlock_mode": "typed_token", "require_confirmation_gate": True, "strict_chunk_prune_threshold": 0.12, "reranker_noise_floor": 0.01, "qi_warning_threshold": 2, "qi_block_threshold": 4, "enable_date_perturbation": True, "enable_numeric_perturbation": True, "entity_policies": {"PERSON": "strip", "EMAIL": "strip", "PHONE": "strip", "ORG": "strip", "LOC": "strip", "DATE": "mask", "AMOUNT": "mask"}},
            "strict": {"title": "Strict (Review Before Send)", "tagline": "Confirm every cloud payload, strip contact details, mask names/dates/amounts.", "default_preset": "safe-frontier", "airlock_mode": "typed_token", "require_confirmation_gate": True, "strict_chunk_prune_threshold": 0.10, "reranker_noise_floor": 0.008, "qi_warning_threshold": 2, "qi_block_threshold": 4, "enable_date_perturbation": True, "enable_numeric_perturbation": True, "entity_policies": {"PERSON": "mask", "EMAIL": "strip", "PHONE": "strip", "ORG": "mask", "LOC": "mask", "DATE": "mask", "AMOUNT": "mask"}},
            "balanced": {"title": "Balanced (Recommended)", "tagline": "Hard-strips secrets/IDs/paths; reversibly masks all personal details with full restore.", "default_preset": "safe-frontier", "airlock_mode": "typed_token", "require_confirmation_gate": True, "strict_chunk_prune_threshold": 0.08, "reranker_noise_floor": 0.005, "qi_warning_threshold": 3, "qi_block_threshold": 5, "enable_date_perturbation": True, "enable_numeric_perturbation": True, "entity_policies": {"PERSON": "mask", "EMAIL": "mask", "PHONE": "mask", "ORG": "mask", "LOC": "mask", "DATE": "mask", "AMOUNT": "mask"}},
            "fast": {"title": "Fast (Work Utility Priority)", "tagline": "Locks secrets/IBANs/IDs/paths and masks people/emails/phones; keeps orgs, dates & amounts readable.", "default_preset": "auto", "airlock_mode": "typed_token", "require_confirmation_gate": False, "strict_chunk_prune_threshold": 0.05, "reranker_noise_floor": 0.005, "qi_warning_threshold": 4, "qi_block_threshold": 6, "enable_date_perturbation": False, "enable_numeric_perturbation": False, "entity_policies": {"PERSON": "mask", "EMAIL": "mask", "PHONE": "mask", "ORG": "allow", "LOC": "allow", "DATE": "allow", "AMOUNT": "allow"}},
        },
        "hard_locked_entities": ["SECRET", "IBAN", "NATIONAL_ID", "CARD", "LOCAL_PATH"],
        "tunable_entities": ["PERSON", "EMAIL", "PHONE", "ORG", "LOC", "DATE", "AMOUNT"],
        "locked_invariants": [
            {"id": "hard_secret_redaction", "label": "Secrets, IBANs, National IDs, Cards & Local Paths", "status": "LOCKED · Always Strip", "detail": "Permanently removed before any cloud handoff."},
            {"id": "outbound_leak_guard", "label": "Leak check before every send", "status": "LOCKED · Always On", "detail": "A second scan stops the request with 0 bytes sent if a secret is still in it."},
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
                    ("local_chat", 38, ("local-reader", "gemma-4-12b", "qwen-3-8b")),
                    ("local_embed", 9, ()),
                    ("local_rerank", 12, ()),
                    ("local_vision", 41, ("local-vision", "gemma-4-12b-vision")),
                )
            },
        )
        eff_control_state.setdefault("capabilities", dict(SYNTHETIC_DEMO_CAPABILITIES))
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
            '<p class="preview-note">This is a preview with example settings. You can try every control, '
            "but nothing is saved. Open the dashboard in your own Privacy Shield to make real changes.</p>"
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
      {mode_pill}
      <button id="agent-btn" class="btn" type="button">Let your AI agent edit this</button>
      {setup_link}
      {refresh_button}
    </div>
  </header>
  {preview_note}

  <section id="tips" class="tips" aria-label="Tips and optimizations"></section>

  <nav class="tab-nav" role="tablist" aria-label="Privacy Shield sections">
    <button class="tab-btn" id="tab-overview" role="tab" aria-controls="panel-overview" aria-selected="true" data-tab="overview" type="button">Overview<span id="tab-pending" class="tab-count" hidden></span></button>
    <button class="tab-btn" id="tab-models" role="tab" aria-controls="panel-models" aria-selected="false" data-tab="models" type="button">Models</button>
    <button class="tab-btn" id="tab-activity" role="tab" aria-controls="panel-activity" aria-selected="false" data-tab="activity" type="button">Activity</button>
    <button class="tab-btn" id="tab-advanced" role="tab" aria-controls="panel-advanced" aria-selected="false" data-tab="advanced" type="button">Advanced</button>
  </nav>

  <main>
  <div class="tab-panel" id="panel-overview" role="tabpanel" aria-labelledby="tab-overview" data-panel="overview">
    <div class="workbench">
      <figure class="loop">
        <div id="loop-svg"></div>
        <figcaption id="loop-caption" aria-live="polite"></figcaption>
        <div id="status-strip" class="status-strip" role="group" aria-label="Live status"></div>
      </figure>

      <div id="stages">
        <div id="stage-nav" class="stage-nav" role="group" aria-label="Choose a stage"></div>

        <section class="stage" data-stage="1" aria-labelledby="stage-1-title">
          <div class="stage-head"><span class="num" aria-hidden="true">1</span><h2 id="stage-1-title" tabindex="-1">Entity Masker &amp; Always Blocked</h2><p>What the cloud AI sees in place of your private details.</p></div>
          <div id="masking-root"></div>
        </section>

        <section class="stage" data-stage="2" aria-labelledby="stage-2-title">
          <div class="stage-head"><span class="num" aria-hidden="true">2</span><h2 id="stage-2-title" tabindex="-1">Masked Folders &amp; Sensitive Files</h2><p>Your AI works in a masked copy of each folder, never in the original.</p></div>
          <div class="set">
            <div class="set-head"><h3 id="folders-title" tabindex="-1">Masked folders</h3></div>
            <div id="folders-root" class="feed control"></div>
          </div>
          <div id="folder-form-root"></div>
          <div id="folder-cards"></div>
          <div id="strict-allowlist-root"></div>
        </section>

        <section class="stage" data-stage="3" aria-labelledby="stage-3-title">
          <div class="stage-head"><span class="num" aria-hidden="true">3</span><h2 id="stage-3-title" tabindex="-1">Masked Mirror &amp; Sandbox</h2><p>A closed work area with no internet and no access to your other files.</p></div>
          <div class="set"><div class="soft">
            <div class="set-head">A fresh copy for every turn <span class="badge b-device">Copy-on-write</span></div>
            <p>Each turn starts from a clean copy of the Masked Mirror. A failed or bad run leaves nothing behind.</p>
          </div></div>
          <div id="mirror-cards"></div>
        </section>

        <section class="stage" data-stage="4" aria-labelledby="stage-4-title">
          <div class="stage-head"><span class="num" aria-hidden="true">4</span><h2 id="stage-4-title" tabindex="-1">Safe Tools</h2><p>What your AI may look at outside your files. Results are masked before your AI reads them.</p></div>
          <div id="connector-cards"></div>
          <div role="group" aria-labelledby="surface-title">
            <div class="group-head"><h3 id="surface-title">Browser &amp; Desktop</h3><p class="set-desc">Your AI can look at websites and apps through this computer. Set each one on its own.</p></div>
            <div id="surface-cards"></div>
          </div>
          <div id="tool-cards"></div>
          <div class="set filters"><span class="small muted">More detail in Advanced:</span><button id="open-connector-details" class="link-btn" type="button">allowed websites and visual pages</button></div>
        </section>

        <section class="stage" data-stage="5" aria-labelledby="stage-5-title">
          <div class="stage-head"><span class="num" aria-hidden="true">5</span><h2 id="stage-5-title" tabindex="-1">Privacy Shield: final checks</h2><p>The last gate before anything leaves this computer. You decide here what happens with Sensitive Files.</p></div>
          <div id="strict-policy-root"></div>
          <div id="gate-cards"></div>
        </section>

        <section class="stage" data-stage="6" aria-labelledby="stage-6-title">
          <div class="stage-head"><span class="num" aria-hidden="true">6</span><h2 id="stage-6-title" tabindex="-1">Agents &amp; Subagents</h2><p>Use the AI agent you already have. It sees placeholders for everything you mask.</p></div>
          <div id="apps-root"></div>
        </section>

        <section class="stage" data-stage="7" aria-labelledby="stage-7-title">
          <div class="stage-head"><span class="num" aria-hidden="true">7</span><h2 id="stage-7-title" tabindex="-1">Review &amp; Apply</h2><p>Puts real details back on this computer, checks for conflicts, and updates your files.</p></div>
          <div class="set">
            <div class="set-head"><h3 id="pending-title" tabindex="-1">Pending Edits</h3><span id="pending-count" class="badge b-ask" hidden></span><button id="pending-refresh" class="btn" type="button">Check for edits</button></div>
            <p class="set-desc">Edits your AI made in a masked copy. Your real files change only when you apply them.</p>
            <div id="pending-root" class="feed control"></div>
          </div>
          <div id="review-cards"></div>
        </section>

        <details id="raw-config" class="plain"><summary>View raw config JSON (optional)</summary><pre id="raw-json" class="pre-box" tabindex="0" aria-label="Raw config JSON"></pre></details>
      </div>
    </div>
  </div>

  <div class="tab-panel" id="panel-models" role="tabpanel" aria-labelledby="tab-models" data-panel="models" hidden>
    <div class="page-head"><div><h2>Models</h2><p>Which model does which job, how strong and how private it is, and how to change it.</p></div></div>
    <div id="models-root"></div>
  </div>

  <div class="tab-panel" id="panel-activity" role="tabpanel" aria-labelledby="tab-activity" data-panel="activity" hidden>
    <div class="page-head">
      <div><h2>Activity &amp; Hidden Data</h2><p>What your AI asked, what stayed here, and what was hidden.</p></div>
      <span id="generated-at" class="small muted"></span>
    </div>
    <div id="kpi-grid" class="kpis"></div>

    <section aria-labelledby="threads-title">
      <div class="section-head">
        <div><h3 id="threads-title">Threads and queries</h3><p id="thread-note" class="small muted"></p></div>
        <div class="section-tools">
          <button id="blur-btn" class="btn" type="button" aria-pressed="false"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"></path><circle cx="12" cy="12" r="3"></circle></svg><span id="blur-label">Reveal real values</span></button>
          <button id="clear-shield-btn" class="btn" type="button">Clear local log</button>
        </div>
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

    <div class="panels">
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
      <section><h3>What was hidden</h3><p class="card-hint">Select a type to filter the log below.</p><div id="entity-bars"></div></section>
      <section><h3>Where requests went</h3><div id="tier-breakdown"></div></section>
    </div>

    <section aria-labelledby="log-title">
      <div class="section-head"><h3 id="log-title" tabindex="-1">Audit log</h3><span id="log-count" class="card-hint"></span></div>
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
    <div class="page-head"><div><h2>Advanced</h2><p>Fine control for experts. The standard choices are safe for most people. Each change is saved at once.</p></div></div>
    <div id="advanced-root"></div>
    <section class="danger" aria-labelledby="danger-title">
      <h3 id="danger-title" tabindex="-1">Danger Zone</h3>
      <p class="small muted">These actions change many settings at once. You always confirm first.</p>
      <div id="danger-root"></div>
    </section>
  </div>
  </main>

  <footer class="foot">
    <span>AI Privacy Kit ({DASHBOARD_SCHEMA_VERSION})</span>
    <span>This page loads nothing from the internet.</span>
  </footer>
</div>
<dialog id="note-modal" aria-labelledby="note-title">
  <div class="note-head">
    <div>
      <h2 id="note-title"></h2>
      <p id="note-state" class="small muted"></p>
    </div>
    <button id="note-close" class="btn" type="button">Close</button>
  </div>
  <div id="note-body" class="note-body" tabindex="0" role="region" aria-label="Note text"></div>
</dialog>
<dialog id="agent-modal" aria-labelledby="agent-title">
  <div class="note-head"><h2 id="agent-title">Let your AI agent edit this</h2><button id="agent-close" class="btn" type="button">Close</button></div>
  <div class="note-body">
    <p>Paste this in your AI agent and say what you want to change. The same safety rules apply: what is Always Blocked stays blocked.</p>
    <div id="agent-copy-root"></div>
    <p class="field-help">Press Refresh on this page to see the change. Undo is in Advanced, Rollback.</p>
  </div>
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
