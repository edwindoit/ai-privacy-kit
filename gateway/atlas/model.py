"""Conceptual architecture model, privacy boundaries, data flows, and threat matrix.

Organizes every live module under ``gateway/`` around the 3 focused privacy
products powered by one shared, swappable Local Engine plus Benchmark & CLI
tooling:
1. Private Connector (scoped comms/mail bridge, redactor & reversible Airlock)
2. Private Ops (local-first scheduled digests, finalizer & 0600 archives)
3. Vault Airlock (tiered local vault search, review gate & Schema-Only SQL)
4. Shared Local Engine & Privacy Core (swappable local models, router, Airlock, audit)
5. Benchmark & CLI (100% synthetic adversarial privacy evals, CLI & Atlas)

Contains zero personal names, chat IDs, private IPs, or absolute paths.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .introspect import default_package_root, introspect_package

ATLAS_SCHEMA_VERSION = "ai_privacy_kit_atlas.v1"

LAYERS: list[dict[str, str]] = [
    {
        "id": "private_connector",
        "short": "1 · Private Connector",
        "title": "1 · Private Connector: Policy Filter, Read-Only Sources & Reversible Airlock",
        "detail": (
            "Safe minimized and pseudonymized bridge from personal chats, mail, and connectors "
            "to cloud agents: fail-closed Layer-1 chat allow/deny policy, checksum-validated "
            "PII/secret redaction, Mode B scoped query, reversible Airlock pseudonymization, "
            "and local `restore`."
        ),
        "posture": "Filtered + Airlocked bridge",
        "tone": "tier0",
    },
    {
        "id": "private_ops",
        "short": "2 · Private Ops",
        "title": "2 · Private Ops: Local-First Scheduled Digests & 0600 Archives",
        "detail": (
            "Local-first scheduled automation (`daily` digests, inbox triage, and recurring "
            "reports): priority-budgeted Mode A chunking, untrusted-data prompt delimiters, "
            "fail-closed leak verification, and 0600 local archives."
        ),
        "posture": "Local-first scheduled ops",
        "tone": "tier1",
    },
    {
        "id": "vault_airlock",
        "short": "3 · Vault Airlock",
        "title": "3 · Vault Airlock: Tiered Vault Search, Review Gate & Schema-Only SQL",
        "detail": (
            "Interactive review-before-send Airlock workflow: tiered local vault search "
            "(FTS5 + `[[wikilink]]` graph -> local dense embeddings -> local cross-encoder "
            "reranker -> local distiller), RAM-only Departure Manifest confirmation gate "
            "(`send` / `strip` / `local` / `cancel`), built-in `.csv`/`.json`/`.xlsx` "
            "Schema-Only Table SQL runner, and drop-in local streaming proxy."
        ),
        "posture": "Review gate + 0-row SQL",
        "tone": "tier3",
    },
    {
        "id": "local_engine",
        "short": "4 · Local Engine & Core",
        "title": "4 · Shared Local Engine & Privacy Core: Swappable Models, Router, Airlock & Audit",
        "detail": (
            "One shared, swappable on-device engine (OpenAI-compatible local LLM, local "
            "embedding model, and local cross-encoder reranker) plus portable stdlib-only core "
            "contracts, fail-closed egress & SpendGuard, tiered privacy router, bidirectional "
            "Airlock masker/re-hydrator, and metadata-only 0600 audit telemetry."
        ),
        "posture": "Swappable local + core",
        "tone": "layer3",
    },
    {
        "id": "bench_cli",
        "short": "5 · Benchmark & CLI",
        "title": "5 · Benchmark & CLI: Synthetic Privacy Evals, Unified CLI & Architecture Atlas",
        "detail": (
            "100% synthetic adversarial privacy-vs-utility benchmark (`direct`, `redact_only`, "
            "`local_llm`, `airlock_typed`) for verifying newer local model "
            "upgrades, unified v1/v2 CLI (`gateway.cli` / `gateway.v2_cli`), and this offline Atlas."
        ),
        "posture": "Synthetic evals & CLI",
        "tone": "ops",
    },
]

BOUNDARY_META: dict[str, dict[str, str]] = {
    "never leaves host": {
        "short": "Never leaves host",
        "tone": "ok",
        "detail": "Executes strictly on local hardware; zero bytes leave the host or private tailnet.",
    },
    "schema + synthetic dummy rows only": {
        "short": "Schema + dummy rows",
        "tone": "tier0",
        "detail": (
            "Only PII-scrubbed column schemas and 3 synthetic dummy rows leave the host; real data "
            "executes locally via restricted read-only SQLite or declarative placeholder templates "
            "and computed results stay local."
        ),
    },
    "sanitized/pseudonymized only": {
        "short": "Sanitized / Airlocked",
        "tone": "layer3",
        "detail": (
            "Secrets, IBANs, BSNs/SSNs, and payment cards are hard-redacted permanently; "
            "identifiers are reversibly pseudonymized locally as typed tokens with "
            "fail-closed outbound leak checks."
        ),
    },
}

# Declarative component catalog covering 100% of live modules under gateway/.
COMPONENTS: list[dict[str, Any]] = [
    # ── 1 · Private Connector ────────────────────────────────────────────────
    {
        "id": "models.py",
        "rel_path": "models.py",
        "name": "Connector Data Models & Exceptions",
        "layer": "private_connector",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Typed stdlib dataclasses (`Message`, `ChatRule`, `ProjectInfo`, `GatewayConfig`, "
            "`PolicyStats`) and fail-closed v1 gateway exception hierarchy."
        ),
        "inputs": ["Parsed TOML configuration", "Normalized inbox records"],
        "outputs": ["Frozen domain dataclasses", "Typed fail-closed exceptions"],
        "guarantees": [
            "Zero network or disk side effects at import time",
            "Explicit typed exceptions (`PrivacyLeakError`, `GatewayUnavailableError`, `GatewayRefusalError`)",
        ],
        "caveats": ["Portable v2 tiered proxy/router/vault contracts live in `core/contracts.py`"],
    },
    {
        "id": "config.py",
        "rel_path": "config.py",
        "name": "Fail-Closed TOML Config Loader",
        "layer": "private_connector",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Loads and strictly validates gateway TOML configs, rejecting missing policy sections, "
            "duplicate or overlapping work/private chat IDs, and unknown national-ID validators."
        ),
        "inputs": ["Local gateway TOML file"],
        "outputs": ["Validated `GatewayConfig`", "Compact project cheat sheet"],
        "guarantees": [
            "Fail-closed: refuses to run without explicit `[policy]` or when a chat appears in both work and private lists",
            "Validates model aliases, timezones, and national-ID plugin names before inference",
        ],
        "caveats": ["Keep `work_chats` and `private_chats` updated as new personal threads appear"],
    },
    {
        "id": "policy.py",
        "rel_path": "policy.py",
        "name": "Layer-1 Chat Policy & Noise Filter",
        "layer": "private_connector",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Deterministically drops private chats, bots, service accounts, social channels, and "
            "automated notifications before any LLM sees a byte, and builds collision-safe markers."
        ),
        "inputs": ["Raw local `Message` list", "`GatewayConfig`"],
        "outputs": ["Filtered work-candidate messages", "`PolicyStats` drop counts", "Private-marker sets"],
        "guarantees": [
            "Private chats are dropped deterministically in Python before prompt construction",
            "Filters inferred private markers against kept work text to prevent false-positive collisions",
        ],
        "caveats": ["Gray-area personal human emails and unlisted DMs are screened locally in Layer 2"],
    },
    {
        "id": "sources/__init__.py",
        "rel_path": "sources/__init__.py",
        "name": "Read-Only Connector Sources Hub",
        "layer": "private_connector",
        "subpackage": "sources",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Pluggable read-only `MessageSource` protocol and JSONL adapter for local demos, "
            "tests, and custom chat/mail connector integrations."
        ),
        "inputs": ["Time window & filter parameters"],
        "outputs": ["Chronologically ordered `Message` objects"],
        "guarantees": ["Strictly read-only; never mutates message stores or sends external messages"],
        "caveats": ["Custom IMAP/Slack/Matrix adapters implement the single-method `MessageSource` protocol"],
    },
    {
        "id": "sources/base.py",
        "rel_path": "sources/base.py",
        "name": "MessageSource Protocol",
        "layer": "private_connector",
        "subpackage": "sources",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Defines the single-method read-only `MessageSource` protocol used by Mode A and Mode B pipelines.",
        "inputs": ["Filter keyword arguments (`since`, `until`, `network`, `chat`, `grep`, etc.)"],
        "outputs": ["Chronological `list[Message]` contract"],
        "guarantees": ["Decouples privacy filtering from proprietary chat or mail apps"],
        "caveats": ["Adapters must honor `include_ignored`/`include_screened`/`include_bulk` safely"],
    },
    {
        "id": "sources/jsonl_source.py",
        "rel_path": "sources/jsonl_source.py",
        "name": "JSONL Message Source",
        "layer": "private_connector",
        "subpackage": "sources",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "File-backed read-only JSONL message adapter supporting synthetic multi-channel demos, local exports, and CI tests.",
        "inputs": ["Local `.jsonl` file path", "Optional query scope filters"],
        "outputs": ["Sorted `list[Message]`"],
        "guarantees": ["Fails closed on missing files or malformed JSON lines"],
        "caveats": ["Designed for local exports and bounded fixture datasets"],
    },
    {
        "id": "mode_b.py",
        "rel_path": "mode_b.py",
        "name": "Mode B: Scoped Connector Query Retriever",
        "layer": "private_connector",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Performs deterministic keyword/IDF retrieval, fail-closed private-chat refusal, "
            "compact `ref` packing, local extraction (or `--mock`), and citation grounding."
        ),
        "inputs": ["Focused work question", "Optional `--net`/`--chat`/`--grep` filters", "`GatewayConfig`"],
        "outputs": ["Grounded, leak-checked Markdown/JSON answer"],
        "guarantees": [
            "Refuses queries targeting private chats before inference (`GatewayRefusalError`)",
            "Drops ungrounded citations and redacts structured PII/secrets before packing",
        ],
        "caveats": ["Lexical/IDF ranking can miss synonyms unless `--grep` or broader terms are passed"],
    },
    {
        "id": "redactor.py",
        "rel_path": "redactor.py",
        "name": "Deterministic PII & Secret Redactor",
        "layer": "private_connector",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Applies checksum-validated deterministic redaction for ISO 13616 IBANs, Dutch BSN "
            "(11-proef), US SSN, IIN+Luhn payment cards, phones, emails, API secrets, PEM keys, "
            "OTPs, and auth URLs, plus fail-closed `assert_no_leaks` checks."
        ),
        "inputs": ["Untrusted text or canonical JSON", "Optional preserved mailbox labels & national-ID validators"],
        "outputs": ["Idempotently redacted text/JSON", "`find_privacy_leaks` / `assert_no_leaks` check"],
        "guarantees": [
            "Checksum validation minimizes false positives on benign order IDs, PR numbers, CVEs, and dates",
            "Idempotent and fast (<5 ms); hard-strips secrets permanently before any cloud handoff",
        ],
        "caveats": ["Pairs with `core/airlock.py` when free-text names and orgs need reversible pseudonymization"],
    },

    # ── 2 · Private Ops ──────────────────────────────────────────────────────
    {
        "id": "mode_a.py",
        "rel_path": "mode_a.py",
        "name": "Mode A: Scheduled Daily Digest Builder",
        "layer": "private_ops",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Builds budget-capped daily inbox chunks, runs local extraction (or offline `--mock`), "
            "validates and redacts output, writes `0600` rolling archives, and restores the fast "
            "query model cleanly."
        ),
        "inputs": ["24h filtered messages", "`GatewayConfig`", "Local Engine client or `--mock`"],
        "outputs": ["Leak-checked canonical JSON & Markdown digest", "`0600` daily archive file"],
        "guarantees": [
            "Re-runs Layer-3 redaction and fail-closed leak guard before archiving or returning",
            "Enforces `0600` permissions on saved archive files",
        ],
        "caveats": ["Very high-volume days split into ordered chunks merged deterministically"],
    },
    {
        "id": "prompts.py",
        "rel_path": "prompts.py",
        "name": "Untrusted-Data Prompt & Schema Builders",
        "layer": "private_ops",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Defines Mode A and Mode B system prompts, strict JSON schemas, explicit untrusted-data "
            "delimiters, and Rule-1 `[UNLISTED]` privacy exclusion rules."
        ),
        "inputs": ["Project cheat sheet", "Target date or scoped question"],
        "outputs": ["System/user prompts", "Strict JSON schema dicts"],
        "guarantees": [
            "Separates untrusted inbox text from instructions with explicit delimiters and zero tools",
            "Rule-1 `[UNLISTED]` privacy gate prevents personal unlisted chats from slipping into answers",
        ],
        "caveats": ["Prompt updates must keep privacy negative controls as hard pass/fail gates"],
    },
    {
        "id": "pipeline.py",
        "rel_path": "pipeline.py",
        "name": "Post-Inference Finalizer & Leak Guard",
        "layer": "private_ops",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Shared post-inference finalizer for Private Ops & Connector outputs: opaque source IDs, "
            "configured project ID normalization, recursive canonical redaction, and fail-closed "
            "`assert_no_leaks` enforcement."
        ),
        "inputs": ["Canonical model output", "Configured projects & private markers"],
        "outputs": ["Redacted canonical JSON", "Leak-checked Markdown"],
        "guarantees": [
            "Fail-closed `finalize_output` blocks emission if any private chat ID or marker survives",
            "Replaces raw source IDs with opaque hashes before downstream handoff",
        ],
        "caveats": ["Relies on accurate private-chat policy configuration for deterministic marker checks"],
    },

    # ── 3 · Vault Airlock ────────────────────────────────────────────────────
    {
        "id": "core/vault_index.py",
        "rel_path": "core/vault_index.py",
        "name": "Tiered Local Vault Indexer & Hybrid Retriever",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Zero-dependency local vault indexer and 3-tier hybrid retriever (SQLite FTS5 BM25 + "
            "1-hop `[[wikilink]]` graph -> local dense embeddings & RRF -> local cross-encoder "
            "reranker) with strict 0700/0600 SQLite storage and symlink refusal."
        ),
        "inputs": ["Local Markdown/text/CSV/JSON/PDF vault directories", "User queries and folder filters"],
        "outputs": ["Incremental SQLite + FTS5 + float32 vector index", "Ranked `RetrievedChunk` list & timings"],
        "guarantees": [
            "Zero external cloud egress; local embedding/reranker HTTP clients enforce loopback-only defaults",
            "Refuses symlink DB/sidecar paths, enforces 0600 permissions, sanitizes FTS5 queries, and degrades cleanly offline",
        ],
        "caveats": ["Dense vector recall and cross-encoder reranking require local embedder/reranker endpoints"],
    },
    {
        "id": "core/vault_gate.py",
        "rel_path": "core/vault_gate.py",
        "name": "Local Distiller & Airlock Confirm Gate",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Local context distillation with randomized Spotlighting tags, irreversible secret/IBAN/"
            "BSN/card/path redaction plus custom strip terms and Airlock masking, built-in Schema-Only "
            "Table Mode (`.csv`/`.json`/`.xlsx`), RAM-only one-time `ApprovalGateStore`, and "
            "Departure Manifest rendering."
        ),
        "inputs": [
            "Retrieved local vault chunks, attachment excerpts, and tabular files",
            "Interactive review actions (`send`, `strip`, `local`, `cancel`)",
        ],
        "outputs": [
            "RAM-only `StagedAirlockPackage` with SHA-256 integrity digest",
            "Departure Manifest, isolated `StreamRehydrator`, and local SQL Markdown tables",
        ],
        "guarantees": [
            "Zero cloud bytes leave the machine until explicit user confirmation matching `[Airlock-ID]`",
            "Tabular files switch automatically into Schema-Only Table Mode (0 real rows outbound, 3 fake sample rows, local read-only SQLite)",
            "RAM-only bounded LRU+TTL store with atomic one-time `approve_and_pop` and outbound leak checks",
        ],
        "caveats": ["Staged packages live strictly in process RAM and expire after TTL or process restart"],
    },
    {
        "id": "core/schema_exec.py",
        "rel_path": "core/schema_exec.py",
        "name": "Tier 0 Schema-Only Table SQL Runner",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "schema + synthetic dummy rows only",
        "summary": (
            "Loads local `.csv`, `.json`, and `.xlsx` spreadsheets via hardened stdlib parsers "
            "(zip-bomb, forged-size, traversal, and XXE defenses), emits only PII-scrubbed column "
            "headers + 3 synthetic dummy rows to generate read-only SQLite queries or declarative "
            "placeholder templates, then executes strictly locally."
        ),
        "inputs": ["Local tabular files (.csv / .json / .xlsx)", "Natural-language task", "Read-only SQL or template"],
        "outputs": ["Scrubbed schema + 3 fake sample rows", "Local-only computed SQLite/template/rubric result"],
        "guarantees": [
            "Zero real table rows leave the machine; outbound guard fails closed (`SchemaLeakError`) on any leaked cell value",
            "Hardened stdlib `.xlsx`/`.csv`/`.json` loader blocks zip bombs, path traversal, forged ZIP sizes, and XML DOCTYPE/ENTITY",
            "Strictly declarative transforms, read-only SQLite `set_authorizer` (blocks writes/ATTACH/PRAGMA), and placeholder templates only — zero arbitrary Python execution",
            "Execution and computed results remain strictly local",
        ],
        "caveats": ["Watch identifying column names; unsupported imperative computations fail closed instead of executing arbitrary code"],
    },
    {
        "id": "core/proxy.py",
        "rel_path": "core/proxy.py",
        "name": "Local OpenAI & Anthropic Streaming Proxy",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Drop-in stdlib HTTP/SSE privacy proxy exposing `/v1/chat/completions`, `/v1/messages`, "
            "`/health`, `/dashboard`, and `/v1/audit/recent` with `MultiTierDispatcher` (Tier 1 Local Engine and "
            "Tier 3A Airlock streaming), 0600 bearer auth, DNS-rebinding guard, and privacy headers."
        ),
        "inputs": ["Standard OpenAI/Anthropic client requests", "Virtual model (`privacy:<preset>/...`) or `X-Privacy-*` headers"],
        "outputs": ["Streaming/JSON completions with `X-Privacy-Tier`, `X-Privacy-Egress-Bytes`, `X-Privacy-Trace-Id` headers"],
        "guarantees": [
            "Binds `127.0.0.1:8787` by default; opt-in Tailscale bind requires a strict 0600 bearer token file or secret env var",
            "Enforces strict JSON parsing, body/SSE size caps, DNS-rebinding Host checks, and per-block `StreamRehydrator`",
        ],
        "caveats": ["Refuses binding to `0.0.0.0`, RFC1918 LAN, or public interfaces fail-closed"],
    },

    # ── 4 · Shared Local Engine & Privacy Core ───────────────────────────────
    {
        "id": "llm_client.py",
        "rel_path": "llm_client.py",
        "name": "Shared Local Engine Client (Swappable Models)",
        "layer": "local_engine",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Bounded tool-less OpenAI-compatible HTTP client for swappable local models "
            "(`llama-server`, Ollama, MLX, LM Studio) with loopback/Tailscale CGNAT allowlisting, "
            "model preloading/swapping, effort validation, and fail-closed `fallback=\"none\"`."
        ),
        "inputs": ["Prepared prompt + strict JSON schema", "Swappable local model and effort selection"],
        "outputs": ["Validated local JSON response", "Server health status"],
        "guarantees": [
            "Enforces loopback/Tailscale CGNAT allowlist by default — refuses public cloud hosts",
            "Tool-less text inference only with forced `fallback=\"none\"` (exits 75 on local outage; zero cloud egress)",
        ],
        "caveats": ["Latency and recall depend on local hardware; swap in newer local models and verify with `privacy_bench`"],
    },
    {
        "id": "core/__init__.py",
        "rel_path": "core/__init__.py",
        "name": "Portable Core Package Hub",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Zero-dependency entrypoint exporting portable core contracts, fail-closed egress/"
            "SpendGuard, tiered router, Tier 0 schema runner, vault indexer, and vault Airlock gate."
        ),
        "inputs": ["Direct Python imports"],
        "outputs": ["Unified portable core API symbols"],
        "guarantees": ["Zero third-party imports; strictly acyclic dependency graph"],
        "caveats": ["`core/airlock.py`, `core/proxy.py`, and `core/telemetry.py` are imported directly to keep hub imports light"],
    },
    {
        "id": "core/contracts.py",
        "rel_path": "core/contracts.py",
        "name": "Core Contracts & Schemas",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Stdlib-only dataclasses, enums (`Tier`, `Preset`, `SensitivityLevel`, `TrustGuarantee`), "
            "`RequestEnvelope`, `RoutingDecision`, `GatewayAuditRecord`, `SpendBudget`, and "
            "fail-closed exceptions."
        ),
        "inputs": ["Normalized request envelopes", "SpendBudget", "ModelPricing"],
        "outputs": ["`RequestEnvelope`", "`RoutingDecision`", "`GatewayAuditRecord`", "`SchemaExecutionResult`"],
        "guarantees": [
            "100% portable Python 3 stdlib; zero third-party dependencies",
            "No raw STRICT bypass flag or metadata override exists anywhere in the contract",
        ],
        "caveats": ["Audit schema evolution keeps `gateway_audit.v2` additive and strictly versioned"],
    },
    {
        "id": "core/egress.py",
        "rel_path": "core/egress.py",
        "name": "Fail-Closed Egress & SpendGuard",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Enforces forced `fallback=\"none\"` for local-only calls, thread-safe atomic worst-case "
            "Decimal spend pre-reservation across retries/fan-out, and proxy/redirect-blocked HTTP "
            "transport validation."
        ),
        "inputs": ["ModelPricing", "SpendBudget", "Target endpoint URLs"],
        "outputs": ["Atomic `SpendReservation` handles", "Validated URLs and safe `urllib` openers"],
        "guarantees": [
            "Fails closed on unknown model pricing and budget/retry overflow before dispatch",
            "Retains worst-case spend for post-dispatch failures so potentially billed attempts never vanish",
            "Disables system HTTP proxies (`ProxyHandler({})`) and blocks all 3xx redirects",
        ],
        "caveats": ["Callers must call `mark_dispatched()` immediately before wire transmission"],
    },
    {
        "id": "core/router.py",
        "rel_path": "core/router.py",
        "name": "Tiered Privacy Router",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Deterministically classifies sensitivity (LOW/MEDIUM/HIGH/STRICT) and task shape, "
            "routing cleanly across Tier 0 Schema-Exec, Tier 1 Local Engine, and Tier 3A Local "
            "Airlock under `local`, `safe-frontier`, and `auto` presets."
        ),
        "inputs": ["`RequestEnvelope`", "`TierAvailability`", "`SpendGuard`"],
        "outputs": ["`RoutingDecision` (selected tier, trust guarantee, rationale, blocked tiers, cost estimate)"],
        "guarantees": [
            "Inspectable dry-run routing (`route`) with zero external bytes sent",
            "Hard secrets (PEM keys, API tokens, IBANs, SSNs/BSNs) force STRICT and cannot be downgraded",
            "Local preset never silently escalates to cloud when local inference is unavailable",
        ],
        "caveats": ["Heuristic domain cues complement explicit caller sensitivity tags"],
    },
    {
        "id": "core/encoded_scanner.py",
        "rel_path": "core/encoded_scanner.py",
        "name": "Pure-Stdlib Encoded-Secret & Encoded-PII Scanner",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Zero-dependency scanner catching secrets, Hard Safety Floor identifiers, and "
            "already-vaulted/seeded PII smuggled inside Base64/Base64URL, plain hex (`xxd -p`), "
            "formatted hex/octal/char dumps (`xxd`, `hexdump -C`, `od -t x1`, `od -t o1`, `od -c`), "
            "and delimited hex/decimal byte arrays with bounded depth-2 recursion and strict byte caps."
        ),
        "inputs": [
            "Untrusted outbound text",
            "Optional vaulted/seeded known PII values (`len >= 6`) & national-ID validator flags",
        ],
        "outputs": [
            "Non-overlapping `EncodedSecretHit` spans with Wall-2 metadata fingerprints (`encoded_secret:<fmt>(len=<n>)`)",
            "Redacted text replacing verified encoded-secret blocks with `[SECRET_REDACTED]`",
        ],
        "guarantees": [
            "100% Python stdlib + `core/router.py` only; strictly acyclic and bounded by 64 KiB block / 512 KiB total / depth-2 caps",
            "Printable UTF-8 ratio filtering ignores binary blobs, PNG fragments, Git SHA-256 digests, UUIDs, and benign base64",
            "Wall-2 no-honeypot invariant: decoded plaintext is never stored, logged, returned, or echoed in fingerprints or errors",
        ],
        "caveats": ["Pairs with `core/airlock.py` and `redactor.py` to block encoded exfiltration across outbound paths"],
    },
    {
        "id": "core/person_scorer.py",
        "rel_path": "core/person_scorer.py",
        "name": "7-Language Stdlib PERSON Context Scorer",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Zero-dependency 2-layer hand-weighted PERSON context scorer (`MultiLangPersonScorer`) "
            "supporting 7 languages (EN, NL, DE, FR, ES, IT, PT) with compact `zlib`-compressed "
            "clean lexicons, multi-language surname particles, safe lowercase casual-chat detection, "
            "strict code/tech/eponym/institutional anti-rules, and an O(N) `extra_known_names` hook."
        ),
        "inputs": ["Raw text, optional `preserve_code_syntax` flag, and optional `extra_known_names`"],
        "outputs": ["Calibrated `(start, end, text, confidence)` PERSON span tuples"],
        "guarantees": [
            "100% Python stdlib with zero third-party packages, zero regex backtracking, and strictly acyclic imports",
            "Skips fenced/inline code, CamelCase/snake_case identifiers, URLs, emails, eponyms, institutions, and tech brands",
            "Clean original/Public-Domain/CC0 lexicon provenance documented in `DATA_LICENSES.md`",
        ],
        "caveats": ["Pairs with `core/airlock.py` structured detectors and optional `extra_known_names` for domain-specific rare names"],
    },
    {
        "id": "core/entity_seeder.py",
        "rel_path": "core/entity_seeder.py",
        "name": "Portable Stdlib Local Entity Seeder",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Zero-dependency deterministic local entity seeder (`EntitySeedManager`) extracting "
            "high-precision person and organization names read-only from local git repositories, "
            "Markdown/Obsidian vaults, read-only SQLite databases, and `.vcf`/`.csv` contact files "
            "with `person_scorer.py` anti-lexicon guardrails, cheap incremental fingerprints, "
            "lock-free atomic `SeedSnapshot` swaps, and optional `0600`/AEAD local persistence."
        ),
        "inputs": [
            "Read-only local `SeedSourceSpec` entries (`git`, `markdown_vault`, `sqlite`, `contacts`)",
            "Optional external learned names (`merge_known_entities`) and separated `MirrorKeyStore`",
        ],
        "outputs": [
            "Immutable `SeedSnapshot` (`names`, `orgs`, opaque fingerprints) & `SeedExtractionResult`",
            "Metadata-only `to_audit_dict()` (counts & SHA-256 path hashes only) and optional `0600` `.json`/`.enc` state",
        ],
        "guarantees": [
            "100% Python stdlib runtime; zero network calls and strictly read-only SQLite (`?mode=ro&immutable=1` + `PRAGMA query_only = ON` + authorizer) leaving source DB bytes and mtimes untouched",
            "Enforces `person_scorer.py` anti-lexicon, code/URL/path/bot rejection, and strict `>= 5`-char non-particle/non-ambiguous derived-part guardrails to prevent false-positive masking",
            "Refuses symlinks via `open_parent_dir_nofollow` + `O_NOFOLLOW | O_NONBLOCK`, enforces `0700`/`0600` via descriptor `os.fchmod` (zero pathname `os.chmod`), and never exposes raw names or paths in audit output",
        ],
        "caveats": ["Encrypted `.enc` persistence requires optional `cryptography` and a separated `MirrorKeyStore`"],
    },
    {
        "id": "core/airlock.py",
        "rel_path": "core/airlock.py",
        "name": "Bidirectional Airlock & StreamRehydrator",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Session-isolated bidirectional typed-token pseudonymizer (`typed_token` with random "
            "opaque or per-session ephemeral HMAC tags), optional AES-256-GCM vault store, and "
            "bounded `StreamRehydrator` for chunk-split SSE responses."
        ),
        "inputs": ["Sensitive prompt/document turn", "Session vault & `AirlockConfig`", "Frontier SSE response deltas"],
        "outputs": ["Pseudonymized outbound text", "Re-hydrated streaming answer"],
        "guarantees": [
            "Per-block `StreamRehydrator` tail buffer prevents partial placeholder token flashes across arbitrary splits",
            "Fail-closed outbound leak verification asserts zero detected raw secrets or PII survive",
            "Measurement-adjacency guard keeps lab/unit figures from false-triggering standalone BSN detection",
        ],
        "caveats": [
            "Rare quasi-identifier tuples or long verbatim prose still carry semantic re-ID risk (use Tier 1 Local Engine for sensitive records)",
        ],
    },
    {
        "id": "core/telemetry.py",
        "rel_path": "core/telemetry.py",
        "name": "0600 Audit Ledger & Egress Summary",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Builds metadata-only `gateway_audit.v2` records, formats plain-English 'What Left "
            "This Machine' summaries, and appends scrubbed entries to a strict 0600 JSONL ledger."
        ),
        "inputs": ["`RoutingDecision`", "Masked entity counts", "Outbound byte counts & settled cost"],
        "outputs": ["Sanitized `gateway_audit.v2` entries", "0600 append-only JSONL ledger & summary stats"],
        "guarantees": [
            "Never persists raw prompts, raw responses, secrets, or PII; applies defense-in-depth scrubbing",
            "Enforces 0600 file permissions via descriptor `fchmod` and `O_NOFOLLOW` ancestor symlink refusal",
        ],
        "caveats": ["Local audit files still rely on OS user isolation and full-disk encryption"],
    },
    {
        "id": "core/dashboard.py",
        "rel_path": "core/dashboard.py",
        "name": "Privacy Control Center & Blocked-Egress Dashboard UI",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Aggregates metadata-only `gateway_audit.v2` records into blocked/stripped/masked/local-only "
            "analytics and renders the self-contained, strict-CSP Privacy Control Center HTML "
            "(Home presets & local-only Shield Activity feed, Connectors, Sandbox & AI Brain, Ops, "
            "plus collapsible Advanced drawer with 0-byte Sandbox and 12-scenario A/B Lab) "
            "served live on `GET /dashboard` or exported via `python3 -m gateway.v2_cli dashboard`."
        ),
        "inputs": ["Sanitized `gateway_audit.v2` entries, live Control Center state, and local-only shield events"],
        "outputs": ["Structured `privacy_dashboard.v1` analytics", "CSP-hashed Control Center HTML (Home/Connectors/Sandbox/Ops + Advanced)"],
        "guarantees": [
            "Zero external CDNs or network requests; strict SHA-256 CSP script hash",
            "Shows everything blocked, permanently stripped, Airlock-masked, or kept 100% local without storing raw prompts or PII",
            "Safe `O_NOFOLLOW` + `fchmod(0600)` atomic HTML export",
        ],
        "caveats": ["Displays metadata-only receipts by design; never shows raw blocked secrets or prompts"],
    },
    {
        "id": "core/control_center.py",
        "rel_path": "core/control_center.py",
        "name": "Control Center Settings, Sandbox, A/B Lab & Advisor",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Unified `0600` settings store with immutable hard safety floor, SSRF-proof loopback/Tailscale "
            "local engine prober, 0-egress interactive Privacy Sandbox, 12-scenario synthetic A/B comparison "
            "lab, and plain-English setup recommendation advisor."
        ),
        "inputs": ["Settings patches, sample prompts, audit analytics, and local engine endpoints"],
        "outputs": ["Validated `privacy_control_center.v1` `0600` config", "Sandbox previews, A/B scorecards & recommendations"],
        "guarantees": [
            "Hard safety floor locks SECRET, IBAN, NATIONAL_ID, CARD, and LOCAL_PATH to permanent strip fail-closed",
            "Endpoint prober strictly enforces loopback/Tailscale-only targets (`allowed_hosts=()`) — zero SSRF",
            "Sandbox and 12-scenario A/B Lab run 100% locally with zero external cloud egress",
        ],
        "caveats": ["Write endpoints in `core/proxy.py` require same-origin checks and per-session CSRF token"],
    },
    {
        "id": "core/keystore.py",
        "rel_path": "core/keystore.py",
        "name": "Separated 256-Bit OS Keystore",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Zero-dependency 256-bit (NIST PQ Level 5 symmetric) wrapping-key management "
            "physically separated from encrypted pseudonym maps: macOS Keychain (`security -i` "
            "stdin-piped writes), Linux Secret Service (`secret-tool` stdin writes), explicit "
            "separated `0700`/`0600` `KeyFileKeyStore`, and fail-closed `resolve_default_keystore`."
        ),
        "inputs": ["Validated `project_id` slug", "Optional explicit separated `key_file_dir`"],
        "outputs": ["32-byte AES-256-GCM wrapping keys via `MirrorKeyStore` protocol"],
        "guarantees": [
            "Never passes secret key material on command-line `argv` (stdin-only writes to `security -i` and `secret-tool`)",
            "Refuses co-located or nested `KeyFileKeyStore` directories alongside `pseudonym_map.enc`, symlinks, FIFOs, and loose file modes",
            "Distinguishes not-found from locked/denied keyrings and fails closed without plaintext fallback",
        ],
        "caveats": ["Headless servers without macOS Keychain or Linux `secret-tool` require an explicit separated `--key-dir`"],
    },
    {
        "id": "core/masked_mirror.py",
        "rel_path": "core/masked_mirror.py",
        "name": "Persistent Masked Mirror, Onboarding & OS Sandbox",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Maintains a persistent, git-backed masked mirror of any local Obsidian vault (`vault` profile) "
            "or source repository (`code` profile) with a stable per-project `0600` pseudonym store "
            "(optional AES-256-GCM encryption via `keystore.py`), auto-detecting `onboard_project_mirror` "
            "routine, surgical hunk-level `Mirror -> Real` Apply, and default-deny macOS Seatbelt "
            "(`sandbox-exec`) isolation."
        ),
        "inputs": ["Local vault or code repository", "`ProjectMirrorConfig` & custom never-send terms", "Optional `_live/` snapshots"],
        "outputs": ["Sanitized mirror git worktree", "Per-project `0600` `pseudonym_map.json`/`.enc` & `projects.json` registry", "3-way reconciled diffs & Seatbelt sandbox runner"],
        "guarantees": [
            "Hard Safety Floor permanently strips secrets, IBANs, BSNs/SSNs, payment cards, and local paths before disk write",
            "Policy-fingerprint rebuild purges old git history whenever stricter masking or STRICT exclusion is enabled",
            "Surgical hunk-level Apply preserves untouched real redacted secrets and blocks edits touching redacted markers or unresolved placeholders",
            "Default-deny macOS Seatbelt profile blocks reads/writes everywhere outside explicit system runtimes and `mirror_root`",
        ],
        "caveats": ["OS Seatbelt enforcement requires macOS `sandbox-exec`; non-macOS callers fail closed on sandbox runs"],
    },
    {
        "id": "core/sandbox_agent.py",
        "rel_path": "core/sandbox_agent.py",
        "name": "Masked Sandbox Multi-Turn Frontier Agent",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Multi-turn OS-sandboxed frontier tool loop (`list_dir`, `find_files`, `grep`, `read_file`, "
            "optional `edit_file`, `run_tests`, `sandbox_exec`, `analyze_table`, `propose_action`, "
            "`desktop_act`, `git_inspect`, `search_notes`, `search_threads`, scoped `search_comms`, "
            "`web_search`, `web_fetch`, and `web_browse`) locked inside `core/masked_mirror.py` "
            "Seatbelt jails with structured dead-end errors, early-stop circuit breaker, real masked-entity "
            "tracking, Auto-STRICT zero-egress routing, and deterministic re-hydration."
        ),
        "inputs": ["User prompt, mounted `SandboxWorkspace` mirrors, optional local vision transcriptions"],
        "outputs": ["Re-hydrated Markdown answer", "Optional proposed mirror edits for diff/apply review", "Metadata-only audit trace"],
        "guarantees": [
            "Every workspace tool runs inside `sandbox-exec` with `allow_network=False`, denying `source_root` and `$HOME`",
            "Prompt paths, `search_notes`/`search_threads`/`git_inspect` hits, and image descriptions pass Hard Safety Floor + fail-closed outbound leak checks",
            "Edits never touch real source files until explicitly reviewed and applied via `apply_mirror_diff`",
        ],
        "caveats": ["Requires pre-synced masked mirror(s) via `mirror onboard` or `mirror sync`"],
    },
    {
        "id": "core/diagnostics.py",
        "rel_path": "core/diagnostics.py",
        "name": "Wall 2 Canary Self-Test & Wall 3 Sandbox Escape Doctor",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Pure-stdlib live verification engine (`run_proxy_selftest` and `run_environment_doctor`). "
            "Mints fresh random synthetic canaries per run to test real `PrivacyProxyServer` + "
            "`AirlockSession` + `tool_restore` + `StreamRehydrator` end-to-end across 8 checks "
            "(raw/encoded leaks, hard-floor non-restoration, reversible restoration, Rehydration Oracle, "
            "network/shell tool blocks, multi-turn `tool_result` stripping, `local_only` fail-closed, "
            "and no-honeypot logs), and runs read-only host/encryption checks plus 2 control + 12 live "
            "Wall 3 Seatbelt sandbox escape probes (including `/usr/bin/pbpaste` and `.git/hooks`)."
        ),
        "inputs": [
            "Optional `state_dir`, `--skip-sandbox`, and injectable test runner/server hooks",
            "Freshly minted runtime synthetic canaries (zero hardcoded secrets)",
        ],
        "outputs": [
            "`SelftestReport` (`privacy_selftest.v1`) & `DoctorReport` (`privacy_doctor.v1`)",
            "Human-readable `✓`/`!`/`✗` CLI summaries and strict JSON reports",
        ],
        "guarantees": [
            "Zero external network calls during `selftest`; zero persistent files left behind (all ephemeral servers, sockets, and temp dirs cleaned in `finally:`)",
            "Strictly read-only on user config and state directories (`os.lstat` only); never calls `os.chmod` on pathnames, Apple Events, `/usr/bin/security`, or `/usr/bin/open`",
            "Never echoes raw canary secrets or user file contents in report details or CLI output",
        ],
        "caveats": ["Live Wall 3 sandbox escape probes require macOS `/usr/bin/sandbox-exec` (or injectable runner for unit tests)"],
    },
    {
        "id": "core/launcher.py",
        "rel_path": "core/launcher.py",
        "name": "Fail-Closed Terminal Agent Launchers & Background Service Manager",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Pure-stdlib fail-closed terminal coding agent launcher (`privacy-kit run <agent>` and "
            "one-word aliases `claude`, `codex`, `opencode`, `agy`) plus loopback-only background "
            "service lifecycle (`privacy-kit service install|status|uninstall` for macOS LaunchAgent "
            "via `plistlib.dumps` and Linux `systemd --user`). Verifies `/health` identity "
            "(`service == 'ai-privacy-kit'`), strips all Bedrock/Vertex/Foundry/proxy bypass env "
            "vars, fails loud on OAuth/subscription bypass risk, labels Proxy Hygiene Mode (Wall 2 "
            "only) honestly, and enforces `0700`/`0600` via `O_NOFOLLOW` + descriptor `fchmod`."
        ),
        "inputs": [
            "Target agent CLI (`claude`, `codex`, `opencode`, `agy`) and pass-through arguments",
            "Loopback host (`127.0.0.1` / `localhost` / `::1`), port (`1024..65535`), and `--no-autostart` / `--allow-oauth-unproxied` flags",
        ],
        "outputs": [
            "`AgentRunResult` (`privacy_launcher.v1`) and scrubbed loopback proxy child environment",
            "`ServiceInstallResult`, `ServiceStatusResult`, and `ServiceUninstallResult` (`privacy_service.v1`)",
        ],
        "guarantees": [
            "Verifies strict loopback `/health` via `build_safe_opener()` requiring HTTP 200 + `status='ok'` + `service='ai-privacy-kit'`; fails closed on identity mismatch or proxy startup failure without ever spawning the agent directly against cloud",
            "Strips all 17 Bedrock/Vertex/Foundry/HTTP_PROXY/API_URL bypass variables case-insensitively and never logs, reads, or echoes API key values; fails loud on `agy`, `CLAUDE_CODE_OAUTH_TOKEN`, and key-less `claude`/`codex` unless `--allow-oauth-unproxied` is passed",
            "Background service uses `plistlib.dumps`, `O_NOFOLLOW` + `os.fchmod` (`0700` logs dir, `0600` plist/unit/logs), zero pathname `os.chmod`, zero `sudo`, zero `launchctl setenv`, and `uninstall` removes only the plist/unit file",
        ],
        "caveats": [
            "Terminal agent launchers run in Proxy Hygiene Mode (Wall 2 only — masks API traffic, does not sandbox local files or block direct Bash egress); Full 3-Wall protection requires Masked Mirror + Sandbox (`mirror onboard` + `mcp`)",
        ],
    },
    {
        "id": "core/diff_risk.py",
        "rel_path": "core/diff_risk.py",
        "name": "Layer 1 Deterministic Diff Risk Scanner ($0)",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Zero-dependency, zero-cost Layer 1 deterministic diff risk scanner that always runs on "
            "staged Masked Mirror diffs before apply or Layer 2 AI review. Flags risky build/hook/"
            "CI/shell/MCP/plist/manifest files, newly added exec/network/obfuscation primitives, "
            "external URLs or non-loopback IPs, new manifest dependencies, downgraded `sensitivity: strict` "
            "frontmatter, and any diff hunk touching `[SECRET_REDACTED]` or `[LOCAL_PATH_REDACTED]` lines."
        ),
        "inputs": ["Staged or reconciled file diffs (`DiffRiskEntry`, `MirrorFileDiff`, or unified diffs)"],
        "outputs": ["`DiffRiskReport` (`clean`, `risk_level`, `flag_count`, line-anchored `DiffRiskFlag`s, sanitized snippets)"],
        "guarantees": [
            "100% deterministic stdlib-only scan with zero network calls and zero cloud bytes",
            "Scrubs secrets, auth tokens, IBANs, national IDs, cards, and emails out of every emitted snippet",
            "Automatically attached to `inspect_mirror_diff()` reports and forwarded into Layer 2 reconciler review prompts",
        ],
        "caveats": ["Deterministic static heuristic; complements (does not replace) semantic Layer 2 review"],
    },
    {
        "id": "core/reconciler_review.py",
        "rel_path": "core/reconciler_review.py",
        "name": "Local Reconciler Review Agent (0 Cloud Bytes)",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Optional, strictly local (0-cloud-byte) LLM reviewer that runs during Masked Mirror "
            "reconciliation when triggered (`off` | `auto` | `always`) on conflicts, risky host "
            "paths, executable scripts, or bulk edits, with same-endpoint model failover, secondary "
            "local endpoint failover, prompt-injection delimiters, and stray-marker conflict guards."
        ),
        "inputs": [
            "`ReconcilerFileInput` diffs & excerpts",
            "Trigger policy mode (`off` | `auto` | `always`) & risky path patterns",
            "Loopback or opt-in Tailscale local LLM endpoint(s)",
        ],
        "outputs": [
            "`LocalReviewResult` (`findings`, verified `conflict_resolutions`, `bytes_sent_to_cloud=0`)",
            "Compact plain-English Markdown block (`<= 5` bullets) via `format_local_review_markdown`",
        ],
        "guarantees": [
            "Enforces `validate_local_endpoint_url(..., allow_tailscale=...)` and `build_safe_opener()` before any network I/O; zero cloud bytes ever leave the machine",
            "Fast TCP reachability probe (`connect_probe_s=1.0`) surfaces honest `status='not_ai_reviewed'` (`verdict='not_reviewed'` in auto mode, fail-closed `verdict='blocked'` in required mode) without hanging when local models are offline",
            "Escapes `<untrusted_file_diff>` breakout tags, forwards Layer 1 `diff_risk` flags for `path:line` spotlight bullets, and rejects any proposed `conflict_resolution` targeting a non-conflicted file or containing stray `<<...>>` / `[..._REDACTED]` markers",
        ],
        "caveats": ["Requires a reachable local OpenAI-compatible model endpoint; skips cleanly when unavailable"],
    },
    {
        "id": "core/privacy_mcp.py",
        "rel_path": "core/privacy_mcp.py",
        "name": "Local Privacy MCP JSON-RPC 2.0 Stdio Server",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Portable stdlib-only Model Context Protocol (MCP 2024-11-05 & 2025-03-26) JSON-RPC 2.0 "
            "stdio server supporting both NDJSON and Content-Length framing. Bridges sandboxed native "
            "agent harnesses to all 12 policy-gated privacy tools (`search_comms`, `get_calendar`, "
            "`search_threads`, `web_search`, `web_fetch`, `web_browse`, `desktop_act`, `analyze_table`, "
            "`propose_action`, `read_image`, `sandbox_exec`, `spawn_subagent`) with local Airlock masking, "
            "offline macOS Seatbelt confinement, read-only depth-1 cross-model subagent fan-out, "
            "fail-closed outbound leak guards, bounded frames/outputs, and live `LocalShieldEventLog` emission."
        ),
        "inputs": [
            "Stdio JSON-RPC 2.0 frames (NDJSON or Content-Length)",
            "`ControlCenterSettings`, `AirlockSession`, `extra_deny_paths`, and injectable host connector callbacks",
        ],
        "outputs": [
            "Masked, leak-checked MCP `tools/list` and `tools/call` responses",
            "Structured policy errors (`disabled_by_policy`, `read_only_mode`, `requires_confirmation`, `blocked_leak`, `invalid_params`)",
            "Vivid local-only shield events (`hidden_items` & `entities_masked_counts`)",
        ],
        "guarantees": [
            "Every tool output, confirmation prompt, and error passes Hard Safety Floor redaction, Airlock PII masking, and fail-closed outbound leak guards before stdout serialization",
            "Ignores LLM-supplied desktop confirmation signatures, strips secure/password fields, restricts `analyze_table` to non-strict manifest aggregates (0 raw rows), enforces the 4-item `auto_safe` action allowlist, keeps `read_image` at 0 raw pixels to cloud, and confines `sandbox_exec` inside offline macOS Seatbelt (`allow_network=False`, `shell=False`, `extra_deny_paths`, no unsandboxed fallback, refused in read-only mode)",
            "Enforces 1 MiB frame bounds and 64 KiB tool output bounds (16 KiB per `sandbox_exec` stream) with zero raw paths or stack traces leaked",
        ],
        "caveats": ["Host-specific comms, calendar, browser, and desktop drivers are injected via callbacks outside `core/`"],
    },
    {
        "id": "core/rules_inheritance.py",
        "rel_path": "core/rules_inheritance.py",
        "name": "Cached Scrubbed Workspace Rules Inheritance",
        "layer": "vault_airlock",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Auto-discovers trusted workspace/user rule files (`AGENTS.md`, `CLAUDE.md`, skill guidelines), "
            "strips host plumbing, private infra, secrets, PII, and privacy-override injections locally, "
            "maps host CLIs to exact sandbox tools (`web_search`/`web_fetch`, `web_browse`, `search_comms`, "
            "`git_inspect`), optionally distills via local LLM with deterministic fallback, and SHA-256-caches "
            "a bounded subordinate `<workspace_rules>` block (`0600`, `O_NOFOLLOW`, 0 cloud bytes)."
        ),
        "inputs": ["Trusted workspace `ProjectMirrorConfig`s, optional global/skill rule files, custom strip terms"],
        "outputs": ["Bounded subordinate `<workspace_rules>` text", "SHA-256 `0600` local cache", "Metadata-only audit dict"],
        "guarantees": [
            "Zero cloud bytes during rule discovery, scrubbing, or distillation; symlinked files refused fail-closed",
            "Prompt-injection override directives stripped before caching and again before subordinate prompt injection",
            "Per-project `inherit_workspace_rules=False` and Control Center toggle disable inheritance cleanly for untrusted repos",
        ],
        "caveats": ["Cache invalidates automatically on any source file, strip-term, or pseudonym-nonce change"],
    },
    {
        "id": "core/vision_reader.py",
        "rel_path": "core/vision_reader.py",
        "name": "Local Vision & Offline OCR Privacy Reader",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Reads local screenshots, receipts, and documents via a swappable local OpenAI-compatible "
            "vision model (loopback/Tailscale-only) with automatic offline `tesseract` OCR fallback, "
            "then masks extracted text through Airlock using neutral attachment names."
        ),
        "inputs": ["Local image bytes/path (`.png`/`.jpg`/`.webp`/`.gif`/`.heic`)", "`VisionReaderConfig` policy (`strict` | `balanced` | `permissive`)"],
        "outputs": ["Airlock-masked `ImageReadResult` & neutral-name Markdown context", "Metadata-only audit dictionary"],
        "guarantees": [
            "Strict & Balanced policies never forward raw image pixels to cloud providers without explicit confirmation",
            "Enforces magic-byte MIME validation, bounded byte caps, `O_NOFOLLOW` symlink refusal, and SSRF-proof local endpoints",
            "Never embeds raw filenames or unmasked OCR text into outbound Markdown context",
        ],
        "caveats": ["Offline OCR fallback requires `tesseract` installed locally"],
    },
    {
        "id": "core/tool_restore.py",
        "rel_path": "core/tool_restore.py",
        "name": "Tool-Call & Multimodal Pass-Through + Safe Restore",
        "layer": "local_engine",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Zero-dependency default-deny tool sink classifier, shell egress and evasion guard, "
            "JSON- and shell-quote-aware placeholder restoration engine, multimodal SSRF-free "
            "base64 image interceptor, OpenAI/Anthropic protocol masker (preserving signed thinking "
            "blocks), and bounded streaming tool-call aggregators."
        ),
        "inputs": [
            "OpenAI & Anthropic request payloads (messages, tool schemas, inline base64 images)",
            "Tool calls and SSE streaming deltas (`delta.tool_calls`, `input_json_delta`)",
            "`AirlockSession` or generic masking/rehydration hooks, `ToolSinkPolicy`, and MCP provenance maps",
        ],
        "outputs": [
            "`MaskedProtocolRequest` with unified `audit_texts`",
            "Syntax-safe `ToolRestoreDecision` (metadata-only telemetry via `to_audit_dict()`)",
            "Complete valid OpenAI/Anthropic SSE tool-call chunks",
        ],
        "guarantees": [
            "Default-deny sink classifier restricts restoration to explicit local tools, safe local shell commands, or same-server MCP provenance",
            "Strictly parses JSON and applies stateful POSIX shell-quote escaping; never restores Hard Safety Floor redaction markers",
            "Blocks remote image URLs (zero SSRF), bounds base64 decoding pre-allocation, and never mutates signed Anthropic thinking blocks",
            "Bounded streaming tool-call buffers fail closed on overflow or truncated streams without emitting half-restored JSON",
        ],
        "caveats": ["Wired into live HTTP/SSE proxy endpoints by Layer B; depends strictly on contracts, airlock, vision_reader, and telemetry"],
    },
    {
        "id": "core/web_search.py",
        "rel_path": "core/web_search.py",
        "name": "Privacy-Stripped Web Search & Minimizer",
        "layer": "private_connector",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "sanitized/pseudonymized only",
        "summary": (
            "Strips names, emails, secrets, IBANs, local paths, street addresses, postal codes, and "
            "personal cues from search prompts into minimal public queries, enforces a fail-closed "
            "outbound leak guard, and wraps results in `<untrusted_web_results>` prompt-injection delimiters."
        ),
        "inputs": ["Raw user question", "`WebSearchConfig` (`off` | `confirm_first` | `auto_minimize`)", "DuckDuckGo / Brave / self-hosted SearXNG backend"],
        "outputs": ["`MinimizedSearchQuery` & `WebSearchResult`", "Prompt-injection-isolated Markdown context"],
        "guarantees": [
            "Zero HTTP requests under `off`, `blocked_leak`, or unapproved `confirm_first` turns",
            "Case-insensitive Dutch & English street address and postal code stripping in both minimizer and leak guard",
            "Validates HTTP(S)-only result URLs and escapes delimiter breakout tags",
        ],
        "caveats": ["Even minimal public queries reveal general topic interest to the search backend; use self-hosted SearXNG or `off` under Lockdown"],
    },
    {
        "id": "core/browser_agent.py",
        "rel_path": "core/browser_agent.py",
        "name": "Local Private Browser Agent & Safety Harness",
        "layer": "private_connector",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "3-stage local-first browser automation harness (Stage 1 deterministic rules -> Stage 2 "
            "local Fast Driver over sanitized accessibility snapshots -> Stage 3 local Backup Eyes "
            "visual coordinate grounding) supporting read-only and interactive modes, generic focus-lock "
            "hooks, and strict outside-the-LLM irreversible confirmation gates."
        ),
        "inputs": ["User browser goal", "Pluggable `BrowserTransport`", "`BrowserSafetyPolicy`", "Optional generic `acquire_focus_lock` hook"],
        "outputs": ["`BrowserRunResult` with 0 cloud bytes and metadata-only step audit log"],
        "guarantees": [
            "Enforces domain allow/block lists, HTTP(S)-only schemes, read_only vs interactive_confirm/interactive_auto modes, viewport bounds, upload detection, and EN/NL irreversible-action confirmation",
            "Approval signatures bind strictly to `(tab_id, page_url, resolved element)` and are consumed after one execution",
            "Shuffled-element consistency checks catch positional bias; canvas apps (Docs/Miro/Figma) enforce configurable local-only or confirm-before-handoff policy",
        ],
        "caveats": ["Browser automation backends (CDP/Playwright/MCP) are injected via `BrowserTransport` outside `core/`"],
    },
    {
        "id": "core/desktop_agent.py",
        "rel_path": "core/desktop_agent.py",
        "name": "Portable AX+SoM Desktop Privacy Controller",
        "layer": "private_connector",
        "subpackage": "core",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Stdlib-only Accessibility Tree + Set-of-Marks (AX+SoM) desktop privacy controller with "
            "local Airlock PII masking (`mask_desktop_snapshot`), fail-closed policy enforcement "
            "(`off` | `inspect` | `interactive_confirm`), irreversible confirmation gates, injectable "
            "platform `DesktopDriver` protocol, and generic `acquire_focus_lock` serialization hook."
        ),
        "inputs": ["`DesktopAction` requests", "Pluggable `DesktopDriver`", "`DesktopAgentConfig`", "Optional generic `acquire_focus_lock` hook"],
        "outputs": ["Airlock-masked `DesktopSnapshot` & `<untrusted_desktop_snapshot>` text", "`DesktopAgentResult` with metadata-only audit summary"],
        "guarantees": [
            "Masks window titles, AX node labels/values, and outlines locally via Airlock and unconditionally strips secure/password fields before any text reaches cloud models",
            "Fail-closed modes (`off` blocks all; `inspect` blocks all UI mutations; `interactive_confirm` mandates signature-bound confirmation before irreversible submits/sends/deletes/payments)",
            "100% platform-agnostic and stdlib-only with zero host-specific tool or site dependencies",
        ],
        "caveats": ["OS-specific accessibility and input bridges implement `DesktopDriver` outside `core/`"],
    },

    # ── 5 · Benchmark & CLI ──────────────────────────────────────────────────
    {
        "id": "__init__.py",
        "rel_path": "__init__.py",
        "name": "Package Facade",
        "layer": "bench_cli",
        "subpackage": "",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Public `gateway` package facade exporting core models, exceptions, and redaction entrypoints.",
        "inputs": ["Internal submodule exports"],
        "outputs": ["Clean `gateway` public namespace"],
        "guarantees": ["Thin facade; strictly acyclic import graph"],
        "caveats": ["Core modules are imported directly via `gateway.core.*`, `gateway.privacy_bench`, and `gateway.atlas`"],
    },
    {
        "id": "cli.py",
        "rel_path": "cli.py",
        "name": "Unified Gateway CLI (`privacy-gateway`)",
        "layer": "bench_cli",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Unified CLI entrypoint preserving v1 connector/ops commands (`health`, `policy-check`, "
            "`redact`, `daily`, `query`) and delegating v2 commands (`route`, `airlock`, `restore`, "
            "`schema-exec`, `serve`, `audit`, `dashboard`, `bench`, `atlas`, `vault-index`, `vault-search`) to `v2_cli.py`."
        ),
        "inputs": ["CLI arguments & flags"],
        "outputs": ["Stdout Markdown/JSON", "Typed exit codes (`0`, `1`, `2`, `75`)"],
        "guarantees": [
            "Preserves 100% compatibility across scheduled ops scripts and interactive callers",
            "Returns `EX_TEMPFAIL` (75) on local server unavailability instead of falling back to cloud",
        ],
        "caveats": ["CLI flags remain non-interactive for scripts and CI"],
    },
    {
        "id": "v2_cli.py",
        "rel_path": "v2_cli.py",
        "name": "v2 Privacy, Vault & Proxy CLI",
        "layer": "bench_cli",
        "subpackage": "",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Standalone & unified v2 subcommands (`init`, `doctor`, `selftest`, `run`, `claude`, "
            "`codex`, `opencode`, `agy`, `service`, `mcp`, `mirror`, `proposals`, `config`, `route`, "
            "`airlock`, `restore`, `schema-exec`, `serve`, `audit`, `dashboard`, `bench`, `atlas`, "
            "`vault-index`, `vault-search`, `seed`, `vision`, `search`) exposed via `privacy-kit`, "
            "`privacy-gateway-v2`, and `privacy-gateway`."
        ),
        "inputs": ["CLI subcommand arguments (`--q`, `--text`, `--vault`, `--data`, `--sql`, `--root`, `--db`, `--check-only`, `--pipelines`)"],
        "outputs": ["Plain-text or JSON routing/masking/restore/schema-exec/audit/vault output", "Forwarded benchmark & Atlas results"],
        "guarantees": [
            "`route`, `airlock`, `restore`, and `schema-exec` run strictly locally with zero network calls",
            "`restore` enforces 0600 owner-only permissions, `O_NOFOLLOW` symlink refusal, schema checks, and single-pass restoration",
            "Runnable via both `python3 -m gateway.cli <cmd>` and `python3 -m gateway.v2_cli <cmd>`",
        ],
        "caveats": ["Always warns users never to share local Airlock vault maps externally"],
    },

    # ── Subpackage: privacy_bench ────────────────────────────────────────────
    {
        "id": "privacy_bench/__init__.py",
        "rel_path": "privacy_bench/__init__.py",
        "name": "Adversarial Privacy Benchmark Hub",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "100% synthetic 12-scenario adversarial privacy-vs-utility benchmark evaluating `direct`, "
            "`redact_only`, `local_llm` (for swappable Local Engine upgrades), and `airlock_typed` "
            "on hard leaks, re-ID risk, and answer utility."
        ),
        "inputs": ["12 synthetic gold scenarios", "Built-in or custom `PrivacyPipeline` implementations"],
        "outputs": ["`BenchmarkScorecard` JSON & Markdown reports"],
        "guarantees": [
            "100% synthetic fixtures (RFC-2606 domains, mathematically valid fake BSN/IBAN/Luhn)",
            "Zero third-party dependencies; supports offline deterministic `--mock` and live local runs",
        ],
        "caveats": ["Live evaluation scores depend on the configured local or frontier judge endpoint"],
    },
    {
        "id": "privacy_bench/__main__.py",
        "rel_path": "privacy_bench/__main__.py",
        "name": "Benchmark Module Runner",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Allows running the adversarial privacy benchmark via `python3 -m gateway.privacy_bench`.",
        "inputs": ["CLI arguments"],
        "outputs": ["Benchmark CLI exit status"],
        "guarantees": ["Thin launcher only"],
        "caveats": ["Delegates all logic to `privacy_bench/cli.py`"],
    },
    {
        "id": "privacy_bench/models.py",
        "rel_path": "privacy_bench/models.py",
        "name": "Benchmark Data Models",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Defines `Scenario`, `ProviderCall`, `PipelineTrace`, `PrivacyPipeline` protocol, `DeterministicAuditResult`, `AttackerScore`, `UtilityScore`, and `BenchmarkScorecard`.",
        "inputs": ["Synthetic scenario specs", "Pipeline traces"],
        "outputs": ["Typed immutable evaluation records"],
        "guarantees": ["Pure stdlib dataclasses with strict schema versioning"],
        "caveats": ["Schema changes stay backwards-compatible for historical scorecard comparisons"],
    },
    {
        "id": "privacy_bench/scenarios.py",
        "rel_path": "privacy_bench/scenarios.py",
        "name": "12 Synthetic Gold Scenarios",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Provides 12 realistic, 100% synthetic scenarios across 4 sensitive domains (`health_medical`, `personal_finance_tax`, `hr_legal_conflict`, `business_strategy`), including a 3-turn correlation group.",
        "inputs": ["Optional domain or scenario ID filters"],
        "outputs": ["Frozen `Scenario` fixtures with ground-truth secrets and required utility rubrics"],
        "guarantees": ["Zero real user or client data; RFC-2606 domains only; safe for public repo distribution"],
        "caveats": ["Expand synthetic fixtures over time as newer local models are benchmarked"],
    },
    {
        "id": "privacy_bench/auditor.py",
        "rel_path": "privacy_bench/auditor.py",
        "name": "Deterministic Exposure Auditor",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Deterministically inspects every untrusted `ProviderCall` payload to measure exact hard-leak hits, worst-case single-provider exposure, and cross-turn linkability while treating trusted local tiers as zero external egress.",
        "inputs": ["Scenario ground-truth secrets/entities", "`PipelineTrace` egress calls"],
        "outputs": ["`DeterministicAuditResult` & `GroupAuditResult`"],
        "guarantees": ["Zero tolerance for exact or normalized secret leaks; 100% reproducible"],
        "caveats": ["Complemented by `LLMAttacker` for semantic/quasi-identifier inference"],
    },
    {
        "id": "privacy_bench/evaluators.py",
        "rel_path": "privacy_bench/evaluators.py",
        "name": "LLM Attacker & Utility Judge",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Implements adversarial LLM-as-Attacker (single-provider & cross-turn re-ID) and LLM-as-Utility-Judge with both live OpenAI-compatible and deterministic `--mock` modes.",
        "inputs": ["Provider-scoped outbound payloads", "Final pipeline answer & reference rubric"],
        "outputs": ["`AttackerScore` (0–10 exposure)", "`UtilityScore` (0–10 utility)"],
        "guarantees": ["Strict JSON parsing with bounded 0–10 score validation and leaked-marker penalties"],
        "caveats": ["Live LLM judge variance requires paired runs alongside deterministic auditor gating"],
    },
    {
        "id": "privacy_bench/llm_client.py",
        "rel_path": "privacy_bench/llm_client.py",
        "name": "Benchmark HTTP Client",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Zero-dependency OpenAI-compatible HTTP client with loopback/Tailscale-by-default egress policy, proxy/redirect blocking, bounded reads, and strict JSON parsing.",
        "inputs": ["`OpenAICompatConfig`", "Chat messages"],
        "outputs": ["`ChatCompletionResult`", "Validated JSON object"],
        "guarantees": ["Stdlib `urllib` only; fails closed on redirects, plaintext public HTTP, or malformed JSON"],
        "caveats": ["Designed for synthetic benchmark evaluation, not production proxy streaming"],
    },
    {
        "id": "privacy_bench/pipelines.py",
        "rel_path": "privacy_bench/pipelines.py",
        "name": "4-Pipeline Benchmark Registry",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Pluggable benchmark pipelines (`direct`, `redact_only`, `local_llm`, `airlock_typed`) "
            "for comparing zero-egress swappable local models against Airlock-protected frontier "
            "baselines."
        ),
        "inputs": ["`Scenario`", "Selected pipeline name"],
        "outputs": ["`PipelineTrace` with captured outbound calls and answer"],
        "guarantees": [
            "`local_llm` enforces loopback/Tailscale-only live endpoints (`allow_public_hosts=False`) and zero cloud egress",
            "Directly exercises live `redactor.redact_pii_and_secrets` and `core.airlock` masking/re-hydration",
        ],
        "caveats": ["Mock mode measures structural retention; live mode requires running endpoints"],
    },
    {
        "id": "privacy_bench/runner.py",
        "rel_path": "privacy_bench/runner.py",
        "name": "Benchmark Runner & Scorecard",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Executes scenarios across selected pipelines, aggregates privacy/utility Pareto metrics, and saves JSON and Markdown scorecards.",
        "inputs": ["Selected pipelines & scenarios", "Auditor + Evaluator instances"],
        "outputs": ["`BenchmarkScorecard`", "Markdown comparison table & JSON report"],
        "guarantees": ["Records exact per-scenario hard-leak counts alongside latency and token estimates"],
        "caveats": ["Model upgrade promotions should check both single-turn and multi-turn group metrics"],
    },
    {
        "id": "privacy_bench/span_corpus.py",
        "rel_path": "privacy_bench/span_corpus.py",
        "name": "Span-Level Gold Evaluation Corpus",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Provides ~200 curated 100% synthetic span-annotated test cases across 6 domains "
            "(`en_prose`, `nl_prose`, `code_config`, `financial_ids`, `clinical_medical`, "
            "`adversarial`) with programmatically verified exact character offsets and pure-clean "
            "negative documents."
        ),
        "inputs": ["Optional domain or case-ID filters"],
        "outputs": ["Frozen `SpanGoldCase` fixtures with verified `GoldSpan` offsets"],
        "guarantees": [
            "100% synthetic fixtures (RFC-2606 domains, MOD-97 IBANs, 11-proef BSNs, Luhn cards)",
            "Inline annotation parser guarantees exact non-overlapping offsets with zero drift",
        ],
        "caveats": ["Expand synthetic edge cases honestly as new entity detectors or rules land"],
    },
    {
        "id": "privacy_bench/span_eval.py",
        "rel_path": "privacy_bench/span_eval.py",
        "name": "Strict Span-Level Precision/Recall/F2 Evaluator",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Runs `AirlockSession` over the synthetic span corpus and scores exact `(start, end, label)` "
            "matches while verifying masked text removal, penalizing partial overlaps as 1 FN + 1 FP, "
            "recording label-mismatch confusion matrices, and reporting Hard-Floor vs Soft-NLP F2 and latency."
        ),
        "inputs": ["`SpanGoldCase` corpus", "Optional `AirlockConfig` and `EntityDetector`"],
        "outputs": ["`SpanEvalReport` (per-class, group, per-domain, confusion matrix, latency, diagnostics)", "Monospace CLI table & JSON"],
        "guarantees": [
            "Zero partial-credit inflation: partial overlaps always count as 1 FN + 1 FP",
            "Verifies masked output actually removed or replaced every matched span",
        ],
        "caveats": ["Strict span matching penalizes minor boundary differences transparently"],
    },
    {
        "id": "privacy_bench/cli.py",
        "rel_path": "privacy_bench/cli.py",
        "name": "Benchmark CLI",
        "layer": "bench_cli",
        "subpackage": "privacy_bench",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "CLI for listing synthetic scenarios/pipelines, running offline `--mock` or live local/frontier benchmarks, writing Markdown/JSON scorecards, and running the `span-eval` CI gate.",
        "inputs": ["CLI flags (`--pipelines`, `--domains`, `--mock`, `--live-base-url`, `--json-out`, `--md-out`) or `span-eval` gate flags"],
        "outputs": ["Printed scorecard or span-eval table/JSON and CI gate exit status"],
        "guarantees": ["Enforces same-origin API key inheritance, supports offline `--mock`, and fails non-zero when `span-eval` thresholds fail"],
        "caveats": ["Live evaluation requires an explicit endpoint configuration"],
    },

    # ── Subpackage: atlas ────────────────────────────────────────────────────
    {
        "id": "atlas/__init__.py",
        "rel_path": "atlas/__init__.py",
        "name": "Architecture Atlas Hub",
        "layer": "bench_cli",
        "subpackage": "atlas",
        "map_primary": True,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Self-contained, drift-checked Architecture & Component Atlas combining live AST "
            "introspection with the 3-product + Local Engine architecture model, data-flow "
            "walkthroughs, and honest threat matrix."
        ),
        "inputs": ["Live `gateway/` source tree (AST only)", "Declarative 3-product architecture model"],
        "outputs": ["Self-contained static HTML Atlas (`docs/atlas.html`)", "JSON snapshot", "Coverage check status"],
        "guarantees": [
            "Zero external CDNs/fonts/scripts; strict SHA-256 CSP; safe DOM creation without `innerHTML`",
            "`--check` catches undocumented new modules automatically to prevent documentation drift",
        ],
        "caveats": ["Static export reflects the snapshot at generation time; re-run `--out` after code changes"],
    },
    {
        "id": "atlas/__main__.py",
        "rel_path": "atlas/__main__.py",
        "name": "Atlas Module Runner",
        "layer": "bench_cli",
        "subpackage": "atlas",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "Allows invoking the Atlas generator and drift checker via `python3 -m gateway.atlas`.",
        "inputs": ["CLI arguments"],
        "outputs": ["Process exit status"],
        "guarantees": ["Thin launcher only"],
        "caveats": ["Delegates to `atlas/cli.py`"],
    },
    {
        "id": "atlas/introspect.py",
        "rel_path": "atlas/introspect.py",
        "name": "AST Code Introspector",
        "layer": "bench_cli",
        "subpackage": "atlas",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Uses Python `ast.parse` to extract strictly structural facts (relative paths, LOC, "
            "generic public class/function names, and intra-package import edges) without executing "
            "code or exporting raw docstrings, constants, or string literals."
        ),
        "inputs": ["Package root directory (`*.py` files only)"],
        "outputs": ["Structural module metadata dict, forward/reverse import edges, relative-path parse errors, LOC stats"],
        "guarantees": [
            "Never executes target code; never exports raw docstrings, top-level constants, string literals, or absolute paths",
            "Fails closed with relative-path-only error records on unreadable files, bad UTF-8, syntax errors, or escaping symlinks",
        ],
        "caveats": ["Static AST analysis does not trace dynamic `importlib` calls"],
    },
    {
        "id": "atlas/model.py",
        "rel_path": "atlas/model.py",
        "name": "Atlas Conceptual Model & Flows",
        "layer": "bench_cli",
        "subpackage": "atlas",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Declares the 5 product/core architecture groups (Private Connector, Private Ops, "
            "Vault Airlock, Shared Local Engine & Privacy Core, Benchmark & CLI), 100% live "
            "module catalog, 5 end-to-end data-flow walkthroughs, active tier comparison, and "
            "honest threat matrix."
        ),
        "inputs": ["AST introspection result"],
        "outputs": ["Merged Atlas snapshot dict", "Catalog coverage verification report"],
        "guarantees": ["100% generic and public-safe; zero personal names, private IPs, or absolute paths"],
        "caveats": ["Run `--check` after adding or removing modules under `gateway/`"],
    },
    {
        "id": "atlas/render.py",
        "rel_path": "atlas/render.py",
        "name": "Self-Contained HTML Renderer",
        "layer": "bench_cli",
        "subpackage": "atlas",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": (
            "Builds a single offline HTML file with inline CSS (`max-height: 760px`), SHA-256 "
            "CSP-hashed vanilla JS, escaped JSON snapshot, dark/light themes, and XSS-safe DOM rendering."
        ),
        "inputs": ["Merged Atlas snapshot dict"],
        "outputs": ["Standalone interactive HTML string"],
        "guarantees": [
            "Strict CSP (`default-src 'none'`, `script-src 'sha256-...'` with zero `'unsafe-inline'` for scripts) and zero external URLs",
            "Zero `innerHTML`/`outerHTML`/`document.write`; all dynamic text uses `textContent`",
        ],
        "caveats": ["Uses inline `<style>` and one SHA-256-hashed `<script>` so the file works offline as one artifact"],
    },
    {
        "id": "atlas/cli.py",
        "rel_path": "atlas/cli.py",
        "name": "Atlas CLI (`--check`, `--out`/`--export`, `--json`)",
        "layer": "bench_cli",
        "subpackage": "atlas",
        "map_primary": False,
        "privacy_boundary": "never leaves host",
        "summary": "CLI supporting `--check` drift verification, `--out`/`--export <path.html>` static Atlas build, `--json <path.json>` snapshot dump, and `--root <dir>`.",
        "inputs": ["CLI flags"],
        "outputs": ["Atomic exported HTML/JSON files", "Coverage check exit code (`0` pass / `1` drift)"],
        "guarantees": ["Atomic file writes via temp-file replace; fails non-zero on uncovered live modules"],
        "caveats": ["Read-only with respect to scanned package source files"],
    },
]

# 5 Live End-to-End Data-Flow Walkthroughs across the 3 Products + Local Engine.
FLOWS: list[dict[str, Any]] = [
    {
        "id": "private_connector_query",
        "title": "Private Connector: Scoped Query + Reversible Airlock",
        "badge": "Product 1 · Live",
        "status": "live",
        "tier_summary": "Layer-1 Policy → IDF Retrieval → Local Engine → Leak Guard → Reversible Airlock & Local restore",
        "egress_summary": "0 bytes to external cloud during local extraction; optional reversible Airlock tokens only when bridging to cloud agents (`restore` runs locally)",
        "typical_latency": "~21 s (fast local MoE)",
        "typical_cost": "$0.00",
        "description": (
            "Safe minimized and pseudonymized bridge from personal chats, mail, and connectors to "
            "cloud agents: drops private chats deterministically, hard-redacts IBANs/BSNs/cards/"
            "secrets permanently, summarizes locally, and optionally pseudonymizes names/emails/orgs "
            "with local `restore`."
        ),
        "steps": [
            {
                "step": 1,
                "title": "Parse Scoped Query & Connector Filters",
                "component": "cli.py",
                "layer": "bench_cli",
                "location": "Local code",
                "stays_local": "Query text and `--net` / `--chat` / `--grep` scope filters.",
                "leaves_machine": "0 bytes — local CLI invocation.",
                "guardrail": "Strict argument validation and typed exit codes (`0`, `2`, `75`).",
            },
            {
                "step": 2,
                "title": "Read-Only Source Fetch & Layer-1 Policy Drop",
                "component": "policy.py",
                "layer": "private_connector",
                "location": "Local code",
                "stays_local": "Private chats, bots, social channels, and non-matching threads dropped in Python (`sources/jsonl_source.py`).",
                "leaves_machine": "0 bytes — strictly read-only local source.",
                "guardrail": "Fail-closed `config.py` + `GatewayRefusalError` before inference if a private chat is requested.",
            },
            {
                "step": 3,
                "title": "IDF Retrieval & Permanent Secret/PII Redaction",
                "component": "mode_b.py",
                "layer": "private_connector",
                "location": "Local code",
                "stays_local": "Non-matching threads plus raw IBANs, BSNs/SSNs, cards, phones, and API secrets (`redactor.py`).",
                "leaves_machine": "0 bytes — compact ref-coded hits stay in local RAM.",
                "guardrail": "Unlisted-chat guard + checksum-validated permanent redaction before local inference.",
            },
            {
                "step": 4,
                "title": "Shared Local Engine Extraction (Swappable Model)",
                "component": "llm_client.py",
                "layer": "local_engine",
                "location": "Local Engine",
                "stays_local": "Scoped evidence bundle processed strictly on loopback or private Tailscale local server.",
                "leaves_machine": "0 bytes externally — fails closed (`GatewayUnavailableError`, exit 75) with forced `fallback=\"none\"`.",
                "guardrail": "Loopback/Tailscale CGNAT allowlist + tool-less JSON output + forced `fallback=\"none\"`.",
            },
            {
                "step": 5,
                "title": "Leak Guard, Reversible Airlock & Local `restore`",
                "component": "v2_cli.py",
                "layer": "bench_cli",
                "location": "Local code",
                "stays_local": "Private-marker check (`pipeline.py`) and 0600 local `airlock_vault.v1` map restored locally via `restore`.",
                "leaves_machine": "Sanitized or Airlock-pseudonymized summary only; zero raw secrets or private markers.",
                "guardrail": "Fail-closed `assert_no_leaks` aborts with `PrivacyLeakError` if any private marker survives.",
            },
        ],
    },
    {
        "id": "private_ops_daily",
        "title": "Private Ops: Local-First Scheduled Digest",
        "badge": "Product 2 · Live",
        "status": "live",
        "tier_summary": "24h Sweep → Layer-1 Filter → Mode A Chunks → Local Engine → Leak Guard → 0600 Archive",
        "egress_summary": "0 bytes to external cloud (`fallback=\"none\"`, fail closed; exits 75 if local server is offline)",
        "typical_latency": "60–110 s (local 30B reader)",
        "typical_cost": "$0.00",
        "description": (
            "Local-first scheduled operations (daily digests, inbox triage, recurring reports): "
            "sweeps 24h of work comms read-only, drops private noise deterministically, summarizes "
            "on the shared Local Engine, verifies zero leaks, and writes a 0600 rolling archive."
        ),
        "steps": [
            {
                "step": 1,
                "title": "Read-Only 24h Window Fetch",
                "component": "sources/jsonl_source.py",
                "layer": "private_connector",
                "location": "Local code",
                "stays_local": "All raw messages stay strictly inside local host memory.",
                "leaves_machine": "0 bytes — strictly read-only local read.",
                "guardrail": "Read-only `MessageSource` protocol; never mutates inbox state or sends messages.",
            },
            {
                "step": 2,
                "title": "Layer-1 Policy Drop & Deterministic Redaction",
                "component": "policy.py",
                "layer": "private_connector",
                "location": "Local code",
                "stays_local": "Private chats, bots, and checksum-validated PII/secrets (`redactor.py`).",
                "leaves_machine": "0 bytes — dropped and scrubbed locally before bundling.",
                "guardrail": "Fail-closed `config.py` rejects missing policy sections or overlapping chat IDs.",
            },
            {
                "step": 3,
                "title": "Priority-Budgeted Chunking & Untrusted Delimiters",
                "component": "mode_a.py",
                "layer": "private_ops",
                "location": "Local code",
                "stays_local": "Chunks wrapped in explicit untrusted-data delimiters from `prompts.py` with strict JSON schema.",
                "leaves_machine": "0 bytes — prepared strictly for the Local Engine.",
                "guardrail": "Zero tool definitions + strict JSON schema neutralize prompt injection.",
            },
            {
                "step": 4,
                "title": "Local Engine Summarization (`LocalOpenAIClient`)",
                "component": "llm_client.py",
                "layer": "local_engine",
                "location": "Local Engine",
                "stays_local": "Entire work digest prompt stays on local hardware over loopback or private Tailscale.",
                "leaves_machine": "0 bytes to external cloud — fails closed (`GatewayUnavailableError`, exit 75) if offline.",
                "guardrail": "Loopback/Tailscale CGNAT allowlist + tool-less inference + forced `fallback=\"none\"`.",
            },
            {
                "step": 5,
                "title": "Post-Inference Leak Guard & 0600 Local Archive",
                "component": "pipeline.py",
                "layer": "private_ops",
                "location": "Local code",
                "stays_local": "Opaque IDs, Layer-3 redaction, private-marker verification, and `0600` local archive.",
                "leaves_machine": "0 bytes — only leak-checked work digest emitted locally.",
                "guardrail": "Fail-closed `assert_no_leaks` aborts with `PrivacyLeakError` before archiving or returning.",
            },
        ],
    },
    {
        "id": "vault_airlock_search",
        "title": "Vault Airlock: Tiered Vault Search & Review Gate",
        "badge": "Product 3 · Live",
        "status": "live",
        "tier_summary": "FTS5+Graph → Embeddings → Reranker → Local Distiller → Departure Manifest → Approved Airlock Stream",
        "egress_summary": "0 bytes until explicit user `send` confirmation; then only distilled, hard-redacted & Airlock-masked brief",
        "typical_latency": "2–10 s stage + live frontier stream",
        "typical_cost": "Bounded by SpendGuard (or $0 local)",
        "description": (
            "Interactive review-before-send Airlock over local notes and attachments: runs 4-tier "
            "local traversal (FTS5 + wikilink graph -> embeddings -> cross-encoder reranker -> "
            "local distiller), stages a RAM-only Departure Manifest (`send`/`strip`/`local`/`cancel`), "
            "and re-hydrates the approved frontier stream locally."
        ),
        "steps": [
            {
                "step": 1,
                "title": "Tiered Local Vault Retrieval (FTS5 + Graph → Embeddings → Reranker)",
                "component": "core/vault_index.py",
                "layer": "vault_airlock",
                "location": "Local Engine",
                "stays_local": "Full vault notes, SQLite FTS5 index, `[[wikilink]]` graph, float32 vectors, and cross-encoder scores.",
                "leaves_machine": "0 bytes — 100% on-device retrieval with graceful offline tier degradation.",
                "guardrail": "0600 SQLite storage, symlink refusal, sanitized FTS5 queries, loopback-only model endpoints.",
            },
            {
                "step": 2,
                "title": "Local Distillation, Hard-Redaction & Airlock Masking",
                "component": "core/vault_gate.py",
                "layer": "vault_airlock",
                "location": "Local Engine",
                "stays_local": "Raw notes, attachments, secrets/IBAN/BSN/cards, local paths, and session vault.",
                "leaves_machine": "0 bytes — staged in RAM-only `ApprovalGateStore` with SHA-256 digest.",
                "guardrail": "Randomized Spotlighting tags + irreversible secret redaction + outbound leak guard.",
            },
            {
                "step": 3,
                "title": "Interactive Departure Manifest Review (`send` / `strip` / `local` / `cancel`)",
                "component": "core/vault_gate.py",
                "layer": "vault_airlock",
                "location": "Local code",
                "stays_local": "User inspects exact masked outbound brief, can `strip` extra terms, or answer 100% `local`.",
                "leaves_machine": "0 bytes during review (and 0 bytes total on `local` or `cancel`).",
                "guardrail": "One-time atomic `approve_and_pop` bound to the immediately preceding `[Airlock-ID]`.",
            },
            {
                "step": 4,
                "title": "Approved Tool-Less Frontier Streaming Dispatch",
                "component": "core/proxy.py",
                "layer": "vault_airlock",
                "location": "Frontier Cloud",
                "stays_local": "Raw vault notes, unmasked entities, secrets, local home paths, and host tools.",
                "leaves_machine": "Only the user-approved, hard-redacted, Airlock-masked brief.",
                "guardrail": "Pre-reserved `SpendGuard` + proxy/redirect-blocked HTTP transport + strict response caps.",
            },
            {
                "step": 5,
                "title": "Per-Block SSE Re-Hydration & 0600 Audit",
                "component": "core/airlock.py",
                "layer": "local_engine",
                "location": "Local code",
                "stays_local": "Original entity names restored locally via `StreamRehydrator`; metadata logged to 0600 `core/telemetry.py`.",
                "leaves_machine": "0 bytes — clean re-hydrated answer streamed to the user.",
                "guardrail": "Bounded holdback tail buffer prevents chunk-split placeholder flashes.",
            },
        ],
    },
    {
        "id": "vault_airlock_schema_sql",
        "title": "Vault Airlock: Schema-Only Table SQL (.csv/.json/.xlsx)",
        "badge": "Product 3 · Tier 0 · Live",
        "status": "live",
        "tier_summary": "Safe Loader → Scrubbed Schema + 3 Fake Rows → Review Gate → Read-Only SQL → Local SQLite",
        "egress_summary": "Scrubbed table schema + 3 synthetic dummy rows only (0 real data rows ever leave)",
        "typical_latency": "<0.2 s local exec; 3–12 s with SQL gen",
        "typical_cost": "$0.00 local / low cloud SQL gen",
        "description": (
            "Built-in zero-row table analysis for `.csv`, `.json`, and `.xlsx` files: loads tables "
            "via hardened stdlib parsers, strips real values to 3 synthetic sample rows, gets a "
            "read-only SQLite SELECT query after confirmation, and executes strictly locally."
        ),
        "steps": [
            {
                "step": 1,
                "title": "Safe Tabular Loading (.csv / .json / .xlsx)",
                "component": "core/schema_exec.py",
                "layer": "vault_airlock",
                "location": "Local code",
                "stays_local": "100% of real spreadsheet rows, amounts, customer names, and file paths.",
                "leaves_machine": "0 bytes — loaded via `O_NOFOLLOW` descriptor checks (`v2_cli.py`) and hardened stdlib parsers.",
                "guardrail": "Hardened stdlib `.xlsx` parser blocks zip bombs, forged sizes, path traversal, and XXE.",
            },
            {
                "step": 2,
                "title": "Schema Scrubbing & 3 Synthetic Dummy Rows",
                "component": "core/schema_exec.py",
                "layer": "vault_airlock",
                "location": "Local code",
                "stays_local": "Every real cell value, table alias map, and column alias map.",
                "leaves_machine": "0 bytes during extraction — outbound leak guard fails closed if any real cell leaks.",
                "guardrail": "Raises `SchemaLeakError` if any real identifier, short name, date, or numeric literal survives.",
            },
            {
                "step": 3,
                "title": "Departure Manifest Review Gate",
                "component": "core/vault_gate.py",
                "layer": "vault_airlock",
                "location": "Local code",
                "stays_local": "Real data rows remain in RAM-only staged table state; user can inspect or choose `local`.",
                "leaves_machine": "0 bytes until explicit user confirmation.",
                "guardrail": "One-time RAM approval gate; zero disk persistence of tabular contents.",
            },
            {
                "step": 4,
                "title": "Read-Only SQL Query Generation",
                "component": "core/proxy.py",
                "layer": "vault_airlock",
                "location": "Frontier Cloud",
                "stays_local": "All real spreadsheet rows and computed totals.",
                "leaves_machine": "Scrubbed column schema + 3 synthetic fake sample rows + scrubbed user question only.",
                "guardrail": "Tool-less text completion generating a single read-only SQLite SELECT query.",
            },
            {
                "step": 5,
                "title": "Restricted Local SQLite Execution & Local-Only Results",
                "component": "core/schema_exec.py",
                "layer": "vault_airlock",
                "location": "Local code",
                "stays_local": "SQL runs locally against real rows in in-memory SQLite; result table stays 100% local.",
                "leaves_machine": "0 bytes — computed results are rendered directly to the user and never sent back to cloud.",
                "guardrail": "Read-only SQLite `set_authorizer` blocks writes/ATTACH/PRAGMA/recursive CTEs + timeout/byte caps; zero arbitrary Python.",
            },
        ],
    },
    {
        "id": "local_airlock_proxy",
        "title": "Shared Core: Local Streaming Privacy Proxy",
        "badge": "Core · Live",
        "status": "live",
        "tier_summary": "Local Proxy → PrivacyRouter + SpendGuard → Airlock Mask → Frontier SSE → StreamRehydrator → 0600 Audit",
        "egress_summary": "0 bytes on Tier 1 Local Engine; hard-redacted & pseudonymized tokens only on Tier 3A Airlock",
        "typical_latency": "3–15 s (local prep + stream)",
        "typical_cost": "Bounded by SpendGuard",
        "description": (
            "Drop-in OpenAI/Anthropic compatible local HTTP/SSE proxy (`127.0.0.1:8787`) routing "
            "requests deterministically between the swappable Local Engine (Tier 1) and reversibly "
            "pseudonymized Airlock frontier streaming (Tier 3A) with metadata-only 0600 audit telemetry."
        ),
        "steps": [
            {
                "step": 1,
                "title": "Validate Bind, Host Header, Auth & Strict JSON",
                "component": "core/proxy.py",
                "layer": "vault_airlock",
                "location": "Local code",
                "stays_local": "Client request, 0600 bearer token, and session ID stay on loopback or opt-in Tailscale.",
                "leaves_machine": "0 bytes — DNS-rebinding Host check, 2 MiB body cap, and strict JSON reject anomalies.",
                "guardrail": "Refuses `0.0.0.0`/LAN binds; Tailscale bind requires a high-entropy 0600 bearer token.",
            },
            {
                "step": 2,
                "title": "Classify Sensitivity, Route & Pre-Reserve Spend",
                "component": "core/router.py",
                "layer": "local_engine",
                "location": "Local code",
                "stays_local": "Sensitivity classification (LOW/MEDIUM/HIGH/STRICT) and atomic `SpendGuard` (`core/egress.py`).",
                "leaves_machine": "0 bytes — fails closed on unknown pricing, budget overflow, or unavailable local tier.",
                "guardrail": "Atomic Decimal pre-reservation prevents budget races; `local` preset forces `fallback=\"none\"`.",
            },
            {
                "step": 3,
                "title": "Two-Pass Session Airlock Masking & Leak Guard",
                "component": "core/airlock.py",
                "layer": "local_engine",
                "location": "Local code",
                "stays_local": "Per-session isolated `SessionVault`, real identities, and hard-redacted secrets.",
                "leaves_machine": "0 bytes if `verify_no_outbound_leaks` triggers (`AirlockSecurityError`).",
                "guardrail": "Propagates entities across system + messages; typed tokens preserve numeric/unit fidelity without silent shifting or scaling.",
            },
            {
                "step": 4,
                "title": "Safe Egress Dispatch & Per-Block SSE Re-Hydration",
                "component": "core/proxy.py",
                "layer": "vault_airlock",
                "location": "Local Engine / Frontier Cloud",
                "stays_local": "Real values restored live inside per-block `StreamRehydrator` buffers.",
                "leaves_machine": "0 bytes on Tier 1 Local Engine; Airlock-masked tokens only on Tier 3A.",
                "guardrail": "`build_safe_opener()` disables proxies and blocks all 3xx redirects; bounded SSE line/stream caps.",
            },
            {
                "step": 5,
                "title": "Record Metadata-Only 0600 Audit Entry",
                "component": "core/telemetry.py",
                "layer": "local_engine",
                "location": "Local code",
                "stays_local": "Tier, sensitivity, masked counts, bytes outbound, cost, and latency stored in 0600 JSONL.",
                "leaves_machine": "0 bytes — inspectable via `GET /v1/audit/recent` or `privacy-gateway audit`.",
                "guardrail": "Never logs raw prompts, raw replies, secrets, or PII; enforces 0600 via descriptor `fchmod`.",
            },
        ],
    },
]

# Active Tier Comparison for View 4 (Threat Model & Active Tiers).
TIER_COMPARISON: list[dict[str, Any]] = [
    {
        "id": "tier0_schema_exec",
        "tier": "Tier 0",
        "name": "Schema-Only Local Table SQL (.csv / .json / .xlsx)",
        "status": "live",
        "status_label": "Live",
        "trust_model": "Zero real rows leave host (scrubbed schema + 3 synthetic dummy rows only; local-only SQLite execution and results)",
        "latency": "<0.2 s local load; 3–12 s SQL gen + run",
        "cost": "$0.00 local / low cloud SQL gen",
        "intelligence": "Frontier SQL/declarative generation + exact local computation",
        "best_fit": "Spreadsheets, expense ledgers, CSV/JSON/XLSX analysis, financial tables, `{{placeholder}}` templates",
        "guardrails": (
            "Hardened stdlib `.xlsx` parser (zip-bomb/traversal/XXE), schema leak guard, strictly "
            "declarative transforms / read-only SQLite `set_authorizer` / placeholder templates "
            "(zero arbitrary Python execution)"
        ),
        "caveats": "Watch identifying column names; unsupported imperative computations fail closed instead of running arbitrary code",
    },
    {
        "id": "tier1_local",
        "tier": "Tier 1",
        "name": "Shared Local Engine (Swappable OpenAI-Compat Local Models)",
        "status": "live",
        "status_label": "Live",
        "trust_model": "100% on local hardware (loopback or private tailnet); forced fallback=\"none\" (fail closed)",
        "latency": "13–21 s (fast MoE) · 60–110 s (30B reader)",
        "cost": "$0.00",
        "intelligence": "Swappable on-device LLM + embedder + reranker (benchmark upgrades with `local_llm`)",
        "best_fit": "Private Ops daily digests, Private Connector scoped lookup, local vault indexing/reranking/distillation, offline Q&A",
        "guardrails": "Loopback/tailnet allowlist, tool-less inference, model/effort validation, forced fallback=\"none\" (exit 75 on outage)",
        "caveats": "Slower than frontier cloud and bounded by local hardware; re-benchmark newer local models with `privacy_bench --pipelines local_llm`",
    },
    {
        "id": "tier3a_airlock",
        "tier": "Tier 3A",
        "name": "Local Airlock & Interactive Review Gate",
        "status": "live",
        "status_label": "Live",
        "trust_model": "Hard-redacted secrets + reversible session-isolated pseudonymization + interactive Departure Manifest review gate",
        "latency": "3–15 s (local prep/review + live stream)",
        "cost": "Bounded by SpendGuard",
        "intelligence": "Full frontier reasoning (`airlock_typed` reaches 10.00/10 utility & 0.0% direct PII on synthetic bench)",
        "best_fit": "Vault Airlock synthesis, Private Connector reversible handoff, contract review, executive drafting",
        "guardrails": "Pre-Airlock hard redaction, zero-leak outbound check, one-time RAM approval gate, per-block `StreamRehydrator`",
        "caveats": "Partially vulnerable to rare cumulative quasi-identifier tuples and verbatim stylometry (keep STRICT records on Tier 1 Local Engine)",
    },
]

# Honest Threat Model Matrix across the 3 active tiers.
# Cell status values: eliminated | mitigated | reduced | partial | vulnerable | na | out_of_scope
THREAT_MATRIX: list[dict[str, Any]] = [
    {
        "id": "direct_pii",
        "threat": "Direct PII & Secrets",
        "example": "BSN/SSN, IBAN, payment cards, API keys, PEM keys, private phones",
        "cells": {
            "tier0_schema_exec": {"level": "mitigated", "label": "Mitigated", "note": "0 real rows sent; schema & task scrubbed"},
            "tier1_local": {"level": "eliminated", "label": "Eliminated", "note": "0 bytes leave local hardware"},
            "tier3a_airlock": {"level": "mitigated", "label": "Mitigated", "note": "0.0% direct PII leak on 12-scenario bench"},
        },
        "mitigation": "Checksum-validated Layer-3 redactor + irreversible secret stripping + fail-closed outbound leak guard before send.",
    },
    {
        "id": "quasi_id",
        "threat": "Quasi-Identifier Re-ID",
        "example": "Rare role + small city + exact age + uncommon diagnosis across turns",
        "cells": {
            "tier0_schema_exec": {"level": "mitigated", "label": "Low risk", "note": "Watch identifying column names"},
            "tier1_local": {"level": "eliminated", "label": "Eliminated", "note": "0 external egress"},
            "tier3a_airlock": {"level": "partial", "label": "Partial", "note": "Unique tuples can still re-identify; Departure Manifest review"},
        },
        "mitigation": "Route STRICT personal/health/finance files to Tier 1 Local Engine (0 bytes out) or inspect the Departure Manifest review gate (`local` option).",
    },
    {
        "id": "stylometry",
        "threat": "Stylometry & Author Fingerprinting",
        "example": "Distinctive writing cadence, idioms, or long first-person prose",
        "cells": {
            "tier0_schema_exec": {"level": "mitigated", "label": "Low risk", "note": "Short scrubbed schema task only"},
            "tier1_local": {"level": "eliminated", "label": "Eliminated", "note": "0 external egress"},
            "tier3a_airlock": {"level": "partial", "label": "Reduced", "note": "Vault distiller rewrites neutral brief; keep personal prose local"},
        },
        "mitigation": "Local vault distiller compresses raw notes into neutral briefs; keep sensitive first-person prose on Tier 1 Local Engine.",
    },
    {
        "id": "account_metadata",
        "threat": "Account & Network Metadata",
        "example": "Upstream provider sees timing, request size, and API/subscription account",
        "cells": {
            "tier0_schema_exec": {"level": "reduced", "label": "Schema only", "note": "Upstream sees schema + account, 0 rows"},
            "tier1_local": {"level": "eliminated", "label": "Eliminated", "note": "0 external requests"},
            "tier3a_airlock": {"level": "partial", "label": "Account linked", "note": "Upstream sees account + masked payload"},
        },
        "mitigation": "Keep strictly sensitive workflows on Tier 1 Local Engine; review exact outbound payload in Departure Manifest before `send`.",
    },
    {
        "id": "injection",
        "threat": "Prompt Injection from Untrusted Data",
        "example": "Malicious mail, chat, or vault text attempting tool calls or exfiltration",
        "cells": {
            "tier0_schema_exec": {"level": "mitigated", "label": "Declarative/RO", "note": "Read-only SQLite authorizer; zero arbitrary Python"},
            "tier1_local": {"level": "mitigated", "label": "Tool-less", "note": "Text-only, zero tools, untrusted delimiters"},
            "tier3a_airlock": {"level": "mitigated", "label": "Tool-less + Gate", "note": "Spotlighting tags, strict JSON, review confirmation gate"},
        },
        "mitigation": "All gateway calls run strictly tool-less with randomized Spotlighting tags and read-only local SQLite.",
    },
    {
        "id": "streaming_integrity",
        "threat": "Streaming Splits & Token Boundary Integrity",
        "example": "Chunk-split `<<PERSON_...>>` markers across SSE deltas",
        "cells": {
            "tier0_schema_exec": {"level": "na", "label": "N/A", "note": "Local deterministic computation"},
            "tier1_local": {"level": "na", "label": "N/A", "note": "Direct local output"},
            "tier3a_airlock": {"level": "mitigated", "label": "Guarded", "note": "Per-block bounded holdback buffer"},
        },
        "mitigation": "Per-block `StreamRehydrator` buffers ambiguous marker prefixes across arbitrary chunk splits and never shifts or scales numeric measurements.",
    },
    {
        "id": "cost_latency",
        "threat": "Cost & Latency Blowup",
        "example": "Unbounded retries/fan-out or slow local hardware",
        "cells": {
            "tier0_schema_exec": {"level": "mitigated", "label": "Low cost", "note": "Single SQL-gen call + fast local SQLite"},
            "tier1_local": {"level": "partial", "label": "$0 · hardware", "note": "21–110 s; swappable as faster local models ship"},
            "tier3a_airlock": {"level": "mitigated", "label": "Bounded", "note": "Atomic SpendGuard pre-reservation"},
        },
        "mitigation": "Atomic Decimal `SpendGuard` fails closed on unknown pricing or cap overflow; `privacy_bench` (`local_llm`) validates faster local model upgrades.",
    },
    {
        "id": "disk_bypass",
        "threat": "Full-Disk Agent Bypass",
        "example": "A coding agent with host shell access reading files directly off disk",
        "cells": {
            "tier0_schema_exec": {"level": "out_of_scope", "label": "Out of scope", "note": "Needs OS user / hook isolation"},
            "tier1_local": {"level": "out_of_scope", "label": "Out of scope", "note": "Needs OS user / hook isolation"},
            "tier3a_airlock": {"level": "out_of_scope", "label": "Out of scope", "note": "Needs OS user / hook isolation"},
        },
        "mitigation": "Gateway enforces API/CLI discipline and tool-less isolation; full-disk isolation requires OS user separation or fail-closed PreToolUse hooks.",
    },
]


_CATALOG_PATHS: frozenset[str] = frozenset(
    c["rel_path"] for c in COMPONENTS if c.get("rel_path")
)


def _evaluate_coverage(
    intro: dict[str, Any],
) -> tuple[bool, list[str], list[str], list[dict[str, str]]]:
    """Compute catalog coverage and fail-closed parse status from an AST scan."""
    live_paths = sorted(intro["modules"].keys())
    parse_errors = list(intro.get("parse_errors", []))
    uncovered = [p for p in live_paths if p not in _CATALOG_PATHS]
    ok = (len(uncovered) == 0) and (len(parse_errors) == 0)
    return (ok, uncovered, live_paths, parse_errors)


def check_catalog_coverage(root: Path | None = None) -> tuple[bool, list[str], list[str]]:
    """Verify every live ``*.py`` module under ``root`` parses cleanly and is cataloged.

    Returns ``(ok, uncovered_live_paths, live_paths)``. Fails closed (``ok=False``)
    if any module is uncataloged or cannot be read/parsed safely.
    """
    pkg_root = (root or default_package_root()).resolve()
    intro = introspect_package(pkg_root)
    ok, uncovered, live_paths, _ = _evaluate_coverage(intro)
    return (ok, uncovered, live_paths)


def build_atlas_snapshot(root: Path | None = None) -> dict[str, Any]:
    """Combine structural live AST introspection with the curated 3-product model."""
    pkg_root = (root or default_package_root()).resolve()
    intro = introspect_package(pkg_root)
    live_mods: dict[str, dict[str, Any]] = intro["modules"]
    coverage_ok, uncovered, _, parse_errors = _evaluate_coverage(intro)

    components: list[dict[str, Any]] = []

    for spec in COMPONENTS:
        rel_path = spec.get("rel_path")
        live = live_mods.get(rel_path) if rel_path else None
        is_live = live is not None

        components.append(
            {
                "id": spec["id"],
                "rel_path": rel_path,
                "name": spec["name"],
                "layer": spec["layer"],
                "subpackage": spec.get("subpackage", ""),
                "map_primary": bool(spec.get("map_primary", True)),
                "status": "live" if is_live else "planned",
                "privacy_boundary": spec["privacy_boundary"],
                "summary": spec["summary"],
                "inputs": list(spec.get("inputs", [])),
                "outputs": list(spec.get("outputs", [])),
                "guarantees": list(spec.get("guarantees", [])),
                "caveats": list(spec.get("caveats", [])),
                "loc": live["loc"] if is_live else 0,
                "classes": live["classes"] if is_live else [],
                "functions": live["functions"] if is_live else [],
                "planned_symbols": list(spec.get("planned_symbols", [])) if not is_live else [],
                "imports": list(live["imports"]) if is_live else list(spec.get("planned_depends_on", [])),
                "imported_by": list(live["imported_by"]) if is_live else [],
                "uncovered": False,
            }
        )

    # Surface any uncovered live module transparently without exporting raw AST docstrings.
    for rel_path in uncovered:
        live = live_mods[rel_path]
        components.append(
            {
                "id": rel_path,
                "rel_path": rel_path,
                "name": live["module_id"],
                "layer": "bench_cli",
                "subpackage": live["subpackage"],
                "map_primary": True,
                "status": "live",
                "privacy_boundary": "never leaves host",
                "summary": "Uncataloged live module (run --check and add to gateway/atlas/model.py).",
                "inputs": [],
                "outputs": [],
                "guarantees": [],
                "caveats": ["Uncataloged module — add metadata to gateway/atlas/model.py"],
                "loc": live["loc"],
                "classes": live["classes"],
                "functions": live["functions"],
                "planned_symbols": [],
                "imports": list(live["imports"]),
                "imported_by": list(live["imported_by"]),
                "uncovered": True,
            }
        )

    # Populate reverse `imported_by` and build intra-package edge list.
    by_id = {c["id"]: c for c in components}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str]] = set()
    for comp in components:
        src = comp["id"]
        for dst in comp["imports"]:
            if dst not in by_id or dst == src:
                continue
            if (src, dst) not in seen_edges:
                seen_edges.add((src, dst))
                kind = "live" if (comp["status"] == "live" and by_id[dst]["status"] == "live") else "planned"
                edges.append({"from": src, "to": dst, "kind": kind})
            if src not in by_id[dst]["imported_by"]:
                by_id[dst]["imported_by"].append(src)
    for comp in components:
        comp["imported_by"].sort()

    # Aggregate subpackage member counts for primary hub cards.
    subpkg_counts: dict[str, dict[str, int]] = {}
    for comp in components:
        sp = comp["subpackage"]
        if sp in ("sources", "core", "privacy_bench", "atlas"):
            bucket = subpkg_counts.setdefault(sp, {"modules": 0, "live": 0, "loc": 0})
            bucket["modules"] += 1
            if comp["status"] == "live":
                bucket["live"] += 1
                bucket["loc"] += comp["loc"]

    live_count = sum(1 for c in components if c["status"] == "live")
    planned_count = sum(1 for c in components if c["status"] == "planned")

    return {
        "schema_version": ATLAS_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "package_name": intro["package_name"],
        "layers": LAYERS,
        "boundaries": BOUNDARY_META,
        "components": components,
        "edges": edges,
        "flows": FLOWS,
        "tier_comparison": TIER_COMPARISON,
        "threat_matrix": THREAT_MATRIX,
        "subpackages": subpkg_counts,
        "uncovered_modules": uncovered,
        "parse_errors": parse_errors,
        "stats": {
            "total_components": len(components),
            "live_modules": live_count,
            "planned_modules": planned_count,
            "total_live_loc": intro["stats"]["total_loc"],
            "total_live_classes": intro["stats"]["total_classes"],
            "total_live_functions": intro["stats"]["total_functions"],
            "live_edge_count": intro["stats"]["edge_count"],
            "total_edge_count": len(edges),
            "parse_error_count": len(parse_errors),
            "flow_count": len(FLOWS),
            "coverage_ok": coverage_ok,
        },
    }
