# 02 — Architecture & Threat Model

The central design principle of `ai-privacy-kit` is simple:

> **Full 3-Wall Sandbox protection backed by a shared, swappable Local Engine.** Isolate frontier agents inside a Masked Mirror + offline OS sandbox, route private files and raw rows strictly on-device, and upgrade local models mechanically as better open-weight models ship.

When Privacy Shield is running locally (`privacy-kit serve` or `privacy-kit service install`), open `http://127.0.0.1:8787/` (or `/#setup` for setup controls).

---

## Part 1 — Full 3-Wall Sandbox + Shared Local Engine

```mermaid
flowchart TD
    subgraph Engine["Shared, Swappable Local Engine (0 Cloud Egress)"]
        LLM["Local OpenAI-Compat LLM<br/>(llama-server / Ollama / MLX)"]
        Emb["Local Embedding Model<br/>(Matryoshka float32 vectors)"]
        Rerank["Local Cross-Encoder Reranker<br/>(Calibrated top-K ranking)"]
    end

    subgraph W1["Wall 1: Masked Mirror & Entity Masker"]
        MM["Masked Mirror (core/masked_mirror.py)<br/>Entity Seeder + Hard Safety Floor<br/>Strict File Exclusion + Keystore"]
    end

    subgraph W2["Wall 2: Airlock, Safe Tools & Proxy"]
        AL["Airlock Pseudonymizer (core/airlock.py)<br/>Safe Tools MCP (core/privacy_mcp.py)<br/>Schema-Only SQLite (core/schema_exec.py)"]
    end

    subgraph W3["Wall 3: Offline OS Sandbox & Review"]
        SB["macOS Seatbelt Sandbox (allow_network=False)<br/>CoW Clone + Local Reconciler Review<br/>Staged Proposals (privacy-kit proposals)"]
    end

    Engine --> W1 & W2 & W3
    W1 & W2 --> Proxy["Local OpenAI/Anthropic Proxy (core/proxy.py)<br/>PrivacyRouter + SpendGuard + StreamRehydrator"]
    Proxy --> Audit["Metadata-Only 0600 Audit Ledger (core/telemetry.py)"]
```

### The Shared, Swappable Local Engine
Local components talk to local models strictly over loopback (`127.0.0.1`) or private Tailscale CGNAT (`100.64.0.0/10`) using standard HTTP JSON endpoints:
- **Local LLM (`AI_PRIVACY_KIT_LOCAL_URL`):** Powers zero-egress `local` answers, local reconciler diff review (`core/reconciler_review.py`), and local browser/vision helper calls (`core/browser_agent.py`, `core/vision_reader.py`). Local-only mode forces `fallback="none"` (fails closed rather than silently escalating to cloud).
- **Local Embedding & Reranker Endpoints (`AI_PRIVACY_KIT_EMBED_URL`, `AI_PRIVACY_KIT_RERANK_URL`):** Configured for downstream host adapters over loopback/Tailscale via `core/egress.py` (`validate_local_endpoint_url`, `post_local_json`).
- **Upgrade discipline (`gateway/privacy_bench/`):** Verify Hard Safety Floor & span-level pseudonymization with `python3 -m gateway.privacy_bench.span_eval --json` and evaluate candidate local checkpoints on your local eval set before promoting them.

### Core Components (`gateway/core/` + `gateway/redactor.py` + `gateway/v2_cli.py`)

1. **Wall 1 — Masked Mirror & Deterministic Hard Safety Floor (`core/masked_mirror.py`, `core/entity_seeder.py`, `core/keystore.py`, `redactor.py`):**
   - Permanently strips checksum-validated IBANs, national IDs (Dutch BSN 11-proef, US SSN), IIN+Luhn payment cards, phones, PEM blocks, API tokens, encoded secrets (`core/encoded_scanner.py`), OTPs, and auth URLs.
   - Excludes `sensitivity: strict` notes and secret files from mirrors by default; supports optional AES-256-GCM at-rest encryption of pseudonym maps via OS Keychain (`core/keystore.py`).

2. **Wall 2 — Airlock Proxy, Safe Tools MCP & Schema-Only Tables (`core/airlock.py`, `core/proxy.py`, `core/privacy_mcp.py`, `core/schema_exec.py`):**
   - **Airlock & Streaming Proxy:** Masks entities with session-nonce typed tokens (`<<PERSON_<nonce>_1>>`), enforces outbound leak guards, and rehydrates responses seamlessly across SSE chunk splits (`StreamRehydrator`).
   - **Safe Tools MCP (`privacy-kit mcp`):** Exposes 12 privacy-checked tools (sandboxed workspace execution, minimized web search, local OCR/vision, schema-only tables, staged proposals) over stdio JSON-RPC 2.0.
   - **Schema-Only Table Analysis (`.csv`, `.json`, `.xlsx`):** Loads local spreadsheets with hardened stdlib parsers (blocking zip bombs, forged uncompressed sizes, path traversal, and XML `DOCTYPE`/`ENTITY`), strips real values to scrubbed column headers + 3 synthetic sample rows, and executes read-only SQLite `SELECT` queries strictly locally (`set_authorizer`).

3. **Wall 3 — Offline OS Sandbox, CoW Clones & Local Review (`core/privacy_mcp.py`, `core/diff_risk.py`, `core/reconciler_review.py`, `core/diagnostics.py`, `core/launcher.py`):**
   - Confines workspace commands inside default-deny macOS Seatbelt profiles (`allow_network=False`, no `$HOME` access) on isolated Copy-on-Write clones.
   - Stages all proposed mirror edits for deterministic risk scanning (`core/diff_risk.py`), optional local LLM reconciler review, and explicit user `privacy-kit proposals apply`.
   - Verifies Wall 2 & Wall 3 locally via `privacy-kit doctor && privacy-kit selftest`, and manages loopback-only LaunchAgent / `systemd --user` services via `privacy-kit service`.

---

## Part 2 — Active Execution Tiers & Routing (`core/router.py`)

`PrivacyRouter` classifies sensitivity (`LOW`, `MEDIUM`, `HIGH`, `STRICT`) and task shape deterministically across three user presets (**`local`**, **`safe-frontier`**, and **`auto`**) spanning three active execution tiers:

| Tier | Implementation | What Leaves Your Machine | Key Guardrails |
|---|---|---|---|
| **Tier 0: Schema-Only Local Exec** | `gateway/core/schema_exec.py` | PII-scrubbed column schema + 3 synthetic dummy rows (**0 real rows**) | Hardened `.csv`/`.json`/`.xlsx` loader, outbound `SchemaLeakError` guard, read-only SQLite `set_authorizer` (blocks writes/`ATTACH`/`PRAGMA`/recursive CTEs), declarative placeholder templates — zero arbitrary Python execution |
| **Tier 1: Local Engine** | `gateway/core/egress.py`, `gateway/core/proxy.py` | **0 bytes** | Loopback / Tailscale CGNAT (`100.64.0.0/10`) allowlist, tool-less text inference, forced `fallback="none"` |
| **Tier 3A: Local Airlock Proxy** | `gateway/core/airlock.py`, `gateway/core/proxy.py` | Hard-redacted secrets + reversibly pseudonymized typed tokens (`<<PERSON_<nonce>_1>>`) | Secrets hard-redacted permanently (never vaulted), outbound leak guards, per-block SSE `StreamRehydrator`, RAM-ephemeral vault by default (optional AES-256-GCM fails closed without `cryptography`) |

### Shared Core Hardening Invariants
- **Atomic worst-case spend pre-reservation (`core/egress.py`):** Thread-safe `Decimal` `SpendGuard` reserves worst-case cost across retries before any HTTP dispatch, fails closed on unknown model pricing, retains worst-case spend on post-dispatch failures, disables system HTTP proxies (`ProxyHandler({})`), and blocks all 3xx redirects.
- **Drop-in streaming proxy (`core/proxy.py`):** Exposes `/`, `/dashboard`, `/health`, `/v1/chat/completions`, `/v1/messages`, `/v1/audit/recent`, `/v1/control/*`, and `/v1/diagnostics/*` on `127.0.0.1:8787` by default (with `/setup` and `/guide` redirecting cleanly to `/#setup`), DNS-rebinding `Host` checks, and privacy headers (`X-Privacy-Tier`, `X-Privacy-Egress-Bytes`, `X-Privacy-Trace-Id`). Opt-in Tailscale bind requires `--allow-tailscale` plus a `0600` bearer token file or secret env var; `0.0.0.0` is refused.
- **Metadata-only audit ledger (`core/telemetry.py`):** Appends `gateway_audit.v2` records via `O_NOFOLLOW` into a `0700` directory with `0600` file permissions, logging zero raw prompts, PII, or vault originals.

---

## Part 3 — Honest Threat Model

### Threats Mitigated
1. **Direct PII and secret leakage:** Checksum-validated redaction (`redactor.py`) plus fail-closed outbound leak guards (`airlock.py`, `encoded_scanner.py`) strip IBANs, enabled national IDs, Luhn cards, phones, emails, API keys, encoded secrets, OTPs, PEM blocks, local file paths, and auth URLs before egress (`100.00%` Hard Safety Floor recall and `0` outbound leak-guard blocks on the synthetic span evaluation corpus).
2. **Bulk private-file & spreadsheet exposure:** Wall 1 excludes `sensitivity: strict` notes and secret files from masked mirrors; Tier 0 `schema_exec` keeps 100% of real `.csv`/`.json`/`.xlsx` rows and computed SQLite outputs strictly local.
3. **Direct shell escape & silent privacy downgrade:** Wall 3 runs sandboxed workspace tools inside default-deny macOS Seatbelt profiles (`allow_network=False`); local-only modes force `fallback="none"` (never silently downgrading to cloud).
4. **Streaming token leaks:** Per-block `StreamRehydrator` tail buffers prevent partial placeholder flashes across arbitrary SSE chunk splits.
5. **Runaway cloud spend & malformed spreadsheets:** Pre-reserved `SpendGuard` caps prevent unbounded API bills; hardened `.xlsx` parsing blocks zip bombs, forged uncompressed header sizes, path traversal, and XXE.

### Threats NOT Eliminated (Honest Limits)
1. **Quasi-identifier tuples & stylometry in Tier 3A Airlock:** Replacing names and identifiers with typed tokens does not hide unique attribute combinations (e.g., rare role + small city + exact medical lab pattern) or >150-word verbatim writing style. Route unique personal or medical records to **Tier 1 Local Engine** (`local` preset) or a **Verified E2EE TEE proxy** (`tinfoil` / `maple`).
2. **Account & network metadata on cloud calls:** Any approved Tier 0 SQL-generation or Tier 3A Airlock call still reveals request timing, size, and API account identity to the upstream provider. Keep strictly confidential workflows on **Tier 1 Local Engine** (`0` external requests).
3. **Un-sandboxed full-disk agents bypassing `privacy-kit`:** If you give a cloud coding agent unrestricted shell access outside the Masked Mirror + Sandbox, it can read raw files directly off disk. Enforce separation with Masked Mirror + `privacy-kit mcp` (OS Seatbelt isolation) or dedicated OS user permissions.
4. **Endpoint compromise:** If the local host itself is compromised, local vault files, SQLite indexes, and session vaults are exposed regardless of AI routing.
