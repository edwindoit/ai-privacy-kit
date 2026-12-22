# 02 — Architecture & Threat Model

The central design principle of `ai-privacy-kit` is simple:

> **One shared, swappable Local Engine powers three focused privacy tools.** Match each workflow to the lowest-exposure tier that meets the quality bar, keep secrets and raw rows strictly on-device, and upgrade local models mechanically as better open-weight models ship.

For an interactive visual map of all 41 live modules, privacy boundaries, and hop-by-hop data flows, open the offline **[Architecture & Component Atlas](atlas.html)**.

---

## Part 1 — One Shared, Swappable Local Engine + Three Privacy Products

```mermaid
flowchart TD
    subgraph Engine["Shared, Swappable Local Engine (0 Cloud Egress)"]
        LLM["Local OpenAI-Compat LLM<br/>(llama-server / Ollama / MLX)"]
        Emb["Local Embedding Model<br/>(Matryoshka float32 vectors)"]
        Rerank["Local Cross-Encoder Reranker<br/>(Calibrated top-K ranking)"]
    end

    subgraph P1["1. Private Connector"]
        PC["Layer-1 Policy + Mode B Scoped Query<br/>Permanent Secret/PII Redactor (redactor.py)<br/>Reversible Airlock + Local restore"]
    end

    subgraph P2["2. Private Ops"]
        PO["Mode A Scheduled Daily Digests<br/>Fine-Tuned Local LoRA Triage Gate<br/>Fail-Closed Leak Guard + 0600 Archives"]
    end

    subgraph P3["3. Vault Airlock"]
        VA["4-Tier Local Vault Traversal (vault_index.py)<br/>Local Distiller + Departure Manifest Gate (vault_gate.py)<br/>Schema-Only .csv/.json/.xlsx SQLite (schema_exec.py)"]
    end

    Engine --> PC & PO & VA
    PC & VA --> Proxy["Local OpenAI/Anthropic Proxy (core/proxy.py)<br/>PrivacyRouter + SpendGuard + StreamRehydrator"]
    Proxy --> Audit["Metadata-Only 0600 Audit Ledger (core/telemetry.py)"]
```

### The Shared, Swappable Local Engine
Every product talks to local models strictly over loopback (`127.0.0.1`) or private Tailscale CGNAT (`100.64.0.0/10`) using standard HTTP JSON endpoints:
- **Local LLM (`llm_client.py` / `AI_PRIVACY_KIT_LOCAL_URL`):** Powers Private Ops daily digests, Private Connector scoped retrieval, Vault Airlock local distillation, and zero-egress `local` answers. Local-only mode forces `fallback="none"` (fails closed rather than silently escalating to cloud).
- **Local Embedding Model (`core/vault_index.py` / `AI_PRIVACY_KIT_EMBED_URL`):** Computes Matryoshka-truncated, L2-normalized `float32` chunk embeddings stored inside a local `0600` SQLite DB; degrades cleanly to FTS5 + `[[wikilink]]` graph if offline.
- **Local Cross-Encoder Reranker (`core/vault_index.py` / `AI_PRIVACY_KIT_RERANK_URL`):** Reranks hybrid RRF candidates locally with sigmoid score calibration; degrades cleanly if offline.
- **Upgrade discipline (`gateway/privacy_bench/`):** Swap in a new local model checkpoint and benchmark it via `python3 -m gateway.privacy_bench --pipelines local_llm --live-base-url http://127.0.0.1:8080/v1 --live-model <model>` before promoting it.

### The Three Focused Privacy Tools

1. **Private Connector (`policy.py`, `sources/`, `mode_b.py`, `redactor.py`, `core/airlock.py`, `v2_cli.py`):**
   - Drops configured private chats, bots, social chatter, and automated notifications deterministically in Python before any LLM runs.
   - Permanently hard-redacts checksum-validated IBANs, national IDs (Dutch BSN 11-proef, US SSN), IIN+Luhn payment cards, phones, PEM blocks, API tokens, OTPs, and auth URLs.
   - Answers focused work queries locally via Mode B, and optionally masks remaining names/emails/orgs through Airlock (`airlock --vault-out <0600.json>`) so frontier agents see only pseudonyms while you restore originals locally (`restore --vault <0600.json>`).

2. **Private Ops (`mode_a.py`, `prompts.py`, `pipeline.py`, LoRA triage playbook):**
   - Runs scheduled local-first operations (nightly Mode A chunked digests, recurring inbox/board triage, reporting) on the Local Engine with untrusted-data delimiters and zero tool definitions.
   - Enforces post-inference fail-closed `assert_no_leaks()` verification before writing `0600` rolling local archives.

3. **Vault Airlock (`core/vault_index.py`, `core/vault_gate.py`, `core/schema_exec.py`, `core/proxy.py`):**
   - **4-tier local vault traversal:**
     1. Tier 0: SQLite FTS5 BM25 + 1-hop `[[wikilink]]` / frontmatter graph expansion.
     2. Tier 1: Local dense vector similarity fused via Reciprocal Rank Fusion (RRF).
     3. Tier 2: Local cross-encoder reranking.
     4. Tier 3: Local distiller (with randomized Spotlighting tags) compresses retrieved chunks into a minimal, neutral brief.
   - **Interactive Departure Manifest Confirmation Gate:** Hard-redacts secrets/IBANs/BSNs/cards/local home paths, masks entities with session-isolated Airlock tokens, and stages the package in a bounded RAM-only `ApprovalGateStore` with a SHA-256 digest. **Zero bytes leave the host** until the user explicitly chooses `send`, `strip <terms>`, `local` (answer 100% on-device), or `cancel`.
   - **Built-in Schema-Only Table Analysis (`.csv`, `.json`, `.xlsx`):** Loads local spreadsheets with hardened stdlib parsers (blocking zip bombs, forged uncompressed sizes, path traversal, and XML `DOCTYPE`/`ENTITY`), strips real values to scrubbed column headers + 3 synthetic sample rows, gets a read-only SQLite `SELECT` query after confirmation, and executes strictly locally via restricted read-only SQLite (`set_authorizer`). Computed results stay strictly local.

---

## Part 2 — Active Execution Tiers & Routing (`core/router.py`)

`PrivacyRouter` classifies sensitivity (`LOW`, `MEDIUM`, `HIGH`, `STRICT`) and task shape deterministically across three user presets (**`local`**, **`safe-frontier`**, and **`auto`**) spanning three active execution tiers:

| Tier | Implementation | What Leaves Your Machine | Key Guardrails |
|---|---|---|---|
| **Tier 0: Schema-Only Local Exec** | `gateway/core/schema_exec.py` | PII-scrubbed column schema + 3 synthetic dummy rows (**0 real rows**) | Hardened `.csv`/`.json`/`.xlsx` loader, outbound `SchemaLeakError` guard, read-only SQLite `set_authorizer` (blocks writes/`ATTACH`/`PRAGMA`/recursive CTEs), declarative placeholder templates — zero arbitrary Python execution |
| **Tier 1: Local Engine** | `gateway/llm_client.py`, `gateway/core/vault_index.py`, `gateway/core/proxy.py` | **0 bytes** | Loopback / Tailscale CGNAT (`100.64.0.0/10`) allowlist, tool-less text inference, forced `fallback="none"` |
| **Tier 3A: Local Airlock Proxy & Review Gate** | `gateway/core/airlock.py`, `gateway/core/vault_gate.py`, `gateway/core/proxy.py` | Hard-redacted secrets + reversibly pseudonymized structure (`<<PERSON_<nonce>_1>>`), shifted dates, scaled business amounts, or approved distilled brief | Secrets hard-redacted permanently (never vaulted), clinical/physical unit guard, cumulative quasi-ID tracker, one-time RAM approval gate, per-block SSE `StreamRehydrator`, RAM-ephemeral vault by default (optional AES-256-GCM fails closed without `cryptography`) |

### Shared Core Hardening Invariants
- **Atomic worst-case spend pre-reservation (`core/egress.py`):** Thread-safe `Decimal` `SpendGuard` reserves worst-case cost across retries before any HTTP dispatch, fails closed on unknown model pricing, retains worst-case spend on post-dispatch failures, disables system HTTP proxies (`ProxyHandler({})`), and blocks all 3xx redirects.
- **Drop-in streaming proxy (`core/proxy.py`):** Exposes `/v1/chat/completions`, `/v1/messages`, `/health`, and `/v1/audit/recent` on `127.0.0.1:8787` by default with DNS-rebinding `Host` checks and privacy headers (`X-Privacy-Tier`, `X-Privacy-Egress-Bytes`, `X-Privacy-Trace-Id`). Opt-in Tailscale bind requires `--allow-tailscale` plus a `0600` bearer token file or secret env var; `0.0.0.0` is refused.
- **Metadata-only audit ledger (`core/telemetry.py`):** Appends `gateway_audit.v2` records via `O_NOFOLLOW` into a `0700` directory with `0600` file permissions, logging zero raw prompts, PII, vault originals, or perturbation keys.

---

## Part 3 — Honest Threat Model

### Threats Mitigated
1. **Direct PII and secret leakage:** Checksum-validated redaction (`redactor.py`) plus fail-closed outbound leak guards (`airlock.py`, `vault_gate.py`, `pipeline.py`) strip IBANs, enabled national IDs, Luhn cards, phones, emails, API keys, OTPs, PEM blocks, local file paths, and auth URLs before egress (`0.0%` direct PII leak on the 12-scenario synthetic benchmark).
2. **Bulk private-life & spreadsheet exposure:** Layer-1 policy drops private chats before inference; Vault Airlock stays 100% local during 4-tier retrieval and review; Tier 0 `schema_exec` keeps 100% of real `.csv`/`.json`/`.xlsx` rows and computed SQLite outputs strictly local.
3. **Indirect prompt injection & silent privacy downgrade:** Gateway and distiller inference calls run tool-less with randomized Spotlighting tags / strict delimiters; local-only modes force `fallback="none"` (never silently downgrading to cloud).
4. **Streaming token leaks & clinical numeric corruption:** Per-block `StreamRehydrator` tail buffers prevent partial placeholder flashes across arbitrary SSE chunk splits; the clinical/physical unit guard disables numeric scaling and date perturbation on medical labs and dosages.
5. **Runaway cloud spend & malformed spreadsheets:** Pre-reserved `SpendGuard` caps prevent unbounded API bills; hardened `.xlsx` parsing blocks zip bombs, forged uncompressed header sizes, path traversal, and XXE.

### Threats NOT Eliminated (Honest Limits)
1. **Quasi-identifier tuples & stylometry in Tier 3A Airlock:** Replacing names and numbers does not hide unique attribute combinations (e.g., rare role + small city + exact medical lab pattern) or >150-word verbatim writing style. `QuasiIdentifierTracker` detects cumulative multi-turn escalation and recommends **Tier 1 Local Engine** (`local` option in the Departure Manifest gate).
2. **Account & network metadata on cloud calls:** Any approved Tier 0 SQL-generation or Tier 3A Airlock call still reveals request timing, size, and API account identity to the upstream provider. Keep strictly confidential workflows on **Tier 1 Local Engine** (`0` external requests).
3. **Full-disk frontier agents bypassing the gateway:** Asking a cloud coding agent to use `privacy-gateway` is a workflow convention, not OS isolation. If an agent holds shell access to raw files on disk, enforce separation with a dedicated OS user or fail-closed `PreToolUse` hooks.
4. **Endpoint compromise:** If the local host itself is compromised, local vault files, SQLite indexes, and session vaults are exposed regardless of AI routing.
