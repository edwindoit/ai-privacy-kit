# 02 — Architecture & Threat Model

The central design principle of `ai-privacy-kit` is simple:

> **Do not force one model or one defense to do everything.** Match each task to the lowest-exposure tier that meets the quality bar, and never blur cryptographic guarantees with contractual policies.

For an interactive visual map of every live module, privacy boundary, and hop-by-hop data flow, open the offline **[Architecture & Component Atlas](atlas.html)**.

---

## Part 1 — v2 Tiered Privacy-Intelligence Gateway (Tiers 0 – 3B)

The v2 gateway (`gateway/core/`, exposed through `privacy-gateway route | airlock | schema-exec | serve | audit`) organizes requests into three user presets (**`local`**, **`fast-private`**, **`safe-frontier`**, plus **`auto`**) across six distinct execution tiers:

```mermaid
flowchart TD
    Req["Incoming Request / OpenAI or Anthropic Client"] --> Router["core/router.py<br/>Sensitivity (LOW / MEDIUM / HIGH / STRICT) + Task Shape"]
    Router --> T0["Tier 0: core/schema_exec.py<br/>Scrubbed schema + synthetic dummy rows only<br/>Restricted read-only SQLite / declarative templates<br/>(0 real rows leave host)"]
    Router --> T1["Tier 1: Local LLM (Loopback / Tailscale)<br/>Forced fallback='none' (fail closed)<br/>(0 bytes leave host)"]
    Router --> T2A["Tier 2A: core/tier2_tee.py (Attested TEE)<br/>tinfoil-proxy / Privatemode EU<br/>Request-bound attestation + pre-reserved spend cap"]
    Router -. "Disabled by default;<br/>double opt-in, blocked on STRICT" .-> T2B["Tier 2B: Policy-ZDR Cloud<br/>Contractual zero-data-retention only<br/>(NOT cryptographic)"]
    Router --> T3A["Tier 3A: core/airlock.py + core/proxy.py<br/>Reversible pseudonyms + clinical-guarded perturbation<br/>Zero-leak guard + per-block SSE StreamRehydrator"]
    Router --> T3B["Tier 3B: core/splitter.py<br/>Local decomposition into context-free slices<br/>Distinct corporate operators + private local synthesis"]
    T0 & T1 & T2A & T3A & T3B --> Audit["core/telemetry.py<br/>Metadata-only 0600 gateway_audit.v2 JSONL"]
```

### Tier Summary

| Tier | Implementation | What Leaves Your Machine | Key Guardrails |
|---|---|---|---|
| **Tier 0: Schema-Only Local Exec** | `gateway/core/schema_exec.py` | PII-scrubbed column schema + synthetic dummy rows (0 real rows) | Read-only SQLite `set_authorizer` (blocks writes/`ATTACH`/`PRAGMA`), declarative placeholder templates only — zero arbitrary Python execution |
| **Tier 1: Local LLM** | `gateway/llm_client.py`, `gateway/core/proxy.py` | **0 bytes** | Loopback / Tailscale CGNAT (`100.64.0.0/10`) allowlist, tool-less text inference, forced `fallback="none"` |
| **Tier 2A: Attested TEE Cloud** | `gateway/core/tier2_tee.py` | Enclave-encrypted prompt over request-bound local proxy (`tinfoil-proxy` / `Privatemode EU`) | Same-origin affirmative attestation pre-flight + cryptographic evidence check, atomic pre-reserved spend cap, `max_turns=1`, system proxies & 3xx redirects disabled |
| **Tier 2B: Policy-ZDR Cloud** | Policy tier in `core/router.py` & `core/egress.py` | Full prompt under contractual ZDR only | Disabled by default, requires explicit double opt-in (config + request), hard-blocked on `STRICT`, tagged `policy_zdr_only` |
| **Tier 3A: Local Airlock Proxy** | `gateway/core/airlock.py`, `gateway/core/proxy.py` | Pseudonymized structure (`[PERSON_1]` or plausible surrogates), shifted dates, scaled business amounts | Secrets hard-redacted via `redactor.py` (never vaulted), clinical/physical unit guard, quasi-ID analyzer, per-block `StreamRehydrator`, RAM-ephemeral vault by default (optional AES-256-GCM fails closed without `cryptography`) |
| **Tier 3B: Semantic Query Splitter** | `gateway/core/splitter.py` | Isolated, context-free domain sub-queries across distinct corporate operators | Strict distinct-operator invariant (`InsufficientProviderIsolationError` fail-closed), zero-PII guard per slice, cross-round concept ledger (`max_rounds <= 2`), private local re-synthesis |

### Shared v2 Hardening Invariants
- **Atomic worst-case spend pre-reservation (`core/egress.py`):** Thread-safe `Decimal` `SpendGuard` reserves worst-case cost across retries and parallel fan-out before any HTTP dispatch, fails closed on unknown model pricing, and retains worst-case spend on post-dispatch failures.
- **Drop-in streaming proxy (`core/proxy.py`):** Exposes `/v1/chat/completions`, `/v1/messages`, `/health`, and `/v1/audit/recent` on `127.0.0.1:8787` by default with DNS-rebinding `Host` checks and privacy headers (`X-Privacy-Tier`, `X-Privacy-Egress-Bytes`, `X-Privacy-Trace-Id`). Opt-in Tailscale bind requires `--allow-tailscale` plus a `0600` bearer token file or secret env var; `0.0.0.0` is refused.
- **Metadata-only audit ledger (`core/telemetry.py`):** Appends `gateway_audit.v2` records via `O_NOFOLLOW` into a `0700` directory with `0600` file permissions, logging zero raw prompts, PII, vault originals, or perturbation keys.

---

## Part 2 — v1 Four-Layer Inbox Architecture

For multi-channel inbox automation (`Mode A` daily digests and `Mode B` scoped work queries), `ai-privacy-kit` splits inbox handling across four layers:

```mermaid
flowchart LR
    Raw["Raw Local Data<br/>(Email, Slack, WhatsApp, Telegram)"] --> L1

    subgraph Local["Runs 100% On Your Hardware (Loopback / Tailscale)"]
        L1["Layer 1: Deterministic Code<br/>- Drop listed private chat IDs<br/>- Drop bots, social channels, auto-mail<br/>- Keep active doc comments"]
        L1 --> L2A["Layer 2A: Strong Local Reader<br/>(e.g., 30B Q4 local model)<br/>- Drop personal human mail & unlisted DMs<br/>- Compress work threads -> structured JSON"]
        L1 --> L2B["Track 2: Small Fine-Tuned LoRA<br/>(e.g., Gemma 4 12B QLoRA)<br/>- Fast (~13 s) yes/no triage gate<br/>- 'Does this item need my attention?'"]
        L2A --> L3["Layer 3: Deterministic Redactor & Leak Guard<br/>- Strip IBAN, national ID, card, phone, secrets, auth URLs<br/>- Mask consumer emails & local-parts<br/>- Fail-closed private-marker check"]
    end

    L3 --> Archive["Local Sanitized Archive<br/>(0600, 30-day retention)"]
    L3 --> Cloud["Layer 4: Frontier Cloud Models<br/>(Planning, deep synthesis, task cleanup, drafting)"]
    Archive --> Cloud
    L2B -- "act: true (work-scoped & PII-redacted single item)" --> L3
```

---

## Honest Threat Model

### Threats Mitigated Across Tiers
1. **Direct PII and secret leakage:** Checksum-validated redaction (`redactor.py`) plus fail-closed outbound leak guards (`airlock.py`, `splitter.py`, `pipeline.py`) strip IBANs, enabled national IDs, Luhn cards, phones, emails, API keys, OTPs, PEM blocks, and auth URLs before egress.
2. **Bulk private-life & tabular exposure:** Layer-1 policy drops private chats before inference; Tier 0 `schema-exec` keeps 100% of real tabular rows local.
3. **Single-provider profile reconstruction:** Tier 3B Semantic Splitter keeps personal context local and enforces distinct corporate operators per isolation group (verified at **9.21/10 privacy** and **0.0% quasi-ID exposure** on the 12-scenario synthetic benchmark).
4. **Indirect prompt injection & silent privacy downgrade:** Gateway inference calls run tool-less with strict delimiters; local-only modes force `fallback="none"` (never silently downgrading to cloud).
5. **Runaway cloud loop spend:** Pre-reserved `SpendGuard` caps and single-shot Tier 2A defaults prevent unbounded agent-loop bills.

### Threats NOT Eliminated (Honest Limits)
1. **Quasi-identifier tuples & stylometry in Tier 3A Airlock:** Replacing names and numbers does not hide unique attribute combinations (e.g., rare title + city + medical lab pattern) or long verbatim writing style. Use **Tier 3B Semantic Splitter** or **Tier 1 Local** when re-identification risk is `STRICT`.
2. **Provider collusion & IP/billing correlation in Tier 3B:** Splitting assumes distinct corporate operators do not collude and does not hide network/billing metadata without an external unlinkable relay (OHTTP / blind tokens).
3. **Hardware enclave root-of-trust & billing metadata in Tier 2A TEE:** Enclaves protect plaintext from the cloud host operator, but you still trust the hardware attestation root and expose account/billing metadata.
4. **Full-disk frontier agents bypassing the gateway:** Telling a cloud coding agent to use `privacy-gateway` is a workflow convention, not OS isolation. If an agent has shell access to raw files on disk, enforce separation with a dedicated OS user or fail-closed PreToolUse hooks.
5. **Endpoint compromise:** If the local host itself is compromised, local data and vaults are exposed regardless of AI routing.
