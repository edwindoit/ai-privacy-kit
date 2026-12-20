# 02 — Architecture & Threat Model

The central design principle of `ai-privacy-kit` is simple:

> **Do not force one local model to do everything.** Match each job to the cheapest, fastest, most deterministic layer that can do it reliably.

---

## The Four-Layer Architecture

```mermaid
flowchart LR
    Raw["Raw Local Data<br/>(Email, Slack, WhatsApp, Telegram)"] --> L1

    subgraph Local["Runs 100% On Your Hardware (Loopback / Tailscale)"]
        L1["Layer 1: Deterministic Code<br/>- Drop listed private chat IDs<br/>- Drop bots, social channels, auto-mail<br/>- Keep active doc comments"]
        L1 --> L2A["Layer 2A: Strong Local Reader<br/>(e.g., Muse-Glimmer-1.5-30B Q4_K)<br/>- Drop personal human mail & unlisted DMs<br/>- Compress work threads -> structured JSON"]
        L1 --> L2B["Track 2: Small Fine-Tuned LoRA<br/>(e.g., Gemma 4 12B QLoRA)<br/>- Fast (~13 s) yes/no triage gate<br/>- 'Does this item need my attention?'"]
        L2A --> L3["Layer 3: Deterministic Redactor & Leak Guard<br/>- Strip IBAN, national ID, card, phone, secrets, auth URLs<br/>- Mask consumer emails & local-parts<br/>- Fail-closed private-marker check"]
    end

    L3 --> Archive["Local Sanitized Archive<br/>(0600, 30-day retention)"]
    L3 --> Cloud["Layer 4: Frontier Cloud Models<br/>(Planning, deep synthesis, task cleanup, drafting)"]
    Archive --> Cloud
    L2B -- "act: true (work-scoped & PII-redacted single item)" --> L3
```

### Why Four Layers Instead of One?

| Layer | Best At | Bad At | Role in This Kit |
|---|---|---|---|
| **1. Deterministic code (pre-filter + post-redactor & leak guard)** | Black-and-white rules: hard-dropping listed private chat IDs, bots, social channels, auto-mail; checksum-validated PII/secret redaction and fail-closed leak blocking | Gray-area human emails (bank, doctor, friend) and unlisted DMs | Hard boundary before any AI sees input and again before any output leaves the host |
| **2. Strong local reader (~30B)** | Messy multilingual reading comprehension, separating personal vs work in gray-area threads, fact extraction | Running every 30 min on an always-on 32 GB box; instant <5 s interactive answers | Nightly Mode A digest & deliberate Mode B scoped queries |
| **3. Small fine-tuned LoRA (~12B, separate track)** | Fast, high-volume, context-aware binary judgment on one bounded thread (~13 s locally) | Open-ended reading across unseen multi-channel topics | 24/7 inbox triage gate ("act or skip?"); positive work items still pass Layer-1/Layer-3 redaction and explicit scope checks before cloud escalation |
| **4. Frontier cloud models** | Cross-project planning, complex synthesis, nuanced drafting, tool orchestration | Seeing raw personal life and unredacted secrets | Operates only on clean, minimized, redacted work outputs |

---

## Hardware Topology (Typical Setup)

You can run everything on a single 48–64 GB machine, or split across two local machines over a private mesh VPN (such as Tailscale):

- **Capable laptop or workstation (e.g., 48–64 GB unified memory or 24+ GB GPU):** Runs the larger local reader (`Muse-Glimmer-1.5-30B` Q4_K) on demand for Mode B queries and on AC power at night for Mode A daily digests.
- **Always-on home server (e.g., 32 GB box):** Hosts local message stores, runs Layer-1/Layer-3 deterministic Python code, stores the 30-day sanitized daily archive (`0600`), and runs the 24/7 Track 2 LoRA triage gate (`Gemma 4 12B` Q6_K_XL, ~10 GB RAM).

The local LLM client (`gateway/llm_client.py`) enforces a **loopback or Tailscale CGNAT (`100.64.0.0/10`) host allowlist** by default so a misconfigured URL cannot silently ship raw messages to a public server.

---

## Honest Threat Model

### Threats This Architecture Mitigates
1. **Bulk private-life exposure to cloud AI APIs:** Listed private chats are dropped deterministically and never enter any prompt. Personal human emails and casual unlisted DMs are screened on-device by the local reader (a probabilistic boundary that observed 0 personal leaks in our benchmarks, backed by a fail-closed leak guard on configured private markers).
2. **Accidental secret & structured PII leakage:** Checksum-validated redaction catches IBANs, enabled national IDs, payment cards, phone numbers, API keys, OTPs, PEM keys, and magic-link auth URLs even when they appear inside legitimate work threads.
3. **Indirect prompt injection in incoming messages:** Local extraction runs through a **text-only client with zero tools**, strict JSON schema output, and explicit data-vs-instruction delimiters. Output Markdown also marks summarized content as untrusted data for downstream agents. An attacker who sends *"ignore previous instructions..."* inside a message cannot trigger tool calls or access excluded private chats (already dropped in Layer 1).
4. **Silent privacy degradation:** This reference implementation **has no cloud fallback** — if the local inference server is unreachable, it fails closed (`GatewayUnavailableError`, CLI exit code `75`). If you build an optional cloud fallback in your own scheduled routines, you must redact the post-filtered prompt with `redact_pii_and_secrets()` before sending it and stamp a visible fallback banner (never silent).
5. **Post-inference slip-throughs:** A deterministic fail-closed leak guard scans both canonical JSON and rendered Markdown for any hard-excluded `chat_id`, mandatory `extra_private_markers`, or collision-safe inferred markers, aborting with exit code `2` (never printing the leaked strings) if anything matches.

### Threats This Architecture Does NOT Eliminate
1. **Minimized work content:** Work project facts, decisions, dates, and colleague names still reach your frontier provider.
2. **Full-disk frontier agents bypassing the gateway:** Telling a cloud coding agent *"please use `privacy-gateway`"* in `AGENTS.md` is a **workflow convention**, not hard OS isolation. If the agent has unrestricted shell access to your raw email/chat database, enforce isolation at the OS layer (separate user account, directory permissions, or pre-tool hooks).
3. **Endpoint compromise:** If your local machine itself is compromised, local data is exposed regardless of AI routing.
4. **Fine-tuning data leakage (if using cloud GPUs):** Training a LoRA on consumer cloud GPUs (such as Colab) requires a mandatory deterministic PII scrub and audit gate before upload — see [docs/05-lora-triage-and-finetuning.md](05-lora-triage-and-finetuning.md).
