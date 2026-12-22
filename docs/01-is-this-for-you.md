# 01 — Is This for You? (Decision Tree & Honest Trade-Offs)

Privacy with AI is not one problem. People often ask *"how do I make my AI private?"* when they actually mean one of **three completely different goals**:

1. **Strong confidentiality (no frontier cloud labs see my data)** — even if I give up some model intelligence or pay more.
2. **Anonymity (do not link prompts to my identity or billing account)** — I care less about the content itself.
3. **Data minimization with frontier models** — I still want frontier-level reasoning on my work and knowledge vault, but I want to stop leaking my private life, raw chat dumps, secrets, raw spreadsheets, and structured PII to cloud APIs.

`ai-privacy-kit` solves **#1 (for local-first workflows) and #3 (for frontier-assisted workflows)** through **one swappable Local Engine + three focused privacy tools**: **Private Connector**, **Private Ops**, and **Vault Airlock**. It is **not** a magic privacy shield, and it is **not** the right tool for everyone.

---

## The Decision Tree

```mermaid
flowchart TD
    S["Start: You want better AI privacy"] --> Q1

    Q1{"Q1: Do you still need top<br/>frontier-model quality?<br/>(Claude / GPT / Gemini)"}
    Q1 -- "No: I can accept local-model quality<br/>(or higher per-loop cost) for stronger privacy" --> P1["Path 1: Strictly Private Models"]
    Q1 -- "Yes: Frontier quality is a hard requirement" --> Q2

    P1 --> P1a["1A. 100% Local Open Models<br/>(Tier 1 Local Engine in ai-privacy-kit;<br/>zero cloud egress, hardware-limited)"]
    P1 --> P1b["1B. Hardware-Attested Confidential Compute<br/>(GPU/CPU enclave inference;<br/>cryptographic check, higher multi-turn cost)"]
    P1 --> P1c["1C. Policy-Backed Private APIs<br/>(Enterprise EU / ZDR endpoints;<br/>contractual policy promise only)"]

    Q2{"Q2: Is ANONYMITY your main goal?<br/>(Unlink your identity, not hide content)"}
    Q2 -- "Yes" --> P2["Path 2: Anonymized / Decoupled Proxies<br/>(Prepaid proxies, OHTTP)<br/>WARNING: Content itself still leaks identity!"]
    Q2 -- "No: I want frontier models AND<br/>minimum personal/raw data exposed" --> P3["Path 3: Local Engine + 3 Privacy Tools<br/>(ai-privacy-kit: Private Connector,<br/>Private Ops, Vault Airlock)"]
```

---

## Path 1: You Can Trade Frontier Performance for Stronger Privacy

If your use case does not require top frontier models — or if your data is strictly confidential (medical, legal, regulated client records) — skip frontier cloud APIs completely.

### 1A. 100% Local Open-Weight Models (Built Into `ai-privacy-kit` Tier 1)
- **How it works:** Models run completely on your own laptop, desktop GPU, or home server via `llama.cpp`, Ollama, MLX, or vLLM.
- **Pros:** Zero network exposure, zero per-token API bills, full control — and with `ai-privacy-kit`, you can run **Private Ops** nightly digests, **Private Connector** local lookups, and **Vault Airlock** `local` Q&A with `0` bytes leaving your hardware.
- **Cons:** Hardware-bound context/speed and still weaker than top frontier models on complex multi-step planning and nuanced synthesis (though newer local releases keep narrowing this gap — measure each release with `gateway.privacy_bench --pipelines local_llm`).

### 1B. Hardware-Attested Confidential Compute / Enclave Inference
- **How it works:** An open-weight model runs inside a hardware-encrypted GPU/CPU enclave (such as NVIDIA Confidential Computing / AMD SEV-SNP). A local proxy verifies the cryptographic attestation document and encrypts the request straight into enclave memory.
- **Why this matters:** Unlike "we promise we don't log your prompts," verified enclaves give a real technical guarantee that the host operator cannot inspect your request in plaintext.
- **Real-world caveats from testing:**
  - **Quality gap:** Open models available inside attested enclaves still trail frontier models on hard reasoning tasks.
  - **Agentic loop cost explosion:** List prices per million tokens look reasonable *until* a coding or research agent reads files and loops 15–30 turns, re-sending the entire conversation context every turn. In a real trial using an attested enclave proxy inside an agent loop, **one demanding query burned ~$75 in credits and still produced a weaker answer than a frontier model**.
  - **Why `ai-privacy-kit` stays focused on Local Engine + Airlock instead:** Keeping the kit focused on a swappable local engine plus deterministic Airlock and zero-row local SQLite gives predictable `$0` local runs and simple, auditable stdlib code without maintaining fragile external enclave integrations.

### 1C. Policy-Backed Private Inference (Enterprise Zero-Data-Retention APIs)
- **How it works:** Enterprise cloud endpoints (such as Google Vertex EU or AWS Bedrock EU with ZDR agreements) promise contractually not to log or train on requests.
- **Important distinction:** Without verified local hardware attestation, this is a **policy and legal promise**, not a technical guarantee.

---

## Path 2: You Want Frontier Models, and Your Main Goal Is Anonymity

Suppose you do not mind a frontier lab processing the *topic* of your prompt — you just do not want your prompts tied to your real name, credit card, IP address, or persistent account profile.

- **What helps here:** Prepaid/decoupled API proxies or unlinkable transport protocols (such as Oblivious HTTP + blind tokens).
- **Critical warning (why this fails for personal/work agents):**
  Removing your credit card and IP address does **not** make personal or work data anonymous. Raw emails, Slack threads, and vault notes are packed with identifying traces:
  - Full names of your colleagues, clients, and family
  - Company domains, project codenames, and URLs
  - Exact timestamps, time zones, and meeting schedules
  - Your personal writing style (stylometry) and unique topic combinations

  If you feed raw personal/work history through an "anonymous" proxy, the prompt payload itself still identifies you.

---

## Path 3: Frontier Models + Data Minimization (`ai-privacy-kit`)

This is the exact gap `ai-privacy-kit` targets:

> *"I want frontier models to help plan my work, synthesize my vault notes, analyze spreadsheets, and draft replies — **without** handing them my private family chats, raw bulk message dumps, raw spreadsheet rows, IBANs, national IDs, phone numbers, API keys, and magic login links."*

### What `ai-privacy-kit` IS
- **One shared, swappable Local Engine** (OpenAI-compatible local LLM + local embedder + local reranker) designed to get stronger automatically as newer open-weight models drop.
- **Private Connector:** Hard deterministic private-chat drops, permanent secret/PII redaction, local Mode B queries, reversible Airlock pseudonymization, and local `restore`.
- **Private Ops:** Local-first nightly digests (`Mode A`), `0600` local archives, fail-closed leak verification, and a fine-tuned local LoRA triage playbook.
- **Vault Airlock:** 4-tier local vault search (FTS5 + `[[wikilink]]` graph → embeddings → cross-encoder reranker → local distiller), an interactive RAM-only **Departure Manifest review gate** (`send` / `strip` / `local` / `cancel`), and built-in **Schema-Only Table Analysis** (`.csv`, `.json`, `.xlsx` — 0 real rows outbound, local read-only SQLite).

### What `ai-privacy-kit` IS NOT
- **Not zero-knowledge on approved cloud turns:** When you approve an Airlock brief or send a minimized work summary to a frontier model, the frontier provider still sees the pseudonymized structure and account/timing metadata. For strictly sensitive multi-attribute profiles, pick **`local`** (0 bytes outbound).
- **Not instant on local 30B models:** Expect `~21 s` on fast local MoEs for interactive lookups and `~5–6 min` overnight for a chunked daily digest on Apple Silicon.
- **Not an OS sandbox by itself:** If your frontier agent has unrestricted shell access on the same machine, pair this kit with OS user isolation or fail-closed `PreToolUse` hooks so it cannot read raw files directly off disk.
