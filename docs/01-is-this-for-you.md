# 01 — Is This for You? (Decision Tree & Honest Trade-Offs)

Privacy with AI is not one problem. People often ask *"how do I make my AI private?"* when they actually mean one of **three completely different goals**:

1. **Strong confidentiality (no frontier cloud labs see my data)** — even if I give up some model intelligence or pay more.
2. **Anonymity (do not link prompts to my identity or billing account)** — I care less about the content itself.
3. **Data minimization with frontier models** — I still want frontier-level reasoning on my work, but I want to stop leaking my private life, raw chat dumps, secrets, and structured PII to cloud APIs.

`ai-privacy-kit` solves **#3**. It is **not** a magic privacy shield, and it is **not** the right tool for everyone.

---

## The Decision Tree

```mermaid
flowchart TD
    S["Start: You want better AI privacy"] --> Q1

    Q1{"Q1: Do you still need top<br/>frontier-model quality?<br/>(Claude / GPT / Gemini)"}
    Q1 -- "No: I can accept slightly lower quality<br/>(or higher per-loop cost) for stronger privacy" --> P1["Path 1: Strictly Private Models"]
    Q1 -- "Yes: Frontier quality is a hard requirement" --> Q2

    P1 --> P1a["1A. 100% Local Open Models<br/>(Best privacy; hardware-limited)"]
    P1 --> P1b["1B. Hardware-Attested TEEs<br/>(Tinfoil, Privatemode, RedPill)<br/>Cryptographic enclave check"]
    P1 --> P1c["1C. Policy-Backed Private APIs<br/>(Venice Private, Vertex/Bedrock EU)<br/>Contractual/policy promise only"]

    Q2{"Q2: Is ANONYMITY your main goal?<br/>(Unlink your identity, not hide content)"}
    Q2 -- "Yes" --> P2["Path 2: Anonymized / Decoupled Proxies<br/>(e.g., Venice Anonymized, prepaid proxies, OHTTP)<br/>WARNING: Content itself still leaks identity!"]
    Q2 -- "No: I want frontier models AND<br/>minimum personal/raw data exposed" --> P3["Path 3: Data Minimization Gateway<br/>(ai-privacy-kit)"]
```

---

## Path 1: You Can Trade Frontier Performance for Stronger Privacy

If your use case does not require top frontier models — or if your data is strictly confidential (medical, legal, regulated client records) — skip frontier cloud APIs completely.

### 1A. 100% Local Open-Weight Models
- **How it works:** Models run completely on your own laptop, desktop GPU, or home server via `llama.cpp`, Ollama, MLX, or vLLM.
- **Pros:** Zero network exposure, zero per-token API bills, full control.
- **Cons:** Hardware-bound context/speed and still noticeably weaker than top frontier models on complex multi-step agent planning and nuanced synthesis.

### 1B. Hardware-Attested Confidential Compute / TEE Inference (e.g., Tinfoil, Privatemode, RedPill)
- **How it works:** The model runs inside a hardware-encrypted GPU/CPU enclave (such as NVIDIA Confidential Computing / AMD SEV-SNP). A local proxy verifies the cryptographic attestation document and encrypts the full request (including tool calls) straight into enclave memory.
- **Why this matters:** Unlike "we promise we don't log your prompts," verified TEEs give a real technical guarantee that the host operator cannot inspect your request in plaintext.
- **Real-world caveats from testing:**
  - **Quality gap:** Open models available inside attested enclaves still trail frontier models on hard reasoning tasks.
  - **Agentic loop cost explosion:** List prices per million tokens look reasonable, *until* a coding or research agent reads files and loops 15–30 turns, re-sending the entire conversation context every turn. In a real trial using an attested enclave proxy (`Tinfoil` + an open flagship model inside an agent loop), **one single demanding query burned ~$75 in credits and still produced a weaker answer than a frontier model**.
  - **Practical rule:** Always benchmark an enclave model on **fake data** first and put a hard spend limit on the API key before building agent infrastructure around it.

### 1C. Policy-Backed Private Inference (e.g., Venice "Private", Enterprise Zero-Data-Retention APIs)
- **How it works:** Services such as Venice AI ("Private" open-model tier) or enterprise cloud endpoints (Google Vertex EU, AWS Bedrock EU with ZDR agreements) promise not to log or train on requests.
- **Important distinction:** Without verified local attestation into a TEE, this is a **policy and legal promise**, not a technical guarantee.
- **Agent caveat:** Some end-to-end encrypted (E2EE) consumer chat modes disable tool calling or leave tool/assistant turns unencrypted, which breaks automated agent workflows.

---

## Path 2: You Want Frontier Models, and Your Main Goal Is Anonymity

Suppose you do not mind a frontier lab processing the *topic* of your prompt — you just do not want your prompts tied to your real name, credit card, IP address, or persistent account profile.

- **What helps here:** Anonymized or decoupled API proxies (for example, Venice "Anonymized" routing, prepaid/crypto-funded API proxies, or unlinkable transport concepts like Oblivious HTTP + blind-signed / ecash tokens).
- **Critical warning (why this fails for personal/work agents):**
  Removing your credit card and IP address does **not** make personal or work data anonymous. Raw emails, Slack threads, and chats are packed with identifying traces:
  - Full names of your colleagues, clients, and family
  - Company domains, project codenames, and URLs
  - Exact timestamps, time zones, and meeting schedules
  - Your personal writing style (stylometry) and unique topic combinations
  
  If you feed raw personal/work history through an "anonymous" proxy, the prompt payload itself still identifies you.

---

## Path 3: Frontier Models + Data Minimization (`ai-privacy-kit`)

This is the exact gap `ai-privacy-kit` targets:

> *"I want frontier models to help plan my work, draft replies, track tasks, and synthesize complex projects — **without** handing them my private family chats, personal banking/health emails, raw bulk message dumps, IBANs, national IDs, phone numbers, API keys, and magic login links."*

### What `ai-privacy-kit` IS
- A **layered local bouncer and minimizer** sitting between your raw personal/work inbox and your frontier agents.
- **Hard deterministic privacy for known private spaces:** Private chats are dropped by stable ID before any AI touches them.
- **Local screening for the messy gray area:** A strong local model reads unlisted DMs and mixed email locally, discards personal life completely, and compresses raw work threads into compact structured facts.
- **Deterministic structured PII & secret redaction:** Checksum-validated code strips IBANs, national IDs, payment cards, phones, secrets, OTPs, and auth URLs before anything leaves your hardware.
- **A separate small LoRA track** for fast, repetitive local yes/no inbox triage.

### What `ai-privacy-kit` IS NOT
- **Not zero-knowledge:** Minimized work summaries, project names, and work contact names still go to your frontier model.
- **Not instant yet:** Local 30B inference takes ~1.5–2 minutes for a scoped query and ~5–6 minutes for a chunked nightly digest on consumer Apple Silicon.
- **Not an OS sandbox by itself:** If your frontier agent has unrestricted shell access on the same machine, you still need OS isolation or tool hooks to stop it from reading raw inbox stores directly.

### What It Intends to Become Over Time

Think of this architecture as a **sliding privacy dial**:
- **Today:** Deterministic code hard-drops configured private chats and scrubs validated structured PII/secrets; a local 30B reader screens gray-area personal mail and unlisted DMs on-device (observing **0 personal leaks** in our 6-day Mode A and `medium-28k` Mode B benchmarks, though model-based screening is probabilistic rather than a mathematical guarantee); and a local 12B LoRA gate handles narrow yes/no triage locally.
- **Over time:** As open-weight models, local rerankers, fast System-1 decision models, and local pseudonymization airlocks get faster and smarter, you move **more** work to the local layers — shrinking **both latency and exposed data** without rewriting your entire agent stack.
