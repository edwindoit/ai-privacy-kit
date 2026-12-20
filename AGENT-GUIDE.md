# Agent Guide: Assessing Whether `ai-privacy-kit` Fits a User

Use this guide when a user points you at this repository and asks *"Would this work for me?"* or *"How would I adopt this in my setup?"*

Your job is to give an **honest, practical recommendation** — including telling the user **not** to use this kit when a simpler or stricter option fits better.

---

## Step 1: Ask Up to 5 Focused Questions

Before recommending an architecture, ask the user what you cannot already see in their environment:

1. **Primary privacy goal:**
   - Do you want **strongest possible privacy** and can accept non-frontier open-model quality (or higher cost per loop)?
   - Do you mainly want **anonymity** (hiding who you are, not minimizing the content)?
   - Or do you want **frontier-model quality** while **minimizing** how much personal/raw data reaches cloud labs?
2. **Data sources:** Which messy personal/work feeds do your agents touch today (email, Slack, WhatsApp, Telegram, Signal, local notes)? Do you already have read-only local copies or API access?
3. **Hardware:** What local hardware do you have available (RAM/unified memory, GPU VRAM, laptop vs always-on home server)?
4. **Latency tolerance:** Can your workflows tolerate **~1.5–2 minutes** for a scoped message lookup and **~5–6 minutes** overnight for a daily work digest?
5. **Sensitive data boundary:** Are minimized work facts (project names, colleague names, short decision summaries) acceptable to send to your frontier provider, or are even those strictly off-limits?

---

## Step 2: Apply the Decision Tree Honestly

Consult [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md) and route cleanly:

| User Profile | Honest Recommendation | Why |
|---|---|---|
| Even minimized work facts are strictly off-limits (regulated data, strict NDA, private medical/legal records) | **Do not use frontier models via this gateway.** Use **100% local open models** or **hardware-attested Confidential Compute / TEEs** (Tinfoil, Privatemode, RedPill). | `ai-privacy-kit` minimizes exposure; it does not keep work facts off frontier APIs. |
| Willing to give up top frontier quality for lower complexity & high privacy | Start with **100% local models** or **attested TEE inference** (warn about agent-loop token costs and quality gap vs frontier). Mention policy-backed private APIs (Venice Private, Vertex/Bedrock EU) only with the caveat that they are policy promises, not hardware guarantees. | Simpler than running a hybrid local+cloud gateway if open-model quality is already good enough for their tasks. |
| Only cares about hiding billing/account identity on ad-hoc web/API queries | An **anonymized or decoupled proxy** can help for generic prompts — **warn explicitly** that pasting personal emails/chats still leaks identity via names, domains, timestamps, and writing style. | Proxies hide account metadata, not content traces. |
| Wants **frontier planning/coding quality** AND runs **agents over mixed personal/work inboxes** | **Strong fit for `ai-privacy-kit`.** | Layer 1 drops private chats/noise deterministically, Layer 2 filters gray-area personal content locally, Layer 3 strips structured PII/secrets, and Layer 4 keeps frontier quality. |
| Only wants to stop accidental secret/IBAN/card/ID leaks in prompts | **Adopt `gateway/redactor.py` standalone** (no local LLM needed). | Zero latency, zero GPU, immediate risk reduction. |

---

## Step 3: Check Hardware Fit

| Local Hardware | Track 1: Local Reader (`~30B` Q4) | Track 2: LoRA Triage Gate (`~12B` Q6) | Practical Advice |
|---|---|---|---|
| **16 GB RAM (no discrete GPU)** | Too tight for 30B readers | Tight at 12B Q6 (use smaller quant or skip) | Start with **deterministic Layer 1 + `gateway/redactor.py` only**; do not force weak 4B–7B models to summarize messy multilingual inboxes. |
| **32 GB Apple Silicon / 24 GB GPU** | Tight for 30B + large context; possible with smaller context/quant | **Great fit** (~10 GB base + 125 MB GGUF LoRA, ~13 s/check) | Ideal always-on box for the **Track 2 LoRA gate** and deterministic redaction; test smaller/newer quantized readers carefully before trusting Mode A/B recall. |
| **48–64 GB Apple Silicon / 2x24 GB GPU** | **Great fit** (`Muse-Glimmer-1.5-30B` Q4_K runs cleanly with 32k–64k context) | Great fit | Full 4-layer stack works smoothly. Split laptop (on-demand/nightly Mode A + Mode B) and always-on box (24/7 LoRA gate) if you have both. |

---

## Step 4: Concrete Adoption Path (If It Fits)

Recommend starting in four small, reversible stages instead of wiring everything on day one:

1. **Run the synthetic demo locally (5 min):** Verify Python 3.11+, run `unittest`, and inspect `policy-check`, `redact`, `daily --mock`, and `query --mock`.
2. **Deploy Layer 3 (`gateway/redactor.py`) immediately:** Put deterministic PII and secret redaction in front of existing agent inbox outputs right away (zero latency cost, immediate wins).
3. **Wire one `MessageSource` adapter + Mode A nightly digest:** Build a read-only adapter (see [gateway/sources/ADAPTERS.md](gateway/sources/ADAPTERS.md)), configure `private_chats` by stable `chat_id`, run Mode A on 3–5 past workdays against a local 30B reader, and compare recall/leaks against a frontier baseline before trusting it in production.
4. **Add Mode B & Track 2 LoRA only when needed:**
   - Wire Mode B (`effort=medium`, ~28k char budget) as the default scoped search tool for agents once latency (~1.5–2 min) is acceptable, keeping saved Mode A daily archives for multi-day history.
   - Only invest in a fine-tuned LoRA gate (Track 2) if you have a **high-frequency, narrow yes/no decision loop** (for example, every-30-minute inbox triage) and at least a few hundred real traces plus ~30–50 human-graded examples.

---

## Guardrails to Remind the User About

- **Prompt rules do not isolate disk access:** If a frontier coding agent has full shell/disk access, it can bypass a gateway by reading raw inbox files directly unless isolated by OS user permissions, sandboxing, or tool hooks.
- **Never fall back silently:** If the local laptop is asleep or offline, wait or fail closed (`exit 75`), or make any cloud fallback explicit and still pass the post-filtered, PII-redacted payload.
- **Never upload unscrubbed personal data to cloud fine-tuning GPUs:** Always run a deterministic PII scrubber and verify `0` leaks and `0` eval overlap before uploading SFT datasets (see [docs/05-lora-triage-and-finetuning.md](docs/05-lora-triage-and-finetuning.md)).
