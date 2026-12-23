# Agent Guide: Assessing Whether `ai-privacy-kit` Fits a User

Use this guide when a user points you at this repository and asks *"Would this work for me?"* or *"How would I adopt this in my setup?"*

Your job is to give an **honest, practical recommendation** — including telling the user **not** to use this kit when a simpler or stricter option fits better.

---

## Step 1: Ask Up to 5 Focused Questions

Before recommending an architecture, ask the user what you cannot already see in their environment:

1. **Primary privacy goal:**
   - Do you require **zero cloud egress** (100% local open models only)?
   - Do you mainly want **anonymity** (hiding who you are, not minimizing the content)?
   - Or do you want **frontier-model quality** while **minimizing and reviewing** what leaves your machine (via Private Connector, Private Ops, and Vault Airlock)?
2. **Data sources:** Which local feeds or files do your agents touch today (email, Slack, WhatsApp, Telegram, local Markdown/PDF vaults, `.csv`/`.json`/`.xlsx` spreadsheets)?
3. **Hardware:** What local hardware do you have available (RAM/unified memory, GPU VRAM, laptop vs always-on home server)?
4. **Latency tolerance:** Can your workflows tolerate **~20–60 seconds** for local scoped lookups/vault staging and **~5–6 minutes** overnight for a daily work digest?
5. **Sensitive data boundary:** Are minimized/pseudonymized briefs or scrubbed table schemas acceptable to send to a frontier provider after review, or are even those strictly off-limits?

---

## Step 2: Apply the Decision Tree Honestly

Consult [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md) and route cleanly:

| User Profile | Honest Recommendation | Why |
|---|---|---|
| Even pseudonymized briefs or scrubbed schemas are strictly off-limits (regulated data, strict NDA, sensitive medical/legal records) | **Keep everything on Tier 1 Local Engine (`preset=local`)** — do not send briefs to frontier cloud APIs. (Or evaluate dedicated hardware-attested Confidential Compute enclaves if local hardware is insufficient, with a hard spend cap.) | `ai-privacy-kit` Tier 3A Airlock minimizes and pseudonymizes exposure; only Tier 1 Local Engine guarantees 0 cloud bytes. |
| Wants **spreadsheet / ledger analysis** without uploading rows | **Strong fit for Vault Airlock Tier 0 (`schema-exec`).** | Supports `.csv`, `.json`, and `.xlsx` with 0 real rows outbound, 3 synthetic sample rows, and local read-only SQLite execution. |
| Wants **frontier reasoning over a local Markdown/PDF knowledge vault** with explicit human review before sending | **Strong fit for Vault Airlock (`core/vault_index.py` + `core/vault_gate.py`).** | 4-tier local traversal + local distiller + RAM-only Departure Manifest gate (`send` / `strip` / `local` / `cancel`). |
| Wants **frontier coding & multi-file agent exploration** over a real repo or vault without exposing raw secrets, PII, or `$HOME` | **Strong fit for Masked Sandbox Mirrors (`core/masked_mirror.py` + `core/sandbox_agent.py`).** | One-command `mirror onboard <path>`, OS-enforced macOS Seatbelt isolation (`allow_network=False`), multi-turn `mirror ask`, and explicit `mirror diff` -> `mirror apply` review before real files change. |
| Wants **frontier planning/coding quality** AND runs **agents over mixed personal/work inboxes** | **Strong fit for Private Connector + Private Ops.** | Layer 1 drops private chats/noise deterministically, Layer 2 filters gray-area personal content on the Local Engine, Layer 3 hard-redacts secrets/PII, and optional Airlock pseudonymizes identifiers with local `restore`. |
| Only wants to stop accidental secret/IBAN/card/ID leaks in prompts | **Adopt `gateway/redactor.py` or `gateway.v2_cli airlock` standalone** (no local LLM needed). | Zero GPU, <5 ms latency, immediate risk reduction. |

---

## Step 3: Check Hardware Fit (Swappable Local Engine)

| Local Hardware | Local LLM (Private Ops / Connector / Distiller) | Embedder + Reranker / LoRA Gate | Practical Advice |
|---|---|---|---|
| **16 GB RAM (no discrete GPU)** | Too tight for 30B readers | FTS5 + `[[wikilink]]` graph works at 0 RAM overhead; small embedders work cleanly | Start with **Tier 0 `schema-exec`**, **Layer 1 + `gateway/redactor.py`**, **Airlock + `restore`**, and **FTS5 vault search**; avoid forcing weak 4B–7B models to summarize messy multilingual inboxes. |
| **32 GB Apple Silicon / 24 GB GPU** | Tight for 30B + large context; works well with smaller/newer quantized models | **Great fit** for local embedder + reranker + Track 2 12B LoRA gate (~13 s/check) | Benchmark candidate local checkpoints with `python3 -m gateway.privacy_bench --pipelines local_llm` before trusting Mode A/B recall. |
| **48–64 GB Apple Silicon / 2x24 GB GPU** | **Great fit** (fast 35B-A3B MoE ~21 s for Mode B + 30B Q4 reader for Mode A) | Great fit | Full 3-product stack + 4-tier Vault Airlock runs smoothly on one machine. |

---

## Step 4: Concrete Adoption Path (If It Fits)

Recommend starting in four small, reversible stages:

1. **Run the offline quickstart (5 min):** Verify Python 3.11+, run `unittest`, and try `v2_cli route`, `airlock` + `restore`, `schema-exec`, `vault-index` + `vault-search`, and `bench --mock --pipelines all`.
2. **Deploy permanent redaction + Tier 0 `schema-exec` immediately:** Use `gateway/redactor.py` in front of agent outputs and `schema-exec` for `.csv`/`.json`/`.xlsx` files (zero GPU required, immediate risk reduction).
3. **Stand up your swappable Local Engine:** Start `llama-server` (or Ollama/MLX) on loopback (`127.0.0.1`), benchmark it with `python3 -m gateway.privacy_bench --pipelines local_llm --live-base-url http://127.0.0.1:8080/v1 --live-model <model>`, and wire Mode A nightly digests (`Private Ops`) + Vault indexing (`Vault Airlock`).
4. **Add Mode B (`Private Connector`), Airlock proxy (`serve`), and Track 2 LoRA only as needed:** Keep your frozen benchmark suite intact so upgrading to newer local models stays objective.

---

## Guardrails to Remind the User About

- **Prompt rules do not isolate disk access:** If a frontier coding agent has full shell/disk access, it can bypass any gateway by reading raw files directly unless isolated by OS user permissions, sandboxing, or fail-closed `PreToolUse` hooks.
- **Never fall back silently:** Local-only modes force `fallback="none"` (`exit 75` when local hardware is unreachable) instead of silently escalating raw data to cloud.
- **Never upload unscrubbed personal data to cloud fine-tuning GPUs:** Always run a deterministic PII scrubber and verify `0` leaks and `0` eval overlap before uploading SFT datasets (see [docs/05-lora-triage-and-finetuning.md](docs/05-lora-triage-and-finetuning.md)).
