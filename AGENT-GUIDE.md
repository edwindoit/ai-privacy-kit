# Agent Guide: Assessing Whether `ai-privacy-kit` Fits a User

Use this guide when a user points you at this repository and asks *"Would this work for me?"* or *"How would I adopt this in my setup?"*

Your job is to give an **honest, practical recommendation** — including telling the user **not** to use this kit when a simpler or stricter option fits better.

---

## Step 1: Ask Up to 5 Focused Questions

Before recommending an architecture, ask the user what you cannot already see in their environment:

1. **Primary privacy goal:**
   - Do you require **zero cloud egress** (100% local open models only)?
   - Do you mainly want **anonymity** (hiding who you are, not minimizing the content)?
   - Or do you want **frontier-model quality** while **minimizing and sandboxing** what leaves your machine (via **Masked Mirror + Sandbox**, Safe Tools MCP, and local Airlock masking)?
2. **Data sources:** Which local repositories, Markdown/PDF vaults, `.csv`/`.json`/`.xlsx` spreadsheets, or tools do your AI agents touch today?
3. **Hardware & OS:** What machine do you run on (macOS vs Linux, RAM/unified memory, GPU VRAM, laptop vs always-on home server)?
4. **Local model availability:** Do you already run a local OpenAI-compatible model (`llama-server`, Ollama, MLX, or LM Studio) or want to start with zero-GPU deterministic masking + sandboxing first?
5. **Sensitive data boundary:** Are minimized/pseudonymized files or scrubbed table schemas acceptable to send to a frontier provider after review, or are even those strictly off-limits?

---

## Step 2: Apply the Decision Tree Honestly

Consult [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md) and route cleanly:

| User Profile | Honest Recommendation | Why |
|---|---|---|
| Even pseudonymized briefs or scrubbed schemas are strictly off-limits (regulated data, strict NDA, sensitive medical/legal records) | **Keep everything on Tier 1 Local Engine (`default_engine=local_only` / `preset=local`)** — do not send briefs to frontier cloud APIs. (Or opt into a verified E2EE TEE proxy such as Tinfoil or Maple when local hardware is insufficient.) | `ai-privacy-kit` Tier 3A Airlock minimizes and pseudonymizes exposure; only Tier 1 Local Engine guarantees 0 cloud bytes. |
| Wants **frontier coding & multi-file agent exploration** over a real repo or vault without exposing raw secrets, PII, or `$HOME` | **Strong fit for Full 3-Wall Masked Mirror + Sandbox (`privacy-kit mirror onboard` + `privacy-kit mcp`).** | One-command `mirror onboard <path>`, Wall 1 Hard Safety Floor + `sensitivity: strict` exclusion, Wall 2 Airlock & leak guards, Wall 3 offline macOS Seatbelt sandbox (`allow_network=False`), and explicit `privacy-kit proposals` review before real files change. |
| Wants **spreadsheet / ledger analysis** without uploading rows | **Strong fit for Tier 0 `schema-exec` (`privacy-kit schema-exec` / MCP table tool).** | Supports `.csv`, `.json`, and `.xlsx` with 0 real rows outbound, 3 synthetic sample rows, and restricted read-only local SQLite execution. |
| Wants **local hybrid note search** with explicit departure review before sending | **Strong fit for `privacy-kit vault-index` + `vault-search` + `core/vault_gate.py`.** | Local FTS5 + `[[wikilink]]` graph + optional local embeddings/reranker + RAM-only Departure Manifest gate (`send` / `strip` / `local` / `cancel`). |
| Only wants to stop accidental secret/IBAN/card/ID leaks in prompts | **Adopt `gateway/redactor.py` or `privacy-kit airlock` + `restore` standalone** (no local LLM needed). | Zero GPU, <5 ms latency, immediate risk reduction. |

---

## Step 3: Check Hardware Fit (Swappable Local Engine)

| Local Hardware | Local LLM (Strict Notes / Reconciler / Local-Only Mode) | Masked Mirror, Airlock, Redactor & `schema-exec` | Practical Advice |
|---|---|---|---|
| **16 GB RAM (no discrete GPU)** | Tight for 30B readers; works with smaller quantized models or verified E2EE TEE | **Full speed, 0 GPU needed** (pure Python 3.11+ stdlib) | Start immediately with **Masked Mirror + Sandbox**, **Safe Tools MCP (`privacy-kit mcp`)**, **Tier 0 `schema-exec`**, and **`privacy-kit airlock` + `restore`**. |
| **32 GB Apple Silicon / 24 GB GPU** | Good fit for modern quantized local models (12B–30B) | Full speed | Benchmark candidate local checkpoints with `privacy-kit bench --pipelines local_llm` before promoting them for local-only workflows. |
| **48–64 GB Apple Silicon / 2x24 GB GPU** | **Great fit** for 30B+ local models + local embedder/reranker | Full speed | Full 3-Wall Sandbox + local-only `STRICT` file handling + local reconciler review run smoothly on one machine. |

---

## Step 4: Concrete Adoption Path (If It Fits)

Recommend starting in four small, reversible stages (see **[llms-install.md](llms-install.md)** for the full agent install rules):

1. **Install and verify locally (2 min):** Install `ai-privacy-kit` via `pipx` or `uv`, run `privacy-kit init --yes`, then run `privacy-kit doctor && privacy-kit selftest` to verify Wall 2 canary leak guards and Wall 3 OS sandbox probes with 0 external calls.
2. **Start the loopback background service (optional):** Preview with `privacy-kit service install --dry-run`, then install with `privacy-kit service install` (`127.0.0.1:8787`, `0600` files, zero `sudo`) to access `/setup` and `/dashboard`.
3. **Onboard one folder into a Masked Mirror:** Run `privacy-kit mirror onboard <dir>`, register `privacy-kit mcp` (in T3 Code via `t3_mcp_server_update`; never hand-edit dotfiles), and review staged edits locally via `privacy-kit proposals`.
4. **Add a swappable Local Engine as needed:** Start `llama-server`, Ollama, MLX, or LM Studio on `127.0.0.1` and benchmark it with `privacy-kit bench --pipelines local_llm --live-base-url http://127.0.0.1:8080/v1 --live-model <model>`.

---

## Guardrails to Remind the User About

- **Prompt rules do not isolate disk access:** Full protection requires OS-enforced isolation (**Masked Mirror + Sandbox** + `privacy-kit mcp`), not asking a full-disk cloud agent to "ignore private files."
- **Never fall back silently:** Local-only modes force `fallback="none"` and fail closed when local hardware or a configured local TEE proxy is unreachable instead of silently escalating raw data to cloud.
- **Never share restore maps:** `pseudonym_map.json` / `pseudonym_map.enc` and `--vault-out` files hold the mapping back to original values (`0600`, `O_NOFOLLOW`, optional AES-256-GCM via OS Keychain).
