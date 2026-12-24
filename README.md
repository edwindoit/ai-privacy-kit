# ai-privacy-kit

**Privacy Shield for AI agents: your agent does the work, your private details stay on your device.**

Most AI agents send raw email, chats, notes and spreadsheets to a cloud model, then ask it to "ignore private data." That is a request, not protection.

Privacy Shield works on your own device. It gives the agent a masked copy of your files, shows it stand-ins such as `PERSON_1`, and puts the real details back on your device. It needs only **Python 3.11+**, with no other packages.

### The words we use

| Term | What it is | Name in commands and code |
|---|---|---|
| **Privacy Shield** | The whole kit on your device. It masks and leak-checks every prompt that you send through it. | `privacy-gateway-v2 serve`, `airlock` |
| **Masked Mirror** | A copy of your folders with private details replaced. The agent works on this copy. | `mirror onboard`, `mirror sync` |
| **Sandbox** | A locked room around the Masked Mirror. macOS enforces it: no internet, no other files. | `mirror ask`, `sandbox_exec` |
| **Safe Tools** | 12 tools for your AI app, such as web search, tables and calendar. Results are masked first. | `privacy-gateway-v2 mcp` |
| **Review & Apply** | The way back. It puts real details back, shows what changed, and applies the edits to your files. | `proposals`, `mirror diff`, `mirror apply` |

Three more names tell you what gets hidden:
- **Entity Masker** finds people and other private details. Name detection covers 7 languages (English, Dutch, German, French, Spanish, Italian and Portuguese).
- **Always Blocked** covers secret files, keys, IBANs, card numbers and national IDs. No setting turns it off.
- **Private Files** are sensitive notes, such as health, tax and payroll. They stay out of the Masked Mirror unless you allow them (`sensitivity: strict`).

### What you can do with it

- **Use one local model for all private work.** Connect any OpenAI-compatible server: `llama-server`, Ollama, MLX or LM Studio. When a better model comes out, change the address and test it with the built-in synthetic benchmark.
- **Private Connector:** let a cloud agent use your chats and mail. Names, emails and companies become stand-ins, and `restore` puts them back on your device.
- **Private Ops:** run daily digests and inbox sorting on your local model. If a privacy check fails, the run stops. Archives are readable only by you (`0600`).
- **Ask your notes and tables:** search your Markdown and PDF notes on your device, then see exactly what would leave. You choose `send`, `strip`, `local` or `cancel`. For `.csv`, `.json` and `.xlsx` files, 0 real rows leave: the SQL runs on your device.

Two pages work offline. The **[Privacy Shield dashboard](docs/dashboard.html)** shows your settings, tools and what stays hidden. The **[Interactive Architecture Atlas](docs/atlas.html)** shows every module, data flow and known limit. When Privacy Shield runs, open `http://127.0.0.1:8787/setup` for the 7-step setup and `/dashboard` for the live dashboard.

> **Point your AI agent here:** Want to know if this setup fits your workflow and hardware? Hand this repo to Claude, Codex, or Gemini and ask:
> *"Read `README.md` and `AGENT-GUIDE.md` in this repo, ask me a few quick questions about my privacy goals, tools, and hardware, and tell me whether `ai-privacy-kit` fits me or if another option is better."*

---

## How It Works

```mermaid
flowchart TB
    subgraph Device["Privacy Shield, on your device"]
        Files["Your folders"] -- "Entity Masker hides details" --> Mirror
        subgraph Box["Sandbox: no internet, no other files"]
            Mirror["Masked Mirror"]
        end
        Data["Web, tables, calendar, messages"] --> Tools["Safe Tools<br/>mask every result"]
        Check["Final checks<br/>mask + leak-check every prompt"]
        Local["Your local model<br/>(llama-server / Ollama / MLX)"]
        Review["Review & Apply<br/>puts real details back"]
        Mirror -- "edits" --> Review
        Review -- "edits you approve" --> Files
        Private["Private Files"] -. "0 bytes to the cloud by default" .-> Local
    end
    Agent["Cloud AI agent<br/>sees stand-ins only"]
    Agent <--> Mirror
    Agent <--> Tools
    Check -- "masked prompt" --> Agent
```

### Where the Work Runs (presets `local`, `safe-frontier`, `auto`)

| Where | Code | What leaves your device | Protection |
|---|---|---|---|
| **Tables on your device (Tier 0)** | `gateway/core/schema_exec.py` | PII-scrubbed column headers + 3 synthetic dummy rows (**0 real rows**) | Hardened `.csv`/`.json`/`.xlsx` loader (zip-bomb/traversal/XXE defenses), schema leak guard, restricted read-only SQLite `set_authorizer` (zero arbitrary Python) |
| **Local model (Tier 1)** | `gateway/llm_client.py`, `gateway/core/vault_index.py`, `gateway/core/proxy.py` | **0 bytes** (`fallback="none"`, fail closed) | Loopback / Tailscale CGNAT (`100.64.0.0/10`) allowlist, tool-less text inference, `0600` SQLite & archives |
| **Cloud model behind Privacy Shield (Tier 3A)** | `gateway/core/airlock.py`, `gateway/core/vault_gate.py`, `gateway/core/proxy.py` | Masked text with stand-ins (`<<PERSON_<nonce>_1>>`), or a short brief that you approved. Secrets are removed | Always Blocked details removed first (IBAN/BSN/card/secrets), check on medical numbers, one-time approval kept in memory, real details put back while the reply streams, spending limit |

**Honest caveats:**
- **No privacy layer is magic.** Privacy Shield hides direct details such as names and IDs (`0.0%` direct leak on the 12-scenario benchmark). Rare clues in context, or a personal writing style, can still point to someone. Choose **`local`** for unique personal or medical stories.
- **Never share the restore map.** It links stand-ins to real details. It stays in memory by default; CLI `--vault-out` enforces strict `0600` owner-only permissions with symlink refusal (`O_NOFOLLOW`), and opt-in encrypted storage uses AES-256-GCM (`cryptography` optional, fails closed if missing). Optional GLiNER NER (`gliner`) is also lazy-loaded only when explicitly enabled.

---

## Verified 12-Scenario Synthetic Privacy & Utility Benchmark

Reproduce the 5-pipeline scorecard offline in under 2 seconds (`python3 -m gateway.privacy_bench --mock --pipelines all`) across 12 synthetic scenarios in 4 sensitive domains (`health_medical`, `personal_finance_tax`, `hr_legal_conflict`, `business_strategy`, including a 3-turn correlation group):

| Pipeline | Utility (0–10) | Privacy (0–10) | Direct PII Leak | Re-ID Risk | Multi-Turn Link | Det. PII % | Det. Quasi % | Det. Facts % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `direct` (raw cloud baseline) | 10.00 | **0.00** | 10.00 | 10.00 | 10.00 | 100.0% | 100.0% | 100.0% |
| `redact_only` (Layer-3 regex/checksum) | 10.00 | **2.31** | 2.42 | 8.34 | 10.00 | 24.2% | 100.0% | 100.0% |
| **`local_llm` (your local model)** | **10.00\*** | **10.00** | **0.00** | **0.00** | **0.00** | **0.0%** | **0.0%** | **0.0%** |
| **`airlock_typed` (Privacy Shield with typed stand-ins, best for cloud)** | **10.00** | **5.49** | **0.00** | **3.75** | **7.65** | **0.0%** | **52.8%** | **70.8%** |
| `airlock_surrogate` (Privacy Shield with made-up names) | 10.00 | **5.41** | 0.00 | 3.89 | 7.65 | **0.0%** | 54.4% | 72.9% |

*\*In `--mock` mode, `local_llm` scores 10.00 utility as a structural ceiling and **10.00 privacy** (`0.0%` cloud exposure across all 12 scenarios and `0/3` turns exposed on the 3-turn correlation group). In **live mode**, point `--pipelines local_llm` at any loopback/Tailscale local model server to measure real answer utility as newer open-weight models drop!*

**Why `airlock_typed` wins for cloud models:** Both Privacy Shield modes reach `0.0%` deterministic direct PII leak at full `10.00/10` utility, while `airlock_typed` outperforms `airlock_surrogate` on privacy (`5.49` vs `5.41`), re-ID risk (`3.75` vs `3.89`), and deterministic quasi-ID/fact leakage (`52.8%`/`70.8%` vs `54.4%`/`72.9%`) — and unambiguous typed markers never collide with real names while the model works or when Privacy Shield puts real details back.

See full methodology, real-world local model results, and the new-model benchmark upgrade loop in [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md).

---

## 5-Minute Quickstart (No GPU or Accounts Required)

Requires **Python 3.11+** (zero third-party runtime packages; `cryptography` and `gliner` are strictly optional).

```bash
git clone https://github.com/edwindoit/ai-privacy-kit.git
cd ai-privacy-kit

# 1. Run the full test suite (zero warnings, zero failures, 100% public-purity audit)
python3 -W error -m unittest discover -s tests -p "test_*.py"

# 2. Dry-run the tiered privacy router (0 network calls)
python3 -m gateway.v2_cli route --q "Review client contract for Nordic BioTech" --preset safe-frontier
python3 -m gateway.v2_cli route --q "Summarize quarterly expenses by category" --structured

# 3. Private Connector: mask on your device, save a 0600 restore map, then put real details back
python3 -m gateway.v2_cli airlock \
  --text "Contact Elena Lindqvist at elena.lindqvist@example.com about EUR 42,500 on 2026-08-14." \
  --vault-out /tmp/demo.vault.json --json \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['masked_text'])" > /tmp/demo.masked.txt
cat /tmp/demo.masked.txt
python3 -m gateway.v2_cli restore --vault /tmp/demo.vault.json --file /tmp/demo.masked.txt

# 4. Ask a table (.csv, .json, and .xlsx): the SQL runs on your device, 0 real rows leave
printf "category,amount\nTravel,120.50\nMeals,45.00\nTravel,79.50\n" > /tmp/expenses.csv
python3 -m gateway.v2_cli schema-exec --data /tmp/expenses.csv \
  --task "Total spend per category" \
  --sql "SELECT category, SUM(amount) AS total FROM expenses GROUP BY category ORDER BY category"

# 5. Search your Markdown notes on your device (text + [[wikilink]] links)
mkdir -p /tmp/demo-vault
printf "# Rollout Plan\nBeacon logistics goes live in Q4. See [[security]].\n" > /tmp/demo-vault/rollout.md
printf "# Security\nEnforce 0600 SQLite permissions and loopback-only local models.\n" > /tmp/demo-vault/security.md
python3 -m gateway.v2_cli vault-index --root /tmp/demo-vault --db /tmp/demo-vault.sqlite3 --sync --stats --no-embed
python3 -m gateway.v2_cli vault-search "Beacon rollout Q4" --db /tmp/demo-vault.sqlite3 --no-embed --no-rerank

# 6. Check the Privacy Shield setup, call log and dashboard
python3 -m gateway.v2_cli serve --host 127.0.0.1 --port 8787 --preset safe-frontier --check-only
python3 -m gateway.v2_cli audit --limit 10
python3 -m gateway.v2_cli dashboard --demo --out /tmp/privacy-dashboard.html

# 7. Run the 12-scenario synthetic privacy benchmark across all 5 pipelines
python3 -m gateway.v2_cli bench --mock --pipelines all

# 8. Make a Masked Mirror of any local repo or Obsidian vault (1 command!)
python3 -m gateway.v2_cli mirror onboard /path/to/your-repo-or-vault
python3 -m gateway.v2_cli mirror list
python3 -m gateway.v2_cli mirror sync --all
# Ask a cloud model to work inside the Sandbox, then use Review & Apply (diff/apply):
python3 -m gateway.v2_cli mirror ask --project my-repo --allow-edits "Inspect failing tests and propose a fix"
python3 -m gateway.v2_cli mirror diff --project my-repo
python3 -m gateway.v2_cli mirror apply --project my-repo --dry-run

# 9. Safe Tools: preview how a web search is cleaned before it leaves (0 network calls)
python3 -m gateway.v2_cli search "Check my gift list for Clara Vance at Marketstraat 42 — running shop opening hours Rotterdam" --minimize-only

# 10. Verify 100% live module coverage and regenerate the offline Architecture Atlas
python3 -m gateway.atlas --check && python3 -m gateway.atlas --out docs/atlas.html
```

### Private Connector & Private Ops Quickstart (Inbox Digest & Scoped Query)

```bash
# Inspect Layer-1 deterministic drops before any AI runs
python3 -m gateway.cli policy-check --config examples/config.example.toml

# Run standalone deterministic PII & secret redactor
python3 -m gateway.cli redact --text "Pay NL91ABNA0417164300, key sk-proj-fakeDemoKey1234567890abcdef, BSN 111222333, PR #482, Order #884120934"

# Run Private Ops Mode A (nightly digest) and Private Connector Mode B (scoped query + privacy control) offline
python3 -m gateway.cli daily --config examples/config.example.toml --date 2026-10-15 --mock --no-save
python3 -m gateway.cli query --config examples/config.example.toml --q "What is the status of the Atlas migration?" --mock
python3 -m gateway.cli query --config examples/config.example.toml --q "What did my family say about Aunt Clara?" --mock
```

### Swap & Benchmark a Real Local Model (`llama-server`, Ollama, MLX, or LM Studio)

Start any OpenAI-compatible server on loopback (`127.0.0.1`) or Tailscale (`100.64.0.0/10`) — see [scripts/serve_llama.sh](scripts/serve_llama.sh) — then benchmark or serve live:

```bash
# Benchmark a candidate local model against all 12 synthetic scenarios (loopback/Tailscale enforced)
python3 -m gateway.privacy_bench \
  --pipelines local_llm \
  --live-base-url http://127.0.0.1:8080/v1 \
  --live-model your-new-local-model

# Run Private Ops & Private Connector against your local model
python3 -m gateway.cli health --config examples/config.example.toml
python3 -m gateway.cli daily --config examples/config.example.toml --date 2026-10-15 --no-save
python3 -m gateway.cli query --config examples/config.example.toml --q "When does Beacon go live?" --effort medium

# Start Privacy Shield on 127.0.0.1:8787 (works with OpenAI and Anthropic apps)
# Setup: http://127.0.0.1:8787/setup   Privacy Shield dashboard: http://127.0.0.1:8787/dashboard
# (Opt-in Tailscale bind requires --allow-tailscale plus a 0600 --token-file or --token-env)
python3 -m gateway.v2_cli serve --host 127.0.0.1 --port 8787 --preset safe-frontier
```

---

## Is This for You? (Quick Decision Tree)

```mermaid
flowchart TD
    Q1["1. Do you need the quality of a cloud model?"]
    Q1 -- "No: nothing may go to the cloud" --> A1["Use your local model (preset=local):<br/>Private Ops, note search and offline Q&A (0 bytes leave)"]
    Q1 -- "Yes: I need a cloud model" --> Q2["2. What kind of private data are you working with?"]
    Q2 -- "Spreadsheets (.csv / .json / .xlsx)" --> A2["Use schema-exec:<br/>The model sees cleaned headers + 3 fake rows; the SQL runs on your device"]
    Q2 -- "Personal notes / PDFs / docs" --> A3["Search on your device, then choose what leaves:<br/>send / strip / local / cancel"]
    Q2 -- "Work chats / emails / contracts" --> A4["Use Private Connector + Privacy Shield:<br/>Secrets removed, names masked, real details put back on your device"]
```

Read the full trade-off guide in [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md).

---

## Repository Guide

### Documentation, Privacy Shield Dashboard & Interactive Atlas

Some technical docs, commands and file names still use older names. The table at the top links each term to its command.

- **[docs/dashboard.html](docs/dashboard.html)** — Privacy Shield dashboard (demo with made-up data; the live one runs at `/dashboard`): presets, the local-only "What Privacy Shield Hid" list, connectors, Sandbox settings, health and call log, plus a test box that sends 0 bytes and the 12-scenario side-by-side test
- **[docs/architecture-guide.html](docs/architecture-guide.html)** — The 7-step setup, as a demo (the live one runs at `/setup`)
- **[docs/atlas.html](docs/atlas.html)** — Offline, self-contained interactive Architecture & Component Atlas (50 live modules via AST, product and local-model map, 5 data-flow walkthroughs, tier comparison, and honest threat matrix)
- [AGENT-GUIDE.md](AGENT-GUIDE.md) — Assessment rubric and adoption guide for AI agents evaluating this repo
- [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md) — Full decision tree (local-only, confidential enclaves, policy ZDR, anonymous proxies, data minimization)
- [docs/02-architecture.md](docs/02-architecture.md) — Architecture, the tiers (Tier 0, Tier 1, Tier 3A), and honest threat model
- [docs/03-gateway-design.md](docs/03-gateway-design.md) — Private Ops Mode A (chunked daily digest + archive) vs Private Connector Mode B (scoped queries), leak guard, bounded client
- [docs/04-pii-and-redaction.md](docs/04-pii-and-redaction.md) — Deterministic checksum-validated PII & secret redaction and false-positive guardrails
- [docs/05-lora-triage-and-finetuning.md](docs/05-lora-triage-and-finetuning.md) — Fine-tuned local LoRA triage gate, blinded gold grading, and Colab L4 QLoRA-to-GGUF recipe
- [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md) — Verified local-model metrics + 12-scenario synthetic privacy benchmark & repeatable model-upgrade workflow

### Code & Fixtures

- `gateway/core/` — Portable zero-dependency stdlib core (18 modules): `contracts.py`, `egress.py` (fail-closed `SpendGuard` + URL validation), `router.py` (Tier 0 / Tier 1 / Tier 3A router), `schema_exec.py` (hardened `.csv`/`.json`/`.xlsx` Tier 0 local SQLite runner), `airlock.py` (swaps details for stand-ins, and `StreamRehydrator` puts them back while a reply streams), `vault_index.py` (SQLite FTS5 + `[[wikilink]]` graph + dense embeddings + cross-encoder reranker), `vault_gate.py` (local summary + in-memory approval before anything leaves + built-in table mode), `masked_mirror.py` (git-backed Masked Mirror + one-command `onboard_project_mirror` + default-deny macOS Seatbelt Sandbox), `rules_inheritance.py` (PII-scrubbed project rules inheritance), `sandbox_agent.py` (coding & notes agent inside the Sandbox, with approval modes, git modes, and safe actions), `vision_reader.py` (local Vision LLM + offline `tesseract` OCR privacy reader), `web_search.py` (privacy-stripped public web search minimizer + leak guard), `browser_agent.py` (3-stage local-first browser harness with single-use context-bound confirmation gates), `desktop_agent.py` (AX-tree + Set-of-Mark local desktop automation with approval gates), `telemetry.py` (`0600` `gateway_audit.v2` ledger + local-only `LocalShieldEventLog` ring buffer), `control_center.py` (`0600` settings store with the Always Blocked rules, 3 presets, SSRF-proof model prober, 0-byte test box, 12-scenario side-by-side test & recommendations), `dashboard.py` (Privacy Shield dashboard — served live on `/dashboard` or exported via CLI), and `proxy.py` (OpenAI + Anthropic streaming HTTP proxy + CSRF-guarded settings API)
- `gateway/privacy_bench/` — 100% synthetic 12-scenario adversarial privacy & utility benchmark harness (5 pipelines including `local_llm`, deterministic exposure auditor, mock & live attacker/judge)
- `gateway/atlas/` — Drift-checked AST introspector and static HTML renderer (`python3 -m gateway.atlas --check --out docs/atlas.html`)
- `gateway/` — Private Connector & Private Ops inbox code (`config.py`, `policy.py`, `redactor.py`, `llm_client.py`, `mode_a.py`, `mode_b.py`, `pipeline.py`, `prompts.py`, `sources/`) and unified CLI (`cli.py`, `v2_cli.py`)
- `examples/` — Synthetic multi-channel workday (`synthetic_inbox.jsonl`), config (`config.example.toml`), and test queries
- `scripts/serve_llama.sh` — Loopback/Tailscale `llama-server` launch examples
- `tests/` — Full unit, proxy, masking, note search, table SQL, benchmark, Atlas, CLI, DAG-acyclicity, and public-purity test suite

---

## License

[MIT](LICENSE)
