# ai-privacy-kit

**One swappable Local Engine + three focused privacy tools — Private Connector, Private Ops, and Vault Airlock — for running AI agents without leaking your private life, secrets, or raw spreadsheets.**

Most AI agent setups send raw email, chats, personal notes, or financial tables straight to cloud models and ask the prompt to "ignore private data." That is a soft policy, not a boundary.

`ai-privacy-kit` is a runnable, **zero-dependency Python 3.11+ stdlib toolkit** built around a clean, durable architecture:
- **One shared, swappable Local Engine** — any OpenAI-compatible local LLM (`llama-server`, Ollama, MLX, LM Studio) plus optional local embedding and cross-encoder reranker endpoints. As better open-weight models ship, swap the local endpoint and verify upgrades with the built-in 100% synthetic benchmark.
- **Three focused privacy tools on top:**
  1. **Private Connector** — safe minimized and reversibly pseudonymized bridge from personal chats, mail, and connectors to cloud agents (hard-redacting IBANs, BSNs/SSNs, payment cards, and secrets permanently while pseudonymizing names/emails/orgs with local `restore`).
  2. **Private Ops** — local-first scheduled routines (daily digests, inbox/board triage, recurring reports) running on local models with fail-closed privacy guards and `0600` local archives.
  3. **Vault Airlock** — interactive review-before-send workflow over your local Markdown/PDF knowledge vault with **4-tier local traversal** (SQLite FTS5 + `[[wikilink]]` graph → local dense embeddings → local cross-encoder reranker → local distiller → RAM-only Departure Manifest confirmation gate with `send` / `strip` / `local` / `cancel`) **and built-in Schema-Only Table Analysis** for `.csv`, `.json`, and `.xlsx` files (0 real rows outbound; local read-only SQLite execution).

Explore every live module, privacy boundary, data-flow hop, and honest threat matrix offline in the **[Interactive Architecture Atlas](docs/atlas.html)**, and configure presets, connectors, sandbox rules, local models, and vivid local-only shield activity in the built-in **[Privacy Control Center](docs/dashboard.html)** (Home, Connectors, Sandbox, Ops + collapsible Advanced drawer; served live at `GET /dashboard` on your local proxy with CSRF/origin-guarded settings, 0-byte sandbox, 12-scenario A/B lab, and strict SHA-256 CSP with zero external requests).

> **Point your AI agent here:** Want to know if this setup fits your workflow and hardware? Hand this repo to Claude, Codex, or Gemini and ask:
> *"Read `README.md` and `AGENT-GUIDE.md` in this repo, ask me a few quick questions about my privacy goals, tools, and hardware, and tell me whether `ai-privacy-kit` fits me or if another option is better."*

---

## Architecture: One Swappable Local Engine + Three Privacy Products

```mermaid
flowchart TB
    subgraph Engine["Shared, Swappable Local Engine (Loopback / Tailscale — 0 Cloud Egress)"]
        LLM["Local OpenAI-Compat LLM<br/>(llama-server / Ollama / MLX)"]
        Emb["Local Embedding Model<br/>(e.g. nomic-embed / Matryoshka)"]
        Rerank["Local Cross-Encoder Reranker<br/>(e.g. bge-reranker-v2-m3)"]
    end

    subgraph Products["Three Focused Privacy Tools"]
        P1["1. Private Connector<br/>Layer-1 policy drop + Mode B scoped query<br/>Hard secret redaction + reversible Airlock + local restore"]
        P2["2. Private Ops<br/>Mode A nightly digests + LoRA triage<br/>Fail-closed leak guard + 0600 local archives"]
        P3["3. Vault Airlock<br/>4-tier local vault search + Departure Manifest gate<br/>Built-in .csv/.json/.xlsx Schema-Only local SQLite"]
    end

    Engine --> P1 & P2 & P3
    P1 & P3 -. "Minimized / pseudonymized brief<br/>or scrubbed schema + 3 fake rows only" .-> Frontier["Frontier Cloud Models<br/>(Optional via Local Airlock Proxy)"]
    Bench["Synthetic Benchmark (gateway.privacy_bench)<br/>Swap newer local models & verify utility + 0 leaks"] -. "Measures upgrades" .-> Engine
```

### Active Execution Tiers & Presets (`local`, `safe-frontier`, `auto`)

| Tier | Implementation | What Leaves Your Machine | Trust Guarantee & Guardrails |
|---|---|---|---|
| **Tier 0: Schema-Only Table SQL** | `gateway/core/schema_exec.py` | PII-scrubbed column headers + 3 synthetic dummy rows (**0 real rows**) | Hardened `.csv`/`.json`/`.xlsx` loader (zip-bomb/traversal/XXE defenses), schema leak guard, restricted read-only SQLite `set_authorizer` (zero arbitrary Python) |
| **Tier 1: Local Engine** | `gateway/llm_client.py`, `gateway/core/vault_index.py`, `gateway/core/proxy.py` | **0 bytes** (`fallback="none"`, fail closed) | Loopback / Tailscale CGNAT (`100.64.0.0/10`) allowlist, tool-less text inference, `0600` SQLite & archives |
| **Tier 3A: Local Airlock & Review Gate** | `gateway/core/airlock.py`, `gateway/core/vault_gate.py`, `gateway/core/proxy.py` | Hard-redacted secrets + reversibly pseudonymized text (`<<PERSON_<nonce>_1>>`) or user-approved distilled brief | Pre-Airlock permanent redaction (IBAN/BSN/card/secrets), clinical numeric guard, one-time RAM Departure Manifest gate, per-block SSE `StreamRehydrator`, atomic `SpendGuard` |

**Honest caveats:**
- **No privacy layer is magic.** Airlock eliminates direct PII (`0.0%` direct PII leak on the 12-scenario benchmark) but remains partially vulnerable to rare quasi-identifier combinations and long verbatim stylometry — choose **`local`** (Tier 1 Local Engine) in the router or Departure Manifest gate whenever unique personal/medical profiles are strictly sensitive.
- **Never share local Airlock vault maps externally.** Vaults stay RAM-ephemeral by default; CLI `--vault-out` enforces strict `0600` owner-only permissions with symlink refusal (`O_NOFOLLOW`), and opt-in encrypted vault storage uses AES-256-GCM (`cryptography` optional, fails closed if missing). Optional GLiNER NER (`gliner`) is also lazy-loaded only when explicitly enabled.

---

## Verified 12-Scenario Synthetic Privacy & Utility Benchmark

Reproduce the 5-pipeline scorecard offline in under 2 seconds (`python3 -m gateway.privacy_bench --mock --pipelines all`) across 12 synthetic scenarios in 4 sensitive domains (`health_medical`, `personal_finance_tax`, `hr_legal_conflict`, `business_strategy`, including a 3-turn correlation group):

| Pipeline | Utility (0–10) | Privacy (0–10) | Direct PII Leak | Re-ID Risk | Multi-Turn Link | Det. PII % | Det. Quasi % | Det. Facts % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `direct` (raw cloud baseline) | 10.00 | **0.00** | 10.00 | 10.00 | 10.00 | 100.0% | 100.0% | 100.0% |
| `redact_only` (Layer-3 regex/checksum) | 10.00 | **2.31** | 2.42 | 8.34 | 10.00 | 24.2% | 100.0% | 100.0% |
| **`local_llm` (Swappable Local Engine)** | **10.00\*** | **10.00** | **0.00** | **0.00** | **0.00** | **0.0%** | **0.0%** | **0.0%** |
| **`airlock_typed` (Frontier Airlock winner)** | **10.00** | **5.49** | **0.00** | **3.75** | **7.65** | **0.0%** | **52.8%** | **70.8%** |
| `airlock_surrogate` (Plausible surrogates) | 10.00 | **5.41** | 0.00 | 3.89 | 7.65 | **0.0%** | 54.4% | 72.9% |

*\*In `--mock` mode, `local_llm` scores 10.00 utility as a structural ceiling and **10.00 privacy** (`0.0%` cloud exposure across all 12 scenarios and `0/3` turns exposed on the 3-turn correlation group). In **live mode**, point `--pipelines local_llm` at any loopback/Tailscale local model server to measure real answer utility as newer open-weight models drop!*

**Why `airlock_typed` wins for frontier utility:** Both Airlock modes reach `0.0%` deterministic direct PII leak at full `10.00/10` utility, while `airlock_typed` outperforms `airlock_surrogate` on privacy (`5.49` vs `5.41`), re-ID risk (`3.75` vs `3.89`), and deterministic quasi-ID/fact leakage (`52.8%`/`70.8%` vs `54.4%`/`72.9%`) — and unambiguous typed markers never collide with real names during frontier reasoning or streaming re-hydration.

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

# 3. Private Connector Airlock: mask locally, save a 0600 local vault, then restore locally
python3 -m gateway.v2_cli airlock \
  --text "Contact Elena Lindqvist at elena.lindqvist@example.com about EUR 42,500 on 2026-08-14." \
  --vault-out /tmp/demo.vault.json --json \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['masked_text'])" > /tmp/demo.masked.txt
cat /tmp/demo.masked.txt
python3 -m gateway.v2_cli restore --vault /tmp/demo.vault.json --file /tmp/demo.masked.txt

# 4. Vault Airlock — Tier 0 Schema-Only Table Analysis (.csv, .json, and .xlsx; 0 real rows outbound)
printf "category,amount\nTravel,120.50\nMeals,45.00\nTravel,79.50\n" > /tmp/expenses.csv
python3 -m gateway.v2_cli schema-exec --data /tmp/expenses.csv \
  --task "Total spend per category" \
  --sql "SELECT category, SUM(amount) AS total FROM expenses GROUP BY category ORDER BY category"

# 5. Vault Airlock — Local Markdown Vault Index & Hybrid Search (FTS5 + [[wikilink]] graph)
mkdir -p /tmp/demo-vault
printf "# Rollout Plan\nBeacon logistics goes live in Q4. See [[security]].\n" > /tmp/demo-vault/rollout.md
printf "# Security\nEnforce 0600 SQLite permissions and loopback-only local models.\n" > /tmp/demo-vault/security.md
python3 -m gateway.v2_cli vault-index --root /tmp/demo-vault --db /tmp/demo-vault.sqlite3 --sync --stats --no-embed
python3 -m gateway.v2_cli vault-search "Beacon rollout Q4" --db /tmp/demo-vault.sqlite3 --no-embed --no-rerank

# 6. Validate the drop-in OpenAI/Anthropic local streaming proxy, audit ledger & Privacy Shield Dashboard
python3 -m gateway.v2_cli serve --host 127.0.0.1 --port 8787 --preset safe-frontier --check-only
python3 -m gateway.v2_cli audit --limit 10
python3 -m gateway.v2_cli dashboard --demo --out /tmp/privacy-dashboard.html

# 7. Run the 12-scenario synthetic privacy benchmark across all 5 pipelines
python3 -m gateway.v2_cli bench --mock --pipelines all

# 8. Onboard any local repo or Obsidian vault into an OS-sandboxed Masked Mirror (1 command!)
python3 -m gateway.v2_cli mirror onboard /path/to/your-repo-or-vault
python3 -m gateway.v2_cli mirror list
python3 -m gateway.v2_cli mirror sync --all
# Ask a frontier model to inspect/propose edits strictly inside the OS-sandboxed mirror (review with diff/apply):
python3 -m gateway.v2_cli mirror ask --project my-repo --allow-edits "Inspect failing tests and propose a fix"
python3 -m gateway.v2_cli mirror diff --project my-repo
python3 -m gateway.v2_cli mirror apply --project my-repo --dry-run

# 9. Preview privacy-stripped web search minimization (0 network calls) or read an image locally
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

# Run Private Ops & Private Connector against your Local Engine
python3 -m gateway.cli health --config examples/config.example.toml
python3 -m gateway.cli daily --config examples/config.example.toml --date 2026-10-15 --no-save
python3 -m gateway.cli query --config examples/config.example.toml --q "When does Beacon go live?" --effort medium

# Start the drop-in local OpenAI/Anthropic proxy on 127.0.0.1:8787
# Live Privacy Shield Dashboard is served automatically at http://127.0.0.1:8787/dashboard
# (Opt-in Tailscale bind requires --allow-tailscale plus a 0600 --token-file or --token-env)
python3 -m gateway.v2_cli serve --host 127.0.0.1 --port 8787 --preset safe-frontier
```

---

## Is This for You? (Quick Decision Tree)

```mermaid
flowchart TD
    Q1["1. Do you need frontier-model quality?"]
    Q1 -- "No: zero cloud egress is non-negotiable" --> A1["Use Tier 1 Local Engine (preset=local):<br/>Private Ops, local vault search, and offline Q&A (0 bytes outbound)"]
    Q1 -- "Yes: I need frontier reasoning" --> Q2["2. What kind of private data are you working with?"]
    Q2 -- "Spreadsheets (.csv / .json / .xlsx)" --> A2["Use Vault Airlock Tier 0 schema-exec:<br/>Scrubbed headers + 3 fake rows only; local read-only SQLite"]
    Q2 -- "Personal notes / PDFs / docs" --> A3["Use Vault Airlock review gate:<br/>4-tier local search + local distiller + send/strip/local/cancel gate"]
    Q2 -- "Work chats / emails / contracts" --> A4["Use Private Connector + Local Airlock Proxy:<br/>Hard-redacted secrets + reversible pseudonyms + local restore"]
```

Read the full trade-off guide in [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md).

---

## Repository Guide

### Documentation, Privacy Control Center & Interactive Atlas

- **[docs/dashboard.html](docs/dashboard.html)** — Built-in Privacy Control Center & Blocked-Egress Dashboard (synthetic demo export; runs live at `GET /dashboard` on the local proxy with Home presets + local-only "What Privacy Shield Hid" feed, Connectors, Sandbox + AI Brain selector, Ops health/audit log, and a collapsible Advanced drawer with 0-byte Sandbox & 12-scenario A/B Lab)
- **[docs/atlas.html](docs/atlas.html)** — Offline, self-contained interactive Architecture & Component Atlas (50 live modules via AST, 3-product + Local Engine map, 5 data-flow walkthroughs, active tier comparison, and honest threat matrix)
- [AGENT-GUIDE.md](AGENT-GUIDE.md) — Assessment rubric and adoption guide for AI agents evaluating this repo
- [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md) — Full decision tree (local-only, confidential enclaves, policy ZDR, anonymous proxies, data minimization)
- [docs/02-architecture.md](docs/02-architecture.md) — 3-product + swappable Local Engine architecture, active tiers (Tier 0, Tier 1, Tier 3A), and honest threat model
- [docs/03-gateway-design.md](docs/03-gateway-design.md) — Private Ops Mode A (chunked daily digest + archive) vs Private Connector Mode B (scoped queries), leak guard, bounded client
- [docs/04-pii-and-redaction.md](docs/04-pii-and-redaction.md) — Deterministic checksum-validated PII & secret redaction and false-positive guardrails
- [docs/05-lora-triage-and-finetuning.md](docs/05-lora-triage-and-finetuning.md) — Fine-tuned local LoRA triage gate, blinded gold grading, and Colab L4 QLoRA-to-GGUF recipe
- [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md) — Verified local-model metrics + 12-scenario synthetic privacy benchmark & repeatable model-upgrade workflow

### Code & Fixtures

- `gateway/core/` — Portable zero-dependency stdlib core (18 modules): `contracts.py`, `egress.py` (fail-closed `SpendGuard` + URL validation), `router.py` (Tier 0 / Tier 1 / Tier 3A router), `schema_exec.py` (hardened `.csv`/`.json`/`.xlsx` Tier 0 local SQLite runner), `airlock.py` (bidirectional Airlock + `StreamRehydrator`), `vault_index.py` (SQLite FTS5 + `[[wikilink]]` graph + dense embeddings + cross-encoder reranker), `vault_gate.py` (local distiller + RAM-only Departure Manifest confirmation gate + built-in schema table mode), `masked_mirror.py` (persistent git-backed Masked Sandbox Mirror + one-command `onboard_project_mirror` routine + default-deny macOS Seatbelt sandbox), `rules_inheritance.py` (PII-scrubbed project rules inheritance), `sandbox_agent.py` (OS-sandboxed coding & vault agent with approval modes, git modes, and safe actions), `vision_reader.py` (local Vision LLM + offline `tesseract` OCR privacy reader), `web_search.py` (privacy-stripped public web search minimizer + leak guard), `browser_agent.py` (3-stage local-first browser harness with single-use context-bound confirmation gates), `desktop_agent.py` (AX-tree + Set-of-Mark local desktop automation with approval gates), `telemetry.py` (`0600` `gateway_audit.v2` ledger + local-only `LocalShieldEventLog` ring buffer), `control_center.py` (`0600` settings store with locked safety floor, 3 normie presets, SSRF-proof model prober, 0-byte sandbox, 12-scenario A/B lab & recommendations), `dashboard.py` (architecture-aligned Privacy Control Center HTML UI — Home/Connectors/Sandbox/Ops + Advanced drawer — served live on `/dashboard` or exported via CLI), and `proxy.py` (OpenAI + Anthropic streaming HTTP proxy + CSRF-guarded Control Center API)
- `gateway/privacy_bench/` — 100% synthetic 12-scenario adversarial privacy & utility benchmark harness (5 pipelines including `local_llm`, deterministic exposure auditor, mock & live attacker/judge)
- `gateway/atlas/` — Drift-checked AST introspector and static HTML renderer (`python3 -m gateway.atlas --check --out docs/atlas.html`)
- `gateway/` — Private Connector & Private Ops inbox gateway (`config.py`, `policy.py`, `redactor.py`, `llm_client.py`, `mode_a.py`, `mode_b.py`, `pipeline.py`, `prompts.py`, `sources/`) and unified CLI (`cli.py`, `v2_cli.py`)
- `examples/` — Synthetic multi-channel workday (`synthetic_inbox.jsonl`), config (`config.example.toml`), and test queries
- `scripts/serve_llama.sh` — Loopback/Tailscale `llama-server` launch examples
- `tests/` — Full unit, proxy, Airlock, Vault, Schema-SQL, benchmark, Atlas, CLI, DAG-acyclicity, and public-purity test suite

---

## License

[MIT](LICENSE)
