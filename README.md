# ai-privacy-kit

**Privacy Shield for AI agents: your agent does the work, your private details stay on your device.**

Most AI agents send raw email, chats, notes and spreadsheets to a cloud model, then ask it to "ignore private data." That is a request, not protection.

Privacy Shield works on your own device. It gives the agent a masked copy of your files, shows it stand-ins such as `PERSON_1`, and puts the real details back on your device. It needs only **Python 3.11+**, with no other packages.

### The words we use

| Term | What it is | Name in commands and code |
|---|---|---|
| **Privacy Shield** | The whole kit on your device. It masks and leak-checks every prompt that you send through it. | `privacy-kit serve`, `airlock` |
| **Masked Mirror** | A copy of your folders with private details replaced. The agent works on this copy. | `privacy-kit mirror onboard`, `mirror sync` |
| **Sandbox** | A locked room around the Masked Mirror. macOS enforces it: no internet, no other files. | `privacy-kit mirror ask`, `sandbox_exec` |
| **Safe Tools** | 12 tools for your AI app, such as web search, tables and calendar. Results are masked first. | `privacy-kit mcp` |
| **Review & Apply** | The way back. It puts real details back, shows what changed, and applies the edits to your files. | `privacy-kit proposals`, `mirror diff`, `mirror apply` |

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

> **Point your AI agent here:**
> - **Want an agent to install and verify it safely?** Give your agent **[llms-install.md](llms-install.md)**. It installs `privacy-kit`, runs `doctor` and `selftest`, stops for your approval, and never edits agent dotfiles or reads credentials.
> - **Want to check if this fits your workflow and hardware first?** Hand this repo to Claude, Codex, or Gemini and ask:
>   *"Read `README.md` and `AGENT-GUIDE.md` in this repo, ask me a few quick questions about my privacy goals, tools, and hardware, and tell me whether `ai-privacy-kit` fits me or if another option is better."*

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
| **Cloud model behind Privacy Shield (Tier 3A)** | `gateway/core/airlock.py`, `gateway/core/vault_gate.py`, `gateway/core/proxy.py` | Masked text with stand-ins (`<<PERSON_<nonce>_1>>`), or a short brief that you approved. Secrets are removed | Always Blocked details removed first (IBAN/BSN/card/secrets), one-time approval kept in memory, real details put back while the reply streams, spending limit |

**Honest caveats:**
- **No privacy layer is magic.** Privacy Shield hides direct details such as names and IDs (`0.0%` direct leak on the 12-scenario benchmark). Rare clues in context, or a personal writing style, can still point to someone. Choose **`local`** for unique personal or medical stories.
- **Never share the restore map.** It links stand-ins to real details. It stays in memory by default; CLI `--vault-out` enforces strict `0600` owner-only permissions with symlink refusal (`O_NOFOLLOW`), and opt-in encrypted storage uses AES-256-GCM (`cryptography` optional, fails closed if missing). Optional GLiNER NER (`gliner`) is also lazy-loaded only when explicitly enabled.

---

## Verified 12-Scenario Synthetic Privacy & Utility Benchmark

Reproduce the 4-pipeline scorecard offline in under 2 seconds (`python3 -m gateway.privacy_bench --mock --pipelines all`) across 12 synthetic scenarios in 4 sensitive domains (`health_medical`, `personal_finance_tax`, `hr_legal_conflict`, `business_strategy`, including a 3-turn correlation group):

| Pipeline | Utility (0–10) | Privacy (0–10) | Direct PII Leak | Re-ID Risk | Multi-Turn Link | Det. PII % | Det. Quasi % | Det. Facts % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `direct` (raw cloud baseline) | 10.00 | **0.00** | 10.00 | 10.00 | 10.00 | 100.0% | 100.0% | 100.0% |
| `redact_only` (Layer-3 regex/checksum) | 10.00 | **2.31** | 2.42 | 8.34 | 10.00 | 24.2% | 100.0% | 100.0% |
| **`local_llm` (your local model)** | **10.00\*** | **10.00** | **0.00** | **0.00** | **0.00** | **0.0%** | **0.0%** | **0.0%** |
| **`airlock_typed` (Privacy Shield with typed stand-ins)** | **10.00** | **5.51** | **0.00** | **3.69** | **7.65** | **0.0%** | **52.8%** | **70.8%** |

*\*In `--mock` mode, `local_llm` scores 10.00 utility as a structural ceiling and **10.00 privacy** (`0.0%` cloud exposure across all 12 scenarios and `0/3` turns exposed on the 3-turn correlation group). In **live mode**, point `--pipelines local_llm` at any loopback/Tailscale local model server to measure real answer utility as newer open-weight models drop!*

**Why `airlock_typed` works cleanly with cloud models:** `airlock_typed` reaches `0.0%` deterministic direct PII leak at full `10.00/10` utility (`5.51` privacy, `3.69` re-ID risk, `52.8%`/`70.8%` quasi-ID/fact leakage) — and unambiguous typed markers never collide with real names while the model works or when Privacy Shield puts real details back.

See full methodology, real-world local model results, and the new-model benchmark upgrade loop in [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md).

---

## Quickstart (1-Command Install & Verify)

Requires **Python 3.11+** with **zero third-party runtime dependencies** (`cryptography`, `newmean-pii`, and `gliner` are strictly optional extras). For agent-assisted setup, see **[llms-install.md](llms-install.md)**.

### 1. Install, Initialize, and Verify (0 Cloud Bytes)

```bash
# Install the `privacy-kit` CLI with pipx or uv (zero runtime dependencies)
pipx install ai-privacy-kit
# Or with uv:
#   uv tool install ai-privacy-kit
# Or run one-shot without installing:
#   uvx --from ai-privacy-kit privacy-kit --help
# Optional extras (AES-256-GCM restore-map encryption + local PII NER):
#   pipx inject ai-privacy-kit cryptography newmean-pii

# Write 0600 local settings (preserves existing settings) and print MCP snippets
privacy-kit init --yes

# Verify Wall 2 live canary proxy checks + Wall 3 OS sandbox escape probes (0 cloud bytes)
privacy-kit doctor && privacy-kit selftest
```

### 2. Optional Background Service (Loopback Only)

```bash
# Preview the macOS LaunchAgent plist (or Linux systemd --user unit) without writing files
privacy-kit service install --dry-run

# Install and start the loopback-only proxy on 127.0.0.1:8787 (0600 files, zero sudo)
privacy-kit service install
privacy-kit service status

# Remove only the service file anytime (keeps settings, mirrors, keys, and audit logs)
privacy-kit service uninstall
```

### 3. Run a Terminal Agent or Connect T3 Code

```bash
# Proxy Hygiene Mode (Wall 2 only — fails closed if proxy identity is unverified or OAuth may bypass BASE_URL)
privacy-kit claude
privacy-kit codex
privacy-kit opencode

# Full 3-Wall Mode (Wall 1 + 2 + 3 — Masked Mirror + offline Seatbelt sandbox + Safe Tools MCP)
privacy-kit mirror onboard /path/to/your-repo-or-vault
privacy-kit mcp
```

- **T3 Code setup:** Run `privacy-kit init --yes` to print the `privacy-kit mcp` snippet and `t3_code_provider_env_hint`. Inside T3 Code, register `privacy-kit mcp` via T3 Code's `t3_mcp_server_update` tool (never hand-edit T3's `settings.json`). For API-key T3 providers, you can also point `ANTHROPIC_BASE_URL=http://127.0.0.1:8787` or `OPENAI_BASE_URL=http://127.0.0.1:8787/v1` at the proxy (Proxy Hygiene Mode — Wall 2 only); proprietary OAuth/web-login providers ignore `BASE_URL` and should use Masked Mirror + `privacy-kit mcp` (Full 3-Wall Mode). See **[llms-install.md](llms-install.md)** for the full T3 Code guide.

> **Optional Wall-2 bypass lockdown (macOS, zero code):** Proxy Hygiene Mode masks API traffic but cannot stop an agent's Bash tool or OAuth login from dialing the internet directly. Install **[LuLu](https://objective-see.org/products/lulu.html)** (free, open-source macOS firewall) or **Little Snitch** to restrict agent binaries to `127.0.0.1:8787` only—or use **Masked Mirror + Sandbox** for full 3-Wall protection.

### Private Cloud AI (TEE)

When local hardware is not strong enough for a task, you can opt into **Private Cloud AI (TEE)** (`default_engine=tee_or_zdr` or `private_files_mode=tee_or_zdr`). Privacy Shield distinguishes clearly between locally verified E2EE proxies and provider-declared TEE:

| Provider (`tee_provider`) | Trust level (`tee_trust_level`) | Pricing | Setup (1 minute) |
|---|---|---|---|
| **Tinfoil (`tinfoil`) — Recommended** | **`verified_e2ee_proxy`** (`Verified E2EE` — your Mac verifies the hardware attestation quote and encrypts prompts before they leave) | Pay-as-you-go (`$0/mo`, pennies per session) | Install via `curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh \| sh` (or Mac `.pkg`), run `tinfoil-proxy` (`http://127.0.0.1:3301/v1`), save your key `0600` at `~/.config/tinfoil/api-key` |
| **Maple (`maple`) — Good if you already use Maple** | **`verified_e2ee_proxy`** (`Verified E2EE`) | `$20/mo` Pro plan | Download `maple-proxy` from `MaplePrivacyLabs/Maple` Releases, run on `http://127.0.0.1:8080/v1`, save your key `0600` at `~/.config/maple/api-key` |
| **OpenRouter `:tee` (`openrouter_tee`) — No local proxy needed** | **`provider_declared_tee`** (`:tee` models) / **`policy_zdr`** (non-`:tee`) | Pay-as-you-go | Save your OpenRouter key `0600` at `~/.config/openrouter/api-key`. **Honest warning:** OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave. Fine for masked work; keep unmasked Private (`STRICT`) files on **Local AI** or **Verified E2EE (`Tinfoil` / `Maple`)**. |

If a configured local TEE proxy (`tinfoil-proxy` / `maple-proxy`) is not running, Privacy Shield fails closed (HTTP 503 with the exact startup command) and never silently falls back to OpenRouter or regular cloud. Run `privacy-kit doctor` to probe local TEE proxy reachability.

*Developer note:* For custom host adapters that want a pay-as-you-go E2EE SDK alternative, **NEAR AI Cloud** (`cloud.near.ai`, E2EE v4 SDK) can be integrated as a custom adapter without adding core runtime dependencies.

### Honest Mode Comparison: Proxy Hygiene Mode vs. Masked Mirror + Sandbox

| Capability | Proxy Hygiene Mode (`privacy-kit claude` / `codex` / `opencode`) | Masked Mirror + Sandbox (`mirror onboard` + `privacy-kit mcp`) |
|---|---|---|
| **Walls enforced** | **Wall 2 only** (local Airlock API proxy + leak guard) | **Full 3-Wall (Wall 1 + Wall 2 + Wall 3)** |
| **Masks API prompts & streams** | Yes — verifies `service == "ai-privacy-kit"` on `/health`, scrubs Bedrock/Vertex/Foundry/proxy bypass env vars | Yes — masked at rest in the mirror and checked on every Safe Tools call |
| **Excludes private files & secret files** | No — agent still has normal local filesystem access | Yes (Wall 1) — Hard Safety Floor strips secrets and excludes `sensitivity: strict` notes |
| **Blocks direct Bash / shell network egress** | No — direct shell commands (`curl`, `git`, etc.) bypass the API proxy | Yes (Wall 3) — default-deny macOS Seatbelt sandbox (`allow_network=False`) |
| **Works with proprietary OAuth / web-login CLIs** | No — fails loud on `agy` and key-less `claude`/`codex` (OAuth logins can bypass `BASE_URL`) | Yes — works with every provider via Masked Mirror + `privacy-kit mcp` |
| **Edits require local Review & Apply** | No — agent edits workspace directly | Yes — edits stay in the mirror until reviewed via `privacy-kit proposals` / `mirror diff` + `mirror apply` |

---

## Developer Quickstart & Offline Demos (From Source, No GPU or Accounts Required)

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

# 7. Run the 12-scenario synthetic privacy benchmark across all pipelines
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
- **[docs/atlas.html](docs/atlas.html)** — Offline, self-contained interactive Architecture & Component Atlas (62 live modules via AST, product and local-model map, 5 data-flow walkthroughs, tier comparison, and honest threat matrix)
- **[llms-install.md](llms-install.md)** — Agent-readable install, verification, and T3 Code onboarding guide (strict no-dotfile-edit and no-credential rules)
- [AGENT-GUIDE.md](AGENT-GUIDE.md) — Assessment rubric and adoption guide for AI agents evaluating this repo
- [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md) — Full decision tree (local-only, confidential enclaves, policy ZDR, anonymous proxies, data minimization)
- [docs/02-architecture.md](docs/02-architecture.md) — Architecture, the tiers (Tier 0, Tier 1, Tier 3A), and honest threat model
- [docs/03-gateway-design.md](docs/03-gateway-design.md) — Private Ops Mode A (chunked daily digest + archive) vs Private Connector Mode B (scoped queries), leak guard, bounded client
- [docs/04-pii-and-redaction.md](docs/04-pii-and-redaction.md) — Deterministic checksum-validated PII & secret redaction and false-positive guardrails
- [docs/05-lora-triage-and-finetuning.md](docs/05-lora-triage-and-finetuning.md) — Fine-tuned local LoRA triage gate, blinded gold grading, and Colab L4 QLoRA-to-GGUF recipe
- [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md) — Verified local-model metrics + 12-scenario synthetic privacy benchmark & repeatable model-upgrade workflow

### Code & Fixtures

- `gateway/core/` — Portable zero-dependency stdlib core (including `contracts.py`, `egress.py`, `router.py`, `encoded_scanner.py`, `person_scorer.py`, `entity_seeder.py`, `schema_exec.py`, `airlock.py`, `tool_restore.py`, `keystore.py`, `vault_index.py`, `vault_gate.py`, `masked_mirror.py`, `diff_risk.py`, `reconciler_review.py`, `rules_inheritance.py`, `sandbox_agent.py`, `privacy_mcp.py`, `vision_reader.py`, `web_search.py`, `browser_agent.py`, `desktop_agent.py`, `telemetry.py`, `control_center.py`, `dashboard.py`, `diagnostics.py`, `launcher.py`, and `proxy.py`)
- `gateway/privacy_bench/` — 100% synthetic 12-scenario adversarial privacy & utility benchmark harness (5 pipelines including `local_llm`, deterministic exposure auditor, mock & live attacker/judge)
- `gateway/atlas/` — Drift-checked AST introspector and static HTML renderer (`python3 -m gateway.atlas --check --out docs/atlas.html`)
- `gateway/` — Private Connector & Private Ops inbox code (`config.py`, `policy.py`, `redactor.py`, `llm_client.py`, `mode_a.py`, `mode_b.py`, `pipeline.py`, `prompts.py`, `sources/`) and unified CLI (`cli.py`, `v2_cli.py`)
- `examples/` — Synthetic multi-channel workday (`synthetic_inbox.jsonl`), config (`config.example.toml`), and test queries
- `scripts/serve_llama.sh` — Loopback/Tailscale `llama-server` launch examples
- `tests/` — Full unit, proxy, masking, note search, table SQL, benchmark, Atlas, CLI, DAG-acyclicity, and public-purity test suite

---

## License

[MIT](LICENSE)
