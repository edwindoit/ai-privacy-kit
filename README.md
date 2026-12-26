# ai-privacy-kit

**Privacy Shield for AI agents: your agent does the work, your private details stay on your device.**

Most AI agents send raw email, chats, notes and spreadsheets to a cloud model, then ask it to "ignore private data." That is a request, not protection.

Privacy Shield works on your own device. It gives the agent a masked copy of your files, shows it stand-ins such as `PERSON_1`, and puts the real details back on your device. It needs only **Python 3.11+**, with no other packages.

### The words we use

| Term | What it is | Name in commands and code |
|---|---|---|
| **Privacy Shield** | The whole kit on your device. It masks and leak-checks every prompt that you send through it. | `privacy-kit serve`, `airlock` |
| **Masked Mirror** | A copy of your folders with private details replaced. The agent works on this copy. | `privacy-kit mirror onboard`, `mirror sync` |
| **Sandbox** | A locked room around the Masked Mirror. macOS enforces it: no internet, no other files. | `privacy-kit mcp`, `sandbox_exec` |
| **Safe Tools** | 12 tools for your AI app, such as web search, tables and calendar. Results are masked first. | `privacy-kit mcp` |
| **Review & Apply** | The way back. It puts real details back, shows what changed, and applies the edits to your files. | `privacy-kit proposals`, `mirror diff`, `mirror apply` |

Three more names tell you what gets hidden:
- **Entity Masker** finds people and other private details. Name detection covers 7 languages (English, Dutch, German, French, Spanish, Italian and Portuguese).
- **Always Blocked** covers secret files, keys, IBANs, card numbers and national IDs. No setting turns it off.
- **Private Files** are sensitive notes, such as health, tax and payroll. They stay out of the Masked Mirror unless you allow them (`sensitivity: strict`).

### What you can do with it

- **Use one local model for all private work.** Connect any OpenAI-compatible server: `llama-server`, Ollama, MLX or LM Studio. When a better model comes out, change the address and test it with the built-in synthetic benchmark.
- **Full 3-Wall Masked Mirror + Sandbox:** onboard any local repo or Markdown vault (`privacy-kit mirror onboard`), isolate the agent inside an offline OS Seatbelt sandbox (`privacy-kit mcp` / `sandbox_exec`), and review & apply unmasked diffs back to real files (`privacy-kit proposals`).
- **Standalone Airlock & Redaction:** mask names, emails and companies on your device (`privacy-kit airlock`), strip secrets/IBANs/cards/national IDs deterministically (`gateway/redactor.py`), and put originals back locally (`privacy-kit restore`).
- **Ask your notes and tables:** onboard Markdown vaults into a Masked Mirror (`privacy-kit mirror onboard`) so private `sensitivity: strict` notes stay on your device, and analyze `.csv`, `.json`, and `.xlsx` tables with `privacy-kit schema-exec` so 0 real rows leave and SQL runs locally.

Two pages work offline. The **[Privacy Shield dashboard](docs/dashboard.html)** shows your settings, tools and what stays hidden. The **[7-Step Setup Guide](docs/architecture-guide.html)** walks through setup offline. When Privacy Shield runs, open `http://127.0.0.1:8787/setup` for the live 7-step setup and `/dashboard` for the live dashboard.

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
| **Local model (Tier 1)** | `gateway/core/egress.py`, `gateway/core/proxy.py` | **0 bytes** (`fallback="none"`, fail closed) | Loopback / Tailscale CGNAT (`100.64.0.0/10`) allowlist, tool-less text inference, `0600` local state & audit logs |
| **Cloud model behind Privacy Shield (Tier 3A)** | `gateway/core/airlock.py`, `gateway/core/proxy.py` | Masked text with stand-ins (`<<PERSON_<nonce>_1>>`). Secrets are removed | Always Blocked details removed first (IBAN/BSN/card/secrets), outbound leak guards, real details put back while the reply streams, spending limit |

**Honest caveats:**
- **No privacy layer is magic.** Privacy Shield hides direct details such as names and IDs (`100.00%` Hard Safety Floor recall and `0` outbound leak-guard blocks on the synthetic span evaluator). Rare clues in context, or a personal writing style, can still point to someone. Choose **`local`** for unique personal or medical stories.
- **Never share the restore map.** It links stand-ins to real details. It stays in memory by default; CLI `--vault-out` enforces strict `0600` owner-only permissions with symlink refusal (`O_NOFOLLOW`), and opt-in encrypted storage uses AES-256-GCM (`cryptography` optional, fails closed if missing). Optional GLiNER NER (`gliner`) is also lazy-loaded only when explicitly enabled.

---

## Verified Hard Safety Floor & Span-Level Pseudonymization Evaluator

Reproduce the strict exact-span Hard Safety Floor & pseudonymization CI gate offline in under 2 seconds (`python3 -m gateway.privacy_bench.span_eval --json`) across the 200+ case synthetic corpus (`gateway/privacy_bench/span_corpus.py`, 6 domains including clean negative documents):

- **Hard Safety Floor (`SECRET`, `IBAN`, `NATIONAL_ID`, `CARD`, `EMAIL`, `PHONE`):** verified at **100.00% exact-span recall** and **0 outbound leak-guard blocks** (`strict_outbound_leak_check=True`).
- **Strict scoring:** exact `(start, end, label)` matches only, verified removed in the masked text — partial overlaps and wrong labels each count as 1 FN + 1 FP (zero partial credit).
- **Zero false positives on clean negative documents**, including clinical numeric measurements and clean code snippets.

See full methodology, real-world local model results, and the new-model upgrade checklist in [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md).

---

## Quickstart (1-Command Install & Verify)

Requires **Python 3.11+** with **zero third-party runtime dependencies** (`cryptography`, `newmean-pii`, and `gliner` are strictly optional extras). For agent-assisted setup, see **[llms-install.md](llms-install.md)**.

### 1. Install, Initialize, and Verify (Local only)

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

# Verify Wall 2 live canary proxy checks + Wall 3 OS sandbox escape probes (Local only)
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

### 3. Onboard a Folder & Connect Safe Tools MCP (Full 3-Wall Sandbox)

`ai-privacy-kit` enforces **Full 3-Wall protection (Wall 1 + Wall 2 + Wall 3)** via **Masked Mirror + Sandbox**:

```bash
# 1. Onboard any local repo or Obsidian vault into a Masked Mirror (Wall 1)
privacy-kit mirror onboard /path/to/your-repo-or-vault

# 2. Connect Safe Tools MCP (Wall 2 leak guards + Wall 3 offline Seatbelt sandbox)
privacy-kit mcp

# 3. Review and apply staged edits back to your real files locally
privacy-kit proposals list
privacy-kit proposals show <proposal_id>
privacy-kit proposals apply <proposal_id>
```

- **T3 Code setup:** Run `privacy-kit init --yes` to print the `privacy-kit mcp` snippet. Inside T3 Code, register `privacy-kit mcp` via T3 Code's `t3_mcp_server_update` tool (never hand-edit T3's `settings.json`). Run `privacy-kit service install` so the loopback proxy (`127.0.0.1:8787`) and Control Center dashboard stay running across sessions. See **[llms-install.md](llms-install.md)** for the full T3 Code guide.

> **Optional macOS host egress firewall (zero code):** For defense-in-depth alongside Masked Mirror + Sandbox, install **[LuLu](https://objective-see.org/products/lulu.html)** (free, open-source macOS firewall) or **Little Snitch** to audit or restrict outbound connections from local binaries.

### Private Cloud AI (TEE)

When local hardware is not strong enough for a task, you can opt into **Private Cloud AI (TEE)** (`default_engine=tee_or_zdr` or `private_files_mode=tee_or_zdr`). Privacy Shield distinguishes clearly between locally verified E2EE proxies and provider-declared TEE:

| Provider (`tee_provider`) | Trust level (`tee_trust_level`) | Pricing | Setup (1 minute) |
|---|---|---|---|
| **Tinfoil (`tinfoil`) — Recommended** | **`verified_e2ee_proxy`** (`Verified E2EE` — your Mac verifies the hardware attestation quote and encrypts prompts before they leave) | Pay-as-you-go (`$0/mo`, pennies per session) | Install via `curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh \| sh` (or Mac `.pkg`), run `tinfoil-proxy` (`http://127.0.0.1:3301/v1`), save your key `0600` at `~/.config/tinfoil/api-key` |
| **Maple (`maple`) — Good if you already use Maple** | **`verified_e2ee_proxy`** (`Verified E2EE`) | `$20/mo` Pro plan | Download `maple-proxy` from `MaplePrivacyLabs/Maple` Releases, run on `http://127.0.0.1:8080/v1`, save your key `0600` at `~/.config/maple/api-key` |
| **OpenRouter `:tee` (`openrouter_tee`) — No local proxy needed** | **`provider_declared_tee`** (`:tee` models) / **`policy_zdr`** (non-`:tee`) | Pay-as-you-go | Save your OpenRouter key `0600` at `~/.config/openrouter/api-key`. **Honest warning:** OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave. Fine for masked work; keep unmasked Private (`STRICT`) files on **Local AI** or **Verified E2EE (`Tinfoil` / `Maple`)**. |

If a configured local TEE proxy (`tinfoil-proxy` / `maple-proxy`) is not running, Privacy Shield fails closed (HTTP 503 with the exact startup command) and never silently falls back to OpenRouter or regular cloud. Run `privacy-kit doctor` to probe local TEE proxy reachability.

*Developer note:* For custom host adapters that want a pay-as-you-go E2EE SDK alternative, **NEAR AI Cloud** (`cloud.near.ai`, E2EE v4 SDK) can be integrated as a custom adapter without adding core runtime dependencies.

### Full 3-Wall Protection (Masked Mirror + Sandbox)

| Capability | Masked Mirror + Sandbox (`mirror onboard` + `privacy-kit mcp`) |
|---|---|
| **Walls enforced** | **Full 3-Wall (Wall 1 + Wall 2 + Wall 3)** |
| **Masks prompts, files & tool outputs** | Yes — masked at rest in the mirror and leak-checked on every Safe Tools call |
| **Excludes private files & secret files** | Yes (Wall 1) — Hard Safety Floor strips secrets and excludes `sensitivity: strict` notes |
| **Blocks direct Bash / shell network egress** | Yes (Wall 3) — default-deny macOS Seatbelt sandbox (`allow_network=False`) |
| **Works with all AI providers (incl. OAuth / web-login)** | Yes — works with every provider via Masked Mirror + `privacy-kit mcp` |
| **Edits require local Review & Apply** | Yes — edits stay in the mirror until reviewed via `privacy-kit proposals` / `mirror diff` + `mirror apply` |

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

# 5. Check the Privacy Shield setup, call log and dashboard
python3 -m gateway.v2_cli serve --host 127.0.0.1 --port 8787 --preset safe-frontier --check-only
python3 -m gateway.v2_cli audit --limit 10
python3 -m gateway.v2_cli dashboard --demo --out /tmp/privacy-dashboard.html

# 6. Run the Hard Safety Floor & span-level pseudonymization CI gate
python3 -m gateway.privacy_bench.span_eval --json

# 7. Make a Masked Mirror of any local repo or Obsidian vault (1 command!)
python3 -m gateway.v2_cli mirror onboard /path/to/your-repo-or-vault
python3 -m gateway.v2_cli mirror list
python3 -m gateway.v2_cli mirror sync --all
# Review staged edits and apply locally:
python3 -m gateway.v2_cli mirror diff --project my-repo
python3 -m gateway.v2_cli mirror apply --project my-repo --dry-run

# 8. Safe Tools: preview how a web search is cleaned before it leaves (0 network calls)
python3 -m gateway.v2_cli search "Check my gift list for Clara Vance at Marketstraat 42 — running shop opening hours Rotterdam" --minimize-only
```

### Swap & Serve a Real Local Model (`llama-server`, Ollama, MLX, or LM Studio)

Start any OpenAI-compatible server on loopback (`127.0.0.1`) or Tailscale (`100.64.0.0/10`), then serve live:

```bash
# Point Privacy Shield at your local OpenAI-compatible server and verify health
AI_PRIVACY_KIT_LOCAL_URL=http://127.0.0.1:8080/v1 \
AI_PRIVACY_KIT_LOCAL_MODEL=your-new-local-model \
privacy-kit doctor

# Start Privacy Shield on 127.0.0.1:8787 (works with OpenAI and Anthropic apps)
# Setup: http://127.0.0.1:8787/setup   Privacy Shield dashboard: http://127.0.0.1:8787/dashboard
# (Opt-in Tailscale bind requires --allow-tailscale plus a 0600 --token-file or --token-env)
privacy-kit serve --host 127.0.0.1 --port 8787 --preset safe-frontier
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

### Documentation & Privacy Shield Dashboard

Some technical docs, commands and file names still use older names. The table at the top links each term to its command.

- **[docs/dashboard.html](docs/dashboard.html)** — Privacy Shield dashboard (demo with made-up data; the live one runs at `/dashboard`): presets, the local-only "What Privacy Shield Hid" list, connectors, Sandbox settings, health and call log, plus a test box that sends 0 bytes
- **[docs/architecture-guide.html](docs/architecture-guide.html)** — The 7-step setup, as a demo (the live one runs at `/setup`)
- **[llms-install.md](llms-install.md)** — Agent-readable install, verification, and T3 Code onboarding guide (strict no-dotfile-edit and no-credential rules)
- [AGENT-GUIDE.md](AGENT-GUIDE.md) — Assessment rubric and adoption guide for AI agents evaluating this repo
- [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md) — Full decision tree (local-only, confidential enclaves, policy ZDR, anonymous proxies, data minimization)
- [docs/02-architecture.md](docs/02-architecture.md) — Architecture, the tiers (Tier 0, Tier 1, Tier 3A), and honest threat model
- [docs/04-pii-and-redaction.md](docs/04-pii-and-redaction.md) — Deterministic checksum-validated PII & secret redaction and false-positive guardrails
- [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md) — Hard Safety Floor span-level evaluator + verified local-model metrics & repeatable model-upgrade workflow

### Code & Tests

- `gateway/core/` — Portable zero-dependency stdlib core (including `contracts.py`, `egress.py`, `router.py`, `encoded_scanner.py`, `person_scorer.py`, `entity_seeder.py`, `schema_exec.py`, `airlock.py`, `tool_restore.py`, `keystore.py`, `masked_mirror.py`, `diff_risk.py`, `reconciler_review.py`, `rules_inheritance.py`, `privacy_mcp.py`, `vision_reader.py`, `web_search.py`, `browser_agent.py`, `desktop_agent.py`, `telemetry.py`, `control_center.py`, `dashboard.py`, `diagnostics.py`, `launcher.py`, and `proxy.py`)
- `gateway/privacy_bench/` — 100% synthetic Hard Safety Floor & span-level pseudonymization evaluator (`span_eval.py`, `span_corpus.py`)
- `gateway/redactor.py` & `gateway/v2_cli.py` — Standalone deterministic structured PII/secret redactor and unified `privacy-kit` CLI
- `tests/` — Full unit, proxy, masking, table SQL, span-eval, CLI, DAG-acyclicity, and public-purity test suite

---

## License

[MIT](LICENSE)
