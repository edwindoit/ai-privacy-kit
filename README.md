# ai-privacy-kit

**Privacy Shield for AI agents: your agent does the work, your private details stay on your device.**

Most AI agents read raw emails, chats, notes, and spreadsheets and send them to a cloud model with a prompt asking it to "ignore private data." That is a request, not protection.

Privacy Shield runs on your own device. It gives the agent a masked copy of your folders inside an offline macOS sandbox, shows it stand-ins such as `PERSON_1`, and restores real details locally after review. The core runtime needs only **Python 3.11+** (`dependencies = []`).

![Privacy Shield Dashboard](docs/assets/dashboard-preview.png)

*The local Privacy Shield Dashboard (`http://127.0.0.1:8787/`): live 5-stage flow map, local masking, synced folders, Private Cloud AI (TEE), and Safe Tools — zero external requests.*

---

## Start in 60 Seconds

### Path 1 — Paste 1 Prompt Into Your AI Agent (Recommended)

Paste this prompt into **T3 Code**, **Claude Code**, **Codex**, or **OpenCode**:

> Install and start Privacy Shield using `https://github.com/edwindoit/ai-privacy-kit/blob/main/llms-install.md`. Explain how it works in plain English, show me one quick checklist of the folders, models, safe tools, and AI apps you can set up for me, and wait for my choices before downloading anything or changing my setup. Then set up everything I approve, and give me the Dashboard link when it is ready.

1. **Installed & running:** your agent installs Privacy Shield, runs the safety checks, and starts it on your own computer.
2. **Pick what to download & wire:** you get one checklist: folders, Private Cloud AI for Sensitive files and images (`gemma4-31b` via Tinfoil), a local model for safety scans, Safe Tools, and all your AI apps. Reply "go", and your agent sets up everything that is marked (Recommended) and connects your apps.
3. **Fine-tune in the Dashboard (~1 min):** you get the link at the end, with two things left: check your Sensitive files list, and tick off **Cloud provider privacy**. Large folders sync in the background with a live progress bar.

### Path 2 — Run 1 Command in Terminal (Interactive Wizard → Browser Handoff)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/edwindoit/ai-privacy-kit/main/scripts/install.sh)
```

*(Piping `curl ... | bash` runs non-interactively without prompts; run `privacy-kit setup` right after if you pipe.)*

`scripts/install.sh` requires **zero `sudo`**, checks Python 3.11+, installs `ai-privacy-kit[recommended]` via `uv`, `pipx`, or an isolated venv at `~/.local/venvs/ai-privacy-kit`, and launches `privacy-kit setup`.

`[recommended]` installs two optional local extras alongside the zero-dependency stdlib core:
- **`cryptography`** — AES-256-GCM encryption for restore maps using your OS Keychain.
- **`newmean-pii`** — an 11 MB local name detector (7 languages; built-in rules remain always on).

Optional **`gliner`** (`[recommended,gliner]`, ~1 GB) is kept off by default so fast installs stay tiny; install it only if you opt in for the extra local name detector.

<details>
<summary>Manual install (uv, pipx, or from source)</summary>

Prefer inspecting the script before running it?

```bash
git clone https://github.com/edwindoit/ai-privacy-kit.git && cd ai-privacy-kit
bash scripts/install.sh
```

**Manual `uv` / `pipx` / editable fallbacks:**

```bash
# With uv:
uv tool install "ai-privacy-kit[recommended] @ git+https://github.com/edwindoit/ai-privacy-kit.git"
privacy-kit setup

# With pipx:
pipx install "ai-privacy-kit[recommended] @ git+https://github.com/edwindoit/ai-privacy-kit.git"
privacy-kit setup

# Or from a local git clone:
git clone https://github.com/edwindoit/ai-privacy-kit.git && cd ai-privacy-kit
pip install --no-build-isolation --no-deps -e .
privacy-kit setup
```

- **Interactive Terminal (`privacy-kit setup`):** detects local/TEE endpoints, initializes `0600` settings, offers optional Ollama local models (if installed), verifies Wall 2 + Wall 3 (`doctor` + `selftest`), optionally previews and installs the background service, and offers to open **`http://127.0.0.1:8787/#setup`** in your browser.
- **Automated / AI agents (`privacy-kit setup --yes --no-open --no-service` or piped stdin):** 100% non-interactive and non-destructive — zero prompts, never pulls models, never installs background services, and never opens a browser.

</details>

> **Want to check fit before installing?** Give your AI agent **[AGENT-GUIDE.md](AGENT-GUIDE.md)** and ask: *"Read `README.md` and `AGENT-GUIDE.md`, ask me a few quick questions about my privacy goals, tools, and hardware, and tell me honestly if `ai-privacy-kit` fits my workflow."*

---

## Platform Support: macOS Only Today (Linux / Omarchy PRs Welcome)

Full 3-Wall Sandbox protection is **macOS-only today** because Wall 3 uses macOS Seatbelt (`/usr/bin/sandbox-exec`).

**What already works on Linux today:**
- Loopback background service (`systemd --user` via `privacy-kit service install`).
- Keystore encryption backend (`secret-tool` / `LinuxSecretServiceKeyStore`).
- **Wall 1** (Masked Mirror + Hard Safety Floor) and **Wall 2** (Airlock Proxy + Safe Tools MCP + Browser Control).

**Linux / Omarchy users — your AI agent can ship the missing Wall 3 pieces in 2 focused PRs:**
1. **Linux sandbox backend (`bwrap --unshare-net`):** Add a Bubblewrap isolation backend in `gateway/core/masked_mirror.py` and wire its live escape probes in `gateway/core/diagnostics.py`.
2. **Optional Wayland / Hyprland desktop driver:** Implement a `DesktopDriver` backend in `gateway/core/desktop_agent.py`.

---

## How Full 3-Wall Protection Works

`ai-privacy-kit` uses **Full 3-Wall protection (Masked Mirror + Sandbox)**:

| Term | What it is | Command / Code |
|---|---|---|
| **Privacy Shield** | The local gateway on your device that masks and leak-checks prompts and tool outputs. | `privacy-kit serve`, `privacy-kit setup` |
| **Masked Mirror (Wall 1)** | A masked copy of approved folders. Hard Safety Floor removes secrets, IBANs, cards, national IDs, and excludes `sensitivity: strict` Sensitive files. | `privacy-kit mirror onboard <dir>`, `mirror sync` |
| **Safe Tools & Airlock (Wall 2)** | 14 read-only / staged MCP tools (`read_document` for `.pdf`, `.docx`, `.pptx`, `.odt`, `.odp`, `.rtf`, `.eml`, `.zip`/`.tar.gz`; `analyze_table` for CSV/TSV/Excel/`.ods`/read-only `.sqlite`; `read_image`, `search_comms`, `get_calendar`, `web_search`, `sandbox_exec`, `propose_action`, one-way `ask_private_files` for sealed TEE subagent handoff, etc.) that mask and leak-check every output. | `privacy-kit mcp` |
| **Offline Sandbox (Wall 3)** | Default-deny macOS Seatbelt sandbox around the Masked Mirror (`allow_network=False`, no `$HOME` access). | `privacy-kit mcp`, `privacy-kit doctor` |
| **Review & Apply** | Restores real values locally, runs deterministic diff risk checks + optional local AI review, and applies only edits you approve. | `privacy-kit proposals` |

```mermaid
flowchart TB
    subgraph Device["Privacy Shield, on your device"]
        Files["Your folders"] -- "Wall 1: Entity Masker + Always Blocked" --> Mirror
        subgraph Box["Wall 3: Offline Sandbox (no internet, no other files)"]
            Mirror["Masked Mirror"]
        end
        Data["Web, tables, calendar, messages"] --> Tools["Wall 2: Safe Tools MCP<br/>mask + leak-check every result"]
        Local["Local AI (llama-server / Ollama / MLX)<br/>or Verified E2EE TEE proxy"]
        Review["Review & Apply<br/>restores real details locally"]
        Mirror -- "staged edits" --> Review
        Review -- "approved edits only" --> Files
        Sensitive["Sensitive files (health, tax, banking)"] -. "Never regular cloud AI" .-> Local
    end
    Agent["Cloud AI agent<br/>sees stand-ins only"]
    Agent <--> Mirror
    Agent <--> Tools
```

### Core Commands (After `privacy-kit setup`)

```bash
# 1. Verify Wall 2 live canary checks + Wall 3 OS sandbox escape probes locally
privacy-kit doctor && privacy-kit selftest

# 2. Preview and install the loopback-only background service (127.0.0.1:8787, 0600 files, zero sudo)
privacy-kit service install --dry-run
privacy-kit service install
privacy-kit service status

# 3. Onboard a local repo or Obsidian vault into a Masked Mirror (Wall 1)
privacy-kit mirror onboard /path/to/your-repo-or-vault

# 4. Launch a 1-command Full-Seatbelt sandboxed chat (macOS; read-only by default, --allow-edits stages proposals)
#    Claude disables Bash unless --allow-exec is passed; Codex uses its offline mirror_only Seatbelt shell for mirror reads/edits.
privacy-kit claude
privacy-kit codex --allow-edits

# 5. Or run Safe Tools MCP directly (Wall 2 + Wall 3) — in T3 Code register via `t3_mcp_server_update`
privacy-kit mcp

# 6. Review and apply staged edits locally
privacy-kit proposals list
privacy-kit proposals show <proposal_id>
privacy-kit proposals apply <proposal_id>
```

- **Connect your AI apps:** your setup agent does this after your "go", with the official way of each app: `t3_mcp_server_update` (T3 Code), `claude mcp add`, `codex mcp add`, and a safe update that adds one entry for OpenCode. It never hand-edits T3's `settings.json` or other agent dotfiles. See **[llms-install.md](llms-install.md)** for full rules.

<details>
<summary>Advanced: T3 Code Custom Frontend, native sandbox-airlock-* &amp; custom MCP wrappers</summary>

- **Optional — T3 Code Custom Frontend:** If you have a Privacy Shield frontend bundle for T3 Code, load it via **View → Use Custom Frontend…** and install/reload the service with `privacy-kit service install --control-cors-origin t3code://app --control-cors-allow-tokenless-desktop` (plus `--allowed-host <tailnet-host>:<port> --allowed-host <tailnet-host>` when proxying over Tailscale Serve) to enable the Privacy Shield toggle in the permissions menu at the bottom right.
- **Native `sandbox-airlock-*` & custom Safe Tools:** `privacy-kit serve` handles `sandbox-airlock-*` models (`sandbox-airlock-neon`, `sandbox-airlock-opus`, `sandbox-airlock-astra`, `sandbox-airlock-helium`) natively on `/v1/chat/completions` and `/v1/models` for full Seatbelt sandbox turns; pass `--mcp-command <absolute-path>` to `privacy-kit service install` (or set `AI_PRIVACY_KIT_MCP_COMMAND`) to wire a custom local MCP wrapper from **[docs/custom-tools.md](docs/custom-tools.md)**.
- **Optional macOS host egress firewall:** For extra defense-in-depth alongside Masked Mirror + Sandbox, install **[LuLu](https://objective-see.org/products/lulu.html)** (free, open-source) or **Little Snitch**.

</details>

---

## Private Cloud AI (TEE)

**Private Cloud AI (TEE)** is the recommended choice for **Sensitive files** such as health, tax, and banking: strong enough to keep full quality, encrypted on your Mac first, and `$0/mo` pay-as-you-go through Tinfoil's verified E2EE enclave. The default model, `gemma4-31b`, handles both text and images. The edit safety scan of Review & Apply always stays on your Mac with a local model. Turn it on with `private_files_mode=tee_or_zdr` (or `default_engine=tee_or_zdr` for all work). Choose **Local AI only** (`local_only`, the default until you choose) to keep Sensitive files strictly on your Mac.

Privacy Shield distinguishes verified local E2EE proxies from provider-declared TEE:

| Provider (`tee_provider`) | Trust level (`tee_trust_level`) | Pricing | Setup |
|---|---|---|---|
| **Tinfoil (`tinfoil`) — Recommended** | **`verified_e2ee_proxy`** (`Verified E2EE` — your Mac verifies attestation and encrypts prompts locally) | Pay-as-you-go (`$0/mo`) | Install via `curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh \| sh`, run `tinfoil-proxy` (`http://127.0.0.1:3301/v1`), save key `0600` at `~/.config/tinfoil/api-key` |
| **Maple (`maple`) — Alternative** | **`verified_e2ee_proxy`** (`Verified E2EE`) | `$20/mo` Pro plan | Run `maple-proxy` on `http://127.0.0.1:8080/v1`, save key `0600` at `~/.config/maple/api-key` |
| **OpenRouter `:tee` (`openrouter_tee`) — Fallback** | **`provider_declared_tee`** (`:tee`) / **`policy_zdr`** (non-`:tee`) | Pay-as-you-go | Save key `0600` at `~/.config/openrouter/api-key`. **Honest warning:** OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave. Keep Sensitive files (`STRICT`) on **Verified E2EE (`Tinfoil` / `Maple`)** or **Local AI**. |

If a configured local TEE proxy is stopped, Privacy Shield fails closed (HTTP 503 with the startup command) and never silently falls back to regular cloud. Custom host adapters can also integrate **NEAR AI Cloud** (`cloud.near.ai`, E2EE v4 SDK) without adding core runtime dependencies.

---

## Adding Your Own Tools Safely

Do not punch network holes in the Seatbelt sandbox or run raw unmasked CLIs inside it. Use one of two safe patterns:
- **Pattern A (Local AI or Private Cloud TEE only):** Safe for raw unmasked or write-capable custom MCPs and CLIs.
- **Pattern B (Host-side Airlock MCP Wall for Frontier cloud models):** Wrap your read-only CLI or API on the host behind `PrivacyMcpHandlers` using the session's `AirlockSession` pseudonym map and `verify_no_outbound_leaks`, and stage writes through `propose_action` for human review.

Read the full copy-paste guide in **[docs/custom-tools.md](docs/custom-tools.md)**.

---

## Help Improve Privacy Shield

- **Zero background phone-home:** Privacy Shield never sends telemetry, crash dumps, or usage metrics anywhere.
- **Safe bug reports (1 click):** Open **`http://127.0.0.1:8787/` → Advanced → Diagnostics** and click **Copy safe bug report** (or `POST /v1/diagnostics/bug-report`). It includes only Privacy Shield version, OS/arch (no hostname), Python version, non-sensitive boolean/enum feature flags, and `doctor` + `selftest` check IDs — scrubbed through Airlock and the outbound leak guard with zero file paths, custom blocklist entries, URLs, keys, or usernames.
- **Test masking quality locally (synthetic data only):** Run the 200+ case Hard Safety Floor span evaluator (`python3 -m gateway.privacy_bench.span_eval`) or run local synthetic A/B comparisons from the dashboard. Always use **strictly synthetic data** — never paste real private notes, emails, or restore maps into public GitHub issues or PRs!
- **Issues & PRs welcome:** Feel free to open a [GitHub issue](https://github.com/edwindoit/ai-privacy-kit/issues) or have your AI agent submit a PR (especially Linux `bwrap` Wall 3 support or new synthetic edge-case tests).

---

## Honest Limits & Security Verification

- **No privacy layer is magic:** Direct identifiers (`SECRET`, `IBAN`, `NATIONAL_ID`, `CARD`, `EMAIL`, `PHONE`) are verified at **100.00% exact-span recall** with **0 outbound leak-guard blocks** on `gateway/privacy_bench/span_eval.py`. Unique rare context or long personal writing styles can still identify someone; route unique personal or medical stories to **Local AI** (`local_only`) or **Verified E2EE TEE**.
- **Never share restore maps:** `pseudonym_map.json` / `pseudonym_map.enc` and `--vault-out` files hold the mapping back to real values (`0600`, `O_NOFOLLOW`, optional AES-256-GCM via OS Keychain).

```bash
# Run the full test suite and Hard Safety Floor CI gate from source
python3 -W error -m unittest discover -s tests -p "test_*.py"
python3 -W error -m gateway.privacy_bench.span_eval --json
```

---

## Repository Guide

- **[llms-install.md](llms-install.md)** — One-pass setup for AI agents: one checklist, safety rules, and technical reference
- **[AGENT-GUIDE.md](AGENT-GUIDE.md)** — Honest assessment rubric for AI agents evaluating fit
- **[docs/custom-tools.md](docs/custom-tools.md)** — How to build your own safe tool or MCP plugin (with ~40-line Python template)
- **[docs/01-is-this-for-you.md](docs/01-is-this-for-you.md)** — Trade-off decision tree (Local AI, Verified E2EE TEE, Policy ZDR, Masked Frontier)
- **[docs/02-architecture.md](docs/02-architecture.md)** — Full 3-Wall architecture, execution tiers, and honest threat model
- **[docs/04-pii-and-redaction.md](docs/04-pii-and-redaction.md)** — Checksum-validated Hard Safety Floor redaction and false-positive guardrails
- **[docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md)** — Span evaluator methodology and local-model upgrade workflow
- `gateway/core/` — Portable zero-dependency stdlib core (`airlock.py`, `control_center.py`, `diagnostics.py`, `masked_mirror.py`, `privacy_mcp.py`, `proxy.py`, `schema_exec.py`, and sibling modules)

## License

[MIT](LICENSE)
