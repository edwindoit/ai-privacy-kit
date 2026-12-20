# ai-privacy-kit

**Practical local-AI tooling and playbooks for using frontier cloud models while minimizing the personal and raw data you expose.**

Most AI agent setups give cloud models direct access to raw email, Slack, WhatsApp, and Telegram history, then ask the model in a prompt to "ignore personal messages." That is a soft policy, not a boundary.

`ai-privacy-kit` shows a practical middle ground: put **deterministic code** and **local open-weight models** in front of your frontier agents. Known private chats, bots, automated noise, and validated structured secrets are dropped or redacted deterministically before anything leaves your hardware; a local reader screens gray-area personal emails and unlisted DMs on-device so frontier models work on compact, minimized work facts instead of raw inbox dumps.

> **Point your AI agent here:** Want to know if this setup fits your workflow and hardware? Hand this repo to Claude, Codex, or Gemini and ask:
> *"Read `README.md` and `AGENT-GUIDE.md` in this repo, ask me a few quick questions about my privacy goals, tools, and hardware, and tell me whether `ai-privacy-kit` fits me or if another option is better."*

---

## Is This for You? (Quick Decision Tree)

This kit is **not a silver bullet**. Start with three plain questions:

```mermaid
flowchart TD
    Q1["1. Do you still need top frontier-model quality?<br/>(or can you accept lower capability / higher loop cost for stronger privacy?)"]
    Q1 -- "No: privacy over frontier quality" --> A1["Use 100% local models,<br/>hardware-attested TEEs (Tinfoil, Privatemode, RedPill),<br/>or private open-model APIs (Venice Private)"]
    Q1 -- "Yes: I still need frontier models" --> Q2["2. Is your main goal ANONYMITY?<br/>(Hide who you are, not what you send)"]
    Q2 -- "Yes: unlink billing & identity" --> A2["Use an anonymized/decoupled proxy<br/>(Warning: raw emails & chats still contain<br/>identifying names, domains, and style traces)"]
    Q2 -- "No: minimize exposed data" --> A3["Use ai-privacy-kit:<br/>Local deterministic filter + local reader + PII redactor<br/>-> minimized work facts to frontier models"]
```

Read the full breakdown (including honest lessons from testing hardware enclaves and anonymous proxies) in [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md).

### What This Kit Is — and What It Is Not

| What it IS | What it IS NOT |
|---|---|
| A **data-minimization layer** between raw personal/work stores and frontier cloud models | Zero-knowledge cryptography or guaranteed anonymity |
| A **4-layer architecture**: plain code, a strong local reader, a small fine-tuned LoRA gate, and frontier cloud models | One local model trying to do every job |
| A **runnable Python reference implementation** (zero external runtime dependencies) + synthetic demo + tests | Tied to one proprietary chat app or SaaS stack |
| An **honest, evolving baseline** meant to cut both latency and exposed data as local models improve | Instant today (~1.5–2 min per scoped local query; ~5–6 min for a full-day digest) |

**Honest caveat:** Work facts, project context, and work colleague names still go to frontier models. If even minimized work facts cannot touch a cloud API, choose a 100% local model or an attested TEE enclave instead.

---

## Core Lesson: Split the Stack Across Four Layers

Do not force one local model to do everything:

1. **Plain deterministic code (Layer 1 & Layer 3):** Hard-drops known private chats by stable chat ID, bots, social channels, and automated mail before any AI sees a byte. After extraction, strips IBANs, checksum-validated national IDs, payment cards, phone numbers, API keys, OTPs, magic-link URL tokens, and masks raw emails.
2. **Strong local reader (Layer 2 — e.g., `Muse-Glimmer-1.5-30B` Q4_K):** Handles the messy gray area locally (personal human emails and unlisted DMs) and turns raw work threads into compact structured JSON facts. Earlier local models failed badly here; 30B-class models are the first local tier that held up in benchmarks (**94.0% fact recall**, **97.7% project accuracy**, **0 personal leaks**, cutting another **~64%** of text after code filtering).
3. **Small fine-tuned local LoRA (Separate Track — e.g., `Gemma 4 12B` QLoRA):** Runs a fast (~13 s) repetitive System-1 judgment loop (*"does this incoming item need action?"*) trained on your own rules — a local Jev-style binary decision gate.
4. **Cloud frontier models (Layer 4):** Receive only the clean, minimized, PII-redacted facts for hard synthesis, planning, and drafting.

---

## 5-Minute Quickstart (No GPU or Accounts Required)

Requires **Python 3.11+** (zero third-party runtime packages).

```bash
git clone https://github.com/edwindoit/ai-privacy-kit.git
cd ai-privacy-kit

# 1. Run the test suite
python3 -m unittest discover -s tests -v

# 2. See what Layer-1 deterministic filtering drops before any AI runs
python3 -m gateway.cli policy-check --config examples/config.example.toml

# 3. Test the standalone deterministic PII & secret redactor
python3 -m gateway.cli redact --text "Pay NL91ABNA0417164300, key sk-proj-fakeDemoKey1234567890abcdef, BSN 111222333, PR #482, Order #884120934"

# 4. Run Mode A (daily sanitized work digest) in offline demo mode
python3 -m gateway.cli daily --config examples/config.example.toml --date 2026-10-15 --mock --no-save

# 5. Run Mode B (scoped work query + privacy negative control) in offline demo mode
python3 -m gateway.cli query --config examples/config.example.toml --q "What is the status of the Atlas migration?" --mock
python3 -m gateway.cli query --config examples/config.example.toml --q "What did my family say about Aunt Clara?" --mock
```

### Run Against a Real Local Model (`llama-server`, Ollama, or LM Studio)

Start any OpenAI-compatible server on loopback (`127.0.0.1`) or Tailscale (`100.64.0.0/10`) — see [scripts/serve_llama.sh](scripts/serve_llama.sh) — then omit `--mock`:

```bash
python3 -m gateway.cli health --config examples/config.example.toml
python3 -m gateway.cli daily --config examples/config.example.toml --date 2026-10-15 --no-save
python3 -m gateway.cli query --config examples/config.example.toml --q "When does Beacon go live?" --effort medium
```

---

## Repository Guide

### Documentation & Playbooks

- [AGENT-GUIDE.md](AGENT-GUIDE.md) — Assessment rubric and integration guide for AI agents evaluating this repo for a user
- [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md) — Full decision tree (local-only, Tinfoil/TEE enclaves, Venice AI, anonymous proxies, data minimization)
- [docs/02-architecture.md](docs/02-architecture.md) — 4-layer architecture, data-flow diagram, and honest threat model
- [docs/03-gateway-design.md](docs/03-gateway-design.md) — Mode A (chunked daily digest + archive) vs Mode B (scoped queries), leak guard, bounded client
- [docs/04-pii-and-redaction.md](docs/04-pii-and-redaction.md) — Deterministic checksum-validated PII & secret redaction and false-positive guardrails
- [docs/05-lora-triage-and-finetuning.md](docs/05-lora-triage-and-finetuning.md) — System-1 binary triage gate, blinded gold grading, and complete Colab L4 QLoRA-to-GGUF recipe
- [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md) — Benchmarking methodology, promotion bars, anonymized real-world numbers, and what failed

### Code & Fixtures (Phase 1)

- `gateway/` — Runnable Python reference implementation (`policy.py`, `redactor.py`, `llm_client.py`, `mode_a.py`, `mode_b.py`, `cli.py`, `sources/`)
- `gateway/sources/ADAPTERS.md` — How to plug in IMAP/Gmail, Slack, Matrix/Beeper, or custom local exports
- `examples/` — 100% synthetic multi-channel workday (`synthetic_inbox.jsonl`), config (`config.example.toml`), and test queries
- `scripts/serve_llama.sh` — Loopback/Tailscale `llama-server` launch examples for both local tracks
- `tests/` — Unit and end-to-end tests covering redaction, false positives, policy fail-closed checks, host allowlisting, leak guard, and synthetic runs

### Roadmap (Phase 2)

Phase 1 ships the full educational docs, runnable gateway, standalone PII redactor, synthetic demo, and tests. Planned Phase 2 additions:

- Standalone sanitized `triage_lora/` scripts (frozen trace capture, blinded Markdown grading sheet tool, PII-scrubbed SFT exporter, reusable QLoRA-to-GGUF trainer, and `--lora-scaled` Pareto evaluator)
- Standalone `benchmarks/` harness for running local-vs-frontier rubric comparisons on your own frozen snapshots
- Future experiments to reduce latency and residual data exposure (local rerankers, open-weight System-1 routers, and local entity-swapping airlocks)

---

## License

[MIT](LICENSE)
