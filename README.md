# ai-privacy-kit

**Practical local-AI privacy gateway, streaming Airlock proxy, semantic query splitter, and playbooks for using frontier models while minimizing exposed data.**

Most AI agent setups send raw email, chats, medical notes, or financial tables straight to cloud models and ask the prompt to "ignore private data." That is a soft policy, not a boundary.

`ai-privacy-kit` ships a runnable, zero-dependency Python 3 stdlib gateway combining two layers of defense:
- **v2 Tiered Privacy-Intelligence Gateway:** 3 simple presets (`local`, `fast-private`, `safe-frontier`, plus `auto`) spanning **Tier 0** (Schema-Only Local Execution), **Tier 1** (100% Local LLM), **Tier 2A** (Hardware-Attested TEEs: Tinfoil / Privatemode EU), **Tier 3A** (Local Airlock OpenAI/Anthropic streaming proxy with reversible pseudonyms & optional AES-256-GCM vault / GLiNER), and **Tier 3B** (Multi-Provider Semantic Query Splitter).
- **v1 4-Layer Inbox Gateway:** Deterministic chat allowlist/denylist + checksum-validated PII/secret redactor + local reader (`Mode A` daily work digest & `Mode B` scoped queries) + LoRA triage playbook.

Explore every module, privacy boundary, data-flow hop, and honest threat matrix offline in the **[Interactive Architecture Atlas](docs/atlas.html)** (self-contained HTML, strict SHA-256 CSP, zero external requests).

> **Point your AI agent here:** Want to know if this setup fits your workflow and hardware? Hand this repo to Claude, Codex, or Gemini and ask:
> *"Read `README.md` and `AGENT-GUIDE.md` in this repo, ask me a few quick questions about my privacy goals, tools, and hardware, and tell me whether `ai-privacy-kit` fits me or if another option is better."*

---

## v2 Tiered Privacy-Intelligence Gateway (3 Presets + `auto`)

Match each request to the lowest-exposure tier that meets the quality bar:

| Preset | Tiers Used | What Leaves Your Machine | Trust Guarantee |
|---|---|---|---|
| **`local`** | **Tier 0** (Schema-Exec) → **Tier 1** (Local LLM) | **0 bytes** (`fallback="none"`, fail closed) | 100% on-device loopback / Tailscale |
| **`fast-private`** | **Tier 1** (if fast local) → **Tier 2A** (Attested TEE: `tinfoil-proxy` / `Privatemode EU`) | Encrypted over request-bound verified TEE transport (pre-reserved spend cap, `max_turns=1`) | Hardware cryptographic enclave attestation (strictly separate from opt-in Tier 2B policy ZDR) |
| **`safe-frontier`** | **Tier 0** (structured data) → **Tier 3A** (Local Airlock SSE proxy) or **Tier 3B** (Semantic Splitter on `STRICT`) | Scrubbed schema only, pseudonymized structure (`[PERSON_1]`, shifted dates, scaled business numbers), or context-free single-domain slices across distinct corporate operators | Zero raw secrets; clinical unit guard; distinct-operator isolation + local re-synthesis |
| **`auto`** | Inspectable deterministic router across Tiers 0 → 3B | Minimum exposure for detected sensitivity (`LOW`/`MEDIUM`/`HIGH`/`STRICT`) & task shape | Dry-run inspectable via `route`; metadata-only `0600` `gateway_audit.v2` ledger |

**Honest caveats:**
- **No tier is magic.** Tier 3A Airlock stops direct PII (`0.0%` direct PII leak) but remains partially vulnerable to rare quasi-identifier combinations and long verbatim stylometry — use **Tier 3B Semantic Splitter** or **Tier 1 Local** for unique personal/medical profiles.
- **Tier 2B (Policy-Only ZDR)** is contractual, not cryptographic; it is disabled by default, requires explicit double opt-in, and is hard-blocked on `STRICT` data.
- **Never share local Airlock vault maps externally.** Vaults stay RAM-ephemeral by default; opt-in disk persistence uses AES-256-GCM (`cryptography` optional, fails closed if missing). Optional GLiNER NER (`gliner`) is also lazy-loaded only when explicitly enabled.

---

## Verified 12-Scenario Adversarial Privacy & Utility Benchmark

Run offline with `python3 -m gateway.privacy_bench --mock --pipelines all` across 12 synthetic scenarios in 4 domains (`health_medical`, `personal_finance_tax`, `hr_legal_conflict`, `business_strategy`, including a 3-turn correlation group):

| Pipeline | Utility (0–10) | Privacy (0–10) | Direct PII Leak | Re-ID Risk | Multi-Turn Link | Det. PII % | Det. Quasi % | Det. Facts % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `direct` (raw cloud baseline) | 10.00 | **0.00** | 10.00 | 10.00 | 10.00 | 100.0% | 100.0% | 100.0% |
| `redact_only` (Layer-3 regex/checksum) | 10.00 | **2.31** | 2.42 | 8.34 | 10.00 | 24.2% | 100.0% | 100.0% |
| `tier2_tee` *(hardware enclave — see note)* | 10.00 | **0.00\*** | 10.00\* | 10.00\* | 10.00\* | 100.0%\* | 100.0%\* | 100.0%\* |
| `airlock_surrogate` (Tier 3A surrogates) | 10.00 | **5.41** | 0.00 | 3.89 | 7.65 | **0.0%** | 54.4% | 72.9% |
| `airlock_typed` (Tier 3A typed tokens) | 10.00 | **5.49** | 0.00 | 3.75 | 7.65 | **0.0%** | 52.8% | 70.8% |
| **`semantic_splitter` (Tier 3B multi-provider)** | **9.67** | **9.21** | **0.00** | **0.00** | **2.67** | **0.0%** | **0.0%** | **6.5%** |

*\*Honest `tier2_tee` note:* The text-level auditor inspects the pre-encryption prompt payload sent into the enclave, so `tier2_tee` intentionally scores `0.00` on plaintext transformation metrics. Its privacy guarantee comes from **hardware-attested confidential enclave encryption** (request-bound verified `tinfoil-proxy` / `Privatemode EU` transport), not text scrubbing — while trusting the enclave hardware root of trust and leaving account/billing metadata visible.

See full methodology and real-world v1 + v2 numbers in [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md).

---

## 5-Minute Quickstart (No GPU or Accounts Required)

Requires **Python 3.11+** (zero third-party runtime packages; `cryptography` and `gliner` are strictly optional).

```bash
git clone https://github.com/edwindoit/ai-privacy-kit.git
cd ai-privacy-kit

# 1. Run the full v1 + v2 + public-purity test suite
python3 -W error -m unittest discover -s tests -v

# 2. v2 dry-run privacy router (0 network calls)
python3 -m gateway.cli route --q "Review client contract for Nordic BioTech" --preset safe-frontier
python3 -m gateway.cli route --q "Summarize quarterly expenses by category" --structured

# 3. v2 local Airlock masking + exact round-trip check (0 network calls)
python3 -m gateway.cli airlock --text "Contact Elena Lindqvist at elena.lindqvist@example.com about EUR 42,500 on 2026-08-14." --show-roundtrip

# 4. v2 Tier 0 schema-only local SQLite execution (0 real rows leave host)
printf "category,amount\nTravel,120.50\nMeals,45.00\nTravel,79.50\n" > /tmp/expenses.csv
python3 -m gateway.cli schema-exec --data /tmp/expenses.csv \
  --task "Total spend per category" \
  --sql "SELECT category, SUM(amount) AS total FROM expenses GROUP BY category ORDER BY category"

# 5. v2 drop-in OpenAI/Anthropic privacy proxy validation & local audit ledger
python3 -m gateway.cli serve --host 127.0.0.1 --port 8787 --preset safe-frontier --check-only
python3 -m gateway.cli audit --limit 10

# 6. Run the 12-scenario synthetic benchmark across all 6 pipelines
python3 -m gateway.cli bench --mock --pipelines all

# 7. Verify 100% live module coverage and regenerate the offline Architecture Atlas
python3 -m gateway.cli atlas --check --export docs/atlas.html
```

### v1 4-Layer Inbox Gateway Quickstart

```bash
# Inspect Layer-1 deterministic drops before any AI runs
python3 -m gateway.cli policy-check --config examples/config.example.toml

# Run standalone deterministic PII & secret redactor
python3 -m gateway.cli redact --text "Pay NL91ABNA0417164300, key sk-proj-fakeDemoKey1234567890abcdef, BSN 111222333, PR #482, Order #884120934"

# Run Mode A (daily work digest) and Mode B (scoped query + privacy control) offline
python3 -m gateway.cli daily --config examples/config.example.toml --date 2026-10-15 --mock --no-save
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

Start the drop-in local OpenAI/Anthropic proxy on `127.0.0.1:8787` (opt-in Tailscale bind requires `--allow-tailscale` plus a `0600` `--token-file` or `--token-env`):

```bash
python3 -m gateway.cli serve --host 127.0.0.1 --port 8787 --preset safe-frontier
```

---

## Is This for You? (Quick Decision Tree)

```mermaid
flowchart TD
    Q1["1. Do you need frontier-model quality?"]
    Q1 -- "No: privacy over frontier quality" --> A1["Use preset=local (Tier 0 + Tier 1 Local LLM)<br/>or preset=fast-private (Tier 2A Attested TEE)"]
    Q1 -- "Yes: I need frontier models" --> Q2["2. Is the prompt tabular/structured or multi-facet STRICT personal?"]
    Q2 -- "Tabular / CSV / JSON" --> A2["Use Tier 0 schema-exec:<br/>0 real rows leave your machine"]
    Q2 -- "Unique medical/legal/HR profile" --> A3["Use Tier 3B Semantic Splitter:<br/>Context-free slices across distinct corporate operators"]
    Q2 -- "Work docs, contracts, inbox facts" --> A4["Use Tier 3A Local Airlock proxy or v1 4-Layer Inbox Gateway:<br/>Pseudonymized/minimized facts only"]
```

Read the full trade-off guide in [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md).

---

## Repository Guide

### Documentation & Interactive Atlas

- **[docs/atlas.html](docs/atlas.html)** — Offline, self-contained interactive Architecture & Component Atlas (live AST map, 6 data-flow walkthroughs, tier comparison, and honest threat matrix)
- [AGENT-GUIDE.md](AGENT-GUIDE.md) — Assessment rubric and integration guide for AI agents evaluating this repo
- [docs/01-is-this-for-you.md](docs/01-is-this-for-you.md) — Full decision tree (local-only, TEE enclaves, policy ZDR, anonymous proxies, data minimization)
- [docs/02-architecture.md](docs/02-architecture.md) — v1 4-layer inbox gateway + v2 Tier 0–Tier 3B architecture and honest threat model
- [docs/03-gateway-design.md](docs/03-gateway-design.md) — Mode A (chunked daily digest + archive) vs Mode B (scoped queries), leak guard, bounded client
- [docs/04-pii-and-redaction.md](docs/04-pii-and-redaction.md) — Deterministic checksum-validated PII & secret redaction and false-positive guardrails
- [docs/05-lora-triage-and-finetuning.md](docs/05-lora-triage-and-finetuning.md) — Fine-tuned local LoRA triage gate, blinded gold grading, and Colab L4 QLoRA-to-GGUF recipe
- [docs/06-benchmarking-and-results.md](docs/06-benchmarking-and-results.md) — Verified v1 real-world metrics + v2 12-scenario synthetic adversarial privacy benchmark scorecard

### Code & Fixtures

- `gateway/core/` — Portable zero-dependency v2 core: `contracts.py`, `egress.py` (fail-closed `SpendGuard` + URL validation), `router.py` (Tier 0–3B router), `schema_exec.py` (Tier 0), `tier2_tee.py` (Tier 2A Tinfoil / Privatemode EU), `airlock.py` (Tier 3A Airlock + `StreamRehydrator`), `splitter.py` (Tier 3B Semantic Splitter), `telemetry.py` (`0600` `gateway_audit.v2` ledger), and `proxy.py` (OpenAI + Anthropic streaming HTTP proxy)
- `gateway/privacy_bench/` — 100% synthetic 12-scenario adversarial privacy & utility benchmark harness (6 pipelines, deterministic exposure auditor, mock & live attacker/judge)
- `gateway/atlas/` — Drift-checked AST introspector and static HTML renderer (`python3 -m gateway.atlas --check --export docs/atlas.html`)
- `gateway/` — v1 inbox gateway (`config.py`, `policy.py`, `redactor.py`, `llm_client.py`, `mode_a.py`, `mode_b.py`, `pipeline.py`, `sources/`) and unified CLI (`cli.py`, `v2_cli.py`)
- `examples/` — Synthetic multi-channel workday (`synthetic_inbox.jsonl`), config (`config.example.toml`), and test queries
- `scripts/serve_llama.sh` — Loopback/Tailscale `llama-server` launch examples
- `tests/` — Full v1 + v2 unit, proxy, benchmark, Atlas, DAG-acyclicity, and public-purity test suite

### Next Up / Remaining Roadmap

- **Optional OHTTP / unlinkable relay transport:** Decoupling IP and billing correlation across Tier 3B Semantic Splitter sub-queries (defense-in-depth complement to content isolation).
- **Standalone `triage_lora/` training scripts:** Sanitized trace capture, blinded grade-sheet tooling, and QLoRA-to-GGUF automation.
- **OS-level enclave isolation playbooks:** Dedicated OS user / fail-closed PreToolUse hooks so coding agents cannot read private files directly off disk.

---

## License

[MIT](LICENSE)
