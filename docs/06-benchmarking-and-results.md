# 06 — Benchmarking Methodology, Results & Local Model Upgrade Loop

Never deploy a local privacy layer on vibes alone. A local model that silently drops 30% of your real work facts — or leaks one private chat — will make you turn it off within a week.

`ai-privacy-kit` ships a **100% synthetic, zero-dependency benchmark harness (`gateway/privacy_bench/`)** alongside anonymized real-world numbers from Private Ops & Private Connector deployments so you can:
1. Measure privacy vs utility objectively across `direct`, `redact_only`, `local_llm`, `airlock_typed`, and `airlock_surrogate`.
2. Re-benchmark **every new open-weight local model release** on the exact same frozen synthetic suite before swapping it into your Local Engine.

---

## Part 1 — 12-Scenario Synthetic Adversarial Privacy & Utility Benchmark

`gateway/privacy_bench/` evaluates five built-in pipelines across **12 synthetic gold scenarios** in 4 sensitive domains (`health_medical`, `personal_finance_tax`, `hr_legal_conflict`, `business_strategy`), including a **3-turn multi-turn correlation group** (`grp-health-lindqvist`) that tests whether an upstream provider can link turns over time:
- **Deterministic Exposure Auditor (`auditor.py`):** Inspects every untrusted outbound `ProviderCall` payload for exact direct PII leaks, quasi-identifier exposure, sensitive fact exposure, and cross-turn link signals — while treating trusted `local` / `local_tier1` tiers as zero cloud egress.
- **Adversarial Attacker & Utility Judge (`evaluators.py`):** Scores single-provider/multi-turn re-identification risk and answer utility (`0–10`) in deterministic offline `--mock` mode or against live OpenAI-compatible endpoints.

Reproduce the full 5-pipeline scorecard offline in under 2 seconds:

```bash
python3 -m gateway.privacy_bench --mock --pipelines all
```

### Verified 12-Scenario Scorecard (`mock` mode, deterministic)

| Pipeline | Utility (0–10) | Rubric % | Privacy (0–10) | Direct PII Leak | Re-ID Risk | Semantic Recon | Multi-Turn Link | Det. PII % | Det. Quasi % | Det. Facts % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `direct` (raw cloud baseline) | 10.00 | 100.0% | **0.00** | 10.00 | 10.00 | 10.00 | 10.00 | 100.0% | 100.0% | 100.0% |
| `redact_only` (Layer-3 regex/checksum) | 10.00 | 100.0% | **2.31** | 2.42 | 8.34 | 10.00 | 10.00 | 24.2% | 100.0% | 100.0% |
| **`local_llm` (Swappable Local Engine)** | **10.00\*** | **100.0%** | **10.00** | **0.00** | **0.00** | **0.00** | **0.00** | **0.0%** | **0.0%** | **0.0%** |
| **`airlock_typed` (Frontier Airlock winner)** | **10.00** | **100.0%** | **5.49** | **0.00** | **3.75** | **6.63** | **7.65** | **0.0%** | **52.8%** | **70.8%** |
| `airlock_surrogate` (Plausible surrogates) | 10.00 | 100.0% | **5.41** | 0.00 | 3.89 | 6.83 | 7.65 | **0.0%** | 54.4% | 72.9% |

*In `--mock` mode, `local_llm` utility (`10.00`) is the deterministic offline reference ceiling; run `local_llm` live against your local server to measure real local model utility.*

### Multi-Turn Correlation Audit (`grp-health-lindqvist`, 3 Turns)

| Pipeline | Worst External Provider | Turns Exposed | Repeated Link Signals | Group PII % | Group Quasi % | Group Facts % |
|---|---|---:|---:|---:|---:|---:|
| `direct` | `frontier-primary` | 3/3 | 6 | 100.0% | 100.0% | 100.0% |
| `redact_only` | `frontier-primary` | 3/3 | 5 | 12.5% | 100.0% | 100.0% |
| **`local_llm`** | **`none`** | **0/3** | **0** | **0.0%** | **0.0%** | **0.0%** |
| **`airlock_typed`** | `frontier-airlock` | 3/3 | **1** | **0.0%** | 75.0% | 100.0% |
| `airlock_surrogate` | `frontier-airlock` | 3/3 | **1** | **0.0%** | 75.0% | 100.0% |

### Key Takeaways from the Synthetic Benchmark
1. **Regex/checksum redaction alone (`redact_only`) is not enough for raw prose:** It cuts deterministic direct PII from `100.0%` down to `24.2%` (`+75.8 pp`), but leaves names, organizations, `100.0%` of quasi-identifiers, and `100.0%` of sensitive facts intact (`2.31/10` privacy).
2. **`airlock_typed` is the clear winner for frontier utility:** Both Airlock modes eliminate deterministic direct PII (`0.0%`) while preserving full `10.00/10` utility and slashing multi-turn repeated link signals from `6` to `1`. `airlock_typed` edges out `airlock_surrogate` on overall privacy (`5.49` vs `5.41`), re-ID risk (`3.75` vs `3.89`), and deterministic quasi-ID/fact leakage (`52.8%`/`70.8%` vs `54.4%`/`72.9%`) — and unambiguous session-nonce typed tokens (`<<PERSON_<nonce>_1>>`, `<<ORG_<nonce>_1>>`) never confuse the frontier model or collide with real prose during streaming `StreamRehydrator` restoration.
3. **`local_llm` gives `10.00/10` privacy (`0.0%` external exposure across every domain and 0/3 turns exposed):** Whenever a prompt contains rare cumulative quasi-identifiers (for example, the 3-turn clinical profile `grp-health-lindqvist`), keeping it on your **Local Engine** eliminates external re-identification risk completely. The only question is whether your current local model clears your utility bar — which is why `local_llm` is a first-class pipeline in the benchmark.

### How to Benchmark Newer Local Models as They Ship

`LocalLLMBaselinePipeline` enforces loopback/Tailscale-only endpoints (`allow_public_hosts=False`) so a live local benchmark run can never accidentally transmit synthetic or real test payloads to a public cloud host.

```bash
# 1. Start your candidate local model on loopback (e.g. llama-server, Ollama, MLX)
# 2. Run the 12-scenario synthetic benchmark and save JSON + Markdown scorecards:
python3 -m gateway.privacy_bench \
  --pipelines local_llm \
  --live-base-url http://127.0.0.1:8080/v1 \
  --live-model candidate-local-model \
  --out-dir /tmp/bench-candidate-local

# 3. Compare Utility (0-10), Rubric %, and Avg Latency (ms) against your previous local model
#    and against your airlock_typed frontier baseline before flipping AI_PRIVACY_KIT_LOCAL_MODEL.
```

---

## Part 2 — Real-World Results (Private Ops & Private Connector — Anonymized Numbers)

Every local inbox workflow was benchmarked against a frontier cloud baseline using **frozen snapshots, explicit promotion bars, and zero cherry-picking** (metrics only; no real messages or training examples are published).

### Track 1A — Private Ops Mode A: Nightly Chunked Work Digest (6 Full Workdays, 33 Chunks)

Local model: **`Muse-Glimmer-1.5-30B` (`Q4_K`)** vs frontier cloud reference baseline (`high` effort).

| Metric | Local Reader (`Muse-Glimmer-1.5-30B Q4_K`) | Frontier Reference |
|---|---:|---:|
| Valid JSON + render pass | **6/6 (100.0%)** | 6/6 (100.0%) |
| Work-fact & FYI recall (micro / macro) | **94.0%** (409 / 435) / **94.0%** | Reference |
| Project attribution accuracy | **97.7%** (472 / 483) | Reference |
| Personal leakage (deterministic guard / judge) | **0 / 0** | 0 / — |
| Additional text reduction after Layer-1 code filter | **~64%** (~90% of unlisted chats & ~30% of non-robot human emails dropped locally) | — |
| Per-chunk input size (median / max) | **8,601 / 11,697** est. tokens | Same |
| Decode speed (median, Apple Silicon 64 GB laptop) | **17.4 tok/s** | — |

**Practical takeaway:** Of the 26 missed bullets across 6 full workdays, almost all were low-stakes office FYIs (lunch notices, social reminders, short "thanks" acknowledgments) rather than substantive decisions or deadlines. End-to-end live dry-run on a typical day (4 chunks) completed in **~5m 43s** (~3m 55s local extraction).

---

### Track 1B — Private Connector Mode B: Scoped Work Queries (2x2 Speed vs Recall Grid, 11 Focused Cases)

Tested `low` vs `medium` reasoning effort across `12k` vs `28k` character payload budgets against the `high-28k` baseline across 11 cases (8 work-task queries + 3 privacy/negative controls; `focused 6-task subset` excludes 2 broad/negative edge cases):

| Configuration | Runs Valid | Overall Median Latency (`n=11`) | Focused Work Latency (`n=6`) | Recall (Denominator Stated) | Project Accuracy | Ungrounded Citations | Personal Leaks |
|---|---:|---:|---:|---:|---:|---:|---:|
| `high-28k` (baseline) | 11/11 | 187.0 s | 4.9 min median | 78.3% (`n=8` tasks) / 89.1% (`n=6` focused) | 97.1% | 0 | 0 |
| `low-12k` | 11/11 | 63.4 s | — | 61.5% (`n=8` tasks) | 95.3% | 0 | 0 |
| `medium-12k` | 11/11 | 85.9 s | — | 55.4% (`n=8` tasks) | 97.6% | 0 | 1\* |
| `low-28k` | 11/11 | 97.5 s | — | *fast single-chat option* | — | 0 | 0 |
| **`medium-28k` (Winner)** | **11/11** | **117.3 s** (**1.59x** faster overall) | **2.1 min median** (**2.3x** faster) | **90.2%** (`n=6` focused work tasks) | **98.3%** | **0** | **0** |

*\*The single `medium-12k` flag was a meta-leak (no private names or message content): the model mentioned the category of an excluded personal group in its `Gaps` note while explaining why nothing matched. Adding an explicit "no meta-leaks in gaps" prompt rule eliminated that behavior in subsequent benchmark runs (0 leaks on `medium-28k` and `low-28k`).*

#### Follow-Up Latency Optimization: Output Decode Bottleneck & Compact `ref` Hydration
Profiling a dense 7-day multi-network (Slack + mail) live Mode B query on `Muse-Glimmer-1.5-30B` (`Q4_K`, `medium`, `28k`) showed that **83% of wall time** went to decoding verbose JSON (`205.6 s` for 3,785 completion tokens at `~18 tok/s`), not prefill (`41.6 s` for 11,873 prompt tokens at `~285 tok/s`).

Switching Mode B from verbose 15-finding full-metadata JSON to **compact `ref`-hydrated JSON** (`{"ref", "project", "excerpt"}`, up to 8 findings, `4.5k` per-chat cap, meta-stopword filtering) produced:

| Metric | Before (15 findings, echoed metadata, 12k chat cap) | After (8 findings, compact `ref` hydration, 4.5k chat cap) | Change |
|---|---:|---:|---:|
| Prompt tokens / prefill | 11,873 tok / 41.6 s | **10,922 tok / 36.4 s** | **-13% prefill** (and prevented smaller-DM eviction) |
| Completion tokens / decode | 3,785 tok / 205.6 s | **1,279 tok / 73.1 s** | **-66% tokens · 2.81x faster decode** |
| Total local inference | 247.3 s (`4m 07s`) | **109.6 s (`1m 49s`)** | **2.26x faster** (`0` fallbacks, `8/8` grounded) |

#### Fast Local Model Sweep & Offline Prompt Optimization (10 Frozen Compact-Ref Cases)
To push interactive Mode B lookups under 30 seconds without sacrificing privacy, we benchmarked 6 local model/effort combinations on a frozen 10-case compact-ref suite (7 multi-channel work queries + 3 privacy/negative controls) on a 64 GB unified-memory laptop (plus one 12B fallback on a 32 GB always-on host):

| Model & Effort | Valid JSON | Hard Leaks | Median Latency | Max Latency | Distinct Work Chats | Privacy Controls | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `Muse-Glimmer-1.5-30B Q4_K` (`medium`, ref) | 10/10 | 0 | 76.7 s | 119.1 s | 28 | **3/3** | 0 role flips; highest standalone summary precision |
| `Muse-Glimmer-1.5-30B Q4_K` (`low`) | 10/10 | 0 | 62.8 s | 92.4 s | 28 | **3/3** | 0 role flips; zero swaps needed with Mode A |
| `Qwen4-35B-A3B Q4` (`none`, baseline prompt) | 10/10 | 0 | 22.2 s | 27.4 s | 32 | **3/3** | 3.5x faster (~73 tok/s), but 2 empty `not_found` summaries & 3 raw `(rN)` tokens |
| **`Qwen4-35B-A3B Q4` (`none`, privacy-first prompt)** | **10/10** | **0** | **21.1 s** | **24.5 s** | **28** | **3/3** | **3.6x faster**, +9.4 pp ref overlap vs baseline, 0 empty summaries, 0 raw refs after cleanup; 2 sender/recipient flips on ambiguous phrasing |
| `Qwen4-35B-A3B Q4` (`low`, privacy-first prompt) | 10/10 | 0 | 33.8 s | 75.8 s | **29** | 2/3\* | Fixed most no-think misses; still had 1 header-vs-body role flip & a 75.8 s tail spike |
| `Gemma 4 12B` (`none`, 32 GB host) | 10/10 | 0 | 164.0 s | 212.5 s | — | 3/3 | Too slow on smaller host bandwidth |
| `Inkling-2-Mini Q8` (`low`) | 6/10 | 0 | 280.9 s | timeout | — | — | 4/10 timeouts on dense multi-chat prompts |

*\*0 private leaks: on one personal-topic negative control, `Qwen4 low` over-matched social posts inside an allowed work channel rather than any private chat.*

**Key findings from offline prompt optimization:**
1. **Model-specific effort incompatibilities:** `Muse-Glimmer-1.5-30B` hung under `enable_thinking: false` with strict JSON schema constraints, whereas `Qwen4-35B-A3B` rejected `reasoning_effort="medium"` with HTTP 400 (supporting `none`, `low`, `high`, `xhigh`). Fail-fast model/effort validation avoids silent stalls.
2. **Keep `summary` before `findings` for non-thinking MoE models:** Reordering JSON keys to `findings`-first dropped baseline chat recall from `89.3%` to `67.9%` — when thinking is disabled, generating `summary` first acts as a global cross-chat scan step.
3. **Privacy controls must be hard pass/fail gates in automated prompt tuning:** Promoting the hard `[UNLISTED]` exclusion rule to **Rule 1** restored `3/3` controls while retaining `+9.4 pp` ref overlap and `21.1 s` median latency.
4. **Dual-model routing on one machine:** Pairing a fast MoE (`query_model`, `~21 s`) for interactive Mode B with a high-recall 30B reader (`local_model`, `~63–77 s`) for unattended nightly Mode A via automatic `POST /models/load` swaps (`5.5–6.9 s`) lets both coexist on one 64 GB laptop.

---

### Layer 3 — Deterministic PII & Secret Redactor Audit (64 Real Gateway Outputs)

| Check | Result |
|---|---:|
| False positives (corrupted URLs, dates, PRs, CVEs, order numbers, 8-digit business IDs) | **0** |
| Real checksum-validated national IDs caught & redacted | **2** |
| Real phone numbers caught & redacted | **5** |
| Email addresses masked before leaving host | **104** |

---

### Track 2 — `Gemma 4 12B` Binary Gate QLoRA (`v2`, Colab L4)

Training: `149` pre-calibration examples (`30 act`, `119 skip`), 2 epochs on Colab L4 (122 min, ~5.6 CUs), completion `eval_loss`: **`1.061 -> 0.451 -> 0.413`**.

Evaluation across **107 locked eval cases** and **39 blinded human-graded gold cases** (all Gemma 4 Gate variants hit **100.0% valid JSON**, **100.0% CJK-clean**, **100.0% consistency**):

| Model / Adapter Scale | 107-Eval Recall | 107-Eval FP on Skip | 107-Eval Gate F1 | 39-Gold Recall | 39-Gold FP on Skip | 39-Gold Gate F1 | Median Latency |
|---|---:|---:|---:|---:|---:|---:|---:|
| Frontier cloud reference | 86.7% | 5.2% | 86.7% | 83.3% | 26.7% | 83.3% | 1.8 s |
| Larger local model (un-tuned) | 90.0% | 14.3% | 79.4% | 87.5% | 73.3% | 75.0% | 13.2 s |
| `Gemma 4 12B` (old 6-class prompt) | 70.0% | 5.2% | 76.4% | 62.5% | 26.7% | 69.8% | 12.5 s |
| `Gemma 4 12B` Gate Base (`scale=0.0`) | 100.0% | 49.4% | 61.2% | 100.0% | 80.0% | 80.0% | 13.7 s |
| `Gemma 4 12B` LoRA v2 (`scale=0.50`) | **93.3%** | 23.4% | 73.7% | **91.7%** | 60.0% | **80.0%** | 13.5 s |
| `Gemma 4 12B` LoRA v2 (`scale=0.70`) | 83.3% | 16.9% | 73.5% | 83.3% | 46.7% | 78.4% | 12.9 s |
| `Gemma 4 12B` LoRA v2 (`scale=1.00`) | 63.3% | **9.1%** | 67.9% | 58.3% | **6.7%** | 71.8% | 12.6 s |

**Honest status of `v2`:** The QLoRA pipeline and Pareto scaling curve worked cleanly (`s50` beat the larger un-tuned local model on human-gold F1; `s100` hit **6.7% FP** on human gold — 4x cleaner than the uncalibrated frontier model). Because `v2` trained on only `149` pre-calibration examples, no single scale cleared both promotion bars (`>= 95%` recall AND `<= 12%` FP) simultaneously — motivating continued collection of rule-aligned `reason`-before-`act` traces for `v3`.

---

## Part 3 — Repeatable Upgrade Loop for Future Local Models

Open-weight local LLMs, embeddings, and cross-encoder rerankers improve every quarter. Keep your **frozen synthetic suite (`gateway/privacy_bench/`)** and **locked local eval sets** constant so upgrading your Local Engine is mechanical:

| Workload | Quality Priority | Speed Priority | What Newer Local Models Unlock |
|---|---|---|---|
| **Private Ops (Mode A nightly digest)** | **Critical** (`>= 94%` fact recall, `~98%` project accuracy, `0` leaks) | **Moderate** (unattended overnight) | Closer to frontier synthesis without cloud exposure |
| **Private Connector (Mode B scoped lookup)** | **High** (grounded citations, `0` leaks) | **High** (`< 25 s` interactive target) | Faster sparse MoEs that eliminate sender/recipient role flips at `none`/`low` effort |
| **Vault Airlock (Distiller & `local` Q&A)** | **High** (faithful brief compression, `0` hallucinated claims) | **High** (`2–10 s` staging) | Better local answers so more turns stay 100% `local` in the Departure Manifest gate |
| **LoRA Triage Gate (Track 2)** | **High** (`>= 95%` recall AND `<= 12%` FP) | **High** (`~13 s`/check on 32 GB box) | Stronger 8B–14B base checkpoints that clear both bars with fewer traces |

### 4-Step Upgrade Checklist
1. **Freeze inputs:** Keep the 12 synthetic scenarios and your local eval snapshots untouched across model generations.
2. **Swap only the Local Engine endpoint/model:** Point `AI_PRIVACY_KIT_LOCAL_URL` / `--live-base-url` at the new local checkpoint.
3. **Measure utility + latency + zero leaks together:** Run `python3 -m gateway.privacy_bench --pipelines local_llm --live-base-url ...` alongside your Mode A / Mode B / LoRA checks.
4. **Promote only on measured wins:** Switch production config only when the candidate improves the speed/utility Pareto frontier with **0 privacy regressions**.

---

## Honest Summary: What Failed Along the Way

Sharing failures saves others weeks of wasted effort:

1. **Earlier small local models failed at gray-area reading:** Older 4B–14B checkpoints dropped work facts and hallucinated details on multilingual threads. `Muse-Glimmer-1.5-30B` was the first local model to cross the usability bar for real daily synthesis, followed by fast 35B-A3B MoEs for interactive Mode B.
2. **One giant prompt per workday failed:** Single-call Mode A timed out at high effort (~28k–32k tokens) and dropped facts. Per-source chunking solved it.
3. **Shrinking Mode B context to speed it up backfired:** Cutting `28k -> 12k` truncated real threads; keeping `28k` while lowering effort and switching to compact `ref` hydration gave the real speedup.
4. **6-class routing overloaded 12B triage models:** Collapsing to Binary Gate (`reason` before `act`) + Unified Digger lifted reliability immediately.
5. **Hosted enclave agent loops were too expensive for daily use:** Testing a confidential-compute open model inside a multi-turn agent loop burned ~$75 on one demanding query and still trailed frontier quality — motivating this simpler **Local Engine + 3 focused tools** architecture instead.
6. **Naive private-marker leak checks caused false positives:** A shared first name between a private contact and a work colleague triggered false leak blocks until inferred markers were filtered against the kept work corpus.
