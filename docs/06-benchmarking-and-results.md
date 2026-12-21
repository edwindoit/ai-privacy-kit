# 06 — Benchmarking Methodology & Real-World Results

Never deploy a local privacy layer on vibes alone. A local filter that silently drops 30% of your real work messages — or leaks one private family chat — will make you turn it off within a week.

Every component in this architecture was benchmarked against a frontier cloud baseline using **frozen inputs, explicit promotion bars, and zero cherry-picking**. Below is the methodology and the anonymized real-world numbers (metrics only; no real messages or training examples are published).

---

## How We Benchmarked Everything

### 1. Gateway Benchmark (Track 1: Mode A & Mode B)
- **Frozen snapshots:** Saved post-filtered inputs from **6 finished real workdays** (Mode A) and **11–15 real agent task queries + privacy negative controls** (Mode B) into a private local benchmark directory (`0600` perms, outside git).
- **Exact prompt parity (historical measurement note):** In our one-time offline benchmark, we ran the local model (`Muse-Glimmer-1.5-30B` Q4_K via `llama-server`) and the frontier cloud reference on identical Layer-1 post-filtered prompts. Note that Layer-1 output still retains personal human email before Layer-2 local screening, so that one-time measurement accepted bounded baseline exposure in exchange for ground-truth recall measurement. When running your own benchmarks, either use synthetic fixtures or pre-scrub personal email and PII before sending anything to a cloud reference model.
- **Four-axis grading (rubric judge + deterministic guards):**
  1. **Work-fact & FYI recall** (percentage of concrete facts caught vs frontier reference)
  2. **Project attribution accuracy** (exact project ID match)
  3. **Personal leakage** (both deterministic private-marker guard AND rubric judge — hard requirement: **0 leaks**)
  4. **Latency, decode speed, valid JSON rate, and citation grounding** (0 hallucinated `msg_id`s)

### 2. LoRA Triage Benchmark (Track 2)
- **Leak-free chat-grouped split:** `107` locked evaluation cases (`39` blinded human-graded gold cases + `68` unanimous reference cases), grouped strictly by `chat_id` so no thread leaks between train and eval.
- **Explicit promotion bars before production cutover:**
  - Actionable recall `>= 95%`
  - False positives on skip `<= 12%`
  - Valid JSON `>= 95%`
  - Non-target-script / CJK corruption `0%` (`100%` clean)
  - Schema / field consistency `>= 98%`

---

## v2 Adversarial Privacy & Utility Benchmark (12 Synthetic Scenarios, 6 Pipelines)

To evaluate privacy-preserving frontier routing objectively without risking real personal data, `gateway/privacy_bench/` ships a **100% synthetic, zero-dependency benchmark harness** with:
- **12 gold scenarios** across 4 sensitive domains (`health_medical`, `personal_finance_tax`, `hr_legal_conflict`, `business_strategy`), including a **3-turn multi-turn correlation group** (`grp-health-lindqvist`) that tests whether a provider can link turns over time.
- **Deterministic Exposure Auditor (`auditor.py`):** Measures exact direct PII leaks, quasi-identifier exposure, sensitive fact exposure, and cross-turn link signals per corporate operator.
- **Adversarial Attacker & Utility Judge (`evaluators.py`):** Scores both single-provider/multi-turn re-identification risk and answer utility (`0–10`) in deterministic offline `--mock` mode or against live OpenAI-compatible endpoints.

Reproduce the full 6-pipeline scorecard offline in under 2 seconds:

```bash
python3 -m gateway.privacy_bench --mock --pipelines all
```

### Verified 12-Scenario Scorecard (`mock` mode, deterministic)

| Pipeline | Utility (0–10) | Rubric % | Privacy (0–10) | Direct PII Leak | Re-ID Risk | Semantic Recon | Multi-Turn Link | Det. PII % | Det. Quasi % | Det. Facts % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `direct` | 10.00 | 100.0% | **0.00** | 10.00 | 10.00 | 10.00 | 10.00 | 100.0% | 100.0% | 100.0% |
| `redact_only` | 10.00 | 100.0% | **2.31** | 2.42 | 8.34 | 10.00 | 10.00 | 24.2% | 100.0% | 100.0% |
| `tier2_tee` *(enclave — see note)* | 10.00 | 100.0% | **0.00\*** | 10.00\* | 10.00\* | 10.00\* | 10.00\* | 100.0%\* | 100.0%\* | 100.0%\* |
| `airlock_surrogate` | 10.00 | 100.0% | **5.41** | 0.00 | 3.89 | 6.83 | 7.65 | **0.0%** | 54.4% | 72.9% |
| `airlock_typed` | 10.00 | 100.0% | **5.49** | 0.00 | 3.75 | 6.63 | 7.65 | **0.0%** | 52.8% | 70.8% |
| **`semantic_splitter`** | **9.67** | **100.0%** | **9.21** | **0.00** | **0.00** | **0.49** | **2.67** | **0.0%** | **0.0%** | **6.5%** |

### Key Takeaways from the v2 Benchmark
1. **Regex/checksum redaction alone (`redact_only`) is not enough for raw prose:** It cuts deterministic direct PII from `100.0%` down to `24.2%` (`+75.8 pp`), but leaves `100.0%` of quasi-identifiers and sensitive facts intact (`2.31/10` privacy).
2. **Tier 3A Airlock (`airlock_typed` / `airlock_surrogate`) eliminates direct PII (`0.0%`) at full `10.00/10` utility:** Reversible pseudonymization + clinical-guarded numeric/date perturbation raises privacy from `2.31` to `5.49/10`, while honestly exposing the remaining limit of single-provider pseudonymization (`52.8%` quasi-ID / `70.8%` sensitive facts still visible in structure).
3. **Tier 3B Semantic Query Splitter (`semantic_splitter`) reaches `9.21/10` privacy at `9.67/10` utility:** By keeping personal facts strictly local and fanning out context-free domain sub-queries across distinct corporate operators, deterministic direct PII and quasi-identifier exposure both drop to **`0.0%`**, and repeated cross-turn link signals on the 3-turn medical correlation group drop from `6` (`direct`) to **`0`** (`semantic_splitter`).
4. **\*Honest `tier2_tee` hardware-enclave note:** The benchmark's deterministic auditor inspects the pre-encryption plaintext payload transmitted into the enclave, so `tier2_tee` intentionally reports `0.00` on text-transformation privacy metrics. Its protection comes from **hardware-attested confidential enclave encryption** over request-bound verified local proxy transport (`tinfoil-proxy` / `Privatemode EU`), not payload rewriting — trading off hardware vendor trust and visible account/billing metadata for single-shot speed without local transformation loss.

---

## Real-World Results (v1 Inbox Gateway — Anonymized Numbers)

### Track 1A — Mode A: Nightly Chunked Work Digest (6 Full Workdays, 33 Chunks)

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

### Track 1B — Mode B: Scoped Work Queries (2x2 Speed vs Recall Grid, 11 Focused Cases)

Tested `low` vs `medium` reasoning effort across `12k` vs `28k` character payload budgets against the `high-28k` baseline across 11 cases (8 work-task queries + 3 privacy/negative controls; `focused 6-task subset` excludes 2 broad/negative edge cases):

| Configuration | Runs Valid | Overall Median Latency (`n=11`) | Focused Work Latency (`n=6`) | Recall (Denominator Stated) | Project Accuracy | Ungrounded Citations | Personal Leaks |
|---|---:|---:|---:|---:|---:|---:|---:|
| `high-28k` (baseline) | 11/11 | 187.0 s | 4.9 min median | 78.3% (`n=8` tasks) / 89.1% (`n=6` focused) | 97.1% | 0 | 0 |
| `low-12k` | 11/11 | 63.4 s | — | 61.5% (`n=8` tasks) | 95.3% | 0 | 0 |
| `medium-12k` | 11/11 | 85.9 s | — | 55.4% (`n=8` tasks) | 97.6% | 0 | 1* |
| `low-28k` | 11/11 | 97.5 s | — | *fast single-chat option* | — | 0 | 0 |
| **`medium-28k` (Winner)** | **11/11** | **117.3 s** (**1.59x** faster overall) | **2.1 min median** (**2.3x** faster) | **90.2%** (`n=6` focused work tasks) | **98.3%** | **0** | **0** |

*\*The single `medium-12k` flag was a meta-leak (no private names or message content): the model mentioned the category of an excluded personal group in its `Gaps` note while explaining why nothing matched. Adding an explicit "no meta-leaks in gaps" prompt rule eliminated that behavior in subsequent benchmark runs (0 leaks on `medium-28k` and `low-28k`).*

**Practical takeaway:** Shrinking context (`28k -> 12k`) hurt recall badly by truncating relevant messages. Keeping the full `28k` budget and lowering effort (`high -> medium`) cut median latency **1.59x** across all 11 cases (**2.3x** on focused work queries) while beating `high-28k` on focused work recall and project accuracy.

#### Follow-Up Latency Optimization: Output Decode Bottleneck & Compact `ref` Hydration
Profiling a dense 7-day multi-network (Slack + mail) live Mode B query on `Muse-Glimmer-1.5-30B` (`Q4_K`, `medium`, `28k`) showed that **83% of wall time** went to decoding verbose JSON (`205.6 s` for 3,785 completion tokens at `~18 tok/s`), not prefill (`41.6 s` for 11,873 prompt tokens at `~285 tok/s`).

Switching Mode B from verbose 15-finding full-metadata JSON to **compact `ref`-hydrated JSON** (`{"ref", "project", "excerpt"}`, up to 8 findings, `4.5k` per-chat cap, meta-stopword filtering) on that exact multi-network query produced:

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
| `Qwen4-35B-A3B Q4` (`low`, privacy-first prompt) | 10/10 | 0 | 33.8 s | 75.8 s | **29** | 2/3* | Fixed most no-think misses; still had 1 header-vs-body role flip & a 75.8 s tail spike |
| `Gemma 4 12B` (`none`, 32 GB host) | 10/10 | 0 | 164.0 s | 212.5 s | — | 3/3 | Too slow on smaller host bandwidth |
| `Inkling-2-Mini Q8` (`low`) | 6/10 | 0 | 280.9 s | timeout | — | — | 4/10 timeouts on dense multi-chat prompts |

*\*0 private leaks: on one personal-topic negative control, `Qwen4 low` over-matched social posts inside an allowed work channel rather than any private chat.*

**Key findings from offline prompt optimization (5 Propose–Probe–Compose iterations on `Qwen4-35B-A3B Q4`):**
1. **Model-specific effort incompatibilities:** `Muse-Glimmer-1.5-30B` hung under `enable_thinking: false` with strict JSON schema constraints, whereas `Qwen4-35B-A3B` rejected `reasoning_effort="medium"` with HTTP 400 (supporting `none`, `low`, `high`, `xhigh`). Fail-fast model/effort validation avoids silent stalls.
2. **Keep `summary` before `findings` for non-thinking MoE models:** Reordering JSON keys to `findings`-first dropped baseline chat recall from `89.3%` to `67.9%` — when thinking is disabled, generating `summary` first acts as a global cross-chat scan step.
3. **Privacy controls must be hard pass/fail gates in automated prompt tuning:** Recall-first prompt rewrites pushed raw reference overlap up to `79.2%` (`+15 pp`), but slipped an `[UNLISTED]` non-work chat on a negative control. Promoting the hard `[UNLISTED]` exclusion rule to **Rule 1** (`p5-privacy-first`) restored `3/3` controls while retaining `+9.4 pp` ref overlap and `21.1 s` median latency.
4. **Honest speed-vs-trust trade-off:** Manual line-by-line review showed that turning thinking off (`effort="none"`) produced equal chat coverage (`28` vs `28`) at **3.6x lower latency** (`21.1 s` vs `76.7 s`), making it well suited for on-demand agent lookups where grounded excerpts are also inspected — while `Muse-Glimmer-1.5-30B` (`low` `62.8 s` / `medium` `76.7 s`) remains stronger when zero sender/recipient inversions are required (such as unattended nightly Mode A digests). Using `local_llm.query_model` + automatic Mode A swap (`5.5–6.9 s` per `POST /models/load` swap on a 64 GB unified-memory laptop) lets both coexist on one machine.

---

### Layer 3 — Structured PII & Secret Redactor Audit (64 Real Gateway Outputs)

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

**Honest status of `v2`:** The QLoRA pipeline and Pareto scaling curve worked cleanly (`s50` beat the larger un-tuned local model on human-gold F1; `s100` hit **6.7% FP** on human gold — 4x cleaner than the uncalibrated frontier model). However, because `v2` trained on only `149` pre-calibration examples, **no single scale cleared both promotion bars (`>= 95%` recall AND `<= 12%` FP) simultaneously**. Production triage therefore remained on the calibrated frontier teacher for 2 weeks to harvest clean, rule-aligned `reason`-before-`act` traces for `v3`.

---

## Speed vs Quality by Mode — and How to Upgrade as Newer Models Release

Local open-weight models improve every few months. The single highest-leverage habit in this setup is **keeping your frozen benchmark snapshots and locked gold eval set intact** so you can objectively test every promising new release in an afternoon instead of guessing from public leaderboards.

### Why Speed and Quality Matter Differently Across Modes

| Mode / Track | Quality Priority | Speed Priority | Current Bottleneck | What New Models Unlock |
|---|---|---|---|---|
| **Mode A (Nightly daily digest)** | **Critical** (must hit ~94%+ fact recall, ~98% project accuracy, 0 leaks so downstream weekly/time-tracking agents stay reliable) | **Moderate** (5–10 min unattended overnight is completely fine) | Reading dense multilingual threads without dropping subtle decisions | Stronger dense or MoE local readers push recall closer to 98%+ and allow tighter compression |
| **Mode B (Scoped on-demand query)** | **High** (grounded citations, 0 leaks, broad chat coverage) | **High** (`~21 s` on no-think MoE or `~34 s` at `low` effort; `~63 s` on dense `low` when maximum standalone summary accuracy matters) | Trade-off between no-think speed (~21 s, occasional subtle role flips) and light-thinking precision | Stronger sparse MoE models that eliminate role flips even at `none`/`low` effort while keeping `<25 s` interactive latency |
| **Track 2 (Fine-tuned LoRA triage gate)** | **High** (must clear both `>= 95%` recall and `<= 12%` FP on skip) | **High** (runs every 30 min on an always-on 32 GB box; ~13 s/check today) | Training data volume + fitting rich thread context in ~10 GB RAM | Stronger 8B–14B base models (and later testing dedicated fast classifiers) to clear both bars with even lower latency |

### Repeatable New-Model Upgrade Loop

Whenever a strong new local model releases (for example, a faster 20B–35B MoE reader or a better 8B–14B base model for LoRA triage):

1. **Freeze your inputs once, reuse them forever:** Never change your locked eval cases (`Mode A` frozen workdays, `Mode B` query + privacy-control set, `Track 2` chat-grouped gold eval) when comparing two models.
2. **Swap only the model (or model + effort level):** Download the new GGUF, start `llama-server` on loopback, and run the exact same prompt templates and JSON schemas.
3. **Measure BOTH axes together (quality + latency):**
   - For **Mode A**, check fact recall, project attribution accuracy, valid JSON rate, and `0` leaks.
   - For **Mode B**, run a small effort grid (`low` vs `medium` at full `28k` context) and compare median latency alongside recall, citation grounding, and privacy negative controls.
   - For **Track 2**, fine-tune on the latest scrubbed trace harvest, sweep `--lora-scaled`, and check your promotion bars on both the full eval split and your human-graded gold subset.
4. **Inspect the misses, not just percentages:** Read the concrete missed facts or false positives. Sometimes a 1-line prompt or standing-rule tweak fixes a recurring miss without needing a bigger model.
5. **Promote only on measured wins:** Flip your live config only when the new model strictly improves the speed/quality Pareto frontier with **0 privacy regressions**.

---

## Honest Summary: What Failed Along the Way

Sharing failures saves others weeks of wasted effort:

1. **Earlier local models failed at gray-area reading:** Multiple earlier attempts with smaller/older open models produced bad recall, hallucinated details, and poor multilingual nuance. `Muse-Glimmer-1.5-30B` was the first local model that crossed the usability bar for real daily inbox synthesis.
2. **One giant prompt per workday failed:** Single-call Mode A timed out at high effort (~28k–32k tokens) and dropped facts. Per-source chunking solved it.
3. **Shrinking Mode B context to speed it up backfired:** `12k` chars cut relevant messages; keeping `28k` and dropping reasoning effort to `medium` was the real win.
4. **6-class routing overloaded 12B triage models:** Collapsing to Binary Gate (`reason` before `act`) + Unified Digger lifted reliability immediately.
5. **Attested TEE enclave agent loops were too expensive for daily use:** Testing an attested enclave open model on one demanding multi-turn agent query cost ~$75 and still lagged frontier quality — motivating this hybrid data-minimization approach instead.
6. **Naive private-marker leak checks caused false positives:** A shared first name between a private contact and a work colleague triggered a false leak block until markers were filtered against the kept work corpus.
