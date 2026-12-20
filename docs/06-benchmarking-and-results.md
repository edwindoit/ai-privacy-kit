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

## Real-World Results (Anonymized Numbers)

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

## Honest Summary: What Failed Along the Way

Sharing failures saves others weeks of wasted effort:

1. **Earlier local models failed at gray-area reading:** Multiple earlier attempts with smaller/older open models produced bad recall, hallucinated details, and poor multilingual nuance. `Muse-Glimmer-1.5-30B` was the first local model that crossed the usability bar for real daily inbox synthesis.
2. **One giant prompt per workday failed:** Single-call Mode A timed out at high effort (~28k–32k tokens) and dropped facts. Per-source chunking solved it.
3. **Shrinking Mode B context to speed it up backfired:** `12k` chars cut relevant messages; keeping `28k` and dropping reasoning effort to `medium` was the real win.
4. **6-class routing overloaded 12B triage models:** Collapsing to Binary Gate (`reason` before `act`) + Unified Digger lifted reliability immediately.
5. **Attested TEE enclave agent loops were too expensive for daily use:** Testing an attested enclave open model on one demanding multi-turn agent query cost ~$75 and still lagged frontier quality — motivating this hybrid data-minimization approach instead.
6. **Naive private-marker leak checks caused false positives:** A shared first name between a private contact and a work colleague triggered a false leak block until markers were filtered against the kept work corpus.
