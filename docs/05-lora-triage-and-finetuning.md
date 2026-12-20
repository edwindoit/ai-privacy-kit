# 05 — Fine-Tuned Local LoRA Triage Gate & QLoRA Playbook

The local gateway (Track 1) solves **reading and summarizing** messy multi-channel work history on a strong ~30B local model.

Track 2 solves a completely different problem: **a fast, always-on System-1 decision loop** that checks incoming messages every 30 minutes and answers one narrow question:

> *"Does this message or open thread actually need my attention right now?"*

Think of this as a **local Jev-style System-1 decision gate** (fast typed decision on a bounded item, rather than chatty open-ended text) running 24/7 on a 32 GB home box (~13 seconds per check) instead of burning frontier tokens on every incoming message.

---

## Why a Small LoRA Fits Triage — and Fails at Mode B

| Dimension | Track 2: Inbox Triage Gate (Good LoRA Fit) | Track 1: Mode B Scoped Search (Bad Small-LoRA Fit) |
|---|---|---|
| **Task shape** | Narrow binary judgment (`act: true \| false`) on **one** bounded thread (2k–6k tokens) | Open-ended reading comprehension across unseen multi-channel topics (15k–28k tokens) |
| **What LoRA learns** | Your personal taste, standing rules, and edge-case boundaries (e.g., *"ignore pure FYIs and side-offer nudges, act on direct asks and active Google Docs comments"*) | Cannot magically add strong multilingual comprehension to a weak 12B base model |
| **Runtime** | `Gemma 4 12B` (`Q6_K_XL`, ~10 GB) + 125 MB GGUF LoRA on an always-on 32 GB server (~13 s/check) | Needs a stronger ~30B reader (`Muse-Glimmer-1.5-30B` Q4_K) with prompt engineering + chunking |

**Key lesson:** Use a small fine-tuned LoRA to **encode your personal binary judgment rules fast**; use a stronger base reader when broad reading comprehension matters.

---

## Architectural Breakthrough: Binary Gate + Unified Digger

Early versions trained the local judge on a **6-class routing schema** (`none | simple | investigate | task | nudge | meeting`). That failed for two reasons:
1. Even strong frontier models disagreed on subtle boundary labels (`simple` vs `investigate` vs `task`).
2. Small 12B models wasted capacity guessing the downstream route instead of deciding the one thing that matters: **act or skip?**

Collapsing the architecture into **two stages** fixed the problem cleanly:

1. **Binary Gate (`reason` before `act`):** The local judge emits a single high-recall decision (`act: true | false`). Putting **`reason` before `act`** in the JSON schema forces the model to state the concrete evidence *before* committing to the boolean decision (free chain-of-thought even with `--reasoning off`!):
   ```json
   {
     "verdicts": [
       {
         "id": "item_01",
         "reason": "Direct question from client asking for SLA threshold approval before Friday.",
         "act": true,
         "urgency": "normal",
         "ask": "Approve Section 3 SLA thresholds in the onboarding checklist.",
         "suspicious": false,
         "suspiciousReason": ""
       }
     ]
   }
   ```
2. **Unified Digger (Frontier Agent):** Only items that pass the gate (`act: true`), satisfy explicit work-only scope checks, and pass Layer-3 deterministic PII/secret redaction launch a downstream frontier thread that auto-scales from a 1-line reply draft to deeper research, calendar checks, or task creation. Never escalate raw personal items or unredacted secrets directly to cloud APIs.

---

## End-to-End Fine-Tuning Playbook (Zero-to-GGUF LoRA)

### Stage 1: Capture Frozen Point-in-Time Traces
While a frontier teacher model still runs your live triage loop, log every judge call as a frozen point-in-time `(prompt, raw_output, parsed)` JSONL record:
- Write outside git and synced vaults (for example, external SSD or dedicated private folder with `0700` dir / `0600` file permissions).
- Make trace capture **fail-open** so a disk error never breaks the live triage routine.
- Split multi-item batches into single-item `(2k–6k token)` training records so every example fits comfortably within `8192` tokens.

### Stage 2: Blinded Human Gold Grading + Standing Rules
Never trust a frontier teacher blindly as ground truth — its default judgment will not match your personal taste on FYIs, group channels, or CC'd emails.
1. Build a **chat-grouped, leak-free split** (all messages from a given `chat_id` stay strictly in `train` OR `eval`, never both).
2. Generate a **blinded Markdown grading sheet** (hiding all model predictions) for your highest-disagreement cases (~35–50 items). Grade each item with two checkboxes (`[x] act` / `[ ] skip`) plus a short `Why:` note.
3. Distill recurring `Why:` notes into **5–8 explicit standing rules** injected into the live teacher's prompt.
4. Let the calibrated teacher collect ~2 weeks of live `reason`-before-`act` traces so your SFT dataset has both volume and rule alignment.

### Stage 3: Mandatory PII Scrub & Audit Gate Before Cloud GPU Upload
If you fine-tune on a cloud GPU (such as Google Colab L4) instead of a local GPU:
- **Never** upload raw traces or vault notes.
- Run every training and validation row through a deterministic PII & secret scrubber (same rules as [docs/04-pii-and-redaction.md](04-pii-and-redaction.md) plus name/identifier scrubbing for training data).
- Emit a `scrub-audit.json` report and require **`0` eval-split chat overlap** and **`0` PII leaks** before uploading `train.jsonl` / `valid.jsonl`.

### Stage 4: Completion-Only QLoRA Training on Colab L4 (22.5 GB VRAM)

Training a 12B model (`unsloth/gemma-4-12b-it`) on an 8,192-token context window on a single 22.5 GB L4 GPU hits several non-obvious traps. Every one of these fixes was earned the hard way:

| Hard-Won Gotcha | What Goes Wrong | Exact Fix |
|---|---|---|
| **1. `lm_head` fp32 OOM** | Calling `model(input_ids, labels=labels)` materializes a full `[1, 8192, 262144]` fp32 logits tensor (**8 GiB** for the tensor alone, pushing peak memory past **~15+ GB** during backward on top of model weights) and immediately OOMs an L4. | Run `base_model.model(...)`, slice `hidden` strictly where `shift_labels != -100` (completion tokens only — typically 50–150 tokens!), then project *only* those positions through `base_model.lm_head` + logit softcapping. Peak VRAM drops to **15.8 / 22.0 GB** at `8192` tokens! |
| **2. Unused multimodal towers** | `AutoModelForImageTextToText` loads `vision_tower` and `audio_tower` onto GPU even for text-only training. | Move `vision_tower`, `embed_vision`, `audio_tower`, and `embed_audio` to CPU right after loading and call `torch.cuda.empty_cache()`. |
| **3. LoRA target module scope** | Broad target lists accidentally attach adapters to vision/audio projections and break GGUF LoRA conversion. | Target **only** language-model layers with regex: `.*language_model\.layers\.\d+\.(self_attn\.(q\|k\|v\|o)_proj\|mlp\.(gate\|up\|down)_proj)$`. |
| **4. Chat template mismatch with `--reasoning off`** | `apply_chat_template(..., add_generation_prompt=False)` omits the thinking-turn boundary that `llama-server --reasoning off` emits at inference time, degrading LoRA quality. | Always build prompts with `apply_chat_template(msgs[:-1], tokenize=False, add_generation_prompt=True, enable_thinking=False)`, verify the boundary ends with `<\|turn>model\n<\|channel>thought\n<channel\|>`, and mask all prompt tokens with `-100`. |
| **5. Class imbalance (more skips than acts)** | Naive cross-entropy makes the LoRA over-predict `act: false`, crushing recall. | Apply a **2.0x actionable loss weight** (`w = 2.0 if actionable else 1.0`) and/or upsample actionable rows; track `eval_act_loss` and `eval_skip_loss` separately. |
| **6. Colab idle-reap kills detached processes** | Launching training with `subprocess.Popen` leaves the Jupyter kernel idle; Colab kills the VM after ~15 min even at 100% GPU utilization! | Always execute training **inside the active Jupyter kernel** with frequent `flush=True` progress logs (and immediately stop the VM once the GGUF downloads). |
| **7. Activation offloading for >8k sequences** | Prompts above 8,192 tokens push L4 close to 22 GB. | Enable pure `bf16` + `use_reentrant=False` gradient checkpointing + `enable_input_require_grads()`, and wrap forward/backward in `torch.autograd.graph.save_on_cpu(pin_memory=True)` if extending to 12k tokens. |

**Training hyperparameters that worked cleanly (`v2` on Colab L4):**
- Base: `unsloth/gemma-4-12b-it` (4-bit NF4 QLoRA, `bf16` compute, `AdamW8bit`)
- LoRA: `r=16`, `lora_alpha=32`, `lora_dropout=0.05`
- Schedule: `2` epochs, `grad_accum=8`, cosine LR `1.5e-4`, `6%` warmup, `actionable_weight=2.0`, `max_seq_len=8192`
- Runtime & cost: ~**122 minutes** total (~**5.6 Colab compute units** on L4 at `2.73 CU/hr`), dropping completion `eval_loss` smoothly from `1.061 -> 0.451 -> 0.413`.

### Stage 5: Convert Adapter to GGUF LoRA & Run Pareto Scaling Sweep

Convert the saved PEFT adapter directly to a ~125 MB GGUF LoRA using `llama.cpp`:

```bash
python3 llama.cpp/convert_lora_to_gguf.py \
  ./best-adapter \
  --base-model-id unsloth/gemma-4-12b-it \
  --outfile ./gemma4-12b-gate-lora.gguf \
  --outtype f16
```

Serve it locally on loopback (`127.0.0.1` only!) and sweep the LoRA scale factor with `--lora-scaled <path>:<scale>` (for example, `0.0`, `0.50`, `0.70`, `1.00`):

```bash
llama-server \
  -m ./gemma-4-12b-it-UD-Q6_K_XL.gguf \
  --lora-scaled ./gemma4-12b-gate-lora.gguf:0.70 \
  --host 127.0.0.1 --port 18080 \
  --reasoning off --cache-prompt --flash-attn on --ctx-size 32768 --jinja
```

**Why `--lora-scaled` is a superpower:** Base `Gemma 4 12B` (`scale=0.0`) is over-eager (100% recall, ~49% false positives), while full LoRA (`scale=1.0`) is ultra-conservative (~7–9% false positives, lower recall). Sweeping `scale` between `0.50` and `1.00` gives you a smooth, zero-retraining Pareto dial between recall and noise!

See the exact benchmark numbers in [docs/06-benchmarking-and-results.md](06-benchmarking-and-results.md).
