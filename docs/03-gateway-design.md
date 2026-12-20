# 03 — Local Privacy Gateway Design (Mode A & Mode B)

The local privacy gateway (`gateway/`) replaces direct cloud sweeps over raw inboxes with two read-only access patterns: **Mode A** for complete nightly work digests and **Mode B** for focused on-demand lookups.

---

## Why Two Modes?

Cloud agents ask two fundamentally different kinds of questions:

| Pattern | Example Agent Job | Why One Mode Fails Both | Gateway Mode |
|---|---|---|---|
| **Broad historical context** | End-of-day summary, time tracking, weekly planning, 21-day task board cleanup | Running a live local LLM over 14–21 days of raw multi-channel history is slow and drops recall when too many messages compete for one context window. | **Mode A (`daily`)** runs once per finished day, chunks cleanly by source, and saves a sanitized 30-day archive on disk (`0600`). Downstream multi-day agents just read those clean Markdown/JSON files in milliseconds! |
| **Narrow live lookup** | *"What did Priya say about the Beacon go-live date?"* or *"Any unanswered emails on Atlas this week?"* | Waiting for tonight's daily digest is too late, and scanning every chat is unnecessary. | **Mode B (`query`)** applies tight filters + lexical ranking under a bounded char budget (~28k chars) and returns grounded, cited findings. |

---

## Layer 1: Deterministic Policy Filter (`gateway/policy.py`)

Before any AI sees a single token, plain Python drops everything that can be decided with 100% certainty:

1. **Fail-closed config loading (`gateway/config.py`):** Refuses to start if any `chat_id` is duplicated or listed in both `work_chats` and `private_chats`. Matches private exclusions by **stable `chat_id`**, not mutable display names.
2. **Hard-excluded private chats:** Family, partner, close friends, medical/personal groups — completely removed.
3. **Slack bots & channel join/leave noise:** `slackbot`, `[bot]` senders, `"X has joined the channel"`.
4. **Social channels:** `#off-topic`, `#random`, `#lunch`, `#social` (configurable).
5. **Service chats:** Bridge bots and platform update notifications.
6. **Automated & calendar mail:** `noreply@`, `mailer-daemon`, out-of-office replies, calendar accept/decline/update blasts — **with one important exception:** active collaborative document comments (for example, `comments-noreply@docs.google.com` or `drive-shares-dm-noreply@google.com`), because those often contain real review requests from colleagues.

---

## Layer 2: Local Reader Design (`mode_a.py` & `mode_b.py`)

### Mode A: Why Per-Source Chunking Matters
In early v1 benchmarks, stuffing an entire busy workday (Slack workspaces + WhatsApp/Telegram + email) into a single local LLM call caused context overload, timeouts at high reasoning effort, and missed work facts.

Splitting Mode A into **per-source chunks** (work channels, direct/group chats, and mail, each capped at ~25,000 chars) solved both problems:
- Each chunk stays around **8k–12k tokens**, well inside the sweet spot of a 30B local model.
- Each chunk uses a dedicated section schema (`{"work_channels": [...]}`, `{"direct_and_group_chats": [...]}`, `{"mail": [...]}`), then merges and validates strictly into one canonical digest.
- Recall jumped to **94.0%** with **0 timeouts** and **0 leaks**.

### Tiered Trust Inside the Prompt
Not all chats carry equal privacy risk. The gateway tags every message explicitly before local inference:
- **`[WORK]` / `[LISTED WORK CHAT]` -> High Recall:** Preserve every substantive decision, date, version, commitment, and open question in 1–3 fact-dense sentences.
- **`[UNLISTED]` (unknown WhatsApp/Telegram DMs & groups) -> Strict High Precision:** Include *only* if the messages explicitly reference a configured work project, client, or company operation. Omit all casual life, social, or personal chatter.
- **Email:** High recall on clearly work/business emails; strict omission of personal banking, health, family, shopping, and travel emails.

### Compact Project Cheat Sheet
Rather than dumping an entire wiki into the prompt, `build_project_cheat_sheet()` injects a compact 1-line-per-project reference (exact ID, aliases, channels, key people, and disambiguation rules). This drove project-attribution accuracy to **~98%** locally.

### Mode B: Context Budget & Effort Tuning
Mode B ranks post-filtered messages with query-term + person weighting and packs up to `query_char_budget` (default **28,000 chars**).

Two key benchmark findings shaped these defaults:
1. **Do not shrink context too aggressively:** Cutting the Mode B payload budget from `28k` to `12k` dropped recall from **78% -> 55–61%** because relevant messages got truncated before the local model saw them.
2. **Tune reasoning effort instead:** Dropping effort from `high` to `medium` while keeping the full `28k` payload cut median latency **1.59x** overall (`187 s -> 117.3 s` across all 11 cases) and **2.3x** on focused work-task queries (`4.9 min -> 2.1 min`), while improving focused work recall (**90.2%**) and project accuracy (**98.3%**).
3. **Opaque source-scoped citations & metadata reconstruction:** Because raw source IDs often embed phone numbers or email addresses (and IDs can collide across networks), Mode A and Mode B assign unique opaque hashed references (`chat_<12hex>`, `msg_<12hex>` scoped by network/workspace/chat/id). `validate_and_ground_query()` drops hallucinated refs, reconstructs trusted metadata (`network`, `workspace`, `chat`, `chat_id`, `ts`, `sender`, `mine`) strictly from the matched source `Message`, constrains `project` to configured project IDs, and runs `redact_canonical()` across every output string field.
4. **No meta-leaks or private counts in cloud output:** The prompt forbids mentioning the existence or category of excluded personal chats/emails in `uncertain_or_missing`, and cloud-facing Markdown/JSON outputs omit Layer-1 private drop counts (available locally via `policy-check` or `--audit-stats` on `stderr`).

---

## Bounded Local Client & Fail-Closed Guards

### Bounded Text-Only Client (`gateway/llm_client.py`)
- **Network boundary:** Only allows `localhost`, loopback (`127.0.0.1`, `::1`), or Tailscale CGNAT (`100.64.0.0/10`) unless `allow_any_host=True` is passed explicitly.
- **No tools:** Never sends a `tools` field and rejects any response containing `tool_calls` or `function_call`.
- **Truncation & thinking safety:** Rejects `finish_reason != "stop"`, strips completed `<think>...</think>` blocks, and rejects unclosed `<think>` blocks as truncated reasoning.
- **Fail-closed unavailability (no cloud fallback in Phase 1):** Unavailable local servers raise `GatewayUnavailableError` (CLI exit code `75`). This reference implementation does not send prompts to a cloud fallback. If you add an explicit wait-and-fallback path in your own deployment, you must run `redact_pii_and_secrets()` on the prompt before sending it and stamp a visible fallback notice in the output.

### Post-Inference Fail-Closed Leak Guard (`gateway/redactor.py`)
After Layer-3 PII redaction and Markdown rendering, `assert_no_leaks()` scans both the full serialized JSON and the rendered Markdown against:
1. Every hard-excluded `chat_id`
2. Every explicitly configured `extra_private_markers` entry (always mandatory; never collision-suppressed)
3. **Collision-safe inferred markers** derived from excluded private chat display names (`compute_private_markers()`). Inferred tokens that legitimately appear inside explicitly trusted work channels or listed work chats (never personal mail or unlisted DMs) are skipped so a shared first name between a private contact and a work colleague does not cause false-positive blocks.

If any marker or ID matches, the gateway raises `PrivacyLeakError` (exit `2`), blocks output and archive writes, and reports only the **counts** — never echoing private strings into error logs.
