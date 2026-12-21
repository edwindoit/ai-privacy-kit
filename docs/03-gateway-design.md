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

### Mode B: Context Budget, Per-Chat Caps, Rich Filters, & Compact Ref Hydration
Mode B supports scoped CLI filters (`--net`/`--network` comma-separated or repeatable, repeatable `--chat`, `--contact`, `--from`/`--sender`, repeatable `--grep` with `|` OR-terms capped at `12` unique terms and locally deduplicated, plus opt-in `--include-ignored` / `--include-screened` / `--include-bulk`). Explicit `--chat` and `--contact` targets are checked fail-closed against `policy.private_chats` and `extra_private_markers` *before* touching the message source, and opt-in `--include-*` flags never bypass Layer-1 hard exclusions (private chats, bots, social channels, and automated robot mail stay dropped).

After deterministic filtering, Mode B groups surviving messages by chat, scores terms with per-chat inverse document frequency (stripping prompt-instruction filler words like `include`, `exact`, `dates`, `channels`, `senders`, `key`, `points`, `blockers`, and `steps` while retaining short version tags like `v2` / `v6` and hyphenated subterms), and packs under `query_char_budget` (default **28,000 chars**). Multi-word `--grep` and `--person` phrases are evaluated per message field (so phrases never match across sender/subject/body boundaries) and kept separate from tokenized question terms so unlisted chats cannot be admitted by partial word splits.

Four key benchmark findings shaped these defaults:
1. **Do not shrink total context, but cap each chat:** Cutting the total Mode B budget from `28k` to `12k` dropped recall from **78% -> 55–61%**, yet letting two verbose channels consume 12k each inside `28k` evicted smaller high-signal DMs. Setting `query_multi_chat_char_cap` to **4,500 chars** (with tail-budget trimming) lets 6–8 top chats fit cleanly inside `28k`. Unlisted DMs require a strong exact non-version/person/grep match and are always excluded on zero-signal queries.
2. **Tune reasoning effort, output tokens, AND model choice:** Dropping effort from `high` to `medium` on a 30B dense reader at full `28k` cut median latency **1.59x** overall (`187 s -> 117.3 s`) and **2.3x** on focused work queries (`4.9 min -> 2.1 min`), while improving focused recall (**90.2%**) and project accuracy (**98.3%**). Profiling busy multi-chat runs showed **~83% of wall time was output JSON decoding**, not prefill — so prompting for **up to 8 high-signal items** (`<= 180`-char excerpt / `<= 650`-char summary guidance; Markdown rendering caps at `240` / `1,200` chars) and moving redundant metadata out of the model's JSON cuts local inference **>2x further**. Pairing Mode B with a sparse MoE model (`effort="none"` via `chat_template_kwargs: {"enable_thinking": false}`, or `effort="low"` for light reasoning) cuts interactive latency to **~21–34 s**.
3. **Compact short prompt refs -> opaque hydrated citations & double-pass summary cleanup:** Instead of making the local model read and echo long raw/hashed IDs plus 8 structural metadata fields per finding, the Mode B prompt tags each line with a short sequential ref (`ref=r1`, `r2`, ...) and redacts complete sender/chat/subject/body fields before clipping. The model returns only `{"ref", "project", "excerpt"}`. `validate_and_ground_query()` drops unknown or duplicate refs, caps at 8 findings, reconstructs trusted metadata (`network`, `workspace`, `chat`, opaque `chat_<12hex>`, opaque `msg_<12hex>`, `ts`, `sender`, `mine`) strictly from the matched source `Message`, and constrains `project` to configured project IDs. Because non-thinking models occasionally echo a prompt ref like `(r4)` inside prose `summary`, `run_query()` runs **redact → strip standalone known `(rN)` refs → redact**: Pass 1 preserves redaction on all original tokens, cleanup strips only standalone refs bounded by whitespace/punctuation (preserving bare `r4`, unrelated revision tags like `(r12)`, and never splitting or gluing tokens), and `finalize_output()` runs Pass 2 `redact_canonical()` plus the final fail-closed leak guard across both JSON and Markdown.
4. **Privacy-first prompt ordering & parsed-JSON leak checks:** Putting the hard `[UNLISTED]` exclusion rule **first** (Rule 1, ahead of recall instructions) prevents high-recall phrasing from tempting fast non-thinking models to include unlisted non-work chats. After the bounded client strips `<think>` blocks and parses JSON, both Mode A chunks and Mode B responses run `assert_no_leaks()` on the complete parsed JSON *before* schema normalization drops unexpected keys (and again after hydration and redaction). The prompt forbids mentioning the existence or category of excluded personal chats/emails in `uncertain_or_missing`, requires a non-empty summary when `answered: false`, and omits Layer-1 private drop counts from cloud-facing outputs (available locally via `policy-check` or `--audit-stats` on `stderr`).

### Dual-Model Routing & Automatic Mode A Swap (`local_llm.query_model`)
On a single-slot local router (`llama-server --models-max 1`), Mode A and Mode B have different speed/accuracy sweet spots:
- Keep a **fast MoE model** (`local_llm.query_model`, e.g. `~21–34 s`) loaded by default for interactive on-demand Mode B lookups.
- When scheduled Mode A (`daily`) runs with non-empty chunks and `local_llm.auto_swap_models = true`, `run_daily()` calls `client.preload_model(local_model)` (`POST /models/load`, with a 1-token wake fallback on `sleeping` or HTTP 404/405), extracts the daily chunks with the high-recall reader, and restores `query_model` in a `finally:` block (skippable via `--no-restore`).

### Multi-Day Downstream Agents: Archived Digests + Sanitized Live Delta
Multi-day routines (such as weekly reviews or task-board cleanup across 14–21 days) should **not** sweep raw inboxes directly:
1. Load already-sanitized **Mode A daily archive files** (`YYYY-MM-DD.json`) for every finished day, re-validating schema completeness, date bounds, and chat identity against current policy.
2. Fetch **only uncovered windows** (today's live delta or days without an archive) strictly from allowed work channels, listed work chats, and work-filtered mail — applying Layer-1 filters, PII redaction, and chat-ID scrubbing.
3. Enforce a **pre-scrub blocked-ID check** on retained raw fields before scrubbing legitimate cross-channel work room IDs (such as work-channel room permalinks), so neither same-row nor cross-row ID scrubbing can mask a private or dropped personal chat ID.

---

## Bounded Local Client & Fail-Closed Guards

### Bounded Text-Only Client (`gateway/llm_client.py`)
- **Network boundary:** Only allows `localhost`, loopback (`127.0.0.1`, `::1`), or Tailscale CGNAT (`100.64.0.0/10`) unless `allow_any_host=True` is passed explicitly.
- **No tools:** Never sends a `tools` field and rejects any response containing `tool_calls` or `function_call`.
- **Truncation & thinking safety:** Rejects `finish_reason != "stop"`, strips completed `<think>...</think>` blocks, rejects unclosed `<think>` blocks as truncated reasoning, and supports `effort="none"` (`chat_template_kwargs: {"enable_thinking": false}`, omitting `reasoning_effort`) alongside `low` / `medium` / `high`.
- **Router preload & safe diagnostics:** `preload_model()` queries `/v1/models` (validating response container types), loads unloaded models via `POST /models/load`, wakes `sleeping` models with a 1-token completion, and reports fixed error categories without echoing raw server strings or credentials.
- **Fail-closed unavailability (no cloud fallback in Phase 1):** Unavailable local servers raise `GatewayUnavailableError` (CLI exit code `75`). This reference implementation does not send prompts to a cloud fallback. If you add an explicit wait-and-fallback path in your own deployment, you must run `redact_pii_and_secrets()` on the prompt before sending it and stamp a visible fallback notice in the output.

### Post-Inference Fail-Closed Leak Guard (`gateway/redactor.py`)
After Layer-3 PII redaction and Markdown rendering, `assert_no_leaks()` scans both the full serialized JSON and the rendered Markdown against:
1. Every hard-excluded `chat_id`
2. Every explicitly configured `extra_private_markers` entry (always mandatory; never collision-suppressed)
3. **Collision-safe inferred markers** derived from excluded private chat display names (`compute_private_markers()`). Inferred tokens that legitimately appear inside explicitly trusted work channels or listed work chats (never personal mail or unlisted DMs) are skipped so a shared first name between a private contact and a work colleague does not cause false-positive blocks.

If any marker or ID matches, the gateway raises `PrivacyLeakError` (exit `2`), blocks output and archive writes, and reports only the **counts** — never echoing private strings into error logs.

---

## Agent Shell Guardrail Pattern: Block Broad Raw Inbox Sweeps

Even with a strong local privacy gateway in place, cloud coding agents that hold shell access to a raw local inbox CLI (for example `inbox-cli messages --since 7d` or `inbox-cli messages --grep "invoice"`) will often fall back to broad raw sweeps when they need multi-network or multi-term lookups. A single unfiltered sweep pulls personal chats, consumer emails, IBANs, and auth links straight into the cloud model's context — completely bypassing Layer-1 exclusions and Layer-3 redaction.

Pair **Mode B CLI filter parity** with a lightweight **pre-tool shell guardrail** (for example a `PreToolUse` command hook or CLI prefix rule in your agent runtime):

1. **Deny broad raw sweeps:** Reject raw inbox message commands that omit an explicit single-chat target (such as `inbox-cli messages --since 7d`, `inbox-cli messages --net slack`, `inbox-cli messages --from me`, or `inbox-cli messages --grep "Atlas"`).
2. **Redirect to scoped gateway queries in the denial reason:** Tell the agent the exact replacement command so it succeeds on the next turn without trying workarounds:
   ```text
   Blocked: broad raw inbox sweeps bypass privacy filtering and PII redaction.
   Use `privacy-gateway query --config config.local.toml --q "Atlas rollout status" \
     --net slack,mail --grep "Atlas|warehouse sync" --days 14` instead,
   or pass `--chat <verified-work-chat-id>` for one known work chat.
   ```
3. **Keep narrow, safe operations unblocked:** Allow read-only metadata/help commands (`inbox-cli chats`, `inbox-cli count`, `inbox-cli messages --help`) and, where your workflow permits, explicitly scoped single-chat lookups (`inbox-cli messages --chat <verified-work-chat-id> --last 5`).
4. **Match wrapper and inline forms:** Parse shell arguments properly so hooks also catch script-runner invocations (for example `node /path/to/inbox-cli.mjs messages ...`), option reordering, and inline `--flag=value` syntax rather than checking only a literal command prefix.
5. **Treat shell hooks as defense in depth, not the sole boundary:** Shell guardrails steer well-behaved agents away from raw inbox dumps; hard privacy enforcement must always remain inside the gateway's Layer-1 policy filter (`gateway/policy.py`), fail-closed `--chat`/`--contact` refusal, and Layer-3 leak guard (`gateway/redactor.py`).
