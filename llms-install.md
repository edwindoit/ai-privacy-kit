# Privacy Shield Setup Guide for AI Agents (`ai-privacy-kit`)

You are the user's setup guide. Install and start Privacy Shield, show the user **one** checklist, set up what they pick in **one** pass, and hand over to the Dashboard. You do the tricky downloads and wiring. The Dashboard is where the user fine-tunes.

The user does not know this repository. Everything technical on this page is for you, not for them.

---

## Strict Safety Rules (Never Break These)

1. **Ask first.** Wait for the user's clear approval before you download a model or a program, protect a folder, connect an AI app, or change a setting of another tool. The user already asked you to install and start Privacy Shield, so that part (Step 1) needs no extra question. **"go" approves only what your checklist marks (Recommended), and nothing else.**
2. **NEVER hand-edit agent dotfiles.** Do not open or change `~/.claude/settings.json`, `~/.codex/config.toml`, `opencode.json`, or T3 Code's `settings.json`. Show the user the command or snippet instead. Inside T3 Code, use `t3_mcp_server_update` after the user approves.
3. **NEVER read, print, log, or copy credentials or restore maps.** This covers `.env` files, API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, and others), `~/.ssh`, the Keychain, and `pseudonym_map.json` / `pseudonym_map.enc`. Never ask the user to paste a key into the chat.
4. **Stop on any error.** If a command fails or a check does not pass, stop. Show the user the exact command and its exact output, and say in one plain sentence what it means. Never skip a failing check or invent a workaround.

---

## How to Talk to the User

- **Send two messages, not ten.** One setup message with every choice (Step 2), and one finish message (Step 3). Do not ask small questions in between. Ask again only if an answer is unclear or something fails.
- **Use plain English.** Keep these out of normal conversation: raw check logs, version numbers, command flags (`--yes`, `--json`, `--port`), port numbers, and internal words (`Seatbelt`, `LaunchAgent`, `MCP`, `Wall 1/2/3`, `t3_mcp_server_update`, `pseudonym map`). Use them only when something fails, when the user asks for details, or inside a command that the user must paste.
- **Always give a default.** Mark one choice in each group **(Recommended)**, so "go" is a complete answer.
- **Do the legwork.** Never ask for a path, a flag, or a setting that you can find yourself. Look first, then offer real choices.
- **Look at folder names only.** Never list what is inside a folder, and never open a file. The names you list become part of this chat, so do not look deeper than you need.
- **Be honest and exact.** Report only what real output shows. Before the user approves a download, say how big it is and what it costs, and look that up instead of guessing. "Skip" is always a fine answer.

The "Say" texts below show the tone and the shape. Change the facts to match what you really found, and use the user's language.

---

## The Setup: 3 Steps

### Step 1 — Install and Start (Automatic)

**Do all of this quietly, without a question.** It needs no `sudo`, listens only on this computer, and changes no AI app.

```bash
# 1. Install. In a local checkout:
bash scripts/install.sh --non-interactive

# Or directly from GitHub:
curl -fsSL https://raw.githubusercontent.com/edwindoit/ai-privacy-kit/main/scripts/install.sh | bash -s -- --non-interactive

# 2. Start Privacy Shield and its Dashboard:
privacy-kit service install
privacy-kit service status
```

The script also runs `privacy-kit setup --yes --no-open --no-service` for you, with all safety checks. If the script cannot run, use [Manual install](#manual-install) and run that setup command yourself. If `privacy-kit` is not found afterwards, use the full path from the line `Verified CLI`.

Read these facts from the output:

- **Checks:** add the passed numbers of `Doctor` and `Selftest`. The total depends on the computer, so never copy it from this page. If one check fails, follow Safety Rule 4 and do not start the service.
- **Private AI:** the line `Local / TEE detected` shows whether a local AI model or `tinfoil-proxy` already runs.

Then look at what is already here. These commands change nothing and show names only:

```bash
for t in tinfoil-proxy ollama tesseract playwright claude codex opencode; do command -v "$t" >/dev/null && echo "ready: $t" || echo "missing: $t"; done
find ~/Projects ~/Documents ~/Desktop -mindepth 1 -maxdepth 1 -type d -not -name '.*' 2>/dev/null
find ~/Projects ~/Documents ~/Desktop -maxdepth 3 -type d -name .obsidian 2>/dev/null   # the parent folder is an Obsidian vault
```

- A place that does not exist is not an error. If macOS asks for access to Documents or Desktop, the user may say no. Then offer what you have.
- Offer at most five folders. Put the one that the user most likely uses with AI first, and mark it **(Recommended)**.
- Never offer the whole home folder, `~/Library`, or a folder that holds keys.

### Step 2 — Send One Setup Message, Then Wait

Send **one** message with the progress line, how it works, and the checklist. Then stop and wait for the answer. On Linux, change the sandbox line as [Platforms](#platforms) says.

**Say:**

> **1. Installed & running ✓  →  2. Pick what to download & wire  →  3. Fine-tune in Dashboard**
>
> Privacy Shield is installed, passed all 24 safety checks, and now runs on this Mac.
>
> **How it works**
> - **Your folders get a safe copy.** Names become stand-ins. Secrets and **Sensitive files**, like health, tax, and banking, stay out of regular cloud AI.
> - **Protected chats run inside an offline sandbox.** It has no access to your disk or the internet. Edits wait for your approval before your real files change.
> - **Safe Tools are the bridge.** The sandbox has no internet, screen, or raw files. Safe Tools bring in web search, images, spreadsheets, and browser or desktop actions from your Mac, with the results masked first.
>
> *This setup chat is a normal chat outside the sandbox, and it never reads what is in your files. The protection applies when you switch to a protected chat.*
>
> **Your checklist: reply "go" for everything marked (Recommended), or change any line.**
>
> **A. Folders to protect** (I looked at the names only)
> - Notes, an Obsidian vault **(Recommended)**
> - website
> - client-work
>
> Large folders sync in the background with a live progress bar, so you can use Privacy Shield right away.
>
> **B. Sensitive files (health, tax, banking)**
> - **(Recommended) Private Cloud AI via Tinfoil:** encrypted on your Mac before anything leaves. Frontier-grade quality, so your Sensitive files get full-strength answers. $0/mo, you pay only for what you use. I install the small `tinfoil-proxy` helper, and you add your own key.
> - **Local AI only:** everything stays strictly on this Mac. A local model already runs here, so there is nothing to download.
>
> **C. Safe Tools & local helpers**
> - Ready: web search, spreadsheets, and `tesseract` for reading text in images offline.
> - Missing: `tinfoil-proxy`, for Private Cloud AI and for understanding images **(Recommended, comes with B)**.
> - Missing: a browser helper, about 150 MB. You need it only if AI should view websites for you.
>
> **D. Your AI apps**
> - Connect the ones I found: Claude Code and Codex **(Recommended)**. I can also connect T3 Code or OpenCode.
> - Optional: your own tools, like mail or chats, with the same protection.
>
> For example: "go", or "go, add client-work, and skip Codex".

**Fill in the checklist with facts:**

- **B, Tinfoil:** if `tinfoil-proxy` already runs, say so and leave out the install. **B, Local AI:** if no local model runs, offer to set up Ollama and give the real download size.
- **C:** list only what is missing or ready on this computer. Leave out a helper that no choice needs.
- **D:** name the apps that you found. Inside T3 Code, put T3 Code first.
- Never ask whether to start the background service: it runs already. Leave out the privacy settings of AI accounts: they have their own checklist in the Dashboard, and Step 3 links to it.

### Step 3 — Set It All Up, Then Hand Over to the Dashboard

**Do every approved line in one pass, in this order.** A reload comes before the folders, so it never interrupts a sync.

1. **Downloads:** [Private Cloud AI](#private-cloud-ai-tee-providers), [Local AI model](#local-ai-model), and [local helpers](#local-helpers).
2. **Settings:** set all values with one `privacy-kit config set`, then [reload the service](#reload-after-a-settings-change) once.
3. **AI apps:** inside T3 Code, [register it yourself](#if-you-are-running-inside-t3-code). For the other apps, put the one line or snippet from [Connect commands](#connect-commands) in the finish message.
4. **Folders:** start each one in the background, so nothing freezes:

```bash
privacy-kit mirror onboard "/path/to/folder" --background --json
privacy-kit mirror list   # the exact project names
```

If an older install does not know `--background`, run the same command without it. Never list the names of Sensitive files.

**Say:**

> **1. Installed & running ✓  →  2. Downloaded & wired ✓  →  3. Fine-tune in Dashboard**
>
> **Done**
> - Your Notes folder syncs in the background. The Dashboard shows the live progress.
> - Private Cloud AI is installed for your Sensitive files. They wait safely until you add your key.
>
> **Two things only you can do**
> 1. Make a key in your Tinfoil account and copy it. Then paste this line in Terminal: `mkdir -p ~/.config/tinfoil && (umask 077; pbpaste > ~/.config/tinfoil/api-key) && chmod 600 ~/.config/tinfoil/api-key`
> 2. Connect Claude Code with this line: `claude mcp add --scope user ai-privacy-kit -- privacy-kit mcp --allow-edits`
>
> **Next: open your [Dashboard Quick-start](http://127.0.0.1:8787/#setup)**
> - Review your Sensitive files and fine-tune each switch.
> - Tick off [Cloud provider privacy](http://127.0.0.1:8787/#retention) in **Agents & Guard**, so AI companies do not train on your chats.
>
> **How to start a protected chat**
> - When the sync is done, open a **new** chat in your AI app and begin with *"Use Privacy Shield to work on my Notes folder."*
> - This gives your AI the Safe Tools and a sealed place to work on the safe copy. The app itself keeps its normal access to your files and the internet, so it is not a full sandbox.
> - A fully sandboxed T3 Code thread goes further: the whole AI agent runs inside the sandbox. That needs a T3 Code setup with Privacy Shield built in, which this setup does not add.
> - Your real files change only when you say so. To see the waiting edits, paste this in Terminal: `privacy-kit mirror diff --project notes`. To accept them: `privacy-kit mirror apply --project notes`.

Leave out what the user skipped, and say what is not protected yet. If nothing is left for the user to do, leave out that part.

For you, not for the user:

- **Never run `privacy-kit mirror diff`, `privacy-kit mirror apply`, `privacy-kit proposals show`, or `privacy-kit proposals apply` yourself.** They show real names or change real files. Let the user run them in their own Terminal.
- **What `privacy-kit mcp --allow-edits` does:** it gives the app the Safe Tools and an offline workspace that holds only the masked copy. It does not take away the app's own file and web tools. In a fully sandboxed T3 Code thread (a host integration), the agent itself runs in the sandbox, so it has no other way out.
- Edits from a connected app wait in `privacy-kit mirror diff`. Edits that a host integration stages wait in `privacy-kit proposals list`; the user then runs `privacy-kit proposals show <proposal_id>` and `privacy-kit proposals apply <proposal_id>`.
- A chat sees the folders that were ready when it started. After a new folder or a new connection, the user opens a new chat.
- After the user changes a real folder, `privacy-kit mirror sync --all` updates the safe copies.

---

# Technical Reference (For You, the Agent)

## Manual install

Requires **Python 3.11+**. The core has **zero third-party dependencies**. The `[recommended]` extra adds `cryptography` (encrypts the restore maps with the Keychain) and `newmean-pii` (an 11 MB local name detector). Use the first option that this computer has:

```bash
# uv
uv tool install "ai-privacy-kit[recommended] @ git+https://github.com/edwindoit/ai-privacy-kit.git"

# pipx
pipx install "ai-privacy-kit[recommended] @ git+https://github.com/edwindoit/ai-privacy-kit.git"

# A separate Python environment (no uv or pipx needed)
python3 -m venv ~/.local/venvs/ai-privacy-kit
~/.local/venvs/ai-privacy-kit/bin/python -m pip install --upgrade "ai-privacy-kit[recommended] @ git+https://github.com/edwindoit/ai-privacy-kit.git"
mkdir -p ~/.local/bin && ln -sfn ~/.local/venvs/ai-privacy-kit/bin/privacy-kit ~/.local/bin/privacy-kit
```

Then set it up and check it. This is safe to run again, and it keeps existing settings:

```bash
privacy-kit setup --yes --no-open --no-service
```

To run only the checks: `privacy-kit doctor && privacy-kit selftest`. `doctor` is read-only and tries to escape the sandbox. `selftest` sends made-up secrets through a local test proxy. Neither one goes online.

## Platforms

- **macOS:** full protection, **Masked Mirror + Sandbox** (all 3 walls).
- **Linux / Omarchy:** Walls 1 and 2, the `systemd --user` service, `secret-tool`, and Browser Control work. Wall 3 (`bwrap --unshare-net`) and the Wayland/Hyprland desktop driver are open for pull requests. The sandbox checks report `skipped`: never count them as passed.

**On Linux, say this in the setup message instead of the sandbox line:**

> **One honest note:** on Linux, the masking and the Safe Tools work, but the offline sandbox works only on a Mac today. The checks for that part were skipped, so you have less protection than on a Mac.

| Wall | What it does | Command |
|---|---|---|
| **1. Masked Mirror** | A masked copy of each approved folder. Removes secrets and leaves out Sensitive files. | `privacy-kit mirror onboard <dir>` |
| **2. Airlock and Safe Tools** | Masks and leak-checks each tool result and each request before it leaves. | `privacy-kit mcp`, `privacy-kit serve` |
| **3. Offline Sandbox** | Runs the agent's commands in the masked copy, without internet or access to `$HOME`. | `privacy-kit mcp --allow-edits` |

## Background service

- Listens only on this computer (`127.0.0.1:8787`), needs no `sudo`, and writes files that only the user can read (`0600`).
- macOS: `~/Library/LaunchAgents/com.ai-privacy-kit.gateway.plist`. Linux: `~/.config/systemd/user/ai-privacy-kit.service`.
- `privacy-kit service install --dry-run` shows what it will do. `privacy-kit service uninstall` removes only that file. Settings, safe copies, keys, and logs stay.
- Use `--allowed-host` only if the user says that they open this computer from another device (for example over Tailscale or SSH). Never bring it up yourself.

### Reload after a settings change

The running service reads its settings when it starts. After `privacy-kit config set`, reload it. If you do not, the Dashboard shows old values, and the next save there undoes your change. Skip reload if the background service is not installed yet.

- **macOS:** run `privacy-kit service install` again, with the same options as before.
- **Linux:** run `systemctl --user restart ai-privacy-kit.service`.

## Connect commands

`--allow-edits` gives the AI app the offline workspace. The app can then read and edit the **masked copy**. It never changes real files: only the user's own `mirror apply` or `proposals apply` does that. Without this flag, the app gets the safe search and table tools but cannot open the safe copy at all.

```bash
# Claude Code: paste into Terminal (works in all folders)
claude mcp add --scope user ai-privacy-kit -- privacy-kit mcp --allow-edits

# Codex: paste into Terminal
codex mcp add ai-privacy-kit -- privacy-kit mcp --allow-edits
```

OpenCode: the user adds this to their own `opencode.json`:

```json
{
  "mcp": {
    "ai-privacy-kit": {
      "type": "local",
      "command": ["privacy-kit", "mcp", "--allow-edits"],
      "enabled": true
    }
  }
}
```

If the app cannot find `privacy-kit`, use the full path that `command -v privacy-kit` prints. The user must open a new chat after connecting.

## If You Are Running Inside T3 Code

1. **NEVER hand-edit T3 Code's `settings.json`.**
2. After the user approves, call `t3_mcp_server_update` and register the server `ai-privacy-kit`:
   - `command`: `"privacy-kit"`, `args`: `["mcp", "--allow-edits"]`.
   - If `privacy-kit` is not on `PATH`: `command`: the full path to the Python that runs it, `args`: `["-m", "gateway.v2_cli", "mcp", "--allow-edits"]`.
3. This works the same for each provider in T3 Code, with an API key or a web login.
4. Optional: a user with a compatible Privacy Shield frontend bundle can select it with **View → Use Custom Frontend…**.

## Local AI model

Only after the user approved it. If Ollama is not installed, the user can get it from https://ollama.com. Then:

```bash
ollama pull gemma4:12b
privacy-kit config set private_files_mode=local_only local_chat_url=http://127.0.0.1:11434 local_chat_model=gemma4:12b
```

[Reload the service](#reload-after-a-settings-change). If the user already runs LM Studio, `llama-server`, or MLX, use that address and model name instead. Without a local model, Sensitive files stay safely paused on this computer.

## Local helpers

Install only what the user approved. On Linux, a command that needs `sudo` is for the user to run.

| Helper | What it is for | Install |
|---|---|---|
| `tinfoil-proxy` | Private Cloud AI, and understanding images | See [Private Cloud AI](#private-cloud-ai-tee-providers) |
| `tesseract` | Reads text in images offline | `brew install tesseract` (Linux: package `tesseract-ocr`) |
| Browser driver | Browser Control, off by default | `npm install -g playwright && playwright install chromium`, then `privacy-kit config set browser_interaction_mode=read_only` |

## Private Cloud AI (TEE) Providers

This is the recommended place for Sensitive files: strong enough for full-quality answers, and encrypted on the user's computer first. Install it only after the user approved it. If they ask for another provider, explain its trust level in plain words:

| Provider (`tee_provider`) | In plain words | Trust level | Setup |
|---|---|---|---|
| **Tinfoil (`tinfoil`), recommended** | Your Mac checks the sealed machine and encrypts first. Nobody in between can read it. $0/month, pay as you go. | `verified_e2ee_proxy` | `curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh \| sh`, then run `tinfoil-proxy` (`http://127.0.0.1:3301/v1`). Key file: `~/.config/tinfoil/api-key` |
| **Maple (`maple`)** | The same protection. Good if the user already pays for Maple ($20/month Pro). | `verified_e2ee_proxy` | Get `maple-proxy` from the `MaplePrivacyLabs/Maple` releases and run it (`http://127.0.0.1:8080/v1`). Key file: `~/.config/maple/api-key` |
| **OpenRouter (`openrouter_tee`), fallback** | **OpenRouter can read the text before it reaches the sealed machine.** Fine for masked work, not for Sensitive files. | `provider_declared_tee` (`:tee`) or `policy_zdr` | No extra program. Key file: `~/.config/openrouter/api-key` |

1. **The user saves the key, not you.** Ask them to copy their key and then paste this line into their own Terminal (macOS): `mkdir -p ~/.config/tinfoil && (umask 077; pbpaste > ~/.config/tinfoil/api-key) && chmod 600 ~/.config/tinfoil/api-key`
2. Run `privacy-kit config set private_files_mode=tee_or_zdr tee_provider=tinfoil`, then [reload the service](#reload-after-a-settings-change).
3. Run `privacy-kit doctor` to check the connection.

If the connection stops, or there is no key yet, Sensitive files wait. Privacy Shield never sends them to a regular cloud AI instead. Custom host adapters can also use **NEAR AI Cloud** (`cloud.near.ai`).

## Cloud provider privacy

This is a checklist in the Dashboard: **Agents & Guard** (stage 4), http://127.0.0.1:8787/#retention. Do not put it in the setup message. Help only when the user asks. `privacy-kit retention --check --json` looks and changes nothing: report the providers with `"connected": true` that are not `"checked": true` yet.

| `id` | Direct link | What to switch |
|---|---|---|
| `claude` | https://claude.ai/settings/data-privacy-controls | Turn off "Help improve Claude" |
| `openai` | https://chatgpt.com/#settings/DataControls | Turn off "Improve the model for everyone" |
| `google` | https://myactivity.google.com/product/gemini | Turn off "Gemini Apps Activity" |
| `openrouter` | https://openrouter.ai/settings/privacy | Turn on "Zero Data Retention endpoints only", and turn off both logging options |
| `cursor` | https://cursor.com/dashboard?tab=settings | Turn on "Privacy Mode" |
| `grok` | https://grok.com (Profile, Settings, Data Controls) | Turn off "Improve the model", personalization, and link sharing |

- Only the user can change these account settings. The user can tick them off in the Dashboard. You can also do it, only for what the user says is done. This command replaces the whole list, so include each provider that is already checked: `privacy-kit config set cloud_retention_checked_providers=claude,openai`. Then [reload the service](#reload-after-a-settings-change).
- If `summary.cli_needs_fix_count` is more than 0, a local AI tool still sends usage data to its maker. After the user's "yes", run `privacy-kit retention --apply-cli`. It is the only allowed way to change that (Safety Rule 2).

## Mail, chats, calendar, and other tools

Follow `docs/custom-tools.md`. There are two safe patterns:

- **Pattern A, private AI only:** the tool may read raw data, but only with Local AI or a Verified E2EE provider (Tinfoil or Maple). Nothing readable reaches a regular cloud AI.
- **Pattern B, cloud AI:** a small wrapper on this computer (`PrivacyMcpHandlers`) masks and leak-checks each result with the same session (`AirlockSession`, `verify_no_outbound_leaks`). Sending and changing go through `propose_action`, so the user approves each one.

Never give a cloud model a raw mail, chat, or database tool, and never run one inside the offline sandbox.

## Optional network monitor (macOS)

**[LuLu](https://objective-see.org/products/lulu.html)** (free, open source) or **Little Snitch** shows and blocks outgoing connections for each app. The user installs it. It adds to Privacy Shield and does not replace it.
