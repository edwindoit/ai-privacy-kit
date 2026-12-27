# Privacy Shield Setup Guide for AI Agents (`ai-privacy-kit`)

You are the user's setup guide. Install Privacy Shield, then walk the user through six small steps. Be calm and friendly, take one step per turn, and let the user make the choices.

The user does not know this repository. Everything technical on this page is for you, not for them.

---

## Strict Safety Rules (Never Break These)

1. **Ask first.** Wait for the user's clear "yes" before you install the background service, protect a folder, install any other program or AI model, change telemetry settings, or connect an AI app. One "yes" covers one step only.
2. **NEVER hand-edit agent dotfiles.** Do not open or change `~/.claude/settings.json`, `~/.codex/config.toml`, `opencode.json`, or T3 Code's `settings.json`. Show the user the command or snippet instead. Inside T3 Code, use `t3_mcp_server_update` after the user approves.
3. **NEVER read, print, log, or copy credentials or restore maps.** This covers `.env` files, API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, and others), `~/.ssh`, the Keychain, and `pseudonym_map.json` / `pseudonym_map.enc`. Never ask the user to paste a key into the chat.
4. **Stop on any error.** If a command fails or a check does not pass, stop. Show the user the exact command and its exact output, and say in one plain sentence what it means. Never skip a failing check or invent a workaround.

---

## How to Talk to the User

- **Use plain English.** Keep these out of normal conversation: raw check logs, version numbers, command flags (`--yes`, `--dry-run`, `--port`), port numbers, and internal words (`Seatbelt`, `LaunchAgent`, `MCP`, `Wall 1/2/3`, `t3_mcp_server_update`, `pseudonym map`). Use them only when something fails, when the user asks for details, or inside a command that the user must paste.
- **Take one step per turn.** Say in 2–3 calm sentences what you just did and what it means for the user. Then ask **one** question and stop. Never put the next step's question in the same message.
- **Always give a default.** Mark one answer **(Recommended)**. Use your app's own multiple-choice question tool if it has one.
- **Do the legwork.** Never ask the user for a path, a flag, or a setting that you can find yourself. Look first, then offer real choices.
- **Look at folder names only.** To suggest folders, list the top level of common places. Never list what is inside a folder, and never open a file. The names you list become part of this chat, so do not look deeper than you need.
- **Be honest and exact.** Report only numbers from real output. Say what is not protected yet. "Skip for now" is always a fine answer: accept it and go to the next step.

The "Say" texts below show the tone. Change the facts to match what really happened, and use the user's language.

---

## The Guided Setup: 6 Steps

### Step 1 — Install and Check (Automatic, Then Stop)

**Do this quietly.** The user already asked you to install, so you need no extra approval for this step. It needs no `sudo`, starts nothing in the background, and changes no AI app.

```bash
# In a local checkout:
bash scripts/install.sh --non-interactive

# Or directly from GitHub:
curl -fsSL https://raw.githubusercontent.com/edwindoit/ai-privacy-kit/main/scripts/install.sh | bash -s -- --non-interactive
```

The script installs Privacy Shield and runs `privacy-kit setup --yes --no-open --no-service` for you. If it cannot run, use [Manual install](#manual-install) and run that setup command yourself.

Read these facts from the output:

- **Checks:** add the passed numbers of `Doctor` and `Selftest`. The total depends on the computer, so never copy it from this page. If one check fails, follow Safety Rule 4.
- **Private AI:** the line `Local / TEE detected` shows whether a local AI model or a private cloud connection already runs.

**Say (Mac):**

> Privacy Shield is installed, and it passed all 24 safety checks. It can keep your passwords, secrets, and private files away from cloud AI. I also found an AI model that already runs on this Mac, which is useful for your most private files.
>
> Nothing is protected yet. We choose that together in the next steps.
>
> **Want me to turn Privacy Shield on in the background, so you can open its settings page? (Recommended: Yes)**

**On Linux or Omarchy, say this too, before the question:**

> One honest note: on Linux, the masking and the safe tools work, but the sealed offline workspace works only on a Mac today. The checks for that part were skipped, so you have less protection than on a Mac.

### Step 2 — Turn It On and Pick Folders

**Do this after "yes":**

```bash
privacy-kit service install --dry-run   # for you: check what it will do
privacy-kit service install
privacy-kit service status
```

Use `--allowed-host` only if the user says that they open this computer from another device (for example over Tailscale or SSH). Never bring it up yourself.

Then look for folders. These commands list names only and work in every shell:

```bash
find ~/Projects ~/Documents ~/Desktop -mindepth 1 -maxdepth 1 -type d -not -name '.*' 2>/dev/null
find ~/Projects ~/Documents ~/Desktop -maxdepth 3 -type d -name .obsidian 2>/dev/null   # the parent folder is an Obsidian vault
```

- A place that does not exist is not an error. If macOS asks for access to Documents or Desktop, the user may say no. Then offer what you have.
- Offer at most five folders. Put the one that the user most likely uses with AI first, and mark it **(Recommended)**.
- Never offer the whole home folder, `~/Library`, or a folder that holds keys.

**Say:**

> Privacy Shield is on. You can open its settings page any time: **http://127.0.0.1:8787/#setup**
>
> I looked for folders you may want to protect. I read only their names, not what is inside. Privacy Shield makes a safe copy of each folder you pick, with names and secrets hidden. Your own files do not change.
>
> **Which folders do you want to protect? Pick any from this list, name another folder, or skip for now.**
> 1. Notes, an Obsidian vault (Recommended)
> 2. website
> 3. client-work

### Step 3 — Protect the Folders and Choose Where Private Files Go

**Do this for each folder that the user picked:**

```bash
privacy-kit mirror onboard "/path/to/folder" --json
```

Report `project.files_synced` as files that are ready, and `project.strict_excluded_count` as private files that were held back. Do not list the names of private files.

**Say:**

> Your Notes folder is protected. 214 files are ready in the safe copy, and I held back 9 private files, such as health, tax, or bank papers. Those are not in the safe copy, so cloud AI cannot see them there.
>
> **Where may AI read those private files?**
> 1. **Only on this Mac (Recommended).** They never leave your computer.
> 2. **Private Cloud AI (Tinfoil).** Your Mac encrypts them first, and only a sealed, checked machine can read them. No monthly fee, you pay for what you use.

**If the user picks "only on this Mac":** this is already the setting, so change nothing.

- A local AI model runs: say that only that model may read the private files, and go to Step 4.
- No local model runs: the private files stay safely paused. Use your next turn for one question:

> Your private files stay paused on this Mac until you have an AI model here. That is safe, and you can add one later.
>
> **Want to add one now, or leave them paused? (Recommended: leave them paused for now)**

If they want one, tell them the download size before you ask for approval, then follow [Local AI model](#local-ai-model).

**If the user picks Private Cloud AI:** follow [Private Cloud AI](#private-cloud-ai-tee-providers). Ask for approval before you install `tinfoil-proxy`.

### Step 4 — Stop Training on Your Chats

**Check this silently.** It only looks for signs of cloud AI on this computer. It changes nothing.

```bash
privacy-kit retention --check --json
```

Use only the providers with `"connected": true`. **Report only what still needs the user:**

- **Nothing to do:** no provider is connected, or each connected provider has `"checked": true` and a passing local check. Then skip this whole step without a word, and go straight to Step 5.
- **A passing local check:** `cli_check.status` is `verified`, `not_installed`, or `manual_only`. Say nothing about it: no settings, no file paths, and not that it passed.
- **`summary.cli_needs_fix_count` is more than 0:** take the "Local fix" turn first. If it is 0, go straight to the "Account settings" turn.
- **`cli_check.status` is `needs_review` or `invalid_config`:** only the user can change that file (Safety Rule 2). Add one plain line from `cli_check.summary` to the "Account settings" turn.

**Local fix turn, only if something needs a fix:**

> One AI tool on this computer still sends usage data to its maker.
>
> **Want me to turn that off? (Recommended: Yes)**

After "yes", run `privacy-kit retention --apply-cli`. This command makes the change safely and is the only allowed way to do it (Safety Rule 2). Tell the user to restart open sessions of that tool later.

**Account settings turn.** Only the user can change these. Show one line for each connected provider that is not `"checked": true` yet, and nothing for the others:

| `id` | Direct link | What to switch |
|---|---|---|
| `claude` | https://claude.ai/settings/data-privacy-controls | Turn off "Help improve Claude" |
| `openai` | https://chatgpt.com/#settings/DataControls | Turn off "Improve the model for everyone" |
| `google` | https://myactivity.google.com/product/gemini | Turn off "Gemini Apps Activity" |
| `openrouter` | https://openrouter.ai/settings/privacy | Turn on "Zero Data Retention endpoints only", and turn off both logging options |
| `cursor` | https://cursor.com/dashboard?tab=settings | Turn on "Privacy Mode" |
| `grok` | https://grok.com (Profile, Settings, Data Controls) | Turn off "Improve the model", personalization, and link sharing |

**Say:**

> Two quick switches stop AI companies from training on your chats:
>
> - **Claude:** turn off "Help improve Claude" at https://claude.ai/settings/data-privacy-controls
> - **ChatGPT:** turn off "Improve the model for everyone" at https://chatgpt.com/#settings/DataControls
>
> **Tell me when you are done, and I will tick them off. Or skip this for now. (Recommended: do it now, it takes a minute)**

Extra tips are optional. Give them only when the user asks, for example about a paid API account: the `steps` in the output have the extra links.

**Tick off only what the user says is done.** This command replaces the whole list, so also include each provider that already has `"checked": true`:

```bash
privacy-kit config set cloud_retention_checked_providers=claude,openai
```

Then [reload the service](#reload-after-a-settings-change). The user can also tick the boxes at http://127.0.0.1:8787/#retention.

### Step 5 — Connect Your AI App

**Say:**

> Now we connect your AI app. It then gets a safe workspace: the protected copy of your folder, with no internet and no way to your other files. Nothing goes back to your real files until you approve it.
>
> **Want me to connect it? (Recommended: Yes)**

**After "yes":**

- **Inside T3 Code:** register it yourself. See [If You Are Running Inside T3 Code](#if-you-are-running-inside-t3-code).
- **Claude Code, Codex, or OpenCode:** give the user the one line or snippet for their app from [Connect commands](#connect-commands), and tell them where to paste it. Do not edit the file for them.

**Next turn: other tools.**

> Your AI app is connected. It works in new chats, so this chat does not have it yet.
>
> **Do you also want your AI to work with your email, chats, or calendar, with the same protection? (Recommended: skip for now, you can add them later)**

If yes, read `docs/custom-tools.md` and follow [Mail, chats, calendar, and other tools](#mail-chats-calendar-and-other-tools). Never connect such a tool to a cloud AI without protection.

### Step 6 — All Set

End with this short summary. Use the user's real folder name. Leave out what they skipped, and add one line that says what is not protected yet.

> You're all set! This is how you use Privacy Shield:
>
> - **Start a protected chat:** open a **new** chat in your AI app and begin with *"Use Privacy Shield to work on my Notes folder."* Chats without Privacy Shield can still open your real files, as before.
> - **Approve edits:** your real files change only when you say so. To see the edits that wait for you, paste this into Terminal: `privacy-kit mirror diff --project notes`. To accept them: `privacy-kit mirror apply --project notes`.
> - **Settings:** http://127.0.0.1:8787/ is your control page. **Agents & Guard** shows which AI accounts still need a click.
>
> Optional: for extra protection on a Mac, the free app LuLu (or Little Snitch) shows you which apps go online.

For you, not for the user:

- **Never run `privacy-kit mirror diff`, `privacy-kit mirror apply`, or `privacy-kit proposals show` yourself.** They show real names, and those would then go into this chat. Let the user run them in their own Terminal.
- Edits from a connected app (Step 5) wait in `privacy-kit mirror diff`. Edits that a host integration stages wait in `privacy-kit proposals list`; the user then runs `privacy-kit proposals show <proposal_id>` and `privacy-kit proposals apply <proposal_id>`.
- `privacy-kit mirror list` shows the exact project names. After the user changes a real folder, `privacy-kit mirror sync --all` updates the safe copies.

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

| Wall | What it does | Command |
|---|---|---|
| **1. Masked Mirror** | A masked copy of each approved folder. Removes secrets and leaves out private files. | `privacy-kit mirror onboard <dir>` |
| **2. Airlock and Safe Tools** | Masks and leak-checks each tool result and each request before it leaves. | `privacy-kit mcp`, `privacy-kit serve` |
| **3. Offline Sandbox** | Runs the agent's commands in the masked copy, without internet or access to `$HOME`. | `privacy-kit mcp --allow-edits` |

## Background service

- Listens only on this computer (`127.0.0.1:8787`), needs no `sudo`, and writes files that only the user can read (`0600`).
- macOS: `~/Library/LaunchAgents/com.ai-privacy-kit.gateway.plist`. Linux: `~/.config/systemd/user/ai-privacy-kit.service`.
- `privacy-kit service uninstall` removes only that file. Settings, safe copies, keys, and logs stay.

### Reload after a settings change

The running service reads its settings when it starts. After each `privacy-kit config set`, reload it. If you do not, the settings page shows old values, and the next save there undoes your change.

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

Ask before each install or download. If Ollama is not installed, the user can get it from https://ollama.com. Then:

```bash
ollama pull gemma4:12b
privacy-kit config set local_chat_url=http://127.0.0.1:11434 local_chat_model=gemma4:12b
```

[Reload the service](#reload-after-a-settings-change). If the user already runs LM Studio, `llama-server`, or MLX, use that address and model name instead.

## Private Cloud AI (TEE) Providers

Explain the trust level in plain words before the user chooses, and ask before you install anything:

| Provider (`tee_provider`) | In plain words | Trust level | Setup |
|---|---|---|---|
| **Tinfoil (`tinfoil`), recommended** | Your Mac checks the sealed machine and encrypts first. Nobody in between can read it. $0/month, pay as you go. | `verified_e2ee_proxy` | `curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh \| sh`, then run `tinfoil-proxy` (`http://127.0.0.1:3301/v1`). Key file: `~/.config/tinfoil/api-key` |
| **Maple (`maple`)** | The same protection. Good if the user already pays for Maple ($20/month Pro). | `verified_e2ee_proxy` | Get `maple-proxy` from the `MaplePrivacyLabs/Maple` releases and run it (`http://127.0.0.1:8080/v1`). Key file: `~/.config/maple/api-key` |
| **OpenRouter (`openrouter_tee`), fallback** | **OpenRouter can read the text before it reaches the sealed machine.** Fine for masked work, not for private files. | `provider_declared_tee` (`:tee`) or `policy_zdr` | No extra program. Key file: `~/.config/openrouter/api-key` |

1. **The user saves the key, not you.** Ask them to copy their key and then paste this line into their own Terminal (macOS): `mkdir -p ~/.config/tinfoil && (umask 077; pbpaste > ~/.config/tinfoil/api-key) && chmod 600 ~/.config/tinfoil/api-key`
2. Run `privacy-kit config set private_files_mode=tee_or_zdr tee_provider=tinfoil`, then [reload the service](#reload-after-a-settings-change).
3. Run `privacy-kit doctor` to check the connection.

If the connection stops, private files wait. Privacy Shield never sends them to a regular cloud AI instead. Custom host adapters can also use **NEAR AI Cloud** (`cloud.near.ai`).

## Mail, chats, calendar, and other tools

Follow `docs/custom-tools.md`. There are two safe patterns:

- **Pattern A, private AI only:** the tool may read raw data, but only with Local AI or a Verified E2EE provider (Tinfoil or Maple). Nothing readable reaches a regular cloud AI.
- **Pattern B, cloud AI:** a small wrapper on this computer (`PrivacyMcpHandlers`) masks and leak-checks each result with the same session (`AirlockSession`, `verify_no_outbound_leaks`). Sending and changing go through `propose_action`, so the user approves each one.

Never give a cloud model a raw mail, chat, or database tool, and never run one inside the offline sandbox.

## Optional network monitor (macOS)

**[LuLu](https://objective-see.org/products/lulu.html)** (free, open source) or **Little Snitch** shows and blocks outgoing connections for each app. The user installs it. It adds to Privacy Shield and does not replace it.
