# Privacy Shield Setup Guide for AI Agents (`ai-privacy-kit`)

You are the user's setup guide. Install and start Privacy Shield, show the user **one** checklist, set up what they pick in **one** pass, and hand over to the Dashboard. You do all the heavy work: downloads, keys, models, and connecting the AI apps. For the Dashboard, only about one minute of work is left.

The user does not know this repository. Everything technical on this page is for you, not for them.

---

## Strict Safety Rules (Never Break These)

1. **Ask first.** Wait for the user's clear approval before you download a model or a program, protect a folder, connect an AI app, or change a setting of another tool. The user already asked you to install and start Privacy Shield, so that part (Step 1) needs no extra question. **"go" approves only what your checklist marks (Recommended), and nothing else.**
2. **NEVER change an AI app without approval, and never hand-edit agent dotfiles.** Do not open or print `~/.claude/settings.json`, `~/.codex/config.toml`, `opencode.json`, or T3 Code's `settings.json`: they can hold keys. **AFTER the user's explicit approval, you are allowed and expected to connect each approved AI app yourself**, with its official safe way from [Connect the AI apps](#connect-the-ai-apps): `t3_mcp_server_update`, `claude mcp add`, `codex mcp add`, or the safe OpenCode update. Do not refuse this, and do not give it back to the user as homework.
3. **NEVER read, print, log, or copy credentials or restore maps.** This covers `.env` files, API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, and others), `~/.ssh`, the Keychain, and `pseudonym_map.json` / `pseudonym_map.enc`. Never ask the user to paste a key into the chat. The only key that you may handle is a new one that the user gives you through a private `request_secret` card: save it straight to its file, and never show it.
4. **Stop on any error.** If a command fails or a check does not pass, stop. Show the user the exact command and its exact output, and say in one plain sentence what it means. Never skip a failing check or invent a workaround.

---

## How to Talk to the User

- **Send two messages, not ten.** One setup message with every choice (Step 2), and one finish message (Step 3). Do not ask small questions in between. Ask again only if an answer is unclear or something fails.
- **Use plain English.** Keep these out of normal conversation: raw check logs, version numbers, command flags (`--yes`, `--json`, `--port`), port numbers, and internal words (`Seatbelt`, `LaunchAgent`, `MCP`, `Wall 1/2/3`, `t3_mcp_server_update`, `pseudonym map`). Use them only when something fails, when the user asks for details, or inside a command that the user must paste.
- **Hold the Dashboard link until the finish message.** Before that, there is nothing to do there: no folders, no models, and no connected apps. Give the link only when the downloads, keys, models, and apps are done.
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
- **Private AI & local models:** the line `Local / TEE detected` shows whether a local AI model or `tinfoil-proxy` already runs. Always probe existing loopback OpenAI-compatible servers (`127.0.0.1:8788`, `:8080`, `:1234`, `:11434` via `/v1/models`) and `privacy-kit doctor --json` FIRST before suggesting Ollama.
- **T3 Code, remote access & optional detectors:** check whether T3 Code is installed, whether `tailscale serve status` is proxying Privacy Shield's local port (see [Background service](#background-service)), and whether `gliner` is already installed (`capability-ner-backends` in `privacy-kit doctor --json`).

Then look at what is already here. These commands change nothing and show names only:

```bash
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
for t in tinfoil-proxy ollama tesseract browse playwright claude codex opencode; do command -v "$t" >/dev/null && echo "ready: $t" || echo "missing: $t"; done
([ -d "/Applications/T3 Code.app" ] || [ -d "$HOME/Applications/T3 Code.app" ] || [ -d "$HOME/.t3" ] || command -v t3 >/dev/null) && echo "ready: T3 Code" || echo "missing: T3 Code"
[ -s ~/.config/tinfoil/api-key ] && echo "ready: Tinfoil key" || echo "missing: Tinfoil key"   # looks only if the file exists
for p in 8788 8080 1234 11434; do out=$(curl -fsS --max-time 1 "http://127.0.0.1:$p/v1/models" 2>/dev/null || true); if [ -n "$out" ]; then printf '%s (port %s)\n' "${out:0:300}" "$p"; fi; done
command -v tailscale >/dev/null && tailscale serve status 2>/dev/null || true
privacy-kit doctor --json --skip-sandbox | python3 -c 'import json, sys; [print(c["id"], c["status"], c["summary"], sep=" | ") for c in json.load(sys.stdin).get("checks", []) if c.get("id") in {"capability-ner-backends", "capability-local-llm", "tee-proxy-reachability"}]'
find ~/Projects ~/Documents ~/Desktop -mindepth 1 -maxdepth 1 -type d -not -name '.*' 2>/dev/null
find ~/Projects ~/Documents ~/Desktop -maxdepth 3 -type d -name .obsidian 2>/dev/null   # the parent folder is an Obsidian vault
```

- **Browser: look for OpenCode Browse (`browse`) first.** Look at `playwright` only when `browse` is missing. If `browse` is ready, never mention Playwright.
- A place that does not exist is not an error. If macOS asks for access to Documents or Desktop, the user may say no. Then offer what you have.
- Offer at most five folders. Put the one that the user most likely uses with AI first, and mark it **(Recommended)**.
- Never offer the whole home folder, `~/Library`, or a folder that holds keys.

### Step 2 — Send One Setup Message, Then Wait

Send **one** message with the progress line, how it works, and the checklist. Then stop and wait for the answer. Do not link the Dashboard yet. On Linux, change the sandbox line as [Platforms](#platforms) says.

**Say:**

> **1. Installed & running ✓  →  2. Pick what to download & wire  →  3. Fine-tune in Dashboard**
>
> Privacy Shield is installed, passed all 24 safety checks, and now runs on this Mac.
>
> **How it works**
> - **Your folders get a safe copy.** Names become stand-ins. Secrets and **Sensitive files**, like health, tax, and banking, stay out of regular cloud AI.
> - **Protected chats run inside an offline sandbox.** It has no access to your disk or the internet. Edits wait for your approval before your real files change.
> - **Safe Tools are the bridge.** The sandbox has no internet, screen, or raw files. Safe Tools bring in only what your AI needs, with the results masked first.
>
> *This setup chat is a normal chat outside the sandbox, and it never reads what is in your files. The protection applies when you switch to a protected chat.*
>
> **Your checklist: reply "go" for everything marked (Recommended), or change any line.** I then set up all of it in one go, and you get the link to your Dashboard at the end.
>
> **A. Folders to protect** (I looked at the names only)
> - Notes, an Obsidian vault **(Recommended)**
> - website
> - client-work
>
> Large folders sync in the background with a live progress bar, so you can use Privacy Shield right away.
>
> **B. Sensitive files & Image Reader**
> - **(Recommended) Private Cloud AI via Tinfoil:** one strong model, `gemma4-31b`, reads both your Sensitive files (health, tax, banking) and your images. Your Mac encrypts everything first, and only Tinfoil's sealed machine can open it. $0/mo, you pay only for what you use. I install the small `tinfoil-proxy` helper. For your key, a private card opens here, so the key never shows in this chat.
> - **Local AI only:** everything stays strictly on this Mac. The quality depends on your local model.
>
> **C. Local AI for safety scans**
> - **(Recommended) Ollama with `gemma4:12b`**, about 8 GB: before you accept an edit, a model checks it for hidden tricks. This scan runs strictly on your Mac, never in the cloud. Browser and Desktop Control use the same model.
> - **Skip:** the instant built-in rules still check each edit.
>
> **D. Safe Tools** (a protected chat has no internet, screen, or files of its own, so these safe versions take their place)
> - Ready: Web Search, Image Reader, Safe Spreadsheets, and Document Reader.
> - Ready: **Browser Control** with OpenCode Browse, which you already have. I turn it on as view only **(Recommended)**.
> - Optional: **Desktop Control**, view only. For this, you allow Screen Recording and Accessibility in macOS.
>
> **E. Your AI apps**
> - I connect all the apps that I found: T3 Code, Claude Code, Codex, and OpenCode **(Recommended)**. I add one entry to each app, and your other settings stay as they are.
> - Optional: **T3 Code Custom Frontend** (only if you load a Privacy Shield Custom Frontend bundle in T3 Code; enables the Privacy Shield toggle in the permissions menu).
> - Optional extras: **GLiNER** (~1 GB extra local name detector, off by default so installs stay small), or your own tools, like mail or chats, with the same protection.
>
> For example: "go", or "go, add client-work, and skip Codex".

**Fill in the checklist with facts:**

- **B:** `gemma4-31b` is the default model. It handles both Sensitive text files and images inside Tinfoil's encrypted enclave. If `tinfoil-proxy` or the key is already there, say so and leave out that part.
- **C:** the edit safety scan uses only a local model, also when the user picks Tinfoil in B. **Always probe existing loopback OpenAI-compatible servers (`127.0.0.1:8788`, `:8080`, `:1234`, `:11434` via `/v1/models` or `privacy-kit doctor --json`) first.** If a local model (such as `gemma-4-12b-vision`, `gemma4`, or `qwen`) is already running on localhost, **recommend reusing that running model** (`privacy-kit config set local_chat_url=<url> local_chat_model=<model>`, plus `local_vision_url` and `local_vision_model` when it supports vision) instead of installing Ollama and downloading a duplicate 8 GB model. Offer Ollama + `gemma4:12b` only when no local model server is already running. `gemma4:12b` needs about 16 GB of memory. On a smaller Mac, say that and mark **Skip** as (Recommended).
- **D:** show each tool as ready or missing: Web Search, Image Reader, Safe Spreadsheets, Document Reader, Browser Control, and Desktop Control. If both `browse` and `playwright` are missing, offer Playwright for Browser Control as "Missing", with its real size (about 150 MB).
- **E:** name all the apps that you found. Inside T3 Code, put T3 Code first.
  - When T3 Code is detected, list **T3 Code Custom Frontend** as an explicit optional choice (never mark it **(Recommended)**), noting it only applies when loading a Privacy Shield Custom Frontend bundle so plain `"go"` never enables tokenless desktop CORS for stock T3 Code users. Only if the user explicitly opts in, reload the service in Step 3 using the flags in [Background service](#background-service). `privacy-kit serve` handles `sandbox-airlock-*` models (`sandbox-airlock-neon`, `sandbox-airlock-opus`, `sandbox-airlock-astra`, `sandbox-airlock-helium`, and `sandbox-airlock-tee` for direct Private Cloud AI TEE chats; Frontier chats can also hand off Sensitive files one-way via `ask_private_files` without ever returning private bytes to regular cloud AI) directly for T3 Code Privacy Shield chats, and if the user sets up a custom local MCP wrapper (per `docs/custom-tools.md`), passing `--mcp-command <absolute-path>` to `privacy-kit service install` wires those custom Safe Tools into T3 Privacy Shield chats too.
  - Offer **GLiNER** (`[recommended,gliner]`) only as an optional opt-in (off by default so fast installs stay tiny unless the user asks for the extra local detector).
  - If the user asks to connect their own mail, chats, or calendar tools safely, point to [Mail, chats, calendar, and other tools](#mail-chats-calendar-and-other-tools).
- Never ask whether to start the background service: it runs already. Leave out the privacy settings of AI accounts: only the user can switch them, and Step 3 links to them.

### Step 3 — Set It All Up, Then Hand Over to the Dashboard

**Do every approved line in one pass, in this order.** Do not stop halfway to give the user a command that you can run yourself. A reload comes before the folders, so it never interrupts a sync.

1. **Downloads:** [Private Cloud AI](#private-cloud-ai-tee-providers), [Local AI model](#local-ai-model), and [local helpers](#local-helpers). Start the large model first, and do the next points while it loads. If the user opted into **GLiNER**, install the `[recommended,gliner]` extra ([Manual install](#manual-install)).
2. **Key:** inside T3 Code, ask for the Tinfoil key with `request_secret` ([how](#the-tinfoil-key)). Only that card needs the user.
3. **Settings:** put all [settings for the choices](#settings-for-each-choice) in one `privacy-kit config set`, then [reload the service](#reload-after-a-settings-change) once (applying the exact T3 Code Custom Frontend and/or Tailscale Serve flags from [Background service](#background-service) when opted in or when Tailscale Serve is active).
4. **AI apps:** [connect each approved app](#connect-the-ai-apps) yourself.
5. **Folders:** start each one in the background, so nothing freezes:

```bash
privacy-kit mirror onboard "/path/to/folder" --background --json
privacy-kit mirror list   # the exact project names
```

If an older install does not know `--background`, run the same command without it. Never list the names of Sensitive files.

6. **Check:** run `privacy-kit doctor`. Say "connected" only for what really answers. If a part fails, follow Safety Rule 4. If the user chose **Desktop Control** on macOS, open the Dashboard Safe Tools view (or macOS Privacy & Security) on the host Mac right before sending the finish message (see the Desktop Control note below).

**Say:**

> **1. Installed & running ✓  →  2. Downloaded & wired ✓  →  3. Fine-tune in Dashboard**
>
> **Done**
> - Your Notes folder syncs in the background, with a live progress bar in the Dashboard.
> - Private Cloud AI is connected with `gemma4-31b`, for your Sensitive files and your images.
> - Safety scans run on this Mac with `gemma4:12b`.
> - Safe Tools are on, with Browser Control as view only.
> - T3 Code, Claude Code, Codex, and OpenCode are connected.
>
> **What's left in the [Dashboard](http://127.0.0.1:8787/) (~1 min)**
> 1. **Check your Sensitive files list** when the background sync is done: open **Folders** (stage 2) and select **Sensitive**.
> 2. **Tick off [Cloud provider privacy](http://127.0.0.1:8787/#retention)** in **Agents & Guard** (stage 4). These are one-click switches on the websites of your AI providers, and the only ones that I cannot click for you.
>
> *To finish Desktop Control, toggle **Python** on under Screen Recording and Accessibility (I opened the page on your Mac), then select **Check again** — Privacy Shield detects the new permission and refreshes automatically.*
>
> **How to start a protected chat**
> - **Full sandbox in Terminal (recommended on Mac):** run `privacy-kit claude` or `privacy-kit codex` (add `--allow-edits` when you want edits staged for review). The whole AI agent runs inside the offline sandbox with Safe Tools and zero access to the rest of your Mac.
> - Or open a **new** chat in your AI app and begin with *"Use Privacy Shield to work on my Notes folder."* Your AI then gets the Safe Tools and a sealed place to work on the safe copy. The app itself keeps its normal access to your files and the internet, so it is not a full sandbox.
> - **In T3 Code with a Privacy Shield Custom Frontend**, turn on **Privacy Shield** in the permissions menu at the bottom right. This goes further: the whole AI agent runs inside the sandbox.
> - Your real files change only when you say so. To see the waiting edits, paste this in Terminal: `privacy-kit mirror diff --project notes` (or `privacy-kit proposals review <proposal_id>` after a sandboxed Terminal chat). To accept them: `privacy-kit mirror apply --project notes` or `privacy-kit proposals apply <proposal_id>`.

Leave out what the user skipped, and say what is not protected yet. Show the Desktop Control line only if the user chose it, and the Custom Frontend line only inside T3 Code. If the user gave no key yet, say that Sensitive files wait safely until then, and how to add it.

- **Desktop Control on macOS:** when the user enables **Desktop Control**, open the Dashboard on the host Mac (`open http://127.0.0.1:8787/#safe-tools`, or `open "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"`) right before sending the finish message. When the user selects **Check again**, the Dashboard calls `POST /v1/control/desktop/check`, detects newly granted Screen Recording access via a fresh probe, and refreshes the managed service automatically — never ask the user to paste a `launchctl` restart command.

- **Remote Dashboard URL (Tailscale Serve):** if `tailscale serve status` shows Tailscale Serve is proxying `:8787` on a remote host (such as a home server Mac), give the clickable HTTPS Tailscale URL (for example `https://<host>.<tailnet>.ts.net:<port>/` and `https://<host>.<tailnet>.ts.net:<port>/#retention`) instead of `http://127.0.0.1:8787/`.

For you, not for the user:

- **Never run `privacy-kit mirror diff`, `privacy-kit mirror apply`, `privacy-kit proposals show`, or `privacy-kit proposals apply` yourself.** They show real names or change real files. Let the user run them in their own Terminal.
- **What `privacy-kit mcp --allow-edits` does:** it gives the app the Safe Tools and an offline workspace that holds only the masked copy. It does not take away the app's own file and web tools. With the Privacy Shield toggle of a T3 Code Custom Frontend, `privacy-kit serve` handles `sandbox-airlock-*` models (`sandbox-airlock-neon`, `sandbox-airlock-opus`, `sandbox-airlock-astra`, `sandbox-airlock-helium`, and `sandbox-airlock-tee`) directly on `http://127.0.0.1:8787/v1`, running full Seatbelt Claude Code, Codex CLI, or Antigravity CLI turns with prompt masking, streaming rehydration, one-way `ask_private_files` sealed TEE subagent handoff, and `Review & Apply` so the agent itself has no other way out. If the user sets up a custom local MCP wrapper (per `docs/custom-tools.md`), passing `--mcp-command <absolute-path>` to `privacy-kit service install` wires those custom Safe Tools into T3 Privacy Shield chats too. This kit does not ship the T3 Code frontend bundle itself, so never promise the toggle to a user who does not have T3 Code.
- Edits from a connected app wait in `privacy-kit mirror diff`. Edits that a host integration stages wait in `privacy-kit proposals list`; the user then runs `privacy-kit proposals show <proposal_id>` and `privacy-kit proposals apply <proposal_id>`.
- A chat sees the folders that were ready when it started. After a new folder or a new connection, the user opens a new chat.
- After the user changes a real folder, `privacy-kit mirror sync --all` updates the safe copies.

---

# Technical Reference (For You, the Agent)

## Manual install

Requires **Python 3.11+**. The core has **zero third-party dependencies**. The `[recommended]` extra adds `cryptography` (encrypts the restore maps with the Keychain) and `newmean-pii` (an 11 MB local name detector). Optional **`gliner`** (`[recommended,gliner]`, ~1 GB) is off by default so fast installs stay tiny; install it only if the user opts in for the extra local detector. Use the first option that this computer has:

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
- **T3 Code Custom Frontend, Tailscale Serve & custom Safe Tools MCP:** only when the user explicitly opts into **T3 Code Custom Frontend** (with a Privacy Shield Custom Frontend bundle), install/reload with `--control-cors-origin t3code://app --control-cors-allow-tokenless-desktop`. If `tailscale serve status` shows Tailscale Serve is proxying port `8787` on a remote host, pass both `--allowed-host <tailnet-host>:<port>` and `--allowed-host <tailnet-host>` (and link `https://<host>.<tailnet>.ts.net:<port>/` in Step 3). If the user has a custom local Safe Tools MCP wrapper (per `docs/custom-tools.md`), pass `--mcp-command /path/to/your-mcp-wrapper` (explicit flag only; validated fail-closed and persisted as `AI_PRIVACY_KIT_MCP_COMMAND` in the service environment):

```bash
# Local Mac with T3 Code Custom Frontend (opt-in only):
privacy-kit service install --control-cors-origin t3code://app --control-cors-allow-tokenless-desktop

# Local Mac with T3 Code Custom Frontend + optional custom local MCP wrapper:
privacy-kit service install --control-cors-origin t3code://app --control-cors-allow-tokenless-desktop --mcp-command /path/to/your-mcp-wrapper

# Remote Mac proxied via Tailscale Serve (add --control-cors-* only if T3 Code Custom Frontend is opted in;
# replace host.example.ts.net:8445 with the exact tailscale serve status host/port):
privacy-kit service install --control-cors-origin t3code://app --control-cors-allow-tokenless-desktop --allowed-host host.example.ts.net:8445 --allowed-host host.example.ts.net
```

### Reload after a settings change

The running service reads its settings when it starts. After `privacy-kit config set`, reload it. If you do not, the Dashboard shows old values, and the next save there undoes your change. Skip reload if the background service is not installed yet.

- **macOS:** run `privacy-kit service install` again, with the same options as before.
- **Linux:** run `systemctl --user restart ai-privacy-kit.service`.
- **macOS (in-place reload / troubleshooting):** to restart the LaunchAgent in place without rewriting its plist (preserving any custom `--allowed-host` or `--control-cors-*` flags), run `launchctl kickstart -k gui/$(id -u)/com.ai-privacy-kit.gateway`. Note: macOS caches Screen Recording (`CGPreflightScreenCaptureAccess()`) per process, so Dashboard **Check again** (`POST /v1/control/desktop/check`) probes permissions in a fresh subprocess and restarts the managed LaunchAgent automatically — users never need to run `launchctl kickstart` manually after granting Desktop Control permissions.

## Connect the AI apps

Do this yourself for each app that the user approved (Safety Rule 2). `--allow-edits` gives the AI app the offline workspace. The app can then read and edit the **masked copy**. It never changes real files: only the user's own `mirror apply` or `proposals apply` does that. Without this flag, the app gets the safe search and table tools but cannot open the safe copy at all.

**Claude Code and Codex** have their own command. It adds one entry and keeps all other settings:

```bash
# Claude Code (works in all folders)
claude mcp add --scope user ai-privacy-kit -- privacy-kit mcp --allow-edits

# Codex CLI
codex mcp add ai-privacy-kit -- privacy-kit mcp --allow-edits
```

If a command says that `ai-privacy-kit` already exists, that is not an error: keep the entry. If an app cannot find `privacy-kit`, use the full path that `command -v privacy-kit` prints. The user must open a new chat after connecting.

### OpenCode

If `opencode mcp add --help` shows `--global`, use its own command:

```bash
opencode mcp add --global ai-privacy-kit -- privacy-kit mcp --allow-edits
```

An older OpenCode asks questions there instead. Then use this safe update. It adds only the `ai-privacy-kit` entry, keeps all other settings, writes the file in one step with `0600` permissions, and prints nothing from it:

```python
import json, os, pathlib, tempfile

folder = pathlib.Path(os.environ.get("XDG_CONFIG_HOME") or pathlib.Path.home() / ".config") / "opencode"
path = folder / "opencode.json"
stop = "STOP: nothing changed. Give the user the entry to add."
if path.is_symlink() or (folder / "opencode.jsonc").exists():
    raise SystemExit(stop)
try:
    config = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    config.setdefault("mcp", {}).setdefault(
        "ai-privacy-kit",
        {"type": "local", "command": ["privacy-kit", "mcp", "--allow-edits"], "enabled": True},
    )
except (ValueError, AttributeError):  # The file has comments, or a shape that this code does not know.
    raise SystemExit(stop) from None
folder.mkdir(parents=True, exist_ok=True)
fd, new = tempfile.mkstemp(dir=folder)  # Only the user can read this file (0600).
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(config, out, indent=2, ensure_ascii=False)
os.replace(new, path)
print("OpenCode is connected.")
```

If it stops, show the user the `ai-privacy-kit` entry from the code, to add under `"mcp"` in their own file.

### Your own tools (optional)

Mail, chats, a calendar, or a database: see [Mail, chats, calendar, and other tools](#mail-chats-calendar-and-other-tools).

## If You Are Running Inside T3 Code

1. **NEVER hand-edit T3 Code's `settings.json`.**
2. After the user approves, call `t3_mcp_server_update` and register the server `ai-privacy-kit`:
   - `command`: `"privacy-kit"`, `args`: `["mcp", "--allow-edits"]`.
   - If `privacy-kit` is not on `PATH`: `command`: the full path to the Python that runs it, `args`: `["-m", "gateway.v2_cli", "mcp", "--allow-edits"]`.
3. This works the same for each provider in T3 Code, with an API key or a web login.
4. For the Tinfoil key, use `request_secret` ([how](#the-tinfoil-key)). Never send the user to Terminal for it.
5. **Optional, T3 Code Custom Frontend:** only if the user loads a Privacy Shield Custom Frontend bundle and explicitly opts in during Step 2, install/reload the service with the T3 Code CORS (and Tailscale Serve, if active) flags in [Background service](#background-service). `privacy-kit serve` handles `sandbox-airlock-*` models (`sandbox-airlock-neon`, `sandbox-airlock-opus`, `sandbox-airlock-astra`, `sandbox-airlock-helium`) directly on `http://127.0.0.1:8787/v1` for the Privacy Shield toggle (running full Seatbelt Claude Code, Codex CLI, or Antigravity CLI turns with prompt masking, streaming rehydration, and `Review & Apply`). If the user sets up a custom local MCP wrapper (per `docs/custom-tools.md`), passing `--mcp-command <absolute-path>` to `privacy-kit service install` wires those custom Safe Tools into T3 Privacy Shield chats too. The user loads the bundle with **View → Use Custom Frontend…** to get the Privacy Shield toggle in the permissions menu at the bottom right.

## Settings for each choice

Put everything that the user picked in **one** `privacy-kit config set` command, then [reload the service](#reload-after-a-settings-change) once.

| Choice | Settings |
|---|---|
| B. Private Cloud AI via Tinfoil | `private_files_mode=tee_or_zdr tee_provider=tinfoil openweight_zdr_model=gemma4-31b` |
| B. Local AI only | `private_files_mode=local_only` |
| C. Ollama with `gemma4:12b` | `local_chat_url=http://127.0.0.1:11434 local_chat_model=gemma4:12b local_vision_url=http://127.0.0.1:11434 local_vision_model=gemma4:12b` |
| D. Browser Control, view only | `browser_interaction_mode=read_only` |
| D. Desktop Control, view only | `desktop_control_mode=inspect` |

For example, for "go":

```bash
privacy-kit config set private_files_mode=tee_or_zdr tee_provider=tinfoil openweight_zdr_model=gemma4-31b local_chat_url=http://127.0.0.1:11434 local_chat_model=gemma4:12b local_vision_url=http://127.0.0.1:11434 local_vision_model=gemma4:12b browser_interaction_mode=read_only
```

Web Search, Image Reader, Safe Spreadsheets, Document Reader, and the safety scan are on by default.

## Local AI model

Only after the user approved it. The edit safety scan of **Review & Apply** runs strictly on the user's computer and never uses cloud AI, so it needs a local model. Without one, only the instant built-in rules check the edits.

**Always probe already-running loopback servers first** (`127.0.0.1:8788`, `:8080`, `:1234`, `:11434` via `/v1/models` or `privacy-kit doctor --json`). If a local model (such as `gemma-4-12b-vision`, `gemma4`, or `qwen`) is already running on localhost, reuse it instead of installing Ollama and downloading a duplicate 8 GB model:

```bash
# Example: reuse an already-running local OpenAI-compatible server
privacy-kit config set local_chat_url=http://127.0.0.1:8080 local_chat_model=gemma-4-12b-vision local_vision_url=http://127.0.0.1:8080 local_vision_model=gemma-4-12b-vision
```

Install Ollama and pull `gemma4:12b` only when no local model server is already running:

```bash
brew install ollama && brew services start ollama   # only if Ollama is missing; without Homebrew: https://ollama.com
ollama pull gemma4:12b                              # about 8 GB, reads text and images
```

Then use the [settings](#settings-for-each-choice). With "Local AI only" and no local model, Sensitive files stay safely paused on this computer.

## Local helpers

Install only what the user approved. On Linux, a command that needs `sudo` is for the user to run.

| Helper | What it is for | Install |
|---|---|---|
| `tinfoil-proxy` | Private Cloud AI, and understanding images | See [Private Cloud AI](#private-cloud-ai-tee-providers) |
| `tesseract` | Reads text in images offline | `brew install tesseract` (Linux: package `tesseract-ocr`) |
| OpenCode Browse (`browse`) | Browser Control, first choice | Nothing to install if `browse` is there. `browse status` shows if its browser is connected |
| Playwright | Browser Control, only if `browse` is missing | `npm install -g playwright && playwright install chromium` |
| macOS permissions | Desktop Control | Open the Dashboard on the host Mac (`open http://127.0.0.1:8787/#safe-tools`) or macOS Privacy & Security so the user can toggle **Python** on under Screen Recording and Accessibility, then select **Check again** — Privacy Shield detects the new permission and refreshes automatically. You cannot toggle permissions for them |

## Private Cloud AI (TEE) Providers

This is the recommended place for Sensitive files and images: strong enough for full-quality answers, and encrypted on the user's computer first. The default model is **`gemma4-31b`**. Install it only after the user approved it. If they ask for another provider, explain its trust level in plain words:

| Provider (`tee_provider`) | In plain words | Trust level | Setup |
|---|---|---|---|
| **Tinfoil (`tinfoil`), recommended** | Your Mac checks the sealed machine and encrypts first. Nobody in between can read it. $0/month, pay as you go. | `verified_e2ee_proxy` | `curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh \| sh`, then run `tinfoil-proxy` (`http://127.0.0.1:3301/v1`). Key file: `~/.config/tinfoil/api-key` |
| **Maple (`maple`)** | The same protection. Good if the user already pays for Maple ($20/month Pro). | `verified_e2ee_proxy` | Get `maple-proxy` from the `MaplePrivacyLabs/Maple` releases and run it (`http://127.0.0.1:8080/v1`). Key file: `~/.config/maple/api-key` |
| **OpenRouter (`openrouter_tee`), fallback** | **OpenRouter can read the text before it reaches the sealed machine.** Fine for masked work, not for Sensitive files. | `provider_declared_tee` (`:tee`) or `policy_zdr` | No extra program. Key file: `~/.config/openrouter/api-key` |

1. Install `tinfoil-proxy` if it is missing, and save [the key](#the-tinfoil-key).
2. If it does not run yet, start it in the background: `nohup tinfoil-proxy >/dev/null 2>&1 &`. It stops when the computer restarts. Tell the user that `tinfoil-proxy` starts it again.
3. Use the [settings](#settings-for-each-choice), then run `privacy-kit doctor` to check the connection.

If the connection stops, or there is no key yet, Sensitive files wait. Privacy Shield never sends them to a regular cloud AI instead. Custom host adapters can also use **NEAR AI Cloud** (`cloud.near.ai`).

### The Tinfoil key

The user makes the key in their own account: https://tinfoil.sh, then **Get Started** and **Inference API**.

**Inside T3 Code**, do not send the user to Terminal, and never ask for the key in the chat. After the approval, call **`request_secret`** with the label "Tinfoil API key", a short reason, the `url` `https://tinfoil.sh`, and `delivery: "file"`. The user fills in a private card, and you get the path of a file. Save it without showing it:

```bash
mkdir -p ~/.config/tinfoil && install -m 600 "/path/from/request_secret" ~/.config/tinfoil/api-key
```

**In any other app**, the user copies the key and then pastes this line into their own Terminal (macOS): `mkdir -p ~/.config/tinfoil && (umask 077; pbpaste > ~/.config/tinfoil/api-key) && chmod 600 ~/.config/tinfoil/api-key`

If the user closes the card, go on with the rest. Sensitive files wait safely until the key is there.

## Cloud provider privacy

This is a checklist in the Dashboard: **Agents & Guard** (stage 4), http://127.0.0.1:8787/#retention. Do not put it in the setup message. Help only when the user asks. `privacy-kit retention --check --json` looks and changes nothing: report the providers with `"connected": true` that are not `"checked": true` yet.

| `id` | Direct link | What to switch |
|---|---|---|
| `claude` | https://claude.ai/settings/data-privacy-controls | Turn off "Help improve Claude" |
| `openai` | https://chatgpt.com/#settings/DataControls | Turn off "Improve the model for everyone" |
| `google` | https://myactivity.google.com/product/gemini | Turn off "Gemini Apps Activity" (or "Gemini History") |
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
