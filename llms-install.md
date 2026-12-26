# AI Agent Installation Guide (`ai-privacy-kit`)

Use this guide when a user asks you to install, verify, or set up `ai-privacy-kit` on their machine.

## Strict Agent Rules (Read First)

1. **Install, verify, explain, then STOP.** Complete Steps 1–3 below (`install`, `init`, and `privacy-kit doctor && privacy-kit selftest`), summarize the results clearly for the user, and **STOP and wait for explicit user approval** before onboarding folders (`privacy-kit mirror onboard`), installing a background service (`privacy-kit service install`), or connecting any AI agent.
2. **NEVER hand-edit agent dotfiles.** Do **not** modify `~/.claude/settings.json`, `~/.codex/config.toml`, `opencode.json`, or T3 Code's `settings.json` directly. Print the snippet for the user, or inside T3 Code register MCP via `t3_mcp_server_update` only after explicit user approval.
3. **NEVER read, print, log, or copy credentials.** Do **not** inspect or echo `.env` files, API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, etc.), `~/.ssh`, OS Keychain entries, or `pseudonym_map.json` / `pseudonym_map.enc`.
4. **Stop immediately on any error.** If any command returns a non-zero exit code or fails a verification check, **STOP** and show the user the exact command and verbatim output. Never bypass a failing check or improvise an unverified workaround.

---

## 5-Step Installation & Verification Flow

Requires **Python 3.11+**. The core runtime has **zero third-party dependencies** (`dependencies = []`).

### Step 1 — Install `ai-privacy-kit`

Choose the package runner already available on the user's machine:

```bash
# Recommended isolated CLI install (pipx)
pipx install ai-privacy-kit

# Or with uv
uv tool install ai-privacy-kit

# Or one-shot without permanent install
uvx --from ai-privacy-kit privacy-kit --help
```

If installing from a local git clone of this repository instead of PyPI:

```bash
pipx install .
# Or editable inside an active virtual environment:
pip install --no-build-isolation --no-deps -e .
```

**Optional extras** (everything works without them; install only if the user wants at-rest pseudonym map encryption or local ML entity detection):

```bash
# Encrypt restore maps at rest (AES-256-GCM + OS Keychain) + optional local PII NER
pipx inject ai-privacy-kit cryptography newmean-pii

# Or with pip extras:
# pip install "ai-privacy-kit[encryption,ner]"
# Optional GLiNER backend: pip install "ai-privacy-kit[gliner]"
```

Verify the CLI is on `PATH`:

```bash
privacy-kit --help
```

### Step 2 — Initialize Local Settings (`0600`)

Run the non-interactive initializer. It probes loopback local LLM servers only (`127.0.0.1`), writes `0600` settings to `~/.local/state/ai-privacy-kit/control-center.json` if none exist, preserves existing settings unless `--force` is passed, and prints MCP client snippets:

```bash
privacy-kit init --yes
```

### Step 3 — Verify Wall 2 and Wall 3 Locally (0 Cloud Bytes)

Run both built-in verification suites before connecting any agent:

```bash
privacy-kit doctor && privacy-kit selftest
```

- `privacy-kit doctor` runs strictly read-only host, permission (`0700`/`0600`), encryption, and live Wall 3 OS sandbox escape probes (macOS Seatbelt).
- `privacy-kit selftest` mints fresh synthetic canaries and verifies Wall 2 end-to-end against an in-process proxy (0 external network calls, 0 persistent files left behind).

**STOP HERE.** Report the exact `doctor` and `selftest` results to the user, explain the two protection modes below, and ask for explicit approval before running Step 4 or Step 5.

---

### Step 4 — Optional Background Service (After User Approval)

Preview the exact service definition and command first without touching disk or calling `launchctl` / `systemctl`:

```bash
privacy-kit service install --dry-run
```

After the user approves, install and start the loopback-only (`127.0.0.1:8787`) background service:

```bash
privacy-kit service install
privacy-kit service status
```

- **macOS:** writes a `0600` LaunchAgent plist to `~/Library/LaunchAgents/com.ai-privacy-kit.gateway.plist` using `plistlib` with `0700` log dir / `0600` logs under `~/.local/state/ai-privacy-kit/logs/` and boots it with `launchctl bootstrap gui/<uid>` (zero `sudo`, zero `launchctl setenv`).
- **Linux:** writes a `0600` user unit to `~/.config/systemd/user/ai-privacy-kit.service` and enables it with `systemctl --user enable --now`.
- **Clean removal anytime:** `privacy-kit service uninstall` unloads and deletes **only** the plist/unit file — user settings, mirrors, keys, and audit logs remain untouched.

Once running, the local Setup Wizard is at `http://127.0.0.1:8787/setup` and the Control Center Dashboard is at `http://127.0.0.1:8787/dashboard`.

---

### Step 5 — Connect an AI Agent (After User Approval)

Be completely honest about which walls each mode enforces:

| Mode | How to Run | Walls Enforced | What It Does **NOT** Protect |
|---|---|---|---|
| **Proxy Hygiene Mode** | `privacy-kit claude`, `privacy-kit codex`, `privacy-kit opencode` (or `privacy-kit run <agent> -- <args>`) | **Wall 2 only** (Airlock masks & leak-checks API traffic through verified loopback proxy) | Does **not** sandbox local files, does **not** block direct Bash/shell network egress, and cannot intercept proprietary OAuth/web logins that ignore `BASE_URL` |
| **Masked Mirror + Sandbox** | `privacy-kit mirror onboard <dir>` + `privacy-kit mcp` + `privacy-kit proposals` | **Full 3-Wall (Wall 1 + 2 + 3)**: Wall 1 masked mirror + private-file exclusion, Wall 2 Airlock & Safe Tools leak guard, Wall 3 offline OS Seatbelt sandbox | Requires explicit Review & Apply (`privacy-kit proposals apply`) before edits touch real files; OS Seatbelt isolation requires macOS |

#### Option A: Terminal Coding Agents (Proxy Hygiene Mode — Wall 2 Only)

```bash
privacy-kit claude
privacy-kit codex
privacy-kit opencode

# Pass extra agent arguments after `--`:
privacy-kit run claude --port 8787 -- --model sonnet
```

Fail-closed guardrails enforced automatically by `privacy-kit run`:
- Verifies `GET http://127.0.0.1:<port>/health` returns HTTP 200 with `"status": "ok"` and `"service": "ai-privacy-kit"`.
- Starts a foreground-scoped ephemeral proxy cleaned up on exit (or fails closed with `--no-autostart`).
- Strips all cloud/proxy bypass variables (`CLAUDE_CODE_USE_BEDROCK`, `CLAUDE_CODE_USE_VERTEX`, `CLAUDE_CODE_USE_FOUNDRY`, `ANTHROPIC_BEDROCK_BASE_URL`, `ANTHROPIC_VERTEX_BASE_URL`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` in both cases, `ANTHROPIC_API_URL`, `OPENAI_API_BASE`) before setting `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`.
- **OAuth bypass fail-loud guard:** `agy` (proprietary OAuth ignores `BASE_URL`) and key-less `claude` / `codex` (missing `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`, which indicates OAuth/subscription login) fail closed with a prominent warning recommending API-key mode or Masked Mirror + MCP (`privacy-kit mcp`) unless `--allow-oauth-unproxied` is explicitly passed.

> **Optional Wall-2 bypass lockdown (macOS, zero code):** Proxy Hygiene Mode masks API traffic but cannot stop an agent's Bash tool or OAuth login from dialing the internet directly. Install **[LuLu](https://objective-see.org/products/lulu.html)** (free, open-source macOS firewall) or **Little Snitch** to restrict agent binaries to `127.0.0.1:8787` only—or use **Masked Mirror + Sandbox** for full 3-Wall protection.

#### Option B: Masked Mirror + Sandbox (Full 3-Wall Protection)

After the user approves which folder(s) to onboard:

```bash
privacy-kit mirror onboard /path/to/your-repo-or-vault
privacy-kit mirror list
```

Then connect Safe Tools MCP (`privacy-kit mcp`) in the user's AI client using the snippet printed by `privacy-kit init --yes` (remember Rule 2: never hand-edit client dotfiles). Review and apply proposed mirror edits locally with:

```bash
privacy-kit proposals list
privacy-kit proposals show <proposal_id>
privacy-kit proposals apply <proposal_id>
```

---

## Optional: Private Cloud AI (TEE) Providers

If the user opts into **Private Cloud AI (TEE)** (`privacy-kit config set default_engine=tee_or_zdr` or `private_files_mode=tee_or_zdr`), explain the 3 provider choices with their exact trust levels (and wait for approval before installing any external binary):

| Provider (`tee_provider`) | Trust level (`tee_trust_level`) | Setup & Trade-off |
|---|---|---|
| **Tinfoil (`tinfoil`) — Recommended** | **`verified_e2ee_proxy`** (`Verified E2EE · Pay-as-you-go $0/mo`) | Your Mac verifies the hardware attestation quote and encrypts prompts before they leave. Install via `curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh \| sh` (or Mac `.pkg`), run `tinfoil-proxy` (`http://127.0.0.1:3301/v1`), save key `0600` at `~/.config/tinfoil/api-key` (never read/print the key). |
| **Maple (`maple`) — Alternative** | **`verified_e2ee_proxy`** (`Verified E2EE · $20/mo Pro`) | Good if the user already uses Maple. Download `maple-proxy` from `MaplePrivacyLabs/Maple` Releases, run on `http://127.0.0.1:8080/v1`, save key `0600` at `~/.config/maple/api-key`. |
| **OpenRouter `:tee` (`openrouter_tee`) — Fallback** | **`provider_declared_tee`** (`:tee`) / **`policy_zdr`** (non-`:tee`) | No local proxy needed, **but OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave.** Fine for masked work; keep unmasked Private (`STRICT`) files on **Local AI** or **Verified E2EE (`Tinfoil` / `Maple`)**. |

Configure via `privacy-kit config set tee_provider=tinfoil` (or `maple` / `openrouter_tee` / `custom_tee_proxy`), verify local proxy reachability with `privacy-kit doctor`, and rely on fail-closed behavior (HTTP 503 if the local TEE proxy is stopped — never silently falls back to OpenRouter or regular cloud).

*Developer note:* Custom host adapters can also integrate **NEAR AI Cloud** (`cloud.near.ai`, pay-as-you-go E2EE v4 SDK) without adding core runtime dependencies.

---

## If You Are Running Inside T3 Code

Follow these T3 Code-specific rules strictly:

1. **NEVER hand-edit T3 Code's `settings.json`.**
2. **Register Safe Tools MCP via `t3_mcp_server_update` after explicit user approval.** Once the user approves, call T3 Code's `t3_mcp_server_update` tool to register the server `ai-privacy-kit` with:
   - `command`: `"privacy-kit"`, `args`: `["mcp"]` (when `privacy-kit` is on `PATH`), or
   - fallback `command`: absolute Python executable (`sys.executable`), `args`: `["-m", "gateway.v2_cli", "mcp"]`.
3. **Recommend the background service (`privacy-kit service install`)** after user approval so the loopback proxy (`http://127.0.0.1:8787`) and Control Center dashboard (`http://127.0.0.1:8787/dashboard`) stay running across sessions.
4. **Explain both T3 Code protection modes clearly to the user:**
   - **Full 3-Wall Mode (Recommended — works with ALL T3 Code providers, including proprietary OAuth/web-login models):** Onboard folders via `privacy-kit mirror onboard <dir>` and register `privacy-kit mcp` via `t3_mcp_server_update`. Workspace access runs inside the Masked Mirror + offline Seatbelt sandbox (Wall 1 + 2 + 3), and edits are staged for local Review & Apply (`privacy-kit proposals`).
   - **Proxy Hygiene Mode (Wall 2 only — API-key T3 Code providers only):** Set `ANTHROPIC_BASE_URL=http://127.0.0.1:8787` or `OPENAI_BASE_URL=http://127.0.0.1:8787/v1` in the API-key provider configuration. This masks API traffic only; it does **not** sandbox local files or block direct shell egress. Proprietary OAuth/web-login providers ignore `BASE_URL` and must use Full 3-Wall Mode (Masked Mirror + `privacy-kit mcp`).
