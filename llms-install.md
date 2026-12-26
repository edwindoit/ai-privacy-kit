# AI Agent Installation Guide (`ai-privacy-kit`)

Use this guide when a user asks you to install, verify, or set up `ai-privacy-kit` on their machine.

## Strict Agent Rules (Read First)

1. **Install, verify, explain, then STOP.** Complete Steps 1–2 below (`install` and `privacy-kit setup --yes --no-open --no-service`, or `privacy-kit init --yes` + `privacy-kit doctor && privacy-kit selftest`), summarize the results clearly for the user, and **STOP and wait for explicit user approval** before onboarding folders (`privacy-kit mirror onboard`), installing a background service (`privacy-kit service install`), or connecting any AI agent.
2. **NEVER hand-edit agent dotfiles.** Do **not** modify `~/.claude/settings.json`, `~/.codex/config.toml`, `opencode.json`, or T3 Code's `settings.json` directly. Print the snippet for the user, or inside T3 Code register MCP via `t3_mcp_server_update` only after explicit user approval.
3. **NEVER read, print, log, or copy credentials.** Do **not** inspect or echo `.env` files, API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, etc.), `~/.ssh`, OS Keychain entries, or `pseudonym_map.json` / `pseudonym_map.enc`.
4. **Stop immediately on any error.** If any command returns a non-zero exit code or fails a verification check, **STOP** and show the user the exact command and verbatim output. Never bypass a failing check or improvise an unverified workaround.

---

## Platform Note (macOS Only Today for Wall 3)

- **macOS:** Full 3-Wall Masked Mirror + Seatbelt Sandbox works out of the box.
- **Linux / Omarchy:** Walls 1 & 2, `systemd --user`, `secret-tool`, and Browser Control work today; Wall 3 OS sandbox (`bwrap --unshare-net` in `gateway/core/masked_mirror.py` + `gateway/core/diagnostics.py`) and optional Wayland/Hyprland `DesktopDriver` (`gateway/core/desktop_agent.py`) are open PR targets. Tell Linux users this honestly before proceeding.

---

## Fast Installation & Verification Flow

Requires **Python 3.11+**. The core runtime has **zero third-party dependencies** (`dependencies = []`). The `[recommended]` extra adds `cryptography` (AES-256-GCM + Keychain) and `newmean-pii` (11 MB local name detector).

### Step 1 — Install `ai-privacy-kit` & Run Non-Interactive Verification

Run the user-space bootstrap script (zero `sudo`, auto-selects `uv`, `pipx`, or an isolated venv at `~/.local/venvs/ai-privacy-kit`, installs `[recommended]`, and runs `privacy-kit setup --yes --no-open --no-service`):

```bash
# Inside a local checkout:
bash scripts/install.sh --non-interactive

# Or directly from GitHub (non-interactive):
curl -fsSL https://raw.githubusercontent.com/edwindoit/ai-privacy-kit/main/scripts/install.sh | bash -s -- --non-interactive
```

Or install manually with the package runner already available on the user's machine (no PyPI prerequisite):

```bash
# Recommended isolated CLI install (uv)
uv tool install "ai-privacy-kit[recommended] @ git+https://github.com/edwindoit/ai-privacy-kit.git"

# Fallback with pipx
pipx install "ai-privacy-kit[recommended] @ git+https://github.com/edwindoit/ai-privacy-kit.git"

# Fallback with an isolated user venv (zero uv/pipx required)
python3 -m venv ~/.local/venvs/ai-privacy-kit
~/.local/venvs/ai-privacy-kit/bin/python -m pip install --upgrade "ai-privacy-kit[recommended] @ git+https://github.com/edwindoit/ai-privacy-kit.git"
mkdir -p ~/.local/bin && ln -sfn ~/.local/venvs/ai-privacy-kit/bin/privacy-kit ~/.local/bin/privacy-kit
```

If installing from a local git clone:

```bash
git clone https://github.com/edwindoit/ai-privacy-kit.git
cd ai-privacy-kit
pip install --no-build-isolation --no-deps -e .
# Optional zero-extra install without cryptography/newmean-pii:
#   uv tool install "ai-privacy-kit @ git+https://github.com/edwindoit/ai-privacy-kit.git"
```

Verify the CLI is on `PATH`:

```bash
privacy-kit --help
```

### Step 2 — Run 60-Second Setup & Verify Wall 2 + Wall 3 Locally

If you installed manually (or passed `--no-setup`), run the non-interactive setup command. It silently probes `127.0.0.1` only (zero external calls), writes `0600` settings to `~/.local/state/ai-privacy-kit/control-center.json` if none exist (preserving existing settings), runs both `doctor` and `selftest`, and never installs a service, pulls models, or opens a browser:

```bash
privacy-kit setup --yes --no-open --no-service
```

Or run the individual steps explicitly:

```bash
privacy-kit init --yes
privacy-kit doctor && privacy-kit selftest
```

- `privacy-kit doctor` runs strictly read-only host, permission (`0700`/`0600`), encryption, and live Wall 3 OS sandbox escape probes (macOS Seatbelt).
- `privacy-kit selftest` mints fresh synthetic canaries and verifies Wall 2 end-to-end against an in-process proxy (zero external network calls, zero persistent files left behind).

**STOP HERE.** Report the exact `doctor` and `selftest` results to the user, explain Full 3-Wall protection (**Masked Mirror + Sandbox**), and ask the user explicitly whether they want to:
- (a) start the background service (**Step 3**),
- (b) onboard folders and connect their AI agent (**Step 4**), and
- (c) plug in any custom host tools (mail, chats, calendar, internal APIs — see `docs/custom-tools.md`).

---

### Step 3 — Optional Background Service (After User Approval)

Preview the exact service definition first without touching disk or calling `launchctl` / `systemctl`:

```bash
privacy-kit service install --dry-run
```

After the user approves, install and start the loopback-only (`127.0.0.1:8787`) background service:

```bash
privacy-kit service install
privacy-kit service status
```

- **macOS:** writes a `0600` LaunchAgent plist to `~/Library/LaunchAgents/com.ai-privacy-kit.gateway.plist` with `0700` log dir / `0600` logs under `~/.local/state/ai-privacy-kit/logs/` and boots it with `launchctl bootstrap gui/<uid>` (zero `sudo`, zero `launchctl setenv`).
- **Linux:** writes a `0600` user unit to `~/.config/systemd/user/ai-privacy-kit.service` and enables it with `systemctl --user enable --now`.
- **Clean removal anytime:** `privacy-kit service uninstall` unloads and deletes **only** the plist/unit file — user settings, mirrors, keys, and audit logs remain untouched.

Once running, the single Privacy Shield Control Center URL is **`http://127.0.0.1:8787/`** (and **`http://127.0.0.1:8787/#setup`** opens the setup flow directly).

---

### Step 4 — Connect an AI Agent with Masked Mirror + Sandbox (After User Approval)

`ai-privacy-kit` enforces **Full 3-Wall protection (Wall 1 + Wall 2 + Wall 3)** via **Masked Mirror + Sandbox**:

| Wall | What It Enforces | CLI Entrypoint |
|---|---|---|
| **Wall 1 (Masked Mirror)** | Masks entities in a mirrored copy of approved folders, strips Hard Safety Floor secrets, and excludes `sensitivity: strict` notes | `privacy-kit mirror onboard <dir>` |
| **Wall 2 (Airlock & Safe Tools)** | Masks & leak-checks tool outputs and optional loopback proxy requests before any bytes leave | `privacy-kit mcp`, `privacy-kit serve` |
| **Wall 3 (Offline Sandbox)** | Runs agent workspace commands inside a default-deny macOS Seatbelt sandbox (`allow_network=False`, no `$HOME` access) | `privacy-kit mcp`, `privacy-kit proposals` |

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

> **Optional macOS host egress firewall (zero code):** For defense-in-depth alongside Masked Mirror + Sandbox, install **[LuLu](https://objective-see.org/products/lulu.html)** (free, open-source macOS firewall) or **Little Snitch** to audit or restrict outbound connections from local binaries.

#### Optional: Plug In Custom Host Tools (Mail, Chats, Internal APIs)

Ask whether the user wants to connect custom host CLIs or MCPs (such as mail, messaging, calendar, or internal APIs) and direct them to `docs/custom-tools.md`. Follow one of the two safe patterns:

- **Host-side Airlock MCP Wall (for Frontier cloud models):** Wrap read-only host tools on the host side behind `PrivacyMcpHandlers` using the active session's `AirlockSession` pseudonym map and `verify_no_outbound_leaks`, and stage writes through `propose_action` for human approval.
- **Local AI or Verified E2EE TEE only:** Run raw custom host tools strictly with a Local AI (`default_engine=local_only`) or Verified E2EE TEE (`tinfoil` / `maple`) model so no plaintext leaves for a Frontier cloud provider.

Never expose raw, unmasked mail, chat, or database tools directly to a cloud model or inside the offline Seatbelt sandbox.

---

## Optional: Private Cloud AI (TEE) Providers

If the user opts into **Private Cloud AI (TEE)** (`privacy-kit config set default_engine=tee_or_zdr` or `private_files_mode=tee_or_zdr`), explain the 3 provider choices with their exact trust levels (and wait for approval before installing any external binary):

| Provider (`tee_provider`) | Trust level (`tee_trust_level`) | Setup & Trade-off |
|---|---|---|
| **Tinfoil (`tinfoil`) — Recommended** | **`verified_e2ee_proxy`** (`Verified E2EE · Pay-as-you-go $0/mo`) | Your Mac verifies the hardware attestation quote and encrypts prompts before they leave. Install via `curl -fsSL https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh \| sh` (or Mac `.pkg`), run `tinfoil-proxy` (`http://127.0.0.1:3301/v1`), save key `0600` at `~/.config/tinfoil/api-key` (never read/print the key). |
| **Maple (`maple`) — Alternative** | **`verified_e2ee_proxy`** (`Verified E2EE · $20/mo Pro`) | Good if the user already uses Maple. Download `maple-proxy` from `MaplePrivacyLabs/Maple` Releases, run on `http://127.0.0.1:8080/v1`, save key `0600` at `~/.config/maple/api-key`. |
| **OpenRouter `:tee` (`openrouter_tee`) — Fallback** | **`provider_declared_tee`** (`:tee`) / **`policy_zdr`** (non-`:tee`) | No local proxy needed, **but OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave.** Fine for masked work; keep unmasked Private (`STRICT`) files on **Local AI** or **Verified E2EE (`Tinfoil` / `Maple`)**. |

Configure via `privacy-kit config set tee_provider=tinfoil` (or `maple` / `openrouter_tee` / `custom_tee_proxy`), verify local proxy reachability with `privacy-kit doctor`, and rely on fail-closed behavior (HTTP 503 if the local TEE proxy is stopped — never silently falls back to OpenRouter or regular cloud). Custom host adapters can also integrate **NEAR AI Cloud** (`cloud.near.ai`, pay-as-you-go E2EE v4 SDK) without adding core runtime dependencies.

---

## If You Are Running Inside T3 Code

Follow these T3 Code-specific rules strictly:

1. **NEVER hand-edit T3 Code's `settings.json`.**
2. **Register Safe Tools MCP via `t3_mcp_server_update` after explicit user approval.** Once the user approves, call T3 Code's `t3_mcp_server_update` tool to register the server `ai-privacy-kit` with:
   - `command`: `"privacy-kit"`, `args`: `["mcp"]` (when `privacy-kit` is on `PATH`), or
   - fallback `command`: absolute Python executable (`sys.executable`), `args`: `["-m", "gateway.v2_cli", "mcp"]`.
3. **Recommend the background service (`privacy-kit service install`)** after user approval so the loopback proxy (`http://127.0.0.1:8787/`) and Control Center setup (`http://127.0.0.1:8787/#setup`) stay running across sessions.
4. **Configure Full 3-Wall protection (Masked Mirror + Sandbox) for all T3 Code providers:**
   - Onboard folders via `privacy-kit mirror onboard <dir>` and register `privacy-kit mcp` via `t3_mcp_server_update`.
   - Workspace access runs inside the Masked Mirror + offline Seatbelt sandbox (Wall 1 + 2 + 3), works identically across API-key and OAuth/web-login providers, and stages all edits for local Review & Apply (`privacy-kit proposals`).
5. **Optional — T3 Code Custom Frontend:** Once you build a compatible Privacy Shield T3 frontend bundle, users can point T3 Code at it anytime via **View → Use Custom Frontend…** (no `settings.json` edits required).
