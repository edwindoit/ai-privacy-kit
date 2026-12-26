# How to Build Your Own Safe Tool / Plugin

This guide shows how to connect your own CLIs, scripts, or APIs to AI agents without breaking Privacy Shield's 3-Wall protection.

Choose **Pattern A** when the model stays private (Local AI or Verified E2EE TEE), or **Pattern B** when a Frontier cloud model must use your tool.

---

## Pattern A — Local AI or Private Cloud (TEE) Only

If a workflow runs strictly on **Local AI** (`default_engine=local_only`) or a **Verified E2EE TEE proxy** (`tinfoil` / `maple`):
- Your custom MCP server or CLI can read raw local data or perform controlled writes directly on your device, because no plaintext leaves for a Frontier cloud provider.
- Keep standard hygiene anyway: require explicit human confirmation before irreversible actions (`pay`, `send`, `submit`, `delete`, `upload`), and never share credentials in prompts or logs.

---

## Pattern B — Host-Side Airlock MCP Wall (For Frontier Cloud Models)

### Why raw CLIs inside the Sandbox fail

Do not try to run your custom CLI or API client directly inside the Wall 3 Seatbelt sandbox:
1. **Seatbelt blocks network and host databases.** The sandbox runs with `allow_network=False` and no access to `$HOME` or host credentials, so a raw CLI cannot reach your API or local SQLite DB.
2. **An agent cannot enforce its own masking.** Asking a cloud agent to "redact names before reading stdout" fails as soon as a prompt injection or tool output includes raw PII.
3. **Separate processes lose session pseudonym consistency.** If an outside script creates its own `[PERSON_1]` labels independently from the active `AirlockSession`, `PERSON_1` in your tool output will not match `<<PERSON_<nonce>_1>>` in the Masked Mirror files.

### Copy-Paste Python Reference (~40 Lines)

Run your read-only CLI or API **on the host** behind `PrivacyMcpHandlers` so it shares the active session's `AirlockSession` pseudonym map and fails closed through `verify_no_outbound_leaks`. For any write action (send email, create invoice, update ticket), return a staged proposal via `propose_action` for human review instead of executing it directly.

```python
from __future__ import annotations

import json
import subprocess
from typing import Any

from gateway.core.airlock import AirlockSession, hard_redact_irreversible
from gateway.core.control_center import ControlCenterSettings
from gateway.core.privacy_mcp import PrivacyMcpHandlers, PrivacyMcpServer


def make_safe_crm_reader(session: AirlockSession):
    """Wrap a host-side read-only CLI so output shares the live session pseudonym map."""
    def _read_crm(query: str, top_k: int = 5, scope: str = "work") -> list[dict[str, Any]]:
        # 1. Restore any session stand-in (e.g. <<PERSON_..._1>>) strictly on the host.
        local_query = session.rehydrate(query).strip()[:200]
        # 2. Run your read-only host CLI with an argument list (never shell=True).
        proc = subprocess.run(
            ["my-crm-cli", "search", "--limit", str(top_k), "--query", local_query],
            capture_output=True, text=True, timeout=10, check=True,
        )
        # 3. Hard-strip secrets/IBANs/paths, mask with the SAME session, and leak-check!
        raw_hits = json.loads(proc.stdout)[:top_k]
        safe_hits: list[dict[str, Any]] = []
        for row in raw_hits:
            clean, _ = hard_redact_irreversible(str(row.get("summary", "")))
            masked = session.mask(clean).masked_text
            session.verify_no_outbound_leaks(masked)  # fail closed on any surviving secret
            safe_hits.append({"title": session.mask(str(row.get("title", ""))).masked_text, "snippet": masked})
        return safe_hits
    return _read_crm


# Attach to the portable MCP server; write actions go through `propose_action` for human approval.
settings = ControlCenterSettings()
session = AirlockSession("custom-tool-session", config=settings.build_airlock_config())
handlers = PrivacyMcpHandlers(
    settings_provider=lambda: settings,
    airlock_session=session,
    comms_search_fn=make_safe_crm_reader(session),
    read_only=False,  # allows staging write proposals via `propose_action`, never auto-executes
)
server = PrivacyMcpServer(handlers)
# Run with: server.serve_stdio()
```

---

## 4-Point "What Breaks Safety" Checklist

Before enabling any custom tool or MCP plugin alongside Frontier cloud models, verify all four rules:

1. **Never punch network holes in Seatbelt.** Allowing outbound TCP/DNS inside the sandbox lets a prompt-injected agent exfiltrate the workspace directly. Keep all network access on the host behind a validated MCP wall.
2. **Never let the agent run unmasked CLIs itself.** If the agent can invoke `curl`, `sqlite3`, `gh`, or mail CLIs directly on raw host data, Wall 2 masking is bypassed.
3. **Never return raw paths, raw IDs, or raw attachments.** Strip absolute local paths, database row IDs that encode emails/phones, and unmasked file attachments; return opaque session handles (as `search_comms` + `read_image` do).
4. **Never auto-run external sends with folders connected.** Whenever a Masked Mirror or workspace is mounted, external writes (`send`, `pay`, `submit`, `delete`, `upload`) must stage as a proposal (`propose_action`) for explicit human approval.
