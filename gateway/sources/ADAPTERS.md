# Writing a `MessageSource` Adapter

`ai-privacy-kit` ships with a local JSONL adapter ([jsonl_source.py](jsonl_source.py)) so anyone can run the full pipeline immediately without connecting external accounts.

To connect your own inbox, implement the single-method `MessageSource` protocol in [base.py](base.py):

```python
from datetime import datetime
from gateway.models import Message

class MyInboxSource:
    def fetch_messages(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        network: str | None = None,
        workspace: str | None = None,
        chat: str | None = None,
        person: str | None = None,
        from_sender: str | None = None,
        contact: str | None = None,
        grep: str | None = None,
        include_ignored: bool = False,
        include_screened: bool = False,
        include_bulk: bool = False,
    ) -> list[Message]:
        # Query your local store read-only and map each row to `Message`.
        ...
```

## Recommended Integration Patterns

| Data Source | Practical Read-Only Local Approach |
|---|---|
| **Gmail / Fastmail / Work Mail** | Sync locally with `mbsync`/`isync` or `offlineimap` into Maildir, or query IMAP read-only, then map headers + plain-text body to `Message(network="mail", ...)`. |
| **Slack** | Read from a local Slack archive/cache or read-only user/bot token for specific workspaces (`network="slack", workspace="..."`). |
| **WhatsApp / Telegram / Signal** | Use a self-hosted Matrix bridge (for example, `mautrix-*`), Beeper Desktop local store, or a unified local aggregator exposing read-only SQLite/HTTP endpoints. |
| **Quick Prototyping** | Write a small cron script that exports the last 24 hours from your tools into a local `0600` JSONL file and point `source.jsonl_path` at it. |

## Adapter Safety Rules

1. **Read-only only:** Never put send, delete, or calendar-write methods inside a gateway source adapter.
2. **Use stable `chat_id` values:** Layer-1 private chat exclusions match on `chat_id` (not mutable display names that a user or group can rename).
3. **Keep raw stores local:** Run the adapter on the same machine or tailnet as your local LLM so raw unfiltered messages never cross the public internet.
