"""Minimal read-only MessageSource protocol.

Implement this single method to connect any local inbox, mail store, Slack export,
Matrix bridge, Beeper, or unified local inbox database to the gateway.
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from gateway.models import Message


class MessageSource(Protocol):
    """Read-only provider of unified messages within a time window."""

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
        """Return matching messages ordered chronologically (oldest first)."""
        ...
