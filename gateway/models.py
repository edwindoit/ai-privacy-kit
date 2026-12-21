"""Core data types and error hierarchy for the local privacy gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


class GatewayError(RuntimeError):
    """Base error for all gateway failures."""


class GatewayConfigError(GatewayError):
    """Invalid or inconsistent configuration (fail closed, exit 2)."""


class GatewayUnavailableError(GatewayError):
    """Local model endpoint unavailable and fallback disabled (exit 75)."""


class PrivacyLeakError(GatewayError):
    """Output leaked a hard-excluded private chat ID or private marker (exit 2)."""


class GatewayRefusalError(GatewayError):
    """Model refused untrusted input (fail closed, exit 2; do not retry or fall back)."""


class ValidationError(GatewayError):
    """Model JSON response violated the canonical output schema."""


@dataclass(frozen=True)
class Message:
    """Unified read-only message record across chat and email sources."""

    id: str
    ts: datetime
    network: str  # e.g. "slack", "whatsapp", "telegram", "mail"
    chat_id: str
    chat: str
    sender: str
    text: str
    mine: bool = False
    workspace: str = ""  # Slack workspace name or mail account label
    subject: str = ""
    from_addr: str = ""
    to_addrs: tuple[str, ...] = ()
    cc_addrs: tuple[str, ...] = ()
    thread: str = ""
    reply_to: str = ""
    attachment: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts.isoformat(),
            "network": self.network,
            "workspace": self.workspace,
            "chat_id": self.chat_id,
            "chat": self.chat,
            "sender": self.sender,
            "mine": self.mine,
            "text": self.text,
            "subject": self.subject,
            "from_addr": self.from_addr,
            "to_addrs": list(self.to_addrs),
            "cc_addrs": list(self.cc_addrs),
            "thread": self.thread,
            "reply_to": self.reply_to,
            "attachment": self.attachment,
        }


@dataclass(frozen=True)
class ChatRule:
    """One listed work chat or hard-excluded private chat."""

    chat_id: str
    network: str
    name: str
    project: str = ""


@dataclass(frozen=True)
class ProjectInfo:
    """Compact project metadata used to ground attribution without bloated prompts."""

    id: str
    name: str
    aliases: tuple[str, ...] = ()
    people: tuple[str, ...] = ()
    channels: tuple[str, ...] = ()
    disambiguation: str = ""


@dataclass
class PolicyStats:
    """Deterministic pre-filter drop counts for audit and telemetry."""

    raw_total: int = 0
    kept_total: int = 0
    dropped_private_chat: int = 0
    dropped_slack_bot: int = 0
    dropped_slack_social: int = 0
    dropped_service_chat: int = 0
    dropped_auto_mail: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "raw_total": self.raw_total,
            "kept_total": self.kept_total,
            "dropped_private_chat": self.dropped_private_chat,
            "dropped_slack_bot": self.dropped_slack_bot,
            "dropped_slack_social": self.dropped_slack_social,
            "dropped_service_chat": self.dropped_service_chat,
            "dropped_auto_mail": self.dropped_auto_mail,
        }


@dataclass(frozen=True)
class GatewayConfig:
    """Validated gateway configuration loaded from TOML."""

    owner_name: str
    owner_aliases: frozenset[str]
    timezone: str
    source_path: Path
    archive_dir: Path
    local_base_url: str
    local_model: str
    local_api_key_env: str
    work_networks: tuple[str, ...]
    work_chats: dict[str, ChatRule]
    private_chats: dict[str, ChatRule]
    social_channels: frozenset[str]
    bot_senders: frozenset[str]
    service_chats: frozenset[str]
    preserve_emails: frozenset[str]
    national_id_validators: tuple[str, ...]
    projects: tuple[ProjectInfo, ...]
    daily_chunk_char_budget: int = 25_000
    query_char_budget: int = 28_000
    query_multi_chat_char_cap: int = 4_500
    query_default_effort: str = "medium"
    archive_retention_days: int = 30
    extra_private_markers: tuple[str, ...] = field(default_factory=tuple)
    local_query_model: str = ""
    auto_swap_models: bool = True

    @property
    def effective_query_model(self) -> str:
        """Model used for Mode B queries (defaults to `local_model` when `local_query_model` is unset)."""
        return self.local_query_model or self.local_model
