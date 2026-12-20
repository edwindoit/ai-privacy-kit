"""Shared post-inference validation, redaction, and fail-closed finalization helpers."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable

from gateway.models import ChatRule, GatewayConfig, Message
from gateway.redactor import assert_no_leaks, redact_canonical


def listed_work_rule(msg: Message, config: GatewayConfig) -> ChatRule | None:
    """Return the matching work-chat rule only when BOTH chat_id and network match."""
    rule = config.work_chats.get(msg.chat_id)
    if rule is not None and rule.network == msg.network:
        return rule
    return None


def is_listed_work_chat(msg: Message, config: GatewayConfig) -> bool:
    """Return True only when a message belongs to a work_chats rule on the same network."""
    return listed_work_rule(msg, config) is not None


def opaque_chat_id(network: str, chat_id: str) -> str:
    """Return an opaque, PII-free identifier for cloud-facing chat references."""
    digest = hashlib.sha256(f"{network}\0{chat_id}".encode("utf-8")).hexdigest()[:12]
    return f"chat_{digest}"


def opaque_msg_id(msg: Message, *, disambiguator: int = 0) -> str:
    """Return a unique, opaque, source-scoped identifier for cloud-facing citations."""
    raw = f"{msg.network}\0{msg.workspace}\0{msg.chat_id}\0{msg.id}\0{disambiguator}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"msg_{digest}"


def allowed_project_ids(config: GatewayConfig) -> frozenset[str]:
    """Return exact configured project IDs plus empty string for untagged items."""
    return frozenset({p.id for p in config.projects} | {""})


def normalize_project_id(raw: Any, config: GatewayConfig) -> str:
    """Accept only exact configured project IDs; discard arbitrary/hallucinated tags."""
    candidate = str(raw or "").strip()
    return candidate if candidate in allowed_project_ids(config) else ""


def infer_project_id(msg: Message, config: GatewayConfig) -> str:
    """Deterministic project inference shared by offline `--mock` extractors."""
    rule = listed_work_rule(msg, config)
    if rule and rule.project and rule.project in allowed_project_ids(config):
        return rule.project
    hay = f"{msg.chat} {msg.subject} {msg.text} {msg.sender}".lower()
    for proj in config.projects:
        tokens = [
            proj.id.lower(),
            proj.name.lower(),
            *(a.lower() for a in proj.aliases),
            *(c.lower() for c in proj.channels),
        ]
        if any(tok and tok in hay for tok in tokens):
            return proj.id
    return ""


def finalize_output(
    *,
    canonical: Any,
    render_markdown: Callable[[Any], str],
    config: GatewayConfig,
    private_ids: list[str],
    private_markers: list[str],
) -> tuple[Any, str, str]:
    """Redact canonical data, render Markdown, and enforce fail-closed leak guard on both."""
    redacted = redact_canonical(
        canonical,
        preserve_emails=config.preserve_emails,
        national_id_validators=config.national_id_validators,
    )
    markdown = render_markdown(redacted)
    serialized = json.dumps(redacted, ensure_ascii=False, indent=2)
    assert_no_leaks(serialized, markdown, private_ids, private_markers)
    return redacted, markdown, serialized
