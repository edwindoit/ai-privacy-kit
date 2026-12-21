"""Deterministic Layer-1 policy filter (runs before any AI sees a token)."""

from __future__ import annotations

import re

from gateway.models import GatewayConfig, Message, PolicyStats
from gateway.pipeline import is_listed_work_chat
from gateway.redactor import has_word

SLACK_SYSTEM_TEXT_RE = re.compile(r"^\S.* has (joined|left) the channel$")
MAIL_ROBOT_LOCAL_RE = re.compile(
    r"^(no-?reply|do-?not-?reply|notifications?|notify|mailer-daemon|postmaster|bounces?|alerts?|"
    r"newsletters?|news|updates|calendar-notification|automated|system)([+._-].*)?$",
    re.IGNORECASE,
)
MAIL_ROBOT_NAME_RE = re.compile(r"mail delivery|postmaster|mailer-daemon", re.IGNORECASE)
MAIL_AUTO_SUBJECT_RE = re.compile(
    r"^(automatic reply|auto(matic)?[- ]?reply|out of office|"
    r"invitation|updated invitation|invitation updated|accepted|declined|tentative(ly accepted)?|"
    r"cancell?ed|delivery status notification|undeliverable|daily activity statement)\b",
    re.IGNORECASE,
)
COLLAB_DOC_SENDER_RE = re.compile(
    r"\((?:via\s+)?Google\s+(?:Docs|Slides|Sheets|Drive)\)",
    re.IGNORECASE,
)
COLLAB_DOC_ADDR_RE = re.compile(
    r"^(?:comments-noreply|drive-shares-dm-noreply)@(?:docs\.)?google\.com$",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+")

COMMON_WORDS = frozenset({
    "group", "family", "friends", "chat", "chats", "update", "updates", "notes",
    "general", "meeting", "personal", "private", "other", "people", "house", "home",
    "team", "project", "weekend", "morning", "evening", "today", "tomorrow",
    "whatsapp", "telegram", "signal", "slack", "unknown", "contact", "contacts",
    "admin", "office", "status", "about", "there", "their",
})


def is_slack_bot_row(msg: Message, config: GatewayConfig) -> bool:
    if msg.network != "slack":
        return False
    sender = msg.sender.strip().lower()
    if sender in config.bot_senders or sender.endswith(" bot") or "[bot]" in sender:
        return True
    return bool(SLACK_SYSTEM_TEXT_RE.match(msg.text.strip()))


def is_slack_social_row(msg: Message, config: GatewayConfig) -> bool:
    if msg.network != "slack":
        return False
    chan = msg.chat.strip().lower()
    return chan in config.social_channels or chan.lstrip("#") in config.social_channels


def is_service_chat_row(msg: Message, config: GatewayConfig) -> bool:
    if msg.network == "mail":
        return False
    return msg.chat.strip().lower() in config.service_chats


def is_collaborative_doc_notification(msg: Message) -> bool:
    """Keep active Google Docs/Sheets/Drive comment & share emails even though they use noreply."""
    if msg.network != "mail":
        return False
    addr = msg.from_addr.strip().lower()
    if COLLAB_DOC_ADDR_RE.match(addr):
        return True
    return bool(COLLAB_DOC_SENDER_RE.search(msg.sender))


def is_automated_mail_row(msg: Message) -> bool:
    if msg.network != "mail" or msg.mine:
        return False
    if is_collaborative_doc_notification(msg):
        return False
    addr = msg.from_addr.strip()
    if not addr:
        m = EMAIL_RE.search(msg.sender)
        addr = m.group(0) if m else ""
    if addr and "@" in addr:
        local = addr.split("@", 1)[0].strip()
        if MAIL_ROBOT_LOCAL_RE.match(local):
            return True
    if MAIL_ROBOT_NAME_RE.search(msg.sender):
        return True
    if MAIL_AUTO_SUBJECT_RE.match(msg.subject.strip()):
        return True
    return False


def is_private_target(target: str, config: GatewayConfig, *, network: str = "") -> bool:
    """Fail-closed check for an explicit `--chat` or `--contact` filter target.

    Matches hard-excluded `private_chats` by chat_id (any network) or normalized
    display name (matching network, or any network when `network` is omitted),
    as well as explicitly configured `extra_private_markers`.
    """
    raw = str(target or "").strip()
    norm = " ".join(raw.split()).lower()
    if not norm:
        return False
    net_l = str(network or "").strip().lower()

    for rule in config.private_chats.values():
        if raw == rule.chat_id or raw.lower() == rule.chat_id.strip().lower():
            return True
        rule_name = " ".join(rule.name.split()).lower()
        if rule_name and norm == rule_name and (not net_l or rule.network == net_l):
            return True

    for marker in config.extra_private_markers:
        m_clean = marker.strip()
        if not m_clean:
            continue
        m_norm = " ".join(m_clean.split()).lower()
        if norm == m_norm or has_word(norm, m_norm):
            return True

    return False


def filter_messages(messages: list[Message], config: GatewayConfig) -> tuple[list[Message], PolicyStats]:
    """Apply deterministic hard exclusions before any local or cloud model sees a token."""
    stats = PolicyStats(raw_total=len(messages))
    kept: list[Message] = []
    private_ids = set(config.private_chats)

    for msg in messages:
        if msg.chat_id in private_ids:
            stats.dropped_private_chat += 1
            continue
        if is_slack_bot_row(msg, config):
            stats.dropped_slack_bot += 1
            continue
        if is_slack_social_row(msg, config):
            stats.dropped_slack_social += 1
            continue
        if is_service_chat_row(msg, config):
            stats.dropped_service_chat += 1
            continue
        if is_automated_mail_row(msg):
            stats.dropped_auto_mail += 1
            continue
        kept.append(msg)

    stats.kept_total = len(kept)
    return kept, stats


def _candidate_tokens(name: str, owner_aliases: frozenset[str]) -> list[str]:
    out: list[str] = []
    clean = re.sub(r"[^A-Za-z0-9\s-]", " ", name or "").strip()
    if len(clean) >= 4 and clean.lower() not in owner_aliases and clean.lower() not in COMMON_WORDS:
        out.append(clean)
    for tok in re.split(r"[\s-]+", clean):
        low = tok.lower()
        if len(tok) >= 4 and low not in owner_aliases and low not in COMMON_WORDS:
            out.append(tok)
    return out


def compute_private_markers(config: GatewayConfig, kept_messages: list[Message]) -> list[str]:
    """Derive private markers for the fail-closed post-inference leak guard.

    1. Explicitly configured `extra_private_markers` are ALWAYS mandatory and are
       never suppressed by corpus collisions.
    2. Inferred markers extracted from `private_chats` display names skip tokens
       that legitimately appear inside explicitly trusted work channels or listed
       work chats (not unlisted DMs or personal mail), preventing false positives
       when a private contact shares a first name with a work colleague.
    """
    seen: set[str] = set()
    markers: list[str] = []

    # Mandatory manual markers: never collision-suppressed.
    for raw in config.extra_private_markers:
        cleaned = raw.strip()
        low = cleaned.lower()
        if cleaned and low not in seen:
            seen.add(low)
            markers.append(cleaned)

    # Collision check runs ONLY against trusted work messages (never personal mail or unlisted DMs).
    trusted_work_corpus = "\n".join(
        f"{m.chat} {m.sender} {m.subject} {m.text}"
        for m in kept_messages
        if m.network in config.work_networks or is_listed_work_chat(m, config)
    )

    inferred: list[str] = []
    for rule in config.private_chats.values():
        inferred.extend(_candidate_tokens(rule.name, config.owner_aliases))

    for cand in inferred:
        low = cand.lower()
        if len(cand) < 4 or low in seen or low in config.owner_aliases or low in COMMON_WORDS:
            continue
        if trusted_work_corpus and has_word(trusted_work_corpus, cand):
            continue
        seen.add(low)
        markers.append(cand)
    return markers
