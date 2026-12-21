"""File-backed JSONL MessageSource for synthetic demos and local exports."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

from gateway.models import GatewayConfigError, Message


def _parse_iso(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class JsonlMessageSource:
    """Read-only message source backed by a local newline-delimited JSON file."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser().resolve()

    def _load_entries(self) -> list[tuple[Message, bool, bool, bool]]:
        if not self.path.is_file():
            raise GatewayConfigError(f"JSONL message source not found: {self.path}")
        entries: list[tuple[Message, bool, bool, bool]] = []
        for lineno, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise GatewayConfigError(f"invalid JSON at {self.path}:{lineno}: {exc}") from exc
            msg = Message(
                id=str(obj["id"]),
                ts=_parse_iso(str(obj["ts"])),
                network=str(obj["network"]).strip().lower(),
                chat_id=str(obj["chat_id"]).strip(),
                chat=str(obj.get("chat") or obj["chat_id"]).strip(),
                sender=str(obj.get("sender") or "").strip(),
                text=str(obj.get("text") or ""),
                mine=bool(obj.get("mine", False)),
                workspace=str(obj.get("workspace") or "").strip(),
                subject=str(obj.get("subject") or "").strip(),
                from_addr=str(obj.get("from_addr") or "").strip(),
                to_addrs=tuple(str(x) for x in (obj.get("to_addrs") or [])),
                cc_addrs=tuple(str(x) for x in (obj.get("cc_addrs") or [])),
                thread=str(obj.get("thread") or "").strip(),
                reply_to=str(obj.get("reply_to") or "").strip(),
                attachment=str(obj.get("attachment") or "").strip(),
            )
            entries.append((
                msg,
                bool(obj.get("ignored", False)),
                bool(obj.get("screened", False)),
                bool(obj.get("bulk", False)),
            ))
        entries.sort(key=lambda item: (item[0].ts, item[0].id))
        return entries

    def _load_all(self) -> list[Message]:
        return [msg for msg, _ign, _scr, _blk in self._load_entries()]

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
        entries = self._load_entries()
        net_f = network.strip().lower() if network else None
        ws_f = workspace.strip().lower() if workspace else None
        chat_f = chat.strip().lower() if chat else None
        person_f = person.strip().lower() if person else None
        from_f = from_sender.strip().lower() if from_sender else None
        contact_f = contact.strip().lower() if contact else None
        grep_f = grep.strip().lower() if grep else None

        out: list[Message] = []
        for msg, is_ignored, is_screened, is_bulk in entries:
            if is_ignored and not include_ignored:
                continue
            if is_screened and not include_screened:
                continue
            if is_bulk and not include_bulk:
                continue
            if since is not None and msg.ts < since:
                continue
            if until is not None and msg.ts >= until:
                continue
            if net_f and msg.network != net_f:
                continue
            if ws_f and ws_f not in msg.workspace.lower():
                continue
            if chat_f and chat_f != msg.chat_id.lower() and chat_f not in msg.chat.lower():
                continue
            if from_f:
                if from_f == "me":
                    if not msg.mine:
                        continue
                elif from_f not in f"{msg.sender} {msg.from_addr}".lower():
                    continue
            if contact_f:
                hay = " ".join(
                    [msg.sender, msg.from_addr, msg.chat, msg.chat_id, " ".join(msg.to_addrs), " ".join(msg.cc_addrs)]
                ).lower()
                if contact_f not in hay:
                    continue
            if person_f:
                hay = " ".join(
                    [msg.sender, msg.from_addr, msg.chat, " ".join(msg.to_addrs), " ".join(msg.cc_addrs)]
                ).lower()
                if person_f not in hay:
                    continue
            if grep_f:
                hay = " ".join([msg.subject, msg.text, msg.chat, msg.sender]).lower()
                if grep_f not in hay:
                    continue
            out.append(msg)
        return out
