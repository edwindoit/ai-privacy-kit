"""Fail-closed TOML configuration loader and project cheat-sheet builder."""

from __future__ import annotations

from pathlib import Path
import tomllib
from typing import Any
from zoneinfo import ZoneInfo

from gateway.llm_client import SAFE_MODEL_RE
from gateway.models import ChatRule, GatewayConfig, GatewayConfigError, ProjectInfo

DEFAULT_SOCIAL_CHANNELS = frozenset({
    "#off-topic",
    "#random",
    "#social",
    "#lunch",
    "off-topic",
    "random",
    "social",
    "lunch",
})
DEFAULT_BOT_SENDERS = frozenset({"slackbot", "slack"})
DEFAULT_SERVICE_CHATS = frozenset({"telegram", "whatsapp bridge bot"})
SUPPORTED_NATIONAL_ID_VALIDATORS = frozenset({"nl_bsn", "us_ssn"})


def _require_str(table: dict[str, Any], key: str, ctx: str) -> str:
    val = table.get(key)
    if not isinstance(val, str) or not val.strip():
        raise GatewayConfigError(f"{ctx} missing required non-empty string {key!r}")
    return val.strip()


def _parse_chat_rules(items: Any, kind: str) -> dict[str, ChatRule]:
    if items is None:
        return {}
    if not isinstance(items, list):
        raise GatewayConfigError(f"policy.{kind} must be a list of tables")
    rules: dict[str, ChatRule] = {}
    for idx, raw in enumerate(items):
        ctx = f"policy.{kind}[{idx}]"
        if not isinstance(raw, dict):
            raise GatewayConfigError(f"{ctx} must be a table")
        chat_id = _require_str(raw, "chat_id", ctx)
        network = _require_str(raw, "network", ctx).lower()
        name = _require_str(raw, "name", ctx)
        project = str(raw.get("project") or "").strip()
        if chat_id in rules:
            raise GatewayConfigError(f"duplicate chat_id {chat_id!r} in policy.{kind}")
        rules[chat_id] = ChatRule(chat_id=chat_id, network=network, name=name, project=project)
    return rules


def _parse_projects(items: Any) -> tuple[ProjectInfo, ...]:
    if items is None:
        return ()
    if not isinstance(items, list):
        raise GatewayConfigError("projects must be a list of tables")
    seen: set[str] = set()
    out: list[ProjectInfo] = []
    for idx, raw in enumerate(items):
        ctx = f"projects[{idx}]"
        if not isinstance(raw, dict):
            raise GatewayConfigError(f"{ctx} must be a table")
        pid = _require_str(raw, "id", ctx)
        if pid in seen:
            raise GatewayConfigError(f"duplicate project id {pid!r}")
        seen.add(pid)
        name = _require_str(raw, "name", ctx)
        aliases = tuple(str(x).strip() for x in (raw.get("aliases") or []) if str(x).strip())
        people = tuple(str(x).strip() for x in (raw.get("people") or []) if str(x).strip())
        channels = tuple(str(x).strip() for x in (raw.get("channels") or []) if str(x).strip())
        disambig = str(raw.get("disambiguation") or "").strip()
        out.append(
            ProjectInfo(
                id=pid,
                name=name,
                aliases=aliases,
                people=people,
                channels=channels,
                disambiguation=disambig,
            )
        )
    return tuple(out)


def load_config(path: str | Path) -> GatewayConfig:
    """Load and strictly validate a TOML gateway configuration file.

    Fails closed on missing required sections (`owner`, `source`, `policy`),
    unknown national-ID validators, duplicate chat IDs, or any chat listed as
    both work and private.
    """
    cfg_path = Path(path).expanduser().resolve()
    if not cfg_path.is_file():
        raise GatewayConfigError(f"config file not found: {cfg_path}")
    try:
        raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise GatewayConfigError(f"failed to parse TOML config {cfg_path}: {exc}") from exc

    owner_tbl = raw.get("owner")
    source_tbl = raw.get("source")
    policy_tbl = raw.get("policy")
    if not isinstance(owner_tbl, dict):
        raise GatewayConfigError("missing required [owner] section")
    if not isinstance(source_tbl, dict):
        raise GatewayConfigError("missing required [source] section")
    if not isinstance(policy_tbl, dict):
        raise GatewayConfigError("missing required [policy] section (refusing fail-open run without policy)")

    local_tbl = raw.get("local_llm") or {}
    redaction_tbl = raw.get("redaction") or {}
    budgets_tbl = raw.get("budgets") or {}

    owner_name = _require_str(owner_tbl, "name", "owner")
    owner_aliases = frozenset(
        {owner_name.lower()}
        | {str(a).strip().lower() for a in (owner_tbl.get("aliases") or []) if str(a).strip()}
    )
    timezone = str(owner_tbl.get("timezone") or "UTC").strip()
    try:
        ZoneInfo(timezone)
    except Exception as exc:
        raise GatewayConfigError(f"invalid owner.timezone {timezone!r}: {exc}") from exc

    raw_source_path = _require_str(source_tbl, "jsonl_path", "source")
    source_path = (cfg_path.parent / raw_source_path).resolve()

    raw_archive = str(source_tbl.get("archive_dir") or "./local_state/daily").strip()
    archive_dir = (cfg_path.parent / raw_archive).resolve()

    local_base_url = str(local_tbl.get("base_url") or "http://127.0.0.1:8080").strip()
    local_model = str(local_tbl.get("model") or "muse-glimmer-1.5-30b-q4").strip()
    if not SAFE_MODEL_RE.fullmatch(local_model):
        raise GatewayConfigError(f"invalid local_llm.model alias: {local_model!r}")
    local_query_model = str(local_tbl.get("query_model") or "").strip()
    if local_query_model and not SAFE_MODEL_RE.fullmatch(local_query_model):
        raise GatewayConfigError(f"invalid local_llm.query_model alias: {local_query_model!r}")
    raw_auto_swap = local_tbl.get("auto_swap_models", True)
    if not isinstance(raw_auto_swap, bool):
        raise GatewayConfigError("local_llm.auto_swap_models must be a boolean")
    auto_swap_models = raw_auto_swap
    local_api_key_env = str(local_tbl.get("api_key_env") or "PRIVACY_GATEWAY_API_KEY").strip()

    work_chats = _parse_chat_rules(policy_tbl.get("work_chats"), "work_chats")
    private_chats = _parse_chat_rules(policy_tbl.get("private_chats"), "private_chats")

    overlap = set(work_chats).intersection(private_chats)
    if overlap:
        raise GatewayConfigError(
            f"chat_id listed in both work_chats and private_chats (refusing ambiguous policy): {sorted(overlap)}"
        )

    # Preserve an explicit empty list `work_networks = []`; default to ("slack",) only when omitted.
    if "work_networks" in policy_tbl:
        raw_nets = policy_tbl["work_networks"]
        if not isinstance(raw_nets, list):
            raise GatewayConfigError("policy.work_networks must be a list of strings")
        work_networks = tuple(str(n).strip().lower() for n in raw_nets if str(n).strip())
    else:
        work_networks = ("slack",)

    if "social_channels" in policy_tbl:
        social_channels = frozenset(str(c).strip().lower() for c in policy_tbl["social_channels"] if str(c).strip())
    else:
        social_channels = DEFAULT_SOCIAL_CHANNELS

    if "bot_senders" in policy_tbl:
        bot_senders = frozenset(str(b).strip().lower() for b in policy_tbl["bot_senders"] if str(b).strip())
    else:
        bot_senders = DEFAULT_BOT_SENDERS

    if "service_chats" in policy_tbl:
        service_chats = frozenset(str(s).strip().lower() for s in policy_tbl["service_chats"] if str(s).strip())
    else:
        service_chats = DEFAULT_SERVICE_CHATS

    extra_markers = tuple(
        str(m).strip() for m in (policy_tbl.get("extra_private_markers") or []) if str(m).strip()
    )

    preserve_emails = frozenset(
        str(e).strip().lower() for e in (redaction_tbl.get("preserve_emails") or []) if str(e).strip()
    )

    # National ID validators are opt-in by country; reject unknown plugin names fail-closed.
    raw_nids = redaction_tbl.get("national_id_validators", [])
    if not isinstance(raw_nids, list):
        raise GatewayConfigError("redaction.national_id_validators must be a list of strings")
    national_ids = tuple(str(v).strip().lower() for v in raw_nids if str(v).strip())
    unknown_nids = sorted(set(national_ids) - SUPPORTED_NATIONAL_ID_VALIDATORS)
    if unknown_nids:
        raise GatewayConfigError(
            f"unknown national_id_validators {unknown_nids}; supported: {sorted(SUPPORTED_NATIONAL_ID_VALIDATORS)}"
        )

    projects = _parse_projects(raw.get("projects"))

    daily_chunk_budget = int(budgets_tbl.get("daily_chunk_char_budget", 25_000))
    query_budget = int(budgets_tbl.get("query_char_budget", 28_000))
    if query_budget < 200:
        raise GatewayConfigError(f"budgets.query_char_budget must be >= 200, got {query_budget}")
    query_multi_chat_cap = int(budgets_tbl.get("query_multi_chat_char_cap", 4_500))
    if query_multi_chat_cap < 200:
        raise GatewayConfigError(f"budgets.query_multi_chat_char_cap must be >= 200, got {query_multi_chat_cap}")
    query_effort = str(budgets_tbl.get("query_default_effort", "medium")).strip().lower()
    if query_effort not in ("none", "low", "medium", "high"):
        raise GatewayConfigError(f"budgets.query_default_effort must be none|low|medium|high, got {query_effort!r}")
    retention = max(1, int(budgets_tbl.get("archive_retention_days", 30)))

    return GatewayConfig(
        owner_name=owner_name,
        owner_aliases=owner_aliases,
        timezone=timezone,
        source_path=source_path,
        archive_dir=archive_dir,
        local_base_url=local_base_url,
        local_model=local_model,
        local_api_key_env=local_api_key_env,
        work_networks=work_networks,
        work_chats=work_chats,
        private_chats=private_chats,
        social_channels=social_channels,
        bot_senders=bot_senders,
        service_chats=service_chats,
        preserve_emails=preserve_emails,
        national_id_validators=national_ids,
        projects=projects,
        local_query_model=local_query_model,
        auto_swap_models=auto_swap_models,
        daily_chunk_char_budget=daily_chunk_budget,
        query_char_budget=query_budget,
        query_multi_chat_char_cap=query_multi_chat_cap,
        query_default_effort=query_effort,
        archive_retention_days=retention,
        extra_private_markers=extra_markers,
    )


def build_project_cheat_sheet(config: GatewayConfig) -> str:
    """Build a compact attribution cheat sheet for local LLM prompts."""
    if not config.projects:
        return "PROJECT CHEAT SHEET: No projects configured. Use empty string \"\" for project tags."
    lines = ["PROJECT CHEAT SHEET (use exact project IDs only, or \"\" when ambiguous):"]
    for proj in config.projects:
        parts = [f"- `{proj.id}` ({proj.name})"]
        if proj.aliases:
            parts.append(f"aliases: {', '.join(proj.aliases)}")
        if proj.channels:
            parts.append(f"channels: {', '.join(proj.channels)}")
        if proj.people:
            parts.append(f"people: {', '.join(proj.people)}")
        if proj.disambiguation:
            parts.append(f"rule: {proj.disambiguation}")
        lines.append(" | ".join(parts))
    return "\n".join(lines)
