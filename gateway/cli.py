"""Command-line entry point for the local privacy & extraction gateway."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

from gateway.config import SUPPORTED_NATIONAL_ID_VALIDATORS, load_config
from gateway.llm_client import LocalOpenAIClient
from gateway.mode_a import run_daily
from gateway.mode_b import run_query
from gateway.models import (
    GatewayConfigError,
    GatewayError,
    GatewayRefusalError,
    GatewayUnavailableError,
    PrivacyLeakError,
)
from gateway.policy import filter_messages
from gateway.redactor import redact_pii_and_secrets
from gateway.sources.jsonl_source import JsonlMessageSource
from gateway.v2_cli import dispatch_v2_command, register_v2_subparsers

EX_TEMPFAIL = 75


def _parse_iso_arg(raw: str | None, flag: str) -> datetime | None:
    if not raw:
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise GatewayConfigError(f"invalid ISO timestamp for {flag}: {raw!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def cmd_health(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    client = LocalOpenAIClient(
        args.base_url or cfg.local_base_url,
        args.model or cfg.effective_query_model,
        api_key_env=cfg.local_api_key_env,
    )
    ok, detail = client.health()
    print(json.dumps({"ok": ok, "model": client.model, "detail": detail}, indent=2))
    return 0 if ok else EX_TEMPFAIL


def cmd_policy_check(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    source = JsonlMessageSource(cfg.source_path)
    raw = source.fetch_messages(
        since=_parse_iso_arg(args.since, "--since"),
        until=_parse_iso_arg(args.until, "--until"),
    )
    kept, stats = filter_messages(raw, cfg)
    out = {
        "stats": stats.to_dict(),
        "kept_ids": [m.id for m in kept],
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_redact(args: argparse.Namespace) -> int:
    validators = tuple(v.strip().lower() for v in args.national_ids.split(",") if v.strip()) if args.national_ids else ()
    unknown = sorted(set(validators) - SUPPORTED_NATIONAL_ID_VALIDATORS)
    if unknown:
        raise GatewayConfigError(
            f"unknown --national-ids {unknown}; supported: {sorted(SUPPORTED_NATIONAL_ID_VALIDATORS)}"
        )
    preserve = frozenset(e.strip().lower() for e in args.preserve_email)
    if args.text is not None:
        raw_text = args.text
    elif args.file:
        try:
            raw_text = Path(args.file).read_text(encoding="utf-8")
        except OSError as exc:
            raise GatewayConfigError(f"cannot read file {args.file!r}: {exc}") from exc
    else:
        raw_text = sys.stdin.read()
    print(
        redact_pii_and_secrets(
            raw_text,
            preserve_emails=preserve,
            national_id_validators=validators,
        ),
        end="" if args.file else "\n",
    )
    return 0


def cmd_daily(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    source = JsonlMessageSource(cfg.source_path)
    client = None
    if not args.mock:
        client = LocalOpenAIClient(
            args.base_url or cfg.local_base_url,
            args.model or cfg.local_model,
            api_key_env=cfg.local_api_key_env,
        )
    res = run_daily(
        config=cfg,
        source=source,
        day_str=args.date,
        client=client,
        effort=args.effort,
        mock=args.mock,
        save_archive=not args.no_save,
        auto_swap=not args.no_restore,
    )
    if args.audit_stats:
        print(json.dumps({"local_audit_stats": res.stats.to_dict()}, ensure_ascii=False), file=sys.stderr)
    if args.json:
        # Cloud-facing JSON intentionally excludes local private-drop counts.
        out_payload = {
            "day": res.day,
            "backend": res.backend,
            "chunk_count": res.chunk_count,
            "canonical": res.canonical,
        }
        if res.restored_model:
            out_payload["restored_model"] = res.restored_model
        print(json.dumps(out_payload, ensure_ascii=False, indent=2))
    else:
        print(res.markdown, end="")
    return 0


def cmd_query(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    source = JsonlMessageSource(cfg.source_path)
    client = None
    if not args.mock:
        client = LocalOpenAIClient(
            args.base_url or cfg.local_base_url,
            args.model or cfg.effective_query_model,
            api_key_env=cfg.local_api_key_env,
        )
    res = run_query(
        config=cfg,
        source=source,
        question=args.q,
        since=_parse_iso_arg(args.since, "--since"),
        until=_parse_iso_arg(args.until, "--until"),
        days=args.days,
        network=args.net,
        workspace=args.workspace,
        chat=args.chat,
        person=args.person,
        from_sender=args.from_sender,
        contact=args.contact,
        grep=args.grep,
        include_ignored=args.include_ignored,
        include_screened=args.include_screened,
        include_bulk=args.include_bulk,
        effort=args.effort,
        client=client,
        mock=args.mock,
    )
    if args.audit_stats:
        print(json.dumps({"local_audit_stats": res.stats.to_dict()}, ensure_ascii=False), file=sys.stderr)
    if args.json:
        # Cloud-facing JSON intentionally omits raw caller question text and private-drop counts.
        print(
            json.dumps(
                {
                    "backend": res.backend,
                    "dropped_ungrounded_citations": res.dropped_ungrounded_citations,
                    "canonical": res.canonical,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(res.markdown, end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="privacy-gateway",
        description="Local-first privacy & extraction gateway for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_health = sub.add_parser("health", help="Check local OpenAI-compatible server health.")
    p_health.add_argument("--config", required=True, help="Path to gateway TOML config.")
    p_health.add_argument("--base-url", help="Override local_llm.base_url.")
    p_health.add_argument("--model", help="Override local_llm.model.")
    p_health.set_defaults(func=cmd_health)

    p_pol = sub.add_parser("policy-check", help="Local audit: run Layer-1 deterministic policy filter and print drop stats.")
    p_pol.add_argument("--config", required=True, help="Path to gateway TOML config.")
    p_pol.add_argument("--since", help="Optional ISO start timestamp.")
    p_pol.add_argument("--until", help="Optional ISO end timestamp.")
    p_pol.set_defaults(func=cmd_policy_check)

    p_red = sub.add_parser("redact", help="Run standalone deterministic PII & secret redactor.")
    p_red.add_argument("--text", help="Inline text to redact (default: stdin).")
    p_red.add_argument("--file", help="File path to redact.")
    p_red.add_argument(
        "--national-ids",
        default="nl_bsn,us_ssn",
        help="Comma-separated national ID validators (default: nl_bsn,us_ssn; empty string to disable).",
    )
    p_red.add_argument(
        "--preserve-email",
        action="append",
        default=[],
        help="Own mailbox address to keep unmasked (repeatable).",
    )
    p_red.set_defaults(func=cmd_redact)

    p_daily = sub.add_parser("daily", help="Mode A: build sanitized daily work digest.")
    p_daily.add_argument("--config", required=True, help="Path to gateway TOML config.")
    p_daily.add_argument("--date", required=True, help="Target date (YYYY-MM-DD).")
    p_daily.add_argument("--effort", choices=("low", "medium", "high"), default="medium")
    p_daily.add_argument("--base-url", help="Override local_llm.base_url.")
    p_daily.add_argument("--model", help="Override local_llm.model.")
    p_daily.add_argument("--mock", action="store_true", help="Run offline deterministic extractor (demo/CI).")
    p_daily.add_argument("--no-save", action="store_true", help="Do not write daily archive files.")
    p_daily.add_argument("--no-restore", action="store_true", help="Skip swapping back to local_llm.query_model after Mode A.")
    p_daily.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown.")
    p_daily.add_argument("--audit-stats", action="store_true", help="Print local Layer-1 filter counts to stderr only.")
    p_daily.set_defaults(func=cmd_daily)

    p_query = sub.add_parser("query", help="Mode B: run scoped work query.")
    p_query.add_argument("--config", required=True, help="Path to gateway TOML config.")
    p_query.add_argument("--q", required=True, help="Focused work question.")
    p_query.add_argument("--days", type=int, help="Lookback window in days (optional).")
    p_query.add_argument("--since", help="ISO start timestamp.")
    p_query.add_argument("--until", help="ISO end timestamp.")
    p_query.add_argument(
        "--net",
        "--network",
        dest="net",
        action="append",
        default=None,
        help="Filter by network (comma-separated or repeatable, e.g. --net slack,mail).",
    )
    p_query.add_argument("--workspace", help="Filter by workspace or mail account.")
    p_query.add_argument(
        "--chat",
        action="append",
        default=None,
        help="Filter by chat_id or chat name substring (repeatable; checked fail-closed against private_chats).",
    )
    p_query.add_argument(
        "--contact",
        default=None,
        help="Filter by contact ID or name across networks (checked fail-closed against private_chats).",
    )
    p_query.add_argument(
        "--from",
        "--sender",
        dest="from_sender",
        default=None,
        help="Filter by sender name, address substring, or 'me'.",
    )
    p_query.add_argument("--person", help="Filter by sender/recipient substring and boost lexical ranking.")
    p_query.add_argument(
        "--grep",
        action="append",
        default=None,
        help="Plain-text search filter (repeatable and supports '|' OR-terms, e.g. --grep 'Atlas|Beacon').",
    )
    p_query.add_argument(
        "--include-ignored",
        action="store_true",
        help="Also fetch ignored/hidden chats in adapters that support it (hard-excluded private chats stay dropped).",
    )
    p_query.add_argument(
        "--include-screened",
        action="store_true",
        help="Also fetch mail from screened-out senders in adapters that support it (Layer-1 filters still apply).",
    )
    p_query.add_argument(
        "--include-bulk",
        action="store_true",
        help="Also fetch bulk/newsletter mail in adapters that support it (Layer-1 filters still apply).",
    )
    p_query.add_argument("--effort", choices=("none", "low", "medium", "high"))
    p_query.add_argument("--base-url", help="Override local_llm.base_url.")
    p_query.add_argument("--model", help="Override local_llm.model.")
    p_query.add_argument("--mock", action="store_true", help="Run offline deterministic solver (demo/CI).")
    p_query.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown.")
    p_query.add_argument("--audit-stats", action="store_true", help="Print local Layer-1 filter counts to stderr only.")
    p_query.set_defaults(func=cmd_query)

    register_v2_subparsers(sub)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    v2_rc = dispatch_v2_command(args)
    if v2_rc is not None:
        return v2_rc
    try:
        return int(args.func(args))
    except (GatewayConfigError, PrivacyLeakError, GatewayRefusalError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except GatewayUnavailableError as exc:
        print(f"unavailable: {exc}", file=sys.stderr)
        return EX_TEMPFAIL
    except (GatewayError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
