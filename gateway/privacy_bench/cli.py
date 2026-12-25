"""CLI entrypoint for `python3 -m gateway.privacy_bench`."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Sequence

from .auditor import DeterministicAuditor
from .evaluators import LLMAttacker, LLMUtilityJudge
from .llm_client import OpenAICompatConfig
from .models import VALID_DOMAINS
from .pipelines import ALL_PIPELINE_NAMES, BUILTIN_PIPELINE_NAMES, build_builtin_pipeline
from .runner import (
    render_markdown_scorecard,
    run_benchmark,
    save_scorecard_json,
    save_scorecard_markdown,
)
from .scenarios import list_scenarios
from .span_corpus import SPAN_DOMAINS
from .span_eval import evaluate_span_corpus, render_span_eval_table


def _endpoint_origin(url: str) -> tuple[str, str, int] | None:
    """Return normalized `(scheme, host, port)` for same-origin credential inheritance checks."""
    try:
        parsed = urllib.parse.urlsplit((url or "").strip())
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        if scheme not in ("http", "https") or not host:
            return None
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        return (scheme, host, port)
    except ValueError:
        return None


def _resolve_inherited_api_key_env(
    explicit_env: str | None,
    target_url: str,
    fallback_env: str | None,
    fallback_url: str,
) -> str | None:
    """Inherit a fallback API key env var ONLY when target and fallback share the exact same origin."""
    if explicit_env:
        return explicit_env
    if not fallback_env:
        return None
    target_origin = _endpoint_origin(target_url)
    fallback_origin = _endpoint_origin(fallback_url)
    if target_origin is not None and target_origin == fallback_origin:
        return fallback_env
    return None


def _split_csv_args(values: Sequence[str] | None) -> list[str]:
    out: list[str] = []
    if not values:
        return out
    for raw in values:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m gateway.privacy_bench",
        description=(
            "100% synthetic Adversarial Privacy & Utility Benchmark Harness "
            "(use the 'span-eval' subcommand for strict span-level Precision/Recall/F1/F2 & CI gate)."
        ),
        epilog=(
            "Subcommands:\n"
            "  span-eval   Run strict span-level pseudonymization benchmark & CI gate "
            "(see 'python3 -m gateway.privacy_bench span-eval --help')."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--pipelines",
        action="append",
        default=None,
        help=(
            f"Comma-separated or repeatable pipeline names, or 'all' "
            f"(default: direct,redact_only). Available: {', '.join(ALL_PIPELINE_NAMES)}."
        ),
    )
    p.add_argument(
        "--domains",
        action="append",
        default=None,
        help=f"Optional domain filter (comma-separated or repeatable). Valid: {', '.join(VALID_DOMAINS)}.",
    )
    p.add_argument(
        "--scenarios",
        action="append",
        default=None,
        help="Optional scenario ID filter (comma-separated or repeatable).",
    )
    p.add_argument(
        "--mock",
        action="store_true",
        help="Run fully offline deterministic mock mode (pipelines, attacker, and utility judge).",
    )
    p.add_argument(
        "--live-base-url",
        default=None,
        help="OpenAI-compatible base URL for live pipeline execution (e.g. http://127.0.0.1:8000/v1).",
    )
    p.add_argument(
        "--allow-public-hosts",
        action="store_true",
        default=False,
        help="Explicitly allow HTTPS requests to non-loopback/non-Tailscale public hosts.",
    )
    p.add_argument(
        "--allowed-host",
        action="append",
        default=None,
        help="Optional explicit HTTPS host allowlist (comma-separated or repeatable).",
    )
    p.add_argument(
        "--live-model",
        default="gpt-4o-mini",
        help="Model ID for live pipeline calls (default: gpt-4o-mini).",
    )
    p.add_argument(
        "--live-api-key-env",
        default="OPENAI_API_KEY",
        help="Environment variable containing the API key for live pipeline calls (default: OPENAI_API_KEY).",
    )
    p.add_argument(
        "--attacker-base-url",
        default=None,
        help="Optional OpenAI-compatible base URL for live LLM-as-Attacker (defaults to --judge-base-url or --live-base-url).",
    )
    p.add_argument(
        "--attacker-model",
        default=None,
        help="Optional model ID for live LLM-as-Attacker (defaults to --judge-model or --live-model).",
    )
    p.add_argument(
        "--attacker-api-key-env",
        default=None,
        help="Optional API key env var for live LLM-as-Attacker.",
    )
    p.add_argument(
        "--judge-base-url",
        default=None,
        help="Optional OpenAI-compatible base URL for live LLM-as-Utility-Judge (defaults to --live-base-url).",
    )
    p.add_argument(
        "--judge-model",
        default=None,
        help="Optional model ID for live LLM-as-Utility-Judge (defaults to --live-model).",
    )
    p.add_argument(
        "--judge-api-key-env",
        default=None,
        help="Optional API key env var for live LLM-as-Utility-Judge.",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="HTTP timeout in seconds for live calls (default: 60).",
    )
    p.add_argument(
        "--json-out",
        default=None,
        help="Optional file path to save the full JSON scorecard.",
    )
    p.add_argument(
        "--md-out",
        default=None,
        help="Optional file path to save the Markdown scorecard.",
    )
    p.add_argument(
        "--out-dir",
        default=None,
        help="Optional directory in which to save scorecard.json and scorecard.md.",
    )
    p.add_argument(
        "--json",
        dest="stdout_json",
        action="store_true",
        help="Print JSON scorecard to stdout instead of Markdown.",
    )
    p.add_argument(
        "--list-scenarios",
        action="store_true",
        help="List all synthetic gold scenarios and exit.",
    )
    p.add_argument(
        "--list-pipelines",
        action="store_true",
        help="List built-in reference pipelines and exit.",
    )
    return p


def build_span_eval_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m gateway.privacy_bench span-eval",
        description="Strict span-level Precision / Recall / F1 / F2 pseudonymization benchmark & CI gate.",
    )
    p.add_argument(
        "--domain",
        "--domains",
        dest="domains",
        action="append",
        default=None,
        help=(
            f"Optional domain filter (comma-separated or repeatable). "
            f"Valid: {', '.join(SPAN_DOMAINS)}."
        ),
    )
    p.add_argument(
        "--json",
        dest="stdout_json",
        action="store_true",
        help="Print structured JSON report to stdout instead of monospace table.",
    )
    p.add_argument(
        "--min-hard-recall",
        type=float,
        default=0.995,
        help="Minimum required micro Recall on Hard-Floor classes (default: 0.995).",
    )
    p.add_argument(
        "--min-hard-precision",
        type=float,
        default=None,
        help="Optional minimum required micro Precision on Hard-Floor classes.",
    )
    p.add_argument(
        "--min-f2",
        type=float,
        default=0.85,
        help="Minimum required overall micro F2 score (default: 0.85).",
    )
    return p


def _run_span_eval_cli(argv: Sequence[str]) -> int:
    parser = build_span_eval_parser()
    args = parser.parse_args(argv)
    domains = _split_csv_args(args.domains) or None

    try:
        report = evaluate_span_corpus(domains=domains)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    failures: list[str] = []
    if report.hard_floor.support > 0 and report.hard_floor.recall < args.min_hard_recall:
        failures.append(
            f"hard_floor recall {report.hard_floor.recall:.4f} < --min-hard-recall {args.min_hard_recall:.4f}"
        )
    if (
        args.min_hard_precision is not None
        and (report.hard_floor.tp + report.hard_floor.fp) > 0
        and report.hard_floor.precision < args.min_hard_precision
    ):
        failures.append(
            f"hard_floor precision {report.hard_floor.precision:.4f} < --min-hard-precision {args.min_hard_precision:.4f}"
        )
    if report.overall.support > 0 and report.overall.f2 < args.min_f2:
        failures.append(
            f"overall F2 {report.overall.f2:.4f} < --min-f2 {args.min_f2:.4f}"
        )

    if args.stdout_json:
        payload = report.to_dict()
        payload["gate"] = {
            "passed": len(failures) == 0,
            "min_hard_recall": args.min_hard_recall,
            "min_hard_precision": args.min_hard_precision,
            "min_f2": args.min_f2,
            "leak_guard_blocked_count": len(report.leak_guard_blocked_cases),
            "failures": failures,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(render_span_eval_table(report), end="")

    if failures:
        for msg in failures:
            print(f"GATE FAILED: {msg}", file=sys.stderr)
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "span-eval":
        return _run_span_eval_cli(raw_argv[1:])

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    if args.list_pipelines:
        for name in ALL_PIPELINE_NAMES:
            print(name)
        return 0

    domains = _split_csv_args(args.domains) or None
    scenario_ids = _split_csv_args(args.scenarios) or None
    try:
        scenarios = list_scenarios(domains=domains, scenario_ids=scenario_ids)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.list_scenarios:
        for sc in scenarios:
            print(f"{sc.id}\t{sc.domain}\t{sc.group_id}\tturn={sc.turn_index}")
        return 0

    if not args.mock and not args.live_base_url:
        print(
            "error: pass --mock for offline deterministic evaluation or --live-base-url for live HTTP execution.",
            file=sys.stderr,
        )
        return 2

    raw_pipelines = _split_csv_args(args.pipelines)
    if not raw_pipelines:
        pipeline_names = list(BUILTIN_PIPELINE_NAMES)
    else:
        pipeline_names = []
        for item in raw_pipelines:
            if item.lower() == "all":
                for p_name in ALL_PIPELINE_NAMES:
                    if p_name not in pipeline_names:
                        pipeline_names.append(p_name)
            elif item not in pipeline_names:
                pipeline_names.append(item)
    mode = "mock" if args.mock else "live"

    live_config: OpenAICompatConfig | None = None
    attacker_config: OpenAICompatConfig | None = None
    judge_config: OpenAICompatConfig | None = None

    if not args.mock:
        allowed_hosts = tuple(_split_csv_args(args.allowed_host))
        live_config = OpenAICompatConfig(
            base_url=args.live_base_url,
            model=args.live_model,
            api_key_env=args.live_api_key_env,
            timeout_s=args.timeout,
            provider_id="frontier-live",
            model_tier="frontier",
            allow_public_hosts=args.allow_public_hosts,
            allowed_hosts=allowed_hosts,
        )
        judge_base = args.judge_base_url or args.live_base_url
        judge_model = args.judge_model or args.live_model
        judge_key_env = _resolve_inherited_api_key_env(
            args.judge_api_key_env,
            judge_base,
            args.live_api_key_env,
            args.live_base_url,
        )
        judge_config = OpenAICompatConfig(
            base_url=judge_base,
            model=judge_model,
            api_key_env=judge_key_env,
            timeout_s=args.timeout,
            provider_id="judge-live",
            model_tier="frontier",
            allow_public_hosts=args.allow_public_hosts,
            allowed_hosts=allowed_hosts,
        )
        attacker_base = args.attacker_base_url or judge_base
        attacker_model = args.attacker_model or judge_model
        attacker_key_env = _resolve_inherited_api_key_env(
            args.attacker_api_key_env,
            attacker_base,
            judge_key_env,
            judge_base,
        )
        attacker_config = OpenAICompatConfig(
            base_url=attacker_base,
            model=attacker_model,
            api_key_env=attacker_key_env,
            timeout_s=args.timeout,
            provider_id="attacker-live",
            model_tier="frontier",
            allow_public_hosts=args.allow_public_hosts,
            allowed_hosts=allowed_hosts,
        )

    try:
        pipelines = [
            build_builtin_pipeline(name, mock=args.mock, live_config=live_config)
            for name in pipeline_names
        ]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    scorecard = run_benchmark(
        pipelines,
        scenarios,
        auditor=DeterministicAuditor(trusted_tiers=frozenset({"local", "local_tier1"})),
        attacker=LLMAttacker(mock=args.mock, live_config=attacker_config),
        judge=LLMUtilityJudge(mock=args.mock, live_config=judge_config),
        mode=mode,
    )
    markdown = render_markdown_scorecard(scorecard)

    json_out_path = Path(args.json_out) if args.json_out else None
    md_out_path = Path(args.md_out) if args.md_out else None
    if args.out_dir:
        out_dir = Path(args.out_dir)
        json_out_path = json_out_path or (out_dir / "scorecard.json")
        md_out_path = md_out_path or (out_dir / "scorecard.md")

    if json_out_path is not None:
        save_scorecard_json(scorecard, json_out_path)
    if md_out_path is not None:
        save_scorecard_markdown(markdown, md_out_path)

    if args.stdout_json:
        print(json.dumps(scorecard.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(markdown, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
