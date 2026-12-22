"""CLI for the ai-privacy-kit Architecture & Component Atlas.

Usage:
    python3 -m gateway.atlas --check
    python3 -m gateway.atlas --out docs/atlas.html
    python3 -m gateway.atlas --export docs/atlas.html
    python3 -m gateway.atlas --json /tmp/atlas.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Sequence

from .introspect import default_package_root
from .model import build_atlas_snapshot
from .render import render_html


def _atomic_write_text(dest: Path, content: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".atlas-", suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_name, dest)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m gateway.atlas",
        description="Generate and verify the self-contained ai-privacy-kit Architecture & Component Atlas.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Package directory to introspect (default: gateway/).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify every live Python module under the package root is accounted for in the Atlas catalog.",
    )
    parser.add_argument(
        "--export",
        "--out",
        dest="export",
        metavar="PATH.html",
        type=Path,
        default=None,
        help="Export a single self-contained interactive HTML Atlas to PATH.",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        metavar="PATH.json",
        type=Path,
        default=None,
        help="Export the raw merged Atlas JSON snapshot to PATH.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    pkg_root = (args.root or default_package_root()).resolve()

    if not pkg_root.is_dir():
        print("atlas: package root does not exist", file=sys.stderr)
        return 2

    snapshot = build_atlas_snapshot(pkg_root)
    exit_code = 0

    if args.check:
        uncovered = snapshot["uncovered_modules"]
        parse_errors = snapshot["parse_errors"]
        if snapshot["stats"]["coverage_ok"]:
            print(f"atlas --check: OK ({snapshot['stats']['live_modules']} live modules accounted for)")
        else:
            if uncovered:
                print(
                    f"atlas --check: FAILED — {len(uncovered)} uncovered live module(s):",
                    file=sys.stderr,
                )
                for rel in uncovered:
                    print(f"  - {rel}", file=sys.stderr)
            if parse_errors:
                print(
                    f"atlas --check: FAILED — {len(parse_errors)} unreadable or unparseable module(s):",
                    file=sys.stderr,
                )
                for err in parse_errors:
                    print(f"  - {err['rel_path']}: {err['error']}", file=sys.stderr)
            return 1

    if args.export or args.json_out or not args.check:
        if args.json_out:
            _atomic_write_text(
                args.json_out,
                json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n",
            )
            print(f"atlas: wrote JSON snapshot -> {args.json_out}")
        if args.export:
            html = render_html(snapshot)
            _atomic_write_text(args.export, html)
            print(
                f"atlas: exported HTML ({len(html):,} bytes, "
                f"{snapshot['stats']['live_modules']} live / "
                f"{snapshot['stats']['planned_modules']} planned) -> {args.export}"
            )
        if not args.check and not args.export and not args.json_out:
            s = snapshot["stats"]
            print(
                f"ai-privacy-kit Atlas: {s['live_modules']} live modules ({s['total_live_loc']} LOC), "
                f"{s['planned_modules']} planned modules, {s['live_edge_count']} live AST edges, "
                f"coverage_ok={s['coverage_ok']}. Use --check, --out/--export, or --json."
            )

    return exit_code
