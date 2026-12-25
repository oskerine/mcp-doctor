"""Command line entry point for mcp-doctor."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .analyze import GRADE_ORDER, analyze_servers, meets_grade
from .calls import CallSpec, CallSpecError, parse_call_spec
from .config import load_servers
from .overrides import SeverityConfigError, load_severity_overrides
from .render import render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-doctor",
        description=(
            "Audit local MCP server configs for context-token cost, suspicious tool "
            "descriptions and slow responses. Reads Claude Code, Claude Desktop, Codex, "
            "Cursor and VS Code configs."
        ),
    )
    parser.add_argument(
        "command", nargs="?", choices=["scan"], default="scan", help=argparse.SUPPRESS
    )
    parser.add_argument(
        "--config",
        action="append",
        default=[],
        metavar="PATH",
        help="Read this MCP config file or directory instead of auto-discovering configs",
    )
    parser.add_argument(
        "--json", action="store_true", help="Print the machine-readable JSON report"
    )
    parser.add_argument(
        "--no-probe",
        action="store_true",
        help="Only list configured servers; do not launch commands or call URLs",
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=3000,
        help="Total probe timeout per server in milliseconds (default: 3000)",
    )
    parser.add_argument("--cwd", default=None, help="Project directory to inspect (default: cwd)")
    parser.add_argument("--home", default=None, help="Home directory to inspect (default: home)")
    parser.add_argument(
        "--all-projects",
        action="store_true",
        help="Load MCP servers from every project entry in ~/.claude.json",
    )
    parser.add_argument(
        "--min-grade",
        choices=GRADE_ORDER,
        default=None,
        help="Exit with code 1 if the overall grade is below this letter",
    )
    parser.add_argument(
        "--probe-calls",
        action="store_true",
        help=(
            "Also call tools that take no required arguments and are annotated "
            "readOnlyHint=true, and measure their response payload tokens"
        ),
    )
    parser.add_argument(
        "--call",
        action="append",
        default=[],
        metavar="SPEC",
        dest="calls",
        help=(
            "Call one tool with tools/call and measure its response payload (repeatable): "
            'server:tool, server:tool={"key":"val"}, tool or tool={"key":"val"}'
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout_ms <= 0:
        parser.error("--timeout-ms must be a positive integer")
    call_specs: list[CallSpec] = []
    for spec in args.calls:
        try:
            call_specs.append(parse_call_spec(spec))
        except CallSpecError as exc:
            parser.error(str(exc))
    if (args.probe_calls or call_specs) and args.no_probe:
        parser.error("--probe-calls and --call cannot be combined with --no-probe")
    cwd = Path(args.cwd).expanduser().resolve() if args.cwd else Path.cwd()
    home = Path(args.home).expanduser().resolve() if args.home else Path.home()
    try:
        servers, warnings, files = load_servers(
            explicit=args.config or None,
            cwd=cwd,
            home=home,
            all_projects=args.all_projects,
        )
        try:
            severity_overrides = load_severity_overrides(cwd)
        except SeverityConfigError as exc:
            parser.error(str(exc))
        report: dict[str, Any] = analyze_servers(
            servers,
            probe=not args.no_probe,
            timeout_ms=args.timeout_ms,
            warnings=warnings,
            files=files,
            severity_overrides=severity_overrides,
            probe_calls=args.probe_calls,
            call_specs=call_specs,
        )
        report["cwd"] = str(cwd)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(render_text(report))
    except KeyboardInterrupt:
        print("mcp-doctor: interrupted", file=sys.stderr)
        return 130
    if args.min_grade:
        grade = str(report["summary"]["grade"])
        if grade not in GRADE_ORDER or not meets_grade(grade, args.min_grade):
            print(
                f"mcp-doctor: grade {grade} is below required {args.min_grade}",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
