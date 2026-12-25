"""Human-readable terminal rendering for an mcp-doctor report."""

from __future__ import annotations

from typing import Any


def _cell(value: str, width: int) -> str:
    return value[:width].ljust(width)


def _num(value: Any) -> str:
    return f"{value:,}" if isinstance(value, int) else "-"


def _render_calls(report: dict[str, Any]) -> list[str]:
    summary = report["summary"]
    calls = report.get("callProbes", [])
    lines = [
        "",
        f"Response payload probes ({len(calls)} call(s) · "
        f"~{_num(summary.get('responseTokens', 0))} response tokens · "
        f"{_num(summary.get('responseBytes', 0))} bytes · "
        f"tools/list schemas ~{_num(summary.get('tokens', 0))} tokens):",
    ]
    if not calls:
        lines.append("  no safe zero-argument read-only tools were called")
        return lines
    header = ("SERVER", "TOOL", "~SCHEMA", "~RESPONSE", "BYTES", "LATENCY", "STATUS")
    schema_by_server = {
        str(server["name"]): {
            str(tool["name"]): tool.get("tokens") for tool in server.get("tools", [])
        }
        for server in report["servers"]
    }
    rows: list[tuple[str, ...]] = []
    for call in calls:
        server = "-" if call.get("server") is None else str(call["server"])
        schema = schema_by_server.get(server, {}).get(str(call["tool"]))
        latency = call.get("latencyMs")
        rows.append(
            (
                server,
                str(call["tool"]),
                _num(schema),
                _num(call.get("responseTokens")),
                _num(call.get("responseBytes")),
                f"{latency:.0f} ms" if isinstance(latency, (int, float)) else "-",
                "error" if call.get("isError") else "ok",
            )
        )
    widths = [max(len(header[i]), *(len(row[i]) for row in rows)) for i in range(len(header))]
    widths[0] = min(widths[0], 32)
    widths[1] = min(widths[1], 32)

    def fmt(row: tuple[str, ...]) -> str:
        return "  ".join(
            _cell(cell, widths[i]) if i < 2 else cell.rjust(widths[i]) for i, cell in enumerate(row)
        ).rstrip()

    lines.append(fmt(header))
    lines.append("  ".join("-" * width for width in widths))
    lines.extend(fmt(row) for row in rows)
    for call in calls:
        if call.get("isError") and call.get("error"):
            server = "" if call.get("server") is None else f"{call['server']} / "
            lines.append(f"  ! {server}{call['tool']}: {call['error']}")
    for server in report["servers"]:
        if server.get("callProbes"):
            lines.append(
                f"  {server['name']}: tools/list ~{_num(server.get('tokens'))} tokens, "
                f"responses ~{_num(server.get('responseTokens'))} tokens "
                f"({len(server['callProbes'])} call(s))"
            )
    return lines


def render_text(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines: list[str] = []
    if summary["servers"] == 0:
        lines.append("mcp-doctor: no MCP server configurations found.")
        if report.get("warnings"):
            lines.extend(f"  warning: {warning}" for warning in report["warnings"])
        lines.append(
            "Looked at project configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, "
            ".codex/config.toml)"
        )
        lines.append(
            "and user configs (~/.claude.json, ~/.cursor/mcp.json, ~/.codex/config.toml, "
            "Claude Desktop)."
        )
        return "\n".join(lines)

    lines.append(
        f"mcp-doctor · {summary['servers']} server(s) · {summary['tools']} tool(s) · "
        f"~{summary['tokens']:,} tokens before your first prompt"
    )
    if summary["grade"] == "N/A":
        lines.append("Grade: not computed (probes skipped)")
    else:
        lines.append(f"Grade: {summary['grade']} ({summary['score']}/100)")
    lines.append("")

    header = ("SERVER", "TRANSPORT", "TOOLS", "~TOKENS", "LATENCY", "STATUS")
    rows: list[tuple[str, ...]] = []
    for server in report["servers"]:
        latency = server.get("latencyMs")
        tokens = server.get("tokens")
        rows.append(
            (
                str(server["name"]),
                str(server["transport"]),
                str(server.get("toolCount", 0)),
                f"{tokens:,}" if isinstance(tokens, int) else "-",
                f"{latency:.0f} ms" if isinstance(latency, (int, float)) else "-",
                str(server["status"]),
            )
        )
    widths = [max(len(header[i]), *(len(row[i]) for row in rows)) for i in range(len(header))]
    widths[0] = min(widths[0], 32)

    def fmt(row: tuple[str, ...]) -> str:
        return "  ".join(
            _cell(cell, widths[i]) if i == 0 else cell.rjust(widths[i])
            for i, cell in enumerate(row)
        ).rstrip()

    lines.append(fmt(header))
    lines.append("  ".join("-" * width for width in widths))
    lines.extend(fmt(row) for row in rows)

    if "callProbes" in report:
        lines.extend(_render_calls(report))

    failed = [s for s in report["servers"] if s["status"] == "error"]
    if failed:
        lines.extend(["", "Server errors:"])
        for server in failed:
            lines.append(f"  ! {server['name']}: {server.get('error') or 'probe failed'}")

    findings = report.get("findings", [])
    if findings:
        lines.extend(["", f"Findings ({len(findings)}):"])
        for finding in findings[:20]:
            tool = f" / {finding['tool']}" if finding.get("tool") else ""
            lines.append(
                f"  [{str(finding['severity']).upper()}] {finding['rule_id']} "
                f"{finding['server']}{tool}: {finding['message']}"
            )
            if finding.get("evidence"):
                lines.append(f"      evidence: {finding['evidence']}")
        if len(findings) > 20:
            lines.append(f"  ... and {len(findings) - 20} more")
    elif summary["probed"]:
        lines.extend(["", "No suspicious tool descriptions or tool-name collisions detected."])

    if report.get("gradeReasons"):
        lines.extend(["", "Grade factors:"])
        lines.extend(f"  {reason}" for reason in report["gradeReasons"])

    if report.get("warnings"):
        lines.extend(["", "Warnings:"])
        lines.extend(f"  - {warning}" for warning in report["warnings"])

    lines.extend(
        [
            "",
            "Token counts are approximate (serialized tool definitions, about 4 chars per token).",
            "Disable unused MCP servers to cut context cost; review any high finding "
            "before trusting a server.",
        ]
    )
    return "\n".join(lines)
