"""Human-readable terminal rendering for an mcp-doctor report."""

from __future__ import annotations

from typing import Any


def _cell(value: str, width: int) -> str:
    return value[:width].ljust(width)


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
