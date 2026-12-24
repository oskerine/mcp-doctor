"""Analyze configured MCP servers and produce a report dictionary."""

from __future__ import annotations

from typing import Any

from .config import ServerConfig
from .overrides import apply_severity_overrides
from .probe import ProbeResult, probe_server
from .security import scan_tool_shadowing, scan_tools
from .tokens import tool_tokens

GRADE_THRESHOLDS = ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))
GRADE_ORDER = ("A", "B", "C", "D", "F")


def grade_from_score(score: int) -> str:
    for minimum, letter in GRADE_THRESHOLDS:
        if score >= minimum:
            return letter
    return "F"


def grade_report(
    servers: list[dict[str, Any]], total_tokens: int, findings: list[dict[str, Any]]
) -> tuple[int, str, list[str]]:
    """Compute a transparent 0-100 score and a letter grade from the report parts."""
    score = 100
    reasons: list[str] = []

    def deduct(points: int, why: str) -> None:
        nonlocal score
        score = max(0, score - points)
        reasons.append(f"-{points}: {why}")

    if total_tokens >= 40000:
        deduct(25, f"context cost ~{total_tokens:,} tokens before any prompt")
    elif total_tokens >= 20000:
        deduct(15, f"context cost ~{total_tokens:,} tokens before any prompt")
    elif total_tokens >= 10000:
        deduct(8, f"context cost ~{total_tokens:,} tokens before any prompt")
    elif total_tokens >= 5000:
        deduct(3, f"context cost ~{total_tokens:,} tokens before any prompt")

    high = sum(1 for f in findings if f.get("severity") == "high")
    medium = sum(1 for f in findings if f.get("severity") == "medium")
    low = sum(1 for f in findings if f.get("severity") == "low")
    security_penalty = min(50, high * 15 + medium * 5 + low * 2)
    if security_penalty:
        deduct(
            security_penalty,
            f"suspicious tool metadata: {high} high, {medium} medium, {low} low",
        )

    slow = [s["name"] for s in servers if (s.get("latencyMs") or 0) >= 2000]
    medium_slow = [s["name"] for s in servers if 1000 <= (s.get("latencyMs") or 0) < 2000]
    if slow or medium_slow:
        points = min(20, len(slow) * 8 + len(medium_slow) * 4)
        deduct(points, f"slow server responses ({', '.join(slow + medium_slow)})")

    failed = [s["name"] for s in servers if s.get("status") == "error"]
    if failed:
        deduct(min(30, len(failed) * 10), f"unreachable servers: {', '.join(failed)}")

    score = int(max(0, min(100, score)))
    return score, grade_from_score(score), reasons


def _server_result(cfg: ServerConfig, probe: bool, timeout_ms: int) -> dict[str, Any]:
    result = probe_server(cfg, timeout_ms) if probe else ProbeResult("not-probed")
    ok = result.status == "ok"
    tokens = sum(tool_tokens(tool) for tool in result.tools) if ok else None
    findings = scan_tools(cfg.name, result.tools) if ok else []
    public = cfg.public()
    return {
        **public,
        "status": result.status,
        "error": result.error,
        "latencyMs": result.latency_ms,
        "initializeMs": result.initialize_ms,
        "toolsMs": result.tools_ms,
        "toolCount": len(result.tools) if ok else 0,
        "tokens": tokens,
        "tools": [
            {
                "name": str(tool.get("name") or ""),
                "tokens": tool_tokens(tool),
                "description": str(tool.get("description") or "")[:500],
            }
            for tool in result.tools
        ]
        if ok
        else [],
        "findings": [finding.to_dict() for finding in findings],
    }


def analyze_servers(
    configs: list[ServerConfig],
    *,
    probe: bool = True,
    timeout_ms: int = 3000,
    warnings: list[str] | None = None,
    files: list[str] | None = None,
    severity_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Probe, measure and score all configured servers, returning a JSON-safe report."""
    servers = [_server_result(cfg, probe, timeout_ms) for cfg in configs]
    findings: list[dict[str, Any]] = [
        finding for server in servers for finding in server["findings"]
    ]
    if probe:
        tool_lists: list[tuple[str, list[dict[str, Any]]]] = []
        for cfg, server in zip(configs, servers, strict=True):
            if server["status"] == "ok":
                # Reconstruct minimal tool dicts from the reported names; the
                # collision scan only needs names.
                tool_lists.append(
                    (
                        cfg.name,
                        [{"name": tool["name"]} for tool in server["tools"]],
                    )
                )
        for finding in scan_tool_shadowing(tool_lists):
            item = finding.to_dict()
            findings.append(item)
            servers_by_name = {
                server["name"]: server
                for server in servers
                if server["name"] in item["server"].split(", ")
            }
            for server in servers_by_name.values():
                server["findings"].append(item)

    overrides = severity_overrides or {}
    if overrides:
        findings = apply_severity_overrides(findings, overrides)
        for server in servers:
            server["findings"] = apply_severity_overrides(server["findings"], overrides)

    total_tokens = sum(server["tokens"] or 0 for server in servers)
    total_tools = sum(server["toolCount"] for server in servers)
    high = sum(1 for f in findings if f.get("severity") == "high")
    medium = sum(1 for f in findings if f.get("severity") == "medium")
    low = sum(1 for f in findings if f.get("severity") == "low")
    if probe:
        score, grade, reasons = grade_report(servers, total_tokens, findings)
    else:
        score, grade, reasons = 0, "N/A", ["probes were skipped; no grade computed"]
    summary = {
        "servers": len(servers),
        "probed": sum(1 for s in servers if s["status"] in ("ok", "error")),
        "failed": sum(1 for s in servers if s["status"] == "error"),
        "tools": total_tools,
        "tokens": total_tokens,
        "high": high,
        "medium": medium,
        "low": low,
        "score": score,
        "grade": grade,
    }
    return {
        "schemaVersion": 1,
        "warnings": list(warnings or []),
        "configs": list(files or []),
        "servers": servers,
        "findings": findings,
        "summary": summary,
        "gradeReasons": reasons,
    }


def grade_rank(grade: str) -> int:
    try:
        return GRADE_ORDER.index(grade)
    except ValueError:
        return len(GRADE_ORDER)


def meets_grade(actual: str, minimum: str) -> bool:
    """True when actual is at least as good as minimum (A best)."""
    return actual in GRADE_ORDER and grade_rank(actual) <= grade_rank(minimum)
