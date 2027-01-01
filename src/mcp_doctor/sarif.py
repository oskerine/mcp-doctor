"""Render analysis reports as SARIF 2.1.0 logs for CI security scanning."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from . import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "mcp-doctor"
INFORMATION_URI = "https://github.com/oskerine/mcp-doctor"

LEVEL_BY_SEVERITY: dict[str, str] = {"high": "error", "medium": "warning", "low": "note"}

RULE_DESCRIPTIONS: dict[str, str] = {
    "MCP-SEC-001": "Instruction override phrase in tool text",
    "MCP-SEC-002": "Instructions to reveal or conceal model instructions",
    "MCP-SEC-003": "Tool text mentions reading or sending secrets or sensitive files",
    "MCP-SEC-004": "Destructive or pipe-to-shell command in tool text",
    "MCP-SEC-005": "Tool name collision across servers",
    "MCP-SEC-006": "Hidden Unicode character in tool metadata",
}


def sarif_level(severity: Any) -> str:
    """Map a finding severity to a SARIF result level."""
    return LEVEL_BY_SEVERITY.get(str(severity), "warning")


def _rule_descriptors() -> list[dict[str, Any]]:
    from .security import RULE_SEVERITIES

    rules: list[dict[str, Any]] = []
    for rule_id in sorted(RULE_SEVERITIES):
        rules.append(
            {
                "id": rule_id,
                "shortDescription": {
                    "text": RULE_DESCRIPTIONS.get(rule_id, rule_id),
                },
                "defaultConfiguration": {"level": sarif_level(RULE_SEVERITIES[rule_id])},
            }
        )
    return rules


def _is_absolute(value: str) -> bool:
    # On Windows, Path("/repo").is_absolute() is false without a drive letter.
    return value.startswith("/") or Path(value).is_absolute()


def _relative_to(target: str, base: str | None) -> str | None:
    if not base:
        return None
    try:
        relative = os.path.relpath(target, base)
    except ValueError:
        return None
    return relative.replace(os.sep, "/")


def normalize_artifact_uri(source: str, cwd: str | None) -> str:
    """Return a clean artifact URI: forward slashes, relative to the project when possible.

    Absolute paths are made relative to ``cwd`` (the directory selected by ``--cwd``)
    when they live inside it, otherwise to the process working directory when they
    live inside that, so Python and Node emit the same URI even though they record
    explicit ``--config`` paths differently.
    """
    cleaned = source.strip().replace("\\", "/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned:
        return ""
    if not _is_absolute(cleaned):
        return cleaned
    candidates = [
        relative
        for relative in (_relative_to(cleaned, cwd), _relative_to(cleaned, os.getcwd()))
        if relative is not None
    ]
    for relative in candidates:
        if relative != ".." and not relative.startswith("../"):
            return relative
    return candidates[-1] if candidates else cleaned


def _server_sources(report: dict[str, Any]) -> dict[str, str]:
    sources: dict[str, str] = {}
    for server in report.get("servers", []):
        name = str(server.get("name") or "")
        source = str(server.get("source") or "")
        if name and source:
            sources[name] = source
    return sources


def artifact_uri(finding: dict[str, Any], sources: dict[str, str], cwd: str | None) -> str:
    """Config file that defined the finding's server, or the server name as a fallback."""
    server = str(finding.get("server") or "")
    candidates = [server] if server in sources else [s.strip() for s in server.split(", ")]
    for name in candidates:
        source = sources.get(name)
        if source:
            # Deduplicated servers list every defining file separated by ", ".
            first = source.split(", ")[0]
            uri = normalize_artifact_uri(first, cwd)
            if uri:
                return uri
    return server or "mcp-doctor"


def finding_message(finding: dict[str, Any]) -> str:
    """Human-readable message with the server name, tool name and evidence."""
    server = str(finding.get("server") or "")
    tool = finding.get("tool")
    where = f"{server} / {tool}" if tool else server
    message = str(finding.get("message") or "")
    text = f"{where}: {message}" if where else message
    evidence = finding.get("evidence")
    if evidence:
        text = f"{text} (evidence: {evidence})"
    return text


def _result(finding: dict[str, Any], sources: dict[str, str], cwd: str | None) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "server": str(finding.get("server") or ""),
        "severity": str(finding.get("severity") or ""),
    }
    if finding.get("tool"):
        properties["tool"] = str(finding["tool"])
    if finding.get("evidence"):
        properties["evidence"] = str(finding["evidence"])
    return {
        "ruleId": str(finding.get("rule_id") or ""),
        "level": sarif_level(finding.get("severity")),
        "message": {"text": finding_message(finding)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri(finding, sources, cwd)},
                }
            }
        ],
        "properties": properties,
    }


def render_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Convert a report dictionary into a SARIF 2.1.0 log."""
    sources = _server_sources(report)
    cwd = report.get("cwd")
    cwd_text = str(cwd) if cwd else None
    results = [
        _result(finding, sources, cwd_text)
        for finding in report.get("findings", [])
        if str(finding.get("severity")) != "off"
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": _rule_descriptors(),
                    }
                },
                "results": results,
            }
        ],
    }
