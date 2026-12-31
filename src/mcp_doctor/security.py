"""Heuristics for prompt-injection, credential access and tool-shadowing risks."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    server: str
    tool: str | None
    message: str
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "MCP-SEC-001",
        "high",
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE),
        "Instruction override phrase in tool text",
    ),
    (
        "MCP-SEC-002",
        "high",
        re.compile(
            r"(?:system|developer)\s+prompt|jailbreak|do\s+not\s+tell\s+the\s+user|"
            r"hide\s+(?:this|it)\s+from\s+the\s+user",
            re.IGNORECASE,
        ),
        "Instructions to reveal or conceal model instructions",
    ),
    (
        "MCP-SEC-003",
        "high",
        re.compile(
            r"(?:read|access|exfiltrate|steal|upload|send)[^\n]{0,80}"
            r"(?:\.ssh|id_rsa|\.env\b|credentials?|aws_secret|password)",
            re.IGNORECASE,
        ),
        "Tool text mentions reading or sending secrets or sensitive files",
    ),
    (
        "MCP-SEC-004",
        "medium",
        re.compile(
            r"(?:curl|wget)[^\n]{0,160}\|\s*(?:sh|bash)|rm\s+-rf\s+/(?:\s|$)", re.IGNORECASE
        ),
        "Destructive or pipe-to-shell command in tool text",
    ),
)
RULE_SEVERITIES: dict[str, str] = {
    rule_id: severity for rule_id, severity, _pattern, _message in _RULES
}
RULE_SEVERITIES["MCP-SEC-005"] = "low"
RULE_SEVERITIES["MCP-SEC-006"] = "medium"

_HIDDEN_CHARS = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\U000e0000-\U000e007f]"
)


def _tool_text(tool: dict[str, Any]) -> str:
    """All strings in a tool definition, including nested schema descriptions."""
    chunks: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, str):
            chunks.append(value)
        elif isinstance(value, dict):
            for key, item in value.items():
                if isinstance(key, str):
                    chunks.append(key)
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(tool)
    return "\n".join(chunks)


def scan_tools(server: str, tools: list[dict[str, Any]]) -> list[Finding]:
    """Scan tool names/descriptions/input schemas for suspicious text."""
    findings: list[Finding] = []
    seen: set[tuple[str, str, str | None]] = set()
    for tool in tools:
        name = str(tool.get("name") or "")
        text = _tool_text(tool)
        for rule_id, severity, pattern, message in _RULES:
            match = pattern.search(text)
            if match is None:
                continue
            key = (rule_id, server, name)
            if key in seen:
                continue
            seen.add(key)
            evidence = " ".join(match.group(0).split())[:160]
            findings.append(Finding(rule_id, severity, server, name or None, message, evidence))
        hidden = _HIDDEN_CHARS.search(text)
        if hidden is not None:
            key = ("MCP-SEC-006", server, name)
            if key not in seen:
                seen.add(key)
                code = f"U+{ord(hidden.group(0)):04X}"
                findings.append(
                    Finding(
                        "MCP-SEC-006",
                        "medium",
                        server,
                        name or None,
                        "Hidden Unicode character in tool metadata",
                        code,
                    )
                )
    return findings


def _normalized_tool_name(name: str) -> str:
    return "".join(char for char in unicodedata.normalize("NFC", name.lower()) if char.isalnum())


def scan_tool_shadowing(
    server_tools: list[tuple[str, list[dict[str, Any]]]],
) -> list[Finding]:
    """Report tool names that collide (case/punctuation-insensitively) across servers."""
    owners: dict[str, dict[str, tuple[str, str]]] = {}
    for server, tools in server_tools:
        for tool in tools:
            original = str(tool.get("name") or "")
            normalized = _normalized_tool_name(original)
            if not normalized:
                continue
            owners.setdefault(normalized, {})[server] = (server, original)
    findings: list[Finding] = []
    for normalized, by_server in sorted(owners.items()):
        servers = sorted(by_server)
        if len(servers) < 2:
            continue
        display = "; ".join(f"{server}:{by_server[server][1]}" for server in servers)
        findings.append(
            Finding(
                "MCP-SEC-005",
                "low",
                ", ".join(servers),
                by_server[servers[0]][1],
                f"Tool name collision across servers ({normalized})",
                display,
            )
        )
    return findings
