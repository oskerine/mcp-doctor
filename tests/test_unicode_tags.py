from typing import Any

from mcp_doctor.security import scan_tools


def test_hidden_characters_in_tool_metadata() -> None:
    tools: list[dict[str, Any]] = [
        {"name": "name\U000e0000"},
        {"name": "description", "description": "tag\U000e0061"},
        {"name": "schema", "inputSchema": {"properties": {"x": {"title": "\U000e007f"}}}},
        {"name": "existing", "description": "\u200b"},
        {"name": "visible", "description": "Olá 🌍"},
    ]
    findings = scan_tools("sample", tools)
    assert [f.evidence for f in findings if f.rule_id == "MCP-SEC-006"] == [
        "U+E0000",
        "U+E0061",
        "U+E007F",
        "U+200B",
    ]
