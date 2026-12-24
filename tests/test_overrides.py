from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_doctor.analyze import grade_report
from mcp_doctor.overrides import (
    SeverityConfigError,
    apply_severity_overrides,
    load_severity_overrides,
)


def test_loads_valid_severity_overrides(tmp_path: Path) -> None:
    (tmp_path / ".mcp-doctor.json").write_text(
        json.dumps({"rules": {"MCP-SEC-005": "off", "MCP-SEC-006": "high"}}),
        encoding="utf-8",
    )
    assert load_severity_overrides(tmp_path) == {
        "MCP-SEC-005": "off",
        "MCP-SEC-006": "high",
    }


def test_missing_config_preserves_default_behavior(tmp_path: Path) -> None:
    assert load_severity_overrides(tmp_path) == {}


@pytest.mark.parametrize("severity", ["critical", "", None, 1, True])
def test_rejects_invalid_severity(tmp_path: Path, severity: object) -> None:
    (tmp_path / ".mcp-doctor.json").write_text(
        json.dumps({"rules": {"MCP-SEC-001": severity}}), encoding="utf-8"
    )
    with pytest.raises(SeverityConfigError, match="invalid severity"):
        load_severity_overrides(tmp_path)


def test_rejects_unknown_rule_id(tmp_path: Path) -> None:
    (tmp_path / ".mcp-doctor.json").write_text(
        json.dumps({"rules": {"MCP-SEC-999": "off"}}), encoding="utf-8"
    )
    with pytest.raises(SeverityConfigError, match="unknown rule ID"):
        load_severity_overrides(tmp_path)


def test_disabling_rule_removes_findings_and_grade_penalty() -> None:
    findings = [
        {"rule_id": "MCP-SEC-001", "severity": "high"},
        {"rule_id": "MCP-SEC-006", "severity": "medium"},
    ]
    actual = apply_severity_overrides(findings, {"MCP-SEC-001": "off"})
    assert actual == [{"rule_id": "MCP-SEC-006", "severity": "medium"}]


def test_severity_override_changes_reported_severity() -> None:
    findings = [{"rule_id": "MCP-SEC-006", "severity": "medium"}]
    assert apply_severity_overrides(findings, {"MCP-SEC-006": "high"}) == [
        {"rule_id": "MCP-SEC-006", "severity": "high"}
    ]


def test_override_removes_grade_penalty_from_analysis() -> None:
    # Exercise report grading directly with the same pre-filter applied by analysis.
    findings = [
        {"rule_id": "MCP-SEC-001", "severity": "high"},
        {"rule_id": "MCP-SEC-006", "severity": "medium"},
    ]
    filtered = apply_severity_overrides(findings, {"MCP-SEC-001": "off"})
    score, grade, reasons = grade_report([], 0, filtered)
    assert score == 95
    assert grade == "A"
    assert any("1 medium" in reason for reason in reasons)
