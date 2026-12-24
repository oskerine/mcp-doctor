"""Load and apply local per-rule severity overrides."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ALLOWED_SEVERITIES = frozenset({"high", "medium", "low", "off"})
CONFIG_NAME = ".mcp-doctor.json"


class SeverityConfigError(ValueError):
    """Invalid local severity override configuration."""


def load_severity_overrides(cwd: Path) -> dict[str, str]:
    """Read rule overrides from cwd/.mcp-doctor.json, if it exists."""
    path = cwd / CONFIG_NAME
    if not path.exists():
        return {}
    try:
        data: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SeverityConfigError(f"{path}: cannot read valid JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise SeverityConfigError(f"{path}: top-level value must be a JSON object")
    rules = data.get("rules", {})
    if not isinstance(rules, dict):
        raise SeverityConfigError(f"{path}: 'rules' must be a JSON object")
    known = set(known_rule_ids())
    overrides: dict[str, str] = {}
    for rule_id, severity in rules.items():
        if not isinstance(rule_id, str) or rule_id not in known:
            raise SeverityConfigError(f"{path}: unknown rule ID {rule_id!r}")
        if not isinstance(severity, str) or severity not in ALLOWED_SEVERITIES:
            allowed = ", ".join(sorted(ALLOWED_SEVERITIES))
            raise SeverityConfigError(
                f"{path}: invalid severity for {rule_id}: {severity!r}; expected one of {allowed}"
            )
        overrides[rule_id] = severity
    return overrides


def known_rule_ids() -> tuple[str, ...]:
    """Return the IDs of all built-in security rules."""
    from .security import RULE_SEVERITIES

    return tuple(RULE_SEVERITIES)


def apply_severity_overrides(
    findings: list[dict[str, Any]], overrides: dict[str, str]
) -> list[dict[str, Any]]:
    """Return findings with configured severities, dropping disabled rules."""
    result: list[dict[str, Any]] = []
    for finding in findings:
        severity = overrides.get(str(finding.get("rule_id") or ""))
        if severity == "off":
            continue
        item = dict(finding)
        if severity is not None:
            item["severity"] = severity
        result.append(item)
    return result
