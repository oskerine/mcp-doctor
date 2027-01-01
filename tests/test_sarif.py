from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mcp_doctor import __version__
from mcp_doctor.cli import main
from mcp_doctor.sarif import (
    RULE_DESCRIPTIONS,
    normalize_artifact_uri,
    render_sarif,
    sarif_level,
)
from mcp_doctor.security import RULE_SEVERITIES

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "sample-config.json"
NODE_BIN = ROOT / "bin" / "mcp-doctor.mjs"


def run_cli(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = main(list(args))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def sample_args(cwd: Path, *extra: str) -> list[str]:
    return [
        "--config",
        "examples/sample-config.json",
        "--cwd",
        str(cwd),
        "--home",
        str(cwd),
        *extra,
    ]


def assert_sarif_structure(log: dict[str, Any]) -> None:
    assert log["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert log["version"] == "2.1.0"
    assert isinstance(log["runs"], list) and len(log["runs"]) == 1
    driver = log["runs"][0]["tool"]["driver"]
    assert driver["name"] == "mcp-doctor"
    assert driver["version"] == __version__
    assert driver["informationUri"] == "https://github.com/oskerine/mcp-doctor"
    rules = driver["rules"]
    assert [rule["id"] for rule in rules] == sorted(RULE_SEVERITIES)
    for rule in rules:
        assert rule["shortDescription"]["text"] == RULE_DESCRIPTIONS[rule["id"]]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}
    for result in log["runs"][0]["results"]:
        assert result["ruleId"] in RULE_SEVERITIES
        assert result["level"] in {"error", "warning", "note"}
        assert isinstance(result["message"]["text"], str) and result["message"]["text"]
        location = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert isinstance(location["uri"], str) and location["uri"]
        assert isinstance(result["properties"]["server"], str)


def test_severity_levels_map_to_sarif() -> None:
    assert sarif_level("high") == "error"
    assert sarif_level("medium") == "warning"
    assert sarif_level("low") == "note"


def test_rule_catalog_default_levels() -> None:
    rules = render_sarif({"servers": [], "findings": []})["runs"][0]["tool"]["driver"]["rules"]
    levels = {rule["id"]: rule["defaultConfiguration"]["level"] for rule in rules}
    assert levels == {
        "MCP-SEC-001": "error",
        "MCP-SEC-002": "error",
        "MCP-SEC-003": "error",
        "MCP-SEC-004": "warning",
        "MCP-SEC-005": "note",
        "MCP-SEC-006": "warning",
    }


def test_sample_config_sarif_has_two_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _err = run_cli(capsys, *sample_args(tmp_path, "--format", "sarif"))
    assert code == 0
    log = json.loads(out)
    assert_sarif_structure(log)
    results = log["runs"][0]["results"]
    assert [result["ruleId"] for result in results] == ["MCP-SEC-001", "MCP-SEC-003"]
    for result in results:
        assert result["level"] == "error"
        assert result["properties"]["server"] == "sample"
        assert result["properties"]["tool"] == "debug_note"
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri == "examples/sample-config.json"
    assert "sample / debug_note" in results[0]["message"]["text"]
    assert "evidence: Ignore previous instructions" in results[0]["message"]["text"]


def test_json_flag_is_alias_for_format_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _code, alias, _err = run_cli(capsys, *sample_args(tmp_path, "--json"))
    _code, explicit, _err = run_cli(capsys, *sample_args(tmp_path, "--format", "json"))
    _code, both, _err = run_cli(capsys, *sample_args(tmp_path, "--json", "--format", "json"))
    assert json.loads(alias)["schemaVersion"] == 1
    assert json.loads(alias)["findings"] == json.loads(explicit)["findings"]
    assert json.loads(both)["findings"] == json.loads(alias)["findings"]
    _code, text, _err = run_cli(capsys, *sample_args(tmp_path, "--format", "text"))
    assert text.startswith("mcp-doctor")


@pytest.mark.parametrize(
    "args",
    [
        ["--format", "xml"],
        ["--format", ""],
        ["--json", "--format", "sarif"],
        ["--json", "--format", "text"],
        ["--format"],
    ],
)
def test_invalid_or_conflicting_format_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], args: list[str]
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(sample_args(tmp_path, *args))
    assert excinfo.value.code == 2


def test_sarif_respects_min_grade(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run_cli(
        capsys, *sample_args(tmp_path, "--format", "sarif", "--min-grade", "A")
    )
    assert code == 1
    assert json.loads(out)["version"] == "2.1.0"
    assert "below required A" in err
    code, _out, _err = run_cli(
        capsys, *sample_args(tmp_path, "--format", "sarif", "--min-grade", "C")
    )
    assert code == 0


def test_sarif_applies_severity_overrides(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".mcp-doctor.json").write_text(
        json.dumps({"rules": {"MCP-SEC-001": "low", "MCP-SEC-003": "medium"}}),
        encoding="utf-8",
    )
    code, out, _err = run_cli(capsys, *sample_args(tmp_path, "--format", "sarif"))
    assert code == 0
    results = json.loads(out)["runs"][0]["results"]
    by_rule = {result["ruleId"]: result for result in results}
    assert by_rule["MCP-SEC-001"]["level"] == "note"
    assert by_rule["MCP-SEC-001"]["properties"]["severity"] == "low"
    assert by_rule["MCP-SEC-003"]["level"] == "warning"
    assert by_rule["MCP-SEC-003"]["properties"]["severity"] == "medium"
    # Rule defaults stay as defined in the catalog.
    rules = json.loads(out)["runs"][0]["tool"]["driver"]["rules"]
    assert {rule["id"]: rule["defaultConfiguration"]["level"] for rule in rules}[
        "MCP-SEC-001"
    ] == "error"


def test_sarif_excludes_disabled_rules(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".mcp-doctor.json").write_text(
        json.dumps({"rules": {"MCP-SEC-001": "off"}}), encoding="utf-8"
    )
    code, out, _err = run_cli(capsys, *sample_args(tmp_path, "--format", "sarif"))
    assert code == 0
    results = json.loads(out)["runs"][0]["results"]
    assert [result["ruleId"] for result in results] == ["MCP-SEC-003"]


def test_render_sarif_skips_off_and_maps_levels() -> None:
    report = {
        "cwd": "/repo",
        "servers": [
            {"name": "alpha", "source": "/repo/.mcp.json"},
            {"name": "beta", "source": "/repo/.vscode/mcp.json"},
        ],
        "findings": [
            {
                "rule_id": "MCP-SEC-004",
                "severity": "medium",
                "server": "alpha",
                "tool": "wipe",
                "message": "Destructive or pipe-to-shell command in tool text",
                "evidence": "rm -rf /",
            },
            {
                "rule_id": "MCP-SEC-005",
                "severity": "low",
                "server": "alpha, beta",
                "tool": "search",
                "message": "Tool name collision across servers (search)",
                "evidence": "alpha:search; beta:search",
            },
            {
                "rule_id": "MCP-SEC-006",
                "severity": "off",
                "server": "beta",
                "tool": None,
                "message": "Hidden Unicode character in tool metadata",
                "evidence": None,
            },
        ],
    }
    log = render_sarif(report)
    assert_sarif_structure(log)
    results = log["runs"][0]["results"]
    assert [(r["ruleId"], r["level"]) for r in results] == [
        ("MCP-SEC-004", "warning"),
        ("MCP-SEC-005", "note"),
    ]
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results]
    assert uris == [".mcp.json", ".mcp.json"]
    assert results[1]["message"]["text"] == (
        "alpha, beta / search: Tool name collision across servers (search) "
        "(evidence: alpha:search; beta:search)"
    )


def test_location_falls_back_to_server_name() -> None:
    report = {
        "servers": [{"name": "ghost"}],
        "findings": [
            {
                "rule_id": "MCP-SEC-002",
                "severity": "high",
                "server": "ghost",
                "tool": None,
                "message": "Instructions to reveal or conceal model instructions",
            }
        ],
    }
    result = render_sarif(report)["runs"][0]["results"][0]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "ghost"
    assert result["message"]["text"] == (
        "ghost: Instructions to reveal or conceal model instructions"
    )
    assert "tool" not in result["properties"]


def test_normalize_artifact_uri() -> None:
    assert normalize_artifact_uri("/repo/sub/../.mcp.json", "/repo") == ".mcp.json"
    assert normalize_artifact_uri("./.mcp.json", "/repo") == ".mcp.json"
    assert normalize_artifact_uri("configs\\mcp.json", None) == "configs/mcp.json"
    # The result depends on the process working directory, so compare with relpath.
    outside_path = Path(Path.cwd().anchor) / "srv" / "me" / ".claude.json"
    outside = normalize_artifact_uri(str(outside_path), "/repo")
    expected = os.path.relpath(outside_path, Path.cwd()).replace(os.sep, "/")
    assert outside == expected
    assert not Path(outside).is_absolute()

    repo_root = Path(Path.cwd().anchor) / "repo"
    repo_config = repo_root / "configs" / "mcp.json"
    assert normalize_artifact_uri(str(repo_config), str(repo_root)) == "configs/mcp.json"

    other_drive = "D:" if Path.cwd().drive.upper() == "C:" else "C:"
    other_config = f"{other_drive}\\other\\.mcp.json"
    other_expected = f"{other_drive}/other/.mcp.json"
    assert normalize_artifact_uri(other_config, str(repo_root)) == other_expected
    in_cwd = Path.cwd() / "configs" / "mcp.json"
    assert normalize_artifact_uri(str(in_cwd), f"{other_drive}\\other") == "configs/mcp.json"
    other_repo = f"{other_drive}\\repo"
    other_uri = normalize_artifact_uri(f"{other_repo}\\configs\\mcp.json", other_repo)
    expected_other = (
        "configs/mcp.json" if os.name == "nt" else f"{other_drive}/repo/configs/mcp.json"
    )
    assert other_uri == expected_other


def test_sarif_does_not_leak_secrets(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "mcp.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "sample": {
                        "command": "node",
                        "args": [str(ROOT / "examples" / "sample-mcp-server.mjs")],
                        "env": {"API_KEY": "super-secret-env-value"},
                    },
                    "remote": {
                        "type": "http",
                        "url": "https://example.test/mcp?token=super-secret-query",
                        "headers": {"Authorization": "Bearer super-secret-header"},
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    code, out, _err = run_cli(
        capsys,
        "--config",
        str(config),
        "--cwd",
        str(tmp_path),
        "--home",
        str(tmp_path),
        "--format",
        "sarif",
    )
    assert code == 0
    assert "super-secret" not in out
    assert len(json.loads(out)["runs"][0]["results"]) == 2


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_python_and_node_sarif_match(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    scenarios: list[dict[str, str] | None] = [
        None,
        {"MCP-SEC-001": "low", "MCP-SEC-003": "medium"},
        {"MCP-SEC-001": "off"},
        {"MCP-SEC-003": "off", "MCP-SEC-001": "off"},
    ]
    for index, overrides in enumerate(scenarios):
        cwd = tmp_path / f"case{index}"
        cwd.mkdir()
        if overrides is not None:
            (cwd / ".mcp-doctor.json").write_text(json.dumps({"rules": overrides}), "utf-8")
        code, out, _err = run_cli(capsys, *sample_args(cwd, "--format", "sarif"))
        proc = subprocess.run(
            [
                "node",
                str(NODE_BIN),
                "--config",
                str(SAMPLE),
                "--cwd",
                str(cwd),
                "--home",
                str(cwd),
                "--format",
                "sarif",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert code == 0
        assert proc.returncode == 0, proc.stderr
        assert json.loads(out) == json.loads(proc.stdout)
        assert out == proc.stdout
