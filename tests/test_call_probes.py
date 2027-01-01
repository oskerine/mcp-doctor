from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_doctor.calls import CallSpecError, is_safe_auto_call, parse_call_spec
from mcp_doctor.cli import main

MOCK = Path(__file__).with_name("mock_call_server.py")
NODE_MOCK = Path(__file__).resolve().parents[1] / "test" / "mock_call_server.mjs"
NODE_BIN = Path(__file__).resolve().parents[1] / "bin" / "mcp-doctor.mjs"


def write_config(tmp_path: Path, command: str, script: Path) -> Path:
    config = tmp_path / ".mcp.json"
    config.write_text(
        json.dumps({"mcpServers": {"mock": {"command": command, "args": [str(script)]}}}),
        encoding="utf-8",
    )
    return config


def run_cli(
    tmp_path: Path,
    *extra: str,
    command: str | None = None,
    script: Path | None = None,
    log: Path | None = None,
) -> tuple[int, str, str]:
    config = write_config(tmp_path, command or sys.executable, script or MOCK)
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    if log is not None:
        env["MCP_CALL_LOG"] = str(log)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp_doctor",
            "--config",
            str(config),
            "--cwd",
            str(tmp_path),
            "--home",
            str(tmp_path),
            *extra,
        ],
        capture_output=True,
        encoding="utf-8",
        env=env,
        check=False,
        timeout=60,
    )
    return proc.returncode, proc.stdout, proc.stderr


def logged(log: Path) -> list[dict[str, Any]]:
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]


def compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def test_parse_call_spec_formats() -> None:
    bare = parse_call_spec("list_items")
    assert bare.server is None and bare.tool == "list_items" and bare.arguments == {}
    qualified = parse_call_spec('mock:list_items={"limit":2}')
    assert qualified.server == "mock" and qualified.tool == "list_items"
    assert qualified.arguments == {"limit": 2}
    with_args = parse_call_spec('search_docs={"query":"a=b"}')
    assert with_args.server is None and with_args.arguments == {"query": "a=b"}


@pytest.mark.parametrize("spec", ["", "mock:", ":tool", "tool=[1]", "tool={bad", "tool=3"])
def test_parse_call_spec_rejects_invalid_values(spec: str) -> None:
    with pytest.raises(CallSpecError):
        parse_call_spec(spec)


def test_safe_auto_call_requires_readonly_and_no_required_arguments() -> None:
    assert is_safe_auto_call({"name": "a", "annotations": {"readOnlyHint": True}})
    assert is_safe_auto_call(
        {"name": "a", "inputSchema": {"required": []}, "annotations": {"readOnlyHint": True}}
    )
    assert not is_safe_auto_call({"name": "a"})
    assert not is_safe_auto_call({"name": "a", "annotations": {"readOnlyHint": False}})
    assert not is_safe_auto_call({"name": "a", "annotations": {"readOnlyHint": "true"}})
    assert not is_safe_auto_call(
        {
            "name": "a",
            "inputSchema": {"required": ["query"]},
            "annotations": {"readOnlyHint": True},
        }
    )


def test_default_report_has_no_call_probe_fields(tmp_path: Path) -> None:
    log = tmp_path / "calls.log"
    code, out, _err = run_cli(tmp_path, "--json", log=log)
    assert code == 0
    report = json.loads(out)
    assert "callProbes" not in report
    assert "callProbes" not in report["servers"][0]
    assert "responseTokens" not in report["summary"]
    assert logged(log) == []
    code, text, _err = run_cli(tmp_path, log=log)
    assert code == 0 and "Response payload probes" not in text


def test_probe_calls_only_invokes_zero_arg_readonly_tools(tmp_path: Path) -> None:
    log = tmp_path / "calls.log"
    code, out, _err = run_cli(tmp_path, "--probe-calls", "--json", log=log)
    assert code == 0
    report = json.loads(out)
    called = [entry["tool"] for entry in logged(log)]
    assert called == ["list_items", "get_status", "fail_tool"]
    assert [entry["tool"] for entry in report["callProbes"]] == called
    assert all(entry["source"] == "probe-calls" for entry in report["callProbes"])
    by_tool = {entry["tool"]: entry for entry in report["callProbes"]}
    status = by_tool["get_status"]
    expected = {"content": [{"type": "text", "text": "status: ok — всё работает"}]}
    assert status["responseBytes"] == len(compact(expected).encode("utf-8"))
    assert status["responseTokens"] == max(1, (len(compact(expected)) + 3) // 4)
    assert status["responseBytes"] > len(compact(expected))  # non-ASCII text counts UTF-8 bytes
    assert by_tool["fail_tool"]["isError"] is True
    assert "backend unavailable" in by_tool["fail_tool"]["error"]
    assert by_tool["fail_tool"]["responseTokens"] > 0
    server = report["servers"][0]
    assert server["callProbes"] == report["callProbes"]
    assert server["responseTokens"] == sum(e["responseTokens"] for e in report["callProbes"])
    assert report["summary"]["responseTokens"] == server["responseTokens"]
    assert report["summary"]["callProbes"] == 3
    assert report["summary"]["callErrors"] == 1


def test_probe_calls_text_report_lists_responses_next_to_schemas(tmp_path: Path) -> None:
    code, text, _err = run_cli(tmp_path, "--probe-calls")
    assert code == 0
    assert "Response payload probes (3 call(s)" in text
    assert "tools/list schemas ~" in text
    assert "~RESPONSE" in text and "list_items" in text and "get_status" in text
    assert "! mock / fail_tool: tool returned isError: backend unavailable" in text


def test_explicit_call_with_arguments_measures_payload(tmp_path: Path) -> None:
    log = tmp_path / "calls.log"
    code, out, _err = run_cli(
        tmp_path, "--call", "mock:list_items", "--call", 'list_items={"limit":2}', "--json", log=log
    )
    assert code == 0
    report = json.loads(out)
    assert logged(log) == [
        {"tool": "list_items", "arguments": {}},
        {"tool": "list_items", "arguments": {"limit": 2}},
    ]
    full, limited = report["callProbes"]
    expected_full = {
        "content": [
            {
                "type": "text",
                "text": json.dumps(["alpha", "beta", "gamma", "delta"], separators=(",", ":")),
            }
        ]
    }
    expected_limited = {
        "content": [{"type": "text", "text": json.dumps(["alpha", "beta"], separators=(",", ":"))}]
    }
    assert full["arguments"] == {} and limited["arguments"] == {"limit": 2}
    assert full["responseBytes"] == len(compact(expected_full).encode("utf-8"))
    assert limited["responseBytes"] == len(compact(expected_limited).encode("utf-8")) == 59
    assert limited["responseTokens"] == 15
    assert limited["latencyMs"] is not None and limited["isError"] is False
    assert report["summary"]["responseBytes"] == full["responseBytes"] + 59

    code, text, _err = run_cli(tmp_path, "--call", 'mock:list_items={"limit":2}')
    assert code == 0
    assert "Response payload probes (1 call(s)" in text
    assert "mock: tools/list ~" in text


def test_call_errors_are_recorded_without_crashing(tmp_path: Path) -> None:
    code, out, _err = run_cli(
        tmp_path,
        "--call",
        "fail_tool",
        "--call",
        "mock:rpc_fail",
        "--call",
        "mock:unknown_tool",
        "--call",
        "nope:list_items",
        "--json",
    )
    assert code == 0
    report = json.loads(out)
    errors = {entry["tool"]: entry for entry in report["callProbes"]}
    assert errors["fail_tool"]["isError"] is True
    assert errors["rpc_fail"]["error"] == "JSON-RPC error: tool exploded"
    assert errors["rpc_fail"]["responseBytes"] == 0
    assert errors["unknown_tool"]["error"] == "tool not found: unknown_tool"
    assert any(e["error"] == "server not found: nope" for e in report["callProbes"])
    assert report["summary"]["callErrors"] == 4
    assert report["servers"][0]["status"] == "ok"


def test_call_timeout_is_recorded(tmp_path: Path) -> None:
    code, out, _err = run_cli(tmp_path, "--call", "slow_tool", "--timeout-ms", "700", "--json")
    assert code == 0
    entry = json.loads(out)["callProbes"][0]
    assert entry["isError"] is True
    assert "timed out" in entry["error"]


@pytest.mark.parametrize(
    "args",
    [
        ["--call", "mock:list_items={bad"],
        ["--call", "list_items=[1,2]"],
        ["--call", "mock:"],
        ["--call", "list_items", "--no-probe"],
        ["--probe-calls", "--no-probe"],
    ],
)
def test_invalid_call_options_exit_with_code_2(tmp_path: Path, args: list[str]) -> None:
    config = write_config(tmp_path, sys.executable, MOCK)
    with pytest.raises(SystemExit) as exc_info:
        main(["--config", str(config), "--cwd", str(tmp_path), "--home", str(tmp_path), *args])
    assert exc_info.value.code == 2


def _strip_volatile(report: dict[str, Any]) -> dict[str, Any]:
    copied: dict[str, Any] = json.loads(json.dumps(report))
    report = copied
    report.pop("cwd", None)
    report.pop("configs", None)
    for server in report["servers"]:
        server["latencyMs"] = None
        server["initializeMs"] = None
        server["toolsMs"] = None
        server.pop("command", None)
        server.pop("source", None)
    for entry in report.get("callProbes", []):
        entry["latencyMs"] = None
    for server in report["servers"]:
        for entry in server.get("callProbes", []):
            entry["latencyMs"] = None
    return report


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize(
    "extra",
    [
        [],
        ["--probe-calls"],
        ["--call", "mock:list_items", "--call", 'mock:list_items={"limit":2}'],
        ["--probe-calls", "--call", "rpc_fail", "--call", "missing", "--call", "nope:x"],
    ],
)
def test_python_and_node_cli_outputs_match(tmp_path: Path, extra: list[str]) -> None:
    py_dir = tmp_path / "py"
    node_dir = tmp_path / "node"
    py_dir.mkdir()
    node_dir.mkdir()
    code, out, _err = run_cli(py_dir, *extra, "--json")
    assert code == 0
    config = write_config(node_dir, "node", NODE_MOCK)
    proc = subprocess.run(
        [
            "node",
            str(NODE_BIN),
            "--config",
            str(config),
            "--cwd",
            str(node_dir),
            "--home",
            str(node_dir),
            *extra,
            "--json",
        ],
        capture_output=True,
        encoding="utf-8",
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert _strip_volatile(json.loads(out)) == _strip_volatile(json.loads(proc.stdout))

    code, py_text, _err = run_cli(py_dir, *extra)
    node_text = subprocess.run(
        [
            "node",
            str(NODE_BIN),
            "--config",
            str(config),
            "--cwd",
            str(node_dir),
            "--home",
            str(node_dir),
            *extra,
        ],
        capture_output=True,
        encoding="utf-8",
        check=False,
        timeout=60,
    ).stdout
    assert code == 0

    def normalize(text: str) -> list[str]:
        lines = []
        for line in text.splitlines():
            parts = line.split()
            for i in range(1, len(parts)):
                if parts[i] == "ms":
                    parts[i - 1] = "N"
            lines.append(" ".join(parts))
        return lines

    assert normalize(py_text) == normalize(node_text)
