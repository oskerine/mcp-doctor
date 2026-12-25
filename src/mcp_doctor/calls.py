"""Optional per-call response payload measurement (tools/call probes)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .tokens import estimate_tokens


class CallSpecError(ValueError):
    """A `--call` specification could not be parsed."""


@dataclass
class CallSpec:
    """One parsed `--call` value: an optional server name, a tool name and arguments."""

    server: str | None
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return f"{self.server}:{self.tool}" if self.server else self.tool


@dataclass
class PlannedCall:
    tool: str
    arguments: dict[str, Any]
    source: str  # "probe-calls", "call" or "call-unavailable"
    missing: bool = False
    spec_indexes: list[int] = field(default_factory=list)


def parse_call_spec(spec: str) -> CallSpec:
    """Parse `server:tool`, `server:tool={...}`, `tool` or `tool={...}`."""
    raw = spec.strip()
    example = 'server:tool or tool={"key":"val"}'
    if not raw:
        raise CallSpecError(f"--call requires a value such as {example}")
    target, sep, args_text = raw.partition("=")
    target = target.strip()
    arguments: dict[str, Any] = {}
    if sep:
        try:
            parsed = json.loads(args_text)
        except ValueError as exc:
            raise CallSpecError(f"invalid JSON arguments in --call {spec!r}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise CallSpecError(f"--call arguments must be a JSON object in {spec!r}")
        arguments = parsed
    server: str | None = None
    tool = target
    if ":" in target:
        left, right = target.split(":", 1)
        server, tool = left.strip(), right.strip()
        if not server:
            raise CallSpecError(f"missing server name before ':' in --call {spec!r}")
    if not tool:
        raise CallSpecError(f"missing tool name in --call {spec!r}")
    return CallSpec(server=server, tool=tool, arguments=arguments)


def is_safe_auto_call(tool: dict[str, Any]) -> bool:
    """True only for tools with no required arguments and readOnlyHint === true."""
    annotations = tool.get("annotations")
    if not isinstance(annotations, dict) or annotations.get("readOnlyHint") is not True:
        return False
    schema = tool.get("inputSchema")
    if isinstance(schema, dict):
        required = schema.get("required")
        if required is not None and (not isinstance(required, list) or len(required) > 0):
            return False
    return True


def _key(tool: str, arguments: dict[str, Any]) -> str:
    return tool + "\x00" + json.dumps(arguments, sort_keys=True, ensure_ascii=False)


def plan_server_calls(
    tools: list[dict[str, Any]], probe_calls: bool, explicit: list[PlannedCall]
) -> list[PlannedCall]:
    """Automatic safe read-only calls first, then explicit --call requests (deduplicated)."""
    plan: list[PlannedCall] = []
    seen: set[str] = set()
    if probe_calls:
        for tool in tools:
            name = str(tool.get("name") or "")
            if name and is_safe_auto_call(tool) and _key(name, {}) not in seen:
                seen.add(_key(name, {}))
                plan.append(PlannedCall(name, {}, "probe-calls"))
    for item in explicit:
        marker = _key(item.tool, item.arguments)
        if marker in seen and not item.missing and item.source == "call":
            for existing in plan:
                if _key(existing.tool, existing.arguments) == marker:
                    existing.spec_indexes.extend(item.spec_indexes)
                    break
            continue
        seen.add(marker)
        plan.append(item)
    return plan


def serialize_payload(value: Any) -> str:
    """Compact JSON, the same serialization the token estimator measures."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def error_entry(
    server: str | None, tool: str, arguments: dict[str, Any], error: str
) -> dict[str, Any]:
    return {
        "server": server,
        "tool": tool,
        "arguments": arguments,
        "source": "call",
        "responseBytes": 0,
        "responseTokens": 0,
        "latencyMs": None,
        "isError": True,
        "error": error,
    }


def _error_text(result: dict[str, Any]) -> str:
    content = result.get("content")
    if isinstance(content, list):
        texts = [
            str(item["text"])
            for item in content
            if isinstance(item, dict) and isinstance(item.get("text"), str)
        ]
        if texts:
            return "tool returned isError: " + " ".join(texts)[:300]
    return "tool returned isError: true"


def measure_call(
    server: str, planned: PlannedCall, outcome: dict[str, Any] | None
) -> dict[str, Any]:
    """Build one call probe record.

    `outcome` is None when the tool was not called; otherwise it holds `result`,
    `error` (transport or JSON-RPC error) and `latencyMs`.
    """
    if planned.missing:
        return error_entry(
            server, planned.tool, planned.arguments, f"tool not found: {planned.tool}"
        )
    if planned.source == "call-unavailable" or outcome is None:
        return error_entry(
            server, planned.tool, planned.arguments, "server was not probed successfully"
        )
    entry: dict[str, Any] = {
        "server": server,
        "tool": planned.tool,
        "arguments": planned.arguments,
        "source": planned.source,
        "responseBytes": 0,
        "responseTokens": 0,
        "latencyMs": outcome.get("latencyMs"),
        "isError": False,
        "error": None,
    }
    if outcome.get("error"):
        entry["isError"] = True
        entry["error"] = str(outcome["error"])
        return entry
    result = outcome.get("result")
    if result is None:
        result = {}
    entry["responseBytes"] = len(serialize_payload(result).encode("utf-8"))
    entry["responseTokens"] = estimate_tokens(result)
    if isinstance(result, dict) and result.get("isError") is True:
        entry["isError"] = True
        entry["error"] = _error_text(result)
    return entry


def call_request(request_id: int, planned: PlannedCall) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": planned.tool, "arguments": planned.arguments},
    }


def should_invoke(planned: PlannedCall) -> bool:
    return not planned.missing and planned.source != "call-unavailable"
