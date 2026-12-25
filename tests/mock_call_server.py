"""MCP stdio server with annotated tools, used by response payload probe tests."""

import json
import os
import sys
import time
from typing import Any

TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_items",
        "description": "List stored items.",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "get_status",
        "description": "Return service status.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
        "annotations": {"readOnlyHint": True, "idempotentHint": True},
    },
    {
        "name": "search_docs",
        "description": "Search documentation by query.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "clear_cache",
        "description": "Clear the local cache.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    },
    {
        "name": "ping",
        "description": "Ping the service.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "fail_tool",
        "description": "Always reports a tool error.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "rpc_fail",
        "description": "Always answers with a JSON-RPC error.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "slow_tool",
        "description": "Answers after a long delay.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

ITEMS = ["alpha", "beta", "gamma", "delta"]


def log_call(name: str, arguments: Any) -> None:
    path = os.environ.get("MCP_CALL_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"tool": name, "arguments": arguments}) + "\n")


def send(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False), flush=True)


def text_result(text: str, is_error: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
    if is_error:
        result["isError"] = True
    return result


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    if name == "list_items":
        limit = arguments.get("limit", len(ITEMS))
        return text_result(json.dumps(ITEMS[: int(limit)], separators=(",", ":")))
    if name == "get_status":
        return text_result("status: ok — всё работает")
    if name == "search_docs":
        return text_result("results for " + str(arguments.get("query", "")))
    if name == "fail_tool":
        return text_result("backend unavailable", is_error=True)
    if name == "slow_tool":
        time.sleep(5)
        return text_result("slow")
    if name == "rpc_fail":
        return None
    return text_result("called " + name)


for line in sys.stdin:
    try:
        message = json.loads(line)
    except ValueError:
        continue
    method = message.get("method")
    if method == "initialize":
        send(
            {
                "jsonrpc": "2.0",
                "id": message.get("id", 1),
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-calls", "version": "1.0"},
                },
            }
        )
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": message.get("id", 2), "result": {"tools": TOOLS}})
    elif method == "tools/call":
        params = message.get("params") or {}
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        log_call(name, arguments)
        result = call_tool(name, arguments)
        if result is None:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "error": {"code": -32601, "message": "tool exploded"},
                }
            )
        else:
            send({"jsonrpc": "2.0", "id": message["id"], "result": result})
    elif "id" in message:
        send({"jsonrpc": "2.0", "id": message["id"], "result": {}})
