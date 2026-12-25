"""Probe MCP servers over stdio (JSON-RPC per line) or Streamable HTTP."""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .calls import PlannedCall, call_request, should_invoke
from .config import ServerConfig

PROTOCOL_VERSION = "2024-11-05"
CLIENT_INFO = {"name": "mcp-doctor", "version": "0.2.0"}


class ProbeError(Exception):
    """A server could not complete the MCP initialize + tools/list handshake."""


@dataclass
class ProbeResult:
    status: str
    error: str | None = None
    tools: list[dict[str, Any]] = field(default_factory=list)
    initialize_ms: float | None = None
    tools_ms: float | None = None
    latency_ms: float | None = None
    call_outcomes: list[dict[str, Any] | None] = field(default_factory=list)


CallPlanner = Callable[[list[dict[str, Any]]], list[PlannedCall]]


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000.0, 1)


def _initialize_request() -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        },
    }


def _jsonrpc_error(error: Any) -> str:
    if isinstance(error, dict):
        message = error.get("message")
        if message:
            return f"JSON-RPC error: {message}"
    return f"JSON-RPC error: {error}"


def _probe_stdio(
    cfg: ServerConfig, timeout_ms: int, planner: CallPlanner | None = None
) -> ProbeResult:
    timeout_s = max(0.1, timeout_ms / 1000.0)
    start = time.perf_counter()
    command = cfg.command or ""
    if not command:
        return ProbeResult("error", "missing command")
    try:
        proc = subprocess.Popen(
            [command, *cfg.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cfg.cwd or None,
            env={**os.environ, **cfg.env},
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
    except (OSError, ValueError) as exc:
        return ProbeResult("error", str(exc), latency_ms=_ms(start))

    lines: queue.Queue[str | None] = queue.Queue()
    stderr_tail: deque[str] = deque(maxlen=6)

    def read_stdout() -> None:
        try:
            if proc.stdout is not None:
                for line in proc.stdout:
                    lines.put(line)
        finally:
            lines.put(None)

    def read_stderr() -> None:
        try:
            if proc.stderr is not None:
                for line in proc.stderr:
                    stderr_tail.append(line.rstrip())
        except (OSError, ValueError):
            pass

    threading.Thread(target=read_stdout, daemon=True).start()
    threading.Thread(target=read_stderr, daemon=True).start()
    deadline = time.monotonic() + timeout_s

    def send(payload: dict[str, Any]) -> None:
        if proc.stdin is None:
            raise ProbeError("server stdin is closed")
        try:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()
        except (OSError, ValueError) as exc:
            raise ProbeError(f"could not write to server stdin: {exc}") from exc

    def wait_for(
        request_id: int, until: float | None = None, allow_rpc_error: bool = False
    ) -> tuple[Any, str | None]:
        limit = deadline if until is None else until
        while True:
            remaining = limit - time.monotonic()
            if remaining <= 0:
                raise ProbeError(f"timed out after {timeout_ms} ms")
            try:
                line = lines.get(timeout=remaining)
            except queue.Empty:
                raise ProbeError(f"timed out after {timeout_ms} ms") from None
            if line is None:
                detail = " — ".join(stderr_tail)[-500:]
                raise ProbeError("server closed stdout" + (f": {detail}" if detail else ""))
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if not isinstance(message, dict) or message.get("id") != request_id:
                continue
            if "error" in message:
                if allow_rpc_error:
                    return None, _jsonrpc_error(message["error"])
                raise ProbeError(_jsonrpc_error(message["error"]))
            result = message.get("result")
            if allow_rpc_error:
                return result, None
            return (result if isinstance(result, dict) else {}), None

    try:
        init_start = time.perf_counter()
        send(_initialize_request())
        wait_for(1)
        init_ms = _ms(init_start)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools: list[dict[str, Any]] = []
        cursor: Any = None
        page = 0
        while page < 20:
            params = {"cursor": cursor} if cursor else {}
            send({"jsonrpc": "2.0", "id": 2 + page, "method": "tools/list", "params": params})
            result, _ = wait_for(2 + page)
            page_tools = result.get("tools")
            if not isinstance(page_tools, list):
                raise ProbeError("tools/list returned no tools array")
            tools.extend(item for item in page_tools if isinstance(item, dict))
            page += 1
            cursor = result.get("nextCursor")
            if not cursor:
                break
        total_ms = _ms(start)
        outcomes: list[dict[str, Any] | None] = []
        if planner is not None:
            outcomes = _run_stdio_calls(planner(tools), send, wait_for, timeout_s)
        return ProbeResult(
            "ok",
            tools=tools,
            initialize_ms=init_ms,
            tools_ms=round(max(0.0, total_ms - init_ms), 1),
            latency_ms=total_ms,
            call_outcomes=outcomes,
        )
    except ProbeError as exc:
        return ProbeResult("error", str(exc), latency_ms=_ms(start))
    finally:
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=1)
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass


def _call_outcome(
    planned: PlannedCall, invoke: Callable[[], tuple[Any, str | None]]
) -> dict[str, Any] | None:
    if not should_invoke(planned):
        return None
    started = time.perf_counter()
    try:
        result, error = invoke()
    except ProbeError as exc:
        return {"result": None, "error": str(exc), "latencyMs": _ms(started)}
    return {"result": result, "error": error, "latencyMs": _ms(started)}


def _run_stdio_calls(
    plan: list[PlannedCall],
    send: Callable[[dict[str, Any]], None],
    wait_for: Callable[..., tuple[Any, str | None]],
    timeout_s: float,
) -> list[dict[str, Any] | None]:
    outcomes: list[dict[str, Any] | None] = []
    for index, planned in enumerate(plan):
        request_id = 1000 + index

        def invoke(
            planned: PlannedCall = planned, request_id: int = request_id
        ) -> tuple[Any, str | None]:
            send(call_request(request_id, planned))
            return wait_for(request_id, time.monotonic() + timeout_s, True)

        outcomes.append(_call_outcome(planned, invoke))
    return outcomes


def _json_or_sse(text: str, request_id: int) -> dict[str, Any] | None:
    raw = text.strip()
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict) and parsed.get("id") == request_id:
        return parsed
    events: list[str] = []
    current: list[str] = []
    for line in raw.splitlines():
        if not line.strip():
            if current:
                events.append("\n".join(current))
                current = []
            continue
        if line.startswith("data:"):
            current.append(line[5:].lstrip())
    if current:
        events.append("\n".join(current))
    for event in events:
        try:
            item = json.loads(event)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("id") == request_id:
            return item
    return None


def _probe_http(
    cfg: ServerConfig, timeout_ms: int, planner: CallPlanner | None = None
) -> ProbeResult:
    timeout_s = max(0.1, timeout_ms / 1000.0)
    start = time.perf_counter()
    if not cfg.url:
        return ProbeResult("error", "missing URL")
    session_id: str | None = None
    protocol = PROTOCOL_VERSION
    base_headers = {
        **{k: v for k, v in cfg.headers.items()},
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    def post(
        payload: dict[str, Any],
        expected_id: int | None,
        call_timeout_s: float | None = None,
        allow_rpc_error: bool = False,
    ) -> Any:
        nonlocal session_id
        remaining = (
            timeout_s - (time.perf_counter() - start) if call_timeout_s is None else call_timeout_s
        )
        if remaining <= 0:
            raise ProbeError(f"timed out after {timeout_ms} ms")
        headers = dict(base_headers)
        headers["MCP-Protocol-Version"] = protocol
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        request = urllib.request.Request(
            cfg.url or "",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=remaining) as response:
                raw = response.read().decode("utf-8", errors="replace")
                returned_session = response.headers.get("Mcp-Session-Id")
                if returned_session:
                    session_id = returned_session
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:200]
            raise ProbeError(f"HTTP {exc.code}" + (f": {detail}" if detail else "")) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProbeError(str(exc)) from exc
        if expected_id is None:
            return {}
        message = _json_or_sse(raw, expected_id)
        if message is None:
            raise ProbeError("invalid or missing JSON-RPC response")
        if "error" in message:
            if allow_rpc_error:
                return None, _jsonrpc_error(message["error"])
            raise ProbeError(_jsonrpc_error(message["error"]))
        result = message.get("result")
        if allow_rpc_error:
            return result, None
        return result if isinstance(result, dict) else {}

    try:
        init_start = time.perf_counter()
        init_result = post(_initialize_request(), 1)
        init_ms = _ms(init_start)
        if isinstance(init_result.get("protocolVersion"), str):
            protocol = str(init_result["protocolVersion"])
        with contextlib.suppress(ProbeError):
            post(
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                None,
            )
        tools: list[dict[str, Any]] = []
        cursor: Any = None
        page = 0
        while page < 20:
            params = {"cursor": cursor} if cursor else {}
            result = post(
                {"jsonrpc": "2.0", "id": 2 + page, "method": "tools/list", "params": params},
                2 + page,
            )
            page_tools = result.get("tools")
            if not isinstance(page_tools, list):
                raise ProbeError("tools/list returned no tools array")
            tools.extend(item for item in page_tools if isinstance(item, dict))
            page += 1
            cursor = result.get("nextCursor")
            if not cursor:
                break
        total_ms = _ms(start)
        outcomes: list[dict[str, Any] | None] = []
        if planner is not None:
            for index, planned in enumerate(planner(tools)):
                request_id = 1000 + index

                def invoke(
                    planned: PlannedCall = planned, request_id: int = request_id
                ) -> tuple[Any, str | None]:
                    response = post(
                        call_request(request_id, planned),
                        request_id,
                        call_timeout_s=timeout_s,
                        allow_rpc_error=True,
                    )
                    return response if isinstance(response, tuple) else (response, None)

                outcomes.append(_call_outcome(planned, invoke))
        return ProbeResult(
            "ok",
            tools=tools,
            initialize_ms=init_ms,
            tools_ms=round(max(0.0, total_ms - init_ms), 1),
            latency_ms=total_ms,
            call_outcomes=outcomes,
        )
    except ProbeError as exc:
        return ProbeResult("error", str(exc), latency_ms=_ms(start))


def probe_server(
    cfg: ServerConfig, timeout_ms: int = 3000, planner: CallPlanner | None = None
) -> ProbeResult:
    """Run MCP initialize + tools/list against one configured server.

    When `planner` is given, the planned tools/call requests run on the same session.
    """
    if cfg.transport == "stdio":
        return _probe_stdio(cfg, timeout_ms, planner)
    if cfg.transport == "http":
        return _probe_http(cfg, timeout_ms, planner)
    return ProbeResult("error", f"unsupported transport: {cfg.transport}")
