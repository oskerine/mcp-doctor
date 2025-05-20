"""Discover and normalize MCP server configurations for Claude Code, Codex and Cursor."""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit


@dataclass
class ServerConfig:
    """One MCP server entry from a local assistant configuration file."""

    name: str
    source: str
    scope: str
    transport: str
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)

    def identity(self) -> tuple[Any, ...]:
        return (self.name, self.transport, self.command, self.args, self.url)

    def public(self) -> dict[str, Any]:
        """A report-safe view with credentials, env values and query strings removed."""
        data: dict[str, Any] = {
            "name": self.name,
            "source": self.source,
            "scope": self.scope,
            "transport": self.transport,
        }
        if self.command:
            data["command"] = self.command
        if self.url:
            data["endpoint"] = _public_url(self.url)
        return data


def _public_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, "", ""))
    except ValueError:
        return "<invalid url>"


def _server_from_entry(name: str, raw: Any, source: str, scope: str) -> ServerConfig | None:
    if not isinstance(raw, dict):
        return None
    if raw.get("disabled") is True or raw.get("enabled") is False:
        return None
    command = raw.get("command")
    url = raw.get("url") or raw.get("serverUrl")
    if not isinstance(url, str) or not url.strip():
        url = None
    if isinstance(command, str) and command.strip():
        args_value = raw.get("args")
        if isinstance(args_value, list):
            args = tuple(str(a) for a in args_value)
        elif isinstance(args_value, str):
            args = (args_value,)
        else:
            args = ()
        env_value = raw.get("env")
        env = {str(k): str(v) for k, v in env_value.items()} if isinstance(env_value, dict) else {}
        cwd = raw.get("cwd") if isinstance(raw.get("cwd"), str) else None
        return ServerConfig(
            name=name,
            source=source,
            scope=scope,
            transport="stdio",
            command=command.strip(),
            args=args,
            env=env,
            cwd=cwd,
        )
    if url is not None:
        headers_value = raw.get("headers")
        headers = (
            {str(k): str(v) for k, v in headers_value.items()}
            if isinstance(headers_value, dict)
            else {}
        )
        return ServerConfig(
            name=name,
            source=source,
            scope=scope,
            transport="http",
            url=url.strip(),
            headers=headers,
        )
    return None


def _read_json(path: Path, scope: str) -> tuple[list[ServerConfig], list[str]]:
    servers: list[ServerConfig] = []
    warnings: list[str] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [], [f"{path}: {exc}"]
    if not isinstance(data, dict):
        return [], [f"{path}: expected a JSON object"]
    source = str(path)
    block = data.get("mcpServers") or data.get("servers") or {}
    if isinstance(block, dict):
        for name, raw in block.items():
            server = _server_from_entry(str(name), raw, source, scope)
            if server is None:
                warnings.append(f"{path}: invalid server entry {name!r}")
            else:
                servers.append(server)
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project_path, project in projects.items():
            if not isinstance(project, dict):
                continue
            project_block = project.get("mcpServers")
            if not isinstance(project_block, dict):
                continue
            for name, raw in project_block.items():
                server = _server_from_entry(str(name), raw, source, f"project:{project_path}")
                if server is None:
                    warnings.append(f"{path}: invalid server entry {name!r}")
                else:
                    servers.append(server)
    return servers, warnings


def _read_toml(path: Path, scope: str) -> tuple[list[ServerConfig], list[str]]:
    servers: list[ServerConfig] = []
    warnings: list[str] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [], [f"{path}: {exc}"]
    block = data.get("mcp_servers") or data.get("mcpServers") or {}
    if not isinstance(block, dict):
        return [], [f"{path}: expected [mcp_servers.<name>] tables"]
    for name, raw in block.items():
        server = _server_from_entry(str(name), raw, str(path), scope)
        if server is None:
            warnings.append(f"{path}: invalid server entry {name!r}")
        else:
            servers.append(server)
    return servers, warnings


def read_config_file(path: Path, scope: str = "project") -> tuple[list[ServerConfig], list[str]]:
    """Read one JSON or TOML MCP config file."""
    if path.suffix.lower() == ".toml":
        return _read_toml(path, scope)
    return _read_json(path, scope)


def _auto_candidates(cwd: Path, home: Path) -> list[tuple[Path, str]]:
    candidates: list[tuple[Path, str]] = [
        (cwd / ".mcp.json", "project"),
        (cwd / ".cursor" / "mcp.json", "project"),
        (cwd / ".vscode" / "mcp.json", "project"),
        (cwd / ".codex" / "config.toml", "project"),
        (home / ".claude.json", "user"),
        (home / ".claude" / "settings.json", "user"),
        (home / ".cursor" / "mcp.json", "user"),
        (home / ".codex" / "config.toml", "user"),
    ]
    return candidates


def _dedupe(
    servers: list[ServerConfig],
) -> tuple[list[ServerConfig], list[str]]:
    unique: dict[tuple[Any, ...], ServerConfig] = {}
    warnings: list[str] = []
    for server in servers:
        key = server.identity()
        existing = unique.get(key)
        if existing is None:
            unique[key] = server
            continue
        if server.source not in existing.source:
            # Keep a readable list of source files on the first occurrence.
            existing.source = f"{existing.source}, {server.source}"
        if server.scope not in existing.scope:
            existing.scope = f"{existing.scope}, {server.scope}"
    return sorted(unique.values(), key=lambda s: (s.name.lower(), s.source)), warnings


def load_servers(
    *,
    explicit: list[str] | None = None,
    cwd: Path | None = None,
    home: Path | None = None,
) -> tuple[list[ServerConfig], list[str], list[str]]:
    """Return (servers, warnings, files_read).

    With no explicit paths, project configs in ``cwd`` and user configs in
    ``home`` are discovered. An explicit path may be a file or a directory.
    """
    cwd = (cwd or Path.cwd()).resolve()
    home = (home or Path.home()).resolve()
    files: list[tuple[Path, str]] = []
    if explicit:
        for raw_path in explicit:
            path = Path(raw_path).expanduser()
            if path.is_dir():
                for name, scope in (
                    (".mcp.json", "project"),
                    (".cursor/mcp.json", "project"),
                    (".vscode/mcp.json", "project"),
                    (".codex/config.toml", "project"),
                ):
                    candidate = path / name
                    if candidate.is_file():
                        files.append((candidate, scope))
            else:
                files.append((path, "explicit"))
    else:
        for path, scope in _auto_candidates(cwd, home):
            if path.is_file():
                files.append((path, scope))
    servers: list[ServerConfig] = []
    warnings: list[str] = []
    files_read: list[str] = []
    seen_files: set[str] = set()
    for path, scope in files:
        resolved = str(path.resolve())
        if resolved in seen_files:
            continue
        seen_files.add(resolved)
        if not path.exists():
            warnings.append(f"config not found: {path}")
            continue
        files_read.append(resolved)
        found, problems = read_config_file(path, scope)
        servers.extend(found)
        warnings.extend(problems)
    deduped, _ = _dedupe(servers)
    return deduped, warnings, files_read
