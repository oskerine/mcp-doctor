"""Discover and normalize MCP configs for Claude Code, Claude Desktop, Codex, Cursor, VS Code and Zed."""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .redact import is_standard_http_url, redact_url

_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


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
    if not is_standard_http_url(url):
        return redact_url(url)
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, "", ""))
    except ValueError:
        return redact_url(url)


def strip_jsonc(text: str) -> str:
    """Remove JSONC comments and trailing commas without touching string contents."""
    without_comments = _strip_jsonc_comments(text)
    return _strip_trailing_commas(without_comments)


def _strip_jsonc_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    escape = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and text[i] not in "\r\n":
                    i += 1
                continue
            if nxt == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i = min(n, i + 2)
                out.append(" ")
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_trailing_commas(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    escape = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_jsonc(text: str) -> Any:
    """Parse JSON with optional comments and trailing commas."""
    return json.loads(strip_jsonc(text))


def expand_config_value(
    value: str,
    *,
    cwd: Path,
    home: Path,
    env: dict[str, str] | None = None,
) -> str:
    """Expand ``${VAR}`` placeholders and a leading ``~`` in a config string."""
    mapping = env if env is not None else dict(os.environ)

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in mapping:
            return mapping[name]
        if name == "CLAUDE_PROJECT_DIR":
            return str(cwd)
        return match.group(0)

    expanded = _VAR_RE.sub(replace, value)
    if expanded == "~":
        return str(home)
    if expanded.startswith("~/") or expanded.startswith("~\\"):
        return str(home / expanded[2:])
    return expanded


def _expand_server(server: ServerConfig, *, cwd: Path, home: Path) -> ServerConfig:
    env = dict(os.environ)
    if server.command:
        server.command = expand_config_value(server.command, cwd=cwd, home=home, env=env)
    server.args = tuple(
        expand_config_value(arg, cwd=cwd, home=home, env=env) for arg in server.args
    )
    server.env = {
        key: expand_config_value(value, cwd=cwd, home=home, env=env)
        for key, value in server.env.items()
    }
    if server.cwd:
        server.cwd = expand_config_value(server.cwd, cwd=cwd, home=home, env=env)
    return server


def _is_disabled(raw: Any) -> bool:
    return isinstance(raw, dict) and (raw.get("disabled") is True or raw.get("enabled") is False)


def _server_from_entry(name: str, raw: Any, source: str, scope: str) -> ServerConfig | None:
    if not isinstance(raw, dict):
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


def _normalize_project_path(raw: str, cwd: Path) -> Path:
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = cwd / path
    try:
        return path.resolve()
    except OSError:
        return path


def _project_matches_cwd(project_key: str, cwd: Path) -> bool:
    project = _normalize_project_path(project_key, cwd)
    try:
        cwd_resolved = cwd.resolve()
    except OSError:
        cwd_resolved = cwd
    if project == cwd_resolved:
        return True
    try:
        cwd_resolved.relative_to(project)
    except ValueError:
        return False
    return True


def _select_projects(
    projects: dict[str, Any], cwd: Path, all_projects: bool
) -> list[tuple[str, Any]]:
    items = [(str(key), value) for key, value in projects.items()]
    if all_projects:
        return items
    matches: list[tuple[str, Any, int]] = []
    for key, value in items:
        if _project_matches_cwd(key, cwd):
            matches.append((key, value, len(_normalize_project_path(key, cwd).parts)))
    if not matches:
        return []
    best = max(depth for _, _, depth in matches)
    return [(key, value) for key, value, depth in matches if depth == best]


def _collect_block(
    block: Any,
    *,
    source: str,
    scope: str,
    path: Path,
    cwd: Path,
    home: Path,
    servers: list[ServerConfig],
    warnings: list[str],
) -> None:
    if not isinstance(block, dict):
        warnings.append(f"{path}: invalid configuration: servers must be an object")
        return
    for name, raw in block.items():
        if _is_disabled(raw):
            continue
        server = _server_from_entry(str(name), raw, source, scope)
        if server is None:
            warnings.append(f"{path}: invalid server entry {name!r}")
        else:
            servers.append(_expand_server(server, cwd=cwd, home=home))


def _read_json(
    path: Path,
    scope: str,
    *,
    cwd: Path,
    home: Path,
    all_projects: bool,
) -> tuple[list[ServerConfig], list[str]]:
    servers: list[ServerConfig] = []
    warnings: list[str] = []
    try:
        data = parse_jsonc(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [], [f"{path}: {exc}"]
    if not isinstance(data, dict):
        return [], [f"{path}: expected a JSON object"]
    source = str(path)
    selected: dict[str, Any] = {}
    for key in ("mcpServers", "servers", "context_servers"):
        if key in data and not isinstance(data[key], dict):
            warnings.append(f"{path}: invalid configuration: '{key}' must be an object")
    for key in ("mcpServers", "servers", "context_servers"):
        candidate = data.get(key)
        if isinstance(candidate, dict) and candidate:
            selected = candidate
            break
    block = selected
    _collect_block(
        block,
        source=source,
        scope=scope,
        path=path,
        cwd=cwd,
        home=home,
        servers=servers,
        warnings=warnings,
    )
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project_path, project in _select_projects(projects, cwd, all_projects):
            if not isinstance(project, dict):
                continue
            if "mcpServers" not in project:
                continue
            project_block = project.get("mcpServers")
            _collect_block(
                project_block,
                source=source,
                scope=f"project:{project_path}",
                path=path,
                cwd=cwd,
                home=home,
                servers=servers,
                warnings=warnings,
            )
    return servers, warnings


def _read_toml(
    path: Path,
    scope: str,
    *,
    cwd: Path,
    home: Path,
) -> tuple[list[ServerConfig], list[str]]:
    servers: list[ServerConfig] = []
    warnings: list[str] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        return [], [f"{path}: not valid UTF-8"]
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [], [f"{path}: {exc}"]
    block = data.get("mcp_servers") or data.get("mcpServers") or {}
    if not isinstance(block, dict):
        return [], [f"{path}: expected [mcp_servers.<name>] tables"]
    _collect_block(
        block,
        source=str(path),
        scope=scope,
        path=path,
        cwd=cwd,
        home=home,
        servers=servers,
        warnings=warnings,
    )
    return servers, warnings


def read_config_file(
    path: Path,
    scope: str = "project",
    *,
    cwd: Path | None = None,
    home: Path | None = None,
    all_projects: bool = False,
) -> tuple[list[ServerConfig], list[str]]:
    """Read one JSON, JSONC or TOML MCP config file."""
    cwd = (cwd or Path.cwd()).resolve()
    home = (home or Path.home()).resolve()
    if path.suffix.lower() == ".toml":
        return _read_toml(path, scope, cwd=cwd, home=home)
    return _read_json(path, scope, cwd=cwd, home=home, all_projects=all_projects)


def claude_desktop_config_path(home: Path) -> Path:
    """Standard Claude Desktop config location for the current OS, rooted at ``home``."""
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    if sys.platform == "win32":
        return home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json"
    return home / ".config" / "Claude" / "claude_desktop_config.json"


def zed_settings_path(home: Path) -> Path:
    """Standard Zed settings location, where MCP servers live under ``context_servers``."""
    if sys.platform == "darwin" or sys.platform.startswith("linux"):
        return home / ".config" / "zed" / "settings.json"
    return home / "AppData" / "Roaming" / "Zed" / "settings.json"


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
        (claude_desktop_config_path(home), "user"),
        (zed_settings_path(home), "user"),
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
    all_projects: bool = False,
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
        found, problems = read_config_file(
            path, scope, cwd=cwd, home=home, all_projects=all_projects
        )
        servers.extend(found)
        warnings.extend(problems)
    deduped, _ = _dedupe(servers)
    return deduped, warnings, files_read
