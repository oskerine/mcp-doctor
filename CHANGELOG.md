# Changelog

## Unreleased

## 0.1.0 (2026-12-24)

First release.

- Auto-discovers Claude Code, Cursor, Codex and VS Code MCP configs (JSON and Codex TOML), deduplicates servers and never prints env values, headers or URL query strings.
- Probes stdio and Streamable HTTP MCP servers with `initialize` + `tools/list`, pagination, session headers and a per-server timeout.
- Estimates the context-token cost of tool definitions per tool and per server.
- Security heuristics for prompt injection, secret access, destructive commands, hidden Unicode and cross-server tool shadowing.
- Transparent A–F score with `--min-grade` CI gate, terminal report and stable `--json` output.
- Node.js and Python implementations with the same checks and report schema, plus CI.
