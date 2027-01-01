# Changelog

## Unreleased

- On Windows, Python and Node SARIF reports now use project-relative paths for configuration files inside the project, including paths with a drive letter.
- On Linux and macOS, the Python CLI now writes SARIF paths that start with `//` as relative paths under the root directory, matching the Node CLI.
- In Python and Node, `MCP-SEC-005` now detects duplicate tool names across scripts and keeps names such as `read_猫` and `read_犬` distinct.
- The Python CLI now keeps brackets around IPv6 addresses in reported HTTP endpoints, matching the Node CLI.

## 0.3.1 (2026-12-31)

- Security fix: mcp-doctor no longer prints credentials from malformed server URLs.
- Malformed, unreadable or invalid configuration files now lower the grade, and runs with `--min-grade` fail when such a configuration is found. The Python and Node CLIs behave the same way.

## 0.3.0 (2026-12-26)

- Add `--format text|json|sarif` to the Python and Node CLIs. `--json` keeps working as an alias for `--format json`; an unknown format or `--json` combined with `--format sarif` or `--format text` exits with code 2.
- `--format sarif` writes a SARIF 2.1.0 log for GitHub Code Scanning: the `mcp-doctor` driver lists the security rules with default levels, and each finding becomes a result with `ruleId`, level (`high` → `error`, `medium` → `warning`, `low` → `note`), a message with the server, tool and evidence, and a location pointing at the server's config file.
- SARIF results respect `.mcp-doctor.json` per-rule severity overrides (rules set to `off` are omitted) and never include values from `env`, `headers` or URL query strings.
- Exit codes and `--min-grade` are unchanged across output formats. Python and Node SARIF output is identical.

## 0.2.0 (2026-12-25)

- Add optional response payload measurement: `--probe-calls` calls tools that have no required arguments and are annotated `readOnlyHint: true`, and `--call SPEC` (repeatable; `server:tool`, `server:tool={"key":"val"}`, `tool` or `tool={...}`) calls a specific tool with `tools/call`.
- Report `responseBytes`, `responseTokens`, `latencyMs`, `isError` and `error` for each call, with per-server and overall response totals next to the `tools/list` schema tokens, in both the text and JSON reports (`callProbes`).
- Record tool errors (`isError: true`), JSON-RPC errors, timeouts and unknown servers or tools per call without aborting the audit; invalid `--call` arguments exit with code 2.
- Reports without the new flags are unchanged. Python and Node implementations behave the same.
- Add per-rule security severity overrides via `.mcp-doctor.json`, with validation and matching Python/Node CLI behavior.

## 0.1.1 (2026-12-24)

- Exclude Python bytecode (`__pycache__`, `*.pyc`) from the npm package.

## 0.1.0 (2026-12-24)

First release.

- Auto-discovers Claude Code, Cursor, Codex and VS Code MCP configs (JSON and Codex TOML), deduplicates servers and never prints env values, headers or URL query strings.
- Probes stdio and Streamable HTTP MCP servers with `initialize` + `tools/list`, pagination, session headers and a per-server timeout.
- Estimates the context-token cost of tool definitions per tool and per server.
- Security heuristics for prompt injection, secret access, destructive commands, hidden Unicode and cross-server tool shadowing.
- Transparent A–F score with `--min-grade` CI gate, terminal report and stable `--json` output.
- Node.js and Python implementations with the same checks and report schema, plus CI.
- Parse JSONC (`//` / `/* */` comments and trailing commas) and multi-line Codex TOML arrays/tables.
- Expand `${VAR}` (including `${CLAUDE_PROJECT_DIR}`) and leading `~` in server commands, args, cwd and env values.
- Scope `~/.claude.json` project servers to the current project by default; `--all-projects` audits every project.
- Skip `"disabled": true` servers without reporting them as invalid, and discover Claude Desktop configs.
- Score `MCP-SEC-005` tool-name collisions as low, because clients namespace tools by server.
