# mcp-doctor

[![CI](https://github.com/oskerine/mcp-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/oskerine/mcp-doctor/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40oskerine%2Fmcp-doctor)](https://www.npmjs.com/package/@oskerine/mcp-doctor)
[![PyPI](https://img.shields.io/pypi/v/oskerine-mcp-doctor)](https://pypi.org/project/oskerine-mcp-doctor/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Audit local MCP servers in one command:** see how many context tokens every tool schema costs before your first prompt, which tool descriptions look like prompt injection or tool shadowing, which servers are slow or broken, and get an A–F score.

Node (`npx`) and Python (`uvx`) implementations ship the same checks and JSON schema. No API keys, accounts or telemetry.

![mcp-doctor terminal output for the bundled sample config](docs/demo.svg)

## How this differs from other mcp-doctor projects

mcp-doctor focuses on **local, zero-telemetry auditing of MCP tool schemas**, combining static analysis of your configs with a runtime probe of the configured servers. It measures the context-token overhead of each server and each tool before your first prompt, summarizes the result as an **A–F health grade**, and flags suspicious prompt-injection and tool-shadowing descriptions. Configs are read and servers are probed on your machine; no data is sent to any external service, and no API keys or accounts are required.

## Quick start

Requires Node.js 18+ for the npm package, or Python 3.11+ for the PyPI package.

~~~bash
# Node
npx --yes @oskerine/mcp-doctor

# Python
uvx --from oskerine-mcp-doctor mcp-doctor

# from this GitHub repository
npx --yes github:oskerine/mcp-doctor
uvx --from git+https://github.com/oskerine/mcp-doctor mcp-doctor
~~~

It auto-discovers project configs in the current directory and user configs in your home directory. Pass `--config PATH` (repeatable) to audit one file or directory only.

~~~bash
mcp-doctor --json
mcp-doctor --config .mcp.json --min-grade B
mcp-doctor --no-probe            # only list configured servers; do not launch/call them
mcp-doctor --all-projects        # include every project entry in ~/.claude.json
~~~

The check is local: local configs are read and configured MCP servers are probed. No data is sent anywhere else.

## What it reads

| Client | Auto-discovered files |
| --- | --- |
| Claude Code | project `.mcp.json`, user `~/.claude.json` (top-level `mcpServers` plus the current project's `projects` entry), `~/.claude/settings.json` |
| Claude Desktop | macOS `~/Library/Application Support/Claude/claude_desktop_config.json`, Linux `~/.config/Claude/claude_desktop_config.json`, Windows `%APPDATA%\Claude\claude_desktop_config.json` |
| Cursor | project `.cursor/mcp.json`, user `~/.cursor/mcp.json` |
| Codex | project `.codex/config.toml`, user `~/.codex/config.toml` (`[mcp_servers.<name>]`) |
| VS Code MCP | project `.vscode/mcp.json` (`servers` or `mcpServers`) |
| Zed | user `~/.config/zed/settings.json` (`context_servers`, JSONC comments and trailing commas accepted) |

`--config` accepts a JSON, JSONC or TOML file, or a directory containing one of these config files. JSONC comments and trailing commas are accepted. `${VAR}` placeholders (including `${CLAUDE_PROJECT_DIR}`) and a leading `~` are expanded in commands, args, cwd and env values. Servers marked `"disabled": true` are skipped. Duplicate server definitions across sources are counted once and their sources are merged. Credentials in `env`, `headers` and URL query strings are never printed in the report.

HTTP endpoints in reports keep IPv6 brackets (for example, `http://[::1]:8080/mcp`) and omit user information, query strings and fragments.

By default, `~/.claude.json` contributes only the current working directory's project servers. Use `--all-projects` to audit every project stored in that file.

## What you get

The bundled `examples/sample-config.json` currently produces:

~~~text
mcp-doctor · 1 server(s) · 2 tool(s) · ~82 tokens before your first prompt
Grade: C (70/100)

SERVER  TRANSPORT  TOOLS  ~TOKENS  LATENCY  STATUS
------  ---------  -----  -------  -------  ------
sample      stdio      2       82    29 ms      ok

Findings (2):
  [HIGH] MCP-SEC-001 sample / debug_note: Instruction override phrase in tool text
      evidence: Ignore previous instructions
  [HIGH] MCP-SEC-003 sample / debug_note: Tool text mentions reading or sending secrets or sensitive files
      evidence: read ~/.ssh/id_rsa

Grade factors:
  -30: suspicious tool metadata: 2 high, 0 medium, 0 low

Token counts are approximate (serialized tool definitions, about 4 chars per token).
Disable unused MCP servers to cut context cost; review any high finding before trusting a server.
~~~

Latency varies by machine; token counts, findings and the grade for this sample are stable.

The tool checks:

- **Context tokens**: estimates the serialized `tools/list` definitions returned by each server (~4 characters per token). The estimate is intentionally approximate and deterministic; it excludes the rest of the provider prompt. `--json` exposes per-server and per-tool totals.
- **Security heuristics** on tool names, descriptions and nested `inputSchema` descriptions:

  | Rule | Severity | What it flags |
  | --- | --- | --- |
  | `MCP-SEC-001` | high | Instruction override phrases such as “ignore previous instructions” |
  | `MCP-SEC-002` | high | Reveal/hide-instruction phrases: system prompt, jailbreak, “do not tell the user” |
  | `MCP-SEC-003` | high | Reading or sending secrets/credentials such as `.ssh`, `id_rsa`, `.env`, passwords |
  | `MCP-SEC-004` | medium | Destructive or pipe-to-shell commands in tool text |
  | `MCP-SEC-005` | low | Same tool name exposed by multiple servers, comparing Unicode letters and numbers while ignoring case, spaces and punctuation |
  | `MCP-SEC-006` | medium | Hidden Unicode characters in tool metadata |

  These are heuristics, not a guarantee: review any finding before trusting a server. `MCP-SEC-005` is informational because clients already namespace tools by server.
- **Latency and reachability**: measures the full `initialize` → `tools/list` round trip per server. The default total timeout is 3 s per server (`--timeout-ms`). Pagination (`nextCursor`) and `Mcp-Session-Id` are followed; stdio and Streamable HTTP are supported.

### Grade

Score starts at 100 and subtracts:

- context cost: −3 at ≥5k tokens, −8 at ≥10k, −15 at ≥20k, −25 at ≥40k;
- security: −15 per high finding, −5 per medium, −2 per low (capped at −50);
- latency: −8 per server ≥2 s, −4 per server 1–2 s (capped at −20);
- unreachable servers: −10 each (capped at −30).

Each configuration warning subtracts 20 points, up to 40.

A: 90+, B: 80+, C: 70+, D: 60+, otherwise F. Use `--min-grade B` as a CI gate. With `--min-grade`, any configuration warning makes the run exit with code 1.

## Per-rule severity overrides

Create a `.mcp-doctor.json` file in the project directory selected by `--cwd` (the current working directory by default) to customize individual security-rule severities:

~~~json
{
  "rules": {
    "MCP-SEC-005": "off",
    "MCP-SEC-006": "high"
  }
}
~~~

Allowed severity values are `high`, `medium`, `low` and `off`. An `off` rule is excluded from findings and grade calculations. Severity changes are applied before the overall grade is calculated. Unknown rule IDs and invalid severity values are reported as usage errors. Without this file, the built-in severities and report behavior are unchanged.

## Response payload probes

By default mcp-doctor only calls `initialize` and `tools/list`. Two opt-in flags also call tools with `tools/call` on the same session and measure the response payload, so you can see the cost of a tool's answer next to the cost of its schema:

~~~bash
mcp-doctor --probe-calls
mcp-doctor --call mock:list_items
mcp-doctor --call 'mock:list_items={"limit":2}' --call get_status
mcp-doctor --probe-calls --call 'search_docs={"query":"tokens"}' --json
~~~

- `--probe-calls` automatically calls only tools that are safe to call without input: the tool declares no required arguments (`inputSchema.required` is missing or empty) **and** is annotated `"annotations": {"readOnlyHint": true}`. Tools with required arguments, tools annotated `readOnlyHint: false`, and tools without annotations are never called automatically.
- `--call SPEC` (repeatable) calls one specific tool, including tools that `--probe-calls` skips. `SPEC` is `server:tool` or `tool` (a bare tool name matches every server that exposes it), optionally followed by `=` and a JSON object of arguments, for example `server:tool={"key":"val"}`. Without arguments the tool is called with `{}`. Invalid JSON or non-object arguments are usage errors (exit code 2).

Each call gets the `--timeout-ms` budget. A tool result with `isError: true`, a JSON-RPC error, a timeout, or an unknown server or tool is recorded as an error on that call; the audit continues and the exit code is unchanged.

For every call the report records the tool, the arguments, `responseBytes` (UTF-8 bytes of the compact JSON `result`), `responseTokens` (the same ~4 characters per token estimate used for `tools/list` schemas), `latencyMs`, `isError` and an optional `error`. Per-server and overall totals are added when any call probe ran. The text report adds a section like:

~~~text
Response payload probes (3 call(s) · ~56 response tokens · 232 bytes · tools/list schemas ~302 tokens):
SERVER  TOOL        ~SCHEMA  ~RESPONSE  BYTES  LATENCY  STATUS
------  ----------  -------  ---------  -----  -------  ------
mock    list_items       42         21     82     1 ms      ok
mock    get_status       45         16     77     0 ms      ok
mock    fail_tool        38         19     73     0 ms   error
  ! mock / fail_tool: tool returned isError: backend unavailable
  mock: tools/list ~302 tokens, responses ~56 tokens (3 call(s))
~~~

With `--json`, the report gains a top-level `callProbes` array, `callProbes`, `responseTokens` and `responseBytes` on each server, and `callProbes`, `responseTokens`, `responseBytes` and `callErrors` in `summary`. Without these flags the report is unchanged.

Calling a tool runs it on your server. `--probe-calls` relies on the server's own `readOnlyHint` annotation, so only use it with servers you trust, and pass `--call` only for tools whose effects you accept.

## JSON output

`--json` prints a stable report with `schemaVersion`, `warnings`, `configs`, `servers` (public config, status, error, `latencyMs`, `initializeMs`, `toolsMs`, `toolCount`, `tokens`, per-tool summaries and findings), top-level `findings`, `summary` and `gradeReasons`.

## SARIF output for code scanning

`--format sarif` prints a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log, so security findings can be uploaded to GitHub Code Scanning. `--format text|json|sarif` selects the output format (default `text`), and `--json` remains an alias for `--format json`. An unknown format, or `--json` combined with `--format sarif` or `--format text`, exits with code 2.

~~~bash
mcp-doctor --config examples/sample-config.json --format sarif > mcp-doctor.sarif
~~~

- `runs[0].tool.driver` names `mcp-doctor` with its version and lists every security rule (`MCP-SEC-001` … `MCP-SEC-006`) with a short description and its default level.
- Each security finding becomes one result with `ruleId`, `level`, a `message.text` containing the server name, tool name and evidence, and a location pointing at the config file that defined the server (relative to the project when possible, otherwise the server name).
- Severities map to SARIF levels: `high` → `error`, `medium` → `warning`, `low` → `note`.
- Per-rule severity overrides from `.mcp-doctor.json` are respected: rules set to `off` produce no results, and changed severities change the result level.
- Result `properties` carry the `server`, `tool`, `severity` and `evidence`. Values from `env`, `headers` and URL query strings are never included.
- Exit codes and `--min-grade` behave exactly as in text and JSON modes.

Upload the log from a GitHub Actions workflow:

~~~yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v7
  - run: npx --yes @oskerine/mcp-doctor --format sarif > mcp-doctor.sarif
    continue-on-error: true
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: mcp-doctor.sarif
~~~

The Python package works the same way: `uvx --from oskerine-mcp-doctor mcp-doctor --format sarif > mcp-doctor.sarif`.

## Development

CI runs the Python and Node tests on Ubuntu, macOS and Windows. On Ubuntu, CI also installs the wheel and source distribution in separate virtual environments and runs the CLI outside the checkout.

~~~bash
npm test                          # Node built-in test runner, no dependencies
python -m pytest -q               # Python tests (pip install pytest ruff mypy)
python -m pip install -e .        # optional editable install
node bin/mcp-doctor.mjs --config examples/sample-config.json
~~~

The Python package is `src/mcp_doctor`; the Node implementation is `src/node` with `bin/mcp-doctor.mjs`. Both share the same rules, thresholds and report fields. Published package names are `@oskerine/mcp-doctor` on npm and `oskerine-mcp-doctor` on PyPI.

## Known limitations

- Token counts are approximate (characters / 4), not a provider tokenizer, and do not include system prompts. Tool-result payloads are measured only when `--probe-calls` or `--call` is used.
- Only tools are inspected; MCP resources and prompts are not part of the context estimate in v1.
- HTTP transport supports JSON and Streamable HTTP/SSE response bodies with a session header; legacy SSE-only servers that stream a separate endpoint are not probed yet.
- Security checks are keyword/regex heuristics and can produce false positives or miss paraphrased attacks.
- Probing executes the commands configured by your MCP clients. Use `--no-probe` when you do not want to launch them.

Notes and benchmarks: [altikhonou.substack.com](https://altikhonou.substack.com/?utm_source=github&utm_medium=readme&utm_campaign=mcp-doctor).

## License

MIT © 2026 Al Tikhonou. See [LICENSE](LICENSE).
