# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability in mcp-doctor. Use GitHub's private vulnerability reporting on this repository (Security → Report a vulnerability) or contact the maintainer through the GitHub profile linked in [README](README.md).

Include the affected version, a minimal reproduction, the impact and any suggested fix. We aim to acknowledge reports within a few days.

## Scope

mcp-doctor reads local MCP client configuration and probes configured servers. It never sends data to any service other than the server URLs in the user's own config.

- A malicious MCP server can return hostile tool descriptions; mcp-doctor only reports them and never follows instructions found in tool metadata.
- Probing executes configured stdio commands. Use `--no-probe` when auditing untrusted configs without launching them.
- The tool does not hide credentials from your own configuration files; it only keeps env values, headers and URL query strings out of its reports.

## Supported versions

Security fixes target the latest release on `main`. There are no long-term support branches yet.
