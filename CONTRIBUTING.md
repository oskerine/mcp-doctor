# Contributing to mcp-doctor

Thanks for helping improve MCP security and context hygiene.

## Development

```bash
npm test
python -m pytest -q
python -m pip install ruff mypy pytest
ruff check .
ruff format --check .
mypy src
```

No runtime dependencies are needed for either implementation. The Python package lives in `src/mcp_doctor`, the Node implementation in `src/node` and `bin/mcp-doctor.mjs`. Keep both implementations aligned on rule IDs, scoring thresholds and JSON fields.

## Adding a config source

1. Add the discovery candidate(s) in `src/mcp_doctor/config.py` and `src/node/config.mjs`.
2. Normalize new fields in `_server_from_entry` / `serverFromEntry`; never put env values, headers or query strings into the public report.
3. Add a temporary-file test in `tests/test_mcp_doctor.py` and `test/mcp-doctor.test.mjs`.

## Adding a security rule

1. Add the pattern and a clear rule ID in both `src/mcp_doctor/security.py` and `src/node/security.mjs`.
2. Document it in the README rule table.
3. Add a positive test and a benign negative case.

## Pull requests

- Keep a PR focused on one rule, config source or bug.
- Include what changed, why, and how it was verified.
- Be honest about AI assistance in the PR description where the repository requests it.
- Never include real API keys, tokens or private config files in tests or screenshots.
