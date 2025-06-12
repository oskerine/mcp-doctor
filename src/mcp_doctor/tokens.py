"""Small, dependency-free approximations for MCP context cost."""

from __future__ import annotations

import json
from typing import Any


def estimate_tokens(value: Any) -> int:
    """Approximate the token count of a JSON-like value (about 4 chars per token).

    This is intentionally simple and deterministic: providers use different
    tokenizers, but relative server costs and a rough context budget are clear
    from the serialized tool schemas alone. The value includes only the
    information MCP returns for a tool definition, not hidden provider prompts.
    """
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def tool_tokens(tool: dict[str, Any]) -> int:
    """Estimated tokens for one tool object from ``tools/list``."""
    return estimate_tokens(tool)
