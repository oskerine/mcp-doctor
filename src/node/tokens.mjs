/** Approximate context-token cost of serialized MCP tool definitions. */

export function estimateTokens(value) {
	const text = JSON.stringify(value);
	if (!text) return 0;
	return Math.max(1, Math.ceil(text.length / 4));
}

export function toolTokens(tool) {
	return estimateTokens(tool);
}
