/** Optional per-call response payload measurement (tools/call probes). */
import { estimateTokens } from './tokens.mjs';

export class CallSpecError extends Error {}

/** Parse `server:tool`, `server:tool={...}`, `tool` or `tool={...}`. */
export function parseCallSpec(spec) {
	const raw = String(spec).trim();
	const example = 'server:tool or tool={"key":"val"}';
	if (!raw) throw new CallSpecError(`--call requires a value such as ${example}`);
	const eq = raw.indexOf('=');
	const target = (eq >= 0 ? raw.slice(0, eq) : raw).trim();
	let args = {};
	if (eq >= 0) {
		let parsed;
		try {
			parsed = JSON.parse(raw.slice(eq + 1));
		} catch (error) {
			throw new CallSpecError(`invalid JSON arguments in --call ${pyRepr(spec)}: ${error.message}`);
		}
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
			throw new CallSpecError(`--call arguments must be a JSON object in ${pyRepr(spec)}`);
		}
		args = parsed;
	}
	let server = null;
	let tool = target;
	const colon = target.indexOf(':');
	if (colon >= 0) {
		server = target.slice(0, colon).trim();
		tool = target.slice(colon + 1).trim();
		if (!server) throw new CallSpecError(`missing server name before ':' in --call ${pyRepr(spec)}`);
	}
	if (!tool) throw new CallSpecError(`missing tool name in --call ${pyRepr(spec)}`);
	return { server, tool, arguments: args, label: server ? `${server}:${tool}` : tool };
}

function pyRepr(value) {
	return "'" + String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'";
}

/** True only for tools with no required arguments and readOnlyHint === true. */
export function isSafeAutoCall(tool) {
	const annotations = tool.annotations;
	if (!annotations || typeof annotations !== 'object' || Array.isArray(annotations) || annotations.readOnlyHint !== true) {
		return false;
	}
	const schema = tool.inputSchema;
	if (schema && typeof schema === 'object' && !Array.isArray(schema)) {
		const required = schema.required;
		if (required !== undefined && required !== null && (!Array.isArray(required) || required.length > 0)) {
			return false;
		}
	}
	return true;
}

function stableStringify(value) {
	if (Array.isArray(value)) return '[' + value.map(stableStringify).join(',') + ']';
	if (value && typeof value === 'object') {
		return (
			'{' +
			Object.keys(value)
				.sort()
				.map((key) => JSON.stringify(key) + ':' + stableStringify(value[key]))
				.join(',') +
			'}'
		);
	}
	return JSON.stringify(value);
}

function key(tool, args) {
	return tool + '\u0000' + stableStringify(args);
}

/** Automatic safe read-only calls first, then explicit --call requests (deduplicated). */
export function planServerCalls(tools, probeCalls, explicit) {
	const plan = [];
	const seen = new Set();
	if (probeCalls) {
		for (const tool of tools) {
			const name = String(tool.name || '');
			if (name && isSafeAutoCall(tool) && !seen.has(key(name, {}))) {
				seen.add(key(name, {}));
				plan.push({ tool: name, arguments: {}, source: 'probe-calls', missing: false, specIndexes: [] });
			}
		}
	}
	for (const item of explicit) {
		const marker = key(item.tool, item.arguments);
		if (seen.has(marker) && !item.missing && item.source === 'call') {
			const existing = plan.find((entry) => key(entry.tool, entry.arguments) === marker);
			if (existing) existing.specIndexes.push(...item.specIndexes);
			continue;
		}
		seen.add(marker);
		plan.push(item);
	}
	return plan;
}

export function serializePayload(value) {
	return JSON.stringify(value);
}

export function errorEntry(server, tool, args, error) {
	return {
		server,
		tool,
		arguments: args,
		source: 'call',
		responseBytes: 0,
		responseTokens: 0,
		latencyMs: null,
		isError: true,
		error,
	};
}

function errorText(result) {
	if (Array.isArray(result.content)) {
		const texts = result.content
			.filter((item) => item && typeof item === 'object' && typeof item.text === 'string')
			.map((item) => item.text);
		if (texts.length) return 'tool returned isError: ' + texts.join(' ').slice(0, 300);
	}
	return 'tool returned isError: true';
}

/** Build one call probe record. `outcome` is null when the tool was not called. */
export function measureCall(server, planned, outcome) {
	if (planned.missing) return errorEntry(server, planned.tool, planned.arguments, `tool not found: ${planned.tool}`);
	if (planned.source === 'call-unavailable' || outcome === null || outcome === undefined) {
		return errorEntry(server, planned.tool, planned.arguments, 'server was not probed successfully');
	}
	const entry = {
		server,
		tool: planned.tool,
		arguments: planned.arguments,
		source: planned.source,
		responseBytes: 0,
		responseTokens: 0,
		latencyMs: outcome.latencyMs ?? null,
		isError: false,
		error: null,
	};
	if (outcome.error) {
		entry.isError = true;
		entry.error = String(outcome.error);
		return entry;
	}
	const result = outcome.result === null || outcome.result === undefined ? {} : outcome.result;
	entry.responseBytes = Buffer.byteLength(serializePayload(result), 'utf8');
	entry.responseTokens = estimateTokens(result);
	if (result && typeof result === 'object' && !Array.isArray(result) && result.isError === true) {
		entry.isError = true;
		entry.error = errorText(result);
	}
	return entry;
}

export function callRequest(id, planned) {
	return {
		jsonrpc: '2.0',
		id,
		method: 'tools/call',
		params: { name: planned.tool, arguments: planned.arguments },
	};
}

export function shouldInvoke(planned) {
	return !planned.missing && planned.source !== 'call-unavailable';
}
