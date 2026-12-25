/** MCP stdio server with annotated tools, used by response payload probe tests. */
import fs from 'node:fs';

const TOOLS = [
	{
		name: 'list_items',
		description: 'List stored items.',
		inputSchema: { type: 'object', properties: { limit: { type: 'integer' } } },
		annotations: { readOnlyHint: true },
	},
	{
		name: 'get_status',
		description: 'Return service status.',
		inputSchema: { type: 'object', properties: {}, required: [] },
		annotations: { readOnlyHint: true, idempotentHint: true },
	},
	{
		name: 'search_docs',
		description: 'Search documentation by query.',
		inputSchema: {
			type: 'object',
			properties: { query: { type: 'string' } },
			required: ['query'],
		},
		annotations: { readOnlyHint: true },
	},
	{
		name: 'clear_cache',
		description: 'Clear the local cache.',
		inputSchema: { type: 'object', properties: {} },
		annotations: { readOnlyHint: false, destructiveHint: true },
	},
	{
		name: 'ping',
		description: 'Ping the service.',
		inputSchema: { type: 'object', properties: {} },
	},
	{
		name: 'fail_tool',
		description: 'Always reports a tool error.',
		inputSchema: { type: 'object', properties: {} },
		annotations: { readOnlyHint: true },
	},
	{
		name: 'rpc_fail',
		description: 'Always answers with a JSON-RPC error.',
		inputSchema: { type: 'object', properties: {} },
	},
	{
		name: 'slow_tool',
		description: 'Answers after a long delay.',
		inputSchema: { type: 'object', properties: {} },
	},
];

const ITEMS = ['alpha', 'beta', 'gamma', 'delta'];

function logCall(name, args) {
	const path = process.env.MCP_CALL_LOG;
	if (path) fs.appendFileSync(path, JSON.stringify({ tool: name, arguments: args }) + '\n');
}

function send(payload) {
	process.stdout.write(JSON.stringify(payload) + '\n');
}

function textResult(text, isError = false) {
	const result = { content: [{ type: 'text', text }] };
	if (isError) result.isError = true;
	return result;
}

function callTool(name, args) {
	if (name === 'list_items') {
		const limit = args.limit ?? ITEMS.length;
		return textResult(JSON.stringify(ITEMS.slice(0, Number(limit))));
	}
	if (name === 'get_status') return textResult('status: ok — всё работает');
	if (name === 'search_docs') return textResult('results for ' + String(args.query ?? ''));
	if (name === 'fail_tool') return textResult('backend unavailable', true);
	if (name === 'slow_tool') return new Promise((resolve) => setTimeout(() => resolve(textResult('slow')), 5000));
	if (name === 'rpc_fail') return null;
	return textResult('called ' + name);
}

let buffer = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
	buffer += chunk;
	let index;
	while ((index = buffer.indexOf('\n')) >= 0) {
		const line = buffer.slice(0, index).trim();
		buffer = buffer.slice(index + 1);
		if (!line) continue;
		let message;
		try {
			message = JSON.parse(line);
		} catch {
			continue;
		}
		handle(message);
	}
});

async function handle(message) {
	const method = message.method;
	if (method === 'initialize') {
		send({
			jsonrpc: '2.0',
			id: message.id ?? 1,
			result: {
				protocolVersion: '2024-11-05',
				capabilities: { tools: {} },
				serverInfo: { name: 'mock-calls', version: '1.0' },
			},
		});
	} else if (method === 'tools/list') {
		send({ jsonrpc: '2.0', id: message.id ?? 2, result: { tools: TOOLS } });
	} else if (method === 'tools/call') {
		const params = message.params || {};
		const name = String(params.name || '');
		const args = params.arguments || {};
		logCall(name, args);
		const result = await callTool(name, args);
		if (result === null) {
			send({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'tool exploded' } });
		} else {
			send({ jsonrpc: '2.0', id: message.id, result });
		}
	} else if (message.id !== undefined) {
		send({ jsonrpc: '2.0', id: message.id, result: {} });
	}
}
