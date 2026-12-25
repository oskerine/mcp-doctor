/** MCP probes over stdio (newline-delimited JSON-RPC) and Streamable HTTP. */
import { spawn } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { callRequest, shouldInvoke } from './calls.mjs';

export const PROTOCOL_VERSION = '2024-11-05';
const CLIENT_INFO = { name: 'mcp-doctor', version: '0.2.0' };

export class ProbeError extends Error {}

function roundedMs(start) {
	return Math.round((performance.now() - start) * 10) / 10;
}

function initRequest() {
	return {
		jsonrpc: '2.0',
		id: 1,
		method: 'initialize',
		params: {
			protocolVersion: PROTOCOL_VERSION,
			capabilities: {},
			clientInfo: CLIENT_INFO,
		},
	};
}

function rpcError(error) {
	return 'JSON-RPC error: ' + (error && typeof error === 'object' && error.message ? error.message : String(error));
}

async function probeStdio(cfg, timeoutMs, planner) {
	const start = performance.now();
	const deadline = Date.now() + timeoutMs;
	let child;
	try {
		child = spawn(cfg.command || '', cfg.args || [], {
			cwd: cfg.cwd || undefined,
			env: { ...process.env, ...(cfg.env || {}) },
			stdio: ['pipe', 'pipe', 'pipe'],
		});
	} catch (error) {
		return { status: 'error', error: String(error.message || error), tools: [], initializeMs: null, toolsMs: null, latencyMs: roundedMs(start) };
	}
	const pending = new Map();
	let stderr = '';
	let buffer = '';
	let closed = false;
	let spawnError = null;
	const rejectAll = (error) => {
		for (const waiter of pending.values()) {
			clearTimeout(waiter.timer);
			waiter.reject(error);
		}
		pending.clear();
	};
	child.on('error', (error) => {
		spawnError = error;
		rejectAll(new ProbeError(String(error.message || error)));
	});
	if (child.stderr) {
		child.stderr.setEncoding('utf8');
		child.stderr.on('data', (chunk) => {
			stderr = (stderr + chunk).slice(-800);
		});
	}
	if (child.stdout) {
		child.stdout.setEncoding('utf8');
		child.stdout.on('data', (chunk) => {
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
				if (!message || message.id === undefined || !pending.has(message.id)) continue;
				const waiter = pending.get(message.id);
				pending.delete(message.id);
				clearTimeout(waiter.timer);
				if (message.error !== undefined) {
					if (waiter.allowRpcError) waiter.resolve({ result: null, error: rpcError(message.error) });
					else waiter.reject(new ProbeError(rpcError(message.error)));
				} else if (waiter.allowRpcError) {
					waiter.resolve({ result: message.result === undefined ? null : message.result, error: null });
				} else waiter.resolve(message.result && typeof message.result === 'object' ? message.result : {});
			}
		});
	}
	child.on('close', () => {
		closed = true;
		const tail = stderr.trim().split(/\r?\n/).slice(-1)[0];
		rejectAll(new ProbeError('server closed stdout' + (tail ? `: ${tail}` : '')));
	});

	function waitFor(id, callTimeoutMs = null, allowRpcError = false) {
		return new Promise((resolve, reject) => {
			if (spawnError) {
				reject(new ProbeError(String(spawnError.message || spawnError)));
				return;
			}
			if (closed) {
				reject(new ProbeError('server closed stdout'));
				return;
			}
			const remaining = callTimeoutMs === null ? deadline - Date.now() : callTimeoutMs;
			if (remaining <= 0) {
				reject(new ProbeError(`timed out after ${timeoutMs} ms`));
				return;
			}
			const timer = setTimeout(() => {
				pending.delete(id);
				reject(new ProbeError(`timed out after ${timeoutMs} ms`));
			}, remaining);
			pending.set(id, { resolve, reject, timer, allowRpcError });
		});
	}

	function send(payload) {
		if (!child.stdin) throw new ProbeError('server stdin is closed');
		try {
			child.stdin.write(JSON.stringify(payload) + '\n');
		} catch (error) {
			throw new ProbeError(`could not write to server stdin: ${error.message || error}`);
		}
	}

	try {
		const initStart = performance.now();
		send(initRequest());
		await waitFor(1);
		const initMs = roundedMs(initStart);
		send({ jsonrpc: '2.0', method: 'notifications/initialized' });
		const tools = [];
		let cursor = null;
		for (let page = 0; page < 20; page++) {
			send({ jsonrpc: '2.0', id: 2 + page, method: 'tools/list', params: cursor ? { cursor } : {} });
			const result = await waitFor(2 + page);
			if (!Array.isArray(result.tools)) throw new ProbeError('tools/list returned no tools array');
			tools.push(...result.tools.filter((tool) => tool && typeof tool === 'object'));
			cursor = result.nextCursor;
			if (!cursor) break;
		}
		const latencyMs = roundedMs(start);
		const callOutcomes = [];
		if (planner) {
			const plan = planner(tools);
			for (let index = 0; index < plan.length; index++) {
				const planned = plan[index];
				if (!shouldInvoke(planned)) {
					callOutcomes.push(null);
					continue;
				}
				const callStart = performance.now();
				try {
					send(callRequest(1000 + index, planned));
					const outcome = await waitFor(1000 + index, timeoutMs, true);
					callOutcomes.push({ ...outcome, latencyMs: roundedMs(callStart) });
				} catch (error) {
					callOutcomes.push({
						result: null,
						error: error instanceof ProbeError ? error.message : String(error.message || error),
						latencyMs: roundedMs(callStart),
					});
				}
			}
		}
		return {
			status: 'ok',
			error: null,
			tools,
			initializeMs: initMs,
			toolsMs: Math.round(Math.max(0, latencyMs - initMs) * 10) / 10,
			latencyMs,
			callOutcomes,
		};
	} catch (error) {
		return {
			status: 'error',
			error: error instanceof ProbeError ? error.message : String(error.message || error),
			tools: [],
			initializeMs: null,
			toolsMs: null,
			latencyMs: roundedMs(start),
		};
	} finally {
		try {
			child.stdin?.end();
		} catch {
			/* ignore */
		}
		if (child.exitCode === null) {
			child.kill();
			setTimeout(() => {
				try {
					child.kill('SIGKILL');
				} catch {
					/* ignore */
				}
			}, 300).unref?.();
		}
	}
}

function jsonOrSse(text, requestId) {
	const raw = (text || '').trim();
	if (!raw) return null;
	try {
		const parsed = JSON.parse(raw);
		if (parsed && typeof parsed === 'object' && parsed.id === requestId) return parsed;
	} catch {
		/* maybe SSE */
	}
	const events = [];
	let current = [];
	for (const line of raw.split(/\r?\n/)) {
		if (!line.trim()) {
			if (current.length) events.push(current.join('\n'));
			current = [];
			continue;
		}
		if (line.startsWith('data:')) current.push(line.slice(5).trimStart());
	}
	if (current.length) events.push(current.join('\n'));
	for (const event of events) {
		try {
			const item = JSON.parse(event);
			if (item && typeof item === 'object' && item.id === requestId) return item;
		} catch {
			/* skip */
		}
	}
	return null;
}

async function probeHttp(cfg, timeoutMs, planner) {
	const start = performance.now();
	if (!cfg.url) return { status: 'error', error: 'missing URL', tools: [], initializeMs: null, toolsMs: null, latencyMs: 0 };
	let sessionId = null;
	let protocol = PROTOCOL_VERSION;

	async function post(payload, expectedId, callTimeoutMs = null, allowRpcError = false) {
		const remaining = callTimeoutMs === null ? timeoutMs - (performance.now() - start) : callTimeoutMs;
		if (remaining <= 0) throw new ProbeError(`timed out after ${timeoutMs} ms`);
		const headers = {
			...(cfg.headers || {}),
			'Content-Type': 'application/json',
			Accept: 'application/json, text/event-stream',
			'MCP-Protocol-Version': protocol,
		};
		if (sessionId) headers['Mcp-Session-Id'] = sessionId;
		let response;
		try {
			response = await fetch(cfg.url, {
				method: 'POST',
				headers,
				body: JSON.stringify(payload),
				signal: AbortSignal.timeout(Math.max(1, Math.floor(remaining))),
			});
		} catch (error) {
			const name = error.name === 'TimeoutError' || error.name === 'AbortError' ? `timed out after ${timeoutMs} ms` : String(error.message || error);
			throw new ProbeError(name);
		}
		const text = await response.text().catch(() => '');
		const returnedSession = response.headers.get('mcp-session-id');
		if (returnedSession) sessionId = returnedSession;
		if (!response.ok) {
			throw new ProbeError(`HTTP ${response.status}` + (text ? `: ${text.slice(0, 200)}` : ''));
		}
		if (expectedId === null) return {};
		const message = jsonOrSse(text, expectedId);
		if (!message) throw new ProbeError('invalid or missing JSON-RPC response');
		if (message.error !== undefined) {
			if (allowRpcError) return { result: null, error: rpcError(message.error) };
			throw new ProbeError(rpcError(message.error));
		}
		if (allowRpcError) return { result: message.result === undefined ? null : message.result, error: null };
		return message.result && typeof message.result === 'object' ? message.result : {};
	}

	try {
		const initStart = performance.now();
		const initResult = await post(initRequest(), 1);
		const initMs = roundedMs(initStart);
		if (typeof initResult.protocolVersion === 'string') protocol = initResult.protocolVersion;
		try {
			await post({ jsonrpc: '2.0', method: 'notifications/initialized' }, null);
		} catch {
			/* some servers do not require this notification */
		}
		const tools = [];
		let cursor = null;
		for (let page = 0; page < 20; page++) {
			const result = await post(
				{ jsonrpc: '2.0', id: 2 + page, method: 'tools/list', params: cursor ? { cursor } : {} },
				2 + page,
			);
			if (!Array.isArray(result.tools)) throw new ProbeError('tools/list returned no tools array');
			tools.push(...result.tools.filter((tool) => tool && typeof tool === 'object'));
			cursor = result.nextCursor;
			if (!cursor) break;
		}
		const latencyMs = roundedMs(start);
		const callOutcomes = [];
		if (planner) {
			const plan = planner(tools);
			for (let index = 0; index < plan.length; index++) {
				const planned = plan[index];
				if (!shouldInvoke(planned)) {
					callOutcomes.push(null);
					continue;
				}
				const callStart = performance.now();
				try {
					const outcome = await post(callRequest(1000 + index, planned), 1000 + index, timeoutMs, true);
					callOutcomes.push({ ...outcome, latencyMs: roundedMs(callStart) });
				} catch (error) {
					callOutcomes.push({
						result: null,
						error: error instanceof ProbeError ? error.message : String(error.message || error),
						latencyMs: roundedMs(callStart),
					});
				}
			}
		}
		return {
			status: 'ok',
			error: null,
			tools,
			initializeMs: initMs,
			toolsMs: Math.round(Math.max(0, latencyMs - initMs) * 10) / 10,
			latencyMs,
			callOutcomes,
		};
	} catch (error) {
		return {
			status: 'error',
			error: error instanceof ProbeError ? error.message : String(error.message || error),
			tools: [],
			initializeMs: null,
			toolsMs: null,
			latencyMs: roundedMs(start),
		};
	}
}

export async function probeServer(cfg, timeoutMs = 3000, planner = null) {
	if (cfg.transport === 'stdio') return probeStdio(cfg, timeoutMs, planner);
	if (cfg.transport === 'http') return probeHttp(cfg, timeoutMs, planner);
	return { status: 'error', error: `unsupported transport: ${cfg.transport}`, tools: [], initializeMs: null, toolsMs: null, latencyMs: null };
}
