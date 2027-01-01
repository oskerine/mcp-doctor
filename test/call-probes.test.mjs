import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { isSafeAutoCall, parseCallSpec, CallSpecError } from '../src/node/calls.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const mock = path.join(here, 'mock_call_server.mjs');
const bin = path.join(here, '..', 'bin', 'mcp-doctor.mjs');
const pythonMock = path.join(here, '..', 'tests', 'mock_call_server.py');

function setup(command = process.execPath, script = mock) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-calls-'));
	const config = path.join(root, '.mcp.json');
	fs.writeFileSync(config, JSON.stringify({ mcpServers: { mock: { command, args: [script] } } }));
	const log = path.join(root, 'calls.log');
	return { root, config, log };
}

function run(ctx, args, executable = process.execPath, prefix = [bin]) {
	return spawnSync(
		executable,
		[...prefix, '--config', ctx.config, '--cwd', ctx.root, '--home', ctx.root, ...args],
		{
			encoding: 'utf8',
			env: {
				...process.env,
				MCP_CALL_LOG: ctx.log,
				PYTHONIOENCODING: 'utf-8',
				PYTHONPATH: path.join(here, '..', 'src'),
			},
			timeout: 60000,
		},
	);
}

function logged(ctx) {
	if (!fs.existsSync(ctx.log)) return [];
	return fs.readFileSync(ctx.log, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));
}

test('parses --call specifications', () => {
	assert.deepEqual(parseCallSpec('list_items'), { server: null, tool: 'list_items', arguments: {}, label: 'list_items' });
	const qualified = parseCallSpec('mock:list_items={"limit":2}');
	assert.equal(qualified.server, 'mock');
	assert.equal(qualified.tool, 'list_items');
	assert.deepEqual(qualified.arguments, { limit: 2 });
	assert.deepEqual(parseCallSpec('search_docs={"query":"a=b"}').arguments, { query: 'a=b' });
	for (const spec of ['', 'mock:', ':tool', 'tool=[1]', 'tool={bad', 'tool=3']) {
		assert.throws(() => parseCallSpec(spec), CallSpecError);
	}
});

test('safe auto calls require readOnlyHint and no required arguments', () => {
	assert.equal(isSafeAutoCall({ name: 'a', annotations: { readOnlyHint: true } }), true);
	assert.equal(isSafeAutoCall({ name: 'a', inputSchema: { required: [] }, annotations: { readOnlyHint: true } }), true);
	assert.equal(isSafeAutoCall({ name: 'a' }), false);
	assert.equal(isSafeAutoCall({ name: 'a', annotations: { readOnlyHint: false } }), false);
	assert.equal(isSafeAutoCall({ name: 'a', annotations: { readOnlyHint: 'true' } }), false);
	assert.equal(
		isSafeAutoCall({ name: 'a', inputSchema: { required: ['query'] }, annotations: { readOnlyHint: true } }),
		false,
	);
});

test('default report has no call probe fields and calls nothing', () => {
	const ctx = setup();
	const result = run(ctx, ['--json']);
	assert.equal(result.status, 0, result.stderr);
	const report = JSON.parse(result.stdout);
	assert.equal('callProbes' in report, false);
	assert.equal('callProbes' in report.servers[0], false);
	assert.equal('responseTokens' in report.summary, false);
	assert.deepEqual(logged(ctx), []);
	const text = run(ctx, []);
	assert.equal(text.status, 0);
	assert.doesNotMatch(text.stdout, /Response payload probes/);
});

test('--probe-calls only invokes zero-argument read-only tools', () => {
	const ctx = setup();
	const result = run(ctx, ['--probe-calls', '--json']);
	assert.equal(result.status, 0, result.stderr);
	const report = JSON.parse(result.stdout);
	const called = logged(ctx).map((entry) => entry.tool);
	assert.deepEqual(called, ['list_items', 'get_status', 'fail_tool']);
	assert.deepEqual(report.callProbes.map((entry) => entry.tool), called);
	const byTool = Object.fromEntries(report.callProbes.map((entry) => [entry.tool, entry]));
	const expected = JSON.stringify({ content: [{ type: 'text', text: 'status: ok — всё работает' }] });
	assert.equal(byTool.get_status.responseBytes, Buffer.byteLength(expected, 'utf8'));
	assert.ok(byTool.get_status.responseBytes > expected.length);
	assert.equal(byTool.get_status.responseTokens, Math.max(1, Math.ceil(expected.length / 4)));
	assert.equal(byTool.fail_tool.isError, true);
	assert.match(byTool.fail_tool.error, /backend unavailable/);
	assert.deepEqual(report.servers[0].callProbes, report.callProbes);
	assert.equal(report.summary.callProbes, 3);
	assert.equal(report.summary.callErrors, 1);
	assert.equal(
		report.summary.responseTokens,
		report.callProbes.reduce((sum, entry) => sum + entry.responseTokens, 0),
	);

	const text = run(setup(), ['--probe-calls']);
	assert.equal(text.status, 0, text.stderr);
	assert.match(text.stdout, /Response payload probes \(3 call\(s\)/);
	assert.match(text.stdout, /tools\/list schemas ~/);
	assert.match(text.stdout, /! mock \/ fail_tool: tool returned isError: backend unavailable/);
});

test('--call measures response payload bytes and tokens', () => {
	const ctx = setup();
	const result = run(ctx, ['--call', 'mock:list_items', '--call', 'list_items={"limit":2}', '--json']);
	assert.equal(result.status, 0, result.stderr);
	const report = JSON.parse(result.stdout);
	assert.deepEqual(logged(ctx), [
		{ tool: 'list_items', arguments: {} },
		{ tool: 'list_items', arguments: { limit: 2 } },
	]);
	const [full, limited] = report.callProbes;
	const expectedLimited = JSON.stringify({ content: [{ type: 'text', text: JSON.stringify(['alpha', 'beta']) }] });
	const expectedFull = JSON.stringify({
		content: [{ type: 'text', text: JSON.stringify(['alpha', 'beta', 'gamma', 'delta']) }],
	});
	assert.deepEqual(limited.arguments, { limit: 2 });
	assert.equal(limited.responseBytes, Buffer.byteLength(expectedLimited, 'utf8'));
	assert.equal(limited.responseBytes, 59);
	assert.equal(limited.responseTokens, 15);
	assert.equal(full.responseBytes, Buffer.byteLength(expectedFull, 'utf8'));
	assert.equal(limited.isError, false);
	assert.equal(typeof limited.latencyMs, 'number');
	assert.equal(report.summary.responseBytes, full.responseBytes + limited.responseBytes);

	const inline = run(setup(), ['--call=mock:list_items={"limit":2}']);
	assert.equal(inline.status, 0, inline.stderr);
	assert.match(inline.stdout, /Response payload probes \(1 call\(s\)/);
});

test('tool errors and unknown targets are recorded without crashing', () => {
	const ctx = setup();
	const result = run(
		ctx,
		['--call', 'fail_tool', '--call', 'mock:rpc_fail', '--call', 'mock:unknown_tool', '--call', 'nope:list_items', '--json'],
	);
	assert.equal(result.status, 0, result.stderr);
	const report = JSON.parse(result.stdout);
	const byTool = Object.fromEntries(report.callProbes.map((entry) => [entry.tool, entry]));
	assert.equal(byTool.fail_tool.isError, true);
	assert.equal(byTool.rpc_fail.error, 'JSON-RPC error: tool exploded');
	assert.equal(byTool.rpc_fail.responseBytes, 0);
	assert.equal(byTool.unknown_tool.error, 'tool not found: unknown_tool');
	assert.ok(report.callProbes.some((entry) => entry.error === 'server not found: nope'));
	assert.equal(report.summary.callErrors, 4);
	assert.equal(report.servers[0].status, 'ok');
});

test('call timeouts are recorded', () => {
	const result = run(setup(), ['--call', 'slow_tool', '--timeout-ms', '700', '--json']);
	assert.equal(result.status, 0, result.stderr);
	const entry = JSON.parse(result.stdout).callProbes[0];
	assert.equal(entry.isError, true);
	assert.match(entry.error, /timed out/);
});

test('invalid --call options exit with code 2', () => {
	for (const args of [
		['--call', 'mock:list_items={bad'],
		['--call', 'list_items=[1,2]'],
		['--call', 'mock:'],
		['--call'],
		['--call', 'list_items', '--no-probe'],
		['--probe-calls', '--no-probe'],
	]) {
		const result = run(setup(), args);
		assert.equal(result.status, 2, args.join(' ') + ': ' + result.stderr);
		assert.match(result.stderr, /^mcp-doctor: /);
	}
});

function stripVolatile(report) {
	const copy = JSON.parse(JSON.stringify(report));
	delete copy.cwd;
	delete copy.configs;
	for (const server of copy.servers) {
		server.latencyMs = null;
		server.initializeMs = null;
		server.toolsMs = null;
		delete server.command;
		delete server.source;
		for (const entry of server.callProbes || []) entry.latencyMs = null;
	}
	for (const entry of copy.callProbes || []) entry.latencyMs = null;
	return copy;
}

function normalizeText(text) {
	return text
		.split('\n')
		.map((line) => {
			const parts = line.split(/\s+/).filter(Boolean);
			for (let i = 1; i < parts.length; i++) if (parts[i] === 'ms') parts[i - 1] = 'N';
			return parts.join(' ');
		});
}

const python = process.platform === 'win32' ? 'python' : 'python3';
const pythonAvailable = spawnSync(python, ['--version'], { encoding: 'utf8' }).status === 0;

for (const extra of [
	[],
	['--probe-calls'],
	['--call', 'mock:list_items', '--call', 'mock:list_items={"limit":2}'],
	['--probe-calls', '--call', 'rpc_fail', '--call', 'missing', '--call', 'nope:x'],
]) {
	test(`Python and Node CLI outputs match for ${extra.join(' ') || 'default'}`, { skip: pythonAvailable ? false : 'Python not installed' }, () => {
		const nodeCtx = setup();
		const pyCtx = setup(python, pythonMock);
		for (const format of [['--json'], []]) {
			const nodeResult = run(nodeCtx, [...extra, ...format]);
			const pyResult = run(pyCtx, [...extra, ...format], python, ['-m', 'mcp_doctor']);
			assert.equal(nodeResult.status, 0, nodeResult.stderr);
			assert.equal(pyResult.status, 0, pyResult.stderr);
			if (format.length) {
				assert.deepEqual(stripVolatile(JSON.parse(nodeResult.stdout)), stripVolatile(JSON.parse(pyResult.stdout)));
			} else {
				assert.deepEqual(normalizeText(nodeResult.stdout), normalizeText(pyResult.stdout));
			}
		}
	});
}
