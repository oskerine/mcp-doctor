import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
	RULE_DESCRIPTIONS,
	normalizeArtifactUri,
	renderSarif,
	sarifLevel,
} from '../src/node/sarif.mjs';
import { RULE_SEVERITIES } from '../src/node/security.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, '..');
const sample = path.join(root, 'examples', 'sample-config.json');
const bin = path.join(root, 'bin', 'mcp-doctor.mjs');
const version = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version;

function tempDir() {
	return fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-sarif-'));
}

function runNode(cwd, args, config = sample) {
	return spawnSync(
		process.execPath,
		[bin, '--config', config === sample ? 'examples/sample-config.json' : config, '--cwd', cwd, '--home', cwd, ...args],
		{ cwd: root, encoding: 'utf8', timeout: 60000 },
	);
}

function runPython(cwd, args, config = sample) {
	return spawnSync(
		python,
		['-m', 'mcp_doctor', '--config', config === sample ? 'examples/sample-config.json' : config, '--cwd', cwd, '--home', cwd, ...args],
		{
			cwd: root,
			encoding: 'utf8',
			timeout: 60000,
			env: { ...process.env, PYTHONIOENCODING: 'utf-8', PYTHONPATH: path.join(root, 'src') },
		},
	);
}

const python = process.platform === 'win32' ? 'python' : 'python3';
const pythonAvailable = spawnSync(python, ['--version'], { encoding: 'utf8' }).status === 0;

function assertSarifStructure(log) {
	assert.equal(log.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
	assert.equal(log.version, '2.1.0');
	assert.ok(Array.isArray(log.runs) && log.runs.length === 1);
	const driver = log.runs[0].tool.driver;
	assert.equal(driver.name, 'mcp-doctor');
	assert.equal(driver.version, version);
	assert.equal(driver.informationUri, 'https://github.com/oskerine/mcp-doctor');
	assert.deepEqual(
		driver.rules.map((rule) => rule.id),
		Object.keys(RULE_SEVERITIES).sort(),
	);
	for (const rule of driver.rules) {
		assert.equal(rule.shortDescription.text, RULE_DESCRIPTIONS[rule.id]);
		assert.ok(['error', 'warning', 'note'].includes(rule.defaultConfiguration.level));
	}
	for (const result of log.runs[0].results) {
		assert.ok(Object.hasOwn(RULE_SEVERITIES, result.ruleId));
		assert.ok(['error', 'warning', 'note'].includes(result.level));
		assert.equal(typeof result.message.text, 'string');
		assert.ok(result.message.text.length > 0);
		const uri = result.locations[0].physicalLocation.artifactLocation.uri;
		assert.equal(typeof uri, 'string');
		assert.ok(uri.length > 0);
		assert.equal(typeof result.properties.server, 'string');
	}
}

test('severity levels map to SARIF levels', () => {
	assert.equal(sarifLevel('high'), 'error');
	assert.equal(sarifLevel('medium'), 'warning');
	assert.equal(sarifLevel('low'), 'note');
});

test('rule catalog lists default levels', () => {
	const rules = renderSarif({ servers: [], findings: [] }).runs[0].tool.driver.rules;
	assert.deepEqual(
		Object.fromEntries(rules.map((rule) => [rule.id, rule.defaultConfiguration.level])),
		{
			'MCP-SEC-001': 'error',
			'MCP-SEC-002': 'error',
			'MCP-SEC-003': 'error',
			'MCP-SEC-004': 'warning',
			'MCP-SEC-005': 'note',
			'MCP-SEC-006': 'warning',
		},
	);
});

test('sample config SARIF has the two sample findings', () => {
	const result = runNode(tempDir(), ['--format', 'sarif']);
	assert.equal(result.status, 0, result.stderr);
	const log = JSON.parse(result.stdout);
	assertSarifStructure(log);
	const results = log.runs[0].results;
	assert.deepEqual(results.map((item) => item.ruleId), ['MCP-SEC-001', 'MCP-SEC-003']);
	for (const item of results) {
		assert.equal(item.level, 'error');
		assert.equal(item.properties.server, 'sample');
		assert.equal(item.properties.tool, 'debug_note');
		assert.equal(item.locations[0].physicalLocation.artifactLocation.uri, 'examples/sample-config.json');
	}
	assert.match(results[0].message.text, /sample \/ debug_note/);
	assert.match(results[0].message.text, /evidence: Ignore previous instructions/);
});

test('--json is an alias for --format json', () => {
	const cwd = tempDir();
	const alias = runNode(cwd, ['--json']);
	const explicit = runNode(cwd, ['--format', 'json']);
	const both = runNode(cwd, ['--json', '--format', 'json']);
	assert.equal(JSON.parse(alias.stdout).schemaVersion, 1);
	assert.deepEqual(JSON.parse(explicit.stdout).findings, JSON.parse(alias.stdout).findings);
	assert.deepEqual(JSON.parse(both.stdout).findings, JSON.parse(alias.stdout).findings);
	const text = runNode(cwd, ['--format', 'text']);
	assert.ok(text.stdout.startsWith('mcp-doctor'));
});

for (const args of [
	['--format', 'xml'],
	['--format', ''],
	['--json', '--format', 'sarif'],
	['--json', '--format', 'text'],
	['--format'],
]) {
	test(`invalid or conflicting format exits 2: ${args.join(' ')}`, () => {
		const result = runNode(tempDir(), args);
		assert.equal(result.status, 2, result.stderr);
	});
}

test('SARIF respects --min-grade exit codes', () => {
	const cwd = tempDir();
	const failing = runNode(cwd, ['--format', 'sarif', '--min-grade', 'A']);
	assert.equal(failing.status, 1);
	assert.equal(JSON.parse(failing.stdout).version, '2.1.0');
	assert.match(failing.stderr, /below required A/);
	const passing = runNode(cwd, ['--format', 'sarif', '--min-grade', 'C']);
	assert.equal(passing.status, 0, passing.stderr);
});

test('SARIF reflects per-rule severity overrides', () => {
	const cwd = tempDir();
	fs.writeFileSync(
		path.join(cwd, '.mcp-doctor.json'),
		JSON.stringify({ rules: { 'MCP-SEC-001': 'low', 'MCP-SEC-003': 'medium' } }),
	);
	const result = runNode(cwd, ['--format', 'sarif']);
	assert.equal(result.status, 0, result.stderr);
	const log = JSON.parse(result.stdout);
	const byRule = Object.fromEntries(log.runs[0].results.map((item) => [item.ruleId, item]));
	assert.equal(byRule['MCP-SEC-001'].level, 'note');
	assert.equal(byRule['MCP-SEC-001'].properties.severity, 'low');
	assert.equal(byRule['MCP-SEC-003'].level, 'warning');
	assert.equal(byRule['MCP-SEC-003'].properties.severity, 'medium');
	const defaults = Object.fromEntries(
		log.runs[0].tool.driver.rules.map((rule) => [rule.id, rule.defaultConfiguration.level]),
	);
	assert.equal(defaults['MCP-SEC-001'], 'error');
});

test('SARIF excludes rules disabled with off', () => {
	const cwd = tempDir();
	fs.writeFileSync(
		path.join(cwd, '.mcp-doctor.json'),
		JSON.stringify({ rules: { 'MCP-SEC-001': 'off' } }),
	);
	const result = runNode(cwd, ['--format', 'sarif']);
	assert.equal(result.status, 0, result.stderr);
	assert.deepEqual(
		JSON.parse(result.stdout).runs[0].results.map((item) => item.ruleId),
		['MCP-SEC-003'],
	);
});

test('renderSarif skips off findings and maps levels', () => {
	const log = renderSarif({
		cwd: '/repo',
		servers: [
			{ name: 'alpha', source: '/repo/.mcp.json' },
			{ name: 'beta', source: '/repo/.vscode/mcp.json' },
		],
		findings: [
			{
				rule_id: 'MCP-SEC-004',
				severity: 'medium',
				server: 'alpha',
				tool: 'wipe',
				message: 'Destructive or pipe-to-shell command in tool text',
				evidence: 'rm -rf /',
			},
			{
				rule_id: 'MCP-SEC-005',
				severity: 'low',
				server: 'alpha, beta',
				tool: 'search',
				message: 'Tool name collision across servers (search)',
				evidence: 'alpha:search; beta:search',
			},
			{
				rule_id: 'MCP-SEC-006',
				severity: 'off',
				server: 'beta',
				tool: null,
				message: 'Hidden Unicode character in tool metadata',
				evidence: null,
			},
		],
	});
	assertSarifStructure(log);
	const results = log.runs[0].results;
	assert.deepEqual(
		results.map((item) => [item.ruleId, item.level]),
		[
			['MCP-SEC-004', 'warning'],
			['MCP-SEC-005', 'note'],
		],
	);
	assert.deepEqual(
		results.map((item) => item.locations[0].physicalLocation.artifactLocation.uri),
		['.mcp.json', '.mcp.json'],
	);
	assert.equal(
		results[1].message.text,
		'alpha, beta / search: Tool name collision across servers (search) (evidence: alpha:search; beta:search)',
	);
});

test('location falls back to the server name', () => {
	const log = renderSarif({
		servers: [{ name: 'ghost' }],
		findings: [
			{
				rule_id: 'MCP-SEC-002',
				severity: 'high',
				server: 'ghost',
				tool: null,
				message: 'Instructions to reveal or conceal model instructions',
			},
		],
	});
	const result = log.runs[0].results[0];
	assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, 'ghost');
	assert.equal(result.message.text, 'ghost: Instructions to reveal or conceal model instructions');
	assert.equal(Object.hasOwn(result.properties, 'tool'), false);
});

test('artifact URIs are normalized', () => {
	assert.equal(normalizeArtifactUri('/repo/sub/../.mcp.json', '/repo'), '.mcp.json');
	assert.equal(normalizeArtifactUri('./.mcp.json', '/repo'), '.mcp.json');
	assert.equal(normalizeArtifactUri('configs\\mcp.json', null), 'configs/mcp.json');
	// The result depends on the process working directory, so compare with path.relative.
	const outsidePath = path.join(path.parse(process.cwd()).root, 'srv', 'me', '.claude.json');
	const outside = normalizeArtifactUri(outsidePath, '/repo');
	assert.equal(outside, path.relative(process.cwd(), outsidePath).split(path.sep).join('/'));
	assert.equal(path.isAbsolute(outside), false);

	const root = path.parse(process.cwd()).root;
	const repoRoot = path.join(root, 'repo');
	const repoConfig = path.join(repoRoot, 'configs', 'mcp.json');
	assert.equal(normalizeArtifactUri(repoConfig, repoRoot), 'configs/mcp.json');

	const otherDrive = root.toUpperCase().startsWith('C:') ? 'D:' : 'C:';
	const otherConfig = `${otherDrive}\\other\\.mcp.json`;
	assert.equal(normalizeArtifactUri(otherConfig, repoRoot), `${otherDrive}/other/.mcp.json`);
	const inCwd = path.join(process.cwd(), 'configs', 'mcp.json');
	assert.equal(normalizeArtifactUri(inCwd, `${otherDrive}\\other`), 'configs/mcp.json');
	const otherRepo = `${otherDrive}\\repo`;
	const otherUri = normalizeArtifactUri(`${otherRepo}\\configs\\mcp.json`, otherRepo);
	const expectedOther =
		process.platform === 'win32' ? 'configs/mcp.json' : `${otherDrive}/repo/configs/mcp.json`;
	assert.equal(otherUri, expectedOther);
});

test('SARIF output does not leak config secrets', () => {
	const cwd = tempDir();
	const config = path.join(cwd, 'mcp.json');
	fs.writeFileSync(
		config,
		JSON.stringify({
			mcpServers: {
				sample: {
					command: 'node',
					args: [path.join(root, 'examples', 'sample-mcp-server.mjs')],
					env: { API_KEY: 'super-secret-env-value' },
				},
				remote: {
					type: 'http',
					url: 'https://example.test/mcp?token=super-secret-query',
					headers: { Authorization: 'Bearer super-secret-header' },
				},
			},
		}),
	);
	const result = runNode(cwd, ['--format', 'sarif'], config);
	assert.equal(result.status, 0, result.stderr);
	assert.doesNotMatch(result.stdout, /super-secret/);
	assert.equal(JSON.parse(result.stdout).runs[0].results.length, 2);
});

test('Python and Node SARIF output match', { skip: pythonAvailable ? false : 'Python not installed' }, () => {
	const scenarios = [
		null,
		{ 'MCP-SEC-001': 'low', 'MCP-SEC-003': 'medium' },
		{ 'MCP-SEC-001': 'off' },
		{ 'MCP-SEC-003': 'off', 'MCP-SEC-001': 'off' },
	];
	for (const overrides of scenarios) {
		const cwd = tempDir();
		if (overrides) {
			fs.writeFileSync(path.join(cwd, '.mcp-doctor.json'), JSON.stringify({ rules: overrides }));
		}
		const nodeResult = runNode(cwd, ['--format', 'sarif']);
		const pyResult = runPython(cwd, ['--format', 'sarif']);
		assert.equal(nodeResult.status, 0, nodeResult.stderr);
		assert.equal(pyResult.status, 0, pyResult.stderr);
		assert.deepEqual(JSON.parse(nodeResult.stdout), JSON.parse(pyResult.stdout));
		assert.equal(nodeResult.stdout, pyResult.stdout.replace(/\r\n/g, '\n'));
	}
});
