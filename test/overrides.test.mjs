import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { applySeverityOverrides, loadSeverityOverrides } from '../src/node/overrides.mjs';
import { gradeReport } from '../src/node/analyze.mjs';

function tempDir() {
	return fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-overrides-'));
}

test('loads valid severity overrides', () => {
	const cwd = tempDir();
	fs.writeFileSync(
		path.join(cwd, '.mcp-doctor.json'),
		JSON.stringify({ rules: { 'MCP-SEC-005': 'off', 'MCP-SEC-006': 'high' } }),
	);
	assert.deepEqual(loadSeverityOverrides(cwd), {
		'MCP-SEC-005': 'off',
		'MCP-SEC-006': 'high',
	});
});

test('missing config preserves default behavior', () => {
	assert.deepEqual(loadSeverityOverrides(tempDir()), {});
});

test('rejects invalid severity values', () => {
	for (const severity of ['critical', '', null, 1, true]) {
		const cwd = tempDir();
		fs.writeFileSync(
			path.join(cwd, '.mcp-doctor.json'),
			JSON.stringify({ rules: { 'MCP-SEC-001': severity } }),
		);
		assert.throws(() => loadSeverityOverrides(cwd), /invalid severity/);
	}
});

test('rejects unknown rule IDs', () => {
	const cwd = tempDir();
	fs.writeFileSync(
		path.join(cwd, '.mcp-doctor.json'),
		JSON.stringify({ rules: { 'MCP-SEC-999': 'off' } }),
	);
	assert.throws(() => loadSeverityOverrides(cwd), /unknown rule ID/);
});

test('disabled rules are removed before grading', () => {
	const findings = [
		{ rule_id: 'MCP-SEC-001', severity: 'high' },
		{ rule_id: 'MCP-SEC-006', severity: 'medium' },
	];
	assert.deepEqual(applySeverityOverrides(findings, { 'MCP-SEC-001': 'off' }), [
		{ rule_id: 'MCP-SEC-006', severity: 'medium' },
	]);
});

test('severity overrides update reported severity', () => {
	assert.deepEqual(
		applySeverityOverrides(
			[{ rule_id: 'MCP-SEC-006', severity: 'medium' }],
			{ 'MCP-SEC-006': 'high' },
		),
		[{ rule_id: 'MCP-SEC-006', severity: 'high' }],
	);
});

test('disabled rules have no grade penalty', () => {
	const findings = applySeverityOverrides(
		[
			{ rule_id: 'MCP-SEC-001', severity: 'high' },
			{ rule_id: 'MCP-SEC-006', severity: 'medium' },
		],
		{ 'MCP-SEC-001': 'off' },
	);
	const grade = gradeReport([], 0, findings);
	assert.equal(grade.score, 95);
	assert.equal(grade.grade, 'A');
	assert.match(grade.reasons[0], /1 medium/);
});
