import assert from 'node:assert/strict';
import test from 'node:test';
import { scanTools } from '../src/node/security.mjs';

test('hidden characters in tool metadata retain their full code points', () => {
	const findings = scanTools('sample', [
		{ name: 'name\u{E0000}' },
		{ name: 'description', description: 'tag\u{E0061}' },
		{ name: 'schema', inputSchema: { properties: { x: { title: '\u{E007F}' } } } },
		{ name: 'existing', description: '\u200b' },
		{ name: 'visible', description: 'Olá 🌍' },
	]);
	assert.deepEqual(findings.filter(f => f.rule_id === 'MCP-SEC-006').map(f => f.evidence),
		['U+E0000', 'U+E0061', 'U+E007F', 'U+200B']);
});
