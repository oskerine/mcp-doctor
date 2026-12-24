/** Load and apply local per-rule severity overrides. */
import fs from 'node:fs';
import path from 'node:path';
import { RULE_SEVERITIES } from './security.mjs';

export const CONFIG_NAME = '.mcp-doctor.json';
export const ALLOWED_SEVERITIES = new Set(['high', 'medium', 'low', 'off']);

export function loadSeverityOverrides(cwd) {
	const file = path.join(cwd, CONFIG_NAME);
	if (!fs.existsSync(file)) return {};
	let data;
	try {
		data = JSON.parse(fs.readFileSync(file, 'utf8'));
	} catch (error) {
		throw new Error(`${file}: cannot read valid JSON (${error.message})`);
	}
	if (!data || typeof data !== 'object' || Array.isArray(data)) {
		throw new Error(`${file}: top-level value must be a JSON object`);
	}
	const rules = Object.hasOwn(data, 'rules') ? data.rules : {};
	if (!rules || typeof rules !== 'object' || Array.isArray(rules)) {
		throw new Error(`${file}: 'rules' must be a JSON object`);
	}
	const overrides = {};
	for (const [ruleId, severity] of Object.entries(rules)) {
		if (!Object.hasOwn(RULE_SEVERITIES, ruleId)) {
			throw new Error(`${file}: unknown rule ID ${JSON.stringify(ruleId)}`);
		}
		if (typeof severity !== 'string' || !ALLOWED_SEVERITIES.has(severity)) {
			throw new Error(
				`${file}: invalid severity for ${ruleId}: ${JSON.stringify(severity)}; expected one of ${[...ALLOWED_SEVERITIES].sort().join(', ')}`,
			);
		}
		overrides[ruleId] = severity;
	}
	return overrides;
}

export function applySeverityOverrides(findings, overrides) {
	return findings.flatMap((finding) => {
		const severity = overrides[finding.rule_id];
		if (severity === 'off') return [];
		return [{ ...finding, ...(severity ? { severity } : {}) }];
	});
}
