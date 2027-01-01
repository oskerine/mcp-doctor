/** Render analysis reports as SARIF 2.1.0 logs for CI security scanning. */
import path from 'node:path';
import { RULE_SEVERITIES } from './security.mjs';

export const VERSION = '0.3.1';
export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';
export const TOOL_NAME = 'mcp-doctor';
export const INFORMATION_URI = 'https://github.com/oskerine/mcp-doctor';

const LEVEL_BY_SEVERITY = { high: 'error', medium: 'warning', low: 'note' };

export const RULE_DESCRIPTIONS = {
	'MCP-SEC-001': 'Instruction override phrase in tool text',
	'MCP-SEC-002': 'Instructions to reveal or conceal model instructions',
	'MCP-SEC-003': 'Tool text mentions reading or sending secrets or sensitive files',
	'MCP-SEC-004': 'Destructive or pipe-to-shell command in tool text',
	'MCP-SEC-005': 'Tool name collision across servers',
	'MCP-SEC-006': 'Hidden Unicode character in tool metadata',
};

export function sarifLevel(severity) {
	return LEVEL_BY_SEVERITY[String(severity)] || 'warning';
}

function ruleDescriptors() {
	return Object.keys(RULE_SEVERITIES)
		.sort()
		.map((ruleId) => ({
			id: ruleId,
			shortDescription: { text: RULE_DESCRIPTIONS[ruleId] || ruleId },
			defaultConfiguration: { level: sarifLevel(RULE_SEVERITIES[ruleId]) },
		}));
}

function relativeTo(target, base) {
	if (!base) return null;
	const relative = path.relative(base, target);
	if (relative === '') return '.';
	if (path.isAbsolute(relative)) return null;
	return relative.split(path.sep).join('/');
}

export function normalizeArtifactUri(source, cwd) {
	// See the Python normalize_artifact_uri for the matching rules.
	let cleaned = String(source).trim().replace(/\\/g, '/');
	if (cleaned.startsWith('./')) cleaned = cleaned.slice(2);
	if (!cleaned) return '';
	if (!path.isAbsolute(cleaned)) return cleaned;
	const candidates = [relativeTo(cleaned, cwd), relativeTo(cleaned, process.cwd())].filter(
		(relative) => relative !== null,
	);
	for (const relative of candidates) {
		if (relative !== '..' && !relative.startsWith('../')) return relative;
	}
	return candidates.length ? candidates[candidates.length - 1] : cleaned;
}

function serverSources(report) {
	const sources = new Map();
	for (const server of report.servers || []) {
		const name = String(server.name || '');
		const source = String(server.source || '');
		if (name && source) sources.set(name, source);
	}
	return sources;
}

export function artifactUri(finding, sources, cwd) {
	const server = String(finding.server || '');
	const candidates = sources.has(server) ? [server] : server.split(', ').map((s) => s.trim());
	for (const name of candidates) {
		const source = sources.get(name);
		if (source) {
			// Deduplicated servers list every defining file separated by ", ".
			const uri = normalizeArtifactUri(source.split(', ')[0], cwd);
			if (uri) return uri;
		}
	}
	return server || 'mcp-doctor';
}

export function findingMessage(finding) {
	const server = String(finding.server || '');
	const tool = finding.tool;
	const where = tool ? `${server} / ${tool}` : server;
	const message = String(finding.message || '');
	let text = where ? `${where}: ${message}` : message;
	if (finding.evidence) text = `${text} (evidence: ${finding.evidence})`;
	return text;
}

function result(finding, sources, cwd) {
	const properties = {
		server: String(finding.server || ''),
		severity: String(finding.severity || ''),
	};
	if (finding.tool) properties.tool = String(finding.tool);
	if (finding.evidence) properties.evidence = String(finding.evidence);
	return {
		ruleId: String(finding.rule_id || ''),
		level: sarifLevel(finding.severity),
		message: { text: findingMessage(finding) },
		locations: [
			{
				physicalLocation: {
					artifactLocation: { uri: artifactUri(finding, sources, cwd) },
				},
			},
		],
		properties,
	};
}

export function renderSarif(report) {
	const sources = serverSources(report);
	const cwd = report.cwd ? String(report.cwd) : null;
	const results = (report.findings || [])
		.filter((finding) => String(finding.severity) !== 'off')
		.map((finding) => result(finding, sources, cwd));
	return {
		$schema: SARIF_SCHEMA,
		version: SARIF_VERSION,
		runs: [
			{
				tool: {
					driver: {
						name: TOOL_NAME,
						version: VERSION,
						informationUri: INFORMATION_URI,
						rules: ruleDescriptors(),
					},
				},
				results,
			},
		],
	};
}
