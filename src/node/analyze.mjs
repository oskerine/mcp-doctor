/** Analyze configured MCP servers and produce a JSON-safe report. */
import { publicServer } from './config.mjs';
import { probeServer } from './probe.mjs';
import { scanTools, scanToolShadowing } from './security.mjs';
import { toolTokens } from './tokens.mjs';
import { applySeverityOverrides } from './overrides.mjs';

export const GRADE_ORDER = ['A', 'B', 'C', 'D', 'F'];
const THRESHOLDS = [
	[90, 'A'],
	[80, 'B'],
	[70, 'C'],
	[60, 'D'],
	[0, 'F'],
];

export function gradeFromScore(score) {
	for (const [minimum, letter] of THRESHOLDS) {
		if (score >= minimum) return letter;
	}
	return 'F';
}

export function gradeReport(servers, totalTokens, findings) {
	let score = 100;
	const reasons = [];
	const deduct = (points, why) => {
		score = Math.max(0, score - points);
		reasons.push(`-${points}: ${why}`);
	};
	if (totalTokens >= 40000) deduct(25, `context cost ~${totalTokens.toLocaleString('en-US')} tokens before any prompt`);
	else if (totalTokens >= 20000) deduct(15, `context cost ~${totalTokens.toLocaleString('en-US')} tokens before any prompt`);
	else if (totalTokens >= 10000) deduct(8, `context cost ~${totalTokens.toLocaleString('en-US')} tokens before any prompt`);
	else if (totalTokens >= 5000) deduct(3, `context cost ~${totalTokens.toLocaleString('en-US')} tokens before any prompt`);

	const high = findings.filter((finding) => finding.severity === 'high').length;
	const medium = findings.filter((finding) => finding.severity === 'medium').length;
	const low = findings.filter((finding) => finding.severity === 'low').length;
	const securityPenalty = Math.min(50, high * 15 + medium * 5 + low * 2);
	if (securityPenalty) {
		deduct(securityPenalty, `suspicious tool metadata: ${high} high, ${medium} medium, ${low} low`);
	}
	const slow = servers.filter((server) => (server.latencyMs || 0) >= 2000);
	const mediumSlow = servers.filter(
		(server) => 1000 <= (server.latencyMs || 0) && (server.latencyMs || 0) < 2000,
	);
	if (slow.length || mediumSlow.length) {
		const names = [...slow, ...mediumSlow].map((server) => server.name).join(', ');
		deduct(Math.min(20, slow.length * 8 + mediumSlow.length * 4), `slow server responses (${names})`);
	}
	const failed = servers.filter((server) => server.status === 'error');
	if (failed.length) deduct(Math.min(30, failed.length * 10), `unreachable servers: ${failed.map((server) => server.name).join(', ')}`);
	score = Math.max(0, Math.min(100, Math.trunc(score)));
	return { score, grade: gradeFromScore(score), reasons };
}

async function serverResult(cfg, probe, timeoutMs) {
	const result = probe
		? await probeServer(cfg, timeoutMs)
		: { status: 'not-probed', error: null, tools: [], initializeMs: null, toolsMs: null, latencyMs: null };
	const ok = result.status === 'ok';
	const tokens = ok ? result.tools.reduce((sum, tool) => sum + toolTokens(tool), 0) : null;
	const findings = ok ? scanTools(cfg.name, result.tools) : [];
	return {
		...publicServer(cfg),
		status: result.status,
		error: result.error ?? null,
		latencyMs: result.latencyMs ?? null,
		initializeMs: result.initializeMs ?? null,
		toolsMs: result.toolsMs ?? null,
		toolCount: ok ? result.tools.length : 0,
		tokens,
		tools: ok
			? result.tools.map((tool) => ({
					name: String(tool.name || ''),
					tokens: toolTokens(tool),
					description: String(tool.description || '').slice(0, 500),
				}))
			: [],
		findings,
	};
}

export async function analyzeServers(
	configs,
	{ probe = true, timeoutMs = 3000, warnings = [], files = [], severityOverrides = {} } = {},
) {
	const servers = [];
	for (const cfg of configs) servers.push(await serverResult(cfg, probe, timeoutMs));
	const findings = servers.flatMap((server) => server.findings);
	if (probe) {
		const toolLists = configs
			.map((cfg, index) => [cfg.name, servers[index].tools.map((tool) => ({ name: tool.name }))])
			.filter((_, index) => servers[index].status === 'ok');
		for (const finding of scanToolShadowing(toolLists)) {
			findings.push(finding);
			const names = finding.server.split(', ');
			for (const server of servers) {
				if (names.includes(server.name)) server.findings.push(finding);
			}
		}
	}
	const effectiveFindings = applySeverityOverrides(findings, severityOverrides);
	const filteredByServer = servers.map((server) => applySeverityOverrides(server.findings, severityOverrides));
	findings.length = 0;
	findings.push(...effectiveFindings);
	servers.forEach((server, index) => { server.findings = filteredByServer[index]; });
	const totalTokens = servers.reduce((sum, server) => sum + (server.tokens || 0), 0);
	const totalTools = servers.reduce((sum, server) => sum + server.toolCount, 0);
	const count = (severity) => findings.filter((finding) => finding.severity === severity).length;
	let score = 0;
	let grade = 'N/A';
	let reasons = ['probes were skipped; no grade computed'];
	if (probe) {
		const graded = gradeReport(servers, totalTokens, findings);
		score = graded.score;
		grade = graded.grade;
		reasons = graded.reasons;
	}
	return {
		schemaVersion: 1,
		warnings: [...warnings],
		configs: [...files],
		servers,
		findings,
		summary: {
			servers: servers.length,
			probed: servers.filter((server) => ['ok', 'error'].includes(server.status)).length,
			failed: servers.filter((server) => server.status === 'error').length,
			tools: totalTools,
			tokens: totalTokens,
			high: count('high'),
			medium: count('medium'),
			low: count('low'),
			score,
			grade,
		},
		gradeReasons: reasons,
	};
}

export function meetsGrade(actual, minimum) {
	return GRADE_ORDER.includes(actual) && GRADE_ORDER.indexOf(actual) <= GRADE_ORDER.indexOf(minimum);
}
