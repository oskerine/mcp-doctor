/** Analyze configured MCP servers and produce a JSON-safe report. */
import { publicServer } from './config.mjs';
import { probeServer } from './probe.mjs';
import { scanTools, scanToolShadowing } from './security.mjs';
import { toolTokens } from './tokens.mjs';
import { applySeverityOverrides } from './overrides.mjs';
import { errorEntry, measureCall, planServerCalls } from './calls.mjs';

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

async function serverResult(cfg, probe, timeoutMs, planner = null) {
	const result = probe
		? await probeServer(cfg, timeoutMs, planner)
		: { status: 'not-probed', error: null, tools: [], initializeMs: null, toolsMs: null, latencyMs: null };
	const ok = result.status === 'ok';
	const tokens = ok ? result.tools.reduce((sum, tool) => sum + toolTokens(tool), 0) : null;
	const findings = ok ? scanTools(cfg.name, result.tools) : [];
	const server = {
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
	return [server, result];
}

export async function analyzeServers(
	configs,
	{
		probe = true,
		timeoutMs = 3000,
		warnings = [],
		files = [],
		severityOverrides = {},
		probeCalls = false,
		callSpecs = [],
	} = {},
) {
	const specs = [...callSpecs];
	const measureResponses = probe && (probeCalls || specs.length > 0);
	const names = new Set(configs.map((cfg) => cfg.name));
	const plans = new Map();
	const plannerFor = (index, cfg) => (tools) => {
		const explicit = [];
		const toolNames = new Set(tools.map((tool) => String(tool.name || '')));
		specs.forEach((spec, specIndex) => {
			if (spec.server !== null && spec.server === cfg.name) {
				explicit.push({
					tool: spec.tool,
					arguments: spec.arguments,
					source: 'call',
					missing: !toolNames.has(spec.tool),
					specIndexes: [specIndex],
				});
			} else if (toolNames.has(spec.label) && (spec.server === null || !names.has(spec.server))) {
				explicit.push({
					tool: spec.label,
					arguments: spec.arguments,
					source: 'call',
					missing: false,
					specIndexes: [specIndex],
				});
			}
		});
		const plan = planServerCalls(tools, probeCalls, explicit);
		plans.set(index, plan);
		return plan;
	};
	const servers = [];
	const probes = [];
	for (const [index, cfg] of configs.entries()) {
		const [server, result] = await serverResult(
			cfg,
			probe,
			timeoutMs,
			measureResponses ? plannerFor(index, cfg) : null,
		);
		servers.push(server);
		probes.push(result);
	}
	const allCalls = [];
	if (measureResponses) {
		const matched = new Set();
		configs.forEach((cfg, index) => {
			const server = servers[index];
			const probeResult = probes[index];
			const entries = [];
			if (probeResult.status === 'ok') {
				const plan = plans.get(index) || [];
				const outcomes = probeResult.callOutcomes || [];
				plan.forEach((planned, i) => {
					entries.push(measureCall(cfg.name, planned, i < outcomes.length ? outcomes[i] : null));
					for (const specIndex of planned.specIndexes) matched.add(specIndex);
				});
			} else {
				specs.forEach((spec, specIndex) => {
					if (spec.server !== null && spec.server === cfg.name) {
						entries.push(
							measureCall(
								cfg.name,
								{ tool: spec.tool, arguments: spec.arguments, source: 'call-unavailable', missing: false },
								null,
							),
						);
						matched.add(specIndex);
					}
				});
			}
			server.callProbes = entries;
			server.responseTokens = entries.reduce((sum, entry) => sum + entry.responseTokens, 0);
			server.responseBytes = entries.reduce((sum, entry) => sum + entry.responseBytes, 0);
			allCalls.push(...entries);
		});
		specs.forEach((spec, specIndex) => {
			if (matched.has(specIndex)) return;
			if (spec.server !== null && !names.has(spec.server)) {
				allCalls.push(errorEntry(spec.server, spec.tool, spec.arguments, `server not found: ${spec.server}`));
			} else {
				allCalls.push(errorEntry(null, spec.label, spec.arguments, `tool not found: ${spec.label}`));
			}
		});
	}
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
	const report = {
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
	if (measureResponses) {
		report.callProbes = allCalls;
		report.summary.callProbes = allCalls.length;
		report.summary.responseTokens = allCalls.reduce((sum, entry) => sum + entry.responseTokens, 0);
		report.summary.responseBytes = allCalls.reduce((sum, entry) => sum + entry.responseBytes, 0);
		report.summary.callErrors = allCalls.filter((entry) => entry.isError).length;
	}
	return report;
}

export function meetsGrade(actual, minimum) {
	return GRADE_ORDER.includes(actual) && GRADE_ORDER.indexOf(actual) <= GRADE_ORDER.indexOf(minimum);
}
