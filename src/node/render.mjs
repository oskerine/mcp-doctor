/** Human-readable terminal rendering for an mcp-doctor report. */

function num(value) {
	return typeof value === 'number' ? value.toLocaleString('en-US') : '-';
}

function renderCalls(report) {
	const summary = report.summary;
	const calls = report.callProbes || [];
	const lines = [
		'',
		`Response payload probes (${calls.length} call(s) · ` +
			`~${num(summary.responseTokens || 0)} response tokens · ` +
			`${num(summary.responseBytes || 0)} bytes · ` +
			`tools/list schemas ~${num(summary.tokens || 0)} tokens):`,
	];
	if (!calls.length) {
		lines.push('  no safe zero-argument read-only tools were called');
		return lines;
	}
	const header = ['SERVER', 'TOOL', '~SCHEMA', '~RESPONSE', 'BYTES', 'LATENCY', 'STATUS'];
	const schemaByServer = new Map(
		report.servers.map((server) => [
			String(server.name),
			new Map((server.tools || []).map((tool) => [String(tool.name), tool.tokens])),
		]),
	);
	const rows = calls.map((call) => {
		const server = call.server === null || call.server === undefined ? '-' : String(call.server);
		const schema = schemaByServer.get(server)?.get(String(call.tool));
		return [
			server,
			String(call.tool),
			num(schema),
			num(call.responseTokens),
			num(call.responseBytes),
			typeof call.latencyMs === 'number' ? `${Math.round(call.latencyMs)} ms` : '-',
			call.isError ? 'error' : 'ok',
		];
	});
	const widths = header.map((name, i) => Math.max(name.length, ...rows.map((row) => row[i].length)));
	widths[0] = Math.min(widths[0], 32);
	widths[1] = Math.min(widths[1], 32);
	const fmt = (row) =>
		row.map((cell, i) => (i < 2 ? cell.slice(0, widths[i]).padEnd(widths[i]) : cell.padStart(widths[i]))).join('  ').trimEnd();
	lines.push(fmt(header));
	lines.push(widths.map((width) => '-'.repeat(width)).join('  '));
	for (const row of rows) lines.push(fmt(row));
	for (const call of calls) {
		if (call.isError && call.error) {
			const server = call.server === null || call.server === undefined ? '' : `${call.server} / `;
			lines.push(`  ! ${server}${call.tool}: ${call.error}`);
		}
	}
	for (const server of report.servers) {
		if (server.callProbes && server.callProbes.length) {
			lines.push(
				`  ${server.name}: tools/list ~${num(server.tokens)} tokens, ` +
					`responses ~${num(server.responseTokens)} tokens (${server.callProbes.length} call(s))`,
			);
		}
	}
	return lines;
}

export function renderText(report) {
	const summary = report.summary;
	const lines = [];
	if (summary.servers === 0) {
		lines.push('mcp-doctor: no MCP server configurations found.');
		for (const warning of report.warnings || []) lines.push(`  warning: ${warning}`);
		lines.push('Looked at project configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, .codex/config.toml)');
		lines.push('and user configs (~/.claude.json, ~/.cursor/mcp.json, ~/.codex/config.toml, Claude Desktop).');
		return lines.join('\n');
	}
	lines.push(
		`mcp-doctor · ${summary.servers} server(s) · ${summary.tools} tool(s) · ` +
			`~${summary.tokens.toLocaleString('en-US')} tokens before your first prompt`,
	);
	if (summary.grade === 'N/A') lines.push('Grade: not computed (probes skipped)');
	else lines.push(`Grade: ${summary.grade} (${summary.score}/100)`);
	lines.push('');

	const header = ['SERVER', 'TRANSPORT', 'TOOLS', '~TOKENS', 'LATENCY', 'STATUS'];
	const rows = report.servers.map((server) => [
		String(server.name),
		String(server.transport),
		String(server.toolCount || 0),
		typeof server.tokens === 'number' ? server.tokens.toLocaleString('en-US') : '-',
		typeof server.latencyMs === 'number' ? `${Math.round(server.latencyMs)} ms` : '-',
		String(server.status),
	]);
	const widths = header.map((name, i) => Math.max(name.length, ...rows.map((row) => row[i].length), 0));
	widths[0] = Math.min(widths[0], 32);
	const fmt = (row) =>
		row.map((cell, i) => (i === 0 ? cell.slice(0, widths[i]).padEnd(widths[i]) : cell.padStart(widths[i]))).join('  ').trimEnd();
	lines.push(fmt(header));
	lines.push(widths.map((width) => '-'.repeat(width)).join('  '));
	for (const row of rows) lines.push(fmt(row));

	if ('callProbes' in report) lines.push(...renderCalls(report));

	const failed = report.servers.filter((server) => server.status === 'error');
	if (failed.length) {
		lines.push('', 'Server errors:');
		for (const server of failed) lines.push(`  ! ${server.name}: ${server.error || 'probe failed'}`);
	}
	const findings = report.findings || [];
	if (findings.length) {
		lines.push('', `Findings (${findings.length}):`);
		for (const finding of findings.slice(0, 20)) {
			const tool = finding.tool ? ` / ${finding.tool}` : '';
			lines.push(
				`  [${String(finding.severity).toUpperCase()}] ${finding.rule_id} ${finding.server}${tool}: ${finding.message}`,
			);
			if (finding.evidence) lines.push(`      evidence: ${finding.evidence}`);
		}
		if (findings.length > 20) lines.push(`  ... and ${findings.length - 20} more`);
	} else if (summary.probed) {
		lines.push('', 'No suspicious tool descriptions or tool-name collisions detected.');
	}
	if (report.gradeReasons && report.gradeReasons.length) {
		lines.push('', 'Grade factors:');
		for (const reason of report.gradeReasons) lines.push(`  ${reason}`);
	}
	if (report.warnings && report.warnings.length) {
		lines.push('', 'Warnings:');
		for (const warning of report.warnings) lines.push(`  - ${warning}`);
	}
	lines.push(
		'',
		'Token counts are approximate (serialized tool definitions, about 4 chars per token).',
		'Disable unused MCP servers to cut context cost; review any high finding before trusting a server.',
	);
	return lines.join('\n');
}
