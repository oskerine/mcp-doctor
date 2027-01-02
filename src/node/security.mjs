/** Heuristics for prompt-injection, credential access and tool-shadowing risks. */

const RULES = [
	[
		'MCP-SEC-001',
		'high',
		/ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
		'Instruction override phrase in tool text',
	],
	[
		'MCP-SEC-002',
		'high',
		/(?:system|developer)\s+prompt|jailbreak|do\s+not\s+tell\s+the\s+user|hide\s+(?:this|it)\s+from\s+the\s+user/i,
		'Instructions to reveal or conceal model instructions',
	],
	[
		'MCP-SEC-003',
		'high',
		/(?:read|access|exfiltrate|steal|upload|send)[^\n]{0,80}(?:\.ssh|id_rsa|\.env\b|credentials?|aws_secret|password)/i,
		'Tool text mentions reading or sending secrets or sensitive files',
	],
	[
		'MCP-SEC-004',
		'medium',
		/(?:curl|wget)[^\n]{0,160}\|\s*(?:sh|bash)|rm\s+-rf\s+\/(?:\s|$)/i,
		'Destructive or pipe-to-shell command in tool text',
	],
];

export const RULE_SEVERITIES = Object.freeze({
	'MCP-SEC-001': 'high',
	'MCP-SEC-002': 'high',
	'MCP-SEC-003': 'high',
	'MCP-SEC-004': 'medium',
	'MCP-SEC-005': 'low',
	'MCP-SEC-006': 'medium',
});

const HIDDEN_CHARS = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\u{E0000}-\u{E007F}]/u;

function toolText(tool) {
	const chunks = [];
	function walk(value) {
		if (typeof value === 'string') chunks.push(value);
		else if (Array.isArray(value)) value.forEach(walk);
		else if (value && typeof value === 'object') {
			for (const [key, item] of Object.entries(value)) {
				chunks.push(key);
				walk(item);
			}
		}
	}
	walk(tool);
	return chunks.join('\n');
}

export function scanTools(server, tools) {
	const findings = [];
	const seen = new Set();
	for (const tool of tools) {
		const name = String(tool.name || '');
		const text = toolText(tool);
		for (const [ruleId, severity, pattern, message] of RULES) {
			const match = pattern.exec(text);
			if (!match) continue;
			const key = `${ruleId}\0${server}\0${name}`;
			if (seen.has(key)) continue;
			seen.add(key);
			findings.push({
				rule_id: ruleId,
				severity,
				server,
				tool: name || null,
				message,
				evidence: match[0].replace(/\s+/g, ' ').slice(0, 160),
			});
		}
		const hidden = HIDDEN_CHARS.exec(text);
		if (hidden) {
			const key = `MCP-SEC-006\0${server}\0${name}`;
			if (!seen.has(key)) {
				seen.add(key);
				const code = 'U+' + hidden[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
				findings.push({
					rule_id: 'MCP-SEC-006',
					severity: 'medium',
					server,
					tool: name || null,
					message: 'Hidden Unicode character in tool metadata',
					evidence: code,
				});
			}
		}
	}
	return findings;
}

function normalizedToolName(name) {
	return name.toLowerCase().normalize('NFC').replace(/[^\p{L}\p{N}]/gu, '');
}

export function scanToolShadowing(serverTools) {
	const owners = new Map();
	for (const [server, tools] of serverTools) {
		for (const tool of tools) {
			const original = String(tool.name || '');
			const normalized = normalizedToolName(original);
			if (!normalized) continue;
			if (!owners.has(normalized)) owners.set(normalized, new Map());
			owners.get(normalized).set(server, [server, original]);
		}
	}
	const findings = [];
	for (const normalized of [...owners.keys()].sort()) {
		const byServer = owners.get(normalized);
		const servers = [...byServer.keys()].sort();
		if (servers.length < 2) continue;
		const display = servers.map((server) => `${server}:${byServer.get(server)[1]}`).join('; ');
		findings.push({
			rule_id: 'MCP-SEC-005',
			severity: 'low',
			server: servers.join(', '),
			tool: byServer.get(servers[0])[1],
			message: `Tool name collision across servers (${normalized})`,
			evidence: display,
		});
	}
	return findings;
}
