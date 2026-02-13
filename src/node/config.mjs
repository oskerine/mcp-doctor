import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** Read JSON / common TOML configs used by Claude Code, Cursor and Codex. */

function publicUrl(url) {
	try {
		const parsed = new URL(url);
		return parsed.origin + parsed.pathname;
	} catch {
		return '<invalid url>';
	}
}

export function publicServer(entry) {
	const out = {
		name: entry.name,
		source: entry.source,
		scope: entry.scope,
		transport: entry.transport,
	};
	if (entry.command) out.command = entry.command;
	if (entry.url) out.endpoint = publicUrl(entry.url);
	return out;
}

function serverFromEntry(name, raw, source, scope) {
	if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
	if (raw.disabled === true || raw.enabled === false) return null;
	const urlRaw = raw.url ?? raw.serverUrl;
	const url = typeof urlRaw === 'string' && urlRaw.trim() ? urlRaw.trim() : null;
	const command = typeof raw.command === 'string' && raw.command.trim() ? raw.command.trim() : null;
	if (command) {
		let args = [];
		if (Array.isArray(raw.args)) args = raw.args.map(String);
		else if (typeof raw.args === 'string') args = [raw.args];
		const env = {};
		if (raw.env && typeof raw.env === 'object' && !Array.isArray(raw.env)) {
			for (const [key, value] of Object.entries(raw.env)) env[key] = String(value);
		}
		return {
			name,
			source,
			scope,
			transport: 'stdio',
			command,
			args,
			env,
			cwd: typeof raw.cwd === 'string' ? raw.cwd : undefined,
		};
	}
	if (url) {
		const headers = {};
		if (raw.headers && typeof raw.headers === 'object' && !Array.isArray(raw.headers)) {
			for (const [key, value] of Object.entries(raw.headers)) headers[key] = String(value);
		}
		return { name, source, scope, transport: 'http', url, headers };
	}
	return null;
}

function unquote(value) {
	const text = value.trim();
	if (text.startsWith('"') && text.endsWith('"')) {
		try {
			return JSON.parse(text);
		} catch {
			return text.slice(1, -1);
		}
	}
	if (text.startsWith("'") && text.endsWith("'")) return text.slice(1, -1);
	return text;
}

function stripTomlComment(line) {
	let single = false;
	let double = false;
	let escaped = false;
	for (let i = 0; i < line.length; i++) {
		const ch = line[i];
		if (double && escaped) {
			escaped = false;
			continue;
		}
		if (double && ch === '\\') {
			escaped = true;
			continue;
		}
		if (!double && ch === "'") single = !single;
		else if (!single && ch === '"') double = !double;
		else if (!single && !double && ch === '#') return line.slice(0, i);
	}
	return line;
}

function splitTopLevel(text) {
	const parts = [];
	let start = 0;
	let depth = 0;
	let single = false;
	let double = false;
	let escaped = false;
	for (let i = 0; i < text.length; i++) {
		const ch = text[i];
		if (double && escaped) {
			escaped = false;
			continue;
		}
		if (double && ch === '\\') {
			escaped = true;
			continue;
		}
		if (!double && ch === "'") single = !single;
		else if (!single && ch === '"') double = !double;
		else if (!single && !double) {
			if (ch === '[' || ch === '{') depth++;
			if (ch === ']' || ch === '}') depth--;
			if (ch === ',' && depth === 0) {
				parts.push(text.slice(start, i));
				start = i + 1;
			}
		}
	}
	parts.push(text.slice(start));
	return parts;
}

function splitKeyValue(text) {
	let depth = 0;
	let single = false;
	let double = false;
	let escaped = false;
	for (let i = 0; i < text.length; i++) {
		const ch = text[i];
		if (double && escaped) {
			escaped = false;
			continue;
		}
		if (double && ch === '\\') {
			escaped = true;
			continue;
		}
		if (!double && ch === "'") single = !single;
		else if (!single && ch === '"') double = !double;
		else if (!single && !double) {
			if (ch === '[' || ch === '{') depth++;
			if (ch === ']' || ch === '}') depth--;
			if (ch === '=' && depth === 0) return [text.slice(0, i), text.slice(i + 1)];
		}
	}
	return null;
}

function parseTomlValue(raw) {
	const value = raw.trim();
	if (value.startsWith('"') && value.endsWith('"')) {
		try {
			return JSON.parse(value);
		} catch {
			return value.slice(1, -1);
		}
	}
	if (value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1);
	if (value.startsWith('[') && value.endsWith(']')) {
		const inner = value.slice(1, -1).trim();
		if (!inner) return [];
		return splitTopLevel(inner).map(parseTomlValue);
	}
	if (value.startsWith('{') && value.endsWith('}')) {
		const obj = {};
		const inner = value.slice(1, -1).trim();
		if (!inner) return obj;
		for (const part of splitTopLevel(inner)) {
			const pair = splitKeyValue(part);
			if (pair) obj[unquote(pair[0])] = parseTomlValue(pair[1]);
		}
		return obj;
	}
	if (value === 'true') return true;
	if (value === 'false') return false;
	if (value !== '' && Number.isFinite(Number(value))) return Number(value);
	return value;
}

function parseToml(text) {
	const root = {};
	let target = root;
	for (const raw of text.split(/\r?\n/)) {
		const line = stripTomlComment(raw).trim();
		if (!line) continue;
		const header = /^\[([^\]]+)\]$/.exec(line);
		if (header) {
			target = root;
			for (const part of header[1].split('.')) {
				const key = unquote(part.trim());
				if (!target[key] || typeof target[key] !== 'object') target[key] = {};
				target = target[key];
			}
			continue;
		}
		const pair = splitKeyValue(line);
		if (pair && target) target[unquote(pair[0])] = parseTomlValue(pair[1]);
	}
	return root;
}

function readJson(filePath, scope) {
	const servers = [];
	const warnings = [];
	let data;
	try {
		data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
	} catch (error) {
		return { servers, warnings: [`${filePath}: ${error.message}`] };
	}
	if (!data || typeof data !== 'object' || Array.isArray(data)) {
		return { servers, warnings: [`${filePath}: expected a JSON object`] };
	}
	const block = data.mcpServers || data.servers || {};
	if (block && typeof block === 'object' && !Array.isArray(block)) {
		for (const [name, raw] of Object.entries(block)) {
			const server = serverFromEntry(name, raw, String(filePath), scope);
			if (server) servers.push(server);
			else warnings.push(`${filePath}: invalid server entry ${JSON.stringify(name)}`);
		}
	}
	if (data.projects && typeof data.projects === 'object' && !Array.isArray(data.projects)) {
		for (const [projectPath, project] of Object.entries(data.projects)) {
			if (!project || typeof project !== 'object') continue;
			const projectBlock = project.mcpServers;
			if (!projectBlock || typeof projectBlock !== 'object' || Array.isArray(projectBlock)) {
				continue;
			}
			for (const [name, raw] of Object.entries(projectBlock)) {
				const server = serverFromEntry(
					name,
					raw,
					String(filePath),
					`project:${projectPath}`,
				);
				if (server) servers.push(server);
				else warnings.push(`${filePath}: invalid server entry ${JSON.stringify(name)}`);
			}
		}
	}
	return { servers, warnings };
}

function readToml(filePath, scope) {
	const servers = [];
	const warnings = [];
	let data;
	try {
		data = parseToml(fs.readFileSync(filePath, 'utf8'));
	} catch (error) {
		return { servers, warnings: [`${filePath}: ${error.message}`] };
	}
	const block = data.mcp_servers || data.mcpServers || {};
	if (!block || typeof block !== 'object' || Array.isArray(block)) {
		return { servers, warnings: [`${filePath}: expected [mcp_servers.<name>] tables`] };
	}
	for (const [name, raw] of Object.entries(block)) {
		const server = serverFromEntry(name, raw, String(filePath), scope);
		if (server) servers.push(server);
		else warnings.push(`${filePath}: invalid server entry ${JSON.stringify(name)}`);
	}
	return { servers, warnings };
}

export function readConfigFile(filePath, scope = 'project') {
	if (path.extname(filePath).toLowerCase() === '.toml') return readToml(filePath, scope);
	return readJson(filePath, scope);
}

function autoCandidates(cwd, home) {
	return [
		[path.join(cwd, '.mcp.json'), 'project'],
		[path.join(cwd, '.cursor', 'mcp.json'), 'project'],
		[path.join(cwd, '.vscode', 'mcp.json'), 'project'],
		[path.join(cwd, '.codex', 'config.toml'), 'project'],
		[path.join(home, '.claude.json'), 'user'],
		[path.join(home, '.claude', 'settings.json'), 'user'],
		[path.join(home, '.cursor', 'mcp.json'), 'user'],
		[path.join(home, '.codex', 'config.toml'), 'user'],
	];
}

function dedupe(servers) {
	const unique = new Map();
	for (const server of servers) {
		const key = JSON.stringify([server.name, server.transport, server.command || null, server.args || [], server.url || null]);
		const existing = unique.get(key);
		if (!existing) {
			unique.set(key, { ...server });
			continue;
		}
		if (!existing.source.split(', ').includes(server.source)) {
			existing.source = `${existing.source}, ${server.source}`;
		}
		if (!existing.scope.split(', ').includes(server.scope)) {
			existing.scope = `${existing.scope}, ${server.scope}`;
		}
	}
	return [...unique.values()].sort((a, b) => {
		const byName = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
		return byName || a.source.localeCompare(b.source);
	});
}

export function loadServers({
	explicit = [],
	cwd = process.cwd(),
	home = os.homedir(),
} = {}) {
	const cwdPath = path.resolve(cwd);
	const homePath = path.resolve(home);
	const files = [];
	if (explicit.length) {
		for (const rawPath of explicit) {
			const resolved = path.resolve(rawPath.replace(/^~(?=$|[\\/])/, homePath));
			if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
				for (const [rel, scope] of [
					['.mcp.json', 'project'],
					['.cursor/mcp.json', 'project'],
					['.vscode/mcp.json', 'project'],
					['.codex/config.toml', 'project'],
				]) {
					const candidate = path.join(resolved, rel);
					if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) files.push([candidate, scope]);
				}
			} else {
				files.push([resolved, 'explicit']);
			}
		}
	} else {
		for (const [candidate, scope] of autoCandidates(cwdPath, homePath)) {
			if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) files.push([candidate, scope]);
		}
	}
	const servers = [];
	const warnings = [];
	const filesRead = [];
	const seenFiles = new Set();
	for (const [filePath, scope] of files) {
		const resolved = fs.existsSync(filePath) ? fs.realpathSync(filePath) : path.resolve(filePath);
		if (seenFiles.has(resolved)) continue;
		seenFiles.add(resolved);
		if (!fs.existsSync(filePath)) {
			warnings.push(`config not found: ${filePath}`);
			continue;
		}
		filesRead.push(resolved);
		const result = readConfigFile(filePath, scope);
		servers.push(...result.servers);
		warnings.push(...result.warnings);
	}
	return { servers: dedupe(servers), warnings, files: filesRead };
}
