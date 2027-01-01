import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { TextDecoder } from 'node:util';
import { isStandardHttpUrl, redactUrl } from './redact.mjs';

/** Read JSON / JSONC / common TOML configs used by Claude Code, Cursor, Codex, Claude Desktop and Zed. */

const VAR_RE = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

function publicUrl(url) {
	if (!isStandardHttpUrl(url)) return redactUrl(url);
	try {
		const parsed = new URL(url);
		return parsed.origin + parsed.pathname;
	} catch {
		return redactUrl(url);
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

export function stripJsonc(text) {
	return stripTrailingCommas(stripJsoncComments(text));
}

function stripJsoncComments(text) {
	let out = '';
	let inString = false;
	let escape = false;
	for (let i = 0; i < text.length; i++) {
		const ch = text[i];
		if (inString) {
			out += ch;
			if (escape) escape = false;
			else if (ch === '\\') escape = true;
			else if (ch === '"') inString = false;
			continue;
		}
		if (ch === '"') {
			inString = true;
			out += ch;
			continue;
		}
		if (ch === '/' && i + 1 < text.length) {
			const next = text[i + 1];
			if (next === '/') {
				i += 2;
				while (i < text.length && text[i] !== '\n' && text[i] !== '\r') i++;
				i--;
				continue;
			}
			if (next === '*') {
				i += 2;
				while (i + 1 < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++;
				i++;
				out += ' ';
				continue;
			}
		}
		out += ch;
	}
	return out;
}

function stripTrailingCommas(text) {
	let out = '';
	let inString = false;
	let escape = false;
	for (let i = 0; i < text.length; i++) {
		const ch = text[i];
		if (inString) {
			out += ch;
			if (escape) escape = false;
			else if (ch === '\\') escape = true;
			else if (ch === '"') inString = false;
			continue;
		}
		if (ch === '"') {
			inString = true;
			out += ch;
			continue;
		}
		if (ch === ',') {
			let j = i + 1;
			while (j < text.length && ' \t\r\n'.includes(text[j])) j++;
			if (j < text.length && (text[j] === '}' || text[j] === ']')) continue;
		}
		out += ch;
	}
	return out;
}

export function parseJsonc(text) {
	return JSON.parse(stripJsonc(text));
}

export function expandConfigValue(value, { cwd, home, env = process.env } = {}) {
	const expanded = String(value).replace(VAR_RE, (match, name) => {
		if (Object.prototype.hasOwnProperty.call(env, name) && env[name] !== undefined) {
			return String(env[name]);
		}
		if (name === 'CLAUDE_PROJECT_DIR') return String(cwd);
		return match;
	});
	if (expanded === '~') return home;
	if (expanded.startsWith('~/') || expanded.startsWith('~\\')) {
		return path.join(home, expanded.slice(2));
	}
	return expanded;
}

function expandServer(server, { cwd, home }) {
	if (server.command) server.command = expandConfigValue(server.command, { cwd, home });
	if (Array.isArray(server.args)) {
		server.args = server.args.map((arg) => expandConfigValue(arg, { cwd, home }));
	}
	if (server.env && typeof server.env === 'object') {
		const env = {};
		for (const [key, value] of Object.entries(server.env)) {
			env[key] = expandConfigValue(value, { cwd, home });
		}
		server.env = env;
	}
	if (server.cwd) server.cwd = expandConfigValue(server.cwd, { cwd, home });
	return server;
}

function isDisabled(raw) {
	return raw && typeof raw === 'object' && !Array.isArray(raw) && (raw.disabled === true || raw.enabled === false);
}

function serverFromEntry(name, raw, source, scope) {
	if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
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

function bracketsBalanced(text) {
	let depthSquare = 0;
	let depthCurly = 0;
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
			if (ch === '[') depthSquare++;
			else if (ch === ']') depthSquare--;
			else if (ch === '{') depthCurly++;
			else if (ch === '}') depthCurly--;
		}
	}
	return depthSquare === 0 && depthCurly === 0 && !single && !double;
}

function logicalTomlStatements(text) {
	const statements = [];
	let buffer = '';
	for (const raw of text.split(/\r?\n/)) {
		const line = stripTomlComment(raw);
		buffer = buffer ? `${buffer}\n${line}` : line;
		if (bracketsBalanced(buffer)) {
			if (buffer.trim()) statements.push(buffer.trim());
			buffer = '';
		}
	}
	if (buffer.trim()) statements.push(buffer.trim());
	return statements;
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
		return splitTopLevel(inner)
			.map((part) => part.trim())
			.filter(Boolean)
			.map(parseTomlValue);
	}
	if (value.startsWith('{') && value.endsWith('}')) {
		const obj = {};
		const inner = value.slice(1, -1).trim();
		if (!inner) return obj;
		for (const part of splitTopLevel(inner)) {
			const trimmed = part.trim();
			if (!trimmed) continue;
			const pair = splitKeyValue(trimmed);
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
	for (const statement of logicalTomlStatements(text)) {
		const header = /^\[([^\]]+)\]$/.exec(statement);
		if (header) {
			target = root;
			for (const part of header[1].split('.')) {
				const key = unquote(part.trim());
				if (!target[key] || typeof target[key] !== 'object') target[key] = {};
				target = target[key];
			}
			continue;
		}
		const pair = splitKeyValue(statement);
		if (pair && target) target[unquote(pair[0])] = parseTomlValue(pair[1]);
	}
	return root;
}

function normalizeProjectPath(raw, cwd) {
	const expanded = String(raw).replace(/^~(?=$|[\\/])/, os.homedir());
	const resolved = path.isAbsolute(expanded) ? expanded : path.join(cwd, expanded);
	try {
		return fs.realpathSync(resolved);
	} catch {
		return path.resolve(resolved);
	}
}

function projectMatchesCwd(projectKey, cwd) {
	const project = normalizeProjectPath(projectKey, cwd);
	let cwdResolved = cwd;
	try {
		cwdResolved = fs.realpathSync(cwd);
	} catch {
		cwdResolved = path.resolve(cwd);
	}
	if (project === cwdResolved) return true;
	const relative = path.relative(project, cwdResolved);
	return relative !== '' && !relative.startsWith('..') && !path.isAbsolute(relative);
}

function selectProjects(projects, cwd, allProjects) {
	const items = Object.entries(projects);
	if (allProjects) return items;
	const matches = [];
	for (const [key, value] of items) {
		if (projectMatchesCwd(key, cwd)) {
			matches.push([key, value, normalizeProjectPath(key, cwd).split(path.sep).length]);
		}
	}
	if (!matches.length) return [];
	const best = Math.max(...matches.map((item) => item[2]));
	return matches.filter((item) => item[2] === best).map(([key, value]) => [key, value]);
}

function collectBlock(block, { source, scope, filePath, cwd, home, servers, warnings }) {
	if (!block || typeof block !== 'object' || Array.isArray(block)) {
		warnings.push(filePath + ': invalid configuration: servers must be an object');
		return;
	}
	for (const [name, raw] of Object.entries(block)) {
		if (isDisabled(raw)) continue;
		const server = serverFromEntry(name, raw, source, scope);
		if (server) servers.push(expandServer(server, { cwd, home }));
		else warnings.push(`${filePath}: invalid server entry ${JSON.stringify(name)}`);
	}
}

function readJson(filePath, scope, { cwd, home, allProjects }) {
	const servers = [];
	const warnings = [];
	let text;
	try {
		text = fs.readFileSync(filePath, 'utf8');
	} catch (error) {
		return { servers, warnings: [filePath + ': ' + error.message] };
	}
	let data;
	try {
		data = parseJsonc(text);
	} catch {
		return { servers, warnings: [filePath + ': invalid JSON configuration'] };
	}
	if (!data || typeof data !== 'object' || Array.isArray(data)) {
		return { servers, warnings: [`${filePath}: expected a JSON object`] };
	}
	const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
	let block = {};
	for (const key of ['mcpServers', 'servers', 'context_servers']) {
		if (Object.hasOwn(data, key) && !isObject(data[key])) {
			warnings.push(filePath + ": invalid configuration: '" + key + "' must be an object");
		}
	}
	for (const key of ['mcpServers', 'servers', 'context_servers']) {
		const candidate = data[key];
		if (Object.hasOwn(data, key) && isObject(candidate) && Object.keys(candidate).length) {
			block = candidate;
			break;
		}
	}
	collectBlock(block, {
		source: String(filePath),
		scope,
		filePath,
		cwd,
		home,
		servers,
		warnings,
	});
	if (data.projects && typeof data.projects === 'object' && !Array.isArray(data.projects)) {
		for (const [projectPath, project] of selectProjects(data.projects, cwd, allProjects)) {
			if (!project || typeof project !== 'object') continue;
			if (!Object.hasOwn(project, 'mcpServers')) continue;
			collectBlock(project.mcpServers, {
				source: String(filePath),
				scope: `project:${projectPath}`,
				filePath,
				cwd,
				home,
				servers,
				warnings,
			});
		}
	}
	return { servers, warnings };
}

function readToml(filePath, scope, { cwd, home }) {
	const servers = [];
	const warnings = [];
	let data;
	try {
		const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(fs.readFileSync(filePath));
		data = parseToml(text);
	} catch (error) {
		const message = error.code === 'ERR_ENCODING_INVALID_ENCODED_DATA' ? 'not valid UTF-8' : error.message;
		return { servers, warnings: [`${filePath}: ${message}`] };
	}
	const block = data.mcp_servers || data.mcpServers || {};
	if (!block || typeof block !== 'object' || Array.isArray(block)) {
		return { servers, warnings: [`${filePath}: expected [mcp_servers.<name>] tables`] };
	}
	collectBlock(block, {
		source: String(filePath),
		scope,
		filePath,
		cwd,
		home,
		servers,
		warnings,
	});
	return { servers, warnings };
}

export function readConfigFile(filePath, scope = 'project', options = {}) {
	const cwd = path.resolve(options.cwd || process.cwd());
	const home = path.resolve(options.home || os.homedir());
	const allProjects = Boolean(options.allProjects);
	if (path.extname(filePath).toLowerCase() === '.toml') return readToml(filePath, scope, { cwd, home });
	return readJson(filePath, scope, { cwd, home, allProjects });
}

export function claudeDesktopConfigPath(home) {
	if (process.platform === 'darwin') {
		return path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
	}
	if (process.platform === 'win32') {
		return path.join(home, 'AppData', 'Roaming', 'Claude', 'claude_desktop_config.json');
	}
	return path.join(home, '.config', 'Claude', 'claude_desktop_config.json');
}

export function zedSettingsPath(home) {
	if (process.platform === 'darwin' || process.platform === 'linux') {
		return path.join(home, '.config', 'zed', 'settings.json');
	}
	return path.join(home, 'AppData', 'Roaming', 'Zed', 'settings.json');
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
		[claudeDesktopConfigPath(home), 'user'],
		[zedSettingsPath(home), 'user'],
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
	allProjects = false,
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
		const result = readConfigFile(filePath, scope, { cwd: cwdPath, home: homePath, allProjects });
		servers.push(...result.servers);
		warnings.push(...result.warnings);
	}
	return { servers: dedupe(servers), warnings, files: filesRead };
}
