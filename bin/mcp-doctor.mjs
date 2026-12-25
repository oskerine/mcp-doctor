#!/usr/bin/env node
/** mcp-doctor CLI: audit local MCP server configs for tokens, safety and latency. */
import process from 'node:process';
import path from 'node:path';
import { analyzeServers, GRADE_ORDER, meetsGrade } from '../src/node/analyze.mjs';
import { loadServers } from '../src/node/config.mjs';
import { renderText } from '../src/node/render.mjs';
import { loadSeverityOverrides } from '../src/node/overrides.mjs';
import { CallSpecError, parseCallSpec } from '../src/node/calls.mjs';

const VERSION = '0.2.0';
const USAGE = `Usage: mcp-doctor [scan] [options]

Audit local MCP server configs for context-token cost, suspicious tool
descriptions and slow responses. Reads Claude Code, Claude Desktop, Codex,
Cursor and VS Code configs.

Options:
  --config PATH       Read this config file or directory (repeatable)
  --json              Print the machine-readable JSON report
  --no-probe          List configured servers without launching or calling them
  --timeout-ms N      Total probe timeout per server in ms (default: 3000)
  --cwd PATH          Project directory to inspect (default: cwd)
  --home PATH         Home directory to inspect (default: home)
  --all-projects      Load MCP servers from every project in ~/.claude.json
  --min-grade A|B|C|D|F  Exit 1 when the overall grade is below this
  --probe-calls       Also call tools with no required arguments and
                      readOnlyHint=true, and measure response payload tokens
  --call SPEC         Call one tool and measure its response payload (repeatable):
                      server:tool, server:tool={"key":"val"}, tool or tool={...}
  --version           Print the version
  -h, --help          Show this help
`;

function fail(message, code = 2) {
	process.stderr.write(`mcp-doctor: ${message}\n`);
	process.exit(code);
}

function parseArgs(argv) {
	const options = {
		command: null,
		config: [],
		json: false,
		noProbe: false,
		timeoutMs: 3000,
		cwd: null,
		home: null,
		allProjects: false,
		minGrade: null,
		probeCalls: false,
		calls: [],
	};
	const valueOptions = new Map([
		['--config', 'config'],
		['--timeout-ms', 'timeoutMs'],
		['--cwd', 'cwd'],
		['--home', 'home'],
		['--min-grade', 'minGrade'],
	]);
	for (let i = 0; i < argv.length; i++) {
		let arg = argv[i];
		if (arg === '-h' || arg === '--help') {
			process.stdout.write(USAGE);
			process.exit(0);
		}
		if (arg === '--version') {
			process.stdout.write(VERSION + '\n');
			process.exit(0);
		}
		if (arg === '--json') {
			options.json = true;
			continue;
		}
		if (arg === '--no-probe') {
			options.noProbe = true;
			continue;
		}
		if (arg === '--all-projects') {
			options.allProjects = true;
			continue;
		}
		if (arg === '--probe-calls') {
			options.probeCalls = true;
			continue;
		}
		if (arg === '--call' || arg.startsWith('--call=')) {
			// Keep everything after the first '=' verbatim: JSON arguments contain '='.
			const value = arg.startsWith('--call=') ? arg.slice('--call='.length) : argv[++i];
			if (value === undefined) fail('missing value for --call');
			options.calls.push(value);
			continue;
		}
		if (!arg.startsWith('-') && options.command === null) {
			if (arg !== 'scan') fail(`unknown command: ${arg}\n\n${USAGE}`);
			options.command = arg;
			continue;
		}
		let inlineValue = null;
		const equals = arg.indexOf('=');
		if (equals > 0) {
			inlineValue = arg.slice(equals + 1);
			arg = arg.slice(0, equals);
		}
		if (valueOptions.has(arg)) {
			const key = valueOptions.get(arg);
			const value = inlineValue ?? argv[++i];
			if (value === undefined) fail(`missing value for ${arg}`);
			if (key === 'config') options.config.push(value);
			else if (key === 'timeoutMs') options.timeoutMs = Number(value);
			else options[key] = value;
			continue;
		}
		fail(`unknown option: ${arg}\n\n${USAGE}`);
	}
	if (!Number.isInteger(options.timeoutMs) || options.timeoutMs <= 0) {
		fail('--timeout-ms must be a positive integer');
	}
	if (options.minGrade !== null && !GRADE_ORDER.includes(options.minGrade)) {
		fail(`--min-grade must be one of ${GRADE_ORDER.join(', ')}`);
	}
	options.callSpecs = [];
	for (const spec of options.calls) {
		try {
			options.callSpecs.push(parseCallSpec(spec));
		} catch (error) {
			if (error instanceof CallSpecError) fail(error.message);
			throw error;
		}
	}
	if ((options.probeCalls || options.callSpecs.length) && options.noProbe) {
		fail('--probe-calls and --call cannot be combined with --no-probe');
	}
	return options;
}

async function run(options) {
	const cwd = path.resolve(options.cwd || process.cwd());
	const home = path.resolve(options.home || (process.env.HOME || process.env.USERPROFILE || process.cwd()));
	const loaded = loadServers({
		explicit: options.config,
		cwd,
		home,
		allProjects: options.allProjects,
	});
	let severityOverrides;
	try {
		severityOverrides = loadSeverityOverrides(cwd);
	} catch (error) {
		fail(error && error.message ? error.message : String(error), 2);
	}
	const report = await analyzeServers(loaded.servers, {
		probe: !options.noProbe,
		timeoutMs: options.timeoutMs,
		warnings: loaded.warnings,
		files: loaded.files,
		severityOverrides,
		probeCalls: options.probeCalls,
		callSpecs: options.callSpecs,
	});
	report.cwd = cwd;
	if (options.json) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
	else process.stdout.write(renderText(report) + '\n');
	if (options.minGrade) {
		const grade = String(report.summary.grade);
		if (!GRADE_ORDER.includes(grade) || !meetsGrade(grade, options.minGrade)) {
			process.stderr.write(`mcp-doctor: grade ${grade} is below required ${options.minGrade}\n`);
			return 1;
		}
	}
	return 0;
}

const options = parseArgs(process.argv.slice(2));
try {
	const code = await run(options);
	process.exitCode = code;
} catch (error) {
	fail(error && error.message ? error.message : String(error), 2);
}
