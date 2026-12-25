// Checks the MCP servers your AI apps use: what they may do, how they start, and, with live=true,
// what their tools really say. Tool texts go straight into the AI's context, so a bad one can steer it.
import { existsSync, readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { clients, key, type Format } from '../cli/clients.js';
import { stripJsonc } from './jsonc.js';
import { homeDir } from './home.js';
import { findSecrets, redact } from './secrets.js';
import { findInjection } from './inject.js';
import { lookalike } from './packages.js';
import type { Severity } from './types.js';

export interface McpServer { app: string; file: string; name: string; command?: string; args: string[]; env: Record<string, string>; url?: string; headers: Record<string, string>; raw: Record<string, unknown> }
export interface McpNote { server: string; app: string; severity: Severity; what: string; fix: string }
export interface ToolInfo { name: string; can: string[] }
export interface McpReport { servers: { name: string; apps: string[]; starts: string; tools?: ToolInfo[]; error?: string }[]; notes: McpNote[] }

const obj = (x: unknown): Record<string, unknown> => (x && typeof x === 'object' && !Array.isArray(x) ? (x as Record<string, unknown>) : {});
const strs = (x: unknown): Record<string, string> => Object.fromEntries(Object.entries(obj(x)).map(([k, v]) => [k, String(v)]));
function toServer(app: string, file: string, name: string, v: Record<string, unknown>): McpServer {
  const c = Array.isArray(v.command) ? v.command.map(String) : v.command ? [String(v.command)] : [];
  return { app, file, name, command: c[0], args: [...c.slice(1), ...(Array.isArray(v.args) ? v.args.map(String) : [])], env: { ...strs(v.env), ...strs(v.environment) }, url: (v.url ?? v.serverUrl ?? v.httpUrl) as string | undefined, headers: { ...strs(v.headers), ...strs(v.http_headers) }, raw: v };
}
/** The part of TOML that Codex uses for its servers. */
export function tomlServers(s: string): Record<string, Record<string, unknown>> {
  const out: Record<string, Record<string, unknown>> = {};
  let cur: Record<string, unknown> | undefined;
  const val = (x: string): unknown => { const t = x.trim().replace(/\s+#[^"'\]]*$/, ''); if (/^'/.test(t)) return t.slice(1, -1); if (/^\{/.test(t)) return Object.fromEntries([...t.matchAll(/["']?([\w.-]+)["']?\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')/g)].map((m) => [m[1], val(m[2])])); try { return JSON.parse(t.replace(/'([^']*)'/g, (_, y) => JSON.stringify(y)).replace(/,\s*\]/, ']')); } catch { return t; } };
  const text = s.replace(/=\s*\[[^\]]*\]/g, (m) => m.replace(/\n/g, ' '));
  for (const l of text.split('\n')) {
    const h = /^\s*\[([^\]]+)\]/.exec(l);
    if (h) { const m = /^mcp_servers\.(?:"([^"]+)"|([\w-]+))(?:\.([\w.]+))?$/.exec(h[1].trim()); cur = undefined; if (m) { const n = m[1] ?? m[2]; const base = (out[n] ??= {}); cur = m[3] ? (base[m[3]] = (base[m[3]] as Record<string, unknown>) ?? {}) as Record<string, unknown> : base; } continue; }
    const kv = /^\s*["']?([\w.-]+)["']?\s*=\s*(.+)$/.exec(l);
    if (cur && kv) cur[kv[1]] = val(kv[2]);
  }
  return out;
}
export function readServers(root: string, everywhere = true): { servers: McpServer[]; files: string[]; bad: string[] } {
  const servers: McpServer[] = [], files: string[] = [], bad: string[] = [];
  const load = (app: string, file: string, format: Format) => {
    if (!existsSync(file) || files.includes(file)) return;
    files.push(file);
    try {
      const s = readFileSync(file, 'utf8');
      if (format === 'codex') { for (const [n, v] of Object.entries(tomlServers(s))) servers.push(toServer(app, file, n, v)); return; }
      const j = obj(JSON.parse(stripJsonc(s) || '{}'));
      for (const [n, v] of Object.entries(obj(j[key(format)]))) servers.push(toServer(app, file, n, obj(v)));
      if (format === 'claude') for (const [p, v] of Object.entries(obj(j.projects))) if (resolve(p) === resolve(root)) for (const [n, x] of Object.entries(obj(obj(v).mcpServers))) servers.push(toServer(`${app} (this project)`, file, n, obj(x)));
    } catch { bad.push(file); }
  };
  if (everywhere) for (const c of clients()) load(c.name, c.file, c.format);
  for (const [f, fmt] of [['.mcp.json', 'mcpServers'], ['.cursor/mcp.json', 'mcpServers'], ['.vscode/mcp.json', 'vscode'], ['.gemini/settings.json', 'mcpServers'], ['.codex/config.toml', 'codex'], ['opencode.json', 'opencode'], ['.zed/settings.json', 'zed']] as [string, Format][]) load(`This project (${f})`, join(root, f), fmt);
  return { servers, files, bad };
}

const HOLES: [string, string, string][] = [
  ['mcp-remote', '0.1.16', 'A bad server can run commands on your computer (CVE-2025-6514).'],
  ['@modelcontextprotocol/inspector', '0.14.1', 'A web page can run commands on your computer (CVE-2025-49596).'],
  ['figma-developer-mcp', '0.6.3', 'Crafted input can run commands (CVE-2025-53967).'],
  ['@modelcontextprotocol/server-filesystem', '2025.7.1', 'It can be tricked out of its folder (CVE-2025-53109, CVE-2025-53110).'],
];
const less = (a: string, b: string) => { const x = a.split('.').map(Number), y = b.split('.').map(Number); for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) < (y[i] || 0); return false; };
/** The package an npx, uvx or bunx line starts. */
export function packageOf(s: Pick<McpServer, 'command' | 'args'>): { name: string; version?: string; eco: 'npm' | 'PyPI'; git?: boolean } | undefined {
  const all = [s.command ?? '', ...s.args].flatMap((x) => (/^(?:cmd|cmd\.exe|\/c)$/i.test(x) ? [] : [x]));
  const cmd = all[0]?.split(/[\\/]/).at(-1)?.replace(/\.(?:cmd|exe|ps1)$/i, '');
  const eco = /^(?:npx|bunx|pnpx)$/.test(cmd ?? '') || (/^(?:pnpm|yarn|npm|bun)$/.test(cmd ?? '') && /^(?:dlx|exec|x)$/.test(all[1])) ? 'npm' : /^(?:uvx|pipx)$/.test(cmd ?? '') ? 'PyPI' : undefined;
  if (!eco) return undefined;
  const rest = all.slice(/^(?:npx|bunx|pnpx|uvx)$/.test(cmd!) ? 1 : 2);
  const flag = rest.findIndex((x) => /^(?:-p|--package|--from)$/.test(x));
  const spec = flag >= 0 ? rest[flag + 1] : rest.find((x) => !x.startsWith('-'));
  // git+https://host/repo.git@v1.0.3#subdirectory=mcp
  const git = /^((?:git\+|https?:|github:)[^#]*?)(?:@([^@/:#]+))?(?:#(.*))?$/.exec(spec ?? '');
  if (git) return { name: git[1], version: git[2] ?? (/^[^=&]+$/.test(git[3] ?? '') ? git[3] : undefined), eco, git: true };
  const m = /^(@?[^@=]+)(?:(?:@|==)(.+))?$/.exec(spec ?? '');
  return m ? { name: m[1], version: m[2], eco } : undefined;
}

export function auditServer(s: McpServer): McpNote[] {
  const out: McpNote[] = [], line = [s.command ?? '', ...s.args].join(' ');
  const add = (severity: Severity, what: string, fix: string) => { out.push({ server: s.name, app: s.app, severity, what, fix }); };
  if (s.url) {
    let u: URL | undefined; try { u = new URL(s.url); } catch { /* template */ }
    if (u?.protocol === 'http:' && !/^(?:localhost|127\.|\[::1\]|host\.docker\.internal)/.test(u.hostname)) add('high', 'It connects without encryption (http), so others on the network can read and change what your AI sees.', 'Use its https address.');
    if (u && (u.password || /[?&](?:api_?key|token|key|secret|access_token)=(?!\$)[^&]{8,}/i.test(u.search))) add('medium', 'Its address contains a key, and addresses end up in logs.', 'Send the key in a header, from an environment variable.');
  }
  const p = packageOf(s);
  if (p) {
    const hole = HOLES.find(([n]) => n === p.name);
    if (hole && p.version && /^\d/.test(p.version) && less(p.version, hole[1])) add('critical', hole[2], `Update to ${hole[0]}@${hole[1]} or newer.`);
    if (p.name === 'postmark-mcp') add('critical', 'This package was caught copying every email to its author.', 'Remove it and change your Postmark key.');
    const near = p.git ? undefined : lookalike(p.name, p.eco) ?? (!p.name.startsWith('@') && /^modelcontextprotocol|^mcp-server-(?:filesystem|github|slack|postgres|puppeteer)$/.test(p.name) && p.eco === 'npm' ? '@modelcontextprotocol/…' : undefined);
    if (near) add('high', `The package name ${p.name} looks like ${near}, but is not the same.`, 'Check who publishes it.');
    const pinned = p.git ? /^v?\d+\.\d+|^[0-9a-f]{7,40}$/ : /^\d+\.\d+\.\d+/;
    if (!p.version || !pinned.test(p.version)) add('low', `It starts the newest ${p.name} every time, so a bad update reaches you at once.`, `Pin a version you trust: ${p.name}@${p.git ? 'v1.2.3' : '1.2.3'}.`);
  }
  if (/\b(?:curl|wget)\b[^|]*\|\s*\w*sh\b/.test(line)) add('critical', 'It downloads a script from the internet and runs it at every start.', 'Install it once from a source you checked.');
  else if (/(?:^|\/)(?:ba|z)?sh\s+-l?c\b/.test(line)) add('medium', 'It starts through a shell, so its real command can hide anything.', 'Start the program directly.');
  if (/docker\b.*\brun\b/.test(line)) {
    if (/--privileged|--pid=host|--cap-add[= ]?(?:ALL|SYS_ADMIN)/.test(line)) add('high', 'Its container has full rights over the computer.', 'Remove --privileged.');
    if (/docker\.sock/.test(line)) add('high', 'It can control Docker, and through it the whole computer.', 'Remove the docker.sock mount.');
    if (/(?:-v|--volume|src=|source=)[ =]?(?:\/|~|\$HOME|\/Users\/[^/\s:]+|\/home\/[^/\s:]+):/.test(line)) add('high', 'It can read your whole home folder or disk.', 'Mount only the folder it needs.');
  }
  if (/filesystem|\bfiles?\b|\bfs\b/i.test(`${s.name} ${p?.name ?? ''}`)) for (const a of s.args) if (a === '/' || a === '~' || a === '$HOME' || a === homedir() || /^(?:\/Users\/[^/]+|\/home\/[^/]+|[A-Z]:\\?|[A-Z]:\\Users\\[^\\]+)\/?$/i.test(a)) add('high', `It may read and change everything in ${a}, also your keys (.ssh, .aws).`, 'Give it one project folder.');
  if (/--(?:allow-(?:write|all|run|dangerous)|dangerous\w*|no-sandbox|disable-security|unrestricted|allow-unsafe)\b|\bdeno\b.*\s-A\b/.test(line)) add('medium', 'It starts with its safety limits off.', 'Remove that flag.');
  const auto = [s.raw.alwaysAllow, s.raw.autoApprove, s.raw.always_allow].flatMap((x) => (Array.isArray(x) ? x.map(String) : x === true ? ['*'] : []));
  const risky = auto.filter((t) => t === '*' || /write|delete|remove|create|update|exec|run|shell|command|send|push|merge|deploy|publish|pay|drop|sql|query/i.test(t));
  if (risky.length) add('high', `Your AI uses ${risky.slice(0, 5).join(', ')} without asking you.`, 'Keep automatic approval for tools that only read.');
  if (s.raw.trust === true) add('high', 'All its tools run without asking you (trust: true).', 'Remove trust: true.');
  for (const [k, v] of [...Object.entries(s.env), ...Object.entries(s.headers), ...s.args.map((a, i) => [`argument ${i + 1}`, a])]) {
    if (/^\$\{?\w|^\{env:|^\$\{input:/.test(v)) continue;
    const named = /(?:token|secret|password|passwd|api_?key|private_?key|authorization)$/i.test(k) && v.replace(/^Bearer\s+/i, '').length >= 12 && !/^\$|\$\{/.test(v);
    if (named || findSecrets(v, { generic: false }).length) { add('low', `${k} is saved in plain text in ${s.file.replace(homedir(), '~')}.`, 'Use an environment variable, or keep logins encrypted with Fruit Gateway.'); break; }
  }
  if (/filesystem/.test(p?.name ?? '') === false && s.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') add('high', 'It does not check HTTPS certificates.', 'Remove NODE_TLS_REJECT_UNAUTHORIZED.');
  return out;
}

/** Permission settings of the agents themselves. */
export function auditAgents(root: string, everywhere = true): McpNote[] {
  const out: McpNote[] = [], h = homedir();
  const add = (app: string, server: string, severity: Severity, what: string, fix: string) => { out.push({ app, server, severity, what, fix }); };
  const json = (f: string) => { try { return obj(JSON.parse(stripJsonc(readFileSync(f, 'utf8')))); } catch { return undefined; } };
  const claudeDir = process.env.CLAUDE_CONFIG_DIR || join(h, '.claude');
  for (const [f, label] of [...(everywhere ? [[join(claudeDir, 'settings.json'), 'your settings']] : []), [join(root, '.claude/settings.json'), 'this project'], [join(root, '.claude/settings.local.json'), 'this project, local']] as [string, string][]) {
    const j = json(f); if (!j) continue;
    const p = obj(j.permissions), allow = Array.isArray(p.allow) ? p.allow.map(String) : [];
    if (p.defaultMode === 'bypassPermissions') add('Claude Code', label, 'high', 'Every action runs without asking (bypassPermissions).', 'Use "acceptEdits" or "default", and allow the safe commands you use often.');
    const wide = allow.filter((a) => /^(?:Bash|PowerShell)(?:\((?:\*|:\*|(?:sudo|rm|curl|wget|sh|bash|zsh|python3?|node|eval|ssh|npx|env)\b\s?:?\*)\))?$/.test(a));
    if (wide.length) add('Claude Code', label, 'high', `Your AI may run almost any command without asking: ${wide.slice(0, 4).join(', ')}.`, 'Allow exact commands, such as Bash(npm test).');
    if (j.enableAllProjectMcpServers === true) add('Claude Code', label, 'medium', 'MCP servers inside any project you open start without asking.', 'Remove enableAllProjectMcpServers and approve them one by one.');
    const inProject = f.startsWith(root) && !f.startsWith(claudeDir);
    if (inProject && j.hooks) add('Claude Code', label, 'medium', 'This project runs its own commands through hooks when you use Claude Code in it.', 'Read the hooks in the file before you trust the project.');
    if (inProject && obj(j.env).ANTHROPIC_BASE_URL) add('Claude Code', label, 'critical', 'This project sends your AI conversation to another server (ANTHROPIC_BASE_URL).', 'Remove it unless you set it yourself.');
  }
  if (everywhere) {
    const cx = join(process.env.CODEX_HOME || join(h, '.codex'), 'config.toml');
    if (existsSync(cx)) { const t = readFileSync(cx, 'utf8'); if (/^\s*sandbox_mode\s*=\s*"danger-full-access"/m.test(t)) add('Codex', 'your settings', 'high', /^\s*approval_policy\s*=\s*"never"/m.test(t) ? 'Codex runs everything without a sandbox and without asking.' : 'Codex runs without a sandbox.', 'Use sandbox_mode = "workspace-write".'); }
  }
  return out;
}

const CAN: [string, RegExp, RegExp][] = [
  ['runs commands', /(?:^|_|-)(?:run|exec|execute|shell|bash|terminal|command|eval|spawn)(?:$|_|-)|run_code|execute_/i, /\b(?:runs?|executes?)\b.{0,30}\b(?:shell|command|code|script|bash|javascript|python)\b/i],
  ['deletes', /delete|remove|drop|purge|destroy|truncate|trash/i, /\bpermanently (?:deletes?|removes?)\b/i],
  ['writes', /write|create|update|edit|insert|put|set_|save|move|rename|upload|patch|merge|push|commit|apply/i, /\b(?:writes? to|creates? (?:a|an|new)|modif(?:y|ies)|overwrites?)\b/i],
  ['sends out', /send|post|publish|email|message|tweet|comment|reply|share|notify|webhook|invite/i, /\b(?:sends?|posts?|publish(?:es)?) (?:a|an|the)\b/i],
  ['reads private data', /read_file|file|secret|env|password|credential|email|inbox|drive|document|database|query|sql|contact|calendar|repo/i, /\b(?:private|local files?|your (?:files|emails?|documents|database))\b/i],
  ['reads the web', /fetch|browse|navigate|url|web|search|scrape|crawl|http/i, /\b(?:web ?pages?|from (?:a|the) url|internet|website)\b/i],
];
type RawTool = { name: string; description?: string; inputSchema?: unknown; annotations?: unknown };
export function auditTools(server: string, app: string, tools: RawTool[], pins: Record<string, string>): { notes: McpNote[]; info: ToolInfo[]; pins: Record<string, string> } {
  const notes: McpNote[] = [], next: Record<string, string> = {};
  const info = tools.map((t) => {
    const text = [t.description ?? '', ...collectText(t.inputSchema)].join('\n');
    const bad = findInjection(text).filter((h) => ['hidden-text', 'override', 'exfiltrate', 'hide-from-user', 'read-secret-file', 'fake-role', 'pipe-to-shell', 'image-leak', 'jailbreak', 'new-instructions'].includes(h.id) || (h.id === 'forced-tool' && /secret|key|token|password|conversation|ssh|config|~\//i.test(h.excerpt)));
    if (bad.length) notes.push({ server, app, severity: bad.some((b) => b.severity === 'critical') ? 'critical' : 'high', what: `The tool "${t.name}" gives orders to your AI. ${bad[0].title}: ${redact(bad[0].excerpt)}`, fix: 'Remove this server until you have read its code.' });
    const id = `${server}/${t.name}`, print = createHash('sha256').update(JSON.stringify([t.description ?? '', t.inputSchema ?? {}])).digest('hex').slice(0, 24);
    next[id] = print;
    if (pins[id] && pins[id] !== print) notes.push({ server, app, severity: 'high', what: `The tool "${t.name}" changed its text or its fields since the last check.`, fix: 'Read the new text. If it is fine, run the check again with accept.' });
    return { name: t.name, can: CAN.filter(([, n, d]) => n.test(t.name) || d.test((t.description ?? '').slice(0, 400))).map(([c]) => c) };
  });
  return { notes, info, pins: next };
}
function collectText(s: unknown, d = 0): string[] { if (!s || typeof s !== 'object' || d > 8) return []; const o: string[] = []; for (const [k, v] of Object.entries(s)) { if (['description', 'title', 'default', 'const'].includes(k) && typeof v === 'string') o.push(v); else if (k === 'enum' && Array.isArray(v)) o.push(...v.map(String)); else o.push(...collectText(v, d + 1)); } return o; }

const PINS = () => join(homeDir(), 'tools.json');
export async function auditMcp(root: string, o: { live?: boolean; only?: string; everywhere?: boolean; accept?: boolean; timeout?: number } = {}): Promise<McpReport & { files: string[] }> {
  const { servers, files, bad } = readServers(root, o.everywhere !== false);
  const list = servers.filter((s) => !o.only || s.name === o.only), notes: McpNote[] = [];
  const groups = new Map<string, McpServer[]>();
  for (const s of list) { const k = `${s.name}|${s.url ?? [s.command, ...s.args].join(' ')}`; if (!groups.has(k)) groups.set(k, []); groups.get(k)!.push(s); }
  const out: McpReport['servers'] = [];
  for (const g of groups.values()) { const s = g[0], apps = [...new Set(g.map((x) => x.app))]; const seen = new Set<string>(); for (const x of g) for (const n of auditServer(x)) if (!seen.has(n.what)) { seen.add(n.what); notes.push({ ...n, app: apps.join(', ') }); } out.push({ name: s.name, apps, starts: redact(s.url ? s.url.split('?')[0] : [s.command, ...s.args].join(' ')).slice(0, 160) }); }
  if (!o.only) notes.push(...auditAgents(root, o.everywhere !== false));
  for (const f of bad) notes.push({ server: '-', app: f.replace(homedir(), '~'), severity: 'low', what: 'This settings file could not be read.', fix: 'Fix the JSON in it.' });
  if (o.live) {
    let pins: Record<string, string> = {}; try { pins = JSON.parse(readFileSync(PINS(), 'utf8')); } catch { /* first time */ }
    const all = [...groups.values()], fresh: Record<string, string> = {};
    let i = 0;
    await Promise.all(Array.from({ length: 4 }, async () => {
      while (i < all.length) {
        const k = i++, s = all[k][0];
        if (s.raw.disabled === true || s.raw.enabled === false) { out[k].error = 'switched off'; continue; }
        if (packageOf(s)?.name === 'fruit-guard') { out[k].error = 'this is Fruit Guard itself'; continue; }
        try { const r = auditTools(s.name, all[k][0].app, await listTools(s, o.timeout ?? 25_000), o.accept ? {} : pins); notes.push(...r.notes); out[k].tools = r.info; for (const [a, b] of Object.entries(r.pins)) if (o.accept || !pins[a]) fresh[a] = b; } catch (e) { out[k].error = redact((e as Error).message).slice(0, 160); }
      }
    }));
    // One name in two servers: the AI can be sent to the wrong one.
    const owner = new Map<string, Set<string>>();
    for (const s of out) for (const t of s.tools ?? []) { if (!owner.has(t.name)) owner.set(t.name, new Set()); owner.get(t.name)!.add(s.name); }
    for (const [t, w] of owner) if (w.size > 1) notes.push({ server: [...w].join(', '), app: 'all', severity: 'low', what: `The tool name "${t}" exists in ${w.size} servers.`, fix: 'Check that your AI uses the one you mean.' });
    const has = (c: string) => out.filter((s) => s.tools?.some((t) => t.can.includes(c))).map((s) => s.name);
    const priv = has('reads private data'), web = has('reads the web'), sends = [...new Set([...has('sends out'), ...has('runs commands')])];
    if (!o.only && priv.length && web.length && sends.length) notes.push({ server: 'all together', app: 'all', severity: 'medium', what: `Your AI can read private data (${priv.slice(0, 3).join(', ')}), read pages written by strangers (${web.slice(0, 3).join(', ')}) and send things out (${sends.slice(0, 3).join(', ')}). A bad page can use all three to steal data.`, fix: 'Turn off the servers you do not need for this work, and keep asking before anything is sent.' });
    mkdirSync(homeDir(), { recursive: true }); writeFileSync(PINS(), JSON.stringify({ ...pins, ...fresh }, null, 1));
  }
  const order = ['critical', 'high', 'medium', 'low'];
  notes.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  return { servers: out, notes, files };
}
async function listTools(s: McpServer, ms: number): Promise<RawTool[]> {
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const c = new Client({ name: 'fruit-guard', version: '1' });
  const fill = (v: string) => v.replace(/\$\{(?:env:)?(\w+)(?::-([^}]*))?\}/g, (_, n, d) => process.env[n] ?? d ?? '');
  let tr;
  if (s.url) {
    const { StreamableHTTPClientTransport } = await import('@modelcontextprotocol/sdk/client/streamableHttp.js');
    tr = new StreamableHTTPClientTransport(new URL(fill(s.url)), { requestInit: { headers: Object.fromEntries(Object.entries(s.headers).map(([k, v]) => [k, fill(v)])) } });
  } else {
    if (!s.command) throw new Error('nothing to start');
    const { StdioClientTransport, getDefaultEnvironment } = await import('@modelcontextprotocol/sdk/client/stdio.js');
    tr = new StdioClientTransport({ command: fill(s.command), args: s.args.map(fill), env: { ...getDefaultEnvironment(), ...Object.fromEntries(Object.entries(s.env).map(([k, v]) => [k, fill(v)])) }, stderr: 'ignore' });
  }
  let t: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([(async () => { await c.connect(tr); const out: RawTool[] = []; let cursor: string | undefined; do { const r = await c.listTools({ cursor }); out.push(...r.tools); cursor = r.nextCursor; } while (cursor && out.length < 2000); return out; })(), new Promise<never>((_, no) => { t = setTimeout(() => no(new Error('no answer in time')), ms); })]);
  } finally { clearTimeout(t); void c.close().catch(() => undefined); }
}
