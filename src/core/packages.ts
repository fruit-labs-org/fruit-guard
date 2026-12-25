// Checks packages before they are installed: invented names, look-alikes, brand-new packages and
// known holes. AI tools sometimes invent package names, and attackers register those names.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Severity } from './types.js';

export type Eco = 'npm' | 'PyPI';
export interface Pkg { name: string; version?: string; eco: Eco; from?: string }
export interface PkgNote { pkg: string; severity: Severity; what: string; fix: string }

const POPULAR: Record<Eco, string[]> = {
  npm: 'react react-dom next vue svelte angular express lodash axios chalk commander debug moment dayjs date-fns uuid typescript eslint prettier webpack vite esbuild rollup babel jest vitest mocha chai cypress playwright puppeteer tailwindcss postcss autoprefixer sass zod yup joi ajv prisma drizzle-orm mongoose sequelize typeorm knex pg mysql mysql2 sqlite3 redis ioredis mongodb cors helmet morgan body-parser cookie-parser dotenv jsonwebtoken bcrypt bcryptjs passport nodemailer socket.io ws graphql apollo-server fastify koa hono nestjs cross-env nodemon concurrently rimraf glob fs-extra semver yargs inquirer ora colors classnames clsx styled-components framer-motion three d3 chart.js recharts zustand redux react-redux react-router react-router-dom react-query swr formik react-hook-form i18next marked highlight.js sharp multer stripe firebase firebase-admin aws-sdk openai langchain cheerio jsdom request node-fetch got undici rxjs tslib core-js electron husky lint-staged turbo pm2 crypto-js electron-builder discord.js telegraf'.split(' '),
  PyPI: 'requests numpy pandas flask django fastapi pydantic sqlalchemy pytest scipy matplotlib scikit-learn tensorflow torch transformers openai anthropic langchain beautifulsoup4 lxml pillow opencv-python selenium playwright celery redis psycopg2 psycopg2-binary pymongo boto3 botocore urllib3 cryptography pyjwt bcrypt passlib uvicorn gunicorn jinja2 click typer rich httpx aiohttp python-dotenv pyyaml setuptools wheel pip virtualenv black flake8 mypy ruff streamlit gradio huggingface-hub tiktoken colorama tqdm python-dateutil pytz markdown paramiko scrapy'.split(' '),
};
/** Packages that belong together with a popular one but are not the same thing. */
const BAD: Record<string, string> = { 'npm:postmark-mcp': 'It was caught copying every email to its author.', 'npm:crossenv': 'It stole environment variables. The real one is cross-env.', 'npm:event-stream@3.3.6': 'This version stole Bitcoin wallets.', 'npm:ua-parser-js@0.7.29': 'This version installed a miner.', 'npm:node-ipc@10.1.1': 'This version deleted files.', 'npm:node-ipc@10.1.2': 'This version deleted files.', 'PyPI:colourama': 'It replaced copied wallet addresses. The real one is colorama.', 'PyPI:ctx': 'It stole environment variables.' };

export function distance(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 2) return 9;
  let prev2: number[] = [], prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) cur[j] = Math.min(cur[j], prev2[j - 2] + 1);
    }
    prev2 = prev; prev = cur;
  }
  return prev[b.length];
}
export function lookalike(name: string, eco: Eco): string | undefined {
  const n = name.toLowerCase();
  if (POPULAR[eco].includes(n) || n.startsWith('@')) return undefined;
  const flat = (x: string) => x.replace(/[-_.]/g, '');
  return POPULAR[eco].find((p) => p.length >= 5 && ((flat(p) === flat(n) && p !== n) || (p.length >= 6 && distance(n, p) === 1)));
}
export function offline(p: Pkg): PkgNote[] {
  const out: PkgNote[] = [], id = p.name + (p.version ? `@${p.version}` : '');
  const bad = BAD[`${p.eco}:${p.name}`] ?? BAD[`${p.eco}:${p.name}@${p.version}`];
  if (bad) out.push({ pkg: id, severity: 'critical', what: `Known bad package. ${bad}`, fix: 'Remove it now, and change every secret this machine had access to.' });
  if (p.version && /^(?:https?:|git\+|git:|github:|file:\/\/)/.test(p.version) && !/#[0-9a-f]{40}$/.test(p.version)) out.push({ pkg: p.name, severity: 'medium', what: 'Installed from an address, not from the registry, so its code can change at any time.', fix: 'Use a registry version, or pin a full commit hash.' });
  if (p.version && /^(?:\*|latest|x)$/.test(p.version)) out.push({ pkg: p.name, severity: 'low', what: 'Any version is accepted, also a bad one published tomorrow.', fix: 'Write a version range and commit the lock file.' });
  return out;
}

export function readManifests(root: string): Pkg[] {
  const out: Pkg[] = [], read = (f: string) => (existsSync(join(root, f)) ? readFileSync(join(root, f), 'utf8') : undefined);
  const pj = read('package.json');
  if (pj) {
    let j: Record<string, Record<string, string>>;
    try { j = JSON.parse(pj); } catch { j = {}; }
    let lock: { packages?: Record<string, { version?: string }> } = {};
    try { lock = JSON.parse(read('package-lock.json') ?? '{}'); } catch { /* unreadable */ }
    for (const k of ['dependencies', 'devDependencies', 'optionalDependencies']) for (const [name, v] of Object.entries(j[k] ?? {})) if (typeof v === 'string' && !/^(?:workspace|file|link|portal|npm|catalog):/.test(v)) out.push({ name, eco: 'npm', version: lock.packages?.[`node_modules/${name}`]?.version ?? v, from: 'package.json' });
    // Everything the lock file pulls in counts too: most known holes are deep down.
    const have = new Set(out.map((p) => `${p.name}@${p.version}`));
    for (const [k, v] of Object.entries(lock.packages ?? {})) { const name = k.split('node_modules/').at(-1); if (name && v.version && !have.has(`${name}@${v.version}`)) { have.add(`${name}@${v.version}`); out.push({ name, eco: 'npm', version: v.version, from: 'package-lock.json' }); } }
  }
  for (const f of ['requirements.txt', 'requirements-dev.txt', 'requirements.in']) for (const l of (read(f) ?? '').split('\n')) { const m = /^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:==\s*([\w.]+))?/.exec(l); if (m) out.push({ name: m[1].toLowerCase(), version: m[2], eco: 'PyPI', from: f }); }
  const pp = read('pyproject.toml');
  const deps = pp && /^dependencies\s*=\s*\[([\s\S]*?)^\]/m.exec(pp)?.[1];
  if (deps) for (const m of deps.matchAll(/["']([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:==\s*([\w.]+))?/g)) out.push({ name: m[1].toLowerCase(), version: m[2], eco: 'PyPI', from: 'pyproject.toml' });
  return out;
}

const exact = (v?: string) => (v && /^\d+\.\d+/.test(v) && !/[\s<>=|*^~]/.test(v) ? v : undefined);
async function pool<T, R>(list: T[], n: number, f: (x: T) => Promise<R>): Promise<R[]> { const out: R[] = []; let i = 0; await Promise.all(Array.from({ length: Math.min(n, list.length) }, async () => { while (i < list.length) { const k = i++; out[k] = await f(list[k]); } })); return out; }
const get = (u: string, init?: RequestInit) => fetch(u, { ...init, signal: AbortSignal.timeout(12_000), headers: { 'user-agent': 'fruit-guard', ...(init?.headers ?? {}) } });

/** Asks the registry (does it exist, how old is it) and osv.dev (known holes). Sends only names and versions. */
export async function online(pkgs: Pkg[], opts: { registry?: boolean } = {}): Promise<{ notes: PkgNote[]; errors: string[] }> {
  const notes: PkgNote[] = [], errors: string[] = [];
  if (opts.registry !== false) await pool(pkgs.filter((p) => p.from !== 'package-lock.json').slice(0, 200), 10, async (p) => {
    const near = lookalike(p.name, p.eco);
    try {
      const r = await get(p.eco === 'npm' ? `https://registry.npmjs.org/${p.name.replace('/', '%2f')}` : `https://pypi.org/pypi/${encodeURIComponent(p.name)}/json`);
      if (r.status === 404) { await r.body?.cancel(); if (p.name.startsWith('@')) notes.push({ pkg: p.name, severity: 'medium', what: 'Not in the public registry. It is private, or it does not exist.', fix: 'If it is not yours, do not install it.' }); else notes.push({ pkg: p.name, severity: 'high', what: `This package does not exist on ${p.eco}. The name may be invented. An attacker can register it and wait.`, fix: near ? `Did you mean ${near}?` : 'Look for the real package, and do not install this name.' }); return; }
      if (!r.ok) { errors.push(`${p.name}: registry answered ${r.status}`); await r.body?.cancel(); return; }
      const j = (await r.json()) as { time?: { created?: string }; releases?: Record<string, { upload_time_iso_8601?: string }[]> };
      const born = p.eco === 'npm' ? j.time?.created : Object.values(j.releases ?? {}).flat().map((x) => x.upload_time_iso_8601).filter(Boolean).sort()[0];
      const days = born ? (Date.now() - Date.parse(born)) / 86_400_000 : 1e9;
      let weekly = Infinity;
      if (p.eco === 'npm' && (near || days < 60)) { const d = await get(`https://api.npmjs.org/downloads/point/last-week/${p.name}`); if (d.ok) weekly = ((await d.json()) as { downloads?: number }).downloads ?? 0; else await d.body?.cancel(); }
      if (near && (p.eco === 'PyPI' ? days < 730 : weekly < 20_000)) notes.push({ pkg: p.name, severity: 'high', what: `The name is almost the same as the popular ${near}${weekly < Infinity ? `, but it has only ${weekly.toLocaleString('en')} downloads a week` : ''}.`, fix: `Use ${near} unless you are sure.` });
      else if (days < 30 && !(weekly > 50_000 && weekly < Infinity)) notes.push({ pkg: p.name, severity: 'medium', what: `Brand new: first published ${Math.max(0, Math.round(days))} days ago.`, fix: 'Read its code and check who made it before you install it.' });
    } catch (e) { errors.push(`${p.name}: ${(e as Error).message}`); }
  });
  const known = pkgs.filter((p) => exact(p.version));
  const ids = new Map<string, string[]>();
  for (let i = 0; i < known.length; i += 500) {
    const part = known.slice(i, i + 500);
    try {
      const r = await get('https://api.osv.dev/v1/querybatch', { method: 'POST', body: JSON.stringify({ queries: part.map((p) => ({ package: { name: p.name, ecosystem: p.eco }, version: exact(p.version) })) }) });
      if (!r.ok) throw new Error(`osv.dev answered ${r.status}`);
      ((await r.json()) as { results: { vulns?: { id: string }[] }[] }).results.forEach((x, k) => { if (x.vulns?.length) ids.set(`${part[k].name}@${part[k].version}`, x.vulns.map((v) => v.id)); });
    } catch (e) { errors.push((e as Error).message); }
  }
  await pool([...ids].slice(0, 60), 8, async ([pkg, list]) => {
    let sev: Severity = 'medium', text = '', fixed = '';
    const name = pkg.slice(0, pkg.lastIndexOf('@'));
    for (const v of await pool(list.slice(0, 6), 3, async (id) => { try { const r = await get(`https://api.osv.dev/v1/vulns/${id}`); return r.ok ? ((await r.json()) as { summary?: string; database_specific?: { severity?: string }; affected?: { package?: { name: string }; ranges?: { events: { fixed?: string }[] }[] }[] }) : undefined; } catch { return undefined; } })) {
      if (!v) continue;
      const s = ({ CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', LOW: 'low' } as Record<string, Severity>)[v.database_specific?.severity ?? ''] ?? 'medium';
      const order = ['critical', 'high', 'medium', 'low'];
      if (!text || order.indexOf(s) < order.indexOf(sev)) { sev = s; text = v.summary ?? ''; }
      for (const a of v.affected ?? []) if (a.package?.name.toLowerCase() === name.toLowerCase()) for (const r of a.ranges ?? []) for (const e of r.events) if (e.fixed && (!fixed || cmp(e.fixed, fixed) > 0) && cmp(e.fixed, pkg.slice(name.length + 1)) > 0) fixed = e.fixed;
    }
    notes.push({ pkg, severity: sev, what: `${list.length} known hole${list.length > 1 ? 's' : ''}: ${(text || 'see the report').replace(/\s+/g, ' ').slice(0, 140)} (${list.slice(0, 3).join(', ')}${list.length > 3 ? ', …' : ''})`, fix: fixed ? `Update to ${fixed} or newer.` : `See https://osv.dev/${list[0]}` });
  });
  return { notes, errors: [...new Set(errors)] };
}
function cmp(a: string, b: string): number { const x = a.split(/[.-]/).map(Number), y = b.split(/[.-]/).map(Number); for (let i = 0; i < 4; i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d; } return 0; }
