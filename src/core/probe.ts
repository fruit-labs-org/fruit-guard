// Looks at a running website the way a stranger would. Only on your own machine, or on a site
// whose owner says yes by serving /.well-known/fruit-guard.txt. It never changes anything.
import { ATTACKS, type Attack } from './attacks.js';
import { isPrivateHost } from '../shield/patterns.js';
import { redact } from './secrets.js';
import type { Severity } from './types.js';

export interface ProbeNote { severity: Severity; what: string; proof: string; fix: string }
export const CONSENT = 'fruit-guard: allow';
const call = (u: string | URL, init: RequestInit = {}) => fetch(u, { redirect: 'manual', ...init, signal: AbortSignal.timeout(10_000), headers: { 'user-agent': 'fruit-guard-probe', ...(init.headers ?? {}) } });

export async function mayTest(base: URL): Promise<void> {
  if (!/^https?:$/.test(base.protocol)) throw new Error('give a full http or https address');
  if (isPrivateHost(base.hostname) && !/^169\.254\.|metadata/.test(base.hostname)) return;
  let ok = false;
  try { const r = await call(new URL('/.well-known/fruit-guard.txt', base)); ok = r.status === 200 && (await r.text()).split('\n').some((l) => l.trim().toLowerCase() === CONSENT); } catch { /* no */ }
  if (!ok) throw new Error(`${base.host} is not on your own machine, and its owner has not agreed to be tested. If it is your site, serve a text file at ${base.origin}/.well-known/fruit-guard.txt with the line "${CONSENT}", then try again.`);
}

export async function probe(target: string): Promise<{ url: string; checks: number; notes: ProbeNote[] }> {
  const base = new URL(target), notes: ProbeNote[] = [];
  await mayTest(base);
  const add = (severity: Severity, what: string, proof: string, fix: string) => { notes.push({ severity, what, proof: redact(proof).replace(/\s+/g, ' ').slice(0, 160), fix }); };
  let n = 0;
  const at = async (path: string, init?: RequestInit) => { n++; try { return await call(new URL(path, base), init); } catch { return undefined; } };
  const home = await at(base.pathname + base.search);
  if (!home) throw new Error(`no answer from ${base.origin}`);
  const html = await home.text(), h = home.headers, local = isPrivateHost(base.hostname), page = /html/.test(h.get('content-type') ?? '');
  if (page) {
    const csp = h.get('content-security-policy') ?? '';
    if (!csp) add('medium', 'No Content-Security-Policy', 'header missing', 'Start with: default-src \'self\'; object-src \'none\'; base-uri \'self\'; frame-ancestors \'self\'.');
    else if (/script-src[^;]*'unsafe-inline'/.test(csp) && !/nonce-|sha256-|strict-dynamic/.test(csp)) add('low', 'The Content-Security-Policy allows inline scripts', csp, 'Use nonces or hashes for your own scripts.');
    if (!h.get('x-frame-options') && !/frame-ancestors/.test(csp)) add('medium', 'Other sites can put yours in a frame and trick people into clicking', 'no X-Frame-Options, no frame-ancestors', 'Send X-Frame-Options: SAMEORIGIN.');
    if (!h.get('referrer-policy')) add('low', 'No Referrer-Policy', 'header missing', 'Send Referrer-Policy: strict-origin-when-cross-origin.');
  }
  if (h.get('x-content-type-options') !== 'nosniff') add('low', 'Browsers may guess file types', 'no X-Content-Type-Options', 'Send X-Content-Type-Options: nosniff.');
  if (!local && base.protocol === 'https:' && !h.get('strict-transport-security')) add('medium', 'Browsers are not told to stay on HTTPS', 'no Strict-Transport-Security', 'Send Strict-Transport-Security: max-age=31536000.');
  for (const k of ['x-powered-by', 'x-aspnet-version', 'server']) { const v = h.get(k); if (v && (k !== 'server' || /\d/.test(v))) add('low', 'The server tells strangers what it runs', `${k}: ${v}`, 'Remove this header.'); }
  for (const c of h.getSetCookie?.() ?? []) { const name = c.split('=')[0]; if (/sess|token|auth|jwt|sid/i.test(name)) { const miss = [!/;\s*httponly/i.test(c) && 'HttpOnly', !/;\s*secure/i.test(c) && !local && 'Secure', !/;\s*samesite/i.test(c) && 'SameSite'].filter(Boolean); if (miss.length) add('medium', `The login cookie "${name}" is not protected`, `missing ${miss.join(', ')}`, 'Set HttpOnly, Secure and SameSite=Lax.'); } }
  // Files nobody should be able to open. A page that answers 200 to everything is not a finding.
  const nope = await at('/fruit-guard-no-such-page-7f3a'), soft = nope ? (await nope.text()).slice(0, 2000) : '';
  const FILES: [string, RegExp, string][] = [['/.env', /^\s*[A-Z][A-Z0-9_]+\s*=/m, 'settings with secrets'], ['/.env.local', /^\s*[A-Z][A-Z0-9_]+\s*=/m, 'settings with secrets'], ['/.env.production', /^\s*[A-Z][A-Z0-9_]+\s*=/m, 'settings with secrets'], ['/.git/config', /\[core\]|\[remote/, 'the whole git history'], ['/.git/HEAD', /^ref: refs\//, 'the whole git history'], ['/.DS_Store', /Bud1/, 'a list of your files'], ['/package.json', /"(?:dependencies|scripts)"\s*:/, 'your package list'], ['/docker-compose.yml', /^\s*services\s*:/m, 'your server layout'], ['/config.json', /"(?:password|secret|apiKey|api_key|token)"\s*:/i, 'settings with secrets'], ['/backup.sql', /CREATE TABLE|INSERT INTO/i, 'your database'], ['/dump.sql', /CREATE TABLE|INSERT INTO/i, 'your database'], ['/phpinfo.php', /phpinfo\(\)|PHP Version/, 'server details'], ['/server-status', /Apache Server Status/, 'server details'], ['/actuator/env', /"propertySources"/, 'server settings'], ['/.aws/credentials', /aws_access_key_id/, 'cloud keys'], ['/wp-config.php.bak', /DB_PASSWORD/, 'the database password'], ['/@fs/etc/passwd', /root:.*:0:0:/, 'files of the computer (Vite dev server)']];
  await Promise.all(FILES.map(async ([f, re, what]) => { const r = await at(f); if (r?.status !== 200) { await r?.body?.cancel(); return; } const t = (await r.text()).slice(0, 20_000); if (re.test(t) && !/^\s*<!doctype html|^\s*<html/i.test(t) && t.slice(0, 2000) !== soft) add(f === '/package.json' ? 'low' : 'critical', `Everyone can open ${f}: ${what}`, t.split('\n').find((l) => re.test(l)) ?? f, 'Serve only your public folder, and change every secret that was in it.'); }));
  // Behaviour
  const evil = 'https://fruit-guard-test.example';
  const cors = await at(base.pathname, { headers: { origin: evil } }); await cors?.body?.cancel();
  if (cors?.headers.get('access-control-allow-origin') === evil) add(cors.headers.get('access-control-allow-credentials') === 'true' ? 'high' : 'medium', 'Any website may read your answers', `Access-Control-Allow-Origin repeats ${evil}`, 'Allow only the sites you know.');
  const mark = 'fgq7x"><u>', echo = await at(`${base.pathname}?q=${encodeURIComponent(mark)}&search=${encodeURIComponent(mark)}&name=${encodeURIComponent(mark)}`), et = echo ? await echo.text() : '';
  if (et.includes(mark) && /html/.test(echo!.headers.get('content-type') ?? '')) add('high', 'Text from the address is put into the page as HTML (cross-site scripting)', `the page contains ${mark}`, 'Escape it, or use your framework’s normal output.');
  for (const k of ['next', 'url', 'redirect', 'returnTo']) { const r = await at(`${base.pathname}?${k}=${encodeURIComponent(`${evil}/`)}`); const l = r?.headers.get('location'); await r?.body?.cancel(); if (l?.startsWith(evil)) { add('medium', 'Your address can send people to any other site', `?${k}= is followed to ${l}`, 'Only redirect to your own paths.'); break; } }
  const err = await at('/%E0%A4%A'), errT = err ? (await err.text()).slice(0, 5000) : '';
  if (/\bat [\w.<>]+ \(?(?:\/|file:|[A-Z]:\\)[^\s)]+:\d+:\d+|Traceback \(most recent call last\)|<b>Fatal error<\/b>|Whitelabel Error/.test(errT)) add('medium', 'Errors show your code to strangers', errT.match(/at [^\n<]+|Traceback[^\n]+/)?.[0] ?? 'stack trace', 'Show a plain error page, and log the details. In Express: NODE_ENV=production.');
  const map = /<script[^>]+src=["']([^"']+\.js)["']/i.exec(html)?.[1];
  if (map && !local) { const r = await at(`${map}.map`), t = r?.status === 200 ? (await r.text()).slice(0, 300) : ''; if (/"mappings"|"sources"/.test(t)) add('low', 'Your original source code can be downloaded', `${map}.map`, 'Do not publish source maps, or upload them only to your error tracker.'); }
  const key = html.match(/\b(?:sk-ant-|sk-proj-|sk_live_|ghp_|AKIA)[\w-]{12,}/);
  if (key) add('critical', 'A secret key is inside the page', key[0], 'Revoke it now, and call that service from your server.');
  const o = ['critical', 'high', 'medium', 'low'];
  return { url: base.href, checks: n + 12, notes: notes.sort((a, b) => o.indexOf(a.severity) - o.indexOf(b.severity)) };
}

export interface DrillResult { url: string; total: number; stopped: number; locked: number; silent: number; through: { kind: string; name: string; status: number }[]; harmless: boolean }
/** Sends the textbook attacks to your own app and counts how many it refuses. */
export async function drill(target: string): Promise<DrillResult> {
  const base = new URL(target); await mayTest(base);
  const send = async (a: Attack): Promise<number> => {
    let u = new URL(base), init: RequestInit = {};
    if (a.via === 'query') u.searchParams.set('q', String(a.value));
    else if (a.via === 'raw') u = new URL(`${base.pathname}?${a.value}`, base);
    else if (a.via === 'path') u = new URL(base.origin + String(a.value));
    else if (a.via === 'header') init = { headers: { [a.header!]: String(a.value) } };
    else init = { method: 'POST', headers: { 'content-type': 'application/json' }, body: typeof a.value === 'string' ? a.value : JSON.stringify(a.value) };
    try { const r = await call(u, init); await r.body?.cancel(); return r.status; } catch { return 0; }
  };
  const first = await call(base).catch(() => undefined);
  if (!first) throw new Error(`no answer from ${base.origin}`);
  await first.body?.cancel();
  if (first.status === 429) throw new Error('the app has locked this address out already. Restart it, or wait, and try again.');
  const through: DrillResult['through'] = []; let stopped = 0, locked = 0, silent = 0;
  for (const a of ATTACKS) { const s = await send(a); if (s === 0) silent++; else if (s === 429) locked++; else if ([400, 403, 406, 413, 418, 501].includes(s)) stopped++; else through.push({ kind: a.kind, name: a.name, status: s }); }
  return { url: base.href, total: ATTACKS.length, stopped, locked, silent, through, harmless: first.status < 400 };
}
