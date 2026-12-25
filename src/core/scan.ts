// Scans one file, a folder, or only what changed in git.
import { readFileSync, readdirSync, realpathSync, statSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
import { createHash } from 'node:crypto';
import ignore, { type Ignore } from 'ignore';
import { parse, astLang } from './parse.js';
import { analyse } from './flow.js';
import { checkLines, isTest } from './lines.js';
import { findSecrets, redact } from './secrets.js';
import { findInjection } from './inject.js';
import { RULES } from './rules.js';
import { sortFindings, type Finding } from './types.js';

const CODE = /\.(?:[mc]?[jt]sx?|py|vue|svelte|astro|html?|php|rb|erb|java|kt|go|cs|rs|c|h|cc|cpp|cxx|hpp|sh|bash|zsh|ya?ml|tf|sql|rules|swift|dart|ex|exs|scala|lua|pl|ps1|gradle)$/i;
const TEXT = /\.(?:json|jsonc|toml|ini|cfg|conf|config|xml|properties|env|txt|md|mdx|mdc|csv|pem|key|crt|npmrc|netrc|tfvars|ipynb|plist|http|rest|log|cursorrules|windsurfrules)$|(?:^|\/)(?:Dockerfile[^/]*|\.env[^/]*|\.npmrc|\.netrc|\.pypirc|\.cursorrules|\.windsurfrules|\.clinerules|Makefile|Procfile|id_rsa|id_ed25519|credentials)$/i;
const SKIP_DIR = new Set(['node_modules', '.git', 'dist', 'build', 'out', '.next', '.nuxt', '.svelte-kit', '.output', 'coverage', 'vendor', '.venv', 'venv', 'env', '__pycache__', 'target', '.cache', '.turbo', '.wrangler', 'Pods', '.gradle', '.idea', '.vercel', 'bower_components', 'site-packages', '.terraform', '.yarn', '.pnpm-store', 'DerivedData']);
const SKIP_FILE = /(?:^|\/)(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|Cargo\.lock|composer\.lock|Gemfile\.lock|go\.sum|bun\.lock|uv\.lock)$|\.min\.(?:js|css)$|\.map$|\.snap$/;
/** Files that an AI agent reads as instructions. */
const AGENT_FILE = /(?:^|\/)(?:CLAUDE(?:\.local)?\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|[^/]+\.mdc|\.(?:claude|cursor|codex|gemini|agents)\/(?:.*\/)?[^/]+\.mdc?)$/i;
const MAX = 1_500_000;

export const FILE_KINDS = { CODE, TEXT };
const lineOf = (s: string, i: number) => { let n = 1; for (let k = s.indexOf('\n'); k >= 0 && k < i; k = s.indexOf('\n', k + 1)) n++; return n; };

export interface ScanOptions { secrets?: boolean; code?: boolean; hidden?: boolean }
/** Checks a piece of code. `file` only decides the language and the rules. */
export async function scanText(file: string, src: string, o: ScanOptions = {}): Promise<Finding[]> {
  const path = file.split(sep).join('/'), lines = src.split('\n'), out: Finding[] = [], seen = new Set<string>();
  const allowed = (line: number, rule: string) => { for (const l of [lines[line - 1], lines[line - 2]]) { const m = /fruit-guard-ignore(?:\s+([\w-]+))?/.exec(l ?? ''); if (m && (l === lines[line - 1] || /^\s*(?:\/\/|#|\/\*|<!--|--|\*|\{\/\*)/.test(l!)) && (!m[1] || m[1] === rule || !RULES[m[1]])) return true; } return false; };
  const add = (rule: string, line: number, confidence: Finding['confidence'], extra: Partial<Finding> = {}) => {
    const k = `${rule}:${line}:${extra.title ?? ''}`;
    if (seen.has(k) || allowed(line, rule)) return;
    seen.add(k);
    const r = RULES[rule];
    out.push({ rule, title: r.title, severity: r.severity, confidence, file: path, line, code: redact((lines[line - 1] ?? '').trim()).slice(0, 180), why: r.why, fix: r.fix, cwe: r.cwe, ...extra });
  };
  const test = isTest(path);
  if (o.secrets !== false) {
    const isEnv = /(?:^|\/)\.env(?!\.(?:example|sample|template|dist)$)/.test(path);
    for (const h of findSecrets(src, { generic: !test && !/\.(?:md|mdx|txt|csv|ipynb|log)$|(?:^|\/)(?:i18n|locales?|lang|translations?)(?:\/|\.)/i.test(path) })) {
      add('secret-found', lineOf(src, h.index), h.confidence, { title: h.name, severity: test && h.severity !== 'critical' ? 'low' : h.severity, code: h.masked, ...(isEnv ? { why: 'This is the right kind of file for it, as long as git never sees the file.' , fix: 'Check that .gitignore lists this file.', severity: 'low' as const } : {}) });
    }
  }
  if (o.hidden !== false) {
    const agent = AGENT_FILE.test(path);
    for (const h of findInjection(agent ? src : src.slice(0, 400_000), agent)) {
      if (h.id === 'hidden-text') { if (/\p{Script=Arabic}|\p{Script=Hebrew}/u.test(src) && /look different/.test(h.title)) continue; if (/run of invisible/.test(h.title) && !agent) continue; add('hidden-text', lineOf(src, h.index), 'high', { title: h.title, severity: h.severity, code: h.excerpt }); }
      else if (agent && ['exfiltrate', 'hide-from-user', 'image-leak', 'fake-role', 'override'].includes(h.id) && !/[`"'“]\s*$/.test(src.slice(Math.max(0, h.index - 2), h.index))) add('rules-file-injection', lineOf(src, h.index), 'low', { title: `AI rules file: ${h.title.charAt(0).toLowerCase()}${h.title.slice(1)}`, severity: h.severity === 'critical' ? 'high' : 'medium', code: redact(h.excerpt) });
    }
  }
  if (o.code !== false && (CODE.test(path) || /Dockerfile|\.env|rules\.json$|\.json$/.test(basename(path)))) {
    for (const h of checkLines(path, src)) add(h.rule, lineOf(src, h.index), h.confidence);
    let lang = astLang(path), code = src, shift = 0;
    if (/\.(?:vue|svelte|astro|html?)$/i.test(path)) {
      const m = /<script\b(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/i.exec(src) ?? /^()---\n([\s\S]*?)\n---/.exec(src);
      if (m && !/ld\+json|importmap/.test(m[1])) { lang = 'typescript'; code = m[2]; shift = lineOf(src, m.index + m[0].indexOf(m[2])) - 1; }
    }
    const small = code.length < 800_000 && !(code.length > 5000 && code.length / code.split('\n').length > 500);
    if (lang && small) {
      const tree = await parse(lang, code);
      if (tree) {
        try { for (const h of analyse(tree.rootNode, lang === 'python', path)) add(h.rule, h.node.startPosition.row + 1 + shift, h.confidence, { ...(h.note ? { why: `${RULES[h.rule].why} ${h.note}` } : {}), ...(test && RULES[h.rule].severity !== 'low' ? { severity: 'low' as const } : {}) }); } finally { tree.delete(); }
      }
    }
  }
  // A precise finding replaces the general one on the same line.
  const at = new Map<number, Set<string>>();
  for (const f of out) { if (!at.has(f.line)) at.set(f.line, new Set()); at.get(f.line)!.add(f.rule); }
  const covers: Record<string, string[]> = { 'sql-string-building': ['sql-injection', 'llm-output-executed'], 'eval-used': ['code-injection', 'llm-output-executed'], 'unsafe-html': ['xss', 'llm-output-executed'], 'weak-hash': ['weak-password-hash'], 'open-redirect': ['xss'] };
  return sortFindings(out.filter((f) => !covers[f.rule]?.some((r) => at.get(f.line)!.has(r))));
}

export interface ScanResult { root: string; files: number; skipped: number; ms: number; findings: Finding[]; baselined: number }
export function listFiles(root: string): string[] {
  const out: string[] = [];
  const base = ignore();
  for (const f of ['.gitignore', '.fruitguardignore']) if (existsSync(join(root, f))) base.add(readFileSync(join(root, f), 'utf8'));
  const own = existsSync(join(root, '.fruitguardignore')) ? ignore().add(readFileSync(join(root, '.fruitguardignore'), 'utf8')) : ignore();
  const walk = (dir: string, chain: { dir: string; ig: Ignore }[]) => {
    let list;
    try { list = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    if (dir !== root && list.some((e) => e.name === '.gitignore' && e.isFile())) chain = [...chain, { dir, ig: ignore().add(readFileSync(join(dir, '.gitignore'), 'utf8')) }];
    for (const e of list) {
      const full = join(dir, e.name), rel = relative(root, full).split(sep).join('/');
      const hidden = (p: string) => base.ignores(p) || chain.some((c) => c.ig.ignores(relative(c.dir, full).split(sep).join('/') + (e.isDirectory() ? '/' : '')));
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { if (!SKIP_DIR.has(e.name) && !hidden(`${rel}/`)) walk(full, chain); continue; }
      if (!e.isFile() || SKIP_FILE.test(rel) || !(CODE.test(rel) || TEXT.test(rel)) || own.ignores(rel)) continue;
      // Ignored files are not in git. That is what we want for .env, so it is not a finding.
      if (hidden(rel)) continue;
      out.push(full);
    }
  };
  walk(root, []);
  return out;
}
const git = (root: string, ...a: string[]) => execFileSync('git', ['-c', 'core.fsmonitor=false', '-c', 'core.quotepath=off', '-C', root, ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 << 20 });
export function changedFiles(root: string, staged = false): string[] {
  let top: string;
  try { top = git(root, 'rev-parse', '--show-toplevel').trim(); } catch { throw new Error('not a git repository, so there is no list of changes'); }
  let names: string[];
  if (staged) names = git(root, 'diff', '--cached', '--name-only', '--no-ext-diff', '--diff-filter=ACMR', '-z').split('\0');
  else { let t = ''; try { t = git(root, 'diff', 'HEAD', '--name-only', '--no-ext-diff', '--diff-filter=ACMR', '-z'); } catch { /* no commit yet */ } names = [...t.split('\0'), ...git(top, 'ls-files', '--others', '--exclude-standard', '-z').split('\0')]; }
  return [...new Set(names.filter(Boolean))].map((f) => resolve(top, f)).filter((f) => existsSync(f) && !SKIP_FILE.test(f) && (CODE.test(f) || TEXT.test(f.split(sep).join('/'))));
}
export const fingerprint = (f: Finding) => createHash('sha256').update(`${f.rule}|${f.file}|${f.code}`).digest('hex').slice(0, 16);
const BASE = '.fruitguard-baseline.json';
export function saveBaseline(root: string, f: Finding[]): string { const p = join(root, BASE); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, JSON.stringify({ about: 'Findings accepted on purpose. Made by fruit-guard scan --save-baseline.', accepted: [...new Set(f.map(fingerprint))].sort() }, null, 2) + '\n'); return p; }

export async function scanPath(target: string, o: ScanOptions & { changed?: boolean; staged?: boolean; baseline?: boolean } = {}): Promise<ScanResult> {
  const t = performance.now(), full = resolve(target);
  if (!existsSync(full)) throw new Error(`${target} does not exist`);
  const p = realpathSync(full);
  const single = statSync(p).isFile(), root = single ? dirname(p) : p;
  const files = o.changed || o.staged ? changedFiles(root, o.staged) : single ? [p] : listFiles(root);
  let findings: Finding[] = [], skipped = 0, n = 0;
  for (const f of files) {
    const rel = relative(root, f) || basename(f);
    let src: string;
    try {
      if (o.staged) src = git(root, 'show', `:./${rel.split(sep).join('/')}`);
      else { if (statSync(f).size > MAX) { skipped++; continue; } src = readFileSync(f, 'utf8'); }
    } catch { skipped++; continue; }
    if (src.includes('\0')) { skipped++; continue; }
    n++;
    try { findings.push(...(await scanText(rel, src, o))); } catch { skipped++; }
  }
  if (!single && o.secrets !== false && !o.changed && !o.staged) {
    try { for (const f of git(root, 'ls-files', '-z').split('\0')) if (/(?:^|\/)\.env(?:\.(?:local|production|prod|development|staging))?$/.test(f) && existsSync(join(root, f)) && /=\s*\S/.test(readFileSync(join(root, f), 'utf8'))) { const r = RULES['env-file-tracked']; findings.push({ rule: 'env-file-tracked', ...r, confidence: 'medium', file: f, line: 1, code: f }); } } catch { /* not a repository */ }
  }
  let baselined = 0;
  const bp = join(root, BASE);
  if (o.baseline !== false && existsSync(bp)) { const ok = new Set<string>(JSON.parse(readFileSync(bp, 'utf8')).accepted ?? []); const all = findings.length; findings = findings.filter((f) => !ok.has(fingerprint(f))); baselined = all - findings.length; }
  return { root, files: n, skipped, ms: Math.round(performance.now() - t), findings: sortFindings(findings), baselined };
}
