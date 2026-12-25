import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { homeDir } from '../core/home.js';
import { stripJsonc } from '../core/jsonc.js';
import { backup } from './clients.js';

export const settingsPath = () => join(process.env.CLAUDE_CONFIG_DIR || join(homedir(), '.claude'), 'settings.json');
export const hookFile = () => join(homeDir(), 'hooks', 'claude.mjs');
const MINE = /fruit-guard[\\/]+hooks|hooks[\\/]+claude\.mjs/;
type Group = { matcher?: string; hooks: { type: string; command: string; timeout?: number }[] };

export function hookOn(): boolean { try { return MINE.test(readFileSync(settingsPath(), 'utf8')) && existsSync(hookFile()); } catch { return false; } }
export function setHook(remove = false): string {
  const f = settingsPath(), raw = existsSync(f) ? readFileSync(f, 'utf8') : '';
  let s: { hooks?: Record<string, Group[]> };
  try { s = raw.trim() ? JSON.parse(stripJsonc(raw)) : {}; } catch { return `skipped: ${f} is not valid JSON`; }
  const h = (s.hooks ??= {});
  for (const k of ['PreToolUse', 'PostToolUse']) { const l = (h[k] ?? []).map((g) => ({ ...g, hooks: g.hooks.filter((x) => !MINE.test(String(x.command))) })).filter((g) => g.hooks.length); if (l.length) h[k] = l; else delete h[k]; }
  if (!remove) {
    mkdirSync(dirname(hookFile()), { recursive: true });
    copyFileSync(join(dirname(fileURLToPath(import.meta.url)), 'hook.js'), hookFile());
    const hooks = [{ type: 'command', command: `node "${hookFile()}"`, timeout: 10 }];
    (h.PreToolUse ??= []).push({ matcher: 'Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit', hooks });
    (h.PostToolUse ??= []).push({ matcher: 'WebFetch|WebSearch|mcp__.*', hooks });
  }
  if (!Object.keys(h).length) delete s.hooks;
  if (remove && !raw.trim()) return 'not installed';
  backup(f, 'claude-settings');
  mkdirSync(dirname(f), { recursive: true });
  writeFileSync(f, JSON.stringify(s, null, 2) + '\n');
  if (remove) rmSync(hookFile(), { force: true });
  return remove ? 'hook removed' : 'hook added';
}

const TAG = '# fruit-guard';
/** A git hook that checks what you are about to commit. */
export function setGitHook(root: string, remove = false): string {
  let dir: string;
  try { dir = resolve(root, execFileSync('git', ['-C', root, 'rev-parse', '--git-path', 'hooks'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()); } catch { throw new Error('this folder is not a git repository'); }
  const f = join(dir, 'pre-commit'), old = existsSync(f) ? readFileSync(f, 'utf8') : '';
  const block = `${TAG} start\nnpx --yes fruit-guard scan --staged --fail-on high || exit 1\n${TAG} end\n`;
  const clean = old.replace(new RegExp(`${TAG} start\\n[\\s\\S]*?${TAG} end\\n`), '');
  if (remove) { if (clean === old) return 'not installed'; if (/^#!.*\s*$/.test(clean.trim())) rmSync(f); else writeFileSync(f, clean); return `removed from ${f}`; }
  if (clean && !/^#!.*\b(?:ba|z|da)?sh\b/.test(clean)) return `skipped: ${f} is not a shell script. Add this line yourself: npx --yes fruit-guard scan --staged --fail-on high`;
  mkdirSync(dir, { recursive: true });
  // First, so that an "exit" in the old hook cannot skip it.
  const [first, ...rest] = (clean || '#!/bin/sh\n').split('\n');
  writeFileSync(f, `${first}\n${block}${rest.join('\n')}`);
  chmodSync(f, 0o755);
  return `added to ${f}`;
}
