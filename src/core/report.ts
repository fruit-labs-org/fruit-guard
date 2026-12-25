// Turns results into short text for a person or an agent, and into SARIF for code hosts.
import type { Finding, Severity } from './types.js';
import type { ScanResult } from './scan.js';
import type { McpReport } from './mcp.js';
import type { PkgNote } from './packages.js';
import { RULES } from './rules.js';

export const WORD: Record<Severity, string> = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW' };
const s = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`;
export function tally(list: { severity: Severity }[]): string {
  const c = (['critical', 'high', 'medium', 'low'] as Severity[]).map((x) => [x, list.filter((f) => f.severity === x).length] as const).filter(([, n]) => n);
  return c.map(([x, n]) => `${n} ${x}`).join(', ') || 'nothing found';
}
export function findingsText(f: Finding[], max = 30): string {
  const out: string[] = [], groups = new Map<string, Finding[]>();
  for (const x of f) { const k = `${x.severity}|${x.title}`; if (!groups.has(k)) groups.set(k, []); groups.get(k)!.push(x); }
  let shown = 0;
  for (const g of groups.values()) {
    if (shown >= max) break;
    const a = g[0];
    out.push(`${WORD[a.severity]}  ${a.title}  [${a.rule}${a.cwe ? `, ${a.cwe}` : ''}]${a.confidence === 'low' ? '  (check by hand)' : ''}`);
    for (const x of g.slice(0, 8)) { if (shown++ >= max) break; out.push(`  ${x.file}:${x.line}  ${x.code}`); }
    if (g.length > 8) out.push(`  and ${g.length - 8} more like this`);
    out.push(`  Why: ${a.why}`, `  Fix: ${a.fix}`, '');
  }
  if (shown < f.length && groups.size) { const rest = f.length - Math.min(shown, f.length); if (rest > 0) out.push(`${s(rest, 'more finding')} not shown.`); }
  return out.join('\n').trimEnd();
}
export function scanText(r: ScanResult, max?: number): string {
  const head = `Scanned ${s(r.files, 'file')} in ${(r.ms / 1000).toFixed(1)}s: ${tally(r.findings)}.${r.skipped ? ` Skipped ${s(r.skipped, 'file')} (binary, too big or unreadable).` : ''}${r.baselined ? ` ${r.baselined} accepted earlier.` : ''}`;
  if (!r.findings.length) return `${head}\nThis is not a promise that the code is safe: logic mistakes, such as a missing permission check, need a review.`;
  return `${head}\n\n${findingsText(r.findings, max)}\n\nA finding that is wrong can be silenced with a comment on the same line: fruit-guard-ignore <rule> <reason>`;
}
export function mcpText(r: McpReport & { files?: string[] }): string {
  const out = [`Checked ${s(r.servers.length, 'MCP server')}${r.files ? ` in ${s(r.files.length, 'settings file')}` : ''}: ${tally(r.notes)}.`, ''];
  for (const x of r.notes) out.push(`${WORD[x.severity]}  ${x.server} (${x.app}): ${x.what}`, `  Fix: ${x.fix}`);
  if (r.notes.length) out.push('');
  for (const x of r.servers) {
    out.push(`${x.name}  used by ${x.apps.join(', ')}  →  ${x.starts}`);
    if (x.error) out.push(`  not checked live: ${x.error}`);
    if (x.tools) { const can = new Map<string, string[]>(); for (const t of x.tools) for (const c of t.can) can.set(c, [...(can.get(c) ?? []), t.name]); out.push(`  ${s(x.tools.length, 'tool')}${can.size ? ': ' + [...can].map(([c, t]) => `${c} (${t.slice(0, 4).join(', ')}${t.length > 4 ? `, +${t.length - 4}` : ''})`).join('; ') : ''}`); }
  }
  return out.join('\n').trimEnd();
}
export function pkgText(n: PkgNote[], count: number, errors: string[], net: boolean): string {
  const o = ['critical', 'high', 'medium', 'low'], list = [...n].sort((a, b) => o.indexOf(a.severity) - o.indexOf(b.severity));
  const out = [`Checked ${s(count, 'package')}: ${tally(list)}.${net ? '' : ' Offline: the registry and osv.dev were not asked.'}`];
  for (const x of list.slice(0, 40)) out.push(`${WORD[x.severity]}  ${x.pkg}: ${x.what}`, `  Fix: ${x.fix}`);
  if (list.length > 40) out.push(`and ${list.length - 40} more.`);
  if (errors.length) out.push(`Could not check: ${errors.slice(0, 5).join('; ')}${errors.length > 5 ? ` and ${errors.length - 5} more` : ''}`);
  return out.join('\n');
}
export function sarif(f: Finding[], version: string): string {
  const used = [...new Set(f.map((x) => x.rule))], level = { critical: 'error', high: 'error', medium: 'warning', low: 'note' } as const, score = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0' };
  return JSON.stringify({ $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'Fruit Guard', version, informationUri: 'https://guard.fruitlabs.online', rules: used.map((id) => { const r = RULES[id]; return { id, name: id, shortDescription: { text: r.title }, fullDescription: { text: r.why }, help: { text: r.fix }, properties: { tags: ['security', `external/cwe/${r.cwe.toLowerCase()}`], 'security-severity': score[r.severity] } }; }) } }, results: f.map((x) => ({ ruleId: x.rule, level: level[x.severity], message: { text: `${x.title}. ${x.why} ${x.fix}` }, locations: [{ physicalLocation: { artifactLocation: { uri: encodeURI(x.file) }, region: { startLine: x.line } } }] })) }] }, null, 2);
}
