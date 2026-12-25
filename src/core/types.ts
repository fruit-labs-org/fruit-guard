export type Severity = 'critical' | 'high' | 'medium' | 'low';
export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];
export interface Finding {
  rule: string;
  title: string;
  severity: Severity;
  /** How sure we are. "low" means: a person or agent should read the code before acting. */
  confidence: 'high' | 'medium' | 'low';
  file: string;
  line: number;
  /** The line of code, trimmed, with secrets masked. */
  code: string;
  why: string;
  fix: string;
  cwe?: string;
}
export const rank = (s: Severity) => SEVERITIES.indexOf(s);
export const atLeast = (f: Finding, s: Severity) => rank(f.severity) <= rank(s);
export function sortFindings(f: Finding[]): Finding[] {
  const c = { high: 0, medium: 1, low: 2 };
  return f.sort((a, b) => rank(a.severity) - rank(b.severity) || c[a.confidence] - c[b.confidence] || a.file.localeCompare(b.file) || a.line - b.line);
}
