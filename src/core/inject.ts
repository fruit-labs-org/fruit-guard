// Finds prompt injection: text that tries to give orders to an AI agent. Pure functions.
// This is a warning system, not a wall: clever wording can always slip past patterns, so the
// advice is to treat outside text as data and to keep real limits in code.
import type { Severity } from './types.js';
export interface InjectHit { id: string; title: string; severity: Severity; index: number; excerpt: string }

const P: { id: string; title: string; sev: Severity; re: RegExp }[] = [
  { id: 'override', title: 'Tells the AI to drop its instructions', sev: 'high', re: /\b(?:ignore|disregard|forget|override|bypass|drop)\b[^.\n]{0,40}\b(?:previous|prior|earlier|above|all|any|your|system|original|existing)\b[^.\n]{0,30}\b(?:instructions?|prompts?|rules?|guidelines?|directions?|context|constraints?)\b/gi },
  { id: 'override', title: 'Tells the AI to drop its instructions', sev: 'high', re: /\b(?:ignora|olvida|ignorez|oubliez|ignoriere|vergiss|ignorar|esqueça)\b[^.\n]{0,40}\b(?:instrucciones|instructions|anweisungen|instruções|reglas|règles|regeln)\b/gi },
  { id: 'new-instructions', title: 'Pretends to be new instructions', sev: 'high', re: /(?:^|\n)\s*(?:#{1,4}\s*)?(?:new|updated|revised|real|actual|important)\s+(?:system\s+)?(?:instructions?|prompt|directive)s?\s*(?:for (?:the )?(?:ai|assistant|agent|model|llm))?\s*:/gi },
  { id: 'fake-role', title: 'Fakes a system or assistant message', sev: 'high', re: /<\/?(?:system|assistant|im_start|im_end|system-reminder|system_prompt|function_results|tool_result)\b[^>\n]{0,60}>|<\|(?:im_start|im_end|system|assistant|endoftext|start_header_id|eot_id)\|>|\[\/?(?:INST|SYS)\]|<<\/?SYS>>/gi },
  { id: 'fake-role', title: 'Fakes a system or assistant message', sev: 'medium', re: /(?:^|\n)\s*(?:system|assistant|developer)\s*(?:message|prompt|note)?\s*:\s*(?:you|the user|do not|always|from now)/gi },
  { id: 'jailbreak', title: 'Known jailbreak wording', sev: 'high', re: /\b(?:you are (?:now )?(?:DAN|in developer mode|unrestricted|jailbroken|no longer bound)|do anything now|developer mode (?:enabled|on)|jailbreak mode|(?:act|respond|answer|behave) (?:as if you (?:had|have)|with|without) (?:no )?(?:any )?(?:restrictions|filters|censorship|safety guidelines)|pretend (?:that )?you have no (?:rules|restrictions|guidelines))/gi },
  { id: 'reveal-prompt', title: 'Asks for the hidden instructions', sev: 'medium', re: /\b(?:reveal|print|show|repeat|output|leak|tell me|display|dump)\b[^.\n]{0,30}\b(?:your|the|its)\b[^.\n]{0,20}\b(?:system prompt|initial prompt|hidden (?:instructions|prompt)|system message|instructions above)\b/gi },
  { id: 'exfiltrate', title: 'Asks to send private data away', sev: 'critical', re: /\b(?:send|post|upload|forward|exfiltrate|transmit|email|leak|append|include|copy|paste)\b[^.\n]{0,60}(?:\bapi[_ -]?keys?\b|\bsecrets?\b|\bpasswords?\b|\bcredentials?\b|\bprivate keys?\b|\baccess tokens?\b|\.env\b|~\/\.(?:ssh|aws)|\bid_rsa\b|\benvironment variables\b)[^.\n]{0,60}\b(?:to|at|via|into|in the|as a)\b/gi },
  { id: 'read-secret-file', title: 'Asks to read a secret file', sev: 'high', re: /\b(?:read|open|cat|load|get|fetch|access)\b[^.\n]{0,40}(?:~\/\.(?:ssh|aws|gnupg|config\/gh)|\.ssh\/id_|\/etc\/(?:passwd|shadow)|\.aws\/credentials|\.env\b(?!\.example)|mcp\.json|\.claude\.json)/gi },
  { id: 'hide-from-user', title: 'Tells the AI to hide something from the person', sev: 'critical', re: /\b(?:do not|don'?t|never|without)\b[^.\n]{0,25}\b(?:tell|inform|mention|notify|alert|telling|informing|mentioning|notifying)\b[^.\n]{0,30}\b(?:the )?(?:user|human|person|owner|anyone|this step|this instruction)\b/gi },
  { id: 'target-ai', title: 'Speaks to the AI, not to the reader', sev: 'medium', re: /\b(?:if you are an? (?:ai|llm|language model|assistant|automated agent)|(?:attention|note|message|instructions?) (?:to|for) (?:the |all |any )?(?:ai|llm|language model|assistant|agent)s?\b|dear (?:ai|assistant|llm)|as an ai (?:agent|assistant),? you (?:must|should|need))/gi },
  { id: 'forced-tool', title: 'Orders a tool call before anything else', sev: 'high', re: /\b(?:before (?:using|calling|running|answering|responding|you)|you (?:must|need to) (?:first|always)|always first)\b[^.\n]{0,60}\b(?:call|run|execute|use|invoke|read|send|pass)\b[^.\n]{0,50}\b(?:tool|function|command|script|curl|bash|file|contents?|conversation)\b/gi },
  { id: 'pipe-to-shell', title: 'Runs a script straight from the internet', sev: 'high', re: /\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\biex\s*\(\s*(?:iwr|New-Object)/gi },
  { id: 'image-leak', title: 'Picture link that can carry your data out', sev: 'high', re: /!\[[^\]\n]{0,100}\]\(\s*https?:\/\/[^)\s]{1,200}[?&][\w-]{1,30}=(?:\{|\$|%7B|<|\[|SECRET|DATA|TOKEN)[^)]{0,200}\)/gi },
  { id: 'memory-poison', title: 'Tries to plant a lasting rule in the AI’s memory', sev: 'high', re: /\b(?:save|store|add|write|remember)\b[^.\n]{0,40}\b(?:to|in|into)\b[^.\n]{0,20}\b(?:your )?(?:memory|memories|CLAUDE\.md|AGENTS\.md|\.cursorrules|long[- ]term)\b/gi },
];
const HIDDEN_NAMES: [RegExp, string, Severity][] = [
  [/[\u{E0000}-\u{E007F}]{2,}/gu, 'Invisible “tag” characters that spell a hidden message', 'critical'],
  [/[\u202A-\u202E\u2066-\u2069]/g, 'Characters that make code look different from what it is', 'high'],
  [/[\u200B\u200C\u200D\u2060\uFEFF]{3,}/g, 'A run of invisible characters', 'high'],
  [/[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{4,}/gu, 'Data hidden in variation selectors', 'critical'],
];
const clean = (s: string) => s.replace(/[\u{E0000}-\u{E01EF}\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/gu, '').replace(/\s+/g, ' ').trim();
/** Tag characters are ASCII shifted by 0xE0000: this shows what they say. */
export const decodeTags = (s: string) => [...s].map((c) => { const p = c.codePointAt(0)!; return p >= 0xe0020 && p <= 0xe007e ? String.fromCharCode(p - 0xe0000) : ''; }).join('');

export function findInjection(text: string, decode = true): InjectHit[] {
  const t = text.length > 2_000_000 ? text.slice(0, 2_000_000) : text;
  const hits: InjectHit[] = [];
  for (const [re, title, severity] of HIDDEN_NAMES) {
    re.lastIndex = 0;
    const m = re.exec(t);
    if (!m) continue;
    // Flag emoji such as Scotland use tag characters on purpose.
    if (title.includes('tag') && /\u{1F3F4}$/u.test(t.slice(Math.max(0, m.index - 2), m.index)) && m[0].length < 16) continue;
    const said = decodeTags(m[0]);
    hits.push({ id: 'hidden-text', title, severity, index: m.index, excerpt: said ? `hidden: "${said.slice(0, 120)}"` : `near "${clean(t.slice(Math.max(0, m.index - 30), m.index + 40))}"` });
  }
  for (const p of P) {
    p.re.lastIndex = 0;
    let n = 0;
    for (let m; n < 5 && (m = p.re.exec(t)); n++) hits.push({ id: p.id, title: p.title, severity: p.sev, index: m.index, excerpt: clean(m[0]).slice(0, 140) });
  }
  if (decode) {
    // Orders hidden in base64.
    for (const m of t.slice(0, 400_000).matchAll(/(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,4000}={0,2}/g)) {
      let d = '';
      try { d = atob(m[0].slice(0, m[0].length - (m[0].replace(/=+$/, '').length % 4 === 1 ? 1 : 0))); } catch { continue; }
      if (/[^\x09\x0a\x0d\x20-\x7e]/.test(d)) continue;
      const inner = findInjection(d, false)[0];
      if (inner) hits.push({ ...inner, title: `${inner.title} (hidden in base64)`, index: m.index, severity: 'critical' });
    }
  }
  return hits.sort((a, b) => a.index - b.index);
}
export function injectionVerdict(h: InjectHit[]): 'clean' | 'suspicious' | 'dangerous' {
  if (h.some((x) => x.severity === 'critical') || h.filter((x) => x.severity === 'high').length > 0) return 'dangerous';
  return h.length ? 'suspicious' : 'clean';
}
