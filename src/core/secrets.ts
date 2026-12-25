// Finds secrets in text. Pure functions: also runs in the browser demo. A found value is
// always masked before it leaves this file, so a secret never reaches the agent's context.
import type { Severity } from './types.js';

export interface SecretHit { id: string; name: string; severity: Severity; confidence: 'high' | 'medium'; index: number; length: number; masked: string }
type Detector = { id: string; name: string; re: RegExp; sev?: Severity; near?: RegExp; keep?: number; check?: (v: string) => boolean };

const D: Detector[] = [
  { id: 'aws-access-key', name: 'AWS access key ID', re: /\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b/g, sev: 'high' },
  { id: 'aws-secret-key', name: 'AWS secret access key', re: /(?:aws|secret)[\w.-]{0,30}["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/gi, sev: 'critical', near: /aws/i, check: (v) => entropy(v) > 4.2 },
  { id: 'gcp-service-account', name: 'Google service account key', re: /("private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----[^"]{100,4000}")/g, sev: 'critical', keep: 14 },
  { id: 'google-api-key', name: 'Google API key', re: /\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])/g, sev: 'high' },
  { id: 'google-oauth-secret', name: 'Google OAuth client secret', re: /\b(GOCSPX-[0-9A-Za-z_-]{28})(?![0-9A-Za-z_-])/g },
  { id: 'github-token', name: 'GitHub token', re: /\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,255})\b/g, sev: 'critical' },
  { id: 'github-fine-grained', name: 'GitHub fine-grained token', re: /\b(github_pat_[0-9A-Za-z]{22}_[0-9A-Za-z]{59})\b/g, sev: 'critical' },
  { id: 'gitlab-token', name: 'GitLab token', re: /\b(gl(?:pat|dt|rt|ptt|cbt|oas)-[0-9A-Za-z_-]{20,64})(?![0-9A-Za-z_-])/g, sev: 'critical' },
  { id: 'npm-token', name: 'npm token', re: /\b(npm_[0-9A-Za-z]{36})\b/g, sev: 'critical' },
  { id: 'pypi-token', name: 'PyPI token', re: /\b(pypi-AgEIcHlwaS5vcmc[0-9A-Za-z_-]{50,300})/g, sev: 'critical' },
  { id: 'anthropic-key', name: 'Anthropic API key', re: /\b(sk-ant-(?:api|admin|oat)\d\d-[0-9A-Za-z_-]{80,120})/g, sev: 'critical' },
  { id: 'openai-key', name: 'OpenAI API key', re: /\b(sk-(?:proj|svcacct|admin)-[0-9A-Za-z_-]{40,200}|sk-[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20})/g, sev: 'critical' },
  { id: 'openrouter-key', name: 'OpenRouter key', re: /\b(sk-or-v1-[0-9a-f]{64})\b/g, sev: 'critical' },
  { id: 'huggingface-token', name: 'Hugging Face token', re: /\b(hf_[A-Za-z]{34})\b/g },
  { id: 'groq-key', name: 'Groq API key', re: /\b(gsk_[0-9A-Za-z]{52})\b/g },
  { id: 'xai-key', name: 'xAI API key', re: /\b(xai-[0-9A-Za-z]{80})\b/g },
  { id: 'replicate-token', name: 'Replicate token', re: /\b(r8_[0-9A-Za-z]{37})\b/g },
  { id: 'elevenlabs-key', name: 'ElevenLabs API key', re: /\b(sk_[0-9a-f]{48})\b/g },
  { id: 'stripe-live-key', name: 'Stripe live secret key', re: /\b((?:sk|rk)_live_[0-9A-Za-z]{20,247})\b/g, sev: 'critical' },
  { id: 'stripe-test-key', name: 'Stripe test secret key', re: /\b((?:sk|rk)_test_[0-9A-Za-z]{20,247})\b/g, sev: 'low' },
  { id: 'stripe-webhook', name: 'Stripe webhook secret', re: /\b(whsec_[0-9A-Za-z+/=]{32,80})/g },
  { id: 'razorpay-key', name: 'Razorpay key secret', re: /razorpay[\w.-]{0,25}secret["']?\s*[:=]\s*["']([0-9A-Za-z]{20,32})["']/gi },
  { id: 'slack-token', name: 'Slack token', re: /\b(xox[abeoprs]-(?:[0-9A-Za-z]+-){1,4}[0-9A-Za-z]{10,72})/g, sev: 'critical' },
  { id: 'slack-webhook', name: 'Slack webhook address', re: /(https:\/\/hooks\.slack\.com\/(?:services|workflows)\/[0-9A-Za-z+/]{40,60})/g, keep: 32 },
  { id: 'discord-webhook', name: 'Discord webhook address', re: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/[0-9A-Za-z_-]{60,80})/g, keep: 32 },
  { id: 'discord-bot-token', name: 'Discord bot token', re: /\b([MNO][0-9A-Za-z_-]{23,27}\.[0-9A-Za-z_-]{6}\.[0-9A-Za-z_-]{27,38})(?![0-9A-Za-z_-])/g },
  { id: 'telegram-token', name: 'Telegram bot token', re: /\b(\d{8,10}:AA[0-9A-Za-z_-]{33})(?![0-9A-Za-z_-])/g },
  { id: 'twilio-key', name: 'Twilio API key', re: /\b(SK[0-9a-f]{32})\b/g, near: /twilio/i },
  { id: 'sendgrid-key', name: 'SendGrid API key', re: /\b(SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43})(?![0-9A-Za-z_-])/g, sev: 'critical' },
  { id: 'mailgun-key', name: 'Mailgun key', re: /\b(key-[0-9a-f]{32})\b/g },
  { id: 'resend-key', name: 'Resend API key', re: /\b(re_[0-9A-Za-z]{8}_[0-9A-Za-z]{24})\b/g },
  { id: 'shopify-token', name: 'Shopify token', re: /\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b/g, sev: 'critical' },
  { id: 'digitalocean-token', name: 'DigitalOcean token', re: /\b(do[opr]_v1_[0-9a-f]{64})\b/g, sev: 'critical' },
  { id: 'cloudflare-token', name: 'Cloudflare API token', re: /cloudflare[\w.-]{0,30}(?:token|key)["']?\s*[:=]\s*["']?([0-9A-Za-z_-]{37,40})(?![0-9A-Za-z_-])/gi, check: (v) => entropy(v) > 3.6 },
  { id: 'vercel-token', name: 'Vercel token', re: /vercel[\w.-]{0,20}token["']?\s*[:=]\s*["']?([0-9A-Za-z]{24})\b/gi, check: (v) => entropy(v) > 3.4 },
  { id: 'supabase-key', name: 'Supabase secret key', re: /\b(sb_secret_[0-9A-Za-z_-]{31,40}|sbp_[0-9a-f]{40})/g, sev: 'critical' },
  { id: 'supabase-service-role', name: 'Supabase service_role key', re: /\b(eyJ[0-9A-Za-z_-]{10,200}\.eyJ[0-9A-Za-z_-]{20,1000}\.[0-9A-Za-z_-]{20,200})/g, sev: 'critical', check: (v) => /"role"\s*:\s*"service_role"/.test(b64(v.split('.')[1])) },
  { id: 'linear-key', name: 'Linear API key', re: /\b(lin_api_[0-9A-Za-z]{40})\b/g },
  { id: 'notion-token', name: 'Notion token', re: /\b(ntn_[0-9A-Za-z]{40,50}|secret_[0-9A-Za-z]{43})\b/g },
  { id: 'figma-token', name: 'Figma token', re: /\b(figd_[0-9A-Za-z_-]{40,50})(?![0-9A-Za-z_-])/g },
  { id: 'postman-key', name: 'Postman API key', re: /\b(PMAK-[0-9a-f]{24}-[0-9a-f]{34})\b/g },
  { id: 'databricks-token', name: 'Databricks token', re: /\b(dapi[0-9a-f]{32}(?:-\d)?)\b/g },
  { id: 'vault-token', name: 'HashiCorp Vault token', re: /\b(hvs\.[0-9A-Za-z_-]{90,120})/g, sev: 'critical' },
  { id: 'doppler-token', name: 'Doppler token', re: /\b(dp\.(?:pt|st|sa|ct)\.[0-9A-Za-z._-]{40,60})/g },
  { id: 'age-key', name: 'age private key', re: /\b(AGE-SECRET-KEY-1[0-9A-Z]{58})\b/g, sev: 'critical' },
  { id: 'private-key', name: 'Private key', re: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----(?:\\n|\s)[A-Za-z0-9+/=\\\s:,-]{64,})/g, sev: 'critical', keep: 22 },
  { id: 'db-url-password', name: 'Database address with a password', re: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql):\/\/[^\s:/@"'`<>${}]{0,80}:[^\s@"'`<>${}/]{3,120}@[^\s"'`<>/${}]{3,200})/g, sev: 'high', keep: 0, check: (v) => { const m = /:\/\/[^:]*:([^@]+)@([^:/?]+)/.exec(v); return !!m && !dummy(m[1]) && !/^(localhost|127\.0\.0\.1|0\.0\.0\.0|db|postgres|mysql|mongo|redis|host|hostname|example\..*|.*\.example(\..*)?)$/i.test(m[2]); } },
  { id: 'basic-auth-url', name: 'Web address with a password in it', re: /\b(https?:\/\/[^\s:/@"'`<>${}]{1,60}:[^\s@"'`<>${}/]{6,120}@[a-z0-9.-]{3,200})/gi, sev: 'medium', keep: 0, check: (v) => { const p = /:\/\/[^:]*:([^@]+)@/.exec(v)?.[1] ?? ''; return !dummy(p) && !/example\.(com|org|net)/.test(v); } },
];

// key = "value" pairs whose name says secret. Needs a random-looking value.
const GENERIC = /(?<![A-Za-z])([\w.-]{0,40}(?:secret|passwd|password|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|encryption[_-]?key|signing[_-]?key|bearer)[\w.-]{0,20})["']?\s*(?:[:=]|=>|:=)\s*(?:"([^"\s]{8,200})"|'([^'\s]{8,200})'|`([^`\s$]{8,200})`)/gi;
const ENV_LINE = /^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]{0,60}(?:SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN)[A-Z0-9_]{0,20})[ \t]*=[ \t]*([^\s"'#$<{][^\s#]{11,200})[ \t]*$/gm;

export function entropy(s: string): number {
  const c = new Map<string, number>();
  for (const x of s) c.set(x, (c.get(x) ?? 0) + 1);
  let h = 0;
  for (const n of c.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}
function b64(s: string): string {
  try { return atob(s.replace(/-/g, '+').replace(/_/g, '/')); } catch { return ''; }
}
/** Values that are clearly stand-ins: "your-api-key", "xxxx", "changeme", ${VAR}. */
export function dummy(v: string): boolean {
  if (/^(.)\1+$/.test(v) || /(.)\1{7,}/.test(v)) return true;
  if (/\$\{|\{\{|<[^>]*>|%\w+%|process\.env|os\.environ|import\.meta|getenv/i.test(v)) return true;
  return /example|sample|placeholder|your[-_ ]?|change[-_]?me|dummy|fake|xxxx|redacted|not[-_]?a?[-_]?real|insert[-_]|replace[-_]|todo|\.\.\.|\*{3,}|1234567890abcdef|abcdefghij|^(password|passwd|postgres|secret|admin|root|user|pass|test|testing|guest|mysql|mongo|redis|string|undefined|null|true|false)\d{0,4}$/i.test(v);
}
export function mask(v: string, keep = 4): string {
  const flat = v.replace(/\s+/g, ' ');
  return `${flat.slice(0, Math.min(keep, Math.floor(flat.length / 4)))}…[hidden, ${v.length} characters]`;
}

export function findSecrets(text: string, opts: { generic?: boolean } = {}): SecretHit[] {
  const hits: SecretHit[] = [];
  const add = (h: SecretHit) => { if (!hits.some((x) => h.index < x.index + x.length && x.index < h.index + h.length)) hits.push(h); };
  for (const d of D) {
    d.re.lastIndex = 0;
    for (let m; (m = d.re.exec(text)); ) {
      const v = m[1], index = m.index + m[0].indexOf(v);
      if (!v || (d.id !== 'private-key' && d.id !== 'gcp-service-account' && d.check === undefined && dummy(v))) continue;
      if (d.check && (!d.check(v) || (d.id !== 'db-url-password' && d.id !== 'basic-auth-url' && dummy(v)))) continue;
      if (d.near && !d.near.test(text.slice(Math.max(0, index - 200), index + 200))) continue;
      add({ id: d.id, name: d.name, severity: d.sev ?? 'high', confidence: 'high', index, length: v.length, masked: d.keep === 0 ? v.replace(/(:\/\/[^:]*:)[^@]+@/, '$1[hidden]@') : mask(v, d.keep) });
    }
  }
  if (opts.generic !== false) {
    const gen = (key: string, v: string, index: number) => {
      if (dummy(v) || /^[a-z]+([-_ .][a-z]+)*$/i.test(v) || /^(https?:|\/|\.|#|data:|@)/.test(v) || /[()[\]{};]|\s/.test(v) || !/^[\x21-\x7e]+$/.test(v) || /^\$|^\+|"/.test(v)) return;
      if (/(name|label|field|type|url|uri|path|id|header|prefix|regex|pattern|placeholder|hint|title|message|error|class|selector|public)s?$/i.test(key)) return;
      const e = entropy(v), pw = /passw/i.test(key);
      if (pw ? e < 2.6 || !/\d|[^\w]/.test(v) : e < 3.4 || !/\d/.test(v)) return;
      add({ id: pw ? 'hardcoded-password' : 'hardcoded-secret', name: pw ? 'Password written in the code' : 'Secret written in the code', severity: 'high', confidence: 'medium', index, length: v.length, masked: mask(v, 2) });
    };
    GENERIC.lastIndex = 0;
    for (let m; (m = GENERIC.exec(text)); ) { const v = m[2] ?? m[3] ?? m[4]; gen(m[1], v, m.index + m[0].lastIndexOf(v)); }
    ENV_LINE.lastIndex = 0;
    for (let m; (m = ENV_LINE.exec(text)); ) gen(m[1], m[2], m.index + m[0].lastIndexOf(m[2]));
  }
  return hits.sort((a, b) => a.index - b.index);
}
/** Replaces every secret in a text with its masked form. */
export function redact(text: string): string {
  let out = '', at = 0;
  for (const h of findSecrets(text)) { out += text.slice(at, h.index) + h.masked; at = h.index + h.length; }
  return out + text.slice(at);
}
export const SECRET_KINDS = D.length + 2;
