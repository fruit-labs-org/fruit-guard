// Checks that need no data flow: dangerous settings, weak crypto, and risky lines in languages
// and config files that the flow reader does not cover.
import { extname, basename } from 'node:path';

type L = { rule: string; re: RegExp; ext?: string; file?: RegExp; not?: RegExp; near?: RegExp; span?: number; conf?: 'high' | 'medium' | 'low'; notTest?: boolean };
const JS = 'js,mjs,cjs,jsx,ts,mts,cts,tsx,vue,svelte,astro,html', PY = 'py', PHP = 'php', RB = 'rb,erb', JAVA = 'java,kt', GO = 'go', CS = 'cs', SH = 'sh,bash,zsh', YML = 'yml,yaml', C = 'c,h,cc,cpp,cxx,hpp';
const SQL = '(?:SELECT\\b.{1,120}\\bFROM|INSERT\\s+INTO|UPDATE\\s+\\S+\\s+SET|DELETE\\s+FROM)\\b';
const SECRETISH = /token|secret|passw|otp|session|nonce|salt|csrf|api_?key|invite|reset|verif|auth/i;

const RULES: L[] = [
  { rule: 'tls-check-off', re: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED['"\]]*\s*[:=]\s*['"]?0/, ext: `${JS},sh,yml,yaml,env,json` },
  { rule: 'tls-check-off', re: /\bverify\s*=\s*False\b|_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False/, ext: PY, not: /jwt|decode/ },
  { rule: 'tls-check-off', re: /InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|VERIFY_NONE|ServerCertificateValidationCallback\s*\+?=.*true|danger_accept_invalid_certs\(true\)|TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER/, ext: `${GO},${PHP},${RB},${JAVA},${CS},rs` },
  { rule: 'weak-password-hash', re: /createHash\(\s*['"](?:md5|sha1|sha256|sha512)['"]\s*\)[^;\n]{0,80}passw|passw\w*[^;\n]{0,60}createHash\(\s*['"](?:md5|sha1|sha256|sha512)/i, ext: JS },
  { rule: 'weak-password-hash', re: /hashlib\.(?:md5|sha1|sha256|sha512)\([^)\n]{0,60}passw|passw\w*\s*=\s*hashlib\.(?:md5|sha1|sha256)/i, ext: PY },
  { rule: 'weak-password-hash', re: /\b(?:md5|sha1)\s*\(\s*\$\w*pass/i, ext: PHP },
  { rule: 'weak-hash', re: /createHash\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|md5\.New\(\)|sha1\.New\(\)|MD5\.Create\(\)/, ext: `${JS},${PY},${JAVA},${GO},${CS}`, not: /usedforsecurity\s*=\s*False/, notTest: true },
  { rule: 'weak-cipher', re: /createCipher\(|createCipheriv\(\s*['"](?:des|rc4|aes-\d+-ecb|bf)|MODE_ECB|\bDES\.new|ARC4\.new|Cipher\.getInstance\(\s*"(?:DES|RC4|AES(?:\/ECB[^"]*)?")|des\.NewCipher|rc4\.NewCipher|CipherMode\.ECB/i, ext: `${JS},${PY},${JAVA},${GO},${CS}` },
  { rule: 'insecure-random', re: /Math\.random\(\)/, ext: JS, near: SECRETISH, not: /color|colour|position|angle|delay|animation|key=|Skeleton|mock|author/i, notTest: true, conf: 'medium' },
  { rule: 'insecure-random', re: /\brandom\.(?:choice|choices|randint|random|randrange|sample|getrandbits)\(/, ext: PY, near: SECRETISH, notTest: true, conf: 'medium' },
  { rule: 'insecure-random', re: /\b(?:mt_rand|rand|uniqid)\(/, ext: PHP, near: SECRETISH, conf: 'medium' },
  { rule: 'jwt-none', re: /algorithms?['"]?\s*[:=]\s*\[?\s*['"]none['"]|verify_signature['"]?\s*[:=]\s*(?:False|false)|jwt\.decode\([^)\n]*verify\s*=\s*False/i, ext: `${JS},${PY}` },
  { rule: 'jwt-not-verified', re: /\b(?:jwt|jsonwebtoken|jose)\.decode\(|\bjwtDecode\(|\bjwt_decode\(/, ext: 'js,mjs,cjs,ts,mts,cts', conf: 'low' },
  { rule: 'default-secret', re: /process\.env\.\w*(?:SECRET|PRIVATE_KEY|PASSWORD|JWT|SESSION|ENCRYPTION)\w*\s*(?:\|\||\?\?)\s*['"`][^'"`]+['"`]/, ext: JS, notTest: true },
  { rule: 'default-secret', re: /(?:os\.getenv|os\.environ\.get|config)\(\s*['"]\w*(?:SECRET|PRIVATE_KEY|PASSWORD|JWT)\w*['"]\s*,\s*(?:default\s*=\s*)?['"][^'"]+['"]/, ext: PY, notTest: true },
  { rule: 'cors-open-credentials', re: /origin\s*:\s*(?:true|['"]\*['"]|\(\s*\w+\s*,\s*\w+\s*\)\s*=>\s*\w+\(null,\s*true\))/, ext: JS, near: /credentials\s*:\s*true/, span: 4 },
  { rule: 'cors-open-credentials', re: /Access-Control-Allow-Origin['"]\s*[,:\]=]+\s*(?:req|request)\.headers/i, ext: JS, near: /Allow-Credentials/i, span: 4 },
  { rule: 'cors-open-credentials', re: /allow_origins\s*=\s*\[\s*['"]\*['"]/, ext: PY, near: /allow_credentials\s*=\s*True/, span: 5 },
  { rule: 'cookie-unsafe', re: /httpOnly\s*:\s*false|httponly\s*=\s*False/i, ext: `${JS},${PY}` },
  { rule: 'cookie-unsafe', re: /\.cookie\(\s*['"][\w-]*(?:session|token|jwt|auth|sid)[\w-]*['"]\s*,(?![^\n]*httpOnly)[^\n]*(?:\)|\{[^\n]*\})\s*;?\s*$/i, ext: 'js,mjs,cjs,ts,mts,cts', conf: 'medium' },
  { rule: 'debug-on', re: /\.run\([^)\n]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b/, ext: PY, conf: 'medium', notTest: true },
  { rule: 'debug-on', re: /display_errors['"]?\s*,\s*['"]?(?:1|on)/i, ext: PHP, conf: 'medium' },
  { rule: 'public-secret', re: /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY)_\w*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|PASSWORD|ADMIN_KEY|DATABASE_URL|OPENAI|ANTHROPIC)\w*/, not: /PUBLISHABLE|SITE_KEY|RESET_PASSWORD|FORGOT|PASSWORD_(?:MIN|URL|LENGTH|RESET|ENABLED|AUTH|LOGIN|POLICY)|(?:OPENAI|ANTHROPIC)_(?:MODEL|URL|BASE|ENABLED)/ },
  { rule: 'service-key-in-client', re: /SERVICE_ROLE|service_role/, ext: 'js,jsx,ts,tsx,vue,svelte,html', near: /^['"]use client['"]/m, span: 1e9 },
  { rule: 'open-database-rules', re: /allow\s+(?:read|write|read\s*,\s*write)[^:;]*:?\s*if\s+true\s*;|"\.(?:read|write)"\s*:\s*(?:true|"true")/, file: /\.rules$|rules\.json$|firebase/ },
  { rule: 'rls-off', re: /disable\s+row\s+level\s+security/i, ext: 'sql' },
  { rule: 'open-database-rules', re: /create\s+policy[\s\S]{0,300}?for\s+(?:all|update|delete|insert)[\s\S]{0,120}?(?:using|with\s+check)\s*\(\s*true\s*\)/i, ext: 'sql', span: 6, conf: 'medium', not: /service_role/ },
  { rule: 'open-database-rules', re: /grant\s+all\b.{0,120}\bto\s+(?:public|anon)\b/i, ext: 'sql' },
  { rule: 'auth-stub', re: /(?:function\s+|const\s+|def\s+)(?:is_?|check_?|has_?|verify_?|can_?|require_?)(?:admin|auth\w*|permission\w*|access\w*|authorized|logged_?in|owner|role)\w*\s*(?:=\s*)?(?:async\s*)?\([^)]*\)\s*(?::\s*\w+(?:<\w+>)?|->\s*\w+)?\s*(?:=>)?\s*[{:]?\s*(?:(?:\/\/|#)[^\n]*\n\s*)*(?:return\s+)?(?:true|True)\b\s*;?\s*(?:\}|$|\n\s*\n|\n(?=\S))/i, ext: `${JS},${PY}`, notTest: true },
  { rule: 'hardcoded-login', re: /(?:passw(?:or)?d|passwd|pwd)\w*\s*={2,3}\s*['"][^'"\s]{3,}['"]|['"][^'"\s]{3,}['"]\s*={2,3}\s*\w*passw(?:or)?d\b/i, ext: `${JS},${PY},${PHP},${RB},${GO}`, not: /typeof|type\s*={2,3}|\btype\b|===?\s*['"](?:password|text|undefined|string|hidden|string|confirm\w*)['"]|name\s*===?|field|autocomplete/i, notTest: true, conf: 'medium' },
  { rule: 'token-in-storage', re: /localStorage\.setItem\(\s*['"`][\w-]*(?:token|jwt|secret|session)[\w-]*['"`]/i, ext: JS },
  { rule: 'unsafe-html', re: /bypassSecurityTrust(?:Html|Script|ResourceUrl|Url)\(/, ext: JS, conf: 'medium' },
  { rule: 'xml-external', re: /feature_external_[gp]es\s*,\s*True|noent\s*:\s*true|resolve_entities\s*=\s*True|LIBXML_NOENT|XMLConstants\.FEATURE_SECURE_PROCESSING\s*,\s*false/, ext: `${JS},${PY},${PHP},${JAVA}` },
  { rule: 'world-writable', re: /\bchmod\b[^\n]{0,20}\b0?o?777\b|chmod(?:Sync)?\([^)\n]*0?o?777/, notTest: true, file: /(?:\.(?:sh|bash|js|mjs|ts|py|rb|php|go|ya?ml)|Dockerfile[^/]*)$/ },
  { rule: 'pipe-to-shell', re: /\b(?:curl|wget)\b[^\n|]{3,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/, file: /(?:\.(?:sh|bash|ya?ml)|Dockerfile[^/]*)$/ },
  // PHP
  { rule: 'sql-injection', re: new RegExp(`(?:query|prepare|exec|mysqli_query|mysql_query)\\s*\\([^;\\n]*(?:${SQL})?[^;\\n]*\\$_(?:GET|POST|REQUEST|COOKIE)`, 'i'), ext: PHP },
  { rule: 'sql-string-building', re: new RegExp(`["']\\s*${SQL}[^;\\n]*(?:["']\\s*\\.\\s*\\$\\w+|\\{?\\$\\w+)`, 'i'), ext: PHP, conf: 'medium' },
  { rule: 'command-injection', re: /\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)|`[^`\n]*\$_(?:GET|POST|REQUEST)/, ext: PHP, not: /escapeshellarg|escapeshellcmd/ },
  { rule: 'code-injection', re: /\beval\s*\([^;\n]*\$|\b(?:include|require)(?:_once)?\s*\(?[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)|\bassert\s*\(\s*\$_/, ext: PHP },
  { rule: 'xss', re: /(?:\becho\b|<\?=|\bprint\b)[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER\[['"](?:PHP_SELF|REQUEST_URI))/, ext: PHP, not: /htmlspecialchars|htmlentities|intval|\(int\)|strip_tags|esc_html|esc_attr|json_encode/ },
  { rule: 'unsafe-deserialization', re: /\bunserialize\s*\(\s*\$(?!.*allowed_classes)/, ext: PHP },
  { rule: 'path-traversal', re: /\b(?:file_get_contents|fopen|readfile|unlink|file_put_contents)\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/, ext: PHP, not: /basename/ },
  // Ruby
  { rule: 'sql-injection', re: /\.(?:where|find_by_sql|execute|order|select|joins|group|having|exec_query)\s*\(?\s*"[^"\n]*#\{[^}\n]*params/, ext: RB },
  { rule: 'sql-string-building', re: /\.(?:where|find_by_sql|execute|exec_query)\s*\(?\s*"[^"\n]*#\{/, ext: RB, conf: 'medium' },
  { rule: 'command-injection', re: /(?:\bsystem|\bexec|\bspawn|%x|Open3\.\w+|IO\.popen)\s*[({ ]\s*"[^"\n]*#\{|`[^`\n]*#\{[^`\n]*params/, ext: RB },
  { rule: 'code-injection', re: /\b(?:eval|instance_eval|class_eval|constantize|send)\s*\(?\s*params/, ext: RB },
  { rule: 'unsafe-deserialization', re: /\bMarshal\.load\s*\(?\s*(?:params|cookies|request)|YAML\.(?:load|unsafe_load)\s*\(?\s*(?:params|request)/, ext: RB },
  { rule: 'mass-assignment', re: /params\.permit!|\.(?:new|create|update)\(\s*params\[/, ext: RB },
  { rule: 'xss', re: /(?:\braw\s*\(?|\.html_safe)[^\n]*params|params[^\n]*\.html_safe/, ext: RB },
  // Go
  { rule: 'sql-string-building', re: new RegExp(`fmt\\.Sprintf\\(\\s*["\`]\\s*${SQL}[^\\n]*%[svq]|\\.(?:Query|Exec|QueryRow)(?:Context)?\\([^\\n]*["\`]\\s*\\+\\s*\\w`, 'i'), ext: GO, conf: 'medium' },
  { rule: 'command-injection', re: /exec\.Command(?:Context)?\([^\n]*"(?:ba|z)?sh"\s*,\s*"-c"\s*,\s*(?!["`][^"`]*["`]\s*\))/, ext: GO, conf: 'medium' },
  { rule: 'path-traversal', re: /(?:os\.(?:Open|ReadFile|Create|Remove)|ioutil\.ReadFile|http\.ServeFile)\([^\n]*(?:r\.URL|r\.FormValue|c\.(?:Query|Param))/, ext: GO },
  { rule: 'ssrf', re: /http\.(?:Get|Post)\([^\n]*(?:r\.URL\.Query|r\.FormValue|c\.Query)/, ext: GO },
  // Java, Kotlin
  { rule: 'sql-string-building', re: new RegExp(`(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery|prepareStatement|queryForObject|queryForList|rawQuery|query)\\s*\\([^;\\n]*"[^"\\n]*"\\s*\\+\\s*\\w|"\\s*${SQL}[^"\\n]*"\\s*\\+\\s*\\w`, 'i'), ext: JAVA, conf: 'medium' },
  { rule: 'command-injection', re: /getRuntime\(\)\.exec\([^;\n]*(?:\+|getParameter)/, ext: JAVA, conf: 'medium' },
  { rule: 'unsafe-deserialization', re: /new\s+ObjectInputStream\s*\(|\bXMLDecoder\s*\(|enableDefaultTyping\s*\(/, ext: JAVA, conf: 'medium' },
  // C#
  { rule: 'sql-string-building', re: new RegExp(`(?:SqlCommand|ExecuteSqlRaw|FromSqlRaw|CommandText)\\b[^;\\n]*(?:\\$@?"[^"\\n]*\\{|"\\s*\\+\\s*\\w)|\\$@?"\\s*${SQL}[^"\\n]*\\{`, 'i'), ext: CS, conf: 'medium' },
  { rule: 'unsafe-deserialization', re: /new\s+(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|SoapFormatter)\s*\(|TypeNameHandling\.(?:All|Auto|Objects)/, ext: CS },
  // Rust, C
  { rule: 'sql-string-building', re: new RegExp(`format!\\(\\s*"\\s*${SQL}[^"\\n]*\\{`, 'i'), ext: 'rs', conf: 'medium' },
  { rule: 'buffer-overflow', re: /(?<![\w.])(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(/, ext: C, conf: 'medium' },
  { rule: 'command-injection', re: /(?<![\w.])(?:system|popen)\s*\(\s*(?!")[a-z_]\w*/, ext: C, conf: 'medium' },
  // Shell
  { rule: 'code-injection', re: /(?:^|[;&|]\s*|\s)eval\s+["']?\$(?:\{?[1-9@*]|\{?(?:QUERY_STRING|INPUT))/, ext: SH, conf: 'medium' },
  // Docker, compose, Kubernetes, Terraform
  { rule: 'docker-secret', re: /^\s*(?:ENV|ARG)\s+\w*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)\w*[= ]\s*["']?(?!\$|["']?\s*$)[^\s"']{4,}/im, file: /Dockerfile[^/]*$/ },
  { rule: 'docker-socket', re: /\/var\/run\/docker\.sock\s*:/, ext: YML },
  { rule: 'privileged-container', re: /^\s*(?:-\s*)?privileged\s*:\s*true/, ext: YML },
  { rule: 'open-to-world', re: /cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"/, ext: 'tf', near: /ingress|from_port\s*=\s*(?:22|3306|5432|6379|27017|3389)/, span: 8, conf: 'medium' },
  { rule: 'open-to-world', re: /acl\s*=\s*"public-read(?:-write)?"|publicly_accessible\s*=\s*true/, ext: 'tf' },
  // GitHub Actions
  { rule: 'actions-injection', re: /\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits)[\w.*[\]]*\.(?:title|body|message|label|ref|name|email)|github\.head_ref)\s*\}\}/, file: /\.github\/(?:workflows|actions)\/.*\.ya?ml$/, near: /(?:^|\n)\s*(?:-\s*)?(?:run|script)\s*:/, span: 12, not: /^\s*(?:-\s*)?(?:if|name|with|title|body|ref|[A-Z][A-Z0-9_]*|group|branch)\s*:/ },
  { rule: 'actions-untrusted-checkout', re: /ref\s*:\s*\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)\s*\}\}/, file: /\.github\/workflows\/.*\.ya?ml$/, near: /pull_request_target/, span: 1e9 },
  { rule: 'actions-write-all', re: /^\s*permissions\s*:\s*write-all/, file: /\.github\/workflows\/.*\.ya?ml$/ },
  { rule: 'actions-unpinned', re: /uses\s*:\s*(?!actions\/|github\/|\.\/|docker:)[\w-]+\/[\w./-]+@(?![0-9a-f]{40}\b)[\w.-]+/, file: /\.github\/workflows\/.*\.ya?ml$/ },
];
const byExt = new Map<string, L[]>();
const exts = new Map(RULES.filter((r) => r.ext).map((r) => [r, new Set(r.ext!.split(','))]));

/** Replaces comments with spaces, so notes never count as code. Keeps every position. */
export function blankComments(src: string, ext: string): string {
  const slash = /^(?:jsx?|mjs|cjs|tsx?|mts|cts|vue|svelte|astro|php|java|kt|go|cs|rs|c|h|cc|cpp|cxx|hpp|tf|rules)$/.test(ext), hash = /^(?:py|rb|sh|bash|zsh|ya?ml|php|tf|env|toml)$/.test(ext) || ext === '', dash = ext === 'sql';
  if (!slash && !hash && !dash) return src;
  const o = src.split('');
  const blank = (a: number, b: number) => { for (let i = a; i < b; i++) if (o[i] !== '\n') o[i] = ' '; };
  for (let i = 0, line = true; i < src.length; ) {
    const c = src[i], d = src[i + 1];
    if (c === '"' || c === "'" || (c === '`' && slash)) {
      if (ext === 'py' && src.startsWith(c.repeat(3), i)) { const e = src.indexOf(c.repeat(3), i + 3); const end = e < 0 ? src.length : e + 3; if (line) blank(i, end); i = end; line = false; continue; }
      let k = i + 1;
      while (k < src.length && src[k] !== c && (c === '`' || src[k] !== '\n')) k += src[k] === '\\' ? 2 : 1;
      i = k + 1; line = false; continue;
    }
    // a regular expression such as /['"]/ would confuse the string reader
    if (slash && c === '/' && d !== '/' && d !== '*' && /[=(,:;!&|?{}[\n]\s*$|\breturn\s*$/.test(src.slice(Math.max(0, i - 12), i))) { let k = i + 1, set = false; while (k < src.length && src[k] !== '\n' && (set || src[k] !== '/')) { if (src[k] === '\\') k++; else if (src[k] === '[') set = true; else if (src[k] === ']') set = false; k++; } i = k + 1; line = false; continue; }
    if ((slash && c === '/' && d === '/' && src[i - 1] !== ':') || (dash && c === '-' && d === '-') || (hash && c === '#' && (i === 0 || /\s/.test(src[i - 1])))) { let e = src.indexOf('\n', i); if (e < 0) e = src.length; blank(i, e); i = e; continue; }
    if ((slash || dash) && c === '/' && d === '*') { let e = src.indexOf('*/', i + 2); e = e < 0 ? src.length : e + 2; blank(i, e); i = e; continue; }
    if (c === '\n') line = true; else if (!/\s/.test(c)) line = false;
    i++;
  }
  return o.join('');
}
export const isTest = (f: string) => /(?:^|\/)(?:tests?|__tests__|spec|specs|fixtures?|__mocks__|mocks?|examples?|e2e|cypress|testdata|bench|benchmarks?|stories)\/|[._-](?:test|spec|stories|mock)\.[a-z]+$|(?:^|\/)(?:test_[^/]+|conftest)\.py$/i.test(f);

export interface LineHit { rule: string; index: number; confidence: 'high' | 'medium' | 'low' }
export function checkLines(file: string, src: string): LineHit[] {
  const path = file.replace(/\\/g, '/'), ext = extname(path).slice(1).toLowerCase() || (/^\.env/.test(basename(path)) ? 'env' : '');
  const cacheKey = ext;
  let set = byExt.get(cacheKey);
  if (!set) byExt.set(cacheKey, (set = RULES.filter((r) => !r.ext || exts.get(r)!.has(ext))));
  const mine = set.filter((r) => !r.file || r.file.test(path));
  if (!mine.length) return [];
  const code = blankComments(src, ext), test = isTest(path), out: LineHit[] = [];
  // Minified code: skip the line rules, the result would be noise.
  if (src.length > 5000 && src.length / (src.split('\n').length || 1) > 500) return [];
  const starts = [0];
  for (let i = 0; i < code.length; i++) if (code[i] === '\n') starts.push(i + 1);
  const lineAt = (i: number) => { let a = 0, b = starts.length - 1; while (a < b) { const m = (a + b + 1) >> 1; if (starts[m] <= i) a = m; else b = m - 1; } return a; };
  const text = (a: number, b: number) => code.slice(starts[Math.max(0, a)], starts[Math.min(starts.length, b + 1)] ?? code.length);
  for (const r of mine) {
    if (r.notTest && test) continue;
    // auth-stub looks for a comment too, so it reads the original
    const hay = r.rule === 'auth-stub' ? src : code;
    const re = new RegExp(r.re.source, [...new Set(r.re.flags + 'gm')].join(''));
    let n = 0;
    for (let m; n < 50 && (m = re.exec(hay)); n++) {
      if (!m[0]) { re.lastIndex++; continue; }
      const at = m.index + (m[0].length - m[0].trimStart().length), l = lineAt(at), line = text(l, l);
      if (r.not?.test(line)) continue;
      const span = r.span ?? 0;
      if (r.near && !r.near.test(span > 1e6 ? code : text(l - span, l + (r.file?.source.includes('github') ? 0 : span)))) continue;
      if (r.rule === 'weak-hash' && out.some((x) => x.rule === 'weak-password-hash' && lineAt(x.index) === l)) continue;
      if (r.rule === 'sql-string-building' && out.some((x) => x.rule === 'sql-injection' && lineAt(x.index) === l)) continue;
      out.push({ rule: r.rule, index: at, confidence: r.conf ?? 'high' });
    }
  }
  if (/(?:^|\/)Dockerfile[^/]*$/.test(path) && /^\s*FROM\b/im.test(code) && !/^\s*USER\s+(?!root\b|0\b)/im.test(code)) out.push({ rule: 'docker-root', index: code.search(/^\s*FROM\b/im), confidence: 'medium' });
  return out;
}
export const LINE_RULES = RULES.length;
