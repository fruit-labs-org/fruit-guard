// What the shield looks for. Every pattern is bounded, so a long input cannot make it slow.
export type Where = 'path' | 'query' | 'body' | 'header' | 'cookie';
export type Kind =
  | 'sql-injection' | 'nosql-injection' | 'script-injection' | 'path-traversal' | 'command-injection' | 'template-injection'
  | 'log4shell' | 'prototype-pollution' | 'server-request-forgery' | 'xml-entities' | 'header-injection' | 'ldap-injection'
  | 'unsafe-object' | 'request-smuggling' | 'forged-token' | 'graphql-abuse' | 'scanner' | 'trap' | 'prompt-injection' | 'too-large' | 'bad-request' | 'rate-limit' | 'banned';

/** bare: only when the whole value is one short token, so an article that mentions it still passes. */
export type Pattern = { kind: Kind; re: RegExp; bare?: boolean; in?: Where[] };

const CMDS = '(?:cat|ls|id|whoami|uname|curl|wget|nc|ncat|bash|sh|zsh|python[23]?|perl|ruby|php|powershell|pwsh|cmd|ping|nslookup|dig|rm|chmod|chown|kill|env|printenv|sleep|netstat|ifconfig|touch|echo|base64|node|tftp|telnet|ssh|scp|dir|type|net|printf|tee|awk|sed|find|xargs|rev|tac|head|tail|more|less|nl|grep|wc|sort|expr|passthru|system)';
export const PATTERNS: Pattern[] = [
  { kind: 'sql-injection', re: /['"`)]\s{0,20}(?:or|and|xor|\|\||&&)\s{0,20}(?:not\s{1,5})?['"(]{0,3}\s{0,5}[\w.'"]{1,40}['")]{0,3}\s{0,20}(?:=|<|>|!=|\blike\b|\bis\b|\bin\s?\(|\bbetween\b|\brlike\b|\bregexp\b)/ },
  { kind: 'sql-injection', re: /(?:^|[\s'")\d])(?:or|and|having|\|\||&&)\s{1,20}\(?(['"]?)(\w{1,20})\1\s{0,10}=\s{0,10}\1\2(?!\w)/ },
  { kind: 'sql-injection', re: /['"]\s{0,10}(?:or|\|\|)\s{0,10}(?:true|1)\s{0,10}(?:--|#|\/\*|;|$)/ },
  { kind: 'sql-injection', re: /\bunion\b\s{1,20}(?:all\s{1,20}|distinct\s{1,20})?\(?\s{0,20}select\b/ },
  { kind: 'sql-injection', re: /;\s{0,20}(?:(?:drop|alter|truncate|create)\s{1,20}(?:table|database|schema|user|view|index|function|procedure|role)\b|delete\s{1,20}from\b|insert\s{1,20}into\b|update\s{1,20}[\w."`]{1,60}\s{1,20}set\b|exec(?:ute)?\s{1,20}(?:xp_|sp_|master|immediate|\()|declare\s{1,20}@|shutdown\b\s{0,5}(?:--|;|$)|grant\s{1,20}all\b)/ },
  { kind: 'sql-injection', re: /\b(?:pg_sleep|benchmark|extractvalue|updatexml|load_file|utl_http\.request|utl_inaddr\.get_host_address|dbms_pipe\.receive_message|dbms_ldap\.init|randomblob|make_set|elt)\s{0,5}\(|\bwaitfor\s{1,10}(?:delay|time)\b|\bxp_(?:cmdshell|dirtree|fileexist|regread)\b/ },
  { kind: 'sql-injection', re: /(?:\b(?:and|or|select|xor)\b|[(,;'"*+-])\s{0,10}\(?\s{0,5}(?:select\s{1,5})?sleep\s{0,5}\(\s{0,5}\d/ },
  { kind: 'sql-injection', re: /['"\d]\)?\)?\s{0,10}(?:--|#|\/\*)[\s+-]{0,5}$/, bare: false, in: ['path', 'query'] },
  { kind: 'sql-injection', re: /^[^\s]{0,80}['"]\)?\)?\s{0,10}(?:--|#|\/\*)[\s+-]{0,5}$/ },
  { kind: 'sql-injection', re: /\binformation_schema\b\s{0,3}\.|\bsqlite_(?:master|schema)\b|\bpg_(?:catalog|shadow|user)\b\s{0,3}[.\s]|\bmysql\s{0,3}\.\s{0,3}user\b|\binto\s{1,10}(?:out|dump)file\b/ },
  { kind: 'sql-injection', re: /['"\d)]\s{0,10}(?:and|or|xor)\s{1,20}\(*\s{0,10}(?:select\b|\w{2,30}\(|(?:ascii|substr|substring|length|exists|if|char|ord|mid|cast|convert|version|database|user)\s{0,5}\()/ },
  { kind: 'sql-injection', re: /\border\s{1,10}by\s{1,10}\d{1,4}\s{0,10}(?:--|#|\/\*)|['"]\s{0,5}(?:group|order)\s{1,10}by\s{1,10}\d/ },
  { kind: 'sql-injection', re: /\(\s{0,10}select\b.{1,200}?\bfrom\b/ },
  { kind: 'sql-injection', re: /'\s{0,5}(?:\|\||\+)\s{0,5}\(?\s{0,5}(?:select|chr|char|concat|case)\b/ },

  { kind: 'script-injection', re: /<\s{0,10}\/?\s{0,10}script(?:[\s>/]|$)/ },
  { kind: 'script-injection', re: /<[a-z!][^>]{0,500}?[\s"'/]on[a-z]{3,25}\s{0,10}=/ },
  { kind: 'script-injection', re: /["'`][\s/]{0,10}(?:on(?:error|load|click|mouse[a-z]{2,6}|focus(?:in|out)?|blur|key(?:up|down|press)|toggle|animation[a-z]{3,9}|pointer[a-z]{2,8}|begin|start|wheel|copy|paste|input|change|submit|transitionend)\s{0,10}=|srcdoc\s{0,10}=|autofocus[\s=>\/])/ },
  { kind: 'script-injection', re: /(?:^\/?|=\s{0,5}["']?|\()\s{0,5}(?:javascript|vbscript|livescript):\s{0,5}(?:[^\s(=`[]{0,200}[(=`[]|\/\/|\/\*)/ },
  { kind: 'script-injection', re: /<\s{0,5}(?:iframe|object|embed|svg|math|base|meta|link|form|style|template|applet|frameset|isindex|portal|foreignobject)(?:[\s>/]|$)/ },
  { kind: 'script-injection', re: /(?:^|["'(=\s])data:(?:text\/html|image\/svg\+xml|application\/xhtml)/ },
  { kind: 'script-injection', re: /<!--\s{0,5}#\s{0,5}(?:exec|include|echo|config)\b/ },
  { kind: 'script-injection', re: /["'`;)]\s{0,5}[;,+-]?\s{0,5}(?:alert|confirm|prompt|eval|fetch|import|settimeout)\s{0,3}(?:\(|`)/ },
  { kind: 'script-injection', re: /(?<![\w-])(?:alert|confirm|prompt|eval|atob|setinterval|settimeout|execscript|mssetimmediate)(?:\?\.)?(?:\.(?:call|apply|bind|constructor))?(?:\(|`)/i },
  { kind: 'script-injection', re: /\bdocument\s{0,3}(?:\??\.|(?:\?\.)?\[\s{0,3}["'`])\s{0,3}(?:cookie|write(?:ln)?|domain|location|documentelement|body)\b(?=\s{0,5}["'`\]=(+.;)]|$)/ },
  { kind: 'script-injection', re: /\b(?:window|self|top|parent|globalthis|this|frames)\s{0,3}(?:\?\.)?\[\s{0,3}["'`/]|\[\s{0,3}["'`]constructor["'`]\s{0,3}\]|\bstring\.fromcharcode\s{0,3}\(/ },
  { kind: 'script-injection', re: /(?:^|[\s"'/<>+])on[a-z]{3,20}\s{0,5}=\s{0,5}["'`]?[\w$.]{1,60}\s{0,3}[(`=[]/ },

  { kind: 'path-traversal', re: /(?:\.{2,}[/\\]+){2}/ },
  { kind: 'path-traversal', re: /(?:^|[/\\=])\.{2}(?:[/\\;]|$)/, in: ['path', 'query'] },
  { kind: 'path-traversal', re: /\.{2}[/\\]+(?:etc|proc|windows|winnt|var|usr|root|home|\.env|\.git|\.ssh|web-inf|config)\b/ },
  { kind: 'path-traversal', re: /(?:^|[/\\])(?:etc[/\\](?:passwd|shadow|group|hosts|sudoers|issue)|proc[/\\]self[/\\]|root[/\\]\.ssh|windows[/\\](?:system32|win\.ini)|boot\.ini|web-inf[/\\]web\.xml|\.aws[/\\]credentials|\.ssh[/\\]id_)/, bare: true },
  { kind: 'path-traversal', re: /^\/?\\\\[\w.:$?-]{1,80}\\/, bare: true },
  { kind: 'path-traversal', re: /^(?:php|file|expect|phar|glob|zip|compress\.zlib|netdoc|jar):\/{0,3}/, bare: true },

  { kind: 'command-injection', re: new RegExp(`(?:[;|&]|\\|\\||&&)\\s{0,10}(?:/(?:usr/)?s?bin/)?${CMDS}\\s{0,5}(?:$|[;|&)\`'"#]|\\s-{1,2}\\w|\\s?[/~]|\\s\\$|\\s\\.|\\s?https?:|\\s\\d|\\s\\w+\\s{0,5}(?:$|[;|&>]))`) },
  { kind: 'command-injection', re: new RegExp(`(?:\\$\\(|\`)\\s{0,10}(?:/(?:usr/)?s?bin/)?${CMDS}\\b[^\`)]{0,200}(?:\\)|\`)`) },
  { kind: 'command-injection', re: new RegExp(`^[\\r\\n\\s]{1,20}(?:/(?:usr/)?s?bin/)?${CMDS}(?:\\s|$)`), in: ['query', 'path'] },
  { kind: 'command-injection', re: /\b(?:cat|less|more|head|tail|nl|tac|type|strings|base64)\s{1,10}(?:-\w+\s{1,5})?[/~](?:etc|proc|var|root|home|\.ssh|\.aws)\b/ },
  { kind: 'command-injection', re: /\$\{?ifs\b|\/bin\/(?:ba|z|da|k|c)?sh\b|\bcmd(?:\.exe)?\s{0,3}\/c\b|\bpowershell(?:\.exe)?\s{1,5}-(?:e|enc|encodedcommand|nop|w)\b|\/dev\/tcp\/|\|\s{0,5}(?:ba|z|da)?sh\s{0,5}$/ },
  { kind: 'command-injection', re: /\(\s{0,3}\)\s{0,3}\{\s{0,3}:?\s{0,3};\s{0,3}\}\s{0,3};/ },

  { kind: 'template-injection', re: /\{\{.{0,200}?(?:constructor|__\w{2,20}__|\bconfig\b\s{0,3}[.}|]|\bself\b\s{0,3}[._}]|\brequest\b\s{0,3}[.|[]|\d\s{0,3}\*\s{0,3}'?\d|cycler|lipsum|joiner|process\b|require\s{0,3}\(|\bglobal\b)/ },
  { kind: 'template-injection', re: /[$#@*]\{\s{0,5}(?:\d{1,6}\s{0,3}[*+]\s{0,3}\d{1,6}\s{0,3}\}|t\s{0,3}\(\s{0,3}java|new\s+java|''\.|"".|\w{0,20}\.?getclass|class\.|runtime|request\.|param\.|applicationscope|#)/ },
  { kind: 'template-injection', re: /<%[=@!]?.{1,200}?%>|\{%\s{0,5}(?:import|include|for|if|set|extends|load|debug)\b.{0,200}?%\}|<#assign\b|\bfreemarker\.template\b|#set\s{0,3}\(\s{0,3}\$/ },
  { kind: 'template-injection', re: /__(?:subclasses|globals|builtins|import|mro|bases)__/ },

  { kind: 'log4shell', re: /\$\{\s{0,5}jndi\s{0,5}:/ },
  { kind: 'log4shell', re: /\$\{(?:env|sys|java|ctx|main|bundle):[\w.:-]{1,60}\}/ },

  { kind: 'nosql-injection', re: /["'{,[]\s{0,10}["']?\$(?:where|ne|gt|gte|lt|lte|nin|in|regex|exists|expr|function|or|and|not|elemmatch|jsonschema)["']?\s{0,5}(?::|\])/ },
  { kind: 'nosql-injection', re: /['"]\s{0,5}(?:\|\||&&|;)\s{0,5}(?:this\.\w+|return\s+(?:true|1)|'?\w{1,10}'?\s{0,3}={2,3})/ },

  { kind: 'nosql-injection', re: /(?:^|[;'"}])\s{0,10}(?:var|let|const)\s{1,5}\w{1,40}\s{0,5}=.{0,200}(?:while|for|do)\s{0,5}[({]|\bdb\.[\w.]{1,60}\.(?:insert|find|drop|remove|update|delete|save|aggregate|count)\w{0,10}\s{0,3}\(|\bwhile\s{0,3}\(\s{0,3}(?:true|1|new\s|\w+\s{0,3}[-<>])/ },
  { kind: 'xml-entities', re: /<!entity\b|<!doctype[^>]{0,200}(?:\bsystem\b|\[)|<x[is]d?:include\b|\+adw(?:aiq)?-/ },
  { kind: 'script-injection', re: /<[a-z][^>]{0,300}?\b(?:href|src|action|formaction|data|background|poster)\s{0,5}=\s{0,5}["'`]?\s{0,5}(?:java|vb)script:|\((?:alert|confirm|prompt|eval)\)\s{0,3}\(/ },
  { kind: 'command-injection', re: /[|&;]\s{0,5}set\s{1,3}\/a\b|\$\{\s{0,3}@|\bresponse\.(?:write|end)\b.{0,200}\bserver\.|\bserver\.(?:scripttimeout|createobject|mappath)\b/ },
  { kind: 'header-injection', re: /[\r\n]\s{0,5}(?:set-cookie|location|content-type|content-length|transfer-encoding|refresh|host|x-[\w-]{2,30})\s{0,3}:/, in: ['query', 'path', 'header', 'cookie'] },
  { kind: 'ldap-injection', re: /\*\s{0,3}\)\s{0,3}\(|\)\s{0,3}\(\s{0,3}[|&!]\s{0,3}\(|^\*\)|\)\s{0,3}\(\s{0,3}(?:uid|cn|objectclass|mail|password|userpassword)\s{0,3}=|\(\s{0,3}[|&!]\s{0,3}\(|\((?:objectclass|objectcategory|samaccountname|userpassword)\s{0,3}=|\w:[\d.]{5,40}:=/, bare: true },
  { kind: 'header-injection', re: /[\r\n]\s{0,5}(?:rcpt\s{1,3}to|mail\s{1,3}from)\s{0,3}:|[\r\n]\s{0,5}(?:quit|rset|v\d{1,5}\s(?:capability|fetch|login|logout|select|list)\b)|^[\r\n]{1,4}\s{0,5}data\s{0,5}[\r\n]/ },
  { kind: 'header-injection', re: /[\r\n]\s{0,5}(?:bcc|cc|to|from|subject|reply-to)\s{0,3}:/, in: ['query', 'path', 'header', 'cookie'] },
  { kind: 'server-request-forgery', re: /\.(?:interact\.sh|interactsh\.com|burpcollaborator\.net|oastify\.com|oast\.(?:me|pro|live|site|online|fun)|dnslog\.cn|requestbin\.net|canarytokens\.com|ngrok\.io\/evil)\b|@[\w-]{10,}\.(?:interact\.sh|oast\.\w+)/ },
  { kind: 'unsafe-object', re: /^(?:ro0ab|aced0005|gasv|aaeaaad\/\/\/\/|h4siaaaaaaaa)|(?:^|[;{"])o:\d{1,5}:"[\w\\]{1,100}":\d{1,5}:\{|!!(?:python\/(?:object|name|module)|javax?\.|ruby\/object)|"\$type"\s{0,3}:\s{0,3}"system\.|_\$\$nd_func\$\$_/ },
  { kind: 'prototype-pollution', re: /__proto__\s{0,3}(?:[[\].:"'=]|$)|\bconstructor\s{0,3}(?:\.|\]?\[)\s{0,3}["']?prototype\b|\$\d{0,4}:(?:__proto__|constructor):/ },
];

export const SCANNERS = /(?:openvas|fuzz faster|\bnessus|\bgreenbone|\.nasl\b)|\b(?:sqlmap|nikto|nuclei|acunetix|nessus|openvas|wpscan|masscan|zgrab|dirbuster|dirb|gobuster|ffuf|feroxbuster|havij|arachni|w3af|jaeles|owasp[ -]zap|zaproxy|commix|xsser|whatweb|wfuzz|joomscan|netsparker|invicti|qualys|metasploit|skipfish|fimap|jbrofuzz|webshag|vega\/|dalfox|xsstrike|tplmap|nosqlmap|crackmapexec|hydra|python-nmap|nmap scripting)\b/i;

/** Addresses no real visitor asks for. One request here is enough to know. */
export const TRAPS = /^\/(?:.*\/)?(?:\.env(?:\.[\w-]+)?|\.git(?:\/.*|config)?|\.svn\/.*|\.hg\/.*|\.aws\/.*|\.ssh\/.*|\.docker\/.*|\.kube\/.*|\.npmrc|\.htpasswd|\.htaccess|\.ds_store|\.vscode\/sftp\.json|id_(?:rsa|dsa|ed25519)|wp-(?:login|config|cron|settings)\.php.*|wp-(?:admin|includes|content)(?:\/.*)?|xmlrpc\.php|phpmyadmin(?:\/.*)?|pma\/.*|adminer\.php|phpinfo\.php|info\.php|shell\.php|c99\.php|r57\.php|eval-stdin\.php|server-status|server-info|web\.config|web-inf\/.*|cgi-bin\/.*|actuator\/(?:env|heapdump|gateway|jolokia|shutdown|mappings|loggers).*|jolokia\/.*|solr\/admin.*|manager\/html|hnap1\/?|boaform\/.*|(?:backup|dump|database|db|site|www)\.(?:sql|zip|tar|tar\.gz|tgz|bak|rar|7z)(?:\.gz)?|credentials\.json|secrets?\.(?:json|ya?ml)|terraform\.tfstate.*|docker-compose\.ya?ml)$/i;

const nest = (s: string) => s.replace(/\$\{(?:lower|upper):([^${}]{0,40})\}/g, '$1').replace(/\$\{[^${}:]{0,40}:{0,2}[^${}:]{0,40}:-([^${}]{0,40})\}/g, '$1');
const ENT: Record<string, string> = { lt: '<', gt: '>', quot: '"', apos: "'", amp: '&', sol: '/', colon: ':', lpar: '(', rpar: ')', newline: '\n', tab: '\t', nbsp: ' ', equals: '=', grave: '`' };
const cp = (n: number) => (n > 0 && n < 0x110000 ? String.fromCodePoint(n) : '');
function decodeOnce(s: string): string {
  let o = s;
  if (o.includes('%')) {
    // Overlong UTF-8 forms of / \ and . are never valid. Old servers accept them, so read them the same way.
    o = o.replace(/%c0%af|%e0%80%af|%252f/gi, '/').replace(/%c1%9c|%c0%5c/gi, '\\').replace(/%c0%ae|%e0%80%ae/gi, '.').replace(/%u([0-9a-f]{4})/gi, (_, h) => cp(parseInt(h, 16)));
    o = o.replace(/(?:%[0-9a-f]{2})+/gi, (m) => { try { return decodeURIComponent(m); } catch { return m.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))); } });
  }
  if (o.includes('&')) o = o.replace(/&#x0{0,8}([0-9a-f]{1,6});?/gi, (_, h) => cp(parseInt(h, 16))).replace(/&#0{0,8}(\d{1,7});?/g, (_, d) => cp(Number(d))).replace(/&(\w{2,7});/g, (m, n) => ENT[n.toLowerCase()] ?? m);
  if (o.includes('\\')) o = o.replace(/\\u\{?0{0,4}([0-9a-f]{2,6})\}?/gi, (_, h) => cp(parseInt(h, 16))).replace(/\\x([0-9a-f]{2})/gi, (_, h) => cp(parseInt(h, 16)));
  return o;
}
/** Every reading of a value an attacker could rely on: decoded, without comments, without invisible characters. */
export function readings(raw: string): string[] {
  let s = raw;
  for (let i = 0; i < 4; i++) { const d = decodeOnce(s); if (d === s) break; s = d; }
  s = s.normalize('NFKC').replace(/[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]/g, '').toLowerCase().replace(/[‘’ʼ′]/g, "'");
  if (/[\u560a\u560d]/.test(s)) s = s.replace(/[\u560a\u560d]/g, '\n'); // folds to a line break on some servers
  const zero = s.includes('\0');
  if (zero) s = s.replace(/\0/g, '');
  const out = new Set([s]);
  if (s.includes('/*')) {
    const v = s.replace(/\/\*!\d{0,6}/g, ' ');
    out.add(v.replace(/\/\*[\s\S]{0,300}?\*\//g, ' ').replace(/\*\//g, ' ')).add(v.replace(/\/\*[\s\S]{0,300}?\*\//g, ''));
  }
  if (/[\t\r\n\v\f]/.test(s)) out.add(s.replace(/[\t\r\n\v\f]+/g, ''));
  if (s.includes('${')) { let n = s; for (let i = 0; i < 5; i++) { const d = nest(n); if (d === n) break; n = d; } out.add(n); }
  // c'a't /et''c, w\ho\am\i
  if (/\w(?:''|""|\\)\w/.test(s)) out.add(s.replace(/''|""|\\(?=\w)/g, ''));
  if (/[\w/]['"][\w/]/.test(s)) out.add(s.replace(/([\w/])['"](?=[\w/])/g, '$1'));
  if (/\w<[a-z/][^<>]{0,20}>\w/.test(s)) out.add(s.replace(/<[a-z/][^<>]{0,20}>/g, ''));
  return [...out];
}

/** True for addresses inside your own network: loopback, private ranges, link-local, cloud metadata. */
export function isPrivateHost(host: string): boolean {
  let h = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '').replace(/%.*$/, '');
  if (/^(?:localhost|.*\.localhost|.*\.local|.*\.internal|.*\.localdomain|metadata|metadata\.goog|instance-data|kubernetes(?:\.default.*)?|.*\.(?:nip|sslip|xip)\.io|localtest\.me|.*\.localtest\.me|lvh\.me|.*\.lvh\.me)$/.test(h)) return true;
  if (h.includes(':')) {
    const m = /^(?:0{0,4}:){0,6}(?::)?(?:ffff:)(?:0:)?(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/.exec(h) ?? /^(?:64:ff9b::)(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/.exec(h);
    if (!m) return /^(?:::1?|0*(?::0*){6}:0*1?|f[cd][0-9a-f]{2}:.*|fe[89ab][0-9a-f]:.*|ff[0-9a-f]{2}:.*|2002:(?:7f|0?a|a9fe|c0a8|ac1).*)$/.test(h);
    h = m[1] ?? [parseInt(m[2], 16) >> 8, parseInt(m[2], 16) & 255, parseInt(m[3], 16) >> 8, parseInt(m[3], 16) & 255].join('.');
  }
  const ip = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!ip) return !h || (!h.includes('.') && !h.includes(':'));
  const [a, b, c] = ip.slice(1).map(Number);
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0 && c === 0) || (a === 198 && (b === 18 || b === 19));
}
export type UrlCheck = { ok: true; url: URL } | { ok: false; why: string };
/** Check an address a visitor gave you, before your server opens it. Also check again after every redirect. */
export function checkUrl(input: string, opts: { hosts?: string[]; protocols?: string[] } = {}): UrlCheck {
  let u: URL;
  try { u = new URL(input); } catch { return { ok: false, why: 'not a full web address' }; }
  if (!(opts.protocols ?? ['http:', 'https:']).includes(u.protocol)) return { ok: false, why: `${u.protocol} is not allowed` };
  if (u.username || u.password) return { ok: false, why: 'it contains a user name or password' };
  if (opts.hosts && !opts.hosts.some((h) => u.hostname === h || (h.startsWith('*.') && u.hostname.endsWith(h.slice(1))))) return { ok: false, why: 'this site is not on your list' };
  if (isPrivateHost(u.hostname)) return { ok: false, why: 'it points inside your own network' };
  return { ok: true, url: u };
}
