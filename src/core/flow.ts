// Follows user input through JavaScript, TypeScript and Python code, inside one file.
// Each value carries where it came from, what it was cleaned for, and what kind of text it is
// part of. When such a value reaches a dangerous call, that is a finding. Functions are read
// twice: first to learn what they do with their parameters, then with that knowledge.
import type { Node } from './parse.js';

type Kind = 'sql' | 'cmd' | 'code' | 'path' | 'url' | 'html' | 'redirect' | 'nosql' | 'tpl' | 'regex' | 'proto' | 'mass' | 'prompt' | 'deser' | 'header';
/** from: 'user' (request), 'page' (browser address), 'ai' (model output), 'p0'… (parameter), '?' (unknown). */
interface Val { from: Set<string>; clean: Set<string>; props?: Map<string, Val>; sql?: boolean; html?: boolean; start?: string; whole?: boolean }
export interface Hit { rule: string; node: Node; confidence: 'high' | 'medium' | 'low'; note?: string }
type Fn = { node: Node; params: string[]; sinks: Map<number, Set<string>>; ret?: Val; user?: boolean };
type Env = Map<string, Val>;

const RULE: Record<Kind, string> = { sql: 'sql-injection', cmd: 'command-injection', code: 'code-injection', path: 'path-traversal', url: 'ssrf', html: 'xss', redirect: 'open-redirect', nosql: 'nosql-injection', tpl: 'template-injection', regex: 'regex-injection', proto: 'prototype-pollution', mass: 'mass-assignment', prompt: 'prompt-injection', deser: 'unsafe-deserialization', header: 'header-injection' };
const JS_USER = /^(?:this\.)?(?:_?req|request|(?:ctx|c|context)\.(?:req|request))\.(?:body|query|params|param|headers?|cookies|url|originalUrl|files?|hostname|rawBody|nextUrl)\b|^(?:ctx|context)\.(?:query|params|cookies)\b|^(?:event|evt)\.(?:body|queryStringParameters|pathParameters|multiValueQueryStringParameters|headers|rawPath)\b|^(?:req|request)\.(?:get|json|text|formData)\b|^(?:c|ctx|context)\.req\.\w+|^(?:searchParams|params|formData|cookies\(\)|headers\(\))\.(?:get|getAll|\w+)\b/;
const JS_PAGE = /^(?:window\.|document\.|self\.|globalThis\.|top\.|parent\.)?location\.(?:search|hash|href|pathname)\b|^document\.(?:URL|documentURI|referrer|cookie)\b|^window\.name\b|^(?:e|event|evt|ev|message)\.data\b/;
/** The address of the request itself, not a field called "url" that the visitor filled in. */
const OWN_URL = /^(?:this\.)?(?:_?req|request|(?:ctx|c|context)\.(?:req|request))\.(?:url|originalUrl|nextUrl)$/;
const PY_USER = /^(?:flask\.)?(?:self\.)?(?:request|req)\.(?:args|form|values|json|data|files|headers|cookies|get_json|get_data|GET|POST|FILES|COOKIES|META|body|query_params|path_params|query|params|match_info|rel_url|url|path|full_path|query_string|stream|view_args|post|text|read)\b|^self\.get_(?:argument|query_argument|body_argument|arguments)\b|^(?:st\.(?:text_input|text_area|chat_input))\b/;
const AI = /\b(?:chat\.completions|completions|responses|messages)\.(?:create|parse|stream)$|^(?:generateText|generateObject|streamText)$|\.(?:generateContent|generate_content)$|^(?:llm|model|chain|agent|chat_model|chatModel)\.(?:invoke|ainvoke|predict|run|call|generate)$|^(?:ollama|cohere|co)\.(?:chat|generate)$/;
const NUMBER = /^(?:Number|parseInt|parseFloat|BigInt|Boolean|Number\.parseInt|Number\.parseFloat|Math\.\w+|int|float|bool|len|round|abs|uuid\.UUID|UUID|Date|datetime\.\w+|isNaN|ObjectId|mongoose\.Types\.ObjectId|new ObjectId|Types\.ObjectId|bcrypt\.\w+|argon2\.\w+|crypto\.\w+|hashlib\.\w+|hash|createHash|jwt\.verify)$/;
const NUMBER_M = /\.(?:test|includes|startsWith|endsWith|indexOf|lastIndexOf|has|hasOwnProperty|every|some|length|isdigit|isnumeric|isalnum|startswith|endswith|count|index|getTime|digest|hexdigest|size|byteLength|charCodeAt|localeCompare|checkpw)$/;
const LOOKUP = /(?:^|[._])(?:find|fetch|load|lookup|select|save|create|insert|update|delete|remove|count|authenticate|login|query|execute|verify|validate|exists|check|is|has|query\w*|get[A-Z_]\w*|find\w+|send\w*|add\w*|log|info|warn|error|debug|print|push|append|emit|next|redirect|render)$/;
const CLEAN: [RegExp, Kind[]][] = [
  [/(?:^|\.)(?:escapeHtml|escape_html|sanitizeHtml|sanitize_html|sanitize|DOMPurify\.sanitize|purify|escapeHTML|htmlEscape|he\.encode|he\.escape|html\.escape|markupsafe\.escape|bleach\.clean|encodeHTML|xss|_\.escape|validator\.escape|escapeXml|encodeForHTML|e|esc)$/, ['html']],
  [/(?:^|\.)(?:encodeURIComponent|encodeURI|quote_plus|urllib\.parse\.quote|parse\.quote|urlencode|url_encode)$/, ['html', 'url', 'path', 'redirect', 'header', 'cmd', 'sql']],
  [/(?:^|\.)(?:basename|secure_filename|sanitizeFilename|sanitize_filename|filenamify|safe_join|safeJoin|safePath|safe_path)$/, ['path']],
  [/(?:^|\.)(?:shlex\.quote|shellescape|shellEscape|shellQuote|pipes\.quote|escapeShellArg|quote)$/, ['cmd']],
  [/(?:^|\.)(?:escape|escapeId|escapeLiteral|escapeIdentifier|mysql2?\.format|sqlstring\.format|mysql\.escape|sqlstring\.escape|quote_ident|quoteIdent|sql\.Identifier|sql\.Literal)$/, ['sql']],
  [/(?:^|\.)(?:escapeRegExp|escapeRegex|escapeStringRegexp|re\.escape|escape_regex)$/, ['regex']],
  [/(?:^|\.)(?:checkUrl|isAllowedUrl|validateUrl|assertPublicUrl|url_has_allowed_host_and_scheme|is_safe_url|safeRedirect|isSafeRedirect|sanitizeRedirect)$/, ['url', 'redirect']],
  [/(?:^|\.)(?:String|toString|str|trim|toLowerCase|toUpperCase|JSON\.stringify)$/, ['nosql', 'mass', 'proto']],
  [/(?:^|\.)(?:JSON\.stringify|json\.dumps)$/, ['html', 'code']],
  [/(?:^|\.)(?:ast\.literal_eval|literal_eval)$/, ['code']],
];
/** Schema checks: the result has the shape you wrote down, so object tricks are out. */
const SCHEMA = /\.(?:parse|safeParse|parseAsync|validate|validateSync|validated|validateAsync|model_validate|is_valid)$/;
const SQLTEXT = /\b(?:select\b[\s\S]{0,200}\bfrom|insert\s+into|update\s+[\w."`[\]${}]+\s+set|delete\s+from|drop\s+(?:table|database)|alter\s+table|create\s+(?:table|user|database)|where\s+[\w."`]+\s*(?:=|like|in)|order\s+by|values\s*\()/i;
const HTMLTEXT = /<\/?[a-z][\w-]*[\s>/]|<!doctype/i;

const none = (): Val => ({ from: new Set(), clean: new Set() });
function join(...vs: (Val | undefined)[]): Val {
  const o = none();
  let first = true;
  for (const v of vs) {
    if (!v) continue;
    if (v.from.size === 1 && v.from.has('?')) o.from.add('?'); // unknown values neither clean nor dirty the rest
    else if (v.from.size) { o.clean = first ? new Set(v.clean) : new Set([...o.clean].filter((k) => v.clean.has(k))); first = false; for (const f of v.from) o.from.add(f); }
    if (v.sql) o.sql = true;
    if (v.html) o.html = true;
  }
  return o;
}
/** Either of two values: keeps the fields of both. */
function either(...vs: Val[]): Val {
  const o = join(...vs), props = new Map<string, Val>();
  for (const v of vs) for (const [k, x] of v.props ?? []) props.set(k, props.has(k) ? join(props.get(k), x) : x);
  if (props.size) o.props = props;
  return o;
}
const real = (v: Val | undefined) => !!v && [...v.from].some((f) => f === 'user' || f === 'page' || f === 'ai');

export function analyse(root: Node, py: boolean, file: string): Hit[] {
  const hits = new Map<string, Hit>();
  const fns = new Map<string, Fn>();
  const byNode = new Map<number, Fn>();
  const src = root.text;
  const mongo = /mongoose|mongodb|\.collection\(|Schema\(|pymongo|MongoClient|motor/.test(src);
  const browser = !py && /\bdocument\.|\bwindow\.|['"]use client['"]/.test(src);
  const shellNames = new Set(['exec', 'execSync', 'execAsync', 'execPromise', 'execP', 'asyncExec', 'execa.command', 'execaCommand']);
  const usesShell = /child_process/.test(src);
  let pass = 0;
  let current: Fn | undefined;

  const report = (rule: string, node: Node, confidence: Hit['confidence'], note?: string) => {
    if (pass === 0) return;
    const k = `${rule}:${node.startPosition.row}`;
    const old = hits.get(k);
    if (!old || (old.confidence !== 'high' && confidence === 'high')) hits.set(k, { rule, node, confidence, note });
  };
  const sink = (kind: Kind, node: Node, v: Val | undefined, conf: Hit['confidence'] = 'high') => {
    if (!v || !v.from.size || v.clean.has(kind)) return;
    if (kind === 'url' && v.start !== undefined && /^https?:\/\/[^/?#]+[/?#]/.test(v.start)) return;
    if (kind === 'redirect' && v.start !== undefined && /^(?:https?:\/\/[^/?#]+[/?#]|\/(?![/\\])[^]*\w|[?#])/.test(v.start)) return;
    const user = v.from.has('user'), page = v.from.has('page'), ai = v.from.has('ai');
    if (user && !(browser && !py && kind === 'url')) return report(RULE[kind], node, conf);
    if (page && ['html', 'code', 'redirect'].includes(kind)) return report(RULE[kind], node, conf, 'The value comes from the page address or another window.');
    if (ai && ['cmd', 'code', 'sql', 'html', 'path'].includes(kind) && !(kind === 'html' && !v.html)) return report('llm-output-executed', node, 'medium');
    for (const f of v.from) if (f[0] === 'p' && current) { const i = Number(f.slice(1)); if (!current.sinks.has(i)) current.sinks.set(i, new Set()); current.sinks.get(i)!.add(kind); }
    if (kind === 'sql' && v.sql && !user) report('sql-string-building', node, 'medium');
  };

  // ---------- functions ----------
  const FN = py ? ['function_definition', 'lambda'] : ['function_declaration', 'function_expression', 'function', 'arrow_function', 'method_definition', 'generator_function_declaration', 'generator_function'];
  const isFn = (n: Node) => FN.includes(n.type);
  const nameOf = (n: Node): string => {
    const own = n.childForFieldName('name')?.text;
    if (own) return own;
    let p = n.parent;
    while (p && ['parenthesized_expression', 'call_expression', 'arguments', 'as_expression'].includes(p.type)) p = p.type === 'call_expression' && !/memo|callback|wrap|async/i.test(p.childForFieldName('function')?.text ?? '') ? null : p.parent;
    if (p?.type === 'variable_declarator') return p.childForFieldName('name')?.text ?? '';
    if (p?.type === 'assignment_expression') return p.childForFieldName('left')?.text.split('.').at(-1) ?? '';
    if (p?.type === 'pair') return p.childForFieldName('key')?.text ?? '';
    return '';
  };
  const paramNodes = (n: Node): Node[] => {
    const single = n.childForFieldName('parameter');
    if (single) return [single];
    return (n.childForFieldName('parameters')?.namedChildren ?? []).filter((x): x is Node => !!x && x.type !== 'comment');
  };
  const patternNames = (n: Node | null | undefined): string[] => {
    if (!n) return [];
    if (n.type === 'identifier' || n.type === 'shorthand_property_identifier_pattern') return [n.text];
    if (n.type === 'required_parameter' || n.type === 'optional_parameter') return patternNames(n.childForFieldName('pattern'));
    if (n.type === 'typed_parameter') return patternNames(n.namedChild(0));
    if (n.type === 'default_parameter' || n.type === 'typed_default_parameter') return patternNames(n.childForFieldName('name'));
    if (n.type === 'assignment_pattern' || n.type === 'object_assignment_pattern') return patternNames(n.childForFieldName('left'));
    if (n.type === 'pair_pattern') return patternNames(n.childForFieldName('value'));
    if (['object_pattern', 'array_pattern', 'rest_pattern', 'pattern_list', 'tuple_pattern', 'list_pattern', 'list_splat_pattern', 'dictionary_splat_pattern', 'tuple', 'list'].includes(n.type)) return n.namedChildren.flatMap((c) => patternNames(c));
    return [];
  };
  /** Web handlers whose parameters come straight from a visitor. */
  const visitorParams = (n: Node): boolean => {
    if (!py) return false;
    const d = n.parent?.type === 'decorated_definition' ? n.parent.namedChildren.filter((c) => c?.type === 'decorator').map((c) => c!.text).join(' ') : '';
    return /@\w+\.(?:route|get|post|put|patch|delete|websocket|api_route|tool|prompt|resource)\b/.test(d);
  };
  const collect = (n: Node) => {
    if (isFn(n)) {
      const f: Fn = { node: n, params: paramNodes(n).map((p) => patternNames(p).join(',')), sinks: new Map(), user: visitorParams(n) };
      byNode.set(n.id, f);
      const name = nameOf(n);
      if (name && !fns.has(name)) fns.set(name, f);
    }
    for (const c of n.namedChildren) if (c) collect(c);
  };
  collect(root);

  const enter = (n: Node, env: Env) => {
    const f = byNode.get(n.id)!;
    const inner: Env = new Map(env);
    paramNodes(n).forEach((p, i) => {
      const names = patternNames(p);
      const numeric = py && /:\s*(?:int|float|bool|UUID|date|datetime)\b/.test(p.text);
      // A React page gets { searchParams, params }; Express gets (req, res): those are matched by name.
      for (const x of names) if (x !== 'self' && x !== 'cls') inner.set(x, numeric || (py && /Depends\(|Request\b|Session\b/.test(p.text)) ? none() : { ...none(), from: new Set([f.user ? 'user' : `p${i}`]), whole: true });
      const dv = p.childForFieldName('value') ?? p.childForFieldName('right');
      if (dv) ev(dv, env);
    });
    const was = current;
    current = f;
    const b = n.childForFieldName('body');
    if (b) { const v = ev(b, inner); if (b.type !== 'statement_block' && b.type !== 'block') returned(v); }
    current = was;
  };
  const returned = (v: Val) => { if (!current || (!v.from.size && !v.props)) return; const o = current.ret, r = o ? join(o, v) : { ...v }; const props = new Map(o?.props); for (const [k, x] of v.props ?? []) props.set(k, props.has(k) ? join(props.get(k), x) : x); if (props.size) r.props = props; current.ret = r; };
  /** What a call gives back: the function's own result, with its parameters filled in. */
  const fill = (r: Val, vals: Val[], depth = 0): Val => {
    const parts: Val[] = [];
    for (const f of r.from) { if (f[0] === 'p') { const v = vals[Number(f.slice(1))]; if (v?.from.size) parts.push({ ...v, clean: new Set([...v.clean, ...r.clean]) }); } else parts.push({ ...none(), from: new Set([f]), clean: new Set(r.clean) }); }
    const o = join(...parts); o.sql ||= r.sql; o.html ||= r.html;
    if (r.props && depth < 3) o.props = new Map([...r.props].map(([k, v]) => [k, fill(v, vals, depth + 1)]));
    return o;
  };

  // ---------- names ----------
  const setPattern = (p: Node | null, v: Val, env: Env) => {
    if (!p) return;
    if (p.type === 'identifier') { env.set(p.text, v); return; }
    if (['member_expression', 'attribute', 'subscript_expression', 'subscript'].includes(p.type)) { env.set(p.text, v); return; }
    const part = { ...v, whole: true, start: undefined, props: undefined };
    for (const x of patternNames(p)) env.set(x, v.props?.get(x) ?? part);
  };
  const strip = (s: string) => s.replace(/\?\./g, '.').replace(/!(?=[.)\]]|$)/g, '').replace(/^\(?await\s+/, '').replace(/^\((.*)\)$/, '$1');
  const args = (n: Node): Node[] => (n.childForFieldName('arguments')?.namedChildren ?? []).filter((x): x is Node => !!x && x.type !== 'comment');
  const literal = (n: Node | undefined) => !!n && ['string', 'number', 'integer', 'float', 'true', 'false', 'null', 'none'].includes(n.type) && !n.namedChildren.some((c) => c?.type === 'interpolation');

  // ---------- values ----------
  function ev(n: Node, env: Env): Val {
    switch (n.type) {
      case 'comment': case 'number': case 'integer': case 'float': case 'true': case 'false': case 'null': case 'none': case 'regex': case 'import_statement': case 'import_from_statement': case 'type_annotation': case 'interface_declaration': case 'type_alias_declaration':
        return none();
      case 'identifier': case 'shorthand_property_identifier': {
        const v = env.get(n.text);
        if (v) return v;
        return /^[A-Z][A-Z0-9_]*$/.test(n.text) || ['undefined', 'None', 'True', 'False'].includes(n.text) ? none() : { ...none(), from: new Set(['?']) };
      }
      case 'string': case 'template_string': case 'concatenated_string': {
        const subs = n.descendantsOfType(py ? 'interpolation' : 'template_substitution').filter((x): x is Node => !!x && !(x.parent && x.parent.id !== n.id && x.parent.type === 'string' && n.type === 'string'));
        const vals = subs.map((s) => s.namedChildren.map((c) => (c ? ev(c, env) : none()))).flat();
        const v = join(...vals);
        const body = n.text.replace(/^[a-z]{0,2}(?:"""|'''|["'`])/i, '');
        v.start = subs.length ? body.slice(0, Math.max(0, subs[0].startIndex - n.startIndex - (n.text.length - body.length))) : body;
        if (subs.length === 1 && v.start === '' && n.text.length < subs[0].text.length + 4) v.start = undefined;
        if (SQLTEXT.test(n.text)) v.sql = true;
        if (HTMLTEXT.test(n.text)) v.html = true;
        return v;
      }
      case 'binary_expression': case 'binary_operator': case 'boolean_operator': case 'comparison_operator': {
        const l = n.childForFieldName('left') ?? n.namedChild(0), r = n.childForFieldName('right') ?? n.namedChild(1);
        const op = n.childForFieldName('operator')?.text ?? n.childForFieldName('operators')?.text ?? '';
        const a = l ? ev(l, env) : none(), b = r ? ev(r, env) : none();
        if (n.type === 'comparison_operator' || ['===', '==', '!==', '!=', '<', '>', '<=', '>=', 'instanceof', 'in', '-', '*', '/', '&', '|'].includes(op)) return none();
        const v = op === '||' || op === '??' || op === '&&' ? either(a, b) : join(a, b);
        if (op === '+' || op === '%') { v.start = a.start !== undefined && !a.from.size ? a.start + (b.start ?? '') : a.start; if (op === '+' || op === '%') { v.clean.add('nosql'); v.clean.add('mass'); } }
        if (op === '%' && !v.sql && !a.html) { if (!(l?.type === 'string')) return none(); }
        return v;
      }
      case 'ternary_expression': case 'conditional_expression': {
        const k = n.namedChildren.filter((x): x is Node => !!x);
        if (py) { const c = merge(guard(k[1], env), env); ev(k[1], env); return either(ev(k[0], c), ev(k[2], env)); }
        ev(k[0], env); return either(ev(k[1], merge(guard(k[0], env), env)), ev(k[2], env));
      }
      case 'member_expression': case 'attribute': {
        const t = strip(n.text);
        if (env.has(t)) return env.get(t)!;
        if ((py ? PY_USER : JS_USER).test(t)) { const root = t.split(/[.(]/)[0]; const rv = env.get(root); if (!rv || !rv.from.size || rv.whole || rv.from.has('user')) return { ...none(), from: new Set(['user']), clean: new Set(OWN_URL.test(t) ? ['redirect', 'url'] : []), whole: /\.(?:body|query|params|json|form|args|data|GET|POST|values)$/.test(t) }; }
        if (!py && JS_PAGE.test(t) && (browser || /^(?:window|document|location)/.test(t))) return { ...none(), from: new Set(['page']) };
        const o = n.childForFieldName('object');
        const v = o ? ev(o, env) : none();
        const prop = (n.childForFieldName('property') ?? n.childForFieldName('attribute'))?.text ?? '';
        if (/^(?:length|size|rowCount|status|statusCode|ok)$/.test(prop)) return none();
        if (v.props?.has(prop)) return v.props.get(prop)!;
        if (/^(?:searchParams|query|search|hash)$/.test(prop)) return { ...v, start: undefined, clean: new Set([...v.clean].filter((k) => k !== 'redirect' && k !== 'url')) };
        return { ...v, whole: v.whole, start: undefined };
      }
      case 'subscript_expression': case 'subscript': {
        const t = strip(n.text);
        if (env.has(t)) return env.get(t)!;
        const o = n.childForFieldName('object') ?? n.childForFieldName('value');
        const i = n.childForFieldName('index') ?? n.childForFieldName('subscript');
        const iv = i ? ev(i, env) : none();
        const v = o ? ev(o, env) : none();
        void iv; // picking from your own table with a user's key gives your own value
        return { ...v, start: undefined };
      }
      case 'object': case 'dictionary': {
        const vs: Val[] = [], props = new Map<string, Val>();
        for (const c of n.namedChildren) {
          if (!c) continue;
          if (c.type === 'pair') { const val = c.childForFieldName('value'); if (val) { const v = isFn(val) ? (enter(val, env), none()) : ev(val, env); vs.push({ ...v, whole: false }); props.set(c.childForFieldName('key')?.text.replace(/['"]/g, '') ?? '', v); if (!isFn(val)) systemPrompt(n, c, v); } }
          else if (isFn(c)) enter(c, env);
          else { const v = ev(c, env); vs.push(v); if (c.type === 'shorthand_property_identifier') props.set(c.text, v); }
        }
        return { ...join(...vs), props };
      }
      case 'assignment_expression': case 'assignment': case 'variable_declarator': case 'named_expression': {
        const l = n.childForFieldName('left') ?? n.childForFieldName('name'), r = n.childForFieldName('right') ?? n.childForFieldName('value');
        if (!r) return none();
        if (isFn(r)) { enter(r, env); return none(); }
        const v = ev(r, env);
        if (l && !py) pageWrite(l, n, v);
        // obj[a][b] = value, with a chosen by the visitor
        if (l && /subscript/.test(l.type)) { const o = l.childForFieldName('object'); if (!py && o && /subscript/.test(o.type)) { const k = o.childForFieldName('index'); if (k) sink('proto', n, ev(k, env), 'medium'); } }
        setPattern(l, v, env);
        return v;
      }
      case 'augmented_assignment_expression': case 'augmented_assignment': {
        const l = n.childForFieldName('left')!, v = ev(n.childForFieldName('right')!, env), o = ev(l, env), j = join(o, v);
        j.start = o.start; j.clean.add('nosql');
        if (!py) pageWrite(l, n, v);
        setPattern(l, j, env);
        return j;
      }
      case 'call_expression': case 'call': case 'new_expression': return call(n, env);
      case 'await_expression': case 'await': case 'parenthesized_expression': case 'as_expression': case 'satisfies_expression': case 'non_null_expression': case 'spread_element': case 'list_splat': case 'keyword_argument': {
        const c = n.type === 'keyword_argument' ? n.childForFieldName('value') : n.namedChild(0);
        return c ? ev(c, env) : none();
      }
      case 'return_statement': { const c = n.namedChild(0); if (!c) return none(); if (isFn(c)) { enter(c, env); return none(); } const v = ev(c, env); returned(v); if (py && current?.user && v.html) sink('html', n, v); return none(); }
      case 'if_statement': {
        const c = n.childForFieldName('condition');
        if (!c) break;
        ev(c, env);
        const yes = n.childForFieldName('consequence'), stops = !!yes && /\b(?:return|throw|raise|abort|continue|break|exit)\b/.test(yes.text);
        const inside = guard(c, env);
        if (yes) ev(yes, stops ? new Map(env) : merge(inside, env));
        const no = n.childForFieldName('alternative');
        if (no) ev(no, env);
        for (const x of n.namedChildren) if (x && py && ['elif_clause', 'else_clause'].includes(x.type) && x.id !== no?.id) ev(x, env);
        // "if (!ok(x)) return" protects everything after it
        if (stops) for (const [k, v] of guard(c, env)) env.set(k, v);
        return none();
      }
      case 'for_in_statement': case 'for_statement': {
        const l = n.childForFieldName('left'), r = n.childForFieldName('right');
        if (l && r) { setPattern(l, ev(r, env), env); }
        for (const c of n.namedChildren) if (c && c.id !== l?.id && c.id !== r?.id) ev(c, env);
        return none();
      }
      case 'jsx_attribute': {
        const name = n.namedChild(0)?.text, val = n.namedChild(1);
        if (!val) return none();
        const v = isFn(val) ? none() : ev(val, env);
        if (name === 'dangerouslySetInnerHTML') {
          if (real(v) && !v.clean.has('html')) sink('html', n, v);
          else if (v.from.size && !v.clean.has('html') && !/JSON\.stringify|sanitize|purify|escape|highlight|__html:\s*(?:["'`]|[A-Z_]+\s*\})/i.test(val.text)) report('unsafe-html', n, 'low');
        }
        if ((name === 'href' || name === 'src') && real(v) && v.start === undefined && !v.clean.has('html')) report('xss', n, 'medium', 'A javascript: address would run here.');
        return none();
      }
      case 'tagged_template': return none();
      case 'class_definition': case 'class_declaration': case 'class_body': break;
    }
    if (isFn(n)) { enter(n, env); return none(); }
    const vs: Val[] = [];
    for (const c of n.namedChildren) if (c) vs.push(ev(c, env));
    return /statement|block|program|module|declaration|clause|body|definition/.test(n.type) ? none() : join(...vs);
  }
  const merge = (a: Env, env: Env): Env => { const m = new Map(env); for (const [k, v] of a) m.set(k, v); return m; };

  /** Reads a condition: which values does it prove harmless, and for what? */
  function guard(c: Node | undefined | null, env: Env): Env {
    const out: Env = new Map();
    if (!c) return out;
    const t = c.text;
    const mark = (name: string, kinds: string[]) => { const v = env.get(name) ?? (JS_USER.test(name) || PY_USER.test(name) ? { ...none(), from: new Set(['user']) } : undefined); if (v?.from.size) out.set(name, { ...v, clean: new Set([...(out.get(name)?.clean ?? v.clean), ...kinds]) }); };
    const ALL = Object.keys(RULE);
    for (const m of t.matchAll(/([\w$.\])]+)\??\.(?:includes|has|hasOwnProperty|indexOf|test)\(\s*([\w$.]+)\s*\)/g)) if (m[1] !== m[2]) mark(m[2], ALL);
    for (const m of t.matchAll(/(?:hasOwn|hasOwnProperty\.call)\(\s*[\w$.]+\s*,\s*([\w$.]+)\s*\)/g)) mark(m[1], ALL);
    for (const m of t.matchAll(/\b([\w.]+)\s+(?:not\s+)?in\s+[\w.([{]/g)) if (py) mark(m[1], ALL);
    for (const m of t.matchAll(/\b(?:re|pattern|regex|\w*_re|[A-Z_]+)\.(?:match|fullmatch|search)\([^()]*?\b(\w+)\s*\)/g)) mark(m[1], ALL);
    for (const m of t.matchAll(/([\w$.]+)\??\.(?:match|isdigit|isalnum|isnumeric|isidentifier)\(/g)) mark(m[1], ALL);
    for (const m of t.matchAll(/([\w$]+(?:\.[\w$]+)*?)(?:\.(?:hostname|host|origin|netloc|href|pathname))?\??\.(?:startsWith|startswith|is_relative_to)\(/g)) mark(m[1], ['path', 'url', 'redirect']);
    for (const m of t.matchAll(/([\w$]+)\.(?:hostname|host|origin|netloc)\s*(?:!==?|===?|in|not in)/g)) mark(m[1], ['url', 'redirect']);
    for (const m of t.matchAll(/([\w$.]+)\??\.(?:includes|indexOf|match|test|contains)\(\s*['"`/](?:\.\.|\/|\\)/g)) mark(m[1], ['path']);
    if (py) for (const m of t.matchAll(/['"](?:\.\.|\/)['"]\s+(?:not\s+)?in\s+([\w.]+)/g)) mark(m[1], ['path']);
    for (const m of t.matchAll(/typeof\s+([\w$.]+)\s*(?:!==?|===?)\s*['"](?:string|number)['"]/g)) mark(m[1], ['nosql', 'mass', 'proto']);
    for (const m of t.matchAll(/([\w$.]+)\s*===?\s*(?:['"][^'"]*['"]|\d+)/g)) if (!/typeof/.test(t)) mark(m[1], ALL);
    for (const m of t.matchAll(/\b(\w*(?:valid|safe|allow|check|assert|inside|within|trusted)\w*)\(\s*([\w$.]+)/gi)) mark(m[2], ['path', 'url', 'redirect', 'html', 'cmd', 'regex', 'code']);
    return out;
  }
  function systemPrompt(obj: Node, pair: Node, v: Val) {
    if (!v.from.has('user')) return;
    const k = pair.childForFieldName('key')?.text.replace(/['"]/g, '') ?? '';
    if ((k === 'content' && /["']?role["']?\s*:\s*["'](?:system|developer)["']/.test(obj.text.slice(0, 4000))) || ((k === 'system' || k === 'systemInstruction' || k === 'instructions') && /messages|prompt|model/.test(obj.text))) sink('prompt', pair, v, 'medium');
  }
  function pageWrite(l: Node, n: Node, v: Val) {
    const t = strip(l.text);
    if (/\.(?:innerHTML|outerHTML)$/.test(t)) { if (real(v) || v.from.size) sink('html', n, v); if (!real(v) && v.html && [...v.from].some((x) => x === '?' || x[0] === 'p') && !v.clean.has('html')) report('unsafe-html', n, 'low'); }
    if (/^(?:window\.|document\.|top\.|self\.)?location(?:\.href)?$/.test(t)) sink('redirect', n, v, 'medium');
  }

  // ---------- calls ----------
  function call(n: Node, env: Env): Val {
    const fnode = n.childForFieldName('function') ?? n.childForFieldName('constructor');
    if (!fnode) return none();
    const isNew = n.type === 'new_expression';
    const name = strip(fnode.text).replace(/<[^<>()]*>$/, '');
    const last = name.split('.').at(-1)!;
    const recv = fnode.childForFieldName('object');
    const rv = recv ? ev(recv, env) : none();
    if (!recv && isFn(fnode)) enter(fnode, env);
    if (fnode.type === 'parenthesized_expression') ev(fnode, env);
    // sql`… ${x}`: a tag gets the values separately, so this is the safe way
    if (n.childForFieldName('arguments')?.type === 'template_string') { ev(n.childForFieldName('arguments')!, env); return none(); }
    const as = args(n);
    const kw = new Map<string, Node>();
    const vals = as.map((a) => {
      if (a.type === 'keyword_argument') kw.set(a.childForFieldName('name')?.text ?? '', a.childForFieldName('value')!);
      if (isFn(a)) {
        // items.map((x) => …): x is part of the list. .then((data) => …) likewise.
        if (rv.from.size && /^(?:map|forEach|filter|then|reduce|flatMap|find|some|every)$/.test(last)) { const e2 = new Map(env); byNode.get(a.id)!.user ||= rv.from.has('user'); enter(a, e2); } else enter(a, env);
        return none();
      }
      return ev(a, env);
    });
    const a0 = as[0], v0 = vals[0];
    const txt = n.text.length < 4000 ? n.text : n.text.slice(0, 4000);
    const opt = (re: RegExp) => as.some((a) => (a.type === 'object' || a.type === 'keyword_argument') && re.test(a.text));

    if (py) pySinks(); else jsSinks();
    // what our own functions do with their parameters
    const own = (!recv || /^(?:this|self|exports|module\.exports)$/.test(recv.text)) ? fns.get(last) : undefined;
    if (own && !isNew) {
      for (const [i, kinds] of own.sinks) { const v = vals[i + 0]; if (v && real(v)) for (const k of kinds) sink(k as Kind, n, v, 'medium'); else if (v) for (const k of kinds) sink(k as Kind, n, { ...v, sql: false }); }
      return own.ret ? fill(own.ret, vals) : none();
    }
    if (NUMBER.test(name) || NUMBER.test(isNew ? `new ${name}` : name) || NUMBER_M.test(name)) return none();
    if (AI.test(name)) return { ...none(), from: new Set(['ai']) };
    if (!py && JS_USER.test(name) && !/^(?:params|searchParams)\.\w+$/.test(name)) return { ...none(), from: new Set(['user']), whole: /json$|body$/.test(name) };
    if (!py && /^(?:searchParams|formData)\.(?:get|getAll)$/.test(name) && (!recv || !env.get(recv.text)?.from.size)) return browser ? { ...none(), from: new Set(['page']) } : { ...none(), from: new Set(['user']) };
    if (py && PY_USER.test(name)) return { ...none(), from: new Set(['user']), whole: /json|data$/.test(name) };
    if (py && name === 'input') return none();
    let out = join(rv, ...vals);
    for (const [re, kinds] of CLEAN) if (re.test(name)) for (const k of kinds) out.clean.add(k);
    if (SCHEMA.test(name) && !/^(?:JSON|json|url|qs|querystring|yaml|YAML|Date|path|marked)\./i.test(name)) return { ...out, clean: new Set([...out.clean, 'nosql', 'mass', 'proto']) };
    if (last === 'replace' || last === 'replaceAll' || last === 'sub') { const pat = as.map((a) => a.text).join(' '); if (/&lt;|&amp;|[<>]/.test(pat)) out.clean.add('html'); if (/\[\^/.test(pat)) for (const k of Object.keys(RULE)) out.clean.add(k); if (/\\r|\\n/.test(pat)) out.clean.add('header'); }
    if (LOOKUP.test(last) && !/^(?:get|join|format|resolve|concat|normalize|parse|json|text)$/.test(last)) out = rv.from.size && !['?'].includes([...rv.from].join()) ? { ...rv, start: undefined } : none();
    if (/^(?:Path|path\.join|path\.resolve|os\.path\.join|join|resolve|url_for|urljoin|URL|format|concat)$/.test(name) || last === 'format' || last === 'join' || last === 'concat') { if (last === 'format' && rv.sql) out.sql = true; if (name === 'URL' && as.length > 1 && !/^(?:req|request)\b/.test(a0?.text ?? '')) out.clean.add('url'); if (rv.start && last === 'format') out.start = rv.start.split('{')[0]; if (last === 'URL' || last === 'join') out.whole = false; return out; }
    return { ...out, start: undefined };

    function jsSinks() {
      if (!a0) return;
      const r = recv ? strip(recv.text) : '';
      // shell
      if ((!recv && shellNames.has(name) && (usesShell || last !== 'exec')) || (/^(?:exec|execSync)$/.test(last) && /(?:child_process|^cp|childProcess|shell(?:js)?|util\.promisify.*)$/.test(r)) || name === 'shell.exec') sink('cmd', n, v0);
      if (/^(?:spawn|spawnSync|execFile|execFileSync|execa|Bun\.spawn)$/.test(last)) {
        if (opt(/shell\s*:\s*(?:true|['"])/)) sink('cmd', n, join(...vals.slice(0, 2)));
        else if (/^['"`](?:\/bin\/)?(?:ba|z|da)?sh['"`]$|^['"`](?:cmd|powershell)(?:\.exe)?['"`]$/.test(a0.text)) sink('cmd', n, vals[1]);
        else sink('cmd', n, v0, 'medium');
      }
      // code
      if (/^(?:eval|Function|vm\.runIn\w+|vm\.compileFunction|vm\.Script)$/.test(name) && !literal(a0)) { const v = join(...vals); if (real(v)) sink('code', n, v); else { sink('code', n, v); if (v.from.size && !v.clean.has('code')) report('eval-used', n, 'medium'); } }
      if (/^(?:setTimeout|setInterval)$/.test(name) && !isFn(a0) && a0.type !== 'identifier' && (real(v0) || a0.type === 'template_string')) sink('code', n, v0, 'medium');
      if (/^(?:require|import)$/.test(name) && real(v0)) sink('code', n, v0, 'medium');
      // SQL
      if (/^(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|prepare|exec|run|all|get|each|literal|whereRaw|orderByRaw|havingRaw|selectRaw|joinRaw|fromRaw)$/.test(last) && recv) {
        const rawCall = /Raw|^raw$|^unsafe$|^literal$/.test(last), db = /(?:^|\.)(?:db|database|sql|sqlite|pool|conn|connection|client|knex|sequelize|prisma|pg|mysql|tx|trx|entityManager|manager|dataSource|queryRunner|ctx\.db|postgres|session|cursor)$/i.test(r.replace(/\(\)$/, ''));
        const composed = v0!.sql || (a0.type !== 'object' && rawCall);
        if (composed || (db && /^(?:query|execute)$/.test(last) && a0.type !== 'object' && v0!.start !== undefined && real(v0) && v0!.sql)) { if (v0!.sql || real(v0)) sink('sql', n, { ...v0!, sql: v0!.sql || rawCall }); }
        if (a0.type === 'object' && v0!.sql) { const t = a0.namedChildren.find((c) => c?.type === 'pair' && /^['"]?(?:sql|text|query)['"]?$/.test(c.childForFieldName('key')?.text ?? ''))?.childForFieldName('value'); if (t) sink('sql', n, ev(t, env)); }
      }
      // files
      if ((/^(?:fs|fsp|fsPromises|promises|fs\.promises|fse|Deno|Bun)$/.test(r) || (!recv && /^(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync|readdir|readdirSync|rm|rmSync|appendFile)$/.test(last) && /from ['"](?:node:)?fs|require\(['"](?:node:)?fs/.test(src))) && !/^(?:existsSync|exists|watch|constants)$/.test(last)) { sink('path', n, v0); if (/rename|copy|symlink|link/.test(last)) sink('path', n, vals[1]); }
      if (/^(?:sendFile|sendfile|download)$/.test(last) && !opt(/\broot\s*:/)) sink('path', n, v0);
      // outgoing requests
      if (/^(?:fetch|axios|got|request|needle|superagent|nodeFetch|undici\.(?:request|fetch)|https?\.(?:get|request)|(?:axios|got|request|needle|superagent|ky)\.(?:get|post|put|delete|head|patch|request))$/.test(name) && !isNew) {
        if (a0.type === 'object') { const t = a0.namedChildren.find((c) => c?.type === 'pair' && /^(?:url|uri|host|hostname|baseURL)$/.test(c.childForFieldName('key')?.text ?? ''))?.childForFieldName('value'); if (t) sink('url', n, ev(t, env)); } else sink('url', n, v0);
      }
      if (/^page\.goto$|^browser\.newPage$/.test(name)) sink('url', n, v0, 'medium');
      // redirects
      if ((last === 'redirect' && (/^(?:res|response|reply|ctx|c|NextResponse|Response|h)$/.test(r) || !recv)) || /location\.(?:assign|replace)$/.test(name)) sink('redirect', n, vals.at(literal(a0) && as.length > 1 ? 1 : a0.type === 'number' ? 1 : 0) ?? v0, 'medium');
      // pages
      if (/^(?:document\.write|document\.writeln)$/.test(name)) sink('html', n, v0);
      if (last === 'insertAdjacentHTML') sink('html', n, vals[1]);
      if (last === 'html' && /^(?:\$|jQuery)/.test(r)) sink('html', n, v0);
      if (/^(?:send|end|write|html)$/.test(last) && /^(?:res|response|reply|c|ctx)(?:\.(?:status|type|set)\([^)]*\))*$/.test(r) && (v0!.html || (last === 'html' && real(v0)) || (last === 'send' && real(v0) && !v0!.whole && ['identifier', 'member_expression', 'template_string', 'binary_expression'].includes(a0.type) && !/json|status/i.test(r)))) sink('html', n, v0, v0!.html ? 'high' : 'medium');
      if (/^(?:Response|NextResponse)$/.test(name) && v0!.html) sink('html', n, v0);
      if (/^(?:setHeader|header|set)$/.test(last) && /^(?:res|response|reply)$/.test(r) && vals[1] && a0.type === 'string' && real(vals[1]) && !/allow-origin/i.test(a0.text)) sink('header', n, vals[1], 'low');
      // MongoDB
      if (/^(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|exists|aggregate|where)$/.test(last) && mongo && recv) {
        const pick = a0.type === 'object' ? a0.namedChildren.filter((c) => c && (c.type === 'pair' || c.type === 'shorthand_property_identifier' || c.type === 'spread_element')).map((c) => (c!.type === 'pair' ? (c!.childForFieldName('value')!.type === 'object' ? none() : ev(c!.childForFieldName('value')!, env)) : ev(c!, env))) : [v0!];
        const paramsOnly = /req\.params\.\w+/.test(a0.text) && !/req\.(?:body|query)/.test(a0.text);
        if (!paramsOnly) for (const v of pick) if (v.from.has('user')) { sink('nosql', n, v, 'medium'); break; }
        if (/\$where/.test(a0.text) && real(v0)) { v0!.clean.delete('nosql'); sink('nosql', n, v0); }
      }
      if ((/^(?:create|insertOne|insertMany|update|updateOne|findByIdAndUpdate|findOneAndUpdate|build|save|insert|values|upsert)$/.test(last) && recv && !/^(?:res|crypto|Object|stripe|openai|anthropic|cookies|localStorage|cache|axios|map|URL|params|searchParams)\b/i.test(r)) || (isNew && mongo && /^[A-Z]\w+$/.test(name))) {
        for (let i = 0; i < as.length; i++) { const a = as[i]; const whole = /^(?:(?:req|request|ctx\.request|c\.req)\.(?:body|query)|await (?:req|request|c\.req)\.json\(\))$/.test(a.text) || (a.type === 'identifier' && vals[i].whole && vals[i].from.has('user') && !vals[i].clean.has('mass')) || (a.type === 'object' && /(?:^\{|,|data\s*:)\s*(?:\.\.\.)?\s*(?:req|request)\.body\s*[,}]/.test(a.text)); if (whole) { sink('mass', n, { ...vals[i], from: new Set(['user']) }, 'medium'); break; } }
      }
      if (/^(?:_|lodash)\.(?:merge|mergeWith|defaultsDeep|set|setWith)$|^(?:deepmerge|merge|deepMerge|extend|mergeDeep)$|^(?:\$|jQuery)\.extend$/.test(name) && vals.some((v) => v.from.has('user'))) sink('proto', n, join(...vals.filter((v) => v.from.has('user'))), 'medium');
      if (name === 'RegExp') sink('regex', n, v0, 'medium');
      if (/^(?:ejs|pug|jade|nunjucks|handlebars|Handlebars|hbs|mustache|Mustache|_|dot|doT|swig|eta|Eta|Liquid|engine)\.(?:render|renderString|compile|template|parseAndRender|parseAndRenderSync)$/.test(name)) sink('tpl', n, v0);
      if (/(?:^|\.)unserialize$|^(?:serialize|nodeSerialize)\.unserialize$/.test(name)) sink('deser', n, v0);
    }

    function pySinks() {
      const shell = opt(/^shell\s*=\s*True/);
      const first = v0 && a0?.type !== 'keyword_argument' ? v0 : none();
      if (/^(?:os\.system|os\.popen|commands\.getoutput|subprocess\.getoutput|subprocess\.getstatusoutput|asyncio\.create_subprocess_shell)$/.test(name)) sink('cmd', n, first);
      if (/^(?:subprocess|sp)\.(?:run|call|Popen|check_output|check_call)$/.test(name) || (/^(?:Popen|check_output|check_call)$/.test(name))) { if (shell) sink('cmd', n, first); else if (a0 && a0.type === 'list' && /^\[\s*['"](?:\/bin\/)?(?:ba|z)?sh['"]\s*,\s*['"]-c/.test(a0.text)) sink('cmd', n, first); }
      if (/^(?:eval|exec|compile)$/.test(name) && a0 && !literal(a0)) { sink('code', n, first); if (!real(first) && first.from.size) report('eval-used', n, 'medium'); }
      if (/^(?:__import__|importlib\.import_module)$/.test(name) && real(first)) sink('code', n, first, 'medium');
      if (/^(?:execute|executemany|executescript|raw|read_sql|read_sql_query|text|extra|fetch|fetchrow|fetchval|query)$/.test(last)) { if (first.sql || (last === 'raw' && real(first))) sink('sql', n, { ...first, sql: true }); }
      if (/^(?:open|io\.open|send_file|flask\.send_file|FileResponse|Path\.open|os\.remove|os\.unlink|os\.listdir|shutil\.\w+|os\.rename|os\.makedirs|codecs\.open|aiofiles\.open)$/.test(name)) sink('path', n, first);
      if (/^(?:read_text|read_bytes|write_text|write_bytes|unlink)$/.test(last) && recv) sink('path', n, rv);
      if (/^(?:requests|httpx|aiohttp|session|client|urllib\.request|urllib2|urllib3|http)\.(?:get|post|put|delete|head|patch|request|urlopen|stream)$|^urlopen$/.test(name) && !/^client\.(?:get|post)$/.test(name)) sink('url', n, last === 'request' ? vals[1] : first);
      if (/^(?:redirect|flask\.redirect|HttpResponseRedirect|RedirectResponse)$/.test(name)) sink('redirect', n, kw.get('url') ? ev(kw.get('url')!, env) : first, 'medium');
      if (/^(?:render_template_string|flask\.render_template_string|Template|jinja2\.Template|Environment\(\)\.from_string)$/.test(name) || last === 'from_string') sink('tpl', n, first);
      if (/^(?:HttpResponse|HTMLResponse|Response|make_response|flask\.make_response)$/.test(name) && first.html) sink('html', n, first);
      if (/^(?:mark_safe|Markup|format_html)$/.test(name) && real(first)) sink('html', n, first);
      if (/^(?:pickle|cPickle|dill|marshal|jsonpickle|shelve|joblib)\.(?:loads?|decode|open)$/.test(name)) { if (real(first)) sink('deser', n, first); else if (!literal(a0)) report('unsafe-deserialization', n, 'low', 'Only safe if nobody else can write this data.'); }
      if (/^yaml\.(?:load|load_all|unsafe_load|full_load)$/.test(name) && !/Safe/.test(txt)) report('unsafe-deserialization', n, real(first) ? 'high' : 'medium');
      if (/^(?:find|find_one|update_one|update_many|delete_one|delete_many|count_documents|aggregate)$/.test(last) && mongo && first.from.has('user') && first.whole) sink('nosql', n, first, 'medium');
      if (/^(?:re\.(?:compile|search|match|findall|sub|fullmatch))$/.test(name) && real(first)) sink('regex', n, first, 'medium');
      if (/^(?:system|messages|system_instruction|instructions)$/.test([...kw.keys()].find((k) => k === 'system' || k === 'instructions' || k === 'system_instruction') ?? '')) { const s = kw.get('system') ?? kw.get('instructions') ?? kw.get('system_instruction'); if (s) sink('prompt', n, ev(s, env), 'medium'); }
    }
  }

  for (pass = 0; pass < 2; pass++) ev(root, new Map());
  void file;
  return [...hits.values()];
}
