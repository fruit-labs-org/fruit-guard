// tree-sitter parsers (WASM: the same on every system, nothing to compile).
import { Parser, Language, type Node } from 'web-tree-sitter';
import { existsSync } from 'node:fs';
import { dirname, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export type { Node };
export const AST: Record<string, string> = { '.ts': 'typescript', '.mts': 'typescript', '.cts': 'typescript', '.tsx': 'tsx', '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.jsx': 'javascript', '.py': 'python' };
export const astLang = (file: string): string | undefined => AST[extname(file).toLowerCase()];

const here = dirname(fileURLToPath(import.meta.url));
function wasm(file: string): string {
  for (const d of [join(here, 'wasm'), join(here, '..', '..', 'dist', 'wasm')]) if (existsSync(join(d, file))) return join(d, file);
  const nm = [join(here, '..', '..', 'node_modules'), join(here, '..', 'node_modules')].find((x) => existsSync(x))!;
  return file === 'tree-sitter.wasm' ? join(nm, 'web-tree-sitter', file) : join(nm, 'tree-sitter-wasms', 'out', file);
}
let ready: Promise<void> | undefined;
const parsers = new Map<string, Promise<Parser>>();
export async function parse(lang: string, src: string) {
  ready ??= Parser.init({ locateFile: () => wasm('tree-sitter.wasm') } as never);
  await ready;
  let p = parsers.get(lang);
  if (!p) parsers.set(lang, (p = Language.load(wasm(`tree-sitter-${lang}.wasm`)).then((l) => { const x = new Parser(); x.setLanguage(l); return x; })));
  return (await p).parse(src);
}
