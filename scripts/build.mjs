// Builds dist: the CLI and MCP server, the Claude Code hook, the shield (ESM, CommonJS, types) and the parsers.
import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, rmSync, chmodSync, readFileSync, readdirSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
const root = fileURLToPath(new URL('..', import.meta.url)), at = (...p) => join(root, ...p);
const pkg = JSON.parse(readFileSync(at('package.json'), 'utf8'));
rmSync(at('dist'), { recursive: true, force: true });
mkdirSync(at('dist/wasm'), { recursive: true });
const base = { bundle: true, target: 'node20', minify: true, legalComments: 'none', logLevel: 'warning', define: { __VERSION__: JSON.stringify(pkg.version) } };
const r = await build({ ...base, entryPoints: [at('src/cli/main.ts')], outfile: at('dist/cli.js'), platform: 'node', format: 'esm', metafile: true, banner: { js: "#!/usr/bin/env node\nimport { createRequire as __cr } from 'node:module';const require = __cr(import.meta.url);" } });
await build({ ...base, entryPoints: [at('src/cli/hook-entry.ts')], outfile: at('dist/hook.js'), platform: 'node', format: 'esm' });
// Neutral platform: the shield must not touch Node, so it also runs on Workers, Bun and Deno.
await build({ ...base, target: 'es2022', entryPoints: [at('src/shield/index.ts')], outfile: at('dist/shield.js'), platform: 'neutral', format: 'esm' });
await build({ ...base, target: 'es2022', entryPoints: [at('src/shield/index.ts')], outfile: at('dist/shield.cjs'), platform: 'neutral', format: 'cjs' });
execFileSync(process.execPath, [at('node_modules/typescript/bin/tsc'), '-p', at('tsconfig.shield.json')], { stdio: 'inherit' });
chmodSync(at('dist/cli.js'), 0o755);
cpSync(at('node_modules/web-tree-sitter/tree-sitter.wasm'), at('dist/wasm/tree-sitter.wasm'));
for (const g of ['typescript', 'tsx', 'javascript', 'python']) cpSync(at(`node_modules/tree-sitter-wasms/out/tree-sitter-${g}.wasm`), at(`dist/wasm/tree-sitter-${g}.wasm`));
// Licences of everything that is bundled.
const names = new Set(['tree-sitter-wasms', ...Object.keys(r.metafile.inputs).map((f) => /node_modules\/((?:@[^/]+\/)?[^/]+)/.exec(f)?.[1]).filter(Boolean)]);
writeFileSync(at('THIRD-PARTY-NOTICES.txt'), `Fruit Guard bundles these packages.\n\n${[...names].sort().map((n) => { const d = at('node_modules', n), p = JSON.parse(readFileSync(join(d, 'package.json'), 'utf8')), f = readdirSync(d).find((x) => /^licen[cs]e/i.test(x)); return `=== ${n} ${p.version} (${p.license ?? 'see text'})\n${f && existsSync(join(d, f)) ? readFileSync(join(d, f), 'utf8').trim() : ''}\n`; }).join('\n')}`);
console.log('built', pkg.name, pkg.version);
