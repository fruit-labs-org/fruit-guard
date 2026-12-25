// Runs a TypeScript file during development: node scripts/dev.mjs file.ts [args]
import { build } from 'esbuild'; import { spawnSync } from 'node:child_process'; import { fileURLToPath } from 'node:url'; import { rmSync } from 'node:fs';
const root = fileURLToPath(new URL('..', import.meta.url)), out = `${root}dist/.dev-${process.pid}.mjs`;
await build({ entryPoints: [process.argv[2]], outfile: out, bundle: true, platform: 'node', format: 'esm', packages: 'external', logLevel: 'error', nodePaths: [`${root}node_modules`] });
const r = spawnSync(process.execPath, [out, ...process.argv.slice(3)], { stdio: 'inherit' }); rmSync(out, { force: true }); process.exit(r.status ?? 1);
