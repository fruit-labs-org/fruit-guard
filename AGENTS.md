# Fruit Guard

Security layer for AI coding: local MCP server + CLI (`npx fruit-guard`) + request shield (`fruit-guard/shield`). Repo `fruit-labs-org/fruit-guard`, site guard.fruitlabs.online.

- `src/core`: scanner (`flow.ts` follows user input inside one file for JS/TS/Python, `lines.ts` patterns for the rest), secrets, prompt-injection check, packages, commands, MCP audit, site probe and drill. Rule texts: `rules.ts`.
- `src/shield`: the WAF. No Node imports: it also runs on Workers. `src/server/tools.ts`: MCP tools. `src/cli`: commands, app settings, hooks.
- `site`: static pages (`node site/build.mjs`) plus `site/worker.ts`, the public API that people may attack. It stores nothing.
- `npm run build`, `npm run typecheck`, `npm test` (needs a build first). Run a TypeScript file: `node scripts/dev.mjs <file>`.
- Every new rule needs an unsafe and a safe example in `test/code.test.ts`. Every new shield pattern must keep `src/core/benign.ts` passing.
- Fake keys in tests are joined from pieces, or GitHub refuses the push.
- Never claim "unhackable". Numbers on the site come from `bench/RESULTS.md`. The held-out number is the one to quote.
- `check_site` may only test private addresses or sites that agreed with `/.well-known/fruit-guard.txt`. Do not add an override.
- Site deploys go to the Fruit Labs Cloudflare account: check `npx wrangler@4 whoami` first.
