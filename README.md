# Fruit Guard

**The security layer for code that AI writes.**

Fruit Guard is a local MCP server, a command line tool and a small library. It checks what your AI writes, installs, reads and runs, and it can stand in front of your app when it is live.

- Free and open source (MIT). No account, no API key, no cloud.
- Works with Claude Code, Codex, Cursor, Gemini CLI, Antigravity, Windsurf, VS Code, Cline, Claude Desktop, OpenCode, Zed and LM Studio.
- Node.js 20 or newer.

## Install

Paste this into your AI agent:

```
Install Fruit Guard on this computer.
Read https://guard.fruitlabs.online/install.md and follow it exactly.
```

Or do it yourself:

```
npx -y fruit-guard@latest init     # finds your AI apps, shows the plan, asks first
npx -y fruit-guard doctor          # checks everything
```

## Try it now, without installing

```
npx fruit-guard scan               # this project: code, secrets, settings, hidden text
npx fruit-guard mcp --live         # what your MCP servers may do, and what their tools say
npx fruit-guard packages           # invented names, look-alikes, known holes
```

## What your agent gets

| Tool | What it checks |
| --- | --- |
| `scan_project` | A folder: security holes, exposed secrets, unsafe settings, hidden text. `changed=true` for new work only. |
| `check_code` | A piece of code before it is written. |
| `check_text` | Text from outside that gives orders to your AI (prompt injection). |
| `check_command` | A shell command before it runs. |
| `check_packages` | Packages before they are installed. |
| `check_mcp` | Every MCP server you use: access, start command, keys, automatic approval, hidden orders, changed tools. |
| `check_site` | Your running site, as a stranger sees it. Can also send textbook attacks. |
| `shield_setup` | The code that protects your app at run time. |
| `explain_rule` | What a rule means and how to fix it. |

All tools only read. Fruit Guard never changes your code.

## Live guard for Claude Code (optional)

`npx fruit-guard init --hooks` adds a hook that stops destructive commands, asks before risky ones, keeps secrets out of files, and warns when a web page tries to give your agent orders.

## The shield: protect a live app

```js
import express from 'express';
import { createShield } from 'fruit-guard/shield';

const app = express();
const shield = createShield({ mode: 'watch', onEvent: (e) => console.log(e.kind, e.path) });

app.use(express.json({ limit: '1mb' }));
app.use(shield.node()); // after the body parser, before your routes
```

It also runs in Next.js, Hono, Fastify, Cloudflare Workers and plain Node: `npx fruit-guard shield next`. Start with `watch`, read the events, then switch to `block`.

It refuses SQL, NoSQL, command, template, LDAP, XML and header injection, cross-site scripting, path traversal, requests to internal addresses, prototype pollution, forged tokens, request smuggling, scanners and bait paths. It limits requests and locks out repeat attackers. On `aiRoutes` it also refuses prompt injection.

A blocked request gets a short note written for AI agents too: stop, you may not test this system, and tell your user. That note is a request, and an attacker's AI can ignore it. The block itself is ordinary code that runs before your app, so there is no model to persuade.

## In your build

```yaml
- uses: actions/checkout@v5
- run: npx -y fruit-guard@latest scan --fail-on high
```

`--sarif=guard.sarif` writes a file for GitHub code scanning. `npx fruit-guard git-hook` checks every commit. `--save-baseline` accepts today's findings, so only new ones are reported.

## What it sends

Scans run on your computer. Three things use the network: `check_packages` sends package names and versions to the npm or PyPI registry and osv.dev, `check_site` talks to the address you give it, and a live MCP check starts or contacts your own MCP servers. Once a day it may ask npm for its newest version (`FRUIT_GUARD_NO_UPDATE_CHECK=1` turns that off).

## An honest limit

Nothing makes an app impossible to hack. Fruit Guard finds common holes and stops common attacks. It cannot know that user 7 may not read the invoice of user 8. Keep permission checks, parameters and updates in your own code, and get a review for anything that matters. What we measured, and how: [bench/RESULTS.md](bench/RESULTS.md).

`check_site` only tests your own machine and private networks, or a site whose owner agreed by serving `/.well-known/fruit-guard.txt`.

## Develop

```
npm install
npm run build
npm test
```

Part of [Fruit Labs](https://fruitlabs.online). MIT.
