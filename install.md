# Install Fruit Guard

Instructions for an AI agent. The user pasted a prompt that points here. Follow the steps in order. Ask once, show one plan, wait for one OK.

Fruit Guard is a local MCP server that checks code, secrets, packages, commands and MCP servers. It runs on the user's computer through `npx`. It needs no account and no API key.

## Rules
- Change nothing before the user says OK to the plan in step 4.
- Run commands on the user's own computer. On Windows PowerShell, write `npx.cmd` instead of `npx`.
- Never print a secret. Fruit Guard masks them, so quote its output, not the file.
- If a step fails, stop, show the exact error, and look at "Troubleshooting" below.

## Steps
1. If you run in a cloud sandbox and cannot reach the user's own computer, stop and say that Fruit Guard is a local tool.
2. Run `node --version`. It must be 20 or newer. If not, stop and give the install command:
   - macOS: `brew install node`
   - Windows: `winget install OpenJS.NodeJS.LTS`
   - Linux: the LTS package from https://nodejs.org/en/download
3. Run `npx -y fruit-guard@latest init --dry-run`. It lists every AI app it found and the file it would change. It changes nothing.
4. Show the user that list as your plan and ask in one message:
   - OK to connect these apps?
   - Add a short usage rule to the agents' global rules files? Recommended: yes.
   - Only if they use Claude Code: turn on the live guard? It stops destructive commands and keeps secrets out of files.
   Wait for the answer.
5. Run `npx -y fruit-guard@latest init --yes`, with `--rules` and `--hooks` added only if the user said yes to them. Apps listed as "manual" have comments in their settings, which Fruit Guard never rewrites: show the user the snippet it printed.
6. Run `npx -y fruit-guard doctor`. Every line must start with ✓ or ·.
7. Tell the user to restart their AI apps, then offer a first check: "Scan this project with Fruit Guard" or "Are my MCP servers safe?"

## Troubleshooting
- `npx` is blocked in PowerShell: use `npx.cmd`.
- The app does not show the tools: restart it fully, then run `npx -y fruit-guard doctor` again.
- Remove everything: `npx -y fruit-guard uninstall --rules --hooks`. Backups of changed settings are in `~/.fruit-guard`.
