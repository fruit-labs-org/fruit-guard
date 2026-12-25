// Fruit Guard: Claude Code hook. Remove with: npx fruit-guard uninstall --hooks
import { decide } from '../core/agent-hook.js';
let d = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { d += c; });
process.stdin.on('end', () => {
  if (process.env.FRUIT_GUARD_HOOK === 'off') return;
  try { const r = decide(JSON.parse(d)); if (r) process.stdout.write(JSON.stringify(r)); } catch { /* never get in the way of the agent */ }
});
