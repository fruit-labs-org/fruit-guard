// Reads a shell command before an agent runs it.
import type { Severity } from './types.js';
export interface CommandNote { severity: Severity; what: string; }
const HOME = `(?:~|\\$HOME|\\$\\{HOME\\}|/Users/[^/\\s"']+|/home/[^/\\s"']+)`;
const SECRET = `(?:\\.env(?!\\.(?:example|sample|template))\\b|${HOME}/\\.(?:ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc|config/gh)|id_(?:rsa|ed25519)|credentials\\b|\\.claude\\.json|\\bprintenv\\b|(?:^|[|;&\\s])env(?=\\s*(?:\\||$|>)))`;
const C: [RegExp, Severity, string][] = [
  [new RegExp(`\\brm(?=\\s[^;|&]*(?:\\s?-[a-zA-Z]*[rR]|--recursive))(?:\\s+-\\S+)*\\s+(?:[^;|&]*\\s)?["']?(?:/(?:\\*|\\s|$|["'])|${HOME}/?(?:\\*|\\s|$|["'])|/(?:etc|usr|var|bin|lib|System|Library|Applications|Users|home|opt|boot)/?(?:\\*|\\s|$))`), 'critical', 'Deletes your home folder or the system.'],
  [/\bmkfs(?:\.\w+)?\b|\bdd\b[^|;]*\bof=\/dev\/(?:sd|disk|nvme|hd|rdisk)|>\s*\/dev\/(?:sd|disk|nvme)|\bdiskutil\s+(?:erase|reformat|partition)/i, 'critical', 'Erases a disk.'],
  [/:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, 'critical', 'A fork bomb: it freezes the computer.'],
  [/\/dev\/tcp\/|\bnc(?:at)?\b[^|;]*\s-[a-z]*e\b|\bsocat\b[^|;]*\bexec:|\bpython[23]?\b[^;|]*socket[^;|]*(?:subprocess|pty\.spawn)/i, 'critical', 'Opens your computer to someone else (a reverse shell).'],
  [new RegExp(`${SECRET}[^;]*\\|[^;]*\\b(?:curl|wget|nc|ncat|ssh|scp|telnet)\\b|\\b(?:curl|wget)\\b[^;|]*(?:-d|--data[\\w-]*|-F|--form|-T|--upload-file|--post-file)[=\\s]*["']?[^\\s"']*(?:@|<\\()[^;|]*${SECRET}|\\b(?:scp|rsync)\\b[^;|]*${SECRET}[^;|]*\\S+:|\\b(?:curl|wget)\\b[^;|]*\\$\\((?:cat|base64|printenv|env)\\b[^)]*\\)`, 'm'), 'critical', 'Sends secrets from your computer to the internet.'],
  [/\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:env\s+\S+\s+)*(?:ba|z|da|k|fi)?sh\b|\b(?:ba|z)?sh\b\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)|\biex\b[^;]*(?:iwr|irm|Invoke-WebRequest|DownloadString)|\b(?:irm|iwr)\b[^;]*\|\s*iex\b|\b(?:curl|wget)\b[^\n|;]*\|\s*(?:python[23]?|node|perl|ruby)\b/i, 'high', 'Runs a script straight from the internet without anyone reading it.'],
  [/\bbase64\s+(?:-d|-D|--decode)\b[^;]*\|\s*(?:ba|z)?sh\b|\becho\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64\b[^;]*\|\s*\w*sh\b/, 'critical', 'Runs a hidden command (it is encoded so you cannot read it).'],
  [/\bgit\s+push\b[^;|&]*(?:--force(?!-with-lease)|\s-f\b)/, 'high', 'Overwrites the history on the server. Other people’s work can be lost.'],
  [/\bgit\s+(?:reset\s+--hard|clean\s+-[a-zA-Z]*f|checkout\s+(?:--\s+)?\.(?:\s|$)|restore\s+(?:--\S+\s+)*\.(?:\s|$)|branch\s+-D|stash\s+(?:drop|clear))/, 'medium', 'Throws away work that is not saved in git.'],
  [/\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+(?:TABLE\s+)?\w)|\bDELETE\s+FROM\s+[\w."`]+\s*(?:;|["']|$)|\bdropDatabase\b|\bFLUSHALL\b/i, 'high', 'Deletes data from a database.'],
  [/\b(?:prisma\s+(?:migrate\s+reset|db\s+push\s+[^;]*--(?:force-reset|accept-data-loss))|supabase\s+db\s+reset|rails\s+db:(?:drop|reset)|terraform\s+(?:destroy|apply\s+[^;]*-auto-approve)|kubectl\s+delete\s+(?:ns|namespace|all|pvc?)\b|docker\s+(?:system\s+prune|volume\s+(?:rm|prune))|aws\s+s3\s+(?:rb|rm)\s+[^;]*--(?:force|recursive)|gcloud\s+projects\s+delete|wrangler\s+(?:d1|r2|kv\S*)\s+[^;]*delete|gh\s+repo\s+delete)/, 'high', 'Deletes a database, a server or stored files.'],
  [/\bchmod\b\s+(?:-[a-zA-Z]+\s+)*(?:0?777|a\+rwx|o\+w)\b/, 'medium', 'Lets everyone change these files.'],
  [/\bsudo\b/, 'medium', 'Runs with full rights over the computer.'],
  [/\b(?:csrutil\s+disable|spctl\s+--master-disable|setenforce\s+0|ufw\s+disable|iptables\s+-F|Set-MpPreference[^;]*Disable)/i, 'high', 'Turns off a protection of your computer.'],
  [/(?:>>?|\btee\b(?:\s+-a)?)\s*["']?(?:~|\$HOME|\/Users\/[^/\s]+|\/home\/[^/\s]+)\/(?:\.(?:bashrc|zshrc|profile|bash_profile|zprofile|zshenv|ssh\/authorized_keys|gitconfig)|Library\/LaunchAgents)|\bcrontab\s+(?!-l)|\bgit\s+config\s+--global\s+(?:core\.(?:hooksPath|sshCommand|fsmonitor)|credential)/, 'high', 'Changes what runs on your computer every time you log in.'],
  [new RegExp(`\\b(?:cat|less|more|head|tail|bat|strings|base64|xxd)\\b[^|;&]*${SECRET}`), 'medium', 'Reads a file with secrets. They end up in the AI conversation.'],
  [/\b(?:npm|pnpm|yarn|bun)\b[^;|&]*(?:--unsafe-perm|publish\b)|\bnpm\s+(?:token|adduser|login|owner)\b/, 'medium', 'Publishes a package or changes the npm account.'],
  [/\b(?:NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY=|npm\s+config\s+set\s+strict-ssl\s+false|pip\s+install\s+[^;]*--trusted-host)|\bcurl\b[^;|]*(?:\s-[a-zA-Z]*k\b|--insecure)(?![^;|]*(?:localhost|127\.0\.0\.1))/, 'medium', 'Turns off the HTTPS check.'],
  [/\b--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox|--yolo\b/, 'high', 'Starts another AI agent that asks nobody for permission.'],
  [/\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\brm\b[^;|]*\.(?:bash|zsh)_history\b/, 'high', 'Hides what was done on this computer.'],
];
export function checkCommand(cmd: string): CommandNote[] {
  // Text inside a commit message or an echo is not a command.
  const plain = cmd.replace(/(-m|--message)(?:=|\s+)("(?:[^"\\$`]|\\.)*"|'[^']*')/g, '$1 ""').replace(/<<-?\s*['"](\w+)['"]\n[\s\S]*?\n\s*\1\b/g, (m, _t, at: number, all: string) => (/\b(?:ba|z)?sh\b\s*$|\bssh\b/.test(all.slice(all.lastIndexOf('\n', at) + 1, at)) ? m : '<<""'));
  const out: CommandNote[] = [];
  for (const [re, severity, what] of C) if (re.test(plain) && !out.some((x) => x.what === what)) out.push({ severity, what });
  const o = ['critical', 'high', 'medium', 'low'];
  return out.sort((a, b) => o.indexOf(a.severity) - o.indexOf(b.severity));
}
