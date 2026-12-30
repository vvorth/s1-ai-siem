/**
 * A folder for Claude Code sessions that work with the tenant. Its settings switch the shell off,
 * because a shell can go around the gateway: this repository alone has scripts that read the
 * SentinelOne token from the keychain and query the tenant directly.
 */
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { vaultHome } from './config.js';

const quote = s => `'${s.replaceAll("'", `'\\''`)}'`;

// Everything that runs commands, reads the user's terminal or looks at the screen, where names are shown.
const NO_SHELL = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal', 'mcp__computer-use', 'mcp__Claude_Browser__preview_start'];

/** This Node by its name on PATH (/opt/homebrew/bin/node): the real path changes with every upgrade. */
function stableNode() {
  for (const d of (process.env.PATH ?? '').split(':').filter(Boolean)) {
    try { if (realpathSync(join(d, 'node')) === realpathSync(process.execPath)) return join(d, 'node'); } catch { /* not here */ }
  }
  return process.execPath;
}

export function triageSettings(index, node = stableNode()) {
  const hook = name => [{ hooks: [{ type: 'command', command: `${quote(node)} ${quote(index)} ${name}` }] }];
  const store = `/${vaultHome()}/**`;                    // "//abs/path" is an absolute path in a rule
  return {
    permissions: { deny: [...NO_SHELL, `Read(${store})`, `Edit(${store})`] },
    hooks: { MessageDisplay: hook('hook-display'), UserPromptSubmit: hook('hook-prompt') },
  };
}

export function createTriage(dir, index, node) {
  const root = resolve(dir), file = join(root, '.claude', 'settings.json');
  if (existsSync(file)) throw new Error(`${file} exists already; nothing was changed`);
  mkdirSync(join(root, '.claude'), { recursive: true });
  writeFileSync(file, JSON.stringify(triageSettings(index, node), null, 2) + '\n', { flag: 'wx' });
  return { root, file };
}

/** What is wrong with the user's own Claude Code settings: one invalid character turns all of them off. */
export function checkClaudeSettings(file = join(process.env.CLAUDE_CONFIG_DIR || join(homedir(), '.claude'), 'settings.json')) {
  if (!existsSync(file)) return 'no user settings file';
  try { JSON.parse(readFileSync(file, 'utf8')); return 'ok'; } catch (e) {
    return `INVALID, so Claude Code ignores all of ${file}, deny rules and hooks included. JSON allows no comments and no comma after the last item (${e.message.split('\n')[0].slice(0, 120)})`;
  }
}
