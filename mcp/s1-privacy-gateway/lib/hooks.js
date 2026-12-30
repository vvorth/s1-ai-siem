/**
 * Claude Code hooks, so that the person reads names while the model keeps reading handles.
 *
 * MessageDisplay replaces handles in what is drawn on the screen; the transcript and the model keep
 * the original. UserPromptSubmit stops a prompt that contains a known value, because someone who
 * reads names will type names, and offers the same prompt with handles.
 */
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Vault, HANDLE } from './vault.js';

const store = (home, name) => join(home, 'cases', name, 'vault.sqlite');

// Log data is attacker-controlled and the screen renders Markdown: a value that could become a link,
// an image or markup stays a handle.
const SAFE = /^(?!.*(?::\/\/|www\.))[^\p{C}\[\]<>`|*!~]{1,200}$/u;

/** The hook answer for one batch of lines, or null to leave them as they are. */
export function display(home, caseName, input) {
  const text = input?.delta;
  if (typeof text !== 'string' || !text.includes('[[DV:') || !existsSync(store(home, caseName))) return null;
  const db = new DatabaseSync(store(home, caseName), { readOnly: true, timeout: 2000 });
  try {
    const q = db.prepare('SELECT value FROM entities WHERE handle=?');
    const displayContent = text.replace(HANDLE, h => { const v = q.get(h)?.value; return v !== undefined && SAFE.test(v) ? v : h; });
    return displayContent === text ? null : { hookSpecificOutput: { hookEventName: 'MessageDisplay', displayContent } };
  } finally { db.close(); }
}

/** The hook answer for a typed prompt, or null to let it through. */
export function guard(home, caseName, input) {
  if (typeof input?.prompt !== 'string' || !existsSync(store(home, caseName))) return null;
  const vault = new Vault(home, caseName);
  try {
    const masked = vault.sweep(input.prompt);
    if (masked === input.prompt) return null;
    return { decision: 'block', reason: `Not sent: the prompt contains real values from your tenant. Send this instead:\n\n${masked}`, hookSpecificOutput: { hookEventName: 'UserPromptSubmit', suppressOriginalPrompt: true } };
  } finally { vault.close(); }
}
