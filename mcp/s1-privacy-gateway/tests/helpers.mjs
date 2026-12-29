import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULTS } from '../lib/config.js';
import { Vault } from '../lib/vault.js';
import { Sanitizer } from '../lib/sanitize.js';
import { Reviewer } from '../lib/llm.js';

export function setup(t, over = {}, transport) {
  const home = mkdtempSync(join(tmpdir(), 'gw-'));
  const cfg = { ...DEFAULTS, internalDomains: ['acme.example'], ...over, llm: { ...DEFAULTS.llm, mode: transport ? 'required' : 'off', ...over.llm } };
  const vault = new Vault(home, 'siem');
  t.after(() => { try { vault.close(); } catch { /* closed by the test */ } rmSync(home, { recursive: true, force: true }); });
  const reviewer = transport ? new Reviewer(cfg.llm, transport) : null;
  return { home, cfg, vault, sanitizer: new Sanitizer(vault, cfg, reviewer) };
}
/** A stand-in for the local model that "finds" the given values. */
export const finds = (...ents) => async (_s, user) => JSON.stringify({ found: ents.filter(e => user.includes(e.v)) });
