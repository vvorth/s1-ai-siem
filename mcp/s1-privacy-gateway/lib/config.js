import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';

export const DEFAULTS = {
  case: 'siem',
  // Values you know are sensitive: your domains, NetBIOS names, company and customer names.
  internalDomains: [],
  alwaysMask: [],              // [{ "type": "ORG", "value": "Acme" }]
  allow: [],                   // exact values never masked
  fields: {},                  // extra field rules: { "unmapped.badge": "ID", "custom.note": "TEXT", "x.kind": "SAFE" }
  strict: true,                // mask unrecognised words in paths, file names and command lines
  publicIps: 'mask',           // mask | keep
  allowOutputFiles: false,     // outputFile/outputDir write RAW data to disk where an agent could read it
  logSent: false,              // testing: keep a copy of everything exchanged with the client (lib/sentlog.js)
  // Tools whose arguments leave SentinelOne for a third party: only public IP handles are filled in.
  externalTools: ['ti_vt_lookup', 'ti_vt_relationship', 'ti_shodan_host', 'ti_shodan_dns'],
  // Tools that return bundled reference text, not tenant data: known values are still masked.
  staticTools: ['s1_api_search_endpoints', 's1_api_describe_endpoint', 'ha_find_action'],
  llm: {
    // required: free text the model could not review is withheld. best_effort: it is sent after the
    // rules only. off: rules only.
    mode: 'required',
    engine: 'gliner',          // gliner: the bundled tagger. openai: a chat model on a local server (LM Studio)
    threshold: 0.3,            // gliner: lower finds more and masks more by mistake
    idleMs: 600000,            // gliner: unload after this long without work
    // The next four are for engine "openai".
    baseUrl: 'http://127.0.0.1:1234/v1',
    model: 'google/gemma-3-4b',
    parallel: 3,
    batchChars: 400,           // text is cut into parts of this size: a small model skips items in long ones
    maxChars: 100000,          // per tool result, after de-duplication
    extraChars: 10000,         // more for paths and command lines, which strict mode covers anyway
    timeoutMs: 30000,          // per batch
    deadlineMs: 45000,         // per tool result; many MCP clients give up after 60 s
  },
};

export const vaultHome = () => process.env.DATAVAULT_HOME || join(homedir(), 'DataVault');

export function loadConfig(path = process.env.S1_PRIVACY_CONFIG || join(vaultHome(), 'siem-gateway.json')) {
  const raw = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {};
  for (const k of Object.keys(raw)) if (!(k in DEFAULTS)) throw new Error(`unknown setting "${k}" in ${path}`);
  for (const k of Object.keys(raw.llm ?? {})) if (!(k in DEFAULTS.llm)) throw new Error(`unknown setting "llm.${k}" in ${path}`);
  const cfg = { ...DEFAULTS, ...raw, llm: { ...DEFAULTS.llm, ...raw.llm } };
  if (!['required', 'best_effort', 'off'].includes(cfg.llm.mode)) throw new Error('llm.mode must be required, best_effort or off');
  if (!['gliner', 'openai'].includes(cfg.llm.engine)) throw new Error('llm.engine must be gliner or openai');
  if (raw.llm && !raw.llm.engine && (raw.llm.model || raw.llm.baseUrl)) throw new Error('llm.model and llm.baseUrl need "engine": "openai"');
  if (!(cfg.llm.threshold > 0 && cfg.llm.threshold < 1)) throw new Error('llm.threshold must be between 0 and 1');
  if (!['mask', 'keep'].includes(cfg.publicIps)) throw new Error('publicIps must be mask or keep');
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(cfg.case)) throw new Error('case must match [a-z0-9][a-z0-9-]{1,62}');
  if (typeof cfg.logSent !== 'boolean') throw new Error('logSent must be true or false');
  assertLocal(cfg.llm);
  return cfg;
}

/** The reviewer sees raw data, so it must run on this machine (same rule as DataVault's gateway). */
export function assertLocal({ baseUrl, model }) {
  const h = new URL(baseUrl).hostname;
  if (!(h === 'localhost' || h === '[::1]' || /^127\.\d+\.\d+\.\d+$/.test(h))) throw new Error(`llm.baseUrl must be a loopback address, got ${h}`);
  if (/(^|[-:])cloud($|[-:])/i.test(model)) throw new Error(`llm.model ${model} is a cloud model; data would leave this machine`);
}

/** LM Studio API token: LM_API_TOKEN, else the macOS keychain. Only needed when its server requires one. */
export function lmToken() {
  if (process.env.LM_API_TOKEN) return process.env.LM_API_TOKEN;
  if (process.platform !== 'darwin' || process.env.S1_KEYCHAIN === 'off') return '';
  try {
    return execFileSync('/usr/bin/security', ['find-generic-password', '-s', 's1-privacy-gateway', '-a', 'lmstudio', '-w'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000 }).trim();
  } catch { return ''; }
}
