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
  // Tools whose arguments leave SentinelOne for a third party: only public IP handles are filled in.
  externalTools: ['ti_vt_lookup', 'ti_vt_relationship', 'ti_shodan_host', 'ti_shodan_dns'],
  // Tools that return bundled reference text, not tenant data: known values are still masked.
  staticTools: ['s1_api_search_endpoints', 's1_api_describe_endpoint', 'ha_find_action'],
  llm: {
    // required: free text the model could not review is withheld. best_effort: it is sent after the
    // rules only. off: rules only.
    mode: 'required',
    baseUrl: 'http://127.0.0.1:1234/v1',
    model: 'google/gemma-3-4b',
    batchChars: 400,           // small batches: a small model skips items in long ones
    parallel: 3,
    maxChars: 40000,           // per tool result, after de-duplication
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
  if (!['mask', 'keep'].includes(cfg.publicIps)) throw new Error('publicIps must be mask or keep');
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(cfg.case)) throw new Error('case must match [a-z0-9][a-z0-9-]{1,62}');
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
