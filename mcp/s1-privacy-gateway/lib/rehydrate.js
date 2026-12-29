/** Handles -> real values, in the arguments of a tool call. */
import { HANDLE, ONE_WAY } from './vault.js';

export class RehydrateError extends Error {}

const QUERY_KEY = /(^|\.)(query|filter|filters|expression|queryText|s1ql|queryProofQuery|parentQuery)$/i;
const OUTPUT_KEYS = ['outputFile', 'outputDir'];

/** Returns { args, echo } where echo lists the [value, handle] pairs that were filled in. */
export function rehydrate(vault, cfg, tool, args) {
  const echo = new Map();
  const external = cfg.externalTools.includes(tool);
  if (!cfg.allowOutputFiles) {
    const k = OUTPUT_KEYS.find(x => args?.[x]);
    if (k) throw new RehydrateError(`${k} is turned off: the file would hold unmasked data. Ask for a summary or fewer rows, or the user can set allowOutputFiles in siem-gateway.json.`);
  }
  const fill = (s, path) => {
    const out = s.replace(HANDLE, (h, type) => {
      if (external && type !== 'PUBIP') throw new RehydrateError(`${tool} sends data to a third party, so ${h} (${type}) cannot be used there. Only public IP handles (PUBIP) can.`);
      const r = vault.resolve(h);
      if (!r) throw new RehydrateError(`${h} is not a known handle. Copy handles exactly as they appeared in a result.`);
      if (r.oneWay) throw new RehydrateError(`${h} stands for a ${ONE_WAY.has(type) && type === 'BANK' ? 'card or account number' : 'secret'}; its value is not stored and cannot be searched for. Search by host, user or time instead.`);
      // Log data is attacker-controlled: a quote in a value must not end the string it is put into.
      const v = QUERY_KEY.test(path) ? r.value.replace(/[\\'"]/g, '\\$&') : r.value;
      echo.set(v, h);
      echo.set(r.value, h);
      return v;
    });
    if (out.includes('[[DV:')) throw new RehydrateError('A handle in the arguments is damaged. Copy handles whole: [[DV:TYPE:xxxxxx]].');
    return out;
  };
  const walk = (v, path) => {
    if (typeof v === 'string') return fill(v, path);
    if (Array.isArray(v)) return v.map(x => walk(x, path));
    if (v && typeof v === 'object' && !JSON.isRawJSON(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [fill(k, path), walk(x, path ? `${path}.${k}` : k)]));
    return v;
  };
  return { args: walk(args ?? {}, ''), echo: [...echo] };
}

/** Fill handles for the human: unknown and one-way handles stay as they are. */
export function reveal(vault, text) {
  let n = 0;
  const out = text.replace(HANDLE, h => { const r = vault.resolve(h); if (r?.value === undefined) return h; n++; return r.value; });
  return { text: out, count: n };
}
