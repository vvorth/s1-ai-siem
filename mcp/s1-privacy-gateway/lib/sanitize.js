/** Real values -> handles, for one MCP result. */
import { parseExact, isRaw } from './json.js';
import { fieldType, aliasTypes, aliasesOf } from './fields.js';
import { Rules, isCard, sub } from './rules.js';
import { HANDLE } from './vault.js';
import { isRisky, strict } from './strict.js';

const PROGRAM = /(?:^|\.)(?:process|parent|parent_process|image)\.(?:name|displayName|image\.name)$|(?:^|[._])(?:process_?name|originatingProcess)$/i;
export const WITHHELD = '[withheld by the privacy gateway: not reviewed by the local model]';
const SYSTEM_PATH = /^"?(?:[A-Za-z]:\\(?:Windows|Program Files(?: \(x86\))?|ProgramData\\Microsoft)\\|\\Device\\|\/(?:usr|bin|sbin|lib|System|proc|sys|dev)\/)[^\s]*"?$/i;

/** Is there anything left in the text a model could recognise? */
export function needsReview(s) {
  const t = s.replace(HANDLE, ' ').trim();
  if (t.length < 5 || SYSTEM_PATH.test(t) || /^[\w.:-]+$/.test(t) && !/[A-Z][a-z]+[_.-][A-Z][a-z]+|\d/.test(t)) return false;
  if (/^[0-9a-f:.\s-]+$/i.test(t) || /^\d{4}-\d\d-\d\dT[\d:.]+Z?$/.test(t)) return false;
  return (t.match(/\p{L}{3,}/gu) ?? []).length >= 2;
}

export class Sanitizer {
  constructor(vault, cfg, reviewer = null) {
    this.vault = vault;
    this.cfg = cfg;
    this.rules = new Rules(vault, cfg);
    this.reviewer = cfg.llm.mode === 'off' ? null : reviewer;
    for (const d of cfg.internalDomains) this.rules.m('DOM', d);
    for (const { type, value } of cfg.alwaysMask) this.rules.m(String(type).toUpperCase(), String(value));
  }

  /** Rules only: errors, progress messages, prompts. */
  quick(s) {
    return typeof s === 'string' ? this.rules.known(this.rules.text(s)) : s;
  }

  /** Bundled reference text: known values only. */
  sweepOnly(s) { return this.rules.known(s); }

  /**
   * texts: the text blocks of a result. Returns { texts, note }.
   * ctx.query: the PowerQuery of the call, for renamed columns.
   * ctx.echo: [value, handle] pairs that were filled into the call; they come back as handles
   * whatever the field.
   */
  async texts(texts, ctx = {}) {
    this.vault.refresh();
    const aliases = ctx.query ? aliasTypes(ctx.query, this.cfg.fields) : {};
    // A renamed command line is still a command line.
    const risky = ctx.query ? aliasesOf(ctx.query, isRisky) : new Set();
    const real = path => { const p = path.replace(/\.value$/, ''); return risky.has(p.split('.').pop()) ? 'path' : p; };
    const docs = texts.map(t => this.parse(t));
    const echo = [...(ctx.echo ?? [])].sort((a, b) => b[0].length - a[0].length);

    // 1. Learn from typed fields first, so a user name in one row is known in every command line.
    //    Names of processes in this result are evidence and stay readable in paths too.
    const programs = new Set();
    for (const d of docs) this.walk(d.value, '', aliases, (v, type, path) => {
      if (typeof v === 'string' && PROGRAM.test(path)) for (const w of v.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []) programs.add(w);
      return type === 'TEXT' || type === 'SAFE' ? v : this.leaf(v, type);
    });
    const harmless = w => programs.has(w) || this.rules.allow.has(w);

    // 2. Rules on everything.
    const review = [], covered = [];
    for (const d of docs) {
      d.value = this.walk(d.value, '', aliases, (v, type, path) => {
        if (typeof v === 'string') for (const [val, h] of echo) if (v.includes(val)) v = replaceAll(v, val, h);
        const out = this.leaf(v, type, path);
        if (type === 'TEXT' && typeof out === 'string' && needsReview(out)) (this.cfg.strict && isRisky(real(path)) ? covered : review).push(out);
        return out;
      }, true);
    }

    // 3. The local model on the free text that is left.
    let note = null, withheld = new Set(), found = new Map();
    if (this.reviewer && review.length + covered.length) {
      // Text strict mode covers is never withheld: the model is a bonus there.
      const r = await this.reviewer.review(review, covered);
      found = r.found;
      if (r.failed.size) {
        if (this.cfg.llm.mode === 'required') withheld = r.failed;
        note = `Privacy gateway: ${r.failed.size} free-text value(s) ${withheld.size ? 'withheld' : 'checked by rules only'} (${r.error}).`
          + (withheld.size ? ' Other fields are complete. Ask for fewer rows or columns, or tell the user to check the local model.' : '');
      }
    }

    // 4. Apply, then sweep once more with everything learned on the way.
    const out = docs.map(d => {
      d.value = this.walk(d.value, '', aliases, (v, type, path) => {
        if (typeof v !== 'string' || type === 'CUR') return v;
        if (type === 'TEXT') {
          if (withheld.has(v)) return WITHHELD;
          // Processes in this result and allowed values stay readable whatever the model thinks.
          const ents = (found.get(v) ?? []).filter(e => !(e.v.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []).every(harmless));
          for (const e of ents.sort((a, b) => b.v.length - a.v.length)) {
            const strong = e.t === 'PER' && /^\p{Lu}[\p{L}'\u2019-]+(?:\s\p{Lu}[\p{L}'\u2019.-]*)+$/u.test(e.v);
            v = replaceAll(v, e.v, this.vault.handle(e.t, e.v, { soft: !strong }));
          }
        }
        v = this.rules.known(v);
        return this.cfg.strict && type === 'TEXT' ? strict(v, real(path), this.vault, harmless) : v;
      });
      return d.json ? JSON.stringify(d.value, null, d.indent) : d.value;
    });
    return { texts: out, note };
  }

  parse(t) {
    if (/^\s*[[{]/.test(t)) {
      try { return { json: true, value: parseExact(t), indent: /^\s*[[{]\s*\n/.test(t) ? 2 : 0 }; } catch { /* plain text */ }
    }
    return { json: false, value: t };
  }

  leaf(v, type, path = '') {
    if (v === null || typeof v === 'boolean') return v;
    if (typeof v !== 'string') {
      const s = isRaw(v) ? v.rawJSON : String(v);
      if (['PHONE', 'ID', 'BANK', 'SECRET', 'ADDR', 'CUR'].includes(type) || (type !== 'SAFE' && isCard(s))) return this.rules.typed(isCard(s) ? 'BANK' : type, s);
      return v;
    }
    if (type === 'TEXT' || type === 'SAFE') {
      return this.rules.text(v, { entropy: type !== 'SAFE', versions: /version/i.test(path) });
    }
    if (type !== 'CUR' && /^\d+$/.test(v) && ['ACC', 'HOST'].includes(type) && v.length < 5) return v;   // counts
    // S1 joins several values in one string: "a, b"
    if (type === 'EMAIL' || ((type === 'ACC' || type === 'HOST') && /[,;]\s*/.test(v))) return v.split(/([,;]\s*)/).map((p, i) => (i % 2 ? p : this.rules.typed(type, p))).join('');
    return this.rules.typed(type, v);
  }

  /** Visit every leaf with its field type. keys: also mask object keys (a table keyed by user). */
  walk(v, path, aliases, fn, keys = false, forced = null) {
    if (Array.isArray(v)) return v.map(x => this.walk(x, path, aliases, fn, keys, forced));
    if (v && typeof v === 'object' && !isRaw(v)) {
      const label = typeof v.name === 'string' ? v.name : null;
      const isColumn = label !== null && (/(^|\.)(columns|columnStats)$/.test(path) || 'cellType' in v);
      const out = {};
      const names = Array.isArray(v.columns) ? v.columns.map(c => (typeof c === 'string' ? c : c?.name)) : null;
      for (const [k, x] of Object.entries(v)) {
        const p = path ? `${path}.${k}` : k;
        const key = keys ? this.rules.known(this.rules.text(k, { entropy: false })) : k;
        if (isColumn && k === 'name') { out[key] = x; continue; }
        // { name: "src.process.user", top: [{ value }], min, max } describes a column's values
        if (isColumn && ['top', 'values', 'min', 'max', 'sample'].includes(k)) { out[key] = this.walk(x, label, aliases, fn, keys, this.type(label, aliases)); continue; }
        // { columns: [...], values|rows: [[...]] }
        if (names && ['values', 'rows'].includes(k) && Array.isArray(x) && x.every(Array.isArray)) {
          out[key] = x.map(r => r.map((c, i) => this.walk(c, names[i] ?? p, aliases, fn, keys)));
          continue;
        }
        // { field|key|name: "userName", value: "..." } pairs
        const pair = ['value', 'values', 'stringValue'].includes(k) && [v.field, v.key, v.fieldId, v.name].find(n => typeof n === 'string');
        out[key] = this.walk(x, p, aliases, fn, keys, forced && k === 'count' ? 'SAFE' : forced ?? (pair ? this.type(pair, aliases) : null));
      }
      return out;
    }
    // JSON carried in a string (raw events, alert payloads)
    if (typeof v === 'string' && /^\s*[[{]"?/.test(v) && v.length > 4 && !v.startsWith('[[DV:')) {
      try { return JSON.stringify(this.walk(parseExact(v), path, aliases, fn, keys, forced)); } catch { /* text */ }
    }
    return fn(v, forced ?? this.type(path, aliases), path);
  }

  type(path, aliases) {
    // The whole path first ("actor.user.name"), and the row key alone for renamed columns.
    const last = path.split('.').pop();
    if (Object.hasOwn(aliases, last) && (path === last || /(^|\.)(rows|preview|sample|matches|values)\.\w+$/.test(path))) return aliases[last];
    return fieldType(path.replace(/^(?:.*\.)?(?:rows|preview|sample|matches)\./, ''), this.cfg.fields);
  }
}

/** Replace a value where it stands alone (not inside a longer word) and outside handles. */
export function replaceAll(s, value, h) {
  const esc = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return sub(s, new RegExp(`(?<![\\p{L}\\p{N}])${esc}(?![\\p{L}\\p{N}])`, 'gu'), () => h);
}
