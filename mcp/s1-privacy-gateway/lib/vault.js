/**
 * Handle store. The file is a DataVault case (cases/<name>/vault.sqlite, same `entities` table and
 * [[DV:TYPE:xxxxxx]] format), so DataVault's prompt guard masks the same values in typed prompts.
 *
 * Unlike DataVault's document store, one handle is one exact spelling, because handles are put back
 * into queries. The first five characters identify the entity, the sixth its spelling:
 * JSMITH and jsmith are k3f9qa and k3f9qb.
 *
 * SECRET and BANK are one-way: only a keyed digest is stored, never the value.
 */
import { DatabaseSync } from 'node:sqlite';
import { createHmac, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const HANDLE = /\[\[DV:([A-Z]+):([a-z2-7]{6})\]\]/g;
export const ONE_WAY = new Set(['SECRET', 'BANK']);
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';

// Words that also occur as account or host names. A typed field still masks them; the sweep of
// other text does not, or every command line would become unreadable.
const COMMON = new Set(`admin administrator root user users guest test default public private none null true false
password secret localhost system service services server host domain corp local support operator manager backup
windows program files data temp info mail scan print office chrome update install setup start stop open read write
file name path type event process alert network security microsoft google apple linux python node java powershell
exe dll com net org www cmd tmp bin usr var etc dev sys log src lib opt app sql web ftp ssh dns api http https
the and for not all any new old get set run add del key tcp udp workgroup builtin unknown sentinelone agent
endpoint account site group desktop laptop owner everyone status active medium high low critical`.split(/\s+/));

const WORD = /[\p{L}\p{N}]+/gu;
const alnum = /[\p{L}\p{N}]/u;

export class Vault {
  constructor(home, caseName) {
    this.root = join(home, 'cases', caseName);
    mkdirSync(join(this.root, 'out'), { recursive: true, mode: 0o700 });
    mkdirSync(join(this.root, 'data'), { recursive: true, mode: 0o700 });
    chmodSync(this.root, 0o700);
    const meta = join(this.root, 'case.yaml');
    if (!existsSync(meta)) {
      writeFileSync(meta, `title: ${caseName}\ndescription: values seen by the SIEM privacy gateway\ncreated: '${new Date().toISOString().slice(0, 10)}'\npolicy: {}\n`, { mode: 0o600 });
    }
    const file = join(this.root, 'vault.sqlite');
    this.db = new DatabaseSync(file, { timeout: 10000 });
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA secure_delete=ON;
      CREATE TABLE IF NOT EXISTS entities (norm TEXT PRIMARY KEY, handle TEXT NOT NULL, type TEXT NOT NULL,
        value TEXT NOT NULL, origin TEXT NOT NULL, alias INTEGER NOT NULL DEFAULT 0);
      CREATE INDEX IF NOT EXISTS entities_handle ON entities(handle);
      CREATE TABLE IF NOT EXISTS docs (id INTEGER PRIMARY KEY, source_id TEXT NOT NULL, rel TEXT NOT NULL,
        kind TEXT NOT NULL, note TEXT NOT NULL DEFAULT '');
      CREATE TABLE IF NOT EXISTS chunks (id INTEGER PRIMARY KEY, doc_id INTEGER NOT NULL REFERENCES docs(id),
        ord INTEGER NOT NULL, raw TEXT NOT NULL, pseudo TEXT, emb BLOB, inj TEXT);
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS siem_exact (digest TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE,
        identity TEXT NOT NULL, seen INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS siem_identity ON siem_exact(identity);`);
    chmodSync(file, 0o600);
    this.db.prepare('INSERT OR IGNORE INTO meta VALUES (?,?)').run('siem_key', randomBytes(32).toString('hex'));
    this.key = Buffer.from(this.db.prepare('SELECT value FROM meta WHERE key=?').get('siem_key').value, 'hex');
    this.q = {
      exact: this.db.prepare('SELECT handle FROM siem_exact WHERE digest=?'),
      siblings: this.db.prepare('SELECT handle FROM siem_exact WHERE identity=?'),
      taken: this.db.prepare('SELECT 1 FROM siem_exact WHERE handle LIKE ?'),
      add: this.db.prepare('INSERT INTO siem_exact VALUES (?,?,?,?)'),
      entity: this.db.prepare('INSERT OR REPLACE INTO entities VALUES (?,?,?,?,?,0)'),
      touch: this.db.prepare('UPDATE siem_exact SET seen=? WHERE handle=?'),
      value: this.db.prepare('SELECT value FROM entities WHERE handle=?'),
      known: this.db.prepare('SELECT 1 FROM siem_exact WHERE handle=?'),
      version: this.db.prepare('PRAGMA data_version'),
    };
    this.load();
  }

  digest(s) { return createHmac('sha256', this.key).update(s).digest('hex'); }

  load() {
    this.byExact = new Map();
    this.soft = new Set();       // found by the model only: reversible, but not swept elsewhere
    this.index = new Map();      // first word -> [{ low, handle }], longest first
    for (const e of this.db.prepare('SELECT handle, type, value, origin FROM entities').all()) this.remember(e.type, e.value, e.handle, e.origin === 'llm');
    this.version = this.q.version.get().data_version;
  }

  /** Another client's gateway may have written to the same case. */
  refresh() { if (this.q.version.get().data_version !== this.version) this.load(); }

  remember(type, value, handle, soft = false) {
    this.byExact.set(`${type}|${value}`, handle);
    if (soft) { this.soft.add(`${type}|${value}`); return; }
    if (!sweepable(type, value)) return;
    const low = value.toLowerCase();
    const first = low.match(WORD)?.[0];
    if (!first) return;
    const start = low.indexOf(first);
    const list = this.index.get(first) ?? [];
    list.push({ low, value, handle, start });
    list.sort((a, b) => b.low.length - a.low.length);
    this.index.set(first, list);
  }

  /** Handle of a value; the same exact value always gets the same handle. */
  handle(type, value, { soft = false } = {}) {
    const k = `${type}|${value}`;
    const cached = this.byExact.get(k);
    if (cached && !(this.soft.has(k) && !soft)) { this.touched?.add(cached); return cached; }
    const digest = this.digest(`x|${type}|${value}`);
    const identity = this.digest(`i|${type}|${value.toLowerCase()}`);
    this.db.exec('BEGIN IMMEDIATE');
    let handle;
    try {
      handle = this.q.exact.get(digest)?.handle;
      if (!handle) {
        const used = new Set(this.q.siblings.all(identity).map(r => r.handle));
        const prefix = used.size ? [...used][0].slice(-8, -3) : this.freshPrefix(identity);
        const c = [...B32].find(x => !used.has(`[[DV:${type}:${prefix}${x}]]`));
        handle = c ? `[[DV:${type}:${prefix}${c}]]` : `[[DV:${type}:${this.freshPrefix(digest)}a]]`;
        this.q.add.run(digest, handle, identity, now());
      }
      if (!ONE_WAY.has(type)) this.q.entity.run(`${type}|${value}`, handle, type, value, soft ? 'llm' : 'siem');
      this.db.exec('COMMIT');
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
    if (ONE_WAY.has(type)) this.byExact.set(`${type}|${value}`, handle);
    else { this.soft.delete(k); this.remember(type, value, handle, soft); }
    return handle;
  }

  freshPrefix(seed) {
    for (let n = 0; ; n++) {
      const d = createHmac('sha256', this.key).update(`${seed}|${n}`).digest();
      const p = [...d.subarray(0, 5)].map(b => B32[b & 31]).join('');
      if (!this.q.taken.get(`[[DV:%:${p}_]]`)) return p;
    }
  }

  /** { value } | { oneWay: true } | null */
  resolve(handle) {
    const row = this.q.value.get(handle);
    if (row) { this.q.touch.run(now(), handle); return { value: row.value }; }
    return this.q.known.get(handle) ? { oneWay: true } : null;
  }

  /** Replace every known value in text, at word boundaries, longest first. */
  sweep(text) {
    if (!this.index.size) return text;
    const low = text.toLowerCase();
    if (low.length !== text.length) return this.sweepParts(text);   // case folding changed offsets
    const skip = handleRanges(text);
    let out = '', pos = 0, si = 0;
    for (const m of low.matchAll(WORD)) {
      if (m.index < pos) continue;
      while (si < skip.length && skip[si][1] <= m.index) si++;
      if (si < skip.length && m.index >= skip[si][0]) continue;
      const cands = this.index.get(m[0]);
      if (!cands) continue;
      let best = null;
      for (const c of cands) {
        const at = m.index - c.start;
        if (at < pos || (best && c.low.length < best.low.length)) continue;
        if (!low.startsWith(c.low, at)) continue;
        const end = at + c.low.length;
        if (end < low.length && alnum.test(low[end]) && alnum.test(low[end - 1])) continue;
        if (text.slice(at, end) === c.value) { best = { ...c, at, end, exact: true }; break; }
        best ??= { ...c, at, end };
      }
      if (!best) continue;
      const seen = text.slice(best.at, best.end);
      const h = best.exact ? best.handle : this.handle(best.handle.split(':')[1], seen);
      out += text.slice(pos, best.at) + h;
      pos = best.end;
    }
    return out + text.slice(pos);
  }

  sweepParts(text) {
    return text.split(/(\s+)/).map(p => (p.toLowerCase().length === p.length ? this.sweep(p) : p)).join('');
  }

  counts() {
    return Object.fromEntries(this.db.prepare(
      "SELECT substr(handle,6,instr(substr(handle,6),':')-1) t, count(*) n FROM siem_exact GROUP BY t ORDER BY t").all().map(r => [r.t, r.n]));
  }

  /** Forget values not seen for `days`. Their handles stop resolving. */
  purge(days) {
    const cut = now() - days * 86400;
    this.db.exec('BEGIN IMMEDIATE');
    this.db.prepare('DELETE FROM entities WHERE handle IN (SELECT handle FROM siem_exact WHERE seen<=?)').run(cut);
    const n = Number(this.db.prepare('DELETE FROM siem_exact WHERE seen<=?').run(cut).changes);
    this.db.exec('COMMIT');
    this.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    this.load();
    return n;
  }

  /** Record which handles a response used, so retention counts from the last sighting. */
  track(fn) {
    this.touched = new Set();
    try { return fn(); } finally {
      const t = now();
      this.db.exec('BEGIN IMMEDIATE');
      for (const h of this.touched) this.q.touch.run(t, h);
      this.db.exec('COMMIT');
      this.touched = null;
    }
  }

  close() { this.db.close(); }
}

const now = () => Math.floor(Date.now() / 1000);

export const isCommon = v => COMMON.has(v.toLowerCase());

function sweepable(type, value) {
  if (type === 'CUR' || value.length < 3 || isCommon(value)) return false;
  return !/^\d{1,5}$/.test(value);
}

export function handleRanges(text) {
  return [...text.matchAll(HANDLE)].map(m => [m.index, m.index + m[0].length]);
}
