/**
 * Test aid (logSent: true): every line written to the client, byte for byte, and every line received
 * from it. One file per run in <case>/log. What Claude got is masked, but anything the gateway missed
 * is in here in clear, and so is whatever the user typed into a tool argument: treat it like the store.
 */
import { closeSync, mkdirSync, openSync, readFileSync, readdirSync, rmSync, statSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { HANDLE } from './vault.js';

const dir = vault => join(vault.root, 'log');
const files = vault => { try { return readdirSync(dir(vault)).filter(f => /^sent-.*\.jsonl$/.test(f)).sort(); } catch { return []; } };

export function openLog(vault, warn) {
  mkdirSync(dir(vault), { recursive: true, mode: 0o700 });
  const file = join(dir(vault), `sent-${new Date().toISOString().replace(/[:.]/g, '-')}-${process.pid}.jsonl`);
  let fd = openSync(file, 'ax', 0o600);
  return {
    file,
    /** to: "claude" | "gateway"; line: the JSON text itself. */
    add(to, line) {
      if (fd === null) return;
      // Stored as a string, so the exact text survives, even when it is not valid JSON.
      try { writeSync(fd, JSON.stringify({ time: new Date().toISOString(), to, line }) + '\n'); } catch (e) { warn(`log stopped: ${e.code}`); closeSync(fd); fd = null; }
    },
  };
}

export function purgeLogs(vault, days) {
  const old = files(vault).map(f => join(dir(vault), f)).filter(f => statSync(f).mtimeMs <= Date.now() - days * 86400e3);
  for (const f of old) rmSync(f);
  return old.length;
}

/** All logs, last written first: [{ path, time, calls }]. Every client session has its own. */
export function listLogs(vault) {
  const all = files(vault).map(f => {
    const path = join(dir(vault), f);
    return { path, time: statSync(path).mtime, calls: readLog(path).filter(e => e.to === 'claude' && e.call).length };
  }).sort((a, b) => b.time - a.time);
  if (!all.length) throw new Error('no log yet: set "logSent": true in siem-gateway.json, restart the MCP client and ask something');
  return all;
}

/** One log as [{ time, to, title, text, call }]. Texts are what the model reads. */
export function readLog(path) {
  const asked = new Map(), entries = [];
  for (const l of readFileSync(path, 'utf8').split('\n').filter(Boolean)) {
    let e, m;
    try { e = JSON.parse(l); } catch { continue; }                   // cut off by a crash
    try { m = JSON.parse(e.line); } catch { entries.push({ time: e.time, to: e.to, title: 'not JSON', text: e.line }); continue; }
    if (e.to === 'gateway') {
      const name = m.method === 'tools/call' ? m.params?.name : m.method;
      if (m.id !== undefined) asked.set(JSON.stringify(m.id), name);
      if (m.method === 'tools/call') entries.push({ time: e.time, to: e.to, title: name, call: true, text: JSON.stringify(m.params?.arguments ?? {}, null, 2) });
      continue;
    }
    const title = asked.get(JSON.stringify(m.id)) ?? m.method ?? 'message';
    if (title === 'tools/list') { entries.push({ time: e.time, to: e.to, title, text: `(${m.result?.tools?.length ?? 0} tool descriptions)` }); continue; }
    const r = m.result;
    const text = r?.content ? [...r.content.map(c => c.text), ...(r.structuredContent === undefined ? [] : [JSON.stringify(r.structuredContent, null, 2)])].join('\n') : JSON.stringify(r ?? m.error ?? m.params ?? {}, null, 2);
    entries.push({ time: e.time, to: e.to, title, text, call: !!r?.content });
  }
  return entries;
}

/** Values the gateway knows today that were sent in clear: Map(handle -> { count, titles }). */
export function checkLog(vault, entries) {
  const hits = new Map();
  const count = s => { const n = new Map(); for (const [h] of s.matchAll(HANDLE)) n.set(h, (n.get(h) ?? 0) + 1); return n; };
  for (const e of entries.filter(x => x.to === 'claude')) {
    const before = count(e.text);
    for (const [h, n] of count(vault.sweep(e.text))) {
      const extra = n - (before.get(h) ?? 0);
      if (extra <= 0) continue;
      const x = hits.get(h) ?? { count: 0, titles: new Set() };
      x.count += extra; x.titles.add(e.title); hits.set(h, x);
    }
  }
  return hits;
}
