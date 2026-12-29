#!/usr/bin/env node
/**
 * Builds lib/vocab.txt: words that are harmless in paths and command lines, taken from this
 * repository's public detections, queries, parsers and skill references. A word must occur in
 * several files; first names, word-like surnames and sample company names are left out.
 * Run on macOS (it reads /usr/share/dict/propernames) and review the diff.
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, dirname, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { words, NAME_WORDS } from '../lib/vocab.js';

const here = dirname(fileURLToPath(import.meta.url)), repo = join(here, '..', '..', '..');
const names = new Set(readFileSync('/usr/share/dict/propernames', 'utf8').toLowerCase().split('\n'));
const seen = new Map();
const EXT = new Set(['.md', '.json', '.conf', '.yaml', '.yml', '.py', '.js', '.txt', '.s1ql', '.ps1', '.sh']);
const walk = d => {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (/node_modules|\/dist$|fixtures|\/evals$|\/samples$|\/tests$/.test(p)) continue;
    if (statSync(p).isDirectory()) { walk(p); continue; }
    if (!EXT.has(extname(f)) || statSync(p).size > 3e6) continue;
    const text = readFileSync(p, 'utf8').split('\n').filter(l => !/author|contribut|maintain|created.?by|@/i.test(l)).join('\n');
    for (const w of new Set(words(text))) seen.set(w, (seen.get(w) ?? 0) + 1);
  }
};
for (const d of ['detections', 'queries', 'parsers', 'plugins/s1-secops-skills/skills', 'mcp/s1-secops-mcp']) walk(join(repo, d));
const min = Number(process.argv[2] ?? 3);
const extra = readFileSync(join(here, 'vocab-extra.txt'), 'utf8').split(/\s+/).filter(Boolean);
const out = [...seen].filter(([w, n]) => n >= min && w.length >= 3 && w.length <= 24 && !names.has(w) && !NAME_WORDS.has(w)).map(([w]) => w);
const list = [...new Set([...out, ...extra])].sort();
writeFileSync(join(here, '..', 'lib', 'vocab.txt'), list.join('\n') + '\n');
console.log(`${list.length} words`);
