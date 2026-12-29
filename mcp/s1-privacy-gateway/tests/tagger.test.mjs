import test from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';
import { DEFAULTS, loadConfig } from '../lib/config.js';
import { Reviewer } from '../lib/llm.js';
import { Tagger, judge } from '../lib/tagger.js';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** A stand-in for tagger.py: `reply` is the body of (req, say) => {...}. */
const fake = (t, reply, llm = {}) => {
  const code = `const say=m=>process.stdout.write(JSON.stringify(m)+'\\n');say({ready:true});let n=0;require('readline').createInterface({input:process.stdin}).on('line',l=>{const req=JSON.parse(l);n++;${reply}})`;
  const tagger = new Tagger({ ...DEFAULTS.llm, ...llm }, [process.execPath, '-e', code]);
  t.after(() => tagger.stop());
  return tagger;
};
const FIND = v => `say({id:req.id,found:req.texts.map(x=>${JSON.stringify(v)}.filter(e=>x.includes(e.v)))})`;

test('judge: keeps names, drops evidence, never makes a doubtful value irreversible', () => {
  const j = (t, v, p = 0.6) => judge({ t, v, p })?.t ?? null;
  assert.equal(j('PER', 'Marek Zielinski'), 'PER');
  assert.equal(j('PER', 'Report Center', 0.95), 'PER'); assert.equal(j('PER', 'Report Center', 0.5), null);
  for (const v of ['Emotet', 'PsExec', 'Windows Defender', 'administrator', 'Cobalt Strike', 'Rhysida', 'LaZagne', 'CVE-2024-3400', 'KB5034441', 'T1059.001'])
    for (const t of ['PER', 'ORG', 'SECRET', 'ID']) assert.ok(v === 'administrator' || j(t, v, 0.99) === null, `${t} ${v}`);
  assert.equal(j('PER', 'Akira Tanaka'), 'PER');
  assert.equal(j('SECRET', 'Zielinski'), 'UNK'); assert.equal(j('SECRET', 'maple-tiger-92'), 'SECRET');
  assert.equal(j('ACC', 'Marek Zielinski'), 'PER'); assert.equal(j('PER', 'zielinski'), 'UNK');
  assert.equal(j('PER', '\u738b\u4f1f'), 'PER'); assert.equal(j('ID', 'C:\\x\\Zielinski'), null);
});

test('the tagger masks free text through the whole gateway; options stay readable', async t => {
  const { cfg, vault } = setup(t);
  const tagger = fake(t, FIND([{ t: 'PER', v: 'Marek Zielinski', p: 0.9 }, { t: 'SECRET', v: 'all-namespaces', p: 0.9 }, { t: 'SECRET', v: 'port 4444', p: 0.9 }, { t: 'ID', v: '4625', p: 0.9 }, { t: 'ID', v: '24.1.4.257', p: 0.9 }]));
  const { Sanitizer } = await import('../lib/sanitize.js');
  cfg.llm.mode = 'required';
  const s = new Sanitizer(vault, cfg, new Reviewer(cfg.llm, tagger));
  const r = await s.texts([JSON.stringify([{ note: 'Spoke to Marek Zielinski today' }, { note: 'ran kubectl with --all-namespaces twice' }, { note: 'Listening on port 4444, event ID 4625, agent version 24.1.4.257' }])]);
  assert.ok(!r.texts[0].includes('Zielinski')); assert.match(r.texts[0], /\[\[DV:PER:/);
  assert.match(r.texts[0], /--all-namespaces/); assert.match(r.texts[0], /port 4444, event ID 4625, agent version 24\.1\.4\.257/); assert.equal(r.note, null);
});

test('a tagger that crashes, stalls, errs or answers short withholds the text, then recovers', async t => {
  const text = 'Spoke to Marek Zielinski today';
  for (const [reply, why, llm] of [
    ['process.exit(3)', /stopped/], ['', /timed out/, { timeoutMs: 700 }],
    ["say({id:req.id,error:'RuntimeError'})", /failed \(RuntimeError\)/], ['say({id:req.id,found:[]})', /incomplete/], ["process.stdout.write('noise\\n')", /stopped/],
  ]) {
    const r = await new Reviewer(DEFAULTS.llm, fake(t, reply, llm)).review([text]);
    assert.ok(r.failed.has(text), reply); assert.match(r.error, why);
  }
  const flaky = fake(t, `if(process.env.HOME&&req.texts[0].includes('die'))process.exit(1);${FIND([{ t: 'PER', v: 'Marek Zielinski', p: 0.9 }])}`);
  const rv = new Reviewer(DEFAULTS.llm, flaky);
  assert.equal((await rv.review(['please die now'])).failed.size, 1);
  assert.equal((await rv.review([text])).found.get(text)[0].v, 'Marek Zielinski');
});

test('the tagger gets no credentials and stops when idle', async t => {
  process.env.S1_TEST_TOKEN = 'x'; t.after(() => delete process.env.S1_TEST_TOKEN);
  const tagger = fake(t, "say({id:req.id,found:req.texts.map(()=>[{t:'PER',v:process.env.S1_TEST_TOKEN?'Leaked Token':'Clean Env',p:0.9}])})", { idleMs: 50 });
  assert.equal((await tagger.run(['x']))[0][0].v, 'Clean Env');
  await new Promise(r => setTimeout(r, 600));
  assert.equal(tagger.child, null);
});

test('not installed: says what to run. Settings: engine is checked', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'gw-')), old = process.env.DATAVAULT_HOME;
  process.env.DATAVAULT_HOME = dir; t.after(() => { if (old === undefined) delete process.env.DATAVAULT_HOME; else process.env.DATAVAULT_HOME = old; });
  assert.match((await new Reviewer(DEFAULTS.llm, new Tagger(DEFAULTS.llm)).review(['Spoke to Marek'])).error, /index\.js setup/);
  const f = join(dir, 'c.json'), cfg = o => { writeFileSync(f, JSON.stringify({ llm: o })); return loadConfig(f).llm; };
  assert.equal(cfg({}).engine, 'gliner'); assert.equal(cfg({ engine: 'openai' }).model, 'google/gemma-3-4b');
  assert.throws(() => cfg({ model: 'x' }), /engine/); assert.throws(() => cfg({ engine: 'cloud' }), /engine/);
});
