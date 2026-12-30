import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const INDEX = fileURLToPath(new URL('../index.js', import.meta.url));
// A server that answers every call with one fixed row; the name in the note is not known yet in call 1.
const SERVER = `require('readline').createInterface({input:process.stdin}).on('line',l=>{const m=JSON.parse(l);if(m.id===undefined)return;
const row=m.params.arguments.n===1?{note:'copied by qwhitlock today'}:{'src.process.user':'qwhitlock',note:'copied by qwhitlock today'};
console.log(JSON.stringify({jsonrpc:'2.0',id:m.id,result:{content:[{type:'text',text:JSON.stringify([row])}]}}))})`;

async function run(t, settings, calls) {
  const home = mkdtempSync(join(tmpdir(), 'gw-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  mkdirSync(home, { recursive: true });
  writeFileSync(join(home, 'siem-gateway.json'), JSON.stringify({ llm: { mode: 'off' }, ...settings }));
  const env = { ...process.env, DATAVAULT_HOME: home, S1_PRIVACY_CONFIG: '' };
  const c = spawn(process.execPath, [INDEX, 'run', '--', process.execPath, '-e', SERVER], { env, stdio: ['pipe', 'pipe', 'ignore'] });
  let out = '', want = 0;
  const lines = n => new Promise(r => { const f = () => out.split('\n').length > n && r(); c.stdout.on('data', f); f(); });
  c.stdout.on('data', d => { out += d; });
  for (const n of calls) { c.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method: 'tools/call', params: { name: 'powerquery_run', arguments: { n } } }) + '\n'); await lines(++want); }
  c.stdin.end();
  await new Promise(r => c.on('close', r));
  const cli = (...a) => { try { return { code: 0, text: execFileSync(process.execPath, [INDEX, ...a], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }) }; } catch (e) { return { code: e.status, text: e.stdout }; } };
  return { out, cli, logs: join(home, 'cases/siem/log') };
}

test('logSent keeps exactly what the client got, privately, and is off by default', async t => {
  const on = await run(t, { logSent: true }, [2]);
  const [f] = readdirSync(on.logs), path = join(on.logs, f);
  const entries = readFileSync(path, 'utf8').trim().split('\n').map(l => JSON.parse(l));
  assert.equal(entries.filter(e => e.to === 'claude').map(e => e.line + '\n').join(''), on.out);
  assert.deepEqual(entries.map(e => e.to), ['gateway', 'claude']);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.ok(!readFileSync(path, 'utf8').includes('qwhitlock'));
  const shown = on.cli('log');
  assert.match(shown.text, /SENT TO CLAUDE {2}powerquery_run/); assert.match(shown.text, /copied by \[\[DV:ACC:/);
  assert.equal(on.cli('log', '--check').code, 0);
  assert.match(on.cli('purge', '--days', '0').text, /deleted 1 log/); assert.equal(readdirSync(on.logs).length, 0);
  const off = await run(t, {}, [2]);
  assert.throws(() => readdirSync(off.logs), /ENOENT/);
});

test('log --check reports a value that was sent before the gateway learned it, without printing it', async t => {
  const { out, cli } = await run(t, { logSent: true }, [1, 2]);
  assert.ok(out.split('\n')[0].includes('qwhitlock'), 'sent in clear at first: rules only, not known yet');
  const r = cli('log', '--check');
  assert.equal(r.code, 1);
  assert.match(r.text, /\[\[DV:ACC:\w{6}\]\] sent in clear 1 time\(s\), in: powerquery_run/); assert.ok(!r.text.includes('qwhitlock'));
  assert.match(r.text, /1 log\(s\)/);
});

test('several sessions: log opens the last one that called a tool, --check covers all', async t => {
  const { cli, logs } = await run(t, { logSent: true }, [1, 2]);
  const [busy] = readdirSync(logs), idle = 'sent-2999-01-01T00-00-00-000Z-1.jsonl';
  writeFileSync(join(logs, idle), JSON.stringify({ time: 'x', to: 'claude', line: '{"jsonrpc":"2.0","id":1,"result":{"resources":[]}}' }) + '\n');
  assert.match(cli('log').text, /SENT TO CLAUDE {2}powerquery_run/);
  const list = cli('log', '--list').text.trim().split('\n');
  assert.equal(list.length, 2); assert.ok(list[0].includes(idle) && /\b0 tool/.test(list[0])); assert.ok(list[1].includes(busy) && /\b2 tool/.test(list[1]));
  const all = cli('log', '--check');
  assert.equal(all.code, 1); assert.match(all.text, /2 log\(s\)/); assert.ok(all.text.includes(busy) && !all.text.includes(idle));
  assert.equal(cli('log', '--check', join(logs, idle)).code, 0);
});
