import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { setup } from './helpers.mjs';
import { Relay } from '../lib/relay.js';
import { Vault } from '../lib/vault.js';
import { assertLocal, DEFAULTS } from '../lib/config.js';
import { Reviewer, httpTransport } from '../lib/llm.js';
import { createServer } from 'node:http';

function wire(t, over) {
  const s = setup(t, over);
  const client = [], server = [];
  const relay = new Relay({ ...s, log() {}, toClient: m => client.push(JSON.parse(JSON.stringify(m))), toServer: m => server.push(JSON.parse(JSON.stringify(m))) });
  let id = 0;
  const call = async (name, args, reply) => {
    const n = ++id; client.length = 0; server.length = 0;
    await relay.fromClient(JSON.stringify({ jsonrpc: '2.0', id: n, method: 'tools/call', params: { name, arguments: args } }));
    if (server.length && reply !== undefined) await relay.fromServer(JSON.stringify({ jsonrpc: '2.0', id: n, ...reply }));
    return { sent: server[0]?.params.arguments, got: client[0] };
  };
  return { ...s, relay, client, server, call };
}
const text = v => ({ result: { content: [{ type: 'text', text: typeof v === 'string' ? v : JSON.stringify(v) }] } });

test('a handle from one answer works as the anchor of the next query', async t => {
  const { call } = wire(t);
  const first = await call('powerquery_run', { query: '| limit 1' }, text({ rows: [{ 'src.process.user': 'ACME\\jhart', 'endpoint.name': 'WS9.acme.example', 'src.ip.address': '10.1.1.9' }] }));
  const row = JSON.parse(first.got.result.content[0].text).rows[0];
  const user = row['src.process.user'].split('\\')[1];
  const q = `src.process.user contains '${user}' and endpoint.name = '${row['endpoint.name']}' and src.ip.address = '${row['src.ip.address']}'`;
  const second = await call('powerquery_run', { query: q }, text({ effectiveQuery: "src.process.user contains 'jhart' and endpoint.name = 'WS9.acme.example'", rows: [] }));
  assert.equal(second.sent.query, "src.process.user contains 'jhart' and endpoint.name = 'WS9.acme.example' and src.ip.address = '10.1.1.9'");
  assert.ok(!/jhart|WS9|acme/i.test(second.got.result.content[0].text));
});

test('a hostile value cannot break out of the query string', async t => {
  const { call } = wire(t);
  const evil = "x' | savelookup 'a";
  const r = await call('powerquery_run', { query: 'x' }, text({ rows: [{ 'endpoint.name': evil }] }));
  const h = JSON.parse(r.got.result.content[0].text).rows[0]['endpoint.name'];
  const s = await call('powerquery_run', { query: `endpoint.name='${h}'` });
  assert.equal(s.sent.query, "endpoint.name='x\\' | savelookup \\'a'");
});

test('refusals: secrets, unknown or damaged handles, third parties, output files', async t => {
  const { call, vault } = wire(t);
  const sec = vault.handle('SECRET', 'hunter2x'), host = vault.handle('HOST', 'WS9'), ip = vault.handle('PUBIP', '203.0.113.9');  // trufflehog:ignore
  for (const [tool, args, rx] of [
    ['powerquery_run', { query: `x='${sec}'` }, /secret/], ['powerquery_run', { query: "x='[[DV:ACC:zzzzzz]]'" }, /not a known/],
    ['powerquery_run', { query: "x='[[DV:ACC:zz'" }, /damaged/], ['ti_vt_lookup', { indicator: host }, /third party/],
    ['powerquery_run', { query: 'x', outputFile: '/tmp/a.csv' }, /turned off/],
  ]) {
    const r = await call(tool, args);
    assert.equal(r.sent, undefined, 'nothing reaches the server'); assert.equal(r.got.result.isError, true); assert.match(r.got.result.content[0].text, rx);
  }
  assert.equal((await call('ti_vt_lookup', { indicator: ip })).sent.indicator, '203.0.113.9');
});

test('every other channel is masked or closed', async t => {
  const { call, relay, client, server } = wire(t);
  await call('powerquery_run', {}, text({ rows: [{ 'src.process.user': 'jhart' }] }));
  const err = await call('powerquery_run', {}, { error: { code: -1, message: 'no data for jhart', data: { u: 'jhart' } } });
  assert.ok(!JSON.stringify(err.got).includes('jhart'));
  const bin = await call('skill_script_run', {}, { result: { content: [{ type: 'image', data: 'amhhcnQ=' }, { type: 'resource', resource: { uri: 'file:///jhart', blob: 'aa' } }], structuredContent: { user: 'jhart' }, _meta: { u: 'jhart' } } });
  assert.ok(!/jhart|amhhcnQ/.test(JSON.stringify(bin.got)));
  client.length = 0; server.length = 0;
  await relay.fromServer(JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'sampling/createMessage', params: { x: 'jhart' } }));
  assert.equal(client.length, 0); assert.ok(server[0].error);
  await relay.fromServer(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/message', params: { data: 'jhart' } }));
  await relay.fromServer(JSON.stringify({ jsonrpc: '2.0', id: 999, result: 'jhart' }));
  await relay.fromServer('jhart');
  assert.equal(client.length, 0);
  await relay.fromServer(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/progress', params: { progressToken: 1, progress: 1, message: 'at jhart', extra: 'jhart' } }));
  assert.ok(!JSON.stringify(client).includes('jhart'));
});

test('large ids pass through exactly', async t => {
  const { call } = wire(t);
  const r = await call('s1_api_get', {}, text('{"dashId":25738899845066752}'));
  assert.equal(r.got.result.content[0].text, '{"dashId":25738899845066752}');
});

test('privacy_reveal writes a private file and returns no values', async t => {
  const { call, vault } = wire(t);
  const r = await call('privacy_reveal', { text: `User ${vault.handle('PER', 'Dana Whitfield')}` });
  const out = JSON.parse(r.got.result.content[0].text);
  assert.ok(!JSON.stringify(r.got).includes('Whitfield'));
  assert.equal(readFileSync(out.file, 'utf8'), 'User Dana Whitfield');
  assert.equal(statSync(out.file).mode & 0o077, 0);
});

test('handles persist, are shared between processes, and can be purged', t => {
  const { home, vault } = setup(t);
  const h = vault.handle('ACC', 'jhart');
  const other = new Vault(home, 'siem');
  assert.equal(other.handle('ACC', 'jhart'), h);
  const h2 = other.handle('ACC', 'newbie');
  vault.refresh();
  assert.equal(vault.sweep('hello newbie'), `hello ${h2}`);
  other.close();
  assert.equal(statSync(`${home}/cases/siem/vault.sqlite`).mode & 0o077, 0);
  vault.purge(0);
  assert.equal(vault.resolve(h), null);
});

test('the reviewer must be local', () => {
  for (const baseUrl of ['http://192.168.1.5:1234/v1', 'https://api.example.com/v1', 'http://127.0.0.1.evil.com/v1']) assert.throws(() => assertLocal({ baseUrl, model: 'm' }));
  assert.throws(() => assertLocal({ baseUrl: 'http://127.0.0.1:1/v1', model: 'gpt-oss:120b-cloud' }));
  assertLocal({ baseUrl: 'http://localhost:1234/v1', model: 'google/gemma-3-4b' });
});

test('HTTP client: sends the API token, reports 401, a dead server and the deadline', async t => {
  let seen; let status = 200;
  const srv = createServer((q, r) => {
    let b = ''; q.on('data', d => b += d); q.on('end', () => { seen = { auth: q.headers.authorization, body: JSON.parse(b) }; r.statusCode = status; r.end(JSON.stringify({ choices: [{ finish_reason: 'stop', message: { content: '{"found":[{"t":"PER","v":"Maria Gonzalez"}]}' } }] })); });
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); t.after(() => srv.close());
  process.env.LM_API_TOKEN = 'test-token'; t.after(() => delete process.env.LM_API_TOKEN);  // trufflehog:ignore
  const llm = { ...DEFAULTS.llm, baseUrl: `http://127.0.0.1:${srv.address().port}/v1` };
  const text = 'call Maria Gonzalez back';
  assert.deepEqual((await new Reviewer(llm).review([text])).found.get(text), [{ t: 'PER', v: 'Maria Gonzalez' }]);
  assert.equal(seen.auth, 'Bearer test-token'); assert.equal(seen.body.response_format.type, 'json_schema');  // trufflehog:ignore
  status = 401;
  assert.match((await new Reviewer(llm).review([text])).error, /API token/);
  assert.match((await new Reviewer({ ...llm, baseUrl: 'http://127.0.0.1:1/v1' }).review([text])).error, /./);
  const late = await new Reviewer({ ...llm, deadlineMs: -1 }).review([text]);
  assert.ok(late.failed.has(text)); assert.match(late.error, /out of time/);
});
