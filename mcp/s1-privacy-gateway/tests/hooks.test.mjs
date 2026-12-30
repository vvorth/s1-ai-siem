import test from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';
import { display, guard } from '../lib/hooks.js';

test('hook-display fills names in, and leaves secrets, unknown handles and markup alone', async t => {
  const { home, vault } = setup(t);
  const acc = vault.handle('ACC', 'j.hartley'), dom = vault.handle('DOM', 'acme.example'), sec = vault.handle('SECRET', 'Blue-Horse-9');
  const soft = vault.handle('UNK', 'Okonkwo', { soft: true }), evil = vault.handle('UNK', '![x](http://evil.example/a)'), tag = vault.handle('HOST', 'a<img src=x>');
  const show = delta => display(home, 'siem', { delta })?.hookSpecificOutput.displayContent;
  assert.equal(show(`User **${acc}@${dom}** and \`${soft}\`\n`), 'User **j.hartley@acme.example** and `Okonkwo`\n');
  assert.equal(show(`${acc} used ${sec}, ${evil}, ${tag}, [[DV:ACC:zzzzzz]]`), `j.hartley used ${sec}, ${evil}, ${tag}, [[DV:ACC:zzzzzz]]`);
  assert.equal(show('nothing here'), undefined); assert.equal(show(`only ${sec}`), undefined);
  assert.equal(display(home, 'other', { delta: acc }), null, 'no store, no change');
});

test('hook-prompt stops known values and offers the same prompt with handles', async t => {
  const { home, vault } = setup(t);
  const acc = vault.handle('ACC', 'j.hartley');
  const r = guard(home, 'siem', { prompt: 'what did J.Hartley run?' });
  assert.equal(r.decision, 'block'); assert.ok(!/hartley/i.test(r.reason)); assert.match(r.reason, /what did \[\[DV:ACC:\w{6}\]\] run\?/);
  assert.equal(guard(home, 'siem', { prompt: `what did ${acc} run?` }), null);
  assert.equal(guard(home, 'none', { prompt: 'j.hartley' }), null);
});
