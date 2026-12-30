import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkClaudeSettings, createTriage } from '../lib/triage.js';

test('triage writes valid settings without a shell, hooks that run, and never overwrites', t => {
  const dir = mkdtempSync(join(tmpdir(), "gw o'x-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { file } = createTriage(dir, new URL('../index.js', import.meta.url).pathname);
  const s = JSON.parse(readFileSync(file, 'utf8'));
  assert.ok(s.permissions.deny.includes('Bash')); assert.ok(s.permissions.deny.some(r => /^Read\(\/\/.*DataVault|^Read\(\/\//.test(r)));
  for (const ev of ['MessageDisplay', 'UserPromptSubmit']) {
    const out = execFileSync('/bin/sh', ['-c', s.hooks[ev][0].hooks[0].command], { input: '{"prompt":"x","delta":"x"}', env: { ...process.env, DATAVAULT_HOME: dir } });
    assert.equal(out.toString(), '');
  }
  assert.throws(() => createTriage(dir, 'x'), /nothing was changed/);
});

test('invalid Claude Code settings are reported', t => {
  const dir = mkdtempSync(join(tmpdir(), 'gw-')); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const f = join(dir, 's.json'), check = s => { writeFileSync(f, s); return checkClaudeSettings(f); };
  assert.equal(check('{"a":[1]}'), 'ok'); assert.match(check('{"a":[1,]}'), /INVALID/); assert.match(check('{\n// x\n}'), /INVALID/);
  assert.equal(checkClaudeSettings(join(dir, 'none')), 'no user settings file');
});
