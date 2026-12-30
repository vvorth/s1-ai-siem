#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { loadConfig, vaultHome } from './lib/config.js';
import { Vault } from './lib/vault.js';
import { Sanitizer } from './lib/sanitize.js';
import { Reviewer } from './lib/llm.js';
import { MODEL, Tagger, setup } from './lib/tagger.js';
import { reveal } from './lib/rehydrate.js';
import { display, guard } from './lib/hooks.js';
import { checkLog, purgeLogs, readLog } from './lib/sentlog.js';
import { runStdio } from './lib/relay.js';

const HELP = `s1-privacy-gateway: masks MCP results before a cloud model sees them

  s1-privacy-gateway run -- <command> [args...]   Relay to an MCP server (what the MCP client launches)
  s1-privacy-gateway setup [--from DIR]           Install the local model (about 1.5 GB to download)
  s1-privacy-gateway mask   < file                Show what the cloud model would see (JSON or text)
  s1-privacy-gateway reveal < file                Replace handles with real values, for you
  s1-privacy-gateway log [FILE] [--check]         With "logSent": true: show what was sent, or look for known values in it
  s1-privacy-gateway hook-display | hook-prompt   Claude Code hooks: show names on screen, stop names in prompts
  s1-privacy-gateway doctor                       Check the settings, the store and the local model
  s1-privacy-gateway purge --days N               Forget values not seen for N days

Settings: ${vaultHome()}/siem-gateway.json (see README.md)
`;

const [cmd, ...rest] = process.argv.slice(2);
process.umask(0o077);

async function main() {
  if (!['run', 'setup', 'mask', 'reveal', 'log', 'hook-display', 'hook-prompt', 'doctor', 'purge'].includes(cmd)) { process.stdout.write(HELP); process.exitCode = cmd && !/^(-h|--help|help)$/.test(cmd) ? 2 : 0; return; }
  const cfg = loadConfig();
  if (cmd === 'setup') return setup({ from: rest.includes('--from') ? rest[rest.indexOf('--from') + 1] : undefined });
  if (cmd.startsWith('hook-')) {
    const answer = (cmd === 'hook-display' ? display : guard)(vaultHome(), cfg.case, JSON.parse(readFileSync(0, 'utf8')));
    if (answer) process.stdout.write(JSON.stringify(answer));
    return;
  }
  const vault = new Vault(vaultHome(), cfg.case);
  const sanitizer = new Sanitizer(vault, cfg, cfg.llm.mode === 'off' ? null : new Reviewer(cfg.llm, cfg.llm.engine === 'gliner' ? new Tagger(cfg.llm) : undefined));
  if (cmd === 'run') {
    const command = rest[0] === '--' ? rest.slice(1) : rest;
    if (!command.length) throw new Error('run needs a command: run -- node /path/to/s1-secops-mcp/index.js');
    return runStdio({ vault, cfg, sanitizer, command });
  }
  if (cmd === 'mask') {
    const r = await sanitizer.texts([readFileSync(0, 'utf8')]);
    process.stdout.write(r.texts[0] + '\n');
    if (r.note) process.stderr.write(r.note + '\n');
  } else if (cmd === 'reveal') {
    process.stdout.write(reveal(vault, readFileSync(0, 'utf8')).text);
  } else if (cmd === 'log') {
    const { path, entries } = readLog(vault, rest.find(a => !a.startsWith('--')));
    process.stderr.write(`${path}\n`);
    if (rest.includes('--check')) {
      const hits = checkLog(vault, entries);
      for (const [h, x] of hits) console.log(`${h} sent in clear ${x.count} time(s), in: ${[...x.titles].join(', ')}`);
      const n = entries.filter(e => e.to === 'claude').length;
      console.log(hits.size ? `${hits.size} known value(s) went out unmasked. To see them, add: | node index.js reveal` : `${n} message(s) checked: no value the gateway knows was sent in clear. It cannot find what it does not know, so read the log too.`);
      if (hits.size) process.exitCode = 1;
    } else for (const e of entries) console.log(`\n===== ${e.time}  ${e.to === 'claude' ? 'SENT TO CLAUDE' : 'FROM CLAUDE'}  ${e.title}\n${e.text}`);
  } else if (cmd === 'purge') {
    const days = Number(rest[rest.indexOf('--days') + 1]);
    if (!rest.includes('--days') || !Number.isInteger(days) || days < 0) throw new Error('purge needs --days N');
    console.log(`Forgot ${vault.purge(days)} value(s), deleted ${purgeLogs(vault, days)} log(s).`);
  } else {
    console.log(`Store:        ${vault.root}`);
    console.log(`Handles:      ${JSON.stringify(vault.counts())}`);
    if (cfg.logSent) console.log('Logging:      ON, everything sent to the client is also written to disk');
    console.log(`Your domains: ${cfg.internalDomains.length ? cfg.internalDomains.length + ' configured' : 'none configured; learned from results as they pass through'}`);
    if (cfg.llm.mode === 'off') console.log('Local model:  off');
    else {
      const probe = 'Call Maria Gonzalez about the invoice';
      const t = Date.now();
      const r = await sanitizer.reviewer.review([probe]);
      const ok = !r.error && r.found.get(probe)?.some(e => e.v.includes('Gonzalez'));
      console.log(`Local model:  ${cfg.llm.engine === 'gliner' ? MODEL : cfg.llm.model}: ${r.error ?? (ok ? `ok, ${Date.now() - t} ms` : 'answers, but missed a plain name: choose another model')}`);
      if (!ok) process.exitCode = 1;
    }
  }
  vault.close();
}

main().catch(e => { process.stderr.write(`s1-privacy-gateway: ${e.message}\n`); process.exit(cmd === 'hook-prompt' ? 2 : 1); });   // 2 blocks the prompt
