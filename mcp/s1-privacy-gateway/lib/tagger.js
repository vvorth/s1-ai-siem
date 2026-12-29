/**
 * The default reviewer: GLiNER2-PII, a 0.3B model that labels words in the text it is given and
 * writes none of its own. It runs as a child process on a pipe: no port, no token, and on macOS the
 * sandbox denies it the network and every file write outside its own temp folder. It starts on first use and stops when idle.
 */
import { spawn, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync, mkdirSync, realpathSync, renameSync, copyFileSync, rmSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { vaultHome } from './config.js';
import { inVocab, isEvidence, words } from './vocab.js';
import { NOT_NAMES, plausible } from './llm.js';
import { isCommon } from './vault.js';

export const MODEL = 'fastino/gliner2-privacy-filter-PII-multi';
const REVISION = 'bb79244e189b0b5ae62b0abe00922b5931800864';
const FILES = {
  'config.json': '164f17362bcf9d114067d3465e7374bfdd79ce6b605acb745de5a49dabb9595c',
  'encoder_config/config.json': 'f27dd63cc43a248d2566f0b6ad7a115db353676ce0561dcbca45bac766464c1a',
  'tokenizer_config.json': '233beed1f1095cccfc7907cde31a8d90a0c6aa4fdfaf6493f8e55fd162e81ae6',
  'tokenizer.json': 'f6df10ec83bea993035b2dd7c39345a3d4fcf23421c2adb6cb4ffc1e6d1bc4b5',
  'model.safetensors': '0280f6f39f6012da50b6640bad438d9b7e763a1b0102094115d1b710c4dd79b6',
};
const here = name => fileURLToPath(new URL(`../tagger/${name}`, import.meta.url));
const paths = () => { const root = join(vaultHome(), 'tagger'); return { root, python: join(root, 'venv/bin/python'), model: join(root, 'model'), tmp: join(root, 'tmp') }; };
export const installed = (p = paths()) => existsSync(p.python) && existsSync(join(p.model, 'model.safetensors'));

// Libraries insist on a temp folder at start; it is the only place they may write.
const sandbox = tmp => `(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* (literal "/dev/null") (subpath ${JSON.stringify(tmp)}))`;

export function command(p = paths()) {
  mkdirSync(p.tmp, { recursive: true, mode: 0o700 });
  const run = [p.python, '-I', '-B', here('tagger.py'), p.model];
  return process.platform === 'darwin' ? ['/usr/bin/sandbox-exec', '-p', sandbox(realpathSync(p.tmp)), ...run] : run;
}

// Vulnerabilities, updates and ATT&CK numbers look like account numbers or passwords to the model.
const PUBLIC_ID = /^(?:CVE-\d{4}-\d+|CWE-\d+|GHSA(?:-\w{4}){3}|MS\d\d-\d{3}|KB\d{6,7}|TA?\d{4}(?:\.\d{3})?|[GS]\d{4})$/i;

/**
 * What to do with one finding: null = drop, else its type. The model also points at product and
 * malware names, which are evidence; the word list knows most of them. A finding whose type looks
 * wrong is still masked, but as UNK, because SECRET could never be turned back.
 */
export function judge({ t, v, p = 1 }) {
  v = v.trim();
  if (v.length > 160 || v.includes('[[') || v.includes('DV:') || isCommon(v) || /[\\/]/.test(v) && t !== 'SECRET' && t !== 'ADDR') return null;
  if (PUBLIC_ID.test(v)) return null;
  const cjk = /[\p{sc=Han}\p{sc=Hiragana}\p{sc=Katakana}\p{sc=Hangul}]/u.test(v);
  const toks = v.match(/[\p{L}\p{N}]+/gu) ?? [];
  if (!toks.length || v.length < (cjk ? 2 : 3)) return null;
  const plain = w => { const l = w.toLowerCase(); return inVocab(l) || !/\p{N}/u.test(w) && (l.length < 3 || words(w).every(inVocab)); };
  if (!cjk && toks.every(plain)) {
    if (toks.some(w => isEvidence(w.toLowerCase()))) return null;
    // Mark Green, Grace: names made of ordinary words count when the model is sure of a person.
    if (!(t === 'PER' && p >= 0.8 && toks.every(w => /^\p{Lu}/u.test(w)) && !NOT_NAMES.test(v))) return null;
  } else if (NOT_NAMES.test(v) && toks.every(w => plain(w) || NOT_NAMES.test(w))) return null;
  if (cjk) return { t: t === 'SECRET' ? 'UNK' : t, v };
  if (t === 'ACC' && /\s/.test(v)) t = 'PER';
  return { t: plausible({ t, v }) ? t : 'UNK', v };
}

/** Is v only ever the name of an option (--all-namespaces, -Xmx512m), or a port, event ID or version? */
function isFlag(text, v) {
  if (/^(?:port |event id |version )?\d+(?:\.\d+)*$/i.test(v) && new RegExp(`\\b(?:port|event ?id|pid|version|v)[ :=#]*${v.replace(/^\D+/, '').replaceAll('.', '\\.')}(?![\\w])`, 'i').test(text)) return true;
  let at = text.indexOf(v), n = 0;
  for (; at >= 0; at = text.indexOf(v, at + 1), n++) if (!/(?:^|\s)--?[\w-]*$/.test(text.slice(0, at))) return false;
  return n > 0;
}

export class Tagger {
  groupChars = 4000;
  parallel = 1;

  constructor(llm, cmd = null) { this.llm = llm; this.cmd = cmd; this.waiting = new Map(); this.id = 0; }

  start() {
    if (this.child) return this.ready;
    if (!this.cmd && !installed()) throw new Error('the local model is not installed: the user should run "index.js setup"');
    const [bin, ...args] = this.cmd ?? command();
    // A clean environment: no SentinelOne credentials, and libraries told to stay offline.
    const env = { PATH: '/usr/bin:/bin', HOME: process.env.HOME, TMPDIR: paths().tmp, LANG: 'en_US.UTF-8', HF_HUB_OFFLINE: '1', TRANSFORMERS_OFFLINE: '1', HF_HUB_DISABLE_TELEMETRY: '1', TOKENIZERS_PARALLELISM: 'false' };
    const child = this.child = spawn(bin, args, { env, stdio: ['pipe', 'pipe', 'ignore'] });
    child.unref(); child.stdout.unref?.(); child.stdin.unref?.();
    child.stdin.on('error', () => {});
    this.ready = new Promise((ok, no) => {
      const gone = () => {
        const e = new Error('the local model stopped');
        no(e);
        if (this.child === child) { this.child = null; for (const w of this.waiting.values()) w.no(e); this.waiting.clear(); }
      };
      child.on('error', gone).on('close', gone);
      createInterface({ input: child.stdout }).on('line', l => {
        let m; try { m = JSON.parse(l); } catch { return this.stop(); }
        if ('ready' in m) return m.ready ? ok() : no(new Error(`the local model could not start (${m.error})`));
        const w = this.waiting.get(m.id);
        this.waiting.delete(m.id);
        m.error ? w?.no(new Error(`the local model failed (${m.error})`)) : w?.ok(m.found);
      });
    });
    this.ready.catch(() => {});
    return this.ready;
  }

  stop() { this.child?.kill('SIGKILL'); }

  /** texts -> one list of { t, v } per text. Throws when the answer is missing or incomplete. */
  async run(texts) {
    clearTimeout(this.idle);
    let timer;
    const late = new Promise((_, no) => { timer = setTimeout(() => { this.stop(); no(new Error('local model timed out')); }, this.llm.timeoutMs); });
    try {
      const found = await Promise.race([late, (async () => {
        await this.start();
        const id = ++this.id;
        const answer = new Promise((ok, no) => this.waiting.set(id, { ok, no }));
        this.child.stdin.write(JSON.stringify({ id, texts, threshold: this.llm.threshold }) + '\n');
        return answer;
      })()]);
      if (!Array.isArray(found) || found.length !== texts.length) throw new Error('the local model answer was incomplete');
      return found.map((l, i) => l.filter(e => !isFlag(texts[i], e.v)).map(judge).filter(Boolean));
    } finally {
      clearTimeout(timer);
      this.idle = setTimeout(() => this.stop(), this.llm.idleMs).unref();
    }
  }
}

const sha256 = async f => { const h = createHash('sha256'); await pipeline(createReadStream(f), h); return h.digest('hex'); };

/** Install the Python packages and the model. from: a folder that already holds the model files. */
export async function setup({ from, log = console.log } = {}) {
  const p = paths();
  mkdirSync(p.root, { recursive: true, mode: 0o700 });
  const ok = py => { try { execFileSync(py, ['-c', 'import sys; sys.exit(sys.version_info < (3, 12))'], { stdio: 'ignore' }); return true; } catch { return false; } };
  if (!ok(p.python)) {
    const py = [process.env.S1_PRIVACY_PYTHON, 'python3', 'python3.14', 'python3.13', 'python3.12'].filter(Boolean).find(ok);
    if (!py) throw new Error('needs Python 3.12 or later (for example: brew install python)');
    execFileSync(py, ['-m', 'venv', '--clear', join(p.root, 'venv')], { stdio: 'inherit' });
  }
  log('Installing Python packages (about 250 MB to download, 1 GB on disk)...');
  execFileSync(p.python, ['-m', 'pip', 'install', '-q', '--disable-pip-version-check', '--only-binary', ':all:', '-r', here('requirements.txt')], { stdio: ['ignore', 'inherit', 'inherit'] });
  for (const [f, want] of Object.entries(FILES)) {
    const to = join(p.model, f), part = `${to}.part`;
    if (existsSync(to) && await sha256(to) === want) continue;
    mkdirSync(dirname(to), { recursive: true });
    log(f === 'model.safetensors' ? 'Getting the model (1.2 GB)...' : `Getting ${f}...`);
    if (from) copyFileSync(join(from, f), part);
    else {
      const r = await fetch(`https://huggingface.co/${MODEL}/resolve/${REVISION}/${f}`);
      if (!r.ok) throw new Error(`download of ${f} failed: HTTP ${r.status}`);
      await pipeline(Readable.fromWeb(r.body), createWriteStream(part));
    }
    if (await sha256(part) !== want) { rmSync(part); throw new Error(`${f} does not match its known checksum; nothing was installed from it`); }
    renameSync(part, to);
  }
  log(`Installed in ${p.root}`);
}
