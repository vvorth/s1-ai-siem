/**
 * Strict mode: in file paths, file names and command lines a word stays readable only when it is
 * known to be harmless. Everything else becomes a reversible [[DV:UNK:...]] handle, so a name nobody
 * has listed and the local model overlooked is still not sent.
 */
import { handleRanges } from './vault.js';
import { inVocab, isWord, words } from './vocab.js';

const RISKY_FIELD = /(^|[._])(path|file|file_?name|filename|folder|directory|dir|cwd|cmd|cmd_?line|command|command_?line|cmdscript|script|args|arguments|image_path|original_file_name)$/;
const COMMAND = /^\s*["']?[^\s"']+\.(?:exe|com|bat|cmd|ps1|sh|py|vbs|js|msi)\b["']?(?:\s|$)|^\s*(?:sudo\s+)?(?:cmd|powershell|pwsh|bash|sh|curl|wget|net|ssh|scp|robocopy|python\d?|reg|copy|cp|mv|cat|type)\s+[^\s]/i;
// Path-like parts of ordinary text. Unquoted paths end at a space.
const PATHS = /"(?:[A-Za-z]:[\\/]|\\\\|\/)[^"\r\n]*"|'(?:[A-Za-z]:[\\/]|\\\\|\/)[^'\r\n]*'|(?<![\w:/\\\]])(?:[A-Za-z]:\\|\\\\|\/(?:home|Users|mnt|srv|opt|data|var|export|Volumes|tmp|media)\/)[^\s"'<>|]+|(?<![\w/\\.\]])[\p{L}\p{N}_-]+(?:[ _-][\p{L}\p{N}_-]+)*\.(?:docx?|xls[xmb]?|pptx?|pdf|csv|zip|7z|rar|eml|msg|pst|txt|rtf|jpe?g|png)\b/giu;
// Not looked at: URLs (public evidence), registry keys, system folders, variables, identifiers and hashes.
const SKIP = /\bhttps?:\/\/[^\s"'<>]+|\bftp:\/\/[^\s"'<>]+|(?:\bHK(?:LM|CU|CR|U|CC|EY_\w+)|\\REGISTRY)[:\\][^\s"']*|(?:[A-Za-z]:|\\SystemRoot|\\Device\\HarddiskVolume\d+|%\w+%)?\\{1,2}Windows\\(?!\\?Temp\\)[^\s"',;|]*|%\w+%|\$\{?[\w:]+\}?|\{?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}?|\b(?:0x)?(?=[0-9a-f]*\d)[0-9a-f]{8,}\b|\bS-1-[\d-]+|(?<=\s)--?[A-Za-z][\w-]*(?=[\s:=]|$)|\/(?:usr|bin|sbin|lib|lib64|proc|sys|dev|System)\/[^\s"']*/gi;
const TOKEN = /[\p{L}\p{N}]+/gu;

export const isRisky = path => RISKY_FIELD.test(path.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase());

/** The parts of s that strict mode covers: [[from, to], ...] */
export function riskyRanges(s, path) {
  if (isRisky(path) || COMMAND.test(s)) return [[0, s.length]];
  return [...s.matchAll(PATHS)].map(m => [m.index, m.index + m[0].length]);
}

/** harmless(word): extra words that are fine here, such as names of processes in the same result. */
export function strict(s, path, vault, harmless = () => false) {
  const ranges = riskyRanges(s, path);
  if (!ranges.length) return s;
  const skip = [...handleRanges(s), ...[...s.matchAll(SKIP)].map(m => [m.index, m.index + m[0].length])];
  let out = '', pos = 0;
  for (const m of s.matchAll(TOKEN)) {
    const a = m.index, b = a + m[0].length;
    if (!ranges.some(([x, y]) => a >= x && b <= y) || skip.some(([x, y]) => a < y && x < b)) continue;
    if (known(m[0]) || harmless(m[0].toLowerCase())) continue;
    out += s.slice(pos, a) + vault.handle('UNK', m[0], { soft: true });
    pos = b;
  }
  return pos ? out + s.slice(pos) : s;
}

function known(token) {
  if (/^[\p{N}]+$/u.test(token) || token.length < 3 || inVocab(token.toLowerCase())) return true;
  const ws = words(token);
  const letters = ws.reduce((n, w) => n + w.length, 0);
  // "x64", "v2", "kb5034441": short prefixes around numbers say nothing
  if (letters < 3) return true;
  return isWord(token.toLowerCase()) || ws.every(w => w.length < 3 ? letters - w.length >= 3 && ws.length > 1 : isWord(w));
}
