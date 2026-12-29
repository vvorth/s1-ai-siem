/** Is this word harmless? Used by strict mode: what is not recognised here is masked. */
import { readFileSync } from 'node:fs';

/** Dictionary words that are more likely a surname or a customer than a word in a file name. */
export const NAME_WORDS = new Set(`smith miller baker parker turner cooper carter mason fisher taylor wright walker hunter
sawyer potter tanner porter fowler foster butler weaver shepherd chandler spencer marshall clark clarke dean ward
wade reed rose lily daisy ivy hazel violet ruby amber jade pearl summer autumn dawn faith hope grace joy
mark frank bill jack rob pat sue nick dick peter jean ray art guy gene dale glen grant drew chase
acme contoso fabrikam northwind globex initech umbrella adventureworks tailspin woodgrove wingtip hartley jordan
nelson murphy bailey collins brooks barnes sanders rogers bell cook
patel singh shah khan kumar lee brown gray moss maria anna
alice bob carol dave eve mallory jdoe doe john jane`.split(/\s+/));

/** Letter runs of a token, camel case split: "PayrollReport2026" -> payroll, report. */
export function words(token) {
  return (token.match(/\p{Lu}+(?!\p{Ll})|\p{Lu}?\p{Ll}+|\p{L}+/gu) ?? []).map(w => w.toLowerCase());
}

let vocab, evidence, dict, proper;
const load = f => { try { return readFileSync(f, 'utf8').split('\n'); } catch { return []; } };

export function inVocab(w) {
  vocab ??= new Set(load(new URL('./vocab.txt', import.meta.url)));
  return vocab.has(w) || isEvidence(w);
}

/** Malware, threat groups, attack tools and security products: never masked on a model's word. */
export function isEvidence(w) {
  evidence ??= new Set(load(new URL('./evidence.txt', import.meta.url)).filter(Boolean));
  return evidence.has(w);
}

export function isWord(w) {
  // macOS ships a word list. Capitalised entries are names, so only lower-case ones count.
  dict ??= new Set(load(process.env.S1_PRIVACY_DICT || '/usr/share/dict/words').filter(x => x.length > 3 && x === x.toLowerCase()));
  proper ??= new Set(load('/usr/share/dict/propernames').map(x => x.toLowerCase()));
  if (inVocab(w)) return true;
  if (NAME_WORDS.has(w) || proper.has(w)) return false;
  const has = x => !NAME_WORDS.has(x) && !proper.has(x) && !NAME_WORDS.has(`${x}s`) && (inVocab(x) || dict.has(x));
  if (dict.has(w)) return true;
  for (const [suf, add] of [['s', ''], ['es', ''], ['ies', 'y'], ['ed', ''], ['ed', 'e'], ['ing', ''], ['ing', 'e'], ['er', ''], ['ly', '']]) {
    if (w.length - suf.length >= 4 && w.endsWith(suf) && has(w.slice(0, -suf.length) + add)) return true;
  }
  return false;
}
