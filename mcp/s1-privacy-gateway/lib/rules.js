/**
 * Deterministic detectors. Patterns for secrets, cards and RU/UZ identifiers are adapted from
 * DataVault (MIT, Copyright (c) 2026 igrbtn), src/datavault/dlp/detectors.py and detect.py;
 * command-line, path, SID and hostname rules are specific to endpoint telemetry.
 */
import { isIP, isIPv6 } from 'node:net';
import { handleRanges, isCommon } from './vault.js';
import { fieldType } from './fields.js';
import { inVocab, isWord } from './vocab.js';

const EMPTY = /^(?:-|n\/a|none|null|unknown|undefined|\(null\)|\*+|\s*)$/i;
const BUILTIN = new Set(`system|local system|localsystem|local service|localservice|network service|networkservice|anonymous logon|
root|daemon|nobody|www-data|administrator|guest|defaultaccount|wdagutilityaccount|everyone|krbtgt|trustedinstaller|
nt authority|nt service|builtin|workgroup|window manager|font driver host|iis apppool|localhost|sshd|messagebus|
syslog|systemd-network|systemd-resolve|_windowserver|_spotlight|_mdnsresponder|_coreaudiod|_locationd`.replace(/\n/g, '').split('|'));
const BUILTIN_RX = /^(?:DWM-\d+|UMFD-\d+)$/i;
const FREEMAIL = /^(?:gmail|googlemail|outlook|hotmail|live|yahoo|icloud|proton|protonmail|mail|yandex|aol|gmx)\.[a-z.]+$/i;
const INTERNAL_SUFFIX = 'local|lan|corp|internal|intra|intranet|loc|home|localdomain|ad|priv|private';

export const isBuiltin = v => BUILTIN.has(v.trim().toLowerCase()) || BUILTIN_RX.test(v.trim());

export function luhn(s) {
  const d = s.replace(/\D/g, '');
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = +d[d.length - 1 - i];
    if (i % 2) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
  }
  return sum % 10 === 0;
}
export function isCard(s) {
  const d = s.replace(/\D/g, '');
  return /^(?:4\d{15}|5[1-5]\d{14}|2[2-7]\d{14}|3[47]\d{13}|6(?:011|5\d\d|4[4-9]\d)\d{12}|35\d{14}|220[0-4]\d{12}|62\d{14}|(?:8600|9860)\d{12})$/.test(d) && luhn(d);
}
function ibanOk(s) {
  const v = s.replace(/[\s-]/g, '');
  if (v.length < 15 || v.length > 34) return false;
  let r = 0;
  for (const c of v.slice(4) + v.slice(0, 4)) for (const x of (/\d/.test(c) ? c : String(c.charCodeAt(0) - 55))) r = (r * 10 + +x) % 97;
  return r === 1;
}
function entropy(s) {
  const n = {};
  for (const c of s) n[c] = (n[c] ?? 0) + 1;
  return -Object.values(n).reduce((a, k) => a + (k / s.length) * Math.log2(k / s.length), 0);
}

const S = String.raw;
const VAL = S`(?:"([^"]+)"|'([^']+)'|([^\s"'&|;,]+))`;            // quoted or bare value: 3 groups
const SECRET_KEY = S`(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|account[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|credentials?|parol|\u043f\u0430\u0440\u043e\u043b\u044c)`;

// Each capture group that matched is masked as SECRET.
const SECRETS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
  /\b(AIza[\w-]{35})/g,
  /\b(sk-(?:ant-|proj-)?[\w-]{20,})/g,
  /\b(gh[pousr]_\w{30,}|github_pat_\w{30,}|glpat-[\w-]{20,})/g,
  /\b(xox[abeprs]-[\w-]{10,})/g,
  /\b(eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?)/g,
  /\b(?:bearer|basic|apitoken|splunk|ntlm|negotiate)\s+([A-Za-z0-9+/_.~=-]{12,})/gi,
  /:\/\/[^:/\s@"']*:([^@\s"'/]+)@/g,
  new RegExp(S`[?&](?:[\w-]*(?:token|key|secret|password|pwd|passwd|sig|signature|code|auth|session|sessionid))=([^&\s#"']+)`, 'gi'),
  new RegExp(S`(?<![A-Za-z])(?:[\w.]*[_.-])?${SECRET_KEY}(?:"|')?\s*(?::=|=>|[=:])\s*${VAL}`, 'gi'),
  new RegExp(S`(?<=^|\s|["'])(?:--?|/)(?:[\w]+-)?${SECRET_KEY}(?:\s+|[:=])(?!--?[a-z])${VAL}`, 'gi'),
  // --vaultkey X, -dbpass X: only values with a digit, so --sort-key name stays
  new RegExp(S`(?<=^|\s)--?[\w-]*(?:key|pass|pwd|pin|secret|token)(?:\s+|=)(?=["']?[^\s"']*\d)(?!--?[a-z])(?=\S{6})${VAL}`, 'gi'),
  new RegExp(S`\b(?:password|passphrase|passwd|pwd|\u043f\u0430\u0440\u043e\u043b\u044c)\s+(?:is|was|to)\s+${VAL}`, 'gi'),
  // Tools whose secret follows a short flag or a position
  new RegExp(S`\bnet1?(?:\.exe)?"?\s+user\s+(?:"[^"]+"|\S+)\s+(?!/)${VAL}`, 'gi'),
  new RegExp(S`\bnet1?(?:\.exe)?"?\s+use\s+(?:[a-z*]:?\s+)?\\\\\S+\s+(?!/)${VAL}`, 'gi'),
  new RegExp(S`\bsshpass\s+-p\s*${VAL}`, 'gi'),
  new RegExp(S`\b(?:mysql|mysqldump|mysqladmin|mariadb)(?:\.exe)?\b[^|;]*?\s-p${VAL}`, 'gi'),
  new RegExp(S`\b(?:psexec(?:64)?|paexec|sqlcmd|osql|bcp|winexe|crackmapexec|cme|netexec|nxc|evil-winrm|7z|7za|rar|winrar)(?:\.exe)?\b[^|;]*?\s-(?:p|hp)\s*${VAL}`, 'gi'),
  new RegExp(S`\bsqlcmd(?:\.exe)?\b[^|;]*?\s-P\s*${VAL}`, 'g'),
  new RegExp(S`\b(?:plink|pscp|putty|psftp)(?:\.exe)?\b[^|;]*?\s-pw\s+${VAL}`, 'gi'),
  // any other tool: "-p Zq9!kk22" with a letter, a digit and a symbol is a password, "-p 8080:80" is not
  /(?<=\s)-p\s+["']?(?=[^\s"']*[A-Za-z])(?=[^\s"']*\d)(?=[^\s"']*[!@#$%^&*+?~])([^\s"'\\/]{6,})/g,
  /\b(?:cvv2?|cvc2?|cid)\s*[:=]?\s*(\d{3,4})\b/gi,
  new RegExp(S`/rp\s+${VAL}`, 'gi'),
  new RegExp(S`ConvertTo-SecureString\s+(?:-String\s+)?${VAL}`, 'gi'),
  new RegExp(S`PSCredential\s*\(\s*(?:"[^"]+"|'[^']+'|[^,]+),\s*${VAL}`, 'gi'),
  /\b(?:curl|wget)\b[^|;]*?\s(?:-u|--user|--proxy-user)[\s=]+["']?[^:\s"']+:([^\s"']+)/gi,
  /\/(?:ntlm|rc4|aes128|aes256|krbkey|hash):([0-9a-f]{16,})/gi,
  /\b([0-9a-f]{32}:[0-9a-f]{32})\b/gi,
];

/** Masks one string. `m(type, value)` returns the handle. */
export class Rules {
  constructor(vault, cfg) {
    this.vault = vault;
    this.cfg = cfg;
    this.allow = new Set(cfg.allow.map(v => v.toLowerCase()));
  }

  m(type, value) {
    if (this.allow.has(value.toLowerCase())) return value;
    if (!this.vault.byExact.has(`${type}|${value}`)) this.learn(type, value);
    return this.vault.handle(type, value);
  }

  /**
   * Passive discovery: a new value also tells us about its parts. From dana.whitfield we learn
   * Whitfield, from corp.acme.com we learn acme, so both are caught in the next path or note.
   * Nothing is ever queried for this; it only looks at results that pass through anyway.
   */
  learn(type, value) {
    const add = (t, v) => { if (!this.allow.has(v.toLowerCase()) && !isCommon(v)) this.vault.handle(t, v); };
    if (type === 'ACC') {
      const parts = value.split(/[._-]+/);
      if (parts.length > 1) for (const p of parts) if (/^\p{L}{4,}$/u.test(p) && !isWord(p.toLowerCase())) add('PER', p);
    } else if (type === 'DOM' && value.includes('.')) {
      for (const p of value.split('.').slice(0, -1)) if (/^[\w-]{4,}$/.test(p) && !inVocab(p.toLowerCase())) add('DOM', p);
    } else if (type === 'ORG') {
      for (const p of value.split(/[^\p{L}\p{N}]+/u)) if (/^\p{L}{4,}$/u.test(p) && !isWord(p.toLowerCase())) add('ORG', p);
    }
  }

  // ── typed fields ──
  typed(type, raw) {
    const v = raw.trim();
    if (EMPTY.test(v) || /^\[\[DV:[A-Z]+:[a-z2-7]{6}\]\]$/.test(v)) return raw;
    const out = this.typedCore(type, v);
    return raw === v ? out : raw.replace(v, () => out);
  }

  typedCore(type, v) {
    switch (type) {
      case 'ACC': return this.account(v);
      case 'HOST': return this.host(v);
      case 'DOM': return isBuiltin(v) ? v : this.m('DOM', v);
      case 'EMAIL': return this.text(v, { learnMail: true });
      case 'UID': return /^S-1-/.test(v) ? this.sids(v) : /^\d+$/.test(v) || isBuiltin(v) ? v : v.includes('@') ? this.account(v) : this.m('ID', v);
      case 'PER': return isBuiltin(v) ? v : this.person(v);
      default: return this.m(type, v);
    }
  }

  account(v) {
    if (isBuiltin(v)) return v;
    if (/^S-1-/.test(v)) return this.sids(v);
    let m = /^([^\\/]+)([\\/]+)([^\\/]+)$/.exec(v);
    if (m) return (isBuiltin(m[1]) || m[1] === '.' ? m[1] : this.m('DOM', m[1])) + m[2] + (/^(nt authority|nt service|builtin)$/i.test(m[1]) ? m[3] : this.account(m[3]));
    m = /^([^\s@]+)@([\w.-]+)$/.exec(v);
    if (m) return this.m('ACC', m[1]) + '@' + this.mailDomain(m[2], true);
    if (/^[\w-]+\$$/.test(v)) return this.m('HOST', v.slice(0, -1)) + '$';
    if (/\s/.test(v)) return this.person(v);
    return this.m('ACC', v);
  }

  person(v) {
    const h = this.m('PER', v);
    for (const p of v.split(/[\s,]+/)) if (/^\p{Lu}[\p{L}'\u2019-]{3,}$/u.test(p) && !isCommon(p)) this.m('PER', p);
    return h;
  }

  host(v) {
    if (isIP(v)) return this.ip(v);
    if (isBuiltin(v)) return v;
    const m = /^([\w-]+)\.([\w-]+(?:\.[\w-]+)*)$/.exec(v);
    return m ? this.m('HOST', m[1]) + '.' + this.m('DOM', m[2]) : this.m('HOST', v);
  }

  mailDomain(d, learn) {
    if (FREEMAIL.test(d)) return d;
    return learn || this.isInternal(d) ? this.m('DOM', d) : d;
  }

  isInternal(d) {
    const l = d.toLowerCase();
    return new RegExp(`(?:^|\\.)(?:${INTERNAL_SUFFIX})$`).test(l) || this.cfg.internalDomains.some(x => l === x.toLowerCase() || l.endsWith('.' + x.toLowerCase()));
  }

  ip(v) {
    if (/^(?:0\.|127\.|255\.|22[4-9]\.|23\d\.|169\.254\.169\.254$)/.test(v) || /^(?:8\.8\.[84]\.[84]|1\.[10]\.[10]\.1)$/.test(v) || /^(?:::1?|ff[0-9a-f]{2}:.*)$/i.test(v)) return v;
    const internal = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(v) || /^(?:f[cd]|fe[89ab])/i.test(v);
    if (internal) return this.m('IP', v);
    return this.cfg.publicIps === 'keep' ? v : this.m('PUBIP', v);
  }

  sids(s) {
    // Keep the RID: -500 or -512 matters to an analyst, the domain part identifies the tenant.
    return s.replace(/\bS-1-(?:5-21|12-1)-\d+-\d+-\d+(?=(-\d+)?\b)/g, d => this.m('SID', d));
  }

  // ── free text ──
  text(s, { learnMail = false, entropy: ent = true, versions = false } = {}) {
    if (!s || s.length < 3) return s;
    s = this.encoded(s);
    for (const rx of SECRETS) s = sub(s, rx, v => (/^(?:true|false|null|none|yes|no|\*+|%\w+%?|\$\{?[\w:.]+\}?|\d{1,2}|<.*>|\{.*)$/i.test(v) ? v : this.m('SECRET', v)));
    s = sub(s, /(?<![\w.-])(\d(?:[ -]?\d){14,15})(?![\w-]|\.\d)/g, v => (isCard(v) ? this.m('BANK', v) : v));
    s = sub(s, /\b([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?)\b/g, v => (ibanOk(v) ? this.m('BANK', v) : v));
    s = sub(s, /(?<![\d-])((?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4})(?![\d-])/g, v => this.m('ID', v));
    s = sub(s, /(?:pinfl|jshshir|snils|inn|stir|passport(?: no\.?)?|\u043f\u0438\u043d\u0444\u043b|\u0438\u043d\u043d|\u0441\u043d\u0438\u043b\u0441|\u043f\u0430\u0441\u043f\u043e\u0440\u0442)\s*[:=#\u2116]?\s*([A-Z]{0,2}\d[\d -]{6,14}\d)/gi, v => this.m('ID', v));
    s = sub(s, /(?<![\w+])(\+\d{1,3}[ .-]?\(?\d{2,4}\)?(?:[ .-]?\d{2,4}){2,4})(?!\w)/g, v => this.m('PHONE', v));
    s = s.replace(/(?<![\w.+-])([\w.+'-]+)(@|%40)((?:[\w-]+\.)+[A-Za-z]{2,})\b/g, (all, l, at, d) => this.m('ACC', l) + at + this.mailDomain(d, learnMail));
    s = this.sids(s);
    s = sub(s, /(?<![\w:-])((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})(?![\w:-])/gi, v => (/^(?:ff[:-]?){6}$|^(?:00[:-]?){6}$/i.test(v) ? v : this.m('MAC', v)));
    if (!versions) s = sub(s, /(?<![\d.]|[A-Za-z]\/|\bv)((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?![\d]|\.\d)/g, v => this.ip(v));
    s = sub(s, /(?<![\w:.])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?![\w:])/gi, v => (isIPv6(v) && v.replace(/[^0-9a-f]/gi, '').length > 3 ? this.ip(v) : v));
    // home directories
    const home = v => {
      if (/^(?:public|default|default user|all users|shared|defaultapppool)$/i.test(v) || /\.default/.test(v) || isBuiltin(v)) return v;
      const m = /^(.+)\.([A-Z0-9-]{2,15})$/.exec(v);          // C:\Users\jroe.ACME
      return m ? this.m('ACC', m[1]) + '.' + this.m('DOM', m[2]) : this.m('ACC', v);
    };
    s = sub(s, /(?:[\\/]Users|[\\/]home|Documents and Settings)[\\/]+([^\\/"'<>|:*?\r\n\t]+?)(?=[\\/"']|$|\s+[-/|>&])/gi, home);
    // profile and home shares outside the usual place: \\fs\profiles$\jroe\, D:\Home\jroe\, /export/homes/jroe/
    s = sub(s, /[\\/](?:(?:user)?profiles?|homes?|users|userdata|homedirs?|homefolders?|redirected|fslogix)\$?[\\/]+([^\\/"'<>|:*?\r\n\t]+)(?=[\\/])/gi, home);
    s = sub(s, /\/var\/(?:spool\/)?(?:mail|cron\/crontabs|cron)\/([\w.-]+)/g, home);
    // logins on a command line
    s = sub(s, /(?<=^|\s)(?:--?|\/)(?:u|user|username|login|userid|user-name|ru)(?:\s+|[:=])["']?([\w.$@\\-]+)/gi, v => (v.startsWith('-') || /^(?:root|\d+|\d+:\d+)$/.test(v) ? v : this.account(v)));
    s = sub(s, /\bnet1?(?:\.exe)?"?\s+user\s+["']?([\w.$-]+)/gi, v => this.account(v));
    s = sub(s, /\b(?:ssh|scp|sftp|rsync)\b[^|;]*?\s([\w.-]+)@[\w.[\]-]+/gi, v => this.account(v));
    s = sub(s, /\b(?:user(?:name)?|login|account(?: name)?|logged in as|\u043b\u043e\u0433\u0438\u043d)\s*[:=]\s*["']?([\w.$@\\-]{2,})/gi, v => (NOT_VALUE.test(v) ? v : this.account(v)));
    s = this.pairs(s);
    // syslog header: "<134>Feb 15 10:25:34 HOST ", "2026-04-20T10:25:34.123Z HOST "
    s = sub(s, /(?<=^|\n)(?:<\d{1,3}>)?(?:\d )?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)) ([\w.-]+)(?= )/g, v => (/^\d+$/.test(v) || /^(?:info|warn(?:ing)?|error|debug|notice|fatal|trace)$/i.test(v) ? v : this.host(v)));
    // internal names
    s = sub(s, /\b([a-z0-9][a-z0-9-]*)\.sentinelone\.net\b/gi, v => this.m('ORG', v));
    const suffixes = [INTERNAL_SUFFIX, ...this.cfg.internalDomains.map(d => d.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))].join('|');
    s = sub(s, new RegExp(S`(?<![\w.@\\/-]|\w\\)((?:[a-z0-9_-]+\.)+(?:${suffixes}))(?![\w-]|\.\w)|(?<=//|\\\\|@)((?:[a-z0-9_-]+\.)+(?:${suffixes}))(?![\w-]|\.\w)`, 'gi'), v => this.internalName(v));
    s = sub(s, /(?<![\w\\%)\]]|\b[A-Za-z]:)\\\\([\w-]{2,})(?=\\)/g, v => (/^(?:localhost|\.|\?)$/i.test(v) ? v : this.m('HOST', v)));
    s = sub(s, /(?<=^|\s)[-/](?:ComputerName|Computer|Server|HostName|node|Target)(?:\s+|[:=])["']?([\w.,-]+)/gi, v => v.split(',').map(h => (!h || isBuiltin(h) ? h : this.host(h))).join(','));
    s = this.known(s);
    if (ent) s = sub(s, /(?<![\w+/=.\\-])([A-Za-z0-9+_-][A-Za-z0-9+/_-]{19,}={0,2})(?![\w+/=\\])/g, v => (this.tokenLike(v) ? this.m('SECRET', v) : v));
    return s;
  }

  /** key=value, "key":"value", <Data Name="key">value< and "Account Name:  value" inside text: typed by the key. */
  pairs(s) {
    const by = (key, v) => {
      const k = key.trim().replace(/\s+/g, '_');
      const t = CEF[k.toLowerCase()] ?? fieldType(k, this.cfg.fields);
      if (t === 'TEXT' || t === 'SAFE' || t === 'CUR' || t === 'UID' && /^\d+$/.test(v) || NOT_VALUE.test(v)) return v;
      if (t === 'HOST' && /[/:]/.test(v)) return v;                      // a URL or image reference
      return ['HOST', 'ACC', 'EMAIL'].includes(t) ? v.split(/(,\s*)/).map((x, i) => (i % 2 || !x ? x : this.typed(t, x))).join('') : this.typed(t, v);
    };
    const run = rx => { s = replaceValue(s, rx, by); };
    run(/(?<![\w.])\\?["']?([A-Za-z][\w.]{1,60})\\?["']?\s?[:=]\s?\\?"([^"\\\n]{2,200}(?:\\\\[^"\\\n]{1,100})?)\\?"/dg);
    run(/(?<![\w.])([A-Za-z][\w.]{1,60})\s?=\s?'([^'\n]{2,200})'/dg);
    run(/(?<![\w.])([A-Za-z][\w.]{1,60})=([^\s,;|&"'<>(){}[\]=]{2,}(?:\s\p{Lu}[\p{L}'\u2019-]+(?=\s|$|[,;|])){0,3})/dgu);
    // PowerShell and long options: -SamAccountName jroe, --username=jroe
    run(/(?<=\s)--?([A-Za-z][\w-]{2,40})(?:\s+|[=:])["']?((?<=["'])[^"'\n]{2,100}(?=["'])|[^\s"'\-][^\s"';|]+)/dg);
    run(/\b(dob|date of birth|birth ?date|born|passport(?: number)?|phone|mobile)\s*[:=]\s*(\+?[\w./-]*\d[\w./-]*)/dgi);
    // distinguished names
    s = s.replace(/\b(DC|CN|UID)=((?:[^,\\"<>=\r\n]|\\.)+)(?=,\s?(?:OU|DC|CN|O)=|(?<=DC=[^,]*)(?=["\s;,)]|$))/gi, (all, k, v) => (v.includes('[[DV:') || /^(?:com|net|org|local|users|computers|builtin|domain controllers|system|configuration|schema|services)$/i.test(v) ? all
      : `${k}=${k.toUpperCase() === 'DC' ? this.m('DOM', v) : this.account(v)}`));
    run(/<Data Name=["'](\w+)["']>([^<]{2,200})</dg);
    run(/<(\w+)>([^<]{2,200})<\/\1>/dg);
    run(/\b((?:Account|Workstation|Computer|Logon|User|Caller User|Target User|Subject User|Source|Client|Service)\s(?:Name|Domain|Account|Workstation|Computer Name)):[ \t]+([^\r\n\t]{2,80}?)(?=\s*(?:[\r\n\t]|$|\s{2}))/dg);
    return s;
  }

  /** Known values, then names that only make sense next to one. */
  known(s) {
    s = this.vault.sweep(s);
    s = s.replace(/(?<![\w\]])((?:[\w-]+\.)+)(?=\[\[DV:DOM:)/g, l => (/^www\.$/i.test(l) ? l : l.slice(0, -1).split('.').map(x => this.m('HOST', x)).join('.') + '.'));
    return s.replace(/(?<![\\/.\w@\]-])(\[\[DV:DOM:[a-z2-7]{6}\]\]\\{1,2})([\w.$-]{2,})(?![\\\w.$-])/g, (all, d, u) => d + this.account(u));
  }

  internalName(v) {
    const own = this.cfg.internalDomains.find(d => v.toLowerCase() === d.toLowerCase());
    if (own) return this.m('DOM', v);
    const base = this.cfg.internalDomains.filter(d => v.toLowerCase().endsWith('.' + d.toLowerCase())).sort((a, b) => b.length - a.length)[0];
    if (base) return v.slice(0, -base.length - 1).split('.').map(x => this.m('HOST', x)).join('.') + '.' + this.m('DOM', v.slice(-base.length));
    return v.split('.').length > 2 ? this.host(v) : this.m('DOM', v);
  }

  tokenLike(v) {
    if (/^[0-9a-f-]+$/i.test(v) || (v.match(/\//g) ?? []).length > 2) return false;
    if (!(/\d/.test(v) && /[a-z]/.test(v) && /[A-Z]/.test(v))) return false;
    if (v.split(/[-_/]/).every(p => /^(?:[A-Z]?[a-z]+|[A-Z]+|\d{1,8}|v\d+|[A-Za-z]{1,12}\d{0,4})$/.test(p))) return false;
    return entropy(v) >= 3.6;
  }

  /** PowerShell -EncodedCommand hides everything from the rules: decode it, mask the script, drop the blob. */
  encoded(s) {
    return sub(s, /(?<=\s)[-/]e(?:c|nc|nco\w*|ncodedcommand)?\s+["']?([A-Za-z0-9+/]{16,}={0,2})|FromBase64String\(\s*["']([A-Za-z0-9+/]{16,}={0,2})["']/gi, b => {
      const buf = Buffer.from(b, 'base64');
      let t = buf.toString('utf16le');
      if (!printable(t)) t = buf.toString('utf8');
      return printable(t) ? `<base64 decoded: ${this.text(t)}>` : this.m('SECRET', b);
    });
  }
}

const NOT_VALUE = /^(?:success(?:ful|fully)?|succeeded|fail(?:ed|ure)?|true|false|ok|error|enabled|disabled|allow(?:ed)?|den(?:y|ied)|yes|no|not|any|\d{1,4}|\$.*|%.*|\{.*|<.*)$/i;
const CEF = { suser: 'ACC', duser: 'ACC', suid: 'UID', duid: 'UID', shost: 'HOST', dhost: 'HOST', dvchost: 'HOST', sntdom: 'DOM', dntdom: 'DOM', usrname: 'ACC', srcuser: 'ACC', dstuser: 'ACC', devname: 'HOST', srcname: 'HOST', acct: 'ACC', uname: 'ACC',
  born: 'ID', birthdate: 'ID',
  account_name: 'ACC', account_domain: 'DOM', logon_account: 'ACC', workstation_name: 'HOST', source_workstation: 'HOST', client_name: 'HOST', service_name: 'SAFE' };

/** Replace group 2 of each match by fn(group 1, group 2), outside handles. */
function replaceValue(s, rx, fn) {
  const ranges = handleRanges(s);
  let out = '', pos = 0;
  for (const m of s.matchAll(rx)) {
    const [a, b] = m.indices[2];
    if (a < pos || ranges.some(([x, y]) => x < b && a < y)) continue;
    const n = fn(m[1], m[2]);
    if (n === m[2]) continue;
    out += s.slice(pos, a) + n;
    pos = b;
  }
  return pos ? out + s.slice(pos) : s;
}

const printable = t => t.length > 3 && !/[^\t\r\n\x20-\x7e\u00a0-\u024f\u0400-\u04ff]/.test(t);

/** Replace the capture groups of rx (or the whole match when it has none), never touching a handle. */
export function sub(s, rx, fn) {
  const flags = rx.flags.includes('d') ? rx.flags : rx.flags + 'd';
  const r = new RegExp(rx.source, flags);
  let ranges = null, out = '', pos = 0;
  for (const m of s.matchAll(r)) {
    const groups = m.length > 1 ? m.indices.slice(1).filter(Boolean) : [m.indices[0]];
    for (const [a, b] of groups) {
      if (a < pos || a === b) continue;
      ranges ??= handleRanges(s);
      if (ranges.some(([x, y]) => x < b && a < y)) continue;
      const v = s.slice(a, b), n = fn(v);
      if (n === v) continue;
      out += s.slice(pos, a) + n;
      pos = b;
    }
  }
  return pos ? out + s.slice(pos) : s;
}
