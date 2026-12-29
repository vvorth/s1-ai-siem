import test from 'node:test';
import assert from 'node:assert/strict';
import { setup, finds } from './helpers.mjs';
import { aliasTypes, fieldType } from '../lib/fields.js';
import { reveal } from '../lib/rehydrate.js';

const one = async (s, v, ctx) => { const r = await s.texts([typeof v === 'string' ? v : JSON.stringify(v)], ctx); return r.texts[0]; };
const clean = (out, ...vals) => { for (const v of vals) assert.ok(!out.toLowerCase().includes(v.toLowerCase()), `leaked ${v} in ${out}`); };

test('an incident: nothing planted survives, evidence does, and it reverses exactly', async t => {
  const { sanitizer, vault } = setup(t);
  const rows = [
    { timestamp: '1790000000000000000', 'endpoint.name': 'FIN-LT-0042', 'src.process.user': 'ACME\\j.hartley', 'src.process.name': 'powershell.exe',
      'src.process.cmdline': 'powershell.exe -File C:\\Users\\j.hartley\\x.ps1 -Server fs01.acme.example', 'src.ip.address': '10.20.30.40', 'dst.ip.address': '203.0.113.77',
      'tgt.file.sha256': '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08' },
    { 'endpoint.name': 'fin-lt-0042', 'src.process.user': 'NT AUTHORITY\\SYSTEM', 'src.process.cmdline': 'net use Z: \\\\fs01\\hr Sp4rrow!x /user:ACME\\svc_backup' },  // trufflehog:ignore
    { 'actor.user.email_addr': 'dana.whitfield@acme.example', 'actor.user.full_name': 'Dana Whitfield', 'event.type': 'login', message: 'Whitfield signed in from https://evil-login.com/a?token=Zx81kkQ' },  // trufflehog:ignore
  ];
  const input = JSON.stringify({ columns: [{ name: 'endpoint.name', cellType: 'STRING' }], rows }, null, 2);
  const out = await one(sanitizer, input);
  clean(out, 'hartley', 'FIN-LT-0042', 'ACME', 'fs01', '10.20.30.40', '203.0.113.77', 'Sp4rrow', 'svc_backup', 'whitfield', 'dana', 'Zx81kkQ');
  for (const keep of ['powershell.exe', '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', 'NT AUTHORITY\\\\SYSTEM', 'evil-login.com', '1790000000000000000', '"login"', '"name": "endpoint.name"']) assert.ok(out.includes(keep), keep);
  const j = JSON.parse(out);
  const a = j.rows[0]['endpoint.name'], b = j.rows[1]['endpoint.name'];
  assert.notEqual(a, b);
  assert.equal(a.slice(0, -3), b.slice(0, -3), 'case variants share the entity part');
  const back = JSON.parse(reveal(vault, JSON.stringify(j.rows[0]).replace(/\\\\(?=\[\[)/g, '\\\\')).text);
  assert.deepEqual(back, rows[0]);
});

test('renamed PowerQuery columns keep their source type', async t => {
  const q = "event.type='Process Creation' | columns u = src.process.user, h = endpoint.name, k = event.type | group n = count(src.process.user) by who = u, h";
  const types = aliasTypes(q);
  assert.equal(types.u, 'ACC'); assert.equal(types.h, 'HOST'); assert.equal(types.who, 'ACC'); assert.equal(types.k, 'SAFE');
  assert.notEqual(types.n, 'ACC');
  const { sanitizer } = setup(t);
  const out = await one(sanitizer, { rows: [{ who: 'mbrandt', h: 'KIOSK', n: 12 }] }, { query: q });
  clean(out, 'mbrandt', 'KIOSK');
  assert.equal(JSON.parse(out).rows[0].n, 12);
});

test('column summaries, array rows and nested JSON strings are typed', async t => {
  const { sanitizer } = setup(t);
  const out = await one(sanitizer, {
    columnStats: [{ name: 'src.process.user', type: 'string', top: [{ value: 'mbrandt', count: 4 }] }],
    x: { columns: ['endpoint.name', 'n'], values: [['KIOSK7', 5]] },
    rawData: JSON.stringify({ agentComputerName: 'LOBBY', user: { name: 'qpetrov' } }),
    filters: [{ fieldId: 'userName', values: ['zlatan'] }],
  });
  clean(out, 'mbrandt', 'KIOSK7', 'LOBBY', 'qpetrov', 'zlatan');
  assert.ok(out.includes('src.process.user') && out.includes('"count":4'));
});

test('secrets on command lines', async t => {
  const { sanitizer, vault } = setup(t);
  const cases = [
    ['sshpass -p Tr0ub4dor ssh ops@box', 'Tr0ub4dor'], ['mysql -u root -phunter22 db', 'hunter22'], ['curl -u bob:Pa55w0rd! https://x.io', 'Pa55w0rd!'],  // trufflehog:ignore
    ['psexec \\\\h -u adm -p Qwe123!z cmd', 'Qwe123!z'], ['net user tempadm Welcome1 /add', 'Welcome1'], ['app --password=hunter2', 'hunter2'],  // trufflehog:ignore
    ['app --api-key 99aa88bb77', '99aa88bb77'], ['schtasks /create /ru CORP\\x /rp Summer24', 'Summer24'], ['export DB_PASSWORD="two words"', 'two words'],  // trufflehog:ignore
    ['git clone https://u:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/a/b', 'ghp_abcdef'], ['Authorization: Bearer abcdef0123456789', 'abcdef0123456789'],  // trufflehog:ignore
    ['sekurlsa::pth /user:a /ntlm:31d6cfe0d16ae931b73c59d7e0c089c0', '31d6cfe0d16ae931b73c59d7e0c089c0'], ['aws configure set k AKIAIOSFODNN7EXAMPLE', 'AKIAIOSFODNN7EXAMPLE'],  // trufflehog:ignore
    ['Server=db;User Id=sa;Password=S3cr!t;', 'S3cr!t'], ["ConvertTo-SecureString 'N0tSafe' -AsPlainText", 'N0tSafe'], ['x.exe tok_9aZkQ2mX7vBn4LpR8sTd', '9aZkQ2mX7vBn4LpR8sTd'],  // trufflehog:ignore
    ['{"password":"jsonpw1"} trailing', 'jsonpw1'], ['plink -ssh h -pw letmein9', 'letmein9'], ['backup.exe --vaultkey Winter-Falcon-77 --target nas', 'Winter-Falcon-77'],  // trufflehog:ignore
  ];
  for (const [s, secret] of cases) {
    const out = await one(sanitizer, { cmdline: s });
    clean(out, secret);
    assert.match(out, /DV:SECRET:/, s);
  }
  const db = vault.db.prepare("SELECT count(*) n FROM entities WHERE type IN ('SECRET','BANK')").get();
  assert.equal(db.n, 0, 'secret values are never stored');
});

test('encoded PowerShell is decoded and masked', async t => {
  const { sanitizer } = setup(t);
  const script = "$p='x'; net use \\\\10.9.8.7\\c$ /user:ACME\\kowalski Gr33nTea";  // trufflehog:ignore
  const b64 = Buffer.from(script, 'utf16le').toString('base64');
  const out = await one(sanitizer, { cmdline: `powershell -nop -enc ${b64}` });
  clean(out, b64, '10.9.8.7', 'kowalski');
  assert.match(out, /base64 decoded: .*net use/);
});

test('cards, IBAN, phones, ids, SIDs, MACs', async t => {
  const { sanitizer } = setup(t);
  const out = await one(sanitizer, { note: 'card 4111 1111 1111 1111, iban DE89370400440532013000, call +44 20 7946 0958, ssn 536-22-8726, S-1-5-21-111-222-333-500, 00:1A:2B:3C:4D:5E', n: 5555555555554444, ts: 1790000000000 });
  clean(out, '4111 1111', 'DE8937', '7946', '536-22', '111-222-333', '00:1A', '5555555555554444');
  assert.ok(out.includes('-500') && out.includes('1790000000000'));
});

test('ordinary telemetry is left readable', async t => {
  const { sanitizer } = setup(t);
  for (const s of [
    'C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s Schedule', 'reg add HKLM\\Software\\Microsoft\\Windows /v Run /d x',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36', 'docker run -p 8080:80 nginx', 'ssh -p 2222 -o StrictHostKeyChecking=no',
    'KB5034441 version 10.0.19045.3930', '3f2504e0-4f89-11d3-9a0c-0305e82c3301', 'Behavioral AI detected credential dumping (T1003.001)', '127.0.0.1',
    'tokens/second: 5', 'https://learn.microsoft.com/en-us/windows', '2026-12-29T10:11:12Z',
  ]) assert.equal(await one(sanitizer, s), s);
});

test('page cursors survive the round trip', async t => {
  const { sanitizer, vault } = setup(t);
  const out = JSON.parse(await one(sanitizer, { pageInfo: { endCursor: 'eyJob3N0IjoiRklOIn0=', hasNextPage: true } }));  // trufflehog:ignore
  assert.match(out.pageInfo.endCursor, /DV:CUR:/);
  assert.equal(reveal(vault, out.pageInfo.endCursor).text, 'eyJob3N0IjoiRklOIn0=');  // trufflehog:ignore
});

test('the local model covers names; what it cannot review is withheld', async t => {
  const note = 'Ticket: Maria Gonzalez called about her laptop';
  const ok = setup(t, {}, finds({ t: 'PER', v: 'Maria Gonzalez' }));
  const out = await one(ok.sanitizer, { description: note, title: 'Case about Maria Gonzalez today' });
  clean(out, 'Maria', 'Gonzalez');

  for (const bad of [async () => { throw new Error('down'); }, async () => 'I cannot help', async () => '{"found":"none"}']) {
    const s = setup(t, {}, bad);
    const r = await s.sanitizer.texts([JSON.stringify({ description: note, 'event.type': 'x' })]);
    clean(r.texts[0], 'Maria');
    assert.match(r.texts[0], /withheld/); assert.match(r.note, /withheld/); assert.ok(r.texts[0].includes('event.type'));
  }
  const soft = setup(t, { llm: { mode: 'best_effort' } }, async () => { throw new Error('down'); });
  assert.match(await one(soft.sanitizer, { description: note }), /Maria/);
});

test('model answers that would hide evidence are ignored', async t => {
  const { sanitizer } = setup(t, {}, finds({ t: 'PER', v: 'Mimikatz' }, { t: 'SECRET', v: 'MiniDump' }, { t: 'ACC', v: 'rundll32.exe' }));
  const s = 'Mimikatz style rundll32.exe comsvcs MiniDump activity';
  assert.equal(await one(sanitizer, s), s);
});

test('tidied-up model answers still mask the original text', async t => {
  const { sanitizer } = setup(t, {}, async () => '{"found":[{"t":"ORG","v":"Dupont Claire"},{"t":"PER","v":"\u0418\u0440\u0438\u043d\u0430 \u0421\u043e\u043a\u043e\u043b\u043e\u0432\u0430"},{"t":"ACC","v":"Oleg Petrenko"}]}');
  const out = await one(sanitizer, { a: 'robocopy D:\\HR\\Salaries_Dupont_Claire E:\\out /mir', b: '\u041f\u043e\u0437\u0432\u043e\u043d\u0438\u0442\u044c \u0418\u0440\u0438\u043d\u0435 \u0421\u043e\u043a\u043e\u043b\u043e\u0432\u043e\u0439 \u0441\u0435\u0433\u043e\u0434\u043d\u044f', c: "run sync.ps1 -Owner 'Oleg Petrenko'" });
  clean(out, 'Dupont', '\u0421\u043e\u043a\u043e\u043b\u043e\u0432', 'Petrenko');
});

test('raw log text: JSON fragments, CEF, syslog headers, Windows messages, XML', async t => {
  const { sanitizer } = setup(t);
  for (const [line, ...vals] of [
    ['2026-04-20T10:25:34.123Z host-7 app:auth {"user":"carol","action":"login","meta":{"country":"US"}}', 'host-7', 'carol'],
    ['<134>Feb 15 10:25:34 fw-01 CEF:0|V|F|1.0|100|Allowed|5|suser=bob duser=Ann Lee shost=ws-77 act=allowed', 'fw-01', 'bob', 'Ann', 'Lee', 'ws-77'],
    ['An account failed to log on.\r\n\tAccount Name:\t\tjmiller\r\n\tAccount Domain:\t\tNORTHW\r\n\tWorkstation Name:\tKIOSK', 'jmiller', 'NORTHW', 'KIOSK'],
    ['<EventData><Data Name="TargetUserName">jmiller</Data><Data Name="LogonType">3</Data></EventData>', 'jmiller'],
    ["login failed; user='jmiller'", 'jmiller'],
    ['{\\"userName\\":\\"jmiller\\",\\"x\\":1} tail', 'jmiller'],
  ]) clean(await one(sanitizer, { message: line }), ...vals);
  for (const keep of ['login=success user=5', 'action=login result=failed', 'docker run --name=web image=registry.io/x/y:1']) assert.equal(await one(sanitizer, keep), keep);
});

test('tricky command lines', async t => {
  const { sanitizer } = setup(t);
  for (const [line, ...vals] of [
    ['x \\\\dc01\\sysvol\\a', 'dc01'], ['Invoke-Command -ComputerName DB7,DB8 -ScriptBlock {x}', 'DB7', 'DB8'], ['ldap://dc1.northw.local:389/DC=northw,DC=local', 'northw', 'dc1'],
    ['dsquery "CN=John Smith,OU=Finance,DC=acme,DC=example"', 'John', 'Smith', 'acme'], ["New-ADUser -SamAccountName jroe -AccountPassword Qq1!zz", 'jroe', 'Qq1!zz'],  // trufflehog:ignore
    ['az login -u jroe@acme.example -p Zq9!kk22', 'jroe', 'acme', 'Zq9'], ['https://x.com/?email=jroe%40acme.example', 'jroe', 'acme'],  // trufflehog:ignore
    ['/home/jroe/.ssh/id_rsa', 'jroe'], ['PAN 4111111111111111 exp 12/29 cvv=123', '4111', '123'], ['dob: 1984-03-12', '1984'], ['kinit jroe@NORTHW.LOCAL', 'jroe', 'northw'],
  ]) clean(await one(sanitizer, { cmdline: line }), ...vals);
});

test('file paths: users and domains go, the rest of the path stays', async t => {
  const H = '\\[\\[DV:\\w+:\\w{6}\\]\\]';
  for (const [path, want] of [
    ['C:\\Users\\jroe\\AppData\\Local\\Temp\\a.exe', 'C:\\Users\\#\\AppData\\Local\\Temp\\a.exe'], ['C:\\Users\\Jean Dupont\\a.exe', 'C:\\Users\\#\\a.exe'],
    ['C:\\Users\\jroe.NORTHW\\x.dll', 'C:\\Users\\#.#\\x.dll'], ['C:\\\\Users\\\\jroe\\\\a.exe', 'C:\\\\Users\\\\#\\\\a.exe'], ['file:///C:/Users/jroe/a.pdf', 'file:///C:/Users/#/a.pdf'],
    ['/home/jroe/.ssh/id_rsa', '/home/#/.ssh/id_rsa'], ['/export/homes/jroe/x', '/export/homes/#/x'], ['/var/mail/jroe', '/var/mail/#'],
    ['D:\\Profiles\\jroe\\a.doc', 'D:\\Profiles\\#\\a.doc'], ['\\\\fs01\\profiles$\\jroe\\a', '\\\\#\\profiles$\\#\\a'],
    ['\\\\fs01.acme.example\\home$\\jroe\\a.doc', '\\\\#.#\\home$\\#\\a.doc'], ['\\\\acme.example\\SYSVOL\\acme.example\\Policies\\x', '\\\\#\\SYSVOL\\#\\Policies\\x'],
    ['C:\\inetpub\\portal.acme.example\\web.config', 'C:\\inetpub\\#.#\\web.config'], ['C:\\Users\\Public\\x.exe', 'C:\\Users\\Public\\x.exe'],
  ]) {
    const { sanitizer } = setup(t);                          // a fresh store each time: nothing learned before
    const out = JSON.parse(await one(sanitizer, { 'tgt.file.path': path }))['tgt.file.path'];
    assert.equal(out.replace(new RegExp(H, 'g'), '#'), want);
  }
  const { sanitizer } = setup(t);
  const out = await one(sanitizer, { rows: [{ 'src.process.user': 'NORTHW\\jroe' }, { 'tgt.file.path': 'C:\\Data\\NORTHW\\jroe-report.xlsx' }] });
  clean(out, 'northw', 'jroe');
  assert.ok(out.includes('report.xlsx'));
});

test('strict mode: names nobody listed do not survive in paths and command lines', async t => {
  for (const [v, ctx] of [
    [{ 'tgt.file.path': 'C:\\Data\\Payroll_Okonkwo_Ngozi_2026.xlsx' }], [{ 'src.process.cmdline': 'sync.exe --owner okonkwo --out E:\\Scans\\Ngozi' }],
    [{ message: 'saw "D:\\Case files\\letter Ngozi Okonkwo.docx" copied' }], [{ message: 'attachment Payroll_Okonkwo_Ngozi.pdf blocked' }],
    [{ rows: [{ k: 'Okonkwo ngozi' }] }, { query: '| columns k = src.process.cmdline' }],
    [{ columnStats: [{ name: 'src.process.cmdline', top: [{ value: 'x okonkwo ngozi', count: 1 }] }] }],
  ]) { const { sanitizer } = setup(t); clean(await one(sanitizer, v, ctx), 'okonkwo', 'ngozi'); }
  const { sanitizer, vault } = setup(t);
  const out = await one(sanitizer, { 'src.process.name': 'zqbeacon.exe', 'src.process.image.path': 'C:\\Temp\\zqbeacon.exe', 'tgt.file.path': 'C:\\Data\\Payroll_Okonkwo.xlsx' });
  assert.ok(out.includes('Temp\\\\zqbeacon.exe'), 'a process name in the same result is evidence');
  assert.match(JSON.parse(out)['tgt.file.path'], /^C:\\Data\\Payroll_\[\[DV:UNK:\w{6}\]\]\.xlsx$/);
  assert.ok(reveal(vault, out).text.includes('Payroll_Okonkwo.xlsx'));
  const off = setup(t, { strict: false });
  assert.match(await one(off.sanitizer, { 'tgt.file.path': 'C:\\Data\\Okonkwo.xlsx' }), /Okonkwo/);
});

test('strict fields are masked, not withheld, when the model is down', async t => {
  const { sanitizer } = setup(t, {}, async () => { throw new Error('down'); });
  const r = await sanitizer.texts([JSON.stringify({ 'src.process.cmdline': 'robocopy D:\\HR\\Salaries_Okonkwo E:\\out /mir' })]);
  clean(r.texts[0], 'Okonkwo'); assert.match(r.texts[0], /robocopy/); assert.equal(r.note, null);
});

test('passive discovery: parts of names seen in fields are caught in later results', async t => {
  const { sanitizer } = setup(t, { internalDomains: [], strict: false });
  await one(sanitizer, { rows: [{ 'actor.user.email_addr': 'dana.whitfield@corp.zentrixa.com', 'site.name': 'Quellmark Holding HQ' }] });
  const out = await one(sanitizer, { note: 'Whitfield copied C:\\Data\\ZENTRIXA\\x from vpn.zentrixa.com at Quellmark' });
  clean(out, 'whitfield', 'zentrixa', 'quellmark');
});

test('unknown fields get the full treatment', () => {
  assert.equal(fieldType('unmapped.whatever'), 'TEXT');
  assert.equal(fieldType('any(src.process.user)'), 'ACC');
  assert.equal(fieldType('agentRealtimeInfo.agentComputerName'), 'HOST');
  assert.equal(fieldType('account.name'), 'ORG');
  assert.equal(fieldType('accountName'), 'ORG');
  assert.equal(fieldType('SamAccountName'), 'ACC');
  assert.equal(fieldType('actor.user.email_addr'), 'EMAIL');
});
