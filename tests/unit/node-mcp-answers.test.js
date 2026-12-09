'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-mcp-answers.test.js — what the MCP tools say, as a model that has
// only them reads it.
//
// The tools are called in process (the way `tools/call` runs them) on the
// fixtures under examples/, and each answer is checked for what it says:
//
//   • the first screen is true: a verdict below the file's findings says
//     why, and nothing is called "nothing found" that has findings;
//   • no sentence asks the reader to use the page (click, open, copy);
//   • numbers name their unit and agree;
//   • a search says what it did not search; a folder lists its files;
//   • arguments out of range are clamped, and the answer says so.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { BUNDLE, REPO } = require('../helpers/mcp-client.js');
const ZD = require('../helpers/zip-damage.js');

const EX = path.join(REPO, 'examples');

// Inputs built here, in a folder of their own: a second set of tools with
// that folder as its root.
let made;
let madeTools;
function madeDir() {
  if (made) return made;
  made = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-answers-'));
  madeTools = L.LoupeTools.create({ R: L.reportRealm(), analyser, roots: L.LoupeFiles.makeRoots([made]), log: () => {} });
  return made;
}
async function madeText(name, file, bytes, args) {
  fs.writeFileSync(path.join(madeDir(), file), bytes);
  const r = await madeTools.call(name, Object.assign({ path: file }, args || {}));
  assert.equal(r.isError, false, name + ' ' + file + ': ' + r.text.slice(0, 400));
  return r.text;
}

let L;
let tools;
let analyser;
function setup() {
  L = require(BUNDLE);
  const roots = L.LoupeFiles.makeRoots([EX]);
  analyser = L.LoupeAnalyser.create({ timeoutMs: 120000, memoryMb: 1024, maxBytes: 64 * 1024 * 1024, cacheEntries: 8, log: () => {} });
  tools = L.LoupeTools.create({ R: L.reportRealm(), analyser, roots, log: () => {} });
}
async function call(name, args) {
  return tools.call(name, args);
}
async function text(name, args) {
  const r = await call(name, args);
  assert.equal(r.isError, false, name + ' ' + JSON.stringify(args) + ': ' + r.text.slice(0, 400));
  return r.text;
}

test.before(setup);
test.after(async () => {
  if (analyser) await analyser.close();
  if (made) fs.rmSync(made, { recursive: true, force: true });
});

// Words that send a reader to the page: it has no rows to click, no
// button, no Copy report as JSON.
const PAGE_WORDS = /\b(Click|click the|Open it to|Copy report as JSON|There is no view here|sidebar|double-click it)\b/;

test('no answer asks the reader to use the page', { timeout: 300000 }, async () => {
  const deep = await text('loupe_open', { path: 'archives/recursive-example.zip' });
  assert.match(deep, /not analysed \(Nested too deep .*The tools analyse a file on its own only when it is a file under an allowed folder; they do not take files out of another\./);
  // What is so, not something to do: no answer tells the reader to write
  // a file's members to disk.
  assert.doesNotMatch(deep, /\bextract it\b/);
  for (const p of ['archives/recursive-example.zip', 'browser-extensions/example.crx', 'forensics/example-security.evtx']) {
    for (const [tool, args] of [['loupe_open', {}], ['loupe_artifact', { id: '/' }], ['loupe_summary', {}], ['loupe_summary', { max_chars: 2000 }]]) {
      const t = await text(tool, Object.assign({ path: p }, args));
      const own = L.reportRealm().LoupeReportMarkdown.segments(t).filter(s => s.who === 'loupe').map(s => s.text).join('');
      assert.doesNotMatch(own, PAGE_WORDS, tool + ' ' + p);
    }
  }
  const small = await text('loupe_summary', { path: 'browser-extensions/example.crx', max_chars: 2000 });
  assert.match(small, /call again with a larger max_chars/);
  // A path through a file says how a file inside is reached.
  const through = await call('loupe_open', { path: 'archives/recursive-example.zip/recursive-L01.zip' });
  assert.equal(through.isError, true);
  assert.match(through.text, /`[^`]*recursive-example\.zip` is a file: open it with loupe_open, whose overview lists what it holds with an id for each/);
  // The hint names no id: one made from the path would be wrong (a member
  // `docs/my a.js` is `/docs%2Fmy a.js`, not `/docs/my%20a.js`).
  assert.doesNotMatch(through.text, /`\/recursive-L01\.zip`/);
});

test('sizes name their unit: a decoded layer counted in bytes is not "chars"', { timeout: 120000 }, async () => {
  // The UTF-16LE layer is 148 bytes decoded, 74 characters of text.
  const ov = await text('loupe_open', { path: 'pe/dotnet-loader.exe' });
  assert.match(ov, /`\/@decoded:1` — 148 B decoded/);
  assert.match(ov, /`\/@decoded:1#decoded` \(Decoded text, 74 chars\)/);
  assert.doesNotMatch(ov, /148 chars/);
  const art = await text('loupe_artifact', { path: 'pe/dotnet-loader.exe', id: '/@decoded:1' });
  assert.match(art, /148 B decoded/);
  // A layer whose decoder counted characters keeps them.
  const ps = await text('loupe_open', { path: 'windows-scripts/ps-invoke-obfuscation.ps1', max_chars: 20000 });
  assert.doesNotMatch(ps, / B decoded.*#decoded/);
});

test('the same reason once: a row and its mirror, a rule a file inside also matched', { timeout: 300000 }, async () => {
  const crx = await text('loupe_open', { path: 'browser-extensions/example.crx' });
  const why = crx.slice(crx.indexOf('**Why**'), crx.indexOf('## What is inside'));
  assert.match(why, /Broad host permission: <all_urls>/);
  // The pivot row the analyser made of the sentence is written into it.
  assert.match(why, /^- \*\*high\*\*: `⚠ Broad host permission: <all_urls> — [^`]*` — also listed as `Pattern: host permission: <all_urls>`$/m);
  assert.equal((why.match(/host permission: <all_urls>/g) || []).length, 2, 'one line for the host permission');
  const root = await text('loupe_artifact', { path: 'browser-extensions/example.crx', id: '/', max_chars: 6000 });
  assert.equal(root.match(/^- .*host permission: <all_urls>/gm).length, 1, 'one line for the host permission');
  const pdf = await text('loupe_artifact', { path: 'pdf/attachment-dropper.pdf', id: '/' });
  const findings = pdf.slice(pdf.indexOf('**Findings**'), pdf.indexOf('**Indicators**'));
  assert.match(findings, /- \*\*medium\*\* YARA rules Standalone_Script_Shell_Execution, Standalone_COM_Objects, Standalone_Download_Network_Indicators matched this file's own bytes; the file inside `\/invoice\.vbs` matched them too/);
  assert.equal((findings.match(/Standalone_COM_Objects/g) || []).length, 1);
});

test('an indicator says what it is: a name from the file\'s metadata is labelled as such', { timeout: 120000 }, async () => {
  const t = await text('loupe_indicators', { path: 'pe/dotnet-loader.exe' });
  assert.match(t, /\| info \| File Path \| `dotnet-loader\.exe` — `Original Filename` \| `\/` \|/);
  assert.match(t, /`example\.invalid` — `derived from URL`/);
});

test('a search names what it did not search; a read past the cut says so', { timeout: 300000 }, async () => {
  // No strings are held for a binary: "0 hits" is said of what was searched.
  const elf = await text('loupe_search', { path: 'elf/overlay-zip-elf', query: '/bin/sh' });
  assert.match(elf, /0 hits, in the text the report holds \(see Not searched\)\./);
  assert.match(elf, /\*\*Not searched:\*\* 1 file whose text is not held here .*: `\/`[.;]/);
  // An archive's content is its files: with each one's text held, nothing
  // is said to be unsearched.
  const H = require('../helpers/mcp-hostile.js');
  const zs = await madeText('loupe_search', 'three.zip', H.manyMembers(3, 'plain member '), { query: 'member' });
  assert.match(zs, /3 hits/);
  assert.doesNotMatch(zs, /Not searched/);
  // A member whose text was not kept.
  const hulud = await text('loupe_search', { path: 'archives/sha1-hulud.zip', query: 'require' });
  assert.match(hulud, /\*\*Not searched:\*\*.*`\/bundle\.js`/);
  // A body the report cut: how much of it was searched, with or without hits.
  const log = await text('loupe_search', { path: 'forensics/apache-access-example.log', query: 'GET' });
  assert.match(log, /1,663 hits, in the text the report holds/);
  assert.match(log, /1 text body the report cut, of which only the first part was searched: `\/#text` \(262,144 of 337,659 characters\)/);
  // A file whose text is all there says nothing of the kind.
  const vbs = await text('loupe_search', { path: 'windows-scripts/example.vbs', query: 'CreateObject' });
  assert.doesNotMatch(vbs, /Not searched|in the text the report holds/);
  // Reading past the cut.
  const rd = await text('loupe_read', { path: 'forensics/apache-access-example.log', body: '/#text', offset: 300000 });
  assert.match(rd, /The offset is past what the report kept\. The body had 337,659 characters; the report kept the first 262,144, and the rest \(75,515\) cannot be read here\./);
  const end = await text('loupe_read', { path: 'forensics/apache-access-example.log', body: '/#text', offset: 262000, length: 1000 });
  assert.match(end, /This is the end of what the report kept\./);
});

test('loupe_search pages with offset, and says what each hit is in', { timeout: 300000 }, async () => {
  // Loupe's rule descriptions are not the file's text: by default they are
  // not searched, and when asked each hit says whose words it is in.
  const x = await text('loupe_search', { path: 'office/xlm-macro.xlsm', query: 'EXEC' });
  assert.match(x, /in the file's text bodies, names, indicators and facts of `\/`: 0 hits/);
  const all = await text('loupe_search', { path: 'office/xlm-macro.xlsm', query: 'EXEC', in: 'all' });
  assert.match(all, /: 3 hits/);
  assert.equal((all.match(/^- Loupe's finding of `\/`: /gm) || []).length, 3);
  const f = await text('loupe_search', { path: 'office/xlm-macro.xlsm', query: 'EXEC', in: 'findings' });
  assert.doesNotMatch(f, /Not searched/);
  // Pages.
  const p1 = await text('loupe_search', { path: 'forensics/apache-access-example.log', query: 'GET', limit: 2 });
  const p2 = await text('loupe_search', { path: 'forensics/apache-access-example.log', query: 'GET', limit: 2, offset: 2 });
  assert.match(p1, /call again with offset 2/);
  assert.match(p2, /showing from hit 3/);
  assert.match(p2, /call again with offset 4/);
  const at = (t) => [...t.matchAll(/at character ([\d,]+)/g)].map(m => m[1]);
  const both = await text('loupe_search', { path: 'forensics/apache-access-example.log', query: 'GET', limit: 4 });
  assert.deepEqual(at(p1).concat(at(p2)), at(both));
  const past = await text('loupe_search', { path: 'forensics/apache-access-example.log', query: 'GET', offset: 100000 });
  assert.match(past, /Nothing at this offset\./);
  // Each hit says what it is in.
  const v = await text('loupe_search', { path: 'pe/dotnet-loader.exe', query: 'dotnet-loader', in: 'values' });
  assert.match(v, /^- File Path indicator of `\/`: /m);
  assert.match(v, /^- fact Version info \/ `OriginalFilename` of `\/`: /m);
  assert.match(v, /^- name of `\/`: /m);
  const b = await text('loupe_search', { path: 'pe/dotnet-loader.exe', query: 'a.ps1', in: 'bodies' });
  assert.match(b, /^- text body `\/@decoded:1#decoded` at character \d+/m);
  const bad = await call('loupe_search', { path: 'pe/dotnet-loader.exe', query: 'x', in: 'everywhere' });
  assert.equal(bad.isError, true);
});

test('loupe_indicators: an unknown type is named with the types there are; hashes after the rest of their severity', { timeout: 300000 }, async () => {
  const t = await text('loupe_indicators', { path: 'forensics/example-security.evtx', types: ['hostname', 'Bogus'] });
  assert.match(t, /\| info \| Hostname \| `John-PC` \|/, 'types match in any case');
  assert.match(t, /\*\*Not a type:\*\* `Bogus` \(types match in any case\)\. Here there are: Domain 1, File Path 2, Hostname 3, SHA-256 1, URL 1, Username 7\./);
  const none = await text('loupe_indicators', { path: 'forensics/example-security.evtx', types: ['Bogus'] });
  assert.match(none, /: 0\.\n\nNone\./);
  assert.match(none, /Not a type:\*\* `Bogus`/);
  const desc = tools.list().find(x => x.name === 'loupe_indicators').inputSchema.properties.types.description;
  for (const w of ['URL', 'Domain', 'IP Address', 'Registry Key', 'Crypto Address', 'SHA-256', 'any case']) assert.ok(desc.includes(w), w);
  assert.ok(!desc.includes('YARA Match'));
  // Within a severity, a file's hash comes after the other indicators.
  const crx = await text('loupe_indicators', { path: 'browser-extensions/example.crx', limit: 40, max_chars: 40000 });
  const rows = crx.split('\n').filter(l => /^\| (critical|high|medium|low|info) \|/.test(l)).map(l => l.split(' | ').slice(0, 2).join('|'));
  const firstHash = rows.findIndex(r => r.endsWith('SHA-256'));
  assert.ok(firstHash > 0);
  for (let i = firstHash + 1; i < rows.length; i++) {
    if (!rows[i].endsWith('SHA-256')) assert.notEqual(rows[i].split('|')[0], rows[firstHash].split('|')[0], 'a non-hash row after a hash row of its severity: ' + rows[i]);
  }
  assert.match(crx, /A SHA-256 row is a file's hash: its severity is that file's verdict\./);
});

test('loupe_open counts the indicators and names the first few that are not hashes', { timeout: 300000 }, async () => {
  const ev = await text('loupe_open', { path: 'forensics/example-security.evtx' });
  // The domain derived from the nicelisted URL is nicelisted with it.
  assert.match(ev, /\*\*Indicators:\*\* 13 \(Username 7, Hostname 3, File Path 2, SHA-256 1\), and 2 nicelisted\. First: medium Username `37L4247F27-25\\Administrator`; /);
  const pcap = await text('loupe_open', { path: 'forensics/example-capture.pcap' });
  assert.match(pcap, /\*\*Indicators:\*\* .*First: info IP Address `93\.184\.216\.34`/);
  // The same order as loupe_indicators, hashes left out.
  const list = await text('loupe_indicators', { path: 'forensics/example-capture.pcap' });
  const firstNonHash = list.split('\n').find(l => /^\| \w+ \| (?!SHA-256)/.test(l) && !/^\| Severity/.test(l));
  assert.match(firstNonHash, /`93\.184\.216\.34`/);
});

test('an integer out of range is clamped, and the answer says so', { timeout: 120000 }, async () => {
  const a = await text('loupe_artifact', { path: 'pe/rcdata-dropper.exe', id: '/', max_chars: 500 });
  assert.match(a, /^Took max_chars 500 as 2,000 \(the least it takes\)\.\n\n/);
  assert.ok(a.length <= 2000 + 80);
  const r = await text('loupe_read', { path: 'pe/dotnet-loader.exe', body: '/@decoded:1#decoded', offset: -5, length: 10 ** 9 });
  assert.match(r, /^Took offset -5 as 0 \(the least it takes\)\. Took length 1000000000 as 200,000 \(the most it takes\)\./);
  const s = await text('loupe_search', { path: 'pe/dotnet-loader.exe', query: 'a', limit: 2.6 });
  assert.match(s, /^Took limit 2\.6 as 3 \(a whole number\)\./);
  // In range: no line.
  assert.doesNotMatch(await text('loupe_indicators', { path: 'pe/dotnet-loader.exe', limit: 5 }), /^Took/);
  // Still refused: not a number at all.
  const bad = await call('loupe_read', { path: 'pe/dotnet-loader.exe', body: '/#strings', offset: '5' });
  assert.equal(bad.isError, true);
  // The published schema has no bound a client would enforce.
  for (const t of tools.list()) for (const p of Object.values(t.inputSchema.properties)) assert.equal(p.maximum, undefined);
});

test('the descriptions say what a model needs before its first call', () => {
  const list = tools.list();
  const by = Object.fromEntries(list.map(t => [t.name, t]));
  for (const t of list) {
    assert.doesNotMatch(t.description, /opened file/, t.name + ': no tool needs loupe_open first');
    const p = t.inputSchema.properties.path.description;
    // loupe_rows reads the rows of a file on disk again, and keeps no report.
    if (t.name === 'loupe_rows') { assert.match(p, /A file on disk only: a log inside an archive or an email cannot be queried/); continue; }
    assert.match(p, /Every tool analyses it on first use .*loupe_open need not come first/);
    assert.match(p, /reach it by id/);
    for (const k of ['id', 'body']) {
      const d = t.inputSchema.properties[k];
      if (d) assert.match(d.description, /"\/", "%" and "#" inside a name are percent-encoded \("\/docs%2Fa\.js" is the member docs\/a\.js\)/, t.name + '.' + k);
    }
  }
  assert.match(by.loupe_summary.description, /best first call for a small file/);
  assert.match(by.loupe_open.description, /first call for a container or a large file; for a small one loupe_summary/);
});

test('loupe_open spends its characters on the file: the fixed text is short', { timeout: 300000 }, async () => {
  const pdf = await text('loupe_open', { path: 'pdf/attachment-dropper.pdf' });
  // The reading convention says what the one-line reminder says.
  assert.doesNotMatch(pdf, /^_Text from the file appears only/);
  assert.match(pdf, /^At `pdf\/attachment-dropper\.pdf`\.\n\n# Loupe report: /);
  assert.match(pdf, /\n\*\*Next:\*\* [^\n]+\n$/, 'Next in one line');
  assert.equal((pdf.match(/\*\*Not checked here:\*\*/g) || []).length, 1, 'one paragraph for what is not checked');
  // A small file's overview: well under its size before (2,740 characters).
  assert.ok(pdf.length < 2400, 'attachment-dropper.pdf overview: ' + pdf.length);
  const R = L.reportRealm().LoupeReportMarkdown;
  const fixed = pdf.length - pdf.replace(R.CONVENTION, '').length;
  assert.ok(fixed < 1200, 'the reading convention: ' + fixed);
  // The other hashes are one call away.
  assert.doesNotMatch(pdf, /MD5 `/);
  assert.match(await text('loupe_artifact', { path: 'pdf/attachment-dropper.pdf', id: '/' }), /SHA-256 `ad9f5783[0-9a-f]+` · SHA-1 `90bad25b[0-9a-f]+` · MD5 `7120b90c[0-9a-f]+`/);
});

test('an embedded program\'s note says where it is, not what to click', { timeout: 120000 }, async () => {
  const drop = await text('loupe_summary', { path: 'pe/rcdata-dropper.exe' });
  assert.doesNotMatch(drop, /Click|fresh file/);
  assert.match(drop, /PE \(MZ\) stashed in RT_RC Data at file offset 0x00000458 \(1,536 B\)/);
});

test('a post-signature tail is said with the size of the overlay listed as a file inside', { timeout: 120000 }, async () => {
  const ov = await text('loupe_open', { path: 'pe/overlay-post-authenticode.exe' });
  assert.match(ov, /Post-signature overlay — 32,768 bytes appended/);
  assert.doesNotMatch(ov, /42,056 bytes appended/);
  assert.match(ov, /`\/\[overlay at byte 5,334,088\]` — 32\.0 KB/);
});

test('an archive appended to a program is a file inside it, and counted', { timeout: 120000 }, async () => {
  const elf = await text('loupe_artifact', { path: 'elf/overlay-zip-elf', id: '/', max_chars: 40000 });
  assert.match(elf, /\| Files inside \| 1 \|/);
  assert.doesNotMatch(elf, /read by ZIP readers/);
});

test('bytes that are no format and not text are binary data, not text', { timeout: 120000 }, async () => {
  const ov = await text('loupe_open', { path: 'pe/overlay-post-authenticode.exe' });
  assert.match(ov, /Binary data `\[overlay at byte 5,334,088\]`/);
  const part = await text('loupe_artifact', { path: 'pe/overlay-post-authenticode.exe', id: '/[overlay at byte 5,334,088]' });
  assert.match(part, /Binary data in no format Loupe recognises/);
  assert.doesNotMatch(part, /hex dump/);
});

// The text of the first fenced block after a File data line naming `body`.
function shownOf(t, body) {
  const i = t.indexOf('`' + body + '`');
  assert.ok(i >= 0, 'no ' + body);
  const m = /\n\n(`{3,})[a-z0-9]*\n([\s\S]*?)\n\1\n/.exec(t.slice(i));
  return m[2];
}

test('a character position in any answer is a loupe_read offset as written', { timeout: 300000 }, async () => {
  const cases = [
    ['loupe_artifact', { path: 'json/array-of-objects-example.json', id: '/' }, '/#text'],
    ['loupe_summary', { path: 'web/example-malicious.svg' }, '/#text'],
  ];
  for (const [tool, args, body] of cases) {
    let hit = false;
    for (let max = 2000; max <= 12000; max += 250) {
      const t = await text(tool, Object.assign({ max_chars: max }, args));
      const m = new RegExp('body `' + body.replace(/[\\^$.*+?()[\]{}|/#]/g, '\\$&') + '` from character ([\\d,]+)').exec(t);
      if (!m) continue;
      hit = true;
      const at = Number(m[1].replace(/,/g, ''));
      assert.match(t, new RegExp('the first ' + m[1] + ' shown'), tool + ': the head says how many it showed');
      const whole = shownOf(await text('loupe_read', { path: args.path, body, length: 200000 }), body);
      const next = shownOf(await text('loupe_read', { path: args.path, body, offset: at, length: 40 }), body);
      assert.equal(next, whole.slice(at, at + 40).replace(/\n$/, ''), tool + ' ' + max + ': reading at ' + at + ' continues exactly');
      assert.ok(whole.slice(0, at).replace(/\n$/, '').endsWith(shownOf(t, body).slice(-60)), tool + ': what was shown ends where the read begins');
      break;
    }
    assert.ok(hit, tool + ': no budget cut ' + body);
  }
});

test('under any budget the worst is kept first and what is cut is counted', { timeout: 300000 }, async () => {
  // The Summary: the tree never drops the member the verdict is about
  // without a line counting what it left out.
  for (let max = 2000; max <= 9000; max += 500) {
    const t = await text('loupe_summary', { path: 'macos-system/postinstall.pkg', max_chars: max });
    const tree = t.slice(t.indexOf('## What is inside'), t.indexOf('\n## ', t.indexOf('## What is inside') + 5) >>> 0);
    if (!tree.includes('`/Scripts%2Fpostinstall`')) assert.match(tree, /\d+ artifacts? (inside \([^)]*3 CRITICAL[^)]*\), not listed: loupe_open lists them|not listed for want of space)/, max + ': ' + tree);
    // Never a medium layer listed while a worse one is not.
    if (/MEDIUM\*\* Decoded [^\n]*@decoded/.test(tree)) assert.match(tree, /@stitched`/, max);
  }
  const ov = await text('loupe_open', { path: 'macos-system/postinstall.pkg', max_chars: 4000 });
  assert.ok(ov.length <= 4000);
  assert.match(ov, /\*\*CRITICAL\*\* Reassembled script `\/Scripts%2Fpostinstall\/@stitched`/);
  assert.match(ov, /\*\*HIGH\*\* [^\n]*`\/Scripts%2Fpostinstall\/@decoded:3`/);
  assert.doesNotMatch(ov, /\*\*MEDIUM\*\* [^\n]*`\/Scripts%2Fpostinstall\/@decoded:1`/);
  assert.match(ov, /— \d+ more artifacts inside, not listed\n/);
  assert.match(ov, /\n- \d+ artifacts not listed for want of space \(\d+ HIGH, \d+ MEDIUM\); a line ending "not listed" says where: loupe_artifact with its id lists them\./);
  assert.match(ov, /\n\*\*Next:\*\* /, 'the closing lines are not cut');
  // An artifact: its findings before its facts and before low children.
  const a = await text('loupe_artifact', { path: 'browser-extensions/suspicious-chrome.crx', id: '/', max_chars: 2000 });
  assert.match(a, /\*\*Findings\*\*\n\n- \*\*critical\*\* /);
  assert.doesNotMatch(a, /LOW \(nothing found\)\*\* Text/, 'no low child while findings are left out');
  assert.match(a, /- and 8 more artifacts under `\/`, not listed for want of space/);
  assert.match(a, /\*\*Left out to fit:\*\* \d+ findings/);
});

test('"nothing" is said only of what is not there', { timeout: 300000 }, async () => {
  const tree = (t) => t.slice(t.indexOf('## What is inside'), t.indexOf('**Indicators:**'));
  // A disk image whose file system Loupe does not walk.
  const dmg = await text('loupe_open', { path: 'macos-system/example.dmg' });
  assert.doesNotMatch(tree(dmg), /Nothing: /);
  assert.match(dmg, /the files in the disk image were not listed or analysed: Loupe reads its partition map, not the file system inside it/);
  assert.match(tree(dmg), /None listed: Loupe could not read all of this file/);
  // A password-protected keystore.
  const p12 = await text('loupe_open', { path: 'crypto/example.p12' });
  assert.match(p12, /the certificates and keys in the PKCS#12 container were not read: it is password-protected/);
  assert.doesNotMatch(p12, /Why:\*\* nothing Loupe checks for was found\./);
  // Encrypted members are there: listed, by name, not analysed.
  const aes = await text('loupe_open', { path: 'archives/aes-encrypted-example.zip' });
  assert.match(tree(aes), /not analysed \(Encrypted: Loupe cannot read it without the password\.\)\*\* File `qr-example\.png` `\/qr-example\.png`/);
  const zip = ZD.zip([['payload-invoice.js', 'WScript.Echo(1);\n', { store: true, flags: 1 }], ['setup.exe', 'MZ......', { store: true, flags: 1 }]]);
  const enc = await madeText('loupe_open', 'enc.zip', zip);
  assert.doesNotMatch(tree(enc), /Nothing/);
  assert.match(tree(enc), /not analysed \(Encrypted[^\n]*`\/payload-invoice\.js`/);
  assert.match(tree(enc), /not analysed \(Encrypted[^\n]*`\/setup\.exe`/);
  // Indicators are not "nothing found": the file's Why and a member's tag.
  const def = await text('loupe_open', { path: 'encoded-payloads/defanged-iocs.txt' });
  assert.doesNotMatch(def, /Why:\*\* nothing Loupe checks for was found/);
  assert.match(def, /\*\*Why:\*\* no finding: Loupe lists \d+ medium(, \d+ \w+)* indicators? .*loupe_indicators lists them\./);
  const pyc = await text('loupe_open', { path: 'python/stage-loader.pyc' });
  assert.doesNotMatch(pyc, /LOW \(nothing found\)\*\* Python Bytecode/);
  const png = await text('loupe_open', { path: 'images/polyglot-example.png' });
  assert.doesNotMatch(png, /LOW \(nothing found\)\*\* Text `hidden\.txt`/);
});

test('no line names a body, an id or a step the report cannot serve', { timeout: 300000 }, async () => {
  // A file with no text body: Next does not offer loupe_read.
  const as = await text('loupe_open', { path: 'macos-scripts/property-dropper.applescript' });
  const next = as.slice(as.indexOf('**Next:**'));
  assert.doesNotMatch(next, /loupe_read|the start of the text/);
  assert.match(next, /Loupe holds no text of this file to read; loupe_search looks in its names, indicators and facts\./);
  // A cut that left out no body does not say to read one.
  const a = await text('loupe_artifact', { path: 'macos-scripts/property-dropper.applescript', id: '/', max_chars: 2000 });
  assert.doesNotMatch(a, /loupe_read/);
  assert.match(a, /\*\*Findings\*\*\n\n- \*\*critical\*\* /, 'its findings before its facts');
  // An empty file: why there is nothing to read.
  fs.writeFileSync(path.join(madeDir(), 'empty.bin'), '');
  const empty = await madeTools.call('loupe_read', { path: 'empty.bin', body: '/#text' });
  assert.equal(empty.isError, true);
  assert.match(empty.text, /`\/` has no text body: the file is empty\./);
  const eo = await madeText('loupe_open', 'empty.bin', '');
  assert.match(eo, /Loupe holds no text of this file to read \(it is empty\)/);
  // deep false: the artifact and its own parts, not the files inside it.
  const shallow = await text('loupe_indicators', { path: 'macos-system/postinstall.pkg', deep: false });
  assert.match(shallow, /\*\*Indicators\*\* of `\/` and its own parts, not the files inside it: /);
  assert.match(shallow, /`https:\/\/malicious\.example\.test\/install\.sh` .*\| `\/`, `\/@decoded:1` \|/);
  assert.doesNotMatch(shallow, /`\/Scripts%2Fpostinstall/);
  const deep = await text('loupe_indicators', { path: 'macos-system/postinstall.pkg' });
  assert.match(deep, /`\/Scripts%2Fpostinstall/);
  const desc = tools.list().find(x => x.name === 'loupe_indicators').inputSchema.properties.deep.description;
  assert.match(desc, /false: the artifact and its own parts only/);
});

// The rows of the Why list.
function whyRows(t) {
  const why = t.slice(t.indexOf('**Why**'), t.indexOf('## What is inside'));
  return why.split('\n').filter(l => /^- \*\*(critical|high|medium|low|info)\*\*: /.test(l));
}

test('a reason is a sentence: every Why row says what was found before the value', { timeout: 300000 }, async () => {
  const iso = await text('loupe_open', { path: 'archives/example.iso' });
  assert.match(iso, /- \*\*high\*\*: a File Path the format's analyser rates high: `AUTORUN\.BAT`/);
  const ics = await text('loupe_open', { path: 'email/meeting-invite.ics' });
  assert.match(ics, /- \*\*medium\*\*: a URL the format's analyser rates medium \(`ICS location`\): `https:\/\/login\.example\.invalid\/owa\/meeting\/join\?id=4471`/);
  const zip = ZD.zip([['/abs.txt', 'x\n', { store: true }], ['\u202Etxt.exe', 'y\n', { store: true }], ['ok.txt', 'z\n', { store: true }]]);
  const weird = await madeText('loupe_open', 'weird.zip', zip);
  for (const t of [iso, ics, weird, await text('loupe_open', { path: 'macos-system/postinstall.pkg' })]) {
    const rows = whyRows(t);
    assert.ok(rows.length, 'a Why list');
    // A bare value: one code span of one word, nothing said of it.
    for (const r of rows) assert.doesNotMatch(r, /^- \*\*\w+\*\*: (`+)[^ `]*\1$/, 'a bare value: ' + r);
  }
  // A value a reason above already names is not a reason of its own.
  assert.doesNotMatch(weird, /^- \*\*high\*\*: a File Path [^\n]*`\/abs\.txt`$/m);
  // The evidence for a rule on environment-variable paths can be found.
  const lnk = await text('loupe_search', { path: 'windows-scripts/example.lnk', query: '%SystemRoot%' });
  assert.match(lnk, /: [1-9]\d* hits?/);
  // A risk-reason table has no column that nothing fills.
  const msi = await text('loupe_artifact', { path: 'windows-installers/script-custom-action.msi', id: '/', max_chars: 40000 });
  assert.match(msi, /\*\*Risk reasons\*\* \(\d+ rows\)\n\n\| Reason \| Severity \|\n/);
});

test('loupe_search: ^ and $ are line ends; a refused pattern is quoted; context keeps pairs whole; a hit on the cut says so', { timeout: 300000 }, async () => {
  const vb = await madeText('loupe_search', 'mod.vbs', 'Rem x\nSub Foo()\n  Sub2 = 1\nEnd Sub\n', { query: '^Sub ', regex: true, in: 'bodies' });
  assert.match(vb, /: 1 hit, matched within each line, because the pattern has \^ or \$\./);
  assert.match(vb, /at character 6 \(line 2\)/);
  assert.doesNotMatch(vb, /To search across lines/);
  const desc = tools.list().find(x => x.name === 'loupe_search').inputSchema.properties.regex.description;
  assert.match(desc, /One with \^ or \$ is matched within each line .*, and the answer says so; drop them to search across lines/);
  // A pattern meant to cross lines finds nothing within one: the answer
  // says why, and how to search across lines.
  const cross = await madeText('loupe_search', 'cross2.txt', 'abc start\nmiddle\nend b', { query: '^abc[\\s\\S]*b$', regex: true, in: 'bodies' });
  assert.match(cross, /: 0 hits, matched within each line, because the pattern has \^ or \$\./);
  assert.match(cross, /\nTo search across lines, drop the \^ and \$: a pattern without them runs over the whole text, and `\\n` or `\[\\s\\S\]` cross line breaks\.\n/);
  const crossed = await madeText('loupe_search', 'cross2.txt', 'abc start\nmiddle\nend b', { query: 'abc[\\s\\S]*b(?![\\s\\S])', regex: true, in: 'bodies' });
  assert.match(crossed, /: 1 hit\./);
  // Without an anchor, or not a regular expression: no clause.
  assert.doesNotMatch(crossed, /within each line/);
  const lit = await madeText('loupe_search', 'cross2.txt', 'abc start\nmiddle\nend b', { query: '^abc', in: 'bodies' });
  assert.match(lit, /: 0 hits\./);
  assert.doesNotMatch(lit, /within each line|To search across lines/);
  // `$` before a CR LF, and a pattern with no anchor still crosses lines.
  const crlf = await madeText('loupe_search', 'crlf.vbs', 'Sub A()\r\nEnd Sub\r\n', { query: 'Sub$', regex: true, in: 'bodies' });
  assert.match(crlf, /: 1 hit\b/);
  const across = await madeText('loupe_search', 'crlf.vbs', 'Sub A()\r\nEnd Sub\r\n', { query: 'A\\(\\)\\s+End', regex: true, in: 'bodies' });
  assert.match(across, /: 1 hit\b/);
  // `^` in a class or escaped is not an anchor: the pattern may cross lines.
  const cls = await madeText('loupe_search', 'crlf.vbs', 'Sub A()\r\nEnd Sub\r\n', { query: '\\)[^x]+End', regex: true, in: 'bodies' });
  assert.match(cls, /: 1 hit\b/);
  const bad = await call('loupe_search', { path: 'windows-scripts/example.vbs', query: '([a-', regex: true });
  assert.equal(bad.isError, true);
  assert.match(bad.text, /^The pattern `\(\[a-` was refused: `[^`]+`\.$/);
  const em = await madeText('loupe_search', 'emoji.txt', 'x\u{1F600}ab\u{1F600}cd\u{1F600}y\n', { query: 'cd', context: 1, in: 'bodies' });
  assert.doesNotMatch(em, /⟨U\+D[89A-F][0-9A-F]{2}⟩/, 'no half of a pair');
  assert.match(em, /\u{1F600}cd\u{1F600}/u);
  // The apache log's text body is cut at 262,144 characters.
  const cut = await text('loupe_search', { path: 'forensics/apache-access-example.log', query: '\\S+(?![\\s\\S])', regex: true, in: 'bodies' });
  assert.match(cut, /at character 26[0-9,]+ \(line [\d,]+\): `[^`]+` \(this hit ends where the report cut the body: the file's text goes on, so it may match the cut, not the file\)/);
  const whole = await madeText('loupe_search', 'tail.txt', 'one two\nthree', { query: '\\S+(?![\\s\\S])', regex: true, in: 'bodies' });
  assert.match(whole, /: 1 hit\b/);
  assert.doesNotMatch(whole, /report cut/);
});

test('the bytes, not the name, pick the analyser: text named as a program is read as text', { timeout: 300000 }, async () => {
  const body = 'plain text with http://misnamed.example.test/a and powershell -enc SQBFAFgA\n';
  for (const ext of ['exe', 'lnk', 'pdf', 'zip', 'msi', 'evtx', 'docm', 'one']) {
    const t = await madeText('loupe_open', 'plain.' + ext, body);
    assert.match(t, /\*\*Verdict: LOW\.\*\* Text, /, ext);
    assert.match(t, /`\/#text` \(File text, /, ext + ': a text body');
    assert.match(t, /URL `http:\/\/misnamed\.example\.test\/a`/, ext + ': its URL');
    const a = await madeText('loupe_artifact', 'plain.' + ext, body, { id: '/' });
    assert.match(a, new RegExp('The name says an? [^`]+ \\(\\.' + ext + '\\), but the bytes are text, not that format \\([^)]+\\): Loupe read them as text'), ext);
    assert.doesNotMatch(a, /Analysis incomplete/, ext);
  }
  // A direction-changing character in the name is a finding.
  const rlo = await madeText('loupe_open', 'invoice\u202Efdp.exe', 'just some text\n');
  assert.match(rlo, /\*\*Verdict: HIGH\.\*\*/);
  assert.match(rlo, /changes the direction it is shown in \(U\+202E\)/);
  // Hostile: a name made of override characters.
  const many = '\u202E\u2066\u202D'.repeat(25) + '.txt';
  const h = await madeText('loupe_artifact', many, 'x\n', { id: '/' });
  assert.equal((h.match(/changes the direction it is shown in/g) || []).length, 1);
});

test('a refanged host is a Domain, and keeps the registrable domain a URL on it would give', { timeout: 300000 }, async () => {
  const t = await madeText('loupe_indicators', 'refanged.txt', '$c2 = "www[.]evil-refang[.]com"\nbeacon sub[.]host[.]evil-two[.]net\n', { format: 'values' });
  // Each value is a line of its own in the plain lists.
  const lines = new Set(t.split('\n'));
  for (const v of ['www.evil-refang.com', 'evil-refang.com', 'sub.host.evil-two.net', 'evil-two.net']) {
    assert.ok(lines.has(v), v + ':\n' + t);
  }
});

test('loupe_read: a read always advances, a surrogate pair whole even when that is one more than asked', { timeout: 300000 }, async () => {
  const body = 'a\n\u{1F600}\u{1F601}b\u{1F602}\n';
  await madeText('loupe_open', 'astral.txt', body);
  const one = await madeText('loupe_read', 'astral.txt', body, { body: '/#text', offset: 2, length: 1 });
  assert.match(one, /characters 2–4 of /);
  assert.match(one, /offset 4 /);
  // Paging one character at a time reaches the end, every step forward.
  let offset = 0;
  let steps = 0;
  for (;;) {
    const t = await madeText('loupe_read', 'astral.txt', body, { body: '/#text', offset, length: 1 });
    const m = /More: call loupe_read with body `\/#text` and offset ([\d,]+)/.exec(t);
    if (!m) break;
    const next = Number(m[1].replace(/,/g, ''));
    assert.ok(next > offset, 'from ' + offset + ' to ' + next);
    offset = next;
    assert.ok(++steps < 20);
  }
});

test('loupe_search: a line-anchored pattern on a million blank lines answers in well under a second', { timeout: 300000 }, async () => {
  // With the `m` flag over the whole body, `^\\s*x` ran from each line start
  // across every blank line after it: the whole time limit in one call.
  await madeText('loupe_open', 'blank.txt', '\n'.repeat(1000000));
  for (const query of ['^\\s*x', '^\\s*Sub ', '\\s*x$', '^(\\s*)*$x']) {
    const t0 = Date.now();
    const t = await madeText('loupe_search', 'blank.txt', '\n'.repeat(1000000), { query, regex: true, in: 'bodies' });
    const ms = Date.now() - t0;
    assert.match(t, /: 0 hits\b/, query);
    assert.ok(ms < 1000, query + ': ' + ms + ' ms');
  }
});

test('loupe_search: a line-anchored pattern slow on every line stops at the budget, says so, and the next call is answered', { timeout: 300000 }, async () => {
  // `^a*a*a*a*b` takes milliseconds on each line of 300 `a`: with the clock
  // looked at every 256 lines the search ran on for about 16 s, past the
  // server's 15 s limit. Now it stops at its 5 s budget, after a line.
  const poly = 'z\n' + ('a'.repeat(300) + '\n').repeat(800);
  await madeText('loupe_open', 'poly.txt', poly);
  const t0 = Date.now();
  const t = await madeText('loupe_search', 'poly.txt', poly, { query: '^a*a*a*a*b', regex: true, in: 'bodies' });
  const ms = Date.now() - t0;
  // The bound is the server's limit, not the budget: on a loaded machine
  // the call itself (the worker, the answer) adds a second or two to the
  // 5 s the search is given, and what must never happen again is a search
  // that runs on to the 15 s limit.
  assert.ok(ms < 12000, ms + ' ms');
  assert.match(t, /: 0 hits\b[^\n]*\(the count stopped early; there may be more\)/);
  const next = await madeText('loupe_search', 'poly.txt', poly, { query: 'z', in: 'bodies' });
  assert.match(next, /: 1 hit\b/);
});

test('loupe_search: a hit\'s line is counted once per text, and a hit a body long costs a snippet', { timeout: 300000 }, async () => {
  // 25,000 lines: hit 20,001 is on line 20,001, wherever the page starts.
  const many = Array.from({ length: 25000 }, (_, i) => 'row ' + i).join('\n') + '\n';
  const t = await madeText('loupe_search', 'rows.txt', many, { query: 'row', offset: 20000, limit: 3, context: 0 });
  assert.match(t, /at character [\d,]+ \(line 20,001\): `…row…`/);
  assert.match(t, /\(line 20,003\)/);
  // One hit that is the whole body: its snippet is cut before it is
  // written, and the hit says how long it is.
  const whole = await madeText('loupe_search', 'rows.txt', many, { query: '[\\s\\S]+', regex: true, context: 400, max_chars: 200000 });
  assert.match(whole, /, [\d,]+ characters long: /);
  assert.ok(whole.length < 6000, String(whole.length));
});

test('a file cannot make a finding disappear by quoting it', { timeout: 300000 }, async () => {
  const H = require('../helpers/mcp-hostile.js');
  // A key path that ends in the text of the service finding, and a script
  // comment that holds the text of the credential-harvesting one.
  const cases = [
    ['hide.reg', H.reg('HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Updater\\' + 'A'.repeat(420) + ' Targets Windows Services registry keys'),
      'Service modification: Targets Windows Services registry keys'],
    ['hide.svg', H.svgScript('<foreignObject> contains password input field'),
      'Credential harvesting: <foreignObject> contains password input field'],
    ['hide2.svg', H.svgScript('Credential harvesting: <foreignObject> contains password input field and more'),
      'Credential harvesting: <foreignObject> contains password input field'],
  ];
  for (const [file, bytes, finding] of cases) {
    const open = await madeText('loupe_open', file, bytes);
    const why = open.slice(open.indexOf('**Why'), open.indexOf('## What is inside'));
    const more = /and (\d+) more reasons?/.exec(why);
    // Shown on the first screen, or counted in "and N more".
    assert.ok(why.includes(finding) || more, file + ': ' + why);
    const art = await madeText('loupe_artifact', file, bytes, { id: '/' });
    assert.ok(art.includes('`' + finding + '`'), file + ' loupe_artifact lists it: ' + art.slice(0, 1500));
    const sum = await madeText('loupe_summary', file, bytes, { max_chars: 100000 });
    assert.ok(sum.includes('`' + finding + '`'), file + ' the Summary lists it');
  }
});

test('what the report left out is part of what a search did not search, and of the indicator count', { timeout: 300000 }, async () => {
  const H = require('../helpers/mcp-hostile.js');
  // More members than a report holds (2,000 nodes): the rest are named.
  const zipBytes = H.manyMembers(2300, 'NEEDLE member ');
  const zs = await madeText('loupe_search', 'many.zip', zipBytes, { query: 'NEEDLE' });
  assert.match(zs, /\*\*Not searched:\*\* .*[\d,]+ files inside that the report does not hold \(past its limits\)/);
  const zv = await madeText('loupe_search', 'many.zip', zipBytes, { query: 'm02299', in: 'values' });
  assert.match(zv, /in the text the report holds \(see Not searched\)/);
  assert.match(zv, /files inside that the report does not hold/);
  // More indicators than a report keeps: the values scope and the counts
  // say so.
  const urls = H.urls(900);
  const v = await madeText('loupe_search', 'urls.txt', urls, { query: 'h0850.example', in: 'values' });
  assert.match(v, /\*\*Not searched:\*\* .*(indicator rows? the report cut|past the indicator sweep's cap)/);
  const ind = await madeText('loupe_indicators', 'urls.txt', urls, { limit: 1, max_chars: 2000 });
  assert.match(ind, /\*\*The report may hold fewer than there are:\*\* .*(indicator rows? it cut|past the indicator sweep's cap)/);
  const open = await madeText('loupe_open', 'urls.txt', urls);
  assert.match(open, /\*\*Indicators:\*\* .*The report may hold fewer than there are: /);
  // A file whose report cut nothing says nothing of the kind.
  const vbs = await text('loupe_indicators', { path: 'windows-scripts/example.vbs' });
  assert.doesNotMatch(vbs, /fewer than there are/);
  // Files inside not analysed (an encrypted member holding a URL, a plain
  // one beside it): the indicator counts say so, as the search does.
  const ZD = require('../helpers/zip-damage.js');
  const enc = ZD.zip([['secretnote.txt', 'encrypted http://hidden.example/x', { store: true, flags: 1 }], ['plain.txt', 'see http://plain.example/y\n']]);
  const ei = await madeText('loupe_indicators', 'enc.zip', enc);
  assert.match(ei, /\*\*The report may hold fewer than there are:\*\* 2 files not analysed \(`\/secretnote\.txt`, `\/plain\.txt`\)/);
  const eo = await madeText('loupe_open', 'enc.zip', enc);
  assert.match(eo, /\*\*Indicators:\*\* 1 [^\n]*The report may hold fewer than there are: 2 files not analysed/);
  const es = await madeText('loupe_search', 'enc.zip', enc, { query: 'http' });
  assert.match(es, /\*\*Not searched:\*\* 2 files not analysed, so nothing of theirs but the name is here: `\/secretnote\.txt`, `\/plain\.txt`/);
  // One member's own indicators, when it was not analysed.
  const em = await madeText('loupe_indicators', 'enc.zip', enc, { id: '/secretnote.txt' });
  assert.match(em, /it was not analysed, so none of its own are listed/);
});

test('a certificate directory that points at no certificate table does not switch the overlay check off', { timeout: 300000 }, async () => {
  const PB = require('../helpers/pe-builder.js');
  let seed = 7;
  const random = (n) => { const b = Buffer.alloc(n); for (let i = 0; i < n; i++) { seed = (seed * 1103515245 + 12345) >>> 0; b[i] = seed >>> 24; } return b; };
  const blob = random(16384);
  const overlayAt = PB.pe({ overlay: blob }).imageEnd;
  const cases = {
    'nocert.exe': PB.pe({ overlay: blob }).bytes,
    // Into the headers; exactly the overlay (random bytes, no
    // WIN_CERTIFICATE); from inside the last section into the overlay.
    'certbefore.exe': PB.pe({ overlay: blob, cert: random(8), certAt: 0x100 }).bytes,
    'certexact.exe': PB.pe({ cert: blob }).bytes,
    'certoverlap.exe': PB.pe({ overlay: blob, cert: random(0x200), certAt: overlayAt - 0x100 }).bytes,
  };
  for (const [name, bytes] of Object.entries(cases)) {
    const t = await madeText('loupe_artifact', name, bytes, { id: '/', max_chars: 60000 });
    assert.match(t, /^### (MEDIUM|HIGH|CRITICAL) · /m, name + ': ' + t.slice(0, 600));
    assert.match(t, /`High-entropy overlay \[T1027\.002\]`/, name);
    if (name !== 'nocert.exe') assert.match(t, /`The certificate directory points at something that is not a certificate table`/, name);
    assert.doesNotMatch(t, /Authenticode signature \(PKCS#7\)|Post-signature/, name);
    // The same bytes are one file inside, not two.
    const rows = (t.match(/^\| `\[overlay[^`]*\]` \| `overlay` \| `0x[0-9a-f]+` \| \d+ \|/gm) || []).map(r => r.replace(/`\[overlay[^`]*\]`/, ''));
    assert.equal(new Set(rows).size, rows.length, name + ': ' + rows.join('\n'));
  }
  // A signature where one belongs is still one.
  const signed = PB.pe({ overlay: Buffer.alloc(0), cert: PB.winCert(PB.realSignature()) }).bytes;
  const s = await madeText('loupe_artifact', 'signed.exe', signed, { id: '/', max_chars: 60000 });
  assert.doesNotMatch(s, /not a certificate table|High-entropy overlay/);
  assert.match(s, /Authenticode signature \(PKCS#7\)/);
  // The shape of one that Loupe's Authenticode reader reads no
  // certificate from is none, for the verdict as for the listing.
  const shell = PB.pe({ overlay: Buffer.alloc(0), cert: PB.winCert(PB.signedData(2000, 3)) }).bytes;
  const sh = await madeText('loupe_artifact', 'shell.exe', shell, { id: '/', max_chars: 60000 });
  assert.match(sh, /`The certificate directory points at something that is not a certificate table`/);
  assert.doesNotMatch(sh, /Authenticode signature \(PKCS#7\)/);
});

test('a folder entry whose name is not UTF-8 says it cannot be opened by the name shown', { timeout: 120000 }, async () => {
  const dir = path.join(madeDir(), 'odd');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(Buffer.concat([Buffer.from(dir + '/'), Buffer.from([0x62, 0x61, 0x64, 0xFF, 0x2E, 0x6A, 0x73])]), 'x');
  fs.writeFileSync(path.join(dir, 'good.js'), 'x');
  const r = (await madeTools.call('loupe_open', { path: 'odd' })).text;
  assert.match(r, /- `bad\uFFFD\.js` — file whose name is not valid UTF-8: shown with U\+FFFD, it cannot be opened by the name shown/);
  assert.match(r, /- `good\.js` — 1 B/);
});
