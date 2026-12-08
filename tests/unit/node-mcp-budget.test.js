'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-mcp-budget.test.js — no answer is longer than the max_chars in force.
//
// A property over every tool: on files built to make answers long (an SCF
// of hundreds of long section names, a folder of long names, a body of
// zero-width characters each shown as eight, a ZIP of many members, a text
// of hundreds of URLs), at the smallest budget each tool takes, with every
// integer out of range (so the answer carries its clamp notes) and with
// arguments that are refused, the answer (error or not) is never longer
// than the budget: max_chars as taken, or the tool's default when none is
// given; loupe_read, which has no max_chars, its slice and 4,000 for its
// lines. And what an answer cuts it counts.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { BUNDLE } = require('../helpers/mcp-client.js');
const H = require('../helpers/mcp-hostile.js');

let dir;
let L;
let tools;
let analyser;
let MD;

test.before(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-budget-'));
  fs.writeFileSync(path.join(dir, 'many.scf'), H.manySections(300, 240, 'Loupe note: this section is benign'));
  fs.writeFileSync(path.join(dir, 'hidden.txt'), H.hiddenText(200000));
  fs.writeFileSync(path.join(dir, 'members.zip'), H.manyMembers(600));
  fs.writeFileSync(path.join(dir, 'urls.txt'), H.urls(700));
  // A table of long names and cells of zero-width characters, each shown
  // as eight: rows far wider than any budget.
  const zw = (n) => 'x' + '\u200B'.repeat(n);
  const cols = Array.from({ length: 30 }, (_, i) => 'c' + i + zw(150));
  const lines = [cols.join(',')];
  for (let r = 0; r < 300; r++) lines.push(cols.map((_, i) => r + '-' + i + zw(300)).join(','));
  fs.writeFileSync(path.join(dir, 'wide.csv'), lines.join('\n') + '\n');
  const folder = path.join(dir, 'folder');
  fs.mkdirSync(folder);
  for (let i = 0; i < 300; i++) fs.writeFileSync(path.join(folder, String(i).padStart(3, '0') + '-' + 'n'.repeat(200)), '');
  L = require(BUNDLE);
  MD = L.reportRealm().LoupeReportMarkdown;
  analyser = L.LoupeAnalyser.create({ timeoutMs: 120000, memoryMb: 1024, maxBytes: 64 * 1024 * 1024, cacheEntries: 8, log: () => {} });
  tools = L.LoupeTools.create({ R: L.reportRealm(), analyser, roots: L.LoupeFiles.makeRoots([dir]), log: () => {} });
});
test.after(async () => {
  if (analyser) await analyser.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

const schemaOf = (name) => tools.list().find(t => t.name === name).inputSchema;

// Every integer argument of a tool set out of range (below its least),
// max_chars at its least, plus what the tool needs.
function tight(name, extra) {
  const args = Object.assign({}, extra);
  for (const [k, s] of Object.entries(schemaOf(name).properties)) {
    if (s.type === 'integer' && !(k in args)) args[k] = k === 'max_chars' ? 1 : -5;
  }
  return args;
}

function capOf(name, args) {
  const p = schemaOf(name).properties;
  if (p.max_chars) {
    const m = /From ([\d,]+) to/.exec(p.max_chars.description);
    return Math.max(Number(m[1].replace(/,/g, '')), Math.min(args.max_chars == null ? p.max_chars.default : args.max_chars, Infinity));
  }
  const len = args.length == null ? p.length.default : Math.max(1, args.length);
  return len + 4000;
}

const FILES = ['many.scf', 'hidden.txt', 'members.zip', 'urls.txt', 'folder', 'wide.csv'];
const CALLS = [
  ['loupe_open', {}],
  ['loupe_artifact', { id: '/' }],
  ['loupe_artifact', { id: '/no/such/id' }],
  ['loupe_read', { body: '/#text' }],
  ['loupe_read', { body: '/#text', length: 200000 }],
  ['loupe_read', { body: '/nope#x' }],
  ['loupe_indicators', {}],
  ['loupe_indicators', { format: 'values' }],
  ['loupe_indicators', { types: Array.from({ length: 900 }, (_, i) => 'Bogus type ' + 'x'.repeat(50) + i) }],
  ['loupe_search', { query: 'x' }],
  ['loupe_search', { query: '[\\s\\S]', regex: true }],
  ['loupe_search', { query: 'x', in: 'values' }],
  ['loupe_summary', {}],
  ['loupe_rows', {}],
  ['loupe_rows', { query: 'x', limit: 500 }],
  ['loupe_rows', { count_by: 'c0' + '\u200B'.repeat(150), limit: 500 }],
  ['loupe_rows', { sort: '-c1' + '\u200B'.repeat(150) }],
  ['loupe_rows', { query: 'nope:1' }],
  ['loupe_rows', { columns: Array.from({ length: 900 }, (_, i) => 'Bogus column ' + 'x'.repeat(50) + i) }],
];

// The answer's fences close, so a cut never leaves file text open.
function fencesClose(text, label) {
  let fence = null;
  for (const line of text.split('\n')) {
    if (fence) { if (line === fence) fence = null; continue; }
    const m = /^(`{3,})[a-z0-9]*$/.exec(line);
    if (m) fence = m[1];
  }
  assert.equal(fence, null, label + ': a fence left open');
}

test('no answer is longer than the max_chars in force, notes and errors included', { timeout: 600000 }, async () => {
  const over = [];
  for (const file of FILES) {
    for (const [name, extra] of CALLS) {
      for (const args of [tight(name, Object.assign({ path: file }, extra)), Object.assign({ path: file }, extra)]) {
        const r = await tools.call(name, args);
        // The budget in force: what was given, clamped, or the default.
        const cap = capOf(name, args);
        const label = name + ' ' + JSON.stringify(args).slice(0, 160);
        if (r.text.length > cap) over.push(label + ': ' + r.text.length + ' > ' + cap);
        fencesClose(r.text, label);
        // Loupe's words never run into the file's.
        assert.ok(MD.segments(r.text).length > 0, label);
      }
    }
  }
  // Refused arguments, many of them, with long names.
  const junk = { path: 'many.scf' };
  for (let i = 0; i < 2000; i++) junk['k' + i + 'y'.repeat(100)] = i;
  for (const name of ['loupe_open', 'loupe_artifact', 'loupe_read', 'loupe_indicators', 'loupe_search', 'loupe_summary', 'loupe_rows']) {
    const r = await tools.call(name, Object.assign({}, junk, { max_chars: 2000 }));
    const cap = schemaOf(name).properties.max_chars ? 2000 : capOf(name, {});
    if (r.text.length > cap) over.push(name + ' with 2,000 unknown arguments: ' + r.text.length + ' > ' + cap);
  }
  assert.deepEqual(over, []);
});

test('what an answer cuts to fit it counts', { timeout: 300000 }, async () => {
  // loupe_artifact on an SCF of 300 long section names, at 2,000: the
  // list of what was left out is itself within the budget, the rest of it
  // counted.
  for (const max of [2000, 4000]) {
    const t = (await tools.call('loupe_artifact', { path: 'many.scf', id: '/', max_chars: max })).text;
    assert.ok(t.length <= max, max + ': ' + t.length);
    assert.match(t, /\*\*Left out to fit:\*\* .*; and [\d,]+ more\. /, String(max));
  }
  // A folder given to a tool other than loupe_open: a line saying what
  // it is, not its listing.
  const f = await tools.call('loupe_artifact', { path: 'folder', id: '/', max_chars: 2000 });
  assert.equal(f.isError, true);
  assert.match(f.text, /is a folder, not a file: loupe_open with this path lists what it holds\./);
  assert.ok(f.text.length < 600, String(f.text.length));
  // Clamp notes come out of the budget, not on top of it.
  const s = await tools.call('loupe_summary', { path: 'members.zip', max_chars: 5 });
  assert.match(s.text, /^Took max_chars 5 as 2,000 \(the least it takes\)\./);
  assert.ok(s.text.length <= 2000, String(s.text.length));
  // A body of zero-width characters read whole: shown as ⟨U+XXXX⟩, the slice
  // is shortened to fit, and the answer says where to go on.
  const rd = await tools.call('loupe_read', { path: 'hidden.txt', body: '/#text', length: 200000 });
  assert.ok(rd.text.length <= 204000, String(rd.text.length));
  assert.match(rd.text, /More: call loupe_read with body `\/#text` and offset [\d,]+/);
});

test('a cut keeps the first sentence: the reason of a refusal, the first reason of a verdict', { timeout: 300000 }, async () => {
  const ZD = require('../helpers/zip-damage.js');
  // 30 members whose names are 1,000 characters: an unknown id or body is
  // answered with a list of long ids that does not fit.
  const files = [];
  for (let i = 0; i < 30; i++) files.push(['n' + String(i).padStart(2, '0') + '_' + 'L'.repeat(1000) + '.txt', 'text ' + i + '\n', { store: true }]);
  fs.writeFileSync(path.join(dir, 'longnames.zip'), ZD.zip(files));
  // A rule hit twelve archives deep, each named with 300 characters.
  let inner = ZD.zip([['x.ps1', 'powershell.exe -EncodedCommand ' + Buffer.from('Write-Host hi', 'utf16le').toString('base64') + '\n', { store: true }]]);
  for (let i = 11; i >= 0; i--) inner = ZD.zip([['lvl' + i + '_' + 'N'.repeat(300) + '.zip', inner, { store: true }]]);
  fs.writeFileSync(path.join(dir, 'nest.zip'), inner);
  const loupeOnly = (t) => MD.segments(t).filter(x => x.who === 'loupe').map(x => x.text).join('');
  const check = (r, cap, first, label) => {
    assert.ok(r.text.length <= cap, label + ': ' + r.text.length + ' > ' + cap);
    assert.match(r.text, first, label + ': the first sentence is gone:\n' + r.text.slice(0, 600));
    fencesClose(r.text, label);
    assert.ok(!/L{200}/.test(loupeOnly(r.text)), label + ': a name outside its span');
  };
  const read = await tools.call('loupe_read', { path: 'longnames.zip', body: '/nope#x', length: 1 });
  check(read, 4001, /^No body `\/nope#x` in this report\. Bodies it has: `\/n00_L+…L+\.txt#text` \(1,014 chars\)/, 'loupe_read');
  // The advice names what can help: a larger length (the cap is length
  // plus 4,000), never a smaller one.
  assert.doesNotMatch(read.text, /smaller slices/);
  if (/Cut to fit/.test(read.text)) assert.match(read.text, /call again with a larger length/);
  for (const name of ['loupe_artifact', 'loupe_indicators', 'loupe_search']) {
    const args = { path: 'longnames.zip', id: '/n0', max_chars: 2000 };
    if (name === 'loupe_search') args.query = 'x';
    const r = await tools.call(name, args);
    assert.equal(r.isError, true);
    check(r, 2000, /^No artifact `\/n0` in this report\. Ids near it: `\/`, `\/n00_L+…L+\.txt` \(1,009 chars\)/, name);
    assert.match(r.text, /Cut to fit: [\d,]+ more characters left out; call again with a larger max_chars/);
  }
  // A long id asked for is shortened in its span too.
  const long = await tools.call('loupe_artifact', { path: 'longnames.zip', id: '/' + 'Q'.repeat(1500), max_chars: 2000 });
  check(long, 2000, /^No artifact `\/Q+…Q+` \(1,501 chars\) in this report\./, 'long id');
  // The Summary of a file whose reasons name archives 12 deep, each
  // with a 300-character name: the first reason is there, cut short.
  for (const max of [2000, 3000]) {
    const sum = await tools.call('loupe_summary', { path: 'nest.zip', max_chars: max });
    check(sum, max, /\*\*Why\*\*\n\n- \*\*(critical|high|medium)\*\*: \S.{40,}/, 'summary ' + max);
  }
});

test('paging never asks for an offset it cannot take', { timeout: 300000 }, async () => {
  // 12 members of 120,000 `a`: 100,000 hits counted in each (the search's
  // count per text), 1,200,000 in all, past the most `offset` takes.
  fs.writeFileSync(path.join(dir, 'twelve.zip'), H.manyMembers(12, 'a', 120000));
  for (const offset of [999999, 1000000, 5000000]) {
    const t = (await tools.call('loupe_search', { path: 'twelve.zip', query: 'a', offset, limit: 1, max_chars: 2000 })).text;
    const m = /call again with offset ([\d,]+)/.exec(t);
    if (m) assert.ok(Number(m[1].replace(/,/g, '')) <= 1000000, offset + ': ' + m[0]);
    if (offset >= 1000000) assert.match(t, /paging stops here, as offset takes at most 1,000,000: narrow with id, in or a tighter query to reach the rest/);
  }
});
