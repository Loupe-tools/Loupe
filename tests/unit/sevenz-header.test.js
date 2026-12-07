'use strict';
// sevenz-header.test.js — the 7z header reader against 7-Zip.
//
// Each case (tests/helpers/sevenz-craft.js: valid archives and the shapes
// where a reader can part from 7-Zip) is listed by Loupe and compared with
// what 7-Zip listed for it: tests/fixtures/codecs/sevenz-7za.json, written
// by `node scripts/misc/sevenz_compare.js --7za PATH --cases --record …`
// (p7zip 16.02; paths, directories as extracted, sizes, and whether 7-Zip
// opened the archive cleanly, with a header error, or not at all). The
// same script compares mutants of these cases and any archive with 7-Zip
// when a binary is at hand; CI has none, so the answers are recorded.
//
// Then what the analysis says for the cases that mattered: a decoy list
// behind undefined CRCs or an id written in two bytes, a file with the
// directory attribute, a directory with no empty-file record, a blank
// start header, a list over the entry cap.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const V = require('../helpers/codec-vectors.js');
const S = require('../helpers/sevenz-craft.js');

const ctx = V.loadCodecs(['src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js']);
const REF = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'codecs', 'sevenz-7za.json'), 'utf8'));
const CASES = S.cases();
const byName = Object.fromEntries(CASES.map((c) => [c.name, c]));

function list(c) {
  ctx.window.app = { _decodeBudget: new ctx.CodecBudget(), _archiveBudget: null };
  try {
    const r = new ctx.SevenZRenderer();
    const p = r._parse(c.bytes);
    r._defaultNames(p, c.name + '.7z');
    return p;
  } finally { delete ctx.window.app; }
}
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
async function analyse(name) {
  const c = byName[name];
  ctx.window.app = { _decodeBudget: new ctx.CodecBudget(), _archiveBudget: null };
  try { return await new ctx.SevenZRenderer().analyzeForSecurity(ab(c.bytes), name + '.7z'); } finally { delete ctx.window.app; }
}
const said = (f, re) => f.externalRefs.some((x) => re.test(x.url || x.value || ''));

test('7z header: every case is listed as 7-Zip lists it, and said damaged where 7-Zip says so', () => {
  assert.equal(Object.keys(REF.cases).length, CASES.length, 'the recorded answers cover the cases (re-record with sevenz_compare.js)');
  for (const c of CASES) {
    const ref = REF.cases[c.name];
    assert.ok(ref, `${c.name}: no recorded answer`);
    const p = list(c);
    const kind = p.headerDamageKind || null;
    const stop = p.encodedHeaderStop || null;
    const loupe = kind === 'refused' || stop === 'corrupt' || stop === 'truncated' ? 'refused'
      : (kind === 'unread' || stop || p.entriesCapped) ? 'unread' : kind === 'warning' ? 'warning' : 'ok';
    if (ref.state === 'refused') assert.equal(loupe, 'refused', `${c.name}: 7-Zip does not open it; Loupe: ${loupe}`);
    if (ref.state === 'error') assert.notEqual(loupe, 'ok', `${c.name}: 7-Zip reports a header error; Loupe says nothing`);
    if (ref.state === 'ok') assert.ok(loupe === 'ok' || loupe === 'unread', `${c.name}: 7-Zip opens it cleanly; Loupe: ${loupe} (${p.headerDamage})`);
    if (ref.state === 'refused') continue;
    const mine = [...p.files].map((f) => [f.path, f.isDir ? 1 : 0, f.size]);
    if (ref.count !== undefined) {
      assert.equal(p.filesDeclared, ref.count, c.name);
      assert.deepEqual(mine.slice(0, ref.head.length).map((r) => [...r]), ref.head, c.name);
      continue;
    }
    assert.deepEqual(mine.map((r) => r[0]), ref.files.map((r) => r[0]), `${c.name}: paths`);
    ref.files.forEach((r, i) => {
      if (r[1] !== null) assert.equal(mine[i][1], r[1], `${c.name}: ${r[0]} directory`);
      if (!r[1]) assert.equal(mine[i][2], r[2], `${c.name}: ${r[0]} size`);
    });
  }
});

test('7z header: a decoy list behind undefined CRCs, or behind an id in two bytes, is not what is read', async () => {
  for (const name of ['crc-undefined-decoy', 'crc-undefined-decoy-enc', 'id-two-bytes', 'id-two-bytes-enc', 'folder-crc-partial']) {
    const p = list(byName[name]);
    assert.ok(p.files.some((f) => f.path === 'evil.exe'), name);
    assert.ok(!p.files.some((f) => /\.pdf$/.test(f.path)), `${name}: the decoy`);
    assert.equal(p.headerDamage, undefined, name);
    const f = await analyse(name);
    assert.equal(f.risk, 'high', name);
  }
});

test('7z header: a file with data and the directory attribute is a file; an empty stream with no empty-file record is a directory', async () => {
  const a = await analyse('attr-dir-on-file-enc');
  assert.equal(a.risk, 'high');
  assert.ok(a._innerFiles.some((e) => e.path === 'invoice.pdf.exe'));
  assert.ok(said(a, /invoice\.pdf\.exe/));
  const b = list(byName['empty-stream-no-emptyfile']);
  assert.equal(b.files[0].path, 'setup.exe');
  assert.equal(b.files[0].isDir, true);
  const fb = await analyse('empty-stream-no-emptyfile');
  assert.notEqual(fb.risk, 'high', 'a directory named setup.exe is not an executable');
  assert.ok(!fb._innerFiles.some((e) => e.path === 'setup.exe'));
});

test('7z header: sizes come from the substreams', () => {
  const p = list(byName.sizes);
  assert.deepEqual(p.files.map((f) => f.size), [334, 240]);
});

test('7z header: a blank start header is recovered from the end of the file, as 7-Zip does, and said', async () => {
  for (const name of ['start-blank', 'start-blank-enc']) {
    const p = list(byName[name]);
    assert.equal(p.startHeaderRecovered, true, name);
    assert.deepEqual(p.files.map((f) => f.path), ['invoice.pdf.exe'], name);
    const f = await analyse(name);
    assert.equal(f.risk, 'high', name);
    assert.ok(said(f, /start header is blank/), name);
  }
  // Not found in the last 512 bytes: not read, said at medium.
  const far = await analyse('start-blank-far');
  assert.equal(far.incomplete[0].severity, 'medium');
  assert.match(far.incomplete[0].why, /start header is blank/);
});

test('7z header: an empty file name is extracted under the archive\'s name', async () => {
  const p = list(byName['names-empty']);
  assert.deepEqual(p.files.map((f) => f.path), ['a.txt', 'names-empty', 'c.exe']);
  const r = new ctx.SevenZRenderer();
  const q = r._parse(byName['names-empty'].bytes);
  r._defaultNames(q, 'invoice.exe.7z');
  assert.equal(q.files[1].path, 'invoice.exe');
  const t = new ctx.SevenZRenderer();
  const u = t._parse(byName['names-empty'].bytes);
  t._defaultNames(u, 'sample');
  assert.equal(u.files[1].path, 'sample~');
});

test('7z header: a list over the entry cap lists the first files and says the rest are not', async () => {
  const f = await analyse('files-over-cap');
  const row = f.incomplete.find((x) => /more files than Loupe reads/.test(x.what));
  assert.ok(row);
  assert.equal(row.severity, 'medium');
  assert.match(row.why, /10,003 files; the first 10,000/);
});

test('7z header: a header 7-Zip refuses is said damaged at medium, listing what was read', async () => {
  const f = await analyse('names-fewer');
  assert.equal(f.incomplete[0].severity, 'medium');
  assert.match(f.incomplete[0].what, /7-Zip would not open it/);
  assert.match(f.incomplete[0].why, /names stop after 2 of its 3 files; 2 files listed/);
  const g = await analyse('header-crc-bad');
  assert.ok(said(g, /7-Zip would not open this archive — its file list does not match its CRC/));
  assert.equal(g.risk, 'high', 'the listed evil.exe still rates');
  const h = await analyse('tail-after-end');
  assert.ok(said(h, /7-Zip reports a header error/));
  assert.equal(h.risk, 'high');
  const k = await analyse('names-odd');
  assert.ok(said(k, /7-Zip reports a header error for this archive — its file names are followed by bytes/));
});

test('7z header: numbers are read in every width 7-Zip writes, BigInt past 2^53', () => {
  for (const v of [0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFFFF, 0xFFFFFFFF, Math.pow(2, 40), Number.MAX_SAFE_INTEGER]) {
    for (let extra = 0; extra <= 8; extra++) {
      let bytes;
      try { bytes = S.numWide(v, extra); } catch (_) { continue; }
      const p = list({ name: 'n', bytes: S.plainArc([], [S.rec(0x19, new Uint8Array(0))], 0, { numFilesBytes: bytes }) });
      if (v === 0) assert.equal(p.headerDamage, undefined, `0 in ${extra} extra bytes`);
      else assert.match(p.headerDamage || '', /larger than 7-Zip reads|data, but|ends early/, `${v} in ${extra} extra bytes`);
    }
  }
  // A size of 2^63 in a substream: compared exactly, not as a double.
  const big = 2n ** 63n;
  const s = S.copyStreams([Buffer.from('ab'), Buffer.from('c')]);
  const info = Buffer.from(s.info);
  const at = info.indexOf(0x09, 10);
  const patched = S.cat([info.subarray(0, at + 1), S.numWide(big), info.subarray(at + 2)]);
  const p = list({ name: 'b', bytes: S.archive([s.pack], S.header({ main: patched, numFiles: 2, records: [S.rec(0x11, S.namesBody(['a', 'b']))] })) });
  assert.equal(p.headerDamageKind, 'refused');
  assert.match(p.headerDamage, /more than their folder/);
});
