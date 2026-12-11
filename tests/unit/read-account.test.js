'use strict';
// ════════════════════════════════════════════════════════════════════════════
// read-account.test.js — what a read of a container's member charged to the
// load's budgets, counted for the contents scan (`InnerFiles.account`,
// `InnerFiles.counted`, the budgets' lanes and `giveBack`), so that a scan
// that starts again gives back what its thrown-away run charged
// (src/app/app-inner-scan.js), exactly: no more, no less, and nothing
// another read or load charged meanwhile.
//
// Every reader whose `read` charges a load budget: ZIP members (the
// archive budget), 7z members (the archive budget, the decode budget and
// its `again`), cabinet members (the decode budget and the clock it keeps)
// and NSIS and Inno Setup installers' files (the archive and the decode
// budget). Each is
// read with an account while a stranger charges the same budgets in the
// middle of the read; what the account holds is what the same read charges
// alone, and given back, the budgets hold the stranger's charges only.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');
const P = require('../helpers/pe-builder.js');
const S = require('../helpers/sevenz-craft.js');
const C = require('../helpers/cab-builder.js');
const IB = require('../helpers/inno-builder.js');

const FILES = [
  'src/constants.js', 'src/hashes.js', 'src/mitre.js', 'src/trusted-cas.js', 'src/binary-reader.js',
  'src/renderer-helpers.js', 'src/binary-class.js', 'src/capabilities.js', 'src/binary-overlay.js',
  'src/binary-strings.js', 'src/binary-exports.js', 'src/renderers/x509-renderer.js', 'src/util/bytes.js',
  'src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/file-format.js', 'src/renderer-registry.js',
  'src/renderers/go-binary.js', 'vendor/pako.min.js', 'vendor/jszip.min.js', 'src/decompressor.js', 'src/util/cipher.js',
  'src/renderers/python-marshal.js', 'src/renderers/python-packed.js', 'src/renderers/autoit-script.js',
  'src/renderers/dotnet-metadata.js', 'src/renderers/dotnet-resources.js', 'src/renderers/dotnet-assembly.js',
  'src/codecs/codec-budget.js', 'src/codecs/lzma.js', 'src/codecs/filters.js', 'src/codecs/xz.js', 'src/codecs/bzip2.js',
  'src/codecs/inflate.js', 'src/codecs/sevenz-folder.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js',
  'src/renderers/sevenz-sfx.js', 'src/renderers/nsis-installer.js', 'src/renderers/inno-layouts.js', 'src/renderers/inno-installer.js',
  'src/exe-wrappers.js', 'src/exe-contents.js',
  'src/renderers/pe-renderer.js', 'src/report-facts.js', 'src/verdict.js', 'src/renderers/cab-renderer.js',
];
const ctx = loadModules(FILES, {
  expose: ['PeRenderer', 'SevenZRenderer', 'CabRenderer', 'ArchiveBudget', 'CodecBudget', 'InnerFiles', 'JSZip', 'PARSER_LIMITS', 'INNO_LAYOUTS'],
});
const { ArchiveBudget, CodecBudget, InnerFiles, JSZip } = ctx;

const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const bytesOf = (n, seed) => { const b = new Uint8Array(n); let x = seed || 1; for (let i = 0; i < n; i++) { x = (x * 1103515245 + 12345) >>> 0; b[i] = 0x61 + ((x >>> 16) % 26); } return b; };

// The page's budgets, for a listing (readers take them off `window.app`).
async function listed(fn) {
  const app = { _archiveBudget: new ArchiveBudget(), _decodeBudget: new CodecBudget() };
  ctx.window.app = app;
  try { return { f: await fn(), archive: app._archiveBudget, decode: app._decodeBudget }; } finally { delete ctx.window.app; }
}
const state = (L) => ({ entries: L.archive.entries, bytes: L.archive.bytes, used: L.decode.used, again: L.decode.again, units: (L.decode.clock || {}).units || 0 });
const minus = (a, b) => Object.fromEntries(Object.keys(a).map(k => [k, a[k] - b[k]]));

// A stranger (another read, another load) charges the load's budgets in
// the middle of a read: once, the first time anything is charged through
// a lane of them, so it lands while the read is under way.
function stranger(L, archiveBytes, decodeBytes) {
  const decoded = ArchiveBudget.prototype.decoded, charge = CodecBudget.prototype.charge;
  let a = false, d = false;
  ArchiveBudget.prototype.decoded = function (n) {
    if (!a && this.parent === L.archive) { a = true; decoded.call(L.archive, archiveBytes); }
    return decoded.call(this, n);
  };
  CodecBudget.prototype.charge = function (n) {
    if (!d && this.parent === L.decode) { d = true; charge.call(L.decode, decodeBytes); }
    return charge.call(this, n);
  };
  return {
    landed: () => ({ archive: a, decode: d }),
    done() { ArchiveBudget.prototype.decoded = decoded; CodecBudget.prototype.charge = charge; },
  };
}

// ── The account ─────────────────────────────────────────────────────────

test('account: what was added since a mark is given back, and the mark held again; all of it without one', () => {
  const a = new ArchiveBudget(), d = new CodecBudget();
  const acct = InnerFiles.account();
  a.decoded(100); acct.add(a, { bytes: 100 });
  d.charge(40); acct.add(d, { used: 40 });
  const m = acct.mark();
  a.decoded(7); acct.add(a, { bytes: 7, entries: 0 });
  d.charge(3); acct.add(d, { used: 3, again: 0 });
  acct.giveBack(m);
  assert.equal(a.bytes, 100);
  assert.equal(d.used, 40);
  assert.deepEqual({ ...acct.of(a) }, { bytes: 100 });
  acct.giveBack();
  assert.equal(a.bytes, 0);
  assert.equal(d.used, 0);
  assert.deepEqual({ ...acct.of(a) }, {});
  // Given back once: nothing more.
  a.decoded(5);
  acct.giveBack();
  assert.equal(a.bytes, 5);
});

test('account hostile: nothing below zero, no value that is not a positive number, nothing charged before a reset, nothing of a budget it skips', () => {
  const a = new ArchiveBudget(), d = new CodecBudget(), own = new ArchiveBudget();
  const acct = InnerFiles.account([own]);
  for (const v of [NaN, -5, -Infinity, undefined, null, '7', {}]) acct.add(a, { bytes: v, entries: v });
  assert.deepEqual({ ...acct.of(a) }, {});
  // More than the budget holds (a value the budget never had): it stops at
  // nothing.
  a.decoded(10);
  acct.add(a, { bytes: 1e12, entries: 3 });
  acct.giveBack();
  assert.equal(a.bytes, 0);
  assert.equal(a.entries, 0);
  // Charged, then the budget is reset (a new file opened): the charge is
  // not given back after the reset.
  d.charge(50); acct.add(d, { used: 50, units: 9 });
  d.reset();
  d.charge(20);
  acct.giveBack();
  assert.equal(d.used, 20);
  // A mark taken before a reset does not reach past it either.
  a.decoded(30); acct.add(a, { bytes: 30 });
  const m = acct.mark();
  a.reset(); a.decoded(8); acct.add(a, { bytes: 8 });
  acct.giveBack(m);
  assert.equal(a.bytes, 0);
  // A budget it skips is never counted.
  own.decoded(9); acct.add(own, { bytes: 9 });
  acct.giveBack();
  assert.equal(own.bytes, 9);
});

test('lanes: a lane stops where its budget does and says what it says; it counts what went through it', () => {
  const a = new ArchiveBudget();
  const la = a.lane();
  a.decoded(ArchiveBudget._byteCap() - 10);
  assert.equal(la.bytesLeft, 10);
  assert.equal(la.decoded(4), true);
  assert.equal(la.decoded(7), false);
  assert.equal(la.bytes, 11);
  assert.equal(a.bytesLeft, 0);
  assert.equal(la.decodedReason, a.decodedReason);
  assert.ok(la.decodedReason);
  const d = new CodecBudget(100);
  const ld = d.lane();
  assert.equal(ld.remaining, 100);
  assert.equal(ld.charge(60), true);
  assert.equal(ld.charge(60), false);
  assert.equal(ld.used, 120);
  assert.equal(d.used, 120);
  assert.equal(ld.reason, d.reason);
  // The clocks a reader keeps are the budget's: at the top of the chain.
  assert.equal(ld.parent, d);
  d.giveBack({ used: 1000, again: 5, ms: 3, units: 4 });
  assert.equal(d.used, 0);
});

test('lanes hostile: a row its budget refused (its cap latched) is not counted; a row that latched the cap is, and given back, the cap is measured again', () => {
  const capE = ctx.PARSER_LIMITS.MAX_AGGREGATE_ENTRIES;
  const capB = ArchiveBudget._byteCap();
  // The cap latched by another's row: rows through a lane take nothing,
  // and the account holds nothing, so nothing of the other's is given back.
  const a = new ArchiveBudget();
  assert.equal(a.consume(capE + 1, 0), false);
  const acct = InnerFiles.account();
  const la = a.lane();
  InnerFiles.counted({ account: acct }, [[a, la]], () => {
    assert.equal(la.consume(5, 1000), false);
    assert.equal(la.consume(1, 0), false);
  });
  assert.equal(a.entries, capE + 1);
  assert.deepEqual({ ...acct.of(a) }, {});
  acct.giveBack();
  assert.equal(a.entries, capE + 1);
  assert.ok(a.exhausted);
  // A row through a lane (of a lane) latches the cap: counted with its
  // latch; rows refused after it are not; given back, the budget is as
  // before it and the next row is measured again.
  for (const [ent, bytes] of [[5, 0], [1, capB]]) {
    const b = new ArchiveBudget();
    b.consume(capE - 2, 0);
    b.decoded(100);
    const before = b.snapshot();
    const acct2 = InnerFiles.account();
    const lb = b.lane().lane();
    InnerFiles.counted({ account: acct2 }, [[b, lb]], () => {
      assert.equal(lb.consume(ent, bytes), false);
      assert.equal(lb.consume(1, 7), false);
    });
    assert.deepEqual({ ...acct2.of(b) }, Object.assign({ entries: ent, latch: 1 }, bytes ? { bytes } : {}));
    assert.ok(b.exhausted);
    acct2.giveBack();
    assert.deepEqual(b.snapshot(), before);
    assert.equal(b.consume(1, 0), true);
  }
  // Bytes decoded through a lane are what the budget took, past its cap
  // too (a decode is never refused, only said spent).
  const c = new ArchiveBudget();
  c.decoded(capB - 5);
  const acct3 = InnerFiles.account();
  const lc = c.lane();
  InnerFiles.counted({ account: acct3 }, [[c, lc]], () => { assert.equal(lc.decoded(9), false); });
  assert.deepEqual({ ...acct3.of(c) }, { bytes: 9 });
  acct3.giveBack();
  assert.equal(c.bytes, capB - 5);
});

test('a reset anywhere up a budget\'s chain: what was charged before it is not given back after it', () => {
  const root = new CodecBudget();
  const child = new CodecBudget(1000, { parent: root });
  const acct = InnerFiles.account();
  InnerFiles.counted({ account: acct }, [[child, child]], () => child.charge(100));
  assert.equal(acct.of(child).used, 100);
  root.reset();
  root.charge(30);
  acct.giveBack();
  assert.equal(root.used, 30);
  assert.equal(child.used, 100);
  const a = new ArchiveBudget();
  const lane = a.lane();
  const e0 = lane.epoch;
  a.reset();
  assert.notEqual(lane.epoch, e0);
});

test('a decode budget set back (a file whose turn a stop cut short): its clocks too, the NSIS script walks\' included, in place', () => {
  const d = new CodecBudget();
  d.charge(10);
  d.clock = { ms: 1, units: 2 };
  d.scripts = { all: 5, files: 3 };
  const s = d.snapshot();
  const clock = d.clock, scripts = d.scripts;
  d.charge(50);
  d.clock.ms += 7;
  d.scripts.all += 900;
  d.scripts.files += 400;
  d.restore(s);
  assert.equal(d.used, 10);
  assert.equal(d.clock, clock);
  assert.equal(d.scripts, scripts);
  assert.deepEqual({ ...d.clock }, { ms: 1, units: 2 });
  assert.deepEqual({ ...d.scripts }, { all: 5, files: 3 });
  // None before the turn: none after it.
  const e = new CodecBudget();
  const s2 = e.snapshot();
  e.scripts = { all: 9, files: 9 };
  e.restore(s2);
  assert.equal(e.scripts, null);
});

test('counted: a synchronous read counts its charges on the budget itself; one that throws counts what it charged too', () => {
  const d = new CodecBudget();
  const acct = InnerFiles.account();
  const how = { account: acct };
  d.charge(5);
  assert.equal(InnerFiles.counted(how, [[d, d]], () => { d.charge(30); d.clock = { ms: 2, units: 30 }; return 'x'; }), 'x');
  assert.throws(() => InnerFiles.counted(how, [[d, d]], () => { d.charge(1); throw new Error('stop'); }), /stop/);
  assert.deepEqual({ ...acct.of(d) }, { used: 31, ms: 2, units: 30 });
  // No account: the read runs as it is, nothing counted.
  assert.equal(InnerFiles.counted({}, [[d, d]], () => 7), 7);
  assert.equal(InnerFiles.counted(undefined, [[d, d]], () => 8), 8);
});

// ── ZIP ─────────────────────────────────────────────────────────────────

test('ZIP: two members read at once, one with an account: it holds that member\'s bytes; given back, the budget holds the other\'s', async () => {
  const zip = new JSZip();
  zip.file('a.bin', bytesOf(700000, 3), { compression: 'DEFLATE' });
  zip.file('b.bin', bytesOf(300000, 5), { compression: 'DEFLATE' });
  const loaded = await JSZip.loadAsync(await zip.generateAsync({ type: 'uint8array' }));
  const L = await listed(() => InnerFiles.fromZip(loaded));
  const [ea, eb] = L.f;
  const before = state(L);
  const acct = InnerFiles.account();
  const [a, b] = await Promise.all([ea.read({ account: acct }), eb.read()]);
  assert.equal(a.length, 700000);
  assert.equal(b.length, 300000);
  assert.equal(L.archive.bytes - before.bytes, 1000000);
  assert.deepEqual({ ...acct.of(L.archive) }, { bytes: 700000 });
  acct.giveBack();
  assert.equal(L.archive.bytes - before.bytes, 300000);
});

test('ZIP: a member past the per-file cap, refused, is charged as before and counted so; one that declares more than the cap charges nothing', async () => {
  const zip = new JSZip();
  const cap = InnerFiles.maxBytes();
  zip.file('big.bin', new Uint8Array(cap + 1024 * 1024), { compression: 'DEFLATE' });
  const loaded = await JSZip.loadAsync(await zip.generateAsync({ type: 'uint8array' }));
  const L = await listed(() => InnerFiles.fromZip(loaded));
  const e = L.f[0];
  assert.ok(e.overCap);
  const acct = InnerFiles.account();
  await assert.rejects(e.read({ account: acct, deadline: Date.now() + 5000 }), (x) => x.innerWhy === 'size');
  assert.equal(L.archive.bytes, 0);
  assert.deepEqual({ ...acct.of(L.archive) }, {});
});

// ── 7z ──────────────────────────────────────────────────────────────────

function solid7z(datas) {
  const all = S.cat(datas);
  return S.folderArc([{
    coders: [{ id: '21', props: new Uint8Array([16]), nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [all.length],
    packs: [S.lzma2Stored(all, 4096)], streams: datas.map(d => d.length), crcs: datas.map(d => S.crc32(d)),
  }], datas.map((_, i) => ({ name: 'f' + i + '.txt' })));
}

test('7z: a read with an account, a stranger charging meanwhile: it holds what the read decoded and handed out, and given back, the budgets hold the stranger\'s charges', async () => {
  const datas = [bytesOf(900000, 1), bytesOf(1200000, 2), bytesOf(500000, 3)];
  const arc = solid7z(datas);
  // The same read alone, for what it charges.
  const alone = await listed(() => new ctx.SevenZRenderer().analyzeForSecurity(ab(arc), 'a.7z'));
  const s0 = state(alone);
  await alone.f._innerFiles[1].read();
  const cost = minus(state(alone), s0);
  assert.equal(cost.bytes, 1200000);
  assert.equal(cost.used, 2100000);
  const L = await listed(() => new ctx.SevenZRenderer().analyzeForSecurity(ab(arc), 'a.7z'));
  const before = state(L);
  const acct = InnerFiles.account();
  const st = stranger(L, 11111, 22222);
  try {
    const got = await L.f._innerFiles[1].read({ account: acct });
    assert.equal(got.length, 1200000);
    assert.deepEqual(st.landed(), { archive: true, decode: true });
  } finally { st.done(); }
  assert.deepEqual({ ...acct.of(L.archive) }, { bytes: cost.bytes });
  assert.deepEqual({ ...acct.of(L.decode) }, { used: cost.used });
  acct.giveBack();
  assert.deepEqual(minus(state(L), before), { entries: 0, bytes: 11111, used: 22222, again: 0, units: 0 });
  // Given back, the archive lets its decoder go: the same read again
  // costs what it cost the first time, and is not decoding "again".
  const again = InnerFiles.account();
  await L.f._innerFiles[1].read({ account: again });
  assert.deepEqual({ ...again.of(L.decode) }, { used: cost.used });
  assert.equal(L.decode.again, 0);
});

test('7z: a folder started again for a read before its decoder\'s place is counted with what it decoded again, and given back', async () => {
  const datas = [bytesOf(400000, 4), bytesOf(400000, 5), bytesOf(400000, 6)];
  const L = await listed(() => new ctx.SevenZRenderer().analyzeForSecurity(ab(solid7z(datas)), 'a.7z'));
  const [e0, , e2] = L.f._innerFiles;
  const before = state(L);
  const acct = InnerFiles.account();
  await e2.read({ account: acct });
  await e0.read({ account: acct });
  assert.ok(L.decode.again > 0, 'decoded again: ' + L.decode.again);
  assert.equal(acct.of(L.decode).again, L.decode.again);
  assert.equal(acct.of(L.decode).used, L.decode.used - before.used);
  acct.giveBack();
  assert.deepEqual(state(L), before);
});

// ── Cabinet ─────────────────────────────────────────────────────────────

test('cabinet: a read is counted on the decode budget and its clock, exactly; given back, both are where they were', async () => {
  const a = bytesOf(300000, 7), b = bytesOf(200000, 8);
  const cab = C.cab({ folders: [{ type: 1, blocks: C.mszipBlocks(Buffer.concat([a, b]), 32768) }],
    files: [{ name: 'a.txt', size: a.length, uoff: 0, folder: 0 }, { name: 'b.txt', size: b.length, uoff: a.length, folder: 0 }] });
  const L = await listed(() => new ctx.CabRenderer().analyzeForSecurity(ab(cab), 'a.cab'));
  const before = state(L);
  const acct = InnerFiles.account();
  const got = await L.f._innerFiles[1].read({ account: acct });
  assert.equal(got.length, b.length);
  const spent = minus(state(L), before);
  assert.ok(spent.used > 500000 && spent.units > 0, JSON.stringify(spent));
  const held = acct.of(L.decode);
  assert.equal(held.used, spent.used);
  assert.equal(held.units, spent.units);
  // A read made without an account (the view's) is not counted.
  await L.f._innerFiles[0].read();
  const other = minus(state(L), before);
  acct.giveBack();
  assert.deepEqual(minus(state(L), before), minus(other, spent));
  // Given back, the cabinet lets its folders' readers go: read again, the
  // file costs what it cost the first time (none of it from what a
  // reader kept of the last block).
  const again = InnerFiles.account();
  await L.f._innerFiles[1].read({ account: again });
  assert.equal(again.of(L.decode).used, spent.used);
  assert.equal(again.of(L.decode).units, spent.units);
});

// ── NSIS ────────────────────────────────────────────────────────────────

test('NSIS: files read with an account out of a solid stream, a stranger charging meanwhile: the account holds what they charged, and given back, the budgets hold the stranger\'s', async () => {
  const DIR = path.join(__dirname, '..', 'fixtures', 'nsis');
  const pay = fs.readFileSync(path.join(DIR, 'lzma-solid-unicode.payload'));
  const stub = { imports: { 'KERNEL32.dll': ['CreateFileW', 'MoveFileExW', 'GetModuleHandleA'] } };
  const prog = P.pe({ overlay: pay, ...stub });
  const files = (f) => (f._innerFiles || []).filter(e => e.source === 'nsis' && !e.nsisScript);
  // The same reads alone, for what they charge.
  const alone = await listed(() => new ctx.PeRenderer().analyzeForSecurity(ab(prog.bytes), 'setup.exe'));
  const s0 = state(alone);
  for (const e of files(alone.f).slice(0, 3)) await e.read();
  const cost = minus(state(alone), s0);
  assert.ok(cost.bytes > 0 && cost.used > 0, JSON.stringify(cost));
  const L = await listed(() => new ctx.PeRenderer().analyzeForSecurity(ab(prog.bytes), 'setup.exe'));
  const before = state(L);
  const acct = InnerFiles.account();
  const st = stranger(L, 333, 4444);
  try {
    for (const e of files(L.f).slice(0, 3)) await e.read({ account: acct });
    assert.deepEqual(st.landed(), { archive: true, decode: true });
  } finally { st.done(); }
  assert.deepEqual({ ...acct.of(L.archive) }, { bytes: cost.bytes });
  assert.equal(acct.of(L.decode).used, cost.used);
  acct.giveBack();
  assert.deepEqual(minus(state(L), before), { entries: 0, bytes: 333, used: 4444, again: 0, units: 0 });
  // Given back, the payload lets its decoder and its last file go: read
  // again, the files cost what they cost the first time.
  const again = InnerFiles.account();
  for (const e of files(L.f).slice(0, 3)) await e.read({ account: again });
  assert.deepEqual({ ...again.of(L.archive) }, { bytes: cost.bytes });
  assert.equal(again.of(L.decode).used, cost.used);
});

// ── Inno Setup ──────────────────────────────────────────────────────────
//
// An installer whose files lie in one zlib chunk, decoded front to back by
// a decoder kept between reads, then a stored chunk; its Setup program, a
// file of its own block. Every read charges the archive budget (what is
// handed out) and the decode budget (what is decoded to reach and read it).
function innoSetup() {
  const L = ctx.INNO_LAYOUTS;
  const id = 'Inno Setup Setup Data (6.7.0)';
  const parts = [bytesOf(300000, 31), bytesOf(200000, 32), bytesOf(100000, 33)];
  const stored = bytesOf(50000, 34);
  const locs = [];
  let at = 0;
  parts.forEach((p) => { locs.push({ chunk: 0, sub: at, size: p.length, flags: ['ChunkCompressed'], sha: IB.sha(p) }); at += p.length; });
  locs.push({ chunk: 1, sub: 0, size: stored.length, flags: [], sha: IB.sha(stored) });
  return IB.build(L, {
    id,
    header: { strings: { AppName: 'account test' }, fields: { CompressMethod: 'cmZip' } },
    entries: { files: locs.map((_, i) => ({ s: { DestName: '{app}\\f' + i + '.bin' }, f: { LocationEntry: i } })) },
    chunks: [{ method: 'zlib', data: Buffer.concat(parts) }, { method: 'stored', data: stored }],
    locations: locs,
    program: Buffer.concat([Buffer.from('MZ'), bytesOf(120000, 35)]),
  }).bytes;
}
const innoFiles = (f) => (f._innerFiles || []).filter(e => e.source === 'inno' && !e.innoScript && e.inno !== 'dll');

test('Inno Setup: files read with an account out of a chunk, a stranger charging meanwhile: the account holds what they charged, and given back, the budgets hold the stranger\'s', async () => {
  const prog = innoSetup();
  const alone = await listed(() => new ctx.PeRenderer().analyzeForSecurity(ab(prog), 'setup.exe'));
  assert.deepEqual(Array.from(innoFiles(alone.f), e => e.path), ['[Inno Setup program].exe', '{app}/f0.bin', '{app}/f1.bin', '{app}/f2.bin', '{app}/f3.bin']);
  const s0 = state(alone);
  for (const e of innoFiles(alone.f).slice(0, 4)) await e.read();
  const cost = minus(state(alone), s0);
  assert.ok(cost.bytes > 0 && cost.used > 0, JSON.stringify(cost));
  const L = await listed(() => new ctx.PeRenderer().analyzeForSecurity(ab(prog), 'setup.exe'));
  const before = state(L);
  const acct = InnerFiles.account();
  const st = stranger(L, 333, 4444);
  try {
    for (const e of innoFiles(L.f).slice(0, 4)) await e.read({ account: acct });
    assert.deepEqual(st.landed(), { archive: true, decode: true });
  } finally { st.done(); }
  assert.deepEqual({ ...acct.of(L.archive) }, { bytes: cost.bytes });
  assert.equal(acct.of(L.decode).used, cost.used);
  acct.giveBack();
  assert.deepEqual(minus(state(L), before), { entries: 0, bytes: 333, used: 4444, again: 0, units: 0 });
  // Given back, the payload lets go of its decoder, its last file and the
  // chunks' ends it read: read again, the files cost what they cost the
  // first time.
  const again = InnerFiles.account();
  for (const e of innoFiles(L.f).slice(0, 4)) await e.read({ account: again });
  assert.deepEqual({ ...again.of(L.archive) }, { bytes: cost.bytes });
  assert.equal(again.of(L.decode).used, cost.used);
});

test('Inno Setup: a file stopped by the decode budget, given back, reads again', async () => {
  const prog = innoSetup();
  const L = await listed(() => new ctx.PeRenderer().analyzeForSecurity(ab(prog), 'setup.exe'));
  const files = innoFiles(L.f);
  const before = state(L);
  // The decode budget holds less than the second file needs: its read
  // stops, and its chunk is marked stopped.
  const acct = InnerFiles.account();
  await files[1].read({ account: acct });
  const room = L.decode.remaining;
  L.decode.charge(room - 1000);
  await assert.rejects(files[2].read({ account: acct }), (e) => e.innerWhy === 'budget');
  // The run thrown away: all it charged is given back, and the stranger's
  // charge with it (the test's own).
  acct.giveBack();
  L.decode.giveBack({ used: room - 1000 });
  assert.deepEqual(minus(state(L), before), { entries: 0, bytes: 0, used: 0, again: 0, units: 0 });
  // Read again, it comes out whole.
  const again = InnerFiles.account();
  const b = await files[2].read({ account: again });
  assert.equal(b.length, 200000);
});

test('Inno Setup: a file whose chunk is cut short, given back, reads again to the bytes, the charge and the one row its first read gave; a file past the cut stays refused', async () => {
  // One zlib chunk, its stream cut inside its second file; a third file
  // lies past the cut.
  const L0 = ctx.INNO_LAYOUTS;
  const parts = [bytesOf(30000, 41), bytesOf(120000, 42), bytesOf(40000, 43)];
  const z = require('node:zlib').deflateSync(Buffer.concat(parts));
  const body = z.subarray(0, Math.floor(z.length * 0.5));
  const locs = [];
  let at = 0;
  parts.forEach((p) => { locs.push({ chunk: 0, sub: at, size: p.length, flags: ['ChunkCompressed'], sha: IB.sha(p) }); at += p.length; });
  const prog = IB.build(L0, {
    id: 'Inno Setup Setup Data (6.7.0)',
    header: { strings: { AppName: 'cut test' }, fields: { CompressMethod: 'cmZip' } },
    entries: { files: locs.map((_, i) => ({ s: { DestName: '{app}\\c' + i + '.bin' }, f: { LocationEntry: i } })) },
    chunks: [{ method: 'raw', data: body }],
    locations: locs,
  }).bytes;
  const L = await listed(() => new ctx.PeRenderer().analyzeForSecurity(ab(prog), 'setup.exe'));
  const files = innoFiles(L.f).filter(e => e.inno === 'file');
  assert.deepEqual(Array.from(files, e => e.path), ['{app}/c0.bin', '{app}/c1.bin', '{app}/c2.bin']);
  const rows = () => Array.from(L.f.incomplete || [], x => x.what).filter(w => /Inno Setup installer/.test(w));
  const before = state(L);
  const acct = InnerFiles.account();
  await files[0].read({ account: acct });
  const m = acct.mark();
  const s1 = state(L);
  const first = await files[1].read({ account: acct });
  const cost = minus(state(L), s1);
  assert.ok(first.length > 0 && first.length < parts[1].length, 'the cut file comes out in part: ' + first.length);
  assert.deepEqual(Buffer.from(first), Buffer.from(parts[1].subarray(0, first.length)));
  await assert.rejects(files[2].read({ account: acct }), (e) => e.innerWhy === 'unreadable');
  const rows1 = rows();
  assert.ok(rows1.some(w => /cut short/.test(w)), JSON.stringify(rows1));
  // The cut file's read given back (as a scan that starts again does),
  // then read again: the same bytes, the archive budget charged what the
  // first read charged and the decode budget never less (the decoder was
  // let go: the chunk is decoded again from its start), and no row more
  // than the first read and the refused file gave.
  acct.giveBack(m);
  assert.deepEqual(minus(state(L), before), minus(s1, before));
  const s2 = state(L);
  const again = await files[1].read({ account: acct });
  assert.deepEqual(Buffer.from(again), Buffer.from(first));
  const cost2 = minus(state(L), s2);
  assert.equal(cost2.bytes, cost.bytes);
  assert.ok(cost2.used >= cost.used && cost.used > 0, JSON.stringify([cost2, cost]));
  await assert.rejects(files[2].read({ account: acct }), (e) => e.innerWhy === 'unreadable');
  assert.deepEqual(rows(), rows1);
  // Given back whole, read in order again: the same.
  acct.giveBack();
  assert.deepEqual(minus(state(L), before), ZERO);
  const whole = InnerFiles.account();
  await files[0].read({ account: whole });
  assert.deepEqual(Buffer.from(await files[1].read({ account: whole })), Buffer.from(first));
  assert.deepEqual(rows(), rows1);
});

// ── A file whose turn a stop cut short ─────────────────────────────────
//
// Its read is given back (since the mark taken before it) and the file is
// read again on resume. The archive budget ends where an undisturbed read
// leaves it; the decode budget never below it: a reader lets go of what
// that read left it (a decoder past the file, a checkpoint, the file's
// bytes kept), so reading it again is charged the decoding it does, never
// handed out free. Given back whole afterwards, the budgets are where they
// were before any read, not below.

async function cutThenAgain(make, files, order, k) {
  const alone = await listed(make);
  const a0 = state(alone);
  for (const i of order) await files(alone.f)[i].read();
  await files(alone.f)[k].read();
  const undisturbed = minus(state(alone), a0);
  const L = await listed(make);
  const before = state(L);
  const acct = InnerFiles.account();
  for (const i of order) await files(L.f)[i].read({ account: acct });
  const m = acct.mark();
  await files(L.f)[k].read({ account: acct });
  acct.giveBack(m);
  await files(L.f)[k].read({ account: acct });
  const resumed = minus(state(L), before);
  acct.giveBack();
  return { undisturbed, resumed, after: minus(state(L), before) };
}
const ZERO = { entries: 0, bytes: 0, used: 0, again: 0, units: 0 };

test('a file whose turn a stop cut short, read again: the archive budget as undisturbed, the decode budget never below; given back whole, nothing below where it was', async () => {
  // ZIP: each member read on its own.
  {
    const zip = new JSZip();
    for (let i = 0; i < 3; i++) zip.file('f' + i + '.bin', bytesOf(200000 + i, 20 + i), { compression: 'DEFLATE' });
    const bytes = await zip.generateAsync({ type: 'uint8array' });
    const loaded = await JSZip.loadAsync(bytes);
    const r = await cutThenAgain(() => InnerFiles.fromZip(loaded), (f) => f, [0], 2);
    assert.deepEqual(r.resumed, r.undisturbed, 'zip');
    assert.deepEqual(r.after, ZERO, 'zip');
  }
  // 7z: one solid folder.
  {
    const arc = solid7z([bytesOf(500000, 11), bytesOf(700000, 12), bytesOf(300000, 13)]);
    const r = await cutThenAgain(() => new ctx.SevenZRenderer().analyzeForSecurity(ab(arc), 'a.7z'), (f) => f._innerFiles, [0], 2);
    assert.equal(r.resumed.bytes, r.undisturbed.bytes, '7z');
    assert.ok(r.resumed.used >= r.undisturbed.used, '7z: ' + JSON.stringify(r));
    assert.deepEqual(r.after, ZERO, '7z');
  }
  // Cabinet: a file passed over (not read) between the two, long enough
  // for checkpoints inside it.
  {
    const parts = [bytesOf(200000, 14), bytesOf(3 * 1024 * 1024, 15), bytesOf(200000, 16)];
    let off = 0;
    const cab = C.cab({ folders: [{ type: 1, blocks: C.mszipBlocks(Buffer.concat(parts), 32768) }],
      files: parts.map((p, i) => { const f = { name: 'f' + i + '.bin', size: p.length, uoff: off, folder: 0 }; off += p.length; return f; }) });
    const r = await cutThenAgain(() => new ctx.CabRenderer().analyzeForSecurity(ab(cab), 'a.cab'), (f) => f._innerFiles, [0], 2);
    assert.ok(r.resumed.used >= r.undisturbed.used, 'cab: ' + JSON.stringify(r));
    assert.ok(r.resumed.units >= r.undisturbed.units, 'cab: ' + JSON.stringify(r));
    assert.deepEqual(r.after, ZERO, 'cab');
  }
  // NSIS: files out of a solid stream; the last file read is kept for a
  // file that shares its item.
  {
    const DIR = path.join(__dirname, '..', 'fixtures', 'nsis');
    const pay = fs.readFileSync(path.join(DIR, 'lzma-solid-unicode.payload'));
    const prog = P.pe({ overlay: pay, imports: { 'KERNEL32.dll': ['CreateFileW', 'MoveFileExW', 'GetModuleHandleA'] } });
    const files = (f) => (f._innerFiles || []).filter(e => e.source === 'nsis' && !e.nsisScript);
    const r = await cutThenAgain(() => new ctx.PeRenderer().analyzeForSecurity(ab(prog.bytes), 'setup.exe'), files, [0], 3);
    assert.ok(r.undisturbed.used > 0, 'nsis: ' + JSON.stringify(r));
    assert.equal(r.resumed.bytes, r.undisturbed.bytes, 'nsis');
    assert.ok(r.resumed.used >= r.undisturbed.used, 'nsis: ' + JSON.stringify(r));
    assert.deepEqual(r.after, ZERO, 'nsis');
  }
  // Inno Setup: files out of one chunk, its decoder kept between reads,
  // the last file read kept for a file that shares its location.
  {
    const prog = innoSetup();
    const r = await cutThenAgain(() => new ctx.PeRenderer().analyzeForSecurity(ab(prog), 'setup.exe'), innoFiles, [0, 1], 3);
    assert.ok(r.undisturbed.used > 0 && r.undisturbed.bytes > 0, 'inno: ' + JSON.stringify(r));
    assert.equal(r.resumed.bytes, r.undisturbed.bytes, 'inno');
    assert.ok(r.resumed.used >= r.undisturbed.used, 'inno: ' + JSON.stringify(r));
    assert.deepEqual(r.after, ZERO, 'inno');
  }
});

test('a budget reset while a read is under way: that read counts nothing of it, and nothing is given back past the reset', async () => {
  const datas = [bytesOf(600000, 9), bytesOf(600000, 10)];
  const L = await listed(() => new ctx.SevenZRenderer().analyzeForSecurity(ab(solid7z(datas)), 'a.7z'));
  const acct = InnerFiles.account();
  const charge = CodecBudget.prototype.charge;
  let reset = false;
  CodecBudget.prototype.charge = function (n) {
    if (!reset && this.parent === L.decode) { reset = true; L.decode.reset(); L.archive.reset(); }
    return charge.call(this, n);
  };
  try { await L.f._innerFiles[1].read({ account: acct }); } finally { CodecBudget.prototype.charge = charge; }
  assert.ok(reset);
  assert.deepEqual({ ...acct.of(L.decode) }, {});
  assert.deepEqual({ ...acct.of(L.archive) }, {});
  const after = state(L);
  acct.giveBack();
  assert.deepEqual(state(L), after);
});

// ── Loans ───────────────────────────────────────────────────────────────
//
// The contents scan puts a loan of its own budgets on the App for one
// analysis (src/app/app-inner-scan.js): readers charge and read it as the
// budget itself, and a load that starts meanwhile cuts it, so the scan's
// budget is never one a load resets or holds.

test('a loan is its budget: the same charges, room, words, epoch and clocks; an account counts it as that budget, or skips it as that budget', () => {
  const a = new ArchiveBudget();
  const la = a.loan();
  assert.equal(InnerFiles.lender(la), a);
  a.decoded(100);
  assert.equal(la.decoded(20), true);
  assert.equal(a.bytes, 120);
  assert.equal(la.bytes, 120);
  assert.equal(la.consume(3, 0), true);
  assert.equal(a.entries, 3);
  assert.equal(la.bytesLeft, a.bytesLeft);
  assert.equal(la.epoch, a.epoch);
  // A lane of the loan charges the budget, and counts what went through it.
  const lane = la.lane();
  lane.decoded(5);
  assert.equal(lane.bytes, 5);
  assert.equal(a.bytes, 125);
  const d = new CodecBudget(1000);
  const ld = d.loan();
  assert.equal(ld.charge(600), true);
  assert.equal(d.used, 600);
  assert.equal(ld.remaining, 400);
  assert.equal(ld.parent, null);
  // A reader keeps its clock on the budget at the top of the chain: the
  // loan's is the budget's.
  ld.clock = { ms: 1, units: 2 };
  assert.equal(d.clock, ld.clock);
  ld.again += 7;
  assert.equal(d.again, 7);
  assert.equal(ld.charge(600), false);
  assert.equal(ld.reason, d.reason);
  // Counted through a loan: given back to the budget.
  const acct = InnerFiles.account();
  d.giveBack({ used: 1200 });
  InnerFiles.counted({ account: acct }, [[ld, ld]], () => ld.charge(50));
  assert.deepEqual({ ...acct.of(d) }, { used: 50 });
  acct.giveBack();
  assert.equal(d.used, 0);
  // A budget an account skips is skipped through a loan of it too.
  const own = new ArchiveBudget();
  const acct2 = InnerFiles.account([own]);
  const lo = own.loan();
  const vo = lo.lane();
  InnerFiles.counted({ account: acct2 }, [[lo, vo]], () => vo.decoded(9));
  assert.equal(acct2.counts(lo), false);
  acct2.giveBack();
  assert.equal(own.bytes, 9);
});

test('a loan cut: nothing charged, reset or given back through it reaches its budget, and it is bounded as the budget was at the cut', () => {
  const capB = ArchiveBudget._byteCap();
  const a = new ArchiveBudget();
  const la = a.loan();
  const lane = la.lane();
  la.decoded(capB - 100);
  la.consume(4, 0);
  const acct = InnerFiles.account();
  const via = la.lane();
  InnerFiles.counted({ account: acct }, [[la, via]], () => via.decoded(10));
  const e0 = la.epoch;
  la.cut();
  assert.equal(la.isCut, true);
  assert.equal(InnerFiles.lender(la), la);
  assert.notEqual(la.epoch, e0);
  // What the budget had left, left: 90 bytes.
  assert.equal(la.bytesLeft, 90);
  assert.equal(la.decoded(100), false);
  assert.equal(lane.decoded(1), false);
  assert.equal(a.bytes, capB - 90);
  assert.equal(a.entries, 4);
  // A reset of the cut loan, a give-back to it: the budget does not move.
  la.reset();
  la.giveBack({ bytes: 1e9, entries: 1e9 });
  assert.equal(la.bytes, 0);
  assert.equal(a.bytes, capB - 90);
  // What an account held for the budget before the cut is the budget's.
  acct.giveBack();
  assert.equal(a.bytes, capB - 100);
  // Cut twice: nothing more.
  la.cut();
  assert.equal(la.bytes, 0);

  const d = new CodecBudget(1000, { label: 'the test' });
  d.charge(300);
  d.clock = { ms: 5, units: 6 };
  d.scripts = { all: 1, files: 1 };
  const ld = d.loan();
  const child = new CodecBudget(10000, { parent: ld });
  const ep = ld.epoch;
  ld.cut();
  assert.notEqual(ld.epoch, ep);
  assert.equal(child.remaining, 700);
  assert.equal(child.charge(800), false);
  assert.equal(d.used, 300);
  assert.match(ld.reason, /the test/);
  // Its clocks are copies: a reader that draws on it moves the budget's not.
  ld.clock.units += 1000;
  ld.scripts.all += 1000;
  assert.deepEqual({ ...d.clock }, { ms: 5, units: 6 });
  assert.deepEqual({ ...d.scripts }, { all: 1, files: 1 });
  ld.giveBack({ used: 1e9, ms: 1e9, units: 1e9 });
  assert.equal(d.used, 300);
  assert.equal(d.clock.units, 6);
});

test('a loan reset (a load that finds it where it resets its budgets): it is cut first, and its budget keeps what it had', () => {
  const a = new ArchiveBudget();
  a.decoded(500);
  a.consume(2, 0);
  const la = a.loan();
  la.reset();
  assert.equal(la.isCut, true);
  assert.equal(la.bytes, 0);
  assert.equal(a.bytes, 500);
  assert.equal(a.entries, 2);
  la.decoded(70);
  assert.equal(a.bytes, 500);
  const d = new CodecBudget();
  d.charge(40);
  d.clock = { ms: 1, units: 1 };
  const ld = d.loan();
  ld.reset();
  assert.equal(ld.used, 0);
  assert.equal(ld.clock, null);
  assert.equal(d.used, 40);
  assert.deepEqual({ ...d.clock }, { ms: 1, units: 1 });
  ld.charge(10);
  assert.equal(d.used, 40);
});

test('a loan forwards every field its budget keeps: the fields a budget has, used every way, are the ones a loan passes on, and a loan\'s own are its two', () => {
  // A field added to ArchiveBudget or CodecBudget and not to the list its
  // loan forwards would be the loan's own: written there, never on the
  // budget it stands for.
  const forwarded = (loan) => {
    const proto = Object.getPrototypeOf(loan);
    return Object.getOwnPropertyNames(proto)
      .filter(k => { const d = Object.getOwnPropertyDescriptor(proto, k); return !!(d.get && d.set); }).sort();
  };
  const use = {
    archive: (b) => {
      b.consume(3, 10);
      b.decoded(ArchiveBudget._byteCap() + 1);
      b.lane().decoded(5);
      b.giveBack({ entries: 1, bytes: 2, latch: 1 });
      b.restore(b.snapshot());
    },
    decode: (b) => {
      b.charge(600);
      b.charge(600);
      b.clock = { ms: 1, units: 2 };
      b.scripts = { all: 1, files: 1 };
      b.again += 1;
      b.lane().charge(5);
      b.giveBack({ used: 1, again: 1 });
      b.restore(b.snapshot());
    },
  };
  for (const [kind, make] of [['archive', () => new ArchiveBudget()], ['decode', () => new CodecBudget(1000, { label: 'the test' })]]) {
    const b = make();
    const fields = forwarded(b.loan());
    assert.deepEqual(Object.keys(b).sort(), fields, kind + ': a new budget');
    use[kind](b);
    b.reset();
    use[kind](b);
    assert.deepEqual(Object.keys(b).sort(), fields, kind + ': a budget used');
    // A loan used the same ways keeps no field of its own, and reads each
    // as its budget has it.
    const to = make();
    const loan = to.loan();
    use[kind](loan);
    assert.deepEqual(Object.keys(loan).sort(), ['_cut', '_to'], kind + ': a loan used');
    for (const k of fields) assert.equal(loan[k], to[k], kind + ': ' + k);
    // Reset (which cuts it first), then used again.
    loan.reset();
    use[kind](loan);
    assert.deepEqual(Object.keys(loan).sort(), ['_cut', '_to'], kind + ': a loan cut and used');
  }
});
