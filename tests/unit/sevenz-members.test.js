'use strict';
// sevenz-members.test.js — the files of a 7z archive out of their folders
// (src/renderers/sevenz-members.js): bytes as 7-Zip extracts them, solid
// folders read in and out of order, and every way a hostile archive can
// try to make the reader hang, hold memory, spend past its budgets or give
// wrong bytes: truncation at every byte, lying sizes, counts and CRCs,
// bombs in each coder, thousands of members and of folders, stages that
// work without output (empty Deflate blocks, held inputs), names that are
// object keys, a name given twice, empty files and folders, an archive
// after junk. Time is asserted as counts (folders walked, reads, waits,
// restarts, bytes charged), never on the clock.
// Archives are built record by record (tests/helpers/sevenz-craft.js);
// fixtures in tests/fixtures/codecs/ were made by 7-Zip.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const V = require('../helpers/codec-vectors.js');
const S = require('../helpers/sevenz-craft.js');
const { LzmaCraft } = require('../helpers/lzma-craft.js');
const C = require('../helpers/bzip2-craft.js');

const ctx = V.loadCodecs(['vendor/pako.min.js', 'src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js',
  'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js', 'src/verdict.js']);
const L = ctx.PARSER_LIMITS;
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const txt = (s) => new Uint8Array(Buffer.from(s));
const pako = ctx.pako;

function budgets() {
  ctx.window.app = { _decodeBudget: new ctx.CodecBudget(), _archiveBudget: new ctx.ArchiveBudget() };
  return ctx.window.app;
}
async function analyse(bytes, name) {
  const app = budgets();
  try {
    const f = await new ctx.SevenZRenderer().analyzeForSecurity(ab(bytes), name || 'a.7z');
    return { f, app };
  } finally { delete ctx.window.app; }
}
/** Reads every listed member: [{ path, bytes | null, why, msg }]. */
async function readAll(f, order) {
  const all = f._innerFiles || [];
  const list = order ? order.map((i) => all[i]) : all;
  const out = [];
  for (const e of list) {
    if (e.skip) { out.push({ path: e.path, bytes: null, why: e.skip }); continue; }
    try {
      const b = await e.read();
      out.push({ path: e.path, bytes: b, why: b ? '' : 'null' });
    } catch (err) {
      out.push({ path: e.path, bytes: null, why: err.innerWhy || ('threw: ' + err.message), msg: err.message });
    }
  }
  return out;
}
// PARSER_LIMITS is frozen: the reader's limits and the archive budget's
// cap are replaced for the call.
const withLimits = async (over, fn) => {
  const M = ctx.SevenZMembers, B = ctx.ArchiveBudget;
  const oldL = M.limits, oldB = B._byteCap;
  M.limits = () => Object.assign({}, L, over);
  if (over.MAX_AGGREGATE_DECOMPRESSED_BYTES) B._byteCap = () => over.MAX_AGGREGATE_DECOMPRESSED_BYTES;
  try { return await fn(); } finally { M.limits = oldL; B._byteCap = oldB; }
};

// ── Builders ────────────────────────────────────────────────────────────
const LZMA = (props) => ({ id: '030101', props, nIn: 1, nOut: 1 });
const COPY = { id: '00', props: '', nIn: 1, nOut: 1 };

/** One solid folder holding `datas`, packed with `method`. */
function solid(datas, method, o) {
  const opt = o || {};
  const all = S.cat(datas);
  let coders, packs;
  if (method === 'copy') { coders = [COPY]; packs = [all]; }
  else if (method === 'lzma') { const z = S.lzmaOf(all); coders = [LZMA(z.props)]; packs = [z.bytes]; }
  else if (method === 'lzma2') { coders = [{ id: '21', props: new Uint8Array([16]), nIn: 1, nOut: 1 }]; packs = [S.lzma2Stored(all, opt.chunk || 4096)]; }
  else if (method === 'deflate') { coders = [{ id: '040108', props: '', nIn: 1, nOut: 1 }]; packs = [pako.deflateRaw(all)]; }
  else if (method === 'bzip2') { coders = [{ id: '040202', props: '', nIn: 1, nOut: 1 }]; packs = [C.stream({ level: 1, blocks: [{ data: all }] })]; }
  else throw new Error(method);
  return {
    coders, packed: [0], unpackSizes: [opt.folderSize !== undefined ? opt.folderSize : all.length], packs,
    streams: datas.map((d) => d.length), crcs: datas.map((d) => (opt.noCrc ? null : S.crc32(d))),
  };
}
const names = (n, pre) => Array.from({ length: n }, (_, i) => ({ name: `${pre || 'f'}${i}.txt` }));
const datasOf = (n, size) => Array.from({ length: n }, (_, i) => {
  const d = new Uint8Array(size || (17 + (i % 13)));
  for (let k = 0; k < d.length; k++) d[k] = (i * 31 + k * 7) & 0xFF;
  return d;
});

// ── Bytes ───────────────────────────────────────────────────────────────

test('7z members: each method gives the bytes it packed, checked against its CRC', async () => {
  const datas = datasOf(5, 300);
  for (const m of ['copy', 'lzma', 'lzma2', 'deflate', 'bzip2']) {
    const { f } = await analyse(S.folderArc([solid(datas, m)], names(5)));
    const got = await readAll(f);
    assert.deepEqual(got.map((g) => g.why), ['', '', '', '', ''], m);
    got.forEach((g, i) => assert.equal(sha(g.bytes), sha(datas[i]), `${m} ${g.path}`));
    assert.equal(f.incomplete, undefined, m);
  }
});

test('7z members: BCJ2 and the branch filters, from archives 7-Zip wrote', async () => {
  for (const name of ['libarchive-7zip-bcj2-lzma1.7z', '7z-bcj2-e8x10.7z', '7z-bcj2-mtimes.7z', '7z-bcj2-bzip2-e8x24.7z', '7z-bcj2-x86-jcc-end.7z']) {
    const { f } = await analyse(V.bytesOf(name), name);
    const got = await readAll(f);
    assert.ok(got.length > 0, name);
    for (const g of got) assert.equal(g.why, '', `${name} ${g.path}: ${g.msg}`);
  }
});

test('7z members: a 7z inside a larger buffer (after a stub) is read from its signature', async () => {
  const datas = datasOf(3, 100);
  const arc = S.folderArc([solid(datas, 'lzma')], names(3));
  const buf = S.cat([new Uint8Array(4096).fill(0x90), arc, new Uint8Array(100)]);
  budgets();
  try {
    const sub = buf.subarray(4096, 4096 + arc.length);
    const findings = { externalRefs: [] };
    const { entries } = ctx.SevenZRenderer.members(sub, 'setup.exe', findings);
    for (let i = 0; i < 3; i++) assert.equal(sha(await entries[i].read()), sha(datas[i]));
  } finally { delete ctx.window.app; }
});

// ── Solid folders: order ───────────────────────────────────────────────

test('7z members: a solid folder of thousands is decoded once in order; out of order it restarts and is charged', async () => {
  const n = 3000;
  const datas = datasOf(n);
  const total = datas.reduce((s, d) => s + d.length, 0);
  const arc = S.folderArc([solid(datas, 'lzma')], names(n));
  {
    const { f, app } = await analyse(arc);
    const got = await readAll(f);
    assert.ok(got.every((g, i) => g.why === '' && Buffer.compare(Buffer.from(g.bytes), Buffer.from(datas[i])) === 0));
    assert.equal(app._archiveBudget.bytes, total, 'each byte handed on once');
    assert.equal(app._decodeBudget.used, total, 'each byte decoded once');
  }
  {
    // Backwards: every member restarts the folder. The decoding is charged
    // to the decode budget each time (lowered here), which stops it; the
    // rest say 'budget', as a cabinet's do, and the stop says how much of
    // the budget went to decoding the folder again. The archive budget
    // counts each member once.
    const { f, app } = await analyse(arc);
    app._decodeBudget.limit = 4 * total;
    const order = Array.from({ length: n }, (_, i) => n - 1 - i);
    const got = await readAll(f, order);
    const ok = got.filter((g) => g.why === '');
    const limit = got.filter((g) => g.why === 'budget');
    assert.ok(ok.length > 0 && limit.length > 0, `${ok.length} read, ${limit.length} limit`);
    assert.equal(ok.length + limit.length, n);
    for (const g of ok) {
      const i = Number(g.path.slice(1, -4));
      assert.equal(sha(g.bytes), sha(datas[i]), g.path);
    }
    assert.ok(app._decodeBudget.used <= 4 * total, 'no read starts past the budget');
    assert.equal(app._archiveBudget.bytes, ok.reduce((t, g) => t + g.bytes.length, 0));
    assert.ok(f.incomplete.some((x) => /unpacked only in part: the decode budget/.test(x.what)));
    // Every read but the first started the folder again: what that decoded
    // again is counted, and the stop says it.
    assert.equal(f._innerFiles[0].owner.restarts, ok.length - 1);
    assert.ok(app._decodeBudget.again > 0 && app._decodeBudget.again < app._decodeBudget.used, String(app._decodeBudget.again));
    assert.equal(f._innerFiles[0].owner.again, app._decodeBudget.again);
    assert.match(limit[0].msg, /of what it spent went to decoding again folders Loupe started over/);
  }
});

test('7z members: two reads at once are one after the other, each with its own bytes', async () => {
  const datas = datasOf(40, 500);
  const { f } = await analyse(S.folderArc([solid(datas, 'lzma2')], names(40)));
  const got = await Promise.all(f._innerFiles.slice().reverse().map((e) => e.read()));
  got.reverse().forEach((b, i) => assert.equal(sha(b), sha(datas[i])));
});

test('7z members: a member skipped for its size is decoded through, charged, to reach the next', async () => {
  const big = new Uint8Array(3 * 1024 * 1024).fill(0x41);
  const small = txt('after the big one\n');
  const { f, app } = await analyse(S.folderArc([solid([small, big, small], 'lzma2', { chunk: 65536 })], names(3)));
  const a = await f._innerFiles[0].read();
  assert.equal(Buffer.from(a).toString(), 'after the big one\n');
  // Over the per-file cap a read is a 'size' stop, before any allocation.
  await withLimits({ INNER_MAX_FILE_BYTES: 1 << 20 }, async () => {
    await assert.rejects(f._innerFiles[1].read(), (e) => e.innerWhy === 'size');
  });
  // The third is reached by decoding through the second: charged to the
  // decode budget (work), not to the archive budget (bytes analysed).
  const c = await f._innerFiles[2].read();
  assert.equal(Buffer.from(c).toString(), 'after the big one\n');
  assert.equal(app._archiveBudget.bytes, small.length * 2);
  assert.equal(app._decodeBudget.used, small.length * 2 + big.length);
});

// ── Stops ───────────────────────────────────────────────────────────────

test('7z members: AES, PPMd, zstd and RISC-V are listed and named, not read', async () => {
  const d = datasOf(2, 50);
  const folder = (id) => ({ coders: [{ id, props: '', nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [100], packs: [S.cat(d)], streams: [50, 50], crcs: [null, null] });
  const { f } = await analyse(S.folderArc([folder('06f10701'), folder('030401'), folder('04f71101'), folder('0b')], names(8)));
  const why = [...f._innerFiles.map((e) => e.skip)];
  assert.deepEqual(why, ['encrypted', 'encrypted', 'unsupported', 'unsupported', 'unsupported', 'unsupported', 'unsupported', 'unsupported']);
  const row = f.incomplete.find((x) => /packed in a way Loupe does not unpack/.test(x.what));
  assert.ok(row && /PPMd \(2\)/.test(row.why) && /zstd \(2\)/.test(row.why) && /RISCV \(2\)/.test(row.why), row && row.why);
  assert.equal(row.severity, 'info');
  assert.ok(f.incomplete.some((x) => /encrypted/.test(x.what) && x.severity === 'info'));
});

/** `b` is the first b.length bytes of `d`. */
const prefixOf = (b, d) => b.length <= d.length && Buffer.compare(Buffer.from(b), Buffer.from(d.subarray(0, b.length))) === 0;
/** The container's row that names `path`, by its kind. */
const rowFor = (f, path, re) => (f.incomplete || []).find((x) => re.test(x.what) && x.why.startsWith(path + ':'));

test('7z members: what 7-Zip writes is analysed: a lying CRC with a row, a folder cut short as far as it came', async () => {
  const datas = datasOf(4, 200);
  // Lying CRC on the third: its bytes all came out, as 7-Zip writes them
  // ("CRC Failed"); analysed, with a medium row that names it.
  const s1 = solid(datas, 'lzma');
  s1.crcs[2] = (s1.crcs[2] ^ 1) >>> 0;
  let { f } = await analyse(S.folderArc([s1], names(4)));
  let got = await readAll(f);
  assert.deepEqual(got.map((g) => g.why), ['', '', '', '']);
  got.forEach((g, i) => assert.equal(sha(g.bytes), sha(datas[i])));
  const crcRow = rowFor(f, 'f2.txt', /does not match its CRC/);
  assert.ok(crcRow && crcRow.severity === 'medium', JSON.stringify(f.incomplete));
  assert.equal(f.incomplete.length, 1, 'only that row');
  // A folder that declares more than its stream holds: the third member
  // comes out in part (50 of its 200 bytes), is analysed as far as it
  // came and said to be cut; the fourth, past the end, is unreadable.
  const s2 = solid(datas, 'copy');
  s2.packs = [S.cat(datas).subarray(0, 450)];
  ({ f } = await analyse(S.folderArc([s2], names(4))));
  got = await readAll(f);
  assert.deepEqual(got.map((g) => g.why), ['', '', '', 'unreadable']);
  assert.equal(got[2].bytes.length, 50);
  assert.ok(prefixOf(got[2].bytes, datas[2]));
  const cut = rowFor(f, 'f2.txt', /is cut short/);
  assert.ok(cut && cut.severity === 'medium' && /50 of its 200 bytes/.test(cut.why), JSON.stringify(f.incomplete));
  assert.ok(rowFor(f, 'f3.txt', /did not unpack/), 'the member past the end: not read');
  // Corrupt LZMA (bytes flipped after the start): what comes out is what
  // the stream gives; a member that is not its packed bytes says why
  // (cut short, or its CRC), and one with nothing out is unreadable.
  const s3 = solid(datas, 'lzma');
  const p = Uint8Array.from(s3.packs[0]);
  for (let i = 40; i < p.length; i += 7) p[i] ^= 0x5A;
  s3.packs = [p];
  ({ f } = await analyse(S.folderArc([s3], names(4))));
  got = await readAll(f);
  got.forEach((g, i) => assert.ok(g.why === 'unreadable' || sha(g.bytes) === sha(datas[i])
    || rowFor(f, g.path, /is cut short|does not match its CRC/), `${g.path}: ${g.why}`));
});

test('7z members: truncation at every byte of the packed data and of the file never gives wrong bytes', async () => {
  const datas = datasOf(6, 40);
  for (const m of ['lzma', 'lzma2', 'deflate', 'bzip2', 'copy']) {
    const base = solid(datas, m);
    const full = base.packs[0];
    for (let k = 0; k < full.length; k += Math.max(1, Math.floor(full.length / 60))) {
      const s = Object.assign({}, base, { packs: [full.subarray(0, k)] });
      const { f } = await analyse(S.folderArc([s], names(6)));
      const got = await readAll(f);
      // Cut short, a member is all of its bytes, the part that came out
      // (said cut), or nothing: never other bytes than its own.
      got.forEach((g, i) => assert.ok(g.why === 'unreadable' || (g.why === '' && (sha(g.bytes) === sha(datas[i])
        || (prefixOf(g.bytes, datas[i]) && rowFor(f, g.path, /is cut short/)))), `${m} cut ${k}: ${g.path} ${g.why} ${g.msg || ''}`));
    }
  }
  // The whole file cut at every byte: a listing or a stop, never a throw.
  const arc = S.folderArc([solid(datas, 'lzma')], names(6));
  for (let k = 0; k <= arc.length; k++) {
    const { f } = await analyse(arc.subarray(0, k));
    const got = await readAll(f);
    got.forEach((g, i) => assert.ok(g.why !== '' || sha(g.bytes) === sha(datas[i]), `cut ${k}`));
    assert.ok(got.every((g) => !String(g.why).startsWith('threw') && g.why !== 'null'), `cut ${k}: ${got.map((g) => g.why)}`);
  }
});

test('7z members: lying sizes and counts', async () => {
  const datas = datasOf(4, 64);
  // Substream sizes that do not match the data (still within the folder).
  {
    const s = solid(datas, 'copy');
    const { f } = await analyse(S.folderArc([s], names(4), { sizes: [10, 100, 50] }));
    const got = await readAll(f);
    // CRCs are the true ones: the moved boundaries fail them. The bytes
    // come out as 7-Zip writes them, each said not to match.
    assert.deepEqual(got.map((g) => g.bytes.length), [10, 100, 50, 96]);
    assert.ok(rowFor(f, 'f0.txt', /does not match its CRC/), JSON.stringify(f.incomplete));
  }
  // A member declared 2^53 bytes or more: listed; a read of it is a size
  // stop, never an allocation.
  {
    const s = solid([txt('x')], 'copy');
    s.unpackSizes = [2n ** 60n];
    s.streams = [1, 0];
    s.crcs = [S.crc32(txt('x')), null];
    const { f } = await analyse(S.folderArc([s], names(2), { sizes: [1] }));
    const got = await readAll(f);
    assert.equal(got[0].why, '');
    assert.equal(got[1].why, 'size');
  }
  // A folder whose declared size is a gigabyte, its stream holds 64 bytes:
  // the first member reads, the next is unreadable, nothing is allocated
  // for the declared size.
  {
    const s = solid(datas.slice(0, 1), 'copy');
    s.unpackSizes = [1 << 30];
    s.streams = [64, (1 << 30) - 64];
    s.crcs = [S.crc32(datas[0]), null];
    const { f } = await analyse(S.folderArc([s], names(2)));
    const got = await readAll(f);
    assert.equal(got[0].why, '');
    assert.equal(got[1].why, 'size');
    const e = f._innerFiles[1];
    await withLimits({ INNER_MAX_FILE_BYTES: 2 ** 31 }, async () => {
      await assert.rejects(e.read(), (err) => err.innerWhy === 'limit' || err.innerWhy === 'unreadable');
    });
  }
  // More files with data than streams: 7-Zip refuses; no member is read.
  {
    const s = solid(datas.slice(0, 2), 'copy');
    const { f } = await analyse(S.folderArc([s], names(3)));
    const got = await readAll(f);
    assert.ok(got.every((g) => g.why === 'unreadable'));
  }
});

test('7z members: bombs stop at the budget, not at the declared size; bytes skipped through are work, not content', async () => {
  // 24 MiB of one byte from a few KB of LZMA, a small member after it,
  // with the archive budget lowered to 1 MiB: skipping the bomb is
  // decoding (the decode budget, the clock), not bytes handed on, so the
  // small one is read and the archive budget counts it alone.
  const BIG = 24 * 1024 * 1024;
  const after = txt('tail\n');
  const lz = new LzmaCraft({ ring: 4096 });
  lz.lit(0x41); lz.run(0, BIG - 1);
  for (const b of after) lz.lit(b);
  const folder = { coders: [LZMA(lz.props(1 << 16))], packed: [0], unpackSizes: [BIG + after.length], packs: [lz.finish()], streams: [BIG, after.length], crcs: [null, S.crc32(after)] };
  const two = [{ name: 'bomb.bin' }, { name: 'tail.txt' }];
  await withLimits({ MAX_AGGREGATE_DECOMPRESSED_BYTES: 1 << 20, INNER_MAX_FILE_BYTES: 1 << 20 }, async () => {
    const { f, app } = await analyse(S.folderArc([folder], two));
    const got = await readAll(f);
    // The first is over the per-file cap: a 'size' stop.
    assert.equal(got[0].why, 'size');
    assert.equal(got[1].why, '');
    assert.equal(Buffer.from(got[1].bytes).toString(), 'tail\n');
    assert.equal(app._archiveBudget.bytes, after.length);
    assert.equal(app._decodeBudget.used, BIG + after.length);
    assert.equal(f.incomplete, undefined);
  });
  // The decode budget cannot cover the bomb and the tail: refused before
  // decoding, and the row names the decode budget (not the scan, not the
  // archive budget) and says it has less left than the read needs, not
  // that it was spent. A limit: info, the tier stays low and the headline
  // says the archive was not all read.
  {
    const { f, app } = await analyse(S.folderArc([folder], two));
    app._decodeBudget.limit = BIG;
    await assert.rejects(f._innerFiles[1].read(), (e) => e.innerWhy === 'budget' && /decode budget/.test(e.message) && /has 24 MiB left; reaching and reading this file decodes 25,165,829 bytes/.test(e.message));
    assert.equal(app._decodeBudget.used, 0);
    assert.deepEqual(JSON.parse(JSON.stringify(f.incomplete.map((x) => [x.what, x.severity]))),
      [['the 7-Zip archive was unpacked only in part: the decode budget (bytes decoded) has less left than reaching and reading a file would take', 'info']]);
    assert.doesNotMatch(ctx.InnerFiles.WHY.budget, /was spent/);
    const v = ctx.Verdict.compute(f);
    assert.equal(v.tier, 'low');
    assert.match(ctx.Verdict.headline(v, f).text, /^Analysis incomplete: the 7-Zip archive was unpacked only in part: the decode budget/);
  }
  // The archive budget cannot cover the file itself: the row says how
  // much is left and how large the file is, without contradicting itself.
  await withLimits({ MAX_AGGREGATE_DECOMPRESSED_BYTES: 4 }, async () => {
    const { f, app } = await analyse(S.folderArc([folder], two));
    await assert.rejects(f._innerFiles[1].read(), (e) => e.innerWhy === 'limit' && /has 4 bytes left; this file is 5 bytes/.test(e.message));
    assert.equal(app._decodeBudget.used, 0);
    assert.ok(f.incomplete.some((x) => /unpacked only in part: the archive budget/.test(x.what)));
  });
  // Two LZMA stages (339 bytes → 151,521 → 1 GiB, made by Python's lzma):
  // the first 64 bytes read; the rest is past the budget. With a decode
  // budget just over what the member needs, the inner stage's own output
  // is what spends it: the stream stops itself ('budget' → 'limit').
  const v = V.vec('bomb-1gib.lzma1x2');
  const p = V.hex(v.props);
  const stages = { coders: [LZMA(p), LZMA(p)], bindPairs: [[0, 1]], packed: [1], unpackSizes: [v.size, v.stage1Size], packs: [V.bytesOf(v.file)], streams: [64, v.size - 128, 64], crcs: [null, null, null] };
  {
    const { f, app } = await analyse(S.folderArc([stages], names(3)));
    const got = await readAll(f);
    assert.deepEqual(got.map((g) => g.why), ['', 'size', 'budget']);
    assert.ok(app._decodeBudget.used < 2 << 20);
  }
  {
    const { f, app } = await analyse(S.folderArc([stages], names(3)));
    app._decodeBudget.limit = 100000;
    await assert.rejects(f._innerFiles[0].read(), (e) => e.innerWhy === 'budget');
    // Spent in the read: the row says it was spent.
    assert.deepEqual(JSON.parse(JSON.stringify(f.incomplete.map((x) => [x.what, x.severity]))),
      [['the 7-Zip archive was unpacked only in part: the decode budget (bytes decoded) was spent', 'info']]);
  }
  // A decode budget spent by other files: 'budget' too, and the row says
  // it was spent.
  {
    const r = await analyse(S.folderArc([solid([txt('x'.repeat(1000))], 'lzma')], names(1)));
    r.app._decodeBudget.charge(r.app._decodeBudget.limit);
    await assert.rejects(r.f._innerFiles[0].read(), (err) => err.innerWhy === 'budget');
    assert.deepEqual(JSON.parse(JSON.stringify(r.f.incomplete.map((x) => [x.what, x.severity]))),
      [['the 7-Zip archive was unpacked only in part: the decode budget (bytes decoded) was spent', 'info']]);
  }
  // Deflate and BZip2 holding 4 MiB for a member that declares 16 bytes:
  // exactly 16 come out.
  for (const m of ['deflate', 'bzip2']) {
    const lot = new Uint8Array(4 << 20).fill(0x42);
    const s2 = solid([lot], m);
    s2.streams = [16]; s2.unpackSizes = [16]; s2.crcs = [null];
    const r = await analyse(S.folderArc([s2], names(1)));
    const b = await r.f._innerFiles[0].read();
    assert.equal(b.length, 16, m);
    assert.ok(b.every((x) => x === 0x42), m);
  }
});

test('7z members: a folder stopped by its clock is not decoded again in the load; the next folder is read', async () => {
  const big = new Uint8Array(1 << 20).fill(0x43);
  const stalls = solid([big, txt('z'), txt('zz')], 'lzma2', { chunk: 65536 });
  const next = solid([txt('next folder')], 'lzma');
  const { f, app } = await analyse(S.folderArc([stalls, next], names(4)));
  // A deadline already past: the clock is read after 256 KiB of work, in
  // the 1 MiB decoded to get past the first member to the second.
  await withLimits({ INNER_FILE_MS: -1 }, async () => {
    await assert.rejects(f._innerFiles[1].read(), (e) => e.innerWhy === 'unpacktime' && /out of time: 0 s for one file/.test(e.message));
  });
  assert.ok(f.incomplete.some((x) => /unpacked only in part: a file took longer/.test(x.what)));
  const used = app._decodeBudget.used;
  assert.ok(used > 0 && used < big.length);
  // The members past where it stopped say so, without decoding again:
  // the first too, whose end is past that point.
  for (const i of [0, 2]) {
    await assert.rejects(f._innerFiles[i].read(), (e) => e.innerWhy === 'unpacktime' && /its folder stopped at byte [\d,]+ of its output, before this file's end \(out of time/.test(e.message));
  }
  assert.equal(app._decodeBudget.used, used, 'not decoded again');
  // The next folder is read.
  assert.equal(Buffer.from(await f._innerFiles[3].read()).toString(), 'next folder');
});

test('7z members: a time stop names the clock that stopped it: the read\'s, or the decoder\'s', async () => {
  const big = new Uint8Array(1 << 20).fill(0x44);
  for (const [over, re] of [[{ INNER_FILE_MS: -1 }, /for one file/], [{ INNER_TIME_MS: -1, INNER_FILE_MS: 600000 }, /its folder's decoder ran for 0 s/]]) {
    const { f } = await analyse(S.folderArc([solid([big, txt('after')], 'lzma2', { chunk: 65536 })], names(2)));
    await withLimits(over, async () => {
      await assert.rejects(f._innerFiles[1].read(), (e) => e.innerWhy === 'unpacktime' && re.test(e.message), JSON.stringify(over));
    });
  }
});

test('7z members: a file whose folder stops part-way through it is analysed as far as it came, and said to be cut', async () => {
  const big = new Uint8Array(1 << 20).fill(0x45);
  const { f, app } = await analyse(S.folderArc([solid([big, txt('z')], 'lzma2', { chunk: 65536 })], names(2)));
  // The clock stops it after its first slice: that part is handed on.
  let a;
  await withLimits({ INNER_FILE_MS: -1 }, async () => { a = await f._innerFiles[0].read(); });
  assert.ok(a.length > 0 && a.length < big.length && prefixOf(a, big), String(a.length));
  assert.equal(app._archiveBudget.bytes, a.length);
  const row = f.incomplete.find((x) => /unpacked only in part: a file took longer/.test(x.what));
  assert.ok(row && new RegExp(`f0.txt: ${a.length.toLocaleString('en-US')} of its 1,048,576 bytes came out and were analysed`).test(row.why), JSON.stringify(f.incomplete));
});

test('7z members: decoders kept between reads are bounded across archives (the oldest is dropped and restarts)', async () => {
  const d1 = datasOf(4, 1000), d2 = datasOf(4, 1000);
  const a = await analyse(S.folderArc([solid(d1, 'lzma')], names(4, 'a')));
  const b = await analyse(S.folderArc([solid(d2, 'lzma')], names(4, 'b')));
  await withLimits({ SEVENZ_LIVE_BYTES: 1 }, async () => {
    assert.equal(sha(await a.f._innerFiles[0].read()), sha(d1[0]));
    assert.equal(sha(await b.f._innerFiles[0].read()), sha(d2[0]));     // drops a's decoder
    assert.equal(sha(await a.f._innerFiles[1].read()), sha(d1[1]));     // a starts again
    assert.equal(sha(await b.f._innerFiles[1].read()), sha(d2[1]));
  });
  assert.ok(ctx.SevenZMembers._live.length <= 2);
});

test('7z members: kept decoders are dropped for what they hold, measured, not for what their properties declare', async () => {
  // Two archives whose folders declare 64 MiB dictionaries over 80 MiB of
  // output; only their first small members are read, so each decoder
  // holds a few KiB. A cap between the two (100 MiB) drops neither: the
  // first archive's second member continues its decoder, no restart.
  const mk = (seed) => {
    const small = datasOf(2, 1000).map((d) => d.map((x) => x ^ seed));
    const lz = new LzmaCraft({});
    for (const d of small) for (const b of d) lz.lit(b);
    lz.lit(0); lz.run(0, 80 * 1024 * 1024 - 1);
    const all = 2000 + 80 * 1024 * 1024;
    const folder = { coders: [LZMA(lz.props(64 << 20))], packed: [0], unpackSizes: [all], packs: [lz.finish()], streams: [1000, 1000, all - 2000], crcs: [S.crc32(small[0]), S.crc32(small[1]), null] };
    return { arc: S.folderArc([folder], names(3)), small };
  };
  const A = mk(1), B = mk(2);
  for (const r of ctx.SevenZMembers._live.slice()) r.drop();
  const a = await analyse(A.arc), b = await analyse(B.arc);
  await withLimits({ SEVENZ_LIVE_BYTES: 100 * 1024 * 1024 }, async () => {
    assert.equal(sha(await a.f._innerFiles[0].read()), sha(A.small[0]));
    assert.equal(sha(await b.f._innerFiles[0].read()), sha(B.small[0]));
    const held = ctx.SevenZMembers._live.map((r) => r.held());
    assert.equal(held.length, 2);
    assert.ok(held.every((h) => h > 0 && h < 1 << 20), String(held));
    assert.equal(sha(await a.f._innerFiles[1].read()), sha(A.small[1]));
    assert.equal(sha(await b.f._innerFiles[1].read()), sha(B.small[1]));
  });
  // Each byte decoded once: no restart.
  assert.equal(a.app._decodeBudget.used, 2000);
  assert.equal(b.app._decodeBudget.used, 2000);
  for (const r of ctx.SevenZMembers._live.slice()) r.drop();
});

// ── Nested archives ─────────────────────────────────────────────────────
// 7z archives inside a 7z, whose decoders' windows really fill: small
// dictionaries (64 KiB) and a lowered SEVENZ_LIVE_BYTES stand for 128 MiB
// windows and the 192 MiB cap.

const D = 64 * 1024;
/** One LZMA folder of `parts` (bytes, or { zeros: n }) with a D window;
 *  the members are the parts, named `names`. */
function lzmaArc(parts, fileNames) {
  const lz = new LzmaCraft({});
  const sizes = [], crcs = [];
  for (const p of parts) {
    if (p instanceof Uint8Array) {
      for (const b of p) lz.lit(b);
      sizes.push(p.length); crcs.push(S.crc32(p));
    } else {
      lz.lit(0); lz.run(0, p.zeros - 1);
      sizes.push(p.zeros); crcs.push(S.crc32(new Uint8Array(p.zeros)));
    }
  }
  const all = sizes.reduce((a, b) => a + b, 0);
  const folder = { coders: [LZMA(lz.props(D))], packed: [0], unpackSizes: [all], packs: [lz.finish()], streams: sizes, crcs };
  return S.folderArc([folder], fileNames.map((name) => ({ name })));
}
const isSevenZ = (b) => b.length > 6 && b[0] === 0x37 && b[1] === 0x7A && b[2] === 0xBC;
/** The contents scan's walk, as app-inner-scan.js makes it: members in
 *  order, one past `skipOver` bytes skipped for its size, a member being
 *  analysed (here: a 7z listed and scanned in turn) is on
 *  InnerFiles.active. Returns the bytes read by path, and the most
 *  decoders held at once after any read. */
async function scanNested(bytes, skipOver, maxDepth) {
  const got = {}, archives = [];
  let most = 0;
  const walk = async (b, prefix, depth) => {
    const m = ctx.SevenZRenderer.members(b, 'a.7z', { externalRefs: [] });
    archives.push(m.parsed.members);
    for (const e of m.entries) {
      if (e.size > skipOver) continue;
      let data;
      try { data = await e.read(); } catch (err) { got[prefix + e.path] = err.innerWhy + ': ' + err.message; continue; }
      most = Math.max(most, ctx.SevenZMembers._live.length);
      got[prefix + e.path] = data;
      ctx.InnerFiles.enter(e);
      try {
        if (isSevenZ(data) && depth < maxDepth) await walk(data, prefix + e.path + '/', depth + 1);
      } finally { ctx.InnerFiles.leave(e); }
    }
  };
  await walk(bytes, '', 1);
  return { got, archives, most };
}
const dropAll = () => { for (const r of ctx.SevenZMembers._live.slice()) r.drop(); };

test('7z members: the decoder of an archive a read is inside of is not dropped for the nested archive\'s', async () => {
  // Outer [in1.7z, fill1, in2.7z, fill2, in3.7z, fill3, payload]; each
  // inner [t.txt, read.bin (fills its window), zeros.bin (skipped for its
  // size)]. A cap of 100 KiB holds one window and not two. Before, each
  // nested scan pushed the outer decoder out and the outer folder started
  // again from its first byte for the next member (twice here), charged
  // again each time.
  const t = txt('inner text\n'.repeat(20)), payload = txt('the payload, last in the outer folder');
  const inner = lzmaArc([t, { zeros: 80 * 1024 }, { zeros: 200 * 1024 }], ['t.txt', 'read.bin', 'zeros.bin']);
  const fill = { zeros: 100 * 1024 };
  const outer = lzmaArc([inner, fill, inner, fill, inner, fill, payload], ['in1.7z', 'fill1', 'in2.7z', 'fill2', 'in3.7z', 'fill3', 'z.txt']);
  dropAll();
  const app = budgets();
  let r;
  try {
    r = await withLimits({ SEVENZ_LIVE_BYTES: 100 * 1024 }, () => scanNested(outer, 90 * 1024, 3));
  } finally { delete ctx.window.app; }
  assert.equal(Buffer.from(r.got['z.txt']).toString(), Buffer.from(payload).toString());
  for (const k of [1, 2, 3]) assert.equal(r.got[`in${k}.7z/read.bin`].length, 80 * 1024);
  const [outerArc, ...inners] = r.archives;
  assert.equal(outerArc.restarts, 0, 'the outer folder is decoded once');
  assert.ok(inners.every((a) => a.restarts === 0));
  // Each byte decoded once: the outer folder, and each inner folder up to
  // the end of read.bin.
  const outerSize = 3 * (inner.length + fill.zeros) + payload.length;
  assert.equal(app._decodeBudget.used, outerSize + 3 * (t.length + 80 * 1024));
  assert.equal(app._decodeBudget.again, 0);
  // At most the outer decoder and one inner one at once.
  assert.ok(r.most <= 2, String(r.most));
  dropAll();
});

test('7z members: three levels of nested archives keep their decoders; a fourth level pushes out the outermost', async () => {
  // a.7z [b.7z [c.7z [x.txt, y.txt], fill], fill, last.txt] with every
  // window filled before the archive inside it is read: while c's members
  // are read, a's and b's decoders are kept (three windows over a cap of
  // one), and none of the three folders starts again.
  const x = txt('x'.repeat(300)), y = txt('y'.repeat(300));
  const fill = { zeros: 70 * 1024 };
  const c = lzmaArc([fill, x, y], ['fc', 'x.txt', 'y.txt']);
  const b = lzmaArc([fill, c, txt('b end')], ['fb', 'c.7z', 'b.txt']);
  const a = lzmaArc([fill, b, txt('a end')], ['fa', 'b.7z', 'last.txt']);
  dropAll();
  ctx.SevenZMembers.peak = 0;
  const app = budgets();
  let r;
  try {
    r = await withLimits({ SEVENZ_LIVE_BYTES: 100 * 1024 }, () => scanNested(a, 64 * 1024, 3));
  } finally { delete ctx.window.app; }
  assert.equal(Buffer.from(r.got['b.7z/c.7z/y.txt']).toString(), Buffer.from(y).toString());
  assert.equal(Buffer.from(r.got['last.txt']).toString(), 'a end');
  assert.deepEqual(r.archives.map((m) => m.restarts), [0, 0, 0]);
  assert.equal(app._decodeBudget.again, 0);
  assert.equal(r.most, 3);
  // What they held at once: three windows and their tables, not more.
  assert.ok(ctx.SevenZMembers.peak > 3 * D && ctx.SevenZMembers.peak < 3 * (D + 32 * 1024), String(ctx.SevenZMembers.peak));
  dropAll();
  // One level more than the contents scan follows (INNER_MAX_DEPTH 3):
  // the reader keeps the decoders of the two archives nearest the read,
  // so the outermost gives way, and its next member starts its folder
  // again, said on the decode budget.
  const z = lzmaArc([fill, a, txt('z end')], ['fz', 'a.7z', 'zz.txt']);
  const app2 = budgets();
  try {
    r = await withLimits({ SEVENZ_LIVE_BYTES: 100 * 1024 }, () => scanNested(z, 64 * 1024, 4));
  } finally { delete ctx.window.app; }
  assert.equal(Buffer.from(r.got['zz.txt']).toString(), 'z end');
  assert.equal(r.most, 3, 'never more than three decoders');
  assert.equal(r.archives[0].restarts, 1);
  assert.ok(app2._decodeBudget.again > 0 && r.archives[0].again === app2._decodeBudget.again);
  dropAll();
});

test('7z members: a kept decoder is not dropped for idleness while a member of its archive is analysed', async () => {
  const datas = datasOf(3, 500);
  const m = members(S.folderArc([solid(datas, 'lzma')], names(3)));
  dropAll();
  const M = ctx.SevenZMembers;
  const oldIdle = M.IDLE_MS;
  M.IDLE_MS = 5;
  try {
    assert.equal(sha(await m.entries[0].read()), sha(datas[0]));
    ctx.InnerFiles.enter(m.entries[0]);
    await new Promise((res) => setTimeout(res, 60));
    assert.equal(M._live.length, 1, 'kept while its member is analysed');
    ctx.InnerFiles.leave(m.entries[0]);
    await new Promise((res) => setTimeout(res, 60));
    assert.equal(M._live.length, 0, 'dropped once it is not');
  } finally { M.IDLE_MS = oldIdle; }
  assert.equal(sha(await m.entries[1].read()), sha(datas[1]));
  assert.equal(m.arc.restarts, 1);
  dropAll();
});

/** The members of an archive through SevenZRenderer.members, with the
 *  archive's reader (its counts). */
function members(bytes) {
  const app = budgets();
  const findings = { externalRefs: [] };
  try {
    const { parsed, entries } = ctx.SevenZRenderer.members(bytes, 'a.7z', findings);
    return { arc: parsed.members, parsed, entries, findings, app };
  } finally { delete ctx.window.app; }
}
const DEFLATE = { id: '040108', props: '', nIn: 1, nOut: 1 };

test('7z members: Deflate of empty blocks hands the thread back while it works without output', async () => {
  // A folder Deflate ← LZMA whose LZMA output is 1 MiB of empty Deflate
  // blocks, then the members in a stored block. Before, one read() of
  // the folder fed every block inside itself; now it returns an empty
  // array every 128 KiB of input with no output, and the reader comes
  // back to its loop (where it yields) each time.
  const datas = [txt('first\n'), txt('second\n'), txt('third and last\n')];
  const pairs = Math.ceil((1 << 20) / 23);
  const z = S.lzmaOfDeflateEmpty(pairs, S.cat(datas));
  const folder = { coders: [DEFLATE, LZMA(z.props)], bindPairs: [[0, 1]], packed: [1], unpackSizes: [S.cat(datas).length, z.size], packs: [z.bytes], streams: datas.map((d) => d.length), crcs: datas.map((d) => S.crc32(d)) };
  const m = members(S.folderArc([folder], names(3)));
  const got = [];
  for (const e of m.entries) got.push(Buffer.from(await e.read()).toString());
  assert.deepEqual(got, ['first\n', 'second\n', 'third and last\n']);
  assert.ok(m.arc.waits >= 6, `${m.arc.waits} reads with nothing yet, of ${m.arc.pulls}`);
  assert.equal(m.arc.restarts, 0);
  assert.equal(m.findings.incomplete, undefined);
  // The input that gave no output is charged as it is read (work), with
  // the LZMA output under it: about twice the blocks.
  assert.ok(m.app._decodeBudget.used >= 2 * pairs * 23, String(m.app._decodeBudget.used));
});

test('7z members: an input a coder holds is gathered in steps from the first read, under the read\'s deadline', async () => {
  // LZMA ← Deflate ← LZMA: the outer LZMA holds Deflate's output, which
  // comes after 1 MiB of empty blocks. The folder opens without reading
  // anything; the gathering comes back to the reader between steps.
  const content = txt('held content: the outer LZMA reads it whole\n'.repeat(20));
  const outer = S.lzmaOf(content);
  const pairs = Math.ceil((1 << 20) / 23);
  const inner = S.lzmaOfDeflateEmpty(pairs, outer.bytes);
  const folder = {
    coders: [LZMA(outer.props), DEFLATE, LZMA(inner.props)], bindPairs: [[0, 1], [1, 2]], packed: [2],
    unpackSizes: [content.length, outer.bytes.length, inner.size], packs: [inner.bytes], streams: [content.length], crcs: [S.crc32(content)],
  };
  const arcBytes = S.folderArc([folder], names(1));
  {
    const m = members(arcBytes);
    assert.equal(sha(await m.entries[0].read()), sha(content));
    assert.ok(m.arc.waits >= 6, `${m.arc.waits} of ${m.arc.pulls}`);
  }
  // The read's deadline is in force before the folder opens: past it, the
  // gathering stops at the clock's first look (after 256 KiB of work), not
  // at its end, and the stop names the read's clock.
  {
    const m = members(arcBytes);
    await withLimits({ INNER_FILE_MS: -1 }, async () => {
      await assert.rejects(m.entries[0].read(), (e) => e.innerWhy === 'unpacktime' && /for one file/.test(e.message));
    });
    assert.ok(m.app._decodeBudget.used < (1 << 20), String(m.app._decodeBudget.used));
  }
});

test('7z members: every stage hands an empty read up, and the bytes are the same', async () => {
  // A source that gives nothing every other read (what Deflate on empty
  // blocks gives) as the Copy coder, under every stage that reads another
  // coder's output: BCJ2's four inputs, the filters, Delta, LZMA (held),
  // Deflate, Copy over Copy. Read with `yields`, the folder gives the same
  // bytes as without, and empty reads reach the top.
  class Stutter extends ctx.Codecs.Stream {
    constructor(b) { super(null); this._b = b; this._p = 0; this._odd = false; }
    _read(max) {
      this._odd = !this._odd;
      if (this._odd) return new Uint8Array(0);
      if (this._p >= this._b.length) return this._end();
      const n = Math.min(max, 1 + (this._p % 7), this._b.length - this._p);
      const out = this._b.slice(this._p, this._p + n);
      this._p += n;
      this._took(n, false);
      return out;
    }
  }
  const stutterCopy = { Copy: (inputs) => new Stutter(inputs[0] instanceof Uint8Array ? inputs[0] : ctx.Codecs.readAll(inputs[0], 1 << 24).bytes) };
  const drainYield = (s) => {
    const parts = [];
    let empty = 0, c;
    for (let k = 0; k < 1e7; k++) {
      c = s.read(1 << 16);
      if (c === null) break;
      if (!c.length) { empty++; continue; }
      parts.push(Buffer.from(c));
    }
    return { bytes: Buffer.concat(parts), error: s.error, empty };
  };
  const one = (id, props) => ({ id, props: props || '', nIn: 1, nOut: 1 });
  const data = Uint8Array.from({ length: 5000 }, (_, i) => [0xE8, 0x10, 0x20, 0x0F, 0x85, i & 0xFF][i % 6]);
  const cases = [];
  // A filter over Copy, and Copy over Copy.
  for (const id of ['04', '05', '07', '08', '09', '0a', '06', '03']) {
    cases.push({ name: SEVEN(id), folder: { coders: [one(id, id === '03' ? '00' : ''), one('00')], bindPairs: [[0, 1]], packed: [1], unpackSizes: [data.length, data.length] }, packs: [data] });
  }
  cases.push({ name: 'Copy over Copy', folder: { coders: [one('00'), one('00')], bindPairs: [[0, 1]], packed: [1], unpackSizes: [data.length, data.length] }, packs: [data] });
  // LZMA holding Copy's output; Deflate reading it.
  const z = S.lzmaOf(data.subarray(0, 2000));
  cases.push({ name: 'LZMA held', folder: { coders: [LZMA(z.props), one('00')], bindPairs: [[0, 1]], packed: [1], unpackSizes: [2000, z.bytes.length] }, packs: [z.bytes] });
  const d = pako.deflateRaw(data);
  cases.push({ name: 'Deflate', folder: { coders: [DEFLATE, one('00')], bindPairs: [[0, 1]], packed: [1], unpackSizes: [data.length, d.length] }, packs: [d] });
  // BCJ2 with each input through the stuttering Copy.
  {
    const e = bcj2Split(data);
    const sizes = [e.main.length, e.call.length, e.jump.length, e.rc.length];
    cases.push({
      name: 'BCJ2',
      folder: {
        coders: [{ id: '0303011b', props: '', nIn: 4, nOut: 1 }, one('00'), one('00'), one('00'), one('00')],
        bindPairs: [[0, 1], [1, 2], [2, 3], [3, 4]], packed: [4, 5, 6, 7], unpackSizes: [data.length].concat(sizes),
      },
      packs: [e.main, e.call, e.jump, e.rc],
    });
  }
  const hexed = (f) => Object.assign({}, f, { coders: f.coders.map((c) => Object.assign({}, c, { props: V.hex(c.props) })) });
  for (const c of cases) {
    const plain = V.drain(ctx.SevenZFolder.open(hexed(c.folder), c.packs, {}));
    const got = drainYield(ctx.SevenZFolder.open(hexed(c.folder), c.packs, { yields: true, coders: stutterCopy }));
    assert.equal(plain.error, null, `${c.name}: ${plain.error && plain.error.message}`);
    assert.equal(got.error, null, `${c.name}: ${got.error && got.error.message}`);
    assert.ok(got.bytes.equals(plain.bytes), c.name);
    assert.ok(got.empty > 0, `${c.name}: no empty read reached the top`);
  }
});
const SEVEN = (id) => ctx.SevenZFolder.methodName(id);
/** BCJ2's four streams for `data`, every jump converted that fits. */
function bcj2Split(data) {
  const { RangeEncoder } = require('../helpers/lzma-craft.js');
  const rc = new RangeEncoder();
  const p = new Uint16Array(258).fill(1024);
  const main = [], call = [], jump = [];
  let prev = 0;
  for (let i = 0; i < data.length;) {
    const b = data[i++];
    main.push(b);
    const isJ = (b & 0xFE) === 0xE8 || (prev === 0x0F && (b & 0xF0) === 0x80);
    if (!isJ) { prev = b; continue; }
    const pi = b === 0xE8 ? prev : (b === 0xE9 ? 256 : 257);
    if (i + 4 <= data.length) {
      rc.bit(p, pi, 1);
      const abs = ((data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)) + i + 4) >>> 0;
      (b === 0xE8 ? call : jump).push(abs >>> 24, (abs >>> 16) & 0xFF, (abs >>> 8) & 0xFF, abs & 0xFF);
      prev = data[i + 3];
      i += 4;
    } else { rc.bit(p, pi, 0); prev = b; }
  }
  return { main: Uint8Array.from(main), call: Uint8Array.from(call), jump: Uint8Array.from(jump), rc: Uint8Array.from(rc.finish()) };
}

test('7z members: Deflate cut short or stopped below gives what it inflated before the stop, as 7-Zip writes it', async () => {
  // pako keeps up to 64 KiB of output in its chunk; a stop used to drop
  // it. 40,000 bytes of text, its Deflate cut at every 997th byte: the
  // stream gives a prefix of the text, then 'truncated'; more of the
  // text for more of the stream, nothing past what came in.
  const text = Uint8Array.from(Buffer.from('line of text for the deflate stream, number '.repeat(1000).slice(0, 40000)));
  const d = pako.deflateRaw(text, { level: 1 });
  let last = -1;
  for (let k = 997; k < d.length; k += 997) {
    const got = V.drain(ctx.Inflate.raw(d.subarray(0, k), { outSize: text.length }, {}));
    assert.equal(got.error && got.error.code, 'truncated', `cut ${k}`);
    assert.ok(got.bytes.length > 0 && prefixOf(got.bytes, text), `cut ${k}: ${got.bytes.length}`);
    assert.ok(got.bytes.length >= last, `cut ${k}`);
    last = got.bytes.length;
  }
  // In a folder, a member whose Deflate data is cut: analysed as far as
  // it came (before: nothing, 'unreadable').
  const s = solid([text], 'deflate');
  s.packs = [d.subarray(0, Math.floor(d.length / 2))];
  const { f } = await analyse(S.folderArc([s], names(1)));
  const b = await f._innerFiles[0].read();
  assert.ok(b.length > 0 && b.length < text.length && prefixOf(b, text), String(b.length));
  assert.ok(rowFor(f, 'f0.txt', /is cut short/));
});

test('7z members: a coder whose held input stops decodes what came before the stop, as 7-Zip\'s streaming coders do', async () => {
  // LZMA ← Copy, the Copy declaring the whole LZMA stream and its packed
  // data cut in half: the LZMA coder decodes the half that came (a prefix
  // of the file), then the stop is said. Before: the held input failed
  // whole and nothing came out.
  const text = txt('a line that the outer LZMA coder packs, given whole once.\n'.repeat(400));
  const z = S.lzmaOf(text);
  const folder = { coders: [LZMA(z.props), COPY], bindPairs: [[0, 1]], packed: [1], unpackSizes: [text.length, z.bytes.length], packs: [z.bytes.subarray(0, z.bytes.length >> 1)], streams: [text.length], crcs: [S.crc32(text)] };
  const { f } = await analyse(S.folderArc([folder], names(1)));
  const b = await f._innerFiles[0].read();
  assert.ok(b.length > 0 && b.length < text.length && prefixOf(b, text), String(b.length));
  const row = rowFor(f, 'f0.txt', /is cut short/);
  assert.ok(row && /a 7z coder gives \d+ of the \d+ bytes it declares/.test(row.why), JSON.stringify(f.incomplete));
});

test('7z file list: Deflate charges the input that gives no output as it reads it', () => {
  // Deflate ← LZMA, the LZMA output 4 MiB of empty Deflate blocks, under
  // a budget of 1 MiB (as the file list's own budget is): the LZMA output
  // and the input Deflate read with no output are both charged as they
  // come, so it stops after about half a MiB of blocks, not a whole one.
  const pairs = Math.ceil((4 << 20) / 23);
  const z = S.lzmaOfDeflateEmpty(pairs, txt('the list'));
  const folder = { coders: [{ id: '040108', props: new Uint8Array(0), nIn: 1, nOut: 1 }, { id: '030101', props: z.props, nIn: 1, nOut: 1 }], bindPairs: [[0, 1]], packed: [1], unpackSizes: [8, z.size] };
  const budget = new ctx.CodecBudget(1 << 20);
  const s = ctx.SevenZFolder.open(folder, [z.bytes], { budget });
  const r = ctx.Codecs.readAll(s, 8);
  assert.equal(r.error && r.error.code, 'budget');
  assert.ok(s.consumed <= (1 << 19) + 65536, String(s.consumed));
  assert.ok(budget.used <= (1 << 20) + 65536, String(budget.used));
});

test('7z file list: the main streams\' folders are walked once, linearly, under the file list\'s clock', async () => {
  // 3,000 folders that hold no file, each with a folder CRC, then one
  // that holds the file. Each folder's CRC is found from a running count
  // (before: every CRC before it counted again, 4.5 million bit reads).
  const n = 3000;
  const empty = { coders: [COPY], packed: [0], unpackSizes: [0], packs: [new Uint8Array(0)], streams: [], crcs: [], folderCrc: 0 };
  const last = solid([txt('only')], 'copy');
  last.folderCrc = S.crc32(txt('only'));
  last.crcs = [null];
  const folders = Array.from({ length: n }, () => empty).concat([last]);
  const arc = S.folderArc(folders, [{ name: 'only.txt' }]);
  const R = ctx._SevenZReader, bit = R.bit, readFolder = R.prototype._readFolder;
  let calls = 0, reads = 0, copies = 0;
  R.bit = (v, i) => { calls++; return bit(v, i); };
  // Folder records read, and the byte arrays taken out of them.
  R.prototype._readFolder = function (c, keep) {
    reads++;
    const bytes = c.bytes;
    c.bytes = function (k) { copies++; return bytes.call(this, k); };
    try { return readFolder.call(this, c, keep); } finally { c.bytes = bytes; }
  };
  let m;
  try { m = members(arc); } finally { R.bit = bit; R.prototype._readFolder = readFolder; }
  assert.ok(calls <= 4 * (n + 1), `${calls} bit reads for ${n + 1} folders`);
  assert.equal(m.parsed.layout.walked, n + 1);
  // Each folder record is read and checked once; the walk passes over
  // the ones that hold no file, and only the folder kept is read again
  // (before: every folder read twice, each coder's id taken out each
  // time, kept or not).
  assert.equal(reads, n + 2, `${reads} folder reads for ${n + 1} folders`);
  assert.equal(copies, 0, `${copies} byte arrays taken out of folder records`);
  assert.equal(Buffer.from(await m.entries[0].read()).toString(), 'only');
  // Past the clock (a deadline already gone), the walk stops at its first
  // look, after 1,023 folders; the file not reached says 'limit', and the
  // row says the file list took too long.
  const Z = ctx.SevenZRenderer, old = Z.limits;
  Z.limits = () => Object.assign({}, L, { SEVENZ_HEADER_MS: -1 });
  try { m = members(arc); } finally { Z.limits = old; }
  assert.equal(m.parsed.layout.walked, 1023);
  assert.equal(m.entries[0].skip, 'limit');
  assert.ok(m.findings.incomplete.some((x) => /unpacked only in part: its file list took longer/.test(x.what) && /only\.txt: /.test(x.why)), JSON.stringify(m.findings.incomplete));
});

test('7z view: a row whose read fails says why in the page', async () => {
  const s = solid([txt('abc')], 'copy');
  s.packs = [new Uint8Array(0)];
  const m = members(S.folderArc([s], names(1)));
  const r = new ctx.SevenZRenderer();
  r._parsed = m.parsed;
  const said = [];
  ctx.window.app = { _toast: (msg, type) => said.push([msg, type]) };
  try {
    await r._openMember({ _7zRef: m.parsed.files[0], _7zPath: 'f0.txt' }, null);
  } finally { delete ctx.window.app; }
  assert.equal(said.length, 1);
  assert.equal(said[0][1], 'error');
  assert.match(said[0][0], /^f0\.txt was not opened: its folder ends after 0 bytes/);
});

test('7z view: a member cut short opens as far as the contents scan analysed it, and says it is cut', async () => {
  // A Deflate folder [a.txt, b.txt] whose packed data is cut inside a.txt:
  // the scan analyses a.txt's first part; a click on its row gives the
  // same part (before: refused, "its folder stopped at byte …"), b.txt
  // past the stop is still refused without decoding.
  const text = Uint8Array.from(Buffer.from('line of text for the deflate stream, number '.repeat(1000).slice(0, 40000)));
  const s = solid([text, txt('after the stop')], 'deflate');
  s.packs = [s.packs[0].subarray(0, Math.floor(s.packs[0].length / 2))];
  const m = members(S.folderArc([s], names(2)));
  const scanned = await m.entries[0].read();
  assert.ok(scanned.length > 0 && scanned.length < text.length && prefixOf(scanned, text), String(scanned.length));
  const used = m.app._decodeBudget.used;
  const r = new ctx.SevenZRenderer();
  r._parsed = m.parsed;
  const said = [], opened = [];
  const wrap = { dispatchEvent: (ev) => opened.push(ev.detail) };
  ctx.window.app = { _toast: (msg, type) => said.push([msg, type]) };
  const OldFile = ctx.File, OldEvent = ctx.CustomEvent;
  ctx.File = class { constructor(parts, name) { this.parts = parts; this.name = name; } };
  ctx.CustomEvent = class { constructor(type, o) { this.type = type; this.detail = o.detail; } };
  try {
    await r._openMember({ _7zRef: m.parsed.files[0], _7zPath: 'f0.txt' }, wrap);
    await r._openMember({ _7zRef: m.parsed.files[1], _7zPath: 'f1.txt' }, wrap);
  } finally { delete ctx.window.app; ctx.File = OldFile; ctx.CustomEvent = OldEvent; }
  assert.equal(opened.length, 1);
  assert.equal(sha(opened[0].parts[0]), sha(scanned));
  assert.deepEqual(said.map((x) => x[1]), ['info', 'error']);
  assert.match(said[0][0], new RegExp(`^f0\\.txt is cut short: ${scanned.length.toLocaleString('en-US')} of its 40,000 bytes came out`));
  assert.match(said[1][0], /^f1\.txt was not opened: its folder stopped at byte/);
  // The part decoded once more, up to the stop; nothing past it.
  assert.equal(m.app._decodeBudget.used, 2 * used);
  // One row on the archive says it is cut, as before the click.
  assert.equal(m.findings.incomplete.filter((x) => /is cut short/.test(x.what)).length, 1);
});

// ── Listing shapes ──────────────────────────────────────────────────────

test('7z members: empty files, directories and a folder with no substreams map members to the right streams', async () => {
  const a = txt('first'), b = txt('second'), c = txt('third');
  const f1 = solid([a], 'copy');
  const empty = { coders: [COPY], packed: [0], unpackSizes: [3], packs: [txt('zzz')], streams: [], crcs: [] };
  const f3 = solid([b, c], 'lzma');
  const files = [{ name: 'd', dir: true }, { name: 'a.txt' }, { name: 'e.txt', empty: true }, { name: 'b.txt' }, { name: 'c.txt' }];
  const { f } = await analyse(S.folderArc([f1, empty, f3], files));
  assert.deepEqual([...f._innerFiles.map((e) => e.path)], ['a.txt', 'b.txt', 'c.txt']);
  const got = await readAll(f);
  assert.deepEqual(got.map((g) => Buffer.from(g.bytes).toString()), ['first', 'second', 'third']);
});

test('7z members: names that are object keys, and a name given twice, are files of their own', async () => {
  const datas = [txt('one'), txt('two'), txt('three'), txt('four')];
  const files = [{ name: '__proto__' }, { name: 'constructor' }, { name: 'evil.exe' }, { name: 'evil.exe' }];
  const { f } = await analyse(S.folderArc([solid(datas, 'copy')], files));
  assert.deepEqual([...f._innerFiles.map((e) => e.path)], ['__proto__', 'constructor', 'evil.exe', 'evil.exe (2)']);
  const got = await readAll(f);
  assert.deepEqual(got.map((g) => Buffer.from(g.bytes).toString()), ['one', 'two', 'three', 'four']);
});

test('7z members: a folder past the coder caps, or one whose windows are past the cap, is unsupported and named', async () => {
  const d = [txt('abc')];
  // Nine Copy coders in a chain: past SEVENZ_MEMBER_CODERS.
  const n = 9;
  const chain = { coders: Array.from({ length: n }, () => COPY), bindPairs: Array.from({ length: n - 1 }, (_, i) => [i, i + 1]), packed: [n - 1], unpackSizes: new Array(n).fill(3), packs: [d[0]], streams: [3], crcs: [S.crc32(d[0])] };
  const { f } = await analyse(S.folderArc([chain], names(1)));
  assert.equal(f._innerFiles[0].skip, 'unsupported');
  // Two LZMA coders each declaring a 4 GiB dictionary over 2 GiB outputs.
  const z = S.lzmaOf(d[0]);
  const props = Uint8Array.from(z.props); props[1] = 0xFF; props[2] = 0xFF; props[3] = 0xFF; props[4] = 0xFF;
  const two = { coders: [LZMA(props), LZMA(props)], bindPairs: [[0, 1]], packed: [1], unpackSizes: [2 ** 31, 2 ** 31], packs: [z.bytes], streams: [2 ** 31], crcs: [null] };
  const r = await analyse(S.folderArc([two], names(1)));
  assert.equal(r.f._innerFiles[0].skip, 'unsupported');
  assert.ok(r.f.incomplete.some((x) => /does not unpack/.test(x.what) && /LZMA/.test(x.why)));
});

test('7z members: the listing and every read of a hostile header cost bounded time and never throw', async () => {
  // Mutants of a two-folder archive's header: listing and reading each.
  const datas = datasOf(3, 30);
  const base = S.folderArc([solid(datas.slice(0, 2), 'lzma'), solid(datas.slice(2), 'copy')], names(3));
  const { body, hdr } = S.split(base);
  let seed = 7;
  const rnd = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 4294967296; };
  const t0 = Date.now();
  for (let k = 0; k < 400; k++) {
    const h = Uint8Array.from(hdr);
    const edits = 1 + Math.floor(rnd() * 3);
    for (let e = 0; e < edits; e++) h[1 + Math.floor(rnd() * (h.length - 1))] = Math.floor(rnd() * 256);
    const { f } = await analyse(S.archive([body], h));
    const got = await readAll(f);
    for (const g of got) assert.ok(!String(g.why).startsWith('threw') && g.why !== 'null', `mutant ${k}: ${g.path} ${g.why}`);
  }
  assert.ok(Date.now() - t0 < 60000);
});

test('7z members: a Copy or BZip2 coder with properties is not decoded (7-Zip refuses it as an unsupported feature)', async () => {
  const d = txt('payload');
  const withProps = (id) => ({ coders: [{ id, props: '01', nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [d.length], packs: [d], streams: [d.length], crcs: [S.crc32(d)] });
  for (const id of ['00', '040202']) {
    const { f } = await analyse(S.folderArc([withProps(id)], names(1)));
    assert.equal(f._innerFiles[0].skip, 'unsupported', id);
  }
});

test('7z members: stops thrown by read() name their reason (InnerFiles.stop)', () => {
  const e = ctx.InnerFiles.stop('limit', 'spent');
  assert.equal(e.innerWhy, 'limit');
  assert.equal(e.message, 'spent');
  assert.equal(ctx.InnerFiles.stop('nonsense').innerWhy, 'error');
});

test('archive budget: decoded bytes stop extraction, never a listing', () => {
  const b = new ctx.ArchiveBudget();
  assert.equal(b.decoded(L.MAX_AGGREGATE_DECOMPRESSED_BYTES), true);
  assert.equal(b.decoded(1), false);
  assert.equal(b.bytesLeft, 0);
  assert.match(b.decodedReason, /256 MiB/);
  // Listing goes on: entries only.
  assert.equal(b.consume(1, 0), true);
  assert.equal(b.exhausted, false);
});
