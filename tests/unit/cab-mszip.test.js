'use strict';
// cab-mszip.test.js — the members of a cabinet's stored and MSZIP folders
// (src/renderers/cab-renderer.js): an MSZIP block's history is the folder's
// output before it, damage is said with its reason and never gives other
// bytes, and every count and size the file declares is held to the bytes
// it has. The cabinets are built by tests/helpers/cab-builder.js.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const { loadModules } = require('../helpers/load-bundle.js');
const { cab, mszipBlocks, storedBlocks, blockOffset } = require('../helpers/cab-builder.js');
const { stored, fixed, emptyDynamicThen } = require('../helpers/deflate-craft.js');

const load = () => loadModules(
  ['vendor/pako.min.js', 'src/constants.js', 'src/decompressor.js', 'src/codecs/codec-budget.js',
    'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/cab-renderer.js', 'src/verdict.js'],
  { expose: ['CabRenderer', 'Decompressor', 'CodecBudget', 'PARSER_LIMITS', 'InnerFiles', 'Verdict'] },
);
const ctx = load();
const { CabRenderer, Decompressor } = ctx;

const ab = b => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);

// Text that compresses, and that later blocks reach back into.
function text(n, seed) {
  const words = ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf', 'hotel', 'india', 'juliet'];
  let x = seed || 7;
  const parts = [];
  let len = 0;
  while (len < n) {
    x = (x * 1103515245 + 12345) >>> 0;
    const w = words[x % words.length] + ((x >>> 8) % 97) + ' ';
    parts.push(w);
    len += w.length;
  }
  return Buffer.from(parts.join('').slice(0, n));
}

// Analyse `bytes`; read every listed member. `rows[path]` is the bytes
// read or null; `said` the analysis-incomplete entries.
async function analyse(bytes, c) {
  const r = new (c || ctx).CabRenderer();
  const f = await r.analyzeForSecurity(ab(bytes), 'test.cab');
  const rows = {}, why = {};
  for (const e of f._innerFiles || []) {
    if (e.skip) { rows[e.path] = { skip: e.skip }; continue; }
    // A read that stops says why (InnerFiles.stop); null is damage.
    try { rows[e.path] = await e.read(); } catch (err) {
      if (!err.innerWhy) throw err;
      rows[e.path] = null;
      why[e.path] = err.innerWhy;
    }
  }
  return { f, rows, why, said: f.incomplete || [], r };
}

// Members laid out one after another in folder 0.
function members(sizes, folder) {
  let at = 0;
  return sizes.map((size, i) => { const m = { name: 'm' + i + '.txt', size, uoff: at, folder: folder || 0 }; at += size; return m; });
}

function noUndefined(said) {
  for (const s of said) assert.ok(!/undefined/.test(s.what + ' ' + s.why), `"undefined" in: ${s.what} (${s.why})`);
}

test('inflateRawBlock: history, a stop at the declared size, pako\'s reason', () => {
  const hist = text(40000, 3);
  const next = Buffer.concat([hist.subarray(1000, 9000), text(500, 9)]);
  const z = zlib.deflateRawSync(next, { dictionary: hist.subarray(hist.length - 32768) });
  const ok = Decompressor.inflateRawBlock(z, next.length, hist.subarray(hist.length - 32768));
  assert.equal(Buffer.compare(Buffer.from(ok.data), next), 0);
  // Without its history the block refers to bytes before its start.
  const lost = Decompressor.inflateRawBlock(z, next.length, null);
  assert.ok(lost.error, JSON.stringify(lost));
  assert.match(lost.error, /distance/);
  // More than declared: stopped there, whatever the stream would give.
  const bomb = zlib.deflateRawSync(Buffer.alloc(64 << 20));
  const t0 = Date.now();
  assert.deepEqual({ ...Decompressor.inflateRawBlock(bomb, 32768, null) }, { over: true });
  assert.ok(Date.now() - t0 < 500, 'a 64 MiB stream is stopped at 32 KiB');
  assert.deepEqual({ ...Decompressor.inflateRawBlock(z, next.length - 1, hist) }, { over: true });
  assert.deepEqual({ ...Decompressor.inflateRawBlock(z.subarray(0, z.length - 3), next.length, hist) }, { short: true });
  const bad = Buffer.from([0x07, 0, 0, 0]);   // BFINAL, reserved block type
  assert.equal(Decompressor.inflateRawBlock(bad, 100, null).error, 'invalid block type');
  assert.equal(Decompressor.inflateRawBlock(zlib.deflateRawSync(Buffer.alloc(0)), 0, null).data.length, 0);
  assert.equal(Decompressor.reason('a string'), 'a string');
  assert.equal(Decompressor.reason(new Error('msg')), 'msg');
});

test('two MSZIP blocks: the second reads with the first as its history', async () => {
  const data = text(33000 + 60 + 78, 1);
  const blocks = mszipBlocks(data, 32768);
  assert.equal(blocks.length, 2);
  const bytes = cab({ folders: [{ type: 1, blocks }], files: members([33000, 60, 78]) });
  // The second block cannot be read on its own.
  assert.ok(Decompressor.inflateRawBlock(blocks[1].payload.subarray(2), blocks[1].cbUncomp, null).error);
  const { rows, said } = await analyse(bytes);
  assert.deepEqual(said, []);
  assert.equal(Buffer.compare(Buffer.from(rows['m0.txt']), data.subarray(0, 33000)), 0);
  assert.equal(Buffer.compare(Buffer.from(rows['m1.txt']), data.subarray(33000, 33060)), 0);
  assert.equal(Buffer.compare(Buffer.from(rows['m2.txt']), data.subarray(33060)), 0);
});

test('a flipped byte in an MSZIP block: said to be damaged, with the reason', async () => {
  const data = text(3 * 32768, 2);
  const blocks = mszipBlocks(data, 32768);
  const files = members([32768, 32768, 32768]);
  // A block with no checksum: the inflate fails, and pako's reason is said.
  const b1 = { ...blocks[1], payload: Buffer.from(blocks[1].payload) };
  b1.payload[2] |= 0x06;   // BTYPE 11 (reserved) in the first deflate block header
  assert.notEqual(b1.payload[2], blocks[1].payload[2]);
  let { rows, said } = await analyse(cab({ folders: [{ type: 1, blocks: [blocks[0], b1, blocks[2]] }], files, checksums: false }));
  assert.equal(Buffer.compare(Buffer.from(rows['m0.txt']), data.subarray(0, 32768)), 0);
  assert.equal(rows['m1.txt'], null);
  assert.equal(rows['m2.txt'], null);
  assert.equal(said.length, 1);
  assert.equal(said[0].severity, 'medium');
  assert.match(said[0].what, /folder 0 of the cabinet is damaged at data block 2 of 3/);
  assert.match(said[0].why, /does not inflate \(invalid block type\)/);
  noUndefined(said);
  // With checksums: any byte of the block flipped is found before inflating.
  const bytes = cab({ folders: [{ type: 1, blocks }], files });
  const off = blockOffset(bytes, 0, 1);
  const end = off + 8 + blocks[1].payload.length;
  for (let i = off; i < end; i += Math.max(1, Math.floor((end - off) / 300))) {
    const bad = Buffer.from(bytes);
    bad[i] ^= 0x10;
    ({ rows, said } = await analyse(bad));
    assert.equal(Buffer.compare(Buffer.from(rows['m0.txt']), data.subarray(0, 32768)), 0, 'byte ' + i);
    assert.equal(rows['m1.txt'], null, 'byte ' + i);
    assert.equal(rows['m2.txt'], null, 'byte ' + i);
    assert.equal(said.length, 1, 'byte ' + i);
    assert.match(said[0].what, /damaged at data block 2 of 3/);
    noUndefined(said);
  }
  ({ said } = await analyse((() => { const b = Buffer.from(bytes); b[off + 20] ^= 1; return b; })()));
  assert.match(said[0].why, /^its checksum does not match its data; the files in it from there on were not read$/);
});

test('every single-byte change in a checksummed folder gives the right bytes or none', async () => {
  const data = text(70000, 5);
  const blocks = mszipBlocks(data, 32768);
  const files = members([30000, 10000, 30000]);
  const bytes = cab({ folders: [{ type: 1, blocks }], files });
  const want = { 'm0.txt': data.subarray(0, 30000), 'm1.txt': data.subarray(30000, 40000), 'm2.txt': data.subarray(40000) };
  const from = blockOffset(bytes, 0, 0);
  for (let i = from; i < bytes.length; i += 7) {
    const bad = Buffer.from(bytes);
    bad[i] ^= 0x41;
    const { rows, said } = await analyse(bad);
    for (const [p, v] of Object.entries(rows)) {
      if (v && !v.skip) assert.equal(Buffer.compare(Buffer.from(v), want[p]), 0, `byte ${i}: ${p} read with other bytes`);
    }
    if (Object.values(rows).some(v => v === null)) assert.ok(said.length >= 1, 'byte ' + i + ': a member not read, nothing said');
    noUndefined(said);
  }
});

test('the cabinet cut at every length: never a throw, never other bytes', async () => {
  const data = text(32768 + 5000, 4);
  const blocks = mszipBlocks(data, 32768);
  const files = members([32768 + 100, 4900]);
  const bytes = cab({ folders: [{ type: 1, blocks }], files, reserve: { header: 6, folder: 2, data: 3 } });
  const want = { 'm0.txt': data.subarray(0, 32868), 'm1.txt': data.subarray(32868) };
  for (let n = 0; n < bytes.length; n++) {
    const { rows, said } = await analyse(bytes.subarray(0, n));
    assert.ok(said.length >= 1, 'cut at ' + n + ': nothing said');
    for (const [p, v] of Object.entries(rows)) {
      if (v && !v.skip) assert.equal(Buffer.compare(Buffer.from(v), want[p]), 0, `cut at ${n}: ${p}`);
    }
    noUndefined(said);
  }
  const { rows, said } = await analyse(bytes);
  assert.deepEqual(said, []);
  assert.equal(Buffer.compare(Buffer.from(rows['m1.txt']), want['m1.txt']), 0);
});

test('a block bomb: a block whose stream gives more than it declares stops there', async () => {
  const big = zlib.deflateRawSync(Buffer.alloc(60 << 20));
  const blocks = [{ payload: Buffer.concat([Buffer.from('CK'), big]), cbUncomp: 32768 }];
  const t0 = Date.now();
  const { rows, said } = await analyse(cab({ folders: [{ type: 1, blocks }], files: members([32768]) }));
  assert.ok(Date.now() - t0 < 1000);
  assert.equal(rows['m0.txt'], null);
  assert.match(said[0].why, /gives more than the 32,768 bytes its header declares/);
  // One that declares more than a block may hold is refused before inflating.
  const over = [{ payload: Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(Buffer.alloc(40000))]), cbUncomp: 40000 }];
  const r2 = await analyse(cab({ folders: [{ type: 1, blocks: over }], files: members([40000]) }));
  assert.equal(r2.rows['m0.txt'], null);
  assert.match(r2.said[0].why, /declares 40,000 bytes of output, more than the 32,768 a data block holds/);
  // Fewer than declared is damage too.
  const few = [{ payload: Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(Buffer.alloc(100))]), cbUncomp: 200 }];
  const r3 = await analyse(cab({ folders: [{ type: 1, blocks: few }], files: members([200]) }));
  assert.match(r3.said[0].why, /gives 100 bytes where its header declares 200/);
});

test('thousands of tiny blocks and members: each block inflated once in order', async () => {
  const c = load();
  let calls = 0;
  const real = c.Decompressor.inflateRawBlock;
  c.Decompressor.inflateRawBlock = function (...a) { calls++; return real.apply(this, a); };
  const data = text(3000 * 16, 6);
  const blocks = mszipBlocks(data, 16);
  assert.equal(blocks.length, 3000);
  const sizes = Array.from({ length: 600 }, () => 80);
  const bytes = cab({ folders: [{ type: 1, blocks }], files: members(sizes) });
  const t0 = Date.now();
  const { rows, said } = await analyse(bytes, c);
  assert.deepEqual(said, []);
  assert.equal(calls, 3000);
  assert.ok(Date.now() - t0 < 5000);
  for (let i = 0; i < 600; i++) assert.equal(Buffer.compare(Buffer.from(rows['m' + i + '.txt']), data.subarray(i * 80, i * 80 + 80)), 0);
});

test('members read out of order: a checkpoint, not the folder start; readers are few', async () => {
  const c = load();
  let calls = 0;
  const real = c.Decompressor.inflateRawBlock;
  c.Decompressor.inflateRawBlock = function (...a) { calls++; return real.apply(this, a); };
  const CP = c.CabRenderer.CHECKPOINT;
  const data = text(8 * CP, 8);
  const blocks = mszipBlocks(data, 32768, 1);
  const n = 64;
  const size = data.length / n;
  const files = members(Array.from({ length: n }, () => size));
  const r = new c.CabRenderer();
  const f = await r.analyzeForSecurity(ab(cab({ folders: [{ type: 1, blocks }], files })), 'x.cab');
  const list = f._innerFiles;
  for (let i = n - 1; i >= 0; i--) {
    const got = await list[i].read();
    assert.equal(Buffer.compare(Buffer.from(got), data.subarray(i * size, (i + 1) * size)), 0);
  }
  // From its start each time would be about n * n / 2 * size / 32 KiB blocks.
  const perBlock = 32768;
  assert.ok(calls <= blocks.length + n * (CP / perBlock + size / perBlock + 2), 'inflated ' + calls + ' blocks');
  const rd = r._parsed.folders[0]._rd;
  const work = blocks.reduce((n, b) => n + c.CabRenderer._cost(1, b.payload.length, b.cbUncomp), 0);
  assert.ok(rd.cps.length <= Math.ceil(work / CP));
  for (const cp of rd.cps) assert.equal(cp.win.length, 32768);

  // Many folders read in turn: at most READERS_KEPT keep a reader.
  const folders = [], fl = [];
  for (let i = 0; i < 12; i++) {
    const d = text(2000, 20 + i);
    folders.push({ type: 1, blocks: mszipBlocks(d, 700) });
    fl.push({ name: 'f' + i, size: 2000, uoff: 0, folder: i });
  }
  const r2 = new c.CabRenderer();
  const f2 = await r2.analyzeForSecurity(ab(cab({ folders, files: fl })), 'y.cab');
  for (const e of f2._innerFiles) assert.ok(await e.read());
  for (const e of f2._innerFiles.slice().reverse()) assert.ok(await e.read());
  assert.ok(r2._parsed._readers.length <= c.CabRenderer.READERS_KEPT);
  assert.ok(r2._parsed.folders.filter(fd => fd._rd).length <= c.CabRenderer.READERS_KEPT);
});

test('lying counts and sizes stay inside the bytes', async () => {
  const data = text(5000, 10);
  const blocks = mszipBlocks(data, 2000);
  // More blocks declared than written.
  let r = await analyse(cab({ folders: [{ type: 1, blocks, cCFData: 65535 }], files: members([5000]) }));
  assert.equal(Buffer.compare(Buffer.from(r.rows['m0.txt']), data), 0);
  assert.equal(r.said.length, 1);
  assert.equal(r.said[0].severity, 'info');
  assert.match(r.said[0].what, /damaged at data block 4 of 65,535/);
  assert.match(r.said[0].why, /the file ends before it.*no file in the cabinet is stored there/);
  // More files and folders declared than the tables hold.
  r = await analyse(cab({ folders: [{ type: 1, blocks }], files: members([5000]), cFiles: 65535 }));
  assert.match(r.said[0].what, /could not be read/);
  r = await analyse(cab({ folders: [{ type: 1, blocks }], files: members([5000]), cFolders: 65535 }));
  assert.match(r.said[0].what, /could not be read/);
  // Members that start or end outside their folder.
  const files = [
    { name: 'inside', size: 100, uoff: 10, folder: 0 },
    { name: 'past-end', size: 100, uoff: 4950, folder: 0 },
    { name: 'far', size: 10, uoff: 0xFFFFFFF0, folder: 0 },
    { name: 'huge', size: 0xFFFFFFFF, uoff: 0, folder: 0 },
    { name: 'no-folder', size: 10, uoff: 0, folder: 7 },
  ];
  r = await analyse(cab({ folders: [{ type: 1, blocks }], files }));
  assert.equal(Buffer.compare(Buffer.from(r.rows.inside), data.subarray(10, 110)), 0);
  assert.equal(r.rows['past-end'], null);
  assert.equal(r.rows.far, null);
  assert.equal(r.rows.huge, null);
  assert.equal(r.rows['no-folder'], null);
  const whats = r.said.map(s => s.what).join(' | ');
  assert.match(whats, /a file of the cabinet runs past the end of its folder's data/);
  assert.match(whats, /2 files of the cabinet lie past the 256\.0 MB Loupe unpacks from one folder|2 files of the cabinet lie past the .* Loupe unpacks from one folder/);
  assert.match(whats, /a file of the cabinet names a folder the cabinet does not list/);
  noUndefined(r.said);
  // A folder that starts past the end of the file, or at its start.
  r = await analyse(cab({ folders: [{ type: 1, blocks, coff: 0x7FFFFFFF }], files: members([5000]) }));
  assert.equal(r.rows['m0.txt'], null);
  assert.match(r.said[0].why, /the file ends before it/);
  r = await analyse(cab({ folders: [{ type: 1, blocks, coff: 0 }], files: members([5000]) }));
  assert.equal(r.rows['m0.txt'], null);
  assert.ok(r.said.length >= 1);
});

test('folders that overlap: the walk stops at the bytes the file holds', async () => {
  const data = text(32768, 11);
  const blocks = mszipBlocks(data, 32768);
  const one = cab({ folders: [{ type: 1, blocks }], files: members([32768]) });
  const coff = blockOffset(one, 0, 0);
  // Two thousand folders, every one pointing at the same block, each
  // declaring 65,535 of them.
  const folders = Array.from({ length: 2000 }, () => ({ type: 1, blocks: [], coff: 0, cCFData: 65535 }));
  folders[0] = { type: 1, blocks };
  const files = folders.map((_, i) => ({ name: 'f' + i, size: 32768, uoff: 0, folder: i }));
  const built = cab({ folders, files });
  // Point every folder at folder 0's block.
  const fb = blockOffset(built, 0, 0);
  for (let i = 1; i < 2000; i++) built.writeUInt32LE(fb, 36 + i * 8);
  assert.ok(coff > 0);
  const t0 = Date.now();
  const r = new CabRenderer();
  const f = await r.analyzeForSecurity(ab(built), 'o.cab');
  assert.ok(Date.now() - t0 < 2000);
  const walked = r._parsed.folders.reduce((n, fd) => n + fd.blocks, 0);
  assert.ok(walked * 8 <= built.length, 'walked ' + walked + ' blocks');
  assert.ok(f.incomplete.some(x => /overlaps another folder's/.test(x.why)));
});

test('a missing "CK", reserve areas, stored folders, split sets', async () => {
  const data = text(40000, 12);
  const blocks = mszipBlocks(data, 32768);
  const noCk = blocks.map((b, i) => (i === 1 ? { ...b, payload: Buffer.concat([Buffer.from('XK'), b.payload.subarray(2)]) } : b));
  let r = await analyse(cab({ folders: [{ type: 1, blocks: noCk }], files: members([30000, 10000]) }));
  assert.ok(r.rows['m0.txt']);
  assert.equal(r.rows['m1.txt'], null);
  assert.match(r.said[0].why, /does not start with the MSZIP signature "CK"/);

  // Reserve areas in the header, each folder and each block; the block
  // checksum with and without the reserve.
  const withRes = blocks.map(b => ({ ...b, reserve: Buffer.from([1, 2, 3, 4, 5]) }));
  const bytes = cab({ folders: [{ type: 1, blocks: withRes }], files: members([40000]), reserve: { header: 6144, folder: 9, data: 5 } });
  r = await analyse(bytes);
  assert.deepEqual(r.said, []);
  assert.equal(Buffer.compare(Buffer.from(r.rows['m0.txt']), data), 0);
  // The checksum some writers compute: over the reserve too.
  const off0 = blockOffset(bytes, 0, 0);
  const { csum } = require('../helpers/cab-builder.js');
  const b2 = Buffer.from(bytes);
  const cb = b2.readUInt16LE(off0 + 4);
  b2.writeUInt32LE(csum(b2, off0 + 4, off0 + 8 + 5, csum(b2, off0 + 13, off0 + 13 + cb, 0)), off0);
  r = await analyse(b2);
  assert.deepEqual(r.said, []);

  // Stored: the bytes as they are; sizes that differ are damage.
  const sb = storedBlocks(data, 32768);
  r = await analyse(cab({ folders: [{ type: 0, blocks: sb }], files: members([40000]) }));
  assert.equal(Buffer.compare(Buffer.from(r.rows['m0.txt']), data), 0);
  const lying = [sb[0], { ...sb[1], cbUncomp: sb[1].cbUncomp + 1 }];
  r = await analyse(cab({ folders: [{ type: 0, blocks: lying }], files: members([32768, 7232]) }));
  assert.ok(r.rows['m0.txt']);
  assert.equal(r.rows['m1.txt'], null);
  assert.match(r.said[0].why, /it is stored, yet declares 7,232 bytes of data and 7,233 of output/);

  // LZX: listed as not unpacked.
  r = await analyse(cab({ folders: [{ type: 0x1503, blocks: sb }], files: members([40000]) }));
  assert.deepEqual(r.rows['m0.txt'], { skip: 'unsupported' });

  // A set: the first folder continues from the previous cabinet; the last
  // continues into the next (its last block declares no output).
  const cont = [...mszipBlocks(data.subarray(0, 32768), 32768), { payload: Buffer.from('CK\x03\x00'), cbUncomp: 0 }];
  r = await analyse(cab({
    prev: ['a.cab', 'disk1'], next: ['c.cab', 'disk3'],
    folders: [{ type: 1, blocks: mszipBlocks(data.subarray(0, 100), 100) }, { type: 1, blocks: cont }],
    files: [
      { name: 'from-prev', size: 100, uoff: 0, folder: 0xFFFD },
      { name: 'in-first', size: 50, uoff: 100, folder: 0 },
      { name: 'whole', size: 1000, uoff: 0, folder: 1 },
      { name: 'tail', size: 1000, uoff: 32000, folder: 1 },
      { name: 'to-next', size: 5000, uoff: 32768, folder: 0xFFFE },
    ],
  }));
  assert.deepEqual(r.rows['from-prev'], { skip: 'unsupported' });
  assert.deepEqual(r.rows['in-first'], { skip: 'unsupported' });
  assert.equal(Buffer.compare(Buffer.from(r.rows.whole), data.subarray(0, 1000)), 0);
  assert.deepEqual(r.rows.tail, { skip: 'unsupported' });
  assert.deepEqual(r.rows['to-next'], { skip: 'unsupported' });
  assert.ok(!r.said.some(s => /damaged/.test(s.what)));
});

test('the decode budget is charged; spent, the cabinet says so', async () => {
  const c = load();
  const data = text(5 * 32768, 13);
  const blocks = mszipBlocks(data, 32768);
  const bytes = cab({ folders: [{ type: 1, blocks }], files: members([32768, 32768, 32768, 32768, 32768]) });
  // What the first three blocks cost: their output and the decoder's
  // setup (their input is smaller than their output).
  const three = blocks.slice(0, 3).reduce((n, b) => n + c.CabRenderer._cost(1, b.payload.length, b.cbUncomp), 0);
  assert.equal(three, 3 * 32768 + 3 * c.CabRenderer.COST_MSZIP);
  c.app = { _decodeBudget: new c.CodecBudget(three) };
  const r = await analyse(bytes, c);
  assert.ok(r.rows['m0.txt'] && r.rows['m2.txt']);
  assert.equal(r.rows['m3.txt'], null);
  // The member's row names the decode budget, not the contents scan's limits.
  assert.equal(r.why['m3.txt'], 'budget');
  assert.ok(c.app._decodeBudget.used >= three);
  // A limit, not damage: said at info, as a 7z says it; the tier stays
  // low and the headline says the file was not all read.
  const row = r.said.find(s => /not every file in the cabinet was unpacked/.test(s.what) && /decode budget/.test(s.why));
  assert.ok(row);
  assert.equal(row.severity, 'info');
  const v = c.Verdict.compute(r.f);
  assert.equal(v.tier, 'low');
  assert.match(c.Verdict.headline(v, r.f).text, /^Analysis incomplete: not every file in the cabinet was unpacked/);
});

test('65,535 one-byte blocks: each costs 4 KiB of the decode budget at least', async () => {
  const c = load();
  const data = text(65535, 15);
  const blocks = mszipBlocks(data, 1);
  assert.equal(blocks.length, 65535);
  const bytes = cab({ folders: [{ type: 1, blocks }], files: members([1000, 64535]) });
  c.app = { _decodeBudget: new c.CodecBudget(16 * 1024 * 1024) };
  const t0 = Date.now();
  const r = await analyse(bytes, c);
  assert.ok(Date.now() - t0 < 3000, 'took ' + (Date.now() - t0) + ' ms');
  assert.equal(Buffer.compare(Buffer.from(r.rows['m0.txt']), data.subarray(0, 1000)), 0);
  assert.equal(r.rows['m1.txt'], null);
  assert.ok(r.said.some(s => /not every file in the cabinet was unpacked/.test(s.what)));
  // Unbudgeted (as in these tests by default), the folder reads whole.
  const all = await analyse(bytes);
  assert.equal(Buffer.compare(Buffer.from(all.rows['m1.txt']), data.subarray(1000)), 0);
});

test('the page view reads from the analysis\'s parse', async () => {
  const data = text(33000, 14);
  const bytes = cab({ folders: [{ type: 1, blocks: mszipBlocks(data, 32768) }], files: members([33000]) });
  const r = new CabRenderer();
  await r.analyzeForSecurity(ab(bytes), 'v.cab');
  const P = r._parsed;
  const got = r._readMember(P, P.files[0]);
  assert.equal(Buffer.compare(Buffer.from(got.data), data), 0);
  const bad = r._readMember(P, { ...P.files[0], uoffFolderStart: 40000 });
  assert.match(bad.why, /ends at byte 73,000 of its folder, whose data blocks give 33,000/);
});

// ── Work, time, the window, caps ───────────────────────────────────────

// A context whose inflater counts its calls.
function counted() {
  const c = load();
  const n = { calls: 0 };
  const real = c.Decompressor.inflateRawBlock;
  c.Decompressor.inflateRawBlock = function (...a) { n.calls++; return real.apply(this, a); };
  return { c, n };
}

// `n` MSZIP blocks of about 65 KB of empty dynamic deflate blocks, each
// giving one byte ("A"), then three ordinary blocks of 32 KiB (each a
// stream of its own). The folder gives n + 98,304 bytes.
function slowFolder(n) {
  const pad = Buffer.concat([Buffer.from('CK'), emptyDynamicThen(65000, [0x41])]);
  const tail = text(3 * 32768, 31);
  const blocks = Array.from({ length: n }, () => ({ payload: pad, cbUncomp: 1 }));
  for (let i = 0; i < 3; i++) {
    const chunk = tail.subarray(i * 32768, (i + 1) * 32768);
    blocks.push({ payload: Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(chunk)]), cbUncomp: 32768 });
  }
  return { blocks, tail, total: n + tail.length, padIn: pad.length };
}

test('blocks of much input and little output: charged for their input; a read repeats one checkpoint at most', async () => {
  const N = 48;
  const { blocks, tail, total, padIn } = slowFolder(N);
  const slowCost = CabRenderer._cost(1, padIn, 1);
  assert.ok(slowCost >= 4 * 65000, 'a block is charged for its input: ' + slowCost);
  // In order: every block inflated once.
  let { c, n } = counted();
  const inOrder = Array.from({ length: N }, (_, k) => ({ name: 'b' + k, size: 1, uoff: k, folder: 0 }));
  inOrder.push({ name: 'tail', size: tail.length, uoff: N, folder: 0 });
  let r = await analyse(cab({ folders: [{ type: 1, blocks }], files: inOrder }), c);
  assert.deepEqual(r.said, []);
  for (let k = 0; k < N; k++) assert.equal(Buffer.from(r.rows['b' + k]).toString(), 'A');
  assert.equal(Buffer.compare(Buffer.from(r.rows.tail), tail), 0);
  assert.equal(n.calls, N + 3);
  // Out of order: the folder's first byte, then its last, ten times. Each
  // read of the last byte starts from the checkpoint before it, not from
  // the folder's start (its output is under 1 MiB: checkpoints placed by
  // output alone would leave none).
  ({ c, n } = counted());
  const pairs = [];
  for (let p = 0; p < 10; p++) {
    pairs.push({ name: 'start' + p, size: 1, uoff: 0, folder: 0 });
    pairs.push({ name: 'end' + p, size: 1, uoff: total - 1, folder: 0 });
  }
  c.app = { _decodeBudget: new c.CodecBudget() };
  r = await analyse(cab({ folders: [{ type: 1, blocks }], files: pairs }), c);
  assert.deepEqual(r.said, []);
  for (let p = 0; p < 10; p++) {
    assert.equal(Buffer.from(r.rows['start' + p]).toString(), 'A');
    assert.equal(r.rows['end' + p][0], tail[tail.length - 1]);
  }
  const perCp = Math.ceil(c.CabRenderer.CHECKPOINT / slowCost) + 1;
  assert.ok(n.calls <= N + 3 + 20 * (perCp + 3), 'inflated ' + n.calls + ' blocks');
  // The budget was charged for the input of every block inflated.
  assert.ok(c.app._decodeBudget.used >= N * 4 * padIn, 'charged ' + c.app._decodeBudget.used);
  // In reverse: the same bound.
  ({ c, n } = counted());
  const rev = await analyse(cab({ folders: [{ type: 1, blocks }], files: inOrder.slice().reverse() }), c);
  for (let k = 0; k < N; k++) assert.equal(Buffer.from(rev.rows['b' + k]).toString(), 'A');
  assert.ok(n.calls <= N + 3 + (N + 1) * (perCp + 3), 'inflated ' + n.calls + ' blocks in reverse');
});

test('a read that goes back across many small blocks repeats one checkpoint at most', async () => {
  const { c, n } = counted();
  // 10,000 blocks of 96 bytes, a member in each, read in reverse 700
  // apart (further back than the 32 to 64 KiB of output a reader holds).
  const data = text(10000 * 96, 32);
  const blocks = mszipBlocks(data, 96, 1);
  assert.equal(blocks.length, 10000);
  const files = members(Array.from({ length: 10000 }, () => 96));
  const r = new c.CabRenderer();
  const f = await r.analyzeForSecurity(ab(cab({ folders: [{ type: 1, blocks }], files })), 'small.cab');
  const reads = [];
  for (let i = 9999; i >= 0; i -= 700) reads.push(i);
  for (const i of reads) {
    const got = await f._innerFiles[i].read();
    assert.equal(Buffer.compare(Buffer.from(got), data.subarray(i * 96, i * 96 + 96)), 0, 'member ' + i);
  }
  const tiny = Math.min(...blocks.map(b => c.CabRenderer._cost(1, b.payload.length, b.cbUncomp)));
  const perCp = Math.ceil(c.CabRenderer.CHECKPOINT / tiny) + 1;
  // From the folder's start each time would be about 15 * 5,000 blocks.
  assert.ok(n.calls <= blocks.length + reads.length * (perCp + 3), 'inflated ' + n.calls + ' blocks');
});

test('a short MSZIP block before the last: the window libmspack keeps, and the cabinet says so', async () => {
  // Blocks hand-made so the bytes are the ones cabextract was run on.
  const B1 = Buffer.alloc(32768);
  for (let i = 0; i < B1.length; i++) B1[i] = 0x61 + ((i * 7 + (i >> 9)) % 26);
  B1.write('FIRST-BLOCK', 0);
  B1.write('END-OF-FIRST', 32768 - 12);
  const S = Buffer.from('SHORT-BLOCK, written over the start of the window'.padEnd(100, '.'));
  const ck = b => Buffer.concat([Buffer.from('CK'), b]);
  const full = { payload: ck(stored(B1)), cbUncomp: 32768 };
  const short = { payload: ck(stored(S)), cbUncomp: 100 };
  const folders = [
    // A match of 100 bytes at distance 32,768.
    { type: 1, blocks: [full, short, { payload: ck(fixed([[100, 32768]])), cbUncomp: 100 }] },
    // A match of 50 bytes at distance 50.
    { type: 1, blocks: [full, short, { payload: ck(fixed([[50, 50]])), cbUncomp: 50 }] },
    // The first block short, then a match at distance 32,768.
    { type: 1, blocks: [short, { payload: ck(fixed([[100, 32768]])), cbUncomp: 100 }] },
    // The first block short, then a match into window bytes no block wrote.
    { type: 1, blocks: [short, { payload: ck(fixed([[20, 1000]])), cbUncomp: 20 }] },
  ];
  const files = [
    { name: 'far.txt', size: 100, uoff: 32868, folder: 0 },
    { name: 'near.txt', size: 50, uoff: 32868, folder: 1 },
    { name: 'first-short.txt', size: 100, uoff: 100, folder: 2 },
    { name: 'unwritten.txt', size: 20, uoff: 100, folder: 3 },
  ];
  const bytes = cab({ folders, files });
  const sha = b => require('node:crypto').createHash('sha256').update(Buffer.from(b)).digest('hex');
  const { f, rows, said } = await analyse(bytes);
  assert.deepEqual(said, []);
  // What cabextract 1.11 (libmspack 0.11) wrote for these members: each
  // block is written into the window from its start, so after the short
  // block the window's first 100 bytes are its bytes and the rest still
  // the first block's. Output in order would read B1[100, 200) and S[50, 100).
  assert.equal(Buffer.from(rows['far.txt']).toString(), S.toString());
  assert.equal(sha(rows['far.txt']), '6563926d18b8ff83656a4d2bffe2f091c7debfc30dbf69bb703147236605ff91');
  assert.equal(Buffer.from(rows['near.txt']).toString(), B1.subarray(32718).toString());
  assert.equal(sha(rows['near.txt']), 'e47b44d6e2cb1b494defca6f3d57332d1957524483ef0aa02f43411477fcc1ff');
  assert.equal(sha(rows['first-short.txt']), '6563926d18b8ff83656a4d2bffe2f091c7debfc30dbf69bb703147236605ff91');
  // Window bytes no block wrote: libmspack reads whatever its memory held
  // (zeros in a fresh process, a previous folder's window after one);
  // Loupe reads zeros, and the cabinet is flagged.
  assert.deepEqual([...rows['unwritten.txt']], new Array(20).fill(0));
  const row = (f.externalRefs || []).find(x => /data block shorter than 32 KiB before the last one/.test(x.url || x.value || ''));
  assert.ok(row, 'the cabinet says a block is short');
  assert.equal(row.severity, 'medium');
  assert.match(row.url || row.value, /^4 folders of the cabinet have .* \(block 2 of folder 0\)/);
  assert.equal(f.risk, 'medium');
  // Full blocks, as writers make them: nothing said.
  const plain = await analyse(cab({ folders: [{ type: 1, blocks: mszipBlocks(text(70000, 33), 32768) }], files: members([70000]) }));
  assert.ok(!(plain.f.externalRefs || []).some(x => /shorter than 32 KiB/.test(x.url || x.value || '')));
  // Short stored blocks: no window, nothing said.
  const st = await analyse(cab({ folders: [{ type: 0, blocks: storedBlocks(text(5000, 34), 100) }], files: members([5000]) }));
  assert.ok(!(st.f.externalRefs || []).some(x => /shorter than 32 KiB/.test(x.url || x.value || '')));
});

test('past 10,000 folders or files: the cap is named as a cap', async () => {
  const one = storedBlocks(Buffer.from('x'), 1);
  const folders = Array.from({ length: 10001 }, () => ({ type: 0, blocks: one }));
  let r = await analyse(cab({ folders, files: [{ name: 'first', size: 1, uoff: 0, folder: 0 }, { name: 'last', size: 1, uoff: 0, folder: 10000 }] }));
  assert.equal(Buffer.from(r.rows.first).toString(), 'x');
  assert.equal(r.rows.last, null);
  const whats = r.said.map(s => s.what + ' (' + s.why + ')').join(' | ');
  assert.ok(!/does not list/.test(whats), whats);
  assert.match(whats, /1 of the cabinet's 10,001 folders is past the first 10,000, the most Loupe reads \(a file in them was not analysed\)/);
  assert.equal(r.said.find(s => /folders is past/.test(s.what)).severity, 'medium');
  // Past 10,000 files: counted, not dropped in silence.
  const data = Buffer.alloc(10002, 0x79);
  const files = Array.from({ length: 10002 }, (_, i) => ({ name: 'f' + i, size: 1, uoff: i, folder: 0 }));
  r = await analyse(cab({ folders: [{ type: 0, blocks: storedBlocks(data, 32768) }], files }));
  assert.equal(Object.keys(r.rows).length, 10000);
  const cut = r.said.find(s => /past the first 10,000, the most Loupe lists/.test(s.what));
  assert.ok(cut, r.said.map(s => s.what).join(' | '));
  assert.match(cut.what, /^2 files of the cabinet are past the first 10,000/);
  assert.match(cut.why, /lists 10,002 files/);
});

test('a read stops at its time limit, says so, and the next goes on from there', async () => {
  const { c, n } = counted();
  const N = 40;
  const { blocks, total } = slowFolder(N);
  const files = [{ name: 'end', size: 1, uoff: total - 1, folder: 0 }, { name: 'end2', size: 1, uoff: total - 1, folder: 0 }];
  // A budget that the clock's charge (a second a look) does not spend.
  c.app = { _decodeBudget: new c.CodecBudget(1e15) };
  const r = new c.CabRenderer();
  const f = await r.analyzeForSecurity(ab(cab({ folders: [{ type: 1, blocks }], files })), 'slow.cab');
  // A clock that moves one second each time it is read.
  const realNow = Date.now;
  let t = 1e12, looks = 0;
  const readTimed = (e) => {
    Date.now = () => { looks++; return (t += 1000); };
    try { return e.read(); } finally { Date.now = realNow; }
  };
  const [e1, e2] = f._innerFiles;
  assert.throws(() => readTimed(e1), (e) => e.innerWhy === 'unpacktime' && /took longer than the 5 s/.test(e.message));
  const after1 = n.calls;
  // READ_MS is 5 s: the clock is read once per block of this size, so the
  // read stops after a handful of blocks, not the folder.
  assert.ok(after1 > 0 && after1 <= Math.ceil(c.CabRenderer.READ_MS / 1000) + 2, 'inflated ' + after1);
  assert.ok(looks <= after1 + 3);
  const row = f.incomplete.find(x => /not every file in the cabinet was unpacked in time/.test(x.what));
  assert.ok(row);
  // The reader's time limit, not damage: info, as a 7z says it.
  assert.equal(row.severity, 'info');
  // (This folder's short blocks before the last are medium on their own,
  // as no writer lays a cabinet out: the time row is not among the drivers.)
  const v = c.Verdict.compute(f);
  assert.ok(!v.drivers.some(d => /unpacked in time/.test(d.label || '')), JSON.stringify(v.drivers));
  assert.ok(v.incomplete.some(d => /unpacked in time/.test(d.label) && d.severity === 'info'));
  assert.match(row.why, /reading folder 0 took longer than the 5 s Loupe allows for one read/);
  // The next read goes on from where the first stopped.
  assert.throws(() => readTimed(e2), (e) => e.innerWhy === 'unpacktime');
  assert.ok(n.calls > after1 && n.calls <= 2 * after1 + 1, 'inflated ' + n.calls);
  assert.ok(r._parsed.folders[0]._rd.blk >= n.calls - 1);
  // With time, the member reads (no block inflated twice).
  const got = await e2.read();
  assert.ok(got && got.length === 1);
  assert.equal(n.calls, N + 3);
});

test('a read slower than its blocks say is charged the time it took', async () => {
  // Ordinary blocks, and a clock that moves 50 ms each time it is read:
  // as if each block took far longer than its size says.
  const c = load();
  const data = text(64 * 32768, 37);
  const blocks = mszipBlocks(data, 32768);
  const work = blocks.reduce((n, b) => n + c.CabRenderer._cost(1, b.payload.length, b.cbUncomp), 0);
  c.app = { _decodeBudget: new c.CodecBudget() };
  const r = new c.CabRenderer();
  const f = await r.analyzeForSecurity(ab(cab({ folders: [{ type: 1, blocks }], files: members([64 * 32768]) })), 'slowclock.cab');
  const realNow = Date.now;
  let t = 1e12, looks = 0;
  Date.now = () => { looks++; return (t += 50); };
  let got;
  try { got = f._innerFiles[0].read(); } finally { Date.now = realNow; }
  assert.equal(Buffer.compare(Buffer.from(got), data), 0);
  // The last look but one (the last ends the read) charged what the clock
  // said past the work, less the grace.
  const clock = ((looks - 2) * 50 - c.CabRenderer.CLOCK_GRACE_MS) * c.CabRenderer.CLOCK_UNITS_PER_MS;
  assert.ok(looks >= 5, 'looked ' + looks + ' times');
  assert.ok(c.app._decodeBudget.used >= clock, `charged ${c.app._decodeBudget.used}, the clock says ${clock}`);
  // And the checkpoints follow it: more than the work alone would place.
  const rd = r._parsed.folders[0]._rd;
  assert.ok(rd.cps.length > Math.ceil(work / c.CabRenderer.CHECKPOINT), rd.cps.length + ' checkpoints');
  // Many short reads add up: one block each, each read under CLOCK_EVERY.
  const c3 = load();
  c3.app = { _decodeBudget: new c3.CodecBudget() };
  const r3 = new c3.CabRenderer();
  const f3 = await r3.analyzeForSecurity(ab(cab({ folders: [{ type: 1, blocks }], files: members(new Array(64).fill(32768)) })), 'short.cab');
  looks = 0;
  Date.now = () => { looks++; return (t += 50); };
  try {
    for (const e of f3._innerFiles) assert.ok(e.read());
  } finally { Date.now = realNow; }
  // Each read looks at the clock twice (before its block, at its end): 50
  // ms a read, all but the last read's charged by the next.
  const short = (63 * 50 - c3.CabRenderer.CLOCK_GRACE_MS) * c3.CabRenderer.CLOCK_UNITS_PER_MS;
  assert.ok(c3.app._decodeBudget.used >= short, `charged ${c3.app._decodeBudget.used}, the clock says ${short}`);
  // A clock that does not move: the work, and nothing else.
  const c2 = load();
  c2.app = { _decodeBudget: new c2.CodecBudget() };
  const r2 = new c2.CabRenderer();
  const f2 = await r2.analyzeForSecurity(ab(cab({ folders: [{ type: 1, blocks }], files: members([64 * 32768]) })), 'still.cab');
  Date.now = () => 1e12;
  try { got = f2._innerFiles[0].read(); } finally { Date.now = realNow; }
  assert.equal(Buffer.compare(Buffer.from(got), data), 0);
  assert.equal(c2.app._decodeBudget.used, work);
});

test('stored blocks are charged what they cost: no minimum of 4 KiB', async () => {
  const c = load();
  const data = text(65535, 35);
  const blocks = storedBlocks(data, 1);
  const bytes = cab({ folders: [{ type: 0, blocks }], files: members([65535]) });
  c.app = { _decodeBudget: new c.CodecBudget() };
  const r = new c.CabRenderer();
  const f = await r.analyzeForSecurity(ab(bytes), 'stored.cab');
  // A clock that does not move: the blocks' charge alone.
  const realNow = Date.now;
  let got;
  Date.now = () => 1e12;
  try { got = f._innerFiles[0].read(); } finally { Date.now = realNow; }
  assert.equal(Buffer.compare(Buffer.from(got), data), 0);
  assert.equal(c.app._decodeBudget.used, 65535 * (1 + c.CabRenderer.COST_STORED));
  assert.ok(c.app._decodeBudget.used < 8 * 1024 * 1024);
});

// Bytes the length of `n`, from a fixed seed, that do not compress.
function noise(n, seed) {
  const b = Buffer.alloc(n);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < n; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; b[i] = x & 0xFF; }
  return b;
}

test('inflateRawBlock: the input left after the stream ends', () => {
  const a = text(5000, 40);
  const z = zlib.deflateRawSync(a);
  assert.equal(Decompressor.inflateRawBlock(z, a.length, null).left, 0);
  const more = Buffer.concat([z, Buffer.from('CK'), zlib.deflateRawSync(text(300, 41))]);
  const r = Decompressor.inflateRawBlock(more, a.length, null);
  assert.equal(Buffer.compare(Buffer.from(r.data), a), 0);
  assert.equal(r.left, more.length - z.length);
  assert.equal(Decompressor.inflateRawBlock(Buffer.concat([z, Buffer.from([0])]), a.length, null).left, 1);
  // A stream of stored blocks, and one of fixed codes: no bits held back.
  const st = Buffer.concat([stored(a.subarray(0, 100)), Buffer.from('xy')]);
  assert.equal(Decompressor.inflateRawBlock(st, 100, null).left, 2);
  const fx = Buffer.concat([fixed([0x41, [3, 1]]), Buffer.from('xyz')]);
  const rf = Decompressor.inflateRawBlock(fx, 4, null);
  assert.equal(Buffer.from(rf.data).toString(), 'AAAA');
  assert.equal(rf.left, 3);
});

test('bytes after a block\'s deflate stream: the block reads as one stream, and the cabinet says so', async () => {
  const A = text(32768, 42);
  const B = Buffer.from('HIDDEN-STREAM-'.repeat(2400)).subarray(0, 32768);
  const C = text(32768, 43);
  const ck = b => Buffer.concat([Buffer.from('CK'), b]);
  const second = { payload: ck(zlib.deflateRawSync(C)), cbUncomp: 32768 };
  const files = [{ name: 'one.txt', size: 32768, uoff: 0, folder: 0 }, { name: 'two.txt', size: 32768, uoff: 32768, folder: 0 }];
  const rowOf = f => (f.externalRefs || []).find(x => /after its deflate stream ends/.test(x.url || x.value || ''));
  // A second "CK" and deflate stream in the first block (libmspack reads
  // it as the next stream and writes B into two.txt; Loupe reads C there).
  const hidden = ck(zlib.deflateRawSync(B));
  const k1 = { payload: Buffer.concat([ck(zlib.deflateRawSync(A)), hidden]), cbUncomp: 32768 };
  let r = await analyse(cab({ folders: [{ type: 1, blocks: [k1, second] }], files }));
  assert.equal(Buffer.compare(Buffer.from(r.rows['one.txt']), A), 0);
  assert.equal(Buffer.compare(Buffer.from(r.rows['two.txt']), C), 0);
  assert.deepEqual(r.said, []);
  let row = rowOf(r.f);
  assert.ok(row, 'the cabinet says a block holds bytes after its stream');
  assert.equal(row.severity, 'medium');
  assert.equal(row.type, 'Pattern');
  assert.match(row.url || row.value, new RegExp(`^Folder 0 of the cabinet has an MSZIP data block that holds ${hidden.length} bytes after its deflate stream ends \\(block 1 of 2, from a "CK"`));
  assert.match(row.url || row.value, /libmspack/);
  assert.equal(r.f.risk, 'medium');
  assert.equal((r.f.externalRefs || []).filter(x => /after its deflate stream ends/.test(x.url || x.value || '')).length, 1, 'said once');
  // Plain bytes after the stream, in the second block: said when read.
  const junk = Buffer.from('0123456789');
  const k2 = { payload: Buffer.concat([second.payload, junk]), cbUncomp: 32768 };
  r = await analyse(cab({ folders: [{ type: 1, blocks: [{ payload: ck(zlib.deflateRawSync(A)), cbUncomp: 32768 }, k2] }], files }));
  assert.equal(Buffer.compare(Buffer.from(r.rows['one.txt']), A), 0);
  assert.equal(Buffer.compare(Buffer.from(r.rows['two.txt']), C), 0);
  row = rowOf(r.f);
  assert.ok(row);
  assert.match(row.url || row.value, /holds 10 bytes after its deflate stream ends \(block 2 of 2\):/);
  assert.doesNotMatch(row.url || row.value, /from a "CK"/);
  // One byte after it, in a block read by clicking a member in the view.
  const k3 = { payload: Buffer.concat([ck(zlib.deflateRawSync(A)), Buffer.from([0])]), cbUncomp: 32768 };
  const rr = new CabRenderer();
  const f3 = await rr.analyzeForSecurity(ab(cab({ folders: [{ type: 1, blocks: [k3] }], files: [files[0]] })), 'one.cab');
  assert.ok(!rowOf(f3), 'nothing is said before the block is read');
  assert.equal(Buffer.compare(Buffer.from(rr._readMember(rr._parsed, rr._parsed.files[0]).data), A), 0);
  assert.match(rowOf(f3).url || rowOf(f3).value, /holds 1 byte after its deflate stream ends \(block 1 of 1\)/);
  // Blocks as writers make them: nothing said.
  const plain = await analyse(cab({ folders: [{ type: 1, blocks: mszipBlocks(Buffer.concat([A, C]), 32768) }], files }));
  assert.ok(!rowOf(plain.f));
  assert.equal(plain.f.risk, 'low');
});

test('a folder of incompressible data costs about its output, not twice', async () => {
  const c = load();
  const data = noise(16 * 32768, 44);
  const blocks = mszipBlocks(data, 32768);
  // zlib stores incompressible data: input a few bytes over the output.
  for (const b of blocks) assert.ok(b.payload.length > b.cbUncomp && b.payload.length - b.cbUncomp <= 16, String(b.payload.length));
  c.app = { _decodeBudget: new c.CodecBudget() };
  const r = new c.CabRenderer();
  const f = await r.analyzeForSecurity(ab(cab({ folders: [{ type: 1, blocks }], files: members([data.length]) })), 'noise.cab');
  const realNow = Date.now;
  let got;
  Date.now = () => 1e12;   // a clock that does not move: the blocks' charge alone
  try { got = f._innerFiles[0].read(); } finally { Date.now = realNow; }
  assert.equal(Buffer.compare(Buffer.from(got), data), 0);
  // Each block: its output and the decoder's setup; its input is not counted again.
  assert.equal(c.app._decodeBudget.used, 16 * (32768 + c.CabRenderer.COST_MSZIP));
  assert.ok(c.app._decodeBudget.used / data.length < 1.15, 'charged ' + c.app._decodeBudget.used + ' for ' + data.length);
  // Input past the output and the slack is still charged by the byte.
  assert.equal(c.CabRenderer._cost(1, 32768 + 64 + 1000, 32768), 32768 + c.CabRenderer.COST_MSZIP + 1000 * c.CabRenderer.COST_OVER);
});

test('the clock is the load\'s: cabinets that draw on one budget share its grace', async () => {
  const c = load();
  const budget = new c.CodecBudget();
  c.app = { _decodeBudget: budget };
  const one = cab({ folders: [{ type: 1, blocks: mszipBlocks(text(32768, 45), 32768) }], files: members([32768]) });
  const fs = [];
  for (let i = 0; i < 20; i++) fs.push(await new c.CabRenderer().analyzeForSecurity(ab(one), 'c' + i + '.cab'));
  // A clock that moves 50 ms each time it is read: each cabinet's read
  // takes 100 ms by it, no more than the grace.
  const realNow = Date.now;
  let t = 1e12;
  Date.now = () => (t += 50);
  try {
    for (const f of fs) assert.ok(f._innerFiles[0].read());
  } finally { Date.now = realNow; }
  assert.ok(budget.clock && budget.clock.ms >= 20 * 100, JSON.stringify(budget.clock));
  // The 20 reads add up to 2 s, of which the first 100 ms are grace (one
  // per cabinet would leave every read uncharged).
  const U = c.CabRenderer.CLOCK_UNITS_PER_MS;
  assert.ok(budget.used >= (19 * 100 - 50) * U, 'charged ' + budget.used);
  // A load starts with a clock of its own.
  budget.reset();
  assert.equal(budget.clock, null);
  // A budget with a parent: the clock is the parent's.
  const child = new c.CodecBudget(1e12, { parent: budget });
  c.app = { _decodeBudget: child };
  const rc = new c.CabRenderer();
  const fc = await rc.analyzeForSecurity(ab(one), 'child.cab');
  assert.ok(fc._innerFiles[0].read());
  assert.ok(budget.clock && !child.clock);
});

// Opens `bytes` as `name` in the Node build; resolves its report's root.
async function nodeRoot(name, bytes) {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const BUNDLE = path.join(__dirname, '..', '..', 'dist', 'loupe-mcp.js');
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  const L = require(BUNDLE);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-cab-'));
  const roots = L.LoupeFiles.makeRoots([tmp]);
  const an = L.LoupeAnalyser.create({ timeoutMs: 60000, memoryMb: 512 });
  try {
    const file = path.join(tmp, name);
    fs.writeFileSync(file, bytes);
    return (await an.open(L.LoupeFiles.locate(roots, file), { roots })).entry.report.root;
  } finally {
    await an.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

test('the decode budget spent, through the Node build: the rows name the budget, not the contents scan', async () => {
  // Five folders of 7,000 blocks of zeros (224 MiB of output each, 1.6 MB
  // of file in all), a byte read from the end of each: four folders cost
  // 1,032 M units, the fifth does not fit in the 1 GiB budget.
  const zero = { payload: Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(Buffer.alloc(32768))]), cbUncomp: 32768 };
  const blocks = new Array(7000).fill(zero);
  const end = 7000 * 32768 - 1;
  const folders = [], files = [];
  for (let i = 0; i < 5; i++) {
    folders.push({ type: 1, blocks });
    files.push({ name: 'z' + i + '.bin', size: 1, uoff: end, folder: i });
  }
  const bytes = cab({ folders, files });
  assert.ok(bytes.length < 2e6, String(bytes.length));
  const root = await nodeRoot('budget.cab', bytes);
  const kids = Object.fromEntries((root.children || []).map(k => [k.name, k]));
  for (let i = 0; i < 4; i++) assert.equal(kids['z' + i + '.bin'].analysis.status, 'analysed', 'z' + i);
  const z4 = kids['z4.bin'].analysis;
  assert.equal(z4.why, 'budget');
  assert.match(z4.text, /decode budget/);
  assert.doesNotMatch(z4.text, /contents scan/);
  assert.equal(root.scan.limit, null);
  const texts = (root.detections || []).map(d => d.severity + ': ' + d.text).join(' | ');
  assert.match(texts, /info: Analysis incomplete: not every file in the cabinet was unpacked \(the decode budget/);
  assert.doesNotMatch(texts, /medium: Analysis incomplete/);
  // A limit leaves the tier where it was and the file said to be read in part.
  assert.equal(root.severity, 'low');
  assert.equal(root.analysis.status, 'incomplete');
});

test('damage met while reading, through the Node build: the cabinet and the member rows say so', async () => {
  const data = text(3 * 32768, 36);
  const blocks = mszipBlocks(data, 32768);
  const b1 = { ...blocks[1], payload: Buffer.from(blocks[1].payload) };
  b1.payload[2] |= 0x06;   // a reserved block type: found only when inflated
  const bytes = cab({ folders: [{ type: 1, blocks: [blocks[0], b1, blocks[2]] }], files: members([32768, 32768, 32768]), checksums: false });
  {
    const root = await nodeRoot('damaged.cab', bytes);
    const texts = (root.detections || []).map(d => d.severity + ': ' + d.text).join(' | ');
    assert.match(texts, /medium: Analysis incomplete: folder 0 of the cabinet is damaged at data block 2 of 3 \(its deflate data does not inflate \(invalid block type\); the files in it from there on were not read\)/);
    const kids = Object.fromEntries((root.children || []).map(k => [k.name, k]));
    assert.equal(kids['m0.txt'].analysis.status, 'analysed');
    assert.equal(kids['m1.txt'].analysis.why, 'unreadable');
    assert.equal(kids['m2.txt'].analysis.why, 'unreadable');
    assert.equal(root.severity, 'medium');
  }
});

test('a stop\'s row names what stopped it', () => {
  const c = load();
  const W = c.InnerFiles.WHY;
  assert.match(W.unpacktime, /reading it out of its container took longer than Loupe allows/);
  assert.match(W.budget, /decode budget/);
  for (const k of ['unpacktime', 'budget']) assert.doesNotMatch(W[k], /contents scan/);
});
