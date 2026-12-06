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

const load = () => loadModules(
  ['vendor/pako.min.js', 'src/constants.js', 'src/decompressor.js', 'src/codecs/codec-budget.js',
    'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/cab-renderer.js'],
  { expose: ['CabRenderer', 'Decompressor', 'CodecBudget', 'PARSER_LIMITS'] },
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
  const rows = {};
  for (const e of f._innerFiles || []) rows[e.path] = e.skip ? { skip: e.skip } : await e.read();
  return { f, rows, said: f.incomplete || [], r };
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
  assert.ok(rd.cps.length <= Math.ceil(data.length / CP));
  for (const cp of rd.cps) assert.ok(cp.hist.length <= 32768);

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
  const bytes = cab({ folders: [{ type: 1, blocks: mszipBlocks(data, 32768) }], files: members([32768, 32768, 32768, 32768, 32768]) });
  c.app = { _decodeBudget: new c.CodecBudget(3 * 32768) };
  const r = await analyse(bytes, c);
  assert.ok(r.rows['m0.txt'] && r.rows['m2.txt']);
  assert.equal(r.rows['m3.txt'], null);
  assert.ok(c.app._decodeBudget.used >= 3 * 32768);
  assert.ok(r.said.some(s => /not every file in the cabinet was unpacked/.test(s.what) && /decode budget/.test(s.why)));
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
