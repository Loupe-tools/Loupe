'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-memory-bound.test.js — the Node build's memory bound holds for memory
// that is not on the JavaScript heap.
//
// The analysis thread's heap is capped by V8, but a decoder puts its output
// in typed arrays and buffers, which that cap does not count. Two things
// keep a file from taking the process's memory through them:
//
//   • the memory watch (src/node/host-analyser.js): the analysis thread is
//     stopped once the process has gained more than `memoryMb` of resident
//     memory since the job began;
//   • the PDF analyser does not ask pdf.js to draw a page into a canvas
//     that cannot draw one (the Node build's): drawing decodes every image
//     on the page, and a few hundred bytes of image can ask for gigabytes.
//   • loupe_rows (the rows of a log or table) is bound the same way: a
//     table whose parse needs more fails that call, not the server.
//
// The files are made here: nothing in them is hostile outside this test.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');

const REPO = path.resolve(__dirname, '..', '..');
const BUNDLE = path.join(REPO, 'dist', 'loupe-mcp.js');
const MB = 1024 * 1024;

// A one-page PDF whose only content is a w × h grey image of zeros.
function imagePdf(w, h) {
  const img = zlib.deflateSync(Buffer.alloc(w * h), { level: 9 });
  const content = Buffer.from('200 0 0 200 0 0 cm\n/Im Do\n');
  const parts = [Buffer.from('%PDF-1.4\n%\xb5\xb6\n', 'latin1')];
  const offsets = [];
  let size = parts[0].length;
  const push = (b) => { parts.push(b); size += b.length; };
  const add = (n, dict, stream) => {
    offsets[n] = size;
    push(Buffer.from(n + ' 0 obj\n' + dict + '\n', 'latin1'));
    if (stream) { push(Buffer.from('stream\n')); push(stream); push(Buffer.from('\nendstream\n')); }
    push(Buffer.from('endobj\n'));
  };
  add(1, '<< /Type /Catalog /Pages 2 0 R >>');
  add(2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
  add(3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources << /XObject << /Im 5 0 R >> >> >>');
  add(4, '<< /Length ' + content.length + ' >>', content);
  add(5, '<< /Type /XObject /Subtype /Image /Width ' + w + ' /Height ' + h
    + ' /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length ' + img.length + ' >>', img);
  const xref = size;
  let table = 'xref\n0 6\n0000000000 65535 f \n';
  for (let n = 1; n <= 5; n++) table += String(offsets[n]).padStart(10, '0') + ' 00000 n \n';
  push(Buffer.from(table + 'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n' + xref + '\n%%EOF\n'));
  return Buffer.concat(parts);
}

let tmp;
test.before(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-mem-')); });
test.after(() => { if (tmp) fs.rmSync(tmp, { recursive: true, force: true }); });

test('an analysis whose buffers pass --memory-mb is stopped, and the next request is served', { timeout: 120000 }, async () => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  const L = require(BUNDLE);
  // 250 MB of zeros in a quarter of a megabyte: inside Loupe's own
  // decompression limit, and none of it on the JavaScript heap.
  const bomb = path.join(tmp, 'zeros.bin.gz');
  fs.writeFileSync(bomb, zlib.gzipSync(Buffer.alloc(250 * MB), { level: 1 }));
  assert.ok(fs.statSync(bomb).size < 2 * MB);
  const small = path.join(tmp, 'note.txt');
  fs.writeFileSync(small, 'Nothing to see.\n');

  const roots = L.LoupeFiles.makeRoots([tmp]);
  const an = L.LoupeAnalyser.create({ memoryMb: 192, timeoutMs: 60000 });
  const before = process.memoryUsage.rss();
  try {
    await assert.rejects(an.open(L.LoupeFiles.locate(roots, bomb), { roots }),
      (e) => e.code === 'memory' && /192 MB/.test(e.message) && /built to exhaust memory/.test(e.message));
    // Stopped near the bound, not after the whole 250 MB and its copies.
    const gained = (process.memoryUsage.rss() - before) / MB;
    assert.ok(gained < 192 + 200, 'the process gained ' + Math.round(gained) + ' MB');
    // A fresh thread serves the next request.
    const ok = await an.open(L.LoupeFiles.locate(roots, small), { roots });
    assert.equal(ok.entry.report.root.severity, 'low');
  } finally {
    await an.close();
  }
});

test('a PDF page is not drawn where nothing can draw it, so its images are not decoded', { timeout: 120000 }, async () => {
  const L = require(BUNDLE);
  // A quarter-megabyte PDF whose page image is 16 000 × 16 000: 256 MB
  // decoded, a gigabyte once pdf.js makes it RGBA.
  const pdf = path.join(tmp, 'big-image.pdf');
  fs.writeFileSync(pdf, imagePdf(16000, 16000));
  assert.ok(fs.statSync(pdf).size < 1 * MB);

  const roots = L.LoupeFiles.makeRoots([tmp]);
  const an = L.LoupeAnalyser.create({ memoryMb: 192, timeoutMs: 60000 });
  try {
    // Within 192 MB: decoding the image would pass that several times over.
    const { entry } = await an.open(L.LoupeFiles.locate(roots, pdf), { roots });
    assert.equal(entry.report.root.format.id, 'pdf');
    // The report says what was not looked for.
    assert.ok(entry.report.unavailable.some(u => u.id === 'qr'), 'the report declares that pages were not searched for QR codes');
  } finally {
    await an.close();
  }
});

test('a 7z file list of millions of one-byte LZMA2 chunks costs its bytes: the ZIP holding it keeps its other member\'s finding', { timeout: 180000 }, async () => {
  // b-list.7z: 30 MB, a 7.5 MB file list stored as 7.5 million one-byte
  // chunks (7-Zip opens it), under the contents scan's 32 MiB. It once
  // held about 220 bytes of heap per byte of the list, and the Node build
  // stopped the whole ZIP for memory: a-control.7z's evil.exe went
  // unreported. The analysis thread is one: an analysis stopped for memory
  // loses every member, so the bound has to hold in each decoder.
  const L = require(BUNDLE);
  const S = require('../helpers/sevenz-craft.js');
  const Z = require('../helpers/zip-damage.js');
  const control = S.encode(S.plainArc([Buffer.from('hello\n'), S.MZ], [S.rec(0x11, S.namesBody(['a.txt', 'evil.exe']))], 2));
  const chunks = S.encode(S.paddedList(7.5e6, ['notes.txt', 'data.bin']), { method: 'lzma2', chunk: 1 });
  const file = path.join(tmp, 'pair.zip');
  fs.writeFileSync(file, Z.zip([['a-control.7z', Buffer.from(control), { store: true }], ['b-list.7z', Buffer.from(chunks), { store: true }]]));
  const roots = L.LoupeFiles.makeRoots([tmp]);
  const an = L.LoupeAnalyser.create({ memoryMb: 512, timeoutMs: 120000 });
  try {
    const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots });
    const root = entry.report.root;
    assert.equal(root.severity, 'high');
    const kids = root.children || [];
    const list = kids.find((k) => /b-list\.7z$/.test(k.id || ''));
    assert.ok(list, 'b-list.7z is in the report');
    assert.deepEqual((list.children || []).map((k) => k.name), ['notes.txt', 'data.bin']);
  } finally {
    await an.close();
  }
});

test('containers waiting for their files keep their bytes, not what parsing them built: the file beside sixteen of 60,000 files each is analysed within 512 MB', { timeout: 240000 }, async () => {
  // The contents scan goes level by level, so the sixteen ZIPs are all
  // analysed before any file inside them. Each parses to some 30 MB; kept
  // whole while they waited they took the analysis past 512 MB. Each now
  // reads its files in its turn, as copies within the scan's files and
  // bytes, and lets its listing, findings and bytes go.
  const L = require(BUNDLE);
  const Z = require('../helpers/zip-damage.js');
  const many = Z.zip(Array.from({ length: 60000 }, (_, i) => [i.toString(36), 'x', { store: true }]));
  const vbs = fs.readFileSync(path.join(REPO, 'examples', 'windows-scripts', 'example.vbs'));
  const file = path.join(tmp, 'sixteen.zip');
  fs.writeFileSync(file, Z.zip(Array.from({ length: 16 }, (_, i) => ['c' + i + '.zip', many]).concat([['payload.vbs', vbs]])));
  assert.ok(fs.statSync(file).size < 8 * MB);
  const roots = L.LoupeFiles.makeRoots([tmp]);
  const an = L.LoupeAnalyser.create({ memoryMb: 512, timeoutMs: 200000 });
  try {
    const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots });
    const root = entry.report.root;
    assert.equal(root.severity, 'critical');
    const kids = root.children.filter(c => c.kind === 'file');
    assert.equal(kids.length, 17);
    assert.ok(kids.every(c => c.analysis.status !== 'skipped'), 'every file beside the others is analysed');
    assert.equal(kids.find(c => c.name === 'payload.vbs').severity, 'critical');
  } finally {
    await an.close();
  }
});

test('a table whose rows need more than --memory-mb fails that loupe_rows call, and the next call is answered', { timeout: 120000 }, async () => {
  const L = require(BUNDLE);
  // One row of two 40 MB cells: the file's bytes and the row store's are
  // each past 64 MB, whatever else the parse holds. (A cell that long is
  // no time: the time parsers do not read it.)
  const big = Buffer.alloc(80 * MB, 0x61);
  big.write('x,y\n"', 0);
  big.write('","', 40 * MB);
  big.write('"\n', big.length - 2);
  fs.writeFileSync(path.join(tmp, 'cell.csv'), big);
  fs.writeFileSync(path.join(tmp, 'small.csv'), 'x,y\na,1\nb,2\n');
  const roots = L.LoupeFiles.makeRoots([tmp]);
  const an = L.LoupeAnalyser.create({ memoryMb: 64, timeoutMs: 60000, maxBytes: 128 * MB });
  try {
    await assert.rejects(an.rows(L.LoupeFiles.locate(roots, path.join(tmp, 'cell.csv')), { limit: 1, maxChars: 4000 }),
      (e) => e.code === 'memory' && /64 MB/.test(e.message));
    const ok = await an.rows(L.LoupeFiles.locate(roots, path.join(tmp, 'small.csv')), { limit: 5, maxChars: 4000 });
    assert.equal(ok.result.rowCount, 2);
  } finally {
    await an.close();
  }
});

// A packed Python program (PyInstaller's shape, inert: an empty script and a
// module) whose compressed archive of modules (PYZ) inflates to `mb` MiB:
// its reader keeps the inflated archive while its listing lives.
function packedPython(mb) {
  const Y = require('../helpers/python-builder.js');
  const P = require('../helpers/pe-builder.js');
  const mod = Buffer.from(Y.marshal(Y.code({ names: ['os'] }), 'py311'));
  const main = { name: 'main', type: 's', data: Y.marshal(Y.code({ names: ['app'] })), compress: true };
  const pyz = Buffer.from(Y.pyz([{ name: 'app', kind: 0, data: mod }, { name: 'pad', kind: 2, raw: new Uint8Array(mb * MB) }], { magic: 3531 }));
  return Buffer.from(P.pe({ overlay: Buffer.from(Y.carchive([main, { name: 'PYZ-00.pyz', type: 'z', data: pyz, compress: true }], { pyver: 312, lib: 'python312.dll' })) }).bytes);
}

// A compiled AutoIt script (.a3x, inert: lines of numbers) a few KB long
// that decompiles to about `mb` MiB of text: its reader keeps the text
// while its listing lives.
function compiledAutoIt(mb) {
  const { loadModules } = require('../helpers/load-bundle.js');
  const A = loadModules(['src/constants.js', 'src/util/bytes.js', 'src/inner-files.js', 'src/renderers/autoit-script.js'],
    { expose: ['AutoItScript'] }).AutoItScript;
  const B = require('../helpers/autoit-builder.js')(A);
  const num = (v) => { const b = new Uint8Array(5); b[0] = 0x05; new DataView(b.buffer).setInt32(1, v, true); return b; };
  const parts = [];
  for (let i = 0; i < 200; i++) { parts.push(num(-2147483648)); parts.push(Uint8Array.of(0x40)); }
  parts.push(Uint8Array.of(0x7F));
  const unit = B.concat(parts);
  const prefix = B.concat([B.u32(0xFFFFFFFF), unit]);
  const tokens = Math.floor(mb * MB / 2.1);
  const n = Math.floor((tokens - prefix.length) / unit.length) * unit.length;
  const stored = B.fill('EA06', prefix, n, { dist: unit.length });
  return Buffer.from(B.script('EA06', [B.entry('EA06', { stored, data: new Uint8Array(1), size: prefix.length + n })]));
}

// Ten programs keep 480 MiB of archives at once; sixteen scripts 256 MiB
// of text, past what the scan reads (192 MiB), so only what it read waits.
for (const [what, name, make, count, mb, memoryMb] of [
  ['packed Python programs whose module archives inflate to 48 MiB each', 'programs.zip', packedPython, 10, 48, 512],
  ['compiled AutoIt scripts that decompile to 16 MiB of text each', 'scripts.zip', compiledAutoIt, 16, 16, 512],
]) {
  test('a ZIP of ' + count + ' ' + what + ': each reader\'s state is let go after its turn, within ' + memoryMb + ' MB', { timeout: 240000 }, async () => {
    // Level by level, every program is analysed before any file inside
    // one. A program waiting for its files once kept its reader, and so
    // all its decoded state at once, past the bound; now it reads its
    // files in its turn and lets its reader go.
    const L = require(BUNDLE);
    const Z = require('../helpers/zip-damage.js');
    const one = make(mb);
    const file = path.join(tmp, name);
    fs.writeFileSync(file, Z.zip(Array.from({ length: count }, (_, i) => [(name === 'programs.zip' ? 'app' + i + '.exe' : 's' + i + '.a3x'), one])));
    assert.ok(fs.statSync(file).size < 4 * MB);
    const roots = L.LoupeFiles.makeRoots([tmp]);
    const an = L.LoupeAnalyser.create({ memoryMb, timeoutMs: 200000 });
    try {
      const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots });
      const kids = entry.report.root.children.filter(c => c.kind === 'file');
      assert.equal(kids.length, count);
      assert.ok(kids.every(c => c.analysis.status !== 'skipped'), 'every program is analysed');
      // Each one's files were read in its turn and analysed, as far as the
      // scan's bytes allow; past them, its node says so.
      assert.ok(kids.every(c => c.scan && (c.scan.analysed > 0 || c.scan.limit === 'bytes')), JSON.stringify(kids.map(c => c.scan)));
      assert.ok(kids.filter(c => c.scan.analysed > 0).length >= Math.min(count, Math.floor(192 / mb) - 1));
    } finally {
      await an.close();
    }
  });
}
