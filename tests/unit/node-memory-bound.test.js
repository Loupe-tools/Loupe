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
//
// Both files are made here: nothing in them is hostile outside this test.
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
  // analysed before any file inside them, and wait for their turn. Each
  // parses to some 30 MB; kept whole they took the analysis past 512 MB.
  // Each keeps its 5 MB of bytes and what its report node and verdict
  // need; its listing (60,000 parsed entries, past the 8 MiB one waiting
  // listing may hold) is made again by its lister when its files' turn
  // comes.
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

test('waiting containers keep small listings: 250 ZIPs of 200 files each wait with theirs, within 512 MB', { timeout: 240000 }, async () => {
  // A listing of 200 entries is within what is never let go (64 MiB of
  // listings / 300 files): the 250 listings are kept while their ZIPs
  // wait, about 50 MB, with each ZIP's report node and verdict.
  const L = require(BUNDLE);
  const Z = require('../helpers/zip-damage.js');
  const vbs = fs.readFileSync(path.join(REPO, 'examples', 'windows-scripts', 'example.vbs'));
  const small = (i) => Z.zip(Array.from({ length: 200 }, (_, j) => ['n' + i + '-' + j + '.txt', 'note ' + j + '\n', { store: true }]));
  const file = path.join(tmp, 'many-small.zip');
  fs.writeFileSync(file, Z.zip(Array.from({ length: 250 }, (_, i) => ['z' + i + '.zip', small(i), { store: true }]).concat([['payload.vbs', vbs]])));
  assert.ok(fs.statSync(file).size < 8 * MB);
  const roots = L.LoupeFiles.makeRoots([tmp]);
  const an = L.LoupeAnalyser.create({ memoryMb: 512, timeoutMs: 200000 });
  try {
    const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots });
    const root = entry.report.root;
    assert.equal(root.severity, 'critical');
    const kids = root.children.filter(c => c.kind === 'file');
    assert.equal(kids.find(c => c.name === 'payload.vbs').severity, 'critical');
    // The first ZIP's files were reached before the scan's 300 files ran
    // out; the others say how many of theirs were not.
    const z0 = kids.find(c => c.name === 'z0.zip');
    assert.equal(z0.scan.analysed + z0.scan.skipped, 200);
    assert.ok(z0.scan.analysed > 0);
  } finally {
    await an.close();
  }
});
