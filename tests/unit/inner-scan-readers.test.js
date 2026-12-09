'use strict';
// ════════════════════════════════════════════════════════════════════════════
// inner-scan-readers.test.js — the contents scan's order with Loupe's own
// readers, in the Node build (dist/loupe-mcp.js): what a reader keeps
// between members, and what it writes on its container while a member is
// read, read as they are when the scan goes level by level
// (src/app/app-inner-scan.js). inner-scan-order.test.js holds the order
// itself with a lister of the test's.
//
//   • A cabinet keeps its order: its folders are compressed streams, and
//     reading its members out of order would decode them again.
//   • A row that reading a member writes on its container (a ZIP member
//     that does not unpack to the size its header declares) reaches that
//     container's verdict and report node: its files are read in its turn,
//     while its findings are live.
//   • A container's node, finished from what the scan kept of it while its
//     files waited, is the node the same file gets when it is opened: an
//     e-mail with more rated links than a verdict names is not said to
//     have lost detail.
//   • A file left (a drill-down, a hidden workspace view) at any point of
//     its scan and come back to ends with the result of an undisturbed
//     scan, node for node, whether its stopped scan kept the copies that
//     waited or let them go and started again
//     (tests/helpers/scan-stops-thread.js runs the page's scan in the
//     build's analysis thread).
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');

const REPO = path.resolve(__dirname, '..', '..');
const BUNDLE = path.join(REPO, 'dist', 'loupe-mcp.js');
const C = require('../helpers/cab-builder.js');
const Z = require('../helpers/zip-damage.js');

let tmp, L, an, roots;
test.before(() => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-order-'));
  L = require(BUNDLE);
  roots = L.LoupeFiles.makeRoots([tmp]);
  an = L.LoupeAnalyser.create({ memoryMb: 1024, timeoutMs: 120000 });
});
test.after(async () => {
  if (an) await an.close();
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
});

async function analyse(name, bytes) {
  const p = path.join(tmp, name);
  fs.writeFileSync(p, bytes);
  const { entry } = await an.open(L.LoupeFiles.locate(roots, p), { roots, refresh: true });
  return entry.report.root;
}
const files = (n) => (n.children || []).filter(c => c.kind === 'file');

test('a cabinet is read in its own order: each folder decoded once, every member analysed', { timeout: 120000 }, async () => {
  // Twelve MSZIP folders, each 30 MiB of zeros and then three small
  // members, listed media, data, code. Read code first, a folder whose
  // reader was dropped (four are kept) is decoded again for each group,
  // and the decode budget (1 GiB) runs out before the last members: the
  // shortcut named .png, which rates the cabinet, was not read.
  const lnk = fs.readFileSync(path.join(REPO, 'examples', 'windows-scripts', 'example.lnk'));
  const zeros = { payload: Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(Buffer.alloc(32768), { level: 9 })]), cbUncomp: 32768 };
  const F = 12, NB = 960;
  const folders = [], list = [];
  for (let i = 0; i < F; i++) {
    const media = i === F - 1 ? lnk : Buffer.from('notes ' + i + ' media\n');
    const data = Buffer.from('meeting notes ' + i + '\n');
    const code = Buffer.from('notes ' + i + '\n');
    const last = Buffer.concat([media, data, code]);
    folders.push({ type: 1, blocks: new Array(NB).fill(zeros).concat([{ payload: Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(last)]), cbUncomp: last.length }]) });
    const base = NB * 32768;
    const two = (n) => String(n).padStart(2, '0');
    list.push({ name: 'media_' + two(i) + '.png', size: media.length, uoff: base, folder: i });
    list.push({ name: 'data_' + two(i) + '.dat', size: data.length, uoff: base + media.length, folder: i });
    list.push({ name: 'code_' + two(i) + '.pdf', size: code.length, uoff: base + media.length + data.length, folder: i });
  }
  const bytes = C.cab({ folders, files: list });
  assert.ok(bytes.length < 1024 * 1024);
  const root = await analyse('folders.cab', bytes);
  const kids = files(root);
  assert.equal(kids.length, 36);
  assert.deepEqual(kids.filter(k => k.analysis.status === 'skipped').map(k => k.name), []);
  assert.equal(root.severity, 'high');
  assert.equal(kids.find(k => k.name === 'media_11.png').severity, 'high');
  // The list's order, as the cabinet lists it.
  assert.deepEqual(kids.slice(0, 3).map(k => k.name), ['media_00.png', 'data_00.dat', 'code_00.pdf']);
});

test('a row reading a member writes on its container reaches the container\'s verdict and node', { timeout: 120000 }, async () => {
  // B.bin's member b/notes.txt declares 100 bytes and unpacks to 16: the
  // ZIP reader says so on B.bin when it reads it, at medium. B.bin holds a
  // ZIP too, so it waits for its files beside A.bin, which does as well.
  const zipOf = (entries) => Z.zip(entries.map(([n, d]) => [n, d]));
  const inner = (t) => zipOf([['n.txt', 'meeting notes ' + t + '\n']]);
  const A = zipOf([['a/inner.bin', inner('a')]]);
  const note = Buffer.from('meeting notes b\n');
  const B = Z.forge([
    { name: 'b/inner.bin', data: inner('b') },
    { name: 'b/notes.txt', data: note, store: true, lusize: 100, cusize: 100 },
  ]);
  for (const [name, members] of [['two.zip', [['A.bin', A], ['B.bin', B]]], ['one.zip', [['B.bin', B]]]]) {
    const root = await analyse(name, zipOf(members));
    const b = files(root).find(k => k.name === 'B.bin');
    assert.equal(root.severity, 'medium', name);
    assert.equal(b.severity, 'medium', name);
    assert.equal(b.analysis.status, 'incomplete', name);
    assert.ok(b.detections.some(d => /does not unpack to the size its header declares/.test(d.text)), name);
    assert.deepEqual(files(b).map(k => k.path), ['b/inner.bin', 'b/notes.txt'], name);
  }
});

test('an e-mail of 1,200 links inside a ZIP: its node is the one it gets opened alone, no detail said lost', { timeout: 120000 }, async () => {
  // Its links are rated medium (rows of some 300 KB, more than a verdict
  // names). It holds a note, so it waits for its file.
  const lines = [];
  for (let i = 0; i < 1200; i++) {
    lines.push('<a href="http://198.51.100.' + (i % 250) + '/p' + String(i).padStart(5, '0') + '/' + 'q'.repeat(80) + '.exe">https://login.example.com/' + i + '</a><br>');
  }
  const eml = Buffer.concat([
    Buffer.from('From: a@example.invalid\r\nTo: b@example.invalid\r\nSubject: notes\r\nMIME-Version: 1.0\r\n'
      + 'Content-Type: multipart/mixed; boundary="BB"\r\n\r\n--BB\r\nContent-Type: text/html\r\n\r\n'),
    Buffer.from(lines.join('\r\n')),
    Buffer.from('\r\n--BB\r\nContent-Type: text/plain; name="n.txt"\r\nContent-Disposition: attachment; filename="n.txt"\r\n'
      + 'Content-Transfer-Encoding: base64\r\n\r\n' + Buffer.from('meeting notes\n').toString('base64') + '\r\n--BB--\r\n'),
  ]);
  const alone = await analyse('m.eml', eml);
  const root = await analyse('vk.zip', Z.zip([['m.eml', eml]]));
  const m = files(root).find(k => k.name === 'm.eml');
  assert.ok(m.indicators.length >= 300, 'rated links: ' + m.indicators.length);
  assert.equal(m.truncated.detail, undefined);
  for (const k of ['severity', 'verdict', 'reason', 'analysis', 'truncated']) {
    assert.equal(JSON.stringify(m[k]), JSON.stringify(alone[k]).split('/m.eml/').join('/vk.zip/m.eml/'), k);
  }
  assert.equal(m.detections.length, alone.detections.length);
  assert.equal(m.indicators.length, alone.indicators.length);
});


test('a file left at any point of its scan and come back to ends as undisturbed: copies kept, or let go and scanned again', { timeout: 900000 }, async () => {
  const wt = require('node:worker_threads');
  const { port1, port2 } = new wt.MessageChannel();
  const w = new wt.Worker(path.join(REPO, 'tests', 'helpers', 'scan-stops-thread.js'), {
    workerData: { loupe: 'analysis', bundle: BUNDLE, port: port2 }, transferList: [port2],
  });
  try {
    await new Promise((res, rej) => { w.on('message', m => { if (m && m.ready) res(); }); w.once('error', rej); });
    // One file through the build's own protocol makes the App.
    await new Promise((res) => {
      w.on('message', m => { if (m && m.id === 1) res(); });
      w.postMessage({ id: 1, name: 'n.txt', bytes: new TextEncoder().encode('notes\n').buffer });
    });
    let n = 0;
    const waits = new Map();
    port1.on('message', m => { const r = waits.get(m.id); waits.delete(m.id); r(m); });
    const ask = (req) => new Promise(r => { req.id = ++n; waits.set(req.id, r); port1.postMessage(req); });
    const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
    const vbs = fs.readFileSync(path.join(REPO, 'examples', 'windows-scripts', 'example.vbs'));
    // A ZIP holding a ZIP that holds a ZIP with the script, a ZIP with a
    // member declaring more than the per-file cap, and a cabinet (its
    // reader keeps a folder's decoder between members).
    const B = Z.zip([['b1.vbs', vbs], ['b2.txt', 'notes b\n']]);
    const A = Z.zip([['a1.txt', 'notes a\n'], ['B.zip', B]]);
    const Cz = Z.forge([{ name: 'c1.txt', data: Buffer.from('notes c\n') },
      { name: 'c2.bin', data: Buffer.from('meeting notes c2\n'), store: true, lusize: 40 << 20, cusize: 40 << 20 }]);
    const d1 = Buffer.from('notes d\n');
    const D = C.cab({ folders: [{ type: 1, blocks: C.mszipBlocks(Buffer.concat([d1, vbs]), 32768) }],
      files: [{ name: 'd1.txt', size: d1.length, uoff: 0, folder: 0 }, { name: 'd2.vbs', size: vbs.length, uoff: d1.length, folder: 0 }] });
    const root = ab(Z.zip([['A.zip', A], ['C.zip', Cz], ['D.cab', D], ['e.txt', 'notes e\n']]));
    const other = ab(Z.zip([['x.zip', Z.zip([['x1.txt', 'x\n']])], ['y.txt', 'y\n']]));
    const ref = await ask({ name: 'root.zip', bytes: root, other });
    assert.ok(ref.ok, ref.error);
    assert.equal(ref.state, 'done');
    assert.equal(JSON.parse(ref.root).severity, 'critical');
    assert.ok(ref.gates > 10 && ref.analyses > 8, ref.gates + ' gates, ' + ref.analyses + ' analyses');
    let again = 0;
    let letGo = 0;
    for (const room of [Infinity, 0]) {
      // Back at once (the stopped run still finishing its file), or a
      // workspace view hidden and shown again once the other file's scan
      // is over.
      for (const how of ['back-at-once', 'workspace']) {
        for (const [kind, count] of [['gate', ref.gates], ['analysis', ref.analyses]]) {
          for (let k = 1; k <= count; k++) {
            const at = `${kind} ${k}, ${how}, room ${room}`;
            const r = await ask({ name: 'root.zip', bytes: root, other, plan: { kind, k, how, room } });
            assert.ok(r.ok, at + ': ' + r.error);
            assert.ok(r.left, at);
            assert.equal(r.state, 'done', at);
            assert.ok(r.keptOk, at + ': the stopped scans kept more than the room');
            assert.equal(r.root, ref.root, at);
            assert.deepEqual(r.spent, ref.spent, at);
            if (room === Infinity) assert.equal(r.again, 0, at);
            if (room === 0 && r.waiting > 0) { assert.ok(r.letGo, at); letGo++; }
            again += r.again;
          }
        }
      }
    }
    // Some stops had copies waiting, and those scans started again.
    assert.ok(letGo >= 4 && again >= letGo, letGo + ' let go, ' + again + ' started again');
  } finally {
    await w.terminate();
  }
});
