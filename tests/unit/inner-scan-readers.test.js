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


// The page's scan, in the build's analysis thread
// (tests/helpers/scan-stops-thread.js): `ask(req)` → its reply.
async function stopsThread(fn) {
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
    return await fn(ask);
  } finally {
    await w.terminate();
  }
}
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
const VBS = () => fs.readFileSync(path.join(REPO, 'examples', 'windows-scripts', 'example.vbs'));
// A file to drill into and come back from: a load of its own.
const OTHER = () => ab(Z.zip([['x.zip', Z.zip([['x1.txt', 'x\n']])], ['y.txt', 'y\n']]));

test('a file left at any point of its scan and come back to ends as undisturbed: copies kept, or let go and scanned again', { timeout: 900000 }, async () => {
  await stopsThread(async (ask) => {
    const vbs = VBS();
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
    const other = OTHER();
    const ref = await ask({ name: 'root.zip', bytes: root, other });
    assert.ok(ref.ok, ref.error);
    assert.equal(ref.state, 'done');
    assert.equal(JSON.parse(ref.root).severity, 'critical');
    assert.ok(ref.gates > 10 && ref.analyses > 8, ref.gates + ' gates, ' + ref.analyses + ' analyses');
    assert.ok(ref.budgets.bytes > 0, JSON.stringify(ref.budgets));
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
            // The load's budgets: a file whose turn a stop cut short, read
            // again, is charged once; so is a scan that started again.
            assert.deepEqual(r.budgets, ref.budgets, at);
            if (room === Infinity) assert.equal(r.again, 0, at);
            if (room === 0 && r.waiting > 0) { assert.ok(r.letGo, at); letGo++; }
            again += r.again;
          }
        }
      }
    }
    // Some stops had copies waiting, and those scans started again.
    assert.ok(letGo >= 4 && again >= letGo, letGo + ' let go, ' + again + ' started again');
  });
});

test('a scan started again twice and three times ends as undisturbed, and leaves the load\'s budgets where an undisturbed scan does: ZIP, cabinet and 7z', { timeout: 900000 }, async () => {
  // Each time the opened file is left, its scan has more copies waiting
  // than the room for stopped scans (none), lets them go, and starts again
  // when it is come back to: its files are read out of the opened file
  // again, and what the run thrown away charged to the load's budgets
  // (the archive budget's bytes and entries; the decode budget and its
  // clock, which the cabinet's and the 7z's reads charge) is given back
  // first, and the readers let go of what its reads left them (a
  // decoder's place, the last block or file decoded), so the new run's
  // reads cost what an undisturbed scan's do. Without that, each restart
  // charges the reads once more.
  //
  // A stop with no copies waiting keeps the scan, which resumes: the file
  // whose turn it cut short gives back what its read charged, its reader
  // lets go of what that read left it, and it is read again, charged the
  // decoding that does (a folder decoded from its start). There the
  // archive budget is exact and the decode budget never below an
  // undisturbed scan's.
  const S = require('../helpers/sevenz-craft.js');
  await stopsThread(async (ask) => {
    const vbs = VBS();
    const B = Z.zip([['b1.vbs', vbs], ['b2.txt', 'notes b\n']]);
    const A = Z.zip([['a1.txt', 'notes a\n'], ['B.zip', B]]);
    const parts = [['A.zip', A], ['e.txt', Buffer.from('notes e\n')], ['f.dat', Buffer.alloc(200000, 0x20)]];
    const all = Buffer.concat(parts.map(p => p[1]));
    let at = 0;
    const cab = C.cab({ folders: [{ type: 1, blocks: C.mszipBlocks(all, 32768) }],
      files: parts.map(([name, d]) => { const e = { name, size: d.length, uoff: at, folder: 0 }; at += d.length; return e; }) });
    const sz = S.folderArc([{
      coders: [{ id: '21', props: new Uint8Array([16]), nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [all.length],
      packs: [S.lzma2Stored(new Uint8Array(all), 4096)], streams: parts.map(p => p[1].length), crcs: parts.map(p => S.crc32(p[1])),
    }], parts.map(([name]) => ({ name })));
    const roots = [['root.zip', ab(Z.zip(parts))], ['root.cab', ab(cab)], ['root.7z', ab(Buffer.from(sz))]];
    const other = OTHER();
    for (const [name, bytes] of roots) {
      let restarted = 0;
      const ref = await ask({ name, bytes, other });
      assert.ok(ref.ok, ref.error);
      assert.equal(JSON.parse(ref.root).severity, 'critical', name);
      // What the reads charge: a ZIP's members the archive budget, a
      // cabinet's the decode budget, a 7z's both.
      if (name !== 'root.cab') assert.ok(ref.budgets.bytes > 200000, name + ' ' + JSON.stringify(ref.budgets));
      if (name !== 'root.zip') assert.ok(ref.budgets.decoded > 200000, name + ' ' + JSON.stringify(ref.budgets));
      for (const times of [2, 3]) {
        for (const [kind, count] of [['gate', ref.gates], ['analysis', ref.analyses]]) {
          for (let k = 1; k <= count; k++) {
            const where = `${name}: ${kind} ${k}, ${times} times`;
            const r = await ask({ name, bytes, other, plan: { kind, k, times, how: 'back-at-once', room: 0 } });
            assert.ok(r.ok, where + ': ' + r.error);
            assert.equal(r.state, 'done', where);
            assert.equal(r.root, ref.root, where);
            assert.deepEqual(r.spent, ref.spent, where);
            assert.deepEqual([r.budgets.entries, r.budgets.bytes], [ref.budgets.entries, ref.budgets.bytes], where);
            assert.ok(r.budgets.decoded >= ref.budgets.decoded && r.budgets.units >= ref.budgets.units, where + ': ' + JSON.stringify([r.budgets, ref.budgets]));
            assert.ok(r.leaves >= 1 && r.again <= r.leaves, where);
            if (r.again === times) {
              restarted++;
              assert.deepEqual(r.budgets, ref.budgets, where);
            }
          }
        }
      }
      // Scans that started again each time they were left.
      assert.ok(restarted >= 10, name + ': ' + restarted + ' started again each time they were left');
    }
  });
});

test('a file opened while the scan is inside an analysis: the scan\'s budgets are not what its load resets or holds; both files end as undisturbed', { timeout: 900000 }, async () => {
  // While the scan analyses a file, readers take the budgets off the App,
  // so a loan of the scan's is there. A file opened then resets what it
  // finds on the App and its readers take it: never the scan's budgets.
  // The opened file's load reads as an undisturbed load of it (its
  // budgets end where that load's do), and the scan's file, shown again,
  // ends as an undisturbed scan, its own budgets where that scan leaves
  // them: the archive budget exactly, the decode budget (a cabinet inside
  // charges it) never below. Its file whose analysis the load came in the
  // middle of is analysed again on resume. Without that, the load resets
  // the scan's budgets and charges them, and the scan's setting back
  // writes over what the load has charged.
  await stopsThread(async (ask) => {
    const vbs = VBS();
    const B = Z.zip([['b1.vbs', vbs], ['b2.txt', 'notes b\n']]);
    const A = Z.zip([['a1.txt', 'notes a\n'], ['B.zip', B]]);
    const d1 = Buffer.from('notes d\n');
    const D = C.cab({ folders: [{ type: 1, blocks: C.mszipBlocks(Buffer.concat([d1, Buffer.alloc(150000, 0x20), vbs]), 32768) }],
      files: [{ name: 'd1.txt', size: d1.length, uoff: 0, folder: 0 }, { name: 'd2.dat', size: 150000, uoff: d1.length, folder: 0 },
        { name: 'd3.vbs', size: vbs.length, uoff: d1.length + 150000, folder: 0 }] });
    const root = ab(Z.zip([['A.zip', A], ['D.cab', D], ['e.txt', 'notes e\n']]));
    // The file opened: its members read in its scan charge its load's
    // archive budget (a ZIP) or its decode budget (a cabinet).
    const text = (i) => Buffer.from(Array.from({ length: 6000 }, (_, j) => 'meeting ' + i + ' line ' + j).join('\n'));
    const parts = [0, 1, 2, 3, 4, 5].map(i => ['m' + i + '.txt', text(i)]);
    let at = 0;
    const all = Buffer.concat(parts.map(p => p[1]));
    const others = [
      ['ZIP', ab(Z.zip(parts))],
      ['cabinet', ab(C.cab({ folders: [{ type: 1, blocks: C.mszipBlocks(all, 32768) }],
        files: parts.map(([name, d]) => { const e = { name, size: d.length, uoff: at, folder: 0 }; at += d.length; return e; }) }))],
    ];
    const ref = await ask({ name: 'root.zip', bytes: root });
    assert.ok(ref.ok, ref.error);
    assert.equal(JSON.parse(ref.root).severity, 'critical');
    assert.ok(ref.scanBudgets.bytes > 0 && ref.scanBudgets.decoded > 150000, JSON.stringify(ref.scanBudgets));
    for (const [kind, other] of others) {
      const alone = await ask({ name: 'other.zip', bytes: other });
      assert.ok(alone.ok, alone.error);
      assert.ok(kind === 'ZIP' ? alone.budgets.bytes > 100000 : alone.budgets.decoded > 100000, kind + ' ' + JSON.stringify(alone.budgets));
      for (let k = 1; k <= ref.analyses; k++) {
        const where = `${kind} opened in analysis ${k}`;
        const r = await ask({ name: 'root.zip', bytes: root, other, plan: { how: 'load', k } });
        assert.ok(r.ok, where + ': ' + r.error);
        assert.ok(r.left && r.other, where);
        assert.equal(r.other.state, 'done', where);
        assert.equal(r.other.root, alone.root, where);
        assert.deepEqual(r.other.budgets, alone.budgets, where);
        assert.equal(r.state, 'done', where);
        assert.equal(r.root, ref.root, where);
        assert.deepEqual(r.spent, ref.spent, where);
        assert.deepEqual(r.budgets, ref.budgets, where);
        assert.deepEqual([r.scanBudgets.entries, r.scanBudgets.bytes], [ref.scanBudgets.entries, ref.scanBudgets.bytes], where);
        assert.ok(r.scanBudgets.decoded >= ref.scanBudgets.decoded && r.scanBudgets.units >= ref.scanBudgets.units,
          where + ': ' + JSON.stringify([r.scanBudgets, ref.scanBudgets]));
      }
    }
  });
});

test('a file opened while the scan reads a file it then analyses (after its gate, before its lend): its readers never take the scan\'s budgets; both files end as undisturbed', { timeout: 900000 }, async () => {
  // The load starts while the scan reads one of its file's own files
  // (the read hands the thread back): no loan is out for it to cut. Its
  // reader takes the budgets it finds on the App once the scan has come to
  // lend for the file it read, and the load is under way (its loading
  // screen up) until its analysis is done. The scan lends only when no
  // load has started since its gate, so what that reader takes is the
  // load's own, archive and decode budget alike: the opened file reads as
  // an undisturbed load of it, and the scan's file, shown again, ends as an
  // undisturbed scan with its own budgets where that scan leaves them.
  // Without that, the reader holds a loan of the scan's budgets, and the
  // opened file's analysis and its scan's reads are charged to them.
  await stopsThread(async (ask) => {
    const vbs = VBS();
    const B = Z.zip([['b1.vbs', vbs], ['b2.txt', 'notes b\n']]);
    const A = Z.zip([['a1.txt', 'notes a\n'], ['B.zip', B]]);
    const d1 = Buffer.from('notes d\n');
    const D = C.cab({ folders: [{ type: 1, blocks: C.mszipBlocks(Buffer.concat([d1, Buffer.alloc(150000, 0x20), vbs]), 32768) }],
      files: [{ name: 'd1.txt', size: d1.length, uoff: 0, folder: 0 }, { name: 'd2.dat', size: 150000, uoff: d1.length, folder: 0 },
        { name: 'd3.vbs', size: vbs.length, uoff: d1.length + 150000, folder: 0 }] });
    const root = ab(Z.zip([['A.zip', A], ['D.cab', D], ['e.txt', 'notes e\n']]));
    const text = (i) => Buffer.from(Array.from({ length: 6000 }, (_, j) => 'meeting ' + i + ' line ' + j).join('\n'));
    const parts = [0, 1, 2, 3, 4, 5].map(i => ['m' + i + '.txt', text(i)]);
    let at = 0;
    const all = Buffer.concat(parts.map(p => p[1]));
    const others = [
      ['ZIP', ab(Z.zip(parts))],
      ['cabinet', ab(C.cab({ folders: [{ type: 1, blocks: C.mszipBlocks(all, 32768) }],
        files: parts.map(([name, d]) => { const e = { name, size: d.length, uoff: at, folder: 0 }; at += d.length; return e; }) }))],
    ];
    const ref = await ask({ name: 'root.zip', bytes: root });
    assert.ok(ref.ok, ref.error);
    assert.equal(JSON.parse(ref.root).severity, 'critical');
    assert.ok(ref.scanBudgets.bytes > 0 && ref.scanBudgets.decoded > 150000, JSON.stringify(ref.scanBudgets));
    for (const [kind, other] of others) {
      const alone = await ask({ name: 'other.zip', bytes: other });
      assert.ok(alone.ok, alone.error);
      assert.ok(kind === 'ZIP' ? alone.budgets.bytes > 100000 : alone.budgets.decoded > 100000, kind + ' ' + JSON.stringify(alone.budgets));
      // The root's own three files, each read before it is analysed.
      for (let k = 1; k <= 3; k++) {
        const where = `${kind} opened during read ${k}`;
        const r = await ask({ name: 'root.zip', bytes: root, other, plan: { how: 'pre', k } });
        assert.ok(r.ok, where + ': ' + r.error);
        assert.equal(r.preLent, false, where + ': the load\'s reader took a loan of the scan\'s budgets');
        assert.ok(r.left && r.other && !r.otherError, where + ': ' + r.otherError);
        assert.equal(r.other.state, 'done', where);
        assert.deepEqual(r.other.budgets, alone.budgets, where);
        assert.equal(r.other.root, alone.root, where);
        assert.equal(r.state, 'done', where);
        assert.equal(r.root, ref.root, where);
        assert.deepEqual(r.spent, ref.spent, where);
        assert.deepEqual(r.budgets, ref.budgets, where);
        assert.deepEqual([r.scanBudgets.entries, r.scanBudgets.bytes], [ref.scanBudgets.entries, ref.scanBudgets.bytes], where);
        assert.ok(r.scanBudgets.decoded >= ref.scanBudgets.decoded && r.scanBudgets.units >= ref.scanBudgets.units,
          where + ': ' + JSON.stringify([r.scanBudgets, ref.scanBudgets]));
      }
    }
  });
});

test('an Inno Setup installer started again twice and three times ends as undisturbed, and leaves the load\'s budgets where an undisturbed scan does', { timeout: 900000 }, async () => {
  // The installer's files lie in one zlib chunk, read through a decoder
  // the reader keeps between them (and its last file, and which chunks'
  // ends it read); a ZIP among them holds a script. Each time the
  // installer is left, its scan lets its copies go and starts again: what
  // the thrown-away run's reads charged is given back, and the reader lets
  // go of what they left it, so the budgets end where an undisturbed
  // scan's do.
  const { loadModules } = require('../helpers/load-bundle.js');
  const IB = require('../helpers/inno-builder.js');
  const { INNO_LAYOUTS } = loadModules(['src/renderers/inno-layouts.js'], { expose: ['INNO_LAYOUTS'] });
  const vbs = VBS();
  const parts = [['notes.txt', Buffer.from('notes a\n')], ['B.zip', Z.zip([['b1.vbs', vbs], ['b2.txt', 'notes b\n']])], ['f.dat', Buffer.alloc(200000, 0x20)], ['c.vbs', vbs]];
  const data = Buffer.concat(parts.map(p => p[1]));
  let at = 0;
  const locations = parts.map(([, d]) => { const l = { chunk: 0, sub: at, size: d.length, flags: ['ChunkCompressed'], sha: IB.sha(d) }; at += d.length; return l; });
  const exe = IB.build(INNO_LAYOUTS, {
    id: 'Inno Setup Setup Data (6.7.0)',
    header: { strings: { AppName: 'restart test' }, fields: { CompressMethod: 'cmZip' } },
    entries: { files: parts.map(([name], i) => ({ s: { DestName: '{app}\\' + name }, f: { LocationEntry: i } })) },
    chunks: [{ method: 'zlib', data }],
    locations,
  }).bytes;
  await stopsThread(async (ask) => {
    const other = OTHER();
    const name = 'setup.exe', bytes = ab(exe);
    const ref = await ask({ name, bytes, other });
    assert.ok(ref.ok, ref.error);
    assert.equal(ref.state, 'done');
    const root = JSON.parse(ref.root);
    assert.ok(files(root).some(c => c.name === 'c.vbs' && c.severity !== 'low'), JSON.stringify(files(root).map(c => [c.name, c.severity])));
    assert.ok(ref.budgets.bytes > 200000 && ref.budgets.decoded > 200000, JSON.stringify(ref.budgets));
    let restarted = 0;
    for (const times of [2, 3]) {
      for (const [kind, count] of [['gate', ref.gates], ['analysis', ref.analyses]]) {
        for (let k = 1; k <= count; k++) {
          const where = `${kind} ${k}, ${times} times`;
          const r = await ask({ name, bytes, other, plan: { kind, k, times, how: 'back-at-once', room: 0 } });
          assert.ok(r.ok, where + ': ' + r.error);
          assert.equal(r.state, 'done', where);
          assert.equal(r.root, ref.root, where);
          assert.deepEqual(r.spent, ref.spent, where);
          assert.deepEqual([r.budgets.entries, r.budgets.bytes], [ref.budgets.entries, ref.budgets.bytes], where + ': ' + JSON.stringify([r.budgets, ref.budgets]));
          assert.ok(r.budgets.decoded >= ref.budgets.decoded, where + ': ' + JSON.stringify([r.budgets, ref.budgets]));
          if (r.again === times) {
            restarted++;
            assert.deepEqual(r.budgets, ref.budgets, where);
          }
        }
      }
    }
    assert.ok(restarted >= 6, restarted + ' started again each time they were left');
  });
});

test('an Inno Setup installer whose chunk is cut short inside a file, left at every gate and analysis, ends as undisturbed: the part that came out analysed, its row once', { timeout: 900000 }, async () => {
  // One zlib chunk, its stream cut inside its third file (a script and
  // then lines of text): the part that comes out holds the script, and a
  // fourth file lies past the cut; a ZIP among them makes the scan keep
  // copies, which it lets go when left. Each time the installer is left, the
  // thrown-away run's reads are given back and the reader lets go of what
  // they left it; the cut file read again gives the part its first read
  // gave, not a refusal.
  const { loadModules } = require('../helpers/load-bundle.js');
  const IB = require('../helpers/inno-builder.js');
  const { INNO_LAYOUTS } = loadModules(['src/renderers/inno-layouts.js'], { expose: ['INNO_LAYOUTS'] });
  const vbs = VBS();
  const filler = Buffer.from(Array.from({ length: 4000 }, (_, j) => '\' note ' + j + ' of the setup log, kept for the record\r\n').join(''));
  const parts = [['notes.txt', Buffer.from('notes a\n')], ['B.zip', Z.zip([['b1.txt', 'notes b\n'], ['b2.txt', 'notes b2\n']])], ['c.vbs', Buffer.concat([vbs, filler])], ['d.txt', Buffer.from('notes d\n'.repeat(500))]];
  const z = require('node:zlib').deflateSync(Buffer.concat(parts.map(p => p[1])));
  let at = 0;
  const locations = parts.map(([, d]) => { const l = { chunk: 0, sub: at, size: d.length, flags: ['ChunkCompressed'], sha: IB.sha(d) }; at += d.length; return l; });
  const exe = IB.build(INNO_LAYOUTS, {
    id: 'Inno Setup Setup Data (6.7.0)',
    header: { strings: { AppName: 'cut restart test' }, fields: { CompressMethod: 'cmZip' } },
    entries: { files: parts.map(([name], i) => ({ s: { DestName: '{app}\\' + name }, f: { LocationEntry: i } })) },
    chunks: [{ method: 'raw', data: z.subarray(0, Math.floor(z.length * 0.6)) }],
    locations,
  }).bytes;
  await stopsThread(async (ask) => {
    const other = OTHER();
    const name = 'setup.exe', bytes = ab(exe);
    const ref = await ask({ name, bytes, other });
    assert.ok(ref.ok, ref.error);
    assert.equal(ref.state, 'done');
    const root = JSON.parse(ref.root);
    assert.ok(files(root).some(c => c.name === 'c.vbs' && c.severity !== 'low'), JSON.stringify(files(root).map(c => [c.name, c.severity])));
    assert.match(ref.root, /cut short/);
    assert.doesNotMatch(ref.root, /c\.vbs: its chunk's stream stopped/);
    let restarted = 0;
    const seen = [];
    for (const [kind, count] of [['gate', ref.gates], ['analysis', ref.analyses]]) {
      for (let k = 1; k <= count; k++) {
        const where = `${kind} ${k}`;
        const r = await ask({ name, bytes, other, plan: { kind, k, times: 2, how: 'back-at-once', room: 0 } });
        assert.ok(r.ok, where + ': ' + r.error);
        assert.equal(r.state, 'done', where);
        assert.equal(r.root, ref.root, where);
        assert.deepEqual(r.spent, ref.spent, where);
        assert.deepEqual([r.budgets.entries, r.budgets.bytes], [ref.budgets.entries, ref.budgets.bytes], where + ': ' + JSON.stringify([r.budgets, ref.budgets]));
        assert.ok(r.budgets.decoded >= ref.budgets.decoded, where + ': ' + JSON.stringify([r.budgets, ref.budgets]));
        if (r.again === 2) restarted++;
        seen.push([kind, k, r.again, r.leaves]);
      }
    }
    assert.ok(restarted >= 3, restarted + ' started again each time they were left ' + JSON.stringify([ref.gates, ref.analyses, seen]));
  });
});
