'use strict';
// inner-scan-order.test.js — the order in which the contents scan analyses
// the files inside a file (src/app/app-inner-scan.js, "Order: level by
// level"), and how a container's files wait: its own files first, then the
// files of the containers among them, level by level, under what is left
// of the scan's limits; code first where the lister marks it, the list's own
// order kept in the items; the ZIP members that declare more than the
// per-file cap last of their container; each file analysed once and each
// member read once, in its container's turn, into a copy the scan owns;
// the copies within the scan's files and bytes, the opened file's own files
// taking room from them; what reading a member writes on its container
// reaching its verdict and its node; a container finished from what it
// kept as from its whole findings; a stopped scan resumed from what waits.
//
// Files here are JSON specs the test's lister reads back: a name, a tier,
// and the files it holds. The analysis and the lister are the test's; the
// scan, the verdict and the report are Loupe's. Readers that keep state
// (the cabinet, ZIP rows, packed programs) are run for real in
// inner-scan-readers.test.js and node-memory-bound.test.js.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['src/constants.js', 'src/archive-budget.js', 'src/codecs/codec-budget.js', 'src/workspace.js', 'src/app/app-core.js',
    'src/inner-files.js', 'src/verdict.js', 'src/report-model.js', 'src/app/app-inner-scan.js'],
  {
    shims: { RendererDispatchFactory: { build: () => ({}) } },
    expose: ['App', 'InnerScan', 'InnerFiles', 'ArchiveBudget', 'CodecBudget', 'PARSER_LIMITS', 'Verdict', 'LoupeReport', 'analysisIncomplete', 'escalateRisk'],
  },
);
const { App, InnerScan, InnerFiles, LoupeReport, Verdict } = ctx;
// The report node's hash, from WebCrypto as in the page.
ctx._hashHex = (buf) => Buffer.from(buf).toString('hex');
// The scan waits out a file that is loading (`#loading`): none here. A
// chip is a few fields.
ctx.document = {
  getElementById: () => null,
  createElement: () => ({ className: '', textContent: '', title: '', children: [], appendChild(c) { this.children.push(c); } }),
  createTextNode: (t) => ({ t }),
};

const enc = (spec) => new TextEncoder().encode(JSON.stringify(spec));
// A link row's text: 1,200 of them are some 300 KB of rated rows.
const link = (i) => 'http://l' + i + '.example/' + 'p'.repeat(240);
let uid = 0;
// A file: { name, tier?, files?: [spec…], over?: true (declares more than
// the per-file cap), rank?: n, say?: text (reading it writes that, at
// medium, on its container), pattern?: text (reading it writes that row on
// its container, once a reader), raise?: tier (reading it raises its
// container's tier), rows?: n (its analysis leaves n medium link rows),
// view?: true (its reader gives a view into a larger buffer), scratch?:
// true (its reader gives one buffer it reuses for every member), keeps?: n
// (its reader keeps n bytes of it decoded, as an e-mail's or a PDF's
// attachments: `entry.held`, which nothing here reads) }.
const file = (name, extra) => Object.assign({ name, id: ++uid }, extra || {});
// `as`: the file's bytes are those of another spec (the same bytes twice).
const named = new Map();
let scratch = null;
// What a read with `slow: ms` costs the test's clock.
const readCost = { fn: null };
const entryOf = (spec, log, container, said) => {
  const e = InnerFiles.entry(spec.name, 0, (how) => {
    if (log) log.push('read ' + spec.name + (how && how.deadline ? ' (clock)' : ''));
    if (spec.slow && readCost.fn) readCost.fn(spec.slow);
    if (spec.say && container) ctx.analysisIncomplete(container, spec.say, 'read', 'medium');
    // A row its reader writes once (a cabinet's reader keeps that it said
    // it).
    if (spec.pattern && container && said && !said.has(spec.pattern)) {
      said.add(spec.pattern);
      container.externalRefs.push({ type: 'Pattern', url: spec.pattern, severity: 'medium' });
    }
    if (spec.raise && container) ctx.escalateRisk(container, spec.raise, 'raised by reading ' + spec.name);
    const bytes = enc(spec.as ? named.get(spec.as) : spec);
    if (spec.view) {
      const big = new Uint8Array(bytes.length + 4096);
      big.set(bytes, 2048);
      return big.subarray(2048, 2048 + bytes.length);
    }
    if (spec.scratch) {
      // The reader's own buffer, written over by its next read.
      if (!scratch || scratch.length < bytes.length) scratch = new Uint8Array(4096);
      scratch.fill(0x20);
      scratch.set(bytes);
      return scratch.subarray(0, bytes.length);
    }
    return bytes;
  });
  if (spec.over) e.overCap = true;
  if (Number.isFinite(spec.rank)) e.rank = spec.rank;
  if (spec.keeps) e.held = spec.keeps;
  return e;
};

// An App whose lister reads a member's spec: `analysed` counts each file's
// analyses by name, `listed` its listings, `reads` the reads of each
// member, `events` the listings and reads in the order they happen; `log`
// the first analysis of each, in order.
function harness(opts) {
  const o = opts || {};
  const a = Object.create(App.prototype);
  a._loadToken = 0;
  a._reportNonFatal = (where, err) => { if (o.strict !== false) throw err; };
  a._detectMagic = () => null;
  a._computeEntropy = () => 0;
  a._innerPublish = (scan, item) => { if (o.onPublish && item) o.onPublish(item, scan); };
  a.gates = 0;
  a._innerScanAlive = () => !(++a.gates > o.aliveFor);
  a.log = [];
  a.events = [];
  a.analysed = new Map();
  a.listed = new Map();
  a.reads = new Map();
  const seen = new WeakSet();
  const reads = { push: (s) => { a.events.push(s); const n = s.replace(/^read | \(clock\)$/g, ''); a.reads.set(n, (a.reads.get(n) || 0) + 1); if (o.reads) o.reads.push(s); } };
  // The registry and the dispatch handler: what lists a container.
  a._innerRoute = async (scan, f, buffer) => {
    const spec = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer)));
    a.listed.set(spec.name, (a.listed.get(spec.name) || 0) + 1);
    a.events.push('list ' + spec.name);
    // What a listing charges: ten archive rows and 1,000 decoded bytes.
    if (scan.budget) scan.budget.consume(10, 0);
    if (scan.decodeBudget) scan.decodeBudget.charge(1000);
    const findings = { risk: spec.tier || 'low', externalRefs: [], interestingStrings: [], metadata: {} };
    if (spec.tier) findings.externalRefs.push({ type: 'Pattern', url: spec.name + ' is ' + spec.tier, severity: spec.tier });
    for (let i = 0; i < (spec.rows || 0); i++) findings.interestingStrings.push({ type: 'URL', url: link(i), severity: 'medium', note: 'Link' });
    const said = new Set();
    if (spec.files) findings._innerFiles = spec.files.map(s => entryOf(s, reads, findings, said));
    if (o.onList) o.onList(spec, scan);
    return { ctx: { findings }, result: { dispatchId: 'x' } };
  };
  // The whole analysis: the listing, then what only an analysis does.
  a._innerAnalyze = async (scan, f, buffer) => {
    const { ctx: c } = await a._innerRoute(scan, f, buffer);
    const spec = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer)));
    if (!seen.has(buffer)) { seen.add(buffer); a.log.push(spec.name); }
    a.analysed.set(spec.name, (a.analysed.get(spec.name) || 0) + 1);
    if (o.onAnalyse) await o.onAnalyse(spec, scan);
    return { findings: c.findings, format: 'x', dispatchId: 'x' };
  };
  return a;
}

const now = () => ((typeof ctx.performance !== 'undefined') ? ctx.performance.now() : Date.now());
// A run of the scan, as `_innerScanStart` makes one: the budgets are the
// scan's state's, so a resumed run goes on with them.
function newScan(f) {
  const b = InnerScan.budgetsOf ? InnerScan.budgetsOf(f.inner) : { archive: new ctx.ArchiveBudget(), decode: new ctx.CodecBudget() };
  return { findings: f, stopped: false, t0: now(), chain: [], budget: b.archive, decodeBudget: b.decode };
}
function rootOf(root) {
  const f = { _innerFiles: root.map(s => entryOf(s)), externalRefs: [] };
  f.inner = InnerScan.state(f._innerFiles.length);
  return f;
}
async function scanOf(app, root, limits) {
  const f = rootOf(root);
  const scan = newScan(f);
  const saved = InnerScan.limits;
  if (limits) InnerScan.limits = () => Object.assign(saved(), limits);
  try { await app._innerScanRun(scan); } finally { InnerScan.limits = saved; }
  return { f, scan };
}

// Arrays and objects made in the modules' realm, compared as this one's.
const items = (state) => Array.from(state.items, it => it.path + ':' + (it.status === 'done' ? it.tier : it.why));
const once = (m) => [...m.values()].every(n => n === 1);
// What a scan's result reads as: rows and report nodes.
const result = (f) => JSON.stringify(LoupeReport.build({ findings: f, name: 'root', format: { id: 'zip' } }).root);

test('the files beside a container are analysed before the files in it', async () => {
  const app = harness();
  const root = [
    file('A.zip', { files: [file('a1.txt'), file('a2.txt'), file('a3.txt')] }),
    file('s.vbs', { tier: 'critical' }),
  ];
  const { f } = await scanOf(app, root, { files: 3 });
  // Depth first would be A.zip, a1, a2: the script never reached.
  assert.deepEqual(app.log, ['A.zip', 's.vbs', 'a1.txt']);
  assert.deepEqual(items(f.inner), ['A.zip:low', 's.vbs:critical']);
  assert.equal(f.inner.limit, 'files');
  assert.equal(f.inner.state, 'done');
  const A = f.inner.items[0];
  assert.equal(A.waiting, undefined);
  // Two of its files have no row: its own analysis says so, at info, and
  // its node counts them as not analysed.
  assert.equal(A.incomplete, 1);
  assert.match(A.reason, /2 files inside were not analysed \(the contents scan stops after 3 files\)/);
  assert.deepEqual({ ...A.report.scan }, { state: 'done', why: null, total: 3, analysed: 1, skipped: 2, limit: 'files' });
  // What the scan counts is what it analysed; nothing waits.
  assert.deepEqual({ files: f.inner.spent.files, waiting: InnerScan.waitOf(f.inner).list.length }, { files: 3, waiting: 0 });
});

test('level by level: siblings, then their files container by container, then the next level', async () => {
  const app = harness();
  const root = [
    file('A', { files: [file('a1'), file('B', { files: [file('b1', { tier: 'critical' })] })] }),
    file('C', { files: [file('c1', { tier: 'medium' })] }),
    file('d'),
  ];
  const seen = [];
  app._innerPublish = (scan, item) => { if (item) seen.push(item.path + (item.waiting ? ' waiting ' + item.waiting : ' ' + item.tier)); };
  const { f } = await scanOf(app, root);
  assert.deepEqual(app.log, ['A', 'C', 'd', 'a1', 'B', 'c1', 'b1']);
  assert.ok(once(app.analysed));
  // A row is published as soon as its file is analysed, waiting for its
  // files if it has some, and again once they are done.
  assert.deepEqual(seen, ['A waiting 2', 'C waiting 1', 'd low', 'C medium', 'A critical']);
  assert.deepEqual(items(f.inner), ['A:critical', 'C:medium', 'd:low']);
  const A = f.inner.items[0];
  assert.equal(A.reason, 'B › b1: b1 is critical');
  assert.deepEqual({ ...A.inner }, { critical: 1, high: 0, medium: 0, low: 1, skipped: 0 });
  // Its node holds its files' nodes, in its list's order.
  assert.deepEqual(Array.from(A.report.children, c => c.name), ['a1', 'B']);
  assert.equal(A.report.severity, 'critical');
});

test('a waiting container\'s row is not "nothing found"', () => {
  const chip = InnerScan.chip({ status: 'done', tier: 'low', waiting: 12, path: 'a.zip' });
  assert.equal(chip.textContent, 'files inside not analysed yet');
  assert.equal(chip.className, 'inner-chip inner-chip-none');
  const rated = InnerScan.chip({ status: 'done', tier: 'high', waiting: 1, reason: 'x', drivers: [] });
  assert.match(rated.title, /not analysed yet/);
  assert.equal(InnerScan.chip({ status: 'done', tier: 'low' }).textContent, 'nothing found');
});

test('code first where the lister marks it; the items keep the list\'s order', async () => {
  const app = harness();
  const root = [file('notes.txt', { rank: 1 }), file('logo.png', { rank: 2 }), file('run.vbs', { rank: 0, tier: 'critical' }), file('more.txt', { rank: 1 })];
  const { f } = await scanOf(app, root, { files: 2 });
  assert.deepEqual(app.log, ['run.vbs', 'notes.txt']);
  assert.deepEqual(items(f.inner), ['notes.txt:low', 'logo.png:limit', 'run.vbs:critical', 'more.txt:limit']);
  // Unmarked, a list is taken as it is.
  const plain = harness();
  await scanOf(plain, [file('x.txt'), file('y.vbs')]);
  assert.deepEqual(plain.log, ['x.txt', 'y.vbs']);
});

test('the listers that order their own list keep it: code first changes what is read first, not the list', () => {
  // A package's list (an extension, MSIX, npm) is ordered as it always was.
  const list = ['guide.pdf', 'setup.inf', 'background.js', 'icon.png', 'notes.txt'].map(p => InnerFiles.entry(p, 1, () => null));
  assert.deepEqual(Array.from(InnerFiles.codeFirst(list), e => e.path), ['background.js', 'guide.pdf', 'setup.inf', 'notes.txt', 'icon.png']);
  // An archive's members get a rank instead, with the wider set of kinds.
  InnerFiles.rankCode(list);
  assert.deepEqual(Array.from(list, e => e.path + ':' + e.rank), ['guide.pdf:0', 'setup.inf:0', 'background.js:0', 'icon.png:2', 'notes.txt:1']);
});

test('members that declare more than the per-file cap are read last of their container, under one clock, and keep their place', async () => {
  const reads = [];
  const app = harness({ reads });
  const root = [
    file('A', { files: [file('big', { over: true }), file('a1'), file('a2')] }),
    file('B', { files: [file('b1')] }),
  ];
  const { f } = await scanOf(app, root);
  assert.deepEqual(app.log, ['A', 'B', 'a1', 'a2', 'big', 'b1']);
  assert.deepEqual(reads, ['read a1', 'read a2', 'read big (clock)', 'read b1']);
  assert.ok(f.inner.spent.overCapMs >= 1);
  // Read last, listed where its container lists it.
  assert.deepEqual(Array.from(f.inner.items[0].report.children, c => c.name), ['big', 'a1', 'a2']);
  // Once the clock is spent, such a member is too large, as when tried:
  // its row is made in its turn, without reading it.
  const late = [];
  const spent = harness({ reads: late });
  const g = rootOf([file('C', { files: [file('huge', { over: true }), file('c1')] })]);
  g.inner.spent.overCapMs = InnerScan.limits().overCapMs;
  await spent._innerScanRun(newScan(g));
  assert.deepEqual(late, ['read c1']);
  assert.deepEqual(Array.from(g.inner.items[0].report.children, c => c.name + ':' + c.status + '/' + c.why), ['huge:skipped/size', 'c1:analysed/null']);
});

test('every read happens in its container\'s turn: each container listed once, each member read once', async () => {
  const app = harness();
  const root = [
    file('A', { files: [file('a1', { keeps: 40 * 1024 * 1024 }), file('A2', { files: [file('x', { tier: 'high' })] })] }),
    file('b'),
  ];
  const { f, scan } = await scanOf(app, root);
  // A's files are read right after A is analysed, before b; A2's right
  // after A2 is analysed. Nothing is listed or read twice.
  assert.deepEqual(app.events, ['list A', 'read a1', 'read A2', 'list b', 'list a1', 'list A2', 'read x', 'list x']);
  assert.ok(once(app.listed) && once(app.reads) && once(app.analysed));
  assert.equal(f.inner.items[0].tier, 'high');
  // The budgets are charged for one listing of each.
  assert.equal(scan.budget.entries, 50);
  assert.equal(scan.decodeBudget.used, 5000);
});

test('what reading a member writes on its container reaches its row and its node', async () => {
  // B's member n.txt says, when read, that it does not unpack to its
  // declared size (as a ZIP's reader does): medium, on B.
  const root = () => [
    file('A', { files: [file('A2', { files: [file('x')] })] }),
    file('B', { files: [file('B2', { files: [file('y')] }), file('n.txt', { say: 'a file in B does not unpack to its size' })] }),
  ];
  uid = 0;
  const app = harness();
  const { f } = await scanOf(app, root());
  const B = f.inner.items[1];
  assert.equal(B.tier, 'medium');
  assert.match(B.reason, /does not unpack to its size/);
  assert.equal(B.report.status, 'incomplete');
  assert.ok(Array.from(B.report.detections, d => d.text).some(t => /does not unpack to its size/.test(t)));
  assert.equal(f.inner.items[0].tier, 'low');
  assert.ok(once(app.analysed));
  // A reader that raises its container's tier: the verdict and the
  // node's reasons have it.
  uid = 0;
  const app2 = harness();
  const { f: g } = await scanOf(app2, [file('C', { files: [file('C2', { files: [file('z')] }), file('t', { raise: 'medium' })] })]);
  const C = g.inner.items[0];
  assert.equal(C.tier, 'medium');
  assert.equal(C.report.verdict.rendererTier, 'medium');
  assert.ok(C.report.facts.some(gr => gr.key === 'riskReasons'));
});

test('what waits is a copy the scan owns, and the hold keeps no listing, findings or reader', async () => {
  // Stopped after the opened file's own files: A's files wait. One is a
  // view into a larger buffer, the others come out of one buffer their
  // reader writes over at each read.
  uid = 0;
  const app = harness({ aliveFor: 4 });
  const f = rootOf([
    file('A', { files: [file('v1', { view: true, tier: 'medium' }), file('s1', { scratch: true }), file('s2', { scratch: true, tier: 'high' })] }),
    file('b'),
  ]);
  const scan1 = newScan(f);
  await app._innerScanRun(scan1);
  assert.equal(scan1.stopped, true);
  const A = f.inner.items[0];
  const h = InnerScan.HOLDS.get(A);
  assert.deepEqual(Object.keys(h).sort(), ['chain', 'depth', 'n', 'own', 'queue', 'state', 'vpart', 'why']);
  assert.deepEqual(Array.from(h.queue, r => r.name), ['v1', 's1', 's2']);
  for (const r of h.queue) {
    assert.ok(r.buffer instanceof ctx.ArrayBuffer || r.buffer instanceof ArrayBuffer);
    assert.equal(r.buffer.byteLength, r.size, r.name + ': the member\'s bytes and no more');
    assert.deepEqual(Object.keys(r).sort(), ['at', 'buffer', 'carried', 'digest', 'hold', 'name', 'ownData', 'path', 'scriptKind', 'size']);
  }
  // A is compared with its files by size and hash from now on.
  assert.equal(typeof h.chain[h.chain.length - 1].sha256, 'string');
  assert.equal(ArrayBuffer.isView(h.chain[h.chain.length - 1]), false);
  // Counted while they wait, and on the scan's waiting list in order.
  const w = InnerScan.waitOf(f.inner);
  assert.deepEqual(Array.from(w.list, r => r.name), ['v1', 's1', 's2']);
  assert.equal(f.inner.spent.files, 4);
  // Resumed: each copy is the bytes its member had when read.
  app._innerScanAlive = () => true;
  await app._innerScanRun(newScan(f));
  assert.deepEqual(Array.from(A.report.children, c => c.name + ':' + c.severity), ['v1:medium', 's1:low', 's2:high']);
  assert.equal(A.tier, 'high');
  assert.ok(once(app.reads));
  assert.equal(w.list.length, 0);
  assert.equal(InnerScan.HOLDS.has(A), false);
});

test('a limit spent halfway through a level: the rest of that level and the next get no row each', async () => {
  const app = harness();
  const root = [
    file('A', { files: [file('a1'), file('a2'), file('a3')] }),
    file('B', { files: [file('b1'), file('b2', { files: [file('deep')] })] }),
  ];
  const { f } = await scanOf(app, root, { files: 4 });
  assert.deepEqual(app.log, ['A', 'B', 'a1', 'a2']);
  const [A, B] = f.inner.items;
  assert.match(A.reason, /a file inside was not analysed/);
  assert.match(B.reason, /2 files inside were not analysed/);
  // No container is left waiting, and the containers inside have no
  // `limit` row: the opened file's own files would have.
  assert.equal(A.waiting, undefined);
  assert.equal(B.waiting, undefined);
  assert.deepEqual({ ...A.inner }, { critical: 0, high: 0, medium: 0, low: 2, skipped: 0 });
  assert.deepEqual({ ...B.inner }, { critical: 0, high: 0, medium: 0, low: 0, skipped: 0 });
  assert.equal(f.inner.limit, 'files');
  // Their nodes count what was not analysed.
  assert.deepEqual({ ...A.report.scan }, { state: 'done', why: null, total: 3, analysed: 2, skipped: 1, limit: 'files' });
  assert.deepEqual({ ...B.report.scan }, { state: 'done', why: null, total: 2, analysed: 0, skipped: 2, limit: 'files' });
  // Nothing more is analysed past the limit, and nothing is analysed twice.
  assert.ok(once(app.analysed));
});

test('the opened file\'s own files come first: copies read ahead of them make room, latest first', async () => {
  // A's three files are read in its turn, while the scan has room; the
  // files beside A come before them, so they take that room back: the
  // scan analyses what the level order reaches, by files and by bytes.
  for (const [limits, expect] of [
    [{ files: 5 }, ['A', 'b', 'c', 'a1', 'a2']],
    [{ files: 300, bytes: 0 }, null],
  ]) {
    uid = 0;
    const root = [file('A', { files: [file('a1'), file('a2'), file('a3')] }), file('b'), file('c')];
    if (limits.bytes === 0) {
      // Room for A, b, c and one of A's files, in bytes: each file is its
      // spec's JSON, about the same size.
      const sizes = root.map(s => enc(s).length);
      limits.bytes = sizes.reduce((x, y) => x + y, 0) + 1;
    }
    const app = harness();
    const { f } = await scanOf(app, root, limits);
    assert.deepEqual(app.log, expect || ['A', 'b', 'c', 'a1'], JSON.stringify(limits));
    const A = f.inner.items[0];
    // Read, then let go: each member read once all the same.
    assert.ok(once(app.reads));
    assert.equal(A.report.scan.analysed + A.report.scan.skipped, 3);
    assert.match(A.reason, /files? inside (was|were) not analysed \(the contents scan stops after/);
    assert.equal(f.inner.limit, limits.files === 5 ? 'files' : 'bytes');
    assert.equal(InnerScan.waitOf(f.inner).list.length, 0);
  }
});

test('a container with more rated rows than a verdict names: its node and verdict are exact, nothing said cut', async () => {
  // 1,200 medium link rows, some 300 KB, on a container whose file inside
  // is analysed at its level: the verdict counts all of them and the node
  // has its detail (the rows it lists, as any node).
  uid = 0;
  const app = harness();
  const { f } = await scanOf(app, [file('m.eml', { tier: 'medium', rows: 1200, files: [file('n.txt')] })]);
  const M = f.inner.items[0];
  assert.equal(M.tier, 'medium');
  assert.equal(M.report.cut.detail, undefined);
  assert.equal(M.report.verdict.driverCount, 1201);
  // As the verdict over its whole findings with its file.
  const whole = {
    risk: 'medium', externalRefs: [{ type: 'Pattern', url: 'm.eml is medium', severity: 'medium' }],
    interestingStrings: Array.from({ length: 1200 }, (_, i) => ({ type: 'URL', url: link(i), severity: 'medium', note: 'Link' })),
    inner: { items: [{ path: 'n.txt', status: 'done', tier: 'low', reason: '' }] },
  };
  const v = Verdict.compute(whole);
  assert.equal(JSON.stringify(Array.from(M.report.verdict.drivers, d => d.label)), JSON.stringify(v.drivers.map(d => d.label)));
  assert.equal(M.report.verdict.driverCount, v.driverCount);
});

test('a container is finished from what it kept: its node and verdict are the ones its whole findings give', () => {
  // A container's findings, with the rows reading its files wrote on them,
  // its files' rows, and the note of files a limit left unread. Captured
  // at once from all of it, and in two steps as the scan does: the same.
  const kid = (path, tier, why) => (why ? { path, name: path, size: 1, status: 'skipped', why }
    : { path, name: path, size: 1, status: 'done', tier, reason: tier === 'low' ? '' : path + ' is ' + tier, reasonIsInner: false, drivers: [], format: 'x' });
  const own = () => {
    const f = {
      risk: 'medium', metadata: { Title: 'k' },
      externalRefs: [{ type: 'Pattern', url: 'own row', severity: 'medium' }, { type: 'YARA Match', _yaraRuleName: 'R', severity: 'medium', description: 'rule' },
        { type: 'URL', url: 'http://x.example/', severity: 'info' }],
      interestingStrings: [{ type: 'Domain', url: 'x.example', severity: 'medium' }, { type: 'URL', url: 'http://x.example/', severity: 'info' }],
      riskReasons: [{ label: 'a reason', severity: 'medium', category: '', delta: 0 }],
    };
    ctx.analysisIncomplete(f, 'own part not read', 'why', 'info');
    // What reading its files wrote on it, in its turn.
    ctx.analysisIncomplete(f, 'a file in it does not unpack to its size', 'read', 'medium');
    f.externalRefs.push({ type: 'Pattern', url: 'a row a reader wrote', severity: 'high' });
    ctx.escalateRisk(f, 'high', 'raised by a reader');
    return f;
  };
  const state = () => ({ state: 'done', total: 4, limit: 'files', unreached: 1, items: [kid('a', 'critical'), kid('b', 'low'), kid('c', null, 'unreadable')] });
  const note = (f) => ctx.analysisIncomplete(f, 'a file inside was not analysed', 'the contents scan stops after 300 files', 'info');
  // At once: everything on the findings.
  const whole = own();
  note(whole);
  whole.inner = state();
  const ref = LoupeReport.capture({ findings: whole, name: 'k.zip', path: 'k.zip', format: { id: 'zip' }, size: 9 });
  // In two steps, as the scan does: the part and the node's own part, the
  // findings let go, then its files and the note.
  const cf = own();
  const o = LoupeReport.captureOwn({ findings: cf, name: 'k.zip', path: 'k.zip', format: { id: 'zip' }, size: 9 });
  const p = JSON.parse(JSON.stringify(Verdict.part(cf)));
  const x = { risk: 'low', incomplete: [], externalRefs: [], interestingStrings: [] };
  note(x);
  const st = state();
  const v = Verdict.finish(p, st.items, x.incomplete);
  const vf = { inner: st };
  const d = LoupeReport.captureFinish(o, { findings: vf, verdict: v, members: LoupeReport.memberList(vf, {}, true), listed: 4,
    extra: { externalRefs: x.externalRefs, interestingStrings: x.interestingStrings } });
  assert.equal(JSON.stringify(d), JSON.stringify(ref));
  assert.equal(JSON.stringify(v), JSON.stringify(Verdict.compute(whole)));
  assert.equal(d.severity, 'critical');
  assert.equal(d.status, 'incomplete');
  assert.equal(d.cut.detail, undefined);
});

test('a stopped scan resumes where it was, between two files or while a container\'s files are read: the same result', async () => {
  const tree = () => [
    file('A', { files: [file('a1'), file('B', { files: [file('b1', { tier: 'high' }), file('b2', { say: 'b2 said' })] })] }),
    file('C', { files: [file('c1', { pattern: 'c1 trailing' }), file('c2', { over: true })] }),
    file('d', { tier: 'medium' }),
  ];
  for (const limits of [null, { files: 6 }]) {
    uid = 0;
    const whole = harness();
    const ref = await scanOf(whole, tree(), limits);
    assert.ok(whole.gates > 8);
    // Stopped at every gate: between two files, at any level, and between
    // two reads of a container's turn.
    for (let stopAt = 1; stopAt < whole.gates; stopAt++) {
      uid = 0;
      const app = harness({ aliveFor: stopAt });
      const f = rootOf(tree());
      const saved = InnerScan.limits;
      if (limits) InnerScan.limits = () => Object.assign(saved(), limits);
      try {
        const scan1 = newScan(f);
        await app._innerScanRun(scan1);
        assert.equal(scan1.stopped, true, 'stopped at ' + stopAt);
        app._innerScanAlive = () => true;
        await app._innerScanRun(newScan(f));
      } finally { InnerScan.limits = saved; }
      const at = 'stopped at ' + stopAt + (limits ? ' with ' + JSON.stringify(limits) : '');
      assert.equal(f.inner.state, 'done');
      assert.equal(result(f), result(ref.f), at);
      // The budgets and the counts read as for one undisturbed run.
      assert.deepEqual([f.inner.spent.files, f.inner.spent.bytes, InnerScan.budgetsOf(f.inner).archive.entries, InnerScan.budgetsOf(f.inner).decode.used],
        [ref.f.inner.spent.files, ref.f.inner.spent.bytes, ref.scan.budget.entries, ref.scan.decodeBudget.used], at);
      // A row a reader writes once is there once, whatever was read again.
      const C = f.inner.items.find(it => it.path === 'C');
      assert.equal(Array.from(C.report.detections).filter(dd => dd.text === 'c1 trailing').length, 1, at);
      // Analysed again: at most the file whose turn the stop cut short.
      const twice = [...app.analysed].filter(([, n]) => n > 1);
      assert.ok(twice.length <= 1 && twice.every(([, n]) => n === 2), at + ': ' + JSON.stringify(twice));
      assert.equal(InnerScan.waitOf(f.inner).list.length, 0, at);
    }
  }
});

test('a scan stopped while a file is analysed resumes with that file: a row its reader wrote is there once', async () => {
  // Stopped in the middle of c1's analysis, after its reader wrote a row on
  // C in C's turn: c1 waits as a copy and is analysed on resume; C is not
  // read again.
  const tree = () => [file('C', { files: [file('c1', { pattern: 'c1 trailing' }), file('C2', { files: [file('c2')] })] }), file('d')];
  uid = 0;
  const ref = await scanOf(harness(), tree());
  uid = 0;
  let n = 0;
  let scan1 = null;
  const app = harness({ onAnalyse: (spec) => { if (spec.name === 'c1' && ++n === 1) scan1.stopped = true; } });
  const f = rootOf(tree());
  scan1 = newScan(f);
  await app._innerScanRun(scan1);
  assert.equal(scan1.stopped, true);
  await app._innerScanRun(newScan(f));
  assert.equal(f.inner.state, 'done');
  assert.equal(app.analysed.get('c1'), 2, 'c1 analysed again: its first analysis was cut short');
  assert.equal(app.analysed.get('C'), 1);
  assert.ok(once(app.reads));
  assert.equal(result(f), result(ref.f));
  const C = f.inner.items[0];
  assert.equal(Array.from(C.report.detections).filter(d => d.text === 'c1 trailing').length, 1);
});

test('the scan\'s time is each file\'s analysis and each read once: a slow container does not hold up the files beside it', async () => {
  // 22 containers that take 1.6 s of the test's clock to analyse, each
  // holding a container of a note; the last note is the payload. The
  // scan's 90 s are enough for all of them once (35 s); reading a
  // container's files in its turn costs their reads, once.
  let clock = 0;
  ctx.performance = { now: () => clock };
  try {
    const app = harness({ onAnalyse: (spec) => { clock += spec.slow ? 1600 : 1; } });
    const root = Array.from({ length: 22 }, (_, i) => file('m' + i + '.eml', {
      slow: true, files: [file('z' + i + '.zip', { keeps: 40 * 1024 * 1024, files: [file('n' + i + '.txt', i === 21 ? { tier: 'critical' } : {})] })],
    }));
    const { f } = await scanOf(app, root);
    assert.equal(f.inner.limit, '');
    assert.ok(once(app.analysed) && once(app.reads) && once(app.listed));
    assert.ok(clock < 22 * 1600 + 1000, 'took ' + clock + ' ms of the clock');
    assert.equal(f.inner.items[21].tier, 'critical');
  } finally { delete ctx.performance; }
});

test('reading a container\'s files in its turn is under the scan\'s clock: past it, the rest are counted, and nothing more is read', async () => {
  // Each of A's files takes 10 s of the test's clock to read, as on any
  // order: the scan's 90 s run out in A's turn.
  let clock = 0;
  ctx.performance = { now: () => clock };
  readCost.fn = (ms) => { clock += ms; };
  try {
    uid = 0;
    const app = harness({ onAnalyse: () => { clock += 1; } });
    const { f } = await scanOf(app, [file('A', { files: Array.from({ length: 20 }, (_, i) => file('a' + i, { slow: 10000 })) }), file('b', { tier: 'high' })]);
    assert.equal(f.inner.limit, 'time');
    assert.ok(app.reads.size <= 10, 'read ' + app.reads.size);
    const A = f.inner.items[0];
    assert.match(A.reason, /files inside were not analysed \(the contents scan stops after 90 s\)/);
    assert.equal(A.report.scan.analysed + A.report.scan.skipped, 20);
    // The copies read before the clock ran out are not analysed past it,
    // nor counted.
    assert.equal(A.report.scan.analysed, 0);
    assert.deepEqual([f.inner.spent.files, InnerScan.waitOf(f.inner).list.length], [1, 0]);
    assert.deepEqual(items(f.inner), ['A:low', 'b:limit']);
  } finally { delete ctx.performance; readCost.fn = null; }
});

test('a container listed thousands of times: one analysis each up to the limit, then a count', async () => {
  const inner = Array.from({ length: 1000 }, (_, i) => file('m' + i));
  const root = Array.from({ length: 3000 }, (_, i) => file('copy' + i + '.zip', { files: inner }));
  const app = harness();
  const t = Date.now();
  const { f } = await scanOf(app, root, { files: 300 });
  // 300 containers analysed, the rest of the opened file's list a row
  // each, as before; no container inside gets a row per unread file.
  assert.equal(app.log.length, 300);
  assert.equal(f.inner.items.length, 3000);
  let nested = 0;
  for (const it of f.inner.items.slice(0, 300)) {
    nested += it.inner.low + it.inner.skipped;
    assert.match(it.reason, /1,000 files inside were not analysed/);
    assert.equal(it.report.scan.skipped, 1000);
  }
  assert.equal(nested, 0);
  // What the first container read in its turn was let go for the files
  // beside it, which come first.
  assert.equal(InnerScan.waitOf(f.inner).list.length, 0);
  assert.equal(f.inner.spent.files, 300);
  assert.ok(Date.now() - t < 20000, 'took ' + (Date.now() - t) + ' ms');
});

test('the same bytes at several levels: siblings are analysed, a copy of a container above is not', async () => {
  const app = harness();
  named.set('leaf', file('same.txt'));
  named.set('A', file('A', { files: [{ name: 'in-A.txt', as: 'leaf' }, { name: 'A-again', as: 'A' }, { name: 'B', files: [{ name: 'A-deeper', as: 'A' }] }] }));
  const { f } = await scanOf(app, [{ name: 'one.txt', as: 'leaf' }, { name: 'A', as: 'A' }, { name: 'two.txt', as: 'leaf' }]);
  assert.deepEqual(items(f.inner), ['one.txt:low', 'A:low', 'two.txt:low']);
  // Inside A, the leaf's bytes again are analysed; A's own bytes are not
  // followed (the self-copy rule), at any level: inside B, by A's size and
  // hash, its bytes let go by then.
  assert.deepEqual(app.log, ['same.txt', 'A', 'same.txt', 'same.txt', 'B']);
  assert.equal(f.inner.items[1].inner.skipped, 1);
  const B = f.inner.items[1].report.children.find(c => c.name === 'B');
  assert.deepEqual(Array.from(B.children, c => c.name + ':' + c.why), ['A-deeper:depth']);
});

test('a node with thousands of members keeps drafts only for those it can list', () => {
  // A container of 5,000 files not analysed and 10 analysed: the node
  // lists the analysed ones first; the rest are counted, not kept.
  const its = [];
  for (let i = 0; i < 5000; i++) its.push({ path: 'skip' + i, name: 'skip' + i, status: 'skipped', why: 'size' });
  for (let i = 0; i < 10; i++) its.push({ path: 'ok' + i, name: 'ok' + i, status: 'done', tier: 'low', drivers: [] });
  const f = { risk: 'low', externalRefs: [], inner: { state: 'done', total: its.length, items: its, limit: '' } };
  const d = LoupeReport.capture({ findings: f, name: 'c.zip', format: { id: 'zip' } });
  assert.equal(d.children.length, ctx.PARSER_LIMITS.REPORT_MAX_ROWS);
  assert.equal(d.trimmed, its.length - ctx.PARSER_LIMITS.REPORT_MAX_ROWS);
  const r = LoupeReport.build({ findings: f, name: 'c.zip', format: { id: 'zip' } });
  assert.equal(r.root.children.length, ctx.PARSER_LIMITS.REPORT_MAX_ROWS);
  // The analysed ones are all listed, in the list's order, after the
  // first of the others.
  assert.deepEqual(Array.from(r.root.children.slice(-10), c => c.name), its.slice(5000).map(it => it.name));
  assert.equal(r.root.children[0].name, 'skip0');
  assert.equal(r.root.truncated.children, its.length - ctx.PARSER_LIMITS.REPORT_MAX_ROWS);
});

// ── Stopped scans in the page ───────────────────────────────────────────
//
// The page's App around the scan: what is shown (`findings`), the nav
// stack, the hidden workspace views; the scan's own start, stop and
// resume (`_innerScanKick`), and its room for stopped scans' copies.

function pageApp(opts) {
  const app = harness(opts);
  app._innerScanAlive = App.prototype._innerScanAlive;
  app._navStack = [];
  app.workspace = { entries: [] };
  app.findings = null;
  app._innerStopped = [];
  app.again = 0;
  const again = app._innerScanAgain;
  app._innerScanAgain = function (f) { if (f && f.inner && f.inner._restart) app.again++; return again.call(this, f); };
  return app;
}
const show = (app, f) => { app.findings = f; app._innerScanKick(); };
// Drill into `child`: what is shown goes on the nav stack.
const drill = (app, child) => { app._navStack.push({ findings: app.findings }); show(app, child); };
const back = (app) => { show(app, app._navStack.pop().findings); };
// Open `other` in a workspace view of its own: the shown one is hidden.
const beside = (app, other) => {
  app.workspace.entries.push({ view: { frame: { findings: app.findings }, navStack: app._navStack } });
  app._navStack = [];
  show(app, other);
};
const switchTo = (app, f) => {
  const i = app.workspace.entries.findIndex(e => e.view.frame.findings === f);
  const [e] = app.workspace.entries.splice(i, 1);
  app.workspace.entries.push({ view: { frame: { findings: app.findings }, navStack: app._navStack } });
  app._navStack = e.view.navStack;
  show(app, f);
};
// Until no scan runs and none is about to start.
async function settle(app) {
  for (let i = 0; i < 100000; i++) {
    const s = app._innerScan;
    if (s) { await s.promise; continue; }
    await new Promise(r => setTimeout(r, 5));
    if (!app._innerScan) return;
  }
}
// The copies the tab's stopped scans keep.
const keptBytes = (app) => app._innerStoppedList().reduce((n, e) => n + InnerScan.waitOf(e.inner).bytes, 0);
const withLimits = async (limits, fn) => {
  const saved = InnerScan.limits;
  if (limits) InnerScan.limits = () => Object.assign(saved(), limits);
  try { return await fn(); } finally { InnerScan.limits = saved; }
};

test('a file left at any point and come back to ends as an undisturbed scan: copies kept, or let go and scanned again', async () => {
  const tree = () => [
    file('A', { files: [file('a1'), file('B', { files: [file('b1', { tier: 'high' }), file('b2', { say: 'b2 said' })] })] }),
    file('C', { files: [file('c1', { pattern: 'c1 trailing' }), file('c2', { over: true })] }),
    file('d', { tier: 'medium' }),
  ];
  // A container to drill into, with files of its own: its scan stops the
  // one of the file left.
  const other = () => rootOf([file('x', { files: [file('x1'), file('x2')] }), file('y')]);
  for (const limits of [null, { files: 6 }]) {
    uid = 0;
    const ref = await withLimits(limits, () => scanOf(harness(), tree()));
    uid = 0;
    const probe = pageApp();
    let gates = 0;
    let analyses = 0;
    const gate0 = probe._innerScanGate;
    probe._innerScanGate = function (scan) { if (scan.findings.inner && scan.findings === probe.findings) gates++; return gate0.call(this, scan); };
    const fp = rootOf(tree());
    await withLimits(limits, async () => { show(probe, fp); await settle(probe); });
    analyses = [...probe.analysed.values()].reduce((a, b) => a + b, 0);
    assert.equal(result(fp), result(ref.f));
    assert.ok(gates > 8 && analyses >= 6, gates + ' gates, ' + analyses + ' analyses');
    let restarted = 0;
    for (const room of [Infinity, 0]) {
      // Back at once (the stopped run is still finishing its file), on a
      // later turn, once the other file's scan is over, or a workspace view
      // hidden and shown again.
      for (const how of ['back-at-once', 'back', 'back-later', 'workspace']) {
        // Stopped at each gate (between two files, at any level, between
        // two reads of a container's turn), and in the middle of each
        // file's analysis.
        for (const [kind, n] of [['gate', gates], ['analysis', analyses]]) {
          for (let k = 1; k <= n; k++) {
            uid = 0;
            const at = `${kind} ${k}, ${how}, room ${room}` + (limits ? ', ' + JSON.stringify(limits) : '');
            let f = null;
            let left = false;
            // Left in the middle of a file's analysis, which then takes a
            // while to return: a scan resumed meanwhile must not count what
            // the stopped one sets back.
            const app = pageApp({
              onAnalyse: () => {
                if (!(kind === 'analysis' && app.findings === f && ++seen === k)) return undefined;
                leave();
                return new Promise(r => setTimeout(r, 40));
              },
            });
            let seen = 0;
            const leave = () => {
              if (left) return;
              left = true;
              const wait = InnerScan.waitOf(f.inner);
              const had = wait.bytes;
              const before = f.inner;
              if (how === 'workspace') beside(app, other());
              else drill(app, other());
              // What the stopped scan keeps is within the room; what it
              // let go is gone.
              assert.ok(keptBytes(app) <= room, at);
              if (had > room) {
                assert.equal(before._restart, true, at);
                assert.equal(InnerScan.waitOf(before).list.length, 0, at);
              }
              if (how === 'back-at-once') back(app);
              if (how === 'back') setTimeout(() => back(app), 0);
            };
            const g0 = app._innerScanGate;
            app._innerScanGate = function (scan) {
              if (kind === 'gate' && scan.findings === f && app.findings === f && ++seen === k) leave();
              return g0.call(this, scan);
            };
            f = rootOf(tree());
            await withLimits({ ...(limits || {}), stoppedWait: room }, async () => {
              show(app, f);
              await settle(app);
              if (how === 'back-later') { back(app); await settle(app); }
              if (how === 'workspace') { switchTo(app, f); await settle(app); }
            });
            assert.ok(left, at);
            assert.equal(f.inner.state, 'done', at);
            assert.equal(result(f), result(ref.f), at);
            assert.deepEqual([f.inner.spent.files, f.inner.spent.bytes, InnerScan.budgetsOf(f.inner).archive.entries, InnerScan.budgetsOf(f.inner).decode.used],
              [ref.f.inner.spent.files, ref.f.inner.spent.bytes, ref.scan.budget.entries, ref.scan.decodeBudget.used], at);
            assert.equal(InnerScan.waitOf(f.inner).list.length, 0, at);
            // A row a reader writes once is there once.
            const C = f.inner.items.find(it => it.path === 'C');
            assert.equal(Array.from(C.report.detections).filter(dd => dd.text === 'c1 trailing').length, 1, at);
            if (room === Infinity) assert.equal(app.again, 0, at + ': kept its copies, did not start again');
            restarted += app.again;
          }
        }
      }
    }
    assert.ok(restarted > 10, 'scans started again: ' + restarted);
  }
});

test('stopped scans together keep at most the room: the one stopped longest ago gives way first', async () => {
  // Three files, each with a container whose files wait: each left (a
  // hidden workspace view) once the container's turn is over.
  const tree = (t) => [file('Z' + t, { files: [file(t + '1'), file(t + '2'), file(t + '3')] }), file('n' + t), file('o' + t, { tier: 'high' })];
  uid = 0;
  const refs = [];
  for (const t of ['p', 'q', 'r']) refs.push(await scanOf(harness(), tree(t)));
  const one = InnerScan.waitOf(rootOf(tree('p')).inner).bytes;   // 0: nothing read yet
  assert.equal(one, 0);
  uid = 0;
  const app = pageApp();
  const fs = ['p', 'q', 'r'].map(t => rootOf(tree(t)));
  // Leave each once its own first file (the container) is done.
  const left = new Set();
  const g0 = app._innerScanGate;
  let room = 0;
  app._innerScanGate = function (scan) {
    const f = scan.findings;
    const i = fs.indexOf(f);
    if (i >= 0 && app.findings === f && !left.has(f) && f.inner.items.length === 1) {
      left.add(f);
      const bytes = InnerScan.waitOf(f.inner).bytes;
      assert.ok(bytes > 0);
      if (!room) room = Math.floor(bytes * 2.5);
      if (i < 2) beside(app, fs[i + 1]);
      else beside(app, rootOf([file('s')]));
      assert.ok(keptBytes(app) <= room);
    }
    return g0.call(this, scan);
  };
  await withLimits({ get stoppedWait() { return room || Infinity; } }, async () => {
    show(app, fs[0]);
    await settle(app);
    // p was stopped first: r's stop needed its room.
    assert.equal(fs[0].inner._restart, true);
    assert.ok(!fs[1].inner._restart && !fs[2].inner._restart);
    assert.deepEqual(app._innerStoppedList().map(e => e.findings), [fs[1], fs[2]]);
    for (const f of fs) { switchTo(app, f); await settle(app); }
  });
  assert.equal(app.again, 1);
  for (let i = 0; i < 3; i++) {
    assert.equal(fs[i].inner.state, 'done');
    assert.equal(result(fs[i]), result(refs[i].f));
  }
  assert.equal(app._innerStoppedList().length, 0);
});

test('a stopped scan whose file is closed keeps nothing', async () => {
  uid = 0;
  const app = pageApp();
  const f = rootOf([file('Z', { files: [file('z1'), file('z2')] }), file('n')]);
  const g0 = app._innerScanGate;
  let done = false;
  app._innerScanGate = function (scan) {
    if (!done && scan.findings === f && f.inner.items.length === 1) {
      done = true;
      // Drilled into, then Back from it: the file left is no longer open.
      beside(app, rootOf([file('Y', { files: [file('y1')] }), file('m')]));
      app.workspace.entries = [];
    }
    return g0.call(this, scan);
  };
  show(app, f);
  await settle(app);
  assert.ok(done);
  // The next view shown: what the closed one kept is let go.
  show(app, rootOf([file('q')]));
  await settle(app);
  assert.equal(f.inner.state, 'running');
  assert.equal(f.inner._restart, true);
  assert.equal(app._innerStoppedList().length, 0);
});

test('a stop sets the clock of the members that declare more than the per-file cap back: what was read is not charged twice', async () => {
  // A's members declaring more than the cap are read last, each taking
  // 50 ms of real time, the payload last of them; the clock for all of
  // them is 280 ms. Undisturbed, the payload is read in time. Stopped in
  // A's turn and resumed, A's turn is read again: charged twice, the
  // payload would be "too large".
  readCost.fn = (ms) => { const t = Date.now(); while (Date.now() - t < ms) { /* a slow inflate */ } };
  const tree = () => [
    file('A', { files: [file('note'), ...Array.from({ length: 4 }, (_, i) => file('o' + i + '.js', { over: true, slow: 50 })), file('payload.vbs', { over: true, tier: 'critical' })] }),
    file('X'),
  ];
  const limits = { overCapMs: 280 };
  try {
    uid = 0;
    const whole = harness();
    const ref = await scanOf(whole, tree(), limits);
    assert.equal(ref.f.inner.items[0].tier, 'critical');
    let inTurn = 0;
    for (let stopAt = 1; stopAt < whole.gates; stopAt++) {
      uid = 0;
      const app = harness({ aliveFor: stopAt });
      const f = rootOf(tree());
      await withLimits(limits, async () => {
        const scan1 = newScan(f);
        await app._innerScanRun(scan1);
        assert.equal(scan1.stopped, true);
        if (f.inner.spent.overCapMs === 0 && (app.reads.get('o0.js') || 0) > 0) inTurn++;
        app._innerScanAlive = () => true;
        await app._innerScanRun(newScan(f));
      });
      const at = 'stopped at ' + stopAt;
      assert.equal(f.inner.items[0].tier, 'critical', at);
      assert.equal(result(f), result(ref.f), at);
    }
    // Stopped in A's turn after members were read under the clock: set back.
    assert.ok(inTurn >= 2, 'stops in the turn: ' + inTurn);
  } finally { readCost.fn = null; }
});

test('a scan stopped at a limit in a container inside: the opened file is not fully read, as at its own level', async () => {
  const root = [
    file('A.zip', { files: [file('a1.txt'), file('a2.txt'), file('a3.txt')] }),
    file('s.txt'),
  ];
  // The limit falls in A.zip's turn: every file of the opened file's own
  // is analysed, and nothing above low.
  const { f } = await scanOf(harness(), root, { files: 3 });
  assert.deepEqual(items(f.inner), ['A.zip:low', 's.txt:low']);
  assert.equal(f.inner.limit, 'files');
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'low');
  assert.deepEqual(Array.from(v.incomplete, d => d.label),
    ['Analysis incomplete: files further inside were not analysed (the contents scan stops after 300 files)']);
  assert.equal(LoupeReport.build({ findings: f, name: 'root', format: { id: 'zip' } }).root.analysis.status, 'incomplete');
  // At the opened file's own level its files past the limit say so, as
  // they did: no second entry.
  const own = await scanOf(harness(), [file('s.txt'), file('t.txt'), file('u.txt')], { files: 2 });
  assert.equal(own.f.inner.limit, 'files');
  assert.deepEqual(Array.from(Verdict.compute(own.f).incomplete, d => d.label), ['Analysis incomplete: a file inside was not analysed: u.txt']);
  // No limit: nothing.
  const all = await scanOf(harness(), root);
  assert.equal(all.f.inner.limit, '');
  assert.deepEqual(Array.from(Verdict.compute(all.f).incomplete), []);
});
