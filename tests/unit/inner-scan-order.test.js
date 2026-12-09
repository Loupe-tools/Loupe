'use strict';
// inner-scan-order.test.js — the order in which the contents scan analyses
// the files inside a file (src/app/app-inner-scan.js, "Order: level by
// level"), and how a container waits for its files: its own files first,
// then the files of the containers among them, level by level, under what
// is left of the scan's limits; code first where the lister marks it, the
// list's own order kept in the items; the ZIP members that declare more than
// the per-file cap last of their level; each file analysed once; a waiting
// container's listing kept within its budget or made again by its lister
// alone, budgets charged once; what reading its files writes on it reaching
// its verdict and its report node; a stopped scan resumed from what it held.
//
// Files here are JSON specs the test's lister reads back: a name, a tier,
// and the files it holds. The analysis and the lister are the test's; the
// scan, the verdict and the report are Loupe's. Readers that keep state
// (the cabinet, ZIP rows) are run for real in inner-scan-readers.test.js.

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
const { App, InnerScan, InnerFiles, ArchiveBudget, CodecBudget, LoupeReport } = ctx;
// The report node's hash, from WebCrypto: not this test's subject.
ctx._hashHex = () => '';
// The scan waits out a file that is loading (`#loading`): none here. A
// chip is a few fields.
ctx.document = {
  getElementById: () => null,
  createElement: () => ({ className: '', textContent: '', title: '', children: [], appendChild(c) { this.children.push(c); } }),
  createTextNode: (t) => ({ t }),
};

const enc = (spec) => new TextEncoder().encode(JSON.stringify(spec));
let uid = 0;
// A file: { name, tier?, files?: [spec…], over?: true (declares more than
// the per-file cap), rank?: n, say?: text (reading it writes that, at
// medium, on its container), held?: n (its container keeps n bytes of it
// decoded) }.
const file = (name, extra) => Object.assign({ name, id: ++uid }, extra || {});
// `as`: the file's bytes are those of another spec (the same bytes twice).
const named = new Map();
const entryOf = (spec, log, container, said) => {
  const e = InnerFiles.entry(spec.name, 0, (clock) => {
    if (log) log.push('read ' + spec.name + (clock ? ' (clock)' : ''));
    if (spec.say && container) ctx.analysisIncomplete(container, spec.say, 'read', 'medium');
    // A row its reader writes once (a cabinet's reader keeps that it said
    // it): a new listing has a new reader.
    if (spec.pattern && container && said && !said.has(spec.pattern)) {
      said.add(spec.pattern);
      container.externalRefs.push({ type: 'Pattern', url: spec.pattern, severity: 'medium' });
    }
    if (spec.raise && container) ctx.escalateRisk(container, spec.raise, 'raised by reading ' + spec.name);
    return enc(spec.as ? named.get(spec.as) : spec);
  });
  if (spec.over) e.overCap = true;
  if (Number.isFinite(spec.rank)) e.rank = spec.rank;
  if (spec.held) e.held = spec.held;
  return e;
};

// An App whose lister reads a member's spec: `analysed` counts each file's
// analyses by name, `listed` the listings (an analysis lists, and so does
// listing a container again); `log` the first analysis of each, in order.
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
  a.analysed = new Map();
  a.listed = new Map();
  const seen = new WeakSet();
  // The registry and the dispatch handler: what lists a container.
  a._innerRoute = async (scan, f, buffer) => {
    const spec = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer)));
    a.listed.set(spec.name, (a.listed.get(spec.name) || 0) + 1);
    // What a listing charges: ten archive rows and 1,000 decoded bytes.
    if (scan.budget) scan.budget.consume(10, 0);
    if (scan.decodeBudget) scan.decodeBudget.charge(1000);
    const findings = { risk: spec.tier || 'low', externalRefs: [], interestingStrings: [], metadata: {} };
    if (spec.tier) findings.externalRefs.push({ type: 'Pattern', url: spec.name + ' is ' + spec.tier, severity: spec.tier });
    const said = new Set();
    if (spec.files) findings._innerFiles = spec.files.map(s => entryOf(s, o.reads, findings, said));
    if (o.onList) o.onList(spec, scan);
    return { ctx: { findings }, result: { dispatchId: 'x' } };
  };
  // The whole analysis: the listing, then what only an analysis does.
  a._innerAnalyze = async (scan, f, buffer) => {
    const { ctx: c } = await a._innerRoute(scan, f, buffer);
    const spec = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer)));
    if (!seen.has(buffer)) { seen.add(buffer); a.log.push(spec.name); }
    a.analysed.set(spec.name, (a.analysed.get(spec.name) || 0) + 1);
    if (o.onAnalyse) o.onAnalyse(spec, scan);
    return { findings: c.findings, format: 'x', dispatchId: 'x' };
  };
  return a;
}

const now = () => ((typeof ctx.performance !== 'undefined') ? ctx.performance.now() : Date.now());
function newScan(f) {
  return { findings: f, stopped: false, t0: now(), chain: [], budget: new ArchiveBudget(), decodeBudget: new CodecBudget() };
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
async function withListBytes(n, fn) {
  const saved = InnerScan.LIST_BYTES;
  InnerScan.LIST_BYTES = n;
  try { return await fn(); } finally { InnerScan.LIST_BYTES = saved; }
}

// Arrays and objects made in the modules' realm, compared as this one's.
const items = (state) => Array.from(state.items, it => it.path + ':' + (it.status === 'done' ? it.tier : it.why));
const once = (app) => [...app.analysed.values()].every(n => n === 1);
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
  assert.ok(once(app));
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

test('members that declare more than the per-file cap come last of their level, under one clock, and keep their place', async () => {
  const reads = [];
  const app = harness({ reads });
  const root = [
    file('A', { files: [file('big', { over: true }), file('a1'), file('a2')] }),
    file('B', { files: [file('b1')] }),
  ];
  const { f } = await scanOf(app, root);
  assert.deepEqual(app.log, ['A', 'B', 'a1', 'a2', 'b1', 'big']);
  assert.deepEqual(reads, ['read a1', 'read a2', 'read b1', 'read big (clock)']);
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

test('each file is analysed once; a listing let go is made again by its lister alone, budgets charged once', async () => {
  const root = () => [
    file('A', { files: [file('a1', { tier: 'medium' })] }),
    file('B', { files: [file('b1', { tier: 'high' }), file('B2', { files: [file('b2')] })] }),
    file('C', { files: [file('c1')] }),
  ];
  const runs = {};
  for (const [k, bytes] of [['kept', 64 * 1024 * 1024], ['none', 1]]) {
    uid = 0;
    const app = harness();
    runs[k] = await withListBytes(bytes, async () => Object.assign({ app }, await scanOf(app, root())));
  }
  const { kept, none } = runs;
  // Every file analysed once, however its container waited.
  for (const r of [kept, none]) assert.deepEqual(Object.fromEntries(r.app.analysed), { A: 1, B: 1, C: 1, a1: 1, b1: 1, B2: 1, c1: 1, b2: 1 });
  // Kept: listed once each. Let go: each container listed again by its
  // lister when its files' turn came.
  assert.deepEqual(Object.fromEntries(kept.app.listed), Object.fromEntries(kept.app.analysed));
  assert.deepEqual(Object.fromEntries(none.app.listed), { A: 2, B: 2, C: 2, a1: 1, b1: 1, B2: 2, c1: 1, b2: 1 });
  // The same rows and the same report either way.
  assert.equal(result(none.f), result(kept.f));
  // A second listing is not charged: the budgets read as for one each.
  for (const r of [kept, none]) {
    assert.equal(r.scan.budget.entries, 80);
    assert.equal(r.scan.decodeBudget.used, 8000);
  }
  // Holds and listings are let go once their containers are done.
  for (const r of [kept, none]) {
    for (const it of r.f.inner.items) assert.equal(InnerScan.HOLDS.has(it), false);
    assert.equal(r.f.inner._lists.used, 0);
    assert.equal(r.f.inner._lists.held.length, 0);
  }
});

test('a listing is listed again under the budgets its first listing read under', async () => {
  // The lister lists what the archive budget lets it: a second listing
  // that found the budget spent by the files read since would list less.
  const app = harness();
  const route = app._innerRoute;
  const at = new Map();
  app._innerRoute = async (scan, f, buffer) => {
    const spec = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer)));
    const r = await route(scan, f, buffer);
    if (spec.name === 'A') {
      const seen = scan.budget.entries;
      if (!at.has('A')) at.set('A', seen);
      else assert.equal(seen, at.get('A'), 'listed again under the budget it was first listed under');
    }
    return r;
  };
  await withListBytes(1, () => scanOf(app, [file('A', { files: [file('a1'), file('a2')] }), file('b'), file('c')]));
  assert.equal(app.listed.get('A'), 2);
});

test('waiting listings are kept within their budget, the largest let go first', async () => {
  // Ten small containers and one that keeps 40 KiB of its file decoded,
  // within a budget of 32 KiB: the large one goes, the small ones stay.
  const small = Array.from({ length: 10 }, (_, i) => file('S' + i, { files: [file('s' + i)] }));
  const big = file('BIG', { files: [file('x', { held: 40 * 1024 })] });
  let most = 0;
  const app = harness({
    onList: (spec, scan) => { const l = scan.findings.inner._lists; if (l) most = Math.max(most, l.used); },
  });
  const { f } = await withListBytes(32 * 1024, () => scanOf(app, [big].concat(small)));
  assert.ok(once(app));
  assert.equal(app.listed.get('BIG'), 2);
  for (let i = 0; i < 10; i++) assert.equal(app.listed.get('S' + i), 1, 'S' + i + ' kept its listing');
  assert.ok(most <= 32 * 1024, 'listings held: ' + most);
  assert.equal(f.inner.items.length, 11);
  // A listing of LIST_BYTES / INNER_MAX_FILES or less is never let go,
  // however many more containers wait beside it.
  assert.ok(InnerScan.LIST_BYTES / ctx.PARSER_LIMITS.INNER_MAX_FILES >= 200 * InnerScan.LIST_ENTRY_BYTES);
});

test('what reading a member writes on its container reaches its row and its node, kept or listed again', async () => {
  // B's member n.txt says, when read, that it does not unpack to its
  // declared size (as a ZIP's reader does): medium, on B.
  const root = () => [
    file('A', { files: [file('A2', { files: [file('x')] })] }),
    file('B', { files: [file('B2', { files: [file('y')] }), file('n.txt', { say: 'a file in B does not unpack to its size' })] }),
  ];
  for (const bytes of [64 * 1024 * 1024, 1]) {
    uid = 0;
    const app = harness();
    const { f } = await withListBytes(bytes, () => scanOf(app, root()));
    const B = f.inner.items[1];
    assert.equal(B.tier, 'medium', 'listing budget ' + bytes);
    assert.match(B.reason, /does not unpack to its size/);
    assert.equal(B.report.status, 'incomplete');
    assert.ok(Array.from(B.report.detections, d => d.text).some(t => /does not unpack to its size/.test(t)));
    assert.equal(f.inner.items[0].tier, 'low');
    assert.ok(once(app));
  }
  // A reader that raises its container's tier: the verdict and the
  // node's reasons have it.
  uid = 0;
  const app = harness();
  const { f } = await scanOf(app, [file('C', { files: [file('C2', { files: [file('z')] }), file('t', { raise: 'medium' })] })]);
  const C = f.inner.items[0];
  assert.equal(C.tier, 'medium');
  assert.equal(C.report.verdict.rendererTier, 'medium');
  assert.ok(C.report.facts.some(g => g.key === 'riskReasons'));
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
  assert.ok(once(app));
});

test('what a container keeps for its verdict is bounded, copied, and rates it as its findings do', () => {
  const V = ctx.Verdict;
  const big = 'x'.repeat(64 * 1024);
  const rows = Array.from({ length: 1000 }, (_, i) => ({ type: 'Pattern', url: 'row ' + i, severity: 'high', _encodedFinding: { decodedBytes: new Uint8Array(10) } }));
  rows.splice(700, 0, { type: 'YARA Match', _yaraRuleName: 'Rule_X', severity: 'critical', description: 'x' });
  const cf = {
    risk: 'high', externalRefs: rows, interestingStrings: [{ type: 'URL', url: 'http://a.example/' + big, severity: 'high' }], metadata: {},
    encodedContent: [{ severity: 'medium', chain: ['Base64'], decodedBytes: new Uint8Array(1 << 20) }],
    incomplete: [{ what: 'part of it', why: 'cut', severity: 'info' }],
  };
  const keep = InnerScan.verdictKeep(cf);
  assert.ok(keep.ext.every(r => !('_encodedFinding' in r)));
  assert.equal(keep.enc[0].decodedBytes, undefined);
  const extra = { risk: cf.risk, incomplete: cf.incomplete.slice(), externalRefs: [], interestingStrings: [], riskReasons: [] };
  const full = V.compute(cf), kept = V.compute(InnerScan.verdictFindings(keep, extra, null));
  // Within the budget: the same verdict, drivers and count.
  assert.equal(keep.cut, 0);
  assert.equal(JSON.stringify(kept), JSON.stringify(full));
  // Past it: the most severe kept, the same tier and leading drivers.
  const saved = InnerScan.VERDICT_BYTES;
  InnerScan.VERDICT_BYTES = 4096;
  try {
    const small = InnerScan.verdictKeep(cf);
    assert.ok(small.cut > 0);
    const v = V.compute(InnerScan.verdictFindings(small, extra, null));
    assert.equal(v.tier, full.tier);
    assert.deepEqual(Array.from(v.drivers.slice(0, 1), d => d.label), Array.from(full.drivers.slice(0, 1), d => d.label));
  } finally { InnerScan.VERDICT_BYTES = saved; }
});

test('a container is finished from what it kept: its node and verdict are the ones its whole findings give', () => {
  // A container's findings, its files' rows, and rows a reader wrote on it
  // after its analysis. Captured at once from all of it (as when nothing
  // waits), and in two steps from what the scan keeps: the same node.
  const kid = (path, tier, why) => (why ? { path, name: path, size: 1, status: 'skipped', why }
    : { path, name: path, size: 1, status: 'done', tier, reason: tier === 'low' ? '' : path + ' is ' + tier, reasonIsInner: false, drivers: [], format: 'x' });
  const own = () => ({
    risk: 'medium', metadata: { Title: 'k' },
    externalRefs: [{ type: 'Pattern', url: 'own row', severity: 'medium' }, { type: 'YARA Match', _yaraRuleName: 'R', severity: 'medium', description: 'rule' },
      { type: 'URL', url: 'http://x.example/', severity: 'info' }],
    interestingStrings: [{ type: 'Domain', url: 'x.example', severity: 'medium' }, { type: 'URL', url: 'http://x.example/', severity: 'info' }],
    riskReasons: [{ label: 'a reason', severity: 'medium', category: '', delta: 0 }],
  });
  const later = (f) => {
    ctx.analysisIncomplete(f, 'a file in it does not unpack to its size', 'read', 'medium');
    f.externalRefs.push({ type: 'Pattern', url: 'a row a reader wrote', severity: 'high' });
    ctx.escalateRisk(f, 'high', 'raised by a reader');
  };
  const state = () => ({ state: 'done', total: 3, limit: '', items: [kid('a', 'critical'), kid('b', 'low'), kid('c', null, 'unreadable')] });
  // At once: everything on the findings.
  const whole = own();
  ctx.analysisIncomplete(whole, 'own part not read', 'why', 'info');
  later(whole);
  whole.inner = state();
  const ref = LoupeReport.capture({ findings: whole, name: 'k.zip', path: 'k.zip', format: { id: 'zip' }, size: 9 });
  // In two steps, as the scan does.
  const cf = own();
  ctx.analysisIncomplete(cf, 'own part not read', 'why', 'info');
  const o = LoupeReport.captureOwn({ findings: cf, name: 'k.zip', path: 'k.zip', format: { id: 'zip' }, size: 9 });
  const keep = InnerScan.verdictKeep(cf);
  const extra = { risk: cf.risk, incomplete: cf.incomplete.slice(), externalRefs: [], interestingStrings: [], riskReasons: [] };
  const h = { extra, sink: InnerScan.sink(cf, extra) };
  later(cf);
  InnerScan.drain(h);
  const vf = InnerScan.verdictFindings(keep, extra, state());
  const d = LoupeReport.captureFinish(o, { findings: vf, members: LoupeReport.memberList(vf, {}, true), listed: 3,
    extra: { externalRefs: extra.externalRefs, interestingStrings: extra.interestingStrings, riskReasons: extra.riskReasons } });
  assert.equal(JSON.stringify(d), JSON.stringify(ref));
  assert.equal(JSON.stringify(ctx.Verdict.compute(vf)), JSON.stringify(ctx.Verdict.compute(whole)));
  assert.equal(d.severity, 'critical');
  assert.equal(d.status, 'incomplete');
  // The emptied findings keep only what a reader writes on.
  assert.deepEqual(Object.keys(cf).sort(), ['externalRefs', 'incomplete', 'interestingStrings', 'risk', 'riskReasons']);
});

test('a stopped scan resumes where it was: no file analysed twice, the same result', async () => {
  const tree = () => [
    file('A', { files: [file('a1'), file('B', { files: [file('b1', { tier: 'high' }), file('b2', { say: 'b2 said' })] })] }),
    file('C', { files: [file('c1', { pattern: 'c1 trailing' }), file('c2', { over: true })] }),
    file('d', { tier: 'medium' }),
  ];
  for (const bytes of [64 * 1024 * 1024, 1]) {
    uid = 0;
    const whole = harness();
    const ref = await withListBytes(bytes, () => scanOf(whole, tree()));
    assert.ok(whole.gates > 8);
    // Stopped between any two files, at any level.
    for (let stopAt = 1; stopAt < whole.gates; stopAt++) {
      uid = 0;
      const app = harness({ aliveFor: stopAt });
      const f = rootOf(tree());
      await withListBytes(bytes, async () => {
        const scan1 = newScan(f);
        await app._innerScanRun(scan1);
        assert.equal(scan1.stopped, true, 'stopped at ' + stopAt);
        app._innerScanAlive = () => true;
        const scan2 = newScan(f);
        await app._innerScanRun(scan2);
        // The resumed scan's budgets are charged for what it did, and a
        // listing made again charges neither.
        assert.ok(scan1.budget.entries + scan2.budget.entries <= ref.scan.budget.entries, 'budgets at ' + stopAt);
      });
      assert.equal(f.inner.state, 'done');
      assert.equal(result(f), result(ref.f), 'stopped at ' + stopAt + ', listing budget ' + bytes);
      // A row a reader writes once is there once, whatever was read again.
      const C = f.inner.items.find(it => it.path === 'C');
      assert.equal(Array.from(C.report.detections).filter(d => d.text === 'c1 trailing').length, 1, 'stopped at ' + stopAt);
      assert.ok(once(app), 'analysed once, stopped at ' + stopAt + ': ' + JSON.stringify(Object.fromEntries(app.analysed)));
    }
  }
});

test('a scan stopped while a file is analysed resumes with that file: a row its reader wrote is there once', async () => {
  // Stopped in the middle of c1's analysis, after its reader wrote a row on
  // C (as a page that moves to another file stops it): c1 is read again on
  // resume, by a new listing of C whose reader writes the row again.
  const tree = () => [file('C', { files: [file('c1', { pattern: 'c1 trailing' }), file('C2', { files: [file('c2')] })] }), file('d')];
  uid = 0;
  const ref = await withListBytes(1, () => scanOf(harness(), tree()));
  uid = 0;
  let n = 0;
  let scan1 = null;
  const app = harness({ onAnalyse: (spec) => { if (spec.name === 'c1' && ++n === 1) scan1.stopped = true; } });
  const f = rootOf(tree());
  await withListBytes(1, async () => {
    scan1 = newScan(f);
    await app._innerScanRun(scan1);
    assert.equal(scan1.stopped, true);
    await app._innerScanRun(newScan(f));
  });
  assert.equal(f.inner.state, 'done');
  assert.equal(app.analysed.get('c1'), 2, 'c1 analysed again: its first analysis was cut short');
  assert.equal(result(f), result(ref.f));
  const C = f.inner.items[0];
  assert.equal(Array.from(C.report.detections).filter(d => d.text === 'c1 trailing').length, 1);
});

test('the scan\'s time is each file\'s analysis once: a slow container is not analysed again for its files', async () => {
  // 22 containers that take 1.6 s of the test's clock to analyse, each
  // holding a container of a note; the last note is the payload. The
  // scan's 90 s are enough for all of them once (35 s), not three times.
  let clock = 0;
  ctx.performance = { now: () => clock };
  try {
    const app = harness({ onAnalyse: (spec) => { clock += spec.slow ? 1600 : 1; } });
    const root = Array.from({ length: 22 }, (_, i) => file('m' + i + '.eml', {
      slow: true, files: [file('z' + i + '.zip', { files: [file('n' + i + '.txt', i === 21 ? { tier: 'critical' } : {})] })],
    }));
    const { f } = await withListBytes(1, () => scanOf(app, root));
    assert.equal(f.inner.limit, '');
    assert.ok(once(app));
    assert.ok(clock < 22 * 1600 + 1000, 'took ' + clock + ' ms of the clock');
    assert.equal(f.inner.items[21].tier, 'critical');
  } finally { delete ctx.performance; }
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
  // Their listings, 1,000 entries each, were kept within the budget.
  assert.ok(f.inner._lists.used <= InnerScan.LIST_BYTES);
  assert.ok(Date.now() - t < 20000, 'took ' + (Date.now() - t) + ' ms');
});

test('the same bytes at several levels: siblings are analysed, a copy of a container above is not', async () => {
  const app = harness();
  named.set('leaf', file('same.txt'));
  named.set('A', file('A', { files: [{ name: 'in-A.txt', as: 'leaf' }, { name: 'A-again', as: 'A' }] }));
  const { f } = await scanOf(app, [{ name: 'one.txt', as: 'leaf' }, { name: 'A', as: 'A' }, { name: 'two.txt', as: 'leaf' }]);
  assert.deepEqual(items(f.inner), ['one.txt:low', 'A:low', 'two.txt:low']);
  // Inside A, the leaf's bytes again are analysed; A's own bytes are not
  // followed (the self-copy rule), at any level.
  assert.deepEqual(app.log, ['same.txt', 'A', 'same.txt', 'same.txt']);
  assert.equal(f.inner.items[1].inner.skipped, 1);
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
