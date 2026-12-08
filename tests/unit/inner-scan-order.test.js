'use strict';
// inner-scan-order.test.js — the order in which the contents scan analyses
// the files inside a file (src/app/app-inner-scan.js, "Order: level by
// level"): a container's own files first, then the files of the containers
// among them, level by level, under what is left of the scan's limits; code
// first where the lister marks it, the list's own order kept in the items;
// the ZIP members that declare more than the per-file cap last of their
// level; a container waiting for its files keeps its findings only while a
// place is free, and is analysed again for them otherwise; a stopped scan
// resumes from what it held.
//
// Files here are JSON specs the test's analysis reads back: a name, a
// tier, and the files it holds. Nothing is analysed by Loupe's readers.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['src/constants.js', 'src/archive-budget.js', 'src/codecs/codec-budget.js', 'src/workspace.js', 'src/app/app-core.js',
    'src/inner-files.js', 'src/verdict.js', 'src/report-model.js', 'src/app/app-inner-scan.js'],
  {
    shims: { RendererDispatchFactory: { build: () => ({}) } },
    expose: ['App', 'InnerScan', 'InnerFiles', 'ArchiveBudget', 'CodecBudget', 'PARSER_LIMITS', 'Verdict'],
  },
);
const { App, InnerScan, InnerFiles, ArchiveBudget, CodecBudget } = ctx;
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
// the per-file cap), rank?: n }.
const file = (name, extra) => Object.assign({ name, id: ++uid }, extra || {});
// `as`: the file's bytes are those of another spec (the same bytes twice).
const named = new Map();
const entryOf = (spec, log) => {
  const e = InnerFiles.entry(spec.name, 0, (clock) => {
    if (log) log.push('read ' + spec.name + (clock ? ' (clock)' : ''));
    return enc(spec.as ? named.get(spec.as) : spec);
  });
  if (spec.over) e.overCap = true;
  if (Number.isFinite(spec.rank)) e.rank = spec.rank;
  return e;
};

// An App whose analysis of a member is its spec: `log` gets one line per
// analysis, `analysed` counts them by name.
function harness(opts) {
  const o = opts || {};
  const a = Object.create(App.prototype);
  a._loadToken = 0;
  a._reportNonFatal = (where, err) => { if (o.strict !== false) throw err; };
  a._innerReport = async () => ({ cut: {} });
  a._innerPublish = (scan, item) => { if (o.onPublish && item) o.onPublish(item, scan); };
  a.gates = 0;
  a._innerScanAlive = () => !(++a.gates > o.aliveFor);
  // `log`: each file's first analysis, in order; `analysed`: analyses by name.
  a.log = [];
  a.analysed = new Map();
  const seen = new WeakSet();
  a._innerAnalyze = async (scan, f, buffer) => {
    const spec = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer)));
    // A second analysis is of the bytes the first one had.
    if (!seen.has(buffer)) { seen.add(buffer); a.log.push(spec.name); }
    a.analysed.set(spec.name, (a.analysed.get(spec.name) || 0) + 1);
    // What an analysis charges: ten archive rows and 1,000 decoded bytes.
    if (scan.budget) scan.budget.consume(10, 0);
    if (scan.decodeBudget) scan.decodeBudget.charge(1000);
    const findings = { risk: spec.tier || 'low', externalRefs: [], interestingStrings: [], metadata: {} };
    if (spec.tier) findings.externalRefs.push({ type: 'Pattern', url: spec.name + ' is ' + spec.tier, severity: spec.tier });
    if (spec.files) findings._innerFiles = spec.files.map(s => entryOf(s, o.reads));
    if (o.onAnalyse) o.onAnalyse(spec, scan);
    return { findings, format: 'x', dispatchId: 'x' };
  };
  return a;
}

async function scanOf(app, root, limits) {
  const f = { _innerFiles: root.map(s => entryOf(s)), externalRefs: [] };
  f.inner = InnerScan.state(f._innerFiles.length);
  const scan = { findings: f, stopped: false, t0: Date.now(), chain: [], budget: new ArchiveBudget(), decodeBudget: new CodecBudget() };
  const saved = InnerScan.limits;
  if (limits) InnerScan.limits = () => Object.assign(saved(), limits);
  try { await app._innerScanRun(scan); } finally { InnerScan.limits = saved; }
  return { f, scan };
}

// Arrays and objects made in the modules' realm, compared as this one's.
const items = (state) => Array.from(state.items, it => it.path + ':' + (it.status === 'done' ? it.tier : it.why));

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
  // Two of its files have no row: its own analysis says so, at info.
  assert.equal(A.incomplete, 1);
  assert.match(A.reason, /2 files inside were not analysed \(the contents scan stops after 3 files\)/);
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
  // A row is published as soon as its file is analysed, waiting for its
  // files if it has some, and again once they are done.
  assert.deepEqual(seen, ['A waiting 2', 'C waiting 1', 'd low', 'C medium', 'A critical']);
  assert.deepEqual(items(f.inner), ['A:critical', 'C:medium', 'd:low']);
  const A = f.inner.items[0];
  assert.equal(A.reason, 'B › b1: b1 is critical');
  assert.deepEqual({ ...A.inner }, { critical: 1, high: 0, medium: 0, low: 1, skipped: 0 });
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

test('members that declare more than the per-file cap come last of their level, under one clock', async () => {
  const reads = [];
  const app = harness({ reads });
  const root = [
    file('A', { files: [file('big', { over: true }), file('a1')] }),
    file('B', { files: [file('b1')] }),
  ];
  const { f } = await scanOf(app, root);
  assert.deepEqual(app.log, ['A', 'B', 'a1', 'b1', 'big']);
  assert.deepEqual(reads, ['read a1', 'read b1', 'read big (clock)']);
  assert.ok(f.inner.spent.overCapMs >= 1);
});

test('a container that cannot keep its findings is analysed again for its files, budgets charged once', async () => {
  const root = () => [
    file('A', { files: [file('a1', { tier: 'medium' })] }),
    file('B', { files: [file('b1', { tier: 'high' }), file('B2', { files: [file('b2')] })] }),
    file('C', { files: [file('c1')] }),
  ];
  const keep = InnerScan.KEEP;
  const runs = {};
  try {
    for (const k of [1, 100]) {
      InnerScan.KEEP = k;
      uid = 0;
      const app = harness();
      const { f, scan } = await scanOf(app, root());
      runs[k] = { app, f, scan };
    }
  } finally { InnerScan.KEEP = keep; }
  const one = runs[1], all = runs[100];
  // Keeping every container's findings: each file analysed once.
  assert.deepEqual([...all.app.analysed.values()], [1, 1, 1, 1, 1, 1, 1, 1]);
  // Keeping one: the others are analysed again when their files' turn
  // comes, and B again when its own container is done.
  assert.deepEqual(Object.fromEntries(one.app.analysed), { A: 1, B: 3, C: 2, a1: 1, b1: 1, B2: 1, c1: 1, b2: 1 });
  // The same rows either way.
  const rows = (f) => JSON.stringify(f.inner.items.map(it => [it.path, it.tier, it.reason, it.inner, it.incomplete]));
  assert.equal(rows(one.f), rows(all.f));
  // A second analysis is not charged: the budgets read as for one each.
  for (const r of [one, all]) {
    assert.equal(r.scan.budget.entries, 80);
    assert.equal(r.scan.decodeBudget.used, 8000);
  }
  // A held container's findings are let go once it is done.
  for (const it of one.f.inner.items) assert.equal(InnerScan.HOLDS.has(it), false);
  assert.equal(one.f.inner._kept, 0);
});

test('at most KEEP waiting containers keep their findings at once', async () => {
  let most = 0;
  const kept = [];
  const app = harness({
    onAnalyse: (spec, scan) => {
      // Holds alive with their findings, counted from the tree.
      let n = 0;
      const walk = (st) => {
        for (const it of st.items) {
          const h = InnerScan.HOLDS.get(it);
          if (!h) continue;
          if (h.cf) n++;
          walk(h.state);
        }
      };
      walk(scan.findings.inner);
      kept.push(scan.findings.inner._kept || 0);
      most = Math.max(most, n);
    },
  });
  const wide = Array.from({ length: 40 }, (_, i) => file('C' + i, { files: [file('x' + i), file('D' + i, { files: [file('y' + i)] })] }));
  const { f } = await scanOf(app, wide);
  assert.equal(f.inner.items.length, 40);
  assert.ok(Math.max(...kept) <= InnerScan.KEEP, 'kept ' + Math.max(...kept));
  // The kept one, the one whose files are being read, none more.
  assert.ok(most <= InnerScan.KEEP + 1, 'findings alive: ' + most);
  assert.equal(f.inner.items.every(it => it.tier === 'low' && !it.waiting), true);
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
  // B let its findings go and nothing more is analysed past the limit:
  // its node keeps what its row was rated on, and says its detail was cut.
  assert.equal(B.report.cut.detail, true);
  assert.equal(A.report.cut.detail, undefined);
});

test('what a container keeps for its verdict is bounded, and rates it as its findings do', () => {
  const ctxV = ctx.Verdict;
  const rows = Array.from({ length: 1000 }, (_, i) => ({ type: 'Pattern', url: 'row ' + i, severity: 'high', _encodedFinding: { decodedBytes: new Uint8Array(10) } }));
  rows.splice(700, 0, { type: 'YARA Match', _yaraRuleName: 'Rule_X', severity: 'critical', description: 'x' });
  const cf = {
    risk: 'high', externalRefs: rows, interestingStrings: [], metadata: {},
    encodedContent: [{ severity: 'medium', chain: ['Base64'], decodedBytes: new Uint8Array(1 << 20) }],
    incomplete: [{ what: 'part of it', why: 'cut', severity: 'info' }],
  };
  const sh = InnerScan.shell(cf);
  assert.equal(sh.externalRefs.length, InnerScan.SHELL_ROWS);
  assert.ok(sh.externalRefs.every(r => !('_encodedFinding' in r)));
  assert.equal(sh.encodedContent[0].decodedBytes, undefined);
  const full = ctxV.compute(cf), kept = ctxV.compute(InnerScan.shellFindings(sh));
  assert.equal(kept.tier, full.tier);
  assert.deepEqual(Array.from(kept.drivers.slice(0, 3), d => d.label), Array.from(full.drivers.slice(0, 3), d => d.label));
  assert.equal(kept.incomplete.length, full.incomplete.length);
});

test('a stopped scan resumes where it was: no file analysed twice, the same result', async () => {
  const tree = () => [
    file('A', { files: [file('a1'), file('B', { files: [file('b1', { tier: 'high' }), file('b2')] })] }),
    file('C', { files: [file('c1'), file('c2')] }),
    file('d', { tier: 'medium' }),
  ];
  uid = 0;
  const whole = harness();
  const ref = await scanOf(whole, tree());
  assert.ok(whole.gates > 8);
  // Stopped between any two files, at any level.
  for (let stopAt = 1; stopAt < whole.gates; stopAt++) {
    uid = 0;
    const app = harness({ aliveFor: stopAt });
    const f = { _innerFiles: tree().map(s => entryOf(s)), externalRefs: [] };
    f.inner = InnerScan.state(f._innerFiles.length);
    const scan1 = { findings: f, stopped: false, t0: Date.now(), chain: [] };
    await app._innerScanRun(scan1);
    assert.equal(scan1.stopped, true, 'stopped at ' + stopAt);
    app._innerScanAlive = () => true;
    const scan2 = { findings: f, stopped: false, t0: Date.now(), chain: [] };
    await app._innerScanRun(scan2);
    assert.equal(f.inner.state, 'done');
    assert.deepEqual(JSON.stringify(f.inner.items.map(it => [it.path, it.tier, it.reason, it.inner])),
      JSON.stringify(ref.f.inner.items.map(it => [it.path, it.tier, it.reason, it.inner])), 'stopped at ' + stopAt);
    // Leaves are analysed once; only containers that let their findings
    // go are analysed again.
    for (const leaf of ['a1', 'b1', 'b2', 'c1', 'c2', 'd']) assert.equal(app.analysed.get(leaf), 1, leaf + ' at ' + stopAt);
  }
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
  }
  assert.equal(nested, 0);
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
