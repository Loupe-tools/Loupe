'use strict';
// inner-scan-stops.test.js — how the contents scan takes a member that does
// not come out: a read that throws `InnerFiles.stop(why)` gives its row that
// reason (an unsupported method, encryption, a spent budget, damage), and a
// member whose bytes are a container above it (an archive holding itself,
// an installer carrying itself) is listed and skipped, not analysed again a
// level deeper each time.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

// The analysis `_innerRoute` runs: the test's (`RenderRoute.run`).
const RenderRoute = {
  run: async () => ({}),
  _emptyFindings: () => ({ risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} }),
  _emptyResult: () => ({}),
};
const ctx = loadModules(
  ['src/constants.js', 'src/archive-budget.js', 'src/codecs/codec-budget.js', 'src/workspace.js', 'src/app/app-core.js',
    'src/inner-files.js', 'src/app/app-inner-scan.js'],
  {
    shims: { RendererDispatchFactory: { build: () => ({}) }, RenderRoute },
    expose: ['App', 'InnerScan', 'InnerFiles', 'PARSER_LIMITS', 'ArchiveBudget', 'CodecBudget'],
  },
);
const { App, InnerScan, InnerFiles, ArchiveBudget, CodecBudget } = ctx;

function scanOf() {
  const findings = { inner: InnerScan.state(1) };
  return { findings, stopped: false, t0: Date.now() };
}

test('a read that throws InnerFiles.stop gives the row its reason', async () => {
  const app = Object.create(App.prototype);
  app._reportNonFatal = () => { throw new Error('a stop is not a failure'); };
  for (const why of ['unsupported', 'encrypted', 'limit', 'unreadable']) {
    const entry = InnerFiles.entry('a.bin', 10, () => Promise.reject(InnerFiles.stop(why, 'detail')));
    const item = await app._innerScanOne(scanOf(), entry, 1, []);
    assert.equal(item.status, 'skipped', why);
    assert.equal(item.why, why);
  }
  // A plain error is still an analysis failure, reported.
  let reported = 0;
  app._reportNonFatal = () => { reported++; };
  const item = await app._innerScanOne(scanOf(), InnerFiles.entry('b.bin', 10, () => { throw new Error('boom'); }), 1, []);
  assert.equal(item.why, 'error');
  assert.equal(reported, 1);
});

test('a member whose bytes are a container above it is skipped, not analysed again', async () => {
  const app = Object.create(App.prototype);
  let analysed = 0;
  app._innerAnalyze = async () => { analysed++; return { findings: {}, format: '' }; };
  const self = new Uint8Array([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4, 1, 2, 3]);
  const entry = InnerFiles.entry('copy-of-me.7z', self.length, () => self.slice());
  const item = await app._innerScanOne(scanOf(), entry, 2, [new Uint8Array(5), self]);
  assert.equal(item.status, 'skipped');
  assert.equal(item.why, 'depth');
  assert.equal(analysed, 0);
  assert.match(InnerFiles.WHY.depth, /same bytes as a file it is inside/);
});

test('a member is on InnerFiles.active while its own analysis runs, and off it after', async () => {
  const app = Object.create(App.prototype);
  app._reportNonFatal = () => {};
  app._innerWithin = async (ms, fn) => fn(null);
  const seen = [];
  const owner = {};
  const entry = InnerFiles.entry('a.7z', 3, () => new Uint8Array([1, 2, 3]));
  entry.owner = owner;
  // The analysis fails: the member still leaves the list.
  app._innerAnalyze = async () => { seen.push(InnerFiles.active.includes(entry), InnerFiles.holding(owner, 1)); throw new Error('analysis failed'); };
  const item = await app._innerScanOne(scanOf(), entry, 1, []);
  assert.equal(item.why, 'error');
  assert.deepEqual(seen, [true, true]);
  assert.equal(InnerFiles.active.length, 0);
  // A read that stops never enters it.
  const stopped = InnerFiles.entry('b.bin', 3, () => { throw InnerFiles.stop('budget', 'spent'); });
  stopped.owner = owner;
  assert.equal((await app._innerScanOne(scanOf(), stopped, 1, [])).why, 'budget');
  assert.equal(InnerFiles.active.length, 0);
  // Only the innermost `n` count.
  const inner = {};
  InnerFiles.enter(entry);
  InnerFiles.enter(Object.assign(InnerFiles.entry('c', 1, () => null), { owner: inner }));
  assert.deepEqual([...InnerFiles.owners(1)], [inner]);
  assert.deepEqual([...InnerFiles.owners(2)], [inner, owner]);
  assert.equal(InnerFiles.holding(owner, 1), false);
  InnerFiles.leave(InnerFiles.active[1]);
  InnerFiles.leave(entry);
  assert.equal(InnerFiles.active.length, 0);
});

test('a container\'s read gives its reason one way: a null is damage, every other stop is InnerFiles.stop', async () => {
  const app = Object.create(App.prototype);
  app._reportNonFatal = () => { throw new Error('a stop is not a failure'); };
  for (const why of ['budget', 'unpacktime']) {
    const item = await app._innerScanOne(scanOf(), InnerFiles.entry('a.bin', 10, () => { throw InnerFiles.stop(why, 'detail'); }), 1, []);
    assert.equal(item.why, why);
  }
  // A null is damage, whatever the entry carries.
  const e = InnerFiles.entry('b.bin', 10, () => null);
  e.unread = 'budget';
  assert.equal((await app._innerScanOne(scanOf(), e, 1, [])).why, 'unreadable');
});

test('ZIP members that declare more than the per-file cap share one clock in a scan; past it they are too large, not tried', async () => {
  const app = Object.create(App.prototype);
  app._reportNonFatal = () => {};
  const limits = InnerScan.limits;
  const L = limits();
  assert.equal(L.overCapMs, 2000);
  try {
    // The test's clock: 5 ms left of it.
    InnerScan.limits = () => Object.assign(limits(), { overCapMs: 5 });
    const scan = scanOf();
    const given = [];
    const over = (path) => {
      const e = InnerFiles.entry(path, 0, (clock) => { given.push(clock); throw InnerFiles.stop('size', 'past the cap'); });
      e.overCap = true;
      return e;
    };
    // Tried with a deadline at most what is left, and charged what it took.
    const t = Date.now();
    const a = await app._innerScanOne(scan, over('a.bin'), 1, []);
    assert.equal(a.why, 'size');
    assert.equal(given.length, 1);
    assert.ok(given[0].deadline >= t && given[0].deadline <= Date.now() + 5, String(given[0].deadline - t));
    assert.ok(scan.findings.inner.spent.overCapMs >= 1);
    // Spent: the next is too large without a read, nested or not.
    scan.findings.inner.spent.overCapMs = 5;
    const b = await app._innerScanOne(scan, over('b.bin'), 2, []);
    assert.equal(b.why, 'size');
    assert.equal(given.length, 1);
    // A member that declares less is read as ever, with no clock: only
    // the account of what its read charges.
    let args = null;
    const plain = InnerFiles.entry('c.txt', 0, (...x) => { args = x; throw InnerFiles.stop('unreadable', 'damaged'); });
    assert.equal((await app._innerScanOne(scan, plain, 1, [])).why, 'unreadable');
    assert.equal(args.length, 1);
    assert.deepEqual(Object.keys(args[0]), ['account']);
    assert.equal(args[0].account, InnerScan.accountOf(scan.findings.inner));
    // None of it: none tried.
    InnerScan.limits = () => Object.assign(limits(), { overCapMs: 0 });
    assert.equal((await app._innerScanOne(scanOf(), over('d.bin'), 1, [])).why, 'size');
    assert.equal(given.length, 1);
  } finally {
    InnerScan.limits = limits;
  }
});

// ── The scan's budgets on the App ────────────────────────────────────────
//
// Readers take the load's budgets off the App (`window.app`), so for one
// analysis the scan puts loans of its own there (`_innerRoute`), never the
// budgets themselves; a load that starts meanwhile cuts them.

// The App as the page has it, and a scan with budgets of its own.
function pageApp() {
  const app = Object.create(App.prototype);
  app._navStack = [];
  app._archiveBudget = new ArchiveBudget();
  app._decodeBudget = new CodecBudget();
  app._reportNonFatal = () => {};
  ctx.window.app = app;
  return app;
}
function ownScan() {
  const inner = InnerScan.state(1);
  const b = InnerScan.budgetsOf(inner);
  return { findings: { inner }, inner, stopped: false, t0: Date.now(), budget: b.archive, decodeBudget: b.decode };
}
// `RenderRoute.run` for one analysis: `during(app)` while it runs.
async function routed(app, scan, during) {
  const run = RenderRoute.run;
  RenderRoute.run = async (file, buffer, c) => { await during(c); return { dispatchId: 'zip' }; };
  try {
    return await app._innerRoute(scan, { name: 'm.zip', size: 1 }, new ArrayBuffer(1));
  } finally {
    RenderRoute.run = run;
  }
}

test('an analysis puts loans of the scan\'s budgets on the App, never the budgets; after it, the App has its own again', async () => {
  const app = pageApp();
  const shown = { archive: app._archiveBudget, decode: app._decodeBudget };
  const scan = ownScan();
  const r = await routed(app, scan, () => {
    assert.notEqual(app._archiveBudget, scan.budget);
    assert.notEqual(app._decodeBudget, scan.decodeBudget);
    assert.equal(InnerFiles.lender(app._archiveBudget), scan.budget);
    assert.equal(InnerFiles.lender(app._decodeBudget), scan.decodeBudget);
    // What readers charge there is the scan's.
    app._archiveBudget.decoded(100);
    app._decodeBudget.charge(40);
  });
  assert.equal(r.cut, false);
  assert.equal(scan.budget.bytes, 100);
  assert.equal(scan.decodeBudget.used, 40);
  assert.equal(app._archiveBudget, shown.archive);
  assert.equal(app._decodeBudget, shown.decode);
  assert.equal(shown.archive.bytes, 0);
});

test('a file opened during an analysis (its reset of the App\'s budgets): the load gets budgets of its own, the scan\'s keep what they had, the analysis is cut', async () => {
  const app = pageApp();
  const shown = { archive: app._archiveBudget, decode: app._decodeBudget };
  shown.archive.decoded(7);
  const scan = ownScan();
  let held = null;
  let lent = null;
  const r = await routed(app, scan, () => {
    lent = { archive: app._archiveBudget, decode: app._decodeBudget };
    lent.archive.decoded(100);
    lent.decode.charge(40);
    // The load: the reset every top-level load makes, then its readers
    // take what they find on the App.
    app._resetNavStack();
    held = { archive: app._archiveBudget, decode: app._decodeBudget };
    held.archive.decoded(5000);
    held.decode.charge(3000);
    // The analysis's own readers, read on after the cut: charged to
    // neither.
    lent.archive.decoded(1);
    lent.decode.charge(1);
  });
  assert.equal(r.cut, true);
  for (const k of ['archive', 'decode']) {
    assert.notEqual(held[k], k === 'archive' ? scan.budget : scan.decodeBudget, k);
    assert.equal(InnerFiles.lender(held[k]), held[k], k + ': a budget of its own, not a loan');
    assert.notEqual(held[k], shown[k], k + ': not the one an earlier file holds');
  }
  assert.equal(scan.budget.bytes, 100);
  assert.equal(scan.decodeBudget.used, 40);
  assert.equal(held.archive.bytes, 5000);
  assert.equal(held.decode.used, 3000);
  assert.equal(shown.archive.bytes, 7);
  // The analysis over, the App keeps the load's.
  assert.equal(app._archiveBudget, held.archive);
  assert.equal(app._decodeBudget, held.decode);
  // The scan setting its budgets back reaches nothing the load holds.
  InnerScan.restore(scan, { archive: { entries: 0, bytes: 0, reason: '' }, decode: { used: 0, again: 0, clock: null, scripts: null } });
  assert.equal(held.archive.bytes, 5000);
  assert.equal(held.decode.used, 3000);
});

test('a drill-down during an analysis: it holds the budgets the loans stood in front of, never the scan\'s', async () => {
  const app = pageApp();
  const shown = { archive: app._archiveBudget, decode: app._decodeBudget };
  const scan = ownScan();
  let held = null;
  const r = await routed(app, scan, () => {
    app._innerLoansEnd(false);
    held = { archive: app._archiveBudget, decode: app._decodeBudget };
    held.archive.decoded(30);
  });
  assert.equal(r.cut, true);
  assert.equal(held.archive, shown.archive);
  assert.equal(held.decode, shown.decode);
  assert.equal(scan.budget.bytes, 0);
  assert.equal(app._archiveBudget, shown.archive);
  // None out: a load changes nothing.
  assert.equal(app._innerLoansEnd(true), false);
  assert.equal(app._archiveBudget, shown.archive);
});

test('two analyses that overlap, ending in either order: the App ends with its own budgets, holding a running one\'s loans meanwhile', async () => {
  for (const order of [['A', 'B'], ['B', 'A']]) {
    const app = pageApp();
    const shown = app._archiveBudget;
    const scans = { A: ownScan(), B: ownScan() };
    const go = {};
    const started = {};
    const runs = {};
    for (const n of ['A', 'B']) {
      runs[n] = routed(app, scans[n], async () => {
        started[n] = app._archiveBudget;
        await new Promise(res => { go[n] = res; });
      });
      await new Promise(res => setTimeout(res, 0));
    }
    assert.equal(InnerFiles.lender(started.A), scans.A.budget);
    assert.equal(InnerFiles.lender(started.B), scans.B.budget);
    go[order[0]]();
    await runs[order[0]];
    // The other is still under way: its loan is there, never one of an
    // analysis that is over.
    assert.equal(InnerFiles.lender(app._archiveBudget), scans[order[1]].budget, order.join());
    go[order[1]]();
    await runs[order[1]];
    assert.equal(app._archiveBudget, shown, order.join());
  }
});

test('an analysis cut by a load is done again under the scan\'s budgets as they were before it; one a load came during without a cut is not counted twice', async () => {
  for (const how of ['cut', 'token']) {
    const app = pageApp();
    app._loadToken = 0;
    app._innerWithin = async (ms, fn) => fn({});
    app._innerScanGate = async () => true;
    const scan = ownScan();
    let tries = 0;
    app._innerAnalyze = async (s) => {
      tries++;
      const r = await routed(app, s, () => {
        app._archiveBudget.decoded(100);
        app._decodeBudget.charge(10);
        if (tries === 1) {
          app._loadToken++;
          if (how === 'cut') app._resetNavStack();
        }
      });
      const out = { findings: {} };
      if (r.cut) out.cut = true;
      return out;
    };
    const res = await app._innerAnalyzeFile(scan, { name: 'm.zip' }, new ArrayBuffer(1));
    assert.ok(res && !res.cut, how);
    assert.equal(tries, 2, how);
    assert.equal(scan.budget.bytes, 100, how);
    assert.equal(scan.decodeBudget.used, 10, how);
  }
});
