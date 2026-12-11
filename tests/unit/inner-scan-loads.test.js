'use strict';
// inner-scan-loads.test.js — no loan of a contents scan's budgets is on the
// App while a load is pending.
//
// A load is pending from the call of `App._loadFile` until its promise
// settles, whichever way it ends; the App counts them there
// (`_innerLoadStart`). The scan's gate passes only when none is pending (the
// loading screen alone does not say so: a load that a newer one superseded
// hides it while the newer one runs), and it is the one place a scan notes
// what it may lend after; `_innerLend` refuses while a load is pending. The
// loads here go through the real `_loadFile`, with the page's collaborators
// stubbed: each way out of a load that this harness reaches gives the count
// back.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

// The view's analysis (`RenderRoute.run`), as each test sets it.
const RenderRoute = {
  run: async () => ({ _superseded: true }),
  _emptyFindings: () => ({ risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} }),
  _emptyResult: (buffer) => ({ buffer }),
};
const ctx = loadModules(
  ['src/constants.js', 'src/archive-budget.js', 'src/codecs/codec-budget.js', 'src/workspace.js', 'src/app/app-core.js',
    'src/inner-files.js', 'src/app/app-inner-scan.js', 'src/app/app-load.js'],
  {
    shims: {
      RendererDispatchFactory: { build: () => ({}) },
      RenderRoute,
      ParserWatchdog: { run: (fn) => fn() },
    },
    expose: ['App', 'InnerScan', 'InnerFiles', 'ArchiveBudget', 'CodecBudget'],
  },
);
const { App, InnerScan, InnerFiles, ArchiveBudget, CodecBudget } = ctx;
// A load that fails says so in a toast and on the console.
ctx.console = Object.assign(Object.create(console), { error() {} });

// The page's loading screen and the elements `_loadFile` touches.
const screen = { hidden: true, classList: { contains: (c) => c === 'hidden' && screen.hidden } };
ctx.document = {
  getElementById: (id) => (id === 'loading' ? screen : { scrollTop: 0, scrollLeft: 0, innerHTML: '' }),
};

// An App whose load path stops short of the view: each collaborator of
// `_loadFile` before `RenderRoute.run` is a stub. The loading screen is the
// page's (`_setLoading`).
function loadApp() {
  const app = Object.create(App.prototype);
  app._navStack = [];
  app._archiveBudget = new ArchiveBudget();
  app._decodeBudget = new CodecBudget();
  app._reportNonFatal = () => {};
  app._breadcrumb = () => {};
  app._workspaceBeforeLoad = () => false;
  app._timelineTryHandle = () => false;
  app._markWorkspaceTimeline = () => {};
  app._sniffTimelineContent = () => false;
  app._isTimelineExt = () => false;
  app._setLoading = (on) => { screen.hidden = !on; };
  app._renderBreadcrumbs = () => {};
  app._toast = () => {};
  app._detectMagic = () => null;
  app._computeEntropy = () => 0;
  app._hashFile = async () => ({});
  app._innerScanAlive = () => true;
  screen.hidden = true;
  ctx.window.app = app;
  return app;
}
const fileOf = (name) => ({ name, size: 1, arrayBuffer: async () => new ArrayBuffer(1) });
// The App's count of pending loads (none where the code keeps none).
const pending = (app) => (InnerScan.PENDING ? InnerScan.PENDING.get(app) || 0 : 0);
const tick = (ms) => new Promise(r => setTimeout(r, ms || 0));

// `RenderRoute.run` for the loads of one test: `how(file)` per call.
async function withRun(how, body) {
  const run = RenderRoute.run;
  RenderRoute.run = async (file) => how(file);
  try { return await body(); } finally { RenderRoute.run = run; }
}

// A held value: `p` resolves once `go(v)` is called.
function held() {
  let go;
  const p = new Promise(r => { go = r; });
  return { p, go };
}

// The monitor the page's own e2e test has: every loan of a scan's budgets
// set on the App's two fields or read off them while a `_loadFile` it
// wraps is pending, counted by the monitor and not by the code it watches.
function monitor(app) {
  const out = { pending: 0, seen: [] };
  const load = app._loadFile;
  app._loadFile = function (...a) {
    out.pending++;
    const p = load.apply(this, a);
    p.then(() => { out.pending--; }, () => { out.pending--; });
    return p;
  };
  for (const field of ['_archiveBudget', '_decodeBudget']) {
    let v = app[field];
    Object.defineProperty(app, field, {
      configurable: true,
      get() { if (out.pending > 0 && v && v.lent) out.seen.push(['get', field]); return v; },
      set(x) { if (out.pending > 0 && x && x.lent) out.seen.push(['set', field]); v = x; },
    });
  }
  return out;
}

test('each way out of a load gives its count back: early returns, a throw before or inside its work, a newer load taking its place', async () => {
  const ways = {
    // The workspace showed the file's entry instead.
    'an entry shown': (a) => { a._workspaceBeforeLoad = () => true; },
    // A Timeline name: the Timeline mounts it on its own.
    'the Timeline\'s intercept': (a) => { a._timelineTryHandle = () => true; },
    // A throw before the load's try (the workspace hook).
    'a throw before its work': (a) => { a._workspaceBeforeLoad = () => { throw new Error('boom'); }; },
    // The file cannot be read.
    'the file not read': () => ({ file: { name: 'x.bin', size: 1, arrayBuffer: async () => { throw new Error('gone'); } } }),
    // The analysis throws: the load's catch and finally.
    'its analysis throws': () => ({ run: () => { throw new Error('bad'); } }),
    // A newer load bumped the render epoch: the superseded return.
    'superseded': () => ({ run: () => ({ _superseded: true }) }),
  };
  for (const [what, set] of Object.entries(ways)) {
    const a = loadApp();
    const o = set(a) || {};
    let during = null;
    await withRun(async (file) => { during = pending(a); return o.run ? o.run(file) : { _superseded: true }; }, async () => {
      const p = a._loadFile(o.file || fileOf('x.bin'));
      assert.equal(pending(a), 1, what + ': pending as it is called');
      await p.catch(() => {});
    });
    if (o.run) assert.equal(during, 1, what + ': pending while it runs');
    assert.equal(pending(a), 0, what + ': its count back');
  }
});

test('a load inside a load (the Timeline handing a file back) counts as its own; both counts come back', async () => {
  const app = loadApp();
  const seen = [];
  app._sniffTimelineContent = () => seen.length === 0;
  app._loadFileInTimeline = async function (file, buffer) {
    seen.push(pending(this));
    // Its rows did not read: back to the analyser, a load of its own.
    this._sniffTimelineContent = () => false;
    await this._loadFile(file, buffer);
    seen.push(pending(this));
  };
  await withRun(async () => { seen.push(pending(app)); return { _superseded: true }; }, () => app._loadFile(fileOf('x')));
  assert.deepEqual(seen, [1, 2, 1]);
  assert.equal(pending(app), 0);
});

test('two loads that overlap: the first ends while the newer one runs and hides the loading screen; nothing is lent until the newer one has settled', async () => {
  const app = loadApp();
  const watch = monitor(app);
  const scan = ownScan();
  assert.equal(await app._innerScanGate(scan), true);
  const holdA = held();
  const holdB = held();
  let taken = null;
  await withRun(async (file) => {
    if (file.name === 'a.zip') { await holdA.p; return { _superseded: true }; }
    await holdB.p;
    // The newer load's reader takes what is on the App.
    taken = { archive: app._archiveBudget, decode: app._decodeBudget };
    return { _superseded: true };
  }, async () => {
    const a = app._loadFile(fileOf('a.zip'));
    await tick();
    const b = app._loadFile(fileOf('b.jar'));
    await tick();
    // The first ends (its finally hides the loading screen); the newer
    // one is still pending.
    holdA.go();
    await a;
    assert.equal(screen.hidden, true);
    assert.equal(watch.pending, 1);
    // The gate waits; the lend is refused.
    let passed = false;
    const gate = app._innerScanGate(scan).then((v) => { passed = v; });
    assert.equal(app._innerLend(app, scan), null);
    assert.equal(app._innerLend(app, bareScan()), null);
    await tick(150);
    assert.equal(passed, false, 'the gate does not pass while a load is pending');
    assert.equal(pending(app), 1);
    holdB.go();
    await b;
    await gate;
    assert.equal(passed, true);
  });
  assert.deepEqual(watch.seen, []);
  for (const k of ['archive', 'decode']) assert.equal(InnerFiles.lender(taken[k]), taken[k], k + ': the newer load\'s reader holds no loan');
  // Lent once the gate is passed.
  const rec = app._innerLend(app, scan);
  assert.ok(rec);
  assert.equal(InnerFiles.lender(app._archiveBudget), scan.budget);
  app._innerUnlend(rec);
});

// A scan's own budgets, as `_innerScanStart` makes them; `loads` as given.
function ownScan() {
  const inner = InnerScan.state(1);
  const b = InnerScan.budgetsOf(inner);
  return { findings: { inner }, inner, stopped: false, t0: Date.now(), budget: b.archive, decodeBudget: b.decode };
}
// A scan with no `loads` (the file `_analyseFile` analyses).
function bareScan() {
  return { findings: null, stopped: false, t0: Date.now(), budget: new ArchiveBudget(), decodeBudget: new CodecBudget() };
}

test('a scan just made has noted nothing: it does not lend before its first gate, and lends once past it', async () => {
  const app = loadApp();
  let made = null;
  app._innerScanRun = async (scan) => { made = scan; };
  app._innerChain = () => [];
  app._innerPrune = () => {};
  const f = { inner: InnerScan.state(1), _innerFiles: [] };
  app._innerScanStart(f);
  assert.ok(made);
  const shown = { archive: app._archiveBudget, decode: app._decodeBudget };
  assert.equal(app._innerLend(app, made), null);
  assert.equal(app._archiveBudget, shown.archive);
  assert.equal(app._decodeBudget, shown.decode);
  assert.equal(await app._innerScanGate(made), true);
  const rec = app._innerLend(app, made);
  assert.ok(rec);
  assert.equal(InnerFiles.lender(app._archiveBudget), made.budget);
  app._innerUnlend(rec);
  assert.equal(app._archiveBudget, shown.archive);
  await made.promise;
});

test('a lend is refused while a load is pending, the loading screen hidden or not; after it settles the gate passes and the scan lends', async () => {
  const app = loadApp();
  const watch = monitor(app);
  const scan = ownScan();
  const bare = bareScan();
  assert.equal(await app._innerScanGate(scan), true);
  const hold = held();
  await withRun(async () => { await hold.p; return { _superseded: true }; }, async () => {
    const p = app._loadFile(fileOf('x.zip'));
    assert.equal(watch.pending, 1);
    for (const hidden of [false, true]) {
      screen.hidden = hidden;
      assert.equal(app._innerLend(app, scan), null, 'noted scan, screen hidden ' + hidden);
      assert.equal(app._innerLend(app, bare), null, 'bare scan, screen hidden ' + hidden);
    }
    let passed = false;
    const gate = app._innerScanGate(scan).then((v) => { passed = v; });
    await tick(150);
    assert.equal(passed, false);
    assert.equal(pending(app), 1);
    hold.go();
    await p;
    await gate;
    assert.equal(passed, true);
  });
  assert.deepEqual(watch.seen, []);
  for (const s of [scan, bare]) {
    const rec = app._innerLend(app, s);
    assert.ok(rec);
    app._innerUnlend(rec);
  }
});

test('an analysis that comes to lend while a load is pending is not started, waits at its gate, and is done once after the load', async () => {
  const app = loadApp();
  const watch = monitor(app);
  const scan = ownScan();
  assert.equal(await app._innerScanGate(scan), true);
  app._innerWithin = async (ms, fn) => fn({});
  let tries = 0;
  let runs = 0;
  const hold = held();
  let load = null;
  app._innerAnalyze = async function (s) {
    tries++;
    // The first try: a load has started while the scan read its file, and
    // is still pending, the loading screen hidden (as a load it superseded
    // hides it as that one ends).
    if (tries === 1) {
      load = this._loadFile(fileOf('b.jar'));
      screen.hidden = true;
      setTimeout(() => hold.go(), 120);
    }
    const r = await this._innerRoute(s, { name: 'm.zip', size: 1 }, new ArrayBuffer(1));
    return r.cut ? { findings: {}, cut: true } : { findings: {} };
  };
  await withRun(async (file) => {
    if (file.name === 'b.jar') { await hold.p; return { _superseded: true }; }
    runs++;
    app._archiveBudget.decoded(100);
    return { dispatchId: 'zip' };
  }, async () => {
    const res = await app._innerAnalyzeFile(scan, { name: 'm.zip' }, new ArrayBuffer(1));
    assert.ok(res && !res.cut);
    await load;
  });
  assert.equal(tries, 2);
  assert.equal(runs, 1);
  assert.equal(scan.budget.bytes, 100);
  assert.deepEqual(watch.seen, []);
});

// A load called while an analysis has its loans on the App cuts them as it
// is called (no live loan on the App while it is pending), and then holds
// what it held before this count: budgets of its own for a load that resets
// them (a file opened), the ones the loans stood in front of for a
// drill-down, which shares its file's.
test('a load called during an analysis cuts its loans at once; a file opened then holds budgets of its own, a drill-down the ones they stood in front of', async () => {
  for (const how of ['opened', 'drill']) {
    const app = loadApp();
    const shown = { archive: app._archiveBudget, decode: app._decodeBudget };
    // As the workspace does for a file opened: the nav stack reset, which
    // resets the App's budgets.
    if (how === 'opened') app._workspaceBeforeLoad = function () { this._resetNavStack(); return false; };
    const scan = ownScan();
    assert.equal(await app._innerScanGate(scan), true);
    const rec = app._innerLend(app, scan);
    assert.ok(rec && rec.archive.lent && rec.decode.lent);
    let held = null;
    await withRun(async () => {
      held = { archive: app._archiveBudget, decode: app._decodeBudget };
      return { _superseded: true };
    }, async () => {
      const p = app._loadFile(fileOf('b.jar'), null, how === 'drill' ? { drill: true } : undefined);
      // Cut in the same turn as the call.
      assert.equal(rec.archive.lent, null, how);
      assert.equal(rec.decode.lent, null, how);
      await p;
    });
    for (const k of ['archive', 'decode']) {
      assert.equal(InnerFiles.lender(held[k]), held[k], how + ' ' + k + ': not a loan');
      if (how === 'drill') assert.equal(held[k], shown[k], k);
      else assert.notEqual(held[k], shown[k], k + ': budgets of its own, not the page\'s reset in place');
    }
    app._innerUnlend(rec);
    assert.equal(app._archiveBudget, held.archive, how);
  }
});
