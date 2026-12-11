'use strict';
// load-budgets.test.js — the archive and decode budgets are objects of each
// top-level load ("The load's budgets", src/app/app-core.js).
//
// Readers take the load's budgets off the App while they read, and a
// listing keeps the ones it took for its members' reads. So what must hold
// is which objects the App holds: whenever no load is pending, the
// budgets of the file shown. A top-level load gets new ones and never
// resets the old in place; a drill-down shares its file's; a hidden
// workspace view keeps its load's and gets them back when shown; a view
// hidden before its load settled is not kept (shown again, it loads
// again, on budgets of its own). The loads here go through the real
// `_loadFile` and workspace code, with the page's view stubbed: the
// analysis (`RenderRoute.run`) is a reader that takes the budgets off the
// App, as a listing does.
//
// Also here: the contents scan's clock does not run while the scan waits
// at its gate for a pending load.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const RenderRoute = {
  run: async () => ({ _superseded: true }),
  _emptyFindings: () => ({ risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} }),
  _emptyResult: (buffer) => ({ buffer }),
};
const ctx = loadModules(
  ['src/constants.js', 'src/archive-budget.js', 'src/codecs/codec-budget.js', 'src/workspace.js', 'src/app/app-core.js',
    'src/inner-files.js', 'src/verdict.js', 'src/report-model.js', 'src/app/app-inner-scan.js', 'src/app/app-load.js',
    'src/app/app-workspace.js'],
  {
    shims: {
      RendererDispatchFactory: { build: () => ({}) },
      RenderRoute,
      ParserWatchdog: { run: (fn) => fn() },
    },
    expose: ['App', 'InnerScan', 'InnerFiles', 'ArchiveBudget', 'CodecBudget', 'LoupeWorkspace'],
  },
);
const { App, InnerScan, InnerFiles, ArchiveBudget, CodecBudget, LoupeWorkspace } = ctx;
ctx.console = Object.assign(Object.create(console), { error() {}, warn() {} });
ctx._hashHex = (buf) => Buffer.from(buf).toString('hex');

const screen = { hidden: true, classList: { contains: (c) => c === 'hidden' && screen.hidden } };
ctx.document = {
  getElementById: (id) => (id === 'loading' ? screen : { scrollTop: 0, scrollLeft: 0, innerHTML: '', classList: { add() {}, remove() {} } }),
};

const tick = (ms) => new Promise(r => setTimeout(r, ms || 0));

// What each analysis listed, by file name: the budgets its reader took off
// the App (as `InnerFiles.fromZip` takes the archive budget).
let listed = new Map();
// A load's analysis: optionally held until `gates[name]` is opened.
const gates = {};
RenderRoute.run = async (file, buffer, app) => {
  if (gates[file.name]) await gates[file.name].p;
  const g = app._innerHost ? app._innerHost() : app;
  const took = { archive: g._archiveBudget, decode: g._decodeBudget };
  listed.set(file.name, took);
  app.findings = { name: file.name, took };
  return { _superseded: true };
};
function hold(name) {
  let go;
  const p = new Promise(r => { go = r; });
  gates[name] = { p, go: () => { delete gates[name]; go(); } };
  return gates[name];
}

// An App with the workspace, its load path stopping short of the view: a
// frame is the findings, a restored frame puts them back.
function wsApp() {
  const app = Object.create(App.prototype);
  app.workspace = LoupeWorkspace.create({ onDropView: () => {} });
  app._workspaceViewClosed = false;
  app._navStack = [];
  app.findings = null;
  app._archiveBudget = new ArchiveBudget();
  app._decodeBudget = new CodecBudget();
  for (const k of ['_reportNonFatal', '_breadcrumb', '_renderWorkspaceBar', '_renderBreadcrumbs', '_toast',
    '_markWorkspaceTimeline', '_innerScanKick']) app[k] = () => {};
  app._timelineTryHandle = () => false;
  app._sniffTimelineContent = () => false;
  app._isTimelineExt = () => false;
  app._setLoading = (on) => { screen.hidden = !on; };
  app._detectMagic = () => null;
  app._computeEntropy = () => 0;
  app._hashFile = async () => ({});
  app._captureNavFrame = function () { return { findings: this.findings }; };
  app._restoreNavFrame = function (fr) { this.findings = fr.findings; };
  // Closing the view: the real one empties the page and resets the nav
  // stack (src/app/app-ui.js).
  app._clearFile = function () { this.findings = null; this._resetNavStack(); };
  ctx.window.app = app;
  return app;
}
const fileOf = (name) => ({ name, size: name.length, lastModified: 1, arrayBuffer: async () => new ArrayBuffer(1) });
const held = (app) => ({ archive: app._archiveBudget, decode: app._decodeBudget });
// Until no load is pending on the App (a switch starts a load it does not
// return).
async function settled(app) {
  for (let i = 0; i < 500 && (InnerScan.PENDING.get(app) || 0) > 0; i++) await tick(2);
}
const idOf = (app, name) => app.workspace.entries.find(e => e.name === name).id;
// Every budget object a workspace snapshot keeps.
function kept(app) {
  const out = new Set();
  for (const e of app.workspace.entries) {
    if (e.view && e.view.budgets) { out.add(e.view.budgets.archive); out.add(e.view.budgets.decode); }
  }
  return out;
}
function same(a, b, what) {
  assert.equal(a.archive, b.archive, what + ': archive');
  assert.equal(a.decode, b.decode, what + ': decode');
}
function apart(a, b, what) {
  assert.notEqual(a.archive, b.archive, what + ': archive');
  assert.notEqual(a.decode, b.decode, what + ': decode');
}

test('the App holds the shown file\'s budgets through opening, switching, drilling, Back and closing; none is reset in place', async () => {
  listed = new Map();
  const resets = { n: 0 };
  const ra = ArchiveBudget.prototype.reset, rd = CodecBudget.prototype.reset;
  ArchiveBudget.prototype.reset = function () { resets.n++; return ra.call(this); };
  CodecBudget.prototype.reset = function () { resets.n++; return rd.call(this); };
  try {
    const app = wsApp();
    const first = held(app);
    await app._loadFile(fileOf('A.zip'));
    const A = listed.get('A.zip');
    apart(A, first, 'a top-level load: new budgets');
    same(held(app), A, 'A shown');
    // A's reads spend its own budgets.
    A.archive.decoded(200 << 20);
    A.decode.charge(300);

    await app._loadFile(fileOf('B.zip'));
    const B = listed.get('B.zip');
    apart(B, A, 'B opened beside A');
    same(held(app), B, 'B shown');
    B.archive.decoded(250 << 20);
    assert.equal(A.archive.bytes, 200 << 20, 'what B spends never reaches A');
    assert.equal(B.archive.bytes, 250 << 20);

    await app._switchWorkspaceEntry(idOf(app, 'A.zip'));
    same(held(app), A, 'A shown again');
    // A drill-down shares its file's budgets.
    app._navStack.push({ findings: app.findings });
    await app._loadFile(fileOf('inner.zip'), null, { drill: true });
    same(listed.get('inner.zip'), A, 'a drill-down in A');
    same(held(app), A, 'drilled in A');

    await app._switchWorkspaceEntry(idOf(app, 'B.zip'));
    same(held(app), B, 'B, A hidden while drilled');
    await app._switchWorkspaceEntry(idOf(app, 'A.zip'));
    same(held(app), A, 'A drilled, shown again');
    assert.equal(app._navStack.length, 1);
    app._navJumpTo(0);
    same(held(app), A, 'Back in A');
    // Come back to, A's budget is where its reads left it: never refilled.
    assert.equal(A.archive.bytes, 200 << 20);
    assert.equal(A.decode.used, 300);

    // Closed: what the App holds is no file's.
    app._closeWorkspaceView();
    const none = held(app);
    apart(none, A, 'closed');
    apart(none, B, 'closed');
    await app._switchWorkspaceEntry(idOf(app, 'B.zip'));
    same(held(app), B, 'B after a close');
    assert.equal(resets.n, 0, 'no budget reset in place');
  } finally {
    ArchiveBudget.prototype.reset = ra;
    CodecBudget.prototype.reset = rd;
  }
});

test('a view hidden before its load settled is not kept: shown again it loads again, on budgets of its own, never the newer load\'s', async () => {
  listed = new Map();
  const app = wsApp();
  // A's analysis takes the App's budgets only after B's load has started.
  const g = hold('A.zip');
  const a = app._loadFile(fileOf('A.zip'));
  await tick();
  // A Timeline kept under it (a file opened from its verdict strip) goes
  // with the view.
  let destroyed = 0;
  app._navStack.push({ findings: null, timeline: { view: { destroy() { destroyed++; } } } });
  const b = app._loadFile(fileOf('B.zip'));
  await b;
  const B = listed.get('B.zip');
  g.go();
  await a;
  // A's reader took B's budgets: so A's view, hidden while its load was
  // pending, is not kept.
  same(listed.get('A.zip'), B, 'the late reader of A took what the App held');
  const eA = app.workspace.entries.find(e => e.name === 'A.zip');
  assert.equal(eA.view, null);
  assert.equal(destroyed, 1);
  listed.delete('A.zip');
  app._switchWorkspaceEntry(eA.id);
  await settled(app);
  // Loaded again (the workspace re-renders it), on budgets of its own.
  const A2 = listed.get('A.zip');
  assert.ok(A2, 'A loaded again');
  apart(A2, B, 'A loaded again');
  same(held(app), A2, 'A shown');
  // And B, its load settled before it was hidden, keeps its view.
  await app._switchWorkspaceEntry(idOf(app, 'B.zip'));
  same(held(app), B, 'B shown again');
});

test('a closed or evicted entry\'s budgets go with it: nothing the App or the workspace keeps holds them', async () => {
  listed = new Map();
  const app = wsApp();
  await app._loadFile(fileOf('A.zip'));
  const A = listed.get('A.zip');
  await app._loadFile(fileOf('B.zip'));
  assert.ok(kept(app).has(A.archive));
  app._removeWorkspaceEntry(idOf(app, 'A.zip'));
  assert.ok(!kept(app).has(A.archive) && !kept(app).has(A.decode));
  apart(held(app), A, 'after A removed');
  // Evicted: the workspace keeps MAX_ENTRIES; the oldest hidden one goes.
  const C0 = null;
  for (let i = 0; i < LoupeWorkspace.MAX_ENTRIES + 1; i++) await app._loadFile(fileOf('C' + i + '.zip'));
  const gone = listed.get('B.zip');
  assert.ok(!app.workspace.entries.some(e => e.name === 'B.zip'), 'B evicted');
  assert.ok(!kept(app).has(gone.archive) && !kept(app).has(gone.decode));
  // Only MAX_LIVE_VIEWS hidden views are kept; one dropped loads again,
  // on new budgets.
  const dropped = app.workspace.entries.find(e => !e.view && e.id !== app.workspace.activeId);
  assert.ok(dropped, 'a hidden entry without its view');
  const before = listed.get(dropped.name);
  app._switchWorkspaceEntry(dropped.id);
  await settled(app);
  apart(listed.get(dropped.name), before, 'a dropped view loaded again');
  same(held(app), listed.get(dropped.name), 'shown');
  assert.equal(C0, null);
});

test('switched during a scan\'s analysis: its loan stays in front, the shown entry\'s budgets go beneath it and are the App\'s once it ends', async () => {
  listed = new Map();
  const app = wsApp();
  await app._loadFile(fileOf('A.zip'));
  const A = listed.get('A.zip');
  await app._loadFile(fileOf('B.zip'));
  const B = listed.get('B.zip');
  const inner = InnerScan.state(1);
  const sb = InnerScan.budgetsOf(inner);
  const scan = { findings: { inner }, inner, stopped: false, t0: Date.now(), budget: sb.archive, decodeBudget: sb.decode };
  app._innerScanAlive = () => true;
  assert.equal(await app._innerScanGate(scan), true);
  const rec = app._innerLend(app, scan);
  assert.ok(rec, 'lent');
  assert.equal(app._archiveBudget.lent, sb.archive);
  await app._switchWorkspaceEntry(idOf(app, 'A.zip'));
  // The analysis under way keeps charging the scan's own budget.
  assert.equal(app._archiveBudget.lent, sb.archive);
  app._archiveBudget.decoded(10);
  assert.equal(sb.archive.bytes, 10);
  assert.equal(A.archive.bytes, 0);
  same(app._loadBudgets(), A, 'beneath the loan');
  app._innerUnlend(rec);
  same(held(app), A, 'the analysis over');
  assert.equal(B.archive.bytes, 0);
  // A loan a load has cut is not kept in front: a load that starts and
  // shows an entry holds that entry's budgets at once.
  assert.equal(await app._innerScanGate(scan), true);
  const rec2 = app._innerLend(app, scan);
  const settle = app._innerLoadStart();
  assert.equal(rec2.archive.lent, null);
  app._loadBudgetsHold(B);
  same(held(app), B, 'held over a cut loan');
  settle();
  app._innerUnlend(rec2);
  same(held(app), B, 'after the cut analysis');
});

test('the scan\'s clock does not run while it waits at its gate for a pending load', async () => {
  const app = wsApp();
  app._innerScanAlive = () => true;
  const scan = { findings: { inner: InnerScan.state(1) }, stopped: false, t0: Date.now(), lastYield: Date.now() };
  scan.inner = scan.findings.inner;
  const settle = app._innerLoadStart();
  setTimeout(settle, 400);
  const t = Date.now();
  assert.equal(await app._innerScanGate(scan), true);
  assert.ok(Date.now() - t >= 350, 'it waited for the load');
  assert.ok(app._innerScanElapsed(scan) < 200, 'the wait is not on its clock: ' + app._innerScanElapsed(scan));
  // Its own time still counts.
  const t1 = Date.now();
  while (Date.now() - t1 < 60) { /* the scan's work */ }
  assert.ok(app._innerScanElapsed(scan) >= 60);
  // Stopped while it waits: the wait is off its clock too, and the
  // clock never runs backwards.
  const settle2 = app._innerLoadStart();
  let alive = true;
  app._innerScanAlive = () => alive;
  setTimeout(() => { alive = false; }, 300);
  const e0 = app._innerScanElapsed(scan);
  assert.equal(await app._innerScanGate(scan), false);
  const e1 = app._innerScanElapsed(scan);
  assert.ok(e1 >= e0 && e1 - e0 < 150, e0 + ' → ' + e1);
  settle2();
});

test('a scan whose time limit is shorter than a pending load still analyses its next file after the load', async () => {
  const app = wsApp();
  app._innerScanAlive = () => true;
  app._innerPublish = () => {};
  const inner = InnerScan.state(2);
  const sb = InnerScan.budgetsOf(inner);
  const f = { inner, _innerFiles: [InnerFiles.entry('a.txt', 1, () => new Uint8Array([0x61])), InnerFiles.entry('b.txt', 1, () => new Uint8Array([0x62]))] };
  const scan = { findings: f, inner, stopped: false, t0: Date.now(), budget: sb.archive, decodeBudget: sb.decode, chain: [] };
  let n = 0;
  app._innerAnalyze = async () => {
    n++;
    // A load starts as the first file's analysis ends and stays pending
    // for longer than the scan's whole time limit.
    if (n === 1) { const s = app._innerLoadStart(); setTimeout(s, 700); }
    return { findings: { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} }, format: 'plaintext', dispatchId: 'plaintext' };
  };
  app._innerWithin = async (ms, fn) => fn({});
  const errs = [];
  app._reportNonFatal = (w, e) => errs.push(w + ': ' + (e && e.stack));
  const saved = InnerScan.limits;
  InnerScan.limits = () => Object.assign(saved(), { ms: 400 });
  try { await app._innerScanRun(scan); } finally { InnerScan.limits = saved; }
  assert.deepEqual(errs, []);
  assert.equal(n, 2);
  assert.deepEqual(Array.from(inner.items, it => it.status + ':' + (it.why || '')), ['done:', 'done:']);
  assert.equal(inner.limit, '');
});
