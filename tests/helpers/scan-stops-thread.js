'use strict';
// ════════════════════════════════════════════════════════════════════════════
// scan-stops-thread.js — the page's contents scan with Loupe's own readers,
// left and come back to, in a worker thread.
//
// Started by tests/unit/inner-scan-readers.test.js with
// `workerData: { loupe: 'analysis', bundle, port }`: requiring the Node
// build (dist/loupe-mcp.js) then makes this thread its analysis thread,
// with the page's whole bundle in it. Once the test has had one file
// analysed through the build's own protocol (which makes the App,
// `window.app`), this thread takes requests on `port`:
//
//   { id, name, bytes, other, plan }  → { id, ok, root, again, kept, … }
//
// It analyses `name` as the page loads a file: its readers charge the
// load's budgets (`_archiveBudget`, `_decodeBudget`), which outlive its
// scan as the page's do. It shows it as the page shows a file
// (`findings`, the nav stack, the hidden workspace views) and runs its
// scan with `_innerScanKick`. `plan` (none: undisturbed) says where it is
// left: `{ kind: 'gate', k }` at the k-th gate of a run of its scan,
// `{ kind: 'analysis', k }` in the middle of the k-th file's analysis
// (which then takes 40 ms more to return); `times` (default 1): left that
// many times, at the k-th of each run (a run started again counts from
// one: so a scan that lets its copies go each time starts again `times`
// times); `how`: 'back-at-once' (a drill-down into `other`, and Back at
// once), 'back' (Back on a later turn), 'workspace' (`other` opened in a
// view of its own, then this one shown again: once only); `room`: the
// room for stopped scans' copies. `other` is a load of its own: its
// scan's reads charge its budgets, not these. Replies with the root's
// report node once the scan is done, how many gates and analyses its scan
// had, how many times it started again, and where the load's budgets
// ended (`budgets`: the archive budget's entries and bytes, the decode
// budget's bytes and the units of its clock), and the scan's own
// (`scanBudgets`, the same).
//
// `{ how: 'load', k }` opens `other` as the page opens a file, inside the
// k-th analysis of the scan, while the scan's budgets
// are on the App for it: the App's nav stack is reset (`_resetNavStack`,
// which resets the budgets on the App), and the load takes the budgets it
// then finds on the App (`window.app`), as the page's readers do. `other`
// is shown in a view of its own, the scan's file hidden; the analysis
// returns once `other`'s scan has read a file, and the scan's file is
// shown again once that scan is done. `other` (its root node and its
// load's `budgets` when its scan was done) is in the reply's `other`.
//
// `{ how: 'pre', k }` opens `other` the same way, but earlier: while the
// scan reads the k-th file it then analyses (its `read()` handed the
// thread back), after its gate and before it lends. The load's start finds
// no loan; its loading screen (`#loading`, which the scan's gate waits
// out) stays up until its analysis is done; and its reader takes the
// budgets it finds on the App once the scan has come to lend for the file
// it read (right after that `_innerRoute` call has put its loans there,
// or not). The reply's `preLent` says whether what it took was a loan.
// ════════════════════════════════════════════════════════════════════════════

const wt = require('node:worker_threads');

const { bundle, port } = wt.workerData;
require(bundle);

const g = globalThis;
const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
const later = (ms) => new Promise(r => setTimeout(r, ms));

// A file as `_analyseFile` analyses it, before its scan: its readers
// charge `load` ({ archive, decode }), the budgets of its load.
async function analysed(ctx, name, bytes, load) {
  const { InnerScan } = g;
  const buffer = bytes.slice(0);
  const scan = {
    findings: null, stopped: false, t0: now(),
    budget: load.archive, decodeBudget: load.decode, rules: null, lastSig: null, lastSidebar: 0,
  };
  const res = await ctx._innerAnalyze(scan, InnerScan.fileLike(name, buffer), buffer, Object.assign(InnerScan.limits(), { textBytes: Infinity }));
  const f = res.findings;
  if (Array.isArray(f._innerFiles) && f._innerFiles.length) f.inner = InnerScan.state(f._innerFiles.length);
  return { f, res, buffer };
}

async function settle(ctx) {
  for (let i = 0; i < 100000; i++) {
    const s = ctx._innerScan;
    if (s) { await s.promise; continue; }
    await later(10);
    if (!ctx._innerScan) return;
  }
}

async function run(req) {
  const { InnerScan, LoupeReport } = g;
  const app = g.app;
  const plan = req.plan || null;
  // The page around the scan, on a shadow of the App: what is shown, the
  // nav stack, the workspace's hidden views, the stopped scans' room.
  const ctx = Object.create(app);
  ctx.findings = null;
  ctx.currentResult = null;
  ctx._navStack = [];
  ctx.workspace = { entries: [] };
  ctx._innerScan = null;
  ctx._innerStopped = [];
  ctx._archiveBudget = new g.ArchiveBudget();
  ctx._decodeBudget = new g.CodecBudget();
  ctx._renderSidebar = () => {};
  const out = { gates: 0, analyses: 0, again: 0, left: false, leaves: 0, keptOk: true, letGo: null };
  const again = ctx._innerScanAgain;
  ctx._innerScanAgain = function (f) { if (f && f.inner && f.inner._restart) out.again++; return again.call(this, f); };

  const page = { archive: ctx._archiveBudget, decode: ctx._decodeBudget };
  const tally = (L) => {
    const clk = L.decode.clock || {};
    return { entries: L.archive.entries, bytes: L.archive.bytes, decoded: L.decode.used, units: clk.units || 0 };
  };
  const top = await analysed(ctx, req.name, req.bytes, page);
  const f = top.f;
  const pre = !!(plan && plan.how === 'pre');
  const lent = !!(plan && plan.how === 'load');
  const other = req.other && !lent && !pre ? await analysed(ctx, 'other.zip', req.other, { archive: new g.ArchiveBudget(), decode: new g.CodecBudget() }) : null;
  const show = (x, buf) => { ctx.findings = x; ctx.currentResult = { buffer: buf }; ctx._innerScanKick(); };
  const keptBytes = () => ctx._innerStoppedList().reduce((n, e) => n + InnerScan.waitOf(e.inner).bytes, 0);
  const room = plan && plan.room != null ? plan.room : Infinity;
  const back = () => { const fr = ctx._navStack.pop(); show(fr.findings, fr.currentResult.buffer); };
  const times = plan && plan.times > 1 && plan.how !== 'workspace' ? plan.times : 1;
  // The gates and analyses of each run of the scan (its state).
  const counts = new WeakMap();
  const count = (scan, key) => {
    const st = InnerScan.top(scan);
    let c = counts.get(st);
    if (!c) counts.set(st, c = { gate: 0, analysis: 0, lent: 0, read: 0 });
    return ++c[key];
  };
  const leave = () => {
    if (out.leaves >= times) return;
    out.leaves++;
    out.left = true;
    const before = f.inner;
    const had = InnerScan.waitOf(before).bytes;
    out.waiting = had;
    if (plan.how === 'workspace') {
      ctx.workspace.entries.push({ view: { frame: { findings: f, currentResult: { buffer: top.buffer } }, navStack: ctx._navStack } });
      ctx._navStack = [];
    } else {
      ctx._navStack.push({ findings: f, currentResult: { buffer: top.buffer } });
    }
    other.f.inner = InnerScan.state(other.f._innerFiles.length);
    show(other.f, other.buffer);
    if (keptBytes() > room) out.keptOk = false;
    out.letGo = !!before._restart;
    if (had > room && (!before._restart || InnerScan.waitOf(before).list.length)) out.keptOk = false;
    if (plan.how === 'back-at-once') back();
    else if (plan.how === 'back') setTimeout(back, 0);
  };
  const gate = ctx._innerScanGate;
  ctx._innerScanGate = function (scan) {
    if (pending && scan.findings === f) readerTakes();
    if (scan.findings === f && ctx.findings === f) {
      out.gates++;
      if (count(scan, 'gate') === (plan && plan.kind === 'gate' ? plan.k : -1)) leave();
    }
    return gate.call(this, scan);
  };
  // The other file opened as a load of the page's: inside the analysis
  // (`RenderRoute.run`, below), through the reset on the App's budgets.
  let window_ = null;
  let opened = null;
  const until = async (ok) => { for (let i = 0; i < 100000 && !ok(); i++) await later(5); };
  async function openOther() {
    out.left = true;
    out.leaves++;
    g.app._resetNavStack();
    const load = { archive: g.app._archiveBudget, decode: g.app._decodeBudget };
    const o = await analysed(ctx, 'other.zip', req.other, load);
    o.load = load;
    ctx.workspace.entries.push({ view: { frame: { findings: f, currentResult: { buffer: top.buffer } }, navStack: ctx._navStack } });
    ctx._navStack = [];
    show(o.f, o.buffer);
    await until(() => !o.f.inner || o.f.inner.items.length >= 1 || o.f.inner.state === 'done');
    return o;
  }
  // The other file opened during a read of the scan's (`pre`): its load
  // starts there; its reader takes the App's budgets once the scan has
  // come to lend; its loading screen is up until its analysis is done.
  let loading = false;
  let pending = false;
  let preLoad = null;
  const screen = { classList: { contains: (c) => c === 'hidden' && !loading } };
  const doc = g.document;
  const byId = doc.getElementById;
  function readerTakes() {
    pending = false;
    const load = { archive: g.app._archiveBudget, decode: g.app._decodeBudget };
    const lentNow = InnerScan.LOANS
      ? !!(InnerScan.LOANS.get(load.archive) || InnerScan.LOANS.get(load.decode)) : false;
    out.preLent = lentNow;
    preLoad = (async () => {
      try {
        const o = await analysed(ctx, 'other.zip', req.other, load);
        o.load = load;
        ctx.workspace.entries.push({ view: { frame: { findings: f, currentResult: { buffer: top.buffer } }, navStack: ctx._navStack } });
        ctx._navStack = [];
        show(o.f, o.buffer);
        opened = o;
      } catch (e) {
        out.otherError = String((e && e.message) || e);
      } finally {
        loading = false;
      }
    })();
  }
  const take = ctx._innerTake;
  ctx._innerTake = function (scan, entry, item, chain, ahead) {
    if (!pre || ahead || opened || preLoad || pending || scan.findings !== f || ctx.findings !== f || !entry || typeof entry.read !== 'function') {
      return take.call(this, scan, entry, item, chain, ahead);
    }
    const e = Object.create(entry);
    e.read = async (how) => {
      const r = await entry.read(how);
      if (count(scan, 'read') === plan.k && !preLoad && !pending) {
        out.left = true;
        out.leaves++;
        loading = true;
        g.app._resetNavStack();
        pending = true;
      }
      return r;
    };
    return take.call(this, scan, e, item, chain, ahead);
  };
  const run0 = g.RenderRoute.run;
  // The scan's analysis outlasts the load's (`pre`), as a JAR's does on
  // the page: here both share the worker channels of the scan, which on
  // the page are each their own.
  let routing = null;
  if (pre) {
    g.RenderRoute.run = async function (...args) {
      const mine = !!(routing && routing.findings === f);
      const r = await run0.apply(this, args);
      if (mine && preLoad) await preLoad;
      return r;
    };
  }
  if (lent) {
    g.RenderRoute.run = async function (...args) {
      const r = await run0.apply(this, args);
      if (window_) {
        window_ = null;
        opened = await openOther();
      }
      return r;
    };
  }
  const route = ctx._innerRoute;
  ctx._innerRoute = async function (scan, file, buffer) {
    if (lent && !opened && !window_ && scan.findings === f && ctx.findings === f
      && count(scan, 'lent') === plan.k) window_ = scan;
    routing = scan;
    let p;
    try { p = route.call(this, scan, file, buffer); } finally { routing = null; }
    if (pending && scan.findings === f) readerTakes();
    const r = await p;
    if (scan.findings === f && ctx.findings === f) {
      out.analyses++;
      if (count(scan, 'analysis') === (plan && plan.kind === 'analysis' ? plan.k : -1) && out.leaves < times) { leave(); await later(40); }
    }
    return r;
  };
  const saved = InnerScan.limits;
  InnerScan.limits = () => Object.assign(saved(), { stoppedWait: room });
  if (pre) doc.getElementById = function (id) { return id === 'loading' ? screen : byId.call(this, id); };
  try {
    show(f, top.buffer);
    await settle(ctx);
    if (preLoad) await preLoad;
    if ((lent || pre) && opened) {
      // The other file's scan, to its end; then its load's budgets.
      await settle(ctx);
      out.other = {
        state: opened.f.inner ? opened.f.inner.state : null,
        budgets: tally(opened.load),
        root: JSON.stringify(LoupeReport.build({
          findings: opened.f, name: 'other.zip', size: opened.buffer.byteLength,
          format: { id: opened.res.dispatchId || null, tag: opened.res.formatTag || null },
        }).root),
      };
    }
    if (plan && (plan.how === 'workspace' || lent || (pre && opened)) && out.left) {
      const e = ctx.workspace.entries.pop();
      ctx.workspace.entries.push({ view: { frame: { findings: ctx.findings, currentResult: ctx.currentResult }, navStack: ctx._navStack } });
      ctx._navStack = e.view.navStack;
      show(f, top.buffer);
      await settle(ctx);
    }
  } finally {
    InnerScan.limits = saved;
    g.RenderRoute.run = run0;
    if (pre) doc.getElementById = byId;
  }
  out.state = f.inner.state;
  out.spent = { files: f.inner.spent.files, bytes: f.inner.spent.bytes };
  out.budgets = tally(page);
  out.scanBudgets = tally(InnerScan.budgetsOf(f.inner));
  out.root = JSON.stringify(LoupeReport.build({
    findings: f, name: req.name, size: top.buffer.byteLength,
    format: { id: top.res.dispatchId || null, tag: top.res.formatTag || null },
  }).root);
  return out;
}

port.on('message', async (req) => {
  try {
    port.postMessage(Object.assign({ id: req.id, ok: true }, await run(req)));
  } catch (e) {
    port.postMessage({ id: req.id, ok: false, error: String((e && e.stack) || e) });
  }
});
