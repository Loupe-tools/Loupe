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
// It analyses `name` as `App._analyseFile` does, shows it as the page
// shows a file (`findings`, the nav stack, the hidden workspace views)
// and runs its scan with `_innerScanKick`. `plan` (none: undisturbed) says
// where it is left: `{ kind: 'gate', k }` at the k-th gate of its scan,
// `{ kind: 'analysis', k }` in the middle of the k-th file's analysis
// (which then takes 40 ms more to return); `how`: 'back-at-once' (a
// drill-down into `other`, and Back at once), 'back' (Back on a later
// turn), 'workspace' (`other` opened in a view of its own, then this one
// shown again); `room`: the room for stopped scans' copies. Replies with
// the root's report node once the scan is done, how many gates and
// analyses its scan had, and whether it started again.
// ════════════════════════════════════════════════════════════════════════════

const wt = require('node:worker_threads');

const { bundle, port } = wt.workerData;
require(bundle);

const g = globalThis;
const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
const later = (ms) => new Promise(r => setTimeout(r, ms));

// A file as `_analyseFile` analyses it, before its scan.
async function analysed(ctx, name, bytes) {
  const { InnerScan, ArchiveBudget, CodecBudget } = g;
  const buffer = bytes.slice(0);
  const scan = {
    findings: null, stopped: false, t0: now(),
    budget: new ArchiveBudget(), decodeBudget: new CodecBudget(), rules: null, lastSig: null, lastSidebar: 0,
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
  const out = { gates: 0, analyses: 0, again: 0, left: false, keptOk: true, letGo: null };
  const again = ctx._innerScanAgain;
  ctx._innerScanAgain = function (f) { if (f && f.inner && f.inner._restart) out.again++; return again.call(this, f); };

  const top = await analysed(ctx, req.name, req.bytes);
  const f = top.f;
  const other = req.other ? await analysed(ctx, 'other.zip', req.other) : null;
  const show = (x, buf) => { ctx.findings = x; ctx.currentResult = { buffer: buf }; ctx._innerScanKick(); };
  const keptBytes = () => ctx._innerStoppedList().reduce((n, e) => n + InnerScan.waitOf(e.inner).bytes, 0);
  const room = plan && plan.room != null ? plan.room : Infinity;
  const back = () => { const fr = ctx._navStack.pop(); show(fr.findings, fr.currentResult.buffer); };
  const leave = () => {
    if (out.left) return;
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
    if (scan.findings === f && ctx.findings === f) {
      out.gates++;
      if (plan && plan.kind === 'gate' && out.gates === plan.k) leave();
    }
    return gate.call(this, scan);
  };
  const route = ctx._innerRoute;
  ctx._innerRoute = async function (scan, file, buffer) {
    const r = await route.call(this, scan, file, buffer);
    if (scan.findings === f && ctx.findings === f) {
      out.analyses++;
      if (plan && plan.kind === 'analysis' && out.analyses === plan.k) { leave(); await later(40); }
    }
    return r;
  };
  const saved = InnerScan.limits;
  InnerScan.limits = () => Object.assign(saved(), { stoppedWait: room });
  try {
    show(f, top.buffer);
    await settle(ctx);
    if (plan && plan.how === 'workspace' && out.left) {
      const e = ctx.workspace.entries.pop();
      ctx.workspace.entries.push({ view: { frame: { findings: ctx.findings, currentResult: ctx.currentResult }, navStack: ctx._navStack } });
      ctx._navStack = e.view.navStack;
      show(f, top.buffer);
      await settle(ctx);
    }
  } finally {
    InnerScan.limits = saved;
  }
  out.state = f.inner.state;
  out.spent = { files: f.inner.spent.files, bytes: f.inner.spent.bytes };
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
