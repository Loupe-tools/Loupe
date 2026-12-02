'use strict';
// inner-scan-file-time.test.js — one file in the contents scan cannot hold
// up the rest (`App._innerWithin`, `PARSER_LIMITS.INNER_FILE_MS`): past its
// budget the scan moves on, the scan's worker jobs are stopped, and the
// abandoned analysis is told so (it must not start another worker job,
// which would supersede the next file's on the same channel).

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['src/constants.js', 'src/archive-budget.js', 'src/workspace.js', 'src/app/app-core.js',
    'src/inner-files.js', 'src/app/app-inner-scan.js'],
  {
    shims: { RendererDispatchFactory: { build: () => ({}) } },
    expose: ['App', 'InnerScan', 'PARSER_LIMITS'],
  },
);
const { App, InnerScan, PARSER_LIMITS } = ctx;

test('a file that finishes in time gives its result', async () => {
  const app = Object.create(App.prototype);
  const out = await app._innerWithin(1000, async () => 'done');
  assert.equal(out, 'done');
});

test('a file past its budget resolves TIMED_OUT, stops the scan\'s jobs and is marked late', async () => {
  const app = Object.create(App.prototype);
  let cancelled = 0;
  const prev = ctx.window.WorkerManager;
  ctx.window.WorkerManager = { cancelInner: () => { cancelled++; } };
  ctx.WorkerManager = ctx.window.WorkerManager;
  let seen = null;
  try {
    const out = await app._innerWithin(20, (run) => {
      seen = run;
      return new Promise((resolve, reject) => setTimeout(() => reject(new Error('superseded')), 60));
    });
    assert.equal(out, InnerScan.TIMED_OUT);
    assert.equal(cancelled, 1);
    assert.equal(seen.late, true);
    // Its late rejection is dropped, not unhandled.
    await new Promise(r => setTimeout(r, 80));
  } finally {
    ctx.window.WorkerManager = prev;
  }
});

test('the per-file budget is shorter than the whole scan\'s and is a reason a row can give', () => {
  assert.ok(PARSER_LIMITS.INNER_FILE_MS > 0 && PARSER_LIMITS.INNER_FILE_MS < PARSER_LIMITS.INNER_TIME_MS);
  assert.equal(InnerScan.limits().fileMs, PARSER_LIMITS.INNER_FILE_MS);
  assert.ok(InnerScan.WHY.time);
});
