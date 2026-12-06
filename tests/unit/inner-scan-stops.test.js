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

const ctx = loadModules(
  ['src/constants.js', 'src/archive-budget.js', 'src/workspace.js', 'src/app/app-core.js',
    'src/inner-files.js', 'src/app/app-inner-scan.js'],
  {
    shims: { RendererDispatchFactory: { build: () => ({}) } },
    expose: ['App', 'InnerScan', 'InnerFiles', 'PARSER_LIMITS'],
  },
);
const { App, InnerScan, InnerFiles } = ctx;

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
