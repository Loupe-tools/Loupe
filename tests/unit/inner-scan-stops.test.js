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

test('a member is on InnerFiles.active while it is analysed, its own contents included, and off it after', async () => {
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
