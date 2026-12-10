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
