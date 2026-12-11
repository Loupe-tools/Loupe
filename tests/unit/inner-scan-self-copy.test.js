'use strict';
// inner-scan-self-copy.test.js — a file inside a container that holds the
// same bytes as a container above it (a program carrying itself, an
// archive holding itself, an installer whose payload is the installer) is
// listed and not analysed again: the contents scan compares it with the
// bytes of the files above it (the shown file, the nav stack, its parent
// members) and marks it `depth`.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['src/constants.js', 'src/archive-budget.js', 'src/workspace.js', 'src/app/app-core.js',
    'src/inner-files.js', 'src/verdict.js', 'src/app/app-inner-scan.js'],
  {
    shims: { RendererDispatchFactory: { build: () => ({}) } },
    expose: ['App', 'InnerScan', 'InnerFiles'],
  },
);
const { App, InnerScan, InnerFiles } = ctx;
// The scan waits out a file that is loading (`#loading`): none here.
ctx.document = { getElementById: () => null };

const bytes = (s) => new TextEncoder().encode(s);
const ROOT = bytes('the container itself, as the shown file');

// An App whose analysis of a member is `analyse(buffer)`: { _innerFiles }.
function app(analyse) {
  const a = Object.create(App.prototype);
  a._loadToken = 0;
  a._reportNonFatal = () => {};
  a._innerReport = async () => null;
  a._innerAnalyze = async (scan, file, buffer) => ({
    findings: Object.assign({ risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} }, analyse(new Uint8Array(buffer))),
    format: 'x', dispatchId: 'x',
  });
  return a;
}
const scanOf = (chain) => ({ findings: { inner: InnerScan.state(1) }, stopped: false, t0: Date.now(), chain });

test('a member with the bytes of the shown file is listed and skipped', async () => {
  const a = app(() => ({}));
  const entry = InnerFiles.entry('copy.exe', ROOT.length, () => ROOT.slice());
  const item = await a._innerScanOne(scanOf([ROOT]), entry, 1, [ROOT]);
  assert.equal(item.status, 'skipped');
  assert.equal(item.why, 'depth');
  assert.match(InnerScan.WHY.depth, /the same bytes as a file it is inside/);
  // Other bytes of the same length are analysed.
  const other = bytes('the container itself, as the shown filE');
  const it2 = await a._innerScanOne(scanOf([ROOT]), InnerFiles.entry('b', other.length, () => other), 1, [ROOT]);
  assert.equal(it2.status, 'done');
});

test('a member two levels down with the bytes of its parent member stops there', async () => {
  const MID = bytes('a member that holds a copy of itself once unpacked');
  let analysed = 0;
  const a = app((u8) => {
    analysed++;
    return InnerScan.sameBytes(u8, MID) ? { _innerFiles: [InnerFiles.entry('again', MID.length, () => MID.slice())] } : {};
  });
  const scan = scanOf([ROOT]);
  a.findings = scan.findings;
  a._innerScanAlive = () => true;
  a._innerPublish = () => {};
  const state = scan.findings.inner;
  await a._innerScanTree(scan, { state, entries: [InnerFiles.entry('mid', MID.length, () => MID.slice())], depth: 1, chain: [ROOT] });
  const item = state.items[0];
  assert.equal(item.status, 'done');
  assert.equal(analysed, 1, 'the copy inside it was not analysed');
  // The copy is recorded on the member's own findings, skipped.
  assert.equal(item.inner.skipped, 1);
  assert.equal(item.waiting, undefined);
});

test('the chain: the nav stack\'s files, then the shown one', () => {
  const a = Object.create(App.prototype);
  const f0 = {}, f1 = {};
  const b0 = bytes('outer'), b1 = bytes('inner');
  a._navStack = [{ findings: f0, currentResult: { buffer: b0.buffer } }];
  a.findings = f1;
  a.currentResult = { buffer: b1.buffer };
  const chain = a._innerChain(f1);
  assert.equal(chain.length, 2);
  assert.ok(InnerScan.sameBytes(chain[0], b0) && InnerScan.sameBytes(chain[1], b1));
  // A container on the stack: only the files up to it.
  assert.equal(a._innerChain(f0).length, 1);
  // A container that is neither: nothing known.
  assert.equal(a._innerChain({}).length, 0);
});
