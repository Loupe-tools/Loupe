'use strict';
// codecs-cost.test.js — what hostile 7z file lists and xz files cost, in
// time and memory, measured in plain Node: each scenario runs in a child
// process of its own (tests/helpers/codec-cost-child.js), outside the unit
// tests' vm sandbox, which distorts both.
//
// The bounds are loose (several times what a slow machine needs) and far
// under what each shape cost before it was fixed, measured on the same
// machine: a record of a million folders 2.8 s and +958 MB; 31 inputs of
// 64 MiB stages 4.0 s and +1.2 GB; a million empty property records 40 s;
// a file list at the cap killed the process (2.2 GB); a million one-byte
// xz blocks ran 46 s past a 300 ms deadline.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const CHILD = path.join(__dirname, '..', 'helpers', 'codec-cost-child.js');

function run(scenario) {
  const out = execFileSync(process.execPath, ['--max-old-space-size=1024', CHILD, scenario], { encoding: 'utf8', timeout: 120000 });
  return JSON.parse(out.trim().split('\n').pop());
}

test('cost: a record of a million folders is refused in milliseconds, holding nothing', () => {
  const r = run('folders-1m');
  assert.equal(r.stop, 'corrupt');
  assert.ok(r.ms < 1500, `${r.ms} ms`);
  assert.ok(r.grewMb < 150, `+${r.grewMb} MB`);
});

test('cost: inputs fed by 64 MiB stages are refused before decoding (header and member folders)', () => {
  const r = run('inputs-31x64m');
  assert.equal(r.stop, 'unsupported');
  assert.equal(r.decoded, 0);
  assert.equal(r.member.error, 'budget');
  assert.equal(r.memberDecoded, 0);
  assert.ok(r.grewMb < 150, `+${r.grewMb} MB`);
});

test('cost: the lenient reader costs a header\'s length, not its counts', () => {
  for (const s of ['lenient-16m', 'records-1m', 'records-1m-encoded']) {
    const r = run(s);
    assert.ok(r.ms < 3000, `${s}: ${r.ms} ms`);
    assert.ok(r.grewMb < 200, `${s}: +${r.grewMb} MB`);
  }
});

test('cost: a file list at the cap: 16 MiB decoded and read, in bounded time and memory', () => {
  const r = run('header-at-cap');
  assert.equal(r.stop, 'budget');
  assert.equal(r.decoded, 16 * 1024 * 1024);
  assert.ok(r.ms < 5000, `${r.ms} ms`);
  assert.ok(r.grewMb < 250, `+${r.grewMb} MB`);
});

test('cost: a deadline stops an xz of a million one-byte blocks; 200,000 of them end quickly', () => {
  const r = run('xz-1m-deadline');
  assert.equal(r.error, 'time');
  assert.ok(r.ms < 300 + 1500, `${r.ms} ms`);
  const w = run('xz-200k');
  assert.equal(w.error, null);
  assert.equal(w.out, 200000);
  assert.ok(w.ms < 6000, `${w.ms} ms`);
});
