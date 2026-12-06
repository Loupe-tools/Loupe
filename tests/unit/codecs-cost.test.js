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
// xz blocks ran 46 s past a 300 ms deadline; one-byte LZMA2 chunks held
// about 218 bytes of heap per decoded byte (xz one-byte blocks 295, Delta
// over the chunks 213), so a 53 MB archive stopped the Node build at 1 GB.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const CHILD = path.join(__dirname, '..', 'helpers', 'codec-cost-child.js');

function run(scenario, env) {
  const out = execFileSync(process.execPath, ['--expose-gc', '--max-old-space-size=1024', CHILD, scenario],
    { encoding: 'utf8', timeout: 120000, env: Object.assign({}, process.env, env || {}) });
  return JSON.parse(out.trim().split('\n').pop());
}

test('cost: the largest record of folders a file list may hold is read and refused in time linear in it, holding nothing', () => {
  // 3,355,439 folders, the most the file list's 16 MiB cap lets a record
  // hold, timed in CPU time against a quarter of the record read in turn
  // with it, in the same process: about 3.8 times it (2.5 s against 0.66 s
  // here), on any machine, and on one loaded by other work. Work that grows
  // as the square of the record is 16 times it: the bound fails once that
  // work is about as large as the linear work at the cap: a slip that scans
  // 1/1024 of the earlier folders for each (4 times the cost) fails by far,
  // one that scans 1/4096 (2.2 times) narrowly, so what passes costs at
  // most about twice the linear work on the largest list.
  const r = run('folders-cap');
  assert.equal(r.stop, 'corrupt');
  assert.equal(r.recordBytes <= r.cap && r.recordBytes + 5 > r.cap, true, `${r.recordBytes} bytes for a cap of ${r.cap}`);
  assert.match(r.damage, new RegExp(`${r.folders} folders`));
  assert.match(r.quarterDamage, new RegExp(`${Math.round(r.folders / 4)} folders`));
  assert.ok(r.wholeCpuMs < 6 * r.quarterCpuMs + 250, `${r.wholeCpuMs} ms of CPU, a quarter of it ${r.quarterCpuMs} ms`);
  assert.ok(r.wholeCpuMs < 20000, `${r.wholeCpuMs} ms of CPU`);
  assert.ok(r.grewMb < 150, `+${r.grewMb} MB`);
});

test('cost: inputs fed by 64 MiB stages are refused before decoding (header and member folders)', () => {
  const r = run('inputs-31x64m');
  assert.ok(r.stop === 'corrupt' || r.stop === 'unsupported', r.stop);
  assert.equal(r.decoded, 0);
  assert.equal(r.member.error, 'budget');
  assert.equal(r.memberDecoded, 0);
  assert.ok(r.grewMb < 150, `+${r.grewMb} MB`);
});

test('cost: the header reader costs a header\'s length, not its counts', () => {
  for (const s of ['plain-20m', 'records-1m', 'records-1m-encoded']) {
    const r = run(s);
    assert.ok(r.ms < 3000, `${s}: ${r.ms} ms`);
    assert.ok(r.grewMb < 200, `${s}: +${r.grewMb} MB`);
    assert.ok(r.peakHeldMb < 100, `${s}: ${r.peakHeldMb} MB held`);
  }
  // A plain list over 16 MiB is read to 16 MiB and said.
  const p = run('plain-20m');
  assert.equal(p.kind, 'unread');
  assert.match(p.damage, /over the 16 MiB Loupe reads/);
});

test('cost: a file list at the cap: 16 MiB decoded and read, in bounded time and memory', () => {
  const r = run('header-at-cap');
  assert.equal(r.stop, 'budget');
  assert.equal(r.decoded, 16 * 1024 * 1024);
  assert.ok(r.ms < 5000, `${r.ms} ms`);
  assert.ok(r.grewMb < 250, `+${r.grewMb} MB`);
});

test('cost: one-byte LZMA2 chunks cost their bytes: a 14 MB list in 56 MB, and a 1 MB stage feeding LZMA', () => {
  const r = run('onebyte-header');
  assert.equal(r.files, 2);
  assert.equal(r.stop, null);
  assert.equal(r.decoded, 14e6);
  // The list (14 MB), its pieces and the window: about three bytes a byte.
  assert.ok(r.peakHeldMb < 60, `${r.peakHeldMb} MB held`);
  assert.ok(r.ms < 8000, `${r.ms} ms`);
  const s = run('onebyte-stage');
  assert.equal(s.files, 1);
  assert.equal(s.stop, null);
  assert.ok(s.peakHeldMb < 20, `${s.peakHeldMb} MB held`);
});

test('cost: heap held per decoded byte is bounded however finely the input is cut', () => {
  // The contract (codec-budget.js): a reader of the whole stream holds at
  // most twice what it returns, plus a fixed amount (1 MiB of pieces, the
  // window, the tables, one read's array), whatever the chunks, blocks or
  // slices below it are.
  for (const c of ['lzma2-1byte-chunks', 'xz-1byte-blocks', 'delta-over-chunks', 'bcj-over-chunks', 'folder-stage-chunks', 'bcj2-over-chunks',
    'bz2-1byte-blocks', 'bz2-1byte-streams', 'bz2-bomb']) {
    const r = run('heap-per-byte', { HEAP_CASE: c });
    assert.equal(r.error, c === 'bz2-bomb' ? 'budget' : null, c);
    const bound = 2 * r.bytes + 8 * 1024 * 1024;
    assert.ok(r.peakMb * 1024 * 1024 <= bound, `${c}: ${r.peakMb} MB held for ${r.bytes} bytes (${r.heldPerByte} a byte)`);
  }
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

test('cost: bzip2: a million one-byte blocks stop at a deadline; empty streams and 200,000 blocks end quickly', () => {
  const r = run('bz2-1m-blocks-deadline');
  assert.equal(r.error, 'time');
  assert.ok(r.ms < 300 + 1500, `${r.ms} ms`);
  const e = run('bz2-1m-streams-deadline');
  assert.ok(e.error === null || e.error === 'time', e.error);
  assert.ok(e.ms < 300 + 1500, `${e.ms} ms`);
  const w = run('bz2-200k-blocks');
  assert.equal(w.error, null);
  assert.equal(w.out, 200000);
  assert.ok(w.ms < 3000, `${w.ms} ms`);
});

test('cost: bzip2: 79 bytes of 93 MB stop at a 64 MiB budget, holding a block', () => {
  const r = run('bz2-bomb');
  assert.equal(r.error, 'budget');
  assert.equal(r.out, 64 * 1024 * 1024);
  assert.ok(r.inBytes < 100);
  assert.ok(r.ms < 3000, `${r.ms} ms`);
  // The block (900,000 entries of 4 bytes), the output buffer, one read.
  assert.ok(r.peakHeldMb < 12, `${r.peakHeldMb} MB held`);
});

test('cost: bzip2: the costliest symbols (each moves the 256th byte to the front) cost their block', () => {
  // Ten blocks of 900,000 such symbols in 115 KB each: measured 0.35 s
  // here, so about 35 ms a block (the clock is read inside it, below).
  const r = run('bz2-mtf-worst');
  assert.equal(r.error, null);
  assert.ok(r.ms < 4000, `${r.ms} ms for ${r.inKb} KB`);
  assert.ok(r.peakHeldMb < 12, `${r.peakHeldMb} MB held`);
});

test('cost: bzip2: code lengths that never end stop at the deadline, not at the end of the input', () => {
  // 128 MB of +1, -1 steps. Before the clock was read in the section, one
  // read() took 1.9 s here against a deadline 100 ms away (truncated).
  const r = run('bz2-lens-deadline');
  for (const k of ['bzip2', 'nsis']) {
    assert.equal(r[k].error, 'time', k);
    assert.ok(r[k].readMs < 100 + 400, `${k}: ${r[k].readMs} ms`);
  }
});

test('cost: bzip2: the costliest block (20-bit codes, each the 256th byte) reaches the clock inside it', () => {
  // About 45 ms a block here. Before the clock was read inside a block's
  // symbols, the first read() under a deadline 1 ms away took 69 ms;
  // now a few ms (a read of the clock every 65,536 symbols).
  const r = run('bz2-slow-symbols');
  assert.equal(r.error, null);
  assert.equal(r.out, 8 * 720000);
  assert.equal(r.deadlineError, 'time');
  assert.equal(r.deadlineOut, 0);
  assert.ok(r.deadlineReadMs < 50, `${r.deadlineReadMs} ms`);
});
