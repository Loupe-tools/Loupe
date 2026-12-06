#!/usr/bin/env node
'use strict';
// codec_bench.js IN [EXPECTED] [--slice BYTES] [--runs N]
//
// Speed and memory of the codecs in Node. IN is a .lzma ("alone"), an
// .xz, a .bz2, or raw LZMA2 (`--lzma2 DICT`). The output is read in slices
// (default 1 MiB) and only hashed, as a caller that streams it would, so
// the memory measured is the decoder's: its window, its probability tables
// (bzip2: its block vector and output buffer) and one slice. EXPECTED,
// when given, is the file the output must equal.
//
// Prints: output size, best and median time, MB/s (output), the window,
// and the peak growth of external (ArrayBuffer) memory and of RSS over the
// run, sampled after every slice. Run with --expose-gc for steadier
// numbers. Read-only.

const fs = require('fs');
const crypto = require('crypto');
const { loadModules } = require('../../tests/helpers/load-bundle.js');

const args = process.argv.slice(2);
let slice = 1 << 20, runs = 5, lzma2Dict = 0, rssChild = '';
const pos = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--rss-child') rssChild = args[++i];
  else if (args[i] === '--slice') slice = +args[++i];
  else if (args[i] === '--runs') runs = +args[++i];
  else if (args[i] === '--lzma2') lzma2Dict = +args[++i];
  else pos.push(args[i]);
}
if (!pos.length) { console.error('usage: codec_bench.js IN [EXPECTED] [--slice N] [--runs N] [--lzma2 DICT]'); process.exit(2); }

const ctx = loadModules(['src/constants.js', 'src/codecs/codec-budget.js', 'src/codecs/lzma.js', 'src/codecs/filters.js', 'src/codecs/xz.js', 'src/codecs/bzip2.js'],
  { expose: ['Codecs', 'CodecBudget', 'Lzma', 'Xz', 'Bzip2'] });
const input = new Uint8Array(fs.readFileSync(pos[0]));
const expected = pos[1] ? crypto.createHash('sha256').update(fs.readFileSync(pos[1])).digest('hex') : null;

function open() {
  const budget = new ctx.CodecBudget();
  if (lzma2Dict) return ctx.Lzma.lzma2(input, { dictSize: lzma2Dict }, { budget });
  if (input[0] === 0xFD && input[1] === 0x37) return ctx.Xz.decoder(input, { budget });
  if (input[0] === 0x42 && input[1] === 0x5A && input[2] === 0x68) return ctx.Bzip2.decoder(input, { budget });
  return ctx.Lzma.alone(input, { budget });
}

// Peak RSS of one decode, against the same process without it: two
// children, one that only loads the codecs and the input, one that also
// decodes once (slices dropped as they come, no forced collection).
if (rssChild) {
  if (rssChild === 'decode') { const s = open(); while (s.read(slice) !== null) { /* drop */ } }
  process.stdout.write(String(process.resourceUsage().maxRSS * 1024));
  process.exit(0);
}
function rssOf(mode) {
  const cp = require('child_process');
  const out = cp.execFileSync(process.execPath, [__filename, ...args, '--rss-child', mode], { encoding: 'utf8' });
  return +out;
}
const rssBase = rssOf('none'), rssDecode = rssOf('decode');

const gc = typeof global.gc === 'function' ? global.gc : () => {};
// First a run for memory, in a fresh process: collect garbage after every slice, so what is
// measured is what the decoder holds (window, tables, one slice), not the
// slices already handed out and dropped.
let livePeak = 0, liveRssPeak = 0, heldPeak = 0;
const held = (s) => {
  if (s._tt !== undefined) return (s._tt ? s._tt.byteLength : 0) + (s._out ? s._out.byteLength : 0);
  const core = s._core || (s._block && s._block._core) || null;
  return core ? (core.win ? core.win.length : 0) + (core.p ? core.p.byteLength : 0) : 0;
};
if (typeof global.gc === 'function') {
  gc(); gc();
  const m0 = process.memoryUsage();
  const s = open();
  let c;
  while ((c = s.read(slice)) !== null) {
    c = null;
    heldPeak = Math.max(heldPeak, held(s));
    gc();
    const m = process.memoryUsage();
    livePeak = Math.max(livePeak, m.external - m0.external);
    liveRssPeak = Math.max(liveRssPeak, m.rss - m0.rss);
  }
}
const times = [];
let size = 0, hash = '', peakExt = 0, peakRss = 0, win = 0, err = null;
for (let r = 0; r < runs; r++) {
  gc();
  const m0 = process.memoryUsage();
  const h = crypto.createHash('sha256');
  const t0 = process.hrtime.bigint();
  const s = open();
  let c, n = 0;
  while ((c = s.read(slice)) !== null) {
    h.update(c);
    n += c.length;
    const m = process.memoryUsage();
    peakExt = Math.max(peakExt, m.arrayBuffers - m0.arrayBuffers);
    peakRss = Math.max(peakRss, m.rss - m0.rss);
  }
  times.push(Number(process.hrtime.bigint() - t0) / 1e6);
  err = s.error;
  size = n;
  hash = h.digest('hex');
  const core = s._core || (s._block && s._block._core) || null;
  if (core && core.win) win = core.win.length;
  if (s._tt) win = s._tt.byteLength;
}
times.sort((a, b) => a - b);
const best = times[0], med = times[Math.floor(times.length / 2)];
const mb = (x) => (x / (1024 * 1024)).toFixed(1) + ' MiB';
console.log(`output ${size} bytes${expected ? (hash === expected ? ' (equal to EXPECTED)' : ' (DIFFERENT from EXPECTED)') : ''}${err ? ' stopped: ' + err.code + ' ' + err.message : ''}`);
console.log(`time best ${best.toFixed(0)} ms, median ${med.toFixed(0)} ms over ${runs} runs`);
console.log(`speed ${(size / 1e6 / (best / 1000)).toFixed(1)} MB/s best, ${(size / 1e6 / (med / 1000)).toFixed(1)} MB/s median`);
console.log(`window ${win ? mb(win) : '?'}; peak growth while timing: external ${mb(peakExt)}, rss ${mb(peakRss)}`);
if (livePeak) {
  console.log(`window and tables the decoder holds: ${mb(heldPeak)}`);
  console.log(`growth with garbage collected after each slice: external ${mb(livePeak)}, rss ${mb(liveRssPeak)}`);
}
else console.log('run with node --expose-gc for the memory the decoder holds');
console.log(`peak RSS of a process that decodes once: ${mb(rssDecode)}, without decoding: ${mb(rssBase)}, difference ${mb(rssDecode - rssBase)}`);
if (expected && hash !== expected) process.exit(1);
