'use strict';
// hostile-runs.test.js — the decoder pass (`EncodedContentDetector.scan`)
// takes (near-)linear time on long runs of one character: alone, in pairs
// with a letter, one per line, and after the short prefixes of each
// language it reads (tests/helpers/hostile-runs.js). regex-linear.test.js
// holds each regex to that; this holds what they add up to, where a
// finder that runs a linear regex once per match of another is quadratic
// too.
//
// Each case runs at n and 4n characters; the time may grow at most 10×
// (4× is linear, 16× quadratic). A case under 60 ms at 4n is passed: its
// growth would be noise (a quadratic case takes seconds there). The
// cases run in a worker thread, and one that takes longer than DEADLINE
// is stopped and reported. The megabyte version, with a time per case,
// is scripts/misc/hostile_runs.js.

const path = require('node:path');
const { Worker, isMainThread, parentPort } = require('node:worker_threads');

const H = require('../helpers/hostile-runs.js');

const N = 32768;
const DEADLINE = 10_000;
const ENOUGH = 10; // stop after this many failing cases
const CHARS = [' ', '\n', '\t', '\r', '\u0000', '\u2028', '"', '\\', '<', '%', 'a', '_', '=', ',', '{'];

function caseList() {
  const list = H.cases(1, { tags: [''], chars: CHARS, afterChars: [' ', '\n', '\t'] }).map((c) => ({ name: c.name, tag: c.tag }));
  for (const tag of H.TAGS.slice(2)) {
    for (const p of (H.PREFIXES[tag] || [])) list.push({ name: JSON.stringify(p) + ' then spaces', tag, prefix: p });
  }
  return list;
}

function make(c, n) {
  if (c.prefix !== undefined) return c.prefix + ' '.repeat(n);
  return H.cases(n, { tags: [c.tag], chars: CHARS, afterChars: [' ', '\n', '\t'] }).find((x) => x.name === c.name).make();
}

if (!isMainThread) {
  const D = require(path.join('..', '..', 'scripts', 'misc', 'deobf_depth.js'));
  const L = D.loadLoupe({});
  const time = async (text, tag) => {
    const det = new L.EncodedContentDetector();
    const t0 = process.hrtime.bigint();
    await det.scan(text, new TextEncoder().encode(text), { fileType: '', formatTag: tag });
    return Number(process.hrtime.bigint() - t0) / 1e6;
  };
  parentPort.on('message', async ({ from }) => {
    const list = caseList();
    for (let k = from; k < list.length; k++) {
      const c = list[k];
      parentPort.postMessage({ begin: k });
      const small = make(c, N);
      const big = make(c, 4 * N);
      await time(small, c.tag); // warm the finders up
      const tBig = Math.min(await time(big, c.tag), await time(big, c.tag), await time(big, c.tag));
      let tSmall = null;
      if (tBig >= 60) tSmall = Math.min(await time(small, c.tag), await time(small, c.tag), await time(small, c.tag));
      parentPort.postMessage({ done: k, tSmall, tBig });
    }
    parentPort.postMessage({ end: true });
  });
} else {
  const test = require('node:test');
  const assert = require('node:assert/strict');
  test('the decoder pass takes near-linear time on long runs', { timeout: 900_000 }, async () => {
    const list = caseList();
    const bad = [];
    const label = (c) => (c.tag || '-') + '  ' + c.name;
    await new Promise((resolve, reject) => {
      const run = (from) => {
        const w = new Worker(__filename);
        let timer = null;
        let cur = from;
        w.on('message', (m) => {
          if (m.begin !== undefined) {
            cur = m.begin;
            clearTimeout(timer);
            timer = setTimeout(() => {
              bad.push(label(list[cur]) + ': still running after ' + DEADLINE / 1000 + ' s');
              w.removeAllListeners();
              w.terminate().then(() => (cur + 1 < list.length && bad.length < ENOUGH ? run(cur + 1) : resolve()));
            }, DEADLINE);
          } else if (m.done !== undefined) {
            clearTimeout(timer);
            if (m.tSmall !== null) {
              const ratio = m.tBig / Math.max(m.tSmall, 1);
              if (ratio > 10) bad.push(label(list[m.done]) + ': ' + m.tSmall.toFixed(0) + ' ms at ' + N + ', ' + m.tBig.toFixed(0) + ' ms at ' + 4 * N + ' (×' + ratio.toFixed(1) + ')');
            }
            if (bad.length >= ENOUGH) { w.removeAllListeners(); w.terminate().then(resolve, resolve); }
          } else if (m.end) {
            clearTimeout(timer);
            w.terminate().then(resolve, resolve);
          }
        });
        w.on('error', (e) => { clearTimeout(timer); reject(e); });
        w.postMessage({ from });
      };
      run(0);
    });
    assert.deepEqual(bad, [], 'the decoder pass grows faster than linearly on these runs:\n' + bad.join('\n'));
  });
}
