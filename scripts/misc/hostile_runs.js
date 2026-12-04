#!/usr/bin/env node
'use strict';
// hostile_runs.js — long runs of one character (tests/helpers/hostile-runs.js)
// through the decoder pass (`EncodedContentDetector.scan`, then the lazy
// decodes), a megabyte each by default, with the time each took. A
// regular expression that backtracks on a long run shows up here as a
// case over the limit.
//
//   node scripts/misc/hostile_runs.js                        # untagged, 1 MB, every case
//   node scripts/misc/hostile_runs.js --tags all             # every format tag
//   node scripts/misc/hostile_runs.js --tags ps1,bat --filter 'then U+0020'
//   node scripts/misc/hostile_runs.js --n 200000 --limit 2500 --deadline 60
//   node scripts/misc/hostile_runs.js --node --filter 'run of'   # the whole analysis, dist/loupe-mcp.js
//
// The cases run in a worker thread that loads the decoders once; a case
// that takes longer than --deadline seconds is stopped (the worker is
// replaced) and reported as a hang. With --node each case is a file
// analysed by `node dist/loupe-mcp.js analyse`, and the time is the whole
// analysis (detection, the format's analyser, IOCs, YARA, the decoders).
// Run it under a memory cap:
//   systemd-run --user --scope -q -p MemoryMax=1500M -p MemorySwapMax=0 node scripts/misc/hostile_runs.js

const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const { Worker, isMainThread, parentPort, workerData } = require('node:worker_threads');
const { spawnSync } = require('node:child_process');

const REPO = path.resolve(__dirname, '..', '..');
const H = require(path.join(REPO, 'tests', 'helpers', 'hostile-runs.js'));

function arg(name, dflt) {
  const i = process.argv.indexOf('--' + name);
  return i === -1 ? dflt : process.argv[i + 1];
}

function selected() {
  const n = +arg('n', 1000000);
  const tagArg = arg('tags', '');
  const tags = tagArg === 'all' ? H.TAGS : tagArg.split(',');
  const filter = arg('filter', null);
  return H.cases(n, { tags }).filter((c) => !filter || (c.tag + ' ' + c.name).includes(filter));
}

if (!isMainThread) {
  const D = require(path.join(REPO, 'scripts', 'misc', 'deobf_depth.js'));
  const L = D.loadLoupe({});
  const list = selected();
  (async () => {
    for (const k of workerData.indices) {
      const c = list[k];
      const text = c.make();
      parentPort.postMessage({ begin: k });
      const det = new L.EncodedContentDetector();
      const t0 = process.hrtime.bigint();
      let r;
      try {
        const f = await det.scan(text, new TextEncoder().encode(text), { fileType: '', formatTag: c.tag });
        await Promise.all(f.filter((x) => x && x.rawCandidate && !x.decodedBytes).map((x) => det.lazyDecode(x)));
        const stub = f.find((x) => x && x.encoding === 'finder-budget');
        r = f.length + ' findings' + (stub ? ' (' + String(stub.hint).slice(0, 60) + ')' : '');
      } catch (e) { r = 'THREW ' + (e && e.name) + ': ' + String(e && e.message).slice(0, 80); }
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      parentPort.postMessage({ done: k, ms, r, len: text.length });
    }
  })();
} else {
  const list = selected();
  const limit = +arg('limit', 2500);
  const deadline = +arg('deadline', 60) * 1000;
  const rows = [];
  const print = (c, ms, r) => {
    const ok = ms !== null && ms < limit;
    rows.push({ c, ms, ok });
    console.log((ok ? 'ok  ' : 'SLOW') + '  ' + (c.tag || '-').padEnd(10) + c.name.padEnd(44) + String(ms === null ? '-' : Math.round(ms)).padStart(7) + ' ms  ' + r);
  };
  const finish = () => {
    rows.sort((a, b) => (b.ms === null ? Infinity : b.ms) - (a.ms === null ? Infinity : a.ms));
    console.log('\n' + rows.length + ' cases, ' + rows.filter((x) => !x.ok).length + ' over ' + limit + ' ms; worst:');
    for (const x of rows.slice(0, 12)) console.log('  ' + (x.ms === null ? 'hang' : Math.round(x.ms) + ' ms').padStart(9) + '  ' + (x.c.tag || '-') + '  ' + x.c.name);
    if (rows.some((x) => !x.ok)) process.exitCode = 1;
  };
  if (process.argv.includes('--node')) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-runs-'));
    const bundle = path.join(REPO, 'dist', 'loupe-mcp.js');
    const ext = { '': 'txt', plaintext: 'txt', ps1: 'ps1', bat: 'bat', bash: 'sh', vbs: 'vbs', vba: 'bas', js: 'js', py: 'py', php: 'php', perl: 'pl', ruby: 'rb', lua: 'lua', scpt: 'applescript' };
    for (const c of list) {
      const file = path.join(dir, 'case.' + (ext[c.tag] || 'txt'));
      fs.writeFileSync(file, c.make());
      const t0 = Date.now();
      const p = spawnSync(process.execPath, [bundle, 'analyse', file, '--timeout', String(Math.round(deadline / 1000))], { encoding: 'utf8', maxBuffer: 1 << 28 });
      const ms = Date.now() - t0;
      let r = 'exit ' + p.status;
      try {
        const rep = JSON.parse(p.stdout);
        const inc = JSON.stringify(rep).match(/"(?:incomplete|unavailable)":\s*\[[^\]]+\]/);
        r = (rep.root && rep.root.format ? rep.root.format.id : '?') + (inc ? ' ' + inc[0].slice(0, 100) : '');
      } catch (_) { r += ' ' + String(p.stderr || '').split('\n').filter(Boolean).slice(-1).join('').slice(0, 100); }
      print(c, ms, r);
      fs.unlinkSync(file);
    }
    fs.rmdirSync(dir);
    finish();
  } else {
    let next = 0;
    const startWorker = () => {
      if (next >= list.length) { finish(); return; }
      const indices = [];
      for (let k = next; k < list.length; k++) indices.push(k);
      const w = new Worker(__filename, { argv: process.argv.slice(2), workerData: { indices }, resourceLimits: { maxOldGenerationSizeMb: 1200 } });
      let timer = null;
      let cur = next;
      w.on('message', (m) => {
        if (m.begin !== undefined) {
          cur = m.begin;
          clearTimeout(timer);
          timer = setTimeout(() => {
            print(list[cur], null, 'stopped after ' + deadline / 1000 + ' s');
            next = cur + 1;
            w.removeAllListeners();
            w.terminate().then(startWorker, startWorker);
          }, deadline);
          return;
        }
        clearTimeout(timer);
        print(list[m.done], m.ms, m.r);
        next = m.done + 1;
        if (next >= list.length) { w.terminate(); finish(); }
      });
      w.on('error', (e) => {
        clearTimeout(timer);
        print(list[cur], null, 'worker died: ' + String(e && e.message).slice(0, 80));
        next = cur + 1;
        startWorker();
      });
    };
    startWorker();
  }
}
