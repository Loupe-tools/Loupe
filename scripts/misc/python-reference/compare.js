#!/usr/bin/env node
// compare.js <outdir> <dump.jsonl>... — Loupe's .pyc reader (PyMarshal)
// against dump.py's records for the files extract.js wrote under
// <outdir>/members. Prints, per field, how many files agree, and the first
// differences.
'use strict';
const fs = require('fs');
const path = require('path');
const { ctx, dumpModel } = require('./loupe-load.js');
const [outDir, ...dumps] = process.argv.slice(2);
const FIELDS = ['name', 'file', 'line', 'names', 'strings', 'bytes', 'imports', 'kids'];
const agree = Object.fromEntries(FIELDS.map(f => [f, 0]));
const diffs = [];
let files = 0, same = 0, loupeFailed = 0, refFailed = 0, shape = 0;
for (const d of dumps) {
  for (const line of fs.readFileSync(d, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    const rec = JSON.parse(line);
    if (rec.error) { refFailed++; continue; }
    files++;
    const b = new Uint8Array(fs.readFileSync(path.join(outDir, 'members', rec.path)));
    const m = ctx.PyMarshal.read(b, { maxListed: 1e7 });
    if (!m.ok) { loupeFailed++; diffs.push(rec.path + ': Loupe did not read it: ' + m.problems.concat(m.limits).join('; ')); continue; }
    let mine = dumpModel(m);
    // A list of code objects (py2exe) is one root holding them in Loupe.
    if (m.root.kind === 'list') mine = mine.slice(1);
    if (mine.length !== rec.codes.length) { shape++; diffs.push(rec.path + ': ' + mine.length + ' code objects, reference ' + rec.codes.length); continue; }
    let all = true;
    for (const f of FIELDS) {
      let ok = true;
      for (let i = 0; i < mine.length; i++) {
        if (JSON.stringify(mine[i][f]) !== JSON.stringify(rec.codes[i][f])) {
          ok = false;
          if (diffs.length < 400) diffs.push(rec.path + ' #' + i + ' ' + mine[i].name + ' ' + f + ': loupe ' + JSON.stringify(mine[i][f]).slice(0, 160) + ' ref ' + JSON.stringify(rec.codes[i][f]).slice(0, 160));
          break;
        }
      }
      if (ok) agree[f]++; else all = false;
    }
    if (all) same++;
  }
}
console.log(JSON.stringify({ files, identical: same, loupeFailed, refFailed, codeCountDiffers: shape, agreeByField: agree }));
for (const x of diffs.slice(0, +(process.env.SHOW || 12))) console.log('  ' + x);
