#!/usr/bin/env node
'use strict';
// ════════════════════════════════════════════════════════════════════════════
// extract.js — what Loupe reads out of compiled AutoIt programs, written to
// disk for comparison with their published source (compare.py).
//
//   node scripts/misc/autoit-reference/extract.js <out-dir> <program|.a3x>...
//
// For each file: <out-dir>/<name>/ gets every member AutoItScript lists
// (script.au3 and the carried files) and model.json (the facts); one line
// per file is printed: the generation, entries, lines, and anything not read.
// ════════════════════════════════════════════════════════════════════════════

const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../../../tests/helpers/load-bundle.js');

const ctx = loadModules(['src/constants.js', 'src/util/bytes.js', 'src/inner-files.js', 'src/renderers/autoit-script.js'],
  { expose: ['AutoItScript'] });
const A = ctx.AutoItScript;
const [outDir, ...files] = process.argv.slice(2);
if (!outDir || !files.length) { console.error('usage: extract.js <out-dir> <file>...'); process.exit(2); }
for (const f of files) {
  const b = new Uint8Array(fs.readFileSync(f));
  const host = A.isA3x(b) ? { format: 'a3x' } : { format: 'pe' };
  const t0 = Date.now();
  const m = A.analyse(b, host);
  const ms = Date.now() - t0;
  const name = path.basename(f);
  if (!m || !m.format) { console.log(name + ': ' + (m ? 'no script read: ' + m.problems.concat(m.notes).join('; ') : 'not compiled AutoIt')); continue; }
  const dir = path.join(outDir, name);
  fs.mkdirSync(dir, { recursive: true });
  for (const e of A.innerFiles(m, b)) {
    const d = e.read();
    if (!d) continue;
    const p = path.join(dir, e.path);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, d);
  }
  fs.writeFileSync(path.join(dir, 'model.json'), JSON.stringify(m, null, 1));
  const sc = m.script || {};
  const said = m.problems.concat(m.limits, sc.problems || [], sc.limits || []);
  console.log(name + ': ' + m.format + ' in ' + m.where.kind + ', ' + m.entries.length + ' entries, ' + (sc.lines || 0) + ' lines, '
    + m.files + ' carried files, ' + ms + ' ms' + (said.length ? ' — not read: ' + said.join('; ') : ''));
}
