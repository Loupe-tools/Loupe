#!/usr/bin/env node
'use strict';
// hostile_scripts.js — the hostile PowerShell and cmd.exe cases
// (tests/helpers/hostile-scripts.js) through the whole decoder pass, one
// case per process, with the time it took and the peak memory. `scan`
// cases are the ones for the pattern decoders, `js` the JavaScript
// evaluator's, each with its format tag.
//
//   node scripts/misc/hostile_scripts.js ps 'a range of a billion'   # one case
//   node scripts/misc/hostile_scripts.js js 'a megabyte of slashes'
//   node scripts/misc/hostile_scripts.js --all                        # every case, a table
//
// With --all each case runs in a process of its own under a memory cap
// (`systemd-run --user --scope -p MemoryMax=…` when it is available, so a
// case that runs away is killed instead of the session) and
// `/usr/bin/time` reports its peak resident memory. A case passes when
// the scan takes under 2.5 s (3.5 s where JavaScript is evaluated: the
// second evaluation's allowance of a second is its own) and the process
// stays under 150 MB above a process that loads the decoders and scans
// nothing.

const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const REPO = path.resolve(__dirname, '..', '..');
const { PS, CMD, SCAN, JS } = require(path.join(REPO, 'tests', 'helpers', 'hostile-scripts.js'));

async function one(lang, name) {
  const D = require(path.join(REPO, 'scripts', 'misc', 'deobf_depth.js'));
  const L = D.loadLoupe({});
  if (lang === 'baseline') {
    process.stdout.write(JSON.stringify({ ms: 0 }) + '\n');
    return;
  }
  const o = lang === 'scan' ? SCAN[name] : lang === 'js' ? JS[name] : null;
  const src = o ? o.src() : (lang === 'ps' ? PS : CMD)[name]();
  const det = new L.EncodedContentDetector();
  const t0 = Date.now();
  let r = '';
  try {
    const f = await det.scan(src, new TextEncoder().encode(src), { fileType: '', formatTag: o ? o.tag : (lang === 'ps' ? 'ps1' : 'bat') });
    r = (f || []).length + ' findings';
  } catch (e) { r = 'THREW ' + (e && e.name) + ': ' + String(e && e.message).slice(0, 80); }
  const ms = Date.now() - t0;
  const b = det._finderBudget && det._finderBudget.scriptEval;
  process.stdout.write(JSON.stringify({ ms, r, stopped: b ? (b.spent || null) : null, steps: b ? b.steps : 0, held: b ? b.mem : 0, len: src.length }) + '\n');
}

function all() {
  const haveScope = spawnSync('systemd-run', ['--version']).status === 0;
  const run = (lang, name) => {
    const cmd = [];
    if (haveScope) cmd.push('systemd-run', '--user', '--scope', '-q', '-p', 'MemoryMax=1500M', '-p', 'MemorySwapMax=0');
    cmd.push('/usr/bin/time', '-f', 'peak %MKB', process.execPath, '--max-old-space-size=1200', __filename, lang, name);
    const t0 = Date.now();
    const p = spawnSync('timeout', ['40'].concat(cmd), { encoding: 'utf8', maxBuffer: 1 << 24 });
    const wall = Date.now() - t0;
    const peak = /peak (\d+)KB/.exec(p.stderr || '');
    let res = null;
    try { res = JSON.parse((p.stdout || '').trim().split('\n').pop()); } catch (_) { /* killed */ }
    return { status: p.status, wall, peakKB: peak ? +peak[1] : null, res };
  };
  const base = run('baseline', '');
  console.log('baseline peak ' + Math.round(base.peakKB / 1024) + ' MB');
  const rows = [];
  for (const [lang, table] of [['ps', PS], ['cmd', CMD], ['scan', SCAN], ['js', JS]]) {
    for (const name of Object.keys(table)) {
      const r = run(lang, name);
      const over = r.peakKB ? Math.round((r.peakKB - base.peakKB) / 1024) : null;
      const limit = lang === 'js' || (lang === 'scan' && table[name].tag === 'js') ? 3500 : 2500;
      const ok = r.status === 0 && r.res && r.res.ms < limit && over !== null && over < 150;
      rows.push({ lang, name, ms: r.res ? r.res.ms : null, over, stopped: r.res ? r.res.stopped : 'exit ' + r.status, ok });
      console.log((ok ? 'ok  ' : 'FAIL') + '  ' + lang.padEnd(4) + name.padEnd(48) + String(r.res ? r.res.ms : '-').padStart(6) + ' ms' + String(over === null ? '-' : over).padStart(6) + ' MB  ' + (r.res ? (r.res.stopped || 'finished') + ' (' + r.res.r + ')' : 'exit ' + r.status));
    }
  }
  const bad = rows.filter(r => !r.ok);
  console.log('\n' + rows.length + ' cases, ' + bad.length + ' over 2.5 s (3.5 s for JavaScript) or 150 MB');
  if (bad.length) process.exitCode = 1;
}

if (require.main === module) {
  const a = process.argv.slice(2);
  if (a[0] === '--all') all();
  else one(a[0], a[1]).catch((e) => { console.error(e && e.stack || e); process.exit(1); });
}

module.exports = { one };
