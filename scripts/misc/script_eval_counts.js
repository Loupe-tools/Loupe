#!/usr/bin/env node
'use strict';
// script_eval_counts.js — what the JavaScript evaluator loses, over a list
// of files: the statements its parser dropped (and why) and the calls it
// could not follow (by name), counted per file, so that what to model next
// is read from many files rather than one.
//
//   node scripts/misc/script_eval_counts.js list.txt [more.txt | file …]
//   node scripts/misc/script_eval_counts.js list.txt --top 60 --json out.jsonl
//
// Each file is read as the decoder pass reads a dropped file: its format
// sniffed (RendererRegistry), then the evaluator's own gate
// (`_findJScriptObfuscationCandidates`: does it read as JavaScript, its
// size) on a budget of its own. A file the gate turns away is counted as
// such. Nothing is run: the evaluator interprets the script, it never
// hands it to an engine. Run a list of files you have not seen in a
// memory-capped scope (AGENTS.md).

const fs = require('node:fs');
const path = require('node:path');
const { loadLoupe } = require('./deobf_depth.js');

const argv = process.argv.slice(2);
const opt = (k, d) => (argv.includes(k) ? argv[argv.indexOf(k) + 1] : d);
const TOP = +opt('--top', 40);
const JSON_OUT = opt('--json', null);
const MAX_BYTES = 8 * 1024 * 1024;

const files = [];
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--top' || a === '--json') { i++; continue; }
  if (a.endsWith('.txt')) files.push(...fs.readFileSync(a, 'utf8').split('\n').map(s => s.trim()).filter(Boolean));
  else files.push(a);
}
if (!files.length) {
  console.error('usage: script_eval_counts.js <list.txt | file …> [--top N] [--json out.jsonl]');
  process.exit(2);
}

function textOf(buf) {
  if (buf[0] === 0xFF && buf[1] === 0xFE) return buf.subarray(2).toString('utf16le');
  if (buf[0] === 0xEF && buf[1] === 0xBB && buf[2] === 0xBF) return buf.subarray(3).toString('utf8');
  let z = 0;
  const n = Math.min(buf.length, 512);
  for (let i = 1; i < n; i += 2) if (buf[i] === 0) z++;
  if (n > 8 && z > n / 4) return buf.subarray(0, buf.length - (buf.length & 1)).toString('utf16le');
  return buf.toString('utf8');
}

const L = loadLoupe({});
const inc = (m, k, n) => m.set(k, (m.get(k) || 0) + (n || 1));
const tally = { files: 0, ran: 0, turnedAway: 0, unreadable: 0, withDrops: 0, stopped: new Map(), loopsCut: 0, droppedFiles: new Map(), droppedStmts: new Map(), callFiles: new Map(), callCount: new Map() };
const out = JSON_OUT ? fs.openSync(JSON_OUT, 'w') : null;

for (const f of files) {
  let buf;
  try { buf = fs.readFileSync(f); } catch (_) { tally.unreadable++; continue; }
  if (buf.length > MAX_BYTES || buf.length < 16) { tally.unreadable++; continue; }
  tally.files++;
  const text = L.lfNormalize(textOf(buf));
  let formatTag = 'plaintext';
  try {
    const R = L.RendererRegistry;
    const ctx = R.makeContext({ name: path.basename(f) }, buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
    const hit = R.detect(ctx);
    const id = hit && hit.id ? hit.id : 'plaintext';
    formatTag = id === 'plaintext' ? (R._sniffScriptKind(ctx) || 'plaintext') : id;
  } catch (_) { /* best effort, as on the page */ }
  const det = new L.EncodedContentDetector();
  let cands = [];
  try { cands = det._findJScriptObfuscationCandidates(text, { formatTag, keepAll: true }) || []; } catch (e) { cands = []; }
  const row = { f, formatTag, ran: cands.length > 0 };
  if (!cands.length) { tally.turnedAway++; if (out !== null) fs.writeSync(out, JSON.stringify(row) + '\n'); continue; }
  tally.ran++;
  // A page's script blocks are one script: their counts are added up.
  let dropped = 0;
  const why = new Map(), calls = new Map();
  for (const c of cands) {
    const k = c.counts || {};
    dropped += k.dropped || 0;
    for (const [w, n] of k.droppedWhy || []) inc(why, w, n);
    if (c.stopped) row.stopped = c.stopped;
    if (k.loopsCut) row.loopsCut = (row.loopsCut || 0) + k.loopsCut;
  }
  // The calls not followed are the run's (one run for all of a page's
  // blocks): read once.
  for (const [n, c] of (cands[0].counts && cands[0].counts.notModeled) || []) calls.set(n, c);
  if (dropped) tally.withDrops++;
  if (row.stopped) inc(tally.stopped, row.stopped.replace(/[\d,]{4,}/g, 'N'));
  if (row.loopsCut) tally.loopsCut++;
  for (const [w, n] of why) { inc(tally.droppedFiles, w); inc(tally.droppedStmts, w, n); }
  for (const [n, c] of calls) { inc(tally.callFiles, n); inc(tally.callCount, n, c); }
  row.dropped = dropped;
  row.droppedWhy = Array.from(why);
  row.notModeled = Array.from(calls);
  if (out !== null) fs.writeSync(out, JSON.stringify(row) + '\n');
}

const top = (files_, count, k) => Array.from(files_).sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, k).map(([n, f]) => [n, f, count.get(n)]);
console.log('files read ' + tally.files + ' (unreadable or over ' + (MAX_BYTES >> 20) + ' MiB: ' + tally.unreadable + ')');
console.log('evaluated ' + tally.ran + ', turned away by the gate (not JavaScript, size) ' + tally.turnedAway);
console.log('with a dropped statement ' + tally.withDrops + ', with a loop cut short ' + tally.loopsCut);
if (tally.stopped.size) console.log('stopped: ' + Array.from(tally.stopped).map(([k, n]) => k + ' ' + n).join('; '));
console.log('\nstatements dropped, by why (files / statements)');
for (const [w, nf, ns] of top(tally.droppedFiles, tally.droppedStmts, TOP)) console.log('  ' + String(nf).padStart(6) + ' ' + String(ns).padStart(8) + '  ' + JSON.stringify(w).slice(1, -1));
console.log('\ncalls not followed, by name (files / calls)');
for (const [n, nf, nc] of top(tally.callFiles, tally.callCount, TOP)) console.log('  ' + String(nf).padStart(6) + ' ' + String(nc).padStart(8) + '  ' + JSON.stringify(n).slice(1, -1));
if (out !== null) fs.closeSync(out);
