#!/usr/bin/env node
// compare.js <ref.jsonl>... [--only kind] [--show N] [--out diffs.jsonl] [--json summary.json]
// Reads each assembly named in ref.jsonl (RefReader output) with Loupe's
// src/renderers/dotnet-*.js and compares fact by fact. Prints, per fact
// kind, how many assemblies are identical, and the first differences.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const REPO = process.env.LOUPE_REPO || path.resolve(__dirname, '..', '..', '..');
const args = process.argv.slice(2);
const refPaths = [];
let show = 3, only = null, outPath = null;
let jsonOut = null;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--json') jsonOut = args[++i];
  else if (!args[i].startsWith('--')) refPaths.push(args[i]);
  else if (args[i] === '--show') show = +args[++i];
  else if (args[i] === '--only') only = args[++i];
  else if (args[i] === '--out') outPath = args[++i];
}
const ctx = { console, TextDecoder, TextEncoder, Uint8Array, DataView, BigInt, Map, Set };
vm.createContext(ctx);
const files = ['src/renderers/dotnet-metadata.js', 'src/renderers/dotnet-resources.js'].filter(f => fs.existsSync(path.join(REPO, f)));
vm.runInContext(files.map(f => fs.readFileSync(path.join(REPO, f), 'utf8')).join('\n;\n')
  + '\n;this.DotnetMetadata = DotnetMetadata; this.DotnetResources = (typeof DotnetResources !== "undefined") ? DotnetResources : null;', ctx);
const DM = ctx.DotnetMetadata;
const DR = ctx.DotnetResources;

const { dump: dumpBytes, peInfo } = require(path.join(REPO, 'tests', 'helpers', 'dotnet-dump.js'));
const dump = (file) => dumpBytes(new Uint8Array(fs.readFileSync(file)), { DotnetMetadata: DM, DotnetResources: DR });

const norm = (x) => JSON.stringify(x, (k, v) => (v === undefined ? undefined : v));
const KINDS = {
  tables: (r, l) => [norm(r.rows), norm(l.rows)],
  heaps: (r, l) => [norm(r.heaps), norm(l.heaps)],
  identity: (r, l) => [norm({ v: r.mdVersion, m: r.module, a: r.assembly && { ...r.assembly } }), norm({ v: l.mdVersion, m: l.module, a: l.assembly && (({ token, ...rest }) => rest)(l.assembly) })],
  assemblyRefs: (r, l) => [norm(r.assemblyRefs), norm(l.assemblyRefs)],
  typeDefs: (r, l) => [norm(r.typeDefs), norm(l.typeDefs)],
  methods: (r, l) => [norm(r.methods), norm(l.methods)],
  fields: (r, l) => [norm(r.fields), norm(l.fields)],
  typeRefs: (r, l) => [norm(r.typeRefs), norm(l.typeRefs)],
  memberRefs: (r, l) => [norm(r.memberRefs), norm(l.memberRefs)],
  moduleRefs: (r, l) => [norm(r.moduleRefs), norm(l.moduleRefs)],
  pinvoke: (r, l) => [norm(r.pinvoke), norm(l.pinvoke)],
  entryPoint: (r, l) => [norm([r.entryToken, r.entryPoint || null]), norm([l.entryToken, l.entryPoint || null])],
  attributes: (r, l) => [norm(r.attributes.map(a => ({ parent: a.parent, type: a.type, args: a.args === undefined ? null : a.args }))), norm(l.attributes)],
  userStrings: (r, l) => [norm(r.userStrings), norm(l.userStrings)],
  il: (r, l) => [norm(r.il.filter(x => !x.error).map(x => ({ m: x.m, calls: x.calls, strings: x.strings }))), norm(l.il.filter(x => !(r.il.find(y => y.m === x.m) || {}).error))],
  resources: (r, l) => [norm(r.resources), norm(l.resources)],
  dotResources: (r, l) => [norm((r.dotResources || []).map(d => ({ resource: d.resource, entries: d.entries && d.entries.slice().sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)), error: d.error }))),
    norm((l.dotResources || []).map(d => ({ resource: d.resource, entries: d.entries && d.entries.slice().sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) })))],
};

function firstDiff(a, b) {
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  return { at: i, ref: a.slice(Math.max(0, i - 80), i + 120), loupe: b.slice(Math.max(0, i - 80), i + 120) };
}

let stats = {};
if (jsonOut && fs.existsSync(jsonOut)) stats = JSON.parse(fs.readFileSync(jsonOut, 'utf8'));
const lines = [];
for (const rp of refPaths) for (const l of fs.readFileSync(rp, 'utf8').split('\n')) if (l) lines.push(l);
let managed = 0, total = 0, errs = 0;
const outFd = outPath ? fs.openSync(outPath, 'w') : null;
const slow = [];
for (const line of lines) {
  let ref;
  try { ref = JSON.parse(line); } catch (e) { continue; }
  total++;
  if (ref.error || !ref.managed) continue;
  managed++;
  let mine;
  const t0 = Date.now();
  try { mine = dump(ref.file); } catch (e) { errs++; console.log('THROW', ref.file, e.stack.split('\n').slice(0, 3).join(' | ')); continue; }
  slow.push([Date.now() - t0, ref.file]);
  for (const k of Object.keys(KINDS)) {
    if (only && k !== only) continue;
    const s = stats[k] || (stats[k] = { same: 0, diff: 0, ex: [], files: [] });
    let a, bb;
    try { [a, bb] = KINDS[k](ref, mine); } catch (e) { a = 'x'; bb = 'err ' + e.message; }
    if (a === bb) s.same++;
    else {
      s.diff++;
      if (s.ex.length < show) s.ex.push({ file: ref.file, ...firstDiff(a, bb) });
      if (s.files) s.files.push(ref.file);
      if (outFd !== null) fs.writeSync(outFd, JSON.stringify({ kind: k, file: ref.file }) + '\n');
    }
  }
}
if (jsonOut) { for (const s of Object.values(stats)) s.ex = s.ex.slice(0, 6); fs.writeFileSync(jsonOut, JSON.stringify(stats)); }
console.log(`assemblies: ${total} lines, ${managed} managed, ${errs} threw`);
for (const [k, s] of Object.entries(stats)) {
  console.log(`${k.padEnd(14)} ${s.same}/${s.same + s.diff} identical`);
  for (const e of s.ex) console.log(`   ${e.file}\n     ref:   ${e.ref}\n     loupe: ${e.loupe}`);
}
slow.sort((a, b) => b[0] - a[0]);
console.log('slowest:', slow.slice(0, 5).map(x => x[0] + 'ms ' + path.basename(x[1])).join(', '));
