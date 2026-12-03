#!/usr/bin/env node
// extract.js <program> <outdir> — what Loupe lists inside a Python-packed
// program (PythonPacked.innerFiles), written out file by file, with
// <outdir>/loupe-listing.json: the archive's members (name, type, sizes)
// and the PYZ's modules, as Loupe read them. dump.py then reads every
// .pyc with CPython; compare.js holds Loupe's reader to that.
'use strict';
const fs = require('fs');
const path = require('path');
const { ctx } = require('./loupe-load.js');
const [file, outDir] = process.argv.slice(2);
if (!file || !outDir) { console.error('usage: extract.js <program> <outdir>'); process.exit(2); }
const b = new Uint8Array(fs.readFileSync(file));
const fmt = b[0] === 0x4D ? 'pe' : b[0] === 0x7F ? 'elf' : 'macho';
const m = ctx.PythonPacked.analyse(b, { format: fmt });
if (!m) { console.error('not a Python-packed program Loupe reads'); process.exit(1); }
const members = ctx.PythonPacked.innerFiles(m, b, { max: 1e7 });
fs.mkdirSync(outDir, { recursive: true });
const written = [];
for (const e of members) {
  if (e.skip) continue;
  const d = e.read();
  if (!d) { written.push({ path: e.path, unreadable: true }); continue; }
  const p = path.join(outDir, 'members', e.path);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, d);
  written.push({ path: e.path, size: d.length });
}
fs.writeFileSync(path.join(outDir, 'loupe-listing.json'), JSON.stringify({
  file, packer: m.packer, version: m.version, python: m.python,
  entries: m.entries.map(e => [e.name, e.type, e.stored, e.size, e.compressed ? 1 : 0]),
  pyz: m.pyz ? { name: m.pyz.name, magic: m.pyz.magic, encrypted: m.pyz.encrypted, cipher: m.pyz.cipher, modules: m.pyz.modules.map(x => [x.name, x.kind, x.offset, x.length]) } : null,
  members: written,
}));
console.log(written.length + ' members written to ' + outDir);
