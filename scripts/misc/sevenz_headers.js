#!/usr/bin/env node
'use strict';
// sevenz_headers.js ORACLE.jsonl... — how many 7-Zip archives with an
// encoded header the 7z renderer lists, through its own `_parse`.
//
// Reads the `7z-archive` rows `codec_oracle.py` wrote (file, offset of the
// archive in it, plain / encoded header, the header's SHA-256 as liblzma
// decodes it) and runs `SevenZRenderer._parse` on the archive's bytes, as
// the renderer does when the file is opened. Prints one line per encoded
// header and the totals. Loads whichever LZMA decoder the checkout has.
// Read-only.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { loadModules } = require('../../tests/helpers/load-bundle.js');

const ROOT = path.resolve(__dirname, '..', '..');
const has = (p) => fs.existsSync(path.join(ROOT, p));
const mods = ['src/constants.js'];
if (has('vendor/lzma-d-min.js')) mods.push('vendor/lzma-d-min.js');
for (const f of ['src/codecs/codec-budget.js', 'src/codecs/lzma.js', 'src/codecs/filters.js', 'src/codecs/xz.js', 'src/codecs/bzip2.js', 'src/codecs/inflate.js', 'src/codecs/sevenz-folder.js']) {
  if (has(f)) mods.push(f);
}
mods.push('src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js');
const ctx = loadModules(mods, { expose: ['SevenZRenderer'] });

const rows = [];
for (const f of process.argv.slice(2)) {
  for (const l of fs.readFileSync(f, 'utf8').split('\n')) {
    if (!l) continue;
    const r = JSON.parse(l);
    if (r.kind === '7z-archive' && r.header === 'encoded') rows.push(r);
  }
}
let decoded = 0, same = 0;
for (const r of rows) {
  const b = fs.readFileSync(r.file);
  const bytes = new Uint8Array(b.buffer, b.byteOffset + r.archive, b.length - r.archive);
  const t0 = process.hrtime.bigint();
  let parsed, err = '';
  try { parsed = new ctx.SevenZRenderer()._parse(bytes); } catch (e) { err = e.message; }
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  const ok = !!(parsed && parsed.encodedHeader && !parsed.encodedHeaderDecodeError && parsed.files.length);
  if (ok) decoded++;
  let match = '';
  if (parsed && parsed._headerBytes && r.headerSha256) {
    match = crypto.createHash('sha256').update(parsed._headerBytes).digest('hex') === r.headerSha256 ? 'same' : 'DIFFERENT';
    if (match === 'same') same++;
  }
  console.log([ok ? 'decoded' : 'not decoded', parsed ? parsed.files.length + ' files' : '-', ms.toFixed(1) + ' ms', match,
    path.basename(r.file) + '@' + r.archive, err || (parsed && parsed.encodedHeaderDecodeError) || ''].join('\t'));
}
console.log(`encoded headers: ${rows.length}, decoded and listed: ${decoded}` + (same ? `, bytes equal to liblzma: ${same}` : ''));
