#!/usr/bin/env node
'use strict';
// codec_check.js ORACLE.jsonl... [--max-window BYTES] [--verbose]
//
// Decodes every stream `codec_oracle.py` found with Loupe's codecs
// (src/codecs/) and compares: the SHA-256 of what liblzma or libbzip2
// decoded when the row has one, otherwise the CRC32s the 7z archive gives
// for the folder or its files. Rows: alone, xz, bz2, zip-lzma, zip-xz,
// zip-bzip2, 7z-coder (one LZMA / LZMA2 / BZip2 coder alone), 7z-folder
// (the whole coder graph: filters, BCJ2).
// A folder with a coder the codecs do not have (Deflate is added here
// through pako, only to check the filters behind it) is counted as
// unsupported, with the method named. Prints one line per row that is not
// equal and a table of totals. Read-only.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { loadModules } = require('../../tests/helpers/load-bundle.js');

const args = process.argv.slice(2);
let maxWindow = 0, verbose = false;
const files = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--max-window') maxWindow = +args[++i];
  else if (args[i] === '--verbose') verbose = true;
  else files.push(args[i]);
}

const ctx = loadModules(['vendor/pako.min.js', 'src/constants.js', 'src/codecs/codec-budget.js', 'src/codecs/lzma.js',
  'src/codecs/filters.js', 'src/codecs/xz.js', 'src/codecs/bzip2.js', 'src/codecs/sevenz-folder.js'],
{ expose: ['pako', 'Codecs', 'CodecBudget', 'Lzma', 'Filters', 'Xz', 'Bzip2', 'SevenZFolder'] });
const { Codecs, Lzma, Xz, Bzip2, SevenZFolder } = ctx;

const cache = new Map();
const fileBytes = (f) => {
  if (!cache.has(f)) { cache.clear(); const b = fs.readFileSync(f); cache.set(f, new Uint8Array(b.buffer, b.byteOffset, b.length)); }
  return cache.get(f);
};
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const hexBytes = (h) => new Uint8Array(Buffer.from(h || '', 'hex'));

// Deflate for the check only (a 7z folder's first coder before a filter).
const deflate = (inputs, props, outSize) => {
  const out = ctx.pako.inflateRaw(inputs[0] instanceof Uint8Array ? inputs[0] : Codecs.readAll(inputs[0], 1 << 30).bytes);
  return new Codecs.BytesStream(outSize >= 0 ? out.subarray(0, outSize) : out);
};

function opts() {
  const o = { budget: new ctx.CodecBudget(4 * 1024 * 1024 * 1024), coders: { Deflate: deflate } };
  if (maxWindow) o.maxWindow = maxWindow;
  return o;
}

function drain(stream) {
  const h = crypto.createHash('sha256');
  const parts = [];
  let n = 0, c;
  const keep = [];
  while ((c = stream.read(1 << 20)) !== null) { h.update(c); n += c.length; if (keep) parts.push(c); }
  return { size: n, sha256: h.digest('hex'), error: stream.error, parts };
}

function crcCheck(parts, subs, folderCrc) {
  const all = Buffer.concat(parts.map((p) => Buffer.from(p.buffer, p.byteOffset, p.length)));
  if (subs && subs.length) {
    let off = 0;
    for (const [size, crc] of subs) {
      if (crc !== null && Codecs.crc32(all, off, off + size) !== crc) return false;
      off += size;
    }
    return true;
  }
  if (folderCrc !== null && folderCrc !== undefined) return Codecs.crc32(all) === folderCrc;
  return null;
}

const totals = {};
const bump = (k, r) => { totals[k] = totals[k] || {}; totals[k][r] = (totals[k][r] || 0) + 1; };

for (const f of files) {
  for (const line of fs.readFileSync(f, 'utf8').split('\n')) {
    if (!line) continue;
    const row = JSON.parse(line);
    if (row.kind === '7z-archive') continue;
    const key = row.kind + (row.role ? '/' + row.role : '');
    const b = fileBytes(row.file);
    let stream;
    if (row.kind === 'alone') stream = Lzma.alone(b, opts());
    else if (row.kind === 'xz') stream = Xz.decoder(b, opts());
    else if (row.kind === 'bz2') stream = Bzip2.decoder(b, opts());
    else if (row.kind === 'zip-bzip2') stream = Bzip2.decoder(b.subarray(row.off, row.off + row.len), opts());
    else if (row.kind === 'zip-xz') stream = Xz.decoder(b.subarray(row.off, row.off + row.len), opts());
    else if (row.kind === 'zip-lzma') {
      // The EOS flag (bit 1) says an end marker follows; the size is known either way.
      stream = Lzma.raw(b.subarray(row.off, row.off + row.len), { props: hexBytes(row.props), outSize: row.outSize }, opts());
    } else if (row.kind === '7z-coder') {
      const input = b.subarray(row.off, row.off + row.len);
      if (row.id === '040202') stream = Bzip2.decoder(input, opts());
      else if (row.id === '030101') stream = Lzma.raw(input, { props: hexBytes(row.props), outSize: row.outSize }, opts());
      else stream = Lzma.lzma2(input, { dictProp: hexBytes(row.props)[0], outSize: row.outSize }, opts());
    } else if (row.kind === '7z-folder') {
      const folder = {
        coders: row.coders.map((c) => ({ id: c.id, props: hexBytes(c.props), nIn: c.nIn, nOut: c.nOut })),
        bindPairs: row.bindPairs, packed: row.packed, unpackSizes: row.unpackSizes,
      };
      const packs = row.packs.map(([o, l]) => b.subarray(o, o + l));
      stream = SevenZFolder.open(folder, packs, opts());
    } else continue;
    const t0 = process.hrtime.bigint();
    const got = drain(stream);
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    let result, how = '';
    if (got.error && got.error.code === 'unsupported') {
      result = 'unsupported';
      how = got.error.method || got.error.message;
    } else if (row.expect) {
      result = got.size === row.expect.size && got.sha256 === row.expect.sha256 && !got.error ? 'equal' : 'DIFFERENT';
      if (result === 'equal' && row.trailing !== undefined && stream.trailing !== row.trailing) result = 'DIFFERENT';
      how = /bz/.test(row.kind) || row.id === '040202' ? 'libbzip2' : 'liblzma';
    } else if (row.kind === '7z-folder') {
      const ok = got.error ? false : crcCheck(got.parts, row.subs, row.crc);
      result = ok === null ? 'no oracle' : (ok ? 'equal' : 'DIFFERENT');
      how = ok === null ? '' : '7z CRC';
    } else {
      result = row.pyError ? 'liblzma fails' : 'no oracle';
      if (row.pyError && got.error) result = 'both stop';
    }
    bump(key, result + (how && result === 'equal' ? ' (' + how + ')' : ''));
    if (verbose || (result !== 'equal' && result !== 'unsupported')) {
      console.log([result, key, path.basename(row.file) + (row.folder !== undefined ? '#' + row.folder : '') + (row.entry ? ':' + row.entry : ''),
        `${got.size} bytes, ${ms.toFixed(1)} ms`, got.error ? got.error.code + ': ' + got.error.message : '',
        row.pyError ? 'oracle: ' + row.pyError : '', how].filter(Boolean).join('\t'));
    } else if (result === 'unsupported') {
      bump('unsupported methods', how);
    }
  }
}
console.log('\n| Rows | Result | Count |\n|---|---|---|');
for (const k of Object.keys(totals).sort()) {
  for (const r of Object.keys(totals[k]).sort()) console.log(`| ${k} | ${r} | ${totals[k][r]} |`);
}
