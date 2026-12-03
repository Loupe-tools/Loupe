'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/zip-recover.fuzz.js
//
// Fuzz `ZipRecover` (src/zip-recover.js): `read` (end record, Zip64 record,
// central directory, local headers, data descriptors, the gap scan for
// unlisted entries, the split into other archives), `build` (the rebuilt
// archive, with the readable part of a cut entry inflated) and
// `forOwnInflater` (every deflate stream checked), the walk a streaming
// reader makes and a second central directory. Every count, size and
// offset comes from the file. Invariants: a rebuilt archive is never much
// larger than the file (overlapping entries are copied once; what is
// inflated is capped), every finding is a known key at a known severity,
// and another archive or an unlisted entry is never one of the archive's.
// ════════════════════════════════════════════════════════════════════════════

const { defineFuzzTarget } = require('../../helpers/harness.js');
const { loadSeeds } = require('../../helpers/seed-corpus.js');

const KEYS = new Set(['damaged', 'unreadable', 'prefix', 'trailing', 'concatenated', 'hidden', 'name-mismatch',
  'header-mismatch', 'duplicate', 'duplicate-same', 'overlap', 'stream', 'directory', 'unicode-name']);
const SEV = new Set(['info', 'medium']);

const fuzz = defineFuzzTarget({
  modules: [
    'vendor/pako.min.js',
    'src/constants.js',
    'src/decompressor.js',
    'src/zip-recover.js',
  ],
  expose: ['ZipRecover'],

  maxBytes: 2 * 1024 * 1024,
  perIterBudgetMs: 5_000,

  onIteration(ctx, data) {
    const { ZipRecover } = ctx;
    if (!ZipRecover) throw new Error('harness: ZipRecover not exposed');
    const r = ZipRecover.read(data);
    if (r === null) return;
    if (!Array.isArray(r.entries) || !Array.isArray(r.issues) || !Array.isArray(r.views)) throw new Error('invariant: read() result malformed');
    for (const i of r.issues) {
      if (!KEYS.has(i.key) || !SEV.has(i.severity) || typeof i.text !== 'string') throw new Error('invariant: issue ' + JSON.stringify(i));
    }
    // Another archive and unlisted entries are outside the archive; the
    // other copies of a duplicated name are in it (JSZip keeps the last).
    const own = new Set(r.entries);
    for (const v of r.views) {
      if (v.kind === 'shadowed') continue;
      for (const x of v.entries) if (own.has(x)) throw new Error('invariant: a view holds an entry of the archive');
    }
    // Copies at most the file's bytes once, plus headers and what is
    // inflated of cut entries (at most INNER_MAX_FILE_BYTES each).
    const cap = data.length + r.entries.length * (76 + 4096) + 64 * 1024 * 1024 + 22;
    const out = ZipRecover.build(data, r.entries);
    if (out && out.length > cap) throw new Error(`invariant: rebuilt ${out.length} bytes from ${data.length}`);
    for (const v of r.views) {
      const vb = ZipRecover.build(data, v.entries);
      if (vb && vb.length > cap) throw new Error('invariant: view rebuilt too large');
    }
    const own2 = ZipRecover.forOwnInflater(data);
    if (own2 && own2.bytes && own2.bytes.length > cap) throw new Error('invariant: forOwnInflater too large');
  },
});

// The example archives, and damaged / ambiguous ones built from them.
const seeds = loadSeeds({ dirs: ['archives', 'office', 'java'], extensions: ['zip', 'docm', 'docx', 'xlsx', 'xlsm', 'jar'], perFileMaxBytes: 128 * 1024, totalMaxBytes: 1024 * 1024, maxSeeds: 12 });
{
  const Z = require('../../../helpers/zip-damage.js');
  const a = Z.zip([['readme.txt', 'hello'], ['b/c.txt', 'x'.repeat(3000), { descriptor: true }]]);
  seeds.push(Z.cut(a, a.length - 40), Z.zeroCentral(a), Z.dropEnd(a), Buffer.concat([a, a]),
    Z.prepend(a, Buffer.from('#!/bin/sh\nexit 0\n')), Z.hideEntry(a, 'hidden.txt', 'h'),
    Z.breakDeflate(a, 'b/c.txt'), Z.zip([['z.txt', 'z']], { zip64: true }),
    // An entry whose deflate stream ends inside the size the directory
    // gives, with an unlisted one behind it (what streaming readers read).
    Z.forge([{ name: 'r.txt', data: 'notes', flags: 8, after: Z.forgeLocal({ name: 'h.txt', data: 'hidden' }).bytes, ccsize: 200 }]),
    Z.forge([{ name: './a.txt', data: 'one' }, { name: 'a.txt', data: 'two', cextra: Z.unicodePath('a.txt', 'a.vbs') }]));
}

module.exports = { fuzz, seeds, name: 'zip-recover' };
