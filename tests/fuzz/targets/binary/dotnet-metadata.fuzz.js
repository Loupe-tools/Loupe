'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/dotnet-metadata.fuzz.js
//
// Fuzz the .NET metadata reader and what is built on it:
// `DotnetAssembly.analyse` over a managed PE (`DotnetMetadata.read`: the
// metadata root, stream headers, heaps, table row counts and column widths,
// coded indexes, custom attribute blobs, method bodies and their IL;
// `DotnetResources`: `.resources` containers, serialized objects, Costura
// names), then `innerFiles` (every member read) and `text`, and
// `DotnetAssembly.host` (the apphost bundle marker and manifest). Every
// count, offset, length, token and index in those comes from the file.
// The PE headers are read with the test helper's minimal reader, so a
// mutation that breaks them still reaches the metadata when the CLR header
// survives.
// ════════════════════════════════════════════════════════════════════════════

const { defineFuzzTarget } = require('../../helpers/harness.js');
const { loadSeeds } = require('../../helpers/seed-corpus.js');
const { peInfo } = require('../../../helpers/dotnet-dump.js');
const B = require('../../../helpers/dotnet-builder.js');

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js',
    'src/binary-overlay.js',
    'src/inner-files.js',
    'vendor/pako.min.js',
    'src/decompressor.js',
    'src/renderers/dotnet-metadata.js',
    'src/renderers/dotnet-resources.js',
    'src/renderers/dotnet-assembly.js',
  ],
  expose: ['DotnetMetadata', 'DotnetResources', 'DotnetAssembly'],

  maxBytes: 1024 * 1024,
  perIterBudgetMs: 5_000,

  async onIteration(ctx, data) {
    const { DotnetMetadata, DotnetAssembly, DotnetResources } = ctx;
    if (!DotnetAssembly) throw new Error('harness: DotnetAssembly not exposed');
    const b = data instanceof Uint8Array ? data : new Uint8Array(data);
    // A bare metadata root (the builder's seeds) or a PE.
    if (b.length >= 4 && b[0] === 0x42 && b[1] === 0x53 && b[2] === 0x4A && b[3] === 0x42) {
      const md = DotnetMetadata.read(b, { offset: 0, size: b.length });
      if (md) { md.userStrings(1000, 1 << 20); md.scanIL({ maxBytes: 1 << 20 }); }
      return;
    }
    if (DotnetResources.isResources(b)) {
      const r = DotnetResources.readResources(b);
      if (!r || !Array.isArray(r.entries)) throw new Error('invariant: readResources result malformed');
      return;
    }
    let info = null;
    try { info = peInfo(b); } catch (_) { info = null; }
    DotnetAssembly.host(b);
    if (!info || !info.clr) return;
    const c = info.clr;
    const clr = { cb: 72, metadataRva: c.mdRva, metadataSize: c.mdSize, flags: c.flags, hasNativeEntryPoint: !!(c.flags & 0x10),
      entryPointToken: c.ep, resourcesRva: c.resRva, resourcesSize: c.resSize };
    const rva = (r) => { const o = info.rvaToOffset(r); return o >= 0 && o < b.length ? o : -1; };
    const dn = DotnetAssembly.analyse(b, clr, rva);
    if (!dn || typeof dn.ok !== 'boolean' || !Array.isArray(dn.problems)) throw new Error('invariant: analyse result malformed');
    for (const m of DotnetAssembly.innerFiles(dn, b)) {
      const out = await m.read();
      if (out !== null && !(out instanceof Uint8Array || ArrayBuffer.isView(out))) throw new Error('invariant: a member read returned ' + typeof out);
    }
    if (typeof DotnetAssembly.text(dn) !== 'string') throw new Error('invariant: text is not a string');
  },
});

// The example assemblies, a hand-made metadata root and `.resources`.
const seeds = loadSeeds({ dirs: ['pe'], extensions: ['exe', 'dll'], perFileMaxBytes: 64 * 1024, totalMaxBytes: 256 * 1024, maxSeeds: 8 })
  .filter(b => b.includes(Buffer.from('BSJB')));
seeds.push(Buffer.from(B.metadataRoot({ userStrings: ['http://198.51.100.1/x', 'abc'], typeRows: 2 })));
seeds.push(Buffer.from(B.resourcesFile([{ name: 'a', string: 'text' }, { name: 'b', bytes: [0x4D, 0x5A, 0, 0] }])));

module.exports = { fuzz, seeds, name: 'dotnet-metadata' };
