'use strict';
// ════════════════════════════════════════════════════════════════════════════
// inno-builder.js — Inno Setup installers built byte by byte for the tests
// of the Inno Setup installer reader (tests/unit/inno-installer.test.js),
// in any release's layout (src/renderers/inno-layouts.js, generated from
// Inno Setup's own Shared.Struct.pas): a program (tests/helpers/
// pe-builder.js) whose RCDATA 11111 holds the loader's offset table, then
// past its image the files' chunks, the setup data and the Setup program,
// laid out as Inno Setup's compiler lays them out. No Inno Setup compiler
// runs here: what this writes is what the reader is compared with, and the
// real installers of the measure (innoextract's oracle) are what holds the
// two to Inno Setup's own reading.
//
//   build(L, spec) → { bytes, overlayAt, off0, off1, offExe, parts }
//     L      INNO_LAYOUTS (the loaded module's)
//     spec   { id, header: { strings, fields }, entries: { files: [...],
//              run: [...], registry: [...], … each { s: { name: value },
//              f: { field: value } } }, locations: [{ chunk, sub, size,
//              filter, sum }], chunks: [{ method: 'stored' | 'zlib' |
//              'raw' (bytes as given), data }], code (IFPS bytes),
//              program (bytes), images (count a set), dlls ([bytes]),
//              table: 1 | 2, encryption: 'none' | 'files' | 'full',
//              lzma: (bytes, 'lzma1' | 'lzma2') → bytes, a compressor (the
//              setup data's blocks are then LZMA1 as Inno writes them, and
//              a chunk may be 'lzma2'; without it blocks are stored) }
//
//   record(R, values, wide)   one record's bytes.
//   block(data, wide64)       a compressed-block framing (stored).
//   ifps(spec)                a compiled Pascal Script (IFPS) image.
//   encodeCalls(buf, block)   Inno's call-instruction filter, encoding.
// ════════════════════════════════════════════════════════════════════════════

const zlib = require('node:zlib');
const crypto = require('node:crypto');
const P = require('./pe-builder.js');

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1); t[n] = c >>> 0; }
  return t;
})();
function crc32(b, s, e) {
  let c = 0xFFFFFFFF;
  for (let i = s || 0; i < (e === undefined ? b.length : e); i++) c = CRC_TABLE[(c ^ b[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

const verNum = (s) => { const m = /^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?$/.exec(s); return m ? ((+m[1] << 24) | (+m[2] << 16) | (+m[3] << 8) | +(m[4] || 0)) >>> 0 : 0; };
const V = (a, b, c) => ((a << 24) | (b << 16) | (c << 8)) >>> 0;

function layout(L, id, which) {
  const refs = L.ids[id];
  if (!refs) throw new Error('no layout for ' + id);
  const ref = refs[which || 0];
  const lay = L.layouts[ref.layout];
  const rec = (name) => {
    if (!Object.prototype.hasOwnProperty.call(lay, name)) return null;
    const r = L.records[lay[name]];
    const f = new Map();
    for (const [n, off, size, kind, list] of r[3]) f.set(n, { off, size, kind, names: list >= 0 ? L.lists[list] : null });
    return { strings: L.lists[r[0]], ansi: L.lists[r[1]], size: r[2], f };
  };
  return { rec, ver: verNum(ref.releases[0]), unicode: !!ref.unicode, releases: ref.releases };
}

function u32(n) { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; }
function i32(n) { const b = Buffer.alloc(4); b.writeInt32LE(n | 0); return b; }

// One record: its Strings (UTF-16LE in a Unicode build), AnsiStrings, then
// its fixed fields, those `values.f` names set (a number, an enumeration
// member's name, a set's members' names).
function record(R, values, wide) {
  const v = values || {};
  const s = v.s || {};
  const parts = [];
  for (const name of R.strings) {
    const val = s[name];
    const raw = Buffer.isBuffer(val) ? val : Buffer.from(val === undefined ? '' : String(val), wide ? 'utf16le' : 'latin1');
    parts.push(v.lens && v.lens[name] !== undefined ? u32(v.lens[name]) : u32(raw.length), raw);
  }
  for (const name of R.ansi) {
    const val = (v.a || {})[name];
    const raw = Buffer.isBuffer(val) ? val : Buffer.from(val === undefined ? '' : String(val), 'latin1');
    parts.push(v.lens && v.lens[name] !== undefined ? u32(v.lens[name]) : u32(raw.length), raw);
  }
  const fixed = Buffer.alloc(R.size);
  for (const [name, val] of Object.entries(v.f || {})) {
    const f = R.f.get(name);
    if (!f) continue;
    if (f.kind === 'enum') { const k = typeof val === 'number' ? val : f.names.indexOf(val); fixed[f.off] = k < 0 ? 0 : k; continue; }
    if (f.kind === 'set') {
      // A member by its name, or by its name without its prefix
      // ('ChunkCompressed' for foChunkCompressed and floChunkCompressed).
      for (const n of val) {
        const k = typeof n === 'number' ? n : f.names.findIndex(x => x === n || x.replace(/^[a-z]+/, '') === n);
        if (k >= 0) fixed[f.off + (k >> 3)] |= 1 << (k & 7);
      }
      continue;
    }
    if (Buffer.isBuffer(val)) { val.copy(fixed, f.off, 0, f.size); continue; }
    if (f.size === 1) fixed[f.off] = val & 0xFF;
    else if (f.size === 2) fixed.writeUInt16LE(val & 0xFFFF, f.off);
    else if (f.size === 4) fixed.writeUInt32LE(val >>> 0, f.off);
    else if (f.size === 8) fixed.writeBigUInt64LE(BigInt(val), f.off);
  }
  parts.push(fixed);
  return Buffer.concat(parts);
}

// A compressed block's framing (Compression.Base.pas): a CRC of its
// header, its stored size (64-bit from 6.7.0), stored (not compressed),
// then 4,096-byte chunks each after its CRC.
function block(data0, wide64, o) {
  const opts = o || {};
  const data = opts.lzma ? opts.lzma(data0, 'lzma1') : data0;
  if (opts.lzma) opts.compressed = true;
  const chunks = [];
  for (let p = 0; p < data.length; p += 4096) {
    const c = data.subarray(p, Math.min(data.length, p + 4096));
    chunks.push(u32(opts.badChunk === chunks.length ? crc32(c) ^ 1 : crc32(c)), c);
  }
  const body = Buffer.concat(chunks);
  const hdr = Buffer.alloc(wide64 ? 9 : 5);
  if (wide64) hdr.writeBigUInt64LE(BigInt(opts.storedSize !== undefined ? opts.storedSize : body.length), 0);
  else hdr.writeUInt32LE(opts.storedSize !== undefined ? opts.storedSize : body.length, 0);
  hdr[hdr.length - 1] = opts.compressed ? 1 : 0;
  return Buffer.concat([u32(opts.badHeader ? crc32(hdr) ^ 1 : crc32(hdr)), hdr, body]);
}

// Inno's call-instruction filter, encoding (TransformCallInstructions with
// Encode = True), over each `blk` bytes (0: the whole buffer).
function encodeCalls(buf, blk) {
  const b = Buffer.from(buf);
  const step = blk > 0 ? blk : b.length;
  for (let base = 0; base < b.length; base += step) {
    const size = Math.min(step, b.length - base);
    if (size < 5) continue;
    let i = 0;
    while (i < size - 4) {
      if (b[base + i] === 0xE8 || b[base + i] === 0xE9) {
        i++;
        const a = base + i;
        if (b[a + 3] === 0x00 || b[a + 3] === 0xFF) {
          const addr = (base + i + 4) & 0xFFFFFF;
          let rel = b[a] | (b[a + 1] << 8) | (b[a + 2] << 16);
          if (rel & 0x800000) b[a + 3] = ~b[a + 3] & 0xFF;
          rel = (rel + addr) & 0xFFFFFF;
          b[a] = rel & 0xFF; b[a + 1] = (rel >> 8) & 0xFF; b[a + 2] = (rel >> 16) & 0xFF;
        }
        i += 4;
      } else i++;
    }
  }
  return b;
}

// The loader's offset table (RCDATA 11111): version 1 (32-bit offsets) or
// 2 (64-bit, from 6.5.0), its CRC.
function table(v, t) {
  if (v === 1) {
    const b = Buffer.alloc(44);
    Buffer.from([0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A]).copy(b, 0);
    b.writeUInt32LE(1, 12); b.writeUInt32LE(t.total, 16); b.writeUInt32LE(t.offExe, 20); b.writeUInt32LE(t.sizeExe, 24);
    b.writeUInt32LE(t.crcExe >>> 0, 28); b.writeUInt32LE(t.off0, 32); b.writeUInt32LE(t.off1, 36);
    b.writeUInt32LE(crc32(b, 0, 40), 40);
    return b;
  }
  const b = Buffer.alloc(64);
  Buffer.from([0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A]).copy(b, 0);
  b.writeUInt32LE(2, 12); b.writeBigUInt64LE(BigInt(t.total), 16); b.writeBigUInt64LE(BigInt(t.offExe), 24);
  b.writeUInt32LE(t.sizeExe, 32); b.writeUInt32LE(t.crcExe >>> 0, 36); b.writeBigUInt64LE(BigInt(t.off0), 40);
  b.writeBigUInt64LE(BigInt(t.off1), 48); b.writeUInt32LE(crc32(b, 0, 60), 60);
  return b;
}

const KINDS = [
  ['LanguageEntry', 'NumLanguageEntries', 'languages'], ['CustomMessageEntry', 'NumCustomMessageEntries', 'messages'],
  ['PermissionEntry', 'NumPermissionEntries', 'permissions'], ['TypeEntry', 'NumTypeEntries', 'types'],
  ['ComponentEntry', 'NumComponentEntries', 'components'], ['TaskEntry', 'NumTaskEntries', 'tasks'],
  ['DirEntry', 'NumDirEntries', 'dirs'], ['ISSigKeyEntry', 'NumISSigKeyEntries', 'issigKeys'],
  ['FileEntry', 'NumFileEntries', 'files'], ['IconEntry', 'NumIconEntries', 'icons'], ['IniEntry', 'NumIniEntries', 'ini'],
  ['RegistryEntry', 'NumRegistryEntries', 'registry'], ['DeleteEntry', 'NumInstallDeleteEntries', 'installDelete'],
  ['DeleteEntry', 'NumUninstallDeleteEntries', 'uninstallDelete'], ['RunEntry', 'NumRunEntries', 'run'],
  ['RunEntry', 'NumUninstallRunEntries', 'uninstallRun'],
];

// The setup data's first block's contents: the header, each kind of
// entry, the wizard images, the DLLs.
function setupData(lay, spec) {
  const wide = lay.unicode;
  const H = lay.rec('Header');
  const e = spec.entries || {};
  const hf = Object.assign({ CompressMethod: 'cmZip' }, (spec.header && spec.header.fields) || {});
  for (const [rec, count, key] of KINDS) {
    if (lay.rec(rec) && hf[count] === undefined) hf[count] = (e[key] || []).length;
  }
  if (hf.NumFileLocationEntries === undefined) hf.NumFileLocationEntries = (spec.locations || []).length;
  const ha = Object.assign({}, (spec.header && spec.header.ansi) || {});
  if (spec.code) ha.CompiledCodeText = spec.code;
  const parts = [record(H, { s: (spec.header && spec.header.strings) || {}, a: ha, f: hf, lens: spec.header && spec.header.lens }, wide)];
  for (const [rec, , key] of KINDS) {
    const R = lay.rec(rec);
    if (!R) continue;
    for (const v of e[key] || []) parts.push(record(R, v, wide));
  }
  const v = lay.ver;
  const sets = v >= V(6, 7, 0) ? 6 : v >= V(6, 6, 0) ? 4 : v >= V(5, 6, 0) ? 2 : 0;
  const img = spec.images || [];
  if (sets) for (let k = 0; k < sets; k++) { const l = img[k] || []; parts.push(i32(l.length)); for (const b of l) parts.push(u32(b.length), b); }
  else for (let k = 0; k < 2; k++) { const b = (img[k] && img[k][0]) || Buffer.alloc(0); parts.push(u32(b.length), b); }
  // The DLLs Setup writes and loads: the decompressor's for zlib and
  // bzip2, the decryption one's before 6.4.0 when files are encrypted, the
  // 7-Zip library's from 6.5.0 when one is named.
  const dlls = spec.dlls || (hf.CompressMethod === 'cmZip' || hf.CompressMethod === 'cmBzip' ? [Buffer.from('MZ decompressor DLL (test)')] : []);
  for (const d of dlls) parts.push(u32(d.length), d);
  if (spec.tail) parts.push(spec.tail);
  return Buffer.concat(parts);
}

function locations(lay, locs) {
  const R = lay.rec('FileLocationEntry');
  return Buffer.concat(locs.map(l => record(R, { f: l }, lay.unicode)));
}

// The whole installer.
function build(L, spec) {
  const lay = layout(L, spec.id, spec.layoutIndex);
  const wide64 = lay.ver >= V(6, 7, 0);
  // setup-1: the chunks, each 'zlb\x1a' and its compressed bytes.
  const chunkParts = [];
  const chunkAt = [];
  let q = 0;
  for (const c of spec.chunks || []) {
    const body = c.method === 'zlib' ? zlib.deflateSync(c.data) : c.method === 'lzma2' || c.method === 'lzma1' ? spec.lzma(c.data, c.method) : c.data;
    const magic = c.magic !== undefined ? c.magic : Buffer.from('zlb\x1a', 'latin1');
    chunkAt.push({ start: q, csize: c.csize !== undefined ? c.csize : body.length });
    chunkParts.push(magic, body);
    q += magic.length + body.length;
  }
  const setup1 = Buffer.concat(chunkParts);
  // Locations: each a chunk's start and size, a file's place in it.
  const locs = (spec.locations || []).map((l) => {
    const c = chunkAt[l.chunk] || { start: 0, csize: 0 };
    const sum = l.sha !== undefined ? l.sha : null;
    const f = Object.assign({ FirstSlice: 0, LastSlice: 0, StartOffset: c.start, ChunkSuboffset: l.sub || 0, OriginalSize: l.size, ChunkCompressedSize: c.csize, Flags: l.flags || [] }, l.fields || {});
    if (sum) f[lay.rec('FileLocationEntry').f.has('SHA256Sum') ? 'SHA256Sum' : 'SHA1Sum'] = sum;
    return f;
  });
  const d1 = setupData(lay, spec);
  const d2 = locations(lay, locs);
  const idBuf = Buffer.alloc(64);
  idBuf.write(spec.id, 0, 'latin1');
  const parts0 = [idBuf];
  const EH = lay.rec('EncryptionHeader');
  if (EH) {
    const eh = record(EH, { f: { EncryptionUse: spec.encryption === 'full' ? 'euFull' : spec.encryption === 'files' ? 'euFiles' : 'euNone' } }, true);
    parts0.push(u32(spec.badEncryptionCrc ? crc32(eh) ^ 1 : crc32(eh)), eh);
  }
  const bo = (x) => Object.assign({ lzma: spec.lzma || null }, x || {});
  parts0.push(spec.block1 || block(d1, wide64, bo(spec.block1Opts)), spec.block2 || block(d2, wide64, bo(spec.block2Opts)));
  const setup0 = Buffer.concat(parts0);
  const program = spec.program || Buffer.from('MZ setup program (test)');
  const progBlock = spec.programBlock || block(encodeCalls(program, 0), wide64, { lzma: spec.lzma || null });
  // The program, once with a table of the right size to know where its
  // image ends, then with the real one.
  const tv = spec.table || (lay.ver >= V(6, 5, 0) ? 2 : 1);
  const rsrc = (t) => P.resources([{ type: 10, names: [{ name: 11111, langs: [{ lang: 0, data: t }] }] }].concat(spec.resources || []));
  const probe = P.pe({ rsrc: rsrc(table(tv, { total: 0, offExe: 0, sizeExe: 0, crcExe: 0, off0: 0, off1: 0 })), overlay: Buffer.alloc(1) });
  const at = probe.overlayAt;
  const off1 = spec.noFiles ? 0 : at;
  const off0 = at + setup1.length;
  const offExe = off0 + setup0.length;
  const total = offExe + progBlock.length;
  const t = Object.assign({ total, offExe, sizeExe: program.length, crcExe: crc32(program), off0, off1 }, spec.tableOver || {});
  const overlay = Buffer.concat([setup1, setup0, progBlock, spec.after || Buffer.alloc(0)]);
  const { bytes } = P.pe({ rsrc: rsrc(table(tv, t)), overlay });
  return { bytes, overlayAt: at, off0, off1, offExe, total, setup1, setup0, chunkAt, lay };
}

// ── A compiled Pascal Script (uPSRuntime.pas LoadData's format) ──────────
// spec: { build (23), types: [{ t, extra: Buffer }], procs: [{ ext, name,
//   decl } | { code: Buffer, name, decl }], vars: [{ type }], main }
function ifps(spec) {
  const s = spec || {};
  const parts = [];
  const head = Buffer.alloc(28);
  head.writeUInt32LE(0x53504649, 0);
  head.writeUInt32LE(s.build === undefined ? 23 : s.build, 4);
  const types = s.types || [{ t: 28 }];
  const procs = s.procs || [];
  const vars = s.vars || [];
  head.writeUInt32LE(s.nTypes !== undefined ? s.nTypes : types.length, 8);
  head.writeUInt32LE(s.nProcs !== undefined ? s.nProcs : procs.length, 12);
  head.writeUInt32LE(s.nVars !== undefined ? s.nVars : vars.length, 16);
  head.writeUInt32LE(s.main === undefined ? 0xFFFFFFFF : s.main, 20);
  parts.push(head);
  for (const t of types) {
    parts.push(Buffer.from([t.t | (t.export ? 128 : 0)]));
    if (t.extra) parts.push(t.extra);
    if (t.export) parts.push(u32(t.export.length), Buffer.from(t.export, 'latin1'));
    if ((s.build === undefined ? 23 : s.build) >= 21) parts.push(u32(0));
  }
  // Internal procedures' code goes after the tables: its offset is known
  // once the tables are laid out (a second pass).
  const procBufs = (codeAt) => procs.map((p, i) => {
    if (p.ext) {
      const n = Buffer.from(p.name || '', 'latin1');
      const out = [Buffer.from([p.decl ? 3 : 1, n.length]), n];
      if (p.decl) out.push(u32(p.decl.length), p.decl);
      return Buffer.concat(out);
    }
    const out = [Buffer.from([p.name ? 2 : 0]), u32(p.at !== undefined ? p.at : codeAt[i]), u32(p.len !== undefined ? p.len : p.code.length)];
    if (p.name) { const n = Buffer.from(p.name, 'latin1'); const d = Buffer.from(p.decl || '', 'latin1'); out.push(u32(n.length), n, u32(d.length), d); }
    return Buffer.concat(out);
  });
  const varBufs = vars.map(v => Buffer.concat([u32(v.type || 0), Buffer.from([0])]));
  const fixed = Buffer.concat(parts);
  const lenTables = fixed.length + Buffer.concat(procBufs(procs.map(() => 0))).length + Buffer.concat(varBufs).length;
  const codeAt = [];
  let c = lenTables;
  for (const p of procs) { codeAt.push(c); if (!p.ext) c += p.code.length; }
  return Buffer.concat([fixed, Buffer.concat(procBufs(codeAt)), Buffer.concat(varBufs)].concat(procs.filter(p => !p.ext).map(p => p.code)));
}
// Bytecode helpers: an operand that is a constant of type `t` (a string
// type: the value), a call.
const op = {
  ustr: (typeNo, s) => { const b = Buffer.from(s, 'utf16le'); return Buffer.concat([Buffer.from([1]), u32(typeNo), u32(s.length), b]); },
  astr: (typeNo, s) => { const b = Buffer.from(s, 'latin1'); return Buffer.concat([Buffer.from([1]), u32(typeNo), u32(b.length), b]); },
  v: (n) => Buffer.concat([Buffer.from([0]), u32(n)]),
  push: (operand) => Buffer.concat([Buffer.from([2]), operand]),
  call: (n) => Buffer.concat([Buffer.from([5]), u32(n)]),
  ret: () => Buffer.from([9]),
};

const sha = (b) => crypto.createHash('sha256').update(b).digest();
const sha1 = (b) => crypto.createHash('sha1').update(b).digest();

module.exports = { build, record, block, table, ifps, op, encodeCalls, layout, crc32, sha, sha1, setupData, KINDS };
