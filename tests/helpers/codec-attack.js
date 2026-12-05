'use strict';
// codec-attack.js — builders for hostile 7-Zip headers and xz files, made
// in the test itself (nothing checked in): the shapes an independent review
// of the codecs found costly, and their neighbours.
//
//   lzma(parts, dictSize, ring)  an LZMA stream (raw, 7z coder 030101) of parts:
//                          Uint8Array (literals) or { dist, len } (a copy
//                          from dist + 1 back: runs and repeated periods).
//                          `ring`: keep only that much output while
//                          building (a large stream in little memory).
//                          → { bytes, props, size, output (null with ring) }
//   archive(packs, record) a 7z archive: signature header, the packed
//                          streams, the end header `record` (bytes).
//   plain(body)            a 7z archive whose header is `body` (plain).
//   encoded(header, opts)  a 7z archive whose header is LZMA-coded: header is
//                          parts as for lzma(); opts.crc false drops the CRC,
//                          opts.size overrides the declared size.
//   filesHeader(names)     a plain header (kHeader … kEnd) listing names,
//                          each an empty file (a header 7-Zip opens).
//   folderRecord / num     from codec-vectors.js.
//   xz(blocks)             an xz stream of blocks { data, unc, dictProp }.
//   xzStoredBlocks(n)      n blocks each holding one stored byte, sizes not
//                          declared; xzEmptyBlocks(n): n empty blocks.

const V = require('./codec-vectors.js');
const { LzmaCraft } = require('./lzma-craft.js');

const cat = (list) => {
  let n = 0;
  for (const b of list) n += b.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const b of list) { out.set(b, o); o += b.length; }
  return out;
};
const u8 = (a) => (a instanceof Uint8Array ? a : Uint8Array.from(a));
const le32 = (v) => [v & 0xFF, (v >>> 8) & 0xFF, (v >>> 16) & 0xFF, (v >>> 24) & 0xFF];

function lzma(parts, dictSize, ring) {
  const c = new LzmaCraft({ ring });
  for (const p of parts) {
    if (p instanceof Uint8Array || Array.isArray(p)) for (const b of p) c.lit(b);
    else c.run(p.dist, p.len);
  }
  return { bytes: c.finish(), props: c.props(dictSize || (1 << 20)), size: c.size, output: c.output };
}

function archive(packs, record) {
  const body = cat(packs.map(u8));
  const rec = u8(record);
  const start = Buffer.alloc(20);
  start.writeBigUInt64LE(BigInt(body.length), 0);
  start.writeBigUInt64LE(BigInt(rec.length), 8);
  start.writeUInt32LE(V.crc32(rec), 16);
  const sig = Buffer.concat([Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4]), Buffer.alloc(4), start]);
  sig.writeUInt32LE(V.crc32(start), 8);
  return cat([new Uint8Array(sig), body, rec]);
}

const plain = (body) => archive([], body);

/** The encoded-header record for one folder over `packs`. */
function record(packs, folder, o) {
  const opt = o || {};
  const r = [0x17, 0x06, ...V.num(opt.packPos || 0), ...V.num(packs.length), 0x09];
  for (const p of packs) r.push(...V.num(p.length));
  r.push(0x00, 0x07, 0x0B, 0x01, 0x00, ...V.folderRecord(folder), 0x0C);
  for (const s of folder.unpackSizes) r.push(...V.num(s));
  if (opt.crc !== undefined && opt.crc !== null) r.push(0x0A, 0x01, ...le32(opt.crc));
  r.push(0x00, 0x00);
  return r;
}

const hexOf = (b) => Buffer.from(b).toString('hex');

function encoded(parts, o) {
  const opt = o || {};
  const z = lzma(parts, opt.dict, opt.ring);
  const size = opt.size !== undefined ? opt.size : z.size;
  const folder = { coders: [{ id: '030101', props: hexOf(z.props), nIn: 1, nOut: 1 }], bindPairs: [], packed: [0], unpackSizes: [size] };
  const crc = opt.crc === false || !z.output ? null : (opt.crc !== undefined ? opt.crc : V.crc32(z.output));
  return { bytes: archive([z.bytes], record([z.bytes], folder, { crc })), size: z.size, output: z.output };
}

function filesHeader(names) {
  const nm = [0];
  for (const n of names) { for (const ch of Buffer.from(n, 'utf16le')) nm.push(ch); nm.push(0, 0); }
  // Every file an empty file (no streams), as 7-Zip writes one: an empty
  // stream bit and an empty file bit each.
  const bits = new Array((names.length + 7) >> 3).fill(0);
  for (let i = 0; i < names.length; i++) bits[i >> 3] |= 0x80 >> (i & 7);
  return u8([0x01, 0x05, ...V.num(names.length),
    0x0E, ...V.num(bits.length), ...bits, 0x0F, ...V.num(bits.length), ...bits,
    0x11, ...V.num(nm.length), ...nm, 0x00, 0x00]);
}

// ── xz ───────────────────────────────────────────────────────────────────
function vli(n) {
  const o = [];
  while (n >= 0x80) { o.push((n & 0x7F) | 0x80); n = Math.floor(n / 128); }
  o.push(n);
  return o;
}

function xz(blocks, check) {
  const ck = check || 0;
  const flags = [0, ck];
  const parts = [u8([0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, ...flags, ...le32(V.crc32(u8(flags)))])];
  const recs = [];
  for (const blk of blocks) {
    const hdr = [0, 0x00, 0x21, 0x01, blk.dictProp === undefined ? 40 : blk.dictProp];
    while ((hdr.length + 4) % 4) hdr.push(0);
    hdr[0] = (hdr.length + 4) / 4 - 1;
    const h = u8([...hdr, ...le32(V.crc32(u8(hdr)))]);
    const data = u8(blk.data);
    parts.push(h, data, new Uint8Array((4 - (data.length % 4)) % 4));
    recs.push([h.length + data.length, blk.unc]);
  }
  const idx = [0, ...vli(recs.length)];
  for (const [a, b] of recs) idx.push(...vli(a), ...vli(b));
  while (idx.length % 4) idx.push(0);
  const index = u8([...idx, ...le32(V.crc32(u8(idx)))]);
  parts.push(index);
  const bs = le32(index.length / 4 - 1);
  const tail = [...bs, ...flags];
  parts.push(u8([...le32(V.crc32(u8(tail))), ...tail, 0x59, 0x5A]));
  return cat(parts);
}

// Built by copying one block's bytes: a million blocks in well under a
// second.
function repeatBlocks(n, data, unc) {
  const one = xz([{ data, unc }]);
  const block = one.subarray(12, 12 + 12 + data.length + ((4 - (data.length % 4)) % 4));
  const idx = [0, ...vli(n)];
  const rec = [...vli(12 + data.length), ...vli(unc)];
  const idxBody = new Uint8Array(idx.length + rec.length * n + 8);
  idxBody.set(idx, 0);
  for (let i = 0; i < n; i++) idxBody.set(rec, idx.length + i * rec.length);
  let ilen = idx.length + rec.length * n;
  while (ilen % 4) idxBody[ilen++] = 0;
  const index = cat([idxBody.subarray(0, ilen), u8(le32(V.crc32(idxBody.subarray(0, ilen))))]);
  const flags = [0, 0];
  const head = one.subarray(0, 12);
  const body = new Uint8Array(block.length * n);
  for (let i = 0; i < n; i++) body.set(block, i * block.length);
  const tail = [...le32(index.length / 4 - 1), ...flags];
  return cat([head, body, index, u8([...le32(V.crc32(u8(tail))), ...tail, 0x59, 0x5A])]);
}

const xzStoredBlocks = (n) => repeatBlocks(n, [0x01, 0x00, 0x00, 0x41, 0x00], 1);
const xzEmptyBlocks = (n) => repeatBlocks(n, [0x00], 0);

module.exports = { lzma, archive, plain, record, encoded, filesHeader, xz, xzStoredBlocks, xzEmptyBlocks, cat, num: V.num, hexOf };
