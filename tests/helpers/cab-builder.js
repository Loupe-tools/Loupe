'use strict';
// cab-builder.js — Microsoft cabinets (MSCF) built for the tests: stored and
// MSZIP folders whose data blocks are cut where the test says, with the
// checksum a writer computes, and every field open to a lie.
//
//   const { cab, mszipBlocks, storedBlocks } = require('../helpers/cab-builder.js');
//   const blocks = mszipBlocks(data, 32768);   // [{ payload, cbUncomp }]
//   const bytes = cab({ folders: [{ type: 1, blocks }],
//                       files: [{ name: 'a.txt', size: data.length, uoff: 0, folder: 0 }] });
//
// A block is { payload, cbUncomp, csum?, reserve? }: `payload` is the
// CFDATA data as written (for MSZIP, "CK" and the deflate stream), `csum`
// a number to write instead of the computed checksum (0: none). A folder
// is { type (0 stored, 1 MSZIP, 3 LZX), blocks, cCFData?, coff?, reserve? };
// `cCFData` and `coff` lie about the count and the place when given. A
// file is { name, size, uoff, folder, attribs? }.
// Options: `reserve: { header, folder, data }` (sizes; sets the flag),
// `prev` / `next` ([cabinet, disk] names; set the flags), `cFiles` /
// `cFolders` (lies), `checksums: false` (write 0 for every block).

const zlib = require('node:zlib');

// The cabinet checksum (MS-CAB, as libmspack computes it).
function csum(b, start, end, seed) {
  let c = seed | 0;
  let i = start;
  const words = start + ((end - start) & ~3);
  for (; i < words; i += 4) c ^= b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);
  const left = end - i;
  if (left === 3) c ^= (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
  else if (left === 2) c ^= (b[i] << 8) | b[i + 1];
  else if (left === 1) c ^= b[i];
  return c >>> 0;
}

// `data` cut into MSZIP blocks of `size` bytes, each a deflate stream whose
// history is MSZIP's 32 KiB window: each block is written into it from its
// start, bytes never written are zeros (libmspack's model). With blocks of
// 32 KiB, as writers make them, that is the 32 KiB of output before it.
function mszipBlocks(data, size, level) {
  const out = [];
  const buf = Buffer.from(data);
  const win = Buffer.alloc(32768);
  let filled = 0;
  for (let p = 0; p < buf.length; p += size) {
    const chunk = buf.subarray(p, Math.min(buf.length, p + size));
    const opts = { level: level == null ? 9 : level };
    if (filled) opts.dictionary = Buffer.from(win);
    const z = zlib.deflateRawSync(chunk, opts);
    out.push({ payload: Buffer.concat([Buffer.from('CK'), z]), cbUncomp: chunk.length });
    chunk.copy(win, 0);
    filled = Math.max(filled, chunk.length);
  }
  return out;
}

function storedBlocks(data, size) {
  const out = [];
  const buf = Buffer.from(data);
  for (let p = 0; p < buf.length; p += size) {
    const chunk = buf.subarray(p, Math.min(buf.length, p + size));
    out.push({ payload: Buffer.from(chunk), cbUncomp: chunk.length });
  }
  return out;
}

function cab(o) {
  const folders = o.folders || [];
  const files = o.files || [];
  const res = o.reserve || null;
  const cbH = res ? (res.header || 0) : 0, cbF = res ? (res.folder || 0) : 0, cbD = res ? (res.data || 0) : 0;
  let flags = 0;
  if (o.prev) flags |= 1;
  if (o.next) flags |= 2;
  if (res) flags |= 4;
  const strs = [];
  for (const pair of [o.prev, o.next]) if (pair) for (const s of pair) strs.push(Buffer.concat([Buffer.from(s, 'latin1'), Buffer.alloc(1)]));
  const headLen = 36 + (res ? 4 + cbH : 0) + strs.reduce((n, s) => n + s.length, 0);
  const folderLen = folders.length * (8 + cbF);
  const names = files.map(f => Buffer.concat([Buffer.from(f.name, f.utf8 ? 'utf8' : 'latin1'), Buffer.alloc(1)]));
  const fileLen = files.reduce((n, f, i) => n + 16 + names[i].length, 0);
  const coffFiles = headLen + folderLen;
  let at = coffFiles + fileLen;
  // Each folder's blocks, laid out after the file table.
  const blockBufs = [];
  const starts = [];
  for (const fd of folders) {
    starts.push(at);
    const parts = [];
    for (const b of fd.blocks || []) {
      const reserve = b.reserve ? Buffer.from(b.reserve) : Buffer.alloc(cbD);
      const h = Buffer.alloc(8);
      h.writeUInt16LE(b.cbData != null ? b.cbData : b.payload.length, 4);
      h.writeUInt16LE(b.cbUncomp, 6);
      const whole = Buffer.concat([h, reserve.subarray(0, cbD), b.payload]);
      let sum = 0;
      if (b.csum != null) sum = b.csum >>> 0;
      else if (o.checksums !== false) sum = csum(whole, 4, 8, csum(whole, 8 + cbD, whole.length, 0));
      whole.writeUInt32LE(sum, 0);
      parts.push(whole);
    }
    const buf = Buffer.concat(parts);
    blockBufs.push(buf);
    at += buf.length;
  }
  const total = at;
  const out = Buffer.alloc(total);
  out.write('MSCF', 0, 'latin1');
  out.writeUInt32LE(o.cbCabinet != null ? o.cbCabinet : total, 8);
  out.writeUInt32LE(o.coffFiles != null ? o.coffFiles : coffFiles, 16);
  out[24] = 3; out[25] = 1;
  out.writeUInt16LE(o.cFolders != null ? o.cFolders : folders.length, 26);
  out.writeUInt16LE(o.cFiles != null ? o.cFiles : files.length, 28);
  out.writeUInt16LE(flags, 30);
  out.writeUInt16LE(o.setID || 0x1234, 32);
  out.writeUInt16LE(o.iCabinet || 0, 34);
  let p = 36;
  if (res) {
    out.writeUInt16LE(cbH, p); out[p + 2] = cbF; out[p + 3] = cbD; p += 4 + cbH;
  }
  for (const s of strs) { s.copy(out, p); p += s.length; }
  folders.forEach((fd, i) => {
    out.writeUInt32LE(fd.coff != null ? fd.coff : starts[i], p);
    out.writeUInt16LE(fd.cCFData != null ? fd.cCFData : (fd.blocks || []).length, p + 4);
    out.writeUInt16LE(fd.type, p + 6);
    p += 8 + cbF;
  });
  files.forEach((f, i) => {
    out.writeUInt32LE(f.size, p);
    out.writeUInt32LE(f.uoff, p + 4);
    out.writeUInt16LE(f.folder, p + 8);
    out.writeUInt16LE(0x5A21, p + 10);
    out.writeUInt16LE(0x6000, p + 12);
    out.writeUInt16LE(f.attribs || 0x20, p + 14);
    names[i].copy(out, p + 16);
    p += 16 + names[i].length;
  });
  blockBufs.forEach((b, i) => b.copy(out, starts[i]));
  return out;
}

// Where block `k` of folder `fi` starts in `bytes` built by `cab` (walks the
// headers; `cbD` the per-block reserve).
function blockOffset(bytes, fi, k, cbD, cbF) {
  const flags = bytes.readUInt16LE(30);
  let p = 36;
  let rD = cbD || 0, rF = cbF || 0;
  if (flags & 4) { const h = bytes.readUInt16LE(36); rF = bytes[38]; rD = bytes[39]; p += 4 + h; }
  for (const bit of [1, 2]) if (flags & bit) for (let j = 0; j < 2; j++) p = bytes.indexOf(0, p) + 1;
  p += fi * (8 + rF);
  let off = bytes.readUInt32LE(p);
  for (let j = 0; j < k; j++) off += 8 + rD + bytes.readUInt16LE(off + 4);
  return off;
}

module.exports = { cab, mszipBlocks, storedBlocks, csum, blockOffset };
