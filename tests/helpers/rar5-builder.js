'use strict';
// ════════════════════════════════════════════════════════════════════════════
// rar5-builder.js — RAR5 archives built header by header (RARLAB's RAR 5.0
// archive format description), for the unit tests and the hostile-input
// script. Stored members only: no compressor is needed, and the parser's
// questions (which member is encrypted, which is read) are about headers.
//
//   archive(blocks, { sig = true })   signature + blocks + end header
//   main({ solid, volume })           main archive header
//   file({ name, data, size, method, solid, crc, mtime, dir, extra,
//          extraSize, flags, dataSize, split })
//                                      a file header (type 2) and its data;
//                                      `extra` is the extra area's bytes,
//                                      `extraSize` lies about its size
//   service(...)                       the same as a service header (type 3)
//   cryptHeader()                      archive encryption header (type 4)
//   record(type, body, { size })       one extra-area record; `size` lies
//   cryptRecord()                      a file encryption record (type 1)
//   htimeRecord()                      a file time record (type 3)
//   vint(n)                            RAR5's variable-length integer
// ════════════════════════════════════════════════════════════════════════════

const SIG = Buffer.from('526172211a070100', 'hex');

function vint(n) {
  const out = [];
  let v = BigInt(n);
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return Buffer.from(out);
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(b) {
  let c = 0xffffffff;
  for (const x of b) c = CRC_TABLE[(c ^ x) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// A block: CRC32 of everything after it, header size, then the header.
function block(type, flags, fields, { extra, extraSize, data } = {}) {
  let hf = flags || 0;
  const parts = [vint(type)];
  const tail = [];
  if (extra && extra.length) { hf |= 0x0001; tail.push(vint(extraSize === undefined ? extra.length : extraSize)); }
  if (data !== undefined) { hf |= 0x0002; tail.push(vint(data.dataSize === undefined ? data.bytes.length : data.dataSize)); }
  parts.push(vint(hf), ...tail, ...fields);
  if (extra && extra.length) parts.push(extra);
  const body = Buffer.concat(parts);
  const head = Buffer.concat([vint(body.length), body]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32LE(crc32(head));
  return Buffer.concat([crc, head, data ? data.bytes : Buffer.alloc(0)]);
}

function main({ solid = false, volume = false } = {}) {
  return block(1, 0, [vint((volume ? 0x0001 : 0) | (solid ? 0x0004 : 0))]);
}

function fileLike(type, o) {
  const data = Buffer.isBuffer(o.data) ? o.data : Buffer.from(o.data || '', 'utf8');
  const name = Buffer.from(o.name || 'file.txt', 'utf8');
  let ff = o.dir ? 0x0001 : 0;
  const fields = [];
  const mtime = o.mtime !== undefined ? o.mtime : null;
  if (mtime !== null) ff |= 0x0002;
  const crc = o.crc === undefined ? true : o.crc;
  if (crc) ff |= 0x0004;
  fields.push(vint(ff), vint(o.size === undefined ? data.length : o.size), vint(0x20));
  if (mtime !== null) { const t = Buffer.alloc(4); t.writeUInt32LE(mtime); fields.push(t); }
  if (crc) { const c = Buffer.alloc(4); c.writeUInt32LE(crc32(data)); fields.push(c); }
  const ci = ((o.method || 0) << 7) | (o.solid ? 0x40 : 0);
  fields.push(vint(ci), vint(0), vint(name.length), name);
  return block(type, (o.flags || 0) | (o.split ? 0x0010 : 0), fields, {
    extra: o.extra, extraSize: o.extraSize,
    data: o.dir && !data.length ? undefined : { bytes: data, dataSize: o.dataSize },
  });
}
const file = (o) => fileLike(2, o);
const service = (o) => fileLike(3, o);

function cryptHeader() {
  return block(4, 0, [vint(0), vint(0), Buffer.from([15]), Buffer.alloc(16)]);
}

function record(type, body, { size } = {}) {
  const rest = Buffer.concat([vint(type), body || Buffer.alloc(0)]);
  return Buffer.concat([vint(size === undefined ? rest.length : size), rest]);
}
// Version 0, flags (password check present), KDF count 15, salt, IV, check.
const cryptRecord = () => record(0x01, Buffer.concat([vint(0), vint(0x0001), Buffer.from([15]), Buffer.alloc(16), Buffer.alloc(16), Buffer.alloc(12)]));
const htimeRecord = () => record(0x03, Buffer.concat([vint(0x0003), Buffer.alloc(4)]));

function endHeader() { return block(5, 0, [vint(0)]); }

function archive(blocks, { sig = true, end = true } = {}) {
  return new Uint8Array(Buffer.concat([sig ? SIG : Buffer.alloc(0), ...blocks, end ? endHeader() : Buffer.alloc(0)]));
}

module.exports = { SIG, vint, crc32, block, main, file, service, cryptHeader, record, cryptRecord, htimeRecord, endHeader, archive };
