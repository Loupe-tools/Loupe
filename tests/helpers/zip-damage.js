'use strict';
// ════════════════════════════════════════════════════════════════════════════
// zip-damage.js — ZIP archives built and damaged byte by byte, in Node.
//
// The damaged samples the tests and scripts/misc/generate_damaged_examples.js
// need: an archive cut short, its central directory zeroed, data in front
// of it, a second archive after it, a local entry the directory does not
// list, headers that disagree, a broken deflate stream. Each takes the
// bytes of a well-formed archive (an example fixture, or `zip()` below)
// and returns new bytes; none of them looks at what the entries hold.
//
//   zip([[name, Buffer|string, { store, flags, descriptor, raw }], …],
//       { comment, zip64, base }) → Buffer
//     deflated unless `store`; `raw` is the deflated body as is (a broken
//     stream; the content is still what the headers' CRC and size say);
//     fixed dates; `descriptor` writes sizes in a
//     data descriptor after the data (bit 3); `zip64` writes Zip64 extra
//     fields, a Zip64 end record and locator; `base` is added to every
//     offset (an archive meant to sit after `base` bytes of something).
//   central(buf) → [{ name, at, csize, usize, method, nameLen, cdAt }],
//     plus `.eocd`, `.cdStart` (the archive's central directory).
//   cut(buf, n)            the first n bytes
//   zeroCentral(buf)       the central directory and end record zeroed
//   dropEnd(buf)           the end record removed
//   prepend(buf, head, { absolute })  `head` in front; `absolute` rewrites
//                          the offsets to count from the start of the file
//                          (what `zip -A` does to a self-extractor), else
//                          they stay relative (readers shift them)
//   hideEntry(buf, name, data)  a deflated local entry before the central
//                          directory, listed nowhere
//   renameLocal(buf, name, to)  a local header's name changed (same length)
//   breakDeflate(buf, name)     the entry's first deflate block given an
//                          invalid block type
//   entries(buf)           [[name, Buffer]] of a well-formed archive
//   forge([entry, …], { comment, prefix })  an archive whose local and
//                          central headers say what each entry asks:
//     { name, data, method = 8, flags = 0, store, body (the compressed
//       bytes as they are), lname / lflags / lmethod / lcsize / lusize (the local
//       header's), cname / cflags / cmethod / ccsize / cusize (the central
//       one's), lextra / cextra, after (bytes written after the entry's
//       data), localOnly (no central record), extAttr }
//   unicodePath(raw, name) the Info-ZIP Unicode Path extra field naming
//                          the entry `name` (its header says `raw`)
// ════════════════════════════════════════════════════════════════════════════

const zlib = require('node:zlib');

const CRC_TABLE = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c;
  }
  return t;
})();
function crc32(b) {
  let c = -1;
  for (let i = 0; i < b.length; i++) c = CRC_TABLE[(c ^ b[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}

function zip(files, opts) {
  const o = opts || {};
  const base = o.base || 0;
  const parts = [];
  const cds = [];
  let off = 0;
  for (const [name, content, eo] of files) {
    const e = eo || {};
    const data = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    const nameB = Buffer.from(name, 'utf8');
    const store = !!e.store;
    const body = e.raw ? Buffer.from(e.raw) : store ? data : zlib.deflateRawSync(data);
    const crc = crc32(data);
    const flags = (e.flags || 0) | (e.descriptor ? 8 : 0) | (e.noUtf8Flag ? 0 : 0x800);
    const z64 = !!o.zip64;
    const lx = z64 ? Buffer.alloc(20) : Buffer.alloc(0);
    if (z64) { lx.writeUInt16LE(1, 0); lx.writeUInt16LE(16, 2); lx.writeBigUInt64LE(BigInt(data.length), 4); lx.writeBigUInt64LE(BigInt(body.length), 12); }
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(z64 ? 45 : 20, 4); lh.writeUInt16LE(flags, 6);
    lh.writeUInt16LE(store ? 0 : 8, 8); lh.writeUInt16LE(0, 10); lh.writeUInt16LE(0x5A21, 12);
    lh.writeUInt32LE(e.descriptor ? 0 : crc, 14);
    lh.writeUInt32LE(e.descriptor ? 0 : (z64 ? 0xFFFFFFFF : body.length), 18);
    lh.writeUInt32LE(e.descriptor ? 0 : (z64 ? 0xFFFFFFFF : data.length), 22);
    lh.writeUInt16LE(nameB.length, 26); lh.writeUInt16LE(lx.length, 28);
    const at = off;
    parts.push(lh, nameB, lx, body);
    off += 30 + nameB.length + lx.length + body.length;
    if (e.descriptor) {
      const dd = Buffer.alloc(16);
      dd.writeUInt32LE(0x08074b50, 0); dd.writeUInt32LE(crc, 4); dd.writeUInt32LE(body.length, 8); dd.writeUInt32LE(data.length, 12);
      parts.push(dd); off += 16;
    }
    const cx = z64 ? Buffer.alloc(28) : Buffer.alloc(0);
    if (z64) {
      cx.writeUInt16LE(1, 0); cx.writeUInt16LE(24, 2);
      cx.writeBigUInt64LE(BigInt(data.length), 4); cx.writeBigUInt64LE(BigInt(body.length), 12); cx.writeBigUInt64LE(BigInt(at + base), 20);
    }
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(0x0314, 4); cd.writeUInt16LE(z64 ? 45 : 20, 6);
    cd.writeUInt16LE(flags, 8); cd.writeUInt16LE(store ? 0 : 8, 10); cd.writeUInt16LE(0, 12); cd.writeUInt16LE(0x5A21, 14);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(z64 ? 0xFFFFFFFF : body.length, 20); cd.writeUInt32LE(z64 ? 0xFFFFFFFF : data.length, 24);
    cd.writeUInt16LE(nameB.length, 28); cd.writeUInt16LE(cx.length, 30);
    cd.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    cd.writeUInt32LE(z64 ? 0xFFFFFFFF : at + base, 42);
    cds.push(Buffer.concat([cd, nameB, cx]));
  }
  const cdBuf = Buffer.concat(cds);
  const cdOff = off;
  const comment = Buffer.from(o.comment || '', 'latin1');
  const tail = [];
  if (o.zip64) {
    const rec = Buffer.alloc(56);
    rec.writeUInt32LE(0x06064b50, 0); rec.writeBigUInt64LE(44n, 4); rec.writeUInt16LE(45, 12); rec.writeUInt16LE(45, 14);
    rec.writeBigUInt64LE(BigInt(files.length), 24); rec.writeBigUInt64LE(BigInt(files.length), 32);
    rec.writeBigUInt64LE(BigInt(cdBuf.length), 40); rec.writeBigUInt64LE(BigInt(cdOff + base), 48);
    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0); loc.writeBigUInt64LE(BigInt(cdOff + cdBuf.length + base), 8); loc.writeUInt32LE(1, 16);
    tail.push(rec, loc);
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(o.zip64 ? 0xFFFF : files.length, 8); end.writeUInt16LE(o.zip64 ? 0xFFFF : files.length, 10);
  end.writeUInt32LE(o.zip64 ? 0xFFFFFFFF : cdBuf.length, 12); end.writeUInt32LE(o.zip64 ? 0xFFFFFFFF : cdOff + base, 16);
  end.writeUInt16LE(comment.length, 20);
  return Buffer.concat([...parts, cdBuf, ...tail, end, comment]);
}

function central(buf) {
  const b = Buffer.from(buf);
  let e = -1;
  for (let i = b.length - 22; i >= 0; i--) if (b.readUInt32LE(i) === 0x06054b50) { e = i; break; }
  if (e < 0) throw new Error('no end record');
  const count = b.readUInt16LE(e + 10), size = b.readUInt32LE(e + 12), off = b.readUInt32LE(e + 16);
  const shift = e - size - off;
  const out = [];
  let p = off + shift;
  for (let i = 0; i < count; i++) {
    const nl = b.readUInt16LE(p + 28), xl = b.readUInt16LE(p + 30), cl = b.readUInt16LE(p + 32);
    out.push({
      name: b.toString('utf8', p + 46, p + 46 + nl), method: b.readUInt16LE(p + 10), csize: b.readUInt32LE(p + 20),
      usize: b.readUInt32LE(p + 24), at: b.readUInt32LE(p + 42) + shift, nameLen: nl, cdAt: p,
    });
    p += 46 + nl + xl + cl;
  }
  out.eocd = e;
  out.cdStart = off + shift;
  out.shift = shift;
  return out;
}

const cut = (buf, n) => Buffer.from(buf).subarray(0, n);

function zeroCentral(buf) {
  const b = Buffer.from(buf);
  const c = central(b);
  b.fill(0, c.cdStart, b.length);
  return b;
}

function dropEnd(buf) {
  const b = Buffer.from(buf);
  const c = central(b);
  return Buffer.concat([b.subarray(0, c.eocd), b.subarray(c.eocd + 22 + b.readUInt16LE(c.eocd + 20))]);
}

function prepend(buf, head, opts) {
  const b = Buffer.concat([Buffer.from(head), Buffer.from(buf)]);
  if (!(opts && opts.absolute)) return b;
  const n = head.length;
  const c = central(b);
  for (const x of c) b.writeUInt32LE(b.readUInt32LE(x.cdAt + 42) + n, x.cdAt + 42);
  b.writeUInt32LE(b.readUInt32LE(c.eocd + 16) + n, c.eocd + 16);
  return b;
}

function hideEntry(buf, name, data) {
  const b = Buffer.from(buf);
  const c = central(b);
  const at = c.cdStart;
  const extra = zip([[name, data]]);
  const local = extra.subarray(0, central(extra).cdStart);
  const out = Buffer.concat([b.subarray(0, at), local, b.subarray(at)]);
  // The directory and the end record moved by the inserted bytes.
  const e = c.eocd + local.length;
  out.writeUInt32LE(out.readUInt32LE(e + 16) + local.length, e + 16);
  return out;
}

function renameLocal(buf, name, to) {
  const b = Buffer.from(buf);
  const x = central(b).find(e => e.name === name);
  if (!x) throw new Error('no entry ' + name);
  const t = Buffer.from(to, 'utf8');
  if (t.length !== x.nameLen) throw new Error('rename keeps the length');
  t.copy(b, x.at + 30);
  return b;
}

function breakDeflate(buf, name) {
  const b = Buffer.from(buf);
  const x = central(b).find(e => e.name === name);
  if (!x || x.method !== 8) throw new Error('no deflated entry ' + name);
  const ds = x.at + 30 + b.readUInt16LE(x.at + 26) + b.readUInt16LE(x.at + 28);
  b[ds] = (b[ds] & 0xF8) | 0x07;   // BFINAL, BTYPE 11 (invalid)
  return b;
}

function entries(buf) {
  const b = Buffer.from(buf);
  return central(b).map((x) => {
    const ds = x.at + 30 + b.readUInt16LE(x.at + 26) + b.readUInt16LE(x.at + 28);
    const body = b.subarray(ds, ds + x.csize);
    return [x.name, x.method === 8 ? zlib.inflateRawSync(body) : Buffer.from(body)];
  });
}

const u16 = (v) => { const b = Buffer.alloc(2); b.writeUInt16LE(v & 0xFFFF); return b; };
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0); return b; };

function forgeLocal(e) {
  const data = Buffer.isBuffer(e.data) ? e.data : Buffer.from(String(e.data || ''), 'utf8');
  const method = e.lmethod ?? e.method ?? (e.store ? 0 : 8);
  const body = e.body || (method === 8 ? zlib.deflateRawSync(data) : data);
  const crc = crc32(data);
  const flags = e.lflags ?? e.flags ?? 0;
  const nm = Buffer.isBuffer(e.lname) ? e.lname : Buffer.from(e.lname ?? e.name, 'utf8');
  const lx = e.lextra || Buffer.alloc(0);
  const desc = !!(flags & 8);
  const head = Buffer.concat([u32(0x04034b50), u16(20), u16(flags), u16(method), u16(0), u16(0x5A21),
    u32(desc ? 0 : crc), u32(desc ? 0 : (e.lcsize ?? body.length)), u32(desc ? 0 : (e.lusize ?? data.length)), u16(nm.length), u16(lx.length), nm, lx]);
  const tail = desc ? Buffer.concat([u32(0x08074b50), u32(crc), u32(body.length), u32(data.length)]) : Buffer.alloc(0);
  return { bytes: Buffer.concat([head, body, tail, e.after || Buffer.alloc(0)]), body, crc, data, method, flags };
}

function forge(list, opts) {
  const o = opts || {};
  const prefix = o.prefix || Buffer.alloc(0);
  const parts = [prefix];
  let off = prefix.length;
  const cds = [];
  for (const e of list) {
    const L = forgeLocal(e);
    const at = off;
    parts.push(L.bytes);
    off += L.bytes.length;
    if (e.localOnly) continue;
    const nm = Buffer.isBuffer(e.cname) ? e.cname : Buffer.from(e.cname ?? e.name, 'utf8');
    const cx = e.cextra || Buffer.alloc(0);
    cds.push(Buffer.concat([u32(0x02014b50), u16(0x0314), u16(20), u16(e.cflags ?? e.flags ?? 0), u16(e.cmethod ?? L.method), u16(0), u16(0x5A21),
      u32(L.crc), u32(e.ccsize ?? L.body.length), u32(e.cusize ?? L.data.length), u16(nm.length), u16(cx.length), u16(0), u16(0), u16(0),
      u32(e.extAttr ?? ((0o100644 << 16) >>> 0)), u32(at - prefix.length), nm, cx]));
  }
  const cd = Buffer.concat(cds);
  const comment = Buffer.from(o.comment || '', 'latin1');
  const end = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(cds.length), u16(cds.length), u32(cd.length), u32(off - prefix.length), u16(comment.length)]);
  return Buffer.concat([...parts, cd, end, comment]);
}

function unicodePath(raw, name) {
  const n = Buffer.from(name, 'utf8');
  const b = Buffer.concat([Buffer.from([1]), u32(crc32(Buffer.from(raw, 'latin1'))), n]);
  return Buffer.concat([u16(0x7075), u16(b.length), b]);
}

module.exports = { zip, entries, central, cut, zeroCentral, dropEnd, prepend, hideEntry, renameLocal, breakDeflate, crc32, forge, forgeLocal, unicodePath };
