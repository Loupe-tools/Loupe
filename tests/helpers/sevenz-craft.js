'use strict';
// sevenz-craft.js — 7z archives built record by record, for the tests of
// the 7z header reader: valid ones and the shapes where a reader can part
// from 7-Zip (a number written in more bytes than it needs, CRCs that are
// not all defined, a directory attribute on a file with data, a blank
// start header, names that do not add up, …). Benign content only: the
// "executables" are a 64-byte stub with an MZ signature and no code.
//
//   num(v)                 a 7z NUMBER (v a Number or a BigInt), shortest form
//   numWide(v, extra)      the same value written with `extra` more bytes
//   rec(id, body, o)       a property record: id, size, body; o.idWidth
//                          writes the id in that many bytes (80 12 = 0x12)
//   namesBody(names, o)    kName's body: External 0, UTF-16LE names, each
//                          ended by 0 0 (o.term false: not the last)
//   bits(flags)            a bit vector (MSB first)
//   definedBody(vals, size)  AllAreDefined / bits, External 0, the values
//                          (null: not defined)
//   copyStreams(datas, o)  { pack, info }: MainStreamsInfo of one Copy folder
//                          holding `datas`; o.crcs: true (all), false (no
//                          record) or a list of booleans (defined or not)
//   header(o)              kHeader … kEnd: o.main (info), o.numFiles,
//                          o.records (FilesInfo records), o.tail (bytes
//                          after the final kEnd), o.noEnd
//   archive(packs, hdr, o) signature + start header + packs + header;
//                          o.blankStart, o.badStartCrc, o.badHeaderCrc,
//                          o.version ([major, minor])
//   encode(arc, o)         the same archive with its header stored as an
//                          encoded header: o.method 'lzma' (literals),
//                          'lzma2' (stored chunks of o.chunk bytes), 'copy';
//                          o.coderId overrides the coder id (hex)
//   paddedList(n, names)   two files with data (a.txt and evil.exe, or the
//                          two names given), the header padded to n bytes
//   cases()                the named cases [{ name, bytes, about }]
//   crc32(bytes)
//   deflateEmpty(pairs, tail)  raw Deflate: empty blocks, then `tail` stored
//   lzmaOfDeflateEmpty(pairs, tail, dict)  that, as LZMA (a run of the blocks)
//   folderArc(folders, files, o)  an archive whose main streams are any
//                          folders: [{ coders: [{ id, props, nIn, nOut }],
//                          bindPairs, packed, unpackSizes, packs: [bytes],
//                          streams: [sizes] (substreams; [] for none),
//                          crcs: [crc | null] per stream, folderCrc }];
//                          files: [{ name, empty, dir }] in order (files
//                          with data take the streams in turn).
//                          o.sizes / o.counts override the substream
//                          sizes / counts written; o.records adds records

const { LzmaCraft } = require('./lzma-craft.js');

const CRC = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c;
  }
  return t;
})();
function crc32(b) {
  let c = ~0;
  for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 0xFF] ^ (c >>> 8);
  return (~c) >>> 0;
}

const u8 = (a) => (a instanceof Uint8Array ? a : Uint8Array.from(a));
function cat(list) {
  let n = 0;
  for (const b of list) n += b.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const b of list) { out.set(u8(b), o); o += b.length; }
  return out;
}
const le32 = (v) => [v & 0xFF, (v >>> 8) & 0xFF, (v >>> 16) & 0xFF, (v >>> 24) & 0xFF];

/** A 7z NUMBER in `extra` bytes after the first (the shortest when
 *  extra is undefined). */
function numWide(v, extra) {
  let x = BigInt(v);
  let e = extra;
  if (e === undefined) {
    e = 0;
    while (e < 8 && x >= (1n << BigInt(8 * e + 7 - e))) e++;
  }
  const out = [];
  if (e === 8) {
    out.push(0xFF);
    for (let i = 0; i < 8; i++) out.push(Number((x >> BigInt(8 * i)) & 0xFFn));
    return out;
  }
  const high = x >> BigInt(8 * e);
  if (high >= (1n << BigInt(7 - e))) throw new Error(`numWide: ${v} does not fit in ${e} extra bytes`);
  out.push(((0xFF00 >> e) & 0xFF) | Number(high));
  for (let i = 0; i < e; i++) out.push(Number((x >> BigInt(8 * i)) & 0xFFn));
  return out;
}
const num = (v) => numWide(v);

function bits(flags) {
  const out = new Array((flags.length + 7) >> 3).fill(0);
  flags.forEach((f, i) => { if (f) out[i >> 3] |= 0x80 >> (i & 7); });
  return out;
}

function rec(id, body, o) {
  const b = u8(body);
  const opt = o || {};
  const idb = opt.idWidth ? numWide(id, opt.idWidth) : num(id);
  return cat([idb, num(opt.size !== undefined ? opt.size : b.length), b]);
}

const utf16 = (s) => [...Buffer.from(s, 'utf16le')];
function namesBody(names, o) {
  const opt = o || {};
  const out = [0];
  names.forEach((n, i) => {
    out.push(...utf16(n));
    if (opt.term !== false || i < names.length - 1) out.push(0, 0);
  });
  return out;
}

function definedBody(vals, size) {
  const all = vals.every((v) => v !== null);
  const out = [all ? 1 : 0];
  if (!all) out.push(...bits(vals.map((v) => v !== null)));
  out.push(0);
  for (const v of vals) {
    if (v === null) continue;
    let x = BigInt(v);
    for (let i = 0; i < size; i++) { out.push(Number(x & 0xFFn)); x >>= 8n; }
  }
  return out;
}

/** MainStreamsInfo (kPackInfo … kEnd, without the 04) of one Copy folder
 *  holding `datas` as substreams. */
function copyStreams(datas, o) {
  const opt = o || {};
  const pack = cat(datas);
  const crcs = datas.map((d) => crc32(u8(d)));
  const r = [0x06, ...num(0), ...num(1), 0x09, ...num(pack.length), 0x00];
  r.push(0x07, 0x0B, ...num(1), 0x00, ...num(1), 0x01, 0x00);   // 1 folder, 1 coder: Copy (id 00)
  r.push(0x0C, ...num(pack.length), 0x00);
  r.push(0x08);
  if (datas.length !== 1) r.push(0x0D, ...num(datas.length));
  if (datas.length > 1) { r.push(0x09); for (const d of datas.slice(0, -1)) r.push(...num(d.length)); }
  const mode = opt.crcs === undefined ? true : opt.crcs;
  if (mode === true) { r.push(0x0A, 0x01); for (const c of crcs) r.push(...le32(c)); }
  else if (Array.isArray(mode)) {
    r.push(0x0A, 0x00, ...bits(mode));
    crcs.forEach((c, i) => { if (mode[i]) r.push(...le32(c)); });
  }
  r.push(0x00, 0x00);
  return { pack, info: u8(r) };
}

function header(o) {
  const parts = [[0x01]];
  if (o.main) parts.push([0x04], o.main);
  if (o.numFiles !== undefined) {
    parts.push([0x05], o.numFilesBytes || num(o.numFiles));
    for (const r of o.records || []) parts.push(r);
    parts.push([0x00]);
  }
  if (!o.noEnd) parts.push([0x00]);
  if (o.tail) parts.push(o.tail);
  return cat(parts);
}

function archive(packs, hdr, o) {
  const opt = o || {};
  const body = cat(packs);
  const h = u8(hdr);
  const start = Buffer.alloc(20);
  start.writeBigUInt64LE(BigInt(body.length), 0);
  start.writeBigUInt64LE(BigInt(h.length), 8);
  start.writeUInt32LE(opt.badHeaderCrc ? (crc32(h) ^ 1) >>> 0 : crc32(h), 16);
  const v = opt.version || [0, 4];
  const sig = Buffer.concat([Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, v[0], v[1]]), Buffer.alloc(4), start]);
  sig.writeUInt32LE(opt.badStartCrc ? (crc32(start) ^ 1) >>> 0 : crc32(start), 8);
  if (opt.blankStart) sig.fill(0, 8, 32);
  return cat([new Uint8Array(sig), body, h]);
}

/** The packs and the header of an archive built by archive(). */
function split(arc) {
  const dv = new DataView(arc.buffer, arc.byteOffset, arc.byteLength);
  const off = Number(dv.getBigUint64(12, true)), size = Number(dv.getBigUint64(20, true));
  return { body: arc.subarray(32, 32 + off), hdr: arc.subarray(32 + off, 32 + off + size) };
}

/** A raw Deflate stream of `pairs` × 2 empty dynamic-Huffman blocks (23
 *  bytes a pair, byte-aligned, so a pair repeats at distance 23: what an
 *  LZMA run of it packs to almost nothing), then `tail` in one final
 *  stored block (≤ 65,535 bytes). Inflated it is `tail`; the blocks before
 *  it give no output. `deflateEmptyUnit` is one pair. */
function deflateEmptyUnit() {
  const out = [];
  let acc = 0, n = 0;
  const put = (v, k) => { for (let i = 0; i < k; i++) { acc |= ((v >> i) & 1) << n; if (++n === 8) { out.push(acc); acc = 0; n = 0; } } };
  const huff = (code, len) => { for (let i = len - 1; i >= 0; i--) put((code >> i) & 1, 1); };
  for (let b = 0; b < 2; b++) {
    // Not final, dynamic; HLIT 257, HDIST 1, HCLEN 18 (codes 18, 0, 1).
    put(0, 1); put(2, 2); put(0, 5); put(0, 5); put(14, 4);
    const order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1];
    const cl = { 18: 1, 0: 2, 1: 2 };
    for (const sym of order) put(cl[sym] || 0, 3);
    // Lengths: 138 + 118 zeros (code 18), 1 (end of block), 1 (one distance).
    huff(0, 1); put(127, 7); huff(0, 1); put(107, 7); huff(3, 2); huff(2, 2);
    huff(0, 1);    // end of block
  }
  if (n !== 0) throw new Error('deflateEmptyUnit: not byte-aligned');
  return Uint8Array.from(out);
}
function deflateEmpty(pairs, tail) {
  const unit = deflateEmptyUnit();
  const t = u8(tail);
  const out = new Uint8Array(pairs * unit.length + 5 + t.length);
  for (let i = 0; i < pairs; i++) out.set(unit, i * unit.length);
  const at = pairs * unit.length;
  out[at] = 1;                                  // final, stored (aligned already)
  out[at + 1] = t.length & 0xFF; out[at + 2] = t.length >> 8;
  out[at + 3] = ~t.length & 0xFF; out[at + 4] = (~t.length >> 8) & 0xFF;
  out.set(t, at + 5);
  return out;
}

/** LZMA of `pairs` empty Deflate block pairs then `tail` in a stored block
 *  (deflateEmpty), packed by a run at distance 23: { bytes, props, size }. */
function lzmaOfDeflateEmpty(pairs, tail, dict) {
  const unit = deflateEmptyUnit();
  const all = deflateEmpty(pairs, tail);
  const c = new LzmaCraft({});
  for (const b of unit) c.lit(b);
  if (pairs > 1) c.run(unit.length - 1, (pairs - 1) * unit.length);
  for (let i = pairs * unit.length; i < all.length; i++) c.lit(all[i]);
  return { bytes: u8(c.finish()), props: u8(c.props(dict || (1 << 16))), size: all.length };
}

function lzmaOf(bytes) {
  const c = new LzmaCraft({});
  for (const b of bytes) c.lit(b);
  return { bytes: u8(c.finish()), props: u8(c.props(1 << 16)) };
}

function lzma2Stored(bytes, chunk) {
  const n = chunk || 65536;
  if (n === 1) {
    // One byte a chunk: 4 bytes of input per byte of output.
    const out = new Uint8Array(4 * bytes.length + 1);
    for (let i = 0; i < bytes.length; i++) { out[4 * i] = i ? 2 : 1; out[4 * i + 3] = bytes[i]; }
    return out;
  }
  const parts = [];
  for (let i = 0; i < bytes.length; i += n) {
    const k = Math.min(n, bytes.length - i);
    parts.push([i === 0 ? 1 : 2, (k - 1) >> 8, (k - 1) & 0xFF], bytes.subarray(i, i + k));
  }
  parts.push([0]);
  return cat(parts);
}

function encode(arc, o) {
  const opt = o || {};
  const { body, hdr } = split(arc);
  let packed, coder;
  const method = opt.method || 'lzma';
  if (method === 'lzma') {
    const z = lzmaOf(hdr);
    packed = z.bytes;
    coder = { id: opt.coderId || '030101', props: z.props };
  } else if (method === 'lzma2') {
    packed = lzma2Stored(hdr, opt.chunk);
    coder = { id: opt.coderId || '21', props: u8([16]) };
  } else {
    packed = hdr;
    coder = { id: opt.coderId || '00', props: u8([]) };
  }
  const idb = [...Buffer.from(coder.id, 'hex')];
  const r = [0x17, 0x06, ...num(body.length), ...num(1), 0x09, ...num(packed.length), 0x00];
  r.push(0x07, 0x0B, ...num(1), 0x00, ...num(1), idb.length | (coder.props.length ? 0x20 : 0), ...idb);
  if (coder.props.length) r.push(...num(coder.props.length), ...coder.props);
  r.push(0x0C, ...num(opt.size !== undefined ? opt.size : hdr.length));
  if (opt.crc !== false) r.push(0x0A, 0x01, ...le32(crc32(hdr)));
  r.push(0x00, 0x00);
  return archive([body, packed], r, opt);
}

// ── The cases ────────────────────────────────────────────────────────────
const MZ = cat([[0x4D, 0x5A], new Uint8Array(62)]);
const txt = (s) => u8(Buffer.from(s));
const FT = (y) => BigInt(Date.UTC(y, 0, 1)) * 10000n + 116444736000000000n;

/** A plain archive of files with data (one Copy folder) and `records`. */
function plainArc(datas, records, numFiles, o) {
  const opt = o || {};
  const s = datas.length ? copyStreams(datas, opt) : null;
  const hdr = header({ main: s && s.info, numFiles, records, tail: opt.tail, noEnd: opt.noEnd, numFilesBytes: opt.numFilesBytes });
  return archive(s ? [s.pack] : [], hdr, opt);
}

/** A plain archive of two files with data (a.txt, evil.exe, or `names2`)
 *  whose header is padded to exactly `n` bytes with a kDummy record of zeros (7-Zip
 *  opens it). */
function paddedList(n, names2) {
  const s = copyStreams([txt('hello\n'), MZ]);
  const names = rec(0x11, namesBody(names2 || ['a.txt', 'evil.exe']));
  const make = (pad) => header({ main: s.info, numFiles: 2, records: [names, rec(0x19, new Uint8Array(pad))] });
  let pad = Math.max(0, n - make(0).length);
  while (pad > 0 && make(pad).length > n) pad--;
  return archive([s.pack], make(pad));
}

function cases() {
  const out = [];
  const add = (name, bytes, about, both) => {
    out.push({ name, bytes, about });
    if (both !== false) out.push({ name: name + '-enc', bytes: encode(bytes), about: about + ' (header LZMA-encoded)' });
  };
  const N = (names, o) => rec(0x11, namesBody(names, o));
  const D2 = [txt('hello\n'), MZ];

  add('control', plainArc(D2, [N(['a.txt', 'evil.exe'])], 2), 'two files with data');
  // A file with data whose attributes carry the directory bit is a file.
  add('attr-dir-on-file', plainArc(D2, [N(['readme.txt', 'invoice.pdf.exe']), rec(0x15, definedBody([0x20, 0x30], 4))], 2),
    'a file with data and the directory attribute');
  // An empty stream with no kEmptyFile record is a directory.
  add('empty-stream-no-emptyfile', plainArc([txt('x')], [N(['setup.exe', 'payload.txt']), rec(0x0E, bits([true, false]))], 2),
    'an empty stream without an empty-file record: a directory');
  add('empty-file-dir-attr', plainArc([MZ], [N(['run.exe', 'b.bin']), rec(0x0E, bits([true, false])), rec(0x0F, bits([true])),
    rec(0x15, definedBody([0x10, 0x20], 4))], 2), 'an empty file with the directory attribute: a file');
  // Undefined CRCs: 4 bytes per defined CRC, not per stream. The bytes a
  // reader that skips 4 per stream lands on hold a decoy file list.
  {
    const K = 21;
    const names = Array.from({ length: K - 1 }, (_, i) => `part${String(i).padStart(2, '0')}.txt`).concat(['evil.exe']);
    const datas = names.slice(0, -1).map((_, i) => txt(`part ${i}\n`)).concat([MZ]);
    const crcs = [true].concat(new Array(K - 1).fill(false));
    const decoy = cat([[0x00, 0x00, 0x05], num(1), N(['invoice.pdf']), [0x00, 0x00]]);
    const build = (off) => {
      const vals = new Uint8Array(8 * K);
      vals.set(decoy, off);
      return plainArc(datas, [rec(0x12, cat([[0x01, 0x00], vals])), N(names)], K, { crcs });
    };
    const probe = build(0);
    const { hdr } = split(probe);
    let crcAt = -1;
    for (let i = 0; i + 1 < hdr.length; i++) if (hdr[i] === 0x0A && hdr[i + 1] === 0x00) { crcAt = i + 2 + ((K + 7) >> 3); break; }
    const land = crcAt + 4 * K;
    let ct = -1;
    for (let i = 0; i < hdr.length; i++) if (hdr[i] === 0x12) { ct = i; break; }
    const valStart = ct + 1 + num(2 + 8 * K).length + 2;
    add('crc-undefined-decoy', build(land - valStart), 'CRCs not all defined, a decoy list where a per-stream skip lands');
  }
  // Folder CRCs only some defined: two folders, substream CRCs.
  {
    const a = txt('first\n'), b = MZ;
    const r = [0x06, 0x00, 0x02, 0x09, ...num(a.length), ...num(b.length), 0x00];
    r.push(0x07, 0x0B, 0x02, 0x00, 0x01, 0x01, 0x00, 0x01, 0x01, 0x00);
    r.push(0x0C, ...num(a.length), ...num(b.length));
    r.push(0x0A, 0x00, ...bits([false, true]), ...le32(crc32(b)), 0x00);
    r.push(0x08, 0x0A, 0x00, ...bits([true]), ...le32(crc32(a)), 0x00, 0x00);
    const hdr = header({ main: u8(r), numFiles: 2, records: [N(['a.txt', 'evil.exe'])] });
    add('folder-crc-partial', archive([cat([a, b])], hdr), 'two folders, one folder CRC defined');
  }
  // Ids and numbers written in more bytes than they need.
  {
    const names = ['a.txt', 'b.txt', 'c.txt', 'd.txt', 'evil.exe'];
    const datas = [txt('1'), txt('2'), txt('3'), txt('4'), MZ];
    const vals = new Uint8Array(8 * names.length);
    const decoy = cat([N(['a.pdf']), [0x00, 0x00]]);
    const sizeEnc = num(2 + vals.length);
    vals.set(decoy, 18 - sizeEnc.length - 2);
    const ct = rec(0x12, cat([[0x01, 0x00], vals]), { idWidth: 1 });
    add('id-two-bytes', plainArc(datas, [ct, N(names)], names.length), 'a record id written in two bytes, a decoy behind a one-byte reading');
    add('id-two-bytes-control', plainArc(datas, [rec(0x12, cat([[0x01, 0x00], vals])), N(names)], names.length), 'the same, id in one byte');
    add('numfiles-wide', plainArc(D2, [N(['a.txt', 'evil.exe'])], 2, { numFilesBytes: numWide(2, 3) }), 'the file count written in four bytes');
    add('name-id-wide', plainArc(D2, [rec(0x11, namesBody(['a.txt', 'evil.exe']), { idWidth: 7 })], 2), 'kName written in eight bytes');
    add('name-size-wide', plainArc(D2, [cat([[0x11], numWide(namesBody(['a.txt', 'evil.exe']).length, 2), namesBody(['a.txt', 'evil.exe'])])], 2),
      'a record size written in three bytes');
  }
  // Sizes come from the substreams.
  add('sizes', plainArc([new Uint8Array(334).fill(0x61), new Uint8Array(240).fill(0x62)], [N(['a.bin', 'b.txt'])], 2), 'two sizes');
  // Start header blank: the end header is found at the end of the file.
  add('start-blank', plainArc([MZ], [N(['invoice.pdf.exe'])], 1, { blankStart: true }), 'a blank start header', false);
  out.push({ name: 'start-blank-enc', bytes: (() => { const e = encode(plainArc([MZ], [N(['invoice.pdf.exe'])], 1)); e.fill(0, 8, 32); return e; })(), about: 'a blank start header, encoded header' });
  {
    const many = Array.from({ length: 60 }, (_, i) => `file-with-a-long-name-${i}.txt`);
    add('start-blank-far', plainArc(many.map((_, i) => txt(String(i))), [N(many)], many.length, { blankStart: true }),
      'a blank start header and a list longer than 512 bytes', false);
  }
  add('start-crc-bad', plainArc(D2, [N(['a.txt', 'evil.exe'])], 2, { badStartCrc: true }), 'a start header that does not match its CRC', false);
  add('header-crc-bad', plainArc(D2, [N(['a.txt', 'evil.exe'])], 2, { badHeaderCrc: true }), 'a file list that does not match its CRC', false);
  add('version-1', plainArc(D2, [N(['a.txt', 'evil.exe'])], 2, { version: [1, 0] }), 'format version 1.0', false);
  // Names.
  add('names-noterm', plainArc(D2, [N(['a.txt', 'evil.exe'], { term: false })], 2), 'the last name without its end');
  add('names-odd', plainArc(D2, [rec(0x11, cat([namesBody(['a.txt', 'evil.exe']), [0x41]]))], 2), 'a byte after the last name');
  add('names-fewer', plainArc([txt('1'), txt('2'), MZ], [N(['a.txt', 'b.txt'])], 3), 'fewer names than files');
  add('names-more', plainArc([txt('1')], [N(['a.txt', 'evil.exe'])], 1), 'more names than files');
  add('names-twice', plainArc(D2, [N(['evil.exe', 'x.scr']), N(['a.txt', 'b.txt'])], 2), 'two name records: the last counts');
  add('names-empty', plainArc([txt('1'), txt('2'), MZ], [N(['a.txt', '', 'c.exe'])], 3), 'an empty name');
  add('names-none', plainArc(D2, [], 2), 'no name record');
  add('names-external', plainArc(D2, [rec(0x11, [0x01, 0x00])], 2), 'names in an additional stream that does not exist');
  // Additional streams: the names in a Copy folder of their own.
  {
    const nb = u8(namesBody(['a.txt', 'evil.exe']).slice(1));
    const s = copyStreams(D2);
    const add1 = [0x06, ...num(s.pack.length), 0x01, 0x09, ...num(nb.length), 0x00,
      0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C, ...num(nb.length), 0x00, 0x00];
    const hdr = cat([[0x01, 0x03], add1, [0x04], s.info, [0x05, 0x02], rec(0x11, [0x01, 0x00]), [0x00, 0x00]]);
    add('names-additional', archive([s.pack, nb], hdr), 'names in an additional stream (a Copy folder)', false);
  }
  // Empty streams, empty files, anti items.
  add('emptyfile-before-emptystream', plainArc([MZ], [rec(0x0F, bits([true])), rec(0x0E, bits([true, false])), N(['run.exe', 'data.bin'])], 2),
    'the empty-file record before the empty-stream one');
  add('anti', plainArc([MZ], [rec(0x0E, bits([true, false])), rec(0x0F, bits([true])), rec(0x10, bits([true])), N(['gone.exe', 'data.bin'])], 2), 'an anti item');
  add('emptystream-twice', plainArc([MZ], [rec(0x0E, bits([false, true])), rec(0x0E, bits([true, false])), N(['evil.exe', 'dir'])], 2),
    'two empty-stream records: the last counts');
  add('emptystream-short', plainArc([MZ], [rec(0x0E, [0x80]), N(Array.from({ length: 12 }, (_, i) => `f${i}`))], 12),
    'an empty-stream vector shorter than the files');
  add('times-some', plainArc([txt('a'), txt('b'), txt('c'), txt('d')], [N(['a', 'b', 'c', 'd']), rec(0x14, definedBody([null, FT(2001), null, FT(2003)], 8))], 4),
    'times defined for some files');
  add('times-short', plainArc([txt('a'), txt('b'), txt('c')], [N(['a', 'b', 'c']), rec(0x14, cat([[1, 0], new Uint8Array(16)]))], 3), 'a time record short of its values');
  add('attr-external', plainArc(D2, [N(['a.txt', 'evil.exe']), rec(0x15, [0x01, 0x01, 0x00])], 2), 'attributes in an additional stream that does not exist');
  add('attr-twice', plainArc(D2, [N(['a.txt', 'evil.exe']), rec(0x15, definedBody([0x20, 0x20], 4)), rec(0x15, definedBody([0x20, 0x10], 4))], 2), 'two attribute records');
  add('dummy-nonzero', plainArc(D2, [N(['a.txt', 'evil.exe']), rec(0x19, [0, 1, 0])], 2), 'a padding record that holds data');
  add('dummy-zero', plainArc(D2, [N(['a.txt', 'evil.exe']), rec(0x19, new Uint8Array(40))], 2), 'a padding record of zeros');
  add('unknown-prop', plainArc(D2, [N(['a.txt', 'evil.exe']), rec(0x1A, [0, 1, 2]), rec(0x30, txt('xyz'))], 2), 'properties 7-Zip does not know');
  add('record-past-end', plainArc(D2, [N(['a.txt', 'evil.exe']), cat([[0x15], num(200), [0x01, 0x00]])], 2), 'a record whose size runs past the list');
  add('record-longer', plainArc(D2, [N(['a.txt', 'evil.exe']), rec(0x15, cat([definedBody([0x20, 0x20], 4), [0]]))], 2), 'a record longer than its values');
  add('no-final-end', plainArc(D2, [N(['a.txt', 'evil.exe'])], 2, { noEnd: true }), 'no end marker after the file list');
  add('tail-after-end', plainArc(D2, [N(['a.txt', 'evil.exe'])], 2, { tail: [0x05, 0x01] }), 'bytes after the end marker');
  // Streams.
  {
    const s = copyStreams(D2);
    const bad = u8(s.info);
    const sizesAt = [...bad].indexOf(0x09, 10);
    const over = cat([bad.subarray(0, sizesAt + 1), num(9999), bad.subarray(sizesAt + 2)]);
    add('substream-sizes-over', archive([s.pack], header({ main: over, numFiles: 2, records: [N(['a.txt', 'evil.exe'])] })), 'substream sizes larger than their folder');
  }
  {
    // A folder whose coder has two outputs (7-Zip reads one).
    const a = txt('data');
    const r = [0x06, 0x00, 0x01, 0x09, ...num(a.length), 0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x11, 0x00, 0x01, 0x02, 0x00, 0x01,
      0x0C, ...num(a.length), ...num(a.length), 0x00, 0x00];
    add('coder-two-outputs', archive([a], header({ main: u8(r), numFiles: 1, records: [N(['a.txt'])] })), 'a coder with two outputs');
  }
  {
    // Two folders, the second with no substreams (an empty folder), then a file.
    const a = txt('one'), b = txt('two');
    const r = [0x06, 0x00, 0x02, 0x09, ...num(a.length), ...num(b.length), 0x00];
    r.push(0x07, 0x0B, 0x02, 0x00, 0x01, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C, ...num(a.length), ...num(b.length), 0x00);
    r.push(0x08, 0x0D, 0x01, 0x00, 0x00, 0x00);
    add('folder-no-substreams', archive([cat([a, b])], header({ main: u8(r), numFiles: 1, records: [N(['one.txt'])] })), 'a folder with no substreams');
  }
  {
    // A folder using more packed streams than PackInfo has.
    const a = txt('x');
    const r = [0x06, 0x00, 0x01, 0x09, 0x01, 0x00, 0x07, 0x0B, 0x02, 0x00, 0x01, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C, 0x01, 0x01, 0x00, 0x00];
    add('folders-past-packs', archive([a], header({ main: u8(r), numFiles: 2, records: [N(['a', 'b'])] })), 'two folders, one packed stream');
  }
  // The method id as a number: LZMA2 written with a leading zero byte.
  out.push({ name: 'coder-id-leading-zero', bytes: encode(plainArc(D2, [N(['a.txt', 'evil.exe'])], 2), { method: 'lzma2', coderId: '0021' }), about: 'an encoded header whose LZMA2 id is written 00 21' });
  out.push({ name: 'header-lzma2-onebyte', bytes: encode(plainArc(D2, [N(['a.txt', 'evil.exe'])], 2), { method: 'lzma2', chunk: 1 }), about: 'an encoded header in one-byte LZMA2 chunks' });
  out.push({ name: 'header-copy', bytes: encode(plainArc(D2, [N(['a.txt', 'evil.exe'])], 2), { method: 'copy' }), about: 'an encoded header stored (Copy)' });
  // Many files: past the entry cap.
  {
    const n = 10003;
    const names = Array.from({ length: n }, (_, i) => `f${i}`);
    add('files-over-cap', plainArc([], [N(names), rec(0x0E, bits(new Array(n).fill(true))), rec(0x0F, bits(new Array(n).fill(true)))], n),
      'more files than Loupe lists', false);
  }
  add('empty-archive', archive([], new Uint8Array(0)), 'an empty archive', false);
  return out;
}

/** A folder record's bytes (coders, bind pairs, packed streams). */
function folderBytes(f) {
  const hx = (h) => (typeof h === 'string' ? [...Buffer.from(h, 'hex')] : [...(h || [])]);
  const out = num(f.coders.length);
  for (const c of f.coders) {
    const id = hx(c.id), pr = hx(c.props);
    const complex = (c.nIn || 1) !== 1 || (c.nOut || 1) !== 1;
    out.push(id.length | (complex ? 0x10 : 0) | (pr.length ? 0x20 : 0), ...id);
    if (complex) out.push(...num(c.nIn), ...num(c.nOut));
    if (pr.length) out.push(...num(pr.length), ...pr);
  }
  for (const [a, b] of f.bindPairs || []) out.push(...num(a), ...num(b));
  if ((f.packed || [0]).length > 1) for (const k of f.packed) out.push(...num(k));
  return out;
}

function folderArc(folders, files, o) {
  const opt = o || {};
  const packs = [];
  for (const f of folders) for (const p of f.packs) packs.push(u8(p));
  const r = [0x06, ...num(0), ...num(packs.length), 0x09];
  for (const p of packs) r.push(...num(p.length));
  r.push(0x00, 0x07, 0x0B, ...num(folders.length), 0x00);
  for (const f of folders) r.push(...folderBytes(f));
  r.push(0x0C);
  for (const f of folders) for (const v of f.unpackSizes) r.push(...num(v));
  const fcrc = folders.map((f) => (f.folderCrc === undefined ? null : f.folderCrc));
  if (fcrc.some((c) => c !== null)) {
    r.push(0x0A, ...(fcrc.every((c) => c !== null) ? [0x01] : [0x00, ...bits(fcrc.map((c) => c !== null))]));
    for (const c of fcrc) if (c !== null) r.push(...le32(c));
  }
  r.push(0x00, 0x08, 0x0D);
  const counts = opt.counts || folders.map((f) => f.streams.length);
  for (const n of counts) r.push(...num(n));
  r.push(0x09);
  const sizes = opt.sizes || [].concat(...folders.map((f) => f.streams.slice(0, -1)));
  for (const v of sizes) r.push(...num(v));
  // Digests for every stream not covered by its folder's own CRC.
  const dig = [];
  folders.forEach((f, i) => {
    if (f.streams.length === 1 && fcrc[i] !== null) return;
    for (let k = 0; k < f.streams.length; k++) dig.push(f.crcs ? f.crcs[k] : null);
  });
  if (dig.length && dig.some((c) => c !== null)) {
    r.push(0x0A, ...(dig.every((c) => c !== null) ? [0x01] : [0x00, ...bits(dig.map((c) => c !== null))]));
    for (const c of dig) if (c !== null) r.push(...le32(c));
  }
  r.push(0x00, 0x00);
  const n = files.length;
  const records = [rec(0x11, namesBody(files.map((f) => f.name)))];
  const es = files.map((f) => !!(f.empty || f.dir));
  if (es.some(Boolean)) {
    records.push(rec(0x0E, bits(es)));
    const ef = files.filter((f) => f.empty || f.dir).map((f) => !f.dir);
    if (ef.some(Boolean)) records.push(rec(0x0F, bits(ef)));
  }
  for (const x of opt.records || []) records.push(x);
  const hdr = header({ main: u8(r), numFiles: n, records });
  return archive(packs, hdr, opt);
}

module.exports = { deflateEmpty, deflateEmptyUnit, lzmaOfDeflateEmpty, crc32, num, numWide, rec, namesBody, bits, definedBody, copyStreams, header, archive, split, encode, lzma2Stored, plainArc, paddedList, cases, cat, MZ, folderArc, folderBytes, lzmaOf };
