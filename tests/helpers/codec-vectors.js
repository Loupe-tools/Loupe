'use strict';
// codec-vectors.js — what the codec tests share: the codecs loaded in a vm
// context, the vectors in tests/fixtures/codecs/ (made with Python's lzma
// by scripts/misc/generate_codec_vectors.py), a reader that drains a
// stream, and a builder for 7-Zip archives with an encoded header.
// The bzip2 vectors come from Python's bz2 and the bzip2 command, the NSIS
// ones from makensis (the same script).

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { loadModules } = require('./load-bundle.js');

const DIR = path.join(__dirname, '..', 'fixtures', 'codecs');
const CODECS = ['src/constants.js', 'src/codecs/codec-budget.js', 'src/codecs/lzma.js', 'src/codecs/filters.js',
  'src/codecs/xz.js', 'src/codecs/bzip2.js', 'src/codecs/inflate.js', 'src/codecs/sevenz-folder.js'];

function loadCodecs(extra) {
  return loadModules(CODECS.concat(extra || []), {
    expose: ['Codecs', 'CodecBudget', 'Lzma', 'Filters', 'Xz', 'Bzip2', 'Inflate', 'SevenZFolder', 'PARSER_LIMITS', 'SevenZRenderer', 'SevenZMembers', 'ArchiveBudget', 'InnerFiles',
      '_SevenZReader', '_SevenZCursor', 'Verdict'],
  });
}

const vectors = JSON.parse(fs.readFileSync(path.join(DIR, 'vectors.json'), 'utf8'));
const vec = (name) => vectors.find((v) => v.file === name);
const bytesOf = (name) => new Uint8Array(fs.readFileSync(path.join(DIR, name)));
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const hex = (h) => new Uint8Array(Buffer.from(h || '', 'hex'));

/** Reads a stream to its end in slices of `slice` (or a list of sizes,
 *  cycled). Checks the contract on the way: chunks are 1..max bytes, a
 *  stopped stream keeps returning null with the same error. */
function drain(stream, slice, limit) {
  const sizes = Array.isArray(slice) ? slice : [slice || (1 << 20)];
  const parts = [];
  let n = 0, k = 0, c;
  const cap = limit || Infinity;
  while (n < cap) {
    const want = sizes[k++ % sizes.length];
    c = stream.read(want);
    if (c === null) break;
    if (!(c instanceof Uint8Array) && !(c && c.constructor && c.constructor.name === 'Uint8Array')) throw new Error('read() returned a non-Uint8Array');
    if (c.length < 1 || c.length > want) throw new Error(`read(${want}) returned ${c.length} bytes`);
    parts.push(Buffer.from(c.buffer, c.byteOffset, c.length));
    n += c.length;
  }
  const err = stream.error;
  if (c === null) {
    if (stream.read(10) !== null) throw new Error('read() after the end returned data');
    if (JSON.stringify(stream.error) !== JSON.stringify(err)) throw new Error('the error changed after the stop');
  }
  return { bytes: Buffer.concat(parts), error: err };
}

// ── 7-Zip archives with an encoded header ─────────────────────────────────
function num(v) {
  // 7z UINT64: as many leading one-bits in the first byte as extra bytes
  // follow (little-endian); the first byte's other bits are the top.
  // A BigInt for values past 2^53 - 1.
  if (typeof v === 'bigint') {
    let e = 0;
    while (e < 8 && v >= (1n << BigInt(8 * e + 7 - e))) e++;
    const out = [((0xFF00 >> e) & 0xFF) | (e < 8 ? Number(v >> BigInt(8 * e)) : 0)];
    for (let i = 0; i < e; i++) out.push(Number((v >> BigInt(8 * i)) & 0xFFn));
    return out;
  }
  for (let e = 0; e <= 8; e++) {
    if (e < 8 && v >= Math.pow(2, 8 * e + 7 - e)) continue;
    const out = [((0xFF00 >> e) & 0xFF) | (e < 8 ? Math.floor(v / Math.pow(2, 8 * e)) : 0)];
    for (let i = 0; i < e; i++) out.push(Math.floor(v / Math.pow(2, 8 * i)) & 0xFF);
    return out;
  }
  return [];
}

function crc32(b) {
  let c = ~0;
  for (let i = 0; i < b.length; i++) {
    c ^= b[i];
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
  }
  return (~c) >>> 0;
}
const le32 = (v) => [v & 0xFF, (v >>> 8) & 0xFF, (v >>> 16) & 0xFF, (v >>> 24) & 0xFF];

/** The bytes of a folder record. coders: [{ id: hex, props: hex, nIn, nOut }]. */
function folderRecord(f) {
  const out = num(f.coders.length);
  for (const c of f.coders) {
    const id = hex(c.id), pr = hex(c.props);
    const complex = (c.nIn || 1) !== 1 || (c.nOut || 1) !== 1;
    out.push(id.length | (complex ? 0x10 : 0) | (pr.length ? 0x20 : 0), ...id);
    if (complex) out.push(...num(c.nIn), ...num(c.nOut));
    if (pr.length) out.push(...num(pr.length), ...pr);
  }
  for (const [a, b] of f.bindPairs) out.push(...num(a), ...num(b));
  if (f.packed.length > 1) for (const p of f.packed) out.push(...num(p));
  return out;
}

/** A linear chain (outermost coder first) as a folder. */
function chain(coders, sizes) {
  const n = coders.length;
  return {
    coders: coders.map((c) => ({ id: c.id, props: c.props || '', nIn: 1, nOut: 1 })),
    bindPairs: Array.from({ length: n - 1 }, (_, i) => [i, i + 1]),
    packed: [n - 1],
    unpackSizes: sizes,
  };
}

/** A 7z archive: signature header, the packed streams, then an encoded
 *  header describing `folder` over them. `o.record` replaces the encoded
 *  header record; `o.crc` the folder CRC (null: none). */
function build7z(packs, folder, o) {
  const opt = o || {};
  let rec = opt.record;
  if (!rec) {
    rec = [0x17, 0x06, ...num(0), ...num(packs.length), 0x09];
    for (const p of packs) rec.push(...num(p.length));
    rec.push(0x00, 0x07, 0x0B, ...num(1), 0x00, ...folderRecord(folder), 0x0C);
    for (const s of folder.unpackSizes) rec.push(...num(s));
    if (opt.crc !== null && opt.crc !== undefined) rec.push(0x0A, 0x01, ...le32(opt.crc));
    rec.push(0x00, 0x00);
  }
  const body = Buffer.concat(packs.map((p) => Buffer.from(p)));
  const record = Buffer.from(rec);
  const start = Buffer.alloc(20);
  start.writeBigUInt64LE(BigInt(body.length), 0);
  start.writeBigUInt64LE(BigInt(record.length), 8);
  start.writeUInt32LE(crc32(record), 16);
  const sig = Buffer.concat([Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4]), Buffer.alloc(4), start]);
  sig.writeUInt32LE(crc32(start), 8);
  return new Uint8Array(Buffer.concat([sig, body, record]));
}

module.exports = { loadCodecs, vectors, vec, bytesOf, sha, hex, drain, build7z, folderRecord, chain, num, crc32, DIR };
