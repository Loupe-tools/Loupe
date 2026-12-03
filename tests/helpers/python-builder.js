'use strict';
// ════════════════════════════════════════════════════════════════════════════
// python-builder.js — Python marshal data, .pyc files, PyInstaller archives
// (CArchive + PYZ) and py2exe script resources, built byte by byte for the
// tests: well formed, or with whichever field a test wants to lie.
//
//   marshal(value, layout)   value: null, true, false, an integer, a string
//       (Python 3 str; a Python 2 str under 'py2'), { bytes }, { tuple },
//       { list }, { dict: [[k, v]] }, { code } (see `code`), { raw: bytes }
//       (written as is). layout: 'py2' | 'py30' | 'py38' | 'py311'.
//   code(fields)             a code object value: name, filename, consts,
//       names, varnames, firstlineno, argcount, bytecode (Uint8Array) …
//   pyc(version, magic, body)          a .pyc: header for the version, body
//   carchive(entries, opts)  [{ name, type, data, compress }] → archive
//       with its TOC and 88-byte cookie (opts: pyver, lib, magic, size24)
//   pyz(modules, opts)       [{ name, kind, data }] → PYZ (opts: magic,
//       encrypt: (blob, index) => blob)
//   py2exeScript(codeList)   the PYTHONSCRIPT resource bytes
// ════════════════════════════════════════════════════════════════════════════

const zlib = require('node:zlib');

const concat = (parts) => {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const i32 = (v) => { const b = new Uint8Array(4); new DataView(b.buffer).setInt32(0, v, true); return b; };
const u8 = (...xs) => Uint8Array.from(xs);
const utf8 = (s) => new TextEncoder().encode(s);

function code(f) {
  return {
    code: {
      argcount: 0, posonly: 0, kwonly: 0, nlocals: 0, stacksize: 1, flags: 0,
      bytecode: new Uint8Array([0x53, 0x00]), consts: [null], names: [], varnames: [],
      filename: 'x.py', name: '<module>', qualname: null, firstlineno: 1, ...f,
    },
  };
}

function marshal(v, layout) {
  const L = layout || 'py311';
  const py2 = L === 'py2';
  if (v === null) return u8(0x4E);
  if (v === true) return u8(0x54);
  if (v === false) return u8(0x46);
  if (typeof v === 'number') return concat([u8(0x69), i32(v)]);
  if (typeof v === 'string') { const b = utf8(v); return concat([u8(py2 ? 0x73 : 0x75), i32(b.length), b]); }
  if (v.raw) return v.raw;
  if (v.bytes) return concat([u8(0x73), i32(v.bytes.length), v.bytes]);
  if (v.tuple) return concat([u8(0x28), i32(v.tuple.length), ...v.tuple.map(x => marshal(x, L))]);
  if (v.list) return concat([u8(0x5B), i32(v.list.length), ...v.list.map(x => marshal(x, L))]);
  if (v.dict) return concat([u8(0x7B), ...v.dict.flatMap(([k, x]) => [marshal(k, L), marshal(x, L)]), u8(0x30)]);
  if (v.code) {
    const c = v.code;
    const parts = [u8(0x63), i32(c.argcount)];
    if (L === 'py38' || L === 'py311') parts.push(i32(c.posonly));
    if (L !== 'py2') parts.push(i32(c.kwonly));
    if (L !== 'py311') parts.push(i32(c.nlocals));
    parts.push(i32(c.stacksize), i32(c.flags));
    parts.push(marshal({ bytes: c.bytecode }, L), marshal({ tuple: c.consts }, L), marshal({ tuple: c.names }, L));
    if (L === 'py311') {
      parts.push(marshal({ tuple: c.varnames }, L), marshal({ bytes: new Uint8Array(c.varnames.length) }, L));
    } else {
      parts.push(marshal({ tuple: c.varnames }, L), marshal({ tuple: [] }, L), marshal({ tuple: [] }, L));
    }
    parts.push(marshal(c.filename, L), marshal(c.name, L));
    if (L === 'py311') parts.push(marshal(c.qualname || c.name, L));
    parts.push(i32(c.firstlineno), marshal({ bytes: new Uint8Array(0) }, L));
    if (L === 'py311') parts.push(marshal({ bytes: new Uint8Array(0) }, L));
    return concat(parts);
  }
  throw new Error('python-builder: cannot marshal ' + JSON.stringify(v));
}

// Header sizes and released magics by version.
const MAGIC = { '2.7': 62211, '3.4': 3310, '3.7': 3394, '3.8': 3413, '3.10': 3439, '3.11': 3495, '3.12': 3531, '3.13': 3571, '3.14': 3627 };
function pyc(version, body, magic) {
  const m = magic || MAGIC[version];
  const [maj, min] = version.split('.').map(Number);
  const size = maj < 3 || min <= 2 ? 8 : min <= 6 ? 12 : 16;
  const h = new Uint8Array(size);
  h[0] = m & 0xFF; h[1] = m >> 8; h[2] = 0x0D; h[3] = 0x0A;
  return concat([h, body]);
}

const be32 = (v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, false); return b; };

// A CArchive: entry data, the TOC, the cookie. `entries[i].lie` overrides
// TOC fields ({ pos, stored, size, entrySize }) after layout.
function carchive(entries, opts) {
  const o = opts || {};
  const data = [];
  let dlen = 0;
  const toc = [];
  for (const e of entries) {
    const payload = e.data || new Uint8Array(0);
    const stored = e.compress ? new Uint8Array(zlib.deflateSync(payload, { level: 9 })) : payload;
    const pos = dlen;
    data.push(stored); dlen += stored.length;
    let nm = concat([utf8(e.name), u8(0)]);
    const pad = (16 - ((18 + nm.length) % 16)) % 16;
    nm = concat([nm, new Uint8Array(pad)]);
    const lie = e.lie || {};
    const es = lie.entrySize !== undefined ? lie.entrySize : 18 + nm.length;
    toc.push(concat([be32(es), be32(lie.pos !== undefined ? lie.pos : pos), be32(lie.stored !== undefined ? lie.stored : stored.length),
      be32(lie.size !== undefined ? lie.size : payload.length), u8(e.compress ? 1 : 0, e.type.charCodeAt(0)), nm]));
  }
  const tocBytes = concat(toc);
  const tocOff = dlen;
  const size = o.size24 ? 24 : 88;
  const total = dlen + tocBytes.length + size;
  const cookie = new Uint8Array(size);
  cookie.set(o.magic || u8(0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E), 0);
  const dv = new DataView(cookie.buffer);
  dv.setUint32(8, o.length !== undefined ? o.length : total, false);
  dv.setUint32(12, o.tocOffset !== undefined ? o.tocOffset : tocOff, false);
  dv.setInt32(16, o.tocLength !== undefined ? o.tocLength : tocBytes.length, false);
  dv.setInt32(20, o.pyver !== undefined ? o.pyver : 314, false);
  if (!o.size24) cookie.set(utf8(o.lib || 'python314.dll'), 24);
  return concat([...data, tocBytes, cookie]);
}

function pyz(modules, opts) {
  const o = opts || {};
  const m = o.magic || 3627;
  const head = concat([utf8('PYZ\0'), u8(m & 0xFF, m >> 8, 0x0D, 0x0A), new Uint8Array(4)]);
  const blobs = [];
  const toc = [];
  let off = head.length;
  modules.forEach((x, i) => {
    let blob = x.raw ? x.raw : new Uint8Array(zlib.deflateSync(x.data || new Uint8Array(0), { level: 9 }));
    if (o.encrypt) blob = o.encrypt(blob, i);
    toc.push({ tuple: [x.name, { tuple: [x.kind || 0, off, blob.length] }] });
    blobs.push(blob);
    off += blob.length;
  });
  const tocBytes = o.tocRaw || marshal(o.dictToc ? { dict: toc.map(t => [t.tuple[0], t.tuple[1]]) } : { list: toc }, o.layout || 'py311');
  const out = concat([head, ...blobs, tocBytes]);
  new DataView(out.buffer).setInt32(8, o.tocOffset !== undefined ? o.tocOffset : off, false);
  return out;
}

function py2exeScript(codeList, zipPath) {
  const z = utf8(zipPath || '');
  return concat([i32(0x78563412), i32(0), i32(0), i32(codeList.length), z, u8(0), codeList, u8(0, 0)]);
}

module.exports = { marshal, code, pyc, carchive, pyz, py2exeScript, concat, MAGIC, utf8, u8, i32 };
