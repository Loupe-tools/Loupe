'use strict';
// ════════════════════════════════════════════════════════════════════════════
// java-class-builder.js — inert Java class files and JARs, built in Node.
//
// There is no JDK on the build machines, and the JAR samples must be inert,
// so classes are written byte by byte: a constant pool with the strings and
// method references a sample's code uses, and methods whose Code attribute
// pushes those strings, invokes those methods and builds strings from byte
// arrays, the way javac lays them out. The stack is not balanced, so no JVM
// would load a class: the verifier rejects it. Loupe reads the same
// structures a real class has.
//
//   classFile({ name, superName, interfaces, major, methods: [{ name, desc,
//     strings, calls: [[owner, name, desc, 'virtual'|'static'|'special'|
//     'interface']], arrays: ['text built from a byte[]'],
//     code: (h) => [bytes…] }], pool: (h) => {} }) → Buffer
//     `code` writes instructions of its own after the others, with `h`
//     the pool: h.str(s), h.cls(n), h.mref(o, n, d, iface), h.fref(o, n, d),
//     h.int(n), h.long(n), h.mh(kind, o, n, d, iface), h.indy(name, desc,
//     bsm, args) (bsm = h.mh(…); args = pool indexes; it writes the
//     BootstrapMethods attribute), h.u16(n) → [hi, lo].
//   zip([[path, Buffer|string], …], opts) → Buffer   (deflated, fixed dates;
//     opts.flags / opts.store / opts.centralName per entry: (name, i) → …)
//   jar(classes, { manifest: {…}, files: [[path, data]] }) → Buffer
// ════════════════════════════════════════════════════════════════════════════

const zlib = require('node:zlib');

function classFile(spec) {
  const pool = [];
  const keys = new Map();
  const add = (key, bytes) => {
    if (keys.has(key)) return keys.get(key);
    pool.push(bytes);
    const idx = pool.length;
    keys.set(key, idx);
    return idx;
  };
  const u16 = (n) => Buffer.from([(n >> 8) & 0xff, n & 0xff]);
  const utf8 = (s) => { const b = Buffer.from(String(s), 'utf8'); return add('u:' + s, Buffer.concat([Buffer.from([1]), u16(b.length), b])); };
  const cls = (n) => { const i = utf8(n); return add('c:' + n, Buffer.concat([Buffer.from([7]), u16(i)])); };
  const str = (s) => { const i = utf8(s); return add('s:' + s, Buffer.concat([Buffer.from([8]), u16(i)])); };
  const nat = (n, d) => { const a = utf8(n), b = utf8(d); return add('n:' + n + d, Buffer.concat([Buffer.from([12]), u16(a), u16(b)])); };
  const mref = (o, n, d, iface) => {
    const c = cls(o), t = nat(n, d);
    return add((iface ? 'i:' : 'm:') + o + '.' + n + d, Buffer.concat([Buffer.from([iface ? 11 : 10]), u16(c), u16(t)]));
  };

  const fref = (o, n, d) => {
    const c = cls(o), t = nat(n, d);
    return add('f:' + o + '.' + n + d, Buffer.concat([Buffer.from([9]), u16(c), u16(t)]));
  };
  const int = (v) => { const b = Buffer.alloc(5); b[0] = 3; b.writeInt32BE(v, 1); return add('I:' + v, b); };
  const long = (v) => {
    const b = Buffer.alloc(9); b[0] = 5; b.writeBigInt64BE(BigInt(v), 1);
    const i = add('J:' + v, b);
    pool.push(Buffer.alloc(0));   // a long takes two pool slots
    return i;
  };
  const mh = (kind, o, n, d, iface) => {
    const r = kind <= 4 ? fref(o, n, d) : mref(o, n, d, iface);
    return add('h:' + kind + o + n + d, Buffer.concat([Buffer.from([15, kind]), u16(r)]));
  };
  const bsms = [];
  const indy = (n, d, bsm, args) => {
    bsms.push(Buffer.concat([u16(bsm), u16((args || []).length), ...(args || []).map(u16)]));
    const t = nat(n, d);
    return add('y:' + bsms.length + n + d, Buffer.concat([Buffer.from([18]), u16(bsms.length - 1), u16(t)]));
  };
  const h = { str, cls, mref, fref, int, long, mh, indy, utf8, u16: (n) => [(n >> 8) & 0xff, n & 0xff] };
  if (spec.pool) spec.pool(h);

  const thisIdx = cls(spec.name);
  const superIdx = cls(spec.superName || 'java/lang/Object');
  const ifaces = (spec.interfaces || []).map(cls);
  const codeName = utf8('Code');
  const methods = [];
  for (const m of spec.methods || []) {
    const code = [];
    const op = (...b) => code.push(...b);
    for (const text of m.arrays || []) {
      const bytes = Buffer.from(text, 'latin1');
      op(0x11, (bytes.length >> 8) & 0xff, bytes.length & 0xff, 0xbc, 8);
      bytes.forEach((v, i) => {
        op(0x59);
        if (i <= 5) op(0x03 + i); else if (i < 128) op(0x10, i); else op(0x11, (i >> 8) & 0xff, i & 0xff);
        op(0x10, v & 0xff, 0x54);
      });
      const s = mref('java/lang/String', '<init>', '([B)V');
      op(0x4c, 0xbb, ...u16(cls('java/lang/String')), 0x59, 0x2b, 0xb7, ...u16(s), 0x57);
    }
    for (const s of m.strings || []) op(0x13, ...u16(str(s)), 0x57);
    for (const [o, n, d, kind] of m.calls || []) {
      const iface = kind === 'interface';
      const r = mref(o, n, d || '()V', iface);
      if (iface) op(0xb9, ...u16(r), 1, 0);
      else op(kind === 'static' ? 0xb8 : kind === 'special' ? 0xb7 : 0xb6, ...u16(r));
    }
    if (m.code) op(...m.code(h));
    op(0xb1);
    const body = Buffer.concat([u16(8), u16(4), Buffer.from([0, 0, (code.length >> 8) & 0xff, code.length & 0xff]), Buffer.from(code), u16(0), u16(0)]);
    const len = Buffer.alloc(4); len.writeUInt32BE(body.length);
    methods.push(Buffer.concat([u16(m.access == null ? 0x0009 : m.access), u16(utf8(m.name)), u16(utf8(m.desc || '()V')), u16(1), u16(codeName), len, body]));
  }
  for (const s of spec.extraUtf8 || []) utf8(s);
  const classAttrs = [];
  if (bsms.length) {
    const body = Buffer.concat([u16(bsms.length), ...bsms]);
    const len = Buffer.alloc(4); len.writeUInt32BE(body.length);
    classAttrs.push(Buffer.concat([u16(utf8('BootstrapMethods')), len, body]));
  }

  const head = Buffer.alloc(10);
  head.writeUInt32BE(0xCAFEBABE, 0);
  head.writeUInt16BE(0, 4);
  head.writeUInt16BE(spec.major || 52, 6);
  head.writeUInt16BE(pool.length + 1, 8);
  return Buffer.concat([
    head, ...pool,
    u16(spec.access == null ? 0x0021 : spec.access), u16(thisIdx), u16(superIdx), u16(ifaces.length), ...ifaces.map(u16),
    u16(0), u16(methods.length), ...methods, u16(classAttrs.length), ...classAttrs,
  ]);
}

// opts (each a function of (name, index), all optional): flags → extra
// general-purpose bits in both headers (1 = "encrypted"); store → stored,
// not deflated; centralName → the name the central directory gives.
function zip(entries, opts) {
  const o = opts || {};
  const locals = [];
  const central = [];
  let off = 0;
  entries.forEach(([name, data], i) => {
    const raw = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    const store = !!(o.store && o.store(name, i));
    const comp = store ? raw : zlib.deflateRawSync(raw, { level: 9 });
    const nameB = Buffer.from(name, 'utf8');
    const cName = Buffer.from(o.centralName ? o.centralName(name, i) : name, 'utf8');
    const flags = 0x0800 | ((o.flags && o.flags(name, i)) || 0);
    const crc = zlib.crc32(raw);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(flags, 6); lh.writeUInt16LE(store ? 0 : 8, 8);
    lh.writeUInt16LE(0, 10); lh.writeUInt16LE(0x21, 12); lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(raw.length, 22); lh.writeUInt16LE(nameB.length, 26); lh.writeUInt16LE(0, 28);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(flags, 8); ch.writeUInt16LE(store ? 0 : 8, 10);
    ch.writeUInt16LE(0, 12); ch.writeUInt16LE(0x21, 14); ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(comp.length, 20);
    ch.writeUInt32LE(raw.length, 24); ch.writeUInt16LE(cName.length, 28); ch.writeUInt32LE(off, 42);
    locals.push(lh, nameB, comp);
    central.push(ch, cName);
    off += 30 + nameB.length + comp.length;
  });
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, end]);
}

function manifest(attrs) {
  const lines = ['Manifest-Version: 1.0'];
  for (const [k, v] of Object.entries(attrs || {})) lines.push(`${k}: ${v}`);
  return lines.join('\r\n') + '\r\n\r\n';
}

// classes: [spec, …] (or [path, Buffer] pairs for raw class bytes).
function jar(classes, opts) {
  const o = opts || {};
  const entries = [['META-INF/MANIFEST.MF', manifest(Object.assign({ 'Created-By': 'Loupe test sample (inert)' }, o.manifest || {}))]];
  for (const c of classes) {
    if (Array.isArray(c)) entries.push(c);
    else entries.push([c.name + '.class', classFile(c)]);
  }
  for (const f of o.files || []) entries.push(f);
  return zip(entries, o.zip);
}

module.exports = { classFile, zip, jar, manifest };
