'use strict';
// ════════════════════════════════════════════════════════════════════════════
// java-class.js — reads a Java class file for what its code does.
//
// `JavaClass.read(bytes, opts)` walks the constant pool and the member
// tables of one class file and returns:
//
//   name, superName, interfaces, access, major, minor
//   strings   the class's literal strings (CONSTANT_String: what `ldc`
//             pushes and what string-concatenation recipes hold), in
//             pool order, de-duplicated. Identifiers, descriptors and
//             attribute names are Utf8 entries, not literals, and are
//             left out.
//   calls     the methods the class calls, as `owner.name`
//             (`java/lang/Runtime.exec`), from its Methodref and
//             InterfaceMethodref entries, de-duplicated. javac writes an
//             entry only for a method the code invokes or takes a handle to.
//   descs     `owner.name` → descriptors seen for it.
//   classes   the classes it names (CONSTANT_Class), arrays left out.
//   methods   [{ name, desc, access }] it declares.
//   built     strings the code builds from a literal array
//             (`new String(new byte[]{104, 116, …})`): read from the Code
//             attributes only when the class constructs a String from a
//             byte or char array, which is how such strings are hidden.
//   utf8      every Utf8 entry as { index, value } (only with
//             `opts.utf8`, for the view's string list).
//
// Truncated or malformed input reads as far as it goes (`partial: true`).
// Returns null when the bytes are not a class file. Pure: no DOM, no
// globals beyond the language.
// ════════════════════════════════════════════════════════════════════════════

const JavaClass = {

  // Java SE release for a class-file major version.
  release(major) {
    if (major >= 49) return String(major - 44);
    return ({ 45: '1.1', 46: '1.2', 47: '1.3', 48: '1.4' })[major] || null;
  },

  // Modified UTF-8 (JVMS 4.4.7) straight to UTF-16 code units: a
  // supplementary character is stored as two 3-byte surrogates, which
  // this keeps as the surrogate pair they are.
  _utf8(b, start, len) {
    const end = start + len;
    let ascii = true;
    for (let i = start; i < end; i++) if (b[i] & 0x80) { ascii = false; break; }
    if (ascii) {
      if (len < 4096) return String.fromCharCode.apply(null, b.subarray(start, end));
      let s = '';
      for (let i = start; i < end; i += 4096) s += String.fromCharCode.apply(null, b.subarray(i, Math.min(end, i + 4096)));
      return s;
    }
    const units = [];
    for (let i = start; i < end;) {
      const c = b[i];
      if (c < 0x80) { units.push(c); i++; } else if ((c & 0xE0) === 0xC0 && i + 1 < end) {
        units.push(((c & 0x1F) << 6) | (b[i + 1] & 0x3F)); i += 2;
      } else if ((c & 0xF0) === 0xE0 && i + 2 < end) {
        units.push(((c & 0x0F) << 12) | ((b[i + 1] & 0x3F) << 6) | (b[i + 2] & 0x3F)); i += 3;
      } else { units.push(0xFFFD); i++; }
    }
    let s = '';
    for (let i = 0; i < units.length; i += 4096) s += String.fromCharCode.apply(null, units.slice(i, i + 4096));
    return s;
  },

  read(bytes, opts) {
    const o = opts || {};
    const b = bytes;
    const n = b.length;
    if (n < 10 || b[0] !== 0xCA || b[1] !== 0xFE || b[2] !== 0xBA || b[3] !== 0xBE) return null;
    const u16 = (p) => (b[p] << 8) | b[p + 1];
    const u32 = (p) => ((b[p] << 24) >>> 0) + (b[p + 1] << 16) + (b[p + 2] << 8) + b[p + 3];
    const out = {
      minor: u16(4), major: u16(6), access: 0, name: '', superName: '', interfaces: [],
      cpCount: 0, strings: [], calls: [], descs: Object.create(null), classes: [], methods: [], built: [],
      partial: false,
    };
    const cpCount = u16(8);
    out.cpCount = Math.max(0, cpCount - 1);
    const tag = new Uint8Array(cpCount);
    const a = new Uint16Array(cpCount);
    const c2 = new Uint16Array(cpCount);
    const utf = new Array(cpCount);
    let p = 10;
    for (let i = 1; i < cpCount; i++) {
      if (p >= n) { out.partial = true; break; }
      const t = b[p]; tag[i] = t;
      switch (t) {
        case 1: {
          if (p + 3 > n) { out.partial = true; p = n; break; }
          const len = u16(p + 1);
          const start = p + 3;
          utf[i] = JavaClass._utf8(b, start, Math.min(len, n - start));
          p = start + len;
          break;
        }
        case 3: case 4: p += 5; break;
        case 5: case 6: p += 9; i++; break;
        case 7: case 8: case 16: case 19: case 20: a[i] = u16(p + 1); p += 3; break;
        case 9: case 10: case 11: case 12: case 17: case 18: a[i] = u16(p + 1); c2[i] = u16(p + 3); p += 5; break;
        case 15: a[i] = b[p + 1]; c2[i] = u16(p + 2); p += 4; break;
        default: out.partial = true; p = n; i = cpCount; break;
      }
    }
    const str = (i) => (i > 0 && i < cpCount && tag[i] === 1 ? utf[i] : null);
    const className = (i) => (i > 0 && i < cpCount && tag[i] === 7 ? str(a[i]) : null);

    const seenS = new Set();
    const seenC = new Set();
    const seenK = new Set();
    for (let i = 1; i < cpCount; i++) {
      const t = tag[i];
      if (t === 8) {
        const s = str(a[i]);
        if (s != null && !seenS.has(s)) { seenS.add(s); out.strings.push(s); }
      } else if (t === 10 || t === 11) {
        const owner = className(a[i]);
        const nt = c2[i];
        if (owner == null || !(nt > 0 && nt < cpCount && tag[nt] === 12)) continue;
        const name = str(a[nt]);
        if (name == null) continue;
        const key = owner + '.' + name;
        if (!seenC.has(key)) { seenC.add(key); out.calls.push(key); }
        const d = str(c2[nt]);
        if (d != null) (out.descs[key] || (out.descs[key] = [])).includes(d) || out.descs[key].push(d);
      } else if (t === 7) {
        const s = str(a[i]);
        if (s != null && s[0] !== '[' && !seenK.has(s)) { seenK.add(s); out.classes.push(s); }
      }
    }
    if (o.utf8) {
      out.utf8 = [];
      for (let i = 1; i < cpCount; i++) if (tag[i] === 1) out.utf8.push({ index: i, value: utf[i] });
    }

    if (out.partial || p + 8 > n) { out.partial = true; return out; }
    out.access = u16(p);
    out.name = className(u16(p + 2)) || '';
    out.superName = className(u16(p + 4)) || '';
    const ifCount = u16(p + 6);
    p += 8;
    for (let j = 0; j < ifCount && p + 2 <= n; j++, p += 2) {
      const nm = className(u16(p));
      if (nm) out.interfaces.push(nm);
    }
    // Fields, then methods; a method's Code range is kept when the code
    // has to be read for built strings.
    const wantCode = (out.descs['java/lang/String.<init>'] || []).some(d => d.startsWith('([B') || d.startsWith('([C'));
    const codes = [];
    for (let pass = 0; pass < 2; pass++) {
      if (p + 2 > n) { out.partial = true; return out; }
      const count = u16(p); p += 2;
      for (let j = 0; j < count; j++) {
        if (p + 8 > n) { out.partial = true; return out; }
        const access = u16(p), name = str(u16(p + 2)), desc = str(u16(p + 4));
        const attrs = u16(p + 6);
        p += 8;
        for (let k = 0; k < attrs; k++) {
          if (p + 6 > n) { out.partial = true; return out; }
          const an = str(u16(p));
          const len = u32(p + 2);
          if (pass === 1 && wantCode && an === 'Code' && p + 14 <= n) {
            const codeLen = u32(p + 10);
            const start = p + 14;
            if (start + codeLen <= n) codes.push([start, start + codeLen]);
          }
          p += 6 + len;
        }
        if (pass === 1) out.methods.push({ name: name || '', desc: desc || '', access });
      }
    }
    if (p > n) out.partial = true;
    for (const [s, e] of codes) JavaClass._arrayLiterals(b, s, e, tag, a, c2, out.built);
    return out;
  },

  // Bytes an instruction takes (opcode included), or 0 for an opcode the
  // JVM does not define (the walk stops there).
  _insnLength(b, i, start) {
    const op = b[i];
    if (op <= 0x0f) return 1;
    if (op === 0x10 || op === 0x12) return 2;
    if (op === 0x11 || op === 0x13 || op === 0x14) return 3;
    if (op <= 0x19) return 2;
    if (op <= 0x35) return 1;
    if (op <= 0x3a) return 2;
    if (op <= 0x83) return 1;
    if (op === 0x84) return 3;
    if (op <= 0x98) return 1;
    if (op <= 0xa8) return 3;
    if (op === 0xa9) return 2;
    if (op === 0xaa || op === 0xab) {
      let q = i + 1;
      while ((q - start) % 4) q++;
      const u32 = (x) => ((b[x] << 24) | (b[x + 1] << 16) | (b[x + 2] << 8) | b[x + 3]);
      if (op === 0xaa) {
        const lo = u32(q + 4), hi = u32(q + 8);
        const cnt = hi - lo + 1;
        if (!(cnt > 0 && cnt < 65536)) return 0;
        return q + 12 + cnt * 4 - i;
      }
      const pairs = u32(q + 4);
      if (!(pairs >= 0 && pairs < 65536)) return 0;
      return q + 8 + pairs * 8 - i;
    }
    if (op <= 0xb1) return 1;
    if (op <= 0xb8) return 3;
    if (op === 0xb9 || op === 0xba) return 5;
    if (op === 0xbb) return 3;
    if (op === 0xbc) return 2;
    if (op === 0xbd) return 3;
    if (op === 0xbe || op === 0xbf) return 1;
    if (op === 0xc0 || op === 0xc1) return 3;
    if (op === 0xc2 || op === 0xc3) return 1;
    if (op === 0xc4) return b[i + 1] === 0x84 ? 6 : 4;
    if (op === 0xc5) return 4;
    if (op === 0xc6 || op === 0xc7) return 3;
    if (op === 0xc8 || op === 0xc9) return 5;
    return 0;
  },

  // An int constant pushed at `i`: [value, length] or null.
  _push(b, i, tag, a) {
    const op = b[i];
    if (op >= 0x02 && op <= 0x08) return [op - 0x03, 1];
    if (op === 0x10) return [(b[i + 1] << 24) >> 24, 2];
    if (op === 0x11) return [(((b[i + 1] << 8) | b[i + 2]) << 16) >> 16, 3];
    return null;
  },

  // Strings the code writes into a new byte[] or char[] element by element
  // (`newarray T_BYTE|T_CHAR`, then `dup, index, value, bastore|castore`
  // for each element, as javac compiles an array initialiser).
  _arrayLiterals(b, start, end, tag, a, c2, out) {
    let i = start;
    let guard = 0;
    while (i < end && guard++ < 1_000_000) {
      const op = b[i];
      if (op === 0xbc && (b[i + 1] === 8 || b[i + 1] === 5)) {
        const store = b[i + 1] === 8 ? 0x54 : 0x55;
        const vals = [];
        let j = i + 2;
        for (;;) {
          if (j >= end || b[j] !== 0x59) break;
          const ix = JavaClass._push(b, j + 1, tag, a);
          if (!ix) break;
          const v = JavaClass._push(b, j + 1 + ix[1], tag, a);
          if (!v) break;
          const k = j + 1 + ix[1] + v[1];
          if (b[k] !== store || ix[0] !== vals.length) break;
          vals.push(store === 0x54 ? v[0] & 0xff : v[0] & 0xffff);
          j = k + 1;
        }
        if (vals.length >= 4) {
          let printable = 0;
          for (const v of vals) if ((v >= 0x20 && v < 0x7f) || v === 9 || v === 10 || v === 13) printable++;
          if (printable / vals.length >= 0.9) {
            let s = '';
            for (const v of vals) s += String.fromCharCode(v);
            if (out.length < 256 && !out.includes(s)) out.push(s);
          }
        }
        if (j > i + 2) { i = j; continue; }
      }
      const len = JavaClass._insnLength(b, i, start);
      if (!len) return;
      i += len;
    }
  },
};
