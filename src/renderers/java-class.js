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
//             entry only for a method the code invokes or takes a handle to
//             (a method reference `Runtime::exec` is a MethodHandle to one).
//   fields    the fields it reads or writes, as `owner.name`.
//   descs     `owner.name` → descriptors seen for it.
//   classes   the classes it names (CONSTANT_Class), arrays left out.
//   methods   [{ name, desc, access, decodes, owners }] it declares;
//             `decodes` marks a method that returns a string it builds by
//             XOR-ing characters (a string decryptor's shape); `owners`
//             lists the classes outside the platform whose methods its
//             code calls, when there are two or more.
//   built     strings the code builds from constants character by
//             character, read from its Code attributes: `new String(new
//             byte[]{104, 116, …})` (a byte or char array initialiser),
//             `sb.append('h').append('t')…`, and a literal reversed by
//             `new StringBuilder("hs/nib/").reverse()`.
//   joined    strings the code joins from literal pieces:
//             `"/bin/".concat("sh")`, `"/bi" + "n/sh"` (StringBuilder or an
//             invokedynamic concatenation recipe). Ordinary code joins
//             messages and test vectors this way, so these feed the
//             behaviour rules only, not the view's text or YARA.
//   decoders  static methods outside the platform libraries that turn
//             constants into a string (`(String)String`, `(II)String`,
//             …), as `owner.name(desc)` → { n, args }: how many times the
//             code passes constants straight to one (`ldc; invokestatic`)
//             and a few of the strings. That is how string encryption
//             looks.
//   ldcStrings how many times the code pushes a literal string.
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
      cpCount: 0, strings: [], calls: [], fields: [], descs: Object.create(null), classes: [], methods: [], built: [], joined: [],
      decoders: Object.create(null), ldcStrings: 0, partial: false,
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
    const seenF = new Set();
    for (let i = 1; i < cpCount; i++) {
      const t = tag[i];
      if (t === 8) {
        const s = str(a[i]);
        if (s != null && !seenS.has(s)) { seenS.add(s); out.strings.push(s); }
      } else if (t === 9 || t === 10 || t === 11) {
        const owner = className(a[i]);
        const nt = c2[i];
        if (owner == null || !(nt > 0 && nt < cpCount && tag[nt] === 12)) continue;
        const name = str(a[nt]);
        if (name == null) continue;
        const key = owner + '.' + name;
        if (t === 9) { if (!seenF.has(key)) { seenF.add(key); out.fields.push(key); } continue; }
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
    // Fields, then methods (each method's Code range is kept), then the
    // class attributes (BootstrapMethods, for concatenation recipes).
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
          if (pass === 1 && an === 'Code' && p + 14 <= n) {
            const codeLen = u32(p + 10);
            const start = p + 14;
            if (start + codeLen <= n) codes.push([start, start + codeLen, out.methods.length]);
          }
          p += 6 + len;
        }
        if (pass === 1) out.methods.push({ name: name || '', desc: desc || '', access });
      }
    }
    if (p > n) out.partial = true;
    const bsms = [];
    if (p + 2 <= n) {
      const count = u16(p); p += 2;
      for (let k = 0; k < count && p + 6 <= n; k++) {
        const an = str(u16(p));
        const len = u32(p + 2);
        if (an === 'BootstrapMethods' && p + 8 <= n) {
          const nb = u16(p + 6);
          let q = p + 8;
          for (let j = 0; j < nb && q + 4 <= n; j++) {
            const mh = u16(q), na = u16(q + 2);
            const args = [];
            for (let x = 0; x < na && q + 6 + x * 2 <= n; x++) args.push(u16(q + 4 + x * 2));
            bsms.push({ mh, args });
            q += 4 + na * 2;
          }
        }
        p += 6 + len;
      }
    }
    // Byte and char arrays are strings only where the class makes strings
    // of them (otherwise they are data: tables, keys, test vectors).
    const arrays = ['java/lang/String.<init>', 'java/lang/String.valueOf', 'java/lang/String.copyValueOf']
      .some(k => (out.descs[k] || []).some(d => d.startsWith('([B') || d.startsWith('([C')));
    const pool = { tag, a, c2, str, className, bsms, cpCount, arrays };
    for (const [s, e, m] of codes) {
      const shape = JavaClass._scanCode(b, s, e, pool, out);
      const mt = out.methods[m];
      // A method that turns a string or ints into a string by XOR-ing
      // characters: how string encryption decodes.
      if (mt && shape.xor && shape.chars && /^\((?:Ljava\/lang\/String;|\[C|\[B|I|II|III|J)+\)Ljava\/lang\/String;$/.test(mt.desc)) mt.decodes = true;
      if (mt && shape.owners.size > 1) mt.owners = [...shape.owners];
    }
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
  _push(b, i) {
    const op = b[i];
    if (op >= 0x02 && op <= 0x08) return [op - 0x03, 1];
    if (op === 0x10) return [(b[i + 1] << 24) >> 24, 2];
    if (op === 0x11) return [(((b[i + 1] << 8) | b[i + 2]) << 16) >> 16, 3];
    return null;
  },

  // Owners whose static `(String)String` methods are library code, not a
  // class decoding its own strings.
  _PLATFORM_RE: /^(?:java|javax|jdk|sun|com\/sun|kotlin|scala|groovy|org\/codehaus\/groovy|clojure)\//,

  // Walks one method's code for the strings it builds from constants and
  // for constants passed straight to a decoding method (see `read`). Each
  // instruction is decoded once; the walk keeps the last few constants it
  // pushed and the StringBuilder it is filling, nothing else.
  _scanCode(b, start, end, pool, out) {
    const P = pool;
    const keep = (s, joined) => {
      const list = joined ? out.joined : out.built;
      if (typeof s === 'string' && s.length >= 3 && s.length <= 4096 && list.length < 256 && !list.includes(s)) list.push(s);
    };
    const u16 = (x) => (b[x] << 8) | b[x + 1];
    const memo = new Map();
    // The method a Methodref / InterfaceMethodref names: { owner, name, desc }.
    const member = (i) => {
      if (!P || !(i > 0 && i < P.cpCount)) return null;
      if (memo.has(i)) return memo.get(i);
      let r = null;
      if (P.tag[i] === 10 || P.tag[i] === 11) {
        const nt = P.c2[i];
        const owner = P.className(P.a[i]);
        if (owner != null && nt > 0 && nt < P.cpCount && P.tag[nt] === 12) r = { owner, name: P.str(P.a[nt]), desc: P.str(P.c2[nt]) || '' };
      }
      memo.set(i, r);
      return r;
    };
    const constStr = (i) => (P && i > 0 && i < P.cpCount && P.tag[i] === 8 ? P.str(P.a[i]) : null);
    const ring = [];             // the last instructions: { s } a string constant, { n } an int one, {} other
    const last = (k) => ring[ring.length - 1 - k] || {};
    let acc = null;              // the constant text of the StringBuilder being filled
    let parts = 0;
    let pieces = false;          // a piece of it was a string (joined), not a character
    const flush = () => { if (acc != null && parts >= 2) keep(acc, pieces); acc = null; parts = 0; pieces = false; };
    const decoder = (m, args) => {
      const key = m.owner + '.' + m.name + m.desc;
      const d = out.decoders[key] || (out.decoders[key] = { n: 0, args: [] });
      d.n++;
      for (const x of args) if (typeof x === 'string' && d.args.length < 8) d.args.push(x);
    };
    const shape = { xor: false, chars: false, owners: new Set() };
    let i = start;
    let guard = 0;
    while (i < end && guard++ < 1_000_000) {
      const op = b[i];
      if (op === 0x82 || op === 0x83) shape.xor = true;
      // An array initialiser: `newarray T_BYTE|T_CHAR`, then `dup, index,
      // value, bastore|castore` for each element, as javac compiles it.
      if (op === 0xbc && (b[i + 1] === 8 || b[i + 1] === 5) && (!P || P.arrays)) {
        const store = b[i + 1] === 8 ? 0x54 : 0x55;
        const vals = [];
        let j = i + 2;
        for (;;) {
          if (j >= end || b[j] !== 0x59) break;
          const ix = JavaClass._push(b, j + 1);
          if (!ix) break;
          const v = JavaClass._push(b, j + 1 + ix[1]);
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
            keep(s);
          }
        }
        if (j > i + 2) { ring.length = 0; i = j; continue; }
      }
      const len = JavaClass._insnLength(b, i, start);
      if (!len) break;
      const cur = {};
      const push = JavaClass._push(b, i);
      if (push) cur.n = push[0];
      else if (op === 0x12 || op === 0x13) {
        const s = constStr(op === 0x12 ? b[i + 1] : u16(i + 1));
        if (s != null) { cur.s = s; out.ldcStrings++; }
      } else if (op === 0xbb && P) {
        const c = P.className(u16(i + 1));
        if (c === 'java/lang/StringBuilder' || c === 'java/lang/StringBuffer') { flush(); acc = ''; }
      } else if (op >= 0xb6 && op <= 0xb9) {
        const m = member(u16(i + 1));
        if (m) {
          if (shape.owners.size < 200 && !JavaClass._PLATFORM_RE.test(m.owner)) shape.owners.add(m.owner);
          if ((m.owner === 'java/lang/String' && /^(?:charAt|toCharArray|getBytes|<init>|valueOf)$/.test(m.name)) || (m.name === 'append' && m.desc.startsWith('(C)'))) shape.chars = true;
          const sb = m.owner === 'java/lang/StringBuilder' || m.owner === 'java/lang/StringBuffer';
          if (sb && m.name === '<init>') {
            if (m.desc.startsWith('(Ljava/lang/String;)') && last(0).s != null) { acc = last(0).s; parts = 1; pieces = true; } else if (m.desc === '()V' || m.desc === '(I)V') { acc = ''; parts = 0; pieces = false; } else acc = null;
          } else if (sb && m.name === 'append' && acc != null) {
            if (m.desc.startsWith('(C)') && last(0).n != null) { acc += String.fromCharCode(last(0).n & 0xffff); parts++; } else if (m.desc.startsWith('(Ljava/lang/String;)') && last(0).s != null) { acc += last(0).s; parts++; pieces = true; } else { flush(); acc = ''; }
          } else if (sb && m.name === 'reverse' && acc) {
            acc = acc.split('').reverse().join(''); parts = 2; pieces = false;
          } else if (sb && m.name === 'toString') {
            if (acc != null && parts >= 2) cur.s = acc;
            flush();
          } else if (sb && m.name !== 'length') {
            acc = null; parts = 0;
          } else if (m.owner === 'java/lang/String' && m.name === 'concat' && last(0).s != null && last(1).s != null) {
            cur.s = last(1).s + last(0).s;
            keep(cur.s, true);
          } else if (op === 0xb8 && m.desc.endsWith(')Ljava/lang/String;') && !JavaClass._PLATFORM_RE.test(m.owner)) {
            const args = m.desc.slice(1, m.desc.indexOf(')'));
            if (args === 'Ljava/lang/String;' && last(0).s != null) decoder(m, [last(0).s]);
            else if ((args === 'Ljava/lang/String;I' || args === 'Ljava/lang/String;C') && last(0).n != null && last(1).s != null) decoder(m, [last(1).s]);
            else if ((args === 'ILjava/lang/String;' || args === 'CLjava/lang/String;') && last(0).s != null && last(1).n != null) decoder(m, [last(0).s]);
            else if ((args === 'II' || args === 'III') && last(0).n != null && last(1).n != null) decoder(m, []);
            else if (args === 'I' && last(0).n != null) decoder(m, []);
          }
        }
      } else if (op === 0xba && P) {
        // A concatenation recipe: `\u0001` marks an argument; the last
        // constants pushed fill them.
        const y = u16(i + 1);
        const bsm = y > 0 && y < P.cpCount && P.tag[y] === 18 ? P.bsms[P.a[y]] : null;
        const mh = bsm && bsm.mh > 0 && bsm.mh < P.cpCount && P.tag[bsm.mh] === 15 ? member(P.c2[bsm.mh]) : null;
        if (mh && mh.owner === 'java/lang/invoke/StringConcatFactory' && mh.name === 'makeConcatWithConstants') {
          const recipe = constStr(bsm.args[0]);
          if (recipe != null) {
            const k = recipe.split('\u0001').length - 1;
            let n = k;
            const s = recipe.replace(/\u0001/g, () => { const x = last(--n).s; return x != null ? x : ''; });
            if (k > 0 && s !== recipe.replace(/\u0001/g, '')) cur.s = s;
            keep(s.replace(/\u0002/g, ''), true);
          }
        }
      }
      ring.push(cur);
      if (ring.length > 8) ring.shift();
      i += len;
    }
    flush();
    return shape;
  },
};
