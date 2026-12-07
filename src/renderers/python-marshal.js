'use strict';
// ════════════════════════════════════════════════════════════════════════════
// python-marshal.js — Python's marshal format, the code objects it holds and
// the `.pyc` file around them.
//
// A `.pyc` is a header (the interpreter's magic number, then flags, a
// timestamp or source hash, the source size) and one marshalled code
// object. Packers (PyInstaller, py2exe) keep code objects without the
// header. CPython writes marshal data in a format that changes with the
// interpreter: the code object's fields (2.3–2.7, 3.0–3.7, 3.8–3.10,
// 3.11 onwards), string types, references (3.4 onwards), slices (3.14).
// This reader takes the version from the header, from the caller, or by
// trying each layout on data without a header.
//
//   PyMarshal.header(bytes)        → { magic, version, size, flags, mtime,
//                                      sourceSize, hash } | null
//   PyMarshal.isPyc(bytes)         the registry's content test: a known
//                                  magic, a sound header, a code object
//   PyMarshal.read(bytes, opts)    → model of the code (below). opts:
//                                  { offset, end, version, header: false }
//   PyMarshal.loads(bytes, ver, offset, end, opts)  → raw value (tuples,
//                                  dicts, code objects) for a packer's
//                                  tables; { value, end } with opts.span
//   PyMarshal.pycHeader(version, magic)  a header to put before a bare
//                                  code object so it reads as a `.pyc`
//   PyMarshal.text(model)          the strings, one per line: the text the
//                                  indicator sweep and the decoders read
//   PyMarshal.innerFiles(model, bytes)  large bytes constants and code
//                                  hidden in them (marshal, zlib+marshal)
//
// The model (plain data, no views into the file):
//   ok, problems, limits    whether it was read; what was not (damage, a
//                           limit)
//   version, layout, magic, header
//   counts                  { code, strings, bytes, names, imports }
//   root                    code tree: { name, qualname, file, line, kind,
//                           args, flags, names, strings, bytes, numbers,
//                           imports, children }
//   imports                 modules imported anywhere in it
//   functions               qualified names of the functions and classes
//   payloads                large bytes constants and nested code:
//                           [{ where, offset, size, kind, head, version }]
//
// Imports come from the bytecode (IMPORT_NAME's operand) for the versions
// whose opcodes are known here; nothing else is disassembled.
//
// Limits: PARSER_LIMITS.PY_* (constants.js, SECURITY.md). Pure: no DOM.
// ════════════════════════════════════════════════════════════════════════════

const PyMarshal = (() => {
  const lim = (k, d) => ((typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d);

  // pyc magic numbers (little-endian u16 before "\r\n") → version. Ranges
  // run to the next version's first magic, so a mid-release bump stays
  // with its version.
  const MAGICS = [
    [20121, 20121, '1.5'], [50428, 50428, '1.6'], [50823, 50823, '2.0'], [60202, 60202, '2.1'], [60717, 60717, '2.2'],
    [62011, 62021, '2.3'], [62041, 62061, '2.4'], [62071, 62131, '2.5'], [62151, 62161, '2.6'], [62171, 62211, '2.7'],
    [3000, 3139, '3.0'], [3140, 3159, '3.1'], [3160, 3189, '3.2'], [3190, 3249, '3.3'], [3250, 3319, '3.4'],
    [3320, 3359, '3.5'], [3360, 3389, '3.6'], [3390, 3399, '3.7'], [3400, 3419, '3.8'], [3420, 3429, '3.9'],
    [3430, 3449, '3.10'], [3450, 3499, '3.11'], [3500, 3549, '3.12'], [3550, 3599, '3.13'], [3600, 3649, '3.14'],
    [3650, 3699, '3.15'],
  ];
  // The released magic of each version: the header put before a bare code
  // object of that version.
  const CANON = Object.freeze({
    '2.3': 62021, '2.4': 62061, '2.5': 62131, '2.6': 62161, '2.7': 62211, '3.0': 3131, '3.1': 3151, '3.2': 3180,
    '3.3': 3230, '3.4': 3310, '3.5': 3351, '3.6': 3379, '3.7': 3394, '3.8': 3413, '3.9': 3425, '3.10': 3439,
    '3.11': 3495, '3.12': 3531, '3.13': 3571, '3.14': 3627, '3.15': 3650,
  });
  const LAYOUTS = ['py311', 'py38', 'py30', 'py2'];

  function versionOfMagic(m) {
    for (const [a, b, v] of MAGICS) if (m >= a && m <= b) return v;
    return null;
  }
  function parseVersion(v) {
    const m = /^(\d+)\.(\d+)/.exec(String(v || ''));
    return m ? { major: +m[1], minor: +m[2] } : null;
  }
  // The code object layout of a version, or null when this reader does
  // not know it (Python 1.x – 2.2, or a future major version).
  function layoutOf(v) {
    const p = parseVersion(v);
    if (!p) return null;
    if (p.major === 2) return p.minor >= 3 ? 'py2' : null;
    if (p.major !== 3) return null;
    if (p.minor <= 7) return 'py30';
    if (p.minor <= 10) return 'py38';
    return 'py311';
  }
  // The version a layout stands for when only the layout is known.
  const LAYOUT_LABEL = Object.freeze({ py2: '2.x', py30: '3.0–3.7', py38: '3.8–3.10', py311: '3.11+' });

  // ── Header ──────────────────────────────────────────────────────────────
  const u16 = (b, o) => b[o] | (b[o + 1] << 8);
  const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const i32 = (b, o) => b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24);

  function headerSize(v) {
    const p = parseVersion(v);
    if (!p) return 8;
    if (p.major < 3 || (p.major === 3 && p.minor <= 2)) return 8;
    if (p.minor <= 6) return 12;
    return 16;
  }

  function header(bytes, off) {
    const o = off || 0;
    if (!bytes || bytes.length < o + 8) return null;
    if (bytes[o + 2] !== 0x0D || bytes[o + 3] !== 0x0A) return null;
    const magic = u16(bytes, o);
    const version = versionOfMagic(magic);
    if (!version) return null;
    const size = headerSize(version);
    if (bytes.length < o + size) return null;
    const h = { magic, version, size, flags: null, mtime: null, sourceSize: null, hash: null };
    if (size === 16) {
      h.flags = u32(bytes, o + 4);
      if (h.flags & 1) h.hash = Array.from(bytes.subarray(o + 8, o + 16), x => x.toString(16).padStart(2, '0')).join('');
      else { h.mtime = u32(bytes, o + 8); h.sourceSize = u32(bytes, o + 12); }
    } else {
      h.mtime = u32(bytes, o + 4);
      if (size === 12) h.sourceSize = u32(bytes, o + 8);
    }
    return h;
  }

  // A `.pyc` by its content: a known magic, sound flags, and a code object
  // where the header ends.
  function isPyc(bytes) {
    const h = header(bytes, 0);
    if (!h || !layoutOf(h.version)) return false;
    if (bytes.length < h.size + 1 + 16) return false;
    if (h.size === 16 && h.flags > 3) return false;
    const t = bytes[h.size];
    if (t === 0x63 || t === 0xE3) return true;
    // A list of code objects (py2exe's script resource, as Loupe lists it).
    return ((t & 0x7F) === 0x28 || (t & 0x7F) === 0x5B) && (bytes[h.size + 5] & 0x7F) === 0x63;
  }

  function pycHeader(version, magic) {
    const m = magic || CANON[version] || 0;
    const n = headerSize(version);
    const h = new Uint8Array(n);
    h[0] = m & 0xFF; h[1] = (m >> 8) & 0xFF; h[2] = 0x0D; h[3] = 0x0A;
    return h;
  }

  // ── Reader ──────────────────────────────────────────────────────────────
  class MarshalError extends Error {
    constructor(msg, limit) { super(msg); this.name = 'MarshalError'; this.limit = !!limit; }
  }
  const NULL = Object.freeze({ t: 'null' });
  const PENDING = Object.freeze({ t: 'pending' });
  const ELLIPSIS = Object.freeze({ t: 'ellipsis' });
  const STOPITER = Object.freeze({ t: 'stopiteration' });
  const utf8 = (typeof TextDecoder !== 'undefined') ? new TextDecoder('utf-8', { fatal: false, ignoreBOM: true }) : null;
  const decode = (view) => (utf8 ? utf8.decode(view) : String.fromCharCode.apply(null, view.subarray(0, 65536)));

  // Bytes in the data: a view (no copy) and where it sits. `str8` marks a
  // Python 2 `str` (text in a byte string), as opposed to `bytes`.
  class PyBytes {
    constructor(view, offset, str8) { this.view = view; this.offset = offset; this.str8 = !!str8; }
    get length() { return this.view.length; }
  }

  // Opcodes this reader looks for, by version: IMPORT_NAME, IMPORT_FROM,
  // EXTENDED_ARG, and whether instructions are two-byte words (3.6 on).
  function opsOf(v) {
    const p = parseVersion(v);
    if (!p) return null;
    if (p.major === 2) return p.minor >= 7 ? { word: false, imp: 108, from: 109, ext: 145 } : { word: false, imp: 107, from: 108, ext: 143 };
    if (p.major !== 3) return null;
    if (p.minor <= 3) return { word: false, imp: 108, from: 109, ext: 143 };
    if (p.minor <= 5) return { word: false, imp: 108, from: 109, ext: 144 };
    if (p.minor <= 12) return { word: true, imp: 108, from: 109, ext: 144 };
    if (p.minor === 13) return { word: true, imp: 75, from: 74, ext: 71 };
    if (p.minor === 14) return { word: true, imp: 73, from: 72, ext: 69 };
    if (p.minor === 15) return { word: true, imp: 72, from: 71, ext: 67, impShift: 2 };   // the name index is oparg >> 2 (lazy-import flags)
    return null;
  }

  function makeReader(bytes, start, end, layout, opts) {
    const o = opts || {};
    const st = {
      b: bytes, p: start, end, layout,
      py2: layout === 'py2',
      refs: [], interned: [],
      objects: 0, codes: 0,
      maxObjects: o.maxObjects || lim('PY_MAX_OBJECTS', 2_000_000),
      maxCodes: o.maxCodes || lim('PY_MAX_CODE_OBJECTS', 20_000),
      maxDepth: o.maxDepth || lim('PY_MAX_DEPTH', 200),
      // The FLAG_REF bit and the 'r' type exist from marshal version 3
      // (Python 3.4); before that a byte with the top bit set is no type.
      refsOk: layout !== 'py2' && !(o.noRefs),
    };
    const need = (n) => { if (n < 0 || st.p + n > st.end) throw new MarshalError('the data ends inside an object (at ' + st.p + ')'); };
    const rU8 = () => { need(1); return st.b[st.p++]; };
    const rI32 = () => { need(4); const v = i32(st.b, st.p); st.p += 4; return v; };
    const rLen = (what) => {
      const n = rI32();
      if (n < 0 || n > st.end - st.p) throw new MarshalError('a ' + what + ' claims ' + n + ' bytes or items, past the end of the data');
      return n;
    };
    const rView = (n) => { need(n); const v = st.b.subarray(st.p, st.p + n); st.p += n; return v; };
    const asText = (x) => (typeof x === 'string' ? x : (x instanceof PyBytes ? decode(x.view) : ''));

    function obj(depth) {
      if (depth > st.maxDepth) throw new MarshalError('objects nested more than ' + st.maxDepth + ' deep', true);
      if (++st.objects > st.maxObjects) throw new MarshalError('more than ' + st.maxObjects.toLocaleString('en-US') + ' objects', true);
      const at = st.p;
      const code = rU8();
      let flag = false, type = code;
      if (code & 0x80) {
        if (!st.refsOk) throw new MarshalError('unknown type byte 0x' + code.toString(16) + ' at ' + at);
        flag = true; type = code & 0x7F;
      }
      const keep = (v) => { if (flag) st.refs.push(v); return v; };
      const reserve = () => { if (!flag) return -1; st.refs.push(PENDING); return st.refs.length - 1; };
      const fill = (i, v) => { if (i >= 0) st.refs[i] = v; return v; };
      switch (type) {
        case 0x30: return NULL;                                  // '0'
        case 0x4E: return null;                                  // 'N'
        case 0x46: return false;                                 // 'F'
        case 0x54: return true;                                  // 'T'
        case 0x53: return STOPITER;                              // 'S'
        case 0x2E: return ELLIPSIS;                              // '.'
        case 0x69: return keep(rI32());                          // 'i'
        case 0x49: {                                             // 'I' (int64, Python 2)
          need(8);
          const lo = u32(st.b, st.p), hi = i32(st.b, st.p + 4);
          st.p += 8;
          return keep(hi * 4294967296 + lo);
        }
        case 0x6C: {                                             // 'l' long
          const n = rI32();
          const size = Math.abs(n);
          if (size > (st.end - st.p) / 2) throw new MarshalError('a long claims ' + size + ' digits, past the end of the data');
          const v = rView(size * 2);
          let val;
          if (size <= 64 && typeof BigInt === 'function') {
            let x = BigInt(0);
            for (let i = size - 1; i >= 0; i--) x = (x << BigInt(15)) + BigInt(v[2 * i] | (v[2 * i + 1] << 8));
            if (n < 0) x = -x;
            const num = Number(x);
            val = Number.isSafeInteger(num) ? num : { t: 'long', v: x.toString() };
          } else {
            val = { t: 'long', v: '(an integer of ' + size + ' 15-bit digits)' };
          }
          return keep(val);
        }
        case 0x66: {                                             // 'f' float as text
          const n = rU8();
          return keep(parseFloat(decode(rView(n))));
        }
        case 0x67: {                                             // 'g' binary float
          need(8);
          const dv = new DataView(st.b.buffer, st.b.byteOffset + st.p, 8);
          st.p += 8;
          return keep(dv.getFloat64(0, true));
        }
        case 0x78: {                                             // 'x' complex as text
          const a = parseFloat(decode(rView(rU8())));
          const b = parseFloat(decode(rView(rU8())));
          return keep({ t: 'complex', re: a, im: b });
        }
        case 0x79: {                                             // 'y' binary complex
          need(16);
          const dv = new DataView(st.b.buffer, st.b.byteOffset + st.p, 16);
          st.p += 16;
          return keep({ t: 'complex', re: dv.getFloat64(0, true), im: dv.getFloat64(8, true) });
        }
        case 0x73: {                                             // 's' bytes (str in Python 2)
          const n = rLen('string');
          const off = st.p;
          return keep(new PyBytes(rView(n), off, st.py2));
        }
        case 0x74: {                                             // 't' interned
          const n = rLen('string');
          const off = st.p;
          const view = rView(n);
          if (st.py2) { const s = new PyBytes(view, off, true); st.interned.push(s); return s; }
          return keep(decode(view));
        }
        case 0x52: {                                             // 'R' Python 2 interned reference
          if (!st.py2) throw new MarshalError('unknown type R at ' + at);
          const i = rI32();
          if (i < 0 || i >= st.interned.length) throw new MarshalError('a string reference (' + i + ') names no string');
          return st.interned[i];
        }
        case 0x75: return keep(decode(rView(rLen('string'))));   // 'u' unicode
        case 0x61: case 0x41: return keep(decode(rView(rLen('string'))));   // 'a' 'A' ascii
        case 0x7A: case 0x5A: return keep(decode(rView(rU8())));             // 'z' 'Z' short ascii
        case 0x28: case 0x29: case 0x5B: case 0x3C: case 0x3E: {             // tuple, small tuple, list, set, frozenset
          const n = type === 0x29 ? rU8() : rLen('container');
          if (n > st.end - st.p) throw new MarshalError('a container claims ' + n + ' items, past the end of the data');
          const kind = type === 0x5B ? 'list' : type === 0x3C ? 'set' : type === 0x3E ? 'frozenset' : 'tuple';
          const out = { t: kind, v: [] };
          const idx = reserve();
          for (let i = 0; i < n; i++) {
            const x = obj(depth + 1);
            if (x === NULL) throw new MarshalError('a NULL inside a ' + kind);
            out.v.push(x);
          }
          return fill(idx, out);
        }
        case 0x7B: {                                             // '{' dict
          const out = { t: 'dict', v: [] };
          const idx = reserve();
          for (;;) {
            const k = obj(depth + 1);
            if (k === NULL) break;
            const v = obj(depth + 1);
            if (v === NULL) throw new MarshalError('a dict key without a value');
            out.v.push([k, v]);
          }
          return fill(idx, out);
        }
        case 0x3A: {                                             // ':' slice (3.14)
          const idx = reserve();
          const out = { t: 'slice', v: [obj(depth + 1), obj(depth + 1), obj(depth + 1)] };
          return fill(idx, out);
        }
        case 0x72: {                                             // 'r' reference
          if (!st.refsOk) throw new MarshalError('unknown type r at ' + at);
          const i = u32(st.b, (need(4), st.p)); st.p += 4;
          if (i >= st.refs.length) throw new MarshalError('a reference (' + i + ') names no earlier object');
          const v = st.refs[i];
          if (v === PENDING) throw new MarshalError('a reference to an object that is still being read');
          return v;
        }
        case 0x63: {                                             // 'c' code
          if (++st.codes > st.maxCodes) throw new MarshalError('more than ' + st.maxCodes.toLocaleString('en-US') + ' code objects', true);
          const idx = reserve();
          const c = codeObj(depth);
          return fill(idx, c);
        }
        default:
          throw new MarshalError('unknown type byte 0x' + code.toString(16) + ' at ' + at);
      }
    }

    const tupleOf = (x, what) => {
      if (x && (x.t === 'tuple' || x.t === 'list')) return x.v;
      if (x === null) return [];
      throw new MarshalError('a code object\'s ' + what + ' is not a tuple');
    };
    // One array per tuple in the data: code objects that share a names
    // tuple by reference share its array, so 20,000 code objects naming
    // one large tuple cost one array, not 20,000.
    const namesOf = new Map();
    const names = (x, what) => {
      const shared = x && typeof x === 'object' ? namesOf.get(x) : undefined;
      if (shared) return shared;
      const out = tupleOf(x, what).map((n) => {
        if (typeof n === 'string') return n;
        if (n instanceof PyBytes) return asText(n);
        throw new MarshalError('a code object\'s ' + what + ' holds something other than a name');
      });
      if (x && typeof x === 'object') namesOf.set(x, out);
      return out;
    };
    const textOf = (x, what) => {
      if (typeof x === 'string') return x;
      if (x instanceof PyBytes) return asText(x);
      throw new MarshalError('a code object\'s ' + what + ' is not a string');
    };
    const bytesOf = (x, what) => {
      if (x instanceof PyBytes) return x;
      throw new MarshalError('a code object\'s ' + what + ' is not bytes');
    };

    function codeObj(depth) {
      const L = st.layout;
      const c = { t: 'code', argcount: 0, posonly: 0, kwonly: 0, nlocals: 0, stacksize: 0, flags: 0 };
      c.argcount = rI32();
      if (L === 'py38' || L === 'py311') c.posonly = rI32();
      if (L !== 'py2') c.kwonly = rI32();
      if (L !== 'py311') c.nlocals = rI32();
      c.stacksize = rI32();
      c.flags = rI32();
      if (c.argcount < 0 || c.argcount > 0xFFFF || c.kwonly < 0 || c.kwonly > 0xFFFF || c.posonly < 0 || c.posonly > 0xFFFF) {
        throw new MarshalError('a code object\'s argument counts are not counts');
      }
      c.code = bytesOf(obj(depth + 1), 'bytecode');
      c.consts = tupleOf(obj(depth + 1), 'constants');
      c.names = names(obj(depth + 1), 'names');
      if (L === 'py311') {
        c.varnames = names(obj(depth + 1), 'local names');
        bytesOf(obj(depth + 1), 'local kinds');
        c.freevars = []; c.cellvars = [];
      } else {
        c.varnames = names(obj(depth + 1), 'variable names');
        c.freevars = names(obj(depth + 1), 'free variables');
        c.cellvars = names(obj(depth + 1), 'cell variables');
      }
      c.filename = textOf(obj(depth + 1), 'file name');
      c.name = textOf(obj(depth + 1), 'name');
      c.qualname = L === 'py311' ? textOf(obj(depth + 1), 'qualified name') : null;
      c.firstlineno = rI32();
      obj(depth + 1);                                            // lnotab / linetable
      if (L === 'py311') obj(depth + 1);                         // exception table
      return c;
    }

    return { st, obj };
  }

  // One object (and everything in it) at `start`. Throws MarshalError.
  function loadsLayout(bytes, layout, start, end, opts) {
    const r = makeReader(bytes, start, end, layout, opts);
    const value = r.obj(0);
    return { value, end: r.st.p, objects: r.st.objects, codes: r.st.codes };
  }

  function loads(bytes, version, start, end, opts) {
    const layout = layoutOf(version) || (LAYOUTS.includes(version) ? version : null);
    if (!layout) throw new MarshalError('Python ' + version + ' is a version this reader does not know');
    const r = loadsLayout(bytes, layout, start || 0, end === undefined ? bytes.length : end, opts);
    // `opts.span`: the value and where it ends.
    return opts && opts.span ? { value: r.value, end: r.end } : r.value;
  }

  // Bare code without a header: the layout that reads it whole. A code
  // object is read by each layout; the one that reads it to the end of the
  // data with sane fields wins.
  function guessLayout(bytes, start, end) {
    const t = bytes[start];
    if (t !== 0x63 && t !== 0xE3) return null;
    for (const layout of (t === 0xE3 ? ['py311', 'py38', 'py30'] : LAYOUTS)) {
      try {
        const r = loadsLayout(bytes, layout, start, end, { maxObjects: 200_000 });
        if (r.value && r.value.t === 'code' && r.end === end) return layout;
      } catch (e) {
        if (e && e.name !== 'MarshalError') throw e;
      }
    }
    return null;
  }

  // ── Model ───────────────────────────────────────────────────────────────
  const CO_VARARGS = 0x04, CO_VARKEYWORDS = 0x08, CO_GENERATOR = 0x20, CO_COROUTINE = 0x100;
  const hex = (view, n) => Array.from(view.subarray(0, n), x => x.toString(16).padStart(2, '0')).join(' ');

  function kindOf(c, parent) {
    const n = c.name || '';
    if (!parent) return 'module';
    if (n === '<lambda>') return 'lambda';
    if (/^<(listcomp|dictcomp|setcomp|genexpr)>$/.test(n)) return 'comprehension';
    // A class body takes no arguments and starts by storing __module__ and
    // __qualname__: its first names (a names tuple can be any length, and
    // shared by any number of code objects).
    const first = c.names.length > 16 ? c.names.slice(0, 16) : c.names;
    if (c.argcount === 0 && first.includes('__module__') && first.includes('__qualname__')) return 'class';
    if (c.argcount === 0 && first[0] === '__name__' && first.includes('__module__')) return 'class';
    if (c.flags & CO_COROUTINE) return 'coroutine';
    if (c.flags & CO_GENERATOR) return 'generator';
    return 'function';
  }

  // The modules a code object imports, each once, in order. `budget.code`
  // is the bytecode left to walk for the whole file: bytecode shared by
  // reference between code objects is walked once per code object, so
  // without it a small file could ask for hours of walking.
  function importsOf(c, ops, budget) {
    const modules = new Set(), from = new Set();
    if (!ops) return { modules, from };
    const b = c.code.view;
    if (budget) {
      if (b.length > budget.code) { budget.codeCut = true; return { modules, from }; }
      budget.code -= b.length;
    }
    let ext = 0;
    for (let i = 0; i < b.length;) {
      const op = b[i];
      let arg = 0;
      if (ops.word) { arg = b[i + 1] | ext; i += 2; }
      else if (op >= 90) { arg = (b[i + 1] | (b[i + 2] << 8)) + ext * 65536; i += 3; }
      else { i += 1; }
      if (op === ops.ext) { ext = ops.word ? arg << 8 : arg; continue; }
      ext = 0;
      if (op === ops.imp) { const k = ops.impShift ? arg >> ops.impShift : arg; if (k < c.names.length) modules.add(c.names[k]); }
      else if (op === ops.from && arg < c.names.length) from.add(c.names[arg]);
    }
    return { modules, from };
  }

  // The first `want` bytes raw deflate at `start` inflates to, pushing the
  // input 64 bytes at a time; null when it will not inflate that far.
  function inflateHead(view, start, want) {
    let got = null;
    let inf;
    try {
      inf = new pako.Inflate({ raw: true, chunkSize: 1024 });
      inf.onData = (c) => { if (!got) got = c; };
      inf.onEnd = () => {};
      for (let i = start; i < view.length && !got && !inf.ended && i < start + 64 * 1024; i += 64) inf.push(view.subarray(i, Math.min(i + 64, view.length)), false);
      if (!got && !inf.ended) inf.push(new Uint8Array(0), true);
    } catch (_) { return null; } // loupe-allow:silent-catch — not deflate after all: the constant stays plain bytes
    if (!got && inf && inf.chunks && inf.chunks.length) got = inf.chunks[0];
    return got && got.length >= want ? got : null;
  }

  // A bytes constant that holds code: marshalled code (`marshal.loads(b'…')`)
  // or zlib-compressed marshalled code, as packers and obfuscators write it.
  // While the file is analysed (`full` false) zlib data is only inflated as
  // far as the start of a code object, so a file of compression bombs costs
  // little; the member's read (`full`) inflates it, up to PY_NESTED_BYTES,
  // and reads the code whole.
  function sniffCode(view, layout, full) {
    if (view.length < 32) return null;
    let data = view, how = 'marshal';
    if (view[0] === 0x78 && (view[1] === 0x9C || view[1] === 0xDA || view[1] === 0x01 || view[1] === 0x5E)
      && typeof Decompressor !== 'undefined' && Decompressor._hasPako) {
      how = 'zlib + marshal';
      if (!full) {
        // The start of a code object: its type and an argument count, from
        // the first bytes inflated (64 bytes of input at a time, so a bomb
        // costs no more than its first 64 KB).
        const head = inflateHead(view, 2, 16);
        const ok = !!head && (head[0] === 0x63 || head[0] === 0xE3) && i32(head, 1) >= 0 && i32(head, 1) <= 0xFFFF;
        return ok ? { how, data: null } : null;
      }
      let r;
      try { r = Decompressor._inflateRawStream(view, 2, view.length, lim('PY_NESTED_BYTES', 8 * 1024 * 1024)); } catch (_) { r = null; } // loupe-allow:silent-catch — not zlib after all: the constant stays plain bytes
      if (!r || r.over || r.status !== 0 || !r.outLen) return null;
      data = new Uint8Array(r.outLen);
      let p = 0;
      for (const ch of r.chunks) { data.set(ch, p); p += ch.length; }
    }
    if (data[0] !== 0x63 && data[0] !== 0xE3) return null;
    try {
      const v = loadsLayout(data, layout, 0, data.length, { maxObjects: 200_000 });
      if (v.value && v.value.t === 'code' && v.end === data.length) return { how, data };
    } catch (e) {
      if (e && e.name !== 'MarshalError') throw e;
    }
    return null;
  }

  // The data is a graph, not a tree: from Python 3.4 an object can be named
  // again by reference, any number of times, so a few kilobytes can spell
  // out a tree of billions of constants or code objects (a tuple of a
  // hundred references to a tuple of a hundred references to …). What is
  // walked and kept here is therefore budgeted for the whole file, not per
  // object: constants visited and names kept (PY_MAX_OBJECTS), code objects
  // (PY_MAX_CODE_OBJECTS), bytecode walked for imports (twice the data's
  // length), bytes constants tested for hidden code (each once).
  function summarise(root, version, layout, opts, dataLen) {
    const o = opts || {};
    const maxWalk = o.maxObjects || lim('PY_MAX_OBJECTS', 2_000_000);
    const maxCodes = o.maxCodes || lim('PY_MAX_CODE_OBJECTS', 20_000);
    const budget = { walk: maxWalk, code: 2 * (dataLen || 0) + 4096, codeCut: false };
    let walkCut = false, codesCut = false;
    const sniffed = new Map();                                 // bytes constant → the code in it, or null
    const SNIFF_MAX = 20_000;
    const maxStrings = o.maxStrings || lim('PY_MAX_STRINGS', 100_000);
    const maxNodeList = o.maxListed || lim('PY_MAX_LISTED', 2_000);
    const payloadMin = lim('PY_PAYLOAD_MIN_BYTES', 4096);
    const ops = opsOf(version);
    const counts = { code: 0, strings: 0, bytes: 0, names: 0, imports: 0 };
    const limits = [];
    const allImports = new Set(), functions = [], payloads = [];
    const seenStrings = new Set();
    let stringCut = false;

    function constants(list, node, path) {
      const stack = list.slice().reverse();
      while (stack.length) {
        const x = stack.pop();
        if (--budget.walk < 0) { walkCut = true; return; }
        if (typeof x === 'string' || (x instanceof PyBytes && x.str8)) {
          const s = typeof x === 'string' ? x : decode(x.view);
          counts.strings++;
          if (!seenStrings.has(s)) {
            if (seenStrings.size >= maxStrings) { stringCut = true; continue; }
            seenStrings.add(s);
          }
          if (node.strings.length < maxNodeList) node.strings.push(s);
        } else if (x instanceof PyBytes) {
          counts.bytes++;
          const e = { size: x.length, head: hex(x.view, 16), offset: x.offset };
          // Tested for code, and listed as a payload, once: the same
          // constant met again by reference is the same file.
          const again = sniffed.has(x);
          if (!again && x.length >= 32 && sniffed.size < SNIFF_MAX) sniffed.set(x, sniffCode(x.view, layout));
          else if (!again && x.length >= payloadMin) sniffed.set(x, null);
          const code = sniffed.get(x);
          if (code) e.code = code.how;
          if (!again && code) payloads.push({ where: path, offset: x.offset, size: x.length, kind: code.how, version });
          else if (!again && x.length >= payloadMin) payloads.push({ where: path, offset: x.offset, size: x.length, kind: 'bytes', head: e.head });
          if (node.bytes.length < maxNodeList) node.bytes.push(e);
        } else if (x && x.t === 'code') {
          node._kids.push(x);
        } else if (x && Array.isArray(x.v) && x.t !== 'dict') {
          for (let i = x.v.length - 1; i >= 0; i--) stack.push(x.v[i]);
        } else if (typeof x === 'number' || (x && (x.t === 'long' || x.t === 'complex'))) {
          if (node.numbers.length < 64) {
            const r = typeof x === 'number' ? String(x) : x.t === 'long' ? x.v : '(' + x.re + '+' + x.im + 'j)';
            if (!node.numbers.includes(r)) node.numbers.push(r);
          }
        }
      }
    }

    // Walk without recursion: the tree can be as deep as PY_MAX_DEPTH.
    // Names kept on a node count against the walk budget too: a names
    // tuple shared by reference is listed under every code object.
    const keep = (list) => {
      const want = Math.min(list.length, maxNodeList);
      const n = Math.min(want, Math.max(budget.walk, 0));
      budget.walk -= n;
      if (n < want) walkCut = true;
      return list.slice(0, n);
    };
    const mk = (c, parent, path) => {
      counts.code++;
      const qual = c.qualname || (parent && parent.kind !== 'module' && parent.kind !== 'list' ? parent.qualname + '.' + c.name : c.name);
      const n = {
        name: c.name, qualname: qual, file: c.filename, line: c.firstlineno,
        kind: c.list ? 'list' : (parent && parent.kind === 'list') ? 'module' : kindOf(c, parent),
        args: { count: c.argcount, posonly: c.posonly, kwonly: c.kwonly, varargs: !!(c.flags & CO_VARARGS), varkw: !!(c.flags & CO_VARKEYWORDS) },
        flags: c.flags, codeSize: c.code.length,
        names: keep(c.names), vars: keep(c.varnames),
        strings: [], bytes: [], numbers: [], imports: [], children: [], _kids: [],
      };
      counts.names += c.names.length;
      const im = importsOf(c, ops, budget);
      for (const m of im.modules) {
        if (!m) continue;
        if (n.imports.length < maxNodeList) n.imports.push(m);
        if (allImports.size < maxStrings) allImports.add(m);
      }
      n.from = Array.from(im.from).slice(0, maxNodeList);
      constants(c.consts, n, path ? path + '/' + c.name : c.name);
      if (parent && (n.kind === 'function' || n.kind === 'class' || n.kind === 'coroutine' || n.kind === 'generator')) {
        if (functions.length < maxNodeList) functions.push((n.kind === 'class' ? 'class ' : '') + qual);
      }
      return n;
    };
    const top = mk(root, null, '');
    const stack = [[top, '']];
    while (stack.length) {
      const [n, path] = stack.pop();
      const kids = n._kids;
      delete n._kids;
      const here = path ? path + '/' + n.name : n.name;
      for (const k of kids) {
        if (counts.code >= maxCodes) { codesCut = true; break; }
        const child = mk(k, n, here);
        if (n.children.length < maxNodeList) n.children.push(child);
        stack.push([child, here]);
      }
    }
    counts.imports = allImports.size;
    if (stringCut) limits.push('strings past the first ' + maxStrings.toLocaleString('en-US') + ' distinct ones were not kept');
    if (walkCut) limits.push('its constants and names, counted each time one is used by reference, are more than ' + maxWalk.toLocaleString('en-US') + '; the rest were not listed');
    if (codesCut) limits.push('its code objects, counted each time one is used by reference, are more than ' + maxCodes.toLocaleString('en-US') + '; the rest were not listed');
    if (budget.codeCut) limits.push('its bytecode, counted each time it is used by reference, is more than twice the size of the data; imports were not read from the rest');
    if (sniffed.size >= SNIFF_MAX) limits.push('bytes constants past the first ' + SNIFF_MAX.toLocaleString('en-US') + ' were not tested for hidden code');
    return { root: top, counts, imports: Array.from(allImports), functions, payloads, limits, opsKnown: !!ops };
  }

  // Read a `.pyc` (or bare code with `opts.header === false`).
  function read(bytes, opts) {
    const o = opts || {};
    const start = o.offset || 0;
    const end = o.end === undefined ? bytes.length : Math.min(o.end, bytes.length);
    const out = { ok: false, problems: [], limits: [], version: null, layout: null, magic: null, header: null, counts: null, root: null, imports: [], functions: [], payloads: [] };
    let pos = start;
    if (o.header !== false) {
      const h = header(bytes, start);
      if (!h) { out.problems.push('no .pyc header (magic number) Loupe knows'); return out; }
      out.header = h; out.magic = h.magic; out.version = h.version;
      pos = start + h.size;
    } else if (o.version && LAYOUTS.includes(o.version)) {
      out.version = LAYOUT_LABEL[o.version];
    } else if (o.version) {
      out.version = String(o.version);
      if (CANON[out.version]) out.magic = CANON[out.version];
    }
    let layout = LAYOUTS.includes(o.version) ? o.version : out.version ? layoutOf(out.version) : null;
    if (out.version && !layout) {
      out.problems.push('Python ' + out.version + ' code: a layout this reader does not know');
      return out;
    }
    if (!layout) {
      layout = guessLayout(bytes, pos, end);
      if (!layout) { out.problems.push('the data does not read as a code object of any Python version Loupe knows'); return out; }
      out.version = LAYOUT_LABEL[layout];
    }
    out.layout = layout;
    let value;
    try {
      const r = loadsLayout(bytes, layout, pos, end, o);
      value = r.value;
      if (r.end < end) out.problems.push((end - r.end).toLocaleString('en-US') + ' bytes after the code object were not read');
    } catch (e) {
      if (!e || e.name !== 'MarshalError') throw e;
      (e.limit ? out.limits : out.problems).push(e.message);
      return out;
    }
    // A list of code objects (py2exe's script resource) reads as one
    // module holding each.
    if (value && (value.t === 'tuple' || value.t === 'list') && value.v.length && value.v.every(x => x && x.t === 'code')) {
      value = { t: 'code', argcount: 0, posonly: 0, kwonly: 0, nlocals: 0, stacksize: 0, flags: 0, code: new PyBytes(new Uint8Array(0), 0, false),
        consts: value.v, names: [], varnames: [], freevars: [], cellvars: [], filename: '', name: '<' + value.v.length + ' code objects>', qualname: null, firstlineno: 0, list: true };
    }
    if (!value || value.t !== 'code') { out.problems.push('the marshalled object is not a code object'); return out; }
    const s = summarise(value, out.version, layout, o, end - pos);
    out.ok = true;
    out.root = s.root; out.counts = s.counts; out.imports = s.imports; out.functions = s.functions; out.payloads = s.payloads;
    out.limits.push(...s.limits);
    if (!s.opsKnown) out.limits.push('imports were not read: the opcodes of Python ' + out.version + ' are not known here');
    return out;
  }

  // Every string in the code, once, one per line, within PY_TEXT_BYTES.
  function text(model) {
    if (!model || !model.ok) return '';
    const max = lim('PY_TEXT_BYTES', 4 * 1024 * 1024);
    const seen = new Set();
    const parts = [];
    let n = 0;
    const stack = [model.root];
    while (stack.length && n <= max) {
      const c = stack.pop();
      for (const s of c.strings) {
        if (!s || seen.has(s)) continue;
        seen.add(s);
        parts.push(s);
        n += s.length + 1;
        if (n > max) break;
      }
      for (let i = c.children.length - 1; i >= 0; i--) stack.push(c.children[i]);
    }
    return parts.join('\n');
  }

  // Bytes constants large enough to be a payload, and code hidden in bytes
  // constants, as files (InnerFiles entries) the contents scan analyses.
  // Hidden code gets a `.pyc` header so it is read as what it is.
  function innerFiles(model, bytes) {
    if (!model || !model.ok || typeof InnerFiles === 'undefined') return [];
    const max = lim('PY_MAX_PAYLOADS', 200);
    const list = [];
    const clean = (s) => String(s || '').replace(/[\\\u0000-\u001F]+/g, '_').replace(/<|>/g, '').slice(0, 200);
    for (const p of model.payloads.slice(0, max)) {
      // Where it sits: the function path inside the module, none for the
      // module's own constants.
      const w = clean(String(p.where || '').replace(/^<module>\/?/, ''));
      const where = w ? w + '/' : '';
      const off = p.offset, size = p.size;
      if (p.kind === 'bytes') {
        list.push(InnerFiles.entry(where + 'bytes@0x' + off.toString(16), size, () => bytes.slice(off, off + size)));
      } else {
        const ver = model.version;
        list.push(InnerFiles.entry(where + 'code@0x' + off.toString(16) + '.pyc', 0, () => {
          const found = sniffCode(bytes.subarray(off, off + size), model.layout, true);
          if (!found) return null;
          const h = pycHeader(ver, model.magic);
          const out = new Uint8Array(h.length + found.data.length);
          out.set(h, 0); out.set(found.data, h.length);
          return out;
        }));
      }
    }
    const paths = InnerFiles.uniquePaths(list.map(e => e.path));
    list.forEach((e, i) => { e.path = paths[i]; });
    return list;
  }

  return Object.freeze({
    header, isPyc, read, loads, text, innerFiles, pycHeader, versionOfMagic, layoutOf, guessLayout, headerSize,
    MarshalError, PyBytes, NULL, CANON,
  });
})();

if (typeof window !== 'undefined') window.PyMarshal = PyMarshal;
