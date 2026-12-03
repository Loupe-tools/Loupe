'use strict';
// ════════════════════════════════════════════════════════════════════════════
// dotnet-metadata.js — reads the metadata of a .NET assembly (ECMA-335
// partition II §24): the metadata root and its streams, the four heaps, the
// tables, signatures as far as names and custom attribute values need them,
// and method bodies for the tokens their IL names.
//
// `DotnetMetadata.read(bytes, opts)` takes the whole file and
//   opts.offset        file offset of the metadata root (the CLR header's
//                      MetaData RVA, already mapped through the sections)
//   opts.size          its declared size
//   opts.rvaToOffset   (rva) => file offset or -1, for method bodies and
//                      field data
//   opts.deadline      Date.now() value past which the long loops (the
//                      #US walk, the IL scan) stop and say they were cut
// and returns a reader `md`, or null when there is no metadata root at
// `offset` (no `BSJB`). The reader:
//
//   md.version        the root's version string ("v4.0.30319")
//   md.streams        [{ name, offset, size }] as the root lists them
//   md.tablesStream   '#~' (optimised) or '#-' (unoptimised, edit-and-continue)
//   md.heapSizes      { strings, us, blob, guid } in bytes
//   md.rows[t]        rows of table t that can be read (Int32Array(64));
//   md.declared[t]    rows the header claims
//   md.problems       [what was not read and why] — the caller turns these
//                     into "analysis incomplete"
//   md.oddities       [things the CLR accepts that compilers do not write]
//   md.get(t, row, col)  a cell: a number (constant, heap offset, row
//                     index, or coded index decoded to `table << 24 | row`)
//   md.str(off) / md.guid(idx) / md.blob(off) / md.userString(off)
//   md.userStrings(limit) every #US entry in heap order, as SRM walks them
//   md.typeName(token)    "Ns.Outer+Inner" for a TypeDef / TypeRef /
//                     TypeSpec (generic instantiations by their generic type)
//   md.memberParent(row) / md.methodOwner(row) / md.fieldOwner(row)
//   md.customAttribute(row)  { parent, ctor, type, args | null }
//   md.methodBody(row)    { offset, size, error } of a MethodDef's IL
//   md.scanIL(opts)       walks every method body once: the methods,
//                     strings and fields each one names (`call`, `callvirt`,
//                     `newobj`, `ldftn`, `ldvirtftn`, `jmp` → tokens;
//                     `ldstr` → #US offsets; `ldtoken` of a field → field
//                     rows), as flat arrays (see the function)
//   md.publicKeyToken(bytes)  the 8-byte token of a public key, hex
//
// Hostile input: every offset, index and length is checked against what is
// there. Row counts that run past the tables stream are cut to what fits
// (the column widths still follow the declared counts, as the CLR's do);
// heap offsets past their heap read as empty and are counted. Nothing is
// allocated in proportion to a declared count, only to rows that fit in the
// file. Pure: no DOM; needs only the language (and calls `throwIfAborted`
// from constants.js when it is there).
// ════════════════════════════════════════════════════════════════════════════

const DotnetMetadata = (() => {
  const T = Object.freeze({
    Module: 0x00, TypeRef: 0x01, TypeDef: 0x02, FieldPtr: 0x03, Field: 0x04, MethodPtr: 0x05, MethodDef: 0x06,
    ParamPtr: 0x07, Param: 0x08, InterfaceImpl: 0x09, MemberRef: 0x0A, Constant: 0x0B, CustomAttribute: 0x0C,
    FieldMarshal: 0x0D, DeclSecurity: 0x0E, ClassLayout: 0x0F, FieldLayout: 0x10, StandAloneSig: 0x11,
    EventMap: 0x12, EventPtr: 0x13, Event: 0x14, PropertyMap: 0x15, PropertyPtr: 0x16, Property: 0x17,
    MethodSemantics: 0x18, MethodImpl: 0x19, ModuleRef: 0x1A, TypeSpec: 0x1B, ImplMap: 0x1C, FieldRVA: 0x1D,
    ENCLog: 0x1E, ENCMap: 0x1F, Assembly: 0x20, AssemblyProcessor: 0x21, AssemblyOS: 0x22, AssemblyRef: 0x23,
    AssemblyRefProcessor: 0x24, AssemblyRefOS: 0x25, File: 0x26, ExportedType: 0x27, ManifestResource: 0x28,
    NestedClass: 0x29, GenericParam: 0x2A, MethodSpec: 0x2B, GenericParamConstraint: 0x2C,
  });
  const NAMES = Object.keys(T).sort((a, b) => T[a] - T[b]);

  // Coded indexes: tag bits and the tables a tag selects (-1: unused tag).
  const CODED = Object.freeze({
    TypeDefOrRef: [2, [T.TypeDef, T.TypeRef, T.TypeSpec]],
    HasConstant: [2, [T.Field, T.Param, T.Property]],
    HasCustomAttribute: [5, [T.MethodDef, T.Field, T.TypeRef, T.TypeDef, T.Param, T.InterfaceImpl, T.MemberRef,
      T.Module, T.DeclSecurity, T.Property, T.Event, T.StandAloneSig, T.ModuleRef, T.TypeSpec, T.Assembly,
      T.AssemblyRef, T.File, T.ExportedType, T.ManifestResource, T.GenericParam, T.GenericParamConstraint, T.MethodSpec]],
    HasFieldMarshal: [1, [T.Field, T.Param]],
    HasDeclSecurity: [2, [T.TypeDef, T.MethodDef, T.Assembly]],
    MemberRefParent: [3, [T.TypeDef, T.TypeRef, T.ModuleRef, T.MethodDef, T.TypeSpec]],
    HasSemantics: [1, [T.Event, T.Property]],
    MethodDefOrRef: [1, [T.MethodDef, T.MemberRef]],
    MemberForwarded: [1, [T.Field, T.MethodDef]],
    Implementation: [2, [T.File, T.AssemblyRef, T.ExportedType]],
    CustomAttributeType: [3, [-1, -1, T.MethodDef, T.MemberRef, -1]],
    ResolutionScope: [2, [T.Module, T.ModuleRef, T.AssemblyRef, T.TypeRef]],
    TypeOrMethodDef: [1, [T.TypeDef, T.MethodDef]],
  });

  // Columns: 1 / 2 / 4 fixed bytes, 's' #Strings, 'g' #GUID, 'b' #Blob,
  // a table number (simple index), or a CODED key.
  const SCHEMA = [];
  SCHEMA[T.Module] = [2, 's', 'g', 'g', 'g'];
  SCHEMA[T.TypeRef] = ['ResolutionScope', 's', 's'];
  SCHEMA[T.TypeDef] = [4, 's', 's', 'TypeDefOrRef', T.Field, T.MethodDef];
  SCHEMA[T.FieldPtr] = [T.Field];
  SCHEMA[T.Field] = [2, 's', 'b'];
  SCHEMA[T.MethodPtr] = [T.MethodDef];
  SCHEMA[T.MethodDef] = [4, 2, 2, 's', 'b', T.Param];
  SCHEMA[T.ParamPtr] = [T.Param];
  SCHEMA[T.Param] = [2, 2, 's'];
  SCHEMA[T.InterfaceImpl] = [T.TypeDef, 'TypeDefOrRef'];
  SCHEMA[T.MemberRef] = ['MemberRefParent', 's', 'b'];
  SCHEMA[T.Constant] = [1, 1, 'HasConstant', 'b'];
  SCHEMA[T.CustomAttribute] = ['HasCustomAttribute', 'CustomAttributeType', 'b'];
  SCHEMA[T.FieldMarshal] = ['HasFieldMarshal', 'b'];
  SCHEMA[T.DeclSecurity] = [2, 'HasDeclSecurity', 'b'];
  SCHEMA[T.ClassLayout] = [2, 4, T.TypeDef];
  SCHEMA[T.FieldLayout] = [4, T.Field];
  SCHEMA[T.StandAloneSig] = ['b'];
  SCHEMA[T.EventMap] = [T.TypeDef, T.Event];
  SCHEMA[T.EventPtr] = [T.Event];
  SCHEMA[T.Event] = [2, 's', 'TypeDefOrRef'];
  SCHEMA[T.PropertyMap] = [T.TypeDef, T.Property];
  SCHEMA[T.PropertyPtr] = [T.Property];
  SCHEMA[T.Property] = [2, 's', 'b'];
  SCHEMA[T.MethodSemantics] = [2, T.MethodDef, 'HasSemantics'];
  SCHEMA[T.MethodImpl] = [T.TypeDef, 'MethodDefOrRef', 'MethodDefOrRef'];
  SCHEMA[T.ModuleRef] = ['s'];
  SCHEMA[T.TypeSpec] = ['b'];
  SCHEMA[T.ImplMap] = [2, 'MemberForwarded', 's', T.ModuleRef];
  SCHEMA[T.FieldRVA] = [4, T.Field];
  SCHEMA[T.ENCLog] = [4, 4];
  SCHEMA[T.ENCMap] = [4];
  SCHEMA[T.Assembly] = [4, 2, 2, 2, 2, 4, 'b', 's', 's'];
  SCHEMA[T.AssemblyProcessor] = [4];
  SCHEMA[T.AssemblyOS] = [4, 4, 4];
  SCHEMA[T.AssemblyRef] = [2, 2, 2, 2, 4, 'b', 's', 's', 'b'];
  SCHEMA[T.AssemblyRefProcessor] = [4, T.AssemblyRef];
  SCHEMA[T.AssemblyRefOS] = [4, 4, 4, T.AssemblyRef];
  SCHEMA[T.File] = [4, 's', 'b'];
  SCHEMA[T.ExportedType] = [4, 4, 's', 's', 'Implementation'];
  SCHEMA[T.ManifestResource] = [4, 4, 's', 'Implementation'];
  SCHEMA[T.NestedClass] = [T.TypeDef, T.TypeDef];
  SCHEMA[T.GenericParam] = [2, 2, 'TypeOrMethodDef', 's'];
  SCHEMA[T.MethodSpec] = ['MethodDefOrRef', 'b'];
  SCHEMA[T.GenericParamConstraint] = [T.GenericParam, 'TypeDefOrRef'];

  // IL operand sizes (ECMA-335 partition III): -1 not an opcode, -2 switch.
  const OP1 = new Int8Array(256).fill(-1);
  const OP2 = new Int8Array(32).fill(-1);
  (() => {
    const set = (a, from, to, n) => { for (let i = from; i <= to; i++) a[i] = n; };
    set(OP1, 0x00, 0x0D, 0); set(OP1, 0x0E, 0x13, 1); set(OP1, 0x14, 0x1E, 0);
    OP1[0x1F] = 1; OP1[0x20] = 4; OP1[0x21] = 8; OP1[0x22] = 4; OP1[0x23] = 8;
    OP1[0x25] = 0; OP1[0x26] = 0; OP1[0x27] = 4; OP1[0x28] = 4; OP1[0x29] = 4; OP1[0x2A] = 0;
    set(OP1, 0x2B, 0x37, 1); set(OP1, 0x38, 0x44, 4); OP1[0x45] = -2;
    set(OP1, 0x46, 0x6E, 0); set(OP1, 0x6F, 0x75, 4); OP1[0x76] = 0;
    OP1[0x79] = 4; OP1[0x7A] = 0; set(OP1, 0x7B, 0x81, 4); set(OP1, 0x82, 0x8B, 0);
    OP1[0x8C] = 4; OP1[0x8D] = 4; OP1[0x8E] = 0; OP1[0x8F] = 4; set(OP1, 0x90, 0xA2, 0);
    OP1[0xA3] = 4; OP1[0xA4] = 4; OP1[0xA5] = 4; set(OP1, 0xB3, 0xBA, 0);
    OP1[0xC2] = 4; OP1[0xC3] = 0; OP1[0xC6] = 4; OP1[0xD0] = 4; set(OP1, 0xD1, 0xDC, 0);
    OP1[0xDD] = 4; OP1[0xDE] = 1; OP1[0xDF] = 0; OP1[0xE0] = 0;
    set(OP2, 0x00, 0x05, 0); OP2[0x06] = 4; OP2[0x07] = 4; set(OP2, 0x09, 0x0E, 2);
    OP2[0x0F] = 0; OP2[0x11] = 0; OP2[0x12] = 1; OP2[0x13] = 0; OP2[0x14] = 0; OP2[0x15] = 4; OP2[0x16] = 4;
    OP2[0x17] = 0; OP2[0x18] = 0; OP2[0x19] = 1; OP2[0x1A] = 0; OP2[0x1C] = 4; OP2[0x1D] = 0; OP2[0x1E] = 0;
  })();

  const u16 = (b, o) => b[o] | (b[o + 1] << 8);
  const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const utf8 = (typeof TextDecoder !== 'undefined') ? new TextDecoder('utf-8') : null;

  // ECMA-335 II.23.2 compressed unsigned integer: { v, n } or null.
  function compressed(b, o, end) {
    if (o >= end) return null;
    const x = b[o];
    if ((x & 0x80) === 0) return { v: x, n: 1 };
    if ((x & 0xC0) === 0x80) { if (o + 2 > end) return null; return { v: ((x & 0x3F) << 8) | b[o + 1], n: 2 }; }
    if ((x & 0xE0) === 0xC0) {
      if (o + 4 > end) return null;
      return { v: (((x & 0x1F) << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0, n: 4 };
    }
    return null;
  }

  // SHA-1 (FIPS 180-4) for public key tokens; the keys are a few hundred bytes.
  function sha1(msg) {
    const ml = msg.length;
    const words = new Uint32Array((((ml + 8) >> 6) + 1) * 16);
    for (let i = 0; i < ml; i++) words[i >> 2] |= msg[i] << (24 - (i % 4) * 8);
    words[ml >> 2] |= 0x80 << (24 - (ml % 4) * 8);
    words[words.length - 1] = ml * 8;
    let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    const w = new Uint32Array(80);
    for (let i = 0; i < words.length; i += 16) {
      for (let t = 0; t < 16; t++) w[t] = words[i + t];
      for (let t = 16; t < 80; t++) { const x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]; w[t] = (x << 1) | (x >>> 31); }
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let t = 0; t < 80; t++) {
        let f, k;
        if (t < 20) { f = (b & c) | (~b & d); k = 0x5A827999; } else if (t < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; } else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; } else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        const tmp = (((a << 5) | (a >>> 27)) + f + e + k + w[t]) >>> 0;
        e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = tmp;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
    }
    const out = new Uint8Array(20);
    [h0, h1, h2, h3, h4].forEach((h, i) => { out[i * 4] = h >>> 24; out[i * 4 + 1] = (h >>> 16) & 255; out[i * 4 + 2] = (h >>> 8) & 255; out[i * 4 + 3] = h & 255; });
    return out;
  }

  const hex = (b) => { let s = ''; for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s; };

  function guidString(b, o) {
    const h = (i) => (b[o + i] < 16 ? '0' : '') + b[o + i].toString(16);
    return h(3) + h(2) + h(1) + h(0) + '-' + h(5) + h(4) + '-' + h(7) + h(6) + '-' + h(8) + h(9) + '-'
      + h(10) + h(11) + h(12) + h(13) + h(14) + h(15);
  }

  function read(bytes, opts) {
    const o = opts || {};
    const b = bytes;
    const root = o.offset >>> 0;
    if (!b || root + 20 > b.length || u32(b, root) !== 0x424A5342) return null;
    // The watchdog's poll (constants.js) and the caller's deadline: a
    // synchronous analyser cannot be stopped from outside, so the long
    // loops stop themselves once `opts.deadline` (a Date.now() value) passes.
    const deadline = o.deadline || Infinity;
    let late = false;
    const poll = () => {
      if (typeof throwIfAborted === 'function') throwIfAborted();
      if (Date.now() > deadline) late = true;
      return late;
    };
    const problems = [];
    const oddities = [];
    const problem = (s) => { if (problems.length < 50 && !problems.includes(s)) problems.push(s); };
    const odd = (s) => { if (oddities.length < 50 && !oddities.includes(s)) oddities.push(s); };
    // The root's declared size bounds stream offsets; a size past the file
    // is read to the end of the file (and said).
    let rootEnd = root + (o.size >>> 0);
    if (!(o.size > 0) || rootEnd > b.length) {
      if (o.size > 0) problem('the metadata runs past the end of the file');
      rootEnd = b.length;
    }
    const md = { T, NAMES, problems, oddities, bytes: b, rootOffset: root, version: '', streams: [], tablesStream: null,
      heap: { strings: null, us: null, blob: null, guid: null }, heapSizes: { strings: 0, us: 0, blob: 0, guid: 0 } };
    md.majorVersion = u16(b, root + 4);
    md.minorVersion = u16(b, root + 6);
    if (u32(b, root + 8) !== 0) odd('metadata root reserved field is not zero');
    const verLen = u32(b, root + 12);
    let p = root + 16;
    if (verLen > 255 || p + verLen > rootEnd) { problem('the metadata version string is out of bounds'); md.version = ''; return finish(md, null); }
    let v = '';
    for (let i = 0; i < verLen && b[p + i]; i++) v += String.fromCharCode(b[p + i]);
    md.version = v;
    if (verLen % 4) odd('metadata version string length is not a multiple of 4');
    p += verLen;
    if (p + 4 > rootEnd) { problem('the metadata stream list is cut short'); return finish(md, null); }
    md.flags = u16(b, p);
    const nStreams = u16(b, p + 2);
    p += 4;
    md.streams = [];
    const byName = new Map();
    for (let i = 0; i < nStreams && i < 64; i++) {
      if (p + 8 > rootEnd) { problem('the metadata stream headers are cut short'); break; }
      const off = u32(b, p), size = u32(b, p + 4);
      let name = '';
      let q = p + 8;
      while (q < rootEnd && q < p + 8 + 32 && b[q]) { name += String.fromCharCode(b[q]); q++; }
      q++;
      p = p + 8 + (((q - (p + 8)) + 3) & ~3);
      const s = { name, offset: off, size };
      md.streams.push(s);
      if (byName.has(name)) odd('duplicate metadata stream ' + name);
      else byName.set(name, s);
      if (!/^#(?:~|-|Strings|US|GUID|Blob|JTD|Pdb)$/.test(name)) odd('unknown metadata stream ' + JSON.stringify(name).slice(0, 40));
    }
    if (nStreams > 64) odd('metadata root lists ' + nStreams + ' streams');
    // A stream's bytes, cut to the root's extent (and said).
    const span = (s) => {
      if (!s) return null;
      const start = root + s.offset;
      if (start > rootEnd) { problem('stream ' + s.name + ' starts past the end of the metadata'); return { start: rootEnd, end: rootEnd }; }
      let end = start + s.size;
      if (end > rootEnd) { problem('stream ' + s.name + ' runs past the end of the metadata'); end = rootEnd; }
      return { start, end };
    };
    const tabS = byName.get('#~') || byName.get('#-');
    if (byName.has('#~') && byName.has('#-')) odd('both #~ and #- table streams');
    md.tablesStream = tabS ? tabS.name : null;
    if (md.tablesStream === '#-') odd('unoptimised #- table stream');
    md.heap = {
      strings: span(byName.get('#Strings')), us: span(byName.get('#US')),
      blob: span(byName.get('#Blob')), guid: span(byName.get('#GUID')),
    };
    const hs = (h) => (h ? h.end - h.start : 0);
    md.heapSizes = { strings: hs(md.heap.strings), us: hs(md.heap.us), blob: hs(md.heap.blob), guid: hs(md.heap.guid) };
    if (!tabS) { problem('the metadata has no table stream'); return finish(md, null); }
    return finish(md, span(tabS));

    function finish(m, ts) {
      setupHeaps(m);
      setupTables(m, ts);
      setupAccessors(m);
      return m;
    }

    function setupHeaps(m) {
      const strCache = new Map();
      let badStr = 0;
      m.str = (off) => {
        const h = m.heap.strings;
        if (!off) return '';
        if (!h || off >= h.end - h.start) { badStr++; if (badStr === 1) problem('names point past the end of the #Strings heap'); return ''; }
        let s = strCache.get(off);
        if (s !== undefined) return s;
        const start = h.start + off;
        let e = start;
        const lim = Math.min(h.end, start + 4096);
        while (e < lim && b[e] !== 0) e++;
        s = utf8 ? utf8.decode(b.subarray(start, e)) : String.fromCharCode.apply(null, b.subarray(start, e));
        if (strCache.size < 500000) strCache.set(off, s);
        return s;
      };
      m.guid = (idx) => {
        const h = m.heap.guid;
        if (!idx || !h) return null;
        const o2 = h.start + (idx - 1) * 16;
        if (o2 + 16 > h.end) { problem('a GUID index is past the end of the #GUID heap'); return null; }
        return guidString(b, o2);
      };
      // A #Blob or #US entry: { start, end } or null.
      const entry = (h, off) => {
        if (!h || off >= h.end - h.start) return null;
        const c = compressed(b, h.start + off, h.end);
        if (!c) return null;
        const start = h.start + off + c.n;
        return { start, end: Math.min(h.end, start + c.v), size: c.v, cut: start + c.v > h.end, next: off + c.n + c.v };
      };
      m.blob = (off) => {
        const e = entry(m.heap.blob, off);
        if (!e) return new Uint8Array(0);
        if (e.cut) problem('a blob runs past the end of the #Blob heap');
        return b.subarray(e.start, e.end);
      };
      // UTF-16 code units as they are: an unpaired surrogate stays one, as
      // the CLR's string would (a decoder would turn it into U+FFFD).
      const usText = (e, maxChars) => {
        const n = Math.min((e.end - e.start) >> 1, maxChars === undefined ? Infinity : maxChars);
        if (n <= 0) return '';
        let s = '';
        for (let i = 0; i < n; i += 4096) {
          const k = Math.min(n, i + 4096);
          const units = new Array(k - i);
          for (let j = i; j < k; j++) units[j - i] = b[e.start + 2 * j] | (b[e.start + 2 * j + 1] << 8);
          s += String.fromCharCode.apply(null, units);
        }
        return s;
      };
      m.userString = (off) => {
        const e = entry(m.heap.us, off);
        return e ? usText(e) : '';
      };
      // Every #US entry in heap order, as System.Reflection.Metadata walks
      // them: from offset 1, each entry's size gives the next; padding
      // reads as empty strings. Stops at `limit` entries or `maxChars` of
      // text (or the deadline), and says so (`truncated`, `late`).
      m.userStrings = (limit, maxChars) => {
        const out = [];
        const h = m.heap.us;
        if (!h) return out;
        let off = 1;
        let chars = 0;
        const size = h.end - h.start;
        while (off < size) {
          if (out.length >= (limit || Infinity) || chars >= (maxChars || Infinity)) { out.truncated = true; break; }
          if ((out.length & 1023) === 0 && poll()) { out.truncated = true; out.late = true; break; }
          const e = entry(h, off);
          if (!e) { problem('the #US heap has an entry that cannot be read'); break; }
          if (e.cut) problem('a string runs past the end of the #US heap');
          // One literal is read no further than the text budget left.
          const room = Math.max(0, (maxChars || Infinity) - chars);
          const s = usText(e, room);
          chars += s.length;
          out.push({ offset: off, value: s, flag: e.size & 1 && e.end > e.start ? b[e.end - 1] : 0 });
          if (s.length < ((e.end - e.start) >> 1)) { out.truncated = true; break; }
          off = e.next;
        }
        return out;
      };
    }

    function setupTables(m, ts) {
      const rows = new Int32Array(64);
      const declared = new Float64Array(64);
      m.rows = rows;
      m.declared = declared;
      m.tableOffset = new Float64Array(64);
      m.rowSize = new Int32Array(64);
      m.colOffset = [];
      m.colSize = [];
      m.colKind = [];
      m.valid = 0n;
      if (!ts || ts.end - ts.start < 24) { if (ts) problem('the table stream header is cut short'); return; }
      const s = ts.start;
      if (u32(b, s) !== 0) odd('table stream reserved field is not zero');
      m.tablesMajor = b[s + 4];
      m.tablesMinor = b[s + 5];
      const heapFlags = b[s + 6];
      m.heapFlags = heapFlags;
      if (heapFlags & ~0xEF) odd('table stream heap-size flags 0x' + heapFlags.toString(16));
      const lo = u32(b, s + 8), hi = u32(b, s + 12);
      const valid = (BigInt(hi) << 32n) | BigInt(lo);
      m.valid = valid;
      let p2 = s + 24;
      const present = [];
      for (let t = 0; t < 64; t++) {
        if (!((valid >> BigInt(t)) & 1n)) continue;
        if (p2 + 4 > ts.end) { problem('the table row counts are cut short'); break; }
        declared[t] = u32(b, p2);
        p2 += 4;
        present.push(t);
        if (t > T.GenericParamConstraint && declared[t]) odd('table 0x' + t.toString(16) + ' is not an ECMA-335 table');
      }
      // ExtraData (0x40): four bytes after the row counts. Unoptimised
      // streams can carry it.
      if (heapFlags & 0x40) { p2 += 4; odd('table stream has extra data after the row counts'); }
      const big = (t) => declared[t] > 0xFFFF;
      const colWidth = (k) => {
        if (k === 's') return (heapFlags & 0x01) ? 4 : 2;
        if (k === 'g') return (heapFlags & 0x02) ? 4 : 2;
        if (k === 'b') return (heapFlags & 0x04) ? 4 : 2;
        if (typeof k === 'string') {
          const [bits, tabs] = CODED[k];
          let max = 0;
          for (const t of tabs) if (t >= 0 && declared[t] > max) max = declared[t];
          return max < (1 << (16 - bits)) ? 2 : 4;
        }
        return big(k) ? 4 : 2;
      };
      for (let t = 0; t <= T.GenericParamConstraint; t++) {
        const sch = SCHEMA[t];
        const offs = [], sizes = [], kinds = [];
        let r = 0;
        for (let c = 0; c < sch.length; c++) {
          const k = sch[c];
          // Fixed-width columns are written as 1 / 2 / 4 in SCHEMA; table
          // numbers are simple indexes. Fixed widths are flagged by their
          // position in FIXED below.
          const w = FIXED[t][c] ? k : colWidth(k);
          offs.push(r); sizes.push(w); kinds.push(FIXED[t][c] ? 0 : k);
          r += w;
        }
        m.colOffset[t] = offs; m.colSize[t] = sizes; m.colKind[t] = kinds; m.rowSize[t] = r;
      }
      let pos = p2;
      for (const t of present) {
        if (t > T.GenericParamConstraint) {
          // An unknown table's rows have no known width: nothing after it can
          // be placed. Known tables all come before it.
          if (declared[t]) { problem('table 0x' + t.toString(16) + ' has an unknown layout; the tables after it were not read'); break; }
          continue;
        }
        m.tableOffset[t] = pos;
        const rs = m.rowSize[t];
        const want = declared[t];
        const room = Math.max(0, Math.floor((ts.end - pos) / rs));
        const n = Math.min(want, room);
        if (n < want) problem('table ' + NAMES[t] + ' claims ' + want + ' rows but only ' + n + ' fit in the table stream');
        rows[t] = n;
        pos += n * rs;
      }
      if (rows[T.Module] !== 1 && declared[T.Module] !== 1) odd('the Module table has ' + declared[T.Module] + ' rows');
      if (rows[T.Assembly] > 1) odd('the Assembly table has ' + rows[T.Assembly] + ' rows');
      for (const t of [T.FieldPtr, T.MethodPtr, T.ParamPtr, T.EventPtr, T.PropertyPtr]) {
        if (rows[t]) odd(NAMES[t] + ' indirection table present');
      }
      if (rows[T.ENCLog] || rows[T.ENCMap]) odd('edit-and-continue log tables present');
    }

    function setupAccessors(m) {
      const rows = m.rows;
      // A cell. Coded indexes come back as `table << 24 | row` (a token);
      // tag values the coded index does not define come back as 0.
      m.get = (t, row, col) => {
        if (row < 1 || row > rows[t]) return 0;
        const at = m.tableOffset[t] + (row - 1) * m.rowSize[t] + m.colOffset[t][col];
        const w = m.colSize[t][col];
        const raw = w === 1 ? b[at] : w === 2 ? u16(b, at) : u32(b, at);
        const k = m.colKind[t][col];
        if (typeof k === 'string' && k.length > 1) {
          const [bits, tabs] = CODED[k];
          const tag = raw & ((1 << bits) - 1);
          const tab = tag < tabs.length ? tabs[tag] : -1;
          if (tab < 0 || !(raw >>> bits)) return 0;
          return ((tab << 24) | (raw >>> bits)) >>> 0;
        }
        return raw;
      };
      m.token = (t, row) => ((t << 24) | row) >>> 0;
      const tokTable = (tok) => tok >>> 24;
      const tokRow = (tok) => tok & 0xFFFFFF;
      m.tokTable = tokTable;
      m.tokRow = tokRow;

      // Indirection tables (#- streams): a list column then indexes a Ptr
      // table that maps to the real row.
      const via = (ptr, row) => (rows[ptr] ? m.get(ptr, row, 0) : row);
      // Owner of each method / field, from the TypeDef list columns.
      let methodOwners = null;
      let fieldOwners = null;
      const owners = (col, target, ptr) => {
        const nT = rows[T.TypeDef];
        const n = rows[ptr] ? rows[ptr] : rows[target];
        const own = new Int32Array(rows[target] + 1);
        for (let t = 1; t <= nT; t++) {
          const start = m.get(T.TypeDef, t, col);
          const next = t < nT ? m.get(T.TypeDef, t + 1, col) : n + 1;
          const end = Math.min(Math.max(start, next), n + 1);
          for (let i = Math.max(1, start); i < end; i++) {
            const real = via(ptr, i);
            if (real >= 1 && real <= rows[target]) own[real] = t;
          }
        }
        return own;
      };
      m.methodOwner = (row) => { if (!methodOwners) methodOwners = owners(5, T.MethodDef, T.MethodPtr); return methodOwners[row] || 0; };
      m.fieldOwner = (row) => { if (!fieldOwners) fieldOwners = owners(4, T.Field, T.FieldPtr); return fieldOwners[row] || 0; };
      // The methods / fields of a type, as real rows.
      const members = (col, target, ptr, t) => {
        const nT = rows[T.TypeDef];
        const n = rows[ptr] ? rows[ptr] : rows[target];
        const start = m.get(T.TypeDef, t, col);
        const next = t < nT ? m.get(T.TypeDef, t + 1, col) : n + 1;
        const end = Math.min(Math.max(start, next), n + 1);
        const out = [];
        for (let i = Math.max(1, start); i < end; i++) {
          const real = via(ptr, i);
          if (real >= 1 && real <= rows[target]) out.push(real);
        }
        return out;
      };
      m.typeMethods = (t) => members(5, T.MethodDef, T.MethodPtr, t);
      m.typeFields = (t) => members(4, T.Field, T.FieldPtr, t);

      // Enclosing type of a nested TypeDef (NestedClass); first row wins.
      let enclosing = null;
      m.enclosing = (t) => {
        if (!enclosing) {
          enclosing = new Map();
          for (let r = 1; r <= rows[T.NestedClass]; r++) {
            const nested = m.get(T.NestedClass, r, 0);
            if (!enclosing.has(nested)) enclosing.set(nested, m.get(T.NestedClass, r, 1));
          }
        }
        return enclosing.get(t) || 0;
      };

      const nameCache = new Map();
      // Nesting deeper than 16, or a name past 1,024 characters, names
      // nothing (null): compilers nest a few levels, and a hostile chain of
      // nested types would otherwise build a name per type as long as the
      // chain.
      m.typeName = (tok, depth) => {
        const d = depth || 0;
        if (!tok || d > 16) return null;
        { const c = nameCache.get(tok); if (c !== undefined) return c; }
        const t = tokTable(tok), r = tokRow(tok);
        let s = null;
        if (t === T.TypeDef && r >= 1 && r <= rows[T.TypeDef]) {
          const name = m.str(m.get(T.TypeDef, r, 1));
          const enc = m.enclosing(r);
          if (enc) {
            const outer = m.typeName(m.token(T.TypeDef, enc), d + 1);
            s = outer === null ? null : outer + '+' + name;
          } else {
            const ns = m.str(m.get(T.TypeDef, r, 2));
            s = ns ? ns + '.' + name : name;
          }
        } else if (t === T.TypeRef && r >= 1 && r <= rows[T.TypeRef]) {
          const scope = m.get(T.TypeRef, r, 0);
          const name = m.str(m.get(T.TypeRef, r, 1));
          if (scope && tokTable(scope) === T.TypeRef) {
            const outer = m.typeName(scope, d + 1);
            s = outer === null ? null : outer + '+' + name;
          } else {
            const ns = m.str(m.get(T.TypeRef, r, 2));
            s = ns ? ns + '.' + name : name;
          }
        } else if (t === T.TypeSpec && r >= 1 && r <= rows[T.TypeSpec]) {
          const sig = m.blob(m.get(T.TypeSpec, r, 0));
          s = '[TypeSpec]';
          if (sig.length > 2 && sig[0] === 0x15 && (sig[1] === 0x12 || sig[1] === 0x11)) {
            const c = compressed(sig, 2, sig.length);
            if (c) {
              const inner = typeDefOrRefEncoded(c.v);
              if (inner && tokTable(inner) !== T.TypeSpec) s = m.typeName(inner, d + 1);
              else if (inner) s = m.typeName(inner, d + 1);
            }
          }
        } else if (t === T.ModuleRef && r >= 1 && r <= rows[T.ModuleRef]) {
          s = '[module ' + m.str(m.get(T.ModuleRef, r, 0)) + ']';
        } else if (t === T.MethodDef && r >= 1 && r <= rows[T.MethodDef]) {
          const own = m.methodOwner(r);
          s = own ? m.typeName(m.token(T.TypeDef, own), d + 1) : null;
        }
        if (s !== null && s.length > 1024) s = null;
        // Cached at any depth: real nesting is shallow, and a chain that
        // hits the depth cap is then named once, not once per member.
        if (!nameCache.has(tok)) nameCache.set(tok, s);
        return s;
      };
      const typeDefOrRefEncoded = (v) => {
        const tag = v & 3;
        const tab = [T.TypeDef, T.TypeRef, T.TypeSpec][tag];
        if (tab === undefined) return 0;
        return ((tab << 24) | (v >>> 2)) >>> 0;
      };
      m.typeDefOrRefEncoded = typeDefOrRefEncoded;

      // The type a MemberRef belongs to (its Class column), as a name.
      m.memberParent = (row) => m.typeName(m.get(T.MemberRef, row, 0));
      // True when that type is defined in this module (a TypeDef, a method
      // of one, or a generic instantiation of one): a reference the
      // compiler writes for the program's own generic code.
      m.memberParentIsLocal = (row) => {
        let tok = m.get(T.MemberRef, row, 0);
        if (tokTable(tok) === T.TypeSpec) {
          const r = tokRow(tok);
          const sig = r >= 1 && r <= rows[T.TypeSpec] ? m.blob(m.get(T.TypeSpec, r, 0)) : null;
          const c = sig && sig.length > 2 && sig[0] === 0x15 ? compressed(sig, 2, sig.length) : null;
          tok = c ? typeDefOrRefEncoded(c.v) : 0;
        }
        return tokTable(tok) === T.TypeDef || tokTable(tok) === T.MethodDef;
      };
      // "Type::Name" of a MethodDef or MemberRef token.
      m.methodName = (tok) => {
        const t = tokTable(tok), r = tokRow(tok);
        if (t === T.MethodDef && r >= 1 && r <= rows[T.MethodDef]) {
          const own = m.methodOwner(r);
          return (own ? m.typeName(m.token(T.TypeDef, own)) : '?') + '::' + m.str(m.get(T.MethodDef, r, 3));
        }
        if (t === T.MemberRef && r >= 1 && r <= rows[T.MemberRef]) {
          return (m.memberParent(r) || '?') + '::' + m.str(m.get(T.MemberRef, r, 1));
        }
        if (t === T.MethodSpec && r >= 1 && r <= rows[T.MethodSpec]) return m.methodName(m.get(T.MethodSpec, r, 0));
        return null;
      };

      m.publicKeyToken = (key) => {
        if (!key || !key.length) return '';
        const h = sha1(key);
        const tok = new Uint8Array(8);
        for (let i = 0; i < 8; i++) tok[i] = h[19 - i];
        return hex(tok);
      };
      m.hex = hex;

      // ── Signatures ──────────────────────────────────────────────────────
      // A type in a signature, enough to decode custom attribute values:
      // { et } for primitives / string / object, { et: 0x1D, elem } for
      // single-dimension arrays, { et: 0x12|0x11, tok } for classes and
      // value types. Returns [type, nextOffset] or null.
      const sigType = (sig, q, depth) => {
        if (depth > 16) return null;
        while (q < sig.length && (sig[q] === 0x1F || sig[q] === 0x20)) {
          const c = compressed(sig, q + 1, sig.length);
          if (!c) return null;
          q += 1 + c.n;
        }
        if (q >= sig.length) return null;
        const et = sig[q++];
        if ((et >= 0x01 && et <= 0x0E) || et === 0x16 || et === 0x18 || et === 0x19 || et === 0x1C) return [{ et }, q];
        if (et === 0x11 || et === 0x12) {
          const c = compressed(sig, q, sig.length);
          if (!c) return null;
          return [{ et, tok: typeDefOrRefEncoded(c.v) }, q + c.n];
        }
        if (et === 0x1D || et === 0x0F || et === 0x10 || et === 0x45) {
          const r2 = sigType(sig, q, depth + 1);
          if (!r2) return null;
          return [{ et, elem: r2[0] }, r2[1]];
        }
        return [{ et, other: true }, sig.length];
      };
      // A method signature's parameter types, or null.
      m.methodParams = (sig) => {
        if (!sig || sig.length < 2) return null;
        let q = 0;
        const cc = sig[q++];
        if (cc & 0x10) { const g = compressed(sig, q, sig.length); if (!g) return null; q += g.n; }
        const pc = compressed(sig, q, sig.length);
        if (!pc) return null;
        q += pc.n;
        const ret = sigType(sig, q, 0);
        if (!ret) return null;
        q = ret[1];
        const ps = [];
        for (let i = 0; i < pc.v && i < 64; i++) {
          if (q < sig.length && sig[q] === 0x41) { q++; }   // SENTINEL (vararg)
          const r3 = sigType(sig, q, 0);
          if (!r3) return null;
          ps.push(r3[0]);
          q = r3[1];
        }
        return ps;
      };

      // ── Custom attributes ───────────────────────────────────────────────
      // { parent token, ctor token, type name, args } where args are the
      // fixed then named arguments (named as { n, v }), or null when a
      // value is of a type that needs another assembly to decode (an enum
      // declared elsewhere), as System.Reflection.Metadata leaves them.
      m.customAttribute = (row, decode) => {
        const parent = m.get(T.CustomAttribute, row, 0);
        const ctor = m.get(T.CustomAttribute, row, 1);
        let type = null;
        let sig = null;
        if (ctor && tokTable(ctor) === T.MemberRef) {
          type = m.memberParent(tokRow(ctor));
          sig = m.blob(m.get(T.MemberRef, tokRow(ctor), 2));
        } else if (ctor && tokTable(ctor) === T.MethodDef) {
          const own = m.methodOwner(tokRow(ctor));
          type = own ? m.typeName(m.token(T.TypeDef, own)) : null;
          sig = m.blob(m.get(T.MethodDef, tokRow(ctor), 4));
        }
        const out = { parent, ctor, type, args: null };
        if (decode === false) return out;
        try { out.args = decodeCa(sig, m.blob(m.get(T.CustomAttribute, row, 2))); } catch (_) { out.args = null; } // loupe-allow:silent-catch — an undecodable value is `args: null`, as the reference reader leaves it
        return out;
      };
      const decodeCa = (sig, val) => {
        const ps = m.methodParams(sig);
        if (!ps || !val || val.length < 2 || u16(val, 0) !== 1) return null;
        const st = { b: val, q: 2 };
        const args = [];
        for (const pt of ps) {
          const v2 = caValue(st, pt);
          if (v2 === FAIL) return null;
          args.push(v2);
        }
        if (st.q + 2 > val.length) return args.length || ps.length === 0 ? args : null;
        const nn = u16(val, st.q);
        st.q += 2;
        for (let i = 0; i < nn; i++) {
          if (st.q >= val.length) return null;
          const kind = val[st.q++];
          if (kind !== 0x53 && kind !== 0x54) return null;
          const ft = fieldOrPropType(st);
          if (ft === FAIL) return null;
          const name = serString(st);
          if (name === FAIL) return null;
          const v3 = caValue(st, ft);
          if (v3 === FAIL) return null;
          args.push({ n: name, v: v3 });
        }
        return args;
      };
      const FAIL = {};
      const need = (st, n) => { if (st.q + n > st.b.length) throw new Error('cut'); };
      const serString = (st) => {
        need(st, 1);
        if (st.b[st.q] === 0xFF) { st.q++; return null; }
        const c = compressed(st.b, st.q, st.b.length);
        if (!c) return FAIL;
        st.q += c.n;
        need(st, c.v);
        const s = utf8 ? utf8.decode(st.b.subarray(st.q, st.q + c.v)) : '';
        st.q += c.v;
        return s;
      };
      const fieldOrPropType = (st) => {
        need(st, 1);
        const et = st.b[st.q++];
        if (et === 0x1D) { const e = fieldOrPropType(st); return e === FAIL ? FAIL : { et, elem: e }; }
        if (et === 0x55) return FAIL;                      // enum: its underlying type is in another assembly
        if (et === 0x50) return { et: 0x50 };              // System.Type
        if (et === 0x51) return { et: 0x1C };              // boxed object
        if ((et >= 0x02 && et <= 0x0E)) return { et };
        return FAIL;
      };
      const num = (st, et) => {
        const q = st.q;
        const bb = st.b;
        switch (et) {
          case 0x02: need(st, 1); st.q += 1; return bb[q] !== 0;
          case 0x03: need(st, 2); st.q += 2; return String.fromCharCode(u16(bb, q));
          case 0x04: need(st, 1); st.q += 1; return String((bb[q] << 24) >> 24);
          case 0x05: need(st, 1); st.q += 1; return String(bb[q]);
          case 0x06: need(st, 2); st.q += 2; return String((u16(bb, q) << 16) >> 16);
          case 0x07: need(st, 2); st.q += 2; return String(u16(bb, q));
          case 0x08: need(st, 4); st.q += 4; return String(u32(bb, q) | 0);
          case 0x09: need(st, 4); st.q += 4; return String(u32(bb, q));
          case 0x0A: need(st, 8); st.q += 8; return String((BigInt(u32(bb, q + 4) | 0) << 32n) | BigInt(u32(bb, q)));
          case 0x0B: need(st, 8); st.q += 8; return String((BigInt(u32(bb, q + 4)) << 32n) | BigInt(u32(bb, q)));
          case 0x0C: need(st, 4); st.q += 4; return netFloat(new DataView(bb.buffer, bb.byteOffset + q, 4).getFloat32(0, true), true);
          case 0x0D: need(st, 8); st.q += 8; return netFloat(new DataView(bb.buffer, bb.byteOffset + q, 8).getFloat64(0, true), false);
          default: return FAIL;
        }
      };
      const caValue = (st, pt) => {
        const et = pt.et;
        if (et >= 0x02 && et <= 0x0D) return num(st, et);
        if (et === 0x0E || et === 0x50) return serString(st);
        if (et === 0x12) {
          // Only System.Type is a class an attribute argument can be.
          return m.typeName(pt.tok) === 'System.Type' ? serString(st) : FAIL;
        }
        if (et === 0x1C) {
          const ft = fieldOrPropType(st);
          if (ft === FAIL) return FAIL;
          return caValue(st, ft);
        }
        if (et === 0x1D) {
          need(st, 4);
          const n = u32(st.b, st.q);
          st.q += 4;
          if (n === 0xFFFFFFFF) return null;
          if (n > st.b.length) return FAIL;
          const arr = [];
          for (let i = 0; i < n; i++) {
            const x = caValue(st, pt.elem);
            if (x === FAIL) return FAIL;
            arr.push(x);
          }
          return arr;
        }
        return FAIL;                                       // enums and other value types
      };

      // ── Method bodies ───────────────────────────────────────────────────
      m.methodBody = (row) => {
        const rva = m.get(T.MethodDef, row, 0);
        if (!rva) return null;
        const off = typeof o.rvaToOffset === 'function' ? o.rvaToOffset(rva) : -1;
        if (!(off >= 0) || off >= b.length) return { error: 'its body is outside the file' };
        const h = b[off];
        if ((h & 3) === 2) {
          const size = h >> 2;
          if (off + 1 + size > b.length) return { offset: off + 1, size: Math.max(0, b.length - off - 1), error: 'cut short' };
          return { offset: off + 1, size };
        }
        if ((h & 3) === 3) {
          if (off + 12 > b.length) return { error: 'cut short' };
          const hsz = (u16(b, off) >> 12) * 4;
          const size = u32(b, off + 4);
          if (hsz < 12) return { error: 'bad header' };
          const start = off + hsz;
          if (start + size > b.length) return { offset: start, size: Math.max(0, b.length - start), error: 'cut short' };
          return { offset: start, size };
        }
        return { error: 'bad header' };
      };

      // Walks the IL of every method that has a body, once. Returns
      //   calls / strings / fields  flat Uint32Arrays of tokens, #US offsets
      //                             and Field rows, de-duplicated per method,
      //                             in the order the IL first names them;
      //   callAt / strAt / fldAt    Uint32Array(methods + 2): method r's
      //                             entries are [xAt[r], xAt[r + 1])
      //   bad          methods whose IL stops at a byte that is not an opcode
      //   scanned      methods read; `cut` true when a budget stopped it
      // `opts.maxBytes` caps the IL bytes read in total.
      m.scanIL = (opts2) => {
        const lim = (opts2 && opts2.maxBytes) || Infinity;
        const n = rows[T.MethodDef];
        const grow = (a, need2) => { if (need2 <= a.length) return a; const z = new Uint32Array(Math.max(need2, a.length * 2)); z.set(a); return z; };
        let calls = new Uint32Array(1024), strs = new Uint32Array(256), flds = new Uint32Array(64);
        let nc = 0, ns = 0, nf = 0;
        const callAt = new Uint32Array(n + 2), strAt = new Uint32Array(n + 2), fldAt = new Uint32Array(n + 2);
        let read2 = 0, bad = 0, scanned = 0, cut = false, broken = 0;
        for (let r = 1; r <= n; r++) {
          callAt[r] = nc; strAt[r] = ns; fldAt[r] = nf;
          if (cut) continue;
          if ((r & 255) === 0 && poll()) { cut = true; continue; }
          const body = m.methodBody(r);
          if (!body) continue;
          if (body.error && !body.size) { broken++; continue; }
          if (read2 + body.size > lim) { cut = true; continue; }
          read2 += body.size;
          scanned++;
          const c0 = nc, s0 = ns, f0 = nf;
          let q = body.offset;
          const end = body.offset + body.size;
          while (q < end) {
            let op = b[q++];
            let sz;
            if (op === 0xFE) {
              if (q >= end) { bad++; break; }
              const op2 = b[q++];
              sz = op2 < 32 ? OP2[op2] : -1;
              op = 0xFE00 | op2;
            } else sz = OP1[op];
            if (sz === -2) {
              if (q + 4 > end) { bad++; break; }
              sz = 4 + 4 * u32(b, q);
            }
            if (sz < 0 || q + sz > end) { bad++; break; }
            if (sz === 4) {
              if (op === 0x28 || op === 0x6F || op === 0x73 || op === 0xFE06 || op === 0xFE07 || op === 0x27) {
                const tok = u32(b, q);
                let seen = false;
                for (let i = c0; i < nc; i++) if (calls[i] === tok) { seen = true; break; }
                if (!seen) { calls = grow(calls, nc + 1); calls[nc++] = tok; }
              } else if (op === 0x72) {
                const off2 = u32(b, q) & 0xFFFFFF;
                let seen = false;
                for (let i = s0; i < ns; i++) if (strs[i] === off2) { seen = true; break; }
                if (!seen) { strs = grow(strs, ns + 1); strs[ns++] = off2; }
              } else if (op === 0xD0) {
                const tok = u32(b, q);
                if ((tok >>> 24) === T.Field) {
                  const fr = tok & 0xFFFFFF;
                  let seen = false;
                  for (let i = f0; i < nf; i++) if (flds[i] === fr) { seen = true; break; }
                  if (!seen) { flds = grow(flds, nf + 1); flds[nf++] = fr; }
                }
              }
            }
            q += sz;
          }
        }
        callAt[n + 1] = nc; strAt[n + 1] = ns; fldAt[n + 1] = nf;
        return { calls: calls.subarray(0, nc), strings: strs.subarray(0, ns), fields: flds.subarray(0, nf), callAt, strAt, fldAt, bad, broken, scanned, cut, bytes: read2 };
      };
    }
  }

  // .NET's shortest round-trip text of a float ("R"), near enough for
  // attribute values: JavaScript's own, with .NET's exponent spelling.
  function netFloat(x, single) {
    if (Number.isNaN(x)) return 'NaN';
    if (x === Infinity) return '\u221E';
    if (x === -Infinity) return '-\u221E';
    let v = x;
    if (single) {
      for (let p = 1; p <= 9; p++) { const y = parseFloat(x.toPrecision(p)); if (Math.fround(y) === x) { v = y; break; } }
    }
    return String(v).replace('e', 'E');
  }

  // Fixed-width columns per table: true where SCHEMA holds a byte count
  // rather than a table number. Table numbers 1, 2 and 4 (TypeRef, TypeDef,
  // Field) collide with the widths, so the layout is spelled out.
  const FIXED = [];
  FIXED[T.Module] = [1, 0, 0, 0, 0];
  FIXED[T.TypeRef] = [0, 0, 0];
  FIXED[T.TypeDef] = [1, 0, 0, 0, 0, 0];
  FIXED[T.FieldPtr] = [0];
  FIXED[T.Field] = [1, 0, 0];
  FIXED[T.MethodPtr] = [0];
  FIXED[T.MethodDef] = [1, 1, 1, 0, 0, 0];
  FIXED[T.ParamPtr] = [0];
  FIXED[T.Param] = [1, 1, 0];
  FIXED[T.InterfaceImpl] = [0, 0];
  FIXED[T.MemberRef] = [0, 0, 0];
  FIXED[T.Constant] = [1, 1, 0, 0];
  FIXED[T.CustomAttribute] = [0, 0, 0];
  FIXED[T.FieldMarshal] = [0, 0];
  FIXED[T.DeclSecurity] = [1, 0, 0];
  FIXED[T.ClassLayout] = [1, 1, 0];
  FIXED[T.FieldLayout] = [1, 0];
  FIXED[T.StandAloneSig] = [0];
  FIXED[T.EventMap] = [0, 0];
  FIXED[T.EventPtr] = [0];
  FIXED[T.Event] = [1, 0, 0];
  FIXED[T.PropertyMap] = [0, 0];
  FIXED[T.PropertyPtr] = [0];
  FIXED[T.Property] = [1, 0, 0];
  FIXED[T.MethodSemantics] = [1, 0, 0];
  FIXED[T.MethodImpl] = [0, 0, 0];
  FIXED[T.ModuleRef] = [0];
  FIXED[T.TypeSpec] = [0];
  FIXED[T.ImplMap] = [1, 0, 0, 0];
  FIXED[T.FieldRVA] = [1, 0];
  FIXED[T.ENCLog] = [1, 1];
  FIXED[T.ENCMap] = [1];
  FIXED[T.Assembly] = [1, 1, 1, 1, 1, 1, 0, 0, 0];
  FIXED[T.AssemblyProcessor] = [1];
  FIXED[T.AssemblyOS] = [1, 1, 1];
  FIXED[T.AssemblyRef] = [1, 1, 1, 1, 1, 0, 0, 0, 0];
  FIXED[T.AssemblyRefProcessor] = [1, 0];
  FIXED[T.AssemblyRefOS] = [1, 1, 1, 0];
  FIXED[T.File] = [1, 0, 0];
  FIXED[T.ExportedType] = [1, 1, 0, 0, 0];
  FIXED[T.ManifestResource] = [1, 1, 0, 0];
  FIXED[T.NestedClass] = [0, 0];
  FIXED[T.GenericParam] = [1, 1, 0, 0];
  FIXED[T.MethodSpec] = [0, 0];
  FIXED[T.GenericParamConstraint] = [0, 0];

  return Object.freeze({ read, T, NAMES, compressed, sha1 });
})();

if (typeof window !== 'undefined') window.DotnetMetadata = DotnetMetadata;
