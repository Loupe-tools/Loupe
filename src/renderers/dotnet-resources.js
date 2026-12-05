'use strict';
// ════════════════════════════════════════════════════════════════════════════
// dotnet-resources.js — the containers a .NET program keeps other files in,
// read for what they hold. Pure: no DOM, no App.
//
//   DotnetResources.readResources(bytes)   a `.resources` file (the
//       ResourceManager format, magic 0xBEEFCACE, what `resgen` and the
//       WinForms designer write): { version, readerType, types, entries,
//       problems }, each entry { name, type, kind, value?, start, len }:
//         kind 'string'  value is the text
//         kind 'bytes' / 'stream'  the bytes are bytes[start, start + len)
//         kind 'object'  a serialized object (BinaryFormatter, or another
//                        reader's format); start / len span its record
//         kind 'value'   a primitive (number, date…), value as text
//         kind 'null'
//       `type` is what System.Resources.ResourceReader.GetResourceData
//       names it ("ResourceTypeCode.String", or the serialized type's name).
//   DotnetResources.carveSerialized(bytes, start, end)  the largest byte
//       array inside a BinaryFormatter record stream (a Bitmap's or an
//       Icon's `Data`, or any `byte[]` field): { start, len } or null.
//   DotnetResources.costura(name)  { name, compressed } when a manifest
//       resource name is one Costura.Fody writes (`costura.<asm>.dll[.compressed]`,
//       `costura32.` / `costura64.` for native or bitness-specific files).
//   DotnetResources.findBundle(bytes)  where an apphost's bundle marker
//       says its single-file bundle header is: { markerAt, headerOffset }
//       (headerOffset 0: an apphost with nothing bundled), or null.
//   DotnetResources.readBundle(bytes, headerOffset)  the single-file
//       bundle manifest: { major, minor, id, files: [{ path, offset, size,
//       compressedSize, type }], depsJson, runtimeConfig, problems }.
//   DotnetResources.apphostTarget(bytes)  the managed DLL an apphost
//       starts (the path HostModel writes over its placeholder), or null.
//
// Every length is checked against the bytes; counts are capped by
// `opts.maxEntries` (default 10,000).
// ════════════════════════════════════════════════════════════════════════════

const DotnetResources = (() => {
  const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const i32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24));
  const utf8 = (typeof TextDecoder !== 'undefined') ? new TextDecoder('utf-8') : null;
  const utf16 = (typeof TextDecoder !== 'undefined') ? new TextDecoder('utf-16le') : null;

  // A 7-bit encoded int (BinaryWriter.Write7BitEncodedInt): { v, n } or null.
  function int7(b, o, end) {
    let v = 0, shift = 0, n = 0;
    while (o + n < end && n < 5) {
      const x = b[o + n++];
      v |= (x & 0x7F) << shift;
      if (!(x & 0x80)) return { v: v >>> 0, n };
      shift += 7;
    }
    return null;
  }
  // A length-prefixed string: { s, n } or null.
  function str7(b, o, end, wide) {
    const l = int7(b, o, end);
    if (!l || o + l.n + l.v > end) return null;
    const bytes = b.subarray(o + l.n, o + l.n + l.v);
    const s = wide ? (utf16 ? utf16.decode(bytes.subarray(0, bytes.length & ~1)) : '') : (utf8 ? utf8.decode(bytes) : '');
    return { s, n: l.n + l.v };
  }

  const isResources = (b) => !!b && b.length >= 12 && u32(b, 0) === 0xBEEFCACE;

  const CODES = {
    0: 'Null', 1: 'String', 2: 'Boolean', 3: 'Char', 4: 'Byte', 5: 'SByte', 6: 'Int16', 7: 'UInt16', 8: 'Int32',
    9: 'UInt32', 10: 'Int64', 11: 'UInt64', 12: 'Single', 13: 'Double', 14: 'Decimal', 15: 'DateTime', 16: 'TimeSpan',
    0x20: 'ByteArray', 0x21: 'Stream',
  };

  function readResources(b, opts) {
    if (!isResources(b)) return null;
    const max = (opts && opts.maxEntries) || 10000;
    const end = b.length;
    const problems = [];
    const out = { version: 0, readerType: null, types: [], entries: [], problems };
    const hdrVer = i32(b, 4);
    const skip = i32(b, 8);
    let p = 12;
    if (hdrVer > 1) {
      if (skip < 0 || p + skip > end) { problems.push('the header is cut short'); return out; }
      p += skip;
    } else {
      const rt = str7(b, p, end);
      if (!rt) { problems.push('the reader type name is cut short'); return out; }
      out.readerType = rt.s;
      out.extensions = /DeserializingResourceReader/.test(rt.s);
      p += rt.n;
      const st = str7(b, p, end);
      if (!st) { problems.push('the resource set type name is cut short'); return out; }
      p += st.n;
    }
    if (p + 12 > end) { problems.push('the resource table is cut short'); return out; }
    out.version = i32(b, p);
    const n = i32(b, p + 4);
    const nTypes = i32(b, p + 8);
    p += 12;
    if (n < 0 || nTypes < 0 || n > end / 8 || nTypes > end) { problems.push('the resource counts are not plausible'); return out; }
    for (let i = 0; i < nTypes; i++) {
      const t = str7(b, p, end);
      if (!t) { problems.push('the type table is cut short'); return out; }
      out.types.push(t.s);
      p += t.n;
    }
    // Padding ("PAD") to an 8-byte boundary.
    while (p < end && (p & 7)) p++;
    if (p + n * 8 + 4 > end) { problems.push('the name tables are cut short'); return out; }
    const namePos = p + n * 4;
    const dataSection = i32(b, namePos + n * 4);
    const nameSection = namePos + n * 4 + 4;
    if (dataSection < nameSection || dataSection > end) { problems.push('the data section offset is out of bounds'); return out; }
    const list = [];
    for (let i = 0; i < n && list.length < max; i++) {
      const np = i32(b, namePos + i * 4);
      const at = nameSection + np;
      if (np < 0 || at >= dataSection) { problems.push('a resource name is out of bounds'); continue; }
      const nm = str7(b, at, dataSection, true);
      if (!nm || at + nm.n + 4 > dataSection) { problems.push('a resource name is cut short'); continue; }
      const dp = i32(b, at + nm.n);
      if (dp < 0 || dataSection + dp >= end) { problems.push('a resource value is out of bounds'); continue; }
      list.push({ name: nm.s, pos: dataSection + dp });
    }
    if (n > max) problems.push('only ' + max + ' of ' + n + ' entries were read');
    // Each value runs to the next value's start (or the end), as
    // ResourceReader.GetResourceData reads it.
    const sorted = Array.from(new Set(list.map(e => e.pos))).sort((x, y) => x - y);
    const nextOf = (pos) => {
      let lo = 0, hi = sorted.length;
      while (lo < hi) { const mid = (lo + hi) >> 1; if (sorted[mid] <= pos) lo = mid + 1; else hi = mid; }
      return lo < sorted.length ? sorted[lo] : end;
    };
    for (const e of list) {
      const stop = nextOf(e.pos);
      const tc = int7(b, e.pos, stop);
      if (!tc) { problems.push('a resource value is cut short'); continue; }
      const q = e.pos + tc.n;
      const ent = { name: e.name, type: null, kind: 'value', start: q, len: Math.max(0, stop - q) };
      let code = tc.v;
      if (out.version === 1) {
        // Version 1: the value is preceded by its type's index (-1: null).
        const idx = tc.v | 0;
        if (idx === -1) { ent.type = 'ResourceTypeCode.Null'; ent.kind = 'null'; ent.len = 0; out.entries.push(ent); continue; }
        ent.type = out.types[idx] || null;
        code = /^System\.String\b/.test(ent.type || '') ? 1 : 0x40;
      } else if (code >= 0x40) {
        ent.type = out.types[code - 0x40] || null;
        if (ent.type === null) problems.push('a resource names a type that is not in its type table');
      } else {
        ent.type = CODES[code] ? 'ResourceTypeCode.' + CODES[code] : null;
      }
      if (code === 1) {
        const s = str7(b, q, stop);
        ent.kind = 'string';
        if (s) ent.value = s.s; else { ent.value = ''; problems.push('a string resource is cut short'); }
      } else if (code === 0x20 || code === 0x21) {
        ent.kind = code === 0x20 ? 'bytes' : 'stream';
        const len = q + 4 <= stop ? u32(b, q) : 0;
        ent.start = q + 4;
        ent.len = Math.min(len, Math.max(0, stop - q - 4));
        if (len > ent.len) problems.push('a byte[] resource is cut short');
      } else if (code === 0) {
        ent.kind = 'null';
      } else if (code >= 0x40) {
        ent.kind = 'object';
        // System.Resources.Extensions' format: a user type's value starts
        // with how it was serialized: 1 BinaryFormatter, 2 bytes for a
        // TypeConverter, 3 a TypeConverter string, 4 a stream for an
        // Activator; then its length and the data.
        if (out.extensions) {
          const fmt = int7(b, q, stop);
          const len = fmt && int7(b, q + fmt.n, stop);
          if (fmt && len && q + fmt.n + len.n + len.v <= stop) {
            ent.format = fmt.v;
            ent.start = q + fmt.n + len.n;
            ent.len = len.v;
            if (fmt.v === 3) { ent.kind = 'value'; ent.value = utf8 ? utf8.decode(b.subarray(ent.start, ent.start + ent.len)) : ''; } else if (fmt.v === 2 || fmt.v === 4) ent.kind = 'bytes';
          }
        }
      } else {
        ent.value = primitive(b, q, stop, code);
      }
      out.entries.push(ent);
    }
    return out;
  }

  function primitive(b, q, stop, code) {
    const dv = new DataView(b.buffer, b.byteOffset + q, Math.max(0, stop - q));
    try {
      switch (code) {
        case 2: return dv.getUint8(0) ? 'True' : 'False';
        case 3: return String.fromCharCode(dv.getUint16(0, true));
        case 4: return String(dv.getUint8(0));
        case 5: return String(dv.getInt8(0));
        case 6: return String(dv.getInt16(0, true));
        case 7: return String(dv.getUint16(0, true));
        case 8: return String(dv.getInt32(0, true));
        case 9: return String(dv.getUint32(0, true));
        case 10: return String(dv.getBigInt64(0, true));
        case 11: return String(dv.getBigUint64(0, true));
        case 12: return String(dv.getFloat32(0, true));
        case 13: return String(dv.getFloat64(0, true));
        default: return null;
      }
    } catch (_) { return null; } // loupe-allow:silent-catch — a value cut short reads as no value
  }

  // [MS-NRBF] ArraySinglePrimitive (0x0F) of Byte (2): objectId, length,
  // type, then the bytes. The largest one inside [start, end) is the image
  // (or whatever else) the serialized object carries.
  function carveSerialized(b, start, end) {
    let best = null;
    const stop = Math.min(end, b.length);
    if (stop - start < 17 || b[start] !== 0x00) return null;   // SerializationHeaderRecord
    for (let i = start; i + 10 <= stop; i++) {
      if (b[i] !== 0x0F || b[i + 9] !== 0x02) continue;
      const len = i32(b, i + 5);
      if (len < 16 || i + 10 + len > stop) continue;
      if (!best || len > best.len) best = { start: i + 10, len };
      i += 9 + len;
    }
    return best;
  }

  function costura(name) {
    const m = /^costura(?:32|64)?\.(.+?)(\.compressed)?$/i.exec(String(name || ''));
    if (!m || !/\.(?:dll|exe|pdb)$/i.test(m[1])) return null;
    return { name: m[1], compressed: !!m[2] };
  }

  // SHA-256 of ".net core bundle", the marker HostModel finds in an apphost;
  // the 8 bytes before it are the bundle header's offset.
  const BUNDLE_SIG = [0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae];

  function findBundle(b) {
    if (!b || b.length < 64) return null;
    const s0 = BUNDLE_SIG[0];
    for (let i = 8; i + 32 <= b.length; i++) {
      if (b[i] !== s0) continue;
      let k = 1;
      while (k < 32 && b[i + k] === BUNDLE_SIG[k]) k++;
      if (k < 32) continue;
      const lo = u32(b, i - 8), hi = u32(b, i - 4);
      return { markerAt: i, headerOffset: hi ? -1 : lo };
    }
    return null;
  }

  const BUNDLE_TYPES = ['unknown', 'assembly', 'native binary', 'deps.json', 'runtimeconfig.json', 'symbols'];

  function readBundle(b, headerOffset, opts) {
    const max = (opts && opts.maxEntries) || 10000;
    const problems = [];
    const out = { major: 0, minor: 0, id: null, files: [], problems };
    let p = headerOffset;
    const end = b.length;
    if (!(p > 0) || p + 12 > end) { problems.push('the bundle header is outside the file'); return out; }
    out.major = u32(b, p); out.minor = u32(b, p + 4);
    const n = i32(b, p + 8);
    p += 12;
    const id = str7(b, p, end);
    if (!id) { problems.push('the bundle header is cut short'); return out; }
    out.id = id.s;
    p += id.n;
    const i64 = (o) => u32(b, o) + u32(b, o + 4) * 4294967296;
    if (out.major >= 2) {
      if (p + 40 > end) { problems.push('the bundle header is cut short'); return out; }
      out.depsJson = { offset: i64(p), size: i64(p + 8) };
      out.runtimeConfig = { offset: i64(p + 16), size: i64(p + 24) };
      out.flags = i64(p + 32);
      p += 40;
    }
    if (n < 0 || n > end / 18) { problems.push('the bundle lists an implausible number of files'); return out; }
    const wide = out.major >= 6;
    for (let i = 0; i < n; i++) {
      if (out.files.length >= max) { problems.push('only ' + max + ' of ' + n + ' bundled files were listed'); break; }
      const need = wide ? 25 : 17;
      if (p + need > end) { problems.push('the bundle manifest is cut short'); break; }
      const f = { offset: i64(p), size: i64(p + 8), compressedSize: wide ? i64(p + 16) : 0, type: BUNDLE_TYPES[b[p + need - 1]] || 'unknown' };
      p += need;
      const path = str7(b, p, end);
      if (!path) { problems.push('the bundle manifest is cut short'); break; }
      f.path = path.s;
      p += path.n;
      const stored = f.compressedSize || f.size;
      if (f.offset + stored > end) problems.push(f.path + ' runs past the end of the file');
      out.files.push(f);
    }
    // Where the manifest read ends: the bundle is what lies from its first
    // file to here.
    out.headerOffset = headerOffset;
    out.headerEnd = p;
    return out;
  }

  // The apphost's app path: HostModel writes the DLL's relative path over a
  // 1025-byte placeholder and zero-fills the rest, so the path is a run of
  // printable bytes ending ".dll", followed by NUL bytes to the end of
  // that block.
  function apphostTarget(b) {
    if (!b) return null;
    for (let i = 1; i + 5 <= b.length; i++) {
      if (b[i] !== 0x2E || b[i + 1] !== 0x64 || b[i + 2] !== 0x6C || b[i + 3] !== 0x6C || b[i + 4] !== 0x00) continue;
      let s = i;
      while (s > 0 && i - s < 1020 && b[s - 1] >= 0x20 && b[s - 1] < 0x7F) s--;
      if (s === i) continue;
      const blockEnd = s + 1025;
      if (blockEnd > b.length) continue;
      let zeros = true;
      for (let k = i + 4; k < blockEnd; k++) if (b[k] !== 0) { zeros = false; break; }
      if (!zeros) continue;
      if (s > 0 && b[s - 1] !== 0) continue;
      return String.fromCharCode.apply(null, b.subarray(s, i + 4));
    }
    return null;
  }

  return Object.freeze({ isResources, readResources, carveSerialized, costura, findBundle, readBundle, apphostTarget, int7, str7 });
})();

if (typeof window !== 'undefined') window.DotnetResources = DotnetResources;
