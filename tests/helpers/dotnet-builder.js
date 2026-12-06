'use strict';
// ════════════════════════════════════════════════════════════════════════════
// dotnet-builder.js — hand-made .NET metadata for tests, and patches to the
// example assemblies (examples/pe/dotnet-*.exe) that make them hostile.
//
//   metadataRoot({ userStrings, typeRows, streamNames, usSizeClaim, version })
//       → Uint8Array: a metadata root (BSJB) with a #~ table stream (one
//         Module row, `typeRows` TypeDef rows), #Strings, #US holding
//         `userStrings`, #GUID and #Blob. Read it with
//         DotnetMetadata.read(bytes, { offset: 0, size: bytes.length }).
//   locate(bytes, peInfo)  → { root, size, streams: [{ name, header, offset,
//         size }], tables: { start, rowsAt } } of a built assembly.
//   resourcesFile(entries) → a `.resources` container (ResourceWriter's
//         layout, version 2): entries [{ name, string | bytes }].
//   bundle({ files, major }) → bytes with an apphost bundle marker and a
//         single-file bundle manifest after it.
// ════════════════════════════════════════════════════════════════════════════

const u16 = (v) => [v & 255, (v >> 8) & 255];
const u32 = (v) => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
const align4 = (a) => { while (a.length % 4) a.push(0); return a; };
const utf8 = (s) => Array.from(Buffer.from(s, 'utf8'));

function compressed(n) {
  if (n < 0x80) return [n];
  if (n < 0x4000) return [0x80 | (n >> 8), n & 255];
  return [0xC0 | ((n >>> 24) & 0x1F), (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
}

function metadataRoot(opts) {
  const o = opts || {};
  const names = o.streamNames || ['#~', '#Strings', '#US', '#GUID', '#Blob'];
  const typeRows = o.typeRows || 1;
  // #Strings: "", "<Module>", "m.dll"
  const strings = [0].concat(utf8('<Module>'), [0], utf8('m.dll'), [0]);
  align4(strings);
  // #US
  const us = [0];
  for (const s of o.userStrings || []) {
    const b = Array.from(Buffer.from(s, 'utf16le'));
    const hi = [...s].some(c => c.charCodeAt(0) > 0x7E) ? 1 : 0;
    for (const x of compressed(b.length + 1)) us.push(x);
    for (const x of b) us.push(x);
    us.push(hi);
  }
  align4(us);
  const guid = new Array(16).fill(0x11);
  const blob = [0, 0, 0, 0];
  // #~: Module (0x00) and TypeDef (0x02).
  const tables = [];
  tables.push(...u32(0), 2, 0, 0, 1);
  tables.push(...u32(0x05), ...u32(0));          // valid: Module, TypeDef
  tables.push(...u32(0x24), ...u32(0));          // sorted
  tables.push(...u32(1), ...u32(typeRows));
  tables.push(...u16(0), ...u16(10), ...u16(1), ...u16(0), ...u16(0));     // Module row
  for (let i = 0; i < typeRows; i++) {
    tables.push(...u32(0), ...u16(1), ...u16(0), ...u16(0), ...u16(1), ...u16(1));  // TypeDef: <Module>
  }
  align4(tables);
  const bodies = { '#~': tables, '#-': tables, '#Strings': strings, '#US': us, '#GUID': guid, '#Blob': blob };
  const version = utf8(o.version === undefined ? 'v4.0.30319' : o.version).concat([0]);
  align4(version);
  const head = [...u32(0x424A5342), ...u16(1), ...u16(1), ...u32(0), ...u32(version.length), ...version, ...u16(0), ...u16(names.length)];
  let hdrLen = head.length;
  for (const n of names) hdrLen += 8 + Math.ceil((n.length + 1) / 4) * 4;
  let off = hdrLen;
  const hdrs = [];
  const data = [];
  for (const n of names) {
    const body = bodies[n] || bodies['#Strings'];
    const claim = n === '#US' && o.usSizeClaim ? o.usSizeClaim : body.length;
    const nm = utf8(n).concat([0]);
    align4(nm);
    hdrs.push(...u32(off), ...u32(claim), ...nm);
    for (const x of body) data.push(x);
    off += body.length;
  }
  const out = new Uint8Array(head.length + hdrs.length + data.length);
  out.set(head, 0); out.set(hdrs, head.length); out.set(data, head.length + hdrs.length);
  return out;
}

// Where the metadata of a built assembly is, from a peInfo() result
// (tests/helpers/dotnet-dump.js).
function locate(bytes, info) {
  const b = bytes;
  const rd32 = (o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const root = info.rvaToOffset(info.clr.mdRva);
  const verLen = rd32(root + 12);
  let p = root + 16 + verLen;
  const n = b[p + 2] | (b[p + 3] << 8);
  p += 4;
  const streams = [];
  for (let i = 0; i < n; i++) {
    const header = p;
    let name = '';
    let q = p + 8;
    while (b[q]) name += String.fromCharCode(b[q++]);
    streams.push({ name, header, offset: rd32(p), size: rd32(p + 4) });
    p = p + 8 + Math.ceil((name.length + 1) / 4) * 4;
  }
  const t = streams.find(s => s.name === '#~' || s.name === '#-');
  return { root, size: info.clr.mdSize, streams, tables: { start: root + t.offset, rowsAt: root + t.offset + 24 } };
}

function str7(s, wide) {
  const b = Array.from(Buffer.from(s, wide ? 'utf16le' : 'utf8'));
  const out = [];
  let n = b.length;
  while (n >= 0x80) { out.push((n & 0x7F) | 0x80); n >>>= 7; }
  out.push(n);
  return out.concat(b);
}

function resourcesFile(entries) {
  const head = [...u32(0xBEEFCACE), ...u32(1), ...u32(0)];
  const rt = str7('System.Resources.ResourceReader, mscorlib');
  const st = str7('System.Resources.RuntimeResourceSet');
  const skip = rt.length + st.length;
  head.splice(8, 4, ...u32(skip));
  head.push(...rt, ...st);
  head.push(...u32(2), ...u32(entries.length), ...u32(0));
  while ((head.length) % 8) head.push('PAD'.charCodeAt(head.length % 3));
  const names = [];
  const data = [];
  const namePos = [];
  for (const e of entries) {
    namePos.push(names.length);
    names.push(...str7(e.name, true), ...u32(data.length));
    if (typeof e.string === 'string') data.push(1, ...str7(e.string));
    else data.push(0x20, ...u32(e.bytes.length), ...e.bytes);
  }
  const hashes = entries.map((_, i) => u32(i)).flat();
  const nameSection = head.length + hashes.length + namePos.length * 4 + 4;
  const dataSection = nameSection + names.length;
  return Uint8Array.from(head.concat(hashes, namePos.map(u32).flat(), u32(dataSection), names, data));
}

const BUNDLE_SIG = [0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
  0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae];

function bundle(opts) {
  const major = opts.major || 6;
  const out = [0x4D, 0x5A].concat(new Array(126).fill(0));
  const markerAt = out.length + 8;
  out.push(...new Array(8).fill(0), ...BUNDLE_SIG);
  const appDll = utf8('App.dll').concat(new Array(1025 - 7).fill(0));
  out.push(0x00, ...appDll);
  const files = [];
  for (const f of opts.files) {
    files.push({ path: f.path, offset: out.length, size: f.size || f.data.length, stored: f.data.length, compressed: !!f.compressed, type: f.type || 1 });
    out.push(...f.data);
  }
  const header = out.length;
  const i64 = (v) => u32(v).concat(u32(0));
  out.push(...u32(major), ...u32(0), ...u32(files.length), ...str7('bundle-id'));
  if (major >= 2) out.push(...i64(0), ...i64(0), ...i64(0), ...i64(0), ...i64(0));
  for (const f of files) {
    out.push(...i64(f.offset), ...i64(f.size));
    if (major >= 6) out.push(...i64(f.compressed ? f.stored : 0));
    out.push(f.type, ...str7(f.path));
  }
  const b = Uint8Array.from(out);
  const at = markerAt - 8;
  b.set(u32(header), at);
  return b;
}

module.exports = { metadataRoot, locate, resourcesFile, bundle, compressed };
