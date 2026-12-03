'use strict';
// ════════════════════════════════════════════════════════════════════════════
// dotnet-dump.js — the facts src/renderers/dotnet-metadata.js reads from an
// assembly, in the shape of the reference reader's JSON
// (System.Reflection.Metadata; ~/tools/loupe/dotnet/refreader, described in
// tests/README.md). Used by tests/unit/dotnet-metadata.test.js against
// tests/fixtures/dotnet-reference.json, and by the corpus comparison.
//
//   dump(bytes, { DotnetMetadata, DotnetResources }) → facts
//   peInfo(bytes) → { rvaToOffset, clr } (a minimal PE reader of its own)
// ════════════════════════════════════════════════════════════════════════════

const crypto = require('node:crypto');

function peInfo(b) {
  const u16 = (o) => b[o] | (b[o + 1] << 8);
  const u32 = (o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const pe = u32(0x3c);
  const nsec = u16(pe + 6), optSize = u16(pe + 20);
  const opt = pe + 24;
  const magic = u16(opt);
  const dd = opt + (magic === 0x20b ? 112 : 96);
  const nDirs = u32(opt + (magic === 0x20b ? 108 : 92));
  const secs = [];
  for (let i = 0; i < nsec; i++) {
    const s = opt + optSize + i * 40;
    secs.push({ va: u32(s + 12), vs: u32(s + 8), raw: u32(s + 20), rawSize: u32(s + 16) });
  }
  const rvaToOffset = (rva) => {
    for (const s of secs) {
      const size = s.vs || s.rawSize;
      if (rva >= s.va && rva < s.va + size) {
        const d = rva - s.va;
        return d < s.rawSize ? s.raw + d : -1;
      }
    }
    return -1;
  };
  if (nDirs < 15) return { rvaToOffset, clr: null };
  const clrRva = u32(dd + 14 * 8);
  if (!clrRva) return { rvaToOffset, clr: null };
  const c = rvaToOffset(clrRva);
  return { rvaToOffset, clr: { mdRva: u32(c + 8), mdSize: u32(c + 12), flags: u32(c + 16), ep: u32(c + 20), resRva: u32(c + 24), resSize: u32(c + 28) } };
}

function dump(b, mods) {
  const DM = mods.DotnetMetadata;
  const DR = mods.DotnetResources;
  const { rvaToOffset, clr } = peInfo(b);
  if (!clr) return { managed: false };
  const md = DM.read(b, { offset: rvaToOffset(clr.mdRva), size: clr.mdSize, rvaToOffset });
  if (!md) return { managed: true, error: 'no metadata' };
  const T = DM.T;
  const g = (t, r, c) => md.get(t, r, c);
  const out = { managed: true, mdVersion: md.version, problems: md.problems, oddities: md.oddities };
  out.rows = Array.from(md.rows.slice(0, 45));
  // System.Reflection.Metadata trims #Strings' trailing padding to one NUL.
  let sl = md.heapSizes.strings;
  if (sl && md.heap.strings) { let i = md.heap.strings.end - 1; while (i >= md.heap.strings.start && b[i] === 0) i--; const t = i - md.heap.strings.start + 2; if (t < sl) sl = t; }
  out.heaps = { strings: sl, us: md.heapSizes.us, blob: md.heapSizes.blob, guid: md.heapSizes.guid };
  out.module = { name: md.str(g(T.Module, 1, 1)), mvid: md.guid(g(T.Module, 1, 2)) };
  const ver = (t, r, c) => [0, 1, 2, 3].map(i => g(t, r, c + i)).join('.');
  if (md.rows[T.Assembly]) {
    const pk = md.blob(g(T.Assembly, 1, 6));
    out.assembly = { name: md.str(g(T.Assembly, 1, 7)), version: ver(T.Assembly, 1, 1), culture: md.str(g(T.Assembly, 1, 8)),
      publicKey: md.hex(pk), flags: g(T.Assembly, 1, 5), hashAlg: g(T.Assembly, 1, 0), token: md.publicKeyToken(pk) };
  }
  out.assemblyRefs = [];
  for (let r = 1; r <= md.rows[T.AssemblyRef]; r++) {
    out.assemblyRefs.push({ name: md.str(g(T.AssemblyRef, r, 6)), version: ver(T.AssemblyRef, r, 0), culture: md.str(g(T.AssemblyRef, r, 7)),
      key: md.hex(md.blob(g(T.AssemblyRef, r, 5))), flags: g(T.AssemblyRef, r, 4) });
  }
  out.typeDefs = [];
  for (let r = 1; r <= md.rows[T.TypeDef]; r++) {
    out.typeDefs.push({ ns: md.str(g(T.TypeDef, r, 2)), name: md.str(g(T.TypeDef, r, 1)), flags: g(T.TypeDef, r, 0) | 0,
      full: md.typeName(md.token(T.TypeDef, r)), extends: md.typeName(g(T.TypeDef, r, 3)), enclosing: md.enclosing(r),
      methods: md.typeMethods(r), fields: md.typeFields(r) });
  }
  out.methods = [];
  for (let r = 1; r <= md.rows[T.MethodDef]; r++) {
    out.methods.push({ name: md.str(g(T.MethodDef, r, 3)), flags: g(T.MethodDef, r, 2), impl: g(T.MethodDef, r, 1), rva: g(T.MethodDef, r, 0) | 0 });
  }
  const fieldRva = new Map();
  for (let r = 1; r <= md.rows[T.FieldRVA]; r++) { const f = g(T.FieldRVA, r, 1); if (!fieldRva.has(f)) fieldRva.set(f, g(T.FieldRVA, r, 0)); }
  out.fields = [];
  for (let r = 1; r <= md.rows[T.Field]; r++) out.fields.push({ name: md.str(g(T.Field, r, 1)), flags: g(T.Field, r, 0), rva: (fieldRva.get(r) || 0) | 0 });
  out.typeRefs = [];
  for (let r = 1; r <= md.rows[T.TypeRef]; r++) out.typeRefs.push(md.typeName(md.token(T.TypeRef, r)));
  out.memberRefs = [];
  for (let r = 1; r <= md.rows[T.MemberRef]; r++) out.memberRefs.push({ parent: md.memberParent(r), name: md.str(g(T.MemberRef, r, 1)) });
  out.moduleRefs = [];
  for (let r = 1; r <= md.rows[T.ModuleRef]; r++) out.moduleRefs.push(md.str(g(T.ModuleRef, r, 0)));
  // ImplMap rows, by method row order (SRM's GetImport reads by method).
  const imp = new Map();
  for (let r = 1; r <= md.rows[T.ImplMap]; r++) {
    const mf = g(T.ImplMap, r, 1);
    if ((mf >>> 24) !== T.MethodDef) continue;
    const mr = mf & 0xFFFFFF;
    if (!imp.has(mr)) imp.set(mr, r);
  }
  out.pinvoke = [];
  for (let r = 1; r <= md.rows[T.MethodDef]; r++) {
    const ir = imp.get(r);
    if (!ir) continue;
    const modRow = g(T.ImplMap, ir, 3);
    out.pinvoke.push({ method: md.typeName(md.token(T.TypeDef, md.methodOwner(r))) + '::' + md.str(g(T.MethodDef, r, 3)),
      module: modRow ? md.str(g(T.ModuleRef, modRow, 0)) : null, name: md.str(g(T.ImplMap, ir, 2)), flags: g(T.ImplMap, ir, 0) });
  }
  out.entryToken = (clr.ep >>> 0).toString(16).padStart(8, '0');
  if (!(clr.flags & 0x10) && (clr.ep >>> 24) === 6) {
    const r = clr.ep & 0xFFFFFF;
    if (r >= 1 && r <= md.rows[T.MethodDef]) out.entryPoint = md.methodName(clr.ep);
  }
  out.attributes = [];
  for (let r = 1; r <= md.rows[T.CustomAttribute]; r++) {
    const ca = md.customAttribute(r);
    out.attributes.push({ parent: (ca.parent >>> 0).toString(16).padStart(8, '0'), type: ca.type, args: ca.args });
  }
  out.userStrings = md.userStrings().map(e => ({ o: e.offset, s: e.value }));
  const il = md.scanIL({});
  out.il = [];
  for (let r = 1; r <= md.rows[T.MethodDef]; r++) {
    if (!g(T.MethodDef, r, 0)) continue;
    const calls = Array.from(il.calls.subarray(il.callAt[r], il.callAt[r + 1])).map(t => t.toString(16).padStart(8, '0'));
    const strings = Array.from(il.strings.subarray(il.strAt[r], il.strAt[r + 1]));
    out.il.push({ m: r, calls, strings });
  }
  out.ilBad = il.bad;
  // Resources.
  out.resources = [];
  out.dotResources = [];
  const resOff = clr.resRva ? rvaToOffset(clr.resRva) : -1;
  for (let r = 1; r <= md.rows[T.ManifestResource]; r++) {
    const name = md.str(g(T.ManifestResource, r, 2));
    const e = { name, offset: g(T.ManifestResource, r, 0), flags: g(T.ManifestResource, r, 1) };
    const impl = g(T.ManifestResource, r, 3);
    if (!impl && resOff >= 0) {
      const at = resOff + e.offset;
      if (at + 4 <= b.length) {
        const len = (b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24)) >>> 0;
        e.size = len;
        const data = b.subarray(at + 4, at + 4 + len);
        e.sha256 = crypto.createHash('sha256').update(data).digest('hex');
        if (DR && len >= 4 && DR.isResources(data)) {
          const rr = DR.readResources(data);
          if (rr) out.dotResources.push({ resource: name, entries: rr.entries.map(x => ({ name: x.name, type: x.type, value: x.value === undefined ? undefined : x.value, len: x.len })) });
        }
      }
    } else if (impl) e.impl = (impl >>> 24) === 0x26 ? 'AssemblyFile' : (impl >>> 24) === 0x23 ? 'AssemblyReference' : 'ExportedType';
    out.resources.push(e);
  }
  return out;
}


module.exports = { dump, peInfo };
