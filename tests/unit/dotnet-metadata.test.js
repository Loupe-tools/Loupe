'use strict';
// ════════════════════════════════════════════════════════════════════════════
// dotnet-metadata.test.js — the .NET metadata reader and what is built on it
// (src/renderers/dotnet-metadata.js, dotnet-resources.js, dotnet-assembly.js).
//
// The reader's facts for the example assemblies equal what
// System.Reflection.Metadata reads (tests/fixtures/dotnet-reference.json,
// written by the reference reader tests/README.md describes); the analysis
// says what the examples are, do and carry; hostile metadata (row counts
// that lie, heaps out of range, nested-class cycles, a missing root, cut or
// flipped bytes) is read as far as it goes, says what it could not read and
// never throws or runs away.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');
const { dump, peInfo } = require('../helpers/dotnet-dump.js');
const B = require('../helpers/dotnet-builder.js');

const REPO = path.resolve(__dirname, '..', '..');
const ctx = loadModules([
  'src/constants.js',
  'src/binary-overlay.js',
  'src/inner-files.js',
  'vendor/pako.min.js',
  'src/decompressor.js',
  'src/renderers/dotnet-metadata.js',
  'src/renderers/dotnet-resources.js',
  'src/renderers/dotnet-assembly.js',
], { expose: ['DotnetMetadata', 'DotnetResources', 'DotnetAssembly', 'InnerFiles', 'PARSER_LIMITS', 'pako'] });
const { DotnetMetadata, DotnetResources, DotnetAssembly } = ctx;

const FIX = ['examples/pe/dotnet-loader.exe', 'examples/pe/dotnet-runner.exe', 'examples/pe/dotnet-lure.exe'];
const read = (rel) => new Uint8Array(fs.readFileSync(path.join(REPO, rel)));
const REF = JSON.parse(fs.readFileSync(path.join(REPO, 'tests', 'fixtures', 'dotnet-reference.json'), 'utf8'));

function clrOf(b) {
  const info = peInfo(b);
  const c = info.clr;
  return { info, clr: { cb: 72, metadataRva: c.mdRva, metadataSize: c.mdSize, flags: c.flags, hasNativeEntryPoint: !!(c.flags & 0x10),
    entryPointToken: c.ep, resourcesRva: c.resRva, resourcesSize: c.resSize } };
}
function analyse(b) {
  const { info, clr } = clrOf(b);
  return DotnetAssembly.analyse(b, clr, info.rvaToOffset);
}
const plain = (x) => JSON.parse(JSON.stringify(x === undefined ? null : x));
// Values from the modules' realm compare by value.
const deepEqual = (a, b, m) => assert.deepEqual(plain(a), plain(b), m);

test('the reader reads the examples as System.Reflection.Metadata does', () => {
  for (const rel of FIX) {
    const ref = REF[rel];
    assert.ok(ref, rel + ' has no reference record');
    const mine = dump(read(rel), { DotnetMetadata, DotnetResources });
    deepEqual(mine.rows, ref.rows, rel + ' rows');
    deepEqual(plain(mine.module), ref.module, rel + ' module');
    const { token, ...asm } = mine.assembly;
    void token;
    deepEqual(plain(asm), ref.assembly, rel + ' assembly');
    for (const k of ['assemblyRefs', 'typeDefs', 'methods', 'fields', 'typeRefs', 'memberRefs', 'moduleRefs', 'pinvoke', 'resources']) {
      deepEqual(plain(mine[k]), ref[k], rel + ' ' + k);
    }
    assert.equal(mine.entryPoint, ref.entryPoint, rel + ' entry point');
    deepEqual(plain(mine.userStrings), ref.userStrings, rel + ' #US');
    deepEqual(plain(mine.attributes), ref.attributes.map(a => ({ parent: a.parent, type: a.type, args: a.args === undefined ? null : a.args })), rel + ' attributes');
    deepEqual(plain(mine.il), ref.il.map(x => ({ m: x.m, calls: x.calls, strings: x.strings })), rel + ' IL edges');
    const byName = (a, b2) => (a.name < b2.name ? -1 : 1);
    deepEqual(plain(mine.dotResources).map(d => ({ resource: d.resource, entries: d.entries.sort(byName) })),
      ref.dotResources.map(d => ({ resource: d.resource, entries: d.entries.sort(byName) })), rel + ' .resources');
  }
});

test('the loader: identity, what it calls and from where, its literals and the resource it loads', () => {
  const dn = analyse(read(FIX[0]));
  assert.equal(dn.ok, true);
  deepEqual(dn.problems, []);
  assert.equal(dn.identity.name, 'dotnet-loader');
  assert.equal(dn.identity.version, '1.2.0.0');
  assert.equal(dn.identity.targetFramework, '.NETFramework,Version=v4.8 (.NET Framework 4.8)');
  deepEqual(dn.identity.attributes.find(a => a[0] === 'Company'), ['Company', 'Contoso Billing Ltd']);
  assert.equal(dn.entryPoint.name, 'InvoiceViewer.Program::Main');
  const notable = new Map(dn.notable.map(n => [n.api, n.callers]));
  deepEqual(notable.get('System.Net.WebClient::DownloadData'), ['InvoiceViewer.Program::Fetch']);
  deepEqual(notable.get('System.Reflection.Assembly::Load'), ['InvoiceViewer.Program::Stage2']);
  deepEqual(notable.get('System.Diagnostics.Process::Start'), ['InvoiceViewer.Program::Run', 'InvoiceViewer.Program::Report']);
  const url = dn.strings.find(s => s.value === 'http://update.billing.example.invalid/stage/payload.bin');
  deepEqual(url.users, ['InvoiceViewer.Program::Fetch']);
  assert.ok(dn.reach.apis.includes('System.Reflection.Assembly::Load'), 'the entry point reaches Assembly.Load');
  // The text the analysers read is the literals.
  const text = DotnetAssembly.text(dn);
  assert.match(text, /^Global\\inv-7f3a9c21\n/);
  assert.match(text, /-EncodedCommand SQBFAFgA/);
  // Its resource is a file it carries: the Base64 text of the second stage.
  const members = DotnetAssembly.innerFiles(dn, read(FIX[0]));
  deepEqual(members.map(m => [m.path, m.size]), [['resources/InvoiceViewer.data.bin', 5464]]);
  const data = Buffer.from(members[0].read()).toString('latin1');
  assert.ok(Buffer.from(data, 'base64').subarray(0, 2).toString('latin1') === 'MZ');
});

test('the runner: P/Invoke with callers, the array initialiser, the protector named with evidence', () => {
  const b = read(FIX[1]);
  const dn = analyse(b);
  const pinv = new Map(dn.pinvoke.map(p => [p.dll + '!' + p.name, p]));
  deepEqual(pinv.get('kernel32.dll!VirtualAlloc').callers, ['Runner.Program::Main']);
  assert.equal(pinv.get('kernel32.dll!CreateRemoteThread').callers.length, 1);
  deepEqual(pinv.get('ntdll.dll!NtUnmapViewOfSection').callers, []);
  deepEqual(dn.reach.pinvoke, ['kernel32.dll!CreateThread', 'kernel32.dll!VirtualAlloc', 'kernel32.dll!WaitForSingleObject']);
  assert.equal(dn.arrays.length, 1);
  assert.equal(dn.arrays[0].size, 600);
  assert.equal(dn.arrays[0].head, 'cc'.repeat(16));
  assert.equal(dn.arrays[0].member, false, '600 bytes is listed, not carried as a file');
  const obf = new Map(dn.obfuscation.map(o => [o.name, o.evidence]));
  assert.match(obf.get('ConfuserEx'), /ConfusedByAttribute\("ConfuserEx v1\.0\.0"\)/);
  assert.ok(obf.has('SuppressIldasm'));
  assert.match(obf.get('Unreadable names'), /^2 type, method or field names/);
});

test('the lure: WinForms, .resources entries, a Costura assembly inflated, a byte array carved from a serialized Bitmap', async () => {
  const b = read(FIX[2]);
  const dn = analyse(b);
  deepEqual(dn.shape, ['WinForms (a type extends System.Windows.Forms.Form)']);
  assert.ok(dn.obfuscation.some(o => /^Costura\.Fody/.test(o.name)));
  const res = dn.resources.find(r => r.name === 'PdfReader.MainForm.resources');
  const kinds = new Map(res.entries.map(e => [e.name, e]));
  assert.equal(kinds.get('view.Url').value, 'https://docs-secure.example.invalid/view?id=88213');
  assert.equal(kinds.get('helper').magic, 'PE (MZ)');
  assert.equal(kinds.get('banner').carved.size, 74);
  assert.match(DotnetAssembly.text(dn), /\nhttps:\/\/docs-secure\.example\.invalid\/view\?id=88213/);
  const members = DotnetAssembly.innerFiles(dn, b);
  const byPath = new Map(members.map(m => [m.path, m]));
  const helper = byPath.get('resources/PdfReader.MainForm.resources/helper').read();
  const inflated = await byPath.get('resources/costura.helper.dll.compressed/helper.dll').read();
  deepEqual(Buffer.from(inflated), Buffer.from(helper), 'the Costura member is the library the form carries too');
  const png = byPath.get('resources/PdfReader.MainForm.resources/banner').read();
  assert.equal(Buffer.from(png.subarray(1, 4)).toString(), 'PNG');
});

test('hand-made .resources and single-file bundles', () => {
  const r = DotnetResources.readResources(B.resourcesFile([{ name: 'cfg', string: 'http://198.51.100.1/x' }, { name: 'blob', bytes: [0x4D, 0x5A, 1, 2] }]));
  deepEqual(r.problems, []);
  deepEqual(r.entries.map(e => [e.name, e.kind, e.value || e.len]), [['cfg', 'string', 'http://198.51.100.1/x'], ['blob', 'bytes', 4]]);
  const payload = Buffer.from('MZ inert stub');
  const pako = ctx.pako;
  const z = pako.deflateRaw(Buffer.from('second file'));
  const bundle = B.bundle({ files: [{ path: 'App.dll', data: [...payload] }, { path: 'lib/x.dll', data: [...z], size: 11, compressed: true }] });
  const h = DotnetAssembly.host(bundle);
  assert.equal(h.target, 'App.dll');
  deepEqual(h.bundle.files.map(f => [f.path, f.size, f.type]), [['App.dll', payload.length, 'assembly'], ['lib/x.dll', 11, 'assembly']]);
  const members = DotnetAssembly.hostInnerFiles(h, bundle);
  deepEqual(Buffer.from(members[0].read()).toString(), 'MZ inert stub');
  deepEqual(Buffer.from(members[1].read()).toString(), 'second file');
  assert.equal(DotnetResources.costura('costura64.sqlite.interop.dll.compressed').name, 'sqlite.interop.dll');
  assert.equal(DotnetResources.costura('MyApp.costura.txt'), null);
});

// ── Hostile metadata ───────────────────────────────────────────────────────

function patched(rel, fn) {
  const b = read(rel);
  const loc = B.locate(b, peInfo(b));
  fn(b, loc);
  return b;
}
const w32 = (b, o, v) => { b[o] = v & 255; b[o + 1] = (v >>> 8) & 255; b[o + 2] = (v >>> 16) & 255; b[o + 3] = (v >>> 24) & 255; };

test('row counts that lie are cut to what fits, and said', () => {
  // The lure's tables: Module, TypeRef, TypeDef come first; claim 16M TypeRefs.
  const b = patched(FIX[2], (bb, loc) => w32(bb, loc.tables.rowsAt + 4, 0x00FFFFFF));
  const t0 = Date.now();
  const dn = analyse(b);
  assert.ok(Date.now() - t0 < 5000);
  assert.ok(dn.problems.some(p => /^table TypeRef claims 16777215 rows but only \d+ fit/.test(p)), dn.problems.join(' | '));
});

test('heap offsets out of range read as empty names, and are said', () => {
  const b = patched(FIX[0], (bb, loc) => { const s = loc.streams.find(x => x.name === '#Strings'); w32(bb, s.header + 4, 16); });
  const dn = analyse(b);
  assert.equal(dn.ok, true);
  assert.ok(dn.problems.includes('names point past the end of the #Strings heap'), dn.problems.join(' | '));
});

test('a #US heap that claims more than the file holds is read to the end of the metadata', () => {
  const b = patched(FIX[0], (bb, loc) => { const s = loc.streams.find(x => x.name === '#US'); w32(bb, s.header + 4, 100 * 1024 * 1024); });
  const dn = analyse(b);
  assert.ok(dn.problems.includes('stream #US runs past the end of the metadata'), dn.problems.join(' | '));
  assert.ok(dn.strings.some(s => s.value === 'http://update.billing.example.invalid/stage/payload.bin'));
});

test('a huge #US heap stops at the string limits', () => {
  const many = [];
  for (let i = 0; i < 120000; i++) many.push('s' + i);
  const md = DotnetMetadata.read(B.metadataRoot({ userStrings: many }), { offset: 0, size: 1 << 30 });
  const all = md.userStrings(ctx.PARSER_LIMITS.DOTNET_MAX_STRINGS, ctx.PARSER_LIMITS.DOTNET_TEXT_BYTES);
  assert.equal(all.length, ctx.PARSER_LIMITS.DOTNET_MAX_STRINGS);
  assert.equal(all.truncated, true);
});

test('cyclic nested classes and a TypeRef that resolves to itself end', () => {
  const md = DotnetMetadata.read(B.metadataRoot({ typeRows: 2 }), { offset: 0, size: 1 << 20 });
  assert.equal(md.typeName(md.token(2, 2)), '<Module>');
  // The lure has a nested closure class: point its enclosing type at itself.
  const b = patched(FIX[2], () => {});
  const { info, clr } = clrOf(b);
  const m0 = DotnetMetadata.read(b, { offset: info.rvaToOffset(clr.metadataRva), size: clr.metadataSize });
  const T = DotnetMetadata.T;
  assert.ok(m0.rows[T.NestedClass] >= 1);
  const at = m0.tableOffset[T.NestedClass];
  b[at + 2] = b[at]; b[at + 3] = b[at + 1];
  const dn = analyse(b);
  assert.equal(dn.ok, true);
  const m1 = DotnetMetadata.read(b, { offset: info.rvaToOffset(clr.metadataRva), size: clr.metadataSize });
  assert.equal(m1.typeName(m1.token(T.TypeDef, m1.get(T.NestedClass, 1, 0))), null);
});

test('an unoptimised #- table stream is read and named', () => {
  const b = patched(FIX[1], (bb, loc) => { const s = loc.streams.find(x => x.name === '#~'); bb[s.header + 9] = 0x2D; });
  const dn = analyse(b);
  assert.equal(dn.metadata.tablesStream, '#-');
  assert.ok(dn.obfuscation.some(o => o.evidence === 'unoptimised #- table stream'));
  assert.ok(dn.pinvoke.length === 8);
});

test('no metadata root where the CLR header points: the analysis says it could not read it', () => {
  const b = patched(FIX[0], (bb, loc) => { bb[loc.root] = 0; });
  const dn = analyse(b);
  assert.equal(dn.ok, false);
  deepEqual(dn.problems, ['there is no metadata root (BSJB) where the CLR header says the metadata is']);
  deepEqual(DotnetAssembly.innerFiles(dn, b), []);
  assert.equal(DotnetAssembly.text(dn), '');
});

test('cut short anywhere, or with bytes flipped, the analysis returns and lists only what is there', async () => {
  for (const rel of FIX) {
    const full = read(rel);
    const { info, clr } = clrOf(full);
    for (let n = 0; n < full.length; n += 97) {
      const b = full.slice(0, n);
      const dn = DotnetAssembly.analyse(b, clr, (rva) => { const o = info.rvaToOffset(rva); return o >= 0 && o < b.length ? o : -1; });
      for (const m of DotnetAssembly.innerFiles(dn, b)) {
        const data = await m.read();
        assert.ok(data === null || data.length <= m.size || m.size === 0);
      }
      DotnetAssembly.text(dn);
    }
    let seed = 12345;
    const rnd = () => { seed = (seed * 1103515245 + 12345) >>> 0; return seed; };
    for (let i = 0; i < 300; i++) {
      const b = full.slice();
      for (let k = 0; k < 8; k++) b[rnd() % b.length] ^= 1 << (rnd() % 8);
      const dn = DotnetAssembly.analyse(b, clr, info.rvaToOffset);
      DotnetAssembly.innerFiles(dn, b);
      DotnetAssembly.text(dn);
    }
  }
});
