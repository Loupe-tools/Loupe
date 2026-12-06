'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-contents-carried.test.js — an archive a program carries (its
// resource, its overlay, an installer's payload) is rated by what its files
// do, not by their names: src/exe-contents.js marks each member `carried`,
// the contents scan passes that on as `file._loupeCarried`, the dispatch
// factory hands it to the renderer as `_carried`, and the archive
// renderers leave out the rules on member names. A file handed to Loupe
// never has it. And a cabinet member in a form the CAB reader does not
// unpack is "not analysed (unsupported)", not a failure.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'vendor/pako.min.js', 'src/constants.js', 'src/archive-budget.js', 'src/workspace.js', 'src/app/app-core.js',
  'src/inner-files.js', 'src/verdict.js', 'src/app/app-inner-scan.js', 'src/archive-analysis.js',
  'src/renderers/cab-renderer.js', 'src/renderer-dispatch-factory.js',
], {
  shims: { MsgRenderer: class {}, MsiRenderer: class {}, DocBinaryRenderer: class {}, PptBinaryRenderer: class {}, XlsxRenderer: class {}, PptxRenderer: class {},
    OdtRenderer: class {}, OdpRenderer: class {}, EvtxRenderer: class {}, SqliteRenderer: class {}, LnkRenderer: class {}, IsoRenderer: class {},
    DmgRenderer: class {}, PkgRenderer: class {}, OneNoteRenderer: class {}, EmlRenderer: class {}, ZipRenderer: class {}, RarRenderer: class {},
    SevenZRenderer: class {}, MsixRenderer: class {}, BrowserExtRenderer: class {}, NpmRenderer: class {}, RtfRenderer: class {}, HtaRenderer: class {},
    UrlShortcutRenderer: class {}, IcsRenderer: class {}, ScfRenderer: class {}, LibraryMsRenderer: class {}, MofRenderer: class {}, XsltRenderer: class {},
    RegRenderer: class {}, InfSctRenderer: class {}, IqySlkRenderer: class {}, WsfRenderer: class {}, ClickOnceRenderer: class {}, PlistRenderer: class {},
    OsascriptRenderer: class {}, PgpRenderer: class {}, X509Renderer: class {}, ImageRenderer: class {}, A3xRenderer: class {} },
  expose: ['App', 'InnerScan', 'InnerFiles', 'ArchiveAnalysis', 'CabRenderer', 'RendererDispatchFactory'],
});
const { App, InnerScan, InnerFiles, ArchiveAnalysis, CabRenderer, RendererDispatchFactory } = ctx;
ctx.document = { getElementById: () => null };
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);

// A cabinet of `files` ({ name, data }) in one folder: `blocks` are the
// folder's CFDATA payloads as written (stored when `type` is 0).
function cab(files, blocks, type) {
  const names = files.map(f => Buffer.concat([Buffer.from(f.name, 'latin1'), Buffer.from([0])]));
  const hdr = 36, folder = 8;
  const fileTab = files.reduce((n, f, i) => n + 16 + names[i].length, 0);
  const coffFiles = hdr + folder;
  const dataAt = coffFiles + fileTab;
  const data = Buffer.concat(blocks.map(b => { const h = Buffer.alloc(8); h.writeUInt16LE(b.data.length, 4); h.writeUInt16LE(b.out, 6); return Buffer.concat([h, b.data]); }));
  const out = Buffer.alloc(dataAt + data.length);
  out.write('MSCF', 0, 'latin1');
  out.writeUInt32LE(out.length, 8);
  out.writeUInt32LE(coffFiles, 16);
  out[24] = 3; out[25] = 1;
  out.writeUInt16LE(1, 26);
  out.writeUInt16LE(files.length, 28);
  out.writeUInt32LE(dataAt, 36);
  out.writeUInt16LE(blocks.length, 40);
  out.writeUInt16LE(type, 42);
  let p = coffFiles, u = 0;
  files.forEach((f, i) => {
    out.writeUInt32LE(f.data.length, p);
    out.writeUInt32LE(u, p + 4);
    names[i].copy(out, p + 16);
    p += 16 + names[i].length;
    u += f.data.length;
  });
  data.copy(out, dataAt);
  return out;
}
const SETUP = { name: 'setup.exe', data: Buffer.concat([Buffer.from('MZ'), Buffer.alloc(200, 0x41)]) };

test('the rules on member names are left out for an archive a program carries', () => {
  const files = [{ path: 'a.exe' }, { path: 'invoice.pdf.exe' }, { path: 'x.zip' }, { path: 'y.lnk' }, { path: 'z.hta' }, { path: '../../escape.txt' }];
  const all = ArchiveAnalysis.buildCommonWarnings(files, { kind: 'archive' }).map(w => w.msg).join('\n');
  assert.match(all, /executable\/script file/);
  assert.match(all, /Double-extension/);
  const carried = ArchiveAnalysis.buildCommonWarnings(files, { kind: 'archive', carried: true }).map(w => w.msg).join('\n');
  assert.doesNotMatch(carried, /executable|Double-extension|Nested|shortcut|HTA/);
  // What extraction would do is not a name: still said.
  assert.match(carried, /Zip Slip/);
});

test('a cabinet: rated high for its executables when handed over, not when a program carries it', async () => {
  const b = cab([SETUP], [{ data: SETUP.data, out: SETUP.data.length }], 0);
  const plain = await new CabRenderer().analyzeForSecurity(ab(b), 'x.cab');
  assert.equal(plain.risk, 'high');
  const r = new CabRenderer();
  r._carried = true;
  const carried = await r.analyzeForSecurity(ab(b), 'x.cab');
  assert.equal(carried.risk, 'low');
  assert.ok(!carried.externalRefs.some(x => x.severity === 'high'), 'no row rates it by the names');
  assert.equal(carried._innerFiles.length, 1);
});

test('the dispatch factory hands `_carried` only from the file object a container built', async () => {
  const seen = [];
  class Fake { analyzeForSecurity() { seen.push(this._carried); return { risk: 'low' }; } render() { return null; } }
  const run = RendererDispatchFactory._makeHandler({ Class: Fake, awaitAnalyze: true });
  const host = { _headless: true, currentResult: {}, _wireInnerFileListener() {} };
  await run.call(host, { name: 'a.zip', _loupeCarried: true }, new ArrayBuffer(4));
  await run.call(host, { name: 'a.zip' }, new ArrayBuffer(4));
  await run.call(host, { name: 'a.zip', _loupeCarried: 'true' }, new ArrayBuffer(4));
  assert.deepEqual(seen, [true, false, false]);
});

// An App whose analysis of a member records the file it was given.
function app(onFile) {
  const a = Object.create(App.prototype);
  a._loadToken = 0;
  a._reportNonFatal = () => {};
  a._innerReport = async () => null;
  a._innerAnalyze = async (scan, file) => {
    onFile(file);
    return { findings: { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} }, format: 'x', dispatchId: 'x' };
  };
  return a;
}
const scanOf = () => ({ findings: { inner: InnerScan.state(1) }, stopped: false, t0: Date.now(), chain: [] });

test('the contents scan passes `carried` on to the file it analyses, and nothing else does', async () => {
  const files = [];
  const a = app((f) => files.push(f));
  const data = new Uint8Array([1, 2, 3, 4]);
  const e1 = InnerFiles.entry('[overlay]', 4, () => data);
  e1.carried = true;
  await a._innerScanOne(scanOf(), e1, 1, []);
  await a._innerScanOne(scanOf(), InnerFiles.entry('member.zip', 4, () => data), 1, []);
  const e3 = InnerFiles.entry('x', 4, () => data);
  e3.carried = 'yes';
  await a._innerScanOne(scanOf(), e3, 1, []);
  assert.deepEqual(files.map(f => f._loupeCarried === true), [true, false, false]);
});

test('MSZIP blocks that refer back into the block before: not analysed (unsupported), not "analysis failed"', async () => {
  // Two 32 KiB blocks; the second compressed against the first.
  const one = Buffer.alloc(32768);
  for (let i = 0; i < one.length; i++) one[i] = (i * 7) & 0xFF;
  const two = Buffer.from(one);
  const d1 = Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(one)]);
  const d2 = Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(two, { dictionary: one })]);
  const b = cab([{ name: 'a.bin', data: Buffer.concat([one, two]) }], [{ data: d1, out: 32768 }, { data: d2, out: 32768 }], 1);
  const f = await new CabRenderer().analyzeForSecurity(ab(b), 'x.cab');
  assert.equal(f._innerFiles.length, 1);
  let err = null;
  try { f._innerFiles[0].read(); } catch (e) { err = e; }
  assert.ok(err, 'the member does not come out');
  assert.equal(err.innerWhy, 'unsupported');
  // The scan's row says so.
  const a = app(() => {});
  const item = await a._innerScanOne(scanOf(), f._innerFiles[0], 1, []);
  assert.equal(item.status, 'skipped');
  assert.equal(item.why, 'unsupported');
  // A block that is damaged is still a failure, not "unsupported".
  const bad = cab([{ name: 'a.bin', data: one }], [{ data: Buffer.concat([Buffer.from('CK'), Buffer.from([0xFF, 0xFF, 0xFF, 0xFF])]), out: 32768 }], 1);
  const g = await new CabRenderer().analyzeForSecurity(ab(bad), 'x.cab');
  const it2 = await a._innerScanOne(scanOf(), g._innerFiles[0], 1, []);
  assert.equal(it2.why, 'error');
});
