'use strict';
// ════════════════════════════════════════════════════════════════════════════
// nsis-installer.test.js — an NSIS installer read as its stub reads it
// (src/renderers/nsis-installer.js, run by src/exe-contents.js): the files
// its script writes, the uninstaller and the script listing, for installers
// makensis 3.10 built in every layout that changes how they are read
// (tests/fixtures/nsis/, scripts/misc/generate_nsis_vectors.sh: zlib, bzip2,
// LZMA; solid and not; Unicode and ANSI; a 64-bit target; stored), behind a
// program built byte by byte (tests/helpers/pe-builder.js); the plug-in
// calls example (examples/windows-installers/nsis-plugin-calls.exe); and
// what a hostile installer can do to the reader: payloads cut at every
// structure, sizes and counts that lie, strings that refer to themselves,
// opcodes out of range, names that climb out of the install folder, the
// same data named many times, a stream that ends early or goes on, clocks
// and budgets that run out.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { loadModules } = require('../helpers/load-bundle.js');
const P = require('../helpers/pe-builder.js');

const FILES = [
  'src/constants.js', 'src/hashes.js', 'src/mitre.js', 'src/trusted-cas.js', 'src/binary-reader.js',
  'src/renderer-helpers.js', 'src/binary-class.js', 'src/capabilities.js', 'src/binary-overlay.js',
  'src/binary-strings.js', 'src/binary-exports.js', 'src/renderers/x509-renderer.js', 'src/util/bytes.js',
  'src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/file-format.js', 'src/renderer-registry.js',
  'src/renderers/go-binary.js', 'vendor/pako.min.js', 'src/decompressor.js', 'src/util/cipher.js',
  'src/renderers/python-marshal.js', 'src/renderers/python-packed.js', 'src/renderers/autoit-script.js',
  'src/renderers/dotnet-metadata.js', 'src/renderers/dotnet-resources.js', 'src/renderers/dotnet-assembly.js',
  'src/codecs/codec-budget.js', 'src/codecs/lzma.js', 'src/codecs/filters.js', 'src/codecs/xz.js', 'src/codecs/bzip2.js',
  'src/codecs/inflate.js', 'src/codecs/sevenz-folder.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js',
  'src/renderers/sevenz-sfx.js', 'src/renderers/nsis-installer.js', 'src/exe-wrappers.js', 'src/exe-contents.js',
  'src/renderers/pe-renderer.js', 'src/report-facts.js',
];
const ctx = loadModules(FILES, { expose: ['PeRenderer', 'NsisInstaller', 'ReportFacts', 'PARSER_LIMITS', 'ArchiveBudget', 'CodecBudget', 'InnerFiles'] });
const { NsisInstaller, ReportFacts } = ctx;

const ROOT = path.join(__dirname, '..', '..');
const DIR = path.join(ROOT, 'tests', 'fixtures', 'nsis');
const V = JSON.parse(fs.readFileSync(path.join(DIR, 'vectors.json'), 'utf8'));
const NAMES = Object.keys(V.payloads).sort();
const payload = (n) => fs.readFileSync(path.join(DIR, n + '.payload'));
const plain = (x) => JSON.parse(JSON.stringify(x === undefined ? null : x));
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

// The reader's limits, lowered for a test (PARSER_LIMITS is frozen).
async function withLimits(over, fn) {
  const old = NsisInstaller.limits;
  NsisInstaller.limits = () => Object.assign({}, ctx.PARSER_LIMITS, over);
  try { return await fn(); } finally { NsisInstaller.limits = old; }
}

async function analyse(bytes, budgets) {
  ctx.window.app = Object.assign({ _archiveBudget: new ctx.ArchiveBudget(), _decodeBudget: new ctx.CodecBudget() }, budgets || {});
  try { return await new ctx.PeRenderer().analyzeForSecurity(ab(bytes), 'setup.exe'); } finally { delete ctx.window.app; }
}
const prog = (pay, stub) => P.pe(Object.assign({ overlay: Buffer.from(pay) }, stub || {}));
// A stub that says how it was built (its imports: stubSays in the reader):
// Unicode or ANSI (CreateFileW / CreateFileA), NSIS 3 (MoveFileEx
// imported) or NSIS 2 (MoveFileExA looked up by name: the name in its
// bytes, not imported).
const STUB = {
  u3: { imports: { 'KERNEL32.dll': ['CreateFileW', 'MoveFileExW', 'GetModuleHandleA'] } },
  a3: { imports: { 'KERNEL32.dll': ['CreateFileA', 'MoveFileExA'] } },
  a2: { imports: { 'KERNEL32.dll': ['CreateFileA', 'GetProcAddress'] }, text: Buffer.from('KERNEL32\0MoveFileExA\0', 'latin1') },
};
const stubFor = (name) => (/unicode|amd64/.test(name) ? STUB.u3 : STUB.a3);
const wrapper = (f) => ((f.exeInfo && f.exeInfo.wrappers) || []).find(w => w.kind === 'nsis') || null;
const members = (f) => (f._innerFiles || []);
const bySource = (f, s) => members(f).filter(e => e.source === s);
const medium = (f) => (f.incomplete || []).filter(x => x.severity === 'medium');
async function readAll(list) {
  const out = [];
  for (const e of list) {
    if (e.skip) { out.push({ path: e.path, why: e.skip }); continue; }
    try { const b = await e.read(); out.push({ path: e.path, bytes: b ? Buffer.from(b) : null, why: b ? '' : 'null' }); } catch (err) { out.push({ path: e.path, why: err.innerWhy || 'threw: ' + err.message }); }
  }
  return out;
}
const scriptText = (f) => {
  const s = members(f).find(e => e.nsisScript);
  return s ? s.text() : '';
};

// ── The stored installer's header, edited in place ────────────────────────
// stored-ansi: the header block is stored as it is, so its tables can be
// bent byte by byte: [firstheader 28][length 4][header][data block].
const HDR = 32;
const u32 = (b, p) => b.readUInt32LE(p);
function tables(b) {
  const blk = (i) => ({ off: HDR + u32(b, HDR + 4 + 8 * i), num: b.readInt32LE(HDR + 8 + 8 * i) });
  return { pages: blk(0), sections: blk(1), entries: blk(2), strings: blk(3), langs: blk(4), colors: blk(5), hlen: u32(b, 20) };
}
// The entries as [which, p0..p5], and a setter.
const entry = (b, t, i) => [0, 1, 2, 3, 4, 5, 6].map(k => b.readInt32LE(t.entries.off + 28 * i + 4 * k));
const setEntry = (b, t, i, e) => e.forEach((v, k) => b.writeInt32LE(v, t.entries.off + 28 * i + 4 * k));
// The offset (in characters) of an ANSI string in the table.
function strAt(b, t, text) {
  const s = b.subarray(t.strings.off, t.langs.off);
  const i = s.indexOf(Buffer.from(text + '\0', 'latin1'));
  assert.ok(i >= 0, 'no string ' + text);
  return i;
}

// ── What it gives ─────────────────────────────────────────────────────────

for (const name of NAMES) {
  test('NSIS ' + name + ': the files its script writes, the uninstaller and the binary registry value are files inside it, byte for byte; the script is a listing', async () => {
    const p = prog(payload(name), stubFor(name));
    const f = await analyse(p.bytes);
    const w = wrapper(f);
    assert.equal(w.unpacked, 'yes', w.why);
    assert.equal(w.factsTitle, 'NSIS installer');
    const n = f.exeInfo.nsis;
    assert.equal(n.version, 'NSIS 3');
    // The stub says how its strings are read.
    assert.equal(n.guess, null);
    assert.equal(n.unicode, /unicode|amd64/.test(name));
    assert.equal(n.target64, /amd64/.test(name));
    assert.equal(n.solid, /solid/.test(name));
    assert.equal(n.method, /^lzma/.test(name) ? 'LZMA' : /^bzip2/.test(name) ? 'bzip2' : /^zlib/.test(name) ? 'zlib (deflate)' : 'stored');
    // The script first, then the payload's files in the order their data
    // lies; nothing past the image is listed besides (the reader read it).
    const list = bySource(f, 'nsis');
    assert.equal(list[0].path, '[NSIS script].nsi');
    assert.equal(members(f)[0], list[0]);
    assert.deepEqual(plain(bySource(f, 'overlay')), []);
    const got = await readAll(list);
    const byPath = new Map(got.map(g => [g.path, g]));
    for (const x of V.files) {
      const g = byPath.get(x.path);
      assert.ok(g, x.path + ' in ' + got.map(y => y.path).join(', '));
      assert.equal(g.why, '', x.path);
      assert.equal(g.bytes.length, x.size, x.path);
      assert.equal(sha(g.bytes), x.sha256, x.path);
    }
    assert.equal(byPath.get(V.registry.path).bytes.toString('hex'), V.registry.hex);
    // The uninstaller: the program up to the firstheader, then its own
    // installer data — an NSIS uninstaller Loupe reads in turn.
    const u = byPath.get('$INSTDIR/uninst.exe');
    assert.ok(u && u.bytes, 'uninstaller');
    assert.equal(list.find(e => e.path === '$INSTDIR/uninst.exe').kind, 'pe');
    assert.deepEqual(plain(u.bytes.subarray(0, 64)), plain(p.bytes.subarray(0, 64)));
    // The stub's headers as they are, up to its firstheader (the stub
    // copies itself), and the uninstaller's own data after them.
    assert.equal(sha(u.bytes.subarray(0, p.overlayAt)), sha(p.bytes.subarray(0, p.overlayAt)));
    const uf = await analyse(u.bytes);
    assert.equal(uf.exeInfo.nsis.uninstaller, true);
    assert.match(scriptText(uf), /NSIS 3 uninstaller script[\s\S]*Delete "\$INSTDIR\\example\.manifest"[\s\S]*RMDir \/r "\$INSTDIR"/);
    // The listing, and the calls in the facts.
    const text = scriptText(f);
    assert.match(text, /SetOutPath "\$INSTDIR"\n\s+\d+: File "example\.manifest"/);
    assert.match(text, /SetOutPath "\$_OUTDIR\\docs\\more"/);
    assert.match(text, /ExecWait "\$\\"\$INSTDIR\\example\.manifest\$\\" \/quiet" \$0/);
    assert.match(text, /WriteRegStr HKCU "Software\\Loupe vector" "Path" "\$INSTDIR"/);
    assert.match(text, /WriteRegBin HKCU "Software\\Loupe vector" "Bytes"/);
    assert.match(text, /WriteUninstaller "\$INSTDIR\\uninst\.exe"/);
    assert.deepEqual(plain(n.calls.exec.rows[0]), ['ExecWait', '"$INSTDIR\\example.manifest" /quiet', '', '']);
    const r = ReportFacts.collect(f, { format: 'pe' });
    const g = r.groups.find(x => x.key === 'nsis');
    assert.ok(g && g.keys === 'loupe');
    assert.equal(Object.fromEntries(g.pairs)['Files inside'], list.length - 1);
    assert.ok(r.groups.find(x => x.key === 'nsis.registry' && x.keys === 'file'));
    assert.deepEqual(plain(medium(f)), []);
    // Where its compressed data ends was read (before the first file was
    // handed out): nothing said on a sound installer.
    assert.deepEqual(plain((f.incomplete || []).filter(x => /NSIS/.test(x.what))), []);
  });
}

test('NSIS: the plug-in calls example shows its System::Call strings and the data file it reads; the uninstaller it writes passes its own CRC check', async () => {
  const b = fs.readFileSync(path.join(ROOT, 'examples', 'windows-installers', 'nsis-plugin-calls.exe'));
  const f = await analyse(b);
  const n = f.exeInfo.nsis;
  assert.deepEqual(plain(n.calls.system.rows.map(r => r[0])), [
    'kernel32::VirtualAlloc(p 0, i 0, i 0x3000, i 0x40) p .r2', 'user32::CallWindowProcW(p r2, p 0, i 0, i 0, i 0)']);
  assert.deepEqual(plain(n.calls.fileopen.rows), [['$TEMP\\loupe-fixture\\data.bin']]);
  const got = await readAll(bySource(f, 'nsis'));
  const data = got.find(g => g.path === '$TEMP/loupe-fixture/data.bin');
  // The data file: 4 KiB of a SHA-256 chain, as the generator writes it.
  let h = Buffer.from('loupe nsis fixture'), want = Buffer.alloc(0);
  while (want.length < 4096) { h = crypto.createHash('sha256').update(h).digest(); want = Buffer.concat([want, h]); }
  assert.equal(sha(data.bytes), sha(want.subarray(0, 4096)));
  assert.ok(got.some(g => g.path === '$PLUGINSDIR/System.dll' && g.bytes && g.bytes[0] === 0x4D));
  assert.match(scriptText(f), /CallPlugin "\$PLUGINSDIR\\System\.dll" "Call" ; System::Call "kernel32::VirtualAlloc\(p 0, i 0, i 0x3000, i 0x40\) p \.r2"/);
  const t = ReportFacts.collect(f, { format: 'pe' }).groups.find(x => x.key === 'nsis.system');
  assert.equal(t.rows.length, 2);
  // The uninstaller is what the stub writes: its own CRC (from byte 512
  // to the end of its data) holds.
  const u = got.find(g => /uninst\.exe$/.test(g.path)).bytes;
  let fh = 0;
  while (!(u.readUInt32LE(fh + 4) === 0xDEADBEEF && u.toString('latin1', fh + 8, fh + 20) === 'NullsoftInst')) fh += 512;
  const total = u.readUInt32LE(fh + 24);
  assert.equal(u.readUInt32LE(fh) & 1, 1);
  assert.equal(zlib.crc32(u.subarray(512, fh + total - 4)) >>> 0, u.readUInt32LE(fh + total - 4));
  assert.equal(f.risk === 'low' || f.risk === 'medium', true);
});

test('NSIS 2: an ANSI header written with NSIS 2\'s string codes (252..255) is read as NSIS 2', async () => {
  const b = Buffer.from(payload('stored-ansi'));
  const t = tables(b);
  // NSIS 3's codes (1..4) to NSIS 2's (255, 254, 253, 252), the bytes that
  // follow a code kept.
  const s = b.subarray(t.strings.off, t.langs.off);
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c >= 1 && c <= 3) { s[i] = 256 - c; i += 2; } else if (c === 4) { s[i] = 252; i += 1; }
  }
  const f = await analyse(prog(b, STUB.a2).bytes);
  assert.equal(f.exeInfo.nsis.version, 'NSIS 2');
  assert.equal(f.exeInfo.nsis.guess, null);
  assert.deepEqual(plain(bySource(f, 'nsis').map(e => e.path).filter(x => x.startsWith('$INSTDIR/docs'))), ['$INSTDIR/docs/example.appinstaller', '$INSTDIR/docs/more/license-head.txt']);
  assert.match(scriptText(f), /ExecWait "\$\\"\$INSTDIR\\example\.manifest\$\\" \/quiet" \$0/);
});

test('NSIS: the wrapper card and the facts say what was unpacked; the listing is read by the contents scan as text', async () => {
  const f = await analyse(prog(payload('lzma-solid-unicode'), STUB.u3).bytes);
  const w = wrapper(f);
  assert.match(w.why, /^read by the NSIS installer reader \(NSIS 3, Unicode, LZMA, solid\): the \d+ files its script names are files inside it; each file is listed under the folder its script sets before it, in the script's order; where the script jumps, a file can be written to another folder; its script is a file inside it and its facts; data in its solid stream that no instruction reads, or a stream that does not end where the firstheader says, is said when the contents scan reads it to its end$/);
  const z = wrapper(await analyse(prog(payload('zlib-ansi'), STUB.a3).bytes));
  assert.match(z.why, /; a data block that holds bytes after the end of its compressed stream is said when the contents scan reads the file in it$/);
  assert.equal(w.info[0][0], 'Runs');
  assert.match(w.info[0][1], /^ExecWait "\$INSTDIR\\example\.manifest" \/quiet/);
  const s = members(f).find(e => e.nsisScript);
  assert.equal(s.kind, 'text');
  assert.equal(s.carried, undefined);
});

// ── Hostile ───────────────────────────────────────────────────────────────

test('NSIS hostile: a payload cut at every structure boundary (and every 97 bytes) is read as far as it goes, never throws, and says what was not read', async () => {
  for (const name of ['lzma-solid-unicode', 'zlib-ansi', 'bzip2-solid-ansi', 'stored-ansi']) {
    const full = payload(name);
    const cuts = new Set([28, 29, 31, 32, 33, 40, 100, 300, full.length - 4, full.length - 1]);
    for (let k = 0; k < full.length; k += 97) cuts.add(k);
    for (const n of cuts) {
      const b = Buffer.from(full.subarray(0, n));
      // The firstheader's length kept: a payload that ends inside the file
      // is cut, one that does not is not named.
      const f = await analyse(prog(b).bytes);
      const got = await readAll(members(f));
      const w = wrapper(f);
      if (!w) continue;
      assert.ok(['yes', 'partly', 'no'].includes(w.unpacked), name + ' cut at ' + n);
      for (const g of got) assert.ok(g.bytes || g.why, name + ' cut at ' + n + ': ' + g.path);
    }
  }
});

test('NSIS hostile: a firstheader whose header length lies (too large, too small, 2 GiB) names a header that does not read: said, the payload listed as it is', async () => {
  for (const hlen of [0x7FFFFFFF, 64, 1, 0]) {
    const b = Buffer.from(payload('lzma-solid-ansi'));
    b.writeUInt32LE(hlen, 20);
    const f = await analyse(prog(b).bytes);
    const w = wrapper(f);
    // No header at all: no installer is named (src/exe-wrappers.js).
    if (hlen === 0) { assert.equal(w, null); continue; }
    assert.equal(w.unpacked, 'no', 'hlen ' + hlen);
    assert.match(w.why, /the NSIS installer reader did not read its payload/);
    assert.equal(bySource(f, 'nsis').length, 0);
    assert.equal(bySource(f, 'overlay').length, 1, 'hlen ' + hlen);
  }
});

test('NSIS hostile: a total that ends the solid stream early stops the files past it (said); a stream that goes on past the last file is said', async () => {
  // Shorter: the stream is cut inside its data.
  const b = Buffer.from(payload('lzma-solid-unicode'));
  const total = u32(b, 24);
  b.writeUInt32LE(total - 1200, 24);
  let f = await analyse(prog(b.subarray(0, total - 1200)).bytes);
  let got = await readAll(bySource(f, 'nsis'));
  assert.ok(got.some(g => g.why === 'unreadable'), JSON.stringify(got.map(g => [g.path, g.why])));
  assert.ok(medium(f).some(x => /did not unpack|cut short/.test(x.what)), JSON.stringify(plain(f.incomplete)));
  // Longer: bytes put between the stream and its CRC are decoded past
  // the last file, or left before the stream's end: said either way.
  for (const name of ['lzma-solid-unicode', 'zlib-solid-ansi', 'bzip2-solid-unicode']) {
    const p0 = payload(name);
    const t = u32(p0, 24);
    const extra = crypto.randomBytes(3000);
    const c = Buffer.concat([p0.subarray(0, t - 4), extra, p0.subarray(t - 4)]);
    c.writeUInt32LE(t + extra.length, 24);
    f = await analyse(prog(c).bytes);
    got = await readAll(bySource(f, 'nsis'));
    assert.ok(medium(f).some(x => /bytes no file it names is read from/.test(x.what)), name + ' ' + JSON.stringify(plain(f.incomplete)));
  }
});

test('NSIS hostile: counts of entries, sections, pages and languages in the millions do not fit the header: not read, said', async () => {
  for (const blk of [0, 1, 2, 4]) {
    const b = Buffer.from(payload('stored-ansi'));
    b.writeInt32LE(0x3FFFFFFF, HDR + 8 + 8 * blk);
    const f = await analyse(prog(b).bytes);
    assert.equal(wrapper(f).unpacked, 'no', 'block ' + blk);
    assert.ok(medium(f).some(x => /header block was not read/.test(x.what)));
  }
});

test('NSIS hostile: a language string that refers to itself, opcodes and arguments out of range, and jumps anywhere are listed, bounded', async () => {
  const b = Buffer.from(payload('stored-ansi'));
  const t = tables(b);
  // Language string 0 (the branding text) points at a string that is that
  // language string again, 3 levels deep each time.
  const at = strAt(b, t, 'example.manifest');
  b[t.strings.off + at] = 1; b[t.strings.off + at + 1] = 0x80; b[t.strings.off + at + 2] = 0x80; b[t.strings.off + at + 3] = 0;
  b.writeInt32LE(at, t.langs.off + 10);
  // Every entry out of range in turn: opcodes, string pointers, jumps.
  for (let i = 0; i < Math.min(t.entries.num, 12); i++) {
    setEntry(b, t, i, [[9999, -1, 0x7FFFFFFF, -0x7FFFFFFF, 5, 0, 0], [5, -5, 0, 0, 0, 0, 0], [26, 0x7FFFFFFF, -2000000, 0x7FFFFFFF, -3, 0, 0],
      [20, 0, -1, 0x7FFFFFF0, 0, 0, 0], [62, -9, 0x7FFFFFF0, 0x7FFFFFFF, -1, 0, 0]][i % 5]);
  }
  const t0 = Date.now();
  const f = await analyse(prog(b).bytes);
  assert.ok(Date.now() - t0 < 10000);
  const text = scriptText(f);
  assert.match(text, /Invalid opcode 9999/);
  assert.match(text, /Call \$4/);
  assert.match(text, /File "\$\(LSTR_0\)"/);
  const got = await readAll(bySource(f, 'nsis'));
  for (const g of got) assert.ok(g.bytes || g.why);
  assert.ok(text.length < 200000);
});

test('NSIS hostile: names that climb out of the install folder keep their ".." where the script writes them', async () => {
  const b = Buffer.from(payload('stored-ansi'));
  const t = tables(b);
  const at = strAt(b, t, 'example.manifest');
  Buffer.from('..\\..\\evil.mani\0', 'latin1').copy(b, t.strings.off + at);
  const f = await analyse(prog(b).bytes);
  const paths = bySource(f, 'nsis').map(e => e.path);
  assert.ok(paths.includes('$INSTDIR/../../evil.mani'), paths.join(', '));
});

test('NSIS hostile: thousands of files named from the same data are each listed once per path (cached between reads), within the archive\'s cap; past the cap the payload stays listed as it is', async () => {
  const b = Buffer.from(payload('stored-ansi'));
  const t = tables(b);
  const files = [];
  for (let i = 0; i < t.entries.num; i++) { const e = entry(b, t, i); if (e[0] === 20) files.push(i); }
  // Every File names the first file's data.
  const d0 = entry(b, t, files[0])[3];
  for (const i of files) { const e = entry(b, t, i); e[3] = d0; setEntry(b, t, i, e); }
  let f = await analyse(prog(b).bytes);
  const list = bySource(f, 'nsis').filter(e => e.nsis === 'file');
  const got = await readAll(list);
  assert.ok(got.every(g => g.bytes && sha(g.bytes) === sha(got[0].bytes)));
  // A cap of 2: the files past it are counted; nothing is taken out of the
  // listing, so the payload is a file inside it as it is.
  f = await withLimits({ MAX_ENTRIES: 2 }, () => analyse(prog(payload('lzma-solid-ansi')).bytes));
  assert.equal(wrapper(f).unpacked, 'partly');
  assert.match(wrapper(f).why, /files named; the first 2 the script writes are listed/);
  assert.equal(bySource(f, 'overlay').length, 1);
});

test('NSIS hostile: the script\'s clock and the decode budget, when they run out, leave the payload listed as it is and say why', async () => {
  let f = await withLimits({ NSIS_SCRIPT_MS: -1 }, () => analyse(prog(payload('lzma-solid-unicode')).bytes));
  // A clock already out: the walks stop at once.
  assert.equal(wrapper(f).unpacked, 'partly');
  assert.match(wrapper(f).why, /out of time/);
  assert.equal(bySource(f, 'overlay').length, 1);
  // A spent decode budget: the header is not decoded.
  const spent = new ctx.CodecBudget(0);
  f = await analyse(prog(payload('lzma-solid-unicode')).bytes, { _decodeBudget: spent });
  assert.equal(wrapper(f).unpacked, 'no');
  assert.equal(bySource(f, 'overlay').length, 1);
  assert.deepEqual(plain(medium(f)), []);
});

test('NSIS hostile: a header of 16 MiB of strings that never end, and language strings nested without end, are walked within the clock', async () => {
  // A stored header grown to 4 MiB: the string table one string with no
  // NUL, the entries all pointing into it.
  const b0 = payload('stored-ansi');
  const t = tables(Buffer.from(b0));
  const hdr = Buffer.from(b0.subarray(HDR, HDR + t.hlen));
  const grow = 4 * 1024 * 1024;
  const strOff = t.strings.off - HDR, langOff = t.langs.off - HDR;
  const filler = Buffer.alloc(grow, 0x41);
  for (let i = 0; i < grow; i += 3) { filler[i] = 1; filler[i + 1] = 0x80; filler[i + 2] = 0x80; }
  const nh = Buffer.concat([hdr.subarray(0, langOff - 1), filler, hdr.subarray(langOff - 1)]);
  for (const k of [4, 5]) nh.writeUInt32LE(nh.readUInt32LE(4 + 8 * k) + grow, 4 + 8 * k);
  nh.writeUInt32LE(0, langOff + grow + 10);   // language string 0 is the long string
  const ent = nh.readUInt32LE(4 + 8 * 2), n = nh.readInt32LE(8 + 8 * 2);
  for (let i = 0; i < n; i++) for (let k = 1; k < 7; k++) nh.writeInt32LE(strOff + 1 + (i * 7 + k) % 1000, ent + 28 * i + 4 * k);
  const data = b0.subarray(HDR + t.hlen);
  const fh = Buffer.from(b0.subarray(0, 28));
  fh.writeUInt32LE(nh.length, 20);
  fh.writeUInt32LE(28 + 4 + nh.length + data.length, 24);
  const len = Buffer.alloc(4); len.writeUInt32LE(nh.length);
  const pay = Buffer.concat([fh, len, nh, data]);
  const t0 = Date.now();
  const f = await withLimits({ NSIS_SCRIPT_MS: 1500 }, () => analyse(prog(pay).bytes));
  assert.ok(Date.now() - t0 < 15000, 'took ' + (Date.now() - t0) + ' ms');
  assert.ok(f.exeInfo.nsis);
  assert.ok(scriptText(f).length <= ctx.PARSER_LIMITS.NSIS_SCRIPT_CHARS + 200);
});

test('NSIS hostile: bytes inside the payload no data block is read from are listed where they lie, the wrapper says unpacked only in part, and a high-entropy payload is rated as before', async () => {
  const p0 = payload('zlib-ansi');
  const t = u32(p0, 24);
  const junk = crypto.randomBytes(200 * 1024);
  const b = Buffer.concat([p0.subarray(0, t - 4), junk, p0.subarray(t - 4)]);
  b.writeUInt32LE(t + junk.length, 24);
  const p = prog(b);
  const f = await analyse(p.bytes);
  const w = wrapper(f);
  assert.equal(w.unpacked, 'partly');
  assert.match(w.why, /204,800 bytes inside its payload that no decoder reads \(between or around its data blocks/);
  const own = bySource(f, 'overlay');
  assert.ok(own.some(e => e.size >= junk.length), JSON.stringify(plain(own.map(e => [e.offset, e.size]))));
  const rated = (x) => JSON.stringify(plain((x.externalRefs || []).concat(x.interestingStrings || []))).includes('High-entropy overlay');
  assert.ok(rated(f), 'the overlay row');
  // Unpacked whole, the same payload is not rated for its entropy.
  const g = await analyse(prog(payload('lzma-solid-ansi')).bytes);
  assert.equal(wrapper(g).unpacked, 'yes');
  assert.ok(!rated(g));
});


// ── Payloads rebuilt ──────────────────────────────────────────────────────
// A payload whose items are compressed one by one with zlib (zlib-ansi,
// zlib-unicode): its header inflated, handed to `edit` (which may return
// a new one), deflated back; `tail` bytes put after the header's stream
// inside its block; `append` bytes added to the end of the data block
// (before the CRC, which Loupe does not check). Returns the payload.
function rebuildZlib(pay, o) {
  const opt = o || {};
  const fh = Buffer.from(pay.subarray(0, 28));
  const len = u32(pay, 28) & 0x7FFFFFFF;
  let hdr = zlib.inflateRawSync(pay.subarray(32, 32 + len));
  if (opt.edit) hdr = opt.edit(Buffer.from(hdr)) || hdr;
  let comp = zlib.deflateRawSync(hdr);
  if (opt.tail) comp = Buffer.concat([comp, opt.tail]);
  const crc = !(u32(fh, 0) & 4);
  let data = pay.subarray(32 + len, u32(pay, 24) - (crc ? 4 : 0));
  if (opt.append) data = Buffer.concat([data, opt.append]);
  const lw = Buffer.alloc(4);
  lw.writeUInt32LE((comp.length | 0x80000000) >>> 0);
  fh.writeUInt32LE(hdr.length, 20);
  const out = Buffer.concat([fh, lw, comp, data, Buffer.alloc(crc ? 4 : 0)]);
  out.writeUInt32LE(out.length, 24);
  return out;
}
// The tables of a header on its own (as `tables`, offsets in the header).
function htables(h) {
  const blk = (i) => ({ off: u32(h, 4 + 8 * i), num: h.readInt32LE(8 + 8 * i) });
  return { pages: blk(0), sections: blk(1), entries: blk(2), strings: blk(3), langs: blk(4), colors: blk(5) };
}
// The data block of a zlib payload: where it starts, its length.
const dataOf = (pay) => { const at = 32 + (u32(pay, 28) & 0x7FFFFFFF); return { at, end: u32(pay, 24) - ((u32(pay, 0) & 4) ? 0 : 4) }; };
// A raw deflate stream of `mib` MiB of zeros, made a MiB at a time.
async function zerosDeflate(mib) {
  const d = zlib.createDeflateRaw({ level: 9 });
  const parts = [];
  d.on('data', (c) => parts.push(c));
  const done = new Promise((r) => d.on('end', r));
  const z = Buffer.alloc(1024 * 1024);
  for (let i = 0; i < mib; i++) if (!d.write(z)) await new Promise((r) => d.once('drain', r));
  d.end();
  await done;
  return Buffer.concat(parts);
}
// Runs `body` (a function's source, given `analyse(bytes)` and `readAll`)
// on `bytes` in a node of its own with a heap of `heapMb`, and returns
// what it prints as JSON, with the process's peak memory (`maxRssMb`,
// `startRssMb`) and its exit code.
function inChild(bytes, heapMb, body) {
  const { spawnSync } = require('node:child_process');
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-nsis-'));
  try {
    const f = path.join(dir, 'setup.exe');
    fs.writeFileSync(f, bytes);
    const src = `
      const { loadModules } = require(${JSON.stringify(path.join(__dirname, '..', 'helpers', 'load-bundle.js'))});
      const ctx = loadModules(${JSON.stringify(FILES)}, { expose: ['PeRenderer', 'ArchiveBudget', 'CodecBudget'] });
      const start = process.resourceUsage().maxRSS / 1024;
      const b = require('fs').readFileSync(${JSON.stringify(f)});
      async function analyse(bytes) {
        ctx.window.app = { _archiveBudget: new ctx.ArchiveBudget(), _decodeBudget: new ctx.CodecBudget() };
        return new ctx.PeRenderer().analyzeForSecurity(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), 'setup.exe');
      }
      async function readAll(list) { const out = []; for (const e of list) { try { const x = await e.read(); out.push([e.path, x ? x.length : -1]); } catch (err) { out.push([e.path, err.innerWhy || err.message]); } } return out; }
      (async () => { const r = await (${body})(b, analyse, readAll); r.startRssMb = start; r.maxRssMb = process.resourceUsage().maxRSS / 1024; console.log(JSON.stringify(r)); process.exit(0); })().catch(e => { console.error(e); process.exit(2); });`;
    const r = spawnSync(process.execPath, ['--max-old-space-size=' + heapMb, '-e', src], { encoding: 'utf8', timeout: 120000, maxBuffer: 16 * 1024 * 1024 });
    let out = null;
    try { out = JSON.parse((r.stdout || '').trim().split('\n').pop()); } catch (_) { out = null; }
    return { status: r.status, signal: r.signal, out, err: (r.stderr || '').slice(-2000) };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

// ── What is kept is bounded by what is kept ──────────────────────────────

// stored-ansi with `ns` sections, each named by a pointer into one long
// string of variable codes (so each name resolves to STRING_CHARS
// characters, a different string each), their code starts spread eight to
// an instruction over Nops added for them.
function manySections(ns) {
  const b0 = payload('stored-ansi');
  const t0 = tables(Buffer.from(b0));
  const h = Buffer.from(b0.subarray(HDR, HDR + t0.hlen));
  const t = htables(h);
  const nEnt = t.entries.num;
  const extra = Math.ceil(ns / 8);
  const nops = Buffer.alloc(28 * extra);
  for (let i = 0; i < extra; i++) nops.writeInt32LE(2, 28 * i);
  const codes = ns + 4096;
  const long = Buffer.alloc(3 * codes + 1);
  for (let i = 0; i < codes; i++) { long[3 * i] = 3; long[3 * i + 1] = 0x80; long[3 * i + 2] = 0x80; }
  const at = t.langs.off - t.strings.off;
  const secs = Buffer.alloc(24 * ns);
  for (let k = 0; k < ns; k++) { secs.writeInt32LE(at + 3 * k, 24 * k); secs.writeInt32LE(nEnt + (k >> 3), 24 * k + 12); }
  const nh = Buffer.concat([h.subarray(0, t.sections.off), secs, h.subarray(t.entries.off, t.strings.off), nops,
    h.subarray(t.strings.off, t.langs.off), long, h.subarray(t.langs.off)]);
  const d1 = secs.length - (t.entries.off - t.sections.off), d2 = d1 + nops.length, d3 = d2 + long.length;
  for (let k = 2; k < 8; k++) {
    const off = u32(h, 4 + 8 * k);
    if (!off) continue;
    nh.writeUInt32LE(off + (off >= t.langs.off ? d3 : off >= t.strings.off ? d2 : d1), 4 + 8 * k);
  }
  nh.writeInt32LE(ns, 8 + 8 * 1);
  nh.writeInt32LE(nEnt + extra, 8 + 8 * 2);
  const fh = Buffer.from(b0.subarray(0, 28));
  const len = Buffer.alloc(4);
  len.writeUInt32LE(nh.length);
  fh.writeUInt32LE(nh.length, 20);
  const pay = Buffer.concat([fh, len, nh, b0.subarray(HDR + t0.hlen)]);
  pay.writeUInt32LE(pay.length, 24);
  return pay;
}

test('NSIS memory: 65,536 sections named by 8,192-character strings: the listing holds its marks as indexes and names them as it writes, so the read stays inside a 256 MB heap', { timeout: 150000 }, () => {
  const pay = manySections(65536);
  const r = inChild(prog(pay, STUB.a3).bytes, 256, `async (b, analyse, readAll) => {
    const f = await analyse(b);
    const s = (f._innerFiles || []).find(e => e.nsisScript);
    return { sections: f.exeInfo.nsis.counts.sections, chars: s ? s.text().length : -1, rows: (f.incomplete || []).map(x => x.what), heapMb: process.memoryUsage().heapUsed / 1048576 };
  }`);
  assert.equal(r.status, 0, 'the read ran out of memory or failed: ' + r.err);
  assert.equal(r.out.sections, 65536);
  assert.ok(r.out.chars > 0 && r.out.chars <= ctx.PARSER_LIMITS.NSIS_SCRIPT_CHARS + 400, String(r.out.chars));
  // Its listing stops (out of time or over its characters), and says so.
  assert.ok(r.out.rows.some(x => /script listing stops before its end/.test(x)), JSON.stringify(r.out.rows));
});

test('NSIS memory: an uninstaller whose icon data the script says is 2 GiB, and is 256 MiB of zeros, is rebuilt reading the icon records as they come: nothing of it is held', { timeout: 150000 }, async () => {
  const p0 = payload('zlib-ansi');
  const d = dataOf(p0);
  const zeros = await zerosDeflate(256);
  // The new icon item, then a copy of the uninstaller's data item (the
  // one after the old icon item), at the end of the data block.
  let un = null;
  const pay = rebuildZlib(p0, {
    edit: (h) => {
      const t = htables(h);
      for (let i = 0; i < t.entries.num; i++) {
        const p = t.entries.off + 28 * i;
        if (h.readInt32LE(p) !== 62) continue;
        const icon = h.readInt32LE(p + 8);
        const iw = u32(p0, d.at + icon);
        const next = d.at + icon + 4 + (iw & 0x7FFFFFFF);
        un = p0.subarray(next, next + 4 + (u32(p0, next) & 0x7FFFFFFF));
        h.writeInt32LE(d.end - d.at, p + 8);
        h.writeInt32LE(0x7FFFFFFF, p + 12);
      }
      return h;
    },
    append: (() => { const w = Buffer.alloc(4); w.writeUInt32LE((zeros.length | 0x80000000) >>> 0); return Buffer.concat([w, zeros]); })(),
  });
  const full = rebuildZlib(pay, { append: un });
  assert.ok(full.length < 400 * 1024);
  const r = inChild(prog(full, STUB.a3).bytes, 512, `async (b, analyse, readAll) => {
    const f = await analyse(b);
    const got = await readAll((f._innerFiles || []).filter(e => e.source === 'nsis' && e.nsis === 'uninstaller'));
    return { got };
  }`);
  assert.equal(r.status, 0, r.err);
  // The uninstaller comes out (the stub, and its data), and the process
  // grew by far less than the icon data (what it grows by is the decoded
  // slices not yet collected, which the collector bounds whatever their
  // number: 70 to 150 MB; held, the icon data alone is 256 MiB, and the
  // read that held it grew by twice that).
  assert.equal(r.out.got.length, 1);
  assert.ok(typeof r.out.got[0][1] === 'number' && r.out.got[0][1] > 0, JSON.stringify(r.out.got));
  assert.ok(r.out.maxRssMb - r.out.startRssMb < 256, 'grew by ' + Math.round(r.out.maxRssMb - r.out.startRssMb) + ' MB');
});

// stored-ansi with `n` Delete instructions added, each naming a place of
// its own in one literal of 12,288 characters (each resolves to a string
// of STRING_CHARS characters, none the same).
function manyDeletes(n) {
  const b0 = payload('stored-ansi');
  const t0 = tables(Buffer.from(b0));
  const h = Buffer.from(b0.subarray(HDR, HDR + t0.hlen));
  const t = htables(h);
  const lit = Buffer.concat([Buffer.alloc(12288, 0x41), Buffer.alloc(1)]);
  const at = t.langs.off - t.strings.off;
  const ents = Buffer.alloc(28 * n);
  for (let i = 0; i < n; i++) { ents.writeInt32LE(21, 28 * i); ents.writeInt32LE(at + i, 28 * i + 4); }
  // The section's Return is moved past them: they run.
  const ret = t.entries.off + 28 * (t.entries.num - 1);
  const nh = Buffer.concat([h.subarray(0, ret), ents, h.subarray(ret, t.langs.off), lit, h.subarray(t.langs.off)]);
  for (let k = 3; k < 8; k++) {
    const off = u32(h, 4 + 8 * k);
    if (!off) continue;
    nh.writeUInt32LE(off + ents.length + (off >= t.langs.off ? lit.length : 0), 4 + 8 * k);
  }
  nh.writeInt32LE(t.entries.num + n, 8 + 8 * 2);
  const fh = Buffer.from(b0.subarray(0, 28));
  const len = Buffer.alloc(4);
  len.writeUInt32LE(nh.length);
  fh.writeUInt32LE(nh.length, 20);
  const pay = Buffer.concat([fh, len, nh, b0.subarray(HDR + t0.hlen)]);
  pay.writeUInt32LE(pay.length, 24);
  return pay;
}

test('NSIS memory: strings are built flat and a cut is a copy: 4,096 distinct strings of 8,192 characters cost what is kept, inside a 160 MB heap', { timeout: 150000 }, () => {
  const r = inChild(prog(manyDeletes(4096), STUB.a3).bytes, 160, `async (b, analyse) => {
    const f = await analyse(b);
    const del = f.exeInfo.nsis.calls.delete;
    return { n: del ? del.n : 0, kept: del ? del.rows.length : 0, value: del && del.rows[0] ? del.rows[0][0].length : 0 };
  }`);
  assert.equal(r.status, 0, 'the read ran out of memory or failed: ' + r.err);
  // Counted as far as the listing goes (it stops at its characters).
  assert.ok(r.out.n > 500, JSON.stringify(r.out));
  // A value in the facts is cut, as a copy, at VALUE_CHARS (and "…").
  assert.equal(r.out.value, 2049);
});

// ── One clock for the scripts of a load ──────────────────────────────────

// stored-ansi whose DetailPrint arguments are each a language string that
// refers 20,000 times to one that refers 20,000 times to an empty one:
// 400 million characters to walk for one string, were each walked whole.
function nestedLanguage(copies) {
  const b0 = payload('stored-ansi');
  const t0 = tables(Buffer.from(b0));
  const h = Buffer.from(b0.subarray(HDR, HDR + t0.hlen));
  const t = htables(h);
  const nLang = Math.floor((u32(h, 4 + 8 * 4 + 0) && (t.colors.off - t.langs.off) / t.langs.num - 10) / 4);
  assert.ok(nLang >= 3, 'language strings ' + nLang);
  const ref = (id) => Buffer.from([1, 0x80 | (id & 0x7F), 0x80 | (id >> 7)]);
  const s1 = Buffer.concat([Buffer.concat(Array(20000).fill(ref(nLang - 2))), Buffer.alloc(1)]);
  const s2 = Buffer.concat([Buffer.concat(Array(20000).fill(ref(nLang - 1))), Buffer.alloc(1)]);
  const at1 = t.langs.off - t.strings.off, at2 = at1 + s1.length;
  const nh = Buffer.concat([h.subarray(0, t.langs.off), s1, s2, h.subarray(t.langs.off)]);
  const grow = s1.length + s2.length;
  for (let k = 4; k < 8; k++) { const off = u32(h, 4 + 8 * k); if (off) nh.writeUInt32LE(off + grow, 4 + 8 * k); }
  const lt = t.langs.off + grow;
  // In every language: string n-3 is s1, n-2 is s2, n-1 the empty one.
  for (let l = 0; l < t.langs.num; l++) {
    const base = lt + l * ((t.colors.off - t.langs.off) / t.langs.num) + 10;
    nh.writeInt32LE(at1, base + 4 * (nLang - 3));
    nh.writeInt32LE(at2, base + 4 * (nLang - 2));
    nh.writeInt32LE(0, base + 4 * (nLang - 1));
  }
  // `copies` DetailPrints, each pointing at s1 at a place of its own (so
  // none is a string resolved before), in place of the first instructions
  // that only set a flag or print.
  let n = 0;
  for (let i = 0; i < t.entries.num && n < copies; i++) {
    const p = t.entries.off + 28 * i;
    const w = nh.readInt32LE(p);
    if (!(w === 6 || w === 13 || w === 41 || (w === 51 && nh.readInt32LE(p + 20) !== 3))) continue;
    nh.fill(0, p, p + 28);
    nh.writeInt32LE(6, p);
    nh.writeInt32LE(at1 + 3 * (n % 1000), p + 4);
    n++;
  }
  const fh = Buffer.from(b0.subarray(0, 28));
  const len = Buffer.alloc(4);
  len.writeUInt32LE(nh.length);
  fh.writeUInt32LE(nh.length, 20);
  const pay = Buffer.concat([fh, len, nh, b0.subarray(HDR + t0.hlen)]);
  pay.writeUInt32LE(pay.length, 24);
  return { pay, refs: n };
}

test('NSIS time: a string\'s walk looks at most at STRING_WORK characters, its language strings included, so nested language strings cost little even with a long clock', async () => {
  const { pay, refs } = nestedLanguage(8);
  assert.ok(refs >= 1, 'DetailPrints ' + refs);
  const t0 = Date.now();
  const f = await withLimits({ NSIS_SCRIPT_MS: 120000 }, () => analyse(prog(pay, STUB.a3).bytes));
  assert.ok(Date.now() - t0 < 4000, 'took ' + (Date.now() - t0) + ' ms');
  assert.ok(f.exeInfo.nsis);
  assert.match(scriptText(f), /DetailPrint "…"|DetailPrint ""/);
});

test('NSIS time: the scripts of a load share one clock: what one installer\'s listing spends, the next one\'s listing does not get; its files are listed all the same, and its listing says where it stopped', async () => {
  const db = new ctx.CodecBudget();
  const { pay } = nestedLanguage(8);
  // A clock of 100 ms for the load; the first listing is made to spend it.
  await withLimits({ NSIS_SCRIPT_MS: 100 }, async () => {
    // Without the string's work bound this one would spend it all; with
    // it, a listing of many lines spends it instead.
    await analyse(prog(manySections(65536), STUB.a3).bytes, { _decodeBudget: db });
    assert.ok(db.scripts && db.scripts.all >= 100, JSON.stringify(db.scripts));
    const f = await analyse(prog(payload('lzma-solid-ansi'), STUB.a3).bytes, { _decodeBudget: db });
    const list = bySource(f, 'nsis').map(e => e.path);
    for (const x of V.files) assert.ok(list.includes(x.path), x.path + ' in ' + list.join(', '));
    assert.ok((f.incomplete || []).some(x => /script listing stops before its end/.test(x.what) && /every file it writes is listed/.test(x.why)), JSON.stringify(plain(f.incomplete)));
    assert.match(scriptText(f), /; … the listing stopped here, at instruction 0 of \d+: out of time/);
    // A new load has its clock again.
    db.reset();
    const g = await analyse(prog(payload('lzma-solid-ansi'), STUB.a3).bytes, { _decodeBudget: db });
    assert.ok(!(g.incomplete || []).some(x => /script listing stops/.test(x.what)));
  });
  void pay;
});

// ── A claim is what a decoder read ───────────────────────────────────────

const rated = (x) => JSON.stringify(plain((x.externalRefs || []).concat(x.interestingStrings || []))).includes('High-entropy overlay');

test('NSIS claims: bytes after the header block\'s stream inside its declared length are a medium row and left to the program\'s listing; the wrapper says partly', async () => {
  const junk = crypto.randomBytes(64 * 1024);
  const f = await analyse(prog(rebuildZlib(payload('zlib-unicode'), { tail: junk }), STUB.u3).bytes);
  const w = wrapper(f);
  assert.equal(w.unpacked, 'partly');
  assert.ok(medium(f).some(x => /header block holds bytes after the end of its compressed stream/.test(x.what) && /65,536 bytes/.test(x.why)), JSON.stringify(plain(f.incomplete)));
  const own = bySource(f, 'overlay');
  assert.ok(own.some(e => e.size >= junk.length), JSON.stringify(plain(own.map(e => [e.offset, e.size]))));
  // The files still come out.
  const got = await readAll(bySource(f, 'nsis'));
  assert.ok(got.find(g => g.path === '$INSTDIR/example.manifest').bytes);
});

test('NSIS claims: data appended after the payload is rated as any overlay (the payload read is not)', async () => {
  const junk = crypto.randomBytes(256 * 1024);
  const f = await analyse(prog(Buffer.concat([payload('lzma-solid-unicode'), junk]), STUB.u3).bytes);
  assert.ok(rated(f), 'the overlay row for the bytes outside the payload');
  assert.match(JSON.stringify(plain(f.riskReasons || f.externalRefs)), /NSIS installer's reader did not read/);
  // The payload alone: not rated.
  const g = await analyse(prog(payload('lzma-solid-unicode'), STUB.u3).bytes);
  assert.ok(!rated(g));
});

test('NSIS claims: nothing is decoded ahead of the files: a solid stream with bytes after its end says so when its last file is read, not before', async () => {
  for (const name of ['lzma-solid-unicode', 'zlib-solid-ansi', 'bzip2-solid-unicode']) {
    const p0 = payload(name);
    const t = u32(p0, 24);
    const extra = crypto.randomBytes(3000);
    const c = Buffer.concat([p0.subarray(0, t - 4), extra, p0.subarray(t - 4)]);
    c.writeUInt32LE(t + extra.length, 24);
    const db = new ctx.CodecBudget();
    const f = await analyse(prog(c, stubFor(name)).bytes, { _decodeBudget: db });
    assert.equal(wrapper(f).unpacked, 'yes');
    assert.match(wrapper(f).why, /is said when the contents scan reads it to its end$/);
    // The script read: nothing decoded past the header, nothing said.
    const header = db.used;
    await members(f).find(e => e.nsisScript).read();
    assert.equal(db.used, header, name);
    assert.deepEqual(plain(medium(f)), [], name);
    // The files read, the last one last: its end is read, and said.
    await readAll(bySource(f, 'nsis').filter(e => !e.nsisScript));
    assert.ok(medium(f).some(x => /bytes no file it names is read from/.test(x.what) && /after the end of its compressed stream/.test(x.why)), name + ' ' + JSON.stringify(plain(f.incomplete)));
  }
});

test('NSIS claims: a stream that spends the load\'s decode budget after its last file does not keep its files from being analysed', async () => {
  // A solid stream whose last item no instruction reads unpacks to 8 MiB
  // of zeros; the load's budget is 4 MiB. The files come out; the stream's
  // end is said as not read.
  const p0 = payload('zlib-solid-ansi');
  const total = u32(p0, 24);
  const raw = zlib.inflateRawSync(p0.subarray(28, total - 4));
  const big = Buffer.alloc(4 + 8 * 1024 * 1024);
  big.writeUInt32LE(big.length - 4, 0);
  const comp = zlib.deflateRawSync(Buffer.concat([raw, big]));
  const pay = Buffer.concat([p0.subarray(0, 28), comp, Buffer.alloc(4)]);
  pay.writeUInt32LE(pay.length, 24);
  const db = new ctx.CodecBudget(4 * 1024 * 1024);
  const f = await analyse(prog(pay, STUB.a3).bytes, { _decodeBudget: db });
  const got = await readAll(bySource(f, 'nsis').filter(e => !e.nsisScript));
  for (const g of got) assert.ok(g.bytes, g.path + ' ' + g.why);
  assert.ok((f.incomplete || []).some(x => /data no instruction reads/.test(x.what) && x.severity === 'info'), JSON.stringify(plain(f.incomplete)) + JSON.stringify(got.map(g => [g.path, g.why])));
  assert.deepEqual(plain(medium(f)), []);
});

test('NSIS claims: an item no instruction reads between two files of a solid stream is said when the stream passes it, whether or not the last file is read', async () => {
  // zlib-solid-ansi with a 2,000-byte item put after its first file's
  // item; the offsets the script names past it moved on.
  const p0 = payload('zlib-solid-ansi');
  const total = u32(p0, 24);
  const raw = zlib.inflateRawSync(p0.subarray(28, total - 4));
  const hlen = u32(p0, 20);
  const h = Buffer.from(raw.subarray(4, 4 + hlen));
  const t = htables(h);
  const ents = [];
  for (let i = 0; i < t.entries.num; i++) ents.push([0, 1, 2, 3, 4, 5, 6].map(k => h.readInt32LE(t.entries.off + 28 * i + 4 * k)));
  const dataOf = (e) => (e[0] === 20 ? e[3] : e[0] === 62 ? e[2] : e[0] === 51 && e[5] === 3 ? e[4] : -1);
  const offs = ents.map(dataOf).filter(x => x >= 0).sort((a, b) => a - b);
  const second = offs.find(x => x > 0);
  const extra = Buffer.concat([Buffer.alloc(4), crypto.randomBytes(2000)]);
  extra.writeUInt32LE(2000, 0);
  ents.forEach((e, i) => {
    const at = e[0] === 20 ? 3 : e[0] === 62 ? 2 : e[0] === 51 && e[5] === 3 ? 4 : -1;
    if (at > 0 && e[at] >= second) h.writeInt32LE(e[at] + extra.length, t.entries.off + 28 * i + 4 * at);
  });
  const data = raw.subarray(4 + hlen);
  const body = Buffer.concat([raw.subarray(0, 4), h, data.subarray(0, second), extra, data.subarray(second)]);
  const comp = zlib.deflateRawSync(body);
  const pay = Buffer.concat([p0.subarray(0, 28), comp, Buffer.alloc(4)]);
  pay.writeUInt32LE(pay.length, 24);
  const f = await analyse(prog(pay, STUB.a3).bytes);
  const list = bySource(f, 'nsis').filter(e => !e.nsisScript);
  // One file after it only: the stream passes the item to reach it.
  const g = await readAll(list.filter(e => e.path === '$INSTDIR/docs/example.appinstaller'));
  assert.ok(g[0].bytes, g[0].why);
  const row = (f.incomplete || []).find(x => /data no instruction reads/.test(x.what));
  assert.ok(row && row.severity === 'info' && /2,004 bytes from byte [\d,]+ of its data that no instruction reads \(1 item\)/.test(row.why), JSON.stringify(plain(f.incomplete)));
  // The files are what they were.
  const all = await readAll(list);
  for (const x of V.files) assert.ok(all.find(y => y.path === x.path && y.bytes && sha(y.bytes) === x.sha256), x.path);
});

test('NSIS claims: a 7z archive stored in a block and read in place claims what its reader reads, not the block: bytes after it are left to the program\'s listing and rated', async () => {
  // stored-ansi, its first file's data a new stored block: a 7z archive,
  // then 40 KB of random bytes.
  const z = fs.readFileSync(path.join(ROOT, 'tests', 'fixtures', 'codecs', '7z-end-methods.7z'));
  const junk = crypto.randomBytes(40 * 1024);
  const b = Buffer.from(payload('stored-ansi'));
  const t = tables(b);
  const dataStart = HDR + t.hlen;
  const crc = !(u32(b, 0) & 4);
  const end = u32(b, 24) - (crc ? 4 : 0);
  let fileEntry = -1;
  for (let i = 0; i < t.entries.num; i++) if (entry(b, t, i)[0] === 20) { fileEntry = i; break; }
  const e = entry(b, t, fileEntry);
  e[3] = end - dataStart;
  setEntry(b, t, fileEntry, e);
  const blk = Buffer.concat([Buffer.alloc(4), z, junk]);
  blk.writeUInt32LE(z.length + junk.length, 0);
  const pay = Buffer.concat([b.subarray(0, end), blk, Buffer.alloc(crc ? 4 : 0)]);
  pay.writeUInt32LE(pay.length, 24);
  const f = await withLimits({ INNER_MAX_FILE_BYTES: 1024 }, () => analyse(prog(pay, STUB.a3).bytes));
  const n = f.exeInfo.nsis;
  assert.ok(n.inArchive, 'read in place');
  assert.ok(bySource(f, 'nsis').some(x => x.nsis === 'archive'));
  assert.equal(wrapper(f).unpacked, 'partly');
  assert.ok(bySource(f, 'overlay').some(x => x.size >= junk.length), JSON.stringify(plain(bySource(f, 'overlay').map(x => [x.offset, x.size]))));
});

// ── The stub says Unicode or ANSI, NSIS 2 or 3 ───────────────────────────

test('NSIS stub: a Unicode build whose string table starts with a character other than NUL is still read as Unicode when its stub is a Unicode one; with a stub that says nothing, the reading is called a guess', async () => {
  const flip = rebuildZlib(payload('zlib-unicode'), { edit: (h) => { const t = htables(h); h[t.strings.off] = 0x20; return h; } });
  const f = await analyse(prog(flip, STUB.u3).bytes);
  assert.equal(f.exeInfo.nsis.unicode, true);
  assert.equal(f.exeInfo.nsis.guess, null);
  const list = bySource(f, 'nsis').map(e => e.path);
  for (const x of V.files) assert.ok(list.includes(x.path), x.path + ' in ' + list.join(', '));
  const g = await analyse(prog(flip).bytes);
  assert.equal(g.exeInfo.nsis.unicode, false);
  assert.deepEqual(plain(g.exeInfo.nsis.guess), ['Unicode or ANSI', 'NSIS 2 or 3']);
  assert.match(wrapper(g).why, /by a guess from the data \(Unicode or ANSI and NSIS 2 or 3\): its stub does not say/);
  assert.equal(Object.fromEntries(ReportFacts.collect(g, { format: 'pe' }).groups.find(x => x.key === 'nsis').pairs)['Read as'], 'a guess from the data (Unicode or ANSI, NSIS 2 or 3): its stub does not say');
});

test('NSIS stub: an ANSI build whose string table starts with two NULs is read as ANSI when its stub is an ANSI one', async () => {
  const b = Buffer.from(payload('stored-ansi'));
  const t = tables(b);
  b[t.strings.off + 1] = 0;
  const f = await analyse(prog(b, STUB.a3).bytes);
  assert.equal(f.exeInfo.nsis.unicode, false);
  const g = await analyse(prog(b).bytes);
  assert.equal(g.exeInfo.nsis.unicode, true);
  assert.ok(g.exeInfo.nsis.guess.includes('Unicode or ANSI'));
});

// The longest string of the ANSI table that holds no code (1..4): its
// [start, end) in the payload.
function plainRun(b, t) {
  let best = [0, 0], s = t.strings.off;
  for (let i = t.strings.off; i < t.langs.off; i++) {
    const c = b[i];
    if (c === 0 || (c >= 1 && c <= 4) || c >= 252) { if (i - s > best[1] - best[0]) best = [s, i]; s = i + 1; }
  }
  return best;
}

test('NSIS stub: an NSIS 3 build whose strings look like NSIS 2 codes is read with NSIS 3\'s codes when its stub is NSIS 3\'s', async () => {
  const b = Buffer.from(payload('stored-ansi'));
  const t = tables(b);
  const [s0, e0] = plainRun(b, t);
  assert.ok(e0 - s0 >= 60, 'a plain string of ' + (e0 - s0));
  for (let i = s0; i + 3 <= e0; i += 3) { b[i] = 0xFF; b[i + 1] = 0x80; b[i + 2] = 0x80; }
  const f = await analyse(prog(b, STUB.a3).bytes);
  assert.equal(f.exeInfo.nsis.version, 'NSIS 3');
  const list = bySource(f, 'nsis').map(e => e.path);
  assert.ok(list.includes('$INSTDIR/example.manifest'), list.join(', '));
  const g = await analyse(prog(b).bytes);
  assert.equal(g.exeInfo.nsis.version, 'NSIS 2');
  assert.ok(g.exeInfo.nsis.guess.includes('NSIS 2 or 3'));
});

test('NSIS stub: an NSIS 2 build whose strings look like NSIS 3 codes is read with NSIS 2\'s codes when its stub is NSIS 2\'s', async () => {
  const b = Buffer.from(payload('stored-ansi'));
  const t = tables(b);
  const [s0, e0] = plainRun(b, t);
  const s = b.subarray(t.strings.off, t.langs.off);
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c >= 1 && c <= 3) { s[i] = 256 - c; i += 2; } else if (c === 4) { s[i] = 252; i += 1; }
  }
  for (let i = s0; i + 3 <= e0; i += 3) { b[i] = 0x01; b[i + 1] = 0x80; b[i + 2] = 0x80; }
  const f = await analyse(prog(b, STUB.a2).bytes);
  assert.equal(f.exeInfo.nsis.version, 'NSIS 2');
  assert.equal(f.exeInfo.nsis.guess, null);
  const list = bySource(f, 'nsis').map(e => e.path);
  assert.ok(list.includes('$INSTDIR/docs/example.appinstaller'), list.join(', '));
  const g = await analyse(prog(b).bytes);
  assert.equal(g.exeInfo.nsis.version, 'NSIS 3');
});

// ── A file's folder is the script's, in its order ───────────────────────

// stored-ansi with its script replaced: `ents` from instruction 0 (the
// rest Return), each an entry or a name of one of its own: sopInst
// (SetOutPath "$INSTDIR"), sopCopy (SetOutPath "$INSTDIR\copy"), file
// (File example.appinstaller), ret; a function of the strings `strs`
// (written over a language string's text) gives one that names them.
function scripted(ents, strs) {
  const b = Buffer.from(payload('stored-ansi'));
  const t = tables(b);
  const own = { sopInst: entry(b, t, 0), sopCopy: entry(b, t, 9), file: entry(b, t, 5), ret: [1, 0, 0, 0, 0, 0, 0] };
  let at = strAt(b, t, 'Error decompressing data! Corrupted installer?');
  const S = {};
  for (const s of strs || []) { Buffer.from(s + '\0', 'latin1').copy(b, t.strings.off + at); S[s] = at; at += Buffer.byteLength(s, 'latin1') + 1; }
  assert.ok(ents.length <= t.entries.num);
  for (let i = 0; i < t.entries.num; i++) {
    const e = i < ents.length ? ents[i] : 'ret';
    setEntry(b, t, i, typeof e === 'string' ? own[e] : typeof e === 'function' ? e(S) : e);
  }
  return b;
}
const filePaths = async (b) => plain(bySource(await analyse(prog(b, STUB.a3).bytes), 'nsis').filter(e => e.nsis === 'file').map(e => e.path));
// StrCpy $v "s", Goto $v.
const strcpy = (v, s) => (S) => [25, v, S[s], 0, 0, 0, 0];
const gotoVar = (v) => [2, -v - 1, 0, 0, 0, 0, 0];

test('NSIS paths: a file is listed under the folder the script sets before it, in the script\'s order: jumps, calls, plug-ins and where a section or function starts change nothing', async () => {
  const APP = 'example.appinstaller';
  // stored-ansi as makensis wrote it: SetOutPath $INSTDIR, File, File,
  // StrCpy $_OUTDIR $OUTDIR, SetOutPath $_OUTDIR\docs, File …
  assert.ok((await filePaths(payload('stored-ansi'))).includes('$INSTDIR/docs/' + APP));
  // A Goto over the SetOutPath before the File: the script's order.
  assert.deepEqual(await filePaths(scripted(['sopInst', [2, 4, 0, 0, 0, 0, 0], 'sopCopy', 'file'])), ['$INSTDIR/copy/' + APP]);
  // A jump that reaches the File past the SetOutPath one way, through it
  // the other.
  assert.deepEqual(await filePaths(scripted(['sopInst', (S) => [12, S['x'], 4, 0, 0, 0, 0], 'sopCopy', 'file'], ['x'])), ['$INSTDIR/copy/' + APP]);
  // A plug-in call between the SetOutPath and the File.
  assert.deepEqual(await filePaths(scripted(['sopInst', [44, 0, 0, 0, 0, 0, 0], 'file'])), ['$INSTDIR/' + APP]);
  // A jump through a variable set to two numbers on two paths.
  const two = (S) => [12, S['x'], 5, 0, 0, 0, 0];
  assert.deepEqual(await filePaths(scripted(['sopInst', strcpy(0, '7'), two, strcpy(0, '6'), gotoVar(0), 'sopCopy', 'file'], ['7', '6', 'x'])), ['$INSTDIR/copy/' + APP]);
  // Jumps through nine variables after the File.
  const many = [];
  for (let v = 0; v < 9; v++) many.push(gotoVar(v));
  assert.deepEqual(await filePaths(scripted(['sopInst', 'file', 'ret'].concat(many))), ['$INSTDIR/' + APP]);
  // A File in a function (a Call names it) that has no SetOutPath of its
  // own: the one before it in the script, in the code before the function.
  assert.deepEqual(await filePaths(scripted(['sopCopy', 'ret', 'file', 'ret', [5, 3, 0, 0, 0, 0, 0]])), ['$INSTDIR/copy/' + APP]);
  // No SetOutPath before the File: "$OUTDIR"; one after it changes nothing.
  assert.deepEqual(await filePaths(scripted(['file', 'sopInst'])), ['$OUTDIR/' + APP]);
  // StrCpy $OUTDIR "C:\dir": under it; with a length or a start, "$OUTDIR".
  assert.deepEqual(await filePaths(scripted(['sopInst', (S) => [25, 22, S['C:\\dir'], 0, 0, 0, 0], 'file'], ['C:\\dir'])), ['C:/dir/' + APP]);
  assert.deepEqual(await filePaths(scripted(['sopInst', (S) => [25, 22, S['C:\\dir'], S['1'], 0, 0, 0], 'file'], ['C:\\dir', '1'])), ['$OUTDIR/' + APP]);
});

const FOLDERS = 'each file is listed under the folder its script sets before it, in the script\'s order; where the script jumps, a file can be written to another folder';

test('NSIS paths: every installer says once what its files\' folders are: in its facts, its wrapper and the head of its listing', async () => {
  for (const [name, b] of [['lzma-solid-unicode', payload('lzma-solid-unicode')], ['no file', scripted(['sopInst'])]]) {
    const f = await analyse(prog(b, name === 'no file' ? STUB.a3 : STUB.u3).bytes);
    assert.equal(f.exeInfo.nsis.folders, FOLDERS, name);
    const facts = Object.fromEntries(ReportFacts.collect(f, { format: 'pe' }).groups.find(x => x.key === 'nsis').pairs);
    assert.equal(facts.Folders, FOLDERS, name);
    assert.equal(wrapper(f).why.split(FOLDERS).length, 2, name);
    const head = scriptText(f).split('\n').slice(0, 8);
    assert.equal(head.filter(l => l === '; Files inside: ' + FOLDERS).length, 1, name);
  }
});

// ── The uninstaller is what the stub writes ──────────────────────────────

test('NSIS claims: an item no instruction reads after an uninstaller whose icon item is longer than its icon is said, whatever the icon item looks like', async () => {
  // zlib-solid-ansi: the uninstaller's icon item made to hold its data
  // item (the stub reads the icon's size of it, then its data from there:
  // the same bytes, a longer length word), and 20,000 bytes after it no
  // instruction reads.
  const p0 = payload('zlib-solid-ansi');
  const total = u32(p0, 24);
  const raw = Buffer.from(zlib.inflateRawSync(p0.subarray(28, total - 4)));
  const hlen = u32(p0, 20);
  const h = raw.subarray(4, 4 + hlen);
  const t = htables(h);
  let un = null;
  for (let i = 0; i < t.entries.num; i++) if (h.readInt32LE(t.entries.off + 28 * i) === 62) un = { data: h.readInt32LE(t.entries.off + 28 * i + 8), icon: h.readInt32LE(t.entries.off + 28 * i + 12) };
  const at = 4 + hlen + un.data;
  const ic = raw.readUInt32LE(at);
  assert.ok(ic >= un.icon && ic > 0);
  const dl = raw.readUInt32LE(at + 4 + ic);
  raw.writeUInt32LE(ic + 4 + dl, at);
  const hid = Buffer.concat([Buffer.alloc(4), crypto.randomBytes(20000)]);
  hid.writeUInt32LE(20000, 0);
  const comp = zlib.deflateRawSync(Buffer.concat([raw.subarray(0, at + 4 + ic + 4 + dl), hid]));
  const pay = Buffer.concat([p0.subarray(0, 28), comp, Buffer.alloc(4)]);
  pay.writeUInt32LE(pay.length, 24);
  const f = await analyse(prog(pay, STUB.a3).bytes);
  const got = await readAll(bySource(f, 'nsis'));
  assert.ok(got.find(g => g.path === '$INSTDIR/uninst.exe').bytes);
  const row = (f.incomplete || []).find(x => /data no instruction reads/.test(x.what));
  assert.ok(row && row.severity === 'info' && /20,004 bytes from byte [\d,]+ of its data that no instruction reads \(1 item\)/.test(row.why), JSON.stringify(plain(f.incomplete)));
});

test('NSIS stub: a stub that does not say how it reads its strings, or says both, is read by a guess: an incomplete analysis at medium, once; a stub that says gets no row', async () => {
  const guessRow = (f) => (f.incomplete || []).filter(x => /strings were read by a guess/.test(x.what));
  const both = { imports: { 'KERNEL32.dll': ['CreateFileA', 'CreateFileW', 'MoveFileExW'] } };
  for (const stub of [both, null]) {
    const f = await analyse(prog(payload('lzma-solid-unicode'), stub || undefined).bytes);
    const rows = guessRow(f);
    assert.equal(rows.length, 1, JSON.stringify(plain(f.incomplete)));
    assert.equal(rows[0].severity, 'medium');
    assert.match(rows[0].why, /its stub does not say Unicode or ANSI/);
    // The wrapper says the guess in its own words, not as a part unread.
    assert.equal(wrapper(f).unpacked, 'yes');
    assert.match(wrapper(f).why, /by a guess from the data/);
  }
  for (const name of NAMES) assert.deepEqual(plain(guessRow(await analyse(prog(payload(name), stubFor(name)).bytes))), [], name);
  assert.deepEqual(plain(guessRow(await analyse(prog(payload('stored-ansi'), STUB.a2).bytes))), []);
});

test('NSIS: the listing as a file inside is as long as the contents scan analyses of a text, cut at a line, and says so in its last line, its facts and the wrapper', async () => {
  await withLimits({ INNER_TEXT_BYTES: 1024 }, async () => {
    const f = await analyse(prog(payload('lzma-solid-ansi'), STUB.a3).bytes);
    const s = members(f).find(e => e.nsisScript);
    const whole = s.text();
    assert.ok(Buffer.byteLength(whole) > 1024);
    const b = Buffer.from(await s.read());
    assert.ok(b.length <= 1024, String(b.length));
    assert.equal(b.length, s.size);
    const text = b.toString('utf8');
    const lines = text.split('\n');
    assert.equal(lines[lines.length - 1], '');
    const last = lines[lines.length - 2];
    assert.match(last, new RegExp('^; … the script file stops here, at byte [\\d,]+ of the listing\'s ' + Buffer.byteLength(whole).toLocaleString('en-US') + ' \\(' + whole.length.toLocaleString('en-US') + ' characters\\): the contents scan analyses the first 1 KiB of a text file$'));
    // Cut at the end of a line of the listing.
    assert.ok(whole.startsWith(text.slice(0, text.length - last.length - 1)));
    assert.ok(whole[text.length - last.length - 2] === '\n');
    const n = f.exeInfo.nsis;
    assert.equal(n.scriptFile.of, Buffer.byteLength(whole));
    assert.match(wrapper(f).why, /its script is a file inside it \(its first [\d,]+ of [\d,]+ bytes, what the contents scan analyses of a text file\) and its facts/);
    const script = Object.fromEntries(ReportFacts.collect(f, { format: 'pe' }).groups.find(x => x.key === 'nsis').pairs).Script;
    assert.match(String(script), /^\d+ characters \(the script file inside it: its first \d+ of \d+ bytes, what the contents scan analyses of a text file\)$/);
    // The cut is a row, so the verdict never reads "nothing found" over a
    // listing the scan did not analyse whole.
    const row = (f.incomplete || []).find(x => /script listing is longer than the contents scan analyses/.test(x.what));
    assert.ok(row, JSON.stringify(plain(f.incomplete)));
    assert.equal(row.severity, 'info');
    assert.notEqual(wrapper(f).unpacked, 'yes');
    // A read that does not pass on everything it read claims nothing: the
    // program's listing keeps the payload as it is without the reader.
    assert.equal(n.taken, undefined);
    assert.ok(n.unread > 0, String(n.unread));
    assert.match(wrapper(f).why, /are not unpacked: they are left to the program's listing/);
  });
  // Under the cap: the listing whole, nothing said, the payload claimed.
  const g = await analyse(prog(payload('lzma-solid-ansi'), STUB.a3).bytes);
  const s = members(g).find(e => e.nsisScript);
  assert.equal(Buffer.from(await s.read()).toString('utf8'), s.text());
  assert.equal(g.exeInfo.nsis.scriptFile, null);
  assert.ok(!(g.incomplete || []).some(x => /script listing is longer/.test(x.what)));
  assert.ok(Array.isArray(g.exeInfo.nsis.taken) && g.exeInfo.nsis.taken.length > 0);
  assert.equal(g.exeInfo.nsis.unread, 0);
});

test('NSIS uninstaller: the stub copies its own headers, a certificate table entry included: the uninstaller rebuilt has the installer\'s bytes up to its firstheader, as they are', async () => {
  const pay = payload('lzma-solid-unicode');
  const p = P.pe(Object.assign({ overlay: Buffer.from(pay), cert: P.winCert(P.signedData(1200, 7)) }, STUB.u3));
  const f = await analyse(p.bytes);
  const u = (await readAll(bySource(f, 'nsis'))).find(g => g.path === '$INSTDIR/uninst.exe').bytes;
  // The headers (the certificate directory among them) as the installer
  // has them; the icon records only change the icon resources' bytes.
  assert.equal(sha(u.subarray(0, 0x200)), sha(p.bytes.subarray(0, 0x200)));
  assert.equal(u.length > p.overlayAt, true);
});

test('NSIS claims: a whole item no instruction reads in a solid stream (makensis writes one for ReserveFile with SetDatablockOptimize off) is said, not rated; bytes after the stream\'s end are rated', async () => {
  const p0 = payload('zlib-solid-ansi');
  const total = u32(p0, 24);
  const raw = zlib.inflateRawSync(p0.subarray(28, total - 4));
  const item = Buffer.concat([Buffer.alloc(4), Buffer.from('reserved data no instruction reads\n'.repeat(40))]);
  item.writeUInt32LE(item.length - 4, 0);
  const comp = zlib.deflateRawSync(Buffer.concat([raw, item]));
  const pay = Buffer.concat([p0.subarray(0, 28), comp, Buffer.alloc(4)]);
  pay.writeUInt32LE(pay.length, 24);
  const f = await analyse(prog(pay, STUB.a3).bytes);
  await readAll(bySource(f, 'nsis'));
  assert.ok((f.incomplete || []).some(x => /data no instruction reads/.test(x.what) && x.severity === 'info' && /1,404 bytes from byte [\d,]+ of its data that no instruction reads \(1 item\)/.test(x.why)), JSON.stringify(plain(f.incomplete)));
  assert.deepEqual(plain(medium(f)), []);
});

// zlib-solid-ansi with every instruction that names data made a Nop (no
// file, uninstaller or registry data listed), and `after` put after its
// header in the stream in place of its data; null: the stream holds the
// header alone.
function solidNoFiles(after) {
  const p0 = payload('zlib-solid-ansi');
  const total = u32(p0, 24);
  const raw = zlib.inflateRawSync(p0.subarray(28, total - 4));
  const hlen = u32(p0, 20);
  const h = Buffer.from(raw.subarray(4, 4 + hlen));
  const t = htables(h);
  for (let i = 0; i < t.entries.num; i++) {
    const at = t.entries.off + 28 * i;
    const w = h.readInt32LE(at);
    if (w === 20 || w === 62 || (w === 51 && h.readInt32LE(at + 24) === 3)) { h.fill(0, at, at + 28); h.writeInt32LE(2, at); }
  }
  const comp = zlib.deflateRawSync(Buffer.concat([raw.subarray(0, 4), h, after || Buffer.alloc(0)]));
  const pay = Buffer.concat([p0.subarray(0, 28), comp, Buffer.alloc(4)]);
  pay.writeUInt32LE(pay.length, 24);
  return pay;
}

test('NSIS claims: a solid stream no listed file is read from is not claimed: left to the program\'s listing and rated, the wrapper says partly, an info row its packed size; one that holds the header alone is claimed', async () => {
  const item = Buffer.concat([Buffer.alloc(4), crypto.randomBytes(256 * 1024)]);
  item.writeUInt32LE(item.length - 4, 0);
  const pay = solidNoFiles(item);
  const f = await analyse(prog(pay, STUB.a3).bytes);
  assert.deepEqual(plain(bySource(f, 'nsis').filter(e => !e.nsisScript)), []);
  const w = wrapper(f);
  assert.equal(w.unpacked, 'partly');
  const packed = pay.length - 28 - 4;
  assert.ok(w.why.includes('its solid stream (' + packed.toLocaleString('en-US') + ' bytes packed) holds data after its header that no file it lists is read from'), w.why);
  const row = (f.incomplete || []).find(x => /data no instruction reads/.test(x.what));
  assert.ok(row && row.severity === 'info' && row.why.includes('(' + packed.toLocaleString('en-US') + ' bytes packed)'), JSON.stringify(plain(f.incomplete)));
  assert.ok(rated(f), 'the overlay row');
  assert.ok(bySource(f, 'overlay').some(e => e.size >= packed), JSON.stringify(plain(bySource(f, 'overlay').map(e => [e.offset, e.size]))));
  // The header alone: claimed, "yes", no row.
  const g = await analyse(prog(solidNoFiles(null), STUB.a3).bytes);
  assert.equal(wrapper(g).unpacked, 'yes', wrapper(g).why);
  assert.ok(!rated(g));
  assert.deepEqual(plain((g.incomplete || []).filter(x => /NSIS/.test(x.what))), []);
  // The header alone, then bytes past the stream's end: those are left and said.
  const p2 = solidNoFiles(null);
  const junk = crypto.randomBytes(3000);
  const c = Buffer.concat([p2.subarray(0, p2.length - 4), junk, p2.subarray(p2.length - 4)]);
  c.writeUInt32LE(c.length, 24);
  const k = await analyse(prog(c, STUB.a3).bytes);
  assert.equal(wrapper(k).unpacked, 'partly');
  assert.ok(medium(k).some(x => /bytes no file it names is read from/.test(x.what) && /3,000 bytes after the end of its compressed stream/.test(x.why)), JSON.stringify(plain(k.incomplete)));
});
