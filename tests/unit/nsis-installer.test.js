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

const ctx = loadModules([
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
], { expose: ['PeRenderer', 'NsisInstaller', 'ReportFacts', 'PARSER_LIMITS', 'ArchiveBudget', 'CodecBudget', 'InnerFiles'] });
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
const prog = (pay) => P.pe({ overlay: Buffer.from(pay) });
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
  return s ? Buffer.from(s.read()).toString('utf8') : '';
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
    const p = prog(payload(name));
    const f = await analyse(p.bytes);
    const w = wrapper(f);
    assert.equal(w.unpacked, 'yes', w.why);
    assert.equal(w.factsTitle, 'NSIS installer');
    const n = f.exeInfo.nsis;
    assert.equal(n.version, 'NSIS 3');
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
  const f = await analyse(prog(b).bytes);
  assert.equal(f.exeInfo.nsis.version, 'NSIS 2');
  assert.deepEqual(plain(bySource(f, 'nsis').map(e => e.path).filter(x => x.startsWith('$INSTDIR/docs'))), ['$INSTDIR/docs/example.appinstaller', '$INSTDIR/docs/more/license-head.txt']);
  assert.match(scriptText(f), /ExecWait "\$\\"\$INSTDIR\\example\.manifest\$\\" \/quiet" \$0/);
});

test('NSIS: the wrapper card and the facts say what was unpacked; the listing is read by the contents scan as text', async () => {
  const f = await analyse(prog(payload('lzma-solid-unicode')).bytes);
  const w = wrapper(f);
  assert.match(w.why, /^read by the NSIS installer reader \(NSIS 3, Unicode, LZMA, solid\): the \d+ files its script names are files inside it; its script is a file inside it and its facts$/);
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
  assert.match(w.why, /204,800 bytes inside its payload that no data block is read from are not unpacked/);
  const own = bySource(f, 'overlay');
  assert.ok(own.some(e => e.size >= junk.length), JSON.stringify(plain(own.map(e => [e.offset, e.size]))));
  const rated = (x) => JSON.stringify(plain((x.externalRefs || []).concat(x.interestingStrings || []))).includes('High-entropy overlay');
  assert.ok(rated(f), 'the overlay row');
  // Unpacked whole, the same payload is not rated for its entropy.
  const g = await analyse(prog(payload('lzma-solid-ansi')).bytes);
  assert.equal(wrapper(g).unpacked, 'yes');
  assert.ok(!rated(g));
});

