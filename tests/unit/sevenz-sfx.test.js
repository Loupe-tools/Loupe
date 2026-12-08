'use strict';
// ════════════════════════════════════════════════════════════════════════════
// sevenz-sfx.test.js — a 7-Zip self-extractor read as its stub reads it
// (src/renderers/sevenz-sfx.js, run by src/exe-contents.js): the archive's
// files as files inside the program, the configuration block as facts and
// as a text file inside it, the bytes around them listed, and what a
// hostile self-extractor can do to the reader: blocks that lie, never end,
// hold NUL bytes or run past what the stub reads; a megabyte of pairs;
// archives that are encrypted, cut at every byte or whose packed streams
// point outside the file; thousands of files; a second archive after the
// first. Programs are built byte by byte (tests/helpers/pe-builder.js),
// archives record by record (tests/helpers/sevenz-craft.js).
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { loadModules } = require('../helpers/load-bundle.js');
const P = require('../helpers/pe-builder.js');
const S = require('../helpers/sevenz-craft.js');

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
  'src/renderers/sevenz-sfx.js', 'src/exe-wrappers.js', 'src/exe-contents.js', 'src/renderers/pe-renderer.js', 'src/report-facts.js',
], { expose: ['PeRenderer', 'SevenZSfx', 'ReportFacts', 'PARSER_LIMITS', 'ArchiveBudget', 'CodecBudget', 'InnerFiles', 'SevenZRenderer'] });
const { SevenZSfx, ReportFacts } = ctx;

const plain = (x) => JSON.parse(JSON.stringify(x === undefined ? null : x));
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const rnd = (n, seed) => {
  const out = Buffer.alloc(n);
  for (let i = 0, k = 0; i < n; k++) {
    const h = crypto.createHash('sha256').update('sfx:' + (seed || 0) + ':' + k).digest();
    h.copy(out, i);
    i += h.length;
  }
  return out;
};

// ── Builders ──────────────────────────────────────────────────────────────
const N = (names) => S.rec(0x11, S.namesBody(names));
// A 7z archive of `files` ([name, text]), one Copy folder, its file list
// LZMA-compressed (as 7-Zip writes one).
const arc = (files, o) => Buffer.from(S.encode(S.plainArc(files.map(f => new Uint8Array(Buffer.from(f[1]))), [N(files.map(f => f[0]))], files.length), o));
const block = (body, end) => Buffer.from(';!@Install@!UTF-8!\n' + body + (end === undefined ? ';!@InstallEnd@!\r\n' : end), 'utf8');
const prog = (...parts) => P.pe({ overlay: Buffer.concat(parts.map(p => Buffer.from(p))) });
const FILES = [['readme.txt', 'Inert test file.\n'], ['setup.cmd', '@echo off\r\necho done\r\n']];

async function analyse(bytes) {
  ctx.window.app = { _archiveBudget: new ctx.ArchiveBudget(), _decodeBudget: new ctx.CodecBudget() };
  try { return await new ctx.PeRenderer().analyzeForSecurity(ab(bytes), 'setup.exe'); } finally { delete ctx.window.app; }
}
const wrapper = (f) => ((f.exeInfo && f.exeInfo.wrappers) || []).find(w => w.kind === '7z-sfx') || null;
const members = (f) => (f._innerFiles || []);
const bySource = (f, s) => members(f).filter(e => e.source === s);
async function readAll(list) {
  const out = [];
  for (const e of list) {
    if (e.skip) { out.push({ path: e.path, why: e.skip }); continue; }
    try { const b = await e.read(); out.push({ path: e.path, bytes: b ? Buffer.from(b) : null, why: b ? '' : 'null' }); } catch (err) { out.push({ path: e.path, why: err.innerWhy || 'threw: ' + err.message }); }
  }
  return out;
}
const medium = (f) => (f.incomplete || []).filter(x => x.severity === 'medium');

// ── What it gives ─────────────────────────────────────────────────────────

test('7z SFX: its archive\'s files and its configuration block are files inside it; the block is in its facts', async () => {
  const cfg = block('Title="Fixture"\nBeginPrompt="Unpack?"\n; a comment\nRunProgram="setup.cmd /quiet"\nInstallPath="%TEMP%\\\\fixture"\n');
  const p = prog(cfg, arc(FILES));
  const f = await analyse(p.bytes);
  assert.deepEqual(plain(members(f).map(e => [e.path, e.source])),
    [['[7z SFX configuration].txt', 'sevenz'], ['readme.txt', 'sevenz'], ['setup.cmd', 'sevenz']]);
  const got = await readAll(members(f));
  assert.equal(got[0].bytes.toString('utf8'), cfg.toString('utf8'));
  assert.equal(got[1].bytes.toString(), FILES[0][1]);
  assert.equal(got[2].bytes.toString(), FILES[1][1]);
  const w = wrapper(f);
  assert.equal(w.unpacked, 'yes');
  assert.match(w.why, /the 2 files of its archive are files inside it; its configuration block is a file inside it/);
  assert.equal(w.factsTitle, '7-Zip self-extractor');
  assert.deepEqual(plain(w.info[0]), ['Runs after unpacking', 'RunProgram: setup.cmd /quiet']);
  const c = f.exeInfo.sfx7z.config;
  assert.equal(c.parsed, true);
  assert.deepEqual(plain(c.pairs.map(x => [x.key, x.value])), [['Title', 'Fixture'], ['BeginPrompt', 'Unpack?'], ['RunProgram', 'setup.cmd /quiet'], ['InstallPath', '%TEMP%\\fixture']]);
  assert.equal(c.installPath, '%TEMP%\\fixture');
  // The facts: Loupe's names, the file's pairs as a table of the file's
  // words.
  const r = ReportFacts.collect(f, { format: 'pe' });
  const g = r.groups.find(x => x.key === 'sfx7z');
  assert.ok(g && g.keys === 'loupe');
  const pairs = Object.fromEntries(g.pairs);
  assert.equal(pairs['Read as 7-Zip reads it'], 'yes');
  assert.equal(pairs['Runs after unpacking'], 'RunProgram: setup.cmd /quiet');
  const t = r.groups.find(x => x.key === 'sfx7z.config');
  assert.ok(t && t.keys === 'file' && t.rows.length === 4);
  // What the reader read is claimed: nothing past the image is listed.
  assert.equal(bySource(f, 'overlay').length, 0);
  assert.ok(f.exeInfo.contents.notListed.some(x => /read by the 7z self-extractor reader/.test(x.why)));
  assert.deepEqual(medium(f), []);
  assert.equal(f.risk, 'low');
});

test('7z SFX: what the stub does not unpack is listed — bytes before the block and between it and the archive, a second archive after it', async () => {
  const junk = rnd(300, 1), mid = rnd(64, 2);
  const second = arc([['other.txt', 'second archive\n']]);
  const p = prog(junk, block('RunProgram="setup.cmd"\n'), mid, arc(FILES), second);
  const f = await analyse(p.bytes);
  const own = bySource(f, 'overlay');
  const cfgLen = block('RunProgram="setup.cmd"\n').length;
  const pieces = own.map(e => [e.offset, e.size]).sort((a, b) => a[0] - b[0]);
  assert.deepEqual(plain(pieces), [[p.overlayAt, 300], [p.overlayAt + 300 + cfgLen, 64], [p.bytes.length - second.length, second.length]]);
  const two = own.find(e => e.offset === p.bytes.length - second.length);
  assert.equal(two.kindId, 'sevenz');
  assert.equal(sha(Buffer.from(await two.read())), sha(second));
  // The archive's files come after what sits beside the archive, in the
  // archive's order; the block first.
  const paths = members(f).map(e => e.path);
  assert.equal(paths[0], '[7z SFX configuration].txt');
  assert.ok(paths.indexOf(two.path) < paths.indexOf('readme.txt'), paths.join(', '));
  assert.ok(paths.indexOf('readme.txt') < paths.indexOf('setup.cmd'));
  assert.equal(wrapper(f).unpacked, 'yes');
});

test('7z SFX: the configuration block is read as 7-Zip\'s TextConfig reads it', () => {
  const parse = (s) => plain(SevenZSfx.parseConfig(new Uint8Array(Buffer.from(s, 'latin1'))));
  // Blanks around "=", comments to the end of a line, the four escapes and
  // the rest kept with their backslash.
  let r = parse('\r\n  Title = "a b"  ; note\n;Hidden="x"\nRunProgram="x \\"q\\" \\\\ \\n \\t \\z"\n');
  assert.equal(r.error, null);
  assert.deepEqual(plain(r.pairs.map(x => [x.key, x.value])), [['Title', 'a b'], ['RunProgram', 'x "q" \\ \n \t \\z']]);
  // A name runs to a blank or "=": a ";" inside it is part of it.
  r = parse('a;b="c"');
  assert.deepEqual(plain(r.pairs.map(x => [x.key, x.value])), [['a;b', 'c']]);
  // Where 7-Zip stops, the pairs before are kept and the stop said.
  for (const [s, re, n] of [['Title "a"', /no "="/, 0], ['Title=a', /double quote/, 0], ['Title="a', /no closing/, 0], ['="a"', /where a name is due/, 0],
    ['A="1"\nTitle=', /ends after "="/, 1], ['A="1" B', /ends after the name/, 1], ['A="1"\nB="\\', /no closing/, 1]]) {
    r = parse(s);
    assert.match(r.error, re, s);
    assert.equal(r.pairs.length, n, s);
  }
  // Keys and values are UTF-8; invalid UTF-8 stops it.
  r = SevenZSfx.parseConfig(new Uint8Array(Buffer.concat([Buffer.from('T="'), Buffer.from([0xFF, 0xFE]), Buffer.from('"')])));
  assert.match(r.error, /not valid UTF-8/);
  r = SevenZSfx.parseConfig(new Uint8Array(Buffer.from('Title="Привет"', 'utf8')));
  assert.equal(r.pairs[0].value, 'Привет');
  // Nothing but comments and blanks: no pairs, no stop.
  assert.deepEqual(parse(' ; only a comment').pairs, []);
  assert.equal(parse(' ; only a comment').error, null);
});

test('7z SFX: a block 7-Zip\'s stub refuses is said, not read; the archive is read all the same', async () => {
  // A NUL byte inside it.
  const nul = Buffer.concat([block('Title="a"\n', ''), Buffer.from([0]), Buffer.from('RunProgram="x"\n;!@InstallEnd@!\n')]);
  let f = await analyse(prog(nul, arc(FILES)).bytes);
  assert.equal(f.exeInfo.sfx7z.config.state, 'refused');
  assert.match(f.exeInfo.sfx7z.config.why, /NUL/);
  assert.deepEqual(plain(bySource(f, 'sevenz').map(e => e.path)), ['readme.txt', 'setup.cmd']);
  // Its bytes are no block the stub reads: listed where they lie.
  assert.ok(bySource(f, 'overlay').some(e => e.offset === P.pe({}).imageEnd));
  assert.match(wrapper(f).why, /refuses/);
  // No end marker before the archive: the archive's NUL bytes stop it.
  f = await analyse(prog(block('Title="a"\n', ''), arc(FILES)).bytes);
  assert.equal(f.exeInfo.sfx7z.config.state, 'refused');
  assert.equal(bySource(f, 'sevenz').length, 2);
  // Its end past the first MiB, as far as the stub reads.
  f = await analyse(prog(block('Title="' + 'A'.repeat(1024 * 1024) + '"\n'), arc(FILES)).bytes);
  assert.equal(f.exeInfo.sfx7z.config.state, 'refused');
  assert.match(f.exeInfo.sfx7z.config.why, /first 1,048,576 bytes/);
  // A block that does not parse: a file inside it all the same (what it
  // holds is swept), the facts say where 7-Zip stops.
  f = await analyse(prog(block('Title="a"\nRunProgram=cmd.exe /c evil\n'), arc(FILES)).bytes);
  const c = f.exeInfo.sfx7z.config;
  assert.equal(c.parsed, false);
  assert.deepEqual(plain(c.pairs.map(x => x.key)), ['Title']);
  assert.equal(bySource(f, 'sevenz')[0].path, '[7z SFX configuration].txt');
  const g = ReportFacts.collect(f, { format: 'pe' }).groups.find(x => x.key === 'sfx7z');
  assert.match(Object.fromEntries(g.pairs)['Read as 7-Zip reads it'], /^no: a value that does not start with a double quote.*Config failed/);
  // An empty block: no configuration, as for the stub.
  f = await analyse(prog(Buffer.from(';!@Install@!UTF-8!;!@InstallEnd@!'), arc(FILES)).bytes);
  assert.equal(f.exeInfo.sfx7z.config.state, 'none');
  assert.equal(bySource(f, 'sevenz').length, 2);
});

test('7z SFX: text from the block stays text: markup and long values in the facts are strings, cut; a megabyte of pairs is bounded', async () => {
  const markup = '<script>alert(1)</script><img src=x onerror=alert(2)>';
  let f = await analyse(prog(block('Title="' + markup + '"\nRunProgram="' + 'x'.repeat(5000) + '"\n'), arc(FILES)).bytes);
  const c = f.exeInfo.sfx7z.config;
  assert.equal(c.title, markup);
  assert.equal(c.runs[0][1].length, SevenZSfx.VALUE_CHARS + 1);
  assert.ok(wrapper(f).info[0][1].length < 400);
  // About 150,000 pairs in the first MiB: read once, linear; the facts
  // keep the first CONFIG_PAIRS and count the rest.
  const body = 'k="v"\n'.repeat(170000);
  const t0 = Date.now();
  f = await analyse(prog(block(body), arc(FILES)).bytes);
  const ms = Date.now() - t0;
  const d = f.exeInfo.sfx7z.config;
  assert.equal(d.count, 170000);
  assert.equal(d.pairs.length, SevenZSfx.CONFIG_PAIRS);
  assert.equal(d.more, 170000 - SevenZSfx.CONFIG_PAIRS);
  assert.ok(ms < 5000, 'took ' + ms + ' ms');
  assert.equal(bySource(f, 'sevenz').length, 3);
});

// ── The archive ───────────────────────────────────────────────────────────

test('7z SFX: an encrypted archive rates as it rates on its own, and the wrapper says it was read in part', async () => {
  const d = Buffer.from('secret data 1234');
  const folder = { coders: [{ id: '06f10701', props: '', nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [d.length], packs: [new Uint8Array(d)], streams: [d.length], crcs: [null] };
  const f = await analyse(prog(Buffer.from(S.folderArc([folder], [{ name: 'payload.exe' }]))).bytes);
  assert.deepEqual(plain(bySource(f, 'sevenz').map(e => [e.path, e.skip])), [['payload.exe', 'encrypted']]);
  assert.equal(f.risk, 'high');
  assert.ok((f.externalRefs || []).some(r => /AES-256/.test(r.url || r.value || '')));
  assert.equal(wrapper(f).unpacked, 'partly');
  assert.match(wrapper(f).why, /1 file not unpacked \(encrypted\)/);
});

test('7z SFX: thousands of files are all listed: the archive\'s caps bound them, not the program listing\'s', async () => {
  const n = 2500;
  const files = Array.from({ length: n }, (_, i) => ['f' + i + '.txt', 'x' + i]);
  const f = await analyse(prog(arc(files)).bytes);
  assert.equal(bySource(f, 'sevenz').length, n);
  assert.ok(!(f.incomplete || []).some(x => /listed only in part/.test(x.what)));
  assert.equal(f.exeInfo.contents.counts.sevenz, n);
});

test('7z SFX: an archive 7-Zip would not open (packed streams past its file list) lists nothing, says why, and leaves its bytes to the listing', async () => {
  const d = new Uint8Array(rnd(100, 3));
  const folder = { coders: [{ id: '00', props: '', nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [100], packs: [d], streams: [100], crcs: [null] };
  const a = Buffer.from(S.folderArc([folder], [{ name: 'a.txt' }]));
  // The packed size (after 0x09 in the header) made 127: a header whose
  // CRC holds, as the writer of a hostile file makes it.
  const { body, hdr } = S.split(new Uint8Array(a));
  const h = Buffer.from(hdr);
  const at = h.indexOf(Buffer.from([0x09, 0x64]));
  assert.ok(at > 0);
  h[at + 1] = 0x7F;
  const p = prog(Buffer.from(S.archive([body], h)));
  const f = await analyse(p.bytes);
  assert.equal(wrapper(f).unpacked, 'no');
  assert.match(wrapper(f).why, /no file of its archive was listed/);
  assert.equal(bySource(f, 'sevenz').length, 0);
  assert.ok(medium(f).some(x => /file list is damaged/.test(x.what)));
  // Its packed bytes were not read: listed where they lie.
  assert.ok(bySource(f, 'overlay').some(e => e.offset === p.overlayAt + 32 && e.size === body.length), JSON.stringify(plain(bySource(f, 'overlay').map(e => [e.offset, e.size]))));
  // What was claimed lies inside the file.
  for (const c of f.exeInfo.contents.notListed) if (typeof c.offset === 'number') assert.ok(c.offset + (c.size || 0) <= p.bytes.length, JSON.stringify(c));
});

test('7z SFX: the program cut at every byte of its overlay, and every byte of its archive flipped, never throws and never reads past the file', async () => {
  const p = prog(block('RunProgram="setup.cmd"\n'), arc(FILES));
  const start = p.overlayAt;
  for (let n = start; n <= p.bytes.length; n++) {
    const f = await analyse(p.bytes.subarray(0, n));
    for (const e of bySource(f, 'sevenz')) assert.ok(e.size >= 0);
    await readAll(members(f));
  }
  const aStart = start + block('RunProgram="setup.cmd"\n').length;
  for (let i = aStart; i < p.bytes.length; i++) {
    const b = Buffer.from(p.bytes);
    b[i] ^= 0x5A;
    const f = await analyse(b);
    const got = await readAll(members(f));
    for (const g of got) assert.ok(g.why === '' || ctx.InnerFiles.WHY[g.why] || g.why === 'null', g.path + ': ' + g.why);
  }
});

test('7z SFX: a 7z inside a ZIP the ZIP readers read before the analyser is a file of that ZIP, not what a stub opens', async () => {
  const z = arc(FILES);
  const p = prog(rnd(64, 4), z);
  ctx.window.app = { _archiveBudget: new ctx.ArchiveBudget(), _decodeBudget: new ctx.CodecBudget() };
  let f;
  try {
    f = await new ctx.PeRenderer().analyzeForSecurity(ab(p.bytes), 'setup.exe', { claims: [{ start: p.overlayAt, end: p.bytes.length, by: 'zip', label: 'a ZIP', path: 'x.zip' }] });
  } finally { delete ctx.window.app; }
  assert.equal(wrapper(f), null);
  assert.equal(bySource(f, 'sevenz').length, 0);
});

// ── The archive the stub opens ────────────────────────────────────────────

const INNER = P.pe({}).bytes;   // an inert program: what must reach the scan
// One folder of one file: coder `id` (and props) over `pack`, the file
// `size` bytes (its CRC `crc`).
const oneFolder = (id, props, pack, size, crc, name) => Buffer.from(S.folderArc([{ coders: [{ id, props: props || '', nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [size], packs: [new Uint8Array(pack)], streams: [size], crcs: [crc === undefined ? null : crc] }], [{ name: name || 'a.txt' }]));
const crcOf = (b) => S.crc32(new Uint8Array(b));

test('7z SFX: the archive read is the one the stub opens, the first whose start header CRC holds from the file\'s first byte: one in a resource comes before one past the image', async () => {
  const opened = arc([['run.vbs', 'WScript.Echo "inert"\r\n'], ['payload.exe', INNER]]);
  const decoy = arc([['readme.txt', 'benign readme\r\n']]);
  const rs = P.resources([{ type: 10, names: [{ name: 7, langs: [{ lang: 1033, data: Buffer.concat([Buffer.from('v1.0\0'), opened]) }] }] }]);
  const p = P.pe({ rsrc: rs, overlay: Buffer.concat([block('RunProgram="run.vbs"\n'), decoy]) });
  const f = await analyse(p.bytes);
  const at = p.bytes.indexOf(opened);
  assert.equal(f.exeInfo.sfx7z.archive.offset, at);
  assert.deepEqual(plain(bySource(f, 'sevenz').map(e => e.path)), ['[7z SFX configuration].txt', 'run.vbs', 'payload.exe']);
  const got = await readAll(bySource(f, 'sevenz'));
  assert.equal(sha(got[2].bytes), sha(INNER));
  // The other archive is a file inside it, as any archive a program
  // carries; the resource is not listed again (what is left of it is
  // under 16 bytes).
  const other = bySource(f, 'overlay');
  assert.deepEqual(plain(other.map(e => [e.offset, e.size, e.kindId])), [[p.bytes.length - decoy.length, decoy.length, 'sevenz']]);
  assert.equal(bySource(f, 'resource').length, 0);
  const w = wrapper(f);
  assert.equal(w.unpacked, 'yes');
  assert.equal(w.payload.offset, at);
  assert.match(w.evidence.join(' '), /inside the image.*another 7z archive/);
});

test('7z SFX: one in the image whose file list does not read is still the one the stub opens: nothing of it is said unpacked, and the archive past the image is a file inside it', async () => {
  const broken = Buffer.from(S.plainArc([new Uint8Array(Buffer.from('in the image\n'))], [N(['in-image.txt'])], 1, { badHeaderCrc: true }));
  const good = arc(FILES);
  // In the bytes between two sections that no section maps.
  const rs = P.resources([{ type: 10, names: [{ name: 1, langs: [{ lang: 1033, data: Buffer.from('x') }] }] }]);
  const p = P.pe({ rsrc: rs, gap: Buffer.concat([Buffer.alloc(64), broken, Buffer.alloc(64)]), overlay: good });
  const f = await analyse(p.bytes);
  const w = wrapper(f);
  assert.equal(w.payload.offset, p.bytes.indexOf(broken));
  assert.notEqual(w.unpacked, 'yes');
  assert.match(w.why, /did not read in full/);
  assert.ok(medium(f).some(x => /file list is damaged/.test(x.what)) || (f.externalRefs || []).some(r => /would not open/.test(r.url || '')));
  assert.ok(!bySource(f, 'sevenz').some(e => e.path === 'readme.txt'));
  assert.deepEqual(plain(bySource(f, 'overlay').map(e => [e.offset, e.kindId])), [[p.overlayAt, 'sevenz']]);
});

test('7z SFX: the files of the archive the stub unpacks are not what the program carries: an archive among them is rated by its files\' names, as any archive', async () => {
  const inner = arc([['install.vbs', 'WScript.Echo 1\r\n'], ['payload.exe', INNER]]);
  const z = Buffer.from(S.encode(S.plainArc([new Uint8Array(inner)], [N(['bundle.7z'])], 1)));
  const f = await analyse(prog(z).bytes);
  const m = bySource(f, 'sevenz');
  assert.deepEqual(plain(m.map(e => e.path)), ['bundle.7z']);
  // `carried` (file._loupeCarried in the contents scan) would rate
  // bundle.7z by what its files do only.
  assert.notEqual(m[0].carried, true);
  // What sits past the archive is still the program's.
  const g = await analyse(prog(z, rnd(300, 9)).bytes);
  assert.ok(bySource(g, 'overlay').length === 1 && bySource(g, 'overlay')[0].carried === true);
});

// ── What it claims: what a coder read ─────────────────────────────────────

test('7z SFX: a packed stream longer than its Copy coder reads, a pack no file is read from, an empty file whose pack holds a program: those bytes are listed, and the wrapper says the archive was unpacked in part', async () => {
  const data = Buffer.from('the file, 20 bytes.\n');
  const cases = {
    slack: oneFolder('00', '', Buffer.concat([data, INNER]), data.length, crcOf(data)),
    empty: oneFolder('00', '', INNER, 0, 0),
  };
  {
    // Two packed streams, one folder reading the first.
    const r = [0x06, ...S.num(0), ...S.num(2), 0x09, ...S.num(data.length), ...S.num(INNER.length), 0x00];
    r.push(0x07, 0x0B, ...S.num(1), 0x00, ...S.num(1), 0x01, 0x00, 0x0C, ...S.num(data.length), 0x0A, 0x01);
    r.push(...Buffer.alloc(4).fill(0).map((_, i) => (crcOf(data) >>> (8 * i)) & 0xFF), 0x00, 0x00);
    cases.unused = Buffer.from(S.archive([new Uint8Array(data), new Uint8Array(INNER)], S.header({ main: Uint8Array.from(r), numFiles: 1, records: [N(['e.txt'])] })));
  }
  for (const [name, a] of Object.entries(cases)) {
    const p = prog(block('RunProgram="setup.cmd"\n'), a);
    const f = await analyse(p.bytes);
    const at = p.bytes.lastIndexOf(INNER);
    const own = bySource(f, 'overlay').find(e => e.offset === at);
    assert.ok(own && own.size === INNER.length && own.kindId === 'pe', name + ': ' + JSON.stringify(plain(bySource(f, 'overlay').map(e => [e.offset, e.size, e.kindId]))));
    assert.equal(sha(Buffer.from(await own.read())), sha(INNER), name);
    const w = wrapper(f);
    assert.equal(w.unpacked, 'partly', name);
    assert.match(w.why, /1,024 bytes inside its archive that no coder reads/, name);
  }
});

test('7z SFX: a compressed file list\'s packed stream past where its data ends: those bytes are listed, and 7-Zip\'s header error said', async () => {
  const data = Buffer.from('listed file\r\n');
  const s = S.copyStreams([new Uint8Array(data)]);
  const hdr = Buffer.from(S.header({ main: s.info, numFiles: 1, records: [N(['b.txt'])] }));
  const packed = Buffer.concat([hdr, INNER]);
  const c = crcOf(hdr);
  const r = [0x17, 0x06, ...S.num(s.pack.length), ...S.num(1), 0x09, ...S.num(packed.length), 0x00];
  r.push(0x07, 0x0B, ...S.num(1), 0x00, ...S.num(1), 0x01, 0x00, 0x0C, ...S.num(hdr.length), 0x0A, 0x01);
  r.push(c & 0xFF, (c >>> 8) & 0xFF, (c >>> 16) & 0xFF, (c >>> 24) & 0xFF, 0x00, 0x00);
  const a = Buffer.from(S.archive([s.pack, new Uint8Array(packed)], Uint8Array.from(r)));
  const p = prog(a);
  const f = await analyse(p.bytes);
  assert.deepEqual(plain(bySource(f, 'sevenz').map(e => e.path)), ['b.txt']);
  const own = bySource(f, 'overlay').find(e => e.offset === p.bytes.lastIndexOf(INNER));
  assert.ok(own && own.kindId === 'pe', JSON.stringify(plain(bySource(f, 'overlay').map(e => [e.offset, e.size]))));
  assert.equal(wrapper(f).unpacked, 'partly');
  assert.ok((f.externalRefs || []).some(x => /header error.*past where its data ends/.test(x.url || '')));
});

test('7z SFX: an LZMA stream that ends before its packed stream does: once its folder is read, the bytes it left are said (7-Zip reports a data error); a plain 7z says the same', async () => {
  const data = Buffer.from('lzma file contents, a few bytes\r\n');
  const z = S.lzmaOf(new Uint8Array(data));
  const a = oneFolder('030101', z.props, Buffer.concat([Buffer.from(z.bytes), INNER]), data.length, crcOf(data));
  const f = await analyse(prog(a).bytes);
  assert.deepEqual(medium(f), []);
  const got = await readAll(bySource(f, 'sevenz'));
  assert.equal(got[0].bytes.toString(), data.toString());
  const rows = medium(f).filter(x => /goes on past where its data ends/.test(x.what));
  assert.equal(rows.length, 1, JSON.stringify(plain(f.incomplete)));
  assert.match(rows[0].why, new RegExp('1,024 bytes of its packed data, from byte ' + (32 + z.bytes.length) + ' of the archive'));
  // The same archive on its own; and one whose stream fills its pack says
  // nothing.
  for (const [arcBytes, n] of [[a, 1], [oneFolder('030101', z.props, z.bytes, data.length, crcOf(data)), 0]]) {
    const g = { incomplete: [], externalRefs: [], interestingStrings: [], risk: 'low' };
    const r = ctx.SevenZRenderer.members(new Uint8Array(arcBytes), 'x.7z', g);
    await readAll(r.entries);
    assert.equal(g.incomplete.filter(x => /goes on past where its data ends/.test(x.what)).length, n);
  }
});

// ── Listed once ───────────────────────────────────────────────────────────

test('7z SFX: a configuration block inside a resource is listed once, as the configuration text', async () => {
  const cfg = block('RunProgram="from-resource.cmd"\n');
  const rs = P.resources([{ type: 10, names: [{ name: 101, langs: [{ lang: 1033, data: cfg }] }] }]);
  const p = P.pe({ rsrc: rs, overlay: arc(FILES) });
  const f = await analyse(p.bytes);
  assert.equal(f.exeInfo.sfx7z.config.state, 'config');
  assert.deepEqual(plain(members(f).map(e => [e.path, e.source])), [['[7z SFX configuration].txt', 'sevenz'], ['readme.txt', 'sevenz'], ['setup.cmd', 'sevenz']]);
  assert.ok(f.exeInfo.contents.notListed.some(x => /RCDATA\/101/.test(x.what) && /configuration block/.test(x.why)), JSON.stringify(plain(f.exeInfo.contents.notListed)));
});

// ── What it runs ──────────────────────────────────────────────────────────

test('7z SFX: "Runs after unpacking" is what 7-Zip\'s stub runs: the first pair of each key, its name as written, ExecuteFile before RunProgram; nothing when the block does not parse', async () => {
  const runs = async (body) => {
    const f = await analyse(prog(block(body), arc(FILES)).bytes);
    return { runs: plain(f.exeInfo.sfx7z.config.runs), info: plain(wrapper(f).info.filter(x => x[0] === 'Runs after unpacking')), c: f.exeInfo.sfx7z.config };
  };
  // Another case is another key; the first of a key is the one read, an
  // empty value none.
  let r = await runs('RUNPROGRAM="upper.cmd"\nrunprogram="lower.cmd"\nAutoInstall="a.cmd"\nRunProgram="first.cmd"\nRunProgram="second.cmd"\n');
  assert.deepEqual(r.runs, [['RunProgram', 'first.cmd']]);
  assert.deepEqual(r.info, [['Runs after unpacking', 'RunProgram: first.cmd']]);
  r = await runs('RunProgram=""\nRunProgram="second.cmd"\n');
  assert.deepEqual(r.runs, []);
  assert.deepEqual(r.info, []);
  r = await runs('RunProgram="setup.cmd"\nExecuteFile="tool.exe"\nExecuteParameters="/s"\n');
  assert.deepEqual(r.runs, [['ExecuteFile', 'tool.exe'], ['ExecuteParameters', '/s']]);
  // Pairs before where 7-Zip stops: the stub stops there, and runs and
  // shows nothing.
  r = await runs('Title="t"\nRunProgram="setup.cmd"\nBroken=value\n');
  assert.equal(r.c.parsed, false);
  assert.deepEqual(r.runs, []);
  assert.deepEqual(r.info, []);
  assert.equal(r.c.title, null);
  assert.equal(r.c.pairs.length, 2);
});

test('7z SFX: an encrypted archive is one high row', async () => {
  const d = Buffer.from('secret data 1234');
  const folder = { coders: [{ id: '06f10701', props: '', nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [d.length], packs: [new Uint8Array(d)], streams: [d.length], crcs: [null] };
  const f = await analyse(prog(block('RunProgram="payload.exe"\n'), Buffer.from(S.folderArc([folder], [{ name: 'payload.exe' }]))).bytes);
  const high = (f.externalRefs || []).filter(r => r.severity === 'high');
  assert.equal(high.length, 1, JSON.stringify(plain(high)));
  assert.match(high[0].url || high[0].value, /AES-256/);
});

// ── What it claims: only out of the piece its archive starts in ──────────

// The stub's archive P: a start header, a packed stream that is `pack` (a
// coder `method` declaring `unpack` bytes), its next header.
function packAt(pack, method, unpack) {
  const id = [...Buffer.from(method, 'hex')];
  const r = [0x06, ...S.num(0), ...S.num(1), 0x09, ...S.num(pack.length), 0x00];
  r.push(0x07, 0x0B, ...S.num(1), 0x00, ...S.num(1), id.length, ...id, 0x0C, ...S.num(unpack), 0x00, 0x00);
  return Buffer.from(S.archive([new Uint8Array(pack)], S.header({ main: Uint8Array.from(r), numFiles: 1, records: [N(['a.bin'])] })));
}
// A program whose resource ends the image with `a`'s first 32 bytes (its
// start header); the rest of `a` past the image.
function straddle(a) {
  const rsrcOf = (data) => P.resources([{ type: 10, names: [{ name: 101, langs: [{ lang: 1033, data }] }] }]);
  const head = a.subarray(0, 32);
  const d0 = Buffer.concat([Buffer.from('DATA'), head]);
  const probe = P.pe({ rsrc: rsrcOf(d0) });
  const pad = probe.imageEnd - (probe.bytes.indexOf(Buffer.from('DATA'), probe.rsrcOff) + d0.length);
  const p = P.pe({ rsrc: rsrcOf(Buffer.concat([Buffer.from('DATA'), Buffer.alloc(pad), head])), overlay: a.subarray(32) });
  assert.equal(p.bytes.indexOf(head), p.overlayAt - 32);
  return p;
}
const ARC_Q = arc([['run.vbs', 'WScript.Echo "inert"\r\n'], ['payload.exe', INNER]]);

test('7z SFX: an archive that starts in a resource takes nothing out of the bytes past the image, wherever its packed stream points: the archive there is a file inside it, from its first byte', async () => {
  for (const [name, method] of [['Copy', '00'], ['BCJ', '03030103']]) {
    const p = straddle(packAt(ARC_Q, method, 4));
    const f = await analyse(p.bytes);
    const w = wrapper(f);
    assert.equal(w.payload.offset, p.overlayAt - 32, name);
    assert.deepEqual(plain(bySource(f, 'sevenz').map(e => e.path)), ['a.bin'], name);
    const q = bySource(f, 'overlay').find(e => e.offset === p.overlayAt);
    assert.ok(q && q.kindId === 'sevenz' && q.size === p.bytes.length - p.overlayAt, name + ': ' + JSON.stringify(plain(bySource(f, 'overlay').map(e => [e.offset, e.size, e.kindId]))));
    assert.equal(sha(Buffer.from(await q.read()).subarray(0, ARC_Q.length)), sha(ARC_Q), name);
    assert.match(w.evidence.join(' '), /another 7z archive at byte [\d,]+, where the image ends, .*: a file inside it/, name);
    assert.ok(!f.exeInfo.contents.notListed.some(x => x.offset >= p.overlayAt && /7z self-extractor/.test(x.why)), name);
  }
});

test('7z SFX: an archive whose start header is in one resource takes nothing out of another resource its packed stream points at: that resource is listed whole', async () => {
  for (const [name, method] of [['Copy', '00'], ['BCJ', '03030103']]) {
    // Resource 101 holds the start header, 102 the packed stream (an
    // archive of a script and a program), 103 the next header.
    const build = (packPos, nho, hdrLen) => {
      const id = [...Buffer.from(method, 'hex')];
      const r = [0x06, ...S.num(packPos), ...S.num(1), 0x09, ...S.num(ARC_Q.length), 0x00, 0x07, 0x0B, ...S.num(1), 0x00, ...S.num(1), id.length, ...id, 0x0C, ...S.num(4), 0x00, 0x00];
      const hdr = Buffer.from(S.header({ main: Uint8Array.from(r), numFiles: 1, records: [N(['p.bin'])] }));
      const st = Buffer.alloc(32);
      Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4]).copy(st);
      st.writeBigUInt64LE(BigInt(nho), 12); st.writeBigUInt64LE(BigInt(hdrLen || hdr.length), 20); st.writeUInt32LE(S.crc32(new Uint8Array(hdr)), 28);
      st.writeUInt32LE(S.crc32(new Uint8Array(st.subarray(12, 32))), 8);
      const rs = P.resources([{ type: 10, names: [{ name: 101, langs: [{ lang: 1033, data: Buffer.concat([Buffer.from('TEXT'), st]) }] }, { name: 102, langs: [{ lang: 1033, data: ARC_Q }] }, { name: 103, langs: [{ lang: 1033, data: Buffer.concat([hdr, Buffer.from('ENDTEXT')]) }] }] }]);
      return { p: P.pe({ rsrc: rs, overlay: arc([['readme.txt', 'hello\r\n']]) }), st, hdr };
    };
    let b = build(0x1000, 0);
    const at = b.p.bytes.indexOf(b.st.subarray(0, 8));
    const r2 = b.p.bytes.indexOf(ARC_Q);
    const h3 = b.p.bytes.indexOf(b.hdr);
    b = build(r2 - (at + 32), h3 - (at + 32));
    assert.equal(b.p.bytes.indexOf(ARC_Q), r2, name);
    assert.equal(b.p.bytes.indexOf(b.hdr), h3, name);
    const f = await analyse(b.p.bytes);
    assert.equal(wrapper(f).payload.offset, at, name);
    assert.deepEqual(plain(bySource(f, 'sevenz').map(e => e.path)), ['p.bin'], name);
    const r = bySource(f, 'resource').find(e => e.offset === r2);
    assert.ok(r && r.size === ARC_Q.length && r.kindId === 'sevenz', name + ': ' + JSON.stringify(plain(bySource(f, 'resource').map(e => [e.path, e.offset, e.size, e.kindId]))));
  }
});

// ── What it claims: what each coder is known to read ──────────────────────

test('7z SFX: a filter reads as many bytes as it gives: a program after a BCJ or ARM64 coder\'s data in its packed stream is listed, and the wrapper says the archive was unpacked in part', async () => {
  const data = Buffer.from('the file, some bytes of text.\r\n');
  for (const [name, id] of [['BCJ', '03030103'], ['ARM64', '0a']]) {
    const p = prog(block('RunProgram="setup.cmd"\n'), oneFolder(id, '', Buffer.concat([data, INNER]), data.length, crcOf(data)));
    const f = await analyse(p.bytes);
    const at = p.bytes.lastIndexOf(INNER);
    const own = bySource(f, 'overlay').find(e => e.offset === at);
    assert.ok(own && own.size === INNER.length && own.kindId === 'pe', name + ': ' + JSON.stringify(plain(bySource(f, 'overlay').map(e => [e.offset, e.size, e.kindId]))));
    const got = await readAll(bySource(f, 'sevenz'));
    assert.equal(got[1].bytes.toString(), data.toString(), name);
    const w = wrapper(f);
    assert.equal(w.unpacked, 'partly', name);
    assert.match(w.why, /1,024 bytes inside its archive that no coder reads/, name);
    // 7-Zip unpacks it without an error: no row.
    assert.deepEqual(plain(medium(f)), [], name);
  }
});

test('7z SFX: a Deflate stream that ends before its packed stream does: once its folder is read, the bytes it left are said; a plain 7z says the same, and one whose stream fills its pack says nothing', async () => {
  const data = Buffer.from('deflated file contents, a few bytes of text\r\n'.repeat(4));
  const d = require('node:zlib').deflateRawSync(data);
  const a = oneFolder('040108', '', Buffer.concat([d, INNER]), data.length, crcOf(data));
  const f = await analyse(prog(block('RunProgram="setup.cmd"\n'), a).bytes);
  assert.equal(wrapper(f).unpacked, 'yes');
  assert.match(wrapper(f).why, /bytes past where a compressed stream's data ends are said when the contents scan reads that stream to its end/);
  const got = await readAll(bySource(f, 'sevenz'));
  assert.equal(got[1].bytes.toString(), data.toString());
  const rows = medium(f).filter(x => /goes on past where its data ends/.test(x.what));
  assert.equal(rows.length, 1, JSON.stringify(plain(f.incomplete)));
  assert.match(rows[0].why, new RegExp('1,024 bytes of its packed data, from byte ' + (32 + d.length) + ' of the archive'));
  for (const [arcBytes, n] of [[a, 1], [oneFolder('040108', '', d, data.length, crcOf(data)), 0]]) {
    const g = { incomplete: [], externalRefs: [], interestingStrings: [], risk: 'low' };
    const r = ctx.SevenZRenderer.members(new Uint8Array(arcBytes), 'x.7z', g);
    await readAll(r.entries);
    assert.equal(g.incomplete.filter(x => /goes on past where its data ends/.test(x.what)).length, n);
  }
});

// ── The end of a folder ───────────────────────────────────────────────────

test('7z SFX: the end of a folder is checked when its last stream is reached, also when that stream is empty: bytes after an LZMA stream\'s end are said', async () => {
  const data = new Uint8Array(Buffer.from('the file, some bytes of text.\r\n'));
  const z = S.lzmaOf(data);
  const folder = (streams, crcs) => ({ coders: [{ id: '030101', props: z.props, nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [data.length], packs: [S.cat([z.bytes, INNER])], streams, crcs });
  // The empty file last, then first (its file with bytes is then the
  // folder's last stream).
  for (const [streams, crcs, names] of [[[data.length, 0], [S.crc32(data), 0], ['a.txt', 'z.txt']], [[0, data.length], [0, S.crc32(data)], ['z.txt', 'a.txt']]]) {
    const a = Buffer.from(S.folderArc([folder(streams, crcs)], names.map(name => ({ name }))));
    const f = await analyse(prog(block('RunProgram="setup.cmd"\n'), a).bytes);
    // The contents scan reads the file with bytes; an empty one has
    // nothing to read.
    const got = await readAll(bySource(f, 'sevenz').filter(e => e.size > 0));
    assert.equal(got.length, 2, names.join());
    const rows = medium(f).filter(x => /goes on past where its data ends/.test(x.what));
    assert.equal(rows.length, 1, names.join() + ': ' + JSON.stringify(plain(f.incomplete)));
    assert.match(rows[0].why, /a\.txt is the last file with data in its folder; 1,024 bytes/);
    const g = { incomplete: [], externalRefs: [], interestingStrings: [], risk: 'low' };
    const r = ctx.SevenZRenderer.members(new Uint8Array(a), 'x.7z', g);
    await readAll(r.entries.filter(e => e.size > 0));
    assert.equal(g.incomplete.filter(x => /goes on past where its data ends/.test(x.what)).length, 1, names.join());
  }
});

// ── What "Unpacked: yes" says ─────────────────────────────────────────────

test('7z SFX: "Unpacked: yes" says what is known when it is written: that bytes past a compressed stream\'s end are said when it is read, only where one is; never where a row of the reading already says otherwise', async () => {
  // A Copy archive: nothing is found later.
  const f = await analyse(prog(arc(FILES)).bytes);
  assert.equal(wrapper(f).unpacked, 'yes');
  assert.doesNotMatch(wrapper(f).why, /compressed stream/);
  // An LZMA one: what its end will say.
  const data = Buffer.from('lzma file contents\r\n');
  const z = S.lzmaOf(new Uint8Array(data));
  const g = await analyse(prog(oneFolder('030101', z.props, z.bytes, data.length, crcOf(data))).bytes);
  assert.equal(wrapper(g).unpacked, 'yes');
  assert.match(wrapper(g).why, /said when the contents scan reads that stream to its end/);
  // A row its reading said already.
  const info = plain(g.exeInfo.sfx7z);
  assert.equal(SevenZSfx.unpacked(info, []).unpacked, 'yes');
  const u = SevenZSfx.unpacked(info, ['the 7-Zip archive\'s file list could not be read in full']);
  assert.equal(u.unpacked, 'partly');
  assert.match(u.why, /its reader says: the 7-Zip archive's file list could not be read in full/);
});

test('7z SFX (hostile): a Deflate stream that does not end where its declared size does is said; one whose end lies in the next step of input is found there and says nothing', async () => {
  const zlib = require('node:zlib');
  const data = Buffer.from('deflated file contents, a few bytes of text\r\n'.repeat(4));
  const said = async (pack, size, crc) => {
    const g = { incomplete: [], externalRefs: [], interestingStrings: [], risk: 'low' };
    const r = ctx.SevenZRenderer.members(new Uint8Array(oneFolder('040108', '', pack, size, crc)), 'x.7z', g);
    const got = await readAll(r.entries);
    return { rows: g.incomplete.filter(x => /goes on past where its data ends/.test(x.what)), got };
  };
  // No final block (a sync flush), then a program: where the data ends is
  // not known, and that is said.
  const open = zlib.deflateRawSync(data, { finishFlush: zlib.constants.Z_SYNC_FLUSH });
  let s = await said(Buffer.concat([open, INNER]), data.length, crcOf(data));
  assert.equal(s.got[0].bytes.toString(), data.toString());
  assert.equal(s.rows.length, 1);
  // Output handed out a 64 KiB chunk at a time whose last byte comes from
  // the last byte of a 4 KiB step of input (empty stored blocks in front
  // put it there), the final block in the next step: the end is found
  // there, and nothing said; with a program after it, its bytes are
  // counted from there.
  const st = (fin, d) => { const h = Buffer.alloc(5); h[0] = fin ? 1 : 0; h.writeUInt16LE(d.length, 1); h.writeUInt16LE(d.length ^ 0xFFFF, 3); return Buffer.concat([h, d]); };
  const body = rnd(65536, 7);
  const stored = Buffer.concat([...Array.from({ length: 4094 }, () => st(0, Buffer.alloc(0))), st(0, body.subarray(0, 65535)), st(0, body.subarray(65535)), st(1, Buffer.alloc(0))]);
  assert.equal(stored.length - 6, 21 * 4096 - 1);
  assert.equal(sha(zlib.inflateRawSync(stored)), sha(body));
  s = await said(stored, body.length, crcOf(body));
  assert.equal(sha(s.got[0].bytes), sha(body));
  assert.equal(s.rows.length, 0, JSON.stringify(plain(s.rows)));
  s = await said(Buffer.concat([stored, INNER]), body.length, crcOf(body));
  assert.equal(s.rows.length, 1);
  assert.match(s.rows[0].why, new RegExp('1,024 bytes of its packed data, from byte ' + (32 + stored.length).toLocaleString('en-US') + ' of the archive'));
});
