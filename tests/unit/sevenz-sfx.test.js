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

test('7z SFX: what the stub does not unpack is listed — bytes between the block and the archive, a second archive after it', async () => {
  const mid = rnd(64, 2);
  const second = arc([['other.txt', 'second archive\n']]);
  const p = prog(block('RunProgram="setup.cmd"\n'), mid, arc(FILES), second);
  const f = await analyse(p.bytes);
  assert.equal(f.exeInfo.sfx7z.apart, undefined);
  const own = bySource(f, 'overlay');
  const cfgLen = block('RunProgram="setup.cmd"\n').length;
  const pieces = own.map(e => [e.offset, e.size]).sort((a, b) => a[0] - b[0]);
  assert.deepEqual(plain(pieces), [[p.overlayAt + cfgLen, 64], [p.bytes.length - second.length, second.length]]);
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

test('7z SFX: what it read is taken out of the listing only where the piece the archive starts in begins with its block or its start header: bytes in front leave the listing as it is without the reader, its files beside it', async () => {
  const junk = rnd(300, 1), mid = rnd(64, 2);
  const second = arc([['other.txt', 'second archive\n']]);
  const p = prog(junk, block('RunProgram="setup.cmd"\n'), mid, arc(FILES), second);
  const f = await analyse(p.bytes);
  assert.equal(f.exeInfo.sfx7z.apart, true);
  // The overlay is one piece, from its first byte, as without the reader.
  assert.deepEqual(plain(bySource(f, 'overlay').map(e => [e.offset, e.size])), [[p.overlayAt, p.bytes.length - p.overlayAt]]);
  assert.deepEqual(plain(bySource(f, 'sevenz').map(e => e.path)), ['[7z SFX configuration].txt', 'readme.txt', 'setup.cmd']);
  const w = wrapper(f);
  assert.equal(w.unpacked, 'yes');
  assert.match(w.why, /the program's listing is left as it is without this reader/);
  assert.ok(!f.exeInfo.contents.notListed.some(x => /7z self-extractor/.test(x.why)), JSON.stringify(plain(f.exeInfo.contents.notListed)));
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

test('7z SFX: the archive read is the one the stub opens, the first whose start header CRC holds from the file\'s first byte: one in a resource comes before one past the image, and the listing is left as it is without the reader', async () => {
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
  // No piece of the listing starts at the archive (the resource, small
  // and with no magic, is not one): what the reader read is not taken out
  // of the listing, which is what it is without the reader (the overlay
  // one piece from the block).
  assert.equal(f.exeInfo.sfx7z.apart, true);
  assert.deepEqual(plain(bySource(f, 'overlay').map(e => [e.offset, e.size])), [[p.overlayAt, p.bytes.length - p.overlayAt]]);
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

test('7z SFX: one in the image whose file list lies past the end of the file: the wrapper says the reader did not read it, not that there is no reader', async () => {
  // A start header whose CRC holds, its file list 1 MB on.
  const start = Buffer.alloc(20);
  start.writeBigUInt64LE(1000000n, 0);
  start.writeBigUInt64LE(64n, 8);
  const sh = Buffer.concat([Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4]), Buffer.alloc(4), start]);
  sh.writeUInt32LE(crcOf(start), 8);
  // Inside a resource, after some text: no file the program lists starts
  // with it.
  const rs = P.resources([{ type: 10, names: [{ name: 1, langs: [{ lang: 1033, data: Buffer.concat([Buffer.from('some text first\r\n'), sh]) }] }] }]);
  const p = P.pe({ rsrc: rs, overlay: arc(FILES) });
  const f = await analyse(p.bytes);
  const w = wrapper(f);
  assert.equal(w.payload.offset, p.bytes.indexOf(sh));
  assert.equal(w.unpacked, 'no', JSON.stringify(plain(w)));
  assert.match(w.why, /^the 7z self-extractor reader did not read its archive \(End-header out of bounds/);
  assert.doesNotMatch(w.why, /reader yet/);
  assert.ok(medium(f).some(x => /could not be read/.test(x.what)), JSON.stringify(plain(f.incomplete)));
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
    // Its file read: a Copy coder with bytes of its pack left is not done
    // (an empty file has nothing to read, a pack no folder reads no coder).
    await readAll(bySource(f, 'sevenz').filter(e => e.size > 0));
    const rows = medium(f).filter(x => /goes on past where its data ends/.test(x.what));
    assert.equal(rows.length, name === 'slack' ? 1 : 0, name + ': ' + JSON.stringify(plain(f.incomplete)));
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

test('7z SFX: a configuration block inside a resource, its archive past the image: taking the block out would drop the resource, so nothing is taken out; the listing is as without the reader, the block\'s text and the files beside it', async () => {
  const cfg = block('RunProgram="from-resource.cmd"\n');
  const rs = P.resources([{ type: 10, names: [{ name: 101, langs: [{ lang: 1033, data: cfg }] }] }]);
  const a = arc(FILES);
  const p = P.pe({ rsrc: rs, overlay: a });
  const f = await analyse(p.bytes);
  assert.equal(f.exeInfo.sfx7z.config.state, 'config');
  assert.equal(f.exeInfo.sfx7z.apart, true);
  assert.deepEqual(plain(members(f).map(e => [e.path, e.source])), [['[7z SFX configuration].txt', 'sevenz'], ['[resource] RCDATA/101', 'resource'], ['[overlay]', 'overlay'], ['readme.txt', 'sevenz'], ['setup.cmd', 'sevenz']]);
  assert.equal(bySource(f, 'overlay')[0].size, a.length);
  assert.ok(!f.exeInfo.contents.notListed.some(x => /7z self-extractor/.test(x.why)), JSON.stringify(plain(f.exeInfo.contents.notListed)));
  // Block and archive both past the image: taken out, the block once.
  const g = await analyse(P.pe({ overlay: Buffer.concat([cfg, a]) }).bytes);
  assert.equal(g.exeInfo.sfx7z.apart, undefined);
  assert.deepEqual(plain(members(g).map(e => [e.path, e.source])), [['[7z SFX configuration].txt', 'sevenz'], ['readme.txt', 'sevenz'], ['setup.cmd', 'sevenz']]);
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

// ── What it claims: all together, or not at all ──────────────────────────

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

test('7z SFX: an archive whose start header ends a resource takes nothing out of the bytes past the image, where its packed stream lies: the archive there is a file inside it, from its first byte', async () => {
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

test('7z SFX: an archive whose start header lies inside one resource takes nothing out of another resource its packed stream points at: that resource is listed whole', async () => {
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

// A start header at `at` in `buf` for a next header `hdr` written at
// `nhAt` (both offsets in `buf`); writes both.
function placeArchive(buf, at, nhAt, hdr) {
  Buffer.from(hdr).copy(buf, nhAt);
  const st = Buffer.alloc(20);
  st.writeBigUInt64LE(BigInt(nhAt - (at + 32)), 0);
  st.writeBigUInt64LE(BigInt(hdr.length), 8);
  st.writeUInt32LE(S.crc32(new Uint8Array(hdr)), 16);
  const sig = Buffer.concat([Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4]), Buffer.alloc(4), st]);
  sig.writeUInt32LE(S.crc32(new Uint8Array(st)), 8);
  sig.copy(buf, at);
}
// The next header of one file `a.bin` in one folder: a pack of `packSize`
// bytes at `packPos` (from the start header's end), coder `method`, the
// file `unpack` bytes with CRC `crc`.
function oneHeader(packPos, packSize, method, unpack, crc) {
  const id = [...Buffer.from(method, 'hex')];
  const r = [0x06, ...S.num(packPos), ...S.num(1), 0x09, ...S.num(packSize), 0x00];
  r.push(0x07, 0x0B, ...S.num(1), 0x00, ...S.num(1), id.length, ...id, 0x0C, ...S.num(unpack));
  r.push(0x0A, 0x01, crc & 0xFF, (crc >>> 8) & 0xFF, (crc >>> 16) & 0xFF, (crc >>> 24) & 0xFF, 0x00, 0x00);
  return Buffer.from(S.header({ main: Uint8Array.from(r), numFiles: 1, records: [N(['a.bin'])] }));
}
const ARC_PAST = arc([['past.txt', 'benign text file\r\n']]);

test('7z SFX (hostile): two resources that overlap, the archive the stub opens at the head of one and its packed stream over the head of the other: nothing is taken out, and the other is listed whole', async () => {
  // Resource 101 = [start header][16 bytes][first `cover` bytes of Q];
  // resource 102, larger, starts at Q and holds it and the next header.
  for (const [cover, method] of [[40, '00'], [40, '03030103'], [1, '00'], [8, '03030103']]) {
    const name = method + '/' + cover;
    const k = 48;
    const len = oneHeader(0, k + cover - 32, method, k + cover - 32, 0).length;
    const blob = Buffer.alloc(k + ARC_Q.length + len + 8);
    blob.fill(0x41, 32, k);
    ARC_Q.copy(blob, k);
    const packSize = k + cover - 32;
    placeArchive(blob, 0, k + ARC_Q.length, oneHeader(0, packSize, method, packSize, S.crc32(new Uint8Array(blob.subarray(32, 32 + packSize)))));
    const L1 = k + cover, L2 = blob.length - k;
    const tree = (rva) => [{ type: 10, names: [{ name: 101, langs: [{ lang: 1033, data: blob, size: L1 }] }, { name: 102, langs: [{ lang: 1033, data: Buffer.alloc(0), rva: rva + k, size: L2 }] }] }];
    const probe = P.pe({ rsrc: P.resources(tree(0)), overlay: ARC_PAST });
    const off = probe.bytes.indexOf(blob.subarray(0, 32));
    const p = P.pe({ rsrc: P.resources(tree(probe.rsrcRva + (off - probe.rsrcOff))), overlay: ARC_PAST });
    assert.equal(p.bytes.indexOf(blob.subarray(0, 32)), off, name);
    const f = await analyse(p.bytes);
    assert.equal(wrapper(f).payload.offset, off, name);
    assert.deepEqual(plain(bySource(f, 'sevenz').map(e => e.path)), ['a.bin'], name);
    const q = bySource(f, 'resource').find(e => e.offset === off + k);
    assert.ok(q && q.size === L2 && q.kindId === 'sevenz', name + ': ' + JSON.stringify(plain(bySource(f, 'resource').map(e => [e.path, e.offset, e.size, e.kindId]))));
    assert.equal(f.exeInfo.sfx7z.apart, true, name);
    assert.equal(sha(Buffer.from(await q.read()).subarray(0, ARC_Q.length)), sha(ARC_Q), name);
  }
});

test('7z SFX (hostile): a certificate entry inside the archive\'s packed stream: the data after the signature, a piece of its own, is still listed', async () => {
  // Overlay = [start header][pack: 16 bytes, the certificate entry's
  // header, a signature, Q][next header, inside the entry]; the
  // certificate table is that entry, to the end of the file.
  for (const method of ['00', '03030103']) {
    const sig = P.realSignature();
    const hdr0 = oneHeader(0, 1 << 16, method, 1 << 16, 0);
    const cert = P.winCert(Buffer.concat([sig, ARC_Q, Buffer.alloc(hdr0.length)]));
    const lead = 16;
    const packLen = lead + 8 + sig.length + ARC_Q.length;
    const ov = Buffer.alloc(32 + lead + cert.length);
    ov.fill(0x41, 32, 32 + lead);
    cert.copy(ov, 32 + lead);
    placeArchive(ov, 0, 32 + packLen, oneHeader(0, packLen, method, packLen, S.crc32(new Uint8Array(ov.subarray(32, 32 + packLen)))));
    const pe = P.pe({ overlay: ov });
    const b = Buffer.from(pe.bytes);
    const dd = 0x40 + 4 + 20 + 96;
    b.writeUInt32LE(pe.overlayAt + 32 + lead, dd + 4 * 8);
    b.writeUInt32LE(cert.length, dd + 4 * 8 + 4);
    const f = await analyse(b);
    const at = b.indexOf(ARC_Q);
    const q = members(f).find(e => e.offset === at && e.source === 'overlay');
    assert.ok(q && q.kindId === 'sevenz', method + ': ' + JSON.stringify(plain(members(f).map(e => [e.path, e.offset, e.size, e.kindId]))));
    assert.equal(f.exeInfo.sfx7z.apart, true, method);
  }
});

test('7z SFX (hostile): the configuration block inside an archive another resource holds: that resource is listed whole, the block\'s text beside it', async () => {
  const cfg = Buffer.from(';!@Install@!UTF-8!\r\nTitle="setup"\r\nRunProgram="past.txt"\r\n;!@InstallEnd@!\r\n');
  const first = arc([['first.txt', 'first file text\r\n']]);
  // Stored, so the block's bytes are in the program as they are.
  const s = S.copyStreams([new Uint8Array(ARC_Q), new Uint8Array(cfg)]);
  const holder = Buffer.from(S.archive([s.pack], S.header({ main: s.info, numFiles: 2, records: [N(['bundle.7z', 'setup.cfg'])] })));
  const rs = P.resources([{ type: 10, names: [{ name: 101, langs: [{ lang: 1033, data: first }] }, { name: 102, langs: [{ lang: 1033, data: holder }] }] }]);
  const p = P.pe({ rsrc: rs, overlay: ARC_PAST });
  const f = await analyse(p.bytes);
  assert.equal(f.exeInfo.sfx7z.config.state, 'config');
  assert.equal(wrapper(f).payload.offset, p.bytes.indexOf(first));
  const r = bySource(f, 'resource').find(e => e.offset === p.bytes.indexOf(holder));
  assert.ok(r && r.size === holder.length && r.kindId === 'sevenz', JSON.stringify(plain(bySource(f, 'resource').map(e => [e.path, e.offset, e.size, e.kindId]))));
  assert.equal(f.exeInfo.sfx7z.apart, true);
  assert.deepEqual(plain(bySource(f, 'sevenz').map(e => e.path)), ['[7z SFX configuration].txt', 'first.txt']);
  // Without the block the claims fit (the archive's resource is all it
  // read), and are taken out.
  const g = await analyse(P.pe({ rsrc: P.resources([{ type: 10, names: [{ name: 101, langs: [{ lang: 1033, data: first }] }] }]), overlay: ARC_PAST }).bytes);
  assert.equal(g.exeInfo.sfx7z.apart, undefined);
  assert.equal(bySource(g, 'resource').length, 0);
});

// ── What it claims: what each coder is known to read ──────────────────────

test('7z SFX: a filter reads as many bytes as it gives: a program after a BCJ or ARM64 coder\'s data in its packed stream is listed, the wrapper says the archive was unpacked in part, and reading it says the coder is not done at its declared size', async () => {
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
    // Read to its declared size, the coder is not done: it has bytes of
    // its pack left, and gives them.
    const rows = medium(f).filter(x => /goes on past where its data ends/.test(x.what));
    assert.equal(rows.length, 1, name + ': ' + JSON.stringify(plain(f.incomplete)));
    assert.match(rows[0].why, /1,024 bytes of its packed data, from byte 63 of the archive, follow where its data ends; its coders give data past its folder's declared size/, name);
    // 7-Zip reads a filter to its declared size and reports nothing.
    assert.match(rows[0].what, /\(7-Zip does not report it\)$/, name);
  }
  // Under Copy, the same bytes are 7-Zip's error ("There are some data
  // after the end of the payload data").
  const r = await endRows(oneFolder('00', '', Buffer.concat([data, INNER]), data.length, crcOf(data)));
  assert.equal(r.rows.length, 1);
  assert.match(r.rows[0].what, /\(7-Zip reports an error\)$/);
});

test('7z SFX: a Deflate stream that ends before its packed stream does: once its folder is read, the bytes it left are said; a plain 7z says the same, and one whose stream fills its pack says nothing', async () => {
  const data = Buffer.from('deflated file contents, a few bytes of text\r\n'.repeat(4));
  const d = require('node:zlib').deflateRawSync(data);
  const a = oneFolder('040108', '', Buffer.concat([d, INNER]), data.length, crcOf(data));
  const f = await analyse(prog(block('RunProgram="setup.cmd"\n'), a).bytes);
  assert.equal(wrapper(f).unpacked, 'yes');
  assert.match(wrapper(f).why, /a compressed stream that does not end where the archive says \(bytes left in its packed stream, or data past its declared size\) is said when the contents scan reads it to its end/);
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

// ── At a folder's declared size, its coders are done ─────────────────────

const BZ = require('../helpers/bzip2-craft.js');
// A Deflate stored block (`fin`: the final one).
const stored = (d, fin) => { const h = Buffer.alloc(5); h[0] = fin ? 1 : 0; h.writeUInt16LE(d.length, 1); h.writeUInt16LE(d.length ^ 0xFFFF, 3); return Buffer.concat([h, Buffer.from(d)]); };
// LZMA2 stored chunks, then its end byte.
const lz2 = (parts) => Buffer.concat(parts.map((d, i) => Buffer.concat([Buffer.from([i ? 2 : 1, (d.length - 1) >> 8, (d.length - 1) & 0xFF]), Buffer.from(d)])).concat([Buffer.from([0])]));
// The rows a plain 7z of one folder says once its file is read.
async function endRows(arcBytes, budget) {
  const g = { incomplete: [], externalRefs: [], interestingStrings: [], risk: 'low' };
  ctx.window.app = { _archiveBudget: new ctx.ArchiveBudget(), _decodeBudget: budget || new ctx.CodecBudget() };
  try {
    const r = ctx.SevenZRenderer.members(new Uint8Array(arcBytes), 'x.7z', g);
    const got = await readAll(r.entries);
    return { rows: g.incomplete.filter(x => /goes on past where its data ends|unpacked only in part/.test(x.what)), got };
  } finally { delete ctx.window.app; }
}
const A1 = Buffer.from('the file, some bytes of text.\r\n');
// Each coder: a stream whose data goes on past the size the archive
// declares for it (holding a program), and one that ends there.
const PAST = {
  'Deflate, stored blocks': ['040108', '', Buffer.concat([stored(A1), stored(INNER), stored(Buffer.alloc(0), true)]), Buffer.concat([stored(A1, true)])],
  'Deflate, its final block the program': ['040108', '', Buffer.concat([stored(A1), stored(INNER, true)]), Buffer.concat([stored(A1), stored(Buffer.alloc(0), true)])],
  'Deflate, the program in the next step of input': ['040108', '', Buffer.concat([stored(A1), stored(Buffer.alloc(4000, 0x41)), stored(INNER), stored(Buffer.alloc(0), true)]), require('node:zlib').deflateRawSync(A1)],
  'LZMA2, chunks': ['21', [16], lz2([A1, INNER]), lz2([A1])],
  'LZMA2, one chunk': ['21', [16], lz2([Buffer.concat([A1, INNER])]), lz2([A1.subarray(0, 10), A1.subarray(10)])],
  'LZMA': ['030101', null, null, null],
  'BZip2': ['040202', '', Buffer.from(BZ.stream({ blocks: [{ data: [...Buffer.concat([A1, INNER])] }] })), Buffer.from(BZ.stream({ blocks: [{ data: [...A1] }] }))],
  'Copy': ['00', '', Buffer.concat([A1, INNER]), A1],
};
{
  const z = S.lzmaOf(new Uint8Array(Buffer.concat([A1, INNER])));
  const y = S.lzmaOf(new Uint8Array(A1));
  PAST.LZMA = ['030101', z.props, Buffer.from(z.bytes), Buffer.from(y.bytes)];
  assert.deepEqual(Buffer.from(y.props), Buffer.from(z.props));
}

test('7z: at a folder\'s declared size each coder must be done: a Deflate, LZMA, LZMA2, BZip2 or Copy stream whose data goes on past it is said once its file is read; one that ends there says nothing', async () => {
  for (const [name, [id, props, past, exact]] of Object.entries(PAST)) {
    const crc = crcOf(A1);
    let r = await endRows(oneFolder(id, props, past, A1.length, crc));
    assert.equal(r.got[0].bytes.toString(), A1.toString(), name);
    assert.equal(r.rows.length, 1, name + ': ' + JSON.stringify(plain(r.rows)));
    assert.equal(r.rows[0].severity, 'medium', name);
    assert.match(r.rows[0].why, /^a\.txt is the last file with data in its folder; /, name);
    r = await endRows(oneFolder(id, props, exact, A1.length, crc));
    assert.equal(r.got[0].bytes.toString(), A1.toString(), name);
    assert.deepEqual(plain(r.rows), [], name);
  }
});

// Archives 7-Zip 26 wrote (scripts/misc/generate_7z_end_vectors.py).
const V = require('../helpers/codec-vectors.js');
const SOUND = ['7z-end-methods.7z', '7z-end-bcj2-lzma.7z', '7z-end-bcj2-lzma-eos.7z', '7z-end-bcj2-mixed.7z', '7z-end-mx9-program.7z'];
// A 7z number at b[i]: [value, next].
function num7z(b, i) {
  const f = b[i];
  let n = 0;
  while (n < 8 && (f & (0x80 >> n))) n++;
  let v = 0;
  for (let j = 0; j < n; j++) v += b[i + 1 + j] * 2 ** (8 * j);
  if (n < 8) v += (f & ((0x80 >> n) - 1)) * 2 ** (8 * n);
  return [v, i + 1 + n];
}
// The packed streams of an archive whose header is not compressed, and
// the archive with stream k replaced by `bytes` (its size and the CRCs
// written again).
function packsOf(a) {
  const b = Buffer.from(a);
  const off = Number(b.readBigUInt64LE(12)), size = Number(b.readBigUInt64LE(20));
  const h = b.subarray(32 + off, 32 + off + size);
  assert.deepEqual([...h.subarray(0, 3)], [1, 4, 6], 'a plain header with its packed streams first');
  let [pos, i] = num7z(h, 3);
  let n;
  [n, i] = num7z(h, i);
  assert.equal(h[i++], 9);
  const packs = [];
  for (let k = 0, at = 32 + pos; k < n; k++) {
    const [s, j] = num7z(h, i);
    packs.push({ at, size: s, field: [i, j], bytes: b.subarray(at, at + s) });
    at += s;
    i = j;
  }
  return { b, off, h, packs };
}
function setPack(a, k, bytes) {
  const { b, off, h, packs } = packsOf(a);
  const p = packs[k];
  const hdr = Buffer.concat([h.subarray(0, p.field[0]), Buffer.from(V.num(bytes.length)), h.subarray(p.field[1])]);
  const data = Buffer.concat([b.subarray(32, p.at), Buffer.from(bytes), b.subarray(p.at + p.size, 32 + off)]);
  const out = Buffer.concat([b.subarray(0, 32), data, hdr]);
  out.writeBigUInt64LE(BigInt(data.length), 12);
  out.writeBigUInt64LE(BigInt(hdr.length), 20);
  out.writeUInt32LE(V.crc32(hdr), 28);
  out.writeUInt32LE(V.crc32(out.subarray(12, 32)), 8);
  return out;
}
const BCJ2_TEXT = 'A text file with no call or jump opcode in it, for BCJ2.\r\n';

test('7z: archives 7-Zip writes say nothing at their folders\' ends: every method and filter, a solid folder with empty first and last files, BCJ2 whose empty CALL and JUMP streams are LZMA (with and without end markers), LZMA2, BZip2 or Deflate, and -mx=9 on a program', async () => {
  for (const name of SOUND) {
    const r = await endRows(V.bytesOf(name));
    assert.deepEqual(plain(r.rows), [], name);
    for (const e of r.got) {
      if (/PPMd/.test(e.path)) { assert.equal(e.why, 'unsupported', name); continue; }
      assert.ok(e.bytes && e.why === '', name + ': ' + e.path + ' ' + e.why);
    }
  }
  const r = await endRows(V.bytesOf('7z-end-bcj2-lzma.7z'));
  assert.equal(r.got[0].bytes.toString(), BCJ2_TEXT);
  // As a program, the finding's shape: 7-Zip's -mx=9 on a program, after a
  // configuration block.
  for (const name of ['7z-end-mx9-program.7z', '7z-end-bcj2-lzma.7z']) {
    const f = await analyse(prog(block('RunProgram="setup.cmd"\n'), V.bytesOf(name)).bytes);
    assert.equal(wrapper(f).unpacked, 'yes', name);
    await readAll(bySource(f, 'sevenz'));
    assert.deepEqual(plain(medium(f)), [], name);
  }
});

test('7z (hostile): an empty LZMA stream in a BCJ2 folder is read as 7-Zip reads it: its five bytes, or its end marker, and nothing else; every change 7-Zip calls a data error is said, and the file still comes out', async () => {
  const lz = V.bytesOf('7z-end-bcj2-lzma.7z');
  const eos = V.bytesOf('7z-end-bcj2-lzma-eos.7z');
  // Streams 2 and 3 are the LZMA coders of BCJ2's CALL and JUMP streams
  // (stream 1, BCJ2's own range coder, is 5 bytes in both).
  assert.deepEqual(packsOf(lz).packs.slice(1).map(p => [...p.bytes]), [[0, 0, 0, 0, 0], [0, 0, 0, 0, 0], [0, 0, 0, 0, 0]]);
  const marker = [...packsOf(eos).packs[2].bytes];
  assert.deepEqual(packsOf(eos).packs.slice(1).map(p => p.size), [5, 10, 10]);
  // [archive, stream, its bytes, what 7-Zip 26 `7z t` says: a row or not]
  const cases = [];
  for (const k of [2, 3]) {
    cases.push([lz, k, [0, 0, 0, 0, 0], false], [lz, k, [1, 0, 0, 0, 0], true], [lz, k, [0, 0xFF, 0xFF, 0xFF, 0xFF], true],
      [lz, k, [0, 0, 0, 0, 1], true], [lz, k, [0, 0xFF, 0xFF, 0xFF, 0xFE], true], [lz, k, [], true], [lz, k, [0, 0, 0, 0], true],
      [lz, k, [0, 0, 0, 0, 0, 0], true]);
  }
  cases.push([eos, 2, marker, false], [eos, 2, marker.concat([0]), true], [eos, 2, marker.slice(0, 9), true],
    [eos, 2, marker.map((x, i) => (i === 4 ? x ^ 1 : x)), true], [eos, 2, marker.map((x, i) => (i === 9 ? 1 : x)), true]);
  for (const [a, k, bytes, said] of cases) {
    const label = (a === lz ? 'LZMA ' : 'LZMA:eos ') + k + ' ' + Buffer.from(bytes).toString('hex');
    const r = await endRows(setPack(a, k, bytes));
    assert.equal(r.got[0].bytes && r.got[0].bytes.toString(), BCJ2_TEXT, label);
    assert.equal(r.rows.length, said ? 1 : 0, label + ': ' + JSON.stringify(plain(r.rows)));
    if (said) {
      assert.equal(r.rows[0].severity, 'medium', label);
      assert.match(r.rows[0].what, /\(7-Zip reports an error\)$/, label);
    }
  }
  // What a bad one says: where its data ends is not known.
  const r = await endRows(setPack(lz, 2, [1, 0, 0, 0, 0]));
  assert.match(r.rows[0].why, /the LZMA stream of its packed data at byte [\d,]+ of the archive \(5 bytes\) does not end where its declared size does/);
  // A program after the five bytes: said as bytes left, and listed.
  const f = await analyse(prog(block('RunProgram="setup.cmd"\n'), setPack(lz, 3, Buffer.concat([Buffer.alloc(5), INNER]))).bytes);
  await readAll(bySource(f, 'sevenz'));
  const rows = medium(f).filter(x => /goes on past where its data ends/.test(x.what));
  assert.equal(rows.length, 1, JSON.stringify(plain(f.incomplete)));
  assert.match(rows[0].why, /1,024 bytes of its packed data, from byte [\d,]+ of the archive, follow where its data ends/);
});

test('7z SFX: a stream that goes on past its declared size: "Unpacked: yes" says it is said when read, and reading it says it; the program it holds is in the row, not silently claimed', async () => {
  for (const name of ['Deflate, stored blocks', 'LZMA2, chunks', 'LZMA', 'BZip2']) {
    const [id, props, past] = PAST[name];
    const f = await analyse(prog(block('RunProgram="setup.cmd"\n'), oneFolder(id, props, past, A1.length, crcOf(A1))).bytes);
    const w = wrapper(f);
    assert.equal(w.unpacked, 'yes', name);
    assert.match(w.why, /is said when the contents scan reads it to its end/, name);
    assert.deepEqual(plain(medium(f)), [], name);
    await readAll(bySource(f, 'sevenz'));
    const rows = medium(f).filter(x => /goes on past where its data ends/.test(x.what));
    assert.equal(rows.length, 1, name + ': ' + JSON.stringify(plain(f.incomplete)));
  }
  // What each says.
  const why = async (name) => (await endRows(oneFolder(PAST[name][0], PAST[name][1], PAST[name][2], A1.length, crcOf(A1)))).rows[0].why;
  assert.match(await why('Deflate, stored blocks'), /the Deflate stream of its packed data at byte 32 of the archive \([\d,]+ bytes\) inflates to more than its declared size/);
  assert.match(await why('LZMA2, chunks'), /its data does not end at its folder's declared size \(the LZMA2 stream goes on past the 31 bytes it declares\)/);
  assert.match(await why('LZMA'), /its data does not end at its folder's declared size \(the LZMA stream does not end at its declared size\)/);
  assert.match(await why('BZip2'), /its coders give data past its folder's declared size/);
  assert.match(await why('Copy'), /1,024 bytes of its packed data, from byte 63 of the archive, follow where its data ends/);
});

test('7z (hostile): what is asked of a coder past its declared size is one bounded step, charged: 8 MiB of Deflate zeros, or a 900 KB BZip2 block, past a 1-byte file', async () => {
  const zlib = require('node:zlib');
  const one = Buffer.from('x');
  const cases = {
    Deflate: ['040108', '', zlib.deflateRawSync(Buffer.concat([one, Buffer.alloc(8 << 20)]))],
    BZip2: ['040202', '', Buffer.from(BZ.stream({ blocks: [{ data: [...one] }, { periodic: { unit: [1, 2, 3, 4, 5, 6, 7, 8, 9], times: 100000 } }] }))],
  };
  for (const [name, [id, props, pack]] of Object.entries(cases)) {
    const budget = new ctx.CodecBudget();
    const t0 = Date.now();
    const r = await endRows(oneFolder(id, props, pack, 1, crcOf(one)), budget);
    assert.equal(r.got[0].bytes.toString(), 'x', name);
    assert.equal(r.rows.length, 1, name + ': ' + JSON.stringify(plain(r.rows)));
    assert.ok(budget.used > 1 && budget.used <= 6 << 20, name + ': ' + budget.used);
    assert.ok(Date.now() - t0 < 5000, name);
  }
});

test('7z (hostile): the decode budget spent at the step past a folder\'s declared size: what was not checked is said as a limit, not as damage', async () => {
  const [id, props, past] = PAST.BZip2;
  const pack = oneFolder(id, props, past, A1.length, crcOf(A1));
  const budget = new ctx.CodecBudget(A1.length);
  const r = await endRows(pack, budget);
  assert.equal(r.got[0].bytes.toString(), A1.toString());
  assert.equal(r.rows.length, 1, JSON.stringify(plain(r.rows)));
  assert.equal(r.rows[0].severity, 'info');
  assert.match(r.rows[0].why, /whether its folder's data ends at its declared size was not checked/);
});

test('7z: a compressed file list whose Deflate stream inflates past its declared size is 7-Zip\'s header error', async () => {
  const data = Buffer.from('listed file\r\n');
  const s = S.copyStreams([new Uint8Array(data)]);
  const hdr = Buffer.from(S.header({ main: s.info, numFiles: 1, records: [N(['b.txt'])] }));
  const packed = Buffer.concat([stored(hdr), stored(INNER, true)]);
  const c = crcOf(hdr);
  const r = [0x17, 0x06, ...S.num(s.pack.length), ...S.num(1), 0x09, ...S.num(packed.length), 0x00];
  r.push(0x07, 0x0B, ...S.num(1), 0x00, ...S.num(1), 0x03, 0x04, 0x01, 0x08, 0x0C, ...S.num(hdr.length), 0x0A, 0x01);
  r.push(c & 0xFF, (c >>> 8) & 0xFF, (c >>> 16) & 0xFF, (c >>> 24) & 0xFF, 0x00, 0x00);
  const a = Buffer.from(S.archive([s.pack, new Uint8Array(packed)], Uint8Array.from(r)));
  const g = { incomplete: [], externalRefs: [], interestingStrings: [], risk: 'low' };
  const m = ctx.SevenZRenderer.members(new Uint8Array(a), 'x.7z', g);
  assert.deepEqual(plain(m.entries.map(e => e.path)), ['b.txt']);
  assert.equal(m.parsed.headerDamageKind, 'warning');
  assert.match(m.parsed.headerDamage, /its file list's Deflate stream does not end where its declared size does/);
  // One that ends there: no header error.
  const ok = Buffer.concat([stored(hdr, true)]);
  const r2 = r.slice();
  r2.splice(r2.indexOf(0x09) + 1, S.num(packed.length).length, ...S.num(ok.length));
  const b = Buffer.from(S.archive([s.pack, new Uint8Array(ok)], Uint8Array.from(r2)));
  assert.equal(ctx.SevenZRenderer.members(new Uint8Array(b), 'x.7z', g).parsed.headerDamage || null, null);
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
  assert.match(wrapper(g).why, /is said when the contents scan reads it to its end/);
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
