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
], { expose: ['PeRenderer', 'SevenZSfx', 'ReportFacts', 'PARSER_LIMITS', 'ArchiveBudget', 'CodecBudget', 'InnerFiles'] });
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
  assert.deepEqual(plain(members(f).map(e => [e.path, e.source, e.carried])),
    [['[7z SFX configuration].txt', 'sevenz', true], ['readme.txt', 'sevenz', true], ['setup.cmd', 'sevenz', true]]);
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
