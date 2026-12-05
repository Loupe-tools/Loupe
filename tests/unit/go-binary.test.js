'use strict';
// ════════════════════════════════════════════════════════════════════════════
// go-binary.test.js — a Go program's build info (src/renderers/go-binary.js)
// and how PE, ELF and Mach-O report it (facts in src/report-facts.js).
//
// Headers are built here (tests/helpers/go-builder.js): the Go 1.18+ layout
// (version and module info inline at header + 32), the older pointer layout
// (two addresses of Go string headers, either byte order, 4- or 8-byte
// pointers), and the module text as cmd/go writes it. Hostile input: lengths
// past the end, varints that never end or overflow, counts and lines in the
// hundreds of thousands, replacement chains, quoted settings, keys that are
// property names of Object.prototype, markers that are not headers.
// Correctness only here; time is measured in plain node by
// scripts/misc/exe_hostile.js.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');
const G = require('../helpers/go-builder.js');

const REPO = path.resolve(__dirname, '..', '..');
const ctx = loadModules([
  'src/constants.js',
  'src/util/bytes.js',
  'src/hashes.js',
  'src/mitre.js',
  'src/trusted-cas.js',
  'src/binary-reader.js',
  'src/renderer-helpers.js',
  'src/binary-class.js',
  'src/capabilities.js',
  'src/binary-overlay.js',
  'src/binary-strings.js',
  'src/binary-exports.js',
  'src/inner-files.js',
  'src/renderers/x509-renderer.js',
  'src/renderers/go-binary.js',
  'src/renderers/pe-renderer.js',
  'src/renderers/elf-renderer.js',
  'src/renderers/macho-renderer.js',
  'src/verdict.js', 'src/file-format.js', 'src/binary-summary.js', 'src/binary-verdict.js',
  'src/binary-anomalies.js', 'src/report-facts.js',
], { expose: ['GoBinary', 'PeRenderer', 'ElfRenderer', 'MachoRenderer', 'ReportFacts', 'PARSER_LIMITS'] });
const { GoBinary, ReportFacts, PARSER_LIMITS } = ctx;
const plain = (x) => JSON.parse(JSON.stringify(x === undefined ? null : x));
const u8 = (b) => new Uint8Array(b);

const SUM = 'h1:Z5/2g0vPlXbkM2XvQBc3v2a1Nl1x+9W6u5f0Bn3D5Yc=';
const MOD = G.modText({
  path: 'example.invalid/tool/cmd/tool',
  main: ['example.invalid/tool', 'v1.2.3', SUM],
  deps: [
    ['golang.org/x/sys', 'v0.30.0', SUM],
    ['example.invalid/old', 'v1.0.0', undefined, ['example.invalid/new', 'v1.1.0', SUM]],
    ['example.invalid/local', 'v0.0.0', undefined, ['../local', '']],
  ],
  build: [['-buildmode', 'exe'], ['-compiler', 'gc'], ['-ldflags', '-s -w -X main.version=1.2.3'],
    ['CGO_ENABLED', '0'], ['GOOS', 'linux'], ['vcs', 'git'], ['vcs.revision', '0123456789abcdef0123456789abcdef01234567'],
    ['vcs.time', '2024-01-02T03:04:05Z'], ['vcs.modified', 'false']],
});
const VERSION = 'go1.22.5';

// `blob` placed at a 16-byte boundary inside filler.
function inFile(blob, { before = 64, after = 64 } = {}) {
  const b = new Uint8Array(before + blob.length + after);
  b.fill(0x90);
  b.set(blob, before);
  return b;
}

test('the Go 1.18+ layout: version, main module, dependencies, replacements, settings', () => {
  const g = plain(GoBinary.read(inFile(G.inlineHeader(VERSION, MOD))));
  assert.equal(g.offset, 64);
  assert.equal(g.layout, 'inline');
  assert.equal(g.version, VERSION);
  assert.equal(g.path, 'example.invalid/tool/cmd/tool');
  assert.deepEqual(g.main, { path: 'example.invalid/tool', version: 'v1.2.3', sum: SUM, replace: null });
  assert.equal(g.depCount, 3);
  assert.deepEqual(g.deps[0], { path: 'golang.org/x/sys', version: 'v0.30.0', sum: SUM, replace: null });
  assert.deepEqual(g.deps[1].replace, { path: 'example.invalid/new', version: 'v1.1.0', sum: SUM });
  assert.deepEqual(g.deps[2].replace, { path: '../local', version: '', sum: null });
  assert.equal(g.replaced, 2);
  assert.equal(g.vcs, 'git');
  assert.equal(g.revision, '0123456789abcdef0123456789abcdef01234567');
  assert.equal(g.buildTime, '2024-01-02T03:04:05Z');
  assert.equal(g.modified, 'false');
  assert.deepEqual(Object.fromEntries(g.settings)['-ldflags'], '-s -w -X main.version=1.2.3');
  assert.equal(g.unread, 0);
  assert.equal(g.problem, null);
});

test('the pre-1.18 pointer layout, both byte orders and pointer sizes', () => {
  for (const ptrSize of [4, 8]) {
    for (const bigEndian of [false, true]) {
      // [0, 32) header, [32, 64) string headers, then the text. Loaded at
      // 0x10000 + file offset.
      const base = 0x10000;
      const mod = Buffer.from(MOD);
      const verOff = 96, modOff = 96 + VERSION.length + 3;
      const total = modOff + mod.length + 16;
      const b = Buffer.alloc(total);
      G.pointerHeader(base + 32, base + 48, { ptrSize, bigEndian }).copy(b, 0);
      G.goString(base + verOff, VERSION.length, ptrSize, bigEndian).copy(b, 32);
      G.goString(base + modOff, mod.length, ptrSize, bigEndian).copy(b, 48);
      b.write(VERSION, verOff, 'latin1');
      mod.copy(b, modOff);
      const vaToOff = (va) => (va >= base && va < base + total ? va - base : -1);
      const g = plain(GoBinary.read(u8(b), { vaToOff }));
      const tag = `ptr ${ptrSize} ${bigEndian ? 'BE' : 'LE'}`;
      assert.equal(g.layout, 'pointer', tag);
      assert.equal(g.version, VERSION, tag);
      assert.equal(g.main.path, 'example.invalid/tool', tag);
      assert.equal(g.depCount, 3, tag);
      assert.equal(g.problem, null, tag);
      // Without a map the header is said not to read.
      const n = plain(GoBinary.read(u8(b)));
      assert.equal(n.version, null);
      assert.match(n.problem, /pre-Go 1\.18/);
    }
  }
});

test('pre-1.18 headers whose addresses lie: outside the file, huge lengths, self-reference', () => {
  const base = 0x10000;
  const b = Buffer.alloc(128);
  const vaToOff = (va) => (va >= base && va < base + b.length ? va - base : -1);
  // Version string header points outside the file.
  G.pointerHeader(base + 0x100000, base + 48).copy(b, 0);
  assert.match(GoBinary.read(u8(b), { vaToOff }).problem, /outside the file/);
  // Version length 2^52 at a real address.
  G.pointerHeader(base + 32, base + 48).copy(b, 0);
  G.goString(base + 64, 2 ** 52).copy(b, 32);
  assert.match(GoBinary.read(u8(b), { vaToOff }).problem, /longer than/);
  // Module info length 2^52, its text at the header itself: cut at the end.
  G.goString(base + 64, 4).copy(b, 32);
  b.write('go1.', 64, 'latin1');
  G.goString(base, 2 ** 52).copy(b, 48);
  const g = GoBinary.read(u8(b), { vaToOff });
  assert.equal(g.version, 'go1.');
  assert.equal(g.cut, 'end');
  assert.match(g.problem, /past the end/);
  // A pointer size that is neither 4 nor 8.
  b[14] = 16;
  assert.match(GoBinary.read(u8(b), { vaToOff }).problem, /pointer size is 16/);
});

test('a marker that is not at a 16-byte boundary is data, not a header', () => {
  const hdr = G.inlineHeader(VERSION, MOD);
  // Only an unaligned copy.
  const one = inFile(hdr, { before: 65 });
  const a = GoBinary.read(one);
  assert.equal(a.dataOnly, true);
  assert.equal(a.version, null);
  assert.equal(a.problem, null);
  // An unaligned string constant first, the header after it (Go's `link`).
  const both = new Uint8Array(65 + 14 + 49 + hdr.length);
  both.set(G.MAGIC, 65);
  both.set(hdr, 128);
  const b = GoBinary.read(both);
  assert.equal(b.offset, 128);
  assert.equal(b.version, VERSION);
  // No marker at all.
  assert.equal(GoBinary.read(new Uint8Array(4096)), null);
});

test('hostile: lengths that never end, overflow or run past the file', () => {
  const hdr = Buffer.alloc(32);
  G.MAGIC.copy(hdr); hdr[14] = 8; hdr[15] = 2;
  const cases = [
    ['varint without an end', Buffer.concat([hdr, Buffer.alloc(64, 0x80)]), /length of its Go version/],
    ['varint of 11 bytes', Buffer.concat([hdr, Buffer.alloc(11, 0xff), Buffer.from([1])]), /length of its Go version/],
    ['version length 2^60', Buffer.concat([hdr, G.uvarint(2n ** 60n)]), /does not read|claims/],
    ['version length 0', Buffer.concat([hdr, G.uvarint(0)]), /claims 0 bytes/],
    ['version past the end', Buffer.concat([hdr, G.uvarint(200), Buffer.from('go1.22')]), /past the end/],
    ['version not text', Buffer.concat([hdr, G.uvarint(4), Buffer.from([0x67, 0x6f, 0x00, 0xff])]), /not text/],
    ['header cut short', hdr.subarray(0, 20), /cut short/],
  ];
  for (const [name, bytes, re] of cases) {
    const b = new Uint8Array(bytes.length);
    b.set(bytes);
    const g = GoBinary.read(b);
    assert.ok(g && g.problem, name + ': a problem is said');
    assert.match(g.problem, re, name);
    assert.equal(g.version, null, name);
  }
  // Module info length past the end: read to the end, said.
  const cut = Buffer.concat([G.inlineHeader(VERSION, '').subarray(0, 32 + 1 + VERSION.length), G.uvarint(2 ** 40), Buffer.from(MOD).subarray(0, 200)]);
  const g = GoBinary.read(u8(cut));
  assert.equal(g.version, VERSION);
  assert.equal(g.cut, 'end');
  assert.match(g.problem, /past the end/);
  assert.equal(g.path, 'example.invalid/tool/cmd/tool');
  // Module info length that overflows the varint: the version stays.
  const ovf = Buffer.concat([G.inlineHeader(VERSION, '').subarray(0, 32 + 1 + VERSION.length), Buffer.alloc(12, 0xff)]);
  const o = GoBinary.read(u8(ovf));
  assert.equal(o.version, VERSION);
  assert.match(o.problem, /length of its module info/);
});

test('hostile: module info over the cap is cut and said', () => {
  const line = 'dep\texample.invalid/m\tv1.0.0\t' + SUM + '\n';
  const big = Buffer.from(line.repeat(Math.ceil((PARSER_LIMITS.GO_MODINFO_MAX_BYTES * 2) / line.length)));
  const g = GoBinary.read(u8(G.inlineHeader(VERSION, big)));
  assert.equal(g.cut, 'limit');
  assert.match(g.problem, /longer than 1,048,576 bytes/);
  assert.equal(g.deps.length, PARSER_LIMITS.GO_MAX_DEPS);
  // Whole lines, and the one the cap cut through once it has a version.
  const whole = Math.floor((PARSER_LIMITS.GO_MODINFO_MAX_BYTES - 16) / line.length);
  assert.ok(g.depCount >= whole && g.depCount <= whole + 1, String(g.depCount));
});

test('hostile: a megabyte of dep lines, replacement chains, long fields', () => {
  // ~100k minimal dep lines: the count is exact, the list capped.
  const deps = G.modText({ raw: 'dep\ta\tv\n'.repeat(110_000) });
  const g = GoBinary.read(u8(G.inlineHeader(VERSION, deps)));
  assert.equal(g.depCount, 110_000);
  assert.equal(g.cut, null);
  assert.equal(g.deps.length, PARSER_LIMITS.GO_MAX_DEPS);
  assert.equal(g.unread, 0);
  // Each dep replaced, past the cap too: no line is called unread.
  const repl = 'dep\ta\tv\n=>\tb\tv\th\n'.repeat(20_000);
  const r = GoBinary.parseModInfo(repl, plain(GoBinary.read(u8(G.inlineHeader(VERSION, '')))));
  assert.equal(r.replaced, PARSER_LIMITS.GO_MAX_DEPS);
  assert.equal(r.unread, 0);
  // A chain: one dep, then 100k replacements. Only the first replaces.
  const chain = 'dep\ta\tv\n' + '=>\tb\tv\th\n'.repeat(100_000);
  const c = GoBinary.parseModInfo(chain, plain(GoBinary.read(u8(G.inlineHeader(VERSION, '')))));
  assert.equal(c.replaced, 1);
  assert.equal(c.deps[0].replace.path, 'b');
  assert.equal(c.unread, 99_999);
  // A replacement before any module, a second mod line, junk lines.
  const odd = GoBinary.parseModInfo('=>\tx\tv\th\nmod\ta\tv\nmod\tb\tv\njunk\n\n\n', plain(GoBinary.read(u8(G.inlineHeader(VERSION, '')))));
  assert.equal(odd.main.path, 'a');
  assert.equal(odd.unread, 3);
  // A dependency path of a megabyte is cut at GO_FIELD_MAX.
  const long = GoBinary.parseModInfo('dep\t' + 'p'.repeat(1 << 20) + '\tv1\n', plain(GoBinary.read(u8(G.inlineHeader(VERSION, '')))));
  assert.equal(long.deps[0].path.length, PARSER_LIMITS.GO_FIELD_MAX + 1);
});

test('build settings: quoted keys and values, escapes, names of Object.prototype', () => {
  const text = [
    'build\t-ldflags="-s -w \\"quoted\\" \\x41\\u00e9\\101"',
    'build\t"key with space"=`raw value`',
    'build\t__proto__=polluted',
    'build\tconstructor=x',
    'build\t=nokey',
    'build\tnoequals',
    'build\t"unterminated=1',
    'build\tbad="\\q"',
    'build\tlong="' + '\\x41'.repeat(200_000) + '"',
  ].join('\n');
  const g = GoBinary.parseModInfo(text, plain(GoBinary.read(u8(G.inlineHeader(VERSION, '')))));
  const s = new Map(g.settings);
  assert.equal(s.get('-ldflags'), '-s -w "quoted" AéA');
  assert.equal(s.get('key with space'), 'raw value');
  assert.equal(s.get('__proto__'), 'polluted');
  assert.equal(s.get('constructor'), 'x');
  assert.equal(s.get('bad'), '"\\q"', 'a value that does not unquote stays as written');
  assert.equal(s.get('long').length, PARSER_LIMITS.GO_FIELD_MAX + 1);
  assert.equal(g.unread, 3);
  assert.equal(Object.getPrototypeOf({}).polluted, undefined);
  assert.equal(GoBinary.unquote('"a\\'), null);
  assert.equal(GoBinary.unquote('"\\U0010ffff"'), '\u{10ffff}');
  assert.equal(GoBinary.unquote('"\\U00110000"'), null);
});

test('hostile: thousands of markers, none a header', () => {
  const n = 5_000;
  const b = new Uint8Array(16 * n + 64);
  for (let i = 0; i < n; i++) b.set(G.MAGIC, 16 * i + 1);
  const g = GoBinary.read(b);
  assert.equal(g.version, null);
  assert.match(g.problem, /appears 1,000 times without a header/);
});

// ── Through the renderers and the report ────────────────────────────────────

function analyse(Renderer, bytes) {
  const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  return new Renderer().analyzeForSecurity(ab, 'sample');
}
const facts = (f, id) => {
  const out = ReportFacts.collect(f, { format: { id }, size: 1 });
  return Object.fromEntries(out.groups.map(g => [g.key, plain(g)]));
};

test('PE, ELF and Mach-O read the same build info and report it', () => {
  const blob = G.inlineHeader(VERSION, MOD);
  const hosts = [
    ['pe', ctx.PeRenderer, G.pe(blob), 'peInfo'],
    ['elf', ctx.ElfRenderer, G.elf(blob), 'elfInfo'],
    ['macho', ctx.MachoRenderer, G.macho(blob), 'machoInfo'],
  ];
  for (const [id, R, host, key] of hosts) {
    const f = analyse(R, host.bytes);
    const parsed = f[key];
    assert.ok(parsed.isGoBinary, id);
    assert.equal(parsed.goBuildInfo.offset, host.dataOff, id);
    assert.equal(parsed.goBuildInfo.version, VERSION, id);
    assert.equal(f.metadata['Go Version'], VERSION, id);
    const g = facts(f, id);
    const go = Object.fromEntries(g.go.pairs);
    assert.equal(go['Go version'], VERSION, id);
    assert.equal(go['Main module'], 'example.invalid/tool v1.2.3', id);
    assert.equal(go.Dependencies, 3, id);
    assert.deepEqual(g['go.deps'].columns, ['Module', 'Version', 'Sum', 'Replaced by'], id);
    assert.deepEqual(g['go.deps'].rows[1], ['example.invalid/old', 'v1.0.0', null, 'example.invalid/new v1.1.0'], id);
    assert.equal(Object.fromEntries(g['go.settings'].pairs)['-ldflags'], '-s -w -X main.version=1.2.3', id);
    assert.equal((f.incomplete || []).length, 0, id);
  }
});

test('pre-1.18 headers read through each format\'s address map', () => {
  // The header points at string headers and text inside the same data.
  for (const [id, R, build, key] of [['pe', ctx.PeRenderer, G.pe, 'peInfo'], ['elf', ctx.ElfRenderer, G.elf, 'elfInfo'], ['macho', ctx.MachoRenderer, G.macho, 'machoInfo']]) {
    const mod = Buffer.from(MOD);
    const data = Buffer.alloc(96 + VERSION.length + mod.length);
    const va = build(data).dataVa;              // where the data section loads
    G.pointerHeader(va + 32, va + 48).copy(data, 0);
    G.goString(va + 96, VERSION.length).copy(data, 32);
    G.goString(va + 96 + VERSION.length, mod.length).copy(data, 48);
    data.write(VERSION, 96, 'latin1');
    mod.copy(data, 96 + VERSION.length);
    const f = analyse(R, build(data).bytes);
    const g = f[key].goBuildInfo;
    assert.equal(g.layout, 'pointer', id);
    assert.equal(g.version, VERSION, id);
    assert.equal(g.depCount, 3, id);
  }
});

test('a header that does not read is said: a fact and an analysis-incomplete row', () => {
  const hdr = Buffer.alloc(48);
  G.MAGIC.copy(hdr); hdr[14] = 8; hdr[15] = 2; hdr.fill(0x80, 32);
  for (const [id, R, host, key] of [['elf', ctx.ElfRenderer, G.elf(hdr), 'elfInfo'], ['macho', ctx.MachoRenderer, G.macho(hdr), 'machoInfo'], ['pe', ctx.PeRenderer, G.pe(hdr), 'peInfo']]) {
    const f = analyse(R, host.bytes);
    assert.ok(f[key].goBuildInfo.problem, id);
    assert.ok((f.incomplete || []).some(x => x.what === 'the Go build info' && x.severity === 'info'), id);
    assert.ok(Object.fromEntries(facts(f, id).go.pairs)['Not read'], id);
  }
});

test('the examples carry the build info they were built with', () => {
  for (const [rel, R, key] of [['examples/pe/go-buildinfo.exe', ctx.PeRenderer, 'peInfo'], ['examples/elf/go-buildinfo', ctx.ElfRenderer, 'elfInfo'], ['examples/macos-system/go-buildinfo', ctx.MachoRenderer, 'machoInfo']]) {
    const f = analyse(R, new Uint8Array(fs.readFileSync(path.join(REPO, rel))));
    const g = f[key].goBuildInfo;
    assert.equal(g.version, 'go1.22.5', rel);
    assert.equal(g.main.path, 'example.invalid/gobuild-demo', rel);
    assert.equal(g.depCount, 4, rel);
    assert.equal(g.replaced, 1, rel);
    assert.equal(g.problem, null, rel);
  }
});
