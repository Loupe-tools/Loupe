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
const GC = require('../helpers/go-cases.js');
const GO_PARSE = require('../helpers/go-parse-cases.js');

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
  'src/exe-wrappers.js',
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
// The whole buffer as Go's data start, loaded at `base` (address = base +
// file offset), as one segment.
function flat(b, base = 0) {
  return {
    section: { addr: base, size: b.length, name: 'the test data' },
    reader: (a) => (a >= base && a < base + b.length ? { off: a - base, len: b.length - (a - base) } : null),
  };
}
const read = (b, base) => GoBinary.read(b, flat(b, base));
const blank = () => ({ path: null, main: null, deps: [], depCount: 0, replaced: 0, settings: [], settingCount: 0, ignored: 0, parseError: null });

test('the Go 1.18+ layout: version, main module, dependencies, replacements, settings', () => {
  const g = plain(read(inFile(G.inlineHeader(VERSION, MOD))));
  assert.equal(g.offset, 64);
  assert.equal(g.layout, 'inline');
  assert.equal(g.rule, 'section');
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
  assert.equal(g.settingCount, 9);
  assert.equal(g.ignored, 0);
  assert.equal(g.problem, null);
  assert.equal(g.othersCount, 0);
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
      const g = plain(read(u8(b), base));
      const tag = `ptr ${ptrSize} ${bigEndian ? 'BE' : 'LE'}`;
      assert.equal(g.layout, 'pointer', tag);
      assert.equal(g.version, VERSION, tag);
      assert.equal(g.main.path, 'example.invalid/tool', tag);
      assert.equal(g.depCount, 3, tag);
      assert.equal(g.problem, null, tag);
    }
  }
});

test('pre-1.18 headers whose addresses lie read as Go reads them: an empty string', () => {
  const base = 0x10000;
  const b = Buffer.alloc(128);
  // Version string header outside the file: Go's version is "", no build info.
  G.pointerHeader(base + 0x100000, base + 48).copy(b, 0);
  assert.match(read(u8(b), base).problem, /Go version does not read/);
  // Version length 2^52 at a real address: the same.
  G.pointerHeader(base + 32, base + 48).copy(b, 0);
  G.goString(base + 64, 2 ** 52).copy(b, 32);
  assert.match(read(u8(b), base).problem, /Go version does not read/);
  // Module info of length 2^52, its text at the header itself: Go reads
  // the module info as "" and the version stands.
  G.goString(base + 64, 4).copy(b, 32);
  b.write('go1.', 64, 'latin1');
  G.goString(base, 2 ** 52).copy(b, 48);
  const g = read(u8(b), base);
  assert.equal(g.version, 'go1.');
  assert.equal(g.problem, null);
  assert.equal(g.main, null);
  // A pointer size that is neither 4 nor 8.
  b[14] = 16;
  assert.match(read(u8(b), base).problem, /pointer size is 16/);
});

test('a marker that is not at a 16-byte boundary is data; one before the header misleads Go\'s search', () => {
  const hdr = G.inlineHeader(VERSION, MOD);
  // Only an unaligned copy: not a header, nothing read, nothing claimed.
  const a = read(inFile(hdr, { before: 65 }));
  assert.equal(a.dataOnly, true);
  assert.equal(a.version, null);
  assert.equal(a.othersCount, 0);
  // An unaligned marker, then the header at 128 in the same 1 MiB: Go
  // resumes at 80 and reports 128 - 80 = 48, reads no header there, and
  // returns no build info. Loupe says so and names the header it did not
  // read.
  const both = new Uint8Array(65 + 14 + 49 + hdr.length);
  both.set(G.MAGIC, 65);
  both.set(hdr, 128);
  const b = read(both);
  assert.equal(b.version, null);
  assert.equal(b.addr, 48);
  assert.match(b.problem, /unaligned marker .* reads at 0x30, 80 bytes before the header it found; what it reads there is not a header/);
  assert.deepEqual(plain(b.others.map(o => [o.offset, o.version, o.main && o.main.path])), [[128, VERSION, 'example.invalid/tool']]);
  // No marker at all.
  assert.equal(GoBinary.read(new Uint8Array(4096), flat(new Uint8Array(4096))), null);
});

test('hostile: lengths that never end, overflow or run past the segment', () => {
  const hdr = Buffer.alloc(32);
  G.MAGIC.copy(hdr); hdr[14] = 8; hdr[15] = 2;
  const cases = [
    ['varint without an end', Buffer.concat([hdr, Buffer.alloc(64, 0x80)]), /length of its Go version does not read/],
    ['varint of 11 bytes', Buffer.concat([hdr, Buffer.alloc(11, 0xff), Buffer.from([1])]), /length of its Go version does not read/],
    ['varint past 64 bits', Buffer.concat([hdr, Buffer.alloc(9, 0xff), Buffer.from([2]), Buffer.alloc(16)]), /length of its Go version does not read/],
    ['version length 2^60', Buffer.concat([hdr, G.uvarint(2n ** 60n), Buffer.alloc(16)]), /its Go version \(a length past 2\^53\) runs past the end/],
    ['version length 0', Buffer.concat([hdr, G.uvarint(0), G.uvarint(0), Buffer.alloc(16)]), /Go version is empty/],
    ['version past the end', Buffer.concat([hdr, G.uvarint(200), Buffer.from('go1.22'), Buffer.alloc(16)]), /past the end of its segment/],
    ['length within 10 bytes of the end', Buffer.concat([hdr, G.uvarint(4)]), /within 10 bytes of the end/],
    ['header cut short', hdr.subarray(0, 20), /no marker at a 16-byte boundary|fewer than 32 bytes/],
  ];
  for (const [name, bytes, re] of cases) {
    const b = new Uint8Array(bytes.length);
    b.set(bytes);
    const g = read(b);
    assert.ok(g && g.problem, name + ': a problem is said');
    assert.match(g.problem, re, name);
    assert.equal(g.version, null, name);
  }
  // Module info past the end of the segment: Go returns no build info; the
  // version read so far is shown, and the problem said.
  const cut = Buffer.concat([G.inlineHeader(VERSION, '').subarray(0, 32 + 1 + VERSION.length), G.uvarint(2 ** 40), Buffer.from(MOD).subarray(0, 200)]);
  const g = read(u8(cut));
  assert.equal(g.version, VERSION);
  assert.match(g.problem, /module info \(1,099,511,627,776 bytes\) runs past the end of its segment/);
  assert.equal(g.path, null);
  // Module info length that overflows the varint: the same.
  const ovf = Buffer.concat([G.inlineHeader(VERSION, '').subarray(0, 32 + 1 + VERSION.length), Buffer.alloc(12, 0xff)]);
  const o = read(u8(ovf));
  assert.equal(o.version, VERSION);
  assert.match(o.problem, /length of its module info does not read/);
});

test('hostile: module info over the cap is cut and said', () => {
  const line = 'dep\texample.invalid/m\tv1.0.0\t' + SUM + '\n';
  const big = G.modText({ raw: line.repeat(Math.ceil((PARSER_LIMITS.GO_MODINFO_MAX_BYTES * 2) / line.length)) });
  const g = read(u8(G.inlineHeader(VERSION, big)));
  assert.equal(g.cut, 'limit');
  assert.match(g.problem, /longer than 1,048,576 bytes/);
  assert.equal(g.deps.length, PARSER_LIMITS.GO_MAX_DEPS);
  // Only whole lines: the one the cap cut through has no newline.
  assert.equal(g.depCount, Math.floor(PARSER_LIMITS.GO_MODINFO_MAX_BYTES / line.length));
});

test('hostile: a megabyte of dep lines, replacement chains, long fields', () => {
  // ~100k minimal dep lines: the count is exact, the list capped.
  const deps = G.modText({ raw: 'dep\ta\tv\n'.repeat(110_000) });
  const g = read(u8(G.inlineHeader(VERSION, deps)));
  assert.equal(g.depCount, 110_000);
  assert.equal(g.cut, null);
  assert.equal(g.deps.length, PARSER_LIMITS.GO_MAX_DEPS);
  assert.equal(g.ignored, 0);
  // Each dep replaced, past the cap too.
  const r = GoBinary.parseModInfo('dep\ta\tv\n=>\tb\tv\th\n'.repeat(20_000), blank());
  assert.equal(r.replaced, 20_000);
  assert.equal(r.parseError, null);
  // A chain: Go refuses a replacement of a replacement, so the whole text
  // does not parse.
  const c = GoBinary.parseModInfo('dep\ta\tv\n' + '=>\tb\tv\th\n'.repeat(100_000), blank());
  assert.equal(c.parseError, 'line 3: replacement with no module on previous line');
  assert.equal(c.depCount, 0);
  // A dependency path of a megabyte is cut at GO_FIELD_MAX.
  const long = GoBinary.parseModInfo('dep\t' + 'p'.repeat(1 << 20) + '\tv1\n', blank());
  assert.equal(long.deps[0].path.length, PARSER_LIMITS.GO_FIELD_MAX + 1);
  // A line of a megabyte of tabs: counted, not split.
  const tabs = GoBinary.parseModInfo('dep\t' + '\t'.repeat(1 << 20) + '\n', blank());
  assert.equal(tabs.parseError, 'line 1: expected 2 or 3 columns; got 1048577');
});

test('module text is parsed as Go 1.27\'s runtime/debug.ParseBuildInfo parses it', () => {
  // Each text with what Go returned for it (tests/helpers/go-parse-cases.js).
  const mod = (m) => (m ? [m.path, m.version, m.sum || ''].concat(m.replace ? [[m.replace.path, m.replace.version, m.replace.sum || '']] : []) : ['', '', '']);
  for (const [name, text, want] of GO_PARSE) {
    const l = GoBinary.parseModInfo(u8(Buffer.from(text, 'latin1')), blank());
    if (want.err) {
      assert.equal('could not parse Go build info: ' + l.parseError, want.err, name);
      assert.equal(l.depCount, 0, name);
      continue;
    }
    assert.equal(l.parseError, null, name);
    assert.deepEqual(plain({ path: l.path || '', main: mod(l.main), deps: l.deps.map(mod), settings: l.settings }),
      { path: want.path, main: want.main, deps: want.deps, settings: want.settings }, name);
  }
  assert.ok(GO_PARSE.length >= 50);
  assert.equal(Object.getPrototypeOf({}).x, undefined);
  assert.equal(GoBinary.unquote('"a\\'), null);
  assert.equal(GoBinary.unquote('"\\U0010ffff"'), '\u{10ffff}');
  assert.equal(GoBinary.unquote('"\\U00110000"'), null);
  assert.equal(GoBinary.unquote('"\\x41\\u00e9\\101"'), 'AéA');
});

test('build settings past the cap are counted and said', () => {
  const text = 'path\tp\n' + Array.from({ length: 250 }, (_, i) => 'build\tjunk' + i + '=x\n').join('') + 'build\t-ldflags="-X main.c2=203.0.113.5"\n';
  const g = GoBinary.parseModInfo(text, blank());
  assert.equal(g.settingCount, 251);
  assert.equal(g.settings.length, PARSER_LIMITS.GO_MAX_SETTINGS);
  assert.deepEqual(plain(GoBinary.summary(g)).find(r => r[0] === 'Build settings'), ['Build settings', '251 (first 200 listed)']);
});

test('hostile: thousands of markers, none a header', () => {
  const n = 5_000;
  const b = new Uint8Array(16 * n + 64);
  for (let i = 0; i < n; i++) b.set(G.MAGIC, 16 * i + 1);
  const g = read(b);
  assert.equal(g.version, null);
  assert.match(g.problem, /appears more than 1,000 times in the test data; the search stopped there/);
  assert.equal(g.dataOnly, false);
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

// What Loupe says `go version -m` returns, in the shape go-cases.js records.
function asGo(g) {
  if (!g || g.rule !== 'section' || !g.version || g.problem) return null;
  return { version: g.version, path: g.path || '', main: g.main ? g.main.path + ' ' + g.main.version : ' ', deps: g.depCount, settings: g.settingCount };
}
const HOSTS = { pe: [ctx.PeRenderer, 'peInfo'], elf: [ctx.ElfRenderer, 'elfInfo'], macho: [ctx.MachoRenderer, 'machoInfo'] };

test('each format reads what Go 1.27 reads, or says Go reads none (cases checked against Go)', () => {
  const all = GC.cases();
  assert.ok(all.length >= 30);
  for (const c of all) {
    const [R, key] = HOSTS[c.fmt];
    const f = analyse(R, c.bytes);
    const g = f[key].goBuildInfo;
    if (!c.go.err) {
      assert.deepEqual(plain(asGo(g)), c.go, c.name);
      continue;
    }
    assert.equal(asGo(g), null, c.name + ': Loupe does not present build info Go does not return');
    if (c.loupe === 'segment') {
      // No named section: read where Go 1.26 looked, and said.
      assert.equal(g.rule, 'segment', c.name);
      assert.equal(g.version, 'go1.22.5', c.name);
      assert.match(Object.fromEntries(facts(f, c.fmt).go.pairs)['Read from'], /Go 1\.26 and earlier/, c.name);
    } else if (/could not parse/.test(c.go.err)) {
      assert.equal('could not parse Go build info: ' + g.parseError, c.go.err, c.name);
      assert.match(g.modText, /dep\tonly-one-column/, c.name);
      const body = ReportFacts.collect(f, { format: { id: c.fmt }, size: 1 }).bodies.find(b => b.key === 'go.modtext');
      assert.match(body.text, /only-one-column/, c.name);
    } else {
      assert.ok(!g || g.problem || g.dataOnly, c.name + ': why Go reads none is said');
    }
  }
});

test('a decoy header Go does not read is a medium finding, and the real build info stands', () => {
  for (const [fmt, build] of [['elf', G.elf], ['pe', G.pe], ['macho', G.macho]]) {
    const [R, key] = HOSTS[fmt];
    const host = build(GC.REAL, { textExtra: GC.DECOY });
    const f = analyse(R, host.bytes);
    const g = f[key].goBuildInfo;
    assert.deepEqual(plain(asGo(g)), GC.OK, fmt);
    assert.deepEqual(plain(g.others.map(o => [o.version, o.main.path])), [['go1.99.0-decoy', 'example.invalid/decoy']], fmt);
    const row = f.externalRefs.find(r => /second Go build-info header/.test(r.url));
    assert.equal(row && row.severity, 'medium', fmt);
    assert.match(row.note, /go1\.99\.0-decoy, example\.invalid\/decoy v9\.9\.9/, fmt);
    assert.equal(f.risk === 'medium' || f.risk === 'high' || f.risk === 'critical', true, fmt);
    assert.match(Object.fromEntries(facts(f, fmt).go.pairs)['Other headers'], /^1 that Go's reader does not read: 0x[0-9a-f]+: go1\.99\.0-decoy/, fmt);
    // Without the decoy: no such row.
    const clean = analyse(R, build(GC.REAL).bytes);
    assert.equal(clean.externalRefs.some(r => /Go build-info header/.test(r.url)), false, fmt);
  }
});

// A fat Mach-O: slices at the given offsets (each a thin Mach-O), arm64
// first unless `cpus` says otherwise.
function fat(slices, offsets, cpus) {
  const end = Math.max(...slices.map((s, i) => offsets[i] + s.length));
  const out = Buffer.alloc(end);
  out.writeUInt32BE(0xcafebabe, 0); out.writeUInt32BE(slices.length, 4);
  slices.forEach((s, i) => {
    const o = 8 + 20 * i;
    out.writeUInt32BE(cpus ? cpus[i] : 0x0100000c, o); out.writeUInt32BE(offsets[i], o + 8); out.writeUInt32BE(s.length, o + 12); out.writeUInt32BE(3, o + 16);
    Buffer.from(s).copy(out, offsets[i]);
  });
  return u8(out);
}

test('fat Mach-O: the slice shown is searched alone, aligned by address', () => {
  // A slice at 0x1008: its header is at a 16-byte address but not at a
  // 16-byte file offset. Go aligns by address and reads it.
  const real = G.macho(GC.REAL).bytes;
  const a = analyse(ctx.MachoRenderer, fat([real], [0x1008]));
  assert.deepEqual(plain(asGo(a.machoInfo.goBuildInfo)), GC.OK);
  // The slice shown (arm64) is not a Go program; the next slice is. Its
  // build info is not this slice's.
  const nonGo = G.macho(Buffer.from('not a Go program'), { noSection: true }).bytes;
  const x86 = Buffer.from(real); x86.writeUInt32LE(0x01000007, 4);
  const b = analyse(ctx.MachoRenderer, fat([nonGo, x86], [0x1000, 0x1000 + 0x8000], [0x0100000c, 0x01000007]));
  const g = b.machoInfo.goBuildInfo;
  assert.equal(g, null);
  assert.equal(b.externalRefs.some(r => /Go build-info header/.test(r.url)), false);
});

test('Mach-O: the section is read at its address, not at its file offset field', () => {
  const m = G.macho(GC.REAL, { textExtra: GC.DECOY });
  const f = analyse(ctx.MachoRenderer, G.macho(GC.REAL, { textExtra: GC.DECOY, secOffset: m.textOff }).bytes);
  const g = f.machoInfo.goBuildInfo;
  assert.deepEqual(plain(asGo(g)), GC.OK);
  assert.equal(g.offset, m.dataOff);
  assert.deepEqual(plain(g.others.map(o => o.offset)), [m.textOff]);
});
