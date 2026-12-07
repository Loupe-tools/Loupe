#!/usr/bin/env node
'use strict';
// exe_hostile.js — hostile Go build info, RAR5 headers and what a PE
// carries (resource trees, overlays, nesting: src/exe-contents.js) at full
// size, with the time and memory each takes, in plain node (the vm harness
// of the unit tests distorts time). The same shapes, small, are pinned for
// correctness in tests/unit/go-binary.test.js, rar5-renderer.test.js and
// exe-contents.test.js. `--node` runs each through dist/loupe-mcp.js, the
// contents scan included (nesting, bombs and budgets show there).
//
//   node scripts/misc/exe_hostile.js                 # the readers alone
//   node scripts/misc/exe_hostile.js --node          # each case as a file through dist/loupe-mcp.js
//   node scripts/misc/exe_hostile.js --filter rar5 --limit 1000
//
// Run it under a memory cap:
//   systemd-run --user --scope -q -p MemoryMax=2G -p MemorySwapMax=0 node scripts/misc/exe_hostile.js

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const REPO = path.resolve(__dirname, '..', '..');
const G = require(path.join(REPO, 'tests', 'helpers', 'go-builder.js'));
const R = require(path.join(REPO, 'tests', 'helpers', 'rar5-builder.js'));
const P = require(path.join(REPO, 'tests', 'helpers', 'pe-builder.js'));
const zlib = require('node:zlib');

const arg = (n, d) => { const i = process.argv.indexOf('--' + n); return i < 0 ? d : process.argv[i + 1]; };
const LIMIT = +arg('limit', 2000);
const FILTER = arg('filter', '');
const MB = 1024 * 1024;

const MODINFO_CAP = MB;   // PARSER_LIMITS.GO_MODINFO_MAX_BYTES
const goVersion = 'go1.22.5';
const frame = (s) => G.modText({ raw: s });

// ── The cases ───────────────────────────────────────────────────────────────
// Each: { name, kind: 'go' | 'rar5', host?: 'elf' | 'pe' | 'macho', make: () => bytes }
const cases = [
  { name: 'go: a megabyte of dep lines', kind: 'go', make: () => G.inlineHeader(goVersion, frame('dep\ta\tv1.0.0\th1:x\n'.repeat(Math.floor((MODINFO_CAP - 64) / 18)))) },
  { name: 'go: 64 MiB of module text (over the cap)', kind: 'go', make: () => G.inlineHeader(goVersion, Buffer.alloc(64 * MB, 'dep\tm\tv\n')) },
  { name: 'go: one dep then a megabyte of => lines', kind: 'go', make: () => G.inlineHeader(goVersion, frame('dep\ta\tv\n' + '=>\tb\tv\th\n'.repeat(100_000))) },
  { name: 'go: a megabyte dependency path', kind: 'go', make: () => G.inlineHeader(goVersion, frame('dep\t' + 'p'.repeat(MB - 64) + '\tv\n')) },
  { name: 'go: a megabyte of \\x escapes in -ldflags', kind: 'go', make: () => G.inlineHeader(goVersion, frame('build\t-ldflags="' + '\\x41'.repeat((MB - 64) >> 2) + '"\n')) },
  { name: 'go: a megabyte of one-byte lines', kind: 'go', make: () => G.inlineHeader(goVersion, frame('\n'.repeat(MB - 64))) },
  { name: 'go: a megabyte of tabs on one dep line', kind: 'go', make: () => G.inlineHeader(goVersion, frame('dep\t' + '\t'.repeat(MB - 64) + '\n')) },
  { name: 'go: version varint never ends (64 MiB)', kind: 'go', make: () => Buffer.concat([G.inlineHeader('x', '').subarray(0, 32), Buffer.alloc(64 * MB, 0x80)]) },
  { name: 'go: module length 2^53 at the end', kind: 'go', make: () => Buffer.concat([G.inlineHeader(goVersion, '').subarray(0, 33 + goVersion.length), G.uvarint(2 ** 53)]) },
  { name: 'go: unaligned markers every 16 bytes (64 MiB)', kind: 'go', make: () => { const b = Buffer.alloc(64 * MB); for (let i = 1; i + 14 < b.length; i += 16) G.MAGIC.copy(b, i); return b; } },
  { name: 'go: 999 unaligned markers, then the header', kind: 'go', make: () => { const h = G.inlineHeader(goVersion, frame('dep\ta\tv\n')); const b = Buffer.alloc(999 * 32 + 64 + h.length); for (let i = 0; i < 999; i++) G.MAGIC.copy(b, 32 * i + 3); h.copy(b, 999 * 32 + 32); return b; } },
  { name: 'go: no marker (64 MiB of zeros)', kind: 'go', make: () => Buffer.alloc(64 * MB) },
  { name: 'go: pre-1.18 pointers at themselves, length 2^52', kind: 'go', base: 0x1000, make: () => { const b = Buffer.alloc(64); G.pointerHeader(0x1000 + 32, 0x1000 + 32).copy(b, 0); G.goString(0x1000, 2 ** 52).copy(b, 32); return b; } },
  { name: 'go: 64 MiB of aligned decoy headers (others scan)', kind: 'go', make: () => { const h = G.inlineHeader('go1.99.0', frame('path\tp\nmod\tm\tv\n' + 'x'.repeat(4000) + '\n')); const n = Math.floor(64 * MB / 4096); const b = Buffer.alloc(n * 4096); for (let i = 0; i < n; i++) h.copy(b, i * 4096); return b; } },
  { name: 'go/elf: a decoy in the code, the real header in .go.buildinfo', kind: 'go', host: 'elf', make: () => G.inlineHeader(goVersion, frame('dep\ta\tv\n')), opts: { textExtra: G.inlineHeader('go1.99.0-decoy', frame('mod\tdecoy\tv9\n')) } },
  { name: 'go/pe: a megabyte of dep lines in a PE', kind: 'go', host: 'pe', make: () => G.inlineHeader(goVersion, frame('dep\ta\tv1.0.0\th1:x\n'.repeat(55_000))) },
  { name: 'go/elf: a megabyte of dep lines in an ELF', kind: 'go', host: 'elf', make: () => G.inlineHeader(goVersion, frame('dep\ta\tv1.0.0\th1:x\n'.repeat(55_000))) },
  { name: 'go/macho: a megabyte of dep lines in a Mach-O', kind: 'go', host: 'macho', make: () => G.inlineHeader(goVersion, frame('dep\ta\tv1.0.0\th1:x\n'.repeat(55_000))) },

  { name: 'rar5: 50,000 stored members', kind: 'rar5', make: () => { const b = [R.main()]; for (let i = 0; i < 50_000; i++) b.push(R.file({ name: 'f' + i, data: 'x' })); return R.archive(b); } },
  { name: 'rar5: one member, an extra area of 1 MiB of empty records', kind: 'rar5', make: () => R.archive([R.main(), R.file({ name: 'a', data: 'x', extra: Buffer.alloc(MB, 0).fill(Buffer.from([1, 3])) })]) },
  { name: 'rar5: 10,000 members whose extra sizes lie', kind: 'rar5', make: () => { const b = [R.main()]; for (let i = 0; i < 10_000; i++) b.push(R.file({ name: 'f' + i, data: 'xy', extra: R.record(3, Buffer.alloc(4), { size: 2 ** 40 }), extraSize: 2 ** 30 })); return R.archive(b); } },
  { name: 'rar5: 10,000 members with crypt records cut short', kind: 'rar5', make: () => { const b = [R.main()]; for (let i = 0; i < 10_000; i++) b.push(R.file({ name: 'f' + i, data: 'xy', extra: Buffer.concat([R.vint(999), R.vint(1)]) })); return R.archive(b); } },
  { name: 'rar5: encryption header, then 64 MiB of garbage', kind: 'rar5', make: () => R.archive([R.cryptHeader(), Buffer.alloc(64 * MB, 0x41)], { end: false }) },
  { name: 'rar5: 64 MiB of 0xff after the signature', kind: 'rar5', make: () => Buffer.concat([R.SIG, Buffer.alloc(64 * MB, 0xff)]) },
  { name: 'rar5: 4,000 headers whose names claim the rest of 1 MiB', kind: 'rar5', make: () => {
    const N = 4000, M = MB, HDR = 24, total = 8 + N * HDR + M, parts = [R.SIG];
    for (let i = 0; i < N; i++) {
      const nameLen = total - (8 + i * HDR + 4 + 1 + 7 + 4);
      const v = Buffer.from([(nameLen & 0x7f) | 0x80, ((nameLen >> 7) & 0x7f) | 0x80, ((nameLen >> 14) & 0x7f) | 0x80, (nameLen >> 21) & 0x7f]);
      const body = Buffer.concat([Buffer.from([2, 0, 0, 0, 0, 0, 0]), v, Buffer.alloc(HDR - 16, 0x41)]);
      parts.push(Buffer.alloc(4), Buffer.from([body.length]), body);
    }
    parts.push(Buffer.alloc(M, 0x41));
    return Buffer.concat(parts);
  } },
  { name: 'rar5: 10,000 members with 2,047-byte names', kind: 'rar5', make: () => { const b = [R.main()]; for (let i = 0; i < 10_000; i++) b.push(R.file({ name: String(i).padStart(2047, 'n'), data: 'x' })); return R.archive(b); } },
  { name: 'rar5: 10,000 STM streams', kind: 'rar5', make: () => { const b = [R.main(), R.file({ name: 'a', data: 'x' })]; for (let i = 0; i < 10_000; i++) b.push(R.service({ name: 'STM', data: 'y', extra: R.record(7, Buffer.from(':s' + i)) })); return R.archive(b); } },
  { name: 'rar5: a stored 32 MiB member cut in half', kind: 'rar5', make: () => { const a = Buffer.from(R.archive([R.main(), R.file({ name: 'big', data: Buffer.alloc(32 * MB, 0x41) })], { end: false })); return a.subarray(0, a.length - 16 * MB); } },

  // ── What a PE carries (src/exe-contents.js) ──
  { name: 'exe: 65,535 types x 65,535 names declared', kind: 'exe', make: () => P.pe({ rsrcRaw: () => {
    const b = Buffer.alloc(4096);
    b.writeUInt16LE(0xFFFF, 14);
    for (let i = 0; i < 254; i++) { b.writeUInt32LE(10 + i, 16 + 8 * i); b.writeUInt32LE((0x80000000 | 2048) >>> 0, 20 + 8 * i); }
    b.writeUInt16LE(0xFFFF, 2048 + 14);
    return b;
  } }).bytes },
  { name: 'exe: every directory entry points at the root', kind: 'exe', make: () => P.pe({ rsrcRaw: () => {
    const b = Buffer.alloc(16 + 8 * 512);
    b.writeUInt16LE(512, 14);
    for (let i = 0; i < 512; i++) { b.writeUInt32LE(i, 16 + 8 * i); b.writeUInt32LE(0x80000000, 20 + 8 * i); }
    return b;
  } }).bytes },
  { name: 'exe: one 1 MiB blob under 10,000 names', kind: 'exe', make: () => exeTree(10_000, (i) => ({ size: MB, at: 0 })) },
  { name: 'exe: 512 leaves of 32 MiB declared, past the file', kind: 'exe', make: () => exeTree(512, () => ({ size: 32 * MB, at: 0 })) },
  { name: 'exe: 512 overlapping 16 MiB leaves, one byte apart', kind: 'exe', make: () => exeTree(512, (i) => ({ size: 16 * MB, at: i }), noise(16 * MB + 1024)) },
  { name: 'exe: 82 programs in its resources', kind: 'exe', make: () => {
    const prog = fs.readFileSync(path.join(REPO, 'examples', 'pe', 'example.exe'));
    const names = [];
    for (let i = 0; i < 82; i++) names.push({ name: 100 + i, langs: [{ lang: 0x409, data: Buffer.concat([prog, Buffer.from('#' + i)]) }] });
    return P.pe({ rsrc: P.resources([{ type: 'BINRES', names }]) }).bytes;
  } },
  { name: 'exe: a PE in a PE in a PE, eight deep', kind: 'exe', make: () => {
    let b = fs.readFileSync(path.join(REPO, 'examples', 'pe', 'rcdata-dropper.exe'));
    for (let i = 0; i < 7; i++) b = P.pe({ rsrc: P.resources([{ type: 10, names: [{ name: i, langs: [{ lang: 0, data: b }] }] }]) }).bytes;
    return b;
  } },
  { name: 'exe: a ZIP bomb in RCDATA (4 x 256 MiB of zeros)', kind: 'exe', make: () => P.pe({ rsrc: P.resources([{ type: 10, names: [{ name: 'BOMB', langs: [{ lang: 0, data: zipBomb(4, 256 * MB) }] }] }]) }).bytes },
  { name: 'exe: a ZIP bomb as the overlay', kind: 'exe', make: () => P.pe({ overlay: zipBomb(4, 256 * MB) }).bytes },
  { name: 'exe: 200 MiB of noise as the overlay', kind: 'exe', make: () => P.pe({ overlay: noise(200 * MB) }).bytes },
  { name: 'exe: a signature table that claims the whole overlay', kind: 'exe', make: () => {
    const built = P.pe({ overlay: noise(8 * MB), cert: Buffer.alloc(0) });
    built.bytes.writeUInt32LE(built.overlayAt, 0x40 + 24 + 96 + 32);
    built.bytes.writeUInt32LE(8 * MB, 0x40 + 24 + 96 + 36);
    return built.bytes;
  } },
].filter(c => !FILTER || c.name.includes(FILTER));

// Pseudo-random bytes (fast, deterministic).
function noise(n) {
  const w = new Uint32Array(Math.ceil(n / 4));
  let x = 0x9E3779B9;
  for (let i = 0; i < w.length; i++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; w[i] = x >>> 0; }
  return Buffer.from(w.buffer, 0, n);
}
// A PE whose RCDATA lists `n` leaves (`leaf(i)` gives size and where in
// `data` each starts); the data lies once in the resource section.
function exeTree(n, leaf, data) {
  const blob = data || noise(MB + 64);
  const names = [];
  for (let i = 0; i < n; i++) names.push({ name: i, langs: [{ lang: 0, data: Buffer.alloc(0), at: 0 }] });
  names[0].langs[0] = { lang: 0, data: blob };
  return P.pe({ rsrcRaw: (rva) => {
    const tree = [{ type: 10, names }];
    const b = P.resources(tree)(rva);
    const first = [];
    const walk = (o, level) => {
      const k = b.readUInt16LE(o + 12) + b.readUInt16LE(o + 14);
      for (let i = 0; i < k; i++) { const d = b.readUInt32LE(o + 20 + 8 * i); if (d & 0x80000000) { if (level < 2) walk(d & 0x7FFFFFFF, level + 1); } else first.push(d); }
    };
    walk(0, 0);
    const base = b.readUInt32LE(first[0]);
    first.forEach((e, i) => { const l = leaf(i); b.writeUInt32LE(base + (l.at || 0), e); b.writeUInt32LE(l.size, e + 4); });
    return b;
  } }).bytes;
}
// A ZIP of `count` members, each `size` zero bytes deflated.
function zipBomb(count, size) {
  const data = zlib.deflateRawSync(Buffer.alloc(size), { level: 9 });
  const crc = zlib.crc32 ? zlib.crc32(Buffer.alloc(size)) : 0;
  const locals = [], central = [];
  let off = 0;
  for (let i = 0; i < count; i++) {
    const name = Buffer.from('zeros' + i + '.bin');
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(8, 8);
    lh.writeUInt32LE(crc >>> 0, 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(size >>> 0, 22); lh.writeUInt16LE(name.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(8, 10);
    ch.writeUInt32LE(crc >>> 0, 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(size >>> 0, 24); ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(off, 42);
    locals.push(lh, name, data);
    central.push(ch, name);
    off += 30 + name.length + data.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(count, 8); end.writeUInt16LE(count, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat(locals.concat([cd, end]));
}

const hostBytes = (c, blob) => (c.host ? G[c.host](blob, c.opts).bytes : new Uint8Array(blob.buffer, blob.byteOffset, blob.byteLength));
// The whole buffer as Go's data start, loaded at `base`.
const flat = (b, base = 0) => ({ section: { addr: base, size: b.length, name: 'the data' }, reader: (a) => (a >= base && a < base + b.length ? { off: a - base, len: b.length - (a - base) } : null) });

function loadReaders() {
  const files = ['src/constants.js', 'src/util/bytes.js', 'src/hashes.js', 'src/mitre.js', 'src/trusted-cas.js',
    'src/binary-reader.js', 'src/renderer-helpers.js', 'src/binary-class.js', 'src/capabilities.js', 'src/binary-overlay.js',
    'src/binary-strings.js', 'src/binary-exports.js', 'src/inner-files.js', 'src/archive-analysis.js',
    'src/file-format.js', 'src/renderer-registry.js', 'src/exe-contents.js',
    'src/renderers/x509-renderer.js', 'src/renderers/go-binary.js', 'src/renderers/pe-renderer.js',
    'src/renderers/elf-renderer.js', 'src/renderers/macho-renderer.js', 'src/renderers/rar-renderer.js'];
  globalThis.window = globalThis;
  globalThis.throwIfAborted = () => {};
  const src = files.map(f => fs.readFileSync(path.join(REPO, f), 'utf8')).join('\n;\n') +
    '\n;({ GoBinary, PeRenderer, ElfRenderer, MachoRenderer, RarRenderer, ExeContents });';
  return vm.runInThisContext(src, { filename: 'loupe-readers.js' });
}

const rows = [];
function report(c, ms, mb, r) {
  const ok = ms !== null && ms < LIMIT;
  rows.push({ c, ms, ok });
  console.log((ok ? 'ok  ' : 'SLOW') + '  ' + c.name.padEnd(58) + String(ms === null ? '-' : Math.round(ms)).padStart(7) + ' ms ' + String(mb).padStart(5) + ' MB  ' + r);
}

async function main() {
  if (process.argv.includes('--node')) {
    const L = require(path.join(REPO, 'dist', 'loupe-mcp.js'));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-exe-hostile-'));
    const roots = L.LoupeFiles.makeRoots([dir]);
    const an = L.LoupeAnalyser.create({ timeoutMs: 120_000, memoryMb: 1400, cacheEntries: 1, maxBytes: 300 * MB });
    for (const c of cases) {
      const file = path.join(dir, c.kind === 'rar5' ? 'case.rar' : c.kind === 'exe' ? 'case.exe' : 'case.bin');
      fs.writeFileSync(file, c.kind === 'go' && !c.host ? G.elf(c.make()).bytes : hostBytes(c, Buffer.from(c.make())));
      const t0 = Date.now();
      let r;
      try {
        const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots, refresh: true });
        const root = entry.report.root;
        const go = (root.facts || []).find(g => g.key === 'go');
        let nodes = 0, depth = 0, skipped = {};
        const walk = (n, d) => { for (const k of n.children || []) { if (k.kind !== 'file') continue; nodes++; depth = Math.max(depth, d); const w = k.analysis && k.analysis.status !== 'analysed' ? (k.analysis.why || k.analysis.status) : null; if (w) skipped[w] = (skipped[w] || 0) + 1; walk(k, d + 1); } };
        walk(root, 1);
        r = (root.format && root.format.id) + ' ' + root.severity + ' children ' + (root.children || []).length +
          ' files ' + nodes + ' depth ' + depth + (Object.keys(skipped).length ? ' not analysed ' + JSON.stringify(skipped) : '') +
          (go ? ' go: ' + JSON.stringify(go.fields || go.pairs).slice(0, 120) : '');
      } catch (e) { r = 'THREW ' + String(e && e.message).slice(0, 120); }
      report(c, Date.now() - t0, '-', r);
      fs.unlinkSync(file);
    }
    await an.close();
    fs.rmdirSync(dir);
  } else {
    const M = loadReaders();
    for (const c of cases) {
      const blob = Buffer.from(c.make());
      const bytes = hostBytes(c, blob);
      if (global.gc) global.gc();
      const rss0 = process.memoryUsage().rss;
      const t0 = process.hrtime.bigint();
      let r;
      try {
        if (c.kind === 'rar5') {
          const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
          const f = await new M.RarRenderer().analyzeForSecurity(ab, 'case.rar');
          const why = {};
          for (const e of f._innerFiles || []) { const k = e.skip || (e.read() ? 'read' : 'unreadable'); why[k] = (why[k] || 0) + 1; }
          r = JSON.stringify(why) + (f.metadata['Encrypted Headers'] === 'yes' ? ' encrypted headers' : '') +
            ((f.incomplete || []).length ? ' incomplete: ' + f.incomplete.map(x => x.severity + ' ' + x.why.slice(0, 60)).join(' | ') : '');
        } else if (c.kind === 'exe') {
          const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
          const f = new M.PeRenderer().analyzeForSecurity(ab, 'case.exe');
          const ct = f.exeInfo.contents;
          const big = (f._innerFiles || []).reduce((m, e) => Math.max(m, e.size || 0), 0);
          r = 'members ' + (f._innerFiles || []).length + ' (largest ' + big + ') not listed ' + ct.notListed.length + (ct.limits.length ? ' limits: ' + ct.limits.join('; ').slice(0, 80) : '');
        } else if (c.host) {
          const Rn = { pe: M.PeRenderer, elf: M.ElfRenderer, macho: M.MachoRenderer }[c.host];
          const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
          const f = await new Rn().analyzeForSecurity(ab, 'case');
          const g = (f.peInfo || f.elfInfo || f.machoInfo).goBuildInfo;
          r = 'deps ' + g.depCount + ' kept ' + g.deps.length + ' others ' + g.othersCount + (g.problem ? ' problem: ' + g.problem : '');
        } else {
          const g = M.GoBinary.read(bytes, flat(bytes, c.base));
          r = g ? ('version ' + JSON.stringify(g.version) + ' deps ' + g.depCount + '/' + g.deps.length + ' replaced ' + g.replaced +
            ' others ' + g.othersCount + (g.problem ? ' problem: ' + g.problem.slice(0, 80) : '') + (g.dataOnly ? ' dataOnly' : '')) : 'no marker';
        }
      } catch (e) { r = 'THREW ' + (e && e.name) + ': ' + String(e && e.message).slice(0, 100); }
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      const mb = Math.round((process.memoryUsage().rss - rss0) / MB);
      report(c, ms, mb, r);
    }
  }
  const slow = rows.filter(x => !x.ok);
  console.log('\n' + rows.length + ' cases, ' + slow.length + ' over ' + LIMIT + ' ms');
  if (slow.length) process.exitCode = 1;
}
main();
