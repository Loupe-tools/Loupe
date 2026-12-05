#!/usr/bin/env node
'use strict';
// exe_hostile.js — hostile Go build info and RAR5 headers at full size,
// with the time and memory each takes, in plain node (the vm harness of the
// unit tests distorts time). The same shapes, small, are pinned for
// correctness in tests/unit/go-binary.test.js and rar5-renderer.test.js.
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
  { name: 'go: pre-1.18 pointers at themselves, length 2^52', kind: 'go', make: () => { const b = Buffer.alloc(64); G.pointerHeader(0x1000 + 32, 0x1000 + 32).copy(b, 0); G.goString(0x1000, 2 ** 52).copy(b, 32); return b; }, vaToOff: (va) => (va >= 0x1000 && va < 0x1040 ? va - 0x1000 : -1) },
  { name: 'go/pe: a megabyte of dep lines in a PE', kind: 'go', host: 'pe', make: () => G.inlineHeader(goVersion, frame('dep\ta\tv1.0.0\th1:x\n'.repeat(55_000))) },
  { name: 'go/elf: a megabyte of dep lines in an ELF', kind: 'go', host: 'elf', make: () => G.inlineHeader(goVersion, frame('dep\ta\tv1.0.0\th1:x\n'.repeat(55_000))) },
  { name: 'go/macho: a megabyte of dep lines in a Mach-O', kind: 'go', host: 'macho', make: () => G.inlineHeader(goVersion, frame('dep\ta\tv1.0.0\th1:x\n'.repeat(55_000))) },

  { name: 'rar5: 50,000 stored members', kind: 'rar5', make: () => { const b = [R.main()]; for (let i = 0; i < 50_000; i++) b.push(R.file({ name: 'f' + i, data: 'x' })); return R.archive(b); } },
  { name: 'rar5: one member, an extra area of 1 MiB of empty records', kind: 'rar5', make: () => R.archive([R.main(), R.file({ name: 'a', data: 'x', extra: Buffer.alloc(MB, 0).fill(Buffer.from([1, 3])) })]) },
  { name: 'rar5: 10,000 members whose extra sizes lie', kind: 'rar5', make: () => { const b = [R.main()]; for (let i = 0; i < 10_000; i++) b.push(R.file({ name: 'f' + i, data: 'xy', extra: R.record(3, Buffer.alloc(4), { size: 2 ** 40 }), extraSize: 2 ** 30 })); return R.archive(b); } },
  { name: 'rar5: 10,000 members with crypt records cut short', kind: 'rar5', make: () => { const b = [R.main()]; for (let i = 0; i < 10_000; i++) b.push(R.file({ name: 'f' + i, data: 'xy', extra: Buffer.concat([R.vint(999), R.vint(1)]) })); return R.archive(b); } },
  { name: 'rar5: encryption header, then 64 MiB of garbage', kind: 'rar5', make: () => R.archive([R.cryptHeader(), Buffer.alloc(64 * MB, 0x41)], { end: false }) },
  { name: 'rar5: 64 MiB of 0xff after the signature', kind: 'rar5', make: () => Buffer.concat([R.SIG, Buffer.alloc(64 * MB, 0xff)]) },
  { name: 'rar5: a stored 32 MiB member cut in half', kind: 'rar5', make: () => { const a = Buffer.from(R.archive([R.main(), R.file({ name: 'big', data: Buffer.alloc(32 * MB, 0x41) })], { end: false })); return a.subarray(0, a.length - 16 * MB); } },
].filter(c => !FILTER || c.name.includes(FILTER));

const hostBytes = (c, blob) => (c.host ? G[c.host](blob).bytes : new Uint8Array(blob.buffer, blob.byteOffset, blob.byteLength));

function loadReaders() {
  const files = ['src/constants.js', 'src/util/bytes.js', 'src/hashes.js', 'src/mitre.js', 'src/trusted-cas.js',
    'src/binary-reader.js', 'src/renderer-helpers.js', 'src/binary-class.js', 'src/capabilities.js', 'src/binary-overlay.js',
    'src/binary-strings.js', 'src/binary-exports.js', 'src/inner-files.js', 'src/archive-analysis.js',
    'src/renderers/x509-renderer.js', 'src/renderers/go-binary.js', 'src/renderers/pe-renderer.js',
    'src/renderers/elf-renderer.js', 'src/renderers/macho-renderer.js', 'src/renderers/rar-renderer.js'];
  globalThis.window = globalThis;
  globalThis.throwIfAborted = () => {};
  const src = files.map(f => fs.readFileSync(path.join(REPO, f), 'utf8')).join('\n;\n') +
    '\n;({ GoBinary, PeRenderer, ElfRenderer, MachoRenderer, RarRenderer });';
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
      const file = path.join(dir, c.kind === 'rar5' ? 'case.rar' : 'case.bin');
      fs.writeFileSync(file, c.kind === 'go' && !c.host ? G.elf(c.make()).bytes : hostBytes(c, Buffer.from(c.make())));
      const t0 = Date.now();
      let r;
      try {
        const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots, refresh: true });
        const root = entry.report.root;
        const go = (root.facts || []).find(g => g.key === 'go');
        r = (root.format && root.format.id) + ' ' + root.severity + ' children ' + (root.children || []).length +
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
      const bytes = c.host ? G[c.host](blob).bytes : new Uint8Array(blob.buffer, blob.byteOffset, blob.byteLength);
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
          r = JSON.stringify(why) + (f.metadata['Encrypted Headers'] === 'yes' ? ' encrypted headers' : '');
        } else if (c.host) {
          const Rn = { pe: M.PeRenderer, elf: M.ElfRenderer, macho: M.MachoRenderer }[c.host];
          const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
          const f = await new Rn().analyzeForSecurity(ab, 'case');
          const g = (f.peInfo || f.elfInfo || f.machoInfo).goBuildInfo;
          r = 'deps ' + g.depCount + ' kept ' + g.deps.length + (g.problem ? ' problem: ' + g.problem : '');
        } else {
          const g = M.GoBinary.read(bytes, { vaToOff: c.vaToOff });
          r = g ? ('version ' + JSON.stringify(g.version) + ' deps ' + g.depCount + '/' + g.deps.length + ' replaced ' + g.replaced +
            ' unread ' + g.unread + (g.problem ? ' problem: ' + g.problem.slice(0, 80) : '') + (g.dataOnly ? ' dataOnly' : '')) : 'no marker';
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
