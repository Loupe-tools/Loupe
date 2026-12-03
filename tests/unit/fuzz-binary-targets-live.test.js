'use strict';
// fuzz-binary-targets-live.test.js — the PE / ELF / Mach-O fuzz targets
// reach the parser.
//
// `analyzeForSecurity` catches its own exceptions and returns a fallback
// verdict, so a target whose module list misses a dependency still runs
// green: every iteration throws `X is not defined` inside the catch and
// the fuzzer mutates inputs against a no-op. The fuzzers do not run in
// CI, so this test feeds each target its real fixtures unmutated and
// requires a clean parse.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const TARGETS = path.resolve(__dirname, '..', 'fuzz', 'targets', 'binary');
const { parsedCleanly, failureMessage, assertNoSwallowedBug } =
  require('../fuzz/helpers/binary-invariants.js');

const isPe = b => b.length > 0x40 && b[0] === 0x4D && b[1] === 0x5A;
const isElf = b => b.length > 16 && b[0] === 0x7F && b[1] === 0x45 && b[2] === 0x4C && b[3] === 0x46;
const isMacho = b => {
  if (b.length < 28) return false;
  const m = b.readUInt32BE(0);
  return m === 0xCFFAEDFE || m === 0xCEFAEDFE || m === 0xFEEDFACF || m === 0xFEEDFACE || m === 0xCAFEBABE;
};

for (const [file, accepts, metadataKey] of [
  ['pe-renderer.fuzz.js', isPe, 'Machine'],
  ['elf-renderer.fuzz.js', isElf, 'Machine'],
  ['macho-renderer.fuzz.js', isMacho, 'CPU'],
]) {
  test(`${file}: real fixtures parse to the end`, async () => {
    const target = require(path.join(TARGETS, file));
    // Fixtures only: each target also carries a tiny synthetic header.
    const seeds = target.seeds.filter(b => b.length > 1024 && accepts(b));
    assert.ok(seeds.length >= 2, `expected fixtures of this format, got ${seeds.length}`);
    let withMetadata = 0;
    for (const seed of seeds) {
      await target.fuzz(seed);
      const f = target.lastFindings();
      assert.ok(parsedCleanly(f), `${seed.length}-byte seed: ${failureMessage(f)}`);
      if (f.metadata && Object.keys(f.metadata).length > 3) withMetadata++;
    }
    assert.ok(withMetadata >= 2, `only ${withMetadata} seed(s) produced metadata (${metadataKey} …)`);
  });
}

test('a swallowed programming error is reported, a parse error is not', () => {
  assert.throws(() => assertNoSwallowedBug({ autoExec: ['PE parsing partially failed: BinaryReader is not defined'] }), /swallowed/);
  assert.throws(() => assertNoSwallowedBug({ autoExec: ["ELF parsing partially failed: Cannot read properties of undefined (reading 'name')"] }), /swallowed/);
  assertNoSwallowedBug({ autoExec: ['PE parsing partially failed: Invalid PE signature (expected PE\\0\\0)'] });
  assertNoSwallowedBug({ autoExec: ['No ASLR', 'Imports VirtualAlloc'] });
  assertNoSwallowedBug({ autoExec: [] });
  // Any analyser's "Analysis incomplete" entry is checked the same way.
  assert.throws(() => assertNoSwallowedBug({ incomplete: [{ what: 'the workbook could not be read', why: "Cannot read properties of undefined (reading 'L')" }] }), /swallowed/);
  assertNoSwallowedBug({ incomplete: [{ what: 'the compound-file (OLE) structure could not be read', why: 'OLE: empty directory' }] });
});
