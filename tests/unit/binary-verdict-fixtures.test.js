'use strict';
// binary-verdict-fixtures.test.js — renderer risk tier of the native-binary
// fixtures in `examples/`.
//
// The fixtures are real software, so they are the cheapest calibration
// check there is: `cmd.exe` and `libcairo` must not be called risky, and
// the fixtures built to show one technique must still show it. Runs
// `analyzeForSecurity` in the vm harness, so YARA is not involved.
//
// A wider benign corpus is measured with
// `scripts/misc/binary_verdict_corpus.js`.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ROOT = path.resolve(__dirname, '..', '..');

const ctx = loadModules([
  'src/constants.js',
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
  'src/renderers/x509-renderer.js',
  'src/util/bytes.js',
  'src/renderers/go-binary.js',
  'src/exe-wrappers.js',
  'src/renderers/pe-renderer.js',
  'src/renderers/elf-renderer.js',
  'src/renderers/macho-renderer.js',
], { expose: ['PeRenderer', 'ElfRenderer', 'MachoRenderer'] });

function analyze(Renderer, rel) {
  const buf = fs.readFileSync(path.join(ROOT, rel));
  const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  return new Renderer().analyzeForSecurity(ab, path.basename(rel));
}

function highRows(findings) {
  return findings.riskReasons.filter(r => r.severity === 'high' || r.severity === 'critical');
}

test('benign system binaries are low', () => {
  // cmd.exe, an unsigned resource-only DLL, Microsoft's symsrv.dll, bash,
  // libcairo, a system dylib.
  const cases = [
    [ctx.PeRenderer, 'examples/pe/example.exe'],
    [ctx.PeRenderer, 'examples/pe/example.dll'],
    [ctx.PeRenderer, 'examples/pe/signed-example.dll'],
    [ctx.ElfRenderer, 'examples/elf/example'],
    [ctx.ElfRenderer, 'examples/elf/example.so'],
    [ctx.MachoRenderer, 'examples/macos-system/example.dylib'],
  ];
  for (const [Renderer, rel] of cases) {
    const f = analyze(Renderer, rel);
    assert.equal(f.risk, 'low', `${rel}: ${highRows(f).map(r => r.label).join(' | ')}`);
    assert.equal(highRows(f).length, 0, `${rel} has high rows`);
  }
});

test('a signed UPX-packed installer is medium: packing is one finding', () => {
  const f = analyze(ctx.PeRenderer, 'examples/pe/signed-example.exe');
  assert.equal(f.risk, 'medium');
  assert.ok(highRows(f).length >= 3, 'W+X sections, packer names and EP-in-W+X are all reported');
});

test('bytes appended after the Authenticode signature are critical', () => {
  const f = analyze(ctx.PeRenderer, 'examples/pe/overlay-post-authenticode.exe');
  assert.equal(f.risk, 'critical');
});

test('an executable embedded in a resource is reported high and lifts the tier', () => {
  const f = analyze(ctx.PeRenderer, 'examples/pe/rcdata-dropper.exe');
  assert.ok(highRows(f).some(r => r.category === 'embedded-payload'));
  assert.equal(f.risk, 'medium');
});

test('an XLL with an embedded payload is high: auto-exec and payload are independent', () => {
  const f = analyze(ctx.PeRenderer, 'examples/pe/example.xll');
  assert.equal(f.risk, 'high');
});

test('a dylib with a large high-entropy overlay is medium', () => {
  const f = analyze(ctx.MachoRenderer, 'examples/macos-system/overlay-random.dylib');
  assert.equal(f.risk, 'medium');
});

test('every reason row has a severity and a numeric delta', () => {
  const f = analyze(ctx.ElfRenderer, 'examples/elf/example');
  assert.ok(f.riskReasons.length > 0);
  assert.equal(typeof f.riskScore, 'number');
  for (const r of f.riskReasons) {
    assert.match(r.severity, /^(info|low|medium|high|critical)$/);
    assert.equal(typeof r.delta, 'number');
  }
});
