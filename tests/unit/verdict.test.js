'use strict';
// verdict.test.js — `Verdict.compute(findings)`: the tier and its drivers.
//
// The verdict is a pure function of the evidence on `findings`:
//   tier = highest of (renderer's tier, any YARA hit, any decoded payload)
// and `drivers` are the rows at or above that tier.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { Verdict, IOC } = loadModules(
  ['src/constants.js', 'src/renderer-helpers.js', 'src/binary-class.js', 'src/verdict.js'],
  { expose: ['Verdict', 'IOC'] });

const yara = (name, severity, description) =>
  ({ type: IOC.YARA, url: 'x', severity, _yaraRuleName: name, description });
const pattern = (label, severity) => ({ type: IOC.PATTERN, url: label, severity });
const labels = v => v.drivers.map(d => d.source + ':' + d.label).join(' | ');

test('no evidence: low, explained, no drivers', () => {
  const v = Verdict.compute({ risk: 'low', externalRefs: [] });
  assert.equal(v.tier, 'low');
  assert.equal(v.explained, true);
  assert.equal(v.drivers.length, 0);
  assert.equal(Verdict.compute(null).tier, 'low');
  assert.equal(Verdict.compute({}).tier, 'low');
  assert.equal(Verdict.headline(v, {}).text, 'No threats detected');
});

test('a YARA hit lifts the tier to its severity and is the driver', () => {
  const f = { risk: 'low', externalRefs: [yara('PE_Process_Hollowing', 'high', 'hollowing'), yara('Info_Rule', 'info')] };
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'high');
  assert.equal(v.rendererTier, 'low');
  assert.equal(labels(v), 'yara:PE_Process_Hollowing');
  assert.equal(v.explained, true);
  assert.equal(Verdict.headline(v, f).text, 'HIGH RISK — YARA rule PE_Process_Hollowing');
});

test('removing the rule hit lowers the verdict again', () => {
  const f = { risk: 'low', externalRefs: [yara('Custom_Rule', 'critical')] };
  assert.equal(Verdict.update(f).tier, 'critical');
  f.externalRefs = [];
  assert.equal(Verdict.update(f).tier, 'low');
  assert.equal(f.verdict.tier, 'low');
  assert.equal(f.risk, 'low', 'the renderer tier is never written');
});

test('a decoded payload lifts the tier to its severity', () => {
  const f = { risk: 'low', encodedContent: [
    { severity: 'info', encoding: 'Base64', chain: ['Base64', 'text'] },
    { severity: 'high', encoding: 'Base64', chain: ['Base64', 'PowerShell'] },
  ] };
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'high');
  assert.equal(labels(v), 'decoded:Decoded content: Base64 → PowerShell');
});

test('the renderer tier is explained by its own rows at that tier', () => {
  const f = { risk: 'high', externalRefs: [
    pattern('Auto-open macro', 'high'), pattern('Shell call', 'high'), pattern('Hidden sheet', 'medium'),
    { type: IOC.URL, url: 'https://example.invalid/', severity: 'info' },
  ] };
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'high');
  assert.equal(labels(v), 'finding:Auto-open macro | finding:Shell call');
  assert.equal(v.driverCount, 2);
  assert.equal(Verdict.headline(v, f).text, 'HIGH RISK — Auto-open macro (+1 more)');
});

test('one high row explains a medium tier (the one-high rule)', () => {
  const v = Verdict.compute({ risk: 'medium', externalRefs: [pattern('Encrypted archive', 'high')] });
  assert.equal(v.explained, true);
  assert.equal(labels(v), 'finding:Encrypted archive');
});

test('a renderer tier above every row it left is unexplained', () => {
  const f = { risk: 'critical', externalRefs: [pattern('Broad host permissions', 'high'), pattern('Uses eval', 'medium')] };
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'critical');
  assert.equal(v.explained, false);
  // Falls back to the most severe rows so the banner still points somewhere.
  assert.equal(labels(v), 'finding:Broad host permissions');
  assert.equal(Verdict.headline(v, f).text, 'CRITICAL — Critical threats detected');

  const bare = Verdict.compute({ risk: 'medium', externalRefs: [] });
  assert.equal(bare.explained, false);
  assert.equal(Verdict.headline(bare, {}).text, 'MEDIUM RISK — Potential risks detected');
});

test('a reason passed to escalateRisk explains the tier', () => {
  const v = Verdict.compute({ risk: 'medium', externalRefs: [],
    riskReasons: [{ label: 'Contains VBA macros', severity: 'medium', category: '', source: '' }] });
  assert.equal(v.explained, true);
  assert.equal(labels(v), 'reason:Contains VBA macros');
});

test('renderer rows and YARA hits at the tier are both drivers; lower rows are not', () => {
  const f = { risk: 'high',
    externalRefs: [pattern('Embedded executable', 'high'), yara('Rule_High', 'high'), yara('Rule_Medium', 'medium')],
    encodedContent: [{ severity: 'medium', encoding: 'Hex' }] };
  const v = Verdict.compute(f);
  assert.equal(labels(v), 'finding:Embedded executable | yara:Rule_High');
});

test('YARA above the renderer: the renderer rows are not offered as the reason', () => {
  const f = { risk: 'medium', externalRefs: [pattern('Run key', 'medium'), yara('Mimikatz', 'critical')] };
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'critical');
  assert.equal(labels(v), 'yara:Mimikatz');
});

test('native binaries: build-hygiene reasons are never drivers', () => {
  const f = { risk: 'medium', externalRefs: [], riskReasons: [
    { label: 'No code signature', severity: 'medium', category: 'signing', source: 'macho' },
    { label: 'Embedded executable', severity: 'high', category: 'embedded-payload', source: 'pe' },
  ] };
  assert.equal(labels(Verdict.compute(f)), 'reason:Embedded executable');
});

test('tierOf: stored verdict first, renderer tier otherwise', () => {
  assert.equal(Verdict.tierOf(null), 'low');
  assert.equal(Verdict.tierOf({ risk: 'high' }), 'high');
  assert.equal(Verdict.tierOf({ risk: 'info' }), 'low');
  assert.equal(Verdict.tierOf({ risk: 'low', verdict: { tier: 'critical' } }), 'critical');
});

test('drivers are deduplicated, capped, and the count is kept', () => {
  const refs = [];
  for (let i = 0; i < 20; i++) refs.push(yara('Rule_' + (i % 12), 'high'));
  const v = Verdict.compute({ risk: 'low', externalRefs: refs });
  assert.equal(v.driverCount, 12);
  assert.equal(v.drivers.length, 8);
});

test('macro facts and rated indicators are renderer evidence', () => {
  const macros = Verdict.compute({ risk: 'medium', hasMacros: true, externalRefs: [] });
  assert.equal(macros.rendererExplained, true);
  assert.equal(labels(macros), 'finding:Contains macros');

  const auto = Verdict.compute({ risk: 'high', hasMacros: true, externalRefs: [],
    autoExec: [{ module: 'ThisDocument', patterns: ['AutoOpen', 'Document_Open'] }] });
  assert.equal(labels(auto), 'finding:Macro runs automatically (AutoOpen, Document_Open) in ThisDocument');

  // A binary keeps issue strings in autoExec; they are not macros.
  const bin = Verdict.compute({ risk: 'medium', externalRefs: [], autoExec: ['No ASLR', 'Imports VirtualAlloc'] });
  assert.equal(bin.rendererExplained, false);

  const qr = Verdict.compute({ risk: 'medium', externalRefs: [], interestingStrings: [
    { type: IOC.URL, url: 'https://evil.example/login', severity: 'medium', note: 'QR code payload' },
    { type: IOC.URL, url: 'https://example.invalid/', severity: 'info' },
  ] });
  assert.equal(labels(qr), 'finding:QR code payload: https://evil.example/login');
});

test('rendererExplained is about the renderer alone, whatever YARA adds', () => {
  const f = { risk: 'critical', externalRefs: [pattern('Broad host permissions', 'high'), yara('Some_Rule', 'critical')] };
  const v = Verdict.compute(f);
  assert.equal(v.explained, true);
  assert.equal(v.rendererExplained, false);
});

// ── Files inside (the contents scan, src/app/app-inner-scan.js) ────────────

const inner = (items) => ({ state: 'done', total: items.length, items });
const item = (path, tier, reason, extra) =>
  Object.assign({ path, name: path, status: 'done', tier, reason: reason || '', reasonIsInner: false }, extra);

test('a file inside lifts the tier to its verdict and is named as the driver', () => {
  const f = { risk: 'low', externalRefs: [], inner: inner([
    item('readme.txt', 'low'),
    item('invoice.docm', 'critical', 'Macro runs automatically (AutoOpen) in ThisDocument'),
  ]) };
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'critical');
  assert.equal(v.rendererTier, 'low');
  assert.equal(v.explained, true);
  assert.equal(labels(v), 'inner:invoice.docm: Macro runs automatically (AutoOpen) in ThisDocument');
  assert.equal(Verdict.headline(v, f).text,
    'CRITICAL — invoice.docm: Macro runs automatically (AutoOpen) in ThisDocument');
  assert.match(Verdict.headline(v, f).lines[0], /^critical · Inside · invoice\.docm: /);
});

test('a nested file is named by its path through the containers', () => {
  const zip = item('invoice.zip', 'high', 'invoice.docm: Contains macros', { reasonIsInner: true });
  assert.equal(Verdict.innerLabel(zip), 'invoice.zip › invoice.docm: Contains macros');
  assert.equal(Verdict.innerLabel(item('a.bin', 'medium')), 'a.bin');
  const v = Verdict.compute({ risk: 'low', externalRefs: [], inner: inner([zip]) });
  assert.equal(labels(v), 'inner:invoice.zip › invoice.docm: Contains macros');
});

test('files that are low, or were not analysed, do not move the verdict', () => {
  const f = { risk: 'low', externalRefs: [], inner: inner([
    item('a.txt', 'low'),
    { path: 'big.iso', name: 'big.iso', status: 'skipped', why: 'size', tier: 'low', reason: '' },
  ]) };
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'low');
  // The file not analysed is noted (info), not rated.
  assert.deepEqual(Array.from(v.drivers, d => [d.source, d.severity]), [['incomplete', 'info']]);
});

test("the container's own findings come before a file inside at the same severity", () => {
  const f = { risk: 'high', externalRefs: [pattern('Sender is spoofed', 'high')],
    inner: inner([item('form.html', 'high', 'Credential form')]) };
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'high');
  assert.equal(labels(v), 'finding:Sender is spoofed | inner:form.html: Credential form');
});

test('the rows that mirror inner items for the sidebar are not counted twice', () => {
  const mirrored = Object.assign(pattern('invoice.docm: Contains macros', 'medium'), { _inner: true });
  const f = { risk: 'low', externalRefs: [mirrored],
    inner: inner([item('invoice.docm', 'medium', 'Contains macros')]) };
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'medium');
  assert.equal(v.driverCount, 1);
  assert.equal(v.drivers[0].source, 'inner');
  // And a mirrored row alone (no item behind it) is not renderer evidence.
  const orphan = Verdict.compute({ risk: 'medium', externalRefs: [mirrored] });
  assert.equal(orphan.rendererExplained, false);
});

// ── What could not be read (`analysisIncomplete`, constants.js) ────────────
const { analysisIncomplete, incompleteSeverity } = loadModules(['src/constants.js'], { expose: ['analysisIncomplete', 'incompleteSeverity'] });

test('a lost analysis of a format that can carry active content is medium, and says what was lost', () => {
  const f = { risk: 'low', externalRefs: [] };
  analysisIncomplete(f, 'the VBA project could not be read', 'bad sector chain', incompleteSeverity('doc'));
  analysisIncomplete(f, 'the VBA project could not be read', 'again');   // once per thing
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'medium');
  assert.equal(v.rendererTier, 'low');
  assert.equal(v.explained, true);
  assert.equal(labels(v), 'incomplete:Analysis incomplete: the VBA project could not be read (bad sector chain)');
  assert.equal(f.externalRefs.filter(r => r._incomplete).length, 1);
  assert.match(Verdict.headline(v, f).text, /^MEDIUM RISK — Analysis incomplete: the VBA project/);
});

test('a lost analysis of a passive format is noted, not rated; the headline does not say "no threats"', () => {
  const f = { risk: 'low', externalRefs: [] };
  analysisIncomplete(f, 'the image could not be decoded', 'truncated', incompleteSeverity('image'));
  const v = Verdict.compute(f);
  assert.equal(v.tier, 'low');
  assert.equal(v.incomplete.length, 1);
  assert.equal(v.drivers[0].source, 'incomplete');
  assert.equal(v.drivers[0].severity, 'info');
  assert.match(Verdict.headline(v, f).text, /^Analysis incomplete: the image/);
});

test('a file inside that could not be read lifts the container to medium; one past a limit is noted, not rated', () => {
  const skipped = (path, why) => ({ path, name: path, status: 'skipped', why, tier: 'low', reason: '' });
  const v = Verdict.compute({ risk: 'low', externalRefs: [], inner: inner([item('a.txt', 'low'), skipped('payload.exe', 'unreadable')]) });
  assert.equal(v.tier, 'medium');
  assert.match(labels(v), /^incomplete:Analysis incomplete: a file inside could not be read: payload\.exe$/);
  const crashed = Verdict.compute({ risk: 'low', externalRefs: [], inner: inner([skipped('x.doc', 'error')]) });
  assert.equal(crashed.tier, 'medium');
  const packed = Verdict.compute({ risk: 'low', externalRefs: [], inner: inner([skipped('a.bin', 'unsupported'), skipped('b.bin', 'encrypted')]) });
  assert.equal(packed.tier, 'low');
  assert.match(Verdict.headline(packed).text, /^Analysis incomplete: 2 files inside were not analysed/);
  // Past the scan's size limit or a limit on what is read: noted, not
  // rated, so the container is not "no threats" over a file not read.
  for (const why of ['size', 'limit']) {
    const v2 = Verdict.compute({ risk: 'low', externalRefs: [], inner: inner([skipped('x', why)]) });
    assert.equal(v2.tier, 'low', why);
    assert.equal(v2.incomplete.length, 1, why);
    assert.equal(v2.incomplete[0].severity, 'info', why);
    assert.match(Verdict.headline(v2).text, /^Analysis incomplete: a file inside was not analysed: x$/, why);
  }
  for (const why of ['depth', 'empty', 'payload']) {
    const v2 = Verdict.compute({ risk: 'low', externalRefs: [], inner: inner([skipped('x', why)]) });
    assert.equal(v2.tier, 'low', why);
    assert.equal(v2.incomplete.length, 0, why);
  }
});
