'use strict';
// yara-format-tags.test.js — every format Loupe detects is a format the
// YARA engine knows.
//
// A rule's `applies_to` is resolved against the tags listed in
// `YaraEngine.FORMAT_PREDICATES`; `any` means "every tag listed there".
// A renderer whose dispatch id is in none of the lists is therefore
// invisible to every bundled rule, `any` included: files of that format
// are scanned and nothing can match.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ROOT = path.join(__dirname, '..', '..');
const { YaraEngine: Y } = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });

// The synthetic folder root has no bytes; nothing is scanned.
const NOT_SCANNED = new Set(['folder']);

const dispatchIds = () =>
  [...fs.readFileSync(path.join(ROOT, 'scripts', 'dispatch-manifest.toml'), 'utf8').matchAll(/^id = "([^"]+)"/gm)]
    .map(m => m[1]);

// The language tags `_sniffScriptKind` gives plain text.
const scriptKinds = () => {
  const src = fs.readFileSync(path.join(ROOT, 'src', 'renderer-registry.js'), 'utf8');
  const a = src.indexOf('static _sniffScriptKind(');
  const b = src.indexOf('\n  static ', a + 10);
  return [...new Set([...src.slice(a, b).matchAll(/return '([a-z0-9]+)'/g)].map(m => m[1]))];
};

test('every dispatch id is a known format tag', () => {
  const ids = dispatchIds();
  assert.ok(ids.length > 50, 'dispatch manifest parsed');
  const unknown = ids.filter(id => !NOT_SCANNED.has(id) && !Y._KNOWN_FORMAT_TAGS.has(id));
  assert.deepEqual(unknown, [],
    'add each to YaraEngine.FORMAT_PREDICATES (an is_<id> entry, and is_text_like if it is text)');
});

test('every script kind sniffed from plain text is a known format tag', () => {
  const kinds = scriptKinds();
  assert.ok(kinds.length >= 8, 'script kinds found: ' + kinds.join(', '));
  assert.deepEqual(kinds.filter(k => !Y._KNOWN_FORMAT_TAGS.has(k)), []);
});

test('a rule that applies to "any" runs on every detected format', () => {
  for (const id of dispatchIds()) {
    if (NOT_SCANNED.has(id)) continue;
    assert.equal(Y._matchesAppliesTo('any', id), true, id);
  }
  assert.equal(Y._matchesAppliesTo('any', 'decoded-payload'), false);
  assert.equal(Y._matchesAppliesTo('any', 'no-such-format'), false);
});

test('text formats are text_like, so the command-line and script rules see them', () => {
  for (const id of ['ics', 'scf', 'libraryms', 'mof', 'xslt', 'json', 'csv', 'reg', 'inf', 'url', 'plaintext']) {
    assert.equal(Y._matchesAppliesTo('text_like', id), true, id);
  }
  for (const id of ['pe', 'elf', 'macho', 'image', 'sqlite', 'zip']) {
    assert.equal(Y._matchesAppliesTo('text_like', id), false, id);
  }
});

// A tag a container adds to text it knows the language of (`au3`, an
// AutoIt script Loupe took out of a compiled program) never switches a rule
// off: every rule that reads plain text reads it, save the few that opt
// out by name (`!is_autoit`, rules that misread AutoIt syntax as their
// language's).
test('au3 text is read by every plain-text rule but those that opt out', () => {
  const rules = [];
  for (const f of fs.readdirSync(path.join(ROOT, 'src', 'rules'))) {
    if (!f.endsWith('.yar')) continue;
    rules.push(...Y.parseRules(fs.readFileSync(path.join(ROOT, 'src', 'rules', f), 'utf8')).rules);
  }
  const on = (tag) => new Set(rules.filter(r => Y._matchesAppliesTo(r.meta && r.meta.applies_to, tag)).map(r => r.name));
  const plain = on('plaintext'), au3 = on('au3');
  const optOut = rules.filter(r => /!is_autoit\b/.test(String(r.meta && r.meta.applies_to))).map(r => r.name).sort();
  assert.deepEqual([...plain].filter(n => !au3.has(n)).sort(), optOut);
  assert.deepEqual(optOut, ['JS_WMI_Execution', 'Standalone_HTA_VBScript_Indicators', 'VBS_Obfuscation_ChrW']);
  // The opt-outs are about another language's syntax, never command lines,
  // PowerShell, cmd or downloads.
  for (const n of optOut) assert.doesNotMatch(n, /PowerShell|^PS_|BAT_|CMD_|Download|LOLBin|Cradle/i, n);
  assert.ok(au3.has('PowerShell_Download_Cradle') && au3.has('BAT_Download_Execute') && au3.has('VBS_Download_Execute'));
  // The AutoIt rules read only AutoIt text.
  for (const n of ['AutoIt_Download_Execute', 'AutoIt_Download_To_UserDir_Execute', 'AutoIt_Registry_Run_Persistence']) {
    assert.ok(au3.has(n) && !plain.has(n), n);
  }
});

// An Inno Setup installer's listing (`[Inno Setup script].iss`, the
// installer reader's `scriptKind`) is plain text to the rules, as `au3` is:
// every rule that reads plain text reads it.
test('iss text is read by every plain-text rule', () => {
  const rules = [];
  for (const f of fs.readdirSync(path.join(ROOT, 'src', 'rules'))) {
    if (!f.endsWith('.yar')) continue;
    rules.push(...Y.parseRules(fs.readFileSync(path.join(ROOT, 'src', 'rules', f), 'utf8')).rules);
  }
  const on = (tag) => new Set(rules.filter(r => Y._matchesAppliesTo(r.meta && r.meta.applies_to, tag)).map(r => r.name));
  const plain = on('plaintext'), iss = on('iss');
  assert.deepEqual([...plain].filter(n => !iss.has(n)).sort(), []);
  assert.ok(Y.FORMAT_PREDICATES.is_inno.includes('iss'));
});

// A program's own data (src/exe-contents.js) is no format but where the
// bytes come from: a rule opts out of it with `!program-data`, and `any`
// does not take it in.
test('`!program-data` skips a rule only on a program\'s own data', () => {
  assert.equal(Y._matchesAppliesTo('any, !program-data', 'plaintext'), true);
  assert.equal(Y._matchesAppliesTo('any, !program-data', 'plaintext', false), true);
  assert.equal(Y._matchesAppliesTo('any, !program-data', 'plaintext', true), false);
  assert.equal(Y._matchesAppliesTo('any', 'plaintext', true), true);
  assert.equal(Y._matchesAppliesTo('any', 'program-data'), false);
  const rules = Y.parseRules('rule R\n{\n    meta:\n        applies_to = "any, !program-data"\n    strings:\n        $a = "MZ"\n    condition:\n        $a\n}\n\nrule C\n{\n    strings:\n        $a = "MZ"\n    condition:\n        $a and is_program_data\n}\n').rules;
  const hit = (programData) => Array.from(Y.scan(Buffer.from('xxMZxx'), rules, { context: { formatTag: 'plaintext', programData } }), r => r.ruleName).sort();
  assert.deepEqual(hit(false), ['R']);
  assert.deepEqual(hit(true), ['C']);
});
