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
