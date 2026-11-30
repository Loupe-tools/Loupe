'use strict';
// yara-rules-precision.test.js — bundled rules that used to fire on benign
// files: each case pins one true positive and the benign shape that must
// stay quiet.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const { YaraEngine } = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });
const RULES_DIR = path.join(__dirname, '..', '..', 'src', 'rules');
const source = fs.readdirSync(RULES_DIR).sort().map(f => fs.readFileSync(path.join(RULES_DIR, f), 'utf8')).join('\n');
const parsed = YaraEngine.parseRules(source);
const rules = parsed.rules || parsed;

function fired(bytes, formatTag) {
  const buf = typeof bytes === 'string' ? Uint8Array.from(Buffer.from(bytes, 'latin1')) : bytes;
  return new Set(Array.from(YaraEngine.scan(buf, rules, { context: { formatTag } }), r => r.ruleName));
}
const utf8 = s => Uint8Array.from(Buffer.from(s, 'utf8'));
const utf16 = s => Uint8Array.from(Buffer.from(s, 'utf16le'));

test('Right_To_Left_Override: RLO before an executable extension', () => {
  assert.ok(fired(utf8('attachment: invoice\u202Efdp.exe\n'), 'plaintext').has('Right_To_Left_Override'));
  assert.ok(fired(utf16('invoice\u202Egnp.scr'), 'lnk').has('Right_To_Left_Override'));
});

test('Right_To_Left_Override: stray U+202E bytes are not spoofing', () => {
  // Binary data contains E2 80 AE by chance; RTL text uses it legitimately.
  assert.ok(!fired(Uint8Array.of(0x89, 0x50, 0x4E, 0x47, 0xE2, 0x80, 0xAE, 0x00, 0x13), 'image').has('Right_To_Left_Override'));
  assert.ok(!fired(utf8('\u202Eשלום world\u202C and a readme.txt'), 'plaintext').has('Right_To_Left_Override'));
});

test('PDF_AutoOpen_Action: needs an active action, not just an initial view', () => {
  const view = '%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction [3 0 R /Fit] >> endobj\n';
  assert.ok(!fired(view, 'pdf').has('PDF_AutoOpen_Action'));
  const js = '%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 5 0 R >> endobj\n5 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n';
  assert.ok(fired(js, 'pdf').has('PDF_AutoOpen_Action'));
  const launch = '%PDF-1.4\n1 0 obj << /AA << /O 6 0 R >> >> endobj\n6 0 obj << /S /Launch /F (cmd.exe) >> endobj\n';
  assert.ok(fired(launch, 'pdf').has('PDF_AutoOpen_Action'));
});
