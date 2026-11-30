'use strict';
// vba-utils.test.js — VBA helper functions: the text fallback and
// autoExecPatterns. Real project reading, analyzeVba, stomping (T1564.007)
// are covered by vba-project.test.js; the YARA input by container-yara.test.js.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['src/vba-utils.js'],
  { expose: ['_parseVBATextFallback', 'autoExecPatterns'] },
);
const { _parseVBATextFallback, autoExecPatterns } = ctx;

// ── Helpers ─────────────────────────────────────────────────────────────────

function ascii(s) {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

// ── _parseVBATextFallback / autoExecPatterns smoke tests ──────────────────

test('_parseVBATextFallback: extracts module name from Attribute VB_Name', () => {
  const buf = ascii('Attribute VB_Name = "Sheet1"\r\n'
    + 'Sub Workbook_Open()\r\n'
    + 'Shell("calc.exe")\r\n'
    + 'End Sub\r\n');
  const mods = _parseVBATextFallback(buf);
  assert.ok(mods.length >= 1);
  assert.equal(mods[0].name, 'Sheet1');
});

test('autoExecPatterns: detects Workbook_Open + Shell', () => {
  const src = 'Sub Workbook_Open()\nShell("calc.exe")\nEnd Sub';
  const pats = autoExecPatterns(src);
  assert.ok(pats.some(p => /Workbook_Open/.test(p)));
  assert.ok(pats.some(p => /Shell/.test(p)));
});

test('autoExecPatterns: benign source returns empty array', () => {
  const out = autoExecPatterns('Function Add(a, b)\n  Add = a + b\nEnd Function');
  assert.equal(out.length, 0);
});
