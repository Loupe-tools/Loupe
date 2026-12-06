'use strict';
// hta-renderer-linear.test.js — HtaRenderer reads the HTA:APPLICATION tag
// and the script blocks in linear time, and reads what the regexes it
// replaced read.
//
// `/<HTA:APPLICATION([^>]*)>/i` and
// `/<script([^>]*)>([\s\S]*?)<\/script\b[^>]*>/gi` scanned from every
// opener to the next `>` (or closing tag); a file of openers whose only
// `>` is at the very end cost its length squared, and a megabyte of them
// held the page for minutes. The cost is measured as regex-linear.test.js
// measures it: time at n against time at n/2, not a wall-clock bound.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(['src/constants.js', 'src/renderer-helpers.js', 'src/renderers/hta-renderer.js'], {
  expose: ['HtaRenderer', 'lfNormalize'],
});
const R = new ctx.HtaRenderer();
const REPO = path.resolve(__dirname, '..', '..');

// The readers as they were (the tag with the regex; the scripts with the
// regex over the text up to the last closing tag), for the comparison.
function oldAttrs(text) {
  const m = text.slice(0, text.lastIndexOf('>') + 1).match(/<HTA:APPLICATION([^>]*)>/i);
  return m ? m[1] : null;
}
function oldScripts(text) {
  const out = [];
  const rx = /<script([^>]*)>([\s\S]*?)<\/script\b[^>]*>/gi;
  let m;
  while ((m = rx.exec(text)) !== null) {
    const attrs = m[1] || '';
    const source = m[2].trim();
    const lang = attrs.match(/language\s*=\s*["']?(\w+)/i);
    const type = attrs.match(/type\s*=\s*["']?([^"'\s>]+)/i);
    out.push({ language: lang ? lang[1] : (type ? type[1] : ''), source, lines: source.split('\n').length });
  }
  return out;
}
const plain = (v) => JSON.parse(JSON.stringify(v));

// A small seeded generator, so a failure reproduces.
function rng(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
}
const PIECES = ['<HTA:APPLICATION', '<hta:Application', '<HTA:APPLICATIONX', '<HTA:APP', '<script', '<SCRIPT', '<scripts',
  '</script', '</SCRIPT', '</scripts', '</script ', '>', '>', '<', '/', ' ', '\n', '\r\n', 'a', 'x="y"', 'id=z',
  'language="VBScript"', "type='text/javascript'", 'language', '=', '"', 'İ', '\u212A'];

test('the tag and the script blocks read as the regexes read them', () => {
  const rand = rng(0x4854);
  for (let i = 0; i < 20000; i++) {
    const k = 1 + Math.floor(rand() * 14);
    let s = '';
    for (let j = 0; j < k; j++) s += PIECES[Math.floor(rand() * PIECES.length)];
    assert.equal(R._htaApplicationAttrs(s), oldAttrs(s), JSON.stringify(s));
    assert.deepEqual(plain(R._extractScripts(s)), oldScripts(s), JSON.stringify(s));
  }
});

test('the HTA fixtures read as before', () => {
  for (const rel of ['examples/web/example.hta', 'examples/web/obfuscated-loader.hta']) {
    const text = ctx.lfNormalize(fs.readFileSync(path.join(REPO, rel), 'utf8'));
    const attrs = R._htaApplicationAttrs(text);
    assert.equal(attrs, oldAttrs(text), rel);
    assert.notEqual(attrs, null, rel + ' has an HTA:APPLICATION tag');
    assert.ok(R._parseAttributes(attrs).length > 0, rel);
    const scripts = plain(R._extractScripts(text));
    assert.deepEqual(scripts, oldScripts(text), rel);
    assert.ok(scripts.length > 0, rel + ' has script blocks');
  }
});

// ── Linear time ──────────────────────────────────────────────────────────
const MB = 1 << 20;
const HOSTILE = {
  'unclosed HTA:APPLICATION openers': (n) => '<HTA:APPLICATION'.repeat(Math.ceil(n / 16)),
  'HTA:APPLICATION openers closed only at the end': (n) => '<hta:application '.repeat(Math.ceil(n / 17)) + '>',
  'unclosed <script openers': (n) => '<script'.repeat(Math.ceil(n / 7)),
  '<script openers, one closing tag at the end': (n) => '<script '.repeat(Math.ceil(n / 8)) + '</script>',
  '<script> blocks with no closing tag': (n) => '<script>x'.repeat(Math.ceil(n / 9)) + '>',
  'closing tags with no > until the end': (n) => '<script>' + '</script '.repeat(Math.ceil(n / 9)) + '>',
  '<': (n) => '<'.repeat(n) + '>',
};

function timeMin(fn, k) {
  let best = Infinity;
  for (let j = 0; j < k; j++) {
    const t = process.hrtime.bigint();
    fn();
    best = Math.min(best, Number(process.hrtime.bigint() - t) / 1e6);
  }
  return best;
}

// Time at n against time at n/2: about 2 when the work is linear, 4 when
// it is quadratic. Below a few milliseconds the ratio is noise, and a
// quadratic reader takes seconds at a megabyte.
function growth(fn, make) {
  const half = make(MB >> 1), full = make(MB);
  fn(half); // warm up
  const th = timeMin(() => fn(half), 5);
  const t = timeMin(() => fn(full), 5);
  return { t, th, ratio: t / Math.max(th, 0.001) };
}

const READERS = {
  _htaApplicationAttrs: (s) => R._htaApplicationAttrs(s),
  _extractScripts: (s) => R._extractScripts(s),
  analyzeForSecurity: (s) => R.analyzeForSecurity(new TextEncoder().encode(s).buffer),
};

for (const [what, make] of Object.entries(HOSTILE)) {
  test('linear on a megabyte of ' + what, () => {
    for (const [name, fn] of Object.entries(READERS)) {
      const g = growth(fn, make);
      if (g.t < 8) continue;
      assert.ok(g.ratio <= 2.8, `${name}: ${g.t.toFixed(1)} ms at ${MB} characters, ×${g.ratio.toFixed(2)} its time at half the size`);
    }
  });
}

test('a megabyte of openers closed at the end still reads its tag and blocks', () => {
  assert.equal(R._htaApplicationAttrs(HOSTILE['HTA:APPLICATION openers closed only at the end'](MB)).length,
    Math.ceil(MB / 17) * 17 - 16);
  // The second opener's `>` is the closing tag's: no block after it.
  const s = '<script language=JScript>a</script>' + '<script '.repeat(1000) + '</script>';
  const blocks = plain(R._extractScripts(s));
  assert.deepEqual(blocks, [{ language: 'JScript', source: 'a', lines: 1 }]);
  assert.deepEqual(blocks, oldScripts(s));
  const t = '<script>' + '</script '.repeat(1000) + '>';
  assert.deepEqual(plain(R._extractScripts(t)), oldScripts(t));
  assert.equal(R._extractScripts(t).length, 1);
});
