'use strict';
// ════════════════════════════════════════════════════════════════════════════
// yara-prefilter.test.js — the Aho-Corasick literal prefilter in
// `YaraEngine.scan` must return exactly what the per-string reference
// `_findString` returns: same offsets, lengths, order, and 1000-match cap.
//
// The bulk check runs every string in every bundled rule pack over a
// deterministic adversarial buffer: each pattern is written as-is, in mixed
// and upper case, UTF-16LE, glued to word characters (fullword), and
// overlapping itself, with random filler between.
// ════════════════════════════════════════════════════════════════════════════

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const { YaraEngine: Y } = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });

const RULES_DIR = path.resolve(__dirname, '..', '..', 'src', 'rules');
const SOURCE = fs.readdirSync(RULES_DIR).filter(f => f.endsWith('.yar')).sort()
  .map(f => fs.readFileSync(path.join(RULES_DIR, f), 'utf8')).join('\n');

const parse = src => { const p = Y.parseRules(src); return p.rules || p; };
const latin1 = b => {
  let s = '';
  for (let i = 0; i < b.length; i += 32768) s += String.fromCharCode.apply(null, b.subarray(i, i + 32768));
  return s;
};
const ascii = s => Uint8Array.from(s, c => c.charCodeAt(0) & 0xFF);
const wide = s => {
  const b = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) b[i * 2] = s.charCodeAt(i) & 0xFF;
  return b;
};
const concat = parts => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

// Prefilter result for every string it owns must equal `_findString`.
function assertEquivalent(rules, bytes) {
  const pf = Y._literalPrefilter(rules);
  const got = Y._runPrefilter(bytes, pf);
  const text = latin1(bytes);
  const state = { lowerText: null };
  let compared = 0;
  for (const owner of pf.strDefs) {
    const want = Y._findString(text, bytes, owner.strDef, null, '', state);
    assert.deepEqual(got.get(owner.strDef), want,
      `${owner.strDef.id} ${owner.strDef.type} ${JSON.stringify(owner.strDef.pattern).slice(0, 60)}`);
    compared++;
  }
  return compared;
}

test('every bundled string matches the reference on adversarial input', () => {
  const rules = parse(SOURCE);
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) >>> 0) / 4294967296;
  const mixCase = s => Array.from(s, c => (rnd() < 0.5 ? c.toUpperCase() : c.toLowerCase())).join('');
  const parts = [];
  const filler = () => {
    const z = new Uint8Array(Math.floor(rnd() * 12));
    for (let i = 0; i < z.length; i++) z[i] = rnd() < 0.3 ? 0 : Math.floor(rnd() * 256);
    return z;
  };
  for (const r of rules) {
    for (const sd of r.strings) {
      if (sd.type === 'text') {
        const p = sd.pattern;
        for (const v of [p, mixCase(p), p.toUpperCase(), 'x' + p + '_', p + p.slice(0, 2) + p]) {
          parts.push(ascii(v), filler(), wide(v), filler());
        }
      } else if (sd.type === 'hex') {
        const hex = Y._parseHexPattern(sd.pattern) || [];
        parts.push(Uint8Array.from(hex, b => (b === -1 ? Math.floor(rnd() * 256) : b)), filler());
      }
    }
  }
  const compared = assertEquivalent(rules, concat(parts));
  assert.ok(compared > 2500, 'prefilter should own most bundled strings, got ' + compared);
});

test('modifier semantics: nocase, wide, ascii wide order, fullword, hex anchors', () => {
  const rules = parse(`
rule t {
  strings:
    $a = "Invoke" nocase
    $b = "cmd" fullword
    $c = "Shell" wide nocase
    $d = "run" ascii wide
    $e = { 4D ?? 90 00 [2-4] FF }
    $f = { ?? ?? 41 42 43 ?? }
    $g = "abab"
  condition: any of them
}`);
  const buf = concat([
    ascii('iNvOkE invoke INVOKE xcmd cmd_ cmd! (cmd)'),
    wide('SHELL shell sHeLl'), ascii('SHELL'),
    wide('run'), ascii(' run '),
    Uint8Array.of(0x4D, 1, 0x90, 0, 9, 9, 0xFF, 0x4D, 2, 0x90, 0, 7, 7, 0xFE),
    Uint8Array.of(1, 2, 0x41, 0x42, 0x43, 3, 0x41, 0x42, 0x43),
    ascii('ababab'),
  ]);
  assert.equal(assertEquivalent(rules, buf), 7);
  const got = Y._runPrefilter(buf, Y._literalPrefilter(rules));
  const ids = new Map([...got].map(([sd, m]) => [sd.id, m.length]));
  assert.equal(ids.get('$a'), 3);
  assert.equal(ids.get('$b'), 2);       // " cmd " and "(cmd)", not xcmd / cmd_
  assert.equal(ids.get('$c'), 3);       // wide only
  assert.equal(ids.get('$g'), 2);       // overlapping
  const run = [...got].find(([sd]) => sd.id === '$d')[1];
  assert.ok(run[0].length === 3 && run[1].length === 6, 'ascii matches come before wide');
});

test('the 1000-match cap applies per string, ascii first', () => {
  const rules = parse(`
rule c {
  strings:
    $a = "ab" ascii wide
  condition: $a
}`);
  assert.equal(rules[0].strings.length, 1);
  const buf = concat([wide('ab'.repeat(10)), ascii('ab'.repeat(1500))]);
  assertEquivalent(rules, buf);
  const m = [...Y._runPrefilter(buf, Y._literalPrefilter(rules)).values()][0];
  assert.equal(m.length, 1000);
  assert.ok(m.every(x => x.length === 2));
});

test('strings the prefilter cannot take still match through _findString', () => {
  const rules = parse(`
rule f {
  strings:
    $wild = { ?? ?? ?? }
    $re = /ev[a]l\\(/
    $uni = "\u0101x"
  condition: $wild and $re
}`);
  assert.equal(rules[0].strings.length, 3);
  const pf = Y._literalPrefilter(rules);
  assert.equal(pf.strDefs.length, 0);
  const res = Y.scan(ascii('xx eval( yy'), rules, {});
  assert.equal(res.length, 1);
});

test('scan() returns the same results with and without the prefilter', () => {
  const rules = parse(SOURCE);
  const files = ['examples/pe/example.exe', 'examples/windows-scripts/ps-obfuscation.ps1', 'examples/email/phishing-example.eml'];
  for (const rel of files) {
    const bytes = new Uint8Array(fs.readFileSync(path.resolve(__dirname, '..', '..', rel)));
    for (const formatTag of ['pe', 'ps1', 'eml', 'plaintext']) {
      const opts = { context: { formatTag } };
      assert.deepEqual(Y.scan(bytes, rules, opts), Y.scan(bytes, rules, Object.assign({ _noPrefilter: true }, opts)), rel + ' ' + formatTag);
    }
  }
});
