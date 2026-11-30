'use strict';
// yara-regex-atom.test.js — `YaraEngine._regexAtom` must only return text
// that every match of the regex contains, or the scan would skip a regex
// that can match. Targeted cases, plus the invariant checked on every
// match the bundled regexes find in the example corpus.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const { YaraEngine: Y } = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });
const ROOT = path.resolve(__dirname, '..', '..');

test('extractor cases', () => {
  const cases = [
    ['powershell.{0,50}-enc', 'powershell'],
    ['\\bvstest\\.console(\\.exe)?\\s+\\/Settings:', 'vstest.console'],
    ['reg(\\.exe)?\\s+add\\s+HKCU\\\\Software', 'HKCU\\Software'],
    ['abc|defgh', null],                    // top-level alternation
    ['(abc|def)ghij', 'ghij'],              // alternation inside a group is skipped
    ['abcd?efgh', 'efgh'],                  // optional char breaks the run
    ['abcd+efgh', 'efgh'],                  // quantified char is dropped
    ['ab{2}cdef', 'cdef'],
    ['a{,5}bcd', 'bcd'],                    // `{,5}` is literal in JS, still breaks
    ['[abc]defg', 'defg'],
    ['[]x]yzw', 'yzw'],                     // `]` first in a class
    ['\\x41\\x42\\x43D', 'ABCD'],
    ['\\dabc\\w\\bdef', 'abc'],
    ['ab\\1cde', 'cde'],                    // backreference breaks
    ['ab\\u0041cde', 'cde'],
    ['ab', null],                           // too short
    ['(?=abc)xyz', 'xyz'],                  // lookahead skipped
    ['ca\\xe9xyz', 'xyz'],                  // non-ASCII literal breaks
    ['^abc$', 'abc'],
    ['a.bcd', 'bcd'],
  ];
  for (const [src, want] of cases) assert.equal(Y._regexAtom(src), want, src);
});

test('every match of a bundled regex contains its atom', () => {
  const rules = Y.parseRules(fs.readdirSync(path.join(ROOT, 'src/rules')).sort()
    .map(f => fs.readFileSync(path.join(ROOT, 'src/rules', f), 'utf8')).join('\n'));
  const list = rules.rules || rules;
  const walk = d => fs.readdirSync(d, { withFileTypes: true })
    .flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
  const texts = walk(path.join(ROOT, 'examples'))
    .filter(f => fs.statSync(f).size < 4 * 1024 * 1024)
    .map(f => {
      const b = fs.readFileSync(f);
      let s = '';
      for (let i = 0; i < b.length; i += 32768) s += String.fromCharCode.apply(null, b.subarray(i, i + 32768));
      return s;
    });
  let checked = 0;
  for (const r of list) {
    for (const s of r.strings) {
      if (s.type !== 'regex') continue;
      const atom = Y._regexAtom(s.pattern);
      if (!atom) continue;
      let rx;
      try { rx = new RegExp(s.pattern, 'g' + (s.nocase ? 'i' : '')); } catch (_) { continue; }
      const needle = s.nocase ? atom.toLowerCase() : atom;
      for (const t of texts) {
        rx.lastIndex = 0;
        let m, k = 0;
        while ((m = rx.exec(t)) && k++ < 100) {
          if (!m[0]) { rx.lastIndex++; continue; }
          const hay = s.nocase ? m[0].toLowerCase() : m[0];
          assert.ok(hay.includes(needle), `/${s.pattern}/ matched ${JSON.stringify(m[0].slice(0, 80))} without atom ${JSON.stringify(atom)}`);
          checked++;
        }
      }
    }
  }
  assert.ok(checked > 1000, 'expected many real matches to check, got ' + checked);
});
