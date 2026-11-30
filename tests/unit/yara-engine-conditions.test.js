'use strict';
// yara-engine-conditions.test.js — condition arithmetic, and a guard that
// every bundled rule's condition is made only of tokens the evaluator
// understands (the tokenizer skips unknown text, which silently changes a
// condition's meaning instead of failing).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const { YaraEngine: Y } = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });
const ROOT = path.resolve(__dirname, '..', '..');

const ev = (cond, sm, bytes, defs) => Y._evalCondition(cond, sm || {}, defs || [{ id: '$a' }], bytes || new Uint8Array(4096), { formatTag: 'dmg' });

test('arithmetic in ranges, offsets, and uint arguments', () => {
  const at = off => ({ $a: [{ offset: off, length: 4 }] });
  assert.equal(ev('$a in (filesize - 512 .. filesize)', at(10)), false);
  assert.equal(ev('$a in (filesize - 512 .. filesize)', at(3700)), true);
  assert.equal(ev('$a at 2 * 8 + 4', at(20)), true);
  const pe = new Uint8Array(512);
  pe[0x3C] = 0x80; pe[0x84] = 0x50; pe[0x85] = 0x45;
  assert.equal(ev('uint16(uint32(0x3C) + 4) == 0x4550', {}, pe), true);
  assert.equal(ev('#a * 2 > 3', { $a: [{ offset: 1 }, { offset: 2 }] }), true);
  assert.equal(ev('10 - 2 - 3 == 5'), true);       // left-associative
  assert.equal(Y._evalCondition('any of ($a*)', { $a1: [{ offset: 1 }] }, [{ id: '$a1' }, { id: '$b' }], new Uint8Array(1), {}), true);
});

test('every bundled condition is fully tokenized', () => {
  // Same token pattern as `_evalBoolCondition`; whatever it doesn't cover
  // would be dropped.
  const src = Y._evalBoolCondition.toString();
  const m = src.match(/const rx = (\/.*\/gi);/);
  assert.ok(m, 'tokenizer regex not found');
  const rx = new Function('return ' + m[1])();
  for (const f of fs.readdirSync(path.join(ROOT, 'src/rules')).filter(n => n.endsWith('.yar'))) {
    const parsed = Y.parseRules(fs.readFileSync(path.join(ROOT, 'src/rules', f), 'utf8'));
    for (const r of (parsed.rules || parsed)) {
      const left = r.condition.replace(rx, t => ' '.repeat(t.length)).trim();
      assert.equal(left, '', `${f} ${r.name}: condition text the evaluator would drop: ${JSON.stringify(left)}`);
    }
  }
});
