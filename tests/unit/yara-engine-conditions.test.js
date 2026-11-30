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
  assert.equal(ev('filesize == 4KB'), true);        // 4096-byte buffer
  assert.equal(ev('filesize < 1MB and 2MB == 2097152'), true);
  assert.equal(Y._evalCondition('any of ($a*)', { $a1: [{ offset: 1 }] }, [{ id: '$a1' }, { id: '$b' }], new Uint8Array(1), {}), true);
});

test('match offsets and lengths: @a[i], !a[i]', () => {
  const sm = { $a: [{ offset: 5, length: 3 }, { offset: 40, length: 7 }] };
  assert.equal(ev('@a == 5', sm), true);                // default index 1
  assert.equal(ev('@a[2] == 40 and !a[2] == 7', sm), true);
  assert.equal(ev('@a[3] == 0', sm), false);            // missing match: NaN
  assert.equal(ev('@a[3] != @a[3]', sm), true);
  assert.equal(ev('!a == 3', sm), true);
  assert.equal(ev('$a at @a[2]', sm), true);
});

test('big-endian integer reads', () => {
  const b = Uint8Array.of(0xCA, 0xFE, 0xBA, 0xBE);
  assert.equal(ev('uint32be(0) == 0xCAFEBABE', {}, b), true);
  assert.equal(ev('uint16be(2) == 0xBABE', {}, b), true);
  assert.equal(ev('uint16(0) == 0xFECA', {}, b), true);
});

test('for loops over ranges and string sets', () => {
  const sm = { $a: [{ offset: 1, length: 1 }, { offset: 8, length: 1 }, { offset: 20, length: 1 }] };
  const defs = [{ id: '$a' }, { id: '$b' }];
  const e = c => ev(c, sm, null, defs);
  assert.equal(e('for any i in (1..#a) : ( @a[i] == 8 )'), true);
  assert.equal(e('for all i in (1..#a) : ( @a[i] > 0 )'), true);
  assert.equal(e('for all i in (1..#a) : ( @a[i] > 5 )'), false);
  assert.equal(e('for 2 i in (1..#a) : ( @a[i] > 5 )'), true);
  assert.equal(e('for 3 i in (1..#a) : ( @a[i] > 5 )'), false);
  assert.equal(e('for none i in (1..#a) : ( @a[i] == 99 )'), true);
  assert.equal(e('for all i in (1..#b) : ( false )'), true);   // empty: vacuous
  assert.equal(e('for any i in (1..#b) : ( true )'), false);
  // The loop consumes its body: what follows is still evaluated.
  assert.equal(e('for any i in (1..#a) : ( @a[i] == 8 ) and #a == 3'), true);
  assert.equal(e('for any i in (1..#a) : ( @a[i] == 8 ) and #a == 4'), false);
  // Nested loops and `for … of` with the anonymous string.
  assert.equal(e('for any i in (1..2) : ( for any j in (1..#a) : ( @a[j] == i * 8 ) )'), true);
  assert.equal(e('for any of ($a, $b) : ( # > 2 )'), true);
  assert.equal(e('for all of ($a, $b) : ( $ )'), false);
  assert.equal(e('for any of ($a*) : ( @ == 1 and ! == 1 )'), true);
});

test('PE-in-buffer check with a loop', () => {
  // MZ at 16 whose e_lfanew points at "PE\0\0"; a stray MZ at 300 doesn't.
  const b = new Uint8Array(512);
  b.set([0x4D, 0x5A], 16); b[16 + 0x3C] = 0x80; b.set([0x50, 0x45, 0, 0], 16 + 0x80);
  b.set([0x4D, 0x5A], 300);
  const cond = 'for any i in (1..#mz) : ( uint32(@mz[i] + uint32(@mz[i] + 0x3C)) == 0x00004550 )';
  const defs = [{ id: '$mz' }];
  assert.equal(ev(cond, { $mz: [{ offset: 16 }, { offset: 300 }] }, b, defs), true);
  assert.equal(ev(cond, { $mz: [{ offset: 300 }] }, b, defs), false);
});

test('every bundled condition is fully tokenized', () => {
  // Same token pattern as `_evalBoolCondition`. Text it doesn't cover is
  // dropped, and a bare identifier only means something as a variable
  // declared by a `for` in the same condition.
  const src = Y._evalBoolCondition.toString();
  const m = src.match(/const rx = (\/.*\/gi);/);
  assert.ok(m, 'tokenizer regex not found');
  const rx = new Function('return ' + m[1])();
  const KEYWORDS = new Set(['and', 'or', 'not', 'at', 'of', 'in', 'them', 'any', 'all', 'none', 'for', 'filesize', 'true', 'false']);
  for (const f of fs.readdirSync(path.join(ROOT, 'src/rules')).filter(n => n.endsWith('.yar'))) {
    const parsed = Y.parseRules(fs.readFileSync(path.join(ROOT, 'src/rules', f), 'utf8'));
    for (const r of (parsed.rules || parsed)) {
      const left = r.condition.replace(rx, t => ' '.repeat(t.length)).trim();
      assert.equal(left, '', `${f} ${r.name}: condition text the evaluator would drop: ${JSON.stringify(left)}`);
      const declared = new Set([...r.condition.matchAll(/\bfor\s+\w+\s+(\w+)\s+in\b/gi)].map(x => x[1].toLowerCase()));
      for (const t of r.condition.match(rx) || []) {
        const tl = t.toLowerCase();
        if (!/^[a-z_]\w*$/.test(tl) || KEYWORDS.has(tl) || /^u?int(8|16|32)(be)?$/.test(tl) || tl.startsWith('is_')) continue;
        assert.ok(declared.has(tl), `${f} ${r.name}: unknown identifier ${JSON.stringify(t)}`);
      }
    }
  }
});
