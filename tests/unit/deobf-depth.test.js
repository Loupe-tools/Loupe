'use strict';
// deobf-depth.test.js — the deobfuscation-depth measure
// (scripts/misc/deobf_depth.js) holds its floor: for every language and
// technique, at least as many obfuscated samples come back to their
// payload as tests/deobf-depth/floor.json records. When a decoder gets
// better, raise the floor with `node scripts/misc/deobf_depth.js
// --write-floor`; when a count drops, the decoder change took something
// away.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const D = require('../../scripts/misc/deobf_depth.js');

test('deobfuscation depth does not fall below its floor', async () => {
  const floor = JSON.parse(fs.readFileSync(D.FLOOR, 'utf8'));
  const results = await D.run({ seeds: 2 });
  const rows = D.summarise(results);
  const seen = new Set();
  const drops = [];
  for (const g of rows) {
    const key = g.lang + ' / ' + g.technique;
    seen.add(key);
    assert.ok(floor[key], 'no floor for ' + key + ': record one with node scripts/misc/deobf_depth.js --write-floor');
    const [want, of] = floor[key];
    if (g.whole < want) drops.push(key + ': ' + g.whole + ' of ' + g.n + ', the floor is ' + want + ' of ' + of);
  }
  for (const key of Object.keys(floor)) assert.ok(seen.has(key), 'the floor names ' + key + ', which the corpus no longer has');
  assert.deepEqual(drops, [], 'fewer samples got back than the floor:\n' + drops.join('\n'));
});

test('every payload is inert: reserved hosts only', () => {
  const { PAYLOADS } = require('../deobf-depth/payloads.js');
  for (const p of PAYLOADS) {
    const hosts = (p.text.match(/https?:\/\/[^/'"\s]+/g) || []).map(u => u.replace(/^https?:\/\//, ''));
    for (const h of hosts) {
      assert.ok(/\.invalid$/.test(h) || /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$/.test(h), p.lang + '/' + p.name + ' names ' + h);
    }
    for (const ioc of p.iocs) assert.ok(p.text.includes(ioc), p.lang + '/' + p.name + ': ' + ioc + ' is not in the payload');
    for (const c of p.commands) assert.ok(p.text.toLowerCase().includes(c.toLowerCase()), p.lang + '/' + p.name + ': ' + c + ' is not in the payload');
  }
});

test('the checked-in tool samples are the ones the manifest lists', () => {
  const dir = path.join(__dirname, '..', 'deobf-depth', 'samples');
  const man = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  const listed = new Set(man.samples.map(s => s.file));
  const onDisk = [];
  for (const lang of fs.readdirSync(dir)) {
    const d = path.join(dir, lang);
    if (!fs.statSync(d).isDirectory()) continue;
    for (const f of fs.readdirSync(d)) onDisk.push(lang + '/' + f);
  }
  assert.deepEqual(onDisk.sort(), Array.from(listed).sort());
});
