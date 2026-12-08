'use strict';
// util-bytes.test.js — LoupeBytes.indexOf / includes / toLatin1.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { LoupeBytes: B } = loadModules(['src/util/bytes.js'], { expose: ['LoupeBytes'] });

const naive = (h, n, f = 0, t = h.length) => {
  n = B.toBytes(n);
  const end = Math.min(t, h.length);
  outer: for (let i = Math.max(0, f); i + n.length <= end; i++) {
    for (let j = 0; j < n.length; j++) if (h[i + j] !== n[j]) continue outer;
    return i;
  }
  return -1;
};

test('indexOf matches a naive search, ranges included', () => {
  let s = 1;
  const r = () => (s = (s * 1103515245 + 12345) >>> 0) >>> 24;
  for (let k = 0; k < 5000; k++) {
    const h = new Uint8Array(200).map(() => r() % 4);
    const n = new Uint8Array(1 + (r() % 5)).map(() => r() % 4);
    const from = r() % 50, to = 100 + (r() % 120);
    assert.equal(B.indexOf(h, n, from, to), naive(h, n, from, to));
  }
  assert.equal(B.indexOf(Uint8Array.of(1, 2, 3), []), -1);
  assert.equal(B.indexOf(new TextEncoder().encode('xx Nullsoft yy'), 'Nullsoft'), 3);
  assert.equal(B.includes(Uint8Array.of(0x4C, 0x50, 0x69, 0x63), [0x50, 0x69]), true);
});

test('indexOf reads no byte past the end of its range, for every needle length', () => {
  // An array that counts the bytes each native search may look at: from
  // where it starts to the end of the array it is called on.
  let looked = 0;
  class Spy extends Uint8Array {
    indexOf(v, from) { looked += this.length - (from | 0); return super.indexOf(v, from); }
  }
  const hay = new Spy(4 * 1024 * 1024);
  hay.set([0x2F, 0x72], hay.length - 2);   // the needles' first bytes, at the very end
  for (const needle of ['/r', '/rustc/', '/rustc/0', 'dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX']) {
    looked = 0;
    // 1,000 ranges of 64 bytes at the start of a 4 MiB array.
    for (let k = 0; k < 1000; k++) assert.equal(B.indexOf(hay, needle, k * 64, k * 64 + 64), -1);
    assert.ok(looked <= 1000 * 64, needle + ': ' + looked + ' bytes looked at for 64,000 in the ranges');
  }
  // The same marker found past the ranges when the range reaches it.
  assert.equal(B.indexOf(hay, '/r', 0), hay.length - 2);
});

test('toLatin1 maps one byte to one char at every length', () => {
  for (const n of [0, 1, 4095, 4096, 4097, 20000]) {
    const b = new Uint8Array(n).map((_, i) => (i * 37) & 0xFF);
    const want = Array.from(b, x => String.fromCharCode(x)).join('');
    assert.equal(B.toLatin1(b), want);
  }
});
