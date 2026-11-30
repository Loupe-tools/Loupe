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

test('toLatin1 maps one byte to one char at every length', () => {
  for (const n of [0, 1, 4095, 4096, 4097, 20000]) {
    const b = new Uint8Array(n).map((_, i) => (i * 37) & 0xFF);
    const want = Array.from(b, x => String.fromCharCode(x)).join('');
    assert.equal(B.toLatin1(b), want);
  }
});
