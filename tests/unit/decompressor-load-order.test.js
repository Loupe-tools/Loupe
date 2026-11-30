'use strict';
// decompressor-load-order.test.js — in the main bundle pako is a deferred
// vendor script that loads after src/decompressor.js. The pako check must
// happen at call time, not when decompressor.js is evaluated.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const { loadModules } = require('../helpers/load-bundle.js');

test('sync inflate works when pako loads after decompressor.js', () => {
  const { Decompressor } = loadModules(['src/decompressor.js', 'vendor/pako.min.js'], { expose: ['Decompressor'] });
  assert.equal(Decompressor._hasPako, true);
  const out = Decompressor.inflateSync(new Uint8Array(zlib.deflateSync(Buffer.from('loupe'))), 'zlib');
  assert.equal(Buffer.from(out).toString(), 'loupe');
});

test('no pako at all: sync inflate declines', () => {
  const { Decompressor } = loadModules(['src/decompressor.js'], { expose: ['Decompressor'] });
  assert.equal(Decompressor._hasPako, false);
  assert.equal(Decompressor.inflateSync(Uint8Array.of(1, 2, 3), 'zlib'), null);
});
