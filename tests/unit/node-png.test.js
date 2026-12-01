'use strict';
// node-png.test.js — src/node/png.js, the Node build's PNG decoder (it lets
// the QR decoder read PNG images without a browser). Every colour type and
// bit depth, palettes with transparency, Adam7 interlacing, and refusals.

const test = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const path = require('node:path');
const { loadModules, REPO_ROOT } = require('../helpers/load-bundle.js');

const pako = require(path.join(REPO_ROOT, 'vendor', 'pako.min.js'));
const { NodePng } = loadModules(['src/node/png.js'], { expose: ['NodePng'], shims: { pako } });

function crc32(buf) {
  let c = ~0;
  for (const b of buf) { c ^= b; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xEDB88320 & -(c & 1)); }
  return ~c >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function png(w, h, depth, type, rows, extra, interlace) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = depth; ihdr[9] = type; ihdr[12] = interlace ? 1 : 0;
  return new Uint8Array(Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), chunk('IHDR', ihdr),
    ...(extra || []), chunk('IDAT', zlib.deflateSync(Buffer.from(rows))), chunk('IEND', Buffer.alloc(0)),
  ]));
}
const px = (img, x, y) => Array.from(img.data.slice((y * img.width + x) * 4, (y * img.width + x) * 4 + 4));

test('8-bit RGBA, with every filter type', () => {
  const w = 3, h = 5;
  const raw = [];
  for (let y = 0; y < h; y++) { for (let x = 0; x < w; x++) raw.push(x * 40, y * 30, 200, 255 - x); }
  // Filter each row with type y (0..4) the encoder's way.
  const rows = [];
  const bpp = 4, rb = w * 4;
  for (let y = 0; y < h; y++) {
    rows.push(y);
    for (let i = 0; i < rb; i++) {
      const cur = raw[y * rb + i], a = i >= bpp ? raw[y * rb + i - bpp] : 0, b = y ? raw[(y - 1) * rb + i] : 0, c = y && i >= bpp ? raw[(y - 1) * rb + i - bpp] : 0;
      const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
      const pred = [0, a, b, (a + b) >> 1, pa <= pb && pa <= pc ? a : pb <= pc ? b : c][y];
      rows.push((cur - pred) & 0xFF);
    }
  }
  const img = NodePng.decode(png(w, h, 8, 6, rows));
  assert.equal(img.width, 3);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) assert.deepEqual(px(img, x, y), [x * 40, y * 30, 200, 255 - x]);
});

test('grey 1-bit and 16-bit, RGB, palette with transparency, grey with alpha', () => {
  const g1 = NodePng.decode(png(10, 1, 1, 0, [0, 0b10100000, 0b01000000]));
  assert.deepEqual([0, 1, 2, 9].map(x => px(g1, x, 0)[0]), [255, 0, 255, 255]);
  const g16 = NodePng.decode(png(1, 1, 16, 0, [0, 0x80, 0x01]));
  assert.deepEqual(px(g16, 0, 0), [128, 128, 128, 255]);
  const rgb = NodePng.decode(png(1, 1, 8, 2, [0, 1, 2, 3]));
  assert.deepEqual(px(rgb, 0, 0), [1, 2, 3, 255]);
  const pal = NodePng.decode(png(2, 1, 4, 3, [0, 0x10], [chunk('PLTE', Buffer.from([9, 8, 7, 1, 2, 3])), chunk('tRNS', Buffer.from([0]))]));
  assert.deepEqual(px(pal, 0, 0), [1, 2, 3, 255]);
  assert.deepEqual(px(pal, 1, 0), [9, 8, 7, 0]);
  const ga = NodePng.decode(png(1, 1, 8, 4, [0, 50, 60]));
  assert.deepEqual(px(ga, 0, 0), [50, 50, 50, 60]);
});

test('Adam7 interlacing puts every pixel back where it belongs', () => {
  const w = 9, h = 9;
  const passes = [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]];
  const rows = [];
  for (const [x0, y0, dx, dy] of passes) {
    for (let y = y0; y < h; y += dy) {
      const line = [];
      for (let x = x0; x < w; x += dx) line.push(x * 10 + y);
      if (line.length) rows.push(0, ...line);
    }
  }
  const img = NodePng.decode(png(w, h, 8, 0, rows, null, true));
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) assert.equal(px(img, x, y)[0], x * 10 + y, x + ',' + y);
});

test('refuses what is not a PNG it can read', () => {
  assert.equal(NodePng.decode(new Uint8Array([0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0, 0, 0])), null);
  assert.equal(NodePng.decode(png(1, 1, 8, 6, [9, 1, 2, 3, 4])), null, 'bad filter');
  assert.equal(NodePng.decode(png(100000, 100000, 8, 0, [0])), null, 'too many pixels');
  assert.equal(NodePng.decode(png(4, 4, 8, 3, [0, 0, 0, 0, 0])), null, 'palette missing');
  const truncated = png(4, 4, 8, 0, [0, 1, 2, 3, 4]);
  assert.equal(NodePng.decode(truncated), null, 'too little data');
});
