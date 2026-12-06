'use strict';
// yara-offsets.test.js — YARA match offsets (bytes of the scanned buffer)
// as places in the shown text: compared with a per-byte reference built on
// TextDecoder, on texts that mix every shape the two can differ by; then a
// match at the end of a text of 17 M characters.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { YaraOffsets, lfNormalize } = loadModules(
  ['src/constants.js', 'src/yara-offsets.js'], { expose: ['YaraOffsets', 'lfNormalize'] });

const dec = (u8, ignoreBOM) => new TextDecoder('utf-8', { ignoreBOM: !!ignoreBOM }).decode(u8);
const enc = s => new TextEncoder().encode(s);

// The reference, one byte offset at a time. `text` is what a renderer shows
// for `bytes`: decoded (no leading BOM, U+FFFD for each maximal invalid
// sequence), then LF-normalised. Offset i is a character boundary when
// decoding the bytes before it and the bytes after it apart gives the same
// characters as decoding them whole; its place is the length of the
// normalised text before it. Between the CR and the LF of a pair the place
// is the LF's. Offset 0 is always place 0.
function reference(bytes) {
  const whole = dec(bytes);
  const out = new Map([[0, 0]]);
  for (let i = 1; i <= bytes.length; i++) {
    const pre = bytes.subarray(0, i);
    if (dec(pre) + dec(bytes.subarray(i), true) !== whole) continue;
    if (bytes[i - 1] === 0x0D && bytes[i] === 0x0A) {
      out.set(i, lfNormalize(dec(bytes.subarray(0, i - 1))).length);
    } else {
      out.set(i, lfNormalize(dec(pre)).length);
    }
  }
  return out;
}

function check(bytes, text, ref, label, r) {
  const all = [];
  for (let i = 0; i <= bytes.length + 2; i++) all.push(i);
  const got = YaraOffsets.lookup(bytes, text, all);
  for (let i = 0; i <= bytes.length + 2; i++) {
    assert.equal(got.get(i), ref.get(i), `${label}: byte offset ${i} of ${Buffer.from(bytes).toString('hex')}`);
  }
  // A few offsets at a time, as matches are: the walk runs ahead between
  // them.
  const pick = r || Math.random;
  for (let t = 0; t < 4; t++) {
    const few = [];
    for (let j = 1 + Math.floor(pick() * 3); j > 0; j--) few.push(Math.floor(pick() * (bytes.length + 1)));
    const g = YaraOffsets.lookup(bytes, text, few);
    for (const i of few) {
      assert.equal(g.get(i), ref.get(i), `${label}: byte offset ${i} of ${few} in ${Buffer.from(bytes).toString('hex')}`);
    }
  }
}

// A small deterministic PRNG (mulberry32).
function rng(seed) {
  return () => {
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PIECES = [
  'a', 'Z', '0', ' ', '\0', '\n', '\r\n', '\r', '\r\r\n', '\n\r',
  'é', '\u07FF', '\u0800', '€', '\uFFFD', '\uFEFF', '\uFFFF',
  '😀', '\u{10000}', '\u{10FFFF}',
].map(s => Array.from(enc(s))).concat([
  [0xFF], [0xFE], [0x80], [0xBF], [0xC0], [0xC1, 0xBF], [0xC0, 0xAF], [0xC2],
  [0xE2, 0x82], [0xE0, 0x80, 0x80], [0xE0, 0x9F, 0xBF], [0xED, 0xA0, 0x80], [0xED, 0xBF, 0xBF],
  [0xF0, 0x90, 0x80], [0xF0, 0x80, 0x80, 0x80], [0xF4, 0x90, 0x80, 0x80], [0xF5, 0x80],
  [0xEF, 0xBB, 0xBF],
]);

function randomBytes(r) {
  const out = [];
  if (r() < 0.3) out.push(0xEF, 0xBB, 0xBF);
  const n = 1 + Math.floor(r() * 40);
  for (let i = 0; i < n; i++) out.push(...PIECES[Math.floor(r() * PIECES.length)]);
  return Uint8Array.from(out);
}

test('decoded text: every byte offset is placed as the per-byte reference says', () => {
  const r = rng(0xA3);
  for (let t = 0; t < 1500; t++) {
    const bytes = randomBytes(r);
    const text = lfNormalize(dec(bytes));
    check(bytes, text, reference(bytes), 'case ' + t, r);
  }
});

test('each shape alone', () => {
  const cases = {
    bom: [0xEF, 0xBB, 0xBF, 0x61, 0x62],
    bomTwice: [0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF, 0x61],
    crlf: Array.from(enc('ab\r\ncd\r\n')),
    loneCr: Array.from(enc('ab\rcd\r')),
    nul: [0x61, 0x00, 0x00, 0x62],
    invalidTail: [0x61, 0xE2, 0x82],
    invalidMid: [0x61, 0xF0, 0x90, 0x80, 0x41, 0xFF, 0x42],
    astral: Array.from(enc('x😀y\u{10FFFF}')),
  };
  for (const [name, arr] of Object.entries(cases)) {
    const bytes = Uint8Array.from(arr);
    check(bytes, lfNormalize(dec(bytes)), reference(bytes), name, rng(name.length));
  }
});

test('the re-encoded text (the plain-text route): every code point start is placed', () => {
  const r = rng(7);
  for (let t = 0; t < 300; t++) {
    const bytes = randomBytes(r);
    let text = lfNormalize(dec(bytes));
    // Lone surrogates, as a renderer's own text may hold: TextEncoder
    // writes each as EF BF BD.
    if (t % 3 === 0) text = text.slice(0, 3) + '\uD800' + text.slice(3) + '\uDC00';
    const buf = enc(text);
    const ref = new Map();
    let b = 0;
    for (let i = 0; i < text.length;) {
      ref.set(b, i);
      const cp = text.codePointAt(i);
      const pair = cp >= 0x10000;
      b += cp < 0x80 ? 1 : cp < 0x800 ? 2 : pair ? 4 : 3;
      i += pair ? 2 : 1;
    }
    ref.set(b, text.length);
    assert.equal(b, buf.length);
    check(buf, text, ref, 'case ' + t, r);
  }
});

test('a text that keeps a leading U+FEFF, encoded back, keeps its place', () => {
  // Decoded from EF BB BF EF BB BF 61: the first mark is dropped, the
  // second is text; encoded back the buffer holds one mark, not dropped.
  const text = '\uFEFFa';
  const got = YaraOffsets.lookup(enc(text), text, [0, 3, 4]);
  assert.deepEqual([got.get(0), got.get(3), got.get(4)], [0, 1, 2]);
  const raw = Uint8Array.from([0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF, 0x61]);
  const g2 = YaraOffsets.lookup(raw, text, [0, 3, 6, 7]);
  assert.deepEqual([g2.get(0), g2.get(3), g2.get(6), g2.get(7)], [0, 0, 1, 2]);
});

test('an appended section that the text does not hold has no place', () => {
  const text = 'line one\nline \u20ac two\n';
  const bytes = Uint8Array.from([...enc('line one\r\nline \u20ac two\r\n'), ...enc('\r\n=== RENDERED DOM TEXT ===\r\nline one\r\n')]);
  const raw = enc('line one\r\nline \u20ac two\r\n').length;
  const tail = [raw, raw + 2, raw + 5, bytes.length];
  const got = YaraOffsets.lookup(bytes, text, [0, 5, raw - 2, ...tail]);
  assert.equal(got.get(0), 0);
  assert.equal(got.get(5), 5);
  assert.equal(got.get(raw - 2), text.length - 1);
  assert.equal(got.get(raw), text.length);   // the end of the text
  for (const o of tail.slice(1)) assert.equal(got.get(o), undefined, 'offset ' + o);
});

test('bytes the text was not decoded from: places stop at the first difference', () => {
  const text = 'abc\u00e9def';
  const bytes = Uint8Array.from([0x61, 0x62, 0x63, 0xC3, 0xA8, 0x64, 0x65, 0x66]);   // è, not é
  const got = YaraOffsets.lookup(bytes, text, [0, 1, 3, 5, 6, 8]);
  assert.equal(got.get(0), 0);
  assert.equal(got.get(1), 1);
  assert.equal(got.get(3), 3);
  for (const o of [5, 6, 8]) assert.equal(got.get(o), undefined);
  // A UTF-16 file scanned as its bytes: nothing past the start.
  const u16 = Uint8Array.from([0xFF, 0xFE, 0x61, 0x00]);
  const g2 = YaraOffsets.lookup(u16, 'a', [0, 2, 4]);
  assert.equal(g2.get(0), 0);
  assert.equal(g2.get(2), undefined);
  assert.equal(g2.get(4), undefined);
});

test('bytes that only look like the text when a check is skipped do not match it', () => {
  // Each buffer would give the text if continuation bytes, overlong forms
  // or encoded surrogates were let through: the walk stops at offset 0.
  const cases = [
    [[0xED, 0xA0, 0x80], '\uD800'],          // an encoded surrogate
    [[0xE0, 0x80, 0x80], '\u0000'],          // overlong, three bytes
    [[0xC0, 0x80], '\u0000'],                // overlong, two bytes
    [[0xE2, 0x82, 0x41], '\u2081'],          // a third byte that does not continue
    [[0xC3, 0x41], '\u00C1'],                // a second byte that does not continue
    [[0xF0, 0x9F, 0x98, 0x41], '\u{1F601}'],  // a fourth byte that does not continue
  ];
  for (const [arr, ch] of cases) {
    const pre = enc('ab');
    const bytes = Uint8Array.from([...pre, ...arr, 0x7A]);
    const text = 'ab' + ch + 'z';
    const got = YaraOffsets.lookup(bytes, text, [0, 2, 2 + arr.length, bytes.length]);
    const hex = Buffer.from(arr).toString('hex');
    assert.equal(got.get(0), 0, hex);
    assert.equal(got.get(2), 2, hex);
    assert.equal(got.get(2 + arr.length), undefined, hex);
    assert.equal(got.get(bytes.length), undefined, hex);
  }
});

test('offsets that are not byte offsets of the buffer are refused', () => {
  const bytes = enc('abc');
  const got = YaraOffsets.lookup(bytes, 'abc', [-1, 1.5, NaN, 4, 2 ** 40, '1', null, 1]);
  assert.equal(got.size, 1);
  assert.equal(got.get(1), 1);
  assert.equal(got.get(4), undefined);
  assert.equal(got.get(-1), undefined);
  assert.equal(YaraOffsets.lookup(bytes, 'abc', []).get(0), undefined);
  assert.equal(YaraOffsets.lookup(new Uint8Array(0), '', [0]).get(0), 0);
});

test('a match at the end of a text of 17 M characters is placed', () => {
  // Past 2^24 characters a structure with an entry per character fails
  // (a Map's limit); the walk keeps one entry per offset asked for. The
  // buffer is written in pieces: a line with a two-, a three- and a
  // four-byte character and CR LF, then the match.
  const line = 'abc\u00e9\u20ac\u{1F600}xyz\r\n';
  const lineBytes = enc(line);                      // 3+2+3+4+3+2 = 17 bytes
  const lineChars = lfNormalize(line).length;        // 3+1+1+2+3+1 = 11 code units
  const lines = Math.ceil(17_000_000 / lineChars);
  const needle = enc('NEEDLE');
  const bytes = new Uint8Array(lines * lineBytes.length + needle.length);
  for (let i = 0; i < lines; i++) bytes.set(lineBytes, i * lineBytes.length);
  bytes.set(needle, lines * lineBytes.length);
  const text = lfNormalize(line).repeat(lines) + 'NEEDLE';
  assert.ok(text.length > 17_000_000);

  const start = lines * lineBytes.length;
  const got = YaraOffsets.lookup(bytes, text, [start, start + needle.length, 17, 2]);
  assert.equal(got.get(start), lines * lineChars);
  assert.equal(got.get(start + needle.length), text.length);
  assert.equal(got.get(17), 11);
  assert.equal(got.get(2), 2);
  assert.equal(text.slice(got.get(start), got.get(start + needle.length)), 'NEEDLE');
});
