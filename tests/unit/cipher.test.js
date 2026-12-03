'use strict';
// cipher.test.js — src/util/cipher.js (`LoupeCipher`): RC4 and AES against
// the FIPS-197 vectors and Node's own OpenSSL for every mode and key size.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { loadModules } = require('../helpers/load-bundle.js');

const { LoupeCipher } = loadModules(['src/util/cipher.js'], { expose: ['LoupeCipher'] });

const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const toHex = (u8) => Buffer.from(u8).toString('hex');
const rnd = (n, seed) => {
  const out = new Uint8Array(n);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < n; i++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; out[i] = x & 255; }
  return out;
};

test('AES block: FIPS-197 appendix C vectors, both directions', () => {
  const pt = hex('00112233445566778899aabbccddeeff');
  const cases = [
    ['000102030405060708090a0b0c0d0e0f', '69c4e0d86a7b0430d8cdb78070b4c55a'],
    ['000102030405060708090a0b0c0d0e0f1011121314151617', 'dda97ca4864cdfe06eaf70a0ec0d7191'],
    ['000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', '8ea2b7ca516745bfeafc49904b496089'],
  ];
  for (const [k, c] of cases) {
    assert.equal(toHex(LoupeCipher.aesEcb(hex(k), pt, false)), c);
    assert.equal(toHex(LoupeCipher.aesEcb(hex(k), hex(c), true, true)), toHex(pt));
  }
});

test('AES-CBC / ECB / CTR agree with OpenSSL for 128, 192 and 256-bit keys', () => {
  for (const bits of [128, 192, 256]) {
    const key = rnd(bits / 8, bits);
    const iv = rnd(16, bits + 1);
    const pt = rnd(1000, bits + 2);
    const cbc = crypto.createCipheriv(`aes-${bits}-cbc`, key, iv);
    const cbcCt = Buffer.concat([cbc.update(pt), cbc.final()]);
    assert.equal(toHex(LoupeCipher.aesCbc(key, Uint8Array.from(cbcCt), true, iv)), toHex(pt));
    // No IV given: the first block of the data is the IV.
    assert.equal(toHex(LoupeCipher.aesCbc(key, Uint8Array.from(Buffer.concat([iv, cbcCt])), true)), toHex(pt));
    const ecb = crypto.createCipheriv(`aes-${bits}-ecb`, key, null);
    const ecbCt = Buffer.concat([ecb.update(pt), ecb.final()]);
    assert.equal(toHex(LoupeCipher.aesEcb(key, Uint8Array.from(ecbCt), true)), toHex(pt));
    const ctr = crypto.createCipheriv(`aes-${bits}-ctr`, key, iv);
    const ctrCt = Buffer.concat([ctr.update(pt), ctr.final()]);
    assert.equal(toHex(LoupeCipher.aesCtr(key, Uint8Array.from(ctrCt), iv)), toHex(pt));
  }
});

test('AES-CTR carries the counter across bytes, not just the last one', () => {
  const key = rnd(16, 7);
  const iv = hex('00000000000000000000000000fffffe');
  const pt = rnd(100, 8);
  const c = crypto.createCipheriv('aes-128-ctr', key, iv);
  const ct = Buffer.concat([c.update(pt), c.final()]);
  assert.equal(toHex(LoupeCipher.aesCtr(key, Uint8Array.from(ct), iv)), toHex(pt));
});

test('AES-GCM decrypts and checks the tag (12-byte and other IV lengths, with AAD)', () => {
  for (const ivLen of [12, 16, 8]) {
    const key = rnd(32, ivLen);
    const iv = rnd(ivLen, ivLen + 3);
    const aad = rnd(20, 99);
    const pt = rnd(77, ivLen + 5);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const tag = c.getAuthTag();
    const r = LoupeCipher.aesGcmDecrypt(key, Uint8Array.from(Buffer.concat([ct, tag])), iv, { tagInData: true, aad });
    assert.equal(toHex(r.bytes), toHex(pt));
    assert.equal(r.tagOk, true);
    const bad = Uint8Array.from(Buffer.concat([ct, tag]));
    bad[0] ^= 1;
    const r2 = LoupeCipher.aesGcmDecrypt(key, bad, iv, { tagInData: true, aad });
    assert.equal(r2.tagOk, false);
    const r3 = LoupeCipher.aesGcmDecrypt(key, Uint8Array.from(ct), iv, {});
    assert.equal(toHex(r3.bytes), toHex(pt));
    assert.equal(r3.tagOk, null);
  }
});

test('RC4 agrees with the published test vectors', () => {
  const enc = (k, p) => toHex(LoupeCipher.rc4(new TextEncoder().encode(k), new TextEncoder().encode(p)));
  assert.equal(enc('Key', 'Plaintext'), 'bbf316e8d940af0ad3');
  assert.equal(enc('Wiki', 'pedia'), '1021bf0420');
  assert.equal(enc('Secret', 'Attack at dawn'), '45a01f645fc35b383552544b9bf5');
});

test('bad keys and IVs say what is wrong', () => {
  assert.throws(() => LoupeCipher.aesCbc(new Uint8Array(15), new Uint8Array(32), true, new Uint8Array(16)), /16, 24 or 32 bytes \(this one is 15\)/);
  assert.throws(() => LoupeCipher.aesCbc(new Uint8Array(16), new Uint8Array(32), true, new Uint8Array(8)), /16-byte IV/);
  assert.throws(() => LoupeCipher.rc4(new Uint8Array(0), new Uint8Array(4)), /key/);
  assert.throws(() => LoupeCipher.aesCtr(new Uint8Array(16), new Uint8Array(4), new Uint8Array(4)), /16-byte counter/);
});

test('AES-CFB-8 and CFB-128 agree with OpenSSL both ways, and with SP 800-38A F.3.7', () => {
  // NIST SP 800-38A F.3.7 CFB8-AES128.Encrypt, the first block.
  const k = hex('2b7e151628aed2a6abf7158809cf4f3c');
  const iv = hex('000102030405060708090a0b0c0d0e0f');
  const pt = hex('6bc1bee22e409f96e93d7e117393172aae2d');
  assert.equal(toHex(LoupeCipher.aesCfb(k, pt, iv, false, 8)), '3b79424c9c0dd436bace9e0ed4586a4f32b9');
  for (const bits of [128, 192, 256]) {
    const key = rnd(bits / 8, bits + 7);
    const v = rnd(16, bits + 8);
    const data = rnd(777, bits + 9);
    for (const seg of [8, 128]) {
      const c = crypto.createCipheriv(`aes-${bits}-cfb${seg === 8 ? '8' : ''}`, key, v);
      const ct = Buffer.concat([c.update(data), c.final()]);
      assert.equal(toHex(LoupeCipher.aesCfb(key, data, v, false, seg)), ct.toString('hex'), `CFB-${seg} encrypt ${bits}`);
      assert.equal(toHex(LoupeCipher.aesCfb(key, ct, v, true, seg)), toHex(data), `CFB-${seg} decrypt ${bits}`);
    }
  }
  assert.throws(() => LoupeCipher.aesCfb(k, pt, iv.subarray(0, 8), true, 8), /16-byte IV/);
  assert.throws(() => LoupeCipher.aesCfb(k, pt, iv, true, 64), /8 or 128/);
});
