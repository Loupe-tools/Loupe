'use strict';
// ════════════════════════════════════════════════════════════════════════════
// cipher.js — RC4 and AES (FIPS-197), small and synchronous.
//
// `LoupeCipher` is what Loupe decrypts with when it has the key: the PDF
// reader (an encrypted file that opens with no password, PDF 1.7 § 7.6)
// and the scratchpad's RC4 / AES steps (src/scratch-ops.js). WebCrypto is
// asynchronous and has no ECB and no raw CTR on every browser, and these
// payloads are a script's stage or a PDF's strings, not gigabytes, so the
// block function here works a byte at a time.
//
//   rc4(key, data)                         → Uint8Array
//   aesCbc(key, data, decrypt, iv, bare)   → Uint8Array (see below)
//   aesEcb(key, data, decrypt, bare)       → Uint8Array
//   aesCtr(key, data, counter)             → Uint8Array (both directions)
//   aesCfb(key, data, iv, decrypt, bits)   → Uint8Array (CFB-8 or CFB-128)
//   aesGcmDecrypt(key, data, iv, opts)     → { bytes, tagOk }
//
// Keys are 16, 24 or 32 bytes. Pure, no dependencies.
// ════════════════════════════════════════════════════════════════════════════

const LoupeCipher = {
  _T: null,

  rc4(key, data) {
    if (!key || !key.length) throw new Error('RC4 needs a key of at least one byte');
    const S = new Uint8Array(256);
    for (let i = 0; i < 256; i++) S[i] = i;
    for (let i = 0, j = 0; i < 256; i++) {
      j = (j + S[i] + key[i % key.length]) & 255;
      const t = S[i]; S[i] = S[j]; S[j] = t;
    }
    const out = new Uint8Array(data.length);
    for (let k = 0, i = 0, j = 0; k < data.length; k++) {
      i = (i + 1) & 255;
      j = (j + S[i]) & 255;
      const t = S[i]; S[i] = S[j]; S[j] = t;
      out[k] = data[k] ^ S[(S[i] + S[j]) & 255];
    }
    return out;
  },

  _tables() {
    if (LoupeCipher._T) return LoupeCipher._T;
    const exp = new Uint8Array(256), log = new Uint8Array(256);
    for (let i = 0, x = 1; i < 255; i++) { exp[i] = x; log[x] = i; x ^= ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xFF; }
    const mul = (a, b) => (a && b) ? exp[(log[a] + log[b]) % 255] : 0;
    const sbox = new Uint8Array(256), inv = new Uint8Array(256);
    for (let i = 0; i < 256; i++) {
      const b = i ? exp[(255 - log[i]) % 255] : 0;
      let s = b;
      for (let r = 1; r <= 4; r++) s ^= ((b << r) | (b >> (8 - r))) & 0xFF;
      s ^= 0x63;
      sbox[i] = s;
      inv[s] = i;
    }
    const m = (k) => Uint8Array.from({ length: 256 }, (_, a) => mul(a, k));
    LoupeCipher._T = { sbox, inv, m2: m(2), m3: m(3), m9: m(9), m11: m(11), m13: m(13), m14: m(14) };
    return LoupeCipher._T;
  },

  // Key schedule. Throws on a key that is not 16, 24 or 32 bytes.
  aesKey(key) {
    if (!key || (key.length !== 16 && key.length !== 24 && key.length !== 32)) {
      throw new Error('AES needs a key of 16, 24 or 32 bytes (this one is ' + (key ? key.length : 0) + ')');
    }
    const T = LoupeCipher._tables();
    const nk = key.length / 4, nr = nk + 6;
    const w = new Uint8Array(16 * (nr + 1));
    w.set(key);
    let rcon = 1;
    for (let i = nk; i < 4 * (nr + 1); i++) {
      let t = w.slice(4 * (i - 1), 4 * i);
      if (i % nk === 0) {
        t = Uint8Array.of(T.sbox[t[1]] ^ rcon, T.sbox[t[2]], T.sbox[t[3]], T.sbox[t[0]]);
        rcon = ((rcon << 1) ^ (rcon & 0x80 ? 0x1b : 0)) & 0xFF;
      } else if (nk > 6 && i % nk === 4) {
        t = t.map(b => T.sbox[b]);
      }
      for (let j = 0; j < 4; j++) w[4 * i + j] = w[4 * (i - nk) + j] ^ t[j];
    }
    return { w, nr };
  },

  // One block in place (`st`, 16 bytes), with `t` as scratch.
  aesBlock(ks, st, t, decrypt) {
    const T = LoupeCipher._tables();
    const { w, nr } = ks;
    const sb = decrypt ? T.inv : T.sbox;
    const add = (r) => { const o = 16 * r; for (let i = 0; i < 16; i++) st[i] ^= w[o + i]; };
    if (!decrypt) {
      add(0);
      for (let r = 1; r <= nr; r++) {
        for (let c = 0; c < 4; c++) for (let row = 0; row < 4; row++) t[4 * c + row] = sb[st[4 * ((c + row) & 3) + row]];
        if (r < nr) {
          for (let c = 0; c < 16; c += 4) {
            const a0 = t[c], a1 = t[c + 1], a2 = t[c + 2], a3 = t[c + 3];
            st[c] = T.m2[a0] ^ T.m3[a1] ^ a2 ^ a3;
            st[c + 1] = a0 ^ T.m2[a1] ^ T.m3[a2] ^ a3;
            st[c + 2] = a0 ^ a1 ^ T.m2[a2] ^ T.m3[a3];
            st[c + 3] = T.m3[a0] ^ a1 ^ a2 ^ T.m2[a3];
          }
        } else st.set(t);
        add(r);
      }
      return st;
    }
    add(nr);
    for (let r = nr - 1; r >= 0; r--) {
      for (let c = 0; c < 4; c++) for (let row = 0; row < 4; row++) t[4 * ((c + row) & 3) + row] = sb[st[4 * c + row]];
      st.set(t);
      add(r);
      if (r > 0) {
        for (let c = 0; c < 16; c += 4) {
          const a0 = st[c], a1 = st[c + 1], a2 = st[c + 2], a3 = st[c + 3];
          st[c] = T.m14[a0] ^ T.m11[a1] ^ T.m13[a2] ^ T.m9[a3];
          st[c + 1] = T.m9[a0] ^ T.m14[a1] ^ T.m11[a2] ^ T.m13[a3];
          st[c + 2] = T.m13[a0] ^ T.m9[a1] ^ T.m14[a2] ^ T.m11[a3];
          st[c + 3] = T.m11[a0] ^ T.m13[a1] ^ T.m9[a2] ^ T.m14[a3];
        }
      }
    }
    return st;
  },

  // PKCS#5 / #7 padding of a decrypted buffer, removed when well formed.
  _unpad(out) {
    const n = out.length;
    if (!n) return out;
    const pad = out[n - 1];
    if (pad >= 1 && pad <= 16 && pad <= n && out.subarray(n - pad).every(b => b === pad)) return out.subarray(0, n - pad);
    return out;
  },

  // CBC. Decrypting, the IV is the data's first block unless one is given,
  // and PKCS#5 padding is removed when it is well formed (unless `bare`);
  // encrypting adds none. A trailing partial block is dropped.
  aesCbc(key, data, decrypt, iv, bare) {
    const ks = LoupeCipher.aesKey(key);
    if (iv && iv.length !== 16) throw new Error('AES-CBC needs a 16-byte IV (this one is ' + iv.length + ')');
    const prev = Uint8Array.from(iv || data.subarray(0, 16));
    const body = decrypt && !iv ? data.subarray(16) : data;
    const n = body.length - (body.length % 16);
    const out = new Uint8Array(n);
    const st = new Uint8Array(16), t = new Uint8Array(16);
    for (let o = 0; o < n; o += 16) {
      if (decrypt) {
        for (let i = 0; i < 16; i++) st[i] = body[o + i];
        LoupeCipher.aesBlock(ks, st, t, true);
        for (let i = 0; i < 16; i++) { out[o + i] = st[i] ^ prev[i]; prev[i] = body[o + i]; }
      } else {
        for (let i = 0; i < 16; i++) st[i] = body[o + i] ^ prev[i];
        LoupeCipher.aesBlock(ks, st, t, false);
        out.set(st, o);
        prev.set(st);
      }
    }
    if (decrypt && n && !bare) return LoupeCipher._unpad(out);
    return out;
  },

  // ECB: every block on its own. Padding as for CBC.
  aesEcb(key, data, decrypt, bare) {
    const ks = LoupeCipher.aesKey(key);
    const n = data.length - (data.length % 16);
    const out = new Uint8Array(n);
    const st = new Uint8Array(16), t = new Uint8Array(16);
    for (let o = 0; o < n; o += 16) {
      st.set(data.subarray(o, o + 16));
      LoupeCipher.aesBlock(ks, st, t, !!decrypt);
      out.set(st, o);
    }
    if (decrypt && n && !bare) return LoupeCipher._unpad(out);
    return out;
  },

  // CTR with a 16-byte initial counter block, incremented as a 128-bit
  // big-endian number (NIST SP 800-38A). Encrypts and decrypts alike.
  aesCtr(key, data, counter) {
    const ks = LoupeCipher.aesKey(key);
    if (!counter || counter.length !== 16) throw new Error('AES-CTR needs a 16-byte counter block (nonce and counter)');
    return LoupeCipher._ctr(ks, data, Uint8Array.from(counter), 128);
  },

  // CFB (NIST SP 800-38A § 6.3) with an `bits`-bit segment: 8 (PyCrypto's
  // and PyCryptodome's default, one block operation per byte) or 128. The
  // IV is 16 bytes.
  aesCfb(key, data, iv, decrypt, bits) {
    const ks = LoupeCipher.aesKey(key);
    if (!iv || iv.length !== 16) throw new Error('AES-CFB needs a 16-byte IV (this one is ' + (iv ? iv.length : 0) + ')');
    const seg = bits === 128 ? 16 : bits === 8 || bits === undefined ? 1 : 0;
    if (!seg) throw new Error('AES-CFB segment size must be 8 or 128 bits');
    const reg = Uint8Array.from(iv);
    const out = new Uint8Array(data.length);
    const st = new Uint8Array(16), t = new Uint8Array(16);
    for (let o = 0; o < data.length; o += seg) {
      st.set(reg);
      LoupeCipher.aesBlock(ks, st, t, false);
      const n = Math.min(seg, data.length - o);
      for (let i = 0; i < n; i++) out[o + i] = data[o + i] ^ st[i];
      const fed = decrypt ? data.subarray(o, o + n) : out.subarray(o, o + n);
      if (seg === 16) { reg.set(fed); if (n < 16) break; } else { reg.copyWithin(0, 1); reg[15] = fed[0]; }
    }
    return out;
  },

  // Counter mode over `ctr` (copied by the caller); `bits` is how much of
  // the block's tail is the counter (128 for CTR, 32 for GCM).
  _ctr(ks, data, ctr, bits) {
    const out = new Uint8Array(data.length);
    const st = new Uint8Array(16), t = new Uint8Array(16);
    const low = 16 - bits / 8;
    for (let o = 0; o < data.length; o += 16) {
      st.set(ctr);
      LoupeCipher.aesBlock(ks, st, t, false);
      const n = Math.min(16, data.length - o);
      for (let i = 0; i < n; i++) out[o + i] = data[o + i] ^ st[i];
      for (let i = 15; i >= low; i--) { ctr[i] = (ctr[i] + 1) & 0xFF; if (ctr[i]) break; }
    }
    return out;
  },

  // GF(2^128) multiply, GCM bit order (NIST SP 800-38D § 6.3), x by y into x.
  _gfMul(x, y) {
    const z = new Uint8Array(16);
    const v = Uint8Array.from(y);
    for (let i = 0; i < 128; i++) {
      if (x[i >> 3] & (0x80 >> (i & 7))) for (let j = 0; j < 16; j++) z[j] ^= v[j];
      const lsb = v[15] & 1;
      for (let j = 15; j > 0; j--) v[j] = (v[j] >>> 1) | ((v[j - 1] & 1) << 7);
      v[0] >>>= 1;
      if (lsb) v[0] ^= 0xE1;
    }
    x.set(z);
  },

  _ghash(h, parts) {
    const y = new Uint8Array(16);
    for (const p of parts) {
      for (let o = 0; o < p.length; o += 16) {
        const n = Math.min(16, p.length - o);
        for (let i = 0; i < n; i++) y[i] ^= p[o + i];
        LoupeCipher._gfMul(y, h);
      }
    }
    return y;
  },

  _lenBlock(aBytes, cBytes) {
    const b = new Uint8Array(16);
    const put = (off, n) => {
      const bits = n * 8;
      // Up to 2^53: high word from division, low word from the remainder.
      const hi = Math.floor(bits / 0x100000000), lo = bits >>> 0;
      b[off] = (hi >>> 24) & 255; b[off + 1] = (hi >>> 16) & 255; b[off + 2] = (hi >>> 8) & 255; b[off + 3] = hi & 255;
      b[off + 4] = (lo >>> 24) & 255; b[off + 5] = (lo >>> 16) & 255; b[off + 6] = (lo >>> 8) & 255; b[off + 7] = lo & 255;
    };
    put(0, aBytes);
    put(8, cBytes);
    return b;
  },

  // GCM decryption. `data` is the ciphertext; with `opts.tagInData` its
  // last 16 bytes are the tag (the usual layout), or the tag is
  // `opts.tag`. `tagOk` is true / false when there is a tag to check,
  // null when there is none. The plaintext is returned either way: a
  // stage that does not authenticate is still worth reading.
  aesGcmDecrypt(key, data, iv, opts) {
    const o = opts || {};
    const ks = LoupeCipher.aesKey(key);
    if (!iv || !iv.length) throw new Error('AES-GCM needs an IV (nonce), usually 12 bytes');
    let body = data;
    let tag = o.tag || null;
    if (o.tagInData) {
      if (data.length < 16) throw new Error('AES-GCM: the data is shorter than its 16-byte tag');
      body = data.subarray(0, data.length - 16);
      tag = data.subarray(data.length - 16);
    }
    const aad = o.aad || new Uint8Array(0);
    const h = new Uint8Array(16);
    LoupeCipher.aesBlock(ks, h, new Uint8Array(16), false);
    let j0;
    if (iv.length === 12) {
      j0 = new Uint8Array(16);
      j0.set(iv);
      j0[15] = 1;
    } else {
      j0 = LoupeCipher._ghash(h, [LoupeCipher._padTo16(iv), LoupeCipher._lenBlock(0, iv.length)]);
    }
    const ctr = Uint8Array.from(j0);
    for (let i = 15; i >= 12; i--) { ctr[i] = (ctr[i] + 1) & 0xFF; if (ctr[i]) break; }
    const bytes = LoupeCipher._ctr(ks, body, ctr, 32);
    let tagOk = null;
    if (tag && tag.length) {
      const s = LoupeCipher._ghash(h, [LoupeCipher._padTo16(aad), LoupeCipher._padTo16(body), LoupeCipher._lenBlock(aad.length, body.length)]);
      const ek = Uint8Array.from(j0);
      LoupeCipher.aesBlock(ks, ek, new Uint8Array(16), false);
      tagOk = true;
      for (let i = 0; i < Math.min(16, tag.length); i++) if ((s[i] ^ ek[i]) !== tag[i]) { tagOk = false; break; }
    }
    return { bytes, tagOk };
  },

  _padTo16(b) {
    if (b.length % 16 === 0) return b;
    const out = new Uint8Array(b.length + 16 - (b.length % 16));
    out.set(b);
    return out;
  },
};
