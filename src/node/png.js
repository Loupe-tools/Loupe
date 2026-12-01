'use strict';
// ════════════════════════════════════════════════════════════════════════════
// png.js — PNG to RGBA, for the Node build's `Image` (src/node/realm.js).
//
// The page decodes an image with the browser and reads its pixels from a
// canvas to look for a QR code (src/qr-decoder.js). Node has neither, so
// this decodes PNG, the format QR codes are usually sent in: every colour
// type and bit depth, palettes with transparency, Adam7 interlacing. Other
// formats are left undecoded (the report says so).
//
// Bounded: at most MAX_PIXELS pixels and MAX_BYTES of inflated data, or
// the image fails to load as a broken one would. Needs pako (vendored).
// ════════════════════════════════════════════════════════════════════════════

const NodePng = (() => {
  const MAX_PIXELS = 40 * 1000 * 1000;
  const MAX_BYTES = 256 * 1024 * 1024;
  const SIG = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
  const CHANNELS = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
  const ADAM7 = [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]];

  const isPng = (u8) => u8 && u8.length > 8 && SIG.every((b, i) => u8[i] === b);

  function u32(u8, o) { return ((u8[o] << 24) | (u8[o + 1] << 16) | (u8[o + 2] << 8) | u8[o + 3]) >>> 0; }

  function paeth(a, b, c) {
    const p = a + b - c;
    const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
    return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
  }

  // Undo the filters of `h` scanlines of `rowBytes` bytes from `src` at
  // `off`; returns the raw rows and the offset after them.
  function unfilter(src, off, rowBytes, h, bpp) {
    const out = new Uint8Array(rowBytes * h);
    for (let y = 0; y < h; y++) {
      if (off >= src.length) throw new Error('short image data');
      const ft = src[off++];
      const row = y * rowBytes;
      const prev = row - rowBytes;
      for (let x = 0; x < rowBytes; x++) {
        const raw = off + x < src.length ? src[off + x] : 0;
        const a = x >= bpp ? out[row + x - bpp] : 0;
        const b = y > 0 ? out[prev + x] : 0;
        const c = y > 0 && x >= bpp ? out[prev + x - bpp] : 0;
        let v;
        switch (ft) {
          case 0: v = raw; break;
          case 1: v = raw + a; break;
          case 2: v = raw + b; break;
          case 3: v = raw + ((a + b) >> 1); break;
          case 4: v = raw + paeth(a, b, c); break;
          default: throw new Error('bad filter');
        }
        out[row + x] = v & 0xFF;
      }
      off += rowBytes;
    }
    return { rows: out, off };
  }

  // One sample of channel `ch` of pixel `x` in a raw row, scaled to 8 bits.
  function sample(rows, rowStart, x, ch, channels, depth) {
    if (depth === 8) return rows[rowStart + x * channels + ch];
    if (depth === 16) return rows[rowStart + (x * channels + ch) * 2];
    const per = 8 / depth;
    const idx = x * channels + ch;
    const byte = rows[rowStart + Math.floor(idx / per)];
    const shift = 8 - depth * (idx % per + 1);
    return (byte >> shift) & ((1 << depth) - 1);
  }

  function decode(input) {
    const u8 = input instanceof Uint8Array ? input : new Uint8Array(input);
    if (!isPng(u8)) return null;
    let off = 8;
    let w = 0, h = 0, depth = 0, type = -1, interlace = 0;
    let palette = null, trns = null;
    const idat = [];
    let idatLen = 0;
    while (off + 8 <= u8.length) {
      const len = u32(u8, off);
      const t = String.fromCharCode(u8[off + 4], u8[off + 5], u8[off + 6], u8[off + 7]);
      const d = off + 8;
      if (d + len > u8.length) break;
      if (t === 'IHDR') {
        w = u32(u8, d); h = u32(u8, d + 4); depth = u8[d + 8]; type = u8[d + 9]; interlace = u8[d + 12];
      } else if (t === 'PLTE') palette = u8.subarray(d, d + len);
      else if (t === 'tRNS') trns = u8.subarray(d, d + len);
      else if (t === 'IDAT') { idat.push(u8.subarray(d, d + len)); idatLen += len; }
      else if (t === 'IEND') break;
      off = d + len + 4;
    }
    const channels = CHANNELS[type];
    if (!w || !h || !channels || ![1, 2, 4, 8, 16].includes(depth) || !idat.length) return null;
    if (w * h > MAX_PIXELS) return null;
    if (type === 3 && !palette) return null;
    const z = new Uint8Array(idatLen);
    let k = 0;
    for (const part of idat) { z.set(part, k); k += part.length; }
    let data;
    try { data = pako.inflate(z); } catch (_) { return null; }
    if (!data || data.length > MAX_BYTES) return null;
    const bpp = Math.max(1, (channels * depth) >> 3);
    const rgba = new Uint8ClampedArray(w * h * 4);
    const put = (rows, rowStart, x, px, py) => {
      const o = (py * w + px) * 4;
      let r, g, b, a = 255;
      if (type === 3) {
        const i = sample(rows, rowStart, x, 0, 1, depth);
        r = palette[i * 3] || 0; g = palette[i * 3 + 1] || 0; b = palette[i * 3 + 2] || 0;
        if (trns && i < trns.length) a = trns[i];
      } else if (type === 0 || type === 4) {
        const v = sample(rows, rowStart, x, 0, channels, depth);
        const scaled = depth < 8 ? Math.round(v * 255 / ((1 << depth) - 1)) : v;
        r = g = b = scaled;
        if (type === 4) a = sample(rows, rowStart, x, 1, channels, depth);
        else if (trns && trns.length >= 2) {
          const tv = (trns[0] << 8) | trns[1];
          const raw = depth === 16 ? ((rows[rowStart + x * 2] << 8) | rows[rowStart + x * 2 + 1]) : v;
          if (raw === tv) a = 0;
        }
      } else {
        r = sample(rows, rowStart, x, 0, channels, depth);
        g = sample(rows, rowStart, x, 1, channels, depth);
        b = sample(rows, rowStart, x, 2, channels, depth);
        if (type === 6) a = sample(rows, rowStart, x, 3, channels, depth);
        else if (trns && trns.length >= 6 && depth === 8 && r === trns[1] && g === trns[3] && b === trns[5]) a = 0;
      }
      rgba[o] = r; rgba[o + 1] = g; rgba[o + 2] = b; rgba[o + 3] = a;
    };
    try {
      if (!interlace) {
        const rowBytes = Math.ceil(w * channels * depth / 8);
        const { rows } = unfilter(data, 0, rowBytes, h, bpp);
        for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) put(rows, y * rowBytes, x, x, y);
      } else {
        let p = 0;
        for (const [x0, y0, dx, dy] of ADAM7) {
          const pw = Math.ceil((w - x0) / dx);
          const ph = Math.ceil((h - y0) / dy);
          if (pw <= 0 || ph <= 0) continue;
          const rowBytes = Math.ceil(pw * channels * depth / 8);
          const r = unfilter(data, p, rowBytes, ph, bpp);
          p = r.off;
          for (let y = 0; y < ph; y++) for (let x = 0; x < pw; x++) put(r.rows, y * rowBytes, x, x0 + x * dx, y0 + y * dy);
        }
      }
    } catch (_) {
      return null;
    }
    return { width: w, height: h, data: rgba };
  }

  return Object.freeze({ decode, isPng });
})();
