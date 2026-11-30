'use strict';
// ════════════════════════════════════════════════════════════════════════════
// hash.worker.js — file digests off the main thread.
//
// Chromium's `crypto.subtle.digest` hashes on the calling thread, and MD5
// is JS, so hashing a 96 MB binary cost ~1.4 s of main-thread time. This
// worker computes them instead. Bundled after `src/hashes.js`
// (`_md5Bytes`); spawned only through `WorkerManager.runHash`.
//
//   in:  { buffer: ArrayBuffer (transferred),
//          whole: boolean,            // MD5 + SHA-1 + SHA-256 of all of it
//          ranges: [[start, end], …] } // SHA-256 of each sub-range
//   out: { event: 'done', md5?, sha1?, sha256?, ranges: [hex, …] }
//        { event: 'error', message }
// ════════════════════════════════════════════════════════════════════════════

self.onmessage = async function (ev) {
  const msg = (ev && ev.data) || {};
  try {
    const u8 = new Uint8Array(msg.buffer);
    const hex = (b) => {
      const v = new Uint8Array(b);
      let s = '';
      for (let i = 0; i < v.length; i++) s += v[i].toString(16).padStart(2, '0');
      return s;
    };
    const out = { event: 'done', ranges: [] };
    if (msg.whole) {
      const [s1, s256] = await Promise.all([
        crypto.subtle.digest('SHA-1', u8),
        crypto.subtle.digest('SHA-256', u8),
      ]);
      out.sha1 = hex(s1);
      out.sha256 = hex(s256);
      out.md5 = _md5Bytes(u8);
    }
    for (const r of msg.ranges || []) {
      out.ranges.push(hex(await crypto.subtle.digest('SHA-256', u8.subarray(r[0], r[1]))));
    }
    self.postMessage(out);
  } catch (e) {
    self.postMessage({ event: 'error', message: (e && e.message) || String(e) });
  }
};
