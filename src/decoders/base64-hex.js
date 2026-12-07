// ════════════════════════════════════════════════════════════════════════════
// base64-hex.js — Candidate finders + decoders for Base64, Hex (continuous,
// `\xNN` escape sequences, PowerShell `0x..,0x..` byte arrays) and Base32.
// Extracted from `encoded-content-detector.js`.
//
// Each `_findX*Candidates()` returns objects of shape:
//   { type, raw, offset, length, entropy, confidence, hint, autoDecoded }
// to be consumed by `_processCandidate()` in the host class.
//
// Mounted via `Object.assign(EncodedContentDetector.prototype, …)`.
// ════════════════════════════════════════════════════════════════════════════

Object.assign(EncodedContentDetector.prototype, {
  // ── Wrapped-block helpers ──────────────────────────────────────────────────
  //
  // MIME (RFC 2045), PEM (RFC 7468), PowerShell here-strings, and pretty-
  // printed shellcode dumps all wrap long encoded payloads across multiple
  // lines (typically 50 / 60 / 64 / 72 / 76 chars). The primary finders
  // (`_findBase64Candidates`, `_findHexCandidates`, `_findBase32Candidates`)
  // use contiguous character-class regexes which stop at the first newline,
  // so each wrapped fragment is seen as a separate short candidate that
  // (a) usually falls below the default-mode length floor, and (b) decodes
  // at a misaligned boundary even if it squeaks through — producing
  // high-entropy junk and hiding the real payload from the Deobfuscation
  // card / IOC extractor.
  //
  // These helpers detect *blocks* of character-class runs separated only by
  // inline whitespace, then emit one candidate per block whose `raw` is the
  // whitespace-free concatenation but whose `offset` / `length` cover the
  // wrapped span in the source text. The existing per-character loops
  // consult the returned `blockRanges` to skip overlapping offsets.
  //
  // Each helper returns `{ candidates, blockRanges }` where `blockRanges`
  // is a sorted array of `[start, end]` pairs (end exclusive).
  //
  // ── Algorithm: delimiter-first two-pass scan ─────────────────────────────
  //
  // Earlier prototype used a single regex that looked like this:
  //   `(?:[${charClass}]{${minFragmentLen},}[ \t]*\r?\n[ \t]*){1,}…`
  // On input with long char-class runs and NO delimiters (typical
  // single-line PowerShell `FromBase64String('…')` with a 165 KB body),
  // this regex exhibited catastrophic backtracking — O(N²) cost, ~35 s on a
  // 165 KB fixture. The watchdog would abort the render and the encoded-
  // content finder would silently fall through with no results. See
  // `tests/unit/base64-hex-perf.test.js` for a regression guard fixture.
  //
  // The fix is a two-pass manual scan that cannot backtrack:
  //
  //   1. Multi-line: walk the text via `indexOf('\n')`. For each LF, look
  //      backward for a char-class fragment of ≥ `minFragmentLen`; look
  //      forward (after optional leading HWS) for another fragment of ≥ 4.
  //      If both succeed, extend across consecutive wrapped lines until
  //      a continuation fragment shorter than `minFragmentLen` (or no LF)
  //      ends the block. Cost: O(N) per LF, dominated by char-class scans
  //      that each run until the first non-class char — genuinely linear.
  //
  //   2. Single-line: walk the text looking for HWS tokens. Require ≥ 2
  //      HWS-separated joins (i.e. ≥ 3 fragments) to emit, with the same
  //      fragment-length gating as above.
  //
  // Both passes are bounded by `maxCandidatesPerType`. On the regression
  // fixture the full pre-pass completes in under 10 ms.

  _stripInnerWhitespace(s) {
    return (typeof s === 'string') ? s.replace(/\s+/g, '') : '';
  },

  _offsetInsideRanges(offset, ranges) {
    // Tiny linear scan — blockRanges is almost always <10 entries.
    for (const [a, b] of ranges) {
      if (offset >= a && offset < b) return true;
    }
    return false;
  },

  // Delimiter-first two-pass scan for whitespace-wrapped runs of a given
  // character class. Returns candidates with `raw` = stripped concatenation,
  // `offset`/`length` covering the wrapped span. Whitelist / entropy /
  // confidence gates applied by the caller via `classify(rawStripped)`.
  //
  //   charClass      — character-class body (e.g. `A-Za-z0-9+/\\-_`). Must
  //                    NOT include whitespace.
  //   minFragmentLen — minimum contiguous run that counts as an "interior"
  //                    fragment joined by whitespace (e.g. 20). The final
  //                    fragment only needs ≥ 4 chars (a trailing sliver
  //                    with padding is expected).
  //   minStrippedLen — minimum length of the concatenated stripped string
  //                    for the block to emit a candidate.
  //   paddingAllowed — when true, emit candidates whose final fragment
  //                    carries trailing `=` padding. (All three callers
  //                    accept padding; kept as a param for clarity.)
  //   classify       — fn(rawStripped, matchStart, rawSpan) => candidate
  //                    object or null. Runs all whitelist/entropy checks.
  //   lastLine       — the length of a shorter last fragment also taken
  //                    (the floor is 4) when it is a line of its own after
  //                    a full line of the block (as long as its longest):
  //                    wrapped hex ends with its last byte, two digits on
  //                    the last line. A block `classify` refuses with that
  //                    line is offered again without it; one it keeps
  //                    carries `_shortTail` (the line's length), so that a
  //                    decode the line spoils is tried without it too.
  _scanWrappedBlocks(text, charClass, minFragmentLen, minStrippedLen, paddingAllowed, classify, lastLine) {
    const candidates = [];
    const blockRanges = [];
    if (!text || text.length < minStrippedLen) return { candidates, blockRanges };

    // Build a per-char-class test closure. A single-character RegExp is
    // stable and fast across V8's regex engine — the alternative (a
    // `new Set(charClass)`) would miss the `A-Z` / `0-9` range shorthands.
    /* safeRegex: builtin */
    const ccRe = new RegExp(`[${charClass}]`);
    const isCC = (ch) => ccRe.test(ch);
    const isHWS = (ch) => ch === ' ' || ch === '\t';
    // `paddingAllowed` collapses `Base64` (=), `Base32` (=), and `Hex` (no
    // padding) into a single post-match trim step — the fragment walker
    // never matches `=` inside char-class runs, but may hit a single `=`
    // or pair of `=` immediately after the final fragment.
    const consumePadding = (j) => {
      if (!paddingAllowed) return j;
      let k = j;
      // Base32 permits up to 6 `=`; Base64 up to 2. Accept up to 6 — the
      // classifier does a stricter round-trip anyway.
      let n = 0;
      while (k < text.length && text.charCodeAt(k) === 61 /* '=' */ && n < 6) { k++; n++; }
      return k;
    };
    const N = text.length;

    // ── Pass 1: multi-line (LF-joined) wrapped blocks ───────────────────
    //
    // Locate every LF via `indexOf` and extend backward/forward.
    let searchFrom = 0;
    while (searchFrom < N) {
      if (candidates.length >= this.maxCandidatesPerType) break;
      const lf = text.indexOf('\n', searchFrom);
      if (lf < 0) break;

      // Back up across optional HWS + optional CR to find the end of the
      // preceding fragment.
      let back = lf;
      while (back > 0 && isHWS(text[back - 1])) back--;
      if (back > 0 && text.charCodeAt(back - 1) === 13) back--;
      // Walk char-class run backward.
      let fragStart = back;
      while (fragStart > 0 && isCC(text[fragStart - 1])) fragStart--;
      const firstFragLen = back - fragStart;
      if (firstFragLen < minFragmentLen) {
        searchFrom = lf + 1;
        continue;
      }

      // Extend forward: each continuation line must begin with optional
      // HWS then a char-class run of ≥ 4 chars. The LAST continuation
      // fragment may be shorter than `minFragmentLen` (that's the normal
      // trailing sliver); interior fragments must meet the floor.
      let endOfBlock = lf;
      let strippedLen = firstFragLen;
      let lastFragEnd = back;
      let prevRun = firstFragLen, widest = firstFragLen, beforeShort = -1;
      while (true) {
        let j = endOfBlock + 1;
        while (j < N && isHWS(text[j])) j++;
        const runStart = j;
        while (j < N && isCC(text[j])) j++;
        const runLen = j - runStart;
        if (runLen < 4) {
          // (A shorter last line, when the caller allows one, after a
          // full line: a block's lines but its last are as long as its
          // longest.)
          const eol = j >= N || text.charCodeAt(j) === 10 || text.charCodeAt(j) === 13;
          if (lastLine && runLen === lastLine && eol && prevRun === widest) { beforeShort = lastFragEnd; strippedLen += runLen; lastFragEnd = j; }
          break;
        }
        strippedLen += runLen;
        lastFragEnd = j;
        prevRun = runLen;
        if (runLen > widest) widest = runLen;

        // Peek for another LF (with optional HWS/CR) following this run.
        let k = j;
        while (k < N && isHWS(text[k])) k++;
        if (k < N && text.charCodeAt(k) === 13) k++;
        if (k >= N || text.charCodeAt(k) !== 10) break;
        // Interior fragments must meet the full floor to continue.
        if (runLen < minFragmentLen) break;
        endOfBlock = k;
      }
      // Absorb trailing padding (=, ==, up to 6 for Base32).
      lastFragEnd = consumePadding(lastFragEnd);

      if (strippedLen >= minStrippedLen) {
        let rawSpan = text.substring(fragStart, lastFragEnd);
        let stripped = this._stripInnerWhitespace(rawSpan);
        if (stripped.length >= minStrippedLen &&
            !this._offsetInsideRanges(fragStart, blockRanges)) {
          let cand = classify.call(this, stripped, fragStart, rawSpan);
          if (cand && beforeShort >= 0) cand._shortTail = lastLine;
          else if (!cand && beforeShort >= 0) {
            // The block without its short last line.
            rawSpan = text.substring(fragStart, beforeShort);
            stripped = this._stripInnerWhitespace(rawSpan);
            lastFragEnd = beforeShort;
            cand = stripped.length >= minStrippedLen ? classify.call(this, stripped, fragStart, rawSpan) : null;
          }
          if (cand) {
            cand.offset = fragStart;
            cand.length = rawSpan.length;
            cand._wrapped = true;
            cand._rawSpan = rawSpan;
            candidates.push(cand);
            blockRanges.push([fragStart, fragStart + rawSpan.length]);
          }
        }
      }
      searchFrom = Math.max(lastFragEnd, lf + 1);
    }

    // ── Pass 2: single-line (HWS-joined) wrapped blocks ─────────────────
    //
    // Walk the text looking for runs of spaces/tabs between char-class
    // fragments. Require ≥ 2 joins (3+ fragments) to emit — `A B` pairs
    // are too noisy in natural text.
    let i = 0;
    while (i < N) {
      if (candidates.length >= this.maxCandidatesPerType) break;
      // Find next HWS.
      while (i < N && !isHWS(text[i])) i++;
      if (i >= N) break;
      // Skip if offset is already claimed by a multi-line block.
      if (this._offsetInsideRanges(i, blockRanges)) { i++; continue; }
      // Back up to start of preceding char-class run.
      let fragStart = i;
      while (fragStart > 0 && isCC(text[fragStart - 1])) fragStart--;
      if (i - fragStart < minFragmentLen) { i++; continue; }

      let cursor = i;
      let strippedLen = i - fragStart;
      let joins = 0;
      let lastEnd = i;
      let interiorShortCircuit = false;
      while (cursor < N && isHWS(text[cursor])) {
        let j = cursor;
        while (j < N && isHWS(text[j])) j++;
        // A CR or LF here means we're crossing into multi-line territory;
        // that's Pass 1's domain. Bail out of the single-line walk.
        if (j < N && (text.charCodeAt(j) === 10 || text.charCodeAt(j) === 13)) {
          interiorShortCircuit = true;
          break;
        }
        const runStart = j;
        while (j < N && isCC(text[j])) j++;
        const runLen = j - runStart;
        if (runLen < 4) break;
        joins++;
        strippedLen += runLen;
        lastEnd = j;
        cursor = j;
        if (runLen < minFragmentLen) break; // final sliver
      }
      if (interiorShortCircuit) { i = cursor + 1; continue; }

      if (joins >= 2 && strippedLen >= minStrippedLen) {
        lastEnd = consumePadding(lastEnd);
        const rawSpan = text.substring(fragStart, lastEnd);
        const stripped = this._stripInnerWhitespace(rawSpan);
        if (stripped.length >= minStrippedLen &&
            !this._offsetInsideRanges(fragStart, blockRanges)) {
          const cand = classify.call(this, stripped, fragStart, rawSpan);
          if (cand) {
            cand.offset = fragStart;
            cand.length = rawSpan.length;
            cand._wrapped = true;
            cand._rawSpan = rawSpan;
            candidates.push(cand);
            blockRanges.push([fragStart, fragStart + rawSpan.length]);
          }
        }
      }
      i = Math.max(lastEnd, i + 1);
    }

    blockRanges.sort((a, b) => a[0] - b[0]);
    return { candidates, blockRanges };
  },
});

// ── Carrier evidence ─────────────────────────────────────────────────────
//
// What a carrier decodes to can be evidence enough to keep it, whatever its
// entropy, its length or what surrounds it: a gzip or zlib stream whose
// start inflates cleanly to text or to a known format, or bytes that start
// with an executable's, an archive's or a document's magic. Hex, Base64,
// Base32 and byte arrays of compressed or packed bytes fail every other
// gate (their characters are a random blob's, nothing printable shows),
// and a hash, a key, an identifier or minified data does not pass this
// one. The check reads a prefix only: CARRIER_PROBE_BYTES decoded, and at
// most CARRIER_PROBE_IN bytes of deflate input; a file's scan inflates at
// most CARRIER_PROBE_MAX such prefixes (counted on the shared finder
// budget). A stream whose first deflate block cannot be one (a reserved
// block type, a stored block's length not matching its complement, more
// codes than deflate has) costs no probe. Past the cap no new carrier is
// kept on an inflate, and the runs left unprobed are counted
// (`carrierUnprobed`): the scan's budget row says how many.
const CARRIER_PROBE_BYTES = 1024;
const CARRIER_PROBE_IN = 256;
const CARRIER_PROBE_MAX = 2048;
// The first bytes of everything below: gzip, zlib, MZ, a Java class, and
// the magics' first bytes.
const CARRIER_LEADS = new Set([0x1F, 0x78, 0x4D, 0xCA, 0x7F, 0xCF, 0x50, 0x37, 0x52, 0xD0, 0x25]);
// Formats `_classify` names, by a magic long enough not to happen by chance.
// MZ is a PE only with its `PE\0\0` where e_lfanew points; a Java class
// only with a class-file version (a fat Mach-O has the same four bytes).
const CARRIER_MAGICS = [
  [[0x7F, 0x45, 0x4C, 0x46], 'ELF executable'],
  [[0xCF, 0xFA, 0xED, 0xFE], 'Mach-O executable'],
  [[0x50, 0x4B, 0x03, 0x04], 'ZIP archive'],
  [[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], '7-Zip archive'],
  [[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07], 'RAR archive'],
  [[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], 'OLE document'],
  [[0x25, 0x50, 0x44, 0x46, 0x2D], 'PDF document'],
];

Object.assign(EncodedContentDetector.prototype, {
  // Evidence from the first decoded bytes of a carrier (`bytes`, a prefix
  // of at most CARRIER_PROBE_BYTES): a short description, or null.
  _carrierEvidence(bytes, depth) {
    if (!bytes || bytes.length < 8 || (depth | 0) > 3) return null;
    const b0 = bytes[0], b1 = bytes[1];
    if (b0 === 0x4D && b1 === 0x5A && bytes.length >= 0x40) {
      const e = (bytes[0x3C] | (bytes[0x3D] << 8) | (bytes[0x3E] << 16)) + (bytes[0x3F] << 24 >>> 0);
      if (e >= 0x40 && e + 4 <= bytes.length && bytes[e] === 0x50 && bytes[e + 1] === 0x45 && !bytes[e + 2] && !bytes[e + 3]) return 'PE executable';
      return null;
    }
    if (b0 === 0xCA && b1 === 0xFE && bytes[2] === 0xBA && bytes[3] === 0xBE) {
      const major = (bytes[6] << 8) | bytes[7];
      return major >= 45 && major <= 80 ? 'Java class' : null;
    }
    for (const [m, desc] of CARRIER_MAGICS) {
      if (bytes.length < m.length) continue;
      let ok = true;
      for (let i = 0; i < m.length && ok; i++) ok = bytes[i] === m[i];
      if (ok) return desc;
    }
    const gz = b0 === 0x1F && b1 === 0x8B;
    const zl = b0 === 0x78 && ((b0 << 8) | b1) % 31 === 0;
    if (!gz && !zl) return null;
    if (typeof pako === 'undefined' || typeof Decompressor === 'undefined' || typeof Decompressor.embeddedHeaderLength !== 'function') return null;
    const format = gz ? 'gzip' : 'zlib';
    const h = Decompressor.embeddedHeaderLength(bytes, 0, format);
    if (h < 0 || !this._deflateStartSound(bytes, h)) return null;
    if (!this._carrierProbe()) return null;
    const r = this._carrierInflateHead(bytes, h);
    if (!r) return null;
    const out = r.out;
    // Enough of it read to say what it is: 32 bytes, or the whole stream.
    if (out.length < (r.ended ? 8 : 32)) return null;
    const name = gz ? 'Gzip' : 'Zlib';
    const inner = this._carrierEvidence(out, (depth | 0) + 1) || (this._classify(out).type) || (this._carrierLooksText(out) ? 'text' : null);
    return inner ? name + ' compressed ' + inner : null;
  },

  // Can the deflate data at `bytes[start]` start a stream, by its first
  // block's header: not the reserved type, a stored block's length
  // matching its complement, a dynamic block's code counts within
  // deflate's (286 lengths, 30 distances)?
  _deflateStartSound(bytes, start) {
    if (start >= bytes.length) return false;
    const b = bytes[start], type = (b >>> 1) & 3;
    if (type === 3) return false;
    if (type === 0) {
      if (start + 5 > bytes.length) return true;
      const len = bytes[start + 1] | (bytes[start + 2] << 8);
      const nlen = bytes[start + 3] | (bytes[start + 4] << 8);
      return (len ^ nlen) === 0xFFFF;
    }
    if (type === 2) {
      if ((b >>> 3) > 29) return false;
      if (start + 1 < bytes.length && (bytes[start + 1] & 31) > 29) return false;
    }
    return true;
  },

  // One probe from the file's CARRIER_PROBE_MAX: true while there are
  // some left; past them, the run is counted as left unprobed.
  _carrierProbe() {
    const fb = this._finderBudget || this;
    if ((fb.carrierProbes | 0) >= CARRIER_PROBE_MAX) { fb.carrierUnprobed = (fb.carrierUnprobed | 0) + 1; return false; }
    fb.carrierProbes = (fb.carrierProbes | 0) + 1;
    return true;
  },

  // The first 4 KiB that the deflate data at `bytes[start]` inflates to,
  // reading at most CARRIER_PROBE_IN bytes of it: { out, ended }, or null
  // on a deflate error. What pako holds until its output chunk fills is
  // read from its stream (the output of a stream cut short is not handed
  // out otherwise).
  _carrierInflateHead(bytes, start) {
    const MAX = 4096;
    let inf;
    try { inf = new pako.Inflate({ raw: true, chunkSize: MAX }); } catch (_) { return null; } // loupe-allow:silent-catch — no inflater: no evidence
    const parts = [];
    let n = 0, status = null;
    inf.onData = (c) => { if (n < MAX) parts.push(c.slice(0, MAX - n)); n += c.length; };
    inf.onEnd = (st) => { status = st; };
    try {
      inf.push(bytes.subarray(start, Math.min(bytes.length, start + CARRIER_PROBE_IN)), false);
    } catch (_) { return null; } // loupe-allow:silent-catch — a deflate error: no evidence
    if (status !== null && status !== 0) return null;
    const st = inf.strm;
    if (status === null && n < MAX && st && st.output && st.next_out > 0) parts.push(st.output.slice(0, Math.min(st.next_out, MAX - n)));
    let len = 0;
    for (const p of parts) len += p.length;
    const out = new Uint8Array(len);
    let k = 0;
    for (const p of parts) { out.set(p, k); k += p.length; }
    return { out, ended: status === 0 };
  },

  // Is a prefix of inflated bytes text: UTF-8 (cut anywhere) or UTF-16LE,
  // printable, with words in it?
  _carrierLooksText(bytes) {
    let s = null;
    let zeros = 0;
    for (let i = 1; i < Math.min(64, bytes.length); i += 2) if (!bytes[i]) zeros++;
    try {
      s = zeros > 16 ? new TextDecoder('utf-16le').decode(bytes.subarray(0, bytes.length & ~1))
        : new TextDecoder('utf-8').decode(bytes);
    } catch (_) { return false; } // loupe-allow:silent-catch — undecodable is not text
    let bad = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 0xFFFD || (c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 0x7F) bad++;
    }
    return bad <= s.length * 0.03 && /[A-Za-z]{3}/.test(s);
  },

  // The evidence for a run of hex digits, Base64 (`url`: either alphabet)
  // or Base32 characters, from the decode of its first characters.
  // Most runs are turned away on their first byte, decoded from their
  // first eight characters.
  _carrierEvidenceOf(raw, kind) {
    if (!raw || raw.length < 16) return null;
    const dec = (s) => (kind === 'hex' ? this._decodeHex(s) : kind === 'b64' ? this._decodeBase64(s) : this._decodeBase32(s));
    const head = dec(raw.slice(0, 8));
    if (!head || !head.length || !CARRIER_LEADS.has(head[0])) return null;
    // Once the file's probes are spent, a run that starts like a gzip or
    // zlib stream is decoded no further than its header and first block:
    // it is counted as unprobed when those are sound (or its gzip header
    // runs past them).
    const gz = head.length >= 2 && head[0] === 0x1F && head[1] === 0x8B;
    const zl = head.length >= 2 && head[0] === 0x78 && ((head[0] << 8) | head[1]) % 31 === 0;
    if ((gz || zl) && ((this._finderBudget || this).carrierProbes | 0) >= CARRIER_PROBE_MAX) {
      if (typeof Decompressor === 'undefined') return null;
      const unit = kind === 'hex' ? 2 : kind === 'b64' ? 4 : 8;
      const lead = dec(raw.slice(0, Math.min(raw.length - raw.length % unit, 64)));
      if (!lead) return null;
      const hl = Decompressor.embeddedHeaderLength(lead, 0, gz ? 'gzip' : 'zlib');
      if (hl >= 0 ? this._deflateStartSound(lead, hl) : (gz && lead.length >= 4 && (lead[3] & 0x1C))) this._carrierProbe();
      return null;
    }
    const unit = kind === 'hex' ? 2 : kind === 'b64' ? 4 : 8;
    const per = kind === 'hex' ? 1 : kind === 'b64' ? 3 : 5;
    const k = Math.min(raw.length - raw.length % unit, Math.ceil(CARRIER_PROBE_BYTES / per) * unit);
    const bytes = dec(raw.slice(0, k));
    return bytes ? this._carrierEvidence(bytes) : null;
  },

  // The HIGH_CONFIDENCE_B64 entry a Base64 run starts with. A gzip or
  // zlib prefix counts only when the stream it starts is sound: its header,
  // and no deflate error in its first CARRIER_PROBE_IN bytes (what it
  // inflates to may be anything: shellcode in gzip is still a payload).
  // Two magic bytes and noise after them are not a stream.
  _b64Prefix(raw) {
    const h = EncodedContentDetector.HIGH_CONFIDENCE_B64.find(x => raw.startsWith(x.prefix));
    if (!h || !/^(?:H4sI|e[JNAF])/.test(h.prefix)) return h || null;
    if (typeof pako === 'undefined' || typeof Decompressor === 'undefined' || typeof Decompressor.embeddedHeaderLength !== 'function') return h;
    const k = Math.min(raw.length - raw.length % 4, Math.ceil(CARRIER_PROBE_BYTES / 3) * 4);
    const bytes = this._decodeBase64(raw.slice(0, k));
    if (!bytes) return null;
    const hl = Decompressor.embeddedHeaderLength(bytes, 0, bytes[0] === 0x1F ? 'gzip' : 'zlib');
    if (hl < 0 || !this._deflateStartSound(bytes, hl)) return null;
    // (Past the file's probes, the prefix alone, as before them.)
    if (!this._carrierProbe()) return h;
    return this._carrierInflateHead(bytes, hl) ? h : null;
  },

  // Evidence for a Base64 run read forwards, else reversed: a reversed
  // Base64 text ends with what the payload starts with, and starts with
  // its padding. { why, reversed } or null.
  _b64Evidence(raw) {
    const why = this._carrierEvidenceOf(raw, 'b64');
    if (why) return { why, reversed: false };
    if (raw.length < 64) return null;
    const tail = this._reverseString(raw.slice(-Math.ceil(CARRIER_PROBE_BYTES / 3) * 4));
    const w = this._carrierEvidenceOf(tail, 'b64');
    return w ? { why: w, reversed: true } : null;
  },

  // The candidate for a reversed Base64 run at `offset` (its padding, the
  // `=` before it, taken in). `_at` / `_len` are its span with the padding.
  _reversedB64Candidate(text, offset, raw, why) {
    let at = offset;
    while (at > 0 && offset - at < 2 && text.charCodeAt(at - 1) === 61) at--;
    const span = text.slice(at, offset) + raw;
    return {
      type: 'Base64 (reversed)',
      raw: span,
      offset, length: raw.length,
      _at: at, _len: span.length,
      entropy: this._shannonEntropyString(raw),
      confidence: 'high',
      hint: 'Reversed Base64: ' + why,
      autoDecoded: true,
    };
  },

  // A string's characters in reverse order (UTF-16 units), without an
  // array of one-character strings.
  _reverseString(s) {
    const n = s.length;
    const u = new Uint16Array(n);
    for (let i = 0; i < n; i++) u[i] = s.charCodeAt(n - 1 - i);
    let out = '';
    for (let i = 0; i < n; i += 8192) out += String.fromCharCode.apply(null, u.subarray(i, Math.min(n, i + 8192)));
    return out;
  },

  // A whole text that is one run of a carrier: what lies outside
  // [offset, offset + length) is blank. The text's first and last
  // characters that are not blank are found once per text.
  _carrierIsWholeText(text, offset, length) {
    if (this._wholeOf !== text) {
      this._wholeOf = text;
      let a = 0, z = text.length;
      while (a < z && /\s/.test(text[a])) a++;
      while (z > a && /\s/.test(text[z - 1])) z--;
      this._wholeSpan = [a, z];
    }
    return offset <= this._wholeSpan[0] && offset + length >= this._wholeSpan[1];
  },

  // An ABI-encoded string (what an `eth_call` answers for a function that
  // returns `string` or `bytes`): 32-byte words in hex, the first the
  // offset of the value (a multiple of 32), the word there its length in
  // bytes, then the bytes, padded with zeros to a whole word. Returns the
  // hex of the bytes, or null.
  _abiStringHex(raw) {
    if (raw.length < 192 || raw.length % 64) return null;
    const word = (i) => {
      const w = raw.slice(i, i + 64);
      if (!/^0{48}[0-9a-fA-F]{16}$/.test(w)) return -1;
      return parseInt(w.slice(48), 16);
    };
    const off = word(0);
    if (off < 32 || off % 32 || off * 2 + 64 > raw.length) return null;
    const len = word(off * 2);
    const start = off * 2 + 64;
    if (len < 1 || start + len * 2 > raw.length) return null;
    const end = start + len * 2;
    const padEnd = start + Math.ceil(len / 32) * 64;
    if (padEnd > raw.length || !/^0*$/.test(raw.slice(end, padEnd))) return null;
    return raw.slice(start, end);
  },
});

Object.assign(EncodedContentDetector.prototype, {
  // ── Finders ────────────────────────────────────────────────────────────────

  _findBase64Candidates(text, context) {
    // Bruteforce ("kitchen sink") mode runs over analyst-selected
    // regions which are often only a few dozen chars; the 40-char gate
    // and the per-candidate whitelist filters (data: / PEM / CSS-font
    // / MIME-body) are exactly what stops short inputs from ever
    // surfacing. Bypass both — every plausible Base64 / hex run gets
    // a chance to decode. Aggressive mode (`_aggressive` only, set
    // implicitly when bruteforce is on) is a softer relaxation.
    // Default-mode floor raised 40→64 to clear the cliff above webpack
    // chunk hashes / source-map keys / asset cache busters that crowd
    // 40-50 char range. High-confidence prefix matches (TVqQ MZ etc.)
    // and PowerShell -EncodedCommand context still trigger at the lower
    // 24-char gate via the high-confidence rescue pass at the bottom of
    // this function (see "High-confidence rescue pass" below).
    const minLen = this._bruteforce ? 4 : (this._aggressive ? 16 : 64);
    // Rescue pass (below) accepts 24-char high-confidence prefixes, so
    // the whole-text bail must use that floor — a 40-char file whose
    // only content is `aHR0c…` is exactly the payload the rescue exists
    // to catch.
    const textFloor = this._bruteforce ? 4 : (this._aggressive ? 16 : 24);
    if (!text || text.length < textFloor) return [];
    const candidates = [];

    // ── Wrapped-block pre-pass ────────────────────────────────────────
    // Detect MIME / PEM / here-string style Base64 wrapped across
    // whitespace. Emits one candidate per block with `raw` = stripped
    // concatenation, `offset` + `length` covering the wrapped span in
    // `text`. The main loop below skips any match whose index falls
    // inside a block range so we don't double-emit short per-line
    // candidates on top of the block. See `_scanWrappedBlocks` for the
    // design rationale.
    const wrappedMinFrag     = this._bruteforce ? 4  : (this._aggressive ? 12 : 20);
    const wrappedMinStripped = this._bruteforce ? 4  : (this._aggressive ? 24 : 48);
    const wrappedResult = this._scanWrappedBlocks(
      text, 'A-Za-z0-9+\\/\\-_', wrappedMinFrag, wrappedMinStripped, true,
      function classify(stripped, matchStart /*, rawSpan */) {
        // Whitelist gates anchored at the block start — PEM / data: /
        // CSS-font / MIME-body use ±N-char lookback from `offset`.
        if (!this._bruteforce) {
          if (this._isDataURI(text, matchStart)) return null;
          if (this._isPEMBlock(text, matchStart)) return null;
          if (this._isCSSFontData(text, matchStart)) return null;
          if (this._isMIMEBody(text, matchStart, context)) return null;
        }
        const highConf  = this._b64Prefix(stripped);
        const psContext = this._isPowerShellEncodedCommand(text, matchStart);
        // Compressed or packed bytes, read forwards or reversed
        // (`_carrierEvidence`), are kept on what they decode to.
        const ev = (highConf || psContext || this._bruteforce) ? null : this._b64Evidence(stripped);
        if (ev && ev.reversed) return this._reversedB64Candidate(text, matchStart, stripped, ev.why);
        const evidence = ev && ev.why;
        // Identifier-shape reject — same gate as the contiguous loop.
        if (!evidence && !/[+\/=]/.test(stripped)) {
          const sepCount = (stripped.match(/[-_]/g) || []).length;
          if (sepCount >= 3 && !(highConf && this._carrierEvidenceOf(stripped, 'b64'))) return null;
        }
        const entropy   = this._shannonEntropyString(stripped);
        if (!highConf && !psContext && !evidence && !this._bruteforce) {
          if (entropy < 3.5 || entropy > 5.8) return null;
        }
        return {
          type: 'Base64',
          raw: stripped,
          offset: 0, length: 0, // overwritten by _scanWrappedBlocks caller
          entropy,
          confidence: (highConf || psContext || evidence) ? 'high' : 'normal',
          hint: highConf ? highConf.desc : (psContext ? 'PowerShell encoded string' : (evidence || 'Line-wrapped Base64')),
          // High-conf prefix (TVqQ / H4sI / eJw / …) or PS context
          // auto-decodes on default loads, matching contiguous behaviour.
          autoDecoded: !!(highConf || psContext || evidence) || this._bruteforce,
        };
      }
    );
    for (const c of wrappedResult.candidates) candidates.push(c);
    const wrappedRanges = wrappedResult.blockRanges;

    // Standard Base64 (including URL-safe variant). The {N} length
    // floor is interpolated so bruteforce mode catches `aGk=` (4 chars
    // → "hi") that the default 40-char gate would silently drop.
    //
    // The run is written `X{N}X*`, not `X{N,}`: the engine keeps a
    // backtracking entry per character of a `{N,}` loop, some 17 bytes
    // each, and a run of eight million characters (an inflated layer of
    // 16 MiB) overflows its stack; `X*` after a fixed count reads the run
    // in place. The same for every run below.
    /* safeRegex: builtin */
    const b64Re = new RegExp(`[A-Za-z0-9+\\/\\-_]{${minLen}}[A-Za-z0-9+\\/\\-_]*={0,2}`, 'g');
    let m;
    while ((m = b64Re.exec(text)) !== null) {
      if (candidates.length >= this.maxCandidatesPerType) break;

      const raw = m[0];
      const offset = m.index;

      // Skip matches that fall inside an already-emitted wrapped block —
      // the wrapped candidate already covers the full span; a per-line
      // contiguous match here would duplicate (and decode at a misaligned
      // boundary, yielding garbled bytes).
      if (this._offsetInsideRanges(offset, wrappedRanges)) continue;

      // ── Whitelist filters ──  (skipped entirely in bruteforce mode)
      if (!this._bruteforce) {
        if (this._isDataURI(text, offset)) continue;
        if (this._isPEMBlock(text, offset)) continue;
        if (this._isCSSFontData(text, offset)) continue;
        if (this._isMIMEBody(text, offset, context)) continue;
      }

      // Determine confidence BEFORE entropy gate so high-confidence skips it
      const highConf = this._b64Prefix(raw);
      const psContext = this._isPowerShellEncodedCommand(text, offset);
      // Compressed or packed bytes, read forwards or reversed
      // (`_carrierEvidence`), are kept on what they decode to, whatever
      // the gates below say: URL-safe Base64 of gzip reads as an
      // identifier, Base64 of compressed bytes is past the entropy gate.
      const ev = (highConf || psContext || this._bruteforce) ? null : this._b64Evidence(raw);
      if (ev && ev.reversed) {
        const rc = this._reversedB64Candidate(text, offset, raw, ev.why);
        rc.offset = rc._at; rc.length = rc._len;
        candidates.push(rc);
        continue;
      }
      const evidence = ev && ev.why;

      // Reject compound identifiers (kebab-case, snake_case) that only
      // incidentally overlap with the Base64URL character set.
      // Real Base64 almost always contains +, /, or = padding; strings with
      // 3+ hyphens/underscores and none of those are programming identifiers.
      if (!evidence && !/[+\/=]/.test(raw)) {
        const sepCount = (raw.match(/[-_]/g) || []).length;
        // (A known prefix in that shape counts only with its evidence.)
        if (sepCount >= 3 && !(highConf && this._carrierEvidenceOf(raw, 'b64'))) continue;
      }

      // Entropy gate (skipped for high-confidence matches and in
      // bruteforce mode — short B64 like `aGk=` has entropy below the
      // 3.5 floor but is a perfectly valid candidate the analyst wants
      // to see decoded).
      const entropy = this._shannonEntropyString(raw);
      if (!highConf && !psContext && !evidence && !this._bruteforce) {
        if (entropy < 3.5 || entropy > 5.8) continue;
      }

      // Reject if purely alphanumeric (no +, /, =, -, _) — likely an identifier
      // Exception: strings inside quotes (variable assignments in scripts) are
      // likely intentional encoded payloads, not identifiers
      if (/^[A-Za-z0-9]+$/.test(raw) && raw.length < 200 && !highConf && !psContext && !evidence && !this._bruteforce) {
        const prevChar = offset > 0 ? text[offset - 1] : '';
        const afterEnd = offset + raw.length < text.length ? text[offset + raw.length] : '';
        const inQuotes = (prevChar === '"' || prevChar === "'") && (afterEnd === '"' || afterEnd === "'");
        if (!inQuotes) {
          // Also try speculative decode — if decoded content is printable text
          // (e.g. hex digits, another base64 layer), it's real encoded content.
          // Tightened: in default mode require either an exec-intent keyword
          // hit or that the speculatively-decoded text is itself another
          // long encoded run (≥20 chars of hex / Base64 / Base32). Stops
          // compound IDs that decode to other compound IDs from sneaking
          // through the printable-only gate.
          const specDec = this._decodeBase64(raw);
          const specText = specDec && this._tryDecodeUTF8(specDec);
          const isPrintable = specText && specText.length > 16 &&
            /^[\x20-\x7E\r\n\t]{16,}$/.test(specText.substring(0, Math.min(64, specText.length)));
          let looksTextual = isPrintable;
          if (looksTextual && !this._aggressive && !this._bruteforce) {
            const stricter = _EXEC_INTENT_RE.test(specText)
              || /[A-Za-z0-9+\/]{20,}={0,2}/.test(specText)
              || /[0-9a-fA-F]{20,}/.test(specText)
              || /[A-Z2-7]{20,}={0,6}/.test(specText);
            looksTextual = stricter;
          }
          if (!looksTextual) continue;
        }
      }

      candidates.push({
        type: 'Base64',
        raw,
        offset,
        length: raw.length,
        entropy,
        confidence: (highConf || psContext || evidence) ? 'high' : 'normal',
        hint: highConf ? highConf.desc : (psContext ? 'PowerShell encoded string' : (evidence || null)),
        // Bruteforce mode auto-decodes everything so the analyst sees
        // results without hand-clicking each row.
        autoDecoded: !!(highConf || psContext || evidence) || this._bruteforce,
      });
    }

    // ── High-confidence rescue pass (default mode only) ─────────────
    //
    // The default-mode floor is 64 chars to suppress webpack chunk
    // hashes and similar 40-50-char identifier noise. But that floor
    // also silently drops short Base64 strings inside known-malicious
    // contexts: a recursive PowerShell `[Convert]::FromBase64String('…')`
    // chain whose inner B64 has shrunk to ~30-50 chars, or a shellcode
    // string starting with `TVqQ`/`fc4883` that's only 40 chars long.
    //
    // This second pass scans at minLen=24 but ONLY emits candidates
    // that satisfy `_isPowerShellEncodedCommand` (the `-EncodedCommand`
    // / `FromBase64String('...')` / `ConvertFrom-Base64` lookback) OR
    // start with one of the HIGH_CONFIDENCE_B64 prefixes. The same
    // whitelist filters as the main loop apply (data: URI, PEM,
    // CSS-font, MIME body) so we never re-emit suppressed noise.
    //
    // Bruteforce mode skips this pass — it already runs at minLen=4.
    // Aggressive mode skips because its minLen=16 already covers this
    // floor.  Only fires when default mode would otherwise miss the
    // candidate entirely.
    if (!this._bruteforce && !this._aggressive && minLen > 24) {
      const seenOffsets = new Set(candidates.map(c => c.offset));
      /* safeRegex: builtin */
      const rescueRe = new RegExp(`[A-Za-z0-9+\\/\\-_]{24}[A-Za-z0-9+\\/\\-_]*={0,2}`, 'g');
      let rm;
      while ((rm = rescueRe.exec(text)) !== null) {
        if (candidates.length >= this.maxCandidatesPerType) break;
        if (seenOffsets.has(rm.index)) continue;
        // Skip rescue matches that fall inside a wrapped block — the
        // wrapped candidate already covers this span.
        if (this._offsetInsideRanges(rm.index, wrappedRanges)) continue;
        const raw = rm[0];
        // Skip runs the main loop would already have emitted — only
        // strictly-shorter rescue candidates make it past.
        if (raw.length >= minLen) continue;
        const offset = rm.index;
        const psContext = this._isPowerShellEncodedCommand(text, offset);
        const highConf = this._b64Prefix(raw);
        // AppleScript rescue: `set <var> to "<base64>"` followed (within
        // ≤ 2 KiB) by a `base64 -D|-d|--decode` pipeline referencing the
        // same var. The AppleScript char-code / property-binding
        // decoder (`applescript-obfuscation.js`) resolves the sink's
        // shell-command envelope (`echo … | base64 -D | bash`) but
        // doesn't recursively decode base64 inside resolved command
        // strings — so without this rescue pass, a 60-char base64
        // payload wrapped in `set b64 to "…"` sits below the 64-char
        // default-mode floor and no top-level Base64 finding emits.
        // IOCs embedded inside the decoded command (the real `curl
        // http://attacker.com/...` line) would only surface AFTER an
        // analyst clicks "Load for analysis" on the AppleScript sink.
        //
        // The gate is deliberately narrow: the candidate must be inside
        // a `"..."`-quoted AppleScript variable assignment AND the
        // same identifier must appear downstream in a `base64 -…` decode
        // context. Real-world FPs are unlikely because benign 24-64 char
        // quoted blobs are almost never followed by `base64 -D|-d`.
        const asCtx = this._isAppleScriptBase64DecodeVarContext(text, offset, raw);
        if (!psContext && !highConf && !asCtx) continue;
        // Same whitelist gates as the main loop.
        if (this._isDataURI(text, offset)) continue;
        if (this._isPEMBlock(text, offset)) continue;
        if (this._isCSSFontData(text, offset)) continue;
        if (this._isMIMEBody(text, offset, context)) continue;
        candidates.push({
          type: 'Base64',
          raw,
          offset,
          length: raw.length,
          entropy: this._shannonEntropyString(raw),
          confidence: 'high',
          hint: highConf ? highConf.desc
                         : psContext ? 'PowerShell encoded string'
                                     : 'AppleScript base64-decode variable',
          autoDecoded: true,
        });
      }
    }

    return candidates;
  },

  // Detect `set <var> to "<base64>"` + downstream
  // `<var> … base64 -D|--decode` usage on the same AppleScript file.
  // Used as a rescue trigger in `_findBase64Candidates` so base64
  // blobs smaller than the default-mode 64-char floor still emit as
  // high-confidence candidates when the surrounding AppleScript
  // context strongly implies "this base64 is decoded at runtime and
  // piped to a shell".
  //
  // Conservative predicate — both legs must match for the rescue to
  // fire:
  //   1. The candidate's byte before is `"`, and within the preceding
  //      ≤ 64 chars on the same line we find `set\s+(NAME)\s+to\s+"$`
  //   2. Within the following ≤ 2048 chars, we find NAME again in a
  //      context containing `base64\s+-(?:d|decode|D)`
  //
  // Returns `true` iff both conditions hold. No partial credit.
  _isAppleScriptBase64DecodeVarContext(text, offset, raw) {
    if (typeof text !== 'string' || offset < 1 || offset >= text.length) return false;
    // The candidate must be immediately preceded by `"` — i.e. the
    // base64 is the body of a string literal. Bail cheaply otherwise.
    if (text[offset - 1] !== '"') return false;
    const endOffset = offset + raw.length;
    if (endOffset >= text.length || text[endOffset] !== '"') return false;
    // Look backwards on the same line (up to 128 chars) for
    // `set\s+(NAME)\s+to\s+"`.
    const lineStart = Math.max(0, offset - 128);
    const preamble = text.substring(lineStart, offset - 1);
    /* safeRegex: builtin */
    const setRe = /(?:^|[\r\n])\s*set\s+([_A-Za-z][A-Za-z0-9_]{0,63})\s+to\s+$/;
    const m = setRe.exec(preamble);
    if (!m) return false;
    const varName = m[1];
    // Look forward up to 2 KiB for the variable reappearing in a
    // `base64 -D|-d|--decode` pipeline. This is structural, not a
    // strict dependency order — the decode may happen before the
    // string reference in the sink expression.
    const window = text.substring(endOffset + 1, Math.min(text.length, endOffset + 1 + 2048));
    if (!window.includes(varName)) return false;
    /* safeRegex: builtin */
    const decodeRe = /\bbase64\s+-(?:d|D|-decode|-Decode)\b/;
    return decodeRe.test(window);
  },

  _findHexCandidates(text, context) {
    // Bruteforce mode lowers the floor to 6 hex chars (3 bytes) and
    // skips the GUID / hash-length whitelist filters. Aggressive mode
    // halves the default 48-char gate for selection-driven decode of
    // medium-length runs.
    //
    // Default-mode floor raised 32→48 because 32-hex (16 bytes) is the
    // size of a wide range of benign identifiers (MD5, IPv6, color
    // runs concatenated). 48 hex digits / 24 bytes is past the noisy
    // band. High-conf MZ/shellcode prefixes still bypass the
    // post-match plausibility gate below.
    const minLen = this._bruteforce ? 6 : (this._aggressive ? 16 : 48);
    if (!text || text.length < minLen) return [];
    const candidates = [];

    // ── Wrapped-block pre-pass ────────────────────────────────────────
    // MIME-style line-wrapped hex dumps (common in shellcode write-ups,
    // PE-in-comment patterns, and `xxd` output without the address
    // column). Same design as the Base64 variant — emit one candidate
    // for the whole wrapped run, skip per-line contiguous matches
    // inside the block.
    const whexMinFrag     = this._bruteforce ? 4  : (this._aggressive ? 8  : 16);
    const whexMinStripped = this._bruteforce ? 6  : (this._aggressive ? 16 : 48);
    const wrappedHexResult = this._scanWrappedBlocks(
      text, '0-9a-fA-F', whexMinFrag, whexMinStripped, false,
      function classify(stripped, matchStart /*, rawSpan */) {
        if (stripped.length % 2 !== 0) return null;
        const startsWithMZ = /^4d5a/i.test(stripped);
        const startsWithShellcode = /^(fc4883|fc4889|e8[0-9a-f]{6}00|31c0|33c0)/i.test(stripped);
        // Compressed or packed bytes (`_carrierEvidence`) are kept on
        // what they decode to, whatever their length (no hash inflates).
        const evidence = (startsWithMZ || startsWithShellcode || this._bruteforce) ? null : this._carrierEvidenceOf(stripped, 'hex');
        if (!this._bruteforce && !evidence) {
          if (this._isHashLength(stripped)) return null;
          if (this._isGUID(text, matchStart)) return null;
        }
        const isHighConf = startsWithMZ || startsWithShellcode || !!evidence;
        const entropy = this._shannonEntropyString(stripped);
        if (!isHighConf && !this._bruteforce && (entropy < 2.5 || entropy > 4.2)) return null;
        // Default-mode plausibility gate (same as the contiguous loop):
        // require high-conf prefix, XOR context, exec-intent, or
        // printable-decode. Wrapped blocks without any signal are
        // overwhelmingly hash dumps / certificate fingerprints.
        if (!isHighConf && !this._bruteforce && !this._aggressive) {
          const winStart = Math.max(0, matchStart - 200);
          const winEnd   = Math.min(text.length, matchStart + stripped.length + 200);
          const window   = text.substring(winStart, winEnd);
          const ctxXor = (typeof this._hasXorContext === 'function')
            && this._hasXorContext(text, matchStart, stripped);
          const ctxExec = _EXEC_INTENT_RE.test(window);
          let decodedTextual = false;
          if (!ctxXor && !ctxExec) {
            try {
              const dec = this._decodeHex(stripped);
              if (dec && dec.length >= 6) {
                let printable = 0;
                for (const b of dec) {
                  if (b >= 0x20 && b <= 0x7E) printable++;
                  else if (b === 0x09 || b === 0x0A || b === 0x0D) printable++;
                }
                if (printable >= dec.length * 0.85) decodedTextual = true;
              }
            } catch (_) { /* ignore */ }
          }
          if (!ctxXor && !ctxExec && !decodedTextual) return null;
        }
        return {
          type: 'Hex',
          raw: stripped,
          offset: 0, length: 0,
          entropy,
          confidence: isHighConf ? 'high' : 'normal',
          hint: startsWithMZ ? 'PE executable header (4D5A)'
                             : (startsWithShellcode ? 'Shellcode prologue'
                                                    : (evidence || 'Line-wrapped hex')),
          autoDecoded: isHighConf || this._bruteforce,
        };
      },
      2
    );
    for (const c of wrappedHexResult.candidates) candidates.push(c);
    const wrappedHexRanges = wrappedHexResult.blockRanges;

    // Continuous hex strings
    /* safeRegex: builtin */
    const hexContRe = new RegExp(`(?:0x)?([0-9a-fA-F]{${minLen}}[0-9a-fA-F]*)`, 'g');
    let m;
    while ((m = hexContRe.exec(text)) !== null) {
      if (candidates.length >= this.maxCandidatesPerType) break;
      const raw = m[1]; // just the hex digits
      const offset = m.index;
      if (raw.length % 2 !== 0) continue; // must be even

      // Skip per-line matches swallowed by a wrapped-block candidate.
      if (this._offsetInsideRanges(offset, wrappedHexRanges)) continue;

      // An ABI-encoded string (`0x`, then 32-byte words: what an
      // `eth_call` answers): its value, when that is text or a payload.
      if (m[0].length > raw.length && !this._bruteforce) {
        const abi = this._abiStringHex(raw);
        if (abi) {
          const head = this._decodeHex(abi.slice(0, CARRIER_PROBE_BYTES * 2));
          const why = head && (this._carrierEvidence(head) || (head.length >= 16 && this._carrierLooksText(head) ? 'text' : null));
          if (why) {
            candidates.push({
              type: 'Hex',
              raw: abi,
              offset,
              length: m[0].length,
              entropy: this._shannonEntropyString(abi),
              confidence: 'high',
              hint: 'ABI-encoded string (an eth_call answer): ' + why,
              autoDecoded: true,
            });
            continue;
          }
        }
      }

      // Whitelist: skip known hash lengths and GUIDs (skipped in
      // bruteforce mode — analyst selecting a UUID-shaped value still
      // wants to see the byte-decoded result).
      // Check for high-confidence: starts with PE header hex or common shellcode
      const startsWithMZ = /^4d5a/i.test(raw);
      const startsWithShellcode = /^(fc4883|fc4889|e8[0-9a-f]{6}00|31c0|33c0)/i.test(raw);
      // Compressed or packed bytes (`_carrierEvidence`) are kept on what
      // they decode to, whatever their length (no hash inflates).
      const evidence = (startsWithMZ || startsWithShellcode || this._bruteforce) ? null : this._carrierEvidenceOf(raw, 'hex');
      if (!this._bruteforce && !evidence) {
        if (this._isHashLength(raw)) continue;
        if (this._isGUID(text, offset)) continue;
      }
      const isHighConf = startsWithMZ || startsWithShellcode || !!evidence;

      const entropy = this._shannonEntropyString(raw);
      // Hex has a natural max entropy of log2(16)=4.0, so upper bound
      // must allow that. Bruteforce mode skips the entropy gate for
      // the same reason as Base64.
      if (!isHighConf && !this._bruteforce && (entropy < 2.5 || entropy > 4.2)) continue;

      // Default-mode plausibility gate: hex finds without any of (high-
      // conf prefix, XOR context, exec-intent vocabulary in surrounding
      // ±200 chars, OR decoded bytes that look like printable text) are
      // overwhelmingly noise (cert fingerprints, hashes, identifier-like
      // runs that snuck past the GUID/hash whitelist). The "decoded
      // looks textual" branch is the recursion escape-hatch — a hex-
      // encoded URL inside Base64 has no surrounding exec context but
      // its bytes ARE printable ASCII and should still be picked up.
      // Aggressive (selection-driven) and bruteforce modes skip this.
      if (!isHighConf && !this._bruteforce && !this._aggressive) {
        const winStart = Math.max(0, offset - 200);
        const winEnd   = Math.min(text.length, offset + raw.length + 200);
        const window   = text.substring(winStart, winEnd);
        const ctxXor = (typeof this._hasXorContext === 'function')
          && this._hasXorContext(text, offset, raw);
        const ctxExec = _EXEC_INTENT_RE.test(window);
        let decodedTextual = false;
        if (!ctxXor && !ctxExec) {
          // Cheap speculative decode: if the bytes are predominantly
          // printable ASCII, the hex is likely a real text payload.
          try {
            const dec = this._decodeHex(raw);
            if (dec && dec.length >= 6) {
              let printable = 0;
              for (const b of dec) {
                if (b >= 0x20 && b <= 0x7E) printable++;
                else if (b === 0x09 || b === 0x0A || b === 0x0D) printable++;
              }
              if (printable >= dec.length * 0.85) decodedTextual = true;
            }
          } catch (_) { /* decode failed → treat as not textual */ }
        }
        if (!ctxXor && !ctxExec && !decodedTextual) continue;
      }

      candidates.push({
        type: 'Hex',
        raw,
        offset,
        length: raw.length,
        entropy,
        confidence: isHighConf ? 'high' : 'normal',
        hint: startsWithMZ ? 'PE executable header (4D5A)' : (startsWithShellcode ? 'Shellcode prologue' : evidence),
        autoDecoded: isHighConf || this._bruteforce,
      });
    }

    // Escaped hex sequences: \x4d\x5a...
    // Bruteforce mode lowers the floor from 16 escapes to 2 — `\x48\x69`
    // ("Hi") is a perfectly valid candidate.
    const hexEscMin = this._bruteforce ? 2 : (this._aggressive ? 8 : 16);
    /* safeRegex: builtin */
    const hexEscRe = new RegExp(`(?:\\\\x[0-9a-fA-F]{2}){${hexEscMin}}(?:\\\\x[0-9a-fA-F]{2})*`, 'g');
    while ((m = hexEscRe.exec(text)) !== null) {
      if (candidates.length >= this.maxCandidatesPerType) break;
      const raw = m[0];
      const hexOnly = raw.replace(/\\x/g, '');
      const offset = m.index;

      candidates.push({
        type: 'Hex (escaped)',
        raw: hexOnly,
        offset,
        length: raw.length,
        entropy: this._shannonEntropyString(hexOnly),
        confidence: /^4d5a/i.test(hexOnly) ? 'high' : 'normal',
        hint: /^4d5a/i.test(hexOnly) ? 'PE executable header' : null,
        autoDecoded: /^4d5a/i.test(hexOnly),
      });
    }

    // PowerShell byte arrays: 0x4d,0x5a,0x90,...
    const psByteMin = this._bruteforce ? 2 : (this._aggressive ? 8 : 16);
    /* safeRegex: builtin */
    const psByteRe = new RegExp(`(?:0x[0-9a-fA-F]{2},?\\s*){${psByteMin},}`, 'g');
    while ((m = psByteRe.exec(text)) !== null) {
      if (candidates.length >= this.maxCandidatesPerType) break;
      const raw = m[0];
      const hexOnly = [...raw.matchAll(/0x([0-9a-fA-F]{2})/gi)].map(x => x[1]).join('');
      const psHexMin = this._bruteforce ? 4 : 32;
      if (hexOnly.length < psHexMin) continue;
      const offset = m.index;

      candidates.push({
        type: 'Hex (PS byte array)',
        raw: hexOnly,
        offset,
        length: raw.length,
        entropy: this._shannonEntropyString(hexOnly),
        confidence: /^4d5a/i.test(hexOnly) ? 'high' : 'normal',
        hint: /^4d5a/i.test(hexOnly) ? 'PE executable header' : null,
        autoDecoded: /^4d5a/i.test(hexOnly),
      });
    }

    return candidates;
  },

  _findBase32Candidates(text, context) {
    if (!text || text.length < 40) return [];
    const candidates = [];

    // ── Wrapped-block pre-pass ────────────────────────────────────────
    // RFC 4648 Base32 encoders that emit 80-column-wrapped output (the
    // canonical GNU `base32` default) produced chunk-per-line text that
    // the single-line `b32Re` below missed entirely.
    const w32MinFrag     = this._bruteforce ? 8  : 20;
    const w32MinStripped = this._bruteforce ? 8  : 40;
    const wrappedB32Result = this._scanWrappedBlocks(
      text, 'A-Z2-7', w32MinFrag, w32MinStripped, true,
      function classify(stripped, matchStart, rawSpan) {
        // A text that is all one Base32 run, or a run of compressed or
        // packed bytes (`_carrierEvidence`), needs no keyword nearby.
        const whole = !this._bruteforce && this._carrierIsWholeText(text, matchStart, rawSpan.length);
        const evidence = this._bruteforce ? null : this._carrierEvidenceOf(stripped, 'b32');
        if (!this._bruteforce && !whole && !evidence && !this._hasBase32Context(text, matchStart)) return null;
        const entropy = this._shannonEntropyString(stripped);
        if (!this._bruteforce && !evidence && (entropy < 3.0 || entropy > 5.0)) return null;
        return {
          type: 'Base32',
          raw: stripped,
          offset: 0, length: 0,
          entropy,
          confidence: (whole || evidence) ? 'high' : 'normal',
          hint: evidence || (whole ? 'The whole text is Base32' : 'Line-wrapped Base32'),
          autoDecoded: !!(whole || evidence),
        };
      }
    );
    for (const c of wrappedB32Result.candidates) candidates.push(c);
    const wrappedB32Ranges = wrappedB32Result.blockRanges;

    const b32Re = /[A-Z2-7]{40}[A-Z2-7]*={0,6}/g;
    let m;
    while ((m = b32Re.exec(text)) !== null) {
      if (candidates.length >= this.maxCandidatesPerType) break;
      const raw = m[0];
      const offset = m.index;

      // Skip per-line matches swallowed by a wrapped-block candidate.
      if (this._offsetInsideRanges(offset, wrappedB32Ranges)) continue;

      // Base32 is low-frequency — require contextual evidence (skipped
      // in bruteforce mode): a keyword nearby, the whole text being the
      // run, or compressed or packed bytes (`_carrierEvidence`).
      const whole = !this._bruteforce && this._carrierIsWholeText(text, offset, raw.length);
      const evidence = this._bruteforce ? null : this._carrierEvidenceOf(raw, 'b32');
      if (!this._bruteforce && !whole && !evidence && !this._hasBase32Context(text, offset)) continue;

      const entropy = this._shannonEntropyString(raw);
      if (!this._bruteforce && !evidence && (entropy < 3.0 || entropy > 5.0)) continue;

      candidates.push({
        type: 'Base32',
        raw,
        offset,
        length: raw.length,
        entropy,
        confidence: (whole || evidence) ? 'high' : 'normal',
        hint: evidence || (whole ? 'The whole text is Base32' : null),
        autoDecoded: !!(whole || evidence),
      });
    }

    return candidates;
  },

  // ── Decoders ──────────────────────────────────────────────────────────────

  _decodeBase64(str) {
    try {
      // Strip any interior whitespace (LF/CR/TAB/SPACE) so MIME-wrapped,
      // PEM-wrapped, and PowerShell here-string-wrapped Base64 round-trips
      // through a single `atob` call. Mirrors `_decodeHex`'s `\s+` strip
      // on line ~436 below. `atob` in modern browsers tolerates some
      // whitespace but the length-mod-4 padding calculation below breaks
      // if `str` contains whitespace — whitespace chars count toward
      // `normalised.length` and push the `=` padding off by 1-3 bytes.
      const clean = (typeof str === 'string') ? str.replace(/\s+/g, '') : str;
      // Normalise URL-safe chars
      const normalised = clean.replace(/-/g, '+').replace(/_/g, '/');
      // Pad if needed
      const padded = normalised + '=='.slice(0, (4 - normalised.length % 4) % 4);
      const bin = atob(padded);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return bytes;
    } catch (_) {
      return null;
    }
  },

  _decodeHex(hexStr) {
    try {
      const clean = hexStr.replace(/\s+/g, '');
      if (clean.length % 2 !== 0) return null;
      const bytes = new Uint8Array(clean.length / 2);
      for (let i = 0; i < clean.length; i += 2) {
        bytes[i / 2] = parseInt(clean.substring(i, i + 2), 16);
      }
      return bytes;
    } catch (_) {
      return null;
    }
  },

  // RFC 4648 Base32 (either case), whitespace and trailing padding
  // ignored; null on any other character. Five bits a character into an
  // accumulator: a run of megabytes costs its length, not an array of
  // its bits.
  _decodeBase32(str) {
    if (typeof str !== 'string') return null;
    const clean = str.replace(/\s+/g, '');
    let end = clean.length;
    while (end > 0 && clean.charCodeAt(end - 1) === 61) end--;
    const bytes = new Uint8Array(Math.floor(end * 5 / 8));
    let acc = 0, bits = 0, n = 0;
    for (let i = 0; i < end; i++) {
      const c = clean.charCodeAt(i);
      let v;
      if (c >= 0x41 && c <= 0x5A) v = c - 0x41;
      else if (c >= 0x61 && c <= 0x7A) v = c - 0x61;
      else if (c >= 0x32 && c <= 0x37) v = c - 0x32 + 26;
      else return null;
      acc = ((acc << 5) | v) & 0xFFF;
      bits += 5;
      if (bits >= 8) { bits -= 8; bytes[n++] = (acc >>> bits) & 0xFF; }
    }
    return n === bytes.length ? bytes : bytes.subarray(0, n);
  },
});
