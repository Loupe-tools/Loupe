// ════════════════════════════════════════════════════════════════════════════
// encoding-decoders.js — `_decodeCandidate` dispatch + per-encoding decoders
// for the secondary encoding family.
//
// `_decodeCandidate` is the single switch dispatched by `_processCandidate`.
// All cases ultimately produce a `Uint8Array` (or `null` on failure) that is
// then handed to `_classify` / `_extractIOCsFromDecoded`. Bare-string
// `candidate.type` values are intentional — they are the candidate-internal
// labels chosen by the finders, NOT IOC types (those use `IOC.*` constants
// elsewhere — see Build Gate B2).
//
// Mounted via `Object.assign(EncodedContentDetector.prototype, …)`.
// ════════════════════════════════════════════════════════════════════════════

Object.assign(EncodedContentDetector.prototype, {
  _decodeCandidate(candidate) {
    // Interleaved-separator candidates carry their stripped collapsed
    // string as `_collapsed`; the type label varies (`Interleaved
    // Separator (\\x00)`, `Interleaved Separator (.)`, etc.) so we
    // can't match it as a single switch case — handle it as a prefix.
    if (typeof candidate.type === 'string'
        && candidate.type.startsWith('Interleaved Separator')) {
      return this._decodeInterleavedSeparator(candidate);
    }
    switch (candidate.type) {
      case 'Base64': return this._decodeBase64(candidate.raw);
      case 'Base64 (reversed)': return this._decodeBase64(this._reverseString(candidate.raw));
      case 'Hex':
      case 'Hex (escaped)':
      case 'Hex (PS byte array)': return this._decodeHex(candidate.raw);
      case 'Base32': return this._decodeBase32(candidate.raw);
      case 'URL Encoding': return this._decodeUrlEncoded(candidate.raw);
      case 'HTML Entities': return this._decodeHtmlEntities(candidate.raw, candidate._subtype);
      case 'Unicode Escape': return this._decodeUnicodeEscapes(candidate.raw);
      case 'Char Array': return this._decodeCharArray(candidate.raw, candidate._subtype);
      case 'Octal Escape': return this._decodeOctalEscapes(candidate.raw);
      case 'Script.Encode': return this._decodeScriptEncoded(candidate.raw);
      case 'Hex (space-delimited)': return this._decodeSpaceDelimitedHex(candidate.raw);
      case 'ROT13': return this._decodeRot13(candidate.raw);
      // Generic ROT-N (bruteforce mode emits ROT-1..ROT-25 candidates over
      // every quoted literal in the selection — see encoding-finders.js).
      case 'ROT-N': return this._decodeRotN(candidate.raw, candidate._shift || 13);
      case 'Split-Join': return this._decodeSplitJoin(candidate.raw, candidate._separator);
      case 'JS Hex Escape': return this._decodeJsHexEscape(candidate.raw);
      // Reverse-string, string-concat, and spaced-token finders all
      // pre-transform the text and store the already-decoded form in
      // `candidate.raw`, so the decoder is a trivial UTF-8 encode pass —
      // recursion in `_processCandidate` re-feeds the result through
      // every other finder to pick up nested layers (Base64-after-reverse,
      // command-after-spaced-tokens, etc.).
      case 'Reversed':
      case 'String Concat':
      case 'Spaced Tokens':
      case 'Comment-Stripped':
        try { return new TextEncoder().encode(candidate.raw); } catch (_) { return null; }
      // XOR candidates are SYNTHETIC — emitted from inside
      // `_processCandidate` after a Char-Array / Base64 / Hex decode hits
      // the XOR-context heuristic and `_tryXorBruteforce` finds a clear
      // winner. The bruteforced cleartext rides on the candidate as
      // `_xorBytes`; this case simply returns it so the regular
      // classification / IOC-extraction / recursion path can run on the
      // post-XOR cleartext. See src/decoders/xor-bruteforce.js.
      case 'XOR':
        return candidate._xorBytes || null;
      default: return null;

    }
  },

  _decodeUrlEncoded(str) {
    try {
      const decoded = decodeURIComponent(str);
      return new TextEncoder().encode(decoded);
    } catch (_) {
      try {
        // Fallback: manual decode for malformed sequences
        const decoded = str.replace(/%([0-9a-fA-F]{2})/g, (_, hex) =>
          String.fromCharCode(parseInt(hex, 16))
        );
        return new TextEncoder().encode(decoded);
      } catch (_2) { return null; }
    }
  },

  _decodeHtmlEntities(str, subtype) {
    try {
      let decoded;
      if (subtype === 'hex') {
        decoded = str.replace(/&#x([0-9a-fA-F]{1,4});/gi, (_, hex) =>
          String.fromCharCode(parseInt(hex, 16))
        );
      } else {
        decoded = str.replace(/&#(\d{1,5});/g, (_, dec) =>
          String.fromCharCode(parseInt(dec, 10))
        );
      }
      return new TextEncoder().encode(decoded);
    } catch (_) { return null; }
  },

  _decodeUnicodeEscapes(str) {
    try {
      const decoded = str.replace(/\\u([0-9a-fA-F]{4})/gi, (_, hex) =>
        String.fromCharCode(parseInt(hex, 16))
      );
      return new TextEncoder().encode(decoded);
    } catch (_) { return null; }
  },

  _decodeCharArray(raw, subtype) {
    try {
      let nums;
      if (subtype === 'vbs-chr') {
        nums = [...raw.matchAll(/ChrW?\((\d{1,5})\)/gi)].map(m => parseInt(m[1], 10));
      } else if (subtype === 'ps-char') {
        nums = [...raw.matchAll(/\[char\](\d{1,5})/gi)].map(m => parseInt(m[1], 10));
      } else if (subtype === 'py-chr' || subtype === 'perl-chr') {
        nums = [...raw.matchAll(/chr\((\d{1,5})\)/gi)].map(m => parseInt(m[1], 10));
      } else {
        // js-array, fromCharCode, ps-array, bare assignment, bytes()
        nums = raw.split(',').map(s => parseInt(s.trim(), 10));
      }
      if (!nums.length) return null;
      // An array of bytes (`_byteArrayCandidate`): the bytes themselves.
      if (subtype === 'bytes') return Uint8Array.from(nums, n => n & 0xFF);
      const decoded = nums.map(n => String.fromCharCode(n)).join('');
      return new TextEncoder().encode(decoded);
    } catch (_) { return null; }
  },

  _decodeOctalEscapes(str) {
    try {
      const decoded = str.replace(/\\([0-3]?[0-7]{1,2})/g, (_, oct) =>
        String.fromCharCode(parseInt(oct, 8))
      );
      return new TextEncoder().encode(decoded);
    } catch (_) { return null; }
  },

  /**
   * Microsoft Script Encoder decoder (#@~^...^#~@): the substitution
   * cipher of screnc.exe / JScript.Encode / VBScript.Encode. Each
   * character below 128 is looked up in one of three tables, chosen by
   * its position (`SCRIPT_ENCODER_PICK`); tab, the printable range bar
   * `<` `>` `@`, are substituted, the rest pass through. `@&` `@#` `@*`
   * `@!` `@$` stand for LF, CR, `>`, `<`, `@`.
   */
  _decodeScriptEncoded(str) {
    try {
      let payload = String(str);
      const open = payload.indexOf('#@~^');
      const close = payload.lastIndexOf('^#~@');
      if (open < 0 || close < open + 20) return null;
      // The length field and the checksum field, eight characters each.
      payload = payload.slice(open + 12, close - 8);
      const T = EncodedContentDetector.SCRIPT_ENCODER_TABLE;
      const pick = EncodedContentDetector.SCRIPT_ENCODER_PICK;
      const ESC = { '&': '\n', '#': '\r', '*': '>', '!': '<', '$': '@' };
      const out = [];
      let idx = -1;
      for (let i = 0; i < payload.length; i++) {
        let ch = payload[i];
        if (ch === '@' && i + 1 < payload.length && ESC[payload[i + 1]] !== undefined) { ch = ESC[payload[i + 1]]; i++; }
        const c = ch.charCodeAt(0);
        if (c < 128) idx++;
        if ((c === 9 || (c > 31 && c < 128)) && c !== 60 && c !== 62 && c !== 64) {
          const row = T[c];
          ch = row ? String.fromCharCode(row[pick[idx % 64]]) : ch;
        }
        out.push(ch);
      }
      const result = out.join('');
      if (result.length < 4) return null;
      return new TextEncoder().encode(result);
    } catch (_) { return null; }
  },

  _decodeSpaceDelimitedHex(str) {
    try {
      const hexBytes = str.match(/[0-9a-fA-F]{2}/g);
      if (!hexBytes || hexBytes.length < 4) return null;
      const bytes = new Uint8Array(hexBytes.length);
      for (let i = 0; i < hexBytes.length; i++) {
        bytes[i] = parseInt(hexBytes[i], 16);
      }
      return bytes;
    } catch (_) { return null; }
  },

  _decodeRot13(str) {
    try {
      const decoded = str.replace(/[a-zA-Z]/g, c => {
        const base = c <= 'Z' ? 65 : 97;
        return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
      });
      return new TextEncoder().encode(decoded);
    } catch (_) { return null; }
  },

  /**
   * Generic Caesar / ROT-N shift for arbitrary `shift` 1..25. Used by
   * the bruteforce path in `_findRot13Candidates` which emits one
   * candidate per non-zero shift over every quoted literal in the
   * selection. The shift is stored on the candidate as `_shift`; if it
   * is missing we fall back to ROT13 so this method is also a safe
   * superset of `_decodeRot13`.
   */
  _decodeRotN(str, shift) {
    try {
      const n = ((shift % 26) + 26) % 26;
      if (n === 0) return null;
      const decoded = str.replace(/[a-zA-Z]/g, c => {
        const base = c <= 'Z' ? 65 : 97;
        return String.fromCharCode(((c.charCodeAt(0) - base + n) % 26) + base);
      });
      return new TextEncoder().encode(decoded);
    } catch (_) { return null; }
  },

  _decodeSplitJoin(str, separator) {
    try {
      if (!separator) separator = ' ';
      const decoded = str.split(separator).join('');
      return new TextEncoder().encode(decoded);
    } catch (_) { return null; }
  },

  /**
   * JS `\xHH` hex-escape decoder.
   *   "\x48\x65\x6c\x6c\x6f"  →  "Hello"
   *
   * Strips the `\x` prefix from every two-hex-digit pair and emits the
   * resulting bytes as UTF-8. Any non-`\xHH` characters that appear
   * between the escapes (e.g. a stray quote or `+` from the surrounding
   * source) are preserved verbatim — the caller's `raw` is generally
   * already the contiguous escape run captured by the finder.
   */
  _decodeJsHexEscape(str) {
    try {
      const decoded = str.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) =>
        String.fromCharCode(parseInt(hex, 16))
      );
      return new TextEncoder().encode(decoded);
    } catch (_) { return null; }
  },
});
