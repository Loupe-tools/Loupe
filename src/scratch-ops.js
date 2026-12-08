'use strict';
// ════════════════════════════════════════════════════════════════════════════
// scratch-ops.js — the operations of the scratchpad, as pure functions.
//
// A value is `{ text }` (a string) or `{ bytes }` (a Uint8Array). Text
// that came from bytes which are not UTF-8 is read byte for byte
// (Latin-1) and carries `latin1: true`, so turning it back into bytes
// gives the same bytes.
//
// An operation is one entry of `ScratchOps.OPS`:
//
//   { id, label, group, input: 'text' | 'bytes' | 'value',
//     params: [{ key, label, type: 'text' | 'select' | 'number' | 'check',
//                value, options?: [[value, label], …] }],
//     run(input, params, ctx) → string | Uint8Array | value | Promise<…>,
//     summary?(params) → short text for the step's header }
//
// `run` gets its input as the type it asks for and returns text, bytes or
// a value (which may carry `note`, a line shown under the step, and
// `info`, structured detail such as XOR candidates). A bad input throws
// `ScratchOps.fail(message)`: the message is what the analyst reads. A
// parameter the step cannot run without that is empty (no key, nothing
// to find) throws `ScratchOps.need(what, key)` instead: the step is not
// broken, it waits for the analyst, and the view says so without the
// red of a failure.
//
// Static only. Nothing here runs the script it reads: every operation is
// a fixed transformation of text or bytes. Loupe's own deobfuscators
// (src/decoders/) are used as they are: they fold and resolve, they never
// execute. User regexes go through `safeRegex` (constants.js).
//
// Needs constants.js, util/cipher.js, decompressor.js, ioc-extract.js
// and the EncodedContentDetector with its decoders; in the page they all
// load before this file.
// ════════════════════════════════════════════════════════════════════════════

const ScratchOps = (() => {

  // ── Values ────────────────────────────────────────────────────────────

  class OpError extends Error {}
  const fail = (msg) => { throw new OpError(msg); };
  // `what` the step needs ('a key'); `key` names the empty parameter.
  const need = (what, key) => {
    const e = new OpError('Needs ' + what + '.');
    e.needs = true;
    e.param = key || null;
    throw e;
  };

  const _enc = new TextEncoder();
  const utf8 = (s) => _enc.encode(s);
  // Strict UTF-8, or null.
  const utf8Strict = (b) => {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch (_) { return null; }
  };
  const latin1Decode = (b) => {
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return s;
  };
  const latin1Encode = (s) => {
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xFF;
    return out;
  };

  const text = (s, extra) => Object.assign({ text: String(s) }, extra || {});
  const bytes = (b, extra) => Object.assign({ bytes: b }, extra || {});
  const isBytes = (v) => !!v && v.bytes instanceof Uint8Array;

  // A value as text: its text, or its bytes as UTF-8, or byte for byte.
  function asText(v) {
    if (!v) return '';
    if (!isBytes(v)) return v.text;
    const s = utf8Strict(v.bytes);
    return s != null ? s : latin1Decode(v.bytes);
  }
  // True when `asText(v)` had to read the bytes one by one.
  function readsAsLatin1(v) {
    if (!v) return false;
    if (!isBytes(v)) return !!v.latin1;
    return utf8Strict(v.bytes) == null;
  }
  function asBytes(v) {
    if (!v) return new Uint8Array(0);
    if (isBytes(v)) return v.bytes;
    return v.latin1 ? latin1Encode(v.text) : utf8(v.text);
  }
  function sizeOf(v) {
    if (!v) return 0;
    return isBytes(v) ? v.bytes.length : v.text.length;
  }

  // Share of characters that read as text: letters, digits, punctuation,
  // whitespace. Control characters and NULs count against it.
  function textScore(b, max) {
    const n = Math.min(b.length, max || 65536);
    if (!n) return 0;
    let good = 0;
    for (let i = 0; i < n; i++) {
      const c = b[i];
      if ((c >= 0x20 && c < 0x7F) || c === 9 || c === 10 || c === 13) good++;
      else if (c >= 0x80) good += 0.5;
    }
    return good / n;
  }

  // How a value is best shown: as text (editable), or as bytes.
  function view(v) {
    if (!isBytes(v)) return { kind: 'text', text: v ? v.text : '' };
    const b = v.bytes;
    if (looksUtf16(b)) return { kind: 'binary', utf16: true };
    const s = utf8Strict(b);
    if (s != null) {
      let ctrl = 0;
      const n = Math.min(s.length, 65536);
      for (let i = 0; i < n; i++) {
        const c = s.charCodeAt(i);
        if (c < 32 && c !== 9 && c !== 10 && c !== 13) ctrl++;
      }
      if (ctrl <= n * 0.02) return { kind: 'text', text: s };
    }
    return { kind: 'binary' };
  }

  function looksUtf16(b) {
    const n = Math.min(b.length - (b.length % 2), 512);
    if (n < 8) return false;
    let zOdd = 0, zEven = 0;
    for (let i = 0; i < n; i++) if (b[i] === 0) (i & 1 ? zOdd++ : zEven++);
    return zOdd > n * 0.35 || zEven > n * 0.35;
  }

  // ── Parameter helpers ──────────────────────────────────────────────────

  // `\n`, `\t`, `\r`, `\\` and `\xHH` in a separator or replacement field.
  function unescapeField(s) {
    return String(s == null ? '' : s).replace(/\\(n|t|r|0|\\|x[0-9a-fA-F]{2})/g, (_, c) => {
      if (c === 'n') return '\n';
      if (c === 't') return '\t';
      if (c === 'r') return '\r';
      if (c === '0') return '\0';
      if (c === '\\') return '\\';
      return String.fromCharCode(parseInt(c.slice(1), 16));
    });
  }

  // A key or IV typed by the analyst, in the format they chose. `param`
  // is the parameter it was typed in.
  function parseKey(str, format, what, param) {
    const s = String(str == null ? '' : str);
    const name = what || 'key';
    if (!s.length) need((/^[aeiou]/i.test(name) ? 'an ' : 'a ') + name, param || 'key');
    switch (format) {
      case 'hex': {
        try { return hexDecode(s, false); } catch (e) { fail('The ' + name + ' is not hex: ' + e.message); }
        break;
      }
      case 'base64': {
        try { return base64Decode(s, 'auto', false).bytes; } catch (e) { fail('The ' + name + ' is not Base64: ' + e.message); }
        break;
      }
      case 'decimal': {
        const parts = s.split(/[\s,;]+/).filter(Boolean);
        const out = new Uint8Array(parts.length);
        parts.forEach((p, i) => {
          const n = /^0x[0-9a-f]+$/i.test(p) ? parseInt(p, 16) : (/^\d+$/.test(p) ? parseInt(p, 10) : NaN);
          if (!(n >= 0 && n <= 255)) fail('The ' + name + ' should be numbers from 0 to 255; "' + p.slice(0, 20) + '" is not.');
          out[i] = n;
        });
        return out;
      }
      default:
        return utf8(s);
    }
    return null;
  }

  // ── Base64 ────────────────────────────────────────────────────────────

  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

  // Whitespace and padding are skipped; `-` and `_` are read as `+` and
  // `/` (URL-safe) unless `alphabet` is 'std'. Anything else fails with
  // its place, or is skipped with `ignore`. Returns { bytes, note }.
  function base64Decode(str, alphabet, ignore) {
    const s = String(str);
    const table = new Int16Array(128).fill(-1);
    for (let i = 0; i < 64; i++) table[B64.charCodeAt(i)] = i;
    if (alphabet !== 'std') { table[45] = 62; table[95] = 63; }
    if (alphabet === 'url') { table[43] = -1; table[47] = -1; }
    const vals = new Uint8Array(s.length);
    let n = 0, skipped = 0, padSeen = false;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) continue;
      if (c === 61) { padSeen = true; continue; }
      const v = c < 128 ? table[c] : -1;
      if (v < 0 || padSeen) {
        if (ignore) { skipped++; continue; }
        const what = c === 61 ? '=' : s[i];
        fail(padSeen && v >= 0
          ? 'Base64 data goes on after its "=" padding (at character ' + i + '). Extract the blob first, or tick "skip other characters".'
          : 'Not Base64: "' + what + '" at character ' + i + '. Extract the blob first, or tick "skip other characters".');
      }
      vals[n++] = v;
    }
    if (!n) fail('There is no Base64 here.');
    let rest = n % 4;
    let note = null;
    if (rest === 1) { n -= 1; rest = 0; note = 'The last character did not make a whole byte and was dropped.'; }
    const out = new Uint8Array(Math.floor(n / 4) * 3 + (rest ? rest - 1 : 0));
    let o = 0, i = 0;
    for (; i + 4 <= n; i += 4) {
      const x = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6) | vals[i + 3];
      out[o++] = x >> 16; out[o++] = (x >> 8) & 255; out[o++] = x & 255;
    }
    if (rest === 2) out[o++] = ((vals[i] << 18) | (vals[i + 1] << 12)) >> 16;
    else if (rest === 3) {
      const x = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6);
      out[o++] = x >> 16; out[o++] = (x >> 8) & 255;
    }
    if (skipped) note = (note ? note + ' ' : '') + skipped + ' character' + (skipped === 1 ? '' : 's') + ' that are not Base64 were skipped.';
    return { bytes: out, note };
  }

  // ── Base32, Base58, Base85 ─────────────────────────────────────────────
  //
  // Not found by the decoders on their own (Base32 is, with a keyword
  // near it or as a whole text): operations to apply by hand. Each skips
  // whitespace; anything else outside its alphabet fails with its place,
  // or is skipped with `ignore`. Each returns { bytes, note }.

  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const B32HEX = '0123456789ABCDEFGHIJKLMNOPQRSTUV';

  // RFC 4648 Base32 (either case), or its extended-hex alphabet.
  function base32Decode(str, alphabet, ignore) {
    const s = String(str);
    const A = alphabet === 'hex' ? B32HEX : B32;
    const table = new Int8Array(128).fill(-1);
    for (let i = 0; i < 32; i++) { table[A.charCodeAt(i)] = i; table[A.toLowerCase().charCodeAt(i)] = i; }
    const out = new Uint8Array(Math.floor(s.length * 5 / 8) + 1);
    let acc = 0, bits = 0, o = 0, skipped = 0, padSeen = false;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) continue;
      if (c === 61) { padSeen = true; continue; }
      const v = c < 128 ? table[c] : -1;
      if (v < 0 || padSeen) {
        if (ignore) { skipped++; continue; }
        fail(padSeen && v >= 0
          ? 'Base32 data goes on after its "=" padding (at character ' + i + ').'
          : 'Not Base32: "' + s[i] + '" at character ' + i + '. Extract the blob first, or tick "skip other characters".');
      }
      acc = ((acc << 5) | v) & 0xFFF;
      bits += 5;
      if (bits >= 8) { bits -= 8; out[o++] = (acc >>> bits) & 255; }
    }
    if (!o) fail('There is no Base32 here.');
    return { bytes: out.slice(0, o), note: skipped ? skipped + ' character' + (skipped === 1 ? '' : 's') + ' that are not Base32 were skipped.' : null };
  }

  // Base58 is a number in base 58 written with the Bitcoin alphabet (or
  // Flickr's / Ripple's); each leading "1" (the alphabet's zero) is a zero
  // byte. Turning it into bytes costs the square of its length, so it
  // reads at most BASE58_MAX characters.
  const BASE58_MAX = 8192;
  const B58 = {
    bitcoin: '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz',
    flickr: '123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ',
    ripple: 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz',
  };
  function base58Decode(str, alphabet, ignore) {
    const A = B58[alphabet] || B58.bitcoin;
    const table = new Int8Array(128).fill(-1);
    for (let i = 0; i < 58; i++) table[A.charCodeAt(i)] = i;
    const s = String(str);
    const digits = [];
    let skipped = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) continue;
      const v = c < 128 ? table[c] : -1;
      if (v < 0) {
        if (ignore) { skipped++; continue; }
        fail('Not Base58: "' + s[i] + '" at character ' + i + '. Extract the blob first, or tick "skip other characters".');
      }
      if (digits.length >= BASE58_MAX) fail('Base58 longer than ' + BASE58_MAX + ' characters is not read here (its decoding grows with the square of its length): take a slice.');
      digits.push(v);
    }
    if (!digits.length) fail('There is no Base58 here.');
    let zeros = 0;
    while (zeros < digits.length && digits[zeros] === 0) zeros++;
    // Little-endian bytes of the number, base 256.
    const num = new Uint8Array(Math.ceil(digits.length * 0.733) + 1);
    let len = 0;
    for (let i = zeros; i < digits.length; i++) {
      let carry = digits[i];
      for (let j = 0; j < len; j++) {
        carry += num[j] * 58;
        num[j] = carry & 255;
        carry >>= 8;
      }
      while (carry) { num[len++] = carry & 255; carry >>= 8; }
    }
    const out = new Uint8Array(zeros + len);
    for (let j = 0; j < len; j++) out[zeros + j] = num[len - 1 - j];
    return { bytes: out, note: skipped ? skipped + ' character' + (skipped === 1 ? '' : 's') + ' that are not Base58 were skipped.' : null };
  }

  // Ascii85 (Adobe's and btoa's: "!" to "u", "z" for four zero bytes, the
  // "<~" "~>" markers optional) or Z85 (ZeroMQ's alphabet). A last group
  // of 2 to 4 characters is a short group, as both define it.
  const Z85 = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#';
  function base85Decode(str, alphabet, ignore) {
    let s = String(str);
    const z85 = alphabet === 'z85';
    const table = new Int8Array(128).fill(-1);
    if (z85) for (let i = 0; i < 85; i++) table[Z85.charCodeAt(i)] = i;
    else {
      for (let i = 0; i < 85; i++) table[33 + i] = i;
      const a = s.indexOf('<~');
      if (a >= 0 && a < 64) { const b = s.indexOf('~>', a + 2); s = s.slice(a + 2, b < 0 ? s.length : b); }
    }
    const out = new Uint8Array(4 * s.length + 4);
    let o = 0, n = 0, acc = 0, skipped = 0;
    const flush = (k) => {
      // k characters in the group (2..5): pad with the last digit, write k - 1 bytes.
      for (let j = k; j < 5; j++) acc = acc * 85 + 84;
      if (acc > 0xFFFFFFFF) fail('Not Base85: a group stands for more than four bytes.');
      const b = [acc >>> 24, (acc >>> 16) & 255, (acc >>> 8) & 255, acc & 255];
      for (let j = 0; j < k - 1; j++) out[o++] = b[j];
      acc = 0; n = 0;
    };
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) continue;
      if (!z85 && c === 122 /* z */ && n === 0) { out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 0; continue; }
      const v = c < 128 ? table[c] : -1;
      if (v < 0) {
        if (ignore) { skipped++; continue; }
        fail('Not ' + (z85 ? 'Z85' : 'Ascii85') + ': "' + s[i] + '" at character ' + i + '. Extract the blob first, or tick "skip other characters".');
      }
      acc = acc * 85 + v;
      if (++n === 5) flush(5);
    }
    let note = null;
    if (n === 1) note = 'The last character did not make a whole byte and was dropped.';
    else if (n) flush(n);
    if (!o) fail('There is no Base85 here.');
    if (skipped) note = (note ? note + ' ' : '') + skipped + ' character' + (skipped === 1 ? '' : 's') + ' that are not Base85 were skipped.';
    return { bytes: out.slice(0, o), note };
  }

  function base64Encode(b, url) {
    const A = url ? B64URL : B64;
    let s = '';
    let i = 0;
    const parts = [];
    for (; i + 3 <= b.length; i += 3) {
      const x = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
      s += A[x >> 18] + A[(x >> 12) & 63] + A[(x >> 6) & 63] + A[x & 63];
      if (s.length > 65536) { parts.push(s); s = ''; }
    }
    if (b.length - i === 1) {
      const x = b[i] << 16;
      s += A[x >> 18] + A[(x >> 12) & 63] + (url ? '' : '==');
    } else if (b.length - i === 2) {
      const x = (b[i] << 16) | (b[i + 1] << 8);
      s += A[x >> 18] + A[(x >> 12) & 63] + A[(x >> 6) & 63] + (url ? '' : '=');
    }
    parts.push(s);
    return parts.join('');
  }

  // ── Hex ───────────────────────────────────────────────────────────────

  const _hexVal = (c) => (c >= 48 && c <= 57) ? c - 48 : (c >= 65 && c <= 70) ? c - 55 : (c >= 97 && c <= 102) ? c - 87 : -1;

  // Reads `4142`, `41 42`, `41:42`, `\x41\x42`, `0x41, 0x42`, `%41%42`,
  // `&#x41;&#x42;` and PowerShell / C byte arrays. A prefixed byte may
  // have one digit (`0x5`); a bare run needs whole pairs.
  function hexDecode(str, ignore) {
    // The type around a byte array: `[byte[]]`, `new byte[] {`, `bytes(`.
    const s = String(str).replace(/\[byte\[\]\]|\bnew\s+byte\s*\[\s*\]|\bbytes?\b/gi, (m) => ' '.repeat(m.length));
    const out = [];
    let i = 0;
    let skipped = 0;
    const SEP = ' \t\r\n,;:-[]{}()@\'"';
    while (i < s.length) {
      const c = s[i];
      if (SEP.indexOf(c) >= 0) { i++; continue; }
      let prefix = 0;
      if ((c === '\\' && (s[i + 1] === 'x' || s[i + 1] === 'X')) || (c === '0' && (s[i + 1] === 'x' || s[i + 1] === 'X') && _hexVal(s.charCodeAt(i + 2)) >= 0)) prefix = 2;
      else if (c === '%' && _hexVal(s.charCodeAt(i + 1)) >= 0) prefix = 1;
      else if (c === '&' && s[i + 1] === '#' && (s[i + 2] === 'x' || s[i + 2] === 'X')) prefix = 3;
      if (prefix) {
        let j = i + prefix;
        const a = _hexVal(s.charCodeAt(j));
        if (a < 0) {
          if (ignore) { skipped++; i++; continue; }
          fail('Not hex: "' + s.slice(i, i + prefix + 1) + '" at character ' + i + '.');
        }
        const b = _hexVal(s.charCodeAt(j + 1));
        if (b >= 0) { out.push(a * 16 + b); j += 2; } else { out.push(a); j += 1; }
        if (prefix === 3 && s[j] === ';') j++;
        i = j;
        continue;
      }
      if (_hexVal(s.charCodeAt(i)) >= 0) {
        let j = i;
        while (j < s.length && _hexVal(s.charCodeAt(j)) >= 0) j++;
        let len = j - i;
        if (len % 2) {
          // One digit on its own between separators is a byte (`5, 41`).
          if (len === 1 && (j >= s.length || SEP.indexOf(s[j]) >= 0) && (i === 0 || SEP.indexOf(s[i - 1]) >= 0)) {
            out.push(_hexVal(s.charCodeAt(i)));
            i = j;
            continue;
          }
          if (!ignore) fail('An odd number of hex digits (' + len + ') starting at character ' + i + ': a digit is missing or one too many.');
          skipped++;
          len--;
        }
        for (let k = i; k < i + len; k += 2) out.push(_hexVal(s.charCodeAt(k)) * 16 + _hexVal(s.charCodeAt(k + 1)));
        i = j;
        continue;
      }
      if (ignore) { skipped++; i++; continue; }
      fail('Not hex: "' + c + '" at character ' + i + '. Extract the hex first, or tick "skip other characters".');
    }
    if (!out.length) fail('There is no hex here.');
    const r = Uint8Array.from(out);
    if (skipped) r._skipped = skipped;
    return r;
  }

  function hexEncode(b, format) {
    const h = (x) => (x < 16 ? '0' : '') + x.toString(16);
    const parts = new Array(b.length);
    for (let i = 0; i < b.length; i++) parts[i] = h(b[i]);
    switch (format) {
      case 'spaced': return parts.join(' ');
      case 'escaped': return parts.map(p => '\\x' + p).join('');
      case 'csv': return parts.map(p => '0x' + p).join(', ');
      case 'percent': return parts.map(p => '%' + p.toUpperCase()).join('');
      default: return parts.join('');
    }
  }

  // ── Character codes and escapes ────────────────────────────────────────

  // A constant integer expression as obfuscators write them inside
  // `Chr(…)`: decimal, `&H41` / `0x41` hex, `&O101` octal, + - * \ / Mod
  // Xor And Or, parentheses. Folded here, never evaluated as code.
  function intExpr(src, base) {
    const s = String(src);
    let i = 0;
    const ws = () => { while (i < s.length && /\s/.test(s[i])) i++; };
    const word = (w) => {
      ws();
      if (s.substr(i, w.length).toLowerCase() === w && !/[A-Za-z0-9_]/.test(s[i + w.length] || '')) { i += w.length; return true; }
      return false;
    };
    const num = () => {
      ws();
      let m;
      const rest = s.slice(i);
      if ((m = /^(?:&H|0x)([0-9a-fA-F]+)/i.exec(rest))) { i += m[0].length; return parseInt(m[1], 16); }
      if ((m = /^&O([0-7]+)/i.exec(rest))) { i += m[0].length; return parseInt(m[1], 8); }
      if (base === 16 && (m = /^[0-9a-fA-F]+/.exec(rest))) { i += m[0].length; return parseInt(m[0], 16); }
      if (base === 8 && (m = /^[0-7]+/.exec(rest))) { i += m[0].length; return parseInt(m[0], 8); }
      if ((m = /^\d+/.exec(rest))) { i += m[0].length; return parseInt(m[0], 10); }
      return null;
    };
    let depth = 0;
    const atom = () => {
      ws();
      if (s[i] === '(') {
        if (++depth > 20) return null;
        i++;
        const v = expr();
        ws();
        depth--;
        if (s[i] !== ')') return null;
        i++;
        return v;
      }
      if (s[i] === '-') { i++; const v = atom(); return v == null ? null : -v; }
      if (s[i] === '+') { i++; return atom(); }
      return num();
    };
    const term = () => {
      let v = atom();
      for (;;) {
        if (v == null) return null;
        ws();
        let op = null;
        if (s[i] === '*' || s[i] === '/' || s[i] === '\\' || s[i] === '%') op = s[i++];
        else if (word('mod')) op = '%';
        if (!op) return v;
        const r = atom();
        if (r == null || (op !== '*' && !r)) return null;
        v = op === '*' ? v * r : op === '%' ? v % r : Math.trunc(v / r);
      }
    };
    // `-bxor` is PowerShell's operator, not a minus.
    const isBitOp = () => /^-b(?:xor|and|or)\b/i.test(s.slice(i, i + 6));
    const sum = () => {
      let v = term();
      for (;;) {
        if (v == null) return null;
        ws();
        if (s[i] !== '+' && (s[i] !== '-' || isBitOp())) return v;
        const op = s[i++];
        const r = term();
        if (r == null) return null;
        v = op === '+' ? v + r : v - r;
      }
    };
    const expr = () => {
      let v = sum();
      for (;;) {
        if (v == null) return null;
        ws();
        let op = null;
        if (s[i] === '^') { i++; op = 'x'; }
        else if (word('xor') || word('-bxor')) op = 'x';
        else if (word('and') || word('-band')) op = 'a';
        else if (word('or') || word('-bor')) op = 'o';
        if (!op) return v;
        const r = sum();
        if (r == null) return null;
        v = op === 'x' ? v ^ r : op === 'a' ? v & r : v | r;
      }
    };
    const v = expr();
    ws();
    if (v == null || i !== s.length || !Number.isFinite(v)) return null;
    return v;
  }

  // Index of the parenthesis closing the one at `open`, or -1. Quotes
  // inside are skipped. Bounded by `max` characters.
  function closeParen(s, open, max) {
    let d = 0;
    const end = Math.min(s.length, open + (max || 4096));
    for (let i = open; i < end; i++) {
      const c = s[i];
      if (c === '"' || c === "'") {
        const j = s.indexOf(c, i + 1);
        if (j < 0 || j > end) return -1;
        i = j;
        continue;
      }
      if (c === '(') d++;
      else if (c === ')' && --d === 0) return i;
    }
    return -1;
  }

  // A literal in quotes, with the quote character not in it if possible.
  function quoteLiteral(v, quote) {
    if (!quote) return v;
    const other = quote === '"' ? "'" : '"';
    if (v.indexOf(quote) < 0) return quote + v + quote;
    if (v.indexOf(other) < 0) return other + v + other;
    return quote + v.split(quote).join(quote + quote) + quote;
  }

  const fromCode = (n) => {
    if (!(n >= 0 && n <= 0x10FFFF)) return null;
    try { return String.fromCodePoint(n); } catch (_) { return null; }
  };

  // Replace every character-code construct in `s` by the text it makes:
  // `Chr(65)`, `ChrW(&H41)`, `[char]65`, `[char](0x41)`, `chr(65)`,
  // `String.fromCharCode(72, 105)`, `(ASCII character 65)`,
  // `(character id 65)`. Function forms become a quoted literal so a
  // following "fold concatenation" joins them. Returns { text, count }.
  function replaceCharCodeCalls(s, base, quote) {
    let out = '';
    let last = 0;
    let count = 0;
    const re = /\b(?:Chr[WB]?\$?|chr|String\.fromCharCode|fromCharCode)\s*\(|\[char\]\s*|\((?:ASCII character|character id)\s+/gi;
    let m;
    while ((m = re.exec(s)) !== null) {
      const start = m.index;
      const head = m[0];
      let codes = null;
      let end = -1;
      if (/^\[char\]/i.test(head)) {
        const at = start + head.length;
        if (s[at] === '(') {
          const cp = closeParen(s, at, 200);
          if (cp > 0) { const v = intExpr(s.slice(at + 1, cp), base); if (v != null) { codes = [v]; end = cp + 1; } }
        } else {
          const mm = /^(?:0x[0-9a-fA-F]+|\d+)/.exec(s.slice(at, at + 20));
          if (mm) { const v = intExpr(mm[0], base); if (v != null) { codes = [v]; end = at + mm[0].length; } }
        }
      } else if (/^\(/.test(head)) {
        const at = start + head.length;
        const mm = /^(\d+)\s*\)/.exec(s.slice(at, at + 20));
        if (mm) { codes = [parseInt(mm[1], 10)]; end = at + mm[0].length; }
      } else {
        const open = start + head.length - 1;
        const cp = closeParen(s, open, 65536);
        if (cp > 0) {
          const inner = s.slice(open + 1, cp);
          const args = /fromCharCode/i.test(head) ? splitArgs(inner) : [inner];
          const vals = args.map(a => intExpr(a, base));
          if (vals.length && vals.every(v => v != null && v >= 0 && v <= 0x10FFFF)) { codes = vals; end = cp + 1; }
        }
      }
      if (!codes) continue;
      const str = codes.map(fromCode).join('');
      out += s.slice(last, start) + quoteLiteral(str, quote);
      last = end;
      re.lastIndex = end;
      count++;
    }
    return { text: out + s.slice(last), count };
  }

  function splitArgs(s) {
    const out = [];
    let d = 0, cur = '';
    for (const c of s) {
      if (c === '(') d++;
      else if (c === ')') d--;
      if (c === ',' && d === 0) { out.push(cur); cur = ''; continue; }
      cur += c;
    }
    if (cur.trim()) out.push(cur);
    return out;
  }

  // A bare list of numbers: `72,101,108`, `72 101 108`, `[72,101]`,
  // `@(72,101)`, `0x48,0x65`. Returns the text, or null when `s` is not
  // a list.
  function numberList(s, base) {
    let t = s.trim();
    if (t.endsWith(';')) t = t.slice(0, -1).trimEnd();
    const open = t.startsWith('@(') ? 2 : ('[{('.indexOf(t[0]) >= 0 ? 1 : 0);
    if (open && ')]}'.indexOf(t[t.length - 1]) >= 0) t = t.slice(open, -1);
    const parts = t.split(/[\s,;]+/).filter(Boolean);
    if (!parts.length) return null;
    let b = base;
    if (!b) {
      if (parts.every(p => /^0x[0-9a-f]+$/i.test(p))) b = 16;
      else if (parts.every(p => /^\d+$/.test(p))) b = 10;
      else if (parts.every(p => /^[0-9a-f]{1,4}$/i.test(p))) b = 16;
      else return null;
    }
    const out = [];
    for (const p of parts) {
      const q = p.replace(/^0x/i, '');
      const ok = b === 16 ? /^[0-9a-f]+$/i.test(q) : b === 8 ? /^[0-7]+$/.test(q) : /^\d+$/.test(q);
      if (!ok) return null;
      const ch = fromCode(parseInt(q, b));
      if (ch == null) return null;
      out.push(ch);
    }
    return out.join('');
  }

  // JS / C / Python escapes: \xHH, \uHHHH, \u{H…}, \NNN octal, \n \t \r
  // \0 \b \f \v \\ \' \" and the IE `%uHHHH` form.
  function unescapeString(s) {
    let count = 0;
    const out = s.replace(/\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|([0-7]{1,3})|([ntrbfv0'"\\]))|%u([0-9a-fA-F]{4})/g,
      (all, x, ub, u, o, e, pu) => {
        count++;
        if (x) return String.fromCharCode(parseInt(x, 16));
        if (ub) return fromCode(parseInt(ub, 16)) || all;
        if (u) return String.fromCharCode(parseInt(u, 16));
        if (o) return String.fromCharCode(parseInt(o, 8) & 0xFF);
        if (pu) return String.fromCharCode(parseInt(pu, 16));
        const map = { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', v: '\v', 0: '\0', "'": "'", '"': '"', '\\': '\\' };
        return map[e];
      });
    return { text: out, count };
  }

  const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00A0', tab: '\t', newline: '\n', excl: '!', num: '#', dollar: '$', percnt: '%', lpar: '(', rpar: ')', ast: '*', plus: '+', comma: ',', period: '.', sol: '/', colon: ':', semi: ';', equals: '=', quest: '?', commat: '@', lsqb: '[', rsqb: ']', bsol: '\\', lowbar: '_', grave: '`', lcub: '{', rcub: '}', verbar: '|', copy: '\u00A9', reg: '\u00AE', hyphen: '-' };

  function htmlEntityDecode(s) {
    let count = 0;
    const out = s.replace(/&(?:#[xX]([0-9a-fA-F]{1,6})|#(\d{1,7})|([A-Za-z]{2,10}));?/g, (all, hx, dec, name) => {
      let r = null;
      if (hx) r = fromCode(parseInt(hx, 16));
      else if (dec) r = fromCode(parseInt(dec, 10));
      else if (Object.prototype.hasOwnProperty.call(ENTITIES, name.toLowerCase()) && all.endsWith(';')) r = ENTITIES[name.toLowerCase()];
      if (r == null) return all;
      count++;
      return r;
    });
    return { text: out, count };
  }

  // %XX (and %uXXXX) to bytes; the rest of the text as UTF-8. The result
  // is text when the bytes are UTF-8.
  function urlDecode(s, plus) {
    const out = [];
    let count = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === '%' && /^[0-9a-fA-F]{2}$/.test(s.substr(i + 1, 2))) {
        out.push(parseInt(s.substr(i + 1, 2), 16));
        i += 2;
        count++;
        continue;
      }
      if (c === '%' && /^u[0-9a-fA-F]{4}$/i.test(s.substr(i + 1, 5))) {
        for (const b of utf8(String.fromCharCode(parseInt(s.substr(i + 2, 4), 16)))) out.push(b);
        i += 5;
        count++;
        continue;
      }
      if (c === '+' && plus) { out.push(32); continue; }
      const code = s.codePointAt(i);
      if (code < 0x80) out.push(code);
      else {
        const ch = String.fromCodePoint(code);
        for (const b of utf8(ch)) out.push(b);
        if (ch.length === 2) i++;
      }
    }
    return { bytes: Uint8Array.from(out), count };
  }

  // ── Concatenation folding ─────────────────────────────────────────────

  // A quoted literal at `i`: its value (escapes read for `lang`), its end,
  // and whether it can be folded (a PowerShell or PHP double-quoted string
  // with a `$` in it interpolates a variable, and is left alone).
  function readLiteral(s, i, lang) {
    const q = s[i];
    let v = '';
    let j = i + 1;
    let foldable = true;
    while (j < s.length) {
      const c = s[j];
      if (c === '\n' || c === '\r') return null;
      if (c === q) {
        if (s[j + 1] === q && (lang === 'vbs' || lang === 'ps' || (lang === 'sql'))) { v += q; j += 2; continue; }
        return { value: v, end: j + 1, quote: q, foldable };
      }
      if (c === '\\' && (lang === 'js' || lang === 'py' || (lang === 'php' && (q === '"' || s[j + 1] === q || s[j + 1] === '\\')))) {
        const m = /^\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|[0-7]{1,3}|[ntrbfv0'"\\])/.exec(s.slice(j, j + 10));
        if (m) { v += unescapeString(m[0]).text; j += m[0].length; continue; }
        // An escape that means nothing: the character itself.
        v += s[j + 1] || '';
        j += 2;
        continue;
      }
      if (c === '`' && lang === 'ps' && q === '"') {
        const n = s[j + 1];
        const map = { n: '\n', t: '\t', r: '\r', 0: '\0', a: '\x07', b: '\b', '"': '"', '`': '`', $: '$', "'": "'" };
        v += Object.prototype.hasOwnProperty.call(map, n) ? map[n] : (n || '');
        j += 2;
        continue;
      }
      if (c === '$' && q === '"' && (lang === 'ps' || lang === 'php')) foldable = false;
      v += c;
      j++;
    }
    return null;
  }

  // Write `v` as a literal of `lang` with quote `q`.
  function writeLiteral(v, q, lang) {
    if (lang === 'vbs' || (lang === 'ps' && q === "'")) return q + v.split(q).join(q + q) + q;
    if (lang === 'ps') return q + v.replace(/[`"$]/g, c => '`' + c) + q;
    return q + v.replace(/\\/g, '\\\\').split(q).join('\\' + q).replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t') + q;
  }

  function guessLang(s) {
    const sample = s.slice(0, 20000);
    if (/"\s*&\s*"|\bDim\b|\bChr\(|\bWScript\./i.test(sample) && !/;\s*$/m.test(sample.slice(0, 2000))) return 'vbs';
    if (/\$[A-Za-z_][\w]*\s*=|-join|\[char\]|Invoke-|\bIEX\b/i.test(sample)) return 'ps';
    if (/<\?php|\$\w+\s*\.\s*['"]/.test(sample)) return 'php';
    if (/^[^\S\r\n\u2028\u2029]*(?:import|from|def)\s/m.test(sample)) return 'py';
    return 'js';
  }

  // Fold `"a" + "b"` (JS, PowerShell, Python), `"a" & "b"` (VBScript) and
  // `'a' . 'b'` (PHP) into one literal, written in the first literal's
  // quotes. Returns { text, count }.
  function foldConcat(s, langIn) {
    const lang = langIn && langIn !== 'auto' ? langIn : guessLang(s);
    const ops = lang === 'vbs' ? ['&', '+'] : lang === 'php' ? ['.'] : ['+'];
    let out = '';
    let i = 0;
    let count = 0;
    // The next double and single quote at or after `i`, found again only
    // once passed (one scan of the text for each).
    let dq = -2, sq = -2;
    while (i < s.length) {
      const c = s[i];
      if (c !== '"' && c !== "'") {
        if (dq !== -1 && dq < i) dq = s.indexOf('"', i);
        if (sq !== -1 && sq < i) sq = s.indexOf("'", i);
        const next = dq < 0 ? (sq < 0 ? s.length : sq) : (sq < 0 ? dq : Math.min(dq, sq));
        out += s.slice(i, next);
        i = next;
        continue;
      }
      if (lang === 'vbs' && c === "'") {
        const nl = s.indexOf('\n', i);
        const end = nl < 0 ? s.length : nl;
        out += s.slice(i, end);
        i = end;
        continue;
      }
      const first = readLiteral(s, i, lang);
      if (!first) { out += c; i++; continue; }
      let value = first.value;
      let foldable = first.foldable;
      let end = first.end;
      let joined = 0;
      for (;;) {
        let j = end;
        while (j < s.length && (s[j] === ' ' || s[j] === '\t')) j++;
        // VBScript line continuation: `& _` then a newline.
        if (!ops.includes(s[j])) break;
        let k = j + 1;
        while (k < s.length && (s[k] === ' ' || s[k] === '\t')) k++;
        if (lang === 'vbs' && s[k] === '_' && (s[k + 1] === '\n' || s[k + 1] === '\r')) {
          k++;
          while (k < s.length && /\s/.test(s[k])) k++;
        }
        if (s[k] !== '"' && s[k] !== "'") break;
        if (lang === 'vbs' && s[k] === "'") break;
        const next = readLiteral(s, k, lang);
        if (!next) break;
        if (!foldable || !next.foldable) break;
        value += next.value;
        end = next.end;
        joined++;
      }
      if (joined) {
        out += writeLiteral(value, first.quote, lang);
        count += joined;
      } else {
        out += s.slice(i, first.end);
      }
      i = end;
    }
    return { text: out, count, lang };
  }

  // ── XOR ───────────────────────────────────────────────────────────────

  function xorBytes(b, key) {
    const out = new Uint8Array(b.length);
    const n = key.length;
    for (let i = 0; i < b.length; i++) out[i] = b[i] ^ key[i % n];
    return out;
  }

  // How much one byte reads as the plaintext of a script: letters by how
  // common they are in English, space, digits and the punctuation of
  // code; control bytes count against.
  const _BYTE_SCORE = (() => {
    const t = new Float32Array(256);
    const freq = { e: 12.7, t: 9.1, a: 8.2, o: 7.5, i: 7, n: 6.7, s: 6.3, h: 6.1, r: 6, d: 4.3, l: 4, c: 2.8, u: 2.8, m: 2.4, w: 2.4, f: 2.2, g: 2, y: 2, p: 1.9, b: 1.5, v: 1, k: 0.8, j: 0.15, x: 0.15, q: 0.1, z: 0.07 };
    for (let c = 0; c < 256; c++) {
      const ch = String.fromCharCode(c);
      if (c >= 97 && c <= 122) t[c] = 2 + freq[ch] / 3;
      else if (c >= 65 && c <= 90) t[c] = 1.5 + freq[ch.toLowerCase()] / 6;
      else if (c === 32) t[c] = 4;
      else if (c >= 48 && c <= 57) t[c] = 1.5;
      else if ('.,()-\'"/:;=$_'.indexOf(ch) >= 0) t[c] = 1.5;
      else if (c > 32 && c < 127) t[c] = 0.5;
      else if (c === 9 || c === 10 || c === 13) t[c] = 1;
      else if (c === 0) t[c] = -2;
      else if (c < 32 || c === 127) t[c] = -6;
      else t[c] = -1.5;
    }
    return t;
  })();

  // Common pairs of letters in English and in scripts, lower case.
  const _PAIRS = (() => {
    const set = new Set();
    const list = 'th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ex ec ct ob je bj ow wn lo oa ad tr ri in ng ht tp ps ss wo rk ho ws ip pt'.split(' ');
    for (const p of list) set.add(p.charCodeAt(0) * 256 + p.charCodeAt(1));
    return set;
  })();
  function pairScore(data, key) {
    const n = key.length;
    let s = 0;
    let prev = -1;
    for (let i = 0; i < data.length; i++) {
      let c = data[i] ^ key[i % n];
      s += _BYTE_SCORE[c];
      if (c >= 65 && c <= 90) c += 32;
      if (prev >= 0 && _PAIRS.has(prev * 256 + c)) s += 3;
      prev = c;
    }
    return s;
  }

  // Ranked keys: the best single-byte keys, and the best key of each
  // length up to `maxLen` (each byte chosen for its column). Scores are
  // per byte, higher is more like text.
  function xorCandidates(b, maxLen, sample) {
    const data = b.length > (sample || 16384) ? b.subarray(0, sample || 16384) : b;
    if (data.length < 2) fail('Too little data to guess a key.');
    const scoreCol = (col, len, k) => {
      let s = 0, n = 0;
      for (let i = col; i < data.length; i += len) { s += _BYTE_SCORE[data[i] ^ k]; n++; }
      return n ? s / n : 0;
    };
    const out = [];
    const singles = [];
    for (let k = 1; k < 256; k++) singles.push({ key: [k], score: scoreCol(0, 1, k) });
    singles.sort((a, b2) => b2.score - a.score);
    out.push(...singles.slice(0, 5));
    for (let len = 2; len <= maxLen && len <= data.length / 4; len++) {
      const key = [];
      const tops = [];
      for (let col = 0; col < len; col++) {
        const ranked = [];
        for (let k = 0; k < 256; k++) ranked.push([k, scoreCol(col, len, k)]);
        ranked.sort((x, y) => y[1] - x[1]);
        tops.push(ranked.slice(0, 4).map(x => x[0]));
        key.push(ranked[0][0]);
      }
      // Each column on its own has few bytes to go on; settle close calls
      // by the pairs of letters the whole text then makes.
      for (let pass = 0; pass < 2; pass++) {
        for (let col = 0; col < len; col++) {
          let best = key[col], bestS = -Infinity;
          for (const k of tops[col]) {
            key[col] = k;
            const sc = pairScore(data, key);
            if (sc > bestS) { bestS = sc; best = k; }
          }
          key[col] = best;
        }
      }
      let total = 0;
      for (let col = 0; col < len; col++) total += scoreCol(col, len, key[col]);
      // A key that is one shorter key repeated says nothing new.
      const period = (() => {
        for (let p = 1; p < len; p++) if (len % p === 0 && key.every((v, i) => v === key[i % p])) return p;
        return len;
      })();
      if (period < len) continue;
      out.push({ key, score: total / len });
    }
    // A longer key always fits a little better; it must earn its place.
    for (const c of out) c.rank = c.score - (c.key.length - 1) * 0.15;
    out.sort((a, b2) => b2.rank - a.rank);
    const seen = new Set();
    return out.filter(c => { const k = c.key.join(','); if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 8);
  }

  const keyHex = (key) => key.map(k => (k < 16 ? '0' : '') + k.toString(16)).join('');

  function preview(b, n) {
    let s = '';
    const m = Math.min(b.length, n || 60);
    for (let i = 0; i < m; i++) {
      const c = b[i];
      s += (c >= 32 && c < 127) ? String.fromCharCode(c) : (c === 10 ? '\u21B5' : '\u00B7');
    }
    return s;
  }

  // ── Compression ───────────────────────────────────────────────────────

  async function inflate(b, format) {
    if (typeof Decompressor === 'undefined') fail('Decompression is not available here.');
    let fmt = format;
    if (!fmt || fmt === 'auto') {
      if (b[0] === 0x1F && b[1] === 0x8B) fmt = 'gzip';
      else if ((b[0] & 0x0F) === 8 && ((b[0] << 8) | b[1]) % 31 === 0) fmt = 'deflate';
      else fmt = 'deflate-raw';
    } else if (fmt === 'zlib') fmt = 'deflate';
    else if (fmt === 'raw') fmt = 'deflate-raw';
    let out = null;
    const sync = Decompressor.inflateSync(b, fmt);
    if (sync && sync.length) out = sync;
    else {
      const r = await Decompressor.tryDecompress(b, 0, fmt);
      if (r && r.success && r.data && r.data.length) out = r.data;
    }
    const name = { gzip: 'gzip', deflate: 'zlib', 'deflate-raw': 'raw deflate' }[fmt];
    if (!out) fail('Not ' + name + ' data, or it is damaged' + (format === 'auto' ? ' (read as ' + name + ' from its first bytes).' : '.'));
    return { bytes: out, note: format === 'auto' || !format ? 'Read as ' + name + '.' : null };
  }

  // Bytes of decompressed text: UTF-16LE when it looks like it, else UTF-8.
  function bytesToText(b) {
    if (looksUtf16(b)) {
      let s = new TextDecoder('utf-16le').decode(b.length % 2 ? b.subarray(0, b.length - 1) : b);
      if (s.charCodeAt(0) === 0xFEFF) s = s.slice(1);
      return { text: s, note: 'Read as UTF-16LE text.' };
    }
    const s = utf8Strict(b);
    if (s != null) return { text: s.charCodeAt(0) === 0xFEFF ? s.slice(1) : s };
    return null;
  }

  // ── Loupe's deobfuscators ─────────────────────────────────────────────

  // The finders of one language, run on `s`; every span they resolve is
  // replaced by what it resolves to. Spans that overlap keep the longest.
  const DEOB_FINDERS = {
    cmd: ['_findCmdEvalCandidates', '_findCommandObfuscationCandidates'],
    ps: ['_findPowerShellObfuscationCandidates', '_findPsVariableResolutionCandidates', '_findCommandObfuscationCandidates'],
    js: ['_findJScriptObfuscationCandidates', '_findJsStringArrayCandidates', '_findJsPackerCandidates', '_findJsAaJjEncodeCandidates', '_findJsFunctionWrapperCandidates'],
    vbs: ['_findVbsObfuscationCandidates'],
    bash: ['_findBashObfuscationCandidates'],
    py: ['_findPythonObfuscationCandidates'],
    php: ['_findPhpObfuscationCandidates'],
    applescript: ['_findAppleScriptObfuscationCandidates'],
  };
  const DEOB_NAMES = { cmd: 'cmd.exe', ps: 'PowerShell', js: 'JavaScript / JScript', vbs: 'VBScript / VBA', bash: 'Bash', py: 'Python', php: 'PHP', applescript: 'AppleScript' };

  // A deobfuscator's text that stands for the code rather than being it:
  // the envelopes of python-obfuscation.js / php-obfuscation.js, and
  // annotations written with an arrow or a "decodes to" phrase.
  const _STUB_RE = /^<(?:binary|marshal payload)\b[^>]*>$/;

  function runDeobfuscator(s, lang) {
    if (typeof EncodedContentDetector === 'undefined') fail('Loupe\'s decoders are not available here.');
    const limit = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.SCRATCH_AUTO_BYTES) || 4 * 1024 * 1024;
    if (s.length > limit) fail('The text is larger than the ' + Math.round(limit / 1048576) + ' MB the decoders read at once; take a slice first.');
    const det = new EncodedContentDetector({ aggressive: true, maxCandidatesPerType: 400 });
    const cands = [];
    for (const fn of DEOB_FINDERS[lang] || []) {
      if (typeof det[fn] !== 'function') continue;
      let found = [];
      try { found = det[fn](s, { fileType: lang, formatTag: lang === 'applescript' ? 'scpt' : lang === 'vbs' && /^[^\S\r\n\u2028\u2029]*Attribute\s+VB_/im.test(s) ? 'vba' : lang }) || []; }
      catch (e) { if (e && e.name === 'AbortError') throw e; found = []; }
      for (const c of found) {
        if (!c || typeof c.deobfuscated !== 'string' || typeof c.offset !== 'number' || typeof c.length !== 'number') continue;
        if (c.offset < 0 || c.length <= 0 || c.offset + c.length > s.length) continue;
        const d = c.deobfuscated;
        if (!d || d === c.raw || _STUB_RE.test(d)) continue;
        if (typeof hasUnresolvedSentinel === 'function' && hasUnresolvedSentinel(d) && d.length < 8) continue;
        cands.push({ offset: c.offset, length: c.length, text: d, technique: c.technique || c.type || '' });
      }
    }
    return spliceSpans(s, cands);
  }

  // Replace non-overlapping spans of `s`; where two overlap the longer
  // span wins. Returns { text, count, techniques }.
  function spliceSpans(s, spans) {
    const sorted = spans.slice().sort((a, b) => (a.offset - b.offset) || (b.length - a.length));
    const kept = [];
    for (const c of sorted) {
      const last = kept[kept.length - 1];
      if (last && c.offset < last.offset + last.length) {
        if (c.length > last.length) kept[kept.length - 1] = c;
        continue;
      }
      kept.push(c);
    }
    let out = '';
    let cur = 0;
    for (const c of kept) {
      out += s.slice(cur, c.offset) + c.text;
      cur = c.offset + c.length;
    }
    out += s.slice(cur);
    const techniques = Array.from(new Set(kept.map(c => c.technique).filter(Boolean)));
    return { text: out, count: kept.length, techniques };
  }

  // ── Unwrapping a call ─────────────────────────────────────────────────

  // Where the parenthesis that opens at `open` closes, skipping string
  // literals ("…" with "" or \", '…' with \'), or -1.
  function closeParen(s, open) {
    let depth = 0;
    for (let i = open; i < s.length; i++) {
      const c = s[i];
      if (c === '"' || c === "'") {
        const q = c;
        for (i++; i < s.length; i++) {
          if (s[i] === '\\' && q === "'") { i++; continue; }
          if (s[i] === q) { if (q === '"' && s[i + 1] === '"') { i++; continue; } break; }
          if (s[i] === '\n') break;
        }
        continue;
      }
      if (c === '(') depth++;
      else if (c === ')' && --depth === 0) return i;
    }
    return -1;
  }

  // The first top-level argument of the call whose parentheses span
  // [open, close].
  function firstArg(s, open, close) {
    let depth = 0;
    for (let i = open + 1; i < close; i++) {
      const c = s[i];
      if (c === '"' || c === "'") {
        const q = c;
        for (i++; i < close; i++) {
          if (s[i] === '\\' && q === "'") { i++; continue; }
          if (s[i] === q) { if (q === '"' && s[i + 1] === '"') { i++; continue; } break; }
        }
        continue;
      }
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') depth--;
      else if (c === ',' && depth === 0) return s.slice(open + 1, i).trim();
    }
    return s.slice(open + 1, close).trim();
  }

  // Each call of `name` (any function when `name` is blank: the outermost
  // calls) replaced by its first argument: `StrReverse(x)` → `x`, after
  // the argument has been decoded in place. Returns { text, count }.
  function unwrapCalls(s, name) {
    const want = String(name || '').trim().replace(/\$$/, '');
    const re = /[A-Za-z_$][\w$.]{0,255}\$?\s*\(/g; /* safeRegex: builtin */
    let out = '', cur = 0, count = 0, m;
    while ((m = re.exec(s)) !== null) {
      const fn = m[0].replace(/(?<!\s)\s*\($/, '').replace(/\$$/, '');
      const open = m.index + m[0].length - 1;
      const close = closeParen(s, open);
      if (close < 0) continue;
      const base = fn.split('.').pop();
      if (want && base.toLowerCase() !== want.toLowerCase()) continue;
      out += s.slice(cur, m.index) + firstArg(s, open, close);
      cur = close + 1;
      re.lastIndex = close + 1;
      count++;
      if (count >= 100000) break;
    }
    return { text: out + s.slice(cur), count };
  }

  // ── Extraction ────────────────────────────────────────────────────────

  // The analyst's regular expression, through `safeRegex`. A pattern it
  // only warns about (a nested unbounded quantifier) is refused too: it
  // runs on the page's own thread over text an attacker wrote.
  function userRegex(pattern, flags) {
    if (typeof safeRegex !== 'function') fail('Regular expressions are not available here.');
    const r = safeRegex(pattern, flags);
    if (!r.ok) fail('That regular expression is not accepted: ' + r.error + '.');
    if (r.warning) fail('That regular expression could run for a very long time on this text (' + r.warning + '); write it without a repeated group that repeats.');
    return r;
  }

  function extract(s, what, minLen, pattern) {
    const min = Math.max(1, minLen | 0);
    const out = [];
    const push = (v) => { if (v && v.length >= min) out.push(v); };
    switch (what) {
      case 'base64': {
        const re = /[A-Za-z0-9+/_-]{8,}={0,2}/g;
        let m;
        while ((m = re.exec(s)) !== null) {
          const v = m[0];
          // A run of letters only is a word, not a blob.
          if (/^[A-Za-z]+$/.test(v) && v.length < 40) continue;
          push(v);
        }
        break;
      }
      case 'hex': {
        const re = /[0-9a-fA-FxX\\,: ]{8,}/g;
        let m;
        while ((m = re.exec(s)) !== null) {
          const v = m[0].trim().replace(/(?<![,:])[,:]+$/, '');
          if ((v.match(/[0-9a-fA-F]/g) || []).length < 8) continue;
          try { hexDecode(v, false); } catch (_) { continue; }
          push(v);
        }
        break;
      }
      case 'quoted': {
        for (let i = 0; i < s.length; i++) {
          const q = s[i];
          if (q !== '"' && q !== "'") continue;
          let j = i + 1;
          while (j < s.length && s[j] !== q && s[j] !== '\n') { if (s[j] === '\\') j++; j++; }
          if (s[j] === q) { push(s.slice(i + 1, j)); i = j; }
        }
        break;
      }
      case 'urls':
      case 'iocs': {
        for (const r of indicators(s)) if (what === 'iocs' || r.type === 'url') push(r.value);
        break;
      }
      case 'regex': {
        const r = userRegex(pattern || '', 'g');
        const re = r.regex;
        let m;
        let guard = 0;
        while ((m = re.exec(s)) !== null && guard++ < 100000) {
          push(m.length > 1 && m[1] != null ? m[1] : m[0]);
          if (m[0] === '') re.lastIndex++;
        }
        break;
      }
      default: fail('Unknown kind of extraction.');
    }
    return out;
  }

  // ── Indicators ────────────────────────────────────────────────────────

  // URLs, IPs, domains, e-mail addresses, paths and the like in `s`, as
  // the analyser's IOC extractor finds them. { type, label, value }.
  function indicators(s, max) {
    if (typeof extractInterestingStringsCore !== 'function' || !s) return [];
    const cap = max || 2 * 1024 * 1024;
    let res;
    try { res = extractInterestingStringsCore(s.length > cap ? s.slice(0, cap) : s, {}); }
    catch (e) { if (e && e.name === 'AbortError') throw e; return []; }
    const rows = (res && res.findings) || [];
    const kind = (t) => {
      if (typeof IOC === 'undefined') return 'other';
      if (t === IOC.URL) return 'url';
      if (t === IOC.IP) return 'ip';
      if (t === IOC.DOMAIN || t === IOC.HOSTNAME) return 'domain';
      if (t === IOC.EMAIL) return 'email';
      if (t === IOC.FILE_PATH || t === IOC.UNC_PATH) return 'path';
      return 'other';
    };
    const out = [];
    const seen = new Set();
    for (const r of rows) {
      if (!r || !r.url || seen.has(r.url)) continue;
      if (typeof IOC !== 'undefined' && (r.type === IOC.PATTERN || r.type === IOC.INFO || r.type === IOC.YARA)) continue;
      seen.add(r.url);
      out.push({ type: kind(r.type), label: String(r.type || ''), value: r.url });
    }
    return out;
  }

  // ── The operations ────────────────────────────────────────────────────

  const KEY_FORMATS = [['text', 'Text'], ['hex', 'Hex'], ['base64', 'Base64'], ['decimal', 'Decimal list']];
  const P = {
    key: (label) => ({ key: 'key', label: label || 'Key', type: 'text', value: '' }),
    keyFormat: (v) => ({ key: 'keyFormat', label: 'as', type: 'select', value: v || 'text', options: KEY_FORMATS }),
  };

  const OPS = [
    // Encodings
    {
      id: 'from-base64', label: 'From Base64', group: 'Encoding', input: 'text',
      help: 'Standard or URL-safe; spaces, line breaks and missing padding are fine.',
      params: [
        { key: 'alphabet', label: 'Alphabet', type: 'select', value: 'auto', options: [['auto', 'Standard or URL-safe'], ['std', 'Standard (+/)'], ['url', 'URL-safe (-_)']] },
        { key: 'ignore', label: 'skip other characters', type: 'check', value: false },
      ],
      run(s, p) { const r = base64Decode(s, p.alphabet, p.ignore); return bytes(r.bytes, r.note ? { note: r.note } : null); },
    },
    {
      id: 'from-base32', label: 'From Base32', group: 'Encoding', input: 'text',
      help: 'RFC 4648, either case; spaces, line breaks and padding are fine.',
      params: [
        { key: 'alphabet', label: 'Alphabet', type: 'select', value: 'std', options: [['std', 'Standard (A-Z 2-7)'], ['hex', 'Extended hex (0-9 A-V)']] },
        { key: 'ignore', label: 'skip other characters', type: 'check', value: false },
      ],
      run(s, p) { const r = base32Decode(s, p.alphabet, p.ignore); return bytes(r.bytes, r.note ? { note: r.note } : null); },
    },
    {
      id: 'from-base58', label: 'From Base58', group: 'Encoding', input: 'text',
      help: 'Bitcoin\'s alphabet unless another is picked; at most ' + BASE58_MAX + ' characters.',
      params: [
        { key: 'alphabet', label: 'Alphabet', type: 'select', value: 'bitcoin', options: [['bitcoin', 'Bitcoin'], ['flickr', 'Flickr'], ['ripple', 'Ripple']] },
        { key: 'ignore', label: 'skip other characters', type: 'check', value: false },
      ],
      run(s, p) { const r = base58Decode(s, p.alphabet, p.ignore); return bytes(r.bytes, r.note ? { note: r.note } : null); },
    },
    {
      id: 'from-base85', label: 'From Base85', group: 'Encoding', input: 'text',
      help: 'Ascii85 (<~ ~> optional, z for zeros) or Z85.',
      params: [
        { key: 'alphabet', label: 'Alphabet', type: 'select', value: 'ascii85', options: [['ascii85', 'Ascii85'], ['z85', 'Z85']] },
        { key: 'ignore', label: 'skip other characters', type: 'check', value: false },
      ],
      run(s, p) { const r = base85Decode(s, p.alphabet, p.ignore); return bytes(r.bytes, r.note ? { note: r.note } : null); },
    },
    {
      id: 'to-base64', label: 'To Base64', group: 'Encoding', input: 'bytes',
      params: [{ key: 'url', label: 'URL-safe', type: 'check', value: false }],
      run(b, p) { return base64Encode(b, p.url); },
    },
    {
      id: 'from-hex', label: 'From hex', group: 'Encoding', input: 'text',
      help: '4142, 41 42, \\x41\\x42, 0x41,0x42, %41%42, &#x41; and byte arrays.',
      params: [{ key: 'ignore', label: 'skip other characters', type: 'check', value: false }],
      run(s, p) {
        const b = hexDecode(s, p.ignore);
        return bytes(b, b._skipped ? { note: b._skipped + ' characters that are not hex were skipped.' } : null);
      },
    },
    {
      id: 'to-hex', label: 'To hex', group: 'Encoding', input: 'bytes',
      params: [{ key: 'format', label: 'Format', type: 'select', value: 'plain', options: [['plain', '4142'], ['spaced', '41 42'], ['escaped', '\\x41\\x42'], ['csv', '0x41, 0x42'], ['percent', '%41%42']] }],
      run(b, p) { return hexEncode(b, p.format); },
    },
    {
      id: 'from-ps-encoded', label: 'From PowerShell -EncodedCommand', group: 'Encoding', input: 'text',
      help: 'Base64 of UTF-16LE text, in one step.',
      params: [],
      run(s) {
        const r = base64Decode(s, 'auto', true);
        const b = r.bytes;
        if (b.length < 2) fail('Too short for an encoded command.');
        let t = new TextDecoder('utf-16le').decode(b.length % 2 ? b.subarray(0, b.length - 1) : b);
        if (t.charCodeAt(0) === 0xFEFF) t = t.slice(1);
        if (!looksUtf16(b)) return text(t, { note: 'These bytes do not look like UTF-16LE text; "From Base64" may be the step you want.' });
        return text(t, r.note ? { note: r.note } : null);
      },
    },
    {
      id: 'to-ps-encoded', label: 'To PowerShell -EncodedCommand', group: 'Encoding', input: 'text',
      params: [],
      run(s) {
        const b = new Uint8Array(s.length * 2);
        for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); b[2 * i] = c & 255; b[2 * i + 1] = c >> 8; }
        return base64Encode(b, false);
      },
    },
    {
      id: 'from-utf16', label: 'Text from UTF-16', group: 'Encoding', input: 'bytes',
      params: [{ key: 'order', label: 'Byte order', type: 'select', value: 'le', options: [['le', 'Little-endian (LE)'], ['be', 'Big-endian (BE)']] }],
      run(b, p) {
        let note = null;
        let d = b;
        if (d.length % 2) { d = d.subarray(0, d.length - 1); note = 'An odd byte at the end was dropped.'; }
        let t = new TextDecoder(p.order === 'be' ? 'utf-16be' : 'utf-16le').decode(d);
        if (t.charCodeAt(0) === 0xFEFF) t = t.slice(1);
        return text(t, note ? { note } : null);
      },
    },
    {
      id: 'to-utf16', label: 'Text to UTF-16', group: 'Encoding', input: 'text',
      params: [{ key: 'order', label: 'Byte order', type: 'select', value: 'le', options: [['le', 'Little-endian (LE)'], ['be', 'Big-endian (BE)']] }],
      run(s, p) {
        const b = new Uint8Array(s.length * 2);
        const be = p.order === 'be';
        for (let i = 0; i < s.length; i++) {
          const c = s.charCodeAt(i);
          b[2 * i + (be ? 1 : 0)] = c & 255;
          b[2 * i + (be ? 0 : 1)] = c >> 8;
        }
        return b;
      },
    },
    {
      id: 'text-from-bytes', label: 'Text from bytes', group: 'Encoding', input: 'bytes',
      help: 'Read bytes as UTF-8 text, or one character per byte (Latin-1).',
      params: [{ key: 'charset', label: 'As', type: 'select', value: 'utf8', options: [['utf8', 'UTF-8'], ['latin1', 'One character per byte']] }],
      run(b, p) {
        if (p.charset === 'latin1') return text(latin1Decode(b), { latin1: true });
        const s = utf8Strict(b);
        if (s == null) return text(new TextDecoder('utf-8').decode(b), { note: 'Some bytes are not UTF-8 and show as \uFFFD.' });
        return s;
      },
    },
    {
      id: 'url-decode', label: 'URL-decode', group: 'Encoding', input: 'text',
      help: '%41, %u0041.',
      params: [{ key: 'plus', label: '+ means space', type: 'check', value: false }],
      run(s, p) {
        const r = urlDecode(s, p.plus);
        if (!r.count) fail('There is nothing URL-encoded here (no %XX).');
        const t = utf8Strict(r.bytes);
        return t != null ? t : bytes(r.bytes);
      },
    },
    {
      id: 'url-encode', label: 'URL-encode', group: 'Encoding', input: 'text',
      params: [],
      run(s) { return encodeURIComponent(s); },
    },
    {
      id: 'html-entities', label: 'HTML entities to text', group: 'Encoding', input: 'text',
      help: '&#65; &#x41; &amp; …',
      params: [],
      run(s) {
        const r = htmlEntityDecode(s);
        if (!r.count) fail('There are no HTML entities here.');
        return r.text;
      },
    },
    {
      id: 'char-codes', label: 'Character codes to text', group: 'Encoding', input: 'text',
      help: 'Chr(65), ChrW(&H41), [char]65, String.fromCharCode(72,105), chr(65), or a bare list 72,101,108.',
      params: [
        { key: 'base', label: 'Numbers in', type: 'select', value: 'auto', options: [['auto', 'Decimal (0x / &H for hex)'], ['16', 'Hex'], ['8', 'Octal']] },
        { key: 'quote', label: 'Write calls as', type: 'select', value: '"', options: [['"', '"text"'], ["'", "'text'"], ['', 'bare text']] },
        { key: 'fold', label: 'then fold concatenation', type: 'check', value: true },
      ],
      run(s, p) {
        const base = p.base === '16' ? 16 : p.base === '8' ? 8 : 0;
        const r = replaceCharCodeCalls(s, base || 10, p.quote);
        if (r.count) {
          let t = r.text;
          let note = r.count + ' character code' + (r.count === 1 ? '' : 's') + ' replaced.';
          if (p.fold && p.quote) {
            const f = foldConcat(t, 'auto');
            if (f.count) { t = f.text; note += ' ' + f.count + ' concatenation' + (f.count === 1 ? '' : 's') + ' folded.'; }
          }
          return text(t, { note });
        }
        const list = numberList(s, base);
        if (list != null) return list;
        fail('No character codes here: no Chr(…), [char]…, fromCharCode(…), and not a list of numbers.');
      },
    },
    {
      id: 'unescape', label: 'Unescape string', group: 'Encoding', input: 'text',
      help: '\\x41 \\u0041 \\u{1F600} \\101 \\n %u0041.',
      params: [],
      run(s) {
        const r = unescapeString(s);
        if (!r.count) fail('There are no escapes here.');
        return r.text;
      },
    },
    // Text
    {
      id: 'fold-concat', label: 'Fold string concatenation', group: 'Text', input: 'text',
      help: '"a" + "b" → "ab" (JavaScript, PowerShell, Python), "a" & "b" (VBScript), \'a\' . \'b\' (PHP).',
      params: [{ key: 'lang', label: 'Language', type: 'select', value: 'auto', options: [['auto', 'Guess'], ['js', 'JavaScript'], ['ps', 'PowerShell'], ['vbs', 'VBScript'], ['py', 'Python'], ['php', 'PHP']] }],
      run(s, p) {
        const r = foldConcat(s, p.lang);
        if (!r.count) return text(s, { note: 'No concatenated literals here (read as ' + r.lang + ').' });
        return text(r.text, { note: r.count + ' concatenation' + (r.count === 1 ? '' : 's') + ' folded (read as ' + r.lang + ').' });
      },
    },
    {
      id: 'unwrap-call', label: 'Unwrap a call', group: 'Text', input: 'text',
      help: 'StrReverse(x) → x: each call of the function is replaced by its first argument, once that argument has been decoded. Leave the name empty to unwrap the outermost calls of the selection.',
      params: [{ key: 'name', label: 'Function', type: 'text', value: '' }],
      run(s, p) {
        const r = unwrapCalls(s, p.name);
        if (!r.count) fail(p.name ? 'There is no call of ' + String(p.name).slice(0, 40) + '( here.' : 'There is no call here.');
        return text(r.text, { note: r.count + ' call' + (r.count === 1 ? '' : 's') + ' unwrapped.' });
      },
      summary: (p) => p.name ? String(p.name).slice(0, 32) + '(…)' : '',
    },
    {
      id: 'replace', label: 'Find and replace', group: 'Text', input: 'text',
      help: '\\n and \\t work in both fields; in a regular expression $1 is the first group.',
      params: [
        { key: 'find', label: 'Find', type: 'text', value: '' },
        { key: 'with', label: 'Replace with', type: 'text', value: '' },
        { key: 'regex', label: 'regular expression', type: 'check', value: false },
        { key: 'icase', label: 'ignore case', type: 'check', value: false },
      ],
      run(s, p) {
        if (!p.find) need('something to find', 'find');
        const rep = unescapeField(p.with);
        if (p.regex) {
          const r = userRegex(p.find, 'g' + (p.icase ? 'i' : ''));
          let n = 0;
          const out = s.replace(r.regex, (...args) => {
            n++;
            const groups = args.slice(0, typeof args[args.length - 1] === 'object' ? args.length - 3 : args.length - 2);
            return rep.replace(/\$(\d)/g, (_, d) => (groups[+d] == null ? '' : String(groups[+d])));
          });
          return text(out, { note: n + ' replaced.' });
        }
        const find = unescapeField(p.find);
        let n = 0;
        let out;
        if (p.icase) {
          const low = s.toLowerCase(), f = find.toLowerCase();
          out = '';
          let cur = 0, at;
          while ((at = low.indexOf(f, cur)) >= 0) { out += s.slice(cur, at) + rep; cur = at + f.length; n++; }
          out += s.slice(cur);
        } else {
          const parts = s.split(find);
          n = parts.length - 1;
          out = parts.join(rep);
        }
        return text(out, { note: n + ' replaced.' });
      },
      summary: (p) => p.find ? '"' + String(p.find).slice(0, 24) + '" → "' + String(p.with || '').slice(0, 24) + '"' : '',
    },
    {
      id: 'remove-chars', label: 'Remove characters', group: 'Text', input: 'text',
      help: 'The cmd.exe ^ and PowerShell ` tricks, or any set of characters.',
      params: [
        { key: 'set', label: 'Remove', type: 'select', value: '^', options: [['^', 'Carets ^ (cmd.exe)'], ['`', 'Backticks ` (PowerShell)'], ['^`', 'Both'], ['custom', 'These characters:']] },
        { key: 'chars', label: '', type: 'text', value: '' },
      ],
      run(s, p) {
        const set = p.set === 'custom' ? unescapeField(p.chars) : p.set;
        if (!set) need('the characters to remove', 'chars');
        const drop = new Set(Array.from(set));
        let n = 0;
        const parts = [];
        let last = 0;
        for (let i = 0; i < s.length; i++) {
          const code = s.charCodeAt(i);
          // A character outside the BMP is two code units; compare it whole.
          const ch = code >= 0xD800 && code <= 0xDBFF && i + 1 < s.length ? s.slice(i, i + 2) : s[i];
          if (drop.has(ch)) { parts.push(s.slice(last, i)); n++; last = i + ch.length; }
          if (ch.length === 2) i++;
        }
        parts.push(s.slice(last));
        return text(parts.join(''), { note: n + ' removed.' });
      },
    },
    {
      id: 'split-join', label: 'Split and join', group: 'Text', input: 'text',
      help: 'Split on one separator, join with another (\\n for a new line).',
      params: [
        { key: 'split', label: 'Split on', type: 'text', value: ',' },
        { key: 'join', label: 'Join with', type: 'text', value: '' },
      ],
      run(s, p) {
        const sep = unescapeField(p.split);
        if (!sep) need('something to split on', 'split');
        return s.split(sep).join(unescapeField(p.join));
      },
    },
    {
      id: 'reverse', label: 'Reverse', group: 'Text', input: 'value',
      params: [{ key: 'by', label: 'By', type: 'select', value: 'chars', options: [['chars', 'Character'], ['lines', 'Line'], ['bytes', 'Byte']] }],
      run(v, p) {
        if (p.by === 'bytes' || (isBytes(v) && p.by === 'chars' && readsAsLatin1(v))) return asBytes(v).slice().reverse();
        const s = asText(v);
        if (p.by === 'lines') return s.split('\n').reverse().join('\n');
        return Array.from(s).reverse().join('');
      },
    },
    {
      id: 'rot', label: 'ROT13 / Caesar / ROT47', group: 'Text', input: 'text',
      params: [
        { key: 'kind', label: 'Kind', type: 'select', value: 'rot13', options: [['rot13', 'ROT13'], ['caesar', 'Caesar (shift letters)'], ['rot47', 'ROT47']] },
        { key: 'shift', label: 'Shift', type: 'number', value: 3 },
      ],
      run(s, p) {
        if (p.kind === 'rot47') {
          return s.replace(/[!-~]/g, c => String.fromCharCode(33 + ((c.charCodeAt(0) - 33 + 47) % 94)));
        }
        let k = p.kind === 'rot13' ? 13 : (parseInt(p.shift, 10) || 0);
        k = ((k % 26) + 26) % 26;
        return s.replace(/[A-Za-z]/g, c => {
          const a = c <= 'Z' ? 65 : 97;
          return String.fromCharCode(a + ((c.charCodeAt(0) - a + k) % 26));
        });
      },
    },
    {
      id: 'case', label: 'Change case', group: 'Text', input: 'text',
      params: [{ key: 'to', label: 'To', type: 'select', value: 'lower', options: [['lower', 'lower case'], ['upper', 'UPPER CASE']] }],
      run(s, p) { return p.to === 'upper' ? s.toUpperCase() : s.toLowerCase(); },
    },
    {
      id: 'whitespace', label: 'Trim / strip whitespace', group: 'Text', input: 'text',
      params: [{ key: 'mode', label: 'Do', type: 'select', value: 'trim', options: [['trim', 'Trim the ends'], ['all', 'Remove all whitespace'], ['collapse', 'Collapse runs to one space'], ['blank', 'Remove empty lines'], ['lines', 'Trim every line']] }],
      run(s, p) {
        switch (p.mode) {
          case 'all': return s.replace(/\s+/g, '');
          case 'collapse': return s.replace(/[ \t]+/g, ' ');
          case 'blank': return s.split('\n').filter(l => l.trim()).join('\n');
          case 'lines': return s.split('\n').map(l => l.trim()).join('\n');
          default: return s.trim();
        }
      },
    },
    {
      id: 'slice', label: 'Take a slice / lines', group: 'Text', input: 'value',
      help: 'Characters count from 0, the end not included; lines count from 1, both ends included. Negative counts from the end.',
      params: [
        { key: 'unit', label: 'Of', type: 'select', value: 'lines', options: [['lines', 'Lines'], ['chars', 'Characters'], ['bytes', 'Bytes']] },
        { key: 'from', label: 'from', type: 'text', value: '1' },
        { key: 'to', label: 'to', type: 'text', value: '' },
      ],
      run(v, p) {
        const num = (x, dflt) => {
          const t = String(x == null ? '' : x).trim();
          if (!t) return dflt;
          if (!/^-?\d+$/.test(t)) fail('"' + t.slice(0, 20) + '" is not a whole number.');
          return parseInt(t, 10);
        };
        if (p.unit === 'bytes') {
          const b = asBytes(v);
          const n = b.length;
          let a = num(p.from, 0), z = num(p.to, n);
          if (a < 0) a += n; if (z < 0) z += n;
          return b.slice(Math.max(0, a), Math.min(n, z));
        }
        const s = asText(v);
        if (p.unit === 'chars') {
          const n = s.length;
          let a = num(p.from, 0), z = num(p.to, n);
          if (a < 0) a += n; if (z < 0) z += n;
          return s.slice(Math.max(0, a), Math.min(n, z));
        }
        const lines = s.split('\n');
        const n = lines.length;
        let a = num(p.from, 1), z = num(p.to, n);
        if (a < 0) a += n + 1; if (z < 0) z += n + 1;
        if (a < 1) a = 1;
        return lines.slice(a - 1, Math.max(a - 1, z)).join('\n');
      },
    },
    {
      id: 'extract', label: 'Extract', group: 'Text', input: 'text',
      help: 'Base64 runs, hex runs, quoted strings, URLs, all indicators, or what a regular expression matches (its first group if it has one).',
      params: [
        { key: 'what', label: 'What', type: 'select', value: 'base64', options: [['base64', 'Base64 runs'], ['hex', 'Hex runs'], ['quoted', 'Quoted strings'], ['urls', 'URLs'], ['iocs', 'All indicators'], ['regex', 'Regular expression:']] },
        { key: 'pattern', label: '', type: 'text', value: '' },
        { key: 'min', label: 'at least', type: 'number', value: 16 },
        { key: 'which', label: 'Keep', type: 'select', value: 'longest', options: [['longest', 'the longest'], ['all', 'all, one per line'], ['first', 'the first']] },
      ],
      run(s, p) {
        if (p.what === 'regex' && !p.pattern) need('a regular expression', 'pattern');
        const found = extract(s, p.what, p.what === 'base64' || p.what === 'hex' || p.what === 'quoted' ? p.min : 1, p.pattern);
        if (!found.length) fail('Nothing of that kind here' + (p.what === 'base64' || p.what === 'hex' ? ' at least ' + p.min + ' characters long' : '') + '.');
        if (p.which === 'first') return text(found[0], { note: found.length + ' found; the first is kept.' });
        if (p.which === 'all') return text(found.join('\n'), { note: found.length + ' found.' });
        let best = found[0];
        for (const f of found) if (f.length > best.length) best = f;
        return text(best, { note: found.length + ' found; the longest (' + best.length + ' characters) is kept.' });
      },
    },
    // Crypto
    {
      id: 'xor', label: 'XOR with a key', group: 'Crypto', input: 'bytes',
      help: 'The key repeats over the data.',
      params: [P.key(), P.keyFormat('hex')],
      run(b, p) { return xorBytes(b, parseKey(p.key, p.keyFormat, 'key', 'key')); },
      summary: (p) => p.key ? 'key ' + String(p.key).slice(0, 32) + ' (' + p.keyFormat + ')' : '',
    },
    {
      id: 'xor-brute', label: 'XOR brute force', group: 'Crypto', input: 'bytes',
      help: 'Tries every one-byte key, and keys up to the length given, and ranks them by how much the result reads as text.',
      params: [{ key: 'maxLen', label: 'Keys up to', type: 'select', value: '1', options: [['1', '1 byte'], ['2', '2 bytes'], ['4', '4 bytes'], ['8', '8 bytes'], ['16', '16 bytes']] }],
      run(b, p) {
        const cands = xorCandidates(b, parseInt(p.maxLen, 10) || 1);
        const best = cands[0];
        const out = xorBytes(b, best.key);
        return bytes(out, {
          note: 'Best key 0x' + keyHex(best.key) + '. Pick another below, or make it a plain XOR step.',
          info: {
            candidates: cands.map(c => ({
              keyHex: keyHex(c.key), score: Math.round(c.score * 100) / 100,
              preview: preview(xorBytes(b.subarray(0, 80), c.key), 60),
            })),
          },
        });
      },
    },
    {
      id: 'rc4', label: 'RC4', group: 'Crypto', input: 'bytes',
      params: [P.key(), P.keyFormat('text')],
      run(b, p) { return LoupeCipher.rc4(parseKey(p.key, p.keyFormat, 'key', 'key'), b); },
      summary: (p) => p.key ? 'key ' + String(p.key).slice(0, 32) : '',
    },
    {
      id: 'aes-decrypt', label: 'AES decrypt', group: 'Crypto', input: 'bytes',
      help: 'CBC with no IV reads the first 16 bytes as the IV. GCM reads the last 16 bytes as the tag.',
      params: [
        { key: 'mode', label: 'Mode', type: 'select', value: 'cbc', options: [['cbc', 'CBC'], ['ecb', 'ECB'], ['ctr', 'CTR'], ['gcm', 'GCM']] },
        P.key(), P.keyFormat('hex'),
        { key: 'iv', label: 'IV', type: 'text', value: '' },
        { key: 'ivFormat', label: 'as', type: 'select', value: 'hex', options: KEY_FORMATS },
        { key: 'unpad', label: 'remove padding', type: 'check', value: true },
      ],
      run(b, p) {
        const key = parseKey(p.key, p.keyFormat, 'key', 'key');
        const iv = String(p.iv || '').length ? parseKey(p.iv, p.ivFormat, 'IV', 'iv') : null;
        try {
          switch (p.mode) {
            case 'ecb': return LoupeCipher.aesEcb(key, b, true, !p.unpad);
            case 'ctr': if (!iv) need('the IV: in CTR mode, the first counter block (16 bytes)', 'iv'); return LoupeCipher.aesCtr(key, b, iv);
            case 'gcm': {
              if (!iv) need('the IV: in GCM mode, the nonce (usually 12 bytes)', 'iv');
              const r = LoupeCipher.aesGcmDecrypt(key, b, iv, { tagInData: true });
              return bytes(r.bytes, { note: r.tagOk ? 'The tag checks out.' : 'The tag does not match: wrong key or IV, or the last 16 bytes are not the tag.' });
            }
            default: {
              if (b.length % 16 && !iv) fail('CBC data is a whole number of 16-byte blocks; this is ' + b.length + ' bytes.');
              const out = LoupeCipher.aesCbc(key, b, true, iv, !p.unpad);
              return bytes(out, iv ? null : { note: 'The first 16 bytes were read as the IV.' });
            }
          }
        } catch (e) {
          if (e instanceof OpError) throw e;
          fail(e.message);
        }
        return null;
      },
    },
    // Compression
    {
      id: 'inflate', label: 'Decompress (inflate / gzip)', group: 'Compression', input: 'bytes',
      help: 'zlib, gzip, or raw deflate (PowerShell DeflateStream); Auto reads the first bytes.',
      params: [{ key: 'format', label: 'Format', type: 'select', value: 'auto', options: [['auto', 'Auto'], ['zlib', 'zlib'], ['gzip', 'gzip (GZipStream)'], ['raw', 'Raw deflate (DeflateStream)']] }],
      async run(b, p) { const r = await inflate(b, p.format); return bytes(r.bytes, r.note ? { note: r.note } : null); },
    },
    {
      id: 'ps-compressed', label: 'From PowerShell compressed Base64', group: 'Compression', input: 'text',
      help: 'Base64, then DeflateStream or GZipStream, then text: the usual stager in one step.',
      params: [],
      async run(s) {
        const b = base64Decode(s, 'auto', true).bytes;
        const r = await inflate(b, 'auto');
        const t = bytesToText(r.bytes);
        if (t) return text(t.text, { note: r.note + (t.note ? ' ' + t.note : '') });
        return bytes(r.bytes, { note: r.note });
      },
    },
    // Loupe's deobfuscators
    ...Object.keys(DEOB_FINDERS).map(lang => ({
      id: 'deob-' + lang, label: 'Loupe: ' + DEOB_NAMES[lang] + ' deobfuscation', group: 'Loupe', input: 'text',
      help: 'Loupe\'s own ' + DEOB_NAMES[lang] + ' deobfuscator: every span it resolves is replaced by what it resolves to.',
      params: [],
      run(s) {
        const r = runDeobfuscator(s, lang);
        if (!r.count) return text(s, { note: 'The ' + DEOB_NAMES[lang] + ' deobfuscator found nothing to resolve here.' });
        return text(r.text, { note: r.count + ' span' + (r.count === 1 ? '' : 's') + ' resolved' + (r.techniques.length ? ': ' + r.techniques.slice(0, 4).join(', ') : '') + '.' });
      },
    })),
    {
      id: 'loupe-inplace', label: 'Loupe: decode every span in place', group: 'Loupe', input: 'text',
      help: 'Runs all of Loupe\'s decoders on the text and puts what each encoded or obfuscated span decodes to in its place.',
      params: [],
      async run(s, p, ctx) {
        const limit = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.SCRATCH_AUTO_BYTES) || 4 * 1024 * 1024;
        if (s.length > limit) fail('The text is larger than the ' + Math.round(limit / 1048576) + ' MB the decoders read at once; take a slice first.');
        const findings = await scanText(s, ctx);
        const spans = [];
        for (const f of findings) {
          if (!f || f.encoding === 'finder-budget' || typeof f.offset !== 'number' || !(f.length > 0)) continue;
          if (f.offset + f.length > s.length) continue;
          // A script an evaluator rewrote is its own text (the code each
          // layer runs is already in its place); other findings their
          // deepest layer.
          const t = f._scriptEval ? decodedText(f) : deepestText(f);
          if (t == null) continue;
          spans.push({ offset: f.offset, length: f.length, text: t, technique: f.encoding });
        }
        const r = spliceSpans(s, spans);
        if (!r.count) return text(s, { note: 'Loupe\'s decoders found nothing to decode here.' });
        return text(r.text, { note: r.count + ' span' + (r.count === 1 ? '' : 's') + ' decoded: ' + r.techniques.slice(0, 5).join(', ') + '.' });
      },
    },
    // Pass-through and fixed results
    {
      id: 'keep', label: 'Keep selection only', group: 'Text', input: 'value', hidden: true,
      params: [],
      run(v) { return v; },
    },
    {
      id: 'fixed', label: 'Fixed result', group: 'Loupe', input: 'value', hidden: true,
      help: 'A result kept as it was found: what Loupe decoded at this layer when no step reproduces it.',
      params: [
        { key: 'label', label: 'From', type: 'text', value: '', readonly: true },
        { key: 'text', label: '', type: 'text', value: '', hidden: true },
        { key: 'b64', label: '', type: 'text', value: '', hidden: true },
      ],
      run(v, p) {
        if (p.b64) return base64Decode(p.b64, 'std', false).bytes;
        return String(p.text || '');
      },
      summary: (p) => p.label || '',
    },
  ];

  const BY_ID = new Map(OPS.map(o => [o.id, o]));

  // ── The full decoder pass (Auto and "decode every span in place") ─────

  async function scanText(s, ctx) {
    if (ctx && typeof ctx.scan === 'function') return (await ctx.scan(s)) || [];
    if (typeof EncodedContentDetector === 'undefined') fail('Loupe\'s decoders are not available here.');
    const det = new EncodedContentDetector({ aggressive: true });
    return det.scan(s, utf8(s), { fileType: 'plaintext' });
  }

  // The text a finding's deepest readable layer decodes to, or null.
  function decodedText(f) {
    if (!f) return null;
    if (typeof f._deobfuscatedText === 'string' && f._deobfuscatedText && !_STUB_RE.test(f._deobfuscatedText)) return f._deobfuscatedText;
    const b = f.decodedBytes;
    if (!(b instanceof Uint8Array) || !b.length) return null;
    const t = bytesToText(b);
    if (!t) return null;
    if (textScore(utf8(t.text.slice(0, 4096))) < 0.85) return null;
    return t.text;
  }
  function deepestText(f) {
    let best = null, bestDepth = -1;
    const walk = (n, d) => {
      if (!n || d > 12) return;
      const t = decodedText(n);
      if (t != null && d > bestDepth) { best = t; bestDepth = d; }
      for (const c of (n.innerFindings || [])) walk(c, d + 1);
    };
    walk(f, 0);
    return best;
  }

  // Parameters filled with their defaults, then `p`.
  function defaults(op, p) {
    const out = {};
    for (const d of op.params || []) out[d.key] = d.value;
    return Object.assign(out, p || {});
  }

  return {
    OPS, BY_ID, OpError, fail, need,
    text, bytes, isBytes, asText, asBytes, readsAsLatin1, sizeOf, view, textScore, looksUtf16,
    defaults, parseKey, indicators, scanText, decodedText, bytesToText,
    // Exposed for the recipe engine and the tests.
    _base64Decode: base64Decode, _base64Encode: base64Encode,
    _base32Decode: base32Decode, _base58Decode: base58Decode, _base85Decode: base85Decode, _hexDecode: hexDecode, _hexEncode: hexEncode,
    _foldConcat: foldConcat, _intExpr: intExpr, _replaceCharCodeCalls: replaceCharCodeCalls,
    _xorCandidates: xorCandidates, _xorBytes: xorBytes, _keyHex: keyHex, _spliceSpans: spliceSpans, _unwrapCalls: unwrapCalls,
    _latin1Decode: latin1Decode, _utf8Strict: utf8Strict, _inflate: inflate, _preview: preview,
  };
})();
