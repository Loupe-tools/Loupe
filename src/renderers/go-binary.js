'use strict';
// ════════════════════════════════════════════════════════════════════════════
// go-binary.js — what a Go program says about itself: its build info, read
// as Go's own reader reads it.
//
// The Go linker writes a 32-byte header ("\xff Go buildinf:", the pointer
// size, flags) into the program's data, aligned to 16 bytes. What follows
// depends on the toolchain:
//
//   Go 1.18 and later (flags bit 1): the Go version and the module info
//     inline at header + 32, each a uvarint length then the bytes.
//   Before 1.18: two pointers at header + 16 (`runtime.buildVersion` and
//     `runtime.modinfo`), each the address of a Go string header (data
//     pointer, length) in the byte order of flags bit 0.
//
// `go version -m` (debug/buildinfo, Go 1.27) is the reader a user checks
// with, so Loupe reads what it reads, where it reads it:
//
//   where   the format's data start: ELF `.go.buildinfo`, Mach-O
//           `__go_buildinfo` (sections by name, by address), PE the first
//           section whose flags are exactly initialised data + read + write
//           (alignment bits aside). Go 1.26 and earlier also looked, when
//           an ELF or Mach-O had no such section, in the first writable
//           data segment; that is read too and said (`rule: 'segment'`).
//   search  from the data start's address rounded up to 16, in 1 MiB
//           chunks, the first marker at an address that is a multiple of 16
//           (Go aligns by address, not by file offset). A marker with fewer
//           than 32 bytes of the range left, an unaligned one whose next
//           boundary is past the bytes read, or the end of the range: no
//           build info. An unaligned marker is skipped; Go then reports
//           the next one's position relative to where it resumed, so a
//           header after an unaligned marker in the same chunk is read at
//           the wrong address (and Loupe reads there too, and says so).
//   reads   every read is through the segment (ELF program header, PE
//           section, Mach-O segment) that holds its address, and must fit
//           in it: a uvarint needs 10 bytes of it, a string all its bytes.
//           Anything that does not fit is "not a Go executable".
//   text    the module text keeps its framing only when it is 33 bytes or
//           more and its 17th byte from the end is a newline; else Go
//           drops it. It is then parsed as runtime/debug.ParseBuildInfo
//           does (`parseModInfo`): a line counts only once a newline ends
//           it; later `path` / `mod` lines replace earlier ones; `=>`
//           replaces the last module line even across other lines; a line
//           Go rejects fails the whole parse, and the text is then kept
//           raw (`modText`) instead of read.
//
// Other headers (`others`): every other marker in the program, at a
// 16-byte boundary, that reads as a Go 1.18+ header. A program carries one
// build info; a second, which Go's reader does not read, is planted.
//
//   GoBinary.read(bytes, exe) → info | null (no marker in [start, end))
//     exe.section  { addr, size, name } Go's data start, or null
//     exe.segment  { addr, size, name } the Go 1.26 fallback, or null
//     exe.reader   (addr) → { off, len } the file bytes from `addr` to the
//                  end of the segment holding it, or null (not mapped)
//     exe.start / exe.end   the program's bytes (a fat Mach-O's slice)
//   info: { offset (file offset of the header read, or -1), addr, rule,
//     layout ('inline' | 'pointer'), ptrSize, version, path, main, deps,
//     depCount, replaced, settings ([[key, value]]), settingCount, vcs,
//     revision, buildTime, modified, ignored (non-empty lines Go skips), cut (module
//     text past GO_MODINFO_MAX_BYTES), problem (why Go's reader returns
//     no build info, or what of it was not read), parseError, modText,
//     dataOnly (markers, none a header), others ([{ offset, version, path,
//     main }]), othersCount }
//   main and each dep: { path, version, sum, replace: { path, version,
//     sum } | null }
//   GoBinary.parseModInfo(text, info)   ParseBuildInfo over a string or
//     bytes, into `info`
//
// Everything here is file content: lengths are checked against the bytes
// of their segment and capped (PARSER_LIMITS.GO_*); fields are cut at
// GO_FIELD_MAX characters. No regular expressions run over the module text.
//
// No DOM. Depends on constants.js (PARSER_LIMITS), util/bytes.js.
// ════════════════════════════════════════════════════════════════════════════

const GoBinary = (() => {
  const MAGIC = Uint8Array.of(0xff, 0x20, 0x47, 0x6f, 0x20, 0x62, 0x75, 0x69, 0x6c, 0x64, 0x69, 0x6e, 0x66, 0x3a);
  const HEADER = 32;
  const ALIGN = 16;
  const CHUNK = 1 << 20;            // debug/buildinfo's searchChunkSize
  const VARINT_MAX = 10;            // binary.MaxVarintLen64
  const OTHERS_KEPT = 8;
  const OTHER_TEXT_MAX = 64 * 1024;
  const OTHER_VERSION_MAX = 256;
  const RAW_MAX = 64 * 1024;

  const lim = (k, d) => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d;
  const hex = (n) => '0x' + n.toString(16);

  function blank() {
    return {
      offset: -1, addr: null, rule: null, layout: null, ptrSize: 0, version: null, path: null, main: null,
      deps: [], depCount: 0, replaced: 0, settings: [], settingCount: 0, vcs: null, revision: null,
      buildTime: null, modified: null, ignored: 0, cut: null, problem: null, parseError: null,
      modText: null, dataOnly: false, capped: false, others: [], othersCount: 0, othersCapped: false,
    };
  }

  const isMagic = (bytes, p, end) => p >= 0 && p + MAGIC.length <= end && LoupeBytes.indexOf(bytes, MAGIC, p, p + MAGIC.length) === p;

  // Go's binary.Uvarint over bytes [p, end): { value, pos } or null (no
  // end within 10 bytes, or past 64 bits). Values past 2^53 come back as
  // Infinity: no length that large fits in a file.
  function uvarint(bytes, p, end) {
    let v = 0, mul = 1;
    for (let k = 0; k < VARINT_MAX && p < end; k++) {
      const b = bytes[p++];
      if (k === 9 && b > 1) return null;
      v += (b & 0x7f) * mul;
      if (!(b & 0x80)) return { value: v <= Number.MAX_SAFE_INTEGER ? v : Infinity, pos: p };
      mul *= 128;
    }
    return null;
  }

  // ── Reading through the program's segments ──────────────────────────────

  // The file bytes Go reads at `addr` for `size` bytes: { off } when they
  // are all inside the segment holding `addr`, else Go's error.
  function readAt(exe, addr, size) {
    const r = exe.reader(addr);
    if (!r) return { err: 'unrecognized', why: 'address ' + hex(addr) + ' is in no segment of the file' };
    if (size > r.len) return { err: 'notgo', off: r.off, have: r.len };
    return { off: r.off, have: r.len };
  }

  // decodeString: a uvarint length (10 bytes of the segment must be there)
  // then that many bytes. { a, b, next } or { err, why }.
  function decodeString(exe, bytes, addr, what, max) {
    const h = readAt(exe, addr, VARINT_MAX);
    if (h.err) return { err: h.err, why: h.why || 'the length of ' + what + ' is within 10 bytes of the end of its segment' };
    const v = uvarint(bytes, h.off, h.off + VARINT_MAX);
    if (!v) return { err: 'notgo', why: 'the length of ' + what + ' does not read' };
    const n = v.value, at = addr + (v.pos - h.off);
    const d = readAt(exe, at, n);
    if (d.err === 'unrecognized') return d;
    if (d.err) return { err: 'notgo', why: what + ' (' + (Number.isFinite(n) ? n.toLocaleString('en-US') + ' bytes' : 'a length past 2^53') + ') runs past the end of its segment' };
    const keep = Math.min(n, max);
    return { a: d.off, b: d.off + keep, len: n, next: at + n };
  }

  // searchMagic, as Go writes it (see the header comment for the offset
  // it reports after an unaligned marker). { addr, trueAddr } or an error.
  function search(exe, bytes, from, size, place) {
    const end = from + size;
    if (!(end <= 2 ** 64)) return { err: 'unrecognized', why: place + ' wraps past 2^64' };
    let start = Math.ceil(from / ALIGN) * ALIGN;
    if (start >= end) return { err: 'notgo', why: place + ' is too small to hold a header' };
    const maxHits = lim('GO_MAX_MARKERS', 1_000);
    let hits = 0;
    while (start < end) {
      const remaining = end - start;
      const chunk = Math.min(CHUNK, remaining);
      const r = exe.reader(start);
      if (!r) return { err: 'unrecognized', why: 'address ' + hex(start) + ' of ' + place + ' is in no segment of the file' };
      const n = Math.min(chunk, r.len);
      if (n <= 0) return { err: 'notgo', why: place + ' has no bytes in the file at ' + hex(start) };
      let pos = 0;
      for (;;) {
        const at = LoupeBytes.indexOf(bytes, MAGIC, r.off + pos, r.off + n);
        if (at < 0) break;
        if (++hits > maxHits) return { err: 'cap', why: 'its marker appears more than ' + maxHits.toLocaleString('en-US') + ' times in ' + place + '; the search stopped there' };
        const i = at - r.off - pos;
        if (remaining - i < HEADER) return { err: 'notgo', why: 'a marker at ' + hex(start + pos + i) + ' leaves fewer than 32 bytes of ' + place };
        if (i % ALIGN !== 0) {
          const next = Math.ceil(i / ALIGN) * ALIGN;
          if (next > n - pos) return { err: 'notgo', why: 'an unaligned marker runs into the end of the bytes read' };
          pos += next;
          continue;
        }
        return { addr: start + i, trueAddr: start + pos + i, trueOff: at };
      }
      start += chunk;
    }
    return { err: 'notgo', why: 'there is no marker at a 16-byte boundary in ' + place };
  }

  function readPtr(bytes, p, size, big) {
    if (size === 4) {
      return big ? ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) >>> 0
        : (bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24)) >>> 0;
    }
    const a = readPtr(bytes, p, 4, big), b = readPtr(bytes, p + 4, 4, big);
    return big ? a * 0x100000000 + b : b * 0x100000000 + a;
  }

  // readString (pre-1.18): the Go string at the string header at `addr`;
  // any read that does not fit gives "" as in Go.
  function readString(exe, bytes, addr, size, big, max) {
    const h = readAt(exe, addr, 2 * size);
    if (h.err) return { a: 0, b: 0, len: 0 };
    const data = readPtr(bytes, h.off, size, big);
    const len = readPtr(bytes, h.off + size, size, big);
    const d = readAt(exe, data, len);
    if (d.err) return { a: 0, b: 0, len: 0 };
    return { a: d.off, b: d.off + Math.min(len, max), len };
  }

  // ── runtime/debug.ParseBuildInfo ────────────────────────────────────────
  // Over a Latin-1 string (one char per byte), so that escapes produce the
  // bytes Go's do; fields are decoded as UTF-8 when kept.

  const td = (typeof TextDecoder !== 'undefined') ? new TextDecoder('utf-8', { fatal: false }) : null;
  function utf8(bin) {
    let hi = false;
    for (let i = 0; i < bin.length; i++) if (bin.charCodeAt(i) > 0x7f) { hi = true; break; }
    if (!hi || !td) return bin;
    const u = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return td.decode(u);
  }
  const field = (bin) => {
    const max = lim('GO_FIELD_MAX', 2_048);
    const long = bin.length > max * 4;
    const s = utf8(long ? bin.slice(0, max * 4) : bin);
    return s.length > max || long ? s.slice(0, max) + '…' : s;
  };

  // utf8.DecodeRuneInString: { r, size }; r = -1 for RuneError of size 1.
  function decodeRune(s, i) {
    const c0 = s.charCodeAt(i);
    if (c0 < 0x80) return { r: c0, size: 1 };
    const n = s.length - i;
    const c = (k) => (k < n ? s.charCodeAt(i + k) : -1);
    const cont = (x) => x >= 0x80 && x <= 0xbf;
    if (c0 >= 0xc2 && c0 <= 0xdf && cont(c(1))) return { r: ((c0 & 0x1f) << 6) | (c(1) & 0x3f), size: 2 };
    if (c0 >= 0xe0 && c0 <= 0xef) {
      const lo = c0 === 0xe0 ? 0xa0 : 0x80, hi = c0 === 0xed ? 0x9f : 0xbf;
      if (c(1) >= lo && c(1) <= hi && cont(c(2))) return { r: ((c0 & 0x0f) << 12) | ((c(1) & 0x3f) << 6) | (c(2) & 0x3f), size: 3 };
    }
    if (c0 >= 0xf0 && c0 <= 0xf4) {
      const lo = c0 === 0xf0 ? 0x90 : 0x80, hi = c0 === 0xf4 ? 0x8f : 0xbf;
      if (c(1) >= lo && c(1) <= hi && cont(c(2)) && cont(c(3))) {
        return { r: ((c0 & 0x07) << 18) | ((c(1) & 0x3f) << 12) | ((c(2) & 0x3f) << 6) | (c(3) & 0x3f), size: 4 };
      }
    }
    return { r: -1, size: 1 };
  }
  function appendRune(r) {
    if (r < 0) r = 0xfffd;
    if (r < 0x80) return String.fromCharCode(r);
    if (r < 0x800) return String.fromCharCode(0xc0 | (r >> 6), 0x80 | (r & 0x3f));
    if (r < 0x10000) return String.fromCharCode(0xe0 | (r >> 12), 0x80 | ((r >> 6) & 0x3f), 0x80 | (r & 0x3f));
    return String.fromCharCode(0xf0 | (r >> 18), 0x80 | ((r >> 12) & 0x3f), 0x80 | ((r >> 6) & 0x3f), 0x80 | (r & 0x3f));
  }
  const unhex = (ch) => {
    const c = ch.charCodeAt(0);
    if (c >= 0x30 && c <= 0x39) return c - 0x30;
    if (c >= 0x61 && c <= 0x66) return c - 0x57;
    if (c >= 0x41 && c <= 0x46) return c - 0x37;
    return -1;
  };
  const SIMPLE = { a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\' };

  // strconv's unquote(in, unescape) over a Latin-1 string starting at its
  // quote: { out, end } (end: index after the closing quote) or null.
  function unquoteAt(s, start, unescape) {
    const quote = s[start];
    if (s.length - start < 2) return null;
    let end = s.indexOf(quote, start + 1);
    if (end < 0) return null;
    end += 1;
    if (quote === '`') {
      const body = s.slice(start + 1, end - 1);
      if (!unescape) return { out: s.slice(start, end), end };
      return { out: body.indexOf('\r') < 0 ? body : body.split('\r').join(''), end };
    }
    if (quote !== '"') return null;
    const body = s.slice(start + 1, end - 1);
    if (body.indexOf('\\') < 0 && body.indexOf('\n') < 0) {
      let ok = true;
      for (let i = 0; i < body.length;) {
        const d = decodeRune(body, i);
        if (d.r < 0) { ok = false; break; }
        i += d.size;
      }
      if (ok) return { out: unescape ? body : s.slice(start, end), end };
    }
    let out = '';
    let i = start + 1;
    while (i < s.length && s[i] !== '"') {
      const c = s[i];
      if (c === '\n') return null;
      if (s.charCodeAt(i) >= 0x80) {
        const d = decodeRune(s, i);
        out += d.r < 0 ? appendRune(-1) : s.slice(i, i + d.size);
        i += d.size;
        continue;
      }
      if (c !== '\\') { out += c; i++; continue; }
      if (i + 1 >= s.length) return null;
      const e = s[i + 1];
      i += 2;
      if (SIMPLE[e] !== undefined) { out += SIMPLE[e]; continue; }
      if (e === '"') { out += '"'; continue; }
      if (e === 'x' || e === 'u' || e === 'U') {
        const w = e === 'x' ? 2 : e === 'u' ? 4 : 8;
        if (s.length - i < w) return null;
        let v = 0;
        for (let k = 0; k < w; k++) {
          const x = unhex(s[i + k]);
          if (x < 0) return null;
          v = v * 16 + x;
        }
        i += w;
        if (e === 'x') { out += String.fromCharCode(v); continue; }
        if (v > 0x10ffff || (v >= 0xd800 && v <= 0xdfff)) return null;
        out += appendRune(v);
        continue;
      }
      if (e >= '0' && e <= '7') {
        if (s.length - i < 2) return null;
        let v = e.charCodeAt(0) - 0x30;
        for (let k = 0; k < 2; k++) {
          const x = s.charCodeAt(i + k) - 0x30;
          if (x < 0 || x > 7) return null;
          v = (v << 3) | x;
        }
        i += 2;
        if (v > 255) return null;
        out += String.fromCharCode(v);
        continue;
      }
      return null;                       // \' and anything else
    }
    if (i >= s.length) return null;
    return { out: unescape ? out : s.slice(start, i + 1), end: i + 1 };
  }
  // strconv.Unquote: the whole string is one quoted string.
  function unquoteBin(s) {
    if (!s.length) return null;
    const u = unquoteAt(s, 0, true);
    return u && u.end === s.length ? u.out : null;
  }
  // The same for text a caller has as a JS string (tests, the view).
  function unquote(s) {
    const enc = (typeof TextEncoder !== 'undefined') ? LoupeBytes.toLatin1(new TextEncoder().encode(s)) : s;
    const u = unquoteBin(enc);
    return u === null ? null : utf8(u);
  }

  const hasAny = (s, set) => { for (let i = 0; i < s.length; i++) if (set.indexOf(s[i]) >= 0) return true; return false; };
  const quoteKey = (k) => k.length === 0 || hasAny(k, '= \t\r\n"`');
  const quoteValue = (v) => hasAny(v, ' \t\r\n"`');
  // Go's %q of a byte: a character literal.
  const goqByte = (c) => "'" + (c === 0x27 ? "\\'" : c === 0x5c ? '\\\\' : (c >= 0x20 && c < 0x7f) || c >= 0xa0 ? String.fromCharCode(c) : '\\x' + c.toString(16).padStart(2, '0')) + "'";
  const goq = (s) => JSON.stringify(utf8(s.length > 64 ? s.slice(0, 64) + '…' : s));

  // strings.Split(rest, "\t"): the columns when there are at most 3, else
  // only how many there are (Go refuses the line).
  function columns(rest) {
    const out = [];
    let a = 0, tabs = 0;
    for (;;) {
      const t = rest.indexOf('\t', a);
      if (t < 0) break;
      if (out.length < 3) out.push(rest.slice(a, t));
      tabs++;
      a = t + 1;
    }
    if (tabs > 2) return { count: tabs + 1 };
    out.push(rest.slice(a));
    return out;
  }

  // ParseBuildInfo, line by line. Fills `info` on success; on failure sets
  // info.parseError ("line N: why") and fills nothing but `ignored`.
  function parseModInfo(text, info) {
    const s = typeof text === 'string'
      ? ((typeof TextEncoder !== 'undefined') ? LoupeBytes.toLatin1(new TextEncoder().encode(text)) : text)
      : LoupeBytes.toLatin1(text);
    const maxDeps = lim('GO_MAX_DEPS', 5_000);
    const maxSettings = lim('GO_MAX_SETTINGS', 200);
    const bi = { path: null, main: null, deps: [], depCount: 0, replaced: 0, settings: [], settingCount: 0, vcs: null, revision: null, buildTime: null, modified: null };
    let last = null, lineNum = 1, ignored = 0, err = null;
    const modLine = (rest) => {
      const c = columns(rest);
      if (c.count || c.length < 2) return 'expected 2 or 3 columns; got ' + (c.count || c.length);
      return { path: field(c[0]), version: field(c[1]), sum: c.length === 3 && c[2] ? field(c[2]) : null, replace: null };
    };
    let a = 0;
    const n = s.length;
    while (a < n) {
      const nl = s.indexOf('\n', a);
      if (nl < 0) break;
      const line = s.slice(a, nl);
      a = nl + 1;
      if (line.startsWith('path\t')) {
        bi.path = field(line.slice(5));
      } else if (line.startsWith('mod\t')) {
        const m = modLine(line.slice(4));
        if (typeof m === 'string') { err = m; break; }
        bi.main = m;
        last = m;
      } else if (line.startsWith('dep\t')) {
        const m = modLine(line.slice(4));
        if (typeof m === 'string') { err = m; break; }
        bi.depCount++;
        if (bi.deps.length < maxDeps) bi.deps.push(m);
        last = m;
      } else if (line.startsWith('=>\t')) {
        const c = columns(line.slice(3));
        if (c.count || c.length !== 3) { err = 'expected 3 columns for replacement; got ' + (c.count || c.length); break; }
        if (!last) { err = 'replacement with no module on previous line'; break; }
        if (!last.replace) bi.replaced++;
        last.replace = { path: field(c[0]), version: field(c[1]), sum: c[2] ? field(c[2]) : null };
        last = null;
      } else if (line.startsWith('build\t')) {
        const kv = line.slice(6);
        const r = buildLine(kv);
        if (typeof r === 'string') { err = r; break; }
        const [k, v] = r;
        if (k === 'vcs') bi.vcs = field(v);
        else if (k === 'vcs.revision') bi.revision = field(v);
        else if (k === 'vcs.time') bi.buildTime = field(v);
        else if (k === 'vcs.modified') bi.modified = field(v);
        bi.settingCount++;
        if (bi.settings.length < maxSettings) bi.settings.push([field(k), field(v)]);
      } else if (line.length) {
        ignored++;                       // Go skips it too; an empty line is not counted
      }
      lineNum++;
    }
    info.ignored = ignored;
    if (err) {
      info.parseError = 'line ' + lineNum + ': ' + err;
      return info;
    }
    return Object.assign(info, bi);
  }

  // A build line's key=value: [key, value] (Latin-1) or Go's error.
  function buildLine(kv) {
    if (kv.length < 1) return "build line missing '='";
    let key, raw;
    const q = kv[0];
    if (q === '=') return 'build line with missing key';
    if (q === '`' || q === '"') {
      const p = unquoteAt(kv, 0, false);
      if (!p) return 'invalid quoted key in build line';
      if (p.end === kv.length) return "build line missing '=' after quoted key";
      if (kv[p.end] !== '=') return 'unexpected character after quoted key: ' + goqByte(kv.charCodeAt(p.end));
      key = unquoteBin(p.out);
      raw = kv.slice(p.end + 1);
    } else {
      const eq = kv.indexOf('=');
      if (eq < 0) return "build line missing '=' after key";
      key = kv.slice(0, eq);
      raw = kv.slice(eq + 1);
      if (quoteKey(key)) return 'unquoted key ' + goq(key) + ' must be quoted';
    }
    let value = '';
    if (raw.length) {
      if (raw[0] === '`' || raw[0] === '"') {
        value = unquoteBin(raw);
        if (value === null) return 'invalid quoted value in build line';
      } else {
        value = raw;
        if (quoteValue(value)) return 'unquoted value ' + goq(value) + ' must be quoted';
      }
    }
    return [key, value];
  }

  // ── The reader ──────────────────────────────────────────────────────────

  // Go's module-text framing: kept (16 bytes cut each side) only when the
  // text is 33 bytes or more and its 17th byte from the end is a newline.
  function framed(bytes, a, len) {
    return len >= 33 && a + len <= bytes.length && bytes[a + len - 17] === 0x0a;
  }

  // The bytes of the module text Go parses, given the string read at
  // [a, a + len) of which `have` bytes are in hand: { a, b, cut }.
  function modSpan(bytes, a, len, have) {
    if (!framed(bytes, a, len)) return null;
    const max = lim('GO_MODINFO_MAX_BYTES', 1024 * 1024);
    const textLen = len - 32;
    const n = Math.min(textLen, max, Math.max(0, have - 16));
    return { a: a + 16, b: a + 16 + n, cut: n < textLen ? 'limit' : null };
  }

  function goRead(bytes, exe, ds, info) {
    const s = search(exe, bytes, ds.addr, ds.size, ds.name || 'its data range');
    if (s.err) { info.problem = s.why; if (s.err === 'cap') info.capped = true; return null; }
    info.addr = s.addr;
    const hdr = readAt(exe, s.addr, HEADER);
    const shifted = s.addr !== s.trueAddr;
    if (shifted) {
      info.problem = 'Go\'s reader skips an unaligned marker earlier in the same 1 MiB and then reads at ' + hex(s.addr) + ', ' +
        (s.trueAddr - s.addr).toLocaleString('en-US') + ' bytes before the header it found';
    }
    if (hdr.err) { info.problem = (info.problem ? info.problem + '; ' : '') + 'its header is cut short by the end of its segment'; return s; }
    info.offset = hdr.off;
    const off = hdr.off;
    if (shifted && !isMagic(bytes, off, off + HEADER)) info.problem += '; what it reads there is not a header';
    const ptrSize = bytes[off + 14];
    const flags = bytes[off + 15];
    info.ptrSize = ptrSize;
    const modMax = lim('GO_MODINFO_MAX_BYTES', 1024 * 1024);
    let ver, mod;
    const fail = (why) => { info.problem = (info.problem ? info.problem + '; ' : '') + why; return s; };
    if (flags & 0x02) {
      info.layout = 'inline';
      const v = decodeString(exe, bytes, s.addr + HEADER, 'its Go version', lim('GO_FIELD_MAX', 2_048));
      if (v.err) return fail(v.why);
      const m = decodeString(exe, bytes, v.next, 'its module info', modMax + 32);
      if (m.err) {
        if (v.len) info.version = field(LoupeBytes.toLatin1(bytes.subarray(v.a, v.b)));
        return fail(m.why);
      }
      ver = v; mod = m;
    } else {
      info.layout = 'pointer';
      if (ptrSize !== 4 && ptrSize !== 8) return fail('its pointer size is ' + ptrSize);
      const big = !!(flags & 0x01);
      ver = readString(exe, bytes, readPtr(bytes, off + 16, ptrSize, big), ptrSize, big, lim('GO_FIELD_MAX', 2_048));
      mod = readString(exe, bytes, readPtr(bytes, off + 16 + ptrSize, ptrSize, big), ptrSize, big, modMax + 32);
    }
    if (!ver.len) return fail('its Go version ' + (info.layout === 'pointer' ? 'does not read through its pointers' : 'is empty'));
    info.version = field(LoupeBytes.toLatin1(bytes.subarray(ver.a, ver.b)));
    if (!mod.len) return s;
    const span = modSpan(bytes, mod.a, mod.len, mod.b - mod.a);
    if (!span) return s;                  // Go drops unframed text
    info.cut = span.cut;
    parseModInfo(bytes.subarray(span.a, span.b), info);
    if (info.parseError) {
      info.modText = utf8(LoupeBytes.toLatin1(bytes.subarray(span.a, Math.min(span.b, span.a + RAW_MAX))));
      fail('its module text does not parse as Go reads it (' + info.parseError + '), so go version -m prints an error instead of the build info');
    }
    if (info.cut && !info.parseError) {
      fail('its module info is longer than ' + modMax.toLocaleString('en-US') + ' bytes; the rest was not read');
    }
    return s;
  }

  // Every other marker at a 16-byte boundary of [start, end) that reads as
  // a Go 1.18+ header in the file's bytes.
  function scanOthers(bytes, start, end, skipOff, info) {
    const maxHits = lim('GO_MAX_MARKERS', 1_000);
    let i = start, hits = 0, any = false;
    while (hits < maxHits) {
      i = LoupeBytes.indexOf(bytes, MAGIC, i, end);
      if (i < 0) break;
      hits++;
      any = true;
      const at = i;
      i++;
      if ((at - start) % ALIGN !== 0 || at === skipOff || at + HEADER > end) continue;
      if (!(bytes[at + 15] & 0x02)) continue;
      const v = uvarint(bytes, at + HEADER, end);
      if (!v || v.value < 1 || v.value > OTHER_VERSION_MAX || v.pos + v.value > end) continue;
      let ok = true;
      for (let k = v.pos; k < v.pos + v.value; k++) if (bytes[k] < 0x20 || bytes[k] > 0x7e) { ok = false; break; }
      if (!ok) continue;
      info.othersCount++;
      if (info.others.length >= OTHERS_KEPT) continue;
      const other = { offset: at, version: field(LoupeBytes.toLatin1(bytes.subarray(v.pos, v.pos + v.value))), path: null, main: null };
      info.others.push(other);
      const m = uvarint(bytes, v.pos + v.value, end);
      if (m && m.value >= 33 && Number.isFinite(m.value)) {
        const have = Math.min(m.value, end - m.pos);
        if (m.pos + m.value <= end && framed(bytes, m.pos, m.value)) {
          const o = parseModInfo(bytes.subarray(m.pos + 16, m.pos + 16 + Math.min(m.value - 32, OTHER_TEXT_MAX, Math.max(0, have - 16))), blank());
          if (!o.parseError) { other.path = o.path; other.main = o.main; }
        }
      }
    }
    if (hits >= maxHits) info.othersCapped = true;
    return any;
  }

  function read(bytes, exe) {
    const x = exe || {};
    const start = Math.max(0, x.start | 0);
    const end = Math.min(bytes.length, x.end == null ? bytes.length : x.end);
    if (LoupeBytes.indexOf(bytes, MAGIC, start, end) < 0) return null;
    const info = blank();
    const ds = x.section || x.segment || null;
    let found = null;
    if (!ds || !(ds.size > 0)) {
      info.problem = 'there is no ' + (x.where || 'data section') + ' where Go\'s reader looks, so go version -m finds no build info';
    } else {
      info.rule = x.section ? 'section' : 'segment';
      found = goRead(bytes, x, ds, info);
      if (!info.version && !info.problem) info.problem = 'go version -m finds no build info';
    }
    const skip = found && found.addr === found.trueAddr ? found.trueOff : -1;
    scanOthers(bytes, start, end, skip, info);
    if (!info.version && !info.othersCount && info.offset < 0 && !info.capped) {
      info.dataOnly = true;
    }
    return info;
  }

  // What the card and the report list, label then value.
  function summary(g) {
    if (!g) return [];
    const mod = (m) => (m ? m.path + (m.version ? ' ' + m.version : '') : null);
    return [
      ['Go version', g.version],
      ['Main package', g.path],
      ['Main module', mod(g.main)],
      ['Replaced by', g.main && g.main.replace ? mod(g.main.replace) : null],
      ['Dependencies', g.depCount ? (g.deps.length < g.depCount ? g.depCount + ' (first ' + g.deps.length + ' listed)' : g.depCount) : null],
      ['Build settings', g.settingCount > g.settings.length ? g.settingCount + ' (first ' + g.settings.length + ' listed)' : null],
      ['VCS', g.vcs], ['Revision', g.revision], ['Build time', g.buildTime], ['Modified', g.modified],
      ['Read from', g.rule === 'segment' && g.version ? 'the first writable data segment, where Go 1.26 and earlier look when there is no build-info section (Go 1.27 finds none)' : null],
    ].filter(([, v]) => v !== null && v !== undefined && v !== '');
  }

  // The headers Go's reader does not read, one line each.
  function otherLines(g) {
    return (g && g.others || []).map(o => hex(o.offset) + ': ' + o.version +
      (o.main ? ', ' + o.main.path + (o.main.version ? ' ' + o.main.version : '') : (o.path ? ', ' + o.path : '')));
  }

  // What the analyser records for a read: the metadata rows, an
  // analysis-incomplete note when Go's reader would not return the build
  // info (or part of it was not read), and a medium finding for each
  // header Go's reader does not read.
  function apply(findings, g) {
    if (!findings || !g) return;
    const md = findings.metadata || (findings.metadata = {});
    if (g.version && !g.parseError) md['Go Version'] = g.version;
    if (g.path) md['Go Module Path'] = g.path;
    if (g.vcs && g.revision) md['Go VCS'] = g.vcs + ' ' + g.revision.slice(0, 12);
    if (g.buildTime) md['Go Build Time'] = g.buildTime;
    if (g.problem && !g.dataOnly && typeof analysisIncomplete === 'function') {
      analysisIncomplete(findings, 'the Go build info', g.problem, 'info');
    }
    if (g.othersCount && typeof pushIOC === 'function') {
      const lines = otherLines(g);
      const n = g.othersCount;
      const what = n === 1 ? 'A second Go build-info header' : n.toLocaleString('en-US') + ' more Go build-info headers';
      pushIOC(findings, {
        type: IOC.PATTERN,
        value: what + ' that go version -m does not read [T1036]',
        severity: 'medium',
        note: 'A Go program carries one build info. ' + (g.version && !g.parseError ? 'Go\'s reader reads the one at ' + (g.offset >= 0 ? hex(g.offset) : 'its data start') + ' (' + g.version + '); ' : 'Go\'s reader reads none; ') +
          'also at ' + lines.join('; ') + (n > lines.length ? '; and ' + (n - lines.length) + ' more' : ''),
        bucket: 'externalRefs',
        _noDomainSibling: true,
      });
      if (typeof escalateRisk === 'function') escalateRisk(findings, 'medium', 'a Go build-info header that Go\'s own reader does not read');
    }
  }

  return Object.freeze({ MAGIC, read, parseModInfo, unquote, summary, otherLines, apply });
})();

if (typeof window !== 'undefined') window.GoBinary = GoBinary;
