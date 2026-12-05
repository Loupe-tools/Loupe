'use strict';
// ════════════════════════════════════════════════════════════════════════════
// go-binary.js — what a Go program says about itself: its build info.
//
// The Go linker writes a 32-byte header into the program's data
// ("\xff Go buildinf:", the pointer size, flags), aligned to 16 bytes:
// `.go.buildinfo` in an ELF, `__DATA,__go_buildinfo` in a Mach-O, the start
// of `.data` in a PE. What follows depends on the toolchain:
//
//   Go 1.18 and later (flags bit 1): the Go version and the module info
//     inline at header + 32, each a uvarint length then the bytes.
//   Before 1.18: two pointers at header + 16 (`runtime.buildVersion` and
//     `runtime.modinfo`), each the address of a Go string header (data
//     pointer, length) in the byte order of flags bit 0. Reading them needs
//     the format's address → file offset map (`vaToOff`).
//
// The module info is text framed by 16 sentinel bytes each side
// (cmd/go's `infoStart` / `infoEnd`), one line per item, tab-separated:
//   path   <main package>
//   mod    <module> <version> [<sum>]         the main module
//   dep    <module> <version> [<sum>]         a dependency
//   =>     <module> <version> <sum>           replaces the line before it
//   build  <key>=<value>                      a build setting; key and value
//                                             may be Go-quoted
// (runtime/debug.BuildInfo.String writes it; ParseBuildInfo reads it.)
//
// The marker also turns up as data: Go's own `link` carries it as a string
// constant, and a packed program can carry it inside compressed bytes. Only
// a marker at a 16-byte boundary is a header; one found nowhere else is
// reported as `dataOnly`, not read.
//
//   GoBinary.read(bytes, opts) → info | null (no marker at all)
//     opts.from    where to start looking (a known first hit)
//     opts.start / opts.end   the range to look in (a slice of a fat
//                  Mach-O); offsets stay file offsets
//     opts.vaToOff (va) → file offset or -1, for the pre-1.18 layout
//   info: { offset, layout ('inline' | 'pointer'), ptrSize, version, path,
//     main, deps, depCount, replaced, settings ([[key, value]]), vcs,
//     revision, buildTime, modified, unread (lines not understood), cut
//     (module info cut at a cap or at the end of the file), problem (why
//     the header, or part of it, did not read), dataOnly }
//   main and each dep: { path, version, sum, replace: { path, version, sum }
//     | null }
//   GoBinary.parseModInfo(text, info)  fills the module fields from the text
//
// Everything here is file content: lengths and counts are checked against
// the bytes left and capped (PARSER_LIMITS.GO_*); fields are cut at
// GO_FIELD_MAX characters. No regular expressions run over the module text.
//
// No DOM. Depends on constants.js (PARSER_LIMITS), util/bytes.js.
// ════════════════════════════════════════════════════════════════════════════

const GoBinary = (() => {
  const MAGIC = Uint8Array.of(0xff, 0x20, 0x47, 0x6f, 0x20, 0x62, 0x75, 0x69, 0x6c, 0x64, 0x69, 0x6e, 0x66, 0x3a);
  const HEADER = 32;
  const ALIGN = 16;
  const VERSION_MAX = 256;
  // cmd/go/internal/modload: the bytes around the module info.
  const INFO_START = Uint8Array.of(0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6);
  const INFO_END = Uint8Array.of(0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2);

  const lim = (k, d) => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d;

  function blank() {
    return {
      offset: -1, layout: null, ptrSize: 0, version: null, path: null, main: null,
      deps: [], depCount: 0, replaced: 0, settings: [], vcs: null, revision: null,
      buildTime: null, modified: null, unread: 0, cut: null, problem: null, dataOnly: false,
    };
  }

  // The first marker at a 16-byte boundary in [start, end), or -1; `hits`
  // counts the markers looked at (at most GO_MAX_MARKERS: past them the
  // search stops and says so).
  function locate(bytes, from, start, end) {
    const maxHits = lim('GO_MAX_MARKERS', 1_000);
    let i = Math.max(from | 0, start), hits = 0, first = -1;
    while (hits < maxHits) {
      i = LoupeBytes.indexOf(bytes, MAGIC, i, end);
      if (i < 0) break;
      hits++;
      if (first < 0) first = i;
      if (i % ALIGN === 0) return { header: i, first, hits };
      i++;
    }
    return { header: -1, first, hits };
  }

  // Unsigned LEB128 (Go's uvarint): at most 10 bytes, and refused past
  // 2^53 (no length that large can be honoured anyway).
  function uvarint(bytes, p, end) {
    let v = 0, mul = 1;
    for (let k = 0; k < 10; k++) {
      if (p >= end) return null;
      const b = bytes[p++];
      v += (b & 0x7f) * mul;
      if (!(b & 0x80)) return v <= Number.MAX_SAFE_INTEGER ? { value: v, pos: p } : null;
      mul *= 128;
    }
    return null;
  }

  function printable(bytes, a, b) {
    for (let i = a; i < b; i++) if (bytes[i] < 0x20 || bytes[i] > 0x7e) return false;
    return true;
  }

  function startsWith(bytes, a, b, pat) {
    if (b - a < pat.length) return false;
    for (let k = 0; k < pat.length; k++) if (bytes[a + k] !== pat[k]) return false;
    return true;
  }

  const utf8 = (bytes, a, b) => new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(a, b));

  // The module info's text from bytes [a, b): framing removed as Go does
  // (16 bytes each side when the byte before the end frame is a newline),
  // and also when the info was cut and only the start frame is there.
  function modText(bytes, a, b, cut) {
    if (startsWith(bytes, a, b, INFO_START)) {
      const endFramed = b - a >= 32 && startsWith(bytes, b - 16, b, INFO_END);
      return utf8(bytes, a + 16, endFramed ? b - 16 : b);
    }
    if (!cut && b - a >= 33 && bytes[b - 17] === 0x0a) return utf8(bytes, a + 16, b - 16);
    return utf8(bytes, a, b);
  }

  const field = (s) => {
    const max = lim('GO_FIELD_MAX', 2_048);
    return s.length > max ? s.slice(0, max) + '…' : s;
  };

  // Go's strconv.Unquote for the two forms a build line uses: "…" with
  // backslash escapes and `…` raw. Returns null when `s` is not one whole
  // quoted string. One pass.
  function unquote(s) {
    const q = s.charCodeAt(0);
    if (s.length < 2 || s.charCodeAt(s.length - 1) !== q) return null;
    if (q === 0x60) {
      const body = s.slice(1, -1);
      return body.indexOf('`') >= 0 ? null : body;
    }
    if (q !== 0x22) return null;
    let out = '';
    const n = s.length - 1;
    for (let i = 1; i < n; i++) {
      const c = s[i];
      if (c === '"') return null;
      if (c !== '\\') { out += c; continue; }
      if (++i >= n) return null;
      const e = s[i];
      const simple = { a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', '"': '"', "'": "'" }[e];
      if (simple !== undefined) { out += simple; continue; }
      const width = e === 'x' ? 2 : e === 'u' ? 4 : e === 'U' ? 8 : (e >= '0' && e <= '7') ? 3 : 0;
      if (!width) return null;
      const digits = e >= '0' && e <= '7' ? s.substr(i, 3) : s.substr(i + 1, width);
      const radix = e >= '0' && e <= '7' ? 8 : 16;
      if (digits.length !== width) return null;
      for (let k = 0; k < digits.length; k++) {
        if (Number.isNaN(parseInt(digits[k], radix))) return null;
      }
      const cp = parseInt(digits, radix);
      if (e === 'x' || radix === 8) {
        if (cp > 0xff) return null;
        out += String.fromCharCode(cp);
      } else {
        if (cp > 0x10ffff) return null;
        out += String.fromCodePoint(cp);
      }
      i += radix === 8 ? 2 : width;
    }
    return out;
  }

  // Up to `max` tab-separated fields of `line`.
  function fields(line, max) {
    const out = [];
    let a = 0;
    while (out.length < max - 1) {
      const t = line.indexOf('\t', a);
      if (t < 0) break;
      out.push(line.slice(a, t));
      a = t + 1;
    }
    out.push(line.slice(a));
    return out;
  }

  function parseModInfo(text, info) {
    const maxDeps = lim('GO_MAX_DEPS', 5_000);
    const maxSettings = lim('GO_MAX_SETTINGS', 200);
    let last = null, dropped = false;
    let a = 0;
    const n = text.length;
    while (a < n) {
      let b = text.indexOf('\n', a);
      if (b < 0) b = n;
      const line = text.slice(a, b);
      a = b + 1;
      if (!line) continue;
      const afterDropped = dropped;
      dropped = false;
      const tab = line.indexOf('\t');
      const word = tab < 0 ? line : line.slice(0, tab);
      const rest = tab < 0 ? '' : line.slice(tab + 1);
      if (word === 'path' && tab >= 0) {
        if (info.path === null) info.path = field(rest);
        else info.unread++;
        last = null;
      } else if ((word === 'mod' || word === 'dep') && tab >= 0) {
        const f = fields(rest, 4);
        if (!f[0] || f.length < 2) { info.unread++; last = null; continue; }
        const m = { path: field(f[0]), version: field(f[1]), sum: f[2] ? field(f[2]) : null, replace: null };
        if (f.length > 3) info.unread++;
        if (word === 'mod') {
          if (info.main) { info.unread++; last = null; continue; }
          info.main = m;
          last = m;
        } else {
          info.depCount++;
          if (info.deps.length < maxDeps) { info.deps.push(m); last = m; } else { last = null; dropped = true; }
        }
      } else if (word === '=>' && tab >= 0) {
        // A replacement belongs to the module on the line before it;
        // Go refuses one with no module there (another replacement
        // included), so a chain replaces nothing past its first link.
        const f = fields(rest, 4);
        if (!last || last.replace || !f[0] || f.length < 2) {
          if (!afterDropped) info.unread++;
          last = null;
          continue;
        }
        last.replace = { path: field(f[0]), version: field(f[1]), sum: f[2] ? field(f[2]) : null };
        info.replaced++;
        last = null;
      } else if (word === 'build' && tab >= 0) {
        last = null;
        const kv = buildSetting(rest);
        if (!kv) { info.unread++; continue; }
        const [k, v] = kv;
        if (k === 'vcs') info.vcs = v;
        else if (k === 'vcs.revision') info.revision = v;
        else if (k === 'vcs.time') info.buildTime = v;
        else if (k === 'vcs.modified') info.modified = v;
        if (info.settings.length < maxSettings) info.settings.push([k, v]);
      } else {
        info.unread++;
        last = null;
      }
    }
    return info;
  }

  // `key=value` of a build line, either side possibly Go-quoted.
  function buildSetting(kv) {
    if (!kv || kv[0] === '=') return null;
    let key, raw;
    if (kv[0] === '"' || kv[0] === '`') {
      // The quoted key ends at its closing quote (an escaped quote does
      // not close a "…" key).
      const q = kv[0];
      let i = 1;
      while (i < kv.length && kv[i] !== q) i += (q === '"' && kv[i] === '\\') ? 2 : 1;
      if (i >= kv.length || kv[i + 1] !== '=') return null;
      key = unquote(kv.slice(0, i + 1));
      if (key === null) return null;
      raw = kv.slice(i + 2);
    } else {
      const eq = kv.indexOf('=');
      if (eq < 0) return null;
      key = kv.slice(0, eq);
      raw = kv.slice(eq + 1);
    }
    let value = raw;
    if (raw && (raw[0] === '"' || raw[0] === '`')) {
      const u = unquote(raw);
      if (u !== null) value = u;
    }
    return [field(key), field(value)];
  }

  function readPtr(bytes, p, size, big) {
    if (size === 4) {
      return big ? ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) >>> 0
        : (bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24)) >>> 0;
    }
    const a = readPtr(bytes, p, 4, big), b = readPtr(bytes, p + 4, 4, big);
    return big ? a * 0x100000000 + b : b * 0x100000000 + a;
  }

  // A Go string header at virtual address `va`: { a, b } (its bytes in the
  // file, cut to `max`, with `cut` set) or a reason it did not read.
  function goString(bytes, va, size, big, vaToOff, max) {
    const h = vaToOff(va);
    if (!(h >= 0) || h + 2 * size > bytes.length) return 'its string header lies outside the file';
    const data = readPtr(bytes, h, size, big);
    const len = readPtr(bytes, h + size, size, big);
    if (len === 0) return { a: 0, b: 0, cut: null };
    const d = vaToOff(data);
    if (!(d >= 0) || d >= bytes.length) return 'its text lies outside the file';
    let n = len, cut = null;
    if (n > max) { n = max; cut = 'limit'; }
    if (d + n > bytes.length) { n = bytes.length - d; cut = 'end'; }
    return { a: d, b: d + n, cut };
  }

  function read(bytes, opts) {
    const o = opts || {};
    const start = Math.max(0, o.start | 0);
    const end = Math.min(bytes.length, o.end == null ? bytes.length : o.end);
    const at = locate(bytes, o.from == null ? start : o.from, start, end);
    if (at.first < 0) return null;
    const info = blank();
    if (at.header < 0) {
      if (at.hits >= lim('GO_MAX_MARKERS', 1_000)) {
        info.problem = 'its marker appears ' + at.hits.toLocaleString('en-US') + ' times without a header among them; the rest of the file was not searched';
      } else info.dataOnly = true;
      return info;
    }
    const off = at.header;
    info.offset = off;
    if (off + HEADER > end) { info.problem = 'its header is cut short by the end of the file'; return info; }
    const ptrSize = bytes[off + 14];
    const flags = bytes[off + 15];
    info.ptrSize = ptrSize;
    const modMax = lim('GO_MODINFO_MAX_BYTES', 1024 * 1024);
    let va = null, vb = null, ma = 0, mb = 0;
    if (flags & 0x02) {
      info.layout = 'inline';
      let p = off + HEADER;
      const vl = uvarint(bytes, p, end);
      if (!vl) { info.problem = 'the length of its Go version does not read'; return info; }
      p = vl.pos;
      if (vl.value === 0 || vl.value > VERSION_MAX) { info.problem = 'its Go version claims ' + vl.value + ' bytes'; return info; }
      if (p + vl.value > end) { info.problem = 'its Go version runs past the end of the file'; return info; }
      va = p; vb = p + vl.value;
      p = vb;
      const ml = uvarint(bytes, p, end);
      if (!ml) { info.problem = 'the length of its module info does not read'; }
      else {
        p = ml.pos;
        let n = ml.value;
        if (n > modMax) { n = modMax; info.cut = 'limit'; }
        if (p + n > end) { n = end - p; info.cut = 'end'; }
        ma = p; mb = p + n;
      }
    } else {
      info.layout = 'pointer';
      if (ptrSize !== 4 && ptrSize !== 8) { info.problem = 'its pointer size is ' + ptrSize; return info; }
      if (typeof o.vaToOff !== 'function') { info.problem = 'it uses the pre-Go 1.18 layout, whose addresses Loupe cannot map in this file'; return info; }
      const big = !!(flags & 0x01);
      const v = goString(bytes, readPtr(bytes, off + 16, ptrSize, big), ptrSize, big, o.vaToOff, VERSION_MAX);
      if (typeof v === 'string') { info.problem = 'its Go version: ' + v; return info; }
      if (v.cut || v.b === v.a) { info.problem = 'its Go version is ' + (v.cut ? 'longer than ' + VERSION_MAX + ' bytes' : 'empty'); return info; }
      va = v.a; vb = v.b;
      const m = goString(bytes, readPtr(bytes, off + 16 + ptrSize, ptrSize, big), ptrSize, big, o.vaToOff, modMax);
      if (typeof m === 'string') info.problem = 'its module info: ' + m;
      else { ma = m.a; mb = m.b; info.cut = m.cut; }
    }
    if (!printable(bytes, va, vb)) { info.problem = 'its Go version is not text'; return info; }
    info.version = utf8(bytes, va, vb);
    if (mb > ma) parseModInfo(modText(bytes, ma, mb, !!info.cut), info);
    if (info.cut && !info.problem) {
      info.problem = info.cut === 'limit'
        ? 'its module info is longer than ' + modMax.toLocaleString('en-US') + ' bytes; the rest was not read'
        : 'its module info runs past the end of the file; read to the end';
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
      ['VCS', g.vcs], ['Revision', g.revision], ['Build time', g.buildTime], ['Modified', g.modified],
    ].filter(([, v]) => v !== null && v !== undefined && v !== '');
  }

  // What the analyser records for a read: the metadata rows and, when the
  // header did not read, an analysis-incomplete note.
  function apply(findings, g) {
    if (!findings || !g) return;
    const md = findings.metadata || (findings.metadata = {});
    if (g.version) md['Go Version'] = g.version;
    if (g.path) md['Go Module Path'] = g.path;
    if (g.vcs && g.revision) md['Go VCS'] = g.vcs + ' ' + g.revision.slice(0, 12);
    if (g.buildTime) md['Go Build Time'] = g.buildTime;
    if (g.problem && typeof analysisIncomplete === 'function') {
      analysisIncomplete(findings, 'the Go build info', g.problem, 'info');
    }
  }

  return Object.freeze({ MAGIC, read, parseModInfo, unquote, summary, apply });
})();

if (typeof window !== 'undefined') window.GoBinary = GoBinary;
