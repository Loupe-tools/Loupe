'use strict';
// ════════════════════════════════════════════════════════════════════════════
// nsis-installer.js — an NSIS installer, read as its stub reads it: the
// files its script installs become files inside the program, the
// uninstaller it writes is one of them, and the script itself becomes a
// listing (sections, functions, pages, each instruction with its strings
// resolved) that is facts and a text file inside the program, so the
// indicator sweep, the rules and the decoders read what the installer runs.
//
//   NsisInstaller.read(bytes, hit, ctx) → { info, script, members,
//                                           incomplete, claims }
//     bytes   the program
//     hit     ExeWrappers' `nsis` hit (src/exe-wrappers.js): `payload`
//             (the firstheader where the stub finds it, and the length it
//             declares)
//     ctx     { findings, archiveBudget, decodeBudget, pe }: the program's
//             findings (a 7z archive stored in the payload says its own
//             rows there, as the self-extractor's does), the load's
//             budgets, charged by the header decode and by every read (the
//             top of the decode budget's chain also keeps the load's
//             script clock), and the PE analyser's parse (its imports say
//             how the stub was built)
//   info     the facts (`exeInfo.nsis`): version, strings, compression,
//            counts, languages, the calls that matter, what was not read,
//            and whether the strings' reading is the stub's or a guess
//   script   the listing as a file inside (InnerFiles entry), or null
//   members  the files the script installs (and the uninstaller, and the
//            data blocks no instruction names in a payload whose blocks
//            lie in the file one after another), InnerFiles entries in the
//            order their data lies: each `read()` decodes its block
//   claims   [{ start, end, label }]: what the stub reads and Loupe read
//            the same way: the firstheader; the header block to where its
//            stream ends (what the block holds past that is a medium row
//            and left to the program's listing); each data block a member
//            is read from (its length word and its bytes); for a solid
//            payload the one compressed stream to the length the
//            firstheader gives; of a 7z archive stored in a block and read
//            in place, what the 7z reader reads of it; the CRC. What a
//            compressed stream holds that no instruction reads is found as
//            the files are read, never ahead of them: a data block's past
//            its stream's end when its file is read; a solid stream's
//            items as its decoder passes them, and its end when its last
//            file is read (as the 7z reader reads a folder's). A file list
//            cut by a cap or the clock claims nothing.
//            The listing takes the claims out all together or not at all
//            (src/exe-contents.js, `fits`).
//
//   NsisInstaller.unpacked(info, rows) → { unpacked, why } | null
//     What the wrapper card says: 'yes', 'partly' or 'no', and why.
//
// The layout is NSIS's own (Source/exehead/fileform.h, fileform.c, exec.c,
// util.c, under the zlib licence): the firstheader, a header block (one
// header, then the pages, sections, entries, strings, language tables and
// colours it points at), then the data block: each item a 32-bit length
// (top bit: compressed) and its bytes. A solid installer
// (NSIS_COMPRESS_WHOLE) compresses the header block and the data block as
// one stream; another compresses each item on its own. Methods: deflate
// (raw, as NSIS's zlib writes it), NSIS's bzip2 framing, LZMA (five
// property bytes, then the stream). Opcodes are numbered as NSIS 2 and 3
// number them in their default build (no logging); a build with logging
// shifts those after WriteUninstaller by one, which a listing whose
// opcodes only fit that build is read as.
//
// What the stub knows from its build is taken from the stub (`stubSays`):
// whether its strings are UTF-16 (a Unicode stub imports the W forms of
// the calls it makes with strings, CreateFileW among them; an ANSI one the
// A forms) and whether its string codes are NSIS 3's (1..4) or NSIS 2's
// (252..255): NSIS 3's stub imports MoveFileEx, which NSIS 2.0 to 2.51's
// looks up by name (util.c, myGetProcAddress), so there the name is in the
// stub's data and not in its imports. A stub that says neither (a rebuilt
// one, a version without these calls) is read by a guess from the data
// (the string table's first character, which makensis writes as an empty
// string; codes that fit one version's form more often): the facts say it
// is a guess, and a medium row that the analysis rests on one. Nothing is taken from 7-Zip's NSIS reader (LGPL): 7-Zip is
// the oracle for results only.
//
// A file's folder is $OUTDIR only as far as it is known: where every path
// to the file gives it the same value (`outFlow`: a walk of the script's
// control flow; a jump or a call through a variable is followed only where
// every path gives the variable the same number, read as the stub reads
// it); elsewhere the file is listed under $OUTDIR, no folder claimed.
//
// Bounds (hostile input is the normal case):
//   • The header block decodes to at most NSIS_HEADER_BYTES under a clock
//     of NSIS_HEADER_MS, charged to the load's decode budget.
//   • The script walks of a load share one clock, NSIS_SCRIPT_MS, kept on
//     the top of the decode budget's chain (one for the opened file, one
//     for its contents scan and every installer inside it, as the decode
//     budget is): each installer's files are walked first, then its
//     listing. A listing stops when the load's walks have had the clock; a
//     files walk only when the load's files walks have (so a listing never
//     takes a later installer's files), and one task is never longer than
//     the clock. A walk reads it every 64 instructions and every 65,536
//     characters resolved. A walk that stops says where (a row, and a line
//     in the listing).
//   • Memory is bounded by what is kept, never by the clock. One string
//     resolves to at most STRING_CHARS characters, looking at most at
//     STRING_WORK characters of the table, language strings nested
//     included (LANG_DEPTH deep); strings are built in one buffer and come
//     out flat, and a cut is a copy (it never keeps a longer string
//     alive). Kept for reuse: MEMO_CHARS characters (each string charged
//     MEMO_ENTRY more). File names: PATH_CHARS each, NAME_CHARS in all (the
//     rest counted and said; the payload then claims nothing). Marks
//     (sections, functions) are indexes, their names resolved when the
//     listing writes them (MARK_CHARS each). The listing holds at most
//     NSIS_SCRIPT_CHARS characters, joined every LINES_FLAT lines; facts
//     keep FACT_ROWS rows a list, VALUE_CHARS a value, FACT_CHARS in all
//     (counts exact).
//   • Members: at most MAX_ENTRIES files listed (the archive's own cap, as
//     a 7z archive's), each read under the contents scan's per-file cap and
//     clock, sliced so the thread is handed back every YIELD_MS. The
//     uninstaller's icon data is read as it comes, record by record, never
//     held: what is kept is the stub (at most the per-file cap) and the
//     uninstaller's data. A solid stream is decoded front to back once for
//     the files: its decoder is kept between reads in data order; a read
//     before its place starts it again (charged to the decode budget).
//     Skipped-through bytes are work: charged to the decode budget; the
//     archive budget counts what is handed out. Nothing is decoded before
//     a file is asked for. What a stream holds past the last bytes a file
//     reads of it (a solid stream after its last file, an icon's block
//     after the icon) is decoded as part of that file's read, at most the
//     per-file cap more, keeping nothing; if it stops, it says so (info).
//     The listing as a file is INNER_TEXT_BYTES at most (what the contents
//     scan analyses of a text), its last line saying where it was cut.
//
// Writes nothing to findings itself but what SevenZRenderer.members says of
// a 7z archive stored in the payload and what a read finds (damage, data
// no instruction reads, a stream's end); src/exe-contents.js writes the rest.
// Depends on constants.js, inner-files.js, src/codecs/ (Lzma, Bzip2,
// Inflate), and, at call time, SevenZRenderer and SevenZSfx.
// ════════════════════════════════════════════════════════════════════════════

const NsisInstaller = (() => {
  const SLICE = 256 * 1024;
  const YIELD_MS = 30;
  const IDLE_MS = 20000;
  const STRING_CHARS = 8192;
  const STRING_SCAN = 65536;
  // Characters of the table looked at to resolve one string, its language
  // strings included (each level of nesting reads its own string again).
  const STRING_WORK = 262144;
  const LANG_DEPTH = 4;
  const MEMO_CHARS = 4 * 1024 * 1024;
  // What one kept string costs the memo besides its characters.
  const MEMO_ENTRY = 64;
  const PATH_CHARS = 1024;
  // Characters of the file names kept, each name charged twice (the name,
  // and the key that tells two writes of one file apart).
  const NAME_CHARS = 4 * 1024 * 1024;
  const MARK_CHARS = 256;
  const FACT_ROWS = 500;
  const FACT_CHARS = 2 * 1024 * 1024;
  const VALUE_CHARS = 2048;
  // How often (in characters resolved) a string's walk reads the clock.
  const CLOCK_CHARS = 65536;
  const LIST_ITEMS = 4096;      // data items walked past the last one named (not solid)
  // Listing lines held before they are joined into one string.
  const LINES_FLAT = 4096;
  // Sections marked at one instruction (the rest counted on a line).
  const MARKS_AT = 8;
  const fmt = (n) => Number(n).toLocaleString('en-US');
  const L = () => api.limits();
  const lim = (k, d) => { const P = L(); return (P && P[k]) || d; };

  const u32 = (b, p) => (p >= 0 && p + 4 <= b.length ? (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0 : -1);
  const i32 = (b, p) => (p >= 0 && p + 4 <= b.length ? (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) : 0);
  const u16 = (b, p) => (p >= 0 && p + 2 <= b.length ? b[p] | (b[p + 1] << 8) : -1);

  // ── Windows-1252, for ANSI strings (character codes) ────────────────────
  let cp1252 = null;
  function ansiTable() {
    if (cp1252) return cp1252;
    cp1252 = new Uint16Array(256);
    let dec = null;
    try { dec = typeof TextDecoder !== 'undefined' ? new TextDecoder('windows-1252') : null; } catch (_) { dec = null; } // loupe-allow:silent-catch — no such decoder: Latin-1 below
    for (let i = 0; i < 256; i++) cp1252[i] = dec ? dec.decode(new Uint8Array([i])).charCodeAt(0) : i;
    return cp1252;
  }

  // ── Strings that hold only what they show ──────────────────────────────
  // A string made from character codes: one flat string, nothing behind it.
  function fromCodes(b, n) {
    if (!(n > 0)) return '';
    if (n <= 4096) return String.fromCharCode.apply(null, b.subarray(0, n));
    const parts = [];
    for (let k = 0; k < n; k += 4096) parts.push(String.fromCharCode.apply(null, b.subarray(k, Math.min(n, k + 4096))));
    return parts.join('');
  }
  // The first `n` characters of `s` and "…", as a copy: a cut never keeps
  // the longer string alive (a slice would).
  function cut(s, n) {
    if (s.length <= n) return s;
    const b = new Uint16Array(n + 1);
    for (let k = 0; k < n; k++) b[k] = s.charCodeAt(k);
    b[n] = 0x2026;
    return fromCodes(b, n + 1);
  }
  // `s` as one flat string of its own (a string put together from parts).
  function flat(s) {
    const b = new Uint16Array(s.length);
    for (let k = 0; k < s.length; k++) b[k] = s.charCodeAt(k);
    return fromCodes(b, s.length);
  }

  // ── Codecs ─────────────────────────────────────────────────────────────
  // A compressed NSIS stream as a codec stream: `method` 'lzma', 'bzip2' or
  // 'deflate'. LZMA: five property bytes, then the data (no size, no end
  // marker needed: the stream ends where its input does).
  function open(method, input, opts) {
    if (method === 'lzma') {
      if (input.length < 5 || typeof Lzma === 'undefined') return Codecs.failed(Codecs.ERR.TRUNCATED, 'the LZMA properties are cut short');
      const props = Lzma.parseProps(input.subarray(0, 5));
      if (!props) return Codecs.failed(Codecs.ERR.CORRUPT, 'the LZMA properties are not valid');
      const s = Lzma.raw(input.subarray(5), { props, outSize: -1 }, opts);
      s.nsisBase = 5;
      return s;
    }
    if (method === 'bzip2') return typeof Bzip2 !== 'undefined' ? Bzip2.nsis(input, opts) : Codecs.failed(Codecs.ERR.UNSUPPORTED, 'no bzip2 decoder');
    return typeof Inflate !== 'undefined' ? Inflate.raw(input, { outSize: -1 }, opts) : Codecs.failed(Codecs.ERR.UNSUPPORTED, 'no inflate');
  }
  const METHOD_LABEL = Object.freeze({ lzma: 'LZMA', bzip2: 'bzip2', deflate: 'zlib (deflate)', stored: 'stored' });

  // Which methods a stream's first bytes allow, most specific first: NSIS's
  // stub is built for one; Loupe tries those that fit and keeps the one
  // whose header reads.
  function candidates(b, p) {
    const out = [];
    if (b[p] === 0x31) out.push('bzip2');
    if (b[p] < 225 && p + 5 <= b.length && typeof Lzma !== 'undefined' && Lzma.parseProps(b.subarray(p, p + 5))) out.push('lzma');
    out.push('deflate');
    return out;
  }
  // An LZMA stream behind a filter flag (forks of NSIS write one): named,
  // not read.
  const filterFlag = (b, p) => (b[p] === 0 || b[p] === 1) && b[p + 1] === 0x5D && b[p + 2] === 0 && b[p + 3] === 0;

  // Reads all of a stream, at most `cap` bytes, synchronously (the header
  // block). { out, error, consumed }.
  function readSome(s, cap) {
    const parts = [];
    let n = 0;
    while (n < cap) {
      const c = s.read(Math.min(1 << 20, cap - n));
      if (c === null) break;
      if (!c.length) continue;
      parts.push(c);
      n += c.length;
    }
    const out = new Uint8Array(n);
    let q = 0;
    for (const c of parts) { out.set(c, q); q += c.length; }
    return { out, error: s.error, consumed: s.consumed };
  }

  // ── The firstheader and the header block ───────────────────────────────
  // Decodes the header block as the stub does (fileform.c loadHeaders and
  // _dodecomp), trying the layouts and methods that fit, in turn, until
  // one gives a header whose tables read (`accept(header)` → the model, or
  // null). { model, solid, method, dataStart (not solid: in the file) |
  // dataPos (solid: in the stream), read: [start, end) of the file the
  // header decode read } or { error }.
  function loadHeader(bytes, fh, opts, accept) {
    const flags = u32(bytes, fh);
    const hlen = u32(bytes, fh + 20);
    const total = u32(bytes, fh + 24);
    const start = fh + 28;
    const payloadEnd = Math.min(bytes.length, fh + total);
    // The stub's end of a solid stream: the CRC is not part of it unless
    // the installer was written without one.
    const streamEnd = Math.min(bytes.length, fh + total - ((flags & 4) ? 0 : 4));
    const cap = Math.min(hlen, lim('NSIS_HEADER_BYTES', 16 * 1024 * 1024));
    const tried = [];
    if (!(hlen > 0)) return { error: 'the firstheader declares a header of no bytes' };
    if (hlen > cap) return { error: 'the firstheader declares a header of ' + fmt(hlen) + ' bytes, over the ' + fmt(cap) + ' Loupe reads' };
    if (filterFlag(bytes, start)) return { error: 'its stream starts with a filter flag (byte ' + bytes[start] + ') and LZMA, as forks of NSIS write: Loupe does not read it', unsupported: true, method: 'LZMA with a filter flag' };
    // Not solid: a 32-bit length (top bit: compressed), then the header.
    const w = u32(bytes, start);
    if (w >= 0) {
      const len = w & 0x7FFFFFFF, comp = !!(w & 0x80000000);
      if (!comp && len >= hlen && start + 4 + hlen <= bytes.length) {
        // Stored: the stub reads the header's length of it, and the data
        // block starts there.
        const model = accept(bytes.slice(start + 4, start + 4 + hlen));
        if (model) return { model, solid: false, method: 'stored', dataStart: start + 4 + hlen, read: [fh, start + 4 + hlen], streamEnd, payloadEnd };
        tried.push('stored (one block): its tables do not read');
      }
      if (comp && start + 4 + len <= bytes.length && len > 0) {
        for (const m of candidates(bytes, start + 4)) {
          const s = open(m, bytes.subarray(start + 4, start + 4 + len), opts);
          const r = readSome(s, hlen);
          if (r.error && (r.error.code === 'budget' || r.error.code === 'time')) return { error: 'the header block was not decoded: ' + r.error.message, limit: true };
          const model = r.out.length === hlen ? accept(r.out) : null;
          if (model) {
            // The stub decodes the header to its length; its stream must
            // end there. What the block holds past where it ends is not
            // the header's: not claimed, and said.
            const e = probeEnd(s, len);
            return { model, solid: false, method: m, dataStart: start + 4 + len, read: [fh, start + 4 + (e.end === null ? len : e.end)], headEnd: e, blockLen: len, streamEnd, payloadEnd };
          }
          tried.push(METHOD_LABEL[m] + ' (one block): ' + (r.out.length === hlen ? 'its tables do not read' : r.error ? r.error.message : fmt(r.out.length) + ' bytes, not ' + fmt(hlen)));
        }
      }
    }
    // Solid: one stream from here to the end the firstheader gives; the
    // header is its first item.
    if (streamEnd > start) {
      for (const m of candidates(bytes, start)) {
        const s = open(m, bytes.subarray(start, streamEnd), opts);
        const head = readSome(s, 4);
        const n = head.out.length === 4 ? u32(head.out, 0) : -1;
        if (head.error && (head.error.code === 'budget' || head.error.code === 'time')) return { error: 'the header block was not decoded: ' + head.error.message, limit: true };
        if (!(n >= hlen)) { tried.push(METHOD_LABEL[m] + ' (solid): ' + (head.error ? head.error.message : 'its first item is not the header')); continue; }
        const r = readSome(s, hlen);
        if (r.error && (r.error.code === 'budget' || r.error.code === 'time')) return { error: 'the header block was not decoded: ' + r.error.message, limit: true };
        const model = r.out.length === hlen ? accept(r.out) : null;
        if (model) return { model, solid: true, method: m, dataPos: 4 + hlen, read: [fh, streamEnd], streamEnd, payloadEnd };
        tried.push(METHOD_LABEL[m] + ' (solid): ' + (r.out.length === hlen ? 'its tables do not read' : r.error ? r.error.message : fmt(r.out.length) + ' bytes, not ' + fmt(hlen)));
      }
    }
    return { error: 'the header block did not decode with any method NSIS writes (' + tried.join('; ') + ')' };
  }

  // Where a stream whose output has been read as far as its caller wants
  // ends in its input of `len` bytes: one read more must find its end.
  // { end, more, why }: `end` the input it read to its end (null: not
  // known), `more` when it gives data past that point, `why` a stop.
  function probeEnd(s, len) {
    let c = null;
    for (let k = 0; k < 4; k++) { c = s.read(1); if (c === null || c.length) break; }
    if (c && c.length) return { end: null, more: true, why: null };
    if (c === null && s.error) {
      // Its input ran out with its output whole (an LZMA block whose
      // stream has no end marker): it ends with the block.
      if (s.error.code === 'truncated') return { end: len, more: false, why: null };
      return { end: null, more: false, why: s.error.message, code: s.error.code };
    }
    if (c === null) {
      if (typeof s.findEnd === 'function' && !Number.isFinite(s.inputEnd)) s.findEnd();
      return { end: Math.min(len, endOf(s)), more: false, why: null };
    }
    return { end: null, more: false, why: null };
  }

  // The header's tables, as makensis lays them out (fileform.h and
  // Source/fileform.cpp): a flags word, BLOCKS_NUM (8) block headers (an
  // offset, 32 or 64 bits, and a count), then the rest of the header up
  // to the first block. Every offset and count is checked against the
  // header's bytes.
  const NB = { PAGES: 0, SECTIONS: 1, ENTRIES: 2, STRINGS: 3, LANGTABLES: 4, CTLCOLORS: 5, BGFONT: 6, DATA: 7 };
  function parseHeader(h) {
    for (const wide of [false, true]) {
      const bs = wide ? 12 : 8;
      const blocks = [];
      for (let i = 0; i < 8; i++) {
        const p = 4 + i * bs;
        const off = u32(h, p), hi = wide ? u32(h, p + 4) : 0, num = i32(h, p + (wide ? 8 : 4));
        blocks.push({ off: hi === 0 ? off : -1, num });
      }
      const hdrSize = 4 + 8 * bs;
      const ok = (i) => blocks[i].off >= hdrSize && blocks[i].off <= h.length && blocks[i].num >= 0;
      if (![NB.PAGES, NB.SECTIONS, NB.ENTRIES, NB.STRINGS, NB.LANGTABLES, NB.CTLCOLORS].every(ok)) continue;
      const o = (i) => blocks[i].off;
      if (!(o(NB.PAGES) <= o(NB.SECTIONS) && o(NB.SECTIONS) <= o(NB.ENTRIES) && o(NB.ENTRIES) <= o(NB.STRINGS)
        && o(NB.STRINGS) <= o(NB.LANGTABLES) && o(NB.LANGTABLES) <= o(NB.CTLCOLORS))) continue;
      const n = (i) => blocks[i].num;
      if (o(NB.PAGES) + 64 * n(NB.PAGES) > o(NB.SECTIONS)) continue;
      if (o(NB.ENTRIES) + 28 * n(NB.ENTRIES) > o(NB.STRINGS)) continue;
      const secBytes = o(NB.ENTRIES) - o(NB.SECTIONS);
      const secSize = n(NB.SECTIONS) > 0 ? secBytes / n(NB.SECTIONS) : 0;
      if (n(NB.SECTIONS) > 0 && !(Number.isInteger(secSize) && secSize >= 24)) continue;
      const langBytes = o(NB.CTLCOLORS) - o(NB.LANGTABLES);
      const langSize = n(NB.LANGTABLES) > 0 ? langBytes / n(NB.LANGTABLES) : 0;
      if (n(NB.LANGTABLES) > 0 && !(Number.isInteger(langSize) && langSize >= 10)) continue;
      // The header's own fields, where the build that wrote it put them:
      // NSIS 2.x to 3.x with the default options write 300 bytes (332 for
      // a 64-bit target) up to the first block.
      const std = o(NB.PAGES) === (wide ? 332 : 300);
      return { h, wide, blocks, hdrSize, std, secSize, langSize, flags: u32(h, 0) };
    }
    return null;
  }

  // ── Strings ────────────────────────────────────────────────────────────
  // Variables by index (Source/build.cpp: $0-$9, $R0-$R9, then the
  // predefined ones); later indexes are the script's own `Var`s, whose
  // names makensis does not keep.
  const VARS = ['CMDLINE', 'INSTDIR', 'OUTDIR', 'EXEDIR', 'LANGUAGE', 'TEMP', 'PLUGINSDIR', 'EXEPATH', 'EXEFILE', 'HWNDPARENT', '_CLICK', '_OUTDIR'];
  function varName(i) {
    if (!(i >= 0)) return '$var?';
    if (i < 10) return '$' + i;
    if (i < 20) return '$R' + (i - 10);
    if (i < 32) return '$' + VARS[i - 20];
    return '$var_' + (i - 32);
  }
  // Shell folders: the two CSIDLs a constant is written with (current
  // user, all users), as Source/build.cpp lists them.
  const SHELL = new Map([
    [0x24 * 256 + 0x24, 'WINDIR'], [0x25 * 256 + 0x25, 'SYSDIR'], [0x02 * 256 + 0x17, 'SMPROGRAMS'], [0x07 * 256 + 0x18, 'SMSTARTUP'],
    [0x10 * 256 + 0x19, 'DESKTOP'], [0x0B * 256 + 0x16, 'STARTMENU'], [0x1A * 256 + 0x1A, 'QUICKLAUNCH'], [0x05 * 256 + 0x2E, 'DOCUMENTS'],
    [0x09 * 256 + 0x09, 'SENDTO'], [0x08 * 256 + 0x08, 'RECENT'], [0x06 * 256 + 0x1F, 'FAVORITES'], [0x0D * 256 + 0x35, 'MUSIC'],
    [0x27 * 256 + 0x36, 'PICTURES'], [0x0E * 256 + 0x37, 'VIDEOS'], [0x13 * 256 + 0x13, 'NETHOOD'], [0x14 * 256 + 0x14, 'FONTS'],
    [0x15 * 256 + 0x2D, 'TEMPLATES'], [0x1A * 256 + 0x23, 'APPDATA'], [0x1C * 256 + 0x23, 'LOCALAPPDATA'], [0x1B * 256 + 0x1B, 'PRINTHOOD'],
    [0x20 * 256 + 0x20, 'INTERNET_CACHE'], [0x21 * 256 + 0x21, 'COOKIES'], [0x22 * 256 + 0x22, 'HISTORY'], [0x28 * 256 + 0x28, 'PROFILE'],
    [0x30 * 256 + 0x2F, 'ADMINTOOLS'], [0x38 * 256 + 0x38, 'RESOURCES'], [0x39 * 256 + 0x39, 'RESOURCES_LOCALIZED'], [0x3B * 256 + 0x3B, 'CDBURN_AREA'],
    [0x1A * 256 + 0x5A, 'USERAPPDATA'], [0x1C * 256 + 0x1C, 'USERLOCALAPPDATA'], [0x15 * 256 + 0x15, 'USERTEMPLATES'], [0x0B * 256 + 0x0B, 'USERSTARTMENU'],
    [0x02 * 256 + 0x02, 'USERSMPROGRAMS'], [0x10 * 256 + 0x10, 'USERDESKTOP'], [0x23 * 256 + 0x23, 'COMMONPROGRAMDATA'], [0x2D * 256 + 0x2D, 'COMMONTEMPLATES'],
    [0x16 * 256 + 0x16, 'COMMONSTARTMENU'], [0x17 * 256 + 0x17, 'COMMONSMPROGRAMS'], [0x19 * 256 + 0x19, 'COMMONDESKTOP'],
  ]);

  // The string decoder of one header (util.c GetNSISString): `unicode`,
  // `codes` (3: NSIS 3's 1..4; 2: NSIS 2's 252..255), the string table and
  // the language table chosen. Returns resolve(ptr, display, sub, max) and
  // the rest. A string is built in one buffer of character codes and comes
  // out flat; at most `max` characters (STRING_CHARS), from at most
  // STRING_WORK characters looked at, language strings included.
  // Thrown out of a walk whose clock ran out.
  const LATE = { late: true };
  function strings(m, budget) {
    const h = m.h;
    const sOff = m.blocks[NB.STRINGS].off, sEnd = m.blocks[NB.LANGTABLES].off;
    const cs = m.unicode ? 2 : 1;
    const nChars = Math.floor((sEnd - sOff) / cs);
    const at = m.unicode ? (i) => u16(h, sOff + 2 * i) : (i) => h[sOff + i];
    const A = m.unicode ? null : ansiTable();
    const LANG = m.codes === 3 ? 1 : 255, SHELLC = m.codes === 3 ? 2 : 254, VAR = m.codes === 3 ? 3 : 253, SKIP = m.codes === 3 ? 4 : 252;
    const isCode = m.codes === 3 ? (c) => c >= 1 && c <= 4 : (c) => c >= 252;
    const memo = [new Map(), new Map()];
    let memoChars = 0;
    const lt = m.lang;
    const langPtr = (id) => (lt && id >= 0 && id < lt.count ? i32(h, lt.off + 10 + 4 * id) : null);
    // The registry value a shell constant with the 0x80 bit names, read
    // as plain text (ProgramFilesDir, CommonFilesDir).
    const plain = (ptr) => {
      let s = '';
      for (let i = ptr; i >= 0 && i < nChars && s.length < 64; i++) { const c = at(i); if (!c) break; s += String.fromCharCode(c); }
      return s;
    };
    const shellName = (cur, all) => {
      if (cur & 0x80) {
        const v = plain(cur & 0x3F);
        const base = v === 'ProgramFilesDir' ? 'PROGRAMFILES' : v === 'CommonFilesDir' ? 'COMMONFILES' : null;
        if (!base) return '$[registry folder ' + JSON.stringify(v) + ']';
        return '$' + base + ((cur & 0x40) ? (m.target64 ? '32' : '64') : '');
      }
      const k = SHELL.get(cur * 256 + all);
      return k ? '$' + k : '$[shell folder 0x' + cur.toString(16) + ',0x' + all.toString(16) + ']';
    };
    // The one string being built: its codes, how many, its cap, the
    // characters it may still look at, and whether it was cut.
    const buf = new Uint16Array(STRING_CHARS + 2);
    let n = 0, max = STRING_CHARS, work = 0, over = false;
    const put = (c) => { if (n < max) buf[n++] = c; else over = true; };
    const puts = (t) => {
      for (let k = 0; k < t.length; k++) {
        if (n >= max) { over = true; return; }
        buf[n++] = t.charCodeAt(k);
      }
    };
    const esc = (c, display) => {
      if (display) {
        if (c === 0x24) return puts('$$');
        if (c === 0x22) return puts('$\\"');
        if (c === 0x0D) return puts('$\\r');
        if (c === 0x0A) return puts('$\\n');
        if (c === 0x09) return puts('$\\t');
      }
      return put(c);
    };
    // `sub`: values of variables to put in (the files walk's $OUTDIR and
    // $_OUTDIR, where they are known).
    function walk(ptr, display, depth, sub) {
      if (ptr < 0) {
        const id = -(ptr + 1);
        const p = langPtr(id);
        if (p === null || depth >= LANG_DEPTH) { puts('$(LSTR_' + id + ')'); return; }
        walk(p, display, depth + 1, sub);
        return;
      }
      if (ptr >= nChars) return;
      let i = ptr;
      const stop = Math.min(nChars, ptr + STRING_SCAN);
      while (i < stop) {
        const c = at(i);
        if (!c) return;
        if (n >= max || work <= 0) { over = true; return; }
        i++;
        work--;
        if (++budget.chars % CLOCK_CHARS === 0 && budget.deadline > 0 && Date.now() > budget.deadline) throw LATE;
        if (isCode(c)) {
          if (c === SKIP) {
            if (i >= stop) break;
            const d = at(i++);
            esc(m.unicode ? d : A[d], display);
            continue;
          }
          let lo, hi;
          if (m.unicode) { if (i >= stop) break; const v = at(i++); lo = v & 0xFF; hi = v >> 8; } else { if (i + 1 >= stop) break; lo = at(i++); hi = at(i++); }
          if (c === SHELLC) { puts(shellName(lo, hi)); continue; }
          const k = ((hi & 0x7F) << 7) | (lo & 0x7F);
          if (c === VAR) puts(sub && sub.has(k) ? sub.get(k) : varName(k));
          else if (c === LANG) {
            if (depth >= LANG_DEPTH) puts('$(LSTR_' + k + ')');
            else walk(-(k + 1), display, depth + 1, sub);
            if (over) return;
          }
          continue;
        }
        esc(m.unicode ? c : A[c], display);
      }
      // A string that runs past what one walk reads of the table.
      if (i >= stop && i < nChars && at(i)) over = true;
    }
    // A string of the table (a language string when `ptr` < 0), at most
    // `cap` characters (STRING_CHARS). Kept for reuse when it is whole and
    // has no variables put in.
    function resolve(ptr, display, sub, cap) {
      budget.strings++;
      const p = ptr | 0, d = !!display;
      const lim = cap > 0 && cap < STRING_CHARS ? cap : STRING_CHARS;
      const s = sub && sub.size ? sub : null;
      const reuse = !s && p >= 0;
      const mm = memo[d ? 1 : 0];
      if (reuse && mm.has(p)) { const v = mm.get(p); return lim < STRING_CHARS ? cut(v, lim) : v; }
      n = 0; max = lim; work = STRING_WORK; over = false;
      walk(p, d, 0, s);
      if (over) buf[n++] = 0x2026;
      const v = fromCodes(buf, n);
      if (reuse && lim === STRING_CHARS && memoChars + v.length + MEMO_ENTRY <= MEMO_CHARS) { mm.set(p, v); memoChars += v.length + MEMO_ENTRY; }
      return v;
    }
    // Whether the string starts with a variable, a folder or a language
    // string (whose value the stub puts in), not with a character.
    const lead = (ptr) => {
      const p = ptr | 0;
      if (p < 0) return true;
      if (p >= nChars) return false;
      const c = at(p);
      return isCode(c) && c !== SKIP;
    };
    // The number the stub reads from the string (util.c strtoiptr, as
    // myatoi): a sign, then decimal, octal after a 0, or hex after 0x,
    // read to the first character that is not a digit of its base, kept
    // to 32 bits. null where the string is not known before that point (a
    // variable, a folder or a language string comes first; a string
    // outside the table; digits past what the stub's buffer holds).
    const NUM_CHARS = 1000;
    function number(ptr) {
      const p = ptr | 0;
      if (p < 0 || p >= nChars) return null;
      let i = p;
      // The next character as the stub sees it, -1 at its NUL, or null
      // where it is not known (a value the stub puts in; past the table).
      const next = () => {
        if (i - p > NUM_CHARS || i >= nChars) return null;
        const c = at(i++);
        if (!c) return -1;
        if (!isCode(c)) return c;
        if (c !== SKIP || i >= nChars) return null;
        return at(i++);
      };
      let c = next();
      let sign = 1, base = 10, top = 0x39;
      if (c === 0x2D) { sign = -1; c = next(); }
      if (c === 0x30) {
        c = next();
        if (c !== null && c >= 0x30 && c <= 0x37) { base = 8; top = 0x37; }
        if (c !== null && (c & ~0x20) === 0x58) { base = 16; c = next(); }
      }
      let v = 0;
      for (;;) {
        if (c === null) return null;
        let d;
        if (c >= 0x30 && c <= top) d = c - 0x30;
        else if (base === 16 && (c & ~0x20) >= 0x41 && (c & ~0x20) <= 0x46) d = (c & 7) + 9;
        else break;
        v = (Math.imul(v, base) + d) >>> 0;
        c = next();
      }
      return (sign * v) | 0;
    }
    // Whether the string is empty (its first character a NUL).
    const empty = (ptr) => { const p = ptr | 0; return p >= 0 && p < nChars && !at(p); };
    return { resolve, lead, number, empty, nChars, langPtr };
  }

  // A guess, where the stub does not say: whether an ANSI table's codes
  // are NSIS 3's (1..4) or NSIS 2's (252..255): a variable or language
  // code is followed by two bytes with their top bits set (CODE_SHORT);
  // the reading whose codes fit more often wins, NSIS 3's on a tie.
  function ansiCodes(h, sOff, sEnd) {
    let n3 = 0, n2 = 0;
    const end = Math.min(sEnd, sOff + 4 * 1024 * 1024);
    for (let i = sOff; i + 2 < end; i++) {
      const c = h[i];
      if (c !== 1 && c !== 3 && c !== 253 && c !== 255) continue;
      if (h[i + 1] >= 0x80 && h[i + 2] >= 0x80) { if (c <= 3) n3++; else n2++; }
    }
    return n2 > n3 ? 2 : 3;
  }

  // What the stub says of its own build, from the PE analyser's parse of
  // its imports (KERNEL32): { unicode: true | false | null, codes: 3 | 2 |
  // null }, null where it does not say. Unicode: it imports CreateFileW
  // and not CreateFileA (the stub opens itself and every file it writes
  // with CreateFile; makensis's Unicode stubs import the W forms of every
  // call that takes a string, its ANSI stubs the A forms). NSIS 3: it
  // imports MoveFileEx (exehead/util.c calls it since 3.0); NSIS 2: it
  // does not, and the name "MoveFileExA" is in the stub's bytes (2.0 to
  // 2.51 look it up with GetProcAddress: util.c, myGetProcAddress). Checked
  // on every stub NSIS 2.46, 2.51, 3.0, 3.04 and 3.11 ship and on Debian's
  // makensis 3.10 (tests/unit/nsis-installer.test.js).
  function stubSays(bytes, fh, pe) {
    const out = { unicode: null, codes: null };
    const imp = pe && Array.isArray(pe.imports) ? pe.imports : null;
    if (!imp) return out;
    const k32 = new Set();
    for (const d of imp) {
      if (!d || !/^kernel32(\.dll)?$/i.test(String(d.dllName || ''))) continue;
      for (const f of Array.isArray(d.functions) ? d.functions : []) if (f && typeof f.name === 'string') k32.add(f.name);
    }
    const w = k32.has('CreateFileW'), a = k32.has('CreateFileA');
    if (w !== a) out.unicode = w;
    if (k32.has('MoveFileExW') || k32.has('MoveFileExA')) out.codes = 3;
    else if (fh > 0 && hasBytes(bytes, 0, Math.min(fh, bytes.length), MOVE_FILE_EX_A)) out.codes = 2;
    return out;
  }
  const MOVE_FILE_EX_A = [0x4D, 0x6F, 0x76, 0x65, 0x46, 0x69, 0x6C, 0x65, 0x45, 0x78, 0x41, 0x00];
  // Whether `pat` lies in [s, e) of `b` (one pass).
  function hasBytes(b, s, e, pat) {
    const last = e - pat.length, c0 = pat[0];
    for (let i = s; i <= last; i++) {
      if (b[i] !== c0) continue;
      let k = 1;
      while (k < pat.length && b[i + k] === pat[k]) k++;
      if (k === pat.length) return true;
    }
    return false;
  }

  // The language table chosen for strings: English (US) if there is one,
  // else the last (the stub's last resort), as the listing reads in.
  function langTable(m) {
    const b = m.blocks[NB.LANGTABLES];
    const out = { off: -1, count: 0, ids: [] };
    if (!(b.num > 0) || !(m.langSize >= 10)) return out;
    let pick = -1;
    const n = Math.min(b.num, 4096);
    for (let i = 0; i < n; i++) {
      const id = u16(m.h, b.off + i * m.langSize);
      out.ids.push(id);
      if (id === 1033 && pick < 0) pick = i;
    }
    if (pick < 0) pick = b.num - 1;
    out.off = b.off + pick * m.langSize;
    out.count = Math.floor((m.langSize - 10) / 4);
    out.chosen = u16(m.h, out.off);
    return out;
  }

  // ── Opcodes ────────────────────────────────────────────────────────────
  // Numbered as fileform.h numbers them in NSIS 2.0 to 3.x's default build
  // (NSIS_CONFIG_LOG off); `log` builds shift those from 63 by one.
  const OPS = [
    'Invalid', 'Return', 'Nop', 'Abort', 'Quit', 'Call', 'DetailPrint', 'Sleep', 'BringToFront', 'SetDetailsView',
    'SetFileAttributes', 'CreateDirectory', 'IfFileExists', 'SetFlag', 'IfFlag', 'GetFlag', 'Rename', 'GetFullPathName', 'SearchPath', 'GetTempFileName',
    'File', 'Delete', 'MessageBox', 'RMDir', 'StrLen', 'StrCpy', 'StrCmp', 'ReadEnvStr', 'IntCmp', 'IntOp',
    'IntFmt', 'PushPop', 'FindWindow', 'SendMessage', 'IsWindow', 'GetDlgItem', 'SetCtlColors', 'LoadAndSetImage', 'CreateFont', 'ShowWindow',
    'ExecShell', 'Exec', 'GetFileTime', 'GetDLLVersion', 'RegisterDLL', 'CreateShortcut', 'CopyFiles', 'Reboot', 'WriteINIStr', 'ReadINIStr',
    'DeleteReg', 'WriteReg', 'ReadReg', 'RegEnum', 'FileClose', 'FileOpen', 'FileWrite', 'FileRead', 'FileSeek', 'FindClose',
    'FindNext', 'FindFirst', 'WriteUninstaller',
  ];
  const AFTER = ['SectionSet', 'InstTypeSet', 'GetOSInfo', 'Reserved', 'LockWindow', 'FileWriteUTF16LE', 'FileReadUTF16LE'];
  function opName(which, m) {
    if (which >= 0 && which < OPS.length) return OPS[which];
    let k = which - OPS.length;
    if (m.log) { if (k === 0) return 'LogSet'; k--; }
    if (k >= 0 && k < AFTER.length && (m.unicode || k < 5)) return AFTER[k];
    return null;
  }
  const FLAGS = ['autoclose', 'all_user_var', 'exec_error', 'abort', 'exec_reboot', 'reboot_called', 'cur_insttype', 'plugin_api_version', 'silent', 'instdir_error', 'rtl', 'errlvl', 'alter_reg_view', 'status_update'];
  const flagName = (i) => (i >= 0 && i < FLAGS.length ? FLAGS[i] : 'flag' + i);
  const ROOTS = { 0: 'SHCTX', 0x80000000: 'HKCR', 0x80000001: 'HKCU', 0x80000002: 'HKLM', 0x80000003: 'HKU', 0x80000004: 'HKPD', 0x80000005: 'HKCC', 0x80000006: 'HKDD' };
  function rootName(v) {
    const x = v >>> 0;
    const base = (x & ~0x60000000) >>> 0;
    const view = (x & 0x60000000) >>> 0;
    const n = Object.prototype.hasOwnProperty.call(ROOTS, base) ? ROOTS[base] : '0x' + x.toString(16);
    return n + (view === 0x40000000 ? '32' : view === 0x20000000 ? '64' : view ? 'ANY' : '');
  }
  const PAGES = ['license', 'components', 'directory', 'instfiles', 'uninstConfirm', 'completed', 'custom'];

  // A path the stub reads as absolute (util.c validpathspec): a drive
  // letter and a colon, or two backslashes. A path that starts with a
  // variable or a folder ($INSTDIR, $TEMP, $SYSDIR, …) is one once the
  // stub has put its value in.
  const absolute = (s, lead) => /^[A-Za-z]:/.test(s) || /^[\\/]{2}/.test(s) || !!lead;
  // A path for the listing of files inside: backslashes as slashes, empty
  // and "." parts dropped (".." kept: the path says where the script
  // writes).
  // Without the separators it ends with (a loop: linear on any run).
  function trimSlashes(s) {
    let e = s.length;
    while (e > 0 && (s.charCodeAt(e - 1) === 0x5C || s.charCodeAt(e - 1) === 0x2F)) e--;
    return s.slice(0, e);
  }
  function memberPath(s) {
    const parts = String(s).split(/[\\/]+/).filter(x => x && x !== '.');
    return parts.length ? parts.join('/') : 'file';
  }

  // ── Control flow ───────────────────────────────────────────────────────
  // Where an instruction's jumps go: its argument (e[k]) holds an address
  // plus one (0: the next instruction; below 0: the address a variable
  // holds). exec.c: Goto (Nop) p0, Call p0, IfFileExists p1 p2, IfFlag p0
  // p1, MessageBox p3 p5, StrCmp p2 p3, IntCmp p2 p3 p4, IsWindow p1 p2.
  const JUMPS = Object.freeze({ 2: [1], 5: [1], 12: [2, 3], 14: [1, 2], 22: [4, 6], 26: [3, 4], 28: [3, 4, 5], 34: [2, 3] });
  // The variables an instruction writes (e[k] holds the index), as exec.c
  // writes var0 / var1; by name for those numbered after WriteUninstaller.
  const WRITES = Object.freeze({
    15: [1], 17: [2], 18: [1], 19: [1], 24: [1], 25: [1], 27: [1], 29: [1], 30: [1], 32: [1], 33: [1], 35: [1], 37: [1],
    38: [1], 41: [2], 42: [1, 2], 43: [1, 2], 49: [1], 52: [1], 53: [1], 55: [1], 57: [2], 58: [2], 60: [1], 61: [1, 2],
  });
  const WRITES_AFTER = Object.freeze({ SectionSet: [2], InstTypeSet: [2], GetOSInfo: [2], FileReadUTF16LE: [2] });
  const OUTDIR = 22, _OUTDIR = 31;
  // The variables the instruction (which `w`, its arguments by `arg(k)`,
  // k 1..6) writes: SetOutPath $OUTDIR, Pop its variable (Push and Exch
  // none), the rest as WRITES says.
  function written(w, arg, m) {
    if (w === 11) return arg(2) ? [OUTDIR] : [];
    if (w === 31) return arg(2) && !arg(3) ? [arg(1)] : [];
    const k = w < OPS.length ? WRITES[w] : WRITES_AFTER[opName(w, m)];
    return k ? k.map(j => arg(j)) : [];
  }
  // A plug-in call: code Loupe does not run, which may set any variable.
  const isPlugin = (w, arg) => w === 44 && arg(3) === 0;
  // Values of $OUTDIR kept (each a resolved path), in characters.
  const OUT_CHARS = 2 * 1024 * 1024;
  // Variables jumps and calls go through whose numbers the walk keeps (more:
  // no folder is known), and the numbers it keeps in all (one a variable an
  // instruction).
  const JUMP_VARS = 8;
  const JUMP_CELLS = 1 << 22;

  // What $OUTDIR and $_OUTDIR hold before each instruction, as far as it is
  // known: a forward walk of the script's control flow, each instruction's
  // state the meet of what reaches it along every path (a value where every
  // path gives the same one, else not known). A section or a function
  // starts with nothing known (sections are chosen at run time; a function
  // is called from anywhere), and so does code no path of these reaches
  // after a Return (a function only a plug-in calls back). SetOutPath and
  // StrCpy set them; any other write, a plug-in call, or a call to a
  // function that may write them (its code, to the next start, writes one,
  // calls a plug-in, jumps out or through a variable, or calls one that
  // may) forgets them.
  // A jump or a call to the address a variable holds (makensis writes
  // GetLabelAddress and GetFunctionAddress as a StrCpy of the number, then
  // Goto $0 or Call $0) goes where that number says, read as the stub reads
  // it (S.number), only where every path to it gives the variable the same
  // number: the walk keeps the numbers of those variables as it keeps
  // $OUTDIR (a StrCpy of a number sets one; any other write, a plug-in call
  // or a call that may write it forgets it). Where a path does not, the
  // jump can land anywhere, and no folder is known (null). Linear: an
  // instruction's state changes at most once a value it holds, plus once
  // when it is first reached. Returns (i) → a Map of the known ones, or
  // null.
  function outFlow(m, S, late) {
    const h = m.h;
    const eOff = m.blocks[NB.ENTRIES].off, nEnt = Math.max(0, m.blocks[NB.ENTRIES].num);
    const op = (i) => i32(h, eOff + 28 * i);
    const argOf = (i) => (k) => i32(h, eOff + 28 * i + 4 * k);
    // The variables jumps and calls go through: jump variable j is bit
    // 1 + j of a mask, bit 0 $OUTDIR and $_OUTDIR.
    const jv = new Map();
    for (let i = 0; i < nEnt; i++) {
      if ((i & 4095) === 0 && late()) throw LATE;
      const js = JUMPS[op(i)];
      if (!js) continue;
      for (const k of js) {
        const t = i32(h, eOff + 28 * i + 4 * k);
        if (t >= 0 || jv.has(-t - 1)) continue;
        if (jv.size >= JUMP_VARS) return null;
        jv.set(-t - 1, jv.size);
      }
    }
    const nV = jv.size;
    if (nV * nEnt > JUMP_CELLS) return null;
    const ALL = (2 << nV) - 1;
    const maskOf = (vars) => {
      let r = 0;
      for (const x of vars) {
        if (x === OUTDIR || x === _OUTDIR) r |= 1;
        if (jv.has(x)) r |= 2 << jv.get(x);
      }
      return r;
    };
    // Where sections and functions start.
    const start = new Uint8Array(nEnt);
    const mark = (t) => { if (t >= 0 && t < nEnt) start[t] = 1; };
    const sb = m.blocks[NB.SECTIONS];
    for (let k = 0; k < sb.num; k++) {
      if ((k & 4095) === 0 && late()) throw LATE;
      mark(i32(h, sb.off + k * m.secSize + 12));
    }
    if (m.std) { const base = (m.wide ? 4 + 96 : 4 + 64) + 40; for (let k = 0; k < 10; k++) mark(i32(h, base + 4 * k)); }
    const pb = m.blocks[NB.PAGES];
    for (let k = 0; k < pb.num; k++) {
      if ((k & 4095) === 0 && late()) throw LATE;
      for (const o of [8, 12, 16]) mark(i32(h, pb.off + 64 * k + o));
    }
    for (let i = 0; i < nEnt; i++) {
      if ((i & 4095) === 0 && late()) throw LATE;
      const t = i32(h, eOff + 28 * i + 4);
      if (op(i) === 5 && t > 0) mark(t - 1);
    }
    // Each start's range (to the next start), and what the function there
    // may write (a mask).
    const from = new Int32Array(nEnt);
    let cur = -1;
    for (let i = 0; i < nEnt; i++) { if (start[i]) cur = i; from[i] = cur; }
    const dirty = new Int32Array(nEnt);
    const calls = [];          // [callee start, caller start] pairs
    for (let i = 0; i < nEnt; i++) {
      if ((i & 4095) === 0 && late()) throw LATE;
      const w = op(i), arg = argOf(i), f = from[i];
      if (f < 0) continue;
      // Code that runs on into the next start (a label a Call names in
      // the middle of a function): what runs there is this one's too.
      if (i + 1 < nEnt && start[i + 1] && !(w === 1 || w === 3 || w === 4 || w === 47 || (w === 2 && arg(1) !== 0))) calls.push(i + 1, f);
      if (isPlugin(w, arg)) { dirty[f] = ALL; continue; }
      dirty[f] |= maskOf(written(w, arg, m));
      const js = JUMPS[w];
      if (!js) continue;
      if (w === 5) {
        const t = arg(1);
        if (t > 0 && t - 1 < nEnt) calls.push(t - 1, f);
        else dirty[f] = ALL;
        continue;
      }
      for (const k of js) {
        const t = arg(k);
        // Through a variable: anywhere; past the script: nowhere.
        if (t < 0 || (t > 0 && t - 1 < nEnt && from[t - 1] !== f)) dirty[f] = ALL;
      }
    }
    // A caller of one that may write may write it too.
    const nCalls = calls.length >> 1;
    const head = new Int32Array(nEnt).fill(-1), next = new Int32Array(nCalls);
    for (let c = 0; c < nCalls; c++) { const g = calls[2 * c]; next[c] = head[g]; head[g] = c; }
    const work = [];
    for (let i = 0; i < nEnt; i++) if (dirty[i]) work.push(i);
    let pops = 0;
    while (work.length) {
      if ((++pops & 4095) === 0 && late()) throw LATE;
      const g = work.pop();
      for (let c = head[g]; c >= 0; c = next[c]) {
        const f = calls[2 * c + 1], d = dirty[f] | dirty[g];
        if (d !== dirty[f]) { dirty[f] = d; work.push(f); }
      }
    }
    // The walk. A, B: $OUTDIR's and $_OUTDIR's value (-2: not reached; -1:
    // not known; else a value's index); K: the jump variables known (a
    // mask), J their numbers.
    const vals = [], ids = new Map();
    let held = 0;
    const intern = (v) => {
      if (ids.has(v)) return ids.get(v);
      if (held + v.length > OUT_CHARS) return -1;
      held += v.length;
      ids.set(v, vals.length);
      vals.push(v);
      return vals.length - 1;
    };
    const A = new Int32Array(nEnt).fill(-2), B = new Int32Array(nEnt).fill(-2);
    const K = new Int32Array(nEnt), J = new Int32Array(nV * nEnt), cv = new Int32Array(Math.max(1, nV));
    const inQ = new Uint8Array(nEnt), Q = new Int32Array(Math.max(1, nEnt));
    let qh = 0, qt = 0, qn = 0;
    // What reaches t: $OUTDIR a, $_OUTDIR b, the jump variables known k
    // with their numbers in cv.
    const meet = (t, a, b, k) => {
      if (!(t >= 0 && t < nEnt)) return;
      const o = t * nV;
      if (A[t] === -2) {
        A[t] = a; B[t] = b; K[t] = k;
        for (let j = 0; j < nV; j++) J[o + j] = cv[j];
      } else {
        const na = A[t] === a ? a : -1, nb = B[t] === b ? b : -1;
        let nk = K[t] & k;
        for (let j = 0; j < nV; j++) if ((nk & (2 << j)) && J[o + j] !== cv[j]) nk &= ~(2 << j);
        if (na === A[t] && nb === B[t] && nk === K[t]) return;
        A[t] = na; B[t] = nb; K[t] = nk;
      }
      if (!inQ[t]) { inQ[t] = 1; Q[qt] = t; qt = (qt + 1) % Q.length; qn++; }
    };
    const known = (a, b) => {
      const s0 = new Map();
      if (a >= 0) s0.set(OUTDIR, vals[a]);
      if (b >= 0) s0.set(_OUTDIR, vals[b]);
      return s0;
    };
    // The number jump variable x holds before the instruction (k, cv), or
    // null where a path gives it another or none.
    const num = (x, k) => { const j = jv.get(x); return (k & (2 << j)) ? cv[j] : null; };
    // Runs the walk to its end; false where a jump goes through a variable
    // whose number is not known.
    const run = () => {
      while (qn) {
        if ((++pops & 4095) === 0 && late()) throw LATE;
        const i = Q[qh]; qh = (qh + 1) % Q.length; qn--; inQ[i] = 0;
        let a = A[i], b = B[i], k = K[i];
        for (let j = 0; j < nV; j++) cv[j] = J[i * nV + j];
        const w = op(i), arg = argOf(i);
        if (isPlugin(w, arg)) { meet(i + 1, -1, -1, 0); continue; }
        if (w === 11 && arg(2)) a = intern(S.resolve(arg(1), false, known(a, b), PATH_CHARS));
        else if (w === 25 && (arg(1) === OUTDIR || arg(1) === _OUTDIR)) {
          const v = !arg(3) && !arg(4) ? intern(S.resolve(arg(2), false, known(a, b), PATH_CHARS)) : -1;
          if (arg(1) === OUTDIR) a = v; else b = v;
        }
        for (const x of written(w, arg, m)) {
          if (!(w === 11 || w === 25)) { if (x === OUTDIR) a = -1; if (x === _OUTDIR) b = -1; }
          if (!jv.has(x)) continue;
          const j = jv.get(x);
          // A StrCpy of the whole string (its length empty, its start 0).
          const n = w === 25 && S.empty(arg(3)) && S.number(arg(4)) === 0 ? S.number(arg(2)) : null;
          if (n === null) k &= ~(2 << j);
          else { k |= 2 << j; cv[j] = n; }
        }
        // Where control goes next.
        if (w === 1 || w === 3 || w === 4 || w === 47) continue;
        if (w === 5) {
          const t = arg(1);
          if (t < 0) {
            const n = num(-t - 1, k);
            if (n === null) return false;
            // The stub calls address n - 1: none below 0 (nothing runs);
            // the code there starts as a function does.
            if (n - 1 < 0) { meet(i + 1, a, b, k); continue; }
            meet(n - 1, -1, -1, 0);
            meet(i + 1, -1, -1, 0);
            continue;
          }
          const d = t > 0 && t - 1 < nEnt ? dirty[t - 1] : ALL;
          if (d & 1) { a = -1; b = -1; }
          meet(i + 1, a, b, k & ~d);
          continue;
        }
        const js = JUMPS[w];
        if (js) {
          for (const kk of js) {
            const t = arg(kk);
            if (t > 0) meet(t - 1, a, b, k);
            else if (t < 0) {
              const n = num(-t - 1, k);
              if (n === null) return false;
              // 0: the next instruction; below: none (the stub's run of
              // code ends there); past the script: none.
              meet(n === 0 ? i + 1 : n - 1, a, b, k);
            }
          }
          // A Goto does not go on.
          if (w === 2 && arg(1) !== 0) continue;
        }
        meet(i + 1, a, b, k);
      }
      return true;
    };
    for (let i = 0; i < nEnt; i++) if (start[i]) meet(i, -1, -1, 0);
    if (!run()) return null;
    // Code after a Return that no path reached: a function only a plug-in
    // calls back, or none.
    for (let i = 0; i < nEnt; i++) if (A[i] === -2 && (i === 0 || op(i - 1) === 1)) meet(i, -1, -1, 0);
    if (!run()) return null;
    return (i) => (i >= 0 && i < nEnt ? known(A[i], B[i]) : new Map());
  }

  // ── The script walk ────────────────────────────────────────────────────
  // One pass over the entries for the files it writes (File,
  // WriteUninstaller, binary registry data), under the files' clock. A
  // file's folder is $OUTDIR as far as it is known (`outFlow`); where it is
  // not, the file is listed under "$OUTDIR". Names are kept to
  // PATH_CHARS, NAME_CHARS in all; at most `keepMax` files.
  function walkScript(m, S, deadline, keepMax) {
    const h = m.h;
    const eOff = m.blocks[NB.ENTRIES].off, nEnt = m.blocks[NB.ENTRIES].num;
    const ent = (i) => {
      const p = eOff + 28 * i;
      return [i32(h, p), i32(h, p + 4), i32(h, p + 8), i32(h, p + 12), i32(h, p + 16), i32(h, p + 20), i32(h, p + 24)];
    };
    const late = () => deadline > 0 && Date.now() > deadline;
    const files = [];
    const stops = [];
    const seen = new Set();
    let dupes = 0, kept = 0, named = 0, held = false;
    const add = (f) => {
      f.name = cut(f.name, PATH_CHARS);
      const k = f.kind + '\u0000' + f.name + '\u0000' + f.data;
      if (seen.has(k)) { dupes++; return; }
      named++;
      if (files.length >= keepMax) return;
      if (kept + 2 * f.name.length > NAME_CHARS) { held = true; return; }
      kept += 2 * f.name.length;
      seen.add(k);
      files.push(f);
    };
    let i = 0;
    const timedOut = () => stops.push('the script was walked for the files it writes only to instruction ' + fmt(i) + ' of ' + fmt(nEnt) + ' (out of time)');
    const none = new Map();
    try {
      const at = outFlow(m, S, late) || (() => none);
      for (; i < nEnt; i++) {
        if ((i & 63) === 0 && late()) { timedOut(); break; }
        const e = ent(i);
        const w = e[0];
        if (w === 20) {
          const known = at(i);
          const name = S.resolve(e[2], false, null, PATH_CHARS);
          const full = absolute(name, S.lead(e[2])) ? S.resolve(e[2], false, known, PATH_CHARS)
            : flat(trimSlashes(known.has(OUTDIR) ? known.get(OUTDIR) : '$OUTDIR') + '\\' + name);
          add({ kind: 'file', entry: i, name: full, data: e[3] >>> 0 });
        } else if (w === 62) {
          const known = at(i);
          const name = S.resolve(e[1], false, known, PATH_CHARS);
          const full = absolute(name, S.lead(e[1])) ? name : S.resolve(e[4], false, known, PATH_CHARS);
          add({ kind: 'uninstaller', entry: i, name: full, data: e[2] >>> 0, icon: e[3] });
        } else if (w === 51 && e[5] === 3) {
          add({ kind: 'regbin', entry: i, name: flat('[registry data]\\' + rootName(e[1]) + '\\' + S.resolve(e[2], false, null, PATH_CHARS) + '\\' + S.resolve(e[3], false, null, PATH_CHARS)), data: e[4] >>> 0 });
        }
      }
    } catch (err) {
      if (err !== LATE) throw err;
      timedOut();
    }
    if (held) stops.push('file names past the ' + fmt(NAME_CHARS / 2) + ' characters Loupe keeps of them are counted, not listed');
    return { files, walked: i, stops, dupes, named, timed: i < nEnt, held, nEnt };
  }

  // The listing: pages, sections and functions marked where their code
  // starts, each instruction on a line with its index and its strings.
  // Marks are indexes (a function's kind at its address; the sections
  // starting at each address, linked), named when written.
  function listing(m, S, deadline, facts) {
    const h = m.h;
    const maxChars = lim('NSIS_SCRIPT_CHARS', 8 * 1024 * 1024);
    const chunks = [];
    let lines = [];
    let chars = 0, cut0 = false, timed = false, stopAt = -1;
    const flush = () => { if (lines.length) { chunks.push(lines.join('\n')); lines = []; } };
    const add = (s) => {
      if (cut0) return;
      if (chars + s.length + 1 > maxChars) { cut0 = true; return; }
      lines.push(s);
      chars += s.length + 1;
      if (lines.length >= LINES_FLAT) flush();
    };
    const late = () => deadline > 0 && Date.now() > deadline;
    const q = (ptr) => '"' + S.resolve(ptr, true) + '"';
    const eOff = m.blocks[NB.ENTRIES].off, nEnt = Math.max(0, m.blocks[NB.ENTRIES].num);
    const ent = (i) => { const p = eOff + 28 * i; return [i32(h, p), i32(h, p + 4), i32(h, p + 8), i32(h, p + 12), i32(h, p + 16), i32(h, p + 20), i32(h, p + 24)]; };
    // A function's start: 1..10 a callback, 16 + 3k + j page k's (pre or
    // create, show, leave), -1 a Call's target. The first to name it wins.
    const fnAt = new Int32Array(nEnt);
    let nFn = 0;
    const fn = (addr, code) => { if (addr >= 0 && addr < nEnt && fnAt[addr] === 0) { fnAt[addr] = code; nFn++; } };
    const pre = m.uninst ? 'un.' : '';
    const CB = ['.onInit', '.onInstSuccess', '.onInstFailed', '.onUserAbort', '.onGUIInit', '.onGUIEnd', '.onMouseOverSection', '.onVerifyInstDir', '.onSelChange', '.onRebootFailed'];
    const pb = m.blocks[NB.PAGES];
    const pageKind = (k) => { const wp = i32(h, pb.off + 64 * k + 4); return wp >= 0 && wp < PAGES.length ? PAGES[wp] : 'page' + wp; };
    const fnl = (addr) => {
      if (!(addr >= 0 && addr < nEnt)) return null;
      const c = fnAt[addr];
      if (c === 0) return null;
      if (c < 0) return pre + 'func_' + addr;
      if (c <= 10) return m.uninst ? CB[c - 1].replace('.on', 'un.on') : CB[c - 1];
      const k = Math.floor((c - 16) / 3), j = (c - 16) % 3;
      return pre + 'page_' + k + (j === 0 ? (pageKind(k) === 'custom' ? '_create' : '_pre') : j === 1 ? '_show' : '_leave');
    };
    // The sections that start at each instruction, linked.
    const sb = m.blocks[NB.SECTIONS];
    const secHead = new Int32Array(nEnt).fill(-1);
    const secNext = new Int32Array(Math.max(0, sb.num));
    try {
      if (m.std) {
        const base = (m.wide ? 4 + 96 : 4 + 64) + 40;
        for (let k = 0; k < CB.length; k++) fn(i32(h, base + 4 * k), k + 1);
      }
      for (let k = sb.num - 1; k >= 0; k--) {
        if ((k & 4095) === 0 && late()) throw LATE;
        const p = sb.off + k * m.secSize;
        const flags = i32(h, p + 8), code = i32(h, p + 12);
        // A section group's start and end hold no code of their own.
        if ((flags & 6) || !(code >= 0 && code < nEnt)) continue;
        secNext[k] = secHead[code];
        secHead[code] = k;
      }
      for (let k = 0; k < pb.num; k++) {
        if ((k & 4095) === 0 && late()) throw LATE;
        for (let j = 0; j < 3; j++) fn(i32(h, pb.off + 64 * k + 8 + 4 * j), 16 + 3 * k + j);
      }
      for (let i = 0; i < nEnt; i++) {
        if ((i & 4095) === 0 && late()) throw LATE;
        const p = eOff + 28 * i;
        if (i32(h, p) === 5 && i32(h, p + 4) > 0) fn(i32(h, p + 4) - 1, -1);
      }
    } catch (err) {
      if (err !== LATE) throw err;
      timed = true;
    }
    facts.sections = sb.num;
    facts.pages = [];
    for (let k = 0; k < Math.min(pb.num, 64); k++) facts.pages.push(pageKind(k));
    facts.functions = nFn;
    const stub = m.said;
    add('; NSIS ' + (m.codes === 3 ? '3' : '2') + ' ' + (m.uninst ? 'uninstaller' : 'installer') + ' script, as Loupe lists it from the compiled header');
    add('; ' + (m.unicode ? 'Unicode' : 'ANSI') + ' strings' + (m.target64 ? ', 64-bit target' : '') + '; ' + fmt(pb.num) + ' pages, ' + fmt(sb.num) + ' sections, ' + fmt(nFn) + ' functions, ' + fmt(nEnt) + ' instructions');
    add('; Strings read as ' + (m.unicode ? 'Unicode' : 'ANSI') + ' with NSIS ' + m.codes + '\'s codes: ' + (stub && stub.unicode !== null && stub.codes !== null ? 'as its stub is built (its imports)' : 'a guess from the data where its stub does not say'));
    add('; Strings are shown resolved: $NAME a variable or folder, $$ a literal "$"; user variables are $var_N (their names are not kept)');
    let inFn = false;
    let i = 0;
    try {
      if (timed) throw LATE;
      if (m.std) {
        const base = (m.wide ? 4 + 96 : 4 + 64);
        const idir = i32(h, base + 40 + 40 + 132);
        if (idir) add('InstallDir ' + q(idir));
        const rk = i32(h, base), rkey = i32(h, base + 4), rval = i32(h, base + 8);
        if (rkey) add('InstallDirRegKey ' + rootName(rk) + ' ' + q(rkey) + ' ' + q(rval));
      }
      add('Name ' + q(-3));
      for (let k = 0; k < pb.num; k++) {
        if ((k & 63) === 0 && late()) throw LATE;
        if (cut0) break;
        const fns = [8, 12, 16].map(o => fnl(i32(h, pb.off + 64 * k + o))).filter(Boolean);
        add((m.uninst ? 'UninstPage ' : 'Page ') + pageKind(k) + fns.map(x => ' ' + x).join(''));
      }
      add('');
      for (; i < nEnt; i++) {
        if ((i & 63) === 0 && late()) { timed = true; break; }
        if (cut0) break;
        const f = fnl(i);
        let ns = 0;
        if (f) { add(''); add('Function ' + f); }
        for (let k = secHead[i]; k >= 0; k = secNext[k]) {
          if (ns++ >= MARKS_AT) continue;
          const p = sb.off + k * m.secSize;
          const size = i32(h, p + 16);
          add('');
          add('Section "' + S.resolve(i32(h, p), true, null, MARK_CHARS) + '"' + (size > 0 ? ' ; ' + fmt(size) + ' instructions' : ''));
        }
        if (ns > MARKS_AT) add('; … ' + fmt(ns - MARKS_AT) + ' more sections start here');
        if (f || ns) inFn = !!f;
        const e = ent(i);
        add('  ' + i + ': ' + line(e, m, S, q, fnl, facts));
        // A plug-in call's arguments are the Pushes right before it.
        if (e[0] === 31 && !e[2] && !e[3]) { if (facts._pushes.length < 64) facts._pushes.push(e[1]); }
        else facts._pushes.length = 0;
        if (e[0] === 1 && inFn) { add('FunctionEnd'); inFn = false; }
      }
    } catch (err) {
      if (err !== LATE) throw err;
      timed = true;
    }
    if (timed || cut0) stopAt = i;
    flush();
    if (timed) chunks.push('; … the listing stopped here, at instruction ' + fmt(i) + ' of ' + fmt(nEnt) + ': out of time (the clock of the script walks of this load)');
    if (cut0) chunks.push('; … the listing stopped here, at instruction ' + fmt(i) + ' of ' + fmt(nEnt) + ': over the ' + fmt(maxChars) + ' characters Loupe writes');
    return { text: chunks.join('\n') + '\n', cut: cut0, timed, stopAt, nEnt };
  }

  // One instruction as a line. `facts` collects the calls that matter.
  function line(e, m, S, q, fnl, facts) {
    const [w, a, b, c, d, x, y] = e;
    const name = opName(w, m);
    const v = varName;
    // A jump: to the next instruction, to an index, or to where a
    // variable says.
    const jmp = (t) => (t === 0 ? 'next' : t > 0 ? '@' + (t - 1) : v(-t - 1));
    // A row of the calls that matter: each value kept to VALUE_CHARS, at
    // most FACT_ROWS a list and FACT_CHARS in all; the counts are exact.
    const keep = (k, row) => {
      const l = facts.calls[k] || (facts.calls[k] = { n: 0, rows: [] });
      l.n++;
      if (l.rows.length >= FACT_ROWS || facts.chars >= FACT_CHARS) return;
      const r = row.map(v => cut(v, VALUE_CHARS));
      for (const v of r) facts.chars += v.length;
      l.rows.push(r);
    };
    const str = (p) => S.resolve(p, false, null, VALUE_CHARS);
    switch (name) {
      case null: return 'Invalid opcode ' + w + ' [' + [a, b, c, d, x, y].join(', ') + ']';
      case 'Invalid': return 'Invalid opcode 0';
      case 'Return': return 'Return';
      case 'Nop': return a ? 'Goto ' + jmp(a) : 'Nop';
      case 'Abort': return 'Abort ' + q(a);
      case 'Quit': return 'Quit';
      case 'Call': { const t = a - 1; return 'Call ' + (a > 0 ? (fnl(t) || '@' + t) : a < 0 ? v(-a - 1) : '?'); }
      case 'DetailPrint': return 'DetailPrint ' + q(a);
      case 'Sleep': return 'Sleep ' + q(a);
      case 'SetDetailsView': return 'SetDetailsView ' + a + ' ' + b;
      case 'SetFileAttributes': return 'SetFileAttributes ' + q(a) + ' 0x' + (b >>> 0).toString(16);
      case 'CreateDirectory': return (b ? 'SetOutPath ' : 'CreateDirectory ') + q(a);
      case 'IfFileExists': return 'IfFileExists ' + q(a) + ' ' + jmp(b) + ' ' + jmp(c);
      case 'SetFlag': return 'SetFlag ' + flagName(a) + ' ' + q(b);
      case 'IfFlag': return 'IfFlag ' + flagName(c) + ' ' + jmp(a) + ' ' + jmp(b);
      case 'GetFlag': return 'GetFlag ' + v(a) + ' ' + flagName(b);
      case 'Rename': keep('rename', [str(a), str(b)]); return 'Rename' + (c ? ' /REBOOTOK' : '') + ' ' + q(a) + ' ' + q(b);
      case 'GetFullPathName': return 'GetFullPathName' + (c ? '' : ' /SHORT') + ' ' + v(b) + ' ' + q(a);
      case 'SearchPath': return 'SearchPath ' + v(a) + ' ' + q(b);
      case 'GetTempFileName': return 'GetTempFileName ' + v(a) + ' ' + q(b);
      case 'File': keep('file', [str(b), 'data at ' + fmt(c >>> 0)]); return 'File ' + q(b) + ' ; data at ' + fmt(c >>> 0);
      case 'Delete': keep('delete', [str(a)]); return 'Delete' + (b & 4 ? ' /REBOOTOK' : '') + ' ' + q(a);
      case 'MessageBox': keep('messagebox', [str(b)]); return 'MessageBox 0x' + (a >>> 0).toString(16) + ' ' + q(b);
      case 'RMDir': keep('delete', [str(a) + (b & 2 ? ' (recursive)' : '')]); return 'RMDir' + (b & 2 ? ' /r' : '') + (b & 4 ? ' /REBOOTOK' : '') + ' ' + q(a);
      case 'StrLen': return 'StrLen ' + v(a) + ' ' + q(b);
      case 'StrCpy': return 'StrCpy ' + v(a) + ' ' + q(b) + (c || d ? ' ' + q(c) + (d ? ' ' + q(d) : '') : '');
      case 'StrCmp': return (x ? 'StrCmpS ' : 'StrCmp ') + q(a) + ' ' + q(b) + ' ' + jmp(c) + ' ' + jmp(d);
      case 'ReadEnvStr': return (c ? 'ReadEnvStr ' : 'ExpandEnvStrings ') + v(a) + ' ' + q(b);
      case 'IntCmp': return (y & 1 ? 'IntCmpU ' : 'IntCmp ') + q(a) + ' ' + q(b) + ' ' + jmp(c) + ' ' + jmp(d) + ' ' + jmp(x);
      case 'IntOp': return 'IntOp ' + v(a) + ' ' + q(b) + ' ' + (['+', '-', '*', '/', '|', '&', '^', '~', '||', '&&', '%', '<<', '>>', '>>>'][d] || 'op' + d) + ' ' + q(c);
      case 'IntFmt': return 'IntFmt ' + v(a) + ' ' + q(b) + ' ' + q(c);
      case 'PushPop': return c ? 'Exch ' + (c > 0 ? c : '') : b ? 'Pop ' + v(a) : 'Push ' + q(a);
      case 'FindWindow': return 'FindWindow ' + v(a) + ' ' + q(b) + ' ' + q(c) + ' ' + q(d) + ' ' + q(x);
      case 'SendMessage': return 'SendMessage ' + q(b) + ' ' + q(c) + ' ' + q(d) + ' ' + q(x) + (a >= 0 ? ' ' + v(a) : '');
      case 'IsWindow': return 'IsWindow ' + q(a) + ' ' + jmp(b) + ' ' + jmp(c);
      case 'GetDlgItem': return 'GetDlgItem ' + v(a) + ' ' + q(b) + ' ' + q(c);
      case 'SetCtlColors': return 'SetCtlColors ' + q(a);
      case 'LoadAndSetImage': return 'SetBrandingImage ' + q(b);
      case 'CreateFont': return 'CreateFont ' + v(a) + ' ' + q(b) + ' ' + q(c) + ' ' + q(d);
      case 'ShowWindow': return 'ShowWindow ' + q(a) + ' ' + q(b);
      case 'ExecShell': keep('exec', ['ExecShell', str(b), str(c), str(a)]); return 'ExecShell ' + q(a) + ' ' + q(b) + ' ' + q(c);
      case 'Exec': keep('exec', [c ? 'ExecWait' : 'Exec', str(a), '', '']); return (c ? 'ExecWait ' : 'Exec ') + q(a) + (c && b >= 0 ? ' ' + v(b) : '');
      case 'GetFileTime': return 'GetFileTime ' + q(c) + ' ' + v(a) + ' ' + v(b);
      case 'GetDLLVersion': return 'GetDLLVersion ' + q(c) + ' ' + v(a) + ' ' + v(b);
      case 'RegisterDLL': {
        if (c === 0) {
          const dll = str(a);
          const fname = str(b);
          // Its arguments: the Pushes right before it, last pushed first.
          const args = facts._pushes.map(p => S.resolve(p, false, null, VALUE_CHARS)).reverse();
          const shown = facts._pushes.map(p => '"' + S.resolve(p, true) + '"').reverse();
          const base = dll.replace(/^.*[\\/]/, '').replace(/\.dll$/i, '');
          keep('plugin', [base + '::' + fname, args.join(' ')]);
          if (/^system$/i.test(base) && /^call$/i.test(fname) && args.length) keep('system', [args[0]]);
          return 'CallPlugin ' + q(a) + ' ' + q(b) + ' ; ' + base + '::' + fname + (shown.length ? ' ' + shown.join(' ') : '');
        }
        keep('regdll', [str(a), str(b)]);
        return 'RegDLL ' + q(a) + ' ' + q(b);
      }
      case 'CreateShortcut': keep('shortcut', [str(a), str(b), str(c)]); return 'CreateShortcut ' + q(a) + ' ' + q(b) + ' ' + q(c) + ' ' + q(d);
      case 'CopyFiles': keep('copy', [str(a), str(b)]); return 'CopyFiles ' + q(a) + ' ' + q(b);
      case 'Reboot': return 'Reboot';
      case 'WriteINIStr': keep('ini', [str(d), str(a), str(b), str(c)]); return 'WriteINIStr ' + q(d) + ' ' + q(a) + ' ' + q(b) + ' ' + q(c);
      case 'ReadINIStr': return 'ReadINIStr ' + v(a) + ' ' + q(d) + ' ' + q(b) + ' ' + q(c);
      case 'DeleteReg': keep('regdel', [rootName(b) + '\\' + str(c), x ? '(key)' : str(d)]); return (x ? 'DeleteRegKey ' + rootName(b) + ' ' + q(c) : 'DeleteRegValue ' + rootName(b) + ' ' + q(c) + ' ' + q(d));
      case 'WriteReg': {
        // Its type and the value's (REG_SZ 1, REG_EXPAND_SZ 2, REG_BINARY
        // 3, REG_DWORD 4, REG_MULTI_SZ 7, REG_NONE 0).
        const kind = x === 1 ? (y === 2 ? 'WriteRegExpandStr' : 'WriteRegStr') : x === 4 ? 'WriteRegDWORD' : x === 3 ? (y === 7 ? 'WriteRegMultiStr' : y === 0 ? 'WriteRegNone' : 'WriteRegBin') : 'WriteReg' + x;
        const val = x === 3 ? 'data at ' + fmt(d >>> 0) : str(d);
        keep('registry', [kind, rootName(a) + '\\' + str(b), str(c), val]);
        return kind + ' ' + rootName(a) + ' ' + q(b) + ' ' + q(c) + ' ' + (x === 3 ? '; data at ' + fmt(d >>> 0) : q(d));
      }
      case 'ReadReg': return (x ? 'ReadRegDWORD ' : 'ReadRegStr ') + v(a) + ' ' + rootName(b) + ' ' + q(c) + ' ' + q(d);
      case 'RegEnum': return (x ? 'EnumRegKey ' : 'EnumRegValue ') + v(a) + ' ' + rootName(b) + ' ' + q(c) + ' ' + q(d);
      case 'FileClose': return 'FileClose ' + v(a);
      case 'FileOpen': keep('fileopen', [str(d)]); return 'FileOpen ' + v(a) + ' ' + q(d) + ' 0x' + (b >>> 0).toString(16);
      case 'FileWrite': return (c ? 'FileWriteByte ' : 'FileWrite ') + v(a) + ' ' + q(b);
      case 'FileRead': return (d ? 'FileReadByte ' : 'FileRead ') + v(a) + ' ' + v(b);
      case 'FileSeek': return 'FileSeek ' + v(a) + ' ' + q(c);
      case 'FindClose': return 'FindClose ' + v(a);
      case 'FindNext': return 'FindNext ' + v(b) + ' ' + v(a);
      case 'FindFirst': return 'FindFirst ' + v(b) + ' ' + v(a) + ' ' + q(c);
      case 'WriteUninstaller': keep('uninstaller', [str(a)]); return 'WriteUninstaller ' + q(a) + ' ; data at ' + fmt(b >>> 0);
      case 'LogSet': return a ? 'LogSet ' + b : 'LogText ' + q(b);
      case 'SectionSet': return 'SectionSet ' + q(a) + ' ' + c + ' ' + q(b);
      case 'InstTypeSet': return 'InstTypeSet ' + q(a) + ' ' + q(b);
      case 'GetOSInfo': return 'GetOSInfo ' + d + ' ' + v(b);
      case 'LockWindow': return 'LockWindow ' + (a ? 'on' : 'off');
      case 'FileWriteUTF16LE': return 'FileWriteUTF16LE ' + v(a) + ' ' + q(b);
      case 'FileReadUTF16LE': return 'FileReadUTF16LE ' + v(a) + ' ' + v(b);
      default: return name + ' [' + [a, b, c, d, x, y].join(', ') + ']';
    }
  }

  // ── Reading the data block ─────────────────────────────────────────────
  const yieldNow = () => new Promise((r) => { if (typeof setTimeout === 'function') setTimeout(r, 0); else r(); });
  // One read at a time, every installer together.
  let queue = Promise.resolve();
  function serial(fn) {
    const p = queue.then(fn, fn);
    queue = p.then(() => undefined, () => undefined);
    return p;
  }
  // Kept solid decoders, oldest first.
  const live = [];

  // What each stop says on the program: one row per kind.
  const SAID = Object.freeze({
    unreadable: ['a file in the NSIS installer did not unpack: its data is damaged', 'medium'],
    cut: ['a file in the NSIS installer is cut short: its data is damaged or ends early; Loupe analysed the part that came out', 'medium'],
    limit: ['the NSIS installer was unpacked only in part', 'info'],
    slack: ['the NSIS installer\'s data holds bytes no file it names is read from: Loupe did not analyse them', 'medium'],
    damage: ['the NSIS installer\'s compressed data is damaged or ends early', 'medium'],
    unchecked: ['the NSIS installer\'s compressed data was not read to its end: whether bytes no file is read from lie in it is not known', 'info'],
    unread: ['the NSIS installer\'s data holds data no instruction reads: Loupe did not analyse it', 'info'],
  });

  // The uninstaller's icon data as it comes (exec.c EW_WRITEUNINSTALLER):
  // records of a size, an offset and that many bytes, copied over the stub
  // (`pre`, the program up to its firstheader), while the first byte of a
  // record is not zero (the stub's `while (*seeker)`). A record the stub
  // could not copy inside its header is passed over unkept; one that fits
  // is held until whole (at most the stub's size), then copied. Nothing
  // else of the icon data is kept.
  function iconPatcher(pre) {
    const hd = new Uint8Array(8);
    let st = 0;                 // 0: a record's header, 1: its bytes, 2: done
    let hn = 0, size = 0, at = 0, got = 0, rec = null;
    const feed = (c) => {
      let k = 0;
      while (k < c.length && st !== 2) {
        if (st === 0) {
          if (hn === 0 && c[k] === 0) { st = 2; break; }
          hd[hn++] = c[k++];
          if (hn < 8) continue;
          size = (hd[0] | (hd[1] << 8) | (hd[2] << 16) | (hd[3] << 24)) >>> 0;
          at = (hd[4] | (hd[5] << 8) | (hd[6] << 16) | (hd[7] << 24)) >>> 0;
          hn = 0; got = 0;
          rec = at + size <= pre.length ? new Uint8Array(size) : null;
          st = 1;
          if (size === 0) st = 0;
          continue;
        }
        const t = Math.min(size - got, c.length - k);
        if (rec) rec.set(c.subarray(k, k + t), got);
        got += t; k += t;
        if (got === size) { if (rec) pre.set(rec, at); rec = null; st = 0; }
      }
    };
    return { feed };
  }

  class Payload {
    constructor(bytes, model, ctx) {
      this.bytes = bytes;
      this.m = model;
      this.findings = ctx.findings || null;
      this.archiveBudget = ctx.archiveBudget || null;
      this.decodeBudget = ctx.decodeBudget || null;
      // The solid stream's decoder: { s, pos, timer, …, and where its
      // items are as `_pass` reads them: ln, lw (a length word's bytes so
      // far), ip (the item's start), left (its bytes still to come), un (no
      // instruction reads it), follow (the item an icon item's read ends at)}.
      this.run = null;
      this.dead = null;         // the solid stream's stop: { pos, why, message, memberWhy }
      this.last = null;         // { key, out }: the last item read (files may share one)
      this.restarts = 0;
      // What the solid stream's items are read against (set by read():
      // null when the file list is cut, which claims nothing): the data
      // offsets an instruction reads (`named`, the last `last`),
      // uninstallers' icon items (offset → icon size).
      this.ends = null;
      // How far the stream's items have been told apart, what no
      // instruction reads of them, and whether its end was read.
      this.seen = 0;
      this.unread = { n: 0, first: -1, items: 0, said: false };
      this.ended = false;
    }

    say(why, detail) {
      const s = SAID[why];
      if (!s || !this.findings || typeof analysisIncomplete !== 'function') return;
      analysisIncomplete(this.findings, s[0], detail, s[1]);
    }

    // A stop: said on the program (damage and limits), and the member's
    // reason.
    fail(why, message, path, memberWhy) {
      if (why === 'unreadable' || why === 'limit') this.say(why, (path ? path + ': ' : '') + message);
      return InnerFiles.stop(memberWhy || why, message);
    }

    // `out`: the most a stream gives (an item's cap): its window need not
    // be larger.
    opts(deadline, out) {
      const max = lim('DECODE_MAX_WINDOW', 128 * 1024 * 1024);
      return { budget: this.decodeBudget, deadline, maxWindow: out > 0 ? Math.min(max, Math.max(4096, out)) : max, yields: true };
    }

    drop() {
      const r = this.run;
      if (!r) return;
      if (r.timer && typeof clearTimeout === 'function') clearTimeout(r.timer);
      this.run = null;
      const i = live.indexOf(this);
      if (i >= 0) live.splice(i, 1);
    }

    // Dropped after IDLE_MS without a read, unless one of its files is
    // being analysed (the scan comes back for the next).
    idle() {
      const r = this.run;
      if (!r || typeof setTimeout !== 'function') return;
      if (r.timer) clearTimeout(r.timer);
      r.timer = setTimeout(() => {
        if (this.run && InnerFiles.holding(this, lim('INNER_MAX_DEPTH', 3))) this.idle();
        else this.drop();
      }, api.IDLE_MS);
      if (r.timer && typeof r.timer.unref === 'function') r.timer.unref();
    }

    read(item, path, cap) { return serial(() => this._read(item, path, cap)); }

    // A stop of the check of a stream's end: damage said as damage, a
    // limit as not checked.
    _checkStop(err, where) {
      const code = err && err.code;
      if (code === 'budget' || code === 'time' || code === 'window' || code === 'unsupported') this.say('unchecked', where + ': ' + err.message);
      else this.say('damage', where + ': ' + ((err && err.message) || 'its stream stops'));
    }

    // The solid stream's items as its decoder passes them (`c`, the bytes
    // at [p0, p0 + c.length) of its output), told apart as the stub reads
    // them: each a length (a length the stub reads as negative is none),
    // then that many bytes; the header first (the stub reads its length of
    // it); an uninstaller's icon item read to its icon's size, then the
    // item its data is, from there. An item at a data offset no
    // instruction reads is counted (`unread`), once however often the
    // stream is decoded (`seen`). Nothing when the file list is cut.
    _pass(r, c, p0) {
      if (!this.ends) return;
      const dp = this.m.dataPos, named = this.ends.named, icons = this.ends.icons;
      const u = this.unread;
      const count = (p, t) => {
        const s = Math.max(p, this.seen), e = p + t;
        if (e <= s) return;
        if (u.first < 0) u.first = s - dp;
        u.n += e - s;
      };
      let k = 0;
      while (k < c.length) {
        if (r.left > 0) {
          const t = Math.min(r.left, c.length - k);
          if (r.un) count(p0 + k, t);
          r.left -= t; k += t;
          continue;
        }
        if (r.ln === 0) r.ip = p0 + k;
        r.lw += c[k] * (2 ** (8 * r.ln));
        r.ln++; k++;
        if (r.ln < 4) continue;
        const len = r.lw >= 0x80000000 ? 0 : r.lw;
        r.ln = 0; r.lw = 0;
        if (r.ip === 0) { r.un = false; r.left = dp - 4; continue; }
        const off = r.ip - dp;
        r.un = !(named.has(off) || off === r.follow);
        r.left = len;
        if (!r.un && icons.has(off)) { r.left = Math.min(len, icons.get(off)); r.follow = off + 4 + r.left; }
        if (r.un) { if (r.ip >= this.seen) u.items++; count(r.ip, 4); }
      }
      if (p0 + c.length > this.seen) this.seen = p0 + c.length;
    }

    // Says the data no instruction reads the stream has passed, once.
    _sayUnread() {
      const u = this.unread;
      if (!(u.n > 0) || u.said) return;
      u.said = true;
      this.say('unread', 'the NSIS installer\'s solid stream holds ' + fmt(u.n) + ' bytes from byte ' + fmt(u.first) + ' of its data that no instruction reads' + (u.items ? ' (' + fmt(u.items) + ' item' + (u.items === 1 ? '' : 's') + ')' : '') + ', which the stub never unpacks');
    }

    async _read(item, path, cap) {
      const limit = Number.isFinite(cap) && cap > 0 ? cap : lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
      if (this.last && this.last.key === item.key) return this._hand(this.last.out.slice(), path);
      const ctl = this._ctl(path);
      let out;
      try {
        if (item.uninst) out = await this._uninst(item, path, limit, ctl);
        else out = (await this._item(item.off, path, limit, false, ctl)).out;
        // The solid stream's last file read: its end is read now.
        const r = this.run;
        if (this.m.solid && r && this.ends && !this.ended && r.pos - this.m.dataPos > this.ends.last) await this._atEnd(r, ctl);
      } finally {
        if (this.m.solid) this._sayUnread();
      }
      this.last = { key: item.key, out };
      return this._hand(out, path);
    }

    // Once the solid stream's last file is read: the stream decoded on to
    // its end, as part of that file's read (its clock, the decode budget),
    // at most the per-file cap more, keeping nothing. Its items pass
    // `_pass`; an item its end cuts short, and input after where the
    // stream ends (before the end the firstheader gives), are said; a stop
    // for a limit is said as not checked.
    async _atEnd(r, ctl) {
      this.ended = true;
      const m = this.m;
      const where = 'the NSIS installer\'s solid stream, after its last file';
      const cap = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
      r.deadline = ctl.deadline;
      let n = 0, over = false;
      try {
        for (;;) {
          const c = r.s.read(SLICE);
          if (c === null) break;
          this._pass(r, c, r.pos);
          r.pos += c.length;
          n += c.length;
          if (n > cap) { over = true; break; }
          await ctl.pause();
        }
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        this.say('unchecked', where + ': ' + ((e && e.message) || 'its decoder stopped'));
        return;
      }
      const s = r.s;
      this.drop();
      if (over) { this.say('unchecked', where + ': it goes on past the ' + Codecs.fmtSize(cap) + ' Loupe decodes after a file'); return; }
      if (s.error && !(s.error.code === 'truncated' && m.method === 'lzma')) { this._checkStop(s.error, where); return; }
      const parts = [];
      if (r.ln || r.left) parts.push('an item it declares that its stream ends ' + fmt(r.left + (r.ln ? 4 - r.ln : 0)) + ' bytes short of');
      if (!s.error) {
        const left = (m.streamEnd - m.start) - endOf(s);
        if (left > 0) parts.push(fmt(left) + ' bytes after the end of its compressed stream, before where the firstheader puts the end of the data');
      }
      if (parts.length) this.say('slack', 'the NSIS installer\'s solid stream holds ' + parts.join('; and '));
    }

    // The read's clock and its pauses.
    _ctl(path) {
      const deadline = Date.now() + lim('INNER_FILE_MS', 30000);
      let last = Date.now();
      const ctl = {
        deadline,
        pause: async () => {
          if (Date.now() - last < YIELD_MS) return;
          await yieldNow();
          last = Date.now();
          if (this.m.solid && ctl.run && this.run !== ctl.run) throw this.fail('limit', 'its stream\'s decoder was dropped while it was read', path);
        },
      };
      return ctl;
    }

    // Charged to the archive budget as it is handed to the analysis.
    _hand(out, path) {
      const agg = this.archiveBudget && typeof this.archiveBudget.decoded === 'function' ? this.archiveBudget : null;
      if (agg && agg.bytesLeft < out.length) {
        throw this.fail('limit', 'the archive budget for files unpacked from the opened file has ' + fmt(Math.max(0, agg.bytesLeft)) + ' bytes left; this file is ' + fmt(out.length) + ' bytes', path, 'limit');
      }
      if (agg) agg.decoded(out.length);
      return out;
    }

    // The uninstaller (exec.c EW_WRITEUNINSTALLER): with icon data, the
    // installer's bytes up to its firstheader (g_filehdrsize: the stub
    // copies its own headers as they are, a certificate table entry
    // included) with the icon records copied over them as they come
    // (`iconPatcher`), then the item that follows the icon data where its
    // read left off; without, the item at its offset alone (an uninstaller
    // makensis stored whole, !uninstfinalize).
    async _uninst(item, path, limit, ctl) {
      if (!(item.icon > 0)) return (await this._item(item.off, path, limit, false, ctl)).out;
      const fh = this.m.fh;
      if (fh > limit) throw InnerFiles.stop('size', fmt(fh) + ' bytes of stub alone, over the ' + Codecs.fmtSize(limit) + ' read here');
      const pre = this.bytes.slice(0, fh);
      const ip = iconPatcher(pre);
      const ic = await this._item(item.off, path, item.icon, true, ctl, ip.feed);
      const data = await this._item(ic.next, path, limit - fh, false, ctl);
      const all = new Uint8Array(pre.length + data.out.length);
      all.set(pre, 0);
      all.set(data.out, pre.length);
      return all;
    }

    // The item at data offset `off`: its length word (not solid: top bit
    // set when compressed), then its bytes, at most `limit` (`exact`: as
    // much of it as `limit` asks, as the stub reads icon data; else more
    // is a stop for its size). { out, next }: `next`, the data offset where
    // the stub's next read starts. `sink`: its bytes are handed to it as
    // they come, not kept (`out` is then empty).
    async _item(off, path, limit, exact, ctl, sink) {
      return this.m.solid ? this._solidItem(off, path, limit, exact, ctl, sink) : this._blockItem(off, path, limit, exact, ctl, sink);
    }

    async _blockItem(off, path, limit, exact, ctl, sink) {
      const b = this.bytes;
      const at = this.m.dataStart + off;
      const w = u32(b, at);
      if (w < 0) throw this.fail('unreadable', 'its data block lies past the end of the file (byte ' + fmt(at) + ')', path);
      const len = w & 0x7FFFFFFF;
      if (at + 4 + len > b.length) throw this.fail('unreadable', 'its data block (' + fmt(len) + ' bytes at byte ' + fmt(at) + ') runs past the end of the file', path);
      const data = b.subarray(at + 4, at + 4 + len);
      if (!(w & 0x80000000)) {
        // Stored: the stub copies it as it is.
        const n = exact ? Math.min(len, limit) : len;
        if (n > limit) throw InnerFiles.stop('size', fmt(n) + ' bytes, over the ' + Codecs.fmtSize(limit) + ' read here');
        if (sink) { sink(data.subarray(0, n)); return { out: new Uint8Array(0), next: off + 4 + n }; }
        return { out: data.slice(0, n), next: off + 4 + n };
      }
      if (this.decodeBudget && this.decodeBudget.remaining <= 0) throw this.fail('limit', this.decodeBudget.reason || 'the decode budget is spent', path, 'budget');
      const s = open(this.m.method, data, this.opts(ctl.deadline, sink ? 0 : limit + 1));
      const parts = [];
      let n = 0;
      for (;;) {
        const want = exact ? limit - n : limit + 1 - n;
        if (want <= 0) break;
        const c = s.read(Math.min(SLICE, want));
        if (c === null) break;
        if (c.length) { if (sink) sink(c); else parts.push(c); n += c.length; }
        if (n > limit) throw InnerFiles.stop('size', 'it unpacks to more than the ' + Codecs.fmtSize(limit) + ' read here');
        await ctl.pause();
      }
      const out = sink ? new Uint8Array(0) : join(parts, n);
      const err = s.error;
      // The stub stops at the stream's end or where its input ends (an
      // LZMA block has no end marker: its input's end is its end).
      if (err && !(err.code === 'truncated' && this.m.method === 'lzma' && n > 0)) {
        if (err.code === 'budget') throw this.fail('limit', err.message, path, 'budget');
        if (err.code === 'time') throw this.fail('limit', err.message, path, 'unpacktime');
        if (err.code === 'window') throw this.fail('limit', err.message, path, 'unsupported');
        if (!n) throw this.fail('unreadable', err.message, path);
        if (!exact) this.say('cut', path + ': ' + fmt(n) + ' bytes came out and were analysed; the rest did not (' + err.message + ')');
      }
      // An icon item: the stub reads its icon's size of it; what its block
      // decodes to past that no instruction reads. Read on to the stream's
      // end (at most the per-file cap more, keeping nothing), so that and
      // the block's end are said.
      let over = false;
      if (exact && !err) {
        const cap = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
        let extra = 0;
        for (;;) {
          const c = s.read(SLICE);
          if (c === null) break;
          extra += c.length;
          if (extra > cap) { over = true; break; }
          await ctl.pause();
        }
        if (extra > 0) this.say('unread', path + ': its icon\'s data block decodes to ' + (over ? 'more than ' + Codecs.fmtSize(cap) : fmt(extra) + ' bytes') + ' past the icon, which no instruction reads');
        const e2 = s.error;
        if (over) this.say('unchecked', path + ': its icon\'s data block was decoded only to ' + Codecs.fmtSize(cap) + ' past the icon');
        else if (e2 && !(e2.code === 'truncated' && this.m.method === 'lzma')) this._checkStop(e2, path + ': its icon\'s data block');
      }
      // A stream with an end (deflate, bzip2) that ends inside its block:
      // the rest of the block is nobody's.
      if (!s.error && !over) {
        const left = len - endOf(s);
        if (left > 0) this.say('slack', path + ': its data block holds ' + fmt(left) + ' bytes after the end of its compressed stream');
      }
      return { out, next: off + 4 + len };
    }

    async _solidItem(off, path, limit, exact, ctl, sink) {
      const want = this.m.dataPos + off;
      if (this.dead && want >= this.dead.pos) throw this.fail(this.dead.why, 'its stream stopped at byte ' + fmt(this.dead.pos) + ' of its output, before this file (' + this.dead.message + ')', path, this.dead.memberWhy);
      let r = this.run;
      if (!r || r.pos > want) {
        if (r) { this.drop(); this.restarts++; }
        // Room: other installers' kept decoders are dropped unless a file
        // of theirs is being analysed (the containers this read is inside).
        const keep = InnerFiles.owners(Math.max(0, lim('INNER_MAX_DEPTH', 3) - 1));
        for (const o of live.slice()) if (o !== this && !keep.includes(o)) o.drop();
        const sig = { aborted: false };
        const s = open(this.m.method, this.bytes.subarray(this.m.start, this.m.streamEnd), Object.assign(this.opts(0), { signal: sig }));
        r = this.run = { s, pos: 0, timer: null, sig, deadline: 0, ln: 0, lw: 0, ip: 0, left: 0, un: false, follow: -1 };
        Object.defineProperty(sig, 'aborted', { get: () => r.deadline > 0 && Date.now() > r.deadline });
        live.push(this);
      }
      if (r.timer && typeof clearTimeout === 'function') { clearTimeout(r.timer); r.timer = null; }
      r.deadline = ctl.deadline;
      ctl.run = r;
      // Through what lies before it: decoded, charged, not kept.
      const need = want - r.pos;
      if (this.decodeBudget && this.decodeBudget.remaining < need) {
        throw this.fail('limit', (this.decodeBudget.reason || 'the decode budget has ' + fmt(this.decodeBudget.remaining) + ' bytes left') + '; reaching this file decodes ' + fmt(need) + ' bytes', path, 'budget');
      }
      while (r.pos < want) {
        const c = r.s.read(Math.min(SLICE, want - r.pos));
        if (c === null) throw this._stopped(r, path, 0);
        this._pass(r, c, r.pos);
        r.pos += c.length;
        await ctl.pause();
      }
      // This item starts here, whatever the items passed said.
      r.ln = 0; r.lw = 0; r.left = 0;
      const lw = await this._take(r, 4, ctl);
      if (lw.length < 4) throw this._stopped(r, path, 0);
      // A length the stub reads as negative gives no bytes.
      const len = i32(lw, 0) < 0 ? 0 : u32(lw, 0);
      const n0 = exact ? Math.min(len, limit) : len;
      // Its bytes, an instruction's; an icon item's read ends where the
      // next read starts.
      r.un = false;
      r.left = n0 > limit ? len : n0;
      if (exact) r.follow = off + 4 + n0;
      if (n0 > limit) {
        this.idle();
        throw InnerFiles.stop('size', fmt(len) + ' bytes, over the ' + Codecs.fmtSize(limit) + ' read here');
      }
      const out = await this._take(r, n0, ctl, sink);
      const got = sink ? out.got : out.length;
      r.left = Math.max(0, r.left - got);
      if (r.pos > this.seen) this.seen = r.pos;
      if (got < n0) {
        // Nothing of a read handed to `sink` is this member's bytes.
        if (!got || sink) throw this._stopped(r, path, 0);
        this._stopped(r, path, got);
        return { out: sink ? new Uint8Array(0) : out, next: r.pos - this.m.dataPos };
      }
      r.deadline = 0;
      this.idle();
      return { out: sink ? new Uint8Array(0) : out, next: r.pos - this.m.dataPos };
    }

    // Up to `n` bytes of the solid stream from where it is; with `sink`,
    // handed to it as they come ({ got }).
    async _take(r, n, ctl, sink) {
      if (sink) {
        let got = 0;
        while (got < n) {
          const c = r.s.read(Math.min(SLICE, n - got));
          if (c === null) break;
          if (c.length) { sink(c); got += c.length; r.pos += c.length; }
          if (got < n) await ctl.pause();
        }
        return { got };
      }
      let out = new Uint8Array(Math.min(n, 1 << 20));
      let got = 0;
      while (got < n) {
        const c = r.s.read(Math.min(SLICE, n - got));
        if (c === null) break;
        if (c.length) {
          if (got + c.length > out.length) { const g = new Uint8Array(Math.min(n, Math.max(got + c.length, 2 * out.length))); g.set(out.subarray(0, got)); out = g; }
          out.set(c, got);
          got += c.length;
          r.pos += c.length;
        }
        if (got < n) await ctl.pause();
      }
      return got === out.length ? out : out.slice(0, got);
    }

    // The solid stream stopped: its decoder is dropped, and it is not
    // decoded again in this load past that point (`dead`).
    _stopped(r, path, n) {
      const err = r.s.error;
      const at = r.pos;
      this.drop();
      let why = 'unreadable', memberWhy = 'unreadable';
      let message = err ? err.message : 'its stream ends after ' + fmt(at) + ' bytes';
      // An LZMA stream has no end marker: its input's end is its end.
      if (!err || err.code === 'truncated') message = 'the solid stream ends after ' + fmt(at) + ' bytes, before this file\'s end';
      else if (err.code === 'budget') { why = 'limit'; memberWhy = 'budget'; }
      else if (err.code === 'time') { why = 'limit'; memberWhy = 'unpacktime'; message = 'out of time: ' + Math.round(lim('INNER_FILE_MS', 30000) / 1000) + ' s for one file'; }
      else if (err.code === 'window') { why = 'limit'; memberWhy = 'unsupported'; }
      if (!this.dead || at < this.dead.pos) this.dead = { pos: at, why, message, memberWhy };
      if (n > 0) {
        this.say(why === 'unreadable' ? 'cut' : why, path + ': ' + fmt(n) + ' bytes came out and were analysed; the rest did not (' + message + ')');
        return null;
      }
      return this.fail(why, message, path, memberWhy);
    }
  }

  // Where a stream that ended stopped reading its input.
  const endOf = (s) => (s.nsisBase || 0) + (Number.isFinite(s.inputEnd) ? s.inputEnd : Number.isFinite(s.consumed) ? s.consumed : 0);

  function join(parts, n) {
    if (parts.length === 1 && parts[0].length === n) return parts[0];
    const out = new Uint8Array(n);
    let q = 0;
    for (const c of parts) { const k = Math.min(c.length, n - q); if (k <= 0) break; out.set(c.subarray(0, k), q); q += k; }
    return out;
  }

  // ── The reader ─────────────────────────────────────────────────────────
  function read(bytes, hit, ctx) {
    const c = ctx || {};
    const out = { info: null, script: null, members: [], incomplete: [], claims: [] };
    const fh = hit && hit.payload ? hit.payload.offset : -1;
    if (!(fh >= 0 && fh + 28 <= bytes.length)) return out;
    const flags = u32(bytes, fh), hlen = u32(bytes, fh + 20), total = u32(bytes, fh + 24);
    const info = out.info = {
      offset: fh, size: total, flags, uninstaller: !!(flags & 1), silent: !!(flags & 2), crc: !(flags & 4) || !!(flags & 8),
      headerSize: hlen, method: null, solid: null, version: null, unicode: null, target64: null, log: false,
      counts: null, languages: [], language: null, installDir: null, files: 0, listed: 0, uninstallers: 0, calls: {},
      stops: [], notRead: [], inArchive: null,
    };
    const claim = (s, e, label) => { const a = Math.max(0, s), b = Math.min(bytes.length, e); if (b > a) out.claims.push({ start: a, end: b, label }); };
    const P = L();
    // The header decode: its own budget (NSIS_HEADER_BYTES), under the
    // load's, and its own clock.
    const hb = typeof CodecBudget !== 'undefined' ? new CodecBudget(P.NSIS_HEADER_BYTES || 16 * 1024 * 1024, { parent: c.decodeBudget || null, label: 'the NSIS header block' }) : null;
    const hdl = Date.now() + (P.NSIS_HEADER_MS || 5000);
    // The header is the stream's first item: no match reaches further back
    // than what it decodes, so its window need not be larger.
    const hw = Math.min(P.DECODE_MAX_WINDOW || 128 * 1024 * 1024, Math.max(4096, (hlen >>> 0) + 4));
    const ld = loadHeader(bytes, fh, { budget: hb, deadline: hdl, maxWindow: hw }, parseHeader);
    if (ld.error) {
      info.stops.push(ld.error);
      if (ld.unsupported) info.method = ld.method;
      out.incomplete.push({ what: 'the NSIS installer\'s header block was not read', why: ld.error, severity: ld.unsupported || ld.limit ? 'info' : 'medium' });
      return out;
    }
    info.method = METHOD_LABEL[ld.method] || ld.method;
    info.solid = ld.solid;
    const m = ld.model;
    m.fh = fh;
    m.solid = ld.solid;
    m.method = ld.method;
    m.start = fh + 28;
    m.streamEnd = ld.streamEnd;
    m.dataStart = ld.dataStart;
    m.dataPos = ld.dataPos;
    m.uninst = !!(flags & 1);
    m.target64 = m.wide;
    const sOff = m.blocks[NB.STRINGS].off, sEnd = m.blocks[NB.LANGTABLES].off;
    // Unicode or ANSI, NSIS 3's codes or NSIS 2's: the stub's build, or a
    // guess from the data where the stub does not say (`stubSays`).
    const said = m.said = stubSays(bytes, fh, c.pe || null);
    m.unicode = said.unicode !== null ? said.unicode : (sEnd - sOff >= 2 && m.h[sOff] === 0 && m.h[sOff + 1] === 0);
    // A Unicode stub of NSIS 2 (a fork): its codes are not known; NSIS 3's
    // are taken, as a guess.
    m.codes = said.codes === 3 || (said.codes === 2 && !m.unicode) ? said.codes : (m.unicode ? 3 : ansiCodes(m.h, sOff, sEnd));
    const guess = [];
    if (said.unicode === null) guess.push('Unicode or ANSI');
    if (!(said.codes === 3 || (said.codes === 2 && !m.unicode))) guess.push('NSIS 2 or 3');
    info.guess = guess.length ? guess : null;
    // A guess is not the stub's reading: the names and the listing may be
    // wrong, and the analysis says so.
    if (info.guess) out.incomplete.push({ what: GUESS_ROW, why: 'its stub does not say ' + guess.join(' nor ') + ' (its imports name neither, or both): the files\' names and the script listing may not be what the stub reads', severity: 'medium' });
    m.lang = langTable(m);
    // A build with logging: an opcode only it has.
    const eOff = m.blocks[NB.ENTRIES].off, nEnt = m.blocks[NB.ENTRIES].num;
    const top = OPS.length + AFTER.length - (m.unicode ? 0 : 2);
    for (let i = 0; i < nEnt; i++) if (i32(m.h, eOff + 28 * i) === top) { m.log = true; break; }
    info.version = m.codes === 3 ? 'NSIS 3' : 'NSIS 2';
    info.unicode = m.unicode;
    info.target64 = m.wide;
    info.log = !!m.log;
    info.languages = m.lang.ids.slice(0, 64);
    info.language = m.lang.chosen === undefined ? null : m.lang.chosen;
    info.counts = { pages: m.blocks[NB.PAGES].num, sections: m.blocks[NB.SECTIONS].num, instructions: nEnt, strings: m.unicode ? (sEnd - sOff) >> 1 : sEnd - sOff, languages: m.blocks[NB.LANGTABLES].num };
    claim(fh, fh + 28, 'the NSIS firstheader');
    if (ld.solid) claim(m.start, ld.streamEnd, 'the NSIS installer\'s solid stream');
    else {
      claim(m.start, ld.read[1], 'the NSIS header block');
      // The header block's stream must be done at its length: what the
      // block holds past where it ends is left to the program's listing.
      const e = ld.headEnd;
      if (e && e.end !== null && e.end < ld.blockLen) {
        out.incomplete.push({ what: 'the NSIS installer\'s header block holds bytes after the end of its compressed stream', why: fmt(ld.blockLen - e.end) + ' bytes at byte ' + fmt(m.start + 4 + e.end) + ', which no decoder reads: they are listed with the program\'s other bytes', severity: 'medium' });
      } else if (e && e.more) {
        out.incomplete.push({ what: 'the NSIS installer\'s header block holds bytes after the end of its compressed stream', why: 'its stream gives data past the header\'s ' + fmt(hlen) + ' bytes, which the stub does not read', severity: 'medium' });
      } else if (e && e.why) {
        out.incomplete.push({ what: 'the NSIS installer\'s header block was not read to the end of its stream', why: e.why, severity: e.code === 'budget' || e.code === 'time' ? 'info' : 'medium' });
      }
    }
    if (info.crc && fh + total <= bytes.length && total >= 32) claim(fh + total - 4, fh + total, 'the NSIS installer\'s CRC');

    // The files, then the listing, under the load's clock (`scriptClock`):
    // the files walks of the load have it to themselves, a listing has
    // what all walks left.
    const MS = Number.isFinite(P.NSIS_SCRIPT_MS) ? P.NSIS_SCRIPT_MS : 2000;
    const clock = scriptClock(c.decodeBudget);
    const sb = { chars: 0, strings: 0, deadline: 0 };
    const S = strings(m, sb);
    const until = (left) => (left > 0 ? Date.now() + left : 1);
    let t0 = Date.now();
    sb.deadline = until(MS - clock.files);
    const maxEntries = lim('MAX_ENTRIES', 10000);
    const wk = walkScript(m, S, sb.deadline, maxEntries);
    let dt = Date.now() - t0;
    clock.files += dt;
    clock.all += dt;
    info.stops.push(...wk.stops);
    const facts = { calls: {}, _pushes: [], chars: 0 };
    t0 = Date.now();
    sb.deadline = until(MS - clock.all);
    const lst = listing(m, S, sb.deadline, facts);
    dt = Date.now() - t0;
    clock.all += dt;
    delete facts._pushes;
    delete facts.chars;
    info.calls = facts.calls;
    info.functions = facts.functions;
    info.pageKinds = facts.pages;
    // A string resolved outside the walks: nothing once the clock is out.
    const one = (ptr) => { try { return S.resolve(ptr, false, null, VALUE_CHARS); } catch (e) { if (e === LATE) return null; throw e; } };
    sb.deadline = 0;
    if (m.std) {
      const base = (m.wide ? 4 + 96 : 4 + 64);
      const idir = i32(m.h, base + 40 + 40 + 132);
      if (idir) info.installDir = one(idir);
    }
    info.name = one(-3) || null;
    if (lst.cut) info.stops.push('the listing is cut at ' + fmt(lim('NSIS_SCRIPT_CHARS', 8 * 1024 * 1024)) + ' characters, at instruction ' + fmt(lst.stopAt) + ' of ' + fmt(lst.nEnt));
    if (lst.timed) info.stops.push('the listing stopped at instruction ' + fmt(lst.stopAt) + ' of ' + fmt(lst.nEnt) + ': out of time');
    // Where a walk stopped: a row (info: the files it lists are said
    // where they are not all listed; the listing's text holds the line).
    if (wk.timed) out.incomplete.push({ what: 'the NSIS installer\'s script was walked for the files it writes only in part', why: 'to instruction ' + fmt(wk.walked) + ' of ' + fmt(wk.nEnt) + ': the script walks of this load had their ' + fmt(MS) + ' ms; its files from there on are not listed', severity: 'info' });
    if (lst.timed || lst.cut) out.incomplete.push({ what: 'the NSIS installer\'s script listing stops before its end', why: 'at instruction ' + fmt(lst.stopAt) + ' of ' + fmt(lst.nEnt) + ': ' + (lst.timed ? 'the script walks of this load had their ' + fmt(MS) + ' ms' : 'over the ' + fmt(lim('NSIS_SCRIPT_CHARS', 8 * 1024 * 1024)) + ' characters Loupe writes of it') + '; every file it writes is listed', severity: 'info' });
    const scriptName = m.uninst ? '[NSIS uninstaller script].nsi' : '[NSIS script].nsi';
    const text = lst.text;
    // The listing as a file inside: as much of it as the contents scan
    // analyses of a text file (INNER_TEXT_BYTES of UTF-8), cut at the end
    // of a line, its last line saying where and how long the listing is.
    // Its size in UTF-8 is counted without encoding it.
    const textCap = lim('INNER_TEXT_BYTES', 2 * 1024 * 1024);
    const room = Math.max(0, textCap - 512);
    let utf8 = 0, lineChars = 0, lineBytes = 0;
    for (let i = 0; i < text.length; i++) {
      const ch = text.charCodeAt(i);
      if (ch < 0x80) utf8 += 1;
      else if (ch < 0x800) utf8 += 2;
      else if (ch >= 0xD800 && ch <= 0xDBFF && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xFC00) === 0xDC00) { utf8 += 4; i++; }
      else utf8 += 3;
      if (ch === 10 && utf8 <= room) { lineChars = i + 1; lineBytes = utf8; }
    }
    const fileCut = utf8 > textCap;
    const tail = fileCut ? '; … the script file stops here, at byte ' + fmt(lineBytes) + ' of the listing\'s ' + fmt(utf8) + ' (' + fmt(text.length) + ' characters): the contents scan analyses the first ' + Codecs.fmtSize(textCap) + ' of a text file\n' : '';
    const pay = new Payload(bytes, m, c);
    out.pay = pay;
    const script = InnerFiles.entry(scriptName, fileCut ? lineBytes + new TextEncoder().encode(tail).length : utf8, () => {
      const enc = new TextEncoder();
      if (!fileCut) return Promise.resolve(enc.encode(text));
      const head = enc.encode(text.slice(0, lineChars)), t = enc.encode(tail);
      const b = new Uint8Array(head.length + t.length);
      b.set(head, 0);
      b.set(t, head.length);
      return Promise.resolve(b);
    });
    script.kind = 'text';
    script.nsisScript = true;
    script.owner = pay;
    // The view's copy: the listing whole.
    script.text = () => text;
    out.script = script;
    info.scriptChars = text.length;
    info.scriptFile = fileCut ? { bytes: lineBytes, of: utf8, cap: textCap } : null;
    out.scriptText = text;

    // The members, in the order their data lies (a solid stream is then
    // decoded once, front to back). Two files the script writes from one
    // item are each listed (the second read is the first's bytes again).
    const used = wk.files.slice().sort((a, b) => (a.data - b.data) || (a.entry - b.entry));
    info.files = wk.files.filter(f => f.kind === 'file').length;
    info.duplicates = wk.dupes;
    info.uninstallers = wk.files.filter(f => f.kind === 'uninstaller').length;
    if (wk.named > used.length) {
      info.files += wk.named - used.length;
      info.stops.push(fmt(wk.named) + ' files named; the first ' + fmt(used.length) + ' the script writes are listed');
      out.incomplete.push({ what: 'the NSIS installer\'s files are listed only in part', why: fmt(wk.named) + ' files named; the first ' + fmt(used.length) + ' the script writes are listed (' + (wk.held ? 'the characters of their names Loupe keeps' : 'the ' + fmt(maxEntries) + ' files an archive lists') + '); the payload stays listed as it is', severity: 'info' });
    }
    // A file list cut short (by a cap or the clock) takes nothing out of
    // the program's listing: the payload stays listed as it is without
    // this reader, its files beside it.
    const partial = wk.named > used.length || wk.timed;
    const names = InnerFiles.uniquePaths(used.map(f => memberPath(f.name)));
    // Of a payload whose items are compressed one by one: the item's
    // length word and its bytes, where they lie in the file, or null.
    const blockAt = (off) => {
      const at = m.dataStart + off;
      const w = u32(bytes, at);
      if (w < 0) return null;
      const len = w & 0x7FFFFFFF;
      return at + 4 + len <= bytes.length ? { at, len, stored: !(w & 0x80000000) } : null;
    };
    const sevenZ = [];
    const named = new Set();
    const icons = new Map();
    const claimBlock = (bl) => { if (bl) claim(bl.at, bl.at + 4 + bl.len, 'the NSIS installer\'s data blocks'); };
    used.forEach((f, k) => {
      const path = names[k];
      const it = { off: f.data, key: f.kind + ':' + f.data };
      named.add(f.data);
      if (f.kind === 'uninstaller') { it.uninst = true; it.icon = f.icon; if (f.icon > 0) icons.set(f.data, f.icon); }
      let size = 0;
      if (!m.solid) {
        // What the stub reads: the item (an uninstaller: its icon item and
        // the item after it); a stored one's size is known now.
        let first = blockAt(f.data);
        let main = first;
        if (it.uninst && f.icon > 0 && first) {
          const nx = itemAfter(bytes, m, f.data, f.icon);
          named.add(nx);
          main = blockAt(nx);
          claimBlock(main);
          // A stored icon item: the stub reads its icon's size of it, and
          // the next item from there; the rest of the block is no one's.
          if (first.stored) { claimBlock({ at: first.at, len: Math.min(first.len, f.icon) }); first = null; }
        }
        if (main && main.stored) {
          size = main.len + (it.uninst && f.icon > 0 ? fh : 0);
          // A 7z archive stored as it is, larger than the contents scan
          // reads of one file: read in place by the 7z reader, its files
          // files inside the program (an electron-builder installer
          // carries its application so). What its reader reads is
          // claimed, not the block.
          if (f.kind === 'file' && main === first && main.len > lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024) && typeof SevenZRenderer !== 'undefined'
            && bytes[main.at + 4] === 0x37 && bytes[main.at + 5] === 0x7A && bytes[main.at + 6] === 0xBC && bytes[main.at + 7] === 0xAF
            && bytes[main.at + 8] === 0x27 && bytes[main.at + 9] === 0x1C && sevenZ.length < 4) {
            sevenZ.push({ path, at: main.at + 4, len: main.len, word: main.at });
            return;
          }
        }
        claimBlock(first);
      }
      const e = InnerFiles.entry(path, size, () => pay.read(it, path));
      e.owner = pay;
      e.nsis = f.kind;
      if (f.kind === 'uninstaller') e.kind = 'pe';
      out.members.push(e);
    });
    // Data items no instruction names, in a payload whose items lie one
    // after another in the file: walked from the data block's start (at
    // most LIST_ITEMS of them), each listed as data. A solid stream's are
    // said by the check of its ends.
    if (!m.solid) {
      const end = Math.min(bytes.length, fh + total - (info.crc ? 4 : 0));
      let p = m.dataStart, k = 0, extra = 0;
      const inArchive = new Set(sevenZ.map(z => z.word));
      while (p + 4 <= end && k < LIST_ITEMS) {
        const w = u32(bytes, p);
        const len = w & 0x7FFFFFFF;
        if (p + 4 + len > end) break;
        const off = p - m.dataStart;
        if (!named.has(off) && !inArchive.has(p) && out.members.length < maxEntries) {
          extra++;
          const path = '[NSIS data at ' + fmt(off) + ']';
          const it = { off, key: 'unnamed:' + off };
          const e = InnerFiles.entry(path, (w & 0x80000000) ? 0 : len, () => pay.read(it, path));
          e.owner = pay;
          e.nsis = 'unnamed';
          out.members.push(e);
          claimBlock({ at: p, len, stored: !(w & 0x80000000) });
        }
        p += 4 + len;
        k++;
      }
      info.unnamed = extra;
    }
    info.listed = out.members.length;
    // A 7z archive stored in the payload, read in place (at most 4): its
    // length word, and what its reader reads (SevenZSfx.archiveReads: its
    // headers, its file list, the packed streams of the folders its files
    // are read from). The rest of its block is left to the program's
    // listing.
    for (const z of sevenZ) {
      let r = null;
      try { r = SevenZRenderer.members(bytes.subarray(z.at, z.at + z.len), z.path, c.findings || null); } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        out.incomplete.push({ what: 'a 7z archive stored in the NSIS installer could not be read', why: z.path + ': ' + ((e && e.message) || 'unreadable'), severity: 'medium' });
        continue;
      }
      claim(z.word, z.word + 4, 'the NSIS installer\'s data blocks');
      let ends = false;
      if (r.parsed && typeof SevenZSfx !== 'undefined' && typeof SevenZSfx.archiveReads === 'function') {
        ends = SevenZSfx.archiveReads(r.parsed, z.at, z.at + z.len, (s0, e0, label) => claim(s0, e0, label)).ends;
      }
      const files = r.parsed && Array.isArray(r.parsed.files) ? r.parsed.files.filter(x => x && !x.isDir).length : r.entries.length;
      info.inArchive = { path: z.path, offset: z.at, size: z.len, files, listed: r.entries.length, ends };
      if (r.parsed) (out.sevenZParsed || (out.sevenZParsed = [])).push(r.parsed);
      for (const e of r.entries) { e.path = z.path + '/' + e.path; e.nsis = 'archive'; out.members.push(e); }
    }
    for (const e of out.members) e.source = 'nsis';
    if (partial) out.claims.length = 0;
    // Bytes of the payload no claim covers (between and after the data
    // blocks of an installer whose items are compressed one by one, past
    // the end of the header block's stream, around a 7z archive read in
    // place): left to the program's listing, and the wrapper says it was
    // unpacked only in part.
    else {
      info.unread = unreadIn(out.claims, fh, Math.min(bytes.length, fh + total));
      let last = -1;
      for (const o of named) if (o > last) last = o;
      pay.ends = { named, icons, last };
    }
    return out;
  }

  // The script clock of a load: kept on the top of the decode budget's
  // chain (one for the opened file, one for its contents scan), reset with
  // it; a read with no budget has one of its own.
  function scriptClock(db) {
    let b = db;
    while (b && b.parent) b = b.parent;
    if (!b) return { all: 0, files: 0 };
    if (!b.scripts) b.scripts = { all: 0, files: 0 };
    return b.scripts;
  }

  // Bytes of [s, e) no claim covers.
  function unreadIn(claims, s, e) {
    const r = claims.map(c => [Math.max(s, c.start), Math.min(e, c.end)]).filter(x => x[1] > x[0]).sort((a, b) => a[0] - b[0]);
    let n = 0, at = s;
    for (const [a, b] of r) { if (a > at) n += a - at; if (b > at) at = b; }
    return n + Math.max(0, e - at);
  }

  // The data block offset of the item after an uninstaller's icon data
  // (the stub reads it from where the icon read left off).
  function itemAfter(bytes, m, off, icon) {
    const at = m.dataStart + off;
    const w = u32(bytes, at);
    if (w < 0) return off;
    const len = w & 0x7FFFFFFF;
    return off + 4 + ((w & 0x80000000) ? len : Math.min(len, icon));
  }


  const GUESS_ROW = 'the NSIS installer\'s strings were read by a guess';

  // What the wrapper card says (a guess is said in its own words: it
  // does not make the payload unpacked in part).
  function unpacked(info, rows0) {
    if (!info || !info.version) return null;
    const rows = Array.isArray(rows0) ? rows0.filter(r => r !== GUESS_ROW) : rows0;
    const left = [];
    for (const s of info.stops || []) left.push(s);
    if (info.unread > 0) left.push(fmt(info.unread) + ' byte' + (info.unread === 1 ? '' : 's') + ' inside its payload that no decoder reads (between or around its data blocks, past where a stream ends, around a 7z archive read in place) are not unpacked: they are left to the program\'s listing');
    const what = info.listed === 0 ? 'its script names no file' : (info.listed === 1 ? 'the one file its script names is a file inside it' : 'the ' + fmt(info.listed) + ' files its script names are files inside it');
    const z = info.inArchive ? '; the 7z archive ' + info.inArchive.path + ' in it is read in place: its ' + fmt(info.inArchive.listed) + ' files are files inside it' : '';
    if (!left.length && Array.isArray(rows) && rows.length) left.push('its reader says: ' + rows.slice(0, 3).join('; ') + (rows.length > 3 ? '; and ' + fmt(rows.length - 3) + ' more' : ''));
    const guess = Array.isArray(info.guess) && info.guess.length ? '; its strings are read as ' + (info.unicode ? 'Unicode' : 'ANSI') + ' with ' + info.version + '\'s codes by a guess from the data (' + info.guess.join(' and ') + '): its stub does not say' : '';
    const sf = info.scriptFile;
    const script = sf ? ' (its first ' + fmt(sf.bytes) + ' of ' + fmt(sf.of) + ' bytes, what the contents scan analyses of a text file)' : '';
    const base = 'read by the NSIS installer reader (' + info.version + ', ' + (info.unicode ? 'Unicode' : 'ANSI') + ', ' + info.method + (info.solid ? ', solid' : '') + '): ' + what + z + '; its script is a file inside it' + script + ' and its facts' + guess;
    if (left.length) return { unpacked: 'partly', why: base + '; ' + left.join('; ') };
    // What a 'yes' knows when it is written: what a compressed stream
    // holds past the files read from it is found as the contents scan
    // reads them (a solid stream's end with its last file).
    const later = [];
    if (info.method && info.method !== 'stored') later.push(info.solid
      ? 'data in its solid stream that no instruction reads, or a stream that does not end where the firstheader says, is said when the contents scan reads it to its end'
      : 'a data block that holds bytes after the end of its compressed stream is said when the contents scan reads the file in it');
    if (info.inArchive && info.inArchive.ends) later.push('a compressed stream of its 7z archive that does not end where the archive says is said when the contents scan reads it to its end');
    return { unpacked: 'yes', why: base + (later.length ? '; ' + later.join('; ') : '') };
  }

  const api = { read, unpacked, parseHeader, IDLE_MS, SLICE, YIELD_MS, _live: live, limits: () => (typeof PARSER_LIMITS !== 'undefined' ? PARSER_LIMITS : {}) };
  return api;
})();

if (typeof window !== 'undefined') window.NsisInstaller = NsisInstaller;
