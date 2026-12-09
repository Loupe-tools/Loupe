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
//     ctx     { findings, archiveBudget, decodeBudget }: the program's
//             findings (a 7z archive stored in the payload says its own
//             rows there, as the self-extractor's does) and the load's
//             budgets, charged by the header decode and by every read
//   info     the facts (`exeInfo.nsis`): version, strings, compression,
//            counts, languages, the calls that matter, what was not read
//   script   the listing as a file inside (InnerFiles entry), or null
//   members  the files the script installs (and the uninstaller, and the
//            data blocks no instruction names in a payload whose blocks
//            lie in the file one after another), InnerFiles entries in the
//            order their data lies: each `read()` decodes its block
//   claims   [{ start, end, label }]: what the stub reads and Loupe read
//            the same way: the firstheader, the compressed header block,
//            each data block a member is read from (its length word and
//            the bytes its decoder reads), the CRC; for a solid payload
//            the one compressed stream to the length the firstheader
//            gives (its decoder must read to there: what it leaves is said
//            when the last file is read). Never the region a header
//            describes: blocks no member reads are left to the program's
//            listing. The listing takes the claims out all together or
//            not at all (src/exe-contents.js, `fits`).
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
// opcodes only fit that build is read as. Strings: ANSI or UTF-16 (told by
// the string table's first character, which makensis always writes as an
// empty string), with NSIS 3's codes for variables, shell folders and
// language strings, or NSIS 2's (an ANSI table whose codes only fit them).
// Nothing is taken from 7-Zip's NSIS reader (LGPL): 7-Zip is the oracle for
// results only.
//
// Bounds (hostile input is the normal case):
//   • The header block decodes to at most NSIS_HEADER_BYTES under a clock
//     of NSIS_HEADER_MS, charged to the load's decode budget.
//   • The script is walked once for the files (NSIS_SCRIPT_MS covers both
//     walks), then again for the listing; each walk reads the clock every
//     256 instructions and every 64 strings resolved. One string resolves
//     to at most STRING_CHARS characters from at most STRING_SCAN of the
//     table, language strings nest at most LANG_DEPTH deep; resolved
//     strings are kept for reuse up to MEMO_CHARS characters in all. The
//     listing holds at most NSIS_SCRIPT_CHARS characters; facts keep
//     FACT_ROWS rows a list (counts exact).
//   • Members: at most MAX_ENTRIES files listed (the archive's own cap, as
//     a 7z archive's), each read under the contents scan's per-file cap and
//     clock, sliced so the thread is handed back every YIELD_MS. A solid
//     stream is decoded front to back once: its decoder is kept between
//     reads in data order; a read before its place starts it again (charged
//     to the decode budget). Skipped-through bytes are work: charged to the
//     decode budget; the archive budget counts what is handed out.
//
// Writes nothing to findings itself but what SevenZRenderer.members says of
// a 7z archive stored in the payload; src/exe-contents.js writes the rest.
// Depends on constants.js, inner-files.js, src/codecs/ (Lzma, Bzip2,
// Inflate), and, at call time, SevenZRenderer.
// ════════════════════════════════════════════════════════════════════════════

const NsisInstaller = (() => {
  const SLICE = 256 * 1024;
  const YIELD_MS = 30;
  const IDLE_MS = 20000;
  const STRING_CHARS = 8192;
  const STRING_SCAN = 65536;
  const LANG_DEPTH = 4;
  const MEMO_CHARS = 16 * 1024 * 1024;
  // What one kept string costs the memo besides its characters.
  const MEMO_ENTRY = 64;
  const PATH_CHARS = 1024;
  const FACT_ROWS = 500;
  const FACT_CHARS = 2 * 1024 * 1024;
  const VALUE_CHARS = 2048;
  // How often (in characters resolved) a string's walk reads the clock.
  const CLOCK_CHARS = 65536;
  const LIST_ITEMS = 4096;      // data items walked past the last one named (not solid)
  const fmt = (n) => Number(n).toLocaleString('en-US');
  const L = () => api.limits();
  const lim = (k, d) => { const P = L(); return (P && P[k]) || d; };

  const u32 = (b, p) => (p >= 0 && p + 4 <= b.length ? (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0 : -1);
  const i32 = (b, p) => (p >= 0 && p + 4 <= b.length ? (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) : 0);
  const u16 = (b, p) => (p >= 0 && p + 2 <= b.length ? b[p] | (b[p + 1] << 8) : -1);

  // ── Windows-1252, for ANSI strings ──────────────────────────────────────
  let cp1252 = null;
  function ansiTable() {
    if (cp1252) return cp1252;
    cp1252 = new Array(256);
    let dec = null;
    try { dec = typeof TextDecoder !== 'undefined' ? new TextDecoder('windows-1252') : null; } catch (_) { dec = null; } // loupe-allow:silent-catch — no such decoder: Latin-1 below
    for (let i = 0; i < 256; i++) cp1252[i] = dec ? dec.decode(new Uint8Array([i])) : String.fromCharCode(i);
    return cp1252;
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
          if (model) return { model, solid: false, method: m, dataStart: start + 4 + len, read: [fh, start + 4 + len], streamEnd, payloadEnd };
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
  // the language table chosen. Returns resolve(ptr, display) and stats.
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
    const esc = (c, display) => {
      if (!display) return c;
      if (c === '$') return '$$';
      if (c === '"') return '$\\"';
      if (c === '\r') return '$\\r';
      if (c === '\n') return '$\\n';
      if (c === '\t') return '$\\t';
      return c;
    };
    // `sub`: values of variables to put in (the files walk's $OUTDIR and
    // $_OUTDIR); such a string is not kept for reuse.
    function walk(ptr, display, depth, sub) {
      if (ptr < 0) {
        const id = -(ptr + 1);
        const p = langPtr(id);
        if (p === null) return '$(LSTR_' + id + ')';
        if (depth >= LANG_DEPTH) return '$(LSTR_' + id + ')';
        return walk(p, display, depth + 1, sub);
      }
      if (ptr >= nChars) return '';
      const key = ptr;
      const mm = memo[display ? 1 : 0];
      const reuse = depth === 0 && !sub;
      if (reuse && mm.has(key)) return mm.get(key);
      let out = '';
      let i = ptr;
      const stop = Math.min(nChars, ptr + STRING_SCAN);
      while (i < stop && out.length < STRING_CHARS) {
        const c = at(i++);
        if (!c) break;
        if (++budget.chars % CLOCK_CHARS === 0 && budget.deadline > 0 && Date.now() > budget.deadline) throw LATE;
        if (isCode(c)) {
          if (c === SKIP) {
            if (i >= stop) break;
            const d = at(i++);
            out += esc(m.unicode ? String.fromCharCode(d) : A[d], display);
            continue;
          }
          let lo, hi;
          if (m.unicode) { if (i >= stop) break; const v = at(i++); lo = v & 0xFF; hi = v >> 8; } else { if (i + 1 >= stop) break; lo = at(i++); hi = at(i++); }
          if (c === SHELLC) { out += shellName(lo, hi); continue; }
          const n = ((hi & 0x7F) << 7) | (lo & 0x7F);
          if (c === VAR) out += sub && sub.has(n) ? sub.get(n) : varName(n);
          else if (c === LANG) out += depth >= LANG_DEPTH ? '$(LSTR_' + n + ')' : walk(-(n + 1), display, depth + 1, sub);
          continue;
        }
        out += esc(m.unicode ? String.fromCharCode(c) : A[c], display);
      }
      if (out.length > STRING_CHARS) out = out.slice(0, STRING_CHARS);
      if (out.length >= STRING_CHARS || (i >= stop && i < nChars && at(i))) out += '…';
      if (reuse && memoChars + out.length + MEMO_ENTRY <= MEMO_CHARS) { mm.set(key, out); memoChars += out.length + MEMO_ENTRY; }
      return out;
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
    return { resolve: (ptr, display, sub) => { budget.strings++; return walk(ptr | 0, !!display, 0, sub && sub.size ? sub : null); }, lead, nChars, langPtr };
  }

  // Whether an ANSI table's codes are NSIS 3's (1..4) or NSIS 2's
  // (252..255): a variable or language code is followed by two bytes with
  // their top bits set (CODE_SHORT); the reading whose codes fit more often
  // wins, NSIS 3's on a tie.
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

  // ── The script walk ────────────────────────────────────────────────────
  // One pass over the entries: what each instruction is, the files it
  // writes (File, WriteUninstaller, binary registry data), the calls that
  // matter, and the listing text. The files first, over all entries, under
  // the clock; then the listing.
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
    let dupes = 0;
    // The stub's $OUTDIR (set by SetOutPath) and $_OUTDIR (where makensis
    // keeps it while `File /r` descends), as the instructions before set
    // them, in the order they lie.
    const sub = new Map();
    const OUTDIR = 22, _OUTDIR = 31;
    let named = 0;
    // At most `keepMax` files kept (the first, in the order the script
    // writes them); the rest counted. A name is kept to PATH_CHARS.
    const add = (f) => {
      if (f.name.length > PATH_CHARS) f.name = f.name.slice(0, PATH_CHARS) + '…';
      const k = f.kind + '\u0000' + f.name + '\u0000' + f.data;
      if (seen.has(k)) { dupes++; return; }
      named++;
      if (files.length >= keepMax) return;
      seen.add(k);
      files.push(f);
    };
    let i = 0;
    const timedOut = () => stops.push('the script was walked for the files it writes only to instruction ' + fmt(i) + ' of ' + fmt(nEnt) + ' (out of time)');
    try {
    for (; i < nEnt; i++) {
      if ((i & 63) === 0 && late()) { timedOut(); break; }
      const e = ent(i);
      const w = e[0];
      if (w === 11 && e[2]) sub.set(OUTDIR, S.resolve(e[1], false, sub));
      else if (w === 25 && (e[1] === OUTDIR || e[1] === _OUTDIR) && !e[3] && !e[4]) sub.set(e[1], S.resolve(e[2], false, sub));
      else if (w === 20) {
        const name = S.resolve(e[2], false);
        const outdir = sub.has(OUTDIR) ? sub.get(OUTDIR) : '$OUTDIR';
        const full = absolute(name, S.lead(e[2])) ? S.resolve(e[2], false, sub) : (trimSlashes(outdir) + '\\' + name);
        add({ kind: 'file', entry: i, name: full, data: e[3] >>> 0 });
      } else if (w === 62) {
        const name = S.resolve(e[1], false, sub);
        const full = absolute(name, S.lead(e[1])) ? name : S.resolve(e[4], false, sub);
        add({ kind: 'uninstaller', entry: i, name: full, data: e[2] >>> 0, icon: e[3] });
      } else if (w === 51 && e[5] === 3) {
        add({ kind: 'regbin', entry: i, name: '[registry data]\\' + rootName(e[1]) + '\\' + S.resolve(e[2], false) + '\\' + S.resolve(e[3], false), data: e[4] >>> 0 });
      }
    }
    } catch (err) {
      if (err !== LATE) throw err;
      timedOut();
    }
    return { files, walked: i, stops, dupes, named, timed: i < nEnt };
  }

  // The listing: pages, sections and functions marked where their code
  // starts, each instruction on a line with its index and its strings.
  function listing(m, S, deadline, facts) {
    const h = m.h;
    const maxChars = lim('NSIS_SCRIPT_CHARS', 8 * 1024 * 1024);
    const lines = [];
    let chars = 0, cut = false, timed = false;
    const add = (s) => {
      if (cut) return;
      if (chars + s.length + 1 > maxChars) { cut = true; return; }
      lines.push(s);
      chars += s.length + 1;
    };
    const late = () => deadline > 0 && Date.now() > deadline;
    const q = (ptr) => '"' + S.resolve(ptr, true) + '"';
    const eOff = m.blocks[NB.ENTRIES].off, nEnt = m.blocks[NB.ENTRIES].num;
    const ent = (i) => { const p = eOff + 28 * i; return [i32(h, p), i32(h, p + 4), i32(h, p + 8), i32(h, p + 12), i32(h, p + 16), i32(h, p + 20), i32(h, p + 24)]; };
    // Where code starts: sections, callbacks, page functions, Call targets.
    const marks = new Map();
    const mark = (i, s) => { if (i >= 0 && i < nEnt) { const a = marks.get(i) || []; if (a.length < 8) a.push(s); marks.set(i, a); } };
    const fnName = new Map();
    const fn = (addr, name) => { if (addr >= 0 && addr < nEnt && !fnName.has(addr)) { fnName.set(addr, name); mark(addr, 'Function ' + name); } };
    const pre = m.uninst ? 'un.' : '';
    const short = (t) => (t.length > 256 ? t.slice(0, 256) + '…' : t);
    let nSections = 0;
    const pages = [];
    try {
    if (m.std) {
      const cb = ['.onInit', '.onInstSuccess', '.onInstFailed', '.onUserAbort', '.onGUIInit', '.onGUIEnd', '.onMouseOverSection', '.onVerifyInstDir', '.onSelChange', '.onRebootFailed'];
      const base = (m.wide ? 4 + 96 : 4 + 64) + 40;
      cb.forEach((n, k) => fn(i32(h, base + 4 * k), (m.uninst ? n.replace('.on', 'un.on') : n)));
    }
    const sb = m.blocks[NB.SECTIONS];
    for (let k = 0; k < sb.num; k++) {
      if ((k & 63) === 0 && late()) throw LATE;
      const p = sb.off + k * m.secSize;
      const flags = i32(h, p + 8), code = i32(h, p + 12), size = i32(h, p + 16);
      nSections++;
      // A section group's start and end hold no code of their own.
      if (!(flags & 6)) mark(code, 'Section "' + short(S.resolve(i32(h, p), true)) + '"' + (size > 0 ? ' ; ' + fmt(size) + ' instructions' : ''));
    }
    const pb = m.blocks[NB.PAGES];
    for (let k = 0; k < pb.num; k++) {
      if ((k & 63) === 0 && late()) throw LATE;
      const p = pb.off + 64 * k;
      const wp = i32(h, p + 4);
      const pg = { kind: wp >= 0 && wp < PAGES.length ? PAGES[wp] : 'page' + wp, pre: i32(h, p + 8), show: i32(h, p + 12), leave: i32(h, p + 16) };
      pages.push(pg);
      fn(pg.pre, pre + 'page_' + k + (pg.kind === 'custom' ? '_create' : '_pre'));
      fn(pg.show, pre + 'page_' + k + '_show');
      fn(pg.leave, pre + 'page_' + k + '_leave');
    }
    for (let i = 0; i < nEnt; i++) {
      if ((i & 4095) === 0 && late()) throw LATE;
      const p = eOff + 28 * i;
      if (i32(h, p) === 5 && i32(h, p + 4) > 0) fn(i32(h, p + 4) - 1, pre + 'func_' + (i32(h, p + 4) - 1));
    }
    } catch (err) {
      if (err !== LATE) throw err;
      timed = true;
    }
    facts.sections = nSections;
    facts.pages = pages.slice(0, 64).map(p => p.kind);
    facts.functions = fnName.size;
    add('; NSIS ' + (m.codes === 3 ? '3' : '2') + ' ' + (m.uninst ? 'uninstaller' : 'installer') + ' script, as Loupe lists it from the compiled header');
    add('; ' + (m.unicode ? 'Unicode' : 'ANSI') + ' strings' + (m.target64 ? ', 64-bit target' : '') + '; ' + fmt(pages.length) + ' pages, ' + fmt(nSections) + ' sections, ' + fmt(fnName.size) + ' functions, ' + fmt(nEnt) + ' instructions');
    add('; Strings are shown resolved: $NAME a variable or folder, $$ a literal "$"; user variables are $var_N (their names are not kept)');
    let inFn = false;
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
    for (let k = 0; k < pages.length; k++) {
      if ((k & 63) === 0 && late()) throw LATE;
      const pg = pages[k];
      add((m.uninst ? 'UninstPage ' : 'Page ') + pg.kind + [pg.pre, pg.show, pg.leave].map(a => (a >= 0 && fnName.has(a) ? ' ' + fnName.get(a) : '')).join(''));
    }
    add('');
    for (let i = 0; i < nEnt; i++) {
      if ((i & 63) === 0 && late()) { timed = true; break; }
      if (cut) break;
      const mk = marks.get(i);
      if (mk) { for (const s of mk) { add(''); add(s); } inFn = mk.some(s => s.startsWith('Function')); }
      const e = ent(i);
      add('  ' + i + ': ' + line(e, m, S, q, fnName, facts));
      // A plug-in call's arguments are the Pushes right before it.
      if (e[0] === 31 && !e[2] && !e[3]) { if (facts._pushes.length < 64) facts._pushes.push(e[1]); }
      else facts._pushes.length = 0;
      if (e[0] === 1 && inFn) { add('FunctionEnd'); inFn = false; }
    }
    } catch (err) {
      if (err !== LATE) throw err;
      timed = true;
    }
    if (timed) lines.push('; … the listing stopped here: out of time');
    if (cut) lines.push('; … the listing stopped here: over the ' + fmt(maxChars) + ' characters Loupe writes');
    return { text: lines.join('\n') + '\n', cut, timed };
  }

  // One instruction as a line. `facts` collects the calls that matter.
  function line(e, m, S, q, fnName, facts) {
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
      const r = row.map(v => (v.length > VALUE_CHARS ? v.slice(0, VALUE_CHARS) + '…' : v));
      for (const v of r) facts.chars += v.length;
      l.rows.push(r);
    };
    const str = (p) => S.resolve(p, false);
    switch (name) {
      case null: return 'Invalid opcode ' + w + ' [' + [a, b, c, d, x, y].join(', ') + ']';
      case 'Invalid': return 'Invalid opcode 0';
      case 'Return': return 'Return';
      case 'Nop': return a ? 'Goto ' + jmp(a) : 'Nop';
      case 'Abort': return 'Abort ' + q(a);
      case 'Quit': return 'Quit';
      case 'Call': { const t = a - 1; return 'Call ' + (a > 0 ? (fnName.get(t) || '@' + t) : a < 0 ? v(-a - 1) : '?'); }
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
          const args = facts._pushes.map(p => S.resolve(p, false)).reverse();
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
  });

  class Payload {
    constructor(bytes, model, ctx) {
      this.bytes = bytes;
      this.m = model;
      this.findings = ctx.findings || null;
      this.archiveBudget = ctx.archiveBudget || null;
      this.decodeBudget = ctx.decodeBudget || null;
      this.run = null;          // the solid stream's decoder: { s, pos, timer }
      this.dead = null;         // the solid stream's stop: { pos, why, message, memberWhy }
      this.last = null;         // { key, out }: the last item read (files may share one)
      this.restarts = 0;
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

    async _read(item, path, cap) {
      const limit = Number.isFinite(cap) && cap > 0 ? cap : lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
      if (this.last && this.last.key === item.key) {
        if (item.last) this._atEnd(path);
        return this._hand(this.last.out.slice(), path);
      }
      const ctl = this._ctl(path);
      let out;
      if (item.uninst) out = await this._uninst(item, path, limit, ctl);
      else {
        const r = await this._item(item.off, path, limit, false, ctl);
        out = r.out;
        if (item.last) this._atEnd(path);
      }
      this.last = { key: item.key, out };
      return this._hand(out, path);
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
    // installer's bytes up to its firstheader with the icon records copied
    // over them (each a size, an offset and the bytes, to a size of zero; a
    // record that does not fit the stub is not copied), then the item that
    // follows the icon data where its read left off; without, the item at
    // its offset alone.
    async _uninst(item, path, limit, ctl) {
      if (!(item.icon > 0)) return (await this._item(item.off, path, limit, false, ctl)).out;
      const fh = this.m.fh;
      if (fh > limit) throw InnerFiles.stop('size', fmt(fh) + ' bytes of stub alone, over the ' + Codecs.fmtSize(limit) + ' read here');
      const ic = await this._item(item.off, path, item.icon, true, ctl);
      const data = await this._item(ic.next, path, limit - fh, false, ctl);
      const pre = this.bytes.slice(0, fh);
      const icon = ic.out;
      for (let p = 0, n = 0; p + 8 <= icon.length && n < 4096; n++) {
        const size = u32(icon, p), at = u32(icon, p + 4);
        if (size === 0) break;
        p += 8;
        if (p + size > icon.length) break;
        if (at + size <= pre.length) pre.set(icon.subarray(p, p + size), at);
        p += size;
      }
      const all = new Uint8Array(pre.length + data.out.length);
      all.set(pre, 0);
      all.set(data.out, pre.length);
      if (item.last) this._atEnd(path);
      return all;
    }

    // The item at data offset `off`: its length word (not solid: top bit
    // set when compressed), then its bytes, at most `limit` (`exact`: as
    // much of it as `limit` asks, as the stub reads icon data; else more
    // is a stop for its size). { out, next }: `next`, the data offset where
    // the stub's next read starts.
    async _item(off, path, limit, exact, ctl) {
      return this.m.solid ? this._solidItem(off, path, limit, exact, ctl) : this._blockItem(off, path, limit, exact, ctl);
    }

    async _blockItem(off, path, limit, exact, ctl) {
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
        return { out: data.slice(0, n), next: off + 4 + n };
      }
      if (this.decodeBudget && this.decodeBudget.remaining <= 0) throw this.fail('limit', this.decodeBudget.reason || 'the decode budget is spent', path, 'budget');
      const s = open(this.m.method, data, this.opts(ctl.deadline, limit + 1));
      const parts = [];
      let n = 0;
      for (;;) {
        const c = s.read(Math.min(SLICE, limit + 1 - n));
        if (c === null) break;
        if (c.length) { parts.push(c); n += c.length; }
        if (n > limit) {
          if (exact) break;
          throw InnerFiles.stop('size', 'it unpacks to more than the ' + Codecs.fmtSize(limit) + ' read here');
        }
        await ctl.pause();
      }
      const out = join(parts, exact ? Math.min(n, limit) : n);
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
      // A stream with an end (deflate, bzip2) that ends inside its block:
      // the rest of the block is nobody's.
      if (!err && !exact) {
        const left = len - endOf(s);
        if (left > 0) this.say('slack', path + ': its data block holds ' + fmt(left) + ' bytes after the end of its compressed stream');
      }
      return { out, next: off + 4 + len };
    }

    async _solidItem(off, path, limit, exact, ctl) {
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
        r = this.run = { s, pos: 0, timer: null, sig, deadline: 0 };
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
        r.pos += c.length;
        await ctl.pause();
      }
      const lw = await this._take(r, 4, ctl);
      if (lw.length < 4) throw this._stopped(r, path, 0);
      // A length the stub reads as negative gives no bytes.
      const len = i32(lw, 0) < 0 ? 0 : u32(lw, 0);
      const n0 = exact ? Math.min(len, limit) : len;
      if (n0 > limit) {
        this.idle();
        throw InnerFiles.stop('size', fmt(len) + ' bytes, over the ' + Codecs.fmtSize(limit) + ' read here');
      }
      const out = await this._take(r, n0, ctl);
      if (out.length < n0) {
        if (!out.length) throw this._stopped(r, path, 0);
        this._stopped(r, path, out.length);
        return { out, next: r.pos - this.m.dataPos };
      }
      r.deadline = 0;
      this.idle();
      return { out, next: r.pos - this.m.dataPos };
    }

    // Up to `n` bytes of the solid stream from where it is.
    async _take(r, n, ctl) {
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

    // After the last item the script names, in a solid stream: one step
    // more. Data there is bytes nothing names (an item ReserveFile put
    // there, or bytes added): said, with how much (up to 16 MiB looked at).
    _atEnd(path) {
      const r = this.run;
      if (!this.m.solid || !r) return;
      const c = r.s.read(1);
      if (c && c.length) {
        let extra = c.length;
        for (let k = 0; k < 64; k++) { const d = r.s.read(SLICE); if (!d) break; extra += d.length; }
        this.say('slack', path + ' is the last file the script names; the solid stream goes on for ' + fmt(extra) + (extra > 64 * SLICE ? ' bytes or more' : ' bytes') + ' after it');
      } else if (c === null && !r.s.error) {
        // A stream with an end (deflate, bzip2) that ends before where the
        // firstheader puts its end: the bytes between are nobody's.
        const left = (this.m.streamEnd - this.m.start) - endOf(r.s);
        if (left > 0) this.say('slack', path + ' is the last file the script names; its solid stream ends ' + fmt(left) + ' bytes before where the firstheader puts the end of the data');
      }
      this.drop();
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
    m.unicode = sEnd - sOff >= 2 && m.h[sOff] === 0 && m.h[sOff + 1] === 0;
    m.codes = m.unicode ? 3 : ansiCodes(m.h, sOff, sEnd);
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
    else claim(m.start, ld.read[1], 'the NSIS header block');
    if (info.crc && fh + total <= bytes.length && total >= 32) claim(fh + total - 4, fh + total, 'the NSIS installer\'s CRC');

    // The files, then the listing, under one clock.
    const deadline = Date.now() + (P.NSIS_SCRIPT_MS || 5000);
    const sb = { chars: 0, strings: 0, deadline };
    const S = strings(m, sb);
    // A string resolved outside the walks: nothing once the clock is out.
    const one = (ptr) => { try { return S.resolve(ptr, false); } catch (e) { if (e === LATE) return null; throw e; } };
    const maxEntries = lim('MAX_ENTRIES', 10000);
    const wk = walkScript(m, S, deadline, maxEntries);
    info.stops.push(...wk.stops);
    const facts = { calls: {}, _pushes: [], chars: 0 };
    // Pushes before a plug-in call are its arguments: kept as the listing
    // walks (a Push clears nothing; a call takes those since the last).
    const lst = listing(m, S, deadline, facts);
    delete facts._pushes;
    delete facts.chars;
    info.calls = facts.calls;
    info.functions = facts.functions;
    info.pageKinds = facts.pages;
    if (m.std) {
      const base = (m.wide ? 4 + 96 : 4 + 64);
      const idir = i32(m.h, base + 40 + 40 + 132);
      if (idir) info.installDir = one(idir);
    }
    info.name = one(-3) || null;
    if (lst.cut) info.stops.push('the listing is cut at ' + fmt(lim('NSIS_SCRIPT_CHARS', 8 * 1024 * 1024)) + ' characters');
    if (lst.timed) info.stops.push('the listing stopped: out of time');
    const scriptName = m.uninst ? '[NSIS uninstaller script].nsi' : '[NSIS script].nsi';
    const text = lst.text;
    // Its size in UTF-8, counted without encoding it.
    let utf8 = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c < 0x80) utf8 += 1;
      else if (c < 0x800) utf8 += 2;
      else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xFC00) === 0xDC00) { utf8 += 4; i++; }
      else utf8 += 3;
    }
    const script = InnerFiles.entry(scriptName, utf8, () => new TextEncoder().encode(text));
    script.kind = 'text';
    script.nsisScript = true;
    out.script = script;
    info.scriptChars = text.length;
    out.scriptText = text;

    // The members, in the order their data lies (a solid stream is then
    // decoded once, front to back). Two files the script writes from one
    // item are each listed (the second read is the first's bytes again).
    const pay = new Payload(bytes, m, c);
    out.pay = pay;
    const used = wk.files.slice().sort((a, b) => (a.data - b.data) || (a.entry - b.entry));
    info.files = wk.files.filter(f => f.kind === 'file').length;
    info.duplicates = wk.dupes;
    info.uninstallers = wk.files.filter(f => f.kind === 'uninstaller').length;
    if (wk.named > used.length) {
      info.files += wk.named - used.length;
      info.stops.push(fmt(wk.named) + ' files named; the first ' + fmt(used.length) + ' the script writes are listed');
    }
    // A file list cut short (by the cap or the clock) takes nothing out of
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
    used.forEach((f, k) => {
      const path = names[k];
      const it = { off: f.data, key: f.kind + ':' + f.data, last: k === used.length - 1 };
      if (f.kind === 'uninstaller') { it.uninst = true; it.icon = f.icon; }
      let size = 0;
      if (!m.solid) {
        // What the stub reads: the item (an uninstaller: its icon item and
        // the item after it); a stored one's size is known now.
        const first = blockAt(f.data);
        named.add(f.data);
        if (first) claim(first.at, first.at + 4 + first.len, 'the NSIS installer\'s data blocks');
        let main = first;
        if (it.uninst && f.icon > 0 && first) {
          const nx = itemAfter(bytes, m, f.data, f.icon);
          named.add(nx);
          main = blockAt(nx);
          if (main) claim(main.at, main.at + 4 + main.len, 'the NSIS installer\'s data blocks');
        }
        if (main && main.stored) {
          size = main.len + (it.uninst && f.icon > 0 ? fh : 0);
          // A 7z archive stored as it is, larger than the contents scan
          // reads of one file: read in place by the 7z reader, its files
          // files inside the program (an electron-builder installer
          // carries its application so).
          if (f.kind === 'file' && main.len > lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024) && typeof SevenZRenderer !== 'undefined'
            && bytes[main.at + 4] === 0x37 && bytes[main.at + 5] === 0x7A && bytes[main.at + 6] === 0xBC && bytes[main.at + 7] === 0xAF
            && bytes[main.at + 8] === 0x27 && bytes[main.at + 9] === 0x1C) {
            sevenZ.push({ path, at: main.at + 4, len: main.len });
            return;
          }
        }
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
    // said when its last named file is read.
    if (!m.solid) {
      const end = Math.min(bytes.length, fh + total - (info.crc ? 4 : 0));
      let p = m.dataStart, k = 0, extra = 0;
      while (p + 4 <= end && k < LIST_ITEMS) {
        const w = u32(bytes, p);
        const len = w & 0x7FFFFFFF;
        if (p + 4 + len > end) break;
        const off = p - m.dataStart;
        if (!named.has(off) && out.members.length < maxEntries) {
          extra++;
          const path = '[NSIS data at ' + fmt(off) + ']';
          const it = { off, key: 'unnamed:' + off };
          const e = InnerFiles.entry(path, (w & 0x80000000) ? 0 : len, () => pay.read(it, path));
          e.owner = pay;
          e.nsis = 'unnamed';
          out.members.push(e);
          claim(p, p + 4 + len, 'the NSIS installer\'s data blocks');
        }
        p += 4 + len;
        k++;
      }
      info.unnamed = extra;
    }
    info.listed = out.members.length;
    // A 7z archive stored in the payload, read in place (at most 4).
    for (const z of sevenZ.slice(0, 4)) {
      let r = null;
      try { r = SevenZRenderer.members(bytes.subarray(z.at, z.at + z.len), z.path, c.findings || null); } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        out.incomplete.push({ what: 'a 7z archive stored in the NSIS installer could not be read', why: z.path + ': ' + ((e && e.message) || 'unreadable'), severity: 'medium' });
        continue;
      }
      const files = r.parsed && Array.isArray(r.parsed.files) ? r.parsed.files.filter(x => x && !x.isDir).length : r.entries.length;
      info.inArchive = { path: z.path, offset: z.at, size: z.len, files, listed: r.entries.length };
      if (r.parsed) (out.sevenZParsed || (out.sevenZParsed = [])).push(r.parsed);
      for (const e of r.entries) { e.path = z.path + '/' + e.path; e.nsis = 'archive'; out.members.push(e); }
    }
    for (const e of out.members) e.source = 'nsis';
    if (partial) out.claims.length = 0;
    // Bytes of the payload no block is read from (between and after the
    // data blocks of an installer whose items are compressed one by one):
    // left to the program's listing, and the wrapper says it was unpacked
    // only in part.
    else info.unread = unreadIn(out.claims, fh, Math.min(bytes.length, fh + total));
    return out;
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


  // What the wrapper card says.
  function unpacked(info, rows) {
    if (!info || !info.version) return null;
    const left = [];
    for (const s of info.stops || []) left.push(s);
    if (info.unread > 0) left.push(fmt(info.unread) + ' byte' + (info.unread === 1 ? '' : 's') + ' inside its payload that no data block is read from are not unpacked: they are left to the program\'s listing');
    const what = info.listed === 0 ? 'its script names no file' : (info.listed === 1 ? 'the one file its script names is a file inside it' : 'the ' + fmt(info.listed) + ' files its script names are files inside it');
    const z = info.inArchive ? '; the 7z archive ' + info.inArchive.path + ' in it is read in place: its ' + fmt(info.inArchive.listed) + ' files are files inside it' : '';
    if (!left.length && Array.isArray(rows) && rows.length) left.push('its reader says: ' + rows.slice(0, 3).join('; ') + (rows.length > 3 ? '; and ' + fmt(rows.length - 3) + ' more' : ''));
    const base = 'read by the NSIS installer reader (' + info.version + ', ' + (info.unicode ? 'Unicode' : 'ANSI') + ', ' + info.method + (info.solid ? ', solid' : '') + '): ' + what + z + '; its script is a file inside it and its facts';
    if (left.length) return { unpacked: 'partly', why: base + '; ' + left.join('; ') };
    return { unpacked: 'yes', why: base };
  }

  const api = { read, unpacked, parseHeader, IDLE_MS, SLICE, YIELD_MS, _live: live, limits: () => (typeof PARSER_LIMITS !== 'undefined' ? PARSER_LIMITS : {}) };
  return api;
})();

if (typeof window !== 'undefined') window.NsisInstaller = NsisInstaller;
