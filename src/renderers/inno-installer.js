'use strict';
// ════════════════════════════════════════════════════════════════════════════
// inno-installer.js — an Inno Setup installer, read as its loader and its
// Setup program read it: the files its setup data installs become files
// inside the program (each under the destination its entry names), the
// Setup program the loader unpacks and runs is one of them, the DLLs Setup
// writes and loads from its setup data are others, and what the setup data
// says the installer does ([Setup], [Files], [Run], [Registry], [Icons],
// [Tasks], …) with its compiled Pascal script ([Code]) becomes a listing,
// facts and a text file inside the program, so the indicator sweep, the
// rules and the decoders read it.
//
//   InnoInstaller.read(bytes, hit, ctx) → { info, script, members,
//                                           incomplete, claims, pay }
//     bytes   the program
//     hit     ExeWrappers' `inno` hit (src/exe-wrappers.js): `loader`, the
//             loader's offset table where the loader reads it (the setup
//             data's offset, the files' offset, the Setup program's)
//     ctx     { findings, archiveBudget, decodeBudget }: the program's
//             findings (a read says what it finds there), the load's
//             budgets, charged by the setup data's decode and by every
//             read (the top of the decode budget's chain also keeps the
//             load's script clock)
//   info     the facts (`exeInfo.inno`): version, layout, compression,
//            counts, the entries (kept up to FACT_ROWS a kind), the Pascal
//            script's functions, imports and strings, what was not read
//   script   the listing as a file inside (InnerFiles entry, kind 'iss')
//   members  the Setup program; what the setup data carries that is a
//            file of its own (the DLLs Setup writes and loads, the licence
//            and information texts, each language's messages and texts,
//            every wizard image, and the compiled Pascal script when its
//            listing is not whole), each named by its bytes; the files the
//            [Files] entries name, in the order their data lies: InnerFiles
//            entries, each `read()` decoding what it needs
//   claims   [{ start, end, label }]: what Setup and the loader read and
//            Loupe read the same way: the setup data (its id, its
//            encryption header, its two blocks, as far as their streams
//            go), the Setup program's block, each chunk a listed file is
//            read from (its magic and its compressed bytes). A read that
//            does not pass on everything it read claims nothing: its
//            files, its entries of any kind, its setup data's pieces, its
//            Pascal script or its listing as a file inside cut by a cap, a
//            clock or damage. The program's listing takes them out all
//            together or not at all (src/exe-contents.js, `fits`).
//
//   InnoInstaller.unpacked(info, rows) → { unpacked, why } | null
//     What the wrapper card says.
//
// The layout. The loader's offset table (src/exe-wrappers.js reads it)
// gives the setup data's offset (setup-0), the files' (setup-1; 0 when they
// are in disk slices outside the file) and the Setup program's (a
// compressed block, a call-instruction filter, a CRC). The setup data is a
// 64-byte id ("Inno Setup Setup Data (6.7.0)"), from 6.5.0 a CRC and an
// encryption header (full encryption: nothing more is read), then two
// compressed blocks (Compression.Base.pas TCompressedBlockReader: a CRC of
// a five-byte header — stored size, compressed flag —, then 4,096-byte
// chunks, each after its CRC; LZMA1 inside). The first holds the header,
// then each kind of entry in turn, wizard images and the DLLs Setup
// writes and loads; the second the file locations. Each record is its
// String and AnsiString fields (a 32-bit length, then bytes: UTF-16 in a
// Unicode build), then its fixed fields as the Delphi compiler lays them
// out (Shared.SetupEntFunc.pas SECompressedBlockRead). Those layouts, per
// release, are in src/renderers/inno-layouts.js, generated from Inno
// Setup's own Shared.Struct.pas (scripts/misc/gen_inno_layouts.py). A
// file location names a chunk (its offset after the setup-1 start, a
// "zlb\x1a" magic, then the compressed stream: LZMA1, LZMA2, zlib, bzip2 or
// stored) and where the file lies in it once decoded; the file then goes
// through Inno's call-instruction filter if its location says so and has
// its checksum (SHA-1, SHA-256 from 6.4.0) checked. innoextract (zlib
// licence) is the oracle and the reference for the structures it knows;
// nothing is taken from Inno Setup but the layout of its records.
//
// What the installer's build is is taken from the setup data's own id (the
// id Setup checks before it reads anything). One id is written by more than
// one release with different layouts (5.5.7 to 5.6.1 all write
// "(5.5.7)"): the Setup program the loader unpacks says which release it
// is (its version resource's fixed file version); where it does not, the
// layouts are tried in turn and the first that reads to the end of both
// blocks is taken, said as a guess (a medium row). An id with no layout
// (before 5.4.2, a modified Inno Setup, a release after this table) is
// named with its version, and nothing is read from a guessed layout.
//
// The listing states the setup data and the script, not a run: each entry
// as the data states it, its conditions (Check, Tasks, Components,
// Languages, BeforeInstall / AfterInstall) as written; the Pascal script
// as its functions, the external functions it imports and its string
// constants, each function's calls and strings in the order its bytecode
// holds them. Nothing follows control flow or decides what would run.
//
// Bounds (hostile input is the normal case):
//   • The setup data's blocks decode to at most INNO_SETUP_BYTES (charged
//     to the load's decode budget) under a clock of INNO_SETUP_MS; a count
//     is checked against what the bytes left could hold before a loop.
//   • Memory is bounded by what is kept, counted in characters as it is
//     kept, never by a number of items whose size the file chooses. Each
//     kind of entry ([Setup]'s values, [Run], [Registry], [Files], …) has
//     an allowance of its own (SHARE units of INNO_ENTRY_CHARS) for its
//     listing's lines, its facts' rows and its files' names: cheap entries
//     of one kind never take what another needs. A line is written into
//     one buffer from the decoded bytes, its values whole, and is made only
//     if it fits; an entry that does not fit is not kept (the entries after
//     it still are), counted, and said where its section ends and in one
//     row; its facts' row says it was not kept. The facts and the card cut
//     a value at VALUE_CHARS (a file's name at PATH_CHARS) with a mark that
//     gives its length; FACT_ROWS entries a kind (counts exact); MAX_ENTRIES
//     files, and the file locations those name (the others are read past);
//     BLOB_FILES pieces of the setup data as files inside (the rest said).
//     The Pascal script's walk keeps its listing and its facts within
//     INNO_SCRIPT_CHARS (see `ifps`); IFPS_ITEMS types or procedures (more
//     is a stop), whose names are kept as where they lie.
//   • The Pascal script's walks of a load share one clock, INNO_SCRIPT_MS,
//     kept on the top of the decode budget's chain (as the NSIS reader's
//     script clock is); a walk reads it every 256 instructions.
//   • Every stop of a walk is a row: an entry not kept, a script function
//     that stops at a byte no instruction starts with, the clock, an
//     allowance, script bytes no declaration or function covers. The
//     listing as a file inside is cut at what the contents scan analyses of
//     a text (INNER_TEXT_BYTES): that cut is a row too, and the listing puts
//     what the installer runs and changes ([Setup], [Run], [UninstallRun],
//     [Registry], [INI], [Icons], [Code]) before what it lists in bulk.
//   • Files are read under the contents scan's per-file cap and clock,
//     sliced so the thread is handed back every YIELD_MS. Each file is read
//     as its own location says (the chunk's start, compressed or stored,
//     its compressed size, encryption: what Setup does when that file opens
//     the chunk); locations of one chunk that disagree are said once. A
//     chunk is decoded front to back once: its decoder is kept between
//     reads in data order, one chunk's at a time for an installer (and
//     other installers' let go, but for those of the containers a read is
//     inside), its window no larger than its files reach; a read of another
//     chunk lets it go, and a read before its place starts it again (charged
//     to the decode budget). Skipped-through bytes are charged to the decode
//     budget, what is handed out to the archive budget. Nothing is decoded
//     before a file is asked for. Bytes of a chunk no file location names
//     before or between its files are known from the locations and said
//     at once; a chunk's end is checked when its last file is read (at most
//     the per-file cap more, keeping nothing).
//
// Writes nothing to findings itself but what a read finds (damage, a
// chunk's end); src/exe-contents.js writes the rest. Depends on
// constants.js, inner-files.js, inno-layouts.js, hashes.js (SHA-1,
// SHA-256), src/codecs/ (Lzma, Bzip2, Inflate).
// ════════════════════════════════════════════════════════════════════════════

const InnoInstaller = (() => {
  const SLICE = 256 * 1024;
  const YIELD_MS = 30;
  const IDLE_MS = 20000;
  const VALUE_CHARS = 2048;
  const PATH_CHARS = 1024;
  // Pieces of the setup data that are files of their own (texts, images,
  // messages) listed as files inside; past it they are counted and said.
  const BLOB_FILES = 1024;
  const FACT_ROWS = 500;
  const LINES_FLAT = 4096;
  // How often (records) the setup data's walk reads its clock.
  const CLOCK_RECORDS = 1024;
  const fmt = (n) => Number(n).toLocaleString('en-US');
  const L = () => api.limits();
  const lim = (k, d) => { const P = L(); return (P && P[k]) || d; };
  const own = (o, k) => !!o && Object.prototype.hasOwnProperty.call(o, k);

  const u16 = (b, p) => (p >= 0 && p + 2 <= b.length ? b[p] | (b[p + 1] << 8) : -1);
  const u32 = (b, p) => (p >= 0 && p + 4 <= b.length ? (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0 : -1);
  const i32 = (b, p) => (p >= 0 && p + 4 <= b.length ? (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) : 0);
  // A 64-bit little-endian value as a Number; past 2^53 it is Infinity
  // (no offset or size in a file is that large).
  function u64(b, p) {
    const lo = u32(b, p), hi = u32(b, p + 4);
    if (lo < 0 || hi < 0) return -1;
    return hi >= 0x200000 ? Infinity : hi * 4294967296 + lo;
  }
  const hex = (b, s, e) => { let o = ''; for (let i = s; i < e; i++) o += (b[i] < 16 ? '0' : '') + b[i].toString(16); return o; };

  // ── Versions ───────────────────────────────────────────────────────────
  // A release as a number: a.b.c.d → a·2^24 + b·2^16 + c·2^8 + d.
  const V = (a, b, c, d) => ((a << 24) | (b << 16) | (c << 8) | (d || 0)) >>> 0;
  function verNum(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\.(\d{1,3}))?$/.exec(String(s || ''));
    return m ? V(+m[1], +m[2], +m[3], +(m[4] || 0)) : 0;
  }

  // The layouts of an id: [{ ver, releases, unicode, rec(name) }] in
  // release order, or null.
  const recMemo = new Map();
  function layoutsFor(id) {
    const T = typeof INNO_LAYOUTS !== 'undefined' ? INNO_LAYOUTS : null;
    if (!T || !own(T.ids, id)) return null;
    return T.ids[id].map((ref) => {
      const lay = T.layouts[ref.layout];
      return {
        index: ref.layout,
        releases: ref.releases.slice(),
        ver: verNum(ref.releases[0]),
        unicode: !!ref.unicode,
        rec: (name) => (own(lay, name) && Number.isInteger(lay[name]) && !name.startsWith('_') ? record(T, lay[name]) : null),
      };
    });
  }
  function record(T, k) {
    if (recMemo.has(k)) return recMemo.get(k);
    const r = T.records[k];
    const f = new Map();
    for (const [name, off, size, kind, list] of r[3]) f.set(name, { off, size, kind, names: list >= 0 ? T.lists[list] : null });
    const out = { strings: T.lists[r[0]], ansi: T.lists[r[1]], size: r[2], f };
    recMemo.set(k, out);
    return out;
  }

  // ── Strings ────────────────────────────────────────────────────────────
  let cp1252 = null;
  function ansiTable() {
    if (cp1252) return cp1252;
    cp1252 = new Uint16Array(256);
    let dec = null;
    try { dec = typeof TextDecoder !== 'undefined' ? new TextDecoder('windows-1252') : null; } catch (_) { dec = null; } // loupe-allow:silent-catch — no such decoder: Latin-1 below
    for (let i = 0; i < 256; i++) cp1252[i] = dec ? dec.decode(new Uint8Array([i])).charCodeAt(0) : i;
    return cp1252;
  }
  function fromCodes(b, n) {
    if (!(n > 0)) return '';
    if (n <= 4096) return String.fromCharCode.apply(null, b.subarray(0, n));
    const parts = [];
    for (let k = 0; k < n; k += 4096) parts.push(String.fromCharCode.apply(null, b.subarray(k, Math.min(n, k + 4096))));
    return parts.join('');
  }
  // `n` bytes at `p` as text (UTF-16LE, or Windows-1252), at most `max`
  // characters and "…": one flat string of its own.
  const TEXT = new Uint16Array(PATH_CHARS > VALUE_CHARS ? PATH_CHARS + 1 : VALUE_CHARS + 1);
  function text(d, p, n, wide, max) {
    const chars = wide ? n >> 1 : n;
    const k = Math.min(chars, max);
    if (wide) for (let i = 0; i < k; i++) TEXT[i] = d[p + 2 * i] | (d[p + 2 * i + 1] << 8);
    else { const A = ansiTable(); for (let i = 0; i < k; i++) TEXT[i] = A[d[p + i]]; }
    if (chars > k) { TEXT[k] = 0x2026; return fromCodes(TEXT, k + 1); }
    return fromCodes(TEXT, k);
  }
  // A value as the facts and the card show it: at most `max` characters;
  // a longer one is cut there with a mark that gives its length (it is
  // whole in the listing). `r`: [offset, bytes].
  function cutText(d, r, wide, max) {
    if (!r) return null;
    const chars = wide ? r[1] >> 1 : r[1];
    const s = text(d, r[0], r[1], wide, max);
    return chars > max ? s + '⟨' + fmt(chars) + ' characters⟩' : s;
  }

  // A character the listing shows by its code (⟨U+000A⟩), so that a value
  // can never make the listing show a line the setup data does not hold,
  // nor read differently from what it holds: controls (C0, C1, DEL), the
  // soft hyphen, the Arabic letter mark, the Mongolian vowel separator,
  // zero-width spaces and joiners, direction marks, embeddings, overrides
  // and isolates, line and paragraph separators, the word joiner and the
  // invisible operators (U+2060 to U+206F), the byte-order mark, the
  // interlinear annotation characters, a lone surrogate; and of the astral
  // planes the tag characters (U+E0000 to U+E007F).
  const hidden = (c) => c < 0x20 || (c >= 0x7F && c < 0xA0) || c === 0xAD || c === 0x061C || c === 0x180E
    || (c >= 0x200B && c <= 0x200F) || (c >= 0x2028 && c <= 0x202E) || (c >= 0x2060 && c <= 0x206F)
    || c === 0xFEFF || (c >= 0xFFF9 && c <= 0xFFFB) || (c >= 0xD800 && c <= 0xDFFF);

  // One line of the listing, written into one buffer as it is copied from
  // the decoded bytes, at most `cap` characters (past it the line is not
  // made: `done()` gives null), and made into one flat string at its end.
  // Values are quoted as Inno Setup writes them ("…", a quote doubled) and
  // the characters above shown by their code.
  class Buf {
    constructor() { this.b = new Uint16Array(256); this.n = 0; this.cap = 0; this.over = false; }
    start(cap) { this.n = 0; this.cap = Math.max(0, cap); this.over = false; return this; }
    room(k) {
      if (this.over) return false;
      if (this.n + k > this.cap) { this.over = true; return false; }
      if (this.n + k > this.b.length) {
        const g = new Uint16Array(Math.min(this.cap, Math.max(this.n + k, 2 * this.b.length)));
        g.set(this.b.subarray(0, this.n));
        this.b = g;
      }
      return true;
    }
    c(x) { if (this.room(1)) this.b[this.n++] = x; return this; }
    s(str) {
      if (this.room(str.length)) for (let i = 0; i < str.length; i++) this.b[this.n++] = str.charCodeAt(i);
      return this;
    }
    code(cp) { return this.s('⟨U+' + cp.toString(16).toUpperCase().padStart(4, '0') + '⟩'); }
    one(x) {
      if (x === 0x22) { this.c(0x22); this.c(0x22); } else if (hidden(x)) this.code(x); else this.c(x);
    }
    pair(x, y) {
      const cp = 0x10000 + ((x - 0xD800) << 10) + (y - 0xDC00);
      if (cp >= 0xE0000 && cp <= 0xE007F) this.code(cp);
      else { this.c(x); this.c(y); }
    }
    // `n` bytes at `p` of `d` (UTF-16LE, or Windows-1252), unquoted.
    raw(d, p, n, wide) {
      if (wide) {
        const end = p + (n & ~1);
        for (let i = p; i < end && !this.over; i += 2) {
          const x = d[i] | (d[i + 1] << 8);
          if (x >= 0xD800 && x <= 0xDBFF && i + 3 < end) {
            const y = d[i + 2] | (d[i + 3] << 8);
            if (y >= 0xDC00 && y <= 0xDFFF) { this.pair(x, y); i += 2; continue; }
          }
          this.one(x);
        }
      } else {
        const A = ansiTable();
        for (let i = p, end = p + n; i < end && !this.over; i++) this.one(A[d[i]]);
      }
      return this;
    }
    val(d, p, n, wide) { this.c(0x22); this.raw(d, p, n, wide); return this.c(0x22); }
    // A string of Loupe's own or one already made from the file, quoted.
    vstr(str) {
      this.c(0x22);
      for (let i = 0; i < str.length && !this.over; i++) {
        const x = str.charCodeAt(i);
        if (x >= 0xD800 && x <= 0xDBFF && i + 1 < str.length) {
          const y = str.charCodeAt(i + 1);
          if (y >= 0xDC00 && y <= 0xDFFF) { this.pair(x, y); i++; continue; }
        }
        this.one(x);
      }
      return this.c(0x22);
    }
    done() { return this.over ? null : fromCodes(this.b, this.n); }
  }

  // ── The setup data's blocks ────────────────────────────────────────────
  const SHORT = { short: true };
  // Thrown out of a walk whose clock ran out.
  const LATE = { late: true };
  class Damage extends Error {}

  // A compressed block (TCompressedBlockReader) at `at`: its header's CRC,
  // its stored size, its chunks each checked against its CRC as the reader
  // reads them, then LZMA1 (five property bytes, the stream) or stored.
  // { start, end (after its stored bytes), data (decoded, at most `cap`
  // bytes; more is `over`), inputLeft (stored bytes the stream did not
  // use), error } — `error` a reason, `limit` when a budget or the clock
  // stopped it.
  // `wide`: its stored size is 64-bit (6.7.0 and later), else 32-bit.
  function readBlock(bytes, at, cap, opts, wide) {
    const out = { start: at, end: at, data: null, over: false, error: null, limit: false, inputLeft: 0, compressed: false, readTo: at };
    const hl = wide ? 13 : 9;
    if (!(at >= 0) || at + hl > bytes.length) { out.error = 'its header lies past the end of the file (byte ' + fmt(at) + ')'; return out; }
    const crc = u32(bytes, at), stored = wide ? u64(bytes, at + 4) : u32(bytes, at + 4), comp = bytes[at + hl - 1];
    if (typeof Codecs === 'undefined' || Codecs.crc32(bytes, at + 4, at + hl) !== crc) { out.error = 'its header\'s CRC does not hold (byte ' + fmt(at) + ')'; return out; }
    if (!(stored <= bytes.length - at - hl)) { out.error = 'it declares ' + fmt(stored) + ' bytes, past the end of the file'; return out; }
    out.end = at + hl + stored;
    out.compressed = comp !== 0;
    // The chunks: a CRC, then up to 4,096 bytes; at least one byte each.
    const nChunks = Math.ceil(stored / 4100);
    const packed = new Uint8Array(Math.max(0, stored - 4 * nChunks));
    let p = at + hl, left = stored, k = 0;
    const chunkAt = [];
    while (left > 0) {
      if (left < 5) { out.error = 'its last chunk is cut short (' + fmt(left) + ' bytes)'; return out; }
      const n = Math.min(4096, left - 4);
      if (Codecs.crc32(bytes, p + 4, p + 4 + n) !== u32(bytes, p)) { out.error = 'the CRC of its chunk at byte ' + fmt(p) + ' does not hold: the block is damaged'; return out; }
      chunkAt.push(p);
      packed.set(bytes.subarray(p + 4, p + 4 + n), k);
      k += n; p += 4 + n; left -= 4 + n;
    }
    // Where a stream that used `n` bytes of the packed data ends in the
    // file: at the end of the chunk it ends in (Setup reads whole chunks).
    const fileEnd = (n) => {
      if (!(n > 0)) return at + hl;
      const c = Math.min(chunkAt.length - 1, Math.floor((n - 1) / 4096));
      return Math.min(out.end, chunkAt[c] + 4100);
    };
    if (!out.compressed) {
      if (packed.length > cap) { out.over = true; out.limit = true; out.error = 'it holds more than the ' + Codecs.fmtSize(cap) + ' Loupe reads of the setup data'; return out; }
      out.data = packed;
      out.readTo = out.end;
      return out;
    }
    if (packed.length < 5 || typeof Lzma === 'undefined') { out.error = 'its LZMA properties are cut short'; return out; }
    const props = Lzma.parseProps(packed.subarray(0, 5));
    if (!props) { out.error = 'its LZMA properties are not valid'; return out; }
    const s = Lzma.raw(packed.subarray(5), { props, outSize: -1 }, opts);
    const r = Codecs.readAll(s, cap + 1).bytes;
    const err = s.error;
    // An LZMA stream with no end marker ends where its input does.
    if (err && !(err.code === 'truncated' && r.length > 0)) {
      if (err.code === 'budget' || err.code === 'time') { out.limit = true; out.error = err.message; return out; }
      if (!(r.length > cap)) { out.error = 'its LZMA stream is damaged: ' + err.message; return out; }
    }
    if (r.length > cap) { out.over = true; out.error = 'it decodes to more than the ' + Codecs.fmtSize(cap) + ' Loupe reads of the setup data'; out.limit = true; return out; }
    out.data = r;
    const used = 5 + (Number.isFinite(s.inputEnd) ? s.inputEnd : Number.isFinite(s.consumed) ? s.consumed : packed.length - 5);
    out.inputLeft = err ? 0 : Math.max(0, packed.length - used);
    out.readTo = err ? out.end : fileEnd(used);
    return out;
  }

  // A cursor over a decoded block.
  class Cur {
    constructor(d, wide) { this.d = d; this.p = 0; this.wide = wide; }
    need(n) { if (!(n >= 0) || this.p + n > this.d.length) throw SHORT; }
    len() {
      this.need(4);
      const n = u32(this.d, this.p);
      this.p += 4;
      this.need(n);
      return n;
    }
    get left() { return this.d.length - this.p; }
  }

  // One record: where its strings lie (name → [offset, bytes], the
  // non-empty ones), its AnsiStrings (positions), its fixed fields' start.
  // Nothing is made of them here: the listing copies them from the bytes.
  // A String of odd length in a Unicode build is damage, as Setup says.
  function readRecord(cur, R) {
    const s = {};
    for (const name of R.strings) {
      const n = cur.len();
      if (cur.wide && (n & 1)) throw new Damage('a string of ' + fmt(n) + ' bytes, odd in a Unicode build');
      if (n) s[name] = [cur.p, n];
      cur.p += n;
    }
    const a = {};
    for (const name of R.ansi) {
      const n = cur.len();
      a[name] = { at: cur.p, n };
      cur.p += n;
    }
    cur.need(R.size);
    const base = cur.p;
    cur.p += R.size;
    return { s, a, base };
  }

  // The same record read past, nothing made (a walk that keeps nothing).
  function skipRecord(cur, R) {
    for (let i = 0; i < R.strings.length; i++) {
      const n = cur.len();
      if (cur.wide && (n & 1)) throw new Damage('a string of ' + fmt(n) + ' bytes, odd in a Unicode build');
      cur.p += n;
    }
    for (let i = 0; i < R.ansi.length; i++) cur.p += cur.len();
    cur.need(R.size);
    cur.p += R.size;
  }

  // A fixed field: a number, an enumeration's name, a set's names.
  function num(d, base, R, name) {
    const f = R && R.f.get(name);
    if (!f) return null;
    const p = base + f.off;
    if (f.size === 1) return d[p];
    if (f.size === 2) return u16(d, p);
    if (f.size === 4) return u32(d, p);
    if (f.size === 8) return u64(d, p);
    return null;
  }
  const signed = (v) => (v === null || v < 0 ? v : v > 0x7FFFFFFF ? v - 4294967296 : v);
  function enumName(d, base, R, name) {
    const f = R && R.f.get(name);
    if (!f || f.kind !== 'enum') return null;
    const v = d[base + f.off];
    return v < f.names.length ? f.names[v] : 'value ' + v;
  }
  function setNames(d, base, R, name) {
    const f = R && R.f.get(name);
    if (!f || f.kind !== 'set') return [];
    const out = [];
    for (let i = 0; i < f.names.length && (i >> 3) < f.size; i++) {
      if ((d[base + f.off + (i >> 3)] >> (i & 7)) & 1) out.push(f.names[i]);
    }
    return out;
  }
  // An option's name as the script writes it (foDeleteAfterInstall →
  // deleteafterinstall).
  const flag = (n) => String(n).replace(/^(?:sh|flo|fo|ro|io|to|co|do|lf)(?=[A-Z0-9])/, '').toLowerCase();
  const hasFlag = (list, suffix) => list.some(n => n.replace(/^[a-z]+/, '') === suffix);

  // ── The setup data ─────────────────────────────────────────────────────
  // The kinds of entry, in the order Setup reads them: the section that
  // lists them, the strings the facts keep of each (the listing writes
  // every string an entry holds), its share of what entries may keep.
  const COND = ['Components', 'Tasks', 'Languages', 'Check', 'BeforeInstall', 'AfterInstall'];
  const KINDS = [
    { rec: 'LanguageEntry', count: 'NumLanguageEntries', key: 'languages', section: 'Languages', strings: ['Name', 'LanguageName'] },
    { rec: 'CustomMessageEntry', count: 'NumCustomMessageEntries', key: 'messages', section: 'CustomMessages', strings: ['Name', 'Value'] },
    { rec: 'PermissionEntry', count: 'NumPermissionEntries', key: 'permissions', section: 'Permissions', strings: [] },
    { rec: 'TypeEntry', count: 'NumTypeEntries', key: 'types', section: 'Types', strings: ['Name', 'Description', 'Languages', 'Check', 'CheckOnce'] },
    { rec: 'ComponentEntry', count: 'NumComponentEntries', key: 'components', section: 'Components', strings: ['Name', 'Description', 'Types', 'Languages', 'Check', 'CheckOnce'] },
    { rec: 'TaskEntry', count: 'NumTaskEntries', key: 'tasks', section: 'Tasks', strings: ['Name', 'Description', 'GroupDescription', 'Components', 'Languages', 'Check'], flags: 'Options' },
    { rec: 'DirEntry', count: 'NumDirEntries', key: 'dirs', section: 'Dirs', strings: ['DirName'].concat(COND), flags: 'Options' },
    { rec: 'ISSigKeyEntry', count: 'NumISSigKeyEntries', key: 'issigKeys', section: 'ISSigKeys', strings: ['RuntimeID', 'PublicX', 'PublicY'] },
    { rec: 'FileEntry', count: 'NumFileEntries', key: 'files', section: 'Files', strings: ['SourceFilename', 'DestName', 'InstallFontName', 'StrongAssemblyName', 'Excludes', 'DownloadISSigSource', 'DownloadUserName', 'DownloadPassword', 'ExtractArchivePassword'].concat(COND), flags: 'Options' },
    { rec: 'IconEntry', count: 'NumIconEntries', key: 'icons', section: 'Icons', strings: ['IconName', 'Filename', 'Parameters', 'WorkingDir', 'IconFilename', 'Comment', 'AppUserModelID'].concat(COND), flags: 'Options' },
    { rec: 'IniEntry', count: 'NumIniEntries', key: 'ini', section: 'INI', strings: ['Filename', 'Section', 'Entry', 'Value'].concat(COND), flags: 'Options' },
    { rec: 'RegistryEntry', count: 'NumRegistryEntries', key: 'registry', section: 'Registry', strings: ['Subkey', 'ValueName', 'ValueData'].concat(COND), flags: 'Options' },
    { rec: 'DeleteEntry', count: 'NumInstallDeleteEntries', key: 'installDelete', section: 'InstallDelete', strings: ['Name'].concat(COND) },
    { rec: 'DeleteEntry', count: 'NumUninstallDeleteEntries', key: 'uninstallDelete', section: 'UninstallDelete', strings: ['Name'].concat(COND) },
    { rec: 'RunEntry', count: 'NumRunEntries', key: 'run', section: 'Run', strings: ['Name', 'Parameters', 'WorkingDir', 'RunOnceId', 'StatusMsg', 'Verb', 'Description', 'OnLog'].concat(COND), flags: 'Options' },
    { rec: 'RunEntry', count: 'NumUninstallRunEntries', key: 'uninstallRun', section: 'UninstallRun', strings: ['Name', 'Parameters', 'WorkingDir', 'RunOnceId', 'StatusMsg', 'Verb', 'Description', 'OnLog'].concat(COND), flags: 'Options' },
  ];
  // The listing's order: what the installer runs and changes, then the
  // Pascal script, then what it lists in bulk; each with the characters
  // its entries may keep (the listing's lines, the facts' rows, the files'
  // names), in units of INNO_ENTRY_CHARS. Every real installer measured
  // keeps everything ([Files] of 9,504 entries: 1.7 M characters).
  const ORDER = ['setup', 'run', 'uninstallRun', 'registry', 'ini', 'icons', 'code', 'files', 'dirs', 'installDelete', 'uninstallDelete',
    'types', 'components', 'tasks', 'issigKeys', 'languages', 'messages', 'permissions'];
  const SHARE = { setup: 0.25, run: 1, uninstallRun: 1, registry: 1, ini: 1, icons: 1, files: 4, dirs: 0.25, installDelete: 0.25,
    uninstallDelete: 0.25, types: 0.25, components: 0.25, tasks: 0.25, issigKeys: 0.25, languages: 0.25, messages: 1, permissions: 0.25 };
  // How a listing line names each string, as the script's parameters are
  // named ([Run]'s program is its Filename).
  const PARAM = {
    SourceFilename: 'Source', IconName: 'Name', DirName: 'Name',
  };
  const paramName = (K, name) => (K.rec === 'RunEntry' && name === 'Name' ? 'Filename' : own(PARAM, name) ? PARAM[name] : name);
  const ROOTS = { 0x80000000: 'HKCR', 0x80000001: 'HKCU', 0x80000002: 'HKLM', 0x80000003: 'HKU', 0x80000005: 'HKCC', 1: 'HKA' };
  const rootName = (v) => (v === null ? '?' : own(ROOTS, v >>> 0) ? ROOTS[v >>> 0] : own(ROOTS, (v & 0x7FFFFFFF | 0x80000000) >>> 0) && v !== (v & 0x7FFFFFFF) ? ROOTS[(v | 0x80000000) >>> 0] : '0x' + (v >>> 0).toString(16));
  const SW = { 0: 'hidden', 1: 'normal', 2: 'minimized', 3: 'maximized', 7: 'minimized, not active' };
  const COMPRESS = { cmStored: 'stored', cmZip: 'zlib', cmBzip: 'bzip2', cmLZMA: 'LZMA', cmLZMA2: 'LZMA2', cmZstd: 'zstd' };
  // The wizard image sets Setup reads (Setup.MainFunc.pas ReadWizardImages):
  // from 6.7.0 six, from 6.6.0 four, from 5.6.0 two (each a count, then
  // that many images); before, one image of each kind.
  const IMAGE_SETS = {
    6: ['wizard image', 'small wizard image', 'back image', 'wizard image (dark)', 'small wizard image (dark)', 'back image (dark)'],
    4: ['wizard image', 'small wizard image', 'wizard image (dark)', 'small wizard image (dark)'],
    2: ['wizard image', 'small wizard image'],
  };

  // Reads the first block with one layout. { strings (where the header's
  // lie), kinds ({ n } a kind), nums, code, blobs (what the setup data
  // carries that is a file of its own: the licence and information texts,
  // each language's messages and texts, the wizard images, the DLLs Setup
  // writes and loads: { at, n, name, what, kind }, at most BLOB_FILES;
  // `blobsMore` counts the rest), left } or throws SHORT / Damage. Each
  // entry goes to `ctx.entry(K, row, index)` (row: where its strings lie,
  // its fixed fields read), the header to `ctx.head(record)`; nothing is
  // kept here.
  function walkSetup(d, lay, ctx) {
    const wide = lay.unicode;
    const cur = new Cur(d, wide);
    const H = lay.rec('Header');
    if (!H) throw new Damage('no header layout');
    const deadline = ctx.deadline;
    const hd = readRecord(cur, H);
    if (ctx.head) ctx.head(hd, H);
    const out = { strings: hd.s, kinds: {}, blobs: [], blobsMore: 0, blobsMoreBytes: 0, code: null, ver: lay.ver, timed: false };
    const blob = (at, n, name, what, kind) => {
      if (!(n > 0)) return;
      if (out.blobs.length < BLOB_FILES) out.blobs.push({ at, n, name, what, kind });
      else { out.blobsMore++; out.blobsMoreBytes += n; }
    };
    const nums = {};
    for (const [name] of H.f) if (/^Num/.test(name)) nums[name] = signed(num(d, hd.base, H, name));
    out.nums = nums;
    out.compress = enumName(d, hd.base, H, 'CompressMethod');
    out.privileges = enumName(d, hd.base, H, 'PrivilegesRequired');
    out.options = setNames(d, hd.base, H, 'Options');
    out.codeVersion = H.f.has('CompiledCodeVersion') ? num(d, hd.base, H, 'CompiledCodeVersion') : null;
    const cc = hd.a.CompiledCodeText;
    out.code = cc && cc.n ? d.subarray(cc.at, cc.at + cc.n) : null;
    out.codeAt = cc && cc.n ? cc.at : 0;
    for (const [k, name, what] of TEXTS) if (hd.a[k]) blob(hd.a[k].at, hd.a[k].n, name, what, 'text');
    let records = 0;
    for (const K of KINDS) {
      const R = lay.rec(K.rec);
      const n = nums[K.count];
      if (!R) { if (n) throw new Damage('a count of ' + K.key + ' with no record for it'); continue; }
      if (n === null || n === undefined) continue;
      if (n < 0) throw new Damage('a negative count of ' + K.key);
      // What the bytes left could hold: each record is at least its
      // lengths and its fixed fields.
      const least = 4 * (R.strings.length + R.ansi.length) + R.size;
      if (least > 0 && n > cur.left / least) throw new Damage('it declares ' + fmt(n) + ' ' + K.key + ' entries, more than its ' + fmt(cur.left) + ' bytes left could hold');
      out.kinds[K.key] = { n };
      for (let i = 0; i < n; i++) {
        if (++records % CLOCK_RECORDS === 0 && deadline && Date.now() > deadline) throw LATE;
        // A kind that keeps nothing more is read past (its entries counted).
        if (K.rec !== 'LanguageEntry' && (!ctx.entry || (ctx.spent && ctx.spent(K)))) { skipRecord(cur, R); if (ctx.entry) ctx.entry(K, null, i); continue; }
        const r = readRecord(cur, R);
        if (K.rec === 'LanguageEntry') {
          const L0 = 'language ' + (i + 1);
          blob(r.a.Data && r.a.Data.at, r.a.Data && r.a.Data.n, '[Inno Setup ' + L0 + ' messages]', 'the messages of its ' + L0, 'data');
          for (const [k, name, what] of TEXTS) if (r.a[k]) blob(r.a[k].at, r.a[k].n, name.replace('Inno Setup ', 'Inno Setup ' + L0 + ' '), what + ' of its ' + L0, 'text');
        }
        if (!ctx.entry) continue;
        const row = { s: r.s, a: r.a, R };
        if (K.flags) row.flags = setNames(d, r.base, R, K.flags);
        if (K.rec === 'FileEntry') {
          row.loc = signed(num(d, r.base, R, 'LocationEntry'));
          row.uninst = enumName(d, r.base, R, 'FileType') === 'ftUninstExe';
          row.external = num(d, r.base, R, 'ExternalSize');
          row.bits = enumName(d, r.base, R, 'Bitness');
        }
        if (K.rec === 'RegistryEntry') {
          row.root = rootName(num(d, r.base, R, 'RootKey'));
          row.type = enumName(d, r.base, R, 'Typ');
          row.bits = enumName(d, r.base, R, 'Bitness');
        }
        if (K.rec === 'RunEntry') {
          row.wait = enumName(d, r.base, R, 'Wait');
          row.show = R.f.has('ShowCmd') ? signed(num(d, r.base, R, 'ShowCmd')) : null;
          row.bits = enumName(d, r.base, R, 'Bitness');
        }
        if (K.rec === 'DeleteEntry') row.type = enumName(d, r.base, R, 'DeleteType');
        if (K.rec === 'LanguageEntry') row.id = num(d, r.base, R, 'LanguageID');
        if (K.rec === 'CustomMessageEntry') row.lang = signed(num(d, r.base, R, 'LangIndex'));
        ctx.entry(K, row, i);
      }
    }
    // Wizard images, then the DLLs Setup writes and loads (the
    // decompressor's, the decryption's before 6.4.0, 7-Zip's from 6.5.0).
    const next = () => { const n = cur.len(); const at = cur.p; cur.p += n; return { at, n }; };
    const v = lay.ver;
    const sets = v >= V(6, 7, 0) ? 6 : v >= V(6, 6, 0) ? 4 : v >= V(5, 6, 0) ? 2 : 0;
    let images = 0;
    const image = (set, k) => {
      const x = next();
      images++;
      blob(x.at, x.n, '[Inno Setup ' + set + ' ' + (k + 1) + ']', 'a ' + set + ' Setup shows', 'image');
    };
    if (sets) {
      for (let k = 0; k < sets; k++) {
        cur.need(4);
        const n = i32(d, cur.p);
        cur.p += 4;
        if (n > cur.left / 4) throw new Damage('it declares ' + fmt(n) + ' wizard images, more than its bytes left could hold');
        for (let i = 0; i < n; i++) image(IMAGE_SETS[sets][k], i);
      }
    } else { image('wizard image', 0); image('small wizard image', 0); }
    out.images = images;
    const method = out.compress;
    const dll = (name, what) => { const x = next(); if (x.n > 0) out.dlls.push({ at: x.at, n: x.n, name, what }); };
    out.dlls = [];
    if (method === 'cmZip' || method === 'cmBzip') dll(method === 'cmZip' ? '_isetup\\_iszlib.dll' : '_isetup\\_isbzip.dll', 'the decompressor DLL Setup writes and loads');
    if (v < V(6, 4, 0) && hasFlag(out.options, 'EncryptionUsed')) dll('_isetup\\_iscrypt.dll', 'the decryption DLL Setup writes and loads');
    if (v >= V(6, 5, 0) && hd.s.SevenZipLibraryName) dll('_isetup\\_is7z.dll', 'the 7-Zip library Setup writes and loads (' + cutText(d, hd.s.SevenZipLibraryName, wide, PATH_CHARS) + ')');
    out.left = cur.left;
    return out;
  }
  // The texts Setup shows: the header's, and each language's own.
  const TEXTS = [
    ['LicenseText', '[Inno Setup licence]', 'the licence text Setup shows'],
    ['InfoBeforeText', '[Inno Setup information before]', 'the text Setup shows before installing'],
    ['InfoAfterText', '[Inno Setup information after]', 'the text Setup shows after installing'],
  ];

  // The second block: the file locations, each read past by its size;
  // those `needed` names (the locations a listed file reads, at most
  // MAX_ENTRIES) kept as numbers. { locs: Map(index → location), n, left }.
  function walkLocations(d, lay, n, needed) {
    const R = lay.rec('FileLocationEntry');
    if (!R) throw new Damage('no layout for file locations');
    if (n < 0) throw new Damage('a negative count of file locations');
    if (R.size > 0 && n > d.length / R.size) throw new Damage('it declares ' + fmt(n) + ' file locations, more than its ' + fmt(d.length) + ' bytes could hold');
    const sum = R.f.has('SHA256Sum') ? 'SHA256Sum' : R.f.has('SHA1Sum') ? 'SHA1Sum' : R.f.has('MD5Sum') ? 'MD5Sum' : null;
    const sf = sum ? R.f.get(sum) : null;
    const locs = new Map();
    if (n * R.size > d.length) throw SHORT;
    if (needed) {
      for (const i of needed) {
        if (!(i >= 0 && i < n)) continue;
        const base = i * R.size;
        const fl = setNames(d, base, R, 'Flags');
        locs.set(i, {
          first: signed(num(d, base, R, 'FirstSlice')), last: signed(num(d, base, R, 'LastSlice')),
          start: num(d, base, R, 'StartOffset'), sub: num(d, base, R, 'ChunkSuboffset'),
          size: num(d, base, R, 'OriginalSize'), csize: num(d, base, R, 'ChunkCompressedSize'),
          sum: sf ? { kind: sum === 'SHA256Sum' ? 'SHA-256' : sum === 'SHA1Sum' ? 'SHA-1' : 'MD5', hex: hex(d, base + sf.off, base + sf.off + sf.size) } : null,
          filter: hasFlag(fl, 'CallInstructionOptimized'), encrypted: hasFlag(fl, 'ChunkEncrypted'), compressed: hasFlag(fl, 'ChunkCompressed'),
        });
      }
    }
    return { locs, n, left: d.length - n * R.size };
  }

  // ── Inno's call-instruction filter (Compression.Base.pas
  // TransformCallInstructions, decoding; version 3, from 5.3.9): the
  // 32-bit address after an E8 / E9 made relative again, the high byte
  // flipped back when bit 23 is set. Setup runs it over each 64 KiB of a
  // file (`block`), the loader over the Setup program whole.
  function unfilter(b, block) {
    const step = block > 0 ? block : b.length;
    for (let base = 0; base < b.length; base += step) {
      const size = Math.min(step, b.length - base);
      if (size < 5) continue;
      const end = size - 4;
      let i = 0;
      while (i < end) {
        const p = base + i;
        if (b[p] === 0xE8 || b[p] === 0xE9) {
          i++;
          const a = base + i;
          if (b[a + 3] === 0x00 || b[a + 3] === 0xFF) {
            const addr = (base + i + 4) & 0xFFFFFF;
            let rel = (b[a] | (b[a + 1] << 8) | (b[a + 2] << 16)) - addr;
            rel &= 0xFFFFFF;
            if (rel & 0x800000) b[a + 3] = ~b[a + 3] & 0xFF;
            b[a] = rel & 0xFF; b[a + 1] = (rel >> 8) & 0xFF; b[a + 2] = (rel >> 16) & 0xFF;
          }
          i += 4;
        } else i++;
      }
    }
    return b;
  }

  // ── The compiled Pascal script (RemObjects Pascal Script's format, as
  // uPSRuntime.pas TPSExec.LoadData reads it): its header, its types, its
  // procedures (external ones: an imported function's name and
  // declaration, "dll:" for a DLL import; internal ones: their bytecode and,
  // exported, their name), its variables. Each internal procedure's
  // bytecode is walked once, front to back, for the calls it makes and the
  // string constants it holds; nothing follows a jump.
  //
  // What the walk keeps is its listing (the [Code] section), written line
  // by line as it goes (each line copied from the script's bytes into one
  // buffer, flat), and for the facts the first of its distinct strings,
  // its imports and its exported names, cut at VALUE_CHARS: all of it
  // counted in characters as it is kept, against one allowance
  // (INNO_SCRIPT_CHARS; the facts take at most an eighth). Procedures may
  // share their code, so the bound is on what is written, never on the
  // code's size. At the allowance, or the load's clock, the walk stops.
  // Every stop says what was not listed (`stops`, `notListed`: functions,
  // and the bytes of code, counted once however many functions share
  // them): a function stopped at a byte no instruction starts with or by
  // an instruction cut short, the clock, the allowance, and bytes of the
  // script that lie outside its declarations and its functions' code.
  // Types or procedures of a compiled script Loupe reads (more is a stop).
  const IFPS_ITEMS = 65536;
  const BT = { U8: 1, S8: 2, U16: 3, S16: 4, U32: 5, S32: 6, SINGLE: 7, DOUBLE: 8, EXTENDED: 9, STRING: 10, RECORD: 11, ARRAY: 12, POINTER: 13, PCHAR: 14, RESPTR: 15, VARIANT: 16, S64: 17, CHAR: 18, WSTRING: 19, WCHAR: 20, PROCPTR: 21, STATICARRAY: 22, SET: 23, CURRENCY: 24, CLASS: 25, INTERFACE: 26, NOTIFYVARIANT: 27, USTRING: 28, U64: 29 };
  // Thrown out of the walk at its allowance.
  const FULL = { full: true };
  const CODE_HEAD = '; The compiled Pascal script, as Loupe lists it: its imported functions, then each function with the calls it makes and the strings it holds, in the order its bytecode holds them. Nothing here follows a jump or says what runs.';
  function ifps(code, opts) {
    const b = code;
    const o = opts || {};
    const chars = o.chars > 0 ? o.chars : lim('INNO_SCRIPT_CHARS', 8 * 1024 * 1024);
    const lines = new Lines(chars);
    const factCap = Math.floor(chars / 8);
    let factChars = 0, factsFull = false;
    const res = {
      ok: false, error: null, build: null, types: 0, procs: [], imports: [], exported: [], strings: [], nStrings: 0, vars: 0,
      functions: 0, nImports: 0, timed: false, full: false, stops: [], damaged: false, notListed: { functions: 0, bytes: 0 }, lines,
      text: () => lines.text(),
    };
    const B = new Buf();
    let p = 0;
    const need = (n) => { if (!(n >= 0) || p + n > b.length) throw SHORT; };
    const rd32 = () => { need(4); const v = u32(b, p); p += 4; return v; };
    const rd8 = () => { need(1); return b[p++]; };
    lines.add('', true);
    lines.add('[Code]', true);
    lines.add(CODE_HEAD, true);
    // [s, e) of the script's bytes that hold text the listing does not: of
    // its imports and functions (a few for each, and they are bounded by
    // IFPS_ITEMS). Its declarations past the allowance, which the script
    // can hold by the million, are counted instead (`dl`): their bytes and
    // the one span they lie in, since every declaration after the first
    // not listed is not listed either.
    const notListed = [];
    const dl = { n: 0, s: -1, e: -1 };
    const stop = (why, damage) => { if (res.stops.length < 8) res.stops.push(why); if (damage) res.damaged = true; };
    const finish = () => {
      // The bytes of code not listed, counted once, and the bytes no
      // declaration or function covers.
      const cover = [[0, Math.min(b.length, res.declEnd || 0)]];
      for (const pr of res.procs) if (!pr.ext) cover.push([pr.at, pr.at + pr.len]);
      const gaps = complement(cover, b.length);
      const lost = gaps.reduce((n, g) => n + g[1] - g[0], 0);
      if (res.ok && lost > 0) stop(fmt(lost) + ' bytes of it lie outside its declarations and its functions\' code', true);
      // The declarations' bytes are disjoint from each other and from the
      // names of imports and functions; only a function's code, which may
      // lie anywhere, can overlap them, and in their span that overlap is
      // counted twice (never past the span).
      const x = notListed.concat(gaps);
      let n = union(x);
      if (dl.n > 0) {
        const inSpan = union(x.map(r => [Math.max(r[0], dl.s), Math.min(r[1], dl.e)]));
        n += Math.min(dl.e - dl.s, dl.n + inSpan) - inSpan;
      }
      res.notListed.bytes = n;
      return res;
    };
    try {
      if (rd32() !== 0x53504649) { res.error = 'its compiled script does not start with "IFPS"'; return notRead(); }
      const build = rd32();
      res.build = build;
      if (build < 12 || build > 23) { res.error = 'its compiled script is of Pascal Script build ' + build + ', which Loupe does not read'; return notRead(); }
      const nTypes = rd32(), nProcs = rd32(), nVars = rd32(), main = rd32(); rd32();
      // Each type, procedure and variable takes at least one byte.
      if (nTypes > b.length || nProcs > b.length || nVars > b.length) { res.error = 'its compiled script declares more types, procedures or variables than its ' + fmt(b.length) + ' bytes could hold'; return notRead(); }
      // What is kept of each type and procedure is bounded by count.
      if (nTypes > IFPS_ITEMS || nProcs > IFPS_ITEMS) { res.error = 'its compiled script declares ' + fmt(Math.max(nTypes, nProcs)) + ' types or procedures, more than the ' + fmt(IFPS_ITEMS) + ' Loupe reads'; return notRead(); }
      const base = [];
      // The text its declarations hold (type, variable and attribute names,
      // attributes' strings) is listed too, before its functions, so that
      // only numbers and opcodes of the script are left out of the listing;
      // what does not fit is counted as not listed.
      const decl = (prefix, at, n, wide) => {
        if (!(n > 0)) return;
        if (!res.full) {
          const t = B.start(lines.left()).s(prefix).val(b, at, n, !!wide).done();
          if (t !== null && lines.add(t)) return;
          res.full = true;
        }
        dl.n += n;
        if (dl.s < 0 || at < dl.s) dl.s = at;
        if (at + n > dl.e) dl.e = at + n;
      };
      const attrs = () => {
        const n = rd32();
        if (n > b.length - p) throw SHORT;
        for (let i = 0; i < n; i++) {
          const nl = rd32(); need(nl);
          decl('attribute ', p, nl);
          p += nl;
          const fields = rd32();
          if (fields > b.length - p) throw SHORT;
          for (let k = 0; k < fields; k++) {
            const t = rd32();
            if (t >= base.length) throw new Damage('an attribute of an unknown type');
            p = constant(t, base, p, b, (at, len, wide) => decl('  ', at, len, wide));
          }
        }
      };
      for (let i = 0; i < nTypes; i++) {
        let t = rd8();
        const exported = !!(t & 128);
        t &= 127;
        const info = { t, size: 0 };
        if (t === BT.CLASS || t === BT.PROCPTR) { const n = rd32(); if (n > 255) throw new Damage('a type name over 255 bytes'); need(n); decl('type ', p, n); p += n; }
        else if (t === BT.INTERFACE) { need(16); p += 16; }
        else if (t === BT.SET) { const n = rd32(); if (n > 256) throw new Damage('a set of more than 256 members'); info.size = (n + 7) >> 3; }
        else if (t === BT.STATICARRAY) { const e = rd32(); if (e >= base.length) throw new Damage('an array of an unknown type'); rd32(); rd32(); }
        else if (t === BT.ARRAY) { const e = rd32(); if (e >= base.length) throw new Damage('an array of an unknown type'); }
        else if (t === BT.RECORD) {
          const n = rd32();
          if (n === 0 || n > b.length - p) throw new Damage('a record of no fields, or more than its bytes hold');
          for (let k = 0; k < n; k++) if (rd32() >= base.length) throw new Damage('a record field of an unknown type');
        } else if (![BT.U8, BT.S8, BT.U16, BT.S16, BT.U32, BT.S32, BT.SINGLE, BT.DOUBLE, BT.CURRENCY, BT.EXTENDED, BT.STRING, BT.POINTER, BT.PCHAR, BT.VARIANT, BT.CHAR, BT.USTRING, BT.WSTRING, BT.WCHAR, BT.S64, BT.U64].includes(t)) {
          throw new Damage('a type of an unknown kind (' + t + ')');
        }
        if (exported) { const n = rd32(); if (n > 0x7FFFFFFF || n > b.length - p) throw SHORT; need(n); decl('type (exported) ', p, n); p += n; }
        base.push(info);
        if (build >= 21) attrs();
      }
      res.types = nTypes;
      // Procedures: where their names and code lie, nothing made of them.
      const procs = res.procs;
      for (let i = 0; i < nProcs; i++) {
        const flags = rd8();
        if (flags & 1) {
          const n = rd8(); need(n);
          const pr = { ext: true, name: [p, n] };
          p += n;
          if ((flags & 3) === 3) {
            const m = rd32(); need(m);
            // "dll:" + DLL + #0 + function + #0 + calling convention, …
            if (m > 4 && b[p] === 0x64 && b[p + 1] === 0x6C && b[p + 2] === 0x6C && b[p + 3] === 0x3A) {
              const e = p + m;
              let z1 = p + 4; while (z1 < e && b[z1] !== 0) z1++;
              let z2 = z1 + 1; while (z2 < e && b[z2] !== 0) z2++;
              pr.dll = [p + 4, z1 - p - 4];
              pr.fn = z1 < e ? [z1 + 1, Math.min(z2, e) - z1 - 1] : [z1, 0];
              const cc = z2 + 1 < e ? b[z2 + 1] : null;
              pr.cc = ['register', 'pascal', 'cdecl', 'stdcall', 'safecall'][cc] || null;
              pr.delay = !!(z2 + 2 < e && b[z2 + 2]);
              // Past its calling convention and two flags: listed as it is.
              if (e > z2 + 4) pr.rest = [z2 + 4, e - z2 - 4];
            } else {
              if (!n) { let z = p; const e = p + Math.min(m, 256); while (z < e && b[z] !== 0) z++; if (z > p) pr.name = [p, z - p]; }
              if (m) pr.rest = [p, m];
            }
            p += m;
          }
          procs.push(pr);
        } else {
          const at = rd32(), len = rd32();
          if (!(at < b.length) || !(len > 0) || at + len > b.length) throw new Damage('a procedure\'s code lies outside the script');
          const pr = { ext: false, at, len, name: null };
          if (flags & 2) {
            const n = rd32(); need(n); pr.name = [p, n]; p += n;
            const m = rd32(); need(m); if (m) pr.rest = [p, m]; p += m;
          }
          procs.push(pr);
        }
        if (flags & 4) attrs();
      }
      for (let i = 0; i < nVars; i++) {
        const t = rd32(), f = rd8();
        if (t >= nTypes) throw new Damage('a variable of an unknown type');
        if (f & 1) { const n = rd32(); need(n); decl('var ', p, n); p += n; }
      }
      res.vars = nVars;
      res.main = main;
      res.declEnd = p;
      res.ok = true;
      res.base = base;
    } catch (e) {
      if (e === SHORT) res.error = 'its compiled script ends inside a declaration';
      else if (e instanceof Damage) res.error = 'its compiled script does not read: ' + e.message;
      else throw e;
      return notRead();
    }
    function notRead() {
      res.ok = false;
      lines.add('; not read: ' + res.error, true);
      res.procs = [];
      res.notListed = { functions: 0, bytes: b.length };
      stop(res.error, true);
      return res;
    }
    const procs = res.procs, base = res.base;
    delete res.base;
    const main = res.main;
    // A procedure's name as the listing writes it, from the script's bytes.
    // A DLL import: its name in the script (when it has one), then the
    // function and its DLL, each a value of its own ("NAME" = "Function"
    // from "lib.dll"): nothing joins them into a form another reading of
    // the text takes for something else (an e-mail address, a URL's end).
    const label = (pr, i) => {
      if (pr.ext && pr.dll) {
        if (pr.name && pr.name[1]) B.val(b, pr.name[0], pr.name[1], false).s(' = ');
        return B.val(b, pr.fn[0], pr.fn[1], false).s(' from ').val(b, pr.dll[0], pr.dll[1], false);
      }
      if (pr.name && pr.name[1]) return B.val(b, pr.name[0], pr.name[1], false);
      return B.vstr(pr.ext ? 'external ' + i : i === main ? 'main' : 'proc_' + i);
    };
    // The same for the facts and the rows: cut, with its length.
    const labelText = (pr, i, max) => {
      if (pr.ext && pr.dll) return (pr.name && pr.name[1] ? cutText(b, pr.name, false, max) + ' = ' : '') + cutText(b, pr.fn, false, max) + ' from ' + cutText(b, pr.dll, false, max);
      if (pr.name && pr.name[1]) return cutText(b, pr.name, false, max);
      return pr.ext ? 'external ' + i : i === main ? 'main' : 'proc_' + i;
    };
    const fact = (list, v) => {
      if (factsFull || list.length >= FACT_ROWS) return;
      const n = Array.isArray(v) ? v.reduce((k, x) => k + String(x).length, 0) : v.length;
      if (factChars + n > factCap) { factsFull = true; return; }
      factChars += n;
      list.push(v);
    };
    for (let i = 0; i < procs.length; i++) {
      const pr = procs[i];
      if (pr.ext) {
        res.nImports++;
        fact(res.imports, [labelText(pr, i, VALUE_CHARS), pr.dll ? cutText(b, pr.dll, false, VALUE_CHARS) : '', pr.dll ? cutText(b, pr.fn, false, VALUE_CHARS) : labelText(pr, i, VALUE_CHARS)]);
      } else {
        res.functions++;
        if (pr.name) fact(res.exported, cutText(b, pr.name, false, VALUE_CHARS));
      }
    }
    const line = () => { const s = B.done(); if (s === null || !lines.add(s)) throw FULL; };
    const declFull = res.full;
    res.full = false;
    const seen = new Set();
    const maxStr = o.maxStrings || 4096;
    let insns = 0, cur = -1, q2 = 0, insn = 0, end = 0;
    try {
      if (declFull) throw FULL;
      for (let i = 0; i < procs.length; i++) {
        const pr = procs[i];
        if (!pr.ext) continue;
        B.start(lines.left()).s('external ');
        label(pr, i);
        if (pr.cc) B.s(' ' + pr.cc);
        if (pr.delay) B.s(' delayload');
        if (pr.rest) B.s(' declared ').val(b, pr.rest[0], pr.rest[1], false);
        B.s(';');
        line();
        pr.listed = true;
      }
      for (let i = 0; i < procs.length; i++) {
        const pr = procs[i];
        if (pr.ext) continue;
        cur = i; q2 = pr.at; insn = q2; end = pr.at + pr.len;
        if (!lines.add('')) throw FULL;
        B.start(lines.left()).s('function ');
        label(pr, i);
        B.s(pr.name ? ' (exported)' : '');
        if (pr.rest) B.s(' declared ').val(b, pr.rest[0], pr.rest[1], false);
        B.s('; // ' + fmt(pr.len) + ' bytes of code at byte ' + fmt(pr.at) + ' of the script');
        line();
        pr.listed = true;
        // A string constant: its line, whole; for the facts, once, cut.
        const str = (at, n, wide) => {
          res.nStrings++;
          B.start(lines.left()).s('  ').val(b, at, n, wide);
          line();
          if (!factsFull && res.strings.length < maxStr) {
            const v = cutText(b, [at, n], wide, VALUE_CHARS);
            if (!seen.has(v)) { seen.add(v); fact(res.strings, v); }
          } else res.stringsCut = true;
        };
        const operand = () => {
          if (q2 + 5 > end) throw SHORT;
          const vt = b[q2], prm = u32(b, q2 + 1);
          q2 += 5;
          if (vt === 0) return;
          if (vt === 2 || vt === 3) { if (q2 + 4 > end) throw SHORT; q2 += 4; return; }
          if (vt !== 1) throw new Damage('an operand of an unknown kind (' + vt + ')');
          if (prm >= base.length) throw new Damage('a constant of an unknown type');
          q2 = constant(prm, base, q2, b, str, end, o.wide64);
        };
        try {
          while (q2 < end) {
            if ((++insns & 255) === 0 && o.deadline && Date.now() > o.deadline) throw LATE;
            insn = q2;
            const op = b[q2++];
            switch (op) {
              case 0: case 14: case 22: operand(); operand(); break;
              case 1: q2++; operand(); operand(); break;
              case 2: case 3: case 13: case 15: case 16: case 21: case 23: case 24: operand(); break;
              case 4: case 9: case 255: break;
              case 5: {
                if (q2 + 4 > end) throw SHORT;
                const k = u32(b, q2); q2 += 4;
                B.start(lines.left()).s('  call ');
                if (k < procs.length) { if (procs[k].ext) B.s('external '); label(procs[k], k); } else B.vstr('procedure ' + k);
                line();
                break;
              }
              case 6: case 11: case 18: case 25: case 26: if (q2 + 4 > end) throw SHORT; q2 += 4; break;
              case 7: case 8: if (q2 + 4 > end) throw SHORT; q2 += 4; operand(); break;
              case 10: if (q2 + 8 > end) throw SHORT; q2 += 8; break;
              case 12: q2++; operand(); operand(); operand(); break;
              case 17: operand(); q2++; break;
              case 19: if (q2 + 16 > end) throw SHORT; q2 += 16; break;
              case 20: q2++; break;
              default: throw new Damage('an instruction Loupe does not know (' + op + ') at byte ' + fmt(q2 - 1));
            }
          }
        } catch (e) {
          if (e === LATE || e === FULL) throw e;
          if (e !== SHORT && !(e instanceof Damage)) throw e;
          pr.stopped = e === SHORT ? 'its code ends inside an instruction at byte ' + fmt(insn) : e.message;
          notListed.push([insn, end]);
          res.notListed.functions++;
          stop('function ' + labelText(pr, i, 64) + ': ' + pr.stopped, true);
          B.start(lines.left()).s('  ; its listing stops here: ' + pr.stopped + '; ' + fmt(end - insn) + ' bytes of its code are not listed');
          line();
        }
      }
    } catch (e) {
      if (e !== LATE && e !== FULL) throw e;
      if (e === LATE) res.timed = true; else res.full = true;
      // The function it was in, from the instruction it was at, and every
      // later one.
      let fns = 0;
      if (cur >= 0 && !procs[cur].stopped) { notListed.push([insn, end]); fns++; }
      for (let k = cur + 1; k < procs.length; k++) if (!procs[k].ext) { notListed.push([procs[k].at, procs[k].at + procs[k].len]); fns++; }
      res.notListed.functions += fns;
      // The names and declarations of the imports and functions whose
      // line was not written.
      for (const pr of procs) {
        if (pr.listed) continue;
        for (const r of [pr.name, pr.dll, pr.fn, pr.rest]) if (r && r[1] > 0) notListed.push([r[0], r[0] + r[1]]);
      }
      const why = e === LATE ? 'the script walks of this load had their ' + fmt(lim('INNO_SCRIPT_MS', 2000)) + ' ms'
        : 'its listing reached the ' + fmt(chars) + ' characters Loupe keeps of a script';
      stop(why, false);
      lines.add('; the listing of the script stops here: ' + why + '; ' + fmt(res.notListed.functions) + ' of its ' + fmt(res.functions) + ' functions are not listed whole', true);
    }
    res.stringsCut = !!res.stringsCut || factsFull;
    return finish();
  }
  // [s, e) ranges: what of [0, n) none covers.
  function complement(ranges, n) {
    const r = ranges.filter(x => x[1] > x[0]).sort((x, y) => x[0] - y[0]);
    const out = [];
    let at = 0;
    for (const [s, e] of r) { if (s > at) out.push([at, Math.min(s, n)]); if (e > at) at = e; }
    if (at < n) out.push([at, n]);
    return out.filter(x => x[1] > x[0]);
  }
  // The bytes [s, e) ranges cover, each counted once.
  function union(ranges) {
    const r = ranges.filter(x => x[1] > x[0]).sort((x, y) => x[0] - y[0]);
    let n = 0, at = -1;
    for (const [s, e] of r) { const a = Math.max(s, at); if (e > a) { n += e - a; at = e; } }
    return n;
  }
  // A constant of type `t` at `p`: its end. Strings are handed to `str`
  // as where they lie ([offset, bytes], UTF-16 or not).
  function constant(t, base, p, b, str, end, wide64) {
    const e = end === undefined ? b.length : end;
    const need = (n) => { if (p + n > e) throw SHORT; };
    const info = base[t];
    switch (info.t) {
      case BT.SET: need(info.size); return p + info.size;
      case BT.U8: case BT.S8: case BT.CHAR: need(1); return p + 1;
      case BT.U16: case BT.S16: case BT.WCHAR: need(2); return p + 2;
      case BT.U32: case BT.S32: case BT.PROCPTR: case BT.SINGLE: need(4); return p + 4;
      case BT.S64: case BT.U64: case BT.DOUBLE: case BT.CURRENCY: need(8); return p + 8;
      case BT.EXTENDED: need(wide64 ? 8 : 10); return p + (wide64 ? 8 : 10);
      case BT.STRING: case BT.PCHAR: {
        need(4); const n = u32(b, p); p += 4; need(n);
        if (str) str(p, n, false);
        return p + n;
      }
      case BT.WSTRING: case BT.USTRING: {
        need(4); const n = u32(b, p); p += 4;
        if (n > (e - p) / 2) throw SHORT;
        if (str) str(p, 2 * n, true);
        return p + 2 * n;
      }
      default: throw new Damage('a constant of a type that holds no constant (' + info.t + ')');
    }
  }

  // ── Reading the files ──────────────────────────────────────────────────
  const yieldNow = () => new Promise((r) => { if (typeof setTimeout === 'function') setTimeout(r, 0); else r(); });
  let queue = Promise.resolve();
  function serial(fn) {
    const p = queue.then(fn, fn);
    queue = p.then(() => undefined, () => undefined);
    return p;
  }
  const live = [];

  const SAID = Object.freeze({
    unreadable: ['a file in the Inno Setup installer did not unpack: its data is damaged', 'medium'],
    cut: ['a file in the Inno Setup installer is cut short: its data is damaged or ends early; Loupe analysed the part that came out', 'medium'],
    sum: ['a file in the Inno Setup installer does not match the checksum its setup data gives: Setup would refuse it as damaged', 'medium'],
    limit: ['the Inno Setup installer was unpacked only in part', 'info'],
    slack: ['the Inno Setup installer\'s data holds bytes no file it names is read from: Loupe did not analyse them', 'medium'],
    unchecked: ['the Inno Setup installer\'s compressed data was not read to its end: whether bytes no file is read from lie in it is not known', 'info'],
  });

  // A chunk's stream: `method` 'lzma', 'lzma2', 'zlib', 'bzip2' or
  // 'stored'.
  function openChunk(method, input, opts) {
    if (method === 'stored') return new Codecs.BytesStream(input, opts);
    if (method === 'lzma') {
      if (input.length < 5 || typeof Lzma === 'undefined') return Codecs.failed(Codecs.ERR.TRUNCATED, 'the LZMA properties are cut short');
      const props = Lzma.parseProps(input.subarray(0, 5));
      if (!props) return Codecs.failed(Codecs.ERR.CORRUPT, 'the LZMA properties are not valid');
      const s = Lzma.raw(input.subarray(5), { props, outSize: -1 }, opts);
      s.base = 5;
      return s;
    }
    if (method === 'lzma2') {
      if (input.length < 1 || typeof Lzma === 'undefined') return Codecs.failed(Codecs.ERR.TRUNCATED, 'the LZMA2 dictionary byte is missing');
      if (input[0] > 40) return Codecs.failed(Codecs.ERR.CORRUPT, 'the LZMA2 dictionary byte is not valid');
      const s = Lzma.lzma2(input.subarray(1), { dictProp: input[0], outSize: -1 }, opts);
      s.base = 1;
      return s;
    }
    if (method === 'zlib') {
      // A zlib stream: its two-byte header, then deflate.
      if (input.length < 2 || (input[0] & 0x0F) !== 8 || ((input[0] << 8) | input[1]) % 31 !== 0 || (input[1] & 0x20)) return Codecs.failed(Codecs.ERR.CORRUPT, 'the zlib header is not valid');
      if (typeof Inflate === 'undefined') return Codecs.failed(Codecs.ERR.UNSUPPORTED, 'no inflate');
      const s = Inflate.raw(input.subarray(2), { outSize: -1 }, opts);
      s.base = 2;
      return s;
    }
    if (method === 'bzip2') return typeof Bzip2 !== 'undefined' ? Bzip2.decoder(input, opts) : Codecs.failed(Codecs.ERR.UNSUPPORTED, 'no bzip2 decoder');
    return Codecs.failed(Codecs.ERR.UNSUPPORTED, 'a compression method Loupe does not read (' + method + ')');
  }
  const endOf = (s) => (s.base || 0) + (Number.isFinite(s.inputEnd) ? s.inputEnd : Number.isFinite(s.consumed) ? s.consumed : 0);

  class Payload {
    constructor(bytes, model, ctx) {
      this.bytes = bytes;
      this.m = model;
      this.findings = ctx.findings || null;
      this.archiveBudget = ctx.archiveBudget || null;
      this.decodeBudget = ctx.decodeBudget || null;
      // What its reads charge goes through lanes of its own, so what each
      // read charged is known (`read`, InnerFiles.counted): reads are one
      // at a time, and only this payload's charge these.
      this.archiveLane = this.archiveBudget && typeof this.archiveBudget.lane === 'function' ? this.archiveBudget.lane() : null;
      this.decodeLane = this.decodeBudget && typeof this.decodeBudget.lane === 'function' ? this.decodeBudget.lane() : null;
      this.forgetFn = () => this.forget();
      this.runs = new Map();     // chunk key → { s, pos, timer, deadline, sig }
      this.dead = new Map();     // chunk key → { pos, why, message, memberWhy }
      this.ended = new Set();    // chunks whose end was read
      this.last = null;          // { key, out }
      this.restarts = 0;
    }

    say(why, detail) {
      const s = SAID[why];
      if (!s || !this.findings || typeof analysisIncomplete !== 'function') return;
      analysisIncomplete(this.findings, s[0], detail, s[1]);
    }
    fail(why, message, path, memberWhy) {
      if (why === 'unreadable' || why === 'limit') this.say(why, (path ? path + ': ' : '') + message);
      return InnerFiles.stop(memberWhy || why, message);
    }
    opts(deadline, out) {
      const max = lim('DECODE_MAX_WINDOW', 128 * 1024 * 1024);
      return { budget: this.decodeLane || this.decodeBudget, deadline, maxWindow: out > 0 ? Math.min(max, Math.max(4096, out)) : max, yields: true };
    }
    drop(key) {
      const r = this.runs.get(key);
      if (!r) return;
      if (r.timer && typeof clearTimeout === 'function') clearTimeout(r.timer);
      this.runs.delete(key);
      if (!this.runs.size) { const i = live.indexOf(this); if (i >= 0) live.splice(i, 1); }
    }
    dropAll() { for (const k of Array.from(this.runs.keys())) this.drop(k); }
    idle(key) {
      const r = this.runs.get(key);
      if (!r || typeof setTimeout !== 'function') return;
      if (r.timer) clearTimeout(r.timer);
      r.timer = setTimeout(() => {
        if (this.runs.get(key) === r && InnerFiles.holding(this, lim('INNER_MAX_DEPTH', 3))) this.idle(key);
        else this.drop(key);
      }, api.IDLE_MS);
      if (r.timer && typeof r.timer.unref === 'function') r.timer.unref();
    }
    _ctl() {
      const deadline = Date.now() + lim('INNER_FILE_MS', 30000);
      let last = Date.now();
      return {
        deadline,
        pause: async () => {
          if (Date.now() - last < YIELD_MS) return;
          await yieldNow();
          last = Date.now();
        },
      };
    }
    _hand(out, path) {
      const agg0 = this.archiveLane || this.archiveBudget;
      const agg = agg0 && typeof agg0.decoded === 'function' ? agg0 : null;
      if (agg && agg.bytesLeft < out.length) {
        throw this.fail('limit', 'the archive budget for files unpacked from the opened file has ' + fmt(Math.max(0, agg.bytesLeft)) + ' bytes left; this file is ' + fmt(out.length) + ' bytes', path, 'limit');
      }
      if (agg) agg.decoded(out.length);
      return out;
    }

    // `how`: the read's terms (InnerFiles: the account of what it charges).
    read(item, path, how) {
      return serial(() => InnerFiles.counted(how, [[this.archiveBudget, this.archiveLane], [this.decodeBudget, this.decodeLane]],
        () => this._read(item, path), this.forgetFn));
    }

    // What its reads left it is let go, between reads: what the reads it
    // was kept for charged was given back (InnerFiles.account), so a file
    // read again is charged the decoding its reading does, never handed
    // out again free. That is each chunk's decoder, the last file read,
    // which chunks' ends were read (read again, they are charged again),
    // and a chunk stopped by a budget or a clock (a stop of damage stays).
    forget() {
      return serial(() => {
        this.dropAll();
        this.last = null;
        this.ended.clear();
        for (const [k, d] of Array.from(this.dead)) if (d.why === 'limit') this.dead.delete(k);
      });
    }

    async _read(item, path) {
      const limit = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
      if (this.last && this.last.key === item.key) return this._hand(this.last.out.slice(), path);
      const ctl = this._ctl();
      let out;
      if (item.kind === 'program') out = await this._program(path, limit, ctl);
      else if (item.kind === 'blob') { const x = this.m.blobs[item.index]; out = x.bytes ? x.bytes.slice() : this.m.data.slice(x.at, x.at + x.n); }
      else out = await this._file(item, path, limit, ctl);
      // Kept for the files that share a location (read one after another);
      // the program and the setup data's pieces are not read twice.
      this.last = item.kind === 'file' ? { key: item.key, out } : null;
      return this._hand(out, path);
    }

    // The Setup program (SetupLdr.dpr): its block decoded to the size the
    // offset table gives, the call-instruction filter undone over it
    // whole, its CRC checked as the loader checks it.
    async _program(path, limit, ctl) {
      const e = this.m.exe;
      if (e.size > limit) throw InnerFiles.stop('size', fmt(e.size) + ' bytes, over the ' + Codecs.fmtSize(limit) + ' read here');
      if (this.decodeBudget && this.decodeBudget.remaining < e.size) throw this.fail('limit', (this.decodeBudget.reason || 'the decode budget has ' + fmt(this.decodeBudget.remaining) + ' bytes left') + '; this file is ' + fmt(e.size) + ' bytes', path, 'budget');
      await ctl.pause();
      const blk = readBlock(this.bytes, e.offset, e.size, this.opts(ctl.deadline, e.size), e.wide);
      if (blk.error && !blk.over) {
        if (blk.limit) throw this.fail('limit', blk.error, path, 'budget');
        throw this.fail('unreadable', 'the Setup program\'s block: ' + blk.error, path);
      }
      if (blk.over || !blk.data || blk.data.length !== e.size) throw this.fail('unreadable', 'the Setup program\'s block decodes to ' + (blk.over ? 'more than' : fmt(blk.data ? blk.data.length : 0) + ' bytes, not') + ' the ' + fmt(e.size) + ' bytes its offset table gives', path);
      const out = blk.data.length === blk.data.buffer.byteLength ? blk.data : blk.data.slice();
      unfilter(out, 0);
      if (Codecs.crc32(out, 0, out.length) !== e.crc) this.say('unreadable', path + ': its CRC does not match the one the offset table gives: the loader would refuse to run it (analysed as it came out)');
      if (blk.inputLeft > 0) this.say('slack', path + ': its block holds ' + fmt(blk.inputLeft) + ' bytes after the end of its compressed stream');
      return out;
    }

    // A file of a chunk, read as its own location says (the chunk's start,
    // compressed or stored, its compressed size: `item.chunk` names that
    // reading of the chunk): the chunk's decoder kept between reads in data
    // order; the file's bytes, the filter, the checksum; at the last file
    // read this way, the chunk's end. An installer keeps one chunk's decoder
    // at a time: a read of another chunk (or of the same chunk read another
    // way) lets it go, and a later read of it starts it again (charged
    // again to the decode budget, as all decoding is). Other installers'
    // decoders are let go too, but for those of the containers this read is
    // inside (the NSIS reader's rule).
    async _file(item, path, limit, ctl) {
      const loc = this.m.locs.get(item.loc);
      const ch = this.m.chunks.get(item.chunk);
      if (loc.size > limit) throw InnerFiles.stop('size', fmt(loc.size) + ' bytes, over the ' + Codecs.fmtSize(limit) + ' read here');
      // A chunk stopped by damage refuses the files that start at or past
      // where it stopped (the NSIS reader's rule): the file it cut is
      // decoded again to the same bytes, charged again, its row said once,
      // so a read given back reads again to what the first gave. A stop of
      // a budget or a clock refuses every file it would cut (`forget`
      // lets that stop go).
      const dead = this.dead.get(item.chunk);
      if (dead && loc.sub + loc.size > dead.pos && (dead.why !== 'unreadable' || loc.sub >= dead.pos)) throw this.fail(dead.why, 'its chunk\'s stream stopped at byte ' + fmt(dead.pos) + ' of its output, before this file\'s end (' + dead.message + ')', path, dead.memberWhy);
      for (const k of Array.from(this.runs.keys())) if (k !== item.chunk) this.drop(k);
      let r = this.runs.get(item.chunk);
      if (!r || r.pos > loc.sub) {
        if (r) { this.drop(item.chunk); this.restarts++; }
        const keep = InnerFiles.owners(Math.max(0, lim('INNER_MAX_DEPTH', 3) - 1));
        for (const o of live.slice()) if (o !== this && !keep.includes(o)) o.dropAll();
        const sig = { aborted: false };
        // Its window need not be larger than what its files reach.
        const s = openChunk(ch.method, this.bytes.subarray(ch.at + 4, ch.at + 4 + ch.csize), Object.assign(this.opts(0, ch.last), { signal: sig }));
        r = { s, pos: 0, timer: null, sig, deadline: 0 };
        Object.defineProperty(sig, 'aborted', { get: () => r.deadline > 0 && Date.now() > r.deadline });
        this.runs.set(item.chunk, r);
        if (!live.includes(this)) live.push(this);
      }
      if (r.timer && typeof clearTimeout === 'function') { clearTimeout(r.timer); r.timer = null; }
      r.deadline = ctl.deadline;
      const need = loc.sub - r.pos;
      if (this.decodeBudget && this.decodeBudget.remaining < need + loc.size) {
        throw this.fail('limit', (this.decodeBudget.reason || 'the decode budget has ' + fmt(this.decodeBudget.remaining) + ' bytes left') + '; reaching and reading this file decodes ' + fmt(need + loc.size) + ' bytes', path, 'budget');
      }
      while (r.pos < loc.sub) {
        const c = r.s.read(Math.min(SLICE, loc.sub - r.pos));
        if (c === null) throw this._stopped(item.chunk, r, path, 0);
        r.pos += c.length;
        await ctl.pause();
      }
      let out = new Uint8Array(Math.min(loc.size, 1 << 20));
      let got = 0;
      while (got < loc.size) {
        const c = r.s.read(Math.min(SLICE, loc.size - got));
        if (c === null) break;
        if (c.length) {
          if (got + c.length > out.length) { const g = new Uint8Array(Math.min(loc.size, Math.max(got + c.length, 2 * out.length))); g.set(out.subarray(0, got)); out = g; }
          out.set(c, got);
          got += c.length;
          r.pos += c.length;
        }
        if (got < loc.size) await ctl.pause();
      }
      if (got < loc.size) {
        if (!got) throw this._stopped(item.chunk, r, path, 0);
        this._stopped(item.chunk, r, path, got);
        out = out.slice(0, got);
      } else if (out.length !== got) out = out.slice(0, got);
      if (got === loc.size) {
        if (loc.filter) unfilter(out, 65536);
        this._checkSum(out, loc, path);
        // The chunk's last file: its end read now.
        if (loc.sub + loc.size >= ch.last && !this.ended.has(item.chunk) && this.runs.get(item.chunk) === r) await this._atEnd(item.chunk, ch, r, ctl);
        else { r.deadline = 0; this.idle(item.chunk); }
      }
      return out;
    }

    _checkSum(out, loc, path) {
      const s = loc.sum;
      if (!s) return;
      let h = null;
      if (s.kind === 'SHA-256' && typeof _sha256Bytes === 'function') h = _sha256Bytes(out);
      else if (s.kind === 'SHA-1' && typeof _sha1Bytes === 'function') h = _sha1Bytes(out);
      else if (s.kind === 'MD5' && typeof md5 === 'function') h = md5(out);
      if (h !== null && h !== s.hex) this.say('sum', path + ': its ' + s.kind + ' is ' + h + '; the setup data gives ' + s.hex);
    }

    // After a chunk's last file: the stream decoded on to its end (at most
    // the per-file cap more, keeping nothing); bytes it gives past the
    // last file, and compressed bytes after its end inside the chunk's
    // size, are said.
    async _atEnd(key, ch, r, ctl) {
      this.ended.add(key);
      const where = 'the Inno Setup installer\'s chunk at byte ' + fmt(ch.at) + ', after its last file';
      const cap = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
      let n = 0, over = false;
      try {
        for (;;) {
          const c = r.s.read(SLICE);
          if (c === null) break;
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
      this.drop(key);
      if (over) { this.say('unchecked', where + ': it goes on past the ' + Codecs.fmtSize(cap) + ' Loupe decodes after a file'); return; }
      const err = s.error;
      const lzma = ch.method === 'lzma';
      if (err && !(err.code === 'truncated' && lzma)) {
        if (err.code === 'budget' || err.code === 'time' || err.code === 'window' || err.code === 'unsupported') this.say('unchecked', where + ': ' + err.message);
        else this.say('slack', where + ': its stream is damaged past its last file (' + err.message + ')');
        return;
      }
      const parts = [];
      if (n > 0) parts.push(fmt(n) + ' bytes of decoded data past its last file');
      if (!err && ch.method !== 'stored') {
        // A zlib stream ends with its four-byte Adler-32 after the deflate
        // data.
        const left = ch.csize - endOf(s) - (ch.method === 'zlib' ? 4 : 0);
        if (left > 0) parts.push(fmt(left) + ' bytes after the end of its compressed stream, inside the size its location gives');
      }
      if (parts.length) this.say('slack', where + ': ' + parts.join('; and '));
    }

    _stopped(key, r, path, n) {
      const err = r.s.error;
      const at = r.pos;
      this.drop(key);
      let why = 'unreadable', memberWhy = 'unreadable';
      let message = err ? err.message : 'its stream ends after ' + fmt(at) + ' bytes';
      if (!err || err.code === 'truncated') message = 'the chunk\'s stream ends after ' + fmt(at) + ' bytes, before this file\'s end';
      else if (err.code === 'budget') { why = 'limit'; memberWhy = 'budget'; }
      else if (err.code === 'time') { why = 'limit'; memberWhy = 'unpacktime'; message = 'out of time: ' + Math.round(lim('INNER_FILE_MS', 30000) / 1000) + ' s for one file'; }
      else if (err.code === 'window' || err.code === 'unsupported') { why = 'limit'; memberWhy = 'unsupported'; }
      const d = this.dead.get(key);
      if (!d || at < d.pos) this.dead.set(key, { pos: at, why, message, memberWhy });
      if (n > 0) {
        this.say(why === 'unreadable' ? 'cut' : why, path + ': ' + fmt(n) + ' bytes came out and were analysed; the rest did not (' + message + ')');
        return null;
      }
      return this.fail(why, message, path, memberWhy);
    }
  }

  // ── The listing ────────────────────────────────────────────────────────
  // One section's lines and what is kept with them (the facts' rows, the
  // files' names: `charge`), at most `cap` characters, joined every
  // LINES_FLAT lines. `force`: a line of Loupe's own past the cap (the
  // section's head, the line that says where it stopped).
  class Lines {
    constructor(cap) { this.parts = []; this.lines = []; this.used = 0; this.cap = cap; this.n = 0; }
    left() { return Math.max(0, this.cap - this.used); }
    add(s, force) {
      if (!force && this.used + s.length + 1 > this.cap) return false;
      this.lines.push(s);
      this.used += s.length + 1;
      this.n++;
      if (this.lines.length >= LINES_FLAT) { this.parts.push(this.lines.join('\n') + '\n'); this.lines = []; }
      return true;
    }
    charge(n) { this.used += n; }
    text() { return this.parts.join('') + (this.lines.length ? this.lines.join('\n') + '\n' : ''); }
  }

  // The strings of a kind in the order its line writes them: those the
  // facts name first, then the others it holds; its conditions last.
  const orders = new Map();
  function orderOf(K, R) {
    const k = K.key + ':' + R.strings.join(',');
    let o = orders.get(k);
    if (!o) {
      const first = K.strings.filter(n => !COND.includes(n) && R.strings.includes(n));
      o = first.concat(R.strings.filter(n => !COND.includes(n) && !first.includes(n)));
      orders.set(k, o);
    }
    return o;
  }
  // One entry's line, its parameters as the script writes them, every
  // string it holds whole, written into `B` from the setup data's bytes.
  function entryLine(B, K, row, d, wide) {
    const s = row.s;
    let first = true;
    const sep = () => { if (!first) B.s('; '); first = false; };
    const put = (name) => { const r = s[name]; if (!r) return; sep(); B.s(paramName(K, name) + ': '); B.val(d, r[0], r[1], wide); };
    const word = (k, v) => { sep(); B.s(k + ': ' + v); };
    if (K.rec === 'RegistryEntry') word('Root', row.root);
    for (const name of orderOf(K, row.R)) put(name);
    if (K.rec === 'RegistryEntry' && row.type) word('ValueType', row.type.replace(/^rt/, '').toLowerCase());
    if (K.rec === 'DeleteEntry' && row.type) word('Type', row.type.replace(/^df/, '').toLowerCase());
    if (K.rec === 'RunEntry') {
      if (row.show !== null && row.show !== 1 && own(SW, row.show)) word('ShowCmd', SW[row.show]);
      if (row.wait && row.wait !== 'rwWaitUntilTerminated') word('Wait', row.wait.replace(/^rw/, '').toLowerCase());
    }
    if (K.rec === 'LanguageEntry' && row.id !== null) word('LanguageID', '0x' + row.id.toString(16));
    if (K.rec === 'CustomMessageEntry' && row.lang >= 0) word('Language', String(row.lang));
    if (K.rec === 'FileEntry') {
      if (row.uninst) word('Type', 'the uninstaller');
      else if (row.loc < 0) word('Data', 'none in the installer');
      else word('Data', 'location ' + row.loc);
    }
    const ik = row.a.ISSigAllowedKeys;
    if (ik && ik.n) { sep(); B.s('ISSigAllowedKeys: '); B.val(d, ik.at, ik.n, false); }
    const pm = row.a.Permissions;
    if (pm && pm.n) {
      sep(); B.s('Permissions: ');
      for (let i = pm.at; i < pm.at + pm.n && !B.over; i++) B.s((d[i] < 16 ? '0' : '') + d[i].toString(16));
    }
    if (row.bits && row.bits !== 'ebInstallDefault') word('Bitness', row.bits.replace(/^eb/, '').toLowerCase());
    const fl = (row.flags || []).map(flag);
    if (fl.length) word('Flags', fl.join(' '));
    for (const c of COND) put(c);
    if (first) B.s('; an entry with no values');
  }
  // A kept row for the facts: the strings the kind lists, cut where the
  // facts and the card show them, and its words.
  function factRow(K, r, d, wide) {
    const o = {};
    for (const k of K.strings) if (r.s[k]) o[k] = cutText(d, r.s[k], wide, k === 'DestName' || k === 'SourceFilename' ? PATH_CHARS : VALUE_CHARS);
    if (r.flags && r.flags.length) o.Flags = r.flags.map(flag).join(' ');
    if (K.rec === 'RegistryEntry') { o.Root = r.root; if (r.type) o.ValueType = r.type.replace(/^rt/, '').toLowerCase(); }
    if (K.rec === 'RunEntry') { if (r.show !== null && own(SW, r.show)) o.ShowCmd = SW[r.show]; if (r.wait) o.Wait = r.wait.replace(/^rw/, '').toLowerCase(); }
    if (K.rec === 'DeleteEntry' && r.type) o.Type = r.type.replace(/^df/, '').toLowerCase();
    if (K.rec === 'FileEntry') o.Data = r.uninst ? 'the uninstaller' : r.loc >= 0 ? 'location ' + r.loc : 'none in the installer';
    if (K.rec === 'LanguageEntry' && r.id !== null) o.LanguageID = '0x' + r.id.toString(16);
    if (r.bits && r.bits !== 'ebInstallDefault') o.Bitness = r.bits.replace(/^eb/, '').toLowerCase();
    return o;
  }
  const rowChars = (o) => { let n = 0; for (const k in o) n += k.length + String(o[k]).length; return n; };

  // ── The reader ─────────────────────────────────────────────────────────
  // What the facts and the listing's head say once, for every installer.
  const STATES = 'the entries are what the installer\'s setup data states, with their conditions as written; the Pascal script is listed as its functions, the functions it imports and its strings: nothing here follows the script or decides what would run';

  function read(bytes, hit, ctx) {
    const c = ctx || {};
    const out = { info: null, script: null, members: [], incomplete: [], claims: [] };
    const t = hit && hit.loader;
    if (!t || !(t.off0 >= 0)) return out;
    const info = out.info = {
      offset: t.off0, size: 0, id: null, version: null, unicode: null, layout: null, releases: null, guess: null,
      table: t.ver || null, filesAt: t.off1 || 0, encryption: null, compression: null, counts: {}, header: {}, entries: {},
      files: 0, listed: 0, inside: 0, external: 0, stops: [], notRead: [], states: STATES, program: null, dlls: [], data: [],
    };
    const claim = (s, e, label) => { const a = Math.max(0, s), b = Math.min(bytes.length, e); if (b > a) out.claims.push({ start: a, end: b, label }); };
    // The id Setup checks.
    const o0 = t.off0;
    if (o0 + 64 > bytes.length) { out.incomplete.push({ what: 'the Inno Setup installer\'s setup data was not read', why: 'its id at byte ' + fmt(o0) + ' runs past the end of the file', severity: 'medium' }); return out; }
    let idEnd = o0;
    while (idEnd < o0 + 64 && bytes[idEnd] !== 0) idEnd++;
    const id = text(bytes, o0, idEnd - o0, false, 64);
    info.id = id;
    const vm = /\((\d+(?:\.\d+){2,3})\)/.exec(id);
    info.version = vm ? vm[1] : null;
    const cands = layoutsFor(id);
    if (!cands) {
      const known = info.version ? verNum(info.version) : 0;
      const why = known && known < V(5, 4, 2) ? 'Loupe reads the setup data of Inno Setup 5.4.2 and later; this one is ' + info.version
        : 'Loupe has no layout for this setup data id (' + JSON.stringify(id) + '): a release it does not know, or a modified Inno Setup';
      info.stops.push(why);
      out.incomplete.push({ what: 'the Inno Setup installer\'s setup data was not read', why, severity: 'info', unsupported: true });
      return out;
    }
    info.unicode = cands[0].unicode;
    let p = o0 + 64;
    // From 6.5.0: a CRC and the encryption header.
    const EH = cands[0].rec('EncryptionHeader');
    if (EH) {
      if (p + 4 + EH.size > bytes.length) { out.incomplete.push({ what: 'the Inno Setup installer\'s setup data was not read', why: 'its encryption header runs past the end of the file', severity: 'medium' }); return out; }
      if (Codecs.crc32(bytes, p + 4, p + 4 + EH.size) !== u32(bytes, p)) { out.incomplete.push({ what: 'the Inno Setup installer\'s setup data was not read', why: 'its encryption header\'s CRC does not hold: Setup stops there ("corrupted")', severity: 'medium' }); return out; }
      const use = enumName(bytes, p + 4, EH, 'EncryptionUse');
      info.encryption = use === 'euFull' ? 'full' : use === 'euFiles' ? 'files' : use === 'euNone' ? 'none' : use;
      p += 4 + EH.size;
      if (use === 'euFull') {
        info.stops.push('its setup data is encrypted (full encryption): it is read only with the password');
        out.incomplete.push({ what: 'the Inno Setup installer\'s setup data is encrypted', why: 'encrypted with its password (Inno Setup\'s full encryption): Loupe cannot read its entries or its files without it', severity: 'info', unsupported: true });
        return out;
      }
    }
    // The two blocks, decoded once; each layout read over them.
    const cap = lim('INNO_SETUP_BYTES', 32 * 1024 * 1024);
    const hb = typeof CodecBudget !== 'undefined' ? new CodecBudget(cap, { parent: c.decodeBudget || null, label: 'the Inno Setup setup data' }) : null;
    const dl = Date.now() + lim('INNO_SETUP_MS', 5000);
    // From 6.7.0 a block's stored size is 64-bit (all layouts of an id are
    // on one side of it).
    const wideBlock = cands[0].ver >= V(6, 7, 0);
    const b1 = readBlock(bytes, p, cap, { budget: hb, deadline: dl, maxWindow: Math.min(lim('DECODE_MAX_WINDOW', 128 * 1024 * 1024), cap + 4096) }, wideBlock);
    if (b1.error) {
      info.stops.push('its setup data\'s first block: ' + b1.error);
      out.incomplete.push({ what: 'the Inno Setup installer\'s setup data was not read', why: 'its first block: ' + b1.error, severity: b1.limit ? 'info' : 'medium' });
      return out;
    }
    const b2 = readBlock(bytes, b1.end, cap, { budget: hb, deadline: dl, maxWindow: Math.min(lim('DECODE_MAX_WINDOW', 128 * 1024 * 1024), cap + 4096) }, wideBlock);
    // Which layout: the only one; or the one the Setup program says; or
    // the first that reads to the end of both blocks (a guess).
    let chosen = null, setup = null, locs = null, how = null;
    const tryLayout = (lay) => {
      try {
        const st = walkSetup(b1.data, lay, { deadline: dl });
        let lc = null;
        if (!b2.error) lc = walkLocations(b2.data, lay, st.nums.NumFileLocationEntries || 0, null);
        return { st, lc, exact: st.left === 0 && (!lc || lc.left === 0) };
      } catch (e) {
        if (e === SHORT || e === LATE || e instanceof Damage) return { error: e === SHORT ? 'its entries run past the end of its block' : e === LATE ? 'out of time' : e.message };
        throw e;
      }
    };
    let pick = cands[0];
    if (cands.length > 1) {
      // The release the Setup program says it is, if its layout reads the
      // setup data to its end; else the first layout that does, said as a
      // guess.
      const said = programVersion(bytes, t, c.decodeBudget);
      info.programVersion = said.version || null;
      const byProgram = said.version ? cands.find(x => x.releases.includes(said.version)) : null;
      const fits = (x) => { const r = tryLayout(x); return !r.error && r.exact; };
      if (byProgram && fits(byProgram)) { pick = byProgram; how = 'its Setup program says it is ' + said.version; }
      else {
        const fit = cands.find(x => x !== byProgram && fits(x)) || null;
        pick = fit || byProgram || cands[0];
        info.guess = 'its id (' + id + ') is written by Inno Setup ' + cands.map(x => x.releases.join(', ')).join('; ') + ', whose layouts differ'
          + (said.version ? '; its Setup program says ' + said.version + (byProgram ? ', whose layout does not read its setup data to its end' : ', which none of them is') : said.why ? '; ' + said.why : '')
          + ': Loupe read it as ' + pick.releases.join(', ') + (fit ? ', the first layout that reads to the end of its setup data' : ', none reading to its end');
        out.incomplete.push({ what: GUESS_ROW, why: info.guess + '; the entries and files listed may not be what its Setup reads', severity: 'medium' });
      }
    }
    chosen = pick;
    info.layout = chosen.releases.length > 1 ? chosen.releases[0] + ' to ' + chosen.releases[chosen.releases.length - 1] : chosen.releases[0];
    info.releases = chosen.releases;
    info.layoutBy = how || (cands.length > 1 ? 'a guess' : 'its setup data id');
    info.unicode = chosen.unicode;
    // The walk that keeps: the listing, each section within its own
    // allowance (its lines, its facts' rows, its files' names), its values
    // whole; an entry that does not fit what its kind has left is not kept,
    // counted and said (the listing's line, the facts' row, one row).
    const unit = lim('INNO_ENTRY_CHARS', 1024 * 1024);
    const wide = chosen.unicode;
    const d1 = b1.data;
    const S = {};
    const sec = (key) => {
      if (!S[key]) {
        const l = new Lines(Math.floor(unit * SHARE[key]));
        l.add('', true);
        l.add('[' + SECTION[key] + ']', true);
        S[key] = { lines: l, n: 0, kept: 0, lost: 0, lostAt: [], rows: [] };
      }
      return S[key];
    };
    const B = new Buf();
    const fileRows = [];
    const maxEntries = lim('MAX_ENTRIES', 10000);
    let filesCut = false, noData = 0;
    const head = (hd, H) => {
      const x = sec('setup');
      for (const name of H.strings) {
        const r = hd.s[name];
        if (!r) continue;
        x.n++;
        const v = cutText(d1, r, wide, VALUE_CHARS);
        const s = B.start(x.lines.left()).s(name + '=').val(d1, r[0], r[1], wide).done();
        if (s === null || s.length + 1 + v.length > x.lines.left()) { x.lost++; if (x.lostAt.length < 3) x.lostAt.push(name); continue; }
        x.lines.add(s);
        x.lines.charge(v.length);
        info.header[name] = v;
        x.kept++;
      }
    };
    // Below this a kind keeps no more lines: its entries are counted.
    const LEAST = 32;
    const spent = (K) => !!S[K.key] && S[K.key].lines.left() < LEAST;
    const lose = (x, i) => {
      x.lost++;
      if (x.lostAt.length < 3) x.lostAt.push(i + 1);
      if (x.rows.length < FACT_ROWS) x.rows.push({ _notKept: true });
    };
    const entry = (K, row, i) => {
      const x = sec(K.key);
      x.n++;
      if (!row) { lose(x, i); return; }
      // What its values hold, at least: past what the kind has left, the
      // line is not made.
      let raw = 0;
      for (const k in row.s) raw += wide ? row.s[k][1] >> 1 : row.s[k][1];
      const left = x.lines.left();
      if (raw > left) { lose(x, i); return; }
      const isFile = K.rec === 'FileEntry';
      const stored = isFile && !row.uninst && row.loc >= 0;
      if (isFile && !stored) noData++;
      B.start(left);
      entryLine(B, K, row, d1, wide);
      const s = B.done();
      let cost = s === null ? Infinity : s.length + 1;
      const fr = cost <= left && x.rows.length < FACT_ROWS ? factRow(K, row, d1, wide) : null;
      if (fr) cost += rowChars(fr);
      let name = null;
      if (stored && cost <= left) {
        if (fileRows.length < maxEntries) { name = cutText(d1, row.s.DestName || row.s.SourceFilename, wide, PATH_CHARS) || 'file'; cost += name.length; }
        else filesCut = true;
      }
      if (cost > left) { lose(x, i); return; }
      x.lines.add(s);
      x.lines.charge(cost - s.length - 1);
      if (fr) x.rows.push(fr);
      if (name !== null) fileRows.push({ name, loc: row.loc });
      x.kept++;
    };
    try {
      setup = walkSetup(d1, chosen, { deadline: dl, head, entry, spent });
    } catch (e) {
      if (e === LATE) {
        const why = 'reading it took longer than the ' + fmt(lim('INNO_SETUP_MS', 5000)) + ' ms Loupe gives it';
        info.stops.push('its setup data: ' + why);
        out.incomplete.push({ what: 'the Inno Setup installer\'s setup data was not read', why, severity: 'info' });
        return out;
      }
      if (e !== SHORT && !(e instanceof Damage)) throw e;
      const why = e === SHORT ? 'its entries run past the end of its first block (' + fmt(d1.length) + ' bytes decoded)' : e.message;
      info.stops.push('its setup data: ' + why);
      out.incomplete.push({ what: 'the Inno Setup installer\'s setup data did not read', why: why + (cands.length > 1 ? '' : ': Setup itself stops there ("corrupted")'), severity: 'medium' });
      return out;
    }
    info.compression = own(COMPRESS, setup.compress) ? COMPRESS[setup.compress] : setup.compress;
    info.privileges = setup.privileges ? setup.privileges.replace(/^pr/, '').toLowerCase() : null;
    info.options = setup.options.map(flag);
    info.password = hasFlag(setup.options, 'Password');
    info.encryptionUsed = hasFlag(setup.options, 'EncryptionUsed') || info.encryption === 'files';
    for (const [k, v] of Object.entries(setup.nums)) info.counts[k.replace(/^Num|Entries$/g, '')] = v;
    info.images = setup.images;
    // What each kind did not keep: a line where its section ends, one row.
    const lost = [];
    for (const key of ORDER) {
      const x = S[key];
      if (!x || !x.lost) continue;
      const what = key === 'setup' ? 'values' : 'entries';
      const first = x.lostAt.map(v => (typeof v === 'number' ? 'entry ' + fmt(v) : v)).join(', ');
      x.lines.add('; ' + fmt(x.lost) + ' of its ' + fmt(x.n) + ' ' + what + ' are not listed (' + first + (x.lost > x.lostAt.length ? ', …' : '') + '): past the ' + fmt(x.lines.cap) + ' characters Loupe keeps of [' + SECTION[key] + ']', true);
      lost.push('[' + SECTION[key] + '] ' + fmt(x.lost) + ' of ' + fmt(x.n) + ' ' + what);
    }
    if (lost.length) {
      info.stops.push('not listed: ' + lost.join(', '));
      out.incomplete.push({ what: 'the Inno Setup installer\'s entries are listed only in part', why: lost.join('; ') + ': past the characters Loupe keeps of each kind (the listing says where)', severity: 'info' });
    }
    for (const K of KINDS) {
      const l = setup.kinds[K.key];
      if (!l || !S[K.key]) continue;
      info.entries[K.key] = { n: l.n, rows: S[K.key].rows, lost: S[K.key].lost };
    }
    if (setup.left > 0) {
      out.incomplete.push({ what: 'the Inno Setup installer\'s setup data holds bytes after its last entry', why: fmt(setup.left) + ' bytes past what Setup reads of its first block', severity: 'medium' });
    }
    if (b1.inputLeft > 0) out.incomplete.push({ what: 'the Inno Setup installer\'s setup data holds bytes after the end of its compressed stream', why: fmt(b1.inputLeft) + ' bytes in its first block that no decoder reads', severity: 'medium' });
    claim(o0, b1.readTo, 'the Inno Setup setup data');
    // The second block: the file locations.
    if (b2.error) {
      info.stops.push('its setup data\'s second block (the file locations): ' + b2.error);
      out.incomplete.push({ what: 'the Inno Setup installer\'s file locations were not read', why: b2.error + '; its files are not listed', severity: b2.limit ? 'info' : 'medium' });
    } else {
      try {
        locs = walkLocations(b2.data, chosen, setup.nums.NumFileLocationEntries || 0, new Set(fileRows.map(x => x.loc)));
        if (locs.left > 0) out.incomplete.push({ what: 'the Inno Setup installer\'s file locations hold bytes after the last one', why: fmt(locs.left) + ' bytes past what Setup reads of its second block', severity: 'medium' });
        if (b2.inputLeft > 0) out.incomplete.push({ what: 'the Inno Setup installer\'s setup data holds bytes after the end of its compressed stream', why: fmt(b2.inputLeft) + ' bytes in its second block that no decoder reads', severity: 'medium' });
        claim(b1.end, b2.readTo, 'the Inno Setup file locations');
      } catch (e) {
        if (e !== SHORT && !(e instanceof Damage)) throw e;
        const why = e === SHORT ? 'they run past the end of their block' : e.message;
        info.stops.push('its file locations: ' + why);
        out.incomplete.push({ what: 'the Inno Setup installer\'s file locations did not read', why: why + '; its files are not listed', severity: 'medium' });
        locs = null;
      }
    }
    info.size = (b2.error ? b1.end : b2.end) - o0;
    const model = { exe: null, locs: locs ? locs.locs : new Map(), nLocs: locs ? locs.n : 0, chunks: new Map(), data: d1, blobs: [] };
    const pay = new Payload(bytes, model, c);
    out.pay = pay;
    // What the members are (their paths made unique together, the
    // program's and the listing's first): the Setup program, the DLLs
    // Setup loads, the setup data's texts, messages and images, the
    // compiled script when its listing is not whole, the files. Listed in
    // the order the contents scan reads them: the program, the DLLs, the
    // compiled script, the files, then the texts, messages and images
    // (`late`), which never push out what the installer installs.
    const list = [];
    const add = (path, size, read, set, late) => list.push({ path, size, read, set, late: !!late });

    // The Setup program the loader unpacks and runs.
    if (t.offExe > 0 && t.sizeExe > 0) {
      model.exe = { offset: t.offExe, size: t.sizeExe, crc: t.crcExe >>> 0, wide: wideBlock };
      const blk = blockSpan(bytes, t.offExe, wideBlock);
      add('[Inno Setup program].exe', t.sizeExe, (path, how) => pay.read({ kind: 'program', key: 'program' }, path, how), (e) => { e.kind = 'pe'; e.inno = 'program'; });
      info.program = { offset: t.offExe, size: t.sizeExe, packed: blk ? blk[1] - blk[0] : null };
      if (blk) claim(blk[0], blk[1], 'the Inno Setup program\'s block');
    }
    // What the setup data carries that is a file of its own: the DLLs
    // Setup writes and loads, the texts it shows, each language's
    // messages, the wizard images. Each is read from the decoded block.
    const blobFile = (at, n, path, what, inno, late) => {
      const k = model.blobs.length;
      model.blobs.push({ at, n });
      add(path, n, (p, how) => pay.read({ kind: 'blob', index: k, key: 'blob:' + k }, p, how), (e) => { e.inno = inno; }, late);
      if (info.data.length < FACT_ROWS || inno === 'dll') (inno === 'dll' ? info.dlls : info.data).push({ path, size: n, what });
    };
    for (const dll of setup.dlls) blobFile(dll.at, dll.n, '{tmp}/' + dll.name.replace(/\\/g, '/'), dll.what, 'dll');
    for (const x of setup.blobs) blobFile(x.at, x.n, x.name + '.' + extOf(d1, x.at, x.n, x.kind), x.what, 'data', true);
    if (setup.blobsMore) {
      info.stops.push(fmt(setup.blobsMore) + ' more texts, messages or images of its setup data (' + fmt(setup.blobsMoreBytes) + ' bytes) are not files inside it');
      out.incomplete.push({ what: 'the Inno Setup installer\'s setup data is listed only in part', why: fmt(setup.blobsMore) + ' more texts, messages or images (' + fmt(setup.blobsMoreBytes) + ' bytes) are past the ' + fmt(BLOB_FILES) + ' Loupe lists as files inside it; they were not analysed', severity: 'info' });
    }
    // The Pascal script: its listing (the [Code] section), and when that
    // is not whole, its compiled bytes as a file inside too.
    let code = null;
    if (setup.code) {
      const clock = scriptClock(c.decodeBudget);
      const t0 = Date.now();
      const MS = lim('INNO_SCRIPT_MS', 2000);
      const wide64 = setup.codeVersion !== null && (setup.codeVersion & 0x80000000) !== 0;
      code = ifps(setup.code, { deadline: Date.now() + Math.max(1, MS - clock.inno), wide64, chars: lim('INNO_SCRIPT_CHARS', 8 * 1024 * 1024) });
      clock.inno += Date.now() - t0;
      const whole = code.ok && !code.stops.length;
      info.code = {
        bytes: setup.code.length, build: code.build, ok: code.ok, error: code.error, functions: code.functions,
        exported: code.exported, imports: code.imports, nImports: code.nImports,
        strings: code.strings, nStrings: code.strings.length, uses: code.nStrings, stringsCut: !!code.stringsCut, timed: code.timed, full: code.full,
        bits64: wide64, whole, notListed: whole ? null : code.notListed, stops: code.stops.slice(),
      };
      if (!whole) {
        const path = '[Inno Setup compiled script].bin';
        blobFile(setup.codeAt, setup.code.length, path, 'the compiled Pascal script, whose listing is not whole', 'data');
        const nl = code.notListed;
        const what = code.ok ? 'the Inno Setup installer\'s Pascal script is listed only in part' : 'the Inno Setup installer\'s Pascal script was not listed';
        const why = (code.ok ? fmt(nl.functions) + ' of its ' + fmt(code.functions) + ' functions are not listed whole and ' : '') + fmt(nl.bytes) + ' of its ' + fmt(setup.code.length) + ' bytes are not listed: '
          + code.stops.slice(0, 3).join('; ') + (code.stops.length > 3 ? '; and more' : '') + '; its compiled bytes are a file inside it (' + path + ')';
        info.stops.push('its Pascal script: ' + (code.ok ? fmt(nl.functions) + ' functions and ' : '') + fmt(nl.bytes) + ' bytes of its code are not listed');
        out.incomplete.push({ what, why, severity: code.damaged ? 'medium' : 'info' });
      }
    }
    // The files: each [Files] entry kept with data in this file, in the
    // order its data lies, read as its own location says.
    info.files = setup.kinds.files ? setup.kinds.files.n : 0;
    const filesLost = S.files ? S.files.lost : 0;
    // Its files listed only in part: the chunks' bytes no file names are
    // then not known from the locations.
    const filesPart = filesCut || filesLost > 0;
    // A read that does not pass on everything it read claims nothing (the
    // program's listing then keeps the payload as it is): its files, its
    // entries of any kind, the pieces of its setup data, its Pascal script
    // (its walk stopped, or not read) and its listing as a file inside
    // (below) each listed whole, or the read is partial.
    let partial = filesPart || lost.length > 0 || setup.blobsMore > 0 || (!!code && !(code.ok && !code.stops.length));
    if (filesCut) {
      info.stops.push(fmt(info.files) + ' [Files] entries; the first ' + fmt(fileRows.length) + ' with data in it are listed (the ' + fmt(maxEntries) + ' files an archive lists)');
      out.incomplete.push({ what: 'the Inno Setup installer\'s files are listed only in part', why: info.stops[info.stops.length - 1] + '; the payload stays listed as it is', severity: 'info' });
    }
    const used = [];
    let outside = 0, encrypted = 0, bad = 0;
    const locList = model.locs;
    const nLocs = model.nLocs;
    for (let i = 0; i < fileRows.length; i++) {
      const f = fileRows[i];
      // With no file locations read, nothing is said of the locations the
      // entries name: the row above says the files are not listed.
      if (!locs) continue;
      if (f.loc >= nLocs || !locList.has(f.loc)) { bad++; continue; }
      const l = locList.get(f.loc);
      if (!(t.off1 > 0) || l.first !== 0 || l.last !== 0) { outside++; continue; }
      used.push({ f, l, i });
    }
    info.external = noData;
    if (bad) out.incomplete.push({ what: 'the Inno Setup installer\'s [Files] entries name locations it does not have', why: fmt(bad) + ' entries name a file location past the ' + fmt(nLocs) + ' its setup data holds: Setup cannot install them', severity: 'medium' });
    if (outside) {
      info.stops.push(fmt(outside) + ' files whose data is in disk slices outside this file (setup-*.bin)');
      out.incomplete.push({ what: 'files of the Inno Setup installer are not in this file', why: fmt(outside) + ' files lie in its disk slices (setup-*.bin files beside it), which Loupe does not have', severity: 'info' });
    }
    used.sort((a, b) => (a.l.start - b.l.start) || (a.l.sub - b.l.sub) || (a.i - b.i));
    const method = info.compression === 'LZMA' ? 'lzma' : info.compression === 'LZMA2' ? 'lzma2' : info.compression === 'zlib' ? 'zlib' : info.compression === 'bzip2' ? 'bzip2' : info.compression === 'stored' ? 'stored' : info.compression;
    // A chunk as each location reads it: its start, compressed or stored,
    // its compressed size, encrypted or not. Setup opens a chunk with the
    // location of the file it seeks; each file here is read with its own.
    const readings = new Map();   // start → the readings of that chunk
    const fileList = [];
    used.forEach((u) => {
      const l = u.l;
      const at = t.off1 + l.start;
      const ck = l.start + ':' + (l.compressed ? 'c' : 's') + ':' + l.csize + ':' + (l.encrypted ? 'e' : '');
      let ch = model.chunks.get(ck);
      if (!ch) {
        const okMagic = at + 4 <= bytes.length && bytes[at] === 0x7A && bytes[at + 1] === 0x6C && bytes[at + 2] === 0x62 && bytes[at + 3] === 0x1A;
        ch = { at, start: l.start, csize: l.csize, method: l.compressed ? method : 'stored', encrypted: l.encrypted, last: 0, ok: okMagic && Number.isFinite(l.csize) && at + 4 + l.csize <= bytes.length, spans: [] };
        model.chunks.set(ck, ch);
        if (!readings.has(l.start)) readings.set(l.start, 0);
        readings.set(l.start, readings.get(l.start) + 1);
      }
      if (l.sub + l.size > ch.last) ch.last = l.sub + l.size;
      ch.spans.push([l.sub, l.sub + l.size]);
      fileList.push({ u, ck, ch, at });
    });
    // Locations of one chunk that disagree about it: said once.
    let disagree = 0;
    for (const n of readings.values()) if (n > 1) disagree++;
    if (disagree) out.incomplete.push({ what: 'the Inno Setup installer\'s file locations disagree about the chunks they are in', why: fmt(disagree) + ' chunk' + (disagree === 1 ? ' is' : 's are') + ' described differently by the locations of the files in it (compressed or stored, its compressed size, encrypted or not): Setup reads such a chunk as the location of the file that opens it says; Loupe read each file as its own location says', severity: 'medium' });
    // Decoded bytes of a chunk no file names (before its first file,
    // between two): known from the locations, said before anything is
    // decoded. What follows its last file is said when its end is read.
    if (!filesPart) {
      let gapBytes = 0, places = 0, first = null;
      for (const ch of model.chunks.values()) {
        if (!ch.ok || ch.encrypted) continue;
        const gaps = complement(ch.spans, ch.last);
        for (const g of gaps) { gapBytes += g[1] - g[0]; places++; if (!first) first = 'bytes ' + fmt(g[0]) + ' to ' + fmt(g[1]) + ' of what the chunk at byte ' + fmt(ch.at) + ' decodes to'; }
      }
      // Said as the locations say it: nothing has been decoded yet.
      if (gapBytes) out.incomplete.push({ what: 'the Inno Setup installer\'s file locations leave bytes of their chunks that no file names: Loupe did not analyse them', why: 'its file locations place the files of their chunk so that ' + fmt(gapBytes) + ' bytes in ' + fmt(places) + ' place' + (places === 1 ? '' : 's') + ' lie before or between them (the first: ' + first + ', by its locations); this is what the locations say: nothing was decoded for it', severity: 'medium' });
    }
    for (const ch of model.chunks.values()) delete ch.spans;
    // A file over the per-file cap is never read (`_file`, and the contents
    // scan, InnerFiles.maxBytes()), so its chunk is never decoded to its
    // end and that end is never checked: known now, it makes the read
    // partial as any other stop does.
    const fileCap = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
    let overCap = 0;
    for (const { u, ch } of fileList) if (ch.ok && !ch.encrypted && u.l.size > fileCap) overCap++;
    if (overCap) {
      info.stops.push(fmt(overCap) + ' file' + (overCap === 1 ? '' : 's') + ' over the ' + Codecs.fmtSize(fileCap) + ' Loupe reads of one file: ' + (overCap === 1 ? 'its chunk is' : 'their chunks are') + ' not decoded to the end, and the bytes after ' + (overCap === 1 ? 'it are' : 'them are') + ' not checked');
      partial = true;
    }
    const fileAdds = [];
    for (const { u, ck, ch, at } of fileList) {
      const l = u.l;
      if (ch.encrypted) { encrypted++; fileAdds.push([memberPath(u.f.name), l.size, null, 'encrypted']); }
      else if (!ch.ok) fileAdds.push([memberPath(u.f.name), l.size, (path) => Promise.reject(pay.fail('unreadable', 'its chunk at byte ' + fmt(at) + ' does not start with "zlb\\x1a" or runs past the end of the file', path))]);
      else fileAdds.push([memberPath(u.f.name), l.size, (path, how) => pay.read({ kind: 'file', loc: u.f.loc, chunk: ck, key: 'loc:' + u.f.loc + ':' + ck }, path, how)]);
    }
    if (encrypted) {
      info.stops.push(fmt(encrypted) + ' files are in encrypted chunks');
      out.incomplete.push({ what: 'files of the Inno Setup installer are encrypted', why: fmt(encrypted) + ' files lie in chunks encrypted with its password: Loupe lists them and does not read them', severity: 'info', unsupported: true });
    }
    // What the setup data's pieces are read from: the decoded block, or,
    // when they are a small part of it, copies of their own (the block is
    // then let go).
    let blobBytes = 0;
    for (const x of model.blobs) blobBytes += x.n;
    if (blobBytes <= d1.length / 2) { for (const x of model.blobs) x.bytes = d1.slice(x.at, x.at + x.n); model.data = null; }
    // The members, their paths unique together.
    const names = InnerFiles.uniquePaths(['[Inno Setup script].iss'].concat(list.map(x => x.path), fileAdds.map(x => x[0]))).slice(1);
    const pieces = (late) => list.forEach((x, k) => {
      if (x.late !== late) return;
      const path = names[k];
      const e = InnerFiles.entry(path, x.size, (how) => x.read(path, how));
      e.owner = pay;
      if (x.set) x.set(e);
      out.members.push(e);
    });
    pieces(false);
    fileAdds.forEach((x, k) => {
      const path = names[list.length + k];
      let e;
      if (x[3] === 'encrypted') e = InnerFiles.skipped ? InnerFiles.skipped(path, x[1], 'encrypted') : InnerFiles.unreadable(path, x[1]);
      else e = InnerFiles.entry(path, x[1], (how) => x[2](path, how));
      e.owner = pay;
      e.inno = 'file';
      out.members.push(e);
    });
    pieces(true);
    // Claims: each chunk a listed, readable file is read from.
    if (!partial) for (const ch of model.chunks.values()) if (ch.ok && !ch.encrypted) claim(ch.at, ch.at + 4 + ch.csize, 'the Inno Setup installer\'s chunks');
    info.listed = out.members.length;
    info.inside = fileAdds.length;
    info.chunks = new Set(Array.from(model.chunks.values(), ch => ch.start)).size;
    for (const e of out.members) e.source = 'inno';

    // The listing: its head, then each section in ORDER.
    const top = new Lines(Infinity);
    top.add('; Inno Setup ' + (info.version || '?') + ' setup data (' + JSON.stringify(id).slice(1, -1) + '), as Loupe lists it: ' + STATES + '.', true);
    top.add('; Values are quoted as Inno Setup writes them, whole; a character that would end a line or change how the text reads is shown by its code (⟨U+000A⟩).', true);
    top.add('; What it runs and changes comes first ([Setup], [Run], [UninstallRun], [Registry], [INI], [Icons], [Code]), then what it lists in bulk. Its texts, messages and wizard images are files inside the program.', true);
    if (code) S.code = { lines: code.lines };
    const parts = [top.text()];
    for (const key of ORDER) if (S[key]) parts.push(S[key].lines.text());
    const listing = parts.join('');
    parts.length = 0;
    info.scriptChars = listing.length;
    out.script = scriptFile(listing, info, pay, out);
    if (info.scriptFile) partial = true;
    if (partial) out.claims.length = 0;
    info.unread = unreadIn(out.claims, Math.min(o0, t.off1 > 0 ? t.off1 : o0), Math.min(bytes.length, t.total > 0 ? t.total : bytes.length));
    return out;
  }
  const SECTION = {};
  for (const K of KINDS) SECTION[K.key] = K.section;
  SECTION.setup = 'Setup';
  SECTION.code = 'Code';
  // A piece of the setup data named by what its bytes are.
  function extOf(d, at, n, kind) {
    const m = (s) => { if (n < s.length) return false; for (let i = 0; i < s.length; i++) if (d[at + i] !== s.charCodeAt(i)) return false; return true; };
    if (m('BM')) return 'bmp';
    if (m('\x89PNG\r\n\x1a\n')) return 'png';
    if (m('{\\rtf')) return 'rtf';
    return kind === 'text' ? 'txt' : 'bin';
  }

  // The listing as a file inside: at most what the contents scan analyses
  // of a text file (INNER_TEXT_BYTES of UTF-8), cut at a line's end, its
  // last line saying where; a cut is a row (info), so the verdict never
  // reads "nothing found" over a listing that was not analysed whole.
  function scriptFile(textAll, info, pay, out) {
    const textCap = lim('INNER_TEXT_BYTES', 2 * 1024 * 1024);
    const room = Math.max(0, textCap - 512);
    let utf8 = 0, lineChars = 0, lineBytes = 0;
    for (let i = 0; i < textAll.length; i++) {
      const ch = textAll.charCodeAt(i);
      if (ch < 0x80) utf8 += 1;
      else if (ch < 0x800) utf8 += 2;
      else if (ch >= 0xD800 && ch <= 0xDBFF && i + 1 < textAll.length && (textAll.charCodeAt(i + 1) & 0xFC00) === 0xDC00) { utf8 += 4; i++; }
      else utf8 += 3;
      if (ch === 10 && utf8 <= room) { lineChars = i + 1; lineBytes = utf8; }
    }
    const cut = utf8 > textCap;
    const tail = cut ? '; … the script file stops here, at byte ' + fmt(lineBytes) + ' of the listing\'s ' + fmt(utf8) + ' (' + fmt(textAll.length) + ' characters): the contents scan analyses the first ' + Codecs.fmtSize(textCap) + ' of a text file\n' : '';
    const name = '[Inno Setup script].iss';
    const e = InnerFiles.entry(name, cut ? lineBytes + new TextEncoder().encode(tail).length : utf8, () => {
      const enc = new TextEncoder();
      if (!cut) return Promise.resolve(enc.encode(textAll));
      const head = enc.encode(textAll.slice(0, lineChars)), tl = enc.encode(tail);
      const b = new Uint8Array(head.length + tl.length);
      b.set(head, 0);
      b.set(tl, head.length);
      return Promise.resolve(b);
    });
    e.kind = 'text';
    e.scriptKind = 'iss';
    e.innoScript = true;
    e.owner = pay;
    e.text = () => textAll;
    info.scriptFile = cut ? { bytes: lineBytes, of: utf8, cap: textCap } : null;
    if (cut) out.incomplete.push({ what: 'the Inno Setup installer\'s listing is longer than the contents scan analyses of a text', why: 'its first ' + fmt(lineBytes) + ' of ' + fmt(utf8) + ' bytes are analysed (' + Codecs.fmtSize(textCap) + ' of a text file); what it runs and changes comes first, and the rest is not analysed', severity: 'info' });
    return e;
  }

  // Where a compressed block at `at` lies: [at, its end), or null.
  function blockSpan(bytes, at, wide) {
    const hl = wide ? 13 : 9;
    if (!(at >= 0) || at + hl > bytes.length) return null;
    if (Codecs.crc32(bytes, at + 4, at + hl) !== u32(bytes, at)) return null;
    const stored = wide ? u64(bytes, at + 4) : u32(bytes, at + 4);
    return stored <= bytes.length - at - hl ? [at, at + hl + stored] : null;
  }

  // The release of the Setup program the loader carries: its block decoded
  // (charged to the decode budget, under its own clock), the filter undone,
  // the CRC the table gives checked, then its version resource's fixed
  // file version (VS_FIXEDFILEINFO). { version } or { why }.
  function programVersion(bytes, t, db) {
    if (!(t.offExe > 0 && t.sizeExe > 0)) return { why: 'its loader names no Setup program' };
    const cap = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
    if (t.sizeExe > cap) return { why: 'its Setup program is over the ' + Codecs.fmtSize(cap) + ' Loupe reads of one file' };
    const blk = readBlock(bytes, t.offExe, t.sizeExe, { budget: db || null, deadline: Date.now() + lim('INNO_SETUP_MS', 5000), maxWindow: Math.max(4096, t.sizeExe) });
    if (blk.error || !blk.data || blk.data.length !== t.sizeExe) return { why: 'its Setup program did not unpack (' + (blk.error || 'a short block') + ')' };
    const b = blk.data;
    unfilter(b, 0);
    if (Codecs.crc32(b, 0, b.length) !== (t.crcExe >>> 0)) return { why: 'its Setup program does not match the CRC its loader gives' };
    // The version Setup writes to its log ("Inno Setup version 5.6.1
    // (u)": SetupTitle and SetupVersion, constants of its build), as an
    // ANSI or a UTF-16 string.
    const v = findVersion(b, false) || findVersion(b, true);
    return v ? { version: v } : { why: 'its Setup program does not name its release ("Inno Setup version …")' };
  }
  const SAYS = 'Inno Setup version ';
  function findVersion(b, wide) {
    const w = wide ? 2 : 1;
    const needle = new Uint8Array(SAYS.length * w);
    for (let i = 0; i < SAYS.length; i++) needle[i * w] = SAYS.charCodeAt(i);
    let from = 0;
    for (let tries = 0; tries < 64; tries++) {
      const at = typeof LoupeBytes !== 'undefined' ? LoupeBytes.indexOf(b, needle, from) : -1;
      if (at < 0) return null;
      let s = '';
      for (let k = at + needle.length; k + w <= b.length && s.length < 12; k += w) {
        const c = b[k] | (wide ? b[k + 1] << 8 : 0);
        if (!((c >= 0x30 && c <= 0x39) || c === 0x2E)) break;
        s += String.fromCharCode(c);
      }
      const m = /^(\d+\.\d+\.\d+)(?:\.\d+)?$/.exec(s.replace(/\.$/, ''));
      if (m) return m[1];
      from = at + 1;
    }
    return null;
  }

  function memberPath(s) {
    const parts = String(s).split(/[\\/]+/).filter(x => x && x !== '.');
    return parts.length ? parts.join('/') : 'file';
  }

  function scriptClock(db) {
    let b = db;
    while (b && b.parent) b = b.parent;
    if (!b) return { all: 0, files: 0, inno: 0 };
    if (!b.scripts) b.scripts = { all: 0, files: 0 };
    if (!Number.isFinite(b.scripts.inno)) b.scripts.inno = 0;
    return b.scripts;
  }

  function unreadIn(claims, s, e) {
    const r = claims.map(c => [Math.max(s, c.start), Math.min(e, c.end)]).filter(x => x[1] > x[0]).sort((a, b) => a[0] - b[0]);
    let n = 0, at = s;
    for (const [a, b] of r) { if (a > at) n += a - at; if (b > at) at = b; }
    return n + Math.max(0, e - at);
  }

  const GUESS_ROW = 'the Inno Setup installer\'s setup data was read by a guess';

  function unpacked(info, rows0) {
    if (!info || !info.releases) return null;
    const rows = Array.isArray(rows0) ? rows0.filter(r => r !== GUESS_ROW) : rows0;
    const left = [];
    for (const s of info.stops || []) left.push(s);
    if (info.unread > 0) left.push(fmt(info.unread) + ' byte' + (info.unread === 1 ? '' : 's') + ' of its payload that no decoder reads (between or around its chunks and blocks) are not unpacked: they are left to the program\'s listing');
    const nf = info.inside;
    const what = nf <= 0 ? 'its setup data names no file in it' : nf === 1 ? 'the one file its setup data names is a file inside it' : 'the ' + fmt(nf) + ' files its setup data names are files inside it';
    if (!left.length && Array.isArray(rows) && rows.length) left.push('its reader says: ' + rows.slice(0, 3).join('; ') + (rows.length > 3 ? '; and ' + fmt(rows.length - 3) + ' more' : ''));
    const guess = info.guess ? '; ' + info.guess : '';
    const sf = info.scriptFile;
    const base = 'read by the Inno Setup installer reader (' + (info.version || '?') + (info.unicode ? ', Unicode' : ', ANSI') + ', ' + (info.compression || '?') + '): ' + what
      + (info.program ? '; the Setup program its loader runs is a file inside it' : '')
      + (info.data && info.data.length ? '; so are the texts, messages and images its setup data carries' : '')
      + '; ' + STATES + '; its listing is a file inside it' + (sf ? ' (its first ' + fmt(sf.bytes) + ' of ' + fmt(sf.of) + ' bytes, what the contents scan analyses of a text file)' : '') + ' and its facts' + guess;
    if (left.length) return { unpacked: 'partly', why: base + '; ' + left.join('; ') };
    return { unpacked: 'yes', why: base + (nf > 0 ? '; bytes a chunk holds after its last file are said when the contents scan reads that file' : '') };
  }

  const api = { read, unpacked, ifps, unfilter, layoutsFor, IDLE_MS, SLICE, YIELD_MS, _live: live, limits: () => (typeof PARSER_LIMITS !== 'undefined' ? PARSER_LIMITS : {}) };
  return api;
})();

if (typeof window !== 'undefined') window.InnoInstaller = InnoInstaller;
