'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-contents.js — what an executable carries, as files inside it.
//
// The one hook the PE, ELF and Mach-O analysers call from
// `analyzeForSecurity`, after their own analysis:
//
//   ExeContents.apply(findings, bytes, host)
//     host.format   'pe' | 'elf' | 'macho'
//     host.pe / host.elf / host.macho   the analyser's parse
//     host.overlay  [start, end): bytes past the image (the analyser's own
//                   end-of-image; for a universal Mach-O, see `regions`)
//     host.regions  optional list of [start, end, label, path, source] that
//                   replace `overlay` (a universal Mach-O: the parsed
//                   slice's tail, gaps between slices, bytes after the last
//                   slice, and its other architectures' slices)
//     host.slices   optional facts about bytes carried that are not
//                   listed (a universal Mach-O's entries that are no slice)
//     host.claims   regions read before the analyser ran: [{ start, end,
//                   by, label, path }] (the entries and directory of a ZIP
//                   read as ZIP readers read it, src/render-route.js)
//
// It runs, in order:
//   1. The readers of what a program carries: the .NET program's files
//      (PE), a Python program packed into it (python-packed.js), a
//      compiled AutoIt script (autoit-script.js, PE), then, once the
//      wrapper is identified, a 7-Zip self-extractor's archive and
//      configuration block (renderers/sevenz-sfx.js), an NSIS
//      installer's files, uninstaller and script (renderers/
//      nsis-installer.js) and an Inno Setup installer's files, Setup
//      program and listing (renderers/inno-installer.js). Each member they
//      list gets `source` ('dotnet', 'python', 'autoit', 'sevenz', 'nsis',
//      'inno'); the archive's or
//      installer's files come after every other member, in the order
//      their data lies, and are capped by their reader's own caps, not
//      EXE_MAX_MEMBERS.
//   2. What no reader read: resource leaves (PE), the bytes past the image
//      and the bytes inside it that no header, section, segment or table
//      covers (`source` 'resource', 'overlay', 'slice'). A reader claims
//      the bytes it read (each member, its table, its trailer), not the
//      region its header describes: what lies between is listed here.
//      A wrapper reader's claims (a self-extractor's, an installer's) are
//      taken out all together or not at all (`fits`), one reader after
//      the other: only when the piece its payload starts in begins with
//      its first structure (a start header, a firstheader, a block), and
//      the rest of the listing is the same without them. Otherwise the
//      listing is what it is without the reader, and the reader's files
//      are listed beside it.
//      An archive ZIP readers read (`host.claims` with a path) was listed
//      by the load as a file inside: it is counted and listed (`source`
//      'zip'), not said as bytes nobody listed.
//   3. The caps: `EXE_MAX_MEMBERS` across all sources, the archive budget
//      (`App._archiveBudget`) for the entries listed here.
//
// What gets listed (decided; SECURITY.md § Parser Limits):
//   • A resource leaf that carries a file's magic: the renderer registry's
//     content detection (`RendererRegistry.detect`, by magic only) on the
//     leaf's first bytes, else `BinaryOverlay.sniffMagic`. In a type the
//     loader or the UI reads (icon, cursor, bitmap, dialog, menu, string
//     table, font, version, …) only when what it carries is not an image:
//     an icon's PNG is the icon, a program in an RT_BITMAP is not. A
//     manifest that is not XML is no manifest. Such a leaf that reads as
//     ASCII or UTF-8 text (not UTF-16, the strings these types hold; not
//     an XML manifest) is listed as text.
//   • An RCDATA, HTML, named or unknown-type leaf without a magic: text
//     (ASCII, UTF-8, UTF-16) from `TEXT_MIN` bytes, anything else from
//     `EXE_RESOURCE_MIN_BYTES` (analysed as data) — unless it is a
//     structure Windows itself reads there (MUI configuration, an event
//     manifest, a type library), checked past its first four bytes.
//   • A leaf whose bytes lie inside another's is listed once, as the
//     larger one that is listed (its other names are counted); one that
//     overlaps others lists only its bytes no other leaf listed; one that
//     starts at the program's first byte is the program itself: listed,
//     not analysed, and it holds no leaf that starts elsewhere. A leaf
//     counts only inside one section's raw data or the header region (to
//     the lower of SizeOfHeaders and the first section's raw data).
//   • Bytes past the image, and bytes inside it no header, section,
//     segment or table covers (gaps between sections, past a section's
//     virtual size, a DOS stub over 1 KiB, between the optional header
//     and the section table, before an ELF section header table, between
//     Mach-O segments), minus the Authenticode signature Loupe's own
//     reader read (the first WIN_CERTIFICATE entry, as far as its PKCS#7
//     SignedData's own DER length goes) and the 8-byte header of each
//     other entry whose length fits and whose revision and type read; at
//     any other place the certificate table's walk reaches, both readings
//     are listed (the rest of the table from there, and what follows the
//     eight bytes), with no look at the content (`signature`). Minus also
//     a COFF symbol table whose records read as records and the strings
//     they refer to, a Mach-O code signature as far as Loupe's
//     code-signature reader reads it, and what a reader claimed. A header
//     or table entry covers its standard size, whatever a size field says;
//     a Mach-O load command what its kind holds, inside `sizeofcmds`, and
//     of a name or a table in it what Loupe's reader reads. A piece under
//     16 bytes, or a short pattern
//     repeated (padding), is said, not listed; zeros inside the image are
//     silent. A piece over INNER_MAX_FILE_BYTES that starts with a
//     program is cut where that program's image ends; trailing padding is
//     cut off. A weak magic (an OpenPGP packet tag, DER) counts from
//     EXE_RESOURCE_MIN_BYTES only; gzip needs its method byte, not its two
//     magic bytes alone. A piece that is no recognised format
//     is the program's own data (`ownData`): the rules for an executable
//     hidden inside a file of another kind do not apply to it (YARA's
//     `!program-data`).
//   • What these rules do not list is said: `exeInfo.contents.notListed`
//     and the report facts (report-facts.js).
//   • Not accounted byte by byte (decided; the card, FEATURES.md and
//     SECURITY.md say so): the inside of a mapped section (its raw data,
//     including what no resource points at), the inside of a container's
//     own records (a ZIP's extra fields and entry comments, what follows
//     a compressed stream inside its declared size), the inside of a
//     signature Loupe's reader reads (its attributes and certificates),
//     the inside of a listed piece (it is analysed as one file from its
//     first byte; a file that starts later in it is not cut out). Those
//     bytes get what the whole file gets: the rules over the raw bytes
//     and the decoder pass.
//
// What it writes: `findings._innerFiles` in the order the contents scan
// should reach them, by kind whoever listed them (programs, scripts and
// documents, and a reader's file whose kind is not known before it is
// read; archives; other recognised formats; data), the readers' files
// first among equals, each reader's in its own order; of the small pieces of one kind only the SMALL_KEEP largest,
// the rest counted (and, above data, said where the verdict says what
// was not read), `findings.exeInfo = { wrappers:
// [], contents }` and `analysisIncomplete` rows for each cap reached and
// each file too large to analyse. Every member it lists carries `carried`
// (but the files of a self-extractor's archive, which are that archive's,
// not the program's): the contents scan passes that to the archive
// renderers (`file._loupeCarried`), which then rate an archive the program
// carries by what its files do, not by their names. `wrappers` stays empty
// until the wrapper identification (exe-wrappers.js) joins.
//
// No DOM. Depends on constants.js, inner-files.js, binary-overlay.js; uses
// renderer-registry.js, file-format.js, dotnet-assembly.js,
// python-packed.js, autoit-script.js, sevenz-sfx.js, nsis-installer.js,
// inno-installer.js and seven7-renderer.js when they are loaded.
// ════════════════════════════════════════════════════════════════════════════

const ExeContents = (() => {
  const lim = (k, d) => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d;
  const fmt = (n) => Number(n).toLocaleString('en-US');

  // Where a member came from, as its row and the facts say.
  const SOURCE_LABEL = Object.freeze({
    resource: 'resources', overlay: 'bytes outside the image', slice: 'other architectures', dotnet: '.NET program',
    python: 'Python program', autoit: 'compiled AutoIt script', sevenz: '7z self-extractor', nsis: 'NSIS installer',
    inno: 'Inno Setup installer',
  });
  // Where an archive reader's files go in the order the contents scan
  // reaches what a program carries: after everything else (they can be
  // thousands, and what sits beside the archive is what the
  // self-extractor does not unpack), in the archive's own order (a solid
  // folder is then decoded once).
  const ARCHIVE_MEMBER_RANK = 4;

  // Resource types the loader or the UI reads: never a file anyone drops.
  const RT = Object.freeze({
    1: 'CURSOR', 2: 'BITMAP', 3: 'ICON', 4: 'MENU', 5: 'DIALOG', 6: 'STRING', 7: 'FONTDIR', 8: 'FONT',
    9: 'ACCELERATOR', 10: 'RCDATA', 11: 'MESSAGETABLE', 12: 'GROUP_CURSOR', 14: 'GROUP_ICON', 16: 'VERSION',
    17: 'DLGINCLUDE', 19: 'PLUGPLAY', 20: 'VXD', 21: 'ANICURSOR', 22: 'ANIICON', 23: 'HTML', 24: 'MANIFEST',
    240: 'DLGINIT', 241: 'TOOLBAR',
  });
  const STRUCTURED = new Set([1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 16, 17, 19, 20, 21, 22, 24, 240, 241]);

  const u16le = (b, p) => b[p] | (b[p + 1] << 8);
  const u32le = (b, p) => (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
  const near = (a, b) => a >= b && a - b < 8;

  // Structures Windows reads in resources of other types: facts, not
  // files. Each is checked past its signature: a declared size that is the
  // resource's, a version Windows reads.
  const INTERNAL = Object.freeze([
    { bytes: [0xCD, 0xFE, 0xCD, 0xFE], label: 'MUI configuration', ok: (b, o, n) => n >= 0x20 && near(n, u32le(b, o + 4)) && u32le(b, o + 8) === 0x00010000 },
    { bytes: [0x43, 0x52, 0x49, 0x4D], label: 'event manifest (WEVT_TEMPLATE)', ok: (b, o, n) => n >= 16 && near(n, u32le(b, o + 4)) && u16le(b, o + 8) === 3 },
    { bytes: [0x4D, 0x53, 0x46, 0x54], label: 'type library (MSFT)', ok: (b, o, n) => n >= 0x54 && u32le(b, o + 4) === 0x00010002 },
    { bytes: [0x53, 0x4C, 0x54, 0x47], label: 'type library (SLTG)', ok: (b, o, n) => n >= 0x1C && u16le(b, o + 4) >= 1 && u16le(b, o + 4) <= 0x1000 && u16le(b, o + 10) < u16le(b, o + 4) },
  ]);

  // What a structured type (an icon, a version block) may carry that is
  // not its own kind: programs, archives, documents, compiled scripts —
  // formats with a strong magic. An image is an icon's own content; a
  // weak magic (an OpenPGP packet tag, a DER sequence) is what a
  // version block's length field can look like.
  const CARRIER_IDS = new Set([
    'pe', 'elf', 'macho', 'zip', 'jar', 'msix', 'browserext', 'npm', 'rar', 'sevenz', 'cab', 'msi', 'iso', 'dmg', 'pkg',
    'doc', 'xls', 'ppt', 'docx', 'xlsx', 'pptx', 'odt', 'odp', 'ods', 'pdf', 'rtf', 'onenote', 'lnk', 'msg',
    'a3x', 'pyc', 'wasm', 'sqlite', 'evtx', 'pcap', 'gzip', 'bzip2', 'xz', 'zstd', 'ole',
  ]);
  // Detections that a few header bytes make: in any listed piece they
  // count from EXE_RESOURCE_MIN_BYTES only.
  const WEAK_IDS = new Set(['pgp', 'x509']);
  // The order the contents scan reaches what a program carries in, by
  // kind, whoever listed it: programs, scripts and documents (text too)
  // first, with a reader's file whose kind is not known before it is read
  // (it may be one); then archives; then other recognised formats
  // (images, keys, databases, logs); opaque data last.
  const ARCHIVE_IDS = new Set(['zip', 'jar', 'msix', 'browserext', 'npm', 'rar', 'sevenz', 'cab', 'iso', 'dmg', 'pkg', 'msi', 'gzip', 'bzip2', 'xz', 'zstd']);
  const OTHER_IDS = new Set(['image', 'pgp', 'x509', 'sqlite', 'evtx', 'pcap', 'plist', 'ics', 'json', 'csv']);
  const rankOf = (kind) => (kind === 'data' ? 3 : OTHER_IDS.has(kind) ? 2 : ARCHIVE_IDS.has(kind) ? 1 : 0);
  // Small pieces (under EXE_RESOURCE_MIN_BYTES) of one kind listed.
  const SMALL_KEEP = 64;
  // Stretches of bytes outside the image or between its structures one
  // listing looks at.
  const PIECES_SEEN_MAX = 65536;
  // Bytes of a member's head given to the registry's content detection.
  const HEAD = 64 * 1024;
  // Bytes compared, in all, to tell two resources with one fingerprint
  // apart; past it they are listed as two.
  const COMPARE_BUDGET = 64 * 1024 * 1024;
  // A piece of bytes outside the image shorter than this is not a file.
  const MIN_PIECE = 16;
  // A resource that reads as text is a file from this size.
  const TEXT_MIN = 64;
  // Trailing padding at least this long is cut off a piece too large to
  // analyse.
  const TRAIL_MIN = 4096;

  // ── Names from the file ─────────────────────────────────────────────────
  // A resource's type or name as a path part: no separators (it would make
  // folders), no controls or direction changes, at most 64 characters.
  function clean(s, fallback) {
    let t = String(s === undefined || s === null ? '' : s)
      .replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/g, '')
      .replace(/[\\/]/g, '_')
      .trim();
    if (t === '.' || t === '..') t = t.replace(/\./g, '_');
    if (t.length > 64) t = t.slice(0, 63) + '…';
    return t || fallback || '?';
  }

  const hex = (n) => '0x' + (n >>> 0).toString(16).toUpperCase();
  const hex4 = (n) => (n >>> 0).toString(16).toUpperCase().padStart(4, '0');

  function typeLabel(L) {
    if (L.typeIsNamed) return clean(L.typeName, 'named type');
    return RT[L.typeId] || ('type ' + L.typeId);
  }
  function nameLabel(L) {
    if (L.nameStr) return clean(L.nameStr, '?');
    return L.nameId !== undefined && L.nameId !== null ? String(L.nameId) : '?';
  }
  // The resource's own type and name, before cleaning: two leaves whose
  // names clean to one path are told apart by these.
  const rawKey = (L) => (L.typeIsNamed ? 's:' + L.typeName : 'i:' + L.typeId) + '\u0000' + (L.nameStr ? 's:' + L.nameStr : 'i:' + L.nameId);

  // ── What a piece of bytes is ────────────────────────────────────────────
  // The registry's content detection, by magic only, on the first bytes;
  // else the overlay sniff. { id, label } or null.
  function detect(bytes, off, size) {
    const n = Math.max(0, Math.min(size, HEAD, bytes.length - off));
    if (n < 2) return null;
    // gzip: its two magic bytes, then the one method it has (deflate) and
    // flags whose reserved bits are clear. Two bytes alone are what any
    // data can show.
    if (bytes[off] === 0x1F && bytes[off + 1] === 0x8B) return gzipHead(bytes, off, n) ? { id: 'gzip', label: 'gzip-compressed data' } : null;
    if (typeof RendererRegistry !== 'undefined' && typeof RendererRegistry.makeContext === 'function') {
      let d = null;
      try {
        const head = bytes.slice(off, off + n).buffer;
        d = RendererRegistry.detect(RendererRegistry.makeContext({ name: '' }, head));
      } catch (_) { d = null; } // loupe-allow:silent-catch — a predicate that throws on a slice detects nothing; the sniff below still runs
      if (d && d.via === 'magic' && d.id && d.id !== 'plaintext' && d.id !== 'folder') {
        const L = (typeof FileFormat !== 'undefined' && FileFormat.FORMAT_LABEL) || {};
        return { id: d.id, label: L[d.id] || d.id };
      }
    }
    // Without the registry (or where its predicates need more than the
    // head: an OLE file's directory), the overlay sniff. Text and
    // certificate shapes are not a file's magic here: an XML manifest, a
    // DER blob, a line starting with "#!".
    const s = (typeof BinaryOverlay !== 'undefined') ? BinaryOverlay.sniffMagic(bytes.subarray(off, off + Math.min(n, 32))) : null;
    const id = s ? SNIFF_ID[s.extHint] : null;
    return id ? { id, label: s.label } : null;
  }
  const gzipHead = (bytes, off, n) => n >= 10 && bytes[off] === 0x1F && bytes[off + 1] === 0x8B && bytes[off + 2] === 8 && (bytes[off + 3] & 0xE0) === 0;
  // A content detection a piece the listing found no format in does not
  // take (src/render-route.js): a weak magic, or gzip's two magic bytes
  // without the rest of its header.
  function weakDecision(id, bytes) {
    if (WEAK_IDS.has(id)) return true;
    return id === 'zip' && !!bytes && bytes.length >= 2 && bytes[0] === 0x1F && bytes[1] === 0x8B && !gzipHead(bytes, 0, bytes.length);
  }
  const SNIFF_ID = Object.freeze({
    '.exe': 'pe', '.elf': 'elf', '.macho': 'macho', '.zip': 'zip', '.7z': 'sevenz', '.rar': 'rar', '.gz': 'gzip',
    '.bz2': 'bzip2', '.xz': 'xz', '.zst': 'zstd', '.cab': 'cab', '.msi': 'ole', '.pdf': 'pdf',
    '.png': 'image', '.jpg': 'image', '.gif': 'image',
  });

  function internal(bytes, off, size) {
    if (size < 4) return null;
    for (const x of INTERNAL) {
      if (x.bytes.every((v, i) => bytes[off + i] === v) && x.ok(bytes, off, size)) return x.label;
    }
    return null;
  }

  // Does the piece read as text? 'text', 'text (UTF-16)' or null. Read on
  // its first 4 KiB: UTF-16 (a byte-order mark, or one byte of each pair
  // zero), else bytes without NUL and with at most one control character
  // in a hundred.
  function textKind(bytes, off, size, min) {
    const n = Math.min(size, 4096, bytes.length - off);
    if (n < (min || TEXT_MIN)) return null;
    const printable16 = (u) => u === 9 || u === 10 || u === 13 || (u >= 0x20 && u !== 0x7F && !(u >= 0x80 && u < 0xA0) && u !== 0xFFFE && u !== 0xFFFF);
    let le = bytes[off] === 0xFF && bytes[off + 1] === 0xFE;
    let be = bytes[off] === 0xFE && bytes[off + 1] === 0xFF;
    if (!le && !be) {
      let oddZero = 0, evenZero = 0;
      for (let i = 0; i + 1 < n; i += 2) { if (bytes[off + i] === 0) evenZero++; if (bytes[off + i + 1] === 0) oddZero++; }
      const pairs = n >> 1;
      if (oddZero >= pairs * 0.9 && evenZero < pairs * 0.1) le = true;
      else if (evenZero >= pairs * 0.9 && oddZero < pairs * 0.1) be = true;
    }
    if (le || be) {
      let bad = 0, units = 0;
      const bom = (bytes[off] === 0xFF && bytes[off + 1] === 0xFE) || (bytes[off] === 0xFE && bytes[off + 1] === 0xFF) ? 2 : 0;
      for (let i = bom; i + 1 < n; i += 2) {
        const u = le ? u16le(bytes, off + i) : ((bytes[off + i] << 8) | bytes[off + i + 1]);
        units++;
        if (!printable16(u)) bad++;
      }
      return units && bad * 100 <= units ? 'text (UTF-16)' : null;
    }
    let ctl = 0;
    for (let i = 0; i < n; i++) {
      const c = bytes[off + i];
      if (c === 0) return null;
      if ((c < 0x20 && c !== 9 && c !== 10 && c !== 13 && c !== 12) || c === 0x7F) ctl++;
    }
    return ctl * 100 <= n ? 'text' : null;
  }

  // Does a manifest resource read as XML (a byte-order mark and blanks,
  // then `<`)?
  function looksXml(bytes, off, size) {
    const end = Math.min(off + size, off + 512, bytes.length);
    let p = off;
    if (bytes[p] === 0xEF && bytes[p + 1] === 0xBB && bytes[p + 2] === 0xBF) p += 3;
    else if ((bytes[p] === 0xFF && bytes[p + 1] === 0xFE) || (bytes[p] === 0xFE && bytes[p + 1] === 0xFF)) p += 2;
    while (p < end && (bytes[p] === 0x20 || bytes[p] === 9 || bytes[p] === 10 || bytes[p] === 13 || bytes[p] === 0)) p++;
    return p < end && bytes[p] === 0x3C;
  }

  // Entropy of the first bytes (0..8), for a row that says what data is.
  function entropy(bytes, off, size) {
    const n = Math.min(size, HEAD, bytes.length - off);
    if (n <= 0) return 0;
    const f = new Uint32Array(256);
    for (let i = 0; i < n; i++) f[bytes[off + i]]++;
    let h = 0;
    for (let i = 0; i < 256; i++) if (f[i]) { const p = f[i] / n; h -= p * Math.log2(p); }
    return Math.round(h * 100) / 100;
  }

  // Padding: one byte, or a pattern of at most 16 bytes ("PADDINGXX"),
  // repeated over the whole piece. The pattern as text, or null.
  // (Patterns longer than a byte are looked for in pieces up to 1 MiB:
  // a section's slack, not a payload's worth of bytes.)
  function padding(bytes, start, end) {
    const maxPeriod = end - start <= 1024 * 1024 ? 16 : 1;
    for (let period = 1; period <= maxPeriod && period * 2 <= end - start; period++) {
      let ok = true;
      for (let i = start + period; i < end; i++) if (bytes[i] !== bytes[i - period]) { ok = false; break; }
      if (ok) {
        if (period === 1) return 'byte ' + hex(bytes[start]) + ' repeated';
        let s = '';
        for (let i = start; i < start + period; i++) s += bytes[i] >= 0x20 && bytes[i] < 0x7F ? String.fromCharCode(bytes[i]) : '.';
        return 'the ' + period + '-byte pattern "' + s + '" repeated';
      }
    }
    return end - start === 1 ? 'byte ' + hex(bytes[start]) : null;
  }
  const allZero = (bytes, s, e) => { for (let i = s; i < e; i++) if (bytes[i]) return false; return true; };

  // FNV-1a over the size and the first and last 4 KiB.
  function fingerprint(bytes, off, size) {
    let h = 0x811C9DC5 ^ (size >>> 0);
    const mix = (a, b) => { for (let i = a; i < b; i++) { h ^= bytes[i]; h = Math.imul(h, 0x01000193); } };
    const k = Math.min(4096, size);
    mix(off, off + k);
    if (size > k) mix(off + Math.max(k, size - 4096), off + size);
    return (h >>> 0) + ':' + size;
  }

  function sameBytes(bytes, a, b, size) {
    for (let i = 0; i < size; i++) if (bytes[a + i] !== bytes[b + i]) return false;
    return true;
  }

  // ── Regions ─────────────────────────────────────────────────────────────
  // [start, end) minus `cuts` (each [s, e]), in order. `sorted`: the cuts
  // are already `union()`'s output (sorted, disjoint).
  function subtract(start, end, cuts, sorted) {
    const u = sorted ? cuts : union(cuts);
    let lo = 0, hi = u.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (u[mid][1] <= start) lo = mid + 1; else hi = mid; }
    const out = [];
    let p = start;
    for (let i = lo; i < u.length && u[i][0] < end; i++) {
      if (u[i][0] > p) out.push([p, u[i][0]]);
      if (u[i][1] > p) p = u[i][1];
    }
    if (p < end) out.push([p, end]);
    return out;
  }

  // Ranges [s, e] sorted and joined where they touch or overlap.
  function union(ranges) {
    const r = ranges.filter(x => x[1] > x[0]).map(x => [x[0], x[1]]).sort((a, b) => a[0] - b[0]);
    const out = [];
    for (const x of r) {
      const last = out[out.length - 1];
      if (last && x[0] <= last[1]) last[1] = Math.max(last[1], x[1]);
      else out.push(x);
    }
    return out;
  }

  // ── The Authenticode signature ──────────────────────────────────────────
  // A DER element at `p` inside [p, limit): { hdr, end } or null (definite
  // lengths only, as Authenticode writes them).
  function derAt(bytes, p, limit) {
    if (p + 2 > limit) return null;
    let len = bytes[p + 1], hdr = 2;
    if (len & 0x80) {
      const n = len & 0x7F;
      if (n < 1 || n > 4 || p + 2 + n > limit) return null;
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + bytes[p + 2 + i];
      hdr += n;
    }
    const end = p + hdr + len;
    return end <= limit ? { hdr, end } : null;
  }

  // The Certificate Table, walked from its start, with no look at what
  // its bytes hold. At each place the walk reaches, eight bytes:
  //   • A length that fits (at least 8, inside the table) and a revision
  //     (1.0 or 2.0) and type (1 to 4) that read: an entry's header
  //     (`headers`). Its body is the Authenticode signature (`cuts`) when
  //     the PE analyser reads one there (PeRenderer._certTableAt `sig`:
  //     the first entry, PKCS_SIGNED_DATA whatever its revision, a DER
  //     SEQUENCE that starts with the SignedData OID, the certificates
  //     Loupe's Authenticode reader got out of it), taken to its own DER
  //     length; bytes of the entry after that length are no signature
  //     (`stuffed`) unless they are zeros. The verdict judges the same
  //     bytes as overlay. Any other body is listed from its own first
  //     byte (`unsigned`). The walk goes on after the entry.
  //   • Anything else: the place is in doubt. The eight bytes may be an
  //     entry's header whose fields do not read, or the first bytes of
  //     data written after the entries, and both readings are listed:
  //     the rest of the table from the place (`raw`), and what follows
  //     the eight bytes (`unsigned`): to the entry's end when the length
  //     fits, where the walk goes on; to the table's end when it does
  //     not, where the walk ends (there whatever the revision and type
  //     say: one piece, and a length field that is a file's magic, such
  //     as gzip's, leaves the file after it whole).
  // At most CERT_DOUBT_MAX places in doubt where the walk goes on get the
  // first reading: each is the rest of the table, they overlap, and the
  // contents scan analyses each as a file of its own, so they cost it up
  // to that many times the table (four 16 MiB readings of one table take
  // the Node build about 10 s). The walk counts the others
  // (`doubtCapped`), and they are said. The place
  // that ends the walk always gets it (one piece more). The walk reads at
  // most CERT_ENTRIES_MAX places; the rest of the table, less the next 8
  // bytes, is then one piece (`past`), the walk's end is said (`capped`),
  // and that place, unless its header reads, gets the first reading too.
  // Fewer than 8 bytes left at the end are listed where they lie (`raw`).
  // { cuts, stuffed, headers, unsigned, raw, past: [[s, e], …], capped,
  // doubtCapped }.
  const CERT_ENTRIES_MAX = 4096;
  const CERT_DOUBT_MAX = 4;
  const CERT_HEADER = 'the header of a certificate entry no signature was read from';
  function signature(bytes, pe) {
    const out = { cuts: [], stuffed: [], headers: [], unsigned: [], raw: [], past: [], capped: 0, doubtCapped: 0 };
    const dd = pe && Array.isArray(pe.dataDirectories) ? pe.dataDirectories[4] : null;
    if (!dd || !(dd.rva > 0) || !(dd.size > 0)) return out;
    // A directory the PE analyser does not take for a certificate table
    // (PeRenderer._certTableAt) is none here either, and its bytes are
    // listed as what lies there, when it points before the end of the
    // sections' raw data or past the file's end, or at bytes whose first
    // length does not delimit an entry inside it. An entry the lengths
    // delimit is one whatever its fields say (a shell, an X509 entry, a
    // signature whose revision is 0): what it holds is listed from its
    // own first byte.
    // The signature is the one the PE analyser reads (`at.sig`): the
    // verdict and this listing give the same reading of the table.
    let sigRange = null;
    if (typeof PeRenderer !== 'undefined' && PeRenderer.prototype._certTableAt) {
      const P = PeRenderer.prototype;
      const oStart = P._computeOverlayStart(pe);
      const at = P._certTableAt(pe, bytes, oStart);
      if (!at) return out;
      if (!at.bad) sigRange = at.sig;
      if (at.bad) {
        const s0 = dd.rva >>> 0;
        if (s0 < oStart || s0 + (dd.size >>> 0) > bytes.length || s0 + 8 > bytes.length) return out;
        const len0 = u32le(bytes, s0);
        if (!(len0 >= 8 && len0 <= (dd.size >>> 0))) return out;
      }
    }
    const start = dd.rva >>> 0;
    const limit = Math.min(bytes.length, start + (dd.size >>> 0));
    let p = start, doubt = 0;
    for (let n = 0; ; n++) {
      if (p + 8 > limit) {
        if (p < limit) out.raw.push([p, limit]);
        break;
      }
      const len = u32le(bytes, p);
      const rev = u16le(bytes, p + 4), type = u16le(bytes, p + 6);
      const body = p + 8;
      const reads = ((rev === 0x0100 || rev === 0x0200) && type >= 1 && type <= 4) || (!!sigRange && p === sigRange[0]);
      const fits = len >= 8 && p + len <= limit;
      if (n >= CERT_ENTRIES_MAX) {
        out.capped = n;
        if (!(reads && fits)) out.raw.push([p, limit]);
        out.headers.push([p, body]);
        if (limit > body) out.past.push([body, limit]);
        break;
      }
      if (!(reads && fits)) {
        // In doubt: the rest of the table from here, as data written
        // after the entries.
        if (!fits || doubt < CERT_DOUBT_MAX) out.raw.push([p, limit]);
        else out.doubtCapped++;
        if (fits) doubt++;
        if (!fits) {
          out.headers.push([p, body]);
          if (limit > body) out.unsigned.push([body, limit]);
          break;
        }
      }
      const next = Math.min(limit, p + ((len + 7) & ~7));
      if (!(sigRange && p === sigRange[0])) {
        out.headers.push([p, body]);
        if (next > body) out.unsigned.push([body, next]);
      } else if (sigRange[1] < next) {
        out.cuts.push([p, sigRange[1]]);
        out.stuffed.push([sigRange[1], next]);
      } else {
        out.cuts.push([p, next]);
      }
      p = next;
    }
    return out;
  }

  // ── The COFF symbol table ───────────────────────────────────────────────
  // The table and its string table (MinGW and other GNU linkers leave them
  // after the sections), as far as they read as one: every record a
  // storage class and a section number that exist, auxiliary records only
  // where the class has one (up to 16 for a file name: its text, or a
  // reference to the string table), and of the string table its length
  // and the strings a symbol, a file name or a long section name
  // ("/123") refers to, each NUL-terminated text. Strings nothing refers
  // to are not the table's: they are listed. The loader ignores these
  // fields, so they prove nothing else. [[start, end], …] or null.
  const SYM_CLASSES = new Set([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 100, 101, 102, 103, 104, 105, 107, 255]);
  const FILE_AUX_MAX = 16;
  function coffSymbols(bytes, pe) {
    const c = pe && pe.coff;
    if (!c || !(c.symbolTable > 0) || !(c.symbolCount > 0)) return null;
    const start = c.symbolTable >>> 0, n = c.symbolCount >>> 0;
    if (start >= bytes.length || n > (bytes.length - start) / 18) return null;
    const nsec = c.numSections | 0;
    const tab = start + n * 18;
    const zero4 = (p) => (bytes[p] | bytes[p + 1] | bytes[p + 2] | bytes[p + 3]) === 0;
    // Offsets into the string table something refers to.
    const refs = [];
    for (let i = 0; i < n;) {
      const p = start + i * 18;
      const sec = (u16le(bytes, p + 12) << 16) >> 16;
      const cls = bytes[p + 16], aux = bytes[p + 17];
      if (sec < -2 || sec > nsec || !SYM_CLASSES.has(cls) || i + 1 + aux > n) return null;
      if (aux > 1 && (cls !== 103 || aux > FILE_AUX_MAX)) return null;
      if (zero4(p)) refs.push(u32le(bytes, p + 4));
      if (cls === 103) {
        for (let a = 0; a < aux; a++) {
          const r = p + 18 + a * 18;
          if (zero4(r)) { refs.push(u32le(bytes, r + 4)); if (!allZero(bytes, r + 8, r + 18)) return null; continue; }
          for (let q = r; q < r + 18; q++) if (bytes[q] !== 0 && (bytes[q] < 0x20 || bytes[q] > 0x7E)) return null;
        }
      }
      i += 1 + aux;
    }
    if (tab + 4 > bytes.length) return null;
    const strs = u32le(bytes, tab);
    if (strs < 4 || tab + strs > bytes.length) return null;
    const lfa = u32le(bytes, 0x3C);
    const sh = lfa + 24 + (c.optHeaderSize >>> 0);
    for (let k = 0; k < nsec && sh + 40 * k + 8 <= bytes.length; k++) {
      const q = sh + 40 * k;
      if (bytes[q] !== 0x2F) continue;
      let v = 0, d = 0;
      for (let j = 1; j < 8 && bytes[q + j] >= 0x30 && bytes[q + j] <= 0x39; j++, d++) v = v * 10 + bytes[q + j] - 0x30;
      if (d) refs.push(v);
    }
    // Each string referred to, read once to its NUL.
    const out = [[start, tab + 4]];
    const sorted = Uint32Array.from(refs).sort();
    let cov = 4;
    for (let k = 0; k < sorted.length; k++) {
      const o = sorted[k];
      if (o < cov || o >= strs) continue;
      let q = tab + o;
      for (; q < tab + strs && bytes[q] !== 0; q++) { const v = bytes[q]; if (v < 0x20 || v === 0x7F) return null; }
      if (q >= tab + strs) return null;
      out.push([tab + o, q + 1]);
      cov = q + 1 - tab;
    }
    return union(out);
  }

  // ── Bytes inside the image no structure covers ──────────────────────────
  // A fixed-size header or table entry covers its standard size, whatever
  // a size field in the file says (`SizeOfOptionalHeader`, `e_ehsize`,
  // `e_phentsize`, `e_shentsize`, `sizeofcmds`): the bytes a stretched
  // size takes in are no header.
  //
  // PE: the DOS header, the DOS stub when it is at most 1 KiB, the PE
  // signature and COFF header, the optional header to its standard size
  // (96 or 112 bytes and 8 for each data directory, at most 16), the
  // section table where `SizeOfOptionalHeader` puts it, a bound import table inside
  // the header region (to the lower of SizeOfHeaders and the first
  // section's raw data, as far as it reaches there), each section's raw
  // data as the loader maps it (its pointer rounded down to 512 when the
  // file alignment is that or more; up to its virtual size rounded up to
  // the file alignment). What is left before `end` (where the image
  // ends), as [s, e, label].
  const DOS_STUB_MAX = 1024;
  function peGaps(bytes, pe, end) {
    if (!pe || !pe.coff || !Array.isArray(pe.sections) || !(end > 0)) return [];
    const lfa = u32le(bytes, 0x3C);
    const optSize = pe.coff.optHeaderSize >>> 0;
    const optStd = Math.min(optSize, (pe.is64 ? 112 : 96) + 8 * Math.min(16, ((pe.optional && pe.optional.numberOfRvaAndSizes) >>> 0)));
    const secTab = lfa + 24 + optSize;
    const covered = [[0, Math.min(end, 0x40)], [Math.min(end, lfa), Math.min(end, lfa + 24 + optStd)],
      [Math.min(end, secTab), Math.min(end, secTab + 40 * (pe.coff.numSections >>> 0))]];
    if (lfa > 0x40 && lfa - 0x40 <= DOS_STUB_MAX) covered.push([0x40, Math.min(end, lfa)]);
    let hdrEnd = (pe.optional && pe.optional.sizeOfHeaders) >>> 0;
    for (const s of pe.sections) if (s && s.rawDataSize > 0 && s.rawDataOffset > 0) hdrEnd = Math.min(hdrEnd, s.rawStart !== undefined ? s.rawStart : s.rawDataOffset >>> 0);
    const bound = Array.isArray(pe.dataDirectories) ? pe.dataDirectories[11] : null;
    if (bound && bound.rva > 0 && bound.size > 0 && bound.rva < hdrEnd) covered.push([bound.rva >>> 0, Math.min(hdrEnd, (bound.rva >>> 0) + (bound.size >>> 0))]);
    const fa = (pe.optional && pe.optional.fileAlignment) >>> 0;
    const up = (n) => (fa > 1 ? Math.ceil(n / fa) * fa : n);
    const sections = [];
    for (const s of pe.sections) {
      if (!s || !s.rawDataSize) continue;
      const at = s.rawStart !== undefined ? s.rawStart : s.rawDataOffset >>> 0;
      const mapped = s.virtualSize ? Math.min(s.rawDataSize >>> 0, up(s.virtualSize >>> 0)) : s.rawDataSize >>> 0;
      covered.push([at, at + mapped]);
      sections.push({ name: clean(s.name, '?'), at, mappedEnd: at + mapped, rawEnd: (s.rawDataOffset >>> 0) + (s.rawDataSize >>> 0) });
    }
    const out = [];
    const byEnd = new Map();
    let firstAt = end;
    for (const x of sections) {
      if (x.rawEnd > x.mappedEnd && !byEnd.has(x.mappedEnd)) byEnd.set(x.mappedEnd, x);
      if (x.at < firstAt) firstAt = x.at;
    }
    for (const [s, e] of subtract(0, Math.min(end, bytes.length), union(covered), true)) {
      const slack = byEnd.get(s);
      out.push([s, e, slack ? 'past the virtual size of section ' + slack.name : s < lfa && s >= 0x40 ? 'in the DOS stub, between the DOS header and the PE header'
        : s >= lfa && s < secTab ? 'in the headers, between the optional header and the section table'
          : (s < firstAt ? 'in the headers, after the section table' : 'between sections')]);
    }
    return out;
  }

  // ELF: the ELF header (52 or 64 bytes), each program and section header
  // table entry (32 or 56, 40 or 64 bytes, where the entry size in the
  // header puts it), every segment's file bytes, and every section's
  // that is what it says: one that runs over the header or a header
  // table is not, nor is a string table (or a section of strings) that
  // holds other than text.
  function elfGaps(bytes, elf, end) {
    if (!elf || !(end > 0)) return [];
    const is64 = !!(elf.ident && elf.ident.class === 2);
    const entries = (off, num, ent, std) => {
      if (!(off > 0) || !(num > 0)) return [];
      const step = ent >>> 0;
      if (step <= std) return [[off, off + num * step + (std - step)]];
      const out = [];
      for (let i = 0; i < num && off + i * step < bytes.length; i++) out.push([off + i * step, off + i * step + std]);
      return out;
    };
    const tables = union([[0, is64 ? 64 : 52]]
      .concat(entries(elf.phoff, elf.phnum, elf.phentsize, is64 ? 56 : 32))
      .concat(entries(elf.shoff, elf.shnum, elf.shentsize, is64 ? 64 : 40)));
    const covered = tables.slice();
    for (const p of Array.isArray(elf.segments) ? elf.segments : []) if (p && p.filesz > 0) covered.push([p.offset, p.offset + p.filesz]);
    const said = [];
    // Bytes already read as text (sections may share them): each byte is
    // read once.
    let text = [];
    for (const s of Array.isArray(elf.sections) ? elf.sections : []) {
      if (!s || s.type === 8 || !(s.size > 0) || !(s.offset >= 0)) continue;
      const se = s.offset + s.size;
      const free = subtract(s.offset, se, tables, true);
      if (free.length !== 1 || free[0][0] !== s.offset || free[0][1] !== se) { said.push(s); continue; }
      if ((s.type === 3 || ((s.flags & 0x20) && !(s.entsize > 1))) && se <= bytes.length) {
        let ok = true;
        for (const [a, b] of subtract(s.offset, se, text, true)) {
          for (let q = a; q < b; q++) { const v = bytes[q]; if (v !== 0 && v !== 9 && v !== 10 && (v < 0x20 || v === 0x7F)) { ok = false; break; } }
          if (!ok) break;
        }
        if (!ok) { said.push(s); continue; }
        text = union(text.concat([[s.offset, se]]));
      }
      covered.push([s.offset, se]);
    }
    const out = [];
    for (const [s, e] of subtract(0, Math.min(end, bytes.length), union(covered))) out.push([s, e, 'covered by no segment, section or header table']);
    return { gaps: out, untrusted: said };
  }

  // Mach-O: the header, each load command the parser walked as far as
  // its kind holds (`loadCommandEnd`) and never past `sizeofcmds`, every
  // segment's file bytes, and of the code signature what Loupe's
  // code-signature reader reads (`codeSignatureBlobs`). Offsets are the
  // slice's (`mo.baseOffset`). What is left before `end`, as [s, e,
  // label].
  function machoGaps(bytes, mo, end) {
    if (!mo || !(end > 0)) return [];
    const base = mo.baseOffset >>> 0;
    const hdr = mo.magic === 0xFEEDFACF ? 32 : 28;
    const le = u32le(bytes, base) === 0xFEEDFACE || u32le(bytes, base) === 0xFEEDFACF;
    const cmdsAt = base + hdr, cmdsEnd = cmdsAt + (mo.sizeofcmds >>> 0);
    const covered = [[base, base + hdr]];
    for (const lc of Array.isArray(mo.loadCommands) ? mo.loadCommands : []) {
      if (!lc || !(lc.cmdsize > 0) || lc.offset < cmdsAt || lc.offset >= cmdsEnd) continue;
      for (const [s, e] of loadCommandSpans(bytes, lc, le)) if (Math.min(e, cmdsEnd) > s) covered.push([s, Math.min(e, cmdsEnd)]);
    }
    for (const g of Array.isArray(mo.segments) ? mo.segments : []) if (g && g.filesize > 0) covered.push([base + g.fileoff, base + g.fileoff + g.filesize]);
    const cs = mo.codeSignature;
    const csAt = cs ? base + (cs.dataoff >>> 0) : 0, csEnd = cs ? csAt + (cs.datasize >>> 0) : 0;
    if (cs && cs.datasize > 0) for (const r of codeSignatureBlobs(bytes, csAt, cs.datasize >>> 0, mo.codeSignatureInfo)) covered.push(r);
    return subtract(base, Math.min(end, bytes.length), union(covered)).map(([s, e]) => [s, e,
      s >= cmdsAt && s < cmdsEnd ? 'in the load commands, past what a command of its kind holds'
        : s >= csAt && s < csEnd ? 'in the code signature, not read by Loupe\'s code-signature reader'
          : 'covered by no segment, load command or code signature']);
  }

  // What a load command holds, by its kind: a command of fixed size its
  // standard size; a segment its header and the section headers Loupe's
  // reader reads (macho-renderer.js `_parseSegment`: the first
  // MACHO_SECTIONS_READ it counts); a build version the tools the reader
  // reads (the first MACHO_TOOLS_READ); a command that names something
  // its fixed fields, and the name as far as the reader reads it (to its
  // NUL, at most MACHO_NAME_READ bytes) for the kinds whose name it reads
  // (`LC_NAME_READ`: a library, a dynamic linker, a path). A command
  // whose size its kind does not fix (a thread state, linker options, a
  // kind Loupe does not know) covers its `cmdsize`. [[s, e]].
  const LC_FIXED = Object.freeze({
    0x02: 24, 0x03: 16, 0x0B: 80, 0x16: 16, 0x17: 12, 0x1B: 24, 0x28: 24, 0x2A: 16, 0x24: 16, 0x25: 16, 0x2F: 16, 0x30: 16, 0x21: 20, 0x2C: 24,
    0x22: 48, 0x11: 40, 0x1A: 72, 0x31: 40, 0x1D: 16, 0x1E: 16, 0x26: 16, 0x29: 16, 0x2B: 16, 0x2E: 16, 0x33: 16, 0x34: 16, 0x36: 16,
  });
  // Commands that name something: { fixed size, where its name's offset is }.
  const LC_NAMED = Object.freeze({
    0x0C: 24, 0x0D: 24, 0x18: 24, 0x1F: 24, 0x20: 24, 0x23: 24, 0x0E: 12, 0x0F: 12, 0x27: 12, 0x1C: 12,
    0x12: 12, 0x13: 12, 0x14: 12, 0x15: 12,
  });
  // The commands whose name macho-renderer.js reads, by their `cmd` as
  // it matches them (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB with or without
  // LC_REQ_DYLD, LC_REEXPORT_DYLIB and LC_LAZY_LOAD_DYLIB without it,
  // LC_ID_DYLIB, LC_LOAD_DYLINKER, LC_ID_DYLINKER, LC_RPATH).
  const LC_NAME_READ = new Set([0x0C, 0x8000000C, 0x18, 0x80000018, 0x1F, 0x20, 0x0D, 0x0E, 0x0F, 0x1C, 0x8000001C]);
  const MACHO_NAME_READ = 256;
  const MACHO_SECTIONS_READ = 256;
  const MACHO_TOOLS_READ = 10;
  function loadCommandSpans(bytes, lc, le) {
    const at = lc.offset, size = lc.cmdsize >>> 0;
    const kind = (lc.cmd >>> 0) & 0x7FFFFFFF;
    const rd = (p) => (le ? u32le(bytes, p) : ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) >>> 0);
    const upto = (n) => [[at, at + Math.min(size, n)]];
    if (kind === 0x01 || kind === 0x19) {
      const n = lc.segment ? Math.min(lc.segment.nsects >>> 0, MACHO_SECTIONS_READ) : 0;
      return upto(kind === 0x19 ? 72 + 80 * n : 56 + 68 * n);
    }
    if (kind === 0x32) return upto(24 + 8 * Math.min(at + 24 <= bytes.length ? rd(at + 20) : 0, MACHO_TOOLS_READ));
    if (LC_FIXED[kind]) return upto(LC_FIXED[kind]);
    const fixed = LC_NAMED[kind];
    if (fixed) {
      const out = upto(fixed);
      const name = at + 12 <= bytes.length ? rd(at + 8) : 0;
      if (LC_NAME_READ.has(lc.cmd >>> 0) && name >= fixed && name < size) {
        let q = at + name;
        const stop = Math.min(at + size, at + name + MACHO_NAME_READ, bytes.length);
        while (q < stop && bytes[q] !== 0) q++;
        out.push([at + name, Math.min(stop, q + 1)]);
      }
      return out;
    }
    return [[at, at + size]];
  }

  // A Mach-O code signature as far as Loupe's code-signature reader
  // (macho-renderer.js `_parseCodeSignature`) reads it: the SuperBlob's
  // header and the first 10 entries of its index, and of each blob an
  // entry names that is a code-signing blob, its magic and length, a code
  // directory's fixed fields (44 bytes), the entitlements text it reads
  // (to its NUL, at most 4 KiB), and a CMS signature to its own DER length
  // when the reader got certificates out of it (`info.certificates`).
  // Requirements and the rest of a blob are not read, whatever its length
  // field says. Inside the SuperBlob's length and the load command's
  // size. [[s, e], …].
  const CS_BLOBS = new Set([0xFADE0C02, 0xFADE0C01, 0xFADE0C00, 0xFADE7172, 0xFADE7171, 0xFADE7173, 0xFADE0B01]);
  function codeSignatureBlobs(bytes, at, datasize, info) {
    const u32be = (p) => ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) >>> 0;
    if (at + 12 > bytes.length || u32be(at) !== 0xFADE0CC0) return [];
    const limit = Math.min(bytes.length, at + datasize, at + u32be(at + 4));
    if (limit < at + 12) return [];
    const out = [[at, at + 12]];
    const certs = !!(info && Array.isArray(info.certificates) && info.certificates.length);
    const count = u32be(at + 8);
    for (let i = 0; i < Math.min(count, 10); i++) {
      const e = at + 12 + i * 8;
      if (e + 8 > limit) break;
      out.push([e, e + 8]);
      const b = at + u32be(e + 4);
      if (b < at + 12 || b + 8 > limit) continue;
      const magic = u32be(b);
      if (!CS_BLOBS.has(magic)) continue;
      const len = u32be(b + 4);
      const end = len >= 8 && b + len <= limit ? b + len : limit;
      out.push([b, b + 8]);
      if (magic === 0xFADE0C02) out.push([b, Math.min(end, b + 44)]);
      else if (magic === 0xFADE7172 && len > 8 && b + len <= limit) {
        let q = b + 8;
        const stop = Math.min(end, b + 8 + 4096);
        while (q < stop && bytes[q] !== 0) q++;
        out.push([b + 8, q]);
      } else if (magic === 0xFADE0B01 && certs && len > 8 && b + len <= limit) {
        const der = bytes[b + 8] === 0x30 ? derAt(bytes, b + 8, end) : null;
        if (der) out.push([b + 8, der.end]);
      }
    }
    return out;
  }

  // Where a program at the head of [off, end) ends by its own headers (its
  // last section's or segment's file bytes, its header tables), relative
  // to `off`; 0 when it is not a PE or ELF or its headers do not say.
  function programEnd(bytes, off, end) {
    const n = end - off;
    if (n < 64) return 0;
    if (bytes[off] === 0x4D && bytes[off + 1] === 0x5A) {
      const pe = u32le(bytes, off + 0x3C);
      if (pe + 24 > n || u32le(bytes, off + pe) !== 0x00004550) return 0;
      const ns = Math.min(u16le(bytes, off + pe + 6), 96);
      let p = pe + 24 + u16le(bytes, off + pe + 20), e = p + 40 * ns;
      for (let i = 0; i < ns && p + 40 <= n; i++, p += 40) e = Math.max(e, u32le(bytes, off + p + 20) + u32le(bytes, off + p + 16));
      return e;
    }
    if (bytes[off] === 0x7F && bytes[off + 1] === 0x45 && bytes[off + 2] === 0x4C && bytes[off + 3] === 0x46 && bytes[off + 5] === 1) {
      const is64 = bytes[off + 4] === 2;
      const rd = (p) => (is64 ? u32le(bytes, off + p) + u32le(bytes, off + p + 4) * 0x100000000 : u32le(bytes, off + p));
      const phoff = rd(is64 ? 32 : 28), shoff = rd(is64 ? 40 : 32);
      const phent = u16le(bytes, off + (is64 ? 54 : 42)), phnum = u16le(bytes, off + (is64 ? 56 : 44));
      const shent = u16le(bytes, off + (is64 ? 58 : 46)), shnum = u16le(bytes, off + (is64 ? 60 : 48));
      let e = Math.max(is64 ? 64 : 52, phoff + phent * phnum, shoff + shent * shnum);
      for (let i = 0; i < Math.min(phnum, 256); i++) {
        const p = phoff + i * phent;
        if (p + (is64 ? 56 : 32) > n) break;
        e = Math.max(e, is64 ? rd(p + 8) + rd(p + 32) : rd(p + 4) + rd(p + 16));
      }
      for (let i = 0; i < Math.min(shnum, 256); i++) {
        const p = shoff + i * shent;
        if (p + (is64 ? 64 : 40) > n) break;
        if (u32le(bytes, off + p + 4) === 8) continue;
        e = Math.max(e, is64 ? rd(p + 24) + rd(p + 32) : rd(p + 16) + rd(p + 20));
      }
      return e;
    }
    return 0;
  }

  // What the readers that ran read: [{ start, end, by, label }], one per
  // stretch of bytes their structure accounts for (each member's data, the
  // table that lists them, the trailer), not the region their header
  // describes.
  function readerClaims(findings, host, length) {
    const out = [];
    // A stretch from the program's first byte is the program itself, not
    // data a reader read out of it (a member of those bytes is skipped as
    // a copy of the file).
    const add = (start, end, by, label) => {
      if (Number.isFinite(start) && Number.isFinite(end) && start > 0 && Math.min(end, length) > start) out.push({ start, end: Math.min(end, length), by, label });
    };
    // A PyInstaller archive and a .NET bundle are appended to a Windows
    // program: data of theirs inside its image is not where their loader
    // reads it, and claims nothing (it is listed where it lies).
    const past = host.format === 'pe' ? (host.overlay ? host.overlay[0] : length) : 0;
    const addPast = (start, end, by, label) => { if (start >= past) add(start, end, by, label); };
    const py = findings.pythonInfo;
    if (py) {
      const a = py.archive;
      if (a) {
        const label = 'the PyInstaller archive';
        addPast(a.cookieOffset, a.cookieOffset + a.cookieSize, 'python', label);
        if (a.toc >= 0 && a.tocLen > 0) addPast(a.toc, a.toc + a.tocLen, 'python', label);
        // The entries it lists as files; a runtime option, dependency or
        // symlink entry holds no data it reads. Of a PYZ entry only the
        // one it read modules from (another is listed where it lies): of
        // a PYZ stored as it is, its header, its table of contents and
        // each module that table lists (bytes no module takes are listed);
        // a compressed one is read whole when it is inflated.
        const inside = (s, e) => s >= a.offset && e <= a.cookieOffset;
        const z = py.pyz && Array.isArray(py.pyz.modules) && py.pyz.modules.length ? py.pyz : null;
        for (const e of Array.isArray(py.entries) ? py.entries : []) {
          if (!e || e.bad || !(e.stored > 0) || e.type === 'o' || e.type === 'd' || e.type === 'n' || !inside(e.offset, e.offset + e.stored)) continue;
          if (e.type !== 'z') { addPast(e.offset, e.offset + e.stored, 'python', label); continue; }
          if (!z || e.offset !== z.offset) continue;
          if (e.compressed || !(z.tocAt >= 12) || !(z.tocEnd > z.tocAt)) { if (e.compressed) addPast(e.offset, e.offset + e.stored, 'python', label); continue; }
          const base = e.offset, end = e.offset + e.stored;
          addPast(base, base + 12, 'python', label);
          addPast(base + z.tocAt, Math.min(end, base + z.tocEnd), 'python', label);
          for (const m of z.modules) if (m && !m.bad && m.length > 0) addPast(base + m.offset, Math.min(end, base + m.offset + m.length), 'python', label);
        }
      }
      // (A Nuitka onefile payload is named, not unpacked: it claims
      // nothing, and is listed where it lies.)
      if (py.packer === 'py2exe' && py.script) {
        // The resource it read, to the end of the code it read there.
        const s = py.script;
        const leaf = leavesOf(host).find(L => L && L.fileOffset <= s.offset && s.offset + s.size <= L.fileOffset + L.size);
        if (leaf) add(leaf.fileOffset, s.offset + s.size, 'python', 'the py2exe script resource');
      }
    }
    const au = findings.autoitInfo;
    if (au && host.format === 'pe') {
      // Each list of compiled script data it read, from its header to its
      // last entry (and trailer). The rest of a SCRIPT resource or of an
      // interpreter's overlay is not read as script: the reader says so,
      // and those bytes are listed where they lie.
      const groups = Array.isArray(au.groups) && au.groups.length ? au.groups : (au.where ? [au.where] : []);
      for (const g of groups) add(g.offset, g.offset + g.size, 'autoit', 'compiled AutoIt script data');
    }
    const h = host.pe && host.pe.dotnetHost;
    if (h && h.bundle) {
      const label = 'the .NET single-file bundle';
      for (const f of Array.isArray(h.bundle.files) ? h.bundle.files : []) {
        // One that runs past the file is not read (its member says so).
        const len = f.compressedSize || f.size;
        if (f.offset >= 0 && len > 0 && f.offset + len <= length) addPast(f.offset, f.offset + len, 'dotnet', label);
      }
      if (h.bundle.headerOffset > 0 && h.bundle.headerEnd > h.bundle.headerOffset) addPast(h.bundle.headerOffset, h.bundle.headerEnd, 'dotnet', label);
      // The marker it found the bundle by: the header's offset, then the
      // signature.
      if (h.markerAt >= 8) add(h.markerAt - 8, h.markerAt + 32, 'dotnet', label);
    }
    return out;
  }

  // Whether a wrapper reader's claims (a self-extractor's, an
  // installer's) may be taken out of the listing: `plain` is the listing
  // without them, `cut` with them. The piece of `plain` the payload starts
  // in (at `at`) must begin with bytes the reader lists (its payload's
  // first byte at `at`: a 7z start header, an NSIS firstheader; or a
  // configuration block at `block`), so that what is read there without
  // the reader is this payload, or the block's text; and every other
  // member of `plain` must be in `cut` with the same bounds, and `cut`
  // hold nothing else outside that piece. Members are compared by offset
  // and size only.
  function fits(plain, cut, at, block) {
    const end = (e) => e.offset + e.size;
    const piece = plain.find(e => e && !e.skip && e.offset <= at && at < end(e) && (e.offset === at || e.offset === block));
    if (!piece) return false;
    const left = new Map();
    for (const e of cut) {
      const k = e.offset + ':' + e.size;
      left.set(k, (left.get(k) || 0) + 1);
    }
    for (const e of plain) {
      if (e === piece) continue;
      const k = e.offset + ':' + e.size;
      const n = left.get(k) || 0;
      if (!n) return false;
      left.set(k, n - 1);
    }
    for (const e of cut) {
      const k = e.offset + ':' + e.size;
      if (!left.get(k)) continue;
      left.set(k, left.get(k) - 1);
      if (e.offset < piece.offset || end(e) > end(piece)) return false;
    }
    return true;
  }

  // Claims of one reader and label, joined where they touch.
  function joinClaims(claims) {
    const groups = new Map();
    for (const c of claims) {
      const k = c.by + '\u0000' + c.label + '\u0000' + (c.path || '');
      if (!groups.has(k)) groups.set(k, { c, ranges: [] });
      groups.get(k).ranges.push([c.start, c.end]);
    }
    const out = [];
    for (const { c, ranges } of groups.values()) for (const [s, e] of union(ranges)) out.push({ start: s, end: e, by: c.by, label: c.label, path: c.path || null });
    return out.sort((a, b) => a.start - b.start);
  }

  function leavesOf(host) {
    const r = host && host.pe && host.pe.resources;
    return (r && Array.isArray(r.leaves)) ? r.leaves : [];
  }

  const READER_LABEL = Object.freeze({ python: 'the Python program reader', autoit: 'the AutoIt reader', dotnet: 'the .NET reader', zip: 'ZIP readers', sevenz: 'the 7z self-extractor reader', nsis: 'the NSIS installer reader', inno: 'the Inno Setup installer reader' });

  // ── Listing ─────────────────────────────────────────────────────────────
  // What no reader claimed, as members and facts. Pure: reads `bytes` and
  // the parse only. Returns { members, listed, notListed, limits, stuffed,
  // tooLarge }.
  function list(bytes, host, claims) {
    const listed = [];
    const notListed = [];
    const members = [];
    const limits = [];
    const tooLarge = [];
    const maxBytes = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
    const minBlob = lim('EXE_RESOURCE_MIN_BYTES', 16 * 1024);
    const maxPieces = lim('EXE_MAX_MEMBERS', 2000);
    // Stretches of bytes looked at, in the bytes' order (each costs a
    // look at its head): past it the rest are said, not looked at.
    const maxSeen = PIECES_SEEN_MAX;
    const said = (what, off, size, why) => notListed.push({ what, offset: off, size, why });
    // Rows said many times over (one per stretch) are said once, counted.
    const tally = new Map();
    const sayMany = (what, why, off, size) => {
      const k = what + '\u0000' + why;
      const t = tally.get(k);
      if (t) { t.n++; t.size += size; return; }
      const row = { what, offset: off, size, why };
      tally.set(k, { n: 1, size, row });
      notListed.push(row);
    };
    const claimOf = (s, e) => claims.find(c => c.start < e && c.end > s) || null;

    const member = (path, source, off, size, what, extra) => {
      const end = off + size;
      const e = InnerFiles.entry(path, size, () => (size > maxBytes ? null : bytes.subarray(off, end)));
      e.source = source;
      e.offset = off;
      e.what = what;
      e.carried = true;
      // Analysed by its bytes: the name a resource gives it does not pick
      // its analyser.
      if (extra && extra.name) e.name = extra.name;
      if (extra && extra.skip) e.skip = extra.skip;
      const row = { path, source, offset: off, size, what, aliases: 0, skip: e.skip || null };
      if (size > maxBytes && !e.skip) tooLarge.push(path);
      if (extra && extra.ownData) e.ownData = true;
      const kind = (extra && extra.kind) || 'data';
      e.rank = rankOf(kind);
      e.kindId = kind;
      members.push({ entry: e, row, kind, rank: e.rank });
      return row;
    };
    const dispatchName = (n) => String(n).replace(/\./g, '_');

    // Pieces of bytes listed by the rules for bytes outside the image:
    // { s, e, label, path, source, name, inImage }.
    const pieces = [];

    // ── Resources (PE) ────────────────────────────────────────────────────
    const res = host.pe && host.pe.resources;
    if (res) {
      const all = [].concat(Array.isArray(res.leaves) ? res.leaves : [], Array.isArray(res.big) ? res.big : [])
        .filter(L => L && L.size > 0 && L.fileOffset >= 0 && L.fileOffset + L.size <= bytes.length);
      // What each leaf is by its own bytes: a file (listed), or a
      // structure, a small blob, a structure Windows reads (said); one a
      // reader read part of has the rest listed. Decided before views are
      // taken: only a leaf that is listed holds the bytes of the leaves
      // inside it.
      const kindOf = (L) => {
        const off = L.fileOffset, size = L.size;
        // The program's own bytes, from its first one: the program itself
        // (or its head), analysed as the file.
        if (off === 0) return { list: true, self: true };
        // Part of it a reader read: the rest is listed where it lies.
        if (claims.some(c => c.start < off + size && c.end > off)) return { list: true, claimed: true };
        let isStructured = !L.typeIsNamed && STRUCTURED.has(L.typeId);
        if (isStructured && L.typeId === 24 && !looksXml(bytes, off, size)) isStructured = false;
        const det = detect(bytes, off, size);
        const counts = det && (isStructured ? CARRIER_IDS.has(det.id) : !(WEAK_IDS.has(det.id) && size < minBlob));
        if (counts) return { list: true, what: det.label, kind: det.id };
        const text = textKind(bytes, off, size);
        // A type the loader or the UI reads holds binary records and
        // UTF-16 strings; ASCII or UTF-8 text there (a script stored as a
        // version resource) is not its structure. (An XML manifest is.)
        if (isStructured) return text === 'text' && L.typeId !== 24 ? { list: true, what: text, kind: 'text' } : { list: false, structured: true };
        const inner = internal(bytes, off, size);
        if (inner) return { list: false, internal: inner };
        if (text) return { list: true, what: text, kind: 'text' };
        if (size < minBlob) return { list: false, small: true, text: !!textKind(bytes, off, size, 1) };
        return { list: true, what: 'data, entropy ' + entropy(bytes, off, size).toFixed(2), kind: 'data' };
      };
      const kind = all.map(kindOf);
      // Views of one range, among the leaves listed: the largest first; a
      // leaf inside one already taken is that one again, a leaf across
      // several keeps only its bytes none of them holds.
      const order = all.map((L, i) => i).filter(i => kind[i].list)
        .sort((a, b) => all[b].size - all[a].size || all[a].fileOffset - all[b].fileOffset || a - b);
      // A leaf that is the program itself (from its first byte) is a view
      // of the image, not analysed: it holds only the other leaves that
      // start there, never the leaves inside it, which are taken on their
      // own.
      const taken = [];
      const selfTaken = [];
      const view = new Array(all.length).fill(null);
      for (const i of order) {
        const L = all[i], s = L.fileOffset, e = s + L.size;
        if (kind[i].self) {
          const big = selfTaken.find(t => e <= t.e);
          if (big) view[i] = { aliasOf: big.i };
          else { view[i] = { parts: [[s, e]], whole: true }; selfTaken.push({ s, e, i }); }
          continue;
        }
        const host0 = taken.find(t => t.s <= s && e <= t.e);
        if (host0) { view[i] = { aliasOf: host0.i }; continue; }
        const over = taken.filter(t => t.s < e && t.e > s);
        const parts = over.length ? subtract(s, e, over.map(t => [t.s, t.e])) : [[s, e]];
        if (!parts.length) { view[i] = { aliasOf: over[0].i }; continue; }
        view[i] = { parts, whole: !over.length };
        taken.push({ s, e, i });
      }
      // A leaf not listed whose bytes lie inside one listed: that one again.
      all.forEach((L, i) => {
        if (kind[i].list) return;
        const s = L.fileOffset, e = s + L.size;
        const host0 = taken.find(t => t.s <= s && e <= t.e);
        view[i] = host0 ? { aliasOf: host0.i } : { parts: [[s, e]], whole: true };
      });
      const rowOf = new Array(all.length).fill(null);
      const byPrint = new Map();
      const structured = new Map();   // type → { leaves, bytes }
      const small = { leaves: 0, bytes: 0 };
      const smallText = { leaves: 0, bytes: 0 };
      const inside = { leaves: 0, bytes: 0 };
      let compared = 0;
      const pathRaw = new Map();      // path → raw keys seen
      const pathFor = (L, where) => {
        const k = rawKey(L);
        const seen = pathRaw.get(where);
        if (!seen) { pathRaw.set(where, [k]); return where; }
        const n = seen.length + 1;
        seen.push(k);
        // Another language of the same resource, or another resource whose
        // name cleans to the same text.
        if (seen.indexOf(k) < seen.length - 1 && L.langId !== null && L.langId !== undefined) return where + ' (language ' + hex4(L.langId) + ')';
        return where + ' (' + n + ')';
      };
      all.forEach((L, i) => {
        const v = view[i], k = kind[i];
        if (v.aliasOf !== undefined) return;
        const off = L.fileOffset, size = L.size;
        const type = typeLabel(L), name = nameLabel(L);
        const where = '[resource] ' + type + '/' + name;
        if (!k.list) {
          if (k.structured) {
            const s = structured.get(type) || { leaves: 0, bytes: 0 };
            s.leaves++; s.bytes += size;
            structured.set(type, s);
          } else if (k.internal) said('resource ' + type + '/' + name, off, size, k.internal + ': a structure Windows reads, not a file');
          else if (k.text) { smallText.leaves++; smallText.bytes += size; }
          else { small.leaves++; small.bytes += size; }
          return;
        }
        // The program itself: listed, not analysed again.
        if (k.self) {
          const path = pathFor(L, where);
          const row = member(path, 'resource', off, size, 'the program itself', { kind: 'pe', skip: 'depth', name: dispatchName(name) });
          row.note = 'starts at the program\'s first byte: listed, not analysed again';
          rowOf[i] = row;
          return;
        }
        // What a reader read is its own; the rest of the leaf is listed.
        const parts = [];
        for (const [ps, pe] of v.parts) {
          const left = subtract(ps, pe, claims.filter(c => c.start < pe && c.end > ps).map(c => [c.start, c.end]));
          if (left.length !== 1 || left[0][0] !== ps || left[0][1] !== pe) {
            const c = claimOf(ps, pe);
            if (c) said('resource ' + type + '/' + name, ps, (pe - ps) - left.reduce((n, x) => n + x[1] - x[0], 0), 'read by ' + (READER_LABEL[c.by] || c.by) + ' as ' + c.label);
          }
          for (const x of left) parts.push(x);
        }
        if (!parts.length) return;
        if (!v.whole || parts.length !== 1 || parts[0][0] !== off || parts[0][1] !== off + size) {
          // Part of it is another leaf's or a reader's: its own bytes are
          // listed as pieces.
          for (const [ps, pe] of parts) pieces.push({ s: ps, e: pe, label: null, path: where + (ps === off ? '' : ' (from byte ' + fmt(ps) + ')'), source: 'resource', name: dispatchName(name) });
          return;
        }
        // Listed once: the same bytes.
        const fp = fingerprint(bytes, off, size);
        const twins = byPrint.get(fp) || [];
        let twin = null;
        for (const t of twins) {
          if (compared + size > COMPARE_BUDGET) break;
          compared += size;
          if (sameBytes(bytes, t.offset, off, size)) { twin = t; break; }
        }
        if (twin) { twin.aliases++; rowOf[i] = twin; return; }
        const row = member(pathFor(L, where), 'resource', off, size, k.what, { kind: k.kind, name: dispatchName(name) });
        rowOf[i] = row;
        twins.push(row);
        byPrint.set(fp, twins);
      });
      // Leaves inside another: counted on the one listed, or said.
      all.forEach((L, i) => {
        const v = view[i];
        if (v.aliasOf === undefined) return;
        let k = v.aliasOf;
        while (view[k] && view[k].aliasOf !== undefined) k = view[k].aliasOf;
        if (rowOf[k]) rowOf[k].aliases++;
        else { inside.leaves++; inside.bytes += L.size; }
      });
      for (const [type, s] of structured) said(fmt(s.leaves) + ' ' + type + ' resource' + (s.leaves === 1 ? '' : 's'), null, s.bytes, 'a type the loader or the user interface reads: not listed unless it holds a recognised file or ASCII or UTF-8 text');
      if (smallText.leaves) said(fmt(smallText.leaves) + ' smaller resource' + (smallText.leaves === 1 ? '' : 's') + ' that read' + (smallText.leaves === 1 ? 's' : '') + ' as text', null, smallText.bytes, 'under the ' + fmt(TEXT_MIN) + ' bytes from which text is listed: part of the program, not listed');
      if (small.leaves) said(fmt(small.leaves) + ' smaller resource' + (small.leaves === 1 ? '' : 's') + ' with no file\'s magic', null, small.bytes, 'under ' + fmt(minBlob) + ' bytes and not text: part of the program, not listed');
      if (inside.leaves) said(fmt(inside.leaves) + ' resource' + (inside.leaves === 1 ? '' : 's') + ' inside the bytes of another', null, inside.bytes, 'its bytes are another resource\'s, said above');
      const d = res.dropped || {};
      if (d.outside) said(fmt(d.outside) + ' resource' + (d.outside === 1 ? '' : 's') + ' whose data is not one stretch of the file', null, null, 'its entry points past the file, or where the loader maps no single stretch of the file\'s bytes (headers, a section\'s raw data): not a file of its own; the bytes there are the program\'s, or listed where they lie');
      if (d.big) limits.push(fmt(d.big) + ' more resource' + (d.big === 1 ? '' : 's') + ' over 50 MB were not listed (the first 64 are)');
      if (d.empty) said(fmt(d.empty) + ' empty resource' + (d.empty === 1 ? '' : 's'), null, 0, 'no data');
      if (d.nested) said(fmt(d.nested) + ' resource director' + (d.nested === 1 ? 'y' : 'ies') + ' below the language level', null, null, 'the loader does not read a fourth level');
      for (const x of Array.isArray(res.limits) ? res.limits : []) limits.push(x);
    }

    // ── Outside the image, and inside it where nothing is ─────────────────
    const regions = [];
    if (Array.isArray(host.regions)) for (const r of host.regions) regions.push(r);
    else {
      const end = host.overlay && host.overlay[1] > host.overlay[0] && host.overlay[0] > 0 ? host.overlay[0] : bytes.length;
      if (host.format === 'pe') for (const g of peGaps(bytes, host.pe, end)) regions.push([g[0], g[1], g[2], null, null, true]);
      if (host.format === 'macho') for (const g of machoGaps(bytes, host.macho, end)) regions.push([g[0], g[1], g[2], null, null, true]);
      if (host.format === 'elf') {
        const r = elfGaps(bytes, host.elf, end);
        for (const g of r.gaps || []) regions.push([g[0], g[1], g[2], null, null, true]);
        for (const s of r.untrusted || []) said('section ' + clean(s.name, '?'), s.offset, s.size, 'not what a section of its kind holds (it runs over a header table, or a string table holds other bytes): its bytes are listed where no other structure covers them');
      }
      if (end < bytes.length) regions.push([end, bytes.length, null]);
    }
    const cuts = [];
    const sig = host.format === 'pe' ? signature(bytes, host.pe) : { cuts: [], stuffed: [], headers: [], unsigned: [], raw: [], past: [], capped: 0, doubtCapped: 0 };
    if (sig.capped) limits.push('more than ' + fmt(sig.capped) + ' entries in the certificate table: the rest of the table, past the first ' + fmt(sig.capped) + ', is listed as one piece');
    if (sig.doubtCapped) limits.push('more than ' + fmt(CERT_DOUBT_MAX) + ' places in the certificate table where no entry\'s header reads: the rest of the table from each of the first ' + fmt(CERT_DOUBT_MAX) + ' is listed as data written after the entries; at the other ' + fmt(sig.doubtCapped) + ', only what follows the eight bytes is');
    for (const c of sig.cuts) cuts.push([c[0], c[1], 'the Authenticode signature', null]);
    for (const c of sig.headers) cuts.push([c[0], c[1], CERT_HEADER, null]);
    const sym = host.format === 'pe' ? coffSymbols(bytes, host.pe) : null;
    for (const r of sym || []) cuts.push([r[0], r[1], 'the COFF symbol table', null]);
    for (const c of claims) cuts.push([c.start, c.end, c.label, c.by, c.path]);
    const cutRanges = union(cuts.map(c => [c[0], c[1]]));
    // The certificate table's bytes are listed as its walk reads them
    // (below), not where the regions leave them.
    const sigPieces = [[sig.unsigned, 'inside a certificate entry no signature was read from'],
      [sig.stuffed, 'after the Authenticode signature, inside its certificate entry'],
      [sig.past, 'in the certificate table, past the ' + fmt(sig.capped) + ' entries read'],
      [sig.raw, 'in the certificate table, read from bytes that do not read as an entry\'s header']];
    const tableRanges = union(cutRanges.concat(sigPieces.flatMap(([list]) => list)));
    const regionList = regions.map(r => [r[0], Math.min(r[1], bytes.length)].concat(r.slice(2))).filter(r => r[1] > r[0]).sort((a, b) => a[0] - b[0]);
    // What each cut takes out of the regions, said once per kind. An
    // archive ZIP readers read is a file inside of its own (listed before
    // the analyser ran, under `cp`): listed here as such, not as bytes
    // nobody listed.
    const archives = new Map();
    for (const [cs, ce, cl, by, cp] of cuts) {
      let lo = 0, hi = regionList.length;
      while (lo < hi) { const mid = (lo + hi) >> 1; if (regionList[mid][1] <= cs) lo = mid + 1; else hi = mid; }
      for (let i = lo; i < regionList.length && regionList[i][0] < ce; i++) {
        const s = Math.max(regionList[i][0], cs), e = Math.min(regionList[i][1], ce);
        if (e <= s) continue;
        if (by === 'zip' && cp) {
          const a = archives.get(cp);
          if (a) { a.offset = Math.min(a.offset, s); a.size += e - s; } else archives.set(cp, { path: cp, source: 'zip', offset: s, size: e - s, what: cl, aliases: null });
          continue;
        }
        sayMany(cl + (cp ? ' (' + cp + ')' : ''), by ? 'read by ' + (READER_LABEL[by] || by) : 'part of the program, not a file', s, e - s);
      }
    }
    for (const [rs, re, rl, rp, rsrc, inImage] of regionList) {
      for (const [s, e] of subtract(rs, re, tableRanges, true)) pieces.push({ s, e, label: rl || null, path: rp || null, source: rsrc || null, inImage: !!inImage });
    }
    // The certificate table's pieces, each from its own first byte: the
    // readings of a place in doubt overlap (the same bytes as the entries
    // there), so only the other cuts are taken out of them.
    const other = union(cuts.filter(c => c[2] !== CERT_HEADER).map(c => [c[0], c[1]]));
    for (const [list, certLabel] of sigPieces) {
      for (const [ws, we] of list) {
        let lo = 0, hi = regionList.length;
        while (lo < hi) { const mid = (lo + hi) >> 1; if (regionList[mid][1] <= ws) lo = mid + 1; else hi = mid; }
        for (let i = lo; i < regionList.length && regionList[i][0] < we; i++) {
          const [rs, re, , , , inImage] = regionList[i];
          const s0 = Math.max(ws, rs), e0 = Math.min(we, re);
          if (e0 > s0) for (const [s, e] of subtract(s0, e0, other, true)) pieces.push({ s, e, label: null, path: null, source: null, inImage: !!inImage, certLabel });
        }
      }
    }
    // Two readings that the regions cut to the same bytes (a place in
    // doubt inside the image, whose readings both reach past it from the
    // image's end) are one piece: listed once. Readings that only overlap
    // stay two: a file written at the place in doubt starts at one of
    // them, and listed from the other it would start eight bytes off (a
    // program would no longer read as one).
    {
      const seenRange = new Set();
      let w = 0;
      for (const p of pieces) {
        const k = p.s + ':' + p.e;
        if (p.certLabel && seenRange.has(k)) continue;
        if (p.certLabel) seenRange.add(k);
        pieces[w++] = p;
      }
      pieces.length = w;
    }
    const keep = [];
    // Where the run of one byte that ends at `e` starts, found once per
    // end (the certificate table's readings share theirs).
    const trails = new Map();
    const trailFrom = (e) => {
      if (trails.has(e)) return trails.get(e);
      let t = e;
      while (t > 0 && bytes[t - 1] === bytes[e - 1]) t--;
      trails.set(e, t);
      return t;
    };
    // Pieces go through the rules in the bytes' order; one too large to
    // analyse may split, its parts taken next.
    pieces.sort((a, b) => a.s - b.s || a.e - b.e);
    const stack = [];
    const queue = { unshift: (...xs) => { for (let i = xs.length - 1; i >= 0; i--) stack.push(xs[i]); } };
    let cappedAt = 0;
    for (let next = 0; next < pieces.length || stack.length;) {
      const p = stack.length ? stack.pop() : pieces[next++];
      if (p.certLabel) p.label = p.certLabel;
      const where = p.path || p.label || 'bytes past the image';
      const size = p.e - p.s;
      if (keep.length >= maxSeen && size >= MIN_PIECE) { cappedAt++; sayMany('more stretches of bytes', 'not looked at: past the ' + fmt(maxSeen) + ' a program\'s listing reads', p.s, size); continue; }
      const zeros = (p.inImage || size < MIN_PIECE) && allZero(bytes, p.s, p.e);
      if (size < MIN_PIECE) { if (!zeros) sayMany(p.inImage ? 'bytes inside the image no structure covers' : p.path ? 'parts of resources' : 'bytes past the image', 'under ' + MIN_PIECE + ' bytes: not a file', p.s, size); continue; }
      const pad = padding(bytes, p.s, p.e);
      if (pad !== null) { if (!zeros) sayMany(where, 'padding (' + pad + ')', p.s, size); continue; }
      if (p.source !== 'slice') {
        // Padding in front is no part of the file after it, whose magic
        // it would hide: cut off when that reveals one.
        let h = p.s;
        while (h < p.e && bytes[h] === bytes[p.s]) h++;
        if (h > p.s && p.e - h >= MIN_PIECE && !detect(bytes, p.s, size) && detect(bytes, h, p.e - h)) {
          queue.unshift(Object.assign({}, p, { e: h }), Object.assign({}, p, { s: h, path: p.path ? p.path + ' (from byte ' + fmt(h) + ')' : null }));
          continue;
        }
      }
      if (size > maxBytes && p.source !== 'slice') {
        // A program at its head: cut where that program's image ends.
        const pend = programEnd(bytes, p.s, p.e);
        if (pend >= MIN_PIECE && p.s + pend < p.e) {
          queue.unshift(Object.assign({}, p, { e: p.s + pend }), Object.assign({}, p, { s: p.s + pend, path: p.path ? p.path + ' (from byte ' + fmt(p.s + pend) + ')' : null }));
          continue;
        }
        // Padding at either end is no part of a file.
        let h = p.s;
        while (h < p.e && bytes[h] === bytes[p.s]) h++;
        if (h - p.s >= TRAIL_MIN) {
          sayMany(where, 'padding (byte ' + hex(bytes[p.s]) + ' repeated)', p.s, h - p.s);
          queue.unshift(Object.assign({}, p, { s: h, path: p.path ? p.path + ' (from byte ' + fmt(h) + ')' : null }));
          continue;
        }
        const last = bytes[p.e - 1];
        const t = Math.max(p.s, trailFrom(p.e));
        if (p.e - t >= TRAIL_MIN) {
          sayMany(where, 'padding (byte ' + hex(last) + ' repeated)', t, p.e - t);
          queue.unshift(Object.assign({}, p, { e: t }));
          continue;
        }
      }
      if (keep.length >= maxSeen) { cappedAt++; sayMany('more stretches of bytes', 'not looked at: past the ' + fmt(maxSeen) + ' a program\'s listing reads', p.s, size); continue; }
      keep.push(p);
    }
    if (cappedAt) limits.push('more than ' + fmt(maxSeen) + ' stretches of bytes; the first ' + fmt(maxSeen) + ' were looked at');
    const unnamed = keep.filter(p => !p.path).length;
    for (const p of keep) {
      const size = p.e - p.s;
      // A weak magic (a few header bytes any data can show) counts from
      // EXE_RESOURCE_MIN_BYTES only, as in a resource.
      let det = detect(bytes, p.s, size);
      if (det && WEAK_IDS.has(det.id) && size < minBlob) det = null;
      const text = det ? null : textKind(bytes, p.s, size);
      const what = (det ? det.label : text || 'data, entropy ' + entropy(bytes, p.s, size).toFixed(2)) + (p.label ? ' — ' + p.label : '');
      const path = p.path || (unnamed === 1 && !p.inImage ? '[overlay]' : (p.inImage ? '[unmapped at byte ' : '[overlay at byte ') + fmt(p.s) + ']');
      const self = p.s === 0 && p.e === bytes.length;
      // Bytes outside the image or between its structures that are no
      // recognised format are the program's own data (`ownData`): the
      // rules for an executable hidden inside a file of another kind do
      // not apply to them; the program's own rules on its bytes do.
      const own = !det && p.source !== 'resource' && p.source !== 'slice';
      const row = member(path, p.source || (p.path ? 'resource' : 'overlay'), p.s, size, what, { kind: det ? det.id : text ? 'text' : 'data', name: p.name, skip: self ? 'depth' : null, ownData: own });
      if (self) row.note = 'the whole file: listed, not analysed again';
    }

    for (const x of Array.isArray(host.slices) ? host.slices : []) said(x.what, x.offset, x.size, x.why);
    for (const { n, size, row } of tally.values()) {
      if (n > 1) { row.what += ' (' + fmt(n) + ' stretches)'; row.size = size; }
    }

    // Small pieces of one kind: the largest SMALL_KEEP are listed, the
    // rest counted in one row (a few thousand tiny pieces cannot stand
    // in front of the one that matters).
    const groups = new Map();
    for (const m of members) {
      if (m.entry.skip || m.row.size >= minBlob) continue;
      if (!groups.has(m.kind)) groups.set(m.kind, []);
      groups.get(m.kind).push(m);
    }
    const dropped = new Set();
    for (const [k, g] of groups) {
      if (g.length <= SMALL_KEEP) continue;
      g.sort((a, b) => b.row.size - a.row.size || a.entry.offset - b.entry.offset);
      const rest = g.slice(SMALL_KEEP);
      for (const m of rest) dropped.add(m);
      const label = k === 'data' ? 'pieces of data' : k === 'text' ? 'pieces of text' : k === 'gzip' ? 'pieces of gzip-compressed data' : 'pieces detected as ' + ((typeof FileFormat !== 'undefined' && FileFormat.FORMAT_LABEL && FileFormat.FORMAT_LABEL[k]) || k);
      const what = fmt(rest.length) + ' more ' + label + ' under ' + fmt(minBlob) + ' bytes';
      said(what, null, rest.reduce((n, m) => n + m.row.size, 0), 'not listed: the ' + fmt(SMALL_KEEP) + ' largest of their kind are');
      // A kind that ranks above data: what was not analysed is said where
      // the verdict says what was not read.
      if (k !== 'data') limits.push(what + ' were not listed (the ' + fmt(SMALL_KEEP) + ' largest of their kind are)');
    }
    const kept = members.filter(m => !dropped.has(m));
    // By kind (`rankOf`). Within each, the bytes' order; small pieces
    // after the rest, largest first.
    const isSmall = (m) => (m.entry.skip || m.row.size >= minBlob ? 0 : 1);
    kept.sort((a, b) => a.rank - b.rank || isSmall(a) - isSmall(b)
      || (isSmall(a) ? b.row.size - a.row.size : 0) || a.entry.offset - b.entry.offset);
    // At most EXE_MAX_MEMBERS of them, in that order.
    if (kept.length > maxPieces) {
      for (const m of kept.slice(maxPieces)) sayMany('more files it carries', 'not listed: past the ' + fmt(maxPieces) + ' a program\'s listing keeps', m.entry.offset, m.row.size);
      limits.push('more than ' + fmt(maxPieces) + ' files; the first ' + fmt(maxPieces) + ' in the order above are listed');
      kept.length = maxPieces;
    }
    members.length = 0;
    members.push(...kept);
    for (const m of members) listed.push(m.row);
    return { members: members.map(m => m.entry), listed, notListed, limits, stuffed: sig.stuffed, tooLarge, archives: Array.from(archives.values()) };
  }

  // ── The hook ────────────────────────────────────────────────────────────
  function apply(findings, bytes, host) {
    if (!findings || !bytes || !host) return null;
    const h = host;
    const tag = (from, source) => {
      const list = Array.isArray(findings._innerFiles) ? findings._innerFiles : [];
      for (let i = from; i < list.length; i++) if (list[i] && !list[i].source) list[i].source = source;
    };
    const count = () => (Array.isArray(findings._innerFiles) ? findings._innerFiles.length : 0);

    // 1. The readers.
    if (h.format === 'pe') {
      try {
        const pe = h.pe;
        const dn = pe && pe.dotnet && pe.dotnet.assembly;
        const members = [];
        if (dn && dn.ok && typeof DotnetAssembly !== 'undefined') members.push(...DotnetAssembly.innerFiles(dn, bytes));
        if (pe && pe.dotnetHost && typeof DotnetAssembly !== 'undefined') members.push(...DotnetAssembly.hostInnerFiles(pe.dotnetHost, bytes));
        for (const e of members) e.source = 'dotnet';
        if (members.length) findings._innerFiles = (Array.isArray(findings._innerFiles) ? findings._innerFiles : []).concat(members);
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        analysisIncomplete(findings, 'the files the .NET program carries were not listed', e.message, 'medium');
      }
    }
    try {
      const n = count();
      if (typeof PythonPacked !== 'undefined') PythonPacked.apply(findings, bytes, { format: h.format, pe: h.pe });
      tag(n, 'python');
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      analysisIncomplete(findings, 'the Python program packed into it could not be read', e.message, 'medium');
    }
    if (h.format === 'pe') {
      try {
        const n = count();
        if (typeof AutoItScript !== 'undefined') AutoItScript.apply(findings, bytes, { format: 'pe', pe: h.pe, overlayStart: h.overlay ? h.overlay[0] : 0 });
        tag(n, 'autoit');
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        analysisIncomplete(findings, 'the compiled AutoIt script in it could not be read', e.message, 'medium');
      }
    }

    // Which wrapper it is (src/exe-wrappers.js): what the analyser found
    // by structure, else found here.
    let structural = Array.isArray(h.wrappers) ? h.wrappers : null;
    if (!structural) {
      structural = [];
      if (typeof ExeWrappers !== 'undefined') {
        try {
          const app = (typeof window !== 'undefined' && window.app) || null;
          structural = ExeWrappers.identify(bytes, h[h.format] || null, h.format, { overlay: h.overlay || null, decodeBudget: (app && app._decodeBudget) || null });
        } catch (e) {
          if (e && e.name === 'AbortError') throw e;
          analysisIncomplete(findings, 'which wrapper the program is was not read', e.message, 'info');
        }
      }
    }
    // (Naming claims no bytes: what the program carries is listed as it
    // is without it.)

    // 1b. A 7-Zip self-extractor (src/renderers/sevenz-sfx.js): the 7z
    // archive its stub opens, as files inside it, and the configuration
    // block its stub reads, as facts and a text file inside it. The
    // archive's own rows (encryption, a damaged file list) are said on the
    // program, as they were on the archive.
    let sfx = null;
    let sfxHit = structural.find(x => x && x.kind === '7z-sfx');
    // A 7z inside a ZIP the ZIP readers read before the analyser ran is a
    // file of that ZIP, not what makes the program a 7-Zip self-extractor.
    const namedAt = sfxHit && sfxHit.payload ? (Number.isFinite(sfxHit.namedAt) ? sfxHit.namedAt : sfxHit.payload.offset) : -1;
    if (sfxHit && sfxHit.payload && (h.claims || []).some(c => c && c.start <= namedAt && namedAt < c.end)) {
      structural = structural.filter(x => x !== sfxHit);
      sfxHit = null;
    }
    if (sfxHit && typeof SevenZSfx !== 'undefined') {
      // The rows its reading says on the program, before the wrapper is
      // settled.
      const rows0 = Array.isArray(findings.incomplete) ? findings.incomplete.length : 0;
      try {
        sfx = SevenZSfx.read(bytes, sfxHit, { findings });
        const add = [];
        if (sfx.config) add.push(sfx.config);
        for (const e of sfx.members) { e.rank = ARCHIVE_MEMBER_RANK; add.push(e); }
        for (const e of add) e.source = 'sevenz';
        if (add.length) findings._innerFiles = (Array.isArray(findings._innerFiles) ? findings._innerFiles : []).concat(add);
        if (sfx.parsed && typeof SevenZRenderer !== 'undefined') SevenZRenderer.assess(sfx.parsed, findings);
        for (const x of sfx.incomplete) analysisIncomplete(findings, x.what, x.why, x.severity);
        const rows = Array.isArray(findings.incomplete) ? findings.incomplete.slice(rows0).map(x => x.what) : [];
        sfxHit.sfx = SevenZSfx.unpacked(sfx.info, rows);
        sfxHit.facts = 'sfx7z';
        // Its archive did not read: the wrapper says the reader failed,
        // not that there is none (`settle`).
        if (!sfxHit.sfx) sfxHit.sfxFailed = (sfx.incomplete[0] && sfx.incomplete[0].why) || 'its archive did not read';
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        sfxHit.sfxFailed = (e && e.message) || 'unreadable';
        sfx = null;
        analysisIncomplete(findings, 'the 7z self-extractor was not read', e.message, 'medium');
      }
    }

    // 1c. An NSIS installer (src/renderers/nsis-installer.js): the files
    // its script installs, the uninstaller it writes, and the script as a
    // listing (facts, and a text file inside it). A 7z archive stored in
    // its payload too large for the contents scan is read in place, and
    // its own rows said on the program, as the self-extractor's are.
    let nsis = null;
    const nsisHit = structural.find(x => x && x.kind === 'nsis');
    if (nsisHit && nsisHit.payload && typeof NsisInstaller !== 'undefined') {
      const rows0 = Array.isArray(findings.incomplete) ? findings.incomplete.length : 0;
      try {
        const app = (typeof window !== 'undefined' && window.app) || null;
        nsis = NsisInstaller.read(bytes, nsisHit, {
          findings,
          archiveBudget: h.budget !== undefined ? h.budget : (app && app._archiveBudget) || null,
          decodeBudget: (app && app._decodeBudget) || null,
          pe: h.format === 'pe' ? (h.pe || null) : null,
        });
        const add = [];
        if (nsis.script) add.push(nsis.script);
        for (const e of nsis.members) { e.rank = ARCHIVE_MEMBER_RANK; add.push(e); }
        for (const e of add) e.source = 'nsis';
        if (add.length) findings._innerFiles = (Array.isArray(findings._innerFiles) ? findings._innerFiles : []).concat(add);
        if (typeof SevenZRenderer !== 'undefined') for (const p of nsis.sevenZParsed || []) SevenZRenderer.assess(p, findings);
        for (const x of nsis.incomplete) analysisIncomplete(findings, x.what, x.why, x.severity);
        const rows = Array.isArray(findings.incomplete) ? findings.incomplete.slice(rows0).map(x => x.what) : [];
        nsisHit.nsis = NsisInstaller.unpacked(nsis.info, rows);
        nsisHit.facts = 'nsis';
        if (!nsisHit.nsis) nsisHit.readerFailed = (nsis.incomplete[0] && nsis.incomplete[0].why) || 'its header block did not read';
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        nsisHit.readerFailed = (e && e.message) || 'unreadable';
        nsis = null;
        analysisIncomplete(findings, 'the NSIS installer was not read', e.message, 'medium');
      }
    }

    // 1d. An Inno Setup installer (src/renderers/inno-installer.js): the
    // files its setup data names, the Setup program its loader runs, the
    // DLLs Setup loads from its setup data, and the listing of its setup
    // data and Pascal script (facts, and a text file inside it).
    let inno = null;
    const innoHit = structural.find(x => x && x.kind === 'inno');
    if (innoHit && innoHit.loader && typeof InnoInstaller !== 'undefined') {
      const rows0 = Array.isArray(findings.incomplete) ? findings.incomplete.length : 0;
      try {
        const app = (typeof window !== 'undefined' && window.app) || null;
        inno = InnoInstaller.read(bytes, innoHit, {
          findings,
          archiveBudget: h.budget !== undefined ? h.budget : (app && app._archiveBudget) || null,
          decodeBudget: (app && app._decodeBudget) || null,
        });
        const add = [];
        if (inno.script) add.push(inno.script);
        for (const e of inno.members) { e.rank = ARCHIVE_MEMBER_RANK; add.push(e); }
        for (const e of add) e.source = 'inno';
        if (add.length) findings._innerFiles = (Array.isArray(findings._innerFiles) ? findings._innerFiles : []).concat(add);
        for (const x of inno.incomplete) analysisIncomplete(findings, x.what, x.why, x.severity);
        const rows = Array.isArray(findings.incomplete) ? findings.incomplete.slice(rows0).map(x => x.what) : [];
        innoHit.inno = InnoInstaller.unpacked(inno.info, rows);
        innoHit.facts = 'inno';
        if (!innoHit.inno) innoHit.readerFailed = (inno.incomplete[0] && inno.incomplete[0].why) || 'its setup data did not read';
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        innoHit.readerFailed = (e && e.message) || 'unreadable';
        inno = null;
        analysisIncomplete(findings, 'the Inno Setup installer was not read', e.message, 'medium');
      }
    }

    // 2. What no reader read.
    const contents = { counts: {}, listed: [], notListed: [], limits: [], total: 0 };
    findings.exeInfo = { wrappers: [], contents };
    if (sfx) findings.exeInfo.sfx7z = sfx.info;
    if (nsis && nsis.info) findings.exeInfo.nsis = nsis.info;
    if (inno && inno.info) findings.exeInfo.inno = inno.info;
    let mine = [];
    let archives = [];
    let claims = [];
    try {
      const base = readerClaims(findings, h, bytes.length).concat((h.claims || []).filter(c => c && c.end > c.start).map(c => ({ start: c.start, end: c.end, by: c.by || 'zip', label: c.label || 'an archive', path: c.path || null })));
      claims = joinClaims(base);
      let r = list(bytes, h, claims);
      // What a wrapper's reader read (the 7z self-extractor's block, its
      // archive's headers and what its coders read; the NSIS installer's
      // firstheader, header block and the data its files are read from)
      // is taken out of the listing all together, or not at all (`fits`),
      // one reader after the other. Not taken, the listing is what it is
      // without that reader, and the reader's files are listed beside it:
      // their bytes may be analysed twice, but nothing the listing has
      // without the reader is cut or dropped.
      const readers = [];
      if (sfx && sfx.claims.length) readers.push({ by: 'sevenz', claims: sfx.claims, at: sfxHit.payload.offset, block: sfx.config ? sfx.config.at : -1, info: sfx.info, hit: sfxHit, key: 'sfx', what: 'no file it lists starts with the archive or its block' });
      if (nsis && nsis.claims.length) readers.push({ by: 'nsis', claims: nsis.claims, at: nsisHit.payload.offset, block: -1, info: nsis.info, hit: nsisHit, key: 'nsis', what: 'no file it lists starts with the firstheader' });
      if (inno && inno.claims.length && innoHit.payload) readers.push({ by: 'inno', claims: inno.claims, at: innoHit.payload.offset, block: -1, info: inno.info, hit: innoHit, key: 'inno', what: 'nothing it reads starts where its payload does' });
      let taken = base;
      for (const x of readers) {
        const withX = joinClaims(taken.concat(x.claims.map(c => ({ start: c.start, end: c.end, by: x.by, label: c.label, path: null }))));
        const r2 = list(bytes, h, withX);
        if (fits(r.members, r2.members, x.at, x.block)) {
          r = r2;
          claims = withX;
          taken = taken.concat(x.claims.map(c => ({ start: c.start, end: c.end, by: x.by, label: c.label, path: null })));
          // What it read, for the analyser that rates the bytes past the
          // image (pe-renderer.js: an overlay is rated on what no reader
          // read). Not part of the facts.
          Object.defineProperty(x.info, 'taken', { value: union(x.claims.map(c => [c.start, c.end])), enumerable: false, configurable: true });
        } else {
          x.info.apart = true;
          const said = x.hit[x.key];
          if (said) x.hit[x.key] = Object.assign({}, said, { why: said.why + '; the program\'s listing is left as it is without this reader (' + x.what + ', or taking out what this reader read would change another one), so some bytes may be analysed twice' });
        }
      }
      mine = r.members;
      archives = r.archives;
      contents.listed = r.listed;
      contents.notListed = r.notListed;
      contents.limits = r.limits;
      if (r.stuffed.length) {
        const n = r.stuffed.reduce((k, x) => k + x[1] - x[0], 0);
        const label = fmt(n) + ' bytes of data inside the Authenticode certificate table after the signature: the signed hash leaves that table out, so data added there keeps the signature valid (CVE-2013-3900)';
        pushIOC(findings, { type: IOC.PATTERN, value: label, severity: 'medium', bucket: 'externalRefs' });
        escalateRisk(findings, 'medium', 'data hidden after the Authenticode signature');
      }
      if (r.tooLarge.length) {
        analysisIncomplete(findings, (r.tooLarge.length === 1 ? 'a file it carries was' : r.tooLarge.length + ' files it carries were') + ' too large to analyse: ' + r.tooLarge.slice(0, 3).join(', ') + (r.tooLarge.length > 3 ? ' and ' + (r.tooLarge.length - 3) + ' more' : ''),
          'over the ' + fmt(lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024)) + ' bytes the contents scan analyses of one file', 'info');
      }
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      analysisIncomplete(findings, 'what the program carries in its resources and past its image was not listed', e.message, 'medium');
    }
    // Every file a program carries, whoever listed it: an archive among
    // them is rated by what its files do, not by their names. The files of
    // the archive a self-extractor's stub unpacks, and those an NSIS
    // installer's script writes, are not what the program carries but what
    // that payload holds (an archive is the one carried, and its own rows
    // are rated so: SevenZRenderer.assess): an archive among them is rated
    // as any archive is.
    if (Array.isArray(findings._innerFiles)) for (const e of findings._innerFiles) if (e && e.source !== 'sevenz' && e.source !== 'nsis' && e.source !== 'inno') e.carried = true;

    // 3. The caps. The archive budget: an entry for each member, and the
    // bytes the contents scan may read of it (none for one it skips).
    const budget = h.budget !== undefined ? h.budget
      : ((typeof window !== 'undefined' && window.app && window.app._archiveBudget) || null);
    const maxBytes = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
    if (budget && typeof budget.consume === 'function') {
      for (let i = 0; i < mine.length; i++) {
        if (budget.consume(1, mine[i].size <= maxBytes && !mine[i].skip ? mine[i].size : 0)) continue;
        const cut = mine.slice(i);
        mine = mine.slice(0, i);
        const paths = new Set(cut.map(e => e.path));
        contents.listed = contents.listed.filter(x => !paths.has(x.path));
        for (const e of cut) contents.notListed.push({ what: e.path, offset: e.offset, size: e.size, why: 'not listed: the archive budget of this load ran out' });
        analysisIncomplete(findings, 'what the program carries was listed only in part', budget.reason || 'the archive budget of this load ran out', 'info');
        break;
      }
    }
    // By kind, whoever listed the file (`rankOf`): programs, scripts and
    // documents, archives, other formats, data. Among equals the readers'
    // files first, in their readers' order, then the listing's own.
    const others = Array.isArray(findings._innerFiles) ? findings._innerFiles : [];
    for (const e of others) if (e && e.rank === undefined) e.rank = rankOf(readerKind(e, bytes));
    let all = byRank(others.concat(mine));
    const max = lim('EXE_MAX_MEMBERS', 2000);
    // An archive reader's files are capped by that reader (the archive's
    // own caps and the load's archive budget), not here.
    const capped = all.filter(e => e.rank !== ARCHIVE_MEMBER_RANK);
    if (capped.length > max) {
      analysisIncomplete(findings, 'the files it carries were listed only in part', fmt(capped.length) + ' files; the first ' + fmt(max) + ' are listed for the contents scan', 'info');
      contents.cut = { found: capped.length, listed: max };
      const drop = new Set(capped.slice(max));
      all = all.filter(e => !drop.has(e));
      const kept = new Set(all);
      contents.listed = contents.listed.filter(x => mine.some(e => e.path === x.path && kept.has(e)));
    }
    // Paths unique across the readers (a reader's file may be named like
    // one of these).
    const seen = new Set();
    for (const e of all) {
      let p = e.path;
      for (let k = 2; seen.has(p); k++) p = e.path + ' (' + k + ')';
      if (p !== e.path) {
        const row = contents.listed.find(x => x.path === e.path && x.source === e.source && x.offset === e.offset);
        if (row) row.path = p;
        e.path = p;
      }
      seen.add(p);
    }
    if (all.length || others.length) findings._innerFiles = all;
    for (const e of all) {
      const s = e.source || 'other';
      contents.counts[s] = (contents.counts[s] || 0) + 1;
    }
    // The archives ZIP readers read, listed by the load before this ran.
    for (const a of archives) {
      contents.listed.push(a);
      contents.counts.zip = (contents.counts.zip || 0) + 1;
    }
    contents.total = all.length + archives.length;
    if (contents.limits.length) analysisIncomplete(findings, 'what the program carries was read only in part', contents.limits.join('; '), 'info');

    // The wrappers: those found by structure, and the kinds the readers
    // above read; whether each payload was unpacked; a row for each one
    // that was not.
    try {
      if (typeof ExeWrappers !== 'undefined') {
        const refs = ExeWrappers.references(findings, h[h.format] || null, h.format);
        findings.exeInfo.wrappers = settle(ExeWrappers.finish(structural.concat(refs)), all, findings, bytes.length, claims);
      }
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      analysisIncomplete(findings, 'which wrapper the program is was not read in full', e.message, 'info');
    }
    return contents;
  }

  // Archive formats a payload listed as a file inside is read by, and
  // what their readers leave out.
  const READ_BY = Object.freeze({ sevenz: '7z', rar: 'RAR', zip: 'ZIP', cab: 'cabinet' });
  // Fact groups the readers write, by key: a wrapper they read points at
  // them.
  const FACT_TITLES = Object.freeze({ python: 'Python program', autoit: 'Compiled AutoIt script', 'pe.ahk': 'Compiled AutoHotkey script', 'dotnet.host': '.NET apphost', dotnet: '.NET assembly', go: 'Go build info', sfx7z: '7-Zip self-extractor', nsis: 'NSIS installer', inno: 'Inno Setup installer' });

  // Whether each wrapper's payload was unpacked, and the rows for those
  // that were not. Returns the hits as `exeInfo.wrappers` keeps them. A
  // payload is printed only inside the file (`size`: the file's length);
  // one another reader of Loupe read from its first byte (`claims`: a ZIP
  // the ZIP readers read) is unpacked, by that reader. Each row is info:
  // naming a wrapper never moves a tier.
  function settle(hits, members, findings, size, claims) {
    const maxBytes = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
    const out = [];
    for (const w of hits) {
      let payload = null;
      const p = w.payload;
      if (p && Number.isFinite(p.offset) && p.offset >= 0 && p.offset < size && Number.isFinite(p.size) && p.size > 0) {
        payload = { offset: p.offset, size: Math.min(p.size, size - p.offset), method: p.method || null };
      }
      const x = {
        kind: w.kind, family: w.family, label: w.label, version: w.version || null,
        evidence: (w.evidence || []).slice(0, 8), payload,
        unpacked: w.unpacked || null, why: w.why || null,
        facts: w.facts || null, factsTitle: w.facts ? FACT_TITLES[w.facts] || w.facts : null,
        info: (w.info || []).slice(0, 8),
      };
      // A 7z archive past the image that named the program, when the stub
      // opens another: "a file inside it" only where a listed piece holds
      // it.
      if (w.kind === '7z-sfx' && p && Number.isFinite(w.namedAt) && w.namedAt !== p.offset
        && !members.some(e => e && (e.source === 'overlay' || e.source === 'resource') && e.offset <= w.namedAt && w.namedAt < e.offset + e.size)) {
        x.evidence = x.evidence.map(s => (s.startsWith('another 7z archive at byte ') ? s.replace(/: a file inside it$/, ': not listed as a file inside it') : s));
      }
      // Read as its unpacker by the 7z self-extractor reader: what its
      // configuration block runs, on the card and in the facts.
      if (x.payload && !x.unpacked && w.sfx) {
        x.unpacked = w.sfx.unpacked;
        x.why = w.sfx.why;
        const c = findings && findings.exeInfo && findings.exeInfo.sfx7z && findings.exeInfo.sfx7z.config;
        if (c && c.state === 'config' && c.runs.length) {
          const short = (s) => (s.length > 300 ? s.slice(0, 300) + '…' : s);
          const line = c.runs.slice(0, 4).map(([k, v]) => k + ': ' + short(v)).join('; ') + (c.runs.length > 4 ? '; and ' + (c.runs.length - 4) + ' more (see the facts)' : '');
          x.info = [['Runs after unpacking', line]].concat(x.info).slice(0, 8);
        }
      }
      // Read by the NSIS installer reader: what it unpacked, how the
      // payload is compressed as it read it, and what the script runs.
      if (x.payload && !x.unpacked && w.nsis) {
        x.unpacked = w.nsis.unpacked;
        x.why = w.nsis.why;
        const n = findings && findings.exeInfo && findings.exeInfo.nsis;
        if (n && n.method) x.payload.method = n.method + (n.solid ? ' (solid)' : ' (not solid)');
        const ex = n && n.calls && n.calls.exec;
        if (ex && ex.rows.length) {
          const short = (t) => (t.length > 200 ? t.slice(0, 200) + '…' : t);
          const line = ex.rows.slice(0, 4).map(r => r[0] + ' ' + short(r[1]) + (r[2] ? ' ' + short(r[2]) : '')).join('; ') + (ex.n > 4 ? '; and ' + (ex.n - 4) + ' more (see the facts)' : '');
          x.info = [['Runs', line]].concat(x.info).slice(0, 8);
        }
      }
      // Read by the Inno Setup installer reader: what it unpacked, how its
      // files are compressed, and what its [Run] entries name.
      if (x.payload && !x.unpacked && w.inno) {
        x.unpacked = w.inno.unpacked;
        x.why = w.inno.why;
        const n = findings && findings.exeInfo && findings.exeInfo.inno;
        if (n && n.compression) x.payload.method = 'setup data and files in chunks (' + n.compression + ')';
        const run = n && n.entries && n.entries.run;
        if (run && run.rows.length) {
          const short = (t) => (t.length > 200 ? t.slice(0, 200) + '…' : t);
          const line = run.rows.slice(0, 4).map(r => (r._notKept ? '(not kept: see the listing)' : short(r.Name || '') + (r.Parameters ? ' ' + short(r.Parameters) : ''))).join('; ') + (run.n > 4 ? '; and ' + (run.n - 4) + ' more (see the facts)' : '');
          x.info = [['[Run] entries', line]].concat(x.info).slice(0, 8);
        }
      }
      // An Electron app in a 7z archive the NSIS installer reader read in
      // place: its files are files inside the program; app.asar among them
      // is one file, whose own files Loupe does not list.
      if (x.payload && w.kind === 'electron' && findings && findings.exeInfo && findings.exeInfo.nsis) {
        const z = findings.exeInfo.nsis.inArchive;
        if (z && z.offset === x.payload.offset) {
          x.unpacked = 'partly';
          x.why = 'its 7z archive is read in place by the NSIS installer reader, and its ' + fmt(z.listed) + ' files are files inside the program; app.asar is one file among them, whose own files Loupe does not list';
        }
      }
      if (x.payload && !x.unpacked) {
        // Read by another reader from its first byte (a ZIP the ZIP
        // readers read before the analyser ran).
        const c = (claims || []).find(k => k && k.start === x.payload.offset && k.by);
        // A payload listed as a file inside, read by an archive reader.
        const m = !c && w.listedAs ? members.find(e => e && e.offset === x.payload.offset && (e.source === 'resource' || e.source === 'overlay')) : null;
        const readable = m && !m.skip && m.size <= maxBytes && rankKind(m) === w.listedAs;
        const methods = w.cabMethods || [];
        const hard = methods.filter(k => k !== 'stored' && k !== 'MSZIP' && !/^(UX|attached)/.test(k));
        if (c) {
          const by = READER_LABEL[c.by] || c.by;
          x.unpacked = 'yes';
          x.why = 'read by ' + by + (c.path ? ' (' + c.path + ')' : '') + ', its files analysed as files inside it';
        } else if (readable) {
          const by = READ_BY[w.listedAs] || w.listedAs;
          if (w.kind === '7z-sfx' || w.kind === 'rar-sfx') {
            x.unpacked = 'partly';
            x.why = 'the archive is a file inside it, which the contents scan reads with the ' + by + ' reader; ' + (w.kind === '7z-sfx' ? 'the 7z self-extractor reader did not read it' : 'its SFX comment (what the self-extractor runs) is not read');
          } else if (hard.length) {
            x.unpacked = 'partly';
            x.why = 'the ' + by + ' is a file inside it, read by the ' + by + ' reader; its ' + hard.join(', ') + ' folders are not decoded';
          } else {
            x.unpacked = 'yes';
            x.why = 'the ' + by + ' is a file inside it, read by the ' + by + ' reader';
          }
        } else {
          x.unpacked = 'no';
          const big = x.payload.size > maxBytes;
          x.why = (w.family === 'packer' ? 'Loupe does not unpack ' + w.label.replace(/-(packed|protected) program$/, '')
            : w.sfxFailed ? 'the 7z self-extractor reader did not read its archive (' + w.sfxFailed + ')'
              : w.readerFailed ? (w.kind === 'inno' ? 'the Inno Setup installer reader did not read its payload (' : 'the NSIS installer reader did not read its payload (') + w.readerFailed + ')'
              : 'Loupe has no ' + w.label + ' reader yet')
            + (big && w.listedAs ? '; the archive is over the ' + fmt(maxBytes) + ' bytes the contents scan analyses of one file' : '');
        }
      }
      if (x.payload && (x.unpacked === 'no' || x.unpacked === 'partly') && !w.said) {
        const where = (x.payload.method ? x.payload.method + ', ' : '') + fmt(x.payload.size) + ' bytes at byte ' + fmt(x.payload.offset);
        analysisIncomplete(findings, 'the payload of the ' + w.label + ' was ' + (x.unpacked === 'partly' ? 'unpacked only in part' : 'not unpacked'),
          where + '; ' + x.why, 'info');
      }
      out.push(x);
    }
    return out;
  }
  // The format a listed member was detected as.
  const rankKind = (e) => e.kindId || null;

  // What a reader's file is, for the order: what its reader knows of it
  // (`kind`: its type in the reader's table), else the recognised format
  // or text its bytes start with when they lie in the file as they are
  // (`at`, an offset), else not known before it is read ('unknown': bytes
  // stored compressed, or stored bytes that are no recognised format and
  // no text by this look, which the file's own analysis may still read
  // as a script).
  function readerKind(e, bytes) {
    if (e.kind) return e.kind;
    if (e.scriptKind) return 'code';
    const at = e.at, size = e.size;
    if (Number.isFinite(at) && at >= 0 && size > 0 && at + size <= bytes.length) {
      const d = detect(bytes, at, size);
      if (d && !(WEAK_IDS.has(d.id) && size < lim('EXE_RESOURCE_MIN_BYTES', 16 * 1024))) return d.id;
      if (textKind(bytes, at, size)) return 'text';
    }
    return 'unknown';
  }
  const OWN_SOURCES = new Set(['resource', 'overlay', 'slice']);
  const isOwn = (e) => !!e && OWN_SOURCES.has(e.source);
  const rankOfEntry = (e) => (e && Number.isFinite(e.rank) ? e.rank : rankOf('unknown'));
  // Stable by rank; among equals the readers' files before the listing's.
  function byRank(list) {
    return list.map((e, i) => [rankOfEntry(e), isOwn(e) ? 1 : 0, i, e])
      .sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]).map(t => t[3]);
  }
  // Put the files another reader found (the archives ZIP readers read in a
  // program, src/render-route.js) into a program's list by their kind:
  // after the files of their rank that readers listed, before the
  // listing's own.
  function place(list, add) {
    const out = list.slice();
    for (const a of add) {
      if (a && a.rank === undefined) a.rank = rankOf(a.kind || 'unknown');
      const r = rankOfEntry(a);
      let i = out.findIndex(e => rankOfEntry(e) > r || (rankOfEntry(e) === r && isOwn(e)));
      if (i < 0) i = out.length;
      out.splice(i, 0, a);
    }
    return out;
  }

  // A universal Mach-O's regions past what is read: the parsed slice's
  // bytes after its image, gaps between slices, bytes after the last
  // slice, and the other architectures' slices (each a file of its own).
  // A fat entry is a slice when its bytes are a Mach-O of the CPU it names
  // and overlap neither the header nor another slice; an entry that is
  // not one covers nothing (its bytes are listed where they fall) and is
  // said. `relEnd` is the parsed slice's image end relative to its start.
  function fatRegions(fat, preferred, relEnd, bytes) {
    const length = bytes.length;
    const regions = [];
    const slices = [];
    const head = 8 + 20 * (fat.arches || []).length;
    const covered = [[0, head]];
    const thin = (s, cpu) => {
      if (s + 28 > length) return false;
      const m = u32le(bytes, s);
      if (m === 0xFEEDFACE || m === 0xFEEDFACF) return u32le(bytes, s + 4) === (cpu >>> 0);
      if (m === 0xCEFAEDFE || m === 0xCFFAEDFE) return ((bytes[s + 4] << 24) | (bytes[s + 5] << 16) | (bytes[s + 6] << 8) | bytes[s + 7]) >>> 0 === (cpu >>> 0);
      return false;
    };
    const arches = (fat.arches || []).slice().sort((a, b) => (a.offset >>> 0) - (b.offset >>> 0));
    for (const a of arches) {
      const s = a.offset >>> 0, e = Math.min(length, s + (a.size >>> 0));
      if (!(e > s)) continue;
      const cpu = a.cputypeStr || 'other';
      const clash = covered.some(([cs, ce]) => s < ce && e > cs);
      if (clash || !thin(s, a.cputype)) {
        slices.push({ what: 'the entry for the ' + cpu + ' slice', offset: s, size: e - s,
          why: clash ? 'it overlaps the universal header or another slice: no slice, its bytes are listed where they fall' : 'its bytes are not a Mach-O for that CPU: no slice, its bytes are listed where they fall' });
        continue;
      }
      covered.push([s, e]);
      if (a === preferred) {
        const tail = s + (relEnd > 0 ? relEnd : e - s);
        if (tail < e) regions.push([tail, e, 'past the image of the ' + cpu + ' slice']);
      } else {
        regions.push([s, e, 'the ' + cpu + ' build', '[slice] ' + clean(cpu, 'other'), 'slice']);
      }
    }
    const lastEnd = Math.max(...covered.map(c => c[1]));
    const firstStart = Math.min(...covered.slice(1).map(c => c[0]).concat([length]));
    for (const [s, e] of subtract(0, length, covered)) {
      regions.push([s, e, s >= lastEnd ? 'after the last slice' : e <= firstStart ? 'between the universal header and the first slice' : 'between slices']);
    }
    regions.sort((a, b) => a[0] - b[0]);
    return { regions, slices };
  }

  // ── A program over its size limit ───────────────────────────────────────
  // A PE, ELF or Mach-O over its dispatch size limit (src/render-route.js)
  // is not analysed: its headers and its wrapper are read from a bounded
  // read (the header tables, and fixed places the wrappers' checks look
  // at: no walk over a section, no copy of the file), and the analysis
  // says it is over the limit. Returns { findings, head }: `head` is the
  // bounded slice (OVER_LIMIT_HEAD bytes from the start) the rules and the
  // decoder pass read instead of the file, so the file is never held twice.
  const OVER_LIMIT_HEAD = 1024 * 1024;
  const FORMAT_NAME = Object.freeze({ pe: 'PE program', elf: 'ELF program', macho: 'Mach-O program' });
  function overLimit(buffer, format, o) {
    const bytes = new Uint8Array(buffer);
    const findings = {
      risk: 'low', hasMacros: false, macroSize: 0, macroHash: '', autoExec: [], modules: [],
      externalRefs: [], metadata: {}, interestingStrings: [],
    };
    const label = FORMAT_NAME[format] || 'program';
    const size = bytes.length, cap = (o && o.cap) || 0;
    const mib = (n) => (n / (1024 * 1024)).toFixed(n >= 1024 * 1024 * 10 ? 1 : 2);
    let v = null, hits = [], failed = null;
    // The kinds a bounded read cannot look for (resources, walks over
    // sections), said with the row.
    const skipped = [];
    if (typeof ExeWrappers !== 'undefined') {
      try {
        v = ExeWrappers.headers(bytes, format);
        hits = ExeWrappers.finish(ExeWrappers.identify(bytes, null, format, { bounded: true, skipped }));
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        failed = e;
      }
    }
    analysisIncomplete(findings, 'the ' + label + ' was not analysed: only its headers and its wrapper were read, from a bounded slice',
      mib(size) + ' MiB is over the ' + (cap / (1024 * 1024)).toFixed(0) + ' MiB limit for this format' + (skipped.length ? '; not looked for: ' + skipped.join(', ') : ''),
      typeof incompleteSeverity === 'function' ? incompleteSeverity(format) : 'medium');
    if (failed) analysisIncomplete(findings, 'which wrapper the program is was not read', failed.message, 'info');
    const why = 'the program is over the size limit for its format: only where its payload is was read';
    const wrappers = settle(hits.map(h => (h.payload && !h.unpacked ? Object.assign({}, h, { unpacked: 'no', why }) : h)), [], findings, size, []);
    findings.exeInfo = {
      wrappers, contents: null,
      overLimit: {
        format, label, size, cap, notLookedFor: skipped,
        machine: v && v.ident.machine >= 0 && format === 'pe' ? '0x' + v.ident.machine.toString(16).toUpperCase() : null,
        sections: v ? v.sections.length : null,
        entry: v && v.entry && v.entry.off >= 0 ? v.entry.off : null,
      },
    };
    findings.metadata['Format'] = label + ', over the size limit (headers only)';
    if (wrappers.length) findings.metadata['Wrapper'] = wrappers.map(w => w.label + (w.version ? ' ' + w.version : '')).join('; ');
    const head = buffer.slice(0, Math.min(size, OVER_LIMIT_HEAD));
    return { findings, head };
  }

  // A shell script that is a self-extracting archive (makeself): its
  // wrapper and the row for its payload, as for a program. A script that
  // starts with anything but "#!" is not looked at.
  function script(findings, bytes) {
    if (!findings || !bytes || bytes.length < 2 || bytes[0] !== 0x23 || bytes[1] !== 0x21 || typeof ExeWrappers === 'undefined') return null;
    const hits = ExeWrappers.identify(bytes, null, 'script');
    if (!hits.length) return null;
    findings.exeInfo = { wrappers: settle(ExeWrappers.finish(hits), [], findings, bytes.length, []), contents: null };
    return findings.exeInfo;
  }

  return Object.freeze({ apply, list, detect, place, weakDecision, fatRegions, machoGaps, clean, signature, coffSymbols, textKind, overLimit, script, SOURCE_LABEL, READER_LABEL, WEAK_IDS });
})();

if (typeof window !== 'undefined') window.ExeContents = ExeContents;
