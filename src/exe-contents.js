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
//     host.regions  optional list of [start, end, label] that replace
//                   `overlay` (a universal Mach-O: the parsed slice's tail,
//                   gaps between slices, bytes after the last slice)
//     host.slices   optional facts about bytes carried that are not
//                   listed (a universal Mach-O's other architectures)
//     host.claims   regions read before the analyser ran: [{ start, end,
//                   by, label, path }] (a ZIP read as ZIP readers read it,
//                   src/render-route.js)
//
// It runs, in order:
//   1. The readers of what a program carries: the .NET program's files
//      (PE), a Python program packed into it (python-packed.js), a
//      compiled AutoIt script (autoit-script.js, PE). Each member they list
//      gets `source` ('dotnet', 'python', 'autoit').
//   2. What no reader read: resource leaves (PE) and the bytes past the
//      image (`source` 'resource' and 'overlay'). A region a reader read
//      (its "claim") is not listed again as an opaque blob: the reader's
//      members and facts already stand for it, and what it did not read
//      there is its own to say.
//   3. The caps: `EXE_MAX_MEMBERS` across all sources, the archive budget
//      (`App._archiveBudget`) for the entries listed here.
//
// What gets listed (decided; SECURITY.md § Parser Limits):
//   • A resource leaf that carries a file's magic: the renderer registry's
//     content detection (`RendererRegistry.detect`, by magic only) on the
//     leaf's first bytes, else `BinaryOverlay.sniffMagic`. In a type the
//     loader or the UI reads (icon, cursor, bitmap, dialog, menu, string
//     table, font, version, manifest, …) only when what it carries is not
//     an image: an icon's PNG is the icon, a program in an RT_BITMAP is not.
//   • An RCDATA, HTML, named or unknown-type leaf without a magic, of
//     `EXE_RESOURCE_MIN_BYTES` or more, analysed as data — unless it starts
//     with a structure Windows itself reads there (MUI configuration, an
//     event manifest, a type library).
//   • The overlay: the bytes past the image, minus a valid Authenticode
//     signature (WIN_CERTIFICATE entries), the COFF symbol table and what
//     a reader claimed. A piece under 16 bytes, or one byte repeated
//     (padding), is said, not listed.
//   • A leaf at the same place as another, or with the same bytes, is
//     listed once (its other names are counted); one that is the whole
//     file is listed and skipped (the contents scan would analyse the file
//     again). Everything not listed is said: `exeInfo.contents.notListed`
//     and the report facts (report-facts.js).
//
// What it writes: `findings._innerFiles` (its members first, then the
// readers'; never replaced), `findings.exeInfo = { wrappers: [], contents }`
// and `analysisIncomplete` rows for each cap reached. `wrappers` stays
// empty until the wrapper identification (exe-wrappers.js) joins.
//
// No DOM. Depends on constants.js, inner-files.js, binary-overlay.js; uses
// renderer-registry.js, file-format.js, dotnet-assembly.js,
// python-packed.js and autoit-script.js when they are loaded.
// ════════════════════════════════════════════════════════════════════════════

const ExeContents = (() => {
  const lim = (k, d) => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d;
  const fmt = (n) => Number(n).toLocaleString('en-US');

  // Where a member came from, as its row and the facts say.
  const SOURCE_LABEL = Object.freeze({
    resource: 'resources', overlay: 'bytes past the image', dotnet: '.NET program',
    python: 'Python program', autoit: 'compiled AutoIt script',
  });

  // Resource types the loader or the UI reads: never a file anyone drops.
  const RT = Object.freeze({
    1: 'CURSOR', 2: 'BITMAP', 3: 'ICON', 4: 'MENU', 5: 'DIALOG', 6: 'STRING', 7: 'FONTDIR', 8: 'FONT',
    9: 'ACCELERATOR', 10: 'RCDATA', 11: 'MESSAGETABLE', 12: 'GROUP_CURSOR', 14: 'GROUP_ICON', 16: 'VERSION',
    17: 'DLGINCLUDE', 19: 'PLUGPLAY', 20: 'VXD', 21: 'ANICURSOR', 22: 'ANIICON', 23: 'HTML', 24: 'MANIFEST',
    240: 'DLGINIT', 241: 'TOOLBAR',
  });
  const STRUCTURED = new Set([1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 16, 17, 19, 20, 21, 22, 24, 240, 241]);

  // Structures Windows reads in resources of other types: facts, not files.
  const INTERNAL = Object.freeze([
    { bytes: [0xCD, 0xFE, 0xCD, 0xFE], label: 'MUI configuration' },
    { bytes: [0x43, 0x52, 0x49, 0x4D], label: 'event manifest (WEVT_TEMPLATE)' },
    { bytes: [0x4D, 0x53, 0x46, 0x54], label: 'type library (MSFT)' },
    { bytes: [0x53, 0x4C, 0x54, 0x47], label: 'type library (SLTG)' },
  ]);

  const EXEC_IDS = new Set(['pe', 'elf', 'macho']);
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
  // Detections that a few header bytes make: in a resource without a type
  // that says what it is, they count from EXE_RESOURCE_MIN_BYTES only.
  const WEAK_IDS = new Set(['pgp', 'x509']);
  // Bytes of a member's head given to the registry's content detection.
  const HEAD = 64 * 1024;
  // Bytes compared, in all, to tell two resources with one fingerprint
  // apart; past it they are listed as two.
  const COMPARE_BUDGET = 64 * 1024 * 1024;
  // An overlay piece shorter than this is not a file.
  const MIN_PIECE = 16;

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

  // ── What a piece of bytes is ────────────────────────────────────────────
  // The registry's content detection, by magic only, on the first bytes;
  // else the overlay sniff. { id, label } or null.
  function detect(bytes, off, size) {
    const n = Math.max(0, Math.min(size, HEAD, bytes.length - off));
    if (n < 2) return null;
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
  const SNIFF_ID = Object.freeze({
    '.exe': 'pe', '.elf': 'elf', '.macho': 'macho', '.zip': 'zip', '.7z': 'sevenz', '.rar': 'rar', '.gz': 'gzip',
    '.bz2': 'bzip2', '.xz': 'xz', '.zst': 'zstd', '.cab': 'cab', '.msi': 'ole', '.pdf': 'pdf',
    '.png': 'image', '.jpg': 'image', '.gif': 'image',
  });

  function internal(bytes, off, size) {
    if (size < 4) return null;
    for (const x of INTERNAL) {
      if (x.bytes.every((v, i) => bytes[off + i] === v)) return x.label;
    }
    return null;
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

  // One byte value repeated (padding), or null.
  function padding(bytes, start, end) {
    const v = bytes[start];
    for (let i = start + 1; i < end; i++) if (bytes[i] !== v) return null;
    return v;
  }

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
  // [start, end) minus `cuts` (each [s, e]), in order.
  function subtract(start, end, cuts) {
    let pieces = [[start, end]];
    for (const [cs, ce] of cuts) {
      const next = [];
      for (const [s, e] of pieces) {
        if (ce <= s || cs >= e) { next.push([s, e]); continue; }
        if (cs > s) next.push([s, cs]);
        if (ce < e) next.push([ce, e]);
      }
      pieces = next;
    }
    return pieces;
  }

  // The Authenticode signature the PE header points at, as the loader
  // reads it: WIN_CERTIFICATE entries (length, revision 1 or 2, type 1
  // to 4) from the Certificate Table's offset, each padded to 8 bytes. A
  // header pointing at other bytes does not make them a signature.
  // [start, end] or null.
  function signature(bytes, pe) {
    const dd = pe && Array.isArray(pe.dataDirectories) ? pe.dataDirectories[4] : null;
    if (!dd || !(dd.rva > 0) || !(dd.size > 0)) return null;
    const start = dd.rva >>> 0;
    const limit = Math.min(bytes.length, start + (dd.size >>> 0));
    let p = start;
    for (let n = 0; n < 64 && p + 8 <= limit; n++) {
      const len = (bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24)) >>> 0;
      const rev = bytes[p + 4] | (bytes[p + 5] << 8);
      const type = bytes[p + 6] | (bytes[p + 7] << 8);
      if (len < 8 || p + len > limit || (rev !== 0x0100 && rev !== 0x0200) || type < 1 || type > 4) break;
      p += (len + 7) & ~7;
    }
    p = Math.min(p, limit);
    return p > start ? [start, p] : null;
  }

  // The COFF symbol table and its string table (MinGW and other GNU
  // linkers leave them after the sections): part of the program.
  function coffSymbols(bytes, pe) {
    const c = pe && pe.coff;
    if (!c || !(c.symbolTable > 0) || !(c.symbolCount > 0)) return null;
    const start = c.symbolTable >>> 0;
    const tab = start + c.symbolCount * 18;
    if (tab + 4 > bytes.length || c.symbolCount > bytes.length / 18) return null;
    const strs = (bytes[tab] | (bytes[tab + 1] << 8) | (bytes[tab + 2] << 16) | (bytes[tab + 3] << 24)) >>> 0;
    const end = strs >= 4 && tab + strs <= bytes.length ? tab + strs : tab;
    return [start, end];
  }

  // What the readers that ran read: [{ start, end, by, label }].
  function readerClaims(findings, host) {
    const out = [];
    const add = (start, end, by, label) => {
      if (Number.isFinite(start) && Number.isFinite(end) && end > start) out.push({ start: Math.max(0, start), end, by, label });
    };
    const py = findings.pythonInfo;
    if (py) {
      if (py.archive) add(py.archive.offset, py.archive.end || py.archive.offset + py.archive.size, 'python', 'the PyInstaller archive');
      if (py.payload) add(py.payload.offset, py.payload.offset + py.payload.size, 'python', 'the Nuitka payload');
      if (py.packer === 'py2exe') {
        for (const L of leavesOf(host)) {
          if (L && L.typeIsNamed && String(L.typeName || '').toUpperCase() === 'PYTHONSCRIPT') add(L.fileOffset, L.fileOffset + L.size, 'python', 'the py2exe script resource');
        }
      }
    }
    const au = findings.autoitInfo;
    if (au && host.format === 'pe') {
      // AutoIt accounts for every resource named SCRIPT and, in its
      // interpreter, the overlay; it says what it did not read there.
      for (const L of leavesOf(host)) {
        if (L && /^SCRIPT$/i.test(String(L.nameStr || ''))) add(L.fileOffset, L.fileOffset + L.size, 'autoit', 'the SCRIPT resource');
      }
      const groups = Array.isArray(au.groups) && au.groups.length ? au.groups : (au.where ? [au.where] : []);
      for (const g of groups) add(g.offset, g.offset + g.size, 'autoit', 'compiled AutoIt script data');
      if (au.stub && au.stub.interpreter && host.overlay) add(host.overlay[0], host.overlay[1], 'autoit', 'the AutoIt interpreter\'s overlay');
    }
    const h = host.pe && host.pe.dotnetHost;
    if (h && h.bundle && Array.isArray(h.bundle.files) && h.bundle.files.length) {
      let s = Infinity, e = 0;
      for (const f of h.bundle.files) {
        const len = f.compressedSize || f.size;
        if (!(f.offset >= 0) || !(len >= 0)) continue;
        s = Math.min(s, f.offset);
        e = Math.max(e, f.offset + len);
      }
      if (h.bundle.headerEnd > e) e = h.bundle.headerEnd;
      if (s < e) add(s, e, 'dotnet', 'the .NET single-file bundle');
    }
    return out;
  }

  function leavesOf(host) {
    const r = host && host.pe && host.pe.resources;
    return (r && Array.isArray(r.leaves)) ? r.leaves : [];
  }

  const READER_LABEL = Object.freeze({ python: 'the Python program reader', autoit: 'the AutoIt reader', dotnet: 'the .NET reader', zip: 'ZIP readers' });

  // ── Listing ─────────────────────────────────────────────────────────────
  // What no reader claimed, as members and facts. Pure: reads `bytes` and
  // the parse only. Returns { members, listed, notListed, claims, limits }.
  function list(bytes, host, claims) {
    const listed = [];
    const notListed = [];
    const members = [];
    const limits = [];
    const maxBytes = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
    const minBlob = lim('EXE_RESOURCE_MIN_BYTES', 16 * 1024);
    const said = (what, off, size, why) => notListed.push({ what, offset: off, size, why });
    const claimOf = (s, e) => claims.find(c => c.start < e && c.end > s) || null;

    const member = (path, source, off, size, what, extra) => {
      const end = off + size;
      const e = InnerFiles.entry(path, size, () => (size > maxBytes ? null : bytes.subarray(off, end)));
      e.source = source;
      e.offset = off;
      e.what = what;
      if (extra && extra.skip) e.skip = extra.skip;
      const row = { path, source, offset: off, size, what, aliases: 0, skip: e.skip || null };
      members.push({ entry: e, row, rank: (extra && extra.rank) || 0 });
      return row;
    };

    // ── Resources (PE) ────────────────────────────────────────────────────
    const res = host.pe && host.pe.resources;
    if (res) {
      const all = [].concat(Array.isArray(res.leaves) ? res.leaves : [], Array.isArray(res.big) ? res.big : []);
      const byPlace = new Map();
      const byPrint = new Map();
      const structured = new Map();   // type → { leaves, bytes }
      const small = { leaves: 0, bytes: 0 };
      let compared = 0;
      const pathCount = new Map();
      for (const L of all) {
        if (!L || !(L.size > 0) || !(L.fileOffset >= 0) || L.fileOffset + L.size > bytes.length) continue;
        const off = L.fileOffset, size = L.size;
        const type = typeLabel(L), name = nameLabel(L);
        const where = '[resource] ' + type + '/' + name;
        const c = claimOf(off, off + size);
        if (c) { said('resource ' + type + '/' + name, off, size, 'read by ' + (READER_LABEL[c.by] || c.by) + ' as ' + c.label); continue; }
        // Listed once: the same place, or the same bytes.
        const placeKey = off + ':' + size;
        const prev = byPlace.get(placeKey);
        if (prev) { prev.aliases++; continue; }
        const isStructured = !L.typeIsNamed && STRUCTURED.has(L.typeId);
        const det = detect(bytes, off, size);
        let what = null, rank = 2;
        const counts = det && (isStructured ? CARRIER_IDS.has(det.id) : !(WEAK_IDS.has(det.id) && size < minBlob));
        if (counts) {
          what = det.label;
          rank = det.id && EXEC_IDS.has(det.id) ? 0 : 1;
        } else if (isStructured) {
          const s = structured.get(type) || { leaves: 0, bytes: 0 };
          s.leaves++; s.bytes += size;
          structured.set(type, s);
          continue;
        } else {
          const inner = internal(bytes, off, size);
          if (inner) { said('resource ' + type + '/' + name, off, size, inner + ': a structure Windows reads, not a file'); continue; }
          if (size < minBlob) { small.leaves++; small.bytes += size; continue; }
          what = 'data, entropy ' + entropy(bytes, off, size).toFixed(2);
        }
        const fp = fingerprint(bytes, off, size);
        const twins = byPrint.get(fp) || [];
        let twin = null;
        for (const t of twins) {
          if (compared + size > COMPARE_BUDGET) break;
          compared += size;
          if (sameBytes(bytes, t.offset, off, size)) { twin = t; break; }
        }
        if (twin) { twin.aliases++; byPlace.set(placeKey, twin); continue; }
        // Two leaves of one type and name (languages): the language says
        // which.
        let path = where;
        const n = (pathCount.get(where) || 0) + 1;
        pathCount.set(where, n);
        if (n > 1) path = where + ' (' + (L.langId !== null && L.langId !== undefined ? 'language ' + hex4(L.langId) : n) + ')';
        const self = off === 0 && size === bytes.length;
        const row = member(path, 'resource', off, size, what, { rank, skip: self ? 'depth' : null });
        if (self) row.note = 'the whole file: listed, not analysed again';
        byPlace.set(placeKey, row);
        twins.push(row);
        byPrint.set(fp, twins);
      }
      for (const [type, s] of structured) said(fmt(s.leaves) + ' ' + type + ' resource' + (s.leaves === 1 ? '' : 's'), null, s.bytes, 'a structure the loader or the user interface reads, not a file');
      if (small.leaves) said(fmt(small.leaves) + ' smaller resource' + (small.leaves === 1 ? '' : 's') + ' with no file\'s magic', null, small.bytes, 'under ' + fmt(minBlob) + ' bytes: part of the program, not listed');
      const d = res.dropped || {};
      if (d.outside) said(fmt(d.outside) + ' resource' + (d.outside === 1 ? '' : 's') + ' whose data lies outside the file', null, null, 'its entry points past the end of the file: nothing there to read');
      if (d.big) limits.push(fmt(d.big) + ' more resource' + (d.big === 1 ? '' : 's') + ' over 50 MB were not listed (the first 64 are)');
      if (d.empty) said(fmt(d.empty) + ' empty resource' + (d.empty === 1 ? '' : 's'), null, 0, 'no data');
      if (d.nested) said(fmt(d.nested) + ' resource director' + (d.nested === 1 ? 'y' : 'ies') + ' below the language level', null, null, 'the loader does not read a fourth level');
      for (const x of Array.isArray(res.limits) ? res.limits : []) limits.push(x);
    }

    // ── Past the image ────────────────────────────────────────────────────
    const regions = Array.isArray(host.regions) ? host.regions
      : (host.overlay && host.overlay[1] > host.overlay[0] && host.overlay[0] > 0 ? [[host.overlay[0], host.overlay[1], null]] : []);
    const cuts = [];
    const sig = host.format === 'pe' ? signature(bytes, host.pe) : null;
    if (sig) cuts.push([sig[0], sig[1], 'the Authenticode signature', null]);
    const sym = host.format === 'pe' ? coffSymbols(bytes, host.pe) : null;
    if (sym) cuts.push([sym[0], sym[1], 'the COFF symbol table', null]);
    for (const c of claims) cuts.push([c.start, c.end, c.label, c.by, c.path]);
    const pieces = [];
    for (const [rs, re0, rl] of regions) {
      const re = Math.min(re0, bytes.length);
      if (!(re > rs)) continue;
      for (const [cs, ce, cl, by, cp] of cuts) {
        const s = Math.max(rs, cs), e = Math.min(re, ce);
        if (e > s) said(cl + (cp ? ' (' + cp + ')' : ''), s, e - s, by ? 'read by ' + (READER_LABEL[by] || by) : 'part of the program, not a file');
      }
      for (const [s, e] of subtract(rs, re, cuts.map(c => [c[0], c[1]]))) pieces.push([s, e, rl]);
    }
    const keep = [];
    for (const [s, e, rl] of pieces) {
      const size = e - s;
      if (size < MIN_PIECE) { said(rl || 'bytes past the image', s, size, 'under ' + MIN_PIECE + ' bytes: not a file'); continue; }
      const pad = padding(bytes, s, e);
      if (pad !== null) { said(rl || 'bytes past the image', s, size, 'padding (byte ' + hex(pad) + ' repeated)'); continue; }
      keep.push([s, e, rl]);
    }
    keep.forEach(([s, e, rl]) => {
      const size = e - s;
      const det = detect(bytes, s, size);
      const what = (det ? det.label : 'data, entropy ' + entropy(bytes, s, size).toFixed(2)) + (rl ? ' — ' + rl : '');
      const path = keep.length === 1 ? '[overlay]' : '[overlay at byte ' + fmt(s) + ']';
      member(path, 'overlay', s, size, what, { rank: det && det.id && EXEC_IDS.has(det.id) ? 0 : 1 });
    });

    for (const x of Array.isArray(host.slices) ? host.slices : []) said(x.what, x.offset, x.size, x.why);

    // Programs first, then other files, then data; the bytes' order within.
    members.sort((a, b) => a.rank - b.rank || a.entry.offset - b.entry.offset);
    for (const m of members) listed.push(m.row);
    return { members: members.map(m => m.entry), listed, notListed, limits };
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

    // 2. What no reader read.
    const contents = { counts: {}, listed: [], notListed: [], limits: [], total: 0 };
    findings.exeInfo = { wrappers: [], contents };
    let mine = [];
    try {
      const claims = readerClaims(findings, h).concat((h.claims || []).filter(c => c && c.end > c.start).map(c => ({ start: c.start, end: c.end, by: c.by || 'zip', label: c.label || 'an archive', path: c.path || null })));
      const r = list(bytes, h, claims);
      mine = r.members;
      contents.listed = r.listed;
      contents.notListed = r.notListed;
      contents.limits = r.limits;
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      analysisIncomplete(findings, 'what the program carries in its resources and past its image was not listed', e.message, 'medium');
    }

    // 3. The caps. The archive budget: an entry for each member, and the
    // bytes the contents scan may read of it.
    const budget = h.budget !== undefined ? h.budget
      : ((typeof window !== 'undefined' && window.app && window.app._archiveBudget) || null);
    const maxBytes = lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024);
    if (budget && typeof budget.consume === 'function') {
      for (let i = 0; i < mine.length; i++) {
        if (budget.consume(1, mine[i].size <= maxBytes ? mine[i].size : 0)) continue;
        const cut = mine.slice(i);
        mine = mine.slice(0, i);
        const paths = new Set(cut.map(e => e.path));
        contents.listed = contents.listed.filter(x => !paths.has(x.path));
        for (const e of cut) contents.notListed.push({ what: e.path, offset: e.offset, size: e.size, why: 'not listed: the archive budget of this load ran out' });
        analysisIncomplete(findings, 'what the program carries was listed only in part', budget.reason || 'the archive budget of this load ran out', 'info');
        break;
      }
    }
    const others = Array.isArray(findings._innerFiles) ? findings._innerFiles : [];
    let all = mine.concat(others);
    const max = lim('EXE_MAX_MEMBERS', 2000);
    if (all.length > max) {
      analysisIncomplete(findings, 'the files it carries were listed only in part', fmt(all.length) + ' files; the first ' + fmt(max) + ' are listed for the contents scan', 'info');
      contents.cut = { found: all.length, listed: max };
      all = all.slice(0, max);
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
    contents.total = all.length;
    if (contents.limits.length) analysisIncomplete(findings, 'the resource directory was read only in part', contents.limits.join('; '), 'info');
    return contents;
  }

  // A universal Mach-O's regions past what is read: the parsed slice's
  // bytes after its image, gaps between slices, bytes after the last
  // slice; and its other slices, said. `relEnd` is the parsed slice's
  // image end relative to its start.
  function fatRegions(fat, preferred, relEnd, length) {
    const regions = [];
    const slices = [];
    const covered = [[0, 8 + 20 * (fat.arches || []).length]];
    for (const a of fat.arches || []) {
      const s = a.offset >>> 0, e = Math.min(length, s + (a.size >>> 0));
      if (!(e > s)) continue;
      if (a === preferred) {
        const tail = s + (relEnd > 0 ? relEnd : e - s);
        if (tail < e) regions.push([tail, e, 'past the image of the ' + (a.cputypeStr || 'parsed') + ' slice']);
        covered.push([s, e]);
      } else {
        covered.push([s, e]);
        slices.push({ what: 'the ' + (a.cputypeStr || 'other') + ' slice', offset: s, size: e - s, why: 'another architecture\'s build of the program: Loupe analyses one slice' });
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

  return Object.freeze({ apply, list, detect, fatRegions, clean, signature, SOURCE_LABEL, READER_LABEL });
})();

if (typeof window !== 'undefined') window.ExeContents = ExeContents;
