'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-wrappers.js — which wrapper a program is: installer, self-extractor,
// packer, runtime bundle, compiled script, toolchain. Identification by
// structure, pure (reads bytes, writes nothing).
//
//   ExeWrappers.identify(bytes, parsed, format, ctx) → [hit]
//     bytes   the file (Uint8Array)
//     parsed  the analyser's parse (PE / ELF / Mach-O), or null: then the
//             headers are read here (`headers()`), resources not at all
//     format  'pe' | 'elf' | 'macho' | 'script'
//     ctx     { overlay: [start, end] (the analyser's own), bounded: true
//             (fixed-position checks only, no walk over a section: a
//             program over its size limit; the kinds it could not look
//             for are pushed on `ctx.skipped` when it is an array),
//             decodeBudget (charged by the one header decode this does:
//             a 7z file list in an NSIS payload) }
//   hit = { kind, family, label, version, evidence: [..], payload:
//           { offset, size, method } | null (always inside the file),
//           unpacked: 'yes' | 'partly' | 'no' | null, why, facts,
//           info: [[key, value]] }
//
//   ExeWrappers.references(findings, parsed, format) → [hit]
//     The kinds another reader reads (PyInstaller, py2exe, Nuitka, AutoIt,
//     AutoHotkey, .NET, a .NET single-file bundle, Go): named with a
//     pointer to that reader's facts (`facts`), not read again.
//
//   ExeWrappers.finish(hits) → the list a program shows: one hit per kind,
//     installers and self-extractors first. A name never drops another:
//     a wrapper and a toolchain (an installer's Delphi stub, a Go program
//     with an archive appended) are both said.
//
//   ExeWrappers.headers(bytes, format) → the view `identify` reads: the
//     sections, the entry point, where the image ends, from the headers
//     alone (every field checked against the bytes; at most MAX_SECTIONS).
//
// The rule that decides identification: a signature is not a wrapper.
// Programs that are archive tools carry the signatures of NSIS, 7z, RAR and
// CAB as data. A kind is named only when its structure agrees: its marker
// where the kind's own stub or loader reads it (the overlay's start, a
// named section, a resource, the trailer, the entry point's section, a
// fixed place in the headers), and at least one field of its header
// checked against the file — an offset or a size that lands on what it
// should (the end of the payload, the next header, the version string), a
// CRC where the format has one. A field that does not land names nothing:
// there is no "named but broken". A kind whose mark is only a few bytes
// (Setup Factory's signature, Advanced Installer's footer) is not named.
//
// Every search is bounded by the range it is given. A marker is looked for
// in one pass over the stretch the ranges it may sit in span, at most
// MAX_HITS occurrences in all, so identification is linear in the file
// whatever the section table says; it polls the abort signal like any
// long loop. A section walk is skipped in bounded mode.
//
// Identification unpacks nothing and claims no bytes: what the program
// carries is listed as it is without it. Each hit says where its payload
// is and whether a reader unpacked it; ExeContents (src/exe-contents.js)
// writes the hits on `findings.exeInfo.wrappers` and an "analysis
// incomplete" row (info: naming never moves a tier) for each payload no
// reader unpacked.
//
// Depends on util/bytes.js; uses Codecs.crc32 and SevenZRenderer when they
// are loaded.
// ════════════════════════════════════════════════════════════════════════════

const ExeWrappers = (() => {
  const MAX_SECTIONS = 1024;
  // Occurrences of a marker looked at in all, per kind.
  const MAX_HITS = 64;
  // Blocks of an NSIS payload walked to find a stored archive.
  const NSIS_BLOCKS = 4096;
  // A 7-Zip SFX stub reads its configuration block from the file's first
  // byte, in 4 KiB reads, and stops once it has passed its first MiB
  // (7-Zip's SFX setup, ReadDataString; `sfxConfig` below).
  const SFX_CONFIG_END = 1024 * 1024;
  const SFX_CONFIG_BUF = 4096;
  // A 7-Zip SFX stub opens the first 7z start header whose CRC holds that
  // starts at most this far into the file (measured with 7-Zip 26's console
  // SFX: an archive at byte 8,388,608 opens, one at the next byte does not).
  const SFX_ARCHIVE_MAX = 8 * 1024 * 1024;
  const SEVENZ_SIG = new Uint8Array([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00]);
  const SFX_START = ';!@Install@!UTF-8!';
  const SFX_END = ';!@InstallEnd@!';
  // A 7z archive's next header is checked (its CRC) up to this size.
  const SEVENZ_NEXT_MAX = 64 * 1024 * 1024;
  // Window of a stub searched for its version text.
  const STUB_WINDOW = 128 * 1024;
  // Names of a 7z file list looked at for an Electron app.
  const SEVENZ_NAMES = 4096;

  const KINDS = Object.freeze({
    'nsis': ['installer', 'NSIS installer'],
    'inno': ['installer', 'Inno Setup installer'],
    'wix-burn': ['installer', 'WiX Burn bundle'],
    'installshield': ['installer', 'InstallShield setup'],
    'squirrel': ['installer', 'Squirrel installer'],
    'qt-ifw': ['installer', 'Qt Installer Framework installer'],
    '7z-sfx': ['sfx', '7-Zip self-extracting archive'],
    'rar-sfx': ['sfx', 'RAR self-extracting archive'],
    'zip-sfx': ['sfx', 'ZIP self-extracting archive'],
    'cab-sfx': ['sfx', 'cabinet self-extracting archive'],
    'iexpress': ['sfx', 'IExpress package'],
    'makeself': ['sfx', 'makeself archive'],
    'upx': ['packer', 'UPX-packed program'],
    'mpress': ['packer', 'MPRESS-packed program'],
    'aspack': ['packer', 'ASPack-packed program'],
    'pecompact': ['packer', 'PECompact-packed program'],
    'themida': ['packer', 'Themida / WinLicense-protected program'],
    'vmprotect': ['packer', 'VMProtect-protected program'],
    'enigma': ['packer', 'Enigma Protector-protected program'],
    'obsidium': ['packer', 'Obsidium-protected program'],
    'petite': ['packer', 'Petite-packed program'],
    'fsg': ['packer', 'FSG-packed program'],
    'mew': ['packer', 'MEW-packed program'],
    'nspack': ['packer', 'NsPack-packed program'],
    'electron': ['bundle', 'Electron app'],
    'node-pkg': ['bundle', 'Node.js program packed with pkg'],
    'bun': ['bundle', 'Bun single-file program'],
    'deno': ['bundle', 'Deno compiled program'],
    'node-sea': ['bundle', 'Node.js single executable application'],
    'nexe': ['bundle', 'Node.js program packed with nexe'],
    'pyinstaller': ['bundle', 'PyInstaller program'],
    'py2exe': ['bundle', 'py2exe program'],
    'nuitka': ['bundle', 'Nuitka program'],
    'appimage': ['bundle', 'AppImage'],
    'dotnet-bundle': ['bundle', '.NET single-file bundle'],
    'autoit': ['compiled-script', 'compiled AutoIt script'],
    'autohotkey': ['compiled-script', 'compiled AutoHotkey script'],
    'go': ['toolchain', 'Go program'],
    'rust': ['toolchain', 'Rust program'],
    'dotnet': ['toolchain', '.NET program'],
    'delphi': ['toolchain', 'Delphi or C++Builder program'],
    'vb6': ['toolchain', 'Visual Basic 6 program'],
  });

  // Section names packers and other tools give a PE's sections. The label
  // is what the PE view and its rating say of the name (a name alone, as
  // before); `kind` the packer that structure checks look for, null where
  // the name names no packer Loupe identifies.
  const SECTION_NAMES = Object.freeze({
    'UPX0': 'UPX Packer', 'UPX1': 'UPX Packer', 'UPX2': 'UPX Packer',
    '.aspack': 'ASPack', '.adata': 'ASPack', 'ASPack': 'ASPack',
    '.nsp0': 'NsPack', '.nsp1': 'NsPack', '.nsp2': 'NsPack',
    '.themida': 'Themida', '.Themida': 'Themida',
    '.vmp0': 'VMProtect', '.vmp1': 'VMProtect', '.vmp2': 'VMProtect',
    '.petite': 'Petite', '.pec2': 'PECompact', 'PEC2': 'PECompact',
    '.MPRESS1': 'MPRESS', '.MPRESS2': 'MPRESS',
    '.enigma1': 'Enigma Protector', '.enigma2': 'Enigma Protector',
    '.perplex': 'Perplex PE-Protector',
    '.rmnet': 'Ramnit virus', '.rsrc1': 'Possibly packed/patched',
  });

  // ── Reading ─────────────────────────────────────────────────────────────
  const u8 = (b, p) => (p >= 0 && p < b.length ? b[p] : -1);
  const u16 = (b, p) => (p >= 0 && p + 2 <= b.length ? b[p] | (b[p + 1] << 8) : -1);
  const u32 = (b, p) => (p >= 0 && p + 4 <= b.length ? (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0 : -1);
  const u16be = (b, p) => (p >= 0 && p + 2 <= b.length ? (b[p] << 8) | b[p + 1] : -1);
  const u32be = (b, p) => (p >= 0 && p + 4 <= b.length ? ((b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3]) >>> 0 : -1);
  // A u64 as a Number when it fits in 2^53; -1 past the bytes, Infinity
  // when it does not fit.
  const u64 = (b, p) => {
    const lo = u32(b, p), hi = u32(b, p + 4);
    if (lo < 0 || hi < 0) return -1;
    return hi >= 0x200000 ? Infinity : hi * 0x100000000 + lo;
  };
  const u64be = (b, p) => {
    const hi = u32be(b, p), lo = u32be(b, p + 4);
    if (lo < 0 || hi < 0) return -1;
    return hi >= 0x200000 ? Infinity : hi * 0x100000000 + lo;
  };
  const at = (b, p, s) => {
    if (p < 0 || p + s.length > b.length) return false;
    for (let i = 0; i < s.length; i++) if (b[p + i] !== (typeof s === 'string' ? s.charCodeAt(i) : s[i])) return false;
    return true;
  };
  // Bytes with `null` for any byte.
  const match = (b, p, pat) => {
    if (p < 0 || p + pat.length > b.length) return false;
    for (let i = 0; i < pat.length; i++) if (pat[i] !== null && b[p + i] !== pat[i]) return false;
    return true;
  };
  // ASCII text from p, at most n bytes, to the first NUL / control byte.
  const ascii = (b, p, n) => {
    let s = '';
    for (let i = p; i < Math.min(b.length, p + n); i++) {
      const c = b[i];
      if (c < 0x20 || c > 0x7E) break;
      s += String.fromCharCode(c);
    }
    return s;
  };
  const indexOf = (b, needle, from, to) => (typeof LoupeBytes !== 'undefined' ? LoupeBytes.indexOf(b, needle, from, to) : -1);
  let crcTable = null;
  function crc32(b, s, e) {
    if (typeof Codecs !== 'undefined' && Codecs.crc32) return Codecs.crc32(b, s, e) >>> 0;
    if (!crcTable) {
      crcTable = new Uint32Array(256);
      for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; crcTable[n] = c >>> 0; }
    }
    let c = 0xFFFFFFFF;
    for (let i = s; i < e; i++) c = crcTable[(c ^ b[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }
  const fmt = (n) => Number(n).toLocaleString('en-US');
  // The abort signal, polled like any long loop's (constants.js).
  const poll = () => { if (typeof throwIfAborted === 'function') throwIfAborted(); };

  // ── The view: sections, entry point, image end ─────────────────────────
  // { format, size, sections: [{ name, seg, off, size, va, vsize, exec,
  //   write, data }], entry: { va, off, section } | null, imageEnd,
  //   overlay: start | null, cert: [start, end] | null, leaves: [],
  //   ident: {..} }. Every offset is in the file and every size inside it.
  function headers(bytes, format) {
    try {
      if (format === 'pe') return peHeaders(bytes);
      if (format === 'elf') return elfHeaders(bytes);
      if (format === 'macho') return machoHeaders(bytes);
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
    }
    return null;
  }

  function view(format, size) {
    return { format, size, sections: [], entry: null, imageEnd: 0, overlay: null, afterSymbols: 0, cert: null, leaves: [], ident: {} };
  }
  // Where a payload appended to the program starts: where the image ends,
  // or past the COFF symbol table there.
  const starts = (v) => (v.overlay === null ? [] : v.afterSymbols > v.overlay && v.afterSymbols < v.size ? [v.overlay, v.afterSymbols] : [v.overlay]);
  const startLabel = (v, p) => (p === v.overlay ? 'the start of the bytes past the image' : 'where the COFF symbol table past the image ends');
  // A section's file range, clipped to the file.
  function clip(v, off, size) {
    if (!(off >= 0) || off >= v.size || !(size > 0)) return [off >= 0 ? Math.min(off, v.size) : 0, 0];
    return [off, Math.min(size, v.size - off)];
  }

  function peHeaders(b) {
    if (u16(b, 0) !== 0x5A4D) return null;
    const lfa = u32(b, 0x3C);
    if (!(lfa > 0) || !at(b, lfa, 'PE\0\0')) return null;
    const v = view('pe', b.length);
    const coff = lfa + 4;
    v.ident.machine = u16(b, coff);
    const nsec = u16(b, coff + 2);
    const optSize = u16(b, coff + 16);
    v.ident.characteristics = u16(b, coff + 18);
    const opt = coff + 20;
    const magic = u16(b, opt);
    if (magic !== 0x10B && magic !== 0x20B) return null;
    v.ident.pe64 = magic === 0x20B;
    const entryRva = u32(b, opt + 16);
    const fa = u32(b, opt + 36);
    const ddOff = opt + (magic === 0x20B ? 112 : 96);
    const ndd = u32(b, ddOff - 4);
    if (ndd > 4 && ddOff + 8 * 5 <= opt + optSize) {
      const co = u32(b, ddOff + 32), cs = u32(b, ddOff + 36);
      if (co > 0 && cs > 0) v.cert = [co, Math.min(b.length, co + cs)];
    }
    if (ndd > 14 && ddOff + 8 * 15 <= opt + optSize) {
      v.ident.clr = u32(b, ddOff + 8 * 14) > 0 && u32(b, ddOff + 8 * 14 + 4) > 0;
    }
    const sh = opt + optSize;
    for (let i = 0; i < Math.min(nsec, MAX_SECTIONS); i++) {
      const p = sh + 40 * i;
      if (p + 40 > b.length) break;
      let name = '';
      for (let k = 0; k < 8 && b[p + k]; k++) name += String.fromCharCode(b[p + k]);
      const vsize = u32(b, p + 8), va = u32(b, p + 12), rsize = u32(b, p + 16), roff = u32(b, p + 20), ch = u32(b, p + 36);
      const start = fa >= 0x200 ? (roff & ~0x1FF) >>> 0 : roff;
      const [off, size] = clip(v, start, rsize);
      v.sections.push({ name, seg: null, off, size, rawSize: rsize, rawOff: roff, va, vsize, exec: !!(ch & 0x20000000), write: !!(ch & 0x80000000), data: !!(ch & 0x40), chars: ch });
      if (rsize > 0) v.imageEnd = Math.max(v.imageEnd, roff + rsize);
    }
    v.entry = entryOf(v, entryRva, (s) => [s.va, s.va + Math.max(s.vsize, s.rawSize)]);
    if (v.imageEnd > 0 && v.imageEnd < b.length) v.overlay = v.imageEnd;
    // A COFF symbol table where the image ends (MinGW leaves one): what
    // follows it and its string table is where an appended payload starts.
    const symPtr = u32(b, coff + 8), nsym = u32(b, coff + 12);
    if (v.overlay !== null && symPtr === v.overlay && nsym > 0 && nsym < 0x1000000) {
      const strs = symPtr + 18 * nsym;
      const strSize = u32(b, strs);
      if (strSize >= 4 && strs + strSize <= b.length) v.afterSymbols = strs + strSize;
    }
    return v;
  }

  // The section holding address `va` and the file offset there.
  function entryOf(v, va, range) {
    if (!(va > 0)) return null;
    for (const s of v.sections) {
      const [lo, hi] = range(s);
      if (va >= lo && va < hi) {
        const d = va - lo;
        return { va, off: s.size > 0 && d < s.size ? s.off + d : -1, section: s };
      }
    }
    return { va, off: -1, section: null };
  }

  function elfHeaders(b) {
    if (!at(b, 0, '\x7fELF')) return null;
    const v = view('elf', b.length);
    const cls = b[4], data = b[5];
    if ((cls !== 1 && cls !== 2) || (data !== 1 && data !== 2)) return null;
    const be = data === 2, is64 = cls === 2;
    const r16 = be ? u16be : u16, r32 = be ? u32be : u32, r64 = be ? u64be : u64;
    const ra = is64 ? r64 : r32;
    v.ident.is64 = is64; v.ident.be = be;
    v.ident.pad = [b[8], b[9], b[10]];
    const entry = ra(b, 24);
    const phoff = is64 ? r64(b, 32) : r32(b, 28);
    const shoff = is64 ? r64(b, 40) : r32(b, 32);
    const hb = is64 ? 52 : 40;
    const phentsize = r16(b, hb + 2), phnum = r16(b, hb + 4), shentsize = r16(b, hb + 6), shnum = r16(b, hb + 8), shstrndx = r16(b, hb + 10);
    v.ident.phoff = phoff; v.ident.phnum = phnum; v.ident.phentsize = phentsize;
    const segs = [];
    if (phoff > 0 && phentsize >= (is64 ? 56 : 32)) {
      for (let i = 0; i < Math.min(phnum, 256); i++) {
        const p = phoff + i * phentsize;
        if (p + phentsize > b.length) break;
        const type = r32(b, p);
        const off = is64 ? r64(b, p + 8) : r32(b, p + 4);
        const va = is64 ? r64(b, p + 16) : r32(b, p + 8);
        const filesz = is64 ? r64(b, p + 32) : r32(b, p + 16);
        const flags = is64 ? r32(b, p + 4) : r32(b, p + 24);
        segs.push({ type, off, va, filesz, flags });
      }
    }
    v.segments = segs;
    let end = 0;
    if (shoff > 0 && shentsize >= (is64 ? 64 : 40) && shnum > 0) {
      const strHdr = shoff + shstrndx * shentsize;
      const strOff = shstrndx < shnum ? (is64 ? r64(b, strHdr + 24) : r32(b, strHdr + 16)) : -1;
      const strSize = shstrndx < shnum ? (is64 ? r64(b, strHdr + 32) : r32(b, strHdr + 20)) : -1;
      for (let i = 0; i < Math.min(shnum, 256); i++) {
        const p = shoff + i * shentsize;
        if (p + shentsize > b.length) break;
        const nameIdx = r32(b, p), type = r32(b, p + 4);
        const flags = is64 ? r64(b, p + 8) : r32(b, p + 8);
        const addr = is64 ? r64(b, p + 16) : r32(b, p + 12);
        const off = is64 ? r64(b, p + 24) : r32(b, p + 16);
        const size = is64 ? r64(b, p + 32) : r32(b, p + 20);
        let name = '';
        if (strOff > 0 && nameIdx < strSize) for (let k = strOff + nameIdx; k < Math.min(b.length, strOff + strSize, strOff + nameIdx + 64) && b[k]; k++) name += String.fromCharCode(b[k]);
        const nobits = type === 8;
        const [o, s] = nobits ? [0, 0] : clip(v, off, size);
        v.sections.push({ name, seg: null, off: o, size: s, va: addr, vsize: size, exec: !!(flags & 4), write: !!(flags & 1), data: !(flags & 4) && !!(flags & 2), type });
        if (!nobits && size > 0 && off >= 0 && Number.isFinite(off + size)) end = Math.max(end, off + size);
      }
      if (Number.isFinite(shoff + shnum * shentsize)) end = Math.max(end, shoff + shnum * shentsize);
    }
    if (end === 0) for (const s of segs) if (s.filesz > 0 && Number.isFinite(s.off + s.filesz)) end = Math.max(end, s.off + s.filesz);
    v.imageEnd = end;
    if (end > 0 && end < b.length) v.overlay = end;
    // The entry point through the loadable segments.
    if (entry > 0) {
      const seg = segs.find(s => s.type === 1 && entry >= s.va && entry < s.va + s.filesz);
      v.entry = { va: entry, off: seg ? Math.min(b.length, seg.off + (entry - seg.va)) : -1, section: v.sections.find(s => s.exec && entry >= s.va && entry < s.va + s.vsize) || null };
    }
    return v;
  }

  const MACHO_MAGIC = { 0xFEEDFACE: [false, false], 0xFEEDFACF: [false, true], 0xCEFAEDFE: [true, false], 0xCFFAEDFE: [true, true] };
  function machoHeaders(b, base) {
    let o = base || 0;
    if (!base && u32be(b, 0) === 0xCAFEBABE) {
      // Universal: the slice the analyser reads (the first x86-64 or
      // arm64 one, else the first).
      const n = u32be(b, 4);
      if (!(n > 0 && n < 64)) return null;
      let pick = -1, first = -1;
      for (let i = 0; i < n; i++) {
        const cpu = u32be(b, 8 + 20 * i), off = u32be(b, 16 + 20 * i);
        if (off < 0) break;
        if (first < 0) first = off;
        if (cpu === 0x01000007 || cpu === 0x0100000C) { pick = off; break; }
      }
      if (pick < 0) pick = first;
      if (!(pick > 0)) return null;
      return machoHeaders(b, pick);
    }
    const m = MACHO_MAGIC[u32(b, o)];
    if (!m) return null;
    const [be, is64] = m;
    const r32 = be ? u32be : u32, r64 = be ? u64be : u64;
    const v = view('macho', b.length);
    v.ident.base = o;
    const ncmds = r32(b, o + 16), sizeofcmds = r32(b, o + 20);
    const hdr = is64 ? 32 : 28;
    let p = o + hdr;
    const cmdEnd = Math.min(b.length, o + hdr + sizeofcmds);
    v.ident.cmdEnd = cmdEnd;
    let entryOff = -1;
    for (let i = 0; i < Math.min(ncmds, 512); i++) {
      if (p + 8 > cmdEnd) break;
      const cmd = r32(b, p), size = r32(b, p + 4);
      if (size < 8 || p + size > cmdEnd) break;
      if (cmd === 0x19 || cmd === 0x01) {
        const w = cmd === 0x19;
        let seg = '';
        for (let k = 0; k < 16 && b[p + 8 + k]; k++) seg += String.fromCharCode(b[p + 8 + k]);
        const fileoff = w ? r64(b, p + 40) : r32(b, p + 32), filesize = w ? r64(b, p + 48) : r32(b, p + 36);
        const maxprot = r32(b, p + (w ? 56 : 40));
        const nsects = r32(b, p + (w ? 64 : 48));
        if (filesize > 0 && Number.isFinite(fileoff + filesize)) v.imageEnd = Math.max(v.imageEnd, o + fileoff + filesize);
        const sz = w ? 80 : 68;
        let q = p + (w ? 72 : 56);
        for (let k = 0; k < Math.min(nsects, 256) && q + sz <= p + size; k++, q += sz) {
          let name = '';
          for (let j = 0; j < 16 && b[q + j]; j++) name += String.fromCharCode(b[q + j]);
          const ssize = w ? r64(b, q + 40) : r32(b, q + 36);
          const soff = r32(b, q + (w ? 48 : 40));
          const flags = r32(b, q + (w ? 64 : 56));
          const zerofill = (flags & 0xFF) === 1 || (flags & 0xFF) === 0x0C;
          const [off, s] = zerofill || !(soff > 0) ? [0, 0] : clip(v, o + soff, ssize);
          v.sections.push({ name, seg, off, size: s, va: 0, vsize: ssize, exec: !!(flags & 0x80000400) || !!(maxprot & 4) && name === '__text', write: seg === '__DATA', data: !(flags & 0x80000400) && name !== '__text' && (seg === '__TEXT' || seg === '__DATA_CONST' || seg === '__DATA' || seg === '__RODATA'), type: flags & 0xFF });
        }
      } else if (cmd === 0x80000028) {
        const e = r64(b, p + 8);
        if (e >= 0 && Number.isFinite(e)) entryOff = o + e;
      }
      p += size;
    }
    if (entryOff >= 0 && entryOff < b.length) v.entry = { va: 0, off: entryOff, section: v.sections.find(s => s.size > 0 && entryOff >= s.off && entryOff < s.off + s.size) || null };
    if (v.imageEnd > 0 && v.imageEnd < b.length && !base) v.overlay = v.imageEnd;
    return v;
  }

  // The view from the analyser's parse: its resources and its own end of
  // image; the sections and the entry point as read here.
  function viewFrom(bytes, parsed, format, ctx) {
    let v = null;
    if (format === 'macho' && parsed && parsed.baseOffset > 0) v = machoHeaders(bytes, parsed.baseOffset);
    else v = headers(bytes, format);
    if (!v) return null;
    if (ctx && Array.isArray(ctx.overlay) && ctx.overlay[0] > 0 && ctx.overlay[0] < bytes.length) v.overlay = ctx.overlay[0];
    else if (ctx && ctx.overlay === null) v.overlay = null;
    if (format === 'pe' && parsed && parsed.resources) {
      const r = parsed.resources;
      v.leaves = [].concat(Array.isArray(r.leaves) ? r.leaves : [], Array.isArray(r.big) ? r.big : [])
        .filter(L => L && L.size > 0 && L.fileOffset >= 0 && L.fileOffset + L.size <= bytes.length);
    }
    return v;
  }

  // ── Helpers for the kinds ───────────────────────────────────────────────
  function hit(kind, o) {
    const k = KINDS[kind];
    return Object.assign({
      kind, family: k[0], label: k[1], version: null, evidence: [], payload: null,
      unpacked: null, why: null, facts: null, info: [],
    }, o || {});
  }
  // Where the bytes past the image end: before the certificate table that
  // follows them, or the file's end.
  function overlayEnd(v) {
    if (v.cert && v.overlay !== null && v.cert[0] >= v.overlay && v.cert[1] >= v.size - 8) return v.cert[0];
    return v.size;
  }
  const sectionNamed = (v, name) => v.sections.find(s => s.name === name) || null;
  const leafNamed = (v, type, name) => v.leaves.find(L => (typeof type === 'number' ? !L.typeIsNamed && L.typeId === type : L.typeIsNamed && String(L.typeName).toUpperCase() === type)
    && (typeof name === 'number' ? !L.nameStr && L.nameId === name : String(L.nameStr || '').toUpperCase() === name)) || null;
  const leafWhere = (L) => 'resource ' + (L.typeIsNamed ? L.typeName : L.typeId === 10 ? 'RCDATA' : 'type ' + L.typeId) + '/' + (L.nameStr || L.nameId);
  // Read-only data sections (where a toolchain keeps its strings), or all
  // sections without code, as the stretches of the file they cover, in
  // file order: ranges that overlap or touch are joined (named by their
  // first section).
  function dataSections(v, anyData) {
    const list = v.sections.filter(s => s.size > 0 && !s.exec && (anyData || !s.write))
      .map(s => ({ name: s.name, seg: s.seg, off: s.off, end: s.off + s.size }))
      .sort((a, b) => a.off - b.off || b.end - a.end);
    const out = [];
    for (const s of list) {
      const last = out[out.length - 1];
      if (last && s.off <= last.off + last.size) { last.size = Math.max(last.size, s.end - last.off); continue; }
      out.push({ name: s.name, seg: s.seg, off: s.off, size: s.end - s.off });
    }
    return out;
  }
  // The first place `needle` sits wholly inside one of `ranges` (from
  // dataSections) where `test(i, range)` gives a hit: one pass over the
  // stretch the ranges span, at most MAX_HITS occurrences looked at in all,
  // so the cost is the file's length whatever the section count.
  function find(b, ranges, needle, test) {
    if (!ranges.length) return null;
    const last = ranges[ranges.length - 1];
    const hi = last.off + last.size;
    let from = ranges[0].off;
    for (let n = 0; n < MAX_HITS; n++) {
      poll();
      const i = indexOf(b, needle, from, hi);
      if (i < 0) return null;
      from = i + 1;
      // The range holding i (ranges are sorted and apart).
      let lo = 0, up = ranges.length;
      while (lo < up) { const mid = (lo + up) >> 1; if (ranges[mid].off + ranges[mid].size <= i) lo = mid + 1; else up = mid; }
      const r = ranges[lo];
      if (!r || i < r.off || i + needle.length > r.off + r.size) continue;
      const h = test(i, r);
      if (h) return h;
    }
    return null;
  }

  // A cabinet's header at `p` whose cabinet lies inside [p, limit) and
  // whose first folder's data starts inside it: { size, folders, files,
  // methods }, or null.
  function cab(b, p, limit) {
    if (!at(b, p, 'MSCF') || u32(b, p + 4) !== 0) return null;
    const size = u32(b, p + 8), coffFiles = u32(b, p + 16);
    const minor = u8(b, p + 24), major = u8(b, p + 25);
    const nf = u16(b, p + 26), files = u16(b, p + 28), flags = u16(b, p + 30);
    if (major !== 1 || minor !== 3 || !(size >= 36) || !(nf >= 1) || !(files >= 1) || !(coffFiles >= 36 && coffFiles < size)) return null;
    if (p + size > limit) return null;
    let f = p + 36;
    let cfFolderExtra = 0;
    if (flags & 4) {
      const cbHdr = u16(b, p + 36), cbFolder = u8(b, p + 38);
      if (cbHdr < 0 || cbFolder < 0) return null;
      f += 4 + cbHdr;
      cfFolderExtra = cbFolder;
    }
    // The first folder's data (coffCabStart) inside the cabinet.
    const start0 = u32(b, f);
    if (f + 8 > p + size || !(start0 >= 36 && start0 < size)) return null;
    const methods = [];
    for (let i = 0; i < Math.min(nf, 64); i++) {
      const q = f + i * (8 + cfFolderExtra);
      if (q + 8 > p + size) break;
      const t = u16(b, q + 6);
      const m = t & 0xF;
      const name = m === 0 ? 'stored' : m === 1 ? 'MSZIP' : m === 2 ? 'Quantum' : m === 3 ? 'LZX:' + ((t >> 8) & 0x1F) : 'method ' + m;
      if (!methods.includes(name)) methods.push(name);
    }
    return { size, folders: nf, files, methods };
  }

  // A 7z start header at `p` whose CRC holds and whose next header lies
  // before `limit` (the file's end by default) with its own CRC holding:
  // { size } (the archive's extent by its start header) or null.
  function sevenZ(b, p, limit) {
    if (!at(b, p, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) || b[p + 6] !== 0) return null;
    if (p + 32 > b.length || crc32(b, p + 12, p + 32) !== u32(b, p + 8)) return null;
    const off = u64(b, p + 12), size = u64(b, p + 20);
    if (!(off >= 0) || !(size >= 0) || !Number.isFinite(off + size) || size > SEVENZ_NEXT_MAX) return null;
    const total = 32 + off + size;
    if (p + total > Math.min(b.length, limit === undefined ? b.length : limit)) return null;
    if (crc32(b, p + 32 + off, p + total) !== u32(b, p + 28)) return null;
    return { size: total, version: '0.' + b[p + 7] };
  }

  // A RAR archive at `p`: RAR5 with its main header's CRC, RAR4 with its
  // main header's CRC16. { version } or null.
  function rar(b, p) {
    if (at(b, p, 'Rar!\x1a\x07\x01\x00')) {
      const q = p + 8;
      const crc = u32(b, q);
      // The header size: a vint of at most 3 bytes, then the header.
      let size = 0, n = 0, shift = 0;
      for (; n < 3; n++) {
        const c = u8(b, q + 4 + n);
        if (c < 0) return null;
        size += (c & 0x7F) * Math.pow(2, shift); shift += 7;
        if (!(c & 0x80)) break;
      }
      if (n === 3 || size < 2 || size > 1 << 20) return null;
      const end = q + 4 + n + 1 + size;
      if (end > b.length || crc32(b, q + 4, end) !== crc) return null;
      if (u8(b, q + 4 + n + 1) !== 1) return null;   // main archive header
      // The header after it (a file, a service header, the end) lands
      // where the main header ends, its CRC holding.
      if (!rar5Block(b, end)) return null;
      return { version: 'RAR5' };
    }
    if (at(b, p, 'Rar!\x1a\x07\x00')) {
      const q = p + 7;
      if (u8(b, q + 2) !== 0x73) return null;
      const hs = u16(b, q + 5);
      if (!(hs >= 13) || q + hs > b.length) return null;
      if ((crc32(b, q + 2, q + hs) & 0xFFFF) !== u16(b, q)) return null;
      // The block after it, its CRC16 holding.
      const r = q + hs, ns = u16(b, r + 5), t = u8(b, r + 2);
      if (!(ns >= 7) || r + ns > b.length || !(t >= 0x72 && t <= 0x7B)) return null;
      if ((crc32(b, r + 2, r + ns) & 0xFFFF) !== u16(b, r)) return null;
      return { version: 'RAR 1.5–4.x' };
    }
    return null;
  }
  // A RAR5 block header at `q` whose CRC holds.
  function rar5Block(b, q) {
    const crc = u32(b, q);
    let size = 0, n = 0, shift = 0;
    for (; n < 3; n++) {
      const c = u8(b, q + 4 + n);
      if (c < 0) return false;
      size += (c & 0x7F) * Math.pow(2, shift); shift += 7;
      if (!(c & 0x80)) break;
    }
    if (n === 3 || size < 2 || size > 1 << 21) return false;
    const end = q + 4 + n + 1 + size;
    return end <= b.length && crc32(b, q + 4, end) === crc;
  }

  // A ZIP that starts at `p` and whose end record, in the last 64 KiB of
  // [p, end), puts its central directory inside it. { size, entries } or
  // null.
  function zipAt(b, p, end) {
    if (!at(b, p, 'PK\x03\x04')) return null;
    const lo = Math.max(p + 30, end - 22 - 0xFFFF);
    for (let q = end - 22; q >= lo; q--) {
      if (b[q] !== 0x50 || !at(b, q, 'PK\x05\x06')) continue;
      const n = u16(b, q + 10), cdSize = u32(b, q + 12), cdOff = u32(b, q + 16), cl = u16(b, q + 22 - 2);
      if (q + 22 + cl !== end && q + 22 + cl > end) continue;
      // Offsets from the file's start (a self-extractor's are adjusted) or
      // from the archive's.
      for (const base of [0, p]) {
        const cd = base + cdOff;
        if (cd >= p && cd + cdSize <= q && at(b, cd, 'PK\x01\x02')) return { size: q + 22 + cl - p, entries: n, base };
      }
      return null;
    }
    return null;
  }

  // ── Installers ──────────────────────────────────────────────────────────

  // NSIS: the firstheader (flags, 0xDEADBEEF, "NullsoftInst", the header's
  // length, the length of all it heads, itself and the CRC included) where
  // the stub looks for it: at the overlay's start, then at every 512-byte
  // boundary past it to the end of the file (the stub reads the file in
  // 512-byte blocks); what it heads must end inside the file. The first
  // candidate whose fields agree is the installer. One 4-byte comparison
  // per 512 bytes, in one pass, also in bounded mode (the file is in
  // memory already, and no section is walked).
  function nsis(b, v, ctx) {
    if (v.overlay === null) return null;
    const al = Math.ceil(v.overlay / 512) * 512;
    for (let fh = v.overlay, n = 0; fh + 28 <= v.size; fh = fh < al ? al : fh + 512, n++) {
      if ((n & 4095) === 0) poll();
      if (u32(b, fh + 4) !== 0xDEADBEEF || !at(b, fh + 8, 'NullsoftInst')) continue;
      const flags = u32(b, fh), hlen = u32(b, fh + 20), total = u32(b, fh + 24);
      if (flags & ~0xF) continue;
      if (!(hlen > 0) || !(total >= 32) || fh + total > v.size) continue;
      const h = hit('nsis');
      h.evidence.push('firstheader at byte ' + fmt(fh) + ' (' + (fh === v.overlay ? 'the start of the bytes past the image' : 'a 512-byte boundary past the image') + '), heading ' + fmt(total) + ' bytes that end inside the file');
      if (flags & 1) h.evidence.push('an uninstaller (firstheader flag)');
      const m = nsisMethod(b, fh + 28, fh + total, hlen);
      h.payload = { offset: fh, size: total, method: m.method };
      // Version: the manifest NSIS writes ("Nullsoft Install System
      // vX.Y"), in the manifest resource only.
      const man = v.leaves.find(L => !L.typeIsNamed && L.typeId === 24);
      if (man) {
        const i = indexOf(b, 'Nullsoft Install System v', man.fileOffset, man.fileOffset + Math.min(man.size, 64 * 1024));
        if (i >= 0) {
          const s = ascii(b, i + 24, 24).match(/^v[0-9][0-9.]*[0-9]/);
          if (s) { h.version = s[0]; h.evidence.push('its manifest names Nullsoft Install System ' + s[0]); }
        }
      }
      if (m.sevenZ !== null && m.sevenZ !== undefined) {
        h.info.push(['Stored archive', '7z archive in the payload at byte ' + fmt(m.sevenZ.offset) + ' (' + fmt(m.sevenZ.size) + ' bytes)']);
        if (!ctx.bounded) {
          const e = electronIn7z(b, m.sevenZ.offset, m.sevenZ.size, ctx);
          if (e) h.inner = e;
        }
      }
      return h;
    }
    return null;
  }

  // How an NSIS payload is compressed, from its first bytes (as NSIS's
  // stub tells): solid LZMA (props 0x5D, or a filter flag then props),
  // solid bzip2 (a block's magic), else a block length (top bit:
  // compressed) followed by LZMA, bzip2 or deflate data. A non-solid
  // payload is walked block by block for a stored 7z archive (an
  // electron-builder installer carries its app so).
  function nsisMethod(b, p, end, hlen) {
    const lzmaProps = (q) => u8(b, q) === 0x5D && u8(b, q + 1) === 0 && u8(b, q + 2) === 0;
    const bz = (q) => at(b, q, [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]);
    if (lzmaProps(p)) return { method: 'LZMA (solid)', sevenZ: null };
    if ((u8(b, p) === 0 || u8(b, p) === 1) && lzmaProps(p + 1)) return { method: 'LZMA' + (b[p] ? ' + x86 filter' : '') + ' (solid)', sevenZ: null };
    if (bz(p)) return { method: 'bzip2 (solid)', sevenZ: null };
    const v0 = u32(b, p);
    if (v0 < 0) return { method: null, sevenZ: null };
    const len0 = v0 & 0x7FFFFFFF, comp0 = !!(v0 & 0x80000000);
    const nonSolid = comp0 ? p + 4 + len0 <= end : len0 === hlen && p + 4 + len0 <= end;
    if (!nonSolid) return { method: 'deflate (solid)', sevenZ: null };
    let method = 'stored';
    if (comp0) method = lzmaProps(p + 4) || ((u8(b, p + 4) <= 1) && lzmaProps(p + 5)) ? 'LZMA' : bz(p + 4) ? 'bzip2' : 'deflate';
    // The blocks: the header, then each file's data.
    let q = p, found = null;
    for (let i = 0; i < NSIS_BLOCKS && q + 4 <= end; i++) {
      if ((i & 255) === 0) poll();
      const w = u32(b, q), len = w & 0x7FFFFFFF;
      if (q + 4 + len > end) break;
      if (i > 0 && !(w & 0x80000000) && len >= 32) {
        const z = sevenZ(b, q + 4, q + 4 + len);
        if (z) { found = { offset: q + 4, size: z.size }; break; }
      }
      q += 4 + len;
    }
    return { method: method + ' (not solid)', sevenZ: found };
  }

  // An Electron app inside a 7z archive: its file list names
  // resources/app.asar. The list is read by the 7z reader, detached from
  // the load's archive budget (charged to its decode budget only), within
  // its own caps.
  function electronIn7z(b, off, size, ctx) {
    if (typeof SevenZRenderer === 'undefined' || typeof SevenZRenderer.names !== 'function') return null;
    let names = null;
    try { names = SevenZRenderer.names(b.subarray(off, off + size), { max: SEVENZ_NAMES, decodeBudget: ctx.decodeBudget || null }); } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      names = null; // loupe-allow:silent-catch — a file list that does not read names nothing; the payload is still named
    }
    if (!names) return null;
    const asar = names.find(n => /(^|[\\/])resources[\\/]app\.asar$/i.test(n));
    if (!asar) return null;
    const h = hit('electron');
    h.evidence.push('the 7z archive in its payload (byte ' + fmt(off) + ') lists ' + asar);
    h.payload = { offset: off, size, method: '7z archive inside the NSIS payload' };
    h.why = 'inside the NSIS payload, which Loupe does not unpack';
    h.unpacked = 'no';
    return h;
  }

  // Inno Setup: the loader's offset table, where the loader reads it: in
  // RCDATA 11111 (5.1.5 and later: "rDlPtS" and a fixed id, version 1 or
  // 2, its CRC), or (earlier) at the place the DOS header points at from
  // byte 0x30 ("Inno", the table's offset and its complement; "rDlPtS0N"
  // for 1.2.10 to 4.1.6, a CRC from 4.0.10). The setup data's version
  // string must sit where the table says and its sizes end in the file.
  const INNO_ID = [0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A];
  const INNO_ID2 = [0x6E, 0x53, 0x35, 0x57, 0x37, 0x64, 0x54, 0x83, 0xAA, 0x1B, 0x0F, 0x6A];
  // Before 5.1.5: the digit after "rDlPtS0" and the loader version it means.
  const INNO_OLD = { 0x32: [1, 2, 10], 0x34: [4, 0, 0], 0x35: [4, 0, 3], 0x36: [4, 0, 10], 0x37: [4, 1, 6] };
  const verGe = (a, x, y, z) => a[0] !== x ? a[0] > x : a[1] !== y ? a[1] > y : a[2] >= z;
  function innoTable(b, p, size) {
    if (at(b, p, INNO_ID) || at(b, p, INNO_ID2)) {
      if (p + 44 > size) return null;
      const ver = u32(b, p + 12);
      if (ver === 1 && crc32(b, p, p + 40) === u32(b, p + 40)) {
        return { ver: 'version 1', total: u32(b, p + 16), off0: u32(b, p + 32), off1: u32(b, p + 36), offExe: u32(b, p + 20), sizeExe: u32(b, p + 24), crcExe: u32(b, p + 28) };
      }
      if (ver === 2 && p + 64 <= size && crc32(b, p, p + 60) === u32(b, p + 60)) {
        return { ver: 'version 2', total: u64(b, p + 16), off0: u64(b, p + 40), off1: u64(b, p + 48), offExe: u64(b, p + 24), sizeExe: u32(b, p + 32), crcExe: u32(b, p + 36) };
      }
      return null;
    }
    if (!at(b, p, 'rDlPtS0') || !at(b, p + 8, [0x87, 0x65, 0x56, 0x78])) return null;
    const lv = Object.prototype.hasOwnProperty.call(INNO_OLD, b[p + 7]) ? INNO_OLD[b[p + 7]] : null;
    if (!lv) return null;
    let q = p + 12;
    const total = u32(b, q); q += 8;                 // the total size, the setup's own offset
    if (!verGe(lv, 4, 1, 6)) q += 4;                 // its compressed size
    q += 8;                                          // its size, its checksum
    if (!verGe(lv, 4, 0, 0)) q += 4;                 // the message's offset
    const off0 = u32(b, q), off1 = u32(b, q + 4);
    q += 8;
    if (q > size) return null;
    if (verGe(lv, 4, 0, 10) && (q + 4 > size || crc32(b, p, q) !== u32(b, q))) return null;
    return { ver: 'loader ' + lv.join('.'), total, off0, off1 };
  }
  function inno(b, v) {
    let t = null, where = null;
    const L = leafNamed(v, 10, 11111);
    if (L && L.size >= 44) { t = innoTable(b, L.fileOffset, L.fileOffset + L.size); where = 'in RCDATA 11111'; }
    if (!t && v.format === 'pe' && u32(b, 0x30) === 0x6F6E6E49) {
      const p = u32(b, 0x34);
      if (p > 0 && (p ^ u32(b, 0x38)) >>> 0 === 0xFFFFFFFF) { t = innoTable(b, p, v.size); where = 'where the DOS header points from byte 0x30'; }
    }
    if (!t) return null;
    // The setup data's header where the table says; the table's sizes in
    // the file.
    if (!(t.off0 > 0) || !(t.off0 + 64 <= v.size)) return null;
    if (!Number.isFinite(t.total) || t.total > v.size || (t.off1 > 0 && !(t.off1 < v.size))) return null;
    const m = ascii(b, t.off0, 80).match(/^(?:My )?Inno Setup(?: Extensions)? Setup Data \(([0-9][0-9.]*[0-9])\)( \([uU]\))?/);
    if (!m) return null;
    const h = hit('inno', { version: m[1] + (m[2] ? ' (Unicode)' : '') });
    // The table as the loader reads it, for the installer's reader
    // (src/renderers/inno-installer.js): where the setup data, the files
    // and the Setup program lie.
    h.loader = { ver: t.ver, total: t.total, off0: t.off0, off1: t.off1, offExe: t.offExe || 0, sizeExe: t.sizeExe || 0, crcExe: t.crcExe || 0 };
    h.evidence.push('the loader\'s offset table (' + t.ver + (t.ver.startsWith('version') ? ', its CRC holds' : '') + ') ' + where);
    h.evidence.push('"' + m[0] + '" at byte ' + fmt(t.off0) + ', where the table says');
    const start = Math.min(t.off0, t.off1 > 0 ? t.off1 : t.off0);
    const end = t.total > start ? t.total : v.size;
    let method = 'setup header compressed';
    if (t.off1 > 0 && at(b, t.off1, 'zlb\x1a')) {
      const q = t.off1 + 4;
      // The first chunk: LZMA2 (a dictionary byte, then a chunk that
      // resets dictionary and properties) or LZMA (properties, then a
      // dictionary size).
      if (u8(b, q) <= 40 && (u8(b, q + 1) & 0xE0) === 0xE0 && u8(b, q + 6) >= 0 && u8(b, q + 6) < 225) method += '; files in chunks (the first LZMA2)';
      else if (u8(b, q) >= 0 && u8(b, q) < 225 && u32(b, q + 1) >= 4096) method += '; files in chunks (the first LZMA)';
      else method += '; files in chunks';
    } else if (t.off1 === 0) {
      h.evidence.push('its files are in separate disk slices (no data in this file)');
    }
    h.payload = { offset: start, size: end - start, method };
    return h;
  }

  // WiX Burn: the .wixburn section (magic 0x00F14300, version, format 1
  // = cabinets, the containers' sizes), the UX container where the stub
  // ends.
  function burn(b, v) {
    const s = sectionNamed(v, '.wixburn');
    if (!s || s.size < 0x30) return null;
    const p = s.off;
    if (u32(b, p) !== 0x00F14300) return null;
    const ver = u32(b, p + 4), stub = u32(b, p + 24), format = u32(b, p + 40), n = u32(b, p + 44);
    if (!(ver >= 1 && ver <= 16) || format !== 1 || !(n >= 1 && n <= 256) || 48 + 4 * n > s.size) return null;
    let total = 0;
    const sizes = [];
    for (let i = 0; i < n; i++) { const z = u32(b, p + 48 + 4 * i); sizes.push(z); total += z; }
    // The stub ends where its UX container, a cabinet, starts; the
    // containers end inside the file.
    if (!(stub > 0) || stub + total > v.size) return null;
    const methods = [];
    let q = stub;
    for (let i = 0; i < n; i++) {
      const c = cab(b, q, q + sizes[i]);
      if (!c) { if (i === 0) return null; break; }
      methods.push((i === 0 ? 'UX' : 'attached ' + i) + ': ' + (c.methods.join(', ') || '?'));
      q += sizes[i];
    }
    const h = hit('wix-burn');
    let guid = '';
    for (let i = 0; i < 16; i++) guid += b[p + 8 + i].toString(16).padStart(2, '0');
    h.evidence.push('section .wixburn (format version ' + ver + ', ' + n + ' container' + (n === 1 ? '' : 's') + ', bundle id ' + guid + ')');
    h.evidence.push('its UX container, a cabinet, where its stub ends (byte ' + fmt(stub) + ')');
    h.payload = { offset: stub, size: total, method: 'cabinets (' + methods.join('; ') + ')' };
    h.cabMethods = methods;
    return h;
  }

  // InstallShield: "InstallShield" (before 2008) or "ISSetupStream" at
  // the start of the bytes past the image, a 46-byte header with the file
  // count, then the first file's record: its name, then its size, which
  // must end inside the bytes past the image.
  function installShield(b, v) {
    if (v.overlay === null) return null;
    const o = v.overlay, end = overlayEnd(v);
    const m = at(b, o, 'InstallShield\0') ? 'InstallShield' : at(b, o, 'ISSetupStream\0') ? 'ISSetupStream' : null;
    if (!m) return null;
    const files = u16(b, o + 14);
    if (!(files >= 1)) return null;
    const r = o + 46;
    let name = '', dataAt = -1, len = -1;
    if (m === 'InstallShield') {
      // name[260], flags, ?, size, ..., 312 bytes.
      name = ascii(b, r, 260);
      if (!name || b[r + name.length] !== 0) return null;
      len = u32(b, r + 268);
      dataAt = r + 312;
    } else {
      // name length (UTF-16 bytes), flags, 2 bytes, size, 8 bytes, a flag;
      // then the name.
      const nl = u32(b, r);
      if (!(nl >= 2 && nl <= 520) || nl & 1) return null;
      len = u32(b, r + 10);
      for (let k = 0; k < nl; k += 2) { const c = u16(b, r + 24 + k); if (c < 0x20 || c > 0x7E) { name = ''; break; } name += String.fromCharCode(c); }
      if (!name) return null;
      dataAt = r + 24 + nl;
    }
    if (!(len >= 0) || dataAt + len > end) return null;
    const h = hit('installshield', { version: m === 'ISSetupStream' ? '2008 or later (setup stream)' : 'before 2008' });
    h.evidence.push('"' + m + '" at the start of the bytes past the image, ' + fmt(files) + ' file' + (files === 1 ? '' : 's') + '; the first (' + name.slice(0, 64) + ', ' + fmt(len) + ' bytes) ends inside them');
    h.payload = { offset: o, size: end - o, method: 'InstallShield setup stream' };
    return h;
  }

  // Squirrel.Windows: its package (a ZIP whose end record closes the
  // resource) in resource DATA/131.
  function squirrel(b, v) {
    const L = leafNamed(v, 'DATA', 131);
    if (!L || !zipAt(b, L.fileOffset, L.fileOffset + L.size)) return null;
    const h = hit('squirrel');
    h.evidence.push('a ZIP in resource DATA/131, where Squirrel\'s Setup.exe keeps its package, its directory inside the resource');
    h.payload = { offset: L.fileOffset, size: L.size, method: 'ZIP (Update.exe and the .nupkg)' };
    h.listedAs = 'zip';
    return h;
  }

  // Qt Installer Framework: its magic cookie in the last eight bytes, the
  // marker before it (installer, uninstaller, updater, package manager)
  // and before that the size of what it appended, which must start past
  // the image.
  const QT_MARKERS = { 0x12023233: 'an installer', 0x12023234: 'an uninstaller', 0x12023235: 'an updater', 0x12023236: 'a package manager' };
  function qtIfw(b, v) {
    const end = overlayEnd(v);
    if (end < 32 || v.overlay === null) return null;
    const lo = u32(b, end - 8), hi = u32(b, end - 4);
    if (hi !== 0xC2630A1C || (lo !== 0x99D1D4B2 && lo !== 0x99D1D4B3)) return null;
    const marker = u64(b, end - 16), size = u64(b, end - 24);
    if (!Object.prototype.hasOwnProperty.call(QT_MARKERS, marker)) return null;
    if (!(size >= 32) || !(end - size >= v.overlay)) return null;
    const h = hit('qt-ifw');
    h.evidence.push('its magic cookie and marker (' + QT_MARKERS[marker] + ') in the last 16 bytes, the ' + fmt(size) + ' bytes it appended starting past the image');
    h.payload = { offset: end - size, size, method: 'Qt resources and archives (7z)' };
    return h;
  }

  // ── Self-extractors ─────────────────────────────────────────────────────

  // A 7-Zip self-extractor: the 7z archive its stub opens, and the
  // configuration block its stub reads, each found as the stub finds it.
  //   What names it: the first 7z start header whose CRC holds past the
  //   image's end, within SFX_ARCHIVE_MAX of the file's start, its next
  //   header lying in the file with its CRC holding (`namedAt`). A 7z
  //   inside the image alone names nothing: archive tools carry 7z
  //   signatures as data.
  //   The archive the stub opens (`payload`): 7-Zip's SFX opens the first
  //   7z start header whose CRC holds from the file's first byte, wherever
  //   it lies (in the image's padding, a resource, a section: measured
  //   with 7-Zip 26's console SFX), and opens nothing when that archive's
  //   file list does not read. So once the program is named, the image is
  //   searched too: a start header there, before the one that named it,
  //   is the payload (the one past the image is then a file inside it,
  //   listed where it lies).
  //   The configuration block: `sfxConfig`. Its state never decides the
  //   name (a stub that refuses its block still carries the archive).
  // The searches together are one pass over at most SFX_ARCHIVE_MAX bytes
  // (the image's only once the bytes past it named the program); each
  // signature found costs a CRC of 20 bytes.
  function sevenZSfx(b, v) {
    if (v.overlay === null || v.overlay === undefined) return null;
    const hi = Math.min(v.size, SFX_ARCHIVE_MAX + SEVENZ_SIG.length);
    // The first start header whose CRC holds, starting in [from, to - 7].
    const first = (from, to) => {
      for (let n = 0; ; n++) {
        if ((n & 1023) === 0) poll();
        const i = indexOf(b, SEVENZ_SIG, from, to);
        if (i < 0) return -1;
        if (i + 32 <= b.length && crc32(b, i + 12, i + 32) === u32(b, i + 8)) return i;
        from = i + 1;
      }
    };
    const q = first(v.overlay, hi);
    if (q < 0) return null;
    const zq = sevenZ(b, q);
    if (!zq) return null;
    // A start header that begins before the image's end (its last bytes
    // may lie past it).
    const p0 = v.overlay > 0 ? first(0, Math.min(hi, v.overlay + SEVENZ_SIG.length - 1)) : -1;
    const p = p0 >= 0 ? p0 : q;
    const z = p === q ? zq : sevenZ(b, p);
    const ev = [];
    const config = sfxConfig(b);
    if (config.state === 'config') {
      ev.push('a configuration block (' + SFX_START + ', ' + fmt(config.end - config.offset) + ' bytes) at byte ' + fmt(config.offset)
        + (config.offset >= v.overlay ? '' : ', inside the image'));
    }
    const h = hit('7z-sfx', { version: '7z format ' + (z || zq).version });
    const gap = q - v.overlay;
    if (p !== q) {
      ev.push('a 7z archive at byte ' + fmt(p) + ', inside the image, the first from the file\'s start whose start header CRC holds: the one 7-Zip\'s stub opens'
        + (z ? ', its next header\'s CRC holding' : ', though its file list does not read (the stub then unpacks nothing)'));
      ev.push('another 7z archive at byte ' + fmt(q) + (gap ? ', ' + fmt(gap) + ' bytes past the image\'s end' : ', where the image ends') + ', whose start header and next header CRCs hold: a file inside it');
    } else {
      ev.push('a 7z archive at byte ' + fmt(p) + (gap ? ', ' + fmt(gap) + ' bytes past the image\'s end' : ', where the image ends')
        + ', the first from the file\'s start whose start header CRC holds (where 7-Zip\'s stub opens it), its next header\'s CRC holding');
    }
    h.evidence = ev;
    // The extent its start header gives, inside the file, when its next
    // header does not read.
    const extent = () => {
      const n = 32 + u64(b, p + 12) + u64(b, p + 20);
      return Number.isFinite(n) && n >= 32 ? Math.min(n, b.length - p) : Math.min(32, b.length - p);
    };
    h.payload = { offset: p, size: z ? z.size : extent(), method: '7z archive' };
    h.namedAt = q;
    h.config = config;
    h.listedAs = 'sevenz';
    return h;
  }

  // The configuration block a 7-Zip SFX stub reads, read as its setup
  // reads it (SfxSetup.cpp, ReadDataString): from the file's first byte in
  // 4 KiB reads, the first SFX_START, then the text to SFX_END; a NUL byte
  // in the text stops it ("Can't load config info"), and so does passing
  // the first MiB with text gathered. The end of the file ends the text.
  // Returns { state, offset, textStart, textEnd, end, why }:
  //   'none'    no block the stub reads (no start marker in reach, or one
  //             with nothing after it)
  //   'config'  the block [offset, end): its text [textStart, textEnd)
  //   'refused' a start marker at `offset` whose text the stub refuses
  //             (`why`): it stops before extracting anything.
  // At most SFX_CONFIG_END + SFX_CONFIG_BUF bytes are looked at.
  function sfxConfig(b) {
    const S = LoupeBytesOf(SFX_START), E = LoupeBytesOf(SFX_END);
    const same = (p, m) => { for (let k = 0; k < m.length; k++) if (b[p + k] !== m[k]) return false; return true; };
    let posTotal = 0, prev = 0, write = false, offset = -1, textStart = -1;
    for (;;) {
      if (posTotal > SFX_CONFIG_END) {
        if (write && posTotal > textStart) return { state: 'refused', offset, why: 'its end marker is not within the first ' + fmt(SFX_CONFIG_END) + ' bytes of the file, as far as the stub reads' };
        return { state: 'none' };
      }
      const n = Math.min(SFX_CONFIG_BUF, b.length - posTotal);
      if (n - prev <= 0) {
        // The end of the file: the text gathered is the block (the stub
        // never gathers the last bytes it kept back to look for the end
        // marker in).
        if (write && posTotal > textStart) return { state: 'config', offset, textStart, textEnd: posTotal, end: b.length, open: true };
        return { state: 'none' };
      }
      let pos = 0;
      for (;;) {
        const q = posTotal + pos;
        if (write) {
          if (pos + E.length > n) break;
          if (b[q] === E[0] && same(q, E)) {
            if (q === textStart) return { state: 'none' };
            return { state: 'config', offset, textStart, textEnd: q, end: q + E.length };
          }
          if (b[q] === 0) return { state: 'refused', offset, why: 'a NUL byte at byte ' + fmt(q) + ', inside its text' };
          pos++;
        } else {
          if (pos + S.length > n) break;
          if (b[q] === S[0] && same(q, S)) { write = true; offset = q; pos += S.length; textStart = posTotal + pos; } else pos++;
        }
      }
      prev = n - pos;
      posTotal += pos;
      poll();
    }
  }
  const LoupeBytesOf = (s) => { const o = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) o[i] = s.charCodeAt(i); return o; };

  function rarSfx(b, v) {
    const p = starts(v).find(x => rar(b, x));
    if (p === undefined) return null;
    const r = rar(b, p);
    const h = hit('rar-sfx', { version: r.version });
    h.evidence.push('a ' + r.version + ' archive at ' + startLabel(v, p) + ', the CRCs of its main header and the header after it holding');
    h.payload = { offset: p, size: Math.max(0, overlayEnd(v) - p), method: r.version + ' archive' };
    h.listedAs = 'rar';
    return h;
  }

  // A ZIP whose first entry starts where the image ends and whose end
  // record closes the bytes past it, with a stub that calls itself a
  // self-extractor in its version resource (an appended ZIP alone is a
  // file inside, not a self-extractor: launchers carry their scripts so).
  function zipSfx(b, v, parsed) {
    if (v.overlay === null) return null;
    const end = overlayEnd(v);
    const z = zipAt(b, v.overlay, end);
    if (!z) return null;
    const vi = parsed && parsed.versionInfo && typeof parsed.versionInfo === 'object' ? parsed.versionInfo : null;
    const said = vi ? ['FileDescription', 'ProductName', 'InternalName', 'OriginalFilename'].map(k => String(vi[k] || '')).find(s => /self[- ]?extract|\bsfx\b|unzipsfx/i.test(s)) : null;
    if (!said) return null;
    const h = hit('zip-sfx');
    h.evidence.push('a ZIP (' + fmt(z.entries) + ' entries) from the start of the bytes past the image to its end record');
    h.evidence.push('its version resource says "' + said.slice(0, 80) + '"');
    h.payload = { offset: v.overlay, size: z.size, method: 'ZIP archive' };
    h.listedAs = 'zip';
    return h;
  }

  function cabSfx(b, v) {
    if (v.overlay === null) return null;
    const c = cab(b, v.overlay, overlayEnd(v));
    if (!c) return null;
    const h = hit('cab-sfx');
    h.evidence.push('a cabinet (' + fmt(c.files || 0) + ' files) at the start of the bytes past the image, its size and its first folder inside them');
    h.payload = { offset: v.overlay, size: c.size, method: 'cabinet (' + (c.methods.join(', ') || '?') + ')' };
    h.cabMethods = c.methods;
    h.listedAs = 'cab';
    return h;
  }

  // IExpress (Wextract): its cabinet in RCDATA CABINET, beside the
  // RUNPROGRAM resource it runs.
  function iexpress(b, v) {
    const L = leafNamed(v, 10, 'CABINET');
    if (!L) return null;
    const c = cab(b, L.fileOffset, L.fileOffset + L.size);
    if (!c) return null;
    const run = leafNamed(v, 10, 'RUNPROGRAM');
    if (!run) return null;
    const h = hit('iexpress');
    h.evidence.push('a cabinet in RCDATA CABINET and the program it runs in RCDATA RUNPROGRAM');
    const str = (name) => {
      const x = leafNamed(v, 10, name);
      return x ? ascii(b, x.fileOffset, Math.min(x.size, 512)) : '';
    };
    for (const [k, n] of [['Runs', 'RUNPROGRAM'], ['Runs after', 'POSTRUNPROGRAM'], ['Title', 'TITLE']]) {
      const s = str(n);
      if (s && s !== '<None>') h.info.push([k, s]);
    }
    h.payload = { offset: L.fileOffset, size: L.size, method: 'cabinet (' + (c.methods.join(', ') || '?') + ')' };
    h.cabMethods = c.methods;
    h.listedAs = 'cab';
    return h;
  }

  // ── Packers ─────────────────────────────────────────────────────────────
  // The bytes at the entry point (at most n).
  const epBytes = (b, v) => (v.entry && v.entry.off >= 0 ? v.entry.off : -1);
  const epIn = (v, names) => !!(v.entry && v.entry.section && names.includes(v.entry.section.name));
  const UPX_METHOD = { 2: 'NRV2B', 3: 'NRV2B', 4: 'NRV2B', 5: 'NRV2D', 6: 'NRV2D', 7: 'NRV2D', 8: 'NRV2E', 9: 'NRV2E', 10: 'NRV2E', 14: 'LZMA' };
  // A UPX pack header at `p`: "UPX!", version, format, method, level, ...,
  // and its checksum in its last byte (the sum of its bytes after the
  // magic, modulo 251), 32 bytes long for the formats Loupe reads.
  function upxHeader(b, p) {
    if (!at(b, p, 'UPX!') || p + 32 > b.length) return null;
    const ver = u8(b, p + 4), format = u8(b, p + 5), method = u8(b, p + 6), level = u8(b, p + 7);
    if (!(ver >= 10 && ver <= 20) || !(format >= 1 && format <= 64) || !Object.prototype.hasOwnProperty.call(UPX_METHOD, method) || !(level >= 1 && level <= 10)) return null;
    let sum = 0;
    for (let i = p + 4; i < p + 31; i++) sum += b[i];
    if (sum % 251 !== b[p + 31]) return null;
    return { ver, format, method: UPX_METHOD[method], level };
  }
  function upxVersion(b, from, to) {
    const i = indexOf(b, '$Id: UPX ', from, to);
    if (i < 0) return null;
    const m = ascii(b, i + 9, 16).match(/^[0-9]+\.[0-9]+[0-9.]*/);
    return m ? m[0] : null;
  }

  function upx(b, v) {
    const h = hit('upx');
    if (v.format === 'pe') {
      const s0 = sectionNamed(v, 'UPX0'), s1 = sectionNamed(v, 'UPX1');
      const named = s0 && s1 && s0.rawSize === 0 && s0.vsize > 0 && epIn(v, ['UPX1', 'UPX0']);
      // The pack header UPX writes in the headers, after the section table.
      const first = v.sections.filter(s => s.size > 0).reduce((m, s) => Math.min(m, s.off), v.size);
      let ph = -1, hd = null;
      for (let from = 0, n = 0; n < MAX_HITS && !hd; n++) {
        ph = indexOf(b, 'UPX!', from, Math.min(first, 0x1000));
        if (ph < 0) break;
        from = ph + 1;
        hd = upxHeader(b, ph);
      }
      if (!named && !hd) return null;
      if (named) h.evidence.push('sections UPX0 (no bytes in the file) and UPX1, the entry point in ' + v.entry.section.name);
      if (hd) {
        h.evidence.push('its pack header in the program\'s headers (byte ' + fmt(ph) + ')');
        const vs = ascii(b, Math.max(0, ph - 5), 5).match(/^[0-9]\.[0-9]{2}$/) || ascii(b, Math.max(0, ph - 5), 4).match(/^[0-9]\.[0-9]{2}/);
        if (vs) h.version = vs[0];
      }
      const pk = s1 || (v.entry && v.entry.section);
      h.payload = { offset: pk ? pk.off : 0, size: pk ? pk.size : 0, method: hd ? hd.method : null };
      return h;
    }
    // ELF: l_info right after the program headers; Mach-O: right after the
    // load commands. And the pack header at the end of the file, its
    // checksum holding, of the same version and format as l_info: UPX
    // writes both.
    let li = -1;
    if (v.format === 'elf' && v.ident.phoff > 0 && v.ident.phnum > 0) li = v.ident.phoff + v.ident.phnum * v.ident.phentsize;
    if (v.format === 'macho' && v.ident.cmdEnd > 0) li = v.ident.cmdEnd;
    if (!(li > 0) || !Number.isFinite(li) || !at(b, li + 4, 'UPX!')) return null;
    // The trailing pack header: in the last 64 bytes.
    let th = null, thAt = -1;
    for (let p = Math.max(0, v.size - 64); p + 32 <= v.size; p++) {
      if (b[p] !== 0x55) continue;
      const x = upxHeader(b, p);
      if (x && x.ver === u8(b, li + 10) && x.format === u8(b, li + 11)) { th = x; thAt = p; }
    }
    if (!th) return null;
    h.evidence.push('its loader info ("UPX!") right after the ' + (v.format === 'elf' ? 'program headers' : 'load commands') + ' (byte ' + fmt(li) + ')');
    h.evidence.push('its pack header at the end of the file (byte ' + fmt(thAt) + '), its checksum holding, of the same version and format');
    h.version = upxVersion(b, 0, Math.min(v.size, STUB_WINDOW)) || null;
    if (h.version) h.evidence.push('"$Id: UPX ' + h.version + '" in its loader');
    if (li < v.size) h.payload = { offset: li, size: v.size - li, method: th.method };
    return h;
  }

  // Packers named by their sections with the entry point in one, or by
  // the code at the entry point.
  const PACKERS = [
    { kind: 'mpress', sections: ['.MPRESS1', '.MPRESS2'], ep: [
      [0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x05, null, null, null, null, 0x8B, 0x30, 0x03, 0xF0, 0x2B, 0xC0, 0x8B, 0xFE, 0x66, 0xAD, 0xC1, 0xE0, 0x0C],
      [0x57, 0x56, 0x53, 0x51, 0x52, 0x41, 0x50, 0x48, 0x8D, 0x05, null, null, null, null, 0x48, 0x8B, 0x30, 0x48, 0x03, 0xF0, 0x48, 0x2B, 0xC0, 0x48, 0x8B, 0xFE, 0x66, 0xAD, 0xC1, 0xE0, 0x0C]] },
    { kind: 'aspack', sections: ['.aspack', 'ASPack'], ep: [
      [0x60, 0xE8, 0x03, 0x00, 0x00, 0x00, 0xE9, 0xEB, 0x04, 0x5D, 0x45, 0x55, 0xC3, 0xE8, 0x01],
      [0x60, 0xE8, 0x70, 0x05, 0x00, 0x00, 0xEB, 0x4C]] },
    { kind: 'pecompact', sections: ['PEC2', '.pec2', 'PEC2TO', 'PEC2MO', 'pec1', 'PEC2NO'], epText: 'PECompact2' },
    { kind: 'themida', sections: ['.themida', '.Themida', '.winlice', '.WinLice'] },
    { kind: 'vmprotect', sections: ['.vmp0', '.vmp1', '.vmp2'] },
    { kind: 'enigma', sections: ['.enigma1', '.enigma2'] },
    { kind: 'obsidium', ep: [
      [0xEB, 0x02, null, null, 0xE8, null, 0x00, 0x00, 0x00, 0xEB, 0x04, null, null, null, null, 0xEB, 0x01, null, 0x8B, 0x54, 0x24, 0x0C]] },
    { kind: 'petite', sections: ['.petite'], ep: [
      [0xB8, null, null, null, null, 0x66, 0x9C, 0x60, 0x50, 0x8B, 0xD8, 0x03, 0x00, 0x68]] },
    { kind: 'fsg', ep: [
      [0x87, 0x25, null, null, null, null, 0x61, 0x94, 0x55, 0xA4, 0xB6, 0x80, 0xFF, 0x13],
      [0xBE, 0xA4, 0x01, 0x40, 0x00, 0xAD, 0x93, 0xAD, 0x97, 0xAD, 0x56, 0x96, 0xB2, 0x80, 0xA4, 0xB6, 0x80, 0xFF, 0x13],
      [0xBB, 0xD0, 0x01, 0x40, 0x00, 0xBF, 0x00, 0x10, 0x40, 0x00, 0xBE, null, null, null, null, 0x53, 0xE8, 0x0A, 0x00, 0x00, 0x00, 0x02, 0xD2, 0x75, 0x05, 0x8A, 0x16, 0x46, 0x12, 0xD2, 0xC3]] },
    { kind: 'mew', sections: ['MEW'], ep: [
      [0xE9, null, null, null, 0xFF, 0x0C, null, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]] },
    { kind: 'nspack', sections: ['.nsp0', '.nsp1', '.nsp2'], ep: [
      [0x9C, 0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x5D, 0xB8, 0x07, 0x00, 0x00, 0x00, 0x2B, 0xE8, 0x8D, 0xB5]] },
  ];
  function packers(b, v) {
    const out = [];
    if (v.format !== 'pe') return out;
    const ep = epBytes(b, v);
    for (const k of PACKERS) {
      const ev = [];
      if (k.sections) {
        const have = k.sections.filter(n => sectionNamed(v, n));
        if (have.length && epIn(v, k.sections)) ev.push('section' + (have.length === 1 ? ' ' : 's ') + have.join(', ') + ', the entry point in ' + v.entry.section.name);
      }
      if (ep >= 0 && k.ep && k.ep.some(pat => match(b, ep, pat))) ev.push('its code at the entry point (byte ' + fmt(ep) + ')');
      if (ep >= 0 && k.epText && indexOf(b, k.epText, ep, Math.min(v.size, ep + 64)) >= 0) ev.push('"' + k.epText + '" in its code at the entry point');
      if (!ev.length) continue;
      const h = hit(k.kind, { evidence: ev });
      const s = v.entry && v.entry.section;
      h.payload = s ? { offset: s.off, size: s.size, method: null } : null;
      out.push(h);
    }
    return out;
  }

  // ── Bundles ─────────────────────────────────────────────────────────────

  // Electron: its fuse wire (a sentinel, version 1, a length, then a byte
  // '0', '1' or 'r' per fuse) in a data section.
  const FUSE = 'dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX';
  function electron(b, v) {
    return find(b, dataSections(v, true), FUSE, (i, s) => {
      const q = i + FUSE.length;
      const ver = u8(b, q), len = u8(b, q + 1);
      if (ver !== 1 || !(len >= 1 && len <= 64) || q + 2 + len > s.off + s.size) return null;
      let fuses = '';
      for (let k = 0; k < len; k++) { const c = b[q + 2 + k]; if (c !== 0x30 && c !== 0x31 && c !== 0x72) return null; fuses += String.fromCharCode(c); }
      const h = hit('electron');
      h.evidence.push('its fuse wire in section ' + (s.name || '?') + ' (byte ' + fmt(i) + ', ' + len + ' fuses)');
      h.info.push(['Fuses', fuses]);
      // The app's code is in resources/app.asar beside the program.
      h.why = 'the app\'s JavaScript is in resources/app.asar beside the program, not in it';
      return h;
    });
  }

  // pkg: the patched bootstrap's numbers (PAYLOAD_POSITION / SIZE,
  // PRELUDE_POSITION / SIZE) in a data section, its payload past the image
  // and inside the file.
  function nodePkg(b, v) {
    const num = (i, name) => {
      const lead = 'var ' + name + " = '";
      if (!at(b, i, lead)) return -1;
      const s = ascii(b, i + lead.length, 24);
      const m = s.match(/^([0-9]{1,15}) *'/);
      return m ? Number(m[1]) : -1;
    };
    const past = v.overlay !== null ? v.overlay : v.imageEnd;
    return find(b, dataSections(v, true), "var PAYLOAD_POSITION = '", (i, s) => {
      const pos = num(i, 'PAYLOAD_POSITION');
      const j = indexOf(b, "var PAYLOAD_SIZE = '", i, Math.min(s.off + s.size, i + 256));
      const size = j >= 0 ? num(j, 'PAYLOAD_SIZE') : -1;
      if (!(pos > 0) || !(size > 0) || pos < past || pos + size > v.size) return null;
      const k = indexOf(b, "var PRELUDE_POSITION = '", i, Math.min(s.off + s.size, i + 512));
      const ppos = k >= 0 ? num(k, 'PRELUDE_POSITION') : -1;
      const h = hit('node-pkg');
      h.evidence.push('pkg\'s bootstrap in section ' + (s.name || '?') + ' (byte ' + fmt(i) + ') with its payload\'s position and size patched in: past the image, inside the file');
      if (ppos > 0 && ppos < v.size) h.info.push(['Prelude', 'at byte ' + fmt(ppos)]);
      h.payload = { offset: pos, size, method: 'pkg virtual file system (sources or V8 bytecode)' };
      return h;
    });
  }

  // Bun: the .bun section (PE, ELF) or __BUN,__bun (Mach-O) — a u64
  // length, then the module graph: its bytes, its offsets (the bytes'
  // count, where the module table is in them, the entry point's index,
  // ...: 32 bytes) and "\n---- Bun! ----\n"; or, in older Linux builds,
  // the graph appended past the image with that trailer and a u64 length
  // at the end of the file. The offsets must agree with the graph.
  const BUN_TRAILER = '\n---- Bun! ----\n';
  // The graph whose trailer ends at `end`, `len` bytes long: its module
  // table inside its bytes, its byte count what the length leaves.
  function bunGraph(b, end, len) {
    const o = end - 16 - 32;
    if (len < 48 || !at(b, end - 16, BUN_TRAILER)) return null;
    const count = u64(b, o), mOff = u32(b, o + 8), mLen = u32(b, o + 12);
    if (!Number.isFinite(count) || count + 48 > len || !(mLen > 0) || mOff + mLen > count) return null;
    return { count, exact: count + 48 === len };
  }
  function bun(b, v) {
    const s = v.sections.find(x => (x.name === '.bun' && v.format !== 'macho') || (v.format === 'macho' && x.seg === '__BUN' && x.name === '__bun'));
    if (s && s.size >= 8 + 48) {
      const len = u64(b, s.off);
      const g = Number.isFinite(len) && 8 + len <= s.size ? bunGraph(b, s.off + 8 + len, len) : null;
      if (g && g.exact) {
        const h = hit('bun');
        h.evidence.push('section ' + s.name + ' holds a module graph of ' + fmt(len) + ' bytes ending with Bun\'s trailer, its offsets agreeing with it');
        h.info.push(['Module graph', fmt(g.count) + ' bytes of modules']);
        h.payload = { offset: s.off + 8, size: len, method: 'Bun module graph (sources or bytecode)' };
        return h;
      }
    }
    if (v.format === 'elf' && v.size >= 56) {
      const total = u64(b, v.size - 8);
      const past = v.overlay !== null ? v.overlay : v.imageEnd;
      const g = Number.isFinite(total) && total <= v.size && v.size - total >= past ? bunGraph(b, v.size - 8, total - 8) : null;
      if (g) {
        const h = hit('bun');
        h.evidence.push('a module graph past the image ending with Bun\'s trailer and the graph\'s length at the end of the file, its offsets agreeing with it');
        h.payload = { offset: v.size - total, size: total, method: 'Bun module graph (sources or bytecode)' };
        return h;
      }
    }
    return null;
  }

  // Deno: its data in resource D3N0L4ND (PE) or a section d3n0l4nd,
  // starting with Deno's magic or an eszip's; or the trailer "d3n0l4nd"
  // with the positions of the eszip and its metadata at the end of the
  // file, each landing on what it should.
  function deno(b, v) {
    const L = v.leaves.find(x => String(x.nameStr || '').toUpperCase() === 'D3N0L4ND');
    const s = v.sections.find(x => x.name === 'd3n0l4nd' || x.name === '__d3n0l4nd' || x.name === '.d3n0l4n');
    const where = L ? { off: L.fileOffset, size: L.size, label: leafWhere(L) } : s && s.size > 0 ? { off: s.off, size: s.size, label: 'section ' + s.name } : null;
    if (where && (at(b, where.off, 'd3n0l4nd') || at(b, where.off, 'ESZIP'))) {
      const h = hit('deno');
      h.evidence.push('its program in ' + where.label + ', which starts with ' + (at(b, where.off, 'ESZIP') ? 'an eszip\'s magic' : 'Deno\'s magic'));
      h.payload = { offset: where.off, size: where.size, method: 'eszip (modules)' };
      return h;
    }
    if (v.size >= 24 && at(b, v.size - 24, 'd3n0l4nd')) {
      const ez = u64be(b, v.size - 16), meta = u64be(b, v.size - 8);
      if (Number.isFinite(ez) && Number.isFinite(meta) && ez > 0 && ez < meta && meta < v.size - 24 && (v.overlay === null || ez >= v.overlay)
        && at(b, ez, 'ESZIP') && b[meta] === 0x7B) {
        const h = hit('deno');
        h.evidence.push('its trailer ("d3n0l4nd") at the end of the file, pointing at an eszip and at its metadata');
        h.payload = { offset: ez, size: v.size - 24 - ez, method: 'eszip (modules)' };
        return h;
      }
    }
    return null;
  }

  // Node.js SEA: the blob postject puts in resource NODE_SEA_BLOB (PE),
  // section __NODE_SEA,__node_sea_blob (Mach-O) or a note (ELF), starting
  // with its magic.
  function nodeSea(b, v) {
    let where = null;
    const L = v.leaves.find(x => String(x.nameStr || '').toUpperCase() === 'NODE_SEA_BLOB');
    if (L) where = { off: L.fileOffset, size: L.size, label: leafWhere(L) };
    const s = v.sections.find(x => x.name === '__node_sea_blob' || x.name === 'NODE_SEA_BLOB' || x.name === '.note.NODE_SEA_BLOB');
    if (!where && s && s.size > 0) where = { off: s.off, size: s.size, label: 'section ' + (s.seg ? s.seg + ',' : '') + s.name };
    if (!where && v.format === 'elf') where = elfNote(b, v, 'NODE_SEA_BLOB');
    if (!where) return null;
    // A note's descriptor may be found by scanning its section: the magic
    // is checked where the blob starts.
    if (u32(b, where.off) !== 0x0143DA20) return null;
    const h = hit('node-sea');
    h.evidence.push('a blob with Node\'s SEA magic in ' + where.label);
    h.payload = { offset: where.off, size: where.size, method: 'SEA blob (the script, or a V8 snapshot)' };
    return h;
  }

  // A note named `name` in the ELF's PT_NOTE segments: { off, size,
  // label } of its descriptor, or null. At most 64 notes per segment.
  function elfNote(b, v, name) {
    const r32 = v.ident.be ? u32be : u32;
    for (const sg of v.segments || []) {
      if (sg.type !== 4 || !(sg.filesz > 0) || !(sg.off >= 0)) continue;
      const end = Math.min(b.length, sg.off + sg.filesz);
      let p = sg.off;
      for (let n = 0; n < 64 && p + 12 <= end; n++) {
        const namesz = r32(b, p), descsz = r32(b, p + 4);
        const nameAt = p + 12;
        const descAt = nameAt + ((namesz + 3) & ~3);
        if (namesz < 0 || descsz < 0 || nameAt + namesz > end || descAt + descsz > end) break;
        if (namesz === name.length + 1 && at(b, nameAt, name) && b[nameAt + name.length] === 0) return { off: descAt, size: descsz, label: 'the note ' + name };
        p = descAt + ((descsz + 3) & ~3);
      }
    }
    return null;
  }

  // nexe: "<nexe~~sentinel>" and two sizes (doubles) at the end of the
  // file; the code and resources they size must start where the image
  // ends.
  function nexe(b, v) {
    if (v.size < 32 || !at(b, v.size - 32, '<nexe~~sentinel>')) return null;
    const dv = new DataView(b.buffer, b.byteOffset + v.size - 16, 16);
    const code = dv.getFloat64(0, true), res = dv.getFloat64(8, true);
    if (!Number.isInteger(code) || !Number.isInteger(res) || code < 0 || res < 0 || code + res > v.size - 32) return null;
    const start = v.size - 32 - code - res;
    if (!starts(v).includes(start)) return null;
    const h = hit('nexe');
    h.evidence.push('its sentinel and the sizes of its code (' + fmt(code) + ') and resources (' + fmt(res) + ') at the end of the file, which start where the image ends');
    h.payload = { offset: start, size: code + res, method: 'JavaScript and resources' };
    return h;
  }

  // AppImage: "AI" and the type in e_ident's padding, and the file system
  // its runtime mounts: type 2's squashfs where the ELF ends, its
  // superblock's fields agreeing and its tables inside the file; type 1's
  // ISO 9660, whose primary volume descriptor at byte 32,768 gives its
  // size the same in both byte orders. A runtime with no file system is
  // not an AppImage.
  const SQ_COMP = { 1: 'gzip', 2: 'LZMA', 3: 'LZO', 4: 'xz', 5: 'LZ4', 6: 'zstd' };
  function appImage(b, v) {
    if (v.format !== 'elf') return null;
    const [a, i, t] = v.ident.pad || [];
    if (a !== 0x41 || i !== 0x49 || (t !== 1 && t !== 2)) return null;
    const h = hit('appimage', { version: 'type ' + t });
    h.evidence.push('"AI" and type ' + t + ' in the ELF identification bytes');
    if (t === 2) {
      const o = v.imageEnd;
      if (!(o > 0) || !at(b, o, 'hsqs')) return null;
      const bs = u32(b, o + 12), comp = u16(b, o + 20), blog = u16(b, o + 22), major = u16(b, o + 28), minor = u16(b, o + 30);
      const used = u64(b, o + 40), ids = u64(b, o + 48), inodes = u64(b, o + 64), dirs = u64(b, o + 72);
      if (major !== 4 || minor !== 0 || !(bs >= 4096 && bs <= 1048576 && (bs & (bs - 1)) === 0) || 1 << blog !== bs) return null;
      if (!Object.prototype.hasOwnProperty.call(SQ_COMP, comp)) return null;
      if (!(Number.isFinite(used) && used >= 96 && o + used <= v.size)) return null;
      if (!(inodes >= 96 && inodes < dirs && dirs < used && ids < used)) return null;
      h.evidence.push('a squashfs 4.0 superblock where the ELF ends (byte ' + fmt(o) + '), its tables inside the ' + fmt(used) + ' bytes it declares');
      h.payload = { offset: o, size: used, method: 'squashfs, ' + SQ_COMP[comp] };
    } else {
      const p = 0x8000;
      if (u8(b, p) !== 1 || !at(b, p + 1, 'CD001')) return null;
      const blocks = u32(b, p + 80), bsz = u16(b, p + 128);
      if (blocks !== u32be(b, p + 84) || bsz !== u16be(b, p + 130) || bsz !== 2048 || !(blocks > 16) || blocks * bsz > v.size) return null;
      h.evidence.push('an ISO 9660 primary volume descriptor at byte 32,768 (' + fmt(blocks) + ' blocks, inside the file)');
      h.payload = { offset: 0, size: blocks * bsz, method: 'ISO 9660' };
    }
    return h;
  }

  // makeself: its shell header ("# This script was generated using
  // Makeself X"), the line count it skips, and a compressed tar there.
  function makeself(b) {
    if (!at(b, 0, '#!')) return null;
    const head = Math.min(b.length, 64 * 1024);
    const i = indexOf(b, 'generated using Makeself ', 0, Math.min(b.length, 4096));
    if (i < 0) return null;
    const ver = (ascii(b, i + 25, 16).match(/^[0-9][0-9.]*[0-9]/) || [null])[0];
    // `head -n N "$0"` (older: `offset=\`head -n N`) is what it skips.
    let lines = -1;
    const j = indexOf(b, 'head -n ', 0, head);
    if (j >= 0) { const m = ascii(b, j + 8, 12).match(/^([0-9]{1,7})\b/); if (m) lines = Number(m[1]); }
    if (!(lines > 0)) return null;
    let p = 0;
    for (let n = 0; n < lines && p < b.length; n++) {
      const q = indexOf(b, '\n', p, Math.min(b.length, 1024 * 1024));
      if (q < 0) { p = -1; break; }
      p = q + 1;
    }
    if (!(p > 0) || p >= b.length) return null;
    const m = at(b, p, [0x1F, 0x8B]) ? 'gzip' : at(b, p, 'BZh') ? 'bzip2' : at(b, p, [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) ? 'xz' : at(b, p, [0x28, 0xB5, 0x2F, 0xFD]) ? 'zstd' : at(b, p + 257, 'ustar') ? 'tar' : null;
    if (!m) return null;
    const h = hit('makeself', { version: ver });
    h.evidence.push('its shell header says "generated using Makeself' + (ver ? ' ' + ver : '') + '"');
    h.evidence.push('its archive (' + m + ') after the ' + fmt(lines) + ' lines its script skips (byte ' + fmt(p) + ')');
    h.payload = { offset: p, size: b.length - p, method: m === 'tar' ? 'tar' : 'tar, ' + m };
    return h;
  }

  // ── Toolchains ──────────────────────────────────────────────────────────

  // Rust: in a read-only data section, rustc's source path
  // ("/rustc/<commit>/"), else a crate's path in crates.io's registry
  // ("index.crates.io-<16 hex>/"), else two messages of Rust's standard
  // library (a program built with its paths trimmed).
  const isHex = (c) => (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66);
  function rust(b, v) {
    const secs = dataSections(v, false);
    const where = (s) => (s.seg ? s.seg + ',' : '') + (s.name || '?');
    const commit = find(b, secs, '/rustc/', (i, s) => {
      if (i + 48 > s.off + s.size || b[i + 47] !== 0x2F) return null;
      for (let k = 0; k < 40; k++) if (!isHex(b[i + 7 + k])) return null;
      const c = ascii(b, i + 7, 40);
      const h = hit('rust');
      h.evidence.push('rustc\'s source path /rustc/' + c + '/ in section ' + where(s));
      h.info.push(['rustc commit', c]);
      return h;
    });
    if (commit) return commit;
    const crate = find(b, secs, 'index.crates.io-', (i, s) => {
      if (i + 33 > s.off + s.size || b[i + 32] !== 0x2F) return null;
      for (let k = 0; k < 16; k++) if (!isHex(b[i + 16 + k])) return null;
      const name = (ascii(b, i + 33, 64).match(/^[A-Za-z0-9_-]+-[0-9]+\.[0-9]+\.[0-9]+/) || [null])[0];
      const h = hit('rust');
      h.evidence.push('a crate\'s path in crates.io\'s registry' + (name ? ' (' + name + ')' : '') + ' in section ' + where(s));
      return h;
    });
    if (crate) return crate;
    // Both messages in one stretch: where each is first found, one pass
    // each.
    const MSG = ['RUST_BACKTRACE', 'called `Option::unwrap()` on a `None` value'];
    const r0 = find(b, secs, MSG[0], (i, s) => s), r1 = r0 && find(b, secs, MSG[1], (i, s) => s);
    if (!r0 || r0 !== r1) return null;
    const h = hit('rust');
    h.evidence.push('Rust\'s standard library messages (RUST_BACKTRACE, Option::unwrap) in section ' + where(r0));
    return h;
  }

  // Delphi: the resources its runtime reads: DVCLAL (16 bytes, its
  // licence block) or PACKAGEINFO (its flags, then the count of packages
  // it requires, which fits in it).
  function delphi(b, v) {
    const have = [];
    const al = leafNamed(v, 10, 'DVCLAL');
    if (al && al.size === 16) have.push('DVCLAL');
    const pi = leafNamed(v, 10, 'PACKAGEINFO');
    if (pi && pi.size >= 8 && u32(b, pi.fileOffset + 4) <= pi.size) have.push('PACKAGEINFO');
    if (!have.length) return null;
    const h = hit('delphi');
    h.evidence.push('RCDATA ' + have.join(' and ') + ', which the Delphi runtime reads');
    return h;
  }

  // Visual Basic 6: the entry point pushes the address of its VB header
  // ("VB5!") and calls ThunRTMain.
  function vb6(b, v) {
    if (v.format !== 'pe' || v.ident.pe64) return null;
    const ep = epBytes(b, v);
    if (ep < 0 || u8(b, ep) !== 0x68 || u8(b, ep + 5) !== 0xE8) return null;
    const va = u32(b, ep + 1);
    // The address, through the image base the optional header gives.
    const lfa = u32(b, 0x3C);
    const base = u32(b, lfa + 24 + 28);
    const rva = va - base;
    const s = v.sections.find(x => rva >= x.va && rva < x.va + Math.max(x.vsize, x.rawSize));
    if (!s || rva - s.va >= s.size || !at(b, s.off + (rva - s.va), 'VB5!')) return null;
    const h = hit('vb6');
    h.evidence.push('its entry point pushes the address of a "VB5!" header and calls the runtime');
    return h;
  }

  // ── The two lists ───────────────────────────────────────────────────────

  function identify(bytes, parsed, format, ctx) {
    const c = ctx || {};
    if (!bytes || !bytes.length) return [];
    if (format === 'script') { const h = makeself(bytes); return h ? [h] : []; }
    const v = viewFrom(bytes, parsed, format, c);
    if (!v) return [];
    const out = [];
    const add = (h) => {
      if (!h) return;
      out.push(h);
      if (h.inner) { out.push(h.inner); delete h.inner; }
    };
    const run = (fn) => {
      poll();
      try { add(fn()); } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        // loupe-allow:silent-catch — a check that throws on hostile bytes names nothing; the others still run
      }
    };
    // What a bounded read cannot look for: resources (no parse) and walks
    // over sections.
    if (c.bounded && Array.isArray(c.skipped)) {
      if (format === 'pe') c.skipped.push('Inno Setup 5.1.5 and later', 'IExpress', 'Squirrel', 'ZIP self-extractors', 'Delphi', 'Node.js single executable applications and Deno programs whose data is in a resource');
      c.skipped.push('Electron', 'pkg', 'Rust', 'the kinds Loupe\'s other readers read (PyInstaller, py2exe, Nuitka, AutoIt, AutoHotkey, .NET, Go)');
    }
    if (format === 'pe') {
      run(() => nsis(bytes, v, c));
      run(() => inno(bytes, v));
      run(() => burn(bytes, v));
      run(() => installShield(bytes, v));
      run(() => squirrel(bytes, v));
      run(() => qtIfw(bytes, v));
      run(() => iexpress(bytes, v));
      run(() => zipSfx(bytes, v, parsed));
    }
    run(() => sevenZSfx(bytes, v));
    run(() => rarSfx(bytes, v));
    if (format === 'pe' && !out.some(h => h.kind === 'wix-burn')) run(() => cabSfx(bytes, v));
    run(() => upx(bytes, v));
    for (const h of packers(bytes, v)) add(h);
    run(() => bun(bytes, v));
    run(() => deno(bytes, v));
    run(() => nodeSea(bytes, v));
    run(() => nexe(bytes, v));
    run(() => appImage(bytes, v));
    if (!c.bounded) {
      // Walks over sections: not in a bounded read.
      run(() => electron(bytes, v));
      run(() => nodePkg(bytes, v));
      run(() => rust(bytes, v));
    }
    if (format === 'pe') {
      run(() => delphi(bytes, v));
      run(() => vb6(bytes, v));
      if (v.ident.clr && !(parsed && parsed.dotnet)) add(hit('dotnet', { evidence: ['a CLR header in its data directories'] }));
    }
    // A 7z archive found past the image's start, inside another
    // installer's or self-extractor's payload, is a file of that payload
    // (an NSIS installer stores one), not a 7-Zip self-extractor.
    // (Decided by the archive that named it, wherever the stub's lies.)
    const z = out.find(h => h.kind === '7z-sfx');
    if (z && z.namedAt > v.overlay) {
      const inside = out.some(h => h !== z && h.payload && (h.family === 'installer' || h.family === 'sfx')
        && h.payload.offset <= z.namedAt && z.namedAt < h.payload.offset + h.payload.size);
      if (inside) out.splice(out.indexOf(z), 1);
    }
    return out;
  }

  // The kinds another reader reads, named from what that reader found.
  function references(findings, parsed, format) {
    const out = [];
    const f = findings || {};
    const p = parsed || {};
    const py = f.pythonInfo;
    if (py && py.packer) {
      const kind = py.packer === 'py2exe' ? 'py2exe' : String(py.packer).startsWith('Nuitka') ? 'nuitka' : 'pyinstaller';
      const h = hit(kind, { version: py.version || null, facts: 'python' });
      h.evidence.push('read by the Python program reader (' + py.packer + ')');
      const a = py.archive;
      if (kind === 'pyinstaller' && a) { h.payload = { offset: a.offset, size: a.cookieOffset + (a.cookieSize || 0) - a.offset, method: 'PyInstaller archive (zlib)' }; h.unpacked = 'yes'; h.why = 'its files are listed by the Python program reader'; }
      else if (kind === 'py2exe') { h.unpacked = 'yes'; h.why = 'its script and modules are read by the Python program reader'; }
      else if (py.packer === 'Nuitka (onefile)') { h.unpacked = 'no'; h.why = 'the Nuitka onefile payload (zstd) is not unpacked'; h.said = true; }
      out.push(h);
    }
    const au = f.autoitInfo;
    if (au && au.format) {
      const w = au.where || {};
      const h = hit('autoit', { version: au.generation || null, facts: 'autoit' });
      h.evidence.push('a compiled script read by the AutoIt reader, in ' + (w.label || '?'));
      h.payload = { offset: w.offset, size: w.size, method: 'AutoIt script entries' };
      h.unpacked = 'yes'; h.why = 'its script and files are read by the AutoIt reader';
      out.push(h);
    }
    if (format === 'pe' && p.isAutoHotkey) {
      const v = { leaves: (p.resources && Array.isArray(p.resources.leaves)) ? p.resources.leaves : [] };
      const L = v.leaves.find(x => x && x.typeId === 10 && !x.typeIsNamed && /^>(AUTOHOTKEY SCRIPT|AHK WITH ICON)<$/i.test(String(x.nameStr || '')));
      if (L) {
        const h = hit('autohotkey', { facts: 'pe.ahk' });
        h.evidence.push('its script in ' + leafWhere(L));
        h.payload = { offset: L.fileOffset, size: L.size, method: 'script source text' };
        h.unpacked = 'yes'; h.why = 'the script is read as text';
        out.push(h);
      }
    }
    if (format === 'pe' && p.dotnetHost && p.dotnetHost.bundle) {
      const bd = p.dotnetHost.bundle;
      const h = hit('dotnet-bundle', { facts: 'dotnet.host' });
      h.evidence.push('a single-file bundle header read by the .NET reader (' + fmt((bd.files || []).length) + ' files)');
      h.unpacked = 'yes'; h.why = 'its files are listed by the .NET reader';
      out.push(h);
    }
    if (format === 'pe' && p.dotnet) {
      const h = hit('dotnet', { facts: 'dotnet', version: p.dotnet.runtimeVersionString || null });
      h.evidence.push('a CLR header read by the .NET reader');
      out.push(h);
    }
    if (p.isGoBinary) {
      const g = p.goBuildInfo;
      const h = hit('go', { facts: 'go', version: g && g.goVersion ? g.goVersion : null });
      h.evidence.push(g && !g.dataOnly && !g.problem ? 'its build info, read by the Go reader' : 'Go\'s marker or sections, as the Go reader reports');
      out.push(h);
    }
    return out;
  }

  const FAMILY_ORDER = { installer: 0, sfx: 1, packer: 2, bundle: 3, 'compiled-script': 4, toolchain: 5 };
  function finish(hits) {
    const seen = new Set();
    const list = [];
    for (const h of hits || []) {
      if (!h || seen.has(h.kind)) continue;
      seen.add(h.kind);
      list.push(h);
    }
    return list.map((h, i) => [FAMILY_ORDER[h.family], i, h]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(x => x[2]);
  }

  // The section-name label of a PE section (the view's and the rating's).
  // The name comes from the file: only the table's own keys count (a
  // section named "toString" or "__proto__" is no packer's).
  const sectionLabel = (name) => (typeof name === 'string' && Object.prototype.hasOwnProperty.call(SECTION_NAMES, name) ? SECTION_NAMES[name] : null);

  return Object.freeze({ identify, references, finish, headers, sectionLabel, SECTION_NAMES, KINDS });
})();

if (typeof window !== 'undefined') window.ExeWrappers = ExeWrappers;
