'use strict';
// ════════════════════════════════════════════════════════════════════════════
// cab-renderer.js — Microsoft Cabinet (.cab / MSCF) archive analyser
//
// Parses the Microsoft Cabinet File Format (MS-CAB):
//
//   CFHEADER ─► CFFOLDER[] ─► CFFILE[] ─► CFDATA[]
//
// and renders the file listing through the shared `ArchiveTree` component
// (identical UI to zip / msix / jar / pkg). Supported extraction:
//
//   • Uncompressed (typeCompress = 0) — raw copy
//   • MSZIP        (typeCompress = 1) — per block 'CK' + a deflate stream
//                    whose history is the folder's output before it, via
//                    pako (Decompressor.inflateRawBlock)
//   • LZX / Quantum (2, 3) — listing only; extraction surface marks entries
//                            as "compressed data — extraction not supported"
//
// The listing pass reads the data blocks' headers and checksums, never
// their data: a member is inflated when it is read (the contents scan, a
// click), up to its end, and a damaged block is said with its reason (see
// "Data blocks" below).
//
// Emits the usual archive signals (exec/script/HTA/LNK content, double
// extensions, macOS .app bundles, path-traversal / "Zip Slip" style
// paths, split cabinets, reserved-field presence).
//
// Depends on: constants.js (IOC, PARSER_LIMITS, escHtml, fmtBytes,
//             pushIOC, analysisIncomplete), decompressor.js, inner-files.js,
//             ArchiveAnalysis, ArchiveTree (archive-tree.js), pako (vendor)
// ════════════════════════════════════════════════════════════════════════════
class CabRenderer {

  // Same classifier sets as ZipRenderer / RarRenderer / SevenZRenderer —
  // delegated to the shared `ArchiveAnalysis` helper so all four
  // archive renderers agree on what counts as dangerous and what
  // counts as a decoy. The aliases keep legacy
  // `CabRenderer.EXEC_EXTS.has(...)` call sites working unchanged.
  static EXEC_EXTS = ArchiveAnalysis.EXEC_EXTS;
  static DECOY_EXTS = ArchiveAnalysis.DECOY_EXTS;

  // ── Render ────────────────────────────────────────────────────────────

  async render(buffer, fileName) {
    const wrap = document.createElement('div');
    wrap.className = 'zip-view';
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);

    const banner = document.createElement('div');
    banner.className = 'doc-extraction-banner';
    banner.innerHTML = '<strong>Cabinet (MSCF) Archive</strong> — click any file to extract it for analysis. Uncompressed and MSZIP entries are supported; LZX / Quantum content is listed but cannot be decompressed in-browser.';
    wrap.appendChild(banner);

    // The parse the analysis made, when it made one: its folders' readers
    // and what it found damaged are this view's too.
    let parsed = this._parsed || null;
    try {
      if (!parsed) parsed = this._parse(bytes);
    } catch (e) {
      const err = document.createElement('div');
      err.style.cssText = 'padding:12px 20px;color:var(--risk-high);';
      err.textContent = `⚠ Failed to parse cabinet: ${e.message}`;
      wrap.appendChild(err);
      return wrap;
    }

    this._parsed = parsed;

    // Summary chip
    const files = parsed.files.length;
    const totalSize = parsed.files.reduce((s, e) => s + (e.size || 0), 0);
    const summ = document.createElement('div');
    summ.className = 'zip-summary';
    const flagsBits = [];
    if (parsed.header.prevCabinet) flagsBits.push(`continued from ${escHtml(parsed.header.prevCabinet)}`);
    if (parsed.header.nextCabinet) flagsBits.push(`continues in ${escHtml(parsed.header.nextCabinet)}`);
    summ.innerHTML = `${files} file${files !== 1 ? 's' : ''}, ${parsed.folders.length} folder descriptor${parsed.folders.length !== 1 ? 's' : ''} — ${fmtBytes(totalSize)} uncompressed` +
      (flagsBits.length ? ` · <span style="color:var(--risk-med)">${flagsBits.join(', ')}</span>` : '');
    wrap.appendChild(summ);

    // Per-folder compression / reserve bits
    if (parsed.folders.length) {
      const fmt = document.createElement('div');
      fmt.style.cssText = 'padding:4px 20px 8px;font-size:12px;color:#888;';
      const compSummary = parsed.folders
        .map((fd, i) => `folder ${i}: ${fd.compressionLabel}`)
        .slice(0, 4)
        .join(' · ');
      fmt.textContent = `Compression — ${compSummary}${parsed.folders.length > 4 ? ' …' : ''}`;
      wrap.appendChild(fmt);
    }

    // Per-archive warnings (reuses the same grammar as the ZIP renderer)
    const warnings = this._checkWarnings(parsed.files);
    if (parsed.aggExhausted) {
      const aggBudget = (typeof window !== 'undefined' && window.app)
        ? window.app._archiveBudget : null;
      warnings.unshift({
        sev: 'high',
        msg: `⚠ ${aggBudget && aggBudget.reason ? aggBudget.reason : 'Aggregate archive-expansion budget exhausted — entry listing was truncated'}`,
      });
    }
    if (warnings.length) {
      const warnDiv = document.createElement('div');
      warnDiv.className = 'zip-warnings';
      for (const w of warnings) {
        const d = document.createElement('div');
        d.className = `zip-warning zip-warning-${w.sev}`;
        d.textContent = w.msg;
        warnDiv.appendChild(d);
      }
      wrap.appendChild(warnDiv);
    }

    // File browser
    const archEntries = parsed.files.map(f => ({
      path: f.path,
      dir: false,
      size: f.size,
      date: f.date || null,
      _cabRef: f,
      // If the folder uses LZX/Quantum mark the entry as "encrypted-style"
      // (locked) so the Open button is suppressed — user can still see
      // every other forensic signal.
      encrypted: !!f._extractionBlocked,
    }));

    const tree = ArchiveTree.render({
      entries: archEntries,
      onOpen: (entry) => this._extractAndOpen(entry._cabRef || entry, wrap),
      execExts: CabRenderer.EXEC_EXTS,
      decoyExts: CabRenderer.DECOY_EXTS,
      showDate: true,
      verdicts: true,
      expandAll: 'auto',
    });
    wrap.appendChild(tree);

    return wrap;
  }

  // ── Parsing ───────────────────────────────────────────────────────────

  _parse(bytes) {
    if (bytes.length < 36) throw new Error('Buffer too small for CFHEADER');
    if (bytes[0] !== 0x4D || bytes[1] !== 0x53 || bytes[2] !== 0x43 || bytes[3] !== 0x46) {
      throw new Error('MSCF signature missing');
    }
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

    const cbCabinet  = dv.getUint32(8, true);
    const coffFiles  = dv.getUint32(16, true);
    const vMinor     = bytes[24];
    const vMajor     = bytes[25];
    const cFolders   = dv.getUint16(26, true);
    const cFiles     = dv.getUint16(28, true);
    const flags      = dv.getUint16(30, true);
    const setID      = dv.getUint16(32, true);
    const iCabinet   = dv.getUint16(34, true);

    const PREV_CAB       = 0x0001;
    const NEXT_CAB       = 0x0002;
    const RESERVE_PRESENT = 0x0004;

    let off = 36;
    let cbCFHeader = 0, cbCFFolder = 0, cbCFData = 0;
    if (flags & RESERVE_PRESENT) {
      if (off + 4 > bytes.length) throw new Error('Truncated CFHEADER reserve');
      cbCFHeader = dv.getUint16(off, true);     off += 2;
      cbCFFolder = bytes[off];                  off += 1;
      cbCFData   = bytes[off];                  off += 1;
      off += cbCFHeader; // skip abReserve
    }
    let prevCabinet = null, nextCabinet = null;
    const readCString = () => {
      const start = off;
      while (off < bytes.length && bytes[off] !== 0) off++;
      const s = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(start, off));
      off++; // skip null
      return s;
    };
    if (flags & PREV_CAB) {
      prevCabinet = readCString(); // szCabinetPrev
      readCString();                // szDiskPrev (unused)
    }
    if (flags & NEXT_CAB) {
      nextCabinet = readCString(); // szCabinetNext
      readCString();                // szDiskNext (unused)
    }

    // CFFOLDER entries — `cFolders` × (8 + cbCFFolder) bytes.
    const folders = [];
    const folderStride = 8 + cbCFFolder;
    const maxFolders = Math.min(cFolders, PARSER_LIMITS.MAX_ENTRIES);
    for (let i = 0; i < maxFolders; i++) {
      if (off + folderStride > bytes.length) throw new Error('Truncated CFFOLDER table');
      const coffCabStart = dv.getUint32(off, true);
      const cCFData      = dv.getUint16(off + 4, true);
      const typeCompress = dv.getUint16(off + 6, true);
      off += folderStride;
      const ctype = typeCompress & 0x000F;
      const clevel = (typeCompress & 0xFFF0) >>> 8; // low byte of level
      let label = 'Unknown';
      let extractable = false;
      switch (ctype) {
        case 0: label = 'Stored (no compression)'; extractable = true; break;
        case 1: label = 'MSZIP (deflate)'; extractable = true; break;
        case 2: label = `Quantum (level ${clevel})`; extractable = false; break;
        case 3: label = `LZX (window bits ${clevel})`; extractable = false; break;
      }
      folders.push({
        index: i,
        coffCabStart,
        cCFData,
        typeCompress: ctype,
        compressionLabel: label,
        extractable,
        // Populated below once CFDATA blocks are walked.
        dataBlocks: null,
        decompressed: null,
      });
    }

    // CFFILE entries — starts at `coffFiles`.
    let fp = coffFiles;
    const files = [];
    // Aggregate archive-expansion budget shared across the recursive
    // drill-down chain (H5). Pre-clip the file enumeration cap so a
    // hostile CAB nested inside a deeper chain can't inflate the
    // aggregate count past the cross-renderer ceiling.
    const aggBudget = (typeof window !== 'undefined' && window.app)
      ? window.app._archiveBudget : null;
    let maxFiles = Math.min(cFiles, PARSER_LIMITS.MAX_ENTRIES);
    let aggExhausted = false;
    if (aggBudget) {
      const room = Math.max(0, PARSER_LIMITS.MAX_AGGREGATE_ENTRIES - aggBudget.entries);
      if (maxFiles > room) { maxFiles = room; aggExhausted = true; }
      if (maxFiles > 0) aggBudget.consume(maxFiles, 0);
    }
    for (let i = 0; i < maxFiles; i++) {
      if (fp + 16 > bytes.length) throw new Error('Truncated CFFILE table');
      const size     = dv.getUint32(fp + 0, true);
      const uoff     = dv.getUint32(fp + 4, true);
      const iFolder  = dv.getUint16(fp + 8, true);
      const dosDate  = dv.getUint16(fp + 10, true);
      const dosTime  = dv.getUint16(fp + 12, true);
      const attribs  = dv.getUint16(fp + 14, true);
      fp += 16;
      // Null-terminated filename. Bit 0x80 of attribs => UTF-8; otherwise
      // legacy OEM (we treat as Latin-1 which is a strict superset for
      // printable ASCII and is good enough for sidebar display).
      const nameStart = fp;
      while (fp < bytes.length && bytes[fp] !== 0) fp++;
      if (fp >= bytes.length) throw new Error('Unterminated CFFILE name');
      const nameBytes = bytes.subarray(nameStart, fp);
      fp++; // skip null
      const utf8 = (attribs & 0x80) !== 0;
      const name = new TextDecoder(utf8 ? 'utf-8' : 'windows-1252', { fatal: false }).decode(nameBytes);
      // Normalise backslashes → forward slashes so ArchiveTree draws the
      // folder hierarchy correctly.
      const path = name.replace(/\\/g, '/');
      // DOS date/time
      let date = null;
      try {
        if (dosDate || dosTime) {
          const y = ((dosDate >> 9) & 0x7F) + 1980;
          const mo = ((dosDate >> 5) & 0x0F) || 1;
          const d  = (dosDate & 0x1F) || 1;
          const h  = (dosTime >> 11) & 0x1F;
          const mi = (dosTime >> 5) & 0x3F;
          const s  = (dosTime & 0x1F) * 2;
          date = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
          if (isNaN(date.getTime())) date = null;
        }
      } catch (_) { date = null; }

      // Resolve folder index. Special values:
      //   0xFFFD — continued from prev cabinet
      //   0xFFFE — continued to next cabinet
      //   0xFFFF — continued from prev & into next
      const special = (iFolder >= 0xFFFD);
      const folder = !special ? folders[iFolder] : null;
      // Listed by the cabinet, past the folders Loupe reads (the cap).
      const folderCapped = !special && iFolder >= maxFolders && iFolder < cFolders;
      const blocked = special || (folder && !folder.extractable);

      files.push({
        path, name, size,
        uoffFolderStart: uoff,
        iFolder, special,
        dosDate, dosTime, date,
        attribs,
        folder: folder || null,
        folderCapped,
        _extractionBlocked: blocked,
      });
    }

    // A folder continues from the previous cabinet of a set when a file
    // does (0xFFFD / 0xFFFF): that is the first folder. One continues into
    // the next cabinet when a file does (0xFFFE / 0xFFFF): the last.
    const contPrev = !!(flags & PREV_CAB) && files.some(e => e.iFolder === 0xFFFD || e.iFolder === 0xFFFF);
    const contNext = !!(flags & NEXT_CAB) && files.some(e => e.iFolder === 0xFFFE || e.iFolder === 0xFFFF);
    CabRenderer._walkFolders(bytes, folders, cbCFData, cFolders, contPrev, contNext);
    for (const e of files) {
      if (e.folder && e.folder.cont === 'prev') e._extractionBlocked = true;
    }

    // What the members' reads draw on: the load's decode budget (the
    // contents scan's own while it analyses this file), taken now because
    // the reads come later.
    // Without one (a caller with no app), a budget of its own: the
    // checkpoints a reader keeps are bounded by the work charged.
    let decodeBudget = (typeof window !== 'undefined' && window.app) ? window.app._decodeBudget || null : null;
    if (!decodeBudget && typeof CodecBudget !== 'undefined') decodeBudget = new CodecBudget();

    return {
      header: {
        cbCabinet, version: `${vMajor}.${vMinor}`,
        cFolders, cFiles, flags, setID, iCabinet,
        reservePresent: !!(flags & RESERVE_PRESENT),
        cbCFHeader, cbCFFolder, cbCFData,
        prevCabinet, nextCabinet,
      },
      folders,
      files,
      aggExhausted,
      foldersPastCap: cFolders - maxFolders,
      filesPastCap: cFiles - Math.min(cFiles, PARSER_LIMITS.MAX_ENTRIES),
      _bytes: bytes,
      _cbCFData: cbCFData,
      _decodeBudget: decodeBudget,
      _readers: [],
      _trail: null,
    };
  }

  // ── Data blocks (CFDATA) ──────────────────────────────────────────────
  //
  // A folder's data is a run of CFDATA blocks: an 8-byte header (checksum,
  // cbData, cbUncomp), the per-block reserve, then cbData bytes. A block
  // gives exactly cbUncomp bytes, at most 32,768. Stored: its bytes as
  // they are. MSZIP: "CK", then a raw deflate stream that ends in the
  // block, whose history is a 32 KiB window that each block writes from
  // its start (libmspack's model, checked by running cabextract on
  // generated cabinets), so a block is read after the ones before it.
  // Writers fill every block but a folder's last, and then the window is
  // the last 32 KiB of output; after a shorter block it is not (its tail
  // still holds older output, read by a later match that reaches back
  // past the short block's bytes), and readers that keep the output in
  // order read other bytes there. Such a folder is flagged
  // (`fd.shortBlock`). Window bytes no block has written are zeros.
  //
  // `_walkFolders` (at parse time) reads every block header, not the
  // data: each block's place, sizes, signature and checksum. It keeps, per
  // folder, the output of the sound blocks (`outTotal`) and the first
  // block that is not sound (`damage`). Its work is bounded by the file:
  // once the blocks walked add up to more bytes than the file holds, the
  // folders overlap and the walk stops.
  //
  // A member is read when asked for (`_readRange`): the folder's blocks
  // are inflated up to its end. A folder's reader keeps its place, so the
  // members of a folder read in order inflate it once. It keeps the
  // window, the last 32 KiB of output (the start of the next member) and,
  // every CHECKPOINT units of work, a checkpoint (its place and a copy of
  // the window), so a member read out of order, behind the reader or far
  // ahead of it, starts from the checkpoint before it: a read repeats at
  // most one checkpoint's worth of work. At most READERS_KEPT folders keep
  // a reader (CAB_CHECKPOINT_WORK, CAB_FOLDER_READERS in PARSER_LIMITS).
  // A block whose stream gives more than its header declares is stopped
  // at that size (Decompressor.inflateRawBlock); a folder is read up to
  // MAX_UNCOMPRESSED. A block's stream that ends before its data does is
  // read as the block: the bytes after it are not read, and the cabinet
  // says that a block holds some (`P._trail`), since tools differ on them
  // (libmspack takes a "CK" there as the next stream and writes what it
  // gives into the files). Writers end a block with its stream.
  //
  // Work is counted per block, in units of what one byte of output costs
  // to inflate (`_cost`): its output, plus for an MSZIP block the setup
  // of the decoder and each byte of its input past its output and a
  // little slack, for a stored block its header. That input is charged
  // because it can cost far more than the output: deflate data that is
  // mostly empty blocks, each rebuilding its code tables, takes about
  // 90 ns a byte and can give one byte of output for 65 KB. The same count
  // is charged to the load's decode budget, places the checkpoints, and
  // paces the clock: a read looks at it every CLOCK_EVERY units, is
  // charged the time it took when that is more than its units say, and
  // stops past READ_MS, with the reader where it stopped (the next read
  // goes on from there).

  static BLOCK_MAX = 32768;
  static WINDOW = 32768;
  static TAIL = 32768;
  // Measured with pako in Node, per block of 32 KiB: text 108 µs (5.7 KB
  // of input), incompressible data 91 µs (32.8 KB, stored inside the
  // deflate stream), fixed-Huffman literals 309 µs (34.6 KB); a block of
  // one byte 10 µs. A unit, a byte of output, is about 2.5 ns of a block
  // of text; setting up the decoder about 4,096 units. Input no larger
  // than the output is not charged by its size: ordinary deflate data
  // costs 0 to 3 units a byte of it, and a folder of incompressible data
  // (input = output) then costs about its output, not twice that. Input
  // past the output and a little slack (writers put at most 12 bytes of
  // framing on an incompressible block) is charged what it can cost: empty
  // dynamic blocks, 90 ns a byte, 36 units. What a charge cannot see is
  // what input that is no larger than the output is made of: a block of
  // empty dynamic blocks and matches, as large as its output, costs many
  // times a block of text per unit. The clock sees it: a read that took
  // longer than CLOCK_UNITS_PER_MS says for its units is charged the
  // difference, to the budget and towards the next checkpoint.
  static COST_MSZIP = 4096;   // setting up the decoder for one block
  static COST_OVER = 36;      // a byte of input past its output and SLACK
  static SLACK = 64;
  static COST_STORED = 64;    // a stored block's header
  static CLOCK_EVERY = 256 * 1024;
  // What a millisecond of a read costs at least, in units: 10 ns a unit,
  // three to four times a block of text, twice a folder of one-byte blocks.
  // Ordinary blocks do not reach it; blocks whose input is costlier than
  // its size says are charged what they took. The time is the load's: the
  // reads of every cabinet that draws on one decode budget add up, time
  // and charges (`_clockOf`), so many short reads, or many small
  // cabinets, are charged as one long read. The first CLOCK_GRACE_MS are
  // not counted (a decoder not yet compiled, a pause to collect garbage),
  // so ordinary reads are charged their work and nothing else.
  static CLOCK_UNITS_PER_MS = 100000;
  static CLOCK_GRACE_MS = 100;
  static CHECKPOINT = PARSER_LIMITS.CAB_CHECKPOINT_WORK;
  static READ_MS = PARSER_LIMITS.CAB_READ_MS;
  static READERS_KEPT = PARSER_LIMITS.CAB_FOLDER_READERS;

  // The work of one block (see above).
  static _cost(type, cbData, cbUncomp) {
    if (type === 0) return cbUncomp + CabRenderer.COST_STORED;
    const over = cbData - cbUncomp - CabRenderer.SLACK;
    return cbUncomp + CabRenderer.COST_MSZIP + (over > 0 ? CabRenderer.COST_OVER * over : 0);
  }

  // The clock of parse `P`'s reads: the one kept on the decode budget it
  // draws on (the top of the budget's chain), which a load resets with it.
  static _clockOf(P) {
    let b = P._decodeBudget;
    while (b && b.parent) b = b.parent;
    if (!b) return P._clock || (P._clock = { ms: 0, units: 0 });
    if (!b.clock) b.clock = { ms: 0, units: 0 };
    return b.clock;
  }

  // The cabinet checksum as Microsoft's writers and libmspack compute it:
  // the 32-bit little-endian words XORed together, the 1 to 3 bytes left
  // over taken as one more word, first byte most significant.
  static _csum(b, start, end, seed) {
    let c = seed | 0;
    let i = start;
    const words = start + ((end - start) & ~3);
    for (; i < words; i += 4) c ^= b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);
    const left = end - i;
    if (left === 3) c ^= (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
    else if (left === 2) c ^= (b[i] << 8) | b[i + 1];
    else if (left === 1) c ^= b[i];
    return c >>> 0;
  }

  // Does the block at `off` match its checksum? 0 means none was written.
  // It covers the data, then cbData and cbUncomp; with a per-block
  // reserve, some writers cover the reserve too, so either is taken.
  static _blockSumOk(b, off, dataOff, cbData, cbCFData) {
    const want = (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
    if (want === 0) return true;
    const d = CabRenderer._csum(b, dataOff, dataOff + cbData, 0);
    if (CabRenderer._csum(b, off + 4, off + 8, d) === want) return true;
    return cbCFData > 0 && CabRenderer._csum(b, off + 4, off + 8 + cbCFData, d) === want;
  }

  static _fmt(n) { return Number(n).toLocaleString('en-US'); }

  // Walk the block headers of every stored and MSZIP folder (see above).
  // A folder that continues from the previous cabinet of a set is not
  // walked (`cont = 'prev'`); in one that continues into the next, the
  // last block declares no output and ends the walk (`cont = 'next'`).
  static _walkFolders(bytes, folders, cbCFData, cFolders, contPrev, contNext) {
    const n = bytes.length;
    const fmt = CabRenderer._fmt;
    let left = n;   // bytes of blocks the file can still hold
    for (const fd of folders) {
      fd.outTotal = 0;
      fd.blocks = 0;
      fd.damage = null;
      fd.cont = '';
      fd.shortBlock = -1;
      fd._rd = null;
      if (!fd.extractable) continue;
      if (contPrev && fd.index === 0) { fd.cont = 'prev'; continue; }
      const last = contNext && fd.index === cFolders - 1;
      const stop = (why) => { fd.damage = { block: fd.blocks, why }; };
      let off = fd.coffCabStart;
      let prevOut = 0;
      for (let k = 0; k < fd.cCFData; k++) {
        if (off + 8 + cbCFData > n) {
          stop(off >= n ? `the file ends before it, at byte ${fmt(n)}` : 'the file ends inside its header');
          break;
        }
        const cbData = bytes[off + 4] | (bytes[off + 5] << 8);
        const cbUncomp = bytes[off + 6] | (bytes[off + 7] << 8);
        const dataOff = off + 8 + cbCFData;
        if (dataOff + cbData > n) {
          stop(`the file ends inside it: it declares ${fmt(cbData)} bytes of data from byte ${fmt(dataOff)}, and the file has ${fmt(n)}`);
          break;
        }
        const size = 8 + cbCFData + cbData;
        if (size > left) {
          stop("its data overlaps another folder's: the folders' data blocks add up to more bytes than the file holds");
          break;
        }
        left -= size;
        if (cbUncomp === 0) {
          if (last && k === fd.cCFData - 1) { fd.cont = 'next'; break; }
          stop('it declares no output');
          break;
        }
        if (cbUncomp > CabRenderer.BLOCK_MAX) {
          stop(`it declares ${fmt(cbUncomp)} bytes of output, more than the ${fmt(CabRenderer.BLOCK_MAX)} a data block holds`);
          break;
        }
        if (fd.typeCompress === 0 && cbData !== cbUncomp) {
          stop(`it is stored, yet declares ${fmt(cbData)} bytes of data and ${fmt(cbUncomp)} of output`);
          break;
        }
        if (fd.typeCompress === 1 && (cbData < 2 || bytes[dataOff] !== 0x43 || bytes[dataOff + 1] !== 0x4B)) {
          stop('it does not start with the MSZIP signature "CK"');
          break;
        }
        if (!CabRenderer._blockSumOk(bytes, off, dataOff, cbData, cbCFData)) {
          stop('its checksum does not match its data');
          break;
        }
        // A block after one shorter than a full block (see above).
        if (fd.typeCompress === 1 && k > 0 && prevOut < CabRenderer.BLOCK_MAX && fd.shortBlock < 0) fd.shortBlock = k - 1;
        prevOut = cbUncomp;
        fd.outTotal += cbUncomp;
        fd.blocks++;
        off = dataOff + cbData;
      }
    }
  }

  // Why member `e` cannot be read, known without inflating anything; null
  // when it can be. { skip } is the InnerFiles key for its row, { text }
  // what the view says when it is opened.
  static _memberStop(e) {
    if (e.special) return { skip: 'unsupported', text: 'it is split across the cabinets of a set' };
    const fd = e.folder;
    if (!fd && e.folderCapped) {
      return { skip: 'unreadable', capped: true, text: `its folder, number ${CabRenderer._fmt(e.iFolder)}, is past the first ${CabRenderer._fmt(PARSER_LIMITS.MAX_ENTRIES)} folders, the most Loupe reads` };
    }
    if (!fd) return { skip: 'unreadable', bad: true, text: `it names folder ${e.iFolder}, which the cabinet does not list` };
    if (!fd.extractable) return { skip: 'unsupported', text: `${fd.compressionLabel} is not unpacked here` };
    if (fd.cont === 'prev') return { skip: 'unsupported', text: 'its folder continues from the previous cabinet of a set' };
    const end = e.uoffFolderStart + e.size;
    if (end > PARSER_LIMITS.MAX_UNCOMPRESSED) {
      return { skip: 'unreadable', limit: true, text: `it ends past the ${fmtBytes(PARSER_LIMITS.MAX_UNCOMPRESSED)} Loupe unpacks from one folder` };
    }
    if (end <= fd.outTotal) return null;
    if (fd.damage) return { skip: 'unreadable', damage: true, text: CabRenderer._damageText(fd).what + ': ' + fd.damage.why };
    if (fd.cont === 'next') return { skip: 'unsupported', text: 'its folder continues into the next cabinet of a set' };
    return { skip: 'unreadable', past: true, text: `it ends at byte ${CabRenderer._fmt(end)} of its folder, whose data blocks give ${CabRenderer._fmt(fd.outTotal)}` };
  }

  static _damageText(fd) {
    return {
      what: `folder ${fd.index} of the cabinet is damaged at data block ${CabRenderer._fmt(fd.damage.block + 1)} of ${CabRenderer._fmt(fd.cCFData)}`,
      why: fd.damage.why,
    };
  }

  // Says that folder `fd` is damaged: medium when a member needs the
  // blocks from the damaged one on, info when none does.
  static _sayDamage(f, fd, needed) {
    if (!f || !fd.damage) return;
    const t = CabRenderer._damageText(fd);
    analysisIncomplete(f, t.what,
      t.why + (needed ? '; the files in it from there on were not read' : '; no file in the cabinet is stored there'),
      needed ? 'medium' : 'info');
  }

  // The reader of folder `fd` of parse `P` (see above).
  _readerOf(P, fd) {
    const list = P._readers;
    const i = list.indexOf(fd);
    if (i >= 0 && fd._rd) { list.splice(i, 1); list.push(fd); return fd._rd; }
    if (i >= 0) list.splice(i, 1);
    while (list.length >= CabRenderer.READERS_KEPT) list.shift()._rd = null;
    list.push(fd);
    fd._rd = {
      blk: 0, off: fd.coffCabStart, out: 0,
      win: fd.typeCompress === 1 ? new Uint8Array(CabRenderer.WINDOW) : null, filled: 0,
      tail: new Uint8Array(2 * CabRenderer.TAIL), tailLen: 0,
      cps: [], next: 0, since: 0,
    };
    return fd._rd;
  }

  // Puts reader `rd` of folder `fd` at checkpoint `cp`, or at the
  // folder's start when it is null.
  static _restore(fd, rd, cp) {
    rd.blk = cp ? cp.blk : 0;
    rd.off = cp ? cp.off : fd.coffCabStart;
    rd.out = cp ? cp.out : 0;
    rd.filled = cp ? cp.filled : 0;
    if (rd.win) { if (cp) rd.win.set(cp.win, 0); else rd.win.fill(0); }
    rd.tailLen = 0;
    rd.since = 0;
    let n = 0;
    while (n < rd.cps.length && rd.cps[n].out <= rd.out) n++;
    rd.next = n;
  }

  // Bytes [start, end) of folder `fd`'s output, end <= fd.outTotal:
  // { data }, or { why } with `damage` (a block that does not read: the
  // folder is cut there), `budget` (the decode budget is spent) or `time`
  // (the read ran past READ_MS).
  _readRange(P, fd, start, end) {
    const fmt = CabRenderer._fmt;
    if (!(end <= fd.outTotal) || start < 0 || start > end) return { why: 'it lies outside its folder' };
    const rd = this._readerOf(P, fd);
    // Where to start: the reader's place when it holds `start` or is
    // before it with no checkpoint between; else the last checkpoint at or
    // before `start` (the folder's start when there is none).
    const cps = rd.cps;
    let lo = 0, hi = cps.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (cps[mid].out <= start) lo = mid + 1; else hi = mid; }
    const cp = lo ? cps[lo - 1] : null;
    if (start < rd.out - rd.tailLen || (start > rd.out && cp && cp.out > rd.out)) CabRenderer._restore(fd, rd, cp);
    const res = new Uint8Array(end - start);
    if (start < rd.out) {
      const at = rd.tailLen - (rd.out - start);
      res.set(rd.tail.subarray(at, at + Math.min(end, rd.out) - start), 0);
    }
    const bytes = P._bytes, cbCFData = P._cbCFData, budget = P._decodeBudget;
    // The clock: looked at before the first block and every CLOCK_EVERY
    // units; what the load's reads have taken so far (`_clockOf`) is set
    // against what they were charged.
    const clk = CabRenderer._clockOf(P);
    const t0 = Date.now(), deadline = t0 + CabRenderer.READ_MS;
    let spent = 0, owed = 0, nextCheck = 0;
    try {
      while (rd.out < end) {
        if (spent >= nextCheck) {
          nextCheck = spent + CabRenderer.CLOCK_EVERY;
          const now = Date.now();
          // What the clock says the reads have cost, past what their blocks
          // were charged, is charged too (see CLOCK_UNITS_PER_MS).
          const more = (clk.ms + now - t0 - CabRenderer.CLOCK_GRACE_MS) * CabRenderer.CLOCK_UNITS_PER_MS - clk.units - spent - owed;
          if (more > 0) {
            owed += more;
            rd.since += more;
            if (budget && !budget.charge(more)) return { budget: true, why: budget.reason };
          }
          if (now > deadline) {
            return { time: true, why: `reading it took longer than the ${CabRenderer.READ_MS / 1000} s Loupe allows for one read` };
          }
        }
        // The walk checked this block's place and sizes (rd.out < outTotal).
        const off = rd.off;
        const cbData = bytes[off + 4] | (bytes[off + 5] << 8);
        const cbUncomp = bytes[off + 6] | (bytes[off + 7] << 8);
        const dataOff = off + 8 + cbCFData;
        const cost = CabRenderer._cost(fd.typeCompress, cbData, cbUncomp);
        if (budget && !budget.charge(cost)) return { budget: true, why: budget.reason };
        spent += cost;
        let out;
        if (fd.typeCompress === 0) {
          out = bytes.subarray(dataOff, dataOff + cbData);
        } else {
          const r = Decompressor.inflateRawBlock(bytes.subarray(dataOff + 2, dataOff + cbData), cbUncomp, rd.filled ? rd.win : null);
          if (!r) return { why: 'the deflate decoder is not available' };
          let why = '';
          if (r.over) why = `its deflate data gives more than the ${fmt(cbUncomp)} bytes its header declares`;
          else if (r.short) why = 'its deflate data ends before its deflate stream does';
          else if (r.error) why = `its deflate data does not inflate (${r.error})`;
          else if (r.data.length !== cbUncomp) why = `its deflate data gives ${fmt(r.data.length)} bytes where its header declares ${fmt(cbUncomp)}`;
          if (why) {
            // The folder ends before this block: what is before it still reads.
            fd.damage = { block: rd.blk, why };
            fd.blocks = rd.blk;
            fd.outTotal = rd.out;
            return { damage: true, why };
          }
          out = r.data;
          // Bytes after the block's stream (see above): the first block
          // met with some is said on the cabinet (`_readMember`).
          if (r.left > 0 && !P._trail) {
            const at = dataOff + cbData - r.left;
            P._trail = { folder: fd.index, block: rd.blk, blocks: fd.cCFData, left: r.left, ck: r.left >= 2 && bytes[at] === 0x43 && bytes[at + 1] === 0x4B };
          }
          // The window: this block's output from its start (see above).
          rd.win.set(out, 0);
          if (out.length > rd.filled) rd.filled = out.length;
        }
        const s = Math.max(start, rd.out), e = Math.min(end, rd.out + out.length);
        if (e > s) res.set(out.subarray(s - rd.out, e - rd.out), s - start);
        // The tail: the last TAIL bytes of output in order, in a buffer of
        // twice that, compacted when full (copies stay linear in the output).
        const T = CabRenderer.TAIL, tail = rd.tail;
        if (out.length >= T) {
          tail.set(out.subarray(out.length - T), 0);
          rd.tailLen = T;
        } else {
          if (rd.tailLen + out.length > tail.length) {
            const keep = Math.min(rd.tailLen, T);
            tail.copyWithin(0, rd.tailLen - keep, rd.tailLen);
            rd.tailLen = keep;
          }
          tail.set(out, rd.tailLen);
          rd.tailLen += out.length;
        }
        rd.out += out.length;
        rd.blk++;
        rd.off = dataOff + cbData;
        // Checkpoints: one past every CHECKPOINT units of work; the ones a
        // read passes again (after going back) are not made twice.
        rd.since += cost;
        if (rd.next < cps.length) {
          while (rd.next < cps.length && cps[rd.next].out <= rd.out) { rd.next++; rd.since = 0; }
        } else if (rd.since >= CabRenderer.CHECKPOINT && rd.out < fd.outTotal) {
          cps.push({ blk: rd.blk, off: rd.off, out: rd.out, filled: rd.filled, win: rd.win ? rd.win.slice() : null });
          rd.next = cps.length;
          rd.since = 0;
        }
      }
      return { data: res };
    } finally {
      clk.ms += Date.now() - t0;
      clk.units += spent + owed;
    }
  }

  // Member `e` of parse `P`: { data }, or { why } when it cannot be read.
  // Damage met on the way is said on the cabinet's findings.
  _readMember(P, e) {
    const st = CabRenderer._memberStop(e);
    if (st) return { why: st.text };
    const r = this._readRange(P, e.folder, e.uoffFolderStart, e.uoffFolderStart + e.size);
    const f = this._findings;
    if (P._trail && !P._trail.said && f) {
      const t = P._trail;
      t.said = true;
      const what = `Folder ${t.folder} of the cabinet has an MSZIP data block that holds ${CabRenderer._fmt(t.left)} byte${t.left === 1 ? '' : 's'} after its deflate stream ends (block ${CabRenderer._fmt(t.block + 1)} of ${CabRenderer._fmt(t.blocks)}${t.ck ? ', from a "CK", the mark of another MSZIP stream' : ''}): cabinet writers end a block with its stream, and cabinet tools differ on such bytes (libmspack, cabextract's library, takes a "CK" there as the next stream and writes what it gives into the files). Loupe reads each block as one stream and did not read them`;
      pushIOC(f, { type: IOC.PATTERN, value: what, severity: 'medium', bucket: 'externalRefs' });
      escalateRisk(f, 'medium', 'an MSZIP data block holds bytes after its stream');
    }
    if (r.data) return r;
    // Damage (a block that does not read) is medium. A read stopped by a
    // limit (the decode budget, READ_MS) makes the analysis incomplete and
    // says so, at info: a limit does not move the tier, as for a 7z.
    if (r.damage) CabRenderer._sayDamage(f, e.folder, true);
    else if (r.budget && f) analysisIncomplete(f, 'not every file in the cabinet was unpacked', r.why, 'info');
    else if (r.time && f) {
      analysisIncomplete(f, 'not every file in the cabinet was unpacked in time',
        `reading folder ${e.folder.index} took longer than the ${CabRenderer.READ_MS / 1000} s Loupe allows for one read; the files it did not reach were not analysed`, 'info');
    }
    return r;
  }

  _extractAndOpen(entry, wrap) {
    if (!entry || entry._extractionBlocked) return;
    try {
      const r = this._readMember(this._parsed, entry);
      if (!r.data) throw new Error(r.why);
      const name = entry.path.split('/').pop();
      const file = new File([r.data], name, { type: 'application/octet-stream' });
      wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
    } catch (e) {
      const why = Decompressor.reason(e);
      console.warn('CAB extract failed:', why);
      const toast = document.getElementById('toast');
      if (toast) {
        toast.textContent = `⚠ Extraction failed: ${why}`;
        toast.className = '';
        setTimeout(() => toast.className = 'hidden', 4000);
      }
    }
  }

  // ── Warnings — parallels ZipRenderer._checkWarnings ───────────────────

  _checkWarnings(files) {
    const w = [];

    // Shared archive-family warnings — see src/archive-analysis.js.
    // 'cabinet' is the human label used in the Zip-Slip / Tar-Slip
    // message so the warning reads naturally for CAB-specific cases.
    for (const warning of ArchiveAnalysis.buildCommonWarnings(files, { kind: 'cabinet', carried: this._carried === true })) {
      w.push(warning);
    }

    // CAB-specific: split entries.
    const split = files.filter(e => e.special);
    if (split.length) {
      w.push({ sev: 'medium', msg: `📦 ${split.length} entry/entries are split across cabinets — payload is incomplete on its own` });
    }

    return w;
  }

  _isDoubleExt(path) {
    return ArchiveAnalysis.isDoubleExt(path);
  }

  // ── Security analysis ─────────────────────────────────────────────────

  async analyzeForSecurity(buffer, fileName) {
    const f = {
      risk: 'low', hasMacros: false, macroSize: 0, macroHash: '',
      autoExec: [], modules: [], externalRefs: [], metadata: {},
      signatureMatches: [],
    };
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);

    let parsed;
    try { parsed = this._parse(bytes); }
    catch (e) {
      // Its listing could not be read: nothing inside was analysed.
      analysisIncomplete(f, 'the cabinet could not be read', e.message, 'medium');
      return f;
    }

    // The members are read from this parse (`_readMember`), whether or not
    // the cabinet is ever shown (the contents scan analyses a cabinet
    // inside a container without rendering it); damage met while reading
    // them is said on these findings.
    if (!this._parsed) this._parsed = parsed;
    const P = this._parsed;
    this._findings = f;

    f.metadata = {
      'CAB Version': parsed.header.version,
      'Total Size': fmtBytes(parsed.header.cbCabinet),
      'Folders': parsed.folders.length,
      'Files': parsed.files.length,
      'Set ID': parsed.header.setID,
      'Cabinet Index': parsed.header.iCabinet,
    };
    if (parsed.header.prevCabinet) f.metadata['Previous Cabinet'] = parsed.header.prevCabinet;
    if (parsed.header.nextCabinet) f.metadata['Next Cabinet'] = parsed.header.nextCabinet;

    // Members for the contents scan: those of stored and MSZIP folders are
    // read when asked for. The ones that cannot be (LZX / Quantum, split
    // across a set, damaged, past their folder's end) are listed as not
    // analysed, so their rows say so rather than showing nothing.
    // A read that stops for time or for the decode budget says so on the
    // member's row too (InnerFiles.stop: `unpacktime`, `budget`): the
    // reader's own time limit, or the decode budget, not the contents
    // scan's limits.
    const stopped = { past: 0, limit: 0, bad: 0, capped: 0 };
    const forget = () => { for (const fd of P._readers) fd._rd = null; P._readers.length = 0; };
    f._innerFiles = parsed.files.filter(e => e && e.size > 0).map((e) => {
      const st = CabRenderer._memberStop(e);
      if (!st) {
        // A read is synchronous: what it charged to the decode budget,
        // and to the clock kept on it, is counted on the budget itself
        // (`how.account`, InnerFiles.counted). Given back, the folders'
        // readers are let go: the files read again cost what they cost
        // the first time.
        return InnerFiles.entry(e.path, e.size, (how) => InnerFiles.counted(how, [[P._decodeBudget, P._decodeBudget]], () => {
          const r = this._readMember(P, e);
          if (r.data) return r.data;
          if (r.time) throw InnerFiles.stop('unpacktime', r.why);
          if (r.budget) throw InnerFiles.stop('budget', r.why);
          return null;
        }, forget));
      }
      if (st.damage) e.folder._needed = true;
      for (const k of Object.keys(stopped)) if (st[k]) stopped[k]++;
      return st.skip === 'unsupported' ? InnerFiles.skipped(e.path, e.size, 'unsupported') : InnerFiles.unreadable(e.path, e.size);
    });
    for (const fd of parsed.folders) CabRenderer._sayDamage(f, fd, !!fd._needed);
    const files = (n) => (n === 1 ? 'a file' : CabRenderer._fmt(n) + ' files');
    if (stopped.past) {
      analysisIncomplete(f, `${files(stopped.past)} of the cabinet ${stopped.past === 1 ? 'runs' : 'run'} past the end of ${stopped.past === 1 ? 'its' : 'their'} folder's data`,
        'the folder\'s data blocks give fewer bytes than the file list places in it', 'medium');
    }
    if (stopped.limit) {
      analysisIncomplete(f, `${files(stopped.limit)} of the cabinet ${stopped.limit === 1 ? 'lies' : 'lie'} past the ${fmtBytes(PARSER_LIMITS.MAX_UNCOMPRESSED)} Loupe unpacks from one folder`, '', 'medium');
    }
    if (stopped.bad) {
      analysisIncomplete(f, `${files(stopped.bad)} of the cabinet ${stopped.bad === 1 ? 'names a folder' : 'name folders'} the cabinet does not list`, '', 'medium');
    }
    // The caps on the tables (MAX_ENTRIES folders, MAX_ENTRIES files).
    const cap = CabRenderer._fmt(PARSER_LIMITS.MAX_ENTRIES);
    if (parsed.foldersPastCap) {
      analysisIncomplete(f, `${CabRenderer._fmt(parsed.foldersPastCap)} of the cabinet's ${CabRenderer._fmt(parsed.header.cFolders)} folders ${parsed.foldersPastCap === 1 ? 'is' : 'are'} past the first ${cap}, the most Loupe reads`,
        stopped.capped ? `${files(stopped.capped)} in them ${stopped.capped === 1 ? 'was' : 'were'} not analysed` : 'no file of the cabinet is in them',
        stopped.capped ? 'medium' : 'info');
    }
    if (parsed.filesPastCap) {
      analysisIncomplete(f, `${files(parsed.filesPastCap)} of the cabinet ${parsed.filesPastCap === 1 ? 'is' : 'are'} past the first ${cap}, the most Loupe lists`,
        `the cabinet lists ${CabRenderer._fmt(parsed.header.cFiles)} files; the rest were neither listed nor analysed`, 'medium');
    }
    // A short MSZIP block before a folder's last (see "Data blocks").
    const shortFd = parsed.folders.filter(fd => fd.shortBlock >= 0);
    if (shortFd.length) {
      const fd = shortFd[0];
      const what = `${shortFd.length === 1 ? 'Folder ' + fd.index + ' of the cabinet has' : CabRenderer._fmt(shortFd.length) + ' folders of the cabinet have'} an MSZIP data block shorter than 32 KiB before the last one (block ${CabRenderer._fmt(fd.shortBlock + 1)} of folder ${fd.index}): cabinet writers fill every block but the last, and cabinet tools differ on what a later block reads back across it. Loupe reads it as libmspack (cabextract) does`;
      pushIOC(f, { type: IOC.PATTERN, value: what, severity: 'medium', bucket: 'externalRefs' });
      escalateRisk(f, 'medium', 'a cabinet laid out as no writer lays one out');
    }

    // Compression breakdown (per-folder)
    for (const fd of parsed.folders) {
      pushIOC(f, {
        type: IOC.INFO,
        value: `Folder ${fd.index}: ${fd.compressionLabel} · ${fd.cCFData} data block${fd.cCFData !== 1 ? 's' : ''}`,
        severity: 'info',
        bucket: 'externalRefs',
      });
    }
    if (parsed.folders.some(fd => !fd.extractable)) {
      pushIOC(f, {
        type: IOC.INFO,
        value: 'LZX/Quantum folder(s) present — extraction not supported in-browser',
        severity: 'info',
        bucket: 'externalRefs',
      });
    }
    if (parsed.header.prevCabinet || parsed.header.nextCabinet) {
      pushIOC(f, {
        type: IOC.PATTERN,
        value: 'Split cabinet (part of a multi-volume set) — contents may be incomplete without the companion file(s)',
        severity: 'medium',
        bucket: 'externalRefs',
      });
      if (f.risk === 'low') escalateRisk(f, 'medium');
    }
    if (parsed.header.reservePresent) {
      pushIOC(f, {
        type: IOC.INFO,
        value: `Reserve area present (CFHEADER ${parsed.header.cbCFHeader} B · CFFOLDER ${parsed.header.cbCFFolder} B · CFDATA ${parsed.header.cbCFData} B)`,
        severity: 'info',
        bucket: 'externalRefs',
      });
    }

    if (parsed.aggExhausted) {
      const aggBudget = (typeof window !== 'undefined' && window.app)
        ? window.app._archiveBudget : null;
      pushIOC(f, {
        type: IOC.INFO,
        value: aggBudget && aggBudget.reason ? aggBudget.reason : 'Aggregate archive-expansion budget exhausted — CAB entry listing was truncated',
        severity: 'info',
        bucket: 'externalRefs',
      });
    }

    // Warnings → externalRefs + risk
    const warnings = this._checkWarnings(parsed.files);
    for (const w of warnings) {
      pushIOC(f, { type: IOC.PATTERN, url: w.msg, severity: w.sev , bucket: 'externalRefs' });
      if (w.sev === 'high') escalateRisk(f, 'high');
      else if (w.sev === 'medium' && f.risk !== 'high') escalateRisk(f, 'medium');
    }

    // Surface executable/script paths as FILE_PATH IOCs (same grammar as zip-renderer)
    // (A cabinet a program carries: listed, not rated by the names.)
    const dangerous = this._carried === true ? [] : parsed.files.filter(e => CabRenderer.EXEC_EXTS.has((e.path || '').split('.').pop().toLowerCase()));
    if (dangerous.length) {
      pushIOC(f, { type: IOC.PATTERN, url: `${dangerous.length} executable/script file(s) inside cabinet`, severity: 'high' , bucket: 'externalRefs' });
      escalateRisk(f, 'high');
      for (const e of dangerous.slice(0, 50)) {
        pushIOC(f, { type: IOC.FILE_PATH, url: e.path, severity: 'high' , bucket: 'externalRefs' });
      }
    }

    // Listing: path IOCs for every file, capped so pathological cabs
    // don't flood the sidebar. Useful as pivot data for triage.
    const listingCap = 100;
    for (const e of parsed.files.slice(0, listingCap)) {
      if (dangerous.includes(e)) continue;
      pushIOC(f, { type: IOC.FILE_PATH, url: e.path, severity: 'info' , bucket: 'externalRefs' });
    }
    if (parsed.files.length > listingCap) {
      pushIOC(f, { type: IOC.INFO, url: `+${parsed.files.length - listingCap} more file path(s) truncated`, severity: 'info' , bucket: 'externalRefs' });
    }

    return f;
  }
}
