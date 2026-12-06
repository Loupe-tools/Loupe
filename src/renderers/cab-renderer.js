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
      const blocked = special || (folder && !folder.extractable);

      files.push({
        path, name, size,
        uoffFolderStart: uoff,
        iFolder, special,
        dosDate, dosTime, date,
        attribs,
        folder,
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
    const decodeBudget = (typeof window !== 'undefined' && window.app) ? window.app._decodeBudget || null : null;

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
      _bytes: bytes,
      _cbCFData: cbCFData,
      _decodeBudget: decodeBudget,
      _readers: [],
    };
  }

  // ── Data blocks (CFDATA) ──────────────────────────────────────────────
  //
  // A folder's data is a run of CFDATA blocks: an 8-byte header (checksum,
  // cbData, cbUncomp), the per-block reserve, then cbData bytes. A block
  // gives exactly cbUncomp bytes, at most 32,768. Stored: its bytes as
  // they are. MSZIP: "CK", then a raw deflate stream that ends in the
  // block and whose history is the folder's output before it (its last
  // 32 KiB), so a block is read after the ones before it.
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
  // members of a folder read in order inflate it once. It keeps the last
  // 32 KiB of output (the next block's history and the start of the next
  // member) and, every CHECKPOINT bytes of output, a copy of it, so a
  // member read out of order restarts from the checkpoint before it, not
  // from the folder's start. At most READERS_KEPT folders keep a reader
  // (CAB_CHECKPOINT_BYTES, CAB_FOLDER_READERS in PARSER_LIMITS).
  // A block whose stream gives more than its header declares is stopped
  // at that size (Decompressor.inflateRawBlock). Each block's output, at
  // least BLOCK_COST, is charged to the load's decode budget; a folder is
  // read up to MAX_UNCOMPRESSED.

  static BLOCK_MAX = 32768;
  // What a block costs of the decode budget at least: setting up the
  // decoder for a block of one byte takes about as long as inflating 4 KiB.
  static BLOCK_COST = 4096;
  static HISTORY = 32768;
  static CHECKPOINT = PARSER_LIMITS.CAB_CHECKPOINT_BYTES;
  static READERS_KEPT = PARSER_LIMITS.CAB_FOLDER_READERS;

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
      fd._rd = null;
      if (!fd.extractable) continue;
      if (contPrev && fd.index === 0) { fd.cont = 'prev'; continue; }
      const last = contNext && fd.index === cFolders - 1;
      const stop = (why) => { fd.damage = { block: fd.blocks, why }; };
      let off = fd.coffCabStart;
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
    fd._rd = { blk: 0, off: fd.coffCabStart, out: 0, hist: new Uint8Array(2 * CabRenderer.HISTORY), histLen: 0, cps: [] };
    return fd._rd;
  }

  // Bytes [start, end) of folder `fd`'s output, end <= fd.outTotal:
  // { data }, or { why } with `damage` (a block that does not read: the
  // folder is cut there) or `budget` (the decode budget is spent).
  _readRange(P, fd, start, end) {
    const H = CabRenderer.HISTORY;
    const fmt = CabRenderer._fmt;
    if (!(end <= fd.outTotal) || start < 0 || start > end) return { why: 'it lies outside its folder' };
    const rd = this._readerOf(P, fd);
    // Behind what the reader still holds: back to the checkpoint before it.
    if (start < rd.out - rd.histLen) {
      let cp = null;
      for (const c of rd.cps) { if (c.out > start) break; cp = c; }
      rd.blk = cp ? cp.blk : 0;
      rd.off = cp ? cp.off : fd.coffCabStart;
      rd.out = cp ? cp.out : 0;
      rd.histLen = cp ? cp.hist.length : 0;
      if (cp) rd.hist.set(cp.hist, 0);
    }
    const res = new Uint8Array(end - start);
    if (start < rd.out) {
      const at = rd.histLen - (rd.out - start);
      res.set(rd.hist.subarray(at, at + Math.min(end, rd.out) - start), 0);
    }
    const bytes = P._bytes, cbCFData = P._cbCFData, budget = P._decodeBudget;
    while (rd.out < end) {
      // The walk checked this block's place and sizes (rd.out < outTotal).
      const off = rd.off;
      const cbData = bytes[off + 4] | (bytes[off + 5] << 8);
      const cbUncomp = bytes[off + 6] | (bytes[off + 7] << 8);
      const dataOff = off + 8 + cbCFData;
      if (budget && !budget.charge(Math.max(cbUncomp, CabRenderer.BLOCK_COST))) return { budget: true, why: budget.reason };
      let out;
      if (fd.typeCompress === 0) {
        out = bytes.subarray(dataOff, dataOff + cbData);
      } else {
        const dict = rd.histLen ? rd.hist.subarray(Math.max(0, rd.histLen - H), rd.histLen) : null;
        const r = Decompressor.inflateRawBlock(bytes.subarray(dataOff + 2, dataOff + cbData), cbUncomp, dict);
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
      }
      const s = Math.max(start, rd.out), e = Math.min(end, rd.out + out.length);
      if (e > s) res.set(out.subarray(s - rd.out, e - rd.out), s - start);
      // The history: the last H bytes of output, in a buffer of 2H that is
      // compacted when full (copies stay linear in the output).
      const hist = rd.hist;
      if (out.length >= H) {
        hist.set(out.subarray(out.length - H), 0);
        rd.histLen = H;
      } else {
        if (rd.histLen + out.length > hist.length) {
          const keep = Math.min(rd.histLen, H);
          hist.copyWithin(0, rd.histLen - keep, rd.histLen);
          rd.histLen = keep;
        }
        hist.set(out, rd.histLen);
        rd.histLen += out.length;
      }
      rd.out += out.length;
      rd.blk++;
      rd.off = dataOff + cbData;
      const lastCp = rd.cps.length ? rd.cps[rd.cps.length - 1].out : 0;
      if (rd.out - lastCp >= CabRenderer.CHECKPOINT && rd.out < fd.outTotal) {
        rd.cps.push({ blk: rd.blk, off: rd.off, out: rd.out, hist: hist.slice(Math.max(0, rd.histLen - H), rd.histLen) });
      }
    }
    return { data: res };
  }

  // Member `e` of parse `P`: { data }, or { why } when it cannot be read.
  // Damage met on the way is said on the cabinet's findings.
  _readMember(P, e) {
    const st = CabRenderer._memberStop(e);
    if (st) return { why: st.text };
    const r = this._readRange(P, e.folder, e.uoffFolderStart, e.uoffFolderStart + e.size);
    if (r.data) return r;
    const f = this._findings;
    if (r.damage) CabRenderer._sayDamage(f, e.folder, true);
    else if (r.budget && f) analysisIncomplete(f, 'not every file in the cabinet was unpacked', r.why, 'medium');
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
    for (const warning of ArchiveAnalysis.buildCommonWarnings(files, { kind: 'cabinet' })) {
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
    const stopped = { past: 0, limit: 0, bad: 0 };
    f._innerFiles = parsed.files.filter(e => e && e.size > 0).map((e) => {
      const st = CabRenderer._memberStop(e);
      if (!st) return InnerFiles.entry(e.path, e.size, () => this._readMember(P, e).data || null);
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
    const dangerous = parsed.files.filter(e => CabRenderer.EXEC_EXTS.has((e.path || '').split('.').pop().toLowerCase()));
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
