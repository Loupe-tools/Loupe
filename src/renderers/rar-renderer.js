'use strict';
// ════════════════════════════════════════════════════════════════════════════
// rar-renderer.js — RAR archive analyser
//
// Parses both RAR v4 ("Rar!\x1A\x07\x00") and RAR v5 ("Rar!\x1A\x07\x01\x00")
// headers to enumerate file entries, their sizes, timestamps, and the
// compression / encryption flags.
//
// Store (uncompressed) entries are extractable for drill-down when not
// encrypted. Compressed entries (proprietary LZSS/PPMd) remain listing-only
// because no small pure-JS decoder is shipped.
//
// The listing still surfaces exec/script classifications, encrypted-header
// detection, solid/multi-volume flags, etc. A banner explains the limits.
//
// Emits the usual archive signals (exec/script/HTA/LNK content, double
// extensions, nested archives, path-traversal patterns, encrypted
// headers, solid / multi-volume flags).
//
// Depends on: constants.js (IOC, PARSER_LIMITS, fmtBytes,
//             pushIOC), ArchiveTree (archive-tree.js)
// ════════════════════════════════════════════════════════════════════════════
class RarRenderer {

  // Delegates to the shared `ArchiveAnalysis` helper so ZIP / RAR / 7z /
  // CAB all agree on the classifier set. The alias keeps legacy
  // `RarRenderer.EXEC_EXTS.has(...)` call sites working unchanged.
  static EXEC_EXTS = ArchiveAnalysis.EXEC_EXTS;
  static DECOY_EXTS = ArchiveAnalysis.DECOY_EXTS;

  // ── Render ────────────────────────────────────────────────────────────

  async render(buffer, fileName) {
    const wrap = document.createElement('div');
    wrap.className = 'zip-view';
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);

    const banner = document.createElement('div');
    banner.className = 'doc-extraction-banner';
    banner.innerHTML = '<strong>RAR Archive</strong> — Loupe lists contents and extracts <em>store</em> (uncompressed) entries for drill-down. Compressed entries (LZSS/PPMd) remain listing-only because the algorithms are proprietary.';
    wrap.appendChild(banner);

    let parsed;
    try {
      parsed = this._parse(bytes);
    } catch (e) {
      const err = document.createElement('div');
      err.style.cssText = 'padding:12px 20px;color:var(--risk-high);';
      err.textContent = `⚠ Failed to parse RAR archive: ${e.message}`;
      wrap.appendChild(err);
      return wrap;
    }

    this._parsed = parsed;

    // Summary chip
    const files = parsed.files.length;
    const totalSize = parsed.files.reduce((s, e) => s + (e.size || 0), 0);
    const totalPacked = parsed.files.reduce((s, e) => s + (e.packedSize || 0), 0);
    const summ = document.createElement('div');
    summ.className = 'zip-summary';
    const bits = [`RAR ${parsed.version}`];
    if (parsed.solid) bits.push('<span style="color:var(--risk-med)">solid</span>');
    if (parsed.encryptedHeaders) bits.push('<span style="color:var(--risk-high)">encrypted headers</span>');
    if (parsed.multiVolume) bits.push('<span style="color:var(--risk-med)">multi-volume</span>');
    if (parsed.recoveryRecord) bits.push('recovery record');
    summ.innerHTML = `${files} file${files !== 1 ? 's' : ''} — ${fmtBytes(totalSize)} uncompressed` +
      (totalPacked ? ` / ${fmtBytes(totalPacked)} packed` : '') +
      ` · ${bits.join(' · ')}`;
    wrap.appendChild(summ);

    // Per-archive warnings
    const warnings = this._checkWarnings(parsed);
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

    // File browser. Store (uncompressed) entries carry `data` (or a slice ref)
    // so _maybeOpenRarEntry can turn them into real drill-down Files.
    // Compressed or encrypted entries stay locked (encrypted:true or no data).
    const archEntries = parsed.files.map(f => {
      const e = {
        path: f.path,
        dir: !!f.isDir,
        size: f.size,
        compressedSize: f.packedSize,
        date: f.date || null,
        encrypted: !!f.encrypted,
        _rarRef: f,
      };
      if (f.data) e.data = f.data;
      return e;
    });

    const tree = ArchiveTree.render({
      entries: archEntries,
      onOpen: (entry) => this._maybeOpenRarEntry(entry, wrap),
      execExts: RarRenderer.EXEC_EXTS,
      decoyExts: RarRenderer.DECOY_EXTS,
      showCompressed: true,
      showDate: true,
      verdicts: true,
      expandAll: 'auto',
    });
    wrap.appendChild(tree);

    return wrap;
  }

  // ── Parsing ───────────────────────────────────────────────────────────

  _parse(bytes) {
    if (bytes.length < 8) throw new Error('Buffer too small for RAR header');
    if (bytes[0] !== 0x52 || bytes[1] !== 0x61 || bytes[2] !== 0x72 || bytes[3] !== 0x21
      || bytes[4] !== 0x1A || bytes[5] !== 0x07) {
      throw new Error('RAR signature missing');
    }
    // Byte 6: 0x00 = RAR 1.5 – 4.x ; 0x01 = RAR 5.x (followed by 0x00).
    if (bytes[6] === 0x00) {
      return this._parseV4(bytes);
    } else if (bytes[6] === 0x01) {
      if (bytes[7] !== 0x00) throw new Error('Malformed RAR5 signature');
      return this._parseV5(bytes);
    } else {
      throw new Error(`Unknown RAR variant byte 0x${bytes[6].toString(16)}`);
    }
  }

  // ── RAR4 parser ───────────────────────────────────────────────────────
  //
  // RAR4 block layout:
  //   HEAD_CRC   u16
  //   HEAD_TYPE  u8   (0x73 main, 0x74 file, 0x7A newsub, 0x7B end, …)
  //   HEAD_FLAGS u16
  //   HEAD_SIZE  u16
  //   [ADD_SIZE  u32] — present if flags & 0x8000 (LHD_LONG_BLOCK)
  //   … type-specific body …
  //
  // For FILE blocks the body carries packed/unpacked sizes, name length,
  // file attributes, and the filename. We walk until we hit HEAD_TYPE
  // 0x7B (end-of-archive) or run out of buffer.
  _parseV4(bytes) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let off = 7; // skip the 7-byte marker block
    const files = [];
    let solid = false;
    let multiVolume = false;
    let encryptedHeaders = false;
    let recoveryRecord = false;
    let passedMainHeader = false;
    // H5: aggregate archive-expansion budget shared across the recursive
    // drill-down chain (top-level ZIP → JAR → MSIX → 7z → RAR…). When
    // exhausted, we stop appending entries and surface the cap upstream.
    const aggBudget = (typeof window !== 'undefined' && window.app)
      ? window.app._archiveBudget
      : null;
    let aggExhausted = false;


    const MAX_BLOCKS = PARSER_LIMITS.MAX_ENTRIES * 2;
    for (let iter = 0; iter < MAX_BLOCKS; iter++) {
      if (off + 7 > bytes.length) break;
      const _headCrc = dv.getUint16(off, true);
      const headType = bytes[off + 2];
      const headFlags = dv.getUint16(off + 3, true);
      const headSize = dv.getUint16(off + 5, true);
      if (headSize < 7) break; // malformed
      let addSize = 0;
      // Body begins immediately after the 7-byte header prefix. For FILE_HEAD
      // blocks the generic ADD_SIZE field and the body's first field PACK_SIZE
      // occupy the SAME 4 bytes at off+7 (see unrar TechInfo.txt §3.3 "File
      // header" — PACK_SIZE is ADD_SIZE for FILE blocks). Advancing bodyOff
      // to off+11 would shift every subsequent read by 4 bytes and make
      // NAME_SIZE land on garbage, silently truncating the listing.
      const bodyOff = off + 7;
      if (headFlags & 0x8000) {
        if (off + 11 > bytes.length) break;
        addSize = dv.getUint32(off + 7, true); // used only for blockEnd math below
      }
      const blockEnd = off + headSize + addSize;
      if (blockEnd > bytes.length || headSize > 0x10000) break;

      if (headType === 0x73) {
        // MAIN_HEAD
        passedMainHeader = true;
        if (headFlags & 0x0001) multiVolume = true;    // MHD_VOLUME
        if (headFlags & 0x0008) solid = true;          // MHD_SOLID
        if (headFlags & 0x0080) encryptedHeaders = true; // MHD_PASSWORD (headers+data)
        if (headFlags & 0x0002) ; // MHD_COMMENT
        // RR flag (recovery record) is 0x0040 on older versions.
        if (headFlags & 0x0040) recoveryRecord = true;
      } else if (headType === 0x74) {
        // FILE_HEAD — bodyOff points at the file-header body.
        //   u32 PACK_SIZE     — already the low 32 bits of add_size usually
        //   u32 UNP_SIZE
        //   u8  HOST_OS
        //   u32 FILE_CRC
        //   u32 FTIME (DOS)
        //   u8  UNP_VER
        //   u8  METHOD
        //   u16 NAME_SIZE
        //   u32 ATTR
        //   [u32 HIGH_PACK_SIZE] if LHD_LARGE (0x0100)
        //   [u32 HIGH_UNP_SIZE ] if LHD_LARGE
        //   name[NAME_SIZE]
        //   [SALT (8 bytes)] if LHD_SALT (0x0400)
        //   [EXT_TIME] if LHD_EXTTIME (0x1000)
        if (bodyOff + 25 > bytes.length) break;
        let bp = bodyOff;
        let packSize = dv.getUint32(bp, true); bp += 4;
        let unpSize  = dv.getUint32(bp, true); bp += 4;
        const hostOs   = bytes[bp]; bp += 1;
        /* const fileCrc  = */ dv.getUint32(bp, true); bp += 4;
        const ftime    = dv.getUint32(bp, true); bp += 4;
        /* const unpVer = */ bytes[bp]; bp += 1;
        const method   = bytes[bp]; bp += 1;
        const nameSize = dv.getUint16(bp, true); bp += 2;
        const attr     = dv.getUint32(bp, true); bp += 4;
        if (headFlags & 0x0100) { // LHD_LARGE
          if (bp + 8 > bytes.length) break;
          const highPack = dv.getUint32(bp, true); bp += 4;
          const highUnp  = dv.getUint32(bp, true); bp += 4;
          packSize += highPack * 0x100000000;
          unpSize  += highUnp  * 0x100000000;
        }
        if (bp + nameSize > bytes.length) break;
        const nameBytes = bytes.subarray(bp, bp + nameSize);
        let name;
        if (headFlags & 0x0200) { // LHD_UNICODE — dual ASCII/Unicode encoding
          const nul = nameBytes.indexOf(0);
          if (nul >= 0) {
            name = new TextDecoder('utf-8', { fatal: false }).decode(nameBytes.subarray(0, nul));
            // Remainder is a compressed Unicode table; fall back to ASCII head.
          } else {
            name = new TextDecoder('utf-8', { fatal: false }).decode(nameBytes);
          }
        } else {
          name = new TextDecoder('utf-8', { fatal: false }).decode(nameBytes);
        }
        const path = name.replace(/\\/g, '/');
        const encrypted = !!(headFlags & 0x0004); // LHD_PASSWORD
        // RAR4 LHD_DIRECTORY is flags & 0xE0 === 0xE0 (equality, not
        // "any bit set in the mask" — the lower dictionary-size bits
        // share 0xE0). The Windows DIR attribute is platform-specific
        // so we accept either signal.
        const isDir = ((headFlags & 0xE0) === 0xE0) && !!(attr & 0x10);
        // Fallback for RAR4 dirs on non-Windows hosts: METHOD=0x30
        // (stored) + size=0 + DIR attribute bit.
        const dir2 = (method === 0x30 && unpSize === 0 && !!(attr & 0x10));
        const date = this._dosDate(ftime);
        if (encrypted) encryptedHeaders = encryptedHeaders || encrypted;
        // H5: gate the push against the shared aggregate budget. The
        // per-archive `MAX_ENTRIES` cap below still fires for a single
        // pathological RAR; this consult fires when the *recursion*
        // through nested archives has already burned through the
        // shared budget.
        if (aggBudget && !aggBudget.consume(1, unpSize | 0)) {
          aggExhausted = true;
          break;
        }
        const fileObj = {
          path,
          size: unpSize,
          packedSize: packSize,
          date,
          method,
          attr,
          hostOs,
          encrypted,
          isDir: dir2 || isDir,
          headFlags,
        };
        // Store-method (0x30) candidates record their payload offset; solid
        // archives defer slicing until we know which entry ends the block.
        if (method === 0x30 && !encrypted && !(dir2 || isDir) && packSize > 0) {
          fileObj.dataStart = off + headSize;
        }
        files.push(fileObj);
        if (files.length >= PARSER_LIMITS.MAX_ENTRIES) break;

      } else if (headType === 0x7B) {
        // END_ARC
        break;
      } else if (!passedMainHeader && headType !== 0x72) {
        // Something is wrong — expected MAIN before FILE.
        // (0x72 is MARK_HEAD which we already skipped via the offset.)
      }

      off = blockEnd;
      if (off <= 0 || off > bytes.length) break;
    }

    this._attachRar4StorePayloads(files, bytes, solid);

    return {
      version: '4',
      solid, multiVolume, encryptedHeaders, recoveryRecord,
      files,
      aggExhausted,
      aggReason: aggExhausted && aggBudget ? aggBudget.reason : '',
    };
  }


  // ── RAR5 parser ───────────────────────────────────────────────────────
  //
  // RARLAB's "RAR 5.0 archive format" description. Each block:
  //   uint32 header_crc32
  //   vint   header_size          — size of the rest of the header (RAR 5
  //                                 writes at most 3 bytes: 2 MiB)
  //   vint   header_type          — 1 main, 2 file, 3 service, 4 encryption,
  //                                 5 end of archive
  //   vint   header_flags         — 0x0001 extra area, 0x0002 data area
  //   [vint  extra_area_size]
  //   [vint  data_size]
  //   … type-specific fields …
  //   [extra area]                — the last extra_area_size bytes of the
  //                                 header: records of vint size (of type
  //                                 and data), vint type, data
  //   [data]                      — after the header
  //
  // Every field is read inside the header that holds it, and a name is
  // read inside its header: nothing a header claims reaches past it.
  //
  // Whether a member's data is encrypted, and where it starts, is read
  // twice: as RAR's own tools read it (`_rar5ExtraRar`: the area at the
  // header's end, skipped when it would start inside the fields; the walk
  // stops at a record whose size runs past the area, before its type) and
  // as libarchive reads it (`_rar5ExtraLibarchive`: the area right after
  // the name, each record type read field by field, a crypt record marked
  // before its size is checked). Where the two disagree a member is read
  // as stored data when either would write it out, and the archive is
  // flagged as read differently by different tools.
  //
  // Every way the walk ends before the end of the file is recorded
  // (`stop`, `trailing`) with the byte it stopped at. Service headers
  // that carry an NTFS alternate data stream (STM) are listed as members
  // named `file:stream`; the others (comment, quick open, ACL, recovery
  // record) are counted.
  _parseV5(bytes) {
    let off = 8; // skip 8-byte RAR5 signature
    const files = [];
    let solid = false;
    let multiVolume = false;
    let encryptedHeaders = false;
    let recoveryRecord = false;
    const services = {};
    const ambiguous = [];
    let stop = null, trailing = null, longNames = 0, namesCut = 0;
    // H5: aggregate archive-expansion budget — see `_parseV4` for context.
    const aggBudget = (typeof window !== 'undefined' && window.app)
      ? window.app._archiveBudget
      : null;
    let aggExhausted = false;
    const HEADER_MAX = 2 * 1024 * 1024;
    const NAME_MAX = PARSER_LIMITS.RAR5_NAME_MAX;
    let nameBudget = PARSER_LIMITS.RAR5_NAMES_TOTAL;
    const fmt = (n) => n.toLocaleString('en-US');
    const vint = (p, end) => RarRenderer._vint(bytes, p, end);
    const halt = (at, why, severity) => { stop = { at, why, severity }; };
    const decodeName = (a, n) => {
      if (n > NAME_MAX) longNames++;
      let keep = Math.min(n, NAME_MAX, nameBudget);
      if (keep < Math.min(n, NAME_MAX)) { namesCut++; keep = Math.min(n, 64); }
      nameBudget = Math.max(0, nameBudget - keep);
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(a, a + keep)) + (keep < n ? '…' : '');
    };
    let lastFile = null;
    let endAt = -1;

    const MAX_BLOCKS = PARSER_LIMITS.MAX_ENTRIES * 2;
    for (let iter = 0; ; iter++) {
      if (off >= bytes.length) break;
      if (iter >= MAX_BLOCKS) { halt(off, 'the listing stops at its limit of ' + fmt(MAX_BLOCKS) + ' blocks', 'info'); break; }
      const blockStart = off;
      const hs = vint(off + 4, bytes.length);
      if (!hs) { halt(blockStart, 'the bytes there are not a header (no header size reads)', 'medium'); break; }
      const headerSize = hs.value;
      const headerStart = hs.pos;
      const headerEnd = headerStart + headerSize;
      if (headerSize === 0) { halt(blockStart, 'a header there has size 0', 'medium'); break; }
      if (headerSize > HEADER_MAX) { halt(blockStart, 'a header there claims ' + (Number.isFinite(headerSize) ? fmt(headerSize) : 'more than 2^53') + ' bytes (RAR 5 headers are at most 2 MiB)', 'medium'); break; }
      if (headerEnd > bytes.length) { halt(blockStart, 'a header there runs past the end of the file', 'medium'); break; }
      const broken = (what) => halt(blockStart, 'a header there is broken: ' + what + ' does not fit in it', 'medium');
      const ht = vint(headerStart, headerEnd);
      const hf = ht && vint(ht.pos, headerEnd);
      if (!hf) { broken('its type and flags'); break; }
      const headerType = ht.value, headerFlags = hf.value;
      let p = hf.pos;
      let dataSize = 0, extraSize = 0, v;
      if (headerFlags & 0x0001) { v = vint(p, headerEnd); if (!v) { broken('its extra area size'); break; } extraSize = v.value; p = v.pos; }
      if (headerFlags & 0x0002) { v = vint(p, headerEnd); if (!v) { broken('its data size'); break; } dataSize = v.value; p = v.pos; }

      if (headerType === 1) {
        // Main archive header: archive flags.
        v = vint(p, headerEnd);
        const archFlags = v ? v.value : 0;
        if (archFlags & 0x0001) multiVolume = true;
        if (archFlags & 0x0004) solid = true;
        if (archFlags & 0x0008) recoveryRecord = true;
      } else if (headerType === 4) {
        // Archive encryption header: every header after it is encrypted,
        // so nothing more of the listing can be read (said as such).
        encryptedHeaders = true;
        break;
      } else if (headerType === 2 || headerType === 3) {
        if (files.length >= PARSER_LIMITS.MAX_ENTRIES) {
          halt(blockStart, 'the listing stops at its limit of ' + fmt(PARSER_LIMITS.MAX_ENTRIES) + ' members', 'info');
          break;
        }
        // File or service header: the same fields.
        const fields = {};
        let ok = true;
        for (const k of ['fileFlags', 'unpSize', 'attributes']) {
          v = vint(p, headerEnd);
          if (!v) { ok = false; break; }
          fields[k] = v.value; p = v.pos;
        }
        let mtime = 0;
        if (ok && (fields.fileFlags & 0x0002)) {
          if (p + 4 > headerEnd) ok = false;
          else { mtime = (bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24)) >>> 0; p += 4; }
        }
        if (ok && (fields.fileFlags & 0x0004)) { if (p + 4 > headerEnd) ok = false; else p += 4; } // data CRC32
        for (const k of ['compressionInfo', 'hostOs', 'nameLength']) {
          if (!ok) break;
          v = vint(p, headerEnd);
          if (!v) { ok = false; break; }
          fields[k] = v.value; p = v.pos;
        }
        if (!ok) { broken('the ' + (headerType === 2 ? 'file' : 'service') + ' header\'s fields'); break; }
        const nameLength = fields.nameLength;
        if (nameLength > headerEnd - p) { broken('the ' + (headerType === 2 ? 'file' : 'service') + ' name it claims (' + (Number.isFinite(nameLength) ? fmt(nameLength) : 'more than 2^53') + ' bytes)'); break; }
        const name = decodeName(p, nameLength);
        const fieldsEnd = p + nameLength;
        const unpSize = fields.unpSize, fileFlags = fields.fileFlags, compressionInfo = fields.compressionInfo;

        // Encryption and the data's start, as RAR and as libarchive read it.
        const R = RarRenderer._rar5ExtraRar(bytes, fieldsEnd, headerEnd, (headerFlags & 0x0001) ? extraSize : 0);
        const L = RarRenderer._rar5ExtraLibarchive(bytes, fieldsEnd, (headerFlags & 0x0001) ? extraSize : 0);
        const libWrites = !L.fatal;
        const encrypted = R.crypt && (L.crypt || L.fatal);
        const disagree = [];
        if (!R.crypt && L.crypt) disagree.push('RAR reads its data as plain, libarchive as encrypted' + (R.skipped ? ' (RAR skips an extra area whose size runs past the header)' : ' (RAR stops before the crypt record, at a record whose size is 0 or runs past the area)'));
        else if (R.crypt && !L.crypt && libWrites) disagree.push('RAR reads its data as encrypted, libarchive writes it out as plain');
        if (libWrites && L.end !== headerEnd) disagree.push('libarchive reads its data from byte ' + fmt(L.end) + ', RAR from byte ' + fmt(headerEnd));

        if (headerType === 2) {
          const path = name.replace(/\\/g, '/');
          const isDir = !!(fileFlags & 0x0001);
          let date = null;
          if (mtime) {
            const t = new Date(mtime * 1000);
            if (!isNaN(t.getTime()) && t.getFullYear() > 1980 && t.getFullYear() < 2200) date = t;
          }
          // H5: shared aggregate budget consult before push (see _parseV4).
          if (aggBudget && !aggBudget.consume(1, unpSize | 0)) {
            aggExhausted = true;
            break;
          }
          const fileRec = { path, size: unpSize, packedSize: dataSize, date, isDir, encrypted, compressionInfo, dataSize };
          // A stored member's data is the file itself; it is read in
          // _attachRar5StorePayloads unless it is encrypted or split
          // across volumes (header flags 0x0008 / 0x0010).
          if (RarRenderer._rar5Method(compressionInfo) === 0 && !encrypted && !isDir && dataSize > 0
              && !(headerFlags & 0x0018)) {
            fileRec.dataStart = headerEnd;
          }
          for (const why of disagree) ambiguous.push({ path, why });
          files.push(fileRec);
          lastFile = fileRec;
        } else if (name === 'STM') {
          // An NTFS alternate data stream of the file before it: RAR writes
          // it out as `file:stream`. Its name is the service data record.
          const sd = R.records.find(r => r.type === 0x07);
          let stream = sd ? new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(sd.a, Math.min(sd.b, sd.a + NAME_MAX))) : '';
          stream = stream.replace(/[\u0000-\u001f]+/g, '');
          if (!stream.startsWith(':')) stream = ':' + stream;
          const path = (lastFile ? lastFile.path : '') + stream;
          const rec = { path, size: unpSize, packedSize: dataSize, date: null, isDir: false, encrypted, compressionInfo, dataSize, stream: true };
          if (RarRenderer._rar5Method(compressionInfo) === 0 && !encrypted && dataSize > 0 && !(headerFlags & 0x0018)) rec.dataStart = headerEnd;
          for (const why of disagree) ambiguous.push({ path, why });
          files.push(rec);
          services.STM = (services.STM || 0) + 1;
        } else {
          const key = name.length <= 16 ? name : name.slice(0, 16) + '…';
          services[key] = (services[key] || 0) + 1;
        }
      } else if (headerType === 5) {
        endAt = headerEnd + dataSize;
        break;
      }

      // Past the rest of the header and its data.
      const next = headerEnd + dataSize;
      if (next > bytes.length) {
        const last = headerType === 2 || (headerType === 3 && files.length && files[files.length - 1].stream) ? files[files.length - 1] : null;
        const left = bytes.length - headerEnd;
        halt(headerEnd, 'the data of ' + (last ? 'member ' + JSON.stringify(last.path.slice(0, 200)) : 'a block') + ' claims ' +
          (Number.isFinite(dataSize) ? fmt(dataSize) : 'more than 2^53') + ' bytes, past the end of the file (' + fmt(left) + ' bytes are left), so no header after it was read', 'medium');
        break;
      }
      off = next;
    }
    if (endAt >= 0 && endAt < bytes.length) {
      let zero = true;
      for (let i = endAt; i < bytes.length; i++) if (bytes[i] !== 0) { zero = false; break; }
      trailing = { at: endAt, size: bytes.length - endAt, zero };
    }

    this._attachRar5StorePayloads(files, bytes);

    return {
      version: '5',
      solid, multiVolume, encryptedHeaders, recoveryRecord,
      files,
      services, ambiguous, stop, trailing, longNames, namesCut, fileSize: bytes.length,
      aggExhausted,
      aggReason: aggExhausted && aggBudget ? aggBudget.reason : '',
    };
  }


  // ── Helpers ───────────────────────────────────────────────────────────

  _attachRar4StorePayloads(files, bytes, solid) {
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      if (f.dataStart == null || f.method !== 0x30 || f.encrypted || f.isDir || !f.packedSize) {
        delete f.headFlags;
        delete f.dataStart;
        continue;
      }
      if (solid) {
        const nextContinuesSolid = i + 1 < files.length && !!(files[i + 1].headFlags & 0x0010);
        if (nextContinuesSolid) {
          delete f.headFlags;
          delete f.dataStart;
          continue;
        }
      }
      const dataStart = f.dataStart;
      const packSize = f.packedSize;
      if (dataStart + packSize > bytes.length) {
        delete f.headFlags;
        delete f.dataStart;
        continue;
      }
      f.data = bytes.subarray(dataStart, dataStart + packSize);
      delete f.headFlags;
      delete f.dataStart;
    }
  }

  // Stored members carry their bytes as they are: the solid flag only
  // matters to compressed ones, so a stored member of a solid archive is
  // read too. One whose data would run past the end of the archive, or
  // whose packed size differs from its size, is damaged.
  _attachRar5StorePayloads(files, bytes) {
    for (const f of files) {
      if (f.dataStart != null) {
        if (f.dataSize !== f.size || f.dataStart + f.dataSize > bytes.length) f.damaged = true;
        else f.data = bytes.subarray(f.dataStart, f.dataStart + f.dataSize);
      }
      delete f.compressionInfo;
      delete f.dataStart;
      delete f.dataSize;
    }
  }

  static _rar5Method(compressionInfo) {
    return Math.floor(compressionInfo / 128) & 0x7;
  }

  // A RAR5 vint (up to 10 bytes, 7 bits each, low first) in [p, end):
  // { value, pos }, or null when it does not end in time. Values past
  // 2^53 come back as Infinity (no size that large fits in a file).
  static _vint(bytes, p, end) {
    let v = 0, mul = 1;
    const stop = Math.min(end, bytes.length);
    for (let k = 0; k < 10 && p < stop; k++) {
      const b = bytes[p++];
      v += (b & 0x7f) * mul;
      if (!(b & 0x80)) return { value: v <= Number.MAX_SAFE_INTEGER ? v : Infinity, pos: p };
      mul *= 128;
    }
    return null;
  }

  // The extra area as RAR's own tools read it: the last `size` bytes of the
  // header, ignored when they would start before the end of the fields
  // (the name included). Records are walked while each one's size fits:
  // a record whose size is 0 or runs past the area ends the walk before
  // its type is read. { crypt, skipped, records: [{ type, a, b }] }.
  static _rar5ExtraRar(bytes, fieldsEnd, headerEnd, size) {
    const out = { crypt: false, skipped: false, records: [] };
    if (!size) return out;
    const start = headerEnd - size;
    if (!(start >= fieldsEnd)) { out.skipped = true; return out; }
    let p = start;
    while (p < headerEnd) {
      const v = RarRenderer._vint(bytes, p, headerEnd);
      if (!v || v.value < 1 || v.value > headerEnd - v.pos) break;
      const end = v.pos + v.value;
      const t = RarRenderer._vint(bytes, v.pos, end);
      if (!t) break;
      out.records.push({ type: t.value, a: t.pos, b: end });
      if (t.value === 0x01) out.crypt = true;
      p = end;
    }
    return out;
  }

  // The extra area as libarchive's RAR5 reader reads it
  // (archive_read_support_format_rar5.c, process_head_file_extra): from
  // the end of the name, `size` bytes counted down as fields are read,
  // whatever the header's own size says. The hash, time, version,
  // redirection and owner records are read field by field (their record
  // size unused); a crypt record marks the member encrypted and is then
  // skipped by its size like any other, and a size past what is left is
  // fatal. Reading past the file, or not ending at exactly 0, is fatal.
  // { crypt, fatal, end } (end: where its data would start).
  static _rar5ExtraLibarchive(bytes, p, size) {
    const out = { crypt: false, fatal: false, end: p };
    if (size > 2 * 1024 * 1024) { out.fatal = true; return out; }
    let left = size;
    const n = bytes.length;
    const rd = () => {
      const v = RarRenderer._vint(bytes, p, n);
      if (!v) return null;
      left -= v.pos - p;
      p = v.pos;
      return v.value;
    };
    const skip = (k) => { if (!(k <= n - p)) return false; p += k; left -= k; return true; };
    const fail = () => { out.fatal = true; out.end = p; return out; };
    for (let guard = 0; left > 0; guard++) {
      if (guard > 100_000) return fail();
      let fieldSize = rd();
      if (fieldSize === null) return fail();
      const t0 = p;
      const type = rd();
      if (type === null) return fail();
      fieldSize -= p - t0;
      if (type === 0x02) {                       // hash
        const h = rd();
        if (h !== 0 || !skip(32)) return fail();
      } else if (type === 0x03) {                // high-precision time
        const fl = rd();
        if (fl === null) return fail();
        const unix = fl & 0x01, ns = unix && (fl & 0x10);
        for (const bit of [0x02, 0x04, 0x08]) if ((fl & bit) && !skip(unix ? 4 : 8)) return fail();
        if (ns) for (const bit of [0x02, 0x04, 0x08]) if ((fl & bit) && !skip(4)) return fail();
      } else if (type === 0x04) {                // version
        if (rd() === null || rd() === null) return fail();
      } else if (type === 0x05) {                // redirection
        if (rd() === null || rd() === null) return fail();
        const before = left;
        const ts = rd();
        if (ts === null || ts === 0 || ts > 2047 || ts + (before - left) > before || !skip(ts)) return fail();
      } else if (type === 0x06) {                // owner
        const fl = rd();
        if (fl === null) return fail();
        for (const bit of [0x01, 0x02]) {
          if (!(fl & bit)) continue;
          const before = left;
          const ns = rd();
          if (ns === null || before < 0 || ns > before || !skip(ns)) return fail();
        }
        for (const bit of [0x04, 0x08]) if ((fl & bit) && rd() === null) return fail();
      } else {                                   // crypt, service data, unknown
        if (type === 0x01) out.crypt = true;
        if (left < 0 || fieldSize < 0 || fieldSize > left || !skip(fieldSize)) return fail();
      }
    }
    if (left !== 0) return fail();
    out.end = p;
    return out;
  }

  _dosDate(ftime) {
    if (!ftime) return null;
    try {
      const dosDate = (ftime >>> 16) & 0xFFFF;
      const dosTime = ftime & 0xFFFF;
      const y = ((dosDate >> 9) & 0x7F) + 1980;
      const mo = ((dosDate >> 5) & 0x0F) || 1;
      const d  = (dosDate & 0x1F) || 1;
      const h  = (dosTime >> 11) & 0x1F;
      const mi = (dosTime >> 5) & 0x3F;
      const s  = (dosTime & 0x1F) * 2;
      const t = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
      if (isNaN(t.getTime())) return null;
      return t;
    } catch (_) { return null; }
  }

  _checkWarnings(parsed) {
    const w = [];
    const files = parsed.files;

    // RAR-specific metadata warnings (unique to this format).
    if (parsed.encryptedHeaders) {
      w.push({ sev: 'high', msg: '🔐 Encrypted archive — file content cannot be inspected; only the listing (if unencrypted) is available' });
    }
    if (parsed.multiVolume) {
      w.push({ sev: 'medium', msg: '📦 Multi-volume archive — this is only one part of a larger set; payload is incomplete on its own' });
    }
    if (parsed.solid) {
      w.push({ sev: 'info', msg: 'ℹ Solid archive — files compressed together as a single stream (common for delivery of coordinated payloads)' });
    }

    // Shared archive-family warnings (executables, double extensions,
    // nested archives, .hta / .lnk, strict Zip-Slip / Tar-Slip). Same
    // helper every archive renderer calls — see src/archive-analysis.js.
    for (const warning of ArchiveAnalysis.buildCommonWarnings(files, { kind: 'archive', carried: this._carried === true })) {
      w.push(warning);
    }

    if (parsed.aggExhausted) {
      w.push({ sev: 'info', msg: `ℹ ${parsed.aggReason || 'Aggregate archive-expansion budget exhausted — listing truncated'}` });
    }

    // RAR5: members that RAR's own tools and libarchive read differently
    // (read here as stored data whenever either would write it out), names
    // longer than RAR 5 writes, service blocks, and where the walk stopped.
    const fmt = (n) => n.toLocaleString('en-US');
    const amb = parsed.ambiguous || [];
    if (amb.length) {
      const shown = amb.slice(0, 5).map(a => a.path + ': ' + a.why).join('; ');
      w.push({ sev: 'medium', msg: '⚠ Read differently by different extractors (' + fmt(amb.length) + '): ' + shown + (amb.length > 5 ? '; …' : '') + '. Loupe reads such data as stored, as an extractor that writes it out would' });
    }
    if (parsed.longNames) {
      w.push({ sev: 'medium', msg: '⚠ ' + fmt(parsed.longNames) + ' member name(s) longer than 2,048 bytes, which RAR 5 does not write and libarchive refuses; shown cut' });
    }
    if (parsed.namesCut) {
      w.push({ sev: 'info', msg: 'ℹ ' + fmt(parsed.namesCut) + ' member name(s) cut to 64 bytes: the names in this archive exceed ' + fmt(PARSER_LIMITS.RAR5_NAMES_TOTAL) + ' bytes in all' });
    }
    const svc = Object.entries(parsed.services || {}).filter(([k]) => k !== 'STM');
    if (svc.length) {
      const label = { CMT: 'archive comment', QO: 'quick open', ACL: 'NTFS permissions', RR: 'recovery record' };
      w.push({ sev: 'info', msg: 'ℹ Service blocks, not listed: ' + svc.map(([k, n]) => k + (label[k] ? ' (' + label[k] + ')' : '') + ' × ' + fmt(n)).join(', ') });
    }
    if (parsed.services && parsed.services.STM) {
      w.push({ sev: 'info', msg: 'ℹ ' + fmt(parsed.services.STM) + ' NTFS alternate data stream(s), listed as file:stream' });
    }
    if (parsed.stop) {
      const left = Math.max(0, parsed.fileSize - parsed.stop.at);
      w.push({ sev: parsed.stop.severity, incomplete: 'the rest of the RAR listing',
        msg: parsed.stop.why + '; the ' + fmt(left) + ' bytes from byte ' + fmt(parsed.stop.at) + ' were not walked' });
    }
    if (parsed.trailing) {
      const t = parsed.trailing;
      // Zero padding holds nothing to read: noted, not a part unread.
      if (t.zero) w.push({ sev: 'info', msg: 'ℹ ' + fmt(t.size) + ' zero bytes follow the end-of-archive header' });
      else w.push({ sev: 'medium', incomplete: 'data after the end of the RAR archive',
        msg: fmt(t.size) + ' bytes follow the end-of-archive header at byte ' + fmt(t.at) + ' (RAR\'s tools stop there); they were not walked' });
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
      analysisIncomplete(f, 'the RAR archive could not be read', e.message, 'medium');
      return f;
    }

    f.metadata = {
      'RAR Version': parsed.version,
      'Files': parsed.files.filter(e => !e.stream).length,
      'Solid': parsed.solid ? 'yes' : 'no',
      'Multi-volume': parsed.multiVolume ? 'yes' : 'no',
      'Encrypted Headers': parsed.encryptedHeaders ? 'yes' : 'no',
      'Recovery Record': parsed.recoveryRecord ? 'yes' : 'no',
    };

    // Members for the contents scan: stored, unencrypted entries are read;
    // encrypted or compressed ones are listed as not analysed and why, so
    // their rows say so rather than showing nothing.
    f._innerFiles = parsed.files.filter(e => e && !e.isDir && e.size > 0).map(e =>
      (!e.encrypted && e.data ? InnerFiles.entry(e.path, e.size, () => e.data)
        : e.damaged ? InnerFiles.unreadable(e.path, e.size)
          : InnerFiles.skipped(e.path, e.size, e.encrypted ? 'encrypted' : 'unsupported')));

    if (parsed.encryptedHeaders) {
      pushIOC(f, {
        type: IOC.PATTERN,
        value: 'RAR archive has encrypted headers — file content cannot be inspected without the password',
        severity: 'high',
        bucket: 'externalRefs',
      });
      escalateRisk(f, 'high');
    }
    if (parsed.multiVolume) {
      pushIOC(f, {
        type: IOC.PATTERN,
        value: 'Multi-volume RAR — this volume is part of a larger set; contents may be incomplete on its own',
        severity: 'medium',
        bucket: 'externalRefs',
      });
      if (f.risk === 'low') escalateRisk(f, 'medium');
    }
    if (parsed.solid) {
      pushIOC(f, {
        type: IOC.INFO,
        value: 'Solid archive — all files compressed together as a single stream (extraction requires sequential decode)',
        severity: 'info',
        bucket: 'externalRefs',
      });
    }

    // Warnings → externalRefs + risk; a walk that stopped early is a part
    // not read.
    const warnings = this._checkWarnings(parsed);
    for (const w of warnings) {
      if (w.incomplete) { analysisIncomplete(f, w.incomplete, w.msg, w.sev); continue; }
      pushIOC(f, { type: IOC.PATTERN, value: w.msg, severity: w.sev , bucket: 'externalRefs' });
      if (w.sev === 'high') escalateRisk(f, 'high');
      else if (w.sev === 'medium' && f.risk !== 'high') escalateRisk(f, 'medium');
    }

    // H5: surface aggregate-budget exhaustion as a clean IOC.INFO row so
    // sidebar filtering can pick it up without trawling the PATTERN
    // warning blob.
    if (parsed.aggExhausted) {
      pushIOC(f, {
        type: IOC.INFO,
        value: parsed.aggReason || 'Aggregate archive-expansion budget exhausted — listing truncated',
        severity: 'info',
        bucket: 'externalRefs',
      });
    }


    // Surface executable/script paths as FILE_PATH IOCs
    // (An archive a program carries: listed, not rated by the names.)
    const dangerous = this._carried === true ? [] : parsed.files.filter(e => !e.isDir && RarRenderer.EXEC_EXTS.has((e.path || '').split('.').pop().toLowerCase()));
    if (dangerous.length) {
      for (const e of dangerous.slice(0, 50)) {
        pushIOC(f, { type: IOC.FILE_PATH, value: e.path, severity: 'high' , bucket: 'externalRefs' });
      }
    }

    // Listing: path IOCs for every file, capped so pathological archives
    // don't flood the sidebar.
    const listingCap = 100;
    const seen = new Set(dangerous.map(e => e.path));
    let surfaced = 0;
    for (const e of parsed.files) {
      if (e.isDir) continue;
      if (seen.has(e.path)) continue;
      if (surfaced >= listingCap) break;
      pushIOC(f, { type: IOC.FILE_PATH, value: e.path, severity: 'info' , bucket: 'externalRefs' });
      surfaced++;
    }
    if (parsed.files.length > listingCap + dangerous.length) {
      pushIOC(f, { type: IOC.INFO, value: `+${parsed.files.length - listingCap - dangerous.length} more file path(s) truncated`, severity: 'info' , bucket: 'externalRefs' });
    }

    return f;
  }

  // Called by ArchiveTree for rows that the tree thinks are openable.
  // If the parsed entry carried raw bytes (store method + not encrypted)
  // we synthesise a File and dispatch open-inner-file exactly like ZIP.
  _maybeOpenRarEntry(entry, wrap) {
    const ref = entry && entry._rarRef;
    if (!ref) return;
    let data = entry.data || ref.data;
    if (!data || entry.encrypted || ref.encrypted) return;
    try {
      const name = (entry.path || ref.path || 'rar-entry').split(/[\\/]/).pop();
      const ab = (data instanceof Uint8Array) ? data.slice().buffer : data;
      const file = new File([ab], name, { type: 'application/octet-stream' });
      wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
    } catch (e) {
      console.warn('RAR store entry open failed:', e);
    }
  }
}
