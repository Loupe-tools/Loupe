'use strict';
// ════════════════════════════════════════════════════════════════════════════
// seven7-renderer.js — 7-Zip (.7z) archive analyser
//
// Parses the 7-Zip container format (SignatureHeader + StartHeader +
// kHeader / kEncodedHeader). A compressed (encoded) header is decoded
// with the codecs in src/codecs/ (SevenZFolder: LZMA, LZMA2, BCJ, BCJ2,
// Delta, …) within a cap of its own (PARSER_LIMITS.SEVENZ_HEADER_*),
// charged to the load's decode budget too. The archive is parsed once per
// renderer instance: analyzeForSecurity and render share the result.
//
// Every count and size in a header comes from the file: none sizes an
// allocation or a loop beyond the bytes that hold it, and each property
// record is read once, so a header costs its length.
//
// Store (uncompressed / identity-coder) entries are exposed for
// drill-down where detectable. Compressed entries (LZMA etc.) remain
// listing-only.
//
// Depends on: constants.js (IOC, PARSER_LIMITS, fmtBytes, pushIOC),
//             ArchiveTree (archive-tree.js), src/codecs/ (Codecs, SevenZFolder)
// ════════════════════════════════════════════════════════════════════════════
class SevenZRenderer {

  // Delegates to the shared `ArchiveAnalysis` helper so ZIP / RAR / 7z /
  // CAB all agree on the classifier set.
  static EXEC_EXTS = ArchiveAnalysis.EXEC_EXTS;
  static DECOY_EXTS = ArchiveAnalysis.DECOY_EXTS;

  // FilesInfo property IDs (7z spec)
  static PROP = {
    kEnd:              0x00,
    kHeader:           0x01,
    kArchiveProperties:0x02,
    kAdditionalStreamsInfo: 0x03,
    kMainStreamsInfo:  0x04,
    kFilesInfo:        0x05,
    kPackInfo:         0x06,
    kUnPackInfo:       0x07,
    kSubStreamsInfo:   0x08,
    kSize:             0x09,
    kCRC:              0x0A,
    kFolder:           0x0B,
    kCodersUnPackSize: 0x0C,
    kNumUnPackStream:  0x0D,
    kEmptyStream:      0x0E,
    kEmptyFile:        0x0F,
    kAnti:             0x10,
    kName:             0x11,
    kCTime:            0x12,
    kATime:            0x13,
    kMTime:            0x14,
    kWinAttributes:    0x15,
    kComment:          0x16,
    kEncodedHeader:    0x17,
    kStartPos:         0x18,
    kDummy:            0x19,
  };

  // ── Render ────────────────────────────────────────────────────────────

  async render(buffer, fileName) {
    const wrap = document.createElement('div');
    wrap.className = 'zip-view';
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);

    const banner = document.createElement('div');
    banner.className = 'doc-extraction-banner';
    banner.innerHTML = '<strong>7-Zip Archive</strong> — Loupe lists contents for forensic review. Store (uncompressed) extraction is not yet supported for all cases; compressed entries use proprietary LZMA etc.';
    wrap.appendChild(banner);


    let parsed;
    try {
      parsed = this._parseShared(bytes);
    } catch (e) {
      const err = document.createElement('div');
      err.style.cssText = 'padding:12px 20px;color:var(--risk-high);';
      err.textContent = `⚠ Failed to parse 7z archive: ${e.message}`;
      wrap.appendChild(err);
      return wrap;
    }

    this._parsed = parsed;
    this._parsedBytes = bytes;

    // Summary chip
    const files = parsed.files;
    const totalSize = files.reduce((s, e) => s + (e.size || 0), 0);
    const summ = document.createElement('div');
    summ.className = 'zip-summary';
    const bits = [`7z v${parsed.version.major}.${parsed.version.minor}`];
    if (parsed.encodedHeader) bits.push(`<span style="color:var(--risk-med)">encoded header (${escHtml(parsed.encodedHeaderMethods || 'compressed')})</span>`);
    if (parsed.hasEncryption) bits.push('<span style="color:var(--risk-high)">encrypted</span>');
    if (files.length) {
      summ.innerHTML = `${files.length} file${files.length !== 1 ? 's' : ''} — ${fmtBytes(totalSize)} uncompressed · ${bits.join(' · ')}`;
    } else {
      summ.innerHTML = `Archive metadata only — file listing unavailable · ${bits.join(' · ')}`;
    }
    wrap.appendChild(summ);

    // Header offset information (always shown for forensic value)
    const fmt = document.createElement('div');
    fmt.style.cssText = 'padding:4px 20px 8px;font-size:12px;color:#888;';
    fmt.textContent = `End-header offset ${parsed.nextHeaderOffset.toLocaleString()} · size ${fmtBytes(parsed.nextHeaderSize)}`;
    wrap.appendChild(fmt);

    // If we couldn't list files because the header was encoded in an
    // unsupported way (AES + LZMA, LZMA2, BCJ, multi-coder chain, …)
    // explain why the listing is empty.
    if (parsed.encodedHeader && !parsed.encodedHeaderDecoded) {
      const note = document.createElement('div');
      note.className = 'zip-warnings';
      const d = document.createElement('div');
      d.className = 'zip-warning zip-warning-medium';
      const why = parsed.encodedHeaderDecodeError || 'unsupported coder chain';
      d.textContent = files.length
        ? `ℹ Encoded header read only in part — ${why}. The files below are the ones in the part that could be read.`
        : `ℹ Encoded header could not be decoded — ${why}. Archive-level signals (encryption presence, overall size) are still surfaced.`;
      note.appendChild(d);
      wrap.appendChild(note);
    } else if (parsed.headerDamage) {
      const note = document.createElement('div');
      note.className = 'zip-warnings';
      const d = document.createElement('div');
      d.className = 'zip-warning zip-warning-medium';
      d.textContent = `ℹ The file list could not be read in full — ${parsed.headerDamage}.`;
      note.appendChild(d);
      wrap.appendChild(note);
    }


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

    // File browser — only rendered when we could actually enumerate files
    if (files.length) {
      const archEntries = files.map(f => ({
        path: f.path,
        dir: !!f.isDir,
        size: f.size,
        date: f.mtime || null,
        encrypted: true, // listing-only until full store support for all coder cases
        _7zRef: f,
      }));
      const tree = ArchiveTree.render({
        entries: archEntries,
        onOpen: () => { /* store extraction not fully implemented for 7z yet */ },
        execExts: SevenZRenderer.EXEC_EXTS,
        decoyExts: SevenZRenderer.DECOY_EXTS,
        showDate: true,
        expandAll: 'auto',
        verdicts: true,
      });
      wrap.appendChild(tree);
    }

    return wrap;
  }

  // ── Parsing ───────────────────────────────────────────────────────────

  // One parse per archive: analyzeForSecurity and render are called on the
  // same instance with the same buffer, and decoding a header twice would
  // cost (and charge) twice.
  _parseShared(bytes) {
    const c = this._parseCache;
    if (c && c.buffer === bytes.buffer && c.offset === bytes.byteOffset && c.length === bytes.byteLength) {
      if (c.error) throw c.error;
      return c.parsed;
    }
    const entry = { buffer: bytes.buffer, offset: bytes.byteOffset, length: bytes.byteLength, parsed: null, error: null };
    this._parseCache = entry;
    try { entry.parsed = this._parse(bytes); } catch (e) { entry.error = e; throw e; }
    return entry.parsed;
  }

  _parse(bytes) {
    if (bytes.length < 32) throw new Error('Buffer too small for 7z SignatureHeader');
    if (!(bytes[0] === 0x37 && bytes[1] === 0x7A && bytes[2] === 0xBC && bytes[3] === 0xAF
       && bytes[4] === 0x27 && bytes[5] === 0x1C)) {
      throw new Error('7z signature missing');
    }
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const major = bytes[6];
    const minor = bytes[7];
    // SignatureHeader: StartHeaderCRC at offset 8 (u32), then StartHeader
    //   nextHeaderOffset u64 @ 12
    //   nextHeaderSize   u64 @ 20
    //   nextHeaderCRC    u32 @ 28
    // JS numbers are 64-bit floats — safe for values up to 2^53 which is
    // far beyond any realistic 7z archive, so we can treat the u64s as
    // regular numbers via two 32-bit reads.
    const nextHeaderOffsetLow  = dv.getUint32(12, true);
    const nextHeaderOffsetHigh = dv.getUint32(16, true);
    const nextHeaderSizeLow    = dv.getUint32(20, true);
    const nextHeaderSizeHigh   = dv.getUint32(24, true);
    const nextHeaderOffset = nextHeaderOffsetLow + nextHeaderOffsetHigh * 0x100000000;
    const nextHeaderSize   = nextHeaderSizeLow   + nextHeaderSizeHigh   * 0x100000000;

    const headerStart = 32 + nextHeaderOffset;
    const out = {
      version: { major, minor },
      nextHeaderOffset,
      nextHeaderSize,
      headerStart,
      files: [],
      encodedHeader: false,
      hasEncryption: false,
      numFolders: 0,
    };

    if (nextHeaderSize === 0) {
      // Empty archive — nothing further to parse.
      return out;
    }
    if (headerStart + nextHeaderSize > bytes.length) {
      throw new Error(`End-header out of bounds (offset ${headerStart}, size ${nextHeaderSize}, buffer ${bytes.length})`);
    }

    const headerBytes = bytes.subarray(headerStart, headerStart + nextHeaderSize);
    if (headerBytes.length === 0) return out;

    const firstByte = headerBytes[0];
    if (firstByte === SevenZRenderer.PROP.kEncodedHeader) {
      // The header is compressed. Decode it and list files normally; if
      // that fails, fall back to a metadata-only walk so AES / size /
      // offset signals still reach the UI.
      out.encodedHeader = true;
      const decoded = this._decodeEncodedHeader(headerBytes, bytes, out);
      out.encodedHeaderDecoded = decoded;
      if (decoded || out.files.length) return out;
      try {
        this._scanEncodedHeaderMetadata(headerBytes, out);
      } catch (_) { /* best-effort */ }
      return out;
    }

    if (firstByte !== SevenZRenderer.PROP.kHeader) {
      throw new Error(`Unexpected header byte 0x${firstByte.toString(16)}`);
    }

    // Plain kHeader — parse it fully.
    const parser = new _SevenZHeaderParser(headerBytes);
    parser.skip(1); // kHeader byte
    this._parseHeaderBody(parser, out);
    return out;
  }

  // ── Plain-header body walker ──────────────────────────────────────────
  //
  // The body is a sequence of property records:
  //   kArchiveProperties       (optional)
  //   kAdditionalStreamsInfo   (optional)
  //   kMainStreamsInfo         (optional)
  //   kFilesInfo               (optional)
  //   kEnd
  //
  // A header that is not this shape (an unknown record, one that runs past
  // the end, no end marker) is listed as far as it reads and noted in
  // `out.headerDamage`: what follows was not read.
  _parseHeaderBody(p, out) {
    const PROP = SevenZRenderer.PROP;
    let closed = false, filesSeen = false;
    while (!p.done()) {
      const id = p.readByte();
      if (id === PROP.kEnd) { closed = true; break; }
      if (id === PROP.kArchiveProperties) {
        this._skipArchiveProperties(p);
      } else if (id === PROP.kAdditionalStreamsInfo) {
        this._skipStreamsInfo(p, out);
      } else if (id === PROP.kMainStreamsInfo) {
        this._skipStreamsInfo(p, out);
      } else if (id === PROP.kFilesInfo && !filesSeen) {
        // Once: a header of a million file lists would cost a million
        // allocations of the entry cap.
        filesSeen = true;
        this._parseFilesInfo(p, out);
      } else {
        // Unknown top-level id — bail rather than risk drifting.
        this._damage(out, `the header has an unexpected record (0x${id.toString(16)}) at byte ${p.pos - 1}`);
        return;
      }
    }
    if (!closed) this._damage(out, 'the header ends before its end marker');
  }

  _damage(out, why) {
    if (!out.headerDamage) out.headerDamage = why;
  }

  _skipArchiveProperties(p) {
    // Sequence of (id, size, data) property records terminated by kEnd.
    while (!p.done()) {
      const id = p.readByte();
      if (id === SevenZRenderer.PROP.kEnd) return;
      const size = p.readVarNum();
      p.skip(size);
    }
  }

  _skipStreamsInfo(p, out) {
    const PROP = SevenZRenderer.PROP;
    // StreamsInfo = PackInfo? UnPackInfo? SubStreamsInfo? kEnd
    while (!p.done()) {
      const id = p.readByte();
      if (id === PROP.kEnd) return;
      if (id === PROP.kPackInfo) {
        p.readVarNum(); // PackPos
        const numPackStreams = p.readVarNum();
        // Inner loop with its own kEnd.
        while (!p.done()) {
          const inner = p.readByte();
          if (inner === PROP.kEnd) break;
          if (inner === PROP.kSize) {
            for (let i = 0; i < numPackStreams && !p.done(); i++) p.readVarNum();
          } else if (inner === PROP.kCRC) {
            // All-Are-Defined flag + optional bitmap + CRC32s.
            this._skipDigests(p, numPackStreams);
          } else {
            this._damage(out, `the header has an unexpected record (0x${inner.toString(16)}) in its pack information`);
            break;
          }
        }
      } else if (id === PROP.kUnPackInfo) {
        this._skipCodersInfo(p, out);
      } else if (id === PROP.kSubStreamsInfo) {
        // SubStreamsInfo layout:
        //   [kNumUnPackStream NumUnPackStreamsInFolders[numFolders]]
        //   [kSize            UnPackSizes[]]  (per folder, N−1 sizes where N>1)
        //   [kCRC             Digests[]]     (substreams not covered by a
        //                                     folder-level CRC from CodersInfo)
        //   kEnd
        // Default when kNumUnPackStream is absent: 1 substream per folder.
        // Counts come from the file: only their sums are kept (no array per
        // folder), and every loop reads a byte per step or ends.
        const numFolders = out.numFolders || 0;
        let total = numFolders, ones = numFolders, sizes = 0;
        while (!p.done()) {
          const inner = p.readByte();
          if (inner === PROP.kEnd) break;
          if (inner === PROP.kNumUnPackStream) {
            total = 0; ones = 0; sizes = 0;
            for (let i = 0; i < numFolders && !p.done(); i++) {
              const n = p.readVarNum();
              total += n;
              if (n === 1) ones++;
              else if (n > 1) sizes += n - 1;
            }
          } else if (inner === PROP.kSize) {
            // For each folder with N>1 substreams, (N−1) sizes.
            for (let i = 0; i < sizes && !p.done(); i++) p.readVarNum();
          } else if (inner === PROP.kCRC) {
            // Per the 7z spec: one digest per substream that is NOT already
            // covered by its folder's CRC (set in CodersInfo.kCRC).
            // A folder covers its single substream with its own CRC; folders
            // with >1 substreams always contribute per-substream CRCs here.
            const coveredByFolder = out._codersCrcPresent ? ones : 0;
            this._skipDigests(p, Math.max(0, total - coveredByFolder));
          } else {
            // Unknown inner id — bail rather than drift.
            this._damage(out, `the header has an unexpected record (0x${inner.toString(16)}) in its substream information`);
            break;
          }
        }
      } else {
        this._damage(out, `the header has an unexpected record (0x${id.toString(16)}) in its stream information`);
        break;
      }
    }
  }

  _skipCodersInfo(p, out) {
    const PROP = SevenZRenderer.PROP;
    // CodersInfo layout:
    //   kFolder  (numFolders + External + Folders[])
    //   kCodersUnPackSize (UnPackSize[] per folder-output-stream)
    //   [kCRC]
    //   kEnd
    let totalOutStreams = 0;
    let numFolders = 0;
    while (!p.done()) {
      const id = p.readByte();
      if (id === PROP.kEnd) return;
      if (id === PROP.kFolder) {
        // A folder takes at least a byte: never more than the bytes left.
        numFolders = Math.min(p.readVarNum(), p.bytes.length - p.pos);
        out.numFolders = numFolders;
        const external = p.readByte();
        if (external === 0) {
          for (let i = 0; i < numFolders && !p.done(); i++) {
            const nOut = this._parseFolder(p, out);
            totalOutStreams += (nOut || 1);
          }
        } else {
          // DataStreamIndex (VarNum) — points into additional streams.
          p.readVarNum();
        }
      } else if (id === PROP.kCodersUnPackSize) {
        // One varnum per output stream summed across all folders.
        // When the folder walk couldn't compute it (fallback path above)
        // assume one output stream per folder — correct for every real
        // archive with a single-output-stream coder chain.
        const n = totalOutStreams || numFolders || 1;
        for (let i = 0; i < n && !p.done(); i++) p.readVarNum();
      } else if (id === PROP.kCRC) {
        // One CRC entry per folder.
        out._codersCrcPresent = true;
        this._skipDigests(p, numFolders || 1);
      } else {
        // Unknown id — bail rather than drift the cursor.
        this._damage(out, `the header has an unexpected record (0x${id.toString(16)}) in its coder information`);
        break;
      }
    }
  }

  // Parses a single Folder record and returns the total number of output
  // streams it declares (always ≥ 1 for a well-formed folder). Callers
  // use the return value to size the subsequent kCodersUnPackSize array.
  _parseFolder(p, out) {
    const numCoders = p.readVarNum();
    let numInStreamsTotal = 0;
    let numOutStreamsTotal = 0;
    for (let i = 0; i < numCoders && !p.done(); i++) {
      const flags = p.readByte();
      const idSize = flags & 0x0F;
      const isComplex = !!(flags & 0x10);
      const hasAttrs  = !!(flags & 0x20);
      const coderId = p.readBytes(idSize);
      // Detect AES encryption coder: 06F10701 — the canonical 7zAES ID.
      if (coderId.length === 4
        && coderId[0] === 0x06 && coderId[1] === 0xF1
        && coderId[2] === 0x07 && coderId[3] === 0x01) {
        out.hasEncryption = true;
      }
      let nIn = 1, nOut = 1;
      if (isComplex) {
        nIn  = p.readVarNum();
        nOut = p.readVarNum();
      }
      numInStreamsTotal  += nIn;
      numOutStreamsTotal += nOut;
      if (hasAttrs) {
        const propsSize = p.readVarNum();
        p.skip(propsSize);
      }
    }
    // BindPairs: (numOutStreams − 1) × 2 varnums (inIdx, outIdx).
    const numBindPairs = Math.max(0, numOutStreamsTotal - 1);
    for (let i = 0; i < numBindPairs && !p.done(); i++) {
      p.readVarNum(); // inIndex
      p.readVarNum(); // outIndex
    }
    // PackedStreams: (numInStreams − numBindPairs) indices, but only
    // written when that count is > 1 (a single packed stream is implicit).
    const numPackedStreams = numInStreamsTotal - numBindPairs;
    if (numPackedStreams > 1) {
      for (let i = 0; i < numPackedStreams && !p.done(); i++) p.readVarNum();
    }
    return numOutStreamsTotal;
  }

  _skipDigests(p, count) {
    const allDefined = p.readByte();
    let definedCount = count;
    if (allDefined === 0) {
      // Bitmap of (count) bits, rounded up to whole bytes.
      const bitmapBytes = Math.ceil(count / 8);
      p.skip(bitmapBytes);
      // definedCount can't be computed without reading the bitmap; worst
      // case we over-read CRC bytes, so just trust `count`.
    }
    p.skip(definedCount * 4);
  }

  _parseFilesInfo(p, out) {
    const PROP = SevenZRenderer.PROP;
    const numFiles = p.readVarNum();
    // Aggregate archive-expansion budget shared across the recursive
    // drill-down chain (H5). We pre-clip `cap` against the remaining
    // entry budget so a hostile 7z that nests inside a deeper chain can't
    // inflate the aggregate count past the cross-renderer ceiling.
    const aggBudget = (typeof window !== 'undefined' && window.app)
      ? window.app._archiveBudget
      : null;
    let cap = Math.min(numFiles, PARSER_LIMITS.MAX_ENTRIES);
    if (aggBudget) {
      const entryRoom = Math.max(0, PARSER_LIMITS.MAX_AGGREGATE_ENTRIES - aggBudget.entries);
      cap = Math.min(cap, entryRoom);
      if (cap < numFiles) out.aggExhausted = true;
    }

    // The property records, the last of each kind kept and read once
    // below: a header of many small records costs its length, not the
    // number of records times the number of files.
    const recs = new Map();
    while (!p.done()) {
      const id = p.readByte();
      if (id === PROP.kEnd) break;
      const size = p.readVarNum();
      const end = p.pos + size;
      if (!(size >= 0) || end > p.bytes.length) {
        this._damage(out, `a file property record (0x${id.toString(16)}) runs past the end of the header`);
        p.pos = p.bytes.length;
        break;
      }
      recs.set(id, p.bytes.subarray(p.pos, end));
      p.pos = end;
    }

    // Names first: an entry is made for each name found, at most `cap`,
    // whatever the header says the count is. Byte 0 is the External flag
    // (names stored in another stream: not read).
    const names = [];
    const nameRec = recs.get(PROP.kName);
    if (nameRec && nameRec.length && nameRec[0] === 0) this._readNames(nameRec, cap, names);
    else if (nameRec && numFiles > 0) this._damage(out, 'its file names are stored in another stream, which Loupe does not read');
    const n = names.length;
    // Entries are charged as they are made (per-entry bytes are not known
    // without unpacking: 7z's solid blocks).
    if (aggBudget && n > 0) aggBudget.consume(n, 0);
    const files = new Array(n);
    for (let i = 0; i < n; i++) {
      files[i] = { path: names[i].replace(/\\/g, '/'), size: 0, mtime: null, isDir: false, isEmpty: false };
    }
    const bit = (b, i, at) => (at + (i >> 3) < b.length) && (b[at + (i >> 3)] & (0x80 >> (i & 7))) !== 0;

    // Empty streams, then which of them are empty files: an empty stream
    // that is not an empty file is a directory. Missing bits are 0.
    const es = recs.get(PROP.kEmptyStream);
    const ef = recs.get(PROP.kEmptyFile);
    if (es) {
      let e = 0;
      for (let i = 0; i < n && (i >> 3) < es.length; i++) {
        if (!bit(es, i, 0)) continue;
        files[i].isEmpty = true;
        if (ef && !bit(ef, e, 0)) files[i].isDir = true;
        e++;
      }
    }

    // Times and attributes: AllAreDefined, [a bit per file in the
    // archive], External, then a value per defined file.
    const defined = (b, size, each) => {
      if (!b.length) return;
      let pos = 1;
      const all = b[0] !== 0;
      if (!all) pos += Math.ceil(numFiles / 8);
      if (!(pos < b.length) || b[pos] !== 0) return;     // missing, or External
      pos++;
      for (let i = 0; i < n; i++) {
        if (!all && !bit(b, i, 1)) continue;
        if (pos + size > b.length) break;
        each(i, pos);
        pos += size;
      }
    };
    const u32 = (b, at) => (b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24)) >>> 0;
    const mt = recs.get(PROP.kMTime);
    if (mt) {
      defined(mt, 8, (i, at) => {
        // FILETIME: 100-ns intervals since 1601-01-01 UTC.
        const filetime = u32(mt, at) + u32(mt, at + 4) * 0x100000000;
        const unixMs = filetime / 10000 - 11644473600000;
        if (unixMs > 0 && unixMs < 4102444800000) { // 1970 – 2100
          const t = new Date(unixMs);
          if (!isNaN(t.getTime())) files[i].mtime = t;
        }
      });
    }
    const wa = recs.get(PROP.kWinAttributes);
    if (wa) {
      // FILE_ATTRIBUTE_DIRECTORY = 0x10
      defined(wa, 4, (i, at) => { if (u32(wa, at) & 0x10) files[i].isDir = true; });
    }

    // For file sizes, we'd need to walk StreamsInfo UnPackSize and map
    // substreams back to files. That's quite complex; for now sizes
    // default to 0 and we surface uncompressed totals from PackInfo
    // elsewhere if available. Listing + names + dir-flag + mtime is
    // already the bulk of the forensic value.

    out.files = files.filter(f => f.path);
  }

  // UTF-16LE names from b[1], each ended by a 0 unit; at most `cap`. A last
  // name without its end is kept; an odd last byte is not.
  _readNames(b, cap, names) {
    let from = 1;
    for (let i = 1; i + 1 < b.length && names.length < cap; i += 2) {
      if (b[i] === 0 && b[i + 1] === 0) {
        names.push(this._utf16le(b, from, i));
        from = i + 2;
      }
    }
    if (names.length < cap) {
      const end = from + ((b.length - from) & ~1);
      if (end > from) names.push(this._utf16le(b, from, end));
    }
  }

  // Code units of b[from, to) as a string, a slice at a time.
  _utf16le(b, from, to) {
    let s = '';
    const units = [];
    for (let i = from; i < to; i += 2) {
      units.push(b[i] | (b[i + 1] << 8));
      if (units.length === 4096) { s += String.fromCharCode.apply(null, units); units.length = 0; }
    }
    if (units.length) s += String.fromCharCode.apply(null, units);
    return s;
  }

  // ── Encoded-header metadata scan (best-effort) ────────────────────────
  //
  // When the end-header is kEncodedHeader we walk its StreamsInfo block
  // to detect the AES coder ID, which flags the archive as encrypted
  // without needing to actually decode anything.
  _scanEncodedHeaderMetadata(headerBytes, out) {
    const p = new _SevenZHeaderParser(headerBytes);
    p.skip(1); // kEncodedHeader marker
    // Into a scratch result: this is the encoded record, not the file list,
    // and its oddities are already said by the decode's stop.
    const scratch = { numFolders: 0, hasEncryption: false };
    this._skipStreamsInfo(p, scratch);
    if (scratch.hasEncryption) out.hasEncryption = true;
    if (!out.numFolders) out.numFolders = scratch.numFolders;
  }

  // ── Encoded (compressed) header ───────────────────────────────────────
  //
  // A kEncodedHeader record is a StreamsInfo describing one folder whose
  // output is the real kHeader. It is read in full (packed streams, coders,
  // bind pairs, unpack sizes, CRC) and decoded with the codecs
  // (src/codecs/sevenz-folder.js: LZMA, LZMA2, the BCJ family, BCJ2,
  // Delta) within the file list's own cap (PARSER_LIMITS.SEVENZ_HEADER_*):
  // decoded bytes with every stage counted, coders, the decoders' windows,
  // what they hold at once, and time. The decode is charged to the load's
  // budget as well. The folder is checked before anything is decoded.
  //
  // Returns true when the whole list decoded and checked. Otherwise
  // `out.encodedHeaderDecodeError` says why and `out.encodedHeaderStop`
  // holds the stop ('encrypted', 'unsupported', 'corrupt', 'truncated',
  // 'budget', 'time', 'window'); whatever did decode is still parsed, so
  // `out.files` lists the files in the part that was read.
  _decodeEncodedHeader(headerBytes, archiveBytes, out) {
    const L = PARSER_LIMITS;
    const CAP = L.SEVENZ_HEADER_BYTES;
    const stopWith = (code, why) => {
      out.encodedHeaderDecodeError = why;
      out.encodedHeaderStop = code;
      return false;
    };
    let info;
    try {
      info = this._readEncodedStreams(headerBytes);
    } catch (e) {
      return stopWith('corrupt', `its description could not be read (${e.message})`);
    }
    const folder = info.folder;
    out.numFolders = 1;
    const names = folder.coders.map(c => SevenZFolder.methodName(c.id));
    out.encodedHeaderMethods = names.join(' + ');
    if (names.includes('AES')) out.hasEncryption = true;

    const app = (typeof window !== 'undefined' && window.app) ? window.app : null;
    const load = app && app._decodeBudget ? app._decodeBudget : null;
    const budget = new CodecBudget(CAP, { parent: load, label: 'the file list' });
    const opts = {
      budget,
      deadline: Date.now() + L.SEVENZ_HEADER_MS,
      maxWindow: CAP, windowTotal: CAP, holdCap: CAP,
      maxCoders: L.SEVENZ_HEADER_CODERS,
    };
    const bad = SevenZFolder.check(folder, opts);
    if (bad) return stopWith(bad.method === 'AES' ? 'encrypted' : bad.code, bad.message);

    // Packed streams sit after the 32-byte signature header, at PackPos.
    const packs = [];
    let at = 32 + info.packPos;
    for (let i = 0; i < folder.packed.length; i++) {
      const size = info.packSizes[i];
      if (!(size >= 0) || at + size > archiveBytes.length) return stopWith('truncated', 'its packed data runs past the end of the file');
      packs.push(archiveBytes.subarray(at, at + size));
      at += size;
    }
    const unpack = folder.mainSize;
    if (!(unpack > 0)) return stopWith('corrupt', 'it declares an empty file list');

    // Past the cap, the first CAP bytes are decoded and listed.
    const want = Math.min(unpack, CAP);
    const loadBefore = load ? load.used : 0;
    const r = Codecs.readAll(SevenZFolder.open(folder, packs, opts), want);
    const decoded = r.bytes;
    const overCap = `it declares ${unpack.toLocaleString('en-US')} bytes, over the ${Codecs.fmtSize(CAP)} Loupe decodes for a file list`;
    if (r.error) {
      let why = r.error.message;
      if (r.error.code === 'budget' && budget.spentBy === 'parent') {
        // Whose budget ran out: the load's, spent by the files beside this one.
        why = `${load.reason}: other files in it used ${fmtBytes(loadBefore)} before this archive's file list`;
      } else if (r.error.code === 'budget' && unpack > CAP) why = overCap;
      stopWith(r.error.method === 'AES' ? 'encrypted' : r.error.code, why);
    } else if (unpack > CAP) {
      stopWith('budget', overCap);
    } else if (decoded.length !== unpack) {
      stopWith('corrupt', `it decoded to ${decoded.length} of the ${unpack} bytes it declares`);
    } else if (folder.crc !== null && Codecs.crc32(decoded) !== folder.crc) {
      stopWith('corrupt', 'its decoded bytes do not match their CRC');
    }
    out._headerBytes = decoded;
    // The decoded buffer IS the inner end-header. Byte 0 must be kHeader.
    if (!decoded.length) return false;
    if (decoded[0] !== SevenZRenderer.PROP.kHeader) {
      if (!out.encodedHeaderStop) stopWith('corrupt', `the decoded header starts with 0x${decoded[0].toString(16)}, not a header`);
      return false;
    }
    // What decoded is parsed, whole or not: a list cut short, damaged or
    // over the cap still names the files it reached.
    try {
      const parser = new _SevenZHeaderParser(decoded);
      parser.skip(1); // kHeader
      this._parseHeaderBody(parser, out);
    } catch (e) {
      if (!out.encodedHeaderStop) stopWith('corrupt', `the decoded header could not be read (${e.message})`);
      return false;
    }
    return !out.encodedHeaderStop;
  }

  // The StreamsInfo of a kEncodedHeader, read strictly (every count and
  // offset checked against the record; a short record throws). It
  // describes exactly one folder (7-Zip rejects any other count); pack
  // stream sizes past the first 64 and digests are read through, not kept:
  //   { packPos, packSizes[≤ 64], folder: { coders: [{ id, props, nIn, nOut }],
  //     bindPairs, packed, unpackSizes, mainSize, crc } }
  _readEncodedStreams(headerBytes) {
    const PROP = SevenZRenderer.PROP;
    const KEEP = 64;  // a folder has at most 64 packed streams
    const c = new _SevenZStrictCursor(headerBytes);
    c.byte(); // kEncodedHeader
    const info = { packPos: 0, packSizes: [], folder: null };
    // Counts are bounded by the bytes left: each item takes at least one.
    const count = (what) => {
      const n = c.num();
      if (n > c.left()) throw new Error(`${what} count ${n} is larger than the record`);
      return n;
    };
    for (;;) {
      const id = c.byte();
      if (id === PROP.kEnd) break;
      if (id === PROP.kPackInfo) {
        info.packPos = c.num();
        const n = count('pack stream');
        info.packSizes = [];
        for (;;) {
          const t = c.byte();
          if (t === PROP.kEnd) break;
          if (t === PROP.kSize) {
            info.packSizes = [];
            for (let i = 0; i < n; i++) { const v = c.num(); if (i < KEEP) info.packSizes.push(v); }
          } else if (t === PROP.kCRC) c.digests(n, 0);
          else throw new Error(`unexpected record 0x${t.toString(16)} in PackInfo`);
        }
      } else if (id === PROP.kUnPackInfo) {
        if (c.byte() !== PROP.kFolder) throw new Error('no folder list');
        const nf = c.num();
        if (nf !== 1) throw new Error(`it describes ${nf} folders, not the one a file list is`);
        if (c.byte() !== 0) throw new Error('folders stored elsewhere are not supported');
        const f = this._readFolderStrict(c);
        if (c.byte() !== PROP.kCodersUnPackSize) throw new Error('no unpack sizes');
        f.unpackSizes = [];
        for (let k = 0; k < f.nOut; k++) f.unpackSizes.push(c.num());
        const bound = new Set(f.bindPairs.map(b => b[1]));
        let main = 0;
        while (bound.has(main)) main++;
        f.mainSize = f.unpackSizes[main];
        f.crc = null;
        let t = c.byte();
        if (t === PROP.kCRC) {
          f.crc = c.digests(1, 1)[0];
          t = c.byte();
        }
        if (t !== PROP.kEnd) throw new Error(`unexpected record 0x${t.toString(16)} in CodersInfo`);
        info.folder = f;
      } else if (id === PROP.kSubStreamsInfo) {
        break; // not needed to decode the header
      } else {
        throw new Error(`unexpected record 0x${id.toString(16)}`);
      }
    }
    if (!info.folder) throw new Error('it names no folder');
    return info;
  }

  _readFolderStrict(c) {
    const nc = c.num();
    if (nc < 1 || nc > 64) throw new Error(`a folder with ${nc} coders`);
    const coders = [];
    let nIn = 0, nOut = 0;
    for (let i = 0; i < nc; i++) {
      const flags = c.byte();
      if (flags & 0x80) throw new Error('alternative coder methods are not supported');
      const id = c.bytes(flags & 0x0F);
      let ni = 1, no = 1;
      if (flags & 0x10) {
        ni = c.num(); no = c.num();
        if (ni < 1 || ni > 64 || no < 1 || no > 64) throw new Error('a coder with a bad stream count');
      }
      const props = (flags & 0x20) ? c.bytes(c.num()) : new Uint8Array(0);
      coders.push({ id: SevenZFolder.hex(id), props, nIn: ni, nOut: no });
      nIn += ni; nOut += no;
    }
    const bindPairs = [];
    for (let i = 0; i < nOut - 1; i++) {
      const a = c.num(), b = c.num();
      if (a >= nIn || b >= nOut) throw new Error('a bind pair names a stream that does not exist');
      bindPairs.push([a, b]);
    }
    const np = nIn - bindPairs.length;
    if (np < 1) throw new Error('a folder with no packed stream');
    let packed;
    if (np === 1) {
      const boundIn = new Set(bindPairs.map(b => b[0]));
      packed = [];
      for (let i = 0; i < nIn; i++) if (!boundIn.has(i)) { packed.push(i); break; }
    } else {
      packed = [];
      for (let i = 0; i < np; i++) {
        const v = c.num();
        if (v >= nIn) throw new Error('a packed stream index out of range');
        packed.push(v);
      }
    }
    return { coders, bindPairs, packed, nOut };
  }

  // ── Warnings ──────────────────────────────────────────────────────────

  _checkWarnings(parsed) {
    const w = [];
    const files = parsed.files;

    // 7z-specific metadata warnings.
    if (parsed.hasEncryption) {
      w.push({ sev: 'high', msg: '🔐 Archive uses AES-256 encryption — file content cannot be inspected without the password' });
    }
    if (parsed.aggExhausted) {
      const aggBudget = (typeof window !== 'undefined' && window.app)
        ? window.app._archiveBudget : null;
      w.push({ sev: 'high', msg: `⚠ ${aggBudget && aggBudget.reason ? aggBudget.reason : 'Aggregate archive-expansion budget exhausted — entry listing was truncated'}` });
    }

    // Shared archive-family warnings (executables, double extensions,
    // nested archives, .hta / .lnk, strict Zip-Slip / Tar-Slip). Same
    // helper every archive renderer calls — see src/archive-analysis.js.
    if (files.length) {
      for (const warning of ArchiveAnalysis.buildCommonWarnings(files, { kind: 'archive' })) {
        w.push(warning);
      }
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
    try { parsed = this._parseShared(bytes); }
    catch (e) {
      // Its listing could not be read: nothing inside was analysed.
      analysisIncomplete(f, 'the 7-Zip archive could not be read', e.message, 'medium');
      return f;
    }

    f.metadata = {
      '7z Version': `${parsed.version.major}.${parsed.version.minor}`,
      'Files Listed': parsed.files.length,
      'Encoded Header': parsed.encodedHeader ? `yes (${parsed.encodedHeaderMethods || 'compressed'})` : 'no',
      'Encryption': parsed.hasEncryption ? 'AES-256' : 'none',
      'End-header Offset': parsed.nextHeaderOffset,
      'End-header Size': fmtBytes(parsed.nextHeaderSize),
    };

    if (parsed.hasEncryption) {
      pushIOC(f, {
        type: IOC.PATTERN,
        value: '7z archive uses AES-256 encryption — payload cannot be inspected without the password',
        severity: 'high',
        bucket: 'externalRefs',
      });
      escalateRisk(f, 'high');
    }

    if (parsed.encodedHeader) {
      const how = parsed.encodedHeaderMethods || 'compressed';
      const why = parsed.encodedHeaderDecodeError || 'unsupported coder chain';
      const msg = parsed.encodedHeaderDecoded
        ? `End-header is compressed (${how}) — decoded`
        : parsed.files.length
          ? `End-header is compressed (${how}) — decoded in part (${why})`
          : `End-header is compressed (${how}) — could not decode (${why})`;
      pushIOC(f, {
        type: IOC.INFO,
        value: msg,
        severity: 'info',
        bucket: 'externalRefs',
      });
      if (!parsed.encodedHeaderDecoded) {
        // Its file list was not read, or not all of it: what it holds is
        // unknown, which is not "nothing inside" (medium), whatever the
        // reason, a spent budget or a method Loupe lacks included. An
        // encrypted list is said without raising the verdict again: the
        // AES row below already rates the archive.
        const stop = parsed.encodedHeaderStop || 'unsupported';
        const n = parsed.files.length;
        const what = stop === 'encrypted' ? 'the 7-Zip archive\'s file list is encrypted'
          : n ? 'the 7-Zip archive\'s compressed file list did not decode whole and intact'
            : 'the 7-Zip archive\'s compressed file list could not be decoded';
        const detail = stop === 'encrypted' ? 'AES-256; no password'
          : why + (n ? `; ${n} file${n === 1 ? '' : 's'} listed from what was read` : '');
        analysisIncomplete(f, what, detail, stop === 'encrypted' ? 'info' : 'medium');
      }
    }
    if (parsed.headerDamage && !(parsed.encodedHeader && !parsed.encodedHeaderDecoded)) {
      // The header read, but not to its end: files after the damage are
      // not listed.
      analysisIncomplete(f, 'the 7-Zip archive\'s file list could not be read in full', parsed.headerDamage, 'medium');
    }

    if (parsed.aggExhausted) {
      const aggBudget = (typeof window !== 'undefined' && window.app)
        ? window.app._archiveBudget : null;
      pushIOC(f, {
        type: IOC.INFO,
        value: aggBudget && aggBudget.reason ? aggBudget.reason : 'Aggregate archive-expansion budget exhausted — 7z entry listing was truncated',
        severity: 'info',
        bucket: 'externalRefs',
      });
    }

    // Every file, for the contents scan. Loupe does not unpack 7z
    // members, so each row says it was not analysed rather than showing
    // nothing.
    f._innerFiles = parsed.files.filter(e => e && !e.isDir && !e.isEmpty).map(e =>
      InnerFiles.skipped(e.path, e.size, 'unsupported'));

    // Warnings → externalRefs + risk
    const warnings = this._checkWarnings(parsed);
    for (const w of warnings) {
      pushIOC(f, { type: IOC.PATTERN, url: w.msg, severity: w.sev , bucket: 'externalRefs' });
      if (w.sev === 'high') escalateRisk(f, 'high');
      else if (w.sev === 'medium' && f.risk !== 'high') escalateRisk(f, 'medium');
    }

    // Surface executable/script paths (only available when listing succeeded)
    const dangerous = parsed.files.filter(e => !e.isDir && SevenZRenderer.EXEC_EXTS.has((e.path || '').split('.').pop().toLowerCase()));
    for (const e of dangerous.slice(0, 50)) {
      pushIOC(f, { type: IOC.FILE_PATH, url: e.path, severity: 'high' , bucket: 'externalRefs' });
    }

    // Listing IOCs for every non-dangerous file, capped
    const listingCap = 100;
    const seen = new Set(dangerous.map(e => e.path));
    let surfaced = 0;
    for (const e of parsed.files) {
      if (e.isDir || seen.has(e.path)) continue;
      if (surfaced >= listingCap) break;
      pushIOC(f, { type: IOC.FILE_PATH, url: e.path, severity: 'info' , bucket: 'externalRefs' });
      surfaced++;
    }
    const over = parsed.files.length - listingCap - dangerous.length;
    if (over > 0) {
      pushIOC(f, { type: IOC.INFO, url: `+${over} more file path(s) truncated`, severity: 'info' , bucket: 'externalRefs' });
    }

    return f;
  }

  // Store extraction for 7z is not yet implemented for all coder/folder
  // combinations (LZMA etc. remain listing-only). The onOpen in render is
  // intentionally a no-op and entries are marked encrypted for the tree.
}

// ── Shared parser cursor ────────────────────────────────────────────────
//
// 7z uses a custom VarNum encoding for most sizes and counts — described
// in section 3.3 of the spec. The first byte indicates how many additional
// bytes follow (0 = no more, 0b10xxxxxx = 1 more, 0b110xxxxx = 2 more, …),
// and the low bits of the first byte extend the value.
// The strict cursor for the encoded header: throws instead of reading past
// the record; numbers are read exactly up to 2^53.
class _SevenZStrictCursor {
  constructor(bytes) { this.b = bytes; this.p = 0; }
  left() { return this.b.length - this.p; }
  byte() {
    if (this.p >= this.b.length) throw new Error('the record ends early');
    return this.b[this.p++];
  }
  bytes(n) {
    if (!(n >= 0) || this.p + n > this.b.length) throw new Error('the record ends early');
    const out = this.b.subarray(this.p, this.p + n);
    this.p += n;
    return out;
  }
  num() {
    const first = this.byte();
    let mask = 0x80, value = 0;
    for (let i = 0; i < 8; i++) {
      if ((first & mask) === 0) return value + (first & (mask - 1)) * Math.pow(2, 8 * i);
      value += this.byte() * Math.pow(2, 8 * i);
      mask >>>= 1;
    }
    if (value > Number.MAX_SAFE_INTEGER) throw new Error('a number too large');
    return value;
  }
  /** A digest list for `n` streams: AllAreDefined, [a bit each], then a
   *  CRC per defined stream. Returns the first `keep` (null: undefined);
   *  the others are read through. */
  digests(n, keep) {
    const all = this.byte();
    let bits = null, defined = n;
    if (!all) {
      bits = this.bytes(Math.ceil(n / 8));
      defined = 0;
      for (let i = 0; i < n; i++) if (bits[i >> 3] & (0x80 >> (i & 7))) defined++;
    }
    const out = [];
    let read = 0;
    for (let i = 0; i < Math.min(n, keep); i++) {
      if (bits && !(bits[i >> 3] & (0x80 >> (i & 7)))) { out.push(null); continue; }
      const x = this.bytes(4);
      out.push((x[0] | (x[1] << 8) | (x[2] << 16) | (x[3] << 24)) >>> 0);
      read++;
    }
    this.bytes(4 * (defined - read));
    return out;
  }
}

class _SevenZHeaderParser {
  constructor(bytes) { this.bytes = bytes; this.pos = 0; }
  done() { return this.pos >= this.bytes.length; }
  readByte() { return this.bytes[this.pos++]; }
  readBytes(n) {
    const out = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  skip(n) { this.pos += n; }
  readVarNum() {
    if (this.pos >= this.bytes.length) return 0;
    const first = this.bytes[this.pos++];
    let mask = 0x80;
    let value = 0;
    // Sums, not ORs: `|=` truncates to 32 bits and turns a large number
    // negative, which sent a length walk backwards forever.
    for (let i = 0; i < 8; i++) {
      if ((first & mask) === 0) {
        const highPart = first & (mask - 1);
        value += highPart * Math.pow(2, i * 8);
        return value;
      }
      if (this.pos >= this.bytes.length) return value;
      value += this.bytes[this.pos++] * Math.pow(2, i * 8);
      mask >>>= 1;
    }
    return value;
  }
}
