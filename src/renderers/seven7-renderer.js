'use strict';
// ════════════════════════════════════════════════════════════════════════════
// seven7-renderer.js — 7-Zip (.7z) archive analyser
//
// Parses the 7-Zip container format (SignatureHeader + StartHeader +
// kHeader / kEncodedHeader) as 7-Zip reads it (_SevenZReader below): the
// files listed are the files 7-Zip would list and extract, and a header
// 7-Zip would refuse or call damaged is said to be. A compressed (encoded)
// header, and any additional stream, is decoded with the codecs in
// src/codecs/ (SevenZFolder: LZMA, LZMA2, BZip2, BCJ, BCJ2, Delta, …) within a
// cap of its own (PARSER_LIMITS.SEVENZ_HEADER_*), charged to the load's
// decode budget too. The archive is parsed once per renderer instance:
// analyzeForSecurity and render share the result.
// scripts/misc/sevenz_compare.js compares the listing with a 7-Zip binary.
//
// Every count and size in a header comes from the file: none sizes an
// allocation or a loop beyond the bytes that hold it, and each property
// record is read once, so a header costs its length.
//
// The files come out through SevenZMembers (sevenz-members.js): each
// member's read() decodes its folder with the codecs (solid folders once,
// in archive order) for the contents scan and for opening a row. A method
// Loupe lacks (PPMd, zstd, …) or AES leaves the file listed and says so.
// `SevenZRenderer.members(bytes, name, findings)` reads an archive that
// sits inside a larger buffer (handed in as a subarray from its signature).
//
// Depends on: constants.js (IOC, PARSER_LIMITS, fmtBytes, pushIOC),
//             ArchiveTree (archive-tree.js), src/codecs/ (Codecs, SevenZFolder),
//             inner-files.js, sevenz-members.js (at run time)
// ════════════════════════════════════════════════════════════════════════════
class SevenZRenderer {

  // Delegates to the shared `ArchiveAnalysis` helper so ZIP / RAR / 7z /
  // CAB all agree on the classifier set.
  static EXEC_EXTS = ArchiveAnalysis.EXEC_EXTS;
  static DECOY_EXTS = ArchiveAnalysis.DECOY_EXTS;


  // ── Render ────────────────────────────────────────────────────────────

  async render(buffer, fileName) {
    const wrap = document.createElement('div');
    wrap.className = 'zip-view';
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);

    const banner = document.createElement('div');
    banner.className = 'doc-extraction-banner';
    banner.innerHTML = '<strong>7-Zip Archive</strong> — Loupe lists the files and unpacks them (Copy, LZMA, LZMA2, BZip2, Deflate and the branch filters) to analyse each; open a row to analyse it on its own.';
    wrap.appendChild(banner);


    let parsed;
    try {
      parsed = this._parseShared(bytes);
      this._defaultNames(parsed, fileName);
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
    } else if (parsed.headerStopped) {
      const note = document.createElement('div');
      note.className = 'zip-warnings';
      const d = document.createElement('div');
      d.className = 'zip-warning zip-warning-medium';
      d.textContent = parsed.headerDamageKind === 'refused'
        ? `ℹ The file list is damaged, and 7-Zip would not open this archive — ${parsed.headerDamage}. The files below are the ones read before the damage.`
        : `ℹ The file list could not be read in full — ${parsed.headerDamage}.`;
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
      const paths = this._memberPaths(parsed);
      const members = parsed.members || null;
      const stopOf = (f) => {
        const st = members && f.stream !== undefined ? members.layout.streams[f.stream] : null;
        return st ? members.layout.folders[st.folder].stop : { why: 'unreadable' };
      };
      const archEntries = [];
      files.forEach((f, i) => {
        if (!f.path) return;
        const stop = !f.isDir && !f.isEmpty ? stopOf(f) : null;
        archEntries.push({
          path: paths[i],
          dir: !!f.isDir,
          size: f.size,
          date: f.mtime || null,
          // Locked: a row whose bytes Loupe does not unpack.
          encrypted: !!(stop && (stop.why === 'encrypted' || stop.why === 'unsupported')),
          _7zRef: f,
          _7zPath: paths[i],
        });
      });
      const tree = ArchiveTree.render({
        entries: archEntries,
        onOpen: (entry) => this._openMember(entry, wrap),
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

  // The archive as 7-Zip opens it (its 7z reader: the start header and its
  // recovery, the end header, encoded headers, additional streams, every
  // record of the header with numbers, optional records and defined-ness
  // vectors as it reads them, and the checks it makes). Where 7-Zip would
  // not open the archive, or opens it with a header error, `out.headerDamage`
  // says why and `out.headerDamageKind` is 'refused' or 'warning'; where
  // Loupe stops and 7-Zip would go on (a cap, a method), it is 'unread'.
  // The files read before a stop are listed.
  _parse(bytes) {
    if (bytes.length < 32) throw new Error('Buffer too small for 7z SignatureHeader');
    if (!(bytes[0] === 0x37 && bytes[1] === 0x7A && bytes[2] === 0xBC && bytes[3] === 0xAF
       && bytes[4] === 0x27 && bytes[5] === 0x1C)) {
      throw new Error('7z signature missing');
    }
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const major = bytes[6];
    const minor = bytes[7];
    // StartHeader: CRC (u32 @ 8) of nextHeaderOffset (u64 @ 12),
    // nextHeaderSize (u64 @ 20), nextHeaderCRC (u32 @ 28).
    let nextHeaderOffset = dv.getUint32(12, true) + dv.getUint32(16, true) * 0x100000000;
    let nextHeaderSize = dv.getUint32(20, true) + dv.getUint32(24, true) * 0x100000000;
    let nextHeaderCrc = dv.getUint32(28, true);
    const out = {
      version: { major, minor },
      nextHeaderOffset,
      nextHeaderSize,
      headerStart: 32 + nextHeaderOffset,
      files: [],
      encodedHeader: false,
      hasEncryption: false,
      numFolders: 0,
    };
    const R = _SevenZReader;
    const damage = (kind, why) => this._damage(out, why, kind);

    let blank = true;
    for (let i = 8; i < 32; i++) if (bytes[i] !== 0) { blank = false; break; }
    const startCrcOk = Codecs.crc32(bytes, 12, 32) === dv.getUint32(8, true);
    if (blank && (major !== 0 || minor !== 0)) {
      // 7-Zip finds the end header of an archive whose start header is
      // blank (an archive that was being written, or one wiped on purpose)
      // by its first bytes, in the last 512 bytes of the file.
      const rec = R.recoverHeader(bytes);
      out.startHeaderBlank = true;
      if (!rec) {
        damage('refused', 'its start header is blank, and no file list was found at the end of the file');
        out.headerStopped = true;
        return out;
      }
      nextHeaderOffset = rec.offset; nextHeaderSize = rec.size; nextHeaderCrc = Codecs.crc32(bytes, 32 + rec.offset, 32 + rec.offset + rec.size);
      out.nextHeaderOffset = nextHeaderOffset; out.nextHeaderSize = nextHeaderSize; out.headerStart = 32 + nextHeaderOffset;
      out.startHeaderRecovered = true;
      damage('warning', 'its start header is blank; its file list was found by scanning the end of the file, as 7-Zip does');
    } else if (!startCrcOk) {
      damage('refused', 'its start header does not match its CRC');
    }
    if (major !== 0) damage('refused', `it declares format version ${major}.${minor}, which 7-Zip does not open`);
    if (nextHeaderOffset >= Math.pow(2, 62) || nextHeaderSize > Math.pow(2, 48)) {
      damage('refused', 'its start header points outside any file');
      out.headerStopped = true;
      return out;
    }
    if (nextHeaderSize === 0) {
      // An empty archive, when the rest of the start header is zero too.
      if (nextHeaderOffset !== 0 || nextHeaderCrc !== 0) damage('refused', 'its start header declares an empty file list at an offset');
      return out;
    }
    const headerStart = 32 + nextHeaderOffset;
    if (headerStart + nextHeaderSize > bytes.length) {
      throw new Error(`End-header out of bounds (offset ${headerStart}, size ${nextHeaderSize}, buffer ${bytes.length})`);
    }
    const headerBytes = bytes.subarray(headerStart, headerStart + nextHeaderSize);
    if (Codecs.crc32(headerBytes) !== nextHeaderCrc) damage('refused', 'its file list does not match its CRC');

    const CAP = PARSER_LIMITS.SEVENZ_HEADER_BYTES;
    // The file list's clock: its decode and the walk of its folders.
    this._listDeadline = Date.now() + SevenZRenderer.limits().SEVENZ_HEADER_MS;
    const reader = new R({
      archive: bytes, rangeLimit: nextHeaderOffset, cap: this._entryCap(out),
      decode: (si, i) => this._decodeFolder(si, i, bytes, out),
      deadline: this._listDeadline,
    });
    // A plain file list over the cap is read as far as the cap.
    const c = new _SevenZCursor(headerBytes, 0, Math.min(headerBytes.length, CAP));
    if (headerBytes.length > CAP) damage('unread', `its file list is ${headerBytes.length.toLocaleString('en-US')} bytes, over the ${Codecs.fmtSize(CAP)} Loupe reads`);
    try {
      let id = c.id();
      if (id === R.ID.kEncodedHeader) {
        out.encodedHeader = true;
        // Nothing decoded (no folder: an empty archive; or a stop): no list.
        const dec = this._readEncodedHeader(c, reader, out, bytes);
        out.encodedHeaderDecoded = !out.encodedHeaderStop;
        if (dec) {
          if (c.rem() !== 0) reader.warning('bytes follow the description of its compressed file list');
          const c2 = new _SevenZCursor(dec, 0, dec.length);
          id = c2.id();
          if (id !== R.ID.kHeader) throw R.refused(`its compressed file list starts with 0x${id.toString(16)}, not a header`);
          reader.readHeader(c2);
        }
      } else if (id === R.ID.kHeader) {
        reader.readHeader(c);
      } else {
        throw R.refused(`its file list starts with 0x${id.toString(16)}, not a header`);
      }
    } catch (e) {
      if (!(e instanceof _SevenZError)) throw e;
      out.headerStopped = true;
      if (out.encodedHeader && out.encodedHeaderDecoded === undefined) {
        // The description of the compressed list did not read.
        out.encodedHeaderDecoded = false;
        out.encodedHeaderStop = e.kind === 'unread' ? 'unsupported' : 'corrupt';
        out.encodedHeaderDecodeError = `its description could not be read (${e.message})`;
      }
      // A list cut short by the cap, or by a decode that stopped, ends early
      // because of that, which is said already.
      const cut = (out.headerDamageKind === 'unread' && headerBytes.length > CAP) || out.encodedHeaderStop;
      if (!(cut && e.ended)) damage(e.kind, e.message);
    }
    // How far into its next header the file list was read (bytes after it
    // are a header error, said above): what a reader of the archive inside
    // a program claims of it (src/renderers/sevenz-sfx.js).
    out.listRead = c.p;
    if (reader.warn) damage('warning', reader.warn);
    out.files = reader.files();
    out.layout = reader.layout;
    if (reader.numFolders > out.numFolders) out.numFolders = reader.numFolders;
    if (reader.hasEncryption) out.hasEncryption = true;
    out.filesDeclared = reader.numFiles;
    if (reader.capped) out.entriesCapped = true;
    const agg = (typeof window !== 'undefined' && window.app && !this._detached) ? window.app._archiveBudget : null;
    if (agg) {
      if (out._capByBudget && reader.capped) out.aggExhausted = true;
      if (out.files.length) agg.consume(out.files.length, 0);
    }
    return out;
  }

  /** A file with an empty name is extracted by 7-Zip under the archive's
   *  own name: without its .7z, or with a ~ added. Named so here too (once
   *  per parse), so its extension is what is checked. A directory with an
   *  empty name stays nameless, as 7-Zip lists it. */
  _defaultNames(parsed, fileName) {
    if (parsed._named) return;
    parsed._named = true;
    const base = String(fileName || 'archive').split(/[\\/]/).pop() || 'archive';
    const name = /\.7z$/i.test(base) && base.length > 3 ? base.slice(0, -3) : base + '~';
    for (const f of parsed.files) if (!f.path && !f.isDir) { f.path = name; f.defaultName = true; }
  }

  /** How many entries to make: the per-archive cap, within what the load's
   *  archive budget has left. */
  _entryCap(out) {
    if (this._detached) return Math.min(PARSER_LIMITS.MAX_ENTRIES, this._detached.max);
    const agg = (typeof window !== 'undefined' && window.app) ? window.app._archiveBudget : null;
    let cap = PARSER_LIMITS.MAX_ENTRIES;
    if (agg) {
      const room = Math.max(0, PARSER_LIMITS.MAX_AGGREGATE_ENTRIES - agg.entries);
      if (room < cap) { cap = room; out._capByBudget = true; }
    }
    return cap;
  }

  /** The first stop of each kind wins; 'refused' outranks the others in
   *  `headerDamageKind` (what the verdict says). */
  _damage(out, why, kind) {
    const k = kind || 'refused';
    if (!out.headerDamage) { out.headerDamage = why; out.headerDamageKind = k; return; }
    if (k === 'refused' && out.headerDamageKind !== 'refused') { out.headerDamage = why; out.headerDamageKind = k; }
  }

  // ── Encoded (compressed) header ───────────────────────────────────────
  //
  // A kEncodedHeader record is a StreamsInfo whose folders decode to the
  // real header. 7-Zip decodes each folder and needs exactly one (none: an
  // empty archive). It is decoded with the codecs (src/codecs/
  // sevenz-folder.js: LZMA, LZMA2, BZip2, the BCJ family, BCJ2, Delta)
  // within the file list's own cap (PARSER_LIMITS.SEVENZ_HEADER_*): decoded bytes with
  // every stage counted, coders, the decoders' windows, what they hold at
  // once, and time. The decode is charged to the load's budget as well.
  //
  // Returns the decoded bytes (all, or the part that decoded), or null when
  // there is nothing to read. `out.encodedHeaderStop` / `…DecodeError` say
  // why a decode stopped ('encrypted', 'unsupported', 'corrupt',
  // 'truncated', 'budget', 'time', 'window').
  _readEncodedHeader(c, reader, out, bytes) {
    const si = reader.readStreamsInfo(c, null, 2);
    out.numFolders = si.numFolders;
    if (si.numFolders === 0) return null;          // 7-Zip: an empty archive
    const f0 = si.folders[0];
    out.encodedHeaderMethods = f0.coders.map(k => SevenZFolder.methodName(k.id)).join(' + ');
    out.encodedHeaderIds = f0.coders.map(k => k.id);
    if (si.numFolders > 1) throw _SevenZReader.refused(`its compressed file list is in ${si.numFolders} folders, not one`);
    const r = this._decodeFolder(si, 0, bytes, out);
    if (r.warn) reader.warning(r.warn);
    out._headerBytes = r.bytes;
    if (!r.stop && !(r.bytes && r.bytes.length)) throw _SevenZReader.refused('its compressed file list is empty');
    if (r.stop) {
      out.encodedHeaderStop = r.stop;
      out.encodedHeaderDecodeError = r.why;
      if (r.stop === 'encrypted') out.hasEncryption = true;
    }
    return r.bytes && r.bytes.length ? r.bytes : null;
  }

  /** Decodes folder `i` of a StreamsInfo (an encoded header's, or the
   *  additional streams'), within the file list's budget (one per parse).
   *  { bytes, stop?, why?, warn? }: `stop` set when it did not decode whole
   *  and intact; `bytes` is then what did decode. `warn`: it decoded, and
   *  7-Zip reports a header error for it (bytes after a bzip2 stream). */
  _decodeFolder(si, i, bytes, out) {
    const L = PARSER_LIMITS;
    const CAP = L.SEVENZ_HEADER_BYTES;
    const f = si.folders[i];
    const res = (stop, why, b) => ({ stop, why, bytes: b || null });
    if (!f) return res('unsupported', `it uses more than ${si.folders.length} folders for its file list, which Loupe does not decode`);
    const names = f.coders.map(k => SevenZFolder.methodName(k.id));
    if (names.includes('AES')) out.hasEncryption = true;
    if (!this._headerBudget) {
      const app = (typeof window !== 'undefined' && window.app) ? window.app : null;
      const load = this._detached ? this._detached.decodeBudget : app && app._decodeBudget ? app._decodeBudget : null;
      this._headerBudget = {
        load,
        budget: new CodecBudget(CAP, { parent: load, label: 'the file list' }),
        deadline: this._listDeadline || (Date.now() + SevenZRenderer.limits().SEVENZ_HEADER_MS),
      };
    }
    const hb = this._headerBudget;
    const opts = {
      budget: hb.budget, deadline: hb.deadline,
      maxWindow: CAP, windowTotal: CAP, holdCap: CAP,
      maxCoders: L.SEVENZ_HEADER_CODERS,
      bzip2: [],
      late: [],
      packUse: [],
    };
    const unpack = f.mainSize;
    const folder = {
      coders: f.coders, bindPairs: f.bindPairs, packed: f.packed,
      unpackSizes: f.unpackSizes.map(v => (typeof v === 'bigint' ? -1 : v)),
    };
    const bad = SevenZFolder.check(folder, opts);
    if (bad) return res(bad.method === 'AES' ? 'encrypted' : bad.code, bad.message);
    if (unpack === 0) return { bytes: new Uint8Array(0) };
    // Packed streams sit after the 32-byte signature header, at PackPos.
    if (f.packStart + f.packed.length > si.packSizes.length) return res('unsupported', 'its packed streams are past the ones Loupe keeps');
    let at = 32 + si.dataOffset;
    for (let k = 0; k < f.packStart; k++) at += si.packSizes[k];
    const packs = [], packAt = [];
    for (let k = 0; k < f.packed.length; k++) {
      const size = si.packSizes[f.packStart + k];
      if (!(size >= 0) || at + size > bytes.length) return res('truncated', 'its packed data runs past the end of the file');
      packs.push(bytes.subarray(at, at + size));
      packAt.push(at);
      at += size;
    }
    // What its coders read of the file list's own packed streams (what a
    // reader of the archive inside a program read, and claims:
    // src/renderers/sevenz-sfx.js): where each one's data ends, or all of
    // it when its coder does not say. Bytes past that are no coder's; a
    // coder that does not say where it ended, or inflated past its
    // declared size, does not end where the file list says.
    let slack = 0, open = null;
    const noteUse = () => {
      packAt.forEach((a, k) => {
        const u = opts.packUse[k];
        const d = u ? u.done() : null;
        if (u && (d === null || d.over) && !open) open = u.method;
        const read = d === null ? packs[k].length : packs[k].length - d.left;
        if (read < packs[k].length) slack += packs[k].length - read;
        if (read > 0) (out.listPacks || (out.listPacks = [])).push([a, read]);
      });
    };
    const big = typeof unpack !== 'number';
    // Past the cap, the first CAP bytes are decoded and listed.
    const want = big ? CAP : Math.min(unpack, CAP);
    // A stream reads the clock only after its first CHECK_EVERY units: a
    // folder begun past the deadline would run that far unchecked.
    if (Date.now() > hb.deadline) return res('time', 'stopped: out of time for this file');
    const loadBefore = hb.load ? hb.load.used : 0;
    const r = Codecs.readAll(SevenZFolder.open(folder, packs, opts), want);
    noteUse();
    const decoded = r.bytes;
    const overCap = `it declares ${unpack.toLocaleString('en-US')} bytes, over the ${Codecs.fmtSize(CAP)} Loupe decodes for a file list`;
    if (r.error) {
      let why = r.error.message, code = r.error.code;
      if (code === 'budget' && hb.budget.spentBy === 'parent') {
        // Whose budget ran out: the load's, spent by the files beside this one.
        why = `${hb.load.reason}: other files in it used ${fmtBytes(loadBefore)} before this archive's file list`;
      } else if (r.over && !big && unpack <= CAP) {
        code = 'corrupt';
        why = `it decodes to more than the ${unpack} bytes it declares`;
      } else if (code === 'budget' && (big || unpack > CAP)) why = overCap;
      return res(r.error.method === 'AES' ? 'encrypted' : code, why, decoded);
    }
    if (big || unpack > CAP) return res('budget', overCap, decoded);
    if (decoded.length !== unpack) return res('corrupt', `it decoded to ${decoded.length} of the ${unpack} bytes it declares`, decoded);
    if (f.crc !== null && Codecs.crc32(decoded) !== f.crc) return res('corrupt', 'its decoded bytes do not match their CRC', decoded);
    // 7-Zip decodes one bzip2 stream per coder and calls bytes after it a
    // header error (it lists the files).
    let after = 0;
    for (const s of opts.bzip2) if (!s.error) after += s.trailing;
    if (after > 0) return { bytes: decoded, warn: `its file list's bzip2 stream is followed by ${after.toLocaleString('en-US')} more byte${after === 1 ? '' : 's'}` };
    // A coder under a Copy coder that broke a rule after Copy had its
    // bytes: 7-Zip 26 reads the list and reports a header error.
    if (opts.late.length) return { bytes: decoded, warn: `a coder of its file list's folder: ${opts.late[0]}` };
    // Bytes in its packed stream past where its data ends: 7-Zip reports
    // a header error (and lists the files).
    if (slack > 0) return { bytes: decoded, warn: `its file list's packed stream holds ${slack.toLocaleString('en-US')} byte${slack === 1 ? '' : 's'} past where its data ends` };
    if (open) return { bytes: decoded, warn: `its file list's ${open} stream does not end where its declared size does` };
    return { bytes: decoded };
  }

  // ── Warnings ──────────────────────────────────────────────────────────

  _checkWarnings(parsed) {
    const w = [];
    const files = parsed.files;

    // 7z-specific metadata warnings. (Encryption is `_assess`'s one row.)
    if (parsed.aggExhausted) {
      const aggBudget = (typeof window !== 'undefined' && window.app)
        ? window.app._archiveBudget : null;
      w.push({ sev: 'high', msg: `⚠ ${aggBudget && aggBudget.reason ? aggBudget.reason : 'Aggregate archive-expansion budget exhausted — entry listing was truncated'}` });
    }

    // A list read whole that 7-Zip would refuse, or opens with a header
    // error: said, at medium (what is listed is what was read).
    if (parsed.headerDamage && !parsed.headerStopped) {
      w.push({ sev: 'medium', msg: parsed.headerDamageKind === 'refused'
        ? `⚠ 7-Zip would not open this archive — ${parsed.headerDamage}`
        : parsed.headerDamageKind === 'warning'
          ? `⚠ 7-Zip reports a header error for this archive — ${parsed.headerDamage}`
          : `⚠ The file list was not read in full — ${parsed.headerDamage}` });
    }

    // Shared archive-family warnings (executables, double extensions,
    // nested archives, .hta / .lnk, strict Zip-Slip / Tar-Slip). Same
    // helper every archive renderer calls — see src/archive-analysis.js.
    if (files.length) {
      for (const warning of ArchiveAnalysis.buildCommonWarnings(files, { kind: 'archive', carried: this._carried === true })) {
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
    try { parsed = this._parseShared(bytes); this._defaultNames(parsed, fileName); }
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

    this._assess(parsed, f);

    // Every file with data, for the contents scan, in archive order (a
    // solid folder is then decoded once). Read lazily; a stop is said on
    // this findings object when it happens (sevenz-members.js).
    const app = (typeof window !== 'undefined' && window.app) ? window.app : null;
    f._innerFiles = SevenZMembers.list(bytes, parsed, {
      findings: f,
      archiveBudget: app ? app._archiveBudget : null,
      decodeBudget: app ? app._decodeBudget : null,
      paths: this._memberPaths(parsed),
    });

    // Warnings → externalRefs + risk
    this._warn(parsed, f);

    // Surface executable/script paths (only available when listing succeeded)
    // (An archive a program carries: listed, not rated by the names.)
    const dangerous = this._carried === true ? [] : parsed.files.filter(e => !e.isDir && SevenZRenderer.EXEC_EXTS.has((e.path || '').split('.').pop().toLowerCase()));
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

  /** What the archive's own structure says, onto `f`: encryption, a file
   *  list compressed, damaged, cut short or past the caps, the budget
   *  spent while listing. The rows of the archive as a whole; its files'
   *  stops are said by SevenZMembers. `opts.inProgram`: the archive a
   *  self-extractor carries (src/exe-contents.js), whose rows go on the
   *  program: the note that a compressed file list was decoded is left
   *  out there. */
  _assess(parsed, f, opts) {
    const inProgram = !!(opts && opts.inProgram);
    if (parsed.hasEncryption) {
      pushIOC(f, {
        type: IOC.PATTERN,
        value: '7z archive uses AES-256 encryption — payload cannot be inspected without the password',
        severity: 'high',
        bucket: 'externalRefs',
      });
      escalateRisk(f, 'high');
    }

    if (parsed.encodedHeader && !(inProgram && parsed.encodedHeaderDecoded)) {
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
    if (parsed.headerStopped && !(parsed.encodedHeader && !parsed.encodedHeaderDecoded)) {
      // The header did not read to its end: files after the stop are not
      // listed. 'refused': 7-Zip would not open it either.
      const n = parsed.files.length;
      const listed = n ? `; ${n} file${n === 1 ? '' : 's'} listed from what was read` : '';
      analysisIncomplete(f, parsed.headerDamageKind === 'refused'
        ? 'the 7-Zip archive\'s file list is damaged (7-Zip would not open it)'
        : 'the 7-Zip archive\'s file list could not be read in full', parsed.headerDamage + listed, 'medium');
    }
    if (parsed.entriesCapped && !parsed.aggExhausted && !(parsed.headerStopped && parsed.headerDamageKind === 'refused')) {
      analysisIncomplete(f, 'the 7-Zip archive lists more files than Loupe reads',
        `${Number(parsed.filesDeclared).toLocaleString('en-US')} files; the first ${parsed.files.length.toLocaleString('en-US')} are listed`, 'medium');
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
  }

  /** The warnings of `_checkWarnings`, as rows and a tier on `f`. */
  _warn(parsed, f) {
    for (const w of this._checkWarnings(parsed)) {
      pushIOC(f, { type: IOC.PATTERN, url: w.msg, severity: w.sev , bucket: 'externalRefs' });
      if (w.sev === 'high') escalateRisk(f, 'high');
      else if (w.sev === 'medium' && f.risk !== 'high') escalateRisk(f, 'medium');
    }
  }

  /** The archive's own rows (`_assess`, `_warn`) for an archive a
   *  program carries and a reader of the program read as its unpacker
   *  (a 7z self-extractor: src/exe-contents.js), onto the program's
   *  findings `f`. Its files are rated by what they do, not by their
   *  names; their paths are the program's files inside, not indicators. */
  static assess(parsed, f) {
    const r = new SevenZRenderer();
    r._carried = true;
    r._assess(parsed, f, { inProgram: true });
    r._warn(parsed, f);
  }

  /** The path each file is listed under: its own, with `(2)`, `(3)` …
   *  after a name given again, so every row and every member of the
   *  contents scan is a file of its own (a second `evil.exe` is not taken
   *  for the first). Directories keep their names. Once per parse. */
  _memberPaths(parsed) {
    if (parsed._paths) return parsed._paths;
    const files = parsed.files;
    const uniq = InnerFiles.uniquePaths(files.filter(f => !f.isDir).map(f => f.path));
    const out = new Array(files.length);
    let k = 0;
    for (let i = 0; i < files.length; i++) out[i] = files[i].isDir ? files[i].path : uniq[k++];
    parsed._paths = out;
    return out;
  }

  /** A row opened in the view: its bytes, through the same reader as the
   *  contents scan, opened as a file of its own. */
  async _openMember(entry, wrap) {
    const f = entry && entry._7zRef;
    const parsed = this._parsed;
    if (!f || f.isDir || !parsed || !parsed.members || f.stream === undefined) return;
    const path = entry._7zPath || f.path;
    const name = String(path).split('/').pop() || 'file';
    try {
      const data = await parsed.members.read(f.stream, path, PARSER_LIMITS.MAX_UNCOMPRESSED);
      const file = new File([data], name, { type: 'application/octet-stream' });
      wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
      // A file its folder stopped inside opens as far as it came out (what
      // the contents scan analysed); the archive's row says why.
      const size = typeof f.size === 'number' ? f.size : 0;
      if (data.length < size) {
        const app = (typeof window !== 'undefined' && window.app) ? window.app : null;
        const msg = `${name} is cut short: ${data.length.toLocaleString('en-US')} of its ${size.toLocaleString('en-US')} bytes came out (the archive's analysis says why)`;
        if (app && typeof app._toast === 'function') app._toast(msg, 'info');
      }
    } catch (e) {
      // Said in the page: the row does nothing else.
      const why = (e && e.message) || 'it could not be read';
      const app = (typeof window !== 'undefined' && window.app) ? window.app : null;
      if (app && typeof app._toast === 'function') app._toast(`${name} was not opened: ${why}`, 'error');
      else console.warn('7z member not opened:', path, why);
    }
  }

  /** The limits the file list is read under (PARSER_LIMITS; replaced by
   *  tests that lower them). */
  static limits() { return PARSER_LIMITS; }

  /** The paths in the file list of a 7z archive that starts at the start
   *  of `bytes`, at most `opts.max` of them, read as `_parse` reads them
   *  within the file list's own caps, detached from the load's archive
   *  budget (nothing is listed for the contents scan); its decode is
   *  charged to `opts.decodeBudget` when given. For a program's wrapper
   *  identification (src/exe-wrappers.js). Throws when the archive cannot
   *  be read at all. */
  static names(bytes, opts) {
    const r = new SevenZRenderer();
    r._detached = { max: Math.max(1, (opts && opts.max) || 4096), decodeBudget: (opts && opts.decodeBudget) || null };
    const parsed = r._parse(bytes);
    return parsed.files.map(f => String(f.path || ''));
  }

  /** The files of a 7z archive that starts at the start of `bytes` (a
   *  subarray of a larger buffer for one after a program's stub): its
   *  parse and its members as InnerFiles entries, stops said on
   *  `findings`. Throws when the archive cannot be read at all. */
  static members(bytes, name, findings) {
    const r = new SevenZRenderer();
    const parsed = r._parseShared(bytes);
    r._defaultNames(parsed, name);
    const app = (typeof window !== 'undefined' && window.app) ? window.app : null;
    const entries = SevenZMembers.list(bytes, parsed, {
      findings: findings || null,
      archiveBudget: app ? app._archiveBudget : null,
      decodeBudget: app ? app._decodeBudget : null,
      paths: r._memberPaths(parsed),
    });
    return { parsed, entries };
  }
}

// ── The 7z header as 7-Zip reads it ─────────────────────────────────────
//
// A 7z header is a tree of records, each opened by an id. 7-Zip reads ids,
// counts and sizes all as the same variable-length NUMBER (first byte: how
// many bytes follow, in its leading one bits; `80 12` is 0x12 as much as
// `12` is), reads a defined-ness vector as AllAreDefined then a bit per
// item, then a value per *defined* item, and skips a record it does not
// know by its size. This reader does the same, in the same order, with the
// same checks: a header 7-Zip would not open throws a _SevenZError of kind
// 'refused'; one it opens with a header error sets `warn`; one Loupe stops
// on where 7-Zip goes on (a cap, a method) throws kind 'unread'.
//
// Bounds: every count is checked against the bytes that must hold its
// items before anything is sized by it; what is kept is at most `cap`
// entries, the first 4096 pack sizes and the first 64 folders' coders; a
// folder costs two bytes of state. Everything else is read through. A
// header costs its length.

class _SevenZError extends Error {
  constructor(message, kind, ended) { super(message); this.kind = kind; this.ended = !!ended; }
}

// Bytes [p, end) of `b`, read as 7-Zip's header stream: reading past the
// end throws (kind 'refused', `ended` set).
class _SevenZCursor {
  constructor(b, p, end) { this.b = b; this.p = p || 0; this.end = end === undefined ? b.length : end; }
  rem() { return this.end - this.p; }
  _short() { return new _SevenZError('the file list ends early', 'refused', true); }
  byte() {
    if (this.p >= this.end) throw this._short();
    return this.b[this.p++];
  }
  bytes(n) {
    if (!(typeof n === 'number' && n <= this.end - this.p)) throw this._short();
    const out = this.b.subarray(this.p, this.p + n);
    this.p += n;
    return out;
  }
  skip(n) {
    if (!(typeof n === 'number' && n <= this.end - this.p)) throw this._short();
    this.p += n;
  }
  /** A NUMBER: a Number when it is at most 2^53 - 1, a BigInt above. */
  number() {
    const first = this.byte();
    if (first < 0x80) return first;
    let k = 1;
    while (k < 8 && (first & (0x80 >> k))) k++;
    // k bytes follow (8 when the first byte is 0xFF); the first byte's low
    // bits are the value's top.
    if (this.end - this.p < k) throw this._short();
    const b = this.b, p = this.p;
    this.p += k;
    const high = k < 8 ? first & ((0x80 >> k) - 1) : 0;
    if (k <= 6) {
      let v = 0;
      for (let i = k - 1; i >= 0; i--) v = v * 256 + b[p + i];
      return v + high * Math.pow(2, 8 * k);
    }
    let v = BigInt(high);
    for (let i = k - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[p + i]);
    return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
  }
  /** A count (7-Zip's CNum): over 0x7FFFFFFF is a feature 7-Zip lacks. */
  num() {
    const v = this.number();
    if (typeof v !== 'number' || v > 0x7FFFFFFF) throw new _SevenZError('a count is larger than 7-Zip reads', 'refused');
    return v;
  }
  id() { return this.number(); }
  /** A record 7-Zip skips: its size, then that many bytes. */
  skipData() { this.skip(this.number()); }
}

class _SevenZReader {
  static ID = Object.freeze({
    kEnd: 0x00, kHeader: 0x01, kArchiveProperties: 0x02, kAdditionalStreamsInfo: 0x03,
    kMainStreamsInfo: 0x04, kFilesInfo: 0x05, kPackInfo: 0x06, kUnpackInfo: 0x07,
    kSubStreamsInfo: 0x08, kSize: 0x09, kCRC: 0x0A, kFolder: 0x0B, kCodersUnpackSize: 0x0C,
    kNumUnpackStream: 0x0D, kEmptyStream: 0x0E, kEmptyFile: 0x0F, kAnti: 0x10, kName: 0x11,
    kCTime: 0x12, kATime: 0x13, kMTime: 0x14, kWinAttrib: 0x15, kComment: 0x16,
    kEncodedHeader: 0x17, kStartPos: 0x18, kDummy: 0x19,
  });
  static KEEP_FOLDERS = 64;
  static KEEP_PACKS = 4096;

  static refused(why) { return new _SevenZError(why, 'refused'); }
  static unread(why) { return new _SevenZError(why, 'unread'); }

  /** The end header of an archive whose start header is blank, found as
   *  7-Zip finds it: in the last 512 bytes (fewer in a small file), the
   *  last place that starts kEncodedHeader kPackInfo or kHeader
   *  kMainStreamsInfo, the file ending in a zero byte. { offset, size }
   *  (offset from byte 32) or null. */
  static recoverHeader(bytes) {
    const rem = bytes.length - 32;
    const n = Math.min(512, rem);
    if (n < 3) return null;
    const base = bytes.length - n;
    if (bytes[bytes.length - 1] !== 0) return null;
    for (let i = n - 2; i >= 0; i--) {
      const a = bytes[base + i], b = bytes[base + i + 1];
      if ((a === 0x17 && b === 0x06) || (a === 0x01 && b === 0x04)) {
        const size = n - i;
        return { offset: rem - size, size };
      }
    }
    return null;
  }

  constructor(o) {
    this.o = o;
    this.cap = Math.max(0, o.cap | 0);
    this.warn = '';
    this.hasEncryption = false;
    this.numFolders = 0;
    this.capped = false;
    this.numFiles = 0;
    this.layout = null;          // the main streams' layout (_mainLayout)
    this._files = null;          // the entries made (first `cap`)
    this._names = null;          // names read (first `cap`) when the list stopped before entries
  }

  warning(why) { if (!this.warn) this.warn = why; }

  /** The entries: the files made, or, when the list stopped first, one per
   *  name read. */
  files() {
    if (this._files) return this._files;
    const names = this._names || [];
    const out = new Array(names.length);
    for (let i = 0; i < names.length; i++) out[i] = { path: names[i].replace(/\\/g, '/'), size: 0, mtime: null, isDir: false, isEmpty: false };
    return out;
  }

  // ── Bit vectors ────────────────────────────────────────────────────────
  // A vector of n bits is kept as the view of its bytes (MSB first) or
  // null for "all defined".

  static bit(v, i) { return v === null || ((v[i >> 3] >> (7 - (i & 7))) & 1) === 1; }

  /** Set bits among the first n of v. */
  static count(v, n) {
    if (v === null) return n;
    let s = 0;
    const full = n >> 3;
    for (let i = 0; i < full; i++) s += POPCOUNT8[v[i]];
    const r = n & 7;
    if (r) s += POPCOUNT8[v[full] & (0xFF << (8 - r)) & 0xFF];
    return s;
  }

  _boolVector(c, n) { return c.bytes((n + 7) >> 3); }
  _boolVector2(c, n) { return c.byte() === 0 ? this._boolVector(c, n) : null; }

  /** A digest list for n items: the defined-ness vector, then a CRC per
   *  defined item. { defs, at, cur }: CRC values from `at` in `cur`. */
  _digests(c, n) {
    const defs = this._boolVector2(c, n);
    const at = c.p;
    c.skip(4 * _SevenZReader.count(defs, n));
    return { defs, at, b: c.b };
  }

  /** 7-Zip's CStreamSwitch over `dataVector`: an External byte, then (when
   *  set) the index of an additional stream the values are read from. */
  _switch(c, dataVector) {
    const external = c.byte();
    if (external === 0) return c;
    if (!dataVector) throw _SevenZReader.refused('a record points into additional streams where there are none');
    const idx = c.num();
    if (idx >= dataVector.length) throw _SevenZReader.refused('a record points to an additional stream that does not exist');
    const d = dataVector[idx];
    return new _SevenZCursor(d, 0, d.length);
  }
  _unswitch(c, from) {
    if (c !== from && c.rem() !== 0) this.warning('an additional stream holds more than its record reads');
  }

  _waitId(c, id) {
    for (;;) {
      const t = c.id();
      if (t === id) return;
      if (t === _SevenZReader.ID.kEnd) throw _SevenZReader.refused('a record the file list needs is missing');
      c.skipData();
    }
  }

  // ── StreamsInfo ────────────────────────────────────────────────────────
  //   { dataOffset, numPackStreams, packSizes[≤ KEEP_PACKS], numFolders,
  //     folders[≤ keep]: { coders, bindPairs, packed, packStart,
  //       unpackSizes, mainSize, crc }, unpackCount, sizes[≤ cap] }
  readStreamsInfo(c, dataVector, keep) {
    const ID = _SevenZReader.ID;
    const si = {
      dataOffset: 0, numPackStreams: 0, packSizes: [], numFolders: 0, folders: [],
      unpackCount: 0, sizes: [], _crc: null, _nc: null, _main: null, _sizesAt: null,
      // Where records start, to read them again (_mainLayout).
      _packAt: null, _foldersAt: null, _nusAt: null, _ssCrc: null,
    };
    let type = c.id();
    if (type === ID.kPackInfo) {
      const off = c.number();
      if (typeof off !== 'number' || off > this.o.rangeLimit) throw _SevenZReader.refused('its packed streams start past the file list');
      si.dataOffset = off;
      const sum = this._readPackInfo(c, si);
      if (sum > this.o.rangeLimit - off) throw _SevenZReader.refused('its packed streams run past the file list');
      type = c.id();
    }
    if (type === ID.kUnpackInfo) {
      this._readUnpackInfo(c, dataVector, si, keep);
      type = c.id();
    }
    if (type === ID.kSubStreamsInfo) {
      this._readSubStreamsInfo(c, si);
      type = c.id();
    } else {
      si.unpackCount = si.numFolders;
      const it = this._mainSizes(si);
      for (let i = 0; i < si.numFolders && si.sizes.length < this.cap; i++) si.sizes.push(it());
    }
    if (type !== ID.kEnd) throw _SevenZReader.refused(`its stream information has an unexpected record (0x${type.toString(16)})`);
    return si;
  }

  _readPackInfo(c, si) {
    const n = c.num();
    this._waitId(c, _SevenZReader.ID.kSize);
    si.numPackStreams = n;
    si._packAt = { b: c.b, p: c.p, end: c.end };
    let sum = 0;
    for (let i = 0; i < n; i++) {
      const v = c.number();
      // Over 2^53 is past any file (and 7-Zip's 64-bit sum checks it).
      if (typeof v !== 'number') throw _SevenZReader.refused('a packed stream is larger than any file');
      sum += v;
      if (i < _SevenZReader.KEEP_PACKS) si.packSizes.push(v);
    }
    for (;;) {
      const t = c.id();
      if (t === _SevenZReader.ID.kEnd) break;
      if (t === _SevenZReader.ID.kCRC) { this._digests(c, n); continue; }
      c.skipData();
    }
    return sum;
  }

  _readUnpackInfo(c, dataVector, si, keep) {
    const ID = _SevenZReader.ID;
    this._waitId(c, ID.kFolder);
    const nf = c.num();
    const fc = this._switch(c, dataVector);
    // A folder takes at least two bytes (its coder count, a coder's flags):
    // a count the bytes cannot hold is a list 7-Zip cannot read either.
    if (nf > fc.rem() / 2) throw new _SevenZError('the file list ends early', 'refused', true);
    si.numFolders = nf;
    si._foldersAt = { b: fc.b, p: fc.p, end: fc.end };
    this.numFolders = Math.max(this.numFolders, nf);
    const nCoders = new Uint8Array(nf), mainIdx = new Uint8Array(nf);
    let packIndex = 0;
    for (let fo = 0; fo < nf; fo++) {
      const f = this._readFolder(fc, fo < keep);
      nCoders[fo] = f.numCoders;
      mainIdx[fo] = f.main;
      if (f.numPack > si.numPackStreams - packIndex) throw _SevenZReader.refused('its folders use more packed streams than it has');
      if (fo < keep) { f.packStart = packIndex; si.folders.push(f); }
      packIndex += f.numPack;
    }
    this._unswitch(fc, c);
    this._waitId(c, ID.kCodersUnpackSize);
    // One size per coder (7-Zip: each coder has one output), in order.
    si._sizesAt = { b: c.b, p: c.p, end: c.end };
    si._nc = nCoders; si._main = mainIdx;
    for (let fo = 0; fo < nf; fo++) {
      const f = fo < keep ? si.folders[fo] : null;
      if (f) f.unpackSizes = [];
      for (let k = 0; k < nCoders[fo]; k++) {
        const v = c.number();
        if (f) f.unpackSizes.push(v);
      }
      if (f) f.mainSize = f.unpackSizes[f.main];
    }
    let seen = false;
    for (;;) {
      const t = c.id();
      if (t === ID.kEnd) break;
      if (t === ID.kCRC && !seen) {
        seen = true;
        const d = this._digests(c, nf);
        si._crc = d;
        let k = 0;
        for (let fo = 0; fo < si.folders.length; fo++) {
          if (_SevenZReader.bit(d.defs, fo)) {
            const at = d.at + 4 * k++;
            si.folders[fo].crc = (d.b[at] | (d.b[at + 1] << 8) | (d.b[at + 2] << 16) | (d.b[at + 3] << 24)) >>> 0;
          }
        }
        continue;
      }
      if (t === ID.kCRC) throw _SevenZReader.refused('its folders have two CRC records');
      c.skipData();
    }
    for (const f of si.folders) if (f.crc === undefined) f.crc = null;
  }

  /** One folder record. Coders with other than one output, flags 7-Zip
   *  does not know, more than 64 coders or streams: refused, as 7-Zip does.
   *  A folder not kept (`keepIt` false) allocates nothing: its checks use
   *  the reader's scratch, and what it returns ({ numCoders, main,
   *  numPack }) is that scratch, good until the next folder is read. */
  _readFolder(c, keepIt) {
    const R = _SevenZReader;
    const numCoders = c.num();
    if (numCoders === 0 || numCoders > 64) throw R.refused(`a folder has ${numCoders} coders`);
    const coders = keepIt ? [] : null;
    let numIn = 0;
    for (let i = 0; i < numCoders; i++) {
      const flags = c.byte();
      if (flags & 0xC0) throw R.refused('a coder uses flags 7-Zip does not know');
      const idSize = flags & 0x0F;
      if (idSize > 8) throw R.refused('a coder id is longer than 8 bytes');
      const at = c.p;
      c.skip(idSize);
      // 06F10701: 7zAES (as a number: leading zero bytes do not count).
      if (R.isAes(c.b, at, idSize)) this.hasEncryption = true;
      let nIn = 1;
      if (flags & 0x10) {
        nIn = c.num();
        if (nIn > 64) throw R.refused('a coder has more than 64 inputs');
        if (c.num() !== 1) throw R.refused('a coder has other than one output');
      }
      numIn += nIn;
      if (numIn > 64) throw R.refused('a folder has more than 64 input streams');
      let props = null;
      if (flags & 0x20) {
        const ps = c.num();
        if (coders) props = c.bytes(ps);
        else c.skip(ps);
      }
      if (coders) coders.push({ id: SevenZFolder.hex(c.b.subarray(at, at + idSize)), props: props || new Uint8Array(0), nIn, nOut: 1 });
    }
    let main = 0, numPack = 1;
    const bindPairs = coders ? [] : null, packed = coders ? [] : null;
    if (numCoders === 1 && numIn === 1) {
      if (packed) packed.push(0);
    } else {
      const bonds = numCoders - 1;
      if (numIn < bonds) throw R.refused('a folder has fewer inputs than bonds');
      if (!this._used) this._used = { inUsed: new Uint8Array(64), coderUsed: new Uint8Array(64) };
      const { inUsed, coderUsed } = this._used;
      inUsed.fill(0, 0, numIn);
      coderUsed.fill(0, 0, numCoders);
      for (let i = 0; i < bonds; i++) {
        const a = c.num();
        if (a >= numIn || inUsed[a]) throw R.refused('a folder binds an input twice or one that does not exist');
        inUsed[a] = 1;
        const b = c.num();
        if (b >= numCoders || coderUsed[b]) throw R.refused('a folder binds a coder twice or one that does not exist');
        coderUsed[b] = 1;
        if (bindPairs) bindPairs.push([a, b]);
      }
      numPack = numIn - bonds;
      if (numPack !== 1) {
        for (let i = 0; i < numPack; i++) {
          const k = c.num();
          if (k >= numIn || inUsed[k]) throw R.refused('a folder names a packed stream twice or one that does not exist');
          inUsed[k] = 1;
          if (packed) packed.push(k);
        }
      } else if (packed) {
        for (let i = 0; i < numIn; i++) if (!inUsed[i]) { packed.push(i); break; }
      }
      main = -1;
      for (let i = 0; i < numCoders; i++) if (!coderUsed[i]) { main = i; break; }
      if (main < 0) throw R.refused('a folder has no output');
    }
    if (!coders) {
      const f = this._skipped || (this._skipped = { numCoders: 0, main: 0, numPack: 0 });
      f.numCoders = numCoders; f.main = main; f.numPack = numPack;
      return f;
    }
    return { numCoders, main, numPack, coders, bindPairs, packed, packStart: 0, unpackSizes: null, mainSize: 0, crc: undefined };
  }

  /** A folder record already read and checked (readStreamsInfo), passed
   *  over: its packed stream count. Allocates nothing. */
  _skipFolder(c) {
    const numCoders = c.num();
    let numIn = 0;
    for (let i = 0; i < numCoders; i++) {
      const flags = c.byte();
      c.skip(flags & 0x0F);
      if (flags & 0x10) { numIn += c.num(); c.num(); } else numIn++;
      if (flags & 0x20) c.skip(c.num());
    }
    const bonds = numCoders - 1;
    for (let i = 0; i < bonds; i++) { c.num(); c.num(); }
    const numPack = (numCoders === 1 && numIn === 1) ? 1 : numIn - bonds;
    if (numPack !== 1) for (let i = 0; i < numPack; i++) c.num();
    return numPack;
  }

  /** The coder id at b[at, at + n) is 7zAES (06F10701 as a number). */
  static isAes(b, at, n) {
    let i = at;
    const end = at + n;
    while (i < end - 1 && b[i] === 0) i++;
    return end - i === 4 && b[i] === 0x06 && b[i + 1] === 0xF1 && b[i + 2] === 0x07 && b[i + 3] === 0x01;
  }

  /** Each folder's main unpack size in turn, read again from the sizes
   *  record (a folder keeps two bytes, not its sizes). */
  _mainSizes(si) {
    if (!si._sizesAt) return () => 0;
    const c = new _SevenZCursor(si._sizesAt.b, si._sizesAt.p, si._sizesAt.end);
    let fo = 0;
    return () => {
      let v = 0;
      for (let k = 0; k < si._nc[fo]; k++) {
        const x = c.number();
        if (k === si._main[fo]) v = x;
      }
      fo++;
      return v;
    };
  }

  _readSubStreamsInfo(c, si) {
    const R = _SevenZReader, ID = R.ID;
    const nf = si.numFolders;
    const crcDefined = (i) => si._crc !== null && R.bit(si._crc.defs, i);
    let nusAt = null, total = nf, numDigests = 0;
    let type;
    for (;;) {
      type = c.id();
      if (type === ID.kNumUnpackStream) {
        if (nusAt) throw R.refused('its substream counts are given twice');
        nusAt = si._nusAt = { b: c.b, p: c.p, end: c.end };
        total = 0;
        for (let i = 0; i < nf; i++) {
          const n = c.num();
          total += n;
          if (total > 0xFFFFFFFF) throw R.refused('it declares more substreams than 7-Zip reads');
        }
        continue;
      }
      if (type === ID.kCRC || type === ID.kSize || type === ID.kEnd) break;
      c.skipData();
    }
    // Each folder's substream count in turn, read again.
    const counts = () => {
      if (!nusAt) return () => 1;
      const r = new _SevenZCursor(nusAt.b, nusAt.p, nusAt.end);
      return () => r.num();
    };
    const keep = this.cap;
    const mainOf = this._mainSizes(si);
    const nus = counts();
    if (type === ID.kSize) {
      for (let i = 0; i < nf; i++) {
        const n = nus();
        const folderSize = mainOf();
        if (n === 0) continue;
        let sum = 0;
        for (let j = 1; j < n; j++) {
          const v = c.number();
          if (si.sizes.length < keep) si.sizes.push(v);
          sum = _SevenZReader.add(sum, v);
          if (sum === null) throw R.refused('its substream sizes add up past 2^64');
        }
        if (_SevenZReader.less(folderSize, sum)) throw R.refused('its substream sizes add up to more than their folder');
        if (si.sizes.length < keep) si.sizes.push(_SevenZReader.sub(folderSize, sum));
      }
      type = c.id();
    } else {
      for (let i = 0; i < nf; i++) {
        const n = nus();
        const folderSize = mainOf();
        if (n > 1) throw R.refused('a folder has several substreams and no sizes for them');
        if (n === 1 && si.sizes.length < keep) si.sizes.push(folderSize);
      }
    }
    si.unpackCount = total;
    const nus2 = counts();
    for (let i = 0; i < nf; i++) {
      const n = nus2();
      if (n !== 1 || !crcDefined(i)) numDigests += n;
    }
    let seen = false;
    for (;;) {
      if (type === ID.kEnd) break;
      if (type === ID.kCRC) {
        if (seen) throw R.refused('its substreams have two CRC records');
        seen = true;
        const defs = this._boolVector2(c, numDigests);
        si._ssCrc = { defs, at: c.p, b: c.b, n: numDigests };
        c.skip(4 * R.count(defs, numDigests));
      } else c.skipData();
      type = c.id();
    }
  }

  /** Where the first `want` streams of the main StreamsInfo are, read
   *  again from the records `readStreamsInfo` has checked: the folders
   *  that hold them (coders, bind pairs, every coder's size, the packed
   *  streams' offsets in the archive and sizes) and each stream's folder,
   *  offset in that folder's output, size and CRC (7-Zip's: the folder's
   *  own when the folder holds one stream and has one, else the
   *  substream's). Folders that hold none of them are read through and
   *  not kept: at most `want` folders are kept, whatever the archive
   *  declares. One pass over the folders, under the file list's clock
   *  (`o.deadline`): past it the walk stops and `stop` says so (the files
   *  not reached are 'limit'). Offsets are from the start of the archive
   *  (its signature). { folders: [...], streams: [...], walked, stop? };
   *  a stream past `want` has no entry. */
  _mainLayout(si, want) {
    const R = _SevenZReader;
    const out = { folders: [], streams: [] };
    if (!(want > 0) || !si._foldersAt || !si._sizesAt) return out;
    const cur = (at) => (at ? new _SevenZCursor(at.b, at.p, at.end) : null);
    const fc = cur(si._foldersAt), sc = cur(si._sizesAt), nc = cur(si._nusAt), pc = cur(si._packAt);
    const big = (v) => (typeof v === 'bigint' ? Infinity : v);
    const crcAt = (b, at) => (b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24)) >>> 0;
    const ss = si._ssCrc;
    let digest = 0, defined = 0;          // substream digests read, and how many were defined
    let folderCrcs = 0;                   // folder CRCs defined so far
    let packRead = 0, packOff = 32 + si.dataOffset, packIndex = 0;
    const deadline = this.o.deadline || 0;
    let fo = 0;
    for (; fo < si.numFolders && out.streams.length < want; fo++) {
      // One pass, under the file list's clock: folders that hold no file
      // are walked too.
      if ((fo & 1023) === 1023 && deadline && Date.now() > deadline) {
        out.stop = `its file list's ${si.numFolders.toLocaleString('en-US')} folders took longer than ${Math.round(SevenZRenderer.limits().SEVENZ_HEADER_MS / 1000)} s to walk; stopped at folder ${fo.toLocaleString('en-US')}`;
        break;
      }
      const n = nc ? nc.num() : 1;
      // A folder that holds no file is passed over (it was read and
      // checked once already), nothing kept.
      if (n === 0) {
        const numPack = this._skipFolder(fc);
        for (let k = si._nc[fo]; k > 0; k--) sc.number();
        if (si._crc !== null && R.bit(si._crc.defs, fo)) folderCrcs++;
        packIndex += numPack;
        continue;
      }
      const f = this._readFolder(fc, true);
      const unpackSizes = [];
      for (let k = 0; k < f.numCoders; k++) unpackSizes.push(sc.number());
      const folderCrcDefined = si._crc !== null && R.bit(si._crc.defs, fo);
      let folderCrc = null;
      if (folderCrcDefined) folderCrc = crcAt(si._crc.b, si._crc.at + 4 * folderCrcs++);
      const useOwn = !(n === 1 && folderCrcDefined);
      if (n > 0) {
        while (packRead < packIndex) { packOff += pc.number(); packRead++; }
        const packs = [];
        for (let k = 0; k < f.numPack; k++) {
          const size = pc.number();
          packs.push([packOff, size]);
          packOff += size;
          packRead++;
        }
        const slot = out.folders.length;
        out.folders.push({
          index: fo, coders: f.coders, bindPairs: f.bindPairs, packed: f.packed, packs,
          unpackSizes: unpackSizes.map(big), mainSize: big(unpackSizes[f.main]), crc: folderCrc,
          firstStream: out.streams.length, numStreams: 0,
        });
        let offset = 0;
        for (let j = 0; j < n && out.streams.length < want; j++) {
          const sizeV = si.sizes[out.streams.length];
          const size = big(sizeV === undefined ? 0 : sizeV);
          let crc = useOwn ? null : folderCrc;
          if (useOwn && ss) {
            if (R.bit(ss.defs, digest)) { crc = crcAt(ss.b, ss.at + 4 * defined); defined++; }
            digest++;
          }
          out.streams.push({ folder: slot, offset, size, crc });
          out.folders[slot].numStreams++;
          offset += size;
        }
      }
      packIndex += f.numPack;
    }
    out.walked = fo;
    return out;
  }

  // Sizes are Numbers up to 2^53 - 1 and BigInts above; 7-Zip's sums are
  // 64-bit and checked for overflow (null here).
  static add(a, b) {
    if (typeof a === 'number' && typeof b === 'number' && a + b <= Number.MAX_SAFE_INTEGER) return a + b;
    const s = BigInt(a) + BigInt(b);
    if (s >= (1n << 64n)) return null;
    return s <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(s) : s;
  }
  static less(a, b) {
    if (typeof a === 'number' && typeof b === 'number') return a < b;
    return BigInt(a) < BigInt(b);
  }
  static sub(a, b) {
    if (typeof a === 'number' && typeof b === 'number') return a - b;
    const s = BigInt(a) - BigInt(b);
    return s <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(s) : s;
  }

  // ── The header ─────────────────────────────────────────────────────────
  // kHeader has been read. Records in 7-Zip's order, each optional:
  // ArchiveProperties, AdditionalStreamsInfo, MainStreamsInfo, FilesInfo,
  // then kEnd (anything else there: 7-Zip opens the archive and warns).
  readHeader(c) {
    const R = _SevenZReader, ID = R.ID;
    let type = c.id();
    if (type === ID.kArchiveProperties) {
      for (;;) {
        if (c.id() === ID.kEnd) break;
        c.skipData();
      }
      type = c.id();
    }
    let dataVector = [];
    if (type === ID.kAdditionalStreamsInfo) {
      dataVector = this._readAdditional(c);
      type = c.id();
    }
    let si = null;
    if (type === ID.kMainStreamsInfo) {
      si = this.readStreamsInfo(c, dataVector, 0);
      // Where each kept stream's bytes are: what the members are read from.
      this.layout = this._mainLayout(si, Math.min(si.unpackCount, this.cap));
      type = c.id();
    }
    if (type === ID.kFilesInfo) {
      this._readFilesInfo(c, dataVector, si);
      type = c.id();
    }
    // Something other than the end marker: 7-Zip warns of a feature it
    // does not know and lists what it read. Bytes after the list: a
    // header error.
    if (c.rem() !== 0) this.warning('its file list goes on past its end');
    void type;
  }

  _readAdditional(c) {
    const si = this.readStreamsInfo(c, null, _SevenZReader.KEEP_FOLDERS);
    const out = [];
    for (let i = 0; i < si.numFolders; i++) {
      const r = this.o.decode(si, i);
      if (r.stop) {
        const why = `an additional stream of its file list did not decode (${r.why})`;
        throw (r.stop === 'corrupt' || r.stop === 'truncated') ? _SevenZReader.refused(why) : _SevenZReader.unread(why);
      }
      if (r.warn) this.warning(r.warn);
      out.push(r.bytes);
    }
    return out;
  }

  _readFilesInfo(c, dataVector, si) {
    const R = _SevenZReader, ID = R.ID;
    const numFiles = c.num();
    this.numFiles = numFiles;
    const cap = Math.min(numFiles, this.cap);
    if (cap < numFiles) this.capped = true;
    let names = null;                 // first `cap` names
    let es = undefined, numEmpty = 0, ef = undefined;
    let mtime = null;                 // { defs, cur }
    // 7-Zip stops at a record it cannot read. So does the list, but the
    // records after it are still looked through for names, so that a list
    // refused for a bad bit vector still names its files (said damaged).
    let stop = null;
    const record = (t, rc) => {
      switch (typeof t === 'number' && t <= 0x40000000 ? t : -1) {
        case ID.kName: {
          const nc = this._switch(rc, dataVector);
          names = this._readNames(nc, numFiles, cap);
          this._unswitch(nc, rc);
          break;
        }
        case ID.kWinAttrib: {
          const defs = this._boolVector2(rc, numFiles);
          const vc = this._switch(rc, dataVector);
          vc.skip(4 * R.count(defs, numFiles));
          this._unswitch(vc, rc);
          break;
        }
        case ID.kEmptyStream:
          es = this._boolVector(rc, numFiles);
          numEmpty = R.count(es, numFiles);
          ef = undefined;
          break;
        case ID.kEmptyFile: ef = this._boolVector(rc, numEmpty); break;
        case ID.kAnti: this._boolVector(rc, numEmpty); break;
        case ID.kStartPos: case ID.kCTime: case ID.kATime: case ID.kMTime: {
          const defs = this._boolVector2(rc, numFiles);
          const vc = this._switch(rc, dataVector);
          const at = vc.p;
          vc.skip(8 * R.count(defs, numFiles));
          if (t === ID.kMTime) mtime = { defs, b: vc.b, at };
          this._unswitch(vc, rc);
          break;
        }
        case ID.kDummy:
          while (rc.rem()) if (rc.byte() !== 0) this.warning('its padding record holds data');
          break;
        default:
          // A property 7-Zip does not know: skipped (it says so as a warning).
          rc.p = rc.end;
      }
      if (rc.rem() !== 0) throw R.refused(`a file property record (0x${t.toString(16)}) holds more than its values`);
    };
    try {
      for (;;) {
        const t = c.id();
        if (t === ID.kEnd) break;
        const size = c.number();
        if (typeof size !== 'number' || size > c.rem()) throw R.refused(`a file property record (0x${t.toString(16)}) runs past the end of the file list`);
        const rc = new _SevenZCursor(c.b, c.p, c.p + size);
        c.p += size;
        if (stop && t !== ID.kName) continue;
        try { record(t, rc); } catch (e) {
          if (!(e instanceof _SevenZError) || stop) throw e;
          stop = e;
        }
      }
    } catch (e) { throw stop || e; }
    if (stop) throw stop;
    const unpackCount = si ? si.unpackCount : 0;
    if (numFiles - numEmpty !== unpackCount) {
      throw R.refused(`${numFiles - numEmpty} of its files have data, but it describes ${unpackCount} streams`);
    }
    // The entries: an empty stream is a directory unless it is an empty
    // file; a stream with data is a file, whatever its attributes say.
    const files = new Array(cap);
    let sizeIndex = 0, emptyIndex = 0, mtIndex = 0;
    for (let i = 0; i < cap; i++) {
      const empty = es !== undefined && i < numFiles && R.bit(es, i);
      const f = { path: names && i < names.length ? names[i].replace(/\\/g, '/') : '', size: 0, mtime: null, isDir: false, isEmpty: empty };
      if (!names || i >= names.length) f.noName = true;
      if (!empty) {
        const v = si && sizeIndex < si.sizes.length ? si.sizes[sizeIndex] : 0;
        f.size = typeof v === 'bigint' ? Number(v) : v;
        if (si) f.stream = sizeIndex;
        sizeIndex++;
      } else {
        f.isDir = !(ef !== undefined && emptyIndex < numEmpty && R.bit(ef, emptyIndex));
        emptyIndex++;
      }
      if (mtime && R.bit(mtime.defs, i)) {
        const at = mtime.at + 8 * mtIndex++;
        const b = mtime.b;
        const lo = (b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24)) >>> 0;
        const hi = (b[at + 4] | (b[at + 5] << 8) | (b[at + 6] << 16) | (b[at + 7] << 24)) >>> 0;
        // FILETIME: 100-ns intervals since 1601-01-01 UTC.
        const unixMs = (lo + hi * 0x100000000) / 10000 - 11644473600000;
        if (unixMs > 0 && unixMs < 4102444800000) { // 1970 – 2100
          const d = new Date(unixMs);
          if (!isNaN(d.getTime())) f.mtime = d;
        }
      }
      files[i] = f;
    }
    this._files = files;
  }

  /** numFiles UTF-16LE names, each ended by a 0 unit, filling the stream
   *  (7-Zip: a name without its end is an error, bytes after the last one
   *  a header error). The first `cap` are kept. */
  _readNames(c, numFiles, cap) {
    const b = c.b, end = c.end;
    // Kept as read: a list that stops lists the names before the stop.
    const names = this._names = [];
    let pos = c.p;
    for (let i = 0; i < numFiles; i++) {
      const lim = pos + 2 * (((end - pos) >> 1));
      let q = pos;
      while (q < lim && (b[q] | b[q + 1]) !== 0) q += 2;
      if (q >= lim) throw _SevenZReader.refused(`its file names stop after ${i} of its ${numFiles} files`);
      if (i < cap) names.push(_SevenZReader.utf16(b, pos, q));
      pos = q + 2;
    }
    if (pos !== end) this.warning('its file names are followed by bytes no file uses');
    c.p = end;
    return names;
  }

  static utf16(b, from, to) {
    let s = '';
    const units = [];
    for (let i = from; i < to; i += 2) {
      units.push(b[i] | (b[i + 1] << 8));
      if (units.length === 4096) { s += String.fromCharCode.apply(null, units); units.length = 0; }
    }
    if (units.length) s += String.fromCharCode.apply(null, units);
    return s;
  }
}

const POPCOUNT8 = (() => {
  const t = new Uint8Array(256);
  for (let i = 1; i < 256; i++) t[i] = (i & 1) + t[i >> 1];
  return t;
})();
