'use strict';
// ════════════════════════════════════════════════════════════════════════════
// ole-cfb-parser.js — OLE Compound File Binary (CFB) parser
// Used by: DocBinaryRenderer (.doc), MsgRenderer (.msg), MsiRenderer (.msi)
// No external dependencies.
// ════════════════════════════════════════════════════════════════════════════
class OleCfbParser {
  constructor(buffer) {
    const ab = buffer instanceof ArrayBuffer
      ? buffer
      : buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength);
    this.buf = new Uint8Array(ab);
    this.dv = new DataView(ab);
    this.streams = new Map();
    this.storageClsids = new Map(); // storage path (lower case) → CLSID
    this.streamMeta = new Map(); // Metadata-only: {size, start, isMini} without loading content
    // What could not be read as declared: streams whose sector chain ends
    // (or runs past the end of the file) before their size, and FAT sectors
    // the file does not have. `damageText()` says it in a sentence.
    this.short = [];
    this.fatMissing = 0;
  }

  // The damage this parse met, as one sentence, or '' when there was none.
  damageText() {
    const bits = [];
    if (this.fatMissing) bits.push(this.fatMissing + ' sector' + (this.fatMissing === 1 ? '' : 's') + ' of its allocation table ' + (this.fatMissing === 1 ? 'is' : 'are') + ' missing');
    if (this.short.length) {
      const names = this.short.slice(0, 3).map(s => '`' + String(s).replace(/[`\x00-\x1f]/g, '') + '`').join(', ');
      bits.push(this.short.length + ' stream' + (this.short.length === 1 ? ' is' : 's are') + ' cut short (' + names + (this.short.length > 3 ? ' and ' + (this.short.length - 3) + ' more' : '') + ')');
    }
    return bits.join('; ');
  }

  /**
   * Note on findings `f` that a compound file (.doc, .xls, .ppt, .msg,
   * .msi) could not be read, or was read only in part, and recover what is
   * cheap to recover. `err` is what `parse()` threw (null when it parsed);
   * `parser` the parser when it parsed. With no directory to find it by, a
   * VBA project is carved from the bytes (`VbaProject.carve`): Office does
   * not run it from a file it cannot open, but it is what the document was
   * made to carry. Returns the carved modules, if any.
   */
  static noteDamage(f, bytes, err, parser, what) {
    const label = what || 'the compound-file (OLE) structure';
    if (err) {
      const msg = (err && err.message) ? err.message : String(err);
      if (typeof analysisIncomplete === 'function') analysisIncomplete(f, label + ' could not be read', msg, 'medium');
      if (typeof VbaProject !== 'undefined' && VbaProject.carve && bytes) {
        const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        const mods = VbaProject.carve(u8);
        if (mods.length) {
          f.modules = mods;
          f.hasMacros = true;
          escalateRisk(f, 'medium');
          if (!Array.isArray(f.autoExec)) f.autoExec = [];
          for (const m of mods) {
            const pats = (typeof autoExecPatterns === 'function') ? autoExecPatterns(m.source) : [];
            if (pats.length) { f.autoExec.push({ module: m.name, patterns: pats }); escalateRisk(f, 'high'); }
          }
          pushIOC(f, {
            type: IOC.PATTERN,
            value: 'VBA macro source carved from a damaged compound file: ' + mods.length + ' module' + (mods.length === 1 ? '' : 's') + ' (' + mods.slice(0, 5).map(m => m.name).join(', ') + ')',
            severity: 'medium', bucket: 'externalRefs',
          });
        }
        return mods;
      }
      return [];
    }
    const text = parser && parser.damageText ? parser.damageText() : '';
    // Property sets (summary information) are metadata: a cut-short one
    // loses no content.
    const contentLost = !!(parser && (parser.fatMissing
      || parser.short.some(s => !/^\x05/.test(String(s).split('/').pop()))));
    if (text && typeof analysisIncomplete === 'function') analysisIncomplete(f, label + ' is damaged', text, contentLost ? 'medium' : 'info');
    return [];
  }

  parse() {
    const M = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    for (let i = 0; i < 8; i++) if (this.buf[i] !== M[i]) throw new Error('Not an OLE Compound File');
    this._ss = 1 << this.dv.getUint16(0x1E, true);
    this._ms = 1 << this.dv.getUint16(0x20, true);
    this._cut = this.dv.getUint32(0x38, true);
    this._fat = this._buildFAT(this.dv.getUint32(0x2C, true));
    this._mfat = this._buildMFAT(this.dv.getUint32(0x3C, true), this.dv.getUint32(0x40, true));
    this._dir = this._readDir(this.dv.getUint32(0x30, true));
    if (!this._dir.length) throw new Error('OLE: empty directory');
    const root = this._dir[0];
    // The first entry is the root storage: without it the tree of streams
    // (and the mini stream the small ones live in) cannot be found.
    if (!root || root.type !== 5) throw new Error('OLE: the root entry is damaged');
    this.rootClsid = root.clsid || '';
    this._cut = this._cutoff(root);
    this._mini = this._chain(root.start, root.size, false);
    if (this._lastShort) this.short.push(root.name || 'Root Entry');
    if (root.child < 0xFFFFFFF0) this._walk(root.child, '', 0);
    return this;
  }

  /**
   * Lightweight parse that only extracts stream metadata (name, size) without
   * loading stream content into memory. Used by MsiRenderer for large files.
   * Populates this.streamMeta instead of this.streams.
   */
  parseMetadataOnly() {
    const M = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    for (let i = 0; i < 8; i++) if (this.buf[i] !== M[i]) throw new Error('Not an OLE Compound File');
    this._ss = 1 << this.dv.getUint16(0x1E, true);
    this._ms = 1 << this.dv.getUint16(0x20, true);
    this._cut = this.dv.getUint32(0x38, true);
    this._fat = this._buildFAT(this.dv.getUint32(0x2C, true));
    this._mfat = this._buildMFAT(this.dv.getUint32(0x3C, true), this.dv.getUint32(0x40, true));
    this._dir = this._readDir(this.dv.getUint32(0x30, true));
    if (!this._dir.length) throw new Error('OLE: empty directory');
    const root = this._dir[0];
    this.rootClsid = root.clsid || '';
    this._cut = this._cutoff(root);
    // Store root info for potential mini-stream loading later
    this._rootStart = root.start;
    this._rootSize = root.size;
    // Walk directory but only collect metadata
    if (root.child < 0xFFFFFFF0) this._walkMetaOnly(root.child, '', 0);
    return this;
  }

  /**
   * Load a specific stream by name (on-demand loading for metadata-only parse).
   * @param {string} name - Stream name (lowercase)
   * @returns {Uint8Array|null} - Stream content or null if not found
   */
  getStream(name) {
    // If already loaded via full parse, return from cache
    if (this.streams.has(name)) return this.streams.get(name);
    // If metadata-only parse, load on demand
    const meta = this.streamMeta.get(name);
    if (!meta) return null;
    // Ensure mini-stream is loaded if needed
    if (meta.isMini && !this._mini) {
      this._mini = this._chain(this._rootStart, this._rootSize, false);
    }
    const data = this._chain(meta.start, meta.size, meta.isMini);
    if (this._lastShort && this.short.length < 1000) this.short.push(name);
    this.streams.set(name, data); // Cache for future access
    return data;
  }

  /**
   * The first `n` bytes of a stream, without loading the rest of it
   * (metadata-only parse). Used to sniff a stream that may be large.
   * @returns {Uint8Array|null}
   */
  peekStream(name, n) {
    if (this.streams.has(name)) return this.streams.get(name).subarray(0, n);
    const meta = this.streamMeta.get(name);
    if (!meta) return null;
    if (meta.isMini || meta.size <= this._ss) return this.getStream(name).subarray(0, n);
    if (meta.start >= 0xFFFFFFF0) return new Uint8Array(0);
    const off = this._so(meta.start);
    return this.buf.slice(off, off + Math.min(n, this._ss, meta.size));
  }

  // The directory is a red-black tree; a hostile file can point siblings
  // and children back at one another, so each entry is visited once
  // (three links per entry would otherwise be 3^64 visits within the
  // depth limit).
  _walk(idx, prefix, depth, seen = new Set()) {
    if (depth > 64 || idx >= 0xFFFFFFF0 || idx >= this._dir.length || seen.has(idx)) return;
    seen.add(idx);
    const e = this._dir[idx]; if (!e || e.type === 0) return;
    const path = prefix ? prefix + '/' + e.name : e.name;
    if (e.type === 2) {
      const isMini = e.size > 0 && e.size < this._cut && e.start < 0xFFFFFFF0;
      let data = this._chain(e.start, e.size, isMini);
      // Short where a cutoff other than MS-CFB's 4,096 put it: read it
      // from the other store before calling it short.
      if (this._lastShort && this._cutUnsure && e.size > 0 && e.size < 4096 * 16) {
        const other = this._chain(e.start, e.size, !isMini);
        if (!this._lastShort) data = other; else this._lastShort = true;
      }
      this.streams.set(path.toLowerCase(), data);
      if (this._lastShort && this.short.length < 1000) this.short.push(path);
    } else if (e.type === 1 && e.clsid) {
      this.storageClsids.set(path.toLowerCase(), e.clsid);
    }
    if (e.type !== 2 && e.child < 0xFFFFFFF0) this._walk(e.child, e.type === 5 ? '' : path, depth + 1, seen);
    if (e.lsib < 0xFFFFFFF0) this._walk(e.lsib, prefix, depth + 1, seen);
    if (e.rsib < 0xFFFFFFF0) this._walk(e.rsib, prefix, depth + 1, seen);
  }

  _walkMetaOnly(idx, prefix, depth, seen = new Set()) {
    if (depth > 64 || idx >= 0xFFFFFFF0 || idx >= this._dir.length || seen.has(idx)) return;
    seen.add(idx);
    const e = this._dir[idx]; if (!e || e.type === 0) return;
    const path = prefix ? prefix + '/' + e.name : e.name;
    if (e.type === 2) {
      const isMini = e.size > 0 && e.size < this._cut && e.start < 0xFFFFFFF0;
      // Store only metadata, don't load content
      this.streamMeta.set(path.toLowerCase(), { size: e.size, start: e.start, isMini });
    }
    if (e.type !== 2 && e.child < 0xFFFFFFF0) this._walkMetaOnly(e.child, e.type === 5 ? '' : path, depth + 1, seen);
    if (e.lsib < 0xFFFFFFF0) this._walkMetaOnly(e.lsib, prefix, depth + 1, seen);
    if (e.rsib < 0xFFFFFFF0) this._walkMetaOnly(e.rsib, prefix, depth + 1, seen);
  }

  // The mini-stream cutoff. MS-CFB fixes it at 4,096 bytes; a header that
  // says otherwise is damaged or forged. With no mini stream (an empty
  // root entry or no mini FAT) every stream is in regular sectors.
  _cutoff(root) {
    const h = this.dv.getUint32(0x38, true);
    this._cutUnsure = h !== 4096;
    if (h === 4096) return h;
    const mini = root && root.size > 0 && root.start < 0xFFFFFFF0 && this._mfat && this._mfat.length > 0;
    return mini ? 4096 : 0;
  }

  // MS-CFB spec: for sector size > 512, header occupies first full sector
  _so(sec) { return this._ss > 512 ? (sec + 1) * this._ss : 512 + sec * this._ss; }

  _buildFAT(n) {
    const fat = []; let done = 0;
    const bufLen = this.buf.length;
    const declared = n;
    const addSec = s => {
      if (s >= 0xFFFFFFF0) return;
      const off = this._so(s);
      // Past the count the header gives, only sectors that are there.
      if (done >= declared && off + this._ss > bufLen) { done = n; return; }
      // A FAT sector past the end of the file: its chains are lost. Its
      // slots stay, as free sectors, so later sectors keep their numbers.
      if (off + this._ss > bufLen) {
        this.fatMissing++;
        for (let i = 0; i < this._ss / 4; i++) fat.push(0xFFFFFFFF);
        done++;
        return;
      }
      for (let i = 0; i < this._ss / 4 && off + i * 4 + 4 <= bufLen; i++) fat.push(this.dv.getUint32(off + i * 4, true));
      done++;
    };
    // The header's count of FAT sectors (`n`) may disagree with the DIFAT
    // it lists: the DIFAT is read to its end (a free or end marker), no
    // further than a file this size could need.
    const most = Math.max(n, Math.ceil(bufLen / this._ss / (this._ss / 4)) + 1);
    n = most;
    for (let i = 0; i < 109 && done < n && 0x4C + i * 4 + 4 <= bufLen; i++) { const s = this.dv.getUint32(0x4C + i * 4, true); if (s >= 0xFFFFFFF0) break; addSec(s); }
    if (0x48 > bufLen) return fat;
    let dif = this.dv.getUint32(0x44, true);
    const visitedDif = new Set(); // Cycle detection for DIFAT chain
    while (dif < 0xFFFFFFF0 && done < n) {
      if (visitedDif.has(dif)) break; // Prevent infinite loop on DIFAT cycle
      visitedDif.add(dif);
      const off = this._so(dif);
      if (off + this._ss > bufLen) break; // Bounds check
      for (let i = 0; i < this._ss / 4 - 1 && done < n; i++) { const s = this.dv.getUint32(off + i * 4, true); if (s >= 0xFFFFFFF0) break; addSec(s); }
      dif = this.dv.getUint32(off + this._ss - 4, true);
    }
    return fat;
  }

  _buildMFAT(first, n) {
    const mf = []; let s = first;
    const bufLen = this.buf.length;
    const visited = new Set(); // Cycle detection
    while (s < 0xFFFFFFF0 && n-- > 0) {
      if (visited.has(s)) break; // Prevent infinite loop on mini-FAT cycle
      visited.add(s);
      const off = this._so(s);
      if (off + this._ss > bufLen) break; // Bounds check
      for (let i = 0; i < this._ss / 4 && off + i * 4 + 4 <= bufLen; i++) mf.push(this.dv.getUint32(off + i * 4, true));
      s = this._fat[s] ?? 0xFFFFFFFE;
    }
    return mf;
  }

  _chain(start, size, mini) {
    this._lastShort = false;
    if (size === 0) return new Uint8Array(0);
    if (start >= 0xFFFFFFF0) { this._lastShort = true; return new Uint8Array(0); }
    // A stream cannot hold more than the file: a directory entry claiming
    // 4 GB gets what the file has.
    size = Math.min(size < 0 ? 0 : size, this.buf.length);
    const res = new Uint8Array(size);
    const sz = mini ? this._ms : this._ss;
    const fat = mini ? this._mfat : this._fat;
    let sec = start, pos = 0, got = 0;
    const visited = new Set(); // Cycle detection
    while (sec < 0xFFFFFFF0 && pos < size) {
      if (visited.has(sec)) break; // Prevent infinite loop on FAT cycle
      visited.add(sec);
      const take = Math.min(sz, size - pos);
      let part;
      if (mini) { const off = sec * this._ms; part = this._mini ? this._mini.slice(off, off + take) : new Uint8Array(0); }
      else { const off = this._so(sec); part = this.buf.slice(off, off + take); }
      res.set(part, pos);
      got += part.length;
      pos += take; sec = fat[sec] ?? 0xFFFFFFFE;
    }
    // Fewer bytes than the directory says: the chain broke off or ran past
    // the end of the file. The rest of `res` is zeros.
    this._lastShort = got < size;
    return res;
  }

  // Directory-entry CLSID as an upper-case GUID string ('' when all zero).
  _clsid(off) {
    const d = this.dv, h = (n, w) => n.toString(16).padStart(w, '0');
    if (off + 16 > this.buf.length) return '';
    let zero = true;
    for (let i = 0; i < 16; i++) if (this.buf[off + i]) { zero = false; break; }
    if (zero) return '';
    let tail = '';
    for (let i = 8; i < 16; i++) tail += h(this.buf[off + i], 2);
    return (h(d.getUint32(off, true), 8) + '-' + h(d.getUint16(off + 4, true), 4) + '-' +
      h(d.getUint16(off + 6, true), 4) + '-' + tail.slice(0, 4) + '-' + tail.slice(4)).toUpperCase();
  }

  _readDir(first) {
    const dir = []; let sec = first;
    const bufLen = this.buf.length;
    const visited = new Set(); // Cycle detection
    while (sec < 0xFFFFFFF0) {
      if (visited.has(sec)) break; // Prevent infinite loop on FAT cycle
      visited.add(sec);
      const off = this._so(sec);
      if (off + this._ss > bufLen) break; // Bounds check
      for (let i = 0; i < this._ss / 128; i++) {
        const b = off + i * 128;
        if (b + 128 > bufLen) break; // Entry bounds check
        const nl = this.dv.getUint16(b + 64, true);
        if (!nl || nl > 64) {
          dir.push({ type: 0, name: '', start: 0, size: 0, child: 0xFFFFFFFF, lsib: 0xFFFFFFFF, rsib: 0xFFFFFFFF });
          continue;
        }
        let name = '';
        for (let j = 0; j < (nl - 2) / 2 && b + j * 2 + 2 <= bufLen; j++) name += String.fromCharCode(this.dv.getUint16(b + j * 2, true));
        dir.push({
          name, type: this.buf[b + 66],
          lsib: this.dv.getUint32(b + 68, true),
          rsib: this.dv.getUint32(b + 72, true),
          child: this.dv.getUint32(b + 76, true),
          start: this.dv.getUint32(b + 116, true),
          size: this.dv.getUint32(b + 120, true),
          clsid: this._clsid(b + 80),
        });
      }
      sec = this._fat[sec] ?? 0xFFFFFFFE;
    }
    return dir;
  }
}
