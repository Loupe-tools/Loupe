'use strict';
// ════════════════════════════════════════════════════════════════════════════
// inner-files.js — the files a container holds, as a list anyone can read.
//
// A renderer whose format holds other files (an archive, an email with
// attachments, a dropped folder) lists them on its findings:
//
//   findings._innerFiles = [ InnerFiles.entry(path, size, read), … ]
//
//   path   the member's path inside the container, unique within it. For
//          an archive shown with ArchiveTree it is the tree row's path.
//   size   its size in bytes once extracted (0 when unknown).
//   read   () => bytes | null, or a Promise of them. Extracts the member.
//          Null means it cannot be read: its data is damaged. A read that
//          stops for another reason throws (or rejects with)
//          `InnerFiles.stop(why, message)`: an Error whose `innerWhy` is a
//          key of `InnerFiles.WHY` ('unsupported', 'encrypted', 'limit',
//          'unpacktime', 'budget', 'unreadable'), which the member's row
//          then says. That is the one way a read gives its reason.
//
// An entry may also carry `name`, the file name to analyse it under when
// that is not the last part of `path` (two attachments with one name),
// `skip`, a reason not to analyse it (`InnerFiles.skipped`), and `owner`,
// the reader it comes out of: while the contents scan analyses a member
// (and what is inside it), the member is on `InnerFiles.active`, so a
// reader can tell that its state is still needed (`InnerFiles.holding`).
//
// List every member the view shows as a file, including the ones that
// cannot be read (`InnerFiles.unreadable`): their rows then say "not
// analysed" instead of showing nothing. A member the container's own
// analysis already reads as part of the whole (a JAR's classes, an MSI's
// tables) is left out.
//
// The contents scan (`src/app/app-inner-scan.js`) reads the list, analyses
// each member and shows its verdict next to it. The list is the only thing
// the scan knows about a container, so a format gets scanned by filling it
// in from `analyzeForSecurity`.
//
// No DOM. Depends on constants.js (PARSER_LIMITS).
// ════════════════════════════════════════════════════════════════════════════

const InnerFiles = {

  // Why a listed file was not analysed, as its row and its report node
  // say. `skipped(path, size, why)` takes one of these keys.
  WHY: Object.freeze({
    size: 'Too large to analyse here. Open it to analyse it.',
    unreadable: 'Could not be read: its data is damaged or would not unpack.',
    unsupported: 'In a form Loupe does not unpack: a compression method, or an attachment it does not extract.',
    encrypted: 'Encrypted: Loupe cannot read it without the password.',
    // A member stored in the clear in an archive whose other members are
    // encrypted: the archive is not unpacked at all.
    inencrypted: 'Not encrypted itself, but in an encrypted archive Loupe could not open: it unpacks no file of one.',
    empty: 'Empty file.',
    limit: 'Not reached: a limit on what Loupe reads here was spent first (the contents scan\'s, or what Loupe unpacks from the opened file; the container says which). Open it to analyse it.',
    depth: 'Nested too deep to analyse here, or the same bytes as a file it is inside. Open it to analyse it.',
    error: 'Analysis failed. Open it to see why.',
    time: 'Its analysis took longer than the contents scan allows for one file and was stopped. Open it to analyse it.',
    payload: 'The program this package installs: not analysed file by file here. Open it to analyse it.',
    // A container's read stopped before this file (InnerFiles.stop).
    unpacktime: 'Not unpacked: reading it out of its container took longer than Loupe allows, and was stopped.',
    // The decode budget ran out before it, or (refused before anything is
    // decoded) reaching and reading it would take more than is left.
    budget: 'Not unpacked: the decode budget (how much Loupe unpacks for one opened file and everything in it) ran out before it, or has less left than reaching and reading it would take.',
  }),

  entry(path, size, read) {
    return {
      path: String(path || ''),
      size: Number.isFinite(size) && size > 0 ? Math.floor(size) : 0,
      read: typeof read === 'function' ? read : () => null,
    };
  },

  // What a `read()` throws when the member does not come out for a reason
  // other than damage: `why` a key of `WHY`, `message` the detail.
  stop(why, message) {
    const e = new Error(String(message || why || 'not read'));
    e.innerWhy = InnerFiles.WHY[why] ? why : 'error';
    return e;
  },

  // The members the contents scan is analysing now, outermost first: one
  // is entered when its bytes have come out and left when its analysis,
  // and the scan of what it holds, is done. Scans run depth first, so a
  // read made meanwhile is of a file inside these.
  active: [],

  enter(entry) {
    if (entry) InnerFiles.active.push(entry);
  },

  leave(entry) {
    const i = InnerFiles.active.lastIndexOf(entry);
    if (i >= 0) InnerFiles.active.splice(i, 1);
  },

  // The readers (`owner`) of the innermost `n` members being analysed: the
  // containers a read made now is inside of, nearest first.
  owners(n) {
    const a = InnerFiles.active;
    const out = [];
    for (let i = a.length - 1; i >= 0 && i >= a.length - n; i--) if (a[i] && a[i].owner) out.push(a[i].owner);
    return out;
  },

  // One of the innermost `n` members being analysed comes out of `owner`.
  holding(owner, n) {
    return !!owner && InnerFiles.owners(n).includes(owner);
  },

  // A member that is listed but cannot be extracted: its data is damaged.
  // One that is encrypted, or packed with a method Loupe does not unpack, is
  // `skipped(path, size, 'encrypted' | 'unsupported')`: the container's
  // analysis is then noted as incomplete without being rated for it.
  unreadable(path, size) {
    return InnerFiles.entry(path, size, () => null);
  },

  // A member listed but deliberately not analysed on its own; `why` is a
  // key of `InnerFiles.WHY` (`payload`: the program an installer installs).
  skipped(path, size, why) {
    const e = InnerFiles.entry(path, size, () => null);
    e.skip = String(why || '');
    return e;
  },

  // `name`, then `name (2)`, `name (3)` … for repeats: paths that are
  // unique within a container whose members share names. A number that
  // is already a name in the list, or already given, is passed over, so a
  // file named `a (2)` keeps its name and a repeat of `a` becomes `a (3)`.
  // Linear: each name passed over is passed over once.
  uniquePaths(names) {
    const list = (names || []).map((raw) => String(raw || 'file'));
    const taken = new Set(list);
    const used = new Set();
    const next = new Map();
    return list.map((name) => {
      if (!used.has(name)) { used.add(name); return name; }
      let n = next.get(name) || 2;
      let p = name + ' (' + n + ')';
      while (taken.has(p) || used.has(p)) p = name + ' (' + (++n) + ')';
      next.set(name, n + 1);
      used.add(p);
      return p;
    });
  },

  // The members of a JSZip archive, by the paths JSZip gives them (the
  // paths ArchiveTree shows). `skip(path)` leaves a member out. A member
  // whose declared ratio is past MAX_RATIO is left out, as it is from the
  // listing; at most MAX_ENTRIES are listed. `opts.codeFirst` orders the
  // list with `InnerFiles.codeFirst` before it is cut.
  fromZip(zip, skip, opts) {
    let out = [];
    if (!zip || typeof zip.forEach !== 'function') return out;
    // What members inflate to is charged to the load's archive budget
    // (decoded bytes), the one in force when the archive was listed.
    const agg = (typeof window !== 'undefined' && window.app) ? window.app._archiveBudget || null : null;
    const L = (typeof PARSER_LIMITS !== 'undefined') ? PARSER_LIMITS : {};
    const maxEntries = L.MAX_ENTRIES || 10000;
    const maxRatio = L.MAX_RATIO || 100;
    const all = !!(opts && opts.codeFirst);
    zip.forEach((path, entry) => {
      if (entry.dir || (!all && out.length >= maxEntries)) return;
      if (skip && skip(path)) return;
      const uncomp = entry._data ? (entry._data.uncompressedSize || 0) : 0;
      const comp = entry._data ? (entry._data.compressedSize || 0) : 0;
      if (comp > 0 && uncomp / comp > maxRatio) return;
      out.push(InnerFiles.entry(path, uncomp, () => InnerFiles.readZipEntry(entry, 0, agg)));
    });
    if (all) out = InnerFiles.codeFirst(out).slice(0, maxEntries);
    return out;
  },

  // A package's members in the order the contents scan should reach them
  // when it cannot reach all (INNER_MAX_FILES): what runs first (scripts,
  // pages, binaries), then other text and data, then images, fonts and
  // media. Stable within each group. The order only decides what is
  // analysed before a limit; each file is still analysed by its bytes.
  // `isCode(entry)`: the container knows an entry is code whatever its
  // name says (a script it extracted).
  codeFirst(list, isCode) {
    const CODE = /^(?:js|mjs|cjs|jsm|ts|html?|xhtml|xul|wasm|dll|exe|sys|node|so|dylib|ps1|psm1|bat|cmd|vbs|wsf|hta|sh|py|jar)$/;
    const MEDIA = /^(?:png|jpe?g|gif|webp|ico|bmp|avif|tiff?|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav|flac|m4a)$/;
    const ext = (p) => {
      const s = String(p || '').replace(/^.*[\\/]/, '');
      if (typeof FileFormat !== 'undefined' && FileFormat.ext) return FileFormat.ext(s);
      const m = /\.([A-Za-z0-9]+)$/.exec(s);
      return m ? m[1].toLowerCase() : '';
    };
    const rank = (e) => { if (isCode && isCode(e)) return 0; const x = ext(e.path); return CODE.test(x) ? 0 : MEDIA.test(x) ? 2 : 1; };
    return (list || []).map((e, i) => [rank(e), i, e]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(t => t[2]);
  },

  // The largest member the contents scan will extract.
  maxBytes() {
    return (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.INNER_MAX_FILE_BYTES) || 32 * 1024 * 1024;
  },

  // Inflate one JSZip entry, giving up once the output passes `cap`.
  // A header can declare any size it likes, so the declared size is not
  // trusted: the stream is paused the moment the real output is too big.
  // Resolves null when it is, or when the entry cannot be read. With an
  // ArchiveBudget, what it inflates is charged as decoded bytes; once
  // they are spent it rejects with `stop('limit')`.
  readZipEntry(entry, cap, budget) {
    const limit = cap || InnerFiles.maxBytes();
    const agg = budget && typeof budget.decoded === 'function' ? budget : null;
    if (agg && agg.bytesLeft <= 0) return Promise.reject(InnerFiles.stop('limit', agg.decodedReason));
    return new Promise((resolve, reject) => {
      if (!entry || entry.dir || typeof entry.internalStream !== 'function') { resolve(null); return; }
      const chunks = [];
      let total = 0;
      let done = false;
      const finish = (val) => { if (!done) { done = true; resolve(val); } };
      let stream;
      try { stream = entry.internalStream('uint8array'); }
      catch (_) { finish(null); return; }
      stream.on('data', (chunk) => {
        if (done) return;
        if (agg && !agg.decoded(chunk.length)) {
          try { stream.pause(); } catch (_) { /* already stopped */ }
          done = true;
          reject(InnerFiles.stop('limit', agg.decodedReason));
          return;
        }
        total += chunk.length;
        if (total > limit) {
          try { stream.pause(); } catch (_) { /* already stopped */ }
          finish(null);
          return;
        }
        chunks.push(chunk);
      });
      stream.on('error', () => finish(null));
      stream.on('end', () => {
        if (done) return;
        const out = new Uint8Array(total);
        let p = 0;
        for (const c of chunks) { out.set(c, p); p += c.length; }
        finish(out);
      });
      try { stream.resume(); } catch (_) { finish(null); }
    });
  },
};

if (typeof window !== 'undefined') window.InnerFiles = InnerFiles;
