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
//          Null means it cannot be read (encrypted, unsupported method).
//
// An entry may also carry `name`, the file name to analyse it under when
// that is not the last part of `path` (two attachments with one name),
// and `skip`, a reason not to analyse it (`InnerFiles.skipped`).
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
    unreadable: 'Could not be read (encrypted, or a compression method Loupe does not unpack).',
    empty: 'Empty file.',
    timeline: 'A log or table. Open it to view it as a Timeline.',
    limit: 'Not reached: the contents scan hit its limit. Open it to analyse it.',
    depth: 'Nested too deep to analyse here. Open it to analyse it.',
    error: 'Analysis failed. Open it to see why.',
    time: 'Its analysis took longer than the contents scan allows for one file and was stopped. Open it to analyse it.',
    payload: 'The program this package installs: not analysed file by file here. Open it to analyse it.',
  }),

  entry(path, size, read) {
    return {
      path: String(path || ''),
      size: Number.isFinite(size) && size > 0 ? Math.floor(size) : 0,
      read: typeof read === 'function' ? read : () => null,
    };
  },

  // A member that is listed but cannot be extracted (encrypted, or a
  // compression method Loupe does not unpack).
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
  // unique within a container whose members share names.
  uniquePaths(names) {
    const seen = new Map();
    return (names || []).map((raw) => {
      const name = String(raw || 'file');
      const n = (seen.get(name) || 0) + 1;
      seen.set(name, n);
      return n === 1 ? name : name + ' (' + n + ')';
    });
  },

  // The members of a JSZip archive, by the paths JSZip gives them (the
  // paths ArchiveTree shows). `skip(path)` leaves a member out. A member
  // whose declared ratio is past MAX_RATIO is left out, as it is from the
  // listing; at most MAX_ENTRIES are listed.
  fromZip(zip, skip) {
    const out = [];
    if (!zip || typeof zip.forEach !== 'function') return out;
    const L = (typeof PARSER_LIMITS !== 'undefined') ? PARSER_LIMITS : {};
    const maxEntries = L.MAX_ENTRIES || 10000;
    const maxRatio = L.MAX_RATIO || 100;
    zip.forEach((path, entry) => {
      if (entry.dir || out.length >= maxEntries) return;
      if (skip && skip(path)) return;
      const uncomp = entry._data ? (entry._data.uncompressedSize || 0) : 0;
      const comp = entry._data ? (entry._data.compressedSize || 0) : 0;
      if (comp > 0 && uncomp / comp > maxRatio) return;
      out.push(InnerFiles.entry(path, uncomp, () => InnerFiles.readZipEntry(entry)));
    });
    return out;
  },

  // The largest member the contents scan will extract.
  maxBytes() {
    return (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.INNER_MAX_FILE_BYTES) || 32 * 1024 * 1024;
  },

  // Inflate one JSZip entry, giving up once the output passes `cap`.
  // A header can declare any size it likes, so the declared size is not
  // trusted: the stream is paused the moment the real output is too big.
  // Resolves null when it is, or when the entry cannot be read.
  readZipEntry(entry, cap) {
    const limit = cap || InnerFiles.maxBytes();
    return new Promise((resolve) => {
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
