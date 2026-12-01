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
// The contents scan (`src/app/app-inner-scan.js`) reads the list, analyses
// each member and shows its verdict next to it. The list is the only thing
// the scan knows about a container, so a format gets scanned by filling it
// in from `analyzeForSecurity`.
//
// No DOM. Depends on constants.js (PARSER_LIMITS).
// ════════════════════════════════════════════════════════════════════════════

const InnerFiles = {

  entry(path, size, read) {
    return {
      path: String(path || ''),
      size: Number.isFinite(size) && size > 0 ? Math.floor(size) : 0,
      read: typeof read === 'function' ? read : () => null,
    };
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
