'use strict';
// ════════════════════════════════════════════════════════════════════════════
// archive-analysis.js — shared security analysis for archive renderers.
//
// Loaded before every archive renderer (zip / rar / 7z / cab). Owns the
// canonical classifier sets and the Zip-Slip / Tar-Slip traversal detector
// so per-format renderers produce identical warnings for identical
// suspicious inputs. Prior to this helper, each renderer had its own
// EXEC_EXTS / DECOY_EXTS set and its own traversal check, which had
// already drifted:
//
//   • ZIP used a strict `_findTraversalEntries` that recognised `..` as a
//     segment (rejecting `foo..bar.txt`) and flagged tar symlink targets.
//   • RAR / 7z / CAB used a weak `p.includes('../') || ...` substring
//     check that false-positives on names with `..` in the middle AND
//     misses UNC / drive-letter prefixes with forward slashes.
//
//   • ZIP's EXEC_EXTS omitted `sys`, `so`, `dylib` — the other three
//     formats listed them.
//
// The helper closes both gaps without changing per-renderer callsites
// that already had richer local data (e.g. ZIP's own app-bundle
// detection). Renderers keep their own `static EXEC_EXTS = ArchiveAnalysis.EXEC_EXTS`
// alias so existing `RarRenderer.EXEC_EXTS.has(...)` call sites keep
// working identically.
// ════════════════════════════════════════════════════════════════════════════
const ArchiveAnalysis = Object.freeze({
  // Canonical executable / script extension set. Matches the richest
  // historical per-renderer union (RAR / 7z / CAB) — ZIP formerly
  // omitted `sys`, `so`, `dylib` but those are equally dangerous
  // inside ZIP wrappers.
  EXEC_EXTS: Object.freeze(new Set([
    'exe', 'dll', 'scr', 'com', 'pif', 'cpl', 'msi', 'msp', 'mst', 'sys',
    'bat', 'cmd', 'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'js', 'jse',
    'wsf', 'wsh', 'wsc', 'hta', 'lnk', 'inf', 'reg', 'sct',
    'jar', 'py', 'rb', 'sh', 'bash', 'so', 'dylib',
    'docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm', 'ppam', 'xlam',
  ])),

  // Decoy extensions used in double-extension social-engineering
  // (e.g. `invoice.pdf.exe`, `photo.jpg.scr`).
  DECOY_EXTS: Object.freeze(new Set([
    'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
    'jpg', 'png', 'gif', 'txt', 'rtf',
  ])),

  // Nested archive extension regex — flagged as a medium warning in
  // every archive format so analysts can drill down.
  NESTED_ARCHIVE_RE: /\.(zip|rar|7z|cab|gz|tar|iso|img)$/i,

  /**
   * Return the trailing extension of a path, lower-cased. Never throws.
   */
  extOf(path) {
    const p = String(path || '');
    const name = p.split('/').pop();
    const dot = name.lastIndexOf('.');
    if (dot < 0) return '';
    return name.slice(dot + 1).toLowerCase();
  },

  /**
   * True iff the path looks like a double-extension decoy: three or
   * more `.`-separated segments where the trailing segment is an
   * executable and the penultimate segment is a decoy extension.
   *
   * Examples flagged: `invoice.pdf.exe`, `report.docx.vbs`.
   * Examples NOT flagged: `archive.tar.gz` (`.gz` is not in EXEC_EXTS),
   * `.gitignore` (no penultimate segment), `foo.exe` (only two
   * segments).
   */
  isDoubleExt(path) {
    const name = String(path || '').split('/').pop();
    const parts = name.split('.');
    if (parts.length < 3) return false;
    const last = parts[parts.length - 1].toLowerCase();
    const prev = parts[parts.length - 2].toLowerCase();
    return ArchiveAnalysis.EXEC_EXTS.has(last)
        && ArchiveAnalysis.DECOY_EXTS.has(prev);
  },

  /**
   * Strict Zip-Slip / Tar-Slip detector. Same logic originally shipped
   * in `ZipRenderer._findTraversalEntries` — the weaker
   * `p.includes('../')` substring check used by RAR / 7z / CAB
   * false-positives on names like `foo..bar.txt` and misses
   * drive-letter prefixes that use forward slashes (`C:/evil`).
   *
   * Recognises three escape classes:
   *   - 'parent-traversal'  the path, walked segment by segment from the
   *                         archive's root (`/` and `\` both separators,
   *                         `.` and empty segments skipped), climbs above
   *                         the root at some point (`../etc/passwd`,
   *                         `foo/../../bar`, `..\\evil`); `a/b/../c.txt`
   *                         unpacks to `a/c.txt` and is not one
   *   - 'absolute-path'     leading `/`, `\`, `\\` (UNC), or a drive
   *                         letter (`C:\…`, `C:/…`, drive-relative `C:x`)
   *   - 'symlink-traversal' tar entry whose `linkName` itself escapes
   *                         (absolute or contains `..` segment)
   *
   * A link target is not walked: an extractor resolves it through the
   * links before it, which the text of a name does not show. For the same
   * reason, in an archive that holds a link, any `..` segment in a name
   * is a 'parent-traversal' (`x/y -> .` then `x/y/../../evil` climbs out
   * through the link though its text stays inside).
   *
   * @param {Array<{path?:string,name?:string,linkName?:string}>} entries
   * @returns {Array<{path:string,kind:string,target?:string}>}
   */
  findTraversalEntries(entries) {
    const hits = [];
    const list = entries || [];
    let links = false;
    for (const e of list) if (e && e.linkName) { links = true; break; }
    for (const e of list) {
      const rawPath = e.path || e.name || '';
      // Absolute paths — Unix, UNC, or drive-letter prefixed.
      if (rawPath.startsWith('/') || rawPath.startsWith('\\') || /^[A-Za-z]:/.test(rawPath)) {
        hits.push({ path: rawPath, kind: 'absolute-path' });
        continue;
      }
      if (ArchiveAnalysis._climbsOut(rawPath, links)) {
        hits.push({ path: rawPath, kind: 'parent-traversal' });
        continue;
      }
      // Tar symlink targets — the `linkName` itself may escape even if
      // the entry's own path is benign.
      const ln = e.linkName;
      if (ln) {
        const lnNorm = String(ln).replace(/\\/g, '/');
        const lnAbs = ln.startsWith('/') || /^[A-Za-z]:[\\/]/.test(ln);
        const lnEscape = lnAbs
          || lnNorm === '..' || lnNorm.startsWith('../')
          || lnNorm.endsWith('/..') || lnNorm.includes('/../');
        if (lnEscape) {
          hits.push({ path: rawPath, kind: 'symlink-traversal', target: ln });
        }
      }
    }
    return hits;
  },

  // True when the relative path `p`, walked from the archive's root a
  // segment at a time (`/` and `\` separate; `.` and empty segments are
  // skipped), steps above the root; with `anyDotDot`, when it holds a `..`
  // segment at all. One pass over the characters, no split: a ZIP name
  // holds 65,535 bytes, a TAR name more.
  _climbsOut(p, anyDotDot) {
    let depth = 0, start = 0;
    const n = p.length;
    for (let i = 0; i <= n; i++) {
      const c = i < n ? p.charCodeAt(i) : 47;
      if (c !== 47 && c !== 92) continue;   // '/' and '\'
      const len = i - start;
      if (len === 2 && p.charCodeAt(start) === 46 && p.charCodeAt(start + 1) === 46) {
        if (anyDotDot || --depth < 0) return true;
      } else if (len > 0 && !(len === 1 && p.charCodeAt(start) === 46)) {
        depth++;
      }
      start = i + 1;
    }
    return false;
  },

  /**
   * The entries whose names, as the archive wrote them, escape the
   * folder they are unpacked into (`findTraversalEntries`): one high
   * finding naming the first three, an `IOC.FILE_PATH` rated high for
   * each (Zip Slip, CWE-22), the first 40 and a count of the rest, and
   * the file rated high. For the formats a ZIP
   * library reads for their own analyser (a JAR, an Office or
   * OpenDocument file, an MSIX, a browser extension), from the names the
   * central directory and local headers hold (RenderRoute._readZip):
   * the library lists `../../evil.sh` as `evil.sh`.
   */
  pushTraversal(findings, hits) {
    if (!findings || !hits || !hits.length) return;
    // The finding, worded as buildCommonWarnings words it for an archive.
    const sample = hits.slice(0, 3).map(t => t.path).join(', ');
    pushIOC(findings, {
      type: IOC.PATTERN, severity: 'high', bucket: 'externalRefs',
      url: `⚠ Zip Slip / Tar Slip — ${hits.length} entry/entries escape the archive root: ${sample}${hits.length > 3 ? ' …' : ''}`,
    });
    const cap = 40;
    for (const t of hits.slice(0, cap)) {
      const note = t.kind === 'symlink-traversal'
        ? `symbolic link target escapes archive root → ${t.target}`
        : (t.kind === 'absolute-path' ? 'absolute path inside archive' : 'parent-dir traversal in entry name');
      pushIOC(findings, {
        type: IOC.FILE_PATH, url: t.path, severity: 'high', note: `Zip Slip — ${note} (CWE-22)`,
        _highlightText: t.path, bucket: 'externalRefs',
      });
    }
    if (hits.length > cap) {
      pushIOC(findings, { type: IOC.INFO, url: `+${hits.length - cap} more path-traversal entry/entries truncated`, severity: 'info', bucket: 'externalRefs' });
    }
    escalateRisk(findings, 'high', 'an entry\'s name escapes the folder it is unpacked into (Zip Slip)');
  },

  /**
   * Build the shared warning set every archive renderer emits at the
   * top of its `_checkWarnings`. Returns an array of
   * `{ sev, msg }` records that the caller appends to its own
   * format-specific warning list.
   *
   * `entries` is the normalised entry list. Each entry should look
   * like `{ path, isDir?, linkName?, special? }`. `kind` is the
   * human-readable archive label used in messages (e.g. `'archive'`,
   * `'cabinet'`, `'disk image'`).
   */
  // `opts.carried`: the archive is one a program carries (its resource,
  // its overlay, an installer's payload; `file._loupeCarried`). Its files
  // are then rated by what they do (the contents scan), not by their
  // names: the rules on names below are left out.
  buildCommonWarnings(entries, opts) {
    const kind = (opts && opts.kind) || 'archive';
    const files = (opts && opts.carried) ? [] : (entries || []).filter(e => !e.isDir);
    const w = [];

    const execs = files.filter(e => ArchiveAnalysis.EXEC_EXTS.has(ArchiveAnalysis.extOf(e.path || e.name)));
    if (execs.length) {
      const sample = execs.slice(0, 5).map(e => (e.path || e.name || '').split('/').pop()).join(', ');
      w.push({
        sev: 'high',
        msg: `⚠ ${execs.length} executable/script file(s): ${sample}${execs.length > 5 ? ' …' : ''}`,
      });
    }

    const doubles = files.filter(e => ArchiveAnalysis.isDoubleExt(e.path || e.name || ''));
    if (doubles.length) {
      const sample = doubles.slice(0, 3).map(e => (e.path || e.name || '').split('/').pop()).join(', ');
      w.push({
        sev: 'high',
        msg: `⚠ Double-extension file(s) detected: ${sample}${doubles.length > 3 ? ' …' : ''}`,
      });
    }

    const nested = files.filter(e => ArchiveAnalysis.NESTED_ARCHIVE_RE.test(e.path || e.name || ''));
    if (nested.length) {
      const sample = nested.slice(0, 3).map(e => (e.path || e.name || '').split('/').pop()).join(', ');
      w.push({
        sev: 'medium',
        msg: `📦 Nested archive(s): ${sample}`,
      });
    }

    const htas = files.filter(e => /\.hta$/i.test(e.path || e.name || ''));
    if (htas.length) {
      w.push({ sev: 'high', msg: `⚠ HTA file(s) — can execute arbitrary scripts` });
    }

    const lnks = files.filter(e => /\.lnk$/i.test(e.path || e.name || ''));
    if (lnks.length) {
      w.push({ sev: 'high', msg: `⚠ Windows shortcut (.lnk) file(s) — common phishing technique` });
    }

    const traversal = ArchiveAnalysis.findTraversalEntries(entries);
    if (traversal.length) {
      const samplePaths = traversal.slice(0, 3).map(t => t.path).join(', ');
      const more = traversal.length > 3 ? ' …' : '';
      w.push({
        sev: 'high',
        msg: `⚠ Zip Slip / Tar Slip — ${traversal.length} entry/entries escape the ${kind} root: ${samplePaths}${more}`,
      });
    }

    return w;
  },
});
