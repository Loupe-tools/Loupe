'use strict';
// ════════════════════════════════════════════════════════════════════════════
// render-route.js — central renderer dispatch
// ════════════════════════════════════════════════════════════════════════════
//
// `RenderRoute.run(file, buffer, app, rctx?)` is the single entry point that
// connects `RendererRegistry.detect()` to the per-id handlers in
// `App.prototype._rendererDispatch` (defined in `src/app/app-load.js`). It
// owns seven concerns that previously lived inline in `App._loadFile`:
//
//   1. **Parser-watchdog wrap.** Every renderer is invoked under
//      `ParserWatchdog.run(..., { timeout: PARSER_LIMITS.RENDERER_TIMEOUT_MS,
//      name: dispatchId })`. On a watchdog timeout we reset the partial
//      state the hung renderer may have written (`app.findings`,
//      `app.currentResult.binary`, `app.currentResult.yaraBuffer`), hand
//      the buffer to the `plaintext` handler, and mark the analysis
//      incomplete (`analysisIncomplete`, constants.js): one row naming the
//      format that could not be read and why, medium for a format that
//      can carry active content, so the file never reads as clean.
//      Genuine parser exceptions ALSO route through the same plaintext
//      fallback: a tool whose job is to survive corrupt input should
//      show what it can, not a bare "Failed to open file" toast.
//
//   2. **Per-dispatch file-size cap.** `PARSER_LIMITS
//      .MAX_FILE_BYTES_BY_DISPATCH[id]` (with `_DEFAULT` fallback) is
//      enforced *before* the renderer runs. Above the cap the structured
//      handler is bypassed and the buffer is rerouted to `plaintext`.
//      The watchdog and size-cap fallbacks share a single helper
//      (`_fallbackToPlaintext`) so the two paths produce identical
//      sidebar state.
//
//   3. **`RenderResult` normalisation.** Renderer handlers today return
//      either a bare `HTMLElement` (legacy) or `{ docEl, analyzer? }`. The
//      RenderResult object surfaced to `_loadFile` has the shape:
//        ```
//        { docEl, findings, rawText, buffer, binary?, yaraBuffer?,
//          navTitle, analyzer?, dispatchId }
//        ```
//      • `docEl`     — the view container, ready to mount under
//                      `#page-container`.
//      • `findings`  — read-through to `app.findings` (renderers still
//                      mutate the App-level field).
//      • `rawText`   — `lfNormalize(docEl._rawText || docEl.textContent || '')`.
//                      Centralised LF-normalisation: the post-render
//                      consumers (IOC sweep, encoded-content scan,
//                      click-to-focus offsets) see one consistent
//                      line-ending convention even when a renderer's
//                      `textContent` fallback path leaks CRLF.
//      • `buffer`    — the original file `ArrayBuffer`. Canonical handle
//                      consumed by `app-yara.js`, copy-analysis, and
//                      every downstream sweep that needs the raw bytes.
//      • `binary`    — `{ format, parsed }` when a binary renderer
//                      stamped it (PE / ELF / Mach-O); `null` otherwise.
//      • `yaraBuffer`— optional augmented buffer (SVG/HTML/Plist/Scpt
//                      `findings.augmentedBuffer` is hoisted here so
//                      `_autoYaraScan` reads a single canonical handle).
//                      `null` when not augmented.
//      • `yaraText`  — `{ end, latin1 }` from `findings.augmentedText`
//                      (HTML, SVG, AppleScript, npm): how `yaraBuffer`
//                      holds the text the view shows, for
//                      `YaraOffsets.lookup`. `null` else.
//      • `navTitle`  — defaults to `file.name`.
//      • `analyzer`  — pass-through for the DOCX module-renderer path
//                      (`SecurityAnalyzer` is the only renderer-side
//                      object the sidebar still consults directly).
//      • `dispatchId`— the registry decision id (e.g. `'pdf'`, `'pe'`).
//
//   4. **`app.currentResult` skeleton allocation.** A skeleton is stamped
//      on `app` *before* the renderer handler is invoked so renderers
//      that write `this.currentResult.binary = { format, parsed }` (or
//      `currentResult.yaraBuffer = …`) have a live target the moment
//      execution enters their body.
//
//   5. **Post-fallback "Analysis incomplete" row.** Whichever path
//      triggers the fallback (watchdog timeout, size-cap, or any thrown
//      error), `analysisIncomplete` is called on the now-`plaintext`
//      findings: the verdict, the headline, the report and the Summary
//      say which format could not be read and why (an Office document
//      saved with a password is named as encrypted).
//
//   6. **Render-epoch fence.** The caller (`App._loadFile`,
//      `App._restoreNavFrame`, `App._clearFile`) owns the epoch — it
//      bumps `app._renderEpoch` and installs the fresh `currentResult`
//      skeleton in a single step via `App._setRenderResult(result)` and
//      passes the captured epoch into `RenderRoute.run(file, buffer,
//      app, rctx, epoch)`. `run()` itself never bumps the counter; it
//      only reads it. On every fallback (watchdog timeout, size-cap,
//      thrown error) `_orphanInFlight` swaps in a fresh `currentResult`
//      skeleton + a fresh `findings` object so the previous renderer's
//      still-running async work keeps a stale reference to the *old*
//      skeleton and old findings — its late writes
//      (`this.currentResult.binary = …`, `this.findings.X.push(…)`)
//      land on orphan objects and never reach the live UI. The old
//      `findings` is `Object.freeze`-d before being orphaned so any
//      late `.push(...)` against it throws under strict mode and is
//      caught by the global error handler / breadcrumb stream — turning
//      a silent wrong-answer into either a no-op or a visible
//      diagnostic. The epoch is NOT bumped on fallback — doing so would
//      trip the end-of-run `epoch !== app._renderEpoch` supersession
//      guard on every fallback path and `_loadFile` would early-return
//      on the resulting `_superseded` sentinel, leaving the page blank
//      instead of painting the plaintext view. The only legitimate
//      epoch bump is the caller's `_setRenderResult` call.

//
//   7. **ZIP readers.** Before dispatch, `_readZip` reads the bytes the
//      ways ZIP readers do (`ZipRecover.read`, src/zip-recover.js). A
//      ZIP-family file that cannot be read as it is (no or a broken
//      central directory, an entry cut short, a method Loupe does not
//      unpack) or that has data in front of it is handed to its analyser
//      rebuilt, detected again from what it holds; `currentResult.buffer`
//      stays the file's own bytes. An archive appended to a program or a
//      document, and what only another reader shows (another archive,
//      unlisted entries, other copies of a name), become files inside
//      (`findings._innerFiles`) for the contents scan. The findings (each a
//      thing ordinary writers do not produce) are pushed after the
//      renderer (`_applyZip`).
//
// What `RenderRoute.run` deliberately does NOT do:
//
//   • It does not run the post-render IOC sweep, encoded-content scan,
//     hash join, sidebar render, or auto-YARA. Those still live in
//     `App._loadFile` after the `RenderRoute.run(...)` call returns.
//   • It does not handle the Timeline branch — Timeline is an intentional
//     analysis-bypass route (`_loadFileInTimeline`) that never touches
//     the registry. RenderRoute is for the generic branch only.
//   • It does not own the `_rendererDispatch` table. The table stays in
//     `app-load.js`.
//
// Dependencies (load-order):
//   • `src/constants.js`        — `PARSER_LIMITS`, `lfNormalize`, `pushIOC`, `IOC`
//   • `src/parser-watchdog.js`  — `ParserWatchdog.run`
//   • `src/renderer-registry.js`— `RendererRegistry.makeContext` / `.detect`
//   • `App.prototype._rendererDispatch` (`src/app/app-load.js`)
//
// `scripts/build.py` lists this file in `JS_FILES` AFTER `renderer-registry.js`
// and BEFORE `app-core.js` so `App._loadFile` can call `RenderRoute.run(...)`
// without forward references.
// ════════════════════════════════════════════════════════════════════════════

const RenderRoute = {

  /** Build a fresh, empty `currentResult` skeleton. Used by `run()` and by
   *  `App._loadFile`'s pre-render path so the per-renderer stamps always
   *  have a live write target. */
  _emptyResult(buffer) {
    return {
      docEl: null,
      findings: null,         // filled post-render from `app.findings`
      rawText: '',
      buffer: buffer || null,
      binary: null,           // { format, parsed } when stamped by a renderer
      yaraBuffer: null,       // optional augmented buffer (SVG/HTML/etc.)
      yaraText: null,         // { end, latin1 }: how yaraBuffer holds the shown text (YaraOffsets)
      navTitle: '',
      analyzer: null,
      dispatchId: null,
      formatTag: null,        // YARA `is_*` / `applies_to` host hint
      programData: false,     // a program's own data (YARA `program-data`)
    };
  },

  /** Build a fresh, empty `findings` object. Shape mirrors the constructor
   *  state expected by `_renderSidebar` and `pushIOC()`. */
  _emptyFindings() {
    return { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} };
  },

  /** A dispatch id as the format's name, for a row that says it was lost. */
  _formatLabel(id) {
    const L = (typeof FileFormat !== 'undefined' && FileFormat.FORMAT_LABEL) || {};
    return L[id] || String(id || 'file').toUpperCase();
  },

  // Formats that are a ZIP: a damaged one is rebuilt before its analyser
  // reads it. (A CRX carries its ZIP behind a header its renderer reads.)
  ZIP_FAMILY: Object.freeze(new Set(['zip', 'docx', 'xlsx', 'pptx', 'odt', 'odp', 'ods', 'jar', 'msix', 'browserext'])),

  /**
   * Read `buffer` the ways ZIP readers do (`ZipRecover.read`), before
   * dispatch. Null when it holds no archive or nothing about it needs
   * saying. Otherwise `{ buffer?, rows, members, incomplete }`:
   *   buffer     the archive to analyse instead of the file's bytes: rebuilt
   *              when the file starts as a ZIP but cannot be read as it is,
   *              or when something that is not a format Loupe knows (a
   *              script, junk) sits before it.
   *   rows       named findings (`ZipRecover` issues).
   *   members    files inside this one for the contents scan: the archive
   *              itself when it rides on a program or another document,
   *              the bytes before it, and what other readers show (another
   *              archive, unlisted entries, other copies of a name).
   */
  _readZip(app, buffer, decision) {
    if (typeof ZipRecover === 'undefined' || !buffer || !buffer.byteLength) return null;
    const EXE_IDS = RenderRoute.EXE_IDS;
    const bytes = new Uint8Array(buffer);
    if (!ZipRecover.mayHold(bytes)) return null;
    const pk0 = bytes[0] === 0x50 && bytes[1] === 0x4B;
    // A CRX: its renderer reads the ZIP behind its header; only the names
    // are read here, and the data JSZip reads as empty files or folders
    // (a view of its own, as for any ZIP).
    if (decision && decision.id === 'browserext' && !pk0) {
      let crx = null;
      try { crx = ZipRecover.read(bytes); } catch (e) {
        if (typeof app._reportNonFatal === 'function') app._reportNonFatal('zip-recover', e, { silent: true });
      }
      const slips = crx ? RenderRoute._zipSlips(crx) : [];
      const hollow = crx ? crx.views.filter(v => v.key === 'hollow') : [];
      const members = hollow.map((v) => {
        const e = InnerFiles.entry('[' + v.label + ']', 0, () => ZipRecover.build(bytes, v.entries));
        e.view = v.label;
        e.kind = 'zip';
        return e;
      });
      const rows = crx ? crx.issues.filter(r => r.key === 'hollow') : [];
      return slips.length || members.length || rows.length ? { buffer: null, rows, members, incomplete: [], slips } : null;
    }
    const viaMagic = !!(decision && decision.via === 'magic');
    // Another format first: a program or a document with an archive
    // appended, or any other format the bytes are (a RAR, a 7-Zip or
    // CAB archive, a disk image, a shortcut): readers from the end
    // (Explorer, Python, Java, unzip) open the archive when the file is
    // named .zip, whatever is in front of it.
    const onTop = !pk0 && viaMagic;
    const peEnd = onTop ? RenderRoute._peImageEnd(bytes) : 0;
    let res;
    try {
      res = ZipRecover.read(bytes);
    } catch (e) {
      if (typeof app._reportNonFatal === 'function') app._reportNonFatal('zip-recover', e, { silent: true });
      return null;
    }
    if (!res) return null;
    // Appended, the archive ends where the file does (a signed program's
    // certificate may follow it). A ZIP inside the other format's body is
    // that format's business.
    if (onTop && (!res.entries.length || res.damaged.length
        || (res.trailing && !(res.prefix && res.prefix.kind === 'program' && res.trailing <= 65536)))) return null;
    // Inside a program's image (a resource): the program's own analysis.
    if (onTop && peEnd && res.start < peEnd) return null;
    // After a program's archive: its signature, which the program's own
    // analysis reads.
    const out = { buffer: null, rows: res.issues.filter(r => !(onTop && r.key === 'trailing')), members: [], incomplete: [] };
    // Names that escape the folder they unpack into, as the archive wrote
    // them, for an analyser that reads the file through a ZIP library
    // (`_applyZip`). An archive appended to another format is a member,
    // analysed as a ZIP of its own.
    out.slips = onTop ? [] : RenderRoute._zipSlips(res);
    // In front of the archive is a format Loupe detected but the prefix
    // check does not name (a RAR, a disk image, a shortcut): name it, and
    // rate it as the polyglot it is.
    if (onTop && res.prefix && (res.prefix.kind === 'data' || res.prefix.kind === 'script' || res.prefix.kind === 'padding')) {
      const fmt = RenderRoute._formatLabel(decision.id);
      const label = (/^[aeiou]/i.test(fmt) ? 'an ' : 'a ') + fmt + ' file';
      out.rows = out.rows.map(r => (r.key === 'prefix'
        ? { key: r.key, severity: 'medium', text: r.text.replace(res.prefix.label, label) }
        : r));
    }
    // A view Loupe makes is a member named `[label]` (`view`: the label),
    // `[label 2]` … when the name is taken (`_applyZip`: also by a file of
    // the archive).
    const used = new Set();
    const member = (label, size, read) => {
      let path = '[' + label + ']';
      for (let n = 2; used.has(path); n++) path = '[' + label + ' ' + n + ']';
      used.add(path);
      const e = InnerFiles.entry(path, size, read);
      e.view = label;
      out.members.push(e);
    };
    const archive = (entries) => () => ZipRecover.build(bytes, entries);
    if (onTop) {
      member('ZIP archive at byte ' + res.start, 0, archive(res.entries));
      // Any ZIP tool opens the file as this archive: it is rated as the
      // archive it is (its names too), unless a reader read the program
      // as its unpacker (`_applyZip`). A program's own listing of what it
      // carries leaves the bytes ZIP readers read (its entries, its
      // directory) to this member and lists what lies between them
      // (src/exe-contents.js).
      if (EXE_IDS.has(decision.id)) {
        out.appended = out.members[out.members.length - 1];
        out.appended.kind = 'zip';
        // The head of an entry, for a reader that looks for its own files
        // in the archive (`_py2exeModulesIn`).
        const byName = new Map(res.entries.map(x => [x.name, x]));
        out.appendedHead = (name, n) => RenderRoute._zipEntryHead(bytes, byName.get(name), n);
      }
      const path = '[ZIP archive at byte ' + res.start + ']';
      out.claims = (res.spans || []).map(([s, e]) => ({ start: s, end: e, by: 'zip', label: 'a ZIP archive, read as ZIP readers read it', path }));
    } else if (res.rebuilt || res.prefix) {
      if (res.entries.length) {
        const rebuilt = ZipRecover.build(bytes, res.entries);
        if (rebuilt) out.buffer = rebuilt.buffer;
      }
      const p = res.prefix;
      if (p && p.len >= 16 && (p.kind === 'script' || p.kind === 'data' || p.kind === 'program' || p.kind === 'polyglot')) {
        member('data before the archive', p.len, () => bytes.slice(0, p.len));
      }
    }
    // A file's worth of bytes after the archive: analysed for what it is.
    if (!onTop && res.trailing >= 1024 && res.trailingAt) {
      const at = res.trailingAt;
      member('data after the archive', res.trailing, () => bytes.slice(at));
    }
    for (const v of res.views) {
      // Its size is not known until it is built: what its entries'
      // headers declare is no measure of it, nor a reason to skip it.
      member(v.label, 0, archive(v.entries));
      out.members[out.members.length - 1].kind = 'zip';
    }
    // Members in a method Loupe does not unpack: listed, not analysed.
    for (const x of res.unsupported) {
      const m = InnerFiles.skipped(x.name, x.usize, 'unsupported');
      m.method = ZipRecover.METHODS[x.method] || ('method ' + x.method);
      out.members.push(m);
    }
    if (res.damaged.length && !res.entries.length) {
      out.incomplete.push({ what: 'the ZIP archive could not be opened', why: res.damaged.join('; ') });
      out.rows = out.rows.filter(r => r.key !== 'unreadable');
    }
    if (!out.buffer && !out.rows.length && !out.members.length && !out.incomplete.length && !out.slips.length) return null;
    return out;
  },

  // The entries of a ZipRecover read (and of what other readers show)
  // whose names, as written, escape the folder they unpack into.
  _zipSlips(res) {
    if (typeof ArchiveAnalysis === 'undefined' || !res) return [];
    const seen = new Set();
    const names = [];
    for (const list of [res.entries || []].concat((res.views || []).map(v => v.entries || []))) {
      for (const x of list) {
        if (!x || typeof x.name !== 'string' || seen.has(x.name)) continue;
        seen.add(x.name);
        names.push({ path: x.name });
      }
    }
    return ArchiveAnalysis.findTraversalEntries(names);
  },

  // Programs whose own listing (src/exe-contents.js) reads around an
  // archive appended to them.
  EXE_IDS: Object.freeze(new Set(['pe', 'elf', 'macho'])),
  // The `source` of the pieces that listing finds itself (resources,
  // bytes outside the image, other architectures), after the readers'.
  EXE_OWN_SOURCES: Object.freeze(new Set(['resource', 'overlay', 'slice'])),

  /** The first `n` bytes of a ZIP entry's data (stored or deflated), or
   *  null (no such entry, encrypted, another method, does not inflate). */
  _zipEntryHead(bytes, x, n) {
    if (!x || x.noLocal || x.dataStart == null || (x.flags & 1)) return null;
    const data = bytes.subarray(x.dataStart, Math.min(bytes.length, x.dataEnd));
    if (x.method === 0) return data.subarray(0, n);
    if (x.method !== 8) return null;
    const out = ZipRecover.inflatePart(data.subarray(0, Math.min(data.length, 4096)), n);
    return out && out.length ? out : null;
  },

  // py2exe keeps a program's modules in a zip appended to the program when
  // its script resource names no zip file beside it. The ZIP appended to
  // the program is that zip only when the modules the program's own
  // scripts import are in it as compiled modules of the Python the reader
  // read the scripts as: a module (`name.pyc`, `.pyo`) or a package
  // (`name/__init__.pyc`) whose bytes read as a .pyc header and a code
  // object. A script resource alone proves nothing about the archive.
  _py2exeModulesIn(z, py) {
    if (!z || !z.appended || typeof z.appendedHead !== 'function' || !py || py.packer !== 'py2exe' || !py.script || py.zipPath) return false;
    if (typeof PyMarshal === 'undefined') return false;
    const names = new Set();
    for (const s of Array.isArray(py.scripts) ? py.scripts : []) {
      if (!s || !s.own) continue;
      for (const imp of Array.isArray(s.imports) ? s.imports : []) {
        const parts = String(imp || '').split('.').filter(Boolean);
        for (let k = parts.length; k >= 1; k--) names.add(parts.slice(0, k).join('/'));
        if (names.size >= 400) break;
      }
    }
    for (const n of names) {
      for (const p of [n + '.pyc', n + '.pyo', n + '/__init__.pyc', n + '/__init__.pyo']) {
        const head = z.appendedHead(p, 64);
        if (!head || !PyMarshal.isPyc(head)) continue;
        const h = PyMarshal.header(head, 0);
        if (h && (!py.python || h.version === py.python)) return true;
      }
    }
    return false;
  },

  /** Where a PE's sections end in the file (0 when it is not a PE). */
  _peImageEnd(b) {
    if (b.length < 0x40 || b[0] !== 0x4D || b[1] !== 0x5A) return 0;
    const u16 = (p) => b[p] | (b[p + 1] << 8);
    const u32 = (p) => (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
    const pe = u32(0x3C);
    if (pe + 24 > b.length || u32(pe) !== 0x00004550) return 0;
    const n = Math.min(u16(pe + 6), 96);
    let p = pe + 24 + u16(pe + 20);
    let end = 0;
    for (let i = 0; i < n && p + 40 <= b.length; i++, p += 40) end = Math.max(end, u32(p + 20) + u32(p + 16));
    return end;
  },

  // Text renderers whose file may be an Office document saved as text.
  TEXT_IDS: Object.freeze(new Set(['plaintext', 'html', 'eml'])),

  /** The parts of an Office document saved as text (`OfficeFlat.read`),
   *  as files inside this one for the contents scan. */
  _applyOfficeFlat(app, findings, buffer) {
    if (typeof OfficeFlat === 'undefined' || !findings || !buffer || !buffer.byteLength) return;
    let r = null;
    try { r = OfficeFlat.read(new Uint8Array(buffer)); } catch (e) {
      if (typeof app._reportNonFatal === 'function') app._reportNonFatal('office-flat', e, { silent: true });
      return;
    }
    if (!r || !r.members.length) return;
    pushIOC(findings, {
      type: IOC.INFO, severity: 'info', bucket: 'externalRefs',
      value: 'This file is ' + r.label + ': Word opens it as a document and runs the macros it carries. Loupe analysed the '
        + (r.members.length === 1 ? 'file' : r.members.length + ' files') + ' inside it',
    });
    const have = Array.isArray(findings._innerFiles) ? findings._innerFiles : [];
    const paths = new Set(have.map(e => e && e.path));
    findings._innerFiles = have.concat(r.members.filter(m => !paths.has(m.path)));
  },

  /**
   * The character in a name that makes it read differently on screen
   * from what it is, as its code point, or null. An override (U+202E,
   * U+202D) always does (`invoice<U+202E>fdp.exe` shows as
   * `invoiceexe.pdf`). A right-to-left embedding or isolate (U+202B,
   * U+2067), or a first-strong isolate (U+2068) whose first strong
   * character is right-to-left (a letter, U+200F or U+061C), does when
   * what it encloses holds two or more runs of left-to-right characters
   * with something else between them: only then can their order on
   * screen differ from their order in the name (`exe.pdf` inside one can
   * show as `pdf.exe`). Right-to-left letters, punctuation and blanks
   * alone, or a single run, move nothing: writing tools wrap right-to-left
   * names (`<U+2067>تقرير 2024<U+2069>`) in exactly these pairs.
   *
   * A run is left-to-right letters and digits: digits move as letters do
   * (`<U+2067> 001.scr<U+2069>` shows as `scr.001`), and one `.,/:+-`
   * between two digits stays inside a number's run (`2024-01-05`, `v2.5`).
   * Combining marks and invisible joiners change nothing; anything else
   * (a dot, a blank, a right-to-left letter, a direction control) ends a
   * run. This is a bound, not a display engine: two runs may still show
   * in order (a neutral between two left-to-right runs takes their
   * direction), but one run or none never moves. Marks, terminators and
   * left-to-right isolates or embeddings change nothing a reader would
   * take for another name.
   *
   * One pass over the code points. Openers and closers pair as the
   * Unicode bidirectional algorithm pairs them: U+202C closes only an
   * embedding on top, U+2069 closes the innermost isolate and what is
   * open inside it, a line or paragraph break closes everything.
   */
  _nameDisplaced(name) {
    const s = String(name || '');
    const stack = [];        // openers in force; a first-strong isolate becomes 0x2066 / 0x2067 once decided
    const isolates = [];     // indexes in `stack` of the isolates in force
    let base = -1;           // index in `stack` of the outermost right-to-left opener in force
    let opener = 0;          // what it was written as
    let runs = 0;            // runs of left-to-right characters inside it
    let run = 0;             // 0 none, 1 in a run, 2 in a run that ends in a digit, 3 after a digit and one separator
    const ISO = (c) => c === 0x2066 || c === 0x2067 || c === 0x2068;
    for (let i = 0; i < s.length; i++) {
      const c = s.codePointAt(i);
      if (c > 0xFFFF) i++;
      if (c === 0x202E || c === 0x202D) return c;
      if (c === 0x202A || c === 0x202B || ISO(c)) {
        if (ISO(c)) isolates.push(stack.length);
        stack.push(c);
        if (base < 0 && (c === 0x202B || c === 0x2067)) { base = stack.length - 1; opener = c; runs = 0; }
        run = 0;
        continue;
      }
      if (c === 0x202C || c === 0x2069 || c === 0x0A || c === 0x0D || c === 0x85 || c === 0x2029 || (c >= 0x1C && c <= 0x1E)) {
        if (c === 0x202C) {
          if (stack.length && !ISO(stack[stack.length - 1])) stack.pop();
        } else if (c === 0x2069) {
          if (isolates.length) stack.length = isolates.pop();
        } else { stack.length = 0; isolates.length = 0; }
        if (base >= stack.length) { base = -1; opener = 0; }
        run = 0;
        continue;
      }
      const rtl = (c >= 0x0590 && c <= 0x08FF) || (c >= 0xFB1D && c <= 0xFDFF) || (c >= 0xFE70 && c <= 0xFEFE)
        || (c >= 0x10800 && c <= 0x10FFF) || (c >= 0x1E800 && c <= 0x1EFFF);
      const strongR = rtl ? /\p{L}/u.test(String.fromCodePoint(c)) || c === 0x061C : c === 0x200F;
      const digit = !rtl && (c < 0x80 ? c >= 0x30 && c <= 0x39 : /\p{Nd}/u.test(String.fromCodePoint(c)));
      const letter = !rtl && !digit && (c < 0x80 ? (c | 0x20) >= 0x61 && (c | 0x20) <= 0x7A : /[\p{L}\p{Nl}]/u.test(String.fromCodePoint(c)));
      // A first-strong isolate takes the direction of its first strong
      // character outside the isolates inside it.
      const fsi = isolates.length ? isolates[isolates.length - 1] : -1;
      if (fsi >= 0 && stack[fsi] === 0x2068 && (strongR || letter || c === 0x200E)) {
        stack[fsi] = strongR ? 0x2067 : 0x2066;
        if (strongR && base < 0) { base = fsi; opener = 0x2068; runs = 0; run = 0; }
      }
      if (base < 0) continue;
      if (c === 0x200E || c === 0x200B || c === 0x200C || c === 0x200D || c === 0xAD || c === 0xFEFF
        || (c >= 0x2060 && c <= 0x2064) || (c >= 0x80 && /\p{M}/u.test(String.fromCodePoint(c)))) continue;
      if (letter || digit) {
        if (run === 0) { if (++runs >= 2) return opener; }
        run = digit ? 2 : 1;
      } else if (run === 2 && (c === 0x2E || c === 0x2C || c === 0x2F || c === 0x3A || c === 0x2B || c === 0x2D)) {
        run = 3;
        // A separator joins only when a digit follows it.
        const n = s.codePointAt(i + 1);
        if (!(n >= 0x30 && n <= 0x39)) run = 0;
      } else {
        run = 0;
      }
    }
    return null;
  },

  /**
   * The name of the analysed file, against its bytes: a name that claims a
   * format the bytes are not (`decision.misnamed`, RendererRegistry.detect:
   * text named as a program, a shortcut, a PDF, an archive …), and
   * characters in it that change how it is shown. Each is a finding.
   */
  _applyName(findings, file, decision) {
    if (!findings || !file) return;
    const name = String(file.name || '');
    const m = decision && decision.misnamed;
    if (m) {
      const fmt = RenderRoute._formatLabel(m.id);
      pushIOC(findings, {
        type: IOC.PATTERN,
        value: 'The name says ' + (/^[aeiou]/i.test(fmt) ? 'an ' : 'a ') + fmt + ' (.' + m.ext + '), but the bytes are text, not that format'
          + (m.needs ? ' (' + m.needs + ')' : '') + ': Loupe read them as text',
        severity: 'low',
        note: 'name and content disagree',
        bucket: 'externalRefs',
      });
    }
    // Text named as a format with no signature to check (a DOS .com
    // program is raw code, and EICAR is one in printable text): the text
    // was read, the program was not.
    const u = decision && decision.unread;
    if (u) {
      analysisIncomplete(findings, 'Loupe does not read a DOS program (.' + u.ext + '), which has no header to check; its bytes were read as text', '', incompleteSeverity(u.id));
    }
    const d = RenderRoute._nameDisplaced(name);
    if (d) {
      const cp = d.toString(16).toUpperCase().padStart(4, '0');
      const reason = 'The file name holds a character that changes the direction it is shown in (U+' + cp + '): on screen it reads differently from what it is';
      pushIOC(findings, { type: IOC.PATTERN, value: reason, severity: 'high', note: 'T1036.002 (Right-to-Left Override)', bucket: 'externalRefs' });
      escalateRisk(findings, 'high');
    }
  },

  /** Put what `_readZip` found on the analysed file's findings. */
  _applyZip(findings, z, dispatchId) {
    if (!findings || !z) return;
    // ZipRenderer checks the names it lists itself.
    if (z.slips && z.slips.length && dispatchId !== 'zip' && typeof ArchiveAnalysis !== 'undefined') ArchiveAnalysis.pushTraversal(findings, z.slips);
    const rank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
    for (const r of z.rows) {
      pushIOC(findings, { type: IOC.PATTERN, value: r.text, severity: r.severity, note: 'how ZIP readers see this file', bucket: 'externalRefs' });
      if ((rank[r.severity] || 0) >= rank.medium) escalateRisk(findings, r.severity);
    }
    for (const x of z.incomplete) analysisIncomplete(findings, x.what, x.why, 'medium');
    // The ZIP appended to a program is the program's own (rated by what
    // its files do, not their names) only when a reader read the
    // program's own files out of it: py2exe's modules.
    if (RenderRoute._py2exeModulesIn(z, findings.pythonInfo)) z.appended.carried = true;
    if (z.members.length) {
      const have = Array.isArray(findings._innerFiles) ? findings._innerFiles : [];
      const paths = new Set(have.map(e => e && e.path));
      const add = [];
      for (const m of z.members) {
        if (!paths.has(m.path)) { add.push(m); paths.add(m.path); continue; }
        // A file of the archive named like one of Loupe's views does not
        // take its place: the view takes the next free name.
        if (!m.view) continue;
        let p = m.path;
        for (let n = 2; paths.has(p); n++) p = '[' + m.view + ' ' + n + ']';
        m.path = p;
        paths.add(p);
        add.push(m);
      }
      // A program's listing (src/exe-contents.js) orders what it carries
      // by kind: the archives ZIP readers read go in with the readers'
      // files of their kind, before the pieces the listing found itself.
      findings._innerFiles = findings.exeInfo && typeof ExeContents !== 'undefined' ? ExeContents.place(have, add) : have.concat(add);
    }
  },

  /** Orphan the hung/failed renderer's write targets so its late writes
   *  can never reach the live UI. Called from `_fallbackToPlaintext`
   *  *within the same `run()` invocation* — the epoch was already
   *  bumped on entry to `run()` and must not be bumped again here, or
   *  the end-of-run `epoch !== app._renderEpoch` supersession guard
   *  would fire on every fallback path and `App._loadFile` would early-
   *  return on the resulting `_superseded` sentinel, leaving the page
   *  blank instead of painting the plaintext view.
   *
   *  Mechanics:
   *    1. The previous `app.findings` is `Object.freeze`-d before being
   *       replaced so any continued `findings.X.push(...)` from the
   *       hung renderer throws under strict mode. The throw is caught
   *       by the global error handler and turned into a breadcrumb;
   *       the worst case is "no-op", never "silent corruption".
   *    2. `app.findings` and `app.currentResult` are replaced with
   *       fresh empty objects so continued `currentResult.binary = …` /
   *       `findings.X = …` writes from the hung renderer land on the
   *       orphaned references and never reach the live UI.
   *
   *  Returns the (unchanged) current epoch for callers that want it.
   */
  _orphanInFlight(app, buffer) {
    if (app.findings && typeof Object.freeze === 'function') {
      try { Object.freeze(app.findings); } catch (_) { /* best-effort */ }
    }
    app.findings = RenderRoute._emptyFindings();
    app.currentResult = RenderRoute._emptyResult(buffer);
    return app._renderEpoch;
  },


  /** Reset partial render state (findings + binary/yaraBuffer stamps),
   *  hand the buffer to the plaintext renderer, and push a sidebar
   *  `IOC.INFO` row explaining the fallback. Shared by all three
   *  fallback triggers (watchdog timeout, per-dispatch size cap, and
   *  generic renderer exception) so they produce identical sidebar
   *  state. Returns the plaintext renderer's raw return value
   *  (HTMLElement or `{docEl, analyzer?}`). */
  async _fallbackToPlaintext(app, file, buffer, rctx, infoMessage, lost) {
    // Orphan the hung/failed renderer's write targets BEFORE invoking
    // the plaintext handler. This freezes the previous findings (so any
    // late `.push(...)` throws and is caught upstream rather than
    // silently corrupting the plaintext view's sidebar) and swaps in a
    // fresh skeleton for the plaintext renderer to write into. The
    // render epoch is *not* bumped here — it was already bumped on
    // entry to `run()` and bumping again would trip the end-of-run
    // supersession guard (`epoch !== app._renderEpoch`) on every
    // fallback path, returning `_superseded: true` and leaving the
    // page blank instead of painting the plaintext view.
    RenderRoute._orphanInFlight(app, buffer);


    const raw = await app._rendererDispatch.plaintext.call(app, file, buffer, rctx);

    // Surface the fallback. Pushed after the plaintext handler runs so the
    // row lands in the post-render `app.findings` and is preserved by the
    // post-render IOC sweep. The format's analysis is lost, so the file's
    // analysis is incomplete (`analysisIncomplete`, constants.js): medium
    // for a format that can carry active content, so a file Loupe failed
    // to read never rates lower than one it read.
    if (lost) {
      analysisIncomplete(app.findings, lost.what, lost.why, lost.severity || incompleteSeverity(lost.id));
    } else if (infoMessage) {
      pushIOC(app.findings, { type: IOC.INFO, value: infoMessage, severity: 'info' });
    }

    return raw;
  },

  /**
   * Centralised dispatch entry point.
   *
   * @param {File}        file    — the file being loaded.
   * @param {ArrayBuffer} buffer  — full file bytes (already read).
   * @param {App}         app     — the App instance (gives us the
   *                                `_rendererDispatch` handler table and
   *                                the read/write target for the per-id
   *                                renderer-side stamps).
   * @param {object?}     rctx    — optional pre-built RendererRegistry
   *                                context.
   * @param {number?}     epoch   — caller-supplied epoch token, captured
   *                                from `App._setRenderResult(...)`. The
   *                                end-of-run guard compares this against
   *                                the live `app._renderEpoch` and
   *                                returns a `{ _superseded: true }`
   *                                sentinel if a newer load has bumped
   *                                the counter mid-flight. When omitted,
   *                                the current value is captured (only
   *                                callers that aren't already routing
   *                                through `_setRenderResult` end up
   *                                here, and they don't get cross-load
   *                                fencing).
   * @returns {Promise<RenderResult>}
   */
  async run(file, buffer, app, rctx = null, epoch = null) {
    // highlight.js is a startup-only cost for files that never show
    // source. Compile it on the first non-Timeline render; later calls
    // are a flag check. Timeline bypasses RenderRoute entirely.
    if (typeof LoupeLazy !== 'undefined') LoupeLazy.ensure('hljs');
    rctx = rctx || RendererRegistry.makeContext(file, buffer);
    let decision = RendererRegistry.detect(rctx);
    // A piece of a program its listing found no format in (src/exe-
    // contents.js, `ownData`; only a program's listing sets it): a weak
    // magic (an OpenPGP packet tag, a DER sequence, gzip's two magic bytes
    // without the rest of its header: a few bytes any data can show) that
    // the listing did not count picks no analyser.
    const ownData = !!(file && file._loupeOwnData === true);
    if (ownData && decision.via === 'magic' && typeof ExeContents !== 'undefined' && ExeContents.weakDecision(decision.id, rctx.bytes)) {
      decision = { id: 'plaintext', entry: RendererRegistry.ENTRIES.find(r => r.id === 'plaintext'), via: 'fallback' };
    }
    // What ZIP readers see in these bytes (src/zip-recover.js). A damaged
    // or prefixed archive is handed to its analyser rebuilt, and detected
    // again from what it holds; content some reader shows that the archive
    // does not hold becomes files inside this one.
    const zipRead = RenderRoute._readZip(app, buffer, decision);
    let dispatchBuffer = buffer;
    if (zipRead && zipRead.buffer) {
      dispatchBuffer = zipRead.buffer;
      rctx = RendererRegistry.makeContext(file, dispatchBuffer);
      decision = RendererRegistry.detect(rctx);
    }
    // The region that archive covers, for an executable's own listing.
    if (zipRead && zipRead.claims) rctx.exeClaims = zipRead.claims;
    let dispatchId = decision.id;
    let handler = app._rendererDispatch[dispatchId] || app._rendererDispatch.plaintext;

    // The caller (`App._loadFile` / `_restoreNavFrame` / `_clearFile`)
    // owns the epoch — they bump `app._renderEpoch` and install the
    // fresh `currentResult` skeleton in a single step via
    // `App._setRenderResult(...)` and pass the captured value here.
    // `run()` only reads it. Callers that don't supply an epoch (defensive
    // / legacy paths that bypass `_setRenderResult`) silently capture the
    // current value — they get the in-flight orphan-on-fallback
    // protection but no cross-load supersession fencing.
    if (epoch == null) epoch = app._renderEpoch || 0;

    // The caller already installed a fresh `currentResult` skeleton via
    // `_setRenderResult`, so per-renderer stamps
    // (`this.currentResult.binary = …`, `this.currentResult.yaraBuffer
    // = …`) already have a live write target. Defensive top-up: if a
    // legacy caller routed through `run()` without going through
    // `_setRenderResult` first, install a skeleton now so the renderer
    // doesn't NPE on the first stamp.
    if (!app.currentResult) {
      app.currentResult = RenderRoute._emptyResult(buffer);
    }

    // ── Per-dispatch file-size cap ────────────────────────────────────
    // If the file exceeds the structured-renderer cap for this dispatch
    // id, bypass the heavy parser and fall back to PlainTextRenderer
    // (same shape the watchdog-timeout fallback below uses). This is a
    // CPU-cost guard, not a memory-pressure guard — `RENDER_LIMITS.
    // HUGE_FILE_WARN` covers memory pressure separately. The analyst
    // can still inspect the bytes via the plaintext view, and the
    // manual YARA tab still scans the unmodified buffer.
    let raw;
    let analyzer = null;

    if (dispatchId !== 'plaintext') {
      const caps = (PARSER_LIMITS && PARSER_LIMITS.MAX_FILE_BYTES_BY_DISPATCH) || null;
      const cap = caps
        ? (caps[dispatchId] != null ? caps[dispatchId] : caps._DEFAULT)
        : Number.POSITIVE_INFINITY;
      const size = (dispatchBuffer && dispatchBuffer.byteLength) || 0;
      if (Number.isFinite(cap) && size > cap && RenderRoute.EXE_IDS.has(dispatchId) && typeof ExeContents !== 'undefined' && typeof ExeContents.overLimit === 'function') {
        // A program over its limit is not read as text: its handler reads
        // its headers and its wrapper from a bounded slice and says it is
        // over the limit (ExeContents.overLimit).
        console.warn(`[loupe] dispatch "${dispatchId}" size cap exceeded (${size} > ${cap} bytes): headers and wrapper only`);
        if (typeof app._breadcrumb === 'function') app._breadcrumb('size-cap', dispatchId, { size, cap });
        rctx.overLimit = { cap, size };
      } else if (Number.isFinite(cap) && size > cap) {
        const originalDispatchId = dispatchId;
        const mibCap  = (cap   / (1024 * 1024)).toFixed(0);
        const mibSize = (size  / (1024 * 1024)).toFixed(1);
        console.warn(
          `[loupe] dispatch "${originalDispatchId}" size cap exceeded ` +
          `(${mibSize} MiB > ${mibCap} MiB) — falling back to plain-text view`
        );
        if (typeof app._breadcrumb === 'function') {
          app._breadcrumb('size-cap', originalDispatchId, { size, cap });
        }
        dispatchId = 'plaintext';
        raw = await RenderRoute._fallbackToPlaintext(app, file, buffer, rctx, null, {
          id: originalDispatchId,
          what: 'the ' + RenderRoute._formatLabel(originalDispatchId) + ' structure was not parsed; Loupe shows the file as text',
          why: `${mibSize} MiB is over the ${mibCap} MiB limit for this format`,
        });
      }
    }

    // ── Watchdog-wrapped dispatch ─────────────────────────────────────
    if (raw === undefined) {
      try {
        raw = await ParserWatchdog.run(
          // The watchdog hands us `{ signal }` as the sole arg. Park it
          // on `ParserWatchdog._activeSignal` for the duration of the
          // renderer call so the long-running loops in
          // PE/ELF/Mach-O/EVTX/encoded-content can poll it via
          // `throwIfAborted()` (defined in `constants.js`) without
          // having to thread the signal through every helper. The
          // previous slot value is restored in `.finally()` so
          // hypothetical nested invocations would unwind cleanly. The
          // slot is `null` outside of any `RenderRoute.run` call (manual
          // YARA tab, sidebar drill-downs, early bootstrap), making
          // `throwIfAborted()` a contractual no-op there.
          ({ signal }) => {
            const prevSignal = ParserWatchdog._activeSignal;
            ParserWatchdog._activeSignal = signal || null;
            try {
              const out = handler.call(app, file, dispatchBuffer, rctx);
              if (out && typeof out.then === 'function') {
                return out.finally(() => {
                  ParserWatchdog._activeSignal = prevSignal;
                });
              }
              ParserWatchdog._activeSignal = prevSignal;
              return out;
            } catch (e) {
              ParserWatchdog._activeSignal = prevSignal;
              throw e;
            }
          },
          { timeout: PARSER_LIMITS.RENDERER_TIMEOUT_MS, name: dispatchId }
        );
      } catch (renderErr) {
        // Two fallback shapes:
        //   • Watchdog timeout (`err._watchdogTimeout`) → user-facing
        //     "this took too long" message.
        //   • Anything else (RangeError from a bad header, OleCfbParser
        //     bounds exception, JSZip rejection, ...) → graceful
        //     plaintext fallback with the original error attached as a
        //     visible sidebar warning. A security analyser
        //     whose job is to *survive* corrupt input must not paint
        //     "Failed to open file" on a truncated PE / EVTX / SQLite.
        //
        // Both paths route through the same `_fallbackToPlaintext`
        // helper so the sidebar state is identical regardless of the
        // trigger.
        if (dispatchId === 'plaintext') {
          // Degenerate case — plaintext itself failed. Let the caller
          // paint the "Failed to open file" box.
          throw renderErr;
        }

        const isTimeout = !!(renderErr && renderErr._watchdogTimeout);
        let why;
        if (isTimeout) {
          const secs = (PARSER_LIMITS.RENDERER_TIMEOUT_MS / 1000) | 0;
          console.warn(
            `[loupe] Renderer "${dispatchId}" timed out after ${secs}s — falling back to plain-text view`
          );
          if (typeof app._breadcrumb === 'function') {
            app._breadcrumb('watchdog', dispatchId, { timeoutMs: PARSER_LIMITS.RENDERER_TIMEOUT_MS });
          }
          why = `its parser timed out after ${secs} s`;
        } else {
          const errMsg = (renderErr && renderErr.message) ? renderErr.message : String(renderErr);
          console.warn(
            `[loupe] Renderer "${dispatchId}" threw "${errMsg}" — falling back to plain-text view`
          );
          if (typeof app._breadcrumb === 'function') {
            app._breadcrumb('renderer-error', dispatchId, { message: errMsg });
          }
          why = `its parser failed: ${(renderErr && renderErr.name && renderErr.name !== 'Error') ? renderErr.name + ': ' : ''}${errMsg}`;
        }

        const failedId = dispatchId;
        dispatchId = 'plaintext';
        // An Office document saved with a password is a compound file
        // holding the encrypted package: say that, not "damaged".
        let encrypted = false;
        try { encrypted = !!(rctx && rctx.oleStreams && rctx.oleStreams.has('encryptedpackage')); } catch (_) { encrypted = false; } // loupe-allow:silent-catch — the sniff is a wording choice
        // A Word document from before Word 97 (Word for Windows 1 / 2, Word
        // for DOS) is not a compound file and cannot hold VBA: a note, as
        // its analyser says (doc-renderer.js).
        const h = new Uint8Array(buffer, 0, Math.min(2, buffer.byteLength));
        const oldWord = failedId === 'doc' && ((h[1] === 0xA5 && (h[0] === 0xDB || h[0] === 0x9B)) || (h[1] === 0xBE && (h[0] === 0x31 || h[0] === 0x32)));
        raw = await RenderRoute._fallbackToPlaintext(app, file, buffer, rctx, null, oldWord ? {
          id: failedId, severity: 'info',
          what: 'Loupe does not read Word documents from before Word 97 (Word for Windows 1 or 2, Word for DOS); its text was scanned as it is',
          why: 'it cannot hold VBA macros',
        } : encrypted ? {
          id: failedId,
          what: 'the document is encrypted (saved with a password), so its content was not analysed',
          why: '',
        } : {
          id: failedId,
          what: 'the ' + RenderRoute._formatLabel(failedId) + ' structure could not be read; Loupe shows the file as text',
          why,
        });
        analyzer = null;
        // Surface the failed renderer name for downstream telemetry
        // (e.g. dev-mode breadcrumb display).
        rctx._timedOutDispatchId = isTimeout ? failedId : null;
        rctx._failedDispatchId   = isTimeout ? null     : failedId;
      }
    }

    // What ZIP readers see, on whatever findings the analysis left.
    if (zipRead) RenderRoute._applyZip(app.findings, zipRead, dispatchId);
    // What the file's name says that its bytes do not.
    RenderRoute._applyName(app.findings, file, decision);
    // An Office document saved as text: the files inside it.
    if (RenderRoute.TEXT_IDS.has(dispatchId)) RenderRoute._applyOfficeFlat(app, app.findings, dispatchBuffer);

    // Normalise the renderer return into a RenderResult.
    let docEl;
    if (raw && raw.nodeType === 1) {
      // bare HTMLElement
      docEl = raw;
    } else if (raw && raw.docEl) {
      docEl = raw.docEl;
      if (raw.analyzer && !analyzer) analyzer = raw.analyzer;
    } else {
      docEl = null;
    }

    // Centralised LF-normalisation for the sidebar's click-to-focus engine.
    const rawTextSource = (docEl && docEl._rawText)
      || (docEl && docEl.textContent)
      || '';
    const rawText = lfNormalize(rawTextSource);

    // Final stale-epoch guard. If `App._setRenderResult` was called
    // (fast file-swap, drill-down, Back navigation, file close) while
    // this dispatch was still running, `app._renderEpoch` will have
    // moved past the value the caller captured for us. The writes below
    // would clobber the new state's freshly-installed `currentResult` /
    // `findings` — bail with a `_superseded` sentinel and let the caller
    // (`App._loadFile`) early-return without painting stale results.
    if (epoch !== app._renderEpoch) {
      // Return a synthetic result; the caller will see a non-null
      // skeleton it can ignore. The current epoch's `currentResult`
      // is unaffected.
      return {
        docEl: null,
        findings: app.findings,
        rawText: '',
        buffer: buffer || null,
        binary: null,
        yaraBuffer: null,
        yaraText: null,
        navTitle: file.name,
        analyzer: null,
        dispatchId: dispatchId,
        formatTag: dispatchId,
        _superseded: true,
      };
    }

    // ── Format tag for YARA's `is_*` / `applies_to` features ────────
    // `formatTag` mirrors `dispatchId` for everything except `plaintext`,
    // where we run a lightweight script-language sniff so rules can
    // discriminate PowerShell / Bash / BAT / VBS / JS / Python / Perl
    // sources without re-implementing detection in YARA hex patterns.
    // The tag is consumed by `YaraEngine.scan(..., {context:{formatTag}})`
    // — it does NOT affect renderer dispatch (the file is still painted
    // by PlainTextRenderer). See `src/yara-engine.js`'s FORMAT_PREDICATES
    // doc block for the rule-author contract.
    // A container that extracted the file may know its language
    // (`file._loupeScriptKind`, from the member's `scriptKind`: an AutoIt
    // script out of a compiled program): text the bytes call plain text
    // is tagged with it, whatever the sniff would say.
    // The plain-text view takes its highlighting language from the same
    // kind (`RendererRegistry.plaintextScriptKind`, kept on `rctx`).
    let formatTag = dispatchId;
    if (dispatchId === 'plaintext' && typeof RendererRegistry.plaintextScriptKind === 'function') {
      const kind = RendererRegistry.plaintextScriptKind(file, rctx);
      if (kind) formatTag = kind;
    }

    // Fill in the remaining fields of the in-flight currentResult. The
    // skeleton already holds `buffer` and any `binary` / `yaraBuffer`
    // writes the renderer made.
    const result = app.currentResult;
    result.docEl = docEl;
    result.findings = app.findings;
    result.rawText = rawText;
    result.navTitle = file.name;
    result.analyzer = analyzer;
    result.dispatchId = dispatchId;
    result.formatTag = formatTag;
    result.programData = ownData;

    return result;
  },
};


window.RenderRoute = RenderRoute;
