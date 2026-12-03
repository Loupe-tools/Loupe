// ════════════════════════════════════════════════════════════════════════════
// App — UI utilities: tabs, sidebar toggle, downloads, clipboard, zoom, theme
// ════════════════════════════════════════════════════════════════════════════

// ── Theme registry ──────────────────────────────────────────────────────────
// Single source of truth for every available theme. To add a new theme:
//   1. Drop a `src/styles/themes/<id>.css` file containing
//      `body.theme-<id> { … overrides … }`.
//   2. Add the file to CSS_FILES in build.py.
//   3. Add a row to this array — no other wiring required.
// `dark: true` adds `body.dark`, so the overlay starts from the dark tokens.
// Each entry also carries a `preview` triple { bg, accent, risk } used by the
// Settings-tab theme-picker to render an in-palette swatch strip per card —
// the actual CSS custom properties only activate when the theme class is on
// <body>, so the picker bakes the preview colours directly.
const THEMES = [
  { id: 'light',     label: 'Light',     dark: false,
    preview: { bg: '#f5f6f8', accent: '#4c6ef5', risk: '#dc2626' } },
  { id: 'dark',      label: 'Dark',      dark: true,
    preview: { bg: '#0b0d12', accent: '#7c8cff', risk: '#f87171' } },
  { id: 'midnight',  label: 'Midnight',  dark: true,
    preview: { bg: '#000000', accent: '#7c8cff', risk: '#f87171' } },
  { id: 'solarized', label: 'Solarized', dark: true,
    preview: { bg: '#002b36', accent: '#b58900', risk: '#dc322f' } },
  { id: 'mocha',     label: 'Mocha',     dark: true,
    preview: { bg: '#1e1e2e', accent: '#cba6f7', risk: '#f38ba8' } },
  { id: 'latte',     label: 'Latte',     dark: false,
    preview: { bg: '#eff1f5', accent: '#8839ef', risk: '#d20f39' } },
];

const _THEME_PREF_KEY = 'loupe_theme';
const _DEFAULT_THEME = 'dark';

extendApp({


  // ── Helper: section heading ──────────────────────────────────────────────
  _sec(label) {
    const d = document.createElement('div'); d.className = 'sb-section'; d.textContent = label; return d;
  },

  _toggleSidebar() {
    this.sidebarOpen = !this.sidebarOpen;
    document.getElementById('sidebar').classList.toggle('hidden', !this.sidebarOpen);
    document.getElementById('sidebar-resize').classList.toggle('hidden', !this.sidebarOpen);
  },

  // ── Sidebar resize ─────────────────────────────────────────────────────
  _setupSidebarResize() {
    const handle = document.getElementById('sidebar-resize');
    const sidebar = document.getElementById('sidebar');
    let startX, startW;
    const onMove = e => {
      const dx = startX - e.clientX;
      const newW = Math.min(Math.max(startW + dx, window.innerWidth * 0.33), window.innerWidth * 0.6);
      sidebar.style.width = newW + 'px';
    };
    const onUp = () => {
      document.body.classList.remove('sb-resizing');
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    handle.addEventListener('mousedown', e => {
      e.preventDefault();
      startX = e.clientX;
      startW = sidebar.getBoundingClientRect().width;
      document.body.classList.add('sb-resizing');
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    });
  },

  // ── Save / Copy current content ─────────────────────────────────────────
  _saveContent() {
    if (!this.currentResult || !this.currentResult.buffer) {
      this._toast('No file loaded', 'error'); return;
    }
    // _fileMeta.name is now the single source of truth for the filename
    // (the toolbar used to render this via #file-info.textContent but that
    // element has been replaced by the breadcrumb trail).
    const name = (this._fileMeta && this._fileMeta.name) || 'file';
    this._downloadBytes(this.currentResult.buffer, name, 'application/octet-stream');
    this._toast('File saved');
  },

  // ── Is "📋 Copy raw content" safe for this file? ─────────────────────────
  // The Web Clipboard's text channel only faithfully round-trips UTF-8 text.
  // Binary formats (PE, Mach-O, ELF, JAR/class, compiled .scpt, PDF, MSI, OLE
  // containers, OOXML/ODF, archives, disk images, forensic DBs, images,
  // binary plist, DER/PKCS#12) all either (a) fail to paste at all because
  // `application/octet-stream` is not a recognised clipboard MIME in most
  // target apps, or (b) silently truncate at the first NUL via the
  // String.fromCharCode fallback. Worse, a few binary formats (compiled
  // .scpt in particular) happen to pass a UTF-8 `fatal:true` decode and
  // would get copied as a garbled text dump that includes the renderer's
  // extracted-strings view rather than the original bytes. So we treat
  // "copyable as text" as: fatal-UTF-8-decode succeeds AND the detected
  // type is not on the explicit binary denylist. 💾 Save raw file remains
  // the canonical "get the bytes out" path for every file.
  // ── The detected format ─────────────────────────────────────────────────
  // What the loaded file is, as decided by `RendererRegistry.detect()` from
  // its bytes (`currentResult.dispatchId`). Anything that behaves
  // differently per format asks here, never the file name: samples are
  // usually named by hash.
  _formatId() {
    return (this.currentResult && this.currentResult.dispatchId) || '';
  },

  _formatIs(...ids) {
    return ids.includes(this._formatId());
  },

  _RAW_COPY_BINARY_DENYLIST: new Set([
    // Native binaries
    'pe', 'elf', 'macho', 'exe', 'dll', 'sys', 'scr', 'cpl', 'ocx', 'drv',
    'so', 'o', 'dylib', 'bundle',
    // Java
    'jar', 'war', 'ear', 'class',
    // Documents / OLE / OOXML / ODF containers
    'pdf', 'msi', 'ole', 'doc', 'xls', 'ppt', 'msg',
    'docx', 'docm', 'xlsx', 'xlsm', 'pptx', 'pptm',
    'odt', 'ods', 'odp',
    // Archives / disk images
    'zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'cab', 'iso', 'img',
    // Forensic / DB / logs
    'evtx', 'sqlite', 'db', 'onenote', 'one',
    // Images
    'image', 'jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'ico', 'tif', 'tiff', 'avif',
    // Compiled AppleScript (extensionless/FasTX)
    'scpt', 'scptd',
    // Binary cert containers
    'der', 'p12', 'pfx',
  ]),

  _isRawCopyable() {
    if (!this.currentResult || !this.currentResult.buffer) return false;
    const bytes = new Uint8Array(this.currentResult.buffer);

    // Binary-plist sniff — some .plist files are XML (text, copyable), but
    // `bplist00` files are binary. detectedType='plist' doesn't distinguish.
    if (bytes.length >= 8) {
      const h = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
      if (h === 'bplist') return false;
    }

    // Detected-type denylist — catches spuriously UTF-8-decodable binaries
    // like compiled .scpt whose FasTX bytes happen to pass fatal decode.
    const meta = this._fileMeta || {};
    if (this._RAW_COPY_BINARY_DENYLIST.has(this._formatId())) return false;
    if (this._RAW_COPY_BINARY_DENYLIST.has(FileFormat.ext(meta.name))) return false;

    // Fatal UTF-8 decode — any high-bit sequence that isn't valid UTF-8
    // means this isn't text and the text-channel copy would mangle it.
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      return true;
    } catch (_) {
      return false;
    }
  },

  _copyContent() {
    if (!this.currentResult || !this.currentResult.buffer) {
      this._toast('No file loaded', 'error'); return;
    }
    if (!this._isRawCopyable()) {
      // Menu gates this already, but stay defensive in case it's invoked
      // via a direct keybinding or future code path.
      this._toast('Binary file — use 💾 Save raw file instead', 'error');
      return;
    }
    const bytes = new Uint8Array(this.currentResult.buffer);
    const asText = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    // Stash the original bytes + filename so a same-session paste can
    // recover them byte-for-byte. The Web Clipboard API's text/plain
    // channel normalises CRLF→LF (and a few browsers strip trailing
    // newlines), which silently changes the file hash — a confusing
    // result for a security tool. `_handlePasteEvent` checks this cache
    // first and, if the pasted text matches what we just copied (modulo
    // line-ending normalisation), re-loads the original File instead of
    // a freshly-built clipboard.txt.
    this._lastCopiedMeta = {
      name: (this._fileMeta && this._fileMeta.name) || 'clipboard.txt',
      buffer: this.currentResult.buffer,
      normText: asText.replace(/\r\n/g, '\n'),
    };
    this._copyToClipboard(asText);
  },

  // ── ⚡ Summarize — the report as Markdown, for a person or a model ─────
  _copyAnalysis() {
    if (!this.currentResult || !this.currentResult.buffer || !this.findings) {
      this._toast('No file loaded', 'error'); return;
    }
    // Budget: the Summarize size in Settings (Default / Large / Unlimited).
    // The IOC / STIX / MISP exports are separate (_collectIocs,
    // _buildStix, _buildMisp).
    const report = this._buildAnalysisText(this._getSummaryCharBudget());
    this._copyToClipboard(report);
  },

  // The Summary: the shown file's report (src/report-model.js, built by
  // `_buildReport`) written as Markdown by src/report-markdown.js, within
  // `budget` characters (Infinity for no limit). What it contains and in
  // what order, and how text from the file is fenced, is documented there.
  // App-side it adds only the two preferences the writer takes: how to
  // show nicelisted indicators (`loupe_summary_include_nicelisted`:
  // 'group' | 'omit' | 'inline') and the GeoIP / ASN note for an IP.
  _buildAnalysisText(budget) {
    const f = this.findings;
    if (!f) return '';
    // `_loadFile` tags nicelisted rows; a findings object that bypassed
    // it is tagged here (idempotent).
    if (typeof annotateNicelist === 'function'
        && (f.externalRefs || []).concat(f.interestingStrings || []).some(r => r && typeof r._nicelisted === 'undefined')) {
      annotateNicelist(f);
    }
    const report = this._buildReport();
    if (!report) return '';
    const v = safeStorage.get('loupe_summary_include_nicelisted');
    const nicelisted = (v === 'omit' || v === 'inline') ? v : 'group';
    if (typeof this._resetEnrichIpCache === 'function') this._resetEnrichIpCache();
    const ipInfo = (ip) => {
      if (typeof this._enrichIpForExport !== 'function') return null;
      const enr = this._enrichIpForExport(ip);
      if (!enr) return null;
      return [enr.geoStr, enr.asnStr].filter(Boolean).join(' — ') || null;
    };
    return LoupeReportMarkdown.render(report, { budget, nicelisted, ipInfo });
  },


  // ── Downloads ────────────────────────────────────────────────────────────
  _downloadMacros() {
    const f = this.findings;
    const rawName = (this._fileMeta && this._fileMeta.name) || 'macros';
    const base = rawName.replace(/\.[^.]+$/, '') || 'macros';

    const mods = (f.modules || []).filter(m => m.source);
    if (mods.length) {
      const sep = '='.repeat(60), lines = [];
      for (const mod of mods) { lines.push(`' ${sep}`); lines.push(`' VBA Module: ${mod.name}`); lines.push(`' ${sep}`); lines.push(mod.source); lines.push(''); }
      this._downloadText(lines.join('\n'), base + '_macros.txt', 'text/plain;charset=utf-8');
      this._toast('Macro source downloaded');
    } else if (f.rawBin && f.rawBin.length) {
      this._downloadBytes(f.rawBin, base + '_vbaProject.bin', 'application/octet-stream');
      this._toast('Raw VBA binary downloaded — use olevba/oledump to inspect');
    } else { this._toast('No macro data available', 'error'); }
  },


  // Download every script extracted from the current PDF as a single .js
  // file, with each script separated by a banner comment naming its trigger
  // (e.g. "/OpenAction", "Page 3: K"). Mirrors _downloadMacros' layout so
  // analysts can diff or grep across both macro and PDF-JS dumps the same
  // way. Per-script downloads live on the individual rows in the PDF JS
  // sidebar section — this button is the bulk-export convenience.
  _downloadPdfScripts() {
    const f = this.findings;
    const scripts = (f.metadata && f.metadata.pdfJavaScripts) || [];
    if (!scripts.length) { this._toast('No PDF JavaScript to download', 'error'); return; }
    const rawName = (this._fileMeta && this._fileMeta.name) || 'pdf';
    const base = rawName.replace(/\.[^.]+$/, '') || 'pdf';

    const sep = '='.repeat(60);
    const lines = [];
    scripts.forEach((s, idx) => {
      lines.push(`// ${sep}`);
      lines.push(`// PDF JavaScript #${idx + 1} — ${s.trigger}`);
      lines.push(`// size: ${s.size} bytes · hash: ${s.hash}`);
      if (s.suspicious && s.suspicious.length) {
        lines.push(`// suspicious: ${s.suspicious.join(', ')}`);
      }
      lines.push(`// ${sep}`);
      lines.push(s.source);
      lines.push('');
    });
    this._downloadText(lines.join('\n'), base + '_pdf_javascript.js', 'text/javascript;charset=utf-8');
    this._toast(`${scripts.length} PDF script${scripts.length !== 1 ? 's' : ''} downloaded`);
  },

  _downloadExtracted(refs, fileName) {
    const base = (fileName || 'extracted').replace(/\.[^.]+$/, '');
    const lines = ['Type\tValue\tSeverity', ...refs.map(r => `${r.type}\t${r.url}\t${r.severity}`)];
    this._downloadText(lines.join('\n'), base + '_extracted.txt', 'text/plain;charset=utf-8');
    this._toast('Extracted data downloaded');
  },

  // ── Generic download helpers ─────────────────────────────────────────────
  // Single choke-point for turning text / JSON / raw bytes into a browser
  // download. Every exporter (and the legacy _downloadMacros /
  // _downloadPdfScripts / _downloadExtracted / _saveContent sites, plus
  // attachment / strings-dump / object-carving paths in the renderers)
  // routes through these helpers so the blob-and-anchor dance lives in
  // exactly one place and object URLs are consistently revoked.
  // These thin wrappers exist so app-level call sites read naturally
  // (`this._downloadText(...)`) without having to know about the global
  // `FileDownload` module. The real ceremony lives in `src/file-download.js`
  // so renderers (which don't have `this` = App) share exactly one code path.
  _downloadText(text, filename, mime) {
    window.FileDownload.downloadText(text, filename, mime);
  },

  _downloadBytes(bytes, filename, mime) {
    // Accepts a Uint8Array, ArrayBuffer, or anything Blob's constructor
    // understands. Binary MIME defaults to application/octet-stream.
    window.FileDownload.downloadBytes(bytes, filename, mime);
  },

  _downloadBlob(blob, filename) {
    window.FileDownload.downloadBlob(blob, filename);
  },

  _downloadJson(obj, filename) {
    window.FileDownload.downloadJson(obj, filename);
  },


  // Build "<base>.<suffix>.<ext>" from the loaded file's name, stripping the
  // original extension and sanitising to word-chars so the filename is safe
  // on every OS.
  _exportFilename(suffix, ext) {
    const raw = (this._fileMeta && this._fileMeta.name) || 'loupe';
    const stem = raw.replace(/\.[^.]+$/, '') || 'loupe';
    const safe = stem.replace(/[^\w.\-]+/g, '_');
    return `${safe}.${suffix}.${ext}`;
  },


  // ── Clipboard ────────────────────────────────────────────────────────────
  _copyToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => this._toast('Copied!')).catch(() => this._copyFallback(text));
    } else this._copyFallback(text);
  },

  _copyFallback(text) {
    console.warn('Loupe: _copyFallback is deprecated — execCommand("copy") is removed in modern browsers');
    const ta = document.createElement('textarea'); ta.value = text; ta.style.cssText = 'position:fixed;opacity:0;top:0;left:0;';
    document.body.appendChild(ta); ta.focus(); ta.select();
    try { document.execCommand('copy'); this._toast('Copied!'); } catch (e) { this._toast('Copy failed', 'error'); }
    document.body.removeChild(ta);
  },

  // ── Clear file ────────────────────────────────────────────────────────────
  _clearFile(opts) {
    if (this._scratchCurrent) this._scratchHide();
    // Reset viewer
    document.getElementById('page-container').innerHTML = '';
    // Restore drop zone
    const dz = document.getElementById('drop-zone');
    dz.className = ''; dz.innerHTML = this._dropZoneHtml || '';
    // Hide close button + viewer toolbar. Breadcrumbs get hidden via
    // _renderBreadcrumbs() below once _fileMeta is cleared.
    document.getElementById('btn-close').classList.add('hidden');
    document.getElementById('viewer-toolbar').classList.add('hidden');

    document.getElementById('doc-search').value = '';
    if (this._clearSearch) this._clearSearch();
    // Close sidebar and clear its content; reset locked width for fresh auto-sizing.
    // Also clear the JAR-specific sidebar-clamp marker so the next (non-JAR) file
    // gets the regular 50vw ceiling back.
    if (this.sidebarOpen) this._toggleSidebar();
    document.body.classList.remove('jar-active');
    document.getElementById('sidebar').style.width = '';

    document.getElementById('sb-body').innerHTML = '';
    this._paintRiskBanner(null);
    // Reset state
    this.findings = null; this.fileHashes = null;
    this._yaraResults = null;
    this._fileMeta = null;
    // Copy-content cache holds a reference to the previous file's
    // ArrayBuffer (for same-session paste round-trip). Without clearing
    // it, every load/clear cycle leaks the full buffer.
    this._lastCopiedMeta = null;
    // ── currentResult teardown + render-epoch fence ───────────────────────
    // Drop the entire RenderRoute result in one assignment. Every renderer
    // and per-format helper reads its file bytes / parsed binary / yara
    // buffer through `this.currentResult.{buffer, yaraBuffer, binary}`, so
    // nulling the wrapper transparently clears all four channels at once.
    // Routing through `_setRenderResult` also bumps `_renderEpoch`, which
    // fences any continued in-flight work from the just-cleared file's
    // renderer (an EVTX chunk loop, an OneNote inflate) — when it finally
    // checks the captured epoch it sees a stale value and no-ops on its
    // `app.findings` / `currentResult` writes.
    this._setRenderResult(null);
    // `keepWorkspace`: ✕ and failed loads hide the view but keep the
    // open-file list. Every other caller empties it.
    if (!(opts && opts.keepWorkspace)) {
      LoupeWorkspace.clear(this.workspace);
      this._workspaceViewClosed = false;
    }
    this._renderWorkspaceBar();

    // ── Stale-load guard reset ────────────────────────────────────────────
    // `_loadToken` is the monotonic counter `_loadFile` bumps on every
    // invocation; deferred mutations (pdf-worker QR decode, async overlay
    // SHA-256, OneNote inflate, etc.) capture it and pass it to
    // `App.updateFindings({...}, { token })` so a stranded post-close
    // mutation no-ops instead of painting into the next file's findings.
    // Reset to 0 here so a deferred call queued *during* the now-cleared
    // load doesn't accidentally match the next file's first token of 1.
    // `_currentAnalyzer` was stashed by `_loadFile` so the deferred
    // sidebar refresh can re-render with the same DOCX `SecurityAnalyzer`
    // instance — null it on close. `_pendingSbSections` /
    // `_sbRefreshScheduled` are the microtask coalescing flags; clear so
    // a stale microtask doesn't try to repaint the sidebar after teardown.
    this._loadToken = 0;
    this._currentAnalyzer = null;
    this._pendingSbSections = null;
    this._sbRefreshScheduled = false;

    // ── Sidebar highlight teardown ────────────────────────────────────────
    // Pending highlight timers hold closures over stale findings / DOM
    // refs. The *ActiveView properties reference the old file's
    // GridViewer — without clearing them, the entire old view (and its
    // row data) stays alive until the 5 s timer fires.
    if (this._matchHighlightTimer) { clearTimeout(this._matchHighlightTimer); this._matchHighlightTimer = null; }
    if (this._iocEvtxHighlightTimer) { clearTimeout(this._iocEvtxHighlightTimer); this._iocEvtxHighlightTimer = null; }
    this._yaraHighlightActiveView = null;
    this._iocCsvHighlightActiveView = null;

    // Clear navigation stack and hide breadcrumbs. Routes through the
    // single-owner reset (`_resetNavStack` in app-core.js, H6) so the
    // breadcrumb repaint is centralised — we just need to ensure the
    // post-clear repaint still picks up the now-null `_fileMeta` (the
    // helper repaints internally; this duplicate call is the
    // belt-and-braces no-op for any future helper short-circuit).
    this._resetNavStack();

    // Remove pan cursor
    document.getElementById('viewer').classList.remove('pannable');
    // Reset zoom
    this._setZoom(100);
  },

  // ── Viewer pan (click-and-drag) ───────────────────────────────────────────
  _setupViewerPan() {
    const viewer = document.getElementById('viewer');
    let isPanning = false, startX, startY, scrollL, scrollT;
    viewer.addEventListener('mousedown', e => {
      // Only pan if a document is loaded (drop zone hidden) and not on interactive elements
      const dz = document.getElementById('drop-zone');
      if (!dz.classList.contains('has-document')) return;
      const tag = e.target.tagName;
      if (tag === 'BUTTON' || tag === 'INPUT' || tag === 'A' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (e.target.closest('.zoom-fab') || e.target.closest('.tb-btn') || e.target.closest('.copy-url-btn')) return;
      // Don't pan when the user is starting a text selection on any
      // text-centric viewer. These containers have their own scrolling and
      // should let the browser's native text-select gesture win.
      if (
        e.target.closest('.plaintext-scroll') ||
        // Any renderer that emits a line-numbered source table uses the
        // `.plaintext-table` marker (osascript / JXA / AppleScript, etc.).
        // Matching on the table itself — not just the wrapper — lets future
        // renderers reuse the layout without inventing new exclusions.
        e.target.closest('.plaintext-table') ||
        e.target.closest('.plaintext-virtual') ||
        e.target.closest('.sheet-content-area') ||
        e.target.closest('.csv-scroll') ||
        e.target.closest('.evtx-scroll') ||
        e.target.closest('.evtx-detail-pane') ||
        e.target.closest('.csv-detail-pane') ||
        e.target.closest('.sqlite-scroll') ||
        e.target.closest('.eml-body') ||
        e.target.closest('.rtf-text') ||
        e.target.closest('.doc-text') ||
        e.target.closest('.msg-body') ||
        e.target.closest('.user-select-text') ||
        e.target.closest('pre') ||
        e.target.closest('code')
      ) return;
      // Never start a pan if the user is already in a drag-select gesture.
      if (window.getSelection && window.getSelection().toString().length > 0) return;
      isPanning = true;

      startX = e.clientX; startY = e.clientY;
      scrollL = viewer.scrollLeft; scrollT = viewer.scrollTop;
      viewer.classList.add('panning');
      e.preventDefault();
    });
    window.addEventListener('mousemove', e => {
      if (!isPanning) return;
      viewer.scrollLeft = scrollL - (e.clientX - startX);
      viewer.scrollTop = scrollT - (e.clientY - startY);
    });
    window.addEventListener('mouseup', () => {
      if (!isPanning) return;
      isPanning = false;
      viewer.classList.remove('panning');
    });

    // ── Double-click to select whole non-whitespace token ─────────────────
    // Browsers stop word-selection at punctuation (/, ., :, -, _, =), which
    // splits URLs, hashes, base64 blobs, file paths, registry keys, etc.
    // In "codey" viewers (monospace font) we expand the native selection
    // outward to the nearest whitespace/block boundary so the full token
    // highlights even when it wraps across multiple visual lines via
    // word-break: break-all.
    this._setupViewerDoubleClickSelect(viewer);
  },

  // ── Double-click whole-token select in monospace viewers ─────────────────
  _setupViewerDoubleClickSelect(viewer) {
    const WS_RE = /[\s\u00a0\u200b\u200c\u200d]/;

    const isBoundaryEl = el => {
      if (!el || el.nodeType !== 1) return false;
      if (el.tagName === 'BR' || el.tagName === 'HR') return true;
      const d = getComputedStyle(el).display;
      return d && d !== 'inline' && d !== 'inline-block' && d !== 'inline-flex' && d !== 'contents';
    };

    const findBlockAncestor = (el, root) => {
      let cur = el;
      while (cur && cur !== root) {
        if (cur.nodeType === 1) {
          const t = cur.tagName;
          if (t === 'PRE' || t === 'CODE' || t === 'TD' || t === 'TH' || t === 'LI' ||
            t === 'P' || t === 'DT' || t === 'DD' || t === 'BLOCKQUOTE') return cur;
          const d = getComputedStyle(cur).display;
          if (d && d !== 'inline' && d !== 'inline-block' && d !== 'inline-flex' && d !== 'contents') return cur;
        }
        cur = cur.parentNode;
      }
      return root;
    };

    // Walk to previous text node in document order, bounded by `block`.
    // Returns null if a block/BR boundary is crossed first.
    const prevTextInBlock = (node, block) => {
      const walker = document.createTreeWalker(block, NodeFilter.SHOW_ALL);
      walker.currentNode = node;
      let cur;
      while ((cur = walker.previousNode())) {
        if (cur.nodeType === 1 && isBoundaryEl(cur)) return null;
        if (cur.nodeType === Node.TEXT_NODE) return cur;
      }
      return null;
    };

    const nextTextInBlock = (node, block) => {
      const walker = document.createTreeWalker(block, NodeFilter.SHOW_ALL);
      walker.currentNode = node;
      let cur;
      while ((cur = walker.nextNode())) {
        if (cur.nodeType === 1 && isBoundaryEl(cur)) return null;
        if (cur.nodeType === Node.TEXT_NODE) return cur;
      }
      return null;
    };

    viewer.addEventListener('dblclick', e => {
      const target = e.target;
      if (!target || target.nodeType !== 1) return;

      // Skip form controls — they have their own selection model.
      const tag = target.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (target.isContentEditable || target.closest('[contenteditable="true"]')) return;

      // Skip the hex dump: there, a single byte/offset is the useful unit.
      if (target.closest('.hex-dump')) return;

      // Only apply in "codey" contexts — elements rendered in a monospace
      // font. This covers URLs in IOCs, hashes, paths, registry keys,
      // base64 blobs, plaintext viewer, pre/code blocks, table cells in
      // evtx/csv/sqlite detail panes, PGP/x509 fingerprints, etc.
      const ff = getComputedStyle(target).fontFamily || '';
      if (!/mono|consolas|menlo|monaco|courier|fira|sf mono/i.test(ff)) return;

      const sel = window.getSelection();
      if (!sel || sel.rangeCount === 0) return;
      const range = sel.getRangeAt(0);
      if (range.collapsed) return;

      const block = findBlockAncestor(target, viewer);

      // Expand start backward through non-whitespace.
      let startNode = range.startContainer;
      let startOffset = range.startOffset;
      while (startNode && startNode.nodeType === Node.TEXT_NODE) {
        const data = startNode.data;
        while (startOffset > 0 && !WS_RE.test(data[startOffset - 1])) startOffset--;
        if (startOffset > 0) break;
        const prev = prevTextInBlock(startNode, block);
        if (!prev) break;
        startNode = prev;
        startOffset = prev.data.length;
      }

      // Expand end forward through non-whitespace.
      let endNode = range.endContainer;
      let endOffset = range.endOffset;
      while (endNode && endNode.nodeType === Node.TEXT_NODE) {
        const data = endNode.data;
        while (endOffset < data.length && !WS_RE.test(data[endOffset])) endOffset++;
        if (endOffset < data.length) break;
        const next = nextTextInBlock(endNode, block);
        if (!next) break;
        endNode = next;
        endOffset = 0;
      }

      try {
        const newRange = document.createRange();
        newRange.setStart(startNode, startOffset);
        newRange.setEnd(endNode, endOffset);
        sel.removeAllRanges();
        sel.addRange(newRange);
      } catch (_) { /* bail quietly on any DOM hiccup */ }
    });
  },

  // ── Zoom / theme / loading / toast ────────────────────────────────────────

  _setZoom(z) {
    this.zoom = Math.min(200, Math.max(50, z));
    document.getElementById('zoom-level').textContent = `${this.zoom}%`;
    document.getElementById('page-container').style.transform = `scale(${this.zoom / 100})`;
  },

  // ── Theme system ─────────────────────────────────────────────────────────
  // Apply a theme by id. Looks the theme up in THEMES, wipes any previous
  // `theme-*` + `dark` classes, then re-applies the new ones. Persists the
  // choice to localStorage (same pattern as uploaded YARA rules) so the user
  // sees the same theme across reloads.
  //
  // The sole UI surface is the tile grid in the ⚙ Settings dialog
  // (`app-settings.js` → `_renderSettingsTab`); the legacy toolbar dropdown
  // has been retired.
  _setTheme(id) {
    const theme = THEMES.find(t => t.id === id) || THEMES.find(t => t.id === _DEFAULT_THEME);
    const body = document.body;
    // Remove any previously-applied theme-* class
    for (const cls of Array.from(body.classList)) {
      if (cls.startsWith('theme-')) body.classList.remove(cls);
    }
    body.classList.add('theme-' + theme.id);
    body.classList.toggle('dark', !!theme.dark);
    this.dark = !!theme.dark;     // kept for any legacy callers
    this._themeId = theme.id;

    safeStorage.set(_THEME_PREF_KEY, theme.id);
  },


  // Apply the persisted theme on startup. Call this in App.init().
  //
  // Priority:
  //   1. The explicit `localStorage.loupe_theme` value (if present and valid).
  //   2. The OS `prefers-color-scheme` hint on FIRST boot only (no saved
  //      pref yet) — 'dark' maps to `_DEFAULT_THEME`, 'light' maps to
  //      `'light'`. Matches what the FOUC-prevention inline script in
  //      build.py does so the class set in <head> never changes on first
  //      paint.
  //   3. Hard-coded fallback (`_DEFAULT_THEME` = 'dark').
  //
  // The FOUC-prevention script in build.py's <head> resolves the same
  // priority and sets the theme + dark classes on <body> before CSS
  // applies, so `_initTheme` is mostly a re-apply + internal-state sync.
  _initTheme() {
    const saved = safeStorage.get(_THEME_PREF_KEY);
    let id;
    if (saved && THEMES.some(t => t.id === saved)) {
      id = saved;
    } else {
      // First boot — honour the OS preference. `matchMedia` is not
      // available in e.g. old embedded WebViews, hence the guard.
      let prefersLight = false;
      try {
        prefersLight = !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);
      } catch (_) { /* matchMedia unavailable */ }
      id = prefersLight ? 'light' : _DEFAULT_THEME;
    }
    this._setTheme(id);
  },



  _setLoading(on) {
    const el = document.getElementById('loading');
    if (on) {
      // Pick the active phrase pool. The selection-decode flow
      // (`src/app/app-selection-decode.js`) sets
      // `el.dataset.mode = 'decode'` before calling `_setLoading(true)`
      // so the kitchen-sink decode run shows decode-themed phrases
      // instead of the generic analyser pool. CSS in core.css hides
      // the unused pool. We shuffle whichever pool is active so the
      // phrase order on each load is fresh.
      const sel = el.dataset.mode === 'decode'
        ? '.loading-msg .lm-decode'
        : '.loading-msg .lm';
      const spans = el.querySelectorAll(sel);
      const indices = Array.from({length: spans.length}, (_, i) => i);
      for (let i = indices.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        const tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
      }
      spans.forEach((s, i) => s.style.setProperty('--i', indices[i]));
    } else {
      // Clear the mode flag so the next `_setLoading(true)` falls back
      // to the default analyser phrase pool. Without this the decode
      // pool would stay armed across the next file load.
      try { delete el.dataset.mode; } catch (_) { el.dataset.mode = ''; }
      // Clear any progress subtitle a previous caller (e.g.
      // `timeline-router.js`'s live row-count) wrote into the overlay.
      // The element is hidden via `:empty` in core.css so leaving stale
      // text would surface on the next loading run.
      const sub = document.getElementById('loading-subtitle');
      if (sub) sub.textContent = '';
    }
    el.classList.toggle('hidden', !on);
  },

  // Set the optional progress subtitle below the rotating phrase pool.
  // Pass an empty string (or `null`) to clear. Callers MUST clear when
  // their phase ends; `_setLoading(false)` also clears defensively.
  // No-op when the loading overlay isn't in the DOM (test environments).
  _setLoadingSubtitle(text) {
    const sub = document.getElementById('loading-subtitle');
    if (!sub) return;
    sub.textContent = (text == null) ? '' : String(text);
  },


  _toast(msg, type = 'info') {
    const t = document.getElementById('toast'); t.textContent = msg;
    t.className = type === 'error' ? 'toast-error' : ''; t.classList.remove('hidden');
    setTimeout(() => t.classList.add('hidden'), 3000);
  },

  _fmtBytes(b) { return fmtBytes(b || 0); },

  // ── Document content search ───────────────────────────────────────────────
  _setupSearch() {
    const input = document.getElementById('doc-search');
    const countEl = document.getElementById('doc-search-count');
    const prevBtn = document.getElementById('doc-search-prev');
    const nextBtn = document.getElementById('doc-search-next');
    let marks = [], currentIdx = -1;

    const clearHighlights = () => {
      for (const m of document.querySelectorAll('#page-container mark.search-hl')) {
        const p = m.parentNode;
        p.replaceChild(document.createTextNode(m.textContent), m);
        p.normalize();
      }
      marks = []; currentIdx = -1;
      countEl.textContent = '';
    };

    const doSearch = () => {
      clearHighlights();
      const q = input.value.trim();
      if (!q) return;

      const container = document.getElementById('page-container');
      const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
      const textNodes = [];
      while (walker.nextNode()) textNodes.push(walker.currentNode);

      const qLower = q.toLowerCase();
      for (const node of textNodes) {
        const text = node.textContent;
        const lower = text.toLowerCase();
        let idx = lower.indexOf(qLower);
        if (idx === -1) continue;
        const frag = document.createDocumentFragment();
        let lastIdx = 0;
        while (idx !== -1) {
          if (idx > lastIdx) frag.appendChild(document.createTextNode(text.slice(lastIdx, idx)));
          const mark = document.createElement('mark');
          mark.className = 'search-hl';
          mark.textContent = text.slice(idx, idx + q.length);
          frag.appendChild(mark);
          lastIdx = idx + q.length;
          idx = lower.indexOf(qLower, lastIdx);
        }
        if (lastIdx < text.length) frag.appendChild(document.createTextNode(text.slice(lastIdx)));
        node.parentNode.replaceChild(frag, node);
      }

      marks = Array.from(document.querySelectorAll('#page-container mark.search-hl'));
      if (marks.length) {
        currentIdx = 0;
        marks[0].classList.add('search-hl-current');
        marks[0].scrollIntoView({ behavior: 'smooth', block: 'center' });
        countEl.textContent = `1 / ${marks.length}`;
      } else {
        countEl.textContent = '0 results';
      }
    };

    const goTo = (dir) => {
      if (!marks.length) return;
      marks[currentIdx].classList.remove('search-hl-current');
      currentIdx = (currentIdx + dir + marks.length) % marks.length;
      marks[currentIdx].classList.add('search-hl-current');
      marks[currentIdx].scrollIntoView({ behavior: 'smooth', block: 'center' });
      countEl.textContent = `${currentIdx + 1} / ${marks.length}`;
    };

    let timer;
    input.addEventListener('input', () => {
      clearTimeout(timer);
      timer = setTimeout(doSearch, 300);
    });

    input.addEventListener('keydown', e => {
      if (e.key === 'Enter') {
        e.preventDefault();
        if (e.shiftKey) goTo(-1); else goTo(1);
      }
      if (e.key === 'Escape') {
        input.value = '';
        clearHighlights();
        input.blur();
      }
    });

    // Navigation button handlers
    prevBtn.addEventListener('click', () => goTo(-1));
    nextBtn.addEventListener('click', () => goTo(1));

    // Expose clear for _clearFile
    this._clearSearch = clearHighlights;
  },

  // ── Help / About dialog ───────────────────────────────────────────────────
  //
  // The Help pane lives in the unified Settings dialog (see app-settings.js).
  // This section used to own a standalone `.help-overlay` modal built by
  // `_openHelpDialog`; that code moved to `_renderHelpTab` and the old
  // entry-point keyboard shortcut (`?` / `H`) now routes through
  // `_openSettingsDialog('help')` — wired in app-core.js.

  // ── Version check (from ?v= query parameter) ─────────────────────────────
  _checkVersionParam() {
    const params = new URLSearchParams(window.location.search);
    const incoming = params.get('v');
    if (!incoming) return;

    // Strip leading 'v' prefix if present
    const remoteVersion = incoming.replace(/^v/, '');
    const localVersion = typeof LOUPE_VERSION !== 'undefined' ? LOUPE_VERSION : 'dev';

    // Clean the URL so the popup doesn't reappear on refresh
    const cleanUrl = window.location.pathname + window.location.hash;
    window.history.replaceState(null, '', cleanUrl);

    // Compare versions (YYYYMMDD.HHMM format). Split on '.' to compare
    // the date and time parts independently as integers, avoiding float
    // precision issues where parseFloat('20260424.1400') silently drops
    // the trailing zero, producing wrong comparisons for certain HHMM values.
    const _vparts = (v) => { const p = String(v).split('.'); return [parseInt(p[0], 10) || 0, parseInt(p[1], 10) || 0]; };
    const [rDate, rTime] = _vparts(remoteVersion);
    const [lDate, lTime] = _vparts(localVersion);
    const isUpToDate = localVersion !== 'dev' && (rDate > lDate || (rDate === lDate && rTime >= lTime));

    // Build popup using createElement/textContent so the `?v=` query param
    // (attacker-controlled) can never reach the DOM as HTML. CodeQL flags the
    // previous innerHTML template form (alerts js/xss-through-dom #64, #65)
    // because the `incoming` value is interpolated into an HTML template
    // string — even though LOUPE_VERSION is a build constant, the
    // remoteVersion pathway is not. Using textContent here neutralises both.
    const overlay = document.createElement('div');
    overlay.className = 'help-overlay update-check-overlay';

    const dialog = document.createElement('div');
    dialog.className = 'update-dialog';

    const icon = document.createElement('div');
    icon.className = isUpToDate ? 'update-icon update-icon-ok' : 'update-icon update-icon-new';
    icon.textContent = isUpToDate ? '✅' : '🔄';
    dialog.appendChild(icon);

    const title = document.createElement('h2');
    title.className = 'update-title';
    title.textContent = isUpToDate ? "You're up to date!" : 'New update available!';
    dialog.appendChild(title);

    const detail = document.createElement('p');
    detail.className = 'update-detail';
    if (isUpToDate) {
      detail.appendChild(document.createTextNode('Your version '));
      const s = document.createElement('strong');
      s.textContent = 'v' + remoteVersion;
      detail.appendChild(s);
      detail.appendChild(document.createTextNode(' matches the latest release.'));
    } else {
      detail.appendChild(document.createTextNode('You have '));
      const s1 = document.createElement('strong');
      s1.textContent = 'v' + remoteVersion;
      detail.appendChild(s1);
      detail.appendChild(document.createTextNode(' — the latest version is '));
      const s2 = document.createElement('strong');
      s2.textContent = 'v' + localVersion;
      detail.appendChild(s2);
      detail.appendChild(document.createTextNode('.'));
    }
    dialog.appendChild(detail);

    const closeBtn = document.createElement('button');
    closeBtn.className = 'update-btn update-btn-close';
    closeBtn.textContent = 'Close';

    if (isUpToDate) {
      dialog.appendChild(closeBtn);
    } else {
      const actions = document.createElement('div');
      actions.className = 'update-actions';
      const dl = document.createElement('a');
      dl.className = 'update-btn update-btn-download';
      // Static constant — not attacker-derived — so it's safe as an href.
      dl.href = 'https://github.com/Loupe-tools/Loupe/releases/latest/download/loupe.html';
      dl.target = '_blank';
      dl.rel = 'noopener';
      dl.textContent = '⬇️ Download Latest';
      actions.appendChild(dl);
      actions.appendChild(closeBtn);
      dialog.appendChild(actions);
    }

    overlay.appendChild(dialog);
    document.body.appendChild(overlay);

    // Close handlers
    const close = () => { if (overlay.parentNode) overlay.remove(); };
    overlay.querySelector('.update-btn-close').addEventListener('click', close);
    overlay.addEventListener('click', e => { if (e.target === overlay) close(); });
    const escHandler = e => { if (e.key === 'Escape') { close(); document.removeEventListener('keydown', escHandler); } };
    document.addEventListener('keydown', escHandler);
  },

  // ════════════════════════════════════════════════════════════════════════
  // Open menu — "Open" dropdown hosting File / Folder picker entries
  // ════════════════════════════════════════════════════════════════════════
  //
  // The toolbar's `Open` button opens a two-item menu:
  //   • "Open file…"   → triggers the hidden `#file-input` (`multiple`,
  //                      `accept` extension list).
  //   • "Open folder…" → triggers the hidden `#folder-input`
  //                      (`webkitdirectory multiple`), which flattens
  //                      the directory tree into `webkitRelativePath`
  //                      leaves — consumed by
  //                      `_ingestFolderFromRelativePaths`.
  //
  // The Folder entry exists because drag-dropping a folder on macOS
  // Chrome fails intermittently with a Chromium bug: `readEntries()` on
  // a `webkitGetAsEntry()` directory throws
  //   `EncodingError: A URI supplied to the API was malformed...`
  // for some folder drops (appears to correlate with APFS / quarantined
  // / iCloud-backed paths). The `webkitdirectory` input uses a
  // completely different code path in Chromium and is not affected.
  //
  // Styling reuses `.tb-menu` / `.tb-menu-item` (same classes as the
  // Export menu) so no new CSS is needed.

  _getOpenMenuItems() {
    return [
      { id: 'open-file', icon: 'file', label: 'Open file…', action: () => {
        const fi = document.getElementById('file-input');
        if (fi) fi.click();
      }},
      { id: 'open-folder', icon: 'folder', label: 'Open folder…', action: () => {
        const fi = document.getElementById('folder-input');
        if (fi) fi.click();
      }},
      { id: 'open-scratchpad', icon: 'scratchpad', label: 'Scratchpad', action: () => this._scratchOpen(null, null) },
    ];
  },

  _buildOpenMenu() {
    const menu = document.getElementById('open-menu');
    if (!menu) return;
    menu.innerHTML = '';
    menu.setAttribute('role', 'menu');
    for (const item of this._getOpenMenuItems()) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'tb-menu-item';
      btn.dataset.openId = item.id;
      btn.setAttribute('role', 'menuitem');
      const iconSpan = document.createElement('span');
      iconSpan.className = 'tb-menu-icon';
      fillIconSlot(iconSpan, item.icon);
      btn.appendChild(iconSpan);
      const labelSpan = document.createElement('span');
      labelSpan.className = 'tb-menu-label';
      labelSpan.textContent = item.label;
      btn.appendChild(labelSpan);
      btn.addEventListener('click', () => {
        this._closeOpenMenu();
        try { item.action(); }
        catch (err) {
          console.error('Open menu action failed:', err);
          this._toast('Couldn’t open picker — see console', 'error');
        }
      });
      menu.appendChild(btn);
    }
  },

  _openOpenMenu() {
    this._buildOpenMenu();
    const menu = document.getElementById('open-menu');
    const btn = document.getElementById('btn-open');
    if (!menu || !btn) return;
    menu.classList.remove('hidden');
    btn.setAttribute('aria-expanded', 'true');
    const onDocDown = e => {
      if (menu.contains(e.target) || btn.contains(e.target)) return;
      this._closeOpenMenu();
    };
    const onEsc = e => { if (e.key === 'Escape') this._closeOpenMenu(); };
    this._openMenuDismiss = () => {
      document.removeEventListener('mousedown', onDocDown, true);
      document.removeEventListener('keydown', onEsc, true);
      this._openMenuDismiss = null;
    };
    setTimeout(() => {
      document.addEventListener('mousedown', onDocDown, true);
      document.addEventListener('keydown', onEsc, true);
    }, 0);
  },

  _closeOpenMenu() {
    const menu = document.getElementById('open-menu');
    const btn = document.getElementById('btn-open');
    if (menu) menu.classList.add('hidden');
    if (btn) btn.setAttribute('aria-expanded', 'false');
    if (this._openMenuDismiss) this._openMenuDismiss();
  },

  _toggleOpenMenu() {
    const menu = document.getElementById('open-menu');
    if (menu && !menu.classList.contains('hidden')) this._closeOpenMenu();
    else this._openOpenMenu();
  },

  // ════════════════════════════════════════════════════════════════════════
  // Export menu — shared entrypoint for every on-disk / clipboard export
  // ════════════════════════════════════════════════════════════════════════
  //
  // The toolbar's `📤 Export ▾` button opens a single dropdown that hosts
  // six actions: two raw-file passthroughs (the only true download is
  // Save-raw-file, carried over from the legacy `💾 Save` pill), plus four
  // clipboard-bound threat-intel exports (STIX 2.1 bundle, MISP event,
  // IOCs as JSON, IOCs as CSV). Plaintext / Markdown report exports were
  // removed because they duplicated the ⚡ Summary toolbar button's output.
  // All click handlers are wrapped in a single try/catch that toasts
  // "Export failed — see console" so a broken exporter never silently
  // breaks the menu.
  //
  // Styling reuses `.tb-menu` / `.tb-menu-item` verbatim (same classes as
  // the theme picker) so all four Loupe themes render it correctly with
  // zero new CSS.

  // Items: [{ id, icon, label, separator?, action: fn }]
  // `id` lets _setExportEnabled per-item-disable future file-specific
  // entries; unused for now but worth having.
  // The ⚡ Summary toolbar button (outside the dropdown) already copies the
  // plaintext/markdown analysis report, so Save/Copy-plaintext/Copy-markdown
  // would be duplicates. Save-raw-file is the only true download; everything
  // else in the dropdown goes to the clipboard so analysts can paste straight
  // into a ticket / TIP.
  _getExportMenuItems() {
    return [
      { id: 'save-raw', icon: 'download', label: 'Save raw file', action: () => this._saveContent() },
      // `enabled` is re-evaluated on every menu open (see _buildExportMenu)
      // so the "Copy raw content" row greys out for binary formats that
      // can't survive a clipboard text round-trip. Tooltip spells out the
      // canonical alternative (💾 Save raw file) so users understand why.
      {
        id: 'copy-raw', icon: 'clipboard', label: 'Copy raw content', action: () => this._copyContent(),
        enabled: () => this._isRawCopyable(),
        disabledTooltip: 'Binary file — use 💾 Save raw file instead',
      },
      { separator: true },
      { id: 'stix', icon: 'share', label: 'Copy STIX 2.1 bundle (JSON)', action: () => this._exportStix() },
      { id: 'misp', icon: 'share', label: 'Copy MISP event (JSON)', action: () => this._exportMisp() },
      { id: 'iocs-json', icon: 'clipboard', label: 'Copy IOCs as JSON', action: () => this._exportIocsJson() },
      { id: 'iocs-csv', icon: 'clipboard', label: 'Copy IOCs as CSV', action: () => this._exportIocsCsv() },
      { separator: true },
      { id: 'report-json', icon: 'clipboard', label: 'Copy report as JSON', action: () => this._exportReportJson() },
    ];
  },


  // Rebuilt on every open so per-file `enabled()` predicates (e.g. the
  // "Copy raw content" gate that depends on whether the loaded buffer is
  // text) are re-evaluated against the currently-loaded file rather than
  // being frozen at first-open time.
  _buildExportMenu() {
    const menu = document.getElementById('export-menu');
    if (!menu) return;
    menu.innerHTML = '';
    menu.setAttribute('role', 'menu');
    for (const item of this._getExportMenuItems()) {
      if (item.separator) {
        const sep = document.createElement('div');
        sep.className = 'tb-menu-separator';
        sep.setAttribute('role', 'separator');
        menu.appendChild(sep);
        continue;
      }
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'tb-menu-item';
      btn.dataset.exportId = item.id;
      btn.setAttribute('role', 'menuitem');
      const iconSpan = document.createElement('span');
      iconSpan.className = 'tb-menu-icon';
      fillIconSlot(iconSpan, item.icon);
      btn.appendChild(iconSpan);
      const labelSpan = document.createElement('span');
      labelSpan.className = 'tb-menu-label';
      labelSpan.textContent = item.label;
      btn.appendChild(labelSpan);
      const isEnabled = item.enabled ? !!item.enabled() : true;
      if (!isEnabled) {
        btn.disabled = true;
        btn.setAttribute('aria-disabled', 'true');
        btn.classList.add('tb-menu-item-disabled');
        if (item.disabledTooltip) btn.title = item.disabledTooltip;
      }
      btn.addEventListener('click', () => {
        if (btn.disabled) return;
        this._closeExportMenu();
        try {
          item.action();
        } catch (err) {
          console.error('Export failed:', err);
          this._toast('Export failed — see console', 'error');
        }
      });
      menu.appendChild(btn);
    }
  },

  _openExportMenu() {
    this._buildExportMenu();
    const menu = document.getElementById('export-menu');
    const btn = document.getElementById('btn-export');
    if (!menu || !btn) return;
    menu.classList.remove('hidden');
    btn.setAttribute('aria-expanded', 'true');
    const onDocDown = e => {
      if (menu.contains(e.target) || btn.contains(e.target)) return;
      this._closeExportMenu();
    };
    const onEsc = e => { if (e.key === 'Escape') this._closeExportMenu(); };
    this._exportMenuDismiss = () => {
      document.removeEventListener('mousedown', onDocDown, true);
      document.removeEventListener('keydown', onEsc, true);
      this._exportMenuDismiss = null;
    };
    setTimeout(() => {
      document.addEventListener('mousedown', onDocDown, true);
      document.addEventListener('keydown', onEsc, true);
    }, 0);
  },

  _closeExportMenu() {
    const menu = document.getElementById('export-menu');
    const btn = document.getElementById('btn-export');
    if (menu) menu.classList.add('hidden');
    if (btn) btn.setAttribute('aria-expanded', 'false');
    if (this._exportMenuDismiss) this._exportMenuDismiss();
  },

  _toggleExportMenu() {
    const menu = document.getElementById('export-menu');
    if (menu && !menu.classList.contains('hidden')) this._closeExportMenu();
    else this._openExportMenu();
  },

  // ════════════════════════════════════════════════════════════════════════
  // Threat-intel exporters — all copy to clipboard
  // ════════════════════════════════════════════════════════════════════════
  //
  // Every exporter here writes to the clipboard (no file dialog) so the
  // analyst's one-click flow is "Export → paste into ticket/TIP". The
  // ⚡ Summary button handles plaintext/Markdown reports, so we deliberately
  // don't duplicate that here. _saveContent() (💾 Save raw file) is the
  // only true download in the dropdown.

  _exportIocsJson() {
    if (!this.findings) { this._toast('No file loaded', 'error'); return; }
    const iocs = this._collectIocs();
    const payload = {
      schemaVersion: 1,
      generatedAt: new Date().toISOString(),
      tool: { name: 'Loupe', version: (typeof LOUPE_VERSION !== 'undefined' ? LOUPE_VERSION : 'dev') },
      file: this._fileSourceRecord(),
      // `geo` and `asn` are optional fields, only emitted for IPv4 IOCs
      // when the corresponding GeoIP / ASN provider returned a record.
      // Schema stays at v1 — v1 readers that ignore unknown keys keep
      // working unchanged. See `_collectIocs` for the source of truth.
      iocs: iocs.map(i => {
        const out = {
          type: i.type, value: i.value, severity: i.severity || 'info',
          note: i.note || '', source: i.source || '',
        };
        if (i.geo) out.geo = i.geo;
        if (i.asn) out.asn = i.asn;
        return out;
      }),
    };
    this._copyToClipboard(JSON.stringify(payload, null, 2));
    this._toast(iocs.length
      ? `${iocs.length} IOC${iocs.length !== 1 ? 's' : ''} copied as JSON`
      : 'No IOCs — empty JSON copied');
  },

  _exportIocsCsv() {
    if (!this.findings) { this._toast('No file loaded', 'error'); return; }
    const iocs = this._collectIocs();
    const csv = this._buildIocsCsv(iocs);
    this._copyToClipboard(csv);
    this._toast(iocs.length
      ? `${iocs.length} IOC${iocs.length !== 1 ? 's' : ''} copied as CSV`
      : 'No IOCs — empty CSV copied');
  },

  _exportStix() {
    if (!this.findings) { this._toast('No file loaded', 'error'); return; }
    this._buildStixBundle().then(bundle => {
      this._copyToClipboard(JSON.stringify(bundle, null, 2));
      this._toast('STIX 2.1 bundle copied to clipboard');
    }).catch(err => {
      console.error('Export failed:', err);
      this._toast('Export failed — see console', 'error');
    });
  },

  _exportMisp() {
    if (!this.findings) { this._toast('No file loaded', 'error'); return; }
    const event = this._buildMispEvent();
    this._copyToClipboard(JSON.stringify(event, null, 2));
    this._toast('MISP event copied to clipboard');
  },


  // ════════════════════════════════════════════════════════════════════════
  // Shared IOC collection + CSV builder
  // ════════════════════════════════════════════════════════════════════════
  //
  // All threat-intel exporters (STIX, MISP, IOC JSON, IOC CSV) consume the
  // same flat list produced here. Each entry has a normalised STIX-style
  // sub-type in `.stixType` (e.g. 'url', 'ipv4', 'hash-sha256') so the
  // downstream builders don't re-implement classification.

  _collectIocs() {
    const f = this.findings || {};
    const allRefs = [...(f.externalRefs || []), ...(f.interestingStrings || [])];
    const detectionTypes = new Set([IOC.YARA, IOC.PATTERN, IOC.INFO]);
    const seen = new Set();
    const out = [];
    // Defensive: in the unlikely case `_loadFile` skipped the canonical
    // tagging step (e.g. a test harness invoking `App._buildStixBundle`
    // directly on a constructed findings shape), make sure every ref has
    // `_nicelisted` set before we start collecting. Cheap idempotent op.
    if (typeof annotateNicelist === 'function'
        && allRefs.some(r => r && typeof r._nicelisted === 'undefined')) {
      annotateNicelist(f);
    }
    // IP geo / ASN enrichment is shared with the sidebar + Summary
    // surfaces via `_enrichIpForExport` — reset the per-render cache so
    // a re-export after the analyst uploaded an MMDB picks up the new
    // provider. The cache scopes lookups so a CSV with 100 rows × the
    // same 5 IPs only hits the provider 5 times. Independent of STIX /
    // MISP — those exporters are deferred (see CONTRIBUTING / FEATURES).
    if (typeof this._resetEnrichIpCache === 'function') this._resetEnrichIpCache();
    for (const r of allRefs) {
      if (!r || !r.url) continue;
      if (detectionTypes.has(r.type)) continue;       // detections live in `detections`, not here
      const key = r.type + '|' + r.url;
      if (seen.has(key)) continue;
      seen.add(key);
      const stixType = this._classifyIocForStix(r.type, r.url);
      const row = {
        type: r.type,
        value: r.url,
        severity: r.severity || 'info',
        note: r.description || '',
        source: r._source || r.section || '',
        stixType,                                  // may be null for unmappable types (skipped by STIX)
        nicelisted: !!r._nicelisted,               // carried through to STIX/MISP/CSV
        nicelistSource: r._nicelistSource || null, // 'Default Nicelist' | user-list display name | null
      };
      // Reassembly provenance. When `_fromReassembly` is set the
      // IOC was surfaced ONLY by the EncodedReassembler's post-stitch
      // regex sweep — i.e. invisible in the per-finding cards above. CSV
      // / JSON consumers can use the flag to segregate stitched-only
      // IOCs; STIX / MISP use it to stamp `x_loupe_source = reassembly`
      // on the emitted SCO / attribute.
      if (r._fromReassembly) {
        row.fromReassembly = true;
        if (r._reconstructedHash) row.reconstructedHash = r._reconstructedHash;
      }
      // Attach geo / ASN enrichment for IPv4 IOCs only. Both fields are
      // optional — only set when the corresponding provider returned a
      // record. JSON exporter forwards `row.geo` / `row.asn`; CSV
      // exporter spreads them into the geo_*/asn_* columns; STIX / MISP
      // exporters ignore them (deferred).
      if (r.type === IOC.IP && typeof this._enrichIpForExport === 'function') {
        const enr = this._enrichIpForExport(r.url);
        if (enr) {
          if (enr.geo) row.geo = enr.geo;
          if (enr.asn) row.asn = enr.asn;
        }
      }
      out.push(row);
    }
    out.sort((a, b) => (a.type + a.value).localeCompare(b.type + b.value));
    return out;
  },

  // Classify a Loupe IOC into a STIX/MISP-friendly sub-type. Anything the
  // caller doesn't explicitly recognise maps to `null` so the STIX builder
  // can skip it rather than fabricate a bogus pattern.
  _classifyIocForStix(iocType, value) {
    if (!value) return null;
    const v = String(value);
    if (iocType === IOC.URL) {
      // Some "URL" refs are bare domains / IPs — promote them so STIX/MISP
      // produce cleaner SCOs.
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return 'ipv4';
      if (/^[0-9a-f:]+$/i.test(v) && v.includes(':')) return 'ipv6';
      return 'url';
    }
    if (iocType === IOC.IP) {
      return v.includes(':') ? 'ipv6' : 'ipv4';
    }
    if (iocType === IOC.EMAIL) return 'email';
    if (iocType === IOC.HOSTNAME) return 'domain';
    if (iocType === IOC.HASH) {
      const h = v.trim().toLowerCase();
      if (/^[0-9a-f]{32}$/.test(h)) return 'hash-md5';
      if (/^[0-9a-f]{40}$/.test(h)) return 'hash-sha1';
      if (/^[0-9a-f]{64}$/.test(h)) return 'hash-sha256';
      return null;
    }
    if (iocType === IOC.FILE_PATH || iocType === IOC.UNC_PATH) return 'file-path';
    if (iocType === IOC.CRYPTO_ADDRESS) return 'crypto-address';
    if (iocType === IOC.SECRET) return 'secret';
    // Command-line, process, registry-key, username, MAC, attachment —
    // these don't have a clean STIX pattern. Returning null means the STIX
    // builder skips them (but CSV / JSON / MISP still include them as
    // text-category attributes).
    return null;
  },

  _buildIocsCsv(iocs) {
    // RFC 4180: fields containing ',', '"' or CR/LF are wrapped in double
    // quotes and embedded quotes are doubled. Sort order is done by caller
    // so diffing two exports of the same file is byte-stable.
    //
    // Columns:
    //   type, value, severity, note, source,
    //   nicelisted, nicelist_source,                      ← added 2026-04
    //   geo_country, geo_iso, geo_region, geo_city,       ← added 2026-04 (IP enrichment)
    //   asn, asn_org                                      ← added 2026-04 (IP enrichment)
    //
    // The `nicelisted` column is `true`/`false`; `nicelist_source` is the
    // matching list's display name (`'Default Nicelist'` for built-ins,
    // user-list label otherwise) or empty when not nicelisted.
    //
    // The geo_* and asn_* columns are populated for IPv4 IOCs only when
    // the corresponding GeoIP / ASN provider returned a record. Empty
    // for every other IOC type and for IPv4s that missed in the
    // bundled / uploaded MMDB. Earlier consumers that `head -1`'d the
    // CSV will see the new columns appended at the end.
    const q = (v) => {
      const s = v == null ? '' : String(v);
      if (/[",\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
      return s;
    };
    const lines = [
      'type,value,severity,note,source,nicelisted,nicelist_source,'
      + 'geo_country,geo_iso,geo_region,geo_city,asn,asn_org',
    ];
    for (const i of iocs) {
      const geo = i.geo || null;
      const asn = i.asn || null;
      lines.push([
        q(i.type),
        q(i.value),
        q(i.severity || 'info'),
        q(i.note || ''),
        q(i.source || ''),
        q(i.nicelisted ? 'true' : 'false'),
        q(i.nicelistSource || ''),
        q(geo ? (geo.country || '') : ''),
        q(geo ? (geo.iso || '') : ''),
        q(geo ? (geo.region || '') : ''),
        q(geo ? (geo.city || '') : ''),
        q(asn ? (asn.asn != null ? 'AS' + asn.asn : '') : ''),
        q(asn ? (asn.org || '') : ''),
      ].join(','));
    }
    // BOM-less UTF-8; use CRLF per RFC 4180 for maximal Excel friendliness.
    return lines.join('\r\n') + '\r\n';
  },

  _fileSourceRecord() {
    const meta = this._fileMeta || {};
    const hashes = this.fileHashes || {};
    return {
      name: meta.name || null,
      size: meta.size || null,
      detectedType: FileFormat.typeTag(meta.name, this._formatId()) || null,
      magic: meta.magic ? (meta.magic.label || null) : null,
      entropy: (meta.entropy !== undefined) ? Number(meta.entropy.toFixed(3)) : null,
      hashes: {
        md5: hashes.md5 || null,
        sha1: hashes.sha1 || null,
        sha256: hashes.sha256 || null,
      },
    };
  },

  // ════════════════════════════════════════════════════════════════════════
  // STIX 2.1 bundle builder
  // ════════════════════════════════════════════════════════════════════════
  //
  // Produces a self-contained STIX 2.1 bundle: one `identity` (Loupe itself
  // as producer), one `file` SCO with md5/sha1/sha256 hashes, one
  // `indicator` per supported IOC, and a `malware-analysis` `report` SDO
  // that ties everything together and lists YARA rule names in its
  // description. All object IDs are deterministic UUIDv5 values so
  // re-exporting the same file produces byte-identical IDs — TIPs dedupe
  // cleanly.

  async _buildStixBundle() {
    const model = this._fileSourceRecord();
    const f = this.findings || {};
    const iocs = this._collectIocs();
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, '.000Z');
    const LOUPE_NS = 'f3a5c0de-1011-5a10-9abc-1a2b3c4d5e6f';
    const sha256 = (model.hashes && model.hashes.sha256) || '';

    const objects = [];

    // Producer identity (deterministic — constant UUIDv5 of "Loupe" in the
    // Loupe namespace so every export shares the same identity id).
    const identityId = 'identity--' + (await this._uuidv5('Loupe', LOUPE_NS));
    objects.push({
      type: 'identity', spec_version: '2.1', id: identityId,
      created: nowIso, modified: nowIso,
      name: 'Loupe', identity_class: 'system',
      description: 'Loupe — offline single-file security analyser',
    });

    // File SCO
    const fileHashes = {};
    if (model.hashes.md5) fileHashes['MD5'] = model.hashes.md5;
    if (model.hashes.sha1) fileHashes['SHA-1'] = model.hashes.sha1;
    if (model.hashes.sha256) fileHashes['SHA-256'] = model.hashes.sha256;
    const fileKey = `file|${model.name || ''}|${sha256 || ''}`;
    const fileId = 'file--' + (await this._uuidv5(fileKey, LOUPE_NS));
    const fileObj = { type: 'file', spec_version: '2.1', id: fileId };
    if (Object.keys(fileHashes).length) fileObj.hashes = fileHashes;
    if (model.name) fileObj.name = model.name;
    if (model.size) fileObj.size = model.size;
    objects.push(fileObj);

    // Indicators
    const patternFor = (type, val) => {
      // Escape any single quotes in the literal.
      const esc = String(val).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
      switch (type) {
        case 'url': return `[url:value = '${esc}']`;
        case 'ipv4': return `[ipv4-addr:value = '${esc}']`;
        case 'ipv6': return `[ipv6-addr:value = '${esc}']`;
        case 'email': return `[email-addr:value = '${esc}']`;
        case 'domain': return `[domain-name:value = '${esc}']`;
        case 'hash-md5': return `[file:hashes.'MD5' = '${esc}']`;
        case 'hash-sha1': return `[file:hashes.'SHA-1' = '${esc}']`;
        case 'hash-sha256': return `[file:hashes.'SHA-256' = '${esc}']`;
        case 'file-path': {
          // Take basename, skip drive/UNC prefix.
          const base = String(val).replace(/\\/g, '/').split('/').filter(Boolean).pop() || val;
          const e = String(base).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
          return `[file:name = '${e}']`;
        }
        default: return null;
      }
    };

    const indicatorIds = [];
    for (const ioc of iocs) {
      if (!ioc.stixType) continue;
      const pattern = patternFor(ioc.stixType, ioc.value);
      if (!pattern) continue;
      const idKey = `indicator|${sha256}|${ioc.stixType}|${ioc.value}`;
      const id = 'indicator--' + (await this._uuidv5(idKey, LOUPE_NS));
      const ind = {
        type: 'indicator', spec_version: '2.1', id,
        created: nowIso, modified: nowIso,
        pattern, pattern_type: 'stix',
        valid_from: nowIso,
        name: `${ioc.type}: ${ioc.value}`.slice(0, 250),
        created_by_ref: identityId,
      };
      const sev = (ioc.severity || 'info').toLowerCase();
      if (sev === 'critical' || sev === 'high') ind.indicator_types = ['malicious-activity'];
      else if (sev === 'medium') ind.indicator_types = ['anomalous-activity'];
      // low/info: omit indicator_types per STIX optionality rules.
      if (ioc.note) ind.description = ioc.note;
      // Nicelisted IOCs ship with low confidence + a `loupe-nicelisted`
      // label rather than being dropped, so receivers can filter them
      // out with their own policy without losing the audit trail. STIX
      // 2.1 confidence is 0..100; 25 is the canonical "low" tier per the
      // OASIS confidence-scale appendix.
      if (ioc.nicelisted) {
        ind.confidence = 25;
        ind.labels = ['loupe-nicelisted'];
        const src = ioc.nicelistSource ? ` (${ioc.nicelistSource})` : '';
        ind.description = (ind.description ? ind.description + ' — ' : '')
          + 'Matched Loupe nicelist' + src
          + '; treat as benign unless confirmed otherwise.';
      }
      // Reassembly provenance — STIX 2.1 custom property prefixed
      // `x_loupe_*` per the spec's custom-property convention (§11.3).
      // Receivers that want to de-prioritise / separately triage
      // indicators surfaced only by stitching can key on this field.
      if (ioc.fromReassembly) {
        ind.x_loupe_source = 'reassembly';
        if (ioc.reconstructedHash) ind.x_loupe_reconstructed_hash = ioc.reconstructedHash;
        const rlabel = 'loupe-reassembly-derived';
        ind.labels = Array.isArray(ind.labels) ? Array.from(new Set([...ind.labels, rlabel])) : [rlabel];
      }
      objects.push(ind);
      indicatorIds.push(id);
    }

    // Malware-analysis report SDO tying it all together.
    const yaraRules = [];
    for (const r of (f.externalRefs || []).concat(f.interestingStrings || [])) {
      if (r && r.type === IOC.YARA && r._yaraRuleName) yaraRules.push(r._yaraRuleName);
    }
    const uniqueYara = Array.from(new Set(yaraRules));
    const reportKey = `report|${sha256}|${nowIso}`;
    const reportId = 'report--' + (await this._uuidv5(reportKey, LOUPE_NS));
    const descLines = [];
    if (f.risk) descLines.push(`Risk: ${Verdict.compute(f).tier.toUpperCase()}`);
    if (uniqueYara.length) descLines.push(`YARA: ${uniqueYara.join(', ')}`);
    objects.push({
      type: 'report', spec_version: '2.1', id: reportId,
      created: nowIso, modified: nowIso,
      name: `Loupe analysis — ${model.name || 'unknown file'}`,
      report_types: ['malware-analysis'],
      published: nowIso,
      object_refs: [fileId, ...indicatorIds],
      created_by_ref: identityId,
      description: descLines.join('\n') || 'Automated analysis by Loupe.',
    });

    // Bundle (no spec_version at bundle level in STIX 2.1)
    const bundleId = 'bundle--' + this._uuidv4();
    return { type: 'bundle', id: bundleId, objects };
  },

  // RFC 4122 v4 UUID using crypto.getRandomValues — used only for the
  // bundle wrapper where determinism isn't required (the bundle id is the
  // export timestamp's identity, not the analysis's).
  _uuidv4() {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = Array.from(b).map(x => x.toString(16).padStart(2, '0'));
    return `${h.slice(0, 4).join('')}-${h.slice(4, 6).join('')}-${h.slice(6, 8).join('')}-${h.slice(8, 10).join('')}-${h.slice(10, 16).join('')}`;
  },

  // Deterministic UUID v5 (RFC 4122 §4.3). Accepts a canonical namespace
  // UUID string and an input name, returns a 36-char UUID string. Uses
  // SubtleCrypto's SHA-1 so no new vendored library is needed.
  async _uuidv5(name, namespaceUuid) {
    const nsBytes = this._uuidToBytes(namespaceUuid);
    const nameBytes = new TextEncoder().encode(String(name));
    const input = new Uint8Array(nsBytes.length + nameBytes.length);
    input.set(nsBytes, 0);
    input.set(nameBytes, nsBytes.length);
    const hashBuf = await crypto.subtle.digest('SHA-1', input);
    const h = new Uint8Array(hashBuf, 0, 16);
    h[6] = (h[6] & 0x0f) | 0x50;  // version 5
    h[8] = (h[8] & 0x3f) | 0x80;  // variant RFC 4122
    const hex = Array.from(h).map(x => x.toString(16).padStart(2, '0'));
    return `${hex.slice(0, 4).join('')}-${hex.slice(4, 6).join('')}-${hex.slice(6, 8).join('')}-${hex.slice(8, 10).join('')}-${hex.slice(10, 16).join('')}`;
  },

  _uuidToBytes(uuid) {
    const hex = uuid.replace(/-/g, '');
    if (hex.length !== 32) throw new Error('Invalid UUID: ' + uuid);
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  },

  // ════════════════════════════════════════════════════════════════════════
  // MISP event builder
  // ════════════════════════════════════════════════════════════════════════
  //
  // Emits a single MISP event (v2 "Event" JSON shape). The IOC → MISP
  // attribute mapping table below is the authoritative surface reviewers
  // should check; unknown types fall back to `text`/`Other` with
  // to_ids:false so they aren't silently dropped but also don't create
  // bogus detection logic on the server side.

  _buildMispEvent() {
    const f = this.findings || {};
    const meta = this._fileMeta || {};
    const hashes = this.fileHashes || {};
    const iocs = this._collectIocs();
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, '.000Z');
    const today = nowIso.slice(0, 10);

    const risk = (f && f.risk) ? Verdict.compute(f).tier : 'info';
    const threatLevel = (risk === 'high' || risk === 'critical') ? '1'
      : (risk === 'medium') ? '2'
        : (risk === 'low') ? '3' : '4';

    // IOC → MISP attribute mapping. The table here is deliberately pinned
    // near the top of the builder so reviewers see the full surface.
    //
    //  | stixType    | misp.type | category          | to_ids |
    //  |-------------|-----------|-------------------|--------|
    //  | url         | url       | Network activity  | true   |
    //  | ipv4/ipv6   | ip-dst    | Network activity  | true   |
    //  | domain      | domain    | Network activity  | true   |
    //  | email       | email-src | Payload delivery  | true   |
    //  | hash-md5    | md5       | Payload delivery  | true   |
    //  | hash-sha1   | sha1      | Payload delivery  | true   |
    //  | hash-sha256 | sha256    | Payload delivery  | true   |
    //  | file-path   | filename  | Payload delivery  | false  |
    //  | crypto-*    | btc/xmr/  | Financial fraud   | true   |
    //  |             | text      | Other (other variants — see below)        |
    //  | (unknown)   | text      | Other             | false  |
    //
    // Crypto branching: BTC and XMR have native MISP attribute types that
    // make them queryable via dedicated correlations. Onion / IPFS / ETH
    // (and other EVM-chain addresses) ship as `text` with the variant in
    // the comment — MISP exposes a `text` attribute under "Other" that's
    // still cross-correlated by value, just without a dedicated UI.
    const mapMisp = (ioc) => {
      const base = { value: ioc.value, comment: ioc.note || ioc.type, distribution: '5' };
      switch (ioc.stixType) {
        case 'url': return { ...base, type: 'url', category: 'Network activity', to_ids: '1' };
        case 'ipv4':
        case 'ipv6': return { ...base, type: 'ip-dst', category: 'Network activity', to_ids: '1' };
        case 'domain': return { ...base, type: 'domain', category: 'Network activity', to_ids: '1' };
        case 'email': return { ...base, type: 'email-src', category: 'Payload delivery', to_ids: '1' };
        case 'hash-md5': return { ...base, type: 'md5', category: 'Payload delivery', to_ids: '1' };
        case 'hash-sha1': return { ...base, type: 'sha1', category: 'Payload delivery', to_ids: '1' };
        case 'hash-sha256': return { ...base, type: 'sha256', category: 'Payload delivery', to_ids: '1' };
        case 'file-path': return { ...base, type: 'filename', category: 'Payload delivery', to_ids: '0' };
        case 'crypto-address': {
          const note = (ioc.note || '').toLowerCase();
          if (note.startsWith('btc')) return { ...base, type: 'btc', category: 'Financial fraud', to_ids: '1' };
          if (note.startsWith('xmr')) return { ...base, type: 'xmr', category: 'Financial fraud', to_ids: '1' };
          // ETH / onion / IPFS — no dedicated MISP type; ship as text+Other
          // with the variant carried in the comment for analyst search.
          return { ...base, type: 'text', category: 'Other', to_ids: '0' };
        }
        case 'secret':
          // Exposed credentials. MISP has no native secret type; we emit
          // under "Payload delivery" (the closest semantic match for
          // attacker-actionable artefacts shipped inside the analysed
          // file) with `to_ids:0` because a leaked AWS / GitHub key
          // shouldn't be installed as a network blocklist rule — it's a
          // remediation action item, not a perimeter signature.
          return { ...base, type: 'text', category: 'Payload delivery', to_ids: '0' };
        default: return { ...base, type: 'text', category: 'Other', to_ids: '0' };
      }
    };

    const attributes = [];
    const pushAttr = (a) => { attributes.push(a); };

    // File-level attributes (always emitted if we have the data).
    if (meta.name) pushAttr({ type: 'filename', category: 'Payload delivery', to_ids: '0', distribution: '5', value: meta.name, comment: 'Analysed file' });
    if (hashes.md5) pushAttr({ type: 'md5', category: 'Payload delivery', to_ids: '1', distribution: '5', value: hashes.md5, comment: 'File hash (MD5)' });
    if (hashes.sha1) pushAttr({ type: 'sha1', category: 'Payload delivery', to_ids: '1', distribution: '5', value: hashes.sha1, comment: 'File hash (SHA-1)' });
    if (hashes.sha256) pushAttr({ type: 'sha256', category: 'Payload delivery', to_ids: '1', distribution: '5', value: hashes.sha256, comment: 'File hash (SHA-256)' });

    // IOCs
    for (const ioc of iocs) {
      const a = mapMisp(ioc);
      // Loupe-side "info" severity forces to_ids:false regardless of type.
      if ((ioc.severity || '').toLowerCase() === 'info') a.to_ids = '0';
      // Nicelisted IOCs ship as `to_ids:'0'` with a comment prefix so
      // the analyst (or a feed-consumer rule) can drop them downstream
      // without ever blocking on a known-good CDN / Microsoft telemetry
      // / Google Fonts hostname. We deliberately keep the attribute (it's
      // still useful for cross-correlation in MISP) — only the IDS flag
      // and comment change.
      if (ioc.nicelisted) {
        a.to_ids = '0';
        const src = ioc.nicelistSource ? ` (${ioc.nicelistSource})` : '';
        a.comment = '[loupe-nicelisted' + src + '] ' + (a.comment || ioc.type);
      }
      // Reassembly provenance tag — receivers can filter on a single
      // substring if they want to triage stitched-only indicators
      // separately. Keep `to_ids` as-is (the indicator itself is just as
      // actionable as any other IOC; reassembly only changes how it was
      // discovered).
      if (ioc.fromReassembly) {
        const tag = ioc.reconstructedHash
          ? `[loupe-reassembly:${ioc.reconstructedHash}]`
          : '[loupe-reassembly]';
        a.comment = tag + ' ' + (a.comment || ioc.type);
      }
      pushAttr(a);
    }

    // YARA rule hits → one attribute each (type=yara, to_ids:false — rule
    // name alone isn't a detection primitive).
    const yaraSeen = new Set();
    for (const r of (f.externalRefs || []).concat(f.interestingStrings || [])) {
      if (r && r.type === IOC.YARA && r._yaraRuleName && !yaraSeen.has(r._yaraRuleName)) {
        yaraSeen.add(r._yaraRuleName);
        pushAttr({
          type: 'yara', category: 'Payload delivery', to_ids: '0', distribution: '5',
          value: r._yaraRuleName,
          comment: r.description || 'YARA rule hit',
        });
      }
    }

    const tags = [
      { name: 'tlp:clear' },
      { name: `loupe:risk="${risk}"` },
    ];
    const detectedType = FileFormat.typeTag(meta.name, this._formatId());
    if (detectedType) tags.push({ name: `loupe:detected-type="${detectedType}"` });

    return {
      Event: {
        info: `Loupe analysis — ${meta.name || 'unknown file'}`,
        date: today,
        threat_level_id: threatLevel,
        analysis: '2',          // Completed
        distribution: '0',      // Your org only
        published: false,
        uuid: this._uuidv4(),
        Attribute: attributes,
        Tag: tags,
      },
    };
  },

});

// NOTE: The `new App().init();` kick-off used to live here but had to move
// to the END of the App bundle (now at the bottom of
// `src/app/app-breadcrumbs.js` — the last entry in `APP_JS_FILES`).
//
// Why: the bundle is concatenated in `JS_FILES` order and emitted as a
// single inline `<script>`. `Object.assign(App.prototype, …)` runs at
// statement-time (not hoisted), so calling `new App().init()` from the
// middle of the bundle triggers `init()` *before* later mixin files
// (`app-settings.js`, `app-breadcrumbs.js`) have
// landed their methods on the prototype. `App.init()` calls
// `this._initSettings()` (defined in `app-settings.js`) directly, so a
// mid-bundle kick-off threw `TypeError: this._initSettings is not a
// function` and aborted `App.init()`.
//
// Putting the kick-off in the LAST mixin preserves the Tier 3 property
// (App `<script>` runs ahead of the heavy renderer vendors) while
// guaranteeing every `Object.assign` mixin has executed first. See
// `src/app/app-breadcrumbs.js` for the actual call site.

