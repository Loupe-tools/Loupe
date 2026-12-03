'use strict';
// ════════════════════════════════════════════════════════════════════════════
// pdf-renderer.js — Renders PDF files using pdf.js, with deep security analysis
// Requires pdfjsLib (pdf.js) and pdfjsWorker (pdf.worker.js) globals.
// ════════════════════════════════════════════════════════════════════════════
//
// In addition to page rendering, this extracts:
//   • XFA form bodies (including dynamic XFA) + suspicious XFA patterns
//   • /EmbeddedFile streams — bytes retained for "open inline" + download
//   • Actions: /OpenAction, /AA (Additional Actions), /Launch, /URI, /GoToR,
//     /SubmitForm, /ImportData, /GoToE (embedded-go-to)
//   • JavaScript — /JS and /JavaScript bodies resolved from indirect refs,
//     literal strings, hex strings, and pdf.js document/page JS actions.
//     Decoded scripts are retained on f.metadata.pdfJavaScripts and surfaced
//     in the viewer (Extracted Files banner) plus the sidebar.
//   • XMP metadata block
//   • Encryption flag (trailer /Encrypt)
//
// Structural findings are surfaced with richer context than YARA; when any of
// those fire, we suppress their matching YARA rules (see YARA_SUPPRESS_IF_
// STRUCTURAL in security-analyzer.js).
// ════════════════════════════════════════════════════════════════════════════
class PdfRenderer {

  /**
   * Render every page of the PDF onto canvases, return a wrapper element.
   * When security analysis already ran and produced extracted artefacts
   * (JavaScript, embedded files) on `app.findings`, we prepend a clickable
   * "Extracted Files" banner mirroring the MSG / EML / ZIP UX so users can
   * open attachments inline or download JS scripts directly from the viewer.
   *
   * **pdf.worker lifecycle.** pdf.js owns its own dedicated worker
   * (`vendor/pdf.worker.js`, spawned independently of the
   * `WorkerManager` channels). Every open `PDFDocumentProxy` is registered
   * on the static `_activeDocs` set so a Back-then-forward navigation can
   * call `PdfRenderer.disposeWorker()` from `App._loadFile` and preempt
   * any in-flight `getPage(i)` / `page.render(...)` / `analyzeForSecurity`
   * promises against the previous file. The page loop is wrapped so the
   * `Worker was destroyed` rejection that pdf.js surfaces post-`destroy()`
   * doesn't bubble to `_loadFile`'s outer "Failed to open file" toast —
   * a partial render is the expected outcome of a deliberate cancellation.
   */
  async render(buffer, fileName, findings) {
    if (typeof LoupeLazy !== 'undefined') LoupeLazy.ensure('pdf');
    if (typeof pdfjsLib === 'undefined') throw new Error('PDF.js library not loaded — cannot render PDF');
    const data = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer).slice();
    let pdf;
    try {
      pdf = await pdfjsLib.getDocument({ data, disableAutoFetch: true, disableStream: true }).promise;
    } catch (err) {
      // Needs a password to open: keep the PDF view (the structural scan
      // and YARA still ran) instead of falling back to text of ciphertext.
      if (!(err && err.name === 'PasswordException')) throw err;
      const locked = document.createElement('div');
      locked.className = 'pdf-view';
      this._renderExtractedBanner(locked, findings, fileName);
      const note = document.createElement('div');
      note.className = 'pdf-locked';
      note.textContent = 'This PDF needs a password to open, so its pages can\'t be shown. ' +
        'The findings come from the parts that aren\'t encrypted.';
      locked.appendChild(note);
      locked.dataset.pageCount = '0';
      return locked;
    }
    PdfRenderer._activeDocs.add(pdf);
    const wrap = document.createElement('div');
    wrap.className = 'pdf-view';

    // ── Extracted files / scripts banner ──────────────────────────────────
    // Rendered at the top so users always see extractable artefacts before
    // scrolling through pages. Only appears when something was extracted.
    this._renderExtractedBanner(wrap, findings, fileName);

    const scale = 1.5;
    try {
      for (let i = 1; i <= pdf.numPages; i++) {
        const page = await pdf.getPage(i);
        const vp = page.getViewport({ scale });

        const pageDiv = document.createElement('div');
        pageDiv.className = 'page';
        pageDiv.style.width = Math.ceil(vp.width) + 'px';
        pageDiv.style.height = Math.ceil(vp.height) + 'px';
        pageDiv.style.position = 'relative';

        const canvas = document.createElement('canvas');
        canvas.width = Math.ceil(vp.width);
        canvas.height = Math.ceil(vp.height);
        canvas.style.display = 'block';

        await page.render({ canvasContext: canvas.getContext('2d'), viewport: vp }).promise;
        pageDiv.appendChild(canvas);

        // Hidden text layer so docEl.textContent exposes page text for IOC extraction
        try {
          const tc = await page.getTextContent();
          const spans = tc.items.map(it => it.str).join(' ');
          if (spans.trim()) {
            const tl = document.createElement('div');
            tl.className = 'pdf-text-layer';
            tl.style.cssText = 'position:absolute;left:-9999px;top:0;width:0;height:0;overflow:hidden;';
            tl.textContent = spans;
            pageDiv.appendChild(tl);
          }
        } catch (_) { /* text extraction failed — non-fatal */ }

        wrap.appendChild(pageDiv);
      }
      // Store page count for caller
      wrap.dataset.pageCount = pdf.numPages;
    } catch (err) {
      // cancellation via `PdfRenderer.disposeWorker()` calls
      // `pdf.destroy()` mid-loop, after which any pending `getPage(...)` /
      // `page.render(...)` promise rejects with a pdf.js "Worker was
      // destroyed" / `AbortException`. Treat both as benign supersession
      // (the *next* file is already loading) and return the partial wrap;
      // genuine parse failures still bubble.
      const msg = (err && (err.message || err.name || String(err))) || '';
      const cancelled = err && (err.name === 'AbortException'
        || /worker\s+was\s+destroyed/i.test(msg)
        || /transport\s+closed/i.test(msg));
      if (!cancelled) throw err;
      wrap.dataset.pageCount = String(wrap.querySelectorAll('.page').length);
      wrap.dataset.cancelled = '1';
    }
    return wrap;
  }


  /** Analyse PDF buffer for security-relevant artefacts. */
  // Structural scan plus the YARA input: the file's bytes, then the
  // decompressed object streams and every extracted JavaScript body. Without
  // them YARA never sees actions or scripts packed into /ObjStm.
  async analyzeForSecurity(buffer, fileName) {
    this._objStmBytes = [];
    const f = await this._analyzeForSecurity(buffer, fileName);
    const scripts = (f.metadata && f.metadata.pdfJavaScripts) || [];
    const aug = ContainerYara.buffer(buffer, this._objStmBytes.concat(scripts.map(s => s.source)));
    if (aug) f.augmentedBuffer = aug;
    this._objStmBytes = [];
    // The attachments, for the contents scan. One whose bytes pdf.js did
    // not hand over is listed as not analysed: encrypted, or only named in
    // the raw scan (an attachment kind pdf.js does not extract).
    const files = PdfRenderer.attachments(f);
    if (files.length) {
      const paths = PdfRenderer.attachmentPaths(files);
      f._innerFiles = files.map((e, i) => {
        if (!e.data || !e.data.length) return InnerFiles.skipped(paths[i], e.size || 0, f.metadata.passwordProtected ? 'encrypted' : 'unsupported');
        const entry = InnerFiles.entry(paths[i], e.data.length, () => e.data);
        entry.name = e.name || 'embedded';
        return entry;
      });
    }
    return f;
  }

  // The embedded files the analysis found, in table order.
  static attachments(findings) {
    return ((findings && findings.metadata && findings.metadata.embeddedFiles) || []).filter(e => !!e);
  }

  // A path per embedded file, unique within the PDF: its name, numbered
  // when two share one.
  static attachmentPaths(files) {
    return InnerFiles.uniquePaths(files.map(e => e.name || 'embedded'));
  }

  // A PDF is rated for what it does, not for what ordinary PDFs carry.
  // Links, attachments, forms and their scripts, compressed or scanned
  // pages are listed. What is rated is what runs: an action that fires when
  // the document opens (OpenAction, a page-open trigger, the document's
  // script name tree) is judged by what it does, a script by the calls it
  // makes, a Launch by its target, a remote GoTo by where it goes.
  async _analyzeForSecurity(buffer, fileName) {
    const f = {
      risk: 'low', hasMacros: false, macroSize: 0, macroHash: '',
      autoExec: [], modules: [], externalRefs: [], metadata: {},
      signatureMatches: []
    };

    // ── Raw-string scan (always runs; survives pdf.js parse failures) ─────
    const raw = this._decodeRaw(buffer);
    const rawBytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);
    // An encrypted file that opens without a password is read decrypted,
    // as a reader reads it; `encrypted` is then only what cannot be read.
    const encryptedFile = /\/Encrypt\b/.test(raw);
    let crypt = null;
    if (encryptedFile) {
      try { crypt = await PdfRenderer._securityHandler(raw); } catch (e) { crypt = { ok: false, why: String((e && e.message) || e) }; }
    }
    this._crypt = crypt && crypt.ok ? crypt : null;
    this._decrypted = 0;
    // `scan` adds the dictionaries packed in object streams, so the action,
    // URI and JavaScript checks below see them. Work that needs byte
    // offsets (stream extraction) keeps using `raw`.
    const objStm = await this._expandObjectStreams(raw, rawBytes);
    this._objStmBytes = objStm.bytes;
    const plain = objStm.text ? raw + '\n' + objStm.text : raw;
    // A name may be written with #xx escapes (/J#61vaScript is /JavaScript).
    // The scans read it decoded, and so does YARA.
    const scan = PdfRenderer._normalizeNames(plain);
    if (scan !== plain) this._objStmBytes.push(...PdfRenderer._escapedNameContext(plain));
    const encrypted = encryptedFile && !this._crypt;

    // URIs: listed. A link is not a finding; a link to a file share or a
    // script URL is (it leaks credentials or runs code when followed).
    const uriSeen = new Set();
    const listUri = (uri, note) => {
      if (!uri || uriSeen.has(uri)) return;
      uriSeen.add(uri);
      const sev = PdfRenderer._linkSeverity(uri);
      pushIOC(f, { type: IOC.URL, url: uri, severity: sev, note: sev === 'info' ? note : note + ' to ' + PdfRenderer._linkKind(uri), bucket: 'externalRefs' });
      if (sev !== 'info') escalateRisk(f, sev);
    };
    for (const v of PdfRenderer._keyStrings(scan, 'URI')) {
      const uri = PdfRenderer._textString(v).replace(/\u0000/g, '').trim();
      // An encrypted file's strings are ciphertext; pdf.js lists its links.
      if (PdfRenderer._looksLikeText(uri)) listUri(uri, '/URI action');
    }

    // ── Actions: what each one does and what triggers it ─────────────────
    const graph = await this._actionGraph(raw, rawBytes, objStm, encrypted);
    const jsActions = graph.actions.filter(a => a.type === 'JavaScript').length;
    if (jsActions) {
      pushIOC(f, {
        type: IOC.PATTERN, url: `${jsActions} JavaScript action(s)`, severity: 'info',
        note: 'Rated by what each script does and whether it runs when the document opens',
        bucket: 'externalRefs' });
    }

    // ── Embedded files (/EmbeddedFile streams, names only at this stage) ──
    // Listed: the contents scan analyses each one. An executable name is
    // rated, because opening the attachment runs it.
    const ef = this._extractEmbeddedFiles(scan);
    if (ef.length) {
      f.metadata.embeddedFiles = ef.map(e => ({
        name: e.name, mime: e.mime, size: e.size,
      }));
      for (const e of ef) {
        const isDanger = this._isDangerousExt(e.name) ||
          /application\/x-(ms-)?(dos|win)?exec|application\/x-msdownload/i.test(e.mime || '');
        pushIOC(f, {
          type: IOC.FILE_PATH,
          url: e.name || '(unnamed embedded file)',
          severity: isDanger ? 'high' : 'low',
          note: `/EmbeddedFile — ${e.mime || 'unknown MIME'}${e.size ? ', ' + this._fmtBytes(e.size) : ''}` +
            (isDanger ? ' (an executable or script)' : ''),
        bucket: 'externalRefs' });
        if (isDanger) escalateRisk(f, 'high');
      }
    }

    // ── XFA forms ─────────────────────────────────────────────────────────
    // An XFA form is how government and enterprise forms are made; its
    // scripts are rated like any other PDF JavaScript.
    const xfa = this._extractXfa(graph.xfaText ? scan + '\n' + graph.xfaText : scan);
    if (xfa.present) {
      const note = `XFA form${xfa.dynamic ? ' (dynamic)' : ''}` +
        (xfa.bodySize ? ` — ${this._fmtBytes(xfa.bodySize)}` : '');
      pushIOC(f, {
        type: IOC.PATTERN, url: note, severity: 'info',
        note: 'XFA form; its scripts are rated by what they call',
      bucket: 'externalRefs' });
      f.metadata.xfa = xfa.dynamic ? 'dynamic' : 'static';
      // Retain XFA XML bodies for downstream extraction/download
      if (xfa.packets && xfa.packets.length) f.metadata.xfaPackets = xfa.packets;
      for (const url of xfa.urls) listUri(url, 'XFA form URL');
      // Each script by what it does and whether it runs as the form opens.
      const js = xfa.scriptList.filter(x => !x.formCalc).map(x => x.text);
      const defined = PdfRenderer.definedNames(js, xfa.names);
      const hints = new Set();
      let rows = 0;
      for (const x of xfa.scriptList.slice(0, 2000)) {
        const c = PdfRenderer.classifyScript(x.text, { auto: x.auto, formCalc: x.formCalc, defined });
        if (c.severity !== 'info' && c.severity !== 'low') {
          if (rows++ >= 20) continue;
          const preview = x.text.length > 120 ? x.text.slice(0, 117).replace(/\s+/g, ' ') + '…' : x.text.replace(/\s+/g, ' ');
          pushIOC(f, {
            type: IOC.PATTERN, url: `XFA script${x.auto ? ' that runs when the form opens' : ''}: ${c.does.join('; ')}`, severity: c.severity,
            note: `${x.trigger}${x.formCalc ? ' (FormCalc)' : ''}: ${preview}`, bucket: 'externalRefs' });
          escalateRisk(f, c.severity);
        } else {
          for (const h of c.hints) hints.add(h);
        }
      }
      if (hints.size) {
        pushIOC(f, {
          type: IOC.PATTERN, url: `XFA script: ${[...hints].slice(0, 8).join(', ')}`, severity: 'info',
          note: 'XFA form script', bucket: 'externalRefs' });
      }
      for (const sub of xfa.autoSubmit) {
        pushIOC(f, {
          type: /^[a-z][a-z0-9+.-]*:/i.test(sub.target) ? IOC.URL : IOC.PATTERN, url: sub.target, severity: 'high',
          note: `XFA form submits itself when it opens (${sub.activity} event)`, bucket: 'externalRefs' });
        escalateRisk(f, 'high');
      }
      for (const im of xfa.images) {
        pushIOC(f, {
          type: IOC.PATTERN, url: `XFA form carries an inline ${im.type.toUpperCase()} image (${this._fmtBytes(im.size)})`, severity: 'low',
          note: 'Inline TIFF and BMP images in XFA forms carried CVE-2010-0188 and CVE-2013-2729', bucket: 'externalRefs' });
      }
    }

    // ── Encryption ────────────────────────────────────────────────────────
    if (encryptedFile) {
      f.metadata.encrypted = true;
      pushIOC(f, {
        type: IOC.PATTERN, url: 'Encrypted PDF',
        severity: 'low', note: 'Often only restricts printing or copying; needing a password to open it is reported separately' +
          (this._crypt ? '. It opens without a password; its actions and scripts were read decrypted'
            : crypt && crypt.why && crypt.why !== 'it needs a password' ? `. Loupe could not decrypt it (${crypt.why}); its scripts come from pdf.js only` : ''),
      bucket: 'externalRefs' });
    }

    // ── Compression filters and object streams: listed ─────────────────
    // JBIG2 and CCITT fax are how scanned pages are compressed; object
    // streams are how every current PDF writer saves. None of them is a
    // finding on its own.
    const jbig2Count = (scan.match(/\/JBIG2Decode\b/g) || []).length;
    if (jbig2Count) {
      pushIOC(f, {
        type: IOC.PATTERN,
        url: `${jbig2Count} /JBIG2Decode filter(s)`,
        severity: 'info',
        note: 'Scanned-page compression; a JBIG2 decoder bug was exploited in CVE-2021-30860',
      bucket: 'externalRefs' });
    }
    const ccittCount = (scan.match(/\/CCITTFaxDecode\b/g) || []).length;
    if (ccittCount) {
      pushIOC(f, {
        type: IOC.PATTERN,
        url: `${ccittCount} /CCITTFaxDecode filter(s)`,
        severity: 'info',
        note: 'Fax / scanned-page compression',
      bucket: 'externalRefs' });
    }
    const objStmCount = (raw.match(/\/ObjStm\b/g) || []).length;
    if (objStmCount > 10) {
      pushIOC(f, {
        type: IOC.PATTERN,
        url: `${objStmCount} object streams (/ObjStm)`,
        severity: 'info',
        note: 'Compressed object streams; Loupe reads the Flate-compressed ones',
      bucket: 'externalRefs' });
    }

    // ── XMP metadata ──────────────────────────────────────────────────────
    const xmp = this._extractXmp(raw);
    if (xmp) {
      if (xmp.creatorTool) f.metadata.xmpCreatorTool = xmp.creatorTool;
      if (xmp.producer) f.metadata.xmpProducer = xmp.producer;
      if (xmp.createDate) f.metadata.xmpCreateDate = xmp.createDate;
      if (xmp.modifyDate) f.metadata.xmpModifyDate = xmp.modifyDate;
      if (xmp.documentId) f.metadata.xmpDocumentId = xmp.documentId;
      if (xmp.instanceId) f.metadata.xmpInstanceId = xmp.instanceId;
      if (xmp.creator) f.metadata.xmpCreator = xmp.creator;
      if (xmp.title) f.metadata.xmpTitle = xmp.title;
    }

    // ── Extract JavaScript bodies (raw-scan, works even if pdf.js fails) ──
    // The object graph found the scripts in parseable actions; this catches
    // a /JS the graph could not reach (a damaged object).
    const rawScripts = await this._extractJsFromRaw(scan, rawBytes, raw);

    // What pdf.js adds: decrypted scripts with their triggers, the
    // attachments' bytes, link annotations, credential-style form fields.
    const ctx = { pdfJsScripts: [], pdfJsOpened: false, passwordNeeded: false, credentialFields: [] };
    await this._pdfJsPass(f, buffer, ctx, listUri);

    if (ctx.passwordNeeded) {
      // The file opens only with a password: its pages, scripts and
      // attachments could not be read. That is a limit of the analysis,
      // and a way to keep a scanner out (phishing mails give the password
      // in the body), not proof of anything.
      f.metadata.passwordProtected = true;
      analysisIncomplete(f, 'the PDF needs a password to open, so its pages, scripts and attachments were not analysed',
        'phishing mails often give the password in the message body', 'medium');
    }
    // Cut short: no end-of-file marker after the last object (a download
    // or copy that stopped, or an update whose end was removed).
    {
      const eof = raw.lastIndexOf('%%EOF');
      if (eof < 0 || eof < raw.lastIndexOf('endobj')) {
        analysisIncomplete(f, 'the PDF is cut short: no end-of-file marker follows its last object', 'what was past the cut was not analysed', 'medium');
      }
    }

    // A file with more than Loupe reads (objects, actions, text): what lies
    // past the limit is unknown, and could be anything.
    if (graph.incomplete) {
      analysisIncomplete(f, `Loupe stopped reading this PDF's ${graph.incomplete} at a limit; actions past it were not seen`,
        'a file built to be larger than a scanner reads', 'medium');
    }
    // Object streams hold the dictionaries of actions and annotations: one
    // that could not be read may hide them. When pdf.js could not open the
    // file either, nothing has seen them.
    if (objStm.unread.length) {
      // A filter no reader knows hides nothing a reader would run.
      const blind = !ctx.pdfJsOpened && !ctx.passwordNeeded && objStm.unread.some(w => !/^the \w+ filter$/.test(w));
      analysisIncomplete(f, `${objStm.unread.length} object stream(s) could not be read (${[...new Set(objStm.unread)].slice(0, 3).join(', ')})`,
        blind ? 'pdf.js could not open the file either: the actions packed in them are unknown' : 'the actions packed in them are seen through pdf.js only',
        blind ? 'medium' : 'info');
    }
    // Neither pdf.js nor Loupe's own reading found the document catalog
    // (the root every reader starts from): the structure is damaged, and
    // what hangs from it (the open action, the pages' actions) is unknown.
    if (!ctx.pdfJsOpened && !ctx.passwordNeeded && !encryptedFile && /\d+\s+\d+\s+obj\b/.test(raw)
        && !new RegExp(PdfRenderer._nameRe('Type') + '[\\s\\x00]*' + PdfRenderer._nameRe('Catalog')).test(scan)) { /* safeRegex: builtin */
      analysisIncomplete(f, 'the PDF\'s document catalog could not be found, so what it opens with was not read', 'neither pdf.js nor Loupe could read the structure', 'medium');
    }
    // Object streams that inflate only past a bad checksum or a broken
    // end: their bytes were changed or cut, and what they held may be lost.
    if (objStm.damaged) {
      analysisIncomplete(f, `${objStm.damaged} object stream(s) are damaged (their compressed data does not check out); Loupe read what inflates`,
        'the objects past the damage may be lost', 'info');
    }
    this._rateActions(f, graph, ctx, listUri);
    this._attachJavaScripts(f, graph, ctx, rawScripts, encryptedFile);
    this._mirrorPdfMetadataIOCs(f);
    return f;
  }

  // pdf.js: metadata, permissions, the open action, document / page /
  // field scripts (decrypted when the file opens without a password),
  // attachments, link annotations and per-page QR codes. Fills `ctx`.
  async _pdfJsPass(f, buffer, ctx, listUri) {
    try {
      if (typeof LoupeLazy !== 'undefined') LoupeLazy.ensure('pdf');
      if (typeof pdfjsLib === 'undefined') return;
      const data = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer).slice();
      const pdf = await pdfjsLib.getDocument({ data, disableAutoFetch: true, disableStream: true }).promise;
      // register the analyser doc so a Back-then-forward navigation
      // can preempt a long-running deep scan via `PdfRenderer.disposeWorker()`.
      // Removed from the set on the normal `pdf.destroy()` path below; the
      // outer catch handles the cancellation case.
      PdfRenderer._activeDocs.add(pdf);
      ctx.pdfJsOpened = true;
      const meta = await pdf.getMetadata();

      if (meta && meta.info) {
        const i = meta.info;
        if (i.Title) f.metadata.title = i.Title;
        if (i.Author) f.metadata.author = i.Author;
        if (i.Creator) f.metadata.creator = i.Creator;
        if (i.Producer) f.metadata.producer = i.Producer;
        if (i.CreationDate) f.metadata.created = i.CreationDate;
        if (i.ModDate) f.metadata.modified = i.ModDate;
        if (i.PDFFormatVersion) f.metadata.pdfVersion = i.PDFFormatVersion;
        if (i.IsXFAPresent) f.metadata.xfaPresent = true;
        if (i.IsAcroFormPresent) f.metadata.acroFormPresent = true;
      }
      f.metadata.pages = pdf.numPages;

      // ─── Document permissions (encrypted PDFs only) ──────────────────
      // pdf.js returns an array of PermissionFlag enum values or null when
      // the PDF has no owner-password restrictions. The content is readable
      // either way; the restrictions are listed.
      try {
        const perms = await pdf.getPermissions();
        if (Array.isArray(perms) && perms.length) {
          // PermissionFlag values from the PDF 1.7 spec (pdf.js mirrors them):
          //   PRINT=4, MODIFY_CONTENTS=8, COPY=16, MODIFY_ANNOTATIONS=32,
          //   FILL_INTERACTIVE_FORMS=256, COPY_FOR_ACCESSIBILITY=512,
          //   ASSEMBLE=1024, PRINT_HIGH_QUALITY=2048.
          const PERM_NAMES = {
            4: 'print', 8: 'modify', 16: 'copy', 32: 'annotate',
            256: 'fillForms', 512: 'copyForAccessibility',
            1024: 'assemble', 2048: 'printHighQuality',
          };
          const allowed = perms.map(p => PERM_NAMES[p] || `flag${p}`);
          const ALL = ['print', 'modify', 'copy', 'annotate', 'fillForms', 'assemble'];
          const denied = ALL.filter(x => !allowed.includes(x));
          f.metadata.permissionsAllowed = allowed;
          if (denied.length) {
            f.metadata.permissionsDenied = denied;
            pushIOC(f, {
              type: IOC.PATTERN,
              value: `PDF restricts: ${denied.join(', ')}`,
              severity: 'info',
              note: 'owner-password-protected document; it opens without a password',
              bucket: 'externalRefs',
            });
          }
        }
      } catch (_) { /* unencrypted — nothing to surface */ }

      // ─── /OpenAction: a named action (Print, FullScreen…) ────────────
      // A view destination is on most PDFs and is not listed. Scripts,
      // Launch, URI and remote GoTo open actions are rated from the object
      // graph (`_rateActions`).
      try {
        const oa = await pdf.getOpenAction();
        if (oa && oa.action && typeof oa.action === 'string') {
          pushIOC(f, {
            type: IOC.PATTERN,
            value: `/OpenAction: ${oa.action}`,
            severity: 'info',
            note: 'named viewer action when the document opens',
            bucket: 'externalRefs',
          });
        }
      } catch (_) { /* no /OpenAction */ }

      // Document-level scripts: { OpenAction: ['...'], <name>: ['...'],
      // WillClose: [...] }. A named script and the OpenAction run when the
      // document opens; the others on close / save / print.
      // Closing the document runs its WillClose script as surely as opening
      // it runs the others: neither needs a click.
      const DOC_EVENTS = new Set(['WillSave', 'DidSave', 'WillPrint', 'DidPrint']);
      try {
        const docJs = await pdf.getJSActions();
        if (docJs) {
          for (const [trigger, scripts] of Object.entries(docJs)) {
            for (const src of (scripts || [])) {
              if (src && typeof src === 'string') {
                ctx.pdfJsScripts.push({ trigger: `Document: ${trigger}`, source: src, auto: !DOC_EVENTS.has(trigger), closes: trigger === 'WillClose' });
              }
            }
          }
        }
      } catch (_) { /* no document-level JS */ }

      // Form-field scripts (keystroke, format, validate, calculate, button
      // actions): they run when someone fills in or clicks the form.
      try {
        const fields = typeof pdf.getFieldObjects === 'function' ? await pdf.getFieldObjects() : null;
        if (fields) {
          let n = 0;
          for (const [name, list] of Object.entries(fields)) {
            for (const fo of (Array.isArray(list) ? list : [])) {
              if (!fo || !fo.actions) continue;
              for (const [ev, scripts] of Object.entries(fo.actions)) {
                for (const src of (scripts || [])) {
                  if (src && typeof src === 'string' && n++ < 2000) {
                    // A field's page open / close and visible / hidden scripts run without a click.
                    ctx.pdfJsScripts.push({ trigger: `Field ${name}: ${ev}`, source: src,
                      auto: /^Page(?:Open|Visible|Close|Invisible)$/.test(ev), closes: /^Page(?:Close|Invisible)$/.test(ev) });
                  }
                }
              }
            }
          }
        }
      } catch (_) { /* no form fields */ }

      // pdf.js exposes attachments via getAttachments() — keep the bytes.
      try {
        const atts = await pdf.getAttachments();
        if (atts) {
          const names = Object.keys(atts);
          if (names.length && !f.metadata.embeddedFiles) {
            f.metadata.embeddedFiles = [];
          }
          for (const name of names) {
            const a = atts[name];
            const filename = a.filename || name;
            let entry = f.metadata.embeddedFiles &&
              f.metadata.embeddedFiles.find(e => e.name === filename);
            if (!entry) {
              entry = {
                name: filename,
                size: a.content ? a.content.length : undefined,
              };
              if (!f.metadata.embeddedFiles) f.metadata.embeddedFiles = [];
              f.metadata.embeddedFiles.push(entry);
            }
            // Keep the raw bytes so the sidebar / viewer can offer "Download"
            // and "Load for analysis" (recursive open) actions.
            if (a.content && !entry.data) {
              entry.data = a.content;
              if (!entry.size) entry.size = a.content.length;
            }
            // Only add a fresh externalRef when this file is newly discovered
            // here (raw-scan can miss binary-only /Filespecs).
            const alreadyFlagged = f.externalRefs.some(r =>
              r.type === IOC.FILE_PATH && r.url === filename);
            if (!alreadyFlagged) {
              const isDanger = this._isDangerousExt(filename);
              pushIOC(f, {
                type: IOC.FILE_PATH,
                url: filename,
                severity: isDanger ? 'high' : 'low',
                note: `/EmbeddedFile (via pdf.js)${entry.size ? ' — ' + this._fmtBytes(entry.size) : ''}` +
                  (isDanger ? ' (an executable or script)' : ''),
              bucket: 'externalRefs' });
              if (isDanger) escalateRisk(f, 'high');
            }
          }
        }
      } catch (_) { /* attachments not available */ }

      // Extract URLs from link annotations + per-page JS actions.
      // Also rasterize each page (up to QR_PAGE_CAP) and scan for QR codes —
      // "quishing" hides the real phishing URL inside a rendered QR that
      // never touches the text layer or any /URI string, so a per-page
      // raster scan is the only reliable way to surface it.
      const QR_PAGE_CAP = 20;
      let qrPagesScanned = 0;
      for (let p = 1; p <= pdf.numPages; p++) {
        try {
          const page = await pdf.getPage(p);

          // ─── QR decode on page raster ───────────────────────────────
          // Rasterize at 1.5× scale to roughly match the viewer's
          // canvas size. Capped so a 300-page PDF doesn't turn analysis
          // into a render loop.
          if (typeof QrDecoder !== 'undefined' && qrPagesScanned < QR_PAGE_CAP) {
            try {
              const qrVp = page.getViewport({ scale: 1.5 });
              const qrCanvas = document.createElement('canvas');
              qrCanvas.width = Math.ceil(qrVp.width);
              qrCanvas.height = Math.ceil(qrVp.height);
              const qrCtx = qrCanvas.getContext('2d');
              // A context that cannot draw a page (the Node build's canvas
              // only copies decoded images) is not asked to: rendering
              // would still decode every image on the page, for nothing,
              // and an image built to exhaust memory would get its way.
              if (!PdfRenderer.canDrawPage(qrCtx)) { qrPagesScanned = QR_PAGE_CAP; throw new Error('no page raster'); }
              await page.render({ canvasContext: qrCtx, viewport: qrVp }).promise;
              const imgData = qrCtx.getImageData(0, 0, qrCanvas.width, qrCanvas.height);
              const qr = QrDecoder.decodeRGBA(imgData.data, qrCanvas.width, qrCanvas.height);
              if (qr) QrDecoder.applyToFindings(f, qr, `pdf-page-${p}`);
              qrPagesScanned++;
            } catch (_) { /* QR raster/decode is best-effort */ }
          }

          const annots = await page.getAnnotations();

          for (const a of annots) {
            for (const field of ['url', 'unsafeUrl']) {
              const val = a[field];
              if (val && typeof val === 'string') listUri(val, `Annotation /URI (page ${p})`);
            }
            // Annotation actions (pdf.js exposes .action for Launch/Named etc.)
            if (a.action && typeof a.action === 'string') {
              pushIOC(f, {
                type: IOC.PATTERN,
                url: `Annotation action: ${a.action} (page ${p})`,
                severity: 'info',
              bucket: 'externalRefs' });
            }
            // ─── Media and attachment annotations ───────────────────────
            // RichMedia (Flash) and 3D load content into a player that was
            // a frequent exploit target; Movie / Sound / Screen and the
            // attachment icon are listed (the attachment's bytes are
            // analysed by the contents scan).
            if (a.subtype && typeof a.subtype === 'string') {
              const sub = a.subtype;
              const LISTED = new Set(['Movie', 'Sound', 'Screen', 'FileAttachment']);
              const RATED  = new Set(['RichMedia', '3D']);
              if (RATED.has(sub)) {
                pushIOC(f, {
                  type: IOC.PATTERN,
                  value: `Annotation /${sub} on page ${p}`,
                  severity: 'medium',
                  note: 'embedded Flash / 3D content (a historical exploit surface)',
                  bucket: 'externalRefs',
                });
                escalateRisk(f, 'medium');
              } else if (LISTED.has(sub)) {
                pushIOC(f, {
                  type: IOC.PATTERN,
                  value: `Annotation /${sub} on page ${p}`,
                  severity: 'low',
                  note: sub === 'FileAttachment' ? 'clickable embedded file' : 'inline media annotation',
                  bucket: 'externalRefs',
                });
              }
            }
            // ─── AcroForm field fingerprints ────────────────────────────
            // A field named like a credential (password, card number…) is
            // listed; it is rated with the form's submit target
            // (`_rateActions`).
            if (a.fieldName && typeof a.fieldName === 'string') {
              const fn = a.fieldName.trim();
              if (fn && /\b(password|passwd|pwd|pin|ssn|social.?security|credit.?card|ccnum|cvv|cvc|account.?number|routing|mfa|otp|2fa)\b/i.test(fn)) {
                ctx.credentialFields.push(fn);
                pushIOC(f, {
                  type: IOC.PATTERN,
                  value: `AcroForm credential-style field: "${fn}"`,
                  severity: 'low',
                  note: `field on page ${p}`,
                  bucket: 'externalRefs',
                });
              }
            }

          }
          // Per-page JavaScript actions ({ PageOpen: [...], PageClose: [...] })
          try {
            const pageJs = await page.getJSActions();
            if (pageJs) {
              for (const [trigger, scripts] of Object.entries(pageJs)) {
                for (const src of (scripts || [])) {
                  if (src && typeof src === 'string') {
                    ctx.pdfJsScripts.push({ trigger: `Page ${p}: ${trigger}`, source: src, auto: trigger === 'PageOpen' || trigger === 'PageClose', closes: trigger === 'PageClose' });
                  }
                }
              }
            }
          } catch (_) { /* no per-page JS */ }
        } catch (_) { /* skip page */ }
      }

      PdfRenderer._activeDocs.delete(pdf);
      pdf.destroy();
    } catch (err) {
      // A password is needed just to open the file.
      if (err && err.name === 'PasswordException') ctx.passwordNeeded = true;
      // pdf.js failed (malformed / malicious) — rely on raw-scan alone.
      // (Includes the cancellation case, where `disposeWorker()`
      // tore the doc down mid-scan; the catch leaves us with whatever
      // raw-scan results were already gathered before the doc opened.)
      ctx.pdfJsOpened = false;
    }
  }

  // ── Rate the actions the object graph found ─────────────────────────────
  // JavaScript is rated with the scripts (`_attachJavaScripts`); this rates
  // the other action types by target and trigger.
  _rateActions(f, graph, ctx, listUri) {
    const row = (type, value, sev, note) => {
      pushIOC(f, { type, url: value, severity: sev, note, bucket: 'externalRefs' });
      if (sev !== 'info' && sev !== 'low') escalateRisk(f, sev);
    };
    const opens = (a) => a.auto && (!a.triggers.length || a.triggers.some(t => /opens|shown/.test(t)));
    const when = (a) => opens(a) ? 'when the document opens' : (a.triggers[0] || 'on click');
    // A target that is there but could not be read (an encrypted file Loupe
    // could not decrypt, bytes that are not text): what it opens is unknown.
    const unread = (a) => {
      if (a.auto) {
        row(IOC.PATTERN, `/${a.type} action that runs ${when(a)}; its target could not be read`, 'medium',
          `what it opens is unknown`);
      } else {
        row(IOC.PATTERN, `/${a.type} action whose target could not be read`, 'info', when(a));
      }
    };
    // A relative link resolves against the document's base URI.
    for (const base of graph.bases || []) if (listUri) listUri(base, 'document base URI (/URI /Base)');
    for (const a of graph.actions) {
      switch (a.type) {
        case 'Launch': {
          const target = a.target || '';
          const shown = target + (a.params ? ' ' + a.params : '');
          if (!target) {
            row(IOC.PATTERN, '/Launch action whose target could not be read', 'high',
              `Launch runs or opens a file ${when(a)}`);
          } else if (PdfRenderer._launchRunsProgram(target, a.params)) {
            row(IOC.COMMAND_LINE, shown, 'critical', `/Launch runs a program ${when(a)}`);
          } else if (PdfRenderer._isRemoteTarget(target)) {
            row(/^[a-z][a-z0-9+.-]*:/i.test(target) ? IOC.URL : IOC.FILE_PATH, shown, 'high',
              `/Launch opens a file from another host ${when(a)} (opening it sends the user's Windows credentials there)`);
          } else {
            row(IOC.FILE_PATH, shown, a.auto ? 'high' : 'medium', `/Launch opens a file ${when(a)}`);
          }
          break;
        }
        case 'URI': {
          if (a.target && listUri) listUri(a.target, '/URI action');
          if (a.auto && a.target) {
            row(IOC.URL, a.target, 'high', opens(a) ? '/OpenAction opens this URL when the document opens' : `/URI action opens this URL ${when(a)}, without a click`);
          } else if (a.auto) {
            row(IOC.PATTERN, `/URI action that runs ${when(a)}; its URL could not be read`, 'medium',
              'opens a URL without a click');
          }
          break;
        }
        case 'GoToR':
        case 'GoToE': {
          const target = a.target || '';
          const remote = target && PdfRenderer._isRemoteTarget(target);
          const type = /^[a-z][a-z0-9+.-]*:/i.test(target) ? IOC.URL : IOC.FILE_PATH;
          if (remote) {
            row(type, target, 'high', `/${a.type} opens a document from another host ${when(a)}`);
          } else if (target) {
            row(type, target, a.auto ? 'medium' : 'info', `/${a.type} opens a local document ${when(a)}`);
          } else if (a.embedded) {
            row(IOC.PATTERN, `/GoToE into the attached file ${a.embedded}`, 'info',
              'jumps into an embedded PDF; the attachment is analysed on its own');
          } else if (a.unread) {
            unread(a);
          }
          break;
        }
        case 'SubmitForm': {
          const target = a.target || '';
          const remote = /^(https?|ftp):/i.test(target);
          const share = !remote && PdfRenderer._isRemoteTarget(target);
          let sev = 'low';
          let note = `/SubmitForm sends the form's fields ${when(a)}`;
          if (a.auto && target) { sev = 'high'; note = `/SubmitForm sends the form ${when(a)}, without a click`; }
          else if (share) { sev = 'medium'; note = `/SubmitForm sends the form to a file share ${when(a)} (with the user's Windows credentials)`; }
          else if (remote && ctx.credentialFields.length) { sev = 'medium'; note = `form with a credential-style field (${ctx.credentialFields[0]}) submits to another host`; }
          else if (!target && a.unread) { unread(a); break; }
          row(target ? (remote || /^mailto:/i.test(target) ? IOC.URL : IOC.FILE_PATH) : IOC.PATTERN,
            target || '/SubmitForm action', sev, note);
          break;
        }
        case 'ImportData': {
          if (!a.target && a.unread) { unread(a); break; }
          const share = a.target && PdfRenderer._isRemoteTarget(a.target);
          row(a.target ? (/^[a-z][a-z0-9+.-]*:/i.test(a.target) ? IOC.URL : IOC.FILE_PATH) : IOC.PATTERN, a.target || '/ImportData action',
            share ? (a.auto ? 'high' : 'medium') : (a.auto ? 'medium' : 'low'),
            `/ImportData loads form data from a ${share ? 'file on another host' : 'file'} ${when(a)}`);
          break;
        }
        default: break;
      }
    }
  }

  // ── Mirror classic-pivot PDF metadata into the IOC table ──────────────
  // PDF Info-dict + XMP carry a handful of fields that are real IR pivots:
  //   • xmpDocumentId / xmpInstanceId — GUIDs burned into the file by the
  //     authoring tool; pivots across every save of the same document
  //   • author / xmpCreator — user / organisation name (classic provenance
  //     pivot; still flagged 'info' severity by pushIOC)
  // Attribution fluff (title, creator tool, producer, dates) intentionally
  // stays metadata-only per the "Option B" classic-pivot policy.
  _mirrorPdfMetadataIOCs(f) {
    mirrorMetadataIOCs(f, {
      'xmpDocumentId': IOC.GUID,
      'xmpInstanceId': IOC.GUID,
      'author':        IOC.USERNAME,
      'xmpCreator':    IOC.USERNAME,
    });
  }

  // ════════════════════════════════════════════════════════════════════════
  // Parsers
  // ════════════════════════════════════════════════════════════════════════

  /** Extract /EmbeddedFile entries from the raw stream. */
  _extractEmbeddedFiles(raw) {
    const out = [];
    // /Filespec → /EF << /F <stream-ref> /UF <stream-ref> >>
    // We walk every /Filespec dictionary and harvest the /F name + UF + Size + Subtype
    const fsRe = /\/Type\s*\/Filespec\b([\s\S]{0,2048}?)(?=endobj|\/Type\s*\/|$)/g;
    let m;
    while ((m = fsRe.exec(raw)) !== null) {
      const body = m[1];
      const name = this._pdfStr(body, /\/UF\s*\(((?:\\[\s\S]|[^\\)])*)\)/) ||
                   this._pdfStr(body, /\/F\s*\(((?:\\[\s\S]|[^\\)])*)\)/) ||
                   this._pdfHex(body, /\/UF\s*<([0-9A-Fa-f]+)>/) ||
                   this._pdfHex(body, /\/F\s*<([0-9A-Fa-f]+)>/);
      const desc = this._pdfStr(body, /\/Desc\s*\(((?:\\[\s\S]|[^\\)])*)\)/);
      // Subtype is the MIME (as Name, maybe hex-encoded). PDF names begin with /.
      const mime = (body.match(/\/Subtype\s*\/([^\s\/\>]+)/) || [])[1] || '';
      // Size sometimes in /Params /Size
      const sizeM = body.match(/\/Size\s+(\d+)/);
      out.push({
        name: name || desc || '(unnamed)',
        mime: mime ? mime.replace(/#20/g, ' ').replace(/#([0-9A-Fa-f]{2})/g,
          (_, h) => String.fromCharCode(parseInt(h, 16))) : '',
        size: sizeM ? parseInt(sizeM[1], 10) : 0,
      });
    }

    // Also catch legacy /Type /EmbeddedFile streams without /Filespec wrappers
    // (their /Subtype indicates MIME; name is harder to recover here). A
    // /Filespec that gives no /Size is matched to one such stream by count:
    // its stream is that file, not another one.
    let unsized = out.filter(o => !o.size).length;
    const efRe = /\/Type\s*\/EmbeddedFile\b([\s\S]{0,512}?)(?=stream|endobj|\/Type\s*\/|$)/g;
    while ((m = efRe.exec(raw)) !== null) {
      const body = m[1];
      const mime = (body.match(/\/Subtype\s*\/([^\s\/\>]+)/) || [])[1] || '';
      const sizeM = body.match(/\/Length\s+(\d+)/);
      // Only add if we don't already have an equivalent Filespec-based entry
      if (!out.some(o => o.mime === mime && (o.size || 0) === (sizeM ? parseInt(sizeM[1], 10) : 0))) {
        if (unsized > 0) { unsized--; continue; }
        out.push({
          name: '(stream)',
          mime: mime ? mime.replace(/#20/g, ' ') : '',
          size: sizeM ? parseInt(sizeM[1], 10) : 0,
        });
      }
    }

    return out;
  }

  /**
   * Decompress every `/Type /ObjStm` stream (PDF 1.5+ object
   * streams). The dictionaries packed inside — actions, /JS, /URI, /Launch,
   * annotations — never appear in the file's raw bytes. Returns the bodies
   * as bytes (for YARA), as one latin-1 string (for the regex scans) and
   * as objects ({ num, text }, for the object graph), within
   * PARSER_LIMITS.MAX_CONTAINER_TEXT, and why each one that could not be
   * read was not (`unread`). The names may be #xx-escaped.
   */
  async _expandObjectStreams(raw, rawBytes) {
    const out = { text: '', bytes: [], objects: [], unread: [] };
    if (raw.indexOf('/ObjStm') < 0 && !/\/Obj(?:S|#53)(?:t|#74)(?:m|#6[dD])|\/(?:O|#4[fF])(?:b|#62)(?:j|#6[aA])/.test(raw)) return out;
    const budget = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_CONTAINER_TEXT) || 16 * 1024 * 1024;
    const texts = [];
    let total = 0;
    /* safeRegex: builtin */
    // NUL is white space to PDF readers (`_isWs`), as it is between these
    // two names.
    const typeRe = new RegExp(PdfRenderer._nameRe('Type') + '[\\s\\x00]*' + PdfRenderer._nameRe('ObjStm'), 'g');
    const streamRe = /stream\r?\n/g;
    let nextEndstream = null;
    let m;
    // The next `stream` is found once and kept while it is ahead, and the
    // object header is looked for just before: a file of /Type /ObjStm
    // with no stream cannot make each match search the whole file.
    let s = null;
    while ((m = typeRe.exec(raw)) !== null && out.bytes.length < 4096) {
      if (!s || s.index < m.index) { streamRe.lastIndex = m.index; s = streamRe.exec(raw); }
      if (!s) break;
      if (s.index - m.index > 4096) continue;
      const back = Math.max(0, m.index - 4096);
      const rel = raw.slice(back, m.index).lastIndexOf(' obj');
      const objStart = rel < 0 ? -1 : back + rel;
      const near = objStart >= 0;
      const from = near ? objStart : back;
      const relDict = raw.slice(from, m.index).indexOf('<<');
      if (relDict < 0) continue;
      const dictAt = from + relDict;
      const dv = PdfRenderer._readValue(raw, dictAt, s.index, 0);
      if (!dv || dv.v.t !== 'dict') continue;
      const dict = PdfRenderer._normalizeNames(raw.slice(dictAt, s.index));
      const start = s.index + s[0].length;
      // /Length when `endstream` follows it, else the next `endstream`.
      const len = dv.v.map.get('Length');
      let end = -1;
      if (len && len.t === 'num' && len.n >= 0 && start + len.n <= raw.length) {
        const k = PdfRenderer._skipWs(raw, start + len.n, Math.min(raw.length, start + len.n + 64));
        if (raw.startsWith('endstream', k)) end = start + len.n;
      }
      if (end < 0) {
        if (!nextEndstream || nextEndstream < start) nextEndstream = raw.indexOf('endstream', start);
        end = nextEndstream;
      }
      if (end < 0) break;
      typeRe.lastIndex = end;
      // The EOL before `endstream` isn't stream data; strict inflaters
      // (DecompressionStream) reject trailing bytes.
      let stop = end;
      if (end !== start + (len && len.t === 'num' ? len.n : -1)) {
        while (stop > start && (rawBytes[stop - 1] === 0x0A || rawBytes[stop - 1] === 0x0D)) stop--;
      }
      // Any filter chain a reader accepts (Flate, LZW, ASCII85…), and in
      // an encrypted file the stream's own key.
      const hdr = near ? /(\d+)\s+(\d+)\s*$/.exec(raw.slice(Math.max(0, objStart - 24), objStart)) : null;
      const st = { t: 'stream', dict: dv.v, start, end: stop };
      if (hdr && this._crypt) st.crypt = { num: +hdr[1], gen: +hdr[2] };
      const r = await this._decodeStream(st, (v) => v, rawBytes);
      const dec = r.bytes;
      if (!dec || !dec.length) { out.unread.push(r.why || 'empty'); continue; }
      if (r.damaged) out.damaged = (out.damaged || 0) + 1;
      if (total + dec.length > budget) break;
      total += dec.length;
      out.bytes.push(dec);
      const text = typeof LoupeBytes !== 'undefined' ? LoupeBytes.toLatin1(dec) : new TextDecoder('latin1').decode(dec);
      texts.push(text);
      // The header is N pairs of object number and offset from /First.
      const first = +((dict.match(/\/First\s+(\d+)/) || [])[1] || -1);
      const count = Math.min(+((dict.match(/\/N\s+(\d+)/) || [])[1] || 0), 100000);
      if (first > 0 && first <= text.length && count > 0) {
        const nums = text.slice(0, first).trim().split(/\s+/).map(Number);
        for (let k = 0; k < count && 2 * k + 1 < nums.length; k++) {
          const a = first + nums[2 * k + 1];
          const b = 2 * k + 3 < nums.length ? first + nums[2 * k + 3] : text.length;
          if (!(a >= first && a <= text.length)) continue;
          out.objects.push({ num: nums[2 * k], text: text.slice(a, b > a ? b : text.length) });
        }
      }
    }
    out.text = texts.join('\n');
    return out;
  }

  /**
   * Extract JavaScript bodies via raw-buffer scanning. Handles all three
   * carriers found in real-world samples:
   *   1. `/JS ( … )`           — literal string (PDF string-escape rules apply)
   *   2. `/JS < HEX …HEX >`    — hex-string
   *   3. `/JS N 0 R`           — indirect reference → resolve object, extract
   *                              stream (applying /Filter /FlateDecode via
   *                              the shared Decompressor) or inline content.
   * Returns [{ trigger, source }].
   */
  async _extractJsFromRaw(scan, rawBytes, raw) {
    const out = [];
    raw = raw || scan;

    // 1. Literal and hex strings, read with the PDF lexer ----------------
    for (const v of PdfRenderer._keyStrings(scan, 'JS')) {
      const src = PdfRenderer._textString(v).replace(/\u0000+$/, '');
      if (src.trim()) out.push({ trigger: '/JS string', source: src });
    }

    // 3. Indirect references ----------------------------------------------
    // Collect every `/JS N 0 R` then resolve each.
    const refs = [];
    for (const m of scan.matchAll(/\/JS\s+(\d+)\s+(\d+)\s+R\b/g)) {
      refs.push({ id: parseInt(m[1], 10), gen: parseInt(m[2], 10) });
    }
    for (const { id, gen } of refs) {
      const src = await this._resolveIndirectScript(raw, rawBytes, id, gen);
      if (src) out.push({ trigger: `/JS ${id} ${gen} R`, source: src });
    }

    return out;
  }

  /**
   * Resolve a `/JS N 0 R` reference by locating the `N 0 obj … endobj` body
   * in the raw buffer. If the object contains a stream, decompress it
   * (respecting /Filter /FlateDecode). Otherwise return any embedded string.
   */
  async _resolveIndirectScript(raw, rawBytes, id, gen) {
    // Locate the object header. PDF allows flexible whitespace.
    /* safeRegex: builtin */
    const hdrRe = new RegExp(`\\b${id}\\s+${gen}\\s+obj\\b`, 'g');
    const hdr = hdrRe.exec(raw);
    if (!hdr) return null;
    const bodyStart = hdr.index + hdr[0].length;
    const endIdx = raw.indexOf('endobj', bodyStart);
    if (endIdx < 0) return null;
    const body = raw.slice(bodyStart, endIdx);

    // Case A: stream object. Extract the byte range between
    // "stream\n" … "\nendstream" from rawBytes so binary deflate data
    // survives the latin-1 round-trip.
    const streamM = body.match(/stream\r?\n/);
    if (streamM) {
      // Absolute byte offsets of stream/endstream in the original buffer.
      // We can reuse `raw` offsets because `_decodeRaw` produces a 1:1
      // latin-1 mapping (each char code ≡ one byte).
      const sAbs = bodyStart + streamM.index + streamM[0].length;
      const eAbs = endIdx - ((/\r?\n\s*$/.test(raw.slice(0, endIdx))) ? 1 : 0);
      // More precise: find the "endstream" preceding endobj.
      const endStreamIdx = raw.lastIndexOf('endstream', endIdx);
      const streamEnd = endStreamIdx > sAbs ? endStreamIdx : eAbs;
      // Trim trailing CR/LF that precedes "endstream".
      let finalEnd = streamEnd;
      while (finalEnd > sAbs && (rawBytes[finalEnd - 1] === 0x0A || rawBytes[finalEnd - 1] === 0x0D)) finalEnd--;
      const streamBytes = rawBytes.subarray(sAbs, finalEnd);
      const decoded = await this._maybeInflate(streamBytes, body);
      if (decoded) {
        // A text string: UTF-16 or UTF-8 with a byte-order mark, else
        // PDFDocEncoding (read as latin-1).
        return PdfRenderer._textString(LoupeBytes.toLatin1(decoded)).trim();
      }
      return null;
    }

    // Case B: inline literal — some rare producers emit "<< /JS (src) >>"
    // directly inside the referenced object. We recover the paren-string.
    const litM = body.match(/\(([\s\S]{1,65536}?)\)/);
    if (litM) {
      const src = this._unescapePdfString(litM[1]);
      if (src && src.trim()) return src;
    }
    // Case C: inline hex string.
    const hexM = body.match(/<([0-9A-Fa-f\s]{4,})>/);
    if (hexM) {
      try {
        const hex = hexM[1].replace(/\s+/g, '');
        const bytes = hex.match(/.{2}/g).map(h => parseInt(h, 16));
        return String.fromCharCode(...bytes).replace(/\u0000+$/, '').trim();
      } catch (_) { /* skip */ }
    }
    return null;
  }

  /**
   * If the object body declares /Filter /FlateDecode, use Decompressor to
   * inflate the stream bytes. Otherwise return the bytes unchanged.
   */
  async _maybeInflate(bytes, body) {
    if (!bytes || !bytes.length) return null;
    // Honour explicit filter declarations. Ignore crypt / DCT / CCITT etc.
    if (/\/Filter\s*(?:\/FlateDecode|\[\s*\/FlateDecode)/.test(body)) {
      // PDF streams usually have a zlib header; fall back to raw deflate.
      const r = await PdfRenderer._inflate(bytes);
      return r || bytes;
    }
    if (/\/Filter\b/.test(body)) {
      // Unknown/unsupported filter (ASCIIHex, ASCII85, LZW …) — return raw;
      // some samples still yield readable fragments.
      return bytes;
    }
    return bytes;
  }

  // ════════════════════════════════════════════════════════════════════════
  // Object graph: every action, and what triggers it
  // ════════════════════════════════════════════════════════════════════════

  /**
   * Every action in the file (objects in the body and in Flate object
   * streams), with what triggers it. The document's /OpenAction, a page's
   * or an annotation's open / visible trigger (/AA /O, /PO, /PV) and the
   * document's JavaScript name tree run without a click (`auto`); an
   * annotation's /A and the other /AA events need one.
   * Returns { actions: [{ type, auto, triggers, target?, params?,
   * embedded?, js?: { source, why } }] }.
   */
  async _actionGraph(raw, rawBytes, objStm, encrypted) {
    const idx = PdfRenderer._indexObjects(raw, objStm.objects);
    const parsed = new Map();
    // Reading stops after a few passes over the file's worth of text: a
    // damaged or hostile file (strings that never close, objects without
    // `endobj`) cannot make each object read to the end of the file.
    let readBudget = 4 * (raw.length + objStm.text.length) + 16 * 1024 * 1024;
    // An encrypted file's strings are decrypted as their object is read,
    // and its streams are marked with their object for `_decodeStream`.
    const crypt = this._crypt;
    const decryptIn = (v, def, depth) => {
      if (!v || depth > 40) return;
      if (v.t === 'str') {
        const b = crypt.string(Uint8Array.from(v.s, ch => ch.charCodeAt(0) & 0xFF), def.num, def.gen);
        v.s = LoupeBytes.toLatin1(b);
      } else if (v.t === 'dict') {
        for (const x of v.map.values()) decryptIn(x, def, depth + 1);
      } else if (v.t === 'array') {
        for (const x of v.items) decryptIn(x, def, depth + 1);
      } else if (v.t === 'stream') {
        const ty = v.dict.map.get('Type');
        if (!(ty && ty.t === 'name' && (ty.n === 'XRef' || (ty.n === 'Metadata' && !crypt.encryptMetadata)))) v.crypt = { num: def.num, gen: def.gen };
        decryptIn(v.dict, def, depth + 1);
      }
    };
    const valueOf = (def) => {
      if (parsed.has(def)) return parsed.get(def);
      let v = null;
      if (readBudget > 0) {
        try {
          v = PdfRenderer._readObject(def);
          if (v && crypt && def.raw && !(def.num === crypt.encNum && def.gen === crypt.encGen)) decryptIn(v, def, 0);
        } catch (_) { v = null; }
        readBudget -= v && v.used ? v.used : 64;
      }
      parsed.set(def, v);
      return v;
    };
    // Every definition of an object counts (an incremental update or a
    // second copy may be the one a reader uses).
    const derefAll = (v, depth = 0) => {
      if (!v) return [];
      if (v.t !== 'ref') return [v];
      if (depth > 8) return [];
      const out = [];
      for (const def of (idx.get(v.num) || [])) {
        const x = valueOf(def);
        if (x && x.t === 'ref') out.push(...derefAll(x, depth + 1));
        else if (x) out.push(x);
      }
      return out;
    };
    const deref = (v) => { const all = derefAll(v); return all.length ? all[all.length - 1] : null; };

    // An action, then its /Next chain, however long: each action is
    // followed again only when what triggers it changed, so a cycle ends.
    // A limit that stops the reading is noted (`incomplete`): actions past
    // it were not seen, and the verdict says so.
    let incomplete = idx.incomplete || '';
    const recs = new Map();
    let visits = 4000000;
    const visitAction = (root, trigger, auto) => {
      const todo = [root];
      while (todo.length) {
        if (visits-- <= 0) { incomplete = incomplete || 'actions'; return; }
        const v = todo.pop();
      for (const d of derefAll(v)) {
        if (d.t === 'array') { for (const it of d.items.slice(0, 4096)) todo.push(it); continue; }
        if (d.t !== 'dict') continue;
        // /S may be an indirect object; an action without one that carries
        // /JS is still a script to a reader.
        let S = d.map.get('S');
        if (S && S.t === 'ref') S = deref(S);
        if (!S || S.t !== 'name') {
          if (!d.map.has('JS') || !trigger) continue;
          S = { t: 'name', n: 'JavaScript' };
        }
        let rec = recs.get(d);
        const fresh = !rec;
        if (fresh) { rec = { type: S.n, dict: d, triggers: [], auto: false }; recs.set(d, rec); }
        const before = rec.triggers.length + (rec.auto ? 1 : 0);
        if (trigger && !rec.triggers.includes(trigger) && rec.triggers.length < 32) rec.triggers.push(trigger);
        if (auto) rec.auto = true;
        const changed = rec.triggers.length + (rec.auto ? 1 : 0) !== before;
        if ((fresh || changed) && d.map.has('Next')) todo.push(d.map.get('Next'));
      }
      }
    };
    const nameTree = (v, out, depth, seen) => {
      if (depth > 32 || out.length >= 100000) return;
      for (const node of derefAll(v)) {
        if (node.t !== 'dict' || seen.has(node)) continue;
        seen.add(node);
        const names = deref(node.map.get('Names'));
        if (names && names.t === 'array') {
          for (let i = 0; i + 1 < names.items.length && out.length < 100000; i += 2) out.push(names.items[i + 1]);
        }
        const kids = deref(node.map.get('Kids'));
        if (kids && kids.t === 'array') for (const k of kids.items.slice(0, 65536)) nameTree(k, out, depth + 1, seen);
      }
    };
    let nodes = 20000000;
    const walk = (v, depth) => {
      if (!v || depth > 10) return;
      if (nodes-- <= 0) { incomplete = incomplete || 'values'; return; }
      if (v.t === 'array') { for (const it of v.items.slice(0, 65536)) walk(it, depth + 1); return; }
      if (v.t === 'stream') { walk(v.dict, depth); return; }
      if (v.t !== 'dict') return;
      const m = v.map;
      if (m.has('S')) visitAction(v, null, false);
      if (m.has('OpenAction')) {
        // An array is a view destination ([page /Fit]), not an action.
        for (const d of derefAll(m.get('OpenAction'))) {
          if (d.t === 'dict') visitAction(d, 'when the document opens', true);
        }
      }
      if (m.has('AA')) {
        const ty = m.get('Type');
        const page = ty && ty.t === 'name' && ty.n === 'Page';
        for (const aa of derefAll(m.get('AA'))) {
          if (aa.t !== 'dict') continue;
          for (const [k, a] of aa.map) {
            // A page's /C is its close event; a field's is its calculation.
            const lab = page && k === 'C' ? ['when the page closes', true] : (PdfRenderer.AA_TRIGGERS[k] || ['on an event', false]);
            visitAction(a, lab[0], lab[1]);
          }
        }
      }
      if (m.has('A')) {
        const sub = m.get('Subtype');
        const label = sub && sub.t === 'name'
          ? (sub.n === 'Widget' ? 'when a form field is clicked' : sub.n === 'Link' ? 'when a link is clicked' : `when a ${sub.n} annotation is clicked`)
          : (m.has('Title') ? 'when a bookmark is clicked' : 'on click');
        visitAction(m.get('A'), label, false);
      }
      if (m.has('Names')) {
        const names = deref(m.get('Names'));
        if (names && names.t === 'dict' && names.map.has('JavaScript')) {
          const entries = [];
          nameTree(names.map.get('JavaScript'), entries, 0, new Set());
          for (const val of entries) visitAction(val, 'when the document opens (document-level script)', true);
        }
      }
      if (m.has('XFA') && xfaVals.length < 64) xfaVals.push(m.get('XFA'));
      if (m.has('URI') && baseVals.length < 8) {
        const u = deref(m.get('URI'));
        if (u && u.t === 'dict' && u.map.has('Base')) baseVals.push(u.map.get('Base'));
      }
      for (const val of m.values()) if (val && (val.t === 'dict' || val.t === 'array')) walk(val, depth + 1);
    };
    const xfaVals = [];
    const baseVals = [];
    let objects = 0;
    outer: for (const defs of idx.values()) {
      for (const def of defs) {
        if (objects++ > 300000) { incomplete = incomplete || 'objects'; break outer; }
        walk(valueOf(def), 0);
      }
    }
    if (readBudget <= 0) incomplete = incomplete || 'reading';

    const fileSpec = (v) => {
      const d = deref(v);
      if (!d) return '';
      if (d.t === 'str') return PdfRenderer._textString(d.s).trim();
      if (d.t !== 'dict') return '';
      for (const k of ['UF', 'F', 'DOS', 'Unix', 'Mac']) {
        const s = deref(d.map.get(k));
        if (s && s.t === 'str') return PdfRenderer._textString(s.s).trim();
      }
      return '';
    };
    const str = (v) => { const d = deref(v); return d && d.t === 'str' ? PdfRenderer._textString(d.s).trim() : ''; };
    const readable = (s) => (s && !encrypted && PdfRenderer._looksLikeText(s)) ? s : '';

    const actions = [];
    const bases = [];
    for (const v of baseVals.slice(0, 8)) { const b = readable(str(v)); if (b && !bases.includes(b)) bases.push(b); }
    // What runs without a click first, then by what an action can do: a
    // file with more actions than are read loses the ordinary ones.
    const order = (r) => (r.auto ? 0 : 4) + (r.type === 'Launch' ? 0 : r.type === 'JavaScript' || r.dict.map.has('JS') ? 1 : r.triggers.length ? 2 : 3);
    const recList = [...recs.values()].sort((a, b) => order(a) - order(b));
    // Every action that is rated is read; links and in-document jumps a
    // click follows are only listed, the first 50 000 of them.
    const RATED = new Set(['Launch', 'JavaScript', 'GoToR', 'GoToE', 'SubmitForm', 'ImportData', 'Rendition']);
    let listed = 0;
    for (const rec of recList) {
      const rated = rec.auto || RATED.has(rec.type) || rec.dict.map.has('JS');
      if (!rated && listed++ >= 50000) continue;
      if (actions.length >= 250000) { incomplete = incomplete || 'actions'; break; }
      const m = rec.dict.map;
      const a = { type: rec.type, auto: rec.auto, triggers: rec.triggers.slice() };
      // A Rendition action's /JS runs like a JavaScript action's.
      if (rec.type === 'JavaScript' || m.has('JS')) {
        a.js = await this._readScriptValue(derefAll(m.get('JS')), deref, raw, rawBytes, encrypted);
      }
      if (rec.type === 'Launch') {
        const win = deref(m.get('Win'));
        if (win && win.t === 'dict') {
          a.target = readable(str(win.map.get('F')));
          a.params = readable(str(win.map.get('P')));
        }
        if (!a.target) a.target = readable(fileSpec(m.get('F')) || str(m.get('Unix')) || str(m.get('Mac')));
      } else if (rec.type === 'URI') {
        a.target = readable(str(m.get('URI')));
      } else if (rec.type === 'GoToR' || rec.type === 'GoToE' || rec.type === 'SubmitForm' || rec.type === 'ImportData') {
        a.target = readable(fileSpec(m.get('F')));
        if (rec.type === 'GoToE') {
          const t = deref(m.get('T'));
          if (t && t.t === 'dict') a.embedded = readable(str(t.map.get('N'))) || 'attachment';
        }
      }
      if (!a.target && (m.has('F') || m.has('URI') || m.has('Win'))) a.unread = true;
      actions.push(a);
    }
    // XFA packets: the form's XML, scripts included, usually compressed.
    let xfaText = '';
    const seenXfa = new Set();
    for (const v of xfaVals) {
      for (const d of derefAll(v)) {
        const parts = d.t === 'array' ? d.items.flatMap(x => derefAll(x)) : [d];
        for (const p of parts) {
          if (p.t !== 'stream' || seenXfa.has(p) || encrypted || xfaText.length > 16 * 1024 * 1024) continue;
          seenXfa.add(p);
          const r = await this._decodeStream(p, deref, rawBytes);
          if (r.bytes) xfaText += LoupeBytes.toLatin1(r.bytes) + '\n';
        }
      }
    }
    return { actions, xfaText, bases, incomplete };
  }

  // The text of a /JS value: a string, or a stream decoded through its
  // filters. `why` says what kept it from being read.
  async _readScriptValue(vals, deref, raw, rawBytes, encrypted) {
    for (const d of vals) {
      if (d.t === 'str') {
        if (encrypted) return { source: null, why: 'encrypted' };
        const s = PdfRenderer._scriptText(d.s);
        return PdfRenderer._looksLikeText(s) ? { source: s, cut: !!d.cut } : { source: null, why: 'not text' };
      }
      if (d.t === 'stream') {
        if (encrypted) return { source: null, why: 'encrypted' };
        const r = await this._decodeStream(d, deref, rawBytes);
        if (!r.bytes) return { source: null, why: r.why };
        const s = PdfRenderer._scriptText(LoupeBytes.toLatin1(r.bytes));
        return PdfRenderer._looksLikeText(s) ? { source: s } : { source: null, why: 'not text after decoding' };
      }
    }
    return { source: null, why: 'missing' };
  }

  // A stream's bytes through its /Filter chain (Flate, LZW, ASCIIHex,
  // ASCII85, RunLength, with PNG / TIFF predictors), decrypted first in an
  // encrypted file. Any other filter is named in `why`.
  async _decodeStream(st, deref, rawBytes) {
    let bytes = rawBytes.subarray(st.start, Math.max(st.start, st.end));
    if (st.crypt && this._crypt) {
      this._decrypted = (this._decrypted || 0) + bytes.length;
      if (bytes.length > 64 * 1024 * 1024 || this._decrypted > 160 * 1024 * 1024) return { bytes: null, why: 'encrypted streams too large to decrypt here' };
      bytes = this._crypt.stream(bytes, st.crypt.num, st.crypt.gen);
    }
    const list = (v) => { const d = deref(v); return !d ? [] : d.t === 'array' ? d.items.map(x => deref(x)) : [d]; };
    const m = st.dict.map;
    const filters = list(m.get('Filter')).filter(x => x && x.t === 'name').map(x => x.n);
    const parms = list(m.get('DecodeParms'));
    let damaged = false;
    for (let k = 0; k < Math.min(filters.length, 8); k++) {
      const name = filters[k];
      const p = parms[k] && parms[k].t === 'dict' ? parms[k] : null;
      if (name === 'FlateDecode' || name === 'Fl') {
        const out = await PdfRenderer._inflate(bytes);
        if (!out) return { bytes: null, why: 'Flate data that does not inflate' };
        if (out.lenient) damaged = true;
        bytes = out;
      } else if (name === 'LZWDecode' || name === 'LZW') {
        const ec = p && p.map.get('EarlyChange');
        bytes = PdfRenderer._lzwDecode(bytes, !(ec && ec.t === 'num' && ec.n === 0));
      } else if (name === 'ASCIIHexDecode' || name === 'AHx') {
        bytes = PdfRenderer._asciiHexDecode(bytes);
      } else if (name === 'ASCII85Decode' || name === 'A85') {
        bytes = PdfRenderer._ascii85Decode(bytes);
        if (!bytes) return { bytes: null, why: 'ASCII85 data that does not decode' };
      } else if (name === 'RunLengthDecode' || name === 'RL') {
        bytes = PdfRenderer._runLengthDecode(bytes);
      } else if (name === 'Crypt') {
        // The document's own crypt filter (applied above) or Identity.
      } else {
        return { bytes: null, why: `the ${name} filter` };
      }
      if (p && (name === 'FlateDecode' || name === 'Fl' || name === 'LZWDecode' || name === 'LZW')) {
        bytes = PdfRenderer._unpredict(bytes, p);
        if (!bytes) return { bytes: null, why: 'a predictor Loupe does not read' };
      }
    }
    return { bytes, damaged };
  }

  /** Rate and list the scripts: pdf.js's (decrypted, with triggers), the
   *  object graph's, and any /JS the raw scan found outside both. */
  _attachJavaScripts(f, graph, ctx, rawScripts, encrypted) {
    const norm = (s) => PdfRenderer._textString(String(s || '')).replace(/\u0000/g, '').trim();
    const byKey = new Map();
    const list = [];
    const add = (source, trigger, auto, cut, closes) => {
      const src = norm(source);
      if (!src) return;
      const key = this._shortHash(src);
      const s = byKey.get(key);
      if (!s) {
        const rec = { trigger, source: src, auto: !!auto, cut: !!cut, closes: !!(auto && closes) };
        byKey.set(key, rec);
        list.push(rec);
      } else if (auto && (!s.auto || (s.closes && !closes))) {
        s.auto = true;
        s.closes = !!closes;
        s.trigger = trigger;
      }
    };
    const unread = [];
    for (const s of ctx.pdfJsScripts) {
      // pdf.js decodes every filter; what comes out of a damaged or
      // deliberately broken stream is not a script.
      if (PdfRenderer._looksLikeText(norm(s.source))) add(s.source, s.trigger, s.auto, false, s.closes);
      else unread.push({ auto: s.auto, js: { why: 'not text after decoding' } });
    }
    let graphRead = 0;
    for (const a of graph.actions) {
      if (a.type !== 'JavaScript' && !a.js) continue;
      const trigger = `/JS ${a.triggers[0] || '(not referenced)'}`;
      const closes = a.auto && !a.triggers.some(t => /opens|shown/.test(t));
      if (a.js && a.js.source) { add(a.js.source, trigger, a.auto, a.js.cut, closes); if (a.auto) graphRead++; }
      else unread.push(a);
    }
    for (const s of rawScripts || []) {
      const src = norm(s.source);
      // Ciphertext or binary: the graph has counted the action.
      if (!src || encrypted || !PdfRenderer._looksLikeText(src)) continue;
      add(src, s.trigger, false);
    }

    // Scripts that could not be read. One that runs when the document
    // opens is rated: what it does is unknown. pdf.js decodes filters and
    // encryption Loupe may not, so an unread script counts as read when
    // pdf.js returned at least as many on-open scripts beyond the ones
    // Loupe read itself (it does not report an annotation's own scripts).
    if (unread.length) {
      const why = [...new Set(unread.map(a => (a.js && a.js.why) || 'unknown'))].join(', ');
      const unreadAuto = unread.filter(a => a.auto);
      const pdfJsAuto = new Set(ctx.pdfJsScripts.filter(x => x.auto).map(x => this._shortHash(norm(x.source)))).size;
      const coveredAuto = ctx.pdfJsOpened && pdfJsAuto - graphRead >= unreadAuto.length;
      if (unreadAuto.length && !coveredAuto) {
        analysisIncomplete(f, `JavaScript that runs when the document opens could not be read (${why})`, 'what the script does is unknown', 'medium');
      } else if (!(ctx.pdfJsOpened && list.length)) {
        pushIOC(f, {
          type: IOC.PATTERN, url: `${unread.length} JavaScript action(s) could not be read (${why})`,
          severity: 'info', note: 'They need a click to run', bucket: 'externalRefs' });
      }
    }
    if (!list.length) return;

    const adobe = PdfRenderer._adobeVersionCheck(list.map(s => s.source));
    const attachments = PdfRenderer.attachments(f).map(e => e.name || '');
    // What one script defines, another may call (a document-level
    // function called from a field).
    const defined = PdfRenderer.definedNames(list.slice(0, 1000).map(s => s.source));
    const final = [];
    let worst = 'info';
    for (const s of list.slice(0, 1000)) {
      const c = PdfRenderer.classifyScript(s.source, { auto: s.auto, adobe, attachments, defined, cut: s.cut });
      const hash = this._shortHash(s.source);
      final.push({ trigger: s.trigger, source: s.source, size: s.source.length, hash, suspicious: c.hints, autoRun: s.auto });
      const preview = s.source.length > 120 ?
        s.source.slice(0, 117).replace(/\s+/g, ' ') + '…' :
        s.source.replace(/\s+/g, ' ');
      if (c.severity === 'info') {
        pushIOC(f, {
          type: IOC.PATTERN, url: `${s.trigger}: ${preview}`, severity: 'info',
          note: `Extracted JavaScript (${this._fmtBytes(s.source.length)})` + (s.auto ? (s.closes ? ', runs when the document or a page closes' : ', runs when the document opens') : ''),
          bucket: 'externalRefs' });
        continue;
      }
      if (PdfRenderer._rank(c.severity) > PdfRenderer._rank(worst)) worst = c.severity;
      pushIOC(f, {
        type: IOC.PATTERN,
        url: `${s.auto ? (s.closes ? 'JavaScript that runs when the document or a page closes' : 'JavaScript that runs when the document opens') : 'JavaScript'}: ${c.does.join('; ')}`,
        severity: c.severity,
        note: `${s.trigger} (${this._fmtBytes(s.source.length)}): ${preview}`,
        bucket: 'externalRefs' });
      if (c.severity !== 'low') escalateRisk(f, c.severity);
    }
    // A script split over several actions (a /Next chain, several name-tree
    // entries) is read once more as a whole, for the exploit calls and
    // shapes only: what runs on open was rated script by script.
    if (list.length > 1) {
      const all = list.slice(0, 1000).map(s => s.source).join('\n;\n');
      const c = PdfRenderer.classifyScript(all, { auto: false, adobe, attachments, defined });
      if (PdfRenderer._rank(c.severity) >= PdfRenderer._rank('high') && PdfRenderer._rank(c.severity) > PdfRenderer._rank(worst)) {
        pushIOC(f, {
          type: IOC.PATTERN, url: `JavaScript, its ${list.length} scripts taken together: ${c.does.join('; ')}`,
          severity: c.severity, note: 'The calls are spread over several scripts', bucket: 'externalRefs' });
        escalateRisk(f, c.severity);
      }
    }
    f.metadata.pdfJavaScripts = final;
  }

  /** Short fingerprint for dedup (not cryptographic). */
  _shortHash(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
    }
    return ('00000000' + h.toString(16)).slice(-8);
  }

  /** Detect and summarise XFA forms. */
  _extractXfa(raw) {
    // /XFA can be a packet array (dynamic) or a single stream ref (static).
    // Fast presence check:
    const xfaRef = raw.match(/\/XFA\s*(\[|<<|\d+\s+\d+\s+R)/);
    if (!xfaRef) return { present: false, dynamic: false, bodySize: 0, urls: [], scripts: '', scriptList: [], names: [], autoSubmit: [], images: [], packets: [] };

    // Dynamic XFA = packet array containing at least the "xdp:xdp" / "config" / "template" pairs
    const dynamic = /\/XFA\s*\[[^\]]{10,4096}\]/.test(raw) ||
                    /<xdp:xdp[\s>]|<config[\s>]|<template[\s>]|<xfa:datasets[\s>]/i.test(raw);

    // Pull out any XFA XML bodies (inside stream ... endstream blocks).
    // We scan all stream contents for xfa namespaces / tags.
    const urls = [];
    const urlSeen = new Set();
    let scriptText = '';
    const packets = [];
    let bodySize = 0;

    // XFA body regex - any embedded XML fragment containing xfa or xdp namespace
    // The closing tag is found once and kept while it is ahead: XML
    // declarations with no closing tag cannot make each one search the file.
    const declRe = /<\?xml[\s\S]{0,200}?\?>/gi;
    const endRe = /<\/(?:xdp|xfa|template|config|datasets)[^>]{0,256}>/gi;
    let endM = null;
    let m;
    const bodies = function* bodies() {
      let d;
      while ((d = declRe.exec(raw)) !== null) {
        if (!endM || endM.index < d.index + d[0].length) { endRe.lastIndex = d.index + d[0].length; endM = endRe.exec(raw); }
        if (!endM) return;
        declRe.lastIndex = endM.index + endM[0].length;
        yield [raw.slice(d.index, endM.index + endM[0].length)];
      }
    };
    for (m of bodies()) {
      bodySize += m[0].length;
      // Retain up to 5 packets for download (bound total at 2 MB to avoid
      // leaking huge PDFs into findings memory)
      if (packets.length < 5 && bodySize < 2 * 1024 * 1024) {
        packets.push(m[0]);
      }
      // URLs
      for (const u of m[0].matchAll(/\bhttps?:\/\/[^\s"'<>\]]+/g)) {
        // Namespace and schema names are not links.
        if (/^https?:\/\/(?:www\.)?(?:xfa\.(?:org|com)|w3\.org|ns\.adobe\.com|purl\.org)\//i.test(u[0])) continue;
        if (!urlSeen.has(u[0]) && urls.length < 32) {
          urls.push(u[0]);
          urlSeen.add(u[0]);
        }
      }
    }

    // The form's scripts, from every packet: a template packet need not
    // start with an XML declaration. Each one with what runs it: an
    // event's activity (initialize, docReady, ready… run as the form
    // opens; click, change, exit… need someone at the form), or a
    // calculate / validate script, which runs as the form opens.
    // Tolerant closing tag — `<\/script foo>` is accepted by browsers
    // and would bypass a plain `<\/script>` (js/bad-tag-filter #56).
    // The backslash-escapes above are load-bearing: without them the
    // literal end-tag bytes in this comment would be seen by the HTML
    // tokenizer once this file is concatenated inline into
    // docs/index.html's inline script bundle, terminating it early.
    const unxml = (t) => t.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
      .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'").replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCharCode(parseInt(h, 16) & 0xFFFF))
      .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(+d & 0xFFFF)).replace(/&amp;/g, '&');
    const scripts = [];
    const context = PdfRenderer._xfaContexts(raw);
    const openRe = /<script\b([^>]*)>/gi;
    let total = 0;
    const closeRe = /<\/script\b[^>]*>/gi;
    let close = null;
    while ((m = openRe.exec(raw)) !== null && total < 4 * 1024 * 1024 && scripts.length < 5000) {
      const start = m.index + m[0].length;
      if (!close || close.index < start) { closeRe.lastIndex = start; close = closeRe.exec(raw); }
      if (!close) break;
      if (close.index - start > 1048576) continue;
      openRe.lastIndex = close.index + close[0].length;
      const text = unxml(raw.slice(start, close.index));
      // The config packet's <script> holds settings, not code.
      if (!text.trim() || /^\s*</.test(text)) continue;
      total += text.length;
      const ctx = context(m.index);
      const type = (m[1].match(/contentType\s*=\s*["']([^"']*)["']/i) || [])[1] || '';
      scripts.push({ text, auto: ctx.auto, trigger: ctx.trigger, formCalc: !/javascript|ecmascript/i.test(type) });
      scriptText += text + '\n';
    }
    // Names the form gives its fields and subforms: a script reaches them
    // as members (`form1.page1.total.rawValue`).
    const names = [];
    for (const n of raw.matchAll(/<(?:field|subform|subformSet|exclGroup|draw|area|pageArea|pageSet|variables|script|dataGroup|dataValue|instanceManager|occur|items|bind|value|caption)\b[^>]{0,400}?\bname\s*=\s*["']([A-Za-z_$][\w$]{0,80})["']/g)) {
      if (names.length >= 20000) break;
      names.push(n[1]);
    }
    // A submit an opening event fires sends the form without a click.
    const autoSubmit = [];
    for (const k of context.marks) {
      if (k.close || k.tag !== 'event' || autoSubmit.length >= 8) continue;
      const act = (k.attrs.match(/activity\s*=\s*["']([^"']*)["']/i) || [])[1] || '';
      if (!PdfRenderer.XFA_AUTO_EVENTS.has(act.toLowerCase())) continue;
      const sub = /^\s*<submit\b[^>]{0,1024}?\btarget\s*=\s*["']([^"']{1,400})["']/i.exec(raw.slice(k.end, k.end + 2048));
      if (sub) autoSubmit.push({ activity: act, target: unxml(sub[1]) });
    }
    // Images the template carries inline, by type: the XFA exploits of
    // 2010 and 2013 were a TIFF (CVE-2010-0188) and a BMP (CVE-2013-2729).
    const images = [];
    for (const im of raw.matchAll(/<image\b[^>]{0,400}?contentType\s*=\s*["']image\/(tiff?|x-tiff|bmp|x-bmp|x-ms-bmp)["'][^>]{0,400}>/gi)) {
      if (images.length >= 8) break;
      const from = im.index + im[0].length;
      const to = raw.indexOf('<', from);
      const body = raw.slice(from, to < 0 ? raw.length : to);
      const size = body.replace(/\s+/g, '').length;
      if (size >= 256 && /^[A-Za-z0-9+/=\s]*$/.test(body)) images.push({ type: im[1].replace(/^x-(?:ms-)?/, ''), size: Math.floor(size * 3 / 4) });
    }

    return { present: true, dynamic, bodySize, urls, scripts: scriptText, scriptList: scripts, names, autoSubmit, images, packets };
  }

  /** Extract core XMP metadata from an <x:xmpmeta>...</x:xmpmeta> block. */
  _extractXmp(raw) {
    const a = raw.indexOf('<x:xmpmeta');
    const b = a < 0 ? -1 : raw.indexOf('</x:xmpmeta>', a);
    if (b < 0) return null;
    const xmp = raw.slice(a, b + 12);
    const pick = re => {
      const mm = xmp.match(re);
      if (!mm) return null;
      return mm[1].replace(/\s+/g, ' ').trim();
    };
    return {
      creatorTool: pick(/<xmp:CreatorTool>([\s\S]*?)<\/xmp:CreatorTool>/) ||
                   pick(/xmp:CreatorTool="([^"]+)"/),
      producer:    pick(/<pdf:Producer>([\s\S]*?)<\/pdf:Producer>/) ||
                   pick(/pdf:Producer="([^"]+)"/),
      createDate:  pick(/<xmp:CreateDate>([\s\S]*?)<\/xmp:CreateDate>/) ||
                   pick(/xmp:CreateDate="([^"]+)"/),
      modifyDate:  pick(/<xmp:ModifyDate>([\s\S]*?)<\/xmp:ModifyDate>/) ||
                   pick(/xmp:ModifyDate="([^"]+)"/),
      documentId:  pick(/<xmpMM:DocumentID>([\s\S]*?)<\/xmpMM:DocumentID>/) ||
                   pick(/xmpMM:DocumentID="([^"]+)"/),
      instanceId:  pick(/<xmpMM:InstanceID>([\s\S]*?)<\/xmpMM:InstanceID>/) ||
                   pick(/xmpMM:InstanceID="([^"]+)"/),
      creator:     pick(/<dc:creator>[\s\S]*?<rdf:li[^>]*>([\s\S]*?)<\/rdf:li>/),
      title:       pick(/<dc:title>[\s\S]*?<rdf:li[^>]*>([\s\S]*?)<\/rdf:title>/) ||
                   pick(/<dc:title>[\s\S]*?<rdf:li[^>]*>([\s\S]*?)<\/rdf:li>/),
    };
  }

  // ════════════════════════════════════════════════════════════════════════
  // Viewer UI: extracted-files banner
  // ════════════════════════════════════════════════════════════════════════

  /**
   * Prepend an interactive table of extracted artefacts (JS scripts + embedded
   * attachments) to the PDF viewer. Mirrors MsgRenderer / EmlRenderer so users
   * can click-through embedded files or download scripts without leaving the
   * viewer. Silent when nothing was extracted.
   */
  _renderExtractedBanner(wrap, findings, fileName) {
    if (!findings || !findings.metadata) return;
    const scripts = findings.metadata.pdfJavaScripts || [];
    const files = PdfRenderer.attachments(findings);
    const paths = PdfRenderer.attachmentPaths(files);
    if (!scripts.length && !files.length) return;

    const banner = document.createElement('div');
    banner.className = 'doc-extraction-banner';
    const strong = document.createElement('strong');
    const parts = [];
    if (files.length) parts.push(`${files.length} embedded file${files.length !== 1 ? 's' : ''}`);
    if (scripts.length) parts.push(`${scripts.length} JavaScript block${scripts.length !== 1 ? 's' : ''}`);
    strong.textContent = `Extracted from PDF — ${parts.join(', ')}`;
    banner.appendChild(strong);
    banner.appendChild(document.createTextNode(
      files.length ? ' — click any file to open it for analysis.' : ''));
    wrap.appendChild(banner);

    // ── Embedded files table ─────────────────────────────────────────────
    if (files.length) {
      const attTbl = document.createElement('table'); attTbl.className = 'zip-table';
      const thead = document.createElement('thead');
      const headerRow = document.createElement('tr');
      for (const h of ['', 'Filename', 'MIME', 'Size', '']) {
        const th = document.createElement('th'); th.textContent = h; headerRow.appendChild(th);
      }
      thead.appendChild(headerRow); attTbl.appendChild(thead);

      const tbody = document.createElement('tbody');
      files.forEach((e, fi) => {
        const tr = document.createElement('tr');
        if (e.data) tr.classList.add('zip-row-clickable');
        // The contents scan puts this file's verdict on the row.
        tr.dataset.innerPath = paths[fi];

        const tdIcon = document.createElement('td'); tdIcon.className = 'zip-icon';
        tdIcon.textContent = this._getFileIcon(e.name); tr.appendChild(tdIcon);

        const tdName = document.createElement('td'); tdName.className = 'zip-path';
        tdName.textContent = e.name || '(unnamed)';
        const ext = (e.name || '').split('.').pop().toLowerCase();
        if (/^(exe|dll|scr|com|bat|cmd|vbs|js|ps1|hta|msi|jar)$/.test(ext)) {
          const b = document.createElement('span'); b.className = 'zip-badge-danger';
          b.textContent = 'EXECUTABLE'; tdName.appendChild(b);
        }
        tr.appendChild(tdName);

        const tdMime = document.createElement('td'); tdMime.className = 'zip-size';
        tdMime.textContent = e.mime || '—'; tr.appendChild(tdMime);

        const tdSize = document.createElement('td'); tdSize.className = 'zip-size';
        tdSize.textContent = e.size ? this._fmtBytes(e.size) : '—'; tr.appendChild(tdSize);

        const tdAct = document.createElement('td'); tdAct.className = 'zip-action';
        if (e.data) {
          const openBtn = document.createElement('span'); openBtn.className = 'zip-badge-open';
          openBtn.textContent = '🔍 Open';
          openBtn.title = `Open ${e.name} for analysis`;
          openBtn.addEventListener('click', (ev) => {
            ev.stopPropagation();
            this._openEmbedded(e, wrap);
          });
          tdAct.appendChild(openBtn);

          const dlBtn = document.createElement('span'); dlBtn.className = 'zip-badge-open';
          dlBtn.style.marginLeft = '6px';
          dlBtn.textContent = '⬇';
          dlBtn.title = `Download ${e.name}`;
          dlBtn.addEventListener('click', (ev) => {
            ev.stopPropagation();
            this._downloadEmbedded(e);
          });
          tdAct.appendChild(dlBtn);

          tr.addEventListener('click', () => this._openEmbedded(e, wrap));
        } else {
          const span = document.createElement('span');
          span.style.cssText = 'font-size:10px;color:#888;font-style:italic;';
          span.textContent = 'bytes unavailable';
          tdAct.appendChild(span);
        }
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      });
      attTbl.appendChild(tbody); wrap.appendChild(attTbl);
    }

    // ── JavaScript scripts table ─────────────────────────────────────────
    if (scripts.length) {
      const jsTbl = document.createElement('table'); jsTbl.className = 'zip-table';
      jsTbl.style.marginTop = '10px';
      const thead = document.createElement('thead');
      const headerRow = document.createElement('tr');
      for (const h of ['', 'Trigger', 'Size', 'Indicators', '']) {
        const th = document.createElement('th'); th.textContent = h; headerRow.appendChild(th);
      }
      thead.appendChild(headerRow); jsTbl.appendChild(thead);

      const tbody = document.createElement('tbody');
      const baseName = (fileName || 'pdf').replace(/\.[^.]+$/, '');
      scripts.forEach((s, idx) => {
        const tr = document.createElement('tr');

        const tdIcon = document.createElement('td'); tdIcon.className = 'zip-icon';
        tdIcon.textContent = '📜'; tr.appendChild(tdIcon);

        const tdTrig = document.createElement('td'); tdTrig.className = 'zip-path';
        tdTrig.textContent = s.trigger;
        const b = document.createElement('span'); b.className = 'zip-badge-danger';
        b.textContent = 'SCRIPT'; tdTrig.appendChild(b);
        tr.appendChild(tdTrig);

        const tdSize = document.createElement('td'); tdSize.className = 'zip-size';
        tdSize.textContent = this._fmtBytes(s.size); tr.appendChild(tdSize);

        const tdHints = document.createElement('td'); tdHints.className = 'zip-size';
        tdHints.textContent = (s.suspicious && s.suspicious.length) ?
          s.suspicious.slice(0, 3).join(', ') + (s.suspicious.length > 3 ? '…' : '') : '—';
        tr.appendChild(tdHints);

        const tdAct = document.createElement('td'); tdAct.className = 'zip-action';
        const openBtn = document.createElement('span'); openBtn.className = 'zip-badge-open';
        openBtn.textContent = '🔍 Open';
        openBtn.title = 'Open this script as an inner child for full analysis';
        openBtn.addEventListener('click', (ev) => {
          ev.stopPropagation();
          const safeTrigger = String(s.trigger || 'script').replace(/[^A-Za-z0-9_.-]+/g, '_');
          const safeName = `${baseName}_${String(idx + 1).padStart(2, '0')}_${safeTrigger}_${s.hash}.js`;
          this._openScript(s, safeName, wrap);
        });
        tdAct.appendChild(openBtn);
        tr.appendChild(tdAct);

        tbody.appendChild(tr);

        // Expandable source preview under each row
        const trCode = document.createElement('tr');
        const tdCode = document.createElement('td');
        tdCode.colSpan = 5;
        tdCode.style.cssText = 'padding:0;background:transparent;';
        const det = document.createElement('details');
        det.style.cssText = 'margin:0;padding:0;';
        const sum = document.createElement('summary');
        sum.style.cssText = 'cursor:pointer;padding:6px 12px;font-size:11px;color:#666;';
        sum.textContent = 'Show source';
        det.appendChild(sum);
        const pre = document.createElement('pre');
        pre.style.cssText = 'margin:0;padding:10px 14px;background:#0d1117;color:#c9d1d9;' +
          'font-size:11px;line-height:1.5;overflow-x:auto;max-height:320px;' +
          'border-top:1px solid #30363d;';
        pre.textContent = s.source;
        det.appendChild(pre);
        tdCode.appendChild(det);
        trCode.appendChild(tdCode);
        tbody.appendChild(trCode);
      });
      jsTbl.appendChild(tbody); wrap.appendChild(jsTbl);
    }
  }

  _openEmbedded(entry, wrap) {
    if (!entry.data) return;
    const bytes = entry.data instanceof Uint8Array ? entry.data : new Uint8Array(entry.data);
    const file = new File([bytes], entry.name || 'embedded',
      { type: entry.mime || 'application/octet-stream' });
    wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
  }

  /**
   * Open an extracted PDF JavaScript block as an inner child file — the
   * application's open-inner-file listener will push a nav state and route
   * the Uint8Array through the regular file-loading pipeline (script viewer +
   * YARA scan + IOC extraction).
   */
  _openScript(script, filename, wrap) {
    if (!script || !script.source) return;
    const bytes = new TextEncoder().encode(script.source);
    const file = new File([bytes], filename, { type: 'application/javascript' });
    wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
  }

  _downloadEmbedded(entry) {
    if (!entry.data) return;
    const bytes = entry.data instanceof Uint8Array ? entry.data : new Uint8Array(entry.data);
    window.FileDownload.downloadBytes(
      bytes,
      entry.name || 'embedded',
      entry.mime || 'application/octet-stream',
    );
  }

  _getFileIcon(name) {
    const ext = (name || '').split('.').pop().toLowerCase();
    if (['exe', 'dll', 'scr', 'com', 'msi'].includes(ext)) return '⚙️';
    if (['bat', 'cmd', 'ps1', 'vbs', 'js', 'sh'].includes(ext)) return '📜';
    if (['doc', 'docx', 'docm', 'odt', 'rtf'].includes(ext)) return '📄';
    if (['xls', 'xlsx', 'xlsm', 'ods', 'csv'].includes(ext)) return '📊';
    if (['ppt', 'pptx', 'pptm', 'odp'].includes(ext)) return '📽️';
    if (['pdf'].includes(ext)) return '📕';
    if (['zip', 'rar', '7z', 'tar', 'gz'].includes(ext)) return '📦';
    if (['jpg', 'jpeg', 'png', 'gif', 'bmp', 'svg'].includes(ext)) return '🖼️';
    if (['txt', 'log', 'md'].includes(ext)) return '📝';
    if (['html', 'htm', 'xml', 'json'].includes(ext)) return '🌐';
    if (['eml', 'msg'].includes(ext)) return '✉️';
    return '📄';
  }

  // ════════════════════════════════════════════════════════════════════════
  // Utilities
  // ════════════════════════════════════════════════════════════════════════

  _pdfStr(body, re) {
    const m = body.match(re);
    return m ? this._unescapePdfString(m[1]) : null;
  }
  _pdfHex(body, re) {
    const m = body.match(re);
    if (!m) return null;
    try {
      return m[1].match(/.{2}/g).map(h => String.fromCharCode(parseInt(h, 16))).join('')
        .replace(/\u0000/g, '').trim();
    } catch (_) { return null; }
  }

  _unescapePdfString(s) {
    // PDF literal strings use \n \r \t \b \f \( \) \\ and octal \ddd escapes
    return s
      .replace(/\\([nrtbf()\\])/g, (_, c) => ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', '(': '(', ')': ')', '\\': '\\' }[c]))
      .replace(/\\([0-7]{1,3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)))
      .replace(/[\x00-\x08\x0E-\x1F]/g, '');
  }

  _isDangerousExt(name) {
    if (!name) return false;
    const ext = (name.split('.').pop() || '').toLowerCase();
    return ['exe','dll','scr','com','pif','cpl','msi','bat','cmd','ps1',
            'vbs','vbe','js','jse','wsf','wsh','wsc','hta','lnk','inf',
            'reg','sct','chm','jar','iso','img','vhd','vhdx'].includes(ext);
  }

  _fmtBytes(n) {
    if (n == null) return '';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }

  /** Decode buffer to a string for regex scanning (latin-1 for raw bytes). */
  _decodeRaw(buffer) {
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);
    return LoupeBytes.toLatin1(bytes);
  }
}

// ════════════════════════════════════════════════════════════════════════════
// pdf.worker lifecycle.
//
// pdf.js owns its own dedicated worker (`vendor/pdf.worker.js`) outside the
// `WorkerManager` channels. `_activeDocs` tracks every open
// `PDFDocumentProxy` from both `render()` and `analyzeForSecurity()` so a
// rapid file switch (Back-then-forward, drag-and-drop while a render is in
// flight) can preempt in-flight `getPage()` / `page.render()` /
// `getJSActions()` work via `PdfRenderer.disposeWorker()` from
// `App._loadFile`.
//
// We deliberately do NOT terminate `pdfjsLib.GlobalWorkerOptions.workerPort`
// — pdf.js re-uses the global worker cheaply for the next document, and
// tearing it down forces an expensive re-spawn. `pdf.destroy()` per-doc is
// sufficient: it cancels the pending tasks for *that* document and lets the
// renderer / analyser catch the resulting `Worker was destroyed` /
// `AbortException` rejections as benign supersession.
// ════════════════════════════════════════════════════════════════════════════
PdfRenderer._activeDocs = new Set();

// Can pdf.js draw a page into this 2D context? It needs the vector
// drawing calls, which a real canvas has.
PdfRenderer.canDrawPage = function canDrawPage(ctx) {
  return !!ctx && typeof ctx.setTransform === 'function' && typeof ctx.beginPath === 'function'
    && typeof ctx.fill === 'function';
};

// ════════════════════════════════════════════════════════════════════════════
// What a PDF script does (pure; unit-tested through the Node build)
// ════════════════════════════════════════════════════════════════════════════

// Calls and shapes of the Acrobat exploits: rated wherever they are. The
// tables run over the script as written and as read back (`_jsScan`:
// comments dropped, escapes decoded, `x["name"]` read as `x.name`,
// literal strings joined), so `util["printf"]` is `util.printf`.
PdfRenderer.JS_EXPLOIT_API = [
  // Forms format numbers with util.printf("%,0.2f", x); the exploit gives
  // a field width in the thousands ("%45000f"), or builds the format.
  [/\butil\s*\.\s*printf\s*\(\s*(?:(["'])[^"']*%[-+ #0,]*\d{3,}|[^"'\s])/, 'util.printf with an overlong format (CVE-2008-2992)'],
  [/\bCollab\s*\.\s*collectEmailInfo\s*\(/, 'Collab.collectEmailInfo (CVE-2007-5659)'],
  [/\bCollab\s*\.\s*getIcon\s*\(/, 'Collab.getIcon (CVE-2009-0927)'],
  [/\bmedia\s*\.\s*newPlayer\s*\(/, 'media.newPlayer (CVE-2009-4324)'],
  [/\bspell\s*\.\s*customDictionaryOpen\s*\(/, 'spell.customDictionaryOpen (CVE-2009-1493)'],
  [/\.\s*getAnnots\s*\(/, 'getAnnots (CVE-2009-1492)'],
  [/\bprintSeps\s*\(/, 'printSeps (CVE-2010-4091)'],
  [/\bActiveXObject\b/, 'ActiveXObject (Windows script host objects)'],
];
PdfRenderer.JS_EXPLOIT_SHAPE = [
  [/(?:%u[0-9A-Fa-f]{4}){4}/, 'heap-spray shellcode (%u escapes)'],
  [/(?:\\x90){8}|(?:\\u9090){4}|(?:%u0c0c){2}|0x0c0c0c0c/i, 'NOP-sled / heap-spray pattern'],
  [/\b(?:while|for)\s*\([^)]{0,80}?\.\s*length\s*<=?\s*(?:0x[0-9a-f]{4,}|\d{5,})/i, 'heap-spray loop'],
  [/\b(?:eval|Function|set(?:TimeOut|Interval))\s*\(\s*(?:unescape|String\s*\.\s*fromCharCode|atob|decodeURIComponent)\s*\(/, 'evaluates decoded text (eval of unescape / fromCharCode / atob)'],
];
// Obfuscation: rated high when the script runs on open, medium otherwise.
PdfRenderer.JS_OBFUSCATION = [
  [/fromCharCode\s*\(\s*(?:(?:0x[0-9a-f]+|\d+)\s*,\s*){15,}/i, 'long String.fromCharCode list'],
  [/(?:\\x[0-9a-f]{2}|%[0-9a-f]{2}){128}/i, 'long hex-escaped string'],
  [/\[\s*(["'])[\w.]{1,16}\1\s*\+\s*(["'])[\w.]{1,16}\2/, 'member names built by concatenation'],
  [/\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e/, 'packed with eval(function(p,a,c,k,e…))'],
];
// Script that reaches outside the document. `nav` sends something or
// someone elsewhere (rated high on open); `reach` is beyond what a form
// needs (medium on open). On a click both are listed. The calls are
// matched on any object: `var a = app; a.launchURL(…)` is app.launchURL.
PdfRenderer.JS_NAV = [
  [/\blaunchURL\s*\(/, 'opens a URL (app.launchURL)'],
  [/\bgetURL\s*\(/, 'opens a URL (getURL)'],
  [/\bgotoURL\s*\(/, 'opens a URL (xfa.host.gotoURL)'],
  [/\bsubmitForm\s*\(/, 'submits the form (submitForm)'],
  [/\b(?:mailDoc|mailForm|mailMsg)\s*\(/, 'sends mail (mailDoc / mailMsg)'],
  [/\bNet\s*\.\s*(?:HTTP|SOAP|Discovery)\b|\.\s*HTTP\s*\.\s*request\s*\(|\bSOAP\s*\.\s*(?:request|connect|stream|queryServices)\s*\(|\bRSS\s*\.\s*addFeed\s*\(/, 'makes network requests (Net / SOAP)'],
  [/\b(?:Get|Post|Put)\s*\(\s*["'](?:https?|ftp|file):/i, 'makes network requests (FormCalc Get / Post / Put)'],
];
PdfRenderer.JS_REACH = [
  [/\bexportDataObject\s*\(/, 'saves an attachment to disk (exportDataObject)'],
  [/\b(?:importDataObject|importTextData|importAnFDF|importAnXFDF|importIcon)\s*\(/, 'reads a file from disk'],
  [/\b(?:exportData|importData)\s*\(/, 'exchanges form data with a file (exportData / importData)'],
  [/\bsaveAs\s*\(/, 'saves the document to disk (saveAs)'],
  [/\bopenDoc\s*\(/, 'opens another document (app.openDoc)'],
  [/\b(?:trustedFunction|beginPriv)\s*\(/, 'runs privileged code (app.trustedFunction)'],
  [/\bidentity\s*\.\s*(?:name|email|loginName|corporation)\b/, "reads the user's name or e-mail (identity)"],
  [/\bapp\s*\.\s*response\s*\(/, 'asks the user to type something (app.response)'],
  [/\bexecMenuItem\s*\(/, 'runs a menu command (app.execMenuItem)'],
  [/\b(?:eval|Function)\s*\(/, 'evaluates text as code (eval)'],
];

// What ordinary form and viewer code calls: JavaScript's own objects,
// Acrobat's document, field, event, app, util and color objects, and
// XFA's form model. A script that runs on open and calls anything else
// is not recognisably form code (`classifyScript`). Names the document's
// own scripts define, and AF* helpers, count as known.
PdfRenderer.JS_FORM_NAMES = new Set((
  // JavaScript
  'length push pop shift unshift slice splice concat join reverse sort indexOf lastIndexOf forEach map filter ' +
  'reduce some every toString toFixed toPrecision toExponential valueOf charAt charCodeAt substr substring ' +
  'toUpperCase toLowerCase toLocaleUpperCase toLocaleLowerCase split replace match search trim test exec ' +
  'localeCompare fromCharCode getTime getDate getDay getMonth getFullYear getYear getHours getMinutes getSeconds ' +
  'getMilliseconds getUTCDate getUTCDay getUTCMonth getUTCFullYear getUTCHours getUTCMinutes getUTCSeconds ' +
  'setDate setMonth setFullYear setYear setHours setMinutes setSeconds setMilliseconds setTime toDateString ' +
  'toTimeString toLocaleDateString toLocaleString toLocaleTimeString toUTCString toGMTString toISOString ' +
  'getTimezoneOffset now parse UTC floor ceil round abs min max pow sqrt random log exp sin cos tan atan PI ' +
  'parseInt parseFloat isNaN isFinite Number String Date Array Object Math RegExp Boolean Error hasOwnProperty ' +
  'prototype call apply source global ignoreCase multiline lastIndex index input MAX_VALUE MIN_VALUE NaN ' +
  'POSITIVE_INFINITY NEGATIVE_INFINITY isArray keys message name ' +
  // Acrobat: document
  'getField getNthFieldName numFields numPages pageNum print resetForm calculateNow calculate dirty info ' +
  'Title Author Subject Keywords Creator Producer CreationDate ModDate title author subject keywords creator ' +
  'producer creationDate modDate documentFileName filesize zoom zoomType layout pageWindowRect getPageBox ' +
  'getPageRotation getPageLabel bookmarkRoot children gotoNamedDest scroll viewState external hidden delay ' +
  'getOCGs state initState locked nocache numTemplates ' +
  // Acrobat: field
  'value valueAsString display readonly required textColor fillColor strokeColor borderColor bgColor fgColor ' +
  'textFont textSize alignment rect page setFocus setItems insertItemAt deleteItemAt clearItems getItemAt numItems ' +
  'currentValueIndices exportValues buttonSetCaption buttonGetCaption buttonPosition buttonAlignX buttonAlignY ' +
  'buttonScaleHow buttonScaleWhen buttonFitBounds checkThisBox isBoxChecked isDefaultChecked defaultIsChecked ' +
  'defaultValue userName type multiline charLimit comb doNotScroll doNotSpellCheck password editable ' +
  'multipleSelection commitOnSelChange lineWidth borderStyle highlight rotation style submitName richText ' +
  'richValue defaultStyle radiosInUnison calcOrderIndex setLock getArray readOnly ' +
  'visible noPrint noView solid dashed beveled inset underline none invert outline push ' +
  'black white red green blue cyan magenta yellow dkGray gray ltGray transparent convert equal ' +
  'Helv HelvB HelvI HelvBI Times TimesB TimesI TimesBI Cour CourB CourI CourBI Symbol ZapfD ' +
  'ch cr di sq st ci fitP fitW fitH fitV pref refW textOnly iconOnly iconTextV textIconV iconTextH textIconH ' +
  'overlay proportional anamorphic always never tooBig tooSmall ' +
  // Acrobat: event, app, util, console
  'change changeEx willCommit rc target targetName selStart selEnd keyDown modifier shift commitKey fieldFull ' +
  'richChange richChangeEx alert beep viewerVersion viewerType viewerVariation platform language formsVersion ' +
  'focusRect runtimeHighlight runtimeHighlightColor clearTimeOut clearInterval popUpMenu popUpMenuEx goBack ' +
  'goForward fs isFullScreen thermometer begin end cancelled text printd printx printf scand println show clear ' +
  'hide setTimeOut setInterval ' +
  // XFA
  'xfa host form resolveNode resolveNodes rawValue formattedValue editValue presence access item nodes parent ' +
  'somExpression messageBox getFocus currentPage pageDown pageUp resetData validate currentDate ' +
  'data record pageCount pageSpan absPage absPageCount absPageSpan relayout recalculate execInitialize ' +
  'execCalculate execValidate execEvent remerge addItem boundItem getDisplayItem getSaveItem selectedIndex ' +
  'setItemState deleteItem border edge color font typeface size caption ui oneOfChild instanceManager ' +
  'addInstance removeInstance setInstances count moveInstance isNull mandatory mandatoryMessage ' +
  'validationMessage assist toolTip speak h w x y minH minW maxH maxW keep margin para hAlign vAlign newText ' +
  'prevText fullText prevContentType contentType appType version numberOfPages isPropertySpecified ' +
  'getElement setElement isRecordGroup nodeType className ns datasets template locale ' +
  'formatMessage getAttribute setAttribute fillColorValue borderColorValue assignNode createNode append remove ' +
  'insert clone loadXML saveXML getDelta getDeltas restore nullTest fill event variation formNodes isCompatibleNS ' +
  'namedItem moveCurrentRecord gotoRecord recordsBefore recordsAfter currentRecordNumber relayoutPageArea ' +
  'pageContent sheet sheetCount sheetInBatch emit reset reenter newContentType documentCountInBatch ' +
  'documentInBatch openList validationsEnabled calculationsEnabled dataWindow layout'
).split(/\s+/).filter(Boolean));

// What Adobe's version check calls besides form code (`opts.adobe`).
PdfRenderer.JS_ADOBE_CHECK = new Set(['getURL', 'launchURL', 'response', 'findComponent']);

// Host objects of Acrobat's and XFA's JavaScript: a member of one picked
// by a name computed at run time is hidden from a reader.
PdfRenderer.JS_HOSTS = new Set(['app', 'this', 'event', 'util', 'global', 'xfa', 'Collab', 'SOAP', 'Net', 'media',
  'console', 'identity', 'security', 'spell', 'search', 'host', 'eval', 'Function', 'String', 'Object']);
// Where a script can read text that is not in the script: what a dropper
// stages there and evaluates on open.
PdfRenderer.JS_STAGED = new Set(['info', 'getPageNthWord', 'getPageNumWords', 'dataObjects', 'getDataObject',
  'getDataObjectContents', 'stringFromStream', 'getAnnot', 'getAnnots', 'contents', 'metadata', 'rawValue',
  'value', 'valueAsString', 'getItemAt', 'getElementsByTagName', 'readFileIntoStream', 'Title', 'Subject', 'Keywords']);

/**
 * A script read back as code: comments dropped, escapes decoded,
 * `x["name"]` as `x.name`, literal strings joined (`"a" + "b"`), and
 * `String.fromCharCode` / `unescape` / `atob` of literals decoded. Returns
 *   norm     the code as read back (for the regex tables)
 *   members  member names it uses, calls  the free functions it calls,
 *   defined  names it declares or assigns
 *   dyn      constructs that hide what the code does (indirect eval, a host
 *            member picked at run time, escaped identifiers)
 *   evals    code it evaluates whose text is not a literal ('eval', …)
 *   odd      other things form code does not do (`with`)
 * The text of a literal handed to eval / setTimeOut is read as code too.
 */
PdfRenderer._jsScan = function _jsScan(src, depth) {
  const R = PdfRenderer;
  const s = String(src || '');
  const n = Math.min(s.length, 16 * 1024 * 1024);
  const out = { norm: '', members: new Set(), calls: new Set(), defined: new Set(), props: new Set(), dyn: new Set(), evals: new Set(), odd: new Set(), inner: '' };
  const KEYS = ['members', 'calls', 'defined', 'props', 'dyn', 'evals', 'odd'];
  const toks = [];
  const isIdStart = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 36 || c === 95 || c > 127;
  const isIdChar = (c) => isIdStart(c) || (c >= 48 && c <= 57);
  const esc = (j) => {
    const c = s[j + 1];
    if (c === 'u') {
      if (s[j + 2] === '{') {
        const e = s.indexOf('}', j + 3);
        const cp = e > 0 && e - j < 12 ? parseInt(s.slice(j + 3, e), 16) : NaN;
        return cp >= 0 && cp <= 0x10FFFF ? [String.fromCodePoint(cp), e + 1] : ['u', j + 2];
      }
      const h = s.slice(j + 2, j + 6);
      return /^[0-9a-fA-F]{4}$/.test(h) ? [String.fromCharCode(parseInt(h, 16)), j + 6] : ['u', j + 2];
    }
    if (c === 'x') {
      const h = s.slice(j + 2, j + 4);
      return /^[0-9a-fA-F]{2}$/.test(h) ? [String.fromCharCode(parseInt(h, 16)), j + 4] : ['x', j + 2];
    }
    if (c === '\r') return ['', s[j + 2] === '\n' ? j + 3 : j + 2];
    if (c === '\n' || c === '\u2028' || c === '\u2029') return ['', j + 2];
    if (c >= '0' && c <= '7') {
      let k = j + 1;
      while (k < j + 4 && s[k] >= '0' && s[k] <= '7') k++;
      return [String.fromCharCode(parseInt(s.slice(j + 1, k), 8) & 0xFF), k];
    }
    return [({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v' })[c] || c || '', j + 2];
  };
  const OPS = '=!<>&|+-*%^~';
  let i = 0;
  while (i < n && toks.length < 500000) {
    const c = s.charCodeAt(i);
    if (c <= 32 || c === 0xA0 || c === 0xFEFF || c === 0x2028 || c === 0x2029) { i++; continue; }
    if (c === 47) {
      const d = s.charCodeAt(i + 1);
      if (d === 47) { while (i < n && s.charCodeAt(i) !== 10 && s.charCodeAt(i) !== 13) i++; continue; }
      if (d === 42) { const e = s.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; continue; }
      // A regular expression where an operand is expected.
      const p = toks[toks.length - 1];
      if (!p || (p.t === 'p' && !/^[)\]}]$/.test(p.v)) || (p.t === 'id' && /^(?:return|typeof|case|in|of|new|delete|void|throw|instanceof)$/.test(p.v))) {
        let j = i + 1;
        let cls = false;
        while (j < n && j - i < 4096) {
          const ch = s[j];
          if (ch === '\\') { j += 2; continue; }
          if (ch === '\n' || ch === '\r') break;
          if (ch === '[') cls = true;
          else if (ch === ']') cls = false;
          else if (ch === '/' && !cls) break;
          j++;
        }
        if (s[j] === '/') {
          j++;
          while (j < n && isIdChar(s.charCodeAt(j))) j++;
          toks.push({ t: 're', v: s.slice(i, j) });
          i = j;
          continue;
        }
      }
      toks.push({ t: 'p', v: '/' });
      i++;
      continue;
    }
    if (c === 34 || c === 39 || c === 96) {
      const q = s[i];
      let j = i + 1;
      let v = '';
      let lit = true;
      while (j < n && s[j] !== q) {
        if (s[j] === '\\') { const [ch, k] = esc(j); v += ch; j = k; continue; }
        if (q !== '`' && (s[j] === '\n' || s[j] === '\r')) break;
        if (q === '`' && s[j] === '$' && s[j + 1] === '{') {
          // A template's expression: a literal joins the text. Nested
          // deeper than a few levels, it is read as a dynamic value.
          let k = j + 2;
          let b = 1;
          while (k < n && b > 0) { if (s[k] === '{') b++; else if (s[k] === '}') b--; k++; }
          if ((depth || 0) >= 4) { lit = false; out.odd.add('deeply nested template strings'); j = k; continue; }
          const inner = R._jsScan(s.slice(j + 2, k - 1), (depth || 0) + 1);
          for (const key of KEYS) for (const x of inner[key]) out[key].add(x);
          const m = /^\s*"((?:[^"\\]|\\.)*)"\s*$/.exec(inner.norm);
          if (m) v += m[1]; else lit = false;
          j = k;
          continue;
        }
        v += s[j];
        j++;
      }
      toks.push({ t: 'str', v, lit });
      i = j + 1;
      continue;
    }
    if (isIdStart(c) || (c === 92 && s[i + 1] === 'u')) {
      let j = i;
      let v = '';
      let escaped = false;
      while (j < n) {
        const d = s.charCodeAt(j);
        if (d === 92 && s[j + 1] === 'u') { const [ch, k] = esc(j); v += ch; j = k; escaped = true; continue; }
        if (!isIdChar(d)) break;
        v += s[j];
        j++;
      }
      if (escaped) out.dyn.add('escaped identifier names');
      toks.push({ t: 'id', v });
      i = j;
      continue;
    }
    if ((c >= 48 && c <= 57) || (c === 46 && s.charCodeAt(i + 1) >= 48 && s.charCodeAt(i + 1) <= 57)) {
      let j = i + 1;
      while (j < n && /[0-9A-Za-z_.]/.test(s[j])) j++;
      toks.push({ t: 'num', v: s.slice(i, j) });
      i = j;
      continue;
    }
    if (OPS.indexOf(s[i]) >= 0) {
      let j = i + 1;
      while (j < n && j - i < 4 && OPS.indexOf(s[j]) >= 0) j++;
      toks.push({ t: 'p', v: s.slice(i, j) });
      i = j;
      continue;
    }
    toks.push({ t: 'p', v: s[i] });
    i++;
  }

  // What was not read cannot be vouched for.
  if (i < s.length) out.odd.add('too long to read in full');

  // Literals decoded and joined: String.fromCharCode(…), unescape("…"),
  // atob("…"), then "a" + "b".
  const isP = (t, v) => t && t.t === 'p' && t.v === v;
  const isStr = (t) => t && t.t === 'str' && t.lit;
  let a = [];
  for (let k = 0; k < toks.length; k++) {
    const t = toks[k];
    if (t.t === 'id' && (t.v === 'fromCharCode' || t.v === 'unescape' || t.v === 'atob' || t.v === 'decodeURIComponent') && isP(toks[k + 1], '(')) {
      let j = k + 2;
      const args = [];
      while (j < toks.length && args.length < 100000) {
        const x = toks[j];
        if (t.v === 'fromCharCode' ? x.t === 'num' : isStr(x)) args.push(x);
        else break;
        if (isP(toks[j + 1], ',')) { j += 2; continue; }
        j++;
        break;
      }
      if (args.length && isP(toks[j], ')') && (t.v === 'fromCharCode' || args.length === 1)) {
        let v = null;
        try {
          if (t.v === 'fromCharCode') v = args.map(x => String.fromCharCode(Number(x.v) & 0xFFFF)).join('');
          else if (t.v === 'atob') v = typeof atob === 'function' ? atob(args[0].v.replace(/\s+/g, '')) : null;
          else if (t.v === 'decodeURIComponent') v = decodeURIComponent(args[0].v);
          else v = args[0].v.replace(/%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})/g, (_, u, h) => String.fromCharCode(parseInt(u || h, 16)));
        } catch (_) { v = null; }
        if (v !== null) {
          // `String.fromCharCode` drops its receiver with it.
          if (t.v === 'fromCharCode' && isP(a[a.length - 1], '.')) { a.pop(); if (a.length && a[a.length - 1].t === 'id') a.pop(); }
          a.push({ t: 'str', v, lit: true, decoded: t.v });
          k = j;
          continue;
        }
      }
    }
    a.push(t);
  }
  const joined = [];
  for (let k = 0; k < a.length; k++) {
    const t = a[k];
    if (isStr(t) && isP(a[k + 1], '+') && isStr(a[k + 2])) {
      let v = t.v;
      while (isP(a[k + 1], '+') && isStr(a[k + 2]) && v.length < 4 * 1024 * 1024) { v += a[k + 2].v; k += 2; }
      joined.push({ t: 'str', v, lit: true });
      continue;
    }
    joined.push(t);
  }
  a = joined;

  // `x["name"]` is `x.name`.
  const HOSTS = R.JS_HOSTS;
  const aliases = new Set();
  const isName = (v) => /^[A-Za-z_$][\w$]*$/.test(v);
  const norm = [];
  for (let k = 0; k < a.length; k++) {
    const t = a[k];
    const prev = norm[norm.length - 1];
    if (isP(t, '[') && prev && (prev.t === 'id' || isP(prev, ')') || isP(prev, ']'))) {
      if (isStr(a[k + 1]) && isP(a[k + 2], ']') && isName(a[k + 1].v)) {
        norm.push({ t: 'p', v: '.' }, { t: 'id', v: a[k + 1].v });
        k += 2;
        continue;
      }
      const num = a[k + 1] && a[k + 1].t === 'num' && isP(a[k + 2], ']');
      if (!num && prev.t === 'id' && (HOSTS.has(prev.v) || aliases.has(prev.v)) && !isP(norm[norm.length - 2], '.')) {
        out.dyn.add('a member name computed at run time');
      } else if (!num && !isStr(a[k + 1])) {
        // An index built by a decoder or a call on a host object's member.
        let j = k + 1;
        let b = 1;
        let calls = false;
        while (j < a.length && j - k < 64) {
          if (isP(a[j], '[')) b++;
          else if (isP(a[j], ']') && --b === 0) break;
          if (a[j].t === 'str' && a[j].decoded) calls = true;
          j++;
        }
        if (calls) out.dyn.add('a member name computed at run time');
      }
    }
    // `var x = app;` makes x the host object.
    if (t.t === 'id' && (HOSTS.has(t.v)) && prev && prev.t === 'p' && prev.v === '=' && norm.length >= 2 && norm[norm.length - 2].t === 'id' &&
        (isP(a[k + 1], ';') || isP(a[k + 1], ',') || isP(a[k + 1], ')') || !a[k + 1] || (a[k + 1].t === 'id'))) {
      aliases.add(norm[norm.length - 2].v);
    }
    norm.push(t);
  }

  // What the code uses and defines.
  const KEYWORDS = /^(?:if|else|for|while|do|return|function|var|let|const|new|typeof|instanceof|in|of|switch|case|default|break|continue|try|catch|finally|throw|delete|void|this|null|true|false|undefined|with|get|set)$/;
  let inVar = false;
  let paren = 0;
  let params = -1;
  for (let k = 0; k < norm.length; k++) {
    const t = norm[k];
    const prev = norm[k - 1];
    const next = norm[k + 1];
    if (t.t === 'p') {
      if (t.v === ';') inVar = false;
      if (t.v === '(') { paren++; }
      if (t.v === ')') { paren--; if (params === paren) params = -1; }
      continue;
    }
    if (t.t !== 'id') continue;
    const v = t.v;
    if (v === 'var' || v === 'let' || v === 'const') { inVar = true; continue; }
    if (v === 'function') {
      if (next && next.t === 'id') out.defined.add(next.v);
      params = paren;
      continue;
    }
    if (v === 'catch' && isP(next, '(') && norm[k + 2] && norm[k + 2].t === 'id') { out.defined.add(norm[k + 2].v); continue; }
    if (v === 'with' && isP(next, '(')) { out.odd.add('a with statement'); continue; }
    const member = isP(prev, '.');
    if (params >= 0 && paren > params && !member) { out.defined.add(v); continue; }
    if (inVar && !member && (isP(prev, 'var') || prev.t === 'id' && /^(?:var|let|const)$/.test(prev.v) || isP(prev, ','))) { out.defined.add(v); continue; }
    if (next && next.t === 'p' && next.v === ':' && (isP(prev, '{') || isP(prev, ','))) { out.props.add(v); continue; }
    const assigned = next && next.t === 'p' && /^(?:=|\+=|-=|\|\|=)$/.test(next.v);
    if (assigned) (member ? out.props : out.defined).add(v);
    if (member) {
      // Adobe's version check keeps its strings and URLs on its own ADBE
      // object: names there are its own.
      if (norm[k - 2] && norm[k - 2].t === 'id' && norm[k - 2].v === 'ADBE') { out.props.add(v); continue; }
      out.members.add(v);
      if (v === 'constructor' && (isP(next, '(') || isP(next, '.'))) out.dyn.add('the Function constructor (constructor.constructor)');
    } else if (isP(next, '(') && !KEYWORDS.test(v)) {
      out.calls.add(v);
    }
    // Code built at run time: eval, Function, setTimeOut / setInterval.
    const evalish = v === 'eval' || v === 'Function' || ((v === 'setTimeOut' || v === 'setInterval' || v === 'setTimeout') && member);
    if (!evalish) continue;
    if (!isP(next, '(')) {
      if (v === 'eval' && !member) out.dyn.add('eval used by another name');
      if (v === 'Function' && !member && !(prev && prev.t === 'id' && prev.v === 'instanceof')) out.dyn.add('the Function constructor used by another name');
      continue;
    }
    const arg = norm[k + 2];
    const after = norm[k + 3];
    if (isStr(arg) && (isP(after, ')') || isP(after, ','))) {
      // A literal: its text is code, read with the rest.
      if ((depth || 0) < 3 && out.inner.length < 4 * 1024 * 1024) {
        const inner = R._jsScan(arg.v, (depth || 0) + 1);
        for (const key of KEYS) for (const x of inner[key]) out[key].add(x);
        out.inner += '\n' + inner.norm + inner.inner;
      }
    } else {
      out.evals.add(v === 'eval' || v === 'Function' ? v : 'app.' + v);
    }
  }
  out.norm = norm.map(t => t.t === 'str' ? '"' + t.v.replace(/"/g, "'") + '"' : t.v).join(' ');
  return out;
};

// What runs XFA scripts: the event, calculate, validate or variables
// element each one is in. A script element sits directly in one of them,
// so the nearest of their tags before it says which (`context(at)` →
// { auto, trigger }).
PdfRenderer.XFA_AUTO_EVENTS = new Set(['initialize', 'docready', 'ready', 'layoutready', 'indexchange']);
PdfRenderer._xfaContexts = function _xfaContexts(raw) {
  const marks = [];
  for (const m of raw.matchAll(/<(\/?)(event|calculate|validate|variables)\b([^>]{0,1024})>/gi)) {
    if (marks.length >= 200000) break;
    marks.push({ at: m.index, end: m.index + m[0].length, close: !!m[1], tag: m[2].toLowerCase(), attrs: m[3] });
  }
  const context = (at) => {
    let lo = 0, hi = marks.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (marks[mid].at < at) lo = mid + 1; else hi = mid; }
    const k = marks[lo - 1];
    if (!k || k.close) return { auto: false, trigger: 'XFA script' };
    if (k.tag === 'variables') return { auto: false, trigger: 'XFA script object' };
    if (k.tag !== 'event') return { auto: true, trigger: `XFA ${k.tag} script` };
    const act = (k.attrs.match(/activity\s*=\s*["']([^"']*)["']/i) || [])[1] || '';
    return { auto: PdfRenderer.XFA_AUTO_EVENTS.has(act.toLowerCase()), trigger: `XFA ${act || 'event'} script` };
  };
  context.marks = marks;
  return context;
};

// A run of `min` base64 characters (one pass; the regex /[A-Za-z0-9+/]{2000,}/
// retries from every character of every shorter run).
PdfRenderer._longRun = function _longRun(s, min) {
  let run = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47) {
      if (++run >= min) return true;
    } else run = 0;
  }
  return false;
};

PdfRenderer._rank = function _rank(t) {
  return ({ info: 0, low: 1, medium: 2, high: 3, critical: 4 })[t] || 0;
};

// Names the document's scripts define, for `classifyScript`'s `defined`:
// what one script declares another may call ({ vars, props }: functions
// and variables, and members it assigns).
PdfRenderer.definedNames = function definedNames(sources, props) {
  const out = { vars: new Set(), props: new Set(props || []) };
  for (const src of (sources || []).slice(0, 1000)) {
    const scan = PdfRenderer._jsScan(src);
    // A document-level function is a member of the document too, and an
    // XFA script object's functions are members of that object.
    for (const v of scan.defined) { out.vars.add(v); out.props.add(v); }
    for (const v of scan.props) out.props.add(v);
  }
  return out;
};

/**
 * What a PDF script does, and how much it matters.
 *   opts.auto        it runs without a click (document open, page open)
 *   opts.adobe       the document's scripts are Adobe's Reader version
 *                    check, whose update prompt opens adobe.com
 *   opts.attachments names of the PDF's attached files
 *   opts.defined     names the document's scripts define (definedNames)
 *   opts.formCalc    the script is XFA FormCalc, not JavaScript
 *   opts.cut         only the start of the script could be read
 * Returns { severity, does: [labels that rate], hints: [every label] }.
 * Form and viewer code (fields, formats, calculations, print, alerts) is
 * `info`. A script that runs on open and is not recognisably that (it
 * calls something form code does not, or hides what it calls) is medium
 * at least.
 */
PdfRenderer.classifyScript = function classifyScript(src, opts) {
  const o = opts || {};
  const auto = !!o.auto;
  const scan = PdfRenderer._jsScan(src);
  if (o.cut) scan.odd.add('too long to read in full');
  let s = String(src || '') + '\n' + scan.norm + scan.inner;
  // Adobe's version check opens Adobe's update page from ADBE.* variables
  // (each one set to an adobe.com URL, which `opts.adobe` checked).
  if (o.adobe) {
    s = s.replace(/\b(?:launchURL|getURL|response)\s*\(\s*\{?[^);]{0,400}?ADBE\s*\./g, 'adobeUpdatePrompt(');
  }
  const api = [], shape = [], obf = [], nav = [], reach = [];
  for (const [re, label] of PdfRenderer.JS_EXPLOIT_API) if (re.test(s)) api.push(label);
  for (const [re, label] of PdfRenderer.JS_EXPLOIT_SHAPE) if (re.test(s)) shape.push(label);
  for (const [re, label] of PdfRenderer.JS_OBFUSCATION) if (re.test(s)) obf.push(label);
  for (const label of scan.dyn) obf.push(label);
  const decoder = /\b(?:unescape|atob)\s*\(|fromCharCode\s*\(/.test(s);
  if (!shape.length && decoder && (/\b(?:eval|Function)\s*\(/.test(s) || scan.evals.size)) obf.push('eval alongside a decoder (unescape / fromCharCode / atob)');
  if (decoder && PdfRenderer._longRun(s, 2000)) obf.push('long base64 string with a decoder');
  // Code built from text the document carries elsewhere (its info
  // dictionary, page text, an attachment, an annotation, a field): how a
  // dropper keeps its payload out of the script.
  const staged = [...scan.members, ...scan.calls].filter(v => PdfRenderer.JS_STAGED.has(v));
  if (scan.evals.size && staged.length && auto) obf.push(`evaluates text it reads from the document (${staged.slice(0, 3).join(', ')})`);
  // Launching an attachment is the dropper's call.
  let launch = null;
  const lm = s.match(/\bexportDataObject\s*\(\s*\{[^}]{0,400}?\bnLaunch\s*:\s*[12]/) ||
    s.match(/\bexportDataObject\s*\(\s*["'][^"']*["']\s*,[^,)]*,[^,)]*,\s*[12]\s*\)/) ||
    (/\bexportDataObject\s*\(/.test(s) && s.match(/\bnLaunch\s*(?::|=)\s*[12]\b/));
  if (lm) {
    const nm = lm[0].match(/cName\s*:\s*(["'])([^"']*)\1/) || lm[0].match(/exportDataObject\s*\(\s*(["'])([^"']*)\1/) ||
      s.match(/\bcName\s*(?::|=)\s*(["'])([^"']*)\1/);
    launch = { name: nm ? nm[2] : '' };
  }
  for (const [re, label] of PdfRenderer.JS_NAV) if (re.test(s)) nav.push(label);
  for (const [re, label] of PdfRenderer.JS_REACH) {
    if (!re.test(s)) continue;
    if (launch && /exportDataObject/.test(label)) continue;
    if (/eval/.test(label) && (obf.length || shape.length)) continue;
    reach.push(label);
  }
  if (!reach.some(l => /eval/.test(l)) && scan.evals.size && !obf.length && !shape.length) reach.push(`evaluates text as code (${[...scan.evals].join(', ')})`);
  // Where it sends someone: the URL literals of the navigation calls.
  const targets = [];
  for (const m of s.matchAll(/\b(?:launchURL|getURL|gotoURL|submitForm|openDoc)\s*\(\s*(?:\{[^}]{0,200}?c(?:URL|Path|DIPath)\s*:\s*)?(["'])((?:https?|ftp|file|smb):[^"']{1,200}|\\\\[^"']{1,200})\1/g)) {
    if (!targets.includes(m[2])) targets.push(m[2]);
    if (targets.length >= 3) break;
  }
  if (targets.length && /openDoc/.test(s) && !nav.some(l => /openDoc/.test(l)) && targets.some(t => /^(https?|ftp|smb|file):|^\\\\/i.test(t))) {
    nav.push('opens a remote document (app.openDoc)');
  }
  const named = auto ? [...new Set((s.match(/\b(?:https?|ftp):\/\/[^\s"'<>()\\]{3,200}/gi) || [])
    .filter(u => !/^[a-z]+:\/\/([\w-]+\.)*adobe\.com(?:[/:?#]|$)/i.test(u)))].slice(0, 2) : [];
  // Not recognisably form code: what it calls that forms do not.
  // A member is known when a script assigns it (a variable or function of
  // the same name is not that member); a function when a script declares it.
  const d = o.defined || { vars: new Set(), props: new Set() };
  const known = (v, call) => PdfRenderer.JS_FORM_NAMES.has(v) || scan.props.has(v) || d.props.has(v) ||
    (call && (scan.defined.has(v) || d.vars.has(v))) ||
    /^AF[A-Z]\w*$/.test(v) || v.length <= 2 || (o.adobe && PdfRenderer.JS_ADOBE_CHECK.has(v));
  const unknown = o.formCalc ? [] : [...new Set([...[...scan.members].filter(v => !known(v, false)),
    ...[...scan.calls].filter(v => !known(v, true))])];

  let sev = 'info';
  const up = (t) => { if (PdfRenderer._rank(t) > PdfRenderer._rank(sev)) sev = t; };
  const does = [];
  if (api.length || shape.length) {
    up(api.length >= 2 || (api.length && (shape.length || obf.length)) ? 'critical' : 'high');
    does.push(...api, ...shape);
  }
  if (launch) {
    const names = launch.name ? [launch.name] : (o.attachments || []);
    const exe = names.some(n => /\.(exe|com|bat|cmd|scr|pif|ps1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|msi|cpl|jar|dll|reg|sct|chm|iso|img|vhdx?)$/i.test(n));
    up(exe ? 'critical' : 'high');
    does.push(`launches an attachment${launch.name ? ' (' + launch.name + ')' : ''} (exportDataObject nLaunch)`);
  }
  if (nav.length) {
    up(auto ? 'high' : 'low');
    does.push(...nav.map((l, i) => (i === 0 && targets.length) ? `${l}: ${targets.join(', ')}` : l));
  }
  if (obf.length) { up(auto ? 'high' : 'medium'); does.push(...obf); }
  if (reach.length) { up(auto ? 'medium' : 'low'); does.push(...reach); }
  if (named.length && !nav.length) { up('medium'); does.push(`names ${named.join(', ')}`); }
  const odd = [...scan.odd, ...unknown.slice(0, 6)];
  if (auto && odd.length && PdfRenderer._rank(sev) < PdfRenderer._rank('high')) {
    up('medium');
    does.push(`is not recognisably form code: ${scan.odd.size ? [...scan.odd].join(', ') + (unknown.length ? '; ' : '') : ''}` +
      (unknown.length ? `calls ${unknown.slice(0, 6).join(', ')}${unknown.length > 6 ? ' …' : ''}` : ''));
  }
  const hints = [...api, ...shape, ...(launch ? ['exportDataObject nLaunch'] : []), ...nav, ...obf, ...reach];
  if (!auto && unknown.length) hints.push(`calls ${unknown.slice(0, 6).join(', ')}`);
  return { severity: sev, does, hints };
};

// Adobe's "this form needs a newer Reader" scripts: every ADBE.*URL
// variable they set is an adobe.com address.
PdfRenderer._adobeVersionCheck = function _adobeVersionCheck(sources) {
  const all = sources.join('\n');
  const urls = [...all.matchAll(/\bADBE\s*\.\s*\w*URL\w*\s*=\s*(["'])([^"']*)\1/g)].map(m => m[2]);
  return urls.length > 0 && urls.every(u => /^https?:\/\/([\w-]+\.)*adobe\.com(?:[/:?#]|$)/i.test(u));
};

// Page / annotation / document / field event keys of an /AA dictionary:
// [what triggers it, does it run without a click].
PdfRenderer.AA_TRIGGERS = {
  O: ['when the page opens', true], C: ['when a field is calculated', false],
  PO: ['when its page opens', true], PV: ['when its page is shown', true],
  PC: ['when its page closes', true], PI: ['when its page is hidden', true],
  WC: ['when the document closes', true], WS: ['before the document is saved', false],
  DS: ['after the document is saved', false], WP: ['before the document is printed', false],
  DP: ['after the document is printed', false],
  E: ['when the pointer enters', false], X: ['when the pointer leaves', false],
  D: ['on mouse down', false], U: ['on click', false], Fo: ['on focus', false], Bl: ['on blur', false],
  K: ['on a keystroke', false], F: ['when a field is formatted', false], V: ['when a field is validated', false],
};

// ── Launch / GoTo targets and links ─────────────────────────────────────────

// A /Launch target that runs a program rather than opening a document:
// parameters, a program or script by name or extension (Windows drops
// trailing dots and spaces, and `file.txt:x.exe` is a stream of a file),
// a command line written into the target (`cmd.exe /c …`), or a name
// with no extension, which Windows looks up on the PATH.
PdfRenderer.LAUNCH_PROGRAMS = /^(?:cmd|command|powershell|powershell_ise|pwsh|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|msiexec|conhost|explorer|forfiles|schtasks|wmic|msbuild|installutil|regasm|regsvcs|cmstp|hh|odbcconf|pcalua|scriptrunner|curl|wget|bash|sh|zsh|ksh|osascript|open|python[\d.]*|pythonw|perl|ruby|node|java|javaw|php)(?:\.exe)?$/;
PdfRenderer.LAUNCH_EXT = /\.(?:exe|com|bat|cmd|scr|pif|ps1|psm1|psd1|vbs|vbe|js|jse|wsf|wsh|wsc|ws|hta|lnk|url|website|msi|msp|mst|cpl|ocx|jar|jnlp|dll|sys|app|command|terminal|tool|workflow|scpt|applescript|pkg|dmg|desktop|sh|run|py|pyw|pl|rb|reg|inf|sct|chm|msc|iso|img|vhdx?|appref-ms|application|xbap|settingcontent-ms|library-ms|search-ms|searchconnector-ms|diagcab|xll|gadget|scf|appx|msix|msixbundle|appinstaller)$/;
PdfRenderer._launchRunsProgram = function _launchRunsProgram(target, params) {
  const R = PdfRenderer;
  if (params && String(params).trim()) return true;
  const t = String(target || '').trim().toLowerCase().replace(/["']/g, '');
  const baseOf = (x) => x.split(/[\\/]/).pop().replace(/[. ]+$/, '').replace(/::\$data$/, '');
  const base = baseOf(t);
  if (!base) return false;
  const runs = (b) => R.LAUNCH_PROGRAMS.test(b) || b.split(':').some(part => R.LAUNCH_EXT.test(part.replace(/[. ]+$/, '')));
  if (runs(base)) return true;
  // `cmd.exe /c calc`: the program is the first word.
  const first = t.split(/\s+/)[0];
  if (first !== t && runs(baseOf(first))) return true;
  return !/\.[^.]+$/.test(base) && !/^[a-z]:$/.test(base);
};

// A GoTo / Launch target on another host: a URL or a UNC path (opening
// one sends the user's Windows credentials to that host).
PdfRenderer._isRemoteTarget = function _isRemoteTarget(t) {
  const s = String(t || '').trim();
  return /^(https?|ftp|smb|webdavs?|davs?):/i.test(s) || /^file:\/\/(?!\/|localhost\/)[^/]/i.test(s) ||
    /^\\\\[^\\]/.test(s) || /^\/\/[^/]/.test(s);
};

// A link is listed at info, unless following it runs script or reaches
// a file share.
PdfRenderer._linkSeverity = function _linkSeverity(uri) {
  return PdfRenderer._linkKind(uri) ? 'medium' : 'info';
};
PdfRenderer._linkKind = function _linkKind(uri) {
  const u = String(uri || '').trim();
  if (/^(javascript|vbscript|data):/i.test(u)) return 'a script or data URL';
  if (/^\\\\[^\\]/.test(u) || /^file:\/\/(?!\/|localhost\/)[^/]/i.test(u) || /^smb:/i.test(u)) return 'a file share';
  return '';
};

// ── Decryption: the Standard security handler with an empty user password ──
// A file encrypted with no user password opens in every reader without a
// prompt, and its strings and streams are ciphertext to a byte scan: the
// way to keep scripts and targets from a scanner. They are read here as
// a reader reads them (RC4, AES-128 and AES-256; PDF 1.7 § 7.6).

PdfRenderer._rc4 = function _rc4(key, data) {
  const S = new Uint8Array(256);
  for (let i = 0; i < 256; i++) S[i] = i;
  for (let i = 0, j = 0; i < 256; i++) {
    j = (j + S[i] + key[i % key.length]) & 255;
    const t = S[i]; S[i] = S[j]; S[j] = t;
  }
  const out = new Uint8Array(data.length);
  for (let k = 0, i = 0, j = 0; k < data.length; k++) {
    i = (i + 1) & 255;
    j = (j + S[i]) & 255;
    const t = S[i]; S[i] = S[j]; S[j] = t;
    out[k] = data[k] ^ S[(S[i] + S[j]) & 255];
  }
  return out;
};

PdfRenderer._md5 = function _md5(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const all = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { all.set(p, o); o += p.length; }
  const hex = _md5Bytes(all);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.substr(2 * i, 2), 16);
  return out;
};

// AES (FIPS-197), byte at a time: the few strings and streams of a PDF's
// actions, not its pages.
PdfRenderer._aesT = null;
PdfRenderer._aesTables = function _aesTables() {
  if (PdfRenderer._aesT) return PdfRenderer._aesT;
  const exp = new Uint8Array(256), log = new Uint8Array(256);
  for (let i = 0, x = 1; i < 255; i++) { exp[i] = x; log[x] = i; x ^= ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xFF; }
  const mul = (a, b) => (a && b) ? exp[(log[a] + log[b]) % 255] : 0;
  const sbox = new Uint8Array(256), inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    const b = i ? exp[(255 - log[i]) % 255] : 0;
    let s = b;
    for (let r = 1; r <= 4; r++) s ^= ((b << r) | (b >> (8 - r))) & 0xFF;
    s ^= 0x63;
    sbox[i] = s;
    inv[s] = i;
  }
  const m = (k) => Uint8Array.from({ length: 256 }, (_, a) => mul(a, k));
  PdfRenderer._aesT = { sbox, inv, m2: m(2), m3: m(3), m9: m(9), m11: m(11), m13: m(13), m14: m(14) };
  return PdfRenderer._aesT;
};
PdfRenderer._aesKey = function _aesKey(key) {
  const T = PdfRenderer._aesTables();
  const nk = key.length / 4, nr = nk + 6;
  const w = new Uint8Array(16 * (nr + 1));
  w.set(key);
  let rcon = 1;
  for (let i = nk; i < 4 * (nr + 1); i++) {
    let t = w.slice(4 * (i - 1), 4 * i);
    if (i % nk === 0) {
      t = Uint8Array.of(T.sbox[t[1]] ^ rcon, T.sbox[t[2]], T.sbox[t[3]], T.sbox[t[0]]);
      rcon = ((rcon << 1) ^ (rcon & 0x80 ? 0x1b : 0)) & 0xFF;
    } else if (nk > 6 && i % nk === 4) {
      t = t.map(b => T.sbox[b]);
    }
    for (let j = 0; j < 4; j++) w[4 * i + j] = w[4 * (i - nk) + j] ^ t[j];
  }
  return { w, nr };
};
// One block in place (`st`, 16 bytes), with `t` as scratch.
PdfRenderer._aesBlock = function _aesBlock(ks, st, t, decrypt) {
  const T = PdfRenderer._aesTables();
  const { w, nr } = ks;
  const sb = decrypt ? T.inv : T.sbox;
  const add = (r) => { const o = 16 * r; for (let i = 0; i < 16; i++) st[i] ^= w[o + i]; };
  if (!decrypt) {
    add(0);
    for (let r = 1; r <= nr; r++) {
      for (let c = 0; c < 4; c++) for (let row = 0; row < 4; row++) t[4 * c + row] = sb[st[4 * ((c + row) & 3) + row]];
      if (r < nr) {
        for (let c = 0; c < 16; c += 4) {
          const a0 = t[c], a1 = t[c + 1], a2 = t[c + 2], a3 = t[c + 3];
          st[c] = T.m2[a0] ^ T.m3[a1] ^ a2 ^ a3;
          st[c + 1] = a0 ^ T.m2[a1] ^ T.m3[a2] ^ a3;
          st[c + 2] = a0 ^ a1 ^ T.m2[a2] ^ T.m3[a3];
          st[c + 3] = T.m3[a0] ^ a1 ^ a2 ^ T.m2[a3];
        }
      } else st.set(t);
      add(r);
    }
    return st;
  }
  add(nr);
  for (let r = nr - 1; r >= 0; r--) {
    for (let c = 0; c < 4; c++) for (let row = 0; row < 4; row++) t[4 * ((c + row) & 3) + row] = sb[st[4 * c + row]];
    st.set(t);
    add(r);
    if (r > 0) {
      for (let c = 0; c < 16; c += 4) {
        const a0 = st[c], a1 = st[c + 1], a2 = st[c + 2], a3 = st[c + 3];
        st[c] = T.m14[a0] ^ T.m11[a1] ^ T.m13[a2] ^ T.m9[a3];
        st[c + 1] = T.m9[a0] ^ T.m14[a1] ^ T.m11[a2] ^ T.m13[a3];
        st[c + 2] = T.m13[a0] ^ T.m9[a1] ^ T.m14[a2] ^ T.m11[a3];
        st[c + 3] = T.m11[a0] ^ T.m13[a1] ^ T.m9[a2] ^ T.m14[a3];
      }
    }
  }
  return st;
};
// CBC. Decrypting, the IV is the data's first block unless one is given,
// and PKCS#5 padding is removed when it is well formed (unless `bare`);
// encrypting adds none.
PdfRenderer._aesCbc = function _aesCbc(key, data, decrypt, iv, bare) {
  const ks = PdfRenderer._aesKey(key);
  const prev = Uint8Array.from(iv || data.subarray(0, 16));
  const body = decrypt && !iv ? data.subarray(16) : data;
  const n = body.length - (body.length % 16);
  const out = new Uint8Array(n);
  const st = new Uint8Array(16), t = new Uint8Array(16);
  for (let o = 0; o < n; o += 16) {
    if (decrypt) {
      for (let i = 0; i < 16; i++) st[i] = body[o + i];
      PdfRenderer._aesBlock(ks, st, t, true);
      for (let i = 0; i < 16; i++) { out[o + i] = st[i] ^ prev[i]; prev[i] = body[o + i]; }
    } else {
      for (let i = 0; i < 16; i++) st[i] = body[o + i] ^ prev[i];
      PdfRenderer._aesBlock(ks, st, t, false);
      out.set(st, o);
      prev.set(st);
    }
  }
  if (decrypt && n && !bare) {
    const pad = out[n - 1];
    if (pad >= 1 && pad <= 16 && out.subarray(n - pad).every(b => b === pad)) return out.subarray(0, n - pad);
  }
  return out;
};

PdfRenderer.PW_PAD = Uint8Array.of(0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA,
  0x01, 0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A);

/**
 * How to read an encrypted file that opens without a password. Resolves
 * null when the file is not encrypted, { ok: false, why } when it cannot
 * be read here, else { ok: true, encNum, encGen, encryptMetadata,
 * string(bytes, num, gen), stream(bytes, num, gen) }.
 */
PdfRenderer._securityHandler = async function _securityHandler(raw) {
  const R = PdfRenderer;
  const lastOf = (re) => {
    let m, last = null, n = 0;
    while ((m = re.exec(raw)) !== null && n++ < 100000) last = m;
    return last;
  };
  const em = lastOf(/\/Encrypt\s*(?:(\d+)\s+(\d+)\s+R\b|(<<))/g);
  if (!em) return null;
  const lim = (i) => Math.min(raw.length, i + 65536);
  let dict = null, encNum = -1, encGen = 0;
  if (em[3]) {
    const r = R._readValue(raw, em.index + em[0].length - 2, lim(em.index), 0);
    dict = r && r.v;
  } else {
    encNum = +em[1];
    encGen = +em[2];
    /* safeRegex: builtin */
    const om = lastOf(new RegExp('(?<!\\d)' + encNum + '\\s+' + encGen + '\\s+obj\\b', 'g'));
    if (om) { const r = R._readValue(raw, om.index + om[0].length, lim(om.index), 0); dict = r && r.v; }
  }
  if (!dict || dict.t !== 'dict') return { ok: false, why: 'its encryption dictionary could not be read' };
  const get = (k) => dict.map.get(k);
  const name = (k) => { const v = get(k); return v && v.t === 'name' ? v.n : ''; };
  const num = (k, d) => { const v = get(k); return v && v.t === 'num' ? v.n : d; };
  const bytes = (v) => v && v.t === 'str' ? Uint8Array.from(v.s, ch => ch.charCodeAt(0) & 0xFF) : null;
  const eq = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);
  const cat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };
  if (name('Filter') !== 'Standard') return { ok: false, why: `the ${name('Filter') || 'unnamed'} security handler` };
  const V = num('V', 0), Rv = num('R', 0), P = num('P', 0) | 0;
  const O = bytes(get('O')), U = bytes(get('U'));
  if (!O || !U || O.length < 32 || U.length < 32) return { ok: false, why: 'its encryption dictionary could not be read' };
  const idm = lastOf(/\/ID\s*\[/g);
  let id0 = new Uint8Array(0);
  if (idm) {
    const r = R._readValue(raw, idm.index + idm[0].length - 1, lim(idm.index), 0);
    if (r && r.v.t === 'array' && r.v.items[0] && r.v.items[0].t === 'str') id0 = bytes(r.v.items[0]);
  }
  const em2 = get('EncryptMetadata');
  const encryptMetadata = !(em2 && em2.t === 'kw' && em2.k === 'false');
  // The crypt filters of V4 / V5 (CFM V2 is RC4, AESV2 / AESV3 AES).
  const methodOf = (fname) => {
    if (V < 4) return 'RC4';
    if (!fname || fname === 'Identity') return 'none';
    const cf = get('CF');
    const d = cf && cf.t === 'dict' ? cf.map.get(fname) : null;
    const m = d && d.t === 'dict' ? d.map.get('CFM') : null;
    const n = m && m.t === 'name' ? m.n : 'None';
    return n === 'V2' ? 'RC4' : (n === 'AESV2' || n === 'AESV3') ? 'AES' : 'none';
  };
  const strM = methodOf(name('StrF')), stmM = methodOf(name('StmF'));
  const make = (objKey) => {
    const dec = (m) => (data, n, g) => {
      if (m === 'RC4') return R._rc4(objKey(n, g, false), data);
      if (m === 'AES') return data.length >= 32 ? R._aesCbc(objKey(n, g, true), data, true) : new Uint8Array(0);
      return data;
    };
    return { ok: true, encNum, encGen, encryptMetadata, string: dec(strM), stream: dec(stmM) };
  };
  if (Rv >= 2 && Rv <= 4) {
    if (typeof _md5Bytes !== 'function') return { ok: false, why: 'MD5 is not available here' };
    const n = V === 1 ? 5 : Math.max(5, Math.min(16, Math.floor(num('Length', 128) / 8)));
    const pb = Uint8Array.of(P & 255, (P >> 8) & 255, (P >> 16) & 255, (P >>> 24) & 255);
    let key = R._md5(R.PW_PAD, O.subarray(0, 32), pb, id0,
      Rv >= 4 && !encryptMetadata ? Uint8Array.of(255, 255, 255, 255) : new Uint8Array(0)).subarray(0, n);
    if (Rv >= 3) for (let i = 0; i < 50; i++) key = R._md5(key).subarray(0, n);
    let ok;
    if (Rv === 2) ok = eq(R._rc4(key, R.PW_PAD), U.subarray(0, 32));
    else {
      let x = R._md5(R.PW_PAD, id0);
      for (let i = 0; i < 20; i++) x = R._rc4(key.map(b => b ^ i), x);
      ok = eq(x, U.subarray(0, 16));
    }
    if (!ok) return { ok: false, why: 'it needs a password' };
    return make((n2, g, aes) => R._md5(key, Uint8Array.of(n2 & 255, (n2 >> 8) & 255, (n2 >> 16) & 255, g & 255, (g >> 8) & 255),
      aes ? Uint8Array.of(0x73, 0x41, 0x6C, 0x54) : new Uint8Array(0)).subarray(0, Math.min(n + 5, 16)));
  }
  if (Rv === 5 || Rv === 6) {
    const subtle = typeof crypto !== 'undefined' && crypto && crypto.subtle;
    if (!subtle || U.length < 48) return { ok: false, why: subtle ? 'its encryption dictionary could not be read' : 'SHA-2 is not available here' };
    const sha = async (alg, d) => new Uint8Array(await subtle.digest(alg, d));
    const empty = new Uint8Array(0);
    // Algorithm 2.A / 2.B (ISO 32000-2 § 7.6.4.3.3) for the empty password.
    const hash = async (salt) => {
      let K = await sha('SHA-256', salt);
      if (Rv === 5) return K;
      let E = Uint8Array.of(0);
      for (let i = 0; i < 64 || (E[E.length - 1] > i - 32 && i < 2048); i++) {
        const K1 = new Uint8Array(K.length * 64);
        for (let j = 0; j < 64; j++) K1.set(K, j * K.length);
        E = R._aesCbc(K.subarray(0, 16), K1, false, K.subarray(16, 32));
        let sum = 0;
        for (let j = 0; j < 16; j++) sum += E[j];
        K = await sha(['SHA-256', 'SHA-384', 'SHA-512'][sum % 3], E);
      }
      return K.subarray(0, 32);
    };
    if (!eq(await hash(cat(empty, U.subarray(32, 40))), U.subarray(0, 32))) return { ok: false, why: 'it needs a password' };
    const UE = bytes(get('UE'));
    if (!UE || UE.length < 32) return { ok: false, why: 'its encryption dictionary could not be read' };
    const fileKey = R._aesCbc(await hash(cat(empty, U.subarray(40, 48))), UE.subarray(0, 32), true, new Uint8Array(16), true);
    return make(() => fileKey);
  }
  return { ok: false, why: `revision ${Rv} of the Standard security handler` };
};

// ── A small PDF reader: values, objects, names ─────────────────────────────

// Names Loupe's scans look for, decoded when written with #xx escapes.
PdfRenderer.KEY_NAMES = new Set(['JavaScript', 'JS', 'OpenAction', 'AA', 'A', 'S', 'Launch', 'URI',
  'GoToR', 'GoToE', 'GoTo', 'SubmitForm', 'ImportData', 'EmbeddedFile', 'EmbeddedFiles', 'Filespec',
  'F', 'UF', 'Win', 'P', 'Names', 'RichMedia', 'XFA', 'ObjStm', 'FlateDecode', 'ASCIIHexDecode',
  'ASCII85Decode', 'LZWDecode', 'RunLengthDecode', 'JBIG2Decode', 'CCITTFaxDecode', 'Filter', 'Type',
  'Encrypt', 'Next', 'O', 'PO', 'PV', 'Action', 'Annot', 'Link', 'Widget', 'T', 'N', 'Subtype',
  'Length', 'First', 'AcroForm', 'Page', 'Catalog', 'Rendition']);

PdfRenderer._normalizeNames = function _normalizeNames(s) {
  if (s.indexOf('#') < 0) return s;
  return s.replace(/\/([^\s\x00/<>[\]()%{}]*#[0-9A-Fa-f]{2}[^\s\x00/<>[\]()%{}]*)/g, (all, name) => {
    const dec = name.replace(/#([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    return PdfRenderer.KEY_NAMES.has(dec) ? '/' + dec : all;
  });
};

// Every string value of `/key` in a text (`/URI (…)`, `/JS <…>`), read
// with the PDF lexer: at most 4 MB a string and twice the text in total,
// so strings that never close cannot make the scan quadratic.
PdfRenderer._keyStrings = function _keyStrings(text, key) {
  const out = [];
  /* safeRegex: builtin */
  const re = new RegExp('/' + key + '\\s*[(<](?!<)', 'g');
  const cap = 2 * text.length + 1024 * 1024;
  let total = 0;
  let m;
  while ((m = re.exec(text)) !== null && out.length < 10000) {
    const at = m.index + m[0].length - 1;
    const r = PdfRenderer._readValue(text, at, Math.min(text.length, at + 4 * 1024 * 1024), 0);
    if (!r || r.v.t !== 'str') continue;
    out.push(r.v.s);
    total += r.i - at;
    if (total > cap) break;
    if (r.i > re.lastIndex) re.lastIndex = r.i;
  }
  return out;
};

// The dictionaries around escaped names, decoded, for YARA.
PdfRenderer._escapedNameContext = function _escapedNameContext(plain) {
  const out = [];
  const re = /\/([^\s/<>[\]()%{}]*#[0-9A-Fa-f]{2}[^\s/<>[\]()%{}]*)/g;
  let m;
  let last = -1;
  while ((m = re.exec(plain)) !== null && out.length < 64) {
    const dec = m[1].replace(/#([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    if (!PdfRenderer.KEY_NAMES.has(dec) || m.index < last) continue;
    const a = Math.max(0, m.index - 512);
    last = m.index + 1024;
    out.push(PdfRenderer._normalizeNames(plain.slice(a, last)));
  }
  return out;
};

// A regex source matching a PDF name with any of its characters #xx-escaped.
PdfRenderer._nameRe = function _nameRe(name) {
  return '/' + Array.from(name, ch => {
    const h = ch.charCodeAt(0).toString(16).padStart(2, '0');
    return `(?:${ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}|#${h[0]}[${h[1].toLowerCase()}${h[1].toUpperCase()}])`;
  }).join('') + '(?![^\\s\\x00/<>\\[\\]()%{}])';
};

PdfRenderer._isWs = function _isWs(c) {
  return c === 32 || c === 10 || c === 13 || c === 9 || c === 12 || c === 0;
};
PdfRenderer._isDelim = function _isDelim(c) {
  return PdfRenderer._isWs(c) || c === 40 || c === 41 || c === 60 || c === 62 || c === 91 || c === 93 ||
    c === 123 || c === 125 || c === 47 || c === 37;
};
PdfRenderer._skipWs = function _skipWs(s, i, end) {
  while (i < end) {
    const c = s.charCodeAt(i);
    if (PdfRenderer._isWs(c)) { i++; continue; }
    if (c === 37) {
      while (i < end && s.charCodeAt(i) !== 10 && s.charCodeAt(i) !== 13) i++;
      continue;
    }
    break;
  }
  return i;
};

// One PDF value at s[i]: { v, i } with v one of
//   { t: 'dict', map }, { t: 'array', items }, { t: 'str', s } (bytes as
//   latin-1), { t: 'name', n }, { t: 'ref', num, gen }, { t: 'num', n },
//   { t: 'kw', k }.
PdfRenderer._readValue = function _readValue(s, i, end, depth) {
  const R = PdfRenderer;
  i = R._skipWs(s, i, end);
  if (i >= end) return null;
  const c = s.charCodeAt(i);
  if (c === 60 && s.charCodeAt(i + 1) === 60) {
    if (depth > 32) return null;
    const map = new Map();
    i += 2;
    for (let n = 0; n < 4096; n++) {
      i = R._skipWs(s, i, end);
      if (i >= end) break;
      if (s.charCodeAt(i) === 62 && s.charCodeAt(i + 1) === 62) return { v: { t: 'dict', map }, i: i + 2 };
      if (s.charCodeAt(i) !== 47) {
        const junk = R._readValue(s, i, end, depth + 1);
        i = junk && junk.i > i ? junk.i : i + 1;
        continue;
      }
      const k = R._readName(s, i, end);
      const j = R._skipWs(s, k.i, end);
      if (s.charCodeAt(j) === 62 && s.charCodeAt(j + 1) === 62) { i = j; continue; }
      const r = R._readValue(s, k.i, end, depth + 1);
      if (!r) { i = k.i; break; }
      map.set(k.v.n, r.v);
      i = r.i;
    }
    return { v: { t: 'dict', map }, i };
  }
  if (c === 60) {
    let j = i + 1;
    const stop = Math.min(end, i + 32 * 1024 * 1024);
    while (j < stop && s.charCodeAt(j) !== 62) j++;
    const v = { t: 'str', s: R._hexBytes(s.slice(i + 1, j)) };
    if (j >= stop && stop < end) v.cut = true;
    return { v, i: j + 1 };
  }
  if (c === 40) return R._readLiteral(s, i, end);
  if (c === 91) {
    if (depth > 32) return null;
    const items = [];
    i++;
    for (let n = 0; n < 65536; n++) {
      i = R._skipWs(s, i, end);
      if (i >= end) break;
      if (s.charCodeAt(i) === 93) return { v: { t: 'array', items }, i: i + 1 };
      const r = R._readValue(s, i, end, depth + 1);
      if (!r || r.i <= i) { i++; continue; }
      items.push(r.v);
      i = r.i;
    }
    return { v: { t: 'array', items }, i };
  }
  if (c === 47) return R._readName(s, i, end);
  if (c === 41 || c === 93 || c === 62 || c === 123 || c === 125) return { v: { t: 'kw', k: s[i] }, i: i + 1 };
  let j = i;
  while (j < end && j - i < 256 && !R._isDelim(s.charCodeAt(j))) j++;
  if (j === i) return { v: { t: 'kw', k: s[i] }, i: i + 1 };
  const tok = s.slice(i, j);
  if (/^\d+$/.test(tok)) {
    // `num gen R` is a reference.
    const a = R._skipWs(s, j, end);
    let b = a;
    while (b < end && b - a < 8 && s.charCodeAt(b) >= 48 && s.charCodeAt(b) <= 57) b++;
    if (b > a) {
      const r = R._skipWs(s, b, end);
      if (s.charCodeAt(r) === 82 && (r + 1 >= end || R._isDelim(s.charCodeAt(r + 1)))) {
        return { v: { t: 'ref', num: +tok, gen: +s.slice(a, b) }, i: r + 1 };
      }
    }
    return { v: { t: 'num', n: +tok }, i: j };
  }
  if (/^[+-]?(\d+\.?\d*|\.\d+)$/.test(tok)) return { v: { t: 'num', n: +tok }, i: j };
  return { v: { t: 'kw', k: tok }, i: j };
};

PdfRenderer._readName = function _readName(s, i, end) {
  let j = i + 1;
  while (j < end && j - i < 512 && !PdfRenderer._isDelim(s.charCodeAt(j))) j++;
  // A reader stops a name at an escaped NUL (#00): /JavaScript#00 is
  // /JavaScript.
  const n = s.slice(i + 1, j).replace(/#([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))).split('\u0000')[0];
  return { v: { t: 'name', n }, i: j };
};

PdfRenderer._readLiteral = function _readLiteral(s, i, end) {
  let depth = 1;
  let j = i + 1;
  const stop = Math.min(end, i + 32 * 1024 * 1024);
  while (j < stop) {
    const ch = s.charCodeAt(j);
    if (ch === 92) { j += 2; continue; }
    if (ch === 40) depth++;
    else if (ch === 41 && --depth === 0) break;
    j++;
  }
  // A string longer than the reader reads is marked (`cut`).
  const v = { t: 'str', s: PdfRenderer._unescapeLiteral(s.slice(i + 1, Math.min(j, stop))) };
  if (j >= stop && stop < end) v.cut = true;
  return { v, i: j + 1 };
};

// A literal string's bytes (as latin-1): escapes resolved, nothing dropped.
PdfRenderer._unescapeLiteral = function _unescapeLiteral(body) {
  return String(body).replace(/\\(\r\n|[\r\n]|[0-7]{1,3}|[\s\S])/g, (all, e) => {
    if (e === '\r\n' || e === '\r' || e === '\n') return '';
    if (/^[0-7]/.test(e)) return String.fromCharCode(parseInt(e, 8) & 0xFF);
    return ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' })[e] || e;
  });
};

PdfRenderer._hexBytes = function _hexBytes(hex) {
  const h = String(hex).replace(/[^0-9A-Fa-f]/g, '');
  let out = '';
  for (let k = 0; k < h.length; k += 2) out += String.fromCharCode(parseInt((h[k] + (h[k + 1] || '0')), 16));
  return out;
};

// A PDF text string (bytes as latin-1) as text: UTF-16 with a byte-order
// mark, UTF-8 with one, else PDFDocEncoding (read as latin-1).
PdfRenderer._textString = function _textString(s) {
  s = String(s || '');
  const a = s.charCodeAt(0), b = s.charCodeAt(1);
  if ((a === 0xFE && b === 0xFF) || (a === 0xFF && b === 0xFE)) {
    const be = a === 0xFE;
    let out = '';
    for (let k = 2; k + 1 < s.length; k += 2) {
      out += String.fromCharCode(be ? (s.charCodeAt(k) << 8) | s.charCodeAt(k + 1) : (s.charCodeAt(k + 1) << 8) | s.charCodeAt(k));
    }
    return out;
  }
  if (a === 0xEF && b === 0xBB && s.charCodeAt(2) === 0xBF) {
    try {
      return new TextDecoder('utf-8').decode(Uint8Array.from(s.slice(3), ch => ch.charCodeAt(0) & 0xFF));
    } catch (_) { return s.slice(3); }
  }
  return s;
};

// A script's text: a text string, or UTF-16 without a byte-order mark
// (NULs in every other byte), which readers also run.
PdfRenderer._scriptText = function _scriptText(s) {
  const t = PdfRenderer._textString(s);
  if (t !== s || s.length < 4) return t;
  const n = Math.min(s.length, 4096) & ~1;
  let even = 0, odd = 0;
  for (let k = 0; k < n; k += 2) { if (s.charCodeAt(k) === 0) even++; if (s.charCodeAt(k + 1) === 0) odd++; }
  if (Math.max(even, odd) < 0.6 * (n / 2)) return t;
  const be = even > odd;
  let out = '';
  let ascii = 0;
  for (let k = 0; k + 1 < s.length; k += 2) {
    const c = be ? (s.charCodeAt(k) << 8) | s.charCodeAt(k + 1) : (s.charCodeAt(k + 1) << 8) | s.charCodeAt(k);
    if (c < 0x80) ascii++;
    out += String.fromCharCode(c);
  }
  // Script is mostly ASCII; out of step, the pairs read as CJK.
  return ascii >= 0.8 * (out.length || 1) ? out : t;
};

// Text, not ciphertext or binary: few control characters.
PdfRenderer._looksLikeText = function _looksLikeText(s) {
  const n = Math.min(String(s || '').length, 4096);
  if (!n) return false;
  let bad = 0;
  for (let k = 0; k < n; k++) {
    const c = s.charCodeAt(k);
    if ((c < 32 && c !== 9 && c !== 10 && c !== 13 && c !== 12) || (c >= 0x7F && c <= 0x9F) || c === 0xFFFD) bad++;
  }
  return bad / n < 0.05;
};

// LZW as PDF writes it (9 to 12 bit codes, EarlyChange 1 by default),
// at most 32 MB out. The table holds each code's prefix code and last
// byte, so a code is written by walking back along its prefixes.
PdfRenderer._lzwDecode = function _lzwDecode(bytes, early) {
  const cap = 32 * 1024 * 1024;
  const prefix = new Int32Array(4096), suffix = new Uint8Array(4096), len = new Uint16Array(4096);
  for (let i = 0; i < 256; i++) { prefix[i] = -1; suffix[i] = i; len[i] = 1; }
  let out = new Uint8Array(Math.min(cap, Math.max(4096, bytes.length * 3)));
  let o = 0;
  let next = 258, width = 9, prev = -1, bits = 0, nbits = 0;
  outer: for (let i = 0; i < bytes.length; i++) {
    bits = ((bits << 8) | bytes[i]) & 0xFFFFFF;
    nbits += 8;
    while (nbits >= width) {
      const code = (bits >>> (nbits - width)) & ((1 << width) - 1);
      nbits -= width;
      if (code === 256) { next = 258; width = 9; prev = -1; continue; }
      if (code === 257) break outer;
      const known = code < next && (code < 256 || code >= 258);
      if (!known && !(code === next && prev >= 0)) break outer;
      const l = known ? len[code] : len[prev] + 1;
      if (o + l > cap) break outer;
      if (o + l > out.length) {
        const grown = new Uint8Array(Math.min(cap, Math.max(out.length * 2, o + l)));
        grown.set(out.subarray(0, o));
        out = grown;
      }
      let c = known ? code : prev;
      for (let k = o + (known ? l : l - 1) - 1; k >= o; k--) { out[k] = suffix[c]; c = prefix[c]; }
      if (!known) out[o + l - 1] = out[o];
      if (prev >= 0 && next < 4096) { prefix[next] = prev; suffix[next] = out[o]; len[next] = len[prev] + 1; next++; }
      o += l;
      prev = code;
      if (next + (early ? 1 : 0) >= (1 << width) && width < 12) width++;
    }
  }
  return out.subarray(0, o);
};

PdfRenderer._runLengthDecode = function _runLengthDecode(bytes) {
  const out = [];
  for (let i = 0; i < bytes.length && out.length < 64 * 1024 * 1024;) {
    const n = bytes[i++];
    if (n === 128) break;
    if (n < 128) { for (let k = 0; k <= n && i < bytes.length; k++) out.push(bytes[i++]); }
    else { const b = bytes[i++]; for (let k = 0; k < 257 - n; k++) out.push(b); }
  }
  return Uint8Array.from(out);
};

// Undo a PNG (10-15) or 8-bit TIFF (2) predictor; null for one not read.
PdfRenderer._unpredict = function _unpredict(bytes, parms) {
  const num = (k, d) => { const v = parms.map.get(k); return v && v.t === 'num' ? v.n : d; };
  const pred = num('Predictor', 1);
  if (pred <= 1) return bytes;
  const colors = num('Colors', 1), bpc = num('BitsPerComponent', 8), cols = num('Columns', 1);
  const bpp = Math.max(1, Math.ceil(colors * bpc / 8));
  const row = Math.ceil(colors * bpc * cols / 8);
  if (!(row > 0 && row < 1 << 24)) return null;
  if (pred === 2) {
    if (bpc !== 8) return null;
    const out = Uint8Array.from(bytes);
    for (let r = 0; r < out.length; r += row) for (let i = r + bpp; i < Math.min(r + row, out.length); i++) out[i] = (out[i] + out[i - bpp]) & 255;
    return out;
  }
  if (pred < 10) return null;
  const rows = Math.floor(bytes.length / (row + 1));
  const out = new Uint8Array(rows * row);
  for (let r = 0; r < rows; r++) {
    const ft = bytes[r * (row + 1)];
    const src = r * (row + 1) + 1, dst = r * row;
    for (let i = 0; i < row; i++) {
      const x = bytes[src + i];
      const a = i >= bpp ? out[dst + i - bpp] : 0;
      const b = r ? out[dst - row + i] : 0;
      const c = r && i >= bpp ? out[dst - row + i - bpp] : 0;
      let v;
      if (ft === 0) v = x;
      else if (ft === 1) v = x + a;
      else if (ft === 2) v = x + b;
      else if (ft === 3) v = x + ((a + b) >> 1);
      else if (ft === 4) { const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c); v = x + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c); }
      else return null;
      out[dst + i] = v & 255;
    }
  }
  return out;
};

// Flate, as readers inflate it: past a bad checksum, a truncated end or
// trailing bytes, what inflated is kept (a strict inflater returns nothing
// for those, and a script or object stream would go unread).
PdfRenderer._inflate = async function _inflate(bytes) {
  if (!bytes || bytes.length < 2) return null;
  if (typeof Decompressor !== 'undefined') {
    const out = (await Decompressor.inflate(bytes, 'deflate')) || (await Decompressor.inflate(bytes, 'deflate-raw'));
    if (out) return out;
  }
  if (typeof DecompressionStream === 'undefined') return null;
  const zlibHeader = (bytes[0] & 0x0F) === 8 && ((bytes[0] << 8) | bytes[1]) % 31 === 0;
  const body = zlibHeader ? bytes.subarray(2) : bytes;
  const cap = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_UNCOMPRESSED) || 50 * 1024 * 1024;
  const ds = new DecompressionStream('deflate-raw');
  const w = ds.writable.getWriter();
  // Fed in pieces, so what inflated before a bad piece is already out.
  const feed = (async () => {
    try {
      for (let o = 0; o < body.length; o += 65536) await w.write(body.subarray(o, o + 65536));
      await w.close();
    } catch (_) { /* the reader below sees the error and keeps what came before it */ }
  })();
  const r = ds.readable.getReader();
  const chunks = [];
  let n = 0;
  try {
    for (;;) {
      const { done, value } = await r.read();
      if (done) break;
      chunks.push(value);
      n += value.length;
      if (n > cap) { await r.cancel().catch(() => {}); break; }
    }
  } catch (_) { /* damaged from here on: keep what inflated */ }
  await feed;
  if (!n) return null;
  const out = new Uint8Array(Math.min(n, cap));
  let o = 0;
  for (const c of chunks) { if (o >= out.length) break; out.set(c.subarray(0, out.length - o), o); o += c.length; }
  // Read past a bad checksum or a broken end: the bytes are not what was
  // written (readers show the same damaged text).
  out.lenient = true;
  return out;
};

PdfRenderer._asciiHexDecode = function _asciiHexDecode(bytes) {
  const s = LoupeBytes.toLatin1(bytes);
  const gt = s.indexOf('>');
  const h = PdfRenderer._hexBytes(gt >= 0 ? s.slice(0, gt) : s);
  return Uint8Array.from(h, ch => ch.charCodeAt(0));
};

PdfRenderer._ascii85Decode = function _ascii85Decode(bytes) {
  let s = LoupeBytes.toLatin1(bytes).replace(/\s+/g, '');
  if (s.startsWith('<~')) s = s.slice(2);
  const tilde = s.indexOf('~>');
  if (tilde >= 0) s = s.slice(0, tilde);
  const out = [];
  let group = [];
  for (let k = 0; k < s.length; k++) {
    const ch = s.charCodeAt(k);
    if (ch === 122 && group.length === 0) { out.push(0, 0, 0, 0); continue; }
    if (ch < 33 || ch > 117) return null;
    group.push(ch - 33);
    if (group.length === 5) {
      let v = 0;
      for (const d of group) v = v * 85 + d;
      out.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255);
      group = [];
    }
  }
  if (group.length) {
    const n = group.length;
    while (group.length < 5) group.push(84);
    let v = 0;
    for (const d of group) v = v * 85 + d;
    const b4 = [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
    out.push(...b4.slice(0, n - 1));
  }
  return Uint8Array.from(out);
};

// Object number → its definitions (in the body, then in object streams).
// A definition is { s, i, end, stop, raw }: the text it is read from,
// where its value starts, where `endobj` is, and where the next object
// starts (a value is not read past it: a string that never closes does not
// swallow the objects after it). `idx.incomplete` says a limit was hit.
PdfRenderer._indexObjects = function _indexObjects(raw, stmObjects) {
  const idx = new Map();
  const add = (num, def) => { const l = idx.get(num); if (l) { if (l.length < 8) l.push(def); } else idx.set(num, [def]); };
  const positions = (word) => {
    const out = [];
    for (let p = raw.indexOf(word); p >= 0 && out.length < 4000000; p = raw.indexOf(word, p + word.length)) out.push(p);
    return out;
  };
  const after = (list) => (i) => {
    let lo = 0, hi = list.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid] < i) lo = mid + 1; else hi = mid; }
    return lo < list.length ? list[lo] : raw.length;
  };
  const nextEnd = after(positions('endobj'));
  const nextEndstream = after(positions('endstream'));
  const re = /(?<!\d)(\d{1,7})\s+(\d{1,5})\s+obj\b/g;
  let m;
  let prev = null;
  let n = 0;
  while ((m = re.exec(raw)) !== null) {
    if (n++ >= 600000) { idx.incomplete = 'objects'; break; }
    const i = m.index + m[0].length;
    if (prev) prev.stop = m.index;
    prev = { s: raw, i, end: nextEnd(i), stop: raw.length, raw: true, num: +m[1], gen: +m[2], nextEndstream };
    add(+m[1], prev);
  }
  for (const o of stmObjects || []) add(o.num, { s: o.text, i: 0, end: o.text.length, stop: o.text.length, raw: false });
  return idx;
};

// An object's value; a dictionary followed by `stream` is a stream
// ({ t: 'stream', dict, start, end } in raw byte offsets). The data ends
// where /Length says when `endstream` follows there, else at the next
// `endstream` (not at an `endobj` the data itself contains).
PdfRenderer._readObject = function _readObject(def) {
  const R = PdfRenderer;
  const r = R._readValue(def.s, def.i, Math.min(def.end, def.stop, def.i + 32 * 1024 * 1024), 0);
  if (!r) return null;
  let v = r.v;
  // How much text was read, for the caller's budget.
  Object.defineProperty(v, 'used', { value: r.i - def.i });
  if (def.raw && v.t === 'dict') {
    let j = R._skipWs(def.s, r.i, Math.min(def.s.length, r.i + 4096));
    if (def.s.startsWith('stream', j)) {
      j += 6;
      if (def.s.charCodeAt(j) === 13) j++;
      if (def.s.charCodeAt(j) === 10) j++;
      let e = -1;
      const len = v.map.get('Length');
      if (len && len.t === 'num' && len.n >= 0 && j + len.n <= def.s.length) {
        const k = R._skipWs(def.s, j + len.n, Math.min(def.s.length, j + len.n + 64));
        if (def.s.startsWith('endstream', k)) e = j + len.n;
      }
      if (e < 0) {
        e = def.nextEndstream ? def.nextEndstream(j) : def.s.indexOf('endstream', j);
        if (e < 0 || e > def.s.length) e = def.s.length;
        while (e > j && (def.s.charCodeAt(e - 1) === 10 || def.s.charCodeAt(e - 1) === 13)) e--;
      }
      v = { t: 'stream', dict: v, start: j, end: e };
      Object.defineProperty(v, 'used', { value: r.i - def.i });
    }
  }
  return v;
};

PdfRenderer.disposeWorker = async function disposeWorker() {
  const docs = Array.from(PdfRenderer._activeDocs);
  PdfRenderer._activeDocs.clear();
  if (!docs.length) return;
  await Promise.allSettled(docs.map(d => {
    try {
      const r = d && typeof d.destroy === 'function' ? d.destroy() : null;
      return Promise.resolve(r).catch(() => {});
    } catch (_) {
      return Promise.resolve();
    }
  }));
};
