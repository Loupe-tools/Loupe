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
    // not hand over (encrypted, or only named in the raw scan) is listed
    // as unreadable.
    const files = PdfRenderer.attachments(f);
    if (files.length) {
      const paths = PdfRenderer.attachmentPaths(files);
      f._innerFiles = files.map((e, i) => {
        if (!e.data || !e.data.length) return InnerFiles.unreadable(paths[i], e.size || 0);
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
    const encrypted = /\/Encrypt\b/.test(raw);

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
      if (xfa.scripts) {
        const c = PdfRenderer.classifyScript(xfa.scripts, { auto: false });
        if (c.severity !== 'info' && c.severity !== 'low') {
          pushIOC(f, {
            type: IOC.PATTERN, url: `XFA script: ${c.does.join(', ')}`, severity: c.severity,
            note: 'XFA form script', bucket: 'externalRefs' });
          escalateRisk(f, c.severity);
        } else if (c.hints.length) {
          pushIOC(f, {
            type: IOC.PATTERN, url: `XFA script: ${c.hints.join(', ')}`, severity: 'info',
            note: 'XFA form script', bucket: 'externalRefs' });
        }
      }
    }

    // ── Encryption ────────────────────────────────────────────────────────
    if (encrypted) {
      f.metadata.encrypted = true;
      pushIOC(f, {
        type: IOC.PATTERN, url: 'Encrypted PDF',
        severity: 'low', note: 'Often only restricts printing or copying; needing a password to open it is reported separately',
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
      pushIOC(f, {
        type: IOC.PATTERN, url: 'Password-protected PDF — needs a password to open, so its pages, scripts and attachments could not be analysed',
        severity: 'medium', note: 'Phishing mails often give the password in the message body',
        bucket: 'externalRefs' });
      escalateRisk(f, 'medium');
    }

    this._rateActions(f, graph, ctx);
    this._attachJavaScripts(f, graph, ctx, rawScripts, encrypted);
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
      const DOC_EVENTS = new Set(['WillClose', 'WillSave', 'DidSave', 'WillPrint', 'DidPrint']);
      try {
        const docJs = await pdf.getJSActions();
        if (docJs) {
          for (const [trigger, scripts] of Object.entries(docJs)) {
            for (const src of (scripts || [])) {
              if (src && typeof src === 'string') {
                ctx.pdfJsScripts.push({ trigger: `Document: ${trigger}`, source: src, auto: !DOC_EVENTS.has(trigger) });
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
                    ctx.pdfJsScripts.push({ trigger: `Field ${name}: ${ev}`, source: src, auto: false });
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
                    ctx.pdfJsScripts.push({ trigger: `Page ${p}: ${trigger}`, source: src, auto: trigger === 'PageOpen' });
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
  _rateActions(f, graph, ctx) {
    const row = (type, value, sev, note) => {
      pushIOC(f, { type, url: value, severity: sev, note, bucket: 'externalRefs' });
      if (sev !== 'info' && sev !== 'low') escalateRisk(f, sev);
    };
    const when = (a) => a.auto ? 'when the document opens' : (a.triggers[0] || 'on click');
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
          } else {
            row(IOC.FILE_PATH, shown, a.auto ? 'high' : 'medium', `/Launch opens a file ${when(a)}`);
          }
          break;
        }
        case 'URI': {
          if (a.auto && a.target) {
            row(IOC.URL, a.target, 'high', '/OpenAction opens this URL when the document opens');
          } else if (a.auto) {
            row(IOC.PATTERN, '/URI action that runs when the document opens; its URL could not be read', 'medium',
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
          }
          break;
        }
        case 'SubmitForm': {
          const target = a.target || '';
          const remote = /^(https?|ftp):/i.test(target);
          let sev = 'low';
          let note = `/SubmitForm sends the form's fields ${when(a)}`;
          if (a.auto && target) { sev = 'high'; note = '/SubmitForm sends the form when the document opens, without a click'; }
          else if (remote && ctx.credentialFields.length) { sev = 'medium'; note = `form with a credential-style field (${ctx.credentialFields[0]}) submits to another host`; }
          row(target ? (remote || /^mailto:/i.test(target) ? IOC.URL : IOC.FILE_PATH) : IOC.PATTERN,
            target || '/SubmitForm action', sev, note);
          break;
        }
        case 'ImportData': {
          row(a.target ? IOC.FILE_PATH : IOC.PATTERN, a.target || '/ImportData action', a.auto ? 'medium' : 'low',
            `/ImportData loads form data from a file ${when(a)}`);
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
   * Decompress every Flate-encoded `/Type /ObjStm` stream (PDF 1.5+ object
   * streams). The dictionaries packed inside — actions, /JS, /URI, /Launch,
   * annotations — never appear in the file's raw bytes. Returns the bodies
   * as bytes (for YARA), as one latin-1 string (for the regex scans) and
   * as objects ({ num, text }, for the object graph), within
   * PARSER_LIMITS.MAX_CONTAINER_TEXT. The names may be #xx-escaped.
   */
  async _expandObjectStreams(raw, rawBytes) {
    const out = { text: '', bytes: [], objects: [] };
    if (raw.indexOf('/ObjStm') < 0 && !/\/Obj(?:S|#53)(?:t|#74)(?:m|#6[dD])|\/(?:O|#4[fF])(?:b|#62)(?:j|#6[aA])/.test(raw)) return out;
    const budget = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_CONTAINER_TEXT) || 16 * 1024 * 1024;
    const texts = [];
    let total = 0;
    /* safeRegex: builtin */
    const typeRe = new RegExp(PdfRenderer._nameRe('Type') + '\\s*' + PdfRenderer._nameRe('ObjStm'), 'g');
    const streamRe = /stream\r?\n/g;
    let m;
    while ((m = typeRe.exec(raw)) !== null && out.bytes.length < 4096) {
      streamRe.lastIndex = m.index;
      const s = streamRe.exec(raw);
      if (!s || s.index - m.index > 4096) continue;
      const objStart = raw.lastIndexOf(' obj', m.index);
      const dict = PdfRenderer._normalizeNames(raw.slice(objStart < 0 || m.index - objStart > 4096 ? m.index : objStart, s.index));
      if (!/\/Filter\s*(?:\/FlateDecode|\[\s*\/FlateDecode\s*\])/.test(dict)) continue;
      const start = s.index + s[0].length;
      const end = raw.indexOf('endstream', start);
      if (end < 0) continue;
      typeRe.lastIndex = end;
      // The EOL before `endstream` isn't stream data; strict inflaters
      // (DecompressionStream) reject trailing bytes.
      let stop = end;
      while (stop > start && (rawBytes[stop - 1] === 0x0A || rawBytes[stop - 1] === 0x0D)) stop--;
      const dec = await this._maybeInflate(rawBytes.subarray(start, stop), dict);
      if (!dec || dec.buffer === rawBytes.buffer) continue;   // inflate failed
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
      if (typeof Decompressor === 'undefined') return bytes;
      // PDF streams usually have a zlib header; fall back to raw deflate.
      const r = (await Decompressor.inflate(bytes, 'deflate')) ||
                (await Decompressor.inflate(bytes, 'deflate-raw'));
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
    const valueOf = (def) => {
      if (parsed.has(def)) return parsed.get(def);
      let v = null;
      if (readBudget > 0) {
        try { v = PdfRenderer._readObject(def); } catch (_) { v = null; }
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

    const recs = new Map();
    let visits = 50000;
    const visitAction = (v, trigger, auto, depth) => {
      if (depth > 16 || visits-- <= 0) return;
      for (const d of derefAll(v)) {
        if (d.t === 'array') { for (const it of d.items.slice(0, 64)) visitAction(it, trigger, auto, depth + 1); continue; }
        if (d.t !== 'dict') continue;
        const S = d.map.get('S');
        if (!S || S.t !== 'name') continue;
        let rec = recs.get(d);
        const fresh = !rec;
        if (fresh) { rec = { type: S.n, dict: d, triggers: new Set(), auto: false }; recs.set(d, rec); }
        const before = rec.triggers.size + (rec.auto ? 1 : 0);
        if (trigger) rec.triggers.add(trigger);
        if (auto) rec.auto = true;
        const changed = rec.triggers.size + (rec.auto ? 1 : 0) !== before;
        if ((fresh || changed) && d.map.has('Next')) visitAction(d.map.get('Next'), trigger, auto, depth + 1);
      }
    };
    const nameTree = (v, out, depth, seen) => {
      if (depth > 8 || out.length >= 1024) return;
      for (const node of derefAll(v)) {
        if (node.t !== 'dict' || seen.has(node)) continue;
        seen.add(node);
        const names = deref(node.map.get('Names'));
        if (names && names.t === 'array') {
          for (let i = 0; i + 1 < names.items.length && out.length < 1024; i += 2) out.push(names.items[i + 1]);
        }
        const kids = deref(node.map.get('Kids'));
        if (kids && kids.t === 'array') for (const k of kids.items.slice(0, 256)) nameTree(k, out, depth + 1, seen);
      }
    };
    let nodes = 2000000;
    const walk = (v, depth) => {
      if (!v || depth > 10 || nodes-- <= 0) return;
      if (v.t === 'array') { for (const it of v.items.slice(0, 1024)) walk(it, depth + 1); return; }
      if (v.t === 'stream') { walk(v.dict, depth); return; }
      if (v.t !== 'dict') return;
      const m = v.map;
      if (m.has('S')) visitAction(v, null, false, 0);
      if (m.has('OpenAction')) {
        // An array is a view destination ([page /Fit]), not an action.
        for (const d of derefAll(m.get('OpenAction'))) {
          if (d.t === 'dict') visitAction(d, 'when the document opens', true, 0);
        }
      }
      if (m.has('AA')) {
        for (const aa of derefAll(m.get('AA'))) {
          if (aa.t !== 'dict') continue;
          for (const [k, a] of aa.map) {
            const lab = PdfRenderer.AA_TRIGGERS[k] || ['on an event', false];
            visitAction(a, lab[0], lab[1], 0);
          }
        }
      }
      if (m.has('A')) {
        const sub = m.get('Subtype');
        const label = sub && sub.t === 'name'
          ? (sub.n === 'Widget' ? 'when a form field is clicked' : sub.n === 'Link' ? 'when a link is clicked' : `when a ${sub.n} annotation is clicked`)
          : (m.has('Title') ? 'when a bookmark is clicked' : 'on click');
        visitAction(m.get('A'), label, false, 0);
      }
      if (m.has('Names')) {
        const names = deref(m.get('Names'));
        if (names && names.t === 'dict' && names.map.has('JavaScript')) {
          const entries = [];
          nameTree(names.map.get('JavaScript'), entries, 0, new Set());
          for (const val of entries) visitAction(val, 'when the document opens (document-level script)', true, 0);
        }
      }
      if (m.has('XFA') && xfaVals.length < 64) xfaVals.push(m.get('XFA'));
      for (const val of m.values()) if (val && (val.t === 'dict' || val.t === 'array')) walk(val, depth + 1);
    };
    const xfaVals = [];
    let objects = 0;
    outer: for (const defs of idx.values()) {
      for (const def of defs) {
        if (objects++ > 300000) break outer;
        walk(valueOf(def), 0);
      }
    }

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
    for (const rec of recs.values()) {
      if (actions.length >= 5000) break;
      const m = rec.dict.map;
      const a = { type: rec.type, auto: rec.auto, triggers: [...rec.triggers] };
      if (rec.type === 'JavaScript') {
        a.js = await this._readScriptValue(derefAll(m.get('JS')), deref, raw, rawBytes, encrypted);
      } else if (rec.type === 'Launch') {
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
    return { actions, xfaText };
  }

  // The text of a /JS value: a string, or a stream decoded through its
  // filters. `why` says what kept it from being read.
  async _readScriptValue(vals, deref, raw, rawBytes, encrypted) {
    for (const d of vals) {
      if (d.t === 'str') {
        if (encrypted) return { source: null, why: 'encrypted' };
        const s = PdfRenderer._textString(d.s);
        return PdfRenderer._looksLikeText(s) ? { source: s } : { source: null, why: 'not text' };
      }
      if (d.t === 'stream') {
        if (encrypted) return { source: null, why: 'encrypted' };
        const r = await this._decodeStream(d, deref, rawBytes);
        if (!r.bytes) return { source: null, why: r.why };
        const s = PdfRenderer._textString(LoupeBytes.toLatin1(r.bytes));
        return PdfRenderer._looksLikeText(s) ? { source: s } : { source: null, why: 'not text after decoding' };
      }
    }
    return { source: null, why: 'missing' };
  }

  // A stream's bytes through its /Filter chain: Flate, ASCIIHex and
  // ASCII85. Any other filter is named in `why`.
  async _decodeStream(st, deref, rawBytes) {
    let bytes = rawBytes.subarray(st.start, Math.max(st.start, st.end));
    const fv = deref(st.dict.map.get('Filter'));
    const filters = !fv ? [] : fv.t === 'name' ? [fv.n] : fv.t === 'array' ? fv.items.map(x => deref(x)).filter(x => x && x.t === 'name').map(x => x.n) : [];
    for (const name of filters.slice(0, 8)) {
      if (name === 'FlateDecode' || name === 'Fl') {
        const out = (typeof Decompressor !== 'undefined') &&
          ((await Decompressor.inflate(bytes, 'deflate')) || (await Decompressor.inflate(bytes, 'deflate-raw')));
        if (!out) return { bytes: null, why: 'Flate data that does not inflate' };
        bytes = out;
      } else if (name === 'ASCIIHexDecode' || name === 'AHx') {
        bytes = PdfRenderer._asciiHexDecode(bytes);
      } else if (name === 'ASCII85Decode' || name === 'A85') {
        bytes = PdfRenderer._ascii85Decode(bytes);
        if (!bytes) return { bytes: null, why: 'ASCII85 data that does not decode' };
      } else {
        return { bytes: null, why: `the ${name} filter` };
      }
    }
    return { bytes };
  }

  /** Rate and list the scripts: pdf.js's (decrypted, with triggers), the
   *  object graph's, and any /JS the raw scan found outside both. */
  _attachJavaScripts(f, graph, ctx, rawScripts, encrypted) {
    const norm = (s) => PdfRenderer._textString(String(s || '')).replace(/\u0000/g, '').trim();
    const byKey = new Map();
    const list = [];
    const add = (source, trigger, auto) => {
      const src = norm(source);
      if (!src) return;
      const key = this._shortHash(src);
      const s = byKey.get(key);
      if (!s) {
        const rec = { trigger, source: src, auto: !!auto };
        byKey.set(key, rec);
        list.push(rec);
      } else if (auto && !s.auto) {
        s.auto = true;
        s.trigger = trigger;
      }
    };
    const unread = [];
    for (const s of ctx.pdfJsScripts) {
      // pdf.js decodes every filter; what comes out of a damaged or
      // deliberately broken stream is not a script.
      if (PdfRenderer._looksLikeText(norm(s.source))) add(s.source, s.trigger, s.auto);
      else unread.push({ auto: s.auto, js: { why: 'not text after decoding' } });
    }
    for (const a of graph.actions) {
      if (a.type !== 'JavaScript') continue;
      const trigger = `/JS ${a.triggers[0] || '(not referenced)'}`;
      if (a.js && a.js.source) add(a.js.source, trigger, a.auto);
      else unread.push(a);
    }
    for (const s of rawScripts || []) {
      const src = norm(s.source);
      // Ciphertext or binary: the graph has counted the action.
      if (!src || encrypted || !PdfRenderer._looksLikeText(src)) continue;
      add(src, s.trigger, false);
    }

    // Scripts that could not be read. One that runs when the document
    // opens is rated: what it does is unknown. pdf.js reads an encrypted
    // file's scripts when it opens without a password, so those count as
    // read when pdf.js returned scripts of the same kind.
    if (unread.length) {
      const why = [...new Set(unread.map(a => (a.js && a.js.why) || 'unknown'))].join(', ');
      const readAuto = list.some(s => s.auto);
      const unreadAuto = unread.filter(a => a.auto);
      if (unreadAuto.length && !(ctx.pdfJsOpened && readAuto)) {
        pushIOC(f, {
          type: IOC.PATTERN, url: `JavaScript that runs when the document opens could not be read (${why})`,
          severity: 'medium', note: 'What the script does is unknown', bucket: 'externalRefs' });
        escalateRisk(f, 'medium');
      } else if (!(ctx.pdfJsOpened && list.length)) {
        pushIOC(f, {
          type: IOC.PATTERN, url: `${unread.length} JavaScript action(s) could not be read (${why})`,
          severity: 'info', note: 'They need a click to run', bucket: 'externalRefs' });
      }
    }
    if (!list.length) return;

    const adobe = PdfRenderer._adobeVersionCheck(list.map(s => s.source));
    const attachments = PdfRenderer.attachments(f).map(e => e.name || '');
    const final = [];
    let worst = 'info';
    for (const s of list.slice(0, 1000)) {
      const c = PdfRenderer.classifyScript(s.source, { auto: s.auto, adobe, attachments });
      const hash = this._shortHash(s.source);
      final.push({ trigger: s.trigger, source: s.source, size: s.source.length, hash, suspicious: c.hints, autoRun: s.auto });
      const preview = s.source.length > 120 ?
        s.source.slice(0, 117).replace(/\s+/g, ' ') + '…' :
        s.source.replace(/\s+/g, ' ');
      if (c.severity === 'info') {
        pushIOC(f, {
          type: IOC.PATTERN, url: `${s.trigger}: ${preview}`, severity: 'info',
          note: `Extracted JavaScript (${this._fmtBytes(s.source.length)})` + (s.auto ? ', runs when the document opens' : ''),
          bucket: 'externalRefs' });
        continue;
      }
      if (PdfRenderer._rank(c.severity) > PdfRenderer._rank(worst)) worst = c.severity;
      pushIOC(f, {
        type: IOC.PATTERN,
        url: `${s.auto ? 'JavaScript that runs when the document opens' : 'JavaScript'}: ${c.does.join('; ')}`,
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
      const c = PdfRenderer.classifyScript(all, { auto: false, adobe, attachments });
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
    if (!xfaRef) return { present: false, dynamic: false, bodySize: 0, urls: [], scripts: '', packets: [] };

    // Dynamic XFA = packet array containing at least the "xdp:xdp" / "config" / "template" pairs
    const dynamic = /\/XFA\s*\[[^\]]{10,}\]/.test(raw) ||
                    /<xdp:xdp[\s>]|<config[\s>]|<template[\s>]|<xfa:datasets[\s>]/i.test(raw);

    // Pull out any XFA XML bodies (inside stream ... endstream blocks).
    // We scan all stream contents for xfa namespaces / tags.
    const urls = [];
    const urlSeen = new Set();
    let scriptText = '';
    const packets = [];
    let bodySize = 0;

    // XFA body regex - any embedded XML fragment containing xfa or xdp namespace
    const xfaBodyRe = /<\?xml[\s\S]{0,200}?\?>[\s\S]*?<\/(?:xdp|xfa|template|config|datasets)[^>]*>/gi;
    let m;
    while ((m = xfaBodyRe.exec(raw)) !== null) {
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

    // The form's scripts (XFA scripts are JS-like), from every packet: a
    // template packet need not start with an XML declaration.
    // Tolerant closing tag — `<\/script foo>` is accepted by browsers
    // and would bypass a plain `<\/script>` (js/bad-tag-filter #56).
    // The backslash-escapes above are load-bearing: without them the
    // literal end-tag bytes in this comment would be seen by the HTML
    // tokenizer once this file is concatenated inline into
    // docs/index.html's inline script bundle, terminating it early.
    const scriptRe = /<script\b[^>]*>([\s\S]{0,1048576}?)<\/script\b[^>]*>/gi;
    while ((m = scriptRe.exec(raw)) !== null && scriptText.length < 4 * 1024 * 1024) {
      // XML-escaped JavaScript / FormCalc, rated like other PDF scripts.
      scriptText += m[1]
        .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
        .replace(/&apos;/g, "'").replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCharCode(parseInt(h, 16) & 0xFFFF))
        .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(+d & 0xFFFF)).replace(/&amp;/g, '&') + '\n';
    }

    return { present: true, dynamic, bodySize, urls, scripts: scriptText, packets };
  }

  /** Extract core XMP metadata from an <x:xmpmeta>...</x:xmpmeta> block. */
  _extractXmp(raw) {
    const m = raw.match(/<x:xmpmeta[\s\S]*?<\/x:xmpmeta>/);
    if (!m) return null;
    const xmp = m[0];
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

// Calls and shapes of the Acrobat exploits: rated wherever they are.
PdfRenderer.JS_EXPLOIT_API = [
  [/\butil\s*\.\s*printf\s*\(/, 'util.printf (CVE-2008-2992)'],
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
  [/\bwhile\s*\(\s*[\w$.]+\s*\.\s*length\s*<\s*(?:0x[0-9a-f]{4,}|\d{5,})/i, 'heap-spray loop'],
  [/\b(?:eval|Function|app\s*\.\s*set(?:TimeOut|Interval))\s*\(\s*(?:unescape|String\s*\.\s*fromCharCode|atob|decodeURIComponent)\s*\(/, 'evaluates decoded text (eval of unescape / fromCharCode / atob)'],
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
// needs (medium on open). On a click both are listed.
PdfRenderer.JS_NAV = [
  [/\bapp\s*\.\s*launchURL\s*\(/, 'opens a URL (app.launchURL)'],
  [/\bgetURL\s*\(/, 'opens a URL (getURL)'],
  [/\bsubmitForm\s*\(/, 'submits the form (submitForm)'],
  [/\b(?:mailDoc|mailForm)\s*\(|\bapp\s*\.\s*mailMsg\s*\(/, 'sends mail (mailDoc / mailMsg)'],
  [/\bNet\s*\.\s*(?:HTTP|SOAP|Discovery)\b|\bSOAP\s*\.\s*(?:request|connect|stream|queryServices)\s*\(|\bRSS\s*\.\s*addFeed\s*\(/, 'makes network requests (Net / SOAP)'],
];
PdfRenderer.JS_REACH = [
  [/\bexportDataObject\s*\(/, 'saves an attachment to disk (exportDataObject)'],
  [/\b(?:importDataObject|importTextData|importAnFDF|importAnXFDF|importIcon)\s*\(/, 'reads a file from disk'],
  [/\bsaveAs\s*\(/, 'saves the document to disk (saveAs)'],
  [/\bapp\s*\.\s*openDoc\s*\(/, 'opens another document (app.openDoc)'],
  [/\bapp\s*\.\s*(?:trustedFunction|beginPriv)\s*\(/, 'runs privileged code (app.trustedFunction)'],
  [/\bidentity\s*\.\s*(?:name|email|loginName|corporation)\b/, "reads the user's name or e-mail (identity)"],
  [/\bapp\s*\.\s*response\s*\(/, 'asks the user to type something (app.response)'],
  [/\bapp\s*\.\s*execMenuItem\s*\(/, 'runs a menu command (app.execMenuItem)'],
  [/\b(?:eval|Function)\s*\(/, 'evaluates text as code (eval)'],
];

PdfRenderer._rank = function _rank(t) {
  return ({ info: 0, low: 1, medium: 2, high: 3, critical: 4 })[t] || 0;
};

/**
 * What a PDF script does, and how much it matters.
 *   opts.auto        it runs without a click (document open, page open)
 *   opts.adobe       the document's scripts are Adobe's Reader version
 *                    check, whose update prompt opens adobe.com
 *   opts.attachments names of the PDF's attached files
 * Returns { severity, does: [labels that rate], hints: [every label] }.
 * Form and viewer code (fields, formats, calculations, print, alerts) is
 * `info`.
 */
PdfRenderer.classifyScript = function classifyScript(src, opts) {
  const o = opts || {};
  const auto = !!o.auto;
  let s = String(src || '');
  // Adobe's version check opens Adobe's update page from ADBE.* variables
  // (each one set to an adobe.com URL, which `opts.adobe` checked).
  if (o.adobe) {
    s = s.replace(/\b(?:app\s*\.\s*launchURL|getURL|app\s*\.\s*response)\s*\(\s*\{?[^);]*?ADBE\s*\./g, 'adobeUpdatePrompt(');
  }
  const api = [], shape = [], obf = [], nav = [], reach = [];
  for (const [re, label] of PdfRenderer.JS_EXPLOIT_API) if (re.test(s)) api.push(label);
  for (const [re, label] of PdfRenderer.JS_EXPLOIT_SHAPE) if (re.test(s)) shape.push(label);
  for (const [re, label] of PdfRenderer.JS_OBFUSCATION) if (re.test(s)) obf.push(label);
  const decoder = /\b(?:unescape|atob)\s*\(|fromCharCode\s*\(/.test(s);
  if (!shape.length && decoder && /\b(?:eval|Function)\s*\(/.test(s)) obf.push('eval alongside a decoder (unescape / fromCharCode / atob)');
  if (/[A-Za-z0-9+/]{2000,}={0,2}/.test(s) && decoder) obf.push('long base64 string with a decoder');
  // Launching an attachment is the dropper's call.
  let launch = null;
  const lm = s.match(/\bexportDataObject\s*\(\s*\{[^}]{0,400}?\bnLaunch\s*:\s*[12]/) ||
    s.match(/\bexportDataObject\s*\(\s*["'][^"']*["']\s*,[^,)]*,[^,)]*,\s*[12]\s*\)/);
  if (lm) {
    const nm = lm[0].match(/cName\s*:\s*(["'])([^"']*)\1/) || lm[0].match(/exportDataObject\s*\(\s*(["'])([^"']*)\1/);
    launch = { name: nm ? nm[2] : '' };
  }
  for (const [re, label] of PdfRenderer.JS_NAV) if (re.test(s)) nav.push(label);
  for (const [re, label] of PdfRenderer.JS_REACH) {
    if (!re.test(s)) continue;
    if (launch && /exportDataObject/.test(label)) continue;
    if (/eval/.test(label) && (obf.length || shape.length)) continue;
    reach.push(label);
  }
  // Where it sends someone: the URL literals of the navigation calls.
  const targets = [];
  for (const m of s.matchAll(/\b(?:launchURL|getURL|submitForm|openDoc)\s*\(\s*(?:\{[^}]{0,200}?c(?:URL|Path|DIPath)\s*:\s*)?(["'])((?:https?|ftp|file|smb):[^"']{1,200}|\\\\[^"']{1,200})\1/g)) {
    if (!targets.includes(m[2])) targets.push(m[2]);
    if (targets.length >= 3) break;
  }
  if (targets.length && /openDoc/.test(s) && !nav.some(l => /openDoc/.test(l)) && targets.some(t => /^(https?|ftp|smb|file):|^\\\\/i.test(t))) {
    nav.push('opens a remote document (app.openDoc)');
  }
  const named = auto ? [...new Set((s.match(/\b(?:https?|ftp):\/\/[^\s"'<>()\\]{3,200}/gi) || [])
    .filter(u => !/^[a-z]+:\/\/([\w-]+\.)*adobe\.com(?:[/:?#]|$)/i.test(u)))].slice(0, 2) : [];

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
  const hints = [...api, ...shape, ...(launch ? ['exportDataObject nLaunch'] : []), ...nav, ...obf, ...reach];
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
  O: ['when the page opens', true], C: ['when the page closes or a field is calculated', false],
  PO: ['when its page opens', true], PV: ['when its page is shown', true],
  PC: ['when its page closes', false], PI: ['when its page is hidden', false],
  WC: ['when the document closes', false], WS: ['before the document is saved', false],
  DS: ['after the document is saved', false], WP: ['before the document is printed', false],
  DP: ['after the document is printed', false],
  E: ['when the pointer enters', false], X: ['when the pointer leaves', false],
  D: ['on mouse down', false], U: ['on click', false], Fo: ['on focus', false], Bl: ['on blur', false],
  K: ['on a keystroke', false], F: ['when a field is formatted', false], V: ['when a field is validated', false],
};

// ── Launch / GoTo targets and links ─────────────────────────────────────────

// A /Launch target that runs a program rather than opening a document.
PdfRenderer._launchRunsProgram = function _launchRunsProgram(target, params) {
  if (params && String(params).trim()) return true;
  const base = String(target || '').trim().toLowerCase().replace(/^"|"$/g, '').split(/[\\/]/).pop();
  if (/^(cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|msiexec|conhost|explorer|bash|sh|zsh|osascript|python[\d.]*|perl|ruby|node)(\.exe)?$/.test(base)) return true;
  return /\.(exe|com|bat|cmd|scr|pif|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|msi|cpl|jar|dll|app|command|sh|py|reg|inf|sct|chm)$/.test(base);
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
  return s.replace(/\/([^\s/<>[\]()%{}]*#[0-9A-Fa-f]{2}[^\s/<>[\]()%{}]*)/g, (all, name) => {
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
  }).join('') + '(?![^\\s/<>\\[\\]()%{}])';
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
    const stop = Math.min(end, i + 4 * 1024 * 1024);
    while (j < stop && s.charCodeAt(j) !== 62) j++;
    return { v: { t: 'str', s: R._hexBytes(s.slice(i + 1, j)) }, i: j + 1 };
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
  const n = s.slice(i + 1, j).replace(/#([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  return { v: { t: 'name', n }, i: j };
};

PdfRenderer._readLiteral = function _readLiteral(s, i, end) {
  let depth = 1;
  let j = i + 1;
  const stop = Math.min(end, i + 8 * 1024 * 1024);
  while (j < stop) {
    const ch = s.charCodeAt(j);
    if (ch === 92) { j += 2; continue; }
    if (ch === 40) depth++;
    else if (ch === 41 && --depth === 0) break;
    j++;
  }
  return { v: { t: 'str', s: PdfRenderer._unescapeLiteral(s.slice(i + 1, Math.min(j, stop))) }, i: j + 1 };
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
// A definition is { s, i, end, raw }: the text it is read from, where its
// value starts and where `endobj` is.
PdfRenderer._indexObjects = function _indexObjects(raw, stmObjects) {
  const idx = new Map();
  const add = (num, def) => { const l = idx.get(num); if (l) { if (l.length < 8) l.push(def); } else idx.set(num, [def]); };
  const ends = [];
  for (let p = raw.indexOf('endobj'); p >= 0 && ends.length < 2000000; p = raw.indexOf('endobj', p + 6)) ends.push(p);
  const nextEnd = (i) => {
    let lo = 0, hi = ends.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (ends[mid] < i) lo = mid + 1; else hi = mid; }
    return lo < ends.length ? ends[lo] : raw.length;
  };
  const re = /(?<!\d)(\d{1,7})\s+(\d{1,5})\s+obj\b/g;
  let m;
  let n = 0;
  while ((m = re.exec(raw)) !== null && n++ < 500000) {
    const i = m.index + m[0].length;
    add(+m[1], { s: raw, i, end: nextEnd(i), raw: true });
  }
  for (const o of stmObjects || []) add(o.num, { s: o.text, i: 0, end: o.text.length, raw: false });
  return idx;
};

// An object's value; a dictionary followed by `stream` is a stream
// ({ t: 'stream', dict, start, end } in raw byte offsets).
PdfRenderer._readObject = function _readObject(def) {
  const r = PdfRenderer._readValue(def.s, def.i, Math.min(def.end, def.i + 4 * 1024 * 1024), 0);
  if (!r) return null;
  let v = r.v;
  // How much text was read, for the caller's budget.
  Object.defineProperty(v, 'used', { value: r.i - def.i });
  if (def.raw && v.t === 'dict') {
    let j = PdfRenderer._skipWs(def.s, r.i, def.end);
    if (def.s.startsWith('stream', j)) {
      j += 6;
      if (def.s.charCodeAt(j) === 13) j++;
      if (def.s.charCodeAt(j) === 10) j++;
      let e = def.s.lastIndexOf('endstream', def.end);
      if (e < j) e = def.end;
      while (e > j && (def.s.charCodeAt(e - 1) === 10 || def.s.charCodeAt(e - 1) === 13)) e--;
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
