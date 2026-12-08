'use strict';
// ════════════════════════════════════════════════════════════════════════════
// eml-renderer.js — Parses and renders RFC 5322 / MIME email (.eml) files
// Pure text-based parser, no external dependencies.
// ════════════════════════════════════════════════════════════════════════════
class EmlRenderer {

  // What an attachment's name alone rates: a program or script by its
  // extension (high), text that reverses its direction (critical). Read
  // for every attachment the walk visits (_attachment).
  static DANGER_EXTS = /\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|wsh|ps1|hta|lnk|cpl|msi|dll|reg|inf|sct|gadget)$/i;
  static BIDI_RE = /[\u202E\u202D\u200F\u200E\u2066\u2067\u2068\u2069\uFEFF]/;
  // Image attachments looked at for a QR code: the first QR_ATT_CAP that
  // hold bytes. QR-based phishing ("quishing") lures the recipient into
  // scanning an image attachment that encodes the real payload URL — the
  // URL never appears as text in the message body, so without this pass
  // it slips past every text-only URL extractor.
  static IMAGE_EXTS = /\.(png|jpe?g|gif|bmp|webp)$/i;
  static QR_ATT_CAP = 16;

  render(buffer) {
    // The message as the analysis read it, when this renderer analysed
    // the same bytes (the dispatch analyses, then renders, with one
    // instance): the MIME walk runs once per load.
    const parsed = this._parsed && this._parsed.buffer === buffer ? this._parsed : null;
    this._parsed = null;
    const text = parsed ? parsed.text : new TextDecoder('utf-8', { fatal: false }).decode(
      new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer)
    );
    const wrap = document.createElement('div');
    wrap.className = 'eml-view';

    try {
      const email = parsed ? parsed.email : this._parse(text);

      // Header table
      const tbl = document.createElement('table');
      tbl.className = 'msg-header-table';
      const headerRows = [
        ['From', email.from],
        ['To', email.to],
        ['Cc', email.cc],
        ['Date', email.date],
        ['Subject', email.subject],
      ];
      if (email.replyTo && email.replyTo !== email.from) {
        headerRows.push(['Reply-To', email.replyTo]);
      }
      for (const [lbl, val] of headerRows) {
        if (!val) continue;
        const tr = document.createElement('tr');
        const tdL = document.createElement('td');
        tdL.className = 'lbl';
        tdL.textContent = lbl;
        const tdV = document.createElement('td');
        tdV.textContent = val;
        tr.appendChild(tdL);
        tr.appendChild(tdV);
        tbl.appendChild(tr);
      }
      wrap.appendChild(tbl);

      // What the MIME walk did not read (its limits).
      const limits = EmlRenderer.readLimits(email);
      if (limits.length) {
        const warn = document.createElement('div'); warn.className = 'zip-warnings';
        for (const l of limits) {
          const d = document.createElement('div'); d.className = 'zip-warning zip-warning-' + l.severity;
          d.textContent = (l.severity === 'medium' ? 'Read only in part: ' : 'Listed only in part: ') + l.text;
          warn.appendChild(d);
        }
        wrap.appendChild(warn);
      }

      // Attachments — Extracted Files table (shown at top for easy access)
      if (email.attachments.length) {
        const banner = document.createElement('div'); banner.className = 'doc-extraction-banner';
        banner.innerHTML = `<strong>Attachments (${email.attachments.length})</strong> — click any file to open it for analysis.`;
        wrap.appendChild(banner);

        const attTbl = document.createElement('table'); attTbl.className = 'zip-table';
        const thead = document.createElement('thead');
        const hr = document.createElement('tr');
        for (const h of ['', 'Filename', 'Size', '']) {
          const th = document.createElement('th'); th.textContent = h; hr.appendChild(th);
        }
        thead.appendChild(hr); attTbl.appendChild(thead);

        const tbody = document.createElement('tbody');
        const innerPaths = EmlRenderer.innerPaths(email.attachments, a => a.filename);
        for (let ai = 0; ai < email.attachments.length; ai++) {
          const att = email.attachments[ai];
          const tr = document.createElement('tr');
          if (att.data) tr.classList.add('zip-row-clickable');
          // The contents scan puts this attachment's verdict on its row.
          tr.dataset.innerPath = innerPaths[ai];

          // Icon
          const tdIcon = document.createElement('td'); tdIcon.className = 'zip-icon';
          tdIcon.textContent = this._getFileIcon(att.filename); tr.appendChild(tdIcon);

          // Filename
          const tdName = document.createElement('td'); tdName.className = 'zip-path';
          tdName.textContent = att.filename || 'unnamed';
          if (att._tnefInnerNames && att._tnefInnerNames.length) {
            const note = document.createElement('div');
            note.className = 'zip-tnef-note';
            note.textContent = `TNEF heuristic inner names (${att._tnefInnerNames.length}): ${att._tnefInnerNames.join(', ')}`;
            tdName.appendChild(note);
          }
          const ext = (att.filename || '').split('.').pop().toLowerCase();
          if (/^(exe|dll|scr|com|bat|cmd|vbs|js|ps1|hta|msi|jar)$/.test(ext)) {
            const badge = document.createElement('span'); badge.className = 'zip-badge-danger'; badge.textContent = 'EXECUTABLE';
            tdName.appendChild(badge);
          }
          tr.appendChild(tdName);

          // Size
          const tdSize = document.createElement('td'); tdSize.className = 'zip-size';
          tdSize.textContent = att.size ? this._fmtSize(att.size) : att.notDecoded ? 'not decoded' : '—'; tr.appendChild(tdSize);

          // Actions
          const tdAction = document.createElement('td'); tdAction.className = 'zip-action';
          if (att.data) {
            const openBtn = document.createElement('span'); openBtn.className = 'zip-badge-open';
            openBtn.textContent = '🔍 Open';
            openBtn.title = `Open ${att.filename} for analysis`;
            openBtn.addEventListener('click', (ev) => {
              ev.stopPropagation();
              this._openAttachment(att, wrap);
            });
            tdAction.appendChild(openBtn);

            const dlBtn = document.createElement('span'); dlBtn.className = 'zip-badge-open';
            dlBtn.style.marginLeft = '6px';
            dlBtn.textContent = '⬇';
            dlBtn.title = `Download ${att.filename}`;
            dlBtn.addEventListener('click', (ev) => {
              ev.stopPropagation();
              this._downloadAttachment(att);
            });
            tdAction.appendChild(dlBtn);
          }
          tr.appendChild(tdAction);

          // Row click opens file
          if (att.data) {
            tr.addEventListener('click', () => this._openAttachment(att, wrap));
          }

          tbody.appendChild(tr);
        }
        attTbl.appendChild(tbody); wrap.appendChild(attTbl);
      }

      // Subject line
      if (email.subject) {
        const subj = document.createElement('div');
        subj.className = 'msg-subject';
        subj.textContent = email.subject;
        wrap.appendChild(subj);
      }

      // Auth results
      if (email.authResults) {
        const ad = document.createElement('div');
        ad.className = 'eml-auth-results';
        ad.textContent = '🔐 ' + email.authResults;
        wrap.appendChild(ad);
      }

      // Body
      const bodyFrame = document.createElement('div');
      bodyFrame.className = 'msg-body-frame';
      if (email.bodyHtml) {
        this._sanitize(email.bodyHtml, bodyFrame);
      } else {
        bodyFrame.textContent = email.bodyText || '(no body content)';
      }
      wrap.appendChild(bodyFrame);

    } catch (e) {
      const eb = document.createElement('div');
      eb.className = 'error-box';
      const h3 = document.createElement('h3');
      h3.textContent = 'Failed to parse .eml file';
      eb.appendChild(h3);
      const p = document.createElement('p');
      p.textContent = e.message;
      eb.appendChild(p);
      wrap.appendChild(eb);
    }

    // Expose the raw decoded source so the shared sidebar IOC sweep in
    // app-load.js scans the real message text instead of falling back to
    // `docEl.textContent`. Without this, adjacent header-table <td>s (e.g.
    // "…action required" in Subject + "Reply-To" label + "attacker@…" value)
    // collapse into a single whitespace-free blob and the generic email
    // regex greedily extends the local-part, producing bogus IOCs like
    // `requiredReply-Toattacker@evil.example.com`.
    wrap._rawText = lfNormalize(text);
    return wrap;
  }

  async analyzeForSecurity(buffer) {
    const f = {
      risk: 'low', hasMacros: false, macroSize: 0, macroHash: '',
      autoExec: [], modules: [], externalRefs: [], metadata: {}
    };

    try {
      const text = new TextDecoder('utf-8', { fatal: false }).decode(
        new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer)
      );
      const email = this._parse(text);
      this._parsed = { buffer, text, email };

      f.metadata = {};
      if (email.from) f.metadata.from = email.from;
      if (email.to) f.metadata.to = email.to;
      if (email.cc) f.metadata.cc = email.cc;
      if (email.replyTo) f.metadata.replyTo = email.replyTo;
      if (email.date) f.metadata.date = email.date;
      if (email.subject) f.metadata.subject = email.subject;
      if (email.messageId) f.metadata.messageId = email.messageId;

      // Surface parsed auth-results so the Summary writer's
      // "Email Authentication" block has content. SPF / DKIM / DMARC verdicts
      // are embedded inside Authentication-Results on most MTAs (we don't
      // get them as distinct headers), so forward the combined string to
      // each field — the writer prints only what's set.
      if (email.authResults) {
        f.authResults = email.authResults;
        const ar = email.authResults.toLowerCase();
        // Single combined scan instead of three `new RegExp` calls — extracts
        // every `<tag>=<verdict>` pair in one pass and looks up by name.
        const verdicts = {};
        const _arRx = /\b(spf|dkim|dmarc)\s*=\s*([a-z]+)/g;
        let _arM;
        while ((_arM = _arRx.exec(ar)) !== null) {
          if (!verdicts[_arM[1]]) verdicts[_arM[1]] = _arM[2];
        }
        if (verdicts.spf)   f.spf = verdicts.spf;
        if (verdicts.dkim)  f.dkim = verdicts.dkim;
        if (verdicts.dmarc) f.dmarc = verdicts.dmarc;
      }

      // The message, for the report (src/report-facts.js): its headers as
      // written, then the decoded text. These stand in for the file's own
      // text (`reportFileText`): the rest of the raw MIME is the same
      // message and its attachments again, Base64-encoded, and each
      // attachment is a node of its own.
      f.reportBodies = [];
      f.reportFileText = false;
      const lf = text.replace(/\r\n?/g, '\n');
      const headerEnd = lf.indexOf('\n\n');
      const headerText = (headerEnd >= 0 ? lf.substring(0, headerEnd) : lf).trim();
      if (headerText) f.reportBodies.push({ key: 'headers', label: 'Message headers', lang: 'text', text: headerText });
      if (email.bodyText) f.reportBodies.push({ key: 'body', label: 'Message text', lang: 'text', text: email.bodyText });
      if (email.bodyHtml) f.reportBodies.push({ key: 'html', label: 'Message HTML', lang: 'html', text: email.bodyHtml });

      // Attachment inventory (the report's metadata table). We use the
      // already-parsed MIME attachment list rather than re-parsing.
      if (email.attachments && email.attachments.length) {
        f.metadata.attachments = email.attachments.map(a => ({
          name: a.filename || '(unnamed)',
          size: a.size || 0,
        }));
        f._innerFiles = EmlRenderer.innerFiles(email.attachments, a => a.filename);
      }


      // ── Dedup helpers ──────────────────────────────────────────────────
      // `raw` is the verbatim match text (used as _highlightText so the
      // sidebar navigator can locate the span inside the rendered body
      // even when the cleaned URL differs from what the eye sees).
      const seenEmails = new Set();
      const seenUrls = new Set();
      const seenIps = new Set();
      const pushEmail = (addr, note, severity, raw) => {
        if (!addr) return;
        const key = addr.toLowerCase();
        if (seenEmails.has(key)) return;
        seenEmails.add(key);
        const ref = { type: IOC.EMAIL, url: addr, severity: severity || 'info', note };
        if (raw) ref._highlightText = raw;
        pushIOC(f, Object.assign({ bucket: 'externalRefs' }, ref));
      };
      const pushUrl = (url, note, severity, raw) => {
        if (!url) return;
        // Strip common trailing punctuation that is usually not part of the URL
        const clean = url.replace(/(?<![.,;:!?)\]>'"])[.,;:!?)\]>'"]+$/, '');
        const key = clean.toLowerCase();
        if (seenUrls.has(key)) return;
        seenUrls.add(key);
        // ── SafeLink / URLDefense unwrap ──
        // Proofpoint URLDefense and Microsoft SafeLinks wrap the real
        // destination inside a vendor-controlled URL. Surface BOTH: the
        // wrapper (info) so analysts see the email provider, and the
        // decoded inner URL (high) — that's the URL the victim would
        // actually reach if they clicked. Each extracted child IOC's
        // `_highlightText` points to the wrapper so the sidebar
        // navigator still flashes the visible wrapper text in the body.
        let unwrapped = null;
        if (typeof EncodedContentDetector !== 'undefined') {
          try { unwrapped = EncodedContentDetector.unwrapSafeLink(clean); }
          catch (_) { unwrapped = null; }
        }
        if (unwrapped) {
          const wrapperRef = {
            type: IOC.URL,
            url: clean,
            severity: 'info',
            note: note ? `${unwrapped.provider} wrapper (${note})` : `${unwrapped.provider} wrapper`,
          };
          if (raw) wrapperRef._highlightText = raw;
          pushIOC(f, Object.assign({ bucket: 'externalRefs' }, wrapperRef));
          // Push the decoded inner URL at high severity. An unwrapped
          // SafeLink has bypassed the vendor's click-time check by the
          // time an analyst is reading the message, so it warrants a
          // closer look than a bare in-body URL.
          const innerClean = (unwrapped.originalUrl || '').replace(/(?<![.,;:!?)\]>'"])[.,;:!?)\]>'"]+$/, '');
          const innerKey = innerClean.toLowerCase();
          if (innerClean && !seenUrls.has(innerKey)) {
            seenUrls.add(innerKey);
            const innerRef = {
              type: IOC.URL,
              url: innerClean,
              severity: 'high',
              note: note ? `Extracted from ${unwrapped.provider} (${note})` : `Extracted from ${unwrapped.provider}`,
              _highlightText: raw || clean,
            };
            pushIOC(f, Object.assign({ bucket: 'externalRefs' }, innerRef));
          }

          // Microsoft SafeLinks embeds the recipient email in the `data`
          // parameter — surface it as an EMAIL IOC for pivot.
          if (unwrapped.emails && unwrapped.emails.length) {
            for (const em of unwrapped.emails) {
              pushEmail(em, `Extracted from ${unwrapped.provider}`, 'medium', raw || clean);
            }
          }
          return;
        }

        const ref = { type: IOC.URL, url: clean, severity: severity || 'medium', note };
        if (raw) ref._highlightText = raw;
        pushIOC(f, Object.assign({ bucket: 'externalRefs' }, ref));
      };
      const pushIp = (ip, note, severity, raw) => {
        if (!ip || seenIps.has(ip)) return;
        // Version-string suppression — see `looksLikeIpVersionString`
        // (constants.js) for the threshold rationale.
        if (looksLikeIpVersionString(ip)) return;
        seenIps.add(ip);
        const ref = { type: IOC.IP, url: ip, severity: severity || 'medium', note };
        if (raw) ref._highlightText = raw;
        pushIOC(f, Object.assign({ bucket: 'externalRefs' }, ref));
      };


      const EMAIL_RE  = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
      const URL_RE    = /https?:\/\/[^\s"'<>()]+/gi;
      const IPV4_RE   = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

      // ── 1. Sender IP from Received chain ───────────────────────────────
      // Received headers live in the raw header block; walk every Received
      // line, pull any IPv4 inside [brackets] or (parens) which is where MTAs
      // record the peer address.
      const norm = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      const headerBlock = (() => {
        const i = norm.indexOf('\n\n');
        return i >= 0 ? norm.substring(0, i) : norm;
      })();
      const unfoldedHeaders = headerBlock.replace(/\n[ \t]+/g, ' ');
      for (const line of unfoldedHeaders.split('\n')) {
        if (!/^Received:/i.test(line)) continue;
        const ips = line.match(IPV4_RE) || [];
        for (const ip of ips) {
          // Skip obvious non-routable noise
          if (/^(0\.|127\.|255\.)/.test(ip)) continue;
          pushIp(ip, 'Received header', 'medium');
        }
      }

      // ── 2. Header addresses (From / To / Cc / Reply-To) ────────────────
      const headerMap = [
        ['From', email.from],
        ['To', email.to],
        ['Cc', email.cc],
        ['Reply-To', email.replyTo],
      ];
      for (const [label, raw] of headerMap) {
        if (!raw) continue;
        const addrs = raw.match(EMAIL_RE) || [];
        for (const a of addrs) pushEmail(a, label, 'info');
      }

      // ── 3. Suspicious: Reply-To different from From (detection) ────────
      let replyToMismatch = false;
      if (email.replyTo && email.from) {
        const fromAddr = (email.from.match(EMAIL_RE) || [])[0] || email.from;
        const rtAddr   = (email.replyTo.match(EMAIL_RE) || [])[0] || email.replyTo;
        if (fromAddr.toLowerCase() !== rtAddr.toLowerCase()) {
          replyToMismatch = true;
          pushIOC(f, {
            type: IOC.PATTERN,
            url: `Reply-To (${rtAddr}) differs from From (${fromAddr})`,
            severity: 'medium',
          bucket: 'externalRefs' });
          if (f.risk === 'low') escalateRisk(f, 'medium');
        }
      }

      // ── 3a. Display-name spoofing (T2.4) ──────────────────────────────
      if (email.from) {
        const fromAddr = (email.from.match(EMAIL_RE) || [])[0] || '';
        const fromDomain = fromAddr.split('@')[1] || '';
        // Strip *all* angle-bracket groups, to the fixed point
        // (`stripTagsText`, one linear pass) so nested forms like
        // `<<x>name>` cannot leak a stray `<…>`. Closes CodeQL alert
        // js/incomplete-multi-character-sanitization. (`displayName` is
        // only used for textual heuristics and pushed into
        // `externalRefs.url` as plain text — never rendered as HTML —
        // but defence in depth is cheap.)
        const dn = stripTagsText(email.from);
        const displayName = dn.replace(/["']/g, '').trim().toLowerCase();
        const authorityWords = /\b(ceo|cfo|cto|coo|ciso|director|president|vp|admin|administrator|support|helpdesk|hr|payroll|it department|security|finance|accounting|legal)\b/i;
        const freemailDomains = /^(gmail\.com|yahoo\.com|outlook\.com|hotmail\.com|protonmail\.com|aol\.com|mail\.com|yandex\.com|gmx\.com|icloud\.com|zoho\.com|live\.com)$/i;
        if (displayName && authorityWords.test(displayName) && fromDomain && freemailDomains.test(fromDomain)) {
          pushIOC(f, {
            type: IOC.PATTERN,
            url: `Display name impersonates authority role ("${displayName.slice(0, 60)}") but sender is freemail (${fromDomain})`,
            severity: 'high',
          bucket: 'externalRefs' });
          if (f.risk !== 'high') escalateRisk(f, 'high');
        }
        // ── Brand / domain-literal mismatch (M1.12) ────────────────
        // Catches the "PayPal Support <attacker@evil.tld>" pattern that
        // the freemail check above misses (attacker uses a non-freemail
        // throwaway domain). EmailSpoof.analyseFromHeader returns one
        // detection per heuristic; both fire as IOC.PATTERN.
        if (typeof EmailSpoof !== 'undefined') {
          for (const d of EmailSpoof.analyseFromHeader(email.from)) {
            pushIOC(f, {
              type: IOC.PATTERN,
              url: d.reason,
              severity: d.severity,
              note: d.kind === 'brand-mismatch'
                ? 'Display-name brand keyword does not match sender domain — phishing pretext'
                : 'Display-name embeds a different domain than the sender',
            bucket: 'externalRefs' });
            if (d.severity === 'high' && f.risk !== 'high') escalateRisk(f, 'high');
            else if (d.severity === 'medium' && f.risk === 'low') escalateRisk(f, 'medium');
          }
        }
      }

      // ── 3b. Return-Path / Message-ID domain mismatch (T2.5) ───────────
      {
        const fromAddr = (email.from || '').match(EMAIL_RE);
        const fromDomain = fromAddr ? (fromAddr[0].split('@')[1] || '').toLowerCase() : '';
        if (fromDomain) {
          // Return-Path mismatch
          const returnPath = (unfoldedHeaders.match(/^Return-Path:\s*<?([^>\s]+)/im) || [])[1] || '';
          const rpAddr = (returnPath.match(EMAIL_RE) || [])[0] || '';
          const rpDomain = rpAddr ? (rpAddr.split('@')[1] || '').toLowerCase() : '';
          if (rpDomain && rpDomain !== fromDomain) {
            pushIOC(f, {
              type: IOC.PATTERN,
              url: `Return-Path domain (${rpDomain}) differs from From domain (${fromDomain})`,
              severity: 'medium',
            bucket: 'externalRefs' });
            if (f.risk === 'low') escalateRisk(f, 'medium');
          }
          // Message-ID domain mismatch
          const msgId = email.messageId || '';
          const midDomain = (msgId.match(/@([A-Za-z0-9.-]+)/) || [])[1] || '';
          if (midDomain && midDomain.toLowerCase() !== fromDomain) {
            pushIOC(f, {
              type: IOC.PATTERN,
              url: `Message-ID domain (${midDomain}) differs from From domain (${fromDomain})`,
              severity: 'info',
            bucket: 'externalRefs' });
          }
        }
      }

      // ── 3c. Thread-hijack markers (T2.6) ──────────────────────────────
      {
        const inReplyTo = unfoldedHeaders.match(/^In-Reply-To:/im);
        const references = unfoldedHeaders.match(/^References:/im);
        if (inReplyTo || references) {
          // Count Received hops
          const receivedCount = (unfoldedHeaders.match(/^Received:/gim) || []).length;
          if (receivedCount <= 2) {
            pushIOC(f, {
              type: IOC.PATTERN,
              url: `Message claims to be a reply (In-Reply-To/References present) but has only ${receivedCount} Received hop(s) — possible thread hijack`,
              severity: 'medium',
            bucket: 'externalRefs' });
            if (f.risk === 'low') escalateRisk(f, 'medium');
          }
        }
      }

      // ── 4. URLs and emails in body (plain + HTML) ──────────────────────
      // matchAll so we can carry `m[0]` as _highlightText — necessary when
      // pushUrl's trailing-punctuation strip means the cleaned URL would
      // never match the rendered body text verbatim.
      const bodies = [email.bodyText || '', email.bodyHtml || ''];
      for (const body of bodies) {
        if (!body) continue;
        for (const m of body.matchAll(URL_RE)) {
          pushUrl(m[0], 'in body', 'medium', m[0]);
        }
        for (const m of body.matchAll(EMAIL_RE)) {
          pushEmail(m[0], 'in body', 'info', m[0]);
        }
      }

      // Also extract href= targets in HTML — catches cases where the visible
      // text differs from the target anchor.
      if (email.bodyHtml) {
        const hrefs = email.bodyHtml.match(/href\s*=\s*["']([^"']+)["']/gi) || [];
        for (const h of hrefs) {
          const m = h.match(/href\s*=\s*["']([^"']+)["']/i);
          if (m && /^https?:\/\//i.test(m[1])) pushUrl(m[1], 'href target', 'medium', m[1]);
        }
      }


      // ── 4a. RLO / bidi override in filenames and subject (T2.7) ────────
      // The checks on attachments are made by the walk on every one it
      // visits (`email.checked`, see _attachment); one that was not listed
      // says so in its row.
      const checked = email.checked;
      const unlisted = (a, row) => a.listed ? row : Object.assign(row, { note: 'Not listed or analysed (past the attachments listed); rated by its name' });
      {
        const bidiRE = EmlRenderer.BIDI_RE;
        if (email.subject && bidiRE.test(email.subject)) {
          pushIOC(f, {
            type: IOC.PATTERN,
            url: 'Bidirectional text override detected in Subject — possible extension spoofing (T1036.002)',
            severity: 'critical',
          bucket: 'externalRefs' });
          escalateRisk(f, 'high');
        }
        for (const att of checked.bidi) {
          pushIOC(f, unlisted(att, {
            type: IOC.PATTERN,
            url: `Bidirectional text override in attachment filename "${att.filename.slice(0, 80)}" — possible extension spoofing (T1036.002)`,
            severity: 'critical',
          bucket: 'externalRefs' }));
          escalateRisk(f, 'high');
        }
      }

      // ── 4b. TNEF containers with heuristic inner names ─────────────────
      for (const att of checked.tnef) {
        const names = att.names.slice(0, 8).join(', ');
        const more = att.names.length > 8 ? ` (+${att.names.length - 8} more)` : '';
        const row = {
          type: IOC.PATTERN,
          url: `TNEF container (${att.filename}) — heuristic inner attachment names: ${names}${more}`,
          severity: 'medium',
          bucket: 'externalRefs',
        };
        if (!att.listed) row.note = 'Not listed or analysed (past the attachments listed); its inner names read';
        pushIOC(f, row);
        if (f.risk === 'low') escalateRisk(f, 'medium');
      }

      // ── 5. Dangerous attachments ───────────────────────────────────────
      for (const att of checked.danger) {
        pushIOC(f, unlisted(att, {
          type: IOC.ATTACHMENT,
          url: att.filename,
          severity: 'high',
        bucket: 'externalRefs' }));
        escalateRisk(f, 'high');
      }

      // ── QR-decode image attachments ────────────────────────────────────
      const qrPromises = [];
      checked.qr.forEach((att, i) => {
        if (typeof QrDecoder === 'undefined') return;
        const idx = i + 1;
        const extLower = (att.filename.split('.').pop() || 'png').toLowerCase();
        const mime = extLower === 'jpg' || extLower === 'jpeg' ? 'image/jpeg' :
                     'image/' + extLower;
        // decodeBlob needs a real ArrayBuffer — attachments are stored as
        // Uint8Array, so copy into a standalone buffer to avoid subarray
        // view issues with URL.createObjectURL.
        const ab = new Uint8Array(att.data).buffer;
        qrPromises.push(
          QrDecoder.decodeBlob(ab, mime)
            .then(qr => { if (qr) QrDecoder.applyToFindings(f, qr, `eml-attachment-${idx}`); })
            .catch(() => { /* swallow */ })
        );
      });

      // Wait for every in-flight QR decode to resolve — _renderSidebar
      // reads a one-shot snapshot of findings after this method resolves,
      // so fire-and-forget would land the QR IOC after first paint.
      if (qrPromises.length) {
        try { await Promise.all(qrPromises); } catch (_) { /* swallow */ }
      }


      // ── 6. Tracking pixels in HTML body ────────────────────────────────
      // Emitted as IOC.URL (not PATTERN) so they land in the IOCs pane with
      // the same click-to-copy / navigate behaviour as every other URL.
      if (email.bodyHtml) {
        const imgMatches = email.bodyHtml.slice(0, email.bodyHtml.lastIndexOf('>') + 1).match(/<img[^>]+>/gi) || [];
        for (const img of imgMatches) {
          if (/width\s*[=:]\s*["']?[01](?:px)?["']?/i.test(img) &&
              /height\s*[=:]\s*["']?[01](?:px)?["']?/i.test(img)) {
            const srcM = img.match(/src\s*=\s*["']?([^"'\s>]+)/i);
            if (srcM && /^https?:\/\//i.test(srcM[1])) {
              // Override any earlier in-body push with the richer note
              const clean = srcM[1].replace(/(?<![.,;:!?)\]>'"])[.,;:!?)\]>'"]+$/, '');
              const existing = f.externalRefs.find(r => r.type === IOC.URL && r.url === clean);
              if (existing) {
                existing.note = 'Tracking pixel (1x1 image)';
                existing.severity = 'medium';
              } else {
                pushUrl(clean, 'Tracking pixel (1x1 image)', 'medium');
              }
              if (f.risk === 'low') escalateRisk(f, 'medium');
            }
          }
        }
      }

      // ── 7. Auth results (detection) ────────────────────────────────────
      // Three-way authentication failure (SPF+DKIM+DMARC all fail/none) is
      // a strong phishing signal — stronger than any single failing check.
      let authTripleFail = false;
      if (email.authResults) {
        const ar = email.authResults.toLowerCase();
        const failOrNone = v => v === 'fail' || v === 'softfail' || v === 'none' ||
                                v === 'neutral' || v === 'temperror' || v === 'permerror';
        // Single combined scan — same shape as the parser-side hoist above.
        const verdicts = {};
        const _arRx = /\b(spf|dkim|dmarc)\s*=\s*([a-z]+)/g;
        let _arM;
        while ((_arM = _arRx.exec(ar)) !== null) {
          if (!verdicts[_arM[1]]) verdicts[_arM[1]] = _arM[2];
        }
        const spfV = verdicts.spf || '', dkimV = verdicts.dkim || '', dmarcV = verdicts.dmarc || '';
        authTripleFail = spfV && dkimV && dmarcV &&
          failOrNone(spfV) && failOrNone(dkimV) && failOrNone(dmarcV);

        if (ar.includes('fail') || ar.includes('none')) {
          pushIOC(f, {
            type: IOC.PATTERN,
            url: 'SPF/DKIM/DMARC check: ' + email.authResults.substring(0, 200),
            severity: authTripleFail ? 'high' : 'medium',
          bucket: 'externalRefs' });
          if (f.risk === 'low') escalateRisk(f, 'medium');
        }
      }

      // ── Risk escalation ────────────────────────────────────────────────
      // URLs in the body + Reply-To mismatch is the classic phishing combo.
      // Triple-auth-fail + body URL is the classic spoofed-sender + payload
      // combo — every verified-origin check failed and the message still
      // carries a clickable URL.
      const hasBodyUrl = f.externalRefs.some(r => r.type === IOC.URL);
      if (replyToMismatch && hasBodyUrl && f.risk !== 'high') escalateRisk(f, 'high');
      if (authTripleFail && hasBodyUrl && f.risk !== 'high') escalateRisk(f, 'high');

      // Mirror classic-pivot metadata into the IOC table. Message-ID,
      // Reply-To, From, and To are the header-level pivots every
      // email-threat investigation starts from.
      mirrorMetadataIOCs(f, {
        messageId: IOC.PATTERN,
        replyTo:   IOC.EMAIL,
        from:      IOC.EMAIL,
        to:        IOC.EMAIL,
      });

      if (email.unterminated) {
        analysisIncomplete(f, 'the message is cut short: its last part has no closing boundary', 'an attachment in it may be incomplete', 'medium');
      }
      for (const l of EmlRenderer.readLimits(email)) analysisIncomplete(f, l.what, l.text, l.severity);

    } catch (e) {
      analysisIncomplete(f, 'the message could not be read in full', (e && e.message) || String(e), 'medium');
    }

    return f;
  }

  // ── MIME parser ─────────────────────────────────────────────────────────

  // `deadline`: the MIME walk's clock (a Date.now() value); EML_WALK_MS
  // from now when not given.
  _parse(text, deadline) {
    if (!(deadline > 0)) deadline = Date.now() + PARSER_LIMITS.EML_WALK_MS;
    const norm = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const sepIdx = norm.indexOf('\n\n');
    const headerBlock = sepIdx >= 0 ? norm.substring(0, sepIdx) : norm;
    const bodyBlock = sepIdx >= 0 ? norm.substring(sepIdx + 2) : '';

    const headers = this._parseHeaders(headerBlock);
    const email = {
      from: headers['from'] || '',
      to: headers['to'] || '',
      cc: headers['cc'] || '',
      date: headers['date'] || '',
      subject: this._decodeHeader(headers['subject'] || ''),
      replyTo: headers['reply-to'] || '',
      messageId: headers['message-id'] || '',
      authResults: headers['authentication-results'] || '',
      contentType: headers['content-type'] || 'text/plain',
      bodyText: '',
      bodyHtml: '',
      attachments: [],
      // What the analyser checks on an attachment, for every attachment
      // the walk visits, listed or not (_attachment): names that rate the
      // message (`bidi`, `danger`), the names inside a winmail.dat
      // (`tnef`), images to look for a QR code in (`qr`).
      checked: { bidi: [], danger: [], tnef: [], qr: [] },
      // What the walk did not read or list (readLimits): parts past its
      // clock (`deadline`, `late`), attachments past EML_MAX_MEMBERS (with
      // bytes: `notListed`; without: `emptyNotListed`) or past
      // INNER_MAX_BYTES decoded (`notDecoded`), rows past EML_MAX_MEMBERS
      // of one kind (`unrowed`).
      read: {
        deadline, late: false, notRead: 0,
        kept: 0, listedEmpty: 0, notListed: 0, emptyNotListed: 0, decoded: 0, notDecoded: 0, unrowed: 0,
      },
    };

    // Decode subject if MIME-encoded
    email.from = this._decodeHeader(email.from);
    email.to = this._decodeHeader(email.to);
    email.cc = this._decodeHeader(email.cc);

    const ct = email.contentType.toLowerCase();
    const boundary = this._getBoundary(email.contentType);

    if (boundary) {
      this._parseMultipart(bodyBlock, boundary, email, headers);
    } else if (ct.includes('text/html')) {
      email.bodyHtml = this._decodeBody(bodyBlock, headers['content-transfer-encoding'] || '');
    } else {
      email.bodyText = this._decodeBody(bodyBlock, headers['content-transfer-encoding'] || '');
    }

    return email;
  }

  _parseHeaders(block) {
    // Unfold headers (lines starting with whitespace continue previous header)
    const unfolded = block.replace(/\n[ \t]+/g, ' ');
    const headers = {};
    for (const line of unfolded.split('\n')) {
      const idx = line.indexOf(':');
      if (idx > 0) {
        const key = line.substring(0, idx).trim().toLowerCase();
        const val = line.substring(idx + 1).trim();
        headers[key] = headers[key] ? headers[key] + ', ' + val : val;
      }
    }
    return headers;
  }

  // The walk is `main`'s: every part is visited, with its body, its
  // inline parts and its forwarded messages, and every nested multipart
  // body is opened. It runs on the page's thread, where no timer can stop
  // it, so it is bounded by its clock (`read.deadline`, EML_WALK_MS): a
  // level of nesting scans its part again, so a large message nested deep
  // costs its length many times over, and what a character costs to scan
  // differs tenfold with the text. The clock is looked at before a body
  // is split and before each part that holds something to read; past it
  // the walk stops, and the parts it did not read are counted
  // (`read.notRead`: those left at each level it was in, and a body it
  // did not open counts as one). Between two looks it does one split of
  // a body, or passes parts with nothing in them and reads one part's
  // headers and decoding, each bounded by the message's length. (A small message nested
  // thousands deep can still overflow the stack; the analyser catches
  // that and says so.) What is kept is bounded apart from that
  // (_attachment).
  _parseMultipart(body, boundary, email, parentHeaders) {
    const read = email.read;
    const late = () => read.late || (read.late = Date.now() > read.deadline);
    if (late()) { read.notRead++; return; }
    const delim = '--' + boundary;
    const parts = body.split(delim);
    // A multipart body without its closing delimiter: the message is cut
    // short, and its last part with it.
    if (parts.length > 1 && !parts.slice(1).some(p => p.startsWith('--'))) email.unterminated = true;

    for (let i = 1; i < parts.length; i++) {
      let part = parts[i];
      if (part.startsWith('--')) break; // closing delimiter

      // Strip leading newline
      if (part.startsWith('\n')) part = part.substring(1);

      const sepIdx = part.indexOf('\n\n');
      if (sepIdx < 0) continue;
      // A part that is read looks at the clock first (one with no blank
      // line holds nothing to read: passing it costs its length, as the
      // split did).
      if (late()) {
        // This one and the rest of this body, up to its closing
        // delimiter, are not read.
        let k = i;
        while (k < parts.length && !parts[k].startsWith('--')) k++;
        read.notRead += k - i;
        break;
      }

      const partHeaderBlock = part.substring(0, sepIdx);
      const partBody = part.substring(sepIdx + 2);
      const partHeaders = this._parseHeaders(partHeaderBlock);

      const pct = (partHeaders['content-type'] || 'text/plain').toLowerCase();
      const cte = partHeaders['content-transfer-encoding'] || '';
      const cd = partHeaders['content-disposition'] || '';

      // Nested multipart
      const subBoundary = this._getBoundary(partHeaders['content-type'] || '');
      if (subBoundary) {
        this._parseMultipart(partBody, subBoundary, email, partHeaders);
        continue;
      }

      // TNEF / winmail.dat (MS-OXRTNEF) — Exchange/Outlook rich-text transport wrapper.
      // Surface the container for drill-down; heuristic inner names (signature-
      // gated) are attached as metadata on the container row, not synthetic rows.
      const ctRaw = partHeaders['content-type'] || '';
      const fnGuess = this._extractFilename(cd) || this._extractFilename(ctRaw) || '';
      if (pct.includes('ms-tnef') || /winmail\.dat/i.test(fnGuess) || /^(?=(.*?name=))\1.*winmail/im.test(ctRaw)) {
        this._attachment(email, fnGuess || 'winmail.dat', partBody, cte, true);
        continue;
      }

      // Attachment
      if (cd.toLowerCase().includes('attachment') || (cd.toLowerCase().includes('filename'))) {
        const fn = this._extractFilename(cd) || this._extractFilename(partHeaders['content-type'] || '') || 'attachment';
        this._attachment(email, fn, partBody, cte, false);
        continue;
      }

      // Inline content
      if (pct.includes('text/html') && !email.bodyHtml) {
        email.bodyHtml = this._decodeBody(partBody, cte);
      } else if (pct.includes('text/plain') && !email.bodyText) {
        email.bodyText = this._decodeBody(partBody, cte);
      } else if (!pct.includes('text/')) {
        // Non-text inline = treat as attachment
        const fn = this._extractFilename(cd) || this._extractFilename(partHeaders['content-type'] || '') || 'inline-content';
        this._attachment(email, fn, partBody, cte, false);
      }
    }
  }

  // One attachment the walk visits: checked, then kept or counted. The
  // checks are those the analyser makes on an attachment, made on every
  // one, kept or not: its name (a program or script, text that reverses
  // direction), the names inside a winmail.dat, and an image's QR code
  // (the first QR_ATT_CAP images that hold bytes, as before). What is
  // kept is bounded: attachments that hold bytes are listed (a file
  // inside for the contents scan, a row of the view) up to
  // EML_MAX_MEMBERS and decoded while the bytes kept stay within
  // INNER_MAX_BYTES; those with no bytes cost nothing to scan and are
  // listed (a row of the view) up to EML_MAX_MEMBERS of their own, so
  // they never take the place of one that holds bytes. Each kind of row
  // the checks give stops at EML_MAX_MEMBERS (the rest are of the same
  // severity, and counted). An attachment not kept is decoded only for a
  // check that needs its bytes, and not kept.
  _attachment(email, filename, body, cte, tnef) {
    const read = email.read, checked = email.checked;
    const MAX = PARSER_LIMITS.EML_MAX_MEMBERS;
    const empty = EmlRenderer._emptyBody(body, cte);
    let att = null;
    if (empty) {
      if (read.listedEmpty < MAX) { read.listedEmpty++; att = { filename, size: 0, data: new Uint8Array(0) }; }
      else read.emptyNotListed++;
    } else if (read.kept < MAX) {
      read.kept++;
      const decoded = this._decodeWithin(body, cte, read);
      att = decoded ? { filename, size: decoded.length, data: decoded } : { filename, size: 0, data: null, notDecoded: true };
    } else {
      read.notListed++;
    }
    if (att) email.attachments.push(att);
    const listed = !!att;
    const row = (list, entry) => { if (list.length < MAX) list.push(entry); else read.unrowed++; };
    if (filename && EmlRenderer.BIDI_RE.test(filename)) row(checked.bidi, { filename, listed });
    if (EmlRenderer.DANGER_EXTS.test(filename)) row(checked.danger, { filename, listed });
    const image = !empty && checked.qr.length < EmlRenderer.QR_ATT_CAP && EmlRenderer.IMAGE_EXTS.test(filename);
    if (empty || !(tnef || image)) return;
    const bytes = att && att.data ? att.data : this._decodeBodyBinary(body, cte);
    if (tnef) {
      const innerNames = this._extractTnefInnerNames(bytes);
      if (innerNames.length) {
        if (att) att._tnefInnerNames = innerNames;
        row(checked.tnef, { filename, names: innerNames, listed });
      }
    }
    if (image && bytes.length) checked.qr.push({ filename, data: bytes });
  }

  // Whether a part's body decodes to no bytes (_decodeBodyBinary), found
  // without decoding it: nothing for 8-bit and binary text, only line
  // breaks for quoted-printable (soft breaks), only blanks for Base64.
  static _emptyBody(body, cte) {
    if (!body) return true;
    const enc = (cte || '').toLowerCase().trim();
    if (enc === 'base64') return !/\S/.test(body);
    if (enc === 'quoted-printable') return /^(?:=\n)*$/.test(body);
    return false;
  }

  // An attachment's bytes, or null once the attachments decoded so far
  // and this one would pass INNER_MAX_BYTES (what is kept stays within
  // it; one part's decode is bounded by the message's own size).
  _decodeWithin(body, cte, read) {
    if (read.decoded >= PARSER_LIMITS.INNER_MAX_BYTES) { read.notDecoded++; return null; }
    const decoded = this._decodeBodyBinary(body, cte);
    if (read.decoded + decoded.length > PARSER_LIMITS.INNER_MAX_BYTES) { read.notDecoded++; return null; }
    read.decoded += decoded.length;
    return decoded;
  }

  // What the walk did not read or list, one { severity, what, text } per
  // kind (empty when it read and listed everything). A body not opened is
  // medium (what it holds was not read); a cap on what is listed is info
  // (what is not listed was checked all the same).
  static readLimits(email) {
    const r = email && email.read;
    if (!r) return [];
    const n = (x) => x.toLocaleString('en-US');
    const MAX = n(PARSER_LIMITS.EML_MAX_MEMBERS);
    const out = [];
    const was = (k, one, many) => k === 1 ? one : many;
    if (r.late) out.push({ severity: 'medium', what: 'the message was read only in part: the MIME walk ran out of time',
      text: `the walk reads for ${n(PARSER_LIMITS.EML_WALK_MS / 1000)} s at the most (each level of nesting scans its part again); ${n(r.notRead)} ${was(r.notRead, 'part', 'parts')} at the levels it had reached ${was(r.notRead, 'was', 'were')} not read` });
    if (r.notListed) out.push({ severity: 'info', what: 'the attachments were listed only in part',
      text: `attachments that hold bytes are listed up to ${MAX}; ${n(r.notListed)} more ${was(r.notListed, 'was', 'were')} not listed or analysed, but each was checked as a listed one is (its name; a winmail.dat, the names inside it)` });
    if (r.emptyNotListed) out.push({ severity: 'info', what: 'the attachments with no bytes were listed only in part',
      text: `attachments with no bytes are listed up to ${MAX}; ${n(r.emptyNotListed)} more ${was(r.emptyNotListed, 'was', 'were')} not listed, but each was checked by its name` });
    if (r.notDecoded) out.push({ severity: 'info', what: 'the attachments were decoded only in part',
      text: `attachments are decoded up to ${n(PARSER_LIMITS.INNER_MAX_BYTES / (1024 * 1024))} MiB in all; ${n(r.notDecoded)} more ${was(r.notDecoded, 'is', 'are')} listed but not decoded` });
    if (r.unrowed) out.push({ severity: 'info', what: 'the rows about attachments were listed only in part',
      text: `rows about attachments stop at ${MAX} of each kind; ${n(r.unrowed)} more ${was(r.unrowed, 'attachment rates', 'attachments rate')} the message the same way without a row of its own` });
    return out;
  }

  _getBoundary(ct) {
    const m = ct.match(/boundary\s*=\s*"?([^";\s]+)"?/i);
    return m ? m[1] : null;
  }

  _extractFilename(headerVal) {
    // Try filename*= (RFC 5987) first, then filename=
    let m = headerVal.match(/filename\*\s*=[^']{0,64}'[^']{0,64}'([^;\s"]+)/i);
    if (m) return decodeURIComponent(m[1]);
    m = headerVal.match(/filename\s*=\s*"?([^";\n]+)"?/i);
    if (m) return EmlRenderer.decodeWords(m[1].trim());
    m = headerVal.match(/name\s*=\s*"?([^";\n]+)"?/i);
    if (m) return EmlRenderer.decodeWords(m[1].trim());
    return null;
  }

  // RFC 2047 encoded-words in a name (`=?UTF-8?B?…?=`, `=?UTF-8?Q?…?=`),
  // as mail clients show it: each decoded in its charset (UTF-8 when the
  // charset is unknown), the blanks between two of them dropped. The
  // first 4,096 characters, so a hostile header costs little; a name
  // without `=?` is returned as it is.
  static decodeWords(raw) {
    const s = String(raw || '');
    if (s.indexOf('=?') < 0) return s;
    const src = s.slice(0, 4096);
    const bytesOf = (enc, text) => {
      if (enc === 'B') {
        let t = text.replace(/[^A-Za-z0-9+/]/g, '');
        if (t.length % 4 === 1) t = t.slice(0, -1);
        while (t.length % 4) t += '=';
        const bin = atob(t);
        return Uint8Array.from(bin, c => c.charCodeAt(0));
      }
      const out = [];
      for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (c === '_') out.push(0x20);
        else if (c === '=' && /^[0-9A-Fa-f]{2}$/.test(text.slice(i + 1, i + 3))) { out.push(parseInt(text.slice(i + 1, i + 3), 16)); i += 2; } else out.push(c.charCodeAt(0) & 0xFF);
      }
      return Uint8Array.from(out);
    };
    const dec = (charset, bytes) => {
      try { return new TextDecoder(charset.replace(/\*.*$/, ''), { fatal: false }).decode(bytes); } catch (_) { // loupe-allow:silent-catch — an unknown charset reads as UTF-8
        return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      }
    };
    const out = src.replace(/=\?([^?\s]{1,40})\?([BbQq])\?([^?\s]{0,2000})\?=(?:[ \t\r\n]+(?==\?))?/g, (w, charset, enc, text) => {
      try { return dec(charset, bytesOf(enc.toUpperCase(), text)); } catch (_) { return w; } // loupe-allow:silent-catch — a word that does not decode stays as written
    });
    return out + s.slice(4096);
  }

  _decodeBody(body, cte) {
    const enc = (cte || '').toLowerCase().trim();
    if (enc === 'base64') {
      try { return atob(body.replace(/\s/g, '')); } catch (_) { return body; }
    }
    if (enc === 'quoted-printable') {
      return body
        .replace(/=\n/g, '')                           // soft line breaks
        .replace(/=([0-9A-Fa-f]{2})/g, (_, hex) =>
          String.fromCharCode(parseInt(hex, 16))
        );
    }
    return body;
  }

  _decodeBodyBinary(body, cte) {
    const enc = (cte || '').toLowerCase().trim();
    if (enc === 'base64') {
      try {
        const binaryStr = atob(body.replace(/\s/g, ''));
        const bytes = new Uint8Array(binaryStr.length);
        for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i);
        return bytes;
      } catch (_) {
        return new TextEncoder().encode(body);
      }
    }
    if (enc === 'quoted-printable') {
      const decoded = body
        .replace(/=\n/g, '')
        .replace(/=([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
      return new TextEncoder().encode(decoded);
    }
    return new TextEncoder().encode(body);
  }

  _decodeHeader(val) {
    if (!val) return val;
    // RFC 2047: =?charset?encoding?text?=
    return val.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, charset, enc, text) => {
      try {
        if (enc.toUpperCase() === 'B') {
          return atob(text);
        }
        // Q-encoding
        return text.replace(/_/g, ' ').replace(/=([0-9A-Fa-f]{2})/g, (__, h) =>
          String.fromCharCode(parseInt(h, 16))
        );
      } catch (_) { return text; }
    });
  }

  _sanitize(html, container) {
    // Sanitize HTML: strip scripts, event handlers, dangerous elements.
    //
    // NOTE: <a href> is deliberately *not* passed through as a live link.
    // Loupe is a forensic viewer — an analyst clicking a phishing URL in a
    // sample they are triaging would be a real-world safety problem. Anchors
    // are rewritten to inert <span class="eml-link-inert" title="<url>"> so
    // the visible text and the underlying href stay inspectable but nothing
    // navigates.
    const allowedTags = new Set([
      'p', 'br', 'div', 'span', 'b', 'i', 'u', 'em', 'strong', 'a', 'ul', 'ol', 'li',
      'table', 'tr', 'td', 'th', 'thead', 'tbody', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
      'pre', 'code', 'blockquote', 'hr', 'font', 'center', 'sub', 'sup', 'small', 'big',
      'dl', 'dt', 'dd', 'abbr', 'address', 'cite', 'q', 'mark',
    ]);
    // Dangerous elements to completely remove (not just strip tag)
    const dangerousTags = new Set(['script', 'style', 'meta', 'link', 'object', 'iframe', 'embed', 'svg', 'math', 'base', 'form']);
    const allowedAttrs = new Set(['style', 'class', 'align', 'valign', 'width', 'height', 'colspan', 'rowspan', 'dir', 'color', 'size', 'face']);

    const doc = new DOMParser().parseFromString(html, 'text/html');

    function walk(node, target) {
      for (const child of Array.from(node.childNodes)) {
        if (child.nodeType === 3) { // text node
          target.appendChild(document.createTextNode(child.textContent));
          continue;
        }
        if (child.nodeType !== 1) continue;
        const tag = child.tagName.toLowerCase();
        
        // Completely skip dangerous elements
        if (dangerousTags.has(tag)) continue;

        // ── Anchor → inert span ─────────────────────────────────────────
        // Rewrite every <a> as <span class="eml-link-inert"> so analysts
        // see the link text (and can hover to see the real href via the
        // title attribute) but a click cannot navigate anywhere.
        if (tag === 'a') {
          const span = document.createElement('span');
          span.className = 'eml-link-inert';
          const hrefAttr = child.getAttribute('href');
          if (hrefAttr) span.title = hrefAttr;
          walk(child, span);
          target.appendChild(span);
          continue;
        }

        // If not in allowed list, unwrap (keep children but not the tag)
        if (!allowedTags.has(tag)) {
          walk(child, target);
          continue;
        }
        
        const el = document.createElement(tag);
        
        // Copy allowed attributes with sanitization
        for (const attr of Array.from(child.attributes)) {
          const name = attr.name.toLowerCase();
          // Skip event handlers
          if (name.startsWith('on')) continue;
          if (!allowedAttrs.has(name)) continue;

          if (name === 'style') {

            // Comprehensive CSS XSS sanitization
            // (`url(…)` only up to the last `)`: one after it has none to reach,
            // and would scan the rest of the value.)
            const preStyle = attr.value
              .replace(/expression\s*\(/gi, '')
              .replace(/javascript\s*:/gi, '')
              .replace(/vbscript\s*:/gi, '')
              .replace(/-moz-binding\s*:/gi, '')
              .replace(/behavior\s*:/gi, '');
            const rp = preStyle.lastIndexOf(')') + 1;
            const cleanStyle = (preStyle.slice(0, rp).replace(/url\s*\([^)]*\)/gi, '') + preStyle.slice(rp))  // Remove all url() to prevent data: exploits
              .replace(/\\[0-9a-f]{1,6}/gi, ''); // Remove unicode escapes that could spell javascript
            el.setAttribute(name, cleanStyle);
          } else {
            el.setAttribute(name, attr.value);
          }
        }
        
        walk(child, el);
        target.appendChild(el);
      }
    }

    if (doc.body) walk(doc.body, container);
  }

  // A path for each attachment, unique within the message: its file
  // name, numbered when two attachments share one. Shared with .msg.
  static innerPaths(attachments, nameOf) {
    return InnerFiles.uniquePaths((attachments || []).map(a => nameOf(a) || 'attachment'));
  }

  // `findings._innerFiles` for a list of attachments with `.data`.
  static innerFiles(attachments, nameOf) {
    const paths = EmlRenderer.innerPaths(attachments, nameOf);
    const out = [];
    (attachments || []).forEach((a, i) => {
      if (!a || !a.data || !a.data.length) return;
      const e = InnerFiles.entry(paths[i], a.data.length, () => a.data);
      e.name = String(nameOf(a) || 'attachment');
      out.push(e);
    });
    return out;
  }

  _fmtSize(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }

  _openAttachment(att, wrap) {
    if (!att.data) return;
    const file = new File([att.data], att.filename || 'attachment', { type: 'application/octet-stream' });
    wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
  }

  _downloadAttachment(att) {
    if (!att.data) return;
    window.FileDownload.downloadBytes(
      att.data,
      att.filename || 'attachment',
      'application/octet-stream',
    );
  }

  // Minimal TNEF inner-name heuristic (MS-OXRTNEF). Requires the canonical
  // signature before scanning; names are surfaced as metadata on the container
  // attachment and as a single PATTERN IOC in analyzeForSecurity — not as
  // synthetic zero-byte attachment rows.
  _extractTnefInnerNames(tnefBytes) {
    const names = [];
    if (!tnefBytes || tnefBytes.length < 4) return names;

    const sig = (tnefBytes[0] === 0x78 && tnefBytes[1] === 0x9f && tnefBytes[2] === 0x3e && tnefBytes[3] === 0x22);
    if (!sig) return names;

    try {
      const latin = new TextDecoder('latin1', { fatal: false }).decode(tnefBytes);
      // Require a path separator or underscore before the extension to reduce
      // false positives from binary noise.
      const re = /(?:^|[\s/\\])([A-Za-z0-9][A-Za-z0-9_.\-]{1,58}\.(?:exe|dll|scr|com|bat|cmd|ps1|js|vbs|hta|lnk|url|docx?|xlsx?|pptx?|pdf|zip|rar|7z))(?:[\s\x00]|$)/gi;
      const seen = new Set();
      let m;
      while ((m = re.exec(latin)) !== null) {
        const name = m[1].trim();
        if (!name || seen.has(name.toLowerCase())) continue;
        seen.add(name.toLowerCase());
        names.push(name);
        if (names.length >= 8) break;
      }
    } catch (_) {}

    return names;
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
}
