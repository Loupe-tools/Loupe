'use strict';
// ════════════════════════════════════════════════════════════════════════════
// msg-renderer.js — Renders .msg (Outlook) files via OLE CFB / MAPI properties
//
// String properties come in Unicode (…001F) or ANSI (…001E, decoded with
// the message code page). The body is the plain-text property, the HTML
// property, or the compressed RTF (MS-OXRTFCP), from which HTML or text is
// un-encapsulated (MS-OXRTFEX). Analysis rebuilds an RFC 5322 message from
// the transport headers and bodies and runs EmlRenderer's analysis on it,
// so .msg gets the same header, authentication and body checks as .eml.
//
// Depends on: ole-cfb-parser.js, eml-renderer.js, container-yara.js,
// constants.js
// ════════════════════════════════════════════════════════════════════════════
class MsgRenderer {
  render(buffer) {
    const wrap = document.createElement('div'); wrap.className = 'msg-view';
    let msg;
    try {
      const cfb = new OleCfbParser(buffer).parse();
      msg = this._extract(cfb);
    } catch (e) {
      const b = document.createElement('div'); b.className = 'error-box';
      const h = document.createElement('h3'); h.textContent = 'Failed to parse .msg'; b.appendChild(h);
      const p = document.createElement('p'); p.textContent = e.message; b.appendChild(p);
      wrap.appendChild(b); return wrap;
    }
    const page = document.createElement('div');
    page.className = 'page msg-page';
    page.style.cssText = 'width:816px;min-height:300px;padding:40px 60px;margin:0 auto;';

    // Header fields table
    const fields = [['From', msg.from], ['To', msg.to], ['CC', msg.cc], ['Date', msg.date], ['Subject', msg.subject || '(No Subject)']].filter(([, v]) => v);
    if (fields.length) {
      const tbl = document.createElement('table'); tbl.className = 'msg-header-table';
      for (const [l, v] of fields) {
        const tr = document.createElement('tr');
        const th = document.createElement('th'); th.textContent = l + ':';
        const td = document.createElement('td'); td.textContent = v;
        tr.appendChild(th); tr.appendChild(td); tbl.appendChild(tr);
      }
      page.appendChild(tbl);
    }

    // Attachments — Extracted Files table (shown at top for easy access)
    if (msg.attachments.length) {
      const banner = document.createElement('div'); banner.className = 'doc-extraction-banner';
      const bannerStrong = document.createElement('strong');
      bannerStrong.textContent = `Attachments (${msg.attachments.length})`;
      banner.appendChild(bannerStrong);
      banner.appendChild(document.createTextNode(' — click any file to open it for analysis.'));
      page.appendChild(banner);

      const attTbl = document.createElement('table'); attTbl.className = 'zip-table';
      const thead = document.createElement('thead');
      const headerRow = document.createElement('tr');
      for (const h of ['', 'Filename', 'Size', '']) {
        const th = document.createElement('th'); th.textContent = h; headerRow.appendChild(th);
      }
      thead.appendChild(headerRow); attTbl.appendChild(thead);

      const tbody = document.createElement('tbody');
      const innerPaths = (typeof EmlRenderer !== 'undefined') ? EmlRenderer.innerPaths(msg.attachments, x => x.name) : [];
      for (let ai = 0; ai < msg.attachments.length; ai++) {
        const a = msg.attachments[ai];
        const tr = document.createElement('tr');
        if (a.data) tr.classList.add('zip-row-clickable');
        // The contents scan puts this attachment's verdict on its row.
        if (innerPaths[ai]) tr.dataset.innerPath = innerPaths[ai];

        // Icon
        const tdIcon = document.createElement('td'); tdIcon.className = 'zip-icon';
        tdIcon.textContent = this._getFileIcon(a.name); tr.appendChild(tdIcon);

        // Filename
        const tdName = document.createElement('td'); tdName.className = 'zip-path';
        tdName.textContent = a.name || 'unnamed';
        const ext = (a.name || '').split('.').pop().toLowerCase();
        if (/^(exe|dll|scr|com|bat|cmd|vbs|js|ps1|hta|msi|jar)$/.test(ext)) {
          const badge = document.createElement('span'); badge.className = 'zip-badge-danger'; badge.textContent = 'EXECUTABLE';
          tdName.appendChild(badge);
        }
        tr.appendChild(tdName);

        // Size
        const tdSize = document.createElement('td'); tdSize.className = 'zip-size';
        tdSize.textContent = a.size ? this._fmtBytes(a.size) : '—'; tr.appendChild(tdSize);

        // Actions
        const tdAction = document.createElement('td'); tdAction.className = 'zip-action';
        if (a.data) {
          const openBtn = document.createElement('span'); openBtn.className = 'zip-badge-open';
          openBtn.textContent = '🔍 Open';
          openBtn.title = `Open ${a.name} for analysis`;
          openBtn.addEventListener('click', (ev) => {
            ev.stopPropagation();
            this._openAttachment(a, wrap);
          });
          tdAction.appendChild(openBtn);

          const dlBtn = document.createElement('span'); dlBtn.className = 'zip-badge-open';
          dlBtn.style.marginLeft = '6px';
          dlBtn.textContent = '⬇';
          dlBtn.title = `Download ${a.name}`;
          dlBtn.addEventListener('click', (ev) => {
            ev.stopPropagation();
            this._downloadAttachment(a);
          });
          tdAction.appendChild(dlBtn);
        }
        tr.appendChild(tdAction);

        // Row click opens file
        if (a.data) {
          tr.addEventListener('click', () => this._openAttachment(a, wrap));
        }

        tbody.appendChild(tr);
      }
      attTbl.appendChild(tbody); page.appendChild(attTbl);
    }

    const hr = document.createElement('hr'); hr.style.cssText = 'margin:16px 0;border:none;border-top:1px solid #ddd;'; page.appendChild(hr);

    // Body
    if (msg.bodyHtml) { const d = document.createElement('div'); d.className = 'msg-body-html'; this._sanitize(msg.bodyHtml, d); page.appendChild(d); }
    else if (msg.body) { const d = document.createElement('div'); d.style.cssText = 'white-space:pre-wrap;font-size:10pt;line-height:1.5;'; d.textContent = msg.body; page.appendChild(d); }
    else { const p = document.createElement('p'); p.style.cssText = 'color:#888;font-style:italic;'; p.textContent = '(No message body)'; page.appendChild(p); }

    wrap.appendChild(page); return wrap;
  }

  _extract(cfb) {
    const msg = { subject: '', from: '', to: '', cc: '', date: '', body: '', bodyHtml: '', headers: '', attachments: [] };
    const props = this._props(cfb, '__properties_version1.0', 32);
    // 8-bit string properties use the message code page, or failing that
    // the ANSI code page of the message locale; the HTML body uses the
    // internet code page.
    this._codepage = props[0x3FFD] || MsgRenderer.lcidCodepage(props[0x3FF1]) || 1252;
    const htmlCp = props[0x3FDE] || props[0x3FFD] || 65001;
    const gs = id => this._str(cfb, '', id);
    msg.subject = gs('0037'); msg.body = gs('1000');
    msg.from = gs('0c1a') || gs('5d01') || gs('0065');
    const fromAddr = gs('0c1f') || gs('5d02') || gs('0065');
    if (msg.from && fromAddr && !msg.from.includes('@') && fromAddr.includes('@')) msg.from = `${msg.from} <${fromAddr}>`;
    msg.to = gs('0e04'); msg.cc = gs('0e03');
    msg.headers = gs('007d');
    const htmlBin = cfb.streams.get('__substg1.0_10130102');
    if (htmlBin) { try { msg.bodyHtml = MsgRenderer.decoderFor(htmlCp).decode(htmlBin); } catch (e) { } }
    if (!msg.bodyHtml) msg.bodyHtml = gs('1013');

    // Compressed RTF body: often the only copy of the HTML (\fromhtml1).
    const rtfBin = cfb.streams.get('__substg1.0_10090102');
    if (rtfBin && (!msg.bodyHtml || !msg.body)) {
      const rtf = MsgRenderer.decompressRtf(rtfBin);
      if (rtf) {
        const out = MsgRenderer.rtfBody(rtf);
        if (out.html && !msg.bodyHtml) msg.bodyHtml = out.html;
        if (out.text && !msg.body) msg.body = out.text;
      }
    }
    if (msg.bodyHtml && !/<(html|body|div|p|table|span|br|a)\b/i.test(msg.bodyHtml)) msg.bodyHtml = '';

    // Date from MAPI properties
    const t = props[0x0039] || props[0x0E06];
    // In UTC, so the text does not depend on the analyst's locale.
    if (t) { const d = new Date(t); msg.date = isNaN(d.getTime()) ? String(t) : d.toUTCString(); }

    // Attachments
    const attPfx = new Set();
    for (const path of cfb.streams.keys()) { const m = path.match(/^(__attach_version1\.0_#\d+)\//); if (m) attPfx.add(m[1]); }
    for (const pre of [...attPfx].sort()) {
      const name = this._str(cfb, pre + '/', '3707') || this._str(cfb, pre + '/', '3704') || 'attachment';
      const data = cfb.streams.get(`${pre}/__substg1.0_37010102`);
      msg.attachments.push({ name, size: data ? data.length : 0, data: data || null });
    }
    return msg;
  }

  // A string property: Unicode stream, else ANSI decoded with the code page.
  _str(cfb, pre, id) {
    const u = this._u16(cfb.streams.get(`${pre}__substg1.0_${id}001f`));
    if (u) return u;
    const a = cfb.streams.get(`${pre}__substg1.0_${id}001e`);
    if (!a || !a.length) return '';
    try { return MsgRenderer.decoderFor(this._codepage).decode(a).replace(/\0/g, ''); }
    catch (e) { return ''; }
  }

  // Fixed-size properties (PT_LONG, PT_SYSTIME) from a property stream;
  // `headerLen` is 32 for the top-level message. Times come back as ms.
  _props(cfb, name, headerLen) {
    const out = {};
    const data = cfb.streams.get(name);
    if (!data || data.length < headerLen) return out;
    const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
    for (let off = headerLen; off + 16 <= data.length; off += 16) {
      const type = dv.getUint16(off, true), id = dv.getUint16(off + 2, true);
      if (type === 0x0003) out[id] = dv.getUint32(off + 8, true);
      else if (type === 0x0040) {
        const ms = (dv.getUint32(off + 12, true) * 4294967296 + dv.getUint32(off + 8, true)) / 10000 - 11644473600000;
        if (ms > 0 && ms < 32503680000000) out[id] = ms;
      }
    }
    return out;
  }

  // ANSI code page of a Windows locale id (primary language).
  static lcidCodepage(lcid) {
    if (!lcid) return 0;
    const exact = { 2052: 936, 4100: 936, 1028: 950, 3076: 950, 5124: 950 };
    if (exact[lcid]) return exact[lcid];
    const byLang = {
      0x19: 1251, 0x22: 1251, 0x23: 1251, 0x02: 1251, 0x2f: 1251, 0x1a: 1250, 0x05: 1250, 0x15: 1250,
      0x0e: 1250, 0x1b: 1250, 0x24: 1250, 0x18: 1250, 0x1c: 1250, 0x08: 1253, 0x1f: 1254, 0x0d: 1255,
      0x01: 1256, 0x29: 1256, 0x20: 1256, 0x25: 1257, 0x26: 1257, 0x27: 1257, 0x2a: 1258, 0x1e: 874,
      0x11: 932, 0x12: 949,
    };
    return byLang[lcid & 0x3ff] || 1252;
  }

  // Windows code page → TextDecoder (windows-1252 when unknown).
  static decoderFor(cp) {
    const map = { 874: 'windows-874', 932: 'shift_jis', 936: 'gbk', 949: 'euc-kr', 950: 'big5', 1200: 'utf-16le',
      20127: 'windows-1252', 28591: 'iso-8859-1', 28592: 'iso-8859-2', 28595: 'iso-8859-5', 50220: 'iso-2022-jp',
      51932: 'euc-jp', 65001: 'utf-8' };
    const label = map[cp] || (cp >= 1250 && cp <= 1258 ? 'windows-' + cp : 'windows-1252');
    try { return new TextDecoder(label); } catch (_) { return new TextDecoder('windows-1252'); }
  }

  // MS-OXRTFCP: decompress PidTagRtfCompressed. Returns the RTF as a
  // latin-1 string, or '' when the stream isn't valid.
  static decompressRtf(bytes) {
    if (!bytes || bytes.length < 16) return '';
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const compSize = dv.getUint32(0, true), rawSize = dv.getUint32(4, true), type = dv.getUint32(8, true);
    const end = Math.min(bytes.length, compSize + 4);
    const cap = Math.min(rawSize, 32 * 1024 * 1024);
    if (type === 0x414C454D) return LoupeBytesLatin1(bytes.subarray(16, 16 + cap));   // "MELA": stored
    if (type !== 0x75465A4C) return '';                                                 // "LZFu"
    const dict = new Uint8Array(4096);
    const pre = MsgRenderer._RTF_PREBUF;
    for (let i = 0; i < pre.length; i++) dict[i] = pre.charCodeAt(i);
    let w = pre.length;
    const out = new Uint8Array(cap);
    let n = 0, pos = 16;
    while (pos < end && n < cap) {
      const control = bytes[pos++];
      for (let bit = 0; bit < 8 && pos < end && n < cap; bit++) {
        if (!(control & (1 << bit))) {
          const b = bytes[pos++];
          out[n++] = b; dict[w] = b; w = (w + 1) & 4095;
          continue;
        }
        if (pos + 1 >= end) { pos = end; break; }
        const ref = (bytes[pos] << 8) | bytes[pos + 1];
        pos += 2;
        let off = ref >> 4;
        const len = (ref & 15) + 2;
        if (off === w) { pos = end; break; }     // end marker
        for (let k = 0; k < len && n < cap; k++) {
          const b = dict[off]; off = (off + 1) & 4095;
          out[n++] = b; dict[w] = b; w = (w + 1) & 4095;
        }
      }
    }
    return LoupeBytesLatin1(out.subarray(0, n));
  }

  // MS-OXRTFEX: the HTML encapsulated in an RTF body (\fromhtml1), or the
  // plain text of a \fromtext / ordinary RTF body. Returns { html, text }.
  static rtfBody(rtf) {
    const fromHtml = /\\fromhtml1/.test(rtf.slice(0, 4096));
    const cpM = rtf.slice(0, 4096).match(/\\ansicpg(\d+)/);
    const dec = MsgRenderer.decoderFor(cpM ? Number(cpM[1]) : 1252);
    const SKIP = /^(fonttbl|colortbl|stylesheet|info|pict|object|themedata|colorschememapping|latentstyles|datastore|xmlnstbl|listtable|listoverridetable|rsidtbl|generator|mmathPr|header|footer)$/;
    let out = '';
    let pend = [];                               // pending \'hh bytes
    const flush = () => { if (pend.length) { out += dec.decode(Uint8Array.from(pend)); pend = []; } };
    const emit = (str) => { flush(); out += str; };
    // Group stack entries: { skip, html, htmlrtf, uc }
    const stack = [];
    let st = { skip: false, html: false, htmlrtf: false, uc: 1 };
    let ucSkip = 0;
    const visible = () => !st.skip && (fromHtml ? (st.html || !st.htmlrtf) : true);
    let i = 0;
    const L = rtf.length;
    while (i < L && out.length < 16 * 1024 * 1024) {
      const c = rtf[i];
      if (c === '{') { flush(); stack.push(st); st = Object.assign({}, st); st.first = true; i++; continue; }
      if (c === '}') { flush(); st = stack.pop() || st; i++; continue; }
      if (c === '\r' || c === '\n') { i++; continue; }
      if (c !== '\\') {
        if (ucSkip > 0) { ucSkip--; i++; continue; }
        if (visible()) emit(c);
        st.first = false; i++; continue;
      }
      // Control symbol or word
      const nx = rtf[i + 1];
      if (nx === '\\' || nx === '{' || nx === '}') { if (visible()) emit(nx); i += 2; continue; }
      if (nx === '\'') {
        const b = parseInt(rtf.substr(i + 2, 2), 16);
        if (ucSkip > 0) ucSkip--;
        else if (visible() && !Number.isNaN(b)) pend.push(b);
        i += 4; continue;
      }
      if (nx === '*') { st.star = true; i += 2; continue; }
      if (nx === '~') { if (visible()) emit('\u00a0'); i += 2; continue; }
      if (nx === '-' || nx === '_') { i += 2; continue; }
      const m = /^([a-zA-Z]{1,32})(-?\d{1,10})? ?/.exec(rtf.slice(i + 1, i + 46));
      if (!m) { i += 2; continue; }
      i += 1 + m[0].length;
      const word = m[1], arg = m[2] !== undefined ? Number(m[2]) : null;
      const first = st.first; st.first = false;
      if (first && (SKIP.test(word) || (st.star && word !== 'htmltag'))) { st.skip = true; continue; }
      if (word === 'htmltag') { st.html = true; st.star = false; continue; }
      if (word === 'htmlrtf') { st.htmlrtf = arg !== 0; continue; }
      if (word === 'uc') { st.uc = arg === null ? 1 : arg; continue; }
      if (word === 'u' && arg !== null) {
        if (visible()) emit(String.fromCharCode(arg < 0 ? arg + 65536 : arg));
        ucSkip = st.uc; continue;
      }
      if (!visible()) continue;
      if (word === 'par' || word === 'line') emit(fromHtml && st.html ? '\r\n' : '\n');
      else if (word === 'tab') emit('\t');
      else if (word === 'emdash') emit('\u2014');
      else if (word === 'endash') emit('\u2013');
      else if (word === 'lquote' || word === 'rquote') emit('\'');
      else if (word === 'ldblquote' || word === 'rdblquote') emit('"');
    }
    flush();
    out = out.replace(/\u0000/g, '');
    return fromHtml ? { html: out, text: '' } : { html: '', text: out.trim() };
  }

  // A synthetic RFC 5322 message: the transport headers (minus their
  // original MIME structure) or headers built from MAPI properties, then
  // the plain and HTML bodies as multipart/alternative.
  _asEml(msg) {
    let head = (msg.headers || '').replace(/\r?\n/g, '\r\n').trim();
    if (head) {
      const unfolded = head.replace(/\r\n[ \t]+/g, ' ');
      head = unfolded.split('\r\n')
        .filter(l => !/^(content-type|content-transfer-encoding|mime-version):/i.test(l)).join('\r\n');
    } else {
      const h = [];
      if (msg.from) h.push('From: ' + msg.from);
      if (msg.to) h.push('To: ' + msg.to);
      if (msg.cc) h.push('Cc: ' + msg.cc);
      if (msg.subject) h.push('Subject: ' + msg.subject);
      if (msg.date) h.push('Date: ' + msg.date);
      head = h.join('\r\n');
    }
    const B = 'loupe-msg-boundary';
    let body = `MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary="${B}"\r\n\r\n`;
    if (msg.body) body += `--${B}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n${msg.body}\r\n`;
    if (msg.bodyHtml) body += `--${B}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n${msg.bodyHtml}\r\n`;
    body += `--${B}--\r\n`;
    return head + '\r\n' + body;
  }

  _u16(data) { if (!data || !data.length) return ''; try { return new TextDecoder('utf-16le').decode(data).replace(/\0/g, ''); } catch (e) { return ''; } }

  _openAttachment(att, wrap) {
    if (!att.data) return;
    const file = new File([att.data], att.name || 'attachment', { type: 'application/octet-stream' });
    wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
  }

  _downloadAttachment(att) {
    if (!att.data) return;
    window.FileDownload.downloadBytes(
      att.data,
      att.name || 'attachment',
      'application/octet-stream',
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

  _fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(1) + ' MB';
  }

  _sanitize(html, container) {
    // Sanitize HTML: strip scripts, event handlers, dangerous elements.
    //
    // NOTE: <a href> is deliberately *not* passed through as a live link.
    // Loupe is a forensic viewer — an analyst clicking a phishing URL in a
    // sample they are triaging would be a real-world safety problem. Anchors
    // are rewritten to inert <span class="eml-link-inert" title="<url>"> so
    // the visible text and the underlying href stay inspectable but nothing
    // navigates. Mirrors the policy in eml-renderer.js::_sanitize().
    const OK = new Set(['p', 'br', 'b', 'strong', 'i', 'em', 'u', 's', 'span', 'div', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tr', 'th', 'td', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote', 'pre', 'code', 'hr', 'font', 'center', 'sub', 'sup', 'abbr', 'cite', 'q', 'mark']);
    const ATTR = new Set(['style', 'color', 'size', 'face', 'align', 'colspan', 'rowspan']);
    const walk = (node, target) => {
      for (const c of Array.from(node.childNodes)) {
        if (c.nodeType === 3) { target.appendChild(document.createTextNode(c.textContent)); continue; }
        if (c.nodeType !== 1) continue;
        const tag = c.tagName.toLowerCase();
        if (['script', 'style', 'meta', 'link', 'object', 'iframe', 'embed', 'svg', 'math'].includes(tag)) continue;

        // ── Anchor → inert span ─────────────────────────────────────────
        // Rewrite every <a> as <span class="eml-link-inert"> so analysts
        // see the link text (and can hover to see the real href via the
        // title attribute) but a click cannot navigate anywhere.
        if (tag === 'a') {
          const span = document.createElement('span');
          span.className = 'eml-link-inert';
          const hrefAttr = c.getAttribute('href');
          if (hrefAttr) span.title = hrefAttr;
          walk(c, span);
          target.appendChild(span);
          continue;
        }

        if (!OK.has(tag)) { walk(c, target); continue; }
        const el = document.createElement(tag);
        for (const a of Array.from(c.attributes)) {
          const n = a.name.toLowerCase(); if (!ATTR.has(n)) continue;
          if (n === 'style') {
            // Comprehensive CSS XSS sanitization
            // (`url(…)` only up to the last `)`: one after it has none to reach,
            // and would scan the rest of the value.)
            const preStyle = a.value
              .replace(/expression\s*\(/gi, '')
              .replace(/javascript\s*:/gi, '')
              .replace(/vbscript\s*:/gi, '')
              .replace(/-moz-binding\s*:/gi, '')
              .replace(/behavior\s*:/gi, '');
            const rp = preStyle.lastIndexOf(')') + 1;
            const cleanStyle = (preStyle.slice(0, rp).replace(/url\s*\([^)]*\)/gi, '') + preStyle.slice(rp))  // Remove all url() to prevent data: exploits
              .replace(/\\[0-9a-f]{1,6}/gi, ''); // Remove unicode escapes that could spell javascript
            el.setAttribute(n, cleanStyle);
          }
          else el.setAttribute(n, a.value);
        }
        walk(c, el); target.appendChild(el);
      }
    };
    const doc = new DOMParser().parseFromString(html, 'text/html');
    if (doc.body) walk(doc.body, container);
  }

  async analyzeForSecurity(buffer) {
    let f = { risk: 'low', hasMacros: false, macroSize: 0, macroHash: '', autoExec: [], modules: [], externalRefs: [], metadata: {} };
    let msg, cfb;
    try { cfb = new OleCfbParser(buffer).parse(); msg = this._extract(cfb); }
    catch (e) {
      // Not a readable .msg: its headers, body and attachments were not
      // analysed.
      OleCfbParser.noteDamage(f, null, e, null, 'the Outlook message (OLE)');
      return f;
    }
    // Header, authentication, spoofing and body checks: the same as .eml.
    const eml = this._asEml(msg);
    if (typeof EmlRenderer !== 'undefined') {
      try { f = await new EmlRenderer().analyzeForSecurity(new TextEncoder().encode(eml).buffer); }
      catch (e) { /* keep the empty findings; attachment checks below still run */ }
    }
    f.metadata = Object.assign(f.metadata || {}, { title: msg.subject, creator: msg.from, created: msg.date });
    if (msg.attachments.length) f.metadata.attachments = msg.attachments.map(a => ({ name: a.name, size: a.size }));
    if (typeof EmlRenderer !== 'undefined') f._innerFiles = EmlRenderer.innerFiles(msg.attachments, a => a.name);
    for (const a of msg.attachments) {
      if (/\.(exe|bat|cmd|vbs|js|ps1|hta|scr|msi|dll|com|jar|lnk|iso|img|vhdx?|one|wsf|cpl)$/i.test(a.name)) {
        escalateRisk(f, 'high');
        pushIOC(f, { type: IOC.ATTACHMENT, url: a.name, severity: 'high', bucket: 'externalRefs' });
      } else if (/\.(docm|xlsm|pptm|doc|xls|ppt|docx|xlsx|pptx|rtf|pdf|zip|rar|7z|html?)$/i.test(a.name)) {
        if (f.risk === 'low') escalateRisk(f, 'medium');
        pushIOC(f, { type: IOC.ATTACHMENT, url: a.name, severity: 'medium', bucket: 'externalRefs' });
      }
    }
    // YARA reads the headers and bodies as UTF-8 text after the raw file
    // (in the compound file they're UTF-16 or code-page text).
    const aug = ContainerYara.buffer(buffer, [eml]);
    if (aug) f.augmentedBuffer = aug;
    // Streams the file cuts short: part of a body or an attachment is lost.
    OleCfbParser.noteDamage(f, null, null, cfb, 'the Outlook message (OLE)');
    return f;
  }
}

// MS-OXRTFCP preset dictionary (207 bytes).
MsgRenderer._RTF_PREBUF = '{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern ' +
  '\\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par ' +
  '\\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx';

function LoupeBytesLatin1(u8) {
  if (typeof LoupeBytes !== 'undefined') return LoupeBytes.toLatin1(u8);
  let s = '';
  for (let i = 0; i < u8.length; i += 4096) s += String.fromCharCode.apply(null, u8.subarray(i, i + 4096));
  return s;
}
