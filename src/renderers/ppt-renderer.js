'use strict';
// ════════════════════════════════════════════════════════════════════════════
// ppt-renderer.js — Legacy PowerPoint (.ppt) text extraction via OLE/CFB
// Depends on: ole-cfb-parser.js, ole-objects.js, vba-utils.js, constants.js (IOC)
// ════════════════════════════════════════════════════════════════════════════
class PptBinaryRenderer {

  // Record types for text extraction
  static RT_TextCharsAtom = 0x0FA0; // UTF-16 LE text
  static RT_TextBytesAtom = 0x0FA8; // ASCII/Latin-1 text
  static RT_SlideListWithText = 0x0FF0;
  static RT_SlidePersistAtom = 0x03F3;
  static RT_HeadersFootersContainer = 0x0FD9;
  static RT_CString = 0x0FBA;
  static RT_Document = 0x03E8;
  static RT_Slide = 0x03EE;
  static RT_MainMaster = 0x03F8;

  render(buffer) {
    const wrap = document.createElement('div'); wrap.className = 'doc-text-view';
    const banner = document.createElement('div'); banner.className = 'doc-extraction-banner';
    banner.innerHTML = '<strong>Text Extraction Mode</strong> — .ppt (PowerPoint 97-2003) binary: ' +
      'content shown as plain text only; formatting, images and slide layouts are not rendered.';
    wrap.appendChild(banner);

    let slides = [];
    this._textCut = null;
    try {
      const cfb = new OleCfbParser(buffer).parse();
      const sec = OleObjects.renderSection(this._ole, wrap);
      if (sec) wrap.appendChild(sec);
      slides = this._extract(cfb);
      if (PptBinaryRenderer._encrypted(cfb)) this._textCut = null;
    } catch (e) {
      const b = document.createElement('div'); b.className = 'error-box';
      const h = document.createElement('h3'); h.textContent = 'Failed to parse .ppt';
      b.appendChild(h);
      const p = document.createElement('p'); p.textContent = e.message;
      b.appendChild(p); wrap.appendChild(b); return wrap;
    }

    // A record that runs past the end of its stream: the text after it
    // was not read.
    const cut = this._textCut;
    const cutNote = () => {
      const p = document.createElement('p'); p.className = 'zip-warning zip-warning-info';
      p.textContent = `⚠ The text stops at byte ${cut.at.toLocaleString('en-US')} of its stream: the record there claims ${cut.len.toLocaleString('en-US')} bytes, past the end of the stream (byte ${cut.end.toLocaleString('en-US')}). The text after it was not read.`;
      return p;
    };

    if (!slides.length) {
      const p = document.createElement('p'); p.style.cssText = 'color:#888;padding:20px;text-align:center';
      p.textContent = 'No text content could be extracted from this presentation.';
      wrap.appendChild(p);
      if (cut) wrap.appendChild(cutNote());
      return wrap;
    }

    // Slide counter
    const counter = document.createElement('div'); counter.className = 'pptx-slide-counter';
    counter.textContent = `${slides.length} slide${slides.length !== 1 ? 's' : ''} (text extracted)`;
    wrap.appendChild(counter);

    // Render each slide's text, up to MAX_TEXT_LINES_SMALL text blocks (a
    // stream of nine-byte text records would otherwise be millions of
    // elements); the rest are counted.
    let left = RENDER_LIMITS.MAX_TEXT_LINES_SMALL;
    let notShown = 0;
    for (let i = 0; i < slides.length; i++) {
      const texts = slides[i];
      if (left <= 0) { notShown += texts.length; continue; }
      const slideDiv = document.createElement('div'); slideDiv.className = 'ppt-slide-text';
      const header = document.createElement('div'); header.className = 'ppt-slide-header';
      header.textContent = `Slide ${i + 1}`;
      slideDiv.appendChild(header);

      const content = document.createElement('div'); content.className = 'ppt-slide-content';
      if (texts.length) {
        for (const t of texts) {
          if (left <= 0) { notShown++; continue; }
          left--;
          const p = document.createElement('p'); p.style.cssText = 'margin:2px 0;';
          p.textContent = t; content.appendChild(p);
        }
      } else {
        left--;
        const p = document.createElement('p'); p.style.cssText = 'color:#888;font-style:italic';
        p.textContent = '(no text on this slide)'; content.appendChild(p);
      }
      slideDiv.appendChild(content);
      wrap.appendChild(slideDiv);
    }
    if (notShown) {
      const more = document.createElement('p'); more.style.cssText = 'color:#888;font-style:italic';
      more.textContent = `… ${notShown.toLocaleString('en-US')} more text blocks not shown (the view shows ${RENDER_LIMITS.MAX_TEXT_LINES_SMALL.toLocaleString('en-US')})`;
      wrap.appendChild(more);
    }
    if (cut) wrap.appendChild(cutNote());

    return wrap;
  }

  analyzeForSecurity(buffer) {
    const f = {
      risk: 'low', hasMacros: false, macroSize: 0, macroHash: '',
      autoExec: [], modules: [], externalRefs: [], metadata: {},
      signatureMatches: []
    };

    try {
      const cfb = new OleCfbParser(buffer).parse();

      // Check for VBA macros
      const vbaDir = cfb.streams.get('_vba_project_cur/vba/dir') || cfb.streams.get('vba/dir');
      const vbaProj = cfb.streams.get('_vba_project_cur/vbaproject.bin') || cfb.streams.get('vba/vbaproject.bin');
      if (vbaDir || vbaProj) {
        f.hasMacros = true; escalateRisk(f, 'medium');
      }

      // Try to extract VBA modules
      for (const [name, data] of cfb.streams.entries()) {
        if (/vba/i.test(name) && !name.endsWith('/')) {
          f.macroSize += data.length;
          if (!f.hasMacros) { f.hasMacros = true; escalateRisk(f, 'medium'); }
        }
      }

      // Parse VBA if we can find the project
      if (f.hasMacros) {
        // Try to get raw VBA binary for download
        const rawEntries = [];
        for (const [name, data] of cfb.streams.entries()) {
          if (/vba/i.test(name)) rawEntries.push({ name, data });
        }
        if (rawEntries.length) {
          // Concatenate all VBA-related streams
          let totalSize = 0;
          for (const e of rawEntries) totalSize += e.data.length;
          f.macroSize = totalSize;
        }
        analyzeVba(f, cfb);
      }

      // PowerPoint 97-2003 keeps its VBA project and every embedded OLE
      // object as ExOleObjStg records (usually zlib) inside the
      // PowerPoint Document stream, not as CFB storages.
      const objs = [];
      const pptDoc = cfb.streams.get('powerpoint document');
      const stg = {};
      for (const s of OleObjects.pptStorages(pptDoc, stg, Date.now() + PARSER_LIMITS.PPT_WALK_MS)) {
        let sub;
        try { sub = new OleCfbParser(s.data).parse(); }
        catch (e) { continue; } // loupe-allow:silent-catch — damaged storage; the rest still scan
        if ([...sub.streams.keys()].some(n => /(^|\/)vba\/dir$/.test(n))) {
          if (!f.modules.length) {
            f.hasMacros = true; escalateRisk(f, 'medium');
            f.macroSize = s.data.length; f.rawBin = s.data;
            analyzeVba(f, sub);
          }
          continue;
        }
        for (const o of OleObjects.fromCfbBytes(s.data, `ExOleObjStg@0x${s.offset.toString(16)}`)) {
          o.index = objs.length; objs.push(o);
        }
      }
      this._ole = objs;
      // An encrypted presentation's records are not plain records: a
      // length past the stream there is not damage (what an encrypted
      // file holds is said elsewhere).
      if (PptBinaryRenderer._encrypted(cfb)) stg.cut = null;
      PptBinaryRenderer._noteStorages(f, stg);
      const pieces = OleObjects.apply(f, objs);
      const aug = ContainerYara.buffer(buffer, f.modules.map(m => m.source).concat(pieces));
      if (aug) f.augmentedBuffer = aug;

      // Metadata from DocumentSummaryInfo / SummaryInfo streams
      const summaryInfo = cfb.streams.get('\x05summaryinformation') || cfb.streams.get('summaryinformation');
      if (summaryInfo) {
        try {
          f.metadata = Object.assign(this._parseSummaryInfo(summaryInfo), f.metadata);
        } catch (e) { } // loupe-allow:silent-catch — metadata only
      }
      OleCfbParser.noteDamage(f, buffer, null, cfb);

    } catch (e) {
      // The presentation could not be read: its macros and objects were
      // not analysed. A VBA project is carved from the bytes instead.
      OleCfbParser.noteDamage(f, buffer, e);
      if (f.modules.length) {
        const aug = ContainerYara.buffer(buffer, f.modules.map(m => m.source));
        if (aug) f.augmentedBuffer = aug;
      }
    }

    // Pattern detection is handled entirely by YARA (auto-scan on file load)
    return f;
  }

  // Whether the presentation is encrypted ([MS-PPT] 2.3.2: the Current
  // User stream's CurrentUserAtom says so in its headerToken, 0xF3D1C4DF;
  // an EncryptedSummary stream goes with it).
  static _encrypted(cfb) {
    if (cfb.streams.has('encryptedsummary')) return true;
    const cu = cfb.streams.get('current user');
    return !!cu && cu.length >= 16 && ((cu[12] | (cu[13] << 8) | (cu[14] << 16) | (cu[15] << 24)) >>> 0) === 0xF3D1C4DF;
  }

  // What the walk over the PowerPoint Document stream did not read
  // (OleObjects.pptStorages): a record that runs past the end of the
  // stream (the records after it, text and objects, are not read), and
  // compound files among the embedded objects (where the VBA project is
  // kept too): larger than the cap for one, that start as one and do not
  // inflate, past MAX_OBJECTS, or past the walk's clock (PPT_WALK_MS).
  // The first is info: the walk reads records one after another, which is
  // not how PowerPoint finds them, and ordinary presentations (unused
  // space after an edit, an atom marked as a container) lead it astray;
  // a zlib stream it would have missed is still inflated by the
  // encoded-content scan. The rest are medium: what was not read can
  // carry macros.
  static _noteStorages(f, r) {
    const n = (x) => x.toLocaleString('en-US');
    if (r.cut) {
      analysisIncomplete(f, 'the presentation was read only in part: a record runs past the end of its PowerPoint Document stream',
        `the record at byte ${n(r.cut.at)} claims ${n(r.cut.len)} bytes and the stream ends at byte ${n(r.cut.end)}; the records after it were not read`, 'info');
    }
    const mib = OleObjects.MAX_EMBEDDING_BYTES / (1024 * 1024);
    const was = (k, one, many) => (k === 1 ? one : many);
    const why = [];
    if (r.over) why.push(`${n(r.over)} ${was(r.over, 'is', 'are')} larger than ${mib} MiB, the cap for one object`);
    if (r.failed) why.push(`${n(r.failed)} ${was(r.failed, 'starts', 'start')} as a compound file and then ${was(r.failed, 'does', 'do')} not inflate`);
    if (r.notRead) why.push(`${n(r.notRead)} more ${was(r.notRead, 'was', 'were')} not read (up to ${OleObjects.MAX_OBJECTS} are read)`);
    if (r.stopped) {
      why.push(`the walk over them stopped after ${n(PARSER_LIMITS.PPT_WALK_MS / 1000)} s, at byte ${n(r.stopped.at)} of the ${n(r.stopped.end)}-byte stream; the records after it were not read`);
    }
    if (why.length) analysisIncomplete(f, 'embedded objects of the presentation were not read', why.join('; '), 'medium');
  }

  // ── Text extraction from PowerPoint binary ──────────────────────────────────

  _extract(cfb) {
    // Get the PowerPoint Document stream
    const pptDoc = cfb.streams.get('powerpoint document') || cfb.streams.get('powerpoint_document');
    if (!pptDoc) return this._extractFallback(cfb);

    const slides = [];
    let currentSlideTexts = [];
    const buf = pptDoc;
    let pos = 0;

    while (pos + 8 <= buf.length) {
      const recVer = buf[pos] & 0x0F;
      const _recInst = ((buf[pos] >> 4) | (buf[pos + 1] << 4)) & 0xFFF;
      const recType = buf[pos + 2] | (buf[pos + 3] << 8);
      const recLen = PptBinaryRenderer._recLen(buf, pos);

      // A record that runs past the stream: the text after it is not
      // read, and the view says so (`_textCut`).
      if (recLen > buf.length - pos - 8) { this._textCut = { at: pos, len: recLen, end: buf.length }; break; }

      // Container records — recurse into header
      const isContainer = (recVer === 0x0F);

      if (recType === PptBinaryRenderer.RT_SlidePersistAtom) {
        // New slide boundary — save current and start new
        if (currentSlideTexts.length) slides.push(currentSlideTexts);
        currentSlideTexts = [];
        pos += 8 + recLen;
        continue;
      }

      if (recType === PptBinaryRenderer.RT_TextCharsAtom && !isContainer) {
        // UTF-16 LE text
        try {
          const textBuf = buf.slice(pos + 8, pos + 8 + recLen);
          const text = this._decodeUTF16(textBuf);
          if (text.trim()) currentSlideTexts.push(text.trim());
        } catch (e) { }
        pos += 8 + recLen;
        continue;
      }

      if (recType === PptBinaryRenderer.RT_TextBytesAtom && !isContainer) {
        // ASCII/Latin-1 text
        try {
          let text = '';
          for (let i = 0; i < recLen; i++) {
            text += String.fromCharCode(buf[pos + 8 + i]);
          }
          if (text.trim()) currentSlideTexts.push(text.trim());
        } catch (e) { }
        pos += 8 + recLen;
        continue;
      }

      if (recType === PptBinaryRenderer.RT_CString && !isContainer) {
        // Unicode string (used in headers/footers)
        try {
          const textBuf = buf.slice(pos + 8, pos + 8 + recLen);
          const text = this._decodeUTF16(textBuf);
          if (text.trim() && text.trim().length > 1) currentSlideTexts.push(text.trim());
        } catch (e) { }
        pos += 8 + recLen;
        continue;
      }

      if (isContainer) {
        // Recurse into container — just skip the 8-byte header
        pos += 8;
      } else {
        pos += 8 + recLen;
      }
    }

    // Push last slide
    if (currentSlideTexts.length) slides.push(currentSlideTexts);

    // If we got no slide boundaries but have text, make it one "slide"
    if (slides.length === 0 && currentSlideTexts.length) {
      slides.push(currentSlideTexts);
    }

    return slides;
  }

  _extractFallback(cfb) {
    // Fallback: try to extract any visible text from all streams
    const texts = [];
    for (const [name, data] of cfb.streams.entries()) {
      if (/powerpoint|current.*user/i.test(name)) {
        const extracted = this._extractTextFromStream(data);
        if (extracted.length) texts.push(...extracted);
      }
    }
    return texts.length ? [texts] : [];
  }

  _extractTextFromStream(buf) {
    const texts = [];
    let pos = 0;
    while (pos + 8 <= buf.length) {
      const recType = buf[pos + 2] | (buf[pos + 3] << 8);
      const recLen = PptBinaryRenderer._recLen(buf, pos);
      const recVer = buf[pos] & 0x0F;
      if (recLen > buf.length - pos - 8) { this._textCut = { at: pos, len: recLen, end: buf.length }; break; }
      const isContainer = (recVer === 0x0F);

      if (recType === PptBinaryRenderer.RT_TextCharsAtom && !isContainer) {
        try {
          const text = this._decodeUTF16(buf.slice(pos + 8, pos + 8 + recLen));
          if (text.trim()) texts.push(text.trim());
        } catch (e) { }
      } else if (recType === PptBinaryRenderer.RT_TextBytesAtom && !isContainer) {
        try {
          let text = '';
          for (let i = 0; i < recLen; i++) text += String.fromCharCode(buf[pos + 8 + i]);
          if (text.trim()) texts.push(text.trim());
        } catch (e) { }
      }

      if (isContainer) pos += 8;
      else pos += 8 + recLen;
    }
    return texts;
  }

  // A record's length: an unsigned 32-bit number. (Read with `|` it is
  // signed, and a length of 0x80000000 or more would move the walk back.)
  // Every step of a walk moves on by the 8-byte header at least, so a walk
  // ends after at most a stream's length / 8 records.
  static _recLen(buf, pos) {
    return (buf[pos + 4] | (buf[pos + 5] << 8) | (buf[pos + 6] << 16) | (buf[pos + 7] << 24)) >>> 0;
  }

  _decodeUTF16(buf) {
    let text = '';
    for (let i = 0; i + 1 < buf.length; i += 2) {
      const code = buf[i] | (buf[i + 1] << 8);
      if (code === 0) break;
      if (code === 0x0D) text += '\n';
      else text += String.fromCharCode(code);
    }
    return text;
  }

  _parseSummaryInfo(data) {
    // Basic SummaryInformation parser — extracts title, author, etc.
    const meta = {};
    try {
      // This is a simplified parser — full OLE property set parsing is complex
      const text = this._extractAsciiStrings(data);
      // Heuristic: first few readable strings are often title, subject, author
      if (text.length > 0) meta.title = text[0];
      if (text.length > 1) meta.creator = text[1];
      if (text.length > 2) meta.subject = text[2];
    } catch (e) { }
    return meta;
  }

  _extractAsciiStrings(data) {
    const strings = [];
    let current = '';
    for (let i = 0; i < data.length; i++) {
      const b = data[i];
      if (b >= 0x20 && b < 0x7F) {
        current += String.fromCharCode(b);
      } else {
        if (current.length >= 4) strings.push(current);
        current = '';
      }
    }
    if (current.length >= 4) strings.push(current);
    return strings.slice(0, 500); // Cap
  }
}
