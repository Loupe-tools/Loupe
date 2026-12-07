'use strict';
// ════════════════════════════════════════════════════════════════════════════
// rtf-renderer.js — RTF analysis: text extraction, embedded OLE objects,
//                   exploit pattern scanning
//
// Each `\objdata` destination is decoded the way Word reads it: hex digit
// pairs, with whitespace, junk characters, control words and nested groups
// ignored and `\binN` taken as raw bytes. The result is an OLE 1.0 object
// (MS-OLEDS 2.2): class name, link source, and native data, which is
// usually a compound file (Equation Editor, OLE2Link, Package, embedded
// Office document) or, for Package, an Ole10Native record holding a file.
// The class comes from the data, not the spoofable `\objclass` keyword.
//
// Classification and the object table live in ole-objects.js.
//
// Depends on: constants.js (IOC, pushIOC, escalateRisk), ole-objects.js,
//             container-yara.js
// ════════════════════════════════════════════════════════════════════════════
class RtfRenderer {

  // RTF control words that indicate embedded OLE objects
  static OLE_KEYWORDS = [
    { kw: '\\objdata', label: '\\objdata — embedded OLE data', sev: 'high' },
    { kw: '\\objocx', label: '\\objocx — ActiveX OLE control', sev: 'high' },
    { kw: '\\objemb', label: '\\objemb — embedded OLE object', sev: 'high' },
    { kw: '\\objautlink', label: '\\objautlink — auto-link OLE', sev: 'high' },
    { kw: '\\objhtml', label: '\\objhtml — HTML OLE object', sev: 'medium' },
    { kw: '\\objlink', label: '\\objlink — linked OLE object', sev: 'medium' },
    { kw: '\\objupdate', label: '\\objupdate — auto-update OLE', sev: 'high' },
    { kw: '\\objclass', label: '\\objclass — OLE class specified', sev: 'medium' },
  ];

  static MAX_OBJECTS = 64;
  static MAX_OBJECT_BYTES = 32 * 1024 * 1024;

  render(buffer, fileName) {
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);
    const text = this._text(bytes);
    const wrap = document.createElement('div'); wrap.className = 'rtf-view';

    // Banner
    const banner = document.createElement('div'); banner.className = 'doc-extraction-banner';
    banner.innerHTML = '<strong>RTF Analysis Mode</strong> — text extracted from Rich Text Format.';
    wrap.appendChild(banner);

    // Extract readable text
    const readable = this._extractText(text);

    // Embedded objects
    const objects = this._objects(text);
    const oleFindings = this._findOleObjects(text);
    if (objects.length || oleFindings.length) {
      const oleDiv = document.createElement('div'); oleDiv.className = 'rtf-ole-section';
      const oleH = document.createElement('h3');
      oleH.textContent = objects.length
        ? `⚠ ${objects.length} Embedded Object${objects.length !== 1 ? 's' : ''}`
        : '⚠ OLE object keywords';
      oleH.style.cssText = 'color:var(--risk-high);margin:0 0 8px 0'; oleDiv.appendChild(oleH);
      if (objects.length) oleDiv.appendChild(OleObjects.renderTable(objects, wrap));
      const kw = document.createElement('div'); kw.className = 'rtf-ole-keywords';
      kw.textContent = 'Control words: ' + (oleFindings.map(o => o.kw).join('  ') || '—');
      oleDiv.appendChild(kw);
      wrap.appendChild(oleDiv);
    }

    // Extracted text display
    const lines = readable.split('\n');
    const info = document.createElement('div'); info.className = 'plaintext-info';
    info.textContent = `${lines.length} line${lines.length !== 1 ? 's' : ''} extracted  ·  ${this._fmtBytes(bytes.length)} raw  ·  RTF analysis view`;
    wrap.appendChild(info);

    const scr = document.createElement('div'); scr.className = 'plaintext-scroll';
    const table = document.createElement('table'); table.className = 'plaintext-table';
    const maxLines = RENDER_LIMITS.MAX_TEXT_LINES;
    const count = Math.min(lines.length, maxLines);
    for (let i = 0; i < count; i++) {
      const tr = document.createElement('tr');
      const tdNum = document.createElement('td'); tdNum.className = 'plaintext-ln'; tdNum.textContent = i + 1;
      const tdCode = document.createElement('td'); tdCode.className = 'plaintext-code'; tdCode.textContent = lines[i];
      tr.appendChild(tdNum); tr.appendChild(tdCode); table.appendChild(tr);
    }
    if (lines.length > maxLines) {
      const tr = document.createElement('tr'); const td = document.createElement('td');
      td.colSpan = 2; td.className = 'plaintext-truncated';
      td.textContent = `… truncated (${lines.length - maxLines} more lines)`;
      tr.appendChild(td); table.appendChild(tr);
    }
    scr.appendChild(table); wrap.appendChild(scr);

    // Raw RTF section (collapsed)
    const details = document.createElement('details'); details.className = 'rtf-raw-details';
    const summary = document.createElement('summary'); summary.textContent = 'Show Raw RTF Source';
    details.appendChild(summary);
    const rawPre = document.createElement('pre'); rawPre.className = 'rtf-raw-source';
    rawPre.textContent = text.length > 200000 ? text.slice(0, 200000) + '\n… truncated' : text;
    details.appendChild(rawPre); wrap.appendChild(details);

    return wrap;
  }

  analyzeForSecurity(buffer, fileName) {
    const f = {
      risk: 'low', hasMacros: false, macroSize: 0, macroHash: '',
      autoExec: [], modules: [], externalRefs: [], metadata: {},
      signatureMatches: []
    };

    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);
    const text = this._text(bytes);
    const tierOf = sev => (sev === 'critical' || sev === 'high') ? 'high' : (sev === 'medium' ? 'medium' : null);

    // OLE object detection
    const oleFindings = this._findOleObjects(text);
    for (const o of oleFindings) {
      pushIOC(f, { type: IOC.PATTERN, value: o.label, severity: o.sev, bucket: 'externalRefs' });
      escalateRisk(f, tierOf(o.sev));
    }

    // Decoded objects: real class, link sources, packaged files.
    const objects = this._objects(text);
    if (objects.length) {
      const pieces = OleObjects.apply(f, objects);
      const aug = ContainerYara.buffer(buffer, pieces);
      if (aug) f.augmentedBuffer = aug;
    }

    // \objclass keywords naming an exploit-prone class (the decoded class
    // above is authoritative; this catches objects whose data won't decode).
    const objclassRE = /\\objclass\s+([^}\s\\]+)/gi;
    for (const m of text.matchAll(objclassRE)) {
      const info = OleObjects.RISKY_CLASSES[m[1].toLowerCase()];
      if (!info) continue;
      pushIOC(f, { type: IOC.PATTERN, value: `\\objclass "${m[1]}" — ${info.family}`, severity: info.sev, bucket: 'externalRefs' });
      escalateRisk(f, info.sev === 'critical' ? 'high' : 'medium');
    }

    // Nested object depth counting
    const objCount = (text.match(/\{\\object\b/gi) || []).length;
    if (objCount > 2) {
      pushIOC(f, {
        type: IOC.PATTERN,
        value: `Multiple nested OLE objects detected (${objCount} objects) — possible parser-confusion evasion`,
        severity: 'high', bucket: 'externalRefs',
      });
      escalateRisk(f, 'high');
    }
    // Detect RTF-within-RTF (nested {\rtf1)
    const rtfHeads = (text.match(/\{\\rtf1\b/gi) || []).length;
    if (rtfHeads > 1) {
      pushIOC(f, {
        type: IOC.PATTERN,
        value: `Nested RTF document detected (${rtfHeads} \\rtf1 headers) — RTF-within-RTF evasion technique`,
        severity: 'high', bucket: 'externalRefs',
      });
      escalateRisk(f, 'high');
    }

    // Structural: hex obfuscation. Only escapes of printable ASCII count,
    // text that could have been written plainly (see hexEscapes).
    const hexObf = RtfRenderer.hexEscapes(text).obfuscating;
    if (hexObf > 500) {
      pushIOC(f, { type: IOC.PATTERN, value: `Heavy hex obfuscation — ${hexObf} ASCII characters written as \\'xx escapes`, severity: 'high', bucket: 'externalRefs' });
      escalateRisk(f, 'high');
    } else if (hexObf > 100) {
      pushIOC(f, { type: IOC.PATTERN, value: `Moderate hex encoding — ${hexObf} ASCII characters written as \\'xx escapes`, severity: 'medium', bucket: 'externalRefs' });
      escalateRisk(f, 'medium');
    }

    // Structural: external template references
    const templateMatch = text.slice(0, text.lastIndexOf('}') + 1).match(/\{\\[*]?\\template\s[^\}]+\}/g);
    if (templateMatch) {
      for (const t of templateMatch) {
        const url = t.replace(/\{\\[*]?\\template\s+/, '').replace(/\}$/, '').trim();
        if (url && /^https?:\/\//i.test(url)) {
          pushIOC(f, { type: IOC.URL, value: url, severity: 'high', bucket: 'externalRefs' });
          escalateRisk(f, 'high');
        }
      }
    }

    // Pattern detection is handled entirely by YARA (auto-scan on file load)

    // Extract metadata from RTF info group
    const infoMatch = text.slice(0, text.lastIndexOf('}') + 1).match(/\{\\info\b([\s\S]*?)\}/);
    if (infoMatch) {
      const info = infoMatch[1];
      const meta = {};
      const _kwRx = /\{\\(title|subject|author|operator|creatim|revtim)\s+([^}]*)\}/gi;
      let _kwM;
      const infoUpTo = info.slice(0, info.lastIndexOf('}') + 1);
      while ((_kwM = _kwRx.exec(infoUpTo)) !== null) {
        const k = _kwM[1].toLowerCase();
        if (!meta[k]) meta[k] = (_kwM[2] || '').trim();
      }
      Object.assign(f.metadata, {
        title: meta.title || '',
        subject: meta.subject || '',
        creator: meta.author || '',
        lastModifiedBy: meta.operator || '',
        created: meta.creatim || '',
        modified: meta.revtim || '',
      });
    }

    return f;
  }

  // Latin-1 view of the file, and the decoded objects, computed once per
  // instance (the dispatcher calls analyzeForSecurity then render).
  _text(bytes) {
    if (this._cachedBytes === bytes.buffer && this._cachedText !== undefined) return this._cachedText;
    this._cachedBytes = bytes.buffer;
    this._cachedText = new TextDecoder('latin1').decode(bytes);
    this._cachedObjects = undefined;
    return this._cachedText;
  }

  _objects(text) {
    if (this._cachedObjects && this._cachedObjectsText === text) return this._cachedObjects;
    this._cachedObjectsText = text;
    this._cachedObjects = OleObjects.fromRtf(RtfRenderer.parseObjects(text));
    return this._cachedObjects;
  }

  // ── \'xx escapes ───────────────────────────────────────────────────────────

  // Double-byte character sets (\fcharsetN) and code pages (\ansicpgN, \cpgN):
  // Shift-JIS, Hangul, Johab, GB2312 / GBK, Big5.
  static DBCS_CHARSETS = new Set([128, 129, 130, 134, 136]);
  static DBCS_CODEPAGES = new Set([932, 936, 949, 950, 1361]);

  // The `\'hh` escapes of an RTF, by what they carry, in one pass.
  //
  // A writer escapes a byte the code page needs: 0x80 and above in a
  // single-byte code page, both bytes of a double-byte character (whose
  // trail byte may fall in 0x40-0x7E, an ASCII letter's value), the
  // control bytes of a list's \leveltext, the ANSI fallback after a \uN.
  // None of these is obfuscation. An escape of printable ASCII (0x20-0x7E)
  // in the document's text hides what could have been written plainly:
  // that is `obfuscating`. A trail byte counts as one only when the
  // document declares no double-byte character set or code page (then
  // the escaped letter reads as a letter). Escapes inside an \objdata
  // destination are counted apart (`inObject`): the object rules read
  // that hex (decodeObjdata, OleObjects).
  static hexEscapes(text) {
    const len = text.length;
    const UC_STACK_MAX = 65536;
    const isAlpha = x => (x >= 65 && x <= 90) || (x >= 97 && x <= 122);
    const ucStack = [];
    let ucOverflow = 0;            // groups deeper than the stack keeps
    let uc = 1, fallback = 0;      // \ucN, and fallback bytes still to skip
    let depth = 0, objDepth = -1;  // inside \objdata while objDepth >= 0
    let lead = false;              // the last escape was a lead byte
    let dbcs = false;
    const r = { total: 0, high: 0, control: 0, ascii: 0, trailAscii: 0, fallback: 0, inObject: 0, dbcs: false, obfuscating: 0 };
    let i = 0;
    while (i < len) {
      const c = text.charCodeAt(i);
      if (c === 0x0D || c === 0x0A) { i++; continue; }  // ignored by readers
      if (c === 0x7B) {
        if (ucStack.length < UC_STACK_MAX) ucStack.push(uc); else ucOverflow++;
        depth++; i++; lead = false; fallback = 0; continue;
      }
      if (c === 0x7D) {
        if (ucOverflow > 0) ucOverflow--; else if (ucStack.length) uc = ucStack.pop();
        if (depth > 0) depth--;
        if (objDepth >= 0 && depth < objDepth) objDepth = -1;
        i++; lead = false; fallback = 0; continue;
      }
      if (c !== 0x5C) { if (fallback > 0) fallback--; lead = false; i++; continue; }
      const nx = text.charCodeAt(i + 1);
      if (nx === 0x27) {
        const h = RtfRenderer._hexNibble(text.charCodeAt(i + 2)), l = RtfRenderer._hexNibble(text.charCodeAt(i + 3));
        if (h < 0 || l < 0) { i += 2; lead = false; continue; }
        i += 4;
        const b = (h << 4) | l;
        let trail = false;
        if (lead) { trail = true; lead = false; } else if (b >= 0x81) lead = true;
        r.total++;
        if (objDepth >= 0) r.inObject++;
        else if (fallback > 0) { fallback--; r.fallback++; }
        else if (b >= 0x80) r.high++;
        else if (b < 0x20 || b === 0x7F) r.control++;
        else if (trail) r.trailAscii++;
        else r.ascii++;
        continue;
      }
      lead = false;
      if (!isAlpha(nx)) { if (fallback > 0) fallback--; i += 2; continue; }  // control symbol
      // Control word: letters, an optional signed number, one optional space.
      let j = i + 1;
      while (j < len && j - i <= 32 && isAlpha(text.charCodeAt(j))) j++;
      const w0 = i + 1, w1 = j;
      let neg = false, arg = -1;
      if (text.charCodeAt(j) === 0x2D) { neg = true; j++; }
      const d0 = j;
      while (j < len && j - d0 < 10 && text.charCodeAt(j) >= 48 && text.charCodeAt(j) <= 57) j++;
      if (j > d0) arg = parseInt(text.slice(d0, j), 10);
      else if (neg) j--;
      if (text.charCodeAt(j) === 0x20) j++;
      i = j;
      fallback = 0;
      const wl = w1 - w0;
      if (wl > 9) continue;
      const word = text.slice(w0, w1);
      if (word === 'u' && arg >= 0) fallback = uc;
      else if (word === 'uc' && arg >= 0) uc = Math.min(arg, 4);   // writers use 0-2
      else if (word === 'objdata') { if (objDepth < 0) objDepth = depth; }
      else if (word === 'bin' && arg > 0 && !neg) i += arg;  // raw bytes
      else if (word === 'fcharset') { if (RtfRenderer.DBCS_CHARSETS.has(arg)) dbcs = true; }
      else if (word === 'ansicpg' || word === 'cpg') { if (RtfRenderer.DBCS_CODEPAGES.has(arg)) dbcs = true; }
    }
    r.dbcs = dbcs;
    r.obfuscating = r.ascii + (dbcs ? 0 : r.trailAscii);
    return r;
  }

  static _hexNibble(c) {
    if (c >= 48 && c <= 57) return c - 48;
    const x = c | 32;
    return (x >= 97 && x <= 102) ? x - 87 : -1;
  }

  // ── \objdata decoding ───────────────────────────────────────────────────────

  // Every `\objdata` destination: its decoded bytes, the enclosing
  // `{\object` group's control words, and signs of hex obfuscation.
  static parseObjects(text) {
    const out = [];
    const objStarts = [];
    const reObj = /\{\\object(?![a-zA-Z])/g;
    let m;
    while ((m = reObj.exec(text)) !== null) objStarts.push(m.index);
    const reData = /\\objdata(?![a-zA-Z])/g;
    let budget = RtfRenderer.MAX_OBJECT_BYTES * 2;
    while ((m = reData.exec(text)) !== null && out.length < RtfRenderer.MAX_OBJECTS && budget > 0) {
      const dec = RtfRenderer.decodeObjdata(text, m.index + m[0].length, Math.min(budget, RtfRenderer.MAX_OBJECT_BYTES));
      budget -= dec.bytes.length;
      // Header control words between `{\object` and `\objdata`.
      let head = '';
      let lo = 0, hi = objStarts.length - 1, start = -1;
      while (lo <= hi) { const mid = (lo + hi) >> 1; if (objStarts[mid] < m.index) { start = objStarts[mid]; lo = mid + 1; } else hi = mid - 1; }
      if (start >= 0 && m.index - start < 65536) head = text.slice(start, m.index);
      const flags = [];
      for (const f of head.matchAll(/\\(objemb|objlink|objautlink|objsub|objpub|objicemb|objhtml|objocx|objupdate)(?![a-zA-Z])/g)) {
        if (!flags.includes(f[1])) flags.push(f[1]);
      }
      const cls = /\\objclass\s+([^}\\]*)/.exec(head);
      out.push({
        offset: m.index,
        flags,
        declaredClass: cls ? cls[1].trim() : '',
        bytes: dec.bytes,
        obfuscation: dec.obfuscation,
        oddNibble: dec.oddNibble,
      });
      reData.lastIndex = Math.max(reData.lastIndex, dec.end);
    }
    return out;
  }

  // Hex pairs from `pos` to the brace closing the destination. Nested
  // groups and control words are skipped, `\binN` contributes N raw bytes,
  // and anything else that isn't a hex digit is ignored.
  static decodeObjdata(text, pos, maxBytes) {
    const len = text.length;
    let buf = new Uint8Array(Math.min(maxBytes, 65536));
    const room = () => {
      if (n < buf.length) return true;
      if (buf.length >= maxBytes) return false;
      const next = new Uint8Array(Math.min(maxBytes, buf.length * 2));
      next.set(buf); buf = next; return true;
    };
    let n = 0, nib = -1, depth = 0, i = pos;
    const obf = new Set();
    const hexv = c => (c >= 48 && c <= 57) ? c - 48 : ((c | 32) >= 97 && (c | 32) <= 102) ? (c | 32) - 87 : -1;
    while (i < len && room()) {
      const c = text.charCodeAt(i);
      if (c === 0x7B) { depth++; i++; obf.add('nested groups'); continue; }
      if (c === 0x7D) { if (depth === 0) { i++; break; } depth--; i++; continue; }
      if (c === 0x5C) {
        const nx = text.charCodeAt(i + 1);
        if ((nx >= 65 && nx <= 90) || (nx >= 97 && nx <= 122)) {
          let j = i + 1;
          while (j < len && j - i < 34 && /[a-zA-Z]/.test(text[j])) j++;
          const word = text.slice(i + 1, j);
          let k = j;
          if (text[k] === '-') k++;
          while (k < len && k - j < 11 && text.charCodeAt(k) >= 48 && text.charCodeAt(k) <= 57) k++;
          const arg = k > j ? parseInt(text.slice(j, k), 10) : NaN;
          if (text[k] === ' ') k++;
          i = k;
          if (word === 'bin' && arg > 0) {
            if (depth === 0) {
              const take = Math.min(arg, len - i);
              for (let t = 0; t < take && room(); t++) buf[n++] = text.charCodeAt(i + t) & 0xFF;
              nib = -1;
            }
            i += arg;
          }
          if (depth === 0) obf.add(word === 'bin' ? '\\bin raw bytes' : 'control words');
          continue;
        }
        i += nx === 39 ? 4 : 2; // \'hh or a control symbol
        if (depth === 0) obf.add('control symbols');
        continue;
      }
      i++;
      if (depth > 0) continue;
      const v = hexv(c);
      if (v < 0) {
        if (c !== 0x20 && c !== 0x0D && c !== 0x0A && c !== 0x09) obf.add('junk characters');
        continue;
      }
      if (nib < 0) nib = v; else { buf[n++] = (nib << 4) | v; nib = -1; }
    }
    return { bytes: buf.slice(0, n), end: i, obfuscation: [...obf], oddNibble: nib >= 0 };
  }

  // ── Text extraction from RTF ────────────────────────────────────────────────

  _extractText(rtf) {
    let result = '';
    let depth = 0;
    let skipGroup = 0;
    let i = 0;
    const len = rtf.length;

    // Skip groups that don't contain visible text
    const skipKw = new Set([
      'fonttbl', 'colortbl', 'stylesheet', 'listtable', 'listoverridetable',
      'info', 'pict', 'object', 'objdata', 'datastore', 'themedata',
      'colorschememapping', 'datafield', 'latentstyles', 'pgdsctbl',
      'xmlnstbl', 'wgrffmtfilter', 'falt', 'panose', 'bkmkstart', 'bkmkend',
    ]);

    while (i < len) {
      const ch = rtf[i];
      if (ch === '{') {
        depth++;
        // Skip-group keywords and `{\*\…}` destinations a reader ignores.
        if (!skipGroup) {
          const peek = rtf.slice(i + 1, i + 40);
          const kwMatch = peek.match(/^\\([a-z]+)/i);
          if ((kwMatch && skipKw.has(kwMatch[1])) || peek.startsWith('\\*')) skipGroup = depth;
        }
        i++;
      } else if (ch === '}') {
        if (skipGroup === depth) skipGroup = 0;
        depth--;
        i++;
      } else if (skipGroup > 0) {
        i++;
      } else if (ch === '\\') {
        i++;
        if (i >= len) break;
        // Special characters
        if (rtf[i] === '\'') {
          // Hex escape: \'XX
          const hex = rtf.slice(i + 1, i + 3);
          const code = parseInt(hex, 16);
          if (!isNaN(code)) result += String.fromCharCode(code);
          i += 3;
        } else if (rtf[i] === '\\') { result += '\\'; i++; }
        else if (rtf[i] === '{') { result += '{'; i++; }
        else if (rtf[i] === '}') { result += '}'; i++; }
        else if (rtf[i] === '~') { result += '\u00A0'; i++; } // non-breaking space
        else if (rtf[i] === '-') { result += '\u00AD'; i++; } // soft hyphen
        else if (rtf[i] === '\n' || rtf[i] === '\r') { i++; }
        else {
          // Control word
          let kw = '';
          while (i < len && /[a-zA-Z]/.test(rtf[i])) { kw += rtf[i]; i++; }
          // Numeric param
          let param = '';
          if (i < len && (rtf[i] === '-' || /\d/.test(rtf[i]))) {
            if (rtf[i] === '-') { param += '-'; i++; }
            while (i < len && /\d/.test(rtf[i])) { param += rtf[i]; i++; }
          }
          // Trailing space consumed by control word
          if (i < len && rtf[i] === ' ') i++;
          // Map known control words
          if (kw === 'par' || kw === 'line') result += '\n';
          else if (kw === 'tab') result += '\t';
          else if (kw === 'bin') i += Math.max(0, parseInt(param, 10) || 0);
          else if (kw === 'u') {
            // Unicode character
            const code = parseInt(param);
            if (!isNaN(code)) {
              result += code < 0 ? String.fromCharCode(code + 65536) : String.fromCharCode(code);
              // Skip alternate representation
              if (i < len && rtf[i] === '?') i++;
            }
          }
        }
      } else if (ch === '\r' || ch === '\n') {
        i++;
      } else {
        result += ch;
        i++;
      }
    }

    // Clean up excessive whitespace
    return result.replace(/\n{3,}/g, '\n\n').trim();
  }

  // ── OLE keyword detection ───────────────────────────────────────────────────

  _findOleObjects(text) {
    const findings = [];
    const lower = text.toLowerCase();
    for (const o of RtfRenderer.OLE_KEYWORDS) {
      if (lower.includes(o.kw)) findings.push(o);
    }
    return findings;
  }

  _fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }
}
