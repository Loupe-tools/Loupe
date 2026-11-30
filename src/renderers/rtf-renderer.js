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
// Depends on: constants.js (IOC, pushIOC, escalateRisk), ole-cfb-parser.js,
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

  // OLE class names (lower case) with a known abuse history.
  static RISKY_CLASSES = {
    'equation.3':        { family: 'Equation Editor (CVE-2017-11882 / CVE-2018-0802)', sev: 'critical' },
    'equation.2':        { family: 'Equation Editor (CVE-2017-11882 / CVE-2018-0802)', sev: 'critical' },
    'equation.dsmt4':    { family: 'MathType / Equation Editor object', sev: 'critical' },
    'ole2link':          { family: 'OLE2Link remote object (CVE-2017-0199)', sev: 'critical' },
    'package':           { family: 'OLE Package — carries a file that runs on double-click', sev: 'high' },
    'htmlfile':          { family: 'HTML document via OLE (CVE-2017-0199 family)', sev: 'high' },
    'msforms.htmlfile':  { family: 'HTML document via OLE (MSForms)', sev: 'high' },
    'otkloadr.wrassembly.1': { family: 'otkloadr.WRAssembly — loads non-ASLR msvcr71.dll for exploit chains', sev: 'high' },
    'shockwaveflash.shockwaveflash': { family: 'Shockwave Flash object', sev: 'high' },
  };

  // Storage CLSIDs of an embedded compound file.
  static RISKY_CLSIDS = {
    '0002CE02-0000-0000-C000-000000000046': { name: 'Microsoft Equation 3.0', family: 'Equation Editor (CVE-2017-11882 / CVE-2018-0802)', sev: 'critical' },
    '0002CE03-0000-0000-C000-000000000046': { name: 'MathType Equation', family: 'Equation Editor object', sev: 'critical' },
    '00000300-0000-0000-C000-000000000046': { name: 'StdOleLink', family: 'OLE2Link remote object (CVE-2017-0199)', sev: 'critical' },
    '0003000C-0000-0000-C000-000000000046': { name: 'OLE Package', family: 'OLE Package — carries a file that runs on double-click', sev: 'high' },
    'F20DA720-C02F-11CE-927B-0800095AE340': { name: 'OLE Package', family: 'OLE Package — carries a file that runs on double-click', sev: 'high' },
    '3050F4D8-98B5-11CF-BB82-00AA00BDCE0B': { name: 'HTML Application', family: 'HTA via OLE (CVE-2017-0199 family)', sev: 'critical' },
    '25336920-03F9-11CF-8FD0-00AA00686F13': { name: 'HTML Document', family: 'HTML document via OLE (CVE-2017-0199 family)', sev: 'high' },
    '06290BD3-48AA-11D2-8432-006008C3FBFC': { name: 'Script Moniker', family: 'Script moniker (CVE-2017-8570)', sev: 'critical' },
    'ECABB0C7-7F19-11D2-978E-0000F8757E2A': { name: 'SOAP Moniker', family: 'SOAP moniker (CVE-2017-8759)', sev: 'critical' },
    'D27CDB6E-AE6D-11CF-96B8-444553540000': { name: 'Shockwave Flash', family: 'Shockwave Flash object', sev: 'high' },
  };

  static DANGEROUS_EXT = /\.(exe|dll|scr|com|pif|cpl|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|wsc|hta|lnk|inf|reg|sct|chm|jar|url|iso|img|vhdx?)$/i;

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
      if (objects.length) oleDiv.appendChild(this._objectTable(objects, wrap));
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

  _objectTable(objects, wrap) {
    const tbl = document.createElement('table'); tbl.className = 'zip-table rtf-object-table';
    const thead = document.createElement('thead'); const hr = document.createElement('tr');
    for (const col of ['', 'Object', 'Class', 'Size', 'Details', '']) {
      const th = document.createElement('th'); th.textContent = col; hr.appendChild(th);
    }
    thead.appendChild(hr); tbl.appendChild(thead);
    const tbody = document.createElement('tbody');
    for (const o of objects) {
      const danger = o.verdicts.some(v => v.sev === 'critical' || v.sev === 'high');
      const tr = document.createElement('tr'); if (danger) tr.className = 'zip-row-danger';
      const tdIcon = document.createElement('td'); tdIcon.className = 'zip-icon';
      tdIcon.textContent = danger ? '⚠️' : '📎'; tr.appendChild(tdIcon);

      const tdName = document.createElement('td'); tdName.className = 'rtf-object-name';
      tdName.textContent = `#${o.index + 1} ${o.kind}`;
      if (o.flags.length) {
        const fl = document.createElement('div'); fl.className = 'rtf-object-flags';
        fl.textContent = o.flags.map(w => '\\' + w).join(' ');
        tdName.appendChild(fl);
      }
      tr.appendChild(tdName);

      const tdClass = document.createElement('td'); tdClass.className = 'zip-date';
      tdClass.textContent = o.className || '—';
      if (o.declaredClass && o.declaredClass.toLowerCase() !== (o.className || '').toLowerCase()) {
        tdClass.textContent += `  (\\objclass says "${o.declaredClass}")`;
      }
      tr.appendChild(tdClass);

      const tdSize = document.createElement('td'); tdSize.className = 'zip-size';
      tdSize.textContent = this._fmtBytes(o.size); tr.appendChild(tdSize);

      const tdInfo = document.createElement('td'); tdInfo.className = 'rtf-object-details';
      const rank = { critical: 0, high: 1, medium: 2 };
      for (const v of [...o.verdicts].sort((a, b) => (rank[a.sev] ?? 3) - (rank[b.sev] ?? 3))) {
        const d = document.createElement('div');
        d.className = `rtf-verdict rtf-verdict-${v.sev}`;
        d.textContent = v.label; tdInfo.appendChild(d);
      }
      for (const n of o.details) {
        const d = document.createElement('div'); d.textContent = n; tdInfo.appendChild(d);
      }
      tr.appendChild(tdInfo);

      const tdAct = document.createElement('td'); tdAct.className = 'rtf-object-actions';
      for (const p of o.payloads) {
        const label = document.createElement('div'); label.className = 'rtf-payload-name';
        label.textContent = p.name; label.title = p.name;
        tdAct.appendChild(label);
        const open = document.createElement('button'); open.className = 'tb-btn';
        open.textContent = 'Open';
        open.title = `Analyse ${p.name} (${this._fmtBytes(p.data.length)})`;
        open.addEventListener('click', () => {
          const file = new File([p.data], p.name, { type: 'application/octet-stream' });
          wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
        });
        const dl = document.createElement('button'); dl.className = 'tb-btn';
        dl.textContent = '⬇'; dl.title = `Download ${p.name}`;
        dl.addEventListener('click', () => window.FileDownload.downloadBytes(p.data, p.name, 'application/octet-stream'));
        const row = document.createElement('div'); row.appendChild(open); row.appendChild(dl);
        tdAct.appendChild(row);
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    return tbl;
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
    const seen = new Set();
    for (const o of objects) {
      for (const v of o.verdicts) {
        const label = `OLE object #${o.index + 1}: ${v.label}`;
        if (seen.has(label)) continue;
        seen.add(label);
        pushIOC(f, { type: IOC.PATTERN, value: label, severity: v.sev, bucket: 'externalRefs' });
        escalateRisk(f, tierOf(v.sev));
      }
      for (const ioc of o.iocs) pushIOC(f, Object.assign({ bucket: 'externalRefs' }, ioc));
    }
    if (objects.length) {
      f.metadata.embeddedObjects = objects.map(o => `${o.className || 'OLE'} (${o.kind}, ${this._fmtBytes(o.size)})` +
        (o.payloads.length ? ' → ' + o.payloads.map(p => p.name).join(', ') : ''));
      const pieces = [];
      let total = 0;
      const budget = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_CONTAINER_TEXT) || 16 * 1024 * 1024;
      for (const o of objects) {
        for (const d of [o.data].concat(o.payloads.map(p => p.data))) {
          if (!d || !d.length || total + d.length > budget) continue;
          total += d.length; pieces.push(d);
        }
      }
      const aug = ContainerYara.buffer(buffer, pieces);
      if (aug) f.augmentedBuffer = aug;
    }

    // \objclass keywords naming an exploit-prone class (the decoded class
    // above is authoritative; this catches objects whose data won't decode).
    const objclassRE = /\\objclass\s+([^}\s\\]+)/gi;
    for (const m of text.matchAll(objclassRE)) {
      const info = RtfRenderer.RISKY_CLASSES[m[1].toLowerCase()];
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

    // Structural: hex obfuscation analysis
    const hexEscapes = (text.match(/\\'[0-9a-fA-F]{2}/g) || []).length;
    if (hexEscapes > 500) {
      pushIOC(f, { type: IOC.PATTERN, value: `Heavy hex obfuscation — ${hexEscapes} hex-escaped chars`, severity: 'high', bucket: 'externalRefs' });
      escalateRisk(f, 'high');
    } else if (hexEscapes > 100) {
      pushIOC(f, { type: IOC.PATTERN, value: `Moderate hex encoding — ${hexEscapes} hex-escaped chars`, severity: 'medium', bucket: 'externalRefs' });
      escalateRisk(f, 'medium');
    }

    // Structural: external template references
    const templateMatch = text.match(/\{\\[*]?\\template\s+([^\}]+)\}/g);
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
    const infoMatch = text.match(/\{\\info\b([\s\S]*?)\}/);
    if (infoMatch) {
      const info = infoMatch[1];
      const meta = {};
      const _kwRx = /\{\\(title|subject|author|operator|creatim|revtim)\s+([^}]*)\}/gi;
      let _kwM;
      while ((_kwM = _kwRx.exec(info)) !== null) {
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
    this._cachedObjects = RtfRenderer.inspectObjects(RtfRenderer.parseObjects(text));
    return this._cachedObjects;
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

  // OLE 1.0 ObjectHeader + EmbeddedObject / LinkedObject (MS-OLEDS 2.2).
  static parseOle1(b) {
    if (!b || b.length < 16) return null;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    let o = 0;
    const version = dv.getUint32(0, true), formatId = dv.getUint32(4, true);
    if (formatId !== 1 && formatId !== 2) return null;
    o = 8;
    const lpas = () => {
      if (o + 4 > b.length) throw new Error('short');
      const n = dv.getUint32(o, true); o += 4;
      if (n > 4096 || o + n > b.length) throw new Error('bad string');
      const s = RtfRenderer._latin1(b.subarray(o, o + n)).replace(/\0[\s\S]*$/, '');
      o += n; return s;
    };
    try {
      const r = { version, formatId, linked: formatId === 1 };
      r.className = lpas();
      if (!/^[\x20-\x7e]*$/.test(r.className)) return null;
      r.topic = lpas();
      r.item = lpas();
      if (r.linked) {
        r.network = lpas();
        if (o + 8 <= b.length) { o += 4; r.updateOption = dv.getUint32(o, true); o += 4; }
        r.native = new Uint8Array(0);
        return r;
      }
      if (o + 4 > b.length) return r;
      const declared = dv.getUint32(o, true); o += 4;
      r.nativeDeclared = declared;
      r.native = b.subarray(o, Math.min(b.length, o + declared));
      r.nativeTruncated = o + declared > b.length;
      return r;
    } catch (_) { return null; } // loupe-allow:silent-catch — malformed header; caller falls back to a CFB scan
  }

  // Ole10Native / Package native data (MS-OLEDS Packager format).
  static parseOleNative(b, withSize) {
    if (!b || b.length < 8) return null;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    let o = withSize ? 4 : 0;
    o += 2;
    const z = () => {
      const s = o;
      while (o < b.length && b[o] !== 0 && o - s < 1024) o++;
      const str = RtfRenderer._latin1(b.subarray(s, o));
      o++; return str;
    };
    const r = { label: z(), srcPath: z(), tmpPath: '', data: null };
    if (o + 8 > b.length) return r;
    const type = dv.getUint32(o, true); o += 4;
    r.type = type;
    const tlen = dv.getUint32(o, true); o += 4;
    if (tlen > 4096 || o + tlen > b.length) return r;
    r.tmpPath = RtfRenderer._latin1(b.subarray(o, o + tlen)).replace(/\0[\s\S]*$/, '');
    o += tlen;
    if (o + 4 > b.length) return r;
    const size = dv.getUint32(o, true); o += 4;
    r.declared = size;
    r.data = b.subarray(o, Math.min(b.length, o + size));
    return r;
  }

  // Classify each decoded object: what it is, what it carries, how bad.
  static inspectObjects(raw) {
    const out = [];
    raw.forEach((r, index) => {
      const o = {
        index, offset: r.offset, flags: r.flags, declaredClass: r.declaredClass,
        size: r.bytes.length, data: r.bytes, className: '', kind: 'embedded',
        details: [], verdicts: [], iocs: [], payloads: [], streams: [], clsid: '',
      };
      // One verdict per family: the class name, storage CLSID and stream
      // names often say the same thing three ways.
      const verdict = (sev, label, family) => {
        const key = family || label;
        const prev = o.verdicts.find(v => v.key === key);
        if (!prev) { o.verdicts.push({ sev, label, key }); return; }
        const rank = { critical: 4, high: 3, medium: 2, low: 1 };
        if ((rank[sev] || 0) > (rank[prev.sev] || 0)) prev.sev = sev;
      };
      const linkTarget = (s) => {
        s = (s || '').trim();
        if (!s) return;
        if (/^(https?|ftp|file):\/\//i.test(s)) o.iocs.push({ type: IOC.URL, value: s, severity: 'high' });
        else if (/^\\\\[^\\]+\\/.test(s)) o.iocs.push({ type: IOC.UNC_PATH, value: s, severity: 'high' });
        else if (/^[a-z]:\\/i.test(s)) o.iocs.push({ type: IOC.FILE_PATH, value: s, severity: 'medium' });
        else return;
        o.details.push('Link source: ' + s);
      };

      const ole1 = RtfRenderer.parseOle1(r.bytes);
      let native = null;
      if (ole1) {
        o.className = ole1.className;
        if (ole1.linked) {
          o.kind = 'linked';
          linkTarget(ole1.topic);
          if (ole1.item) o.details.push('Link item: ' + ole1.item);
        } else {
          native = ole1.native;
          if (ole1.nativeTruncated) o.details.push(`Native data truncated (header says ${ole1.nativeDeclared} bytes)`);
        }
      } else if (r.bytes.length) {
        const at = RtfRenderer._indexOf(r.bytes, RtfRenderer.CFB_MAGIC);
        if (at >= 0) native = r.bytes.subarray(at);
        verdict('medium', 'malformed OLE 1.0 header' + (at >= 0 ? ` (compound file found at +${at})` : ''));
      }

      if (r.obfuscation.length) {
        verdict('high', `\\objdata hex obfuscated with ${r.obfuscation.join(', ')} — Word ignores them, scanners may not`);
      }
      if (r.flags.includes('objupdate')) o.details.push('\\objupdate — object refreshes when the document opens');

      const clsLow = (o.className || '').toLowerCase();
      let classInfo = RtfRenderer.RISKY_CLASSES[clsLow];
      if (!classInfo && /^shockwaveflash\.shockwaveflash/.test(clsLow)) classInfo = RtfRenderer.RISKY_CLASSES['shockwaveflash.shockwaveflash'];
      if (classInfo) verdict(classInfo.sev, `class ${o.className} — ${classInfo.family}`, classInfo.family);
      if (o.declaredClass && o.className && o.declaredClass.toLowerCase() !== clsLow) {
        verdict('high', `\\objclass "${o.declaredClass}" disagrees with the object data ("${o.className}")`);
      }
      if (o.kind === 'linked' && r.flags.includes('objupdate')) {
        verdict('high', 'linked object fetched automatically on open (\\objupdate)');
      }

      if (native && native.length) {
        if (RtfRenderer._startsWith(native, RtfRenderer.CFB_MAGIC)) {
          RtfRenderer._inspectCfb(native, o, verdict, linkTarget);
        } else if (clsLow === 'package') {
          RtfRenderer._inspectPackage(RtfRenderer.parseOleNative(native, false), o, verdict);
        } else if (/^equation\./.test(clsLow)) {
          RtfRenderer._inspectEquation(native, o, verdict);
          o.payloads.push({ name: `object${index + 1}-equation.bin`, data: native });
        } else {
          o.payloads.push({ name: `object${index + 1}-${(clsLow.replace(/[^a-z0-9.]+/g, '') || 'native')}.bin`, data: native });
        }
      }
      if (!o.verdicts.length && !classInfo) verdict('medium', `embedded ${o.className || 'OLE'} object`);
      out.push(o);
    });
    return out;
  }

  static _inspectCfb(native, o, verdict, linkTarget) {
    let cfb;
    try { cfb = new OleCfbParser(native).parse(); }
    catch (e) {
      o.details.push('Compound file did not parse: ' + (e && e.message || e));
      o.payloads.push({ name: `object${o.index + 1}.bin`, data: native });
      return;
    }
    const names = [...cfb.streams.keys()];
    o.streams = names;
    o.clsid = cfb.rootClsid || '';
    const ci = RtfRenderer.RISKY_CLSIDS[o.clsid];
    if (o.clsid) o.details.push('Storage CLSID: ' + o.clsid + (ci ? ` (${ci.name})` : ''));
    if (ci) verdict(ci.sev, `${ci.name} storage — ${ci.family}`, ci.family);
    o.details.push('Streams: ' + names.map(n => n.replace(/[\x00-\x1f]/g, '')).join(', '));

    const eqn = cfb.streams.get('equation native');
    if (eqn) {
      const fam = RtfRenderer.RISKY_CLASSES['equation.3'].family;
      verdict('critical', `Equation Native stream — ${fam}`, fam);
      RtfRenderer._inspectEquation(eqn, o, verdict);
    }
    const pkg = cfb.streams.get('\x01ole10native');
    if (pkg) RtfRenderer._inspectPackage(RtfRenderer.parseOleNative(pkg, true), o, verdict);
    const ole = cfb.streams.get('\x01ole');
    if (ole) {
      for (const s of RtfRenderer._strings(ole)) linkTarget(s);
      if (o.iocs.some(i => i.type === IOC.URL || i.type === IOC.UNC_PATH)) {
        verdict('critical', 'moniker fetches a remote resource when the object loads (CVE-2017-0199)');
      }
    }
    let ext = '';
    if (cfb.streams.has('worddocument')) ext = 'doc';
    else if (cfb.streams.has('workbook') || cfb.streams.has('book')) ext = 'xls';
    else if (cfb.streams.has('powerpoint document')) ext = 'ppt';
    if (ext) {
      o.details.push(`Embedded Office document (.${ext})`);
      const vba = names.some(n => /(^|\/)(vba|_vba_project_cur)(\/|$)/.test(n) || n.endsWith('/dir'));
      if (vba) verdict('high', `embedded .${ext} carries a VBA project`);
    }
    o.payloads.push({ name: `object${o.index + 1}.${ext || 'cfb'}`, data: native });
  }

  static _inspectPackage(p, o, verdict) {
    if (!p) { o.details.push('Package data did not parse'); return; }
    const base = (s) => (s || '').split(/[\\/]/).pop();
    const name = base(p.label) || base(p.srcPath) || base(p.tmpPath) || `object${o.index + 1}.bin`;
    o.details.push(`Packaged file: ${p.label || '—'}` + (p.data ? ` (${p.data.length} bytes)` : ''));
    if (p.srcPath) o.details.push('Source path: ' + p.srcPath);
    if (p.tmpPath) o.details.push('Drops to: ' + p.tmpPath);
    for (const s of [p.srcPath, p.tmpPath]) {
      if (s && /^[a-z]:\\|^\\\\/i.test(s)) o.iocs.push({ type: /^\\\\/.test(s) ? IOC.UNC_PATH : IOC.FILE_PATH, value: s, severity: 'medium' });
    }
    if (!p.data || !p.data.length) return;
    const safe = name.replace(/[\x00-\x1f<>:"|?*]/g, '_').slice(0, 128);
    o.payloads.push({ name: safe, data: p.data });
    const mz = p.data[0] === 0x4D && p.data[1] === 0x5A;
    if (mz || RtfRenderer.DANGEROUS_EXT.test(name)) {
      verdict('critical', `packaged file "${name}" is ${mz ? 'a Windows executable' : 'an executable / script type'} — runs on double-click`);
      o.iocs.push({ type: IOC.ATTACHMENT, value: name, severity: 'high' });
    }
  }

  // MTEF FONT record with an over-long name: the CVE-2017-11882 /
  // CVE-2018-0802 overflow. Real font names are a few dozen bytes at most.
  static _inspectEquation(b, o, verdict) {
    if (!b || b.length < 36) return;
    const hdr = b[0] | (b[1] << 8);
    const start = hdr === 0x1C ? 28 : 0;
    const end = Math.min(b.length, start + 256);
    for (let i = start + 5; i + 3 < end; i++) {
      if (b[i] !== 0x08) continue;
      let j = i + 3;
      while (j < b.length && b[j] !== 0 && j - i < 1024) j++;
      if (j - (i + 3) > 40) {
        verdict('critical', `Equation Editor FONT record with a ${j - (i + 3)}-byte name — CVE-2017-11882 / CVE-2018-0802 overflow shape`);
        return;
      }
    }
  }

  // Printable ASCII and UTF-16LE runs (6+ chars).
  static _strings(b) {
    const out = [];
    let s = '';
    for (let i = 0; i < b.length; i++) {
      const c = b[i];
      if (c >= 0x20 && c < 0x7F) s += String.fromCharCode(c);
      else { if (s.length >= 6) out.push(s); s = ''; }
    }
    if (s.length >= 6) out.push(s);
    for (let p = 0; p < 2; p++) {
      s = '';
      for (let i = p; i + 1 < b.length; i += 2) {
        const c = b[i] | (b[i + 1] << 8);
        if (c >= 0x20 && c < 0x7F) s += String.fromCharCode(c);
        else { if (s.length >= 6) out.push(s); s = ''; }
      }
      if (s.length >= 6) out.push(s);
    }
    return [...new Set(out)].slice(0, 64);
  }

  static CFB_MAGIC = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

  static _startsWith(b, sig) {
    if (b.length < sig.length) return false;
    for (let i = 0; i < sig.length; i++) if (b[i] !== sig[i]) return false;
    return true;
  }

  static _indexOf(b, sig) {
    outer: for (let i = 0; i + sig.length <= b.length; i++) {
      for (let j = 0; j < sig.length; j++) if (b[i + j] !== sig[j]) continue outer;
      return i;
    }
    return -1;
  }

  static _latin1(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i += 4096) s += String.fromCharCode.apply(null, u8.subarray(i, i + 4096));
    return s;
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
