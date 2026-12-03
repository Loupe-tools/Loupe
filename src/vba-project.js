'use strict';
// ════════════════════════════════════════════════════════════════════════════
// vba-project.js — VBA project reader (MS-OVBA).
//
// A VBA project is an OLE storage (`VBA/` inside a .doc / .xls, or the
// whole `vbaProject.bin` inside an OOXML file). Module source is stored
// compressed (MS-OVBA §2.4.1) after the module's compiled p-code, at the
// offset recorded in the `dir` stream. Reading the bytes as text only ever
// shows fragments: a flag byte interrupts every eight tokens and repeats
// are back-references.
//
//   VbaProject.decompress(bytes, start)  → Uint8Array | null
//   VbaProject.fromCfb(cfb)              → project | null   (OleCfbParser)
//   VbaProject.fromBin(bytes)            → project | null   (vbaProject.bin)
//
//   project = {
//     codePage,
//     modules: [{ name, stream, source, pcodeSize, pcodeStrings, hasCode }],
//     stomped,            // see `_stompedModules`
//     stompedModules,     // names of the modules that look stomped
//   }
//
// Pure apart from `OleCfbParser`; loads after it.
// ════════════════════════════════════════════════════════════════════════════

const VbaProject = {
  // Decompression budget for one project, all modules together
  // (PARSER_LIMITS.MAX_VBA_SOURCE; see SECURITY.md).
  get MAX_OUTPUT() {
    return (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_VBA_SOURCE) || 16 * 1024 * 1024;
  },

  // MS-OVBA §2.4.1.3.1 — decompress a CompressedContainer starting at
  // `start` (signature byte 0x01). Output stops at `limit` bytes
  // (default MAX_OUTPUT). Returns null when it isn't a container.
  // `strict`: stop at the first chunk header without the chunk signature
  // (0b011): carved from raw bytes, the container ends where its chunks do.
  decompress(buf, start, limit, strict) {
    let pos = start | 0;
    if (pos >= buf.length || buf[pos] !== 0x01) return null;
    pos++;
    const max = Math.max(0, limit === undefined ? VbaProject.MAX_OUTPUT : limit);
    let out = new Uint8Array(Math.min(max, Math.max(4096, (buf.length - pos) * 3)));
    let n = 0;
    const ensure = (k) => {
      if (n + k <= out.length) return true;
      if (n + k > max) return false;
      const next = new Uint8Array(Math.min(max, Math.max(out.length * 2, n + k)));
      next.set(out.subarray(0, n));
      out = next;
      return true;
    };
    while (pos + 2 <= buf.length) {
      const header = buf[pos] | (buf[pos + 1] << 8);
      if (strict && (header & 0x7000) !== 0x3000) break;
      pos += 2;
      const chunkEnd = Math.min(buf.length, pos + (header & 0x0FFF) + 1);
      const chunkStart = n;
      if (!(header & 0x8000)) {
        // Uncompressed chunk: 4096 raw bytes.
        const len = Math.min(4096, buf.length - pos);
        if (!ensure(len)) break;
        out.set(buf.subarray(pos, pos + len), n);
        n += len;
        pos += len;
        continue;
      }
      while (pos < chunkEnd) {
        const flags = buf[pos++];
        for (let bit = 0; bit < 8 && pos < chunkEnd; bit++) {
          if (!((flags >> bit) & 1)) {
            if (!ensure(1)) return out.subarray(0, n);
            out[n++] = buf[pos++];
            continue;
          }
          if (pos + 2 > chunkEnd) { pos = chunkEnd; break; }
          const token = buf[pos] | (buf[pos + 1] << 8);
          pos += 2;
          const diff = n - chunkStart;
          let bitCount = 4;
          while ((1 << bitCount) < diff) bitCount++;
          const lengthMask = 0xFFFF >> bitCount;
          const length = (token & lengthMask) + 3;
          const offset = (token >> (16 - bitCount)) + 1;
          const from = n - offset;
          if (from < 0 || !ensure(length)) return out.subarray(0, n);
          for (let k = 0; k < length; k++) out[n + k] = out[from + k];
          n += length;
        }
      }
    }
    return out.subarray(0, n);
  },

  // Windows code page → TextDecoder label (falls back to windows-1252).
  _decoderFor(codePage) {
    const map = {
      874: 'windows-874', 932: 'shift_jis', 936: 'gbk', 949: 'euc-kr', 950: 'big5',
      1200: 'utf-16le', 1250: 'windows-1250', 1251: 'windows-1251', 1252: 'windows-1252',
      1253: 'windows-1253', 1254: 'windows-1254', 1255: 'windows-1255', 1256: 'windows-1256',
      1257: 'windows-1257', 1258: 'windows-1258', 10000: 'macintosh', 65001: 'utf-8',
    };
    try { return new TextDecoder(map[codePage] || 'windows-1252'); }
    catch (_) { return new TextDecoder('windows-1252'); }
  },

  // Parse a decompressed `dir` stream (MS-OVBA §2.3.4.2) into
  // { codePage, modules: [{ name, stream, offset }] }.
  _parseDir(dir) {
    const dv = new DataView(dir.buffer, dir.byteOffset, dir.byteLength);
    let pos = 0;
    let codePage = 1252;
    const modules = [];
    let cur = null;
    const ascii = (a, b) => { let s = ''; for (let i = a; i < b; i++) s += String.fromCharCode(dir[i]); return s; };
    while (pos + 6 <= dir.length) {
      const id = dv.getUint16(pos, true);
      let size = dv.getUint32(pos + 2, true);
      pos += 6;
      // PROJECTVERSION: the "size" field is a reserved 4, followed by 6
      // bytes of version data.
      if (id === 0x0009) size = 6;
      if (pos + size > dir.length) break;
      switch (id) {
        case 0x0003: if (size >= 2) codePage = dv.getUint16(pos, true); break;
        case 0x0019: cur = { name: ascii(pos, pos + size), stream: '', offset: 0 }; modules.push(cur); break;
        case 0x001A: if (cur) cur.stream = ascii(pos, pos + size); break;
        case 0x0031: if (cur && size >= 4) cur.offset = dv.getUint32(pos, true); break;
        case 0x002B: cur = null; break;
        default: break;
      }
      pos += size;
      if (id === 0x0010) break;   // end of dir
    }
    return { codePage, modules };
  },

  // Read the project from an OleCfbParser that holds a VBA storage.
  fromCfb(cfb) {
    if (!cfb || !cfb.streams) return null;
    let dirKey = null;
    for (const k of cfb.streams.keys()) {
      if (k === 'vba/dir' || k.endsWith('/vba/dir')) { dirKey = k; break; }
    }
    if (!dirKey) return null;
    const base = dirKey.slice(0, -'dir'.length);
    const dir = VbaProject.decompress(cfb.streams.get(dirKey), 0);
    if (!dir) return null;
    const { codePage, modules } = VbaProject._parseDir(dir);
    const dec = VbaProject._decoderFor(codePage);
    const out = [];
    let budget = VbaProject.MAX_OUTPUT;
    for (const m of modules) {
      const data = cfb.streams.get(base + (m.stream || m.name).toLowerCase());
      let source = '';
      if (data && m.offset < data.length && budget > 0) {
        const raw = VbaProject.decompress(data, m.offset, budget);
        if (raw) { budget -= raw.length; source = dec.decode(raw); }
      }
      const pcodeSize = data ? Math.min(m.offset, data.length) : 0;
      out.push({
        name: m.name,
        stream: m.stream,
        source,
        pcodeSize,
        pcodeStrings: data ? VbaProject._pcodeStrings(data.subarray(0, pcodeSize)) : [],
        hasCode: VbaProject._hasCode(source),
      });
    }
    const stompedModules = VbaProject._stompedModules(out);
    return { codePage, modules: out, stomped: stompedModules.length > 0, stompedModules };
  },

  // Module source carved from raw bytes, for a compound file whose
  // directory cannot be read (a damaged .doc / .xls / .ppt): each MS-OVBA
  // compressed container whose text starts `Attribute VB_Name`. Compressed,
  // that text starts with the container's signature byte 0x01, a chunk
  // header with the chunk signature, a flag byte 0x00 and the literals
  // `Attribut`. A module whose sectors are not in a row in the file comes
  // out with other bytes after its first sector; it is still what the
  // document was made to run. [{ name, source }]
  carve(bytes, maxModules) {
    const out = [];
    if (!bytes || bytes.length < 16) return out;
    const want = [0x74, 0x74, 0x72, 0x69, 0x62, 0x75, 0x74]; // 'ttribut'
    let budget = VbaProject.MAX_OUTPUT;
    const dec = new TextDecoder('windows-1252');
    const cap = maxModules || 64;
    for (let i = bytes.indexOf(0x41, 4); i >= 0 && out.length < cap && budget > 0; i = bytes.indexOf(0x41, i + 1)) {
      if (bytes[i - 1] !== 0x00 || bytes[i - 4] !== 0x01) continue;
      let ok = i + 8 <= bytes.length;
      for (let k = 0; ok && k < want.length; k++) if (bytes[i + 1 + k] !== want[k]) ok = false;
      if (!ok) continue;
      const header = bytes[i - 3] | (bytes[i - 2] << 8);
      if ((header & 0x7000) !== 0x3000) continue;
      const raw = VbaProject.decompress(bytes, i - 4, Math.min(budget, 1024 * 1024), true);
      if (!raw || raw.length < 20) continue;
      const source = dec.decode(raw);
      const m = /^Attribute VB_Name = "([^"\r\n]{1,64})"/.exec(source);
      if (!m) continue;
      budget -= raw.length;
      out.push({ name: m[1], source });
    }
    return out;
  },

  fromBin(bytes) {
    try { return VbaProject.fromCfb(new OleCfbParser(bytes).parse()); }
    catch (_) { return null; }
  },

  // True when the source has anything besides `Attribute` lines, blank
  // lines, comments, and `Option` statements.
  _hasCode(source) {
    for (const raw of source.split(/\r\n|\r|\n/)) {
      const line = raw.trim();
      if (!line || /^Attribute\s/i.test(line) || /^'/.test(line) || /^Rem\b/i.test(line) || /^Option\s/i.test(line)) continue;
      return true;
    }
    return false;
  },

  // VBA stomping (T1564.007): a module's source is replaced (usually with
  // nothing but `Attribute` lines) while its compiled p-code is kept, and
  // Office runs the p-code. P-code keeps the string literals the code
  // used, so a module whose p-code holds suspicious strings — URLs, shell /
  // process / download APIs, script and executable names — that its
  // decompressed source doesn't contain has been stomped. Calibrated on the
  // Apache POI test corpus: 0 of 395 benign modules flagged. (Comparing
  // p-code size against the source does not work: modules that never had
  // code still carry up to ~5 KB of p-code.)
  _SUSPICIOUS_PCODE: /(https?:\/\/|\\\\[\w.$-]+\\|wscript|shell\b|shellexecute|powershell|\bcmd(\.exe)?\b|createobject|xmlhttp|winhttp|download|urlmon|adodb\.stream|\.(exe|dll|ps1|vbs|js|hta|scr|bat)\b|mshta|regsvr32|rundll32|certutil|bitsadmin|schtasks)/i,

  _stompedModules(modules) {
    return modules.filter(m => {
      if (!m.pcodeStrings || !m.pcodeStrings.length) return false;
      const src = m.source.toLowerCase();
      return m.pcodeStrings.some(s => !src.includes(s.toLowerCase().trim()));
    }).map(m => m.name);
  },

  // Printable runs in a module's p-code region that look like code.
  _pcodeStrings(pcode) {
    const out = [];
    let run = '';
    const flush = () => {
      if (run.length >= 4 && VbaProject._SUSPICIOUS_PCODE.test(run)) out.push(run);
      run = '';
    };
    for (let i = 0; i < pcode.length; i++) {
      const b = pcode[i];
      if (b >= 0x20 && b < 0x7F) run += String.fromCharCode(b);
      else flush();
      if (out.length >= 32) break;
    }
    flush();
    return out;
  },

  // Everything the Office renderers need in one call. `input` is the bytes
  // of a vbaProject.bin or of a whole OLE document, or an OleCfbParser.
  // Returns null when there is no readable VBA project.
  analyze(input) {
    try {
      const cfb = (typeof OleCfbParser !== 'undefined' && input instanceof OleCfbParser)
        ? input : new OleCfbParser(input).parse();
      const p = VbaProject.fromCfb(cfb);
      return p && p.modules.length ? p : null;
    } catch (_) {
      return null;
    }
  },

  // Decompressed source of every module, for display and for YARA.
  sourceText(project) {
    if (!project) return '';
    return project.modules.map(m => m.source).filter(Boolean).join('\r\n');
  },
};
