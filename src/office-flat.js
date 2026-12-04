'use strict';
// ════════════════════════════════════════════════════════════════════════════
// office-flat.js — an Office document saved as one text file.
//
// Word opens three text forms of a document, and runs the macros each can
// carry:
//
//   • a flat OPC package (`<pkg:package>`, Word / PowerPoint "XML
//     Document"): every part of the .docx / .docm inline, binary parts
//     (the VBA project, embedded objects) as base64 `<pkg:binaryData>`;
//   • Word 2003 XML (`<w:wordDocument>`): the VBA project as a base64
//     `<w:binData w:name="editdata.mso">`, an ActiveMime blob (a header,
//     then the compound file, zlib-compressed);
//   • a single-file web page (MHT), saved as .doc: the same ActiveMime blob
//     as a base64 MIME part.
//
// Named .doc, .xml or .mht, each is text to the registry. `OfficeFlat.read`
// lists the files inside (the binary parts, an ActiveMime blob unpacked to
// its compound file) so the contents scan analyses them like the parts of
// a .docm: the VBA project is read as one, whatever the name.
//
// Pure: no DOM. Needs inner-files.js, decompressor.js (pako) and
// constants.js. Called by render-route.js after the renderer.
// ════════════════════════════════════════════════════════════════════════════

const OfficeFlat = (() => {
  const HEAD = 16384;
  const MAX_PARTS = 256;

  function maxBytes() {
    return (typeof InnerFiles !== 'undefined' && InnerFiles.maxBytes) ? InnerFiles.maxBytes() : 32 * 1024 * 1024;
  }

  // Base64 text (whitespace and line breaks allowed) as bytes; null when
  // it is not base64 or decodes to more than Loupe extracts.
  function base64(text) {
    const clean = String(text).replace(/[\s\r\n]+/g, '');
    if (!clean || /[^A-Za-z0-9+/=]/.test(clean)) return null;
    if (clean.length * 3 / 4 > maxBytes()) return null;
    let bin;
    try { bin = atob(clean.replace(/(?<!=)=+$/, '').padEnd(Math.ceil(clean.replace(/(?<!=)=+$/, '').length / 4) * 4, '=')); } catch (_) { return null; } // loupe-allow:silent-catch — not base64: not a part
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  const startsWith = (b, s) => b && b.length >= s.length && [...s].every((c, i) => b[i] === c.charCodeAt(0));

  // An ActiveMime blob (`ActiveMime` header, then zlib): the compound file
  // inside, or null. Where the zlib stream starts is in the header (a
  // 16-bit value at 0x1E, plus 46); Word writes it at 0x32, Excel at
  // 0x22A; failing those, the first zlib header in the first 4 KiB.
  function activeMime(b) {
    if (!startsWith(b, 'ActiveMime')) return null;
    if (typeof Decompressor === 'undefined' || !Decompressor.inflateSync) return null;
    const tries = [];
    if (b.length > 0x20) tries.push((b[0x1E] | (b[0x1F] << 8)) + 46);
    tries.push(0x32, 0x22A);
    for (let i = 12; i < Math.min(b.length - 2, 4096); i++) {
      if (b[i] === 0x78 && (b[i + 1] === 0x9C || b[i + 1] === 0xDA || b[i + 1] === 0x01 || b[i + 1] === 0x5E)) tries.push(i);
    }
    const seen = new Set();
    for (const at of tries) {
      if (seen.has(at) || at <= 0 || at >= b.length) continue;
      seen.add(at);
      let out = null;
      try { out = Decompressor.inflateSync(b.subarray(at), 'zlib'); } catch (_) { out = null; } // loupe-allow:silent-catch — the next offset is tried
      const data = out && (out.data || out);
      if (data && data.length) return data instanceof Uint8Array ? data : new Uint8Array(data);
    }
    return null;
  }

  // Between `open` and `close` after each `<tag` whose attributes hold
  // `name="…"`, in order: [{ name, body }]. Linear: indexOf only.
  function elements(text, tag, nameAttr, close) {
    const out = [];
    const openTag = '<' + tag;
    for (let i = text.indexOf(openTag); i >= 0 && out.length < MAX_PARTS; i = text.indexOf(openTag, i + 1)) {
      const gt = text.indexOf('>', i);
      if (gt < 0) break;
      const attrs = text.slice(i, gt);
      const at = attrs.indexOf(nameAttr + '="');
      const name = at >= 0 ? attrs.slice(at + nameAttr.length + 2, attrs.indexOf('"', at + nameAttr.length + 2)) : '';
      const end = text.indexOf(close, gt);
      if (end < 0) break;
      out.push({ name, body: text.slice(gt + 1, end) });
      i = end;
    }
    return out;
  }

  // A member for decoded part bytes: an ActiveMime blob is listed as the
  // compound file it holds.
  function member(path, bytes) {
    const ole = activeMime(bytes);
    const data = ole || bytes;
    const e = InnerFiles.entry(ole ? path + ' (unpacked)' : path, data.length, () => data);
    e.name = String(path).split('/').pop() || 'part';
    return e;
  }

  /**
   * The files inside an Office document saved as text. Null when `bytes`
   * is not one. `{ kind, label, members }`.
   */
  function read(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.length < 64) return null;
    const head = new TextDecoder('utf-8', { fatal: false }).decode(b.subarray(0, Math.min(b.length, HEAD)));
    let kind = null;
    if (head.includes('<pkg:package') && head.includes('schemas.microsoft.com/office/2006/xmlPackage')) kind = 'opc';
    else if (head.includes('<w:wordDocument') || head.includes('schemas.microsoft.com/office/word/2003/wordml')) kind = 'word2003';
    else if (/^(?:[\s\S]{0,2048}?)MIME-Version:/i.test(head.slice(0, 4096)) && /multipart\/related/i.test(head)) kind = 'mht';
    if (!kind) return null;
    const text = new TextDecoder('utf-8', { fatal: false }).decode(b);
    const members = [];
    const paths = new Set();
    const add = (path, data) => {
      if (!data || !data.length) return;
      let p = String(path || 'part').replace(/^\/+/, '') || 'part';
      for (let n = 2; paths.has(p); n++) p = String(path) + ' (' + n + ')';
      paths.add(p);
      members.push(member(p, data));
    };
    if (kind === 'opc') {
      for (const el of elements(text, 'pkg:part', 'pkg:name', '</pkg:part>')) {
        const s = el.body.indexOf('<pkg:binaryData>');
        if (s < 0) continue;
        const e = el.body.indexOf('</pkg:binaryData>', s);
        add(el.name, base64(el.body.slice(s + 16, e < 0 ? el.body.length : e)));
      }
    } else if (kind === 'word2003') {
      for (const el of elements(text, 'w:binData', 'w:name', '</w:binData>')) add(el.name || 'binData', base64(el.body));
    } else {
      // MIME parts in base64: the ones that are files Office reads
      // (an ActiveMime blob, a compound file, a ZIP package, a program).
      const norm = text.replace(/\r\n/g, '\n');
      const blocks = norm.split(/\n--[^\n]+\n/);
      for (const blk of blocks.slice(1, MAX_PARTS + 1)) {
        const sep = blk.indexOf('\n\n');
        if (sep < 0) continue;
        const hdr = blk.slice(0, sep);
        if (!/content-transfer-encoding:\s*base64/i.test(hdr)) continue;
        const data = base64(blk.slice(sep + 2).replace(/\n--[\s\S]*$/, ''));
        if (!data) continue;
        const isFile = startsWith(data, 'ActiveMime') || (data[0] === 0xD0 && data[1] === 0xCF && data[2] === 0x11 && data[3] === 0xE0)
          || (data[0] === 0x50 && data[1] === 0x4B) || (data[0] === 0x4D && data[1] === 0x5A);
        if (!isFile) continue;
        const loc = /content-location:\s*([^\n]+)/i.exec(hdr);
        add(loc ? loc[1].trim().replace(/^.*[\\/]/, '') : 'part', data);
      }
    }
    const label = kind === 'opc' ? 'an Office document saved as one XML file (flat OPC package)'
      : kind === 'word2003' ? 'a Word 2003 XML document'
        : 'a single-file web page (MHT)';
    return { kind, label, members };
  }

  return Object.freeze({ read, activeMime, _base64: base64 });
})();

if (typeof window !== 'undefined') window.OfficeFlat = OfficeFlat;
