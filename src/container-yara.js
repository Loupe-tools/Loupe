'use strict';
// ════════════════════════════════════════════════════════════════════════════
// container-yara.js — YARA input for documents whose content is compressed.
//
// OOXML (.docx / .xlsx / .pptx) and OpenDocument files are zips with
// deflated XML parts, and VBA module source is MS-OVBA-compressed. Scanned
// as raw bytes, none of the text the Office rules look for (relationships,
// field codes, macro calls) is visible. The renderers build the YARA input
// here instead: the file's own bytes first (so magic checks and offsets are
// unchanged), then each decompressed text part, then any macro source.
//
//   ContainerYara.textParts(zip)    → Promise<Uint8Array[]>   (JSZip)
//   ContainerYara.buffer(raw, pieces) → ArrayBuffer | null
// ════════════════════════════════════════════════════════════════════════════

const ContainerYara = {
  TEXT_PART: /\.(xml|rels|vml|json|txt)$|^\[content_types\]\.xml$|(^|\/)mimetype$/i,
  MAX_PART: 4 * 1024 * 1024,

  // Decompressed text for all parts together (PARSER_LIMITS; SECURITY.md).
  get MAX_TOTAL() {
    return (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_CONTAINER_TEXT) || 16 * 1024 * 1024;
  },

  // Java archives: manifests, properties, descriptors and bundled scripts.
  JAR_TEXT_PART: /\.(mf|properties|xml|json|txt|sh|bat|cmd|ps1|js|py|groovy|policy|conf|yml|yaml)$/i,

  // Text parts of a JSZip archive (names matching `pattern`, default
  // TEXT_PART), in name order. Each is read up to MAX_PART of what really
  // comes out, whatever its header declares (`InnerFiles.readZipEntry`);
  // a part larger than that is skipped. At most MAX_TOTAL is kept, and
  // the reads stop once twice that has been inflated, counting what a
  // skipped part inflated before it was stopped: what is tried is
  // counted, not only what is kept.
  async textParts(zip, pattern) {
    if (!zip || !zip.files) return [];
    const re = pattern || ContainerYara.TEXT_PART;
    const names = Object.keys(zip.files)
      .filter(n => !zip.files[n].dir && re.test(n))
      .sort();
    const out = [];
    let kept = 0;
    let spent = 0;
    for (const name of names) {
      const room = Math.min(ContainerYara.MAX_PART, ContainerYara.MAX_TOTAL - kept);
      if (room <= 0 || spent >= ContainerYara.MAX_TOTAL * 2) break;
      const info = {};
      let data = null;
      try { data = await InnerFiles.readZipEntry(zip.files[name], room, null, info); } catch (_) { data = null; } // loupe-allow:silent-catch — a part past the cap, or corrupt, just isn't scanned
      spent += info.got || 0;
      if (!data || !data.length) continue;
      kept += data.length;
      out.push(data);
    }
    return out;
  },

  // The augmented buffer for a zip-based document held as bytes:
  // its text parts plus `extra` pieces (macro source). Null when the
  // bytes aren't a zip and there is nothing extra.
  async forZipBuffer(raw, extra) {
    const head = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
    let parts = [];
    if (head.length > 4 && head[0] === 0x50 && head[1] === 0x4B && typeof JSZip !== 'undefined') {
      try { parts = await ContainerYara.textParts(await JSZip.loadAsync(raw)); } catch (_) { parts = []; } // loupe-allow:silent-catch — not a readable zip: scan the raw bytes
    }
    return ContainerYara.buffer(raw, parts.concat(extra || []));
  },

  // File bytes, then each non-empty piece (Uint8Array or string) after a
  // CRLF. Null when there is nothing to add.
  buffer(raw, pieces) {
    if (!raw) return null;
    const enc = new TextEncoder();
    const parts = [];
    for (const p of pieces || []) {
      if (!p) continue;
      const u = typeof p === 'string' ? enc.encode(p) : p;
      if (u.length) parts.push(u);
    }
    if (!parts.length) return null;
    const head = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
    let len = head.length;
    for (const u of parts) len += 2 + u.length;
    const out = new Uint8Array(len);
    out.set(head, 0);
    let o = head.length;
    for (const u of parts) {
      out[o++] = 13; out[o++] = 10;
      out.set(u, o);
      o += u.length;
    }
    return out.buffer;
  },
};
