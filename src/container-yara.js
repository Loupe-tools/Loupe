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

  // What the reads of `textParts` may cost in all, kept or not
  // (`InnerFiles.workOf`: the bytes inflated, or the stored bytes inflated
  // at INPUT_COST each). The parts kept cost at most four times
  // MAX_TOTAL, so only parts that are not what their headers say reach it.
  MAX_WORK: 64 * 1024 * 1024,

  // Text parts of a JSZip archive (names matching `pattern`, default
  // TEXT_PART), in two passes, so that nothing a header declares or a
  // refused read costs is taken from the parts that are what they say:
  //   1. The parts whose header declares at most MAX_PART, in name order:
  //      each is read when its declared size fits in what is left of
  //      MAX_TOTAL, and only up to that size, so a part that unpacks to
  //      more is stopped there (`InnerFiles.readZipEntry`). A part that
  //      unpacks to its declared size is kept, and only kept bytes are
  //      counted against MAX_TOTAL.
  //   2. Then the parts that declare more than MAX_PART and those of the
  //      first pass that did not unpack to their declared size, in name
  //      order: each is read up to MAX_PART of what really comes out, in
  //      what is left of MAX_TOTAL.
  // Every read of either pass is charged to one bound of work, MAX_WORK,
  // whatever it gives: once it is spent no more parts are read. The list's
  // `notRead` is the number of parts that were not given to the rules,
  // whatever kept them out (the room left, the part's own size, damage,
  // the bound of work); `noteUnread` says it.
  async textParts(zip, pattern) {
    const out = [];
    out.notRead = 0;
    if (!zip || !zip.files) return out;
    const re = pattern || ContainerYara.TEXT_PART;
    const names = Object.keys(zip.files)
      .filter(n => !zip.files[n].dir && re.test(n))
      .sort();
    const MAX_PART = ContainerYara.MAX_PART;
    const MAX_TOTAL = ContainerYara.MAX_TOTAL;
    const MAX_WORK = ContainerYara.MAX_WORK;
    const later = [];
    let kept = 0;
    let work = 0;
    const read = async (entry, cap, info) => {
      try { return await InnerFiles.readZipEntry(entry, cap, null, info); } catch (_) { return null; } // loupe-allow:silent-catch — a part past its cap, or corrupt, is not kept (counted in `notRead`)
      finally { work += InnerFiles.workOf(info); }
    };
    for (const name of names) {
      const entry = zip.files[name];
      const declared = entry._data && typeof entry._data.uncompressedSize === 'number' ? entry._data.uncompressedSize : null;
      if (declared == null || declared > MAX_PART) { later.push(name); continue; }
      if (kept + declared > MAX_TOTAL || work >= MAX_WORK) { out.notRead++; continue; }
      const info = {};
      const data = await read(entry, Math.max(declared, 1), info);
      if (data && !info.differs) {
        if (data.length) { kept += data.length; out.push(data); }
        continue;
      }
      // Damaged: nothing a second read would find.
      if (!data && !(info.got > declared)) { out.notRead++; continue; }
      later.push(name);
    }
    for (const name of later.sort()) {
      const room = Math.min(MAX_PART, MAX_TOTAL - kept);
      if (room <= 0 || work >= MAX_WORK) { out.notRead++; continue; }
      const data = await read(zip.files[name], room, {});
      // Past the room, past MAX_PART, or damaged.
      if (!data) { out.notRead++; continue; }
      if (!data.length) continue;
      kept += data.length;
      out.push(data);
    }
    return out;
  },

  // Say on `f` how many text parts `textParts` did not give the rules.
  noteUnread(f, parts) {
    const n = parts && parts.notRead;
    if (!n || !f || typeof analysisIncomplete !== 'function') return;
    const mib = (b) => Math.round(b / (1024 * 1024)) + ' MiB';
    analysisIncomplete(f, `${n === 1 ? 'a text part' : n + ' text parts'} of the package ${n === 1 ? 'was' : 'were'} not given to the YARA rules`,
      `Loupe reads up to ${mib(ContainerYara.MAX_PART)} of one text part and ${mib(ContainerYara.MAX_TOTAL)} in all, unpacks at most ${mib(ContainerYara.MAX_WORK)} for them, and skips a damaged one`, 'info');
  },

  // The augmented buffer for a zip-based document held as bytes:
  // its text parts plus `extra` pieces (macro source). Null when the
  // bytes aren't a zip and there is nothing extra. Text parts left unread
  // for a budget are said on `f`.
  async forZipBuffer(raw, extra, f) {
    const head = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
    let parts = [];
    if (head.length > 4 && head[0] === 0x50 && head[1] === 0x4B && typeof JSZip !== 'undefined') {
      try { parts = await ContainerYara.textParts(await JSZip.loadAsync(raw)); } catch (_) { parts = []; } // loupe-allow:silent-catch — not a readable zip: scan the raw bytes
      ContainerYara.noteUnread(f, parts);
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
