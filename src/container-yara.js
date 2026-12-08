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

  // How long `textParts` reads for (PARSER_LIMITS.PARTS_READ_MS): what a
  // read costs differs with what is in it, so the loop's bound of work is
  // a clock, not a count of bytes.
  get READ_MS() {
    return (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.PARTS_READ_MS) || 2000;
  },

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
  // The loop reads under a clock of its own: READ_MS from its start, or
  // `clock` ({ deadline, signal }, as `InnerFiles.readZipEntry` takes it),
  // looked at between reads and inside each. Once it has run out no more
  // parts are read. The list's `notRead` is the number of parts that were
  // not given to the rules, whatever kept them out (the room left, the
  // part's own size, damage, the clock); `late` is set when the clock
  // stopped a read or kept one from starting. `noteUnread` says both.
  async textParts(zip, pattern, clock) {
    const out = [];
    out.notRead = 0;
    out.late = false;
    if (!zip || !zip.files) return out;
    const c = Object.assign({ deadline: Date.now() + ContainerYara.READ_MS }, clock);
    const re = pattern || ContainerYara.TEXT_PART;
    const names = Object.keys(zip.files)
      .filter(n => !zip.files[n].dir && re.test(n))
      .sort();
    const MAX_PART = ContainerYara.MAX_PART;
    const MAX_TOTAL = ContainerYara.MAX_TOTAL;
    const later = [];
    let kept = 0;
    const late = () => (out.late = out.late || InnerFiles.late(c));
    const read = async (entry, cap, info) => {
      try { return await InnerFiles.readZipEntry(entry, cap, null, info, c); } catch (e) { // loupe-allow:silent-catch — a part past its cap or the clock, or corrupt, is not kept (counted in `notRead`)
        if (e && e.innerWhy === 'unpacktime') out.late = true;
        return null;
      }
    };
    for (const name of names) {
      const entry = zip.files[name];
      const declared = entry._data && typeof entry._data.uncompressedSize === 'number' ? entry._data.uncompressedSize : null;
      if (declared == null || declared > MAX_PART) { later.push(name); continue; }
      if (kept + declared > MAX_TOTAL || late()) { out.notRead++; continue; }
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
      if (room <= 0 || late()) { out.notRead++; continue; }
      const data = await read(zip.files[name], room, {});
      // Past the room, past MAX_PART, the clock, or damaged.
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
    const caps = `Loupe reads up to ${mib(ContainerYara.MAX_PART)} of one text part and ${mib(ContainerYara.MAX_TOTAL)} in all, and skips a damaged one`;
    analysisIncomplete(f, `${n === 1 ? 'a text part' : n + ' text parts'} of the package ${n === 1 ? 'was' : 'were'} not given to the YARA rules`,
      parts.late ? `reading them took longer than the ${ContainerYara.READ_MS / 1000} s Loupe allows, and was stopped; ${caps}` : caps, 'info');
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
