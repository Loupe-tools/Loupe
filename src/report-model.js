'use strict';
// ════════════════════════════════════════════════════════════════════════════
// report-model.js — the report of a file: one tree of what Loupe found in it.
//
// The analysed file is the root. Everything Loupe found inside it is a node
// under the thing it was found in: archive members and attachments, embedded
// OLE objects (with the files they carry), VBA modules, extracted scripts,
// decoded layers (each under the layer it was decoded from) and the
// reassembled script. A member that is itself a container has its own
// children, as deep as the contents scan went.
//
// Every node has the same fields (see `src/report-schema.js` for the
// annotated list); a field that does not apply is null or empty, never
// missing. A node's verdict is `Verdict.compute` over that file's findings,
// the same call the contents scan makes for its row.
//
// Ids are paths: `/` is the root, a member is its path inside the parent
// (`/INV-2291.zip/INV-2291.docm`), everything else is `@kind:key`
// (`…/@macro:ThisDocument`, `/@decoded:1/@decoded:1`, `/@object:1`,
// `/@script:2`, `/@stitched`). In a segment `%`, `/`, `#`, control
// characters and a leading `@` are percent-encoded, so a member called
// `a/b` inside `x.zip` (`/x.zip/a%2Fb`) and a member `b` of a member
// `a` (`/x.zip/a/b`) differ. Two siblings with one segment are told apart
// by `~2`, `~3` … in order. A body is `<node id>#<key>`.
//
//   LoupeReport.capture(input, opts)    → draft        one file, no ids
//   LoupeReport.build(input, opts)      → report       ids, bodies, caps
//   LoupeReport.outline(report)         → tree without detail or bodies
//   LoupeReport.artifact(report, id)    → one node, children as stubs
//   LoupeReport.read(report, bodyId, offset, length) → a slice of a body
//   LoupeReport.indicators(report, id, deep)         → indicator rows
//   LoupeReport.retainer() / retain(budget, draft)    the contents scan's
//                                       memory budget for the drafts it keeps
//
// `input` is what is known about one analysed file:
//   { findings, name, path?, size?, format: { id, tag }, hashes?,
//     magic?, entropy?, text?, innerSkipped? }
// `text` is the file's own text when its format is text (the body an LLM
// reads); `innerSkipped` says why a container's members were not scanned.
//
// The contents scan (`src/app/app-inner-scan.js`) captures a draft for each
// file it analyses and keeps it on the row (`item.report`); a container's
// draft takes its members' drafts as children. `build` captures the shown
// file the same way and assembles the tree, so the root and every member
// answer the same questions the same way.
//
// Caps: `PARSER_LIMITS.REPORT_*` (SECURITY.md § Parser Limits). Whatever is
// cut is counted in the node's `truncated`.
//
// `report.unavailable` lists what the program that built the report could
// not check (`opts.unavailable(root)`): always empty in the page; the Node
// build (src/node/analyse.js) fills it.
//
// Pure: no DOM, no App. Needs constants.js (IOC, PARSER_LIMITS),
// verdict.js, file-format.js and inner-files.js (the reasons a file was not
// analysed).
// ════════════════════════════════════════════════════════════════════════════

const LoupeReport = (() => {
  const SCHEMA = 'loupe-report';
  const VERSION = 1;
  const RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });
  const KINDS = Object.freeze(['file', 'object', 'macro', 'script', 'decoded', 'stitched']);
  // Metadata keys the tree carries as nodes instead of facts.
  const AS_NODES = Object.freeze({ pdfJavaScripts: true });
  // Scalar fields some renderers keep on findings rather than in metadata.
  const TOP_FACTS = Object.freeze([
    ['lnkTarget', 'Shortcut target'], ['lnkArgs', 'Shortcut arguments'], ['lnkWorkingDir', 'Working directory'],
    ['authResults', 'Authentication-Results'], ['spf', 'SPF'], ['dkim', 'DKIM'], ['dmarc', 'DMARC'],
  ]);
  const MAX_COLUMNS = 32;
  const MIXED_KEY = Object.freeze({ keys: 'mixed' });
  const INCOMPLETE_TEXT = 'Loupe could not read all of this file: what it could not read was not checked. Its detections in category incomplete say what.';
  const MIXED_DETAIL = Object.freeze({ keys: 'mixed', detail: true });

  function limits(opts) {
    const L = (typeof PARSER_LIMITS !== 'undefined') ? PARSER_LIMITS : {};
    const o = (opts && opts.limits) || {};
    return {
      nodes: o.nodes || L.REPORT_MAX_NODES || 2000,
      rows: o.rows || L.REPORT_MAX_ROWS || 300,
      string: o.string || L.REPORT_MAX_STRING || 2000,
      body: o.body || L.REPORT_MAX_BODY || 256 * 1024,
      bytes: o.bytes || L.REPORT_MAX_BYTES || 8 * 1024 * 1024,
    };
  }

  const detectionTypes = () => new Set([IOC.YARA, IOC.PATTERN, IOC.INFO]);
  const sev = (s) => (Object.prototype.hasOwnProperty.call(RANK, s) ? s : 'info');
  const rankOf = (s) => (Object.prototype.hasOwnProperty.call(RANK, s) ? RANK[s] : -1);
  const num = (n) => (typeof n === 'number' && Number.isFinite(n) ? n : null);
  const isBinary = (v) => v instanceof ArrayBuffer || ArrayBuffer.isView(v);
  const isScalar = (v) => v === null || typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v));
  const isPlain = (v) => !!v && typeof v === 'object' && !Array.isArray(v) && !isBinary(v);

  // ── Ids ─────────────────────────────────────────────────────────────────

  function segment(s) {
    const t = String(s == null ? '' : s);
    if (!t) return '%00';
    return t.replace(/[%/#\x00-\x1f\x7f]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0'))
      .replace(/^@/, '%40');
  }

  function unique(used, seg) {
    let s = seg;
    for (let n = 2; used.has(s); n++) s = seg + '~' + n;
    used.add(s);
    return s;
  }

  const join = (base, rel) => (base === '/' ? '/' + rel : base + '/' + rel);

  // ── Small converters ────────────────────────────────────────────────────

  function makeCtx(opts) {
    return { L: limits(opts), cut: null };
  }

  // A cut string as a string of its own: an engine may keep a slice as a
  // view of the whole, which would keep the whole alive in a kept draft.
  const detach = (s) => JSON.parse(JSON.stringify(s));

  function clip(ctx, s) {
    if (s === null || s === undefined) return null;
    const t = String(s);
    if (t.length <= ctx.L.string) return t;
    ctx.cut.strings = (ctx.cut.strings || 0) + 1;
    return detach(t.slice(0, ctx.L.string) + '…');
  }

  function blank(kind, label) {
    return {
      seg: '', kind, name: null, label, path: null, format: null, size: null, hashes: null,
      status: 'part', why: null, severity: null, verdict: null, reason: null, scan: null,
      detections: [], indicators: [], facts: [], bodies: [], cut: {}, children: [],
    };
  }

  // Run `fn` with `ctx.cut` pointing at the draft's own counters.
  function into(ctx, d, fn) {
    const prev = ctx.cut;
    ctx.cut = d.cut;
    try { return fn(); } finally { ctx.cut = prev; }
  }

  function capList(ctx, list, key) {
    if (list.length <= ctx.L.rows) return list;
    ctx.cut[key] = (ctx.cut[key] || 0) + (list.length - ctx.L.rows);
    return list.slice(0, ctx.L.rows);
  }

  function compactJson(v) {
    try {
      return JSON.stringify(v, (k, x) => (isBinary(x) ? '<' + x.byteLength + ' bytes>' : x));
    } catch (_) {
      return '[unserialisable]';
    }
  }

  function cell(ctx, v) {
    if (isBinary(v)) return '<' + v.byteLength + ' bytes>';
    if (isScalar(v)) return typeof v === 'string' ? clip(ctx, v) : v;
    if (v === undefined) return null;
    return clip(ctx, compactJson(v));
  }

  function hashesOf(h) {
    if (!h || typeof h !== 'object') return null;
    const out = {};
    for (const k of ['md5', 'sha1', 'sha256']) {
      if (typeof h[k] === 'string' && /^[0-9a-f]{32,64}$/i.test(h[k])) out[k] = h[k].toLowerCase();
    }
    return Object.keys(out).length ? out : null;
  }

  // The format's display name, always one of Loupe's own labels: by
  // extension when Loupe names that extension, else by detected format.
  // (`FileFormat.label` falls back to the extension itself, which is the
  // file's text.)
  // Nodes that stand for something Loupe made up, not a file with a name
  // of its own: dropped files, a Timeline.
  const SYNTHETIC = Object.freeze({ folder: true, timeline: true });

  function formatOf(name, id, tag) {
    if (!id && !tag) return null;
    let label = 'File';
    if (typeof FileFormat !== 'undefined') {
      const ext = FileFormat.ext(name || '');
      if (SYNTHETIC[id] && FileFormat.FORMAT_LABEL[id]) label = FileFormat.FORMAT_LABEL[id];
      else if (ext && FileFormat.EXT_LABEL[ext] && !(FileFormat.disagrees && FileFormat.disagrees(ext, id))) label = FileFormat.EXT_LABEL[ext];
      else if (tag && FileFormat.FORMAT_LABEL[tag]) label = FileFormat.FORMAT_LABEL[tag];
      else if (id && FileFormat.FORMAT_LABEL[id]) label = FileFormat.FORMAT_LABEL[id];
    }
    return { id: id || null, tag: tag || null, label };
  }

  // A driver in a few words. A rule hit reads better as what the rule
  // describes than as its name.
  function driverReason(d) {
    if (!d) return '';
    if (d.source === 'yara' && d.detail) return String(d.detail).replace(/\s+/g, ' ').trim();
    return Verdict.driverText(d);
  }

  function bodyOf(ctx, d, key, label, lang, text) {
    if (typeof text !== 'string' || !text) return;
    const keep = text.length > ctx.L.body ? detach(text.slice(0, ctx.L.body)) : text;
    if (keep.length < text.length) ctx.cut.bodies = (ctx.cut.bodies || 0) + 1;
    d.bodies.push({ key, label, lang: lang || null, length: text.length, text: keep, truncated: keep.length < text.length });
  }

  // Decoded bytes as text when they read as text: UTF-8, or UTF-16LE (a
  // BOM, or NULs in most odd bytes: an -EncodedCommand payload), with
  // under 10 % control characters in the first 2 000 characters.
  function textOfBytes(bytes) {
    if (!bytes || !bytes.length) return '';
    const n = Math.min(bytes.length, 2000) & ~1;
    let odd = 0;
    for (let i = 1; i < n; i += 2) if (bytes[i] === 0) odd++;
    if (n >= 4 && ((bytes[0] === 0xFF && bytes[1] === 0xFE) || odd / (n / 2) > 0.6)) {
      try {
        const t = new TextDecoder('utf-16le', { fatal: false }).decode(bytes).replace(/^\uFEFF/, '');
        const head = t.slice(0, 2000);
        let ctrl = 0;
        for (let i = 0; i < head.length; i++) {
          const c = head.charCodeAt(i);
          if (c < 32 && c !== 9 && c !== 10 && c !== 13) ctrl++;
        }
        if (head.length && ctrl / head.length < 0.1) return t;
      } catch (_) { /* not UTF-16 after all */ }
    }
    try {
      const dec = new TextDecoder('utf-8', { fatal: true });
      const head = dec.decode(bytes.subarray(0, Math.min(bytes.length, 2000)), { stream: bytes.length > 2000 });
      if (!head.length) return '';
      let ctrl = 0;
      for (let i = 0; i < head.length; i++) {
        const c = head.charCodeAt(i);
        if (c < 32 && c !== 9 && c !== 10 && c !== 13) ctrl++;
      }
      if (ctrl / head.length >= 0.1) return '';
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    } catch (_) {
      return '';
    }
  }

  // ── Rows ────────────────────────────────────────────────────────────────

  function detectionRow(ctx, r, from) {
    const yara = r.type === IOC.YARA;
    const value = r.url != null ? r.url : r.value;
    const row = {
      type: r.type,
      severity: sev(r.severity),
      rule: yara ? clip(ctx, r._yaraRuleName || r.ruleName || null) : null,
      category: yara ? clip(ctx, r._yaraCategory || null) : (r._incomplete ? 'incomplete' : null),
      // A rule hit reads as the rule's description (its author's words);
      // the matched strings stay in the row, out of the report.
      text: clip(ctx, yara ? (r.description || r._yaraRuleName || r.ruleName || value || '') : (value || '')),
      note: clip(ctx, r.note || null),
      from: from || null,
    };
    // A pivot row the analyser made of one of its findings (a host
    // permission beside the sentence about it): the finding's text, which
    // the Summary may let it stand for. Only the analyser says so; text
    // that merely contains another row's never does.
    if (!yara && typeof r._restates === 'string' && r._restates) row.restates = clip(ctx, r._restates);
    return row;
  }

  function indicatorRow(ctx, r, from) {
    const value = r.url != null ? r.url : r.value;
    return {
      type: String(r.type),
      value: clip(ctx, value),
      severity: sev(r.severity),
      note: clip(ctx, r.note || null),
      nicelisted: r._nicelisted ? clip(ctx, r._nicelistSource || 'nicelist') : null,
      from: from || null,
    };
  }

  // Split rows into detections and indicators, the way the Summary does,
  // without the `_inner` mirror rows (those are the children).
  function splitRows(ctx, rows, refOf) {
    const DET = detectionTypes();
    const dets = [];
    const iocs = [];
    const seen = new Set();
    for (const r of rows) {
      if (!r || r._inner || r._iocScanPlaceholder || !r.type) continue;
      const value = r.url != null ? r.url : r.value;
      if (value === null || value === undefined || value === '') continue;
      const from = refOf ? refOf(r) : null;
      if (DET.has(r.type)) { dets.push(detectionRow(ctx, r, from)); continue; }
      const key = r.type + '|' + value;
      if (seen.has(key)) continue;
      seen.add(key);
      iocs.push(indicatorRow(ctx, r, from));
    }
    return { detections: capList(ctx, dets, 'detections'), indicators: capList(ctx, iocs, 'indicators') };
  }

  function yaraHitRows(ctx, hits) {
    return (Array.isArray(hits) ? hits : []).filter(h => h && h.ruleName).map(h => ({
      type: IOC.YARA, severity: sev(h.severity), rule: clip(ctx, h.ruleName), category: null,
      text: clip(ctx, (h.meta && h.meta.description) || h.description || h.ruleName), note: null, from: null,
    }));
  }

  // ── Facts ───────────────────────────────────────────────────────────────

  // `o.keys`: 'loupe' when the title and field names are Loupe's words
  // (the default for groups the model and src/report-facts.js write);
  // 'file' when the title is Loupe's and the names came out of the file
  // (a version-info block); 'mixed' when both may be the file's
  // (metadata keys).
  // `o.detail`: reference data a reader wants after the bodies.
  function groupOpts(g, o) {
    g.keys = o && (o.keys === 'mixed' || o.keys === 'file') ? o.keys : 'loupe';
    g.detail = !!(o && o.detail);
    return g;
  }

  function fieldsGroup(ctx, key, title, pairs, o) {
    const fields = [];
    for (const [k, v] of pairs) {
      if (v === undefined || v === null || v === '' || v === '—') continue;
      if (isBinary(v)) continue;
      fields.push({ key: clip(ctx, k), value: cell(ctx, v) });
    }
    if (!fields.length) return null;
    return groupOpts({ key, title, kind: 'fields', fields: capList(ctx, fields, 'facts') }, o);
  }

  function listGroup(ctx, key, title, values, o) {
    const items = values.filter(v => v !== undefined && v !== null && v !== '' && !isBinary(v)).map(v => cell(ctx, v));
    if (!items.length) return null;
    return groupOpts({ key, title, kind: 'list', items: capList(ctx, items, 'facts') }, o);
  }

  // A table with named columns: `rows` are arrays in column order.
  function columnsGroup(ctx, key, title, columns, rows, o) {
    const cols = columns.slice(0, MAX_COLUMNS).map(c => clip(ctx, c));
    const out = rows.filter(Array.isArray).map(r => cols.map((_, i) => cell(ctx, r[i])));
    if (!out.length) return null;
    return groupOpts({ key, title, kind: 'table', columns: cols, rows: capList(ctx, out, 'facts') }, o);
  }

  // A group from src/report-facts.js.
  function specGroup(ctx, g) {
    const o = { keys: g.keys === 'file' || g.keys === 'mixed' ? g.keys : 'loupe', detail: !!g.detail };
    const title = clip(ctx, g.title);
    if (g.kind === 'fields') return fieldsGroup(ctx, g.key, title, g.pairs || [], o);
    if (g.kind === 'table') return columnsGroup(ctx, g.key, title, g.columns || [], g.rows || [], o);
    if (g.kind === 'list') return listGroup(ctx, g.key, title, g.items || [], o);
    return null;
  }

  function tableGroup(ctx, key, title, objs, o) {
    const cols = [];
    for (const o of objs) {
      for (const k of Object.keys(o)) {
        if (cols.length >= MAX_COLUMNS) break;
        if (!cols.includes(k) && !isBinary(o[k])) cols.push(k);
      }
    }
    if (!cols.length) return null;
    const rows = objs.map(x => cols.map(c => (isBinary(x[c]) ? null : cell(ctx, x[c]))));
    return groupOpts({ key, title, kind: 'table', columns: cols.map(c => clip(ctx, c)), rows: capList(ctx, rows, 'facts') }, o);
  }

  function metadataGroups(ctx, meta, skip, detail) {
    const MIXED = detail ? MIXED_DETAIL : MIXED_KEY;
    const out = [];
    if (!isPlain(meta)) return out;
    const scalars = [];
    for (const k of Object.keys(meta)) {
      if (AS_NODES[k] || (skip && skip[k])) continue;
      const v = meta[k];
      if (v === undefined || v === null || v === '' || v === '—' || isBinary(v)) continue;
      if (isScalar(v)) { scalars.push([k, v]); continue; }
      let g = null;
      if (Array.isArray(v)) {
        if (!v.length) continue;
        if (v.every(isScalar)) g = listGroup(ctx, 'metadata.' + k, k, v, MIXED);
        else if (v.every(isPlain)) g = tableGroup(ctx, 'metadata.' + k, k, v, MIXED);
        else g = listGroup(ctx, 'metadata.' + k, k, v.map(x => (isScalar(x) ? x : compactJson(x))), MIXED);
      } else if (isPlain(v)) {
        g = fieldsGroup(ctx, 'metadata.' + k, k, Object.keys(v).map(x => [x, v[x]]), MIXED);
      } else {
        scalars.push([k, String(v)]);
      }
      if (g) out.push(g);
    }
    const head = fieldsGroup(ctx, 'metadata', 'Metadata', scalars, MIXED);
    if (head) out.unshift(head);
    return out;
  }

  // ── Parts of a file ─────────────────────────────────────────────────────

  function macroDrafts(ctx, f, used) {
    const out = [];
    const auto = new Map();
    for (const a of (Array.isArray(f.autoExec) ? f.autoExec : [])) {
      if (a && typeof a === 'object' && a.module && Array.isArray(a.patterns)) auto.set(a.module, a.patterns);
    }
    for (const m of (Array.isArray(f.modules) ? f.modules : [])) {
      if (!m) continue;
      const d = blank('macro', 'VBA module');
      d.seg = unique(used, '@macro:' + segment(m.name || 'module'));
      into(ctx, d, () => {
        d.name = clip(ctx, m.name || null);
        const pats = auto.get(m.name);
        if (pats && pats.length) {
          const g = listGroup(ctx, 'autoExec', 'Runs automatically / suspicious calls', pats);
          if (g) d.facts.push(g);
        }
        if (typeof m.source === 'string') d.size = m.source.length;
        bodyOf(ctx, d, 'source', 'VBA source', 'vba', m.source);
      });
      out.push(d);
    }
    return out;
  }

  function scriptDrafts(ctx, f, used, more) {
    const out = [];
    const js = f.metadata && Array.isArray(f.metadata.pdfJavaScripts) ? f.metadata.pdfJavaScripts : [];
    js.forEach((s, i) => {
      if (!s) return;
      const d = blank('script', 'PDF JavaScript #' + (i + 1));
      d.seg = unique(used, '@script:' + (i + 1));
      into(ctx, d, () => {
        d.name = clip(ctx, s.trigger || null);
        d.size = num(s.size);
        const g = fieldsGroup(ctx, 'script', 'Script', [['Trigger', s.trigger], ['Size', s.size], ['Hash', s.hash]]);
        if (g) d.facts.push(g);
        const sus = listGroup(ctx, 'suspicious', 'Suspicious patterns', Array.isArray(s.suspicious) ? s.suspicious : []);
        if (sus) d.facts.push(sus);
        bodyOf(ctx, d, 'source', 'Script source', 'javascript', s.source);
      });
      out.push(d);
    });
    // Scripts other formats carry (src/report-facts.js): an AutoHotkey
    // script compiled into a PE, an MSI custom action's inline script.
    for (const s of (Array.isArray(more) ? more : [])) {
      const d = blank('script', s.label || 'Script');
      d.seg = unique(used, '@script:' + (out.length + 1));
      into(ctx, d, () => {
        d.label = clip(ctx, d.label);
        d.name = clip(ctx, s.name || null);
        d.size = s.text.length;
        for (const g of (s.groups || [])) {
          const x = specGroup(ctx, g);
          if (x) d.facts.push(x);
        }
        bodyOf(ctx, d, 'source', 'Script source', s.lang || null, s.text);
      });
      out.push(d);
    }
    return out;
  }

  // Decoded layers, each under the one it was decoded from. `refs` maps
  // each finding to its path relative to the file, for indicator rows that
  // point back at it.
  function decodedDrafts(ctx, list, prefix, refs) {
    const out = [];
    const used = new Set();
    let i = 0;
    for (const ef of (Array.isArray(list) ? list : [])) {
      if (!ef || ef._detectionOnly) continue;
      i++;
      const chain = Array.isArray(ef.chain) && ef.chain.length ? ef.chain.join(' → ') : (ef.encoding || 'decoded');
      const d = blank('decoded', 'Decoded ' + chain);
      d.seg = unique(used, '@decoded:' + i);
      const rel = prefix ? prefix + '/' + d.seg : d.seg;
      refs.set(ef, rel);
      into(ctx, d, () => {
        d.label = clip(ctx, d.label);
        d.severity = sev(ef.severity);
        d.size = num(ef.decodedSize) != null ? ef.decodedSize : (ef.decodedBytes ? ef.decodedBytes.length : null);
        const cls = ef.classification || {};
        const g = fieldsGroup(ctx, 'decoded', 'Decoding', [
          ['Encoding', ef.encoding], ['Chain', chain], ['Technique', ef.technique],
          ['Found in', ef._source === 'macros' ? 'the macros' : null],
          ['Offset', num(ef.offset)], ['Length', num(ef.length)], ['Decoded size', num(ef.decodedSize)],
          ['Entropy', num(ef.entropy) != null ? Math.round(ef.entropy * 1000) / 1000 : null],
          ['Hint', typeof ef.hint === 'string' ? ef.hint : null],
          ['Type', cls.type || null], ['Extension', cls.ext || null],
        ]);
        if (g) d.facts.push(g);
        const rows = splitRows(ctx, Array.isArray(ef.iocs) ? ef.iocs : [], null);
        d.detections = capList(ctx, rows.detections.concat(yaraHitRows(ctx, ef._yaraHits)), 'detections');
        d.indicators = rows.indicators;
        const text = (typeof ef._deobfuscatedText === 'string' && ef._deobfuscatedText)
          ? ef._deobfuscatedText : textOfBytes(ef.decodedBytes);
        bodyOf(ctx, d, 'decoded', 'Decoded text', null, text);
      });
      d.children = decodedDrafts(ctx, ef.innerFindings, rel, refs);
      out.push(d);
    }
    return out;
  }

  function stitchedDraft(ctx, f, used) {
    const r = f.reconstructedScript;
    if (!r || typeof r.text !== 'string' || !r.text || !Array.isArray(r.spans) || r.spans.length < 2) return null;
    const d = blank('stitched', 'Reassembled script');
    d.seg = unique(used, '@stitched');
    into(ctx, d, () => {
      d.severity = sev(r.severity);
      let text = r.text;
      for (const s of [r.sentinelOpen, r.sentinelClose]) if (typeof s === 'string' && s) text = text.split(s).join('');
      d.size = text.length;
      const cov = r.coverage || {};
      const g = fieldsGroup(ctx, 'reassembly', 'Reassembly', [
        ['Spans', r.spans.length], ['Coverage', num(cov.ratio) != null ? Math.round(cov.ratio * 1000) / 1000 : null],
        ['Bytes replaced', num(cov.bytesReplaced)], ['Source bytes', num(cov.sourceBytes)],
        ['Overlaps resolved', Array.isArray(r.collisions) && r.collisions.length ? r.collisions.length : null],
        ['Truncated', r.truncated ? true : null], ['Hash', r.reconstructedHash],
      ]);
      if (g) d.facts.push(g);
      const tech = listGroup(ctx, 'techniques', 'Techniques', Array.isArray(r.techniques) ? r.techniques : []);
      if (tech) d.facts.push(tech);
      d.detections = capList(ctx, yaraHitRows(ctx, r.yaraHits), 'detections');
      d.indicators = splitRows(ctx, Array.isArray(r.novelIocs) ? r.novelIocs : [], null).indicators;
      bodyOf(ctx, d, 'source', 'Reassembled script', null, text);
    });
    return d;
  }

  // A member the scan analysed but whose detail was not kept, or one it
  // did not analyse: what its row knows.
  function memberStub(ctx, it) {
    const d = blank('file', 'File');
    d.name = clip(ctx, it.name || InnerFilesBase(it.path));
    d.path = clip(ctx, it.path);
    d.size = num(it.size) || null;
    if (it.status === 'done') {
      d.status = it.incomplete ? 'incomplete' : 'analysed';
      d.format = formatOf(it.name, it.dispatchId || null, it.format || null);
      if (d.format) d.label = d.format.label;
      d.severity = RANK[it.tier] ? it.tier : 'low';
      const drivers = (Array.isArray(it.drivers) ? it.drivers : []).map(x => ({
        source: x.source, severity: sev(x.severity), label: clip(ctx, x.label), detail: null, node: null,
      }));
      d.verdict = {
        tier: d.severity, rendererTier: null, explained: null, rendererExplained: null,
        driverCount: drivers.length, drivers,
      };
      d.reason = clip(ctx, it.reason || null);
      d.cut.detail = true;
      // A container whose own files the scan has not reached yet (it goes
      // level by level): its verdict is not final.
      const n = num(it.waiting);
      if (n) d.scan = { state: 'pending', why: null, total: n, analysed: 0, skipped: 0, limit: null };
    } else {
      d.status = it.status === 'pending' ? 'pending' : 'skipped';
      d.why = it.status === 'pending' ? null : (it.why || 'error');
    }
    return d;
  }

  function InnerFilesBase(path) {
    const parts = String(path || '').split(/[\\/]/);
    return parts[parts.length - 1] || String(path || '');
  }

  // The members of a container: the rows the contents scan filled in, then
  // anything listed it has not reached. Records (`{ path, it }`, `it` an
  // item or a stub's fields); a record is made into a draft only when a
  // node can list it (`placeMembers`).
  function memberList(f, input, listedOverride) {
    const out = [];
    const have = new Set();
    const items = f.inner && Array.isArray(f.inner.items) ? f.inner.items : [];
    for (const it of items) {
      if (!it) continue;
      have.add(it.path);
      out.push({ path: it.path, it });
    }
    const listed = listedOverride ? [] : (Array.isArray(f._innerFiles) ? f._innerFiles : []);
    const scanDone = f.inner && f.inner.state === 'done';
    for (const e of listed) {
      if (!e || have.has(e.path)) continue;
      have.add(e.path);
      let stub;
      if (input.innerSkipped) stub = { path: e.path, name: e.name, size: e.size, status: 'skipped', why: input.innerSkipped };
      else if (e.skip) stub = { path: e.path, name: e.name, size: e.size, status: 'skipped', why: e.skip };
      else if (!scanDone) stub = { path: e.path, name: e.name, size: e.size, status: 'pending' };
      else continue;
      out.push({ path: e.path, it: stub });
    }
    return out;
  }

  // A member record's draft: its node from the scan, else a stub of its row.
  function memberDraft(ctx, m) {
    const it = m.it;
    const d = it.report ? Object.assign({}, it.report) : memberStub(ctx, it);
    // Its place in this container, whatever it was captured as.
    d.path = clip(ctx, it.path);
    d.seg = m.seg;
    return d;
  }

  // What `memberDraft` would count as cut strings, without making it.
  function memberClips(ctx, it) {
    const over = (s) => (s !== null && s !== undefined && String(s).length > ctx.L.string ? 1 : 0);
    if (it.report) return over(it.path);
    let n = over(it.name || InnerFilesBase(it.path)) + over(it.path) * 2;
    if (it.status === 'done') {
      n += over(it.reason || null);
      for (const x of (Array.isArray(it.drivers) ? it.drivers : [])) n += over(x.label);
    }
    return n;
  }

  // Whether a member's node is one `build` lists after the others (not
  // analysed, or not yet).
  function memberUnread(it) {
    const st = it.report ? it.report.status : (it.status === 'done' ? 'analysed' : it.status === 'pending' ? 'pending' : 'skipped');
    return st === 'skipped' || st === 'pending';
  }

  // `list` (member records) as drafts, as many as a node can list: `build`
  // lists at most `rows` children of a node, the ones analysed first, so a
  // member past `rows` in that order among the members alone is past it
  // among all the node's children too, and is never listed. Those are
  // counted (`trimmed`, added to the node's cut children), not made: a
  // container of thousands of files not analysed does not keep a draft for
  // each. Returns the drafts, in the list's order.
  function memberDrafts(ctx, d, list) {
    let keep = list;
    if (list.length > ctx.L.rows) {
      const first = new Set(list.filter(m => !memberUnread(m.it)).concat(list.filter(m => memberUnread(m.it))).slice(0, ctx.L.rows));
      keep = list.filter(m => first.has(m));
      for (const m of list) if (!first.has(m)) ctx.cut.strings = (ctx.cut.strings || 0) + memberClips(ctx, m.it);
      d.trimmed = (d.trimmed || 0) + (list.length - keep.length);
      if (!ctx.cut.strings) delete ctx.cut.strings;
    }
    return keep.map(m => memberDraft(ctx, m));
  }

  // `listed`: how many files the container lists, when the caller knows
  // it and its list is not on `f` (a container the contents scan held).
  // `inner.unreached`: files listed that the scan never reached (a limit
  // was spent), with no row each.
  function scanOf(f, input, listed) {
    const n = Number.isFinite(listed) ? listed : (Array.isArray(f._innerFiles) ? f._innerFiles.length : 0);
    if (!n && !(f.inner && f.inner.items && f.inner.items.length)) return null;
    if (input.innerSkipped) {
      return { state: 'skipped', why: input.innerSkipped, total: n, analysed: 0, skipped: 0, limit: null };
    }
    if (!f.inner) return { state: 'pending', why: null, total: n, analysed: 0, skipped: 0, limit: null };
    const items = Array.isArray(f.inner.items) ? f.inner.items : [];
    const analysed = items.filter(it => it && it.status === 'done').length;
    const total = Math.max(n, num(f.inner.total) || 0, items.length);
    const unreached = Math.min(Math.max(0, num(f.inner.unreached) || 0), Math.max(0, total - items.length));
    return {
      state: f.inner.state === 'done' ? 'done' : 'running', why: null,
      total, analysed, skipped: items.length - analysed + unreached, limit: f.inner.limit || null,
    };
  }

  function objectDraft(ctx, o, used) {
    const d = blank('object', 'Embedded OLE object #' + ((o.index | 0) + 1));
    d.seg = unique(used, '@object:' + ((o.index | 0) + 1));
    into(ctx, d, () => {
      d.name = clip(ctx, o.className || null);
      d.size = num(o.size);
      let top = -1;
      for (const v of (o.verdicts || [])) top = Math.max(top, rankOf(v.severity));
      d.severity = top >= 0 ? Object.keys(RANK).find(k => RANK[k] === top) : null;
      d.detections = capList(ctx, (o.verdicts || []).map(v => ({
        type: IOC.PATTERN, severity: sev(v.severity), rule: null, category: null,
        text: clip(ctx, v.label), note: null, from: null,
      })), 'detections');
      d.indicators = splitRows(ctx, (o.iocs || []).map(i => ({ type: i.type, url: i.value, severity: i.severity })), null).indicators;
      const g = fieldsGroup(ctx, 'object', 'Object', [
        ['Source', o.source], ['Kind', o.kind], ['Class', o.className], ['Declared class', o.declaredClass],
        ['CLSID', o.clsid], ['Flags', Array.isArray(o.flags) && o.flags.length ? o.flags.join(', ') : null],
      ]);
      if (g) d.facts.push(g);
      const det = listGroup(ctx, 'details', 'Details', Array.isArray(o.details) ? o.details : []);
      if (det) d.facts.push(det);
    });
    return d;
  }

  // ── Capture one file ────────────────────────────────────────────────────
  //
  // In two steps. `captureOwn` reads what the file's own analysis left: its
  // facts, bodies, macros, scripts, decoded layers, embedded objects and
  // rows. `captureFinish` adds what depends on the files inside it and on
  // rows written after its analysis: its members, its scan, its verdict
  // and those rows. `capture` is both at once. The contents scan captures
  // a container's own part as soon as it is analysed and finishes it once
  // its files are done (src/app/app-inner-scan.js), so the container's
  // findings need not be kept meanwhile; the draft is the one `capture`
  // makes of the findings with everything on them.

  // Rows split as `splitRows` does, kept in parts so that rows written
  // later can be put where they would have been: `ext` (externalRefs),
  // `str` (interestingStrings). Each part keeps the first `rows` of its
  // detections and of its indicators and counts them all; indicators are
  // told apart across both parts, as one list.
  function rowPart(ctx, rows, refOf, seen) {
    const DET = detectionTypes();
    const part = { dets: [], nDets: 0, iocs: [], nIocs: 0 };
    for (const r of rows) {
      if (!r || r._inner || r._iocScanPlaceholder || !r.type) continue;
      const value = r.url != null ? r.url : r.value;
      if (value === null || value === undefined || value === '') continue;
      const from = refOf ? refOf(r) : null;
      if (DET.has(r.type)) {
        const row = detectionRow(ctx, r, from);
        if (part.nDets++ < ctx.L.rows) part.dets.push(row);
        continue;
      }
      const key = r.type + '|' + value;
      if (seen.has(key)) continue;
      seen.add(key);
      const row = indicatorRow(ctx, r, from);
      if (part.nIocs++ < ctx.L.rows) part.iocs.push(row);
    }
    return part;
  }

  // The parts as the node's lists: `capList` over their concatenation.
  function rowsOf(ctx, d, parts, base) {
    const join = (key, n) => {
      const all = [];
      let total = 0;
      for (const p of parts) { for (const r of p[key]) if (all.length < ctx.L.rows) all.push(r); total += p[n]; }
      return { list: all, over: Math.max(0, total - ctx.L.rows) };
    };
    const det = join('dets', 'nDets');
    const ioc = join('iocs', 'nIocs');
    const set = (key, n) => { if (n > 0) d.cut[key] = n; else delete d.cut[key]; };
    set('detections', (base.detections || 0) + det.over);
    set('indicators', (base.indicators || 0) + ioc.over);
    d.detections = det.list;
    d.indicators = ioc.list;
  }

  // A native binary's scored reasons as a facts group (the verdict band's
  // "why"). A column no row fills (a reason given with its tier has no
  // score and no category) is left out. `has`: which columns some row
  // fills.
  const REASON_COLS = [['Reason', r => r.label], ['Severity', r => r.severity || null], ['Category', r => r.category || null], ['Score', r => num(r.delta)]];
  function reasonCols(rows, has) {
    const out = has ? has.slice() : [true, true, false, false];
    for (const r of rows) {
      for (let i = 2; i < REASON_COLS.length; i++) {
        if (!out[i]) { const v = REASON_COLS[i][1](r); if (v != null && v !== 0) out[i] = true; }
      }
    }
    return out;
  }

  function captureOwn(input, opts) {
    const ctx = makeCtx(opts);
    const inp = input || {};
    const f = inp.findings || {};
    const d = blank('file', 'File');
    ctx.cut = d.cut;
    d.status = 'analysed';
    d.name = clip(ctx, inp.name || InnerFilesBase(inp.path) || null);
    d.path = inp.path != null ? clip(ctx, inp.path) : null;
    const fmt = inp.format || {};
    d.format = formatOf(inp.name, fmt.id || null, fmt.tag || null);
    // The plain-text reader took bytes that are not text: data.
    if (d.format && d.format.id === 'plaintext' && f.binaryData === true) d.format.label = 'Binary data';
    if (d.format) d.label = d.format.label;
    d.size = num(inp.size);
    d.hashes = hashesOf(inp.hashes);

    // Children other than the members, in the order they read best:
    // the objects that carry some members, macros, scripts, decoded
    // layers, the reassembled script. Their segments all start with `@`,
    // which a member's never does (`segment`), so the members are given
    // theirs apart (`captureFinish`).
    const used = new Set();
    const objects = [];
    for (const o of (Array.isArray(f.oleObjects) ? f.oleObjects : [])) {
      if (!o) continue;
      objects.push({ draft: objectDraft(ctx, o, used), payloads: Array.isArray(o.payloads) ? o.payloads.slice() : [] });
    }
    // What the format knows, from src/report-facts.js.
    const known = (typeof ReportFacts !== 'undefined')
      ? ReportFacts.collect(f, inp) : { groups: [], scripts: [], bodies: [], skipMetadata: [], metadataDetail: false };
    const macros = macroDrafts(ctx, f, used);
    const scripts = scriptDrafts(ctx, f, used, known.scripts);
    const refs = new Map();
    const decoded = decodedDrafts(ctx, f.encodedContent, '', refs);
    for (const x of decoded) x.seg = unique(used, x.seg);
    const stitched = stitchedDraft(ctx, f, used);
    d.children = objects.map(o => o.draft).concat(macros, scripts, decoded, stitched ? [stitched] : []);

    // Rows. One that came from a decoded layer, the reassembled script or
    // an embedded object points at that node (`from`).
    const objAt = new Map(objects.map(o => [o.draft.seg.replace(/^@object:/, ''), o.draft.seg]));
    const stitchedSeg = stitched ? stitched.seg : null;
    const rowFrom = (r) => {
      if (r._encodedFinding && refs.has(r._encodedFinding)) return refs.get(r._encodedFinding);
      if (r._fromReassembly && stitchedSeg) return stitchedSeg;
      const m = r.type === IOC.PATTERN && /^OLE object #(\d+): /.exec(String(r.url || ''));
      if (m && objAt.has(m[1])) return objAt.get(m[1]);
      return null;
    };
    const base = { detections: d.cut.detections || 0, indicators: d.cut.indicators || 0 };
    const seen = new Set();
    const parts = {
      ext: rowPart(ctx, f.externalRefs || [], rowFrom, seen),
      str: rowPart(ctx, f.interestingStrings || [], rowFrom, seen),
    };
    rowsOf(ctx, d, [parts.ext, parts.str], base);
    if (f._iocTruncation && f._iocTruncation.droppedByType instanceof Map) {
      let n = 0;
      for (const c of f._iocTruncation.droppedByType.values()) n += c || 0;
      if (n) d.cut.sweep = n;
    }
    // Where a driver links: the node a decoded payload or a row came from.
    const decodedAt = new Map();
    for (const ef of (Array.isArray(f.encodedContent) ? f.encodedContent : [])) {
      if (!ef || !refs.has(ef)) continue;
      const chain = Array.isArray(ef.chain) && ef.chain.length ? ef.chain.join(' → ') : '';
      const key = 'Decoded content: ' + (chain || ef.encoding || 'encoded payload') + '|' + ef.severity;
      if (!decodedAt.has(key)) decodedAt.set(key, refs.get(ef));
    }
    const rowAt = new Map();
    for (const r of (f.externalRefs || [])) {
      const at = r && !r._inner ? rowFrom(r) : null;
      const label = r ? String(r.url || r.value || r.note || '').trim() : '';
      if (at && label && !rowAt.has(label)) rowAt.set(label, at);
    }

    // Facts.
    const facts = [];
    const fileFacts = fieldsGroup(ctx, 'file', 'File', [
      ['Magic', inp.magic && inp.magic !== 'Unknown' ? inp.magic : null],
      ['Entropy', num(inp.entropy) != null ? Math.round(inp.entropy * 1000) / 1000 : null],
    ], { detail: true });
    if (fileFacts) facts.push(fileFacts);
    if (f.hasMacros) {
      const g = fieldsGroup(ctx, 'macros', 'Macros', [
        ['Modules', Array.isArray(f.modules) ? f.modules.length : null],
        ['Size', num(f.macroSize)], ['Hash', f.macroHash || null],
      ]);
      if (g) facts.push(g);
    }
    const top = fieldsGroup(ctx, 'findings', 'Details', TOP_FACTS.map(([k, label]) => [label, f[k]]));
    if (top) facts.push(top);
    const reasonsAt = facts.length;
    const reasonRows = (Array.isArray(f.riskReasons) ? f.riskReasons : []).filter(isPlain);
    const has = reasonCols(reasonRows);
    let rg = null;
    if (reasonRows.length) {
      const cols = REASON_COLS.filter((c, i) => has[i]);
      rg = columnsGroup(ctx, 'riskReasons', 'Risk reasons', cols.map(c => c[0]), reasonRows.map(r => cols.map(c => c[1](r))));
      if (rg) facts.push(rg);
    }
    // A gauge read within the verdict's range (a native binary's risk
    // score): read again for the verdict `captureFinish` computes.
    let gauge = null;
    for (const g of known.groups) {
      const x = specGroup(ctx, g);
      if (x) facts.push(x);
      if (x && g.gauge && Array.isArray(x.fields)) {
        const field = x.fields.find(fl => fl.key === g.gauge.field);
        if (field && Number.isFinite(g.gauge.raw)) gauge = { field, raw: g.gauge.raw };
      }
    }
    const skip = {};
    if (Array.isArray(f.oleObjects) && f.oleObjects.length) skip.embeddedObjects = true;
    for (const k of known.skipMetadata) skip[k] = true;
    d.facts = facts.concat(metadataGroups(ctx, f.metadata, skip, known.metadataDetail));

    for (const b of known.bodies) bodyOf(ctx, d, b.key, b.label, b.lang, b.text);
    // The file's own text, unless its format says the bodies above stand
    // in for it (`findings.reportFileText === false`: an email).
    if (f.reportFileText !== false) {
      bodyOf(ctx, d, 'text', 'File text', null, typeof inp.text === 'string' ? inp.text : '');
    }
    return {
      d, ctx, objects, parts, base, rowFrom: { objAt }, decodedAt, rowAt,
      reasons: { rows: reasonRows.slice(0, ctx.L.rows), n: reasonRows.length, has, at: reasonsAt, group: rg }, gauge,
    };
  }

  // `x`: { findings (what the verdict is computed over: the file's
  // findings, or what the contents scan kept of them with what came after),
  // members (member records, `memberList`), listed (the count of files it
  // lists, when not on `findings`), innerSkipped, extra: rows written on
  // the file after its analysis ({ externalRefs, interestingStrings,
  // riskReasons }), already on `findings` for the verdict }.
  function captureFinish(own, x) {
    const d = own.d;
    const ctx = own.ctx;
    ctx.cut = d.cut;
    const f = x.findings || {};
    const extra = x.extra || null;
    d.scan = scanOf(f, { innerSkipped: x.innerSkipped || null }, x.listed);

    // The members: those an embedded object carries under it, the others
    // first among the children. A draft the scan's memory budget cut to
    // its row keeps only its members and objects (`retain`).
    const members = x.members || [];
    const byPath = new Map(members.map(m => [m.path, m]));
    const placed = new Map(); // member path → path relative to this file
    const liveObjects = own.objects.filter(o => d.children.includes(o.draft));
    for (const o of own.objects) {
      const inner = new Set();
      const kids = [];
      for (const p of o.payloads) {
        const m = byPath.get(p);
        if (!m || m.taken) continue;
        m.taken = true;
        m.seg = unique(inner, segment(p));
        placed.set(p, o.draft.seg + '/' + m.seg);
        kids.push(m);
      }
      o.draft.children = memberDrafts(ctx, o.draft, kids);
    }
    const used = new Set();
    const direct = [];
    for (const m of members) {
      if (m.taken) continue;
      m.seg = unique(used, segment(m.path));
      placed.set(m.path, m.seg);
      direct.push(m);
    }
    const others = d.children.filter(c => !own.objects.some(o => o.draft === c));
    d.children = memberDrafts(ctx, d, direct).concat(liveObjects.map(o => o.draft), others);

    // Rows written after the analysis come after its externalRefs, as
    // they would have on its findings. A draft cut to its row keeps none.
    // (`retain` marks a draft it cut to its row: `cut.detail`.)
    const cutToRow = !!d.cut.detail;
    if (extra && !cutToRow && ((extra.externalRefs && extra.externalRefs.length) || (extra.interestingStrings && extra.interestingStrings.length))) {
      const objAt = own.rowFrom.objAt;
      const refOf = (r) => {
        const m = r.type === IOC.PATTERN && /^OLE object #(\d+): /.exec(String(r.url || ''));
        return m && objAt.has(m[1]) ? objAt.get(m[1]) : null;
      };
      // Indicators already listed are not listed again (the parts kept
      // the first `rows` of each; a reader writes detections).
      const seen = new Set(own.parts.ext.iocs.concat(own.parts.str.iocs).map(r => r.type + '|' + r.value));
      const ext2 = rowPart(ctx, extra.externalRefs || [], refOf, seen);
      const str2 = rowPart(ctx, extra.interestingStrings || [], refOf, seen);
      rowsOf(ctx, d, [own.parts.ext, ext2, own.parts.str, str2], own.base);
      for (const r of (extra.externalRefs || [])) {
        const at = r && !r._inner ? refOf(r) : null;
        const label = r ? String(r.url || r.value || r.note || '').trim() : '';
        if (at && label && !own.rowAt.has(label)) own.rowAt.set(label, at);
      }
    }
    // A reason written after the analysis (a reader that raised the
    // tier): the group again, its cells counted once (those of the rows
    // already in it were counted when it was made).
    const addReasons = extra && !cutToRow && Array.isArray(extra.riskReasons) ? extra.riskReasons.filter(isPlain) : [];
    if (addReasons.length) {
      const was = own.reasons;
      const has = reasonCols(addReasons, was.has);
      const cols = REASON_COLS.filter((c, i) => has[i]);
      const quiet = { L: ctx.L, cut: {} };
      const rows = was.rows.map(r => cols.map(c => cell(quiet, c[1](r))))
        .concat(addReasons.map(r => cols.map(c => cell(ctx, c[1](r)))));
      const over0 = Math.max(0, was.n - ctx.L.rows);
      const over1 = Math.max(0, was.n + addReasons.length - ctx.L.rows);
      if (over1 > over0) d.cut.facts = (d.cut.facts || 0) + (over1 - over0);
      const g = groupOpts({ key: 'riskReasons', title: 'Risk reasons', kind: 'table', columns: cols.map(c => clip(was.group ? quiet : ctx, c[0])), rows: rows.slice(0, ctx.L.rows) });
      const i = was.group ? d.facts.indexOf(was.group) : -1;
      if (i >= 0) d.facts[i] = g;
      else d.facts.splice(Math.min(was.at, d.facts.length), 0, g);
      was.group = g;
      was.rows = was.rows.concat(addReasons).slice(0, ctx.L.rows);
      was.n += addReasons.length;
      was.has = has;
    }

    // Verdict: the same call the contents scan makes for its row. A
    // driver links to the node it came from: a member, a decoded layer, an
    // embedded object or the reassembled script.
    const v = Verdict.compute(f);
    const innerAt = new Map();
    for (const it of (f.inner && Array.isArray(f.inner.items) ? f.inner.items : [])) {
      if (it && placed.has(it.path)) innerAt.set(Verdict.innerLabel(it), placed.get(it.path));
    }
    const linkOf = (y) => {
      if (y.source === 'inner') return innerAt.get(y.label) || null;
      if (y.source === 'decoded') return own.decodedAt.get(y.label + '|' + y.severity) || null;
      if (y.source === 'finding') return own.rowAt.get(y.label) || null;
      return null;
    };
    d.severity = v.tier;
    d.verdict = {
      tier: v.tier, rendererTier: v.rendererTier, explained: v.explained,
      rendererExplained: v.rendererExplained, driverCount: v.driverCount,
      drivers: v.drivers.map(y => ({
        source: y.source, severity: sev(y.severity), label: clip(ctx, y.label),
        detail: clip(ctx, y.detail || null), node: linkOf(y),
      })),
    };
    d.reason = v.drivers.length ? clip(ctx, driverReason(v.drivers[0])) : null;
    // Analysed, but not all of it could be read (`analysisIncomplete`, a
    // file inside that could not be read): the rows say what.
    d.status = Array.isArray(v.incomplete) && v.incomplete.length ? 'incomplete' : 'analysed';
    if (own.gauge && typeof BinaryVerdict !== 'undefined' && BinaryVerdict.gauge) {
      own.gauge.field.value = BinaryVerdict.gauge(own.gauge.raw, v.tier) + ' / 100';
    }
    return d;
  }

  function capture(input, opts) {
    const inp = input || {};
    const f = inp.findings || {};
    return captureFinish(captureOwn(inp, opts), {
      findings: f, members: memberList(f, inp), innerSkipped: inp.innerSkipped || null,
    });
  }

  // ── The contents scan's budget ──────────────────────────────────────────

  // What a draft keeps on its own: its rows and facts, and the bodies of
  // its parts. A member's draft is counted when that member is retained.
  function ownParts(d, isRoot, acc) {
    const a = acc || { size: 0, bodies: [] };
    if (!isRoot && d.kind === 'file') return a;
    a.size += 256 + JSON.stringify([d.name, d.label, d.path, d.format, d.hashes, d.verdict, d.reason,
      d.scan, d.detections, d.indicators, d.facts]).length;
    for (const b of d.bodies) {
      a.size += 96 + JSON.stringify(b.text).length;
      a.bodies.push(b);
    }
    for (const c of d.children) ownParts(c, false, a);
    return a;
  }

  function retainer(opts) {
    return { cap: limits(opts).bytes, used: 0, entries: [], seq: 0, byDraft: new WeakMap() };
  }

  function dropBody(b) {
    if (!b.text) return 0;
    const n = JSON.stringify(b.text).length;
    b.text = '';
    b.truncated = true;
    b.dropped = true;
    return n;
  }

  // Keep `draft` within the scan's budget. Over it, the bodies of files
  // rated no higher than this one go first (least severe, most recent
  // first); if that is not enough, this draft keeps only what its row
  // shows. Returns the draft to keep.
  // A draft retained before (a container's own part, which the contents
  // scan retains when the container is analysed and again once it is
  // finished: `captureFinish`) is counted again at its size and rank now,
  // as the latest.
  function retain(budget, draft) {
    const own = ownParts(draft, true);
    const rank = rankOf(draft.severity);
    if (!Number.isFinite(budget.seq)) budget.seq = budget.entries.length;
    let entry = budget.byDraft ? budget.byDraft.get(draft) : null;
    if (entry) {
      budget.used += own.size - entry.size;
      entry.size = own.size;
      entry.rank = rank;
      entry.bodies = own.bodies;
      entry.order = budget.seq++;
    } else {
      entry = { draft, rank, bodies: own.bodies, size: own.size, order: budget.seq++ };
      budget.entries.push(entry);
      if (budget.byDraft) budget.byDraft.set(draft, entry);
      budget.used += own.size;
    }
    if (budget.used <= budget.cap) return draft;
    const cands = budget.entries.filter(e => e.rank <= rank)
      .sort((a, b) => (a.rank - b.rank) || (b.order - a.order));
    for (const e of cands) {
      for (const b of e.bodies) {
        if (budget.used <= budget.cap) break;
        const n = dropBody(b);
        if (n) {
          budget.used -= n;
          e.draft.cut.bodies = (e.draft.cut.bodies || 0) + 1;
        }
      }
      if (budget.used <= budget.cap) return draft;
    }
    // Still over: this file keeps what its row shows, and its members.
    const before = ownParts(draft, true).size;
    draft.detections = [];
    draft.indicators = [];
    draft.facts = [];
    draft.bodies = [];
    draft.children = draft.children.filter(c => c.kind === 'file' || c.kind === 'object');
    for (const c of draft.children) {
      if (c.kind === 'object') { c.detections = []; c.indicators = []; c.facts = []; }
    }
    draft.cut.detail = true;
    budget.used -= before - ownParts(draft, true).size;
    return draft;
  }

  // ── Build ───────────────────────────────────────────────────────────────

  function emptyNode() {
    return {
      id: '', parent: null, kind: 'file', name: null, label: '', path: null, format: null,
      size: null, hashes: null, analysis: null, severity: null, verdict: null, reason: null,
      scan: null, counts: null, detections: [], indicators: [], facts: [], bodies: [],
      truncated: null, children: [],
    };
  }

  function build(input, opts) {
    const o = opts || {};
    const L = limits(o);
    const rootDraft = capture(input, o);
    rootDraft.seg = '';

    // Which drafts make it: level by level, so a deep chain cannot crowd
    // out the top of the tree. A node lists at most `rows` children; one
    // with more lists the files analysed first (in their order, as all
    // children are), so a container read past a limit of the contents
    // scan shows what was read, wherever its lister placed it.
    const keep = new Set([rootDraft]);
    const cutChildren = new Map();
    const unread = (c) => c.kind === 'file' && (c.status === 'skipped' || c.status === 'pending');
    const readFirst = (list) => (list.length > L.rows ? list.filter(c => !unread(c)).concat(list.filter(unread)) : list);
    let queue = [rootDraft];
    while (queue.length) {
      const next = [];
      for (const dr of queue) {
        let n = 0;
        for (const c of readFirst(dr.children)) {
          if (n >= L.rows || keep.size >= L.nodes) {
            cutChildren.set(dr, (cutChildren.get(dr) || 0) + 1);
            continue;
          }
          keep.add(c);
          next.push(c);
          n++;
        }
      }
      queue = next;
    }

    const bodies = {};
    const byId = new Map();
    const files = []; // [node, draft] for every file node
    const walk = (dr, parentId) => {
      const node = emptyNode();
      const id = parentId === null ? '/' : join(parentId, dr.seg);
      node.id = id;
      node.parent = parentId;
      node.kind = dr.kind;
      node.name = dr.name;
      node.label = dr.label;
      node.path = dr.path;
      node.format = dr.format;
      node.size = dr.size;
      node.hashes = dr.hashes;
      node.analysis = {
        status: dr.status,
        why: dr.why || null,
        text: dr.why && typeof InnerFiles !== 'undefined' && InnerFiles.WHY[dr.why] ? InnerFiles.WHY[dr.why]
          : dr.status === 'incomplete' ? INCOMPLETE_TEXT : null,
      };
      node.severity = dr.severity;
      node.verdict = dr.verdict ? Object.assign({}, dr.verdict, { drivers: dr.verdict.drivers.map(x => Object.assign({}, x)) }) : null;
      node.reason = dr.reason;
      node.scan = dr.scan;
      node.detections = dr.detections.map(r => Object.assign({}, r));
      node.indicators = dr.indicators.map(r => Object.assign({}, r));
      node.facts = dr.facts;
      const cut = Object.assign({}, dr.cut);
      node.bodies = dr.bodies.map((b) => {
        const bid = id + '#' + b.key;
        if (b.text) bodies[bid] = b.text;
        return {
          id: bid, key: b.key, label: b.label, lang: b.lang, length: b.length,
          kept: b.text ? b.text.length : 0, truncated: !!b.truncated,
        };
      });
      // Members `captureFinish` did not make: past what a node lists.
      const cc = (cutChildren.get(dr) || 0) + (dr.trimmed || 0);
      if (cc) cut.children = (cut.children || 0) + cc;
      byId.set(id, node);
      if (dr.kind === 'file') files.push(node);
      node.children = dr.children.filter(c => keep.has(c)).map(c => walk(c, id));
      node.truncated = Object.keys(cut).length ? cut : null;
      return node;
    };
    const root = walk(rootDraft, null);

    // Links between nodes are written relative to the file they belong to.
    for (const fileNode of files) {
      const abs = (rel) => {
        if (!rel) return null;
        const id = join(fileNode.id, rel);
        return byId.has(id) ? id : null;
      };
      if (fileNode.verdict) for (const x of fileNode.verdict.drivers) x.node = abs(x.node);
      for (const r of fileNode.detections) r.from = abs(r.from);
      for (const r of fileNode.indicators) r.from = abs(r.from);
    }

    const report = {
      schema: SCHEMA,
      version: VERSION,
      tool: { name: 'Loupe', version: o.version ? String(o.version) : null },
      limits: { nodes: L.nodes, rows: L.rows, string: L.string, body: L.body, bytes: L.bytes },
      truncated: false,
      // What the program that built the report could not check, and where
      // that matters (`[{ id, text, nodes }]`). Empty in the page; the Node
      // build fills it (`o.unavailable(root)`, src/node/analyse.js).
      unavailable: [],
      root,
      bodies,
    };
    countAll(root);
    if (typeof o.unavailable === 'function') report.unavailable = o.unavailable(root) || [];
    fitBytes(report, L);
    countAll(root);
    if (report.unavailable.length) {
      const ids = new Set(index(report).keys());
      for (const u of report.unavailable) u.nodes = u.nodes.filter(id => ids.has(id));
    }
    report.truncated = anyCut(root);
    return report;
  }

  function countAll(node) {
    let desc = 0;
    for (const c of node.children) desc += 1 + countAll(c);
    node.counts = {
      children: node.children.length, descendants: desc,
      detections: node.detections.length, indicators: node.indicators.length, bodies: node.bodies.length,
    };
    return desc;
  }

  function anyCut(node) {
    if (node.truncated) return true;
    if (node.bodies.some(b => b.truncated)) return true;
    return node.children.some(anyCut);
  }

  // The whole report within `L.bytes` of JSON: drop the bodies of the
  // least severe files first (the shown file's own last), then the detail
  // of the least severe members.
  function fitBytes(report, L) {
    let size = JSON.stringify(report).length;
    if (size <= L.bytes) return;
    const order = [];
    const walk = (n, owner, depth) => {
      const own = n.kind === 'file' ? n : owner;
      order.push({ node: n, owner: own, depth, idx: order.length });
      for (const c of n.children) walk(c, own, depth + 1);
    };
    walk(report.root, null, 0);
    const prio = (e) => (e.owner === report.root ? 99 : rankOf(e.owner.severity));
    const byPrio = order.slice().sort((a, b) => (prio(a) - prio(b)) || (b.idx - a.idx));
    for (const e of byPrio) {
      for (const b of e.node.bodies) {
        const text = report.bodies[b.id];
        if (!text) continue;
        delete report.bodies[b.id];
        size -= JSON.stringify(text).length + JSON.stringify(b.id).length + 1;
        b.kept = 0;
        b.truncated = true;
        const t = e.node.truncated || (e.node.truncated = {});
        t.bodies = (t.bodies || 0) + 1;
      }
      if (size <= L.bytes) break;
    }
    size = JSON.stringify(report).length;
    if (size > L.bytes) {
      // Then members' detail, least severe and deepest first.
      const members = order.filter(e => e.node.kind === 'file' && e.node !== report.root)
        .sort((a, b) => (rankOf(a.node.severity) - rankOf(b.node.severity)) || (b.depth - a.depth) || (b.idx - a.idx));
      for (const e of members) {
        const n = e.node;
        if (!(n.children.length || n.detections.length || n.indicators.length || n.facts.length)) continue;
        const before = JSON.stringify(n).length;
        n.children = [];
        n.detections = [];
        n.indicators = [];
        n.facts = [];
        n.bodies = [];
        const t = n.truncated || (n.truncated = {});
        t.detail = true;
        size -= before - JSON.stringify(n).length;
        if (size <= L.bytes) break;
      }
      size = JSON.stringify(report).length;
    }
    // Last, whole subtrees, the last listed first, until it fits.
    const byId = new Map(order.map(e => [e.node.id, e.node]));
    const gone = new Set();
    const isGone = (id) => {
      for (let x = id; x !== null && x !== undefined; x = byId.has(x) ? byId.get(x).parent : null) if (gone.has(x)) return true;
      return false;
    };
    for (let i = order.length - 1; i > 0 && size > L.bytes; i--) {
      const n = order[i].node;
      if (isGone(n.id)) continue;
      const parent = byId.get(n.parent);
      size -= JSON.stringify(n).length + 1;
      parent.children = parent.children.filter(c => c !== n);
      gone.add(n.id);
      const t = parent.truncated || (parent.truncated = {});
      t.children = (t.children || 0) + 1;
      if (size <= L.bytes) size = JSON.stringify(report).length;
    }
    // Links into what was dropped point nowhere now.
    const ids = new Set();
    const collect = (n) => { ids.add(n.id); n.children.forEach(collect); };
    collect(report.root);
    const fix = (n) => {
      if (n.verdict) for (const x of n.verdict.drivers) if (x.node && !ids.has(x.node)) x.node = null;
      for (const r of n.detections.concat(n.indicators)) if (r.from && !ids.has(r.from)) r.from = null;
      n.children.forEach(fix);
    };
    fix(report.root);
    for (const k of Object.keys(report.bodies)) if (!ids.has(k.slice(0, k.lastIndexOf('#')))) delete report.bodies[k];
  }

  // ── Reading a report ────────────────────────────────────────────────────

  const _index = new WeakMap();
  function index(report) {
    let m = _index.get(report);
    if (!m) {
      m = new Map();
      const walk = (n) => { m.set(n.id, n); n.children.forEach(walk); };
      if (report && report.root) walk(report.root);
      _index.set(report, m);
    }
    return m;
  }

  function stub(n) {
    return { id: n.id, kind: n.kind, name: n.name, label: n.label, severity: n.severity, status: n.analysis.status };
  }

  function outline(report) {
    const walk = (n) => ({
      id: n.id, kind: n.kind, name: n.name, label: n.label,
      format: n.format ? n.format.label : null, status: n.analysis.status,
      severity: n.severity, reason: n.reason, counts: n.counts, truncated: !!n.truncated,
      children: n.children.map(walk),
    });
    return {
      schema: report.schema, version: report.version, form: 'outline', tool: report.tool,
      truncated: report.truncated, root: walk(report.root),
    };
  }

  function artifact(report, id) {
    const n = index(report).get(id);
    if (!n) return null;
    return Object.assign({}, n, { children: n.children.map(stub) });
  }

  function read(report, bodyId, offset, length) {
    const text = report && report.bodies ? report.bodies[bodyId] : undefined;
    if (typeof text !== 'string') return null;
    const node = index(report).get(String(bodyId).slice(0, String(bodyId).lastIndexOf('#')));
    const desc = node ? node.bodies.find(b => b.id === bodyId) : null;
    const from = Math.max(0, Math.min(text.length, Number.isFinite(offset) ? Math.floor(offset) : 0));
    const n = Number.isFinite(length) && length >= 0 ? Math.floor(length) : text.length - from;
    const slice = text.slice(from, from + n);
    return {
      id: bodyId, offset: from, length: slice.length, kept: text.length,
      total: desc ? desc.length : text.length, more: from + slice.length < text.length,
      truncated: desc ? desc.truncated : false, text: slice,
    };
  }

  function indicators(report, id, deep) {
    const start = index(report).get(id || '/');
    if (!start) return [];
    const out = [];
    const walk = (n) => {
      for (const r of n.indicators) out.push(Object.assign({ node: n.id }, r));
      if (deep) n.children.forEach(walk);
    };
    walk(start);
    return out;
  }

  function nodeCount(report) {
    return index(report).size;
  }

  return Object.freeze({
    SCHEMA, VERSION, KINDS, limits, segment, driverReason,
    capture, captureOwn, captureFinish, memberList, build, retainer, retain, outline, artifact, read, indicators, nodeCount,
  });
})();

if (typeof window !== 'undefined') window.LoupeReport = LoupeReport;
