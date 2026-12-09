'use strict';
// ════════════════════════════════════════════════════════════════════════════
// app-inner-scan.js — the contents scan.
//
// A container (dropped files, an archive, an email with attachments) is
// only as safe as what it holds. Once one is shown, this mixin analyses
// each file inside it in the background, without a view, and:
//
//   • puts the file's verdict on its row (`ArchiveTree.setVerdict`, or any
//     element carrying `data-inner-path`),
//   • records it on the container's findings as `findings.inner.items`,
//     which `Verdict.compute` reads, so the container's verdict is at
//     least that of the worst file inside and names it,
//   • mirrors every item above low into `externalRefs` as an `IOC.PATTERN`
//     row flagged `_inner`, so the sidebar and the exports list it,
//   • keeps the file's report node on its row (`item.report`, a draft from
//     `LoupeReport.capture`, src/report-model.js): its verdict, rule hits,
//     indicators, facts and bodies, within `PARSER_LIMITS.REPORT_*`. The
//     file's findings themselves (buffers, parsed structures) are dropped.
//
// What gets scanned
// -----------------
// `findings._innerFiles` (`src/inner-files.js`), filled in by the
// container's `analyzeForSecurity`. A member that is itself a container is
// followed, `PARSER_LIMITS.INNER_MAX_DEPTH` levels deep; its own verdict
// then includes what it holds. A member is analysed by what its bytes are,
// whatever its name: a log or table the page would open as a Timeline
// (`.csv`, `.log`, `.evtx`, `.pcap`, …) gets its format's analyser here
// (CSV formula injection, EVTX events, PCAP traffic, the rules and
// indicators of its text), within the same limits as any other file.
//
// How a file is analysed without a view
// -------------------------------------
// `_innerAnalyze` runs the same registry detection and the same dispatch
// handler as `_loadFile`, on a shadow of the App (`Object.create(this)`
// with its own `findings` / `currentResult`) whose `_headless` flag makes
// the handler return after `analyzeForSecurity`. Then the same YARA rules
// and the same decoder pass run on worker channels of their own, the
// indicator sweep runs over the text it has (a text format's own text, or
// `_viewText`, and the VBA source), the decoded payloads' indicators are
// merged as `_loadFile` merges them, the decoded-payload rules and the
// reassembled script run as there (`_decodedYaraPass`, `_reassemblyBuild`,
// `_reassemblyAnalyze` in app-load.js), and `Verdict.compute` reads the
// result. It skips the view and the sidebar, so the verdict can differ
// from the one shown when the file is opened only where that verdict
// depends on rendered text (`tests/e2e-fixtures/corpus.spec.ts` holds the
// two to each other over `examples/`).
//
// `_analyseFile` wraps the same path into the report of one file that is not
// shown at all: the Node build (dist/loupe-mcp.js) analyses every file
// through it, and `__loupeTest.analyseHeadless` holds the page to the same
// answer.
//
// A Timeline's files are scanned the same way: the Timeline stands for a
// container whose members are the files it shows
// (src/app/app-timeline-verdict.js).
//
// Lifetime
// --------
// One scan runs at a time. It belongs to a container's `findings` object
// and keeps going while that object is shown or sits on the nav stack
// (the analyst drilled into a member), pausing while a file is loading.
// When the container goes away the scan stops; `_innerScanKick`, called
// whenever a view is shown (`_loadFile`, `_restoreNavFrame`, a Timeline
// once it has settled), resumes an unfinished one where it left off.
//
// Limits: `PARSER_LIMITS.INNER_*` (SECURITY.md § Parser Limits). Archive
// rows enumerated during the scan count against a budget of the scan's
// own, not the shown file's.
//
// Order: level by level
// ---------------------
// The limits are the scan's, over the whole tree, so the order decides
// what is analysed before one is spent. The container's own files come
// first, each container's in its lister's order (code first where the
// lister marks it: `entry.rank`, `InnerFiles.rankCode`); then the files of
// the containers among them, container by container; then the level below
// that, and so on (`_innerScanTree`). In each level the ZIP members whose
// header declares more than the per-file cap (`entry.overCap`) come last.
// So the files nearest the opened one are read first, and a nested
// container can spend the scan only on what its siblings left.
//
// A container member is analysed once, at its own level, and waits for its
// files' level: its item is pushed at once with the verdict of its own
// analysis (`item.waiting`, the number of its files; its row says its files
// are not analysed yet), and its hold (`InnerScan.HOLDS`) keeps what
// finishing it needs, bounded: its report node's own part, what its verdict
// reads, the rows reading its files writes on it, its bytes, and its
// listing while that is small (else its lister lists it again when its
// files' turn comes). Its findings are not kept. Once its files, and
// theirs, are done, its verdict and report node are finished from those
// (`_innerFinish`). The bytes held are bytes the scan read and counted
// against INNER_MAX_BYTES. Items stay in the order their container lists
// them, whatever order they were analysed in, so rows, the verdict's rows
// and the report tree read as they do when every file is reached.
// A stopped scan keeps its holds: a resumed one goes on from them.
// ════════════════════════════════════════════════════════════════════════════

const InnerScan = {
  RANK: Object.freeze({ low: 1, medium: 2, high: 3, critical: 4 }),
  // What `_innerWithin` resolves when a file ran out of time.
  TIMED_OUT: Object.freeze({ timedOut: true }),
  LABEL: Object.freeze({ critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM' }),

  // Formats whose analysed text is the file's own text. For these the
  // decoder pass and YARA read the decoded source, as they do in a view.
  TEXT_FORMATS: Object.freeze(new Set([
    'plaintext', 'hta', 'reg', 'inf', 'url', 'ics', 'scf', 'libraryms', 'mof',
    'xslt', 'iqyslk', 'wsf', 'clickonce', 'eml', 'html', 'svg', 'json', 'csv',
  ])),

  // Why a file was not analysed, as shown on its row (src/inner-files.js).
  WHY: InnerFiles.WHY,

  // A container member whose files wait for their level → its hold, what
  // finishing it needs ("A container waiting for its files", below).
  HOLDS: new WeakMap(),

  // Run the indicator sweep over each member's text, as for an opened
  // file; past SWEEP_SYNC_MAX characters (text and VBA source) it runs on
  // the scan's own IOC worker channel, as `_loadFile` does past 256 KB.
  SWEEP: true,
  SWEEP_SYNC_MAX: 256 * 1024,

  // The scan's caps. One place, so a test can lower them.
  limits() {
    const L = PARSER_LIMITS;
    return {
      files: L.INNER_MAX_FILES, fileBytes: L.INNER_MAX_FILE_BYTES, bytes: L.INNER_MAX_BYTES,
      depth: L.INNER_MAX_DEPTH, ms: L.INNER_TIME_MS, fileMs: L.INNER_FILE_MS, textBytes: L.INNER_TEXT_BYTES,
      overCapMs: L.INNER_OVER_CAP_MS,
    };
  },

  state(total) {
    return { state: 'running', total: total || 0, items: [], limit: '', spent: { files: 0, bytes: 0, ms: 0, overCapMs: 0 } };
  },

  basename(path) {
    const parts = String(path || '').split(/[\\/]/);
    return parts[parts.length - 1] || String(path || '');
  },

  // Bytes as an ArrayBuffer of exactly the member's length. A view over
  // part of a larger buffer (a TAR or ISO member) is copied out.
  toArrayBuffer(data) {
    if (!data) return null;
    if (data instanceof ArrayBuffer) return data;
    if (ArrayBuffer.isView(data)) {
      if (data.byteOffset === 0 && data.byteLength === data.buffer.byteLength) return data.buffer;
      return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
    }
    return null;
  },

  // What the dispatch handlers read from a File, without copying the bytes.
  fileLike(name, buffer) {
    return {
      name,
      size: buffer.byteLength,
      type: '',
      lastModified: 0,
      arrayBuffer: () => Promise.resolve(buffer),
      text: () => Promise.resolve(new TextDecoder('utf-8', { fatal: false }).decode(buffer)),
    };
  },

  // A driver in a few words, for a row. A rule hit reads better as what
  // the rule describes than as its name. One definition, shared with the
  // report (src/report-model.js).
  reason(d) {
    return LoupeReport.driverReason(d);
  },

  // SHA-256 of a member, for its report node, from WebCrypto (off the
  // main thread). MD5 and SHA-1 are left to the opened file: MD5 runs in
  // JavaScript and the pair costs the scan more than it is worth.
  async digests(u8) {
    const subtle = (typeof crypto !== 'undefined') && crypto.subtle;
    if (!subtle) return null;
    return { sha256: _hashHex(await subtle.digest('SHA-256', u8)) };
  },

  // Two byte arrays hold the same bytes.
  sameBytes(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  },

  // A container's entries in the order the scan reads them: by `rank`
  // where its lister set one (`InnerFiles.rankCode`; an entry without one
  // ranks with the other data), else as listed. Stable.
  scanOrder(entries) {
    const list = entries || [];
    if (!list.some(e => e && Number.isFinite(e.rank))) return list;
    return list.map((e, i) => [e && Number.isFinite(e.rank) ? e.rank : 1, i, e])
      .sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(t => t[2]);
  },

  // Each item's place in its container's list (an index into the
  // entries it was analysed from), so the items can be put back in the
  // list's order whatever order they were analysed in.
  AT: new WeakMap(),

  // Put `state.items` back in the order of their container's list
  // (`InnerScan.AT`): items analysed late (code first, or members that
  // declare more than the per-file cap) take their places among the
  // others. Items without a place stay last. In place; stable.
  listOrder(state) {
    const items = state && state.items;
    if (!Array.isArray(items) || items.length < 2) return;
    const key = (it) => { const n = it ? InnerScan.AT.get(it) : undefined; return Number.isFinite(n) ? n : Infinity; };
    let sorted = true;
    for (let i = 1; i < items.length && sorted; i++) if (key(items[i - 1]) > key(items[i])) sorted = false;
    if (sorted) return;
    const out = items.map((it, i) => [key(it), i, it]).sort((x, y) => (x[0] - y[0]) || (x[1] - y[1])).map(t => t[2]);
    for (let i = 0; i < out.length; i++) items[i] = out[i];
  },

  // ── A container waiting for its files ─────────────────────────────────
  //
  // A container member is analysed once, at its own level. What finishing
  // it after its files needs is kept in its hold (`HOLDS`), bounded:
  //
  //   own      its report node's own part (`LoupeReport.captureOwn`),
  //            retained in the scan's report budget like any node;
  //   vkeep    what its verdict reads of its findings (`verdictKeep`);
  //   extra    rows written on it after its analysis (`sink`, `drain`);
  //   list     its listing, while kept (`LIST_BYTES`), else made again by
  //            its lister alone when its files' turn comes;
  //   buffer   its bytes (counted against INNER_MAX_BYTES when read).
  //
  // Its findings themselves are not kept: once these are taken, the
  // object is emptied in place into the `sink`.

  // What `Verdict.compute` reads of a container's findings (src/verdict.js),
  // kept from its analysis until its files are done: its tier, its rated
  // rows with the fields the verdict reads of each, its decoded payloads'
  // ratings and chains, its macros' facts, its scored reasons. What makes
  // it incomplete is kept whole on its `extra` (readers write there too).
  // Strings are copied, so nothing they were cut from is kept with them.
  // Up to VERDICT_BYTES of their text: past that the most severe rows are
  // kept, so the tier and its leading drivers are the same, and the count
  // of drivers can be lower (`cut` says how many rows were not kept).
  VERDICT_BYTES: 256 * 1024,

  verdictKeep(cf) {
    const R = InnerScan.RANK;
    const f = cf || {};
    const yaraType = (typeof IOC !== 'undefined') ? IOC.YARA : 'YARA Match';
    const copy = (v) => (typeof v === 'string' && v.length > 12 ? JSON.parse(JSON.stringify(v)) : v);
    const pick = (r, keys) => {
      const o = {};
      for (const k of keys) if (r[k] !== undefined && (r[k] === null || typeof r[k] !== 'object')) o[k] = copy(r[k]);
      return o;
    };
    const rows = [];
    const add = (list, r, keys) => {
      const o = pick(r, keys);
      let size = 32;
      for (const k of keys) if (typeof o[k] === 'string') size += o[k].length;
      if (Array.isArray(o.chain)) for (const c of o.chain) size += String(c).length;
      rows.push({ list, o, rank: R[r.severity] || 0, size, at: rows.length });
      return o;
    };
    for (const r of (Array.isArray(f.externalRefs) ? f.externalRefs : [])) {
      if (!r || typeof r !== 'object' || r._inner || r._incomplete || !R[r.severity]) continue;
      add('ext', r, r.type === yaraType ? ['type', 'severity', '_yaraRuleName', 'ruleName', 'description']
        : ['type', 'url', 'value', 'note', 'severity']);
    }
    for (const r of (Array.isArray(f.interestingStrings) ? f.interestingStrings : [])) {
      if (!r || typeof r !== 'object' || !(R[r.severity] >= R.medium)) continue;
      add('str', r, ['type', 'url', 'value', 'note', 'severity']);
    }
    for (const ef of (Array.isArray(f.encodedContent) ? f.encodedContent : [])) {
      if (!ef || typeof ef !== 'object' || !R[ef.severity]) continue;
      const o = add('enc', ef, ['severity', 'encoding', 'hint']);
      if (Array.isArray(ef.chain)) o.chain = ef.chain.map(c => copy(String(c)));
    }
    for (const a of (Array.isArray(f.autoExec) ? f.autoExec : [])) {
      if (!a || typeof a !== 'object' || !a.module || !Array.isArray(a.patterns)) continue;
      const o = add('auto', Object.assign({}, a, { severity: 'high' }), ['module']);
      delete o.severity;
      o.patterns = a.patterns.map(x => copy(String(x)));
    }
    for (const r of (Array.isArray(f.riskReasons) ? f.riskReasons : [])) {
      if (!r || typeof r !== 'object' || !r.label || !R[r.severity]) continue;
      add('rr', r, ['label', 'severity', 'category']);
    }
    let total = 0;
    for (const x of rows) total += x.size;
    let keep = rows;
    if (total > InnerScan.VERDICT_BYTES) {
      keep = [];
      let used = 0;
      for (const x of rows.slice().sort((p, q) => (q.rank - p.rank) || (p.at - q.at))) {
        if (used + x.size > InnerScan.VERDICT_BYTES) continue;
        used += x.size;
        keep.push(x);
      }
      keep.sort((p, q) => p.at - q.at);
    }
    const out = { risk: f.risk, hasMacros: f.hasMacros, ext: [], str: [], enc: [], auto: [], rr: [], cut: rows.length - keep.length };
    for (const x of keep) out[x.list].push(x.o);
    return out;
  },

  // The findings `Verdict.compute` reads for a finished container: what
  // was kept of its own, the rows written on it since (`extra`, a
  // findings-shaped object whose `incomplete` holds its own entries too),
  // and its files (`state`).
  verdictFindings(keep, extra, state) {
    const k = keep || { ext: [], str: [], enc: [], auto: [], rr: [] };
    const x = extra || {};
    return {
      risk: x.risk !== undefined ? x.risk : k.risk,
      externalRefs: k.ext.concat(x.externalRefs || []),
      interestingStrings: k.str.concat(x.interestingStrings || []),
      encodedContent: k.enc,
      autoExec: k.auto,
      hasMacros: k.hasMacros,
      riskReasons: k.rr.concat(x.riskReasons || []),
      incomplete: (x.incomplete || []).slice(),
      inner: state || null,
      metadata: {},
    };
  },

  // A container's findings emptied in place, once what its verdict and
  // report need has been taken from them: what remains is what a reader
  // writes on them while its files are read (`analysisIncomplete`,
  // `pushIOC`, `escalateRisk`: src/inner-files.js, the cabinet and 7z
  // readers), which `drain` moves to the hold's `extra`. The readers keep
  // the object; nothing else of the analysis stays with it. Its
  // `incomplete` is the container's, so a reader's entry that repeats one
  // is not written twice, as on the findings it was listed on.
  sink(cf, extra) {
    for (const k of Object.keys(cf)) delete cf[k];
    cf.risk = extra.risk;
    cf.incomplete = extra.incomplete.slice();
    cf.externalRefs = [];
    cf.interestingStrings = [];
    cf.riskReasons = [];
    return { findings: cf, base: cf.incomplete.length };
  },

  // What was written on a hold's sink since it was last drained, moved to
  // its `extra`. A reader says a thing once on the findings it was listed
  // on; a container listed again has a new reader, which can say it again
  // after a stop (the member it was reading is read again): a row `extra`
  // already has is not added twice.
  drain(h) {
    const s = h && h.sink;
    if (!s) return;
    const f = s.findings;
    const x = h.extra;
    const seen = x._seen || (x._seen = new Set());
    const key = (k, r) => k + '\u0000' + (r && typeof r === 'object'
      ? [r.type, r.url, r.value, r.label, r.what, r.severity].map(v => (v === undefined || v === null ? '' : String(v))).join('\u0000') : String(r));
    const move = (k, from, to) => {
      if (!Array.isArray(from)) return;
      for (const r of from) {
        const id = key(k, r);
        if (seen.has(id)) continue;
        seen.add(id);
        to.push(r);
      }
    };
    move('i', Array.isArray(f.incomplete) ? f.incomplete.slice(s.base) : [], x.incomplete);
    move('e', f.externalRefs, x.externalRefs);
    move('s', f.interestingStrings, x.interestingStrings);
    move('r', f.riskReasons, x.riskReasons);
    if ((InnerScan.RANK[f.risk] || 0) > (InnerScan.RANK[x.risk] || 0)) x.risk = f.risk;
    f.externalRefs = [];
    f.interestingStrings = [];
    f.riskReasons = [];
    s.base = Array.isArray(f.incomplete) ? f.incomplete.length : 0;
  },

  // Listings of containers that wait for their files are kept within
  // LIST_BYTES, counted in what a listing holds: LIST_ENTRY_BYTES an entry
  // (its reader's structures for it: a ZIP entry's parsed header, its
  // name, the read function) and the bytes an entry keeps decoded
  // (`entry.held`: an e-mail's attachments, a PDF's). Over the budget the
  // largest listing is let go first, so adding containers cannot push out
  // a small one: a listing is let go only when it is the largest of at
  // most INNER_MAX_FILES held ones and they hold more than LIST_BYTES, so
  // one of LIST_BYTES / INNER_MAX_FILES or less (218 KiB: some 200 entries,
  // or 200 KiB of attachments) is never let go. The listing being read is
  // outside the budget while it is read. A listing let go is made again by
  // its lister when its files' turn comes (`_innerListing`). One listing
  // that alone holds more than LIST_ONE_BYTES is not small: it is let go
  // at once (a ZIP of more than some 8,000 members), so the listings kept
  // are many small ones, never one that takes the budget by itself.
  LIST_BYTES: 64 * 1024 * 1024,
  LIST_ONE_BYTES: 8 * 1024 * 1024,
  LIST_ENTRY_BYTES: 1024,

  listCost(entries) {
    let n = 0;
    for (const e of (entries || [])) n += InnerScan.LIST_ENTRY_BYTES + (e && e.held > 0 ? e.held : 0);
    return n;
  },

  // The scan's budgets as they stand, and set back to that.
  snapshot(scan) {
    const a = scan && scan.budget;
    const d = scan && scan.decodeBudget;
    return {
      archive: a && typeof a.snapshot === 'function' ? a.snapshot() : null,
      decode: d && typeof d.snapshot === 'function' ? d.snapshot() : null,
    };
  },

  restore(scan, snap) {
    if (!snap || !scan) return;
    if (snap.archive && scan.budget) scan.budget.restore(snap.archive);
    if (snap.decode && scan.decodeBudget) scan.decodeBudget.restore(snap.decode);
  },

  // Why the files of a container inside were not analysed (its finish).
  unreachedWhy(why) {
    const L = InnerScan.limits();
    if (why === 'files') return 'the contents scan stops after ' + L.files.toLocaleString('en-US') + ' files';
    if (why === 'bytes') return 'the contents scan stops after ' + Math.round(L.bytes / (1024 * 1024)) + ' MiB';
    if (why === 'time') return 'the contents scan stops after ' + Math.round(L.ms / 1000) + ' s';
    return 'listing them again, when their turn came, did not finish';
  },

  // Tier counts over a list of items, plus how many were not analysed.
  counts(items) {
    const c = { critical: 0, high: 0, medium: 0, low: 0, skipped: 0 };
    for (const it of (items || [])) {
      if (!it) continue;
      if (it.status !== 'done') c.skipped++;
      else c[InnerScan.RANK[it.tier] ? it.tier : 'low']++;
    }
    return c;
  },

  // Order for the Verdict column: worst first, not-analysed last.
  sortRank(item) {
    if (!item || item.status !== 'done') return 0;
    return InnerScan.RANK[item.tier] || 1;
  },

  // Rebuild the `_inner` rows on `findings.externalRefs` from
  // `findings.inner.items`. Returns a string that changes when the rows do.
  mirror(findings) {
    findings.externalRefs = (findings.externalRefs || []).filter(r => !(r && r._inner));
    const items = (findings.inner && findings.inner.items) || [];
    const rows = items.filter(it => it && InnerScan.RANK[it.tier] >= InnerScan.RANK.medium)
      .sort((a, b) => InnerScan.RANK[b.tier] - InnerScan.RANK[a.tier]);
    const sig = [];
    for (const it of rows) {
      const label = Verdict.innerLabel(it);
      sig.push(it.tier + '|' + label);
      pushIOC(findings, {
        type: IOC.PATTERN,
        value: label,
        severity: it.tier,
        note: 'A file inside this one',
        highlightText: it.name,
        bucket: 'externalRefs',
        extras: { _inner: true, _innerPath: it.path },
      });
    }
    return sig.join('\n');
  },

  // The verdict chip for one item.
  chip(item) {
    const el = document.createElement('span');
    const done = item.status === 'done';
    const tier = done ? (InnerScan.RANK[item.tier] ? item.tier : 'low') : 'none';
    el.className = 'inner-chip inner-chip-' + tier;
    if (!done) {
      el.textContent = 'not analysed';
      el.title = InnerScan.WHY[item.why] || InnerScan.WHY.error;
      return el;
    }
    if (tier === 'low' && item.innerSkipped) {
      // A container too deep to look into: nothing is known about it.
      el.className = 'inner-chip inner-chip-none';
      el.textContent = 'contents not analysed';
      el.title = InnerScan.WHY[item.innerSkipped] || InnerScan.WHY.depth;
      return el;
    }
    if (tier === 'low' && item.waiting) {
      // Nothing found in the file itself, and its own files are still to
      // come: not "nothing found" yet.
      el.className = 'inner-chip inner-chip-none';
      el.textContent = 'files inside not analysed yet';
      el.title = 'Nothing found in this file itself. The files inside it are analysed after the files beside it.';
      return el;
    }
    if (tier === 'low' && item.incomplete) {
      // Nothing found in what could be read is not "nothing found".
      el.className = 'inner-chip inner-chip-none';
      el.textContent = 'not fully read';
      el.title = item.reason || 'Loupe could not read all of this file.';
      return el;
    }
    if (tier === 'low') {
      el.textContent = 'nothing found';
      el.title = 'No threats detected' + (item.format ? ' (' + item.format + ')' : '');
      return el;
    }
    const strong = document.createElement('strong');
    strong.textContent = InnerScan.LABEL[tier];
    el.appendChild(strong);
    if (item.reason) el.appendChild(document.createTextNode(' ' + item.reason));
    el.title = (item.drivers || []).map(d => d.severity + ' · ' + d.label).join('\n')
      + (item.waiting ? '\nThe files inside it are not analysed yet.' : '');
    return el;
  },

  // "2 critical · 1 high · 9 nothing found · 3 not analysed" as elements.
  countsLine(c) {
    const frag = document.createDocumentFragment();
    const add = (n, text, cls) => {
      if (!n) return;
      if (frag.childNodes.length) frag.appendChild(document.createTextNode(' · '));
      const s = document.createElement('span');
      s.className = 'inner-count ' + cls;
      s.textContent = n.toLocaleString() + ' ' + text;
      frag.appendChild(s);
    };
    add(c.critical, 'critical', 'inner-count-critical');
    add(c.high, 'high', 'inner-count-high');
    add(c.medium, 'medium', 'inner-count-medium');
    add(c.low, 'nothing found', 'inner-count-low');
    add(c.skipped, 'not analysed', 'inner-count-none');
    return frag;
  },
};

if (typeof window !== 'undefined') window.InnerScan = InnerScan;

extendApp({

  // Start, or pick up again, the contents scan of the shown file. Called
  // whenever a view is shown. A no-op for a file that holds nothing.
  _innerScanKick() {
    const f = this.findings;
    if (!f || !Array.isArray(f._innerFiles) || !f._innerFiles.length) return;
    if (!f.inner) f.inner = InnerScan.state(f._innerFiles.length);
    this._innerPaintAll();
    this._innerScanStart(f);
  },

  // A shown container that learns what it holds after it was analysed (a
  // ZIP opened with a password the analyst typed): scan `entries` instead
  // of what was listed before. A no-op unless `f` is the shown file.
  _innerScanReplace(f, entries) {
    if (!f || this.findings !== f) return;
    if (this._innerScan && this._innerScan.findings === f) this._innerScanStop();
    f._innerFiles = Array.isArray(entries) ? entries : [];
    f.inner = null;
    InnerScan.mirror(f);
    this._innerScanKick();
  },

  // Run the scan for `f` unless it is finished or already running. The
  // shown file comes first: a scan of some other container is stopped,
  // and picked up again when this one ends (`_innerScanNext`).
  _innerScanStart(f) {
    if (!f || !f.inner || f.inner.state === 'done') return;
    const cur = this._innerScan;
    if (cur && cur.findings === f && !cur.stopped) return;
    if (cur) this._innerScanStop();
    const scan = {
      findings: f,
      stopped: false,
      t0: (typeof performance !== 'undefined') ? performance.now() : Date.now(),
      budget: (typeof ArchiveBudget !== 'undefined') ? new ArchiveBudget() : null,
      decodeBudget: (typeof CodecBudget !== 'undefined') ? new CodecBudget() : null,
      rules: null,
      lastSig: null,
      lastSidebar: 0,
      // The bytes of the container and the ones above it, so a member
      // that is one of them again is not analysed again.
      chain: this._innerChain(f),
    };
    this._innerScan = scan;
    scan.promise = this._innerScanRun(scan)
      .catch((e) => { this._reportNonFatal('inner-scan', e, { silent: true }); })
      .then(() => {
        if (this._innerScan !== scan) return;
        this._innerScan = null;
        // Release the workers kept between files.
        if (window.WorkerManager && WorkerManager.cancelInner) WorkerManager.cancelInner();
        this._innerScanNext();
      });
  },

  // After a scan ends: an unfinished container further up the breadcrumb
  // trail (its scan gave way to the one that just ended) carries on.
  _innerScanNext() {
    const stack = this._navStack || [];
    for (let i = stack.length - 1; i >= 0; i--) {
      const f = stack[i] && stack[i].findings;
      if (f && f.inner && f.inner.state !== 'done' && Array.isArray(f._innerFiles)) {
        this._innerScanStart(f);
        return;
      }
    }
  },

  // Stop the running scan. What it finished stays on its findings.
  _innerScanStop() {
    const scan = this._innerScan;
    if (!scan) return;
    scan.stopped = true;
    this._innerScan = null;
    if (window.WorkerManager && WorkerManager.cancelInner) WorkerManager.cancelInner();
  },

  // True while the scan's container is still open somewhere: shown, a
  // parent of what is shown, or in a workspace entry that is hidden. A
  // Timeline's files (src/app/app-timeline-verdict.js) count as shown
  // only while that Timeline is on screen.
  _innerScanAlive(scan) {
    if (!scan || scan.stopped) return false;
    const f = scan.findings;
    if (f && f._timeline) {
      const tl = this._timelineCurrent;
      if (tl && !tl._destroyed && tl._verdictFindings === f) return true;
    } else if (this.findings === f) return true;
    const inStack = (stack) => (stack || []).some(fr => fr && fr.findings === f);
    if (inStack(this._navStack)) return true;
    const entries = (this.workspace && this.workspace.entries) || [];
    return entries.some(e => e && e.view
      && ((e.view.frame && e.view.frame.findings === f) || inStack(e.view.navStack)));
  },

  // The bytes of `f`'s file and of the files above it on the nav stack
  // (outermost first), as far as they are known.
  _innerChain(f) {
    const out = [];
    const bytesOf = (cr) => {
      const b = cr && cr.buffer;
      return b instanceof ArrayBuffer ? new Uint8Array(b) : (ArrayBuffer.isView(b) ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : null);
    };
    for (const fr of this._navStack || []) {
      const b = fr && bytesOf(fr.currentResult);
      if (b) out.push(b);
      if (fr && fr.findings === f) return out;
    }
    if (this.findings === f) {
      const b = bytesOf(this.currentResult);
      if (b) out.push(b);
      return out;
    }
    return [];
  },

  _innerScanElapsed(scan) {
    const now = (typeof performance !== 'undefined') ? performance.now() : Date.now();
    return scan.findings.inner.spent.ms + (now - scan.t0);
  },

  // Between files: let the page breathe, wait out a file that is loading,
  // and stop if the container has gone.
  // A container with thousands of rows that are not read (past a cap,
  // or unreadable) yields every 30 ms rather than after each row.
  async _innerScanGate(scan) {
    const now = Date.now();
    if (!scan.lastYield || now - scan.lastYield >= 30) {
      await new Promise(r => setTimeout(r, 0));
      scan.lastYield = Date.now();
    }
    for (;;) {
      if (!this._innerScanAlive(scan)) { scan.stopped = true; return false; }
      const loading = document.getElementById('loading');
      if (!loading || loading.classList.contains('hidden')) return true;
      await new Promise(r => setTimeout(r, 60));
    }
  },

  async _innerScanRun(scan) {
    const f = scan.findings;
    const inner = f.inner;
    inner.state = 'running';
    this._innerPublish(scan, null, true);
    try {
      await this._innerScanTree(scan, { state: inner, entries: f._innerFiles, depth: 1, chain: scan.chain || [] });
    } finally {
      inner.spent.ms = this._innerScanElapsed(scan);
    }
    if (scan.stopped) return;
    inner.state = 'done';
    this._innerPublish(scan, null, true);
  },

  // Analyse the files of `root` ({ state, entries, depth, chain }) and of
  // the containers among them, level by level (see "Order" above). Items
  // already in a container's `state.items` are not analysed again, and a
  // container held from a scan that stopped goes on where it was, so a
  // resumed scan picks up the tree as it was left.
  async _innerScanTree(scan, root) {
    let level = [root];
    while (level.length) {
      // Each container of the level in turn, its files in scan order; the
      // members that declare more than the per-file cap after all others.
      for (const late of [false, true]) {
        for (const fr of level) {
          await this._innerFramePass(scan, fr, late);
          if (scan.stopped) return;
        }
      }
      // The containers among what this level analysed: their files are the
      // next level. A container with none waiting is finished now, and so
      // is each container above it whose last open container it was.
      const next = [];
      for (const fr of level) {
        if (fr.closed) continue;
        fr.done = true;
        const kids = this._innerFrameKids(fr);
        fr.kids = kids.length;
        for (const [it, h] of kids) next.push({ state: h.state, depth: h.depth, chain: h.chain, item: it, hold: h, parent: fr });
        if (!fr.kids) this._innerScanClose(scan, fr);
      }
      level = next;
    }
  },

  // The containers among `fr`'s files whose own files wait: [item, hold].
  _innerFrameKids(fr) {
    const out = [];
    for (const it of fr.state.items) {
      const h = it && InnerScan.HOLDS.get(it);
      if (h) out.push([it, h]);
    }
    return out;
  },

  // One pass over a container's files at its level: the members that
  // declare more than the per-file cap when `late`, the others when not.
  // A held container's listing is the one it kept, or made again by its
  // lister (`_innerListing`); once its files are read it is let go, and
  // what reading them wrote on the container stays with its hold. A
  // container whose files are then all done is finished at once.
  async _innerFramePass(scan, fr, late) {
    if (fr.closed) return;
    const h = fr.hold;
    const top = scan.findings.inner;
    if (!h) {
      // The opened file's own files: all of them, a row each.
      await this._innerScanList(scan, fr, fr.entries, late);
      if (!scan.stopped) InnerScan.listOrder(fr.state);
      return;
    }
    if (late ? !h.overLeft : h.walked) return;
    if (!h.why) {
      const entries = await this._innerListing(scan, h);
      if (scan.stopped) return;
      if (entries) {
        this._innerListPin(top, h, true);
        try {
          await this._innerScanList(scan, fr, entries, late);
        } finally {
          this._innerListPin(top, h, false);
        }
        if (scan.stopped) return;
        if (!late) {
          const have = new Set(fr.state.items.map(it => it.path));
          h.overLeft = !h.why && entries.some(e => e && e.overCap && !have.has(e.path));
        }
      }
    }
    if (!late) h.walked = true;
    if (late || h.why) h.overLeft = false;
    InnerScan.listOrder(h.state);
    if (h.overLeft) return;
    this._innerListLetGo(top, h);
    if (!this._innerFrameKids(fr).length) {
      fr.done = true;
      fr.kids = 0;
      this._innerScanClose(scan, fr);
    }
  },

  // `fr`'s files are all done, theirs included: finish its container, then
  // each one above whose files are now all done too. The top's own state
  // is the run's.
  _innerScanClose(scan, fr) {
    for (let f = fr; f && f.item && !f.closed; f = f.parent) {
      const p = f.parent;
      this._innerFinish(scan, f.item);
      f.closed = true;
      f.hold = null;
      if (p && !p.item) this._innerPublish(scan, f.item, false);
      if (!p || !p.done || --p.kids > 0) return;
    }
  },

  // Analyse the files of container `fr` in `entries` not yet in its items:
  // those whose header declares more than the per-file cap when `late`,
  // the others when not, in scan order (`InnerScan.scanOrder`). Such a
  // member waits for `late` only while the scan's clock for them has time
  // left: once it has none, the member is too large whatever it holds,
  // and its row is made at once, without reading it. In a container
  // inside the opened file, once a scan limit is spent the rest get no row
  // each: its finish says how many were not analysed.
  async _innerScanList(scan, fr, entries, late) {
    const state = fr.state;
    const top = scan.findings.inner;
    const L = InnerScan.limits();
    const have = new Set(state.items.map(it => it.path));
    const at = new Map();
    (entries || []).forEach((e, i) => { if (e && !at.has(e)) at.set(e, i); });
    for (const entry of InnerScan.scanOrder(entries)) {
      if (!entry || have.has(entry.path)) continue;
      const overNow = !late && entry.overCap && !(L.overCapMs - (top.spent.overCapMs || 0) > 0);
      if (!!entry.overCap !== late && !overNow) continue;
      if (fr.hold && this._innerLimitSpent(scan)) { fr.hold.why = top.limit; return; }
      if (!(await this._innerScanGate(scan))) return;
      const item = await this._innerScanOne(scan, entry, fr.depth, fr.chain || []);
      if (scan.stopped) return;
      InnerScan.AT.set(item, at.get(entry));
      state.items.push(item);
      if (fr.depth === 1) this._innerPublish(scan, item, false);
    }
  },

  // A scan limit is spent (files, bytes, time): the limit, also set on the
  // scan's state as a file refused for it sets it, or ''.
  _innerLimitSpent(scan) {
    const L = InnerScan.limits();
    const top = scan.findings.inner;
    const which = top.spent.files >= L.files ? 'files' : top.spent.bytes >= L.bytes ? 'bytes'
      : this._innerScanElapsed(scan) >= L.ms ? 'time' : '';
    if (which && !top.limit) top.limit = which;
    return which;
  },

  // A held container's listing: the one it kept, or made again by its
  // lister (`_innerRelist`) when it was let go. Null when it cannot be had:
  // a scan limit is spent, or listing it again did not finish; `h.why`
  // then says which.
  async _innerListing(scan, h) {
    if (h.list) return h.list;
    const which = this._innerLimitSpent(scan);
    if (which) { h.why = which; return null; }
    const cf = await this._innerRelist(scan, h);
    if (scan.stopped) return null;
    if (!cf) { h.why = 'relist'; return null; }
    h.list = Array.isArray(cf._innerFiles) ? cf._innerFiles : [];
    h.cost = InnerScan.listCost(h.list);
    h.sink = InnerScan.sink(cf, h.extra);
    h.relisted = (h.relisted || 0) + 1;
    return h.list;
  },

  // List a held container's files again: its lister alone (the registry's
  // detection and the dispatch handler's analysis, `_innerRoute`), not the
  // rules, the decoders or its report. Under the budgets its first
  // listing read under, which are then set back to what they are now, so
  // the listing reads as it did and charges nothing twice; also after a
  // stop and a resume, whose budgets are new. Within the per-file time.
  // Resolves its findings (`_innerFiles` the listing), or null.
  async _innerRelist(scan, h) {
    const L = InnerScan.limits();
    const now = InnerScan.snapshot(scan);
    InnerScan.restore(scan, h.snap);
    try {
      let out = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        const loadToken = this._loadToken;
        out = await this._innerWithin(L.fileMs, () => this._innerRoute(scan, h.file, h.buffer));
        if (scan.stopped || out === InnerScan.TIMED_OUT) return null;
        if (this._loadToken === loadToken) break;
        if (!(await this._innerScanGate(scan))) return null;
      }
      return out && out.ctx ? (out.ctx.findings || null) : null;
    } catch (err) {
      if (err && err.message === 'superseded') { scan.stopped = true; return null; }
      this._reportNonFatal('inner-scan:relist', err, { silent: true });
      return null;
    } finally {
      InnerScan.restore(scan, now);
    }
  },

  // Keep a held container's listing, within the budget for listings
  // (`InnerScan.LIST_BYTES`): over it, the largest listing is let go
  // first (of equals, the latest).
  _innerListHold(top, h) {
    if (!h || !h.list || h.pinned) return;
    const reg = top._lists || (top._lists = { used: 0, held: [] });
    if (reg.held.includes(h)) return;
    if (h.cost > InnerScan.LIST_ONE_BYTES) { this._innerListLetGo(top, h); return; }
    reg.held.push(h);
    reg.used += h.cost;
    while (reg.used > InnerScan.LIST_BYTES && reg.held.length) {
      let at = 0;
      for (let i = 1; i < reg.held.length; i++) if (reg.held[i].cost >= reg.held[at].cost) at = i;
      this._innerListLetGo(top, reg.held[at]);
    }
  },

  // Let a held container's listing go: what its readers wrote on it stays
  // with the hold (`InnerScan.drain`).
  _innerListLetGo(top, h) {
    if (!h) return;
    const reg = top && top._lists;
    const i = reg ? reg.held.indexOf(h) : -1;
    if (i >= 0) { reg.held.splice(i, 1); reg.used -= h.cost; }
    InnerScan.drain(h);
    h.list = null;
    h.sink = null;
    h.cost = 0;
  },

  // The listing being read is outside the budget while it is read, and
  // back in it after, while its container still needs it.
  _innerListPin(top, h, on) {
    if (!h) return;
    if (on) {
      const reg = top._lists;
      const i = reg ? reg.held.indexOf(h) : -1;
      if (i >= 0) { reg.held.splice(i, 1); reg.used -= h.cost; }
      h.pinned = true;
      return;
    }
    h.pinned = false;
    this._innerListHold(top, h);
  },

  // `_innerAnalyze` of one file within the per-file time. A file that
  // starts loading tears down what the previous one left running
  // (`_loadFile` destroys every open pdf.js document), which can cut this
  // analysis short. If one started meanwhile, wait for it and analyse
  // again. Resolves the result, TIMED_OUT, or null when the scan stopped.
  async _innerAnalyzeFile(scan, file, buffer) {
    const L = InnerScan.limits();
    let res = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const loadToken = this._loadToken;
      res = await this._innerWithin(L.fileMs, (run) => this._innerAnalyze(scan, file, buffer, null, run));
      if (scan.stopped) return null;
      if (res === InnerScan.TIMED_OUT) return res;
      if (this._loadToken === loadToken) break;
      if (!(await this._innerScanGate(scan))) return null;
    }
    return res;
  },

  // A container member whose files are all done: its verdict with them
  // and with what reading them wrote on it, its report node finished from
  // its own part, and the hold let go. Files it lists that have no row (a
  // scan limit was spent before them, or listing it again did not finish)
  // are counted on its scan (`unreached`) and said on it.
  _innerFinish(scan, item) {
    const h = InnerScan.HOLDS.get(item);
    if (!h) return;
    const top = scan.findings.inner;
    this._innerListLetGo(top, h);
    const x = h.extra;
    h.state.state = 'done';
    const left = Math.max(0, h.n - h.state.items.length);
    if (left && h.why) {
      if (h.why !== 'relist') h.state.limit = h.state.limit || h.why;
      h.state.unreached = left;
      analysisIncomplete(x, left === 1 ? 'a file inside was not analysed' : `${left.toLocaleString('en-US')} files inside were not analysed`,
        InnerScan.unreachedWhy(h.why), 'info');
    }
    const vf = InnerScan.verdictFindings(h.vkeep, x, h.state);
    delete item.waiting;
    item.inner = InnerScan.counts(h.state.items);
    this._innerVerdict(item, vf);
    item.report = null;
    if (h.own) {
      try {
        const d = LoupeReport.captureFinish(h.own, {
          findings: vf, members: LoupeReport.memberList(vf, {}, true), listed: h.n,
          extra: { externalRefs: x.externalRefs, interestingStrings: x.interestingStrings, riskReasons: x.riskReasons },
        });
        if (h.vkeep && h.vkeep.cut) d.cut.detail = true;
        item.report = top._report ? LoupeReport.retain(top._report, d) : d;
      } catch (e) {
        this._reportNonFatal('inner-scan:report', e, { silent: true });
      }
    }
    InnerScan.HOLDS.delete(item);
  },

  // An analysed member's row: its tier, drivers and reason from its
  // findings (and what is inside it, once that is done).
  _innerVerdict(item, cf) {
    const v = Verdict.compute(cf);
    item.tier = v.tier;
    item.drivers = v.drivers.slice(0, 4).map(d => ({
      severity: d.severity, source: d.source, label: Verdict.driverText(d),
    }));
    item.reason = '';
    item.reasonIsInner = false;
    delete item.incomplete;
    if (v.drivers.length) {
      item.reason = InnerScan.reason(v.drivers[0]);
      item.reasonIsInner = v.drivers[0].source === 'inner';
    }
    // Analysed, but not all of it could be read: the row says so.
    if (v.incomplete && v.incomplete.length) {
      item.incomplete = v.incomplete.length;
      if (!item.reason) item.reason = v.incomplete[0].label;
    }
  },

  // Analyse one member. Always resolves an item; a failure is an item
  // with `status: 'error'`. A container member's own files are not
  // analysed here: the item waits for them (`InnerScan.HOLDS`).
  async _innerScanOne(scan, entry, depth, chain) {
    const L = InnerScan.limits();
    const top = scan.findings.inner;
    const name = entry.name || InnerScan.basename(entry.path);
    const item = {
      path: entry.path, name, size: entry.size || 0, status: 'done',
      tier: 'low', reason: '', reasonIsInner: false, drivers: [], format: '',
    };
    const skip = (why) => { item.status = 'skipped'; item.why = why; return item; };
    const limit = (which) => { if (!top.limit) top.limit = which; return skip('limit'); };

    // A member the container lists but does not want analysed on its own.
    if (entry.skip) return skip(InnerScan.WHY[entry.skip] ? entry.skip : 'error');

    if (top.spent.files >= L.files) return limit('files');
    if (top.spent.bytes >= L.bytes) return limit('bytes');
    if (this._innerScanElapsed(scan) >= L.ms) return limit('time');
    if (item.size > L.fileBytes) return skip('size');
    // A ZIP member whose header declares more than the per-file cap
    // (`InnerFiles.fromZip`, listed after the others) is read under a clock
    // of its own, one for every such member of the scan, nested ones too
    // (`top`): what trying them costs is bounded once per scan, whatever the
    // nesting, and nothing it inflates is charged to a budget another
    // member or reader draws on. Once that clock has run out the rest are
    // too large, as for a reader that trusts the header.
    let clock = null;
    if (entry.overCap) {
      const left = L.overCapMs - (top.spent.overCapMs || 0);
      if (!(left > 0)) return skip('size');
      clock = { deadline: Date.now() + left, t0: Date.now() };
    }

    let entered = false;
    try {
      let got;
      try { got = await (clock ? entry.read(clock) : entry.read()); } finally {
        if (clock) top.spent.overCapMs = (top.spent.overCapMs || 0) + Math.max(1, Date.now() - clock.t0);
      }
      const buffer = InnerScan.toArrayBuffer(got);
      if (scan.stopped) return item;
      // Null: damaged. Any other reason comes as InnerFiles.stop (below).
      if (!buffer) return skip('unreadable');
      if (!buffer.byteLength) return skip('empty');
      if (buffer.byteLength > L.fileBytes) return skip('size');
      // The same bytes as a file it is inside (a program carrying itself,
      // an archive holding itself): analysing it again would only repeat
      // that file, a level deeper each time.
      const u8 = new Uint8Array(buffer);
      if ((chain || []).some(a => InnerScan.sameBytes(a, u8))) return skip('depth');
      item.size = buffer.byteLength;
      top.spent.files++;
      top.spent.bytes += buffer.byteLength;
      // Being analysed: its container's reader keeps what it needs for
      // the next member meanwhile.
      InnerFiles.enter(entry);
      entered = true;

      const file = InnerScan.fileLike(name, buffer);
      // The language a container knows its member is in (an extracted
      // AutoIt script): the format tag of text the bytes leave untagged.
      if (entry.scriptKind) file._loupeScriptKind = entry.scriptKind;
      // A file a program carries (src/exe-contents.js): an archive is
      // rated by what its files do, not by their names. Only a container's
      // listing sets it; a file handed to Loupe never has it.
      if (entry.carried === true) file._loupeCarried = true;
      // Bytes of a program that are no recognised format: the program's
      // own data (src/exe-contents.js). The rules for an executable hidden
      // inside a file of another kind do not apply to them (YARA's
      // `!program-data`), and a weak magic in them picks no analyser
      // (RenderRoute.run). Only a program's listing sets it.
      if (entry.ownData === true) file._loupeOwnData = true;
      // The report node's hashes, computed off the main thread while the
      // file is analysed (WebCrypto copies the bytes when it is called).
      const digests = InnerScan.digests(new Uint8Array(buffer)).catch((e) => {
        this._reportNonFatal('inner-scan:hash', e, { silent: true });
        return null;
      });

      // The scan's budgets as this analysis finds them: a container listed
      // again (`_innerRelist`) is listed under them.
      const snap = InnerScan.snapshot(scan);
      const res = await this._innerAnalyzeFile(scan, file, buffer);
      if (!res) return item;
      if (res === InnerScan.TIMED_OUT) return skip('time');
      const cf = res.findings;
      item.format = res.format || '';
      item.dispatchId = res.dispatchId || '';

      // A container inside the container: its verdict includes its files,
      // which are analysed at their level (`_innerScanTree`). Until then
      // its row has the verdict of its own analysis and says that its files
      // wait, and its hold keeps what finishing it needs (see "A container
      // waiting for its files" in InnerScan); its findings go.
      if (Array.isArray(cf._innerFiles) && cf._innerFiles.length) {
        if (depth < L.depth) {
          const n = cf._innerFiles.length;
          item.waiting = n;
          this._innerVerdict(item, cf);
          const own = await this._innerReportOwn(top, cf, res, item, buffer, digests);
          if (scan.stopped) return item;
          const extra = {
            risk: cf.risk, incomplete: Array.isArray(cf.incomplete) ? cf.incomplete.slice() : [],
            externalRefs: [], interestingStrings: [], riskReasons: [],
          };
          const h = {
            state: InnerScan.state(n), n, buffer, file, snap, depth: depth + 1, chain: (chain || []).concat([u8]),
            own, vkeep: InnerScan.verdictKeep(cf), extra,
            list: cf._innerFiles, cost: InnerScan.listCost(cf._innerFiles), sink: null, pinned: false,
            why: '', walked: false, overLeft: false, relisted: 0,
          };
          h.sink = InnerScan.sink(cf, extra);
          InnerScan.HOLDS.set(item, h);
          this._innerListHold(top, h);
          return item;
        }
        item.innerSkipped = 'depth';
      }

      this._innerVerdict(item, cf);
      // What the report keeps of this file: its node, not its findings.
      item.report = await this._innerReport(top, cf, res, item, buffer, digests);
      return item;
    } catch (err) {
      // A cancelled worker job means the scan was stopped; the item is
      // dropped by the caller.
      if (err && err.message === 'superseded') { scan.stopped = true; return item; }
      // A member that did not come out says why (InnerFiles.stop).
      if (err && err.innerWhy && InnerScan.WHY[err.innerWhy]) return skip(err.innerWhy);
      this._reportNonFatal('inner-scan:' + name, err, { silent: true });
      return skip('error');
    } finally {
      if (entered) InnerFiles.leave(entry);
    }
  },

  // `work()`, or `InnerScan.TIMED_OUT` once `ms` have passed. A file
  // whose analysis runs past its budget (a regular expression gone
  // quadratic on a long line, a decoder chasing a huge blob) must not
  // hold up the rest: its worker jobs are stopped, which ends what runs
  // there, and whatever it still does on this thread is dropped. Work on
  // this thread cannot be interrupted, so a synchronous step is over
  // before the timer is seen; the renderer has its own watchdog.
  // `work(run)` gets `run.late`, set once it is abandoned: it must not
  // start another worker job then, or that job would supersede the next
  // file's on the same channel.
  async _innerWithin(ms, work) {
    const run = { late: false };
    if (!(ms > 0)) return work(run);
    let timer = null;
    const job = work(run);
    const late = new Promise((resolve) => { timer = setTimeout(() => resolve(InnerScan.TIMED_OUT), ms); });
    try {
      const out = await Promise.race([job, late]);
      if (out === InnerScan.TIMED_OUT) {
        run.late = true;
        job.catch(() => null);   // its late result or its rejection is dropped
        if (window.WorkerManager && WorkerManager.cancelInner) WorkerManager.cancelInner();
      }
      return out;
    } finally {
      clearTimeout(timer);
    }
  },

  // The report node of an analysed member (src/report-model.js), within
  // the scan's budget. A failure here costs the node its detail, never
  // the row its verdict.
  async _innerReport(top, cf, res, item, buffer, digests) {
    try {
      const draft = LoupeReport.capture(await this._innerReportInput(cf, res, item, buffer, digests));
      if (!top._report) top._report = LoupeReport.retainer();
      return LoupeReport.retain(top._report, draft);
    } catch (e) {
      this._reportNonFatal('inner-scan:report', e, { silent: true });
      return null;
    }
  },

  // The own part of a container member's report node, captured when it
  // is analysed (`LoupeReport.captureOwn`) and retained in the scan's
  // budget; `_innerFinish` finishes it once its files are done. Null on a
  // failure: its node is then its row.
  async _innerReportOwn(top, cf, res, item, buffer, digests) {
    try {
      const own = LoupeReport.captureOwn(await this._innerReportInput(cf, res, item, buffer, digests));
      if (!top._report) top._report = LoupeReport.retainer();
      LoupeReport.retain(top._report, own.d);
      return own;
    } catch (e) {
      this._reportNonFatal('inner-scan:report', e, { silent: true });
      return null;
    }
  },

  async _innerReportInput(cf, res, item, buffer, digests) {
    const u8 = new Uint8Array(buffer);
    const hashes = await digests;
    const magic = this._detectMagic(u8);
    return {
      findings: cf, name: item.name, path: item.path, size: buffer.byteLength,
      format: { id: res.dispatchId || null, tag: res.formatTag || null },
      hashes, magic: magic ? magic.label : null, entropy: this._computeEntropy(u8),
      text: res.text || null, innerSkipped: item.innerSkipped || null,
    };
  },

  // The registry's detection and the dispatch handler's analysis of
  // `buffer`, on a shadow of the App that shows nothing: what lists a
  // container's files. Resolves `{ ctx, result }`.
  async _innerRoute(scan, file, buffer) {
    const ctx = Object.create(this);
    ctx._headless = true;
    ctx.findings = RenderRoute._emptyFindings();
    ctx.currentResult = RenderRoute._emptyResult(buffer);
    ctx._renderEpoch = 0;
    ctx._fileMeta = { name: file.name, size: file.size };
    ctx._currentAnalyzer = null;
    ctx._scheduleSidebarRefresh = () => {};
    ctx._wireInnerFileListener = () => {};

    // Archive rows listed while analysing count against the scan's own
    // budget. Renderers read the budget off `window.app`, so swap it there
    // for the call: `this` is a shadow of the App when the Node build
    // analyses a file (`_analyseFile`), and a budget set on the shadow
    // would leave every analysis drawing on the one App's budget.
    const host = (typeof window !== 'undefined' && window.app) || this;
    const shownBudget = host._archiveBudget;
    const shownDecode = host._decodeBudget;
    if (scan.budget) host._archiveBudget = scan.budget;
    if (scan.decodeBudget) host._decodeBudget = scan.decodeBudget;
    try {
      return { ctx, result: await RenderRoute.run(file, buffer, ctx, null, 0) };
    } finally {
      host._archiveBudget = shownBudget;
      host._decodeBudget = shownDecode;
    }
  },

  // Analyse `buffer` the way `_loadFile` does, minus the view. Resolves
  // `{ findings, format }`; the findings carry the renderer's analysis,
  // the YARA rows and the decoded payloads. `limits` defaults to the
  // scan's (`InnerScan.limits()`); the Node build passes its own for the
  // file it was given (src/node/analyse.js).
  async _innerAnalyze(scan, file, buffer, limits, run) {
    const L = limits || InnerScan.limits();
    const abandoned = () => { if (run && run.late) throw new Error('inner-late'); };
    const { ctx, result } = await this._innerRoute(scan, file, buffer);
    abandoned();
    const cf = ctx.findings || RenderRoute._emptyFindings();
    const format = (result && (result.formatTag || result.dispatchId)) || '';
    const dispatchId = (result && result.dispatchId) || '';
    const formatTag = (result && result.formatTag) || '';

    // The text a view of this file would show and scan: the file's own
    // text for the formats that are text, or what the renderer says it
    // shows (`findings._viewText`, a package's manifest). Text longer
    // than `textBytes` is analysed as far as that and said to be cut, so
    // padding a file past the cap does not hide what comes before it.
    let text = '';
    let cut = false;
    const bytes = new Uint8Array(buffer);
    if (typeof cf._viewText === 'string' && cf._viewText) {
      cut = cf._viewText.length > L.textBytes;
      text = lfNormalize(cut ? cf._viewText.slice(0, L.textBytes) : cf._viewText);
    } else if (InnerScan.TEXT_FORMATS.has(dispatchId)) {
      const head = bytes.length > L.textBytes ? bytes.subarray(0, L.textBytes) : bytes;
      const pt = new PlainTextRenderer();
      const enc = pt._detectEncoding(head);
      if (enc.isText) {
        text = lfNormalize(pt._decodeAs(head, enc.encoding));
        cut = head.length < bytes.length;
      }
    }
    if (cut) {
      const mib = Math.round(L.textBytes / (1024 * 1024));
      analysisIncomplete(cf, `only the first ${mib} MiB of its text were searched for indicators and encoded content`,
        `the contents scan reads that much of a file's text; open the file to analyse all of it`, 'info');
    }

    const wm = window.WorkerManager;
    const workers = !!(wm && wm.workersAvailable && wm.workersAvailable());
    // The decoded-payload YARA jobs (the gate and the reassembled
    // script's re-scan) on the scan's own channel.
    const decodedWm = workers ? {
      workersAvailable: () => wm.workersAvailable(),
      runDecodedYara: (payloads, source, o) => wm.runDecodedYara(payloads, source, Object.assign({}, o, { inner: true })),
    } : null;
    const dot = file.name.lastIndexOf('.');
    const ext = dot >= 0 ? file.name.slice(dot + 1).toLowerCase() : '';

    // Decoder pass, on the contents scan's own worker channel. Without
    // workers it is skipped: the synchronous detector would block the page.
    const decode = async () => {
      if (!workers) return;
      try {
        // A program over its size limit: the bounded slice it was read
        // from, not a copy of the file.
        const cr0 = ctx.currentResult || {};
        const out = await wm.runEncoded((cr0.boundedBuffer || buffer).slice(0), text, {
          fileType: ext,
          formatTag: format || null,
          mimeAttachments: cf._mimeAttachments || null,
        }, true);
        cf.encodedContent = (out.findings || []).filter(Boolean)
          .concat(await this._decodeMacros(cf, null, wm, true));
        // As `_loadFile` does: the decoded-payload rules over each
        // payload, then the spans stitched back into one script.
        await this._decodedYaraPass(cf.encodedContent, false, decodedWm);
        cf.reconstructedScript = this._reassemblyBuild(text, cf.encodedContent.filter(ef => !ef._source), 'auto');
      } catch (e) {
        if (e && e.message === 'superseded') throw e;
        if (e && e._watchdogTimeout) this._decodersTimedOut(cf, e);
        else if (!(e && e.message === 'workers-unavailable')) {
          this._reportNonFatal('inner-scan:decode', e, { silent: true });
        }
        cf.encodedContent = [];
      }
    };

    // YARA. The input is what `_loadFile` would scan: the renderer's
    // augmented buffer, else the text, else the bytes.
    const yara = async () => {
      const cr = ctx.currentResult || {};
      // Text cut at `textBytes`: the rules read the whole file instead.
      const yaraBuf = cr.yaraBuffer || (text && !cut ? new TextEncoder().encode(text).buffer : buffer);
      const source = this._getAllYaraSource();
      if (!source || !yaraBuf) return;
      // A program's own data: the rules that opt out of it are skipped.
      const context = { formatTag: format || null, programData: !!(result && result.programData === true) };
      let results = null;
      let sync = !workers;
      if (!sync) {
        try {
          // The worker takes ownership of what it is sent; the file's own
          // bytes are still needed (a nested container reads from them).
          const send = yaraBuf === buffer ? yaraBuf.slice(0) : yaraBuf;
          const out = await wm.runYara(send, source, { formatTag: context.formatTag, programData: context.programData, inner: true });
          results = out.results || [];
        } catch (e) {
          if (e && e.message === 'superseded') throw e;
          if (e && e.message === 'workers-unavailable' && yaraBuf.byteLength) sync = true;
          else if (e && e._watchdogTimeout) this._workerTimedOut(cf, e, 'the YARA rules');
          else this._reportNonFatal('inner-scan:yara', e, { silent: true });
        }
      }
      if (sync && yaraBuf.byteLength <= PARSER_LIMITS.SYNC_YARA_FALLBACK_MAX_BYTES) {
        if (!scan.rules) scan.rules = YaraEngine.parseRules(source).rules || [];
        results = YaraEngine.scan(yaraBuf, scan.rules, { context });
      }
      return results;
    };

    // The indicator sweep the opened file gets, over the text the scan
    // has and the VBA source. It reads only the renderer's rows, so it
    // runs alongside the other two passes.
    const sweep = async () => {
      if (!InnerScan.SWEEP) return null;
      const vba = (cf.modules || []).map(m => (m && m.source) || '');
      const size = vba.reduce((n, s) => n + s.length, text.length);
      if (workers && size > InnerScan.SWEEP_SYNC_MAX) {
        try {
          const existingValues = (cf.externalRefs || []).concat(cf.interestingStrings || []).map(r => r && r.url);
          const out = await wm.runIocExtract(text, { vbaModuleSources: vba, existingValues }, true);
          return { rows: out.findings || [], dropped: out.droppedByType, seen: out.totalSeenByType };
        } catch (e) {
          if (e && e.message === 'superseded') throw e;
          if (e && e._watchdogTimeout) { this._workerTimedOut(cf, e, 'the indicator extraction'); return null; }
          this._reportNonFatal('inner-scan:sweep', e, { silent: true });
        }
      }
      const rows = ctx._extractInterestingStrings(text, cf);
      return { rows, dropped: rows._droppedByType, seen: rows._totalSeenByType };
    };

    // The passes are independent and each has a worker of its own.
    const [, ruleHits, swept] = await Promise.all([decode(), yara(), sweep()]);

    // The indicator rows the opened file would list: the sweep's, then
    // each decoded payload's, through the same helpers and in the same
    // order as `_loadFile`. None of this moves the verdict; it fills the
    // member's report node.
    if (swept) {
      const have = new Set((cf.externalRefs || []).concat(cf.interestingStrings || []).map(r => r && r.url));
      const fresh = swept.rows.filter(r => r && r.url && !have.has(r.url) && have.add(r.url));
      cf.interestingStrings = (cf.interestingStrings || []).concat(fresh);
      ctx._backfillUrlSiblings(fresh);
      if (swept.dropped && swept.dropped.size > 0) {
        cf._iocTruncation = { droppedByType: swept.dropped, totalSeenByType: swept.seen };
      }
    }
    ctx._mergeEncodedContent(cf.encodedContent, text);
    cf.encodedContent = (cf.encodedContent || []).filter(ef => ef && !ef._detectionOnly);
    if (cf.reconstructedScript) {
      abandoned();
      try {
        await ctx._reassemblyAnalyze(cf, decodedWm);
      } catch (e) {
        if (e && e.message === 'superseded') throw e;
        this._reportNonFatal('inner-scan:reassembly', e, { silent: true });
      }
    }
    if (typeof dedupeHostPivots === 'function') dedupeHostPivots(cf);
    if (typeof annotateNicelist === 'function') annotateNicelist(cf);
    // The rule hits last, as a shown file gets them (after its sidebar
    // paint), so the rows read in the same order.
    if (ruleHits) this._yaraRowsInto(cf, ruleHits, null);

    return { findings: cf, format, dispatchId, formatTag, text };
  },

  // The report of a file analysed without a view, as the shown file's
  // report would read: the same detection, analysers, rules, decoder pass
  // and contents scan as above, and the file's own text whole (the shown
  // file's is not cut at `INNER_TEXT_BYTES`). Runs on a shadow of the App,
  // so nothing shown changes. The Node build analyses every file through
  // this (src/node/analyse.js); `__loupeTest.analyseHeadless` holds the
  // page to the same answer. A log or table the page opens as a Timeline is
  // analysed here like any other file. Resolves `{ report }`.
  // `opts.version` is the report's tool version, `opts.unavailable` goes
  // to `LoupeReport.build`.
  async _analyseFile(name, buffer, opts) {
    const o = opts || {};
    const ctx = Object.create(this);
    ctx.findings = null;
    ctx.currentResult = null;
    ctx._navStack = [];
    ctx._innerScan = null;
    ctx._archiveBudget = new ArchiveBudget();
    ctx._decodeBudget = new CodecBudget();
    const file = InnerScan.fileLike(name, buffer);
    const scan = {
      findings: null, stopped: false, t0: (typeof performance !== 'undefined') ? performance.now() : Date.now(),
      budget: new ArchiveBudget(), decodeBudget: new CodecBudget(), rules: null, lastSig: null, lastSidebar: 0,
    };
    const res = await ctx._innerAnalyze(scan, file, buffer, Object.assign(InnerScan.limits(), { textBytes: Infinity }));
    const cf = res.findings;
    // What it holds, scanned as for a shown container. The shadow's nav
    // stack is what keeps a scan of a file that is not shown alive.
    if (Array.isArray(cf._innerFiles) && cf._innerFiles.length) {
      cf.inner = InnerScan.state(cf._innerFiles.length);
      ctx._navStack = [{ findings: cf, currentResult: { buffer } }];
      ctx._innerScanStart(cf);
      const running = ctx._innerScan;
      if (running && running.promise) await running.promise;
      ctx._navStack = [];
    }
    const u8 = new Uint8Array(buffer);
    const hashes = await this._hashFile(buffer);
    const magic = this._detectMagic(u8);
    const report = LoupeReport.build({
      findings: cf,
      name,
      size: buffer.byteLength,
      format: { id: res.dispatchId || null, tag: res.formatTag || null },
      hashes: res.dispatchId === 'folder' ? null : hashes,
      magic: magic ? magic.label : null,
      entropy: this._computeEntropy(u8),
      text: res.text || null,
    }, { version: o.version || null, unavailable: o.unavailable });
    return { report };
  },

  // ── Showing the results ────────────────────────────────────────────────

  // Record progress on the container and, when it is the shown file,
  // repaint what changed.
  _innerPublish(scan, item, force) {
    const f = scan.findings;
    const sig = InnerScan.mirror(f);
    // A Timeline's files: the strip above the Timeline, no sidebar.
    if (f._timeline) {
      const tl = this._timelineCurrent;
      if (tl && tl._verdictFindings === f) this._timelineVerdictPaint();
      return;
    }
    if (this.findings !== f) return;
    const docEl = this._innerDocEl();
    if (docEl) {
      if (item) this._innerPaintItem(docEl, item);
      this._innerPaintStatus(docEl, f.inner);
      if (force) this._innerRollUp(docEl);
    }
    // The sidebar lists the rows and names the verdict. Re-render it when
    // the rows changed, at most twice a second while the scan runs.
    const now = Date.now();
    const changed = sig !== scan.lastSig;
    if (force || (changed && now - scan.lastSidebar > 500)) {
      scan.lastSig = sig;
      scan.lastSidebar = now;
      const name = (this._fileMeta && this._fileMeta.name) || '';
      this._renderSidebar(name, this._currentAnalyzer || null);
    }
  },

  _innerDocEl() {
    const pc = document.getElementById('page-container');
    return (pc && pc.firstElementChild) || null;
  },

  // Repaint every chip and the status line of the shown file. Used when a
  // view comes back (Back, a workspace switch) or was rebuilt.
  _innerPaintAll() {
    const f = this.findings;
    if (f && f._timeline) { this._timelineVerdictPaint(); return; }
    const docEl = this._innerDocEl();
    if (!f || !f.inner || !docEl) return;
    for (const it of f.inner.items) this._innerPaintItem(docEl, it);
    this._innerPaintStatus(docEl, f.inner);
    this._innerRollUp(docEl);
  },

  _innerPaintItem(docEl, item) {
    const chip = InnerScan.chip(item);
    const rank = InnerScan.sortRank(item);
    let placed = false;
    docEl.querySelectorAll('.arch-view').forEach((root) => {
      if (ArchiveTree.setVerdict(root, item.path, chip, rank)) placed = true;
    });
    if (placed) return;
    // Any other element that names the member (an attachment row, the
    // "open the decompressed file" block).
    if (!docEl._innerSlots) {
      docEl._innerSlots = new Map();
      docEl.querySelectorAll('[data-inner-path]').forEach(el => docEl._innerSlots.set(el.dataset.innerPath, el));
    }
    const host = docEl._innerSlots.get(item.path);
    if (!host) return;
    const target = host.querySelector('.zip-path') || host;
    const old = target.querySelector(':scope > .inner-chip');
    if (old) old.remove();
    target.appendChild(chip);
  },

  // Scroll to a member's row and flash it. True when there is one.
  _innerFocusRow(path) {
    const docEl = this._innerDocEl();
    if (!docEl) return false;
    let row = null;
    for (const root of docEl.querySelectorAll('.arch-view')) {
      const idx = ArchiveTree._rowIndex(root);
      const flatShown = root.querySelector('.arch-pane-flat') && !root.querySelector('.arch-pane-flat').hidden;
      const li = idx.tree.get(path);
      const tr = idx.flat.get(path);
      if (flatShown && tr) { row = tr; break; }
      if (li) {
        // Open the folders above it.
        for (let p = li.parentElement; p && p !== root; p = p.parentElement) {
          if (p.tagName === 'LI' && p.classList.contains('arch-tree-folder')) ArchiveTree._toggleFolder(p, true);
        }
        row = li.querySelector(':scope > .arch-tree-row');
        break;
      }
    }
    if (!row) {
      for (const el of docEl.querySelectorAll('[data-inner-path]')) {
        if (el.dataset.innerPath === path) { row = el; break; }
      }
    }
    if (!row) return false;
    row.scrollIntoView({ block: 'center', behavior: 'smooth' });
    row.classList.add('inner-row-flash');
    setTimeout(() => row.classList.remove('inner-row-flash'), 1200);
    return true;
  },

  _innerRollUp(docEl) {
    const cls = (rank) => (rank >= 4 ? 'inner-dot-critical' : rank === 3 ? 'inner-dot-high' : rank === 2 ? 'inner-dot-medium' : '');
    docEl.querySelectorAll('.arch-view').forEach(root => ArchiveTree.rollUpVerdicts(root, cls));
  },

  // One line above the listing: progress while the scan runs, then the
  // tally.
  _innerPaintStatus(docEl, inner) {
    let el = docEl.querySelector('.inner-status');
    if (!el) {
      el = document.createElement('div');
      el.className = 'inner-status';
      el.setAttribute('role', 'status');
      const tree = docEl.querySelector('.arch-view');
      // A listing with verdicts uses the width of the viewer, so long
      // names shorten instead of pushing the rows off screen.
      if (tree) docEl.classList.add('inner-wide');
      const slot = tree || docEl.querySelector('[data-inner-path]');
      const anchor = slot && (slot.closest('table') || slot);
      if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(el, anchor);
      else docEl.insertBefore(el, docEl.firstChild);
    }
    const done = inner.items.length;
    const c = InnerScan.counts(inner.items);
    el.classList.toggle('inner-status-running', inner.state !== 'done');
    el.replaceChildren();
    const lead = document.createElement('span');
    lead.className = 'inner-status-lead';
    if (inner.state !== 'done') {
      lead.textContent = 'Analysing contents… ' + done.toLocaleString() + ' of ' + inner.total.toLocaleString();
    } else {
      const n = done - c.skipped;
      lead.textContent = 'Contents analysed: ' + n.toLocaleString() + ' file' + (n === 1 ? '' : 's');
    }
    el.appendChild(lead);
    if (done) {
      el.appendChild(document.createTextNode(' — '));
      el.appendChild(InnerScan.countsLine(c));
    }
    if (inner.state === 'done' && inner.limit) {
      const note = document.createElement('span');
      note.className = 'inner-status-note';
      const L = InnerScan.limits();
      note.textContent = inner.limit === 'files'
        ? ' The scan stops after ' + L.files.toLocaleString() + ' files; open the rest to analyse them.'
        : inner.limit === 'bytes'
          ? ' The scan stops after ' + Math.round(L.bytes / (1024 * 1024)) + ' MB; open the rest to analyse them.'
          : ' The scan stops after ' + Math.round(L.ms / 1000) + ' s; open the rest to analyse them.';
      el.appendChild(note);
    }
  },
});
