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
// The scan's budgets are never objects a load can reset or hold. Readers
// take the load's budgets off the App (`_archiveBudget`, `_decodeBudget`),
// so for one analysis the scan puts there a loan of its own
// (`_innerRoute`), never the budgets themselves. A load that starts while
// a loan is there (a file opened, a drill-down) cuts it first
// (`_innerLoansEnd`): the load gets budgets of its own, and the analysis
// it came in the middle of is done again, under the scan's budgets as
// they were before it. A load that starts before the loan is there (while
// the scan reads the member it is about to analyse) has nothing to cut,
// so the scan lends only when no load has started on the App since it
// last passed its gate (`_innerLend`); an analysis that comes to lend
// after one is not started, and takes the path of one a load cut. Nor
// does it lend while a load is pending (from the call of `_loadFile` until
// its promise settles: `_innerLoadStart`), and its gate passes only when
// none is: a loan on the App and a pending load never meet.
//
// Order: level by level
// ---------------------
// The limits are the scan's, over the whole tree, so the order decides
// what is analysed before one is spent. The container's own files come
// first, in its lister's order (code first where the lister marks it:
// `entry.rank`, `InnerFiles.rankCode`; the ZIP members whose header
// declares more than the per-file cap, `entry.overCap`, last); then the
// files of the containers among them, container by container in the order
// they were analysed; then the level below that, and so on
// (`_innerScanTree`). So the files nearest the opened one are read first,
// and a nested container can spend the scan only on what its siblings
// left.
//
// What waits is bytes, never a listing. A container member is analysed
// once, at its own level, and its files are read then, in its turn, while
// its readers are live (`_innerReadAhead`): as many as the scan's files and
// bytes still allow after what already waits, each a copy the scan owns,
// counted in those limits as it is read. Then its verdict's own part
// (`Verdict.part`) and its report node's (`LoupeReport.captureOwn`) are
// taken, and its findings, its readers and its bytes are let go. Its item
// is pushed with the verdict of its own analysis (`item.waiting`, the
// number of its files; its row says they are not analysed yet), and its
// hold (`InnerScan.HOLDS`) keeps the copies until their level, where they
// are analysed like any file. Once its files, and theirs, are done, its
// verdict and report node are finished from what it kept (`_innerFinish`),
// field for field as from its whole findings. Items stay in the order
// their container lists them, whatever order they were analysed in, so
// rows, the verdict's rows and the report tree read as they do when every
// file is reached. The opened file keeps its listing (its view opens its
// files through it); its own files are read one by one in their turn. A
// stopped scan keeps its holds and their copies, within a room for the
// tab's stopped scans together, and a resumed one goes on from them; one
// that had to let its copies go starts again ("Stopped scans", below).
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
      overCapMs: L.INNER_OVER_CAP_MS, stoppedWait: L.INNER_STOPPED_WAIT_BYTES,
    };
  },

  state(total) {
    return { state: 'running', total: total || 0, items: [], limit: '', spent: { files: 0, bytes: 0, ms: 0, overCapMs: 0 } };
  },

  // The state a run of the scan works on: the one it started with
  // (`scan.inner`), even once its container's `findings.inner` is another
  // (a scan started again, a new listing), so a run that is stopped and
  // still finishing a file writes only into its own.
  top(scan) {
    return scan.inner || scan.findings.inner;
  },

  // The loans of a scan's budgets on an App for one analysis
  // (`_innerRoute`): a loan's record { host, archive, decode, shown:
  // { archive, decode }, open }, by each loan it put there.
  LOANS: new WeakMap(),
  // The records of the analyses running (`open`), per App.
  LENT: new WeakMap(),
  // How many loads have started on each App (`_innerLoansEnd`, whether or
  // not a loan was out). A scan notes it when it passes its gate
  // (`scan.loads`) and lends only while it is unchanged (`_innerLend`).
  LOADS: new WeakMap(),
  // How many loads are pending on each App (`_innerLoadStart`: from the
  // call of `_loadFile` until its promise settles). No loan goes on an App
  // while one is: the gate waits them out and `_innerLend` refuses.
  PENDING: new WeakMap(),

  // A run of a state that was stopped and has not returned yet (its
  // promise, which never rejects): a run of the same state started meanwhile
  // waits for it, so the stopped one's setting back (`_innerUndo`) cannot
  // undo what the new one counts.
  RUNS: new WeakMap(),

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
  // ranks with the other data), else as listed; the members whose header
  // declares more than the per-file cap (`overCap`) last of all, as their
  // lister lists them (`InnerFiles.fromZip`). Stable.
  scanOrder(entries) {
    const list = entries || [];
    const ranked = list.some(e => e && Number.isFinite(e.rank));
    if (!ranked && !list.some(e => e && e.overCap)) return list;
    return list.map((e, i) => [e && e.overCap ? 1 : 0, ranked && e && Number.isFinite(e.rank) ? e.rank : 1, i, e])
      .sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]).map(t => t[3]);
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
  // A container member is analysed once, at its own level. Its files are
  // read in its turn (`_innerReadAhead`), and once they are, what finishing
  // it after its files needs is kept in its hold (`HOLDS`):
  //
  //   queue   copies of its files not analysed yet, in the order of
  //           reading ({ path, name, size, buffer, at, … }); every hold's
  //           are also on the scan's `waitOf(top).list`, in the scan's
  //           order, so a file read later at an earlier place (the opened
  //           file's own) can take their room (`_innerEvict`);
  //   state   its files' items, as `findings.inner` holds the top's;
  //   vpart   its verdict's own part (`Verdict.part`): what its verdict
  //           reads of its findings, exactly, whatever its files add;
  //   own     its report node's own part (`LoupeReport.captureOwn`),
  //           retained in the scan's report budget like any node;
  //   chain   what its files are compared with, so a file that is one of
  //           the files it is inside is not analysed again: the opened
  //           file's bytes (alive), and the size and SHA-256 of each
  //           container between, whose bytes are let go;
  //   why     the scan limit that left some of its files unread.
  //
  // Its findings, its readers and its bytes are not kept.

  // An ArrayBuffer of a member's bytes that the scan owns: a copy, so the
  // bytes that wait are exactly the ones the scan counted, nothing else a
  // reader built stays alive through them (a view into the container's
  // bytes or into a reader's inflated block), and no reader can change or
  // hand off the bytes while they wait.
  own(data) {
    if (data instanceof ArrayBuffer) return data.slice(0);
    if (ArrayBuffer.isView(data)) return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
    return null;
  },

  // The scan's copies waiting for their level, in the scan's order, and
  // how many files and bytes they are (also counted in `spent`). Kept on
  // the scan's state, so a stopped scan resumed goes on with them.
  waitOf(top) {
    if (!top._wait) Object.defineProperty(top, '_wait', { value: { list: [], files: 0, bytes: 0 }, writable: true, configurable: true });
    return top._wait;
  },

  // The containers among a container's files whose files wait, in the
  // order they were analysed (the order of the next level).
  kidsOf(state) {
    if (!state._kids) Object.defineProperty(state, '_kids', { value: [], writable: true, configurable: true });
    return state._kids;
  },

  // The scan's archive and decode budgets, kept on its state like what it
  // spent, so a scan stopped and resumed reads under what it had left.
  budgetsOf(top) {
    if (!top._budgets) {
      Object.defineProperty(top, '_budgets', {
        value: {
          archive: (typeof ArchiveBudget !== 'undefined') ? new ArchiveBudget() : null,
          decode: (typeof CodecBudget !== 'undefined') ? new CodecBudget() : null,
        },
        writable: true, configurable: true,
      });
    }
    return top._budgets;
  },

  // What the reads of the scan's runs charged to the load's budgets (the
  // archive budget's bytes and entries, the decode budget and its clock:
  // `InnerFiles.account`), given to every read (`_innerTake`), kept on its
  // state. Its own budgets (`budgetsOf`) are not counted: it sets those
  // back itself (`restore`), and a scan that starts again has new ones.
  // A file whose turn a stop cut short gives back what it charged
  // (`_innerUndo`); a scan that starts again, all of it (`_innerScanAgain`).
  accountOf(top) {
    if (!top._account) {
      const b = InnerScan.budgetsOf(top);
      Object.defineProperty(top, '_account', { value: InnerFiles.account([b.archive, b.decode]), writable: true, configurable: true });
    }
    return top._account;
  },

  // A new item for a member (`entry` a listing's entry or a waiting copy).
  item(entry) {
    return {
      path: entry.path, name: entry.name || InnerScan.basename(entry.path), size: entry.size || 0, status: 'done',
      tier: 'low', reason: '', reasonIsInner: false, drivers: [], format: '',
    };
  },

  // `a`, a file a member is inside (`chain`), has the member's bytes `u8`:
  // compared byte for byte when `a` is bytes, else by size and SHA-256
  // (`digest()` resolves the member's, computed once).
  async same(a, u8, digest) {
    if (!a) return false;
    if (ArrayBuffer.isView(a)) return InnerScan.sameBytes(a, u8);
    if (a.size !== u8.length || !a.sha256) return false;
    const d = await digest();
    return !!(d && d.sha256 === a.sha256);
  },

  // The scan's budgets as they stand, and set back to that: a file whose
  // analysis a stop cut short is analysed again on resume, under what the
  // budgets had left before it.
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
    return 'the contents scan stops after ' + Math.round(L.ms / 1000) + ' s';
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
    this._innerPrune(null);
    if (!f || !Array.isArray(f._innerFiles) || !f._innerFiles.length) return;
    if (f.inner && f.inner._restart) this._innerScanAgain(f);
    if (!f.inner) f.inner = InnerScan.state(f._innerFiles.length);
    this._innerPaintAll();
    this._innerScanStart(f);
  },

  // ── Stopped scans ──────────────────────────────────────────────────────
  //
  // A stopped scan keeps what it finished, and the copies that wait for
  // their level so that it goes on from them when its container is shown
  // again. Every drill-down stops one, and every hidden workspace view
  // holds one, so the copies stopped scans keep are bounded for the tab
  // together: `PARSER_LIMITS.INNER_STOPPED_WAIT_BYTES`. A scan stopped with
  // more waiting than there is room for lets its copies go
  // (`_innerLetGo`); the scans stopped longest ago give way first to a
  // newer stop that fits. A scan that let its copies go starts again from
  // its container's listing when it is next started (`_innerScanAgain`):
  // a fresh scan, whose results replace the old ones as it makes them.
  // Either way the file ends with the result of an undisturbed scan.

  // Stopped scans keeping copies, the one stopped longest ago first:
  // [{ inner, findings }], one list for the App and its shadows (the tab).
  _innerStoppedList() {
    if (!this._innerStopped) this._innerStopped = [];
    return this._innerStopped;
  },

  // A container's findings is open: shown, on the nav stack, or in a
  // hidden workspace view. A Timeline's files (src/app/app-timeline-
  // verdict.js) count as shown only while that Timeline is on screen.
  _innerOpen(f) {
    if (!f) return false;
    if (f._timeline) {
      const tl = this._timelineCurrent;
      if (tl && !tl._destroyed && tl._verdictFindings === f) return true;
    } else if (this.findings === f) return true;
    const inStack = (stack) => (stack || []).some(fr => fr && fr.findings === f);
    if (inStack(this._navStack)) return true;
    const entries = (this.workspace && this.workspace.entries) || [];
    return entries.some(e => e && e.view
      && ((e.view.frame && e.view.frame.findings === f) || inStack(e.view.navStack)));
  },

  // A stopped scan whose container is no longer open, or whose container
  // has another scan now, is let go: nothing resumes it. Whenever a view
  // is shown and whenever a scan starts or stops.
  _innerPrune(but) {
    const list = this._innerStoppedList();
    for (let i = list.length - 1; i >= 0; i--) {
      const e = list[i];
      if (e.inner === but) { list.splice(i, 1); continue; }
      if (e.findings.inner === e.inner && this._innerOpen(e.findings)) continue;
      list.splice(i, 1);
      this._innerLetGo(e.inner);
    }
  },

  // A scan has stopped (`scan.stopped`): keep its copies within the tab's
  // room, or let them go. Once per scan.
  _innerPark(scan) {
    if (!scan || scan.parked || !scan.findings) return;
    scan.parked = true;
    const inner = InnerScan.top(scan);
    const list = this._innerStoppedList();
    this._innerPrune(inner);
    if (!inner || inner.state === 'done' || inner._restart) return;
    const bytes = InnerScan.waitOf(inner).bytes;
    if (!bytes) return;
    if (scan.findings.inner !== inner || !this._innerOpen(scan.findings)) { this._innerLetGo(inner); return; }
    const room = InnerScan.limits().stoppedWait;
    if (bytes > room) { this._innerLetGo(inner); return; }
    let used = list.reduce((n, e) => n + InnerScan.waitOf(e.inner).bytes, 0);
    while (list.length && used + bytes > room) {
      const old = list.shift();
      used -= InnerScan.waitOf(old.inner).bytes;
      this._innerLetGo(old.inner);
    }
    list.push({ inner, findings: scan.findings });
  },

  // A stopped scan's copies are let go, and it is marked to start again.
  // A run of it that is still finishing a file has its own references to
  // that file only; nothing reads a copy once its scan has stopped.
  _innerLetGo(inner) {
    if (!inner || inner.state === 'done') return;
    const w = InnerScan.waitOf(inner);
    for (const rec of w.list) {
      rec.buffer = null;
      if (rec.hold) rec.hold.queue = [];
    }
    w.list = [];
    w.files = 0;
    w.bytes = 0;
    Object.defineProperty(inner, '_restart', { value: true, writable: true, configurable: true });
  },

  // A scan whose copies were let go starts again: a fresh state, from the
  // container's listing. The rows the old one painted are cleared the
  // next time the view is painted (`_innerPaintAll`); its `_inner` rows
  // go now. What the old one's reads charged to the load's budgets
  // (`accountOf`) is given back, so the new one reads its files under the
  // budgets an undisturbed scan would have: once a run of the old one
  // still finishing a file has returned (all its reads are then counted),
  // and before the new one starts, which waits for that (`RUNS`).
  _innerScanAgain(f) {
    const old = f && f.inner;
    if (!old || !old._restart) return;
    const list = this._innerStoppedList();
    for (let i = list.length - 1; i >= 0; i--) if (list[i].inner === old) list.splice(i, 1);
    f.inner = InnerScan.state(Array.isArray(f._innerFiles) ? f._innerFiles.length : 0);
    const acct = old._account || null;
    const giveBack = () => {
      try { if (acct) acct.giveBack(); } catch (e) { this._reportNonFatal('inner-scan:give-back', e, { silent: true }); }
    };
    const prev = InnerScan.RUNS.get(old);
    if (prev) InnerScan.RUNS.set(f.inner, prev.then(giveBack));
    else giveBack();
    const stale = (old._stale || []).concat(old.items.map(it => it && it.path).filter(Boolean));
    Object.defineProperty(f.inner, '_stale', { value: stale, writable: true, configurable: true });
    InnerScan.mirror(f);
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
    if (!f || !f.inner) return;
    if (f.inner._restart) this._innerScanAgain(f);
    if (f.inner.state === 'done') return;
    const cur = this._innerScan;
    if (cur && cur.findings === f && !cur.stopped) return;
    if (cur) this._innerScanStop();
    const inner = f.inner;
    // Running now: its copies count in its own limits, not in the room
    // for stopped scans.
    this._innerPrune(inner);
    const budgets = InnerScan.budgetsOf(inner);
    const scan = {
      findings: f,
      inner,
      stopped: false,
      t0: (typeof performance !== 'undefined') ? performance.now() : Date.now(),
      budget: budgets.archive,
      decodeBudget: budgets.decode,
      rules: null,
      lastSig: null,
      lastSidebar: 0,
      // The loads started on the App when it last passed its gate: what
      // it may lend after (`_innerLend`). None yet: it lends only once it
      // has passed one.
      loads: null,
      // The bytes of the container and the ones above it, so a member
      // that is one of them again is not analysed again.
      chain: this._innerChain(f),
    };
    this._innerScan = scan;
    // A stopped run of this state still finishing a file goes first.
    const prev = InnerScan.RUNS.get(inner);
    const run = prev
      ? prev.then(() => {
        if (scan.stopped) return undefined;
        scan.t0 = (typeof performance !== 'undefined') ? performance.now() : Date.now();
        return this._innerScanRun(scan);
      })
      : this._innerScanRun(scan);
    const settled = run.catch((e) => { this._reportNonFatal('inner-scan', e, { silent: true }); });
    InnerScan.RUNS.set(inner, settled);
    scan.promise = settled
      .then(() => {
        if (InnerScan.RUNS.get(inner) === settled) InnerScan.RUNS.delete(inner);
        // Stopped some other way than `_innerScanStop` (its container is
        // no longer open, a worker job of its superseded): its copies too.
        if (scan.stopped) this._innerPark(scan);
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
    this._innerPark(scan);
  },

  // True while the scan's container is still open somewhere: shown, a
  // parent of what is shown, or in a workspace entry that is hidden
  // (`_innerOpen`).
  _innerScanAlive(scan) {
    if (!scan || scan.stopped) return false;
    return this._innerOpen(scan.findings);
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
    return InnerScan.top(scan).spent.ms + (now - scan.t0);
  },

  // Between files: let the page breathe, wait out a file that is loading,
  // and stop if the container has gone. It passes only when no load is
  // pending on the App (`_innerLoadStart`) and the loading screen is
  // hidden (other flows show it), and it is the one place a scan notes
  // what it may lend after. No load waits on it: `_loadFile` never awaits
  // a scan (`_innerScanKick` starts one and returns).
  // (A superseded load hides the loading screen while a newer one runs:
  // the screen alone does not say that no load is under way.)
  // A container with thousands of rows that are not read (past a cap,
  // or unreadable) yields every 30 ms rather than after each row.
  // The time it waits here for a load is not the scan's: it is taken off
  // its clock (`scan.t0`), so a load that stays pending costs the scan no
  // files under its time limit.
  async _innerScanGate(scan) {
    const now = Date.now();
    if (!scan.lastYield || now - scan.lastYield >= 30) {
      await new Promise(r => setTimeout(r, 0));
      scan.lastYield = Date.now();
    }
    const clock = () => ((typeof performance !== 'undefined') ? performance.now() : Date.now());
    let since = null;
    const waited = () => { if (since !== null && Number.isFinite(scan.t0)) scan.t0 += clock() - since; };
    for (;;) {
      if (!this._innerScanAlive(scan)) { waited(); scan.stopped = true; return false; }
      const loading = document.getElementById('loading');
      if ((!loading || loading.classList.contains('hidden')) && !this._innerPending()) {
        waited();
        // No load under way: the loads started so far are what its next
        // analysis may lend after (`_innerLend`).
        scan.loads = this._innerLoads();
        return true;
      }
      if (since === null) since = clock();
      await new Promise(r => setTimeout(r, 60));
    }
  },

  // The App the scan lends to (`_innerRoute`), and how many loads have
  // started on it.
  _innerHost() {
    return (typeof window !== 'undefined' && window.app) || this;
  },

  _innerLoads(host) {
    return InnerScan.LOADS.get(host || this._innerHost()) || 0;
  },

  // How many loads are pending on the App the scan lends to.
  _innerPending(host) {
    return InnerScan.PENDING.get(host || this._innerHost()) || 0;
  },

  // A load starts on this App (`_loadFile`, as it is called): the start is
  // counted and every loan out on it is cut (`_innerLoansCut`), and it is
  // pending until the function returned is called, which `_loadFile` does
  // once its promise settles. A second call does nothing, so the count
  // always comes back to what it was. The App's fields keep the loans,
  // cut, until the load decides what it holds (`_innerLoansEnd`): budgets
  // of its own for a load that resets them, the ones they stood in front of
  // for a drill-down.
  _innerLoadStart() {
    const app = this;
    this._innerLoansCut();
    InnerScan.PENDING.set(app, (InnerScan.PENDING.get(app) || 0) + 1);
    let open = true;
    return () => {
      if (!open) return;
      open = false;
      InnerScan.PENDING.set(app, Math.max(0, (InnerScan.PENDING.get(app) || 0) - 1));
    };
  },

  async _innerScanRun(scan) {
    const f = scan.findings;
    const inner = InnerScan.top(scan);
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
      for (const fr of level) {
        await this._innerFramePass(scan, fr);
        if (scan.stopped) return;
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
        for (const [it, h] of kids) next.push({ state: h.state, depth: h.depth, item: it, hold: h, parent: fr });
        if (!fr.kids) this._innerScanClose(scan, fr);
      }
      level = next;
    }
  },

  // The containers among `fr`'s files whose own files wait, in the order
  // they were analysed: [item, hold].
  _innerFrameKids(fr) {
    const out = [];
    for (const it of InnerScan.kidsOf(fr.state)) {
      const h = it && InnerScan.HOLDS.get(it);
      if (h) out.push([it, h]);
    }
    return out;
  },

  // A container's files at their level. The opened file's: read from its
  // listing one by one, a row each. A held container's: the copies its
  // turn read, analysed in the order they were read, while the scan's time
  // lasts. A container whose files are then all done is finished at once.
  async _innerFramePass(scan, fr) {
    if (fr.closed) return;
    const h = fr.hold;
    if (!h) {
      await this._innerScanList(scan, fr, fr.entries);
      if (!scan.stopped) InnerScan.listOrder(fr.state);
      return;
    }
    const L = InnerScan.limits();
    const top = InnerScan.top(scan);
    for (const rec of h.queue.slice()) {
      if (this._innerScanElapsed(scan) >= L.ms) {
        if (!top.limit) top.limit = 'time';
        if (!h.why) h.why = 'time';
        break;
      }
      if (!(await this._innerScanGate(scan))) return;
      const tx = this._innerTx(scan);
      const item = await this._innerScanCopy(scan, rec, h);
      if (scan.stopped) { this._innerUndo(scan, tx); return; }
      // Analysed: still counted, no longer waiting.
      this._innerUnqueue(top, rec);
      InnerScan.AT.set(item, rec.at);
      h.state.items.push(item);
      this._innerCommit(scan, h.state, item, false);
    }
    InnerScan.listOrder(h.state);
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

  // The opened file's files in `entries` not yet in its items, in scan
  // order (`InnerScan.scanOrder`), each read when its turn comes.
  async _innerScanList(scan, fr, entries) {
    const state = fr.state;
    const have = new Set(state.items.map(it => it.path));
    const at = new Map();
    (entries || []).forEach((e, i) => { if (e && !at.has(e)) at.set(e, i); });
    for (const entry of InnerScan.scanOrder(entries)) {
      if (!entry || have.has(entry.path)) continue;
      if (!(await this._innerScanGate(scan))) return;
      const tx = this._innerTx(scan);
      const item = await this._innerScanOne(scan, entry, fr.depth, fr.chain || []);
      if (scan.stopped) { this._innerUndo(scan, tx); return; }
      InnerScan.AT.set(item, at.get(entry));
      state.items.push(item);
      this._innerCommit(scan, state, item, true);
      if (fr.depth === 1) this._innerPublish(scan, item, false);
    }
  },

  // Which scan limit leaves no room for one more file, or ''. A file read
  // ahead (`ahead`) comes after everything read so far, so all of it
  // counts; a file of the opened file's own comes before the copies that
  // wait, which then make room for it (`_innerEvict`).
  _innerRoom(scan, ahead) {
    const L = InnerScan.limits();
    const top = InnerScan.top(scan);
    const w = InnerScan.waitOf(top);
    const files = top.spent.files - (ahead ? 0 : w.files);
    const bytes = top.spent.bytes - (ahead ? 0 : w.bytes);
    return files >= L.files ? 'files' : bytes >= L.bytes ? 'bytes'
      : this._innerScanElapsed(scan) >= L.ms ? 'time' : '';
  },

  // What analysing one file is about to change on the scan's state, so a
  // stop in the middle sets it back (`_innerUndo`): the file is analysed
  // again on resume, its files read again, and nothing is counted twice.
  // The clock of the members that declare more than the per-file cap is
  // part of it: what reading one spent is spent again on resume.
  _innerTx(scan) {
    const top = InnerScan.top(scan);
    return {
      files: top.spent.files, bytes: top.spent.bytes, overCapMs: top.spent.overCapMs || 0,
      limit: top.limit, budgets: InnerScan.snapshot(scan), account: InnerScan.accountOf(top).mark(),
    };
  },

  _innerUndo(scan, tx) {
    const top = InnerScan.top(scan);
    top.spent.files = tx.files;
    top.spent.bytes = tx.bytes;
    top.spent.overCapMs = tx.overCapMs;
    top.limit = tx.limit;
    InnerScan.restore(scan, tx.budgets);
    // What its reads charged to the load's budgets, given back.
    InnerScan.accountOf(top).giveBack(tx.account);
  },

  // An analysed file pushed on its container's items: a container among
  // them joins the next level, and its copies the scan's waiting list
  // (its files come after everything waiting already). A file of the
  // opened file's own comes before all of that, and takes its room first.
  _innerCommit(scan, state, item, own) {
    const top = InnerScan.top(scan);
    const h = InnerScan.HOLDS.get(item);
    if (h) {
      InnerScan.kidsOf(state).push(item);
      const w = InnerScan.waitOf(top);
      for (const rec of h.queue) {
        w.list.push(rec);
        w.files++;
        w.bytes += rec.size;
      }
    }
    if (own) this._innerEvict(scan);
  },

  // A copy no longer waits: analysed, or let go.
  _innerUnqueue(top, rec) {
    const w = InnerScan.waitOf(top);
    const i = w.list.indexOf(rec);
    if (i >= 0) {
      w.list.splice(i, 1);
      w.files--;
      w.bytes -= rec.size;
    }
    const q = rec.hold ? rec.hold.queue : null;
    const j = q ? q.indexOf(rec) : -1;
    if (j >= 0) q.splice(j, 1);
  },

  // The copies that wait past what the scan's files and bytes allow once
  // the opened file's own files before them are counted: let go, latest
  // first, as if never read (the scan in its order would not have reached
  // them). Their containers say so when they finish.
  _innerEvict(scan) {
    const L = InnerScan.limits();
    const top = InnerScan.top(scan);
    const w = InnerScan.waitOf(top);
    if (!w.list.length || (top.spent.files <= L.files && top.spent.bytes < L.bytes)) return;
    let files = top.spent.files - w.files;
    let bytes = top.spent.bytes - w.bytes;
    for (let i = 0; i < w.list.length; i++) {
      const which = files >= L.files ? 'files' : bytes >= L.bytes ? 'bytes' : '';
      if (!which) {
        files++;
        bytes += w.list[i].size;
        continue;
      }
      for (const rec of w.list.slice(i)) {
        this._innerUnqueue(top, rec);
        top.spent.files--;
        top.spent.bytes -= rec.size;
        if (rec.hold && !rec.hold.why) rec.hold.why = which;
      }
      if (!top.limit) top.limit = which;
      return;
    }
  },

  // `_innerAnalyze` of one file within the per-file time. A file that
  // starts loading tears down what the previous one left running
  // (`_loadFile` destroys every open pdf.js document), which can cut this
  // analysis short. If one started meanwhile, wait for it and analyse
  // again. Resolves the result, TIMED_OUT, or null when the scan stopped.
  async _innerAnalyzeFile(scan, file, buffer) {
    const L = InnerScan.limits();
    let res = null;
    // A load meanwhile: analysed again, under the scan's budgets as they
    // were before (the first try's charges are not counted twice). One
    // that cut the loans of the scan's budgets the analysis held
    // (`res.cut`: what it read was charged elsewhere), until one is not.
    for (let attempt = 0; ; attempt++) {
      const loadToken = this._loadToken;
      const before = InnerScan.snapshot(scan);
      res = await this._innerWithin(L.fileMs, (run) => this._innerAnalyze(scan, file, buffer, null, run));
      if (scan.stopped) return null;
      if (res === InnerScan.TIMED_OUT) return res;
      const cut = !!(res && res.cut);
      if (!cut && (this._loadToken === loadToken || attempt >= 2)) break;
      InnerScan.restore(scan, before);
      if (!(await this._innerScanGate(scan))) return null;
    }
    return res;
  },

  // A container member whose files are all done: its verdict with them,
  // its report node finished from its own part, and the hold let go.
  // Copies it still holds (the scan's time ran out) are not analysed and
  // no longer counted. Files it lists that have no row (a scan limit was
  // spent before them) are counted on its scan (`unreached`) and said on
  // it.
  _innerFinish(scan, item) {
    const h = InnerScan.HOLDS.get(item);
    if (!h) return;
    const top = InnerScan.top(scan);
    for (const rec of h.queue.slice()) {
      this._innerUnqueue(top, rec);
      top.spent.files--;
      top.spent.bytes -= rec.size;
    }
    h.state.state = 'done';
    const x = { risk: 'low', incomplete: [], externalRefs: [], interestingStrings: [] };
    const left = Math.max(0, h.n - h.state.items.length);
    if (left && h.why) {
      h.state.limit = h.state.limit || h.why;
      h.state.unreached = left;
      analysisIncomplete(x, left === 1 ? 'a file inside was not analysed' : `${left.toLocaleString('en-US')} files inside were not analysed`,
        InnerScan.unreachedWhy(h.why), 'info');
    }
    const v = Verdict.finish(h.vpart, h.state.items, x.incomplete);
    delete item.waiting;
    item.inner = InnerScan.counts(h.state.items);
    this._innerVerdict(item, v);
    item.report = null;
    if (h.own) {
      try {
        const vf = { inner: h.state };
        const d = LoupeReport.captureFinish(h.own, {
          findings: vf, verdict: v, members: LoupeReport.memberList(vf, {}, true), listed: h.n,
          extra: { externalRefs: x.externalRefs, interestingStrings: x.interestingStrings },
        });
        item.report = top._report ? LoupeReport.retain(top._report, d) : d;
      } catch (e) {
        this._reportNonFatal('inner-scan:report', e, { silent: true });
      }
    }
    InnerScan.HOLDS.delete(item);
  },

  // An analysed member's row: its tier, drivers and reason from its
  // verdict (`Verdict.compute` of its findings, or a container's finished
  // from what it kept).
  _innerVerdict(item, v) {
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

  // The SHA-256 of a member's bytes, for its report node and to tell it
  // from the files it is inside; null when WebCrypto is not there.
  _innerDigest(u8) {
    return InnerScan.digests(u8).catch((e) => {
      this._reportNonFatal('inner-scan:hash', e, { silent: true });
      return null;
    });
  },

  // Analyse one of the opened file's own files, read from its listing.
  // Always resolves an item; a failure is an item with `status: 'error'`.
  // A container member's own files are read in its turn and wait for
  // their level (`_innerHold`).
  async _innerScanOne(scan, entry, depth, chain) {
    const item = InnerScan.item(entry);
    const got = await this._innerTake(scan, entry, item, chain, false);
    if (!got || scan.stopped) return item;
    // Being analysed: its container's reader keeps what it needs for the
    // next member meanwhile.
    InnerFiles.enter(entry);
    try {
      return await this._innerAnalyseMember(scan, item, entry, got.buffer, depth, chain, got.digest);
    } finally {
      InnerFiles.leave(entry);
    }
  },

  // Analyse a copy that waited for its level.
  async _innerScanCopy(scan, rec, h) {
    const item = InnerScan.item(rec);
    return this._innerAnalyseMember(scan, item, rec, rec.buffer, h.depth, h.chain, rec.digest);
  },

  // Read one member out of its container: its bytes, counted in the
  // scan's files and bytes, or null with `item` marked as not analysed and
  // why. `ahead`: read in its container's turn, to wait for its level
  // (`_innerReadAhead`): a copy the scan owns; when a scan limit leaves no
  // room, `{ limit }` and no row (its container says how many it did not
  // reach). Otherwise a file of the opened file's own, as its listing
  // gives it, and a spent limit is its row.
  async _innerTake(scan, entry, item, chain, ahead) {
    const L = InnerScan.limits();
    const top = InnerScan.top(scan);
    const skip = (why) => { item.status = 'skipped'; item.why = why; return null; };

    // A member the container lists but does not want analysed on its own.
    if (entry.skip) return skip(InnerScan.WHY[entry.skip] ? entry.skip : 'error');

    const which = this._innerRoom(scan, ahead);
    if (which) {
      if (!top.limit) top.limit = which;
      return ahead ? { limit: which } : skip('limit');
    }
    if (item.size > L.fileBytes) return skip('size');
    // A ZIP member whose header declares more than the per-file cap
    // (`InnerFiles.fromZip`, read after the others: `scanOrder`) is read
    // under a clock of its own, one for every such member of the scan,
    // nested ones too (`top`): what trying them costs is bounded once per
    // scan, whatever the nesting, and nothing it inflates is charged to a
    // budget another member or reader draws on. Once that clock has run
    // out the rest are too large, as for a reader that trusts the header.
    let clock = null;
    if (entry.overCap) {
      const left = L.overCapMs - (top.spent.overCapMs || 0);
      if (!(left > 0)) return skip('size');
      clock = { deadline: Date.now() + left, t0: Date.now() };
    }
    try {
      // The read's terms: the clock, and the account of what it charges.
      const how = Object.assign(clock || {}, { account: InnerScan.accountOf(top) });
      let got;
      try { got = await entry.read(how); } finally {
        if (clock) top.spent.overCapMs = (top.spent.overCapMs || 0) + Math.max(1, Date.now() - clock.t0);
      }
      if (scan.stopped) return null;
      const buffer = ahead ? InnerScan.own(got) : InnerScan.toArrayBuffer(got);
      // Null: damaged. Any other reason comes as InnerFiles.stop (below).
      if (!buffer) return skip('unreadable');
      if (!buffer.byteLength) return skip('empty');
      if (buffer.byteLength > L.fileBytes) return skip('size');
      // The same bytes as a file it is inside (a program carrying itself,
      // an archive holding itself): analysing it again would only repeat
      // that file, a level deeper each time.
      const u8 = new Uint8Array(buffer);
      let digest = null;
      const digestOnce = () => (digest || (digest = this._innerDigest(new Uint8Array(buffer))));
      for (const a of (chain || [])) if (await InnerScan.same(a, u8, digestOnce)) return skip('depth');
      if (scan.stopped) return null;
      item.size = buffer.byteLength;
      top.spent.files++;
      top.spent.bytes += buffer.byteLength;
      return { buffer, digest };
    } catch (err) {
      // A cancelled worker job means the scan was stopped; the item is
      // dropped by the caller.
      if (err && err.message === 'superseded') { scan.stopped = true; return null; }
      // A member that did not come out says why (InnerFiles.stop).
      if (err && err.innerWhy && InnerScan.WHY[err.innerWhy]) return skip(err.innerWhy);
      this._reportNonFatal('inner-scan:' + item.name, err, { silent: true });
      return skip('error');
    }
  },

  // Analyse a member's bytes into `item`. `src` says what its container
  // knows of it (its script language, carried or a program's own data);
  // `chain`, the files it is inside. A container among them reads its own
  // files now and waits for their level (`_innerHold`).
  async _innerAnalyseMember(scan, item, src, buffer, depth, chain, digest0) {
    const L = InnerScan.limits();
    const top = InnerScan.top(scan);
    const skip = (why) => { item.status = 'skipped'; item.why = why; return item; };
    try {
      const file = InnerScan.fileLike(item.name, buffer);
      // The language a container knows its member is in (an extracted
      // AutoIt script): the format tag of text the bytes leave untagged.
      if (src.scriptKind) file._loupeScriptKind = src.scriptKind;
      // A file a program carries (src/exe-contents.js): an archive is
      // rated by what its files do, not by their names. Only a container's
      // listing sets it; a file handed to Loupe never has it.
      if (src.carried === true) file._loupeCarried = true;
      // Bytes of a program that are no recognised format: the program's
      // own data (src/exe-contents.js). The rules for an executable hidden
      // inside a file of another kind do not apply to them (YARA's
      // `!program-data`), and a weak magic in them picks no analyser
      // (RenderRoute.run). Only a program's listing sets it.
      if (src.ownData === true) file._loupeOwnData = true;
      // The report node's hashes, computed off the main thread while the
      // file is analysed (WebCrypto copies the bytes when it is called).
      const digests = digest0 || this._innerDigest(new Uint8Array(buffer));

      const res = await this._innerAnalyzeFile(scan, file, buffer);
      if (!res) return item;
      if (res === InnerScan.TIMED_OUT) return skip('time');
      const cf = res.findings;
      item.format = res.format || '';
      item.dispatchId = res.dispatchId || '';

      // A container inside the container: its verdict includes its files,
      // which are read now and analysed at their level (`_innerScanTree`).
      if (Array.isArray(cf._innerFiles) && cf._innerFiles.length) {
        if (depth < L.depth) {
          await this._innerHold(scan, item, cf, res, buffer, digests, depth, chain);
          return item;
        }
        item.innerSkipped = 'depth';
      }

      this._innerVerdict(item, Verdict.compute(cf));
      // What the report keeps of this file: its node, not its findings.
      item.report = await this._innerReport(top, cf, res, item, buffer, digests);
      return item;
    } catch (err) {
      if (err && err.message === 'superseded') { scan.stopped = true; return item; }
      if (err && err.innerWhy && InnerScan.WHY[err.innerWhy]) return skip(err.innerWhy);
      this._reportNonFatal('inner-scan:' + item.name, err, { silent: true });
      return skip('error');
    }
  },

  // A container member, analysed: read its files now, while its readers
  // are live (`_innerReadAhead`), so whatever reading them writes on it
  // lands on its findings; then take its verdict's and its report node's
  // own parts and set up its hold (see "A container waiting for its
  // files" in InnerScan). Its findings, its readers and its bytes are let
  // go when this returns. Until its files are done, its row has the
  // verdict of its own analysis and says that its files wait.
  async _innerHold(scan, item, cf, res, buffer, digests, depth, chain) {
    const top = InnerScan.top(scan);
    const n = cf._innerFiles.length;
    const u8 = new Uint8Array(buffer);
    const h = {
      state: InnerScan.state(n), n, depth: depth + 1, queue: [], why: '',
      chain: null, own: null, vpart: null,
    };
    // What it reads ahead is counted in `spent` as it is read; let go
    // (a failure below) it is not.
    const letGo = () => {
      for (const rec of h.queue) {
        top.spent.files--;
        top.spent.bytes -= rec.size;
      }
      h.queue = [];
    };
    try {
      await this._innerReadAhead(scan, h, cf._innerFiles, (chain || []).concat([u8]));
      if (scan.stopped) return;
      // Strings copied, so nothing they were cut from stays with them.
      h.vpart = JSON.parse(JSON.stringify(Verdict.part(cf)));
      item.waiting = n;
      // Its row until its files are done: its own analysis, and the files
      // its turn could not read (damaged, too large, …).
      this._innerVerdict(item, Verdict.finish(h.vpart, h.state.items, null));
      h.own = await this._innerReportOwn(top, cf, res, item, buffer, digests);
      if (scan.stopped) return;
      // Its files are compared with it by size and SHA-256 from now on:
      // its bytes are let go. Without WebCrypto, by its bytes.
      const d = await digests;
      h.chain = (chain || []).concat([d && d.sha256 ? { size: u8.length, sha256: d.sha256 } : u8]);
    } catch (e) {
      letGo();
      delete item.waiting;
      throw e;
    }
    for (const rec of h.queue) rec.hold = h;
    InnerScan.HOLDS.set(item, h);
  },

  // A container's files, read in its turn into its hold: each a copy the
  // scan owns, in scan order, while the scan's files, bytes and time leave
  // room after everything read before them. A file not read for that is
  // counted when the container finishes (`h.why` the limit); one not read
  // for a reason of its own (damaged, too large, the same bytes as a file
  // it is inside, …) gets its row at once.
  async _innerReadAhead(scan, h, entries, chain) {
    const at = new Map();
    entries.forEach((e, i) => { if (e && !at.has(e)) at.set(e, i); });
    for (const entry of InnerScan.scanOrder(entries)) {
      if (!entry) continue;
      if (!(await this._innerScanGate(scan))) return;
      const item = InnerScan.item(entry);
      const got = await this._innerTake(scan, entry, item, chain, true);
      if (scan.stopped) return;
      if (got && got.limit) { h.why = got.limit; return; }
      if (!got) {
        InnerScan.AT.set(item, at.get(entry));
        h.state.items.push(item);
        continue;
      }
      h.queue.push({
        path: entry.path, name: item.name, size: got.buffer.byteLength, buffer: got.buffer, digest: got.digest,
        at: at.get(entry), scriptKind: entry.scriptKind || null, carried: entry.carried === true,
        ownData: entry.ownData === true, hold: null,
      });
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
  // container's files. Resolves `{ ctx, result, cut }`.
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

    // Archive rows listed and bytes decoded while analysing count against
    // the scan's own budgets. Readers take the budgets off `window.app`,
    // so they are put there for the call: `this` is a shadow of the App
    // when the Node build analyses a file (`_analyseFile`), and a budget
    // set on the shadow would leave every analysis drawing on the one
    // App's budget. Loans of them, which a load that starts meanwhile cuts
    // (`_innerLoansEnd`): `cut` then, and the file is analysed again
    // (`_innerAnalyzeFile`), or on resume if its scan was stopped. None
    // while a load is pending, or when one has started since the scan's
    // gate (`_innerLend`): the analysis is not started, and is one a load
    // cut.
    const host = this._innerHost();
    const loan = this._innerLend(host, scan);
    if (!loan) return { ctx, result: null, cut: true, refused: true };
    try {
      const result = await RenderRoute.run(file, buffer, ctx, null, 0);
      return { ctx, result, cut: this._innerLoanCut(loan) };
    } finally {
      this._innerUnlend(loan);
    }
  },

  // Put loans of the scan's budgets on `host` for one analysis; its record.
  // Null, and nothing put there, while a load is pending on `host`, or
  // when one has started there since the scan last passed its gate
  // (`scan.loads`): that load found no loan to cut, its readers may still
  // take what is on the App, and a loan put there now would be theirs.
  // With the cut at each load's start (`_innerLoansEnd`), a loan on the
  // App and a pending load never meet. A scan made by `_innerScanStart`
  // lends only once it has passed its gate (`loads` null until then);
  // one that has no `loads` (the file `_analyseFile` analyses, a scan
  // made by hand) lends whenever no load is pending.
  _innerLend(host, scan) {
    if (this._innerPending(host) > 0) return null;
    if (scan && scan.loads === null) return null;
    if (scan && scan.loads !== undefined && this._innerLoads(host) !== scan.loads) return null;
    const rec = {
      host, archive: null, decode: null, open: true,
      shown: { archive: host._archiveBudget, decode: host._decodeBudget },
    };
    const lend = (b) => (b && typeof b.loan === 'function' ? b.loan() : b || null);
    rec.archive = lend(scan.budget);
    rec.decode = lend(scan.decodeBudget);
    for (const l of [rec.archive, rec.decode]) if (l && l.lent) InnerScan.LOANS.set(l, rec);
    if (rec.archive) host._archiveBudget = rec.archive;
    if (rec.decode) host._decodeBudget = rec.decode;
    let open = InnerScan.LENT.get(host);
    if (!open) InnerScan.LENT.set(host, open = new Set());
    open.add(rec);
    return rec;
  },

  // The analysis is over: off `host` go its loans and those of every
  // analysis over before it that are still there (two analyses that
  // overlap end in any order), down to what a running one, or a load,
  // put there.
  _innerUnlend(rec) {
    rec.open = false;
    const open = InnerScan.LENT.get(rec.host);
    if (open) open.delete(rec);
    for (const k of ['archive', 'decode']) {
      const field = k === 'archive' ? '_archiveBudget' : '_decodeBudget';
      let b = rec.host[field];
      for (let i = 0; i < 64; i++) {
        const r = b && InnerScan.LOANS.get(b);
        if (!r || r.open) break;
        b = r.shown[k];
      }
      rec.host[field] = b;
    }
  },

  // Whether a load cut one of the record's loans while it was out.
  _innerLoanCut(rec) {
    return !!((rec.archive && rec.archive.isCut) || (rec.decode && rec.decode.isCut));
  },

  // A load starts on this App: it is counted (`InnerScan.LOADS`), and every
  // loan of a scan's budgets out on it is cut (a cut loan stands for a copy
  // of its budget as it was: nothing read through it reaches the scan's).
  // Whether one was.
  _innerLoansCut() {
    InnerScan.LOADS.set(this, (InnerScan.LOADS.get(this) || 0) + 1);
    const open = InnerScan.LENT.get(this);
    if (!open || !open.size) return false;
    let any = false;
    for (const rec of open) {
      for (const l of [rec.archive, rec.decode]) {
        if (l && l.lent) { l.cut(); any = true; }
      }
    }
    return any;
  },

  // A load starts on this App: every loan of a scan's budgets out on it is
  // cut (each analysis that holds one is done again: `_innerAnalyzeFile`), and
  // the App holds budgets the load can hold. `fresh` (a top-level load: a
  // file opened): new ones, the load's alone (`_resetNavStack` then puts
  // the load's own there). Otherwise (a drill-down) the ones the loans
  // stood in front of, which a drill-down shares with the file it is in.
  // Every load's start comes here, a loan out or not: it is counted
  // (`InnerScan.LOADS`), so a scan between its gate and its lend sees it.
  _innerLoansEnd(fresh) {
    const any = this._innerLoansCut();
    const open = InnerScan.LENT.get(this);
    if (!open || !open.size) return false;
    for (const k of ['archive', 'decode']) {
      const field = k === 'archive' ? '_archiveBudget' : '_decodeBudget';
      let b = this[field];
      if (!b || !InnerScan.LOANS.has(b)) continue;
      if (fresh) {
        const C = k === 'archive' ? (typeof ArchiveBudget !== 'undefined' ? ArchiveBudget : null)
          : (typeof CodecBudget !== 'undefined' ? CodecBudget : null);
        this[field] = C ? new C() : null;
        continue;
      }
      for (let i = 0; i < 64 && b && InnerScan.LOANS.has(b); i++) b = InnerScan.LOANS.get(b).shown[k];
      this[field] = b;
    }
    return any;
  },

  // The budget of kind `k` ('archive', 'decode') the App holds beneath the
  // loans of a scan's on it: the one the oldest loan there stood in front
  // of, or the App's own when none is.
  _innerBeneath(k) {
    let b = this[k === 'archive' ? '_archiveBudget' : '_decodeBudget'];
    for (let i = 0; i < 64 && b && InnerScan.LOANS.has(b); i++) b = InnerScan.LOANS.get(b).shown[k];
    return b || null;
  },

  // The App holds `budgets` ({ archive, decode }; `_loadBudgetsHold`). A
  // loan out on it that no load has cut stays in front, for the analysis
  // under way: the budgets go beneath it, where its end puts them back
  // (`_innerUnlend`). Otherwise (no loan, or loans a load has cut, whose
  // analysis is done again) they go on the App's fields.
  _innerHoldBeneath(budgets) {
    for (const k of ['archive', 'decode']) {
      const field = k === 'archive' ? '_archiveBudget' : '_decodeBudget';
      const want = budgets[k] || null;
      let rec = InnerScan.LOANS.get(this[field]);
      if (!rec || !this[field].lent) { this[field] = want; continue; }
      for (let i = 0; i < 64; i++) {
        const below = rec.shown[k];
        const next = below && InnerScan.LOANS.get(below);
        if (!next) break;
        rec = next;
      }
      rec.shown[k] = want;
    }
  },

  // Analyse `buffer` the way `_loadFile` does, minus the view. Resolves
  // `{ findings, format }`; the findings carry the renderer's analysis,
  // the YARA rows and the decoded payloads. `limits` defaults to the
  // scan's (`InnerScan.limits()`); the Node build passes its own for the
  // file it was given (src/node/analyse.js).
  async _innerAnalyze(scan, file, buffer, limits, run) {
    const L = limits || InnerScan.limits();
    // Abandoned past its time, or its scan stopped: it starts no worker job
    // that would take the channel from the next file's, or another scan's.
    const abandoned = () => {
      if (run && run.late) throw new Error('inner-late');
      if (scan && scan.stopped) throw new Error('superseded');
    };
    const { ctx, result, cut: lentCut, refused } = await this._innerRoute(scan, file, buffer);
    abandoned();
    // Not started (a load pending, or one started since the scan's gate):
    // analysed again as one a load cut (`_innerAnalyzeFile`).
    if (refused) return { findings: RenderRoute._emptyFindings(), format: '', dispatchId: '', formatTag: '', text: null, cut: true, refused: true };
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

    const out = { findings: cf, format, dispatchId, formatTag, text };
    // What its analysis read was charged to a loan a load cut: analysed
    // again (`_innerAnalyzeFile`).
    if (lentCut) out.cut = true;
    return out;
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
    // Its scan never stops; the tab's stopped scans are not its.
    ctx._innerStopped = [];
    ctx._archiveBudget = new ArchiveBudget();
    ctx._decodeBudget = new CodecBudget();
    const file = InnerScan.fileLike(name, buffer);
    const scan = {
      findings: null, stopped: false, t0: (typeof performance !== 'undefined') ? performance.now() : Date.now(),
      budget: new ArchiveBudget(), decodeBudget: new CodecBudget(), rules: null, lastSig: null, lastSidebar: 0,
    };
    // No loan goes on the App while a load is pending (`_innerLend`): in
    // the page the analysis waits until none is, and is done again if one
    // came first (once per load started). The Node build has no loads.
    let res;
    for (;;) {
      while (this._innerPending() > 0) await new Promise(r => setTimeout(r, 60));
      res = await ctx._innerAnalyze(scan, file, buffer, Object.assign(InnerScan.limits(), { textBytes: Infinity }));
      if (!res.refused) break;
    }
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
    // A run whose container has started again writes nowhere shown.
    if (InnerScan.top(scan) !== f.inner) return;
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
    // A scan started again: the rows the one before painted are cleared,
    // and its own are painted as it makes them.
    if (f.inner._stale) {
      for (const path of f.inner._stale) this._innerClearItem(docEl, path);
      f.inner._stale = null;
    }
    for (const it of f.inner.items) this._innerPaintItem(docEl, it);
    this._innerPaintStatus(docEl, f.inner);
    this._innerRollUp(docEl);
  },

  // A member's row without a verdict, as before the scan reached it.
  _innerClearItem(docEl, path) {
    let placed = false;
    docEl.querySelectorAll('.arch-view').forEach((root) => {
      if (ArchiveTree.setVerdict(root, path, null, 0)) placed = true;
    });
    if (placed) return;
    if (!docEl._innerSlots) {
      docEl._innerSlots = new Map();
      docEl.querySelectorAll('[data-inner-path]').forEach(el => docEl._innerSlots.set(el.dataset.innerPath, el));
    }
    const host = docEl._innerSlots.get(path);
    const target = host && (host.querySelector('.zip-path') || host);
    const old = target && target.querySelector(':scope > .inner-chip');
    if (old) old.remove();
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
