'use strict';
// ════════════════════════════════════════════════════════════════════════════
// analyse.js — one file in, its report out, in the Node build's analysis
// thread (dist/loupe-mcp.js; src/node/main.js starts the thread).
//
// There is no second analyser here. `App._analyseFile`
// (src/app/app-inner-scan.js) is the page's own headless path, the one its
// contents scan runs for every file inside a container, a log or table the
// page opens as a Timeline included: registry detection, the format's
// analyser, YARA, the decoder pass, the indicator sweep, the contents scan
// over what the file holds, and `LoupeReport.build`. This file adds what
// only this environment knows: what it could not check (CAPS), written into
// the report's `unavailable`. Beside the analysis, two jobs for the tools:
// `search` (a pattern over texts) and `rows` (loupe_rows: the rows of a log
// or table through the Timeline's own parse and query language).
// ════════════════════════════════════════════════════════════════════════════

const LoupeNodeAnalysis = (() => {
  // What the page does that this build cannot, and the nodes of a report
  // it concerns. Keep in step with tests/unit/node-parity.test.js, which
  // lists the fixtures each one changes.
  const CAPS = Object.freeze([
    {
      id: 'qr',
      text: 'QR codes, except in PNG and TIFF images (not in JPEG, GIF, BMP, WebP, ICO, AVIF, PDF or OneNote pages).',
      when: (n) => n.kind === 'file' && !!n.format && (['pdf', 'onenote'].includes(n.format.id)
        || (n.format.id === 'image' && !['PNG', 'TIFF', 'TIF'].includes(imageKind(n)))),
    },
    {
      id: 'view',
      text: 'The scan the browser page makes of the text it renders from a non-text file (strings, displayed text).',
      when: (n, isRoot) => isRoot && n.kind === 'file' && !!n.format
        && (!InnerScan.TEXT_FORMATS.has(n.format.id || '') || n.format.id === 'json'),
    },
  ]);

  // The image format the analyser named (its `format` metadata), which is
  // read from the bytes.
  function imageKind(n) {
    for (const g of n.facts) {
      if (g.kind !== 'fields') continue;
      for (const f of g.fields) if (f.key === 'format' && typeof f.value === 'string') return f.value.toUpperCase();
    }
    return '';
  }

  function unavailable(root) {
    const out = [];
    for (const cap of CAPS) {
      const nodes = [];
      const stack = [[root, true]];
      while (stack.length) {
        const [n, isRoot] = stack.pop();
        if (cap.when(n, isRoot)) nodes.push(n.id);
        for (let i = n.children.length - 1; i >= 0; i--) stack.push([n.children[i], false]);
      }
      if (nodes.length) out.push({ id: cap.id, text: cap.text, nodes: nodes.slice(0, 50) });
    }
    return out;
  }

  let app = null;

  // `req`: { name, bytes (ArrayBuffer), memoryMb }. Resolves `{ report,
  // rows }`: `rows` is beside the report, not in it (the report is the
  // page's): `{ kind }` exactly when loupe_rows reads the file's rows
  // (`rowsPlan`), else null.
  async function analyse(req) {
    if (!app) app = new App();
    const t0 = performance.now();
    const name = String(req.name || 'file');
    // Asked before the analysis, which may hand the bytes on.
    const rowsKind = timelineKind(name, req.bytes, req.memoryMb);
    const out = await app._analyseFile(name, req.bytes, {
      version: typeof LOUPE_VERSION !== 'undefined' ? LOUPE_VERSION : null,
      unavailable,
    });
    out.rows = rowsKind;
    // Stop what is still running, but keep the idle workers: the decoder
    // pass's thread and YARA's parsed rules serve the next file
    // (WorkerManager drops them after half a minute without work).
    if (typeof WorkerManager !== 'undefined' && WorkerManager.cancelInner) WorkerManager.cancelInner(true);
    out.ms = Math.round(performance.now() - t0);
    return out;
  }

  // Where `spec.pattern` occurs in `spec.texts` ([{ key, text }]): a
  // literal, or a regular expression through `safeRegex` (the page's guard
  // for user regexes). Runs here, in the analysis thread, so the server
  // can stop a pattern that runs away. At most `spec.limit` hits, after
  // the first `spec.skip`; `total` counts them all. A pattern with `^` or
  // `$` is matched within each line, where they are the line's ends and
  // nothing crosses a line break: with the `m` flag over the whole body,
  // `^\s*x` runs from every line start across all the blank lines after
  // it (a body of blank lines takes the whole time limit in one call).
  // Without them a pattern runs over the whole body and can cross lines.
  // Each hit kept carries its line (from 1), counted here in one pass over
  // its text, under the search's time limit, not on the server's thread.
  function search(spec) {
    const literal = !spec.regex;
    const src = literal ? String(spec.pattern).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : String(spec.pattern);
    const byLine = !literal && hasLineAnchor(src);
    const made = safeRegex(src, 'g' + (spec.caseSensitive ? '' : 'i'));
    if (!made.ok) return { error: made.error || 'invalid pattern', hits: [], total: 0 };
    const limit = Math.max(1, spec.limit | 0);
    const skip = Math.max(0, spec.skip | 0);
    const hits = [];
    let total = 0;
    let cut = false;
    // One budget for the whole search, not one per text: past it the
    // count stops early, well before the server's limit stops the thread.
    const deadline = Date.now() + 5000;
    for (const t of spec.texts) {
      const left = deadline - Date.now();
      if (left <= 0) { cut = true; break; }
      const r = byLine ? matchByLine(made.regex, t.text, deadline, 100000) : safeMatchAll(made.regex, t.text, left, 100000);
      if (r.timedOut || r.truncated) cut = true;
      let pos = 0;
      let line = 1;
      for (const m of r.matches) {
        if (!m[0].length) continue;
        total++;
        if (total > skip && hits.length < limit) {
          // Matches come in order of offset.
          for (; pos < m.index; pos++) if (t.text.charCodeAt(pos) === 10) line++;
          hits.push({ key: t.key, offset: m.index, length: m[0].length, line });
        }
      }
    }
    return { hits, total, cut, warning: made.warning || null, byLine };
  }

  // `^` or `$` outside a character class and not escaped.
  function hasLineAnchor(src) {
    let inClass = false;
    for (let i = 0; i < src.length; i++) {
      const c = src[i];
      if (c === '\\') { i++; continue; }
      if (inClass) { if (c === ']') inClass = false; continue; }
      if (c === '[') inClass = true;
      else if (c === '^' || c === '$') return true;
    }
    return false;
  }

  // `re` (global, no `m`) over each line of `str` on its own: lines end at
  // CR LF, LF, CR, U+2028 and U+2029 (the `m` flag's line ends). Matches
  // carry offsets in `str`. Same cap as safeMatchAll; stops at `deadline`
  // (a Date.now() time), looked at after every line and every match: a
  // pattern can take a millisecond or more on each line (`^a*a*a*b` on
  // lines of `a`), so a look every 256 lines let the search run on to the
  // server's limit. One slow line cannot be stopped: that limit is there
  // for it.
  function matchByLine(re, str, deadline, maxMatches) {
    const matches = [];
    let from = 0;
    const len = str.length;
    while (from <= len) {
      let end = from;
      while (end < len) {
        const c = str.charCodeAt(end);
        if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) break;
        end++;
      }
      const line = str.slice(from, end);
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(line)) !== null) {
        if (m.index === re.lastIndex) re.lastIndex++;
        if (m[0].length) {
          m.index += from;
          matches.push(m);
          if (matches.length >= maxMatches) return { matches, truncated: true, timedOut: false };
        }
        if (Date.now() > deadline) return { matches, truncated: false, timedOut: true };
      }
      if (Date.now() > deadline) return { matches, truncated: false, timedOut: true };
      if (end >= len) break;
      from = end + (str.charCodeAt(end) === 13 && str.charCodeAt(end + 1) === 10 ? 2 : 1);
    }
    return { matches, truncated: false, timedOut: false };
  }

  // ── Rows: loupe_rows ─────────────────────────────────────────────────────────────────
  //
  // The rows of a log or table, read as the page's Timeline reads them and
  // queried in its language, with no view: `App._timelineResolve` (which
  // kind the bytes are), `_timelineWorkerOpts` and `WorkerManager.
  // runTimeline` into a `RowStoreBuilder`, as `_timelineParseInWorker`
  // does; the query through `_tlTokenize`, `_tlParseQuery` and
  // `_tlCompileAst` over the store; the time column and its cells as the
  // view finds and parses them. Nothing is kept between calls: each call
  // parses the file again.
  //
  // What the file holds and the parse did not read is said: the worker's
  // `stops` (each place a Timeline parser ended before the file did, or
  // left a record out: src/workers/timeline.worker.js) go back with the
  // reply, as does the row cap.
  //
  // Bounds. The host ends this thread past its own time limit (`rowsMs`,
  // parse and query together) and past `memoryMb`. The parse keeps at
  // most `MAX_TIMELINE_ROWS` rows (the worker's cap). What crosses back to
  // the server is bounded by the request, whatever the file holds: rows
  // and cells until `maxChars` characters, each cell cut at CELL_CHARS
  // (a whole row's at `maxChars`), column names at NAME_CHARS and at most
  // NAMES of them, at most STOPS stops. A count holds at most COUNT_KEYS
  // different values at a time, each by its first KEY_CHARS characters
  // (`countBy`); a text sort keeps a prefix of each key, shorter as there
  // are more rows (SORT_CHARS in all). Every such cut is counted in the
  // reply.
  const CELL_CHARS = 200;
  const NAME_CHARS = 200;
  const NAMES = 1000;
  const COLS_SHOWN = 16;
  const COUNT_KEYS = 50000;
  const KEY_CHARS = 200;
  const SORT_CHARS = 16 * 1024 * 1024;
  const STOPS = 20;
  // A CloudTrail file in its wrapped form is parsed as one JSON document,
  // and each record written again on a line of its own, before its rows
  // are read: the text, its copies, an object and a line for each record,
  // and each record flattened to its cells. What that takes is reckoned
  // before, in one pass over the bytes (`unwrapCost`, outside strings):
  // UNWRAP_BYTE a byte, UNWRAP_NODE an object or array, UNWRAP_ELEM an
  // element of an array, UNWRAP_MEMBER a member of an object, and
  // UNWRAP_WIDE one of an object of more than WIDE members (whose keys
  // become columns or `_extra` text one by one: the costly shape). The
  // file is read only while that stays within UNWRAP_SHARE of the
  // thread's memory bound. Measured, as peak memory over the bytes of an
  // 8 MB file, against shapes of many short keys, long arrays of small
  // and of fractional numbers, of short strings, empty records, small
  // nested records and real CloudTrail records: the reckoning is above
  // each, and within 1.2 times the real records' (so a real file up to
  // the server's file size limit is read at the default memory bound).
  const UNWRAP_BYTE = 4;
  const UNWRAP_NODE = 165;
  const UNWRAP_ELEM = 75;
  const UNWRAP_MEMBER = 200;
  const UNWRAP_WIDE = 450;
  const WIDE = 256;
  const UNWRAP_SHARE = 0.85;
  const UNWRAP_DEPTH = 4096;
  function unwrapCost(u8) {
    const kind = new Uint8Array(UNWRAP_DEPTH);
    const cnt = new Float64Array(UNWRAP_DEPTH);
    let d = 0;
    let nodes = 0;
    let members = 0;
    let wide = 0;
    let elems = 0;
    let inStr = false;
    const close = (k) => {
      const n = cnt[k];
      if (kind[k] === 1) { if (n > WIDE) wide += n; else members += n; } else elems += n;
    };
    for (let i = 0; i < u8.length; i++) {
      const b = u8[i];
      if (inStr) {
        if (b === 0x5C) i++;
        else if (b === 0x22) inStr = false;
        continue;
      }
      if (b === 0x22) inStr = true;
      else if (b === 0x7B || b === 0x5B) {
        nodes++;
        if (d < UNWRAP_DEPTH) { kind[d] = b === 0x7B ? 1 : 2; cnt[d] = b === 0x5B ? 1 : 0; }
        d++;
      } else if (b === 0x7D || b === 0x5D) {
        if (d > 0) { d--; if (d < UNWRAP_DEPTH) close(d); }
      } else if (b === 0x3A) {
        if (d > 0 && d <= UNWRAP_DEPTH && kind[d - 1] === 1) cnt[d - 1]++;
        else members++;
      } else if (b === 0x2C) {
        if (d > 0 && d <= UNWRAP_DEPTH && kind[d - 1] === 2) cnt[d - 1]++;
      }
    }
    for (let k = Math.min(d, UNWRAP_DEPTH) - 1; k >= 0; k--) close(k);
    const cost = u8.length * UNWRAP_BYTE + nodes * UNWRAP_NODE + elems * UNWRAP_ELEM + members * UNWRAP_MEMBER + wide * UNWRAP_WIDE;
    return { nodes, members: members + wide, elems, cost };
  }
  // A cell longer than this is no time: not given to the time parsers
  // (whose patterns are not linear in a long cell).
  const TIME_CHARS = 100;

  const isSqlite = (bytes) => {
    const u8 = new Uint8Array(bytes, 0, Math.min(16, bytes.byteLength));
    return u8.length === 16 && String.fromCharCode(...u8) === 'SQLite format 3\0';
  };

  // Which Timeline kind `bytes` are and what loupe_rows would parse: the
  // one decision for "has rows", which loupe_open reports (`analyse`) and
  // loupe_rows acts on (`rows`). `{ ext, buffer, skipped }` to parse
  // (`skipped`: entries of a wrapped CloudTrail file's `Records` that are
  // not records), `{ notRows, sqlite, damaged }` when the page would not
  // open it as rows (`sqlite`: it is a SQLite database, not a browser
  // history; `damaged`: what of its schema did not read, when some did
  // not, so that it may be a history cut short), or
  // `{ ext, tooBig }` when the wrapped CloudTrail form would take more
  // memory than this thread gives it.
  function rowsPlan(name, bytes, memoryMb) {
    const res = app._timelineResolve({ name }, bytes, { unwrap: false });
    const workerKind = res ? app._timelineWorkerKind(res.ext) : null;
    // A SQLite database is rows only as a browser history (its schema
    // says; `_browserOf` reads no table). A schema that did not read
    // whole may be a history's: what of it did not read goes back with
    // the refusal (`damaged`), which says so rather than "no history".
    if (!workerKind || workerKind === 'sqlite') {
      const sqlite = isSqlite(bytes);
      if (!sqlite && !workerKind) return { notRows: true, sqlite: false };
      let browser = null;
      let lost = null;
      try {
        const sr = new SqliteRenderer();
        browser = sr._browserOf(new Uint8Array(bytes));
        lost = sr.schemaLost;
      } catch (_) { browser = null; }
      const damaged = lost && (lost.pages || lost.cells || lost.bytes || lost.order || lost.overlap || lost.declared || lost.partial || lost.badPageSize !== undefined)
        ? { pages: lost.pages | 0, cells: lost.cells | 0, bytes: lost.bytes | 0, order: lost.order | 0, overlap: lost.overlap | 0, declared: lost.declared | 0, present: lost.present | 0, partial: lost.partial | 0, pageSize: lost.badPageSize !== undefined }
        : null;
      if (!workerKind || !browser) return { notRows: true, sqlite, damaged };
    }
    if (!res.wrapped) return { ext: res.ext, buffer: res.buffer, skipped: 0 };
    // Parsed whole: refused before it is when what that would take
    // passes a share of the thread's memory bound.
    const u8 = new Uint8Array(res.buffer);
    const c = unwrapCost(u8);
    const most = Math.floor((memoryMb || 1024) * 1024 * 1024 * UNWRAP_SHARE);
    if (c.cost > most) return { ext: res.ext, tooBig: { bytes: u8.length, nodes: c.nodes, items: c.members + c.elems, cost: c.cost, most } };
    const stats = { skipped: 0 };
    const buffer = app._timelineUnwrapCloudTrail(res.buffer, stats);
    if (!buffer) return { notRows: true, sqlite: false };
    return { ext: res.ext, buffer, skipped: stats.skipped || 0 };
  }

  // The kind loupe_open reports beside the report: `{ kind }` exactly
  // when loupe_rows reads the file's rows (`rowsPlan`), else null.
  function timelineKind(name, bytes, memoryMb) {
    if (!app) app = new App();
    try {
      const plan = rowsPlan(name, bytes, memoryMb);
      return plan.notRows || plan.tooBig ? null : { kind: plan.ext };
    } catch (e) {
      app._reportNonFatal('rows-kind', e, { silent: true });
      return null;
    }
  }

  // Parse `bytes` as kind `ext` in the Timeline worker. Resolves { store,
  // done } (`done`: the worker's terminal message: columns, truncated,
  // originalRowCount, defaultTimeColIdx, evtxEvents, formatLabel, stops).
  async function parseRows(ext, bytes, lastModified, timeoutMs) {
    const workerKind = app._timelineWorkerKind(ext);
    let builder = null;
    const pending = [];
    const onBatch = (m) => {
      if (!m) return;
      if (m.event === 'columns') {
        const cols = Array.isArray(m.columns) ? m.columns : [];
        if (cols.length && !builder) {
          builder = new RowStoreBuilder(cols);
          for (const p of pending) builder.addChunk(p);
          pending.length = 0;
        }
        return;
      }
      if (m.event !== 'rows-chunk') return;
      const rc = m.rowCount | 0;
      if (rc <= 0) return;
      const chunk = { bytes: new Uint8Array(m.bytes), offsets: new Uint32Array(m.offsets), rowCount: rc };
      if (typeof m.allAscii === 'boolean') chunk.allAscii = m.allAscii;
      if (builder) builder.addChunk(chunk);
      else pending.push(chunk);
    };
    const opts = Object.assign(app._timelineWorkerOpts(ext, lastModified), { onBatch, timeoutMs });
    const done = await WorkerManager.runTimeline(bytes, workerKind, opts);
    if (!builder) builder = new RowStoreBuilder(Array.isArray(done && done.columns) ? done.columns : []);
    for (const p of pending) builder.addChunk(p);
    return { store: builder.finalize(), done: done || {} };
  }

  // A cell as the reply carries it: its text cut at `max`, and its length.
  const cellOf = (v, max) => (v.length > max ? { t: cutPair(v, max), n: v.length } : { t: v, n: v.length });
  function cutPair(s, n) {
    let k = n;
    const c = s.charCodeAt(k - 1);
    if (c >= 0xD800 && c <= 0xDBFF) k--;
    return s.slice(0, k);
  }

  // The worker's stops as the reply carries them: known shapes only, their
  // numbers as numbers, a table's name cut; at most STOPS.
  const STOP_NUMS = ['n', 'first', 'kept', 'more', 'chunk', 'chunks', 'bytes', 'at', 'left', 'next', 'last', 'declared', 'present', 'pages', 'order', 'overlap'];
  function stopsOf(list) {
    const out = [];
    for (const s of Array.isArray(list) ? list : []) {
      if (!s || typeof s.what !== 'string' || out.length >= STOPS) continue;
      const o = { what: s.what.slice(0, 40) };
      for (const k of STOP_NUMS) if (Number.isFinite(s[k])) o[k] = s[k];
      if (typeof s.table === 'string') o.table = cellOf(s.table, NAME_CHARS);
      if (s.blocks) o.blocks = true;
      out.push(o);
    }
    return out;
  }

  // `room` shared among values of these lengths: each one that fits its
  // share whole, the rest an equal share of what is left. The lengths given.
  function shares(lengths, room) {
    const caps = new Array(lengths.length).fill(0);
    const order = lengths.map((_, i) => i).sort((i, j) => lengths[i] - lengths[j]);
    let left = room;
    for (let k = 0; k < order.length; k++) {
      const cap = Math.max(0, Math.min(lengths[order[k]], Math.floor(left / (order.length - k))));
      caps[order[k]] = cap;
      left -= cap;
    }
    return caps;
  }

  // A name the caller gave for columns, count_by or sort, as a column
  // index: `resolve` is `_tlColumnResolver(columns)` (the query language's
  // own resolution), with the name always a column; a name in brackets is
  // the column inside them when no column is called with the brackets.
  function columnOf(resolve, want) {
    const w = String(want);
    let r = resolve(w, true);
    const t = w.trim();
    if (r.none && t.length > 2 && t[0] === '[' && t[t.length - 1] === ']') r = resolve(t.slice(1, -1), true);
    return r;
  }

  // The time of every row (ms since 1970, or the number of a numeric
  // axis; NaN where a cell is none), as the view's `_parseAllTimestamps`
  // reads its time column.
  function timesOf(store, col, numeric) {
    const out = new Float64Array(store.rowCount);
    if (numeric) {
      for (let i = 0; i < out.length; i++) {
        const c = store.getCell(i, col);
        const n = c === '' || c.length > TIME_CHARS ? NaN : Number(c.trim());
        out[i] = Number.isFinite(n) ? n : NaN;
      }
      return out;
    }
    const fmt = _tlDetectTimestampFormat(store, col, 30);
    for (let i = 0; i < out.length; i++) {
      const v = store.getCell(i, col);
      out[i] = v === '' || v.length > TIME_CHARS ? NaN : (fmt === 'generic' ? _tlParseTimestamp(v) : _tlParseTimestampFast(v, fmt));
    }
    return out;
  }

  // Does the AST use `is:` (the view's marks, which do not exist here)?
  function usesIs(node) {
    if (!node) return false;
    if (node.k === 'is') return true;
    if (node.k === 'not') return usesIs(node.child);
    if (node.k === 'and' || node.k === 'or') return node.children.some(usesIs);
    return false;
  }
  // Does it compare column `col` with < or > (which then reads its times)?
  function compares(node, col) {
    if (!node) return false;
    if (node.k === 'pred') return node.colIdx === col && (node.op === 'lt' || node.op === 'le' || node.op === 'gt' || node.op === 'ge');
    if (node.k === 'not') return compares(node.child, col);
    if (node.k === 'and' || node.k === 'or') return node.children.some(c => compares(c, col));
    return false;
  }

  // The values of column `col` over `matched` rows (`rowAt`), most
  // frequent first, in two passes over the column, holding at most
  // COUNT_KEYS values at a time. The first finds the candidates: the
  // Misra-Gries summary (a value not yet held when COUNT_KEYS are takes
  // one from every held value, and those at none are dropped), which
  // keeps every value that occurs more than `bound` times, `bound` being
  // the number of such rounds (0 when there are no more values than
  // COUNT_KEYS: then every value is kept). The second counts the kept
  // ones exactly. So the list is exact, and holds every value that occurs
  // more than `bound` times; one that occurs `bound` times or fewer may be
  // missing. Each round costs a pass over the held values and takes
  // COUNT_KEYS + 1 rows' worth of count away, so the rounds cost no more
  // than a pass over the rows. A value is counted by its first KEY_CHARS
  // characters.
  function countBy(store, col, matched, rowAt) {
    const keyOf = (i) => {
      const v = store.getCell(rowAt(i), col);
      return v.length > KEY_CHARS ? cutPair(v, KEY_CHARS) : v;
    };
    const held = new Map();
    let bound = 0;
    for (let i = 0; i < matched; i++) {
      const v = keyOf(i);
      const n = held.get(v);
      if (n !== undefined) held.set(v, n + 1);
      else if (held.size < COUNT_KEYS) held.set(v, 1);
      else {
        bound++;
        for (const [k, c] of held) {
          if (c <= 1) held.delete(k);
          else held.set(k, c - 1);
        }
      }
    }
    const exact = new Map();
    for (const k of held.keys()) exact.set(k, 0);
    held.clear();
    let longKeys = 0;
    for (let i = 0; i < matched; i++) {
      const v = store.getCell(rowAt(i), col);
      if (v.length > KEY_CHARS) longKeys++;
      const k = v.length > KEY_CHARS ? cutPair(v, KEY_CHARS) : v;
      const n = exact.get(k);
      if (n !== undefined) exact.set(k, n + 1);
    }
    const list = Array.from(exact).sort((a, b) => (b[1] - a[1]) || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    return { list, bound, longKeys };
  }

  // `req`: { name, bytes, lastModified, timeoutMs, memoryMb, spec }, spec:
  // { query, columns, countBy, row, sort, offset, limit, maxChars }, as
  // loupe_rows validated them (src/node/tools.js). The reply is what the
  // answer needs and nothing more; see the bounds above.
  async function rows(req) {
    if (!app) app = new App();
    const t0 = performance.now();
    const spec = req.spec || {};
    const name = String(req.name || 'file');
    const plan = rowsPlan(name, req.bytes, req.memoryMb);
    if (plan.notRows) return { notRows: true, sqlite: !!plan.sqlite, damaged: plan.damaged || null };
    if (plan.tooBig) return { kind: plan.ext, tooBig: plan.tooBig };
    const workerKind = app._timelineWorkerKind(plan.ext);
    // The host's limit on this job (`rowsMs`) is the one that stops it: the
    // worker's own deadline is set past it.
    const { store, done } = await parseRows(plan.ext, plan.buffer, req.lastModified || 0, (req.timeoutMs || PARSER_LIMITS.WORKER_TIMEOUT_MS) + 5000);
    const columns = store.columns.map(String);
    const events = Array.isArray(done.evtxEvents) ? done.evtxEvents : null;
    const stops = (plan.skipped ? [{ what: 'records', n: plan.skipped }] : []).concat(Array.isArray(done.stops) ? done.stops : []);
    const out = {
      kind: plan.ext,
      label: typeof done.formatLabel === 'string' ? done.formatLabel.slice(0, NAME_CHARS) : null,
      rowCount: store.rowCount,
      truncated: !!done.truncated,
      originalRowCount: Number(done.originalRowCount) || store.rowCount,
      rowCap: RENDER_LIMITS.MAX_TIMELINE_ROWS,
      colCount: columns.length,
      columns: columns.slice(0, NAMES).map(c => cellOf(c, NAME_CHARS)),
      stops: stopsOf(stops),
    };
    out.parseMs = Math.round(performance.now() - t0);
    // Read, and no row: said with what the parse left out, not refused.
    if (!store.rowCount) {
      out.empty = true;
      return out;
    }
    const maxChars = Math.max(1000, spec.maxChars | 0);

    // Names the caller gave, as column indices.
    const unknown = [];
    const resolve = _tlColumnResolver(columns);
    const named = (list, what) => list.map((w) => {
      const r = columnOf(resolve, w);
      if (r.both) {
        if (unknown.length < 20) unknown.push({ what, name: String(w).slice(0, NAME_CHARS), both: r.both.map(i => cellOf(columns[i], NAME_CHARS)) });
        return -1;
      }
      if (r.none && unknown.length < 20) unknown.push({ what, name: String(w).slice(0, NAME_CHARS) });
      return r.none ? -1 : r.idx;
    });
    const shown = Array.isArray(spec.columns) && spec.columns.length ? named(spec.columns.slice(0, NAMES), 'columns') : null;
    const countCol = spec.countBy != null ? named([spec.countBy], 'count_by')[0] : -1;
    let sortCol = -1;
    let desc = false;
    if (spec.sort != null) {
      let s = String(spec.sort).trim();
      if (s.startsWith('-')) { desc = true; s = s.slice(1).trim(); }
      sortCol = named([s], 'sort')[0];
    }
    if (unknown.length) { out.unknown = unknown; return out; }

    // One row, whole.
    if (spec.row != null) {
      const r = spec.row | 0;
      out.row = { n: r };
      if (r >= store.rowCount) return out;
      // Its cells (at most NAMES), then what an event log's event holds
      // besides its columns; all of them share maxChars: each short one
      // whole, the long ones an equal share of what is left.
      const vals = [];
      // The columns named, else all of them (at most NAMES).
      const cols = (shown || columns.map((_, i) => i)).slice(0, NAMES);
      for (const c of cols) vals.push({ c, v: store.getCell(r, c) });
      const ev = events && events[r];
      if (ev && typeof ev === 'object' && !shown && vals.length === columns.length) {
        const skip = new Set(['timestamp', 'eventId', 'level', 'provider', 'channel', 'computer', 'eventData', 'rawRecord']);
        for (const k of Object.keys(ev)) {
          if (skip.has(k) || vals.length >= columns.length + 32) continue;
          const v = ev[k];
          if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'bigint') continue;
          if (String(v)) vals.push({ k: k.slice(0, NAME_CHARS), v: String(v) });
        }
      }
      const caps = shares(vals.map(x => x.v.length), Math.max(0, maxChars - vals.length * 48));
      const cells = [];
      const more = [];
      vals.forEach((x, i) => {
        const cell = cellOf(x.v, Math.max(caps[i], Math.min(x.v.length, 20)));
        if (x.k === undefined) cells.push(Object.assign({ c: x.c, name: cellOf(columns[x.c], NAME_CHARS) }, cell));
        else more.push(Object.assign({ k: x.k }, cell));
      });
      out.row.cells = cells;
      if (more.length) out.row.event = more;
      out.ms = Math.round(performance.now() - t0);
      return out;
    }

    // The time column: the one the worker names, else the view's guess.
    let timeCol = Number.isInteger(done.defaultTimeColIdx) ? done.defaultTimeColIdx
      : workerKind === 'evtx' ? 0 : workerKind === 'pcap' ? 1 : null;
    if (timeCol == null || timeCol < 0 || timeCol >= columns.length) timeCol = _tlAutoDetectTimestampCol(columns, store);
    if (timeCol == null || timeCol < 0) timeCol = null;

    // The query (parsed before the times are read: a query that does not
    // parse costs no pass over the column).
    let ast = null;
    if (spec.query != null && String(spec.query).trim()) {
      try {
        ast = _tlParseQuery(_tlTokenize(String(spec.query)), () => columns);
      } catch (e) {
        out.queryError = { message: String((e && (e.userMsg || e.message)) || e).slice(0, 400), at: Number.isInteger(e && e.col) ? e.col : null };
        return out;
      }
      if (usesIs(ast)) { out.queryRefused = 'is'; return out; }
    }

    // The times, when the answer or the query needs them.
    let times = null;
    let numericTime = false;
    const wantTimes = spec.countBy == null || sortCol === timeCol || compares(ast, timeCol);
    if (timeCol != null && wantTimes) {
      numericTime = _tlColumnIsNumericAxis(store, timeCol);
      times = timesOf(store, timeCol, numericTime);
      out.time = { col: timeCol, name: cellOf(columns[timeCol], NAME_CHARS), numeric: numericTime };
    }

    let pred = null;
    if (ast) {
      try {
        pred = _tlCompileAst(ast, {
          columns, _cellAt: (r, c) => store.getCell(r, c),
          _timeCol: times ? timeCol : null, _timeMs: times, _timeIsNumeric: numericTime,
        });
      } catch (e) {
        out.queryError = { message: String((e && (e.userMsg || e.message)) || e).slice(0, 400), at: null };
        return out;
      }
    }

    // Every row that matches, in file order; its time span.
    const total = store.rowCount;
    let matched = 0;
    let tMin = Infinity;
    let tMax = -Infinity;
    let untimed = 0;
    const hits = pred ? new Uint32Array(total) : null;
    for (let r = 0; r < total; r++) {
      if (pred && !pred(r)) continue;
      if (hits) hits[matched] = r;
      matched++;
      if (times) {
        const t = times[r];
        if (t < tMin) tMin = t;
        if (t > tMax) tMax = t;
        if (!(t === t)) untimed++;
      }
    }
    out.matched = matched;
    if (times) {
      out.time.untimed = untimed;
      if (tMin <= tMax) { out.time.min = tMin; out.time.max = tMax; }
    }
    const rowAt = (i) => (hits ? hits[i] : i);

    // Counted by one column.
    if (countCol >= 0) {
      const { list, bound, longKeys } = countBy(store, countCol, matched, rowAt);
      const offset = Math.max(0, spec.offset | 0);
      const limit = Math.max(1, spec.limit | 0);
      const values = [];
      let used = 0;
      for (let i = offset; i < list.length && values.length < limit && (used < maxChars || !values.length); i++) {
        values.push({ v: cellOf(list[i][0], CELL_CHARS), count: list[i][1] });
        used += Math.min(list[i][0].length, CELL_CHARS) + 20;
      }
      out.count = {
        col: countCol, name: cellOf(columns[countCol], NAME_CHARS), listed: list.length, bound,
        longKeys, values, keys: COUNT_KEYS, keyChars: KEY_CHARS,
      };
      out.ms = Math.round(performance.now() - t0);
      return out;
    }

    // Sorted by one column: as time (the time column), as numbers (a
    // column whose cells are all numbers), else as text. Ties keep file
    // order; cells with no value go last either way.
    let order = null;
    if (sortCol >= 0 && matched > 1) {
      // Keys by position in the matched rows (`rowAt`).
      let how;
      let keys;
      if (sortCol === timeCol && times) {
        how = numericTime ? 'number' : 'time';
        keys = new Float64Array(matched);
        for (let i = 0; i < matched; i++) keys[i] = times[rowAt(i)];
      } else {
        let numeric = true;
        let any = false;
        for (let i = 0; i < matched && numeric; i++) {
          const c = store.getCell(rowAt(i), sortCol);
          if (c === '') continue;
          any = true;
          if (c.length > TIME_CHARS || !c.trim() || !Number.isFinite(Number(c.trim()))) numeric = false;
        }
        if (numeric && any) {
          how = 'number';
          keys = new Float64Array(matched);
          for (let i = 0; i < matched; i++) {
            const c = store.getCell(rowAt(i), sortCol);
            keys[i] = c === '' ? NaN : Number(c.trim());
          }
        } else {
          how = 'text';
          // Each key is a prefix of its cell, so that all of them together
          // stay within SORT_CHARS: rows that agree on it keep file order.
          const prefix = Math.max(16, Math.min(KEY_CHARS, Math.floor(SORT_CHARS / matched)));
          keys = new Array(matched);
          let cutKeys = 0;
          for (let i = 0; i < matched; i++) {
            const c = store.getCell(rowAt(i), sortCol);
            if (c.length > prefix) { keys[i] = cutPair(c, prefix); cutKeys++; } else keys[i] = c;
          }
          if (cutKeys) out.sortPrefix = prefix;
        }
      }
      const missing = how === 'text' ? (x) => x === '' : (x) => !Number.isFinite(x);
      const pos = new Uint32Array(matched);
      for (let i = 0; i < matched; i++) pos[i] = i;
      // Positions are in file order, so a tie falls back on them.
      const sorted = Array.from(pos).sort((a, b) => {
        const x = keys[a];
        const y = keys[b];
        const mx = missing(x);
        const my = missing(y);
        if (mx || my) return mx === my ? a - b : (mx ? 1 : -1);
        const d = x < y ? -1 : x > y ? 1 : 0;
        return (desc ? -d : d) || (a - b);
      });
      order = new Uint32Array(matched);
      for (let i = 0; i < matched; i++) order[i] = rowAt(sorted[i]);
      out.sorted = { col: sortCol, name: cellOf(columns[sortCol], NAME_CHARS), desc, how };
    }

    // The page of rows asked for: cells cut at CELL_CHARS, rows until
    // maxChars characters of cells (and the first row whatever its size:
    // the answer shows it cut); the first COLS_SHOWN columns unless the
    // caller named them.
    const cols = shown || columns.slice(0, COLS_SHOWN).map((_, i) => i);
    const offset = Math.max(0, spec.offset | 0);
    const limit = Math.max(1, spec.limit | 0);
    const page = [];
    let used = 0;
    for (let i = offset; i < matched && page.length < limit && (used < maxChars || !page.length); i++) {
      const r = order ? order[i] : rowAt(i);
      const cells = [];
      for (const c of cols.slice(0, NAMES)) {
        const v = store.getCell(r, c);
        cells.push(cellOf(v, CELL_CHARS));
        used += Math.min(v.length, CELL_CHARS) + 4;
      }
      page.push({ n: r, cells });
    }
    out.colNames = cols.slice(0, NAMES).map(c => cellOf(columns[c], NAME_CHARS));
    out.offset = offset;
    out.page = page;
    out.ms = Math.round(performance.now() - t0);
    return out;
  }

  return Object.freeze({ analyse, search, rows, unwrapCost, CAPS: CAPS.map(c => ({ id: c.id, text: c.text })) });
})();
