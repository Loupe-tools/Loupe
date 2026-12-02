'use strict';
// ════════════════════════════════════════════════════════════════════════════
// app-timeline-verdict.js — the verdict of the files a Timeline shows.
//
// A Timeline is a view of rows; it has no findings of its own. The files
// it shows are analysed the way a container's members are: each source is
// an entry on `findings._innerFiles` of a small findings object that
// stands for the Timeline (`view._verdictFindings`, marked `_timeline`),
// and the contents scan (src/app/app-inner-scan.js) analyses them in the
// background, one at a time, with its own limits (`PARSER_LIMITS.INNER_*`:
// a file over `INNER_MAX_FILE_BYTES` is "not analysed", and is never read
// for it). `Verdict.compute` over that object is the Timeline's verdict;
// each item keeps the source's report node, so the Timeline has a report
// (`_buildReport`) whose members are its sources.
//
// While a Timeline is shown its object is `app.findings`. It follows the
// Timeline across merges and source removals (`_swapTimelineView` keeps
// the lineage and hands it on), and across hiding it in the workspace
// when the view itself is kept (`_showLiveTimeline`). A Timeline rebuilt
// from its files gets a new one and is analysed again.
//
// When
// ----
// The scan starts once the Timeline has mounted, painted and finished its
// own post-mount work (auto-extract, GeoIP), when the page is idle. It
// reads each source again from its `File` (the Timeline's worker owns the
// buffer it was parsed from). It stops when the Timeline is closed,
// replaced or hidden (`TimelineView.destroy` / `suspend` call
// `_timelineVerdictLeave`); its results stay on the Timeline's object and
// never reach another view's. Opening a source in the analyser
// (`_timelineOpenSource`) keeps the Timeline on the nav stack, so the scan
// carries on and Back returns to the same view.
//
// What the analyst sees
// ---------------------
// Nothing while it runs, and nothing when every source rates low. A
// source rated medium or above puts a strip above the Timeline
// (`.tl-verdict`): per file, the tier and the reason as the contents
// scan's row and the sidebar banner word them, and "Open in analyser".
// The Timeline's Summarize names every source with its tier and reasons
// (`_timelineVerdictMarkdown`, used by timeline-summary.js).
// ════════════════════════════════════════════════════════════════════════════

const TimelineVerdict = Object.freeze({
  // At most this many files get a line of their own in the strip.
  MAX_LINES: 3,
  // How long the scan waits for the Timeline's post-mount work before
  // starting anyway.
  SETTLE_MAX_MS: 10000,
});

extendApp({

  // The Timeline `view` was mounted (`from` null), took over from `from`
  // (a merge or a removed source: same lineage), or came back on screen
  // (`from === view`). Give it its verdict object, bring the list of files
  // up to date, show what is known, and schedule the scan of the rest.
  _timelineVerdictAttach(view, from) {
    if (!view || view._destroyed) return;
    let f = view._verdictFindings || (from && from._verdictFindings) || null;
    if (!f) {
      f = RenderRoute._emptyFindings();
      f._timeline = true;
    }
    view._verdictFindings = f;
    const changed = this._timelineVerdictSync(view, f);
    this.findings = f;
    // A file taken out may be the one being analysed; the scan picks up
    // what is left when it starts again.
    if (changed && this._innerScan && this._innerScan.findings === f) this._innerScanStop();
    this._timelineVerdictPaint();
    this._timelineVerdictSchedule(view);
  },

  // Make `f._innerFiles` the Timeline's sources: a file already listed
  // keeps its entry (and its result), a new one gets an entry, a removed
  // one loses its result. Returns true when the list changed.
  _timelineVerdictSync(view, f) {
    const files = this._timelineSourceList(view).map(s => s.file).filter(Boolean);
    const prev = Array.isArray(f._innerFiles) ? f._innerFiles : [];
    const used = new Set();
    const match = files.map((file) => {
      const e = prev.find(p => p._file === file) || prev.find(p => LoupeWorkspace.sameFile(p._file, file)) || null;
      if (!e || used.has(e.path)) return null;
      used.add(e.path);
      return e;
    });
    const next = files.map((file, i) => {
      if (match[i]) return match[i];
      const name = String(file.name || 'file');
      let path = name;
      for (let n = 2; used.has(path); n++) path = name + ' (' + n + ')';
      used.add(path);
      const e = InnerFiles.entry(path, file.size, () => file.arrayBuffer());
      e.name = name;
      e._file = file;
      return e;
    });
    const changed = next.length !== prev.length || next.some((e, i) => e !== prev[i]);
    f._innerFiles = next;
    if (f.inner && changed) {
      f.inner.items = f.inner.items.filter(it => it && used.has(it.path));
      f.inner.total = next.length;
      if (f.inner.items.length < next.length) f.inner.state = 'running';
    }
    InnerScan.mirror(f);
    return changed;
  },

  // Start the scan once `view` has painted and settled, when the page is
  // idle. A later call for any view replaces this one.
  _timelineVerdictSchedule(view) {
    this._timelineVerdictCancel();
    const f = view && view._verdictFindings;
    if (!f || !f._innerFiles.length) return;
    if (f.inner && f.inner.state === 'done') return;
    const job = { view, timer: 0, idle: 0 };
    const t0 = Date.now();
    this._timelineVerdictJob = job;
    const settled = () => !view._postMountAutoExtractTimer && !view._autoExtractIdleHandle
      && !view._autoExtractApplying && !view._postMountGeoipTimer;
    const start = () => {
      job.idle = 0;
      job.timer = 0;
      if (this._timelineVerdictJob !== job) return;
      this._timelineVerdictJob = null;
      if (this._timelineCurrent !== view || view._destroyed || this.findings !== f) return;
      this._innerScanKick();
    };
    const tick = () => {
      job.timer = 0;
      if (this._timelineVerdictJob !== job) return;
      if (this._timelineCurrent !== view || view._destroyed) { this._timelineVerdictJob = null; return; }
      if (!settled() && Date.now() - t0 < TimelineVerdict.SETTLE_MAX_MS) {
        job.timer = setTimeout(tick, 100);
        return;
      }
      if (typeof requestIdleCallback === 'function') job.idle = requestIdleCallback(start, { timeout: 1000 });
      else job.timer = setTimeout(start, 0);
    };
    job.timer = setTimeout(tick, 50);
  },

  _timelineVerdictCancel() {
    const job = this._timelineVerdictJob;
    if (!job) return;
    this._timelineVerdictJob = null;
    if (job.timer) clearTimeout(job.timer);
    if (job.idle && typeof cancelIdleCallback === 'function') cancelIdleCallback(job.idle);
  },

  // `view` is going off screen (destroyed, or suspended into the workspace
  // or the nav stack). A scheduled start is dropped; a running scan of its
  // files stops unless the view is still reachable (opened source).
  _timelineVerdictLeave(view) {
    const job = this._timelineVerdictJob;
    if (job && job.view === view) this._timelineVerdictCancel();
    const scan = this._innerScan;
    const f = view && view._verdictFindings;
    if (f && scan && scan.findings === f && !this._innerScanAlive(scan)) this._innerScanStop();
  },

  // ── The strip ─────────────────────────────────────────────────────────

  // The files rated medium or above, worst first.
  _timelineVerdictFlagged(f) {
    const items = (f && f.inner && Array.isArray(f.inner.items)) ? f.inner.items : [];
    return items.filter(it => it && it.status === 'done' && InnerScan.RANK[it.tier] >= InnerScan.RANK.medium)
      .sort((a, b) => InnerScan.RANK[b.tier] - InnerScan.RANK[a.tier]);
  },

  // Show, update or remove the strip above the shown Timeline.
  _timelineVerdictPaint() {
    const view = this._timelineCurrent;
    const f = view && view._verdictFindings;
    if (!f || view._destroyed) return;
    const root = view.root();
    if (!root) return;
    const flagged = this._timelineVerdictFlagged(f);
    const old = root.querySelector(':scope > .tl-verdict');
    if (!flagged.length) {
      if (old) old.remove();
      return;
    }
    const sig = flagged.map(it => it.path + '\u0000' + it.tier + '\u0000' + it.reason).join('\n');
    if (old && old._sig === sig) return;
    const el = this._timelineVerdictStrip(flagged);
    el._sig = sig;
    if (old) old.replaceWith(el);
    else root.insertBefore(el, root.firstChild);
  },

  _timelineVerdictStrip(flagged) {
    const top = flagged[0].tier;
    const el = document.createElement('div');
    el.className = 'tl-verdict risk-' + top;
    el.setAttribute('role', 'alert');
    for (const it of flagged.slice(0, TimelineVerdict.MAX_LINES)) {
      const row = document.createElement('div');
      row.className = 'tl-verdict-row';
      row.dataset.innerPath = it.path;
      const dot = document.createElement('span');
      dot.className = 'sev-dot sev-dot-' + it.tier;
      dot.setAttribute('aria-hidden', 'true');
      const text = document.createElement('span');
      text.className = 'tl-verdict-text';
      // The words of the contents scan's row and the sidebar banner:
      // "CRITICAL — invoice.csv: Weaponised formula-injection payload…".
      text.textContent = Verdict.headline({
        tier: it.tier, explained: true, driverCount: 1,
        drivers: [{ source: 'inner', severity: it.tier, label: Verdict.innerLabel(it) }],
      }).text;
      text.title = (it.drivers || []).map(d => d.severity + ' · ' + d.label).join('\n');
      const open = document.createElement('button');
      open.type = 'button';
      open.className = 'tl-tb-btn tl-verdict-open';
      open.textContent = 'Open in analyser';
      open.title = 'Open ' + it.name + ' in the analyser, with its findings in the sidebar. The breadcrumb leads back to this Timeline.';
      open.addEventListener('click', () => this._timelineOpenSource(it.path));
      row.appendChild(dot);
      row.appendChild(text);
      row.appendChild(open);
      el.appendChild(row);
    }
    const rest = flagged.length - TimelineVerdict.MAX_LINES;
    if (rest > 0) {
      const more = document.createElement('div');
      more.className = 'tl-verdict-more';
      more.textContent = '+' + rest + ' more file' + (rest === 1 ? '' : 's') + ' rated medium or above';
      more.title = flagged.slice(TimelineVerdict.MAX_LINES).map(it => it.tier.toUpperCase() + ' · ' + Verdict.innerLabel(it)).join('\n');
      el.appendChild(more);
    }
    return el;
  },

  // ── Opening a source in the analyser ──────────────────────────────────

  // What the Timeline is called in a breadcrumb and in its report.
  _timelineVerdictName(view) {
    const list = this._timelineSourceList(view);
    if (list.length <= 1) return (list[0] && list[0].file && list[0].file.name) || 'Timeline';
    return list.length === 2 ? list[0].file.name + ' + 1 other' : list.length + ' sources merged';
  },

  // Open the source at `path` in the analyser, as a drill-down: the
  // Timeline goes on the nav stack (kept whole, as a hidden workspace entry
  // keeps it) and its breadcrumb leads back to it.
  _timelineOpenSource(path) {
    const view = this._timelineCurrent;
    const f = view && view._verdictFindings;
    const entry = f && (f._innerFiles || []).find(e => e.path === path);
    if (!entry || !entry._file) return;
    if (this._navStack.length >= PARSER_LIMITS.MAX_DEPTH) {
      this._toast(`Nesting depth limit (${PARSER_LIMITS.MAX_DEPTH}) reached — cannot open further nested files.`, 'error');
      return;
    }
    const name = this._timelineVerdictName(view);
    this._navStack.push({
      findings: f,
      fileHashes: this.fileHashes,
      fileMeta: this._fileMeta,
      currentResult: null,
      yaraResults: null,
      pageNode: null,
      rawText: null,
      parentName: name,
      crumbName: name,
      crumbIcon: 'timeline',
      sectionOpenState: {},
      timeline: { view, sources: this._timelineSourceList(view) },
    });
    // Off screen, kept whole. The scan of the other sources carries on:
    // the frame above keeps it alive.
    this._timelineCurrent = null;
    this._timelineLoadGen = (this._timelineLoadGen || 0) + 1;
    try { view.suspend(); }
    catch (err) { this._reportNonFatal('timeline-verdict-suspend', err); }
    const host = document.getElementById('timeline-root');
    if (host) host.innerHTML = '';
    document.body.classList.remove('has-timeline');
    const vt = document.getElementById('viewer-toolbar');
    if (vt) vt.classList.remove('hidden');
    // Whatever an earlier analyser view left under the Timeline goes.
    const pc = document.getElementById('page-container');
    if (pc) pc.replaceChildren();
    const p = this._loadFile(entry._file, null, { drill: true, analyse: true })
      .catch(() => { /* errors already surfaced by _loadFile */ });
    this._openInnerFileInFlight = p;
    p.then(() => { if (this._openInnerFileInFlight === p) this._openInnerFileInFlight = null; });
  },

  // Back to a Timeline frame pushed by `_timelineOpenSource`. The nav
  // stack is already cut to the frame's depth.
  _timelineRestoreFrame(state) {
    const t = state.timeline;
    const view = t.view;
    this._loadToken = (this._loadToken || 0) + 1;
    this._timelineLoadGen = (this._timelineLoadGen || 0) + 1;
    this.findings = state.findings;
    this.fileHashes = state.fileHashes;
    this._fileMeta = state.fileMeta;
    // Fences the analyser view's work still in flight.
    this._setRenderResult(null);
    this._yaraResults = null;
    const pc = document.getElementById('page-container');
    if (pc) pc.replaceChildren();
    if (!view || view._destroyed) {
      // The view is gone: rebuild it from its files.
      const sources = t.sources || [];
      if (!sources.length) { this._clearFile({ keepWorkspace: true }); return; }
      this._timelineReplay = (sources.length > 1 || sources[0].enabled === false)
        ? { first: sources[0], extra: sources.slice(1) } : null;
      this._loadFile(sources[0].file, null, { drill: true });
      return;
    }
    let host = document.getElementById('timeline-root');
    if (!host) {
      host = document.createElement('div');
      host.id = 'timeline-root';
      (document.getElementById('main-area') || document.body).appendChild(host);
    }
    // A merge that landed while the file was open went to the entry's
    // list (`_timelineMergeStale`); it runs now, as for a hidden Timeline.
    const e = LoupeWorkspace.active(this.workspace);
    const have = this._timelineSourceList(view);
    const missing = (e && !this._workspaceViewClosed && this._timelineIsEntryRoot(e) && Array.isArray(e.sources))
      ? e.sources.filter(src => !have.some(h => LoupeWorkspace.sameFile(h.file, src.file))) : [];
    host.replaceChildren(view.root());
    this._timelineCurrent = view;
    try { view.resume(); }
    catch (err) { this._reportNonFatal('timeline-verdict-resume', err); }
    this._showTimelineChrome();
    this._renderBreadcrumbs();
    this._syncWorkspaceTimeline();
    this._renderWorkspaceBar();
    this._timelineVerdictAttach(view, view);
    if (!missing.length) return;
    this._timelineReplay = { first: null, extra: missing.map(src => ({ file: src.file, enabled: src.enabled !== false })) };
    const run = this._replayTimelineMerges(view);
    this._timelineLoadInFlight = run;
    run.then(() => { if (this._timelineLoadInFlight === run) this._timelineLoadInFlight = null; });
  },

  // ── Report and Summary ────────────────────────────────────────────────

  // The report input of the shown Timeline: a node standing for the
  // Timeline, its sources as members (src/report-model.js).
  _timelineReportInput() {
    const view = this._timelineCurrent;
    const f = view && view._verdictFindings;
    if (!f) return null;
    let size = 0;
    for (const e of f._innerFiles) size += e.size || 0;
    return {
      findings: f,
      name: this._timelineVerdictName(view),
      size,
      format: { id: 'timeline', tag: null },
      hashes: null,
      magic: null,
      entropy: null,
      text: null,
    };
  },

  // The Summary's section on the sources' verdicts, as Markdown. File
  // names and reasons are file text and go in code spans.
  _timelineVerdictMarkdown(view) {
    const f = view && view._verdictFindings;
    if (!f || !f._innerFiles || !f._innerFiles.length) return '';
    const MD = LoupeReportMarkdown;
    const WORD = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW' };
    const items = (f.inner && f.inner.items) || [];
    const byPath = new Map(items.map(it => [it.path, it]));
    const done = items.filter(it => it.status === 'done').length;
    const running = !f.inner || f.inner.state !== 'done';
    const tier = Verdict.compute(f).tier;
    let s = '\n## Source files analysed\n\n';
    s += MD.CONVENTION + '\n\n';
    s += 'Each file in this Timeline is analysed as Loupe analyses a file inside an archive: its format\'s '
      + 'checks, the YARA rules, the indicator sweep and the decoder pass, within the contents scan\'s limits. '
      + 'The rows of the Timeline are not analysed one by one.\n\n';
    if (running) {
      s += '_Analysis still running: ' + done + ' of ' + f._innerFiles.length + ' file'
        + (f._innerFiles.length === 1 ? '' : 's') + ' analysed so far._\n\n';
    }
    s += '**Verdict of the files: ' + WORD[tier] + '.**\n\n';
    s += '| File | Format | Verdict | Reason |\n|------|--------|---------|--------|\n';
    const detail = [];
    for (const e of f._innerFiles) {
      const it = byPath.get(e.path);
      let fmt = '—';
      let verdict;
      let why;
      if (!it) {
        verdict = 'pending';
        why = 'not analysed yet';
      } else if (it.status !== 'done') {
        verdict = 'not analysed';
        why = MD.plain(InnerScan.WHY[it.why] || InnerScan.WHY.error);
      } else {
        fmt = it.format ? MD.plain(it.format) : '—';
        verdict = InnerScan.RANK[it.tier] >= InnerScan.RANK.medium ? '**' + WORD[it.tier] + '**' : WORD[it.tier] || 'LOW';
        why = it.reason ? MD.code(it.reason, { table: true, max: 200 }) : 'nothing found';
        if ((it.drivers || []).length && InnerScan.RANK[it.tier] >= InnerScan.RANK.medium) detail.push(it);
      }
      s += '| ' + MD.code(e.path, { table: true }) + ' | ' + fmt + ' | ' + verdict + ' | ' + why + ' |\n';
    }
    for (const it of detail) {
      s += '\n### ' + WORD[it.tier] + ': ' + MD.code(it.path) + '\n\n';
      for (const d of it.drivers) {
        s += '- **' + d.severity + '** ' + MD.code(d.label, { max: 300 }) + '\n';
      }
    }
    return s;
  },
});
