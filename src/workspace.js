'use strict';
// ════════════════════════════════════════════════════════════════════════════
// workspace.js — the list of files the analyst has open, as plain data.
//
// The viewer shows one entry, or none. Opening or dropping a file adds
// an entry and shows it. Closing the view keeps the entry so it can be
// reopened; removing an entry drops it. Drill-down stays on the nav
// stack of the shown entry; it never adds an entry.
//
// A Timeline entry owns a `sources` list ({ file, enabled } per merged
// file, first one primary). `file` and `name` always follow sources[0].
//
// A hidden entry may keep a `view` snapshot so switching back is
// instant. Analyser snapshots hold the file buffer and the detached
// DOM, so only the MAX_LIVE_VIEWS most recently hidden keep one. The
// rest re-render from `file` when shown again. A Timeline snapshot is
// its source list; at most MAX_LIVE_TIMELINES also keep the detached
// TimelineView (`view.live`) so its query and filters survive.
//
// Dropping a snapshot calls the `onDropView` hook given to create(), so
// the App can destroy a detached TimelineView.
//
// No DOM. The App mixin in app/app-workspace.js owns rendering.
// ════════════════════════════════════════════════════════════════════════════

const LoupeWorkspace = {
  MAX_ENTRIES: 8,
  MAX_LIVE_VIEWS: 3,
  MAX_LIVE_TIMELINES: 1,
  // Sum of source file sizes above which a hidden Timeline is torn down
  // and re-parsed on return instead of kept in memory.
  MAX_LIVE_TIMELINE_BYTES: 64 * 1024 * 1024,

  create(hooks) {
    return {
      entries: [], activeId: null, _seq: 1, _stashSeq: 1,
      onDropView: (hooks && hooks.onDropView) || null,
    };
  },

  get(ws, id) {
    if (!ws) return null;
    for (const e of ws.entries) if (e.id === id) return e;
    return null;
  },

  active(ws) {
    return ws && ws.activeId != null ? this.get(ws, ws.activeId) : null;
  },

  // Add an entry and make it active (unless `opts.activate === false`).
  // When the list is full the oldest entry that is neither new nor
  // active is dropped and returned as `evicted`.
  add(ws, info, opts) {
    const meta = info || {};
    const sources = Array.isArray(meta.sources) && meta.sources.length
      ? meta.sources.map(s => ({ file: s.file, enabled: s.enabled !== false }))
      : null;
    const file = sources ? sources[0].file : (meta.file || null);
    const entry = {
      id: ws._seq++,
      name: (sources && file && file.name) || meta.name || 'Untitled',
      kind: meta.kind || 'file',
      file,
      sources,
      // Nav depth of the entry's own file (1 when opened from a list).
      rootDepth: meta.rootDepth || 0,
      view: null,
      stashedAt: 0,
    };
    ws.entries.push(entry);
    if (!opts || opts.activate !== false) ws.activeId = entry.id;
    let evicted = null;
    if (ws.entries.length > this.MAX_ENTRIES) {
      const i = ws.entries.findIndex(e => e.id !== entry.id && e.id !== ws.activeId);
      if (i >= 0) {
        evicted = ws.entries.splice(i, 1)[0];
        this.dropView(ws, evicted);
      }
    }
    return { entry, evicted };
  },

  remove(ws, id) {
    const i = ws.entries.findIndex(e => e.id === id);
    if (i < 0) return null;
    const [dropped] = ws.entries.splice(i, 1);
    this.dropView(ws, dropped);
    if (ws.activeId === id) ws.activeId = null;
    return dropped;
  },

  activate(ws, id) {
    const e = this.get(ws, id);
    if (e) ws.activeId = id;
    return e;
  },

  clear(ws) {
    for (const e of ws.entries) this.dropView(ws, e);
    ws.entries = [];
    ws.activeId = null;
  },

  // Forget an entry's snapshot, letting the App release anything heavy.
  dropView(ws, entry) {
    const view = entry && entry.view;
    if (!view) return;
    entry.view = null;
    if (ws && ws.onDropView) ws.onDropView(view);
  },

  // Store a hidden entry's snapshot, then drop the oldest heavy
  // snapshots beyond MAX_LIVE_VIEWS. A plain Timeline snapshot is only a
  // file list and does not count; one opened by drill-down also holds
  // its parents' nav frames, so it does. Detached TimelineViews beyond
  // MAX_LIVE_TIMELINES are released; their file lists stay.
  stash(ws, entry, view) {
    entry.view = view;
    entry.stashedAt = ws._stashSeq++;
    const recent = ws.entries.filter(e => e.view).sort((a, b) => b.stashedAt - a.stashedAt);
    const heavy = v => v.kind === 'analyser' || (v.navStack && v.navStack.length > 0);
    const live = recent.filter(e => heavy(e.view));
    for (let i = this.MAX_LIVE_VIEWS; i < live.length; i++) this.dropView(ws, live[i]);
    const timelines = recent.filter(e => e.view && e.view.live);
    for (let i = this.MAX_LIVE_TIMELINES; i < timelines.length; i++) {
      const v = timelines[i].view;
      const detached = v.live;
      v.live = null;
      if (ws.onDropView) ws.onDropView({ kind: 'timeline', live: detached });
    }
  },

  // name|size|lastModified. Empty when the file has neither a size nor
  // a timestamp, so synthetic placeholders never match each other.
  fileKey(file) {
    if (!file) return '';
    const sz = typeof file.size === 'number' ? file.size : 0;
    const lm = file.lastModified || 0;
    if (!sz && !lm) return '';
    return (file.name || '') + '|' + sz + '|' + lm;
  },

  sameFile(a, b) {
    if (!a || !b) return false;
    if (a === b) return true;
    const k = this.fileKey(a);
    return !!k && k === this.fileKey(b);
  },

  // Every file behind an entry: its sources, or just its file.
  entryFiles(entry) {
    if (!entry) return [];
    if (entry.sources && entry.sources.length) return entry.sources.map(s => s.file);
    return entry.file ? [entry.file] : [];
  },

  // An entry whose own file matches, else a Timeline that merged it.
  findByFile(ws, file) {
    const key = this.fileKey(file);
    if (!ws || !key) return null;
    const own = ws.entries.find(e => this.fileKey(e.file) === key);
    if (own) return own;
    return ws.entries.find(e => this.entryFiles(e).some(f => this.fileKey(f) === key)) || null;
  },

  // An entry holding exactly these files, in any order.
  findBySources(ws, files) {
    if (!ws || !files || !files.length) return null;
    const want = files.map(f => this.fileKey(f));
    if (want.some(k => !k)) return null;
    const wantSorted = want.slice().sort().join('\n');
    return ws.entries.find(e => {
      const have = this.entryFiles(e).map(f => this.fileKey(f));
      return have.length === want.length && have.slice().sort().join('\n') === wantSorted;
    }) || null;
  },
};
