'use strict';
// ════════════════════════════════════════════════════════════════════════════
// workspace.js — the list of files the analyst has open, as plain data.
//
// The viewer shows one entry, or none. Opening or dropping a file adds
// an entry and shows it. Closing the view keeps the entry so it can be
// reopened; removing an entry drops it. Drill-down stays on the nav
// stack of the shown entry; it never adds an entry.
//
// A hidden entry may keep a `view` snapshot so switching back is
// instant. Analyser snapshots hold the file buffer and the detached
// DOM, so only the MAX_LIVE_VIEWS most recently hidden keep one. The
// rest re-render from `file` when shown again.
//
// No DOM. The App mixin in app/app-workspace.js owns rendering.
// ════════════════════════════════════════════════════════════════════════════

const LoupeWorkspace = {
  MAX_ENTRIES: 8,
  MAX_LIVE_VIEWS: 3,

  create() {
    return { entries: [], activeId: null, _seq: 1, _stashSeq: 1 };
  },

  get(ws, id) {
    if (!ws) return null;
    for (const e of ws.entries) if (e.id === id) return e;
    return null;
  },

  active(ws) {
    return ws && ws.activeId != null ? this.get(ws, ws.activeId) : null;
  },

  // Add an entry and make it active. When the list is full the oldest
  // other entry is dropped and returned as `evicted`.
  add(ws, info) {
    const meta = info || {};
    const entry = {
      id: ws._seq++,
      name: meta.name || 'Untitled',
      kind: meta.kind || 'file',
      file: meta.file || null,
      // Nav depth of the entry's own file (1 when opened from a list).
      rootDepth: meta.rootDepth || 0,
      view: null,
      stashedAt: 0,
    };
    ws.entries.push(entry);
    ws.activeId = entry.id;
    let evicted = null;
    if (ws.entries.length > this.MAX_ENTRIES) evicted = ws.entries.shift();
    return { entry, evicted };
  },

  remove(ws, id) {
    const i = ws.entries.findIndex(e => e.id === id);
    if (i < 0) return null;
    const [dropped] = ws.entries.splice(i, 1);
    if (ws.activeId === id) ws.activeId = null;
    return dropped;
  },

  activate(ws, id) {
    const e = this.get(ws, id);
    if (e) ws.activeId = id;
    return e;
  },

  clear(ws) {
    ws.entries = [];
    ws.activeId = null;
  },

  // Store a hidden entry's snapshot, then drop the oldest heavy
  // snapshots beyond MAX_LIVE_VIEWS. A plain Timeline snapshot is only a
  // file list and does not count; one opened by drill-down also holds
  // its parents' nav frames, so it does.
  stash(ws, entry, view) {
    entry.view = view;
    entry.stashedAt = ws._stashSeq++;
    const heavy = v => v.kind === 'analyser' || (v.navStack && v.navStack.length > 0);
    const live = ws.entries
      .filter(e => e.view && heavy(e.view))
      .sort((a, b) => b.stashedAt - a.stashedAt);
    for (let i = this.MAX_LIVE_VIEWS; i < live.length; i++) live[i].view = null;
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

  findByFile(ws, file) {
    const key = this.fileKey(file);
    if (!ws || !key) return null;
    return ws.entries.find(e => this.fileKey(e.file) === key) || null;
  },
};

