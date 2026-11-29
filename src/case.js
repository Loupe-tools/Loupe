'use strict';
// ════════════════════════════════════════════════════════════════════════════
// case.js — the workspace, as data. `LoupeCase` is the internal name.
//
// A workspace holds the files the analyst has brought in. The viewer
// shows one of them, or none. Opening or dropping a file appends it.
// Closing the view keeps the file in the list so it can be reopened.
// Removing a tile drops it. Drill-down stays on the nav stack of
// whichever file is active; it is not a separate workspace entry.
//
// No DOM. The App mixin in app-case.js owns snapshots and the picker.
// ════════════════════════════════════════════════════════════════════════════

const LoupeCase = {
  MAX_ROOTS: 8,

  create() {
    return { sources: [], activeId: null, _seq: 1 };
  },

  active(c) {
    if (!c || c.activeId == null) return null;
    return this.get(c, c.activeId);
  },

  get(c, id) {
    if (!c || !c.sources) return null;
    for (let i = 0; i < c.sources.length; i++) {
      if (c.sources[i].id === id) return c.sources[i];
    }
    return null;
  },

  replaceRoot(c, info) {
    if (!c) return null;
    const src = this._make(c, info);
    c.sources = [src];
    c.activeId = src.id;
    return src;
  },

  addRoot(c, info) {
    if (!c) return null;
    const src = this._make(c, info);
    c.sources.push(src);
    c.activeId = src.id;
    let evicted = null;
    while (c.sources.length > this.MAX_ROOTS) {
      let dropAt = -1;
      for (let i = 0; i < c.sources.length; i++) {
        if (c.sources[i].id !== src.id) { dropAt = i; break; }
      }
      if (dropAt < 0) break;
      evicted = c.sources[dropAt];
      c.sources.splice(dropAt, 1);
    }
    c._lastEvicted = evicted;
    return src;
  },

  remove(c, id) {
    if (!c || !c.sources) return null;
    let dropped = null;
    const next = [];
    for (let i = 0; i < c.sources.length; i++) {
      if (c.sources[i].id === id) dropped = c.sources[i];
      else next.push(c.sources[i]);
    }
    c.sources = next;
    if (c.activeId === id) c.activeId = null;
    return dropped;
  },

  activate(c, id) {
    const src = this.get(c, id);
    if (!src) return null;
    c.activeId = id;
    return src;
  },

  clear(c) {
    if (!c) return;
    c.sources = [];
    c.activeId = null;
  },

  // name|size|lastModified. Empty when the file has neither a size
  // nor a timestamp — synthetic placeholders must not collapse together.
  fileKey(file) {
    if (!file) return '';
    const sz = typeof file.size === 'number' ? file.size : 0;
    const lm = file.lastModified || 0;
    if (!sz && !lm) return '';
    return (file.name || '') + '|' + sz + '|' + lm;
  },

  findByFile(c, file) {
    const key = this.fileKey(file);
    if (!c || !c.sources || !key) return null;
    for (let i = 0; i < c.sources.length; i++) {
      if (this.fileKey(c.sources[i].file) === key) return c.sources[i];
    }
    return null;
  },

  _make(c, info) {
    const meta = info || {};
    const id = c._seq++;
    return {
      id,
      name: meta.name || 'Untitled',
      size: meta.size || 0,
      kind: meta.kind || 'file',
      file: meta.file || null,
      view: null,
    };
  },
};

// Later <script> blocks cannot see a top-level const from this one.
globalThis.LoupeCase = LoupeCase;
