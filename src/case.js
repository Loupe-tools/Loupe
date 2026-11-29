'use strict';
// ════════════════════════════════════════════════════════════════════════════
// case.js — the investigation, as data.
//
// A case holds the files the analyst has open. The viewer still shows
// one of them. Opening a file replaces the case. "Add to investigation"
// appends a file and keeps the others, so switching back does not
// re-parse. Drill-down stays on the nav stack of whichever file is
// active; it is not a separate case entry.
//
// No DOM. The App mixin in app-case.js owns snapshots and the chip bar.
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
    while (c.sources.length > this.MAX_ROOTS) {
      let dropAt = -1;
      for (let i = 0; i < c.sources.length; i++) {
        if (c.sources[i].id !== src.id) { dropAt = i; break; }
      }
      if (dropAt < 0) break;
      c.sources.splice(dropAt, 1);
    }
    return src;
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
