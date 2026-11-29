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

  // A cell from a log column is worth indexing when it looks like
  // an IP, a host, a URL, or an email. Timestamps and bare words are
  // not — those match too often to be a useful pivot.
  worthIndexing(value) {
    const s = value == null ? '' : String(value).trim();
    if (s.length < 4 || s.length > 200) return false;
    if (/^\d{4}-\d{2}-\d{2}/.test(s)) return false;
    if (s.indexOf('@') >= 0) return true;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return true;
    return s.indexOf('.') >= 0 && /[a-z]/i.test(s);
  },

  bag(values) {
    const externalRefs = [];
    const seen = new Set();
    const list = values || [];
    for (let i = 0; i < list.length; i++) {
      const raw = list[i] == null ? '' : String(list[i]).trim();
      const key = this.normIoc(raw);
      if (key.length < 4 || seen.has(key)) continue;
      seen.add(key);
      externalRefs.push({ url: raw });
    }
    return { externalRefs };
  },

  // Lower-cased indicator text. Short values are ignored by the
  // cross-file index so a bare "a" does not match every file.
  normIoc(value) {
    if (value == null) return '';
    const s = String(value).trim().toLowerCase();
    return s.length > 200 ? s.slice(0, 200) : s;
  },

  // Map of indicator text → other files in the investigation that
  // also contain it. The active file is omitted.
  peerMap(c, activeId) {
    const map = new Map();
    if (!c || !c.sources || c.sources.length < 2) return map;
    for (let i = 0; i < c.sources.length; i++) {
      const src = c.sources[i];
      if (src.id === activeId) continue;
      const findings = src.findings
        || (src.view && src.view.frame && src.view.frame.findings)
        || null;
      this._indexFindings(findings, map, src);
    }
    return map;
  },

  _indexFindings(findings, map, src) {
    if (!findings) return;
    const lists = [findings.externalRefs, findings.interestingStrings];
    for (let i = 0; i < lists.length; i++) {
      const list = lists[i];
      if (!Array.isArray(list)) continue;
      for (let j = 0; j < list.length; j++) {
        const row = list[j];
        const key = this.normIoc(row && (row.url || row.value));
        if (key.length < 4) continue;
        let bucket = map.get(key);
        if (!bucket) {
          bucket = [];
          map.set(key, bucket);
        }
        let seen = false;
        for (let k = 0; k < bucket.length; k++) {
          if (bucket[k].id === src.id) { seen = true; break; }
        }
        if (!seen) bucket.push({ id: src.id, name: src.name || 'Untitled' });
      }
    }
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
