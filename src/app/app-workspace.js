'use strict';
// ════════════════════════════════════════════════════════════════════════════
// app-workspace.js — App mixin for the workspace switcher.
//
// The data lives in src/workspace.js. This file decides what a load
// does to the workspace, snapshots the shown view when another file
// takes over, and renders the toolbar menu.
//
// `_loadFile(file, buf, opts)` calls `_workspaceBeforeLoad` first:
//   opts.drill        drill-down inside the shown file; workspace untouched
//   opts.workspaceId  re-render that entry (its snapshot was dropped)
//   opts.fromPicker   opened from a "Dropped files" list: add an entry whose
//                     nav stack starts with the list (rootDepth 1)
//   a loose drop      the list itself: shown, but never a workspace entry
//   otherwise         a new file: show an existing entry for it, or stash
//                     the shown view and add an entry
// ════════════════════════════════════════════════════════════════════════════

extendApp({

  // Returns true when the load was satisfied by showing an existing entry.
  _workspaceBeforeLoad(file, opts) {
    const ws = this.workspace;
    if (this._skipTimelineRoute) {
      // Timeline fallback: the same file is re-entering as an analyser view.
      const e = LoupeWorkspace.active(ws);
      if (e && e.kind === 'timeline') e.kind = 'file';
      this._renderWorkspaceBar();
      return false;
    }
    if (opts.drill) return false;
    if (opts.workspaceId != null) {
      LoupeWorkspace.activate(ws, opts.workspaceId);
      this._workspaceViewClosed = false;
      this._renderWorkspaceBar();
      return false;
    }
    if (opts.fromPicker) {
      this._addWorkspaceEntry(file, 'file', this._navStack.length);
      return false;
    }
    // A "Dropped files" list is a launcher, not an entry, so the same drop
    // twice never duplicates anything.
    if (file && file._loupeLooseDrop) {
      this._stashShownEntry();
      this._resetNavStack();
      this._renderWorkspaceBar();
      return false;
    }
    // A log opened onto a shown Timeline merges into it; no new entry.
    if (this._isTimelineMerge(file)) return false;
    const existing = LoupeWorkspace.findByFile(ws, file);
    if (existing) {
      this._switchWorkspaceEntry(existing.id);
      return true;
    }
    this._stashShownEntry();
    this._resetNavStack();
    this._addWorkspaceEntry(file);
    return false;
  },

  _isTimelineMerge(file) {
    if (!this._timelineCurrent || !file || !file.name) return false;
    return TIMELINE_MERGE_ELIGIBLE_KINDS.has(file.name.split('.').pop().toLowerCase());
  },

  _addWorkspaceEntry(file, kind, rootDepth) {
    const { evicted } = LoupeWorkspace.add(this.workspace, { name: file.name, file, kind, rootDepth });
    this._workspaceViewClosed = false;
    if (evicted) this._toast('Workspace is full — removed ' + evicted.name, 'info');
    this._renderWorkspaceBar();
  },

  // The shown entry became a Timeline (or a multi-file drop mounted one).
  // A Timeline opened by drill-down sits above the entry's own file on the
  // nav stack; the entry keeps its kind.
  _markWorkspaceTimeline(file) {
    const ws = this.workspace;
    const shown = LoupeWorkspace.active(ws);
    if (!file && this._navStack.length > ((shown && shown.rootDepth) || 0)) return;
    let e = file ? LoupeWorkspace.findByFile(ws, file) : null;
    if (e) LoupeWorkspace.activate(ws, e.id);
    else if (file) { this._addWorkspaceEntry(file, 'timeline'); return; }
    else e = LoupeWorkspace.active(ws);
    if (e) e.kind = 'timeline';
    this._workspaceViewClosed = false;
    this._renderWorkspaceBar();
  },

  // Snapshot the shown view into its entry and take it off screen.
  // Afterwards nothing is shown, so a second call is a no-op even if
  // the load that follows fails.
  _stashShownEntry() {
    if (this._workspaceViewClosed) return;
    const ws = this.workspace;
    const e = LoupeWorkspace.active(ws);
    if (!e) return;
    this._workspaceViewClosed = true;
    if (this._timelineCurrent) {
      const files = this._timelineFiles(this._timelineCurrent);
      // Keep the parent frames so switching back rebuilds the same
      // breadcrumbs. Drilled past the entry's own file: the entry is
      // still the parent, so its kind and file stay.
      const navStack = this._navStack.slice();
      if (navStack.length <= (e.rootDepth || 0)) {
        e.kind = 'timeline';
        if (files.length) e.file = files[0];
      }
      LoupeWorkspace.stash(ws, e, { kind: 'timeline', files, navStack });
      this._teardownTimelineView();
      return;
    }
    e.kind = 'file';
    LoupeWorkspace.stash(ws, e, {
      kind: 'analyser',
      navStack: Array.isArray(this._navStack) ? this._navStack.slice() : [],
      frame: this._captureNavFrame(e.name),
    });
  },

  _teardownTimelineView() {
    if (this._timelineCurrent) {
      try { this._timelineCurrent.destroy(); }
      catch (err) { this._reportNonFatal('workspace-timeline-teardown', err); }
      this._timelineCurrent = null;
    }
    const host = document.getElementById('timeline-root');
    if (host) host.innerHTML = '';
    document.body.classList.remove('has-timeline');
  },

  // Every File behind a Timeline, merged sources included, so a later
  // reopen rebuilds the same view.
  _timelineFiles(view) {
    const files = [];
    for (const s of (view && view._sources) || []) if (s && s.file) files.push(s.file);
    if (!files.length && view && view.file) files.push(view.file);
    return files;
  },

  // True while the "Dropped files" list is on screen at the top level.
  _isLooseDropPicker() {
    return this._navStack.length === 0 && !this._timelineCurrent
      && !!(this._fileMeta && this._fileMeta.looseDrop);
  },

  // Back from a file to the "Dropped files" list above it: the list is not
  // an entry, so no workspace entry is shown. The entry's frames were just
  // popped, so its next switch re-renders from its file.
  _workspaceAfterNavJump() {
    const e = LoupeWorkspace.active(this.workspace);
    if (!e || this._workspaceViewClosed) return;
    if (this._navStack.length < (e.rootDepth || 0)) {
      e.view = null;
      this._workspaceViewClosed = true;
      this._renderWorkspaceBar();
    }
  },

  // ✕ in the toolbar: hide the view, keep the entry. With no entry shown
  // (a "Dropped files" list) it just returns to the landing page.
  _closeWorkspaceView() {
    if (this._workspaceViewClosed) { this._clearFile({ keepWorkspace: true }); return; }
    this._timelineReplay = null;
    this._stashShownEntry();
    this._workspaceViewClosed = true;
    this._clearFile({ keepWorkspace: true });
  },

  _clearWorkspace() {
    this._closeWorkspaceMenu();
    this._timelineReplay = null;
    this._teardownTimelineView();
    this._clearFile();
  },

  _removeWorkspaceEntry(id) {
    const ws = this.workspace;
    if (!this._workspaceViewClosed && ws.activeId === id) {
      this._workspaceViewClosed = true;
      this._teardownTimelineView();
      this._clearFile({ keepWorkspace: true });
    }
    LoupeWorkspace.remove(ws, id);
    this._renderWorkspaceBar();
  },

  _switchWorkspaceEntry(id) {
    const ws = this.workspace;
    const e = LoupeWorkspace.get(ws, id);
    if (!e) return;
    if (id === ws.activeId && !this._workspaceViewClosed) return;
    this._stashShownEntry();
    this._workspaceViewClosed = false;
    LoupeWorkspace.activate(ws, id);
    const view = e.view;
    e.view = null;
    if (view && view.kind === 'analyser') {
      this._navStack = view.navStack || [];
      this._restoreNavFrame(view.frame);
      this._renderWorkspaceBar();
      return;
    }
    const files = (view && view.kind === 'timeline' && view.files.length)
      ? view.files : (e.file ? [e.file] : []);
    if (!files.length) return;
    this._timelineReplay = files.slice(1);
    if (view && view.navStack && view.navStack.length) {
      this._navStack = view.navStack;
      this._loadFile(files[0], null, { drill: true });
      return;
    }
    this._resetNavStack();
    this._loadFile(files[0], null, { workspaceId: id });
  },

  // Called by the Timeline router once a reopened Timeline is mounted:
  // merge back the sources it had when it was stashed.
  async _replayTimelineMerges(view) {
    const extra = this._timelineReplay;
    this._timelineReplay = null;
    if (!extra || !extra.length || !view) return;
    for (const file of extra) {
      if (this._workspaceViewClosed || this._timelineCurrent !== view) return;
      try { await this._timelineAddFile(file); }
      catch (err) { this._reportNonFatal('workspace-timeline-replay', err); }
      view = this._timelineCurrent;
    }
  },

  // ── Toolbar menu ──────────────────────────────────────────────────────────

  _renderWorkspaceBar() {
    const wrap = document.getElementById('ws-switcher');
    const btn = document.getElementById('btn-ws');
    const menu = document.getElementById('ws-menu');
    if (!wrap || !btn || !menu) return;
    if (!btn.dataset.bound) {
      btn.dataset.bound = '1';
      btn.addEventListener('click', (e) => { e.stopPropagation(); this._toggleWorkspaceMenu(); });
      menu.addEventListener('keydown', (ev) => this._onWorkspaceMenuKey(ev));
    }
    const entries = this.workspace.entries;
    menu.replaceChildren();
    if (!entries.length) {
      wrap.classList.add('hidden');
      this._closeWorkspaceMenu();
      return;
    }
    wrap.classList.remove('hidden');
    btn.title = entries.length === 1 ? '1 file in the workspace' : entries.length + ' files in the workspace';
    const shownId = this._workspaceViewClosed ? null : this.workspace.activeId;
    for (const e of entries) menu.appendChild(this._workspaceTile(e, e.id === shownId));
    const clear = document.createElement('button');
    clear.type = 'button';
    clear.className = 'ws-clear';
    clear.textContent = 'Clear workspace';
    clear.addEventListener('click', () => this._clearWorkspace());
    menu.appendChild(clear);
  },

  _workspaceTile(e, on) {
    const face = this._workspaceTileFace(e);
    const el = (tag, cls, text) => {
      const n = document.createElement(tag);
      if (cls) n.className = cls;
      if (text != null) n.textContent = text;
      return n;
    };
    const tile = el('div', 'ws-tile ws-tone-' + face.tone + (on ? ' is-active' : ''));
    const open = el('button', 'ws-tile-open');
    open.type = 'button';
    open.setAttribute('role', 'menuitemradio');
    open.setAttribute('aria-checked', on ? 'true' : 'false');
    const mark = el('span', 'ws-tile-mark', face.badge || null);
    if (face.icon) mark.appendChild(loupeIcon(face.icon));
    mark.setAttribute('aria-hidden', 'true');
    const text = el('span', 'ws-tile-text');
    text.appendChild(el('span', 'ws-tile-name', e.name));
    text.appendChild(el('span', 'ws-tile-meta', face.label));
    open.appendChild(mark);
    open.appendChild(text);
    open.addEventListener('click', () => {
      this._closeWorkspaceMenu();
      this._switchWorkspaceEntry(e.id);
    });
    const remove = el('button', 'ws-tile-remove');
    remove.appendChild(loupeIcon('x'));
    remove.type = 'button';
    remove.title = 'Remove from workspace';
    remove.setAttribute('aria-label', 'Remove ' + e.name + ' from workspace');
    remove.addEventListener('click', (ev) => {
      ev.stopPropagation();
      this._removeWorkspaceEntry(e.id);
    });
    tile.appendChild(open);
    tile.appendChild(remove);
    return tile;
  },

  // Tile badge: the file extension on a tinted square, or a chart icon
  // for a Timeline. `tone` picks the tint (see .ws-tone-* in core.css).
  _workspaceTileFace(e) {
    const entries = e.file && e.file._loupeFolderEntries;
    if (entries) {
      const n = entries.filter(x => !x.dir).length;
      return { icon: 'folder', label: n === 1 ? '1 file' : n + ' files', tone: 'archive' };
    }
    const ext = e.name.includes('.') ? e.name.split('.').pop().toLowerCase() : '';
    if (e.kind === 'timeline') {
      return { icon: 'timeline', label: ext ? 'Timeline · ' + ext.toUpperCase() : 'Timeline', tone: 'timeline' };
    }
    const badge = (ext || 'file').slice(0, 4).toUpperCase();
    for (const g of WORKSPACE_TILE_GROUPS) {
      if (g.exts.includes(ext)) return { badge, label: g.label, tone: g.tone };
    }
    return { badge, label: ext ? ext.toUpperCase() + ' file' : 'File', tone: 'file' };
  },

  _toggleWorkspaceMenu() {
    const menu = document.getElementById('ws-menu');
    const btn = document.getElementById('btn-ws');
    if (!menu.classList.contains('hidden')) { this._closeWorkspaceMenu(); return; }
    menu.classList.remove('hidden');
    btn.setAttribute('aria-expanded', 'true');
    const off = (ev) => {
      if (ev.type === 'keydown' && ev.key !== 'Escape') return;
      if (ev.type === 'mousedown' && (menu.contains(ev.target) || btn.contains(ev.target))) return;
      this._closeWorkspaceMenu();
    };
    // Bound synchronously: the opening click's mousedown has already
    // fired, so it cannot close the menu, and an immediate Escape works.
    this._workspaceMenuDismiss = off;
    document.addEventListener('mousedown', off, true);
    document.addEventListener('keydown', off, true);
    const first = menu.querySelector('.ws-tile.is-active .ws-tile-open') || menu.querySelector('.ws-tile-open');
    if (first) first.focus();
  },

  _onWorkspaceMenuKey(ev) {
    const menu = document.getElementById('ws-menu');
    if (menu.classList.contains('hidden')) return;
    const items = Array.from(menu.querySelectorAll('.ws-tile-open, .ws-clear'));
    if (!items.length) return;
    const i = items.indexOf(document.activeElement);
    let next;
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowRight') next = (i + 1) % items.length;
    else if (ev.key === 'ArrowUp' || ev.key === 'ArrowLeft') next = (i - 1 + items.length) % items.length;
    else if (ev.key === 'Home') next = 0;
    else if (ev.key === 'End') next = items.length - 1;
    else return;
    ev.preventDefault();
    ev.stopPropagation();
    items[next].focus();
  },

  _closeWorkspaceMenu() {
    const menu = document.getElementById('ws-menu');
    const btn = document.getElementById('btn-ws');
    if (menu) menu.classList.add('hidden');
    if (btn) btn.setAttribute('aria-expanded', 'false');
    const off = this._workspaceMenuDismiss;
    this._workspaceMenuDismiss = null;
    if (off) {
      document.removeEventListener('mousedown', off, true);
      document.removeEventListener('keydown', off, true);
    }
  },
});

const WORKSPACE_TILE_GROUPS = [
  { tone: 'script', label: 'Script', exts: ['ps1', 'bat', 'cmd', 'vbs', 'js', 'sh', 'py', 'php', 'hta', 'wsf'] },
  { tone: 'pdf', label: 'PDF', exts: ['pdf'] },
  { tone: 'email', label: 'Email', exts: ['eml', 'msg'] },
  { tone: 'sheet', label: 'Spreadsheet', exts: ['xls', 'xlsx', 'xlsm', 'ods', 'csv', 'tsv'] },
  { tone: 'slides', label: 'Slides', exts: ['ppt', 'pptx', 'pptm', 'odp'] },
  { tone: 'doc', label: 'Document', exts: ['doc', 'docx', 'docm', 'odt', 'rtf'] },
  { tone: 'archive', label: 'Archive', exts: ['zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'cab', 'iso', 'img'] },
  { tone: 'image', label: 'Image', exts: ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'svg', 'webp', 'ico', 'tif', 'tiff'] },
  { tone: 'web', label: 'Web', exts: ['html', 'htm', 'xml', 'json', 'mht'] },
  { tone: 'file', label: 'Text', exts: ['txt', 'log', 'md'] },
  { tone: 'cert', label: 'Certificate', exts: ['pem', 'crt', 'cer', 'p12', 'pfx', 'key'] },
  { tone: 'file', label: 'Program', exts: ['exe', 'dll', 'msi', 'sys', 'scr'] },
  { tone: 'pcap', label: 'Packet capture', exts: ['pcap', 'pcapng', 'cap'] },
  { tone: 'log', label: 'Event log', exts: ['evtx'] },
];
