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
//   otherwise         a new file: show an existing entry for it (its own,
//                     or a Timeline that merged it), or stash the shown
//                     view and add an entry
//
// Merging into a Timeline never goes through `_loadFile`. It needs the
// merge intent: the "Add to this Timeline" half of the drop overlay or
// the Timeline's "Add files" button (`_handleFiles(files, { merge })`).
// Several logs dropped at once onto nothing in particular open as one
// new merged Timeline entry (`_openTimelineSet`).
//
// A Timeline entry's `sources` follow the shown view
// (`_syncWorkspaceTimeline`). Hiding it keeps the source list, and the
// detached view itself when small enough. Merges that finish after
// their Timeline was hidden are added to that entry's snapshot
// (`_timelineMergeStale` in timeline-router.js) and run when it returns.
// ════════════════════════════════════════════════════════════════════════════

// The loads pending on each workspace entry (`_workspaceLoadStart`).
const WORKSPACE_LOADS = new WeakMap();

extendApp({

  // Returns true when the load was satisfied by showing an existing entry.
  _workspaceBeforeLoad(file, opts) {
    const ws = this.workspace;
    if (this._skipTimelineRoute) {
      // Timeline fallback: the same file is re-entering as an analyser view.
      const e = LoupeWorkspace.active(ws);
      if (e && e.kind === 'timeline') { e.kind = 'file'; e.sources = null; }
      this._spillTimelineReplay();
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
      this._timelineReplay = null;
      this._addWorkspaceEntry(file, 'file', this._navStack.length);
      return false;
    }
    // A "Dropped files" list is a launcher, not an entry, so the same drop
    // twice never duplicates anything.
    if (file && file._loupeLooseDrop) {
      this._stashShownEntry();
      this._timelineReplay = null;
      this._resetNavStack();
      this._renderWorkspaceBar();
      return false;
    }
    const existing = LoupeWorkspace.findByFile(ws, file);
    if (existing) {
      if (!LoupeWorkspace.sameFile(existing.file, file)) {
        this._toast(file.name + ' is part of the ' + existing.name + ' Timeline', 'info');
      }
      this._switchWorkspaceEntry(existing.id);
      return true;
    }
    this._stashShownEntry();
    this._timelineReplay = null;
    this._resetNavStack();
    this._addWorkspaceEntry(file);
    return false;
  },

  // A load shows the entry on screen (the one it added, or the one it
  // drills into): the entry counts it as pending until the function
  // returned is called (`_loadFile`, once it settles). Null when it shows
  // no entry (a "Dropped files" list).
  _workspaceLoadStart() {
    const e = this._workspaceViewClosed ? null : LoupeWorkspace.active(this.workspace);
    if (!e) return null;
    WORKSPACE_LOADS.set(e, (WORKSPACE_LOADS.get(e) || 0) + 1);
    let open = true;
    return () => {
      if (!open) return;
      open = false;
      WORKSPACE_LOADS.set(e, Math.max(0, (WORKSPACE_LOADS.get(e) || 0) - 1));
    };
  },

  _addWorkspaceEntry(file, kind, rootDepth) {
    const { evicted } = LoupeWorkspace.add(this.workspace, { name: file.name, file, kind, rootDepth });
    this._workspaceViewClosed = false;
    if (evicted) this._toast('Workspace is full — removed ' + evicted.name, 'info');
    this._renderWorkspaceBar();
  },

  // Add a file to the menu without showing it. Returns false when the
  // workspace already has it.
  _addHiddenWorkspaceEntry(file) {
    if (!file || LoupeWorkspace.findByFile(this.workspace, file)) return false;
    const { evicted } = LoupeWorkspace.add(this.workspace, { name: file.name, file }, { activate: false });
    if (evicted) this._toast('Workspace is full — removed ' + evicted.name, 'info');
    this._renderWorkspaceBar();
    return true;
  },

  // The shown entry became a Timeline. A Timeline opened by drill-down
  // sits above the entry's own file on the nav stack; the entry keeps
  // its kind.
  _markWorkspaceTimeline() {
    const e = LoupeWorkspace.active(this.workspace);
    if (!e || this._navStack.length > (e.rootDepth || 0)) return;
    e.kind = 'timeline';
    this._workspaceViewClosed = false;
    this._renderWorkspaceBar();
  },

  // Entry id of the Timeline on screen, or null.
  _shownTimelineEntryId() {
    return this._workspaceViewClosed ? null : this.workspace.activeId;
  },

  // True when the shown Timeline is the entry's own file, not a drill-down.
  _timelineIsEntryRoot(e) {
    return !!e && this._navStack.length <= (e.rootDepth || 0);
  },

  // { file, enabled } for every source of a Timeline view.
  _timelineSourceList(view) {
    const out = [];
    for (const s of (view && view._sources) || []) {
      if (s && s.file) out.push({ file: s.file, enabled: s.enabled !== false });
    }
    if (!out.length && view && view.file) out.push({ file: view.file, enabled: true });
    return out;
  },

  // Copy the shown Timeline's sources onto its entry so the menu,
  // findByFile, and a later rebuild see every merged file.
  _syncWorkspaceTimeline() {
    if (this._workspaceViewClosed) return;
    const e = LoupeWorkspace.active(this.workspace);
    const view = this._timelineCurrent;
    if (!e || !view || !this._timelineIsEntryRoot(e)) return;
    const sources = this._timelineSourceList(view);
    if (!sources.length) return;
    this._setEntrySources(e, sources);
    this._renderWorkspaceBar();
  },

  _setEntrySources(e, sources) {
    e.kind = 'timeline';
    e.sources = sources.map(s => ({ file: s.file, enabled: s.enabled !== false }));
    e.file = e.sources[0].file;
    e.name = e.file.name || e.name;
  },

  // Several logs dropped at once (no merge intent): one new Timeline
  // entry holding all of them, or the entry that already holds exactly
  // these files.
  _openTimelineSet(files) {
    const ws = this.workspace;
    const same = LoupeWorkspace.findBySources(ws, files);
    if (same) { this._switchWorkspaceEntry(same.id); return; }
    // A database is the file likeliest not to be browser history, so
    // mount a log first.
    const isDb = f => /\.(sqlite|db)$/i.test(f.name || '');
    const ordered = files.filter(f => !isDb(f)).concat(files.filter(isDb));
    this._stashShownEntry();
    this._resetNavStack();
    const { entry, evicted } = LoupeWorkspace.add(ws, {
      kind: 'timeline',
      sources: ordered.map(file => ({ file, enabled: true })),
    });
    if (evicted) this._toast('Workspace is full — removed ' + evicted.name, 'info');
    this._workspaceViewClosed = true;
    this._switchWorkspaceEntry(entry.id);
  },

  // Merge intent: add each file to the shown Timeline, one at a time.
  _timelineMergeFiles(files) {
    const target = this._shownTimelineEntryId();
    const run = (async () => {
      for (const f of files) await this._timelineAddFile(f, null, { target });
    })();
    this._timelineLoadInFlight = run;
    run.then(() => { if (this._timelineLoadInFlight === run) this._timelineLoadInFlight = null; });
    return run;
  },

  // The Timeline's "Add files" button.
  _pickTimelineMergeFiles() {
    let input = document.getElementById('merge-input');
    if (!input) {
      input = document.createElement('input');
      input.type = 'file';
      input.id = 'merge-input';
      input.multiple = true;
      input.hidden = true;
      input.addEventListener('change', () => {
        const files = Array.from(input.files || []);
        input.value = '';
        if (files.length) this._handleFiles(files, { merge: true });
      });
      document.body.appendChild(input);
    }
    input.click();
  },

  // A mount that will not happen (fallback to the analyser, or failure)
  // leaves its queued merges behind; give each its own entry.
  _spillTimelineReplay() {
    const plan = this._timelineReplay;
    this._timelineReplay = null;
    if (!plan || !plan.extra || !plan.extra.length) return;
    const added = plan.extra.filter(rec => this._addHiddenWorkspaceEntry(rec.file));
    if (added.length) {
      this._toast(added.length === 1
        ? added[0].file.name + ' was added to the workspace on its own'
        : added.length + ' files were added to the workspace on their own', 'info');
    }
  },

  // Snapshot the shown view into its entry and take it off screen.
  // Afterwards nothing is shown, so a second call is a no-op even if
  // the load that follows fails. Each snapshot keeps the budgets of the
  // entry's load (`budgets`), which its listings read through; showing it
  // again puts them back on the App ("The load's budgets", app-core.js).
  _stashShownEntry() {
    if (this._workspaceViewClosed) return;
    const ws = this.workspace;
    const e = LoupeWorkspace.active(ws);
    if (!e) return;
    this._workspaceViewClosed = true;
    const budgets = this._loadBudgets();
    // A scratchpad keeps its session on the entry; nothing else to save.
    if (this._scratchCurrent) {
      this._scratchHide();
      LoupeWorkspace.stash(ws, e, { kind: 'scratchpad', navStack: [], budgets });
      this._renderWorkspaceBar();
      return;
    }
    // Any Timeline mount still parsing belongs to the view going away.
    this._timelineLoadGen = (this._timelineLoadGen || 0) + 1;
    const mounting = !this._timelineCurrent && this._timelineMounting;
    if (this._timelineCurrent || mounting) {
      let sources;
      if (this._timelineCurrent) {
        sources = this._timelineSourceList(this._timelineCurrent);
      } else {
        // Still mounting: keep the file and the merges queued behind it.
        sources = [{ file: mounting.file, enabled: true }];
        const plan = this._timelineReplay;
        if (plan && plan.first && LoupeWorkspace.sameFile(plan.first.file, mounting.file)) {
          sources[0].enabled = plan.first.enabled !== false;
        }
        if (plan && plan.extra) sources.push(...plan.extra);
        this._timelineReplay = null;
        this._timelineMounting = null;
      }
      // Keep the parent frames so switching back rebuilds the same
      // breadcrumbs. Drilled past the entry's own file: the entry is
      // still the parent, so its kind and file stay.
      const navStack = this._navStack.slice();
      if (navStack.length <= (e.rootDepth || 0) && sources.length) this._setEntrySources(e, sources);
      const snap = { kind: 'timeline', sources: sources.map(s => ({ file: s.file, enabled: s.enabled })), navStack, budgets };
      const view = this._timelineCurrent;
      if (view && this._canKeepTimelineLive(view, sources)) {
        snap.live = view;
        snap.fileMeta = this._fileMeta;
        this._detachTimelineView();
      } else {
        this._teardownTimelineView();
      }
      LoupeWorkspace.stash(ws, e, snap);
      this._renderWorkspaceBar();
      return;
    }
    // A file opened from the entry's own Timeline (or archive) sits above
    // it on the nav stack; the entry keeps its kind and files.
    if (this._navStack.length <= (e.rootDepth || 0)) {
      e.kind = 'file';
      e.sources = null;
    }
    // A load of the entry still pending (a newer load came before it
    // settled): what is on screen is not its view yet, and its readers may
    // still take the budgets of the load that hides it. Not kept: shown
    // again, the entry is loaded again, on budgets of its own.
    if ((WORKSPACE_LOADS.get(e) || 0) > 0) {
      LoupeWorkspace.dropView(ws, e);
      // Its frames go with it, as a dropped snapshot's do (a Timeline kept
      // under a file opened from it).
      this._disposeWorkspaceView({ navStack: Array.isArray(this._navStack) ? this._navStack.slice() : [] });
      this._renderWorkspaceBar();
      return;
    }
    LoupeWorkspace.stash(ws, e, {
      kind: 'analyser',
      navStack: Array.isArray(this._navStack) ? this._navStack.slice() : [],
      frame: this._captureNavFrame(e.name),
      budgets,
    });
  },

  // A hidden Timeline keeps its view (query, filters, extracted columns)
  // when it is settled and small. Busy views are rebuilt on return.
  _canKeepTimelineLive(view, sources) {
    if (!view || view._destroyed || typeof view.suspend !== 'function') return false;
    if (view._postMountAutoExtractTimer || view._autoExtractIdleHandle || view._postMountGeoipTimer) return false;
    let bytes = 0;
    for (const s of sources) bytes += (s.file && s.file.size) || 0;
    return bytes <= LoupeWorkspace.MAX_LIVE_TIMELINE_BYTES;
  },

  _detachTimelineView() {
    const view = this._timelineCurrent;
    this._timelineCurrent = null;
    if (view) {
      try { view.suspend(); }
      catch (err) { this._reportNonFatal('workspace-timeline-suspend', err); }
    }
    const host = document.getElementById('timeline-root');
    if (host) host.innerHTML = '';
    document.body.classList.remove('has-timeline');
  },

  _teardownTimelineView() {
    this._timelineLoadGen = (this._timelineLoadGen || 0) + 1;
    if (this._timelineCurrent) {
      try { this._timelineCurrent.destroy(); }
      catch (err) { this._reportNonFatal('workspace-timeline-teardown', err); }
      this._timelineCurrent = null;
    }
    const host = document.getElementById('timeline-root');
    if (host) host.innerHTML = '';
    document.body.classList.remove('has-timeline');
  },

  // LoupeWorkspace drops a snapshot: destroy a detached TimelineView, and
  // one kept under a file opened from its verdict strip.
  _disposeWorkspaceView(view) {
    if (!view) return;
    for (const fr of (view.navStack || [])) {
      const tl = fr && fr.timeline && fr.timeline.view;
      if (!tl) continue;
      fr.timeline.view = null;
      try { tl.destroy(); }
      catch (err) { this._reportNonFatal('workspace-timeline-dispose', err); }
    }
    if (!view.live) return;
    const live = view.live;
    view.live = null;
    try { live.destroy(); }
    catch (err) { this._reportNonFatal('workspace-timeline-dispose', err); }
  },

  // True while the "Dropped files" list is on screen at the top level.
  _isLooseDropPicker() {
    return this._navStack.length === 0 && !this._timelineCurrent
      && !!(this._fileMeta && this._fileMeta.looseDrop);
  },

  // Back from a file to the "Dropped files" list above it: the list is not
  // an entry, so no workspace entry is shown. The entry's frames were just
  // popped, so its next switch re-renders from its file (or sources).
  _workspaceAfterNavJump() {
    const e = LoupeWorkspace.active(this.workspace);
    if (!e || this._workspaceViewClosed) return;
    if (this._navStack.length < (e.rootDepth || 0)) {
      LoupeWorkspace.dropView(this.workspace, e);
      this._workspaceViewClosed = true;
      this._renderWorkspaceBar();
    }
  },

  // ✕ in the toolbar: hide the view, keep the entry. With no entry shown
  // (a "Dropped files" list) it just returns to the landing page.
  _closeWorkspaceView() {
    if (this._workspaceViewClosed) { this._clearFile({ keepWorkspace: true }); return; }
    this._stashShownEntry();
    this._timelineReplay = null;
    this._workspaceViewClosed = true;
    this._clearFile({ keepWorkspace: true });
  },

  _clearWorkspace() {
    this._closeWorkspaceMenu();
    this._timelineReplay = null;
    this._timelineMounting = null;
    this._teardownTimelineView();
    this._clearFile();
  },

  _removeWorkspaceEntry(id) {
    const ws = this.workspace;
    if (!this._workspaceViewClosed && ws.activeId === id) {
      this._workspaceViewClosed = true;
      this._timelineReplay = null;
      this._timelineMounting = null;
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
    // A kept view comes back with its load's budgets; an entry without one
    // is loaded again, a top-level load with new ones.
    const budgets = (view && view.budgets) || null;
    if (view && view.kind === 'analyser') {
      this._navStack = view.navStack || [];
      if (budgets) this._loadBudgetsHold(budgets);
      this._restoreNavFrame(view.frame);
      this._renderWorkspaceBar();
      return;
    }
    // A scratchpad, or a file opened from one whose view was dropped.
    if (e.kind === 'scratchpad') { this._scratchSwitchTo(e, budgets); return; }
    if (view && view.live) {
      if (view.navStack && view.navStack.length) {
        this._navStack = view.navStack;
        if (budgets) this._loadBudgetsHold(budgets);
      } else this._resetNavStack(budgets);
      this._showLiveTimeline(view);
      return;
    }
    let sources;
    if (view && view.kind === 'timeline' && view.sources.length) sources = view.sources;
    else if (e.sources && e.sources.length) sources = e.sources;
    else sources = e.file ? [{ file: e.file, enabled: true }] : [];
    if (!sources.length) return;
    this._timelineReplay = (sources.length > 1 || sources[0].enabled === false)
      ? { first: sources[0], extra: sources.slice(1) } : null;
    if (view && view.navStack && view.navStack.length) {
      // Its parents' frames are kept: the Timeline opens in them as a
      // drill-down, on their budgets.
      this._navStack = view.navStack;
      if (budgets) this._loadBudgetsHold(budgets);
      this._loadFile(sources[0].file, null, { drill: true });
      return;
    }
    this._resetNavStack();
    this._loadFile(sources[0].file, null, { workspaceId: id });
  },

  // Put a detached Timeline back on screen, then merge whatever was
  // queued for it while it was hidden.
  _showLiveTimeline(snap) {
    const view = snap.live;
    snap.live = null;
    this._loadToken = (this._loadToken || 0) + 1;
    this._timelineLoadGen = (this._timelineLoadGen || 0) + 1;
    if (snap.fileMeta) this._fileMeta = snap.fileMeta;
    let host = document.getElementById('timeline-root');
    if (!host) {
      host = document.createElement('div');
      host.id = 'timeline-root';
      (document.getElementById('main-area') || document.body).appendChild(host);
    }
    host.innerHTML = '';
    host.appendChild(view.root());
    this._timelineCurrent = view;
    try { view.resume(); }
    catch (err) { this._reportNonFatal('workspace-timeline-resume', err); }
    this._showTimelineChrome();
    this._renderBreadcrumbs();
    this._syncWorkspaceTimeline();
    this._renderWorkspaceBar();
    // Its files' verdict comes back with it; an unfinished scan resumes.
    this._timelineVerdictAttach(view, view);
    const have = this._timelineSourceList(view);
    const missing = snap.sources.filter(s => !have.some(h => LoupeWorkspace.sameFile(h.file, s.file)));
    if (!missing.length) return;
    this._timelineReplay = { first: null, extra: missing };
    const run = this._replayTimelineMerges(view);
    this._timelineLoadInFlight = run;
    run.then(() => { if (this._timelineLoadInFlight === run) this._timelineLoadInFlight = null; });
  },

  // Called by the Timeline router once a reopened Timeline is mounted:
  // merge back the sources it had when it was stashed, then restore
  // which ones were switched off.
  async _replayTimelineMerges(view) {
    const plan = this._timelineReplay;
    this._timelineReplay = null;
    if (!plan || !view) return;
    const target = this._shownTimelineEntryId();
    const lineage = view._lineage;
    const extra = plan.extra || [];
    for (let i = 0; i < extra.length; i++) {
      const cur = this._timelineCurrent;
      if (!cur || cur._lineage !== lineage) {
        // Hidden again mid-replay: the rest wait in its snapshot.
        for (const rec of extra.slice(i)) this._timelineMergeStale(rec.file, target, rec.enabled);
        return;
      }
      try {
        await this._timelineAddFile(extra[i].file, null, { target, quiet: true, enabled: extra[i].enabled });
      } catch (err) { this._reportNonFatal('workspace-timeline-replay', err); }
    }
    const off = [plan.first].concat(extra).filter(s => s && s.enabled === false).map(s => s.file);
    const cur = this._timelineCurrent;
    if (off.length && cur && cur._lineage === lineage && typeof cur._applySourceEnabled === 'function') {
      cur._applySourceEnabled(s => !off.some(f => LoupeWorkspace.sameFile(f, s.file)));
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
    const files = LoupeWorkspace.entryFiles(e);
    if (files.length > 1) open.title = files.map(f => f.name).join('\n');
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
    if (e.kind === 'scratchpad') {
      const n = e.scratch ? e.scratch.recipe.steps.length : 0;
      return { icon: 'scratchpad', label: 'Scratchpad · ' + n + ' step' + (n === 1 ? '' : 's'), tone: 'script' };
    }
    const entries = e.file && e.file._loupeFolderEntries;
    if (entries) {
      const n = entries.filter(x => !x.dir).length;
      return { icon: 'folder', label: n === 1 ? '1 file' : n + ' files', tone: 'archive' };
    }
    const ext = e.name.includes('.') ? e.name.split('.').pop().toLowerCase() : '';
    if (e.kind === 'timeline') {
      const n = e.sources ? e.sources.length : 1;
      const label = n > 1 ? 'Timeline · ' + n + ' files'
        : (ext ? 'Timeline · ' + ext.toUpperCase() : 'Timeline');
      return { icon: 'timeline', label, tone: 'timeline' };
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
