'use strict';
// App mixin — record the workspace and switch between its files.
// The data shape lives in src/case.js. This file only touches the DOM.

extendApp({

  _noteCaseLoad(file) {
    if (typeof LoupeCase === 'undefined' || !this.case || !file) return null;
    const drill = !!this._caseDrillThisLoad;
    const retaining = this._caseRetainId != null;
    let src;
    if (retaining) {
      src = LoupeCase.activate(this.case, this._caseRetainId);
      this._caseRetainId = null;
    } else if (drill) {
      src = LoupeCase.active(this.case);
    } else if (this._caseAddNext) {
      this._caseAddNext = false;
      src = LoupeCase.addRoot(this.case, {
        name: file.name,
        size: file.size,
        file,
      });
    } else {
      // Open and drop append. They never wipe the other files.
      src = LoupeCase.addRoot(this.case, {
        name: file.name,
        size: file.size,
        file,
      });
    }
    if (src && !drill && !retaining) src.file = file;
    this._workspaceViewClosed = false;
    this._toastWorkspaceEviction();
    this._renderCaseBar();
    return src;
  },

  _toastWorkspaceEviction() {
    const evicted = this.case && this.case._lastEvicted;
    if (!evicted) return;
    this.case._lastEvicted = null;
    if (typeof this._toast === 'function') {
      this._toast('Workspace is full — removed ' + (evicted.name || 'a file'), 'info');
    }
  },

  _demoteCaseTimeline() {
    const src = (typeof LoupeCase !== 'undefined' && this.case)
      ? LoupeCase.active(this.case) : null;
    if (src && src.kind === 'timeline') {
      src.kind = 'file';
      this._renderCaseBar();
    }
  },

  _markCaseTimeline() {
    const src = (typeof LoupeCase !== 'undefined' && this.case)
      ? LoupeCase.active(this.case) : null;
    if (src) src.kind = 'timeline';
    this._renderCaseBar();
  },

  _stashActiveCaseSource() {
    if (typeof LoupeCase === 'undefined' || !this.case) return;
    const src = LoupeCase.active(this.case);
    if (!src) return;
    if (this._timelineCurrent) {
      src.kind = 'timeline';
      const files = this._timelineWorkspaceFiles(this._timelineCurrent);
      src.view = { kind: 'timeline', files: files };
      if (files.length) src.file = files[0];
      try { this._timelineCurrent.destroy(); }
      catch (err) {
        if (typeof this._reportNonFatal === 'function') {
          this._reportNonFatal('case-stash', err);
        }
      }
      this._timelineCurrent = null;
      const host = document.getElementById('timeline-root');
      if (host) host.innerHTML = '';
      document.body.classList.remove('has-timeline');
      return;
    }
    if (typeof this._captureNavFrame !== 'function') return;
    src.findings = this.findings || null;
    const frame = this._captureNavFrame(src.name);
    src.kind = 'file';
    src.view = {
      kind: 'analyser',
      navStack: Array.isArray(this._navStack) ? this._navStack.slice() : [],
      frame,
    };
  },

  _caseHasOpenFile() {
    return !!(this.case && typeof LoupeCase !== 'undefined' && LoupeCase.active(this.case));
  },

  // File objects behind a timeline, including merged sources, so a
  // later reopen can rebuild the same view.
  _timelineWorkspaceFiles(view) {
    const files = [];
    if (view && view._sources && view._sources.length) {
      for (let i = 0; i < view._sources.length; i++) {
        const f = view._sources[i] && view._sources[i].file;
        if (f) files.push(f);
      }
    }
    if (!files.length && view && view.file) files.push(view.file);
    return files;
  },

  // Dropped files join the workspace one at a time. A log dropped onto
  // an open timeline still merges into that timeline.
  async _addDroppedFiles(fileList) {
    const list = fileList || [];
    for (let i = 0; i < list.length; i++) {
      const file = list[i];
      if (!file) continue;
      const ext = (file.name || '').split('.').pop().toLowerCase();
      const merge = this._timelineCurrent && this._timelineAddFile
        && typeof TIMELINE_MERGE_ELIGIBLE_KINDS !== 'undefined'
        && TIMELINE_MERGE_ELIGIBLE_KINDS.has(ext);
      if (merge) {
        try { await this._timelineAddFile(file); }
        catch (err) {
          if (typeof this._reportNonFatal === 'function') {
            this._reportNonFatal('workspace-drop-merge', err);
          }
        }
        continue;
      }
      if (typeof this._resetNavStack === 'function') this._resetNavStack();
      await this._loadFile(file);
      if (this._timelineLoadInFlight) {
        try { await this._timelineLoadInFlight; }
        catch (err) {
          if (typeof this._reportNonFatal === 'function') {
            this._reportNonFatal('workspace-drop-timeline', err);
          }
        }
      }
    }
    if (typeof this._renderCaseBar === 'function') this._renderCaseBar();
  },

  // Hide the current view. The file stays in the workspace.
  _closeWorkspaceView() {
    if (this._workspaceViewClosed) return;
    this._caseTimelineReplay = null;
    if (typeof this._stashActiveCaseSource === 'function') this._stashActiveCaseSource();
    this._workspaceViewClosed = true;
    if (typeof this._clearFile === 'function') this._clearFile({ keepCase: true });
    this._renderCaseBar();
  },

  // Same file dropped or opened again — show the tile we already have.
  _reopenWorkspaceFile(file) {
    if (!this.case || typeof LoupeCase === 'undefined') return false;
    const existing = LoupeCase.findByFile(this.case, file);
    if (!existing) return false;
    this._switchCaseSource(existing.id);
    return true;
  },

  // Remove every file and return to the drop zone.
  _clearWorkspace() {
    this._closeCaseSwitcher();
    this._caseTimelineReplay = null;
    if (this._timelineCurrent) {
      try { this._timelineCurrent.destroy(); }
      catch (err) {
        if (typeof this._reportNonFatal === 'function') {
          this._reportNonFatal('workspace-clear', err);
        }
      }
      this._timelineCurrent = null;
      const host = document.getElementById('timeline-root');
      if (host) host.innerHTML = '';
      document.body.classList.remove('has-timeline');
    }
    if (typeof this._clearFile === 'function') this._clearFile();
  },

  // Drop a file from the workspace. If it is on screen, close the view.
  _removeWorkspaceFile(id) {
    if (!this.case || typeof LoupeCase === 'undefined') return;
    const wasShown = !this._workspaceViewClosed && this.case.activeId === id;
    if (wasShown) {
      this._workspaceViewClosed = true;
      if (this._timelineCurrent) {
        try { this._timelineCurrent.destroy(); }
        catch (err) {
          if (typeof this._reportNonFatal === 'function') {
            this._reportNonFatal('workspace-remove', err);
          }
        }
        this._timelineCurrent = null;
        const host = document.getElementById('timeline-root');
        if (host) host.innerHTML = '';
        document.body.classList.remove('has-timeline');
      }
      if (typeof this._clearFile === 'function') this._clearFile({ keepCase: true });
    }
    LoupeCase.remove(this.case, id);
    this._renderCaseBar();
  },

  _switchCaseSource(id) {
    if (typeof LoupeCase === 'undefined' || !this.case) return;
    const src = LoupeCase.get(this.case, id);
    if (!src) return;
    const same = id === this.case.activeId;
    if (same && !this._workspaceViewClosed) return;
    if (!this._workspaceViewClosed) this._stashActiveCaseSource();
    this._workspaceViewClosed = false;
    LoupeCase.activate(this.case, id);
    if (src.view && src.view.kind === 'timeline' && (src.file || (src.view.files && src.view.files[0]))) {
      const files = (src.view.files && src.view.files.length) ? src.view.files : [src.file];
      this._caseRetainId = src.id;
      this._caseTimelineReplay = files.slice(1);
      if (typeof this._resetNavStack === 'function') this._resetNavStack();
      this._loadFile(files[0]);
      return;
    }
    if (src.view && src.view.kind === 'analyser' && src.view.frame
        && typeof this._restoreNavFrame === 'function') {
      this._navStack = src.view.navStack || [];
      const frame = src.view.frame;
      src.view = null;
      this._restoreNavFrame(frame);
      const closeBtn = document.getElementById('btn-close');
      if (closeBtn) closeBtn.classList.remove('hidden');
      this._renderCaseBar();
      return;
    }
    if (src.file) {
      this._caseRetainId = src.id;
      if (typeof this._resetNavStack === 'function') this._resetNavStack();
      this._loadFile(src.file);
    }
  },

  async _replayCaseTimelineMerges(view) {
    const extra = this._caseTimelineReplay;
    if (!extra || !extra.length || this._caseTimelineReplaying || !view) return;
    this._caseTimelineReplay = null;
    this._caseTimelineReplaying = true;
    try {
      for (let i = 0; i < extra.length; i++) {
        if (this._workspaceViewClosed || !this._timelineCurrent) return;
        if (!extra[i] || typeof this._timelineAddFile !== 'function') continue;
        try { await this._timelineAddFile(extra[i]); }
        catch (err) {
          if (typeof this._reportNonFatal === 'function') {
            this._reportNonFatal('workspace-timeline-replay', err);
          }
        }
      }
    } finally {
      this._caseTimelineReplaying = false;
    }
  },

  _renderCaseBar() {
    const wrap = document.getElementById('case-switcher');
    const btn = document.getElementById('btn-case');
    const menu = document.getElementById('case-switcher-menu');
    const label = document.getElementById('case-switcher-label');
    if (!wrap || !btn || !menu) return;
    if (!btn.dataset.bound) {
      btn.dataset.bound = '1';
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        this._toggleCaseSwitcher();
      });
    }
    if (!menu.dataset.keys) {
      menu.dataset.keys = '1';
      menu.addEventListener('keydown', (ev) => this._onCaseSwitcherKey(ev));
    }
    const sources = (this.case && this.case.sources) || [];
    if (!sources.length) {
      wrap.classList.add('hidden');
      this._closeCaseSwitcher();
      menu.replaceChildren();
      return;
    }
    wrap.classList.remove('hidden');
    const shown = !this._workspaceViewClosed;
    const active = shown ? this.case.activeId : null;
    if (label) {
      label.textContent = 'Workspace';
      btn.title = sources.length === 1
        ? '1 file in the workspace'
        : (sources.length + ' files in the workspace');
    }
    menu.replaceChildren();
    for (let i = 0; i < sources.length; i++) {
      const src = sources[i];
      const face = this._caseTileFace(src);
      const on = src.id === active;
      const tile = document.createElement('div');
      tile.className = 'case-tile case-tone-' + face.tone + (on ? ' is-active' : '');
      const open = document.createElement('button');
      open.type = 'button';
      open.className = 'case-tile-open';
      open.setAttribute('role', 'menuitemradio');
      open.setAttribute('aria-checked', on ? 'true' : 'false');
      const mark = document.createElement('span');
      mark.className = 'case-tile-mark';
      mark.textContent = face.icon;
      mark.setAttribute('aria-hidden', 'true');
      const text = document.createElement('span');
      text.className = 'case-tile-text';
      const name = document.createElement('span');
      name.className = 'case-tile-name';
      name.textContent = src.name || 'Untitled';
      const meta = document.createElement('span');
      meta.className = 'case-tile-meta';
      meta.textContent = face.label;
      text.appendChild(name);
      text.appendChild(meta);
      open.appendChild(mark);
      open.appendChild(text);
      open.addEventListener('click', () => {
        this._closeCaseSwitcher();
        this._switchCaseSource(src.id);
      });
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'case-tile-remove';
      remove.textContent = '\u2715';
      remove.title = 'Remove from workspace';
      remove.setAttribute('aria-label', 'Remove ' + (src.name || 'file') + ' from workspace');
      remove.addEventListener('click', (e) => {
        e.stopPropagation();
        this._removeWorkspaceFile(src.id);
      });
      tile.appendChild(open);
      tile.appendChild(remove);
      menu.appendChild(tile);
    }
    const clear = document.createElement('button');
    clear.type = 'button';
    clear.className = 'case-workspace-clear';
    clear.textContent = 'Clear workspace';
    clear.addEventListener('click', () => this._clearWorkspace());
    menu.appendChild(clear);
  },

  _caseTileFace(src) {
    const name = (src && src.name) || '';
    const ext = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
    if (src && src.kind === 'timeline') {
      return {
        icon: '📈',
        label: ext ? ('Timeline · ' + ext.toUpperCase()) : 'Timeline',
        tone: 'timeline',
      };
    }
    const groups = [
      { tone: 'script', label: 'Script', icon: '📜', exts: ['ps1', 'bat', 'cmd', 'vbs', 'js', 'sh', 'py', 'php', 'hta', 'wsf'] },
      { tone: 'pdf', label: 'PDF', icon: '📕', exts: ['pdf'] },
      { tone: 'email', label: 'Email', icon: '✉️', exts: ['eml', 'msg'] },
      { tone: 'sheet', label: 'Spreadsheet', icon: '📊', exts: ['xls', 'xlsx', 'xlsm', 'ods', 'csv', 'tsv'] },
      { tone: 'slides', label: 'Slides', icon: '📽️', exts: ['ppt', 'pptx', 'pptm', 'odp'] },
      { tone: 'doc', label: 'Document', icon: '📄', exts: ['doc', 'docx', 'docm', 'odt', 'rtf'] },
      { tone: 'archive', label: 'Archive', icon: '📦', exts: ['zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'cab', 'iso', 'img'] },
      { tone: 'image', label: 'Image', icon: '🖼️', exts: ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'svg', 'webp', 'ico', 'tif', 'tiff'] },
      { tone: 'web', label: 'Web', icon: '🌐', exts: ['html', 'htm', 'xml', 'json', 'mht'] },
      { tone: 'text', label: 'Text', icon: '📝', exts: ['txt', 'log', 'md'] },
      { tone: 'cert', label: 'Certificate', icon: '🔐', exts: ['pem', 'crt', 'cer', 'p12', 'pfx', 'key'] },
      { tone: 'binary', label: 'Program', icon: '⚙️', exts: ['exe', 'dll', 'msi', 'sys', 'scr'] },
      { tone: 'pcap', label: 'Packet capture', icon: '📡', exts: ['pcap', 'pcapng', 'cap'] },
      { tone: 'log', label: 'Event log', icon: '🗂️', exts: ['evtx'] },
    ];
    for (let i = 0; i < groups.length; i++) {
      if (groups[i].exts.indexOf(ext) >= 0) return groups[i];
    }
    return { icon: '📄', label: ext ? ext.toUpperCase() : 'File', tone: 'file' };
  },

  _toggleCaseSwitcher() {
    const menu = document.getElementById('case-switcher-menu');
    const btn = document.getElementById('btn-case');
    if (!menu || !btn) return;
    if (!menu.classList.contains('hidden')) {
      this._closeCaseSwitcher();
      return;
    }
    menu.classList.remove('hidden');
    btn.setAttribute('aria-expanded', 'true');
    const off = (ev) => {
      if (ev.type === 'keydown' && ev.key !== 'Escape') return;
      if (ev.type === 'mousedown'
          && (menu.contains(ev.target) || btn.contains(ev.target))) return;
      this._closeCaseSwitcher();
    };
    const gen = (this._caseSwitcherGen = (this._caseSwitcherGen || 0) + 1);
    this._caseSwitcherDismiss = off;
    setTimeout(() => {
      if (this._caseSwitcherGen !== gen) return;
      document.addEventListener('mousedown', off, true);
      document.addEventListener('keydown', off, true);
      const active = menu.querySelector('.case-tile.is-active .case-tile-open')
        || menu.querySelector('.case-tile-open');
      if (active) active.focus();
    }, 0);
  },

  _onCaseSwitcherKey(ev) {
    const menu = document.getElementById('case-switcher-menu');
    if (!menu || menu.classList.contains('hidden')) return;
    const items = menu.querySelectorAll('.case-tile-open, .case-workspace-clear');
    if (!items.length) return;
    let i = -1;
    for (let n = 0; n < items.length; n++) {
      if (items[n] === document.activeElement) { i = n; break; }
    }
    let next = -1;
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowRight') next = (i + 1) % items.length;
    else if (ev.key === 'ArrowUp' || ev.key === 'ArrowLeft') next = (i - 1 + items.length) % items.length;
    else if (ev.key === 'Home') next = 0;
    else if (ev.key === 'End') next = items.length - 1;
    else return;
    ev.preventDefault();
    ev.stopPropagation();
    items[next].focus();
  },

  _closeCaseSwitcher() {
    const menu = document.getElementById('case-switcher-menu');
    const btn = document.getElementById('btn-case');
    if (menu) menu.classList.add('hidden');
    if (btn) btn.setAttribute('aria-expanded', 'false');
    this._caseSwitcherGen = (this._caseSwitcherGen || 0) + 1;
    if (this._caseSwitcherDismiss) {
      document.removeEventListener('mousedown', this._caseSwitcherDismiss, true);
      document.removeEventListener('keydown', this._caseSwitcherDismiss, true);
      this._caseSwitcherDismiss = null;
    }
  },
});
