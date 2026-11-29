'use strict';
// App mixin — record the open investigation and switch between its files.
// The data shape lives in src/case.js. This file only touches the DOM.

extendApp({

  _noteCaseLoad(file) {
    if (typeof LoupeCase === 'undefined' || !this.case || !file) return null;
    const drill = Array.isArray(this._navStack) && this._navStack.length > 0
      && !this._caseAddNext;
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
      src = LoupeCase.replaceRoot(this.case, {
        name: file.name,
        size: file.size,
        file,
      });
    }
    if (src && !drill && !retaining) src.file = file;
    this._renderCaseBar();
    return src;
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
      this._noteTimelineCaseFindings(this._timelineCurrent);
      src.kind = 'timeline';
      src.view = { kind: 'timeline' };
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

  // Keep the open file and let the next `_loadFile` append instead of
  // replacing. No-op when nothing is open.
  _prepareCaseAdd() {
    if (!this._caseHasOpenFile()) return false;
    if (typeof this._stashActiveCaseSource === 'function') this._stashActiveCaseSource();
    this._caseAddNext = true;
    return true;
  },

  // Dropped files join the open investigation one at a time. A log
  // dropped onto an open timeline still merges into that timeline.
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
        catch (_) { /* toast already shown */ }
        continue;
      }
      this._prepareCaseAdd();
      if (typeof this._resetNavStack === 'function') this._resetNavStack();
      await this._loadFile(file);
      if (this._timelineLoadInFlight) {
        try { await this._timelineLoadInFlight; } catch (_) { /* toasted */ }
      }
    }
    if (typeof this._renderCaseBar === 'function') this._renderCaseBar();
  },

  _beginCaseAdd() {
    this._pendingCaseAdd = true;
    const fi = document.getElementById('file-input');
    if (fi) fi.click();
    const clear = () => {
      if (this._pendingCaseAdd) this._pendingCaseAdd = false;
    };
    if (fi) fi.addEventListener('cancel', clear, { once: true });
    window.addEventListener('focus', () => {
      setTimeout(() => {
        const input = document.getElementById('file-input');
        if (this._pendingCaseAdd && input && (!input.files || !input.files.length)) {
          this._pendingCaseAdd = false;
        }
      }, 500);
    }, { once: true });
  },

  _switchCaseSource(id) {
    if (typeof LoupeCase === 'undefined' || !this.case) return;
    if (id === this.case.activeId) return;
    const src = LoupeCase.get(this.case, id);
    if (!src) return;
    this._stashActiveCaseSource();
    LoupeCase.activate(this.case, id);
    if (src.view && src.view.kind === 'timeline' && src.file) {
      this._caseRetainId = src.id;
      if (typeof this._resetNavStack === 'function') this._resetNavStack();
      this._loadFile(src.file);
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

  _noteTimelineCaseFindings(view) {
    if (!this.case || typeof LoupeCase === 'undefined' || !view) return;
    const src = LoupeCase.active(this.case);
    if (!src) return;
    const bag = this._timelineIndicatorBag(view);
    if (!bag) return;
    src.findings = bag;
    src.kind = 'timeline';
  },

  _timelineIndicatorBag(view) {
    const values = [];
    const pushRefs = (findings) => {
      const refs = findings && findings.externalRefs;
      if (!Array.isArray(refs)) return;
      for (let i = 0; i < refs.length; i++) {
        const row = refs[i];
        if (!row) continue;
        if (typeof IOC !== 'undefined'
            && (row.type === IOC.PATTERN || row.type === IOC.INFO || row.type === IOC.YARA)) {
          continue;
        }
        const v = row.url || row.value;
        if (v) values.push(v);
      }
    };
    pushRefs(view._evtxFindings);
    pushRefs(view._pcapFindings);
    if (view._evtxFindingsBySource && typeof view._evtxFindingsBySource.forEach === 'function') {
      view._evtxFindingsBySource.forEach(pushRefs);
    }
    const store = view.store;
    const cols = view.columns;
    if (store && cols && typeof store.getCell === 'function') {
      const idxs = [];
      for (let c = 0; c < cols.length; c++) {
        const name = String(cols[c] || '').toLowerCase();
        if (/ip|host|url|domain|email|addr/.test(name)) idxs.push(c);
      }
      const rows = Math.min(store.rowCount || 0, 4000);
      let added = 0;
      for (let r = 0; r < rows && added < 1500; r++) {
        for (let i = 0; i < idxs.length && added < 1500; i++) {
          const cell = store.getCell(r, idxs[i]);
          if (!LoupeCase.worthIndexing(cell)) continue;
          values.push(cell);
          added++;
        }
      }
    }
    return values.length ? LoupeCase.bag(values) : null;
  },

  _applyCaseTimelinePivot(view) {
    const pend = this._pendingCasePivot;
    if (!pend || !this.case || this.case.activeId !== pend.sourceId) return;
    this._pendingCasePivot = null;
    if (view && typeof view._pivotAnyContainsToggle === 'function' && pend.value) {
      view._pivotAnyContainsToggle([pend.value]);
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
    const sources = (this.case && this.case.sources) || [];
    if (sources.length < 2) {
      wrap.classList.add('hidden');
      this._closeCaseSwitcher();
      menu.replaceChildren();
      return;
    }
    wrap.classList.remove('hidden');
    const active = this.case.activeId;
    const current = sources.find(s => s.id === active);
    if (label) {
      const name = (current && current.name) || 'Files';
      label.textContent = sources.length + ' files';
      btn.title = 'Showing ' + name + '. Switch open file.';
    }
    menu.replaceChildren();
    for (let i = 0; i < sources.length; i++) {
      const src = sources[i];
      const face = this._caseTileFace(src);
      const tile = document.createElement('button');
      tile.type = 'button';
      tile.className = 'case-tile case-tone-' + face.tone + (src.id === active ? ' is-active' : '');
      tile.setAttribute('role', 'menuitemradio');
      tile.setAttribute('aria-checked', src.id === active ? 'true' : 'false');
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
      tile.appendChild(mark);
      tile.appendChild(text);
      tile.addEventListener('click', () => {
        this._closeCaseSwitcher();
        this._switchCaseSource(src.id);
      });
      menu.appendChild(tile);
    }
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
    this._caseSwitcherDismiss = off;
    setTimeout(() => {
      document.addEventListener('mousedown', off, true);
      document.addEventListener('keydown', off, true);
    }, 0);
  },

  _closeCaseSwitcher() {
    const menu = document.getElementById('case-switcher-menu');
    const btn = document.getElementById('btn-case');
    if (menu) menu.classList.add('hidden');
    if (btn) btn.setAttribute('aria-expanded', 'false');
    if (this._caseSwitcherDismiss) {
      document.removeEventListener('mousedown', this._caseSwitcherDismiss, true);
      document.removeEventListener('keydown', this._caseSwitcherDismiss, true);
      this._caseSwitcherDismiss = null;
    }
  },
});
