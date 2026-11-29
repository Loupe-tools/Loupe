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
    const bar = document.getElementById('case-bar');
    if (!bar) return;
    const sources = (this.case && this.case.sources) || [];
    if (sources.length < 2) {
      bar.classList.add('hidden');
      bar.replaceChildren();
      return;
    }
    bar.classList.remove('hidden');
    bar.replaceChildren();
    const active = this.case.activeId;
    for (let i = 0; i < sources.length; i++) {
      const src = sources[i];
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'case-chip' + (src.id === active ? ' is-active' : '');
      btn.textContent = src.name || 'Untitled';
      btn.title = src.kind === 'timeline'
        ? 'Show this timeline'
        : 'Show this file';
      btn.addEventListener('click', () => this._switchCaseSource(src.id));
      bar.appendChild(btn);
    }
  },
});
