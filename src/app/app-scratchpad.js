'use strict';
// ════════════════════════════════════════════════════════════════════════════
// app-scratchpad.js — the scratchpad: work a script by hand.
//
// A piece of text or bytes, and steps applied to it in order (a recipe:
// src/scratch-recipe.js over the operations of src/scratch-ops.js). Every
// step shows its output; its parameters change in place and the chain
// re-runs from that step. The analyst can edit any step's output by hand
// (kept as an edit on that step, which later steps run on and which can
// be undone), and can select part of an output and decode just that part
// in place (a new step that works on the selection). "Auto" runs Loupe's
// own decoders on the current output and lays the layers they find down
// as ordinary steps. The indicators in the current output are listed
// beside it.
//
// Where it lives
// --------------
// A scratchpad is a workspace entry of its own kind ('scratchpad', with
// the session on `entry.scratch`), shown in `#scratch-root` beside the
// viewer while `body.has-scratchpad` hides the viewer and the sidebar, as
// a Timeline is. It is opened from the Open menu (empty), and sent text
// from the "Scratchpad" chip next to "Decode selection", the viewer
// toolbar's Scratchpad button (the whole file), a Deobfuscation card (its
// decoded layer), the stitched-script card and a macro module.
//
// "Open in analyser" on a step loads its output as a file in the
// analyser, as a drill-down: the scratchpad goes on the nav stack as a
// frame (`state.scratch`) and its breadcrumb leads back to it with the
// chain as it was (`_scratchRestoreFrame`). The file is detected by its
// bytes, so a decoded PE opens as a PE.
//
// What is kept
// ------------
// The text and the recipe live in memory with the workspace entry, and
// go when it is removed or the page is closed. Nothing is written to
// storage. Static only: the operations transform text and bytes; nothing
// here runs the script.
//
// Work off the page's thread: Auto and "decode every span in place" run
// the decoders in the encoded worker on the scratchpad's own channel
// (`WorkerManager.runEncoded(…, 'scratch')`), with the detector in this
// thread as the fallback. The rest of the chain runs here, after a pause
// in typing, step by step, handing the event loop back between steps; a
// newer run cancels an older one.
// ════════════════════════════════════════════════════════════════════════════

const ScratchUI = Object.freeze({
  // Typing pauses before the chain re-runs.
  INPUT_DEBOUNCE_MS: 350,
  EDIT_DEBOUNCE_MS: 500,
  PARAM_DEBOUNCE_MS: 250,
  // Outputs up to this many characters are editable text areas; longer
  // ones show their first PREVIEW_CHARS read-only. A key press in a text
  // area holding one long line costs about 25 ms at 256 KB, 100 ms at
  // 1 MB and 700 ms at 5 MB in Chromium, whatever the scratchpad does.
  EDIT_MAX_CHARS: 1024 * 1024,
  PREVIEW_CHARS: 256 * 1024,
  // Bytes shown as a hex dump.
  HEX_BYTES: 4096,
  // Text the indicator list reads.
  IOC_CHARS: 1024 * 1024,
});

extendApp({

  // ── Opening ───────────────────────────────────────────────────────────

  // A new scratchpad, shown, as an entry of its own. `input` is a value
  // (ScratchOps.text / bytes) or null; `from` names where it came from:
  // { name, what } ('selection of x.ps1', 'x.ps1').
  _scratchOpen(input, from) {
    const ws = this.workspace;
    const origin = LoupeWorkspace.active(ws);
    const session = this._scratchSession(input, from, origin && !this._workspaceViewClosed ? origin.id : null);
    this._stashShownEntry();
    this._timelineReplay = null;
    this._resetNavStack();
    const { entry, evicted } = LoupeWorkspace.add(ws, { name: session.title, kind: 'scratchpad' });
    entry.scratch = session;
    this._workspaceViewClosed = false;
    if (evicted) this._toast('Workspace is full — removed ' + evicted.name, 'info');
    this._scratchEnter(session);
    this._renderWorkspaceBar();
    const ta = session.els && session.els.inputText;
    if (ta && !input) ta.focus();
    return session;
  },

  _scratchSession(input, from, originId) {
    this._scratchSeq = (this._scratchSeq || 0) + 1;
    const f = from || {};
    const title = f.name ? 'Scratchpad · ' + f.name : (this._scratchSeq > 1 ? 'Scratchpad ' + this._scratchSeq : 'Scratchpad');
    return {
      id: this._scratchSeq,
      title,
      from: f,
      originId,
      recipe: ScratchRecipe.create(input || ScratchOps.text('')),
      results: [],
      current: -1,
      root: null,
      els: null,
      cards: new Map(),
      token: 0,
      timer: 0,
      runP: null,
      // What was on screen when it was last taken off: see _scratchKeepView.
      view: null,
      // The element inside the scratchpad that last had focus.
      lastFocus: null,
      // A new step whose card is scrolled into view once its first
      // result is painted (its id), or 0.
      reveal: 0,
    };
  },

  // Put `session` on screen in place of whatever the analyser showed.
  _scratchEnter(session) {
    this._loadToken = (this._loadToken || 0) + 1;
    this._timelineLoadGen = (this._timelineLoadGen || 0) + 1;
    if (this._timelineCurrent) this._teardownTimelineView();
    this.findings = RenderRoute._emptyFindings();
    this.fileHashes = null;
    this._yaraResults = null;
    this._fileMeta = { name: session.title, crumbIcon: 'scratchpad' };
    this._setRenderResult(null);
    const pc = document.getElementById('page-container');
    if (pc) pc.replaceChildren();
    const dz = document.getElementById('drop-zone');
    if (dz) { dz.className = 'has-document'; dz.innerHTML = ''; }
    this._scratchShow(session);
    this._renderBreadcrumbs();
  },

  _scratchShow(session) {
    if (this._scratchCurrent) this._scratchHide();
    if (!session.root) this._scratchBuild(session);
    const host = document.getElementById('scratch-root');
    if (!host) return;
    host.replaceChildren(session.root);
    this._scratchCurrent = session;
    if (this.sidebarOpen) {
      try { this._toggleSidebar(); } catch (err) { this._reportNonFatal('scratchpad-sidebar', err); }
    }
    const btnClose = document.getElementById('btn-close');
    if (btnClose) btnClose.classList.remove('hidden');
    const vt = document.getElementById('viewer-toolbar');
    if (vt) vt.classList.add('hidden');
    document.body.classList.add('has-scratchpad');
    if (!session.results.length && session.recipe.steps.length) this._scratchRun(session, 0);
    else this._scratchSide(session);
    this._scratchPutView(session);
  },

  // Take the scratchpad off screen; its session (and view) stay with it.
  _scratchHide() {
    const s = this._scratchCurrent;
    if (!s) return;
    this._scratchClosePicker(true);
    this._scratchKeepView(s);
    this._scratchCurrent = null;
    const host = document.getElementById('scratch-root');
    if (host) host.replaceChildren();
    document.body.classList.remove('has-scratchpad');
  },

  // What the analyst had on screen, kept on the session while the
  // scratchpad is off screen (its root is detached, which loses every
  // scroll offset and the focus): the scroll of each box that scrolls,
  // the element that had focus (or last had it, when focus has already
  // gone to what took the scratchpad off screen) and its selection.
  _scratchKeepView(s) {
    if (!s.root) return;
    const inside = (el) => !!el && el !== s.root && s.root.contains(el);
    const a = document.activeElement;
    const focus = inside(a) ? a : inside(s.lastFocus) ? s.lastFocus : null;
    s.view = { scrolls: this._scratchScrolls(s.root), focus, sel: this._scratchSelOf(focus) };
    s.reveal = 0;
  },

  // Put back what _scratchKeepView kept, once the root is on screen. With
  // nothing kept, focus goes to the current card.
  _scratchPutView(s) {
    const v = s.view;
    s.view = null;
    if (v) this._scratchPutScrolls(s.root, v.scrolls);
    const kept = v && v.focus && s.root.contains(v.focus) ? v.focus : null;
    const el = kept || this._scratchCardEl(s, s.current);
    if (!el) return;
    el.focus({ preventScroll: true });
    if (kept && v.sel) kept.setSelectionRange(v.sel[0], v.sel[1], v.sel[2]);
  },

  // The boxes inside `root` that are scrolled: [element, top, left].
  _scratchScrolls(root) {
    const out = [];
    for (const el of root.querySelectorAll('.sp-main, .sp-side, .sp-text, .sp-preview, .sp-hex, .sp-cands')) {
      if (el.scrollTop || el.scrollLeft) out.push([el, el.scrollTop, el.scrollLeft]);
    }
    return out;
  },

  _scratchPutScrolls(root, scrolls) {
    for (const [el, top, left] of scrolls) {
      if (!root.contains(el)) continue;
      el.scrollTop = top;
      el.scrollLeft = left;
    }
  },

  // The selection of a text field, or null.
  _scratchSelOf(el) {
    if (!el || !(el.tagName === 'TEXTAREA' || (el.tagName === 'INPUT' && el.type === 'text'))) return null;
    return [el.selectionStart, el.selectionEnd, el.selectionDirection];
  },

  // The shown workspace entry is a scratchpad: show it.
  _scratchSwitchTo(entry) {
    if (!entry.scratch) entry.scratch = this._scratchSession(null, null, null);
    this._resetNavStack();
    this._scratchEnter(entry.scratch);
    this._renderWorkspaceBar();
  },

  // ── Sending text in ───────────────────────────────────────────────────

  _scratchFromSelection() {
    const sel = window.getSelection && window.getSelection();
    const txt = sel ? sel.toString() : '';
    if (!txt) return;
    const name = (this._fileMeta && this._fileMeta.name) || '';
    this._scratchOpen(ScratchOps.text(lfNormalize(txt)), { name: name ? 'selection of ' + name : 'selection', what: 'selection' });
  },

  // The shown file, whole: its bytes.
  _scratchFromFile() {
    const cr = this.currentResult;
    const name = (this._fileMeta && this._fileMeta.name) || 'file';
    if (!cr || !cr.buffer) { this._toast('No file loaded', 'error'); return; }
    this._scratchOpen(ScratchOps.bytes(new Uint8Array(cr.buffer.slice(0))), { name, what: 'file' });
  },

  // Bytes or text from the sidebar (a decoded layer, a macro module).
  _scratchFromData(data, name, what) {
    const v = typeof data === 'string' ? ScratchOps.text(data) : ScratchOps.bytes(Uint8Array.from(data));
    this._scratchOpen(v, { name, what: what || 'data' });
  },

  // A paste on the page while the scratchpad is shown fills an empty input.
  _scratchPaste(dt) {
    const s = this._scratchCurrent;
    if (!s || !dt) return;
    const text = dt.getData('text/plain');
    if (!text) { this._toast('Only text can be pasted into the scratchpad', 'info'); return; }
    if (ScratchOps.sizeOf(s.recipe.input)) { this._toast('Click into the input to paste there', 'info'); return; }
    this._scratchSetInput(s, ScratchOps.text(lfNormalize(text)));
  },

  _scratchSetInput(s, value) {
    s.recipe.input = value;
    this._scratchFillInput(s);
    this._scratchRun(s, 0);
  },

  // ── Running ───────────────────────────────────────────────────────────

  // A timer the test API's idle wait knows about.
  _scratchLater(fn, ms) {
    if (!this._scratchTimers) this._scratchTimers = new Set();
    const id = setTimeout(() => { this._scratchTimers.delete(id); fn(); }, ms);
    this._scratchTimers.add(id);
    return id;
  },
  _scratchCancelLater(id) {
    if (!id) return;
    clearTimeout(id);
    if (this._scratchTimers) this._scratchTimers.delete(id);
  },

  // Re-run the chain after `delay` ms (the newest call wins).
  _scratchRun(s, delay) {
    this._scratchCancelLater(s.timer);
    s.timer = 0;
    s.token++;
    const token = s.token;
    const go = () => {
      s.timer = 0;
      if (s.token !== token) return;
      const p = this._scratchRunNow(s, token);
      s.runP = p;
      this._scratchRunP = p;
      p.then(() => {
        if (s.runP === p) s.runP = null;
        if (this._scratchRunP === p) this._scratchRunP = null;
      });
    };
    if (delay > 0) s.timer = this._scratchLater(go, delay);
    else go();
  },

  async _scratchRunNow(s, token) {
    s.busy = true;
    this._scratchStatus(s);
    let results = null;
    try {
      results = await ScratchRecipe.run(s.recipe, s.results, {
        ctx: { scan: (text) => this._scratchScan(text) },
        isCancelled: () => s.token !== token,
        yieldMs: 30,
        onStep: (i, res) => {
          if (s.token !== token) return;
          s.results[i] = res;
          this._scratchPaintResult(s, i);
        },
      });
    } catch (err) {
      this._reportNonFatal('scratchpad-run', err);
    }
    if (s.token !== token) return;
    s.busy = false;
    if (results) {
      s.results = results;
      s.recipe.steps.forEach((_, i) => this._scratchPaintResult(s, i));
    }
    this._scratchStatus(s);
    this._scratchSide(s);
  },

  // Loupe's decoder pass for Auto and "decode every span in place": the
  // encoded worker, or this thread when workers are not available.
  async _scratchScan(text) {
    const bytes = new TextEncoder().encode(text);
    const opts = { fileType: 'plaintext', formatTag: 'plaintext', aggressive: true };
    try {
      const out = await WorkerManager.runEncoded(bytes.buffer.slice(0), text, opts, 'scratch');
      return out.findings || [];
    } catch (err) {
      if (err && err.message === 'superseded') throw err;
      // Stopped at its deadline: not run again on this thread, which
      // would freeze on it.
      if (err && err._watchdogTimeout) { this._reportNonFatal('scratchpad-decoders', err); return []; }
      if (err && err.message !== 'workers-unavailable') this._reportNonFatal('scratchpad-worker', err, { silent: true });
      const det = new EncodedContentDetector({ aggressive: true });
      return det.scan(text, bytes, { fileType: 'plaintext' });
    }
  },

  // ── Steps ─────────────────────────────────────────────────────────────

  // Add a step after the current one (or at `opts.index`), make it
  // current and run from it.
  _scratchAddStep(s, op, params, opts) {
    const o = opts || {};
    const at = o.index != null ? o.index : s.current + 1;
    let st;
    try {
      st = ScratchRecipe.addStep(s.recipe, op, params || {}, at, { scope: o.scope || null });
    } catch (err) {
      this._toast(err.message, 'error');
      return null;
    }
    s.results.splice(at, 0, undefined);
    s.current = at;
    // Scrolled into view when its first result is painted, which gives
    // the card its height.
    s.reveal = st.id;
    this._scratchRenderSteps(s);
    this._scratchRun(s, 0);
    const card = s.cards.get(st.id);
    if (card && !o.keepFocus) {
      const first = card.params.querySelector('input:not([type=checkbox]), select');
      if (first && o.focusParams) first.focus({ preventScroll: true });
      else card.el.focus({ preventScroll: true });
    }
    return st;
  },

  // Remove a step. The card that takes its place (the next, else the
  // previous, else the input) becomes current and, if focus went with
  // the removed card, gets it; the column does not scroll.
  _scratchRemoveStep(s, id) {
    const i = ScratchRecipe.removeStep(s.recipe, id);
    if (i < 0) return;
    s.results.splice(i, 1);
    if (s.reveal === id) s.reveal = 0;
    s.current = Math.min(i, s.recipe.steps.length - 1);
    this._scratchRenderSteps(s);
    this._scratchRun(s, 0);
    const a = document.activeElement;
    if (s.root.isConnected && (!a || a === document.body)) {
      const el = this._scratchCardEl(s, s.current);
      if (el) el.focus({ preventScroll: true });
    }
  },

  _scratchMoveStep(s, id, delta) {
    const i = ScratchRecipe.indexOf(s.recipe, id);
    const j = ScratchRecipe.moveStep(s.recipe, id, delta);
    if (j < 0 || j === i) return;
    const [r] = s.results.splice(i, 1);
    s.results.splice(j, 0, r);
    s.current = j;
    this._scratchRenderSteps(s);
    this._scratchRun(s, 0);
    // The moved card keeps focus (its neighbour is the node that moved).
    const card = s.cards.get(id);
    if (!card) return;
    if (!card.el.contains(document.activeElement)) card.el.focus({ preventScroll: true });
    this._scratchInView(s, card.el);
  },

  // The card of step `index` (-1: the input card), or null.
  _scratchCardEl(s, index) {
    if (!s.els) return null;
    if (index < 0) return s.els.inputCard;
    const st = s.recipe.steps[index];
    const card = st && s.cards.get(st.id);
    return card ? card.el : null;
  },

  // Where step `st` is in the recipe now (-1 for the input, `st` null).
  _scratchIndex(s, st) {
    return st ? ScratchRecipe.indexOf(s.recipe, st.id) : -1;
  },

  // Scroll the column so that `el` is in it: all of it when it fits, its
  // top when it does not. Nothing moves when it is already in view.
  _scratchInView(s, el) {
    const main = s.els && s.els.main;
    if (!main || !el.isConnected) return;
    const m = main.getBoundingClientRect();
    const r = el.getBoundingClientRect();
    const room = main.clientHeight;
    if (r.height <= room) {
      const pad = Math.min(10, (room - r.height) / 2);
      if (r.top < m.top) main.scrollTop -= m.top - r.top + pad;
      else if (r.bottom > m.top + room) main.scrollTop += r.bottom - (m.top + room) + pad;
    } else if (r.top !== m.top) main.scrollTop += r.top - m.top;
  },

  _scratchSelect(s, index) {
    const n = s.recipe.steps.length;
    const i = Math.max(-1, Math.min(n - 1, index));
    if (s.current === i) return;
    s.current = i;
    for (const [id, card] of s.cards) {
      card.el.classList.toggle('is-current', ScratchRecipe.indexOf(s.recipe, id) === i);
    }
    s.els.inputCard.classList.toggle('is-current', i === -1);
    this._scratchSide(s);
  },

  async _scratchAuto(s) {
    const from = s.current;
    const value = ScratchRecipe.valueAt(s.recipe, s.results, from);
    if (!value) { this._toast('This step has no output to decode', 'error'); return; }
    if (s.autoBusy) return;
    s.autoBusy = true;
    this._scratchStatus(s, 'Auto: running Loupe\'s decoders…');
    const p = (async () => {
      let res;
      try {
        res = await ScratchRecipe.auto(value, { scan: (text) => this._scratchScan(text) });
      } catch (err) {
        this._reportNonFatal('scratchpad-auto', err, { silent: true });
        res = { steps: [], message: 'Auto failed: ' + ((err && err.message) || err) };
      }
      s.autoBusy = false;
      if (!res.steps.length) {
        this._scratchStatus(s, res.message);
        this._toast(res.message, 'info');
        return;
      }
      let at = from + 1;
      for (const st of res.steps) {
        try { ScratchRecipe.addStep(s.recipe, st.op, st.params, at, { scope: st.scope || null }); }
        catch (err) { this._toast(err.message, 'error'); break; }
        s.results.splice(at, 0, undefined);
        at++;
      }
      s.current = at - 1;
      const last = s.recipe.steps[s.current];
      if (last) s.reveal = last.id;
      this._scratchRenderSteps(s);
      this._scratchRun(s, 0);
      this._scratchStatus(s, 'Auto: ' + res.message);
    })();
    this._scratchRunP = p;
    p.then(() => { if (this._scratchRunP === p) this._scratchRunP = null; });
    return p;
  },

  // ── Out to the analyser, the clipboard and the disk ────────────────────

  _scratchOutput(s, index) {
    return ScratchRecipe.valueAt(s.recipe, s.results, index);
  },

  _scratchFileName(s, index, value) {
    const ext = ScratchOps.view(value).kind === 'text' ? 'txt' : 'bin';
    return 'scratchpad-' + (index < 0 ? 'input' : 'step' + (index + 1)) + '.' + ext;
  },

  // Open a step's output in the analyser as a drill-down under the
  // scratchpad, which goes on the nav stack whole.
  _scratchOpenOutput(s, index) {
    const value = this._scratchOutput(s, index);
    if (!value) { this._toast('This step has no output yet', 'error'); return; }
    if (this._navStack.length >= PARSER_LIMITS.MAX_DEPTH) {
      this._toast(`Nesting depth limit (${PARSER_LIMITS.MAX_DEPTH}) reached — cannot open further nested files.`, 'error');
      return;
    }
    const bytes = ScratchOps.asBytes(value);
    const name = this._scratchFileName(s, index, value);
    const file = new File([bytes], name, { type: 'application/octet-stream' });
    this._navStack.push({
      findings: this.findings,
      fileHashes: null,
      fileMeta: this._fileMeta,
      currentResult: null,
      yaraResults: null,
      pageNode: null,
      rawText: null,
      parentName: s.title,
      crumbName: s.title,
      crumbIcon: 'scratchpad',
      sectionOpenState: {},
      scratch: s,
    });
    this._scratchHide();
    const vt = document.getElementById('viewer-toolbar');
    if (vt) vt.classList.remove('hidden');
    const pc = document.getElementById('page-container');
    if (pc) pc.replaceChildren();
    const p = this._loadFile(file, null, { drill: true, analyse: true })
      .catch(() => { /* errors already surfaced by _loadFile */ });
    this._openInnerFileInFlight = p;
    p.then(() => { if (this._openInnerFileInFlight === p) this._openInnerFileInFlight = null; });
  },

  // Back to a scratchpad frame pushed by `_scratchOpenOutput`. The nav
  // stack is already cut to the frame's depth.
  _scratchRestoreFrame(state) {
    if (this._timelineCurrent) this._teardownTimelineView();
    if (window.WorkerManager && WorkerManager.cancelYara) WorkerManager.cancelYara();
    this._loadToken = (this._loadToken || 0) + 1;
    this.findings = state.findings;
    this.fileHashes = null;
    this._fileMeta = state.fileMeta;
    this._yaraResults = null;
    this._setRenderResult(null);
    const pc = document.getElementById('page-container');
    if (pc) pc.replaceChildren();
    if (this.sidebarOpen) {
      try { this._toggleSidebar(); } catch (err) { this._reportNonFatal('scratchpad-sidebar', err); }
    }
    this._scratchShow(state.scratch);
    this._renderBreadcrumbs();
    this._renderWorkspaceBar();
  },

  _scratchCopy(s, index) {
    const value = this._scratchOutput(s, index);
    if (!value) return;
    const v = ScratchOps.view(value);
    if (v.kind === 'text') this._copyToClipboard(v.text);
    else this._copyToClipboard(ScratchOps._hexEncode(ScratchOps.asBytes(value), 'spaced'));
  },

  _scratchDownload(s, index) {
    const value = this._scratchOutput(s, index);
    if (!value) return;
    FileDownload.downloadBytes(ScratchOps.asBytes(value), this._scratchFileName(s, index, value));
  },

  // ── The view ──────────────────────────────────────────────────────────

  _scratchEl(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  },

  _scratchBtn(label, title, onClick, opts) {
    const o = opts || {};
    const b = this._scratchEl('button', 'tb-btn sp-btn' + (o.cls ? ' ' + o.cls : ''));
    b.type = 'button';
    if (o.icon) b.appendChild(loupeIcon(o.icon));
    if (label) b.appendChild(this._scratchEl('span', null, label));
    if (title) b.title = title;
    if (o.aria) b.setAttribute('aria-label', o.aria);
    b.addEventListener('click', (e) => { e.stopPropagation(); onClick(e); });
    return b;
  },

  _scratchBuild(s) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const root = E('div', 'scratchpad');
    root.tabIndex = -1;
    root.setAttribute('aria-label', 'Scratchpad');

    // Toolbar.
    const bar = E('div', 'sp-toolbar');
    const title = E('div', 'sp-title');
    title.appendChild(loupeIcon('scratchpad'));
    title.appendChild(E('span', 'sp-title-text', 'Scratchpad'));
    bar.appendChild(title);
    if (s.from && s.from.name) {
      const from = E('span', 'sp-from');
      from.appendChild(E('span', null, 'from '));
      const origin = s.originId != null && LoupeWorkspace.get(this.workspace, s.originId);
      if (origin) {
        const link = E('button', 'sp-from-link', s.from.name);
        link.type = 'button';
        link.title = 'Show ' + origin.name;
        link.addEventListener('click', () => {
          if (LoupeWorkspace.get(this.workspace, s.originId)) this._switchWorkspaceEntry(s.originId);
          else this._toast('That file is no longer in the workspace', 'info');
        });
        from.appendChild(link);
      } else from.appendChild(E('span', 'sp-from-name', s.from.name));
      bar.appendChild(from);
    }
    bar.appendChild(E('div', 'sp-spacer'));
    const addBtn = this._scratchBtn('Add step', 'Add a step after the current one (Alt+N)', (e) => this._scratchPicker(s, e.currentTarget, {}), { icon: 'plus' });
    addBtn.classList.add('sp-add');
    bar.appendChild(addBtn);
    const autoBtn = this._scratchBtn('Auto', 'Run Loupe\'s decoders on the current output and lay what they find down as steps (Alt+A)', () => this._scratchAuto(s), { icon: 'sparkles', cls: 'tb-accent-btn sp-auto' });
    bar.appendChild(autoBtn);
    bar.appendChild(this._scratchBtn(null, 'Keyboard: Alt+N add a step · Alt+A Auto · Alt+D decode the selection · Alt+↑/↓ previous / next step · Alt+Shift+↑/↓ move the step · Alt+O open the output in the analyser · Alt+Backspace remove the step',
      () => this._toast('Alt+N add · Alt+A Auto · Alt+D decode selection · Alt+↑/↓ step · Alt+Shift+↑/↓ move · Alt+O open · Alt+Backspace remove', 'info'),
      { icon: 'keyboard', cls: 'tb-icon-btn', aria: 'Keyboard shortcuts' }));
    root.appendChild(bar);

    const body = E('div', 'sp-body');
    const main = E('div', 'sp-main');
    const side = E('aside', 'sp-side');
    body.appendChild(main);
    body.appendChild(side);
    root.appendChild(body);
    const status = E('div', 'sp-status-line');
    status.setAttribute('role', 'status');
    status.setAttribute('aria-live', 'polite');
    root.appendChild(status);

    // Input card.
    const inputCard = E('section', 'sp-card sp-input-card is-current');
    inputCard.tabIndex = 0;
    const ih = E('header', 'sp-card-head');
    ih.appendChild(E('span', 'sp-num', 'In'));
    ih.appendChild(E('span', 'sp-card-title', 'Input'));
    ih.appendChild(E('span', 'sp-card-sub', s.from && s.from.name ? s.from.name : 'paste or type the text to work on'));
    ih.appendChild(E('span', 'sp-spacer'));
    const fileIn = document.createElement('input');
    fileIn.type = 'file';
    fileIn.hidden = true;
    fileIn.addEventListener('change', async () => {
      const f = fileIn.files && fileIn.files[0];
      fileIn.value = '';
      if (!f) return;
      try {
        const buf = await f.arrayBuffer();
        this._scratchSetInput(s, ScratchOps.bytes(new Uint8Array(buf)));
      } catch (err) { this._reportNonFatal('scratchpad-file', err); }
    });
    ih.appendChild(fileIn);
    ih.appendChild(this._scratchBtn('Load a file', 'Use a file\'s bytes as the input', () => fileIn.click(), { icon: 'upload', cls: 'sp-mini' }));
    inputCard.appendChild(ih);
    const inputOut = E('div', 'sp-out');
    inputCard.appendChild(inputOut);
    const inputBar = E('div', 'sp-out-bar');
    inputCard.appendChild(inputBar);
    inputCard.addEventListener('focusin', () => this._scratchSelect(s, -1));
    inputCard.addEventListener('mousedown', () => this._scratchSelect(s, -1));
    main.appendChild(inputCard);

    const steps = E('div', 'sp-steps');
    main.appendChild(steps);
    const empty = E('div', 'sp-empty');
    empty.appendChild(E('p', null, 'Add a step, press Auto to let Loupe\'s decoders lay down what they find, or pick one of the suggestions on the right. Select part of any output to decode just that part in place; edit any output by hand and the steps after it run on your edit.'));
    main.appendChild(empty);

    s.root = root;
    s.els = { main, side, steps, empty, status, inputCard, inputOut, inputBar, inputText: null };
    this._scratchFillInput(s);
    this._scratchRenderSteps(s);
    root.addEventListener('keydown', (e) => this._scratchKey(s, e));
    root.addEventListener('focusin', (e) => { s.lastFocus = e.target; });
    return root;
  },

  // The input card's editor (or its preview when the input is too large
  // to edit, or bytes).
  _scratchFillInput(s) {
    const els = s.els;
    if (!els) return;
    const value = s.recipe.input;
    const box = this._scratchOutputBox(s, null, value, (text) => {
      s.recipe.input = ScratchOps.text(text);
      if (s.els.inputText) s.els.inputText._shown = text;
      this._scratchRun(s, 0);
      this._scratchInputBar(s);
    });
    els.inputOut.replaceChildren(box.el);
    els.inputText = box.textarea;
    if (box.textarea) box.textarea.placeholder = 'Paste or type a script, a blob, anything…';
    this._scratchInputBar(s);
  },

  _scratchInputBar(s) {
    const bar = s.els.inputBar;
    bar.replaceChildren();
    bar.appendChild(this._scratchEl('span', 'sp-size', this._scratchSize(s.recipe.input)));
    bar.appendChild(this._scratchEl('span', 'sp-spacer'));
    this._scratchOutButtons(s, null, bar);
  },

  _scratchSize(value) {
    if (!value) return '';
    const v = ScratchOps.view(value);
    if (v.kind === 'text') {
      const n = v.text.length;
      const lines = n ? (v.text.match(/\n/g) || []).length + 1 : 0;
      return 'Text · ' + n.toLocaleString() + ' characters · ' + lines.toLocaleString() + ' line' + (lines === 1 ? '' : 's');
    }
    const n = ScratchOps.sizeOf(value);
    return (v.utf16 ? 'Bytes (UTF-16 text?) · ' : 'Bytes · ') + n.toLocaleString() + ' byte' + (n === 1 ? '' : 's');
  },

  // Copy, download, open in the analyser, for step `st`'s output (the
  // input's, `st` null) wherever the step is when the button is pressed.
  _scratchOutButtons(s, st, bar) {
    const at = () => this._scratchIndex(s, st);
    bar.appendChild(this._scratchBtn('Copy', 'Copy this output (bytes as hex)', () => this._scratchCopy(s, at()), { icon: 'clipboard', cls: 'sp-mini' }));
    bar.appendChild(this._scratchBtn('Download', 'Save this output as a file', () => this._scratchDownload(s, at()), { icon: 'download', cls: 'sp-mini' }));
    bar.appendChild(this._scratchBtn('Open in analyser', 'Analyse this output as a file: format by its bytes, indicators, YARA, report (Alt+O). The breadcrumb leads back here.', () => this._scratchOpenOutput(s, at()), { icon: 'scan', cls: 'sp-mini sp-open' }));
  },

  // A value as an editable text area, a read-only preview, or a hex dump:
  // the output of step `st` (the input, `st` null). `onEdit(text)` is
  // called (after a pause in typing) with the new text.
  _scratchOutputBox(s, st, value, onEdit) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const v = ScratchOps.view(value);
    if (v.kind === 'text' && v.text.length <= ScratchUI.EDIT_MAX_CHARS && onEdit) {
      const ta = E('textarea', 'sp-text');
      ta.spellcheck = false;
      ta.autocomplete = 'off';
      ta.wrap = 'soft';
      ta.value = v.text;
      ta._shown = v.text;
      ta.setAttribute('aria-label', st ? 'Output of step ' + (this._scratchIndex(s, st) + 1) : 'Input');
      this._scratchSizeArea(ta, v.text);
      let t = 0;
      ta.addEventListener('input', () => {
        this._scratchCancelLater(t);
        // A pending hand edit holds the chain back.
        s.token++;
        t = this._scratchLater(() => { t = 0; onEdit(ta.value); }, st ? ScratchUI.EDIT_DEBOUNCE_MS : ScratchUI.INPUT_DEBOUNCE_MS);
      });
      ta.addEventListener('blur', () => { if (t) { this._scratchCancelLater(t); t = 0; onEdit(ta.value); } });
      ta.addEventListener('select', () => this._scratchSelBar(s, st, ta));
      ta.addEventListener('keyup', () => this._scratchSelBar(s, st, ta));
      ta.addEventListener('mouseup', () => this._scratchSelBar(s, st, ta));
      const wrap = E('div', 'sp-text-wrap');
      wrap.appendChild(ta);
      return { el: wrap, textarea: ta };
    }
    if (v.kind === 'text') {
      const pre = E('pre', 'sp-preview');
      const n = v.text.length;
      pre.textContent = n > ScratchUI.PREVIEW_CHARS ? v.text.slice(0, ScratchUI.PREVIEW_CHARS) : v.text;
      const wrap = E('div', 'sp-text-wrap');
      wrap.appendChild(pre);
      if (n > ScratchUI.EDIT_MAX_CHARS) {
        wrap.appendChild(E('div', 'sp-cap', 'Too large to edit here (' + n.toLocaleString() + ' characters): the first '
          + ScratchUI.PREVIEW_CHARS.toLocaleString() + ' are shown. Steps, Copy, Download and Open use all of it; take a slice to edit by hand.'));
      }
      return { el: wrap, textarea: null };
    }
    const b = ScratchOps.asBytes(value);
    const pre = E('pre', 'sp-hex');
    pre.textContent = this._scratchHexDump(b, ScratchUI.HEX_BYTES);
    const wrap = E('div', 'sp-text-wrap');
    wrap.appendChild(pre);
    if (b.length > ScratchUI.HEX_BYTES) wrap.appendChild(E('div', 'sp-cap', 'The first ' + ScratchUI.HEX_BYTES.toLocaleString() + ' of ' + b.length.toLocaleString() + ' bytes are shown.'));
    return { el: wrap, textarea: null };
  },

  // Rows of a text area: grows with its text, up to a point.
  _scratchSizeArea(ta, text) {
    let lines = 1;
    for (let i = 0; i < text.length && lines < 12; i++) if (text.charCodeAt(i) === 10) lines++;
    ta.rows = Math.max(3, Math.min(12, lines + (text.length > 120 * lines ? 2 : 0)));
  },

  _scratchHexDump(b, max) {
    const n = Math.min(b.length, max);
    const rows = [];
    for (let o = 0; o < n; o += 16) {
      let hex = '', asc = '';
      for (let i = 0; i < 16; i++) {
        if (o + i < n) {
          const c = b[o + i];
          hex += (c < 16 ? '0' : '') + c.toString(16) + (i === 7 ? '  ' : ' ');
          asc += c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
        } else hex += i === 7 ? '    ' : '   ';
      }
      rows.push(o.toString(16).padStart(8, '0') + '  ' + hex + ' ' + asc);
    }
    return rows.join('\n');
  },

  // Make the step cards match the recipe (after a step is added, removed
  // or moved). A card is built once for its step and kept, the same
  // element, until the step is gone: its scroll, caret, selection, a
  // height set by hand and focus stay with it. Then every card is
  // painted again, which writes the numbers.
  _scratchRenderSteps(s) {
    const els = s.els;
    if (!els) return;
    const steps = s.recipe.steps;
    const ids = new Set(steps.map(st => st.id));
    for (const [id, card] of s.cards) {
      if (ids.has(id)) continue;
      card.el.remove();
      s.cards.delete(id);
    }
    for (const st of steps) {
      if (!s.cards.has(st.id)) s.cards.set(st.id, this._scratchCard(s, st));
    }
    this._scratchPlace(els.steps, steps.map(st => s.cards.get(st.id).el));
    steps.forEach((st, i) => {
      s.cards.get(st.id).el.classList.toggle('is-current', i === s.current);
      this._scratchPaintResult(s, i);
    });
    els.empty.classList.toggle('hidden', steps.length > 0);
    els.inputCard.classList.toggle('is-current', s.current === -1);
    this._renderWorkspaceBar();
  },

  // Build step `st`'s card again, in its place (its operation changed).
  // The output box goes over to the new card, with its height.
  _scratchRebuildCard(s, st) {
    const old = s.cards.get(st.id);
    if (!old) return;
    const card = this._scratchCard(s, st);
    card.out.replaceChildren(...old.out.childNodes);
    card.shown = old.shown;
    old.el.replaceWith(card.el);
    s.cards.set(st.id, card);
    this._scratchRenderSteps(s);
  },

  // Put the elements of `want` (some of them new) into `parent` in that
  // order, moving as few of those already there as it can: the longest
  // run of them that is already in order stays where it is. A node that
  // moves loses focus, so where there is a choice the run keeps the one
  // holding focus; if it has to move all the same, focus and its
  // selection are put back. Boxes that scroll inside a moved node keep
  // their scroll.
  _scratchPlace(parent, want) {
    const pos = new Map(want.map((el, k) => [el, k]));
    const there = Array.from(parent.children).filter(el => pos.has(el));
    const a = document.activeElement;
    const sel = this._scratchSelOf(a);
    const held = there.findIndex(el => el.contains(a));
    const keep = this._scratchIncreasing(there.map(el => pos.get(el)), held);
    const stay = new Set(keep.map(k => there[k]));
    let next = null;
    for (let k = want.length - 1; k >= 0; k--) {
      const el = want[k];
      if (!stay.has(el) && !(el.parentNode === parent && el.nextSibling === next)) {
        const scrolls = this._scratchScrolls(el);
        parent.insertBefore(el, next);
        this._scratchPutScrolls(el, scrolls);
      }
      next = el;
    }
    if (a && a !== document.activeElement && parent.contains(a)) {
      a.focus({ preventScroll: true });
      if (sel) a.setSelectionRange(sel[0], sel[1], sel[2]);
    }
  },

  // The longest increasing subsequence of the numbers `v`, as indices
  // into it; one that takes index `must` when `must` >= 0. Quadratic: a
  // recipe holds a hundred steps at most.
  _scratchIncreasing(v, must) {
    const fits = (k) => must < 0 || k === must || (k < must ? v[k] < v[must] : v[k] > v[must]);
    const len = new Array(v.length).fill(0);
    const prev = new Array(v.length).fill(-1);
    let best = -1;
    for (let k = 0; k < v.length; k++) {
      if (!fits(k)) continue;
      len[k] = 1;
      for (let j = 0; j < k; j++) {
        if (len[j] && v[j] < v[k] && len[j] + 1 > len[k]) { len[k] = len[j] + 1; prev[k] = j; }
      }
      if (best < 0 || len[k] > len[best]) best = k;
    }
    const out = [];
    for (let k = best; k >= 0; k = prev[k]) out.push(k);
    return out.reverse();
  },

  _scratchCard(s, st) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const def = ScratchOps.BY_ID.get(st.op);
    const el = E('section', 'sp-card sp-step');
    el.tabIndex = 0;
    el.dataset.stepId = String(st.id);
    el.dataset.op = st.op;
    const idx = () => ScratchRecipe.indexOf(s.recipe, st.id);
    el.addEventListener('focusin', () => this._scratchSelect(s, idx()));
    el.addEventListener('mousedown', () => this._scratchSelect(s, idx()));

    const head = E('header', 'sp-card-head');
    // The number and the labels that carry it: _scratchPaintResult.
    const num = E('span', 'sp-num');
    head.appendChild(num);
    head.appendChild(E('span', 'sp-card-title', def ? def.label : st.op));
    const sum = def && def.summary ? def.summary(st.params) : '';
    if (sum) head.appendChild(E('span', 'sp-card-sub', sum));
    if (st.scope) {
      const badge = E('span', 'sp-badge sp-badge-scope', st.scope.mode === 'extract' ? 'on a selection · kept alone' : 'on a selection · in place');
      badge.title = 'Works on "' + (st.scope.text.length > 80 ? st.scope.text.slice(0, 79) + '…' : st.scope.text) + '"';
      head.appendChild(badge);
    }
    const editBadge = E('span', 'sp-badge sp-badge-edit hidden');
    head.appendChild(editBadge);
    head.appendChild(E('span', 'sp-spacer'));
    const on = document.createElement('input');
    on.type = 'checkbox';
    on.checked = st.enabled;
    on.title = 'Turn this step off (it passes its input on)';
    on.addEventListener('change', () => { st.enabled = on.checked; el.classList.toggle('is-off', !st.enabled); this._scratchRun(s, 0); });
    const onWrap = E('label', 'sp-toggle');
    onWrap.appendChild(on);
    onWrap.appendChild(E('span', null, 'on'));
    head.appendChild(onWrap);
    head.appendChild(this._scratchBtn(null, 'Move up (Alt+Shift+↑)', () => this._scratchMoveStep(s, st.id, -1), { icon: 'chevron-up', cls: 'tb-icon-btn sp-icon', aria: 'Move step up' }));
    head.appendChild(this._scratchBtn(null, 'Move down (Alt+Shift+↓)', () => this._scratchMoveStep(s, st.id, 1), { icon: 'chevron-down', cls: 'tb-icon-btn sp-icon', aria: 'Move step down' }));
    head.appendChild(this._scratchBtn(null, 'Remove this step (Alt+Backspace)', () => this._scratchRemoveStep(s, st.id), { icon: 'x', cls: 'tb-icon-btn sp-icon sp-remove', aria: 'Remove step' }));
    el.appendChild(head);
    el.classList.toggle('is-off', !st.enabled);

    const params = E('div', 'sp-params');
    for (const p of (def && def.params) || []) {
      if (p.hidden) continue;
      params.appendChild(this._scratchParam(s, st, p, def));
    }
    if (def && def.help) params.appendChild(E('span', 'sp-help', def.help));
    el.appendChild(params);

    const status = E('div', 'sp-step-status');
    el.appendChild(status);
    const extra = E('div', 'sp-extra');
    el.appendChild(extra);
    const out = E('div', 'sp-out');
    el.appendChild(out);
    const bar = E('div', 'sp-out-bar');
    el.appendChild(bar);
    return { el, num, on, status, out, bar, extra, editBadge, params, shown: null };
  },

  _scratchParam(s, st, p, def) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const wrap = E('label', 'sp-param sp-param-' + p.type);
    const changed = (value, delay) => {
      st.params[p.key] = value;
      if (def.summary) {
        const card = s.cards.get(st.id);
        const sub = card && card.el.querySelector('.sp-card-head .sp-card-sub');
        if (sub) sub.textContent = def.summary(st.params);
      }
      this._scratchRun(s, delay);
    };
    if (p.type === 'check') {
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = !!st.params[p.key];
      cb.addEventListener('change', () => changed(cb.checked, 0));
      wrap.appendChild(cb);
      wrap.appendChild(E('span', null, p.label));
      return wrap;
    }
    if (p.label) wrap.appendChild(E('span', 'sp-param-label', p.label));
    if (p.type === 'select') {
      const sel = document.createElement('select');
      sel.className = 'sp-select';
      for (const [v, l] of p.options) {
        const o = document.createElement('option');
        o.value = v;
        o.textContent = l;
        sel.appendChild(o);
      }
      sel.value = String(st.params[p.key]);
      sel.addEventListener('change', () => changed(sel.value, 0));
      wrap.appendChild(sel);
      return wrap;
    }
    const inp = document.createElement('input');
    inp.type = 'text';
    inp.className = 'sp-input' + (p.type === 'number' ? ' sp-input-num' : '');
    inp.spellcheck = false;
    inp.value = st.params[p.key] == null ? '' : String(st.params[p.key]);
    if (p.readonly) inp.readOnly = true;
    if (p.type === 'number') inp.inputMode = 'numeric';
    inp.addEventListener('input', () => changed(p.type === 'number' ? (parseInt(inp.value, 10) || 0) : inp.value, ScratchUI.PARAM_DEBOUNCE_MS));
    wrap.appendChild(inp);
    return wrap;
  },

  // Show step `i`'s result in its card.
  _scratchPaintResult(s, i) {
    const st = s.recipe.steps[i];
    const card = st && s.cards.get(st.id);
    if (!card) return;
    const num = String(i + 1);
    card.num.textContent = num;
    card.on.setAttribute('aria-label', 'Step ' + num + ' on');
    const r = s.results[i];
    const E = (t, c, x) => this._scratchEl(t, c, x);
    card.el.classList.toggle('is-error', !!r && r.status === 'error');
    card.el.classList.toggle('is-waiting', !!r && r.status === 'waiting');
    // Hand-edit badge.
    const n = st.edit ? st.edit.splices.length : 0;
    card.editBadge.classList.toggle('hidden', !n);
    if (n) {
      card.editBadge.replaceChildren(E('span', null, 'edited by hand' + (n > 1 ? ' · ' + n + ' edits' : '')));
      const undo = E('button', 'sp-badge-act', 'Undo');
      undo.type = 'button';
      undo.title = 'Undo the last hand edit of this output';
      undo.addEventListener('click', (e) => { e.stopPropagation(); ScratchRecipe.undoEdit(st); this._scratchRun(s, 0); this._scratchPaintResult(s, this._scratchIndex(s, st)); });
      const all = E('button', 'sp-badge-act', 'Revert');
      all.type = 'button';
      all.title = 'Drop every hand edit of this output';
      all.addEventListener('click', (e) => { e.stopPropagation(); st.edit = null; this._scratchRun(s, 0); this._scratchPaintResult(s, this._scratchIndex(s, st)); });
      card.editBadge.appendChild(undo);
      card.editBadge.appendChild(all);
    }
    // Status line.
    card.status.replaceChildren();
    card.status.className = 'sp-step-status';
    if (!r) {
      card.status.textContent = '…';
    } else if (r.status === 'error') {
      card.status.classList.add('is-error');
      card.status.textContent = r.error;
    } else if (r.status === 'waiting') {
      card.status.classList.add('is-waiting');
      card.status.textContent = 'Waiting for step ' + (r.waitingFor + 1) + '.';
    } else if (r.status === 'disabled') {
      card.status.textContent = 'Off: passes its input on.';
    } else {
      card.status.classList.add('is-ok');
      const note = r.value && r.value.note;
      card.status.textContent = (note ? note + ' ' : '') + (r.ms != null ? '(' + r.ms + ' ms)' : '');
    }
    // XOR candidates.
    card.extra.replaceChildren();
    const info = r && r.status === 'ok' && r.value && r.value.info;
    if (info && Array.isArray(info.candidates)) {
      const list = E('div', 'sp-cands');
      for (const c of info.candidates) {
        const row = E('button', 'sp-cand');
        row.type = 'button';
        row.title = 'Make this step a plain XOR with key 0x' + c.keyHex;
        row.appendChild(E('code', 'sp-cand-key', '0x' + c.keyHex));
        row.appendChild(E('span', 'sp-cand-score', String(c.score)));
        row.appendChild(E('code', 'sp-cand-prev', c.preview));
        row.addEventListener('click', (e) => {
          e.stopPropagation();
          st.op = 'xor';
          st.params = ScratchOps.defaults(ScratchOps.BY_ID.get('xor'), { key: c.keyHex, keyFormat: 'hex' });
          this._scratchRebuildCard(s, st);
          this._scratchRun(s, 0);
          const now = s.cards.get(st.id);
          if (now) now.el.focus({ preventScroll: true });
        });
        list.appendChild(row);
      }
      card.extra.appendChild(list);
    }
    // Output.
    const value = r && (r.status === 'ok' || r.status === 'disabled') ? r.value : null;
    if (card.shown !== value || !value) this._scratchPaintOutput(s, st, card, value);
    const ta = card.out.querySelector('textarea');
    if (ta) ta.setAttribute('aria-label', 'Output of step ' + num);
    // A new step: on screen once it has a result, and so its height.
    if (r && s.reveal === st.id && s.root && s.root.isConnected) {
      s.reveal = 0;
      this._scratchInView(s, card.el);
    }
  },

  _scratchPaintOutput(s, st, card, value) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    card.shown = value;
    card.bar.replaceChildren();
    if (!value) {
      card.out.replaceChildren();
      return;
    }
    const ta = card.out.querySelector('textarea');
    const v = ScratchOps.view(value);
    // The analyst is typing in this output: keep the caret; only text that
    // differs from what is there is written.
    if (ta && v.kind === 'text' && v.text.length <= ScratchUI.EDIT_MAX_CHARS && st.enabled) {
      if (ta.value !== v.text) {
        const focused = document.activeElement === ta;
        const a = ta.selectionStart, b = ta.selectionEnd;
        ta.value = v.text;
        if (focused) ta.setSelectionRange(Math.min(a, v.text.length), Math.min(b, v.text.length));
      }
      ta._shown = v.text;
    } else {
      const box = this._scratchOutputBox(s, st, value, st.enabled ? (text) => this._scratchEdit(s, st, text) : null);
      card.out.replaceChildren(box.el);
    }
    card.bar.appendChild(E('span', 'sp-size', this._scratchSize(value)));
    card.bar.appendChild(E('span', 'sp-spacer'));
    this._scratchOutButtons(s, st, card.bar);
  },

  // The analyst changed step `st`'s output to `text`.
  _scratchEdit(s, st, text) {
    const i = ScratchRecipe.indexOf(s.recipe, st.id);
    const r = s.results[i];
    if (!r || r.status !== 'ok') return;
    const before = ScratchOps.view(r.value);
    if (before.kind !== 'text') return;
    ScratchRecipe.recordEdit(st, before.text, text);
    this._scratchRun(s, 0);
  },

  // ── Selection: decode part of an output in place ─────────────────────

  // `st`: the step whose output `ta` is (null: the input).
  _scratchSelBar(s, st, ta) {
    const has = ta.selectionEnd > ta.selectionStart;
    let bar = s.els.selBar;
    if (!has) {
      if (bar && bar._ta === ta) bar.classList.add('hidden');
      return;
    }
    if (!bar) {
      bar = this._scratchEl('div', 'sp-selbar hidden');
      bar.setAttribute('role', 'toolbar');
      bar.setAttribute('aria-label', 'Selection');
      s.els.selBar = bar;
    }
    bar._ta = ta;
    bar._step = st;
    const n = ta.selectionEnd - ta.selectionStart;
    bar.replaceChildren();
    bar.appendChild(this._scratchEl('span', 'sp-selbar-label', 'Selection · ' + n.toLocaleString() + ' chars'));
    const apply = (op, params, mode) => this._scratchApplySel(s, op, params, mode);
    const quick = [['from-base64', 'Base64'], ['from-hex', 'Hex'], ['char-codes', 'Char codes'], ['unescape', 'Unescape'], ['url-decode', 'URL'], ['reverse', 'Reverse'], ['fold-concat', 'Fold +']];
    for (const [op, label] of quick) {
      const b = this._scratchBtn(label, ScratchOps.BY_ID.get(op).label + ' — replace the selection with the result, in place', () => apply(op, {}, 'replace'), { cls: 'sp-mini' });
      b.addEventListener('mousedown', (e) => e.preventDefault());
      bar.appendChild(b);
    }
    const more = this._scratchBtn('Decode with…', 'Pick any operation for the selection (Alt+D)', (e) => this._scratchPicker(s, e.currentTarget, { selection: true }), { cls: 'sp-mini', icon: 'chevron-down' });
    more.addEventListener('mousedown', (e) => e.preventDefault());
    bar.appendChild(more);
    const keep = this._scratchBtn('Keep only this', 'A step that keeps only the selection', () => apply('keep', {}, 'extract'), { cls: 'sp-mini' });
    keep.addEventListener('mousedown', (e) => e.preventDefault());
    bar.appendChild(keep);
    const host = ta.parentElement;
    if (bar.parentElement !== host) host.insertBefore(bar, ta);
    bar.classList.remove('hidden');
  },

  // A new step after the selection's step that works on the selection.
  _scratchApplySel(s, op, params, mode) {
    const bar = s.els.selBar;
    const ta = bar && bar._ta;
    if (!ta) return;
    const start = ta.selectionStart, end = ta.selectionEnd;
    if (end <= start) return;
    const index = this._scratchIndex(s, bar._step);
    if (bar._step && index < 0) return;
    // Commit a hand edit still waiting for its pause first.
    if (ta.value !== ta._shown) {
      if (index < 0) s.recipe.input = ScratchOps.text(ta.value);
      else {
        const st = s.recipe.steps[index];
        const r = s.results[index];
        if (st && r && r.status === 'ok') ScratchRecipe.recordEdit(st, ScratchOps.view(r.value).text || '', ta.value);
      }
      ta._shown = ta.value;
    }
    const text = ta.value.slice(start, end);
    bar.classList.add('hidden');
    this._scratchAddStep(s, op, params, { index: index + 1, scope: { start, end, text, mode: mode || 'replace' }, focusParams: op === 'replace' || op === 'xor' || op === 'aes-decrypt' || op === 'rc4' });
  },

  // ── The operation picker ──────────────────────────────────────────────

  // `focusBack`: closed without a choice; focus goes back to what had it
  // when the picker opened.
  _scratchClosePicker(focusBack) {
    const p = this._scratchPickerEl;
    if (!p) return;
    this._scratchPickerEl = null;
    if (p._off) p._off();
    p.remove();
    if (focusBack && p._back && p._back.isConnected) p._back.focus({ preventScroll: true });
  },

  // `opts.selection`: apply to the selection of the output that has one.
  _scratchPicker(s, anchor, opts) {
    const o = opts || {};
    if (this._scratchPickerEl) { this._scratchClosePicker(true); return; }
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const pop = E('div', 'sp-picker');
    pop.setAttribute('role', 'dialog');
    pop.setAttribute('aria-label', o.selection ? 'Decode the selection with' : 'Add a step');
    const search = document.createElement('input');
    search.type = 'text';
    search.className = 'sp-input sp-picker-search';
    search.placeholder = o.selection ? 'Decode the selection with…' : 'Add a step: type to filter…';
    search.spellcheck = false;
    pop.appendChild(search);
    const list = E('div', 'sp-picker-list');
    list.setAttribute('role', 'listbox');
    pop.appendChild(list);
    let items = [];
    let active = 0;
    const choose = (op) => {
      this._scratchClosePicker();
      if (o.selection) this._scratchApplySel(s, op.id, {}, 'replace');
      else this._scratchAddStep(s, op.id, {}, { focusParams: op.params.some(p => p.type === 'text' && !p.hidden) });
    };
    // With a query: the best matches first (the label starts with it, a
    // word of the label does, the label has it, the description has it).
    const rank = (op, q) => {
      const label = op.label.toLowerCase();
      const words = q.split(/\s+/);
      const hay = (label + ' ' + op.id + ' ' + op.group + ' ' + (op.help || '')).toLowerCase();
      if (!words.every(w => hay.includes(w))) return -1;
      if (label.startsWith(q)) return 0;
      if (label.split(/[^a-z0-9]+/).some(w => w.startsWith(words[0]))) return 1;
      if (label.includes(q) || op.id.includes(q)) return 2;
      return 3;
    };
    const paint = () => {
      const q = search.value.trim().toLowerCase();
      list.replaceChildren();
      items = [];
      let group = null;
      let ops = ScratchOps.OPS.filter(op => !op.hidden);
      if (q) {
        ops = ops.map((op, k) => ({ op, k, r: rank(op, q) })).filter(x => x.r >= 0)
          .sort((a, b) => (a.r - b.r) || (a.k - b.k)).map(x => x.op);
      }
      for (const op of ops) {
        if (!q && op.group !== group) { group = op.group; list.appendChild(E('div', 'sp-picker-group', group)); }
        const row = E('button', 'sp-picker-item');
        row.type = 'button';
        row.setAttribute('role', 'option');
        row.appendChild(E('span', 'sp-picker-label', op.label));
        if (op.help) row.appendChild(E('span', 'sp-picker-help', op.help));
        const k = items.length;
        row.addEventListener('mousemove', () => { if (active !== k) { active = k; mark(); } });
        row.addEventListener('click', () => choose(op));
        list.appendChild(row);
        items.push({ op, row });
      }
      if (!items.length) list.appendChild(E('div', 'sp-picker-none', 'No operation matches.'));
      active = 0;
      mark();
    };
    const mark = () => items.forEach((it, k) => {
      it.row.classList.toggle('is-active', k === active);
      it.row.setAttribute('aria-selected', k === active ? 'true' : 'false');
      if (k === active) it.row.scrollIntoView({ block: 'nearest' });
    });
    search.addEventListener('input', paint);
    search.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); active = Math.min(items.length - 1, active + 1); mark(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); active = Math.max(0, active - 1); mark(); }
      else if (e.key === 'Enter') { e.preventDefault(); if (items[active]) choose(items[active].op); }
      else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); this._scratchClosePicker(true); }
    });
    s.root.appendChild(pop);
    const r = anchor && anchor.getBoundingClientRect ? anchor.getBoundingClientRect() : null;
    const rr = s.root.getBoundingClientRect();
    if (r) {
      pop.style.top = Math.max(8, Math.min(r.bottom - rr.top + 6, rr.height - 320)) + 'px';
      pop.style.left = Math.max(8, Math.min(r.left - rr.left, rr.width - 380)) + 'px';
    }
    const off = (ev) => { if (!pop.contains(ev.target) && ev.target !== anchor) this._scratchClosePicker(); };
    document.addEventListener('mousedown', off, true);
    pop._off = () => document.removeEventListener('mousedown', off, true);
    const had = document.activeElement;
    pop._back = had && had !== s.root && s.root.contains(had) ? had : this._scratchCardEl(s, s.current);
    this._scratchPickerEl = pop;
    paint();
    search.focus();
  },

  // ── Status, indicators and hints ──────────────────────────────────────

  _scratchStatus(s, msg) {
    const el = s.els && s.els.status;
    if (!el) return;
    if (msg) s.lastMsg = msg;
    const errs = s.results.filter(r => r && r.status === 'error').length;
    const parts = [];
    if (s.busy || s.autoBusy) parts.push('Working…');
    parts.push(s.recipe.steps.length + ' step' + (s.recipe.steps.length === 1 ? '' : 's'));
    if (errs) parts.push(errs + ' failed');
    if (s.lastMsg) parts.push(s.lastMsg);
    el.textContent = parts.join(' · ');
    el.classList.toggle('is-busy', !!(s.busy || s.autoBusy));
  },

  // The side panel: indicators in, and hints for, the current output.
  _scratchSide(s) {
    const side = s.els && s.els.side;
    if (!side) return;
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const index = s.current;
    const value = ScratchRecipe.valueAt(s.recipe, s.results, index);
    side.replaceChildren();
    const head = E('div', 'sp-side-head', index < 0 ? 'Input' : 'Step ' + (index + 1) + ' output');
    side.appendChild(head);

    const iocBox = E('section', 'sp-side-sec sp-iocs');
    iocBox.appendChild(E('h3', 'sp-side-title', 'Indicators'));
    let iocs = [];
    if (value) {
      const t = ScratchOps.asText(value);
      try { iocs = ScratchOps.indicators(t.length > ScratchUI.IOC_CHARS ? t.slice(0, ScratchUI.IOC_CHARS) : t); }
      catch (err) { this._reportNonFatal('scratchpad-iocs', err, { silent: true }); }
    }
    if (!iocs.length) iocBox.appendChild(E('p', 'sp-side-empty', value ? 'No URL, IP, domain or path yet.' : 'No output.'));
    const list = E('ul', 'sp-ioc-list');
    for (const r of iocs.slice(0, 200)) {
      const li = E('li', 'sp-ioc sp-ioc-' + r.type);
      li.appendChild(E('span', 'sp-ioc-type', r.label));
      const v = E('code', 'sp-ioc-val', r.value);
      li.appendChild(v);
      li.title = 'Click to copy';
      li.addEventListener('click', () => this._copyToClipboard(r.value));
      list.appendChild(li);
    }
    if (iocs.length) {
      iocBox.querySelector('.sp-side-title').appendChild(E('span', 'sb-details-count', String(iocs.length)));
      iocBox.appendChild(list);
    }
    side.appendChild(iocBox);

    const hintBox = E('section', 'sp-side-sec sp-hints');
    hintBox.appendChild(E('h3', 'sp-side-title', 'Looks like'));
    let hints = [];
    if (value) {
      try { hints = ScratchRecipe.hints(value); }
      catch (err) { this._reportNonFatal('scratchpad-hints', err, { silent: true }); }
    }
    if (!hints.length) hintBox.appendChild(E('p', 'sp-side-empty', value ? 'Nothing Loupe recognises. Try Auto, or pick a step.' : ''));
    for (const h of hints) {
      const b = E('button', 'sp-hint');
      b.type = 'button';
      b.appendChild(E('span', 'sp-hint-op', h.label));
      b.appendChild(E('span', 'sp-hint-why', h.why));
      b.addEventListener('click', () => {
        if (h.op === 'open') this._scratchOpenOutput(s, index);
        else this._scratchAddStep(s, h.op, h.params);
      });
      hintBox.appendChild(b);
    }
    side.appendChild(hintBox);
    this._scratchStatus(s);
  },

  // ── Keyboard ──────────────────────────────────────────────────────────

  _scratchKey(s, e) {
    // The page's one-letter shortcuts are for the analyser.
    if (!e.altKey && !e.ctrlKey && !e.metaKey && e.target && e.target.tagName === 'SELECT') e.stopPropagation();
    if (!e.altKey || e.ctrlKey || e.metaKey) return;
    const st = s.recipe.steps[s.current];
    let done = true;
    switch (e.code) {
      case 'KeyN': this._scratchPicker(s, s.root.querySelector('.sp-add'), {}); break;
      case 'KeyA': this._scratchAuto(s); break;
      case 'KeyO': this._scratchOpenOutput(s, s.current); break;
      case 'KeyD': {
        const bar = s.els.selBar;
        if (bar && !bar.classList.contains('hidden')) this._scratchPicker(s, bar, { selection: true });
        else this._toast('Select part of an output first', 'info');
        break;
      }
      case 'ArrowUp':
      case 'ArrowDown': {
        const d = e.code === 'ArrowUp' ? -1 : 1;
        if (e.shiftKey && st) this._scratchMoveStep(s, st.id, d);
        else {
          this._scratchSelect(s, s.current + d);
          const cur = s.recipe.steps[s.current];
          const el = cur ? s.cards.get(cur.id).el : s.els.inputCard;
          el.focus({ preventScroll: false });
        }
        break;
      }
      case 'Backspace': if (st) this._scratchRemoveStep(s, st.id); break;
      default: done = false;
    }
    if (done) { e.preventDefault(); e.stopPropagation(); }
  },
});
