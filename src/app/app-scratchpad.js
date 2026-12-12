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
// Keys and undo
// -------------
// While a scratchpad is shown one listener on the document takes its keys
// (_scratchKey), when focus is inside it or on the page's body and no
// dialog or menu of the page is open. A key that edits or types text in
// the field that has focus is never one of them. Every change to the
// steps is recorded first in the session's history (`s.hist`,
// ScratchRecipe's "History"): Undo and Redo put the steps back, and the
// cards follow them like any other change.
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
  // An output box fits its text from MIN_LINES (the empty input:
  // EMPTY_INPUT_LINES) up to MAX_LINES. Text longer than FIT_MAX_CHARS
  // goes to MAX_LINES unmeasured: measuring it costs a layout of it all.
  MIN_LINES: 3,
  MAX_LINES: 16,
  EMPTY_INPUT_LINES: 5,
  FIT_MAX_CHARS: 64 * 1024,
  // A step's time is shown from this many ms.
  SHOW_MS: 100,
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
      // The input card: the parts a step card has (see _scratchCard).
      inCard: null,
      // Output box heights other than the fitted one, by step id ('in':
      // the input): 'expand' (the expand button), or a height set by
      // hand with the resize grip ('312px'). Never written to storage.
      sizes: new Map(),
      // Boxes to fit once the scratchpad is on screen (keys as `sizes`).
      fitLater: new Set(),
      // Boxes whose text a run replaced, fitted together once it has
      // painted its results (_scratchFitSoon), and the timer.
      fitSoon: new Set(),
      fitTimer: 0,
      // The line height, border and padding of an output box.
      metrics: null,
      // How many times a box's height was measured (on the box itself).
      fitReads: 0,
      // The first step whose result a run (running, or waiting for a
      // pause in typing) will replace: from there on a card shows its
      // last result stale. Infinity when every result is current.
      staleFrom: Infinity,
      // The step (id) whose hand edit that run carries: its box keeps
      // the analyst's text, editable, while it runs.
      held: null,
      // Undo and redo of the steps (ScratchRecipe.history).
      hist: ScratchRecipe.history(),
      // The field Esc left for its card: Enter on that card goes back to it.
      escFrom: null,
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
    // The selection actions follow the selection of the focused text
    // area, which `selectionchange` reports in every browser.
    if (!this._scratchOnSel) this._scratchOnSel = () => { if (this._scratchCurrent) this._scratchSelSync(this._scratchCurrent); };
    document.addEventListener('selectionchange', this._scratchOnSel, true);
    // Its keys: on the document, so that they work with focus on the
    // page's body too; in the capture phase, so that a menu or dialog of
    // the page opened after it is seen open (_scratchKey) before its own
    // listener closes it.
    if (!this._scratchOnKey) this._scratchOnKey = (e) => { if (this._scratchCurrent) this._scratchKey(this._scratchCurrent, e); };
    document.addEventListener('keydown', this._scratchOnKey, true);
    this._scratchFitPending(session);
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
    this._scratchSelHide(s);
    if (this._scratchOnSel) document.removeEventListener('selectionchange', this._scratchOnSel, true);
    if (this._scratchOnKey) document.removeEventListener('keydown', this._scratchOnKey, true);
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

  // The shown workspace entry is a scratchpad: show it, with the budgets
  // its kept view had (`budgets`), which a result opened from it shares.
  _scratchSwitchTo(entry, budgets) {
    if (!entry.scratch) entry.scratch = this._scratchSession(null, null, null);
    this._resetNavStack(budgets || null);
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

  // The input replaced whole (a file loaded, a paste on the page): undo
  // puts the one it replaced back.
  _scratchSetInput(s, value) {
    // The same input again changes nothing: no entry, and redo stays.
    if (!this._scratchSameValue(s.recipe.input, value)) this._scratchMark(s, 'replace the input', { input: true, about: null, at: -1 });
    s.recipe.input = value;
    this._scratchFillInput(s);
    this._scratchRun(s, 0);
  },

  // Two values of the recipe hold the same text, or the same bytes.
  _scratchSameValue(a, b) {
    if (a === b) return true;
    if (!a || !b || ScratchOps.isBytes(a) !== ScratchOps.isBytes(b)) return false;
    if (!ScratchOps.isBytes(a)) return a.text === b.text && !!a.latin1 === !!b.latin1;
    const x = a.bytes, y = b.bytes;
    if (x.length !== y.length) return false;
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return false;
    return true;
  },

  // ── Running ───────────────────────────────────────────────────────────

  // A timer the test API's idle wait knows about.
  _scratchLater(fn, ms) {
    if (!this._scratchTimers) this._scratchTimers = new Set();
    const id = setTimeout(() => { this._scratchTimers.delete(id); fn(); }, ms);
    this._scratchTimers.add(id);
    return id;
  },
  // `fn` just before the next frame is painted, or after 100 ms when no
  // frame comes first (a hidden tab). Known to the idle wait, as above.
  _scratchBeforePaint(fn) {
    if (!this._scratchTimers) this._scratchTimers = new Set();
    const key = {};
    let t = 0;
    const go = () => {
      if (!this._scratchTimers.has(key)) return;
      this._scratchTimers.delete(key);
      clearTimeout(t);
      fn();
    };
    this._scratchTimers.add(key);
    t = setTimeout(go, 100);
    if (typeof requestAnimationFrame === 'function') requestAnimationFrame(go);
    return key;
  },
  _scratchCancelLater(id) {
    if (!id) return;
    clearTimeout(id);
    if (this._scratchTimers) this._scratchTimers.delete(id);
  },

  // Re-run the chain after `delay` ms (the newest call wins). From now
  // on, each step it will run again shows its last result stale. `held`:
  // the id of the step whose hand edit makes the run.
  _scratchRun(s, delay, held) {
    this._scratchCancelLater(s.timer);
    s.timer = 0;
    s.token++;
    const token = s.token;
    s.held = held || null;
    this._scratchPending(s, ScratchRecipe.firstToRun(s.recipe, s.results));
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
          if (s.staleFrom <= i) s.staleFrom = i + 1;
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
      s.staleFrom = Infinity;
      s.held = null;
      s.recipe.steps.forEach((_, i) => this._scratchPaintResult(s, i));
    }
    this._scratchStatus(s);
    this._scratchSide(s);
    this._scratchSelSync(s);
  },

  // Steps `from` on are to be run again: their cards show their last
  // result stale (and the side panel, if it shows one of them or an
  // input that is not the input any more) until the run reaches them.
  // Only the cards whose state changes are painted: pending or not, and
  // a box held for its own hand edit or not (`s.held`).
  _scratchPending(s, from) {
    s.staleFrom = from < s.recipe.steps.length ? from : Infinity;
    s.recipe.steps.forEach((st, i) => {
      const card = s.cards.get(st.id);
      if (!card) return;
      const pending = i >= s.staleFrom;
      if (!!card.pending !== pending || (!!card.own && s.held !== st.id)) this._scratchPaintResult(s, i);
    });
    const side = s.els && s.els.side;
    const stale = s.current >= s.staleFrom || (s.current < 0 && side && side._for !== s.recipe.input);
    if (side && stale && !side.classList.contains('is-stale')) {
      side.classList.add('is-stale');
      for (const b of side.querySelectorAll('button')) b.disabled = true;
    }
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
    const at = Math.max(0, Math.min(s.recipe.steps.length, o.index != null ? o.index : s.current + 1));
    const no = ScratchRecipe.addError(s.recipe, op);
    if (no) { this._toast(no, 'error'); return null; }
    const rec = this._scratchMark(s, 'add step ' + (at + 1) + ', ' + this._scratchOpLabel(op), { at: at - 1 });
    let st;
    try {
      st = ScratchRecipe.addStep(s.recipe, op, params || {}, at, { scope: o.scope || null });
    } catch (err) {
      this._toast(err.message, 'error');
      return null;
    }
    if (rec) rec.about = st.id;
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
    const at = ScratchRecipe.indexOf(s.recipe, id);
    if (at < 0) return;
    this._scratchMark(s, 'remove step ' + (at + 1) + ', ' + this._scratchOpLabel(s.recipe.steps[at].op), { about: id, at });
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
    if (i < 0) return;
    const to = Math.max(0, Math.min(s.recipe.steps.length - 1, i + delta));
    if (to === i) return;
    this._scratchMark(s, 'move step ' + (i + 1) + ' ' + (to < i ? 'up' : 'down') + ', ' + this._scratchOpLabel(s.recipe.steps[i].op), { about: id, at: i });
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
    const value = this._scratchOutput(s, from);
    if (!value) { this._toast(from >= s.staleFrom ? 'This step is running: Auto needs its output' : 'This step has no output to decode', 'error'); return; }
    if (s.autoBusy) return;
    // The step it decodes, wherever it is once the decoders are done.
    const fromId = from >= 0 ? s.recipe.steps[from].id : null;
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
      // The output changed while the decoders ran: what they found is not in it.
      const now = fromId == null ? -1 : ScratchRecipe.indexOf(s.recipe, fromId);
      if ((fromId != null && now < 0) || this._scratchOutput(s, now) !== value) {
        const msg = 'Auto: the output changed while the decoders ran. Press Auto again.';
        this._scratchStatus(s, msg);
        this._toast(msg, 'info');
        return;
      }
      let at = now + 1;
      const no = ScratchRecipe.addError(s.recipe, res.steps[0].op);
      if (no) { this._scratchStatus(s, 'Auto: ' + no); this._toast(no, 'error'); return; }
      const rec = this._scratchMark(s, 'Auto: ' + res.steps.length + ' step' + (res.steps.length === 1 ? '' : 's') + ' after ' + (now < 0 ? 'the input' : 'step ' + (now + 1)), { at: now });
      for (const st of res.steps) {
        try { ScratchRecipe.addStep(s.recipe, st.op, st.params, at, { scope: st.scope || null }); }
        catch (err) { this._toast(err.message, 'error'); break; }
        s.results.splice(at, 0, undefined);
        at++;
      }
      s.current = at - 1;
      const last = s.recipe.steps[s.current];
      if (last) s.reveal = last.id;
      if (rec && last) rec.about = last.id;
      this._scratchRenderSteps(s);
      this._scratchRun(s, 0);
      this._scratchStatus(s, 'Auto: ' + res.message);
    })();
    this._scratchRunP = p;
    p.then(() => { if (this._scratchRunP === p) this._scratchRunP = null; });
    return p;
  },

  // ── Out to the analyser, the clipboard and the disk ────────────────────

  // Step `index`'s output (the input's, -1), or null when it has none or
  // a run is to replace it.
  _scratchOutput(s, index) {
    if (index >= s.staleFrom) return null;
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
    const alt = this._scratchAlt();
    const addBtn = this._scratchBtn('Add step', 'Add a step after the current one (' + alt + '+N)', (e) => this._scratchPicker(s, e.currentTarget, {}), { icon: 'plus' });
    addBtn.classList.add('sp-add');
    bar.appendChild(addBtn);
    const autoBtn = this._scratchBtn('Auto', 'Run Loupe\'s decoders on the current output and lay what they find down as steps (' + alt + '+A)', () => this._scratchAuto(s), { icon: 'sparkles', cls: 'tb-accent-btn sp-auto' });
    bar.appendChild(autoBtn);
    const undoBtn = this._scratchBtn(null, '', () => this._scratchUndo(s, false), { icon: 'undo', cls: 'tb-icon-btn sp-undo', aria: 'Undo' });
    const redoBtn = this._scratchBtn(null, '', () => this._scratchUndo(s, true), { icon: 'redo', cls: 'tb-icon-btn sp-redo', aria: 'Redo' });
    bar.appendChild(undoBtn);
    bar.appendChild(redoBtn);
    bar.appendChild(this._scratchBtn(null, 'Keyboard shortcuts', () => this._scratchKeysHelp(),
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
    const foot = this._scratchFoot(s, null);
    inputCard.appendChild(foot.el);
    s.inCard = { key: 'in', el: inputCard, out: inputOut, bar: foot.el, left: foot.left, status: foot.status, btns: foot.btns, box: null, shown: null };
    inputCard.addEventListener('focusin', () => this._scratchSelect(s, -1));
    inputCard.addEventListener('mousedown', () => this._scratchSelect(s, -1));
    main.appendChild(inputCard);

    const steps = E('div', 'sp-steps');
    main.appendChild(steps);
    const empty = E('div', 'sp-empty');
    empty.appendChild(E('p', null, 'Add a step, press Auto to let Loupe\'s decoders lay down what they find, or pick one of the suggestions on the right. Select part of any output to decode just that part in place; edit any output by hand and the steps after it run on your edit.'));
    main.appendChild(empty);

    s.root = root;
    s.els = { main, side, steps, empty, status, inputCard, inputOut, inputBar: foot.el, inputText: null, selBar: this._scratchSelBarBuild(s), undoBtn, redoBtn };
    this._scratchFillInput(s);
    this._scratchRenderSteps(s);
    this._scratchHistButtons(s);
    root.addEventListener('focusin', (e) => { s.lastFocus = e.target; this._scratchSelSync(s); });
    // Focus gone from the scratchpad (or from the window): look again
    // once it has landed.
    root.addEventListener('focusout', (e) => {
      if (!e.relatedTarget || !root.contains(e.relatedTarget)) this._scratchLater(() => this._scratchSelSync(s), 0);
    });
    return root;
  },

  // The input card's editor (or its preview when the input is too large
  // to edit, or bytes), and its foot.
  _scratchFillInput(s) {
    const card = s.inCard;
    if (!card) return;
    this._scratchShowValue(s, null, card, s.recipe.input, true);
    const ta = card.box && card.box.ta;
    s.els.inputText = ta || null;
    if (ta) ta.placeholder = 'Paste or type a script, a blob, anything…';
    this._scratchInputFoot(s);
  },

  // The analyst typed `text` into the input (after a pause).
  _scratchInputEdited(s, text) {
    s.recipe.input = ScratchOps.text(text);
    const card = s.inCard;
    if (card.box && card.box.ta) card.box.ta._shown = card.box.text = text;
    card.shown = s.recipe.input;
    this._scratchRun(s, 0);
    this._scratchInputFoot(s);
  },

  _scratchInputFoot(s) {
    const card = s.inCard;
    card.status.className = 'sp-step-status';
    card.status.textContent = this._scratchSize(s.recipe.input);
    for (const b of card.btns) b.disabled = false;
  },

  // How large a value is: '2,440 characters · 61 lines', '83 bytes'.
  _scratchSize(value) {
    if (!value) return '';
    const v = ScratchOps.view(value);
    if (v.kind === 'text') {
      const t = v.text;
      let lines = t.length ? 1 : 0;
      for (let i = t.indexOf('\n'); i >= 0; i = t.indexOf('\n', i + 1)) lines++;
      return t.length.toLocaleString() + ' character' + (t.length === 1 ? '' : 's') + ' · ' + lines.toLocaleString() + ' line' + (lines === 1 ? '' : 's');
    }
    const n = ScratchOps.sizeOf(value);
    return n.toLocaleString() + ' byte' + (n === 1 ? '' : 's') + (v.utf16 ? ' · UTF-16 text?' : '');
  },

  // A card's foot, under its output: on the left the step's state (or,
  // while its output has a selection, the selection actions); on the
  // right Copy, Download and Open in analyser for step `st`'s output
  // (the input's, `st` null) wherever the step is when one is pressed.
  _scratchFoot(s, st) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const el = E('div', 'sp-out-bar');
    const left = E('div', 'sp-foot-left');
    const status = E('div', 'sp-step-status');
    left.appendChild(status);
    el.appendChild(left);
    const at = () => this._scratchIndex(s, st);
    const btns = [
      this._scratchBtn('Copy', 'Copy this output (bytes as hex)', () => this._scratchCopy(s, at()), { icon: 'clipboard', cls: 'sp-mini', aria: 'Copy' }),
      this._scratchBtn('Download', 'Save this output as a file', () => this._scratchDownload(s, at()), { icon: 'download', cls: 'sp-mini', aria: 'Download' }),
      this._scratchBtn('Open in analyser', 'Analyse this output as a file: format by its bytes, indicators, YARA, report (' + this._scratchAlt() + '+O). The breadcrumb leads back here.', () => this._scratchOpenOutput(s, at()), { icon: 'scan', cls: 'sp-mini sp-open', aria: 'Open in analyser' }),
    ];
    for (const b of btns) el.appendChild(b);
    return { el, left, status, btns };
  },

  // The card of step `st` (the input card, `st` null), or null.
  _scratchCardOf(s, st) {
    return st ? (s.cards.get(st.id) || null) : s.inCard;
  },

  // Show `value` in `card`'s output: an editable text area (read-only
  // unless `editable`), a read-only preview when the text is too large
  // to edit, or a hex dump. The box is kept while the kind of value is
  // the same: new text goes into the text area in place, keeping its
  // caret, scroll and height. A box whose text changed is fitted again.
  _scratchShowValue(s, st, card, value, editable) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    let b = card.box;
    // The same value: nothing to write (and nothing to decode again),
    // unless the text area holds a hand edit since it was written (one
    // undone before its run reached the step: the box goes back to the
    // result).
    if (b && card.shown === value && (!b.ta || b.ta._shown === b.text)) {
      if (b.ta) b.ta.readOnly = !editable;
      return;
    }
    const v = ScratchOps.view(value);
    const kind = v.kind !== 'text' ? 'hex' : v.text.length <= ScratchUI.EDIT_MAX_CHARS ? 'text' : 'preview';
    let changed = false;
    let built = false;
    if (!b || b.kind !== kind) {
      b = this._scratchBox(s, st, kind);
      card.out.replaceChildren(b.wrap);
      card.box = b;
      changed = built = true;
    }
    if (kind === 'text') {
      const ta = b.ta;
      if (ta.value !== v.text) {
        // The analyst may be typing in it: keep the caret.
        const focused = document.activeElement === ta;
        const a = ta.selectionStart, z = ta.selectionEnd;
        ta.value = v.text;
        if (focused) ta.setSelectionRange(Math.min(a, v.text.length), Math.min(z, v.text.length));
        changed = true;
      }
      ta._shown = b.text = v.text;
      ta.readOnly = !editable;
    } else {
      let note = '';
      if (kind === 'preview') {
        const n = v.text.length;
        b.body.textContent = n > ScratchUI.PREVIEW_CHARS ? v.text.slice(0, ScratchUI.PREVIEW_CHARS) : v.text;
        note = 'Too large to edit here (' + n.toLocaleString() + ' characters): the first ' + ScratchUI.PREVIEW_CHARS.toLocaleString()
          + ' are shown. Steps, Copy, Download and Open use all of it; take a slice to edit by hand.';
      } else {
        const bytes = ScratchOps.asBytes(value);
        b.body.textContent = this._scratchHexDump(bytes, ScratchUI.HEX_BYTES);
        if (bytes.length > ScratchUI.HEX_BYTES) note = 'The first ' + ScratchUI.HEX_BYTES.toLocaleString() + ' of ' + bytes.length.toLocaleString() + ' bytes are shown.';
      }
      if (note && !b.cap) { b.cap = E('div', 'sp-cap'); b.wrap.appendChild(b.cap); }
      if (b.cap) { b.cap.textContent = note; b.cap.classList.toggle('hidden', !note); }
      changed = true;
    }
    card.shown = value;
    // A new box has its height at once: a new step is scrolled into view
    // by it (_scratchPaintResult).
    if (built) this._scratchFit(s, card);
    else if (changed) this._scratchFitSoon(s, card);
  },

  // An output box of `kind` ('text', 'preview', 'hex') for step `st`
  // (the input, `st` null), with its expand button. A text area's edits
  // go to the step (or the input) after a pause in typing.
  _scratchBox(s, st, kind) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const wrap = E('div', 'sp-text-wrap');
    const b = { kind, wrap, ta: null, pre: null, body: null, cap: null, ex: null, setPx: '', text: null };
    if (kind === 'text') {
      const ta = E('textarea', 'sp-text');
      ta.spellcheck = false;
      ta.autocomplete = 'off';
      ta.wrap = 'soft';
      ta.setAttribute('aria-label', st ? 'Output of step ' + (this._scratchIndex(s, st) + 1) : 'Input');
      const onEdit = (text) => {
        // A pause in typing: the box fits what is in it now.
        const card = this._scratchCardOf(s, st);
        if (card && card.box === b) this._scratchFit(s, card);
        if (st) this._scratchEdit(s, st, text);
        else this._scratchInputEdited(s, text);
      };
      let t = 0;
      ta.addEventListener('input', () => {
        this._scratchCancelLater(t);
        // A pending hand edit holds the chain back, and the steps after
        // this box will run on its new text: their results are stale,
        // and so is a box held for an edit of its own.
        s.token++;
        if (s.held && s.held !== (st && st.id)) s.held = null;
        this._scratchPending(s, Math.min(s.staleFrom, this._scratchIndex(s, st) + 1));
        t = this._scratchLater(() => { t = 0; onEdit(ta.value); }, st ? ScratchUI.EDIT_DEBOUNCE_MS : ScratchUI.INPUT_DEBOUNCE_MS);
      });
      // Typing still waiting for its pause goes in now (focus left, or an
      // undo is about to change the steps).
      ta._scratchFlush = () => { if (t) { this._scratchCancelLater(t); t = 0; onEdit(ta.value); } };
      ta.addEventListener('blur', ta._scratchFlush);
      ta.addEventListener('select', () => this._scratchSelSync(s));
      ta.addEventListener('keyup', () => this._scratchSelSync(s));
      ta.addEventListener('mouseup', () => { this._scratchHandHeight(s, this._scratchCardOf(s, st)); this._scratchSelSync(s); });
      wrap.appendChild(ta);
      b.ta = ta;
    } else {
      b.pre = E('pre', kind === 'hex' ? 'sp-hex' : 'sp-preview');
      // The text in a block of its own: a new height of the box (expand)
      // then neither lays it out nor paints it again.
      b.body = E('span', 'sp-pre-body');
      b.pre.appendChild(b.body);
      wrap.appendChild(b.pre);
    }
    const ex = E('button', 'sp-expand');
    ex.type = 'button';
    ex.addEventListener('mousedown', (e) => e.preventDefault());
    ex.addEventListener('click', (e) => { e.stopPropagation(); this._scratchExpand(s, st); });
    wrap.appendChild(ex);
    b.ex = ex;
    this._scratchExpandMark(b, s.sizes.get(st ? st.id : 'in') === 'expand');
    return b;
  },

  _scratchExpandMark(b, on) {
    if (!b.ex || b.ex._on === on) return;
    b.ex._on = on;
    b.ex.replaceChildren(loupeIcon(on ? 'collapse' : 'expand'));
    b.ex.setAttribute('aria-pressed', on ? 'true' : 'false');
    b.ex.setAttribute('aria-label', 'Fill the column with this output');
    b.ex.title = on ? 'Back to ' + ScratchUI.MAX_LINES + ' lines' : 'Fill the column with this output';
  },

  // ── Output height ─────────────────────────────────────────────────────
  //
  // Every box fits its text, from MIN_LINES up to MAX_LINES, when a run
  // puts new text in it and after a pause in typing; never because its
  // card gained focus or became current. A text area's height is set
  // inline; a height the resize grip set (any other inline height) wins
  // and is kept on the session, until the expand button is used. The
  // preview and the hex dump are held to the same lines by the CSS.
  // Expanded, a box takes the column's height less the rest of its card.

  _scratchFit(s, card) {
    const b = card.box;
    if (!b) return;
    const el = b.ta || b.pre;
    const mode = s.sizes.get(card.key);
    if (this._scratchHandHeight(s, card)) return;
    if (mode === 'expand') { this._scratchExpandTo(s, card); return; }
    if (mode) {
      if (b.ta) { el.style.height = mode; b.setPx = mode; }
      return;
    }
    if (!b.ta) { el.style.height = ''; el.style.maxHeight = ''; b.setPx = ''; return; }
    if (!s.root || !s.root.isConnected || !el.isConnected) { s.fitLater.add(card.key); return; }
    const px = this._scratchFitPx(s, el, card.key === 'in') + 'px';
    el.style.height = px;
    b.setPx = px;
  },

  // Fit `card`'s box with the others whose text changed, before the
  // next frame is painted: one layout of every new text, as painting
  // them takes, not one per step, which would also make the run stop to
  // paint after each step.
  _scratchFitSoon(s, card) {
    s.fitSoon.add(card.key);
    if (s.fitTimer) return;
    s.fitTimer = this._scratchBeforePaint(() => {
      s.fitTimer = 0;
      const keys = Array.from(s.fitSoon);
      s.fitSoon.clear();
      for (const k of keys) {
        const c = k === 'in' ? s.inCard : s.cards.get(k);
        if (c) this._scratchFit(s, c);
      }
    });
  },

  // The boxes painted while the scratchpad was off screen.
  _scratchFitPending(s) {
    const keys = Array.from(s.fitLater);
    s.fitLater.clear();
    for (const k of keys) {
      const card = k === 'in' ? s.inCard : s.cards.get(k);
      if (card) this._scratchFit(s, card);
    }
  },

  // A height the resize grip gave `card`'s text area is the analyst's:
  // kept on the session. True if there is one.
  _scratchHandHeight(s, card) {
    const b = card && card.box;
    if (!b || !b.ta) return false;
    const h = b.ta.style.height;
    if (!h || h === b.setPx) return false;
    s.sizes.set(card.key, h);
    b.setPx = h;
    b.ta.style.maxHeight = '';
    this._scratchExpandMark(b, false);
    return true;
  },

  // Line height, border and padding of an output box (`el`, on screen):
  // the same for every box (the CSS gives them one font and padding).
  _scratchMetrics(s, el) {
    if (s.metrics) return s.metrics;
    const cs = getComputedStyle(el);
    const px = (k) => parseFloat(cs[k]) || 0;
    const border = px('borderTopWidth') + px('borderBottomWidth');
    const m = { line: px('lineHeight') || 18.75, border, chrome: border + px('paddingTop') + px('paddingBottom') };
    if (el.isConnected) s.metrics = m;
    return m;
  },

  _scratchCapPx(s, el, lines) {
    const m = this._scratchMetrics(s, el);
    return lines * m.line + m.chrome;
  },

  // The height in px that fits text area `ta`'s text, MIN_LINES to
  // MAX_LINES. Measured on the box itself: at the least height its
  // scrollHeight is the height of its text. That lays the text out once,
  // which showing it takes anyway; the height that follows does not lay
  // it out again, as its width does not change (scrollbar-gutter:
  // stable). Leaves the box at the least height: the caller sets it.
  _scratchFitPx(s, ta, isInput) {
    const text = ta.value;
    const m = this._scratchMetrics(s, ta);
    const lo = this._scratchCapPx(s, ta, isInput && !text ? ScratchUI.EMPTY_INPUT_LINES : ScratchUI.MIN_LINES);
    const hi = this._scratchCapPx(s, ta, ScratchUI.MAX_LINES);
    if (text.length > ScratchUI.FIT_MAX_CHARS) return hi;
    let lines = 1;
    for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) {
      if (++lines > ScratchUI.MAX_LINES) return hi;
    }
    ta.style.height = lo + 'px';
    s.fitReads++;
    const h = ta.scrollHeight + m.border;
    return Math.max(lo, Math.min(hi, h));
  },

  // The expand button: the box fills the column, or goes back to the
  // height that fits it.
  _scratchExpand(s, st) {
    const card = this._scratchCardOf(s, st);
    const b = card && card.box;
    if (!b) return;
    const el = b.ta || b.pre;
    el.style.height = '';
    el.style.maxHeight = '';
    b.setPx = '';
    if (s.sizes.get(card.key) === 'expand') {
      s.sizes.delete(card.key);
      this._scratchExpandMark(b, false);
      this._scratchFit(s, card);
      return;
    }
    s.sizes.set(card.key, 'expand');
    this._scratchExpandTo(s, card);
    this._scratchInView(s, card.el);
  },

  // Make `card`'s expanded box as tall as the column less the rest of the
  // card (its head, parameters and foot), so that the card fills the
  // column; never less than MAX_LINES.
  _scratchExpandTo(s, card) {
    const b = card.box;
    const el = b.ta || b.pre;
    this._scratchExpandMark(b, true);
    if (!s.root || !s.root.isConnected || !card.el.isConnected) { s.fitLater.add(card.key); return; }
    const cs = getComputedStyle(card.el);
    let below = 0;
    if (card.extra && card.extra.offsetHeight) below = card.extra.offsetHeight + (parseFloat(cs.rowGap) || 0);
    const rest = card.el.offsetHeight - el.offsetHeight - below;
    const room = s.els.main.clientHeight - 20;
    const px = Math.max(this._scratchCapPx(s, el, ScratchUI.MAX_LINES), Math.floor(room - rest)) + 'px';
    el.style.maxHeight = 'none';
    if (el.style.height !== px) el.style.height = px;
    b.setPx = px;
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
      if (s.els.selBar && s.els.selBar._card === card) this._scratchSelHide(s);
      card.el.remove();
      s.cards.delete(id);
      // Its height (`s.sizes`) stays: an undo brings the step back with
      // the same id, and its new box is fitted to that height. Ids are
      // never given twice in a session, and an entry is a short string
      // for a step whose height was set by hand or expanded: a few bytes
      // each, for the life of the scratchpad.
      s.fitLater.delete(id);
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
    if (this._scratchSwapCard(s, st)) this._scratchRenderSteps(s);
  },

  // The new card for `st` in its old one's place, without the rest of
  // the cards being made to match. False when it had none.
  _scratchSwapCard(s, st) {
    const old = s.cards.get(st.id);
    if (!old) return false;
    if (s.els.selBar && s.els.selBar._card === old) this._scratchSelHide(s);
    const card = this._scratchCard(s, st);
    card.out.replaceChildren(...old.out.childNodes);
    card.box = old.box;
    card.shown = old.shown;
    old.el.replaceWith(card.el);
    s.cards.set(st.id, card);
    return true;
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
    // The summary of its parameters (written again as they change).
    const sub = E('span', 'sp-card-sub');
    head.appendChild(sub);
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
    on.addEventListener('change', () => {
      if (on.checked === (st.enabled !== false)) return;
      const i = this._scratchIndex(s, st);
      this._scratchMark(s, 'turn ' + (on.checked ? 'on' : 'off') + ' step ' + (i + 1) + ', ' + this._scratchOpLabel(st.op), { about: st.id, at: i });
      st.enabled = on.checked;
      el.classList.toggle('is-off', !st.enabled);
      this._scratchRun(s, 0);
    });
    const onWrap = E('label', 'sp-toggle');
    onWrap.appendChild(on);
    onWrap.appendChild(E('span', null, 'on'));
    head.appendChild(onWrap);
    head.appendChild(this._scratchBtn(null, 'Move up (' + this._scratchAlt() + '+Shift+↑)', () => this._scratchMoveStep(s, st.id, -1), { icon: 'chevron-up', cls: 'tb-icon-btn sp-icon', aria: 'Move step up' }));
    head.appendChild(this._scratchBtn(null, 'Move down (' + this._scratchAlt() + '+Shift+↓)', () => this._scratchMoveStep(s, st.id, 1), { icon: 'chevron-down', cls: 'tb-icon-btn sp-icon', aria: 'Move step down' }));
    head.appendChild(this._scratchBtn(null, 'Remove this step (Delete on the card, ' + this._scratchAlt() + '+Backspace)', () => this._scratchRemoveStep(s, st.id), { icon: 'x', cls: 'tb-icon-btn sp-icon sp-remove', aria: 'Remove step' }));
    el.appendChild(head);
    el.classList.toggle('is-off', !st.enabled);

    // The fields by parameter key: the text ones and selects (`inputs`,
    // for the one a step needs), and all of them (`fields`, written
    // again when undo or redo changes the parameters).
    const params = E('div', 'sp-params');
    const inputs = new Map();
    const fields = new Map();
    for (const p of (def && def.params) || []) {
      if (p.hidden) continue;
      const w = this._scratchParam(s, st, p, def);
      const field = w.querySelector('input:not([type=checkbox]), select');
      if (field) inputs.set(p.key, field);
      const any = w.querySelector('input, select');
      if (any) fields.set(p.key, any);
      params.appendChild(w);
    }
    if (def && def.help) params.appendChild(E('span', 'sp-help', def.help));
    el.appendChild(params);

    // Nothing above the output changes with the step's state: that is
    // the foot's, under it. XOR candidates come after the foot.
    const out = E('div', 'sp-out');
    el.appendChild(out);
    const foot = this._scratchFoot(s, st);
    el.appendChild(foot.el);
    const extra = E('div', 'sp-extra');
    el.appendChild(extra);
    const card = {
      key: st.id, el, num, on, out, bar: foot.el, left: foot.left, status: foot.status, btns: foot.btns,
      extra, extraFor: null, sizeFor: null, sizeText: '', editBadge, params, inputs, fields, box: null, shown: null,
      sub, op: st.op, scopeKey: JSON.stringify(st.scope || null), editSeq: 0,
    };
    this._scratchSummary(st, card);
    return card;
  },

  // A card's summary of its step's parameters.
  _scratchSummary(st, card) {
    const def = ScratchOps.BY_ID.get(st.op);
    let sum = '';
    if (def && def.summary) {
      try { sum = def.summary(st.params) || ''; } catch (err) { this._reportNonFatal('scratchpad-summary', err, { silent: true }); }
    }
    if (card.sub.textContent !== sum) card.sub.textContent = sum;
    card.sub.classList.toggle('hidden', !sum);
  },

  // Write a step's parameters and on/off state into its card again (an
  // undo or redo changed them; the card is kept).
  _scratchSyncCard(s, st, card) {
    card.on.checked = st.enabled;
    card.el.classList.toggle('is-off', !st.enabled);
    for (const [key, field] of card.fields) {
      const v = st.params[key];
      if (field.type === 'checkbox') field.checked = !!v;
      else {
        const t = v == null ? '' : String(v);
        if (field.value !== t) field.value = t;
      }
    }
    this._scratchSummary(st, card);
  },

  _scratchParam(s, st, p, def) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const wrap = E('label', 'sp-param sp-param-' + p.type);
    // Typing into one field is one entry of the history, until it loses
    // focus or another change is recorded.
    const burst = 'p:' + st.id + ':' + p.key;
    const changed = (value, delay) => {
      // A value it already has (the field's own undo after the recipe's
      // wrote it fires `input` with it) changes nothing: no entry, and
      // redo stays.
      const was = st.params[p.key];
      if (p.type === 'check' ? !!was === !!value : p.type === 'select' ? String(was) === String(value) : was === value) return;
      const i = this._scratchIndex(s, st);
      this._scratchMark(s, 'change ' + (p.label || p.key).toLowerCase() + ' of step ' + (i + 1) + ', ' + this._scratchOpLabel(st.op),
        { about: st.id, at: i, burst: p.type === 'text' || p.type === 'number' ? burst : null });
      st.params[p.key] = value;
      const card = s.cards.get(st.id);
      if (card) this._scratchSummary(st, card);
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
    inp.addEventListener('blur', () => ScratchRecipe.endBurst(s.hist, burst));
    wrap.appendChild(inp);
    return wrap;
  },

  // Show step `i`'s result in its card. The states, and what each shows:
  //
  //   ok       the result, editable; the foot: tick, note, size
  //   disabled its input, read-only; "Off: passes its input on."
  //   needs    the last result, stale; the empty field outlined; "Needs a key."
  //   error    the last result, stale; red border; the message, red
  //   waiting  the last result, stale; "Waiting for step 2."
  //   running  the last result, stale (from the moment the run that will
  //            replace it is asked for); "…", shown after a moment by
  //            the CSS. A step whose hand edit makes the run keeps the
  //            analyst's text, editable, with no selection actions and
  //            Copy, Download and Open off.
  //
  // Stale: the text the card already shows, dimmed and read-only, with
  // no selection actions and Copy, Download and Open off. A step that
  // never had a result has no box. Everything that changes with the
  // state is under the output, so the output itself does not move.
  _scratchPaintResult(s, i) {
    const st = s.recipe.steps[i];
    const card = st && s.cards.get(st.id);
    if (!card) return;
    const num = String(i + 1);
    card.num.textContent = num;
    card.on.setAttribute('aria-label', 'Step ' + num + ' on');
    const r = s.results[i];
    const E = (t, c, x) => this._scratchEl(t, c, x);
    // A run is to replace this result: it is not the step's any more.
    const pending = i >= s.staleFrom;
    // The analyst's own text, from a hand edit that run carries.
    const own = pending && s.held === st.id && !!(card.box && card.box.ta);
    card.pending = pending;
    card.own = own;
    const state = pending || !r ? 'running' : r.status === 'error' && r.needs ? 'needs' : r.status;
    const fresh = !pending && r && (r.status === 'ok' || r.status === 'disabled') ? r.value : null;
    card.el.classList.toggle('is-error', state === 'error');
    card.el.classList.toggle('is-needs', state === 'needs');
    card.el.classList.toggle('is-waiting', state === 'waiting');
    for (const [key, field] of card.inputs) field.classList.toggle('is-needed', state === 'needs' && r.param === key);
    // Hand-edit badge.
    const n = st.edit ? st.edit.splices.length : 0;
    card.editBadge.classList.toggle('hidden', !n);
    if (n) {
      card.editBadge.replaceChildren(E('span', null, 'edited by hand' + (n > 1 ? ' · ' + n + ' edits' : '')));
      const undo = E('button', 'sp-badge-act', 'Undo');
      undo.type = 'button';
      undo.title = 'Undo the last hand edit of this output';
      undo.addEventListener('click', (e) => {
        e.stopPropagation();
        const k = this._scratchIndex(s, st);
        this._scratchMark(s, 'undo the last hand edit of step ' + (k + 1), { about: st.id, at: k });
        ScratchRecipe.undoEdit(st);
        this._scratchRun(s, 0);
        this._scratchPaintResult(s, this._scratchIndex(s, st));
      });
      const all = E('button', 'sp-badge-act', 'Revert');
      all.type = 'button';
      all.title = 'Drop every hand edit of this output';
      all.addEventListener('click', (e) => {
        e.stopPropagation();
        const k = this._scratchIndex(s, st);
        this._scratchMark(s, 'revert the hand edits of step ' + (k + 1), { about: st.id, at: k });
        st.edit = null;
        this._scratchRun(s, 0);
        this._scratchPaintResult(s, this._scratchIndex(s, st));
      });
      card.editBadge.appendChild(undo);
      card.editBadge.appendChild(all);
    }
    // Output: a new result replaces the text in place; without one the
    // last stays, stale.
    if (fresh) this._scratchShowValue(s, st, card, fresh, r.status === 'ok' && st.enabled);
    else if (card.box && card.box.ta && !own) card.box.ta.readOnly = true;
    card.el.classList.toggle('is-stale', !fresh && !own && !!card.box);
    this._scratchFootState(s, card, state, r, fresh);
    // XOR candidates (after the foot): those of the last result, stale
    // with it.
    const info = fresh && r.status === 'ok' && fresh.info;
    if (fresh && card.extraFor !== fresh) {
      card.extraFor = fresh;
      card.extra.replaceChildren();
      if (info && Array.isArray(info.candidates)) card.extra.appendChild(this._scratchCands(s, st, info.candidates));
    }
    for (const b of card.extra.querySelectorAll('button')) b.disabled = !fresh;
    const ta = card.box && card.box.ta;
    if (ta) ta.setAttribute('aria-label', 'Output of step ' + num);
    const bar = s.els.selBar;
    if (bar && bar._card === card && (!ta || ta.readOnly || pending)) this._scratchSelHide(s);
    // The foot may have changed height: an expanded box makes room for it.
    if (card.box && s.sizes.get(card.key) === 'expand') this._scratchExpandTo(s, card);
    // A new step: on screen once it has a result, and so its height.
    if (r && !pending && s.reveal === st.id && s.root && s.root.isConnected) {
      s.reveal = 0;
      this._scratchInView(s, card.el);
    }
  },

  // The left of a card's foot: the step's state in a line. A time is
  // shown when the step took long enough for it to matter.
  _scratchFootState(s, card, state, r, value) {
    const el = card.status;
    el.className = 'sp-step-status';
    el.removeAttribute('title');
    let text;
    switch (state) {
      case 'running': el.classList.add('is-running'); text = '…'; break;
      case 'error': el.classList.add('is-error'); text = r.error; break;
      case 'needs': el.classList.add('is-needs'); text = r.error; break;
      case 'waiting': el.classList.add('is-waiting'); text = 'Waiting for step ' + (r.waitingFor + 1) + '.'; break;
      case 'disabled': el.classList.add('is-off'); text = 'Off: passes its input on.'; break;
      default: {
        el.classList.add('is-ok');
        const parts = [];
        const note = value && value.note;
        if (note) parts.push(String(note).replace(/\.$/, ''));
        // Once per value: it reads all of it.
        if (card.sizeFor !== value) { card.sizeFor = value; card.sizeText = this._scratchSize(value); }
        parts.push(card.sizeText);
        if (r.ms >= ScratchUI.SHOW_MS) parts.push(r.ms.toLocaleString() + ' ms');
        text = parts.join(' · ');
        el.title = text;
      }
    }
    if (el.textContent !== text) el.textContent = text;
    for (const b of card.btns) b.disabled = !value;
  },

  // The XOR brute force's candidate keys, each a button that makes the
  // step a plain XOR with that key.
  _scratchCands(s, st, candidates) {
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const list = E('div', 'sp-cands');
    for (const c of candidates) {
      const row = E('button', 'sp-cand');
      row.type = 'button';
      row.title = 'Make this step a plain XOR with key 0x' + c.keyHex;
      row.appendChild(E('code', 'sp-cand-key', '0x' + c.keyHex));
      row.appendChild(E('span', 'sp-cand-score', String(c.score)));
      row.appendChild(E('code', 'sp-cand-prev', c.preview));
      row.addEventListener('click', (e) => {
        e.stopPropagation();
        const k = this._scratchIndex(s, st);
        this._scratchMark(s, 'XOR with key 0x' + c.keyHex + ' at step ' + (k + 1), { about: st.id, at: k });
        st.op = 'xor';
        st.params = ScratchOps.defaults(ScratchOps.BY_ID.get('xor'), { key: c.keyHex, keyFormat: 'hex' });
        this._scratchRebuildCard(s, st);
        this._scratchRun(s, 0);
        const now = s.cards.get(st.id);
        if (now) now.el.focus({ preventScroll: true });
      });
      list.appendChild(row);
    }
    return list;
  },

  // The analyst changed step `st`'s output to `text`.
  _scratchEdit(s, st, text) {
    const i = ScratchRecipe.indexOf(s.recipe, st.id);
    const r = s.results[i];
    if (!r || r.status !== 'ok') return;
    const before = ScratchOps.view(r.value);
    if (before.kind !== 'text') return;
    // The text the edit was made on: the result, or the analyst's text
    // from an edit before it whose run has not reached the step yet.
    const card = s.cards.get(st.id);
    const ta = card && card.box && card.box.ta;
    const was = ta && typeof ta._shown === 'string' ? ta._shown : before.text;
    this._scratchMarkEdit(s, st, card, was, text);
    ScratchRecipe.recordEdit(st, was, text);
    if (ta) ta._shown = text;
    this._scratchRun(s, 0, st.id);
  },

  // ── Selection: decode part of an output in place ─────────────────────
  //
  // The selection actions belong to the text area that has focus and a
  // selection: they take the place of the state in its card's foot, and
  // the foot sticks to the bottom of the column while they are there.
  // They go when the selection collapses or focus leaves for anything
  // but them and the picker they open. One row for the scratchpad, built
  // once; its count is written as the selection changes.

  _scratchSelBarBuild(s) {
    const bar = this._scratchEl('div', 'sp-selbar hidden');
    bar.setAttribute('role', 'toolbar');
    bar.setAttribute('aria-label', 'Selection');
    bar._label = this._scratchEl('span', 'sp-selbar-label');
    bar.appendChild(bar._label);
    const apply = (op, params, mode) => this._scratchApplySel(s, op, params, mode);
    const add = (b) => {
      // Pressing a button leaves focus, and so the selection, in the text area.
      b.addEventListener('mousedown', (e) => e.preventDefault());
      bar.appendChild(b);
    };
    const quick = [['from-base64', 'Base64'], ['from-hex', 'Hex'], ['char-codes', 'Char codes'], ['unescape', 'Unescape'], ['url-decode', 'URL'], ['reverse', 'Reverse'], ['fold-concat', 'Fold +']];
    for (const [op, label] of quick) {
      add(this._scratchBtn(label, ScratchOps.BY_ID.get(op).label + ' — replace the selection with the result, in place', () => apply(op, {}, 'replace'), { cls: 'sp-mini' }));
    }
    add(this._scratchBtn('Decode with…', 'Pick any operation for the selection (' + this._scratchAlt() + '+D)', (e) => this._scratchPicker(s, e.currentTarget, { selection: true }), { cls: 'sp-mini', icon: 'chevron-down' }));
    add(this._scratchBtn('Keep only this', 'A step that keeps only the selection', () => apply('keep', {}, 'extract'), { cls: 'sp-mini' }));
    bar._ta = null;
    bar._step = null;
    bar._card = null;
    return bar;
  },

  // Show the selection actions for the focused text area's selection, or
  // take them away.
  _scratchSelSync(s) {
    const bar = s.els && s.els.selBar;
    if (!bar) return;
    if (!s.root.isConnected) { this._scratchSelHide(s); return; }
    const a = document.activeElement;
    // On one of its buttons, or choosing an operation for the selection.
    if (bar._card && (bar.contains(a) || (this._scratchPickerEl && this._scratchPickerEl._sel))) return;
    const ta = a && a.tagName === 'TEXTAREA' && a.classList.contains('sp-text') && !a.readOnly && s.root.contains(a) ? a : null;
    const cardEl = ta && ta.closest('.sp-card');
    let st = null, card = null;
    if (cardEl && cardEl === s.inCard.el) card = s.inCard;
    else if (cardEl) {
      st = s.recipe.steps.find(x => String(x.id) === cardEl.dataset.stepId) || null;
      card = st ? s.cards.get(st.id) : null;
    }
    if (!card || !card.box || card.box.ta !== ta || ta.selectionEnd <= ta.selectionStart || card.pending) { this._scratchSelHide(s); return; }
    const label = 'Selection · ' + (ta.selectionEnd - ta.selectionStart).toLocaleString() + ' chars';
    if (bar._label.textContent !== label) bar._label.textContent = label;
    bar._ta = ta;
    bar._step = st;
    if (bar._card !== card) {
      this._scratchSelHide(s);
      card.left.appendChild(bar);
      bar._card = card;
    }
    bar.classList.remove('hidden');
    card.el.classList.add('has-sel');
  },

  // Take the selection actions away, and the picker they opened with
  // them: what it would apply to may be stale.
  _scratchSelHide(s) {
    const bar = s.els && s.els.selBar;
    if (!bar) return;
    const card = bar._card;
    bar.classList.add('hidden');
    if (card) card.el.classList.remove('has-sel');
    bar._card = null;
    bar._ta = null;
    bar._step = null;
    const p = this._scratchPickerEl;
    if (p && p._sel) {
      const had = p.contains(document.activeElement);
      this._scratchClosePicker(false);
      if (had && card && card.el.isConnected) card.el.focus({ preventScroll: true });
    }
  },

  // A new step after the selection's step that works on the selection.
  _scratchApplySel(s, op, params, mode) {
    const bar = s.els.selBar;
    const ta = bar && bar._ta;
    // Only on a box that still has the selection actions: not a stale one.
    if (!ta || !ta.isConnected || ta.readOnly || !bar._card || bar._card.pending) return;
    const start = ta.selectionStart, end = ta.selectionEnd;
    if (end <= start) return;
    const index = this._scratchIndex(s, bar._step);
    if (bar._step && index < 0) return;
    // Commit a hand edit still waiting for its pause first.
    if (ta.value !== ta._shown) {
      if (index < 0) {
        s.recipe.input = ScratchOps.text(ta.value);
        s.inCard.shown = s.recipe.input;
        if (s.inCard.box) s.inCard.box.text = ta.value;
      } else {
        const st = s.recipe.steps[index];
        const r = s.results[index];
        if (st && r && r.status === 'ok') {
          const was = typeof ta._shown === 'string' ? ta._shown : ScratchOps.view(r.value).text || '';
          this._scratchMarkEdit(s, st, s.cards.get(st.id), was, ta.value);
          ScratchRecipe.recordEdit(st, was, ta.value);
        }
      }
      ta._shown = ta.value;
    }
    const text = ta.value.slice(start, end);
    this._scratchSelHide(s);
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
    // The selection actions it was opened from: still wanted?
    const s = this._scratchCurrent;
    if (p._sel && s) this._scratchLater(() => this._scratchSelSync(s), 0);
  },

  // `opts.selection`: apply to the selection of the output that has one.
  _scratchPicker(s, anchor, opts) {
    const o = opts || {};
    if (this._scratchPickerEl) { this._scratchClosePicker(true); return; }
    const E = (t, c, x) => this._scratchEl(t, c, x);
    const pop = E('div', 'sp-picker');
    pop._sel = !!o.selection;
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
    // A step that needs a parameter has not failed.
    const errs = s.results.filter(r => r && r.status === 'error' && !r.needs).length;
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
    // Not the last result of a step a run is to replace.
    const running = index >= s.staleFrom;
    const value = this._scratchOutput(s, index);
    side.replaceChildren();
    side.classList.remove('is-stale');
    // The value it lists (the input's: stale once the input changes).
    side._for = index < 0 ? value : null;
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
    if (!iocs.length) iocBox.appendChild(E('p', 'sp-side-empty', value ? 'No URL, IP, domain or path yet.' : running ? 'Running…' : 'No output.'));
    const list = E('ul', 'sp-ioc-list');
    for (const r of iocs.slice(0, 200)) {
      const li = E('li', 'sp-ioc sp-ioc-' + r.type);
      li.appendChild(E('span', 'sp-ioc-type', r.label));
      const v = E('code', 'sp-ioc-val', r.value);
      li.appendChild(v);
      li.title = 'Click to copy';
      li.addEventListener('click', () => { if (!side.classList.contains('is-stale')) this._copyToClipboard(r.value); });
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

  // ── History: undo and redo ─────────────────────────────────────────────

  // The label of an operation, for the history.
  _scratchOpLabel(op) {
    const def = ScratchOps.BY_ID.get(op);
    return def ? def.label : String(op);
  },

  // Record the steps as they are, before a change (`label` names it; see
  // ScratchRecipe.record for `opts`). Returns the new entry, or null when
  // the change joined the one before it (a burst) or was not kept. One
  // the history cannot hold is still made, and the analyst is told that
  // it cannot be undone; so are the oldest changes the byte budget made
  // go to keep it (the bound of entries drops one for one, unsaid).
  _scratchMark(s, label, opts) {
    if (!s.hist) return null;
    if (s.histMsg) {
      if (s.lastMsg === s.histMsg) s.lastMsg = null;
      s.histMsg = null;
    }
    const res = ScratchRecipe.record(s.hist, s.recipe, label, opts);
    if (!res.kept) {
      const msg = 'This change is too large for the undo history (' + label + '): it cannot be undone, nor can the changes before it.';
      this._scratchStatus(s, msg);
      this._toast(msg, 'info');
    } else if (res.dropped) {
      const msg = 'To keep this change (' + label + ') in the undo history, ' + this._scratchDroppedText(res.dropped);
      this._scratchStatus(s, msg);
      this._toast(msg, 'info');
    }
    this._scratchHistButtons(s);
    return res.kept && !res.joined ? res.entry : null;
  },

  // What the byte budget of the history made go to keep a change.
  _scratchDroppedText(n) {
    return (n === 1 ? 'the oldest change went: it' : 'the ' + n + ' oldest changes went: they') + ' can no longer be undone.';
  },

  // A hand edit of step `st` from `was` to `text`: an entry for each new
  // splice, none for typing on (the splice it joins has its entry).
  _scratchMarkEdit(s, st, card, was, text) {
    if (was === text) return;
    if (card && !ScratchRecipe.editJoins(st, was, text)) card.editSeq++;
    const k = this._scratchIndex(s, st);
    this._scratchMark(s, 'hand edit of step ' + (k + 1) + ', ' + this._scratchOpLabel(st.op),
      { about: st.id, at: k, burst: 'e:' + st.id + ':' + (card ? card.editSeq : 0) });
  },

  _scratchHistButtons(s) {
    const els = s.els;
    if (!els || !els.undoBtn) return;
    const h = s.hist;
    const mac = this._scratchIsMac();
    const u = h.past[h.past.length - 1];
    const r = h.future[h.future.length - 1];
    els.undoBtn.disabled = !u;
    els.redoBtn.disabled = !r;
    els.undoBtn.title = u ? 'Undo: ' + u.label + ' (' + (mac ? 'Cmd+Z' : 'Ctrl+Z') + ')' : 'Nothing to undo';
    els.redoBtn.title = r ? 'Redo: ' + r.label + ' (' + (mac ? 'Cmd+Shift+Z' : 'Ctrl+Y') + ')' : 'Nothing to redo';
  },

  // Undo (or redo) the last change to the steps. The cards follow the
  // steps as after any change: a card is kept while its step is there
  // (its fields written again), built again when its operation changed,
  // built for a step that comes back; the chain re-runs from the first
  // step that changed, and the card the change was about gets focus.
  _scratchUndo(s, redo) {
    if (!s.root || !s.hist) return;
    // Typing still waiting for its pause is a change of its own, first.
    const a = document.activeElement;
    if (a && typeof a._scratchFlush === 'function' && s.root.contains(a)) a._scratchFlush();
    const h = s.hist;
    if (!(redo ? h.future.length : h.past.length)) {
      // A key pressed with nothing to do says so (the button is off).
      const none = redo ? 'Nothing to redo.' : 'Nothing to undo.';
      this._scratchStatus(s, none);
      s.histMsg = none;
      return;
    }
    this._scratchClosePicker(false);
    this._scratchSelHide(s);
    const prev = new Map(s.recipe.steps.map((st, i) => [st.id, s.results[i]]));
    const done = redo ? ScratchRecipe.redo(h, s.recipe) : ScratchRecipe.undo(h, s.recipe);
    if (!done) return;
    // Each result goes with its step; the run keeps those still good.
    s.results = s.recipe.steps.map(st => prev.get(st.id));
    s.held = null;
    s.escFrom = null;
    if (done.input) this._scratchFillInput(s);
    for (const st of s.recipe.steps) {
      const card = s.cards.get(st.id);
      if (!card) continue;
      if (card.op !== st.op || card.scopeKey !== JSON.stringify(st.scope || null)) this._scratchSwapCard(s, st);
      else this._scratchSyncCard(s, st, card);
    }
    let at = done.about == null ? -1 : ScratchRecipe.indexOf(s.recipe, done.about);
    if (done.about != null && at < 0) at = Math.max(-1, Math.min(done.at, s.recipe.steps.length - 1));
    s.current = at;
    // A step that comes back: on screen once it has its result.
    s.reveal = at >= 0 && !s.cards.has(s.recipe.steps[at].id) ? s.recipe.steps[at].id : 0;
    this._scratchRenderSteps(s);
    this._scratchRun(s, 0);
    const el = this._scratchCardEl(s, s.current);
    if (el && s.root.isConnected) {
      el.focus({ preventScroll: true });
      this._scratchInView(s, el);
    }
    let msg = (redo ? 'Redone: ' : 'Undone: ') + done.label + '.';
    if (!done.kept) {
      // What went with it: the entries behind it, on its own side.
      const n = done.lost || 0;
      msg += ' It is too large to keep for ' + (redo ? 'undo' : 'redo') + ': it cannot be ' + (redo ? 'undone' : 'redone') +
        (n ? ', nor can the ' + (n === 1 ? 'change ' : n + ' changes ') + (redo ? 'before' : 'after') + ' it' : '') + '.';
      this._toast(msg, 'info');
    } else if (done.dropped) {
      // A redo kept its undo entry by dropping the oldest (an undo never does).
      msg += ' To keep it for undo, ' + this._scratchDroppedText(done.dropped);
      this._toast(msg, 'info');
    }
    this._scratchStatus(s, msg);
    s.histMsg = msg;
    this._scratchHistButtons(s);
  },

  // ── Keyboard ──────────────────────────────────────────────────────────
  //
  // One listener on the document while a scratchpad is shown. It acts
  // when focus is inside the scratchpad or on the page's body, and no
  // dialog or menu of the page is open. A key that edits or types text
  // in the field that has focus (a text area, a text input, a select) is
  // never a shortcut: Backspace and the arrows are the field's own, and
  // on macOS so are the Option letters (Option types there). Ctrl+Z is
  // the field's own only in one that can be typed in (_scratchIsTextField);
  // in a read-only output or parameter, or on a select, it is the recipe's.
  //
  //   Alt+N / A / O / D   add a step, Auto, open in analyser, decode the
  //                       selection (in a field too, not on macOS)
  //   Alt+Up / Down       previous / next card; Up / Down on a card too
  //   Alt+Shift+Up / Down move the step
  //   Alt+Backspace       remove the step; Delete / Backspace on a card too
  //   Enter on a card     into the field Esc left, else its first
  //                       parameter, else its output
  //   Esc                 closes the picker; else leaves a field for its card
  //   Ctrl/Cmd+Z, Ctrl/Cmd+Shift+Z, Ctrl+Y   undo, redo
  //
  // A chord with AltGraph (or Ctrl with Alt: AltGr on Windows) and text
  // being composed (an input method) are never shortcuts. A key held
  // down removes one step, not one for each repeat.

  // macOS or iOS: the one place the scratchpad asks (a test overrides it
  // on the app).
  _scratchIsMac() {
    const n = typeof navigator !== 'undefined' ? navigator : null;
    if (!n) return false;
    const p = (n.userAgentData && n.userAgentData.platform) || n.platform || '';
    return /mac|iphone|ipad|ipod/i.test(p);
  },

  _scratchAlt() {
    return this._scratchIsMac() ? 'Option' : 'Alt';
  },

  // The keyboard button: Settings, Help, at the scratchpad's keys.
  _scratchKeysHelp() {
    this._openSettingsDialog('help');
    const h = document.getElementById('help-scratch-keys');
    if (h) h.scrollIntoView({ block: 'start' });
  },

  // A dialog or a menu of the page is open (not the picker).
  _scratchPageOverlay(s) {
    const sel = '.settings-overlay, .help-overlay, .yara-overlay, [role="dialog"], [role="alertdialog"], [role="menu"]';
    for (const el of document.querySelectorAll(sel)) {
      if (s.root.contains(el)) continue;
      if (el.classList.contains('hidden') || !el.getClientRects().length) continue;
      return true;
    }
    return false;
  },

  // A field that takes typed text or arrows: a text area, a text input,
  // a select.
  _scratchIsField(el) {
    if (!el) return false;
    const tag = el.tagName;
    if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
    if (tag !== 'INPUT') return false;
    return !/^(?:checkbox|radio|button|submit|reset|file|range|color|image)$/i.test(el.type || '');
  },

  // The browser's own undo or redo key (Ctrl or Cmd with Z, Shift or not;
  // Ctrl+Y), whichever platform this is.
  _scratchNativeUndoKey(e) {
    if (e.altKey || e.ctrlKey === e.metaKey) return false;
    const k = (e.key || '').toLowerCase();
    return k === 'z' || (k === 'y' && e.ctrlKey && !e.shiftKey);
  },

  // A field whose own undo the browser's undo key is: a text area or a
  // text input that can be typed in, an editable element. (The browser
  // keeps one undo list for the page: in a read-only field the key would
  // undo typing elsewhere.)
  _scratchIsTextField(el) {
    if (!el) return false;
    if (el.isContentEditable) return true;
    return el.tagName !== 'SELECT' && !el.readOnly && !el.disabled && this._scratchIsField(el);
  },

  _scratchKey(s, e) {
    if (this._scratchCurrent !== s || !s.root || !s.root.isConnected || e.defaultPrevented) return;
    if (e.isComposing || e.keyCode === 229) return;
    const a = document.activeElement;
    // While the scratchpad is shown, the browser's own undo is left to a
    // text field that has focus: with focus anywhere else (a page
    // control, under a dialog or a menu, the body) it would undo typing
    // in a field of the scratchpad behind it. An undo key the scratchpad
    // does not take below is stopped here, at the end of this call.
    // (Chromium keeps one undo list for the page: in a text field with
    // nothing of its own to undo, the browser's undo still reaches typing
    // in another field. That one is the field's, and is left alone.)
    const stopUndo = this._scratchNativeUndoKey(e) && !this._scratchIsTextField(a);
    try {
      this._scratchKeyAct(s, e, a);
    } finally {
      if (stopUndo && !e.defaultPrevented) e.preventDefault();
    }
  },

  _scratchKeyAct(s, e, a) {
    const inside = !!a && s.root.contains(a);
    if (!inside && a && a !== document.body && a !== document.documentElement) return;
    const field = inside && this._scratchIsField(a);
    const textField = inside && this._scratchIsTextField(a);
    const picker = this._scratchPickerEl;
    const inPicker = !!picker && picker.contains(a);
    const cardEl = inside && !inPicker ? a.closest('.sp-card') : null;
    const onCard = !!cardEl && a === cardEl;
    const altGr = !!(e.getModifierState && e.getModifierState('AltGraph'));
    const mac = this._scratchIsMac();
    const plain = !e.altKey && !e.ctrlKey && !e.metaKey;
    const st = s.recipe.steps[s.current];
    let act = null;
    if (e.key === 'Escape' && plain && !e.shiftKey) {
      if (picker) act = () => this._scratchClosePicker(true);
      else if (field && cardEl) act = () => { s.escFrom = a; cardEl.focus({ preventScroll: true }); };
    } else if (altGr) {
      // AltGr types: never a shortcut.
    } else if (e.altKey && !e.ctrlKey && !e.metaKey) {
      // Option types letters on macOS: in a field they are its own.
      const letters = !e.shiftKey && (!(field || inPicker) || !mac);
      switch (e.code) {
        case 'KeyN': if (letters) act = () => this._scratchPicker(s, s.root.querySelector('.sp-add'), {}); break;
        case 'KeyA': if (letters && !inPicker) act = () => this._scratchAuto(s); break;
        case 'KeyO': if (letters && !inPicker) act = () => this._scratchOpenOutput(s, s.current); break;
        case 'KeyD': if (letters && !inPicker) act = () => this._scratchDecodeKey(s); break;
        case 'ArrowUp':
        case 'ArrowDown': {
          if (field || inPicker) break;
          const d = e.code === 'ArrowUp' ? -1 : 1;
          if (e.shiftKey) { if (st) act = () => this._scratchMoveStep(s, st.id, d); }
          else act = () => this._scratchGo(s, s.current + d);
          break;
        }
        case 'Backspace': if (!field && !inPicker && !e.shiftKey && !e.repeat && st) act = () => this._scratchRemoveStep(s, st.id); break;
        default: break;
      }
    } else if (!e.altKey && (mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey)) {
      // Undo and redo of the recipe; in a field that can be typed in,
      // the field's own.
      const k = (e.key || '').toLowerCase();
      if (!textField && !inPicker) {
        if (k === 'z') act = () => this._scratchUndo(s, e.shiftKey);
        else if (k === 'y' && !mac && !e.shiftKey) act = () => this._scratchUndo(s, true);
      }
    } else if (plain && onCard && !e.shiftKey) {
      const cst = cardEl === s.els.inputCard ? null : s.recipe.steps.find(x => String(x.id) === cardEl.dataset.stepId) || null;
      if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
        const i = this._scratchIndex(s, cst);
        act = () => this._scratchGo(s, i + (e.key === 'ArrowUp' ? -1 : 1));
      } else if ((e.key === 'Delete' || e.key === 'Backspace') && cst && !e.repeat) act = () => this._scratchRemoveStep(s, cst.id);
      else if (e.key === 'Enter') act = () => this._scratchEnterCard(s, cardEl);
    }
    if (act && !this._scratchPageOverlay(s)) {
      e.preventDefault();
      e.stopPropagation();
      act();
      return;
    }
    // A letter typed in a select picks an option: not the page's keys.
    if (plain && inside && a.tagName === 'SELECT') e.stopPropagation();
  },

  // Make card `index` current (-1: the input) and give it focus.
  _scratchGo(s, index) {
    this._scratchSelect(s, index);
    const el = this._scratchCardEl(s, s.current);
    if (!el) return;
    if (s.escFrom && !el.contains(s.escFrom)) s.escFrom = null;
    el.focus({ preventScroll: true });
    this._scratchInView(s, el);
  },

  // Enter on a card: back into the field Esc left it from, else its
  // first parameter, else its output's text area.
  _scratchEnterCard(s, cardEl) {
    const back = s.escFrom;
    s.escFrom = null;
    const usable = (el) => !!el && el.isConnected && cardEl.contains(el) && !el.disabled && el.getClientRects().length > 0;
    let to = usable(back) ? back : null;
    if (!to) {
      for (const el of cardEl.querySelectorAll('.sp-params input, .sp-params select')) {
        if (usable(el)) { to = el; break; }
      }
    }
    if (!to) {
      const ta = cardEl.querySelector('.sp-out textarea');
      if (usable(ta)) to = ta;
    }
    if (to) to.focus({ preventScroll: true });
  },

  // Alt+D: the picker for the selection, when an output has one.
  _scratchDecodeKey(s) {
    const bar = s.els.selBar;
    if (bar && !bar.classList.contains('hidden')) this._scratchPicker(s, bar, { selection: true });
    else this._toast('Select part of an output first', 'info');
  },
});
