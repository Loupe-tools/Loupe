'use strict';
// ════════════════════════════════════════════════════════════════════════════
// lazy-vendors.js — compile heavy renderer vendors on first use.
//
// SheetJS, pdf.js, pdf.worker, and highlight.js are megabytes of
// JavaScript that a drop of a .ps1 never needs. The build emits them
// as `<script type="text/plain" id="loupe-lazy-…">` so the HTML parser
// does not compile them during startup. `LoupeLazy.ensure(group)`
// copies the text into a real inline script and appends it; it is not
// `eval`. The CSP allows that script by hash: `script-src` lists the
// SHA-256 of each slot's text (scripts/build/csp.py), so the text must be
// injected exactly as the slot holds it.
//
// Append is synchronous for classic scripts, so the vendor global
// (`XLSX`, `pdfjsLib`, `hljs`) exists when `ensure` returns.
// pdf.js must see `pdfjsWorker` already defined, so the `pdf` group
// injects the worker slot first.
// ════════════════════════════════════════════════════════════════════════════

const LoupeLazy = {
  _groups: {
    xlsx: ['xlsx'],
    pdf: ['pdf-worker', 'pdf'],
    hljs: ['hljs'],
  },
  _done: Object.create(null),

  ensure(group) {
    const names = this._groups[group];
    if (!names) return;
    if (typeof document === 'undefined' || !document.getElementById) return;
    for (let i = 0; i < names.length; i++) {
      const name = names[i];
      if (this._done[name]) continue;
      const slot = document.getElementById('loupe-lazy-' + name);
      if (!slot) {
        // Already executed by an older bundle, or a unit test that
        // stubbed the global. Missing slot + missing global is a
        // build mistake — throw so a PDF/XLSX open fails loudly
        // instead of rendering a blank viewer.
        if (_loupeLazyGlobalPresent(name)) {
          this._done[name] = true;
          continue;
        }
        throw new Error('LoupeLazy: missing slot loupe-lazy-' + name);
      }
      const code = slot.textContent;
      // Drop the source text so the multi-megabyte string is not
      // retained next to the compiled script.
      slot.textContent = '';
      const s = document.createElement('script');
      s.textContent = code;
      (document.head || document.documentElement).appendChild(s);
      this._done[name] = true;
    }
  },
};

function _loupeLazyGlobalPresent(name) {
  if (name === 'xlsx') return typeof XLSX !== 'undefined';
  if (name === 'pdf') return typeof pdfjsLib !== 'undefined';
  if (name === 'pdf-worker') return typeof pdfjsWorker !== 'undefined';
  if (name === 'hljs') return typeof hljs !== 'undefined';
  return false;
}
