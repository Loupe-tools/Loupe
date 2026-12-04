'use strict';
// ════════════════════════════════════════════════════════════════════════════
// a3x-renderer.js — a compiled AutoIt script on its own (`.a3x`): the data
// Aut2Exe adds to its interpreter stub, without the stub. Detected by its
// header (the 16-byte signature, "AU3!" and a generation, and a first entry
// that decrypts), whatever the file is called.
//
// The analysis (`analyzeForSecurity`) is AutoItScript's
// (src/renderers/autoit-script.js), as for a compiled program: the script
// (source text rebuilt from its tokens, `script.au3`) and the files it
// carries for FileInstall are files inside this one, which the contents
// scan analyses (the indicator sweep, the decoders and YARA read the
// script there); what it is goes on the report node (`autoitInfo`).
//
// The view shows the cards of AutoItView: what the file is, the script,
// the files inside and the entries.
// ════════════════════════════════════════════════════════════════════════════

class A3xRenderer {

  analyzeForSecurity(buffer /* , fileName */) {
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);
    const f = { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} };
    f.metadata['Format'] = 'Compiled AutoIt script (.a3x)';
    const m = AutoItScript.apply(f, bytes, { format: 'a3x' });
    if (!m || !m.format) analysisIncomplete(f, 'the compiled AutoIt script could not be read', (m && m.problems.join('; ')) || 'its entries do not read', 'medium');
    this._model = m;
    this._findings = f;
    return f;
  }

  // The helpers AutoItView builds its cards with.
  _renderSection(title, el, rowCount) {
    const d = document.createElement('details');
    d.className = 'pe-section';
    d.open = !(rowCount && rowCount > 50);
    const s = document.createElement('summary');
    s.textContent = title;
    d.appendChild(s);
    d.appendChild(el);
    return d;
  }

  _buildTable(headers, rows) {
    const t = document.createElement('table');
    t.className = 'pe-table';
    const thead = document.createElement('thead');
    const hr = document.createElement('tr');
    for (const h of headers) { const th = document.createElement('th'); th.textContent = h; hr.appendChild(th); }
    thead.appendChild(hr);
    t.appendChild(thead);
    const tb = document.createElement('tbody');
    for (const r of rows) {
      const tr = document.createElement('tr');
      for (const c of r) { const td = document.createElement('td'); td.textContent = c === null || c === undefined ? '—' : String(c); tr.appendChild(td); }
      tb.appendChild(tr);
    }
    t.appendChild(tb);
    return t;
  }

  _addSearchBar(container, getItems, placeholder) {
    if (typeof PeRenderer !== 'undefined') PeRenderer.prototype._addSearchBar.call(this, container, getItems, placeholder);
  }

  render(buffer /* , fileName */) {
    const f = this._findings || this.analyzeForSecurity(buffer);
    const m = this._model;
    const wrap = document.createElement('div');
    wrap.className = 'pe-view a3x-view';
    if (m) {
      const members = (Array.isArray(f._innerFiles) ? f._innerFiles : []).filter(e => e && e._au3);
      for (const c of AutoItView.sections(m, this, { members })) wrap.appendChild(c);
    } else {
      const p = document.createElement('div');
      p.className = 'pe-rich-info';
      p.textContent = 'The compiled AutoIt script could not be read.';
      wrap.appendChild(p);
    }
    // The view's text is a line naming the file, not the script: the
    // script is analysed as script.au3, a file inside this one, in the
    // page, the contents scan and the Node build alike (an empty `_rawText`
    // would make the view sweep the preview's text).
    wrap._rawText = lfNormalize('Compiled AutoIt script' + (m && m.format ? ' (' + m.format + ')' : ''));
    return wrap;
  }
}

if (typeof window !== 'undefined') window.A3xRenderer = A3xRenderer;
