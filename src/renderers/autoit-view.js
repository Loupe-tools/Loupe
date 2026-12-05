'use strict';
// ════════════════════════════════════════════════════════════════════════════
// autoit-view.js — how a compiled AutoIt script looks in a view: the cards
// of the PE view (`findings.autoitInfo`, src/renderers/autoit-script.js)
// and of a bare `.a3x` (src/renderers/a3x-renderer.js). Reads the model;
// analyses nothing.
//
//   AutoItView.sections(info, r, opts)  the cards, built with the host's
//       helpers (`r._renderSection`, `r._buildTable`, `r._addSearchBar`).
//       `opts.members` are the InnerFiles entries (the script and the
//       files it carries), listed as an archive the contents scan puts its
//       verdicts on (PythonView.members).
//
// Text from the file goes in through textContent only.
// ════════════════════════════════════════════════════════════════════════════

const AutoItView = (() => {
  const fmt = (n) => (typeof n === 'number' ? n.toLocaleString('en-US') : String(n));
  const plural = (n, one, many) => fmt(n) + ' ' + (n === 1 ? one : (many || one + 's'));
  const PREVIEW_LINES = 5000;
  const KIND = Object.freeze({ script: 'the script', file: 'carried file (FileInstall)', option: 'compile option', marker: 'marker' });

  function note(text) {
    const d = document.createElement('div');
    d.className = 'pe-rich-info';
    d.textContent = text;
    return d;
  }
  function sub(title) {
    const h = document.createElement('div');
    h.className = 'pe-rich-info';
    const b = document.createElement('strong');
    b.textContent = title;
    h.appendChild(b);
    return h;
  }

  function summary(m, r) {
    const div = document.createElement('div');
    const rows = [];
    if (m.format) {
      rows.push(['Format', m.generation]);
      const w = m.where || {};
      rows.push(['Where', w.label + ' — ' + fmt(w.size || 0) + ' B at offset 0x' + (w.offset || 0).toString(16) + (w.trailer ? ', ends with "' + w.trailer + '"' : '')]);
      rows.push(['Signature', m.signature === 'standard' ? 'standard' : 'changed' + (m.signatureBytes ? ': ' + m.signatureBytes : '')]);
      if (m.keyMaterial) rows.push(['Key material', m.keyMaterial + (m.format === 'EA05' || m.format === 'EA04' ? ' (an MD5; its byte sum seeds the data key)' : '')]);
      const sc = m.script;
      if (sc) rows.push(['Script', (sc.kind === 'tokenised' ? 'tokenised, ' : 'source text, ') + plural(sc.lines, 'line') + ', ' + fmt(sc.bytes) + ' B unpacked' + (sc.ok ? '' : ' — not read in full')]);
      if (m.scriptCount > 1) rows.push(['Script entries', fmt(m.scriptCount) + ' (the interpreter runs one; each is analysed)']);
      if (m.groups) rows.push(['Lists of script data', m.groups.map(g => g.format + ' at byte ' + fmt(g.offset) + ' (' + g.where + ', ' + plural(g.entries, 'entry', 'entries') + ')').join('; ')]);
      if (sc && sc.stringCount) rows.push(['Strings beside the script', plural(sc.stringCount, 'string') + ' the text shows as expressions or cut: their values are in strings.txt']);
      if (m.functionCount) rows.push(['Functions', fmt(m.functionCount) + (m.functions.length ? ': ' + m.functions.slice(0, 40).join(', ') + (m.functionCount > 40 ? ', …' : '') : '')]);
      if (m.directives.length) rows.push(['Directives', m.directives.slice(0, 20).join('; ')]);
      if (m.options.length) rows.push(['Compile options', m.options.join('; ')]);
      rows.push(['Carried files', fmt(m.files)]);
      if (m.compiledPaths.length) rows.push(['Paths when compiled', m.compiledPaths.slice(0, 5).join('; ') + (m.compiledPaths.length > 5 ? '; …' : '')]);
    }
    const s = m.stub;
    if (s) {
      const bits = [];
      if (s.compiledStub) bits.push('compiled-script stub'); else if (s.interpreter) bits.push('AutoIt v3 interpreter');
      if (s.arch) bits.push(s.arch);
      if (s.console) bits.push('console');
      if (s.upx) bits.push('UPX-packed');
      if (s.compiledScript) bits.push('"' + s.compiledScript + '"');
      if (bits.length) rows.push(['Stub', bits.join(', ')]);
    }
    if (m.calls.length) rows.push(['Built-in functions called', m.calls.slice(0, 30).map(([k, n]) => k + ' ×' + fmt(n)).join(', ') + (m.calls.length > 30 ? ', …' : '')]);
    div.appendChild(r._buildTable(['Field', 'Value'], rows));
    const scs = (m.scripts && m.scripts.length) ? m.scripts : (m.script ? [m.script] : []);
    const each = (k) => [].concat(...scs.map((sc, i) => (sc[k] || []).map(x => (scs.length > 1 ? 'script entry ' + (i + 1) + ': ' : '') + x)));
    const said = (m.anomalies || []).concat(m.notes || [], m.problems || [], each('problems'), m.limits || [], each('limits'));
    if (said.length) {
      div.appendChild(sub('Notes and what was not read'));
      div.appendChild(r._buildTable(['What'], said.map(x => [x])));
    }
    return div;
  }

  function entries(m, r) {
    const rows = m.entries.map(e => [
      KIND[e.kind] || e.kind, e.name, e.path || '—', e.compressed ? 'yes' : 'no', fmt(e.stored), fmt(e.size),
      e.crcOk === null ? '—' : e.crcOk ? 'ok' : 'mismatch', e.created || '—', e.modified || '—',
    ]);
    const div = document.createElement('div');
    const table = r._buildTable(['Entry', 'Name', 'Path when compiled', 'Compressed', 'Stored', 'Size', 'Adler-32', 'Created', 'Modified'], rows);
    div.appendChild(table);
    if (rows.length > 8 && typeof r._addSearchBar === 'function') r._addSearchBar(div, () => Array.from(table.querySelectorAll('tbody tr')), 'Filter entries…');
    return div;
  }

  function scriptPreview(m) {
    const text = (m.script && m.script.text) || '';
    const box = document.createElement('div');
    // The first PREVIEW_LINES lines, found by position: a script can hold
    // millions of lines, and an array of them costs more than the text.
    let at = 0, n = 0;
    while (n < PREVIEW_LINES) { const k = text.indexOf('\n', at); if (k < 0) { at = text.length; break; } at = k + 1; n++; }
    const more = at < text.length;
    const shown = more ? text.slice(0, at) : text;
    box.appendChild(note('The script as source text, rebuilt from its tokens: names come back upper-cased, built-in functions, macros and keywords in their documented case; comments and layout are not stored. A token source cannot write is shown between « » (a string holding line breaks as the expression of its value). Open script.au3 in the files inside to analyse it on its own.'));
    const pre = document.createElement('pre');
    pre.className = 'pyc-text autoit-script';
    pre.textContent = shown;
    box.appendChild(pre);
    if (more) box.appendChild(note('Showing the first ' + fmt(PREVIEW_LINES) + ' lines' + (m.script.lines ? ' of ' + fmt(m.script.lines) : '') + '.'));
    return box;
  }

  function sections(m, r, opts) {
    const out = [];
    if (!m) return out;
    const title = '⚙️ AutoIt ' + (m.format ? 'compiled script · ' + m.format + (m.script ? ' · ' + plural(m.script.lines, 'line') : '') : 'v3 interpreter');
    out.push(r._renderSection(title, summary(m, r), 0, { cardId: 'autoit' }));
    if (m.script && m.script.text) out.push(r._renderSection('⚙️ AutoIt script', scriptPreview(m), 0, { cardId: 'autoit' }));
    const list = (opts && opts.members) || [];
    let anchor = null;
    if (list.length && typeof PythonView !== 'undefined') {
      const tree = PythonView.members(list, () => anchor);
      if (tree) {
        const box = document.createElement('div');
        box.appendChild(note(plural(list.length, 'file') + ' inside it: the script (script.au3), the values of the strings it shows as expressions (strings.txt, when there are any), further scripts and the files it carries for FileInstall. Each is analysed by its bytes (the script as AutoIt); click one to open it.'));
        box.appendChild(tree);
        anchor = r._renderSection('⚙️ Files inside (' + fmt(list.length) + ')', box, 0, { cardId: 'autoit' });
        out.push(anchor);
      }
    }
    if (m.entries.length) out.push(r._renderSection('⚙️ AutoIt entries (' + fmt(m.entries.length) + ')', entries(m, r), m.entries.length));
    return out;
  }

  return Object.freeze({ sections });
})();

if (typeof window !== 'undefined') window.AutoItView = AutoItView;
