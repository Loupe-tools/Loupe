'use strict';
// ════════════════════════════════════════════════════════════════════════════
// go-view.js — how a Go program's build info looks in a PE / ELF / Mach-O
// view. Reads GoBinary's model (src/renderers/go-binary.js); analyses
// nothing.
//
//   GoView.badge(g)          the words after "Go binary" in the format
//       strip: version, main package, revision (text, not HTML)
//   GoView.sections(g, r)    the cards: build info and settings, then the
//       dependencies, built with the host renderer's own helpers
//       (`r._renderSection`, `r._buildTable`, `r._addSearchBar`)
//
// Text from the file goes in through textContent only.
// ════════════════════════════════════════════════════════════════════════════

const GoView = (() => {
  const maxRows = () => (typeof RENDER_LIMITS !== 'undefined' && RENDER_LIMITS.MAX_TEXT_LINES_SMALL) || 10000;
  const fmt = (n) => (typeof n === 'number' ? n.toLocaleString('en-US') : String(n));
  const mod = (m) => (m ? m.path + (m.version ? ' ' + m.version : '') : '');

  function note(text) {
    const d = document.createElement('div');
    d.className = 'pe-rich-info';
    d.textContent = text;
    return d;
  }

  function badge(g) {
    if (!g) return [];
    const bits = [];
    if (g.version) bits.push(g.version);
    if (g.path) bits.push('path: ' + g.path);
    if (g.vcs && g.revision) bits.push(g.vcs + ': ' + g.revision.slice(0, 12));
    return bits;
  }

  function sections(g, r) {
    const out = [];
    if (!g) return out;
    const rows = GoBinary.summary(g);
    for (const [k, v] of g.settings) {
      if (k === 'vcs' || k === 'vcs.revision' || k === 'vcs.time' || k === 'vcs.modified') continue;
      rows.push([k, v]);
    }
    if (g.ignored) rows.push(['Lines Go ignores', fmt(g.ignored)]);
    const box = document.createElement('div');
    if (rows.length) box.appendChild(r._buildTable(['Field', 'Value'], rows));
    if (g.dataOnly) box.appendChild(note('The build-info marker appears only inside other data, not as a header Go reads: the build info was not read.'));
    else if (g.problem) box.appendChild(note('Not read in full: ' + g.problem + '.'));
    if (g.othersCount) {
      const lines = GoBinary.otherLines(g);
      box.appendChild(note('Go\'s reader (go version -m) does not read ' + (g.othersCount === 1 ? 'another build-info header' : fmt(g.othersCount) + ' other build-info headers') +
        ' in this program: ' + lines.join('; ') + (g.othersCount > lines.length ? '; …' : '') + '.'));
    }
    if (g.settingCount > g.settings.length) box.appendChild(note('Showing the first ' + fmt(g.settings.length) + ' of ' + fmt(g.settingCount) + ' build settings.'));
    if (g.modText) {
      const pre = document.createElement('pre');
      pre.className = 'pe-rich-info';
      pre.textContent = g.modText;
      box.appendChild(note('The module text, which Go cannot parse:'));
      box.appendChild(pre);
    }
    out.push(r._renderSection('🐹 Go Build Info', box, rows.length));
    if (g.deps.length) {
      const deps = g.deps.slice(0, maxRows()).map(d => [d.path, d.version, d.sum || '', d.replace ? mod(d.replace) : '']);
      const div = document.createElement('div');
      const table = r._buildTable(['Module', 'Version', 'Sum', 'Replaced by'], deps);
      div.appendChild(table);
      if (deps.length > 8 && typeof r._addSearchBar === 'function') {
        r._addSearchBar(div, () => Array.from(table.querySelectorAll('tbody tr')), 'Filter dependencies…');
      }
      if (g.depCount > deps.length) div.appendChild(note('Showing the first ' + fmt(deps.length) + ' of ' + fmt(g.depCount) + '.'));
      out.push(r._renderSection('🐹 Go Dependencies (' + fmt(g.depCount) + ')', div, deps.length));
    }
    return out;
  }

  return Object.freeze({ badge, sections });
})();

if (typeof window !== 'undefined') window.GoView = GoView;
