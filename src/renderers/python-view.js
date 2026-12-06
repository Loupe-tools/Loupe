'use strict';
// ════════════════════════════════════════════════════════════════════════════
// python-view.js — how Python code and a Python program packed into an
// executable look in a view. Reads the models (src/renderers/python-
// marshal.js, python-packed.js); analyses nothing.
//
//   PythonView.sections(info, r, opts)   the cards of a PE / ELF / Mach-O
//       view for a packed program (`findings.pythonInfo`), built with the
//       host renderer's own helpers (`r._renderSection`, `r._buildTable`,
//       `r._addSearchBar`). `opts.members` are its InnerFiles entries.
//   PythonView.outline(model)            a code file as text: each code
//       object with its names, imports and constants, indented by nesting.
//   PythonView.members(list, anchor)     the files inside, as an archive
//       listing the contents scan puts its verdicts on.
//
// Text from the file goes in through textContent only.
// ════════════════════════════════════════════════════════════════════════════

const PythonView = (() => {
  const maxRows = () => (typeof RENDER_LIMITS !== 'undefined' && RENDER_LIMITS.MAX_TEXT_LINES_SMALL) || 10000;
  const fmt = (n) => (typeof n === 'number' ? n.toLocaleString('en-US') : String(n));
  const plural = (n, one, many) => fmt(n) + ' ' + (n === 1 ? one : (many || one + 's'));
  const GROUP_LABEL = Object.freeze({
    entry: 'entry script', program: 'the program\'s', dependency: 'dependency', stdlib: 'standard library',
    pyinstaller: 'PyInstaller', runtime: 'Python runtime',
  });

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
  function searchable(r, headers, rows, placeholder) {
    const div = document.createElement('div');
    const cap = maxRows();
    const table = r._buildTable(headers, rows.slice(0, cap));
    div.appendChild(table);
    if (rows.length > 8 && typeof r._addSearchBar === 'function') r._addSearchBar(div, () => Array.from(table.querySelectorAll('tbody tr')), placeholder);
    if (rows.length > cap) div.appendChild(note('Showing the first ' + fmt(cap) + ' of ' + fmt(rows.length) + '.'));
    return div;
  }

  // ── A code file as text ─────────────────────────────────────────────────
  const quote = (s, max) => {
    let t = JSON.stringify(String(s));
    if (max && t.length > max) t = t.slice(0, max) + '…"';
    return t;
  };
  const sig = (n) => {
    const a = n.args || {};
    const parts = [];
    for (let i = 0; i < (a.count || 0) + (a.kwonly || 0); i++) parts.push((n.vars && n.vars[i]) || '?');
    if (a.posonly && a.posonly < parts.length) parts.splice(a.posonly, 0, '/');
    if (a.kwonly) parts.splice(parts.length - a.kwonly, 0, a.varargs ? '*' + ((n.vars && n.vars[(a.count || 0) + (a.kwonly || 0)]) || 'args') : '*');
    else if (a.varargs) parts.push('*' + ((n.vars && n.vars[a.count || 0]) || 'args'));
    if (a.varkw) parts.push('**' + ((n.vars && n.vars[(a.count || 0) + (a.kwonly || 0) + (a.varargs ? 1 : 0)]) || 'kwargs'));
    return '(' + parts.join(', ') + ')';
  };
  const HEAD = Object.freeze({ module: 'module', list: 'code objects', class: 'class', function: 'def', coroutine: 'async def', generator: 'def', lambda: 'lambda', comprehension: 'comprehension' });

  function outline(model, opts) {
    if (!model || !model.ok) return '';
    const maxLines = (opts && opts.maxLines) || 20000;
    const lines = [];
    const stack = [[model.root, 0]];
    while (stack.length && lines.length < maxLines) {
      const [n, depth] = stack.pop();
      const pad = '  '.repeat(depth);
      const head = HEAD[n.kind] || n.kind;
      let title = head + ' ' + (n.kind === 'function' || n.kind === 'coroutine' || n.kind === 'generator' ? n.qualname + sig(n) : n.kind === 'class' ? n.qualname : n.name);
      const where = [n.file, n.line ? 'line ' + n.line : ''].filter(Boolean).join(', ');
      if (where) title += '  (' + where + ')';
      lines.push(pad + title);
      if (n.imports.length) lines.push(pad + '  imports  ' + n.imports.join(', '));
      if (n.from && n.from.length) lines.push(pad + '  from-imports  ' + n.from.join(', '));
      if (n.names.length) lines.push(pad + '  names    ' + n.names.join(', '));
      if (n.strings.length) lines.push(pad + '  strings  ' + n.strings.map(s => quote(s, 300)).join(', '));
      if (n.bytes.length) lines.push(pad + '  bytes    ' + n.bytes.map(b => b.size + ' B' + (b.code ? ' (' + b.code + ' code)' : '') + ' [' + b.head + ']').join(', '));
      if (n.numbers.length) lines.push(pad + '  numbers  ' + n.numbers.join(', '));
      for (let i = n.children.length - 1; i >= 0; i--) stack.push([n.children[i], depth + 1]);
    }
    if (stack.length) lines.push('… (the rest of the code objects are not shown)');
    return lines.join('\n');
  }

  // ── The files inside ────────────────────────────────────────────────────
  function members(list, anchorRef) {
    if (typeof ArchiveTree === 'undefined' || !list || !list.length) return null;
    const byPath = new Map(list.map(e => [e.path, e]));
    return ArchiveTree.render({
      entries: list.map(e => ({ path: e.path, dir: false, size: e.size || 0 })),
      onOpen: async (a) => {
        const e = byPath.get(a.path);
        if (!e) return;
        let data = null;
        try { data = await e.read(); } catch (_) { data = null; } // loupe-allow:silent-catch — an unreadable member opens nothing; its row says so
        if (!data) return;
        const name = a.path.split('/').pop() || 'member';
        const file = new File([data], name, { type: 'application/octet-stream' });
        if (e.scriptKind) file._loupeScriptKind = e.scriptKind;
        // Carried by a program (src/exe-contents.js): as the contents scan.
        if (e.carried === true) file._loupeCarried = true;
        const host = anchorRef() || document.body;
        host.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
      },
      verdicts: true,
      expandAll: 'auto',
    });
  }

  // ── A packed program's cards ────────────────────────────────────────────
  function summary(m, r) {
    const div = document.createElement('div');
    const rows = [['Packer', m.packer + (m.version ? ' ' + m.version : '') + (m.versionEvidence && m.versionEvidence.length ? ' — ' + m.versionEvidence.join('; ') : '')]];
    if (m.python) rows.push(['Python', m.python + (m.pythonFrom ? ' (from ' + m.pythonFrom + ')' : '')]);
    if (m.pythonLibrary) rows.push(['Python library', m.pythonLibrary]);
    if (m.archive) {
      const a = m.archive;
      rows.push(['Archive', fmt(a.size) + ' B at offset 0x' + a.offset.toString(16) + ', cookie at 0x' + a.cookieOffset.toString(16)
        + (a.trailing ? ' (' + fmt(a.trailing) + ' B after it)' : '') + (a.magic === 'modified' ? ' — cookie magic changed: ' + a.magicBytes : '')]);
      rows.push(['Members', fmt(m.entries.length) + ' (' + Object.keys(m.counts).map(k => fmt(m.counts[k]) + ' ' + (k === 's' ? 'script' : k === 'b' ? 'binary' : k === 'x' ? 'data' : k === 'm' || k === 'M' ? 'module' : k === 'z' ? 'PYZ' : k === 'o' ? 'option' : k)).join(', ') + ')']);
    }
    if (m.pyz) {
      const g = m.groups || {};
      rows.push(['PYZ', m.pyz.name + ': ' + plural(m.pyz.modules.length, 'module') + ' — ' + fmt(g.program || 0) + ' the program\'s, ' + fmt(g.dependency || 0) + ' dependencies, '
        + fmt(g.stdlib || 0) + ' standard library, ' + fmt(g.pyinstaller || 0) + ' PyInstaller']);
      if (m.pyz.encrypted) rows.push(['Encryption', (m.pyz.cipher ? m.pyz.cipher + ', decrypted' : 'not decrypted') + (m.pyz.key ? ' — key ' + JSON.stringify(m.pyz.key) + ' from ' + m.pyz.keyFrom : ' — no key in the archive')]);
    }
    if (m.program && m.program.length) rows.push(['The program\'s packages', m.program.join(', ')]);
    if (m.options && m.options.length) rows.push(['Runtime options', m.options.join('; ')]);
    if (m.packer === 'py2exe') {
      if (m.zipPath !== null) rows.push(['Module zip', m.zipPath || '(appended to the program)']);
      if (m.optimize !== null) rows.push(['Optimize / unbuffered', m.optimize + ' / ' + m.unbuffered]);
    }
    if (m.payload) rows.push(['Payload', fmt(m.payload.size) + ' B at offset 0x' + m.payload.offset.toString(16) + (m.payload.compressed ? ' (zstd)' : '')]);
    div.appendChild(r._buildTable(['Field', 'Value'], rows));
    if (m.scripts && m.scripts.length) {
      div.appendChild(sub('Entry scripts'));
      div.appendChild(r._buildTable(['Script', 'Whose', 'Imports', 'Strings'], m.scripts.map(s => [
        s.name + (s.kind === 'source' ? ' (source)' : ''), s.own ? 'the program\'s' : 'PyInstaller\'s', s.imports.join(', ') || '—', s.own ? fmt(s.strings) : '—'])));
    }
    const said = (m.notes || []).concat(m.problems || [], m.pyz ? m.pyz.problems : [], m.limits || []);
    if (said.length) {
      div.appendChild(sub('Notes and what was not read'));
      div.appendChild(r._buildTable(['What'], said.map(x => [x])));
    }
    return div;
  }

  function modules(m, r) {
    const list = (m.pyz && m.pyz.modules) || [];
    const rank = { program: 0, dependency: 1, pyinstaller: 2, stdlib: 3 };
    const rows = list.slice().sort((a, b) => (rank[a.group] - rank[b.group]) || (a.name < b.name ? -1 : 1))
      .map(x => [x.name, GROUP_LABEL[x.group] || x.group, x.kind, x.length ? fmt(x.length) + ' B' : '—']);
    return searchable(r, ['Module', 'Whose', 'Kind', 'Stored'], rows, 'Filter modules…');
  }

  function sections(m, r, opts) {
    const out = [];
    if (!m) return out;
    const title = '🐍 ' + m.packer + (m.version ? ' ' + m.version : '') + (m.python ? ' · Python ' + m.python : '');
    out.push(r._renderSection(title, summary(m, r), 0, { cardId: 'python' }));
    const list = (opts && opts.members) || [];
    let anchor = null;
    if (list.length) {
      const tree = members(list, () => anchor);
      if (tree) {
        const box = document.createElement('div');
        box.appendChild(note(plural(list.length, 'file') + ' inside it: entry scripts and modules (as .pyc), bundled files. The standard library is not listed. Each is analysed by its bytes; click one to open it.'));
        box.appendChild(tree);
        anchor = r._renderSection('🐍 Files inside (' + fmt(list.length) + ')', box, 0, { cardId: 'python' });
        out.push(anchor);
      }
    }
    if (m.pyz && m.pyz.modules.length) out.push(r._renderSection('🐍 Modules (' + fmt(m.pyz.modules.length) + ')', modules(m, r), m.pyz.modules.length));
    return out;
  }

  return Object.freeze({ sections, outline, members, GROUP_LABEL });
})();

if (typeof window !== 'undefined') window.PythonView = PythonView;
