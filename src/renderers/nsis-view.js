'use strict';
// ════════════════════════════════════════════════════════════════════════════
// nsis-view.js — the NSIS installer card of the PE view: what the NSIS
// installer reader (src/renderers/nsis-installer.js) read of the installer,
// the calls its script makes that matter (what it runs, writes, registers,
// deletes, and the plug-ins it calls with their arguments), and the script
// as a listing. Reads `findings.exeInfo.nsis` and the script's file inside;
// analyses nothing. The files it installs are in the "Files inside" card.
//
//   NsisView.sections(info, r, opts)   the cards, built with the host's
//       helpers (`r._renderSection`, `r._buildTable`, `r._addSearchBar`);
//       `opts.script` the script's InnerFiles entry.
//
// Text from the file goes in through textContent only.
// ════════════════════════════════════════════════════════════════════════════

const NsisView = (() => {
  const fmt = (n) => (typeof n === 'number' ? n.toLocaleString('en-US') : String(n));
  const PREVIEW_LINES = 5000;
  // The calls a card shows, in this order, with their columns.
  const CALLS = [
    ['exec', 'Runs (Exec, ExecWait, ExecShell)', ['Instruction', 'Command or file', 'Parameters', 'Verb']],
    ['plugin', 'Plug-in calls', ['Call', 'Arguments']],
    ['system', 'System::Call strings', ['Call']],
    ['file', 'Files it writes (File)', ['Name', 'Data']],
    ['uninstaller', 'Uninstallers it writes', ['Path']],
    ['registry', 'Registry values it writes', ['Instruction', 'Key', 'Value name', 'Data']],
    ['regdel', 'Registry it deletes', ['Key', 'Value']],
    ['shortcut', 'Shortcuts it creates', ['Link', 'Target', 'Parameters']],
    ['delete', 'Files and folders it deletes', ['Path']],
    ['copy', 'Files it copies', ['From', 'To']],
    ['rename', 'Files it renames', ['From', 'To']],
    ['ini', 'INI values it writes', ['File', 'Section', 'Key', 'Value']],
    ['fileopen', 'Files it opens', ['Path']],
    ['regdll', 'DLLs it registers', ['DLL', 'Function']],
    ['messagebox', 'Messages it shows', ['Text']],
  ];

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
    const box = document.createElement('div');
    const c = m.counts || {};
    const rows = [
      ['Version', m.version + (m.unicode ? ', Unicode strings' : ', ANSI strings') + (m.target64 ? ', 64-bit target' : '') + (m.log ? ', a build with logging' : '') + (Array.isArray(m.guess) && m.guess.length ? ' (read by a guess from the data: its stub does not say ' + m.guess.join(', nor ') + ')' : ' (as its stub is built)')],
      ['What it is', m.uninstaller ? 'an uninstaller' : 'an installer'],
      ['Payload', fmt(m.size) + ' bytes at byte ' + fmt(m.offset) + ': ' + (m.method || '?') + (m.solid === null ? '' : m.solid ? ', solid (one stream)' : ', each item compressed on its own')],
      ['Header', fmt(m.headerSize) + ' bytes'],
    ];
    if (m.name) rows.push(['Name', m.name]);
    if (m.installDir) rows.push(['Install folder', m.installDir]);
    if (c.instructions !== undefined) rows.push(['Script', fmt(c.instructions) + ' instructions, ' + fmt(c.sections) + ' sections, ' + fmt(m.functions || 0) + ' functions, ' + fmt(c.pages) + ' pages' + (m.pageKinds && m.pageKinds.length ? ' (' + m.pageKinds.join(', ') + ')' : '')]);
    if (m.languages && m.languages.length) rows.push(['Languages', fmt(c.languages) + ' (shown in ' + m.language + ')']);
    rows.push(['Files', fmt(m.files) + ' named by File' + (m.uninstallers ? ', ' + fmt(m.uninstallers) + ' uninstaller' + (m.uninstallers === 1 ? '' : 's') : '') + (m.duplicates ? '; ' + fmt(m.duplicates) + ' more File instructions write a file already listed from the same data' : '') + (m.unnamed ? '; ' + fmt(m.unnamed) + ' data blocks no instruction names' : '')]);
    if (m.folders) rows.push(['Folders', m.folders]);
    if (m.inArchive) rows.push(['7z archive read in place', m.inArchive.path + ': ' + fmt(m.inArchive.listed) + ' files']);
    if (m.flags & 2) rows.push(['Silent', 'yes (firstheader flag)']);
    if (m.stops && m.stops.length) rows.push(['Not read', m.stops.join('; ')]);
    box.appendChild(r._buildTable(['Field', 'Value'], rows));
    for (const [k, title, cols] of CALLS) {
      const l = m.calls && m.calls[k];
      if (!l || !l.rows || !l.rows.length) continue;
      box.appendChild(sub(title + ' (' + fmt(l.n) + (l.n > l.rows.length ? ', the first ' + fmt(l.rows.length) + ' shown' : '') + ')'));
      box.appendChild(r._buildTable(cols, l.rows.map(row => cols.map((_, i) => (row[i] === undefined ? '' : String(row[i]))))));
    }
    return box;
  }

  function listing(text, m) {
    const box = document.createElement('div');
    let at = 0, n = 0;
    while (n < PREVIEW_LINES) { const k = text.indexOf('\n', at); if (k < 0) { at = text.length; break; } at = k + 1; n++; }
    const more = at < text.length;
    box.appendChild(note('The installer\'s script as Loupe lists it from the compiled header: each instruction with its index and its strings resolved; sections and functions are marked where their code starts. Open the script in the files inside to analyse it on its own.'));
    const pre = document.createElement('pre');
    pre.className = 'pyc-text nsis-script';
    pre.textContent = more ? text.slice(0, at) : text;
    box.appendChild(pre);
    const sf = m && m.scriptFile;
    if (more) box.appendChild(note('Showing the first ' + fmt(PREVIEW_LINES) + ' lines; ' + (sf ? 'the file inside has its first ' + fmt(sf.bytes) + ' of ' + fmt(sf.of) + ' bytes, what the contents scan analyses of a text file.' : 'the file inside has all of it.')));
    return box;
  }

  function sections(m, r, opts) {
    const out = [];
    if (!m || !m.version) return out;
    out.push(r._renderSection('📜 NSIS ' + (m.uninstaller ? 'uninstaller' : 'installer') + ' · ' + m.version + ' · ' + fmt(m.listed || 0) + ' files', summary(m, r), 0, { cardId: 'nsis' }));
    const s = opts && opts.script;
    // The listing's text as the reader wrote it (`text()`; the file
    // inside is cut at what the contents scan analyses of a text).
    const text = s && typeof s.text === 'function' ? s.text() : null;
    if (typeof text === 'string') out.push(r._renderSection('📜 NSIS script', listing(text, m), 0, { cardId: 'nsis' }));
    return out;
  }

  return Object.freeze({ sections });
})();

if (typeof window !== 'undefined') window.NsisView = NsisView;
