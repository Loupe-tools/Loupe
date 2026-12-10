'use strict';
// ════════════════════════════════════════════════════════════════════════════
// inno-view.js — the Inno Setup installer cards of the PE view: what the
// Inno Setup installer reader (src/renderers/inno-installer.js) read of the
// installer, what its setup data says it does ([Run], [Registry], [Icons],
// [Files] and the other entries, with their conditions as written), its
// Pascal script's imports, functions and strings, and the listing. Reads
// `findings.exeInfo.inno` and the listing's file inside; analyses nothing.
// The files it installs are in the "Files inside" card.
//
//   InnoView.sections(info, r, opts)   the cards, built with the host's
//       helpers (`r._renderSection`, `r._buildTable`); `opts.script` the
//       listing's InnerFiles entry.
//
// Text from the file goes in through textContent only.
// ════════════════════════════════════════════════════════════════════════════

const InnoView = (() => {
  const fmt = (n) => (typeof n === 'number' ? n.toLocaleString('en-US') : String(n));
  const PREVIEW_LINES = 5000;
  // The entries a card shows, in this order, with their columns (each a
  // key of the kept row).
  const ENTRIES = [
    ['run', '[Run]: what it runs after installing', ['Name', 'Parameters', 'WorkingDir', 'Flags', 'ShowCmd', 'Check', 'Tasks']],
    ['uninstallRun', '[UninstallRun]: what it runs when uninstalled', ['Name', 'Parameters', 'Flags', 'Check']],
    ['registry', '[Registry]: registry values it writes', ['Root', 'Subkey', 'ValueName', 'ValueType', 'ValueData', 'Flags', 'Check']],
    ['icons', '[Icons]: shortcuts it creates', ['IconName', 'Filename', 'Parameters', 'Check', 'Tasks']],
    ['ini', '[INI]: INI values it writes', ['Filename', 'Section', 'Entry', 'Value']],
    ['installDelete', '[InstallDelete]: what it deletes before installing', ['Name', 'Type']],
    ['uninstallDelete', '[UninstallDelete]: what it deletes when uninstalled', ['Name', 'Type']],
    ['files', '[Files]: the files it installs', ['SourceFilename', 'DestName', 'Data', 'Flags', 'Check', 'Tasks', 'Components']],
    ['dirs', '[Dirs]: folders it creates', ['DirName', 'Flags', 'Check']],
    ['tasks', '[Tasks]', ['Name', 'Description', 'Flags', 'Check']],
    ['components', '[Components]', ['Name', 'Description', 'Types']],
    ['languages', '[Languages]', ['Name', 'LanguageName', 'LanguageID']],
  ];

  // The files its [Files] entries name that are files inside it.
  const inside = (m) => (Number.isFinite(m.inside) ? m.inside : Math.max(0, (m.listed || 0) - (m.program ? 1 : 0) - (m.dlls ? m.dlls.length : 0)));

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
    const hd = m.header || {};
    const rows = [
      ['Version', (m.version || '?') + (m.unicode ? ', Unicode strings' : ', ANSI strings (read as Windows-1252)') + (m.layout ? '; read with the layout of Inno Setup ' + m.layout + ' (' + (m.layoutBy || 'its setup data id') + ')' : '')],
      ['Setup data id', m.id || ''],
      ['Setup data', fmt(m.size) + ' bytes at byte ' + fmt(m.offset) + (m.filesAt ? '; its files from byte ' + fmt(m.filesAt) : '; its files are in disk slices outside this file')],
    ];
    if (m.guess) rows.push(['Read by a guess', m.guess]);
    if (m.compression) rows.push(['Compression', m.compression + (m.chunks ? ', in ' + fmt(m.chunks) + ' chunk' + (m.chunks === 1 ? '' : 's') : '')]);
    if (m.encryption && m.encryption !== 'none') rows.push(['Encryption', m.encryption === 'full' ? 'the setup data and its files (full encryption)' : 'its files']);
    else if (m.encryptionUsed) rows.push(['Encryption', 'some of its files']);
    if (m.password) rows.push(['Password', 'asked for before installing']);
    if (m.privileges) rows.push(['Privileges required', m.privileges]);
    for (const k of ['AppName', 'AppVersion', 'AppPublisher', 'AppPublisherURL', 'AppId', 'DefaultDirName', 'DefaultGroupName', 'ArchitecturesAllowed', 'ArchitecturesInstallIn64BitMode', 'SetupMutex', 'AppMutex']) {
      if (hd[k]) rows.push([k, hd[k]]);
    }
    if (m.program) rows.push(['Setup program', fmt(m.program.size) + ' bytes (from ' + (m.program.packed === null ? '?' : fmt(m.program.packed)) + ' packed at byte ' + fmt(m.program.offset) + '): the program its loader unpacks and runs, a file inside it']);
    for (const d of m.dlls || []) rows.push(['DLL Setup loads', d.path + ', ' + fmt(d.size) + ' bytes: ' + d.what]);
    rows.push(['Files', fmt(m.files) + ' [Files] entries; ' + fmt(inside(m)) + ' with data in this file are files inside it' + (m.external ? '; ' + fmt(m.external) + ' with no data in it (the uninstaller, external files)' : '')]);
    for (const d of m.data || []) rows.push(['Setup data file', d.path + ', ' + fmt(d.size) + ' bytes: ' + d.what + ', a file inside it']);
    const counts = Object.keys(c).filter(k => c[k]).map(k => k + ' ' + fmt(c[k]));
    if (counts.length) rows.push(['Entries', counts.join(', ')]);
    if (m.code) {
      const nl = m.code.notListed;
      rows.push(['Pascal script', fmt(m.code.bytes) + ' bytes' + (m.code.ok ? ', ' + fmt(m.code.functions) + ' functions, ' + fmt(m.code.nImports) + ' imported, ' + fmt(m.code.nStrings) + ' strings' + (m.code.bits64 ? ' (compiled for 64-bit Setup)' : '') : ': ' + (m.code.error || 'not read'))
        + (nl ? '; not listed: ' + (m.code.ok ? fmt(nl.functions) + ' functions and ' : '') + fmt(nl.bytes) + ' bytes of its code (its compiled bytes are a file inside it)' : '')]);
    }
    rows.push(['What this is', m.states]);
    if (m.stops && m.stops.length) rows.push(['Not read', m.stops.join('; ')]);
    box.appendChild(r._buildTable(['Field', 'Value'], rows));
    const e = m.entries || {};
    for (const [k, title, cols] of ENTRIES) {
      const l = e[k];
      if (!l || !l.rows || !l.rows.length) continue;
      box.appendChild(sub(title + ' (' + fmt(l.n) + (l.n > l.rows.length ? ', the first ' + fmt(l.rows.length) + ' shown' : '') + ')'));
      box.appendChild(r._buildTable(cols, l.rows.map(row => (row._notKept ? cols.map((c, i) => (i ? '' : '(not kept: past the characters Loupe keeps of this kind)'))
        : cols.map(col => (row[col] === undefined ? '' : String(row[col])))))));
      if (l.lost) box.appendChild(note(fmt(l.lost) + ' of these entries are not listed: past the characters Loupe keeps of this kind.'));
    }
    const code = m.code;
    if (code && code.ok) {
      if (code.imports && code.imports.length) {
        box.appendChild(sub('Functions its Pascal script imports (' + fmt(code.nImports) + ')'));
        box.appendChild(r._buildTable(['Function', 'DLL'], code.imports.map(x => [x[2], x[1]])));
      }
      if (code.exported && code.exported.length) {
        box.appendChild(sub('Functions it names (event functions and those its entries call)'));
        box.appendChild(note(code.exported.join(', ')));
      }
      if (code.strings && code.strings.length) {
        box.appendChild(sub('Strings in its Pascal script (' + fmt(code.nStrings) + (code.nStrings > code.strings.length ? ', the first ' + fmt(code.strings.length) + ' shown' : '') + ')'));
        box.appendChild(r._buildTable(['String'], code.strings.map(s => [s])));
      }
    }
    return box;
  }

  function listing(text, m) {
    const box = document.createElement('div');
    let at = 0, n = 0;
    while (n < PREVIEW_LINES) { const k = text.indexOf('\n', at); if (k < 0) { at = text.length; break; } at = k + 1; n++; }
    const more = at < text.length;
    box.appendChild(note('The installer\'s setup data and Pascal script as Loupe lists them: each entry with its parameters and conditions as the data holds them, then the script\'s imports and each function\'s calls and strings. Open the listing in the files inside to analyse it on its own.'));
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
    if (!m || !m.id) return out;
    const files = inside(m);
    out.push(r._renderSection('💿 Inno Setup installer · ' + (m.version || '?') + ' · ' + fmt(files) + ' files', summary(m, r), 0, { cardId: 'inno' }));
    const s = opts && opts.script;
    const text = s && typeof s.text === 'function' ? s.text() : null;
    if (typeof text === 'string') out.push(r._renderSection('💿 Inno Setup listing', listing(text, m), 0, { cardId: 'inno' }));
    return out;
  }

  return Object.freeze({ sections });
})();

if (typeof window !== 'undefined') window.InnoView = InnoView;
