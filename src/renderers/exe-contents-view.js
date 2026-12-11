'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-contents-view.js — the "Files inside" card of a PE, ELF or Mach-O
// view: what the program carries in its resources and past its image
// (src/exe-contents.js), with the contents scan's verdict on each row, and
// what was not listed and why. Reads `findings.exeInfo.contents`; analyses
// nothing.
//
//   ExeContentsView.section(contents, r, opts)   the card, built with the
//       host renderer's own helpers (`r._renderSection`, `r._buildTable`).
//       `opts.members` are its InnerFiles entries (source 'resource',
//       'overlay', 'sevenz': a 7-Zip self-extractor's configuration
//       block and archive, 'nsis': an NSIS installer's script and
//       files, or 'inno': an Inno Setup installer's listing, Setup program
//       and files); `opts.bytes` the file, from which a member too large for
//       the contents scan is still opened whole.
//
// Text from the file goes in through textContent only.
// ════════════════════════════════════════════════════════════════════════════

const ExeContentsView = (() => {
  // What this card lists, and what it does not account for byte by byte
  // (src/exe-contents.js; FEATURES.md says the same).
  const LINE = 'Listed: resources that are files, the bytes past the image (less what a reader read and the signature Loupe read), and bytes no header, section or segment maps. Not checked byte by byte: the inside of a mapped section, the inside of an archive\'s own records (extra fields, comments, bytes after a compressed stream), the inside of a signature Loupe read, and the inside of each piece listed (it is analysed as one file from its first byte); those bytes get what the whole file gets, the rules over its raw bytes and the decoder pass.';
  const fmt = (n) => (typeof n === 'number' ? n.toLocaleString('en-US') : '—');
  const hex = (n) => (typeof n === 'number' && Number.isFinite(n) ? '0x' + n.toString(16).toUpperCase() : '—');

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

  // The members as an archive listing the contents scan puts its verdicts
  // on. Opening one reads its bytes from the file, whatever their size.
  function tree(list, bytes, anchorRef) {
    if (typeof ArchiveTree === 'undefined' || !list.length) return null;
    const byPath = new Map(list.map(e => [e.path, e]));
    return ArchiveTree.render({
      entries: list.map(e => ({ path: e.path, dir: false, size: e.size || 0 })),
      onOpen: async (a) => {
        const e = byPath.get(a.path);
        if (!e) return;
        let data = null;
        if (bytes && e.offset >= 0 && e.offset + e.size <= bytes.length) data = bytes.subarray(e.offset, e.offset + e.size);
        else {
          try { data = await e.read(); } catch (_) { data = null; } // loupe-allow:silent-catch — an unreadable member opens nothing; its row says so
        }
        if (!data) return;
        // The name it is analysed under (a resource's name does not pick
        // its analyser), carried by a program, the program's own data: as
        // the contents scan.
        const name = e.name || a.path.split('/').pop() || 'member';
        const file = new File([data], name, { type: 'application/octet-stream' });
        if (e.carried === true) file._loupeCarried = true;
        if (e.ownData === true) file._loupeOwnData = true;
        const host = anchorRef() || document.body;
        host.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
      },
      verdicts: true,
      expandAll: 'auto',
    });
  }

  function section(c, r, opts) {
    if (!c) return null;
    const list = (opts && opts.members) || [];
    const notListed = Array.isArray(c.notListed) ? c.notListed : [];
    if (!list.length && !notListed.length) return null;
    const box = document.createElement('div');
    let anchor = null;
    const by = Object.keys(c.counts || {}).filter(k => k !== 'resource' && k !== 'overlay' && k !== 'sevenz' && k !== 'nsis' && k !== 'inno' && c.counts[k]);
    const sfx = (c.counts && c.counts.sevenz ? ' Of them, ' + fmt(c.counts.sevenz) + ' come from its self-extractor (its configuration block and the files of its archive).' : '')
      + (c.counts && c.counts.nsis ? ' Of them, ' + fmt(c.counts.nsis) + ' come from its NSIS installer (its script, the files it installs and the uninstaller it writes).' : '')
      + (c.counts && c.counts.inno ? ' Of them, ' + fmt(c.counts.inno) + ' come from its Inno Setup installer (its listing, the Setup program its loader runs, the DLLs Setup loads and the files it installs).' : '');
    const others = by.length ? ' Its other readers list ' + by.map(k => fmt(c.counts[k]) + ' from the ' + ((typeof ExeContents !== 'undefined' && ExeContents.SOURCE_LABEL[k]) || k)).join(', ') + ' (their cards).' : '';
    if (list.length) {
      box.appendChild(note(fmt(list.length) + ' file' + (list.length === 1 ? '' : 's') + ' the program carries in its resources or past its image. Each is analysed by its bytes; click one to open it.' + sfx + others));
      const t = tree(list, opts && opts.bytes, () => anchor);
      if (t) box.appendChild(t);
      const rows = (c.listed || []).map(x => [x.path, x.source === 'resource' ? 'resource' : 'past the image', hex(x.offset), fmt(x.size) + ' B',
        x.what + (x.aliases ? ' (and ' + fmt(x.aliases) + ' other resource' + (x.aliases === 1 ? '' : 's') + ' with the same bytes)' : '') + (x.note ? ' — ' + x.note : '')]);
      if (rows.length) {
        box.appendChild(sub('Where each one is'));
        box.appendChild(r._buildTable(['File', 'From', 'Offset', 'Size', 'What'], rows));
      }
    } else {
      box.appendChild(note('Nothing it carries in its resources or past its image is a file on its own.' + others));
    }
    if (notListed.length) {
      box.appendChild(sub('Not listed, and why'));
      box.appendChild(r._buildTable(['What', 'Offset', 'Size', 'Why'], notListed.map(x => [x.what, hex(x.offset), typeof x.size === 'number' ? fmt(x.size) + ' B' : '—', x.why])));
    }
    if (c.limits && c.limits.length) box.appendChild(note('Read only in part: ' + c.limits.join('; ') + '.'));
    if (c.cut) box.appendChild(note(fmt(c.cut.found) + ' files across its readers; the first ' + fmt(c.cut.listed) + ' are listed for the contents scan.'));
    box.appendChild(note(LINE));
    // Open when it lists a file; otherwise closed, like the reference cards.
    anchor = r._renderSection('📦 Files inside (' + fmt(list.length) + ')', box, 0, list.length ? undefined : { cardId: 'exe-contents' });
    return anchor;
  }

  return Object.freeze({ section });
})();

if (typeof window !== 'undefined') window.ExeContentsView = ExeContentsView;
