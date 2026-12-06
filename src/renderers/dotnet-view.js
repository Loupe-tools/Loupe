'use strict';
// ════════════════════════════════════════════════════════════════════════════
// dotnet-view.js — the .NET cards of the PE view: what the analyser found in
// a managed assembly (`pe.dotnet.assembly`, src/renderers/dotnet-assembly.js)
// and the files it carries, as an archive listing the contents scan puts its
// verdicts on. Reads the model only; analyses nothing.
//
//   DotnetView.sections(pe, r, opts)  → [<details>…] built with the PE
//       renderer's own helpers (`r._renderSection`, `r._buildTable`,
//       `r._addSearchBar`), so the cards look like the rest of the view.
//       `opts.members` are the InnerFiles entries (findings._innerFiles).
//   DotnetView.hostSection(pe, r, opts)  the apphost / single-file card.
//
// Text from the file goes in through textContent only.
// ════════════════════════════════════════════════════════════════════════════

const DotnetView = (() => {
  const maxRows = () => (typeof RENDER_LIMITS !== 'undefined' && RENDER_LIMITS.MAX_TEXT_LINES_SMALL) || 10000;
  const fmt = (n) => (typeof n === 'number' ? n.toLocaleString('en-US') : String(n));
  const plural = (n, one, many) => fmt(n) + ' ' + (n === 1 ? one : (many || one + 's'));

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

  // A table whose rows the search bar above it filters.
  function searchable(r, headers, rows, placeholder) {
    const div = document.createElement('div');
    const cap = maxRows();
    const table = r._buildTable(headers, rows.slice(0, cap));
    div.appendChild(table);
    if (rows.length > 8) r._addSearchBar(div, () => Array.from(table.querySelectorAll('tbody tr')), placeholder);
    if (rows.length > cap) div.appendChild(note('Showing the first ' + fmt(cap) + ' of ' + fmt(rows.length) + '.'));
    return div;
  }

  function identity(pe, dn, r) {
    const d = pe.dotnet;
    const id = dn.identity || {};
    const div = document.createElement('div');
    const bits = [d.isILOnly ? 'IL-only' : 'mixed-mode (native code)'];
    if (d.hasStrongName) bits.push('strong-name signed');
    if (d.prefer32Bit) bits.push('prefer 32-bit');
    div.appendChild(note('Managed .NET assembly — ' + (d.runtimeVersionString || 'runtime ' + d.runtimeVersion) + ' · ' + bits.join(' · ')));
    const ep = dn.entryPoint || {};
    const epText = ep.name ? ep.name : ep.native ? 'native entry point (RVA 0x' + (ep.rva >>> 0).toString(16) + ')'
      : ep.file ? 'in module ' + ep.file : ep.invalid ? 'token 0x' + (ep.token >>> 0).toString(16) + ' (names no method)' : '— (a library)';
    const rows = [
      ['Assembly', id.name ? id.name + (id.version ? ' ' + id.version : '') : '— (a module without an assembly manifest)'],
      ['Culture', id.culture || 'neutral'],
      ['Public key token', id.publicKeyToken || '—'],
      ['Module', id.module || '—'],
      ['MVID', id.mvid || '—'],
      ['Target framework', id.targetFramework || '—'],
      ['Kind', (dn.shape && dn.shape.length) ? dn.shape.join('; ') : (pe.coff.isDLL ? 'class library' : (pe.optional.subsystem === 2 ? 'Windows (GUI) program' : 'console program'))],
      ['Entry point', epText],
      ['Types / methods / fields', fmt(dn.counts.types) + ' / ' + fmt(dn.counts.methods) + ' / ' + fmt(dn.counts.fields)],
      ['String literals', fmt(dn.counts.strings)],
      ['Metadata', (dn.metadata.version || '?') + ' · ' + (dn.metadata.tablesStream || 'no table stream') + ' · streams ' + (dn.metadata.streams || []).map(s => s.name).join(' ')],
      ['CLR flags', '0x' + (d.flags >>> 0).toString(16).padStart(8, '0') + (d.hasNativeEntryPoint ? ' (native entry point)' : '')],
    ];
    div.appendChild(r._buildTable(['Field', 'Value'], rows));
    if (id.attributes && id.attributes.length) {
      div.appendChild(sub('Assembly attributes'));
      div.appendChild(r._buildTable(['Attribute', 'Value'], id.attributes.map(a => [a[0], a[1]])));
    }
    if (dn.references && dn.references.length) {
      div.appendChild(sub('Referenced assemblies (' + dn.references.length + ')'));
      div.appendChild(searchable(r, ['Assembly', 'Version', 'Public key token'], dn.references.map(x => [x.name, x.version, x.token || '—']), 'Filter assemblies…'));
    }
    const probs = (dn.problems || []).concat(dn.limits || []);
    if (probs.length) {
      div.appendChild(sub('Not read'));
      div.appendChild(r._buildTable(['What'], probs.map(p => [p])));
    }
    return div;
  }

  function calls(dn, r) {
    const div = document.createElement('div');
    if (dn.reach) {
      const rc = dn.reach;
      div.appendChild(note('From ' + rc.from.join(' and ') + ': ' + plural(rc.methods, 'method') + ' reached, calling ' + plural(rc.apis.length, 'framework member') + ' and ' + plural(rc.pinvoke.length, 'native import') + '.'));
    }
    if (dn.notable && dn.notable.length) {
      div.appendChild(sub('Framework members an analyst looks for first'));
      div.appendChild(r._buildTable(['What', 'Member', 'Called from'], dn.notable.map(n => [n.group, n.api, n.callers.join(', ') || '—'])));
    }
    if (dn.pinvoke && dn.pinvoke.length) {
      div.appendChild(sub('Native imports (P/Invoke, ' + fmt(dn.counts.pinvoke) + ')'));
      const sus = (typeof PeRenderer !== 'undefined' && PeRenderer.SUSPICIOUS_APIS) || {};
      const rows = dn.pinvoke.map(p => [p.dll, p.name + (sus[p.name] ? ' ⚠' : ''), p.method, p.callers.join(', ') || '—']);
      div.appendChild(searchable(r, ['DLL', 'Function', 'Declared as', 'Called from'], rows, 'Filter native imports…'));
    }
    if (dn.apis && dn.apis.length) {
      div.appendChild(sub('Members it references in other assemblies, by type (' + fmt(dn.counts.memberRefs) + ')'));
      const rows = dn.apis.map(a => [a.type, a.members.join(', '), a.callers ? fmt(a.callers) : '—']);
      div.appendChild(searchable(r, ['Type', 'Members', 'Call sites'], rows, 'Filter types and members…'));
    }
    return div;
  }

  function strings(dn, r) {
    const rows = dn.strings.map(s => ['0x' + s.offset.toString(16), s.value.length > 2000 ? s.value.slice(0, 2000) + '…' : s.value, s.users.join(', ') || '—']);
    const div = searchable(r, ['#US offset', 'String', 'Loaded by'], rows, 'Filter strings…');
    div.className = 'pe-dotnet-strings';
    if (dn.reach && dn.reach.strings.length) div.insertBefore(note(plural(dn.reach.strings.length, 'string') + ' loaded by code the entry point reaches.'), div.firstChild);
    return div;
  }

  function types(dn, r) {
    const div = document.createElement('div');
    if (dn.namespaces && dn.namespaces.length) {
      div.appendChild(note(plural(dn.namespaces.length, 'namespace') + ': ' + dn.namespaces.slice(0, 12).map(n => n.name + ' (' + n.types + ')').join(', ') + (dn.namespaces.length > 12 ? ', …' : '')));
    }
    const rows = dn.types.map(t => [t.name, t.kind, t.base || '—', fmt(t.methods), fmt(t.fields), t.visibility]);
    div.appendChild(searchable(r, ['Type', 'Kind', 'Base', 'Methods', 'Fields', 'Visibility'], rows, 'Filter types…'));
    if (dn.counts.types - 1 > dn.types.length) div.appendChild(note('Listing ' + fmt(dn.types.length) + ' of ' + fmt(dn.counts.types) + ' types.'));
    return div;
  }

  function resources(dn, r) {
    const div = document.createElement('div');
    if (dn.resources.length) {
      const rows = dn.resources.map(x => [x.name, x.where ? '—' : fmt(x.size) + ' B',
        x.where || (x.format === '.resources' ? '.resources (' + plural((x.entries || []).length, 'entry', 'entries') + ')'
          : x.format === 'costura' ? 'Costura' + (x.costura.compressed ? ' (deflate) → ' : ' → ') + x.costura.name : (x.magic || '—')),
        x.public ? 'public' : 'private']);
      div.appendChild(r._buildTable(['Resource', 'Size', 'Holds', 'Visibility'], rows));
    }
    for (const x of dn.resources) {
      if (!x.entries || !x.entries.length) continue;
      div.appendChild(sub(x.name));
      const rows = x.entries.map(e => [e.name, (e.type || '?').replace(/^ResourceTypeCode\./, '').split(',')[0],
        e.value !== undefined && e.value !== null ? (String(e.value).length > 500 ? String(e.value).slice(0, 500) + '…' : String(e.value))
          : (e.carved ? fmt(e.carved.size) + ' B ' + (e.magic || 'bytes') + ' inside the serialized object' : fmt(e.size) + ' B' + (e.magic ? ' ' + e.magic : ''))]);
      div.appendChild(searchable(r, ['Name', 'Type', 'Value'], rows, 'Filter entries…'));
    }
    if (dn.arrays.length) {
      div.appendChild(sub('Array initialisers (static data in the file, ' + dn.arrays.length + ')'));
      div.appendChild(r._buildTable(['Field', 'Size', 'Entropy', 'First bytes', 'Used by'],
        dn.arrays.map(a => [a.field, fmt(a.size) + ' B' + (a.magic ? ' ' + a.magic : ''), String(a.entropy), a.head, a.users.join(', ') || '—'])));
    }
    return div;
  }

  // The files it carries, as an archive: the contents scan paints each
  // row's verdict; a click opens the file with Back to return here.
  function members(list, wrapRef) {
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
        // Carried by a program (src/exe-contents.js): as the contents scan.
        if (e.carried === true) file._loupeCarried = true;
        const host = wrapRef() || document.body;
        host.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
      },
      verdicts: true,
      expandAll: 'auto',
    });
  }

  function protection(dn, r) {
    return r._buildTable(['What', 'Evidence'], dn.obfuscation.map(o => [o.name, o.evidence]));
  }

  function sections(pe, r, opts) {
    const dn = pe.dotnet && pe.dotnet.assembly;
    const out = [];
    if (!dn || !dn.ok) return out;
    const list = (opts && opts.members) || [];
    let anchor = null;
    out.push(r._renderSection('🔷 .NET Assembly', identity(pe, dn, r), 0, { cardId: 'dotnet' }));
    if (dn.obfuscation.length) out.push(r._renderSection('🔷 .NET Protection (' + dn.obfuscation.length + ')', protection(dn, r), 0, { cardId: 'dotnet' }));
    if ((dn.apis && dn.apis.length) || dn.pinvoke.length) out.push(r._renderSection('🔷 .NET Calls (' + fmt(dn.counts.memberRefs) + ' members, ' + fmt(dn.counts.pinvoke) + ' P/Invoke)', calls(dn, r), dn.apis.length));
    if (dn.strings.length) out.push(r._renderSection('🔷 .NET Strings (' + fmt(dn.strings.length) + ')', strings(dn, r), dn.strings.length));
    if (dn.types.length) out.push(r._renderSection('🔷 .NET Types (' + fmt(dn.counts.types) + ')', types(dn, r), dn.types.length));
    if (dn.resources.length || dn.arrays.length) out.push(r._renderSection('🔷 .NET Resources (' + fmt(dn.resources.length) + ')', resources(dn, r), dn.resources.length));
    if (list.length) {
      const tree = members(list, () => anchor);
      if (tree) {
        const box = document.createElement('div');
        box.appendChild(note(plural(list.length, 'file') + ' inside it: resources, .resources entries, embedded assemblies, array data. Each is analysed by its bytes; click one to open it.'));
        box.appendChild(tree);
        anchor = r._renderSection('🔷 .NET: files it carries (' + fmt(list.length) + ')', box, 0, { cardId: 'dotnet' });
        out.push(anchor);
      }
    }
    return out;
  }

  function hostSection(pe, r, opts) {
    const h = pe.dotnetHost;
    if (!h) return null;
    const div = document.createElement('div');
    const rows = [['Starts', h.target || '— (no app DLL bound: an apphost template, or bound elsewhere)']];
    if (h.bundle) {
      rows.push(['Single-file bundle', 'version ' + h.bundle.major + '.' + h.bundle.minor + ', ' + plural(h.bundle.files.length, 'file')]);
      if (h.bundle.id) rows.push(['Bundle ID', h.bundle.id]);
    }
    div.appendChild(note('.NET apphost: the native launcher that starts a managed app.'));
    div.appendChild(r._buildTable(['Field', 'Value'], rows));
    if (h.bundle && h.bundle.files.length) {
      div.appendChild(r._buildTable(['File', 'Type', 'Size', 'Stored'], h.bundle.files.map(f => [f.path, f.type, fmt(f.size) + ' B', f.compressedSize ? 'deflate ' + fmt(f.compressedSize) + ' B' : 'as is'])));
    }
    let anchor = null;
    const list = (opts && opts.members) || [];
    const tree = members(list, () => anchor);
    if (tree) div.appendChild(tree);
    anchor = r._renderSection('🔷 .NET Apphost' + (h.bundle ? ' (single-file bundle)' : ''), div, 0, { cardId: 'dotnet' });
    return anchor;
  }

  return Object.freeze({ sections, hostSection });
})();

if (typeof window !== 'undefined') window.DotnetView = DotnetView;
