'use strict';
// ════════════════════════════════════════════════════════════════════════════
// pyc-renderer.js — Python bytecode (.pyc), detected by its header (the
// interpreter's magic number) and the code object after it, whatever the
// file is called. The same reader (src/renderers/python-marshal.js) reads
// the code a PyInstaller or py2exe program carries, which the contents
// scan opens as `.pyc` members.
//
// The analysis (`analyzeForSecurity`) reads every code object: the Python
// version, the source file name, the imports, functions and classes, the
// names and constants of each. Its strings are the text the indicator
// sweep and the decoders read (`findings._viewText`); YARA reads the file's
// bytes, where marshal keeps the strings as they are. Code hidden in a
// bytes constant (marshalled, or zlib-compressed and marshalled) and large
// bytes constants are files inside it (`findings._innerFiles`). Facts go on
// the report node (`findings.pycInfo`, src/report-facts.js).
//
// The view lists the code objects with their names and constants, and the
// strings. Nothing is disassembled or decompiled.
// ════════════════════════════════════════════════════════════════════════════

class PycRenderer {

  analyzeForSecurity(buffer, fileName) {
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);
    const f = { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} };
    const m = PyMarshal.read(bytes);
    this._model = m;
    const md = f.metadata;
    md['Format'] = 'Python bytecode (.pyc)';
    if (m.version) md['Python Version'] = m.version + (m.magic ? ' (magic ' + m.magic + ')' : '');
    if (m.header && m.header.hash) md['Source Hash'] = m.header.hash;
    else if (m.header && m.header.mtime) md['Source Modified'] = new Date(m.header.mtime * 1000).toISOString().replace('.000Z', 'Z');
    if (!m.ok) {
      analysisIncomplete(f, 'the Python code could not be read', m.problems.concat(m.limits).join('; ') || 'not a code object', 'medium');
      f.pycInfo = PycRenderer.facts(m);
      return f;
    }
    if (m.root.file) md['Source File'] = m.root.file;
    md['Code Objects'] = m.counts.code.toLocaleString('en-US');
    md['String Constants'] = m.counts.strings.toLocaleString('en-US');
    if (m.imports.length) md['Imports'] = m.imports.slice(0, 40).join(', ') + (m.imports.length > 40 ? ', …' : '');
    if (m.problems.length) analysisIncomplete(f, 'parts of the Python code could not be read', m.problems.join('; '), 'medium');
    if (m.limits.length) analysisIncomplete(f, 'the Python code was read only in part', m.limits.join('; '), 'info');
    // Code kept inside a bytes constant: an obfuscator's or a loader's
    // trick. A fact; the hidden code is a file of its own, analysed.
    const hidden = m.payloads.filter(p => p.kind !== 'bytes');
    if (hidden.length) {
      pushIOC(f, {
        type: IOC.PATTERN,
        value: 'Python code hidden in a bytes constant (' + hidden.map(p => p.kind).filter((x, i, a) => a.indexOf(x) === i).join(', ') + ')',
        severity: 'info',
        note: hidden.length + ' code object' + (hidden.length === 1 ? '' : 's') + ' inside bytes constants of ' + hidden.slice(0, 3).map(p => p.where).join(', ') + ': each is listed as a file inside this one and analysed',
        _noDomainSibling: true,
      });
    }
    const text = PyMarshal.text(m);
    if (text) f._viewText = text;
    const outline = PythonView.outline(m);
    if (outline) {
      f.reportBodies = [{ key: 'code', label: 'Code objects: names, imports and constants', lang: 'text', text: outline }];
      f.reportFileText = false;
    }
    const members = PyMarshal.innerFiles(m, bytes);
    if (members.length) f._innerFiles = members;
    f.pycInfo = PycRenderer.facts(m);
    this._findings = f;
    return f;
  }

  // What the report and the view keep: the model without the code tree
  // (the outline body carries it).
  static facts(m) {
    return {
      ok: m.ok, version: m.version, magic: m.magic, header: m.header, problems: m.problems, limits: m.limits,
      file: m.root ? m.root.file : null, counts: m.counts, imports: m.imports.slice(0, 500), functions: m.functions.slice(0, 500),
      payloads: m.payloads.map(p => ({ where: p.where, offset: p.offset, size: p.size, kind: p.kind })),
    };
  }

  render(buffer, fileName) {
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);
    const m = this._model || PyMarshal.read(bytes);
    const f = this._findings || {};
    const wrap = document.createElement('div');
    wrap.className = 'pe-view pyc-view';
    const section = (title, el, open) => {
      const d = document.createElement('details');
      d.className = 'pe-section';
      d.open = !!open;
      const s = document.createElement('summary');
      s.textContent = title;
      d.appendChild(s);
      d.appendChild(el);
      return d;
    };
    const table = (headers, rows) => {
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
    };
    const pre = (text, cls) => {
      const p = document.createElement('pre');
      p.className = 'pyc-text ' + (cls || '');
      p.textContent = text;
      return p;
    };

    const h = m.header || {};
    const rows = [
      ['Python', (m.version || '?') + (m.magic ? ' (magic ' + m.magic + ')' : '')],
      ['Header', h.size ? h.size + ' bytes' + (h.hash ? ', source hash ' + h.hash : h.mtime ? ', source modified ' + new Date(h.mtime * 1000).toISOString().replace('.000Z', 'Z') : '') + (h.sourceSize ? ', source ' + h.sourceSize + ' bytes' : '') : '—'],
    ];
    if (m.ok) {
      rows.push(['Source file', m.root.file || '—']);
      rows.push(['Code objects', m.counts.code.toLocaleString('en-US')]);
      rows.push(['Strings / bytes constants', m.counts.strings.toLocaleString('en-US') + ' / ' + m.counts.bytes.toLocaleString('en-US')]);
      rows.push(['Imports', m.imports.join(', ') || '—']);
      rows.push(['Functions and classes', m.functions.length ? m.functions.slice(0, 60).join(', ') + (m.functions.length > 60 ? ', …' : '') : '—']);
      if (m.payloads.length) rows.push(['Inside it', m.payloads.map(p => p.kind + ' (' + p.size + ' B) in ' + p.where).join('; ')]);
    }
    const probs = m.problems.concat(m.limits);
    if (probs.length) rows.push(['Not read', probs.join('; ')]);
    wrap.appendChild(section('🐍 Python bytecode', table(['Field', 'Value'], rows), true));
    if (m.ok) {
      wrap.appendChild(section('🐍 Code objects (' + m.counts.code.toLocaleString('en-US') + ')', pre(PythonView.outline(m), 'pyc-outline'), true));
      const text = f._viewText || PyMarshal.text(m);
      if (text) wrap.appendChild(section('🔤 Strings', pre(text, 'pyc-strings'), false));
    }
    const list = Array.isArray(f._innerFiles) ? f._innerFiles : [];
    if (list.length) {
      let anchor = null;
      const tree = PythonView.members(list, () => anchor);
      if (tree) { anchor = section('📦 Files inside (' + list.length + ')', tree, true); wrap.appendChild(anchor); }
    }
    wrap._rawText = lfNormalize(f._viewText || '');
    return wrap;
  }
}

if (typeof window !== 'undefined') window.PycRenderer = PycRenderer;
