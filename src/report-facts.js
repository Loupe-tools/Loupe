'use strict';
// ════════════════════════════════════════════════════════════════════════════
// report-facts.js — what a format knows about a file, as structured facts
// for the report (src/report-model.js).
//
// `ReportFacts.collect(findings, input)` runs every producer over one
// analysed file's findings and returns
//   { groups, scripts, bodies, skipMetadata }
//     groups   fact groups: { kind: 'fields', key, title, pairs: [[k, v]] }
//              | { kind: 'table', key, title, columns: [..], rows: [[..]] }
//              | { kind: 'list', key, title, items: [..] }
//              each with `detail` (reference data, read after the bodies)
//              and `keys` ('loupe' when the field names and title are
//              Loupe's own words, 'file' when the names came out of the
//              file and the title is Loupe's, 'mixed' when the title is
//              made from the file's words too)
//     scripts  { label, name, lang, text, groups } — a script the file
//              carries, which becomes a `script` node with its text as a body
//     bodies   { key, label, lang, text } — more text of the file itself
//              (an email's headers and decoded message), bodies of the
//              file's node. An analyser records them on
//              `findings.reportBodies`; `findings.reportFileText = false`
//              says they stand in for the file's raw text
//     skipMetadata  metadata keys a producer says better than the generic
//              metadata group does
//     metadataDetail  true when the format's own groups cover what its
//              metadata says (a native binary's headers): the metadata
//              groups are then reference data
//
// A producer reads only `findings` (the parse data a renderer left there:
// `peInfo`, `elfInfo`, `machoInfo`, `x509Certs`, `jarInfo`, `msixInfo`, …,
// and the structured lists analysers record for the report) and the
// format id. It runs when the report draft is captured, right after the
// file was analysed, so a member of a container gets the same facts as
// the opened file, and Node can produce them. No DOM, no App.
//
// Values stay as the file gave them; whatever is text from the file is
// fenced by the Markdown writer (src/report-markdown.js).
// ════════════════════════════════════════════════════════════════════════════

const ReportFacts = (() => {
  const hx = (n) => (typeof n === 'number' && Number.isFinite(n) ? '0x' + n.toString(16) : null);
  const yes = (b) => (b === undefined || b === null ? null : !!b);
  const arr = (v) => (Array.isArray(v) ? v : []);
  const str = (v) => (v === undefined || v === null ? null : String(v));
  const join = (v, sep) => (Array.isArray(v) && v.length ? v.map(String).join(sep || ', ') : null);
  const fixed = (n, d) => (typeof n === 'number' && Number.isFinite(n) ? Math.round(n * 10 ** d) / 10 ** d : null);

  function sink() {
    const out = { groups: [], scripts: [], bodies: [], skipMetadata: [], metadataDetail: false };
    const grp = (g, o) => {
      g.detail = !!(o && o.detail);
      g.keys = (o && o.keys) || 'loupe';
      return g;
    };
    out.fields = (key, title, pairs, o) => {
      const p = pairs.filter(([, v]) => v !== undefined && v !== null && v !== '');
      if (p.length) out.groups.push(grp({ kind: 'fields', key, title, pairs: p }, o));
    };
    out.table = (key, title, columns, rows, o) => {
      if (rows.length) out.groups.push(grp({ kind: 'table', key, title, columns, rows }, o));
    };
    out.list = (key, title, items, o) => {
      const it = items.filter(v => v !== undefined && v !== null && v !== '');
      if (it.length) out.groups.push(grp({ kind: 'list', key, title, items: it }, o));
    };
    out.script = (s) => { if (s && typeof s.text === 'string' && s.text) out.scripts.push(s); };
    out.body = (key, label, lang, text) => {
      if (typeof text === 'string' && text) out.bodies.push({ key, label, lang: lang || null, text });
    };
    return out;
  }

  // ── Shared ──────────────────────────────────────────────────────────────

  function certRows(certs) {
    return arr(certs).map((c) => {
      let pk = c.publicKeyAlgorithm || '';
      if (c.publicKeySize) pk += ' ' + c.publicKeySize + '-bit';
      if (c.publicKeyCurve) pk += ' (' + c.publicKeyCurve + ')';
      return [
        str(c.subjectStr), str(c.issuerStr), str(c.serialNumber), str(c.notBeforeStr), str(c.notAfterStr),
        pk || null, str(c.signatureAlgorithm), c.isSelfSigned ? true : null, c.isCA ? true : null,
      ];
    });
  }
  const CERT_COLS = ['Subject', 'Issuer', 'Serial', 'Not before', 'Not after', 'Public key', 'Signature', 'Self-signed', 'CA'];

  // A Go program's build info (src/renderers/go-binary.js), as Go's own
  // reader reads it: the version, the main module, the dependencies and
  // the build settings; why it did not read; headers Go does not read; the
  // module text as it is when Go cannot parse it.
  function goBuild(out, parsed) {
    if (!parsed || !parsed.isGoBinary) return;
    const g = parsed.goBuildInfo;
    const pairs = typeof GoBinary !== 'undefined' ? GoBinary.summary(g) : [];
    if (g && g.ignored) pairs.push(['Lines Go ignores', g.ignored]);
    if (!g) pairs.push(['Note', 'Go binary recognised by its sections; no build info header was found']);
    else if (g.dataOnly) pairs.push(['Note', 'the build-info marker appears only inside other data, not as a header Go reads; the build info was not read']);
    else if (g.problem) pairs.push(['Not read', g.problem]);
    if (g && g.othersCount && typeof GoBinary !== 'undefined') {
      const lines = GoBinary.otherLines(g);
      pairs.push(['Other headers', g.othersCount + ' that Go\'s reader does not read: ' + lines.join('; ') + (g.othersCount > lines.length ? '; …' : '')]);
    }
    out.fields('go', 'Go build info', pairs);
    out.skipMetadata.push('Go Version', 'Go Module Path', 'Go VCS', 'Go Build Time');
    if (!g) return;
    const mod = (m) => (m ? m.path + (m.version ? ' ' + m.version : '') : null);
    out.table('go.deps', 'Go dependencies', ['Module', 'Version', 'Sum', 'Replaced by'],
      arr(g.deps).map(d => [str(d.path), str(d.version), str(d.sum), d.replace ? mod(d.replace) : null]));
    const extra = arr(g.settings).filter(([k]) => k !== 'vcs' && k !== 'vcs.revision' && k !== 'vcs.time' && k !== 'vcs.modified');
    out.fields('go.settings', 'Go build settings', extra.map(([k, v]) => [str(k), str(v)]), { detail: true, keys: 'file' });
    if (typeof g.modText === 'string' && g.modText) out.body('go.modtext', 'Go module text (Go cannot parse it)', 'text', g.modText);
  }

  // ── Every format ────────────────────────────────────────────────────────

  // Security issues a format records as strings or labels on `autoExec`
  // (the VBA `{ module, patterns }` shape is the macro nodes').
  function autoExec(out, f) {
    if (f.hasMacros) return;
    // A native binary records its scored reasons both here and in
    // `riskReasons` (the model's own table); say each once.
    const said = new Set(arr(f.riskReasons).map(r => r && String(r.label)));
    const items = [];
    for (const a of arr(f.autoExec)) {
      if (typeof a === 'string') { if (!said.has(a)) items.push(a); } else if (a && a.label) items.push(String(a.label));
      else if (a && a.module && Array.isArray(a.patterns)) continue;
    }
    out.list('issues', 'Security issues', items);
  }

  // MITRE ATT&CK techniques named by the format's capability rows.
  function mitre(out, f) {
    if (typeof MITRE === 'undefined' || typeof MITRE.rollupByTactic !== 'function') return;
    const SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
    const seen = new Map();
    const techRe = /\[(T\d{4}(?:\.\d{3})?)\]/g;
    for (const r of arr(f.externalRefs)) {
      if (!r || r._inner || String(r.type || '').toLowerCase() !== 'pattern') continue;
      const hay = String(r.url || r.value || '');
      const sev = String(r.severity || 'medium').toLowerCase();
      let m;
      techRe.lastIndex = 0;
      while ((m = techRe.exec(hay)) !== null) {
        const prev = seen.get(m[1]);
        if (!prev || (SEV[sev] || 0) > (SEV[prev.severity] || 0)) seen.set(m[1], { id: m[1], severity: sev });
      }
    }
    if (!seen.size) return;
    const ids = Array.from(seen.values()).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const rows = [];
    for (const t of arr(MITRE.rollupByTactic(ids))) {
      for (const tech of arr(t.techniques)) rows.push([t.tacticLabel, tech.id, tech.name, tech.severity || null]);
    }
    out.table('mitre', 'MITRE ATT&CK techniques', ['Tactic', 'Technique', 'Name', 'Severity'], rows);
  }

  // ── Native binaries ─────────────────────────────────────────────────────

  function triage(out, f, input) {
    const fmt = f.peInfo ? 'PE' : f.elfInfo ? 'ELF' : f.machoInfo ? 'Mach-O' : null;
    if (!fmt) return;
    // The headers below say what the generic metadata says, and more.
    out.metadataDetail = true;
    const parsed = f.peInfo || f.elfInfo || f.machoInfo;
    if (typeof BinaryVerdict !== 'undefined') {
      let v = null;
      try { v = BinaryVerdict.summarize({ parsed, findings: f, format: fmt, fileSize: (input && input.size) || 0 }); } catch (_) { v = null; }
      if (v) {
        const caps = v.capabilityCounts || {};
        const breakdown = ['critical', 'high', 'medium', 'low'].filter(k => caps[k]).map(k => caps[k] + ' ' + k).join(', ');
        out.fields('binary.triage', 'Binary triage', [
          ['Summary', v.headline || null],
          ['Risk score', typeof v.risk === 'number' ? v.risk + ' / 100' : null],
          ['Signer', v.signer || null],
          ['Badges', join(arr(v.badges).map(b => b && b.label).filter(Boolean))],
          ['Capabilities', caps.total ? caps.total + (breakdown ? ' (' + breakdown + ')' : '') : null],
        ]);
        // The score is read within the range of the file's verdict, which
        // the files inside it can still raise (LoupeReport.captureFinish).
        const g = out.groups[out.groups.length - 1];
        if (g && g.key === 'binary.triage' && typeof v.risk === 'number' && typeof v.gaugeRaw === 'number') {
          g.gauge = { field: 'Risk score', raw: v.gaugeRaw };
        }
      }
    }
    if (typeof BinaryAnomalies !== 'undefined') {
      let a = null;
      try { a = BinaryAnomalies.detect({ parsed, findings: f, format: fmt }); } catch (_) { a = null; }
      const rows = arr(a && a.ribbon).filter(c => c && c.label).map(c => [c.label, c.severity || null, c.mitre || null]);
      out.table('binary.anomalies', 'Anomalies', ['Anomaly', 'Severity', 'MITRE'], rows);
    }
  }

  function pe(out, f) {
    const p = f.peInfo;
    if (!p) return;
    if (p.coff) {
      const o = p.optional || {};
      out.fields('pe.headers', 'PE headers', [
        ['Machine', p.coff.machineStr], ['Sections', p.coff.numSections], ['Timestamp', p.coff.timestampStr],
        ['Characteristics', join(p.coff.characteristicsFlags)], ['PE format', o.magicStr],
        ['Entry point', hx(o.entryPoint)], ['Image base', hx(o.imageBase)], ['Subsystem', o.subsystemStr],
        ['DLL characteristics', join(o.dllCharFlags)],
      ]);
    }
    if (p.security) {
      const s = p.security;
      out.fields('pe.security', 'Security features', [
        ['ASLR', yes(s.aslr)], ['DEP / NX', yes(s.dep)], ['CFG', yes(s.cfg)], ['SEH', yes(s.seh)],
        ['Signed', yes(s.signed)], ['GS', yes(s.gs)], ['High-entropy VA', yes(s.highEntropyVA)],
      ]);
    }
    const dbg = p.debugInfo || {};
    out.fields('pe.ids', 'Identifiers', [
      ['PDB path', dbg.pdbPath], ['Debug GUID', dbg.guid ? dbg.guid + (dbg.age != null ? ' (age ' + dbg.age + ')' : '') : null],
      ['Imphash', p.imphash], ['TLS callbacks', arr(p.tlsCallbacks).length || null],
      ['Overlay', p.overlayInfo && p.overlayInfo.size
        ? p.overlayInfo.size + ' bytes at ' + hx(p.overlayInfo.offset || 0)
          + (p.overlayInfo.entropy != null ? ' (entropy ' + fixed(p.overlayInfo.entropy, 2) + ')' : '') : null],
    ]);
    if (p.versionInfo && typeof p.versionInfo === 'object') {
      out.fields('pe.version', 'Version info', Object.keys(p.versionInfo).map(k => [k, str(p.versionInfo[k])]), { keys: 'file' });
    }
    if (arr(p.certificates).length) {
      out.table('pe.certificates', 'Authenticode certificates', CERT_COLS, certRows(p.certificates));
    }
    // Imports: the DLLs with suspicious functions, then the rest.
    const sus = [];
    const other = [];
    for (const imp of arr(p.imports)) {
      const dll = imp.dllName || imp.dll || imp.name || '?';
      const fns = arr(imp.functions);
      const bad = fns.filter(fn => fn && fn.isSuspicious).map(fn => fn.name);
      if (bad.length) sus.push([dll, bad.length, fns.length, bad.join(', ')]);
      else other.push([dll, fns.length, fns.map(fn => fn && fn.name).filter(Boolean).join(', ')]);
    }
    out.table('pe.imports.suspicious', 'Suspicious imports', ['DLL', 'Suspicious', 'Total', 'Functions'], sus);
    out.table('pe.imports', 'Other imports', ['DLL', 'Functions', 'Names'], other, { detail: true });
    if (p.exports && arr(p.exports.names).length) {
      out.fields('pe.exports.info', 'Exports', [['DLL name', p.exports.dllName], ['Functions', p.exports.numNames || p.exports.names.length]]);
      out.list('pe.exports', 'Exported functions', p.exports.names.map(n => n.name || 'Ordinal#' + n.ordinal), { detail: true, keys: 'loupe' });
    }
    out.table('pe.sections', 'Sections', ['Name', 'Virtual size', 'Raw size', 'Entropy', 'Flags'],
      arr(p.sections).map(s => [str(s.name), hx(s.virtualSize || 0), hx(s.rawDataSize || 0), fixed(s.entropy, 2),
        join(s.charFlags) || str(s.characteristics)]), { detail: true });
    if (p.richHeader && arr(p.richHeader.entries).length) {
      out.table('pe.rich', 'Rich header (XOR key ' + hx(p.richHeader.xorKey || 0) + ')', ['CompID', 'BuildID', 'Count'],
        p.richHeader.entries.map(e => [e.compId, e.buildId, e.count]), { detail: true });
    }
    out.table('pe.resources', 'Resources', ['Type', 'Entries'],
      arr(p.resources).map(r => [r.typeName || 'Type#' + r.id, r.count || null]), { detail: true });
    out.table('pe.directories', 'Data directories', ['Directory', 'RVA', 'Size'],
      arr(p.dataDirectories).filter(d => d && d.size > 0).map(d => [str(d.name), hx(d.rva || 0), hx(d.size || 0)]), { detail: true });
    if (p.isXll) {
      out.fields('pe.xll', 'Excel add-in (XLL)', [
        ['Runtime', p.xllIsExcelDna ? 'Excel-DNA managed add-in (.NET)' : null],
        ['Hooks', join(p.xllExports)],
        ['Note', 'Excel loads it as a DLL; xlAutoOpen runs on load'],
      ]);
    }
    if (p.isAutoHotkey) {
      out.fields('pe.ahk', 'Compiled AutoHotkey script', [
        ['Script offset', hx(p.autoHotkeyOffset)],
        ['Script size', typeof p.autoHotkeyScript === 'string' ? p.autoHotkeyScript.length : null],
      ]);
      if (typeof p.autoHotkeyScript === 'string') {
        out.script({ label: 'AutoHotkey script', name: null, lang: 'ahk', text: p.autoHotkeyScript.replace(/\r\n?/g, '\n') });
      }
    }
    goBuild(out, p);
  }

  // A .NET assembly's metadata (pe.dotnet.assembly, dotnet-assembly.js),
  // and an apphost's bundle (pe.dotnetHost).
  function dotnet(out, f) {
    const p = f.peInfo;
    const dn = p && p.dotnet && p.dotnet.assembly;
    const h = p && p.dotnetHost;
    if (h) {
      out.fields('dotnet.host', '.NET apphost', [
        ['Starts', h.target], ['Single-file bundle', h.bundle ? 'version ' + h.bundle.major + '.' + h.bundle.minor + ', ' + h.bundle.files.length + ' files' : null],
        ['Bundle ID', h.bundle && h.bundle.id],
      ]);
      if (h.bundle) out.table('dotnet.bundle', 'Bundled files', ['Path', 'Type', 'Size', 'Compressed'],
        arr(h.bundle.files).map(x => [str(x.path), str(x.type), x.size, x.compressedSize || null]));
    }
    if (!dn) return;
    if (!dn.ok) {
      out.fields('dotnet', '.NET assembly', [['Metadata', 'not read: ' + arr(dn.problems).join('; ')]]);
      return;
    }
    out.skipMetadata.push('Assembly', 'Public Key Token', 'MVID', 'Target Framework', 'Managed Entry Point', '.NET Application',
      '.NET Types / Methods', 'String Literals', 'P/Invoke Imports', 'Managed Resources');
    const id = dn.identity || {};
    const c = dn.counts || {};
    const ep = dn.entryPoint || {};
    out.fields('dotnet', '.NET assembly', [
      ['Assembly', id.name], ['Version', id.version], ['Culture', id.culture], ['Public key token', id.publicKeyToken],
      ['Module', id.module], ['MVID', id.mvid], ['Target framework', id.targetFramework],
      ['Application', join(dn.shape, '; ')],
      ['Entry point', ep.name || (ep.native ? 'native entry point' : ep.file ? 'in module ' + ep.file : null)],
      ['Types', c.types], ['Methods', c.methods], ['Fields', c.fields], ['String literals', c.strings],
      ['Members referenced', c.memberRefs], ['P/Invoke imports', c.pinvoke || null], ['Resources', c.resources || null],
      ['Metadata version', dn.metadata && dn.metadata.version], ['Table stream', dn.metadata && dn.metadata.tablesStream],
      ['Not read', arr(dn.problems).concat(arr(dn.limits)).join('; ') || null],
    ]);
    out.table('dotnet.attributes', 'Assembly attributes', ['Attribute', 'Value'], arr(id.attributes).map(a => [str(a[0]), str(a[1])]));
    out.table('dotnet.protection', 'Obfuscation and protection', ['What', 'Evidence'], arr(dn.obfuscation).map(o => [str(o.name), str(o.evidence)]));
    out.table('dotnet.notable', 'Framework members an analyst looks for first', ['What', 'Member', 'Called from'],
      arr(dn.notable).map(n => [str(n.group), str(n.api), join(n.callers)]));
    out.table('dotnet.pinvoke', 'Native imports (P/Invoke)', ['DLL', 'Function', 'Declared as', 'Called from'],
      arr(dn.pinvoke).map(x => [str(x.dll), str(x.name), str(x.method), join(x.callers)]));
    if (dn.reach) {
      const r = dn.reach;
      out.fields('dotnet.reach', 'What the entry point reaches', [
        ['From', join(r.from)], ['Methods reached', r.methods],
        ['Native imports', join(r.pinvoke)], ['Framework members', join(r.apis.slice(0, 80))],
      ], { keys: 'loupe' });
    }
    out.table('dotnet.resources', 'Managed resources', ['Resource', 'Size', 'Holds', 'Visibility'],
      arr(dn.resources).map(x => [str(x.name), x.where ? null : x.size,
        x.where || (x.format === '.resources' ? '.resources, ' + arr(x.entries).length + ' entries'
          : x.format === 'costura' ? 'Costura: ' + x.costura.name + (x.costura.compressed ? ' (deflate)' : '') : x.magic || null),
        x.public ? 'public' : 'private']));
    const entries = [];
    for (const x of arr(dn.resources)) {
      for (const e of arr(x.entries)) {
        entries.push([str(x.name), str(e.name), str(e.type).replace(/^ResourceTypeCode\./, '').split(',')[0],
          e.value !== undefined && e.value !== null ? str(e.value) : (e.carved ? e.carved.size + ' bytes (' + (e.magic || 'data') + ') inside the serialized object' : e.size + ' bytes' + (e.magic ? ' (' + e.magic + ')' : ''))]);
      }
    }
    out.table('dotnet.resourceEntries', '.resources entries', ['Resource', 'Name', 'Type', 'Value'], entries, { detail: entries.length > 40 });
    out.table('dotnet.arrays', 'Array initialisers (static data)', ['Field', 'Size', 'Entropy', 'First bytes', 'Used by'],
      arr(dn.arrays).map(a => [str(a.field), a.size, a.entropy, str(a.head), join(a.users)]));
    out.table('dotnet.strings', 'String literals and the methods that load them', ['String', 'Loaded by'],
      arr(dn.strings).map(x => [str(x.value), join(x.users)]), { detail: true });
    out.table('dotnet.references', 'Referenced assemblies', ['Assembly', 'Version', 'Public key token'],
      arr(dn.references).map(x => [str(x.name), str(x.version), str(x.token)]), { detail: true });
    out.table('dotnet.apis', 'Members it references, by type', ['Type', 'Members', 'Call sites'],
      arr(dn.apis).map(a => [str(a.type), join(a.members), a.callers || null]), { detail: true });
    out.table('dotnet.types', 'Types', ['Type', 'Kind', 'Base', 'Methods', 'Fields'],
      arr(dn.types).map(t => [str(t.name), str(t.kind), str(t.base), t.methods, t.fields]), { detail: true });
  }

  // A Python program packed into a PE / ELF / Mach-O (`pythonInfo`,
  // src/renderers/python-packed.js).
  function pythonPacked(out, f) {
    const m = f.pythonInfo;
    if (!m) return;
    out.skipMetadata.push('Packer', 'Python Version', 'Python Entry Script', 'Python Entry Scripts', 'Python Modules');
    const g = m.groups || {};
    const pyz = m.pyz;
    const a = m.archive;
    const scripts = arr(m.scripts);
    out.fields('python', 'Python program (' + m.packer + ')', [
      ['Packer', m.packer + (m.version ? ' ' + m.version : '')], ['Packer version from', join(m.versionEvidence, '; ')],
      ['Python', m.python], ['Python version from', m.pythonFrom], ['Python library', m.pythonLibrary],
      ['Archive offset', a ? hx(a.offset) : null], ['Archive size', a ? a.size : null], ['Cookie offset', a ? hx(a.cookieOffset) : null],
      ['Cookie magic', a && a.magic === 'modified' ? 'changed: ' + a.magicBytes : null],
      ['Entry scripts', join(scripts.filter(s => s.own).map(s => s.name))],
      [m.packer + ' scripts', join(scripts.filter(s => !s.own).map(s => s.name))],
      ['Archive members', a ? arr(m.entries).length : null],
      ['PYZ', pyz ? pyz.name : null], ['Modules', pyz ? arr(pyz.modules).length : null],
      ['The program\'s modules', pyz ? g.program : null], ['Dependency modules', pyz ? g.dependency : null],
      ['Standard library modules', pyz ? g.stdlib : null], ['PyInstaller modules', pyz ? g.pyinstaller : null],
      ['The program\'s packages', join(m.program)], ['Runtime options', join(m.options, '; ')],
      ['PYZ encrypted', pyz ? yes(pyz.encrypted) : null], ['Cipher', pyz && pyz.cipher], ['Key', pyz && pyz.key], ['Key from', pyz && pyz.keyFrom],
      ['Module zip', m.packer === 'py2exe' ? (m.zipPath || '(appended to the program)') : null],
      ['Payload', m.payload ? m.payload.size + ' bytes at ' + hx(m.payload.offset) + (m.payload.compressed ? ' (zstd, not unpacked)' : '') : null],
      ['Notes', join(m.notes, '; ')],
      ['Not read', arr(m.problems).concat(pyz ? arr(pyz.problems) : [], arr(m.limits)).join('; ') || null],
    ]);
    out.table('python.scripts', 'Entry scripts', ['Script', 'Whose', 'Source file', 'Imports', 'Strings'],
      scripts.map(s => [str(s.name), s.own ? 'the program' : m.packer, str(s.file), join(s.imports), s.own ? s.strings : null]));
    const mods = pyz ? arr(pyz.modules) : [];
    out.table('python.program', 'The program\'s modules', ['Module', 'Kind', 'Stored'],
      mods.filter(x => x.group === 'program').map(x => [str(x.name), str(x.kind), x.length]));
    out.table('python.dependencies', 'Dependency modules', ['Module', 'Kind', 'Stored'],
      mods.filter(x => x.group === 'dependency').map(x => [str(x.name), str(x.kind), x.length]), { detail: true });
    out.table('python.members', 'Archive members', ['Name', 'Type', 'Stored', 'Size', 'Compressed', 'Whose'],
      arr(m.entries).map(e => [str(e.name), str(e.typeName), e.stored, e.size, e.compressed ? true : null, str(e.group)]), { detail: true, keys: 'file' });
  }

  // A compiled AutoIt script, in a PE or a bare .a3x (`autoitInfo`,
  // src/renderers/autoit-script.js). `scs`: what each script entry says,
  // numbered when there are several.
  function scs(m, k) {
    const list = arr(m.scripts).length ? arr(m.scripts) : (m.script ? [m.script] : []);
    return [].concat(...list.map((x, i) => arr(x && x[k]).map(y => (list.length > 1 ? 'script entry ' + (i + 1) + ': ' : '') + y)));
  }
  function autoit(out, f) {
    const m = f.autoitInfo;
    if (!m) return;
    out.skipMetadata.push('AutoIt Script', 'AutoIt Script Lines', 'AutoIt Carried Files', 'AutoIt');
    const w = m.where || {};
    const sc = m.script;
    const s = m.stub;
    const stub = s ? [s.compiledStub ? 'compiled-script stub' : s.interpreter ? 'AutoIt v3 interpreter' : null, s.arch, s.console ? 'console' : null,
      s.upx ? 'UPX-packed' : null].filter(Boolean).join(', ') : null;
    out.fields('autoit', m.format ? 'Compiled AutoIt script' : 'AutoIt', [
      ['Format', m.generation],
      ['Where', m.format ? w.label : null],
      ['Script', sc ? (sc.kind === 'tokenised' ? 'tokenised' : 'source text') + ', ' + sc.lines + ' lines' + (sc.ok ? '' : ', not read in full') : null],
      ['Carried files', m.format ? m.files : null],
      ['Script entries', m.scriptCount || null],
      ['Lists of script data', m.groups ? arr(m.groups).map(g => str(g.format) + ' at byte ' + g.offset + ' (' + str(g.where) + ', ' + g.entries + ' entries)').join('; ') : null],
      ['Strings beside the script', sc && sc.stringCount ? sc.stringCount + ' (strings.txt)' : null],
      ['Functions defined', m.format ? m.functionCount : null],
      ['Compile options', join(m.options, '; ')],
      ['Not read', arr(m.problems).concat(scs(m, 'problems'), arr(m.limits), scs(m, 'limits')).join('; ') || null],
      ['Not what the compiler writes', join(m.anomalies, '; ')],
      ['Notes', join(m.notes, '; ')],
      ['Stub', stub || null], ['CompiledScript version string', s ? s.compiledScript : null],
      ['Generation', m.format], ['Offset', m.format ? hx(w.offset) : null], ['Size', m.format ? w.size : null],
      ['Signature', m.signature ? (m.signature === 'standard' ? 'standard' : 'changed' + (m.signatureBytes ? ': ' + m.signatureBytes : '')) : null],
      ['Key material', m.keyMaterial],
      ['Script bytes unpacked', sc ? sc.bytes : null], ['Script tokens', sc && sc.kind === 'tokenised' ? sc.tokens : null],
    ]);
    out.table('autoit.entries', 'Entries', ['Entry', 'Name', 'Path when compiled', 'Compressed', 'Stored', 'Size', 'Adler-32', 'Created', 'Modified'],
      arr(m.entries).map(e => [str(e.kind), str(e.name), str(e.path), yes(e.compressed), e.stored, e.size,
        e.crcOk === null || e.crcOk === undefined ? null : (e.crcOk ? 'ok' : 'mismatch'), str(e.created), str(e.modified)]), { keys: 'file' });
    out.list('autoit.directives', 'Directives', arr(m.directives), { keys: 'file' });
    out.list('autoit.functions', 'Functions defined', arr(m.functions), { detail: true, keys: 'file' });
    out.table('autoit.calls', 'Built-in functions called', ['Function', 'Calls'], arr(m.calls).map(([k, n]) => [str(k), n]), { detail: true });
  }

  // Which wrapper a program is (`exeInfo.wrappers`, src/exe-wrappers.js):
  // one group per wrapper — its kind, version, the evidence, where its
  // payload is, whether it was unpacked and why; a kind another reader
  // reads points at that reader's group. A program over its size limit
  // (`exeInfo.overLimit`): what was read of it.
  function wrappers(out, f) {
    const x = f.exeInfo;
    if (!x) return;
    const o = x.overLimit;
    if (o) {
      out.fields('exe.overLimit', 'Over the size limit', [
        ['Format', o.label], ['Size', o.size], ['Limit', o.cap],
        ['Read', 'its headers and its wrapper, from a bounded slice; the rest was not analysed'],
        ['Not looked for', arr(o.notLookedFor).length ? join(o.notLookedFor, ', ') : null],
        ['Machine', o.machine], ['Sections', o.sections], ['Entry point', o.entry != null ? hx(o.entry) : null],
      ]);
    }
    for (const w of arr(x.wrappers)) {
      if (!w) continue;
      const p = w.payload;
      out.fields('wrapper', 'Wrapper: ' + str(w.label), [
        ['Kind', str(w.kind)], ['Family', str(w.family)], ['Version', str(w.version)],
        ['Evidence', join(w.evidence, '; ')],
        ['Payload', p ? (p.method ? p.method + ', ' : '') + p.size + ' bytes at byte ' + p.offset : null],
        ['Unpacked', str(w.unpacked)], ['Why', str(w.why)],
        ['Facts', w.factsTitle ? 'see ' + w.factsTitle : null],
      ].concat(arr(w.info).map(([k, v]) => [str(k), str(v)])));
    }
  }

  // A 7-Zip self-extractor read by its reader (`exeInfo.sfx7z`,
  // src/renderers/sevenz-sfx.js): its archive, and the configuration block
  // its stub reads — whether 7-Zip's stub would read it, what it runs, and
  // every pair in it (keys and values are the file's).
  function sfx7z(out, f) {
    const s = f.exeInfo && f.exeInfo.sfx7z;
    if (!s) return;
    const a = s.archive, c = s.config || {};
    const stops = a ? Object.keys(a.stops || {}).map(k => a.stops[k] + ' ' + k).join(', ') : '';
    out.fields('sfx7z', '7-Zip self-extractor', [
      ['Archive', a ? '7z ' + str(a.version) + ', ' + a.size + ' bytes at byte ' + a.offset : 'not read'],
      ['Files in the archive', a ? a.files : null],
      ['Files with data, listed', a ? a.listed : null],
      ['Folders', a ? a.folders : null],
      ['Methods', a ? join(a.methods) : null],
      ['File list compressed', a ? yes(a.encodedHeader) : null],
      ['Not unpacked', stops || null],
      ['Dictionary past the window', a && a.wide ? a.wide.folders + ' folders (' + a.wide.files + ' files) declare ' + a.wide.dictionary + ' bytes; Loupe keeps ' + a.wide.window : null],
      ['File list', a && a.damage ? str(a.damage) : null],
      ['Configuration block', c.state === 'config' ? c.size + ' bytes at byte ' + c.offset + (c.open ? ', to the end of the file' : '')
        : c.state === 'refused' ? 'a start marker at byte ' + c.offset + ' that 7-Zip\'s stub refuses: ' + str(c.why) : 'none'],
      ['Read as 7-Zip reads it', c.state === 'config' ? (c.parsed ? 'yes' : 'no: ' + str(c.error) + '; 7-Zip\'s stub stops there ("Config failed") and unpacks nothing') : null],
      ['Pairs', c.state === 'config' ? c.count : null],
      ['Runs after unpacking', c.state === 'config' && arr(c.runs).length ? arr(c.runs).map(([k, v]) => k + ': ' + v).join('; ') : null],
      ['Title', c.title], ['Prompt before unpacking', c.prompt], ['Install path', c.installPath], ['Directory', c.directory],
    ]);
    if (c.state === 'config') {
      out.table('sfx7z.config', 'Self-extractor configuration', ['Key', 'Value'], arr(c.pairs).map(x => [str(x.key), str(x.value)]), { keys: 'file' });
      if (c.more) out.list('sfx7z.more', 'Self-extractor configuration, not kept', [c.more + ' more pairs (the text file inside it has them all)']);
    }
  }

  // An NSIS installer read by its reader (`exeInfo.nsis`,
  // src/renderers/nsis-installer.js): what it is, how its payload is
  // compressed, its script's size, and the calls that matter — what it
  // runs, the plug-ins it calls with their arguments (System::Call strings
  // included), the files, registry values and shortcuts it writes, what
  // it deletes. Each list keeps NsisInstaller's FACT_ROWS rows; its count
  // is exact. The values are the file's.
  const NSIS_CALLS = [
    ['exec', 'NSIS: what it runs', ['Instruction', 'Command or file', 'Parameters', 'Verb']],
    ['plugin', 'NSIS: plug-in calls', ['Call', 'Arguments']],
    ['system', 'NSIS: System::Call strings', ['Call']],
    ['file', 'NSIS: files it writes', ['Name', 'Data']],
    ['uninstaller', 'NSIS: uninstallers it writes', ['Path']],
    ['registry', 'NSIS: registry values it writes', ['Instruction', 'Key', 'Value name', 'Data']],
    ['regdel', 'NSIS: registry it deletes', ['Key', 'Value']],
    ['shortcut', 'NSIS: shortcuts it creates', ['Link', 'Target', 'Parameters']],
    ['delete', 'NSIS: files and folders it deletes', ['Path']],
    ['copy', 'NSIS: files it copies', ['From', 'To']],
    ['rename', 'NSIS: files it renames', ['From', 'To']],
    ['ini', 'NSIS: INI values it writes', ['File', 'Section', 'Key', 'Value']],
    ['regdll', 'NSIS: DLLs it registers', ['DLL', 'Function']],
  ];
  function nsis(out, f) {
    const n = f.exeInfo && f.exeInfo.nsis;
    if (!n) return;
    const c = n.counts || {};
    const calls = n.calls || {};
    const counted = (k) => (calls[k] ? calls[k].n : null);
    out.fields('nsis', 'NSIS installer', [
      ['Version', str(n.version)],
      ['Strings', n.unicode === null || n.unicode === undefined ? null : (n.unicode ? 'Unicode' : 'ANSI')],
      // Whether the stub says how its strings are read, or Loupe guessed.
      ['Read as', n.version ? (arr(n.guess).length ? 'a guess from the data (' + join(n.guess, ', ') + '): its stub does not say' : 'its stub is built (its imports)') : null],
      ['Uninstaller', yes(n.uninstaller)],
      ['Payload', n.size + ' bytes at byte ' + n.offset],
      ['Compression', n.method ? str(n.method) + (n.solid === null ? '' : n.solid ? ', solid' : ', each item on its own') : null],
      ['Header bytes', n.headerSize],
      ['64-bit target', n.target64 ? true : null],
      ['Name', str(n.name)],
      ['Install folder', str(n.installDir)],
      ['Instructions', c.instructions === undefined ? null : c.instructions],
      ['Sections', c.sections === undefined ? null : c.sections],
      ['Functions', n.functions === undefined ? null : n.functions],
      ['Pages', arr(n.pageKinds).length ? join(n.pageKinds) : null],
      ['Languages', arr(n.languages).length ? join(n.languages) : null],
      ['Files named', n.version ? n.files : null],
      ['Uninstallers written', n.uninstallers || null],
      ['Files inside', n.version ? n.listed : null],
      ['Folders', str(n.folders)],
      ['Data blocks no instruction names', n.unnamed || null],
      ['7z archive read in place', n.inArchive ? str(n.inArchive.path) + ', ' + n.inArchive.listed + ' files' : null],
      ['Runs', counted('exec')], ['Plug-in calls', counted('plugin')], ['System::Call strings', counted('system')],
      ['Not read', arr(n.stops).length ? join(n.stops, '; ') : null],
      ['Script', n.scriptChars ? n.scriptChars + ' characters (the script file inside it' + (n.scriptFile ? ': its first ' + n.scriptFile.bytes + ' of ' + n.scriptFile.of + ' bytes, what the contents scan analyses of a text file' : '') + ')' : null],
    ]);
    for (const [k, title, cols] of NSIS_CALLS) {
      const l = calls[k];
      if (!l || !arr(l.rows).length) continue;
      out.table('nsis.' + k, title, cols, arr(l.rows).map(r => cols.map((_, i) => str(r[i]))), { keys: 'file' });
      if (l.n > l.rows.length) out.list('nsis.' + k + '.more', title + ', not kept', [(l.n - l.rows.length) + ' more (the script file inside it has them all)']);
    }
  }

  // An Inno Setup installer read by its reader (`exeInfo.inno`,
  // src/renderers/inno-installer.js): what it is, the release whose layout
  // read it, how its files are compressed, what its setup data says it does
  // (each kind of entry, its conditions as written; InnoInstaller's
  // FACT_ROWS rows a kind, counts exact) and its Pascal script's imports,
  // functions and strings. The values are the file's.
  const INNO_ENTRIES = [
    ['run', 'Inno Setup: [Run]', ['Name', 'Parameters', 'WorkingDir', 'Verb', 'Flags', 'ShowCmd', 'Wait', 'Check', 'Tasks', 'Components', 'BeforeInstall', 'AfterInstall']],
    ['uninstallRun', 'Inno Setup: [UninstallRun]', ['Name', 'Parameters', 'WorkingDir', 'RunOnceId', 'Flags', 'Check']],
    ['registry', 'Inno Setup: [Registry]', ['Root', 'Subkey', 'ValueName', 'ValueType', 'ValueData', 'Flags', 'Check', 'Tasks']],
    ['icons', 'Inno Setup: [Icons]', ['IconName', 'Filename', 'Parameters', 'WorkingDir', 'Check', 'Tasks']],
    ['ini', 'Inno Setup: [INI]', ['Filename', 'Section', 'Entry', 'Value', 'Flags']],
    ['installDelete', 'Inno Setup: [InstallDelete]', ['Name', 'Type', 'Check']],
    ['uninstallDelete', 'Inno Setup: [UninstallDelete]', ['Name', 'Type', 'Check']],
    ['files', 'Inno Setup: [Files]', ['SourceFilename', 'DestName', 'Data', 'Flags', 'Check', 'Tasks', 'Components', 'BeforeInstall', 'AfterInstall', 'DownloadUserName', 'DownloadPassword', 'ExtractArchivePassword']],
    ['dirs', 'Inno Setup: [Dirs]', ['DirName', 'Flags', 'Check']],
    ['tasks', 'Inno Setup: [Tasks]', ['Name', 'Description', 'Flags', 'Check']],
    ['types', 'Inno Setup: [Types]', ['Name', 'Description', 'Check']],
    ['components', 'Inno Setup: [Components]', ['Name', 'Description', 'Types', 'Check']],
    ['languages', 'Inno Setup: [Languages]', ['Name', 'LanguageName', 'LanguageID']],
  ];
  function inno(out, f) {
    const n = f.exeInfo && f.exeInfo.inno;
    if (!n) return;
    const hd = n.header || {};
    const code = n.code || null;
    const files = Number.isFinite(n.inside) ? n.inside : Math.max(0, (n.listed || 0) - (n.program ? 1 : 0) - arr(n.dlls).length);
    out.fields('inno', 'Inno Setup installer', [
      ['Version', str(n.version)],
      ['Setup data id', str(n.id)],
      ['Layout', n.layout ? 'Inno Setup ' + n.layout + ' (' + str(n.layoutBy) + ')' : null],
      ['Read by a guess', str(n.guess)],
      ['Strings', n.unicode === null || n.unicode === undefined ? null : (n.unicode ? 'Unicode' : 'ANSI, read as Windows-1252')],
      ['Setup data', n.size ? n.size + ' bytes at byte ' + n.offset : 'at byte ' + n.offset],
      ['Files at', n.filesAt ? n.filesAt : null],
      ['Compression', str(n.compression)],
      ['Encryption', n.encryption && n.encryption !== 'none' ? (n.encryption === 'full' ? 'full (setup data and files)' : 'files') : n.encryptionUsed ? 'some files' : null],
      ['Password', n.password ? true : null],
      ['Privileges required', str(n.privileges)],
      ['App name', str(hd.AppName)], ['App version', str(hd.AppVersion)], ['Publisher', str(hd.AppPublisher)],
      ['Publisher URL', str(hd.AppPublisherURL)], ['Support URL', str(hd.AppSupportURL)], ['Updates URL', str(hd.AppUpdatesURL)],
      ['App id', str(hd.AppId)], ['Install folder', str(hd.DefaultDirName)], ['Start menu group', str(hd.DefaultGroupName)],
      ['Architectures allowed', str(hd.ArchitecturesAllowed)], ['64-bit mode on', str(hd.ArchitecturesInstallIn64BitMode)],
      ['Setup program', n.program ? n.program.size + ' bytes at byte ' + n.program.offset + ' (a file inside it)' : null],
      ['DLLs Setup loads', arr(n.dlls).length ? arr(n.dlls).map(d => d.path + ' (' + d.size + ' bytes)').join(', ') : null],
      ['[Files] entries', n.files === undefined ? null : n.files],
      ['Files inside', n.id ? files : null],
      ['Setup data files inside', arr(n.data).length || null],
      ['[Files] entries with no data in it', n.external || null],
      ['Pascal script', code ? code.bytes + ' bytes' + (code.ok ? ', ' + code.functions + ' functions, ' + code.nImports + ' imported, ' + code.nStrings + ' strings' : ': ' + str(code.error))
        + (code.notListed ? '; not listed: ' + (code.ok ? code.notListed.functions + ' functions, ' : '') + code.notListed.bytes + ' bytes (its compiled bytes are a file inside it)' : '') : null],
      ['What this lists', str(n.states)],
      ['Not read', arr(n.stops).length ? join(n.stops, '; ') : null],
      ['Listing', n.scriptChars ? n.scriptChars + ' characters (the listing file inside it' + (n.scriptFile ? ': its first ' + n.scriptFile.bytes + ' of ' + n.scriptFile.of + ' bytes, what the contents scan analyses of a text file' : '') + ')' : null],
    ]);
    if (arr(n.data).length) out.table('inno.data', 'Inno Setup: texts, messages and images its setup data carries (files inside it)', ['File', 'Size', 'What'], arr(n.data).map(d => [str(d.path), d.size, str(d.what)]), { keys: 'file' });
    const e = n.entries || {};
    for (const [k, title, cols] of INNO_ENTRIES) {
      const l = e[k];
      if (!l || !arr(l.rows).length) continue;
      // An entry whose values were not kept says so in its first column.
      out.table('inno.' + k, title, cols, arr(l.rows).map(r => (r && r._notKept ? cols.map((c, i) => (i ? null : '(not kept: past the characters Loupe keeps of this kind)')) : cols.map(c => str(r[c])))), { keys: 'file' });
      const more = l.n - arr(l.rows).length;
      if (more > 0 || l.lost) out.list('inno.' + k + '.more', title + ', not kept', [(more > 0 ? more + ' more' : '') + (more > 0 && l.lost ? '; ' : '') + (l.lost ? l.lost + ' of this kind are not listed: past the characters Loupe keeps of it' : ' (the listing file inside it has them all)')]);
    }
    if (code && code.ok) {
      if (arr(code.imports).length) out.table('inno.imports', 'Inno Setup: functions its Pascal script imports', ['Function', 'DLL'], arr(code.imports).map(x => [str(x[2]), str(x[1]) || null]), { keys: 'file' });
      if (arr(code.exported).length) out.list('inno.functions', 'Inno Setup: functions its Pascal script names', arr(code.exported).map(String), { keys: 'file' });
      if (arr(code.strings).length) out.list('inno.strings', 'Inno Setup: strings in its Pascal script', arr(code.strings).map(String), { keys: 'file' });
      if (code.stringsCut) out.list('inno.strings.more', 'Inno Setup: strings in its Pascal script, not kept', ['more than these (the listing file inside it has them all)']);
    }
  }

  // What a PE / ELF / Mach-O carries (`exeInfo.contents`,
  // src/exe-contents.js): the files inside it by where they came from,
  // the resources and overlay pieces listed, and what was not listed and
  // why.
  function exeContents(out, f) {
    const c = f.exeInfo && f.exeInfo.contents;
    if (!c) return;
    const counts = c.counts || {};
    const by = Object.keys(counts).filter(k => counts[k]).sort().map(k => k + ' ' + counts[k]);
    const notListed = arr(c.notListed);
    out.fields('exe.contents', 'What it carries', [
      ['Files inside', c.total || 0],
      ['By source', by.length ? by.join(', ') : null],
      ['Not listed', notListed.length || null],
      ['Read only in part', join(c.limits, '; ')],
      ['Listed for the contents scan', c.cut ? c.cut.listed + ' of ' + c.cut.found : null],
    ]);
    out.table('exe.contents.listed', 'Resources and overlay listed as files', ['File', 'From', 'Offset', 'Size', 'What', 'Same bytes elsewhere'],
      arr(c.listed).map(x => [str(x.path), str(x.source), hx(x.offset), x.size, str(x.what) + (x.note ? ' (' + x.note + ')' : ''), x.aliases || null]));
    out.table('exe.contents.notListed', 'Carried, not listed as a file', ['What', 'Offset', 'Size', 'Why'],
      notListed.map(x => [str(x.what), hx(x.offset), typeof x.size === 'number' ? x.size : null, str(x.why)]));
  }

  // Python bytecode (`pycInfo`, src/renderers/pyc-renderer.js).
  function pyc(out, f) {
    const p = f.pycInfo;
    if (!p) return;
    out.skipMetadata.push('Python Version', 'Source Hash', 'Source Modified', 'Source File', 'Code Objects', 'String Constants', 'Imports');
    const h = p.header || {};
    const c = p.counts || {};
    out.fields('pyc', 'Python bytecode', [
      ['Python', p.version], ['Magic', p.magic], ['Source file', p.file],
      ['Source modified', h.mtime ? new Date(h.mtime * 1000).toISOString().replace('.000Z', 'Z') : null], ['Source hash', h.hash],
      ['Source size', h.sourceSize || null],
      ['Code objects', c.code], ['String constants', c.strings], ['Bytes constants', c.bytes], ['Names', c.names],
      ['Imports', join(p.imports)],
      ['Not read', arr(p.problems).concat(arr(p.limits)).join('; ') || null],
    ]);
    out.list('pyc.functions', 'Functions and classes', arr(p.functions), { detail: true, keys: 'file' });
    out.table('pyc.payloads', 'Code and data in bytes constants', ['In', 'What', 'Size', 'Offset'],
      arr(p.payloads).map(x => [str(x.where), str(x.kind), x.size, hx(x.offset)]));
  }

  function elf(out, f) {
    const e = f.elfInfo;
    if (!e) return;
    const id = e.ident || {};
    const h = e.header || {};
    out.fields('elf.header', 'ELF header', [
      ['Class', id.classStr], ['Endianness', id.dataStr], ['OS / ABI', id.osabiStr], ['Type', h.typeStr],
      ['Machine', h.machineStr], ['Entry point', h.entry != null ? hx(h.entry) : null], ['Interpreter', e.interpreter],
      ['Strings extracted', e.stringCount != null ? e.stringCount : null],
    ]);
    if (e.security) {
      const s = e.security;
      out.fields('elf.security', 'Security features', [
        ['RELRO', s.relro || null], ['NX', yes(s.nx)], ['PIE', yes(s.pie)], ['Stack canary', yes(s.canary)],
        ['Fortify', yes(s.fortify)], ['Stripped', yes(s.stripped)],
      ]);
    }
    out.list('elf.needed', 'Shared libraries needed', arr(e.neededLibs).map(String), { keys: 'loupe' });
    const syms = arr(e.dynsyms).concat(arr(e.symtab));
    const bad = syms.filter(s => s && (s._suspicious || s._risky));
    out.table('elf.symbols.suspicious', 'Suspicious symbols', ['Symbol', 'Type', 'Bind'],
      bad.map(s => [str(s.name), str(s.type), str(s.bind)]));
    out.list('elf.symbols', 'Other named symbols', syms.filter(s => s && s.name && !s._suspicious && !s._risky).map(s => s.name),
      { detail: true });
    out.table('elf.sections', 'Sections', ['Name', 'Type', 'Size', 'Entropy', 'Flags'],
      arr(e.sections).map(s => [str(s.name), str(s.typeStr), hx(s.size || 0), fixed(s.entropy, 2), str(s.flagsStr)]), { detail: true });
    out.table('elf.segments', 'Segments', ['Type', 'Flags', 'File size', 'Memory size'],
      arr(e.segments).map(s => [str(s.typeStr), str(s.flagsStr), hx(s.filesz || 0), hx(s.memsz || 0)]), { detail: true });
    out.table('elf.dynamic', 'Dynamic entries', ['Tag', 'Value'],
      arr(e.dynamic).filter(d => d && d.tagName !== 'DT_NULL').map(d => [str(d.tagName), str(d.valStr || d.val)]), { detail: true });
    out.table('elf.notes', 'Notes', ['Name', 'Type', 'Description'],
      arr(e.notes).map(n => [str(n.name), n.type, str(n.desc || '')]), { detail: true });
    out.table('elf.verneed', 'Version needs', ['File', 'Versions'],
      arr(e.verneed).map(v => [str(v.file || '?'), arr(v.versions).map(x => x.name).join(', ')]), { detail: true });
    goBuild(out, e);
  }

  function macho(out, f) {
    const m = f.machoInfo;
    if (!m) return;
    if (m.fatHeader) {
      out.table('macho.fat', 'Universal binary (' + (m.fatHeader.nfat_arch || 0) + ' architectures)', ['CPU', 'Subtype', 'Offset', 'Size'],
        arr(m.fatHeader.archs).map(a => [str(a.cputypeStr), str(a.cpusubtypeStr), a.offset, a.size]));
    }
    const bv = m.buildVersion || {};
    out.fields('macho.header', 'Mach-O header', [
      ['CPU', m.cputypeStr ? m.cputypeStr + (m.cpusubtypeStr ? ' (' + m.cpusubtypeStr + ')' : '') : null],
      ['File type', m.filetypeStr ? m.filetypeStr + (m.filetypeDesc ? ' — ' + m.filetypeDesc : '') : null],
      ['Load commands', m.ncmds], ['Flags', join(m.flagsList)], ['UUID', m.uuid],
      ['Entry point', m.entryPoint != null ? hx(m.entryPoint) : null],
      ['Platform', bv.platform], ['Minimum OS', bv.minos], ['SDK', bv.sdk],
    ]);
    if (m.security) {
      const s = m.security;
      out.fields('macho.security', 'Security features', [
        ['PIE', yes(s.pie)], ['ARC', yes(s.arc)], ['Stack canary', yes(s.stackCanary)], ['NX', yes(s.nx)],
        ['Code signed', yes(s.codeSign)], ['Encrypted', yes(s.encrypted)], ['Fortify', yes(s.fortify)],
      ]);
    }
    if (m.codeSignature) {
      const cs = m.codeSignature;
      out.fields('macho.signature', 'Code signature', [
        ['Identifier', cs.identifier], ['Team ID', cs.teamID], ['CDHash', cs.cdhash], ['Flags', cs.flags != null ? hx(cs.flags) : null],
      ]);
    }
    const csInfo = m.codeSignatureInfo || m.codeSignature;
    if (csInfo && arr(csInfo.certificates).length) {
      out.table('macho.certificates', 'Code-signing certificates', CERT_COLS, certRows(csInfo.certificates));
    }
    out.table('macho.dylibs', 'Dynamic libraries', ['Library', 'Version'],
      arr(m.dylibs).map(d => [str(d.name), d.currentVersion ? String(d.currentVersion) : null]));
    out.list('macho.rpaths', 'RPATHs', arr(m.rpaths).map(String), { keys: 'loupe' });
    const syms = arr(m.symbols);
    const bad = syms.filter(s => s && (s._suspicious || s.category === 'suspicious'));
    out.list('macho.symbols.suspicious', 'Suspicious symbols', bad.map(s => s.name));
    out.list('macho.symbols', 'Other named symbols',
      syms.filter(s => s && s.name && s.name.length > 1 && !s._suspicious && s.category !== 'suspicious').map(s => s.name), { detail: true });
    out.table('macho.segments', 'Segments', ['Segment', 'VM size', 'File size', 'Max prot', 'Sections'],
      arr(m.segments).map(s => [str(s.segname), hx(s.vmsize || 0), hx(s.filesize || 0), str(s.maxprot), arr(s.sections).length]), { detail: true });
    out.list('macho.sections', 'Sections', arr(m.sections).map(s => s.segname + ',' + s.sectname), { detail: true });
    out.list('macho.weak', 'Weak dylibs', arr(m.weakDylibs).map(d => (typeof d === 'string' ? d : (d && d.name) || '')), { detail: true });
    if (m.exportsTrie && m.exportsTrie.length) out.fields('macho.exports', 'Exports', [['Exports trie symbols', m.exportsTrie.length]]);
    out.list('macho.linker', 'Linker options', arr(m.linkerOpts).map(String), { detail: true });
    if (typeof m.entitlements === 'string' && m.entitlements) out.body('entitlements', 'Entitlements', 'xml', m.entitlements);
    goBuild(out, m);
  }

  // ── Certificates, Java, manifests ───────────────────────────────────────

  function x509(out, f) {
    const certs = arr(f.x509Certs);
    if (!certs.length) return;
    if (f.summary) out.fields('x509.summary', 'Certificates', [['Summary', f.summary], ['Count', certs.length]]);
    certs.forEach((c, i) => {
      let pk = c.publicKeyAlgorithm || '';
      if (c.publicKeySize) pk += ' ' + c.publicKeySize + '-bit';
      if (c.publicKeyCurve) pk += ' (' + c.publicKeyCurve + ')';
      out.fields('x509.cert' + (i + 1), 'Certificate ' + (i + 1), [
        ['Subject', c.subjectStr], ['Issuer', c.issuerStr], ['Version', c.version != null ? 'v' + c.version : null],
        ['Serial', c.serialNumber], ['Not before', c.notBeforeStr], ['Not after', c.notAfterStr], ['Public key', pk || null],
        ['Signature', c.signatureAlgorithm], ['Self-signed', c.isSelfSigned ? true : null], ['CA', c.isCA ? true : null],
      ]);
      out.table('x509.cert' + (i + 1) + '.extensions', 'Certificate ' + (i + 1) + ' extensions', ['Extension', 'Critical', 'Value'],
        arr(c.extensions).map(x => [str(x.name || x.oid), x.critical ? true : null, str(x.value || '')]), { detail: true });
    });
  }

  function jar(out, f) {
    const j = f.jarInfo;
    if (!j) return;
    const read = j.classesTotal != null && j.classesRead != null && j.classesRead < j.classesTotal
      ? `${j.classesRead} of ${j.classesTotal}` : null;
    out.fields('jar', 'JAR', [
      ['Main-Class', j.mainClass || (j.manifest && j.manifest.mainClass)], ['Entries', j.entryCount != null ? j.entryCount : null],
      ['Classes', arr(j.classes).length || null], ['Classes analysed', read],
      ['Native libraries', arr(j.nativeLibraries).length || null], ['Nested JARs', arr(j.nestedJars).length || null],
    ]);
    if (j.manifest && j.manifest.attrs) {
      out.fields('jar.manifest', 'MANIFEST.MF', Object.keys(j.manifest.attrs).map(k => [k, str(j.manifest.attrs[k])]), { keys: 'file' });
    }
    // What the code does, rated per class (JavaBehaviour.assess).
    out.table('jar.behaviour', 'What the code does', ['Finding', 'Severity', 'Class', 'Evidence'],
      arr(j.behaviour).map(r => [str(r.label), r.severity || 'info', str(r.unit) || null, join(r.evidence, ' · ')]));
    // What it uses: listed, not rated.
    out.table('jar.capabilities', 'APIs the code uses', ['Capability', 'Classes'],
      arr(j.capabilities).map(c => [str(c.name), c.classes != null ? c.classes : null]));
    out.list('jar.obfuscation', 'Obfuscation indicators', arr(j.obfuscation).map(String), { keys: 'loupe' });
    out.list('jar.native', 'Native libraries', arr(j.nativeLibraries).map(String));
    out.list('jar.embedded', 'Embedded JARs', arr(j.nestedJars || j.embeddedJars).map(e => (typeof e === 'string' ? e : (e && (e.name || e.path)) || '?')));
    out.table('jar.certificates', 'Signing certificates', ['Subject', 'Issuer', 'SHA-256'],
      arr(j.signingCerts).map(c => [str((c.subject && c.subject.CN) || c.subjectStr), str(c.issuerStr), str(c.sha256)]));
    out.list('jar.config', 'Config files', arr(j.configFiles).map(String));
    out.list('jar.dependencies', 'Dependencies', arr(j.dependencies).map(String), { detail: true });
    out.list('jar.classes', 'Classes', arr(j.classes).map(String), { detail: true });
  }

  function clickOnce(out, f) {
    const co = f.clickOnceInfo;
    if (!co) return;
    const id = co.identity || {};
    const d = co.deployment || {};
    const ep = co.entryPoint || {};
    const da = ep.dependentAssembly || {};
    const desc = co.description || {};
    out.fields('clickonce', 'ClickOnce manifest', [
      ['Kind', co.kind === 'deployment' ? 'Deployment manifest (.application)' : co.kind === 'application' ? 'Application manifest (.manifest)' : co.kind],
      ['Identity', [id.name, id.version && 'v' + id.version, id.processorArchitecture, id.publicKeyToken && 'pkt=' + id.publicKeyToken].filter(Boolean).join(' ') || null],
      ['Publisher', desc.publisher], ['Product', desc.product], ['Support URL', desc.supportUrl],
      ['Codebase', d.codebase], ['Codebase over plain HTTP', d.codebase ? /^http:\/\//i.test(d.codebase) : null],
      ['Install', d.install != null ? !!d.install : null], ['Map file extensions', d.mapFileExtensions != null ? !!d.mapFileExtensions : null],
      ['Trust URL parameters', d.trustUrlParameters != null ? !!d.trustUrlParameters : null],
      ['Minimum required version', d.minimumRequiredVersion],
      ['Entry point command', ep.commandLineFile], ['Entry point parameters', ep.commandLineParameters],
      ['Entry point assembly', da.name ? [da.name, da.version && 'v' + da.version, da.processorArchitecture].filter(Boolean).join(' ') : null],
      ['Requested trust', co.trust ? (co.trust.fullTrust ? 'FullTrust (Unrestricted="true"): unsandboxed .NET' : (co.trust.permissionSet || 'a declared permission set')) : null],
      ['Default assembly request', co.trust && co.trust.defaultAssemblyRequest],
      ['AppDomainManager assembly', co.appDomainManager && co.appDomainManager.assembly],
      ['AppDomainManager type', co.appDomainManager && co.appDomainManager.type],
      ['Signature', co.signature ? (co.signature.hasCertificate ? 'Authenticode-signed (embedded X.509 certificate)'
        : co.signature.hasSignature ? 'XMLDSig-signed (no embedded certificate)' : 'unsigned') : null],
      ['Signer', co.signature && co.signature.subjectName],
    ]);
    out.table('clickonce.dependencies', 'Dependent assemblies', ['Name', 'Version', 'Architecture', 'Codebase'],
      arr(co.dependentAssemblies).map(a => [str(a.name || '?'), str(a.version), str(a.processorArchitecture), str(a.codebase)]));
  }

  function msixExtension(ex) {
    const cat = ex.category || '(extension)';
    const bits = [];
    if (ex.executable) bits.push('→ ' + ex.executable);
    if (ex.taskId) bits.push('task ' + ex.taskId);
    if (ex.enabled === true) bits.push('enabled');
    if (arr(ex.aliases).length) bits.push('aliases: ' + ex.aliases.join(', '));
    if (arr(ex.protocols).length) bits.push('protocols: ' + ex.protocols.join(', '));
    if (arr(ex.fileTypes).length) bits.push('file types: ' + ex.fileTypes.join(', '));
    if (arr(ex.triggers).length) bits.push('triggers: ' + ex.triggers.join(', '));
    if (ex.entryPoint) bits.push('entry: ' + ex.entryPoint);
    if (ex.name) bits.push('name: ' + ex.name);
    return [cat, bits.join('; ') || null, ex.severity || null];
  }

  function msix(out, f) {
    const mx = f.msixInfo;
    if (!mx) return;
    const id = mx.identity || {};
    const props = mx.properties || {};
    const pkg = mx.containerKind === 'package' || mx.containerKind === 'bundle';
    out.fields('msix', 'App package', [
      ['Kind', mx.containerKind === 'bundle' ? 'MSIX / APPX bundle' : mx.containerKind === 'package' ? 'MSIX / APPX package'
        : mx.containerKind === 'appinstaller' ? 'App Installer file' : mx.containerKind],
      ['Identity', [id.name, id.version && 'v' + id.version, id.processorArchitecture, id.resourceId && 'res=' + id.resourceId].filter(Boolean).join(' ') || null],
      ['Publisher', id.publisher], ['Display name', props.displayName], ['Publisher display name', props.publisherDisplayName],
      ['Description', props.description],
      ['Signature', pkg ? (mx.hasSignature ? 'AppxSignature.p7x' + (mx.hasCodeIntegrityCat ? ' and CodeIntegrity catalog' : '') : 'unsigned (sideload only)') : null],
      ['Block map', pkg ? !!mx.hasBlockMap : null],
      ['Target device families', join(arr(mx.targetDeviceFamilies).map(t => (t.name || '?') + (t.minVersion ? ' ≥ ' + t.minVersion : '')))],
    ]);
    const caps = arr(mx.capabilities);
    out.table('msix.capabilities', 'Declared capabilities', ['Capability', 'Class'],
      caps.map(c => [str(c.name || '?'), c.restricted ? 'restricted' : c.device ? 'device' : 'general']));
    const apps = [];
    for (const a of arr(mx.applications)) {
      apps.push([str(a.id || '(app)'), str(a.executable), str(a.entryPoint), str(a.displayName), str(a.startPage)]);
    }
    out.table('msix.applications', 'Applications', ['Id', 'Executable', 'Entry point', 'Display name', 'Start page'], apps);
    const exts = [];
    for (const a of arr(mx.applications)) for (const ex of arr(a.extensions)) if (ex) exts.push([str(a.id || '(app)')].concat(msixExtension(ex)));
    out.table('msix.extensions', 'Application extensions', ['Application', 'Extension', 'Details', 'Severity'], exts);
    out.table('msix.bundle', 'Bundle contents', ['Type', 'Architecture', 'Version', 'File'],
      arr(mx.bundlePackages).map(p => [str(p.type), str(p.architecture), str(p.version), str(p.fileName)]));
    if (mx.containerKind === 'appinstaller') {
      const mp = mx.mainPackage || {};
      const mb = mx.mainBundle || {};
      const us = mx.updateSettings || {};
      const ol = us.onLaunch || null;
      out.fields('msix.appinstaller', 'App Installer', [
        ['Self URI', mx.uri], ['Version', mx.version],
        ['Main package', [mp.name, mp.version && 'v' + mp.version, mp.processorArchitecture].filter(Boolean).join(' ') || null],
        ['Main package URI', mp.uri],
        ['Main bundle', [mb.name, mb.version && 'v' + mb.version, mb.processorArchitecture].filter(Boolean).join(' ') || null],
        ['Main bundle URI', mb.uri],
        ['Update on launch', ol ? [ol.hoursBetweenUpdateChecks != null ? 'every ' + ol.hoursBetweenUpdateChecks + 'h' : null,
          ol.updateBlocksActivation === true ? 'blocks activation' : null, ol.showPrompt === false ? 'silent (no prompt)' : null]
          .filter(Boolean).join(', ') || 'enabled' : null],
        ['Automatic background task', us.automaticBackgroundTask ? true : null],
        ['Force update from any version', us.forceUpdateFromAnyVersion === true ? true : null],
      ]);
      out.table('msix.dependencies', 'Dependencies', ['Name', 'Version', 'Architecture', 'URI'],
        arr(mx.dependencies).map(d => [str(d.name), str(d.version), str(d.processorArchitecture), str(d.uri)]));
    }
  }

  function browserExt(out, f) {
    const bx = f.browserExtInfo;
    if (!bx) return;
    const crx = bx.containerKind === 'crx';
    const xpi = bx.containerKind === 'xpi' || bx.containerKind === 'xpi-legacy';
    const store = bx.updateUrl ? /(^|\.)google\.com\/|(^|\.)mozilla\.org\/|addons\.mozilla\.org/i.test(bx.updateUrl) : null;
    out.fields('browserext', 'Browser extension', [
      ['Kind', crx ? 'Chrome / Edge extension (.crx)' : bx.containerKind === 'xpi' ? 'Firefox WebExtension (.xpi)'
        : bx.containerKind === 'xpi-legacy' ? 'Legacy Firefox add-on (install.rdf)' : bx.containerKind || null],
      ['Name', bx.name], ['Version', bx.version], ['Description', bx.description], ['Author', bx.author], ['Homepage', bx.homepageUrl],
      ['Manifest version', bx.manifestVersion != null ? bx.manifestVersion : null],
      ['CRX envelope', crx ? ['Cr24 v' + (bx.crxVersion || '?'),
        bx.crxVersion === 2 ? 'public key ' + (bx.crxPubKeyLen || 0) + ' B, signature ' + (bx.crxSigLen || 0) + ' B' : null,
        bx.crxVersion === 3 ? 'header ' + (bx.crxHeaderLen || 0) + ' B (protobuf, not parsed)' : null].filter(Boolean).join(', ') : null],
      ['Chrome extension ID', bx.crxId],
      ['Mozilla signature', xpi ? ([bx.hasMozillaSig ? 'META-INF/mozilla.rsa' : null, bx.hasCoseSig ? 'META-INF/cose.sig' : null]
        .filter(Boolean).join(' and ') || 'unsigned') : null],
      ['gecko.id', bx.geckoId], ['gecko.strict_min_version', bx.geckoStrictMinVersion],
      ['Update URL', bx.updateUrl], ['Update channel', bx.updateUrl ? (/^http:\/\//i.test(bx.updateUrl) ? 'plain HTTP' : store ? 'store' : 'off-store') : null],
      ['Content Security Policy', bx.contentSecurityPolicy],
      ['Legacy bootstrap add-on', bx.bootstrap ? true : null], ['chrome.manifest', bx.hasChromeManifest ? true : null],
    ]);
    const HIGH = (typeof BrowserExtRenderer !== 'undefined' && BrowserExtRenderer.PERM_HIGH) || new Set();
    const MED = (typeof BrowserExtRenderer !== 'undefined' && BrowserExtRenderer.PERM_MEDIUM) || new Set();
    const perms = [];
    for (const p of arr(bx.permissions)) perms.push([str(p), 'permission', HIGH.has(p) ? 'high' : MED.has(p) ? 'medium' : 'standard']);
    for (const p of arr(bx.optionalPermissions)) perms.push([str(p), 'optional permission', HIGH.has(p) ? 'high' : MED.has(p) ? 'medium' : 'standard']);
    const broad = (h) => /^<all_urls>$|^\*:\/\/\*\/\*$|^https?:\/\/\*\/\*$/i.test(h);
    for (const h of arr(bx.hostPermissions)) perms.push([str(h), 'host', broad(h) ? 'every site' : null]);
    for (const h of arr(bx.optionalHostPermissions)) perms.push([str(h), 'optional host', broad(h) ? 'every site' : null]);
    out.table('browserext.permissions', 'Permissions', ['Permission', 'Kind', 'Risk'], perms);
    const entries = [
      ['background.service_worker', bx.serviceWorker], ['background.page', bx.backgroundPage],
      ['background.scripts', join(bx.backgroundScripts)], ['action.default_popup', bx.actionPopup],
      ['browser_action.default_popup', bx.browserActionPopup], ['page_action.default_popup', bx.pageActionPopup],
      ['options_page', bx.optionsPage], ['options_ui.page', bx.optionsUiPage], ['devtools_page', bx.devtoolsPage],
      ['sidebar_action.default_panel', bx.sidebarActionPanel],
    ];
    out.fields('browserext.entry', 'Entry points', entries);
    out.table('browserext.content', 'Content scripts', ['Matches', 'Scripts', 'CSS', 'Run at', 'World'],
      arr(bx.contentScripts).map(cs => [join(cs.matches), join(cs.js), join(cs.css), str(cs.runAt), str(cs.world)]));
    if (bx.externallyConnectable) {
      const ec = bx.externallyConnectable;
      out.fields('browserext.connectable', 'Externally connectable', [
        ['Extension ids', join(ec.ids)], ['Matches', join(ec.matches)], ['Accepts TLS channel id', ec.acceptsTlsChannelId ? true : null],
      ]);
    }
    out.table('browserext.war', 'Web-accessible resources', ['Resources', 'Matches'],
      arr(bx.webAccessibleResources).map(w => [join(w.resources), join(w.matches)]), { detail: true });
    out.table('browserext.commands', 'Commands', ['Command', 'Key', 'Description'],
      arr(bx.commands).map(c => [str(c.name || '?'), str(c.suggestedKey), str(c.description)]), { detail: true });
    if (crx && bx.crxPublicKey) out.fields('browserext.key', 'CRX public key', [['Public key (base64)', bx.crxPublicKey]], { detail: true });
  }

  // ── Installers, documents, scripts ──────────────────────────────────────

  function msi(out, f) {
    const rows = arr(f.msiCustomActions);
    out.table('msi.customActions', 'Custom actions', ['Action', 'Type', 'Kind', 'Source', 'Target', 'Runs', 'Flags', 'Severity'],
      rows.map(r => [str(r.action), str(r.type), str(r.kind), str(r.source), str(r.target), str(r.runs), str(r.flags), r.severity || null]));
    rows.forEach((r) => {
      if (r.script && r.target) {
        out.script({ label: 'Custom action script (' + r.script + ')', name: r.action, lang: r.script === 'VBScript' ? 'vbscript' : 'javascript', text: r.target });
      }
      // A command line longer than a report value keeps: whole, as a
      // text, the Target's own (0x22) too.
      const max = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.REPORT_MAX_STRING) || 2000;
      const line = typeof r.command === 'string' ? r.command : r.runs;
      if (typeof line === 'string' && line.length > max) {
        out.script({ label: 'Custom action command line', name: r.action, lang: 'text', text: line });
      }
    });
  }

  function html(out, f) {
    out.table('html.forms', 'Forms', ['Action', 'Method', 'Password field'],
      arr(f.htmlForms).map(x => [str(x.action || '(same page)'), str(x.method), !!x.hasPassword]));
  }

  function hta(out, f) {
    out.table('hta.scripts', 'Script blocks', ['Language', 'Lines', 'Characters'],
      arr(f.htaScripts).map(s => [str(s.language || 'unknown'), s.lines, s.chars]));
  }

  // Formats that keep plain facts under the generic metadata names.
  const RELABEL = {
    iso: [['title', 'Volume ID'], ['creator', 'Publisher'], ['subject', 'Subject']],
    dmg: [['creator', 'Container'], ['subject', 'Layout'], ['title', 'First partition']],
    pkg: [['title', 'Package identifier'], ['subject', 'Version'], ['creator', 'Signature']],
    msg: [['title', 'Subject'], ['creator', 'Sender'], ['created', 'Date']],
  };

  function relabel(out, f, input) {
    const id = input && input.format && input.format.id;
    const map = RELABEL[id];
    const m = f.metadata;
    if (!map || !m) return;
    const pairs = map.filter(([k]) => typeof m[k] === 'string' || typeof m[k] === 'number').map(([k, label]) => [label, m[k]]);
    if (!pairs.length) return;
    out.fields(id, input.format.id === 'msg' ? 'Message' : 'Image', pairs);
    out.skipMetadata.push(...map.map(([k]) => k));
  }

  function mof(out, f) {
    const m = f.mofInfo;
    if (!m) return;
    const counts = new Map();
    for (const c of arr(m.classes)) counts.set(c, (counts.get(c) || 0) + 1);
    out.fields('mof', 'MOF', [['__FilterToConsumerBinding entries', m.bindings || 0], ['Instances', arr(m.classes).length]]);
    out.table('mof.classes', 'WMI classes instantiated', ['Class', 'Count'],
      Array.from(counts).sort((a, b) => (b[1] - a[1]) || (a[0] < b[0] ? -1 : 1)).map(([c, n]) => [c, n]));
    out.list('mof.wql', 'WQL queries', arr(m.queries).map(String));
  }

  function xslt(out, f) {
    const x = f.xsltInfo;
    if (!x) return;
    out.fields('xslt', 'XSLT', [['msxsl:script blocks with a language', x.scripts || 0], ['Remote-load directives', x.remoteRefs || 0]]);
    out.table('xslt.remote', 'Remote references', ['Context', 'Target'], arr(x.remoteList).map(r => [str(r.context), str(r.value)]));
  }

  function scf(out, f) {
    const p = f.scfInfo;
    if (!p || typeof p !== 'object') return;
    for (const sec of Object.keys(p)) {
      const e = p[sec] || {};
      // The section's name is the file's: the title is too (`mixed`).
      out.fields('scf.' + sec, '[' + sec + ']', Object.keys(e).map(k => [k, str(e[k])]), { keys: 'mixed' });
    }
  }

  function libraryMs(out, f) {
    const locs = f.libraryMsLocations;
    if (!Array.isArray(locs)) return;
    out.table('libraryms.locations', 'Locations', ['Tag', 'Kind', 'Value'], locs.map(l => [str(l.tag), str(l.kind || 'other'), str(l.value)]));
  }

  function wasm(out, f) {
    const w = f.wasmInfo;
    if (!w) return;
    const SECTION = (typeof WasmRenderer !== 'undefined' && WasmRenderer.SECTION_NAMES) || {};
    out.fields('wasm', 'WebAssembly module', [
      ['Version', w.version != null ? String(w.version) : null], ['Module hash', w.modulehash], ['Parse error', w.error],
      ['Sections', arr(w.sections).length], ['Imports', arr(w.imports).length], ['Exports', arr(w.exports).length],
      ['Type signatures', arr(w.types).length],
      ['Memory (initial pages)', w.memory ? w.memory.initial : null],
      ['Memory (maximum pages)', w.memory ? (w.memory.maximum != null ? w.memory.maximum : 'unbounded') : null],
    ]);
    const imps = arr(w.imports);
    out.table('wasm.imports.suspicious', 'Suspicious imports', ['Module', 'Field', 'Kind', 'Severity'],
      imps.filter(i => i && i.suspicious).map(i => [str(i.module), str(i.field), str(i.kindName), i.suspicious]));
    out.table('wasm.imports', 'Imports', ['Module', 'Field', 'Kind', 'Description'],
      imps.map(i => [str(i.module), str(i.field), str(i.kindName), str(i.desc)]), { detail: true });
    out.table('wasm.exports', 'Exports', ['Name', 'Kind', 'Index'], arr(w.exports).map(e => [str(e.name), str(e.kindName), e.index]), { detail: true });
    out.table('wasm.sections', 'Sections', ['Id', 'Name', 'Size', 'Offset'],
      arr(w.sections).map(s => [s.id, SECTION[s.id] || '(unknown ' + s.id + ')', s.size, hx(s.offset || 0)]), { detail: true });
    out.table('wasm.custom', 'Custom sections', ['Name', 'Size'], arr(w.customSections).map(c => [str(c.name), c.size]), { detail: true });
  }

  function pcap(out, f) {
    const p = f.pcapInfo;
    if (!p) return;
    const proto = [p.telnetSeen ? 'Telnet (TCP/23)' : null, p.ftpSeen ? 'FTP control channel (TCP/21)' : null].filter(Boolean);
    out.fields('pcap', 'Network capture', [
      ['Format', p.formatLabel || (p.kind === 'pcapng' ? 'PCAPNG' : 'libpcap')], ['Version', p.version != null ? String(p.version) : null],
      ['Link type', p.linktype != null ? p.linktype + (p.linktypeName ? ' (' + p.linktypeName + ')' : '') : null],
      ['Snap length', p.snaplen], ['Packets', p.packetCount], ['First packet', p.firstTs], ['Last packet', p.lastTs],
      ['Truncated', p.truncated ? true : null], ['Parse note', p.error],
      ['HTTP Basic auth requests', p.httpBasicAuthCount || null], ['Plaintext protocols', join(proto)],
    ]);
    out.list('pcap.dns', 'DNS queries', arr(p.dnsNames).map(String));
    out.list('pcap.http', 'HTTP Host headers', arr(p.httpHosts).map(String));
    out.list('pcap.sni', 'TLS SNI', arr(p.tlsSnis).map(String));
    if (p.ipCounts && typeof p.ipCounts.entries === 'function') {
      const ranked = Array.from(p.ipCounts.entries()).sort((a, b) => (b[1] - a[1]) || (a[0] < b[0] ? -1 : 1)).slice(0, 40);
      out.table('pcap.talkers', 'Top talkers', ['IP', 'Packets'], ranked);
    }
  }

  // What a script evaluator followed a script doing
  // (src/decoders/script-eval.js, `_scriptEvalBehaviour`), which the
  // analysis keeps on `findings.scriptBehaviour` (the first few): the calls
  // that reach outside it (Behaviour), what it would need from outside and
  // where that went (Next stage), and how far the evaluation went
  // (Evaluation). Arguments, asks and paths are the script's text as
  // resolved: a part not known is written `…` or by what it stands for
  // (`%TEMP%`, `[one of: …]`).
  const RUN_KIND = Object.freeze({ net: 'request', exec: 'runs a command', write: 'writes a file', read: 'reads a file', registry: 'registry', load: 'loads code', env: 'environment' });
  // (Where the evaluation found a call: reached, whatever conditions lie
  // on the way, or in a function nothing was seen to call.)
  const RUN_WHEN = Object.freeze({ reached: 'reached', uncalled: 'in a function nothing calls' });
  function usedText(u) {
    const file = u.file ? String(u.file) : '';
    // (How the value got there: itself, decoded by the script, computed
    // through what was not followed, or only something that depends on
    // it.)
    const how = u.how === 'decoded' ? 'decoded and ' : u.how === 'computed' ? 'computed from and ' : '';
    let t;
    if (u.how === 'depends') t = 'only something that depends on it (a length, a test) ' + (u.sink === 'eval' ? 'is in code run' : u.sink === 'exec' ? 'is in a command run' : u.sink === 'write' ? 'is saved to ' + file : u.sink === 'net' ? 'is in another request' : 'is ' + String(u.sink || '') + ' data');
    else {
      switch (u.sink) {
        case 'write': t = how + 'saved to ' + file; break;
        // (The script's own calls, as written: run as a command, saved
        // to a file it then starts, saved to a file whose path a command
        // line it starts contains, in a command line it starts.)
        case 'exec': t = u.as === 'file' ? how + 'saved to ' + file + ', which the script then starts' + (typeof u.verb === 'string' ? ' with the verb ' + u.verb : '')
          : u.as === 'named' ? how + 'saved to ' + file + ', whose path a command line of ' + String(u.by || '') + ' contains' : u.as === 'line' ? how + 'in a command line of ' + String(u.by || '')
            : how + 'run as a command'; break;
        case 'eval': t = how + 'run as code'; break;
        case 'net': t = how + 'sent in another request'; break;
        case 'registry': t = how + 'written to the registry'; break;
        default: t = String(u.sink || '');
      }
    }
    return u.uncalled ? t + ' (in a function nothing calls)' : t;
  }
  function scriptRun(out, f) {
    // (One with nothing listed still says an evaluation that did not
    // run or ended early: what the script does was not followed.)
    const found = arr(f.scriptBehaviour).filter(b => b && typeof b === 'object' && (arr(b.effects).length || arr(b.needs).length || (b.evaluation && b.evaluation.stopped))).slice(0, 4);
    found.forEach((b, i) => {
      const sfx = i ? '.' + (i + 1) : '';
      const ttl = i ? ' (' + (i + 1) + ')' : '';
      const effects = arr(b.effects);
      const needs = arr(b.needs);
      const askOf = new Map(needs.map(n => [n.id, n.ask]));
      out.table('script.behaviour' + sfx, 'Behaviour' + ttl, ['What', 'Call', 'Arguments', 'Where', 'Holds or uses'], effects.map(e => [
        RUN_KIND[e.kind] || str(e.kind), str(e.api), arr(e.args).map(String).join(' · ') || null, RUN_WHEN[e.when] || str(e.when),
        e.content ? String(e.content) : arr(e.from).length ? 'uses ' + arr(e.from).map(id => askOf.get(id) || id).join('; ') : null,
      ]));
      const shown = needs.filter(n => n.kind !== 'env' || arr(n.usedBy).length);
      out.table('script.next' + sfx, 'Next stage' + ttl, ['Need', 'Ask', 'Used by'], shown.map(n => [
        str(n.kind), n.unlisted ? str(n.ask) + ' (' + (n.count | 0) + ' past the cap)' : str(n.ask), arr(n.usedBy).map(usedText).join('; ') || 'nothing that was followed',
      ]));
      const ev = b.evaluation || {};
      const why = arr(ev.droppedWhy).map(x => (Array.isArray(x) ? x[0] + ' ×' + x[1] : String(x))).join(', ');
      // (Said when the evaluation left something out.)
      if (!ev.stopped && !ev.dropped && !arr(ev.notModeled).length && !ev.loopsCut && !ev.armsSkipped && !ev.effectsLeft && !ev.needsLeft && !ev.cut) return;
      out.fields('script.evaluation' + sfx, 'Evaluation' + ttl, [
        ['Language', b.lang === 'js' ? 'JScript' : str(b.lang)],
        ['Stopped', str(ev.stopped)],
        ['Statements not read', ev.dropped ? ev.dropped + (why ? ' (' + why + ')' : '') : null],
        ['Calls not followed', arr(ev.notModeled).length ? arr(ev.notModeled).map(x => (Array.isArray(x) ? x[0] + ' ×' + x[1] : String(x))).join(', ') : null],
        ['Loops cut short', ev.loopsCut || null],
        ['Branches not followed', ev.armsSkipped || null],
        ['Effects not listed', ev.effectsLeft || null],
        ['Needs not listed', ev.needsLeft || null],
        ['Past its caps', str(ev.cut)],
      ]);
    });
  }

  // Bodies and scripts analysers recorded for the report.
  function recorded(out, f) {
    for (const b of arr(f.reportBodies)) if (b) out.body(b.key, b.label, b.lang, b.text);
  }

  const PRODUCERS = Object.freeze([
    triage, pe, dotnet, elf, macho, pythonPacked, autoit, wrappers, sfx7z, nsis, inno, exeContents, pyc, mitre, autoExec, x509, jar, clickOnce, msix, browserExt, msi, html, hta,
    relabel, mof, xslt, scf, libraryMs, wasm, pcap, scriptRun, recorded,
  ]);

  // Run every producer. One that throws loses its own facts only.
  function collect(findings, input) {
    const out = sink();
    const f = findings || {};
    for (const p of PRODUCERS) {
      try { p(out, f, input || {}); } catch (e) {
        out.groups.push({ kind: 'fields', key: 'error.' + p.name, title: 'Facts not available', keys: 'loupe', detail: true,
          pairs: [['Producer', p.name], ['Error', String((e && e.message) || e).slice(0, 200)]] });
      }
    }
    return { groups: out.groups, scripts: out.scripts, bodies: out.bodies, skipMetadata: out.skipMetadata, metadataDetail: out.metadataDetail };
  }

  return Object.freeze({ collect, PRODUCERS: PRODUCERS.map(p => p.name) });
})();

if (typeof window !== 'undefined') window.ReportFacts = ReportFacts;
