'use strict';
// ════════════════════════════════════════════════════════════════════════════
// msi-renderer.js — Windows Installer (.msi) analysis (lightweight)
// Uses OleCfbParser in metadata-only mode to avoid loading large stream content.
// Extracts: Summary Information, MSI table names, stream listing (name+size).
// Depends on: ole-cfb-parser.js, constants.js (IOC, escHtml)
// ════════════════════════════════════════════════════════════════════════════

const MSI_SIZE_LIMIT = 50 * 1024 * 1024; // 50MB - show simplified view above this

// ── MSI CustomAction types ──────────────────────────────────────────────────
// The CustomAction.Type column is a bit-field. The low three bits say what
// runs (DLL, EXE, text, JScript, VBScript, nested install), the next two
// where it comes from (Binary table, an installed file, a directory or
// formatted text, a property). See
//   https://learn.microsoft.com/en-us/windows/win32/msi/summary-list-of-all-custom-action-types
// `run`: what the action does, which `_assessCustomAction` rates.
const MSI_CA_TYPES = Object.freeze({
  0x01: { label: 'DLL stored in Binary table',              run: 'dll' },
  0x02: { label: 'EXE stored in Binary table',              run: 'exe' },
  0x05: { label: 'JScript stored in Binary table',          run: 'script' },
  0x06: { label: 'VBScript stored in Binary table',         run: 'script' },
  0x07: { label: 'Nested install (substorage)',             run: 'install' },
  0x11: { label: 'DLL installed with product',              run: 'dll-file' },
  0x12: { label: 'EXE installed with product',              run: 'exe' },
  0x13: { label: 'Error message',                           run: 'none' },
  0x15: { label: 'JScript in an installed file',            run: 'script' },
  0x16: { label: 'VBScript in an installed file',           run: 'script' },
  0x17: { label: 'Nested install (source tree)',            run: 'install' },
  0x22: { label: 'EXE with command line (working directory)', run: 'exe' },
  0x23: { label: 'Directory set from formatted text',       run: 'none' },
  0x25: { label: 'JScript text in Target',                  run: 'script-inline' },
  0x26: { label: 'VBScript text in Target',                 run: 'script-inline' },
  0x27: { label: 'Nested install (advertised product)',     run: 'install' },
  0x32: { label: 'EXE named by a property',                 run: 'exe' },
  0x33: { label: 'Property set from formatted text',        run: 'none' },
  0x35: { label: 'JScript text in a property',              run: 'script-property' },
  0x36: { label: 'VBScript text in a property',             run: 'script-property' },
});
// Execution options (the bits above the low six). In-script actions use
// 0x100 / 0x200 for rollback / commit instead of first-sequence / once.
const MSI_CA_FLAGS = Object.freeze([
  { mask: 0x0040, label: 'Continue on error' },
  { mask: 0x0080, label: 'Async' },
  { mask: 0x0400, label: 'Deferred' },
  { mask: 0x0800, label: 'No impersonation (runs as SYSTEM)', inScript: true },
  { mask: 0x0100, label: 'Rollback', inScript: true },
  { mask: 0x0200, label: 'Commit', inScript: true },
  { mask: 0x0100, label: 'First sequence', inScript: false },
  { mask: 0x0200, label: 'Once per process', inScript: false },
  { mask: 0x1000, label: '64-bit script' },
  { mask: 0x2000, label: 'Hide target' },
]);
// WiX's QuietExec family runs the command line held in a property: the
// one named after the action (deferred), or a fixed one (immediate).
const MSI_QUIET_EXEC = /^(?:CA|Wix)(?:Quiet|Silent)Exec(?:64)?$/i;
const MSI_QUIET_EXEC_PROPS = ['QtExecCmdLine', 'QtExec64CmdLine', 'WixQuietExecCmdLine', 'WixQuietExec64CmdLine',
  'WixSilentExecCmdLine', 'WixSilentExec64CmdLine'];

class MsiRenderer {


  render(buffer, fileName) {
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);
    const wrap = document.createElement('div'); wrap.className = 'msi-view';

    // Banner
    const banner = document.createElement('div'); banner.className = 'doc-extraction-banner';
    const bannerStrong = document.createElement('strong'); bannerStrong.textContent = 'Windows Installer Package (.msi)';
    banner.appendChild(bannerStrong);
    banner.appendChild(document.createTextNode(' — click any stream to analyze its contents. MSI files execute with elevated privileges and can run custom actions, modify the registry, and install services.'));
    wrap.appendChild(banner);

    // Cleanup previous OLE parser reference to prevent memory leaks
    this._ole = null;

    // Check for large files
    if (bytes.length > MSI_SIZE_LIMIT) {
      return this._renderLargeFileView(wrap, bytes, fileName);
    }

    let analysis;
    try {
      analysis = this._analyze(bytes);
    } catch (e) {
      const err = document.createElement('div'); err.className = 'error-box';
      err.textContent = `Failed to parse MSI: ${e.message}`;
      wrap.appendChild(err);
      return wrap;
    }

    // Summary info line
    const infoDiv = document.createElement('div'); infoDiv.className = 'plaintext-info';
    infoDiv.textContent = `${analysis.streams.length} stream(s)  ·  ${this._fmtBytes(bytes.length)}  ·  Windows Installer Package`;
    wrap.appendChild(infoDiv);

    // Warnings
    if (analysis.warnings.length) {
      const warnDiv = document.createElement('div'); warnDiv.className = 'zip-warnings';
      for (const w of analysis.warnings) {
        const d = document.createElement('div');
        d.className = `zip-warning zip-warning-${w.sev}`;
        d.textContent = `${w.sev === 'critical' ? '🚨' : '⚠'} ${w.label}`;
        warnDiv.appendChild(d);
      }
      wrap.appendChild(warnDiv);
    }

    // Summary Information (document properties)
    if (analysis.summaryInfo && Object.keys(analysis.summaryInfo).length) {
      const siH = document.createElement('div'); siH.className = 'hta-section-hdr';
      siH.textContent = 'Summary Information';
      wrap.appendChild(siH);

      const tbl = document.createElement('table'); tbl.className = 'lnk-info-table';
      for (const [key, val] of Object.entries(analysis.summaryInfo)) {
        const tr = document.createElement('tr');
        const tdL = document.createElement('td'); tdL.className = 'lnk-lbl'; tdL.textContent = key;
        const tdV = document.createElement('td'); tdV.className = 'lnk-val'; tdV.textContent = val;
        tr.appendChild(tdL); tr.appendChild(tdV); tbl.appendChild(tr);
      }
      wrap.appendChild(tbl);
    }

    // MSI tables detected
    if (analysis.tables.length) {
      const tH = document.createElement('div'); tH.className = 'hta-section-hdr';
      tH.textContent = `MSI Database Tables (${analysis.tables.length})`;
      wrap.appendChild(tH);

      const tblDiv = document.createElement('div'); tblDiv.style.cssText = 'padding:4px 8px;';
      const chips = document.createElement('div');
      chips.style.cssText = 'display:flex;flex-wrap:wrap;gap:4px;';
      for (const t of analysis.tables) {
        const chip = document.createElement('span');
        chip.style.cssText = `display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px;font-family:monospace;${t.isSuspicious ? 'background:rgb(var(--risk-high-rgb) / .15);color:var(--risk-high);border:1px solid rgb(var(--risk-high-rgb) / .3);' : 'background:rgb(var(--accent-rgb) / .08);color:var(--accent);border:1px solid rgb(var(--accent-rgb) / .15);'}`;
        chip.textContent = t.name;
        chip.title = t.isSuspicious ? 'Potentially dangerous table' : '';
        chips.appendChild(chip);
      }
      tblDiv.appendChild(chips); wrap.appendChild(tblDiv);
    }

    // Custom Actions / Security Warnings
    if (analysis.customActions.length) {
      const caH = document.createElement('div'); caH.className = 'hta-section-hdr';
      caH.textContent = `Security Concerns (${analysis.customActions.length})`;
      wrap.appendChild(caH);

      const caDiv = document.createElement('div'); caDiv.style.cssText = 'padding:0 8px;';
      for (const ca of analysis.customActions) {
        const d = document.createElement('div');
        d.className = `zip-warning zip-warning-${ca.sev}`;
        d.textContent = ca.label;
        caDiv.appendChild(d);
      }
      wrap.appendChild(caDiv);
    }

    // OLE Streams (clickable for analysis)
    if (analysis.streams.length) {
      const stH = document.createElement('div'); stH.className = 'hta-section-hdr';
      stH.textContent = `OLE Streams (${analysis.streams.length})`;
      wrap.appendChild(stH);

      const stTbl = document.createElement('table'); stTbl.className = 'lnk-info-table';
      // Header
      const hdr = document.createElement('tr');
      for (const h of ['Stream Name', 'Size', 'Action']) {
        const th = document.createElement('td'); th.className = 'lnk-lbl';
        th.style.cssText = 'font-weight:bold;'; th.textContent = h;
        hdr.appendChild(th);
      }
      stTbl.appendChild(hdr);

      // The contents scan puts each carried file's verdict on its row.
      const innerPath = new Map(this._innerStreams(this._ole).map(st => [st.rawName, st.path]));
      for (const s of analysis.streams) {
        const tr = document.createElement('tr');
        tr.classList.add('zip-row-clickable');

        const tdN = document.createElement('td'); tdN.className = 'lnk-val';
        tdN.textContent = s.name;
        tdN.style.cssText = 'font-family:monospace;font-size:12px;';
        if (innerPath.has(s.rawName)) tdN.dataset.innerPath = innerPath.get(s.rawName);

        const tdS = document.createElement('td'); tdS.className = 'lnk-val';
        tdS.textContent = this._fmtBytes(s.size);
        tdS.style.cssText = 'min-width:80px;';

        const tdAction = document.createElement('td'); tdAction.className = 'lnk-val';
        if (s.size > 0) {
          const openBtn = document.createElement('span'); openBtn.className = 'zip-badge-open';
          openBtn.textContent = '🔍 Open';
          openBtn.title = `Open ${s.name} for analysis`;
          openBtn.addEventListener('click', (ev) => {
            ev.stopPropagation();
            this._extractAndOpenStream(s.rawName, s.name, s.size, wrap);
          });
          tdAction.appendChild(openBtn);
        }

        tr.appendChild(tdN); tr.appendChild(tdS); tr.appendChild(tdAction);
        stTbl.appendChild(tr);
      }
      wrap.appendChild(stTbl);
    }

    return wrap;
  }

  /**
   * Render a simplified view for very large MSI files (>50MB)
   */
  _renderLargeFileView(wrap, bytes, fileName) {
    const infoDiv = document.createElement('div'); infoDiv.className = 'plaintext-info';
    infoDiv.textContent = `${this._fmtBytes(bytes.length)}  ·  Windows Installer Package  ·  Large file mode`;
    wrap.appendChild(infoDiv);

    const noteDiv = document.createElement('div');
    noteDiv.className = 'zip-warning zip-warning-info';
    noteDiv.style.cssText = 'margin:8px;';
    noteDiv.textContent = 'Large MSI file — showing summary information only for performance.';
    wrap.appendChild(noteDiv);

    // Try to extract just the Summary Information
    try {
      const ole = new OleCfbParser(bytes.buffer).parseMetadataOnly();
      const summaryInfo = this._extractSummaryInfoLazy(ole);

      if (summaryInfo && Object.keys(summaryInfo).length) {
        const siH = document.createElement('div'); siH.className = 'hta-section-hdr';
        siH.textContent = 'Summary Information';
        wrap.appendChild(siH);

        const tbl = document.createElement('table'); tbl.className = 'lnk-info-table';
        for (const [key, val] of Object.entries(summaryInfo)) {
          const tr = document.createElement('tr');
          const tdL = document.createElement('td'); tdL.className = 'lnk-lbl'; tdL.textContent = key;
          const tdV = document.createElement('td'); tdV.className = 'lnk-val'; tdV.textContent = val;
          tr.appendChild(tdL); tr.appendChild(tdV); tbl.appendChild(tr);
        }
        wrap.appendChild(tbl);
      }

      // Show stream count and list table names only
      const streamCount = ole.streamMeta.size;
      const tables = [];
      for (const [name] of ole.streamMeta) {
        const tableName = this._decodeMsiTableName(name);
        if (tableName) tables.push({ name: tableName, isSuspicious: this._isSuspiciousTable(tableName) });
      }

      if (streamCount > 0) {
        const countDiv = document.createElement('div'); countDiv.className = 'plaintext-info';
        countDiv.style.cssText = 'margin-top:8px;';
        countDiv.textContent = `Contains ${streamCount} OLE stream(s), ${tables.length} MSI table(s)`;
        wrap.appendChild(countDiv);
      }

      // Show suspicious tables if any
      const suspicious = tables.filter(t => t.isSuspicious);
      if (suspicious.length) {
        const warnDiv = document.createElement('div'); warnDiv.className = 'zip-warnings';
        for (const t of suspicious) {
          const d = document.createElement('div');
          d.className = 'zip-warning zip-warning-medium';
          d.textContent = `⚠ Contains ${t.name} table`;
          warnDiv.appendChild(d);
        }
        wrap.appendChild(warnDiv);
      }

    } catch (e) {
      const err = document.createElement('div'); err.className = 'error-box';
      err.textContent = `Could not extract metadata: ${e.message}`;
      wrap.appendChild(err);
    }

    return wrap;
  }

  analyzeForSecurity(buffer, fileName) {
    const f = {
      // Start 'low'. Being an installer (elevated install, a CustomAction
      // or Binary table, services, registry writes, WiX's own helper DLLs)
      // is what an MSI is; the tier comes from what its custom actions
      // run (`_assessCustomAction`) and from the files it carries, which
      // the contents scan analyses one by one.
      risk: 'low', hasMacros: false, macroSize: 0, macroHash: '',
      autoExec: [], modules: [], externalRefs: [], metadata: {},
      signatureMatches: []
    };

    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer);

    pushIOC(f, {
      type: IOC.INFO,
      url: 'Windows Installer Package (.msi) — installs with elevated privileges when the user consents',
      severity: 'info',
    bucket: 'externalRefs' });

    try {
      // Use metadata-only parsing for security analysis too
      const ole = new OleCfbParser(bytes.buffer).parseMetadataOnly();

      // Extract summary info (loads one small stream)
      const summaryInfo = this._extractSummaryInfoLazy(ole);
      f.metadata = summaryInfo || {};

      // Identify tables from stream names
      const tables = [];
      for (const [name] of ole.streamMeta) {
        const tableName = this._decodeMsiTableName(name);
        if (tableName) tables.push(tableName);
      }

      pushIOC(f, {
        type: IOC.PATTERN,
        url: `${ole.streamMeta.size} OLE stream(s), ${tables.length} MSI table(s)`,
        severity: 'info',
      bucket: 'externalRefs' });

      // The files the package carries (Binary table entries such as
      // custom-action DLLs and scripts, icons), for the contents scan. An
      // embedded cabinet holds the program the package installs: it is
      // listed but not analysed file by file.
      f._innerFiles = this._innerStreams(ole).map(st => (st.isCab
        ? InnerFiles.skipped(st.path, st.size, 'payload')
        : InnerFiles.entry(st.path, st.size, () => ole.getStream(st.rawName))));

      // How the package was built: shown, not rated.
      if (!tables.includes('_Validation')) {
        pushIOC(f, {
          type: IOC.PATTERN,
          url: 'MSI has no _Validation table (some authoring tools leave it out)',
          severity: 'low',
        bucket: 'externalRefs' });
      }
      const TABLE_NOTES = {
        CustomAction: 'CustomAction table — the installer runs custom actions (each is listed below)',
        Binary: 'Binary table — files the installer uses while it runs (custom-action DLLs, scripts, bitmaps)',
        ServiceInstall: 'ServiceInstall table — installs Windows service(s)',
        Registry: 'Registry table — writes registry values',
      };
      for (const t of Object.keys(TABLE_NOTES)) {
        if (!tables.includes(t)) continue;
        pushIOC(f, { type: IOC.PATTERN, url: TABLE_NOTES[t], severity: t === 'ServiceInstall' ? 'low' : 'info', bucket: 'externalRefs' });
      }

      // ── Deep decode: the database's tables ─────────────────────────────
      const db = this._openDatabase(ole);
      if (db) {
        f.metadata.stringPoolEntries = db.strings.length;
        const caRows = tables.includes('CustomAction') ? this._readTable(ole, db, 'CustomAction') : [];
        if (caRows.length) {
          // The table's own count of rows (its stream's length), not the
          // 5,000 the reader reads.
          const caTotal = caRows.total || caRows.length;
          f.metadata.customActionCount = caTotal;
          const props = new Map();
          for (const r of this._readTable(ole, db, 'Property')) {
            if (r.Property) props.set(String(r.Property), r.Value == null ? '' : String(r.Value));
          }
          const binaries = new Map();
          for (const st of this._innerStreams(ole)) {
            const m = /^Binary\.(.+)$/.exec(st.name);
            if (m) binaries.set(m[1], st);
          }
          const ctx = { ole, props, binaries, rows: caRows, helperCache: new Map() };
          const inlineScripts = [];
          let setters = 0;
          for (const row of caRows.slice(0, 500)) {
            const a = this._assessCustomAction(row, ctx);
            if (!a) { setters++; continue; }
            (f.msiCustomActions || (f.msiCustomActions = [])).push(a.fact);
            // A command line is the indicator's value, and what Loupe says
            // of it its note; an action with no command line is a finding.
            pushIOC(f, a.command
              ? { type: IOC.COMMAND_LINE, value: a.command, severity: a.severity, note: a.note, bucket: 'externalRefs' }
              : { type: IOC.PATTERN, value: a.note, severity: a.severity, bucket: 'externalRefs' });
            if (a.command && typeof pushTextIocs === 'function') pushTextIocs(f, [a.command], `in custom action "${String(row.Action || '').slice(0, 60)}"`, 'medium');
            if (a.severity !== 'info' && a.severity !== 'low') escalateRisk(f, a.severity, a.reason);
            if (a.cutFrom) {
              analysisIncomplete(f, `the command line of custom action "${String(row.Action || '').slice(0, 60)}" was rated on its first `
                + `${PARSER_LIMITS.MSI_CA_COMMAND_MAX.toLocaleString('en-US')} characters`,
                `the rest of its ${a.cutFrom.toLocaleString('en-US')} was not read`, incompleteSeverity('msi'));
            }
            if (a.script) inlineScripts.push(a.script);
          }
          // The actions counted and not listed: say which.
          const unlisted = [];
          if (setters) unlisted.push(`${setters} that set a property or a directory (they run nothing)`);
          if (caTotal > 500) unlisted.push(`${(caTotal - 500).toLocaleString('en-US')} past the first 500`);
          if (unlisted.length) f.metadata.customActionsNotListed = unlisted.join('; ');
          // A script kept in the database itself (Target or a property)
          // is a file of its own for the contents scan, which runs the
          // script rules over it.
          const used = new Set((f._innerFiles || []).map(e => e.path));
          for (const sc of inlineScripts.slice(0, 50)) {
            let path = 'CustomAction.' + sc.action + sc.ext;
            for (let n = 2; used.has(path); n++) path = 'CustomAction.' + sc.action + ' (' + n + ')' + sc.ext;
            used.add(path);
            const data = new TextEncoder().encode(sc.text);
            f._innerFiles.push(InnerFiles.entry(path, data.length, () => data));
          }
        }
      }

      // Binary stream enumeration — what each Binary.{name} is.
      if (tables.includes('Binary')) {
        const binStreams = this._enumerateBinaryStreams(ole);
        if (binStreams.length) {
          f.metadata.binaryStreamCount = binStreams.length;
          const sniffTypes = [];
          let cabCount = 0;
          for (const bs of binStreams) {
            sniffTypes.push(`${bs.name}(${bs.magic.type})`);
            if (bs.magic.isCab) cabCount++;
            pushIOC(f, {
              type: IOC.PATTERN,
              url: `Binary stream "${bs.name}" (${this._fmtBytes(bs.size)}) — magic: ${bs.magic.type}`,
              severity: 'info',
            bucket: 'externalRefs' });
          }
          if (cabCount) {
            f.metadata.embeddedCabs = cabCount;
            pushIOC(f, {
              type: IOC.PATTERN,
              url: `${cabCount} Microsoft Cabinet (CAB) archive(s) in the Binary table — not unpacked here`,
              severity: 'info',
            bucket: 'externalRefs' });
          }
          if (sniffTypes.length <= 20) f.metadata.binaryStreamSniff = sniffTypes;
        }
      }

      // ── Authenticode signature (presence; not verified offline) ────────
      const sigVerdict = this._checkAuthenticode(ole);
      if (sigVerdict) {
        f.metadata.authenticode = sigVerdict.summary;
        pushIOC(f, {
          type: IOC.PATTERN,
          url: sigVerdict.note,
          severity: sigVerdict.severity,
        bucket: 'externalRefs' });
      }
      // Streams the analysis read that the file cuts short.
      OleCfbParser.noteDamage(f, bytes, null, ole, 'the installer database (OLE)');

    } catch (e) {
      // The database could not be read: its custom actions, scripts and
      // files were not analysed.
      OleCfbParser.noteDamage(f, null, e, null, 'the installer database (OLE)');
    }

    // Mirror classic-pivot metadata into the IOC table. MSI Summary
    // Information carries no GUIDs, but "Author" / "Last Author" are
    // genuine usernames embedded by authoring tools.
    mirrorMetadataIOCs(f, {
      'Author':       IOC.USERNAME,
      'Last Author':  IOC.USERNAME,
    });

    return f;
  }

  // ── Custom actions ───────────────────────────────────────────────────────
  // What one CustomAction row does, rated for what it proves:
  //   critical  a command line that downloads and runs, or encoded PowerShell
  //   high      a system shell / script host (cmd, PowerShell, mshta,
  //             wscript, rundll32, regsvr32, certutil, bitsadmin) given a
  //             command, or a program started from a temp folder
  //   medium    a JScript / VBScript custom action, or a custom-action DLL
  //             that does not call Windows Installer (no msi.dll import:
  //             not an installer helper)
  //   low       anything else that runs (WiX helpers, the product's own
  //             programs); setting a property or a directory is not listed
  // Returns null for actions that run nothing, else
  //   { severity, reason, note, fact, script? }.
  _assessCustomAction(row, ctx) {
    const type = Number(row.Type) || 0;
    const base = type & 0x3F;
    const info = MSI_CA_TYPES[base];
    if (info && info.run === 'none') return null;
    const action = String(row.Action || '');
    const source = row.Source == null ? '' : String(row.Source);
    const target = row.Target == null ? '' : String(row.Target);
    const inScript = (type & 0x0400) !== 0;
    const flags = [];
    for (const fl of MSI_CA_FLAGS) {
      if (fl.inScript === true && !inScript) continue;
      if (fl.inScript === false && inScript) continue;
      if ((type & fl.mask) === fl.mask) flags.push(fl.label);
    }
    const kind = info ? info.label : `unknown type 0x${base.toString(16)}`;
    const run = info ? info.run : 'unknown';
    let severity = 'low';
    let why = '';
    let cmd = '';
    let fullLength = -1;
    let script = null;

    const scriptLang = (base & 0x07) === 5 ? 'JScript' : 'VBScript';
    if (run === 'exe') {
      // 0x22: Target is the whole command line. Otherwise Target holds
      // the arguments and Source names the program.
      // Built from its parts at most MSI_CA_COMMAND_MAX characters long.
      const parts = base === 0x22 ? [target]
        : base === 0x32 ? [ctx.props.has(source) ? ctx.props.get(source) : '[' + source + ']', ' ', target]
          : base === 0x12 ? ['[#', source, '] ', target]
            : ['Binary.', source, ' ', target];
      const cap = PARSER_LIMITS.MSI_CA_COMMAND_MAX;
      fullLength = 0;
      for (const x of parts) {
        fullLength += x.length;
        if (cmd.length < cap) cmd += x.slice(0, cap - cmd.length);
      }
    } else if (run === 'dll' && MSI_QUIET_EXEC.test(target)) {
      const q = this._quietExecCommand(action, ctx);
      cmd = q.text;
      fullLength = q.length;
    } else if (run === 'dll') {
      const st = ctx.binaries.get(source);
      if (st && !this._isInstallerHelper(st, ctx)) {
        severity = 'medium';
        why = `custom action "${action}" calls ${target || 'a function'} in Binary.${source}, a DLL that does not import msi.dll (not an installer helper)`;
      }
    } else if (run === 'script' || run === 'script-inline' || run === 'script-property') {
      severity = 'medium';
      why = `custom action "${action}" runs ${scriptLang}`;
      const text = run === 'script-inline' ? target
        : run === 'script-property' ? (ctx.props.get(source) || this._propertySetBy(source, ctx).text || '') : '';
      if (text) script = { action: action.replace(/[^\w.-]+/g, '_').slice(0, 60) || 'script', ext: scriptLang === 'JScript' ? '.js' : '.vbs', text, lang: scriptLang };
    } else if (run === 'unknown') {
      severity = 'medium';
      why = `custom action "${action}" has an unknown type 0x${base.toString(16)}`;
    }

    // The command line whole, up to its cap (and said when cut).
    const cmdLength = Math.max(fullLength, cmd.length);
    const cap = PARSER_LIMITS.MSI_CA_COMMAND_MAX;
    if (cmd.length > cap) cmd = cmd.slice(0, cap);
    if (cmd) {
      const c = this._assessCommandLine(cmd);
      if (c) { severity = c.severity; why = `custom action "${action}" ${c.why}`; }
    }

    const noteParts = [`CustomAction "${action}"`, `type 0x${type.toString(16).padStart(4, '0')} (${kind})`];
    if (source) noteParts.push(`source="${this._truncateStr(source, 48)}"`);
    if (target && target !== cmd) noteParts.push(`target="${this._truncateStr(target, 96)}"`);
    // A program or DLL in the Binary table the package does not hold.
    if (source && (run === 'dll' || base === 0x02) && !ctx.binaries.has(source)) noteParts.push(`Binary.${this._truncateStr(source, 48)} is not in the package`);
    if (cmdLength > cmd.length) noteParts.push(`the command line is cut at ${cap.toLocaleString('en-US')} of ${cmdLength.toLocaleString('en-US')} characters`);
    if (flags.length) noteParts.push(`flags=[${flags.join(', ')}]`);
    if (why && severity !== 'low') noteParts.push(why.replace(/^custom action "[^"]*" /, ''));
    return {
      severity,
      reason: why || null,
      note: noteParts.join(' · '),
      command: cmd || null,
      cutFrom: cmdLength > cmd.length ? cmdLength : 0,
      script,
      fact: {
        action, type: '0x' + type.toString(16).padStart(4, '0'), kind,
        source: source || null, target: target || null,
        runs: cmd && cmd !== target ? cmd : null,
        // The command line as kept, whether or not it is the Target.
        command: cmd || null,
        flags: flags.length ? flags.join(', ') : null, severity,
        script: script && run === 'script-inline' ? script.lang : null,
      },
    };
  }

  // The command line a QuietExec action runs: the value a set-property
  // action gives the property named after it (deferred), or the fixed
  // property (immediate).
  // Returns { text, length }: the text at most MSI_CA_COMMAND_MAX, and
  // the length it has whole.
  _quietExecCommand(action, ctx) {
    const set = this._propertySetBy(action, ctx);
    if (set.text) return set;
    for (const p of MSI_QUIET_EXEC_PROPS) if (ctx.props.get(p)) return { text: ctx.props.get(p), length: ctx.props.get(p).length };
    for (const p of MSI_QUIET_EXEC_PROPS) {
      const v = this._propertySetBy(p, ctx);
      if (v.text) return v;
    }
    return { text: '', length: 0 };
  }

  // The values set-property actions (type 51) give `prop`, joined with
  // ` | `: { text, length }. The text is built only up to
  // MSI_CA_COMMAND_MAX characters, whatever the rows hold (5,000 rows
  // sharing one 120 KB string would make 600 MB); `length` is what the
  // whole join would be, counted, for the note that says it was cut. The
  // map is built once per table.
  _propertySetBy(prop, ctx) {
    if (!ctx.setBy) {
      ctx.setBy = new Map();
      for (const r of ctx.rows) {
        if (((Number(r.Type) || 0) & 0x3F) !== 0x33 || !r.Source || !r.Target) continue;
        const k = String(r.Source);
        if (!ctx.setBy.has(k)) ctx.setBy.set(k, []);
        ctx.setBy.get(k).push(String(r.Target));
      }
    }
    const list = ctx.setBy.get(String(prop)) || [];
    const cap = PARSER_LIMITS.MSI_CA_COMMAND_MAX;
    let text = '';
    let length = 0;
    for (const v of list) {
      const sep = length ? ' | ' : '';
      length += sep.length + v.length;
      if (text.length < cap) text += (sep + v).slice(0, cap - text.length);
    }
    return { text, length };
  }

  // Does Binary.<name> look like an installer helper: a PE that calls
  // Windows Installer (imports msi.dll, or names MsiGetProperty and
  // friends, as a Go or .NET helper that loads it by name does)? WiX's and
  // every vendor's custom-action DLLs read and write the session's
  // properties. Anything that is not a PE is left to its own analysis.
  _isInstallerHelper(st, ctx) {
    if (ctx.helperCache.has(st.rawName)) return ctx.helperCache.get(st.rawName);
    let ok = true;
    try {
      const data = ctx.ole.getStream(st.rawName);
      if (data && data.length > 64 && data[0] === 0x4D && data[1] === 0x5A) {
        const text = new TextDecoder('latin1').decode(data.subarray(0, 32 * 1024 * 1024));
        ok = /msi\.dll|Msi(?:GetProperty|SetProperty|ProcessMessage|GetMode|CreateRecord|DoAction|GetActiveDatabase)/i.test(text);
      }
    } catch (_) {   // an unreadable stream says nothing either way
      ok = true;
    }
    ctx.helperCache.set(st.rawName, ok);
    return ok;
  }

  // Rate a command line a custom action runs. Returns
  // { severity, why } or null when it is unremarkable: the product's own
  // programs, a cmd.exe that deletes or writes a file, a URL opened in the
  // browser.
  _assessCommandLine(raw) {
    // The whole command line kept (MSI_CA_COMMAND_MAX); the patterns
    // below are linear in it. What is past the cap is not rated, and the
    // analysis says so (analyzeForSecurity).
    const cmd = String(raw || '').slice(0, PARSER_LIMITS.MSI_CA_COMMAND_MAX);
    if (!cmd.trim()) return null;
    const lc = cmd.toLowerCase();
    if (/\b(?:powershell|pwsh)(?:\.exe)?\b/i.test(cmd)
        && /\s-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i.test(cmd)) {
      return { severity: 'critical', why: 'runs encoded PowerShell' };
    }
    // Every program the line starts: the first, and what cmd /c, start or
    // a shell's -c runs.
    const HOSTS = /^(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|curl|wget|bash|sh|conhost|forfiles|schtasks)$/;
    const progOf = (tok) => tok.replace(/^\[[^\]]*\]/, '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
    const firstTok = (/^\s*"([^"]+)"/.exec(cmd) || /^\s*(\S+)/.exec(cmd) || [])[1] || '';
    // A system program: by bare name, or from the Windows folders. The
    // product's own pwsh.exe in [INSTALLDIR] is the product.
    const fromSystem = (tok) => !/[\\/\]]/.test(tok)
      || /^\[(?:System|System64|Windows|SystemFolder|System64Folder|WindowsFolder)\b|%(?:windir|systemroot|comspec)%|^[a-z]:\\windows\\/i.test(tok);
    const hosts = [];
    if (HOSTS.test(progOf(firstTok)) && fromSystem(firstTok)) hosts.push(progOf(firstTok));
    const nested = /(?:\/c|\/k|\bstart(?:\s+\/\w+){0,8}|-c|-command)\s+"?((?:\[[^\]]{0,128}\])?[\w.\\/:%-]+)/gi;
    let m;
    while ((m = nested.exec(cmd)) !== null) {
      const p = progOf(m[1]);
      if (HOSTS.test(p) && p !== 'cmd') hosts.push(p);
    }
    const url = /\b(?:https?|ftp):\/\/|\\\\[\w.-]+\\/i.test(cmd);
    const fetches = /downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|net\.webclient|start-bitstransfer|-urlcache|\/transfer\b|\bcurl\b|\bwget\b/.test(lc);
    const runsRemote = hosts.some(h => /^(?:mshta|regsvr32|rundll32|msiexec|wscript|cscript)$/.test(h));
    if (url && (fetches || runsRemote)) {
      return { severity: 'critical', why: `downloads and runs: ${hosts[0] || progOf(firstTok)} with a URL` };
    }
    if (/\[TempFolder\]|%te?mp%|\\appdata\\local\\temp\\|\\windows\\temp\\|\[LocalAppDataFolder\]temp\\/i.test(cmd)) {
      return { severity: 'high', why: 'starts a program from a temp folder' };
    }
    // A shell or script host that runs something other than cmd's own
    // file housekeeping (del, echo >, copy, mkdir…). Inline code (a
    // PowerShell command, mshta, a Unix shell, a fetching LOLBin) is what a
    // dropper runs; a script file or a DLL entry point through its host is
    // what installers also do, and the file is the thing to look at;
    // msiexec removing or repairing a product is routine.
    const inner = hosts.filter(h => h !== 'cmd' && h !== 'msiexec');
    const psFile = /(?:^|\s)-f(?:ile)?\s/i.test(cmd) && !/(?:^|\s)-(?:c|command|e|ec|enc\w*)\s/i.test(cmd);
    const high = inner.find(h => /^(?:mshta|certutil|bitsadmin|curl|wget|bash|sh|conhost|forfiles)$/.test(h)
      || (/^(?:powershell|pwsh)$/.test(h) && !psFile));
    if (high) return { severity: 'high', why: `runs a command line through ${high}` };
    if (inner.length) return { severity: 'medium', why: `runs ${inner[0]} (a script file or DLL through its host)` };
    if (hosts.includes('cmd')) {
      const body = (/\s\/[ck]\s+"?(\S+)/i.exec(cmd) || [])[1] || '';
      const BUILTIN = /^(?:del|erase|echo|copy|move|md|mkdir|rd|rmdir|ren|rename|type|attrib|set|if|exit|cd|pushd|popd|ver|cls|title|start|taskkill|timeout|ping)$/i;
      if (body && !BUILTIN.test(progOf(body))) return { severity: 'medium', why: `runs ${progOf(body)} through cmd` };
    }
    return null;
  }

  // ── The MSI database ─────────────────────────────────────────────────────
  // String pool, then each table's columns from _Columns. Tables are
  // stored column by column; a string cell is an index into the pool (2
  // bytes, or 3 when the pool header's high bit is set), an integer cell
  // is stored with its sign bit flipped (0 is null). Returns null when the
  // pool or _Columns is missing.
  _openDatabase(ole) {
    const pool = this._parseStringPool(ole);
    if (!pool) return null;
    const colStream = this._findMsiStream(ole, '_Columns');
    if (!colStream) return null;
    const ref = pool.longRefs ? 3 : 2;
    const rowSize = 2 * ref + 4;
    const n = Math.floor(colStream.length / rowSize);
    const columns = new Map();
    const str = (b, off) => {
      const id = b[off] | (b[off + 1] << 8) | (ref === 3 ? (b[off + 2] << 16) : 0);
      return id > 0 && id < pool.length ? pool[id] : null;
    };
    const i2 = (b, off) => { const v = b[off] | (b[off + 1] << 8); return v ? (v ^ 0x8000) : null; };
    for (let r = 0; r < n && r < 20000; r++) {
      const table = str(colStream, r * ref);
      const number = i2(colStream, n * ref + r * 2);
      const name = str(colStream, n * (ref + 2) + r * ref);
      const type = i2(colStream, n * (2 * ref + 2) + r * 2);
      if (!table || !name || number == null || type == null) continue;
      if (!columns.has(table)) columns.set(table, []);
      columns.get(table).push({ number, name, type });
    }
    for (const cols of columns.values()) cols.sort((x, y) => x.number - y.number);
    return { strings: pool, ref, columns, str, i2 };
  }

  // Rows of one table as objects keyed by column name (at most 5000);
  // `rows.total` is how many the table holds.
  _readTable(ole, db, name) {
    const cols = (db.columns.get(name) || []).filter(c => !(c.type & 0x4000));   // temporary columns are not stored
    if (!cols.length) return [];
    const stream = this._findMsiStream(ole, name);
    if (!stream) return [];
    const width = (t) => {
      if ((t & ~0x1000) === 0x0900) return 2;          // binary-stream column
      if (t & 0x0800) return db.ref;                  // string
      return (t & 0xFF) <= 2 ? 2 : 4;
    };
    const rowSize = cols.reduce((n, c) => n + width(c.type), 0);
    const n = Math.floor(stream.length / rowSize);
    if (!n || n * rowSize !== stream.length) return [];
    const rows = [];
    const limit = Math.min(n, 5000);
    for (let r = 0; r < limit; r++) rows.push({});
    let off = 0;
    for (const c of cols) {
      const w = width(c.type);
      const isStr = (c.type & 0x0800) && w === db.ref && (c.type & ~0x1000) !== 0x0900;
      for (let r = 0; r < limit; r++) {
        const o = off + r * w;
        let v;
        if (isStr) v = db.str(stream, o);
        else if (w === 2) v = db.i2(stream, o);
        else {
          const u = (stream[o] | (stream[o + 1] << 8) | (stream[o + 2] << 16) | (stream[o + 3] << 24)) >>> 0;
          v = u ? ((u ^ 0x80000000) >>> 0) : null;
        }
        rows[r][c.name] = v;
      }
      off += w * n;
    }
    rows.total = n;
    return rows;
  }

  // ── Files carried in the package ─────────────────────────────────────────
  // Every stream that is not a table (table streams start with U+4840) or
  // a property set (\x05 / \x01): Binary.* and Icon.* entries, embedded
  // cabinets, other files. `path` is the decoded name the stream table
  // shows, unique within the package.
  _innerStreams(ole) {
    const out = [];
    for (const [rawName, meta] of ole.streamMeta) {
      if (!rawName || !(meta.size > 0)) continue;
      const c = rawName.charAt(0);
      if (c === '\x05' || c === '\x01' || c === '\u4840') continue;
      const head = ole.peekStream(rawName, 4);
      const isCab = !!(head && head.length >= 4 && head[0] === 0x4D && head[1] === 0x53 && head[2] === 0x43 && head[3] === 0x46);
      out.push({ rawName, name: this._decodeMsiStreamName(rawName), size: meta.size, isCab });
    }
    const paths = InnerFiles.uniquePaths(out.map(st => st.name));
    out.forEach((st, i) => { st.path = paths[i]; });
    return out;
  }

  // ── MSI analysis (lightweight, metadata-only) ────────────────────────────

  _analyze(bytes) {
    const result = {
      streams: [],
      tables: [],
      summaryInfo: {},
      warnings: [],
      customActions: [],
    };

    // Parse OLE structure in metadata-only mode (no stream content loading)
    const ole = new OleCfbParser(bytes.buffer).parseMetadataOnly();
    // Store OLE parser for on-demand stream extraction when user clicks
    this._ole = ole;

    // Enumerate streams (metadata only - name and size, decoded + raw for extraction)
    for (const [name, meta] of ole.streamMeta) {
      result.streams.push({
        name: this._decodeMsiStreamName(name),  // Decoded display name
        rawName: name,                           // Raw name for getStream() lookup
        size: meta.size
      });
    }

    // Identify MSI database tables from stream names
    for (const [name] of ole.streamMeta) {
      const tableName = this._decodeMsiTableName(name);
      if (tableName) {
        const isSuspicious = this._isSuspiciousTable(tableName);
        result.tables.push({ name: tableName, isSuspicious });

        if (isSuspicious) {
          result.warnings.push({
            label: `Table that changes the system or runs code: ${tableName}`,
            sev: 'low'
          });
        }
      }
    }

    // Detect CustomAction table presence
    if (result.tables.some(t => t.name === 'CustomAction')) {
      result.customActions.push({
        label: 'CustomAction table — the installer runs custom actions (the sidebar rates each one)',
        sev: 'info'
      });
    }

    // Detect Binary table
    if (result.tables.some(t => t.name === 'Binary')) {
      result.customActions.push({
        label: 'Binary table — files the installer uses while it runs (custom-action DLLs, scripts, bitmaps)',
        sev: 'info'
      });
    }

    // Check for specific dangerous tables
    if (result.tables.some(t => t.name === 'ServiceInstall')) {
      result.warnings.push({
        label: 'Service installation: MSI will install Windows service(s)',
        sev: 'low'
      });
    }
    if (result.tables.some(t => t.name === 'ServiceControl')) {
      result.warnings.push({
        label: 'Service control: MSI modifies Windows service state',
        sev: 'low'
      });
    }
    if (result.tables.some(t => t.name === 'Registry')) {
      result.warnings.push({
        label: 'Registry modification: MSI writes to Windows registry',
        sev: 'info'
      });
    }
    if (result.tables.some(t => t.name === 'LaunchCondition')) {
      result.warnings.push({
        label: 'Launch conditions: MSI checks system conditions before install',
        sev: 'info'
      });
    }
    if (result.tables.some(t => t.name === 'AppSearch')) {
      result.warnings.push({
        label: 'Application search: MSI searches for installed applications',
        sev: 'info'
      });
    }

    // Extract Summary Information (loads one small stream on demand)
    result.summaryInfo = this._extractSummaryInfoLazy(ole) || {};

    // Deduplicate warnings
    const seen = new Set();
    result.warnings = result.warnings.filter(w => {
      if (seen.has(w.label)) return false;
      seen.add(w.label); return true;
    });

    return result;
  }

  // ── MSI stream name decoding ──────────────────────────────────────────────
  // MSI packs stream names two characters to a code unit (as Windows
  // Installer and msitools do):
  // - U+4840 marks a table stream (skipped here)
  // - U+3800-U+47FF: two characters, the first in the low six bits
  // - U+4800-U+483F: one character
  // Six-bit digits: 0-9, A-Z, a-z, then '.' (62) and '_' (63).

  _decodeMsiStreamName(encoded) {
    let result = '';
    const decodeDigit = (val) => {
      if (val < 10) return String.fromCharCode(0x30 + val);        // 0-9
      if (val < 36) return String.fromCharCode(0x41 + val - 10);   // A-Z
      if (val < 62) return String.fromCharCode(0x61 + val - 36);   // a-z
      return val === 62 ? '.' : '_';
    };

    for (const c of encoded) {
      const code = c.charCodeAt(0);
      if (code === 0x4840) continue; // Skip start marker

      if (code >= 0x4800 && code < 0x4840) {
        // Single character encoding
        result += decodeDigit(code - 0x4800);
      } else if (code >= 0x3800 && code < 0x4800) {
        // Two-character encoding
        const val = code - 0x3800;
        result += decodeDigit(val & 0x3F);
        result += decodeDigit((val >> 6) & 0x3F);
      } else {
        // Pass through other characters (e.g., regular ASCII)
        result += c;
      }
    }
    return result;
  }

  _decodeMsiTableName(streamName) {
    // Skip known non-table streams (check original name before decoding)
    const lowerName = streamName.toLowerCase();
    const skip = [
      '\x05summaryinformation', '\x05documentsummaryinformation',
      '\x01comptobj', '\x05digital signature',
    ];
    if (skip.includes(lowerName)) return null;
    if (streamName.charAt(0) === '\x05' || streamName.charAt(0) === '\x01') return null;

    // Decode MSI-encoded stream name
    const decoded = this._decodeMsiStreamName(streamName);
    if (!decoded) return null;

    // Known MSI table names (for proper casing in output)
    const knownTables = [
      'ActionText', 'AdminExecuteSequence', 'AdminUISequence', 'AdvtExecuteSequence',
      'AdvtUISequence', 'AppId', 'AppSearch', 'BBControl', 'Billboard', 'Binary',
      'BindImage', 'CCPSearch', 'CheckBox', 'Class', 'ComboBox', 'CompLocator',
      'Complus', 'Component', 'Condition', 'Control', 'ControlCondition',
      'ControlEvent', 'CreateFolder', 'CustomAction', 'Dialog', 'Directory',
      'DrLocator', 'DuplicateFile', 'Environment', 'Error', 'EventMapping',
      'Extension', 'Feature', 'FeatureComponents', 'File', 'FileSFPCatalog',
      'Font', 'Icon', 'IniFile', 'IniLocator', 'InstallExecuteSequence',
      'InstallUISequence', 'IsolatedComponent', 'LaunchCondition', 'ListBox',
      'ListView', 'LockPermissions', 'Media', 'MIME', 'MoveFile',
      'MsiAssembly', 'MsiAssemblyName', 'MsiDigitalCertificate',
      'MsiDigitalSignature', 'MsiEmbeddedChainer', 'MsiEmbeddedUI',
      'MsiFileHash', 'MsiLockPermissionsEx', 'MsiPackageCertificate',
      'MsiPatchCertificate', 'MsiPatchHeaders', 'MsiPatchMetadata',
      'MsiPatchOldAssemblyFile', 'MsiPatchOldAssemblyName',
      'MsiPatchSequence', 'MsiServiceConfig', 'MsiServiceConfigFailureActions',
      'MsiShortcutProperty', 'ODBCAttribute', 'ODBCDataSource', 'ODBCDriver',
      'ODBCSourceAttribute', 'ODBCTranslator', 'Patch', 'PatchPackage',
      'ProgId', 'Property', 'PublishComponent', 'RadioButton', 'Registry',
      'RegLocator', 'RemoveFile', 'RemoveIniFile', 'RemoveRegistry',
      'ReserveCost', 'SelfReg', 'ServiceControl', 'ServiceInstall',
      'SFPCatalog', 'Shortcut', 'Signature', 'TextStyle', 'TypeLib',
      'UIText', 'Upgrade', 'Verb', '_Validation', '_Columns', '_Tables',
      '_StringData', '_StringPool',
    ];

    // Check against known tables (case-insensitive) and return proper casing
    const lowerDecoded = decoded.toLowerCase();
    for (const tableName of knownTables) {
      if (tableName.toLowerCase() === lowerDecoded) return tableName;
    }

    // Check if it looks like a valid MSI identifier (alphanumeric + underscore)
    if (/^[A-Za-z_][A-Za-z0-9_.]*$/.test(decoded) && decoded.length <= 64) {
      return decoded;
    }

    return null;
  }

  _isSuspiciousTable(tableName) {
    const suspicious = [
      'CustomAction', 'Binary', 'ServiceInstall', 'ServiceControl',
      'Registry', 'RemoveRegistry', 'Environment', 'SelfReg',
      'MsiEmbeddedChainer', 'MsiEmbeddedUI',
    ];
    return suspicious.includes(tableName);
  }

  // ── Summary Information extraction (lazy loading) ────────────────────────

  _extractSummaryInfoLazy(ole) {
    // Load Summary Information stream on demand
    const siStream = ole.getStream('\x05summaryinformation') || ole.getStream('\u0005summaryinformation');
    if (!siStream || siStream.length < 48) return null;

    return this._parseSummaryInfo(siStream);
  }

  _parseSummaryInfo(siStream) {
    const result = {};

    try {
      const dv = new DataView(siStream.buffer, siStream.byteOffset, siStream.byteLength);

      // Property Set Header
      const numSets = dv.getUint32(24, true);
      if (numSets < 1) return result;

      // First property set offset
      const setOffset = dv.getUint32(44, true);
      if (setOffset >= siStream.length) return result;

      const numProps = dv.getUint32(setOffset + 4, true);

      const propNames = {
        2: 'Title', 3: 'Subject', 4: 'Author', 5: 'Keywords',
        6: 'Comments', 7: 'Template', 8: 'Last Author',
        9: 'Revision Number', 12: 'Create Time', 13: 'Last Save Time',
        14: 'Page Count', 15: 'Word Count', 16: 'Character Count',
        18: 'Application', 19: 'Security',
      };

      for (let i = 0; i < Math.min(numProps, 30); i++) {
        const pidOff = setOffset + 8 + i * 8;
        if (pidOff + 8 > siStream.length) break;

        const pid = dv.getUint32(pidOff, true);
        const valOff = setOffset + dv.getUint32(pidOff + 4, true);
        if (valOff + 4 > siStream.length) continue;

        const propName = propNames[pid];
        if (!propName) continue;

        const vType = dv.getUint32(valOff, true);

        if (vType === 30) { // VT_LPSTR
          const len = dv.getUint32(valOff + 4, true);
          if (valOff + 8 + len <= siStream.length) {
            const str = new TextDecoder('utf-8', { fatal: false })
              .decode(siStream.subarray(valOff + 8, valOff + 8 + len - 1));
            if (str.trim()) result[propName] = str.trim();
          }
        } else if (vType === 3) { // VT_I4
          result[propName] = dv.getInt32(valOff + 4, true).toString();
        } else if (vType === 64) { // VT_FILETIME
          try {
            const lo = dv.getUint32(valOff + 4, true);
            const hi = dv.getUint32(valOff + 8, true);
            const ft = (BigInt(hi) << 32n) | BigInt(lo);
            const ms = Number(ft / 10000n) - 11644473600000;
            if (ms > 0 && ms < 4102444800000) {
              result[propName] = new Date(ms).toISOString().replace('T', ' ').replace(/\.\d+Z/, ' UTC');
            }
          } catch (e) { }
        }
      }
    } catch (e) {
      // Silently fail — summary info is optional
    }

    return result;
  }

  // ── Stream extraction for click-to-open ───────────────────────────────────

  _extractAndOpenStream(rawName, displayName, size, wrap) {
    if (!this._ole) {
      console.warn('OLE parser not available for stream extraction');
      return;
    }

    try {
      // Get stream content from OLE parser (on-demand loading)
      const data = this._ole.getStream(rawName);
      if (!data || data.length === 0) {
        console.warn('Stream empty or not found:', rawName);
        return;
      }

      // Create a File object with the stream content
      // Use displayName for the filename (decoded MSI name)
      const file = new File([data], displayName, { type: 'application/octet-stream' });

      // Dispatch custom event for the app to handle (same pattern as ZIP renderer)
      wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
    } catch (e) {
      console.warn('Failed to extract stream:', rawName, e.message);
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // Deep MSI decoding — string pool, CustomAction rows, Binary streams,
  // Authenticode signature verdict. Called by analyzeForSecurity only.
  // ═══════════════════════════════════════════════════════════════════════════

  /**
   * Parse the MSI _StringPool + _StringData streams into a flat array of
   * strings indexed by string-id (1-based; index 0 = empty/null).
   *
   *   _StringPool: u16 recordCount; records of (u16 len, u16 refCount)
   *                — a zero-length record followed by a non-zero len means
   *                  the previous record was a long-string high-word.
   *   _StringData: concatenated UTF-8 bytes for each record's length.
   *
   * Returns null if either stream is absent or malformed.
   */
  _parseStringPool(ole) {
    const pool = this._findMsiStream(ole, '_StringPool');
    const data = this._findMsiStream(ole, '_StringData');
    if (!pool || !data) return null;
    const strings = [''];
    try {
      const dv = new DataView(pool.buffer, pool.byteOffset, pool.byteLength);
      const dec = new TextDecoder('utf-8', { fatal: false });
      // First record is the codepage at offset 0 (u32); its high bit says
      // string indexes in the tables take 3 bytes instead of 2.
      strings.longRefs = (dv.getUint32(0, true) & 0x80000000) !== 0;
      let p = 4;
      let d = 0;
      const dataLen = data.length;
      while (p + 4 <= pool.byteLength && strings.length < 200000) {
        let len = dv.getUint16(p, true);
        p += 2;
        const refCount = dv.getUint16(p, true);
        p += 2;
        // Long-string encoding: len==0 with refCount != 0 means the next
        // record's len field is actually the high word of a 32-bit length.
        if (len === 0 && refCount !== 0) {
          if (p + 4 > pool.byteLength) break;
          const loLen = dv.getUint16(p, true);
          const _hiRef = dv.getUint16(p + 2, true); // real refCount for this long record — unused here
          p += 4;
          len = (refCount << 16) | loLen;
        }
        if (len === 0) {
          strings.push('');
          continue;
        }
        if (d + len > dataLen) break;
        const s = dec.decode(data.subarray(d, d + len));
        strings.push(s);
        d += len;
      }
    } catch (_) { return null; }
    return strings;
  }

  /**
   * Enumerate Binary.* streams, sniff magic bytes of each. Returns array of
   *   { name, size, magic: { type, isCab } }
   */
  _enumerateBinaryStreams(ole) {
    const out = [];
    for (const [rawName, meta] of ole.streamMeta) {
      if (!rawName || rawName.charAt(0) === '\x05' || rawName.charAt(0) === '\x01') continue;
      const decoded = this._decodeMsiStreamName(rawName);
      if (!/^Binary\./i.test(decoded)) continue;
      const data = ole.getStream(rawName);
      if (!data || data.length < 2) continue;
      out.push({
        name: decoded,
        size: meta.size,
        magic: this._sniffBinaryMagic(data),
      });
      if (out.length >= 50) break;
    }
    return out;
  }

  _sniffBinaryMagic(bytes) {
    const n = bytes.length;
    if (n >= 2 && bytes[0] === 0x4D && bytes[1] === 0x5A) {
      // PE — check Characteristics for DLL bit at IMAGE_FILE_HEADER
      try {
        const dv = new DataView(bytes.buffer, bytes.byteOffset, Math.min(n, 256));
        const peOff = dv.getUint32(0x3C, true);
        if (peOff + 24 < n && dv.getUint32(peOff, true) === 0x00004550) {
          const chars = dv.getUint16(peOff + 4 + 18, true);
          if (chars & 0x2000) return { type: 'DLL', isCab: false };
        }
      } catch (_) { }
      return { type: 'PE Executable', isCab: false };
    }
    if (n >= 4 && bytes[0] === 0x4D && bytes[1] === 0x53 && bytes[2] === 0x43 && bytes[3] === 0x46) {
      return { type: 'Microsoft Cabinet', isCab: true };
    }
    if (n >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4B && bytes[2] === 0x03 && bytes[3] === 0x04) {
      return { type: 'ZIP Archive', isCab: false };
    }
    if (n >= 4 && bytes[0] === 0x37 && bytes[1] === 0x7A && bytes[2] === 0xBC && bytes[3] === 0xAF) {
      return { type: '7z Archive', isCab: false };
    }
    // Text sniff on first 512 bytes
    try {
      const sample = new TextDecoder('utf-8', { fatal: false })
        .decode(bytes.subarray(0, Math.min(n, 512)));
      if (/^\s*#!/i.test(sample) || /^\s*@echo\s+off/i.test(sample) || /^\s*echo\s+off/i.test(sample)) {
        return { type: 'Batch/Shell Script', isCab: false };
      }
      if (/^\s*(?:param\s*\(|function\s+\w+|\$[A-Za-z_])/i.test(sample) ||
          /Invoke-Expression|IEX\s*\(|FromBase64String/i.test(sample)) {
        return { type: 'PowerShell Script', isCab: false };
      }
      if (/\b(?:WScript|CreateObject|MsgBox|Sub\s+\w+\s*\(|Function\s+\w+\s*\()/i.test(sample) ||
          /\bvar\s+\w+\s*=|document\.|window\./i.test(sample)) {
        return { type: 'JScript/VBScript', isCab: false };
      }
    } catch (_) { }
    return { type: 'Unknown/Data', isCab: false };
  }

  /**
   * Locate the Binary/CustomAction/_StringPool etc. stream by MSI-encoded name.
   */
  _findMsiStream(ole, logicalName) {
    for (const [rawName] of ole.streamMeta) {
      if (!rawName) continue;
      if (rawName.charAt(0) === '\x05' || rawName.charAt(0) === '\x01') continue;
      const decoded = this._decodeMsiStreamName(rawName);
      if (decoded === logicalName) return ole.getStream(rawName);
    }
    return null;
  }

  /**
   * Detect Authenticode / MsiDigitalSignature stream presence. This is a
   * list-only verdict — we report whether the PKCS#7 signature blob is
   * present and its length, without verifying the cert chain (offline, no
   * CRL/OCSP). An absent signature is surfaced as an info-level finding.
   */
  _checkAuthenticode(ole) {
    // MSI signatures live in these possible streams:
    //   \x05DigitalSignature       — root-level Authenticode blob (PKCS#7)
    //   \x05MsiDigitalSignatureEx  — extended/hash-of-substorages variant
    //   MsiDigitalSignature        — MSI table (per-row signatures)
    const candidates = ['\x05DigitalSignature', '\x05MsiDigitalSignatureEx'];
    let sigBlob = null;
    let sigName = null;
    for (const c of candidates) {
      const lower = c.toLowerCase();
      for (const [rawName] of ole.streamMeta) {
        if (rawName.toLowerCase() === lower) {
          sigBlob = ole.getStream(rawName);
          sigName = c;
          break;
        }
      }
      if (sigBlob) break;
    }
    if (!sigBlob || sigBlob.length < 16) {
      return {
        summary: 'unsigned',
        note: 'Unsigned MSI — no Authenticode \x05DigitalSignature stream present',
        severity: 'low',
      };
    }
    // Sniff the signature bytes — PKCS#7 SignedData starts with a SEQUENCE
    // (0x30) followed by a length. We don't chain-validate (offline), just
    // report presence + length.
    const looksPkcs7 = sigBlob[0] === 0x30;
    return {
      summary: `signed (${this._fmtBytes(sigBlob.length)}${looksPkcs7 ? '' : ', malformed'})`,
      note: `Authenticode signature present — ${sigName} stream (${this._fmtBytes(sigBlob.length)}, PKCS#7 ${looksPkcs7 ? 'SEQUENCE' : 'unrecognised'}). Signature validity is not verified offline.`,
      severity: 'info',
    };
  }

  // ── Helpers ──────────────────────────────────────────────────────────────

  _truncateStr(s, maxLen) {
    if (!s) return '';
    const str = String(s);
    return str.length > maxLen ? str.substring(0, maxLen) + '…' : str;
  }

  _fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }
}
