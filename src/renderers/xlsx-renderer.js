'use strict';
// ════════════════════════════════════════════════════════════════════════════
// xlsx-renderer.js — Renders .xlsx / .xlsm / .xls / .ods via SheetJS.
//
// Each sheet is rendered through the shared GridViewer (virtual scroll,
// right-side drawer, IOC/YARA highlight, filter). Merged-cell rendering is
// collapsed (the top-left of every merge carries the value; continuation
// cells become blank).
//
// Depends on: vba-utils.js, ole-objects.js, XLSX (vendor / SheetJS), JSZip (vendor)
// ════════════════════════════════════════════════════════════════════════════

// A workbook property date as ISO 8601 UTC ('' when absent or invalid).
function xlsxDate(v) {
  if (!v) return '';
  const d = new Date(v);
  return isNaN(d.getTime()) ? String(v) : d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

class XlsxRenderer {
  // The bytes SheetJS may read. SheetJS inflates a ZIP workbook with code
  // of its own, which loops forever on some broken deflate streams (an
  // invalid block type): a 6-byte [Content_Types].xml stalls the page.
  // Each deflated part is checked first (`ZipRecover.forOwnInflater`) and a
  // broken one replaced by what inflates of it. { bytes, broken, unchecked }
  // once per instance (analysis and view share it); `bytes` is null when
  // SheetJS must not read the file at all.
  _sheetInput(buffer) {
    if (this._sheet) return this._sheet;
    const u8 = new Uint8Array(buffer);
    let out = { bytes: u8, broken: [], unchecked: false };
    if (u8[0] === 0x50 && u8[1] === 0x4B && typeof ZipRecover !== 'undefined') {
      const s = ZipRecover.forOwnInflater(u8);
      if (s) out = { bytes: s.unchecked && !s.broken.length ? null : (s.bytes || u8), broken: s.broken, unchecked: s.unchecked };
    }
    this._sheet = out;
    return out;
  }

  render(buffer, fileName) {
    if (typeof LoupeLazy !== 'undefined') LoupeLazy.ensure('xlsx');
    const wrap = document.createElement('div');
    wrap.className = 'xlsx-view';
    let wb;
    const sheet = this._sheetInput(buffer);
    if (!sheet.bytes) return this._err(wrap, 'Spreadsheet not read', 'It decompresses to more than Loupe checks before reading a workbook.');
    try {
      wb = XLSX.read(sheet.bytes, {
        type: 'array',
        cellStyles: true,
        cellDates: true,
        sheetRows: 10001
      });
    } catch (e) {
      return this._err(wrap, 'Failed to parse spreadsheet', e.message);
    }
    if (!wb.SheetNames.length) {
      wrap.textContent = 'No sheets found.';
      return wrap;
    }

    const oleSec = OleObjects.renderSection(this._ole, wrap);
    if (oleSec) wrap.appendChild(oleSec);

    const tabBar = document.createElement('div');
    tabBar.className = 'sheet-tab-bar';
    wrap.appendChild(tabBar);

    const area = document.createElement('div');
    area.className = 'sheet-content-area';
    wrap.appendChild(area);

    const self = this;
    const panes = wb.SheetNames.map((name) => {
      const tab = document.createElement('button');
      tab.className = 'sheet-tab';
      tab.textContent = name;
      tabBar.appendChild(tab);

      const pane = document.createElement('div');
      pane.className = 'sheet-content';
      pane.style.display = 'none';
      area.appendChild(pane);

      const p = { tab, pane, done: false, viewer: null };
      tab.addEventListener('click', () => {
        panes.forEach(x => {
          x.tab.classList.remove('active');
          x.pane.style.display = 'none';
        });
        tab.classList.add('active');
        // `flex` (not `block`) so the new .sheet-content flex-column
        // layout in viewers.css engages — lets the embedded GridViewer
        // fill the fixed-height `.sheet-content-area` slot. See the
        // block-comment above `.sheet-content-area` for the full flex-
        // chain rationale.
        pane.style.display = 'flex';
        if (!p.done) {
          self._renderSheet(wb.Sheets[name], pane, name);
          p.done = true;
        }
      });
      return p;
    });
    panes[0].tab.click();
    return wrap;
  }

  // ── Render one sheet via GridViewer ────────────────────────────────────
  _renderSheet(ws, container, sheetName) {
    if (!ws || !ws['!ref']) {
      const p = document.createElement('p');
      p.style.cssText = 'color:#888;padding:20px';
      p.textContent = 'Empty sheet';
      container.appendChild(p);
      return;
    }

    const rng = XLSX.utils.decode_range(ws['!ref']);
    const maxR = Math.min(rng.e.r, rng.s.r + 9999);
    const merges = ws['!merges'] || [];

    // Merge-continuation cells: blank out everything that isn't the
    // top-left of a merge range. The top-left keeps its value.
    const mSkip = new Set();
    for (const m of merges) {
      for (let r = m.s.r; r <= m.e.r; r++) {
        for (let c = m.s.c; c <= m.e.c; c++) {
          if (r !== m.s.r || c !== m.s.c) mSkip.add(r + ',' + c);
        }
      }
    }

    // ── Columns: A, B, C, …  use spreadsheet letters so analyst-facing
    //    cell references line up with external docs / formulas.
    const columns = [];
    for (let c = rng.s.c; c <= rng.e.c; c++) {
      columns.push(XLSX.utils.encode_col(c));
    }

    // ── Rows: flatten into plain string arrays; prepend per-row search
    //    text index so GridViewer's filter reaches every rendered value.
    //
    // Phase 7: stream rows into a `RowStoreBuilder`. A wide spreadsheet
    // (e.g. 100 K × 50 cols of formatted text cells) saved ≈40 MB of
    // peak heap by dropping the parallel `string[][]` materialisation.
    const builder = new RowStoreBuilder(columns);
    const rowSearchText = [];
    for (let r = rng.s.r; r <= maxR; r++) {
      const row = new Array(columns.length);
      const searchParts = [];
      for (let c = rng.s.c; c <= rng.e.c; c++) {
        const colIdx = c - rng.s.c;
        if (mSkip.has(r + ',' + c)) {
          row[colIdx] = '';
          continue;
        }
        const cell = ws[XLSX.utils.encode_cell({ r, c })];
        if (!cell) {
          row[colIdx] = '';
          continue;
        }
        const txt = cell.w !== undefined
          ? cell.w
          : (cell.t === 'b' ? (cell.v ? 'TRUE' : 'FALSE')
            : (cell.t === 'e' ? '#ERR'
              : String(cell.v == null ? '' : cell.v)));
        row[colIdx] = txt;
        if (txt) searchParts.push(txt);
      }
      builder.addRow(row);
      rowSearchText.push(searchParts.join(' ').toLowerCase());
    }
    const store = builder.finalize();

    const truncNote = maxR < rng.e.r
      ? `⚠ Showing first ${(maxR - rng.s.r + 1).toLocaleString()} of ${(rng.e.r - rng.s.r + 1).toLocaleString()} rows`
      : '';

    const infoText = `${sheetName} · ${store.rowCount.toLocaleString()} rows × ${columns.length} cols`
      + (merges.length ? ` · ${merges.length} merged range${merges.length > 1 ? 's' : ''}` : '');

    const self = this;
    const viewer = new GridViewer({
      columns,
      store,
      rowSearchText,
      // Spreadsheets are filter-first (analyst hunts for a SKU /
      // amount / formula). Keep the eager search-text cache.
      searchTextCache: true,
      rawText: '',
      className: 'xlsx-sheet-view csv-view',
      infoText,
      truncationNote: truncNote,
      // Right-align numeric cells to mirror Excel's alignment convention.
      cellClass: (dataIdx, colIdx) => {
        const c = rng.s.c + colIdx;
        const cell = ws[XLSX.utils.encode_cell({ r: rng.s.r + dataIdx, c })];
        return (cell && cell.t === 'n') ? 'xlsx-cell-num' : null;
      },
      rowTitle: (dataIdx) => `Row ${rng.s.r + dataIdx + 1}`,
      detailBuilder: (dataIdx) => self._buildDetailPane(ws, rng, dataIdx, columns)
    });

    container.appendChild(viewer.root());
  }

  // ── Per-row detail pane: spreadsheet-style key/value layout with the
  //    raw cell value, the formula (if any), and the computed type. ──────
  _buildDetailPane(ws, rng, dataIdx, columns) {
    const container = document.createElement('div');
    const pane = document.createElement('div');
    pane.className = 'evtx-detail-pane';

    const heading = document.createElement('h4');
    heading.textContent = `Row ${rng.s.r + dataIdx + 1}`;
    pane.appendChild(heading);

    const grid = document.createElement('div');
    grid.className = 'evtx-detail-grid';

    for (let ci = 0; ci < columns.length; ci++) {
      const c = rng.s.c + ci;
      const cell = ws[XLSX.utils.encode_cell({ r: rng.s.r + dataIdx, c })];
      if (!cell) continue;

      const keyEl = document.createElement('div');
      keyEl.className = 'evtx-detail-key';
      keyEl.textContent = columns[ci];
      grid.appendChild(keyEl);

      const valEl = document.createElement('div');
      valEl.className = 'evtx-detail-val';
      const display = cell.w !== undefined
        ? cell.w
        : (cell.t === 'b' ? (cell.v ? 'TRUE' : 'FALSE')
          : (cell.t === 'e' ? '#ERR'
            : String(cell.v == null ? '' : cell.v)));
      valEl.textContent = display;
      grid.appendChild(valEl);

      // Formula row (if the cell carries one)
      if (cell.f) {
        const fKey = document.createElement('div');
        fKey.className = 'evtx-detail-key';
        fKey.textContent = columns[ci] + ' (formula)';
        fKey.style.opacity = '0.7';
        grid.appendChild(fKey);

        const fVal = document.createElement('div');
        fVal.className = 'evtx-detail-val';
        fVal.style.fontFamily = 'var(--font-mono, monospace)';
        fVal.textContent = '=' + cell.f;
        grid.appendChild(fVal);
      }
    }
    pane.appendChild(grid);
    container.appendChild(pane);
    return container;
  }

  // ── Security analysis ──────────────────────────────────────────────────
  async analyzeForSecurity(buffer, fileName) {
    if (typeof LoupeLazy !== 'undefined') LoupeLazy.ensure('xlsx');
    // What the bytes are, not the name: an OOXML package (.xlsx, .xlsm,
    // .xlsb, a template or an add-in) starts as a ZIP.
    const pk = new Uint8Array(buffer, 0, Math.min(2, buffer.byteLength));
    const isPackage = pk[0] === 0x50 && pk[1] === 0x4B;
    const f = { risk: 'low', hasMacros: false, macroSize: 0, autoExec: [], modules: [], externalRefs: [], metadata: {} };
    let wbError = null;
    const sheet = this._sheetInput(buffer);
    if (sheet.broken.length) {
      analysisIncomplete(f, (sheet.broken.length === 1 ? '1 part of the workbook package does' : sheet.broken.length + ' parts of the workbook package do') + ' not decompress; Loupe read what does',
        sheet.broken.slice(0, 3).join(', ') + (sheet.broken.length > 3 ? ' and ' + (sheet.broken.length - 3) + ' more' : ''), 'medium');
    }
    try {
      if (!sheet.bytes) throw new Error('it decompresses to more than Loupe checks before reading a workbook');
      const wb = XLSX.read(sheet.bytes, { type: 'array', bookVBA: true });
      if (wb.Props) {
        f.metadata = {
          title: wb.Props.Title || '',
          subject: wb.Props.Subject || '',
          creator: wb.Props.Author || '',
          lastModifiedBy: wb.Props.LastAuthor || '',
          // ISO 8601 in UTC: the same text whatever the analyst's locale
          // and time zone (the report is deterministic).
          created: xlsxDate(wb.Props.CreatedDate),
          modified: xlsxDate(wb.Props.ModifiedDate),
        };
      }
      let vbaPart = null;
      if (isPackage) {
        try { vbaPart = (await JSZip.loadAsync(buffer)).file('xl/vbaProject.bin'); } catch (_) { vbaPart = null; } // loupe-allow:silent-catch — the package scan below says when it cannot be read
      }
      if (wb.vbaraw || vbaPart) {
        f.hasMacros = true; escalateRisk(f, 'medium');
        if (wb.vbaraw) f.macroSize = wb.vbaraw.byteLength || wb.vbaraw.length || 0;
        try {
          const zip = await JSZip.loadAsync(buffer);
          const vbaEntry = zip.file('xl/vbaProject.bin') || zip.file('xl/vbaProject.bin'.replace('xl/', ''));
          if (vbaEntry) {
            const vbaData = await vbaEntry.async('uint8array');
            if (!f.macroSize) f.macroSize = vbaData.length;
            f.rawBin = vbaData;
            analyzeVba(f, vbaData);
          }
          if (!f.rawBin && wb.vbaraw)
            f.rawBin = wb.vbaraw instanceof Uint8Array ? wb.vbaraw : new Uint8Array(wb.vbaraw);
        } catch (e) {
          if (!f.rawBin && wb.vbaraw) {
            try { f.rawBin = wb.vbaraw instanceof Uint8Array ? wb.vbaraw : new Uint8Array(wb.vbaraw); } catch (_) { }
          }
        }
        // Legacy .xls: the VBA storage lives in the workbook's own CFB.
        if (!f.modules.length && new Uint8Array(buffer, 0, Math.min(4, buffer.byteLength)).join() === '208,207,17,224') {
          analyzeVba(f, new Uint8Array(buffer));
        }
      }
      if (isPackage) {
        try {
          const zip = await JSZip.loadAsync(buffer);
          const relRefs = await OoxmlRelScanner.scan(zip);
          // xl/connections.xml — external data connections (OLEDB/ODBC/web/
          // text). refreshOnLoad="1" turns these into "open-and-execute"
          // primitives that bypass the macro warning entirely.
          const connRefs = await XlsxConnectionsScanner.scan(zip);
          // xl/customXml/item*.xml — Power Query DataMashup payloads.
          // M-language script can fetch from the network on workbook
          // refresh; severity floor is medium (presence) with per-URL
          // detections layered on top.
          const mashupRefs = await XlsxDataMashupScanner.scan(zip);
          const allRefs = [...relRefs, ...connRefs, ...mashupRefs];
          for (const r of allRefs) {
            pushIOC(f, Object.assign({ bucket: 'externalRefs' }, r));
            if (r.severity === 'critical') escalateRisk(f, 'critical');
            else if (r.severity === 'high') escalateRisk(f, 'high');
            else if (r.severity === 'medium' && f.risk === 'low') escalateRisk(f, 'medium');
          }
        } catch (e) {
          // A ZIP package whose links, connections and queries could not
          // be read. (A workbook that is not a ZIP has none.)
          const h = new Uint8Array(buffer, 0, Math.min(2, buffer.byteLength));
          if (h[0] === 0x50 && h[1] === 0x4B) analysisIncomplete(f, 'the workbook package could not be read', (e && e.message) || String(e), 'medium');
        }
      }

      const HIGH_RISK_FNS = new Set(['WEBSERVICE', 'IMPORTDATA', 'CALL', 'REGISTER', 'REGISTER.ID', 'EXEC', 'FORMULA', 'FWRITELN', 'FWRITE']);
      const MEDIUM_RISK_FNS = new Set(['HYPERLINK', 'RTD', 'DDEINIT', 'DDE']);
      const formulaHits = [];
      const urlHits = [];
      try {
        for (const name of (wb.SheetNames || [])) {
          const ws = wb.Sheets[name];
          if (!ws) continue;
          let hidden = ws.Hidden;
          if (hidden === undefined && wb.Workbook && Array.isArray(wb.Workbook.Sheets)) {
            const idx = wb.SheetNames.indexOf(name);
            if (idx >= 0 && wb.Workbook.Sheets[idx]) hidden = wb.Workbook.Sheets[idx].Hidden;
          }
          if (hidden === 2) {
            pushIOC(f, {
              type: IOC.PATTERN,
              value: `Very hidden sheet: "${name}"`,
              severity: 'medium',
              note: 'visibility state settable only from VBA editor',
              bucket: 'externalRefs',
            });
            if (f.risk === 'low') escalateRisk(f, 'medium');
          }
          if (!ws['!ref']) continue;
          const rng = XLSX.utils.decode_range(ws['!ref']);
          const CELL_BUDGET = 200_000;
          let scanned = 0;
          outer:
          for (let r = rng.s.r; r <= rng.e.r; r++) {
            for (let c = rng.s.c; c <= rng.e.c; c++) {
              if (++scanned > CELL_BUDGET) break outer;
              const cell = ws[XLSX.utils.encode_cell({ r, c })];
              if (!cell || !cell.f) continue;
              const fml = String(cell.f);
              const fnMatches = fml.match(/(?:_xl(?:fn|ws)\.)?[A-Z][A-Z0-9_.]{0,255}(?=\s*\()/gi) || [];
              for (const raw of fnMatches) {
                const fn = raw.replace(/^_xl(?:fn|ws)\./i, '').toUpperCase();
                if (HIGH_RISK_FNS.has(fn)) {
                  formulaHits.push({ sheet: name, addr: XLSX.utils.encode_cell({ r, c }), fn, formula: fml, sev: 'high' });
                } else if (MEDIUM_RISK_FNS.has(fn)) {
                  formulaHits.push({ sheet: name, addr: XLSX.utils.encode_cell({ r, c }), fn, formula: fml, sev: 'medium' });
                }
              }
              const urls = extractUrls(fml, 8);
              for (const u of urls) urlHits.push({ sheet: name, addr: XLSX.utils.encode_cell({ r, c }), url: u });
            }
          }
        }
      } catch (_) { }

      try {
        const names = (wb.Workbook && wb.Workbook.Names) || [];
        for (const n of names) {
          if (!n || !n.Name) continue;
          const nm = String(n.Name);
          const ref = String(n.Ref || '');
          if (/^Auto_Open$|^Auto_Close$|^Workbook_Open$|^Auto_Activate$|^Auto_Deactivate$/i.test(nm)) {
            pushIOC(f, {
              type: IOC.PATTERN,
              value: `Defined Name "${nm}" → ${ref || '(empty)'}`,
              severity: 'high',
              note: 'XLM/Excel-4.0 auto-exec name',
              bucket: 'externalRefs',
            });
            escalateRisk(f, 'high');
          }
          if (ref && /^\s*[\[\\]/.test(ref)) {
            pushIOC(f, {
              type: IOC.PATTERN,
              value: `Defined Name "${nm}" references external: ${ref}`,
              severity: 'medium',
              note: 'external-workbook or UNC-path link in defined name',
              bucket: 'externalRefs',
            });
            if (f.risk === 'low') escalateRisk(f, 'medium');
          }
          for (const u of extractUrls(ref, 4)) {
            pushIOC(f, { type: IOC.URL, value: u, severity: 'medium', note: `defined name "${nm}"`, bucket: 'externalRefs' });
          }
        }
      } catch (_) { }

      const FORMULA_CAP = 100;
      const shownFormulas = formulaHits.slice(0, FORMULA_CAP);
      for (const h of shownFormulas) {
        pushIOC(f, {
          type: IOC.PATTERN,
          value: `${h.fn}() in ${h.sheet}!${h.addr}`,
          severity: h.sev,
          highlightText: h.formula.length > 200 ? h.formula.slice(0, 200) + '…' : h.formula,
          note: h.sev === 'high' ? 'high-risk spreadsheet function' : 'network/hyperlink formula',
          bucket: 'externalRefs',
        });
        if (h.sev === 'high') escalateRisk(f, 'high');
        else if (h.sev === 'medium' && f.risk === 'low') escalateRisk(f, 'medium');
      }
      if (formulaHits.length > FORMULA_CAP) {
        pushIOC(f, {
          type: IOC.INFO,
          value: `+${formulaHits.length - FORMULA_CAP} more risky formulas truncated`,
          severity: 'info',
          bucket: 'externalRefs',
        });
      }
      const URL_CAP = 200;
      const seenUrl = new Set();
      let urlCount = 0;
      for (const u of urlHits) {
        if (seenUrl.has(u.url)) continue;
        seenUrl.add(u.url);
        if (++urlCount > URL_CAP) break;
        pushIOC(f, {
          type: IOC.URL,
          value: u.url,
          severity: 'medium',
          note: `formula in ${u.sheet}!${u.addr}`,
          bucket: 'externalRefs',
        });
        if (f.risk === 'low') escalateRisk(f, 'medium');
      }
    } catch (e) {
      f.metadata.parseError = e.message || 'Unknown parse error';
      wbError = e;
    }
    // Embedded OLE objects: MBD* storages (.xls) or xl/embeddings/ (OOXML).
    this._ole = [];
    const head = new Uint8Array(buffer, 0, Math.min(4, buffer.byteLength));
    const isCfb = head.join() === '208,207,17,224';
    let cfb = null;
    try {
      if (isCfb) {
        cfb = new OleCfbParser(buffer).parse();
        this._ole = OleObjects.fromCfb(cfb);
      } else if (head[0] === 0x50 && head[1] === 0x4B) this._ole = await OleObjects.fromZip(await JSZip.loadAsync(buffer));
    } catch (e) {
      this._ole = [];
      // A compound file that will not open: the VBA project, if any, is
      // carved from its bytes.
      if (isCfb && !cfb) { OleCfbParser.noteDamage(f, buffer, e); wbError = null; }
    }
    if (cfb) OleCfbParser.noteDamage(f, buffer, null, cfb);
    if (wbError) {
      // SheetJS could not read the workbook (encrypted, a BIFF version it
      // does not know, damage): its sheets, formulas and names were not
      // analysed. A .xls keeps its VBA project in a storage of its own,
      // in the clear even when the workbook is encrypted: read it there.
      const vbaDir = cfb && [...cfb.streams.keys()].some(k => /(^|\/)vba\/dir$/.test(k));
      if (vbaDir && !f.modules.length) {
        f.hasMacros = true; escalateRisk(f, 'medium');
        analyzeVba(f, cfb);
      }
      // A package keeps it as a part (xl/vbaProject.bin), which reads
      // whether or not the workbook does.
      if (isPackage && !f.modules.length) {
        let vba = null;
        try {
          const part = (await JSZip.loadAsync(buffer)).file('xl/vbaProject.bin');
          if (part) vba = await part.async('uint8array');
        } catch (e) {
          analysisIncomplete(f, 'the VBA project could not be read', (e && e.message) || String(e), 'medium');
        }
        if (vba) {
          f.hasMacros = true; escalateRisk(f, 'medium');
          f.macroSize = vba.length; f.rawBin = vba;
          analyzeVba(f, vba);
        }
      }
      const msg = wbError.message || 'unknown error';
      if (/password|encrypt/i.test(msg)) analysisIncomplete(f, 'the workbook is encrypted (saved with a password), so its sheets and formulas were not analysed', '', 'medium');
      else analysisIncomplete(f, 'the workbook could not be read', msg, 'medium');
    }
    const olePieces = OleObjects.apply(f, this._ole);
    // YARA input: file bytes + decompressed XML parts (OOXML / ODS) +
    // macro source + embedded object data.
    const aug = await ContainerYara.forZipBuffer(buffer, f.modules.map(m => m.source).concat(olePieces), f);
    if (aug) f.augmentedBuffer = aug;
    return f;
  }

  _err(wrap, title, msg) {
    const b = document.createElement('div'); b.className = 'error-box';
    const h = document.createElement('h3'); h.textContent = title; b.appendChild(h);
    const p = document.createElement('p'); p.textContent = msg; b.appendChild(p);
    wrap.appendChild(b); return wrap;
  }
}
