'use strict';
// ════════════════════════════════════════════════════════════════════════════
// sqlite-renderer.js — SQLite binary parser + browser history viewer
// Pure JS — reads SQLite file format (header, B-tree pages, cell data)
// with auto-detection for Chrome/Edge/Firefox history databases.
// ════════════════════════════════════════════════════════════════════════════

class SqliteRenderer {

  // ── Public API ───────────────────────────────────────────────────────────
  render(buffer, fileName) {
    const bytes = new Uint8Array(buffer);
    const db = this._parseDb(bytes);
    return this._buildView(db, fileName);
  }

  analyzeForSecurity(buffer, fileName) {
    const bytes = new Uint8Array(buffer);
    const f = { risk: 'low', hasMacros: false, macroSize: 0, macroHash: '', autoExec: [], modules: [], externalRefs: [], metadata: {} };
    try {
      const db = this._parseDb(bytes);
      f.metadata.sqliteVersion = db.version;
      f.metadata.pageSize = db.pageSize;
      f.metadata.pageCount = db.pageCount;
      f.metadata.tables = db.tables.map(t => t.name).join(', ');
      if (db.browserType) f.metadata.browserType = db.browserType;

      // Extract URLs as IOCs from browser history.
      // Emit each distinct URL through `pushIOC` so it lands in the IOC
      // table (and picks up a sibling IOC.DOMAIN via tldts when loaded).
      // Cap at 200 to keep pathological histories from flooding the pane.
      if (db.historyRows && db.historyRows.length) {
        const urlIdx = db.historyColumns ? db.historyColumns.findIndex(c => /^url$/i.test(c)) : -1;
        if (urlIdx >= 0) {
          const seen = new Set();
          const URL_CAP = 500;
          let emitted = 0;
          for (const row of db.historyRows) {
            const url = row[urlIdx];
            if (!url || typeof url !== 'string' || url.length <= 6) continue;
            if (seen.has(url)) continue;
            seen.add(url);
            if (emitted < URL_CAP && /^https?:\/\//i.test(url)) {
              pushIOC(f, {
                type: IOC.URL,
                value: url,
                severity: 'info',
                note: db.browserType ? `${db.browserType} history` : 'browser history',
                bucket: 'externalRefs',
              });
              emitted++;
            }
          }
          f.metadata.urlCount = seen.size;
          if (seen.size > URL_CAP) {
            pushIOC(f, {
              type: IOC.INFO,
              url: `URL extraction truncated at ${URL_CAP} — history contains ${seen.size} distinct URLs`,
              severity: 'info',
            bucket: 'externalRefs' });
          }
        }
      }
    } catch (e) {
      pushIOC(f, { type: IOC.INFO, url: 'SQLite parse warning: ' + e.message, severity: 'info' , bucket: 'externalRefs' });
    }
    return f;
  }

  // ── SQLite binary parsing ───────────────────────────────────────────────

  // `db.cuts` lists the tables read only in part (`_readBTreeTable`);
  // `db.lost` what of the file the reader did not read as rows and does
  // not know to be something else (`_lostOf`).
  _parseDb(bytes) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

    // Validate header: "SQLite format 3\000"
    const magic = String.fromCharCode(...bytes.subarray(0, 16));
    if (!magic.startsWith('SQLite format 3')) throw new Error('Not a valid SQLite database');

    this._cuts = [];
    this._lost = { pages: 0, cells: 0, bytes: 0, order: 0, overlap: 0, tables: [], seen: new Set() };
    this._owner = new Map();
    this._roots = null;
    const pageSize = this._getPageSize(dv);
    const pageCount = dv.getUint32(28, false); // big-endian
    const textEncoding = dv.getUint32(56, false); // 1=UTF-8, 2=UTF-16le, 3=UTF-16be
    const version = dv.getUint32(96, false);
    const versionStr = `${(version >> 16) & 0xFFFF}.${(version >> 8) & 0xFF}.${version & 0xFF}`;

    const db = {
      pageSize, pageCount, textEncoding, version: versionStr,
      tables: [], browserType: null,
      historyRows: null, historyColumns: null,
      historyEventRows: null, historyEventColumns: null,
      allTableData: {},
      cuts: this._cuts,
      lost: this._lost,
    };

    // Parse schema from page 1 (sqlite_master table)
    db.tables = this._readSchema(bytes, dv, pageSize);

    // Detect browser type
    db.browserType = this._detectBrowser(db.tables);

    // Read history data based on browser type
    if (db.browserType === 'chrome' || db.browserType === 'edge') {
      this._readChromeHistory(bytes, dv, pageSize, db);
      this._buildChromeEvents(bytes, dv, pageSize, db);
    } else if (db.browserType === 'firefox') {
      this._readFirefoxHistory(bytes, dv, pageSize, db);
      this._buildFirefoxEvents(bytes, dv, pageSize, db);
    } else {
      // Generic: read first few tables
      this._readGenericTables(bytes, dv, pageSize, db);
    }

    this._lostOf(bytes, dv, pageSize, db);
    return db;
  }

  // ── What the reader read, against what the file declares ──────────────
  //
  // At the end of `_parseDb`, from what its walks already met (no second
  // read): the header's page count (offset 28, which SQLite keeps true
  // when the number at 92 equals the change counter at 24) against the
  // pages the file's length holds, and a last page the file ends inside;
  // and, counted as the walks went (`this._lost`), a page a table's tree
  // points at that is not in the file, is no page of a table's tree, is
  // pointed at twice, is another table's or another tree's root (the
  // schema's root pages, `this._roots`); a cell that does not read as a
  // row, or whose pointer is outside its page's cell area; the bytes of a
  // page's records its cell list does not reach, and records that overlap
  // one another or run past the page (`overlap`) (`_pageAccount`); and
  // the keys (rowids) out of order in a table's tree (`order`), where
  // rows may be missing or repeated. These are what SQLite's own
  // integrity check reports of the pages a walk reads ("Rowid … out of
  // order", "2nd reference to page", "Offset … out of range", "Multiple
  // uses for byte"); a page no tree reaches ("Page … never used"), an
  // index and an overflow chain are not looked at. `db.lost` is then
  //   { pages, cells, bytes, order, overlap, tables, declared, present, partial }
  // (`tables`: the first few tables whose tree lost a page or a cell).
  _lostOf(bytes, dv, pageSize, db) {
    const lost = this._lost;
    // A page size SQLite would not open (a power of two, 512 to 65536):
    // the pages are not where the reader looks.
    if (!(pageSize >= 512 && pageSize <= 65536 && (pageSize & (pageSize - 1)) === 0)) lost.badPageSize = pageSize;
    lost.present = pageSize > 0 ? Math.floor(bytes.length / pageSize) : 0;
    lost.partial = pageSize > 0 ? bytes.length % pageSize : 0;
    lost.declared = 0;
    if (bytes.length >= 100 && dv.getUint32(92, false) === dv.getUint32(24, false)) {
      const n = dv.getUint32(28, false);
      if (n > lost.present) lost.declared = n;
    }
    db.lost = lost;
  }

  // Bytes of a page's records its walk did not reach (`_pageAccount`).
  _lossBytes(table, n, pageNum) {
    const lost = this._lost;
    if (!lost || lost.seen.has('bytes' + pageNum)) return;
    lost.seen.add('bytes' + pageNum);
    lost.bytes += n;
    if (table && lost.tables.length < 8 && lost.tables.indexOf(table) < 0) lost.tables.push(table);
  }

  // One more page or cell a table's walk could not read, by where it is
  // (`key`: a table read twice counts it once).
  _loss(table, what, key) {
    const lost = this._lost;
    if (!lost || lost.seen.has(what + key)) return;
    if (lost.seen.size < 100000) lost.seen.add(what + key);
    lost[what]++;
    if (table && lost.tables.length < 8 && lost.tables.indexOf(table) < 0) lost.tables.push(table);
  }

  // Which browser's history `bytes` is ('chrome', 'firefox') or null: the
  // answer `_parseDb(bytes).browserType` gives, from the schema alone (no
  // table is read, so a large history costs a page or so). Throws on a
  // header that is not SQLite's, as `_parseDb` does. What the schema's
  // walk could not read is left on `this.schemaLost` (as `db.lost`), so
  // that a database whose schema is damaged is not taken for one that is
  // no history.
  _browserOf(bytes) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const magic = String.fromCharCode(...bytes.subarray(0, 16));
    if (!magic.startsWith('SQLite format 3')) throw new Error('Not a valid SQLite database');
    this._lost = { pages: 0, cells: 0, bytes: 0, order: 0, overlap: 0, tables: [], seen: new Set() };
    this._owner = new Map();
    this._roots = null;
    const pageSize = this._getPageSize(dv);
    const tables = this._readSchema(bytes, dv, pageSize);
    const db = {};
    this._lostOf(bytes, dv, pageSize, db);
    this.schemaLost = db.lost;
    return this._detectBrowser(tables);
  }

  _getPageSize(dv) {
    const raw = dv.getUint16(16, false); // big-endian
    // Page size 1 means 65536 (SQLite quirk)
    return raw === 1 ? 65536 : raw;
  }

  // ── Schema parsing ──────────────────────────────────────────────────────

  _readSchema(bytes, dv, pageSize) {
    // Page 1 contains the sqlite_master table as a B-tree
    // The first 100 bytes are the file header, then the B-tree page header starts at offset 100
    const rows = this._readBTreeTable(bytes, dv, 1, pageSize, 100, 'sqlite_master');
    const tables = [];
    const pages = Math.max(pageSize > 0 ? Math.floor(bytes.length / pageSize) : 0, bytes.length >= 32 ? dv.getUint32(28, false) : 0);
    for (let ri = 0; ri < rows.length; ri++) {
      const row = rows[ri];
      // sqlite_master columns: type, name, tbl_name, rootpage, sql. A row
      // SQLite would refuse as a malformed schema is counted, not used.
      if (!this._schemaRowSound(row, pages)) { this._loss('sqlite_master', 'cells', 'm' + ri); continue; }
      {
        const type = String(row[0] || '');
        const name = String(row[1] || '');
        const tblName = String(row[2] || '');
        const rootPage = typeof row[3] === 'number' ? row[3] : parseInt(row[3], 10) || 0;
        const sql = String(row[4] || '');
        tables.push({ type, name, tblName, rootPage, sql });
      }
    }
    // The root pages the schema lists: a tree that reaches one of them
    // as a child is not sound (`_walkBTree`). The schema's own tree is
    // held to them here, having been walked before they were known.
    this._roots = new Map([[1, 'sqlite_master']]);
    for (const t of tables) if (t.rootPage >= 1 && !this._roots.has(t.rootPage)) this._roots.set(t.rootPage, t.name);
    if (this._owner) {
      for (const [pg, o] of this._owner) if (o === 'sqlite_master' && pg !== 1 && this._roots.has(pg)) this._loss('sqlite_master', 'pages', 'root' + pg);
    }
    return tables;
  }

  // A row of sqlite_master as SQLite writes one: five columns; a type of
  // table, index, view or trigger; a name; a root page that is a whole
  // number no larger than the file's page count; and the SQL that made it
  // (CREATE …), or none for an index SQLite made itself.
  _schemaRowSound(row, pages) {
    if (!Array.isArray(row) || row.length !== 5) return false;
    const [type, name, tbl, root, sql] = row;
    if (type !== 'table' && type !== 'index' && type !== 'view' && type !== 'trigger') return false;
    if (typeof name !== 'string' || !name || typeof tbl !== 'string') return false;
    if (typeof root !== 'number' || !Number.isInteger(root) || root < 0 || (pages > 0 && root > pages)) return false;
    if (sql === null) return type === 'index' && name.startsWith('sqlite_autoindex_');
    return typeof sql === 'string' && /^\s*create\s/i.test(sql);
  }

  // ── B-tree table reader ─────────────────────────────────────────────────

  // The rows of one table, at most 50,000. A table that holds more is
  // listed on `this._cuts` as `{ table, kept, more }`, so that what reads
  // the rows can say so: `more` is the number of cells on the leaf pages
  // past the cap, from each page's header (no cell is read). Its walk
  // goes on to the table's last page for the count, each page at most
  // once, as the rows' walk does.
  _readBTreeTable(bytes, dv, pageNum, pageSize, headerOffset, table) {
    const rows = [];
    const visited = new Set();
    const tally = { more: 0, table: String(table || ''), root: true };
    this._walkBTree(bytes, dv, pageNum, pageSize, headerOffset || 0, rows, visited, 50000, tally);
    if (tally.more > 0 && Array.isArray(this._cuts)) {
      this._cuts.push({ table: String(table || ''), kept: rows.length, more: tally.more });
    }
    return rows;
  }

  _walkBTree(bytes, dv, pageNum, pageSize, headerOffset, rows, visited, maxRows, tally) {
    if (rows.length >= maxRows && !tally) return;
    // A page its tree points at twice, or one another table's tree holds:
    // the tree is not sound, and what the pointer should have led to is
    // not read.
    if (visited.has(pageNum)) { if (tally) this._loss(tally.table, 'pages', 'twice' + pageNum); return; }
    visited.add(pageNum);
    // Another tree's root, which the schema lists, reached as a child.
    if (tally && !tally.root && this._roots && this._roots.has(pageNum)) { this._loss(tally.table, 'pages', 'root' + pageNum); return; }
    if (tally && this._owner) {
      const o = this._owner.get(pageNum);
      if (o === undefined) this._owner.set(pageNum, tally.table);
      else if (o !== tally.table) { this._loss(tally.table, 'pages', 'owned' + pageNum); return; }
    }
    // The root of a table's tree, or a page an interior page points at.
    const root = !!(tally && tally.root);
    if (tally) tally.root = false;
    const table = tally ? tally.table : '';

    const pageOff = (pageNum - 1) * pageSize;
    if (!(pageNum >= 1) || pageOff + pageSize > bytes.length) { this._loss(table, 'pages', pageNum); return; }

    const hdrOff = pageOff + headerOffset;
    if (hdrOff + 8 > bytes.length) { this._loss(table, 'pages', pageNum); return; }

    const pageType = bytes[hdrOff];
    // An index tree's page (2, 10) is the root of a WITHOUT ROWID table:
    // no rows of this reader's, and known to be so. Any other type is a
    // page the tree points at that is none of its own.
    if (pageType !== 13 && pageType !== 5 && !(root && (pageType === 2 || pageType === 10))) this._loss(table, 'pages', pageNum);

    if (pageType === 13) {
      // Leaf table B-tree page. Past the cap its cells are counted, not
      // read (a cell takes four bytes at least: so many per page at most).
      const left = this._readLeafTablePage(bytes, dv, pageOff, headerOffset, pageSize, rows, maxRows, table, tally);
      if (tally && left > 0) tally.more += Math.min(left, Math.floor(pageSize / 4));
      else this._pageAccount(bytes, dv, pageOff, hdrOff, pageSize, 13, table, pageNum);
    } else if (pageType === 5) {
      // Interior table B-tree page
      const cellCount = dv.getUint16(hdrOff + 3, false);
      const rightChild = dv.getUint32(hdrOff + 8, false);

      // Read cell pointers: each cell is a child page and the largest key
      // (rowid) under it.
      const cellPtrOff = hdrOff + 12;
      const area = this._cellArea(bytes, dv, pageOff, hdrOff, pageSize);
      const children = [];
      for (let i = 0; i < cellCount; i++) {
        if (cellPtrOff + i * 2 + 1 >= bytes.length) { this._loss(table, 'pages', 'c' + (cellPtrOff + i * 2)); continue; }
        const cellOff = dv.getUint16(cellPtrOff + i * 2, false);
        const absOff = pageOff + cellOff;
        if (area && (cellOff < area.start || cellOff > area.end)) { this._loss(table, 'pages', 'c' + absOff); continue; }
        if (absOff + 4 < bytes.length) {
          const childPage = dv.getUint32(absOff, false);
          children.push([childPage, this._keyAt(bytes, { pos: absOff + 4 })]);
        } else {
          this._loss(table, 'pages', 'c' + absOff);
        }
      }

      this._pageAccount(bytes, dv, pageOff, hdrOff, pageSize, 5, table, pageNum);

      // Recurse into children. The keys under a child are no larger than
      // its cell's key, and those after it larger (`tally.last`).
      for (const [child, key] of children) {
        if (rows.length >= maxRows && !tally) break;
        this._walkBTree(bytes, dv, child, pageSize, 0, rows, visited, maxRows, tally);
        if (tally) this._keyOrder(tally, key, 'k' + pageNum + '.' + child, true);
      }
      // Right-most child (an interior page always has one: 0 is none)
      if (!rightChild) this._loss(table, 'pages', 'r' + pageNum);
      if (rightChild && (rows.length < maxRows || tally)) {
        this._walkBTree(bytes, dv, rightChild, pageSize, 0, rows, visited, maxRows, tally);
      }
    }
    // Other page types (index pages 2, 10) — skip
  }

  // Where a page's cell pointers may point, as SQLite's integrity check
  // has it: from its cell content start (header + 5) to 4 bytes before
  // its usable end. Null when the page's header does not give one.
  _cellArea(bytes, dv, pageOff, hdrOff, pageSize) {
    const usable = pageSize - (bytes.length > 20 ? bytes[20] : 0);
    if (usable < 480 || hdrOff + 7 > bytes.length) return null;
    const start = dv.getUint16(hdrOff + 5, false) || 65536;
    return { start, end: usable - 4 };
  }

  // A cell's key (its rowid) at `ctx.pos`, exact: a Number below 2^49, a
  // BigInt above, signed as SQLite stores it (a 9-byte varint past 2^63
  // is negative). The two compare with < and > as they should.
  _keyAt(bytes, ctx) {
    const at = ctx.pos;
    const v = this._readVarint(bytes, ctx);
    if (ctx.pos - at <= 7) return v;
    let b = 0n;
    for (let i = at; i < ctx.pos; i++) b = i - at < 8 ? (b << 7n) | BigInt(bytes[i] & 0x7f) : (b << 8n) | BigInt(bytes[i]);
    return b >= (1n << 63n) ? b - (1n << 64n) : b;
  }

  // The walk meets a table's keys in order: each leaf's key above the one
  // before it, and an interior cell's key no smaller than the keys under
  // its child (`bound`). One that is not is counted on `this._lost`.
  _keyOrder(tally, key, where, bound) {
    if (tally.last !== undefined && (bound ? tally.last > key : key <= tally.last)) {
      this._loss(tally.table, 'order', where);
      if (!bound) return;
    }
    if (tally.last === undefined || key > tally.last) tally.last = key;
  }

  // A page's cell content area against what its header points at: the
  // cells its pointers give, its free blocks and its fragmented bytes fill
  // the area from the content start (header + 5) to the page's usable end
  // exactly, in a page SQLite wrote (its integrity check holds it so). Less
  // means cells the pointers do not reach, as when a cell count is lower
  // than the cells there: those bytes are counted on `this._lost`. Reads
  // only the headers of the page's cells (their varints), which the walk
  // has just read.
  _pageAccount(bytes, dv, pageOff, hdrOff, pageSize, type, table, pageNum) {
    if (!this._lost) return;
    const usable = pageSize - (bytes.length > 20 ? bytes[20] : 0);
    if (usable < 480 || pageOff + usable > bytes.length) return;
    const cellCount = dv.getUint16(hdrOff + 3, false);
    const start = dv.getUint16(hdrOff + 5, false) || 65536;
    if (start > usable) return;
    const ptrs = hdrOff + (type === 5 ? 12 : 8);
    let used = bytes[hdrOff + 7];
    // Where each cell and free block lies: two that overlap, or one past
    // the usable end, are what SQLite's check calls "Multiple uses for
    // byte" and "Extends off end of page": a cell there is misread.
    const ext = [];
    // Free blocks: a chain of (next, size) in ascending order.
    let fb = dv.getUint16(hdrOff + 1, false);
    for (let k = 0; fb && k < usable / 4; k++) {
      if (fb < start || fb + 4 > usable) break;
      used += dv.getUint16(pageOff + fb + 2, false);
      ext.push(fb, fb + dv.getUint16(pageOff + fb + 2, false));
      const next = dv.getUint16(pageOff + fb, false);
      if (next && next <= fb) break;
      fb = next;
    }
    const maxLocal = usable - 35;
    const minLocal = Math.floor((usable - 12) * 32 / 255) - 23;
    for (let i = 0; i < cellCount && ptrs + 2 * i + 2 <= pageOff + usable; i++) {
      const c = dv.getUint16(ptrs + 2 * i, false);
      if (c < start || c >= usable) continue;
      const ctx = { pos: pageOff + c };
      if (type === 5) {
        ctx.pos += 4;
        this._readVarint(bytes, ctx);
        used += ctx.pos - (pageOff + c);
        ext.push(c, c + ctx.pos - (pageOff + c));
        continue;
      }
      const p = this._readVarint(bytes, ctx);
      this._readVarint(bytes, ctx);
      let local = p;
      if (p > maxLocal) {
        const k = minLocal + ((p - minLocal) % (usable - 4));
        local = (k <= maxLocal ? k : minLocal) + 4;
      }
      used += ctx.pos - (pageOff + c) + local;
      ext.push(c, c + Math.max(4, ctx.pos - (pageOff + c) + local));
    }
    const area = usable - start;
    if (used < area) this._lossBytes(table, area - used, pageNum);
    // Sorted by start, each must begin at or past the end of those before.
    const order = [];
    for (let i = 0; i < ext.length; i += 2) order.push(i);
    order.sort((x, y) => ext[x] - ext[y]);
    let end = start;
    for (const i of order) {
      if (ext[i] < end || ext[i + 1] > usable) this._loss(table, 'overlap', 'o' + pageNum + '.' + ext[i]);
      if (ext[i + 1] > end) end = ext[i + 1];
    }
  }

  // Reads the page's cells into `rows` until it holds `maxRows`. Returns
  // the number of cells left unread because of that cap.
  // A cell that does not read as a row is counted on `this._lost`.
  // A cell whose pointer is outside the page's cell area is counted so,
  // and not read; the keys of those read are held in order (`_keyOrder`).
  _readLeafTablePage(bytes, dv, pageOff, headerOffset, pageSize, rows, maxRows, table, tally) {
    const hdrOff = pageOff + headerOffset;
    const cellCount = dv.getUint16(hdrOff + 3, false);
    const cellPtrOff = hdrOff + 8;
    const area = this._cellArea(bytes, dv, pageOff, hdrOff, pageSize);

    for (let i = 0; i < cellCount; i++) {
      if (rows.length >= maxRows) return cellCount - i;
      if (cellPtrOff + i * 2 + 1 >= bytes.length) {
        for (let k = i; k < cellCount; k++) this._loss(table, 'cells', cellPtrOff + k * 2);
        break;
      }
      const cellOff = dv.getUint16(cellPtrOff + i * 2, false);
      const absOff = pageOff + cellOff;
      if (absOff >= bytes.length || (area && (cellOff < area.start || cellOff > area.end))) { this._loss(table, 'cells', absOff); continue; }

      try {
        const row = this._readLeafCell(bytes, absOff, pageOff + pageSize);
        if (row) rows.push(row);
        else this._loss(table, 'cells', absOff);
        if (tally) {
          const ctx = { pos: absOff };
          this._readVarint(bytes, ctx);
          this._keyOrder(tally, this._keyAt(bytes, ctx), absOff, false);
        }
      } catch (_) { this._loss(table, 'cells', absOff); /* a malformed cell: counted */ }
    }
    return 0;
  }

  _readLeafCell(bytes, off, pageEnd) {
    const ctx = { pos: off };
    const payloadLen = this._readVarint(bytes, ctx);
    const rowId = this._readVarint(bytes, ctx);

    // Payload starts here
    const payloadStart = ctx.pos;
    const usablePayload = Math.min(payloadLen, pageEnd - payloadStart, 65536);
    if (usablePayload < 2) return null;

    // Record header
    const headerStart = ctx.pos;
    const headerSize = this._readVarint(bytes, ctx);
    if (headerSize < 1 || headerSize > usablePayload) return null;
    const headerEnd = headerStart + headerSize;

    // Read serial types
    const types = [];
    while (ctx.pos < headerEnd && ctx.pos < bytes.length) {
      types.push(this._readVarint(bytes, ctx));
    }
    ctx.pos = headerEnd; // ensure we start at data

    // Read values
    const values = [];
    for (const st of types) {
      if (ctx.pos >= bytes.length) { values.push(null); continue; }
      values.push(this._readValue(bytes, ctx, st));
    }

    // SQLite stores NULL in the payload for INTEGER PRIMARY KEY columns;
    // the real value lives in the B-tree rowId.  Patch the leading NULL
    // so callers see the actual primary key without tracking rowIds
    // separately.  (sqlite_master's first column is always a non-null
    // TEXT value, so this never fires for the schema table.)
    if (values.length > 0 && values[0] === null) {
      values[0] = rowId;
    }

    return values;
  }

  // ── Varint reader ───────────────────────────────────────────────────────

  _readVarint(bytes, ctx) {
    // Use multiplication instead of bitwise shift to avoid 32-bit overflow.
    // JavaScript's << operates on signed 32-bit ints, which corrupts values
    // above 2^31 (common for SQLite rowids in large databases).
    let result = 0;
    for (let i = 0; i < 9; i++) {
      if (ctx.pos >= bytes.length) return result;
      const b = bytes[ctx.pos++];
      if (i < 8) {
        result = result * 128 + (b & 0x7F);
        if ((b & 0x80) === 0) return result;
      } else {
        result = result * 256 + b;
        return result;
      }
    }
    return result;
  }

  // ── Value reader by serial type ─────────────────────────────────────────

  _readValue(bytes, ctx, serialType) {
    if (serialType === 0) return null; // NULL
    if (serialType === 1) { // 8-bit int
      if (ctx.pos + 1 > bytes.length) return null;
      const v = (bytes[ctx.pos] << 24) >> 24; ctx.pos += 1;
      return v;
    }
    if (serialType === 2) { // 16-bit int (big-endian)
      if (ctx.pos + 2 > bytes.length) return null;
      const v = (bytes[ctx.pos] << 8) | bytes[ctx.pos + 1];
      ctx.pos += 2;
      return (v << 16) >> 16; // sign extend
    }
    if (serialType === 3) { // 24-bit int
      if (ctx.pos + 3 > bytes.length) return null;
      const v = (bytes[ctx.pos] << 16) | (bytes[ctx.pos + 1] << 8) | bytes[ctx.pos + 2];
      ctx.pos += 3;
      return (v << 8) >> 8; // sign extend
    }
    if (serialType === 4) { // 32-bit int
      if (ctx.pos + 4 > bytes.length) return null;
      const v = (bytes[ctx.pos] << 24) | (bytes[ctx.pos + 1] << 16) | (bytes[ctx.pos + 2] << 8) | bytes[ctx.pos + 3];
      ctx.pos += 4;
      return v;
    }
    if (serialType === 5) { // 48-bit int
      if (ctx.pos + 6 > bytes.length) return null;
      const hi = (bytes[ctx.pos] << 8) | bytes[ctx.pos + 1];
      const lo = (bytes[ctx.pos + 2] << 24) | (bytes[ctx.pos + 3] << 16) | (bytes[ctx.pos + 4] << 8) | bytes[ctx.pos + 5];
      ctx.pos += 6;
      return ((hi << 16) >> 16) * 0x100000000 + (lo >>> 0); // sign extend hi
    }
    if (serialType === 6) { // 64-bit int
      if (ctx.pos + 8 > bytes.length) return null;
      const hi = (bytes[ctx.pos] << 24) | (bytes[ctx.pos + 1] << 16) | (bytes[ctx.pos + 2] << 8) | bytes[ctx.pos + 3];
      const lo = (bytes[ctx.pos + 4] << 24) | (bytes[ctx.pos + 5] << 16) | (bytes[ctx.pos + 6] << 8) | bytes[ctx.pos + 7];
      ctx.pos += 8;
      return hi * 0x100000000 + (lo >>> 0);
    }
    if (serialType === 7) { // IEEE 754 float
      if (ctx.pos + 8 > bytes.length) return null;
      const dv = new DataView(bytes.buffer, bytes.byteOffset + ctx.pos, 8);
      const v = dv.getFloat64(0, false); // big-endian
      ctx.pos += 8;
      return v;
    }
    if (serialType === 8) return 0; // Integer 0
    if (serialType === 9) return 1; // Integer 1
    if (serialType >= 12 && serialType % 2 === 0) {
      // BLOB: length = (serialType - 12) / 2
      const len = (serialType - 12) / 2;
      if (ctx.pos + len > bytes.length) { ctx.pos += len; return null; }
      const blob = bytes.subarray(ctx.pos, ctx.pos + len);
      ctx.pos += len;
      if (len > 100) return `[BLOB ${len} bytes]`;
      return Array.from(blob).map(b => b.toString(16).padStart(2, '0')).join(' ');
    }
    if (serialType >= 13 && serialType % 2 === 1) {
      // TEXT: length = (serialType - 13) / 2
      const len = (serialType - 13) / 2;
      if (ctx.pos + len > bytes.length) { ctx.pos += len; return ''; }
      // Reuse a single lazy-initialised decoder — `_readValue` runs once
      // per cell, so instantiating `new TextDecoder(...)` here fires
      // thousands of times on a 20 k-row history DB (each row has
      // `url` + `title` + `term` + `target_path` as TEXT serial types).
      // `TextDecoder.decode()` with the default `stream: false` is
      // stateless and safe to reuse across concurrent calls within the
      // same sync `_parseDb` pass. The handle is kept on the instance,
      // not class-static, so two concurrent parses (e.g. a reentrant
      // analyse of an inner sqlite from an outer archive) don't trample
      // each other's options; construction is amortised across the
      // whole parse.
      if (!this._utf8Decoder) {
        this._utf8Decoder = new TextDecoder('utf-8', { fatal: false });
      }
      const text = this._utf8Decoder.decode(bytes.subarray(ctx.pos, ctx.pos + len));
      ctx.pos += len;
      return text;
    }
    return null;
  }

  // ── Browser detection ───────────────────────────────────────────────────

  _detectBrowser(tables) {
    const names = new Set(tables.filter(t => t.type === 'table').map(t => t.name));
    // Chrome / Edge: urls, visits, downloads, keyword_search_terms
    if (names.has('urls') && names.has('visits')) {
      return 'chrome'; // Edge uses the same schema
    }
    // Firefox: moz_places, moz_historyvisits, moz_bookmarks
    if (names.has('moz_places') && names.has('moz_historyvisits')) {
      return 'firefox';
    }
    return null;
  }

  // ── Chrome/Edge history reading ─────────────────────────────────────────

  _readChromeHistory(bytes, dv, pageSize, db) {
    const urlsTable = db.tables.find(t => t.name === 'urls' && t.type === 'table');
    if (!urlsTable || !urlsTable.rootPage) return;

    // Parse column names from CREATE TABLE sql
    const columns = this._parseColumns(urlsTable.sql);
    const rows = this._readBTreeTable(bytes, dv, urlsTable.rootPage, pageSize, 0, 'urls');

    // Chrome urls table: id, url, title, visit_count, typed_count, last_visit_time, hidden
    // Map to display columns
    const colNames = columns.length ? columns : ['id', 'url', 'title', 'visit_count', 'typed_count', 'last_visit_time', 'hidden'];
    const urlIdx = colNames.findIndex(c => c === 'url');
    const titleIdx = colNames.findIndex(c => c === 'title');
    const visitCountIdx = colNames.findIndex(c => c === 'visit_count');
    const lastVisitIdx = colNames.findIndex(c => c === 'last_visit_time');

    // Transform rows for display
    const displayCols = ['URL', 'Domain', 'Title', 'Visit Count', 'Last Visited'];
    const displayRows = [];
    for (const row of rows) {
      const url = urlIdx >= 0 && urlIdx < row.length ? row[urlIdx] : '';
      const title = titleIdx >= 0 && titleIdx < row.length ? row[titleIdx] : '';
      const count = visitCountIdx >= 0 && visitCountIdx < row.length ? row[visitCountIdx] : '';
      const lastVisitRaw = lastVisitIdx >= 0 && lastVisitIdx < row.length ? row[lastVisitIdx] : 0;
      const lastVisit = this._chromeTimestamp(lastVisitRaw);
      const domain = this._extractDomain(url || '');
      displayRows.push([url || '', domain, title || '', count, lastVisit]);
    }

    db.historyColumns = displayCols;
    db.historyRows = displayRows;
  }

  // ── Firefox history reading ─────────────────────────────────────────────

  _readFirefoxHistory(bytes, dv, pageSize, db) {
    const placesTable = db.tables.find(t => t.name === 'moz_places' && t.type === 'table');
    if (!placesTable || !placesTable.rootPage) return;

    const columns = this._parseColumns(placesTable.sql);
    const rows = this._readBTreeTable(bytes, dv, placesTable.rootPage, pageSize, 0, 'moz_places');

    // moz_places: id, url, title, rev_host, visit_count, hidden, typed, frecency, last_visit_date, ...
    const colNames = columns.length ? columns : ['id', 'url', 'title', 'rev_host', 'visit_count', 'hidden', 'typed', 'frecency', 'last_visit_date'];
    const urlIdx = colNames.findIndex(c => c === 'url');
    const titleIdx = colNames.findIndex(c => c === 'title');
    const visitCountIdx = colNames.findIndex(c => c === 'visit_count');
    const lastVisitIdx = colNames.findIndex(c => c === 'last_visit_date');

    const displayCols = ['URL', 'Domain', 'Title', 'Visit Count', 'Last Visited'];
    const displayRows = [];
    for (const row of rows) {
      const url = urlIdx >= 0 && urlIdx < row.length ? row[urlIdx] : '';
      const title = titleIdx >= 0 && titleIdx < row.length ? row[titleIdx] : '';
      const count = visitCountIdx >= 0 && visitCountIdx < row.length ? row[visitCountIdx] : '';
      const lastVisitRaw = lastVisitIdx >= 0 && lastVisitIdx < row.length ? row[lastVisitIdx] : 0;
      const lastVisit = this._firefoxTimestamp(lastVisitRaw);
      const domain = this._extractDomain(url || '');
      displayRows.push([url || '', domain, title || '', count, lastVisit]);
    }

    db.historyColumns = displayCols;
    db.historyRows = displayRows;
  }

  // ── Generic table reading ───────────────────────────────────────────────

  _readGenericTables(bytes, dv, pageSize, db) {
    const realTables = db.tables.filter(t => t.type === 'table' && !t.name.startsWith('sqlite_'));
    for (const tbl of realTables.slice(0, 10)) {
      if (!tbl.rootPage) continue;
      try {
        const columns = this._parseColumns(tbl.sql);
        const rows = this._readBTreeTable(bytes, dv, tbl.rootPage, pageSize, 0, tbl.name);
        db.allTableData[tbl.name] = { columns, rows: rows.slice(0, 5000) };
      } catch (_) { /* skip unreadable tables */ }
    }
  }

  // ── Column name parser from CREATE TABLE SQL ────────────────────────────

  _parseColumns(sql) {
    if (!sql) return [];
    // Match CREATE TABLE ... ( col1 type, col2 type, ... )
    // (From the first `(`: the leftmost match. A body of white space only
    // gives no columns, as no match does.)
    const m = sql.match(/^[^(]*\(\s*(\S(?:[\s\S]*?\S)?)\s*\)\s*$/);
    if (!m) return [];
    const body = m[1];
    const cols = [];
    let depth = 0, current = '';
    for (const ch of body) {
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      else if (ch === ',' && depth === 0) {
        const name = current.trim().split(/\s+/)[0];
        if (name && !name.toUpperCase().startsWith('CONSTRAINT') && !name.toUpperCase().startsWith('PRIMARY') &&
            !name.toUpperCase().startsWith('UNIQUE') && !name.toUpperCase().startsWith('CHECK') &&
            !name.toUpperCase().startsWith('FOREIGN')) {
          cols.push(name);
        }
        current = '';
        continue;
      }
      current += ch;
    }
    if (current.trim()) {
      const name = current.trim().split(/\s+/)[0];
      if (name && !name.toUpperCase().startsWith('CONSTRAINT') && !name.toUpperCase().startsWith('PRIMARY') &&
          !name.toUpperCase().startsWith('UNIQUE') && !name.toUpperCase().startsWith('CHECK') &&
          !name.toUpperCase().startsWith('FOREIGN')) {
        cols.push(name);
      }
    }
    return cols;
  }

  // ── Timestamp converters ────────────────────────────────────────────────

  _chromeTimestamp(raw) {
    // Chrome: microseconds since 1601-01-01 (Windows FILETIME / 10)
    const n = typeof raw === 'number' ? raw : parseFloat(raw);
    if (!n || n <= 0 || isNaN(n)) return '';
    // Convert to Unix ms: subtract 11644473600 seconds (1601→1970), divide by 1000 (µs→ms)
    const ms = n / 1000 - 11644473600000;
    const d = new Date(ms);
    return isNaN(d.getTime()) ? '' : d.toISOString().replace('T', ' ').replace(/\.\d+Z/, ' UTC');
  }

  _firefoxTimestamp(raw) {
    // Firefox: microseconds since Unix epoch
    const n = typeof raw === 'number' ? raw : parseFloat(raw);
    if (!n || n <= 0 || isNaN(n)) return '';
    const d = new Date(n / 1000);
    return isNaN(d.getTime()) ? '' : d.toISOString().replace('T', ' ').replace(/\.\d+Z/, ' UTC');
  }

  // ── Domain extractor (virtual column) ────────────────────────────────────
  //
  // The hostname of a history URL. `URL` is used on purpose: this runs in
  // the Timeline worker as well as on the main thread, and the worker has
  // no tldts.

  _extractDomain(url) {
    if (!url || typeof url !== 'string') return '';
    try { return new URL(url).hostname; } catch (_) { return ''; }
  }

  // ── Transition type decoders ────────────────────────────────────────────

  _chromeTransitionType(raw) {
    // Chrome stores transition as a bitmask; lower 8 bits = core type.
    const core = (typeof raw === 'number' ? raw : parseInt(raw, 10) || 0) & 0xFF;
    switch (core) {
      case 0: return 'link';
      case 1: return 'typed';
      case 2: return 'bookmark';
      case 3: return 'subframe';
      case 4: return 'manual_subframe';
      case 5: return 'generated';
      case 6: return 'auto_toplevel';
      case 7: return 'form_submit';
      case 8: return 'reload';
      case 9: return 'search';
      case 10: return 'search_generated';
      default: return core ? String(core) : '';
    }
  }

  _firefoxTransitionType(raw) {
    const v = typeof raw === 'number' ? raw : parseInt(raw, 10) || 0;
    switch (v) {
      case 1: return 'link';
      case 2: return 'typed';
      case 3: return 'bookmark';
      case 4: return 'embed';
      case 5: return 'redirect_permanent';
      case 6: return 'redirect_temporary';
      case 7: return 'download';
      case 8: return 'framed_link';
      case 9: return 'reload';
      default: return v ? String(v) : '';
    }
  }

  // ── Helper: read a named table into { columns, rows } ──────────────────

  _readNamedTable(bytes, dv, pageSize, db, tableName) {
    const tbl = db.tables.find(t => t.name === tableName && t.type === 'table');
    if (!tbl || !tbl.rootPage) return null;
    try {
      const columns = this._parseColumns(tbl.sql);
      const rows = this._readBTreeTable(bytes, dv, tbl.rootPage, pageSize, 0, tableName);
      return { columns, rows };
    } catch (_) { return null; }
  }

  // ── Chrome per-event builder (visits + downloads + search terms) ────────
  //
  // Reads the `visits`, `downloads`, and `keyword_search_terms` tables,
  // JOINs them against the `urls` table by id, and produces one row per
  // discrete event (visit / search / download) sorted chronologically.
  //
  // Output columns (uniform across Chrome and Firefox so the timeline
  // view does not need to branch):
  //   Timestamp | Type | Title | URL | Domain | Visit Count | Transition |
  //   Search Terms | Target Path | Referrer | MIME Type

  _buildChromeEvents(bytes, dv, pageSize, db) {
    // ── 1. urls table → Map<id, {url, title, visit_count}> ─────────────
    const urlsTbl = this._readNamedTable(bytes, dv, pageSize, db, 'urls');
    if (!urlsTbl) return;
    const uCols = urlsTbl.columns.length
      ? urlsTbl.columns
      : ['id', 'url', 'title', 'visit_count', 'typed_count', 'last_visit_time', 'hidden'];
    const uIdIdx   = uCols.indexOf('id');
    const uUrlIdx  = uCols.indexOf('url');
    const uTitIdx  = uCols.indexOf('title');
    const uVcIdx   = uCols.indexOf('visit_count');

    const urlMap = new Map(); // id → { url, title, visitCount }
    for (const row of urlsTbl.rows) {
      const id = uIdIdx >= 0 ? row[uIdIdx] : null;
      if (id == null) continue;
      urlMap.set(typeof id === 'number' ? id : parseInt(id, 10) || 0, {
        url:   uUrlIdx >= 0 ? (row[uUrlIdx] || '') : '',
        title: uTitIdx >= 0 ? (row[uTitIdx] || '') : '',
        vc:    uVcIdx  >= 0 ? row[uVcIdx] : '',
      });
    }

    // ── 2. keyword_search_terms → Map<url_id, term> ────────────────────
    const searchMap = new Map();
    const kstTbl = this._readNamedTable(bytes, dv, pageSize, db, 'keyword_search_terms');
    if (kstTbl) {
      const kCols = kstTbl.columns.length
        ? kstTbl.columns
        : ['keyword_id', 'url_id', 'term'];
      const kUrlIdIdx = kCols.indexOf('url_id');
      const kTermIdx  = kCols.indexOf('term');
      if (kUrlIdIdx >= 0 && kTermIdx >= 0) {
        for (const row of kstTbl.rows) {
          const uid  = typeof row[kUrlIdIdx] === 'number' ? row[kUrlIdIdx] : parseInt(row[kUrlIdIdx], 10) || 0;
          const term = row[kTermIdx] || '';
          if (uid && term) searchMap.set(uid, term);
        }
      }
    }

    // ── 3. visits table → event rows ───────────────────────────────────
    const visitsTbl = this._readNamedTable(bytes, dv, pageSize, db, 'visits');
    // Build a visit-id → url_id lookup for referrer resolution.
    const visitIdToUrlId = new Map();
    const events = [];

    if (visitsTbl) {
      const vCols = visitsTbl.columns.length
        ? visitsTbl.columns
        : ['id', 'url', 'visit_time', 'from_visit', 'transition', 'segment_id', 'visit_duration', 'incremented_count', 'opener_visit'];
      const vIdIdx   = vCols.indexOf('id');
      const vUidIdx  = vCols.indexOf('url');      // column is actually url_id but named "url" in CREATE TABLE
      const vTimeIdx = vCols.indexOf('visit_time');
      const vFromIdx = vCols.indexOf('from_visit');
      const vTrIdx   = vCols.indexOf('transition');

      // First pass: build visit-id → url_id map for referrer lookups.
      for (const row of visitsTbl.rows) {
        const vid = vIdIdx >= 0 ? (typeof row[vIdIdx] === 'number' ? row[vIdIdx] : parseInt(row[vIdIdx], 10) || 0) : 0;
        const uid = vUidIdx >= 0 ? (typeof row[vUidIdx] === 'number' ? row[vUidIdx] : parseInt(row[vUidIdx], 10) || 0) : 0;
        if (vid) visitIdToUrlId.set(vid, uid);
      }

      // Second pass: emit event rows.
      for (const row of visitsTbl.rows) {
        const uid      = vUidIdx  >= 0 ? (typeof row[vUidIdx]  === 'number' ? row[vUidIdx]  : parseInt(row[vUidIdx],  10) || 0) : 0;
        const timeRaw  = vTimeIdx >= 0 ? row[vTimeIdx] : 0;
        const fromVid  = vFromIdx >= 0 ? (typeof row[vFromIdx] === 'number' ? row[vFromIdx] : parseInt(row[vFromIdx], 10) || 0) : 0;
        const transRaw = vTrIdx   >= 0 ? row[vTrIdx] : 0;

        const uEntry = urlMap.get(uid) || { url: '', title: '', vc: '' };
        const ts     = this._chromeTimestamp(timeRaw);
        const trans  = this._chromeTransitionType(transRaw);
        const term   = searchMap.get(uid) || '';
        const evType = term ? 'search' : 'visit';

        // Resolve referrer: from_visit → url_id → url.
        let referrer = '';
        if (fromVid) {
          const refUid = visitIdToUrlId.get(fromVid);
          if (refUid != null) {
            const refEntry = urlMap.get(refUid);
            if (refEntry) referrer = refEntry.url;
          }
        }

        events.push([
          ts,                          // Timestamp
          evType,                      // Type
          uEntry.title,                // Title
          uEntry.url,                  // URL
          this._extractDomain(uEntry.url), // Domain (virtual)
          uEntry.vc,                   // Visit Count
          trans,                       // Transition
          term,                        // Search Terms
          '',                          // Target Path  (visits have none)
          referrer,                    // Referrer
          '',                          // MIME Type     (visits have none)
        ]);
      }
    }

    // ── 4. downloads table → download event rows ───────────────────────
    const dlTbl = this._readNamedTable(bytes, dv, pageSize, db, 'downloads');
    if (dlTbl) {
      const dCols = dlTbl.columns.length
        ? dlTbl.columns
        : ['id', 'guid', 'current_path', 'target_path', 'start_time', 'received_bytes',
           'total_bytes', 'state', 'danger_type', 'interrupt_reason', 'hash', 'end_time',
           'opened', 'last_access_time', 'transient', 'referrer', 'site_url',
           'tab_url', 'tab_referrer_url', 'http_method', 'by_ext_id', 'by_ext_name',
           'etag', 'last_modified', 'mime_type', 'original_mime_type'];
      const dTargetIdx   = dCols.indexOf('target_path');
      const dCurrentIdx  = dCols.indexOf('current_path');
      const dStartIdx    = dCols.indexOf('start_time');
      const dTabUrlIdx   = dCols.indexOf('tab_url');
      const dRefIdx      = dCols.indexOf('referrer');
      const dMimeIdx     = dCols.indexOf('mime_type');
      const dTotalIdx    = dCols.indexOf('total_bytes');

      for (const row of dlTbl.rows) {
        const target   = dTargetIdx  >= 0 ? (row[dTargetIdx]  || '') : '';
        const current  = dCurrentIdx >= 0 ? (row[dCurrentIdx] || '') : '';
        const timeRaw  = dStartIdx   >= 0 ? row[dStartIdx]          : 0;
        const tabUrl   = dTabUrlIdx  >= 0 ? (row[dTabUrlIdx]  || '') : '';
        const referrer = dRefIdx     >= 0 ? (row[dRefIdx]     || '') : '';
        const mime     = dMimeIdx    >= 0 ? (row[dMimeIdx]    || '') : '';
        const total    = dTotalIdx   >= 0 ? row[dTotalIdx]           : '';

        const ts   = this._chromeTimestamp(timeRaw);
        const path = target || current || '';

        // Derive a display title: file basename from target_path.
        const title = path ? path.replace(/^.*[\\/]/, '') : '';

        events.push([
          ts,                          // Timestamp
          'download',                  // Type
          title,                       // Title (file name)
          tabUrl,                      // URL (the page that triggered the download)
          this._extractDomain(tabUrl), // Domain (virtual)
          total,                       // Visit Count → reused as "Total Bytes" for downloads
          '',                          // Transition  (not applicable)
          '',                          // Search Terms
          path,                        // Target Path
          referrer,                    // Referrer
          mime,                        // MIME Type
        ]);
      }
    }

    // ── 5. Sort by timestamp string (ISO-like, lexicographic = chrono) ─
    events.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

    db.historyEventColumns = [
      'Timestamp', 'Type', 'Title', 'URL', 'Domain', 'Visit Count',
      'Transition', 'Search Terms', 'Target Path', 'Referrer', 'MIME Type',
    ];
    db.historyEventRows = events;
  }

  // ── Firefox per-event builder (moz_historyvisits JOIN moz_places) ──────

  _buildFirefoxEvents(bytes, dv, pageSize, db) {
    // ── 1. moz_places → Map<id, {url, title, visit_count}> ────────────
    const placesTbl = this._readNamedTable(bytes, dv, pageSize, db, 'moz_places');
    if (!placesTbl) return;
    const pCols = placesTbl.columns.length
      ? placesTbl.columns
      : ['id', 'url', 'title', 'rev_host', 'visit_count', 'hidden', 'typed', 'frecency', 'last_visit_date'];
    const pIdIdx  = pCols.indexOf('id');
    const pUrlIdx = pCols.indexOf('url');
    const pTitIdx = pCols.indexOf('title');
    const pVcIdx  = pCols.indexOf('visit_count');

    const placeMap = new Map();
    for (const row of placesTbl.rows) {
      const id = pIdIdx >= 0 ? row[pIdIdx] : null;
      if (id == null) continue;
      placeMap.set(typeof id === 'number' ? id : parseInt(id, 10) || 0, {
        url:   pUrlIdx >= 0 ? (row[pUrlIdx] || '') : '',
        title: pTitIdx >= 0 ? (row[pTitIdx] || '') : '',
        vc:    pVcIdx  >= 0 ? row[pVcIdx] : '',
      });
    }

    // ── 2. moz_historyvisits → event rows ──────────────────────────────
    const hvTbl = this._readNamedTable(bytes, dv, pageSize, db, 'moz_historyvisits');
    if (!hvTbl) return;
    const hCols = hvTbl.columns.length
      ? hvTbl.columns
      : ['id', 'from_visit', 'place_id', 'visit_date', 'visit_type'];
    const hIdIdx    = hCols.indexOf('id');
    const hFromIdx  = hCols.indexOf('from_visit');
    const hPlaceIdx = hCols.indexOf('place_id');
    const hDateIdx  = hCols.indexOf('visit_date');
    const hTypeIdx  = hCols.indexOf('visit_type');

    // Build visit-id → place_id map for referrer resolution.
    const visitIdToPlaceId = new Map();
    for (const row of hvTbl.rows) {
      const vid = hIdIdx >= 0 ? (typeof row[hIdIdx] === 'number' ? row[hIdIdx] : parseInt(row[hIdIdx], 10) || 0) : 0;
      const pid = hPlaceIdx >= 0 ? (typeof row[hPlaceIdx] === 'number' ? row[hPlaceIdx] : parseInt(row[hPlaceIdx], 10) || 0) : 0;
      if (vid) visitIdToPlaceId.set(vid, pid);
    }

    const events = [];
    for (const row of hvTbl.rows) {
      const pid     = hPlaceIdx >= 0 ? (typeof row[hPlaceIdx] === 'number' ? row[hPlaceIdx] : parseInt(row[hPlaceIdx], 10) || 0) : 0;
      const dateRaw = hDateIdx  >= 0 ? row[hDateIdx] : 0;
      const fromVid = hFromIdx  >= 0 ? (typeof row[hFromIdx]  === 'number' ? row[hFromIdx]  : parseInt(row[hFromIdx],  10) || 0) : 0;
      const vType   = hTypeIdx  >= 0 ? row[hTypeIdx] : 0;

      const pEntry = placeMap.get(pid) || { url: '', title: '', vc: '' };
      const ts     = this._firefoxTimestamp(dateRaw);
      const trans  = this._firefoxTransitionType(vType);
      const evType = trans === 'download' ? 'download' : 'visit';

      // Resolve referrer.
      let referrer = '';
      if (fromVid) {
        const refPid = visitIdToPlaceId.get(fromVid);
        if (refPid != null) {
          const refEntry = placeMap.get(refPid);
          if (refEntry) referrer = refEntry.url;
        }
      }

      events.push([
        ts,                          // Timestamp
        evType,                      // Type
        pEntry.title,                // Title
        pEntry.url,                  // URL
        this._extractDomain(pEntry.url), // Domain (virtual)
        pEntry.vc,                   // Visit Count
        trans,                       // Transition
        '',                          // Search Terms  (not in places.sqlite)
        '',                          // Target Path   (not in places.sqlite)
        referrer,                    // Referrer
        '',                          // MIME Type      (not in places.sqlite)
      ]);
    }

    // Sort chronologically.
    events.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

    db.historyEventColumns = [
      'Timestamp', 'Type', 'Title', 'URL', 'Domain', 'Visit Count',
      'Transition', 'Search Terms', 'Target Path', 'Referrer', 'MIME Type',
    ];
    db.historyEventRows = events;
  }

  // ── View builder ────────────────────────────────────────────────────────
  //
  // Every tabular surface is a GridViewer. For back-compat with the sidebar
  // IOC click-to-focus engine (src/app/app-sidebar-focus.js), the active
  // GridViewer's root is tagged `csv-view` so the existing
  // `_csvFilters.scrollToRow(...)` branch handles navigation; no
  // sqlite-specific sidebar path is needed.
  //
  // Multi-table generic view: tabs swap the active GridViewer in a single
  // host slot. Only the active tab's root carries `.csv-view`, so
  // `pc.querySelector('.csv-view')` in the sidebar deterministically
  // resolves to the currently-visible table. Cross-tab IOC navigation is a
  // known limitation — the analyst switches tabs manually.

  _buildView(db, fileName) {
    const wrap = document.createElement('div');
    wrap.className = 'sqlite-view';

    // Info bar
    const info = document.createElement('div');
    info.className = 'csv-info sqlite-info';
    const parts = [`SQLite v${db.version}`, `${db.pageSize} byte pages`];
    if (db.browserType) parts.push(`${db.browserType.charAt(0).toUpperCase() + db.browserType.slice(1)} Browser History`);
    else parts.push(`${db.tables.filter(t => t.type === 'table').length} tables`);
    info.textContent = parts.join(' · ');
    wrap.appendChild(info);

    if (db.historyRows) {
      this._buildHistoryTable(wrap, db, fileName);
    } else {
      this._buildGenericView(wrap, db, fileName);
    }

    return wrap;
  }

  // ── Single-table (browser history) via GridViewer ───────────────────────
  _buildHistoryTable(wrap, db, fileName) {
    const cols = db.historyColumns;
    const rawRows = db.historyRows;

    // Cap at 20 000 entries for the virtual grid. CSV export gets the full set.
    const LIMIT = 20000;
    const limit = Math.min(rawRows.length, LIMIT);

    // Phase 7: stream rows into a `RowStoreBuilder` so the parallel
    // `string[][]` accumulator is no longer needed; only the per-row
    // `parts` array (built and dropped per iteration) and the
    // `rowSearchText` cache remain on the side.
    const builder = new RowStoreBuilder(cols);
    const rowSearchText = new Array(limit);
    for (let i = 0; i < limit; i++) {
      const src = rawRows[i];
      const row = new Array(cols.length);
      const parts = [];
      for (let j = 0; j < cols.length; j++) {
        const v = src[j] == null ? '' : String(src[j]);
        row[j] = v;
        if (v) parts.push(v);
      }
      builder.addRow(row);
      rowSearchText[i] = parts.join(' ').toLowerCase();
    }
    const store = builder.finalize();

    // Provide clean tab/newline-delimited text for IOC extraction. Without
    // this, DOM textContent merges adjacent cells (URL + Title + Visit Count
    // + Date) into one blob and the URL regex over-matches.
    const rawLines = [cols.join('\t')];
    for (const row of rawRows) {
      rawLines.push(row.map(v => v == null ? '' : String(v)).join('\t'));
    }
    const rawText = rawLines.join('\n');

    const truncNote = rawRows.length > limit
      ? `⚠ Showing first ${limit.toLocaleString()} of ${rawRows.length.toLocaleString()} entries`
      : '';

    const brand = db.browserType
      ? db.browserType.charAt(0).toUpperCase() + db.browserType.slice(1)
      : 'Browser';
    const infoText = `${brand} history · ${limit.toLocaleString()} of ${rawRows.length.toLocaleString()} entries`;

    const csvBar = this._buildCsvBar(cols, rawRows, fileName);

    // Right-align the numeric "Visit Count" column (index 2 in the
    // display columns array).
    const visitCountIdx = cols.findIndex(c => /visit count/i.test(c));

    // Opt the browser-history grid into the timeline strip by naming the
    // "Last Visit" / "Visit(ed) Date" / "Timestamp" column as the grid's
    // temporal axis. Falls back to GridViewer's auto-sniff when no match.
    const lastVisitIdx = cols.findIndex(c => /last visit|visit(ed)? ?date|timestamp/i.test(c));

    const viewer = new GridViewer({
      columns: cols,
      store,
      rowSearchText,
      // History grid is filter-first (analyst types a domain / fragment).
      // Keep the eager search-text cache the caller already built.
      searchTextCache: true,
      rawText,
      className: 'sqlite-grid csv-view',
      infoText,
      truncationNote: truncNote,
      extraToolbarEls: [csvBar],
      timeColumn: lastVisitIdx >= 0 ? lastVisitIdx : undefined,
      cellClass: (_dataIdx, colIdx) => (colIdx === visitCountIdx ? 'grid-cell-num' : null),
      rowTitle: (dataIdx) => `Entry ${(dataIdx + 1).toLocaleString()}`
    });


    wrap.appendChild(viewer.root());
    wrap._rawText = lfNormalize(rawText);
    wrap._sqliteViewer = viewer;
  }

  // ── Multi-table generic view via GridViewer (lazy per-tab) ──────────────
  _buildGenericView(wrap, db, fileName) {
    const tableNames = Object.keys(db.allTableData);
    if (!tableNames.length) {
      const empty = document.createElement('div');
      empty.className = 'csv-info';
      empty.textContent = 'No readable tables found.';
      wrap.appendChild(empty);

      if (db.tables.length) {
        const schemaInfo = document.createElement('div');
        schemaInfo.className = 'csv-info';
        schemaInfo.textContent = 'Schema: ' + db.tables.map(t => `${t.name} (${t.type})`).join(', ');
        wrap.appendChild(schemaInfo);
      }
      return;
    }

    // Tab bar: one tab per table. Clicking a tab lazy-constructs its
    // GridViewer and swaps it into the host slot.
    const tabBar = document.createElement('div');
    tabBar.className = 'sqlite-tab-bar';
    wrap.appendChild(tabBar);

    const host = document.createElement('div');
    host.className = 'sqlite-grid-host';
    wrap.appendChild(host);

    const viewers = Object.create(null);
    const tabs    = Object.create(null);
    const self    = this;
    let activeName = null;

    const activate = (tName) => {
      if (activeName === tName) return;
      activeName = tName;
      for (const n in tabs) {
        tabs[n].classList.toggle('sqlite-tab-active', n === tName);
      }
      if (!viewers[tName]) {
        viewers[tName] = self._buildTableViewer(db.allTableData[tName], tName, fileName);
      }
      host.replaceChildren(viewers[tName].root());
      // Only the active viewer's root carries `csv-view` so the sidebar's
      // `pc.querySelector('.csv-view')` reliably resolves to the visible
      // grid and never races with a hidden tab's DOM.
      for (const n in viewers) {
        viewers[n].root().classList.toggle('csv-view', n === tName);
      }
      wrap._sqliteViewer = viewers[tName];
    };

    for (const tName of tableNames) {
      const tData = db.allTableData[tName];
      const tab = document.createElement('button');
      tab.className = 'tb-btn sqlite-tab';
      tab.dataset.tname = tName;
      tab.textContent = `${tName} (${tData.rows.length.toLocaleString()})`;
      tab.addEventListener('click', () => activate(tName));
      tabBar.appendChild(tab);
      tabs[tName] = tab;
    }

    // Concatenated raw text across every table (IOC extraction operates on
    // the whole database; sidebar IOC navigation into a specific row
    // still requires the matching tab to be the active one).
    const rawLines = [];
    for (const tName of tableNames) {
      const tData = db.allTableData[tName];
      const cols = tData.columns.length
        ? tData.columns
        : tData.rows.length
          ? Array.from({ length: tData.rows[0].length }, (_, i) => `col_${i}`)
          : [];
      rawLines.push(`-- Table: ${tName}`);
      rawLines.push(cols.join('\t'));
      for (const row of tData.rows) {
        rawLines.push(row.map(v => v == null ? '' : String(v)).join('\t'));
      }
    }
    wrap._rawText = lfNormalize(rawLines.join('\n'));

    // Activate the first table by default.
    activate(tableNames[0]);
  }

  // ── Build a GridViewer for one table (used by both history and generic
  //    paths' lazy-construct step). ─────────────────────────────────────────
  _buildTableViewer(tData, tName, fileName) {
    const columns = tData.columns.length
      ? tData.columns
      : tData.rows.length
        ? Array.from({ length: tData.rows[0].length }, (_, i) => `col_${i}`)
        : [];

    // Upper cap inherited from the old renderer to bound DOM cost on
    // pathological tables.
    const LIMIT = 10000;
    const total = tData.rows.length;
    const limit = Math.min(total, LIMIT);

    // Phase 7: stream rows directly into a `RowStoreBuilder` (see
    // `_buildHistoryTable` above for rationale).
    const builder = new RowStoreBuilder(columns);
    const rowSearchText = new Array(limit);
    for (let i = 0; i < limit; i++) {
      const src = tData.rows[i];
      const row = new Array(columns.length);
      const parts = [];
      for (let j = 0; j < columns.length; j++) {
        const v = src[j];
        const s = v == null ? 'NULL' : String(v);
        row[j] = s;
        if (s && s !== 'NULL') parts.push(s);
      }
      builder.addRow(row);
      rowSearchText[i] = parts.join(' ').toLowerCase();
    }
    const store = builder.finalize();

    const truncNote = total > limit
      ? `⚠ Showing first ${limit.toLocaleString()} of ${total.toLocaleString()} rows`
      : '';

    const infoText = `${tName} · ${limit.toLocaleString()} rows × ${columns.length} cols`;
    const csvBar = this._buildCsvBar(columns, tData.rows, fileName, tName);

    return new GridViewer({
      columns,
      store,
      rowSearchText,
      // Generic-table grid is filter-first (analyst types a fragment to
      // narrow a 10 K-row table). Keep the eager search-text cache.
      searchTextCache: true,
      rawText: '',
      // Construct WITHOUT `csv-view` — the active-tab activator adds it
      // on show and strips it on hide so only one `.csv-view` ever exists
      // in the DOM at a time.
      className: 'sqlite-grid',
      infoText,
      truncationNote: truncNote,
      extraToolbarEls: [csvBar],
      rowTitle: (dataIdx) => `${tName} · Row ${(dataIdx + 1).toLocaleString()}`,
      cellClass: (dataIdx, colIdx, rawCell) => {
        if (rawCell === 'NULL') return 'grid-cell-null';
        const s = String(rawCell == null ? '' : rawCell);
        return s && !isNaN(parseFloat(s)) && /^-?\d/.test(s.trim()) ? 'grid-cell-num' : null;
      }
    });
  }

  // ── CSV export helpers ──────────────────────────────────────────────────

  _buildCsvBar(columns, rows, fileName, tableName) {
    const bar = document.createElement('div');
    bar.className = 'csv-export-bar';

    const copyBtn = document.createElement('button');
    copyBtn.className = 'tb-btn csv-export-btn';
    copyBtn.textContent = '📋 Copy as CSV';
    copyBtn.title = 'Copy data as CSV to clipboard';
    copyBtn.addEventListener('click', () => {
      const csv = this._toCsv(columns, rows);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(csv).then(() => this._showToast('Copied!'));
      } else {
        const ta = document.createElement('textarea'); ta.value = csv; ta.style.cssText = 'position:fixed;opacity:0';
        document.body.appendChild(ta); ta.select(); document.execCommand('copy');
        document.body.removeChild(ta); this._showToast('Copied!');
      }
    });
    const dlBtn = document.createElement('button');
    dlBtn.className = 'tb-btn csv-export-btn';
    dlBtn.textContent = '💾 Download CSV';
    dlBtn.title = 'Download data as a CSV file';
    dlBtn.addEventListener('click', () => {
      const csv = this._toCsv(columns, rows);
      const base = (fileName || 'data').replace(/\.[^.]+$/, '');
      const suffix = tableName ? '_' + tableName : '';
      window.FileDownload.downloadText(csv, base + suffix + '.csv', 'text/csv;charset=utf-8');
      this._showToast('Downloaded!');
    });

    const pillGroup = document.createElement('div');
    pillGroup.className = 'btn-pill-group';
    pillGroup.appendChild(dlBtn);
    pillGroup.appendChild(copyBtn);
    bar.appendChild(pillGroup);

    return bar;
  }

  _toCsv(columns, rows) {
    const esc = v => {
      const s = String(v == null ? '' : v);
      return s.includes(',') || s.includes('"') || s.includes('\n') || s.includes('\r')
        ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    const lines = [columns.map(esc).join(',')];
    for (const row of rows) {
      lines.push(row.map(esc).join(','));
    }
    return lines.join('\r\n');
  }

  _showToast(msg) {
    const t = document.getElementById('toast');
    if (t) { t.textContent = msg; t.className = ''; setTimeout(() => t.classList.add('hidden'), 2000); }
  }
}
