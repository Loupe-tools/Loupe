'use strict';
// ════════════════════════════════════════════════════════════════════════════
// csv-byte-parser.js — parse CSV / TSV bytes straight into RowStore chunks.
//
// The string pipeline (TextDecoder → `CsvRenderer.parseChunk` → one JS
// string per cell → `packRowChunk` re-encoding every cell to UTF-8) does
// three passes and allocates a string per cell. A RowStore chunk is just
// "cell bytes concatenated + an offsets table", and a CSV cell's bytes are
// the source bytes minus the quote syntax, so this parser writes chunks
// directly from the input with no decode and no per-cell allocation.
//
// Semantics match `CsvRenderer.parseChunk` + the Timeline worker's row
// shaping exactly (held by tests/unit/csv-byte-parser.test.js):
//   • a `"` anywhere toggles quoted mode; `""` inside quotes is one `"`
//   • `\r\n` and lone `\r` act as `\n`, inside quoted cells too
//   • blank lines are skipped; a trailing partial row is emitted
//   • the first row is the header (cells decoded and trimmed)
//   • data rows shorter than the header are padded with empty cells;
//     longer rows have the extra cells joined (with the delimiter) into
//     the last column
//   • a leading UTF-8 BOM is dropped
// Invalid UTF-8 is kept as raw bytes (the string path stored U+FFFD); the
// RowStore decodes non-fatally, so cells display the same.
//
//   CsvByteParser.parse(bytes, {
//     delim,            // one ASCII char
//     maxRows,          // data-row cap (stops with truncated: true)
//     firstChunkRows,   // rows in the first chunk (smaller, for early paint)
//     chunkRows,        // rows per later chunk
//     onColumns(cols),  // header cells, once
//     onChunk(chunk),   // { bytes, offsets, rowCount, allAscii } — fresh
//   })                  //   buffers, safe to transfer
//   → { columns, rowCount, truncated, endPos }
//
// Loaded in the main bundle and in the Timeline worker bundle.
// ════════════════════════════════════════════════════════════════════════════

const CsvByteParser = {
  // True when `delim` is something this parser can take.
  supports(delim) {
    return typeof delim === 'string' && delim.length === 1 && delim.charCodeAt(0) < 0x80
      && delim !== '"' && delim !== '\n' && delim !== '\r';
  },

  parse(src, opts) {
    const n = src.length;
    const D = opts.delim.charCodeAt(0);
    const Q = 0x22, LF = 0x0A, CR = 0x0D;
    const maxRows = opts.maxRows > 0 ? opts.maxRows : Infinity;
    const firstChunkRows = opts.firstChunkRows || opts.chunkRows || 50000;
    const chunkRows = opts.chunkRows || 50000;
    const special = new Uint8Array(256);
    special[D] = 1; special[Q] = 1; special[LF] = 1; special[CR] = 1;

    let i = (n >= 3 && src[0] === 0xEF && src[1] === 0xBB && src[2] === 0xBF) ? 3 : 0;

    // ── Output chunk ───────────────────────────────────────────────────
    let out = new Uint8Array(Math.min(Math.max(1 << 16, n >>> 4), 1 << 24));
    let pos = 0;
    let hi = 0;                      // OR of copied bytes (>= 0x80 → non-ASCII)
    let C = 0;                       // columns; 0 until the header row ends
    let stride = 0;
    let offsets = null;
    let chunkLimit = firstChunkRows;
    let rowsInChunk = 0;
    let firstChunk = true;
    let columns = [];
    const hdrBounds = [0];           // header cell end positions in `out`

    const grow = (need) => {
      let size = out.length * 2;
      while (size < pos + need) size *= 2;
      const next = new Uint8Array(size);
      next.set(out.subarray(0, pos));
      out = next;
    };
    const copy = (a, b) => {
      const len = b - a;
      if (pos + len > out.length) grow(len);
      if (len > 24) out.set(src.subarray(a, b), pos);
      else for (let k = a; k < b; k++) out[pos + k - a] = src[k];
      pos += len;
    };
    const put = (byte) => {
      if (pos >= out.length) grow(1);
      out[pos++] = byte;
    };

    const flushChunk = () => {
      if (!rowsInChunk) return;
      const bytes = out.slice(0, pos);
      const offs = offsets.length === rowsInChunk * stride ? offsets : offsets.slice(0, rowsInChunk * stride);
      opts.onChunk({ bytes, offsets: offs, rowCount: rowsInChunk, allAscii: hi < 0x80 });
      const used = pos;
      firstChunk = false;
      chunkLimit = chunkRows;
      rowsInChunk = 0;
      pos = 0;
      hi = 0;
      offsets = new Uint32Array(chunkLimit * stride);
      if (out.length < used) out = new Uint8Array(used);
    };

    // ── Row state ──────────────────────────────────────────────────────
    let rowOpen = false;
    let cell = 0;
    let base = 0;
    let rowCount = 0;
    let truncated = false;

    const openRow = () => {
      rowOpen = true;
      cell = 0;
      if (C) { base = rowsInChunk * stride; offsets[base] = pos; }
    };
    const endCell = () => {           // at a delimiter
      if (!C) { hdrBounds.push(pos); cell++; return; }
      if (cell < C - 1) offsets[base + cell + 1] = pos;
      cell++;
      if (cell >= C) put(D);          // extra cell: joined into the last column
    };
    const endRow = () => {
      rowOpen = false;
      if (!C) {
        hdrBounds.push(pos);
        const dec = new TextDecoder('utf-8', { fatal: false });
        columns = [];
        for (let k = 0; k + 1 < hdrBounds.length; k++) {
          columns.push(dec.decode(out.subarray(hdrBounds[k], hdrBounds[k + 1])).trim());
        }
        C = columns.length;
        stride = C + 1;
        pos = 0;
        hi = 0;
        offsets = new Uint32Array(chunkLimit * stride);
        if (opts.onColumns) opts.onColumns(columns);
        return;
      }
      if (cell < C - 1) {
        offsets[base + cell + 1] = pos;
        for (let j = cell + 1; j < C; j++) offsets[base + j + 1] = pos;
      } else {
        offsets[base + C] = pos;
      }
      rowsInChunk++;
      rowCount++;
      if (rowsInChunk >= chunkLimit) flushChunk();
    };

    // ── Scan ───────────────────────────────────────────────────────────
    let inQuotes = false;
    while (i < n) {
      if (inQuotes) {
        const a = i;
        let b = src[i];
        while (b !== Q && b !== CR) { hi |= b; if (++i >= n) break; b = src[i]; }
        if (i > a) copy(a, i);
        if (i >= n) break;
        if (b === CR) {
          put(LF);
          i += (i + 1 < n && src[i + 1] === LF) ? 2 : 1;
        } else if (i + 1 < n && src[i + 1] === Q) {
          put(Q);
          i += 2;
        } else {
          inQuotes = false;
          i++;
        }
        continue;
      }

      let b = src[i];
      if (!rowOpen) {
        if (b === LF || b === CR) { i++; continue; }        // blank line
        if (C && rowCount >= maxRows) { truncated = true; break; }
        openRow();
      }

      if (!special[b]) {
        const a = i;
        do { hi |= b; if (++i >= n) break; b = src[i]; } while (!special[b]);
        copy(a, i);
        if (i >= n) break;
      }

      if (b === D) { endCell(); i++; }
      else if (b === Q) { inQuotes = true; i++; }
      else {                                                // LF or CR
        endRow();
        i += (b === CR && i + 1 < n && src[i + 1] === LF) ? 2 : 1;
      }
    }
    // Trailing partial row (no final newline, or an unclosed quote).
    if (!truncated && (rowOpen || inQuotes)) {
      if (!rowOpen) openRow();
      endRow();
    }
    flushChunk();
    return { columns, rowCount, truncated, endPos: i };
  },
};
