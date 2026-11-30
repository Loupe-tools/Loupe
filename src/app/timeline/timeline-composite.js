'use strict';
// ════════════════════════════════════════════════════════════════════════════
// timeline-composite.js — composite RowStore builder for merged Timelines.
//
// When a Timeline holds ≥1 sources, the view needs ONE RowStore whose
// rows are a concatenation of every enabled source's rows, each row
// carrying:
//
//   [ canonicalCells (TIMELINE_CANONICAL_COLS) | nativeCells (composite plane) ]
//
// The canonical cells are produced by the per-format mapper
// (`timeline-mapper.js`). The native cells either:
//   • occupy a FUSED column (shared across sources with compatible name
//     + content-shape), populated only for rows whose source has that
//     column, or
//   • occupy a SOURCE-SPECIFIC column (namespaced `<sourceLabel>·<col>`)
//     populated only for rows from that source, empty elsewhere.
//
// Co-located with this build:
//   • `buildCompositeSchema(sources)`   — resolves canonical + native
//     column layout, returns the column-assignment plan.
//   • `buildCompositeStore(sources, plan)` — streams every enabled
//     source's rows through its mapper + plan into a fresh
//     `RowStore`. Byte-intensive; runs main-thread post-parse.
//   • `buildCompositeTime(sources)`     — concats `baseTimeMs` arrays.
//   • `buildSourceOfRow(sources)`       — Uint32 mapping composite row
//     → source index (stable: re-derived after every toggle).
//   • `buildEnabledBitmap(sources, sourceOfRow)` — per-row 0/1 mask for
//     toggled-off sources. ANDed into `_chipFilteredIdx` inside
//     `_recomputeFilter`.
//   • `sortCompositeByTime(timeMs)`     — `Uint32Array` chrono sort.
//
// Mixed `baseTimeIsNumeric` across sources is REFUSED at schema-build
// time (`buildCompositeSchema` throws a typed Error that the router
// catches and surfaces as a toast). Merging a numeric-axis file (e.g. a
// CSV where the timestamp column is a sequence number) with a
// wall-clock file (EVTX) has no useful interpretation.
//
// Loads AFTER `src/row-store.js` (uses `RowStore` / `RowStoreBuilder`),
// AFTER `src/constants.js` (uses `TIMELINE_CANONICAL_COLS`), AFTER
// `timeline-mapper.js` (uses `timelineMapperFor`, `timelineColumnsCanFuse`).
//
// NOT in the worker bundle — mapping happens main-thread only.
// ════════════════════════════════════════════════════════════════════════════

// ── Schema resolver ────────────────────────────────────────────────────────

// Sample up to N non-empty values from a source's column. Used by the
// fusion predicate. Stays allocation-light — we only need enough to
// call `_tlmClassify` deterministically.
function _tlcSampleColumn(source, baseColIdx, limit) {
  const out = [];
  const store = source.baseStore;
  if (!store) return out;
  const n = Math.min(store.rowCount, limit || 200);
  for (let i = 0; i < n; i++) {
    const v = store.getCell(i, baseColIdx);
    if (v !== '') {
      out.push(v);
      if (out.length >= (limit || 200)) break;
    }
  }
  return out;
}

// Build the composite column schema + per-source mapping plan.
//
// Returns:
//   {
//     timeIsNumeric,    // bool — shared across sources
//     canonicalCols,    // TIMELINE_CANONICAL_COLS (always leading)
//     nativeCols,       // array of composite-native column descriptors:
//                       //   { name, kind: 'fused'|'namespaced', sources: [{sourceIdx, baseColIdx}] }
//     compositeColumns, // string[] — the final column list for RowStore (canonical + native)
//     sourceColPlans,   // array, one per source:
//                       //   [{ canonicalIdx: Map<canonicalColName, int>,
//                       //      nativeEmit: [{ compositeColIdx, baseColIdx }] }]
//   }
//
// Throws:
//   `Error('timeline-composite: mixed-time-domain merge')` when any two
//   sources disagree on `baseTimeIsNumeric`.
function buildCompositeSchema(sources) {
  if (!Array.isArray(sources) || !sources.length) {
    throw new Error('timeline-composite: sources must be a non-empty array');
  }

  // Gate 0 — time domain consistency.
  const first = sources[0];
  const tn = !!first.baseTimeIsNumeric;
  for (let i = 1; i < sources.length; i++) {
    if (!!sources[i].baseTimeIsNumeric !== tn) {
      const e = new Error(
        'timeline-composite: mixed-time-domain merge — ' +
        'cannot merge a numeric-axis source with a wall-clock source');
      e.code = 'MIXED_TIME_DOMAIN';
      throw e;
    }
  }

  const canonicalCols = Array.from(TIMELINE_CANONICAL_COLS);

  // Gather candidate native columns per source. Key by lowercase
  // trimmed name so case-differing headers still collide.
  //
  // `bySameName[normName]` = array of { sourceIdx, baseColIdx, origName }
  const bySameName = new Map();
  for (let s = 0; s < sources.length; s++) {
    const src = sources[s];
    const cols = src.baseColumns || [];
    for (let c = 0; c < cols.length; c++) {
      const origName = String(cols[c] || '');
      const norm = origName.trim().toLowerCase();
      if (!norm) continue;
      if (!bySameName.has(norm)) bySameName.set(norm, []);
      bySameName.get(norm).push({ sourceIdx: s, baseColIdx: c, origName });
    }
  }

  // Build native-column descriptors. Per name-key, decide fuse vs
  // namespace by pairwise fusion predicate; the first entry anchors
  // the group and each subsequent entry fuses into it iff it passes
  // the predicate against the anchor, otherwise gets its own
  // namespaced column.
  const nativeCols = [];
  // Iterate in stable source-then-column order so the composite
  // column list is deterministic (cheaper to diff in tests, saner UX).
  const seenNormNames = new Set();
  for (let s = 0; s < sources.length; s++) {
    const src = sources[s];
    const cols = src.baseColumns || [];
    for (let c = 0; c < cols.length; c++) {
      const origName = String(cols[c] || '');
      const norm = origName.trim().toLowerCase();
      if (!norm) continue;
      if (seenNormNames.has(norm)) continue;
      seenNormNames.add(norm);
      const group = bySameName.get(norm);  // every entry carrying this name
      const anchor = group[0];
      const anchorSrc = sources[anchor.sourceIdx];
      const anchorSamples = _tlcSampleColumn(anchorSrc, anchor.baseColIdx, 200);
      const fuseMembers = [{ sourceIdx: anchor.sourceIdx, baseColIdx: anchor.baseColIdx }];
      const namespacedMembers = [];
      for (let g = 1; g < group.length; g++) {
        const cand = group[g];
        const candSrc = sources[cand.sourceIdx];
        const candSamples = _tlcSampleColumn(candSrc, cand.baseColIdx, 200);
        const canFuse = timelineColumnsCanFuse(
          { formatKind: anchorSrc.formatKind, name: norm, samples: anchorSamples },
          { formatKind: candSrc.formatKind, name: norm, samples: candSamples });
        if (canFuse) fuseMembers.push({ sourceIdx: cand.sourceIdx, baseColIdx: cand.baseColIdx });
        else namespacedMembers.push(cand);
      }
      nativeCols.push({
        name: anchor.origName,
        kind: fuseMembers.length > 1 ? 'fused' : 'single',
        sources: fuseMembers,
      });
      // Any member that failed the fuse gets its own namespaced column.
      for (let n = 0; n < namespacedMembers.length; n++) {
        const m = namespacedMembers[n];
        const mSrc = sources[m.sourceIdx];
        const nsName = (mSrc.sourceLabel || ('src' + m.sourceIdx))
          + '·' + m.origName;
        nativeCols.push({
          name: nsName,
          kind: 'namespaced',
          sources: [{ sourceIdx: m.sourceIdx, baseColIdx: m.baseColIdx }],
        });
      }
    }
  }

  // ── Empty-canonical-column cull (merged views only) ──────────────────
  //
  // `TIMELINE_CANONICAL_COLS` is a fixed 9-entry list — but for any
  // given set of sources only a subset of canonical columns will
  // actually be populated by the per-format mappers. Keeping empty
  // canonicals in the composite schema wastes grid real-estate and
  // makes the "merged Timeline" view visibly cluttered with 100%-empty
  // columns (e.g. a CSV/CSV merge where neither side carries IPs
  // would otherwise show empty `SourceIP` / `DestIP` columns).
  //
  // For merged views (n≥2) we run a bounded sample-probe: for each
  // canonical column (other than `__source` — always kept when n≥2;
  // it discriminates rows by origin which is the whole point of the
  // merged surface), check whether ANY source's mapper emits a
  // non-empty value in a 50-row sample. Canonicals whose sample
  // yields zero hits across every source get dropped from
  // `canonicalCols` entirely — they never enter the RowStore, never
  // surface in the grid, never clutter the column picker.
  //
  // Single-source views (n=1) SKIP the cull — their canonical columns
  // are instead hidden by default at grid-mount time by
  // `_seedHiddenColumns` (which hides every canonical except the active
  // time/stack column for an n=1 composite). Keeping them in the schema
  // means a subsequent merge that adds a source capable of populating a
  // canonical brings it back cleanly without schema surgery; the
  // analyst can also unhide one via the right-click header menu, and
  // that choice persists.
  //
  // Sample size (50 rows) is bounded so this is O(sources × 50 × 9)
  // ≈ O(thousands of ops) regardless of total row count. False-negative
  // risk: a source that populates canonical `Host` only for rows >50
  // would have `Host` culled; the failure mode is benign (an
  // occasionally-empty column survives the cull — same as today).
  // In practice every source's mapper either populates a canonical
  // consistently (header-driven probe) or not at all (no matching
  // column name), so the first-50-rows probe is essentially a
  // schema-check.
  const CULL_SAMPLE_ROWS = 50;
  const ALWAYS_KEEP_CANONICAL = new Set(['__source']);
  const culledCanonicalCols = [];
  if (sources.length >= 2) {
    for (let i = 0; i < canonicalCols.length; i++) {
      const name = canonicalCols[i];
      if (ALWAYS_KEEP_CANONICAL.has(name)) {
        culledCanonicalCols.push(name);
        continue;
      }
      // Probe: does ANY source emit a non-empty value for this
      // canonical key in its first `CULL_SAMPLE_ROWS` mapped rows?
      let populated = false;
      for (let s = 0; s < sources.length && !populated; s++) {
        const src = sources[s];
        const mapper = timelineMapperFor(src.formatKind);
        const store = src.baseStore;
        if (!store) continue;
        const rc = Math.min(store.rowCount, CULL_SAMPLE_ROWS);
        const baseColCount = store.colCount;
        const rowBuf = new Array(baseColCount);
        for (let r = 0; r < rc; r++) {
          store.getRowInto(r, rowBuf);
          const mapped = mapper(src, rowBuf);
          const v = mapped && mapped[name];
          if (v != null && v !== '') { populated = true; break; }
        }
      }
      if (populated) culledCanonicalCols.push(name);
    }
  } else {
    // n=1: keep all canonicals (default-hidden at mount by
    // `_seedHiddenColumns`, not culled, so a later merge can revive them).
    for (let i = 0; i < canonicalCols.length; i++) {
      culledCanonicalCols.push(canonicalCols[i]);
    }
  }
  // Replace the unfiltered canonical list with the culled one and
  // rebuild the canonical → index map against the new compact layout.
  const keptCanonical = culledCanonicalCols.slice();
  const keptCanonicalIndex = new Map();
  for (let i = 0; i < keptCanonical.length; i++) {
    keptCanonicalIndex.set(keptCanonical[i], i);
  }

  // Assemble the composite column list.
  const compositeColumns = keptCanonical.slice();
  for (let i = 0; i < nativeCols.length; i++) {
    compositeColumns.push(nativeCols[i].name);
  }

  // Build per-source plan: canonical index map + native-emit list.
  // `canonicalIdx` points at the CULLED canonical layout so the
  // mapper emitter below indexes into the correct composite slot
  // (or gets `undefined` for a culled key and silently skips it).
  const sourceColPlans = [];
  for (let s = 0; s < sources.length; s++) {
    const plan = { canonicalIdx: keptCanonicalIndex, nativeEmit: [] };
    for (let n = 0; n < nativeCols.length; n++) {
      const nc = nativeCols[n];
      for (let k = 0; k < nc.sources.length; k++) {
        if (nc.sources[k].sourceIdx === s) {
          plan.nativeEmit.push({
            compositeColIdx: keptCanonical.length + n,
            baseColIdx: nc.sources[k].baseColIdx,
          });
          break;  // one match per (source, native col) pair
        }
      }
    }
    sourceColPlans.push(plan);
  }

  return {
    timeIsNumeric: tn,
    canonicalCols: keptCanonical,
    nativeCols,
    compositeColumns,
    sourceColPlans,
  };
}

// ── Composite RowStore builder ─────────────────────────────────────────────

// Build a RowStore spanning every source's rows, populated via mapper +
// schema plan. Rows appear in source-add order (NOT time-sorted); the
// view's `_sortedFullIdx` handles chronology.
//
// Byte-level: native cells are copied straight from each source chunk's
// bytes (no decode / re-encode — they are usually the bulk, e.g. a JSON
// `Raw` column), the `__source` label and mapper outputs are encoded once
// per cell, and only the base columns the source's mapper actually reads
// are decoded (`_compositeMapperReadSet`). Per composite cell the value is
// the native cell when this source emits one there, else the mapper's
// value for that canonical column, else the source label for `__source`,
// else empty — the same precedence the row-at-a-time builder applied.
// Output is chunked at 50k rows / 16 MB like RowStoreBuilder.
function buildCompositeStore(sources, plan) {
  const columns = plan.compositeColumns;
  const totalCols = columns.length;
  const canonicalIdx = plan.sourceColPlans[0]
    ? plan.sourceColPlans[0].canonicalIdx
    : new Map();
  const canonKeyAt = new Array(totalCols).fill(null);
  for (const [k, idx] of canonicalIdx) if (idx >= 0 && idx < totalCols) canonKeyAt[idx] = k;
  const iSource = canonicalIdx.get('__source');

  const w = _compositeWriter(totalCols);
  const dec = new TextDecoder('utf-8');
  let rowsDone = 0;

  for (let s = 0; s < sources.length; s++) {
    const src = sources[s];
    const store = src.baseStore;
    if (!store) continue;
    const mapper = timelineMapperFor(src.formatKind);
    const baseColCount = store.colCount;
    // Native base column feeding each composite column (last emit wins).
    const nativeAt = new Int32Array(totalCols).fill(-1);
    for (const e of plan.sourceColPlans[s].nativeEmit) nativeAt[e.compositeColIdx] = e.baseColIdx;
    const label = src.sourceLabel || '';
    const readSet = _compositeMapperReadSet(mapper, src, store);
    const row = new Array(baseColCount).fill('');

    for (let ci = 0; ci < store.chunks.length; ci++) {
      const chunk = store.chunks[ci];
      const bytes = chunk.bytes, offsets = chunk.offsets, ascii = chunk.allAscii;
      const stride = baseColCount + 1;
      for (let r = 0; r < chunk.rowCount; r++) {
        if ((rowsDone++ & 0x3fff) === 0) throwIfAborted();
        const base = r * stride;
        for (let k = 0; k < readSet.length; k++) {
          const c = readSet[k];
          const a = offsets[base + c], b = offsets[base + c + 1];
          row[c] = a === b ? '' : (ascii ? _decodeAsciiSlice(bytes, a, b) : dec.decode(bytes.subarray(a, b)));
        }
        const mapped = mapper ? mapper(src, row) : null;
        w.beginRow();
        for (let c = 0; c < totalCols; c++) {
          const nb = nativeAt[c];
          if (nb >= 0) {
            w.putBytes(bytes, offsets[base + nb], offsets[base + nb + 1], ascii);
          } else {
            const key = canonKeyAt[c];
            if (key !== null && mapped && Object.prototype.hasOwnProperty.call(mapped, key)) {
              const v = mapped[key];
              w.putString(v == null ? '' : String(v));
            } else if (c === iSource) {
              w.putString(label);
            }
          }
          w.endCell();
        }
        w.endRow();
      }
    }
  }
  return RowStore.fromChunks(columns, w.finish());
}

// Which base columns `mapper` reads for this source. Recorded with a Proxy
// over an all-empty row, an all-filled row, and the first rows of the
// source (the probing mappers read further candidates only when earlier
// ones are empty), then checked on later rows against a fully decoded
// row. Any disagreement falls back to decoding every column.
function _compositeMapperReadSet(mapper, src, store) {
  const n = store.colCount;
  const all = [];
  for (let c = 0; c < n; c++) all.push(c);
  if (!mapper || !n) return all;
  const seen = new Set();
  const probe = (cells) => {
    const p = new Proxy(cells, {
      get(t, k) {
        if (typeof k === 'string' && k.length && k.charCodeAt(0) >= 48 && k.charCodeAt(0) <= 57) seen.add(+k);
        return t[k];
      },
    });
    mapper(src, p);
  };
  try {
    probe(new Array(n).fill(''));
    probe(new Array(n).fill('x'));
    const rc = store.rowCount;
    const learn = Math.min(rc, 200);
    for (let r = 0; r < learn; r++) probe(store.getRow(r));
    const readSet = Array.from(seen).filter(c => c >= 0 && c < n).sort((a, b) => a - b);
    const partial = new Array(n);
    for (let r = learn; r < Math.min(rc, learn + 500); r++) {
      const full = store.getRow(r);
      partial.fill('');
      for (const c of readSet) partial[c] = full[c];
      if (JSON.stringify(mapper(src, full)) !== JSON.stringify(mapper(src, partial))) return all;
    }
    return readSet;
  } catch (_) {
    return all;
  }
}

// Chunked RowStore writer for `buildCompositeStore`.
function _compositeWriter(colCount) {
  const stride = colCount + 1;
  const ROWS = 50000;
  const SOFT_CAP = 16 * 1024 * 1024;
  const enc = new TextEncoder();
  const chunks = [];
  let bytes, offsets, pos, rows, hi, base, col;
  // Chunks are sized for the soft cap up front so filling one never
  // re-copies (growth only happens for a single row larger than that).
  const start = () => {
    bytes = new Uint8Array(SOFT_CAP + (1 << 20));
    offsets = new Uint32Array(ROWS * stride);
    pos = 0; rows = 0; hi = 0;
  };
  const ensure = (n) => {
    if (pos + n <= bytes.length) return;
    let size = bytes.length * 2;
    while (size < pos + n) size *= 2;
    const next = new Uint8Array(size);
    next.set(bytes.subarray(0, pos));
    bytes = next;
  };
  const flush = () => {
    if (!rows) return;
    chunks.push({
      // Keep the buffer unless most of it is unused (the last chunk).
      bytes: pos < bytes.length / 2 ? bytes.slice(0, pos) : bytes.subarray(0, pos),
      offsets: rows === ROWS ? offsets : offsets.slice(0, rows * stride),
      rowCount: rows,
      allAscii: hi < 0x80,
    });
    start();
  };
  start();
  return {
    beginRow() { base = rows * stride; offsets[base] = pos; col = 0; },
    endCell() { offsets[base + (++col)] = pos; },
    endRow() { rows++; if (rows === ROWS || pos >= SOFT_CAP) flush(); },
    putBytes(src, a, b, srcAscii) {
      const len = b - a;
      if (!len) return;
      ensure(len);
      if (len > 32) bytes.set(src.subarray(a, b), pos);
      else for (let k = 0; k < len; k++) bytes[pos + k] = src[a + k];
      if (!srcAscii) for (let k = a; k < b; k++) hi |= src[k];
      pos += len;
    },
    putString(str) {
      const len = str.length;
      if (!len) return;
      ensure(len * 3);
      let k = 0;
      for (; k < len; k++) {
        const ch = str.charCodeAt(k);
        if (ch >= 0x80) break;
        bytes[pos + k] = ch;
      }
      if (k === len) { pos += len; return; }
      const r = enc.encodeInto(str, bytes.subarray(pos));
      pos += r.written;
      hi |= 0x80;
    },
    finish() { flush(); return chunks; },
  };
}

// ── Time + bitmap + sort helpers ───────────────────────────────────────────

// Concatenate per-source `baseTimeMs` into a single Float64Array. The
// resulting array is aligned row-for-row with the composite RowStore
// built by `buildCompositeStore`.
function buildCompositeTime(sources) {
  let total = 0;
  for (let i = 0; i < sources.length; i++) {
    const t = sources[i].baseTimeMs;
    if (t) total += t.length;
  }
  const out = new Float64Array(total);
  let pos = 0;
  for (let i = 0; i < sources.length; i++) {
    const t = sources[i].baseTimeMs;
    if (!t || !t.length) continue;
    out.set(t, pos);
    pos += t.length;
  }
  return out;
}

// Build a Uint32 mapping from composite row → source index.
function buildSourceOfRow(sources) {
  let total = 0;
  for (let i = 0; i < sources.length; i++) {
    const s = sources[i].baseStore;
    if (s) total += s.rowCount;
  }
  const out = new Uint32Array(total);
  let pos = 0;
  for (let i = 0; i < sources.length; i++) {
    const s = sources[i].baseStore;
    if (!s) continue;
    const n = s.rowCount;
    for (let r = 0; r < n; r++) out[pos + r] = i;
    pos += n;
  }
  return out;
}

// Build the per-composite-row enabled bitmap (1 iff this row's source
// is enabled). ANDed into `_chipFilteredIdx` by `_recomputeFilter`.
// Cheap to rebuild (one pass over `sourceOfRow`) so toggle UI can call
// it synchronously on every checkbox flip.
function buildEnabledBitmap(sources, sourceOfRow) {
  const out = new Uint8Array(sourceOfRow.length);
  for (let i = 0; i < sourceOfRow.length; i++) {
    out[i] = sources[sourceOfRow[i]].enabled !== false ? 1 : 0;
  }
  return out;
}

// Chrono-sort helper — produces a Uint32Array of composite row indices
// sorted ascending by `timeMs`. NaNs sort LAST (stable-ish: JS Array
// sort isn't guaranteed stable in Array shape, but the typed-array
// path via ES2019+ is). Rows that failed to parse their timestamp land
// at the bottom of the grid when the user chooses chronological order,
// matching existing single-file Timeline behaviour.
function sortCompositeByTime(timeMs) {
  const n = timeMs.length;
  const idx = new Uint32Array(n);
  for (let i = 0; i < n; i++) idx[i] = i;
  // Typed-array `sort` accepts comparator; allocate once.
  idx.sort((a, b) => {
    const ta = timeMs[a];
    const tb = timeMs[b];
    const an = Number.isNaN(ta);
    const bn = Number.isNaN(tb);
    if (an && bn) return 0;
    if (an) return 1;
    if (bn) return -1;
    return ta < tb ? -1 : ta > tb ? 1 : 0;
  });
  return idx;
}

// ── Heap budget (cumulative, for drop-to-add) ──────────────────────────────
//
// `assertCompositeHeapOk(existingSources, newSource)` mirrors the
// single-file gate in `timeline-router.js` but sums every source's
// declared byte size and multiplies by
// `RENDER_LIMITS.TIMELINE_COMPOSITE_HEAP_OVERHEAD_FACTOR`. Throws a
// typed Error the caller turns into a toast. Silently passes on
// browsers without `performance.memory.jsHeapSizeLimit` (Firefox /
// Safari — their coarser gate in `timeline-router.js` still applies).
function assertCompositeHeapOk(existingSources, newSource) {
  let heapLimit = 0;
  try {
    if (typeof performance !== 'undefined'
        && performance.memory
        && typeof performance.memory.jsHeapSizeLimit === 'number') {
      heapLimit = performance.memory.jsHeapSizeLimit;
    }
  } catch (_) { /* introspection denied */ }
  if (!heapLimit) return;
  const budget = heapLimit * RENDER_LIMITS.ROWSTORE_HEAP_BUDGET_FRACTION;
  let sumSize = 0;
  for (let i = 0; i < existingSources.length; i++) {
    const f = existingSources[i] && existingSources[i].file;
    if (f && typeof f.size === 'number') sumSize += f.size;
  }
  if (newSource && newSource.file && typeof newSource.file.size === 'number') {
    sumSize += newSource.file.size;
  }
  const projected = sumSize * RENDER_LIMITS.TIMELINE_COMPOSITE_HEAP_OVERHEAD_FACTOR;
  if (projected > budget) {
    const pmb = (projected / (1024 * 1024)).toFixed(0);
    const bmb = (budget / (1024 * 1024)).toFixed(0);
    const e = new Error(
      'Merged Timeline would need ~' + pmb + ' MB of heap but only ~' +
      bmb + ' MB is available. Close other tabs or remove a source.');
    e.code = 'COMPOSITE_HEAP_EXCEEDED';
    throw e;
  }
}

// ── Globals ────────────────────────────────────────────────────────────────
if (typeof window !== 'undefined') {
  window.buildCompositeSchema = buildCompositeSchema;
  window.buildCompositeStore = buildCompositeStore;
  window.buildCompositeTime = buildCompositeTime;
  window.buildSourceOfRow = buildSourceOfRow;
  window.buildEnabledBitmap = buildEnabledBitmap;
  window.sortCompositeByTime = sortCompositeByTime;
  window.assertCompositeHeapOk = assertCompositeHeapOk;
}
