'use strict';
// ════════════════════════════════════════════════════════════════════════════
// timeline-composite-bytes.test.js — the byte-level `buildCompositeStore`
// must produce the same cells as the row-at-a-time builder it replaced
// (kept below as `referenceStore`): decode every base row, stamp
// `__source`, project mapper output, emit native cells (native wins),
// pack through RowStoreBuilder.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'src/constants.js',
  'src/row-store.js',
  'src/app/timeline/timeline-parser-helpers.js',
  'src/app/timeline/timeline-mapper.js',
  'src/app/timeline/timeline-composite.js',
], {
  expose: ['RowStore', 'RowStoreBuilder', 'buildCompositeSchema', 'buildCompositeStore', 'timelineMapperFor'],
});
const { RowStore, RowStoreBuilder, buildCompositeSchema, buildCompositeStore, timelineMapperFor } = ctx;

function referenceStore(sources, plan) {
  const builder = new RowStoreBuilder(plan.compositeColumns);
  const totalCols = plan.compositeColumns.length;
  const canonicalIdx = plan.sourceColPlans[0] ? plan.sourceColPlans[0].canonicalIdx : new Map();
  for (let s = 0; s < sources.length; s++) {
    const src = sources[s];
    const mapper = timelineMapperFor(src.formatKind);
    const store = src.baseStore;
    const row = new Array(store.colCount);
    const iSource = canonicalIdx.get('__source');
    for (let r = 0; r < store.rowCount; r++) {
      const cells = new Array(totalCols).fill('');
      store.getRowInto(r, row);
      if (iSource != null) cells[iSource] = src.sourceLabel || '';
      const mapped = mapper(src, row);
      if (mapped) {
        for (const k in mapped) {
          const idx = canonicalIdx.get(k);
          if (idx != null) cells[idx] = mapped[k] == null ? '' : String(mapped[k]);
        }
      }
      for (const e of plan.sourceColPlans[s].nativeEmit) {
        const v = row[e.baseColIdx];
        cells[e.compositeColIdx] = v == null ? '' : String(v);
      }
      builder.addRow(cells);
    }
  }
  return builder.finalize();
}

function source(label, formatKind, columns, rows) {
  return {
    file: { name: label, size: 0, lastModified: 0 }, fileKey: label + '|0|0',
    sourceId: label, sourceLabel: label, formatLabel: formatKind.toUpperCase(), formatKind,
    baseColumns: columns, baseStore: RowStore.fromStringMatrix(columns, rows),
    baseTimeMs: new Float64Array(rows.length), baseTimeIsNumeric: false,
    timeCol: 0, stackCol: 1, evtxEvents: null, evtxFindings: null, ipColumns: [],
    enabled: true, truncated: false, originalRowCount: rows.length,
  };
}

function assertSameCells(a, b) {
  assert.equal(a.rowCount, b.rowCount);
  assert.deepEqual(Array.from(a.columns), Array.from(b.columns));
  for (let r = 0; r < a.rowCount; r++) {
    assert.deepEqual(Array.from(a.getRow(r)), Array.from(b.getRow(r)), 'row ' + r);
  }
}

let seed = 4242;
const rnd = n => { seed = (seed * 1103515245 + 12345) >>> 0; return seed % n; };
const pick = arr => arr[rnd(arr.length)];
const cell = () => pick(['', '', 'host-a', 'alice', '10.0.0.' + rnd(255), '4624', 'Success', 'Failure',
  'é漢字', '{"k":"' + 'v'.repeat(rnd(300)) + '"}', '2024-01-0' + (1 + rnd(8)) + 'T10:00:00Z']);

test('csv / evtx / log sources: byte builder matches the row builder', () => {
  const csvCols = ['Timestamp', 'Host', 'User', 'EventName', 'Outcome', 'ClientIP', 'Raw'];
  const csvRows = Array.from({ length: 600 }, () => csvCols.map(cell));
  const csv2Cols = ['time', 'hostname', 'status', 'message', 'Raw'];
  const csv2Rows = Array.from({ length: 300 }, () => csv2Cols.map(cell));
  const evtxCols = ['Timestamp', 'Event ID', 'Level', 'Provider', 'Channel', 'Computer', 'Event Data'];
  const evtxRows = Array.from({ length: 250 }, () => evtxCols.map(cell));
  const sources = [
    source('a.csv', 'csv', csvCols, csvRows),
    source('b.csv', 'csv', csv2Cols, csv2Rows),
    source('sec.evtx', 'evtx', evtxCols, evtxRows),
  ];
  const plan = buildCompositeSchema(sources);
  assertSameCells(buildCompositeStore(sources, plan), referenceStore(sources, plan));
});

test('a source whose only data lives in late rows still maps correctly', () => {
  // The mapper's read set is learned on early rows; columns that are
  // empty there must still be read when they fill in later.
  const cols = ['host', 'hostname', 'computer', 'user', 'username', 'Raw'];
  const rows = [];
  for (let r = 0; r < 1200; r++) {
    rows.push(r < 900 ? ['', '', '', '', '', 'x'] : ['', '', 'pc-' + r, '', 'u' + r, '{"a":1}']);
  }
  const sources = [source('late.csv', 'csv', cols, rows)];
  const plan = buildCompositeSchema(sources);
  assertSameCells(buildCompositeStore(sources, plan), referenceStore(sources, plan));
});
