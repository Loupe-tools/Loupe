'use strict';
// timeline-detection-bitmap.test.js — pins detection-row flagging.
//
// Single-file EVTX flags rows whose native `Event ID` cell matches an
// IOC.PATTERN event id on `_evtxFindings`. Composite views leave that
// slot null; the bitmap must come from `_evtxFindingsBySource` and
// must NOT flag a non-EVTX row that happens to carry the same id in
// canonical `EventID`. `is:detection` reads the bitmap, so the query
// predicate is pinned here too.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'src/constants.js',
  'src/app/timeline/timeline-parser-helpers.js',
  'src/app/timeline/timeline-helpers.js',
  'src/app/timeline/timeline-query.js',
  'src/app/timeline/timeline-view-filter.js',
], {
  shims: (() => {
    class TimelineView {}
    // What timeline-view.js defines for its mixins.
    const extendTimelineView = (m, s) => { Object.assign(s ? TimelineView : TimelineView.prototype, m); };
    return { TimelineView, extendTimelineView };
  })(),
  expose: ['_tlTokenize', '_tlParseQuery', '_tlCompileAst', 'IOC', 'EVTX_COLUMNS', 'TimelineView'],
});

const { _tlTokenize, _tlParseQuery, _tlCompileAst, IOC, EVTX_COLUMNS, TimelineView } = ctx;

function rebuild(view) {
  TimelineView.prototype._rebuildDetectionBitmap.call(view);
}

function pattern(eventId, extra) {
  return Object.assign({ type: IOC.PATTERN, eventId }, extra || {});
}

function cells(rows) {
  return {
    rowCount: rows.length,
    colIndex(name) {
      const i = this._cols.indexOf(name);
      return i;
    },
    _cols: null,
    getCell(r, c) {
      const row = rows[r];
      return row && row[c] != null ? String(row[c]) : '';
    },
  };
}

function isDetectionPred(view) {
  const toks = _tlTokenize('is:detection');
  const ast = _tlParseQuery(toks, () => view._baseColumns);
  return _tlCompileAst(ast, view);
}

test('single-file EVTX flags native Event ID rows and ignores non-pattern refs', () => {
  const rows = [['4624'], ['4688'], ['1'], ['4688']];
  const store = cells(rows);
  store._cols = [EVTX_COLUMNS.EVENT_ID];
  const view = {
    _baseColumns: store._cols,
    store,
    _evtxFindings: {
      externalRefs: [
        pattern(4688),
        { type: IOC.URL, eventId: 1, url: 'http://example.invalid/' },
      ],
    },
    _sources: null,
    _cellAt(r, c) { return store.getCell(r, c); },
  };
  rebuild(view);
  assert.ok(view._detectionBitmap instanceof Uint8Array);
  assert.deepEqual(Array.from(view._detectionBitmap), [0, 1, 0, 1]);
  const pred = isDetectionPred(view);
  assert.equal(pred(0), false);
  assert.equal(pred(1), true);
  assert.equal(pred(3), true);
});

test('single-file with no pattern event ids leaves the bitmap null', () => {
  const view = {
    _baseColumns: [EVTX_COLUMNS.EVENT_ID],
    store: { rowCount: 1 },
    _evtxFindings: { externalRefs: [{ type: IOC.URL, url: 'http://example.invalid/' }] },
    _cellAt() { return '4688'; },
  };
  rebuild(view);
  assert.equal(view._detectionBitmap, null);
  const pred = isDetectionPred(view);
  assert.equal(pred(0), false);
});

test('composite flags only the source that emitted the detection', () => {
  // Row layout: [EventID, Event ID]
  //  0 EVTX-A  4688
  //  1 EVTX-A  4624
  //  2 CSV     4688   ← same id, must NOT flag
  //  3 EVTX-B  1102
  //  4 EVTX-B  4688   ← B did not detect 4688
  const rows = [
    ['4688', '4688'],
    ['4624', '4624'],
    ['4688', ''],
    ['1102', '1102'],
    ['4688', '4688'],
  ];
  const store = cells(rows);
  store._cols = ['EventID', EVTX_COLUMNS.EVENT_ID];
  const sources = [
    { sourceId: 'a', formatKind: 'evtx' },
    { sourceId: 'csv', formatKind: 'csv' },
    { sourceId: 'b', formatKind: 'evtx' },
  ];
  const view = {
    _baseColumns: store._cols,
    store,
    _evtxFindings: null,
    _sources: sources,
    _sourceOfRow: new Uint32Array([0, 0, 1, 2, 2]),
    _evtxFindingsBySource: new Map([
      ['a', { externalRefs: [pattern('4688'), pattern('')] }],
      ['b', { externalRefs: [pattern(1102), { type: IOC.PATTERN }] }],
    ]),
    _cellAt(r, c) { return store.getCell(r, c); },
  };
  rebuild(view);
  assert.deepEqual(Array.from(view._detectionBitmap), [1, 0, 0, 1, 0]);
  const pred = isDetectionPred(view);
  assert.equal(pred(0), true);
  assert.equal(pred(2), false);
  assert.equal(pred(4), false);
});

test('composite falls back to native Event ID when canonical EventID was culled', () => {
  const rows = [['4688'], ['4624']];
  const store = cells(rows);
  store._cols = [EVTX_COLUMNS.EVENT_ID];
  const view = {
    _baseColumns: store._cols,
    store,
    _evtxFindings: null,
    _sources: [{ sourceId: 'a', formatKind: 'evtx' }],
    _sourceOfRow: new Uint32Array([0, 0]),
    _evtxFindingsBySource: new Map([
      ['a', { externalRefs: [pattern(4688)] }],
    ]),
    _cellAt(r, c) { return store.getCell(r, c); },
  };
  rebuild(view);
  assert.deepEqual(Array.from(view._detectionBitmap), [1, 0]);
});

test('composite with no EVTX findings leaves the bitmap null', () => {
  const view = {
    _baseColumns: ['EventID'],
    store: { rowCount: 2, colIndex() { return 0; } },
    _evtxFindings: null,
    _sources: [{ sourceId: 'csv', formatKind: 'csv' }],
    _sourceOfRow: new Uint32Array([0, 0]),
    _evtxFindingsBySource: null,
    _cellAt() { return '4688'; },
  };
  rebuild(view);
  assert.equal(view._detectionBitmap, null);
});
