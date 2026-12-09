'use strict';
// timeline-query-correctness.test.js — pins the query-engine correctness
// + safety fixes from the timeline audit:
//
//   • M5  unsupported regex flags (sticky `y` / global `g`) are rejected as
//         a parse error so `col ~ /pat/y` can't silently anchor matches or
//         leak the flag char into a spurious any-column filter.
//   • M6  `eq` / `ne` are case-insensitive + whitespace-trimmed (so a
//         click-pivot built from the displayed cell text matches the
//         canonical cell regardless of case/whitespace), consistent with
//         `contains`.
//   • M7  parenthesised nesting is depth-capped → a clean parse error
//         instead of a call-stack overflow.
//   • M15 the any-column / bareword predicate matches per cell (no
//         cross-column join), preserving the original semantics.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'src/constants.js',
  'src/app/timeline/timeline-parser-helpers.js',
  'src/app/timeline/timeline-helpers.js',
  'src/app/timeline/timeline-query.js',
], { expose: ['_tlTokenize', '_tlParseQuery', '_tlCompileAst'] });
const { _tlTokenize, _tlParseQuery, _tlCompileAst } = ctx;

// Minimal fake TimelineView: a fixed 2-column grid.
function makeView(columns, rows) {
  return {
    columns,
    _cellAt(di, ci) {
      const r = rows[di];
      return r && r[ci] != null ? String(r[ci]) : '';
    },
    _susBitmap: null,
    _detectionBitmap: null,
  };
}

function compile(query, view) {
  const toks = _tlTokenize(query);
  const ast = _tlParseQuery(toks, () => view.columns);
  return _tlCompileAst(ast, view);
}

// ── M5: sticky / global regex flags rejected ────────────────────────────────

test('M5: regex tokenizer rejects an unsupported `y` flag as an ERR token', () => {
  // `/foo/y` — the `y` must NOT be absorbed into the flags, and must NOT leak
  // out as a separate bareword (which implicit-AND would fold into a spurious
  // any-column `contains "y"` filter). It becomes a single ERR token.
  const toks = _tlTokenize('col ~ /foo/y').filter(t => t.kind !== 'WS');
  const errTok = toks.find(t => t.kind === 'ERR');
  assert.ok(errTok, 'an ERR token is produced for the unsupported flag');
  assert.match(errTok.err, /unsupported regex flag/i);
  assert.strictEqual(
    toks.some(t => t.kind === 'REGEX'), false,
    'no REGEX token survives — the whole literal is an ERR',
  );
  assert.strictEqual(
    toks.some(t => t.kind === 'WORD' && t.text === 'y'), false,
    'the `y` does not leak out as a dangling bareword',
  );
});

test('M5: a query with an unsupported regex flag fails to parse', () => {
  const view = makeView(['col', 'x'], [['foo', 'a']]);
  assert.throws(() => compile('col ~ /foo/y', view), /unsupported regex flag/i);
});

test('M5: imsu flags are still accepted', () => {
  const toks = _tlTokenize('col ~ /foo/im').filter(t => t.kind !== 'WS');
  const re = toks.find(t => t.kind === 'REGEX');
  assert.strictEqual(re.value.flags, 'im');
});

// ── M6: eq / ne case-insensitive + trimmed ──────────────────────────────────

test('M6: `=` matches case-insensitively', () => {
  const view = makeView(['User', 'Action'], [['Administrator', 'login'], ['bob', 'logout']]);
  const pred = compile('User=administrator', view);
  assert.strictEqual(pred(0), true, 'Administrator === administrator (case-insensitive)');
  assert.strictEqual(pred(1), false);
});

test('M6: `=` matches despite surrounding whitespace in the cell', () => {
  const view = makeView(['EventID', 'x'], [['  4624  ', 'a'], ['4625', 'b']]);
  const pred = compile('EventID=4624', view);
  assert.strictEqual(pred(0), true, 'trimmed cell "4624" === "4624"');
  assert.strictEqual(pred(1), false);
});

test('M6: `!=` is the negation of the case-insensitive equality', () => {
  const view = makeView(['User', 'x'], [['ADMIN', 'a'], ['guest', 'b']]);
  const pred = compile('User!=admin', view);
  assert.strictEqual(pred(0), false);
  assert.strictEqual(pred(1), true);
});

// ── M15: any-column predicate matches within a single cell ───────────────────

test('M15: bareword matches a substring inside any one column', () => {
  const view = makeView(['A', 'B'], [['hello world', 'xyz'], ['nothing', 'here']]);
  const pred = compile('world', view);
  assert.strictEqual(pred(0), true);
  assert.strictEqual(pred(1), false);
});

test('M15: bareword does NOT match across a column boundary', () => {
  // "ab" split as "a" | "b" across two columns must not match — the old
  // join('\n') approach could only ever match within a column too, and
  // the per-cell scan preserves that.
  const view = makeView(['A', 'B'], [['a', 'b']]);
  const pred = compile('ab', view);
  assert.strictEqual(pred(0), false);
});

test('M15: any-column match is case-insensitive', () => {
  const view = makeView(['A', 'B'], [['FooBar', 'q']]);
  const pred = compile('foobar', view);
  assert.strictEqual(pred(0), true);
});

// ── M7: parenthesis depth cap ────────────────────────────────────────────────

test('M7: deeply nested parens throw a clean parse error, not a stack overflow', () => {
  const cols = ['A', 'B'];
  const deep = '('.repeat(5000) + 'A:x' + ')'.repeat(5000);
  assert.throws(
    () => _tlParseQuery(_tlTokenize(deep), () => cols),
    (e) => {
      // Must be our parse error (carries `userMsg`), not a RangeError.
      assert.ok(!(e instanceof RangeError), 'should not be a call-stack RangeError');
      assert.match(String(e.userMsg || e.message), /nested too deeply/);
      return true;
    },
  );
});

test('M7: modest nesting still parses fine', () => {
  const cols = ['A', 'B'];
  const q = '(((A:x OR B:y)))';
  const ast = _tlParseQuery(_tlTokenize(q), () => cols);
  assert.ok(ast && ast.k, 'parses to a real AST node');
});

// ── Names: one resolution (`_tlResolveColumn`) ──────────────────────────────
// The column exactly as written first; a name in brackets or quotes is always
// a column; `*` / `any` / `source` are aliases only when no column is so
// written; a name that fits two columns by case alone is refused with both.

test('names: the column exactly as written comes before an alias or another case', () => {
  const view = makeView(['Source', 'any', 'is', 'note'], [['disk', 'x', 'y', 'a'], ['scm', 'z', 'y', 'x']]);
  const hits = (q) => [0, 1].filter(i => compile(q, view)(i));
  assert.deepEqual(hits('Source:disk'), [0]);
  assert.deepEqual(hits('source:disk'), [0]);   // no merged `__source`: the column, in any case
  assert.deepEqual(hits('any=x'), [0]);
  assert.deepEqual(hits('[any]=x'), [0]);
  assert.deepEqual(hits('*:x'), [0, 1]);
  assert.deepEqual(hits('is=y'), [0, 1]);       // a column named `is` is that column
  assert.deepEqual(hits('[is]:y'), [0, 1]);
});

test('names: `any` with no such column is every column; `source` is a merged Timeline\'s column', () => {
  const view = makeView(['__source', 'Msg'], [['a.log', 'x'], ['b.log', 'y']]);
  const hits = (q) => [0, 1].filter(i => compile(q, view)(i));
  assert.deepEqual(hits('any:x'), [0]);
  assert.deepEqual(hits('source:b'), [1]);
  assert.throws(() => compile('[source]:b', makeView(['Msg'], [])), /unknown column: source/);
});

test('names: two columns that differ in case only are refused by a third case, with both', () => {
  const view = makeView(['user', 'User', 'USER'], [['a', 'b', 'c']]);
  assert.equal(compile('User=b', view)(0), true);
  assert.equal(compile('USER=c', view)(0), true);
  assert.throws(() => compile('uSer=a', view), (e) => /"uSer" fits two columns, "user" and "User"/.test(e.userMsg));
  // Equal names are one column to a query: the first.
  const same = makeView(['n', 'n'], [['1', '2']]);
  assert.equal(compile('N=1', same)(0), true);
});

// ── < and >: times on the time column, refused when they cannot compare ─────

function timeView(columns, rows, timeCol, numeric) {
  const v = makeView(columns, rows);
  const { _tlParseTimestamp } = loadModules(['src/constants.js', 'src/app/timeline/timeline-parser-helpers.js', 'src/app/timeline/timeline-helpers.js'], { expose: ['_tlParseTimestamp'] });
  v._timeCol = timeCol;
  v._timeIsNumeric = !!numeric;
  v._timeMs = Float64Array.from(rows.map(r => (numeric ? Number(r[timeCol]) : (/^\d{10}$/.test(r[timeCol]) ? Number(r[timeCol]) * 1000 : _tlParseTimestamp(r[timeCol])))));
  return v;
}

test('< and > on the time column compare times, whatever form the cells have', () => {
  const rows = [['1700000000', 'a'], ['1700003600', 'b'], ['1700007200', 'c']];
  const view = timeView(['ts', 'x'], rows, 0, false);
  const hits = (q) => [0, 1, 2].filter(i => compile(q, view)(i));
  assert.deepEqual(hits('ts > 1700003000000'), [1, 2]);       // epoch ms
  assert.deepEqual(hits('ts > 1700003000'), [1, 2]);          // ten digits: epoch seconds
  assert.deepEqual(hits('ts >= "2023-11-14T23:13:20Z"'), [1, 2]);
  assert.deepEqual(hits('ts < "2023-11-14 23:00:00"'), [0]);  // no zone: UTC
  const iso = timeView(['when'], [['2024-01-01 10:00:00'], ['2024-01-02 10:00:00']], 0, false);
  assert.equal(compile('when > 1704103200000', iso)(1), true);
  assert.equal(compile('when > 1704103200000', iso)(0), false);
});

test('< and > that cannot be made are refused, not answered with no rows', () => {
  const view = timeView(['ts', 'x'], [['1700000000', '5']], 0, false);
  assert.throws(() => compile('ts > soon', view), (e) => /"soon" is neither/.test(e.userMsg));
  assert.throws(() => compile('ts > 2024-01-01T10:00:00Z', view), (e) => /is neither \(a time with ":" goes in quotes\)/.test(e.userMsg));
  assert.throws(() => compile('* > 5', view), (e) => /compare one column/.test(e.userMsg));
  assert.throws(() => compile('x > /a/', view));
  const num = timeView(['id', 'x'], [['1', 'a'], ['2', 'b']], 0, true);
  assert.equal(compile('id > 1', num)(1), true);
  assert.throws(() => compile('id > "2024-01-01"', num), (e) => /holds numbers, not times/.test(e.userMsg));
  // Another column compares a number with numbers and a time with times.
  const other = makeView(['seen', 'n'], [['2024-03-01', '5'], ['2024-01-01', '50']]);
  assert.equal(compile('seen > "2024-02-01"', other)(0), true);
  assert.equal(compile('seen > "2024-02-01"', other)(1), false);
  assert.equal(compile('n > 10', other)(1), true);
});
