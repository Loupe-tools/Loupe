'use strict';
// csv-byte-parser.test.js — `CsvByteParser` must produce exactly the
// chunks the Timeline worker's string pipeline produced:
// TextDecoder → BOM strip → `\r\n?`→`\n` → `CsvRenderer.parseChunk` →
// header trim → pad / join rows to the header width → `packRowChunk`,
// flushed at the same row thresholds.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'src/constants.js',
  'src/row-store.js',
  'src/csv-byte-parser.js',
  'src/renderers/csv-renderer.js',
], { expose: ['CsvByteParser', 'CsvRenderer', 'packRowChunk'] });
const { CsvByteParser, CsvRenderer, packRowChunk } = ctx;

const enc = new TextEncoder();

// The string pipeline, as the worker ran it.
function reference(u8, delim, maxRows, firstChunkRows, chunkRows) {
  let text = new TextDecoder('utf-8', { fatal: false }).decode(u8);
  if (text.charCodeAt(0) === 0xFEFF) text = text.slice(1);
  if (text.indexOf('\r') !== -1) text = text.replace(/\r\n?/g, '\n');
  const rows = CsvRenderer.parseChunk(text, 0, CsvRenderer.initParserState(), delim, { flush: true }).rows;
  if (!rows.length) return { columns: [], chunks: [], truncated: false };
  const columns = rows[0].map(c => String(c == null ? '' : c).trim());
  const C = columns.length;
  const shape = (cells) => {
    if (cells.length < C) { while (cells.length < C) cells.push(''); }
    else if (cells.length > C) { const t = cells.slice(C - 1).join(delim); cells.length = C; cells[C - 1] = t; }
    return cells;
  };
  const data = rows.slice(1);
  const truncated = data.length > maxRows;
  const kept = data.slice(0, maxRows).map(shape);
  const chunks = [];
  let at = 0, limit = firstChunkRows;
  while (at < kept.length) {
    chunks.push(packRowChunk(kept.slice(at, at + limit), C));
    at += limit;
    limit = chunkRows;
  }
  return { columns, chunks, truncated };
}

function viaBytes(u8, delim, maxRows, firstChunkRows, chunkRows) {
  const chunks = [];
  let columns = null;
  const res = CsvByteParser.parse(u8, {
    delim, maxRows, firstChunkRows, chunkRows,
    onColumns: c => { columns = c; },
    onChunk: c => chunks.push(c),
  });
  assert.deepEqual(Array.from(columns || []), Array.from(res.columns));
  return { columns: res.columns, chunks, truncated: res.truncated };
}

function same(u8, delim, opts) {
  const o = Object.assign({ maxRows: 1e9, firstChunkRows: 3, chunkRows: 5 }, opts);
  const want = reference(u8, delim, o.maxRows, o.firstChunkRows, o.chunkRows);
  const got = viaBytes(u8, delim, o.maxRows, o.firstChunkRows, o.chunkRows);
  const label = JSON.stringify(new TextDecoder().decode(u8)).slice(0, 200);
  assert.deepEqual(Array.from(got.columns), Array.from(want.columns), 'columns ' + label);
  assert.equal(got.truncated, want.truncated, 'truncated ' + label);
  assert.equal(got.chunks.length, want.chunks.length, 'chunk count ' + label);
  for (let k = 0; k < want.chunks.length; k++) {
    const a = got.chunks[k], b = want.chunks[k];
    assert.equal(a.rowCount, b.rowCount, 'rows ' + label);
    assert.deepEqual(Array.from(a.offsets), Array.from(b.offsets), 'offsets ' + label);
    assert.deepEqual(Array.from(a.bytes), Array.from(b.bytes), 'bytes ' + label);
    assert.equal(a.allAscii, b.allAscii, 'allAscii ' + label);
  }
}

test('targeted cases', () => {
  const cases = [
    'a,b,c\n1,2,3\n4,5,6\n',
    'a,b,c\r\n1,2,3\r\n4,5\r\n',
    'a,b\n1,"x,y"\n2,"he said ""hi"""\n',
    'a,b\n1,"multi\r\nline\rcell"\n2,z',
    'a,b\n\n\n1,2\n\r\n3,4',
    '\uFEFFname , value \n k,v\n',
    'a,b\n1,2,3,4\n5\n',
    'a,b\nx"y"z,"q"r\n',
    'a,b\n"unterminated,cell\nmore',
    'only,header',
    'only,header\n',
    '',
    '\n\n',
    'a\n"",\n,\n',
    'h1,h2\n"a""",b\n"""",c\n',
    'col\nä,ö\n日本,語\n',
  ];
  for (const c of cases) same(enc.encode(c), ',');
  same(enc.encode('a\tb\n1\t2\n"t\tq"\t3\n'), '\t');
  same(enc.encode('a;b\n1;2;3\n'), ';');
});

test('row cap truncates like the worker', () => {
  const csv = 'a,b\n' + Array.from({ length: 20 }, (_, k) => k + ',' + k).join('\n') + '\n';
  same(enc.encode(csv), ',', { maxRows: 7 });
  same(enc.encode(csv), ',', { maxRows: 20 });
});

test('random inputs match the string pipeline', () => {
  const alphabet = ['a', 'b', 'Z', ' ', ',', ',', ';', '\t', '"', '"', '\n', '\n', '\r', 'é', '日', '\u{1F600}'];
  let s = 12345;
  const rnd = n => { s = (s * 1103515245 + 12345) >>> 0; return s % n; };
  for (let k = 0; k < 20000; k++) {
    const len = rnd(80);
    let t = rnd(20) === 0 ? '\uFEFF' : '';
    for (let j = 0; j < len; j++) t += alphabet[rnd(alphabet.length)];
    const delim = [',', ',', ';', '\t'][rnd(4)];
    same(enc.encode(t), delim, { maxRows: rnd(3) === 0 ? rnd(6) : 1e9, firstChunkRows: 1 + rnd(3), chunkRows: 1 + rnd(4) });
  }
});

test('supports() only accepts single ASCII delimiters', () => {
  assert.equal(CsvByteParser.supports(','), true);
  assert.equal(CsvByteParser.supports('\t'), true);
  assert.equal(CsvByteParser.supports('§'), false);
  assert.equal(CsvByteParser.supports('ab'), false);
  assert.equal(CsvByteParser.supports('"'), false);
});
