'use strict';
// timeline-binary-gate.test.js — the two checks that stop a Timeline file
// name from deciding the route on its own.
//
//   timelineFileExt      a name with no dot has no extension
//   timelineLooksBinary  `.csv` / `.tsv` / `.log` on bytes that are not text

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'src/constants.js',
  'src/app/timeline/timeline-parser-helpers.js',
  'src/app/timeline/timeline-helpers.js',
], { expose: ['timelineFileExt', 'timelineLooksBinary'] });
const { timelineFileExt, timelineLooksBinary } = ctx;

const ROOT = path.resolve(__dirname, '..', '..');
const ab = buf => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
const fixture = rel => ab(fs.readFileSync(path.join(ROOT, rel)));

test('timelineFileExt: no dot, no extension', () => {
  assert.equal(timelineFileExt('events.CSV'), 'csv');
  assert.equal(timelineFileExt('a.b.log'), 'log');
  assert.equal(timelineFileExt('csv'), '');
  assert.equal(timelineFileExt('log'), '');
  assert.equal(timelineFileExt(''), '');
  assert.equal(timelineFileExt(null), '');
});

test('timelineLooksBinary: executables, archives, documents and images', () => {
  for (const rel of [
    'examples/pe/example.exe',
    'examples/elf/example',
    'examples/macos-system/example.dylib',
    'examples/office/example.docx',
    'examples/office/example.xls',
    'examples/pdf/example.pdf',
  ]) {
    assert.equal(timelineLooksBinary(fixture(rel)), true, rel);
  }
  assert.equal(timelineLooksBinary(ab(Buffer.from([0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03]))), true, 'gzip');
  assert.equal(timelineLooksBinary(ab(Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D, 0x49, 0x48, 0x44, 0x52, 0, 0, 1, 0, 0, 0, 1, 0, 8, 6]))), true, 'png');
});

test('timelineLooksBinary: every text shape a log or export comes in', () => {
  // Every delimited fixture in the repo.
  const texts = [];
  const walk = dir => {
    for (const e of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
      const rel = dir + '/' + e.name;
      if (e.isDirectory()) walk(rel);
      else if (/\.(csv|tsv|log)$/i.test(e.name)) texts.push(rel);
    }
  };
  walk('examples');
  walk('tests/e2e-fixtures');
  assert.ok(texts.length >= 10, 'expected the delimited fixtures, found ' + texts.length);
  for (const rel of texts) assert.equal(timelineLooksBinary(fixture(rel)), false, rel);
  const rows = 'time,user\r\n2024-01-01,alice\r\n';
  // Excel "Unicode Text": UTF-16LE, with and without a BOM.
  assert.equal(timelineLooksBinary(ab(Buffer.concat([Buffer.from([0xFF, 0xFE]), Buffer.from(rows, 'utf16le')]))), false);
  assert.equal(timelineLooksBinary(ab(Buffer.from(rows, 'utf16le'))), false);
  // Hive / Hadoop exports delimit with ^A.
  assert.equal(timelineLooksBinary(ab(Buffer.from('2024-01-01\x01alice\x01login\n2024-01-02\x01bob\x01logout\n'))), false);
  // Colourised application logs.
  assert.equal(timelineLooksBinary(ab(Buffer.from('\x1b[32mINFO\x1b[0m started\n\x1b[31mERROR\x1b[0m failed\n'))), false);
  // Non-ASCII text.
  assert.equal(timelineLooksBinary(ab(Buffer.from('zeit;benutzer\n2024-01-01;Jürgen Müller\n', 'utf8'))), false);
  assert.equal(timelineLooksBinary(ab(Buffer.from('zeit;benutzer\n2024-01-01;J\xFCrgen\n', 'latin1'))), false);
  assert.equal(timelineLooksBinary(new ArrayBuffer(0)), false);
  assert.equal(timelineLooksBinary(null), false);
});
