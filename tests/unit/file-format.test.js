'use strict';
// file-format.test.js — `FileFormat`: the extension of a name, and labels
// that fall back to the detected format when the name says nothing.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { FileFormat } = loadModules(['src/constants.js', 'src/file-format.js'], { expose: ['FileFormat'] });
const HASH = '5f3c9a1e7b2d4c6f8a0b1c2d3e4f5a6b';

test('ext: the part after the last dot, lower-cased', () => {
  assert.equal(FileFormat.ext('Invoice.DOCM'), 'docm');
  assert.equal(FileFormat.ext('archive.tar.gz'), 'gz');
});

test('ext: a name without a dot has no extension', () => {
  assert.equal(FileFormat.ext('csv'), '');
  assert.equal(FileFormat.ext('exe'), '');
  assert.equal(FileFormat.ext(HASH), '');
  assert.equal(FileFormat.ext('.bashrc'), '', 'a leading dot is a hidden file');
  assert.equal(FileFormat.ext(''), '');
  assert.equal(FileFormat.ext(null), '');
});

test('label: the extension when it has one, else the detected format', () => {
  assert.equal(FileFormat.label('report.docm', 'docx'), 'Word Macro-Enabled Document');
  assert.equal(FileFormat.label(HASH, 'docx'), 'Word Document');
  assert.equal(FileFormat.label(HASH, 'pe'), 'PE Executable');
  assert.equal(FileFormat.label(HASH, 'lnk'), 'Windows Shortcut');
  // An unknown extension on a recognised format: the format is the news.
  assert.equal(FileFormat.label('payload.bin', 'elf'), 'ELF Binary');
  assert.equal(FileFormat.label('notes.xyz', 'plaintext'), 'XYZ File');
  assert.equal(FileFormat.label(HASH, 'plaintext'), 'Text');
  assert.equal(FileFormat.label(HASH, ''), 'File');
});

test('typeTag: never the whole file name', () => {
  assert.equal(FileFormat.typeTag('a.lnk', 'lnk'), 'lnk');
  assert.equal(FileFormat.typeTag(HASH, 'lnk'), 'lnk');
  assert.equal(FileFormat.typeTag(HASH, ''), '');
});

test('every detected format has a label', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'renderer-registry.js'), 'utf8');
  const ids = [...src.matchAll(/^\s+id: '([^']+)',$/gm)].map(m => m[1]);
  assert.ok(ids.length > 40, 'expected the registry ids, found ' + ids.length);
  const missing = ids.filter(id => !FileFormat.FORMAT_LABEL[id]);
  assert.deepEqual(missing, []);
});
