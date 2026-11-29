'use strict';
// LoupeCase is the workspace index. Opening appends. Removing a
// tile drops that file. Nothing here touches the DOM.

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle');

const { LoupeCase } = loadModules(['src/case.js'], { expose: ['LoupeCase'] });

describe('LoupeCase', () => {
  test('create starts empty', () => {
    const c = LoupeCase.create();
    assert.equal(c.sources.length, 0);
    assert.equal(c.activeId, null);
    assert.equal(LoupeCase.active(c), null);
  });

  test('replaceRoot drops whatever was open', () => {
    const c = LoupeCase.create();
    LoupeCase.addRoot(c, { name: 'a.txt', file: { name: 'a.txt' } });
    const next = LoupeCase.replaceRoot(c, { name: 'b.txt' });
    assert.equal(c.sources.length, 1);
    assert.equal(c.activeId, next.id);
    assert.equal(LoupeCase.active(c).name, 'b.txt');
  });

  test('addRoot keeps the previous file and activates the new one', () => {
    const c = LoupeCase.create();
    const first = LoupeCase.replaceRoot(c, { name: 'a.txt' });
    const second = LoupeCase.addRoot(c, { name: 'b.eml' });
    assert.equal(c.sources.length, 2);
    assert.equal(c.sources[0].id, first.id);
    assert.equal(c.activeId, second.id);
  });

  test('activate switches without dropping sources', () => {
    const c = LoupeCase.create();
    const first = LoupeCase.replaceRoot(c, { name: 'a.txt' });
    LoupeCase.addRoot(c, { name: 'b.eml' });
    assert.equal(LoupeCase.activate(c, first.id).name, 'a.txt');
    assert.equal(c.sources.length, 2);
    assert.equal(LoupeCase.activate(c, 99), null);
  });

  test('addRoot caps the investigation', () => {
    const c = LoupeCase.create();
    LoupeCase.replaceRoot(c, { name: '0' });
    for (let i = 1; i <= LoupeCase.MAX_ROOTS + 2; i++) {
      LoupeCase.addRoot(c, { name: String(i) });
    }
    assert.equal(c.sources.length, LoupeCase.MAX_ROOTS);
    assert.equal(LoupeCase.active(c).name, String(LoupeCase.MAX_ROOTS + 2));
  });

  test('clear forgets every file', () => {
    const c = LoupeCase.create();
    LoupeCase.replaceRoot(c, { name: 'a.txt' });
    LoupeCase.clear(c);
    assert.equal(c.sources.length, 0);
    assert.equal(c.activeId, null);
  });

  test('remove drops one file and clears active when it was showing', () => {
    const c = LoupeCase.create();
    const first = LoupeCase.replaceRoot(c, { name: 'a.txt' });
    const second = LoupeCase.addRoot(c, { name: 'b.eml' });
    assert.equal(LoupeCase.remove(c, second.id).name, 'b.eml');
    assert.equal(c.sources.length, 1);
    assert.equal(c.activeId, null);
    assert.equal(LoupeCase.remove(c, first.id).name, 'a.txt');
    assert.equal(c.sources.length, 0);
  });

  test('addRoot records the file it evicts', () => {
    const c = LoupeCase.create();
    LoupeCase.replaceRoot(c, { name: '0' });
    for (let i = 1; i <= LoupeCase.MAX_ROOTS; i++) {
      LoupeCase.addRoot(c, { name: String(i) });
    }
    assert.equal(c._lastEvicted.name, '0');
    assert.equal(c.sources.length, LoupeCase.MAX_ROOTS);
    assert.equal(LoupeCase.active(c).name, String(LoupeCase.MAX_ROOTS));
  });

  test('findByFile matches name, size, and mtime', () => {
    const c = LoupeCase.create();
    const file = { name: 'a.txt', size: 12, lastModified: 9 };
    const src = LoupeCase.replaceRoot(c, { name: 'a.txt', file });
    assert.equal(LoupeCase.findByFile(c, file).id, src.id);
    assert.equal(LoupeCase.findByFile(c, { name: 'a.txt', size: 12, lastModified: 8 }), null);
    assert.equal(LoupeCase.findByFile(c, { name: 'Dropped files', size: 0, lastModified: 0 }), null);
  });
});
