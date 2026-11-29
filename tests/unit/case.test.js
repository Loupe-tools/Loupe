'use strict';
// LoupeCase is the investigation index. Opening replaces it. Adding
// keeps the previous files. Nothing here touches the DOM.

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
});
