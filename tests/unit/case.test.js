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

  test('peerMap names the other file that shares an indicator', () => {
    const c = LoupeCase.create();
    const a = LoupeCase.replaceRoot(c, { name: 'mail.eml' });
    a.findings = { externalRefs: [{ url: 'https://evil.example/a' }, { url: '1.2.3.4' }] };
    const b = LoupeCase.addRoot(c, { name: 'dropper.js' });
    b.findings = { interestingStrings: [{ value: '1.2.3.4' }] };
    const map = LoupeCase.peerMap(c, b.id);
    const peers = map.get(LoupeCase.normIoc('1.2.3.4'));
    assert.equal(peers.length, 1);
    assert.equal(peers[0].name, 'mail.eml');
    assert.equal(map.has(LoupeCase.normIoc('https://evil.example/a')), true);
    assert.equal(LoupeCase.peerMap(c, a.id).has(LoupeCase.normIoc('https://evil.example/a')), false);
  });

  test('worthIndexing keeps hosts and drops timestamps', () => {
    assert.equal(LoupeCase.worthIndexing('10.1.2.3'), true);
    assert.equal(LoupeCase.worthIndexing('evil.example'), true);
    assert.equal(LoupeCase.worthIndexing('a@b.co'), true);
    assert.equal(LoupeCase.worthIndexing('2024-01-02T03:04:05Z'), false);
    assert.equal(LoupeCase.worthIndexing('alice'), false);
    const bag = LoupeCase.bag(['10.1.2.3', '10.1.2.3', 'x']);
    assert.equal(bag.externalRefs.length, 1);
    assert.equal(bag.externalRefs[0].url, '10.1.2.3');
  });

  test('peerMap ignores short values and the active file', () => {
    const c = LoupeCase.create();
    const a = LoupeCase.replaceRoot(c, { name: 'a.txt' });
    a.findings = { externalRefs: [{ url: 'ab' }] };
    LoupeCase.addRoot(c, { name: 'b.txt' });
    assert.equal(LoupeCase.peerMap(c, c.activeId).size, 0);
  });
});
