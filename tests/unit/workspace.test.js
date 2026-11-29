'use strict';
// LoupeWorkspace is the open-file list. Adding shows the new file;
// removing drops it. Nothing here touches the DOM.

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle');

const { LoupeWorkspace: W } = loadModules(['src/workspace.js'], { expose: ['LoupeWorkspace'] });

function filled(n) {
  const ws = W.create();
  const out = [];
  for (let i = 0; i < n; i++) out.push(W.add(ws, { name: String(i) }).entry);
  return { ws, entries: out };
}

describe('LoupeWorkspace', () => {
  test('create starts empty', () => {
    const ws = W.create();
    assert.equal(ws.entries.length, 0);
    assert.equal(W.active(ws), null);
  });

  test('add keeps earlier entries and activates the new one', () => {
    const { ws, entries } = filled(2);
    assert.equal(ws.entries.length, 2);
    assert.equal(W.active(ws).id, entries[1].id);
  });

  test('activate switches without dropping entries', () => {
    const { ws, entries } = filled(2);
    assert.equal(W.activate(ws, entries[0].id).name, '0');
    assert.equal(ws.entries.length, 2);
    assert.equal(W.activate(ws, 99), null);
    assert.equal(W.active(ws).name, '0');
  });

  test('add evicts the oldest entry when full', () => {
    const { ws } = filled(W.MAX_ENTRIES);
    const { entry, evicted } = W.add(ws, { name: 'new' });
    assert.equal(evicted.name, '0');
    assert.equal(ws.entries.length, W.MAX_ENTRIES);
    assert.equal(W.active(ws).id, entry.id);
  });

  test('remove drops one entry and clears active when it was showing', () => {
    const { ws, entries } = filled(2);
    assert.equal(W.remove(ws, entries[1].id).name, '1');
    assert.equal(ws.activeId, null);
    assert.equal(W.remove(ws, 99), null);
    assert.equal(ws.entries.length, 1);
  });

  test('clear forgets every entry', () => {
    const { ws } = filled(3);
    W.clear(ws);
    assert.equal(ws.entries.length, 0);
    assert.equal(ws.activeId, null);
  });

  test('stash keeps only the most recent analyser snapshots', () => {
    const { ws, entries } = filled(W.MAX_LIVE_VIEWS + 2);
    for (const e of entries) W.stash(ws, e, { kind: 'analyser' });
    const live = entries.filter(e => e.view);
    assert.equal(live.length, W.MAX_LIVE_VIEWS);
    assert.deepEqual(live.map(e => e.name), entries.slice(-W.MAX_LIVE_VIEWS).map(e => e.name));
  });

  test('timeline snapshots do not count against the analyser cap', () => {
    const { ws, entries } = filled(W.MAX_LIVE_VIEWS + 1);
    W.stash(ws, entries[0], { kind: 'timeline', files: [] });
    for (const e of entries.slice(1)) W.stash(ws, e, { kind: 'analyser' });
    assert.equal(entries[0].view.kind, 'timeline');
    assert.equal(entries.filter(e => e.view).length, W.MAX_LIVE_VIEWS + 1);
  });

  test('a drilled timeline snapshot counts against the cap', () => {
    const { ws, entries } = filled(W.MAX_LIVE_VIEWS + 1);
    W.stash(ws, entries[0], { kind: 'timeline', files: [], navStack: [{}] });
    for (const e of entries.slice(1)) W.stash(ws, e, { kind: 'analyser' });
    assert.equal(entries[0].view, null);
    assert.equal(entries.filter(e => e.view).length, W.MAX_LIVE_VIEWS);
  });

  test('findByFile matches name, size, and mtime', () => {
    const ws = W.create();
    const file = { name: 'a.txt', size: 12, lastModified: 9 };
    const { entry } = W.add(ws, { name: 'a.txt', file });
    assert.equal(W.findByFile(ws, file).id, entry.id);
    assert.equal(W.findByFile(ws, { name: 'a.txt', size: 12, lastModified: 8 }), null);
    assert.equal(W.findByFile(ws, { name: 'Dropped files', size: 0, lastModified: 0 }), null);
  });
});
