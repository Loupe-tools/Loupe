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
    W.stash(ws, entries[0], { kind: 'timeline', sources: [] });
    for (const e of entries.slice(1)) W.stash(ws, e, { kind: 'analyser' });
    assert.equal(entries[0].view.kind, 'timeline');
    assert.equal(entries.filter(e => e.view).length, W.MAX_LIVE_VIEWS + 1);
  });

  test('a drilled timeline snapshot counts against the cap', () => {
    const { ws, entries } = filled(W.MAX_LIVE_VIEWS + 1);
    W.stash(ws, entries[0], { kind: 'timeline', sources: [], navStack: [{}] });
    for (const e of entries.slice(1)) W.stash(ws, e, { kind: 'analyser' });
    assert.equal(entries[0].view, null);
    assert.equal(entries.filter(e => e.view).length, W.MAX_LIVE_VIEWS);
  });

  test('add without activating keeps the shown entry and never evicts it', () => {
    const { ws, entries } = filled(W.MAX_ENTRIES);
    W.activate(ws, entries[0].id);
    const { entry, evicted } = W.add(ws, { name: 'hidden' }, { activate: false });
    assert.equal(ws.activeId, entries[0].id);
    assert.equal(evicted.name, '1');
    assert.ok(ws.entries.includes(entry));
  });

  test('a timeline entry takes its file and name from the first source', () => {
    const ws = W.create();
    const a = { name: 'a.csv', size: 1, lastModified: 1 };
    const b = { name: 'b.log', size: 2, lastModified: 1 };
    const { entry } = W.add(ws, { kind: 'timeline', sources: [{ file: a }, { file: b, enabled: false }] });
    assert.equal(entry.file, a);
    assert.equal(entry.name, 'a.csv');
    assert.deepEqual(entry.sources.map(s => s.enabled), [true, false]);
    assert.deepEqual(W.entryFiles(entry), [a, b]);
  });

  test('findByFile prefers an own file, then a timeline that merged it', () => {
    const ws = W.create();
    const a = { name: 'a.csv', size: 1, lastModified: 1 };
    const b = { name: 'b.log', size: 2, lastModified: 1 };
    const merged = W.add(ws, { kind: 'timeline', sources: [{ file: a }, { file: b }] }).entry;
    assert.equal(W.findByFile(ws, { name: 'b.log', size: 2, lastModified: 1 }).id, merged.id);
    const own = W.add(ws, { name: 'b.log', file: b }).entry;
    assert.equal(W.findByFile(ws, b).id, own.id);
  });

  test('findBySources matches the same set in any order', () => {
    const ws = W.create();
    const a = { name: 'a.csv', size: 1, lastModified: 1 };
    const b = { name: 'b.log', size: 2, lastModified: 1 };
    const c = { name: 'c.log', size: 3, lastModified: 1 };
    const { entry } = W.add(ws, { kind: 'timeline', sources: [{ file: a }, { file: b }] });
    assert.equal(W.findBySources(ws, [b, a]).id, entry.id);
    assert.equal(W.findBySources(ws, [a]), null);
    assert.equal(W.findBySources(ws, [a, b, c]), null);
  });

  test('dropping a snapshot calls onDropView', () => {
    const dropped = [];
    const ws = W.create({ onDropView: v => dropped.push(v) });
    const { entry } = W.add(ws, { name: 'a' });
    const view = { kind: 'timeline', sources: [], live: {} };
    W.stash(ws, entry, view);
    W.remove(ws, entry.id);
    assert.deepEqual(dropped, [view]);
  });

  test('only MAX_LIVE_TIMELINES hidden timelines keep their view; the file lists stay', () => {
    const dropped = [];
    const ws = W.create({ onDropView: v => dropped.push(v.live) });
    const entries = [W.add(ws, { name: 'a' }).entry, W.add(ws, { name: 'b' }).entry];
    const liveA = { id: 'A' };
    const liveB = { id: 'B' };
    W.stash(ws, entries[0], { kind: 'timeline', sources: [], live: liveA });
    W.stash(ws, entries[1], { kind: 'timeline', sources: [], live: liveB });
    assert.equal(W.MAX_LIVE_TIMELINES, 1);
    assert.equal(entries[0].view.live, null);
    assert.equal(entries[0].view.kind, 'timeline');
    assert.equal(entries[1].view.live, liveB);
    assert.deepEqual(dropped, [liveA]);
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
