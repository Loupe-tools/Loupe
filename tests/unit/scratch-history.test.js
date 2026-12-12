'use strict';
// scratch-history.test.js — the scratchpad's undo history
// (src/scratch-recipe.js, "History"): a round trip through every kind of
// entry the view records, redo after undo, the two bounds and what the
// byte bound counts, a replaced input put back by its own entry and by
// no other, bursts, and the live step objects kept across a restore.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadScratch } = require('../helpers/scratch-modules.js');

const { ScratchOps: O, ScratchRecipe: R, PARSER_LIMITS } = loadScratch();
const T = (s) => O.text(s);

function recipe(input, steps) {
  const r = R.create(T(input));
  for (const s of steps) R.addStep(r, s.op, s.params || {}, null, { scope: s.scope || null, edit: s.edit || null, enabled: s.enabled !== false });
  return r;
}

// The steps as plain data, with their ids.
const state = (r) => JSON.parse(JSON.stringify(r.steps.map(s => ({ id: s.id, op: s.op, params: s.params, enabled: s.enabled, scope: s.scope, edit: s.edit }))));

// What an entry holds, counted here the way the history says it counts.
function holds(v) {
  if (typeof v === 'string') return 2 * v.length;
  if (v === null || typeof v !== 'object') return 16;
  if (v instanceof Uint8Array) return 16 + v.length;
  if (Array.isArray(v)) return 16 + v.reduce((n, x) => n + holds(x), 0);
  if (Object.prototype.toString.call(v) !== '[object Object]') return 16;
  return 16 + Object.keys(v).reduce((n, k) => n + 2 * k.length + holds(v[k]), 0);
}
function entryBytes(e) {
  let n = 16 + 2 * e.label.length;
  for (const s of e.steps) n += 16 + holds(s.op) + holds(s.params) + holds(s.scope) + holds(s.edit);
  if ('input' in e) n += 16 + (O.isBytes(e.input) ? e.input.bytes.length : 2 * e.input.text.length);
  return n;
}
function checkCount(h) {
  const sum = [...h.past, ...h.future].reduce((n, e) => n + entryBytes(e), 0);
  assert.equal(h.bytes, sum, 'h.bytes is what the entries hold');
  assert.ok(h.past.length + h.future.length <= R.HISTORY_MAX);
  assert.ok(h.bytes <= PARSER_LIMITS.SCRATCH_HISTORY_BYTES);
}

// Make `change` with an entry recorded before it, then undo, redo and
// undo again: the steps are as before, as after, as before.
function roundTrip(r, h, label, change, opts) {
  const before = state(r);
  const input0 = r.input;
  const rec = R.record(h, r, label, opts);
  assert.equal(rec.kept, true);
  change();
  const after = state(r);
  const input1 = r.input;
  assert.ok(JSON.stringify(after) !== JSON.stringify(before) || input1 !== input0, label + ': the change changes something');
  const u = R.undo(h, r);
  assert.equal(u.label, label);
  assert.deepEqual(state(r), before, label + ': undo');
  assert.equal(r.input, input0);
  const d = R.redo(h, r);
  assert.equal(d.label, label);
  assert.deepEqual(state(r), after, label + ': redo');
  assert.equal(r.input, input1);
  R.undo(h, r);
  assert.deepEqual(state(r), before, label + ': undo after redo');
  R.redo(h, r);
  assert.deepEqual(state(r), after);
  checkCount(h);
}

test('a round trip through every kind of entry', async () => {
  const r = recipe('aGVsbG8=', [{ op: 'from-base64' }, { op: 'reverse' }, { op: 'xor-brute' }]);
  const h = R.history();
  const [a, b, c] = r.steps;
  roundTrip(r, h, 'add step', () => R.addStep(r, 'case', { to: 'upper' }, 1));
  roundTrip(r, h, 'remove step', () => R.removeStep(r, b.id));
  roundTrip(r, h, 'move step', () => R.moveStep(r, c.id, -1));
  roundTrip(r, h, 'turn off', () => { a.enabled = false; });
  roundTrip(r, h, 'auto', () => { R.addStep(r, 'url-decode', {}, 1); R.addStep(r, 'reverse', {}, 2); });
  roundTrip(r, h, 'xor candidate', () => { c.op = 'xor'; c.params = O.defaults(O.BY_ID.get('xor'), { key: '4a', keyFormat: 'hex' }); });
  roundTrip(r, h, 'parameter', () => { c.params.key = '4b'; });
  const res = await R.run(r);
  const i = R.indexOf(r, a.id);
  const out = O.asText(res[i].value);
  roundTrip(r, h, 'hand edit', () => R.recordEdit(a, out, 'X' + out));
  roundTrip(r, h, 'undo of a hand edit', () => R.undoEdit(a));
  R.recordEdit(a, out, out + 'Y');
  roundTrip(r, h, 'revert', () => { a.edit = null; });
  roundTrip(r, h, 'replace the input', () => { r.input = T('other'); }, { input: true });
  assert.equal(h.past.length, 11);
});

test('restoring keeps the live step objects; a removed step comes back with its id, params and hand edit', () => {
  const r = recipe('abc', [{ op: 'reverse' }, { op: 'xor', params: { key: 'k1' } }, { op: 'case' }]);
  const h = R.history();
  const [a, x, c] = r.steps;
  R.recordEdit(x, 'abc', 'abcd');
  const xs = state(r)[1];
  R.record(h, r, 'remove step 2');
  R.removeStep(r, x.id);
  R.record(h, r, 'param');
  c.params.to = 'upper';
  R.undo(h, r);
  assert.equal(r.steps[1], c, 'the live object is kept');
  assert.equal(c.params.to, 'lower');
  R.undo(h, r);
  assert.equal(r.steps[0], a);
  assert.equal(r.steps[2], c);
  assert.deepEqual(state(r)[1], xs);
  assert.equal(r.steps[1].id, x.id);
  // New steps never take an id the history can bring back.
  assert.ok(R.addStep(r, 'reverse', {}).id > c.id);
});

test('an entry is a copy: changing the steps after it does not change it', () => {
  const r = recipe('abc', [{ op: 'xor', params: { key: 'k1' } }]);
  const h = R.history();
  R.record(h, r, 'p');
  r.steps[0].params.key = 'k2';
  r.steps[0].edit = { splices: [{ at: 0, del: '', ins: 'Q', pre: '' }] };
  R.record(h, r, 'q');
  r.steps[0].edit.splices[0].ins = 'QQ';
  R.undo(h, r);
  assert.equal(r.steps[0].edit.splices[0].ins, 'Q');
  R.undo(h, r);
  assert.equal(r.steps[0].params.key, 'k1');
  assert.equal(r.steps[0].edit, null);
});

test('redo after undo, and a new change empties redo', () => {
  const r = recipe('abc', []);
  const h = R.history();
  for (const op of ['reverse', 'case', 'url-decode']) { R.record(h, r, 'add ' + op); R.addStep(r, op, {}); }
  R.undo(h, r);
  R.undo(h, r);
  assert.deepEqual([...r.steps.map(s => s.op)], ['reverse']);
  assert.equal(h.future.length, 2);
  assert.equal(R.redo(h, r).label, 'add case');
  assert.deepEqual([...r.steps.map(s => s.op)], ['reverse', 'case']);
  R.record(h, r, 'add whitespace');
  R.addStep(r, 'whitespace', {});
  assert.equal(h.future.length, 0);
  assert.equal(R.redo(h, r), null);
  checkCount(h);
  // Nothing left to undo: null, and the recipe is untouched.
  while (R.undo(h, r));
  assert.equal(r.steps.length, 0);
  assert.equal(R.undo(h, r), null);
  assert.equal(h.bytes, [...h.future].reduce((n, e) => n + entryBytes(e), 0));
});

test('a replaced input: its entry puts it back; no other entry touches the input', () => {
  const r = recipe('first', [{ op: 'reverse' }]);
  const h = R.history();
  const first = r.input;
  R.record(h, r, 'add');
  R.addStep(r, 'case', {});
  R.record(h, r, 'replace the input', { input: true });
  const bytes = O.bytes(new Uint8Array([1, 2, 3]));
  r.input = bytes;
  // Typed into the input: no entry.
  const typed = T('typed');
  r.input = typed;
  R.record(h, r, 'remove');
  R.removeStep(r, r.steps[1].id);
  // Only the input's entry holds an input.
  assert.deepEqual([...h.past.map(e => 'input' in e)], [false, true, false]);
  R.undo(h, r);
  assert.equal(r.input, typed, 'undoing a step change leaves the typed input');
  R.undo(h, r);
  assert.equal(r.input, first, 'the input it replaced, by reference');
  R.undo(h, r);
  assert.equal(r.input, first, 'an entry for a step leaves the input');
  assert.equal(r.steps.length, 1);
  R.redo(h, r);
  assert.equal(r.input, first);
  assert.equal(r.steps.length, 2);
  R.redo(h, r);
  assert.equal(r.input, typed, 'redo puts back the input that undo replaced');
  R.redo(h, r);
  assert.equal(r.input, typed);
  assert.equal(r.steps.length, 1);
  checkCount(h);
  // Undo again: the replaced input is back once more.
  R.undo(h, r);
  R.undo(h, r);
  assert.equal(r.input, first);
  assert.ok(O.isBytes(bytes));
});

test('bounds: at most HISTORY_MAX entries, the oldest go', () => {
  const r = recipe('abc', []);
  const h = R.history();
  for (let i = 0; i < 130; i++) { R.record(h, r, 'add ' + i); R.addStep(r, 'reverse', {}); if (r.steps.length >= 90) R.removeStep(r, r.steps[0].id); }
  assert.equal(h.past.length, R.HISTORY_MAX);
  assert.equal(h.past[0].label, 'add 30');
  checkCount(h);
  // Undo all the way: 100 undos, then nothing.
  let n = 0;
  while (R.undo(h, r)) n++;
  assert.equal(n, R.HISTORY_MAX);
  assert.equal(h.future.length, R.HISTORY_MAX);
  checkCount(h);
});

test('bounds: the byte budget counts parameters, hand edits, scopes and labels, not only inputs', () => {
  const MB = 1024 * 1024;
  const budget = PARSER_LIMITS.SCRATCH_HISTORY_BYTES;
  assert.equal(budget, 64 * MB);
  // A 4 M-character parameter: 8 MB an entry, so eight entries fit.
  const big = 'k'.repeat(4 * MB);
  const r = recipe('abc', [{ op: 'xor', params: { key: big } }]);
  const h = R.history();
  for (let i = 0; i < 20; i++) { R.record(h, r, 'param ' + i); r.steps[0].params.keyFormat = i % 2 ? 'hex' : 'text'; }
  checkCount(h);
  assert.equal(h.past.length, 7, 'eight would pass the budget with the labels and the rest');
  assert.equal(h.past[0].label, 'param 13');
  // Hand edits and a scope's text count the same way.
  const r2 = recipe('abc', [{ op: 'reverse', scope: { start: 0, end: 1, text: 's'.repeat(2 * MB), mode: 'replace' }, edit: { splices: [{ at: 0, del: 'd'.repeat(MB), ins: 'i'.repeat(MB), pre: '' }] } }]);
  const h2 = R.history();
  R.record(h2, r2, 'x');
  checkCount(h2);
  assert.ok(h2.bytes > 8 * MB && h2.bytes < 8 * MB + 1024);
  // A byte input replaced counts its bytes; a text input two a unit.
  const r3 = R.create(O.bytes(new Uint8Array(3 * MB)));
  const h3 = R.history();
  R.record(h3, r3, 'in', { input: true });
  r3.input = T('t'.repeat(MB));
  R.record(h3, r3, 'in', { input: true });
  checkCount(h3);
  assert.ok(h3.past[0].bytes >= 3 * MB && h3.past[1].bytes >= 2 * MB);
});

test('bounds: an entry that does not fit alone is not kept, nor any before it, and record says so', () => {
  const MB = 1024 * 1024;
  const r = recipe('abc', [{ op: 'reverse' }]);
  const h = R.history();
  R.record(h, r, 'add');
  R.addStep(r, 'case', {});
  // 33 M characters: 66 MB as the history counts, over 64 MiB.
  r.steps[0].params.huge = 'h'.repeat(33 * MB);
  const rec = R.record(h, r, 'too big');
  assert.equal(rec.kept, false);
  assert.equal(h.past.length, 0);
  assert.equal(h.bytes, 0);
  assert.equal(R.undo(h, r), null, 'nothing undoes the add without the change after it');
  // The next change that fits is kept again.
  delete r.steps[0].params.huge;
  assert.equal(R.record(h, r, 'small').kept, true);
  checkCount(h);
  // A replaced input over the budget alone: the same.
  const r2 = R.create(O.bytes(new Uint8Array(65 * MB)));
  const h2 = R.history();
  assert.equal(R.record(h2, r2, 'replace', { input: true }).kept, false);
  assert.equal(h2.past.length, 0);
});

// An undo costs no undo entry: its redo entry is kept only beside
// everything the history holds, and no undo entry goes to make room for
// it (one Ctrl+Z must not wipe the changes before it). This test held
// the earlier rule, "undo makes room for its redo entry"; it now holds
// that one.
test('bounds: undo keeps its redo entry only beside every entry; one that cannot fit empties redo and says so', () => {
  const MB = 1024 * 1024;
  const r = recipe('abc', [{ op: 'reverse' }]);
  const h = R.history();
  // 20 entries of a small recipe, then a change that makes it 40 MB.
  for (let i = 0; i < 20; i++) { R.record(h, r, 'p' + i); r.steps[0].params.by = i % 2 ? 'lines' : 'chars'; }
  R.record(h, r, 'big');
  r.steps[0].params.x = 'x'.repeat(20 * MB);
  R.record(h, r, 'big again');
  r.steps[0].params.y = 'y'.repeat(4 * MB);
  // Undoing 'big again' keeps 48 MB of recipe for redo: it fits beside
  // the undo entries left, and none of them goes.
  const u = R.undo(h, r);
  assert.equal(u.kept, true);
  assert.equal(u.dropped, 0);
  checkCount(h);
  assert.equal(h.past.length, 21);
  assert.equal(h.future.length, 1);
  R.redo(h, r);
  checkCount(h);
  assert.equal(h.past.length, 22);
  // The same with 20 M characters more in the recipe: the redo entry
  // (88 MB) is over the budget; it goes, and every undo entry stays.
  r.steps[0].params.z = 'z'.repeat(20 * MB);
  const u1 = R.undo(h, r);
  assert.equal(u1.kept, false);
  assert.equal(u1.lost, 0);
  assert.equal(h.past.length, 21);
  checkCount(h);
  // An entry for redo bigger than the budget alone is not kept.
  const r2 = recipe('abc', [{ op: 'reverse' }]);
  const h2 = R.history();
  R.record(h2, r2, 'huge');
  r2.steps[0].params.h = 'h'.repeat(33 * MB);
  const u2 = R.undo(h2, r2);
  assert.equal(u2.kept, false);
  assert.equal(h2.future.length, 0);
  assert.equal(r2.steps[0].params.h, undefined);
  checkCount(h2);
});

// The shape of an undo that once emptied the undo list: small entries,
// a removed step with its hand edit, then three inputs loaded (30 MiB,
// 1 byte, 40 MiB). Undoing the last load would keep a redo entry of
// 40 MiB beside an undo entry of 30 MiB: it does not fit beside them,
// so it goes (said: kept false) and every undo entry stays.
test('bounds: an undo whose redo entry fits alone but not beside the undo entries drops it, not them', () => {
  const M = 1024 * 1024;
  const r = recipe('hello', [{ op: 'case', params: { to: 'upper' } }, { op: 'reverse' }]);
  const h = R.history();
  R.record(h, r, 'hand edit of step 1', { about: r.steps[0].id, at: 0 });
  R.recordEdit(r.steps[0], 'HELLO', 'HELLO MY HAND EDIT');
  const edited = state(r);
  R.record(h, r, 'remove step 1', { about: r.steps[0].id, at: 0 });
  R.removeStep(r, r.steps[0].id);
  const X = O.bytes(new Uint8Array(30 * M)), Y = O.bytes(new Uint8Array(1)), Z = O.bytes(new Uint8Array(40 * M));
  for (const v of [X, Y, Z]) {
    assert.equal(R.record(h, r, 'replace the input', { input: true }).kept, true);
    r.input = v;
  }
  const before = h.past.map(e => e);
  checkCount(h);
  const u = R.undo(h, r);
  assert.equal(u.kept, false, 'the redo entry is not kept, and the undo says so');
  assert.equal(u.lost, 0);
  assert.equal(u.dropped, 0);
  assert.equal(r.input, Y);
  assert.deepEqual(h.past, before.slice(0, -1), 'the undo list is the one before less the entry undone');
  assert.equal(h.future.length, 0);
  checkCount(h);
  // Every change before it can still be undone: the removed step comes
  // back with its hand edit.
  R.undo(h, r); R.undo(h, r);
  assert.equal(r.input.text, 'hello');
  R.undo(h, r);
  assert.deepEqual(state(r), edited);
  checkCount(h);
});

// A redo and a new change may drop the oldest undo entries to make room
// for the entry they keep; what the byte budget drops is counted in the
// result (`dropped`), so that the view can say it. The bound of entries
// drops one for one and is not counted.
test('bounds: a redo and a record that drop old entries by the byte budget say how many; by the entry bound, none', () => {
  const M = 1024 * 1024;
  // record: remove a step, load 30 MiB, load 40 MiB (its entry holds the
  // 30), then 1 byte (its entry holds the 40): 70 MiB, the oldest go.
  const r = recipe('hello', [{ op: 'reverse' }]);
  const h = R.history();
  R.record(h, r, 'add'); R.addStep(r, 'case', {});
  R.record(h, r, 'remove step 1'); r.steps.shift();
  const ld = (n) => { const res = R.record(h, r, 'replace the input', { input: true }); r.input = O.bytes(new Uint8Array(n)); return res; };
  assert.equal(ld(30 * M).dropped, 0);
  assert.equal(ld(40 * M).dropped, 0);
  const w = ld(1);
  assert.equal(w.kept, true);
  assert.equal(w.dropped, 4, 'add, remove step 1 and the first two loads go');
  assert.deepEqual(Array.from(h.past, e => e.label), ['replace the input']);
  checkCount(h);

  // redo: three loads (15 M characters, 'b', 'c'), the last undone,
  // then 40 MiB typed in the input (no entry). Redoing the load keeps an
  // undo entry holding the 40 MiB: it fits beside the redo entries
  // (none), not beside the 30 MiB undo entry below it, which goes with
  // every entry older than it.
  const r2 = recipe('hello', [{ op: 'reverse' }]);
  const h2 = R.history();
  R.record(h2, r2, 'add'); R.addStep(r2, 'case', {});
  for (const v of [T('a'.repeat(15 * M)), T('b'), T('c')]) { R.record(h2, r2, 'replace the input', { input: true }); r2.input = v; }
  assert.equal(R.undo(h2, r2).kept, true);
  assert.equal(h2.past.length, 3);
  r2.input = O.bytes(new Uint8Array(40 * M));
  const d = R.redo(h2, r2);
  assert.equal(d.kept, true);
  assert.equal(d.dropped, 3, 'add and the first two loads go below the entry kept');
  assert.equal(r2.input.text, 'c');
  assert.deepEqual(Array.from(h2.past, e => e.label), ['replace the input']);
  assert.equal(h2.past[0].input.bytes.length, 40 * M);
  checkCount(h2);

  // The bound of entries: one out for one in, and nothing counted.
  const r3 = recipe('abc', []);
  const h3 = R.history();
  let n = 0;
  for (let i = 0; i < R.HISTORY_MAX + 5; i++) { n += R.record(h3, r3, 'add ' + i).dropped; R.addStep(r3, 'reverse', {}); if (r3.steps.length >= 90) R.removeStep(r3, r3.steps[0].id); }
  assert.equal(h3.past.length, R.HISTORY_MAX);
  assert.equal(n, 0);
  R.undo(h3, r3);
  assert.equal(R.redo(h3, r3).dropped, 0);
  assert.equal(h3.past.length, R.HISTORY_MAX);
  checkCount(h3);
});

// An undo or redo whose own entry cannot be kept costs nothing that fits:
// it drops that entry and those behind it on its side, never an entry of
// the other side, and says how many went.
test('bounds: an undo whose redo entry cannot be kept keeps every undo entry', () => {
  const M = 1024 * 1024;
  const r = recipe('hello', [{ op: 'reverse' }, { op: 'case', params: { to: 'upper' } }]);
  const h = R.history();
  const s0 = state(r);
  R.record(h, r, 'turn off step 1'); r.steps[0].enabled = false;
  const s1 = state(r);
  R.record(h, r, 'remove step 2', { about: r.steps[1].id, at: 1 }); R.removeStep(r, r.steps[1].id);
  const s2 = state(r);
  // Two inputs of 17 M characters (34 MiB as counted) loaded one after
  // the other: the second load's entry holds the first.
  R.record(h, r, 'replace the input', { input: true }); r.input = T('a'.repeat(17 * M));
  R.record(h, r, 'replace the input', { input: true }); r.input = T('b'.repeat(17 * M));
  assert.equal(h.past.length, 4);
  checkCount(h);
  const u1 = R.undo(h, r);
  assert.equal(u1.kept, true);
  assert.equal(h.future.length, 1);
  // Its redo entry (the first input) does not fit beside the one for
  // the second: both go, and the undo says one more went with it.
  const u2 = R.undo(h, r);
  assert.equal(u2.kept, false);
  assert.deepEqual(Array.from(h.past, e => e.label), ['turn off step 1', 'remove step 2'], 'the undo entries that fit stay');
  assert.equal(u2.lost, 1);
  assert.equal(r.input.text, 'hello');
  assert.equal(h.future.length, 0);
  checkCount(h);
  assert.deepEqual(state(r), s2);
  R.undo(h, r);
  assert.deepEqual(state(r), s1, 'the removed step comes back');
  R.undo(h, r);
  assert.deepEqual(state(r), s0);
  checkCount(h);

  // A redo entry over the budget alone (an input of 65 MiB): it goes,
  // nothing else does.
  const r2 = recipe('hello', [{ op: 'reverse' }]);
  const h2 = R.history();
  for (let i = 0; i < 5; i++) { R.record(h2, r2, 'add ' + i); R.addStep(r2, 'reverse', {}); }
  R.record(h2, r2, 'replace the input', { input: true });
  r2.input = O.bytes(new Uint8Array(65 * M));
  const u3 = R.undo(h2, r2);
  assert.equal(u3.kept, false);
  assert.equal(h2.past.length, 5);
  assert.equal(u3.lost, 0);
  assert.equal(h2.future.length, 0);
  checkCount(h2);
  for (let i = 4; i >= 0; i--) assert.equal(R.undo(h2, r2).label, 'add ' + i);
  assert.equal(r2.steps.length, 1);
});

test('bounds: a redo whose undo entry cannot be kept keeps every redo entry', () => {
  const M = 1024 * 1024;
  const r = recipe('hello', [{ op: 'reverse' }]);
  const h = R.history();
  R.record(h, r, 'add step 2'); R.addStep(r, 'case', { to: 'upper' });
  R.record(h, r, 'add step 3'); R.addStep(r, 'reverse', {});
  // Inputs of 15 M characters (30 MiB as counted), then a small one.
  const A = T('a'.repeat(15 * M)), B = T('b'.repeat(15 * M)), C = T('c');
  for (const v of [A, B, C]) { R.record(h, r, 'replace the input', { input: true }); r.input = v; }
  checkCount(h);
  for (let i = 0; i < 3; i++) assert.equal(R.undo(h, r).kept, true);
  assert.equal(r.input.text, 'hello');
  assert.equal(h.past.length, 2);
  assert.equal(h.future.length, 3);
  checkCount(h);
  // Typing in the input makes no entry: 18 M characters typed, then a
  // redo. Its undo entry (holding what was typed) does not fit beside
  // the redo entries that are left: it goes, and so do the undo entries
  // below it, which cannot be reached without it; the redo entries stay.
  r.input = T('t'.repeat(18 * M));
  const d1 = R.redo(h, r);
  assert.equal(d1.kept, false);
  assert.equal(d1.lost, 2);
  assert.equal(r.input, A);
  assert.equal(h.past.length, 0);
  assert.equal(h.future.length, 2);
  checkCount(h);
  // The redo entries are all there.
  assert.equal(R.redo(h, r).kept, true);
  assert.equal(r.input, B);
  assert.equal(R.redo(h, r).kept, true);
  assert.equal(r.input, C);
  assert.equal(r.steps.length, 3);
  checkCount(h);

  // An undo entry over the budget alone: it goes with the undo entries.
  const r2 = recipe('hello', [{ op: 'reverse' }]);
  const h2 = R.history();
  R.record(h2, r2, 'add'); R.addStep(r2, 'reverse', {});
  R.record(h2, r2, 'replace the input', { input: true }); r2.input = T('x');
  R.record(h2, r2, 'add again'); R.addStep(r2, 'reverse', {});
  R.undo(h2, r2); R.undo(h2, r2);
  r2.input = O.bytes(new Uint8Array(65 * M));
  const d2 = R.redo(h2, r2);
  assert.equal(d2.kept, false);
  assert.equal(d2.lost, 1);
  assert.equal(h2.past.length, 0);
  assert.equal(h2.future.length, 1);
  assert.equal(R.redo(h2, r2).label, 'add again');
  assert.equal(r2.steps.length, 3);
  checkCount(h2);
});

test('a burst of changes to one field is one entry; anything else ends it', () => {
  const r = recipe('abc', [{ op: 'xor', params: { key: '' } }, { op: 'reverse' }]);
  const h = R.history();
  const x = r.steps[0];
  for (const k of ['a', 'ab', 'abc']) { assert.equal(R.record(h, r, 'key', { burst: 'p:1:key' }).kept, true); x.params.key = k; }
  assert.equal(h.past.length, 1);
  R.endBurst(h, 'p:1:key');
  R.record(h, r, 'key', { burst: 'p:1:key' });
  x.params.key = 'abcd';
  assert.equal(h.past.length, 2);
  R.record(h, r, 'other');
  R.record(h, r, 'key', { burst: 'p:1:key' });
  assert.equal(h.past.length, 4);
  R.undo(h, r);
  // An undo ends it too.
  R.record(h, r, 'key', { burst: 'p:1:key' });
  assert.equal(h.past.length, 4);
  R.undo(h, r);
  R.undo(h, r);
  R.undo(h, r);
  assert.equal(x.params.key, 'abc');
  R.undo(h, r);
  assert.equal(x.params.key, '');
  // endBurst of another key leaves the burst alone.
  R.record(h, r, 'k', { burst: 'b' });
  R.endBurst(h, 'c');
  R.record(h, r, 'k', { burst: 'b' });
  assert.equal(h.past.length, 1);
});

test('editJoins says whether a hand edit types on (one splice) or makes a new one', () => {
  const st = { edit: null };
  assert.equal(R.editJoins(st, 'abc', 'abcd'), false);
  R.recordEdit(st, 'abc', 'abcd');
  assert.equal(R.editJoins(st, 'abcd', 'abcde'), true);
  assert.equal(R.editJoins(st, 'abcd', 'Xabcd'), false);
  assert.equal(R.editJoins(st, 'abcd', 'abcd'), false);
  const n = st.edit.splices.length;
  R.recordEdit(st, 'abcd', 'abcde');
  assert.equal(st.edit.splices.length, n);
});

test('hostile data in a step: deep nesting is refused without throwing; cycles cannot hang it', () => {
  const r = recipe('abc', [{ op: 'reverse' }]);
  const h = R.history();
  let deep = {};
  const root = deep;
  for (let i = 0; i < 10000; i++) { deep.a = {}; deep = deep.a; }
  r.steps[0].params.deep = root;
  const rec = R.record(h, r, 'deep');
  assert.equal(rec.kept, false);
  const cyc = {};
  cyc.self = cyc;
  r.steps[0].params.deep = cyc;
  assert.equal(R.record(h, r, 'cycle').kept, false);
  // A typed array other than Uint8Array, a function: kept as they are.
  r.steps[0].params.deep = new Uint16Array(4);
  assert.equal(R.record(h, r, 'other').kept, true);
  checkCount(h);
});
