'use strict';
// ════════════════════════════════════════════════════════════════════════════
// python-marshal.test.js — Python's marshal format, code objects and the .pyc
// header (src/renderers/python-marshal.js).
//
// The reader's facts for every code file inside the Python examples equal
// what CPython reads from them (tests/fixtures/python-reference.json,
// written by scripts/misc/python-reference/record.sh); the code object
// layouts of Python 2.7, 3.0–3.7, 3.8–3.10 and 3.11+ read as built; and
// hostile marshal data (counts and lengths that lie, references that name
// nothing or themselves, nesting past the limit, unknown types, cut or
// flipped bytes) is read as far as it goes, says what it could not read,
// and never throws or runs away.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');
const B = require('../helpers/python-builder.js');

const REPO = path.resolve(__dirname, '..', '..');
const ctx = loadModules([
  'src/constants.js',
  'src/util/bytes.js',
  'src/util/cipher.js',
  'src/inner-files.js',
  'vendor/pako.min.js',
  'src/decompressor.js',
  'src/renderers/python-marshal.js',
  'src/renderers/python-packed.js',
], { expose: ['PyMarshal', 'PythonPacked', 'InnerFiles', 'PARSER_LIMITS'] });
const { PyMarshal, PythonPacked } = ctx;
const plain = (x) => JSON.parse(JSON.stringify(x === undefined ? null : x));
const read = (rel) => new Uint8Array(fs.readFileSync(path.join(REPO, rel)));
const REF = JSON.parse(fs.readFileSync(path.join(REPO, 'tests', 'fixtures', 'python-reference.json'), 'utf8'));

// What dump.py records, from Loupe's model (scripts/misc/python-reference).
function dumpModel(m) {
  const out = [];
  const walk = (n) => {
    out.push({ name: n.name, file: n.file, line: n.line, names: n.names, strings: n.strings.slice().sort(),
      bytes: n.bytes.map(x => x.size).sort((a, b) => a - b), imports: Array.from(new Set(n.imports)).sort(), kids: n.children.length });
    for (const c of n.children) walk(c);
  };
  walk(m.root);
  return m.root.kind === 'list' ? out.slice(1) : out;
}

function membersOf(rel) {
  const b = read(rel);
  if (PyMarshal.isPyc(b)) return [{ path: path.basename(rel), data: b }];
  const m = PythonPacked.analyse(b, { format: b[0] === 0x4D ? 'pe' : 'elf' });
  return PythonPacked.innerFiles(m, b).map(e => ({ path: e.path, data: e.read() }));
}

test('every code file in the examples reads as CPython reads it', () => {
  let n = 0;
  for (const [example, files] of Object.entries(REF)) {
    const mine = new Map(membersOf(example).map(x => [x.path, x.data]));
    for (const [p, ref] of Object.entries(files)) {
      const data = mine.get(p);
      assert.ok(data, example + ': Loupe does not list ' + p);
      const m = PyMarshal.read(data);
      assert.equal(m.ok, true, example + ' ' + p + ': ' + m.problems.join('; '));
      assert.equal(m.version, ref.version, p + ' version');
      assert.deepEqual(plain(m.problems), [], p);
      assert.deepEqual(plain(dumpModel(m)), ref.codes, example + ' ' + p);
      n++;
    }
  }
  assert.ok(n >= 20, n + ' files compared');
});

test('the header: version by magic, the three header sizes, flags and hash', () => {
  const body = B.marshal(B.code({ name: '<module>' }), 'py311');
  for (const [v, size] of [['2.7', 8], ['3.4', 12], ['3.8', 16], ['3.14', 16]]) {
    const h = PyMarshal.header(B.pyc(v, body));
    assert.equal(h.version, v);
    assert.equal(h.size, size);
  }
  const hashed = B.pyc('3.12', body);
  hashed[4] = 1;
  hashed.set([1, 2, 3, 4, 5, 6, 7, 8], 8);
  assert.equal(PyMarshal.header(hashed).hash, '0102030405060708');
  // Text that starts like a header is not a .pyc.
  assert.equal(PyMarshal.isPyc(B.utf8('ab\r\nhello world, not python at all')), false);
  assert.equal(PyMarshal.isPyc(B.utf8('U\r\r\n' + 'x'.repeat(40))), false);
  // A known magic with flags no CPython writes, or no code object after it.
  const badFlags = B.pyc('3.12', body); badFlags[4] = 9;
  assert.equal(PyMarshal.isPyc(badFlags), false);
  assert.equal(PyMarshal.isPyc(B.pyc('3.12', B.marshal('just a string'))), false);
  assert.equal(PyMarshal.isPyc(B.pyc('3.12', body)), true);
  // Python 1.5 is a magic Loupe knows but a layout it does not read.
  assert.equal(PyMarshal.isPyc(B.pyc('3.12', body, 20121)), false);
});

test('each code object layout reads as built: 2.7, 3.0–3.7, 3.8–3.10, 3.11+', () => {
  const inner = (L) => B.code({ name: 'fetch', argcount: 1, varnames: ['url'], consts: [null, 'http://198.51.100.5/x'], names: ['urlopen'], firstlineno: 4 });
  for (const [v, L] of [['2.7', 'py2'], ['3.4', 'py30'], ['3.7', 'py30'], ['3.10', 'py38'], ['3.12', 'py311'], ['3.14', 'py311']]) {
    const mod = B.code({ name: '<module>', filename: 'm.py', consts: [inner(L), 'fetch', { tuple: ['a', { bytes: B.utf8('raw') }] }, 7, null], names: ['fetch'] });
    const m = PyMarshal.read(B.pyc(v, B.marshal(mod, L)));
    assert.equal(m.ok, true, v + ': ' + m.problems.join('; '));
    assert.equal(m.layout, L, v);
    assert.equal(m.root.file, 'm.py');
    assert.deepEqual(plain(m.root.strings), ['fetch', 'a'].concat(L === 'py2' ? ['raw'] : []), v);
    assert.equal(m.root.children.length, 1);
    const f = m.root.children[0];
    assert.equal(f.kind, 'function');
    assert.deepEqual(plain(f.strings), ['http://198.51.100.5/x']);
    assert.equal(f.line, 4);
    assert.ok(PyMarshal.text(m).includes('http://198.51.100.5/x'));
  }
});

test('bare code without a header: the layout that reads it whole', () => {
  const mod = B.code({ name: '<module>', consts: ['x', null] });
  for (const L of ['py2', 'py30', 'py38', 'py311']) {
    const b = B.marshal(mod, L);
    const m = PyMarshal.read(b, { header: false });
    assert.equal(m.ok, true, L);
    assert.equal(m.layout, L);
  }
  assert.equal(PyMarshal.read(B.utf8('not code'), { header: false }).ok, false);
});

test('imports come from IMPORT_NAME, with EXTENDED_ARG, per version', () => {
  // `import a` / `import b` with b's name index past 255 (EXTENDED_ARG).
  const names = Array.from({ length: 300 }, (_, i) => 'n' + i);
  names[0] = 'os'; names[260] = 'socket';
  const word = (imp, ext) => Uint8Array.from([imp, 0, ext, 1, imp, 4]);
  for (const [v, L, bc] of [
    ['3.12', 'py311', word(108, 144)], ['3.13', 'py311', word(75, 71)], ['3.14', 'py311', word(73, 69)],
    ['3.4', 'py30', Uint8Array.from([108, 0, 0, 144, 0, 0, 108, 4, 1])],
    ['2.7', 'py2', Uint8Array.from([108, 0, 0, 145, 0, 0, 108, 4, 1])],
  ]) {
    const m = PyMarshal.read(B.pyc(v, B.marshal(B.code({ bytecode: bc, names }), L)));
    assert.deepEqual(plain(m.imports), ['os', 'socket'], v);
  }
  // 3.15 keeps the name index in oparg >> 2.
  const m15 = PyMarshal.read(B.pyc('3.14', B.marshal(B.code({ bytecode: Uint8Array.from([72, 4]), names: ['a', 'zlib'] }), 'py311'), 3666));
  assert.equal(m15.version, '3.15');
  assert.deepEqual(plain(m15.imports), ['zlib']);
});

test('code hidden in a bytes constant (marshal, zlib + marshal) is a file inside it', () => {
  const zlib = require('node:zlib');
  const hidden = B.marshal(B.code({ name: '<stage2>', consts: ['http://203.0.113.9/s.bin'] }), 'py311');
  const big = new Uint8Array(5000).fill(0x41);
  const mod = B.code({ consts: [{ bytes: hidden }, { bytes: new Uint8Array(zlib.deflateSync(hidden)) }, { bytes: big }] });
  const file = B.pyc('3.12', B.marshal(mod, 'py311'));
  const m = PyMarshal.read(file);
  assert.deepEqual(plain(m.payloads.map(p => p.kind)), ['marshal', 'zlib + marshal', 'bytes']);
  const members = PyMarshal.innerFiles(m, file);
  assert.equal(members.length, 3);
  for (const e of members.slice(0, 2)) {
    const d = e.read();
    assert.equal(PyMarshal.isPyc(d), true, e.path);
    const r = PyMarshal.read(d);
    assert.deepEqual(plain(r.root.strings), ['http://203.0.113.9/s.bin']);
  }
  assert.equal(members[2].read().length, 5000);
});

test('hostile marshal data is read as far as it goes and says why it stopped', () => {
  const T = (bytes) => PyMarshal.read(B.pyc('3.12', bytes));
  const why = (m) => m.problems.concat(m.limits).join('; ');
  // A string that claims 2 GB.
  assert.match(why(T(B.concat([B.u8(0x63), new Uint8Array(20), B.u8(0x73), B.i32(0x7FFFFFF0)]))), /past the end/);
  // A tuple that claims more items than there are bytes.
  const tup = B.concat([B.u8(0x28), B.i32(1e8), B.u8(0x4E)]);
  assert.match(why(PyMarshal.read(tup, { header: false, version: '3.12' })), /past the end|not a code/);
  // A reference to nothing, and to the object being read.
  const ref = (i) => B.concat([B.u8(0xE3), B.i32(0), B.i32(0), B.i32(0), B.i32(0), B.i32(0), B.u8(0x72), B.i32(i)]);
  assert.match(why(T(ref(99))), /names no earlier object/);
  assert.match(why(T(ref(0))), /still being read/);
  // Nesting past the limit.
  const deep = B.concat([...Array.from({ length: 1000 }, () => B.concat([B.u8(0x29), B.u8(1)])), B.u8(0x4E)]);
  assert.match(why(PyMarshal.read(deep, { header: false, version: '3.12' })), /nested more than/);
  assert.match(why(T(B.u8(0x63, 0, 0, 0, 0, 0x99))), /ends inside|unknown type|not counts/);
  // Unknown type byte; a count that is not a count.
  assert.match(why(PyMarshal.read(B.u8(0x63, ...new Array(20).fill(0), 0x01), { header: false, version: '3.12' })), /unknown type/);
  const neg = B.concat([B.u8(0x63), B.i32(-5), new Uint8Array(40)]);
  assert.match(why(PyMarshal.read(neg, { header: false, version: '3.12' })), /not counts/);
  // Python 2's interned-string reference that names nothing.
  const r2 = B.concat([B.u8(0x63), new Uint8Array(16), B.u8(0x52), B.i32(3)]);
  assert.match(why(PyMarshal.read(r2, { header: false, version: '2.7' })), /names no string/);
});

test('cut and flipped .pyc files never throw and never claim more than was read', () => {
  const files = Object.keys(REF).flatMap(membersOf).map(x => x.data).filter(d => PyMarshal.isPyc(d));
  assert.ok(files.length > 10);
  let seed = 7;
  const rnd = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0) / 4294967296; };
  for (const f of files) {
    for (let cut = 0; cut < f.length; cut += Math.max(1, Math.floor(f.length / 40))) {
      const m = PyMarshal.read(f.subarray(0, cut));
      if (m.ok) assert.ok(m.counts.code >= 1);
      else assert.ok(m.problems.length + m.limits.length > 0, 'cut at ' + cut + ' says why');
      assert.equal(typeof PyMarshal.text(m), 'string');
    }
    for (let i = 0; i < 30; i++) {
      const g = f.slice();
      for (let k = 0; k < 4; k++) g[16 + Math.floor(rnd() * (g.length - 16))] ^= 1 << Math.floor(rnd() * 8);
      const m = PyMarshal.read(g);
      assert.equal(typeof m.ok, 'boolean');
      for (const e of PyMarshal.innerFiles(m, g)) e.read();
    }
  }
});

test('the object and code-object caps stop a reader that would run away', () => {
  // 30,000 code objects in one tuple: past PY_MAX_CODE_OBJECTS.
  const one = B.marshal(B.code({ consts: [] }), 'py311');
  const many = B.concat([B.u8(0x63), B.i32(0), B.i32(0), B.i32(0), B.i32(0), B.i32(0),
    B.marshal({ bytes: new Uint8Array(0) }), B.u8(0x28), B.i32(30000), ...Array.from({ length: 30000 }, () => one)]);
  const t0 = Date.now();
  const m = PyMarshal.read(many, { header: false, version: '3.12' });
  assert.equal(m.ok, false);
  assert.match(m.limits.join(';'), /more than 20,000 code objects/);
  assert.ok(Date.now() - t0 < 5000);
});

// From Python 3.4 an object can be named again by reference ('r'), so the
// data is a graph: a few kilobytes spell out a tree of any size.
test('objects that name each other by reference are listed within the caps, not walked for hours', () => {
  const ref = (i) => B.concat([B.u8(0x72), B.i32(i)]);
  const flagged = (raw) => { const r = raw.slice(); r[0] |= 0x80; return { raw: r }; };
  const timed = (bytes, opts) => {
    const t0 = Date.now();
    const m = PyMarshal.read(bytes, opts);
    assert.ok(Date.now() - t0 < 5000, 'read in ' + (Date.now() - t0) + ' ms');
    PyMarshal.text(m);
    return m;
  };

  // Six tuples of 100 items, each item a reference to the tuple before:
  // 100^6 strings in 3 KB.
  const tuples = [{ raw: B.concat([B.u8(0xA8), B.i32(100), ...Array.from({ length: 100 }, (_, j) => B.marshal('s' + j))]) }];
  for (let L = 1; L < 6; L++) tuples.push({ raw: B.concat([B.u8(0xA8), B.i32(100), ...Array.from({ length: 100 }, () => ref(L - 1))]) });
  let m = timed(B.pyc('3.12', B.marshal(B.code({ consts: tuples }), 'py311')));
  assert.equal(m.ok, true);
  assert.ok(m.counts.strings <= 2_000_000);
  assert.deepEqual(plain(m.root.strings.slice(0, 2)), ['s0', 's1']);
  assert.match(m.limits.join(';'), /constants and names, counted each time one is used by reference/);

  // Six code objects, each holding 60 references to the one before: 60^5
  // code objects in 2 KB.
  const codes = [flagged(B.marshal(B.code({ name: 'f0', consts: ['x'] }), 'py311'))];
  for (let L = 1; L < 6; L++) codes.push(flagged(B.marshal(B.code({ name: 'f' + L, consts: Array.from({ length: 60 }, () => ({ raw: ref(L - 1) })) }), 'py311')));
  m = timed(B.pyc('3.12', B.marshal(B.code({ consts: codes }), 'py311')));
  assert.equal(m.ok, true);
  assert.equal(m.counts.code, 20_000);
  assert.match(m.limits.join(';'), /code objects, counted each time one is used by reference, are more than 20,000/);

  // One tuple of 2,000 names shared by 15,000 code objects: listed until
  // the budget is spent, then said.
  const names = { raw: B.concat([B.u8(0xA8), B.i32(2000), ...Array.from({ length: 2000 }, (_, j) => B.marshal('name' + j))]) };
  const user = B.marshal(B.code({ name: 'g', names: [], consts: [] }), 'py311');
  // The names tuple of `user` is its third object: swap the empty tuple
  // (0x28, four zero bytes) for a reference to the shared one.
  const at = (() => { let seen = 0; for (let i = 21; i < user.length; i++) if (user[i] === 0x28 && ++seen === 2) return i; return -1; })();
  const sharing = B.concat([user.subarray(0, at), ref(0), user.subarray(at + 5)]);
  const holder = B.marshal(B.code({ consts: [{ raw: B.concat([B.u8(0x28), B.i32(15_001), names.raw, ...Array.from({ length: 15_000 }, () => sharing)]) }] }), 'py311');
  m = timed(B.pyc('3.12', holder));
  assert.equal(m.ok, true);
  assert.equal(m.counts.code, 15_001);
  assert.equal(m.counts.names, 30_000_000);
  const kept = (function sum(n) { return n.names.length + n.children.reduce((a, c) => a + sum(c), 0); })(m.root);
  assert.ok(kept <= 2_000_000, kept + ' names kept');
  assert.match(m.limits.join(';'), /constants and names, counted each time/);

  // One code object importing 200,000 different modules, each many times.
  const N = 200_000;
  const modNames = Array.from({ length: N }, (_, j) => 'm' + j);
  const bc = new Uint8Array(N * 2 * 6);
  let p = 0;
  for (let rep = 0; rep < 2; rep++) {
    for (let k = 0; k < N; k++) {
      bc[p++] = 144; bc[p++] = (k >> 16) & 0xFF; bc[p++] = 144; bc[p++] = (k >> 8) & 0xFF; bc[p++] = 108; bc[p++] = k & 0xFF;
    }
  }
  m = timed(B.pyc('3.12', B.marshal(B.code({ names: modNames, bytecode: bc }), 'py311')));
  assert.equal(m.ok, true);
  assert.equal(m.counts.imports, 100_000);
  assert.equal(m.root.imports.length, 2000);
});
