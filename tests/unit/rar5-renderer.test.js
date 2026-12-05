'use strict';
// ════════════════════════════════════════════════════════════════════════════
// rar5-renderer.test.js — which RAR5 members are encrypted and which are
// read (src/renderers/rar-renderer.js, `_parseV5`).
//
// A member's data is encrypted only when its extra area holds a file
// encryption record (type 0x01), or when the archive's headers are
// encrypted (an archive encryption header, after which nothing more of the
// listing reads). File flag 0x0004 says a CRC32 is present; it is not
// encryption. Stored members (method 0) are read, in solid archives too;
// compressed ones are listed as unsupported.
//
// The archives are built here (tests/helpers/rar5-builder.js), plus the
// libarchive test archive in examples/. Hostile input: extra records whose
// sizes lie, a crypt record cut short, an extra area larger than its
// header, flag combinations, data past the end, varints that overflow.
// Correctness only; time is measured in plain node by
// scripts/misc/exe_hostile.js.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');
const R = require('../helpers/rar5-builder.js');

const REPO = path.resolve(__dirname, '..', '..');
const ctx = loadModules([
  'src/constants.js',
  'src/inner-files.js',
  'src/archive-analysis.js',
  'src/renderers/rar-renderer.js',
], { expose: ['RarRenderer', 'InnerFiles'] });
const { RarRenderer } = ctx;

const parse = (bytes) => new RarRenderer()._parse(bytes);
const plain = (x) => JSON.parse(JSON.stringify(x));
async function analyse(bytes) {
  const f = await new RarRenderer().analyzeForSecurity(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), 'a.rar');
  const members = await Promise.all((f._innerFiles || []).map(async (e) => {
    const d = e.skip ? null : await e.read();
    return { path: e.path, skip: e.skip || (d ? null : 'unreadable'), text: d ? Buffer.from(d).toString('latin1') : null };
  }));
  return { f, members };
}
const row = (m) => [m.path, m.skip];

test('file flag 0x0004 (CRC32 present) is not encryption: stored members are read', async () => {
  const a = R.archive([R.main(), R.file({ name: 'a.txt', data: 'hello one', crc: true }), R.file({ name: 'b.txt', data: 'hello two', crc: false, mtime: 1_700_000_000 })]);
  const p = parse(a);
  assert.deepEqual(plain(p.files.map(f => [f.path, f.encrypted])), [['a.txt', false], ['b.txt', false]]);
  const { members } = await analyse(a);
  assert.deepEqual(members.map(m => [m.path, m.skip, m.text]), [['a.txt', null, 'hello one'], ['b.txt', null, 'hello two']]);
});

test('a crypt record in the extra area makes that member encrypted, not its neighbours', async () => {
  const a = R.archive([R.main(),
    R.file({ name: 'plain.txt', data: 'visible', extra: R.htimeRecord() }),
    R.file({ name: 'secret.txt', data: Buffer.alloc(32, 0xaa), size: 18, method: 3, extra: Buffer.concat([R.htimeRecord(), R.cryptRecord()]) }),
    R.file({ name: 'stored-secret.txt', data: Buffer.alloc(16, 0xbb), extra: R.cryptRecord() }),
  ]);
  const { members } = await analyse(a);
  assert.deepEqual(members.map(row), [['plain.txt', null], ['secret.txt', 'encrypted'], ['stored-secret.txt', 'encrypted']]);
});

test('the method is bits 7-9 of the compression info; solid is bit 6', async () => {
  const a = R.archive([R.main({ solid: true }),
    R.file({ name: 'stored-solid.txt', data: 'stored in a solid archive', solid: true }),
    R.file({ name: 'compressed.bin', data: Buffer.alloc(12, 1), size: 12, method: 1 }),
    R.file({ name: 'compressed-same-size.bin', data: Buffer.alloc(12, 2), method: 5, solid: true }),
    R.file({ name: 'after.txt', data: 'last' }),
  ]);
  const { members } = await analyse(a);
  assert.deepEqual(members.map(row), [['stored-solid.txt', null], ['compressed.bin', 'unsupported'], ['compressed-same-size.bin', 'unsupported'], ['after.txt', null]]);
  assert.equal(members[0].text, 'stored in a solid archive');
});

test('an archive encryption header ends the listing and is said', async () => {
  const garbage = Buffer.alloc(200, 0x41);
  const a = R.archive([R.cryptHeader(), garbage], { end: false });
  const p = parse(a);
  assert.equal(p.encryptedHeaders, true);
  assert.equal(p.files.length, 0);
  const { f } = await analyse(a);
  assert.ok(f.externalRefs.some(r => /encrypted headers/.test(r.url || r.value || '')));
});

test('the libarchive stored example: its member is read', async () => {
  const a = new Uint8Array(fs.readFileSync(path.join(REPO, 'examples/archives/rar5-stored.rar')));
  const { members } = await analyse(a);
  assert.deepEqual(members.map(row), [['helloworld.txt', null]]);
  assert.match(members[0].text, /hello/i);
});

test('hostile: extra records whose sizes lie', async () => {
  // A record claiming more than the area holds, its type not crypt: the
  // walk stops, the member is read.
  const lying = R.record(0x03, Buffer.alloc(4), { size: 5000 });
  // Zero-size records, and a huge vint size.
  const zero = Buffer.concat([R.vint(0), R.vint(1)]);
  const huge = Buffer.concat([R.vint(2n ** 62n), R.vint(3)]);
  const a = R.archive([R.main(),
    R.file({ name: 'lying.txt', data: 'one', extra: lying }),
    R.file({ name: 'zero.txt', data: 'two', extra: zero }),
    R.file({ name: 'huge.txt', data: 'three', extra: huge }),
    R.file({ name: 'extra-size-lies.txt', data: 'four', extra: R.htimeRecord(), extraSize: 100_000 }),
  ]);
  const { members } = await analyse(a);
  assert.deepEqual(members.map(m => [m.path, m.skip, m.text]), [['lying.txt', null, 'one'], ['zero.txt', null, 'two'], ['huge.txt', null, 'three'], ['extra-size-lies.txt', null, 'four']]);
});

test('hostile: a crypt record cut short still says encrypted', async () => {
  // Type 1 with a size past the area (the record's body is missing).
  const cut = Buffer.concat([R.vint(80), R.vint(0x01), R.vint(0)]);
  const a = R.archive([R.main(), R.file({ name: 'cut.txt', data: 'ciphertext!', extra: cut })]);
  const { members } = await analyse(a);
  assert.deepEqual(members.map(row), [['cut.txt', 'encrypted']]);
  // A crypt record behind a record whose size lies is not reached, as in
  // RAR's own reader: the walk lands inside the first record and stops.
  const hidden = Buffer.concat([R.record(0x03, Buffer.alloc(2), { size: 1 }), R.cryptRecord()]);
  const b = R.archive([R.main(), R.file({ name: 'h.txt', data: 'x', extra: hidden })]);
  assert.equal(parse(b).files[0].encrypted, false);
});

test('hostile: flag combinations', async () => {
  const a = R.archive([R.main(),
    R.file({ name: 'dir', dir: true, data: '' }),
    R.file({ name: 'split.txt', data: 'part of a file', split: true }),
    R.file({ name: 'mtime-crc.txt', data: 'both', mtime: 0xffffffff, crc: true }),
    R.file({ name: 'size-lies.txt', data: 'abc', size: 3000 }),
    R.service({ name: 'CMT', data: 'a comment' }),
    R.file({ name: 'empty.txt', data: '' }),
  ]);
  const p = parse(a);
  assert.deepEqual(plain(p.files.map(f => f.path)), ['dir', 'split.txt', 'mtime-crc.txt', 'size-lies.txt', 'empty.txt']);
  const { members } = await analyse(a);
  assert.deepEqual(members.map(row), [['split.txt', 'unsupported'], ['mtime-crc.txt', null], ['size-lies.txt', 'unreadable']]);
});

test('hostile: stored data past the end of the archive is unreadable, not unsupported', async () => {
  const whole = Buffer.from(R.archive([R.main(), R.file({ name: 'big.txt', data: Buffer.alloc(4096, 0x41) })], { end: false }));
  const cut = new Uint8Array(whole.subarray(0, whole.length - 100));
  const { members } = await analyse(cut);
  assert.deepEqual(members.map(row), [['big.txt', 'unreadable']]);
});

test('hostile: varints that overflow, headers that lie', () => {
  const sig = Buffer.from(R.SIG);
  const cases = [
    Buffer.concat([sig, Buffer.alloc(4), Buffer.alloc(16, 0xff)]),
    Buffer.concat([sig, Buffer.alloc(4), R.vint(2n ** 60n), Buffer.alloc(32)]),
    Buffer.concat([sig, Buffer.alloc(4), R.vint(6), R.vint(2), R.vint(0x0003), Buffer.alloc(10, 0xff)]),
    Buffer.concat([sig, Buffer.alloc(4), R.vint(20), R.vint(2), R.vint(0x0002), R.vint(2n ** 62n), Buffer.alloc(40)]),
  ];
  for (const c of cases) {
    const p = parse(new Uint8Array(c));
    assert.ok(Array.isArray(p.files));
  }
});

test('hostile: thousands of members each with an extra area of thousands of records', () => {
  const extra = Buffer.concat(Array.from({ length: 2000 }, () => R.record(0x03, Buffer.alloc(0))));
  const blocks = [R.main()];
  for (let i = 0; i < 500; i++) blocks.push(R.file({ name: 'f' + i, data: 'x', extra }));
  const p = parse(R.archive(blocks));
  assert.equal(p.files.length, 500);
  assert.ok(p.files.every(f => !f.encrypted && f.data && f.data.length === 1));
});
