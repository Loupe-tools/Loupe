'use strict';
// ════════════════════════════════════════════════════════════════════════════
// python-packed.test.js — Python programs packed into an executable
// (src/renderers/python-packed.js): PyInstaller's archive in a PE overlay and
// an ELF `pydata` section, its PYZ (plain and `--key` encrypted), py2exe's
// script resource, and what lands on findings.
//
// The examples read as built (scripts/misc/generate_python_examples.py);
// archives whose cookie, table of contents, member offsets or PYZ lie are
// read as far as they go and say what was not read; a cookie whose magic
// was changed is still found; an encrypted PYZ without its key is said to
// be encrypted, not left looking clean.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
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
], { expose: ['PyMarshal', 'PythonPacked', 'InnerFiles', 'PARSER_LIMITS', 'analysisIncomplete'] });
const { PyMarshal, PythonPacked } = ctx;
const plain = (x) => JSON.parse(JSON.stringify(x === undefined ? null : x));
const read = (rel) => new Uint8Array(fs.readFileSync(path.join(REPO, rel)));
const LURE = 'examples/pe/pyinstaller-lure.exe';
const ENC = 'examples/elf/pyinstaller-encrypted';
const findings = () => ({ risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} });

// Bare code of a small module, for archives built here.
const CODE = (() => {
  const b = read('examples/python/stage-loader.pyc');
  return b.subarray(PyMarshal.header(b).size);
})();
const BOOT = B.utf8('MZ stand-in _MEIPASS pyi-runtime-tmpdir');

test('the PE example: PyInstaller 6 layout, its members, groups and order', () => {
  const b = read(LURE);
  const m = PythonPacked.analyse(b, { format: 'pe' });
  assert.equal(m.packer, 'PyInstaller');
  assert.equal(m.version, '6.x');
  assert.equal(m.python, '3.14');
  assert.equal(m.pythonLibrary, 'python314.dll');
  assert.equal(m.archive.magic, 'standard');
  assert.deepEqual(plain(m.options), ['pyi-contents-directory _internal']);
  assert.deepEqual(plain(m.scripts.map(s => [s.name, s.own])), [['pyiboot01_bootstrap', false], ['pyi_rth_inspect', false], ['invoice_viewer', true]]);
  assert.deepEqual(plain(m.scripts[2].imports), ['os', 'sys', 'viewer']);
  assert.deepEqual(plain(m.program), ['viewer']);
  assert.deepEqual(plain(m.groups), { program: 4, dependency: 1, stdlib: 4, pyinstaller: 0 });
  assert.equal(m.pyz.encrypted, false);
  const members = PythonPacked.innerFiles(m, b);
  // Entry script first, then the files bundled beside it, the program's
  // modules, PyInstaller's runtime, dependencies, the Python runtime.
  assert.deepEqual(plain(members.map(e => e.path)), [
    'invoice_viewer.pyc', 'helper.dll', 'viewer/config.json',
    'PYZ.pyz/viewer/__init__.pyc', 'PYZ.pyz/viewer/collect.pyc', 'PYZ.pyz/viewer/net.pyc', 'PYZ.pyz/viewer/loader.pyc',
    'pyimod01_archive.pyc', 'pyimod02_importers.pyc', 'pyiboot01_bootstrap.pyc', 'pyi_rth_inspect.pyc',
    'PYZ.pyz/requests/__init__.pyc', 'struct.pyc',
  ]);
  for (const e of members) {
    const d = e.read();
    assert.ok(d && d.length, e.path);
    if (e.path.endsWith('.pyc')) assert.equal(PyMarshal.read(d).ok, true, e.path);
  }
  assert.ok(new TextDecoder().decode(members[2].read()).includes('198.51.100.7'));
});

test('the ELF example: the pydata section, the --key PYZ decrypted with AES-CTR', () => {
  const b = read(ENC);
  const m = PythonPacked.analyse(b, { format: 'elf' });
  assert.equal(m.version, '5.3–5.13');
  assert.equal(m.pythonLibrary, 'libpython3.14.so.1.0');
  assert.equal(m.pyz.name, 'PYZ-00.pyz');
  assert.equal(m.pyz.encrypted, true);
  assert.equal(m.pyz.cipher, 'AES-CTR');
  assert.equal(m.pyz.key, '00000example-key');
  assert.equal(m.pyz.keyFrom, 'pyimod00_crypto_key');
  const net = PythonPacked.innerFiles(m, b).find(e => e.path === 'PYZ-00.pyz/viewer/net.pyc');
  const r = PyMarshal.read(net.read());
  assert.ok(PyMarshal.text(r).includes('http://198.51.100.7/gate.php'));
});

test('an encrypted PYZ without its key is said to be encrypted, its modules not analysed', () => {
  const key = Buffer.from('0123456789abcdef');
  const enc = (blob, i) => {
    const iv = Buffer.alloc(16, i + 1);
    const c = crypto.createCipheriv('aes-128-ctr', key, iv);
    return new Uint8Array(Buffer.concat([iv, c.update(blob), c.final()]));
  };
  const mods = [{ name: 'app', kind: 1, data: CODE }, { name: 'app.core', data: CODE }];
  const withKey = B.carchive([
    { name: 'pyimod00_crypto_key', type: 'm', data: B.marshal(B.code({ consts: ['0123456789abcdef', null] })), compress: true },
    { name: 'main', type: 's', data: B.marshal(B.code({ bytecode: Uint8Array.from([108, 0]), names: ['app'] })), compress: true },
    { name: 'PYZ-00.pyz', type: 'z', data: B.pyz(mods, { encrypt: enc, magic: 3531 }) },
  ], { pyver: 312, lib: 'python312.dll' });
  const b1 = B.concat([BOOT, withKey]);
  const m1 = PythonPacked.analyse(b1, { format: 'pe' });
  assert.equal(m1.pyz.cipher, 'AES-CTR');
  assert.deepEqual(plain(m1.program), ['app']);
  assert.ok(PythonPacked.innerFiles(m1, b1).filter(e => e.path.startsWith('PYZ-00.pyz/')).every(e => e.read()));
  // The same archive without the key module.
  const noKey = B.carchive([
    { name: 'main', type: 's', data: B.marshal(B.code({})), compress: true },
    { name: 'PYZ-00.pyz', type: 'z', data: B.pyz(mods, { encrypt: enc }) },
  ], { pyver: 312 });
  const b2 = B.concat([BOOT, noKey]);
  const f = findings();
  const m2 = PythonPacked.apply(f, b2, { format: 'pe' });
  assert.equal(m2.pyz.encrypted, true);
  assert.equal(m2.pyz.cipher, null);
  const skipped = f._innerFiles.filter(e => e.skip === 'encrypted');
  assert.equal(skipped.length, 2);
  assert.ok(JSON.stringify(f).includes('modules are encrypted'), 'analysis incomplete says so');
  // A key that does not decrypt them.
  const wrong = B.carchive([
    { name: 'pyimod00_crypto_key', type: 'm', data: B.marshal(B.code({ consts: ['not-the-key-0000', null] })), compress: true },
    { name: 'PYZ-00.pyz', type: 'z', data: B.pyz(mods, { encrypt: enc }) },
  ], { pyver: 312 });
  const m3 = PythonPacked.analyse(B.concat([BOOT, wrong]), { format: 'pe' });
  assert.match(m3.pyz.problems.join(';'), /does not decrypt/);
});

test('PyInstaller 3.x: AES-CFB-8 (PyCrypto), modules with their .pyc header, a dict TOC', () => {
  const key = Buffer.from('0000000000secret');
  const enc = (blob, i) => {
    const iv = Buffer.alloc(16, 0x30 + i);
    const c = crypto.createCipheriv('aes-128-cfb8', key, iv);
    return new Uint8Array(Buffer.concat([iv, c.update(blob), c.final()]));
  };
  const hdr = (code) => B.pyc('3.7', code);
  const arc = B.carchive([
    { name: 'pyimod00_crypto_key', type: 'm', data: hdr(B.marshal(B.code({ consts: ['secret', null] }), 'py30')), compress: true },
    { name: 'pyimod03_importers', type: 'm', data: hdr(B.marshal(B.code({}), 'py30')), compress: true },
    { name: 'tool', type: 's', data: B.marshal(B.code({ consts: ['http://198.51.100.3/'] }), 'py30'), compress: true },
    { name: 'PYZ-00.pyz', type: 'z', data: B.pyz([{ name: 'tool_core', data: B.marshal(B.code({ consts: ['inside'] }), 'py30') }], { magic: 3394, encrypt: enc, dictToc: true, layout: 'py30' }) },
  ], { pyver: 37, lib: 'python37.dll' });
  const b = B.concat([BOOT, arc]);
  const m = PythonPacked.analyse(b, { format: 'pe' });
  assert.equal(m.version, '3.x');
  assert.equal(m.python, '3.7');
  assert.equal(m.pyz.cipher, 'AES-CFB');
  const mod = PythonPacked.innerFiles(m, b).find(e => e.path === 'PYZ-00.pyz/tool_core.pyc');
  assert.deepEqual(plain(PyMarshal.read(mod.read()).root.strings), ['inside']);
  // A module that kept its header is listed as it is.
  const imp = PythonPacked.innerFiles(m, b).find(e => e.path === 'pyimod03_importers.pyc');
  assert.equal(PyMarshal.header(imp.read()).magic, 3394);
});

test('a cookie whose magic was changed is found by its library name', () => {
  const arc = B.carchive([{ name: 'main', type: 's', data: B.marshal(B.code({ consts: ['found me'] })), compress: true }],
    { magic: B.u8(1, 2, 3, 4, 5, 6, 7, 8), pyver: 312, lib: 'python312.dll' });
  const b = B.concat([BOOT, arc]);
  const m = PythonPacked.analyse(b, { format: 'pe' });
  assert.equal(m.archive.magic, 'modified');
  assert.equal(m.archive.magicBytes, '01 02 03 04 05 06 07 08');
  assert.match(m.notes.join(';'), /magic was changed/);
  assert.equal(m.scripts[0].strings, 1);
  // Without a bootloader's strings, a file is not taken for one.
  assert.equal(PythonPacked.analyse(arc, { format: 'pe' }), null);
});

test('a bootloader without its archive says so', () => {
  const b = B.concat([BOOT, new Uint8Array(200)]);
  const f = findings();
  const m = PythonPacked.apply(f, b, { format: 'elf' });
  assert.equal(m.archive, null);
  assert.match(m.problems.join(';'), /bootloader is here but its archive is not/);
  assert.ok(JSON.stringify(f).includes('could not be read in full'));
});

test('hostile tables of contents and PYZs are read as far as they go', () => {
  const s = { name: 'main', type: 's', data: B.marshal(B.code({})), compress: true };
  const z = (pyzOpts) => ({ name: 'PYZ-00.pyz', type: 'z', data: B.pyz([{ name: 'a', data: CODE }], pyzOpts) });
  const cases = [
    ['an entry size past the table', [s, { ...s, name: 'x', lie: { entrySize: 1e6 } }], {}, /past the end of the table/],
    ['an entry size under the header', [s, { ...s, name: 'x', lie: { entrySize: 4 } }], {}, /past the end of the table/],
    ['member data outside the archive', [{ ...s, lie: { pos: 1e8 } }], {}, null],
    ['a PYZ TOC offset out of range', [s, z({ tocOffset: 1e7 })], {}, /out of range/],
    ['a PYZ TOC that is not a list', [s, z({ tocRaw: B.marshal(7) })], {}, /not a list or a dict/],
    ['a PYZ TOC cut short', [s, z({ tocRaw: B.u8(0x5B, 0xFF, 0xFF, 0, 0) })], {}, /PYZ table of contents/],
    ['a PYZ without its magic', [s, { name: 'PYZ-00.pyz', type: 'z', data: B.utf8('NOPE' + 'x'.repeat(40)) }], {}, /magic/],
  ];
  for (const [what, entries, opts, rx] of cases) {
    const b = B.concat([BOOT, B.carchive(entries, opts)]);
    const f = findings();
    const m = PythonPacked.apply(f, b, { format: 'pe' });
    assert.ok(m, what);
    const said = m.problems.concat(m.pyz ? m.pyz.problems : [], m.limits);
    if (rx) assert.match(said.join('; '), rx, what);
    for (const e of f._innerFiles || []) e.read();
    if (what === 'member data outside the archive') {
      assert.equal(m.entries[0].bad, 'its data lies outside the archive');
      assert.equal(f._innerFiles[0].read(), null);
    }
  }
  // A cookie whose archive would start before the file is no cookie.
  assert.equal(PythonPacked.analyse(B.concat([BOOT, B.carchive([s], { length: 1e9 })]), { format: 'pe' }).archive, null);
  // A Python version that is no version.
  assert.equal(PythonPacked.analyse(B.concat([BOOT, B.carchive([s], { pyver: 9999 })]), { format: 'pe' }).archive, null);
});

test('the PyInstaller 2.0 cookie (24 bytes, no library name)', () => {
  const arc = B.carchive([{ name: '_pyi_bootstrap', type: 's', data: B.marshal(B.code({}), 'py2'), compress: true },
    { name: 'app', type: 's', data: B.marshal(B.code({ consts: ['py2 app'] }), 'py2'), compress: true }], { size24: true, pyver: 27 });
  const b = B.concat([BOOT, arc]);
  const m = PythonPacked.analyse(b, { format: 'pe' });
  assert.equal(m.version, '2.0');
  assert.equal(m.python, '2.7');
  assert.equal(m.archive.cookieSize, 24);
  const app = PythonPacked.innerFiles(m, b).find(e => e.path === 'app.pyc');
  assert.deepEqual(plain(PyMarshal.read(app.read()).root.strings), ['py2 app']);
});

test('cut and flipped examples never throw', () => {
  let seed = 11;
  const rnd = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0) / 4294967296; };
  for (const rel of [LURE, ENC]) {
    const full = read(rel);
    for (let cut = 64; cut < full.length; cut += 97) {
      const b = full.slice(0, cut);
      const f = findings();
      PythonPacked.apply(f, b, { format: rel === LURE ? 'pe' : 'elf' });
      for (const e of f._innerFiles || []) e.read();
    }
    for (let i = 0; i < 200; i++) {
      const b = full.slice();
      for (let k = 0; k < 6; k++) b[Math.floor(rnd() * b.length)] ^= 1 << Math.floor(rnd() * 8);
      const f = findings();
      const m = PythonPacked.apply(f, b, { format: 'pe' });
      if (m) assert.equal(typeof m.packer, 'string');
      for (const e of f._innerFiles || []) { const d = e.read(); if (d && PyMarshal.isPyc(d)) PyMarshal.read(d); }
    }
  }
});

test('more members than the table-of-contents cap: the rest are said not to be read', () => {
  const n = ctx.PARSER_LIMITS.PYI_MAX_ENTRIES + 5;
  const entries = Array.from({ length: n }, (_, i) => ({ name: 'd' + i, type: 'x', data: new Uint8Array(0) }));
  // The program's script and PYZ come after the flood of data files.
  entries.push({ name: 'main', type: 's', data: B.marshal(B.code({ bytecode: Uint8Array.from([108, 0]), names: ['app'] })), compress: true });
  entries.push({ name: 'PYZ-00.pyz', type: 'z', data: B.pyz([{ name: 'app', kind: 1, data: CODE }], { magic: 3531 }) });
  const b = B.concat([BOOT, B.carchive(entries, { pyver: 312 })]);
  const m = PythonPacked.analyse(b, { format: 'pe' });
  assert.equal(m.entries.length, ctx.PARSER_LIMITS.PYI_MAX_ENTRIES + 2);
  assert.match(m.limits.join(';'), /more than 100,000 members; 5 more \(not scripts, modules or the PYZ\) were not read/);
  assert.deepEqual(plain(m.program), ['app']);
  const members = PythonPacked.innerFiles(m, b);
  assert.equal(members.length, ctx.PARSER_LIMITS.PYI_MAX_MEMBERS);
  assert.match(m.limits.join(';'), /are listed for the contents scan/);
  // The script and the program's module are reached before the data files.
  assert.equal(members[0].path, 'main.pyc');
  assert.ok(members.findIndex(e => e.path === 'PYZ-00.pyz/app/__init__.pyc') <= 65);
});

test('py2exe: the PYTHONSCRIPT resource, the Python DLL it names, its scripts as one .pyc', () => {
  const list = B.marshal({ list: [B.code({ name: '<module>', filename: 'boot_common.py' }), B.code({ name: '<module>', filename: 'tool.py', consts: ['http://198.51.100.8/'], bytecode: Uint8Array.from([108, 0]), names: ['socket'] })] }, 'py311');
  const res = B.py2exeScript(list, '');
  const pad = new Uint8Array(64);
  const b = B.concat([pad, res, B.utf8('python312.dll')]);
  const pe = { resources: { leaves: [{ typeIsNamed: true, typeName: 'PYTHONSCRIPT', fileOffset: 64, size: res.length }] }, imports: [] };
  const f = findings();
  const m = PythonPacked.apply(f, b, { format: 'pe', pe });
  assert.equal(m.packer, 'py2exe');
  assert.equal(m.python, '3.12');
  assert.deepEqual(plain(m.scripts.map(s => [s.name, s.own])), [['boot_common', false], ['tool', true]]);
  assert.deepEqual(plain(m.scripts[1].imports), ['socket']);
  assert.match(m.notes.join(';'), /zip appended/);
  assert.equal(f.metadata['Packer'], 'py2exe');
  const pyc = f._innerFiles[0].read();
  const r = PyMarshal.read(pyc);
  assert.equal(r.root.kind, 'list');
  assert.equal(r.root.children.length, 2);
  assert.ok(PyMarshal.text(r).includes('http://198.51.100.8/'));
  // A resource that is not py2exe's says so.
  const bad = { resources: { leaves: [{ typeIsNamed: true, typeName: 'PYTHONSCRIPT', fileOffset: 0, size: 32 }] }, imports: [] };
  assert.match(PythonPacked.analyse(new Uint8Array(128), { format: 'pe', pe: bad }).problems.join(';'), /py2exe's header/);
});

test('Nuitka onefile is named and said not to be unpacked', () => {
  const b = B.concat([new Uint8Array(100), B.utf8('NUITKA_ONEFILE_PARENT'), new Uint8Array(20), B.utf8('KAY'), B.u8(0x28, 0xB5, 0x2F, 0xFD), new Uint8Array(64)]);
  const f = findings();
  const m = PythonPacked.apply(f, b, { format: 'elf' });
  assert.equal(m.packer, 'Nuitka (onefile)');
  assert.equal(m.payload.compressed, true);
  assert.ok(JSON.stringify(f).includes('was not unpacked'));
});

test('a table of contents that points many scripts or modules at one compression bomb is not inflated for each', () => {
  const bomb = new Uint8Array(30 * 1024 * 1024);
  const N = 20_000;
  const build = (type, name) => {
    const entries = [{ name: 'bomb', type: 'x', data: bomb, compress: true }];
    const probe = B.carchive(entries);
    const stored = new DataView(probe.buffer).getUint32(probe.length - 88 - 32 + 8, false);
    for (let i = 0; i < N; i++) entries.push({ name: name(i), type, data: new Uint8Array(0), compress: true, lie: { pos: 0, stored, size: bomb.length } });
    return B.concat([BOOT, B.carchive(entries)]);
  };
  for (const [type, name, said] of [['s', i => 'script' + i, /entry scripts; the imports of the first/], ['m', i => 'pyimod01_x' + i, null]]) {
    const b = build(type, name);
    const t0 = Date.now();
    const m = PythonPacked.analyse(b, { format: 'pe' });
    assert.ok(Date.now() - t0 < 5000, type + ': analysed in ' + (Date.now() - t0) + ' ms');
    assert.equal(m.entries.length, N + 1);
    if (said) {
      assert.equal(m.scripts.length, N);
      assert.match(m.limits.join(';'), said);
    }
    const t1 = Date.now();
    const list = PythonPacked.innerFiles(m, b);
    assert.ok(Date.now() - t1 < 5000, type + ': listed in ' + (Date.now() - t1) + ' ms');
    assert.equal(list.length, 2000);
  }
});
