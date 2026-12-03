'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/python-packed.fuzz.js
//
// Fuzz the Python readers: `PyMarshal.read` over a .pyc (the header, every
// marshal type, references, the code object layouts, the bytecode walk for
// imports, code hidden in bytes constants) and `PythonPacked.apply` over a
// packed program (the CArchive cookie, standard or with its magic changed,
// its table of contents, the PYZ and its marshalled TOC, the `--key`
// module and the decryption, py2exe's script resource), then every member
// listed is read (inflated, decrypted, given a .pyc header) and read again
// as a .pyc. Every count, length, offset and reference comes from the file.
// ════════════════════════════════════════════════════════════════════════════

const { defineFuzzTarget } = require('../../helpers/harness.js');
const fs = require('node:fs');
const path = require('node:path');
const B = require('../../../helpers/python-builder.js');

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js',
    'src/util/bytes.js',
    'src/util/cipher.js',
    'src/inner-files.js',
    'vendor/pako.min.js',
    'src/decompressor.js',
    'src/renderers/python-marshal.js',
    'src/renderers/python-packed.js',
  ],
  expose: ['PyMarshal', 'PythonPacked'],

  maxBytes: 1024 * 1024,
  perIterBudgetMs: 5_000,

  async onIteration(ctx, data) {
    const { PyMarshal, PythonPacked } = ctx;
    if (!PyMarshal || !PythonPacked) throw new Error('harness: Python readers not exposed');
    const b = data instanceof Uint8Array ? data : new Uint8Array(data);
    const readPyc = (d) => {
      const m = PyMarshal.read(d);
      if (typeof m.ok !== 'boolean' || !Array.isArray(m.problems) || !Array.isArray(m.limits)) throw new Error('invariant: read result malformed');
      if (!m.ok && !m.problems.length && !m.limits.length) throw new Error('invariant: a .pyc not read says nothing about why');
      if (typeof PyMarshal.text(m) !== 'string') throw new Error('invariant: text is not a string');
      return m;
    };
    if (PyMarshal.isPyc(b)) {
      const m = readPyc(b);
      for (const e of PyMarshal.innerFiles(m, b)) {
        const d = e.read();
        if (d !== null && !(d instanceof Uint8Array || ArrayBuffer.isView(d))) throw new Error('invariant: a member read returned ' + typeof d);
      }
      return;
    }
    // Bare code, as packers keep it.
    PyMarshal.read(b, { header: false });
    const findings = { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} };
    // A py2exe resource over the whole input, as the PE reader would list it.
    const pe = { resources: { leaves: [{ typeIsNamed: true, typeName: 'PYTHONSCRIPT', fileOffset: 0, size: b.length }] }, imports: [] };
    PythonPacked.analyse(b, { format: 'pe', pe });
    const m = PythonPacked.apply(findings, b, { format: b[0] === 0x7F ? 'elf' : 'pe' });
    if (m && typeof m.packer !== 'string') throw new Error('invariant: model has no packer');
    for (const e of findings._innerFiles || []) {
      const d = e.read();
      if (d !== null && !(d instanceof Uint8Array || ArrayBuffer.isView(d))) throw new Error('invariant: a member read returned ' + typeof d);
      if (d && PyMarshal.isPyc(d)) readPyc(d);
    }
  },
});

// The Python examples (two packed programs, a .pyc), and built ones: a
// PyInstaller 2.0 cookie, a dict TOC, Python 2.7 code, a py2exe resource.
const EX = path.resolve(__dirname, '..', '..', '..', '..', 'examples');
const seeds = ['pe/pyinstaller-lure.exe', 'elf/pyinstaller-encrypted', 'python/stage-loader.pyc']
  .map(rel => fs.readFileSync(path.join(EX, rel)));
const boot = B.utf8('_MEIPASS pyi-runtime-tmpdir ');
seeds.push(Buffer.from(B.concat([boot, B.carchive([
  { name: 'app', type: 's', data: B.marshal(B.code({ consts: ['x', { tuple: [1, 'y'] }] }), 'py2'), compress: true },
  { name: 'PYZ-00.pyz', type: 'z', data: B.pyz([{ name: 'm', data: B.marshal(B.code({}), 'py2') }], { magic: 62211, dictToc: true, layout: 'py2' }) },
], { size24: true, pyver: 27 })])));
seeds.push(Buffer.from(B.pyc('3.12', B.marshal(B.code({ consts: [{ bytes: B.marshal(B.code({ consts: ['inner'] })) }] })))));
seeds.push(Buffer.from(B.py2exeScript(B.marshal({ list: [B.code({ filename: 'boot_common.py' }), B.code({ filename: 'tool.py' })] }))));

module.exports = { fuzz, seeds, name: 'python-packed' };
