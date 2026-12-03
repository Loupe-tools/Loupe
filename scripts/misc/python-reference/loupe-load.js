'use strict';
// loupe-load.js — Loupe's Python readers (src/renderers/python-*.js) in a
// vm context, for the reference scripts next to this file.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const REPO = process.env.LOUPE_REPO || path.resolve(__dirname, '..', '..', '..');
const ctx = { console, TextDecoder, TextEncoder, Uint8Array, DataView, BigInt, Map, Set, Date };
vm.createContext(ctx);
const files = ['src/constants.js', 'src/util/bytes.js', 'src/util/cipher.js', 'src/inner-files.js', 'vendor/pako.min.js',
  'src/decompressor.js', 'src/renderers/python-marshal.js', 'src/renderers/python-packed.js'];
vm.runInContext(files.map(f => fs.readFileSync(path.join(REPO, f), 'utf8')).join('\n;\n')
  + '\n;this.PythonPacked = PythonPacked; this.PyMarshal = PyMarshal; this.InnerFiles = InnerFiles; this.PARSER_LIMITS = PARSER_LIMITS;', ctx);

// What the reference dumper (dump.py) writes for a code object, from
// Loupe's model: per code object in depth-first order, its name, file,
// first line, names, string constants, bytes constant sizes, imports and
// how many code objects it holds.
function dumpModel(model) {
  const out = [];
  const walk = (n) => {
    out.push({ name: n.name, file: n.file, line: n.line, names: n.names, strings: n.strings.slice().sort(),
      bytes: n.bytes.map(x => x.size).sort((a, b) => a - b), imports: Array.from(new Set(n.imports)).sort(), kids: n.children.length });
    for (const c of n.children) walk(c);
  };
  walk(model.root);
  return out;
}
module.exports = { ctx, dumpModel, REPO };
