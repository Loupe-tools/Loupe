#!/usr/bin/env node
'use strict';
// scripts/misc/generate_damaged_examples.js — the damaged and ambiguous ZIP
// fixtures, built from existing examples by tests/helpers/zip-damage.js:
//
//   examples/office/damaged-macro.docm  examples/office/example.docm with
//                                       its end cut off: no central
//                                       directory, the VBA project intact.
//                                       Word offers to recover it; Loupe
//                                       reads it from the local headers.
//   examples/archives/concatenated.zip  two ZIP archives one after another:
//                                       the first (what 7-Zip shows) holds
//                                       examples/office/example.docm as
//                                       invoice.docm, the last (what most
//                                       readers and scanners show) a text file.
//
// Both are inert: the macro is examples/office/example.docm's.
//
// Run from the repo root:
//     node scripts/misc/generate_damaged_examples.js
const fs = require('node:fs');
const path = require('node:path');
const Z = require('../../tests/helpers/zip-damage.js');

const EXAMPLES = path.join(__dirname, '..', '..', 'examples');
const docm = fs.readFileSync(path.join(EXAMPLES, 'office', 'example.docm'));

// Cut just before docProps/core.xml: everything up to the VBA project is
// whole, the rest of the file (two parts and the directory) is gone.
const core = Z.central(docm).find(x => x.name === 'docProps/core.xml');
const out = {
  'office/damaged-macro.docm': Z.cut(docm, core.at + 30 + core.nameLen + (core.csize >> 1)),
  'archives/concatenated.zip': Buffer.concat([
    Z.zip([['invoice.docm', docm, { store: true }]]),
    Z.zip([['readme.txt', 'The invoice is attached to the original message.\r\n']]),
  ]),
};
for (const [rel, bytes] of Object.entries(out)) {
  fs.writeFileSync(path.join(EXAMPLES, rel), bytes);
  process.stdout.write(`Wrote examples/${rel}  (${bytes.length} bytes)\n`);
}
