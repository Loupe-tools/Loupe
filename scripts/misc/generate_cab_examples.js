#!/usr/bin/env node
'use strict';
// scripts/misc/generate_cab_examples.js — a cabinet whose MSZIP folder has
// more than one data block, built by tests/helpers/cab-builder.js:
//
//   examples/archives/mszip-blocks.cab  one MSZIP folder of three data
//                                       blocks (32 KiB, 32 KiB, the rest),
//                                       each a deflate stream that refers
//                                       back into the blocks before it, as
//                                       MSZIP writers make them; two text
//                                       files, the first across the first
//                                       two blocks, the second across the
//                                       last two. Inert.
//
// Run from the repo root:
//     node scripts/misc/generate_cab_examples.js
const fs = require('node:fs');
const path = require('node:path');
const { cab, mszipBlocks } = require('../../tests/helpers/cab-builder.js');

const EXAMPLES = path.join(__dirname, '..', '..', 'examples');

// Lines that repeat across blocks, so later blocks reach back into the
// output of earlier ones.
function lines(title, n) {
  const out = [title, ''];
  const items = ['inventory', 'shipping', 'returns', 'invoices', 'payroll', 'archive', 'reports', 'backups'];
  for (let i = 0; i < n; i++) {
    out.push(`${String(i + 1).padStart(5, '0')}  ${items[i % items.length]} folder checked, ${items[(i * 3) % items.length]} total ${(i * 37) % 1000} units.`);
  }
  return out.join('\r\n') + '\r\n';
}

const a = Buffer.from(lines('Quarterly check list', 700));
const b = Buffer.from(lines('Second check list', 500));
const data = Buffer.concat([a, b]);
const blocks = mszipBlocks(data, 32768);
if (blocks.length !== 3) throw new Error(`expected three blocks, got ${blocks.length}`);
const bytes = cab({
  folders: [{ type: 1, blocks }],
  files: [
    { name: 'checklist.txt', size: a.length, uoff: 0, folder: 0 },
    { name: 'docs\\second-checklist.txt', size: b.length, uoff: a.length, folder: 0 },
  ],
});
const rel = 'archives/mszip-blocks.cab';
fs.writeFileSync(path.join(EXAMPLES, rel), bytes);
process.stdout.write(`Wrote examples/${rel}  (${bytes.length} bytes; members ${a.length} and ${b.length} bytes)\n`);
