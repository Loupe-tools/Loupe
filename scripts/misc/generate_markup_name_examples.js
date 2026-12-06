#!/usr/bin/env node
'use strict';
// ════════════════════════════════════════════════════════════════════════════
// scripts/misc/generate_markup_name_examples.js — two inert PE programs whose
// names hold HTML markup.
//
// The PE view shows the names a program carries in its tables: resource type
// names, resource names, the .NET metadata version string. Each name here is
// a fragment of HTML that, if a page wrote it as markup, would make a <b>
// element and an <img> whose error handler sets a variable
// (window.__loupeMarkupRan). Shown as text, it is just characters.
// tests/e2e-fixtures/pe-markup-names.spec.ts checks that the page shows them
// as text and makes no element or handler from them.
//
//     node scripts/misc/generate_markup_name_examples.js
//
// Outputs (PE32 console programs whose code returns 0; built byte by byte by
// tests/helpers/markup-binaries.js):
//   examples/pe/markup-resource-names.exe  a named resource type with a named
//                                          resource, and an RCDATA resource
//                                          with a named entry
//   examples/pe/markup-dotnet-version.exe  a .NET assembly (Module and
//                                          <Module> type only) whose metadata
//                                          version string holds markup
// ════════════════════════════════════════════════════════════════════════════

const fs = require('node:fs');
const path = require('node:path');
const M = require('../../tests/helpers/markup-binaries.js');

const REPO = path.resolve(__dirname, '..', '..');

const out = [
  ['examples/pe/markup-resource-names.exe', M.pe({
    resources: [
      { type: M.markup(1, 'TYPE'), name: M.markup(2, 'NAME'), data: Buffer.from('inert resource data\r\n', 'latin1') },
      { type: 10, name: M.markup(3, 'RCDATA'), data: Buffer.from('inert rcdata\r\n', 'latin1') },
    ],
  })],
  ['examples/pe/markup-dotnet-version.exe', M.pe({ dotnetVersion: 'v4.0.30319' + M.markup(4, 'CLR') })],
];
for (const [rel, bytes] of out) {
  fs.writeFileSync(path.join(REPO, rel), bytes);
  console.log(rel.padEnd(42) + String(bytes.length).padStart(7) + ' bytes');
}
