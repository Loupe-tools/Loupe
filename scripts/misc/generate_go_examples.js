#!/usr/bin/env node
'use strict';
// ════════════════════════════════════════════════════════════════════════════
// scripts/misc/generate_go_examples.js — the inert Go build-info examples.
//
// A Go program carries its build info (Go version, main module, the modules
// it was built from, build settings) in a 32-byte header the linker writes
// into its data. These examples are that header in the smallest program of
// each format, built byte by byte (tests/helpers/go-builder.js), so no Go
// toolchain is needed. Nothing here runs: the PE's entry point returns 0,
// the ELF's calls exit(0), the Mach-O has no entry point.
//
//     node scripts/misc/generate_go_examples.js
//
// Outputs (Go 1.18+ layout, the module info as cmd/go writes it; module
// paths under example.invalid):
//   examples/pe/go-buildinfo.exe        PE32+, the header at the start of .data
//   examples/elf/go-buildinfo           ELF64, the header in .go.buildinfo
//   examples/macos-system/go-buildinfo  Mach-O 64, __DATA,__go_buildinfo
// ════════════════════════════════════════════════════════════════════════════

const fs = require('node:fs');
const path = require('node:path');
const G = require('../../tests/helpers/go-builder.js');

const REPO = path.resolve(__dirname, '..', '..');

const SUM = (s) => 'h1:' + Buffer.from(require('node:crypto').createHash('sha256').update(s).digest()).toString('base64');

function blob(goos, goarch) {
  const mod = G.modText({
    path: 'example.invalid/gobuild-demo/cmd/demo',
    main: ['example.invalid/gobuild-demo', 'v0.1.0', ''],
    deps: [
      ['example.invalid/cli', 'v1.4.2', SUM('cli')],
      ['example.invalid/legacy-log', 'v0.9.0', undefined, ['example.invalid/log', 'v1.0.1', SUM('log')]],
      ['golang.org/x/sys', 'v0.20.0', SUM('sys')],
      ['golang.org/x/text', 'v0.15.0', SUM('text')],
    ],
    build: [
      ['-buildmode', 'exe'], ['-compiler', 'gc'], ['-trimpath', 'true'],
      ['-ldflags', '-s -w -X main.version=0.1.0'],
      ['CGO_ENABLED', '0'], ['GOARCH', goarch], ['GOOS', goos],
      ['vcs', 'git'], ['vcs.revision', '3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39'],
      ['vcs.time', '2024-05-06T07:08:09Z'], ['vcs.modified', 'false'],
    ],
  });
  return G.inlineHeader('go1.22.5', mod);
}

const out = [
  ['examples/pe/go-buildinfo.exe', G.pe(blob('windows', 'amd64')).bytes],
  ['examples/elf/go-buildinfo', G.elf(blob('linux', 'amd64')).bytes],
  ['examples/macos-system/go-buildinfo', G.macho(blob('darwin', 'arm64')).bytes],
];
for (const [rel, bytes] of out) {
  fs.writeFileSync(path.join(REPO, rel), bytes);
  console.log(rel.padEnd(40) + String(bytes.length).padStart(7) + ' bytes');
}
