#!/usr/bin/env node
'use strict';
// scripts/misc/generate_sfx_examples.js — an inert 7-Zip self-extractor,
// built byte by byte (no 7-Zip stub: its code is under the LGPL):
//
//   examples/windows-installers/7z-sfx-config.exe   the smallest PE32
//       (tests/helpers/pe-builder.js; its entry point is a `ret`), then a
//       configuration block as 7-Zip's SFX modules read it (a title, a
//       prompt, an install path, a program to run once unpacked and a
//       release-notes URL on a documentation host), then a 7z archive
//       (tests/helpers/sevenz-craft.js: one LZMA folder, its file list
//       LZMA-compressed) holding a text file and a batch file that only
//       echoes a line. Loupe names it a 7-Zip self-extractor, lists the
//       archive's files and the block as files inside it, and gives the
//       block's pairs as facts.
//
// Deterministic: the same bytes on every run.
//   node scripts/misc/generate_sfx_examples.js

const fs = require('node:fs');
const path = require('node:path');
const P = require('../../tests/helpers/pe-builder.js');
const S = require('../../tests/helpers/sevenz-craft.js');

const REPO = path.resolve(__dirname, '..', '..');
const OUT = path.join(REPO, 'examples', 'windows-installers', '7z-sfx-config.exe');

const files = [
  ['readme.txt', 'Inert test file for Loupe\'s 7-Zip self-extractor reader.\r\nNothing here installs anything.\r\n'],
  ['setup.cmd', '@echo off\r\necho Inert fixture: nothing to install.\r\n'],
];
const datas = files.map(([, t]) => new Uint8Array(Buffer.from(t, 'latin1')));
const all = S.cat(datas);
const z = S.lzmaOf(all);
const folder = {
  coders: [{ id: '030101', props: z.props, nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [all.length],
  packs: [z.bytes], streams: datas.map(d => d.length), crcs: datas.map(d => S.crc32(d)),
};
const archive = S.encode(S.folderArc([folder], files.map(([name]) => ({ name }))));

const config = [
  ';!@Install@!UTF-8!',
  'Title="Loupe fixture"',
  'BeginPrompt="Unpack the Loupe fixture?"',
  'InstallPath="%TEMP%\\\\loupe-fixture"',
  'RunProgram="setup.cmd"',
  'ExecuteParameters="/notes https://notes.example.invalid/release"',
  ';!@InstallEnd@!',
  '',
].join('\r\n');

const { bytes } = P.pe({ overlay: Buffer.concat([Buffer.from(config, 'utf8'), Buffer.from(archive)]) });
fs.writeFileSync(OUT, bytes);
console.log('wrote ' + path.relative(REPO, OUT) + ' (' + bytes.length + ' bytes)');
