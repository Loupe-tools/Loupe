#!/usr/bin/env node
'use strict';
// ════════════════════════════════════════════════════════════════════════════
// generate_inno_fixture.js — examples/windows-installers/inno-setup-example.exe:
// a small, inert Inno Setup installer in Inno Setup 6.7.0's layout. No Inno
// Setup compiler runs on Linux, and no real installer of an open-source
// project is small enough for the repository (the Setup program alone is
// megabytes), so this one is written by a script: a minimal program
// (tests/helpers/pe-builder.js) whose RCDATA 11111 holds the loader's offset
// table, the setup data in the records Inno Setup's own Shared.Struct.pas
// declares (src/renderers/inno-layouts.js, through
// tests/helpers/inno-builder.js), LZMA1-compressed blocks and an LZMA2 chunk
// of files as Inno Setup writes them (liblzma, through Python's lzma
// module), a compiled Pascal script, and a tiny program in place of the
// Setup program. Nothing in it runs anything.
//
//   node scripts/misc/generate_inno_fixture.js [out.exe]
// ════════════════════════════════════════════════════════════════════════════

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const ROOT = path.join(__dirname, '..', '..');
const { loadModules } = require(path.join(ROOT, 'tests', 'helpers', 'load-bundle.js'));
const B = require(path.join(ROOT, 'tests', 'helpers', 'inno-builder.js'));
const P = require(path.join(ROOT, 'tests', 'helpers', 'pe-builder.js'));

const L = loadModules(['src/renderers/inno-layouts.js'], { expose: ['INNO_LAYOUTS'] }).INNO_LAYOUTS;

// LZMA1 (five property bytes, then the raw stream with its end marker) and
// LZMA2 (a dictionary byte, then its chunks), 1 MiB dictionaries.
function lzma(data, kind) {
  const py = kind === 'lzma2'
    ? 'import lzma,sys; d=sys.stdin.buffer.read(); sys.stdout.buffer.write(bytes([16]) + lzma.compress(d, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1<<20}]))'
    : 'import lzma,sys,struct; d=sys.stdin.buffer.read(); sys.stdout.buffer.write(bytes([(2*5+0)*9+3]) + struct.pack("<I", 1<<20) + lzma.compress(d, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1<<20, "lc": 3, "lp": 0, "pb": 2}]))';
  return execFileSync('python3', ['-c', py], { input: data, maxBuffer: 64 * 1024 * 1024 });
}

const ID = 'Inno Setup Setup Data (6.7.0)';
const lay = B.layout(L, ID);
const sum = (b) => (lay.rec('FileLocationEntry').f.has('SHA256Sum') ? B.sha(b) : B.sha1(b));

const readme = Buffer.from('Loupe Inno Setup example.\r\n\r\nAn inert installer built by scripts/misc/generate_inno_fixture.js\r\nto show what Loupe reads of an Inno Setup installer.\r\n');
const helper = Buffer.from('@echo off\r\nrem Loupe example: prints a line and exits.\r\necho Loupe Inno Setup example\r\n');
const notes = Buffer.from('[Example]\r\nFirstRun=1\r\n');
const chunk = Buffer.concat([readme, helper, notes]);

// The compiled Pascal script: InitializeSetup fetches a file to {tmp} with
// a function Inno Setup provides (an inert host) and names a DLL import.
const code = B.ifps({
  types: [{ t: 28 }, { t: 6 }, { t: 1 }],
  procs: [
    { ext: true, name: 'DOWNLOADTEMPORARYFILE' },
    { ext: true, name: '', decl: Buffer.from('dll:kernel32.dll\0GetTickCount\0\x03\x00\x00', 'latin1') },
    { code: Buffer.concat([B.op.push(B.op.ustr(0, 'https://example.invalid/loupe/notes.txt')), B.op.push(B.op.ustr(0, 'notes.txt')), B.op.call(0), B.op.call(1), B.op.ret()]), name: 'INITIALIZESETUP', decl: '0 0' },
  ],
});

// The Setup program's place: a tiny program that runs nothing.
const program = P.pe({}).bytes;

const spec = {
  id: ID,
  lzma,
  header: {
    strings: {
      AppName: 'Loupe Inno Setup example', AppVerName: 'Loupe Inno Setup example 1.0', AppId: '{{8F0C5F22-6A3B-4B3E-9C11-6F1E2A7B0C01}',
      AppPublisher: 'Loupe', AppVersion: '1.0', DefaultDirName: '{autopf}\\Loupe Inno Setup example', DefaultGroupName: 'Loupe Inno Setup example',
      Uninstallable: 'yes', CreateUninstallRegKey: 'yes',
    },
    fields: { CompressMethod: 'cmLZMA2', PrivilegesRequired: 'prLowest' },
  },
  entries: {
    languages: [{ s: { Name: 'english', LanguageName: 'English' }, f: { LanguageID: 0x409 } }],
    tasks: [{ s: { Name: 'desktopicon', Description: 'Create a desktop shortcut' }, f: { Options: ['toUnchecked'] } }],
    files: [
      { s: { SourceFilename: 'readme.txt', DestName: '{app}\\readme.txt' }, f: { LocationEntry: 0 } },
      { s: { SourceFilename: 'helper.cmd', DestName: '{tmp}\\helper.cmd' }, f: { LocationEntry: 1, Options: ['foDeleteAfterInstall'] } },
      { s: { SourceFilename: 'notes.ini', DestName: '{app}\\config\\notes.ini' }, f: { LocationEntry: 2 } },
      { s: { DestName: '{app}\\unins000.exe' }, f: { LocationEntry: 0xFFFFFFFF, FileType: 'ftUninstExe' } },
    ],
    icons: [
      { s: { IconName: '{group}\\Loupe Inno Setup example', Filename: '{app}\\readme.txt' } },
      { s: { IconName: '{autodesktop}\\Loupe Inno Setup example', Filename: '{app}\\readme.txt', Tasks: 'desktopicon' } },
    ],
    registry: [{ s: { Subkey: 'Software\\Loupe\\InnoExample', ValueName: 'InstallPath', ValueData: '{app}' }, f: { RootKey: 0x80000001, Typ: 'rtString', Options: ['roUninsDeleteEntireKey'] } }],
    run: [{ s: { Name: '{tmp}\\helper.cmd', Parameters: '/quiet', StatusMsg: 'Running the example helper…' }, f: { ShowCmd: 0, Options: ['roShellExec'] } }],
    uninstallDelete: [{ s: { Name: '{app}\\config' }, f: { DeleteType: 'dfFilesAndOrSubdirs' } }],
  },
  chunks: [{ method: 'lzma2', data: chunk }],
  locations: [
    { chunk: 0, sub: 0, size: readme.length, flags: ['ChunkCompressed'], sha: sum(readme) },
    { chunk: 0, sub: readme.length, size: helper.length, flags: ['ChunkCompressed'], sha: sum(helper) },
    { chunk: 0, sub: readme.length + helper.length, size: notes.length, flags: ['ChunkCompressed'], sha: sum(notes) },
  ],
  code,
  program,
};

const out = process.argv[2] || path.join(ROOT, 'examples', 'windows-installers', 'inno-setup-example.exe');
const built = B.build(L, spec);
fs.writeFileSync(out, built.bytes);
console.log('wrote', out, built.bytes.length, 'bytes');
