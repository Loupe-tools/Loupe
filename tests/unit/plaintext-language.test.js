'use strict';
// plaintext-language.test.js — where the text view's highlighting language
// (and with it the Format button) comes from: the file's name, else the
// script kind the registry sniffed or a container knew, else none. There
// is no guessing by highlight.js (`highlightAuto` runs every grammar over
// the whole text: seconds on an ordinary text file of a few hundred KB).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { loadModules, REPO_ROOT } = require('../helpers/load-bundle.js');

const hljs = require(path.join(REPO_ROOT, 'vendor', 'highlight.min.js'));

const sandbox = loadModules(
  ['src/constants.js', 'src/file-format.js', 'src/text-shape.js', 'src/renderer-registry.js',
    'src/yara-engine.js', 'src/code-formatter.js', 'src/renderers/plaintext-renderer.js'],
  { expose: ['PlainTextRenderer', 'RendererRegistry', 'YaraEngine'] },
);
const { PlainTextRenderer, RendererRegistry, YaraEngine } = sandbox;
const pt = new PlainTextRenderer();
const lang = (name, mime, kind) => pt._detectLangForFile(name, mime, kind);
const ctxFor = text => ({ head4k: text.slice(0, 4096) });

test('the name gives the language first', () => {
  assert.equal(lang('a.ps1', '', 'vbs'), 'powershell');
  assert.equal(lang('a.json', '', 'ps1'), 'json');
  assert.equal(lang('noext', 'text/x-python', 'bash'), 'python');
  assert.equal(lang('Dockerfile', '', 'bash'), 'dockerfile');
});

test('a name with no language: the script kind gives it', () => {
  assert.equal(lang('clipboard.txt', 'text/plain', 'vbs'), 'vbscript');
  assert.equal(lang('clipboard.txt', 'text/plain', 'ps1'), 'powershell');
  assert.equal(lang('decoded_base64_offset12.bin', 'application/octet-stream', 'bat'), 'dos');
  assert.equal(lang('', '', 'js'), 'javascript');
});

test('neither: no language, so the text is plain and has no Format button', () => {
  assert.equal(lang('clipboard.txt', 'text/plain', null), null);
  assert.equal(lang('example0.hash', '', null), null);
  // Kinds with no grammar, and names that are not kinds.
  for (const k of ['au3', 'scpt', 'iss', 'filterlist', '__proto__', 'constructor', 'toString', 'hasOwnProperty', '']) {
    assert.equal(lang('x.txt', '', k), null, k);
  }
});

test('names and types that are object keys, not languages, give none', () => {
  for (const k of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf']) {
    assert.equal(lang('x.' + k, '', null), null, 'ext ' + k);
    assert.equal(lang('x', k, null), null, 'mime ' + k);
    assert.equal(lang(k, k, k), null, 'all ' + k);
  }
});

test('an extension is what follows a dot: a name that is an extension key has none', () => {
  // A file called `c` holding PowerShell is not C: the sniff names it.
  for (const k of ['c', 'go', 'sh', 'js', 'py', 'R', 'm', 't']) {
    assert.equal(lang(k, '', null), null, 'bare ' + k);
    assert.equal(lang(k, '', 'ps1'), 'powershell', 'bare ' + k + ' with a sniffed kind');
    assert.equal(lang('dir/' + k, '', null), null, 'path to ' + k);
  }
  assert.equal(lang('a.c', '', 'ps1'), 'c');
  assert.equal(lang('dir.d/run.SH', '', null), 'bash');
  assert.equal(lang('dir.d/c', '', null), null);
  // Dot files: what follows the dot.
  assert.equal(lang('.bashrc', '', null), 'bash');
  assert.equal(lang('home/.profile', '', null), 'bash');
  // Names matched whole, on purpose.
  assert.equal(lang('Makefile', '', null), 'makefile');
  assert.equal(lang('GNUmakefile', '', null), 'makefile');
  assert.equal(lang('Dockerfile', '', null), 'dockerfile');
  assert.equal(lang('Dockerfile.build', '', null), 'dockerfile');
  assert.equal(lang('etc/profile', '', null), 'bash');
  assert.equal(lang('zshrc', '', null), 'bash');
});

test('every script kind maps to a registered grammar, and is a kind YARA knows', () => {
  const registered = new Set(hljs.listLanguages());
  for (const [kind, l] of Object.entries(PlainTextRenderer.SCRIPT_KIND_LANG)) {
    assert.ok(registered.has(l), `${kind} -> ${l} is not in the vendored hljs bundle`);
    assert.ok(YaraEngine.FORMAT_PREDICATES.is_script.includes(kind), `${kind} is not an is_script kind`);
  }
});

test('pasted scripts are named by the sniff', () => {
  const vbs = fs.readFileSync(path.join(REPO_ROOT, 'examples', 'windows-scripts', 'example.vbs'), 'utf8');
  const file = { name: 'clipboard.txt' };
  assert.equal(lang('clipboard.txt', 'text/plain', RendererRegistry.plaintextScriptKind(file, ctxFor(vbs))), 'vbscript');
  const ps = '$chars = @(104,116,116,112,58,47,47,112,104,105,115,104,105,110,103,46,' +
    '101,120,97,109,112,108,101,46,99,111,109,47,108,111,103,105,110,46,' +
    '104,116,109,108);$url = -join ($chars | ForEach-Object { [char]$_ });' +
    'Start-Process $url\n';
  assert.equal(lang('clipboard.txt', 'text/plain', RendererRegistry.plaintextScriptKind(file, ctxFor(ps))), 'powershell');
  const prose = 'The quick brown fox jumps over the lazy dog. Alice sent a letter to Bob yesterday.';
  assert.equal(RendererRegistry.plaintextScriptKind(file, ctxFor(prose)), null);
});

test('a container\'s kind wins over the sniff; the answer is kept on the context', () => {
  const ctx = ctxFor('Option Explicit\nDim x\nSet o = CreateObject("WScript.Shell")\n');
  assert.equal(RendererRegistry.plaintextScriptKind({ name: 'script', _loupeScriptKind: 'au3' }, ctx), 'au3');
  assert.equal(ctx._plaintextScriptKind, 'au3');
  // A kind YARA does not know is not taken; the sniff decides.
  const ctx2 = ctxFor('Option Explicit\nDim x\nSet o = CreateObject("WScript.Shell")\n');
  assert.equal(RendererRegistry.plaintextScriptKind({ name: 'script', _loupeScriptKind: 'nonsense' }, ctx2), 'vbs');
  // A sniff that throws is no kind.
  const bad = {};
  Object.defineProperty(bad, 'head4k', { get() { throw new Error('boom'); } });
  assert.equal(RendererRegistry.plaintextScriptKind({ name: 'x' }, bad), null);
});

test('a long text of hex digits gets no language (it took 22 s of guessing)', () => {
  const lines = [];
  for (let i = 0; i < 6500; i++) lines.push((i * 2654435761 >>> 0).toString(16).padStart(8, '0').repeat(4));
  const text = lines.join('\n');
  assert.equal(lang('example0.hash', '', RendererRegistry.plaintextScriptKind({ name: 'example0.hash' }, ctxFor(text))), null);
});

test('the renderer never calls highlightAuto', () => {
  const src = fs.readFileSync(path.join(REPO_ROOT, 'src', 'renderers', 'plaintext-renderer.js'), 'utf8')
    .replace(/\/\/.*$/gm, '');
  assert.ok(!/highlightAuto\s*\(/.test(src), 'plaintext-renderer.js calls hljs.highlightAuto');
});

test('an OLE compound file no analyser took says its streams were not read', () => {
  const cfb = new Uint8Array(2048);
  cfb.set([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
  const f = pt.analyzeForSecurity(cfb.buffer, 'object3.cfb');
  assert.ok((f.incomplete || []).some(x => /streams of this OLE compound file were not read/.test(x.what)));
  assert.equal(f.risk, 'low', 'noted, not rated');
  const other = pt.analyzeForSecurity(new Uint8Array(2048).fill(7).buffer, 'x.bin');
  assert.ok(!(other.incomplete || []).length);
});
