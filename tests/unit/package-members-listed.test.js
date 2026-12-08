'use strict';
// package-members-listed.test.js — browser extensions, npm packages and
// MSIX / APPX list their files for the contents scan (`_innerFiles`), so
// their verdict covers their code, not only their manifest. The files the
// package's own analysis reads (manifest, signature, block map) are left
// out, and what runs comes first, so a package with more files than the
// scan reaches (INNER_MAX_FILES) still has its code analysed.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'vendor/pako.min.js', 'vendor/jszip.min.js', 'src/constants.js', 'src/file-format.js',
  'src/renderer-helpers.js', 'src/decompressor.js', 'src/tar-parser.js', 'src/inner-files.js',
  'src/renderers/npm-renderer.js', 'src/renderers/browserext-renderer.js', 'src/renderers/msix-renderer.js',
], { expose: ['NpmRenderer', 'BrowserExtRenderer', 'MsixRenderer', 'InnerFiles', 'JSZip'] });

const EX = path.join(__dirname, '..', '..', 'examples');
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
async function listed(R, rel) {
  const b = fs.readFileSync(path.join(EX, rel));
  const f = await new R().analyzeForSecurity(ab(b), path.basename(rel));
  return Array.from(f._innerFiles || [], e => e.path);
}

test('npm: every file but package.json, scripts first, readable', async () => {
  const b = fs.readFileSync(path.join(EX, 'npm/npm-example.tgz'));
  const f = await new ctx.NpmRenderer().analyzeForSecurity(ab(b), 'npm-example.tgz');
  const paths = Array.from(f._innerFiles, e => e.path);
  assert.ok(!paths.includes('package/package.json'));
  assert.equal(paths[0], 'package/index.js');
  assert.deepEqual(paths.slice(-2), ['package/LICENSE', 'package/README.md']);
  const data = await f._innerFiles[0].read();
  assert.ok(data && data.length > 0);
});

test('browser extension: its files without the manifest or signature, pages and scripts first', async () => {
  const paths = await listed(ctx.BrowserExtRenderer, 'browser-extensions/ublock-example.xpi');
  assert.ok(paths.length > 10);
  assert.ok(!paths.some(p => /^(manifest\.json|META-INF\/)/i.test(p)), 'own files are left out');
  const firstMedia = paths.findIndex(p => /\.(png|svg|woff2?|ttf)$/i.test(p));
  const lastCode = paths.map(p => /\.(js|html)$/i.test(p)).lastIndexOf(true);
  assert.ok(firstMedia === -1 || lastCode < firstMedia, 'code before images and fonts');
});

test('MSIX: its files without AppxManifest, block map or signature', async () => {
  const paths = await listed(ctx.MsixRenderer, 'windows-installers/example.msix');
  assert.ok(paths.includes('VFS/AppVPackageDrive/Contoso/demo.exe'));
  assert.ok(!paths.some(p => /^(AppxManifest\.xml|AppxBlockMap\.xml|AppxSignature\.p7x|\[Content_Types\]\.xml)$/i.test(p)));
});

test('the order is taken over the whole archive, before MAX_ENTRIES cuts it', async () => {
  const zip = new ctx.JSZip();
  for (let i = 0; i < 30; i++) zip.file(`icons/i${i}.svg`, '<svg/>');
  zip.file('js/main.js', 'console.log(1)');
  const z = await ctx.JSZip.loadAsync(await zip.generateAsync({ type: 'uint8array' }));
  const all = ctx.InnerFiles.fromZip(z, null, { codeFirst: true });
  assert.equal(all[0].path, 'js/main.js', 'the last file in the ZIP, first in the list');
  assert.equal(all.length, 31);
  // Archives keep their own order.
  assert.equal(ctx.InnerFiles.fromZip(z)[0].path, 'icons/i0.svg');
});

test('npm: the file count says why it differs from the files listed', async () => {
  const b = fs.readFileSync(path.join(EX, 'npm/npm-example.tgz'));
  const f = await new ctx.NpmRenderer().analyzeForSecurity(ab(b), 'npm-example.tgz');
  assert.equal(f.metadata['File Count'], '8 (7 listed as files inside; the manifest (package/package.json) is read as the package\'s own)');
  assert.equal(f._innerFiles.length, 7);
});
