'use strict';
// msg-renderer.test.js — Outlook .msg body and string decoding:
// compressed RTF (MS-OXRTFCP), HTML / text from RTF (MS-OXRTFEX), and the
// code page used for 8-bit string properties.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['src/constants.js', 'src/renderer-helpers.js', 'src/inner-files.js', 'src/renderers/ole-cfb-parser.js', 'src/container-yara.js', 'src/renderers/eml-renderer.js', 'src/renderers/msg-renderer.js'],
  { expose: ['MsgRenderer', 'OleCfbParser'] },
);
const { MsgRenderer: M } = ctx;
const hex = s => Uint8Array.from(s.trim().split(/\s+/).map(x => parseInt(x, 16)));

test('decompressRtf: MS-OXRTFCP compressed vector', () => {
  const c = hex('2d 00 00 00 2b 00 00 00 4c 5a 46 75 f1 c5 c7 a7 03 00 0a 00 72 63 70 67 31 32 35 42 32 0a f3 20 68 65 6c 09 00 20 62 77 05 b0 6c 64 7d 0a 80 0f a0');
  assert.equal(M.decompressRtf(c), '{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n');
  assert.equal(M._RTF_PREBUF.length, 207);
});

test('decompressRtf: uncompressed (MELA) and invalid streams', () => {
  const body = Buffer.from('{\\rtf1 hi}', 'latin1');
  const mela = new Uint8Array(16 + body.length);
  new DataView(mela.buffer).setUint32(0, body.length + 12, true);
  new DataView(mela.buffer).setUint32(4, body.length, true);
  new DataView(mela.buffer).setUint32(8, 0x414C454D, true);
  mela.set(body, 16);
  assert.equal(M.decompressRtf(mela), '{\\rtf1 hi}');
  assert.equal(M.decompressRtf(new Uint8Array(20)), '');
});

test('rtfBody: HTML encapsulated with \\fromhtml1', () => {
  const rtf = '{\\rtf1\\ansi\\ansicpg1252\\fromhtml1 \\deff0{\\fonttbl{\\f0\\fswiss Arial;}}\r\n' +
    '{\\*\\htmltag19 <html>}{\\*\\htmltag64 <p>}\\htmlrtf {\\htmlrtf0 Caf\\\'e9 \\u8364? price}\\htmlrtf0 ' +
    '{\\*\\htmltag84 <a href="https://x.example.invalid/">}\\htmlrtf {\\htmlrtf0 link}\\htmlrtf0 {\\*\\htmltag92 </a>}' +
    '{\\*\\htmltag72 </p>}{\\*\\htmltag27 </html>}}';
  const out = M.rtfBody(rtf);
  assert.equal(out.html, '<html><p>Café € price<a href="https://x.example.invalid/">link</a></p></html>');
});

test('rtfBody: plain text from an ordinary RTF body, code page applied', () => {
  const rtf = '{\\rtf1\\ansi\\ansicpg1251\\deff0{\\fonttbl{\\f0 Arial;}}{\\colortbl;\\red0\\green0\\blue0;}' +
    '\\pard \\\'cf\\\'f0\\\'e8\\\'e2\\\'e5\\\'f2\\par second line\\tab x}';
  assert.equal(M.rtfBody(rtf).text, 'Привет\nsecond line\tx');
});

test('lcidCodepage: ANSI code page of common locales', () => {
  assert.equal(M.lcidCodepage(1031), 1252);
  assert.equal(M.lcidCodepage(1049), 1251);
  assert.equal(M.lcidCodepage(1041), 932);
  assert.equal(M.lcidCodepage(2052), 936);
  assert.equal(M.lcidCodepage(0), 0);
});

test('phishing-rtf-only.msg: ANSI strings, headers, HTML from RTF, YARA input', async () => {
  const file = path.join(__dirname, '..', '..', 'examples', 'email', 'phishing-rtf-only.msg');
  const bytes = new Uint8Array(fs.readFileSync(file));
  const r = new M();
  const msg = r._extract(new ctx.OleCfbParser(bytes).parse());
  assert.equal(msg.subject, 'Action required: mailbox storage full');
  assert.match(msg.from, /^Microsoft 365 Security <no-reply@microsoft-secure\.example\.invalid>$/);
  assert.match(msg.bodyHtml, /<a href="https:\/\/login\.example\.invalid\/owa\/auth\/verify\.aspx/);
  const f = await r.analyzeForSecurity(bytes.buffer);
  const urls = f.externalRefs.map(x => x.url);
  assert.ok(urls.some(u => /spf=fail/.test(u)), 'auth failure from transport headers');
  assert.ok(urls.some(u => /^Reply-To/.test(u)), 'Reply-To mismatch');
  assert.ok(urls.includes('Mailbox-Verification.html'));
  const tail = Buffer.from(new Uint8Array(f.augmentedBuffer).subarray(bytes.length)).toString('utf8');
  assert.match(tail, /Authentication-Results:.*spf=fail/);
  assert.match(tail, /Content-Type: text\/html/);
});
