'use strict';
// eml-attachment-names.test.js — an attachment's name as a mail client
// shows it: RFC 2047 encoded-words decoded in their charset, so a
// right-to-left override written in one is seen.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['src/constants.js', 'src/renderer-helpers.js', 'src/inner-files.js', 'src/renderers/ole-cfb-parser.js', 'src/container-yara.js', 'src/renderers/eml-renderer.js'],
  { expose: ['EmlRenderer', 'IOC'] },
);
const { EmlRenderer } = ctx;

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const q = (s) => Array.from(Buffer.from(s, 'utf8')).map(c => (c > 0x20 && c < 0x7F && c !== 0x3D && c !== 0x3F && c !== 0x5F ? String.fromCharCode(c) : '=' + c.toString(16).toUpperCase().padStart(2, '0'))).join('');
const RLO = 'invoice\u202Etxt.exe';

// A message with one attachment whose Content-Disposition is `disp`.
function mail(disp) {
  return ['From: a@example.invalid', 'To: b@example.invalid', 'Subject: x', 'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="BB"', '', '--BB', 'Content-Type: text/plain', '', 'hi', '--BB',
    'Content-Type: application/octet-stream', 'Content-Transfer-Encoding: base64', disp, '', b64('MZ'), '--BB--', ''].join('\r\n');
}

test('decodeWords: B and Q words in their charset, blanks between words dropped, other text as it is', () => {
  assert.equal(EmlRenderer.decodeWords('=?UTF-8?B?' + b64(RLO) + '?='), RLO);
  assert.equal(EmlRenderer.decodeWords('=?utf-8?q?' + q(RLO) + '?='), RLO);
  assert.equal(EmlRenderer.decodeWords('=?UTF-8?B?' + b64('in') + '?= =?UTF-8?B?' + b64('voice.pdf') + '?='), 'invoice.pdf');
  assert.equal(EmlRenderer.decodeWords('=?ISO-8859-1?Q?caf=E9?=.txt'), 'caf\u00E9.txt');
  assert.equal(EmlRenderer.decodeWords('=?x-unknown?B?' + b64('a\u00E9') + '?='), 'a\u00E9');
  assert.equal(EmlRenderer.decodeWords('plain.txt'), 'plain.txt');
  assert.equal(EmlRenderer.decodeWords('=?UTF-8?B?!!!?='), '');
  // Hostile: a long header of words and near-words stays bounded.
  const t0 = Date.now();
  EmlRenderer.decodeWords('=?'.repeat(200000));
  EmlRenderer.decodeWords(('=?UTF-8?Q?' + 'a'.repeat(1990) + '?= ').repeat(500));
  assert.ok(Date.now() - t0 < 1000);
});

test('an attachment name in RFC 2047 form is decoded, and a right-to-left override in it is a finding', async () => {
  for (const disp of [
    'Content-Disposition: attachment; filename="=?UTF-8?B?' + b64(RLO) + '?="',
    'Content-Disposition: attachment; filename==?UTF-8?B?' + b64(RLO) + '?=',
    'Content-Disposition: attachment; filename="=?UTF-8?Q?' + q(RLO) + '?="',
  ]) {
    const f = await new EmlRenderer().analyzeForSecurity(new TextEncoder().encode(mail(disp)).buffer);
    const names = JSON.parse(JSON.stringify((f._innerFiles || []).map(e => e.path)));
    assert.ok(names.includes(RLO), disp + ': ' + JSON.stringify(names));
    assert.ok(f.externalRefs.some(r => /Bidirectional text override in attachment filename/.test(r.url)), disp);
    assert.notEqual(f.risk, 'low');
  }
});
