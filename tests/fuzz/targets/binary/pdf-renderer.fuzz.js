'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/pdf-renderer.fuzz.js
//
// Fuzz `PdfRenderer.prototype.analyzeForSecurity(buffer, fileName)` without
// pdf.js: the raw scan and Loupe's own PDF reader (objects, object
// streams, filter chains, decryption, the action graph, XFA scripts) and
// the script classifier. Every offset, length, count, filter and key in
// those comes from the file.
// ════════════════════════════════════════════════════════════════════════════

const zlib = require('node:zlib');
const { defineFuzzTarget } = require('../../helpers/harness.js');
const { loadSeeds } = require('../../helpers/seed-corpus.js');

const VALID_RISK = new Set(['low', 'medium', 'high', 'critical']);
const VALID_IOC_VALUES = new Set();

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js',
    'src/util/bytes.js',
    'src/util/cipher.js',
    'src/hashes.js',
    'src/decompressor.js',
    'src/container-yara.js',
    'src/inner-files.js',
    'src/renderers/pdf-renderer.js',
  ],
  expose: ['IOC', 'PdfRenderer'],
  shims: { DecompressionStream, Blob, Response, crypto: globalThis.crypto, atob },

  maxBytes: 4 * 1024 * 1024,
  perIterBudgetMs: 5_000,

  isExpectedError(err) {
    return !!(err && typeof err.message === 'string' && err.message.startsWith('parser-limit:'));
  },

  async onIteration(ctx, data) {
    const { IOC, PdfRenderer } = ctx;
    if (!PdfRenderer) throw new Error('harness: PdfRenderer not exposed');
    if (VALID_IOC_VALUES.size === 0) for (const v of Object.values(IOC)) VALID_IOC_VALUES.add(v);

    const buf = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
    const findings = await new PdfRenderer().analyzeForSecurity(buf, 'fuzz.pdf');

    if (!findings || typeof findings !== 'object') throw new Error('invariant: analyzeForSecurity returned non-object');
    if (!VALID_RISK.has(findings.risk)) throw new Error(`invariant: findings.risk ${JSON.stringify(findings.risk)} invalid`);
    if (!Array.isArray(findings.externalRefs)) throw new Error('invariant: externalRefs not array');
    for (const ref of findings.externalRefs) {
      if (!ref || typeof ref !== 'object') throw new Error('invariant: externalRef not object');
      if (ref.type !== undefined && !VALID_IOC_VALUES.has(ref.type)) {
        throw new Error(`invariant: externalRef.type ${JSON.stringify(ref.type)} not in IOC.*`);
      }
    }
    for (const s of (findings.metadata && findings.metadata.pdfJavaScripts) || []) {
      if (!s || typeof s.source !== 'string') throw new Error('invariant: script without a source');
    }
  },
});

// The examples, and two small files for the paths they do not reach: an
// object stream behind LZW-like filter chains with a /Next chain, and an
// XFA form with event scripts.
const seeds = loadSeeds({
  dirs: ['pdf'],
  extensions: ['pdf'],
  perFileMaxBytes: 1024 * 1024,
  totalMaxBytes: 4 * 1024 * 1024,
  maxSeeds: 8,
});
{
  const inner = '<< /Type /Catalog /OpenAction 5 0 R /AA << /WC 6 0 R >> >>\n' +
    '<< /S /GoTo /D [0 /Fit] /Next [6 0 R] >>\n<< /S /JavaScript /JS (var e = eval; e\\(this.info.Title\\);) >>\n';
  const hdr = `1 0 5 ${inner.indexOf('\n') + 1} 6 ${inner.indexOf('\n', inner.indexOf('\n') + 1) + 1} `;
  const data = zlib.deflateSync(Buffer.from(hdr + inner, 'latin1')).toString('hex') + '>';
  seeds.push(Buffer.from(`%PDF-1.5\n7 0 obj\n<< /Type /ObjStm /N 3 /First ${hdr.length} /Filter [/AHx /Fl] /Length ${data.length} >>\nstream\n${data}\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n`, 'latin1'));
  const xdp = '<template><subform name="f"><field name="x"><event activity="initialize"><script contentType="application/x-javascript">' +
    'xfa.host.gotoURL("https://example.invalid/");</script></event><event activity="docReady"><submit target="https://example.invalid/c"/></event></field></subform></template>';
  seeds.push(Buffer.from(`%PDF-1.7\n1 0 obj\n<< /Type /Catalog /AcroForm << /XFA [(template) 2 0 R] >> >>\nendobj\n2 0 obj\n<< /Length ${xdp.length} >>\nstream\n${xdp}\nendstream\nendobj\n%%EOF\n`, 'latin1'));
}

module.exports = { fuzz, seeds, name: 'pdf-renderer' };
