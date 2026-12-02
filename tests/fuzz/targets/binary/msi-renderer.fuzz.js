'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/msi-renderer.fuzz.js
//
// Fuzz `MsiRenderer.prototype.analyzeForSecurity(buffer, fileName)`. It
// parses the OLE compound file, the string pool, `_Columns` and the
// column-major CustomAction / Property tables, rates each custom action
// and lists the streams the package carries for the contents scan. Every
// count and offset in those comes from the file.
// ════════════════════════════════════════════════════════════════════════════

const { defineFuzzTarget } = require('../../helpers/harness.js');
const { loadSeeds } = require('../../helpers/seed-corpus.js');

const VALID_RISK = new Set(['low', 'medium', 'high', 'critical']);
const VALID_IOC_VALUES = new Set();

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js',
    'src/inner-files.js',
    'src/renderers/ole-cfb-parser.js',
    'src/renderers/msi-renderer.js',
  ],
  expose: ['IOC', 'MsiRenderer'],

  maxBytes: 4 * 1024 * 1024,
  perIterBudgetMs: 5_000,

  isExpectedError(err) {
    return !!(err && typeof err.message === 'string' && err.message.startsWith('parser-limit:'));
  },

  onIteration(ctx, data) {
    const { IOC, MsiRenderer } = ctx;
    if (!MsiRenderer) throw new Error('harness: MsiRenderer not exposed');
    if (VALID_IOC_VALUES.size === 0) for (const v of Object.values(IOC)) VALID_IOC_VALUES.add(v);

    const buf = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
    const findings = new MsiRenderer().analyzeForSecurity(buf, 'fuzz.msi');

    if (!findings || typeof findings !== 'object') throw new Error('invariant: analyzeForSecurity returned non-object');
    if (!VALID_RISK.has(findings.risk)) throw new Error(`invariant: findings.risk ${JSON.stringify(findings.risk)} invalid`);
    if (!Array.isArray(findings.externalRefs)) throw new Error('invariant: externalRefs not array');
    for (const ref of findings.externalRefs) {
      if (!ref || typeof ref !== 'object') throw new Error('invariant: externalRef not object');
      if (ref.type !== undefined && !VALID_IOC_VALUES.has(ref.type)) {
        throw new Error(`invariant: externalRef.type ${JSON.stringify(ref.type)} not in IOC.*`);
      }
    }
    if ((findings.msiCustomActions || []).length > 500) throw new Error('invariant: more than 500 custom actions rated');
    for (const e of findings._innerFiles || []) {
      if (!e || typeof e.path !== 'string' || !e.path) throw new Error('invariant: inner file without a path');
    }
  },
});

const seeds = loadSeeds({
  dirs: ['windows-installers'],
  extensions: ['msi'],
  perFileMaxBytes: 2 * 1024 * 1024,
  totalMaxBytes: 4 * 1024 * 1024,
  maxSeeds: 8,
});

module.exports = { fuzz, seeds, name: 'msi-renderer' };
