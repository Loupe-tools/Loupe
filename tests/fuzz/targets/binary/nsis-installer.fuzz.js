'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/nsis-installer.fuzz.js
//
// Fuzz the NSIS installer reader (src/renderers/nsis-installer.js): the
// payload is read from its firstheader, then every member it lists is read
// in order and the first few again backwards (a solid stream started over).
// The first byte picks the input's shape: 'raw' takes the rest as a
// payload; 'mutate' takes one of the makensis-built payloads of
// tests/fixtures/nsis/ (by the second byte) and changes up to eight bytes
// at offsets the input names, so a mutation reaches the script walk and the
// member reads with a header that may still read.
//
// Invariants: reading never throws; a member read resolves a byte array or
// rejects with a reason (`innerWhy`) the contents scan knows; the script
// file stays under what the scan analyses of a text, and its read decodes
// nothing; an unmutated payload gives every file's
// bytes back; an iteration ends in time.
// ════════════════════════════════════════════════════════════════════════════

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { defineFuzzTarget } = require('../../helpers/harness.js');

const DIR = path.join(__dirname, '..', '..', '..', 'fixtures', 'nsis');
const VECTORS = JSON.parse(fs.readFileSync(path.join(DIR, 'vectors.json'), 'utf8'));
const NAMES = Object.keys(VECTORS.payloads).sort();
const PAYLOADS = NAMES.map((n) => fs.readFileSync(path.join(DIR, n + '.payload')));
const WHY = new Set(['unsupported', 'encrypted', 'limit', 'unreadable', 'size', 'budget', 'unpacktime']);
const MODES = ['raw', 'mutate'];

const fuzz = defineFuzzTarget({
  modules: [
    'vendor/pako.min.js',
    'src/constants.js',
    'src/util/bytes.js',
    'src/codecs/codec-budget.js',
    'src/codecs/lzma.js',
    'src/codecs/filters.js',
    'src/codecs/xz.js',
    'src/codecs/bzip2.js',
    'src/codecs/inflate.js',
    'src/codecs/sevenz-folder.js',
    'src/archive-budget.js',
    'src/inner-files.js',
    'src/archive-analysis.js',
    'src/renderers/seven7-renderer.js',
    'src/renderers/sevenz-members.js',
    'src/renderers/nsis-installer.js',
  ],
  expose: ['NsisInstaller', 'ArchiveBudget', 'CodecBudget', 'PARSER_LIMITS'],

  maxBytes: 64 * 1024,
  perIterBudgetMs: 10_000,

  async onIteration(ctx, data) {
    const { NsisInstaller, ArchiveBudget, CodecBudget, PARSER_LIMITS } = ctx;
    if (!NsisInstaller) throw new Error('harness: NsisInstaller not exposed');
    const b = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (b.length < 2) return;
    const mode = MODES[b[0] % MODES.length];
    let pay, whole = false;
    if (mode === 'raw') pay = Uint8Array.from(b.subarray(1));
    else {
      const k = b[1] % PAYLOADS.length;
      pay = Uint8Array.from(PAYLOADS[k]);
      const edits = b.length > 2 ? b[2] % 9 : 0;
      for (let e = 0, p = 3; e < edits && p + 2 < b.length; e++, p += 3) pay[((b[p] << 8) | b[p + 1]) % pay.length] = b[p + 2];
      // Deflate only where the reader's context has its inflater (a context
      // that loads pako as a module has none).
      const inflates = typeof ctx.pako !== 'undefined' && !!ctx.pako && typeof ctx.pako.Inflate === 'function';
      whole = edits === 0 && (inflates || !NAMES[k].startsWith('zlib'));
    }
    if (pay.length < 28) return;
    NsisInstaller.limits = () => Object.assign({}, PARSER_LIMITS, { INNER_FILE_MS: 3000, NSIS_SCRIPT_MS: 2000, NSIS_HEADER_MS: 2000 });
    const total = pay[24] | (pay[25] << 8) | (pay[26] << 16) | ((pay[27] << 24) >>> 0);
    const hit = { kind: 'nsis', payload: { offset: 0, size: total >>> 0 } };
    const findings = {};
    ctx.analysisIncomplete = (f, what, why, severity) => { (f.incomplete || (f.incomplete = [])).push({ what, why, severity }); };
    const t0 = Date.now();
    const db = new CodecBudget();
    const r = NsisInstaller.read(pay, hit, { findings, archiveBudget: new ArchiveBudget(), decodeBudget: db });
    if (r.script) {
      // The listing as a file: no more than the contents scan analyses of
      // a text, and nothing of the payload decoded to give it.
      const used = db.used;
      const text = await r.script.read();
      if (!(text instanceof Uint8Array)) throw new Error('invariant: the script read gave ' + typeof text);
      if (text.length > PARSER_LIMITS.INNER_TEXT_BYTES || text.length !== r.script.size) throw new Error('invariant: the listing is ' + text.length + ' bytes (its entry says ' + r.script.size + ')');
      if (db.used !== used) throw new Error('invariant: the script read decoded ' + (db.used - used) + ' bytes');
    }
    const got = new Map();
    const read = async (e) => {
      try {
        const out = await e.read();
        if (!(out instanceof Uint8Array || ArrayBuffer.isView(out))) throw new Error('invariant: a member read gave ' + typeof out);
        return out;
      } catch (err) {
        if (err && err.message && err.message.startsWith('invariant:')) throw err;
        if (!err || !WHY.has(err.innerWhy)) throw new Error('invariant: a member read failed without a reason: ' + (err && err.message));
        return null;
      }
    };
    for (const e of r.members) { const out = await read(e); if (out) got.set(e.path, out); }
    for (let i = Math.min(r.members.length, 4) - 1; i >= 0; i--) await read(r.members[i]);
    if (whole) {
      for (const x of VECTORS.files) {
        const out = got.get(x.path);
        if (!out || crypto.createHash('sha256').update(out).digest('hex') !== x.sha256) throw new Error('invariant: ' + x.path + ' did not come back whole');
      }
    }
    if (Date.now() - t0 > 9000) throw new Error('invariant: an iteration took ' + (Date.now() - t0) + ' ms');
  },
});

// Each makensis-built payload unchanged, and a few byte changes in each.
const seeds = [];
for (let k = 0; k < PAYLOADS.length; k++) {
  seeds.push(Buffer.from([1, k, 0]));
  seeds.push(Buffer.from([1, k, 3, 0, 20, 0xFF, 0, 40, 0x7F, 1, 7, 0x80]));
}
seeds.push(Buffer.concat([Buffer.from([0]), PAYLOADS[0].subarray(0, 600)]));

module.exports = { fuzz, seeds, name: 'nsis-installer' };
