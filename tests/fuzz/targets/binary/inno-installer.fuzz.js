'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/inno-installer.fuzz.js
//
// Fuzz the Inno Setup installer reader (src/renderers/inno-installer.js):
// the installer is read from the loader's offset table, then every member
// it lists is read in order and the first few again backwards (a chunk
// started over). The first byte picks the input's shape: 'raw' takes the
// rest as the setup data and files (the table pointing at its start), with
// the setup data id of a release picked by the second byte; 'mutate' takes
// the example installer (examples/windows-installers/inno-setup-example.exe,
// Inno Setup 6.7.0's layout, LZMA) and changes up to eight bytes of its
// payload at offsets the input names, so a mutation reaches the record
// walk, the Pascal script and the member reads with blocks that may still
// read.
//
// Invariants: reading never throws; a member read resolves a byte array or
// rejects with a reason (`innerWhy`) the contents scan knows; the listing
// file stays under what the scan analyses of a text; an unmutated example
// gives every file back; an iteration ends in time.
// ════════════════════════════════════════════════════════════════════════════

const fs = require('node:fs');
const path = require('node:path');
const { defineFuzzTarget } = require('../../helpers/harness.js');

const EXAMPLE = fs.readFileSync(path.join(__dirname, '..', '..', '..', '..', 'examples', 'windows-installers', 'inno-setup-example.exe'));
const WHY = new Set(['unsupported', 'encrypted', 'limit', 'unreadable', 'size', 'budget', 'unpacktime']);
const MODES = ['raw', 'mutate'];
const IDS = ['Inno Setup Setup Data (6.7.0)', 'Inno Setup Setup Data (6.1.0) (u)', 'Inno Setup Setup Data (5.5.7)', 'Inno Setup Setup Data (7.1.1)', 'Inno Setup Setup Data (6.5.2)'];

// The loader's offset table (version 1 or 2) where RCDATA 11111 holds it.
function table(b) {
  const id = Buffer.from([0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A]);
  const p = Buffer.from(b.buffer, b.byteOffset, b.length).indexOf(id);
  const v = new DataView(b.buffer, b.byteOffset, b.length);
  const u32 = (o) => v.getUint32(o, true);
  const u64 = (o) => Number(v.getBigUint64(o, true));
  return u32(p + 12) === 1
    ? { ver: 'version 1', total: u32(p + 16), offExe: u32(p + 20), sizeExe: u32(p + 24), crcExe: u32(p + 28), off0: u32(p + 32), off1: u32(p + 36) }
    : { ver: 'version 2', total: u64(p + 16), offExe: u64(p + 24), sizeExe: u32(p + 32), crcExe: u32(p + 36), off0: u64(p + 40), off1: u64(p + 48) };
}
const LOADER = table(new Uint8Array(EXAMPLE));

const fuzz = defineFuzzTarget({
  modules: [
    'vendor/pako.min.js',
    'src/constants.js',
    'src/hashes.js',
    'src/util/bytes.js',
    'src/codecs/codec-budget.js',
    'src/codecs/lzma.js',
    'src/codecs/filters.js',
    'src/codecs/xz.js',
    'src/codecs/bzip2.js',
    'src/codecs/inflate.js',
    'src/archive-budget.js',
    'src/inner-files.js',
    'src/renderers/inno-layouts.js',
    'src/renderers/inno-installer.js',
  ],
  expose: ['InnoInstaller', 'ArchiveBudget', 'CodecBudget', 'PARSER_LIMITS'],

  maxBytes: 64 * 1024,
  perIterBudgetMs: 10_000,

  async onIteration(ctx, data) {
    const { InnoInstaller, ArchiveBudget, CodecBudget, PARSER_LIMITS } = ctx;
    if (!InnoInstaller) throw new Error('harness: InnoInstaller not exposed');
    const b = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (b.length < 2) return;
    const mode = MODES[b[0] % MODES.length];
    let bytes, loader, whole = false;
    if (mode === 'raw') {
      // [the id, 64 bytes][the rest]: the table's setup data at 0, its
      // files at 0, its Setup program nowhere.
      const id = Buffer.alloc(64);
      id.write(IDS[b[1] % IDS.length], 0, 'latin1');
      bytes = Uint8Array.from(Buffer.concat([id, Buffer.from(b.subarray(2))]));
      loader = { ver: 'version 2', total: bytes.length, offExe: 0, sizeExe: 0, crcExe: 0, off0: 0, off1: 64 };
    } else {
      bytes = Uint8Array.from(EXAMPLE);
      const span = bytes.length - LOADER.off1;
      const edits = b.length > 2 ? b[2] % 9 : 0;
      for (let e = 0, p = 3; e < edits && p + 2 < b.length; e++, p += 3) bytes[LOADER.off1 + (((b[p] << 8) | b[p + 1]) % span)] = b[p + 2];
      loader = LOADER;
      whole = edits === 0;
    }
    InnoInstaller.limits = () => Object.assign({}, PARSER_LIMITS, { INNER_FILE_MS: 3000, INNO_SCRIPT_MS: 2000, INNO_SETUP_MS: 2000 });
    const findings = {};
    ctx.analysisIncomplete = (f, what, why, severity) => { (f.incomplete || (f.incomplete = [])).push({ what, why, severity }); };
    const t0 = Date.now();
    const r = InnoInstaller.read(bytes, { kind: 'inno', loader }, { findings, archiveBudget: new ArchiveBudget(), decodeBudget: new CodecBudget() });
    if (r.script) {
      const text = await r.script.read();
      if (!(text instanceof Uint8Array)) throw new Error('invariant: the listing read gave ' + typeof text);
      if (text.length > PARSER_LIMITS.INNER_TEXT_BYTES || text.length !== r.script.size) throw new Error('invariant: the listing is ' + text.length + ' bytes (its entry says ' + r.script.size + ')');
    }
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
    let got = 0;
    for (const e of r.members) { if (await read(e)) got++; }
    for (let i = Math.min(r.members.length, 4) - 1; i >= 0; i--) await read(r.members[i]);
    if (whole && (got !== 4 || (findings.incomplete || []).length)) throw new Error('invariant: the example did not come back whole (' + got + ' files; ' + JSON.stringify(findings.incomplete || []) + ')');
    if (Date.now() - t0 > 9000) throw new Error('invariant: an iteration took ' + (Date.now() - t0) + ' ms');
  },
});

// The example unchanged, a few byte changes in it, and raw setup data.
const seeds = [
  Buffer.from([1, 0, 0]),
  Buffer.from([1, 0, 3, 0, 20, 0xFF, 0, 40, 0x7F, 1, 7, 0x80]),
  Buffer.from([1, 0, 2, 0x0A, 0x40, 0x00, 0x0A, 0x80, 0x01]),
  Buffer.concat([Buffer.from([0, 0]), EXAMPLE.subarray(LOADER.off0 + 64, LOADER.off0 + 64 + 600)]),
];

module.exports = { fuzz, seeds, name: 'inno-installer' };
