'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/autoit-script.fuzz.js
//
// Fuzz the compiled-AutoIt reader (src/renderers/autoit-script.js). The
// format is encrypted, so a flipped byte of an example mostly lands in
// ciphertext; the input is therefore also handed to each plaintext layer
// directly: `AutoItScript.analyse` over it as a program and as an .a3x,
// `decompress` over it behind each generation's header, `detokenise` over
// it, and the input as the stored data of an entry that is then encrypted
// and read whole (the script, then a carried file). Every member listed is
// read. Every size, length, count and distance comes from the input.
// ════════════════════════════════════════════════════════════════════════════

const { defineFuzzTarget } = require('../../helpers/harness.js');
const fs = require('node:fs');
const path = require('node:path');

let B = null;

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js',
    'src/util/bytes.js',
    'src/inner-files.js',
    'src/renderers/autoit-script.js',
  ],
  expose: ['AutoItScript'],

  maxBytes: 1024 * 1024,
  perIterBudgetMs: 5_000,

  onIteration(ctx, data) {
    const A = ctx.AutoItScript;
    if (!A) throw new Error('harness: AutoItScript not exposed');
    if (!B) B = require('../../../helpers/autoit-builder.js')(A);
    const b = data instanceof Uint8Array ? data : new Uint8Array(data);
    const check = (m) => {
      if (m === null) return;
      if (!Array.isArray(m.problems) || !Array.isArray(m.limits) || !Array.isArray(m.entries)) throw new Error('invariant: model malformed');
      if (m.script && !m.script.ok && !m.script.problems.length && !m.script.limits.length && !m.problems.length) throw new Error('invariant: a script not read says nothing about why');
    };
    const readAll = (m, bytes) => {
      for (const e of A.innerFiles(m, bytes)) {
        const d = e.read();
        if (d !== null && !(d instanceof Uint8Array || ArrayBuffer.isView(d))) throw new Error('invariant: a member read returned ' + typeof d);
      }
    };
    for (const host of [{ format: 'pe' }, { format: 'a3x' }]) {
      const f = { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} };
      const m = A.apply(f, b, host);
      check(m);
      if (m) readAll(m, b);
    }
    // The plaintext layers.
    for (const gen of ['EA06', 'EA05']) {
      const r = A.decompress(B.concat([B.ascii(gen), b]), 4 * 1024 * 1024);
      if (r.data && r.data.length > 4 * 1024 * 1024) throw new Error('invariant: decompress passed its cap');
    }
    const t = A.detokenise(b, false);
    if (typeof t.text !== 'string') throw new Error('invariant: detokenise text is not a string');
    if (t.lines > 0 && !t.ok && !t.problems.length && !t.limits.length) throw new Error('invariant: a script not read in full says nothing');
    // The input as an entry's stored data, encrypted as Aut2Exe would.
    const ent = B.entry('EA06', { data: b.subarray(0, 8), stored: B.concat([B.ascii('EA06'), b]), size: b.length });
    const file = B.entry('EA06', { name: 'x.bin', data: b.subarray(0, 8), stored: b, compressed: b.length > 0 && (b[0] & 1) === 1 });
    const wrapped = B.stub(B.script('EA06', [ent, file]));
    const m = A.analyse(wrapped, { format: 'pe' });
    check(m);
    if (m) readAll(m, wrapped);
  },
});

// The examples, and built ones: an EA05 script, a tokenised script whose
// line count and tokens are the fuzzer's to change.
const EX = path.resolve(__dirname, '..', '..', '..', '..', 'examples');
const seeds = ['pe/autoit-dropper.exe', 'pe/autoit-legacy.exe', 'autoit/launcher.a3x']
  .map(rel => fs.readFileSync(path.join(EX, rel)));
{
  const B0 = require('../../../helpers/autoit-builder.js');
  const { loadModules } = require('../../../helpers/load-bundle.js');
  const A0 = loadModules(['src/constants.js', 'src/util/bytes.js', 'src/inner-files.js', 'src/renderers/autoit-script.js'], { expose: ['AutoItScript'] }).AutoItScript;
  const b0 = B0(A0);
  const toks = b0.tokens([[{ kw: 'FUNC' }, { ufn: 'F' }, { op: '(' }, { v: 'A' }, { op: ')' }], [{ kw: 'RETURN' }, { op: '+' }, { n: -1 }], [{ kw: 'ENDFUNC' }], [{ dir: '#NoTrayIcon' }]]);
  seeds.push(Buffer.from(toks));
  seeds.push(Buffer.from(b0.literals('EA06', toks)));
  seeds.push(Buffer.from(b0.stub(b0.script('EA05', [b0.entry('EA05', { name: '>AUTOIT SCRIPT<', data: b0.ascii('MsgBox(0, "a", "b")\r\n'), keySum: 7 * 16 })], { key: new Uint8Array(16).fill(7) }))));
}

module.exports = { fuzz, seeds, name: 'autoit-script' };
