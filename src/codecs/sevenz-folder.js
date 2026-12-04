'use strict';
// ════════════════════════════════════════════════════════════════════════════
// sevenz-folder.js — a 7-Zip folder's coders as one stream.
//
// A 7z folder is a small graph: coders with numbered input and output
// streams, bind pairs that feed one coder's output into another's input,
// and packed streams (bytes in the archive) on the inputs nothing feeds.
// The folder's output is the one output no bind pair consumes. Layout from
// 7zFormat.txt (LZMA SDK, public domain).
//
//   SevenZFolder.open(folder, packs, opts) → stream (codec-budget.js)
//     folder: { coders: [{ id, props, nIn, nOut }], bindPairs: [[in, out]],
//               packed: [in, …], unpackSizes: [one per output] }
//             `id` a hex string ('030101') or bytes; `props` bytes.
//     packs:  Uint8Array per entry of `packed`, in that order.
//   SevenZFolder.methodName(id) → 'LZMA', 'BCJ2', 'AES', … or the hex id.
//
// Coders: Copy, LZMA, LZMA2, BCJ (x86), BCJ2, PPC, IA64, ARM, ARMT, SPARC,
// ARM64, Delta. Anything else stops the stream with 'unsupported' and
// `error.method` set to its name (AES: the archive is encrypted). LZMA and
// LZMA2 read from bytes: when another coder feeds one, that coder's output
// is read first, up to `opts.chainCap` (default 64 MiB). `opts.coders`
// ({ name: (inputs, props, outSize, opts) → stream }) adds or replaces
// coders by method name.
// ════════════════════════════════════════════════════════════════════════════

const SevenZFolder = (() => {
  const ERR = Codecs.ERR;
  const MAX_CODERS = 64;

  const METHODS = Object.freeze({
    '00': 'Copy', '03': 'Delta', '04': 'BCJ', '05': 'PPC', '06': 'IA64', '07': 'ARM', '08': 'ARMT',
    '09': 'SPARC', '0a': 'ARM64', '0b': 'RISCV', '21': 'LZMA2', '030101': 'LZMA',
    '03030103': 'BCJ', '0303011b': 'BCJ2', '03030205': 'PPC', '03030401': 'IA64', '03030501': 'ARM',
    '03030701': 'ARMT', '03030805': 'SPARC', '030401': 'PPMd', '040108': 'Deflate', '040109': 'Deflate64',
    '040202': 'BZip2', '06f10701': 'AES', '04f71101': 'zstd', '04f71102': 'Brotli', '04f71104': 'LZ4',
    '04f71105': 'LZ5', '04f71106': 'Lizard',
  });

  const hex = (id) => (typeof id === 'string' ? id.toLowerCase()
    : Array.from(id || [], (b) => b.toString(16).padStart(2, '0')).join(''));

  function methodName(id) {
    const h = hex(id);
    return METHODS[h] || ('method ' + (h || '(none)'));
  }

  function failed(code, message, method) {
    const s = Codecs.failed(code, message);
    if (method) s.error.method = method;
    return s;
  }

  const u32le = (p) => (p && p.length >= 4 ? (p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24)) >>> 0 : 0);

  function open(folder, packs, opts) {
    const o = opts || {};
    const coders = (folder && folder.coders) || [];
    const binds = (folder && folder.bindPairs) || [];
    const packed = (folder && folder.packed) || [];
    const sizes = (folder && folder.unpackSizes) || [];
    if (!coders.length || coders.length > MAX_CODERS) return failed(ERR.CORRUPT, 'the 7z folder has no coders or too many');
    const inBase = [], outBase = [];
    let nIn = 0, nOut = 0;
    for (const c of coders) {
      if (!(c.nIn >= 1 && c.nIn <= MAX_CODERS && c.nOut >= 1 && c.nOut <= MAX_CODERS)) return failed(ERR.CORRUPT, 'a 7z coder has a bad stream count');
      inBase.push(nIn); outBase.push(nOut);
      nIn += c.nIn; nOut += c.nOut;
    }
    if (binds.length !== nOut - 1 || packed.length !== nIn - binds.length) return failed(ERR.CORRUPT, 'the 7z folder\'s bind pairs do not add up');
    if (packs.length < packed.length) return failed(ERR.TRUNCATED, 'a packed stream of the 7z folder is missing');
    const boundOut = new Set(binds.map((b) => b[1]));
    let main = -1;
    for (let i = 0; i < nOut; i++) if (!boundOut.has(i)) { main = i; break; }
    if (main < 0) return failed(ERR.CORRUPT, 'the 7z folder has no output');

    const building = new Set();
    const build = (outIdx) => {
      if (building.has(outIdx)) return failed(ERR.CORRUPT, 'the 7z folder\'s bind pairs form a loop');
      building.add(outIdx);
      let ci = -1;
      for (let k = 0; k < coders.length; k++) {
        if (outIdx >= outBase[k] && outIdx < outBase[k] + coders[k].nOut) { ci = k; break; }
      }
      if (ci < 0) return failed(ERR.CORRUPT, 'a 7z bind pair names an output that does not exist');
      const c = coders[ci];
      const name = methodName(c.id);
      if (c.nOut !== 1) return failed(ERR.UNSUPPORTED, `7z coder ${name} with ${c.nOut} outputs is not supported`, name);
      const inputs = [];
      for (let j = 0; j < c.nIn; j++) {
        const inIdx = inBase[ci] + j;
        const k = packed.indexOf(inIdx);
        if (k >= 0) { inputs.push(packs[k]); continue; }
        const bp = binds.find((b) => b[0] === inIdx);
        if (!bp) return failed(ERR.CORRUPT, 'a 7z coder input is fed by nothing');
        inputs.push(build(bp[1]));
      }
      const outSize = Number.isFinite(sizes[outIdx]) ? sizes[outIdx] : -1;
      return coder(c, name, inputs, outSize, o, (idx) => (Number.isFinite(sizes[idx]) ? sizes[idx] : -1), binds, inBase[ci]);
    };
    return build(main);
  }

  // LZMA reads bytes: a coder's output feeding it is read whole first.
  function bytesOf(input, cap) {
    if (input instanceof Uint8Array) return { bytes: input };
    const r = Codecs.readAll(input, cap);
    if (r.error) return { error: r.error };
    return { bytes: r.bytes };
  }

  function coder(c, name, inputs, outSize, o, sizeOf, binds, inBase) {
    const props = c.props instanceof Uint8Array ? c.props : new Uint8Array(0);
    if (o.coders && typeof o.coders[name] === 'function') return o.coders[name](inputs, props, outSize, o);
    const one = inputs[0];
    const asBytes = () => {
      const cap = Number.isFinite(o.chainCap) ? o.chainCap : 64 * 1024 * 1024;
      const r = bytesOf(one, cap);
      return r;
    };
    switch (name) {
      case 'Copy': {
        if (one instanceof Uint8Array) return new Codecs.BytesStream(outSize >= 0 ? one.subarray(0, outSize) : one, o);
        return one;
      }
      case 'LZMA': {
        const r = asBytes();
        if (r.error) return failed(r.error.code, r.error.message, r.error.method);
        return Lzma.raw(r.bytes, { props, outSize }, o);
      }
      case 'LZMA2': {
        if (props.length < 1) return failed(ERR.CORRUPT, 'LZMA2 coder has no properties');
        const r = asBytes();
        if (r.error) return failed(r.error.code, r.error.message, r.error.method);
        return Lzma.lzma2(r.bytes, { dictProp: props[0], outSize }, o);
      }
      case 'BCJ': return Filters.x86(one, { start: u32le(props) }, o);
      case 'PPC': return Filters.powerpc(one, { start: u32le(props) }, o);
      case 'IA64': return Filters.ia64(one, { start: u32le(props) }, o);
      case 'ARM': return Filters.arm(one, { start: u32le(props) }, o);
      case 'ARMT': return Filters.armThumb(one, { start: u32le(props) }, o);
      case 'SPARC': return Filters.sparc(one, { start: u32le(props) }, o);
      case 'ARM64': return Filters.arm64(one, { start: u32le(props) }, o);
      case 'Delta': return Filters.delta(one, { distance: (props.length ? props[0] : 0) + 1 }, o);
      case 'BCJ2': {
        if (inputs.length !== 4) return failed(ERR.CORRUPT, 'BCJ2 needs four inputs');
        return Filters.bcj2(inputs[0], inputs[1], inputs[2], inputs[3], { outSize }, o);
      }
      case 'AES':
        return failed(ERR.UNSUPPORTED, 'the data is encrypted (7z AES-256)', name);
      default:
        return failed(ERR.UNSUPPORTED, `7z ${name} is not supported`, name);
    }
  }

  return Object.freeze({ open, methodName, hex, METHODS });
})();

if (typeof window !== 'undefined') window.SevenZFolder = SevenZFolder;
