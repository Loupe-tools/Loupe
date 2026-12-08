'use strict';
// transforms.js — the obfuscations the deobfuscation-depth measure applies
// to its payloads (payloads.js), one set per language.
//
// Each transform does what a public obfuscator or a common dropper does to
// a script, written out here so the corpus is generated in a test run
// rather than checked in: string pieces glued back together, character
// codes, reversal, junk removed by Replace, a decoder function with a key,
// Base64 / compression / XOR stages around an Execute / eval / IEX, layer
// upon layer. Outputs of the real tools (Invoke-Obfuscation,
// Invoke-DOSfuscation, Bashfuscator, macro_pack, javascript-obfuscator,
// JSFuck) are checked in under samples/ (see README.md).
//
// A transform is `(payloadText, rng) => scriptText`. `rng` is seeded from
// the payload, the technique and the seed number, so a run is repeatable.
// Technique names start with `s-` (each string literal rewritten), `t-`
// (tokens rewritten), or `w-` (the whole script wrapped in a stage that
// decodes and runs it).

const zlib = require('node:zlib');
const crypto = require('node:crypto');

// ── Helpers ──────────────────────────────────────────────────────────────

function makeRng(seedText) {
  let h = 2166136261;
  for (let i = 0; i < seedText.length; i++) { h ^= seedText.charCodeAt(i); h = Math.imul(h, 16777619); }
  let s = h >>> 0;
  const next = () => {
    s = (s + 0x6D2B79F5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int(n) { return Math.floor(next() * Math.max(1, n)); },
    range(a, b) { return a + Math.floor(next() * (b - a + 1)); },
    pick(arr) { return arr[Math.floor(next() * arr.length)]; },
    ident(min, max) {
      const n = this.range(min || 6, max || 12);
      const a = 'abcdefghijklmnopqrstuvwxyz';
      let s = a[this.int(26)];
      for (let i = 1; i < n; i++) s += (a + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')[this.int(52)];
      return s;
    },
    junk() { return this.pick(['@#', '~!', '%$', '|*', 'Qz', '^^', '__x']); },
  };
}

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const b64Bytes = (b) => Buffer.from(b).toString('base64');
const utf16b64 = (s) => Buffer.from(s, 'utf16le').toString('base64');
const hexOf = (s) => Buffer.from(s, 'utf8').toString('hex');
const codes = (s) => Array.from(s).map(c => c.codePointAt(0));

// Split `s` into 2..n pieces at random points (never empty).
function pieces(s, rng, n) {
  if (s.length < 2) return [s];
  const k = Math.min(s.length, rng.range(2, n || 4));
  const cuts = new Set();
  while (cuts.size < k - 1) cuts.add(1 + rng.int(s.length - 1));
  const at = [0, ...Array.from(cuts).sort((a, b) => a - b), s.length];
  const out = [];
  for (let i = 0; i + 1 < at.length; i++) out.push(s.slice(at[i], at[i + 1]));
  return out;
}

function insertJunk(s, junk, rng) {
  let out = '';
  for (const c of s) { out += c; if (rng.next() < 0.3) out += junk; }
  return out;
}

// Replace every string literal `re` finds by `fn(value, rng, ctx)`. `read`
// turns the literal's source into its value.
function mapLiterals(src, re, read, fn, rng, ctx) {
  return src.replace(re, (lit) => fn(read(lit), rng, ctx || {}));
}

// ── VBScript / VBA ───────────────────────────────────────────────────────

const VB_LIT = /"(?:[^"\n]|"")*"/g;
const vbRead = (lit) => lit.slice(1, -1).replace(/""/g, '"');
const vbQuote = (s) => '"' + s.replace(/"/g, '""') + '"';
// A VBScript string literal cannot hold a line break: write one as a
// `vbCrLf` / `vbLf` / `vbCr` piece.
const vbLit = (s) => s.split(/(\r\n|\n|\r)/).map((p, i) => (i % 2 ? (p === '\r\n' ? 'vbCrLf' : p === '\n' ? 'vbLf' : 'vbCr') : (p ? vbQuote(p) : null))).filter(Boolean).join(' & ') || '""';

// Glue many operands with `&`, breaking the line every 16 with ` _`.
function vbJoin(parts) {
  const out = [];
  for (let i = 0; i < parts.length; i++) {
    out.push(parts[i]);
    if (i + 1 < parts.length) out.push((i + 1) % 16 === 0 ? ' & _\n    ' : ' & ');
  }
  return out.join('');
}

function vbChrArith(c, rng) {
  const k = rng.range(1, 60);
  switch (rng.int(4)) {
    case 0: return 'Chr(' + (c + k) + ' - ' + k + ')';
    case 1: return 'Chr(' + (c - k) + ' + ' + k + ')';
    case 2: return 'Chr(' + (c * 2) + ' / 2)';
    default: return 'Chr(' + (c ^ k) + ' Xor ' + k + ')';
  }
}

// A procedure-level home for helper code: VBA helpers go after the module
// header, VBScript helpers at the top.
function vbWithHelpers(body, helpers) {
  return helpers.length ? helpers.join('\n') + '\n\n' + body : body;
}

function vbHexFunc(name, arg) {
  return [
    'Function ' + name + '(ByVal ' + arg + ')',
    '    Dim i, r',
    '    For i = 1 To Len(' + arg + ') Step 2',
    '        r = r & Chr(CLng("&H" & Mid(' + arg + ', i, 2)))',
    '    Next',
    '    ' + name + ' = r',
    'End Function',
  ].join('\n');
}

function vbXorFunc(name, arg, key) {
  return [
    'Function ' + name + '(' + arg + ')',
    '    Dim i, r',
    '    r = ""',
    '    For i = 1 To Len(' + arg + ') Step 2',
    '        r = r & Chr(CInt("&H" & Mid(' + arg + ', i, 2)) Xor ' + key + ')',
    '    Next',
    '    ' + name + ' = r',
    'End Function',
  ].join('\n');
}

function vbXorHex(s, key) {
  return Array.from(s).map(c => ((c.charCodeAt(0) ^ key) & 255).toString(16).padStart(2, '0')).join('').toUpperCase();
}

function vbStringTransforms(vba) {
  const lit = (fn) => (src, rng) => {
    const ctx = { helpers: [], vars: [] };
    const out = mapLiterals(src, VB_LIT, vbRead, fn, rng, ctx);
    const pre = ctx.vars.length ? ctx.vars.join('\n') + '\n' : '';
    if (!pre) return vbWithHelpers(out, ctx.helpers);
    // Variables go where the code starts running: inside the first
    // procedure for a macro, at the top of a script.
    const m = /^(?:Sub|Function)\s+\w+\s*\([^)]*\)[^\n]*\n/m.exec(out);
    const body = vba && m ? out.slice(0, m.index + m[0].length) + pre + out.slice(m.index + m[0].length) : pre + out;
    return vbWithHelpers(body, ctx.helpers);
  };
  return {
    's-chr': lit((v) => v.length ? vbJoin(codes(v).map(c => 'Chr(' + c + ')')) : '""'),
    's-chr-arith': lit((v, rng) => v.length ? vbJoin(codes(v).map(c => vbChrArith(c, rng))) : '""'),
    's-chrw-hex': lit((v) => v.length ? vbJoin(codes(v).map(c => 'ChrW(&H' + c.toString(16).toUpperCase() + ')')) : '""'),
    's-strreverse': lit((v) => 'StrReverse(' + vbQuote(Array.from(v).reverse().join('')) + ')'),
    's-replace-junk': lit((v, rng) => { const j = rng.junk(); return 'Replace(' + vbQuote(insertJunk(v, j, rng)) + ', ' + vbQuote(j) + ', "")'; }),
    's-split-join': lit((v, rng) => { const d = ['|', '~', '#', '^', '`'].find(x => !v.includes(x)) || '\u00a6'; return 'Join(Split(' + vbQuote(pieces(v, rng, 5).join(d)) + ', ' + vbQuote(d) + '), "")'; }),
    's-concat': lit((v, rng) => pieces(v, rng, 5).map(vbQuote).join(' & ')),
    's-mid-pool': lit((v, rng, ctx) => {
      const pool = Array.from(new Set(Array.from(v))).sort(() => rng.next() - 0.5).join('');
      const name = rng.ident();
      ctx.vars.push(name + ' = ' + vbQuote(pool));
      return vbJoin(Array.from(v).map(c => 'Mid(' + name + ', ' + (pool.indexOf(c) + 1) + ', 1)'));
    }),
    's-var-fold': lit((v, rng, ctx) => {
      const names = [];
      for (const p of pieces(v, rng, 4)) {
        const n = rng.ident();
        ctx.vars.push(n + ' = ' + vbQuote(p));
        names.push(n);
      }
      return names.join(' & ');
    }),
    's-hex-func': lit((v, rng, ctx) => {
      if (!ctx.fn) { ctx.fn = rng.ident(); ctx.helpers.push(vbHexFunc(ctx.fn, rng.ident())); }
      return ctx.fn + '(' + vbQuote(hexOf(v).toUpperCase()) + ')';
    }),
    's-xor-func': lit((v, rng, ctx) => {
      if (!ctx.fn) { ctx.fn = rng.ident(); ctx.key = rng.range(1, 120); ctx.helpers.push(vbXorFunc(ctx.fn, rng.ident(), ctx.key)); }
      return ctx.fn + '(' + vbQuote(vbXorHex(v, ctx.key)) + ')';
    }),
    's-array-sub': lit((v, rng, ctx) => {
      if (!ctx.fn) {
        ctx.fn = rng.ident(); ctx.key = rng.range(3, 40);
        const a = rng.ident(), c = rng.ident(), r = rng.ident();
        ctx.helpers.push(['Function ' + ctx.fn + '(' + a + ')', '    Dim ' + c + ', ' + r, '    For Each ' + c + ' In ' + a, '        ' + r + ' = ' + r + ' & Chr(' + c + ' - ' + ctx.key + ')', '    Next', '    ' + ctx.fn + ' = ' + r, 'End Function'].join('\n'));
      }
      return ctx.fn + '(Array(' + codes(v).map(c => c + ctx.key).join(', ') + '))';
    }),
  };
}

function vbsWhole() {
  const asChr = (s) => vbJoin(codes(s).map(c => 'Chr(' + c + ')'));
  const execChr = (s, rng) => rng.pick(['Execute ', 'ExecuteGlobal ']) + asChr(s);
  const execRev = (s) => 'Execute StrReverse(' + vbLit(Array.from(s).reverse().join('')) + ')';
  return {
    'w-execute-chr': execChr,
    'w-execute-strreverse': execRev,
    'w-execute-xor-func': (s, rng) => {
      const fn = rng.ident(), key = rng.range(1, 120);
      return vbXorFunc(fn, rng.ident(), key) + '\n\nExecute ' + fn + '(' + vbQuote(vbXorHex(s, key)) + ')';
    },
    'w-execute-array-loop': (s, rng) => {
      const a = rng.ident(), c = rng.ident(), r = rng.ident(), k = rng.range(2, 30);
      const nums = codes(s).map(x => x + k);
      const rows = [];
      for (let i = 0; i < nums.length; i += 20) rows.push(nums.slice(i, i + 20).join(', '));
      return a + ' = Array(' + rows.join(', _\n    ') + ')\n' + r + ' = ""\nFor Each ' + c + ' In ' + a + '\n    ' + r + ' = ' + r + ' & Chr(' + c + ' - ' + k + ')\nNext\nExecuteGlobal ' + r;
    },
    'w-execute-onion2': (s, rng) => execRev(execChr(s, rng)),
    'w-eval-replace': (s, rng) => {
      const j = rng.junk();
      const v = rng.ident();
      return v + ' = ' + vbLit(insertJunk(s, j, rng)) + '\n' + v + ' = Replace(' + v + ', ' + vbQuote(j) + ', "")\nExecute ' + v;
    },
    'w-vbe': (s) => scriptEncode(s),
  };
}

// ── Microsoft Script Encoder (screnc.exe) ────────────────────────────────
// The encoder `.vbe` / `.jse` files and `<script language="VBScript.Encode">`
// use: each character below 128 (except tab-excepted controls, < > @) goes
// through one of three substitution tables, picked by its position.

const SCRENC_PICK = [0, 1, 2, 0, 1, 2, 1, 2, 2, 1, 2, 1, 0, 2, 1, 2, 0, 2, 1, 2, 0, 0, 1, 2, 2, 1, 0, 2, 1, 2, 2, 1,
  0, 0, 2, 1, 2, 1, 2, 0, 2, 0, 0, 1, 2, 0, 2, 1, 0, 2, 1, 2, 0, 0, 1, 2, 2, 0, 0, 1, 2, 0, 2, 1];
const SCRENC_DECODE = (() => {
  const rows = '9:576E7B 10:4A4C41 11:0B0B0B 12:0C0C0C 13:4A4C41 14:0E0E0E 15:0F0F0F 16:101010 17:111111 18:121212 19:131313 20:141414 21:151515 22:161616 23:171717 24:181818 25:191919 26:1A1A1A 27:1B1B1B 28:1C1C1C 29:1D1D1D 30:1E1E1E 31:1F1F1F 32:2E2D32 33:477530 34:7A5221 35:566029 36:42715B 37:6A5E38 38:2F4933 39:265C3D 40:496258 41:417D3A 42:342935 43:323665 44:5B2039 45:767C5C 46:727A56 47:437F73 48:386B66 49:39634E 50:703345 51:452B6B 52:686862 53:715159 54:4F6678 55:09765E 56:62317D 57:44644A 58:23546D 59:754371 60:4A4C41 61:7E3A60 62:4A4C41 63:5E7E53 64:404C40 65:774542 66:4A2C27 67:612A48 68:5D7472 69:222775 70:4B3731 71:6F4437 72:4E794D 73:3B5952 74:4C2F22 75:506F54 76:67266A 77:2A7247 78:7D6A64 79:74392D 80:547B20 81:2B3F7F 82:2D382E 83:2C774C 84:30675D 85:6E537E 86:6B476C 87:66346F 88:357879 89:255D74 90:213043 91:642326 92:4D5A76 93:525B25 94:636C24 95:3F482B 96:7B5528 97:787023 98:296941 99:282E34 100:734C09 101:59212A 102:332444 103:7F4E3F 104:6D5077 105:55093B 106:535655 107:7C7369 108:3A3561 109:5F6163 110:654B50 111:465867 112:583B51 113:315749 114:69224F 115:6C6D46 116:5A4D68 117:48257C 118:272836 119:5C4670 120:3D4A6E 121:24327A 122:79412F 123:373D5F 124:605F4B 125:514F5A 126:20422C 127:366557';
  const t = {};
  for (const r of rows.split(' ')) {
    const [k, v] = r.split(':');
    t[+k] = [parseInt(v.slice(0, 2), 16), parseInt(v.slice(2, 4), 16), parseInt(v.slice(4, 6), 16)];
  }
  return t;
})();

function scriptEncode(plain) {
  // Inverse tables: for table k, plain byte → encoded byte.
  const inv = [new Map(), new Map(), new Map()];
  for (const k of Object.keys(SCRENC_DECODE)) {
    const e = +k;
    if (e === 60 || e === 62 || e === 64) continue;
    if (!(e === 9 || (e > 31 && e < 128))) continue;
    for (let t = 0; t < 3; t++) if (!inv[t].has(SCRENC_DECODE[e][t])) inv[t].set(SCRENC_DECODE[e][t], e);
  }
  let body = '';
  let idx = -1;
  let sum = 0;
  for (const ch of plain) {
    const c = ch.charCodeAt(0);
    sum += c;
    if (c < 128) idx++;
    const e = inv[SCRENC_PICK[idx % 64]].get(c);
    let outCh = e !== undefined ? String.fromCharCode(e) : ch;
    if (outCh === '\n') outCh = '@&';
    else if (outCh === '\r') outCh = '@#';
    else if (outCh === '>') outCh = '@*';
    else if (outCh === '<') outCh = '@!';
    else if (outCh === '@') outCh = '@$';
    body += outCh;
  }
  const le32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b.toString('base64').slice(0, 6) + '=='; };
  return '#@~^' + le32(plain.length) + body + le32(sum) + '^#~@';
}

// ── JavaScript / JScript ─────────────────────────────────────────────────

const JS_LIT = /'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"/g;
const jsRead = (lit) => lit.slice(1, -1).replace(/\\(.)/g, '$1');
const jsQuote = (s) => "'" + s.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n').replace(/\r/g, '\\r') + "'";

function jsStringTransforms() {
  const lit = (fn) => (src, rng) => {
    const ctx = { helpers: [], vars: [] };
    const out = mapLiterals(src, JS_LIT, jsRead, fn, rng, ctx);
    return ctx.helpers.concat(ctx.vars).concat([out]).join('\n');
  };
  return {
    's-concat': lit((v, rng) => pieces(v, rng, 5).map(jsQuote).join(' + ')),
    's-fromcharcode': lit((v) => 'String.fromCharCode(' + codes(v).join(', ') + ')'),
    's-reverse': lit((v) => jsQuote(Array.from(v).reverse().join('')) + ".split('').reverse().join('')"),
    's-hex-escape': lit((v) => "'" + codes(v).map(c => '\\x' + c.toString(16).padStart(2, '0')).join('') + "'"),
    's-unicode-escape': lit((v) => "'" + codes(v).map(c => '\\u' + c.toString(16).padStart(4, '0')).join('') + "'"),
    's-replace-junk': lit((v, rng) => { const j = rng.pick(['~', '#', '%', '|']); return jsQuote(insertJunk(v, j, rng)) + '.replace(/' + (j === '|' ? '\\|' : j) + '/g, \'\')'; }),
    's-array-join': lit((v, rng) => '[' + pieces(v, rng, 5).map(jsQuote).join(', ') + "].join('')"),
    's-var-fold': lit((v, rng, ctx) => {
      const names = [];
      for (const p of pieces(v, rng, 4)) { const n = rng.ident(); ctx.vars.push('var ' + n + ' = ' + jsQuote(p) + ';'); names.push(n); }
      return names.join(' + ');
    }),
    's-charcode-offset': lit((v, rng, ctx) => {
      if (!ctx.fn) {
        ctx.fn = rng.ident(); ctx.key = rng.range(2, 40);
        const a = rng.ident(), s = rng.ident(), i = rng.ident();
        ctx.helpers.push('function ' + ctx.fn + '(' + a + ') { var ' + s + " = ''; for (var " + i + ' = 0; ' + i + ' < ' + a + '.length; ' + i + '++) { ' + s + ' += String.fromCharCode(' + a + '[' + i + '] - ' + ctx.key + '); } return ' + s + '; }');
      }
      return ctx.fn + '([' + codes(v).map(c => c + ctx.key).join(', ') + '])';
    }),
  };
}

function jsWhole(jscript) {
  const fromCC = (s) => 'String.fromCharCode(' + codes(s).join(',') + ')';
  const t = {
    'w-eval-fromcharcode': (s) => 'eval(' + fromCC(s) + ');',
    'w-eval-unescape': (s) => "eval(unescape('" + Array.from(Buffer.from(s, 'utf8')).map(b => '%' + b.toString(16).padStart(2, '0')).join('') + "'));",
    'w-eval-reverse': (s) => 'eval(' + jsQuote(Array.from(s).reverse().join('')) + ".split('').reverse().join(''));",
    'w-eval-charcode-loop': (s, rng) => {
      const a = rng.ident(), r = rng.ident(), i = rng.ident(), k = rng.range(2, 40);
      return 'var ' + a + ' = [' + codes(s).map(c => c + k).join(',') + '];\nvar ' + r + " = '';\nfor (var " + i + ' = 0; ' + i + ' < ' + a + '.length; ' + i + '++) ' + r + ' += String.fromCharCode(' + a + '[' + i + '] - ' + k + ');\neval(' + r + ');';
    },
    'w-eval-xor-func': (s, rng) => {
      const f = rng.ident(), h = rng.ident(), i = rng.ident(), o = rng.ident(), k = rng.range(1, 120);
      const hex = Array.from(s).map(c => ((c.charCodeAt(0) ^ k) & 255).toString(16).padStart(2, '0')).join('');
      return 'function ' + f + '(' + h + ') { var ' + o + " = ''; for (var " + i + ' = 0; ' + i + ' < ' + h + '.length; ' + i + ' += 2) ' + o + ' += String.fromCharCode(parseInt(' + h + '.substr(' + i + ', 2), 16) ^ ' + k + '); return ' + o + '; }\neval(' + f + "('" + hex + "'));";
    },
    'w-function-ctor': (s) => 'new Function(' + fromCC(s) + ')();',
    'w-eval-onion2': (s) => 'eval(' + jsQuote('eval(' + fromCC(s) + ');') + ".split('').reverse().join('').split('').reverse().join(''));",
  };
  if (jscript) t['w-jse'] = (s) => scriptEncode(s);
  else t['w-eval-atob'] = (s) => "eval(atob('" + b64(s) + "'));";
  return t;
}

// ── Carriers ─────────────────────────────────────────────────────────────
// The whole file is the script in a carrier, as a dropper downloads it or
// a capture saves it (technique names start with `c-`, saved as `.txt`):
// hex, Base64 (both alphabets), Base32 and byte arrays of the script or of
// its gzip / zlib stream, reversed Base64, an `eth_call` answer (an ABI
// string of Base64), and an HTTP exchange saved as text in front of an
// obfuscated script (`c-http`, JavaScript only: its `Accept: */*` opens a
// block comment when the heads are read as script).

function carriers(lang) {
  const gz = (s) => zlib.gzipSync(Buffer.from(s, 'utf8'));
  const zl = (s) => zlib.deflateSync(Buffer.from(s, 'utf8'));
  const wrap = (s, n) => s.replace(new RegExp('.{1,' + n + '}', 'g'), '$&\n');
  const b32 = (buf) => {
    const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = 0, v = 0, out = '';
    for (const b of buf) { v = ((v << 8) | b) & 0xFFFF; bits += 8; while (bits >= 5) { out += A[(v >>> (bits - 5)) & 31]; bits -= 5; } }
    if (bits) out += A[(v << (5 - bits)) & 31];
    return out + '='.repeat((8 - out.length % 8) % 8);
  };
  const abi = (str) => {
    const d = Buffer.from(str, 'utf8');
    const word = (n) => n.toString(16).padStart(64, '0');
    return '0x' + word(32) + word(d.length) + d.toString('hex').padEnd(Math.ceil(d.length / 32) * 64, '0');
  };
  const t = {
    'c-hex-gzip': (s) => gz(s).toString('hex'),
    'c-hex-zlib': (s) => wrap(zl(s).toString('hex'), 76),
    'c-b64-zlib': (s, rng) => wrap(zlib.deflateSync(Buffer.from(s, 'utf8'), { level: rng.pick([1, 6, 9]) }).toString('base64'), 76),
    'c-b64url-gzip': (s) => gz(s).toString('base64url'),
    'c-base32': (s) => b32(Buffer.from(s, 'utf8')),
    'c-base32-gzip': (s) => wrap(b32(gz(s)), 64),
    'c-decimal-gzip': (s) => '[' + Array.from(gz(s)).join(',') + ']',
    'c-b64-reversed': (s) => Array.from(gz(s).toString('base64')).reverse().join(''),
    'c-abi-b64': (s, rng) => '{"jsonrpc":"2.0","id":' + rng.range(1, 99) + ',"result":"' + abi(b64(s)) + '"}',
  };
  if (lang === 'js' || lang === 'jscript') {
    const xorFunc = jsWhole(lang === 'jscript')['w-eval-xor-func'];
    t['c-http'] = (s, rng) => 'GET https://www.example.invalid/js/' + rng.ident() + '.js?v=' + rng.range(1, 99) + ' HTTP/1.1\r\nHost: www.example.invalid\r\n'
      + 'Accept: */*\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/102.0.0.0\r\nReferer: https://www.example.invalid/\r\n\r\n\r\n'
      + 'HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nConnection: keep-alive\r\n\r\n' + xorFunc(s, rng) + '\r\n';
  }
  return t;
}

// ── PowerShell ───────────────────────────────────────────────────────────

const PS_LIT = /'(?:[^'\n]|'')*'/g;
const psRead = (lit) => lit.slice(1, -1).replace(/''/g, "'");
const psQuote = (s) => "'" + s.replace(/'/g, "''") + "'";

function psStringTransforms() {
  const lit = (fn) => (src, rng) => {
    const ctx = { vars: [] };
    const out = mapLiterals(src, PS_LIT, psRead, fn, rng, ctx);
    return ctx.vars.concat([out]).join('\n');
  };
  return {
    's-concat': lit((v, rng) => '(' + pieces(v, rng, 5).map(psQuote).join('+') + ')'),
    's-format': lit((v, rng) => {
      const p = pieces(v, rng, 5);
      const order = p.map((_, i) => i).sort(() => rng.next() - 0.5);
      return '("' + p.map((_, i) => '{' + order.indexOf(i) + '}').join('') + '" -f ' + order.map(i => psQuote(p[i])).join(',') + ')';
    }),
    's-reverse': lit((v) => "(-join (" + psQuote(Array.from(v).reverse().join('')) + "[-1..-" + v.length + "]))"),
    's-char-join': lit((v) => '(-join [char[]](' + codes(v).join(',') + '))'),
    's-replace-junk': lit((v, rng) => { const j = rng.pick(['~', '#', '%', 'QZ']); return '(' + psQuote(insertJunk(v, j, rng)) + ' -replace ' + psQuote(j) + ",'')"; }),
    's-var-fold': lit((v, rng, ctx) => {
      const names = [];
      for (const p of pieces(v, rng, 4)) { const n = '$' + rng.ident(); ctx.vars.push(n + ' = ' + psQuote(p)); names.push(n); }
      return '(' + names.join('+') + ')';
    }),
  };
}

function psTokens() {
  return {
    't-ticks-case': (s, rng) => s.replace(/\b[A-Za-z][A-Za-z-]{3,}\b/g, (w, off) => {
      // Inside a quoted string a backtick is an escape: leave strings be.
      const before = s.slice(0, off);
      if (((before.match(/'/g) || []).length % 2) || ((before.match(/"/g) || []).length % 2)) return w;
      let out = '';
      for (let i = 0; i < w.length; i++) {
        let c = rng.next() < 0.5 ? w[i].toUpperCase() : w[i].toLowerCase();
        if (i > 0 && i < w.length - 1 && /[a-z]/i.test(c) && !/[abefnrtuv0]/i.test(c) && rng.next() < 0.3) c = '`' + c;
        out += c;
      }
      return out;
    }),
  };
}

function psWhole() {
  const xorB64 = (s, key) => {
    const b = Buffer.from(s, 'utf8');
    const kb = Buffer.from(key, 'utf8');
    return b64Bytes(b.map((x, i) => x ^ kb[i % kb.length]));
  };
  return {
    'w-encodedcommand': (s, rng) => 'powershell.exe ' + rng.pick(['-nop -w hidden -enc ', '-NoProfile -EncodedCommand ', '-e ']) + utf16b64(s),
    'w-frombase64-iex': (s) => "IEX ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + b64(s) + "')))",
    'w-unicode-scriptblock': (s) => "& ([scriptblock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('" + utf16b64(s) + "'))))",
    'w-gzip-stager': (s) => "IEX (New-Object IO.StreamReader(New-Object IO.Compression.GzipStream([IO.MemoryStream][Convert]::FromBase64String('" + b64Bytes(zlib.gzipSync(Buffer.from(s))) + "'),[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()",
    'w-deflate-stager': (s) => "IEX (New-Object IO.StreamReader(New-Object IO.Compression.DeflateStream([IO.MemoryStream][Convert]::FromBase64String('" + b64Bytes(zlib.deflateRawSync(Buffer.from(s))) + "'),[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()",
    'w-char-iex': (s) => 'iex (-join [char[]](' + codes(s).join(',') + '))',
    'w-reverse-iex': (s) => "iex (-join (" + psQuote(Array.from(s).reverse().join('')) + "[-1..-" + s.length + "]))",
    'w-xor1': (s, rng) => {
      const k = rng.range(1, 250);
      return "$b = [Convert]::FromBase64String('" + b64Bytes(Buffer.from(s).map(x => x ^ k)) + "')\n$o = foreach ($x in $b) { $x -bxor " + k + " }\niex ([Text.Encoding]::ASCII.GetString([byte[]]$o))";
    },
    'w-xor-multi': (s, rng) => {
      const key = rng.ident(5, 5);
      return "$k = [Text.Encoding]::ASCII.GetBytes('" + key + "')\n$b = [Convert]::FromBase64String('" + xorB64(s, key) + "')\nfor ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = $b[$i] -bxor $k[$i % $k.Length] }\niex ([Text.Encoding]::ASCII.GetString($b))";
    },
    'w-aes': (s, rng) => {
      const key = crypto.createHash('sha256').update('k' + rng.next()).digest();
      const iv = crypto.createHash('md5').update('i' + rng.next()).digest();
      const c = crypto.createCipheriv('aes-256-cbc', key, iv);
      const enc = Buffer.concat([c.update(Buffer.from(s, 'utf16le')), c.final()]);
      return "$aes = [Security.Cryptography.Aes]::Create()\n$aes.Key = [Convert]::FromBase64String('" + key.toString('base64') + "')\n$aes.IV = [Convert]::FromBase64String('" + iv.toString('base64') + "')\n$enc = '" + enc.toString('base64') + "'\n$d = $aes.CreateDecryptor().TransformFinalBlock([Convert]::FromBase64String($enc), 0, " + enc.length + ")\niex ([Text.Encoding]::Unicode.GetString($d))";
    },
    'w-onion2': (s) => 'powershell -enc ' + utf16b64('iex (-join [char[]](' + codes(s).join(',') + '))'),
    // Empire's stager: RC4 with the key in the script, the state shuffled
    // by a pipeline and swapped by multiple assignment.
    'w-rc4': (s, rng) => {
      const key = rng.ident(8, 8);
      const kb = Buffer.from(key);
      const S = Array.from({ length: 256 }, (_, i) => i);
      for (let i = 0, j = 0; i < 256; i++) { j = (j + S[i] + kb[i % kb.length]) % 256; [S[i], S[j]] = [S[j], S[i]]; }
      let i = 0, j = 0;
      const enc = Buffer.from(Buffer.from(s).map(b => { i = (i + 1) % 256; j = (j + S[i]) % 256; [S[i], S[j]] = [S[j], S[i]]; return b ^ S[(S[i] + S[j]) % 256]; }));
      return "$K = [Text.Encoding]::ASCII.GetBytes('" + key + "')\n$R = { $D, $K = $Args; $S = 0..255; 0..255 | % { $J = ($J + $S[$_] + $K[$_ % $K.Count]) % 256; $S[$_], $S[$J] = $S[$J], $S[$_] }; $D | % { $I = ($I + 1) % 256; $H = ($H + $S[$I]) % 256; $S[$I], $S[$H] = $S[$H], $S[$I]; $_ -bxor $S[($S[$I] + $S[$H]) % 256] } }\n$data = [Convert]::FromBase64String('" + enc.toString('base64') + "')\n-join [char[]](& $R $data $K) | iex";
    },
    'w-invokescript': (s) => "$ExecutionContext.InvokeCommand.InvokeScript([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('" + utf16b64(s) + "')))",
    'w-start-process-enc': (s) => "Start-Process powershell -WindowStyle Hidden -ArgumentList ('-nop -enc ' + '" + utf16b64(s) + "')",
    // ConvertTo-SecureString -Key, read back through Marshal.
    'w-securestring': (s, rng) => {
      const key = Buffer.from(Array.from({ length: 16 }, () => rng.range(1, 250)));
      const iv = crypto.createHash('md5').update('i' + rng.next()).digest();
      const c = crypto.createCipheriv('aes-128-cbc', key, iv);
      const ct = Buffer.concat([c.update(Buffer.from(s, 'utf16le')), c.final()]);
      const blob = '76492d1116743f0423413b16050a5345' + Buffer.from('2|' + iv.toString('base64') + '|' + ct.toString('hex'), 'utf16le').toString('base64');
      return "$ss = '" + blob + "' | ConvertTo-SecureString -Key (" + Array.from(key).join(',') + ")\n$p = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss))\niex $p";
    },
  };
}

// ── cmd.exe ──────────────────────────────────────────────────────────────

function cmdTransforms() {
  const words = (s) => s.split(/(\s+)/);
  // Map the characters outside `%VAR%` references (those stay as they are).
  const outsideVars = (s, fn) => s.split(/(%[A-Za-z_]\w*%)/).map((part, i) => (i % 2 ? part : Array.from(part).map(fn).join(''))).join('');
  return {
    't-carets': (s, rng) => '@echo off\n' + outsideVars(s, c => (/[a-z]/i.test(c) && rng.next() < 0.45 ? '^' + c : c)),
    't-quotes': (s, rng) => '@echo off\n' + words(s).map(w => (/^[a-z]{4,}$/i.test(w) ? w.slice(0, 2) + '""' + w.slice(2) : w)).join(''),
    't-set-concat': (s, rng) => {
      const sets = [], uses = [];
      for (const p of pieces(s, rng, 6)) { const n = rng.ident(3, 6); sets.push('set ' + n + '=' + p); uses.push('%' + n + '%'); }
      return '@echo off\n' + sets.join('\n') + '\ncall ' + uses.join('');
    },
    't-alphabet-substring': (s, rng) => {
      const alpha = Array.from(new Set(Array.from(s.replace(/[%\s"&|<>^]/g, '')))).sort(() => rng.next() - 0.5).join('');
      const v = rng.ident(4, 6);
      const out = outsideVars(s, c => {
        const i = alpha.indexOf(c);
        return i >= 0 ? '%' + v + ':~' + i + ',1%' : c;
      });
      return '@echo off\nset ' + v + '=' + alpha + '\n' + out;
    },
    't-delayed': (s, rng) => {
      const sets = [], uses = [];
      for (const p of pieces(s, rng, 5)) { const n = rng.ident(3, 6); sets.push('set "' + n + '=' + p + '"'); uses.push('!' + n + '!'); }
      return '@echo off\nsetlocal EnableDelayedExpansion\n' + sets.join('\n') + '\n' + uses.join('');
    },
    't-for-f': (s, rng) => {
      const p = pieces(s, rng, 3);
      return '@echo off\nfor /f "tokens=*" %%a in (\'echo ' + p[0] + '\') do call %%a' + p.slice(1).join('');
    },
    // A launcher: the command line built from pieces in variables, the
    // PowerShell it starts given as an -EncodedCommand.
    'w-ps-encoded': (s, rng) => {
      const v1 = rng.ident(3, 5), v2 = rng.ident(3, 5);
      return '@echo off\nset ' + v1 + '=pow^ersh\nset ' + v2 + '=ell -nop -w hidden -enc\ncall %' + v1 + '%%' + v2 + '% ' + utf16b64(s.replace(/%(\w+)%/g, '$env:$1')) + '\n';
    },
    't-comspec-substring': (s) => {
      // %COMSPEC% is C:\Windows\system32\cmd.exe on every Windows install.
      const known = 'C:\\Windows\\system32\\cmd.exe';
      return '@echo off\n' + outsideVars(s, c => {
        const i = known.indexOf(c);
        return (i >= 0 && /[a-z]/i.test(c)) ? '%COMSPEC:~' + i + ',1%' : c;
      });
    },
  };
}

// ── Bash ─────────────────────────────────────────────────────────────────

function bashTransforms() {
  const hexEsc = (s) => Array.from(Buffer.from(s)).map(b => '\\x' + b.toString(16).padStart(2, '0')).join('');
  return {
    'w-base64-pipe': (s, rng) => 'echo ' + b64(s) + ' | base64 ' + rng.pick(['-d', '--decode']) + ' | ' + rng.pick(['sh', 'bash']),
    'w-eval-base64': (s) => 'eval "$(echo ' + b64(s) + ' | base64 -d)"',
    'w-printf-hex': (s) => "eval \"$(printf '" + hexEsc(s) + "')\"",
    'w-ansi-c': (s) => "eval $'" + hexEsc(s) + "'",
    'w-xxd': (s) => 'echo ' + hexOf(s) + ' | xxd -r -p | sh',
    'w-rev': (s) => "echo '" + Array.from(s).reverse().join('').replace(/'/g, "'\\''") + "' | rev | sh",
    'w-gzip-base64': (s) => 'echo ' + b64Bytes(zlib.gzipSync(Buffer.from(s))) + ' | base64 -d | gunzip | sh',
    'w-onion2': (s) => 'echo ' + b64('echo ' + b64(s) + ' | base64 -d | sh') + ' | base64 -d | sh',
    't-var-slice': (s, rng) => {
      const v = rng.ident(4, 6);
      const w = s.split(' ')[0];
      const pad = rng.ident(3, 5);
      return v + '="' + pad + w + rng.ident(2, 4) + '"\n${' + v + ':' + pad.length + ':' + w.length + '}' + s.slice(w.length);
    },
    't-var-concat': (s, rng) => {
      const sets = [], uses = [];
      for (const p of pieces(s, rng, 5)) { const n = rng.ident(3, 6); sets.push(n + "='" + p.replace(/'/g, "'\\''") + "'"); uses.push('$' + n); }
      return sets.join('\n') + '\neval "' + uses.join('') + '"';
    },
    't-quote-insert': (s) => s.split(' ').map(w => (/^[a-z]{3,}$/.test(w) ? w[0] + "''" + w.slice(1, -1) + '""' + w.slice(-1) : w)).join(' '),
    't-backslash': (s) => s.split(' ').map(w => (/^[a-z]{3,}$/.test(w) ? Array.from(w).join('\\') : w)).join(' '),
  };
}

// ── Python ───────────────────────────────────────────────────────────────

function pyTransforms() {
  const rot13 = (s) => s.replace(/[a-z]/gi, c => String.fromCharCode((c <= 'Z' ? 65 : 97) + (c.toLowerCase().charCodeAt(0) - 97 + 13) % 26));
  const zb64 = (s) => b64Bytes(zlib.deflateSync(Buffer.from(s)));
  return {
    'w-exec-b64': (s) => "import base64\nexec(base64.b64decode('" + b64(s) + "'))",
    'w-exec-zlib-b64': (s) => "import zlib, base64\nexec(zlib.decompress(base64.b64decode('" + zb64(s) + "')))",
    'w-exec-rot13': (s) => "import codecs\nexec(codecs.decode('" + rot13(s).replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n') + "', 'rot13'))",
    'w-exec-hex': (s) => "exec(bytes.fromhex('" + hexOf(s) + "').decode())",
    'w-exec-chr-join': (s) => "exec(''.join(chr(c) for c in [" + codes(s).join(', ') + ']))',
    'w-exec-map-chr': (s) => "exec(''.join(map(chr, [" + codes(s).join(', ') + '])))',
    'w-exec-reverse': (s) => "exec('" + Array.from(s).reverse().join('').replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n') + "'[::-1])",
    'w-exec-xor': (s, rng) => {
      const k = rng.range(1, 120);
      return 'exec(bytes([b ^ ' + k + ' for b in bytes([' + Array.from(Buffer.from(s)).map(b => b ^ k).join(', ') + '])]).decode())';
    },
    'w-dunder-import': (s) => "__import__('builtins').exec(__import__('base64').b64decode('" + b64(s) + "'))",
    'w-onion2': (s) => "import base64\nexec(base64.b64decode('" + b64("import zlib, base64\nexec(zlib.decompress(base64.b64decode('" + zb64(s) + "')))") + "'))",
    's-concat': (s, rng) => s.replace(/'(?:[^'\\\n]|\\.)*'/g, (lit) => pieces(lit.slice(1, -1), rng, 4).map(p => "'" + p + "'").join(' + ')),
  };
}

// ── PHP ──────────────────────────────────────────────────────────────────

function phpTransforms() {
  const rot13 = (s) => s.replace(/[a-z]/gi, c => String.fromCharCode((c <= 'Z' ? 65 : 97) + (c.toLowerCase().charCodeAt(0) - 97 + 13) % 26));
  const q = (s) => "'" + s.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'";
  return {
    'w-eval-b64': (s) => "eval(base64_decode('" + b64(s) + "'));",
    'w-eval-gzinflate-b64': (s) => "eval(gzinflate(base64_decode('" + b64Bytes(zlib.deflateRawSync(Buffer.from(s))) + "')));",
    'w-eval-gzuncompress-b64': (s) => "eval(gzuncompress(base64_decode('" + b64Bytes(zlib.deflateSync(Buffer.from(s))) + "')));",
    'w-eval-rot13': (s) => 'eval(str_rot13(' + q(rot13(s)) + '));',
    'w-eval-strrev': (s) => 'eval(strrev(' + q(Array.from(s).reverse().join('')) + '));',
    'w-eval-hex2bin': (s) => "eval(hex2bin('" + hexOf(s) + "'));",
    'w-eval-pack': (s) => "eval(pack('H*', '" + hexOf(s) + "'));",
    'w-onion2': (s) => "eval(base64_decode('" + b64("eval(gzinflate(base64_decode('" + b64Bytes(zlib.deflateRawSync(Buffer.from(s))) + "')));") + "'));",
    's-chr-concat': (s) => s.replace(/'(?:[^'\\\n]|\\.)*'/g, (lit) => codes(lit.slice(1, -1)).map(c => 'chr(' + c + ')').join('.')),
    's-var-function': (s, rng) => {
      const m = /\b([a-z_]{4,})\(/.exec(s);
      if (!m) return s;
      const v = '$' + rng.ident(3, 6);
      return v + ' = ' + pieces(m[1], rng, 3).map(p => "'" + p + "'").join('.') + ';\n' + s.replace(m[1] + '(', v + '(');
    },
  };
}

// ── AppleScript ──────────────────────────────────────────────────────────

function asTransforms() {
  const lit = (fn) => (src, rng) => src.replace(/"(?:[^"\\\n]|\\.)*"/g, (l) => fn(l.slice(1, -1).replace(/\\(.)/g, '$1'), rng));
  const asq = (s) => '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  return {
    's-ascii-character': lit((v) => '(' + codes(v).map(c => '(ASCII character ' + c + ')').join(' & ') + ')'),
    's-character-id': lit((v) => '(' + codes(v).map(c => '(character id ' + c + ')').join(' & ') + ')'),
    's-string-id': lit((v) => '(string id {' + codes(v).join(', ') + '})'),
    's-concat': lit((v, rng) => '(' + pieces(v, rng, 5).map(asq).join(' & ') + ')'),
    's-reverse': lit((v) => '((reverse of characters of ' + asq(Array.from(v).reverse().join('')) + ') as text)'),
    'w-run-script': (s) => 'run script (string id {' + codes(s).join(', ') + '})',
  };
}

// ── The table ────────────────────────────────────────────────────────────

const TRANSFORMS = {
  ps: Object.assign({}, psStringTransforms(), psTokens(), psWhole(), carriers('ps')),
  cmd: cmdTransforms(),
  bash: Object.assign({}, bashTransforms(), carriers('bash')),
  js: Object.assign({}, jsStringTransforms(), jsWhole(false), carriers('js')),
  jscript: Object.assign({}, jsStringTransforms(), jsWhole(true), carriers('jscript')),
  vbs: Object.assign({}, vbStringTransforms(false), vbsWhole()),
  vba: vbStringTransforms(true),
  py: Object.assign({}, pyTransforms(), carriers('py')),
  php: phpTransforms(),
  applescript: asTransforms(),
};

// How a language's script is saved: its file name extension and any
// wrapping the file needs (a PHP open tag, a VBA module header).
const FILES = {
  ps: { ext: 'ps1' },
  cmd: { ext: 'bat' },
  bash: { ext: 'sh', wrap: (s) => '#!/bin/bash\n' + s + '\n' },
  js: { ext: 'js' },
  jscript: { ext: 'js' },
  vbs: { ext: 'vbs' },
  vba: { ext: 'bas', wrap: (s) => 'Attribute VB_Name = "Module1"\n' + s + '\n' },
  py: { ext: 'py' },
  php: { ext: 'php', wrap: (s) => '<?php\n' + s + '\n?>\n' },
  applescript: { ext: 'applescript' },
};

// `.vbe` / `.jse` files are the encoded script alone.
const WHOLE_FILE = new Set(['w-vbe', 'w-jse']);

function generate(payload, technique, seed) {
  const fn = TRANSFORMS[payload.lang][technique];
  const rng = makeRng(payload.lang + '/' + payload.name + '/' + technique + '/' + seed);
  const body = fn(payload.text, rng);
  const f = FILES[payload.lang];
  const carrier = technique.startsWith('c-');
  const text = (f.wrap && !WHOLE_FILE.has(technique) && !carrier) ? f.wrap(body) : body;
  const ext = carrier ? 'txt' : technique === 'w-vbe' ? 'vbe' : technique === 'w-jse' ? 'jse' : f.ext;
  return { text, ext };
}

module.exports = { TRANSFORMS, FILES, generate, makeRng, scriptEncode };
