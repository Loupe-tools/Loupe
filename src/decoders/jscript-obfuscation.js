// ════════════════════════════════════════════════════════════════════════════
// jscript-obfuscation.js — JScript / JavaScript deobfuscation: a bounded
// evaluator of the script's string expressions.
//
// Windows Script Host droppers (.js / .jse / .wsf / .hta) and obfuscated
// web scripts hide what they run with `String.fromCharCode` (often over an
// array with a key), `'...'.split('').reverse().join('')`, `.replace()` of
// junk, `\x` / `\u` escapes, `unescape` / `atob`, string pieces in
// variables, a decoder function, and `eval` / `Function` / `setTimeout` /
// `document.write` onions whose decoded layer is itself obfuscated.
// js-assembly.js reads the obfuscator.io string array by its shape; this
// file runs the expressions instead, so the same code paths also unroll a
// rotated or encoded string array when its decoder is plain code.
//
// It reads the script into statements and expressions and runs them in a
// sandbox of its own — never the host's `eval` or `Function`, never the
// script's effects: only strings, numbers, arrays, plain objects and the
// script's own functions have meaning, plus a fixed set of built-ins
// (String / Array / Math methods, parseInt, unescape, atob, …). Host
// objects (ActiveXObject, WScript, document, fetch, require) are unknown
// values; what is done with them stays as the script wrote it, with its
// arguments resolved. The code eval / Function / setTimeout(string) /
// document.write would run is the next layer.
//
// The output is the script with every string it resolved written as a
// literal and each eval replaced by the code it runs, plus those layers
// (see script-eval.js). Bounds: PARSER_LIMITS.SCRIPT_EVAL_*, per file.
// A regular expression the script builds runs only when the worst its
// shape can cost on the text it is given is small (`regexShape`).
// ════════════════════════════════════════════════════════════════════════════

const JsEval = (() => {
  const BudgetError = ScriptEval.BudgetError;
  const { sizeOf, own, isStackError, SLOT_BYTES, OBJECT_BYTES, TOKEN_BYTES, TREE_BYTES, MAX_NEST } = ScriptEval;

  // ── Values ──────────────────────────────────────────────────────────────
  // undefined / null / boolean / number / string are themselves. Objects:
  //   { t: 'arr', a: [] }                  an array
  //   { t: 'obj', p: Map, cls }            a plain object
  //   { t: 'fn', params, body, scope, name, p: Map, node, arrow }
  //   { t: 'native', name, fn, p: Map }    a built-in
  //   { t: 'host', name, p: Map }          ActiveXObject, WScript, document…
  //   { t: 're', re, src, flags }          a regular expression
  //   { t: 'unk', node }                   not known
  const unk = (node) => ({ t: 'unk', node });
  // A member of a built-in the model does not have: not known (`unhad`:
  // called, it is the built-in's method, `Vm.methodCall`).
  const unhad = (node) => ({ t: 'unk', node, unhad: true });
  // The switch: true while the host model's evaluation runs (`ModelVm`,
  // `run`), false while the first evaluation does. The first is `Vm` as it
  // stands, which holds none of the model: the functions below it shares
  // with the model read the switch wherever the model changed them.
  let MODEL = false;
  const isT = (v, t) => !!v && typeof v === 'object' && v.t === t;
  const isUnk = (v) => isT(v, 'unk');
  // A property name not known (a string known only in part too).
  const unkKey = (k) => isUnk(k) || isT(k, 'part');
  // An array, object or regular expression whose state is not known
  // (`Vm.lose`): what is written to it is written to it, whatever it held.
  const lostObj = (v) => isUnk(v) && !!v.was;
  // A value not known, written back as `node`; a lost object stays one,
  // and the values it may be (or its bounds, `ivOf`) stay with it.
  // (Where it came from, `o`, stays with it: see `Vm.tag`.)
  const unkAs = (v, node) => {
    const u = v.was ? { t: 'unk', node, was: v.was } : v.may ? { t: 'unk', node, may: v.may } : v.iv ? { t: 'unk', node, iv: v.iv } : unk(node);
    if (!MODEL) return u;
    if (v.o) u.o = v.o;
    if (v.el) u.el = v.el;
    if (v.str) u.str = true;
    if (v.num) u.num = true;
    if (v.arr) u.arr = true;
    if (v.nums) u.nums = true;
    if (v.strs) u.strs = true;
    if (v.nt) u.nt = true;
    // (A lost object written back is still that object: what is put in
    // it goes to it, `Vm.intoLost`.)
    if (v.was) u.of = v.of || v;
    return u;
  };
  // Two lists of origins the same (`Vm.tag`)?
  const sameO = (x, y) => (!x || !y ? !x === !y : x.length === y.length && x.every(a => y.some(b => a.id === b.id && a.q === b.q && a.may === b.may && (a.g || '') === (b.g || ''))));
  // Arms that leave a variable or a property different, each known, leave
  // it one of their values: `{ t: 'unk', node, may: [...] }` (`Vm.join`),
  // primitives only, at most MAY_MAX of them and MAY_CHARS characters.
  // It is not known (everything that is not written for these treats it
  // so); what is true of every one of its values is (`truthy`, a
  // comparison in `binop`), and an arm on a test of it sees it narrowed
  // to the values that pass (`Vm.narrowing`). In a property, MISSING
  // stands for an arm that did not make it: reading it gives `undefined`
  // where nothing is inherited under that name (`Vm.maybeRead`), and the
  // object's names cannot be listed (`hasMissing`).
  const MISSING = Object.freeze({ t: 'missing' });
  const MAY_MAX = 6;
  const MAY_CHARS = 4096;
  // (A host model's state, `{ st: true, … }`, never changed in place, is
  // one such value too: `Vm.hs`.)
  const mayVals = (v) => (isUnk(v) ? v.may || null : (v === null || v === undefined || typeof v !== 'object' || v === MISSING || (MODEL && v.st === true)) ? [v] : null);
  // (A property that may be missing: one of a few values with MISSING
  // among them, or, where the others cannot be listed, a value not known
  // that may be missing too, `miss`.)
  const maybeMissing = (v) => isUnk(v) && (!!v.miss || (!!v.may && v.may.includes(MISSING)));
  // (A property map a merge may have given such a value is marked, `mm`;
  // one never marked has none, and is not read.)
  const hasMissing = (o) => {
    // (Or its names' order not known, `ko`: arms that added them in
    // different orders.)
    if (o.p instanceof Map && o.p.ko) return true;
    if (!(o.p instanceof Map) || !o.p.mm) return false;
    for (const v of o.p.values()) if (maybeMissing(v)) return true;
    o.p.mm = false;
    return false;
  };
  const markMissing = (p, v) => { if (maybeMissing(v)) p.mm = true; };
  // Two lists of values the same, in any order?
  const sameMay = (x, y) => (!x || !y ? x === y : x.length === y.length && x.every(a => y.some(b => Object.is(a, b))));

  // A number known only within bounds: `{ t: 'unk', node, iv: [lo, hi] }`,
  // both finite, lo <= hi. ECMAScript leaves the last bits of Math.sin,
  // cos, atan2, log to the engine ("implementation-approximated"), and the
  // engines a script meets differ there (V8, SpiderMonkey, the C runtime
  // under JScript): what they give is a value not known that carries the
  // bounds every engine stays within (`approxNum`). Everything that does
  // not read the bounds treats it as not known. Arithmetic, comparisons,
  // `++`, the integer operators and the monotone Math functions carry them
  // on (`ivBinop`, `Math_`), and a result is known when every value
  // between the bounds gives the same one (`Math.round(sin(x)² + cos(x)² -
  // 1)`). A zero whose sign is not known stays bounds ([-0, 0]; `1 / x`
  // tells them apart), which a property name and a string read as 0
  // (`ivZero`).
  const ivOf = (v) => (typeof v === 'number' ? (Number.isFinite(v) ? [v, v] : null) : isUnk(v) && v.iv ? v.iv : null);
  const ivZero = (v) => isUnk(v) && !!v.iv && v.iv[0] === v.iv[1];
  const sameIv = (x, y) => (!x || !y ? x === y : Object.is(x[0], y[0]) && Object.is(x[1], y[1]));
  function ivMake(lo, hi, node) {
    if (!Number.isFinite(lo) || !Number.isFinite(hi) || !(lo <= hi)) return unk(node);
    if (Object.is(lo, hi)) return lo;
    return { t: 'unk', node, iv: [lo, hi] };
  }
  // `f` (non-decreasing) over bounds.
  const ivUp = (f, x, node) => ivMake(f(x[0]), f(x[1]), node);
  // The integer `|`, `&`, `<<` … read (ToInt32) when it is the same for
  // every value within the bounds, else undefined.
  const ivInt = (x) => {
    if (!(x[0] > -2147483649 && x[1] < 2147483648)) return undefined;
    const a = Math.trunc(x[0]), b = Math.trunc(x[1]);
    return a === b ? a | 0 : undefined;
  };
  // What a host gives for an implementation-approximated function, as
  // bounds: `r` (this engine's) give or take 8 units in its last place,
  // and, for sin / cos / tan of `x`, |x|·2^-60 besides (the x87 `fsin`
  // that old C runtimes use reduces the argument with a 66-bit π). The
  // results ECMAScript fixes (NaN, the infinities, the zeros it names) are
  // the caller's, exact. Past 2^32 the reduction is not trusted at all.
  function approxNum(r, x, node) {
    if (!Number.isFinite(r)) return r;
    if (x !== undefined && !(Math.abs(x) <= 4294967296)) return unk(node);
    const a = Math.abs(r);
    const ulp = a < 2.2250738585072014e-308 ? 5e-324 : Math.pow(2, Math.floor(Math.log2(a)) - 52);
    const e = 8 * ulp + (x === undefined ? 0 : Math.abs(x) * 8.673617379884035e-19) + 5e-324;
    return ivMake(r - e, r + e, node);
  }

  // How many arguments each Math function the model has takes (`length`
  // in the specification); `min` and `max` take them all.
  const MATH_ARITY = { floor: 1, ceil: 1, round: 1, abs: 1, sqrt: 1, trunc: 1, sign: 1, pow: 2, sin: 1, cos: 1, log: 1, atan2: 2 };

  // Control flow, not errors: these are thrown often (every value that
  // cannot be known), so they carry no stack trace.
  const FAIL = Object.freeze({ jsFail: true });     // a runtime error: the value is unknown
  class ParseError { constructor(why) { this.why = why; } }
  class Thrown { constructor(v) { this.value = v; } }   // the script's own `throw`
  const fail = () => { throw FAIL; };

  const MAX_DEPTH = 200;
  const MAX_CALL_DEPTH = 64;
  const LOOPS = new Set(['for', 'while', 'dowhile', 'forin', 'forof']);
  // What a template literal holds besides its token (`lex`), measured.
  const TPL_BYTES = 160;
  // Branches on unknown values nested this deep stop the evaluation when
  // they cannot be forgotten (`branchUnknown`).
  const SPEC_MAX = 12;
  // What `Vm.havoc` makes unknown, at most; past that the evaluation stops.
  const HAVOC_MAX = 200_000;
  // Expressions that need no parentheses as an operand of `+`.
  const PRIMARY = new Set(['id', 'lit', 'member', 'call', 'paren', 'array', 'object', 'this', 'tpl', 'relit', 'new']);
  // How an arm may leave the list it is in (`{ unknown: true, kinds }`):
  // a `break` or a `continue` without a label, a `return`, or another way
  // (a label, a way not known).
  const K_BRK = 1, K_CONT = 2, K_RET = 4, K_OTHER = 8, K_ALL = 15, K_LEAVE = K_RET | K_OTHER;
  const kindOf = (r) => (r.unknown ? (r.kinds || K_ALL) : r.label ? K_OTHER : r.brk ? K_BRK : r.cont ? K_CONT : 'ret' in r ? K_RET : K_OTHER);
  // Passes of a loop on unknown values run as arms (`loopUnknown`), at
  // most; past them what the loop can reach is unknown.
  const LOOP_PASSES = 16;
  const BRK = Object.freeze({ brk: true });
  const CONT = Object.freeze({ cont: true });
  // A loop is cut short only while this many steps are left (`loop`); what
  // it leaves for the rest of the script; at most this many of its writes
  // are followed.
  const LOOP_MIN_STEPS = 20_000;
  const LOOP_RESERVE = 500_000;
  const WRITES_MAX = 4096;
  // Array methods that change the array; methods that may call what
  // they are given.
  const MUTATING = new Set(['reverse', 'push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'fill', 'copyWithin']);
  // Array methods that do not change the array (an unknown one may).
  const ARRAY_PURE = new Set(['join', 'slice', 'concat', 'indexOf', 'lastIndexOf', 'includes', 'toString', 'toLocaleString', 'map', 'forEach', 'filter', 'reduce',
    'reduceRight', 'some', 'every', 'find', 'findIndex', 'findLast', 'findLastIndex', 'at', 'flat', 'flatMap', 'entries', 'keys', 'values']);
  // The language's own globals the model does not have: a method of one
  // may write the objects it is handed (`Reflect.set`, `JSON.parse`'s
  // reviver).
  const ES_GLOBALS = new Set(['Reflect', 'JSON', 'Proxy', 'Atomics', 'Promise', 'Map', 'Set', 'WeakMap', 'WeakSet', 'WeakRef', 'Symbol', 'Intl', 'Date', 'BigInt',
    'Error', 'ArrayBuffer', 'SharedArrayBuffer', 'DataView', 'Uint8Array', 'Int8Array', 'Uint16Array', 'Int16Array', 'Uint32Array', 'Int32Array', 'Float32Array',
    'Float64Array', 'Uint8ClampedArray', 'BigInt64Array', 'BigUint64Array', 'FinalizationRegistry', 'Iterator', 'AggregateError']);
  // The language's globals the model has (a method reached from one of
  // these names, whose value is not known, may be the built-in's).
  const MODEL_GLOBALS = new Set(['Object', 'Array', 'String', 'Number', 'Math', 'RegExp', 'Function', 'Boolean']);
  const CALLS_BACK = new Set(['map', 'forEach', 'filter', 'reduce', 'some', 'every', 'find', 'replace', 'replaceAll']);
  // Built-ins the model does not have that write nothing they are handed
  // (they may call the functions among them: `Vm.unmodelledBuiltin`).
  const BUILTIN_READS = new Set(['Object.keys', 'Object.values', 'Object.entries', 'Object.getOwnPropertyNames', 'Object.getOwnPropertyDescriptor',
    'Object.getOwnPropertyDescriptors', 'Object.getOwnPropertySymbols', 'Object.getPrototypeOf', 'Object.is', 'Object.isFrozen', 'Object.isSealed',
    'Object.isExtensible', 'Object.hasOwn', 'Object.fromEntries', 'Reflect.ownKeys', 'Reflect.has', 'Reflect.getPrototypeOf', 'Reflect.getOwnPropertyDescriptor',
    'Reflect.isExtensible', 'JSON.parse', 'JSON.stringify', 'Array.isArray', 'Array.of', 'Array.from', 'Number.isInteger', 'Number.isFinite', 'Number.isNaN',
    'Number.isSafeInteger', 'Number.parseFloat', 'Number.parseInt', 'String.raw', 'Math.max', 'Math.min']);
  // Where a value a loop cut short wrote came from: nowhere in the text.
  const LOST = Object.freeze({ k: 'id', name: '', s: 0, e: 0 });
  const LOST_STATE = Object.freeze({ t: 'unk', node: LOST, a: null, p: null, li: 0 });
  // A variable a scope did not have (`retVar`).
  const ABSENT = Object.freeze({ absent: true });
  // An arm of an expression that gave no value (it threw).
  const NO_VAL = Object.freeze({ noVal: true });
  const LOOSE = Object.freeze({ loose: true });
  // A number's methods that give its text.
  const NUM_TEXT = new Set(['toFixed', 'toPrecision', 'toExponential', 'toString', 'toLocaleString']);
  // A value whose text, put into a string, is a number's or a few fixed
  // words: one not known only depends on where it came from (`num`,
  // `iv`), as a number computed from it does (`Vm.failOp`).
  const numLike = (v) => typeof v === 'number' || typeof v === 'boolean' || v === null || v === undefined || (isUnk(v) && (!!v.num || !!v.iv));
  // An array or an object not known that holds numbers only (`nums`: a
  // lost one, `Vm.noteNums`; one a built-in made of numbers, `map(Number)`):
  // text made of it is numbers' text.
  const numsIn = (v) => isUnk(v) && (v.nums === true || (!!v.was && (v.of || v).nums === true));
  const MAX_LITERAL = 64 * 1024;
  const MAX_ARRAY = 1 << 20;
  // Items of an array, arguments of a call, read for where they came
  // from (`Vm.oOf`), at most.
  const ORIGIN_ITEMS = 256;
  // Steps a callback may take when it is run to see what it gives
  // (`ModelVm.probe`).
  const PROBE_STEPS = 20000;
  // Where the evaluation stands, put back after such a callback.
  const PROBE_KEEP = ['callDepth', 'layerDepth', 'loopDepth', 'specDepth', 'frame', 'depth', 'writes', 'thrown', 'journal', 'unfollowed', 'excArm', 'excSeen', 'finDepth', 'loopsCut', 'armsSkipped', 'failO', 'failNum', 'stopped'];
  // A host object's own value (a folder object's path, read when it is
  // joined to text), and the state its model keeps, under names a
  // script's own cannot be (`comKey`).
  const H_VALUE = '\u0000value';
  const H_REQ = '\u0000req', H_NEED = '\u0000need', H_BUF = '\u0000buf', H_PATH = '\u0000path', H_TS = '\u0000ts', H_OPEN = '\u0000open';
  // A script's name for a COM object's member: any case is the same one,
  // and none is the model's own state.
  const comKey = (k) => { const x = k.toLowerCase(); return x.charCodeAt(0) === 0 ? ' ' + x : x; };
  // What COM makes of a script's value handed to a number or a boolean
  // parameter (VariantChangeType): a string of digits is that number,
  // "true" / "false" those; anything else not known (null). Undefined
  // stays undefined (a parameter left out).
  const comNum = (v) => {
    if (v === undefined || typeof v === 'number') return v;
    if (typeof v === 'boolean') return v ? -1 : 0;
    if (typeof v === 'string' && /^\s*[+-]?\d{1,9}\s*$/.test(v)) return parseInt(v, 10);
    return null;
  };
  const comBool = (v) => {
    if (typeof v === 'boolean') return v;
    if (typeof v === 'string' && /^\s*(?:true|false)\s*$/i.test(v)) return /true/i.test(v);
    const n = comNum(v);
    return typeof n === 'number' ? n !== 0 : null;
  };
  // A host object's call may throw, as every call of one the model does
  // not have may (`Vm.miss`), but for those that give the script an
  // object or a value the model has whatever happened outside it:
  // creating an object, a stream opened, closed, saved, written with
  // bytes or read as text (`Vm.methodCall`). Whether one throws is never
  // decided from what the model holds of its state: the model observes
  // the evaluation, it does not steer it.
  const COM_QUIET = new Set(['wscript.createobject', 'domdoc.createelement', 'stream.open', 'stream.close', 'stream.savetofile']);
  // A host object's state no longer known (`Vm.hg`).
  const GONE = Object.freeze({ gone: true });
  // How a built-in's result holds what it was given (`Vm.withOrigins`):
  // it only depends on it (a test); a place found in it; a number read
  // from it; a string.
  const TEST_OPS = new Set(['==', '!=', '===', '!==', '<', '>', '<=', '>=', 'in', 'instanceof']);
  const DEP_FNS = new Set(['isNaN', 'isFinite', 'Boolean', 'test', 'includes', 'startsWith', 'endsWith', 'hasOwnProperty', 'isArray', 'localeCompare']);
  const SEARCH_FNS = new Set(['indexOf', 'lastIndexOf', 'search']);
  // (A number read as a character's code: what it was computed from is
  // the text's content.)
  const CHAR_FNS = new Set(['fromCharCode', 'fromCodePoint']);
  const NUM_FNS = new Set(['charCodeAt', 'codePointAt', 'parseInt', 'parseFloat', 'Number', 'abs', 'floor', 'ceil', 'round', 'trunc', 'sign', 'max', 'min', 'pow', 'sqrt']);
  const ARR_FNS = new Set(['split', 'match', 'reverse', 'slice', 'concat', 'map', 'filter']);
  const STR_FNS = new Set(['charAt', 'substr', 'substring', 'slice', 'replace', 'toLowerCase', 'toUpperCase', 'trim', 'concat', 'fromCharCode', 'fromCodePoint', 'String', 'unescape', 'escape', 'decodeURIComponent', 'decodeURI', 'encodeURIComponent', 'encodeURI', 'atob', 'btoa', 'join', 'repeat', 'padStart', 'padEnd', 'trimStart', 'trimEnd', 'toString']);
  // A stream's place at the end of what it holds, how far not known
  // (`Vm.posOf`).
  const END = Object.freeze({ end: true });

  // ── Lexer ───────────────────────────────────────────────────────────────

  const PUNCT = ['>>>=', '...', '===', '!==', '**=', '<<=', '>>=', '>>>', '&&=', '||=', '??=',
    '=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<', '>>', '**',
    '{', '}', '(', ')', '[', ']', ';', ',', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^', '!', '~', '?', ':', '=', '.', '@', '#'];
  const isIdStart = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 36 || c === 95 || c >= 0xAA;
  const isIdChar = (c) => isIdStart(c) || (c >= 48 && c <= 57);

  function readEscape(src, i) {
    // src[i] is the character after the backslash. Returns [text, next].
    const c = src[i];
    switch (c) {
      case 'n': return ['\n', i + 1];
      case 't': return ['\t', i + 1];
      case 'r': return ['\r', i + 1];
      case 'b': return ['\b', i + 1];
      case 'f': return ['\f', i + 1];
      case 'v': return ['\v', i + 1];
      case '0': if (!/[0-9]/.test(src[i + 1] || '')) return ['\0', i + 1]; break;
      case 'x': if (/^[0-9a-fA-F]{2}$/.test(src.substr(i + 1, 2))) return [String.fromCharCode(parseInt(src.substr(i + 1, 2), 16)), i + 3]; break;
      case 'u':
        if (src[i + 1] === '{') { const e = src.indexOf('}', i + 2); const h = src.slice(i + 2, e); if (e > 0 && /^[0-9a-fA-F]{1,6}$/.test(h)) { const cp = parseInt(h, 16); if (cp <= 0x10FFFF) return [String.fromCodePoint(cp), e + 1]; } break; }
        if (/^[0-9a-fA-F]{4}$/.test(src.substr(i + 1, 4))) return [String.fromCharCode(parseInt(src.substr(i + 1, 4), 16)), i + 5];
        break;
      case '\r': return ['', src[i + 1] === '\n' ? i + 2 : i + 1];
      case '\n': case '\u2028': case '\u2029': return ['', i + 1];
      default: break;
    }
    if (/[1-7]/.test(c)) { const m = /^[0-7]{1,3}/.exec(src.substr(i, 3)); const v = parseInt(m[0], 8); if (v < 256) return [String.fromCharCode(v), i + m[0].length]; }
    return [c === undefined ? '' : c, i + 1];
  }

  // The tokens of `src`; positions are offset by `base` (a template's
  // `${…}` read on its own). The token list is counted against the
  // budget's memory as it grows (`toks.held`), given back by the caller
  // when the parse is done.
  function lex(src, budget, base) {
    const toks = [];
    const n = src.length;
    const off = base || 0;
    let i = 0;
    let nl = false;
    toks.held = 0;
    budget.work(n);
    // A `#!` line at the start of a script (`#!/usr/bin/env node`).
    if (!base && src.charCodeAt(0) === 35 && src.charCodeAt(1) === 33) { while (i < n && src.charCodeAt(i) !== 10 && src.charCodeAt(i) !== 13) i++; }
    const push = (k, v, s, e, extra) => {
      const t = { k, v, s: s + off, e: e + off, nl };
      if (extra) Object.assign(t, extra);
      toks.push(t);
      nl = false;
      if ((toks.length & 63) === 0) { budget.tick(64); budget.hold(64 * (TOKEN_BYTES + TREE_BYTES)); toks.held += 64 * TOKEN_BYTES; }
    };
    const regexAllowed = () => {
      const t = toks[toks.length - 1];
      if (!t) return true;
      if (t.k === 'num' || t.k === 'str' || t.k === 'tpl' || t.k === 're') return false;
      if (t.k === 'id') return /^(?:return|typeof|instanceof|in|of|new|delete|void|throw|case|do|else|yield|await)$/.test(t.v);
      if (t.k === 'p') return !(t.v === ')' || t.v === ']' || t.v === '}' || t.v === '++' || t.v === '--');
      return true;
    };
    while (i < n) {
      const c = src.charCodeAt(i);
      if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) { nl = true; i++; continue; }
      if (c === 32 || c === 9 || c === 0x0B || c === 0x0C || c === 0xA0 || c === 0xFEFF || (c >= 0x2000 && c <= 0x200A) || c === 0x3000) { i++; continue; }
      if (c === 47 && src.charCodeAt(i + 1) === 47) { while (i < n && src.charCodeAt(i) !== 10 && src.charCodeAt(i) !== 13) i++; continue; }
      if (c === 47 && src.charCodeAt(i + 1) === 42) { const e = src.indexOf('*/', i + 2); const end = e < 0 ? n : e + 2; if (/[\r\n]/.test(src.slice(i, end))) nl = true; i = end; continue; }
      // `<!--` opens a line comment in script (written in two pieces: the
      // sequence would change how the page's HTML reads this file).
      if (c === 60 && src.startsWith('<!-' + '-', i)) { while (i < n && src.charCodeAt(i) !== 10) i++; continue; }
      if (c === 34 || c === 39) {
        const s = i;
        let out = '';
        let j = i + 1;
        let seg = j;
        let ok = false;
        while (j < n) {
          const d = src.charCodeAt(j);
          if (d === c) { out += src.slice(seg, j); j++; ok = true; break; }
          if (d === 92) { out += src.slice(seg, j); const r = readEscape(src, j + 1); out += r[0]; j = r[1]; seg = j; continue; }
          if (d === 10 || d === 13) break;
          j++;
        }
        if (!ok) { out += src.slice(seg, j); }
        push('str', out, s, j);
        i = j;
        continue;
      }
      if (c === 96) { // template literal: parts and the source of each ${…}
        const s = i;
        const parts = [];
        const exprs = [];
        let cur = '';
        let j = i + 1;
        let seg = j;
        let ok = false;
        while (j < n) {
          const d = src.charCodeAt(j);
          if (d === 96) { cur += src.slice(seg, j); j++; ok = true; break; }
          if (d === 92) { cur += src.slice(seg, j); const r = readEscape(src, j + 1); cur += r[0]; j = r[1]; seg = j; continue; }
          if (d === 36 && src.charCodeAt(j + 1) === 123) {
            cur += src.slice(seg, j);
            parts.push(cur); cur = '';
            let depth = 1, k = j + 2;
            while (k < n && depth) { const e = src.charCodeAt(k); if (e === 123) depth++; else if (e === 125) depth--; else if (e === 96 || e === 34 || e === 39) { const q = e; k++; while (k < n && src.charCodeAt(k) !== q) { if (src.charCodeAt(k) === 92) k++; k++; } } k++; }
            exprs.push({ s: j + 2 + off, e: k - 1 + off });
            j = k; seg = j;
            continue;
          }
          j++;
        }
        if (!ok) cur += src.slice(seg, j);
        parts.push(cur);
        // A template keeps its parts and its expressions' places in the
        // tree, and each expression is read on its own: counted here.
        budget.hold(TPL_BYTES * (1 + exprs.length));
        push('tpl', parts, s, j, { exprs });
        i = j;
        continue;
      }
      if ((c >= 48 && c <= 57) || (c === 46 && src.charCodeAt(i + 1) >= 48 && src.charCodeAt(i + 1) <= 57)) {
        const s = i;
        let m = /^0[xX][0-9a-fA-F_]+n?|^0[oO][0-7_]+n?|^0[bB][01_]+n?|^(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?/.exec(src.slice(i, i + 400));
        if (!m) m = ['0'];
        let txt = m[0].replace(/_/g, '').replace(/n$/, '');
        let v;
        if (/^0[xX]/.test(txt)) v = parseInt(txt.slice(2), 16);
        else if (/^0[oO]/.test(txt)) v = parseInt(txt.slice(2), 8);
        else if (/^0[bB]/.test(txt)) v = parseInt(txt.slice(2), 2);
        else if (/^0[0-7]+$/.test(txt)) v = parseInt(txt, 8);
        else v = parseFloat(txt);
        push('num', v, s, i + m[0].length);
        i += m[0].length;
        continue;
      }
      if (isIdStart(c) || c === 92) {
        const s = i;
        let j = i;
        let name = '';
        while (j < n) {
          const d = src.charCodeAt(j);
          if (isIdChar(d)) { name += src[j]; j++; continue; }
          if (d === 92 && src[j + 1] === 'u') { const r = readEscape(src, j + 1); name += r[0]; j = r[1]; continue; }
          break;
        }
        if (j === i) { push('p', src[i], i, i + 1); i++; continue; }
        push('id', name, s, j);
        i = j;
        continue;
      }
      if (c === 47 && regexAllowed()) {
        let j = i + 1, inClass = false, ok = false;
        while (j < n && j - i < 4096) {
          const d = src.charCodeAt(j);
          if (d === 10 || d === 13) break;
          if (d === 92) { j += 2; continue; }
          if (d === 91) inClass = true;
          else if (d === 93) inClass = false;
          else if (d === 47 && !inClass) { ok = true; break; }
          j++;
        }
        if (ok) {
          const body = src.slice(i + 1, j);
          let k = j + 1;
          while (k < n && /[a-z]/i.test(src[k])) k++;
          push('re', body, i, k, { flags: src.slice(j + 1, k) });
          i = k;
          continue;
        }
      }
      let p = null;
      for (const q of PUNCT) if (src.startsWith(q, i)) { p = q; break; }
      if (!p) p = src[i];
      push('p', p, i, i + p.length);
      i += p.length;
    }
    return toks;
  }

  // Does a statement the parser dropped (tokens `from` to `to`) hold a
  // `break`, `continue` or `return` that may leave the code `eval` or
  // `Function` runs (`leavesText`)? A `return` inside the braces of a
  // method, getter, setter or constructor of a class, or of a function
  // (`function (…) {`, `=> {`), does not: it is that function's. One in a
  // class's `static { }` block, and any `break` or `continue`, may (the
  // parser does not read the class), as may one in a template's `${…}`,
  // or any where the braces do not pair. Read on the tokens: a word in a
  // string or a comment is none.
  function droppedExits(t, from, to, src, budget) {
    budget.work(to - from);
    const isP = (x, v) => !!x && x.k === 'p' && x.v === v;
    // (A keyword, not a property's name: `o.class`, `o.function`.)
    const isKw = (k, v) => k >= from && t[k].k === 'id' && t[k].v === v && !isP(t[k - 1], '.') && !isP(t[k - 1], '?.');
    // The braces open around each token ('class': a class's body, the
    // first brace after `class` outside brackets; 'fn': a function's or a
    // member's body; 'block': any other), and the brackets.
    const braces = [], opens = [];
    let fns = 0, classAt = null, paramsEnd = -1, inner = false, odd = false;
    for (let i = from; i < to; i++) {
      const x = t[i];
      if (x.k === 'id') {
        if (isKw(i, 'class')) { classAt = { braces: braces.length, opens: opens.length }; continue; }
        if (x.v === 'break' || x.v === 'continue') return true;
        if (x.v === 'return') { if (!fns) return true; inner = true; }
        continue;
      }
      if (x.k === 'tpl') {
        if (x.exprs && x.exprs.some(e => /\b(?:break|continue|return)\b/.test(src.slice(e.s, e.e)))) return true;
        continue;
      }
      if (x.k !== 'p') continue;
      if (x.v === ';' && !braces.length) classAt = null;
      else if (x.v === '(' || x.v === '[') {
        // (A function's parameters: after `function`, its name, a `*`.)
        const a = t[i - 1], b = t[i - 2];
        const params = x.v === '(' && i > from && (isKw(i - 1, 'function') || (isP(a, '*') && isKw(i - 2, 'function')) || (a && a.k === 'id' && (isKw(i - 2, 'function') || (isP(b, '*') && isKw(i - 3, 'function')))));
        opens.push(params);
      } else if (x.v === ')' || x.v === ']') {
        if (opens.pop() === true) paramsEnd = i;
      } else if (x.v === '{') {
        const top = braces[braces.length - 1];
        const prev = t[i - 1];
        let kind = 'block';
        if (classAt && classAt.braces === braces.length && classAt.opens === opens.length) { kind = 'class'; classAt = null; }
        else if (isP(prev, '=>') || (isP(prev, ')') && (paramsEnd === i - 1 || (top && top.kind === 'class')))) kind = 'fn';
        braces.push({ kind, opens: opens.length });
        if (kind === 'fn') fns++;
      } else if (x.v === '}') {
        const b = braces.pop();
        if (!b) { odd = true; continue; }
        if (b.kind === 'fn') fns--;
        opens.length = Math.min(opens.length, b.opens);
      }
    }
    // (Braces that do not pair: which function a `return` is in is not
    // known.)
    return inner && (odd || braces.length > 0);
  }

  // ── Parser ──────────────────────────────────────────────────────────────

  const BINARY = {
    '??': 1, '||': 2, '&&': 3, '|': 4, '^': 5, '&': 6,
    '==': 7, '!=': 7, '===': 7, '!==': 7,
    '<': 8, '>': 8, '<=': 8, '>=': 8, 'instanceof': 8, 'in': 8,
    '<<': 9, '>>': 9, '>>>': 9, '+': 10, '-': 10, '*': 11, '/': 11, '%': 11, '**': 12,
  };
  const ASSIGN = new Set(['=', '+=', '-=', '*=', '/=', '%=', '**=', '<<=', '>>=', '>>>=', '&=', '|=', '^=', '&&=', '||=', '??=']);

  // Statements the parser could not read are dropped one at a time and
  // counted: how many, how many of the program's tokens they held, and why
  // (the construct where reading stopped). At most this many reasons are
  // kept a program.
  const DROP_REASONS = 32;

  class Parser {
    constructor(src, toks, budget) {
      this.src = src; this.t = toks; this.p = 0; this.b = budget; this.depth = 0; this.noIn = false;
      this.drops = { n: 0, toks: 0, jsToks: 0, why: new Map() };
    }

    // Is the statement at token `i` a module or class statement written as
    // JavaScript writes it (read in a later version of this parser):
    // `import x from '…'`, `import { … }`, `export default …`, `class A
    // extends B {`? Python's `import os` and `class A(B):` are not.
    jsOnly(i) {
      const x = this.t[i], y = this.t[i + 1], z = this.t[i + 2];
      if (!x || x.k !== 'id' || !y) return false;
      const p = (t, v) => !!t && t.k === 'p' && t.v === v;
      if (x.v === 'import') return y.k === 'str' || p(y, '{') || p(y, '*') || (y.k === 'id' && !!z && ((z.k === 'id' && z.v === 'from') || p(z, ',')));
      if (x.v === 'export') return (y.k === 'id' && /^(?:default|const|let|var|function|class|async)$/.test(y.v)) || p(y, '{') || p(y, '*');
      if (x.v === 'class') return y.k === 'id' && (p(z, '{') || (!!z && z.k === 'id' && z.v === 'extends'));
      return false;
    }

    // A statement from token `from` to `to` dropped, reading having stopped
    // at token `at` with ParseError `e`.
    dropped(from, to, at, e) {
      const d = this.drops;
      d.n++;
      d.toks += Math.max(1, to - from);
      if (this.jsOnly(from)) d.jsToks += Math.max(1, to - from);
      const x = this.t[Math.min(at, this.t.length - 1)];
      let why = e.why;
      if (why === 'unsupported' && x && x.k === 'id') why = x.v;
      else if (x) why += ' at ' + (x.k === 'p' ? x.v : x.k === 'id' ? (/^(?:class|import|export|async|await|yield|get|set|static|of|let|const|function)$/.test(x.v) ? x.v : 'a name') : x.k === 'str' ? 'a string' : x.k === 'num' ? 'a number' : x.k);
      else why += ' at the end';
      if (d.why.has(why)) d.why.set(why, d.why.get(why) + 1);
      else if (d.why.size < DROP_REASONS) d.why.set(why, 1);
    }
    peek(o) { return this.t[this.p + (o || 0)]; }
    is(v, o) { const x = this.t[this.p + (o || 0)]; return !!x && (x.k === 'p' || x.k === 'id') && x.v === v; }
    isP(v, o) { const x = this.t[this.p + (o || 0)]; return !!x && x.k === 'p' && x.v === v; }
    eat() { return this.t[this.p++]; }
    expect(v) { if (!this.isP(v)) throw new ParseError('expected ' + v); return this.eat(); }
    lastEnd() { const x = this.t[this.p - 1]; return x ? x.e : 0; }
    enter() { if (++this.depth > MAX_DEPTH) throw new ParseError('depth'); }
    leave() { this.depth--; }
    semi() { if (this.isP(';')) { this.p++; return; } const x = this.peek(); if (!x || x.nl || this.isP('}')) return; throw new ParseError('semicolon'); }

    program() {
      const body = this.statements(() => false);
      return { k: 'prog', body, s: 0, e: this.src.length };
    }

    statements(stop) {
      const out = [];
      // Where statements of this list failed. A statement that fails where
      // an earlier one did is the rest of that one (a list of a thousand
      // lines that never closes, read again from each line): it is skipped
      // to that point, so a list is read about twice at most, not once
      // per line.
      let fails = null;
      while (this.p < this.t.length && !stop()) {
        const before = this.p;
        try {
          const st = this.statement();
          if (st) out.push(st);
        } catch (e) {
          if (!(e instanceof ParseError)) throw e;
          // Recover: skip to the end of the statement. What was read in
          // vain is work (reading it the first time was paid by the lexer).
          const at = Math.max(this.p, before);
          this.b.tick(1 + (at - before));
          if (!fails) fails = new Set();
          const again = at > before && fails.has(at);
          if (fails.size < 4096) fails.add(at);
          this.p = again ? at : before;
          this.recover();
          if (this.p === before) this.p++;
          this.dropped(before, this.p, at, e);
          // What it would have done is not followed (`Vm.unfollowed`).
          const a = this.t[before], z = this.t[this.p - 1];
          if (a && z) out.push({ k: 'dropped', s: a.s, e: z.e, exits: droppedExits(this.t, before, this.p, this.src, this.b) });
        }
        if (this.p === before) this.p++;
        this.b.tick(1);
      }
      return out;
    }

    recover() {
      let depth = 0;
      const start = this.p;
      while (this.p < this.t.length) {
        const x = this.t[this.p];
        if (this.p > start && x.nl && depth <= 0) return;
        if (x.k === 'p') {
          if (x.v === '{' || x.v === '(' || x.v === '[') depth++;
          else if (x.v === '}' || x.v === ')' || x.v === ']') { if (depth === 0) return; depth--; }
          else if (x.v === ';' && depth <= 0) { this.p++; return; }
        }
        this.p++;
      }
    }

    block() {
      const s = this.expect('{').s;
      this.enter();
      try {
        const body = this.statements(() => this.isP('}'));
        this.expect('}');
        return { k: 'block', body, s, e: this.lastEnd() };
      } finally { this.leave(); }
    }

    statement() {
      const x = this.peek();
      // (The end of the text after a label: `https:` at the end of a line.)
      if (!x) throw new ParseError('end');
      const s = x.s;
      if (x.k === 'p') {
        if (x.v === '{') return this.block();
        if (x.v === ';') { this.p++; return null; }
      }
      if (x.k === 'id') {
        switch (x.v) {
          case 'var': case 'let': case 'const': {
            if (x.v !== 'var' && !(this.peek(1) && this.peek(1).k === 'id')) break;
            const d = this.declaration();
            this.semi();
            d.e = this.lastEnd();
            return d;
          }
          case 'function': {
            if (this.peek(1) && this.peek(1).k === 'id') {
              const f = this.functionExpr();
              return { k: 'fdecl', fn: f, name: f.name, s, e: f.e };
            }
            break;
          }
          case 'return': {
            this.p++;
            let arg = null;
            if (!this.isP(';') && !this.isP('}') && this.peek() && !this.peek().nl) arg = this.expression();
            this.semi();
            return { k: 'return', x: arg, s, e: this.lastEnd() };
          }
          case 'if': {
            this.p++; this.expect('(');
            const cond = this.expression(); this.expect(')');
            const then = this.statementOrEmpty();
            let alt = null;
            if (this.is('else')) { this.p++; alt = this.statementOrEmpty(); }
            return { k: 'if', cond, then, alt, s, e: this.lastEnd() };
          }
          case 'for': return this.forStatement(s);
          case 'while': {
            this.p++; this.expect('(');
            const cond = this.expression(); this.expect(')');
            const body = this.statementOrEmpty();
            return { k: 'while', cond, body, s, e: this.lastEnd() };
          }
          case 'with': {
            this.p++; this.expect('(');
            const obj = this.expression(); this.expect(')');
            const body = this.statementOrEmpty();
            return { k: 'with', obj, body, s, e: this.lastEnd() };
          }
          case 'do': {
            this.p++;
            const body = this.statementOrEmpty();
            if (!this.is('while')) throw new ParseError('do');
            this.p++; this.expect('(');
            const cond = this.expression(); this.expect(')');
            if (this.isP(';')) this.p++;
            return { k: 'dowhile', cond, body, s, e: this.lastEnd() };
          }
          case 'break': case 'continue': {
            this.p++;
            let label = null;
            if (this.peek() && this.peek().k === 'id' && !this.peek().nl) label = this.eat().v;
            this.semi();
            return { k: x.v, label, s, e: this.lastEnd() };
          }
          case 'throw': {
            this.p++;
            const arg = this.expression();
            this.semi();
            return { k: 'throw', x: arg, s, e: this.lastEnd() };
          }
          case 'try': {
            this.p++;
            const block = this.block();
            let param = null, handler = null, fin = null;
            if (this.is('catch')) {
              this.p++;
              if (this.isP('(')) { this.p++; const id = this.eat(); if (!id || id.k !== 'id') throw new ParseError('catch'); param = id.v; this.expect(')'); }
              handler = this.block();
            }
            if (this.is('finally')) { this.p++; fin = this.block(); }
            return { k: 'try', block, param, handler, fin, s, e: this.lastEnd() };
          }
          case 'switch': {
            this.p++; this.expect('(');
            const disc = this.expression(); this.expect(')'); this.expect('{');
            const cases = [];
            while (!this.isP('}') && this.p < this.t.length) {
              let test = null;
              if (this.is('case')) { this.p++; test = this.expression(); } else if (this.is('default')) { this.p++; } else throw new ParseError('switch');
              this.expect(':');
              const body = this.statements(() => this.is('case') || this.is('default') || this.isP('}'));
              cases.push({ test, body });
            }
            this.expect('}');
            return { k: 'switch', disc, cases, s, e: this.lastEnd() };
          }
          case 'class': case 'import': case 'export': case 'debugger':
            throw new ParseError('unsupported');
          default:
            if (this.isP(':', 1) && x.k === 'id') {
              // A label: a loop keeps it (`break outer` / `continue outer`
              // end that loop or its pass); any other statement is wrapped
              // (`b: { … break b; … }`).
              this.p += 2;
              const body = this.statementOrEmpty();
              if (body && LOOPS.has(body.k)) { body.labels = (body.labels || []).concat(x.v); return body; }
              return { k: 'label', name: x.v, body, s, e: this.lastEnd() };
            }
        }
      }
      const ex = this.expression();
      this.semi();
      return { k: 'expr', x: ex, s, e: this.lastEnd() };
    }

    statementOrEmpty() {
      if (this.isP(';')) { const x = this.eat(); return { k: 'block', body: [], s: x.s, e: x.e }; }
      this.enter();
      try { return this.statement() || { k: 'block', body: [], s: this.lastEnd(), e: this.lastEnd() }; } finally { this.leave(); }
    }

    declaration() {
      const kw = this.eat();
      const decls = [];
      for (;;) {
        const id = this.eat();
        if (!id || id.k !== 'id') throw new ParseError('declaration');
        let init = null;
        if (this.isP('=')) { this.p++; init = this.assign(); }
        decls.push({ name: id.v, init, s: id.s });
        if (this.isP(',')) { this.p++; continue; }
        break;
      }
      return { k: 'var', kind: kw.v, decls, s: kw.s, e: this.lastEnd() };
    }

    forStatement(s) {
      this.p++;
      this.expect('(');
      let init = null;
      if (!this.isP(';')) {
        if (this.is('var') || this.is('let') || this.is('const')) {
          const kw = this.peek();
          if (this.peek(1) && this.peek(1).k === 'id' && (this.is('in', 2) || this.is('of', 2))) {
            this.p++;
            const name = this.eat().v;
            const of = this.eat().v === 'of';
            const obj = this.expression(); this.expect(')');
            const body = this.statementOrEmpty();
            return { k: of ? 'forof' : 'forin', name, decl: kw.v, obj, body, s, e: this.lastEnd() };
          }
          this.noIn = true;
          try { init = this.declaration(); } finally { this.noIn = false; }
        } else {
          if (this.peek() && this.peek().k === 'id' && (this.is('in', 1) || this.is('of', 1))) {
            const name = this.eat().v;
            const of = this.eat().v === 'of';
            const obj = this.expression(); this.expect(')');
            const body = this.statementOrEmpty();
            return { k: of ? 'forof' : 'forin', name, decl: null, obj, body, s, e: this.lastEnd() };
          }
          this.noIn = true;
          try { init = { k: 'expr', x: this.expression() }; } finally { this.noIn = false; }
        }
      }
      this.expect(';');
      const test = this.isP(';') ? null : this.expression();
      this.expect(';');
      const update = this.isP(')') ? null : this.expression();
      this.expect(')');
      const body = this.statementOrEmpty();
      return { k: 'for', init, test, update, body, s, e: this.lastEnd() };
    }

    // ── Expressions ──

    expression() {
      const first = this.assign();
      if (!this.isP(',')) return first;
      const items = [first];
      while (this.isP(',')) { this.p++; items.push(this.assign()); }
      return { k: 'seq', items, s: first.s, e: items[items.length - 1].e };
    }

    assign() {
      this.enter();
      try {
        // Arrow function: `x => …`, `(a, b) => …`.
        const x = this.peek();
        if (x && x.k === 'id' && this.isP('=>', 1)) return this.arrow([x.v], x.s, 1);
        if (x && x.k === 'p' && x.v === '(') {
          const close = this.findClose(this.p);
          if (close > 0 && this.t[close + 1] && this.t[close + 1].k === 'p' && this.t[close + 1].v === '=>') {
            const params = [];
            for (let i = this.p + 1; i < close; i++) { const t = this.t[i]; if (t.k === 'id') params.push(t.v); else if (!(t.k === 'p' && t.v === ',')) throw new ParseError('arrow params'); }
            return this.arrow(params, x.s, close - this.p + 1);
          }
        }
        if (x && x.k === 'id' && x.v === 'async' && this.peek(1) && this.peek(1).k === 'id' && this.isP('=>', 2)) { this.p++; return this.arrow([this.peek().v], x.s, 1); }
        const left = this.conditional();
        const op = this.peek();
        if (op && op.k === 'p' && ASSIGN.has(op.v)) {
          if (!(left.k === 'id' || left.k === 'member')) throw new ParseError('assign target');
          this.p++;
          const right = this.assign();
          return { k: 'assign', op: op.v, target: left, x: right, s: left.s, e: right.e };
        }
        return left;
      } finally { this.leave(); }
    }

    findClose(at) {
      let depth = 0;
      let i = at;
      try {
        for (; i < this.t.length && i < at + 4096; i++) {
          const t = this.t[i];
          if (t.k !== 'p') continue;
          if (t.v === '(' || t.v === '[' || t.v === '{') depth++;
          else if (t.v === ')' || t.v === ']' || t.v === '}') { depth--; if (depth === 0) return i; }
        }
        return -1;
      } finally { this.b.work(i - at); }
    }

    arrow(params, s, skip) {
      this.p += skip;
      this.expect('=>');
      if (this.isP('{')) {
        const body = this.block();
        return { k: 'fn', params, body, name: null, arrow: true, s, e: body.e, src: this.src };
      }
      const ex = this.assign();
      return { k: 'fn', params, body: { k: 'block', body: [{ k: 'return', x: ex, s: ex.s, e: ex.e }], s: ex.s, e: ex.e }, name: null, arrow: true, s, e: ex.e, src: this.src };
    }

    conditional() {
      const test = this.binary(0);
      if (!this.isP('?')) return test;
      this.p++;
      const saved = this.noIn; this.noIn = false;
      const a = this.assign();
      this.noIn = saved;
      this.expect(':');
      const b = this.assign();
      return { k: 'cond', test, a, b, s: test.s, e: b.e };
    }

    binOp() {
      const x = this.peek();
      if (!x) return null;
      if (x.k === 'p' && BINARY[x.v] !== undefined) return x.v;
      if (x.k === 'id' && (x.v === 'instanceof' || (x.v === 'in' && !this.noIn))) return x.v;
      return null;
    }

    // Precedence climbing; a run of one left-associative operator is one
    // n-ary node, so a ten-thousand-term `+` chain is a loop, not a stack.
    binary(minPrec) {
      let left = this.unary();
      for (;;) {
        const op = this.binOp();
        if (!op) break;
        const prec = BINARY[op];
        if (prec < minPrec) break;
        this.p++;
        if (op === '**') {
          const right = this.binary(prec);
          left = { k: 'bin', op, a: left, b: right, s: left.s, e: right.e };
          continue;
        }
        const right = this.binary(prec + 1);
        this.b.tick(1);
        if (left.k === 'nary' && left.op === op && !left.closed) { left.items.push(right); left.e = right.e; if (left.items.length > 200000) throw new ParseError('chain'); }
        else left = { k: 'nary', op, items: [left, right], s: left.s, e: right.e };
      }
      if (left.k === 'nary') left.closed = true;
      return left;
    }

    unary() {
      const x = this.peek();
      if (!x) throw new ParseError('expr');
      if ((x.k === 'p' && (x.v === '!' || x.v === '-' || x.v === '+' || x.v === '~' || x.v === '++' || x.v === '--'))
          || (x.k === 'id' && (x.v === 'typeof' || x.v === 'void' || x.v === 'delete' || x.v === 'await'))) {
        this.p++;
        this.enter();
        try {
          const arg = this.unary();
          if (x.v === '++' || x.v === '--') return { k: 'update', op: x.v, prefix: true, x: arg, s: x.s, e: arg.e };
          return { k: 'un', op: x.v, x: arg, s: x.s, e: arg.e };
        } finally { this.leave(); }
      }
      const e = this.postfix();
      const y = this.peek();
      if (y && y.k === 'p' && (y.v === '++' || y.v === '--') && !y.nl) { this.p++; return { k: 'update', op: y.v, prefix: false, x: e, s: e.s, e: y.e }; }
      return e;
    }

    postfix() {
      this.enter();
      try {
        let x;
        if (this.is('new')) {
          const kw = this.eat();
          const callee = this.newCallee();
          let args = [];
          if (this.isP('(')) args = this.args();
          x = { k: 'new', callee, args, s: kw.s, e: this.lastEnd() };
        } else x = this.primary();
        for (let links = 0; ; links++) {
          if (links > 1000) throw new ParseError('chain');
          if (this.isP('.') || this.isP('?.')) {
            const opt = this.eat().v === '?.';
            if (opt && this.isP('(')) { const args = this.args(); x = { k: 'call', callee: x, args, s: x.s, e: this.lastEnd() }; continue; }
            if (opt && this.isP('[')) { this.p++; const prop = this.expression(); this.expect(']'); x = { k: 'member', obj: x, prop, computed: true, s: x.s, e: this.lastEnd() }; continue; }
            const id = this.eat();
            if (!id || id.k !== 'id') throw new ParseError('member');
            x = { k: 'member', obj: x, prop: { k: 'lit', v: id.v, s: id.s, e: id.e, name: true }, computed: false, s: x.s, e: id.e };
          } else if (this.isP('[')) {
            this.p++;
            const prop = this.expression();
            this.expect(']');
            x = { k: 'member', obj: x, prop, computed: true, s: x.s, e: this.lastEnd() };
          } else if (this.isP('(')) {
            const args = this.args();
            x = { k: 'call', callee: x, args, s: x.s, e: this.lastEnd() };
          } else if (this.peek() && this.peek().k === 'tpl') {
            const t = this.eat();
            const tp = this.template(t);
            // (A tag is handed the strings and the values unconverted:
            // `Vm.argList`.)
            tp.tag = true;
            x = { k: 'call', callee: x, args: [tp], s: x.s, e: t.e, tagged: true };
          } else break;
          this.b.tick(1);
        }
        return x;
      } finally { this.leave(); }
    }

    newCallee() {
      let x = this.primary();
      while (this.isP('.') || this.isP('[')) {
        if (this.isP('.')) { this.p++; const id = this.eat(); if (!id || id.k !== 'id') throw new ParseError('new'); x = { k: 'member', obj: x, prop: { k: 'lit', v: id.v, s: id.s, e: id.e, name: true }, computed: false, s: x.s, e: id.e }; }
        else { this.p++; const prop = this.expression(); this.expect(']'); x = { k: 'member', obj: x, prop, computed: true, s: x.s, e: this.lastEnd() }; }
      }
      return x;
    }

    args() {
      this.expect('(');
      const out = [];
      while (!this.isP(')')) {
        if (this.isP('...')) { const s = this.eat().s; const a = this.assign(); out.push({ k: 'spread', x: a, s, e: a.e }); }
        else out.push(this.assign());
        this.b.tick(1);
        if (this.isP(',')) { this.p++; continue; }
        break;
      }
      this.expect(')');
      if (out.length > 1000000) throw new ParseError('args');
      return out;
    }

    template(t) {
      const exprs = [];
      for (const r of t.exprs) {
        const toks = lex(this.src.slice(r.s, r.e), this.b, r.s);
        try {
          const p = new Parser(this.src, toks, this.b);
          p.depth = this.depth;
          exprs.push(p.expression());
        } finally {
          this.b.release(toks.held);
          this.b.hold((toks.length & 63) * TREE_BYTES);
        }
      }
      return { k: 'tpl', parts: t.v, exprs, s: t.s, e: t.e };
    }

    functionExpr() {
      const kw = this.eat(); // function
      let name = null;
      if (this.isP('*')) this.p++;
      if (this.peek() && this.peek().k === 'id') name = this.eat().v;
      this.expect('(');
      const params = [];
      while (!this.isP(')')) {
        // (A rest or default parameter: `arguments` does not alias them.)
        if (this.isP('...')) { this.p++; params.notSimple = true; }
        const id = this.eat();
        if (!id || id.k !== 'id') throw new ParseError('params');
        let def = null;
        if (this.isP('=')) { this.p++; def = this.assign(); params.notSimple = true; }
        params.push(id.v);
        if (def) (params.defaults || (params.defaults = {}))[id.v] = def;
        if (this.isP(',')) { this.p++; continue; }
        break;
      }
      this.expect(')');
      const body = this.block();
      return { k: 'fn', params, body, name, arrow: false, s: kw.s, e: body.e, src: this.src };
    }

    primary() {
      const x = this.peek();
      if (!x) throw new ParseError('expr');
      if (x.k === 'str') { this.p++; return { k: 'lit', v: x.v, s: x.s, e: x.e, str: true }; }
      if (x.k === 'num') { this.p++; return { k: 'lit', v: x.v, s: x.s, e: x.e }; }
      if (x.k === 'tpl') { this.p++; return this.template(x); }
      if (x.k === 're') { this.p++; return { k: 'relit', body: x.v, flags: x.flags, s: x.s, e: x.e }; }
      if (x.k === 'id') {
        switch (x.v) {
          case 'true': this.p++; return { k: 'lit', v: true, s: x.s, e: x.e };
          case 'false': this.p++; return { k: 'lit', v: false, s: x.s, e: x.e };
          case 'null': this.p++; return { k: 'lit', v: null, s: x.s, e: x.e };
          case 'undefined': this.p++; return { k: 'id', name: 'undefined', s: x.s, e: x.e };
          case 'this': this.p++; return { k: 'this', s: x.s, e: x.e };
          case 'function': return this.functionExpr();
          case 'async': if (this.is('function', 1)) { this.p++; return this.functionExpr(); } break;
          default: break;
        }
        this.p++;
        return { k: 'id', name: x.v, s: x.s, e: x.e };
      }
      if (x.k === 'p') {
        if (x.v === '(') {
          this.p++;
          const e = this.expression();
          this.expect(')');
          return { k: 'paren', x: e, s: x.s, e: this.lastEnd() };
        }
        if (x.v === '[') {
          this.p++;
          const items = [];
          while (!this.isP(']')) {
            if (this.isP(',')) { this.p++; items.push(null); continue; }
            this.b.tick(1);
            if (this.isP('...')) { const s = this.eat().s; const a = this.assign(); items.push({ k: 'spread', x: a, s, e: a.e }); }
            else items.push(this.assign());
            if (this.isP(',')) { this.p++; continue; }
            break;
          }
          this.expect(']');
          if (items.length > MAX_ARRAY) throw new ParseError('array');
          return { k: 'array', items, s: x.s, e: this.lastEnd() };
        }
        if (x.v === '{') {
          this.p++;
          const props = [];
          while (!this.isP('}')) {
            const kt = this.eat();
            if (!kt) throw new ParseError('object');
            let key;
            if (kt.k === 'p' && kt.v === '[') { key = this.assign(); this.expect(']'); }
            else if (kt.k === 'p' && kt.v === '...') { this.assign(); if (this.isP(',')) { this.p++; continue; } break; }
            else if (kt.k === 'id' || kt.k === 'str' || kt.k === 'num') key = { k: 'lit', v: String(kt.v), s: kt.s, e: kt.e, name: kt.k === 'id' };
            else throw new ParseError('object key');
            let value;
            if (this.isP(':')) { this.p++; value = this.assign(); }
            else if (this.isP('(')) { this.p--; const f = this.methodFn(); value = f; }
            else if (kt.k === 'id') value = { k: 'id', name: kt.v, s: kt.s, e: kt.e };
            else throw new ParseError('object value');
            props.push({ key, value });
            this.b.tick(1);
            if (this.isP(',')) { this.p++; continue; }
            break;
          }
          this.expect('}');
          return { k: 'object', props, s: x.s, e: this.lastEnd() };
        }
      }
      throw new ParseError('expr');
    }

    methodFn() {
      const nameTok = this.eat();
      this.expect('(');
      const params = [];
      while (!this.isP(')')) { const id = this.eat(); if (!id || id.k !== 'id') throw new ParseError('params'); params.push(id.v); if (this.isP(',')) { this.p++; continue; } break; }
      this.expect(')');
      const body = this.block();
      return { k: 'fn', params, body, name: nameTok.v, arrow: false, s: nameTok.s, e: body.e, src: this.src };
    }
  }

  // A program, counted against the budget's memory: its text (a layer's
  // code is a string the script built and the layer keeps), the token
  // list while it is read, then its tree.
  // Shapes of code no JavaScript writes and C#, Java, Kotlin, Go, Rust,
  // Swift, Dart, C / C++, TypeScript, Python, Ruby, Perl or Lua do, read
  // on the tokens (not in strings or comments), counted up to 64: a
  // declaration by another language's words (`int x =`, `string s;`,
  // `public static`, `void main() {`, `func f(`, `fn f(`, `fun f(`,
  // `def f(`, `val x =`, `local x =`, `my $x`, `sub f {`, `struct S {`,
  // `interface I {`, `type T =`, `declare const`), `using A.B;`,
  // `import a.b`, `package a`, `namespace a`, `foreach (`, `#include`,
  // `::`, `a->b`, `:=`, a cast (`(char)x`), a type after a declared name
  // or a parameter list (`let x: string`, `): number {`), `x!(` / `x!.`,
  // C#'s `@"…"` / `$"…"`, and the roots of the Java and .NET libraries
  // (`java.net.`, `System.IO.`, `Console.WriteLine`, `new WebClient(`
  // in a script that does not declare its own). C# and Java written with
  // `var` read as JavaScript and mean something else in it (`7 / 2`,
  // `'a' + 1`). Prose, a batch or shell header (`Run me.`, `@echo off`)
  // is none of these: it is a statement the parser drops.
  const C_TYPES = new Set(['int', 'long', 'short', 'char', 'bool', 'boolean', 'byte', 'sbyte', 'uint', 'ulong', 'ushort', 'double', 'float',
    'decimal', 'string', 'object', 'unsigned', 'signed', 'size_t', 'wchar_t', 'auto', 'dynamic', 'final', 'u8', 'u16', 'u32', 'u64', 'i32', 'i64',
    'usize', 'String', 'Int32', 'Int64', 'UInt32', 'Byte', 'Char', 'Integer', 'Boolean', 'Object']);
  const MODIFIERS = new Set(['public', 'private', 'protected', 'internal', 'sealed', 'override', 'virtual', 'abstract', 'unsafe', 'extern',
    'readonly', 'partial', 'synchronized', 'native', 'transient', 'volatile']);
  const AFTER_MODIFIER = new Set(['static', 'class', 'void', 'interface', 'enum', 'struct', 'record', 'async', 'const', 'readonly', 'override',
    'virtual', 'abstract', 'sealed', 'final', 'fun', 'func', 'fn', 'def', 'val', 'var', 'let', 'get', 'set', 'function', 'partial', 'unsafe', 'extern',
    'new', 'event', 'delegate', 'operator', 'implicit', 'explicit', 'synchronized', 'native', 'transient', 'volatile', 'protected', 'internal', 'private', 'public']);
  const CAST_TYPES = new Set(['char', 'int', 'byte', 'sbyte', 'short', 'ushort', 'uint', 'long', 'ulong', 'float', 'double', 'decimal', 'bool',
    'string', 'object', 'unsigned', 'size_t', 'Int32', 'Int64', 'UInt32', 'Byte', 'Char', 'String']);
  const LIB_ROOTS = /^(?:java|javax|android|kotlin|scala)$/;
  const NET_CLASSES = /^(?:WebClient|StringBuilder|StreamReader|StreamWriter|MemoryStream|FileStream|ProcessStartInfo|TcpClient|BufferedReader|InputStreamReader|HttpURLConnection|ByteArrayOutputStream|FileOutputStream)$/;
  const NET_SPACES = /^(?:IO|Net|Text|Console|Diagnostics|Collections|Threading|Reflection|Runtime|Security|Linq|Management|Environment|Convert|out|err)$/;
  function otherSigns(toks, budget) {
    let n = 0, at = -1, made = null, own = null, ts = 0;
    const hit = (t) => { if (!n++) at = t.s; };
    // (TypeScript's own shapes are counted apart: `ts`.)
    const tsHit = (t) => { ts++; hit(t); };
    budget.work(toks.length >>> 2);
    const P = (t, v) => !!t && t.k === 'p' && t.v === v;
    const I = (t) => !!t && t.k === 'id';
    const Pin = (t, set) => !!t && t.k === 'p' && set.includes(t.v);
    const next = (a, b) => !!a && !!b && a.e === b.s;
    for (let i = 0; i < toks.length && n < 64; i++) {
      const t = toks[i], u = toks[i + 1], w = toks[i + 2], x = toks[i + 3];
      if (!u) break;
      const q = toks[i - 1];
      const start = i === 0 || t.nl || P(q, ';') || P(q, '}') || P(q, '{');
      const same = (a) => !!a && !a.nl;
      if (t.k === 'id') {
        const v = t.v;
        // Declarations in another language's words.
        if (C_TYPES.has(v) && I(u) && same(u) && start && Pin(w, ['=', ';', ',', '(', '[', ')']) && same(w)) { hit(t); continue; }
        if (C_TYPES.has(v) && P(u, '[') && P(w, ']') && I(x) && same(x)) { hit(t); continue; }
        if (MODIFIERS.has(v) && start && I(u) && same(u) && !/^(?:in|of|instanceof)$/.test(u.v) && (AFTER_MODIFIER.has(u.v) || C_TYPES.has(u.v) || (I(w) && same(w)))) { hit(t); continue; }
        if ((v === 'func' || v === 'fn' || v === 'fun' || v === 'def') && I(u) && same(u) && Pin(w, ['(', '<', ':'])) { hit(t); continue; }
        if ((v === 'val' || v === 'local' || v === 'mut') && I(u) && same(u) && Pin(w, ['=', ':', ','])) { hit(t); continue; }
        if ((v === 'my' || v === 'our') && same(u) && start && ((I(u) && /^\$/.test(u.v)) || P(u, '@') || P(u, '%'))) { hit(t); continue; }
        if (v === 'sub' && I(u) && same(u) && P(w, '{')) { hit(t); continue; }
        if (v === 'interface' && I(u) && same(u) && (Pin(w, ['{', '<']) || (I(w) && w.v === 'extends'))) { tsHit(t); continue; }
        if ((v === 'struct' || v === 'enum' || v === 'interface' || v === 'trait' || v === 'impl' || v === 'record' || v === 'union') && I(u) && same(u) && (Pin(w, ['{', '<', ':', ';']) || (I(w) && /^(?:extends|implements|for)$/.test(w.v)) || (w && w.nl))) { hit(t); continue; }
        if (v === 'declare' && start && I(u) && same(u) && /^(?:const|let|var|function|class|module|namespace|global|type|interface|enum)$/.test(u.v)) { tsHit(t); continue; }
        if ((v === 'namespace' || v === 'typedef' || v === 'declare') && start && I(u) && same(u) && !/^(?:in|of|instanceof)$/.test(u.v)) { hit(t); continue; }
        if (v === 'type' && I(u) && same(u) && Pin(w, ['=', '<']) && start) { tsHit(t); continue; }
        // `import type X from`, `import type {`, `export type …`: not
        // `import type from "…"` (JavaScript's default import named
        // `type`), nor `import type, {…} from "…"`.
        if ((v === 'import' || v === 'export') && I(u) && u.v === 'type' && same(u)
            && (P(w, '{') || P(w, '*') || (I(w) && (v === 'export' || w.v !== 'from' || (I(x) && x.v === 'from'))))) { tsHit(t); continue; }
        if (v === 'template' && P(u, '<')) { hit(t); continue; }
        if (v === 'using' && I(u) && same(u)) {
          let j = i + 2;
          while (P(toks[j], '.') && I(toks[j + 1])) j += 2;
          if (P(toks[j], ';') || (u.v === 'static' && I(toks[j])) || (P(toks[j], '=') && I(toks[j + 1]) && P(toks[j + 2], '.'))) { hit(t); continue; }
        }
        if (v === 'import' && I(u) && same(u) && (P(w, '.') || (start && (!w || w.nl || P(w, ';'))))) { hit(t); continue; }
        if (v === 'package' && start && I(u) && same(u) && (!w || w.nl || P(w, ';') || P(w, '.'))) { hit(t); continue; }
        if (v === 'foreach' && P(u, '(') && start) { hit(t); continue; }
        if ((v === 'let' || v === 'const') && I(u) && P(w, ':') && same(w)) { tsHit(t); continue; }
        if ((v === 'var' || v === 'val') && I(u) && P(w, ':') && same(w)) { hit(t); continue; }
        if (LIB_ROOTS.test(v) && P(u, '.') && I(w) && !P(q, '.')) { hit(t); continue; }
        if (v === 'System' && P(u, '.') && I(w) && NET_SPACES.test(w.v) && !P(q, '.')) { hit(t); continue; }
        if (v === 'Console' && P(u, '.') && I(w) && /^(?:WriteLine|Write|ReadLine|ReadKey)$/.test(w.v)) { hit(t); continue; }
        if ((v === '$' || v === '@') && u.k === 'str' && next(t, u)) { hit(t); continue; }
        if (v === 'new' && I(u) && NET_CLASSES.test(u.v) && !P(q, '.')) { (made || (made = [])).push(u); continue; }
        if ((v === 'class' || v === 'function' || v === 'var' || v === 'let' || v === 'const') && I(u) && NET_CLASSES.test(u.v)) (own || (own = new Set())).add(u.v);
        // (`void main() {`: a method, not JavaScript's `void`.)
        if (v === 'void' && I(u) && !/^(?:function|async|class|new|typeof|this|await|yield|delete|void|super)$/.test(u.v) && P(w, '(') && start) {
          let d = 0, j = i + 2;
          for (; j < toks.length && j < i + 66; j++) { if (P(toks[j], '(')) d++; else if (P(toks[j], ')') && --d === 0) break; }
          if (P(toks[j + 1], '{') && same(toks[j + 1])) { hit(t); continue; }
        }
      }
      if (t.k === 'p') {
        if (t.v === '#' && (t.nl || i === 0) && I(u) && next(t, u) && /^(?:include|define|ifdef|ifndef|pragma|endif|undef|import|region|endregion)$/.test(u.v)) { hit(t); continue; }
        if (t.v === ':' && P(u, ':') && next(t, u)) { hit(t); i++; continue; }
        if (t.v === ':' && P(u, '=') && next(t, u)) { hit(t); i++; continue; }
        if (t.v === '-' && P(u, '>') && next(t, u) && next(q, t) && next(u, w) && I(q) && I(w)) { hit(t); i++; continue; }
        if (t.v === '@' && u.k === 'str' && next(t, u)) { hit(t); continue; }
        if (t.v === '(' && I(u) && CAST_TYPES.has(u.v) && P(w, ')') && same(x) && (I(x) || x.k === 'num' || P(x, '('))) { hit(t); continue; }
        if (t.v === ')' && P(u, ':') && same(u) && I(w) && P(x, '{') && same(x) && !/^(?:return|break|continue|throw|yield|await|new|typeof|void|delete|function|class|this|true|false|null)$/.test(w.v)) { tsHit(t); continue; }
        if (t.v === '!' && same(t) && q && next(q, t) && ((I(q) && !/^(?:return|typeof|void|case|in|of|do|else|yield|await|throw|delete|instanceof|new)$/.test(q.v) && (P(u, '(') || P(u, '.'))) || ((P(q, ')') || P(q, ']')) && P(u, '.')))) { hit(t); continue; }
      }
    }
    // (A class of .NET's or Java's the script does not declare itself.)
    if (made) for (const u of made) if (!(own && own.has(u.v))) hit(u);
    toks.otherAt = at;
    toks.tsSigns = ts;
    return Math.min(n, 64);
  }

  // The program keeps what was read of it: its token count, the statements
  // dropped (`drops`), the shapes of another language it shows (`other`),
  // and the memory it holds (`held`, given back by a caller that throws
  // the program away).
  function parseProgram(src, budget) {
    // A parse that fails (out of steps, time or memory) keeps nothing:
    // what it held is given back.
    const m0 = budget.mem;
    let toks;
    try {
      budget.hold(src.length * 2);
      toks = lex(src, budget);
    } catch (e) {
      if (budget.mem > m0) budget.release(budget.mem - m0);
      throw e;
    }
    try {
      const p = new Parser(src, toks, budget);
      const prog = p.program();
      prog.src = src;
      prog.tokens = toks.length;
      prog.drops = p.drops;
      prog.other = otherSigns(toks, budget);
      prog.otherAt = toks.otherAt;
      // Every sign of another language is TypeScript's.
      prog.typescript = prog.other > 0 && toks.tsSigns >= prog.other;
      prog.held = src.length * 2 + toks.length * TREE_BYTES;
      budget.release(toks.held);
      budget.hold((toks.length & 63) * TREE_BYTES);
      return prog;
    } catch (e) {
      if (budget.mem > m0) budget.release(budget.mem - m0);
      throw e;
    }
  }

  // ── Conversions ─────────────────────────────────────────────────────────

  // The budget of the run in progress (`run` sets it): the conversions
  // below are plain functions, and an array turned into text is work.
  let RUN_BUDGET = null;
  // The evaluation running now, while it runs the script (not while it
  // writes it back): an object's conversion to text or a number calls
  // the script's own `toString` / `valueOf` through it (`convert`).
  let RUN_VM = null;
  const convert = (v, hint) => { if (!RUN_VM) fail(); return RUN_VM.toPrim(v, hint); };
  // An array given its own `toString`, `join` or `valueOf`.
  const ownPrim = (v) => !!v.p && (v.p.has('toString') || v.p.has('join') || v.p.has('valueOf') || v.p.has('Symbol.toPrimitive'));
  const joining = new Set();

  // An array as text, `sep` between its items, as `join` writes it: an
  // array inside itself is written as nothing, as the engine does; one
  // nested past 64 levels, or text past the longest string, is unknown.
  function joinArr(v, sep) {
    if (joining.has(v)) return '';
    if (joining.size >= 64) fail();
    const b = RUN_BUDGET;
    joining.add(v);
    try {
      const parts = [];
      let len = 0;
      for (const x of v.a) {
        const s = (x === undefined || x === null) ? '' : toStr(x);
        len += s.length + sep.length;
        if (b && len > b.maxString + sep.length) fail();
        parts.push(s);
      }
      if (b) b.work(len + parts.length);
      return parts.join(sep);
    } finally { joining.delete(v); }
  }

  function toStr(v) {
    if (typeof v === 'string') return v;
    if (typeof v === 'number') return String(v);
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (v === undefined) return 'undefined';
    if (v === null) return 'null';
    // (An object, a function, or an array given its own methods: as the
    // engine converts it, `toString` first.)
    if (isT(v, 'arr')) return ownPrim(v) ? toStr(convert(v, 'string')) : joinArr(v, ',');
    // (A built-in object, `Math`: its own tag, not followed.)
    if (isT(v, 'obj')) { if (MODEL && v.builtin) fail(); return customPrim(v) ? toStr(convert(v, 'string')) : '[object Object]'; }
    if (isT(v, 're')) return '/' + v.src + '/' + v.flags;
    if (isT(v, 'fn') || (isT(v, 'native') && v.bound)) return toStr(convert(v, 'string'));
    fail();
    return '';
  }

  function toNum(v) {
    if (typeof v === 'number') return v;
    if (typeof v === 'boolean') return v ? 1 : 0;
    if (typeof v === 'string') return Number(v);
    if (v === null) return 0;
    if (v === undefined) return NaN;
    if (isT(v, 'arr')) return ownPrim(v) ? toNum(convert(v, 'number')) : Number(toStr(v));
    if (isT(v, 'obj')) return customPrim(v) ? toNum(convert(v, 'number')) : NaN;
    if (isT(v, 'fn')) return customPrim(v) ? toNum(convert(v, 'number')) : NaN;
    fail();
    return NaN;
  }

  function truthy(v) {
    if (isUnk(v)) {
      if (v.iv) return v.iv[0] > 0 || v.iv[1] < 0 ? true : v.iv[0] === 0 && v.iv[1] === 0 ? false : null;
      if (!v.may) return null;
      const t = v.may.map(x => (x === MISSING ? false : !!x));
      return t.every(x => x === t[0]) ? t[0] : null;
    }
    if (typeof v === 'object' && v !== null) return true;
    return !!v;
  }

  const isPrim = (v) => v === null || v === undefined || typeof v !== 'object';
  // A string's method that gives the empty string whatever the string
  // (its arguments known): `substr(i, 0)`, `substring(3, 3)`, `slice(5,
  // 2)` (both places on one side of 0, the end not after the start),
  // `repeat(0)`.
  const emptyCut = (key, a) => {
    if (!a.every(isPrim)) return false;
    const I = (x) => { const v = toNum(x); return v !== v ? 0 : Math.trunc(v); };
    switch (key) {
      case 'substr': return a.length > 1 && a[1] !== undefined && I(a[1]) <= 0;
      case 'substring': return a.length > 1 && a[1] !== undefined && Math.max(0, I(a[0])) === Math.max(0, I(a[1]));
      case 'slice': { if (a.length < 2 || a[1] === undefined) return false; const s = I(a[0]), e = I(a[1]); return (s >= 0) === (e >= 0) && e <= s; }
      case 'repeat': return a.length > 0 && I(a[0]) === 0;
      default: return false;
    }
  };
  // `v ?? …` takes what follows: true, false, or null when not known.
  const nullish = (v) => {
    if (!isUnk(v)) return v === null || v === undefined;
    if (v.iv) return false;
    if (!v.may) return null;
    const t = v.may.map(x => x === null || x === undefined || x === MISSING);
    return t.every(x => x === t[0]) ? t[0] : null;
  };
  const CMP_OPS = new Set(['===', '!==', '==', '!=', '<', '>', '<=', '>=']);
  // What every object inherits from Object.prototype, and what a function
  // has of its own or from Function.prototype.
  const INHERITED = new Set(['constructor', '__proto__', 'toString', 'toLocaleString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable',
    '__defineGetter__', '__defineSetter__', '__lookupGetter__', '__lookupSetter__']);
  const FN_OWN = new Set(['length', 'name', 'prototype', 'call', 'apply', 'bind', 'arguments', 'caller']);
  // The names a JavaScript engine (ES2023, JScript, a browser's Annex B)
  // gives what a string, an array, a number and `Math` inherit: one the
  // model does not have is not known (`unhad`); any other name a value of
  // the script's own is certainly without (`undefined`), unless the
  // script wrote it there (`builtinChanged`).
  const PROTO_NAMES = Object.freeze({
    String: new Set(['at', 'charAt', 'charCodeAt', 'codePointAt', 'concat', 'endsWith', 'includes', 'indexOf', 'isWellFormed', 'lastIndexOf', 'localeCompare',
      'match', 'matchAll', 'normalize', 'padEnd', 'padStart', 'repeat', 'replace', 'replaceAll', 'search', 'slice', 'split', 'startsWith', 'substring', 'substr',
      'toLocaleLowerCase', 'toLocaleUpperCase', 'toLowerCase', 'toUpperCase', 'toWellFormed', 'trim', 'trimEnd', 'trimStart', 'trimLeft', 'trimRight',
      'anchor', 'big', 'blink', 'bold', 'fixed', 'fontcolor', 'fontsize', 'italics', 'link', 'small', 'strike', 'sub', 'sup']),
    Array: new Set(['at', 'concat', 'copyWithin', 'entries', 'every', 'fill', 'filter', 'find', 'findIndex', 'findLast', 'findLastIndex', 'flat', 'flatMap',
      'forEach', 'group', 'groupToMap', 'includes', 'indexOf', 'join', 'keys', 'lastIndexOf', 'map', 'pop', 'push', 'reduce', 'reduceRight', 'reverse', 'shift',
      'slice', 'some', 'sort', 'splice', 'toReversed', 'toSorted', 'toSpliced', 'unshift', 'values', 'with']),
    Number: new Set(['toExponential', 'toFixed', 'toPrecision']),
    Math: new Set(['abs', 'acos', 'acosh', 'asin', 'asinh', 'atan', 'atanh', 'atan2', 'cbrt', 'ceil', 'clz32', 'cos', 'cosh', 'exp', 'expm1', 'f16round', 'floor',
      'fround', 'hypot', 'imul', 'log', 'log1p', 'log10', 'log2', 'max', 'min', 'pow', 'random', 'round', 'sign', 'sin', 'sinh', 'sqrt', 'sumPrecise', 'tan',
      'tanh', 'trunc', 'E', 'LN10', 'LN2', 'LOG10E', 'LOG2E', 'PI', 'SQRT1_2', 'SQRT2']),
  });
  // A name of `kind`'s that the model may not have: not known.
  const hadBy = (kind, key) => INHERITED.has(key) || PROTO_NAMES[kind].has(key) || /^Symbol\./.test(key);

  // Globals a JavaScript engine has, or a host of JScript, that the model
  // does not (`typeof Date`): not known, never 'undefined'.
  const STD_GLOBALS = new Set(['Date', 'Error', 'EvalError', 'RangeError', 'ReferenceError', 'SyntaxError', 'TypeError', 'URIError', 'JSON', 'Symbol',
    'Map', 'Set', 'WeakMap', 'WeakSet', 'Promise', 'Proxy', 'Reflect', 'ArrayBuffer', 'DataView', 'Int8Array', 'Uint8Array', 'Uint8ClampedArray', 'Int16Array',
    'Uint16Array', 'Int32Array', 'Uint32Array', 'Float32Array', 'Float64Array', 'BigInt', 'BigInt64Array', 'BigUint64Array', 'Intl', 'globalThis',
    'decodeURI', 'decodeURIComponent', 'encodeURI', 'encodeURIComponent', 'escape', 'unescape', 'Enumerator', 'VBArray', 'ActiveXObject', 'GetObject',
    'ScriptEngine', 'ScriptEngineMajorVersion', 'ScriptEngineMinorVersion', 'ScriptEngineBuildVersion', 'CollectGarbage', 'Debug', 'WeakRef', 'AggregateError',
    'FinalizationRegistry', 'Atomics', 'SharedArrayBuffer', 'Iterator']);

  // ── The interpreter ─────────────────────────────────────────────────────

  // Regular expressions the script builds: `ScriptEval.regexShape` /
  // `regexCost` (script-eval.js) bound what one call may cost.
  const { regexShape, regexCost, regexTree, regexWays } = ScriptEval;

  // A replacement string's `$` patterns for one match (`$$`, `$&`, `$``,
  // `$'`, `$1`…`$99`), as `String.prototype.replace` reads them; the
  // caller keeps the result under the longest string.
  function expandReplacement(r, m, s, b) {
    let out = '';
    for (let i = 0; i < r.length; i++) {
      const c = r[i];
      if (c !== '$' || i + 1 >= r.length) { out += c; continue; }
      const d = r[i + 1];
      let piece = null;
      if (d === '$') piece = '$';
      else if (d === '&') piece = m[0];
      else if (d === '`') piece = s.slice(0, m.index);
      else if (d === "'") piece = s.slice(m.index + m[0].length);
      else if (d >= '0' && d <= '9') {
        const two = r[i + 2] >= '0' && r[i + 2] <= '9' ? +(d + r[i + 2]) : -1;
        if (two > 0 && two < m.length) { piece = m[two] || ''; i++; } else if (+d > 0 && +d < m.length) piece = m[+d] || '';
      }
      if (piece === null) { out += c; continue; }
      if (out.length + piece.length > b.maxString) fail();
      out += piece;
      i++;
    }
    b.work(out.length);
    return out;
  }

  class Vm {
    constructor(budget) {
      this.b = budget;
      this.callDepth = 0;
      this.layerDepth = 0;
      this.layerStack = [];
      this.rootLayers = [];
      this.codeCache = new Map();
      this.stopped = null;
      this.loopDepth = 0;
      this.specDepth = 0;
      this.frame = { maybeRet: false };
      this.made = [];             // function values the script made, for the visit pass
      this.depth = 0;             // the evaluator's own nesting (MAX_NEST)
      this.serial = 0;            // scopes, arrays and objects are numbered as they are made
      this.writes = null;         // what the loop running now writes (`loop`)
      this.notModeled = new Map(); // calls the model could not follow, by name
      this.loopsCut = 0;
      this.armsSkipped = 0;       // arms past the depth arms run to, not run (`branchUnknown`)
      this.convFns = new Set();   // the script's own toString / valueOf / join functions (`forgetConversions`)
      // (The place a call the engine makes by itself is made from: a
      // conversion, a built-in's callback. Its own, as a call node is
      // written to: a layer made there, its name.)
      this.engineNode = { k: 'id', name: '', s: 0, e: 0 };
      this.builtKeys = 0;         // member names glued from literals (`builtKey`)
      this.thrown = 0;            // places that may have thrown (`mayThrow`)
      this.journal = null;        // the arm running now: what it changed in place (`touch`, `setv`)
      this.retJs = [];            // calls that may have returned already (`mayReturn`)
      this.unfollowed = 0;        // effects not followed (`unfollowedCall`)
      this.excArm = 0;            // an exception's way out, followed (`excPath`)
      this.excSeen = null;
      this.finDepth = 0;          // `finally` blocks running now
      this.platform = null;       // built-ins that may have changed (`loseBuiltins`)
      this.protos = new Map();    // String.prototype … (`protoOf`)
      this.global = this.scope(null, true);
      this.installGlobals();
      // (The constructors as installed: what `''.constructor` is.)
      this.builtins = new Map();
      for (const k of BUILTIN_PROTOS) this.builtins.set(k, this.global.vars.get(k));
    }

    // A scope; its variables' map carries its number (`born`).
    scope(parent, fnScope, vars) {
      const m = vars || new Map();
      m.born = ++this.serial;
      return { vars: m, parent, fnScope };
    }

    // An array or an object, numbered.
    stamp(o) { o.born = ++this.serial; return o; }

    // A call the model could not follow (an unknown function or object, a
    // host call or a built-in method it does not have), counted by name:
    // what to model next is read from these counts over many files.
    miss(node, name) {
      this.mayThrow();
      const m = this.notModeled;
      const k = name || callName(node);
      const n = m.get(k);
      if (n !== undefined) m.set(k, n + 1);
      else if (m.size < NOT_MODELED_MAX) m.set(k, 1);
    }

    // A member name glued from literal pieces (`s["sp" + "lit"]`,
    // `a['l'+'e'+'ngth']`): code that hides its own names, which libraries
    // seldom do. Counted once a node.
    builtKey(p) {
      if (p.builtKey !== undefined) return;
      let x = p;
      while (x.k === 'paren') x = x.x;
      p.builtKey = x.k === 'nary' && x.op === '+' && x.items.length >= 2 && x.items.length <= 64 && x.items.every(y => y.k === 'lit' && typeof y.v === 'string');
      if (p.builtKey) this.builtKeys++;
    }

    // What a run lost, for its candidate: the statements the parser
    // dropped (and why), the calls not followed, the loops cut short.
    counts(prog) {
      const d = prog.drops || { n: 0, toks: 0, jsToks: 0, why: new Map() };
      const top = (m, k) => Array.from(m).sort((a, b) => b[1] - a[1]).slice(0, k);
      return {
        tokens: prog.tokens || 0,
        dropped: d.n,
        droppedTokens: d.toks,
        droppedWhy: top(d.why, 16),
        notModeled: top(this.notModeled, 64),
        loopsCut: this.loopsCut,
        armsSkipped: this.armsSkipped,
        builtKeys: this.builtKeys,
      };
    }

    // ── Memory (see script-eval.js) ──
    // A location (a variable, an array slot, a property) that goes from
    // `old` to `v` holds more by the difference; that growth is counted.
    // A variable's growth is noted on its scope's map (`held`), given back
    // when the scope ends unless a function that outlives it keeps it.

    grow(old, v) {
      const d = sizeOf(v) - sizeOf(old);
      if (d > 0) { this.b.hold(d); return d; }
      return 0;
    }

    put(vars, k, v) {
      if (v && (typeof v === 'string' || typeof v === 'object')) {
        const d = this.grow(vars.get(k), v);
        if (d) vars.held = (vars.held || 0) + d;
        if (typeof v === 'object' && (v.t === 'fn' || v.t === 'native')) this.escape(v, vars);
      }
      if (this.writes) this.wroteVar(vars, k, v);
      if (this.retJs.length) this.retVar(vars, k);
      this.setv(vars, k, v);
    }

    // A variable set in place. Each arm running now (`runArm`) that the
    // scope is older than first notes what it held (or that it had no
    // such variable): the arm puts it back when it ends, whichever scope
    // it is (one on the arm's own chain, or the scope a closure it calls
    // keeps), and hands its own value to the merge.
    setv(vars, k, v) {
      // (A parameter `arguments` aliases: its item too.)
      if (vars.argsArr && !this.aliasing) { const i = vars.argsArr.alias.params.indexOf(k); if (i >= 0 && i < vars.argsArr.alias.n) this.aliasWrite(vars.argsArr, i, v, true); }
      for (let j = this.journal; j && (vars.born || 0) <= j.start; j = j.parent) {
        let m = j.vars.get(vars);
        if (!m) { m = new Map(); j.vars.set(vars, m); } else if (m.has(k)) break;
        m.set(k, vars.has(k) ? vars.get(k) : ABSENT);
        j.n++;
        this.b.tick(1);
        this.slots(1);
      }
      vars.set(k, v);
    }

    // `arguments[i]` and the i-th parameter written as one (`a` the
    // arguments array; `v` undefined with `i` -1: the array changed in
    // bulk, every parameter not known). `param`: the parameter was written
    // (else the item). Past a `delete arguments[i]` the two are apart, or
    // maybe apart: the other one is then not known.
    aliasWrite(a, i, v, param) {
      this.aliasing = true;
      try {
        const al = a.alias;
        if (i < 0) { for (let j = 0; j < al.n; j++) if (!(al.cut && al.cut.get(j) === 'cut')) this.put(al.vars, al.params[j], unk(LOST)); return; }
        const c = al.cut && al.cut.get(i);
        if (c === 'cut') return;
        if (c === 'maybe') {
          if (param) { this.touch(a); a.a[i] = unk(LOST); } else this.put(al.vars, al.params[i], unk(LOST));
          return;
        }
        if (!Object.is(a.a[i], v)) { this.touch(a); a.a[i] = v; }
        if (!Object.is(al.vars.get(al.params[i]), v)) this.put(al.vars, al.params[i], v);
      } finally { this.aliasing = false; }
    }

    // ── What a loop writes ──
    // While a loop runs (`loop`), every variable it sets and every array
    // or object it changes is noted, unless it was made after the loop
    // started (a call's own variables, an array built on this pass): the
    // loop's writes as they happened, through any function it calls. A
    // loop cut short makes each of them unknown. Past WRITES_MAX of them
    // the loop cannot be cut short safely, and running out of steps in it
    // ends the evaluation, as it did before loops were cut.
    wroteVar(vars, k, v) {
      const w = this.writes;
      if (w.over || (vars.born || 0) > w.start) return;
      let names = w.vars.get(vars);
      if (!names) { names = new Set(); w.vars.set(vars, names); }
      if (w.vals) this.heldVal(w.vals.vars, vars, k, vars.has(k) ? vars.get(k) : ABSENT, v);
      if (names.has(k)) return;
      if (++w.n > WRITES_MAX) { w.over = true; return; }
      names.add(k);
    }

    wroteObj(o) {
      const w = this.writes;
      if (!w || w.over || (o.born || 0) > w.start) return;
      // (A `try` block's: a change not by a name, `setProp`'s, is not
      // followed name by name.)
      if (w.vals && !this.keyed) w.vals.bulk.add(o);
      if (w.objs.has(o)) return;
      if (++w.n > WRITES_MAX) { w.over = true; return; }
      w.objs.add(o);
    }

    // A `try` block's writes, value by value (`w.vals`): each place it
    // wrote, every value the place held while the block ran, from the one
    // it had before (ABSENT, or MISSING for a property it did not have):
    // where the block threw, the place held one of them (`catchState`).
    // Past MAY_MAX of them, not known (`lost`).
    heldVal(map, home, k, old, v) {
      let m = map.get(home);
      if (!m) { m = new Map(); map.set(home, m); }
      let r = m.get(k);
      if (!r) { r = { list: [old], lost: false }; m.set(k, r); this.slots(4); }
      if (r.lost || r.list.some(x => (typeof x === 'object' && x !== null ? x === v : Object.is(x, v)) || (isUnk(x) && isUnk(v) && this.same(x, v)))) return;
      if (r.list.length > MAY_MAX) { r.lost = true; return; }
      r.list.push(v);
      this.slots(1);
    }

    // A property of `o` written by `setProp`, `old` what it held: noted
    // for the `try` block running now (`heldVal`); an array that grows,
    // in bulk.
    wroteKey(o, key, old, v) {
      const w = this.writes;
      if (!w || !w.vals || w.over || (o.born || 0) > w.start) return;
      if (isT(o, 'arr')) {
        if (!w.vals.lens.has(o)) w.vals.lens.set(o, o.a.length);
        if (key === 'length' || !/^(?:0|[1-9]\d{0,7})$/.test(key) || +key >= w.vals.lens.get(o)) { w.vals.bulk.add(o); return; }
      } else if (!isT(o, 'obj') && !isT(o, 'fn') && !isT(o, 'native') && !isT(o, 'host')) { w.vals.bulk.add(o); return; }
      this.heldVal(w.vals.objs, o, key, old, v);
    }

    // The state of `o` set to `m` (a merge's, `mergeStates`; null: not
    // known). For a `try` block running now, name by name (`wroteKey`)
    // where `m` keeps its kind and its array's length.
    setState(o, m) {
      const w = this.writes;
      if (m && w && w.vals && !w.over && (o.born || 0) <= w.start && !w.vals.bulk.has(o) && m.t === o.t && (o.t === 'obj' || o.t === 'fn' || (o.t === 'arr' && m.a && m.a.length === o.a.length && !(o.p && o.p.size) && !(m.p && m.p.size)))) {
        this.keyed = true;
        try { this.touch(o); } finally { this.keyed = false; }
        if (o.t === 'arr') { this.b.work(m.a.length); for (let i = 0; i < m.a.length; i++) if (!this.same(m.a[i], o.a[i])) this.wroteKey(o, String(i), o.a[i], m.a[i]); } else {
          this.b.work(m.p.size + o.p.size);
          for (const k of o.p.keys()) if (!m.p.has(k)) w.vals.bulk.add(o);
          for (const [k, v] of m.p) if (!o.p.has(k) || !this.same(v, o.p.get(k))) this.wroteKey(o, k, o.p.has(k) ? o.p.get(k) : MISSING, v);
        }
        this.unsnap(o, m);
        return;
      }
      this.touch(o);
      if (m) this.unsnap(o, m); else this.lose(o);
    }

    // What a `try` block (`w`) may have left where it threw: each variable
    // and property it wrote one of the values it held (`heldVal`); an
    // object it changed otherwise, not known.
    catchState(w) {
      if (!w.vals) { this.forgetWrites(w); return; }
      this.b.work(w.n);
      const pick = (r) => {
        if (!r || r.lost || r.list.includes(ABSENT)) return unk(LOST);
        const l = r.list;
        return l.every(x => x !== MISSING && this.same(x, l[0])) ? l[0] : this.join(l);
      };
      for (const [vars, names] of w.vars) {
        const m = w.vals.vars.get(vars);
        for (const k of names) this.setv(vars, k, pick(m && m.get(k)));
      }
      for (const o of w.objs) {
        const m = w.vals.objs.get(o);
        if (w.vals.bulk.has(o) || !m) { this.lose(o); continue; }
        if (o.t !== 'obj' && o.t !== 'fn' && o.t !== 'arr' && o.t !== 'native' && o.t !== 'host') { this.lose(o); continue; }
        const vals = new Map();
        for (const [k, r] of m) {
          let v = pick(r);
          if (o.t === 'arr' && maybeMissing(v)) { vals.clear(); this.lose(o); break; }
          // (A name it may not have had, no longer said to be missing:
          // which names it has is not known. A built-in's or a
          // prototype's: that name not known, `mergeStates`.)
          if (!maybeMissing(v) && r.list.some(x => x === MISSING || maybeMissing(x))) {
            if (o.t === 'native' || o.t === 'host') v = unk(LOST);
            else { vals.clear(); this.lose(o); break; }
          }
          vals.set(k, v);
        }
        if (o.t === 'unk') continue;
        this.touch(o);
        for (const [k, v] of vals) {
          // (A prototype's name: what values of that kind have.)
          if (o.t === 'host' && o.proto) this.loseBuiltins(k, o.proto);
          if (o.t === 'arr') o.a[+k] = v; else if (maybeMissing(v) && v.may && !v.may.some(x => x !== MISSING)) { o.p.delete(k); keysChanged(o.p); } else { o.p.set(k, v); markMissing(o.p, v); }
        }
      }
    }

    // An array, object, function, host object or regular expression about
    // to change in place: noted for the loop running now (`wroteObj`), and
    // for each arm running now that it was made before (`runArm` puts it
    // back as it was when the arm ends: an arm sees copy-on-write objects
    // as it sees copy-on-write scopes).
    touch(o) {
      if (!o || typeof o !== 'object') return;
      if (o.alias && !this.aliasing && !this.keyedArgs) this.aliasWrite(o, -1);
      if (this.writes) this.wroteObj(o);
      for (const j of this.retJs) {
        if ((o.born || 0) > j.start) continue;
        const r = j.objs.get(o);
        if (!r) j.objs.set(o, { was: this.snap(o), mids: null, g: j.gen, dirty: false });
        else if (r.g < j.gen) {
          // (First changed since a later place the call may have returned
          // at: what it held there is one more state, `mids`, a few at
          // most; past them it is not known, `dirty`.)
          if (!r.dirty) {
            const cur = { t: o.t, node: o.node, a: Array.isArray(o.a) ? o.a : null, p: o.p instanceof Map ? o.p : null, li: o.re ? o.re.lastIndex : 0 };
            if (!this.sameSnap(r.was, cur) && !(r.mids && r.mids.some(m => this.sameSnap(m, cur)))) {
              if (r.mids && r.mids.length >= 4) r.dirty = true; else (r.mids || (r.mids = [])).push(this.snap(o));
            }
          }
          r.g = j.gen;
        }
      }
      for (let j = this.journal; j && (o.born || 0) <= j.start; j = j.parent) {
        if (j.saved.has(o)) break;
        j.saved.set(o, this.snap(o));
      }
    }

    // What an object holds now, copied (`stateOf`), and counted on the
    // budget until the arm that keeps it ends (`charge`).
    stateOf(o) {
      return {
        t: o.t, node: o.node,
        a: Array.isArray(o.a) ? o.a.slice() : null,
        p: o.p instanceof Map ? ((m) => { m.mm = !!o.p.mm; m.ko = !!o.p.ko; return m; })(new Map(o.p)) : null,
        li: o.re ? o.re.lastIndex : 0,
        held: 0,
      };
    }

    // (A state: its record, its array's slots, its map's entries.)
    static stateBytes(o) {
      return OBJECT_BYTES + (Array.isArray(o.a) ? o.a.length * SLOT_BYTES : 0) + (o.p instanceof Map ? 2 * OBJECT_BYTES + o.p.size * 4 * SLOT_BYTES : 0);
    }

    // (A property copied costs about a step; an item, a 64th of one.)
    copyCost(a, p) { this.b.tick(1 + ((a ? a.length : 0) >>> 6) + (p ? p.size >>> 1 : 0)); }

    charge(s) {
      const bytes = Vm.stateBytes(s);
      this.copyCost(s.a, s.p);
      this.b.hold(bytes);
      s.held = bytes;
      return s;
    }

    snap(o) {
      const bytes = Vm.stateBytes(o);
      this.copyCost(Array.isArray(o.a) ? o.a : null, o.p instanceof Map ? o.p : null);
      this.b.hold(bytes);
      const s = this.stateOf(o);
      s.held = bytes;
      return s;
    }

    // Put `s` (a `snap`) back into `o`, in place: whoever holds `o` or
    // its array sees it. (Paid for when `s` was taken.)
    unsnap(o, s) {
      o.t = s.t;
      o.node = s.node;
      if (s.a) { o.a.length = 0; o.a.length = s.a.length; for (let i = 0; i < s.a.length; i++) if (i in s.a) o.a[i] = s.a[i]; }
      if (s.p) { o.p.clear(); keysChanged(o.p); for (const [k, v] of s.p) o.p.set(k, v); o.p.mm = !!s.p.mm; o.p.ko = !!s.p.ko; }
      if (o.re) o.re.lastIndex = s.li;
    }

    // Two states of one object the same?
    sameSnap(x, y) {
      if (x === y) return true;
      if (x.t !== y.t || x.node !== y.node || x.li !== y.li) return false;
      if (x.a) {
        if (x.a.length !== y.a.length) return false;
        this.b.work(x.a.length);
        for (let i = 0; i < x.a.length; i++) if (!this.same(x.a[i], y.a[i]) || (i in x.a) !== (i in y.a)) return false;
      }
      if (x.p) {
        // (The same names in another order: another state, `Object.keys`.
        // One pass, in order.)
        if (x.p.size !== y.p.size || !!x.p.ko !== !!y.p.ko) return false;
        this.b.tick(1 + (x.p.size >>> 1));
        const ye = y.p.entries();
        for (const [k, v] of x.p) { const e = ye.next().value; if (e[0] !== k || !this.same(v, e[1])) return false; }
      }
      return true;
    }

    // An object whose state is not known: whoever holds it sees an
    // unknown value.
    lose(o) {
      // (A built-in or a host object stays itself: what it holds is not
      // known, `anyKey`. `String` lost would no longer be the constructor
      // whose prototype strings have.)
      // (A prototype: the names written to it are each marked as changed,
      // `loseBuiltins`; what they hold is not known.)
      if (o.t === 'host' && o.proto) { this.touch(o); for (const k of Array.from(o.p.keys())) o.p.set(k, unk(LOST)); return; }
      if (o.t === 'native' || o.t === 'host') { this.anyKey(o); return; }
      this.touch(o);
      if (o.t !== 'unk') o.was = o.t;
      o.t = 'unk';
      o.node = LOST;
    }

    // Something may have thrown here that the evaluation does not follow
    // as a throw: a call it could not follow, a runtime error it read as
    // an unknown value, an arm that threw, a loop cut short. A `try`
    // around it runs its `catch` as an arm (`execTry`).
    mayThrow() { this.thrown++; }

    // ── Built-ins the script may have changed ──
    // The model's built-ins (String and Array methods, `toString`, the
    // functions on the global object) are the engine's until the script
    // writes a prototype (`String.prototype.split = …`: that name, for
    // strings; `Object.prototype`'s, for every value), or code that could
    // have written anything was not run (`havoc`: all of them). From then
    // on such a name gives what the script wrote there (`protoValue`), or
    // something unknown.
    loseBuiltins(key, proto) {
      const p = this.platform || (this.platform = { all: false, keys: new Map(), n: 0 });
      if (key === undefined || p.n >= 4096) { p.all = true; return; }
      let set = p.keys.get(proto);
      if (!set) { set = new Set(); p.keys.set(proto, set); }
      if (!set.has(key)) { set.add(key); p.n++; }
    }

    // Has a name of what values of `kind` inherit (String, Array, Object,
    // Function, Number, Boolean, RegExp) been written, or may it have been?
    builtinChanged(key, kind) {
      const p = this.platform;
      if (!p) return false;
      if (p.all) return true;
      const a = p.keys.get(kind), o = p.keys.get('Object');
      return (!!a && a.has(key)) || (!!o && o.has(key));
    }

    // Names written on what values of `kind` inherit, if any.
    protoNamed(kind) {
      const p = this.platform;
      if (!p) return false;
      if (p.all) return true;
      const a = p.keys.get(kind), o = p.keys.get('Object');
      return (!!a && a.size > 0) || (!!o && o.size > 0);
    }

    // What the script wrote under `key` on what values of `kind` inherit
    // (a method of its own on String.prototype), or unknown.
    protoValue(key, kind, node) {
      if (this.platform && this.platform.all) return unk(node);
      for (const k of [kind, 'Object']) {
        const pr = this.protos.get(k);
        // (One an arm may not have written: not known.)
        if (pr && pr.p.has(key)) { const v = pr.p.get(key); return maybeMissing(v) ? unk(node) : v; }
        if (k === 'Object') break;
      }
      return unk(node);
    }

    // A function's own `prototype` object, made when first read: the same
    // one each time, however arms run (it is not a change of the
    // function's), and as old as the function (an arm that made the
    // function made it).
    fnProto(f) {
      if (f.p.has('prototype')) return f.p.get('prototype');
      if (!f.protoObj) { this.slots(8); f.protoObj = { t: 'obj', p: new Map(), ctorOf: f, born: f.born || 0 }; }
      return f.protoObj;
    }

    // `String.prototype` and the others: an object of the host's kind
    // whose writes are noted as built-ins changed (`setProp`).
    protoOf(name) {
      let o = this.protos.get(name);
      // (Made when first read, but there from the start: an arm that
      // writes it puts it back, `touch`.)
      if (!o) { o = { t: 'host', name: 'prototype:' + name, p: new Map(), proto: name, born: 0 }; this.protos.set(name, o); }
      return o;
    }

    // A call the evaluation does not follow (a function not known, code
    // it cannot read, a host's method handed the script's own objects):
    // what it may have written is not followed either. A loop cut short
    // whose run saw one ends the evaluation (`loop`). A built-in handed
    // to it may come back changed.
    unfollowedCall(args) {
      this.unfollowed++;
      if (!args) return;
      for (const x of args) {
        if (!x || typeof x !== 'object') continue;
        if (x.t === 'host' && x.proto) this.loseBuiltins();
        else if (x.t === 'native' && x.p && x.p.size) { this.touch(x); for (const k of Array.from(x.p.keys())) x.p.set(k, unk(LOST)); }
      }
    }

    // The function running now may have returned here (a `return` taken in
    // an arm, in a loop cut short, in a `try` block that may have thrown):
    // its value is unknown, and what it writes from here on outside its
    // own scope may not have been written. Those writes are noted as they
    // happen (`retVar`, `touch`: what each held before) and, when the
    // call ends, each that changed is unknown (`endReturns`).
    //
    // Every variable and object there is at that place is followed, those
    // the call made before it too (a closure it handed out sees them).
    // Each place it may have returned at (`gen`) is one more value: one
    // changed after a later place than the one it was first noted at
    // (`dirty`), and changed between them, is not known when the call
    // ends; one changed after the first place only is one of the two it
    // held (`join`).
    //
    // The value it returned there (`v`, when known to the caller) is one
    // the call may give (`rets`, joined when it ends); a place whose value
    // is not known loses them.
    mayReturn(v) {
      const f = this.frame;
      f.maybeRet = true;
      f.exits = (f.exits || 0) + 1;
      if (arguments.length && !f.retsLost) { (f.rets || (f.rets = [])).push(v); if (f.rets.length > 2 * MAY_MAX) f.retsLost = true; } else f.retsLost = true;
      if (!f.born) return;
      if (f.rj) { f.rj.gen++; f.rj.start = this.serial; return; }
      f.rj = { start: this.serial, vars: new Map(), objs: new Map(), n: 0, gen: 1 };
      this.retJs.push(f.rj);
    }

    retVar(vars, k) {
      for (const j of this.retJs) {
        if ((vars.born || 0) > j.start) continue;
        let m = j.vars.get(vars);
        if (!m) { m = new Map(); j.vars.set(vars, m); }
        const r = m.get(k);
        if (r) {
          if (r.g < j.gen) {
            if (!r.dirty) {
              const cur = vars.has(k) ? vars.get(k) : ABSENT;
              if (cur === ABSENT || r.old === ABSENT) { if (cur !== r.old) r.dirty = true; } else if (!this.same(r.old, cur) && !r.mids.some(x => this.same(x, cur))) {
                if (r.mids.length >= MAY_MAX) r.dirty = true; else r.mids.push(cur);
              }
            }
            r.g = j.gen;
          }
          continue;
        }
        m.set(k, { old: vars.has(k) ? vars.get(k) : ABSENT, mids: [], g: j.gen, dirty: false });
        this.b.tick(1);
        this.slots(2);
      }
    }

    endReturns(f, ok) {
      const j = f.rj;
      f.rj = null;
      const i = this.retJs.lastIndexOf(j);
      if (i >= 0) this.retJs.splice(i, 1);
      const free = (r) => { this.b.release(r.was.held); if (r.mids) for (const x of r.mids) this.b.release(x.held); };
      if (!ok) { for (const r of j.objs.values()) free(r); return; }
      for (const [vars, m] of j.vars) {
        for (const [k, r] of m) {
          const now = vars.has(k) ? vars.get(k) : ABSENT;
          if (!r.dirty && !r.mids.length && (r.old === ABSENT ? now === ABSENT : now !== ABSENT && this.same(r.old, now))) continue;
          this.put(vars, k, r.dirty || r.old === ABSENT || now === ABSENT ? unk(LOST) : this.join([r.old].concat(r.mids, [now])));
        }
      }
      for (const [o, r] of j.objs) {
        if (r.dirty) { this.lose(o); free(r); continue; }
        const now = this.stateOf(o);
        const merged = this.mergeStates([r.was].concat(r.mids || [], [now]));
        if (!merged || !this.sameSnap(merged, now)) this.setState(o, merged);
        free(r);
      }
    }

    // A loop's writes handed on to the loop around it.
    mergeWrites(w, into) {
      if (into.over) return;
      if (w.over) { into.over = true; return; }
      this.b.work(w.n);
      // (Into a `try` block's: a loop's writes are not followed value by
      // value, `catchState`; a `try` block's are, as they happened.)
      if (into.vals && w.vals) {
        for (const [vars, m] of w.vals.vars) if ((vars.born || 0) <= into.start) for (const [k, r] of m) for (const x of r.lost ? [ABSENT] : r.list) this.heldVal(into.vals.vars, vars, k, x, x);
        for (const [o, m] of w.vals.objs) if ((o.born || 0) <= into.start) for (const [k, r] of m) { if (r.lost) into.vals.bulk.add(o); else for (const x of r.list) this.heldVal(into.vals.objs, o, k, x, x); }
        for (const o of w.vals.bulk) if ((o.born || 0) <= into.start) into.vals.bulk.add(o);
        for (const [o, n] of w.vals.lens) if (!into.vals.lens.has(o)) into.vals.lens.set(o, n);
      }
      if (into.vals && !w.vals) {
        for (const [vars, names] of w.vars) {
          if ((vars.born || 0) > into.start) continue;
          for (const k of names) this.heldVal(into.vals.vars, vars, k, ABSENT, ABSENT);
        }
        for (const o of w.objs) if ((o.born || 0) <= into.start) into.vals.bulk.add(o);
      }
      for (const [vars, names] of w.vars) {
        if ((vars.born || 0) > into.start) continue;
        for (const k of names) {
          let set = into.vars.get(vars);
          if (!set) { set = new Set(); into.vars.set(vars, set); }
          if (set.has(k)) continue;
          if (++into.n > WRITES_MAX) { into.over = true; return; }
          set.add(k);
        }
      }
      for (const o of w.objs) {
        if ((o.born || 0) > into.start || into.objs.has(o)) continue;
        if (++into.n > WRITES_MAX) { into.over = true; return; }
        into.objs.add(o);
      }
    }

    // What a loop cut short wrote, unknown now: its variables, and its
    // arrays and objects themselves (whoever holds them sees an unknown
    // value).
    forgetWrites(w) {
      this.b.work(w.n);
      for (const [vars, names] of w.vars) for (const k of names) this.setv(vars, k, unk(LOST));
      for (const o of w.objs) this.lose(o);
    }

    // Run a loop (`run`) on the steps left but a reserve (LOOP_RESERVE, or
    // a quarter of what is left if less). A loop that needs more is cut
    // short: what it wrote is unknown, its body runs once more as an arm
    // on those unknown values (code a busy loop stands in front of), and
    // the script goes on after it. A loop waiting for something the model
    // does not have (a download's status, a call it does not know) would
    // otherwise spend the file's budget.
    //
    // How a loop cut short ended is not known either: it may have thrown
    // (a `catch` around it runs as an arm), returned (its function's value
    // is unknown), or left a loop around it by a label (`break outer`:
    // what follows runs as an arm, `{ unknown: true }`).
    loop(st, scope, run) {
      const b = this.b;
      const left = b.maxSteps - b.steps;
      const outer = this.writes;
      if (left < LOOP_MIN_STEPS) return run();
      const w = { vars: new Map(), objs: new Set(), n: 0, over: false, start: this.serial };
      const d0 = this.depth, ld0 = this.loopDepth, sd0 = this.specDepth, j0 = this.journal, u0 = this.unfollowed;
      let r = null, cut = false;
      this.writes = w;
      try {
        cut = b.capped(left - Math.min(LOOP_RESERVE, Math.floor(left / 4)), () => { r = run(); });
      } finally {
        this.writes = outer;
        if (outer) this.mergeWrites(w, outer);
      }
      if (!cut) return r;
      this.depth = d0;
      this.loopDepth = ld0;
      this.specDepth = sd0;
      this.journal = j0;
      // Writes too many to follow, or some it could not follow (a call
      // not followed, a write through a value not known, a statement not
      // read): the evaluation ends here, as it would have without the cut.
      const spent = () => b.stop('steps', 'step budget of ' + b.maxSteps.toLocaleString() + ' spent');
      if (w.over || this.unfollowed !== u0) spent();
      this.loopsCut++;
      this.forgetWrites(w);
      this.mayThrow();
      // Its function's value is unknown; one it may have returned from
      // leaves what it writes after the loop unknown (`mayReturn`).
      this.frame.maybeRet = true;
      this.frame.retsLost = true;
      const k = leavesEarly(st);
      if (k & K_RET) this.mayReturn();
      const u = this.loopUnknown(st, scope, true);
      // (Its passes as arms: the same.)
      if (this.unfollowed !== u0) spent();
      return u || ((k & K_OTHER) ? { unknown: true, kinds: K_OTHER } : null);
    }

    slots(n) { if (n > 0) this.b.hold(n * SLOT_BYTES); }

    // A new array of `a`: its slots and what they hold.
    newArr(a) {
      this.b.work(a.length);
      this.slots(a.length + 8);
      let n = 0;
      for (const x of a) {
        if (x && typeof x === 'object') { n += sizeOf(x); if (x.t === 'fn' || x.t === 'native') this.escape(x, null); } else if (typeof x === 'string') n += x.length * 2;
      }
      if (n) this.b.hold(n);
      return this.stamp({ t: 'arr', a });
    }

    // A value written into a container (an array slot, a property).
    store(old, v) {
      this.grow(old, v);
      if (v && typeof v === 'object' && (v.t === 'fn' || v.t === 'native')) this.escape(v, null);
    }

    // A function stored outside the scope that made it keeps that scope
    // (and the scopes around it) alive: they are no longer given back,
    // and one that was is counted again.
    escape(f, home) {
      // A method or a bound function: what it wraps (once; a chain of
      // `bind`s is walked, not recursed).
      while (f && f.t === 'native') {
        if (f.escaped) return;
        f.escaped = true;
        f = f.of;
      }
      if (!f || f.t !== 'fn') return;
      if (home && f.scope && home === f.scope.vars) return;
      for (let s = f.scope; s && !s.captured; s = s.parent) {
        s.captured = true;
        this.b.hold(OBJECT_BYTES + (s.refunded || 0));
        s.refunded = 0;
      }
    }

    endScope(scope) {
      const h = scope.vars.held;
      if (!h || scope.captured) return;
      this.b.release(h);
      scope.vars.held = 0;
      scope.refunded = (scope.refunded || 0) + h;
    }

    // A value an expression holds while it evaluates the next part (the
    // left side of `+` while the right side runs a function): counted
    // while it is held.
    tmp(v) {
      if (typeof v === 'string' ? v.length < 1024 : !(v && typeof v === 'object' && v.t === 'part')) return 0;
      const n = sizeOf(v);
      if (n < 2048) return 0;
      this.b.hold(n);
      return n;
    }
    untmp(n) { if (n) this.b.release(n); }

    // Evaluate `node` while `h` bytes (a value taken with `tmp`) are held.
    evHolding(h, node, scope) {
      try { return this.ev(node, scope); } finally { this.untmp(h); }
    }

    // What the evaluation remembers of a node for the rewrite.
    keepVal(v) {
      const n = sizeOf(v);
      if (n) this.b.hold(n);
      if (v && typeof v === 'object' && (v.t === 'fn' || v.t === 'native')) this.escape(v, null);
    }

    // An expression evaluated again: is its value the same? Long strings
    // of the same length are compared as work. Numbers as `Object.is`:
    // 0 and -0 differ (`1 / x` tells them apart), NaN is NaN.
    same(a, v) {
      if (typeof a === 'string' && typeof v === 'string') {
        if (a.length !== v.length) return false;
        if (a.length > 256) this.b.work(a.length);
        return a === v;
      }
      // (`Object.is`, written out: this runs on every write an arm follows.)
      if (a === v) return a !== 0 || 1 / a === 1 / v;
      if (a !== a && v !== v) return true;
      return isUnk(a) && isUnk(v) && !!a.miss === !!v.miss && sameMay(a.may, v.may) && sameIv(a.iv, v.iv);
    }

    // Values arms left (`vals`, not all the same): one of them each time,
    // when each is known (or is itself one of a few, `may`); else not
    // known. Loop passes (`loose`) keep only a property one of them may
    // not have made, or its one value: values that grow pass by pass
    // would not settle.
    join(vals, loose) {
      const out = [];
      let chars = 0;
      // (Past what can be listed: not known, and, when one of them may be
      // a property that is missing, said so, `miss`.)
      const none = () => (vals.some(v => v === MISSING || maybeMissing(v)) ? { t: 'unk', node: LOST, miss: true } : unk(LOST));
      for (const v of vals) {
        const m = mayVals(v);
        if (!m) return none();
        for (const x of m) {
          if (out.some(y => Object.is(x, y))) continue;
          if (typeof x === 'string') { chars += x.length; if (chars > MAY_CHARS) return none(); }
          out.push(x);
          if (out.length > MAY_MAX) return none();
        }
      }
      if (loose && out.filter(x => x !== MISSING).length > 1) return none();
      this.b.tick(out.length);
      if (out.length === 1 && out[0] !== MISSING) return out[0];
      return { t: 'unk', node: LOST, may: out };
    }

    // ── Scopes ──

    lookup(name, scope) {
      for (let s = scope; s; s = s.parent) {
        if (s.vars.has(name)) return s;
      }
      return null;
    }

    getVar(name, scope, node) {
      const s = this.lookup(name, scope);
      if (s) return s.vars.get(name);
      if (name === 'undefined') return undefined;
      if (name === 'NaN') return NaN;
      if (name === 'Infinity') return Infinity;
      return unk(node);
    }

    setVar(name, v, scope) {
      const s = this.lookup(name, scope);
      this.put((s || this.global).vars, name, v);
    }

    declare(name, v, scope) {
      let s = scope;
      while (!s.fnScope && s.parent) s = s.parent;
      if (!s.vars.has(name) || v !== undefined) this.put(s.vars, name, v);
    }

    // What a body declares at its top (function declarations, `var`
    // names), read once per body and kept on it: a function called a
    // million times does not walk its statements a million times.
    hoistList(stmts) {
      if (stmts.hoisted) return stmts.hoisted;
      const fns = [], vars = [];
      for (const st of stmts) {
        if (!st) continue;
        if (st.k === 'fdecl') fns.push(st);
        else if (st.k === 'var' && st.kind === 'var') for (const d of st.decls) vars.push(d.name);
      }
      this.b.work(stmts.length);
      stmts.hoisted = { fns, vars };
      return stmts.hoisted;
    }

    hoist(stmts, scope) {
      const h = this.hoistList(stmts);
      this.b.tick(1 + h.fns.length + h.vars.length);
      const fs = this.lookupFn(scope);
      for (const name of h.vars) if (!fs.vars.has(name)) { if (this.writes) this.wroteVar(fs.vars, name, undefined); if (this.retJs.length) this.retVar(fs.vars, name); this.setv(fs.vars, name, undefined); }
      for (const st of h.fns) this.put(scope.vars, st.name, this.makeFn(st.fn, scope));
    }

    lookupFn(scope) { let s = scope; while (!s.fnScope && s.parent) s = s.parent; return s; }

    makeFn(node, scope) {
      const f = { t: 'fn', params: node.params, body: node.body, scope, name: node.name, p: new Map(), node, arrow: node.arrow, calls: 0, born: ++this.serial };
      if (this.made.length < 512 && !node.madeOnce) { node.madeOnce = true; this.made.push(f); }
      return f;
    }

    // ── Statements ──

    runProgram(prog, scope) {
      this.hoist(prog.body, scope);
      this.execList(prog.body, scope);
    }

    execList(list, scope, from) {
      for (let i = from || 0; i < list.length; i++) {
        const r = this.exec(list[i], scope);
        if (r) {
          // A branch on an unknown value may have left this list (a
          // `break`, a `continue`): what follows may run or not. It runs as
          // an arm, so what it builds is still read and what it assigns is
          // unknown after it (a loop that polls a download's status sets
          // its exit flag there).
          if (r.unknown && i + 1 < list.length) {
            const r2 = this.restArm(list, i + 1, scope);
            if (r2) return { unknown: true, kinds: r.kinds | r2.kinds };
          }
          return r;
        }
      }
      return null;
    }

    // The rest of a list from `from`, as an arm: a statement of its own
    // (`rest`), made once per place and kept on the list.
    restArm(list, from, scope) {
      const rests = list.rests || (list.rests = new Map());
      let st = rests.get(from);
      if (!st) {
        this.b.hold(OBJECT_BYTES);
        st = { k: 'rest', list, from };
        rests.set(from, st);
      }
      return this.branchUnknown([st], true, scope);
    }

    // (The nesting count is not unwound by `finally` on the hot paths:
    // whoever catches an exception and goes on puts it back to what it was
    // on entry, `ev` first among them.)
    // A statement. Those that hold other statements count towards
    // MAX_NEST (an expression's count is `ev`'s).
    exec(st, scope) {
      this.b.tick(1);
      switch (st.k) {
        case 'expr': this.ev(st.x, scope); return null;
        case 'var':
          for (const d of st.decls) {
            const v = d.init ? this.ev(d.init, scope) : undefined;
            if (st.kind === 'var') { if (d.init) this.setVarDecl(d.name, v, scope); else this.declare(d.name, undefined, scope); }
            else this.put(scope.vars, d.name, v);
          }
          return null;
        case 'fdecl': return null;
        case 'return': return { ret: st.x ? this.ev(st.x, scope) : undefined };
        case 'break': return st.label ? { brk: true, label: st.label } : BRK;
        case 'continue': return st.label ? { cont: true, label: st.label } : CONT;
        default: {
          if (this.depth >= MAX_NEST) fail();
          this.depth++;
          const r = this.exec0(st, scope);
          this.depth--;
          return r;
        }
      }
    }

    // (A scope is given back when its block ends normally; one an
    // exception leaves stays counted, which only over-counts.)
    exec0(st, scope) {
      switch (st.k) {
        case 'block': {
          const inner = this.scope(scope, false);
          this.hoistBlock(st.body, inner);
          const r = this.execList(st.body, inner);
          this.endScope(inner);
          return r;
        }
        case 'if': {
          const c = truthy(this.ev(st.cond, scope));
          if (c === true) return this.exec(st.then, scope);
          if (c === false) return st.alt ? this.exec(st.alt, scope) : null;
          return this.branchUnknown([st.then].concat(st.alt ? [st.alt] : []), !st.alt, scope, false, this.narrowing(st.cond, scope));
        }
        case 'for': return this.execFor(st, scope);
        case 'while': return this.loop(st, scope, () => this.execWhile(st, scope, false));
        case 'dowhile': return this.loop(st, scope, () => this.execWhile(st, scope, true));
        case 'forin': case 'forof': return this.execForIn(st, scope);
        case 'throw': throw new Thrown(this.ev(st.x, scope));
        case 'try': return this.execTry(st, scope);
        case 'switch': return this.execSwitch(st, scope);
        case 'rest': return this.execList(st.list, scope, st.from);
        case 'label': {
          const r = this.exec(st.body, scope);
          return r && r.brk && r.label === st.name ? null : r;
        }
        case 'cases': return this.execCases(st.sw, st.from, scope);
        case 'pass': return this.execPass(st.st, st.tail, scope);
        case 'catch': return this.execCatchArm(st, scope);
        case 'xarm': this.armVal = this.ev(st.x, scope); return null;
        case 'xcall': this.call(st.f, st.o, st.args, st.node); return null;
        case 'dropped': this.unfollowed++; return null;
        case 'with': {
          // (A name in it may be the object's or a variable: not followed.
          // What it assigns, and the object, are not known after it; one
          // that may do more, anything it can reach.)
          const o = this.ev(st.obj, scope);
          this.mayThrow();
          if (o && typeof o === 'object' && !isUnk(o)) this.anyKey(o);
          this.forget(st.body, scope);
          if (!plainArm(st.body, this.b)) this.havoc(scope, false);
          return armExits(st.body, false) ? { unknown: true, kinds: K_ALL } : null;
        }
        default: return null;
      }
    }

    setVarDecl(name, v, scope) {
      const s = this.lookup(name, scope);
      this.put((s || this.lookupFn(scope)).vars, name, v);
    }

    hoistBlock(stmts, scope) {
      const h = this.hoistList(stmts);
      if (!h.fns.length) return;
      this.b.tick(h.fns.length);
      for (const st of h.fns) this.put(scope.vars, st.name, this.makeFn(st.fn, scope));
    }

    loopBody(st, scope) {
      this.loopDepth++;
      const fr = this.frame, exits = fr.exits || 0;
      let r;
      try { r = this.exec(st.body, scope); } finally { this.loopDepth--; }
      // A loop whose condition never changes (`for (;;)`, `while (!![])`)
      // ends only by a `return` or a `throw`: one taken in an arm (on an
      // unknown condition) may have ended it, and with the condition
      // unknown nothing else would. It ends as a loop on an unknown.
      if ((fr.exits || 0) !== exits && fixedCond(st) && !(r && ('ret' in r || r.brk))) return this.loopUnknown(st, scope, true) || 'break';
      if (!r) return null;
      if (r.unknown) {
        // Only this loop's own `continue` may have been taken (what
        // follows it ran as an arm): the loop goes on. Its own `break`:
        // it may have ended, or go on with what is not known. Another
        // way out: what follows the loop is an arm too.
        if (!(r.kinds & ~K_CONT)) return null;
        const u = this.loopUnknown(st, scope, true);
        return (r.kinds & K_LEAVE) ? { unknown: true, kinds: r.kinds & K_LEAVE } : u || 'break';
      }
      // A `break` / `continue` with a label ends this loop or its pass
      // when the label is this loop's, else the statement it names.
      if (r.brk) return !r.label || (st.labels && st.labels.includes(r.label)) ? 'break' : r;
      if (r.cont) return !r.label || (st.labels && st.labels.includes(r.label)) ? null : r;
      return r;
    }

    execFor(st, scope) {
      const inner = this.scope(scope, false);
      const r = this.loop(st, inner, () => this.execFor0(st, inner));
      this.endScope(inner);
      return r;
    }

    execFor0(st, inner) {
      if (st.init) this.exec(st.init.k === 'var' ? st.init : { k: 'expr', x: st.init.x }, inner);
      for (;;) {
        this.b.tick(1);
        if (st.test) {
          const c = truthy(this.ev(st.test, inner));
          if (c === null) return this.loopUnknown(st, inner);
          if (!c) break;
        }
        const r = this.loopBody(st, inner);
        if (r === 'break') break;
        if (r) return r;
        if (st.update) { this.loopDepth++; try { this.ev(st.update, inner); } finally { this.loopDepth--; } }
      }
      return null;
    }

    execWhile(st, scope, post) {
      for (let first = true; ; first = false) {
        this.b.tick(1);
        if (!(post && first)) {
          const c = truthy(this.ev(st.cond, scope));
          if (c === null) return this.loopUnknown(st, scope);
          if (!c) break;
        }
        const r = this.loopBody(st, scope);
        if (r === 'break') break;
        if (r) return r;
      }
      return null;
    }

    execForIn(st, scope) {
      const o = this.ev(st.obj, scope);
      let keys = null;
      // The keys or items, as the loop starts: a copy, counted while the
      // loop runs (its items are already counted where they are).
      const n = isT(o, 'arr') ? o.a.length : typeof o === 'string' ? o.length : isT(o, 'obj') ? o.p.size : 0;
      this.b.work(n);
      const held = n * SLOT_BYTES;
      this.b.hold(held);
      try {
        if (st.k === 'forof') {
          if (isT(o, 'arr')) keys = o.a.slice();
          else if (typeof o === 'string') keys = Array.from(o);
        } else if (isT(o, 'arr')) {
          // (Holes are not listed; an array's other names follow its items.)
          keys = [];
          for (let i = 0; i < o.a.length; i++) if (i in o.a) keys.push(String(i));
          if (o.p) for (const k of ownKeys(o.p)) keys.push(k);
        }
        else if (isT(o, 'obj') && !inheritsNames(o) && !hasMissing(o)) keys = ownKeys(o.p);
        else if (typeof o === 'string') keys = Array.from(o).map((_, i) => String(i));
        // (A prototype given a name lists it too; an iterator may have
        // been replaced.)
        if (this.platform && (this.platform.all || (st.k === 'forin' && this.protoNamed(protoKind(o))))) keys = null;
        if (!keys) return this.loopUnknown(st, scope);
        const inner = this.scope(scope, false);
        try {
          return this.loop(st, inner, () => {
            for (const k of keys) {
              this.b.tick(1);
              // (A name the body removed before it came to it is passed
              // over, as the engine does; the object no longer known, or
              // the name maybe there: the passes left run as arms.)
              if (st.k === 'forin' && typeof o === 'object') {
                if (isUnk(o) || maybeMissing(isT(o, 'arr') && isIndex(k) ? undefined : o.p && o.p.get(k))) return this.loopUnknown(st, inner) || null;
                if (isT(o, 'arr') && isIndex(k) ? !(+k in o.a) : !(o.p && o.p.has(k))) continue;
              }
              if (st.decl === 'var' || !st.decl) this.setVarDecl(st.name, k, scope); else this.put(inner.vars, st.name, k);
              const r = this.loopBody(st, inner);
              if (r === 'break') break;
              if (r) return r;
            }
            return null;
          });
        } finally { this.endScope(inner); }
      } finally { this.b.release(held); }
    }

    // A `try`. A `throw` the evaluation follows runs the `catch`. A place
    // in the block that may have thrown without the evaluation following
    // it (`mayThrow`) runs the `catch` as an arm, its parameter unknown,
    // on what the block may have left when it threw: what it wrote (seen
    // as a loop's writes are, `loop`) is unknown there. The same for a
    // `finally` with no `catch`. A `try` without a `catch` throws again
    // after its `finally`.
    execTry(st, scope) {
      let r = null;
      const d0 = this.depth;
      const t0 = this.thrown;
      let rethrow = null, caught = null, seen = null;
      const outer = this.writes;
      const w = { vars: new Map(), objs: new Set(), n: 0, over: false, start: this.serial, vals: { vars: new Map(), objs: new Map(), bulk: new Set(), lens: new Map() } };
      this.writes = w;
      try {
        r = this.exec(st.block, scope);
      } catch (e) {
        this.depth = d0;
        if (e instanceof BudgetError || isStackError(e)) throw e;
        if (!(e instanceof Thrown || e === FAIL)) throw e;
        caught = e;
      } finally {
        this.writes = outer;
        if (outer) this.mergeWrites(w, outer);
      }
      const may = this.thrown !== t0;
      if (caught) {
        // Thrown here, or earlier where the evaluation did not follow it.
        if (may) { if (w.over) this.havoc(scope, false); else this.catchState(w); }
        if (st.handler) {
          const v = may ? unk(LOST) : caught instanceof Thrown ? caught.value : this.stamp({ t: 'obj', p: new Map([['message', 'error']]) });
          this.thrown = t0;
          r = this.execCatch(st, v, scope);
        } else rethrow = caught;
      } else if (may && st.handler) {
        this.thrown = t0;
        const c = this.branchUnknown([{ k: 'catch', st, w, fin: false }], true, scope);
        // The block's own way out may not have been taken: after a
        // `return` the function goes on (`mayReturn`); after a `break`,
        // what follows is an arm.
        if (r && 'ret' in r) { this.mayReturn(r.ret); r = null; }
        const k = (r ? kindOf(r) : 0) | (c ? c.kinds : 0);
        r = k ? { unknown: true, kinds: k } : null;
      } else if (may && st.fin) {
        // The `finally` runs on what the block left, or on what it may
        // have left when it threw; then the exception goes on, and what
        // follows the `try` does not run. Only a `catch` or a `finally`
        // around it sees what it wrote on that way out (through
        // `this.writes`): it runs as an arm thrown away (`excPath`), once
        // for a `finally` and every `finally` nested in it. One that may
        // leave by itself (a `return`, a `break`) ends the exception:
        // what follows sees it, as an arm (and the `finally`s nested in
        // it run once each, on what their blocks may have left).
        const exits = armExits(st.fin, false);
        if (this.excArm || (exits && this.finDepth)) {
          // (On such an arm already, or in a `finally` that is: the
          // block's writes are unknown, and the `finally` runs once, below.)
          if (w.over) this.havoc(scope, false); else this.catchState(w);
        } else if (exits) {
          this.excArm++;
          try { this.branchUnknown([{ k: 'catch', st, w, fin: true }], true, scope); } finally { this.excArm--; }
        } else if (this.writes && this.writes !== this.excSeen) { this.excPath(st, w, scope); seen = this.writes; }
      }
      if (st.fin) {
        // (A `finally` whose way out was followed: the `finally`s nested
        // in it were followed with it, for the same `catch` around.)
        const s0 = this.excSeen;
        if (seen) this.excSeen = seen;
        let f;
        this.finDepth++;
        try { f = this.exec(st.fin, scope); } finally { this.excSeen = s0; this.finDepth--; }
        if (f) return f;
      }
      if (rethrow) throw rethrow;
      return r;
    }

    // The `finally` of `st` on an exception's way out, as an arm whose
    // values are thrown away: where it writes is noted for the `catch`
    // around it (`this.writes`), and nested `finally`s run once in it.
    excPath(st, w, scope) {
      this.excArm++;
      try {
        const v = this.runArm({ k: 'catch', st, w, fin: true }, scope, () => {});
        this.b.release(v.n * SLOT_BYTES);
        for (const x of v.objs.values()) this.b.release(x.held);
      } finally { this.excArm--; }
    }

    // An arm of `execTry`: its `catch` (or its `finally`) where the block
    // may have thrown; what the block wrote (`w`) is unknown in the arm.
    execCatchArm(arm, scope) {
      const w = arm.w;
      // (Writes too many to follow: anything it can reach.)
      if (w.over) { this.havoc(scope, false); return arm.fin ? this.exec(arm.st.fin, scope) : this.execCatch(arm.st, unk(LOST), scope); }
      this.catchState(w);
      return arm.fin ? this.exec(arm.st.fin, scope) : this.execCatch(arm.st, unk(LOST), scope);
    }

    // The `catch` of `st`, its parameter `v`.
    execCatch(st, v, scope) {
      const inner = this.scope(scope, false);
      try {
        if (st.param) this.put(inner.vars, st.param, v);
        return this.exec(st.handler, inner);
      } finally { this.endScope(inner); }
    }

    // A `switch`. On a value not known, each case runs as an arm from its
    // label on, falling through to the next as the engine does, to the
    // first `break` (`brkEnds`); with no `default` none may run.
    execSwitch(st, scope) {
      const d = this.ev(st.disc, scope);
      const unknown = () => {
        if (!st.arms) st.arms = st.cases.map((c, i) => ({ k: 'cases', sw: st, from: i }));
        return this.branchUnknown(st.arms, !st.cases.some(c => !c.test), scope, true);
      };
      if (isUnk(d)) return unknown();
      let hit = -1;
      for (let i = 0; i < st.cases.length; i++) {
        const c = st.cases[i];
        if (!c.test) continue;
        const v = this.ev(c.test, scope);
        if (isUnk(v)) return unknown();
        if (v === d) { hit = i; break; }
      }
      if (hit < 0) hit = st.cases.findIndex(c => !c.test);
      if (hit < 0) return null;
      const r = this.execCases(st, hit, scope);
      return r && r.brk && !r.label ? null : r;
    }

    // The cases of `sw` from `from` on, in one block. (Its function
    // declarations, in any case, are made as the block starts.)
    execCases(sw, from, scope) {
      const inner = this.scope(scope, false);
      for (const c of sw.cases) this.hoistBlock(c.body, inner);
      try {
        for (let i = from; i < sw.cases.length; i++) {
          const r = this.execList(sw.cases[i].body, inner);
          if (r) return r;
        }
        return null;
      } finally { this.endScope(inner); }
    }

    // A branch whose condition is not known: each arm runs on copy-on-write
    // views of the scopes it can see and of the objects it changes; a
    // variable or an object the arms leave different becomes unknown. An
    // arm that breaks, continues, returns or throws makes what follows
    // unknown: the caller gets `{ unknown: true }`. In a `switch`
    // (`brkEnds`) a `break` without a label only ends the arm.
    //
    // `opts`: `loose` for a loop's passes (`join`); `pre[i]`, run as arm
    // `i` starts (`narrowing`); `vals`, filled with the value each arm of
    // an expression (`xarm`) gave.
    branchUnknown(arms, fallThrough, scope, brkEnds, opts) {
      const loose = !!(opts && opts.loose);
      // Branches inside branches past a few levels are not run: what
      // they assign is forgotten, when that is all they do
      // (`plainArm`). One that may do more (call a function, change an
      // object) still runs, up to SPEC_MAX levels; past that the
      // evaluation stops.
      if (this.specDepth >= 4) {
        // (Not run: said, `armsSkipped`.)
        this.armsSkipped++;
        if (arms.every(a => plainArm(a, this.b))) {
          let changed = false;
          for (const arm of arms) if (this.forget(arm, scope)) changed = true;
          if (this.forgetConversions(arms)) changed = true;
          this.mayThrow();
          this.lastChanged = changed;
          if (!arms.some(a => armExits(a, brkEnds))) return null;
          // (A `return` in one of them: `mayReturn`.)
          this.mayReturn();
          return { unknown: true, kinds: K_BRK | K_CONT | K_OTHER };
        }
        // Past SPEC_MAX: not run either; anything it can reach may have
        // changed (`havoc`).
        if (this.specDepth >= SPEC_MAX) {
          const changed = this.havoc(scope, true);
          this.mayThrow();
          this.mayReturn();
          this.lastChanged = changed;
          return { unknown: true, kinds: K_BRK | K_CONT | K_OTHER };
        }
      }
      let kinds = 0, changed = false;
      this.b.tick(arms.length);
      const views = [];
      try {
        arms.forEach((arm, i) => views.push(this.runArm(arm, scope, (x) => { if (x && !(brkEnds && x.brk && !x.label)) kinds |= kindOf(x); }, opts && opts.pre && opts.pre[i])));
        if (opts && opts.vals) for (const v of views) if (v.val !== NO_VAL) opts.vals.push(v.val);
        // The variables the arms set, in any scope: each arm's value, or
        // the one it found where an arm (or no arm) left it alone.
        const sets = new Map();
        for (const v of views) {
          for (const [vars, m] of v.vars) {
            let ks = sets.get(vars);
            if (!ks) { ks = new Set(); sets.set(vars, ks); }
            for (const k of m.keys()) ks.add(k);
          }
        }
        const sameVal = (a, b) => (a === ABSENT || b === ABSENT ? a === b : this.same(a, b));
        for (const [vars, ks] of sets) {
          this.b.tick(1 + ks.size);
          for (const k of ks) {
            const old = vars.has(k) ? vars.get(k) : ABSENT;
            const vals = views.map(v => { const m = v.vars.get(vars); return m && m.has(k) ? m.get(k) : old; });
            if (fallThrough) vals.push(opts && opts.fall && opts.fall.vars === vars && opts.fall.name === k ? opts.fall.v : old);
            const same = vals.every(x => sameVal(vals[0], x));
            if (same && vals[0] === ABSENT) continue;
            const nv = same ? vals[0] : vals.includes(ABSENT) ? unk(LOST) : this.join(vals, loose);
            if (old !== ABSENT && sameVal(old, nv)) continue;
            changed = true;
            this.put(vars, k, nv);
          }
        }
        // The objects the arms changed: each arm's state of each, or as it
        // was where an arm (or no arm) left it alone.
        const objs = new Set();
        for (const v of views) for (const o of v.objs.keys()) objs.add(o);
        for (const o of objs) {
          let was = null;
          const now = () => was || (was = this.snap(o));
          const states = views.map(v => v.objs.get(o) || now());
          if (fallThrough) states.push(now());
          const m = this.mergeStates(states, loose);
          if (!this.sameSnap(m || LOST_STATE, now())) {
            changed = true;
            this.setState(o, m);
          }
          if (was) this.b.release(was.held);
        }
      } finally {
        // The arms' views die here; what they held is given back (what
        // was merged is counted again where it now lives).
        for (const v of views) {
          this.b.release(v.n * SLOT_BYTES);
          for (const x of v.objs.values()) this.b.release(x.held);
        }
      }
      this.lastChanged = changed;
      return kinds ? { unknown: true, kinds } : null;
    }

    // States of one object that arms left: one state, the same in each
    // (`unsnap`), or null for an unknown object. Where they differ only
    // in what an item or a property holds, that item is unknown.
    // (`join`: each item or property one of the values the arms left it;
    // an object's or a function's property some arms did not make, one
    // that may be missing. `strict`: not known where they differ, and an
    // object whose names differ not known.)
    mergeStates(states, loose, strict) {
      const s0 = states[0];
      if (states.every(x => this.sameSnap(s0, x))) return s0;
      if (s0.t === 'unk' || s0.t === 're') return null;
      const keysMay = !strict && (s0.t === 'obj' || s0.t === 'fn' || s0.t === 'native' || s0.t === 'host');
      for (const x of states) {
        if (x.t !== s0.t || x.node !== s0.node || !x.a !== !s0.a || !x.p !== !s0.p) return null;
        if (x.a && x.a.length !== s0.a.length) return null;
        if (x.p && x.p.size !== s0.p.size && !keysMay) return null;
      }
      const vary = (vals) => (strict ? (vals.some(v => v === MISSING || maybeMissing(v)) ? { t: 'unk', node: LOST, miss: true } : unk(LOST)) : this.join(vals, loose));
      const out = { t: s0.t, node: s0.node, a: s0.a && s0.a.slice(), p: s0.p && new Map(s0.p), li: s0.li, held: 0 };
      if (out.p) {
        out.p.mm = states.some(x => x.p && x.p.mm);
        // (Names the states hold in different orders: their order is not
        // known. Integer names are listed in order whatever the order.)
        const order = (p) => Array.from(p.keys()).filter(k => !isIndex(k));
        const o0 = order(s0.p);
        this.b.work(o0.length * states.length);
        out.p.ko = states.some(x => x.p && (x.p.ko || ((a) => { const common = a.filter(k => s0.p.has(k)); const c0 = o0.filter(k => x.p.has(k)); return common.some((k, i) => k !== c0[i]); })(order(x.p))));
      }
      if (out.a) {
        this.b.work(out.a.length * states.length);
        for (let i = 0; i < out.a.length; i++) {
          // (A hole in one state and an item in another: not followed.)
          if (!states.every(x => (i in x.a) === (i in s0.a))) return null;
          if (!states.every(x => this.same(x.a[i], s0.a[i]))) out.a[i] = vary(states.map(x => x.a[i]));
        }
      }
      if (out.p) {
        let n = 0;
        for (const x of states) n += x.p.size;
        this.b.tick(1 + n);
        for (const x of states) for (const k of x.p.keys()) if (!out.p.has(k)) out.p.set(k, undefined);
        for (const k of out.p.keys()) {
          const vals = states.map(x => (x.p.has(k) ? x.p.get(k) : MISSING));
          if (vals.includes(MISSING) && !keysMay) return null;
          let v = vals.every(x => x !== MISSING && this.same(x, vals[0])) ? vals[0] : vary(vals);
          // (One that may be missing and is no longer said to be: which
          // names the object has is not known. A built-in's or a
          // prototype's: that name not known, what it reads is not.)
          if (!maybeMissing(v) && vals.some(x => x === MISSING || maybeMissing(x))) { if (s0.t === 'native' || s0.t === 'host') v = unk(LOST); else return null; }
          out.p.set(k, v);
          markMissing(out.p, v);
        }
      }
      return out;
    }

    // Everything code running in `scope` can reach, unknown: the variables
    // of its scopes and of the scopes the functions it can reach keep
    // (through a bound function too, and what it was bound to), the
    // arrays and objects any of them hold, and the properties of the
    // functions, built-ins and host objects among them. When that code
    // was not run at all (`unrun`: an arm too deep to run, a loop that
    // did not settle), it may have replaced any built-in too
    // (`loseBuiltins`). For code that ran but wrote too much to follow
    // (a `try` block), and for an arm too deep to run.
    havoc(scope, unrun) {
      const scopes = new Set(), objs = new Set(), stack = [];
      const addScope = (s0) => {
        for (let s = s0; s && !scopes.has(s); s = s.parent) {
          scopes.add(s);
          for (const v of s.vars.values()) stack.push(v);
        }
      };
      addScope(scope);
      addScope(this.global);
      // (The prototypes, which a script reaches through any value.)
      for (const o of this.protos.values()) stack.push(o);
      let n = 0;
      while (stack.length) {
        const v = stack.pop();
        if (!v || typeof v !== 'object' || objs.has(v)) continue;
        if (++n > HAVOC_MAX) this.b.stop('model', 'branches on unknown values nested too deep, with too much they could change');
        if (v.t === 'fn') { objs.add(v); addScope(v.scope); if (v.p) for (const x of v.p.values()) stack.push(x); if (v.protoObj) stack.push(v.protoObj); continue; }
        if (v.t === 'native' || v.t === 'host') {
          objs.add(v);
          if (v.of) stack.push(v.of);
          if (v.args) for (const x of v.args) stack.push(x);
          if (v.p) for (const x of v.p.values()) stack.push(x);
          continue;
        }
        if (v.t === 'arr' || v.t === 'obj' || v.t === 're') {
          objs.add(v);
          if (Array.isArray(v.a)) for (const x of v.a) stack.push(x);
          if (v.p instanceof Map) for (const x of v.p.values()) stack.push(x);
          if (v.proto) stack.push(v.proto);
          if (v.cls) stack.push(v.cls);
        }
      }
      this.b.work(n + scopes.size);
      let changed = false;
      for (const s of scopes) {
        for (const k of Array.from(s.vars.keys())) {
          if (isUnk(s.vars.get(k))) continue;
          changed = true;
          this.put(s.vars, k, unk(LOST));
        }
      }
      // In place, past any arm running now: an arm that copied one before
      // sees it unknown at its end (`runArm`), so its branch makes it
      // unknown too.
      for (const o of objs) {
        if (this.writes) this.wroteObj(o);
        if (o.t === 'fn' || o.t === 'native' || o.t === 'host') {
          if (o.p && o.p.size) for (const k of Array.from(o.p.keys())) { if (!isUnk(o.p.get(k))) changed = true; o.p.set(k, unk(LOST)); }
        } else { changed = true; o.was = o.t; o.t = 'unk'; o.node = LOST; }
      }
      if (unrun) { if (!(this.platform && this.platform.all)) changed = true; this.loseBuiltins(); }
      return changed;
    }

    // One arm of `branchUnknown`. What it changes in place, the variables
    // of any scope (`setv`) and the objects (`touch`) that were there
    // before it, is put back as it was when the arm ends, and the arm's
    // value of each handed to the caller (`vars`, `objs`): however the
    // arm reached it, through its own scopes or a function it called.
    runArm(arm, scope, exited, pre) {
      const d0 = this.depth;
      const journal = { start: this.serial, saved: new Map(), vars: new Map(), n: 0, parent: this.journal };
      this.journal = journal;
      const objs = new Map(), varsOut = new Map();
      let ok = false, val = NO_VAL;
      this.specDepth++;
      try {
        if (pre) pre();
        this.armVal = NO_VAL;
        const r = this.exec(arm, scope);
        val = this.armVal;
        // A `return` in an arm: the function may have returned here; the
        // rest still runs (its result is unknown). A `break` / `continue`:
        // the loop's course is unknown.
        // (`exits` counts them on the function's frame: `loopBody` reads it.)
        // (What follows it is an arm: the function may have returned.)
        if (r && 'ret' in r) this.mayReturn(r.ret); else if (r && r.maybeRet) this.mayReturn(); else if (r) exited(r);
        ok = true;
      } catch (e) {
        this.depth = d0;
        if (e instanceof BudgetError || isStackError(e)) throw e;
        if (!(e instanceof Thrown) && e !== FAIL) throw e;
        // A `throw` in an arm: what follows may not run, and a `catch`
        // around it may.
        this.frame.maybeRet = true;
        this.frame.exits = (this.frame.exits || 0) + 1;
        this.mayThrow();
        ok = true;
      } finally {
        this.specDepth--;
        this.journal = journal.parent;
        for (const [vars, m] of journal.vars) {
          const mine = ok ? new Map() : null;
          for (const [k, was] of m) {
            if (mine) mine.set(k, vars.has(k) ? vars.get(k) : ABSENT);
            if (was === ABSENT) vars.delete(k); else vars.set(k, was);
          }
          if (mine) varsOut.set(vars, mine);
        }
        if (!ok) this.b.release(journal.n * SLOT_BYTES);
        for (const [o, was] of journal.saved) {
          if (ok) objs.set(o, this.stateOf(o));
          this.unsnap(o, was);
          this.b.release(was.held);
        }
      }
      const view = { vars: varsOut, n: journal.n, objs, val };
      for (const x of objs.values()) this.charge(x);
      return view;
    }

    // A test of a variable not known (`x`, `!x`, `x === 'lit'`, `x != null`,
    // `x === undefined`): each arm on it starts with the variable narrowed
    // to what passes there (`opts.pre` of `branchUnknown`), and a test
    // with no `else` leaves the way past it narrowed to what fails
    // (`opts.fall`). One of a few values (`may`) keeps those that pass;
    // one not known at all is, where `x === lit` passed, that literal (not
    // 0 or NaN: `-0 === 0`). Null when the test is not of that form.
    narrowing(cond, scope) {
      let c = cond, neg = false;
      while (c.k === 'paren' || (c.k === 'un' && c.op === '!')) { if (c.k === 'un') neg = !neg; c = c.x; }
      let id = null, test = null, lit, op = null;
      const two = c.k === 'bin' ? [c.a, c.b] : c.k === 'nary' && c.items.length === 2 ? c.items : null;
      if (c.k === 'id') { id = c; test = (x) => !!x; } else if (two && (c.op === '===' || c.op === '!==' || c.op === '==' || c.op === '!=')) {
        const litOf = (n) => {
          if (n.k === 'lit' && (n.v === null || typeof n.v !== 'object')) return { v: n.v };
          if (n.k === 'id' && n.name === 'undefined' && !this.lookup('undefined', scope)) return { v: undefined };
          if (n.k === 'un' && n.op === 'void' && n.x.k === 'lit') return { v: undefined };
          return null;
        };
        let l = litOf(two[1]);
        if (two[0].k === 'id' && l) id = two[0]; else if (two[1].k === 'id' && (l = litOf(two[0]))) id = two[1]; else return null;
        lit = l.v;
        op = c.op;
        test = op === '===' ? (x) => x === lit : op === '!==' ? (x) => x !== lit : op === '==' ? (x) => x == lit : (x) => x != lit;
      } else return null;
      const s = this.lookup(id.name, scope);
      if (!s) return null;
      const v = s.vars.get(id.name);
      if (!isUnk(v)) return null;
      const KEEP = NO_VAL;
      let tv = KEEP, fv = KEEP;
      if (v.may) {
        const xs = v.may.map(x => (x === MISSING ? undefined : x));
        // (`==` on an object converts it: not decided here.)
        if ((op === '==' || op === '!=') && lit !== null && lit !== undefined && !xs.every(isPrim)) return null;
        const mk = (list) => (list.length === 1 ? list[0] : list.length ? { t: 'unk', node: v.node, may: list } : KEEP);
        tv = mk(xs.filter(test));
        fv = mk(xs.filter(x => !test(x)));
      } else if ((op === '===' || op === '!==') && lit !== 0 && !Number.isNaN(lit)) {
        if (op === '===') tv = lit; else fv = lit;
      } else return null;
      if (neg) { const t = tv; tv = fv; fv = t; }
      this.b.tick(1);
      const set = (x) => (x === KEEP ? null : () => this.setv(s.vars, id.name, x));
      const out = { pre: [set(tv), set(fv)] };
      if (fv !== KEEP) out.fall = { vars: s.vars, name: id.name, v: fv };
      return out;
    }

    // An expression whose parts run on a value not known: `c ? a : b`
    // (`arms` two), `x && y`, `x || y`, `x ?? y`, `x ||= y` (one, that may
    // not run). Each part runs as an arm (`xarm`, made once per place);
    // its value is one of theirs (`join`), or not known.
    exprArms(node, parts, fallThrough, scope, narrow, holder) {
      const h = holder || node;
      const arms = h.xarms || (h.xarms = (this.b.hold(OBJECT_BYTES), parts.map(x => ({ k: 'xarm', x, s: x.s, e: x.e }))));
      const opts = Object.assign({ vals: [] }, narrow || {});
      if (narrow && fallThrough) opts.fall = null;
      this.branchUnknown(arms, fallThrough, scope, false, opts);
      opts.vals.forEach((x) => { if (isUnk(x) && !x.may) opts.plain = true; });
      if (!opts.vals.length || opts.plain || fallThrough) return unk(node);
      const v = opts.vals.every(x => this.same(x, opts.vals[0])) ? opts.vals[0] : this.join(opts.vals);
      return isUnk(v) ? unkAs(v, node) : v;
    }

    // The names a statement assigns, made unknown where they live.
    // (Only for a `plainArm`, which is small enough to read whole.) True
    // when a value it made unknown was known.
    forget(st, scope) {
      const names = new Set();
      let n = 0;
      const walk = (x) => {
        if (!x || typeof x !== 'object' || ++n > 20000) return;
        if (x.k === 'pass' && (x.st.k === 'forin' || x.st.k === 'forof')) names.add(x.st.name);
        if (x.k === 'assign' && x.target.k === 'id') names.add(x.target.name);
        if (x.k === 'update' && x.x.k === 'id') names.add(x.x.name);
        if (x.k === 'var') for (const d of x.decls) names.add(d.name);
        if ((x.k === 'forin' || x.k === 'forof')) names.add(x.name);
        if (x.k === 'fn') return;
        for (const c of childrenOf(x)) walk(c);
        if (x.k === 'for' && x.init) walk(x.init);
      };
      walk(st);
      this.b.tick(1 + (n >>> 4));
      let changed = false;
      for (const name of names) {
        const s = this.lookup(name, scope);
        if (!s) continue;
        if (!isUnk(s.vars.get(name))) changed = true;
        this.put(s.vars, name, unk({ k: 'id', name, s: 0, e: 0 }));
      }
      return changed;
    }

    // A loop whose course is not known (its condition, or how a pass
    // ended): its passes run as arms (`execPass`: the body, the update,
    // the test; and from the end of a body, the update and the test) until
    // a pass changes nothing the arms leave known. Each pass that changes
    // something makes one more value unknown, so they settle; past
    // LOOP_PASSES the evaluation stops. `{ unknown: true }` when a pass
    // may leave by another way than the loop's own end (a label).
    loopUnknown(st, scope, mid) {
      this.loopDepth++;
      try {
        if (!st.passArms) st.passArms = [{ k: 'pass', st, tail: false }, { k: 'pass', st, tail: true }];
        let out = null;
        for (let n = 0; ; n++) {
          const r = this.branchUnknown(mid ? st.passArms : [st.passArms[0]], true, scope, false, LOOSE);
          if (r && (r.kinds & K_LEAVE)) out = { unknown: true, kinds: (out ? out.kinds : 0) | (r.kinds & K_LEAVE) };
          if (!this.lastChanged) break;
          // Not settled: anything it can reach may change (`havoc`).
          if (n >= LOOP_PASSES) {
            const arms = mid ? st.passArms : [st.passArms[0]];
            if (arms.every(a => plainArm(a, this.b))) { for (const a of arms) this.forget(a, scope); this.forgetConversions(arms); }
            else this.havoc(scope, true);
            break;
          }
        }
        return out;
      } finally { this.loopDepth--; }
    }

    // One pass of loop `st` as an arm (`loopUnknown`): from the start of
    // its body, or (`tail`) from its end.
    execPass(st, tail, scope) {
      if (!tail) {
        if (st.k === 'forin' || st.k === 'forof') {
          const v = unk({ k: 'id', name: st.name, s: 0, e: 0 });
          if (st.decl === 'var' || !st.decl) this.setVarDecl(st.name, v, scope); else this.put(scope.vars, st.name, v);
        }
        const r = this.exec(st.body, scope);
        if (r) {
          const own = !r.label || (st.labels && st.labels.includes(r.label));
          if (r.brk && own) return null;
          if (!(r.cont && own) && !(r.unknown && !(r.kinds & K_LEAVE))) return r;
        }
      }
      if (st.k === 'for') { if (st.update) this.ev(st.update, scope); if (st.test) this.ev(st.test, scope); }
      else if (st.k === 'while' || st.k === 'dowhile') this.ev(st.cond, scope);
      return null;
    }

    // ── Layers ──

    runLayer(node, code, kind, scope, built) {
      const layer = { kind, code, built, prog: null, layers: [], text: null };
      const parent = this.layerStack.length ? this.layerStack[this.layerStack.length - 1].layers : this.rootLayers;
      if (!this.layerStack.length) layer.prog0 = this.currentProg;
      if (!Object.isExtensible(node)) node = this.engineNode;
      if (!node.layers) node.layers = [];
      this.b.work(code.length);
      const seen = node.layers.find(l => l.code === code);
      if (this.layerDepth >= this.b.maxLayers) { if (!this.stopped) this.stopped = 'eval nesting deeper than ' + this.b.maxLayers; return undefined; }
      let prog = this.codeCache.get(code);
      if (!prog) {
        prog = parseProgram(code, this.b);
        prog.src = code;
        if (this.codeCache.size < 64) this.codeCache.set(code, prog);
      }
      layer.prog = prog;
      if (!seen && node.layers.length < 8) { this.b.hold(OBJECT_BYTES + sizeOf(code)); node.layers.push(layer); parent.push(layer); }
      if (kind === 'document.write') return undefined;
      // (Code that would leave its text: a SyntaxError, before any of it
      // runs; thrown by `eval`, by a timer where no `try` of the script
      // is.)
      // Code that may (`null`: a statement the parser dropped) is not
      // known to have run: as code not known, not followed.
      const leaves = leavesText(prog, false, this.b);
      if (leaves) { if (kind === 'eval' || kind === 'execScript') throw new Thrown(unk(node)); return undefined; }
      if (leaves === null) { this.unfollowedCall(null); if (kind === 'eval' || kind === 'execScript') { this.mayThrow(); return unk(node); } return undefined; }
      this.layerDepth++;
      this.layerStack.push(seen || layer);
      try {
        this.hoist(prog.body, scope);
        // The value of eval: the last expression statement's.
        let last;
        for (const st of prog.body) {
          if (st.k === 'expr') last = this.ev(st.x, scope);
          else { const r = this.exec(st, scope); if (r && r.ret !== undefined) break; }
        }
        return last;
      } finally {
        this.layerStack.pop();
        this.layerDepth--;
      }
    }

    // ── Functions ──

    // A call. The host's stack running out inside it (a RangeError: deep
    // recursion of the script's functions through deep expressions)
    // makes its value unknown, as any value the evaluator cannot follow;
    // it is not an exception of the script's.
    call(fn, thisV, args, node) {
      if (isT(fn, 'native')) {
        // (Built-ins that may have been replaced: a bound function or a
        // function made of strings calls what it wraps.)
        if (this.platform && this.platform.all && !fn.bound && !fn.layerFn) { this.miss(node, 'changed:' + String(fn.name).slice(0, 32)); return unk(node); }
        const d0 = this.depth;
        if (d0 >= MAX_NEST) fail();
        this.depth = d0 + 1;
        try { return fn.fn.call(this, thisV, args, node); } catch (e) { this.depth = d0; if (isStackError(e)) return unk(node); throw e; } finally { this.depth = d0; }
      }
      if (!isT(fn, 'fn')) return unk(node);
      if (this.callDepth >= MAX_CALL_DEPTH) fail();
      fn.calls++;
      const scope = this.scope(fn.scope, true);
      const savedFrame = this.frame;
      const d0 = this.depth;
      let entered = false;
      try {
        fn.params.forEach((p, i) => {
          let v = args[i];
          if (v === undefined && fn.params.defaults && fn.params.defaults[p]) v = this.ev(fn.params.defaults[p], scope);
          this.put(scope.vars, p, v);
        });
        if (!fn.arrow) {
          // `arguments`, when the body reads it (or may, through eval).
          if (usesArguments(fn.node, this.b)) {
            // (Called by the engine with arguments not known: `arguments`
            // not known either, its length too, `maybeCalls`.)
            if (args.anyLen) this.put(scope.vars, 'arguments', unk(LOST));
            else {
              const av = this.newArr(args.slice());
              // (Not in strict code: `arguments[i]` and the i-th parameter
              // are one place, `aliasWrite`.)
              if (!isStrict(fn.node) && !fn.params.notSimple && fn.params.length && args.length) { av.alias = { vars: scope.vars, params: fn.params, n: Math.min(args.length, fn.params.length) }; scope.vars.argsArr = av; }
              this.put(scope.vars, 'arguments', av);
            }
          }
          scope.thisV = thisV;
        }
        this.hoist(fn.body.body, scope);
        this.callDepth++;
        entered = true;
        const frame = { maybeRet: false, born: scope.vars.born, rj: null };
        this.frame = frame;
        const r = this.execList(fn.body.body, scope);
        if (frame.rj) this.endReturns(frame, true);
        if ((r && r.unknown) || frame.maybeRet) {
          // (One of the values it may have returned, each known: `join`.)
          if (r && r.unknown) return unk(node);
          const fin = r && 'ret' in r ? r.ret : undefined;
          if (frame.retsLost) return unk(node);
          const vals = (frame.rets || []).concat([fin]);
          const v = vals.every(x => this.same(x, fin)) && !isUnk(fin) ? fin : this.join(vals);
          return isUnk(v) ? unkAs(v, node) : v;
        }
        const ret = r && 'ret' in r ? r.ret : undefined;
        // (Not known: written back as this call, not as a name inside it.)
        if (isUnk(ret)) return unkAs(ret, node);
        // A function returned out of the call keeps this scope.
        if (ret && typeof ret === 'object' && (ret.t === 'fn' || ret.t === 'native')) this.escape(ret, null);
        return ret;
      } catch (e) {
        this.depth = d0;
        // (A `throw` out of the call: what it wrote after it may have
        // returned is unknown; a stop: nothing is merged.)
        if (this.frame.rj && this.frame.born === scope.vars.born) this.endReturns(this.frame, e instanceof Thrown || e === FAIL);
        if (isStackError(e)) return unk(node);
        throw e;
      } finally {
        if (entered) this.callDepth--;
        if (this.frame.rj && this.frame.born === scope.vars.born) this.endReturns(this.frame, false);
        this.frame = savedFrame;
        this.endScope(scope);
      }
    }

    // ── Expressions ──

    // A call nests more of the evaluator's own frames than other
    // expressions: it counts twice towards MAX_NEST.
    ev(node, scope) {
      let v;
      const k = node.k;
      const d0 = this.depth;
      const w = (k === 'call' || k === 'new') ? 2 : 1;
      // A literal or a name: nothing below it, nothing to fail.
      if (k === 'lit') { this.b.tick(1); v = node.v; }
      else if (k === 'id') {
        this.b.tick(1);
        v = this.getVar(node.name, scope, node);
        // A value not known that came from nowhere in the text (a loop cut
        // short, arms that disagree) is known by this name from here on.
        if (isUnk(v) && !(v.node && v.node.e > v.node.s)) v = unkAs(v, node);
      }
      else if (d0 + w > MAX_NEST) v = unk(node);
      else {
        this.depth = d0 + w;
        try {
          v = this.ev0(node, scope);
        } catch (e) {
          this.depth = d0;
          if (!(e === FAIL)) throw e;
          this.mayThrow();
          v = unk(node);
        }
        this.depth = d0;
      }
      // The first value is remembered for the rewrite (and counted); a
      // string too long to be written back as a literal is not kept.
      if (node.vn === undefined) {
        node.vn = 1;
        if ((typeof v === 'string' && v.length > MAX_LITERAL) || (isT(v, 'part') && sizeOf(v) > 2 * MAX_LITERAL)) node.variant = true;
        else { node.val = v; if (v && (typeof v === 'object' || typeof v === 'string')) this.keepVal(v); }
      } else if (!node.variant) {
        // A name, or code read inside a loop, is never written back as a
        // literal (`replacement`): a name's later values are not compared
        // with its first, nor a long string's in a loop, which on every
        // pass of a decoder loop would cost the string's length each time.
        const a = node.val;
        if (k === 'id' || (this.loopDepth > 0 && ((typeof a === 'string' && a.length > 256) || (typeof v === 'string' && v.length > 256)))) node.variant = true;
        else {
          node.vn++;
          if ((typeof a === 'string' || a !== v || (a === 0 && 1 / a !== 1 / v)) && !this.same(a, v)) node.variant = true;
        }
      }
      // Code inside a loop is loop code, even when this run went round
      // once: it keeps its text.
      if (this.loopDepth > 0) node.inLoop = true;
      return v;
    }

    ev0(node, scope) {
      this.b.tick(1);
      switch (node.k) {
        case 'lit': return node.v;
        case 'tpl': {
          // (A part not known: the parts after it still run, and are
          // converted, as the engine does unless that part's conversion
          // throws.)
          let s = node.parts[0], lost = false;
          for (let i = 0; i < node.exprs.length; i++) {
            const h = !lost && this.tmp(s);
            const v = h ? this.evHolding(h, node.exprs[i], scope) : this.ev(node.exprs[i], scope);
            if (isUnk(v) || isT(v, 'part')) { if (!lost) { lost = true; this.mayThrow(); } continue; }
            if (lost) { this.convMaybe(v); continue; }
            const t = toStr(this.toPrim(v, 'string'));
            if (s.length + t.length + node.parts[i + 1].length > this.b.maxString) fail();
            s += t + node.parts[i + 1];
          }
          if (lost) fail();
          return s;
        }
        case 'relit': return this.makeRegex(node.body, node.flags);
        case 'id': return this.getVar(node.name, scope, node);
        case 'this': { for (let s = scope; s; s = s.parent) if (s.thisV !== undefined) return s.thisV; return this.globalObj; }
        case 'paren': return this.ev(node.x, scope);
        case 'seq': { let v; for (const x of node.items) v = this.ev(x, scope); return v; }
        case 'array': {
          // Counted item by item as it is built: what it holds is held
          // from the moment it is in it.
          const a = [];
          this.slots(8);
          const add = (x) => {
            if (a.length >= MAX_ARRAY) fail();
            a.push(x);
            this.slots(1);
            this.store(undefined, x);
          };
          for (const it of node.items) {
            // (An elision is a hole.)
            if (it === null) { if (a.length >= MAX_ARRAY) fail(); a.length++; this.slots(1); continue; }
            if (it.k === 'spread') {
              const v = this.ev(it.x, scope);
              if (isT(v, 'arr')) { this.b.work(v.a.length); for (const x of v.a) add(x); }
              else if (typeof v === 'string') { this.b.work(v.length); for (const x of v) add(x); }
              else fail();
              continue;
            }
            add(this.ev(it, scope));
          }
          return this.stamp({ t: 'arr', a });
        }
        case 'object': {
          const o = this.stamp({ t: 'obj', p: new Map() });
          let lost = false;
          for (const pr of node.props) {
            let k = pr.key.k === 'lit' ? String(pr.key.v) : this.ev(pr.key, scope);
            // (A computed name is made a name before the value runs.)
            if (!unkKey(k) && !isPrim(k)) { try { k = this.keyOf(k); } catch (e) { if (e !== FAIL) throw e; k = unk(node); } }
            const v = pr.value.k === 'fn' ? this.makeFn(pr.value, scope) : this.ev(pr.value, scope);
            // (A name not known: which property it is, is not known.)
            if (unkKey(k)) { lost = true; continue; }
            this.setProp(o, k, v, true);
          }
          return lost ? unk(node) : o;
        }
        case 'fn': {
          const f = this.makeFn(node, scope);
          if (node.name && !node.arrow) {
            const s2 = this.scope(scope, false, new Map([[node.name, f]]));
            f.scope = s2;
          }
          return f;
        }
        case 'un': return this.evUnary(node, scope);
        case 'update': return this.evUpdate(node, scope);
        case 'bin': {
          const a = this.ev(node.a, scope);
          const h = this.tmp(a);
          const b = h ? this.evHolding(h, node.b, scope) : this.ev(node.b, scope);
          return this.binop(node.op, a, b);
        }
        case 'nary': return this.evNary(node, scope);
        case 'cond': {
          const c = truthy(this.ev(node.test, scope));
          if (c === null) return this.exprArms(node, [node.a, node.b], false, scope, this.narrowing(node.test, scope));
          return c ? this.ev(node.a, scope) : this.ev(node.b, scope);
        }
        case 'assign': return this.evAssign(node, scope);
        case 'member': {
          if (node.computed) this.builtKey(node.prop);
          const o = this.ev(node.obj, scope);
          let k = node.prop.v;
          if (node.computed) { const h = this.tmp(o); k = h ? this.evHolding(h, node.prop, scope) : this.ev(node.prop, scope); if (ivZero(k)) k = 0; }
          return this.getProp(o, k, node);
        }
        case 'call': return this.evCall(node, scope);
        case 'new': return this.evNew(node, scope);
        default: return unk(node);
      }
    }

    evUnary(node, scope) {
      if (node.op === 'typeof') {
        if (node.x.k === 'id' && !this.lookup(node.x.name, scope) && node.x.name !== 'undefined') return 'undefined';
        const v = this.ev(node.x, scope);
        // (`this` a string or a number: an object in sloppy code, itself
        // in strict code.)
        if (node.x.k === 'this' && v !== null && v !== undefined && isPrim(v)) return unk(node);
        if (isUnk(v) && v.may) {
          const ts = v.may.map(x => (x === MISSING ? 'undefined' : x === null ? 'object' : typeof x));
          if (ts.every(x => x === ts[0])) return ts[0];
        }
        if (isUnk(v)) return v.iv ? 'number' : unk(node);
        if (v === null) return 'object';
        if (typeof v !== 'object') return typeof v;
        return (isT(v, 'fn') || isT(v, 'native')) ? 'function' : 'object';
      }
      if (node.op === 'delete') {
        if (node.x.k === 'member') {
          const o = this.ev(node.x.obj, scope);
          let k = node.x.computed ? this.ev(node.x.prop, scope) : node.x.prop.v;
          if (ivZero(k)) k = 0;
          if (unkKey(k)) { this.anyKey(o); return unk(node); }
          if (isUnk(o)) { if (!lostObj(o)) this.unfollowed++; this.convMaybe(k); return unk(node); }
          let key;
          try { key = this.keyOf(k); } catch (e) { if (e === FAIL) this.anyKey(o); throw e; }
          if (o === this.globalObj) { this.setVar(key, unk(node), this.global); return unk(node); }
          // (One the engine may refuse to delete: not followed.)
          if ((isT(o, 'obj') || isT(o, 'fn')) && o.fixed && o.fixed.has(key)) { this.unfollowed++; this.lose(o); return unk(node); }
          if (o && o.frozen) { this.mayThrow(); this.lose(o); return unk(node); }
          if (isT(o, 'obj') || isT(o, 'fn') || isT(o, 'native') || isT(o, 'host')) {
            this.touch(o); o.p.delete(key); keysChanged(o.p);
            if (isT(o, 'host') && o.proto) this.loseBuiltins(key, o.proto);
          } else if (isT(o, 'arr')) {
            const idx = /^(?:0|[1-9]\d{0,7})$/.test(key);
            // (`delete arguments[i]` ends what the i-th parameter and item
            // share: for certain, or, in an arm, maybe.)
            if (idx && o.alias && +key < o.alias.n) {
              const cut = o.alias.cut || (o.alias.cut = new Map());
              cut.set(+key, this.journal || this.writes || this.retJs.length ? (cut.get(+key) === 'cut' ? 'cut' : 'maybe') : 'cut');
              this.keyedArgs = true;
              try { this.touch(o); } finally { this.keyedArgs = false; }
            } else this.touch(o);
            if (idx) { if (+key < o.a.length) delete o.a[+key]; } else if (o.p) { o.p.delete(key); keysChanged(o.p); }
          } else if (o === null || o === undefined) fail();
        }
        return true;
      }
      const v = this.ev(node.x, scope);
      if (node.op === 'void') return undefined;
      if (node.op === '!' && isUnk(v)) { const t = truthy(v); return t === null ? unk(node) : !t; }
      if (isUnk(v) && v.iv) {
        if (node.op === '-') return ivMake(-v.iv[1], -v.iv[0], node);
        if (node.op === '+') return unkAs(v, node);
        if (node.op === '~') { const i = ivInt(v.iv); return i === undefined ? unk(node) : ~i; }
      }
      if (isUnk(v)) return unk(node);
      switch (node.op) {
        case '!': return !truthy(v);
        case '-': return -toNum(v);
        case '+': return toNum(v);
        case '~': return ~toNum(v);
        case 'await': return v;
        default: return unk(node);
      }
    }

    evUpdate(node, scope) {
      const old = this.ev(node.x, scope);
      if (isUnk(old) && old.iv) {
        const d = node.op === '++' ? 1 : -1;
        const nv = ivMake(old.iv[0] + d, old.iv[1] + d, node);
        this.assignTo(node.x, nv, scope);
        return node.prefix ? nv : old;
      }
      if (isUnk(old)) { this.assignTo(node.x, unk(node), scope); return unk(node); }
      // (A conversion that fails here: the target is still written.)
      let n;
      try { n = toNum(old); } catch (e) { if (e !== FAIL) throw e; this.mayThrow(); this.assignTo(node.x, unk(node), scope); return unk(node); }
      const nv = node.op === '++' ? n + 1 : n - 1;
      this.assignTo(node.x, nv, scope);
      return node.prefix ? nv : n;
    }

    evAssign(node, scope) {
      let v;
      if (node.op === '=') v = this.ev(node.x, scope);
      else if (node.op === '&&=' || node.op === '||=' || node.op === '??=') {
        const cur = this.ev(node.target, scope);
        const c = node.op === '??=' ? nullish(cur) : truthy(cur);
        if (c === null) {
          // (The right side runs or not, and the assignment with it: an arm.)
          const x = node.xas || (node.xas = (this.b.hold(OBJECT_BYTES), { k: 'assign', op: '=', target: node.target, x: node.x, s: node.s, e: node.e }));
          return this.exprArms(x, [x], true, scope, null);
        } else if ((node.op === '&&=' && !c) || (node.op === '||=' && c) || (node.op === '??=' && !c)) return cur;
        else v = this.ev(node.x, scope);
      } else {
        const cur = this.ev(node.target, scope);
        const h = this.tmp(cur);
        const r = h ? this.evHolding(h, node.x, scope) : this.ev(node.x, scope);
        // (What it gives not known: the target is written all the same, a
        // value not known.)
        try { v = this.binop(node.op.slice(0, -1), cur, r); } catch (e) { if (e !== FAIL) throw e; this.mayThrow(); v = unk(node); }
      }
      this.assignTo(node.target, v, scope);
      return v;
    }

    assignTo(target, v, scope) {
      if (target.k === 'id') { this.setVar(target.name, v, scope); return; }
      if (target.k === 'member') {
        const h = this.tmp(v);
        let o, k;
        if (h) {
          try {
            o = this.ev(target.obj, scope);
            k = target.computed ? this.ev(target.prop, scope) : target.prop.v;
          } finally { this.untmp(h); }
        } else {
          o = this.ev(target.obj, scope);
          k = target.computed ? this.ev(target.prop, scope) : target.prop.v;
        }
        if (ivZero(k)) k = 0;
        if (unkKey(k)) { if (lostObj(k)) this.convLost(); this.anyKey(o); return; }
        // (A write through a value not known: not followed.)
        if (isUnk(o)) { if (!lostObj(o)) this.unfollowed++; this.convMaybe(k); return; }
        this.setProp(o, k, v);
      }
    }

    // A property of `o` whose name is not known written (or deleted): an
    // array or an object is unknown now, for whoever holds it; a
    // function's, a built-in's or a host object's properties are; a
    // prototype's, any built-in.
    anyKey(o) {
      if (isT(o, 'arr') || isT(o, 'obj') || isT(o, 're')) { this.lose(o); return; }
      if (isT(o, 'host') && o.proto) { this.loseBuiltins(); return; }
      if (isT(o, 'fn') || isT(o, 'native') || isT(o, 'host')) {
        this.touch(o);
        for (const k of Array.from(o.p.keys())) o.p.set(k, unk(LOST));
        if (o === this.globalObj) this.havoc(this.global, false);
        this.unfollowed++;
        return;
      }
      if (isUnk(o) && !lostObj(o)) this.unfollowed++;
    }

    // A property or an array item written. An object takes up to 4 096
    // properties (an object literal any number); what each holds is
    // counted (see `store`).
    setProp(o, k, v, literal) {
      // (`undefined.x = 1` throws.)
      if (o === null || o === undefined) fail();
      // The name, as the engine makes it (the script's own `toString`
      // first). A write that cannot be carried out leaves the object not
      // known (`anyKey`), as one to a name not known.
      let key;
      try { key = this.keyOf(k); } catch (e) { if (e === FAIL) this.anyKey(o); throw e; }
      k = key;
      // (A property not writable, an object no longer extensible: the
      // engine leaves it, or throws. An accessor: its setter runs, as an
      // arm. What the property holds then is not known, nor, where it is
      // not the object's own, whether it now is: these marks may come
      // from an arm, `fixed`.)
      if ((isT(o, 'obj') || isT(o, 'fn')) && (o.fixed || o.proto || o.noExt)) {
        const fx = this.fixedAt(o, key);
        if (fx && typeof fx === 'object') this.accessorRun(fx.set, o, [v], this.engineNode);
        // (One the object may not have, a merge's: whether it has it now
        // is not known either.)
        const own = o.p.has(key) && !maybeMissing(o.p.get(key));
        if (fx === 'data' || (fx && typeof fx === 'object') || (o.noExt && !own)) { this.mayThrow(); v = own ? unk(LOST) : { t: 'unk', node: LOST, miss: true }; }
      }
      // (A frozen array, written: not followed.)
      if (o && o.frozen) { this.mayThrow(); this.lose(o); return; }
      // The global object's properties are the global variables.
      if (o === this.globalObj) { this.put(this.global.vars, key, v); return; }
      // (`arguments[i]`: the write is followed to the parameter below.)
      this.keyedArgs = !!(o && o.alias && /^(?:0|[1-9]\d{0,7})$/.test(key));
      if (o && typeof o === 'object' && (this.writes || this.journal || this.retJs.length)) {
        const tv = this.writes && this.writes.vals;
        if (tv) {
          // (A `try` block's write, value by value: `wroteKey`.)
          const old = isT(o, 'arr') && /^(?:0|[1-9]\d{0,7})$/.test(key) ? (+key < o.a.length ? o.a[+key] : MISSING) : o.p instanceof Map ? (o.p.has(key) ? o.p.get(key) : MISSING) : MISSING;
          this.keyed = true;
          try { this.touch(o); } finally { this.keyed = false; }
          this.wroteKey(o, key, old, v);
        } else this.touch(o);
      }
      this.keyedArgs = false;
      if (isT(o, 'arr')) {
        if (key === 'length') {
          const n = toNum(v);
          if (n >= 0 && n <= MAX_ARRAY && Number.isInteger(n)) { this.b.work(Math.abs(n - o.a.length)); this.slots(n - o.a.length); o.a.length = n; }
          return;
        }
        if (/^(?:0|[1-9]\d{0,7})$/.test(key)) {
          const i = +key;
          if (i > MAX_ARRAY) fail();
          if (i >= o.a.length) { this.b.work(i - o.a.length); this.slots(i + 1 - o.a.length); }
          this.store(o.a[i], v);
          o.a[i] = v;
          if (o.alias && i < o.alias.n) this.aliasWrite(o, i, v);
          return;
        }
        // Any other name: a property of the array (a match's `index`).
        if (CONV_KEYS.has(key) && (isT(v, 'fn') || isT(v, 'native')) && this.convFns.size <= 16) this.convFns.add(v);
        if (!o.p) o.p = new Map();
        // (As an object's: up to 4 096 names; past them the array is not
        // known.)
        if (o.p.has(key) || o.p.size < 4096) { if (!o.p.has(key)) this.slots(4); this.store(o.p.get(key), v); o.p.set(key, v); markMissing(o.p, v); } else this.anyKey(o);
        return;
      }
      if (isT(o, 're')) {
        if (key === 'lastIndex') { const n = toNum(v); o.re.lastIndex = Number.isFinite(n) ? Math.max(0, Math.min(Math.trunc(n), 2 ** 31)) : 0; }
        else this.anyKey(o);
        return;
      }
      if (CONV_KEYS.has(key) && (isT(v, 'fn') || isT(v, 'native')) && this.convFns.size <= 16) this.convFns.add(v);
      if (isT(o, 'obj') || isT(o, 'fn') || isT(o, 'native') || isT(o, 'host')) {
        // (Its prototype replaced: what it inherits is not followed.)
        if (key === '__proto__' && (isT(o, 'obj') || isT(o, 'fn'))) { this.lose(o); return; }
        const has = o.p.has(key);
        if (has || literal || o.p.size < 4096) {
          // A new property keeps its name too (`o[s + i] = 1` with `s` a
          // megabyte long).
          if (!has) { this.slots(4); if (key.length > 64) { this.b.work(key.length); this.b.hold(key.length * 2); } }
          this.store(o.p.get(key), v);
          o.p.set(key, v);
          markMissing(o.p, v);
        } else this.anyKey(o);
        if (isT(o, 'host')) this.hostSet(o, key, v);
      }
    }

    hostSet(o, key) { if (o.proto) this.loseBuiltins(key, o.proto); }

    evNary(node, scope) {
      const op = node.op;
      if (op === '&&' || op === '||' || op === '??') {
        let v;
        for (let i = 0; i < node.items.length; i++) {
          v = this.ev(node.items[i], scope);
          if (i === node.items.length - 1) break;
          if (isUnk(v)) {
            const t = op === '??' ? nullish(v) : truthy(v);
            if (t === null) {
              // (What follows runs or not: an arm, made once per place.)
              const rests = node.rests || (node.rests = []);
              const rest = rests[i] || (rests[i] = (this.b.hold(OBJECT_BYTES), i + 2 === node.items.length ? node.items[i + 1] : { k: 'nary', op, items: node.items.slice(i + 1), s: node.items[i + 1].s, e: node.e }));
              const nw = op === '??' ? null : this.narrowing(node.items[i], scope);
              const pick = nw && { pre: [nw.pre[op === '&&' ? 0 : 1]] };
              return this.exprArms(node, [rest], true, scope, pick, rest);
            }
            if (op === '??' ? !t : (op === '&&' ? !t : t)) return v;
            continue;
          }
          if (op === '&&' && !truthy(v)) return v;
          if (op === '||' && truthy(v)) return v;
          if (op === '??' && v !== null && v !== undefined) return v;
        }
        return v;
      }
      let acc = this.ev(node.items[0], scope);
      for (let i = 1; i < node.items.length; i++) {
        const it = node.items[i];
        let b;
        const h = it.k === 'lit' ? 0 : this.tmp(acc);
        b = h ? this.evHolding(h, it, scope) : this.ev(it, scope);
        acc = this.binop(op, acc, b, node);
      }
      return acc;
    }

    // Arms not run (`plainArm`: they only assign names) whose code converts
    // values (a computed name, an operator, a template): a conversion may
    // call the script's own toString / valueOf, any number of times, so
    // what each of those can reach is not known after. True when anything
    // known became unknown.
    forgetConversions(arms) {
      if (!this.convFns.size || !arms.some(a => convSites(a, this.b))) return false;
      return this.convHavoc();
    }

    // What the script's own conversions (`convFns`) may write, not known: a
    // conversion that only assigns names, those names (it writes no object
    // and calls nothing); any other, all its scopes can reach.
    convHavoc() {
      if (this.convFns.size > 16) return this.havoc(this.global, false);
      let changed = false;
      const run = [];
      for (const f of this.convFns) {
        let g = f;
        while (g && g.t === 'native' && g.of) g = g.of;
        if (g && g.t === 'fn' && g.body && plainArm(g.body, this.b)) { if (this.forget(g.body, g.scope)) changed = true; } else run.push(f);
      }
      if (this.maybeCalls(run, 0)) changed = true;
      return changed;
    }

    // A conversion the engine may or may not make (what is on the other
    // side is not known: an object that `null` or a string, `==` that
    // compares objects without converting): the script's own
    // `valueOf` / `toString` / `join` it would call run as arms, each
    // once at most; a value whose conversion runs none of its code needs
    // nothing.
    convMaybe(v) {
      if (!v || typeof v !== 'object') return;
      // (An object no longer known: which of the script's conversions it
      // has is not known either.)
      if (lostObj(v)) { this.convLost(); return; }
      const fns = [];
      if ((isT(v, 'obj') || isT(v, 'fn')) && customPrim(v)) {
        for (const n of ['Symbol.toPrimitive', 'valueOf', 'toString']) {
          const f = this.ownOrInherited(v, n);
          // (Not known: a call of a function not known, not followed, as
          // `toPrim` has it.)
          if (isUnk(f)) { this.unfollowed++; return; }
          if (isT(f, 'fn') || isT(f, 'native')) fns.push(f);
        }
      } else if (isT(v, 'arr') && ownPrim(v)) {
        for (const n of ['Symbol.toPrimitive', 'valueOf', 'toString', 'join']) {
          const f = v.p.get(n);
          if (isUnk(f)) { this.unfollowed++; return; }
          if (isT(f, 'fn') || isT(f, 'native')) fns.push(f);
        }
      }
      for (const f of fns) {
        let g = f;
        while (g && g.t === 'native' && g.of) g = g.of;
        this.branchUnknown([{ k: 'xcall', f, o: v, args: [], node: this.engineNode }], true, (g && g.scope) || this.global);
      }
    }

    // A conversion of an object no longer known (`lostObj`): any of the
    // script's own conversions may run, any number of times.
    convLost() {
      if (!this.convFns.size) return false;
      return this.convHavoc();
    }

    // A property's name from `k` (the engine's ToPropertyKey).
    keyOf(k) {
      if (typeof k === 'string') return k;
      if (isPrim(k)) return toStr(k);
      return toStr(this.toPrim(k, 'string'));
    }

    // The engine's ToPrimitive. `hint` is the specification's: 'string'
    // where it wants text (String(), a template, a property name, the
    // string built-ins' arguments), 'number' where it wants a number;
    // none for `+` and `==`.
    toPrim(v, hint) {
      if (isPrim(v)) return v;
      // (`toString` / `valueOf` / `join` of a prototype changed.)
      if (this.platform) { const kd = protoKind(v); if (this.builtinChanged('toString', kd) || this.builtinChanged('valueOf', kd) || this.builtinChanged('join', kd) || this.builtinChanged('source', kd)) fail(); }
      // The script's own `valueOf` / `toString` (on the object or what it
      // inherits from `new`): called as the engine calls them, `valueOf`
      // first unless a string is wanted; one that gives an object is
      // passed over; past both, a TypeError.
      if ((isT(v, 'obj') || isT(v, 'fn')) && customPrim(v)) {
        if (this.ownOrInherited(v, 'Symbol.toPrimitive') !== undefined) fail();
        const order = hint === 'string' ? ['toString', 'valueOf'] : ['valueOf', 'toString'];
        for (const name of order) {
          const f = this.ownOrInherited(v, name);
          if (isUnk(f)) fail();
          if (f === undefined && name === 'toString') return isT(v, 'obj') ? '[object Object]' : this.fnSource(v);
          if (!(isT(f, 'fn') || isT(f, 'native'))) continue;
          const r = this.call(f, v, [], this.engineNode);
          if (isUnk(r) || isT(r, 'part')) fail();
          if (isPrim(r)) return r;
        }
        fail();
      }
      // An array's own methods: `valueOf` gives the array (passed over),
      // `toString` calls its `join`.
      if (isT(v, 'arr') && ownPrim(v)) {
        if (v.p.has('Symbol.toPrimitive')) fail();
        const own = (name) => { const f = v.p.get(name); if (isUnk(f)) fail(); return f; };
        for (const name of hint === 'string' ? ['toString', 'valueOf'] : ['valueOf', 'toString']) {
          let f = v.p.has(name) ? own(name) : undefined;
          if (f === undefined) {
            if (name === 'valueOf') continue;
            if (!v.p.has('join')) return joinArr(v, ',');
            f = own('join');
            if (!(isT(f, 'fn') || isT(f, 'native'))) return '[object Array]';
          } else if (!(isT(f, 'fn') || isT(f, 'native'))) continue;
          const r = this.call(f, v, [], this.engineNode);
          if (isUnk(r) || isT(r, 'part')) fail();
          if (isPrim(r)) return r;
        }
        fail();
      }
      if (isT(v, 'arr') || isT(v, 'obj') || isT(v, 're')) return toStr(v);
      if (isT(v, 'fn')) return this.fnSource(v);
      if (isT(v, 'native') && v.bound) return 'function () { [native code] }';
      fail();
      return null;
    }

    // `name` on an object, its own or from what `new` gave it (one may be
    // missing, `maybeRead`); undefined when neither has it (the engine's
    // own then), unknown when what it inherits is not known.
    ownOrInherited(v, name) {
      let i = 0;
      for (let q = v; q !== undefined && q !== null; q = q.proto, i++) {
        if (!(isT(q, 'obj') || isT(q, 'fn')) || i > 64) return unk(LOST);
        if (q.p.has(name)) return this.maybeRead(q, name, LOST);
        if (isT(q, 'fn')) return undefined;
      }
      return undefined;
    }

    // A function's text: the source it was read from (the file's, or an
    // eval layer's code).
    fnSource(f) {
      const n = f.node;
      return n && typeof n.src === 'string' ? n.src.slice(n.s, n.e) : 'function () { [native code] }';
    }

    // `op` on numbers one of which is known only within bounds (`ivOf`):
    // bounds, a value, or undefined when it is not followed.
    ivBinop(op, a, b) {
      const x = ivOf(a), y = ivOf(b);
      if (!x || !y) {
        // (A zero whose sign is not known is "0" in a string.)
        if (op === '+' && (typeof a === 'string' || typeof b === 'string') && (ivZero(a) || ivZero(b))) return this.binop(op, ivZero(a) ? 0 : a, ivZero(b) ? 0 : b);
        return undefined;
      }
      switch (op) {
        case '+': return ivMake(x[0] + y[0], x[1] + y[1], LOST);
        case '-': return ivMake(x[0] - y[1], x[1] - y[0], LOST);
        case '*': case '/': {
          if (op === '/' && y[0] <= 0 && y[1] >= 0) return undefined;
          const c = op === '*' ? [x[0] * y[0], x[0] * y[1], x[1] * y[0], x[1] * y[1]] : [x[0] / y[0], x[0] / y[1], x[1] / y[0], x[1] / y[1]];
          return ivMake(Math.min(c[0], c[1], c[2], c[3]), Math.max(c[0], c[1], c[2], c[3]), LOST);
        }
        // (`x % y` is x itself while x stays on one side of 0 and short of |y|.)
        case '%': return y[0] === y[1] && y[0] !== 0 && -Math.abs(y[0]) < x[0] && x[1] < Math.abs(y[0]) && (x[0] >= 0 || x[1] <= 0) ? a : undefined;
        case '<': return x[1] < y[0] ? true : x[0] >= y[1] ? false : undefined;
        case '>=': return x[1] < y[0] ? false : x[0] >= y[1] ? true : undefined;
        case '>': return x[0] > y[1] ? true : x[1] <= y[0] ? false : undefined;
        case '<=': return x[0] > y[1] ? false : x[1] <= y[0] ? true : undefined;
        case '==': case '===': case '!=': case '!==': {
          const eq = x[0] === x[1] && y[0] === y[1] && x[0] === y[0] ? true : (x[1] < y[0] || y[1] < x[0]) ? false : undefined;
          return eq === undefined ? undefined : (op === '==' || op === '===') ? eq : !eq;
        }
        case '|': case '&': case '^': case '<<': case '>>': case '>>>': {
          const i = ivInt(x), j = ivInt(y);
          return i === undefined || j === undefined ? undefined : this.binop(op, i, j);
        }
        default: return undefined;
      }
    }

    binop(op, a, b) {
      if (isUnk(a) && a.iv || isUnk(b) && b.iv) {
        const r = this.ivBinop(op, a, b);
        if (r !== undefined) return r;
      }
      if (isUnk(a) || isUnk(b)) {
        // (The other side's conversion, maybe: `in` converts the name when
        // what it looks in is an object; `===` and `instanceof` convert
        // nothing.)
        if (op !== '===' && op !== '!==' && op !== 'instanceof') {
          if (op === 'in') { if (isUnk(b)) this.convMaybe(a); else if (lostObj(a)) this.convLost(); } else { this.convMaybe(isUnk(a) ? b : a); if (lostObj(a) || lostObj(b)) this.convLost(); }
        }
        // (A comparison true, or false, for every value each side may be.)
        if (CMP_OPS.has(op) && (a && a.may || b && b.may)) {
          const xs = mayVals(a), ys = mayVals(b);
          // (Only primitives: an object's conversion would run the
          // script's code once a pair.)
          if (xs && ys && xs.concat(ys).every(x => x === MISSING || isPrim(x))) {
            let r = null;
            for (const x of xs) for (const y of ys) {
              const v = this.binop(op, x === MISSING ? undefined : x, y === MISSING ? undefined : y);
              if (r === null) r = v; else if (r !== v) fail();
            }
            return r;
          }
        }
        if (op === '+' && (typeof a === 'string' || typeof b === 'string' || isT(a, 'part') || isT(b, 'part'))) return this.partial(a, b);
        fail();
      }
      if (isT(a, 'part') || isT(b, 'part')) { if (op === '+') return this.partial(a, b); fail(); }
      // Comparing two long strings reads them.
      if (typeof a === 'string' && typeof b === 'string' && op !== '+' && a.length > 256 && b.length > 256) this.b.work(Math.min(a.length, b.length));
      switch (op) {
        case '+': {
          const x = this.toPrim(a), y = this.toPrim(b);
          if (typeof x === 'string' || typeof y === 'string') {
            const s = toStr(x), t = toStr(y);
            if (s.length + t.length > this.b.maxString) fail();
            return s + t;
          }
          return toNum(x) + toNum(y);
        }
        case '-': return toNum(this.toPrim(a)) - toNum(this.toPrim(b));
        case '*': return toNum(this.toPrim(a)) * toNum(this.toPrim(b));
        case '/': return toNum(this.toPrim(a)) / toNum(this.toPrim(b));
        case '%': return toNum(this.toPrim(a)) % toNum(this.toPrim(b));
        case '**': return Math.pow(toNum(this.toPrim(a)), toNum(this.toPrim(b)));
        case '<<': return toNum(this.toPrim(a)) << toNum(this.toPrim(b));
        case '>>': return toNum(this.toPrim(a)) >> toNum(this.toPrim(b));
        case '>>>': return toNum(this.toPrim(a)) >>> toNum(this.toPrim(b));
        case '&': return toNum(this.toPrim(a)) & toNum(this.toPrim(b));
        case '|': return toNum(this.toPrim(a)) | toNum(this.toPrim(b));
        case '^': return toNum(this.toPrim(a)) ^ toNum(this.toPrim(b));
        case '===': return a === b;
        case '!==': return a !== b;
        case '==': case '!=': {
          let r;
          if (isPrim(a) && isPrim(b)) r = (a == b);
          else if (!isPrim(a) && !isPrim(b)) r = a === b;
          // (An object and null or undefined: unequal, nothing converted.)
          else if (a === null || a === undefined || b === null || b === undefined) r = false;
          else r = (this.toPrim(a) == this.toPrim(b));
          return op === '==' ? r : !r;
        }
        case '<': case '>': case '<=': case '>=': {
          const x = this.toPrim(a), y = this.toPrim(b);
          if (typeof x === 'string' && typeof y === 'string') return op === '<' ? x < y : op === '>' ? x > y : op === '<=' ? x <= y : x >= y;
          const m = toNum(x), n = toNum(y);
          return op === '<' ? m < n : op === '>' ? m > n : op === '<=' ? m <= n : m >= n;
        }
        case 'in': {
          if (!(isT(b, 'obj') || isT(b, 'fn') || isT(b, 'arr'))) fail();
          const key = this.keyOf(a);
          if ((isT(b, 'obj') || isT(b, 'fn')) && maybeMissing(b.p.get(key))) fail();
          if (this.platform && this.builtinChanged(key, protoKind(b))) fail();
          if (isT(b, 'obj') && !b.p.has(key) && inheritsNames(b)) fail();
          if (isT(b, 'obj') || isT(b, 'fn')) return b.p.has(key);
          // (An array: its items, not its holes; `length`; its own names.
          // What it inherits is not listed here.)
          if (key === 'length' || (b.p && b.p.has(key))) return true;
          if (/^(?:0|[1-9]\d{0,8})$/.test(key)) return +key in b.a;
          fail();
          return null;
        }
        case 'instanceof': fail(); return null;
        default: fail(); return null;
      }
    }

    partial(a, b) {
      const piece = (v) => {
        if (typeof v === 'string') return [v];
        if (isT(v, 'part')) return v.p;
        if (isUnk(v)) return [{ node: v.node }];
        if (isPrim(v)) return [toStr(v)];
        fail();
        return null;
      };
      const out = piece(a).slice();
      for (const x of piece(b)) {
        if (typeof x === 'string' && typeof out[out.length - 1] === 'string') out[out.length - 1] += x;
        else out.push(x);
      }
      if (out.length > 64) fail();
      let len = 0;
      for (const x of out) if (typeof x === 'string') len += x.length;
      if (len > this.b.maxString) fail();
      return { t: 'part', p: out };
    }

    // A regular expression the script builds runs on the page's thread
    // (or the worker's) against text the script controls, and a
    // JavaScript regex cannot be stopped once it runs. It is read first
    // (`regexShape`): what cannot be bounded is refused (a quantified
    // group, a back-reference, look-around, more than one unbounded
    // quantifier), and each call then runs only when the worst its shape
    // can cost on that text is under the budget's `maxRegexCost`
    // (`regexCall`).
    makeRegex(body, flags) {
      if (typeof safeRegex !== 'function') fail();
      const src = String(body);
      const f = String(flags || '');
      // (A flag it does not know, or twice: a SyntaxError, or `d` / `v`,
      // not modelled.)
      if (/[^gimsuy]/.test(f) || new Set(f).size !== f.length) fail();
      if (src.length > 512) fail();
      this.b.work(src.length * 8);
      // (More than one unbounded quantifier: counted on each subject,
      // `regexWithin`.)
      const shape = regexShape(src, f) || ((t) => t && { tree: t })(regexTree(src, f));
      if (!shape) fail();
      const r = safeRegex(src, f);
      if (!r || !r.ok || r.warning) fail();
      return { t: 're', re: r.regex, src, flags: f, shape };
    }

    // Run `fn` (one call of the engine on `subject` with `re`) when its
    // worst case is within the budget, else the value is unknown. The
    // clock is read after it.
    regexCall(re, subject, fn, many) {
      if (subject.length > this.b.maxString) fail();
      this.regexWithin(re, subject, many);
      this.b.work(subject.length * 2);
      const out = fn();
      this.b.check();
      return out;
    }

    // Fails unless the worst one call of `re` can cost on `subject` is
    // within the budget: by its shape (`regexCost`), or, for a pattern
    // whose shape has no bound, by counting on the subject (`regexWays`,
    // charged as it is counted, a step for 16 of its ways).
    // (`many`: a call that tries every start itself, `regexCost`.)
    regexWithin(re, subject, many) {
      if (!re.shape.tree) { if (regexCost(re.shape, subject.length, many) > this.b.maxRegexCost) fail(); return; }
      const cap = Math.floor(this.b.maxRegexCost / 40);
      if (subject.length >= cap) fail();
      const w = regexWays(re.shape.tree, subject, cap);
      this.b.tick(1 + (Math.min(w, cap) >>> 4));
      if (w > cap) fail();
    }

    // ── Calls ──

    // A call's arguments, evaluated; the long ones are counted while the
    // call holds them (`args.held`, given back by the caller).
    argList(list, scope, spreadUnknown) {
      const out = [];
      let held = 0;
      try {
        for (const a of list) {
          // (A tagged template: its strings, not known here, then each
          // value as it is.)
          if (a.k === 'tpl' && a.tag) {
            out.push(unk(a));
            for (const x of a.exprs) { const v = this.ev(x, scope); out.push(v); if (typeof v === 'string' ? v.length >= 1024 : (v && typeof v === 'object' && v.t === 'part')) held += this.tmp(v); }
            continue;
          }
          if (a.k === 'spread') {
            if (spreadUnknown) { out.push(unk(a)); continue; }
            const v = this.ev(a.x, scope);
            if (!isT(v, 'arr') || out.length + v.a.length > MAX_ARRAY) fail();
            this.b.work(v.a.length);
            const h = v.a.length * SLOT_BYTES;
            this.b.hold(h);
            held += h;
            for (const x of v.a) out.push(x);
            continue;
          }
          const v = this.ev(a, scope);
          out.push(v);
          if (typeof v === 'string' ? v.length >= 1024 : (v && typeof v === 'object' && v.t === 'part')) held += this.tmp(v);
        }
      } catch (e) {
        this.b.release(held);
        throw e;
      }
      // Rare: only a call holding something long carries the count.
      if (held) out.held = held;
      return out;
    }

    evCall(node, scope) {
      const callee = node.callee;
      if (callee.k === 'id' && (callee.name === 'eval' || callee.name === 'execScript') && !this.lookup(callee.name, scope)) {
        const args = this.argList(node.args, scope);
        const d0 = this.depth;
        try {
          const code = args[0];
          // (Code not known, or an `eval` that may have been replaced: not
          // followed.)
          if (isUnk(code) || isT(code, 'part') || (this.platform && this.platform.all)) { this.unfollowedCall(args); return unk(node); }
          if (typeof code !== 'string') return code;
          const r = this.runLayer(node, code, 'eval', scope, node.args[0] && node.args[0].k !== 'lit');
          return r === undefined ? undefined : r;
        } catch (e) {
          this.depth = d0;
          if (isStackError(e)) return unk(node);
          throw e;
        } finally { if (args.held) this.b.release(args.held); }
      }
      if (callee.k === 'member') {
        const o = this.ev(callee.obj, scope);
        const ho = this.tmp(o);
        if (!ho) return this.methodCall(node, callee, o, scope);
        try { return this.methodCall(node, callee, o, scope); } finally { this.untmp(ho); }
      }
      const f = this.ev(callee, scope);
      const args = this.argList(node.args, scope);
      const known = isT(f, 'fn') || isT(f, 'native');
      if (!known) { this.miss(node); if (isUnk(f)) this.unfollowedCall(args); }
      if (!args.held) return known ? this.call(f, undefined, args, node) : unk(node);
      try {
        if (known) return this.call(f, undefined, args, node);
        return unk(node);
      } finally { this.b.release(args.held); }
    }

    // `o.m(args)` / `o[k](args)`, `o` evaluated.
    methodCall(node, callee, o, scope) {
      if (callee.computed) this.builtKey(callee.prop);
      let k = callee.computed ? this.ev(callee.prop, scope) : callee.prop.v;
      if (ivZero(k)) k = 0;
      const args = this.argList(node.args, scope);
      if (!args.held) return this.method(node, o, k, args, scope);
      try { return this.method(node, o, k, args, scope); } finally { this.b.release(args.held); }
    }

    method(node, o, k, args, scope) {
      // `t[k]()` on an array or object whose key is not known: any of its
      // functions, each as an arm (a few at most; past them, anything it
      // can reach); an array's own methods may change it.
      if (!isUnk(o) && unkKey(k) && (isT(o, 'arr') || isT(o, 'obj'))) {
        this.miss(node);
        const fns = [];
        for (const v of isT(o, 'arr') ? o.a : o.p.values()) if (isT(v, 'fn') || isT(v, 'native')) { if (!fns.includes(v)) fns.push(v); }
        if (isT(o, 'arr') && o.p) for (const v of o.p.values()) if ((isT(v, 'fn') || isT(v, 'native')) && !fns.includes(v)) fns.push(v);
        if (isT(o, 'arr')) this.lose(o);
        if (fns.length > 8) this.havoc(scope, false);
        else if (fns.length) this.branchUnknown(fns.map(f => ({ k: 'xcall', f, o, args, node })), true, scope);
        this.unfollowedCall(args);
        return unk(node);
      }
      if (isUnk(o) || unkKey(k)) {
        this.miss(node);
        // (An array's own method on one whose items are not known changes
        // that array only, unless it is handed a function.)
        if (lostObj(o) && o.was === 'arr' && !unkKey(k) && ARRAY_METHODS.has(toStr(k)) && !args.some(x => isUnk(x) || isT(x, 'fn') || isT(x, 'native'))) return unk(node);
        // (A method of a built-in the model does not have: `Reflect.set`,
        // `JSON.parse` with a reviver.)
        // (Or a method reached from a built-in's name whose value is not
        // known here, `Object.assign`, `Array.prototype.push.apply`, after
        // code that could have changed anything: the built-in it most
        // likely still is may write what it is handed.)
        let base = node.callee && node.callee.obj;
        while (base && base.k === 'member') base = base.obj;
        if (base && base.k === 'id' && ((ES_GLOBALS.has(base.name) && !this.lookup(base.name, scope)) || MODEL_GLOBALS.has(base.name))) {
          const r = this.unmodelledBuiltin(args, node.callee.obj === base && !unkKey(k) ? base.name + '.' + toStr(k) : null);
          return r === undefined ? unk(node) : r;
        }
        // (The name, and the arguments a string's or an array's method
        // would convert: maybe.)
        if (!unkKey(k)) this.convMaybe(k);
        for (const x of args) this.convMaybe(x);
        this.unfollowedCall(args);
        return unk(node);
      }
      const key = this.keyOf(k);
      // `document.write(html)`: a layer of the page.
      if (isT(o, 'host') && o.name === 'document' && (key === 'write' || key === 'writeln') && typeof args[0] === 'string') {
        let len = 0;
        for (const x of args) if (typeof x === 'string') len += x.length;
        if (len > this.b.maxString) return undefined;
        this.runLayer(node, args.map(x => (typeof x === 'string' ? x : '')).join(''), 'document.write', scope, true);
        return undefined;
      }
      if (isPrim(o) || isT(o, 'arr') || isT(o, 're')) {
        // (A method the script wrote on String.prototype or another: its
        // own function, called on this value.)
        if (this.platform && o !== null && o !== undefined && this.builtinChanged(key, protoKind(o)) && !(isT(o, 'arr') && o.p && o.p.has(key))) {
          const pf = this.protoValue(key, protoKind(o), node);
          if (isT(pf, 'fn') || isT(pf, 'native')) return this.call(pf, o, args, node);
          this.miss(node, 'changed:' + key.slice(0, 32));
          if (isUnk(pf)) this.unfollowedCall(args);
          return unk(node);
        }
        return this.primMethod(o, key, args, node);
      }
      const f = this.getProp(o, key, node);
      if (isT(f, 'fn') || isT(f, 'native')) return this.call(f, o, args, node);
      if (isT(o, 'host')) {
        // (A host's method handed the script's objects or functions may
        // change or call them.)
        if (args.some(x => isT(x, 'obj') || isT(x, 'arr') || isT(x, 'fn') || isT(x, 'native') || (isT(x, 'host') && x.proto))) this.unfollowedCall(args);
        const r = this.hostCall(o, key, args, node);
        if (isUnk(r)) this.miss(node, 'host:' + o.name.slice(0, 48) + '.' + key.slice(0, 32));
        return r;
      }
      this.miss(node);
      if (isUnk(f)) this.unfollowedCall(args);
      // (A built-in's method the model does not have: `Object.assign`,
      // `Object.defineProperty`.)
      else if (f === undefined && isT(o, 'native')) { const r = this.unmodelledBuiltin(args, MODEL_GLOBALS.has(o.name) ? o.name + '.' + key : null); if (r !== undefined) return r; }
      return unk(node);
    }

    // A built-in the model does not have (`name`, 'Object.assign', when
    // the call is written so), handed the script's objects or functions.
    // What it writes is what its specification has it write:
    // Object.defineProperty, defineProperties and Reflect.defineProperty
    // the properties they name (`defineOwn`); Object.assign the target's
    // properties its sources hold, Reflect.set the one it names; those
    // that only read (BUILTIN_READS) nothing. Where that cannot be made
    // out (a source or a name not known), and for any other, each object
    // it is handed is not known after. The functions it is handed it may
    // call, any number of times (a reviver, a replacer): `maybeCalls`.
    // Its value: the object for Object's that give it back, else not
    // known (undefined here).
    unmodelledBuiltin(args, name) {
      const fns = [];
      for (const x of args) if (isT(x, 'fn') || isT(x, 'native')) fns.push(x);
      let done = false;
      if (name === 'Object.defineProperty' || name === 'Reflect.defineProperty') done = this.defineOwn(args[0], args[1], args[2]);
      else if (name === 'Object.defineProperties') done = this.defineAll(args[0], args[1]);
      else if (name === 'Object.assign') done = this.assignAll(args[0], args.slice(1));
      else if (name === 'Reflect.set' && args.length === 3 && (isT(args[0], 'obj') || isT(args[0], 'fn')) && !unkKey(args[1])) { this.setProp(args[0], args[1], args[2]); done = true; }
      else if (name === 'Object.freeze' || name === 'Object.seal' || name === 'Object.preventExtensions' || name === 'Reflect.preventExtensions') done = this.restrict(args[0], name.slice(name.indexOf('.') + 1));
      else if (name && BUILTIN_READS.has(name)) done = true;
      if (!done) {
        this.unfollowed++;
        for (const x of args) {
          if (!x || typeof x !== 'object') continue;
          if (x.t === 'arr' || x.t === 'obj' || x.t === 're') this.lose(x);
          else if (!(isT(x, 'fn') || isT(x, 'native'))) this.unfollowedCall([x]);
        }
      }
      this.maybeCalls(fns, 4);
      // (What those of Object give back: the object they were handed.)
      if (done && /^Object\.(?:assign|defineProperty|defineProperties|freeze|seal|preventExtensions)$/.test(name) && args[0] && typeof args[0] === 'object' && !isUnk(args[0])) return args[0];
      return undefined;
    }

    // Functions the engine may call here by itself, any number of times
    // (a built-in's callback, the script's own conversions of a value it
    // does not see): each runs as an arm, on arguments not known (`n`
    // of them, and `arguments` not known), with `this` not known, until a
    // pass changes nothing; past LOOP_PASSES, what they can reach is not
    // known. True when anything known became unknown.
    maybeCalls(fns, n) {
      const arms = [];
      for (const f of fns) {
        if (!(isT(f, 'fn') || isT(f, 'native')) || arms.some(a => a.f === f)) continue;
        const args = [];
        for (let i = 0; i < Math.max(n, isT(f, 'fn') ? f.params.length : 0); i++) args.push(unk(LOST));
        if (n) args.anyLen = true;
        arms.push({ k: 'xcall', f, o: unk(LOST), args, node: this.engineNode });
      }
      if (!arms.length) return false;
      let changed = false;
      for (let i = 0; ; i++) {
        this.branchUnknown(arms, true, this.global);
        if (!this.lastChanged) return changed;
        changed = true;
        if (i >= LOOP_PASSES) {
          for (const a of arms) { let g = a.f; while (g && g.t === 'native' && g.of) g = g.of; this.havoc((g && g.scope) || this.global, true); }
          return true;
        }
      }
    }

    // Object.defineProperty(o, k, d) on an object of the script's: the
    // one property. A data descriptor sets its value; an accessor leaves
    // the property not known, and its getter runs as an arm where the
    // property is read, its setter where it is written (`accessorRun`).
    // A property not writable is not written (`setProp`); one not
    // configurable not deleted; one not enumerable leaves the object's
    // names not listed (`ko`). (`fixed`: what each such property is.)
    // False when it cannot be made out: the object is lost instead.
    defineOwn(o, k, d) {
      if (!(isT(o, 'obj') || isT(o, 'fn')) || unkKey(k)) return false;
      if (!isT(d, 'obj') || d.proto !== undefined || d.fixed || hasMissing(d)) return false;
      const key = this.keyOf(k);
      if (key === '__proto__' || (o.fixed && o.fixed.has(key))) return false;
      const dp = d.p;
      const acc = dp.has('get') || dp.has('set');
      if (acc && (dp.has('value') || dp.has('writable'))) fail();
      const had = o.p.has(key);
      if (o.noExt && !had) return false;
      const flag = (n, dflt) => (dp.has(n) ? truthy(dp.get(n)) : dflt);
      const en = flag('enumerable', had), co = flag('configurable', had);
      const wr = acc ? false : flag('writable', had);
      this.setProp(o, key, acc ? unk(LOST) : dp.has('value') ? dp.get('value') : had ? o.p.get(key) : undefined);
      if (acc || wr !== true || co !== true) {
        if (!o.fixed) o.fixed = new Map();
        this.slots(2);
        o.fixed.set(key, acc ? { get: dp.get('get'), set: dp.get('set') } : wr !== true ? 'data' : 'cfg');
      }
      if (en !== true) { this.touch(o); o.p.ko = true; }
      return true;
    }

    // Object.freeze / seal / preventExtensions: an object's properties
    // not written (freeze) nor deleted (both), and none added (all
    // three); an array not changed at all (`frozen`: what would change it
    // is not followed). (The marks stay where an arm made them: what such
    // a write leaves is then not known, `setProp`.)
    restrict(o, how) {
      if (isT(o, 'arr')) { o.frozen = true; return true; }
      if (!(isT(o, 'obj') || isT(o, 'fn'))) return isPrim(o);
      if (how !== 'preventExtensions') {
        if (!o.fixed) o.fixed = new Map();
        this.slots(o.p.size);
        for (const key of o.p.keys()) {
          const was = o.fixed.get(key);
          if (was === undefined || (was === 'cfg' && how === 'freeze')) o.fixed.set(key, how === 'freeze' ? 'data' : 'cfg');
        }
      }
      o.noExt = true;
      return true;
    }

    // A property made by `defineOwn` with a getter or a setter, read or
    // written: the function runs as an arm (on `recv`), and what it gives
    // is not known. One not known: what it does is not followed.
    accessorRun(f, recv, args, node) {
      if (f === undefined) return;
      if (!(isT(f, 'fn') || isT(f, 'native'))) { this.unfollowedCall(args); if (isT(recv, 'obj') || isT(recv, 'fn')) this.lose(recv); return; }
      this.branchUnknown([{ k: 'xcall', f, o: recv, args, node }], true, this.global);
    }

    // Object.defineProperties(o, props): each of its own names, in order.
    defineAll(o, props) {
      if (!(isT(o, 'obj') || isT(o, 'fn')) || !isT(props, 'obj') || props.proto !== undefined || props.fixed || hasMissing(props)) return false;
      for (const k of ownKeys(props.p)) if (!this.defineOwn(o, k, props.p.get(k))) { this.lose(o); return true; }
      return true;
    }

    // Object.assign(target, …sources): each source's own names, in order,
    // written to the target (`setProp`). A source not known, or one that
    // is not a plain object: the target is lost.
    assignAll(o, srcs) {
      if (!(isT(o, 'obj') || isT(o, 'fn'))) return false;
      for (const x of srcs) {
        if (x === null || x === undefined || x === '') continue;
        if (!isT(x, 'obj') || hasMissing(x)) { this.lose(o); return true; }
        // (Read as the engine reads them: an accessor's getter runs.)
        for (const k of ownKeys(x.p)) this.setProp(o, k, x.fixed ? this.getProp(x, k, this.engineNode) : x.p.get(k));
      }
      return true;
    }

    // A property the engine does not write as a plain one (`defineOwn`),
    // on `o` or what it inherits: 'data' (not writable), 'cfg' (not
    // configurable), `{ get, set }` (an accessor), or null.
    fixedAt(o, key) {
      let i = 0;
      for (let q = o; q && typeof q === 'object' && i < 64; q = q.proto, i++) {
        if (q.fixed && q.fixed.has(key)) return q.fixed.get(key);
        if (q.p instanceof Map && q.p.has(key)) return null;
      }
      return null;
    }

    evNew(node, scope) {
      const c = this.ev(node.callee, scope);
      const args = this.argList(node.args, scope, true);
      const d0 = this.depth;
      try {
        if (isT(c, 'native') && c.ctor) {
          if (this.platform && this.platform.all) { this.miss(node); return unk(node); }
          return c.ctor.call(this, args, node);
        }
        if (isT(c, 'fn')) {
          // Its prototype: the constructor's `prototype` as it is now
          // (one not known: what it inherits is not known).
          const pr = c.p.has('prototype') ? c.p.get('prototype') : this.fnProto(c);
          const o = this.stamp({ t: 'obj', p: new Map(), cls: c, proto: isT(pr, 'obj') ? pr : isUnk(pr) || isT(pr, 'arr') || isT(pr, 'fn') || isT(pr, 'native') || isT(pr, 'host') ? null : undefined });
          const r = this.call(c, o, args, node);
          return (isT(r, 'obj') || isT(r, 'arr')) ? r : o;
        }
        this.miss(node);
        if (isUnk(c)) this.unfollowedCall(args);
        return unk(node);
      } catch (e) {
        this.depth = d0;
        if (isStackError(e)) return unk(node);
        throw e;
      } finally { if (args.held) this.b.release(args.held); }
    }

    getProp(o, k, node) {
      // (One of a few strings: a length they all have.)
      if (isUnk(o) && o.may && k === 'length' && o.may.every(x => typeof x === 'string' && x.length === o.may[0].length)) return o.may[0].length;
      // (Reading a property of a value not known may throw: it may be
      // null.)
      if (isUnk(o)) { this.mayThrow(); this.convMaybe(k); return unk(node); }
      if (unkKey(k)) { if (lostObj(k)) this.convLost(); return unk(node); }
      const key = this.keyOf(k);
      // What a value inherits: its prototype, its constructor; a name a
      // prototype may have been given.
      if (key === '__proto__' || key === 'constructor') {
        const c = typeof o === 'string' ? 'String' : typeof o === 'number' ? 'Number' : typeof o === 'boolean' ? 'Boolean'
          : isT(o, 'arr') ? 'Array' : isT(o, 're') ? 'RegExp' : (isT(o, 'fn') || isT(o, 'native')) && !o.p.has(key) ? 'Function' : null;
        if (c) return key === '__proto__' ? this.protoOf(c) : this.builtins.get(c);
        if (isT(o, 'obj') && !o.p.has(key) && o.proto === undefined) return key === '__proto__' ? this.protoOf('Object') : this.builtins.get('Object');
        if (isT(o, 'obj') && !o.p.has(key) && key === '__proto__') return isT(o.proto, 'obj') ? o.proto : unk(node);
      }
      if (this.platform && key !== 'length' && !/^\d+$/.test(key) && this.builtinChanged(key, protoKind(o))) {
        if (typeof o === 'string' || typeof o === 'number' || typeof o === 'boolean'
          || ((isT(o, 'arr') || isT(o, 'obj') || isT(o, 'fn') || isT(o, 'native') || isT(o, 're')) && !(o.p && o.p.has(key)))) return this.protoValue(key, protoKind(o), node);
      }
      if (typeof o === 'string') {
        if (key === 'length') return o.length;
        if (/^\d+$/.test(key)) return o[+key];
        if (STRING_METHODS.has(key)) return { t: 'native', name: key, fn: (t, a, n) => this.primOn(t, o, key, a, n), p: new Map(), extra: sizeOf(o) };
        return undefined;
      }
      if (isT(o, 'arr')) {
        if (key === 'length') return o.a.length;
        if (/^\d+$/.test(key)) return o.a[+key];
        if (o.p && o.p.has(key)) return o.p.get(key);
        if (ARRAY_METHODS.has(key)) return { t: 'native', name: key, fn: (t, a, n) => this.primOn(t, o, key, a, n), p: new Map() };
        return undefined;
      }
      if (typeof o === 'number') {
        if (key === 'toString' || key === 'toFixed') return { t: 'native', name: key, fn: (t, a, n) => this.primMethod(o, key, a, n), p: new Map() };
        return undefined;
      }
      if (isT(o, 'fn') || isT(o, 'native')) {
        if (o.p.has(key)) { if (o.fixed && typeof o.fixed.get(key) === 'object') { this.accessorRun(o.fixed.get(key).get, o, [], this.engineNode); return unk(node); } return this.maybeRead(o, key, node); }
        if (key === 'prototype' && isT(o, 'native') && this.builtins.get(o.name) === o) return this.protoOf(o.name);
        if (key === 'prototype' && isT(o, 'fn') && !o.arrow) return this.fnProto(o);
        if (key === 'call') return { t: 'native', name: 'call', fn: (t, a, n) => this.call(o, a[0], a.slice(1), n), p: new Map(), of: o };
        if (key === 'apply') return { t: 'native', name: 'apply', fn: (t, a, n) => this.call(o, a[0], isT(a[1], 'arr') ? a[1].a : [], n), p: new Map(), of: o };
        if (key === 'bind') {
          return {
            t: 'native', name: 'bind', p: new Map(), of: o,
            fn: (t, a) => {
              let extra = 0;
              for (const x of a) { extra += sizeOf(x); if (x && typeof x === 'object' && (x.t === 'fn' || x.t === 'native')) this.escape(x, null); }
              return { t: 'native', name: 'bound', bound: true, fn: (t2, a2, n2) => this.call(o, a[0], a.slice(1).concat(a2), n2), p: new Map(), of: o, args: a, extra };
            },
          };
        }
        if (key === 'length') return isT(o, 'fn') ? o.params.length : 0;
        if (key === 'name') return o.name || '';
        if (key === 'toString') return { t: 'native', name: 'toString', fn: () => (isT(o, 'fn') ? this.fnSource(o) : this.toPrim(o, 'string')), p: new Map(), of: o };
        return undefined;
      }
      if (isT(o, 'obj')) {
        if (o.p.has(key)) { if (o.fixed && typeof o.fixed.get(key) === 'object') { this.accessorRun(o.fixed.get(key).get, o, [], this.engineNode); return unk(node); } return this.maybeRead(o, key, node); }
        // Inherited from the prototype `new` gave it (and from that one's).
        if (o.proto !== undefined) {
          let q = o.proto;
          for (let i = 0; q !== undefined; i++, q = q.proto) {
            if (!isT(q, 'obj') || i > 64) return unk(node);
            // (One the prototype may not have: it, or what is further up.)
            if (q.p.has(key)) {
              if (q.fixed && typeof q.fixed.get(key) === 'object') { this.accessorRun(q.fixed.get(key).get, o, [], this.engineNode); return unk(node); }
              const v = q.p.get(key); if (maybeMissing(v)) return unk(node); return v;
            }
            if (key === 'constructor' && q.ctorOf) return q.ctorOf;
          }
          if (key === 'constructor') return this.builtins.get('Object');
        }
        if (key === 'hasOwnProperty') return { t: 'native', name: key, fn: (t, a) => { const k2 = toStr(a[0]); if (maybeMissing(o.p.get(k2))) fail(); return o.p.has(k2); }, p: new Map() };
        // (What every object inherits: there, but not followed here.)
        if (INHERITED.has(key)) return unk(node);
        return undefined;
      }
      if (isT(o, 'host')) { if (!o.p.has(key)) return this.hostGet(o, key, node); const v = o.p.get(key); return maybeMissing(v) ? unk(node) : v; }
      if (isT(o, 're')) {
        if (key === 'source') return o.src;
        if (key === 'lastIndex') return o.re.lastIndex;
        if (key === 'flags') return o.flags.split('').sort().join('');
        const flag = RE_FLAGS[key];
        if (flag) return o.flags.includes(flag);
        if (key === 'exec' || key === 'test') return { t: 'native', name: key, fn: (t, a, n) => this.primMethod(o, key, a, n), p: new Map() };
        return unk(node);
      }
      if (o === null || o === undefined) fail();
      return unk(node);
    }

    // A string's or an array's method called on `t` (`[].shift.call(x)`,
    // `''.slice.call(s)`; called as a method, `t` is `o`). On something
    // else than a string or an array, not followed: a method that changes
    // its array may have changed it.
    primOn(t, o, key, a, node) {
      const self = t === undefined || t === null ? o : t;
      if (typeof self === 'string' || isT(self, 'arr')) return this.primMethod(self, key, a, node);
      this.miss(node, 'call:' + key.slice(0, 32));
      if (isT(o, 'arr') && !ARRAY_PURE.has(key) && self && typeof self === 'object') { if (isT(self, 'obj')) this.lose(self); else this.unfollowedCall([self]); }
      this.unfollowedCall(a);
      return unk(node);
    }

    // An own property of an object or a function, as read: one an arm may
    // not have made (`MISSING`) is `undefined` there, unless something
    // under that name is inherited (a prototype, a built-in's name).
    maybeRead(o, key, node) {
      const v = o.p.get(key);
      if (!maybeMissing(v)) return v;
      const kind = isT(o, 'obj') ? 'Object' : 'Function';
      if (INHERITED.has(key) || (kind === 'Function' && FN_OWN.has(key)) || (this.platform && this.builtinChanged(key, kind))
        || (isT(o, 'obj') && o.proto !== undefined && inheritsNames(o))) return unk(node);
      if (!v.may) return unk(node);
      const out = [];
      for (const x of v.may) { const y = x === MISSING ? undefined : x; if (!out.some(z => Object.is(z, y))) out.push(y); }
      return out.length === 1 ? out[0] : { t: 'unk', node, may: out };
    }

    // ── Built-in methods of strings, arrays, numbers ──

    primMethod(o, key, a, node) {
      if (this.platform && this.builtinChanged(key, protoKind(o))) { this.miss(node, 'changed:' + key.slice(0, 32)); return unk(node); }
      if (a.some(x => isUnk(x) || isT(x, 'part'))) {
        // An array it would change is not known now; a function not known
        // it would call is a call not followed. The arguments it converts
        // may have been converted (a `valueOf` of the script's runs).
        if (isT(o, 'arr') && MUTATING.has(key)) this.lose(o);
        if (CALLS_BACK.has(key)) this.unfollowedCall(a);
        for (const x of a) this.convMaybe(x);
        return unk(node);
      }
      let r;
      const d0 = this.depth;
      try { r = this.prim0(o, key, a, node); } catch (e) {
        this.depth = d0;
        // (An array method not followed may have changed the array.)
        if (e === FAIL && isT(o, 'arr') && !ARRAY_PURE.has(key)) this.lose(o);
        if (isStackError(e)) return unk(node);
        throw e;
      }
      // A method on a long string or array may have taken a while (the
      // engine flattens a string built by `+` the first time it is read):
      // the clock is read after it.
      let len = typeof o === 'string' ? o.length : isT(o, 'arr') ? o.a.length : 0;
      for (const x of a) if (typeof x === 'string' && x.length > len) len = x.length;
      if (len >= 4096) this.b.check();
      return r;
    }

    // `a.sort(cmp)` not followed: the array is not known after, and the
    // comparator runs as the engine's callbacks do (`maybeCalls`).
    sortWith(o, cmp) {
      this.lose(o);
      if (isT(cmp, 'fn') || isT(cmp, 'native')) this.maybeCalls([cmp], 2);
      else this.unfollowedCall([cmp]);
    }

    prim0(o, key, a, node) {
      const b = this.b;
      if (typeof o === 'number') {
        if (key === 'toString') { const r = a[0] === undefined ? 10 : toNum(a[0]); if (!(r >= 2 && r <= 36)) fail(); return o.toString(r); }
        if (key === 'toFixed') return o.toFixed(Math.max(0, Math.min(20, toNum(a[0]) || 0)));
        fail();
      }
      if (typeof o === 'string') {
        const L = o.length;
        const cut = (r) => { b.work(r.length); return own(r, L); };
        switch (key) {
          case 'charAt': return o.charAt(toNum(a[0]) || 0);
          case 'charCodeAt': return o.charCodeAt(a[0] === undefined ? 0 : toNum(a[0]));
          case 'codePointAt': { const v = o.codePointAt(toNum(a[0]) || 0); return v === undefined ? undefined : v; }
          case 'substr': return cut(o.substr(toNum(a[0]) || 0, a[1] === undefined ? undefined : toNum(a[1])));
          case 'substring': return cut(o.substring(toNum(a[0]) || 0, a[1] === undefined ? undefined : toNum(a[1])));
          case 'slice': return cut(o.slice(toNum(a[0]) || 0, a[1] === undefined ? undefined : toNum(a[1])));
          case 'indexOf': case 'includes': {
            const p = toStr(a[0]);
            const from = Math.max(0, Math.min(L, toNum(a[1]) || 0));
            const at = o.indexOf(p, from);
            b.work((at < 0 ? L : at) - from + p.length);
            return key === 'indexOf' ? at : at >= 0;
          }
          case 'lastIndexOf': { const p = toStr(a[0]); b.work(L + p.length); return ScriptEval.lastIndex(o, p, a[1] === undefined ? undefined : toNum(a[1])); }
          case 'startsWith': case 'endsWith': {
            // (Where it looks: the second argument, converted.)
            const p = toStr(a[0]);
            const at = a[1] === undefined ? undefined : toNum(a[1]);
            b.work(p.length);
            return key === 'startsWith' ? o.startsWith(p, at) : o.endsWith(p, at);
          }
          case 'toUpperCase': case 'toLocaleUpperCase': b.work(L); return o.toUpperCase();
          case 'toLowerCase': case 'toLocaleLowerCase': b.work(L); return o.toLowerCase();
          case 'trim': return cut(o.trim());
          case 'trimStart': case 'trimLeft': return cut(o.trimStart());
          case 'trimEnd': case 'trimRight': return cut(o.trimEnd());
          case 'toString': case 'valueOf': return o;
          case 'concat': { let s = o; for (const x of a) { const t = toStr(this.toPrim(x, 'string')); if (s.length + t.length > b.maxString) fail(); s += t; } return s; }
          case 'repeat': { const n = toNum(a[0]); if (!(n >= 0) || L * n > b.maxString) fail(); b.work(L * n); return o.repeat(n); }
          case 'padStart': case 'padEnd': {
            const n = toNum(a[0]);
            if (!(n >= 0) || n > b.maxString) fail();
            const f = a[1] === undefined ? ' ' : toStr(a[1]);
            b.work(n + f.length);
            return key === 'padStart' ? o.padStart(n, f) : o.padEnd(n, f);
          }
          case 'split': {
            b.work(L);
            const lim = a[1] === undefined ? undefined : toNum(a[1]) >>> 0;
            let parts;
            if (a[0] === undefined) parts = lim === 0 ? [] : [o];
            else if (isT(a[0], 're')) parts = this.reSplit(o, a[0], lim);
            else parts = o.split(toStr(a[0]), lim);
            if (parts.length > MAX_ARRAY) fail();
            return this.newArr(L > 1024 ? parts.map(x => (typeof x === 'string' ? own(x, L) : x)) : parts);
          }
          case 'replace': case 'replaceAll': return this.strReplace(o, a[0], a[1], key === 'replaceAll', node);
          case 'match': {
            if (!isT(a[0], 're')) fail();
            const re = a[0];
            // (A global expression's `lastIndex` ends at 0; a sticky one's
            // course is not followed.)
            if (re.re.sticky) fail();
            if (re.re.global) this.touch(re);
            const m = this.regexCall(re, o, () => o.match(re.re));
            if (!m) return null;
            if (m.length > MAX_ARRAY) fail();
            const r = this.newArr(Array.from(m, x => (typeof x === 'string' ? own(x, L) : x)));
            // (One match: where, in what, and its named groups, none here.)
            if (!re.re.global) r.p = new Map([['index', m.index], ['input', o], ['groups', undefined]]);
            return r;
          }
          default: this.miss(node, 'String#' + key.slice(0, 32)); fail();
        }
      }
      if (isT(o, 'arr')) {
        const arr = o.a;
        // (A frozen array, changed: the engine throws, or leaves it.)
        if (o.frozen && MUTATING.has(key)) { this.lose(o); fail(); }
        if ((this.writes || this.journal || this.retJs.length) && MUTATING.has(key)) this.touch(o);
        // (`arguments` changed in bulk: the parameters it aliases.)
        if (o.alias && MUTATING.has(key)) this.aliasWrite(o, -1);
        switch (key) {
          case 'join': return joinArr(o, a[0] === undefined ? ',' : toStr(a[0]));
          case 'reverse': b.work(arr.length); arr.reverse(); return o;
          case 'sort': {
            // Without a comparator, the engine's: the items as strings, by
            // code unit, stable, `undefined` last. Items not known, or
            // objects (their `toString` may be the script's): not known.
            // A comparator: not run (how often and on what the engine
            // calls it is its own), the array not known after.
            if (a.length && a[0] !== undefined) { this.sortWith(o, a[0]); fail(); }
            // (Objects: their `toString`, which may be the script's, runs.)
            if (arr.some(x => (x !== null && typeof x === 'object'))) { this.lose(o); this.convLost(); fail(); }
            for (let i = 0; i < arr.length; i++) if (!(i in arr)) { this.lose(o); fail(); }
            b.work(arr.length * Math.max(1, Math.ceil(Math.log2(arr.length + 1))) * 4);
            const keyed = arr.map((x, i) => ({ x, k: x === undefined ? null : toStr(x), i }));
            keyed.sort((p, q) => (p.k === null ? (q.k === null ? p.i - q.i : 1) : q.k === null ? -1 : p.k < q.k ? -1 : p.k > q.k ? 1 : p.i - q.i));
            for (let i = 0; i < arr.length; i++) arr[i] = keyed[i].x;
            return o;
          }
          case 'push': for (const x of a) { if (arr.length >= MAX_ARRAY) fail(); this.slots(1); this.store(undefined, x); arr.push(x); } return arr.length;
          case 'pop': return arr.pop();
          case 'shift': b.work(arr.length >>> 4); return arr.shift();
          case 'unshift': {
            if (arr.length + a.length > MAX_ARRAY) fail();
            b.work(arr.length + a.length);
            this.slots(a.length);
            for (const x of a) this.store(undefined, x);
            const tail = arr.splice(0, arr.length);
            for (const x of a) arr.push(x);
            for (const x of tail) arr.push(x);
            return arr.length;
          }
          case 'slice': b.work(arr.length); return this.newArr(arr.slice(a[0] === undefined ? 0 : toNum(a[0]), a[1] === undefined ? undefined : toNum(a[1])));
          case 'splice': {
            b.work(arr.length + a.length);
            const ins = a.slice(2);
            if (ins.length > 4096 || arr.length + ins.length > MAX_ARRAY) fail();
            this.slots(ins.length);
            for (const x of ins) this.store(undefined, x);
            const rem = arr.splice.apply(arr, [toNum(a[0]) || 0, a[1] === undefined ? arr.length : toNum(a[1])].concat(ins));
            return this.newArr(rem);
          }
          case 'concat': {
            const out = arr.slice();
            for (const x of a) {
              if (isT(x, 'arr')) { if (out.length + x.a.length > MAX_ARRAY) fail(); for (const y of x.a) out.push(y); } else out.push(x);
              if (out.length > MAX_ARRAY) fail();
            }
            return this.newArr(out);
          }
          case 'indexOf': case 'includes': {
            // Each item compared; a long string the same length as the one
            // looked for is read to the end.
            let w = arr.length;
            const t = a[0];
            if (typeof t === 'string' && t.length > 256) for (const x of arr) if (typeof x === 'string' && x.length === t.length) w += t.length;
            b.work(w);
            // (Where it starts: the second argument, converted.)
            const from = a[1] === undefined ? undefined : toNum(a[1]);
            return key === 'indexOf' ? arr.indexOf(t, from) : arr.includes(t, from);
          }
          case 'toString': return joinArr(o, ',');
          case 'map': case 'forEach': case 'filter': case 'reduce': case 'some': case 'every': case 'find': {
            const f = a[0];
            if (!isT(f, 'fn') && !isT(f, 'native')) fail();
            // (`this` in the callback: the second argument, an object; a
            // primitive there is not followed.)
            const thisArg = key === 'reduce' ? undefined : a[1];
            if (thisArg !== undefined && !isT(thisArg, 'obj') && !isT(thisArg, 'arr') && !isT(thisArg, 'fn')) fail();
            // What `map` and `filter` collect is counted as it comes.
            // (As the engine: over the length it had at the start, holes
            // passed over except by `find`; `map` keeps them.)
            const out = [];
            const len = arr.length;
            let i = 0, acc, lostAnswer = false;
            if (key === 'reduce') {
              if (a.length > 1) acc = a[1];
              else { while (i < len && !(i in arr)) i++; if (i >= len) fail(); acc = arr[i++]; }
            }
            for (; i < len; i++) {
              b.tick(1);
              if (key !== 'find' && !(i in arr)) { if (key === 'map') { if (out.length >= MAX_ARRAY) fail(); this.slots(1); out.length++; } continue; }
              if (key === 'reduce') { acc = this.call(f, undefined, [acc, arr[i], i, o], node); continue; }
              const r = this.call(f, thisArg, [arr[i], i, o], node);
              const yes = key === 'map' || key === 'forEach' ? false : truthy(r);
              // A callback's answer not known: the result is not known.
              // `filter` calls it on every item still; `some`, `every` and
              // `find` may call it on the rest or not (`maybeCalls`).
              if (yes === null) {
                if (key === 'filter') { lostAnswer = true; continue; }
                if (i + 1 < len) this.maybeCalls([f], 3);
                return unk(node);
              }
              if (key === 'map' || (key === 'filter' && yes)) {
                const x = key === 'map' ? r : arr[i];
                if (out.length >= MAX_ARRAY) fail();
                this.slots(1);
                this.store(undefined, x);
                out.push(x);
              } else if (key === 'some' && yes) return true;
              else if (key === 'every' && !yes) return false;
              else if (key === 'find' && yes) return arr[i];
            }
            if (lostAnswer) return unk(node);
            if (key === 'map' || key === 'filter') { this.slots(8); return this.stamp({ t: 'arr', a: out }); }
            if (key === 'reduce') return acc;
            if (key === 'some') return false;
            if (key === 'every') return true;
            return undefined;
          }
          default: this.miss(node, 'Array#' + key.slice(0, 32)); fail();
        }
      }
      if (isT(o, 're')) {
        // A global or sticky expression starts where the last match ended
        // and moves `lastIndex` on (or back to 0), as the engine does.
        if (key === 'test' || key === 'exec') {
          const s = toStr(a[0]);
          const g = o.re.global || o.re.sticky;
          if (g) this.touch(o);
          const m = this.regexCall(o, s, () => o.re.exec(s));
          if (key === 'test') return !!m;
          if (!m) return null;
          const r = this.newArr(Array.from(m, x => (typeof x === 'string' ? own(x, s.length) : x)));
          r.p = new Map([['index', m.index], ['input', s], ['groups', undefined]]);
          return r;
        }
        fail();
      }
      fail();
      return null;
    }

    reSplit(s, r, lim) {
      const parts = this.regexCall(r, s, () => s.split(r.re, lim), true);
      if (parts.length > MAX_ARRAY) fail();
      return parts;
    }

    // `replace` / `replaceAll`. With a regular expression the matches are
    // walked here (one global pass of the engine, its cost checked first),
    // and the text is built here, so it never grows past the longest
    // string: a replacement such as "$'$'" repeats the rest of the subject
    // for every match.
    strReplace(s, pat, rep, all, node) {
      const b = this.b;
      b.work(s.length);
      const fnRep = isT(rep, 'fn') || isT(rep, 'native');
      if (!isT(pat, 're')) {
        const p = toStr(pat);
        if (fnRep) {
          // A replacer function, on the first match.
          const at = s.indexOf(p);
          if (at < 0) return s;
          const r = toStr(this.toPrim(this.call(rep, undefined, [p, at, s], node), 'string'));
          if (s.length - p.length + r.length > b.maxString) fail();
          return s.slice(0, at) + r + s.slice(at + p.length);
        }
        const r = toStr(this.toPrim(rep, 'string'));
        if (!all) { const at = s.indexOf(p); if (at < 0) return s; if (s.length - p.length + r.length > b.maxString) fail(); return s.slice(0, at) + r + s.slice(at + p.length); }
        const parts = s.split(p);
        if (s.length + (parts.length - 1) * (r.length - p.length) > b.maxString) fail();
        b.work(s.length + (parts.length - 1) * r.length);
        return parts.join(r);
      }
      if (all && !pat.flags.includes('g')) fail();
      // A global expression's `lastIndex` ends at 0; a sticky one's course
      // is not followed.
      if (pat.re.sticky) fail();
      if (pat.re.global) { this.touch(pat); pat.re.lastIndex = 0; }
      const r = fnRep ? null : toStr(this.toPrim(rep, 'string'));
      const global = pat.flags.includes('g') || all;
      // A plain replacement that cannot outgrow the longest string: the
      // engine's own replace.
      if (!fnRep && r.indexOf('$') < 0 && s.length + (s.length + 1) * r.length <= b.maxString) {
        return this.regexCall(pat, s, () => s.replace(pat.re, r));
      }
      this.regexWithin(pat, s);
      const lr = safeRegex(pat.re.source, pat.re.flags.includes('g') ? pat.re.flags : pat.re.flags + 'g');
      if (!lr || !lr.ok) fail();
      const local = lr.regex;
      local.lastIndex = 0;
      let out = '', last = 0, n = 0, m;
      const add = (t) => { if (out.length + t.length > b.maxString) fail(); out += t; };
      while ((m = local.exec(s)) !== null) {
        b.tick(1 + (m[0].length >>> 6));
        add(s.slice(last, m.index));
        if (fnRep) add(toStr(this.toPrim(this.call(rep, undefined, Array.from(m).concat([m.index, s]), node), 'string')));
        else add(expandReplacement(r, m, s, b));
        last = m.index + m[0].length;
        if (m[0] === '') local.lastIndex++;
        if (!global || ++n > 1e6) break;
      }
      b.check();
      add(s.slice(last));
      return out;
    }

    // ── Host objects ──

    hostGet(o, key, node) {
      // `Array.prototype.push`, `String.prototype.slice`: the method, on
      // whatever it is called on (`.call(b, …)`, `.apply(a, …)`).
      if ((o.name === 'prototype:Array' && (MUTATING.has(key) || ARRAY_PURE.has(key))) || (o.name === 'prototype:String' && STRING_METHODS.has(key))) {
        const empty = o.name === 'prototype:Array' ? { t: 'arr', a: [] } : '';
        return { t: 'native', name: key, fn: (t, a, n) => this.primOn(t === undefined || t === null ? o : t, empty, key, a, n), p: new Map() };
      }
      if (o.name === 'activexobject:msxml2.domdocument' || o.name === 'dom-element') {
        if (key === 'nodeTypedValue' && o.name === 'dom-element') return this.domValue(o);
      }
      if (o.name === 'window' || o.name === 'global') return this.getVar(key, this.global, node);
      return unk(node);
    }


    hostCall(o, key, args, node) {
      const n = o.name;
      if ((n === 'wscript' && key === 'CreateObject') || (n === 'window' && key === 'ActiveXObject')) {
        if (typeof args[0] === 'string') return this.newHost('activexobject:' + args[0].toLowerCase());
        return unk(node);
      }
      if (/^activexobject:(?:msxml2\.domdocument(?:\.\d\.0)?|microsoft\.xmldom)$/.test(n) && key === 'createElement') return this.newHost('dom-element');
      if (n === 'activexobject:adodb.stream') return this.streamCall(o, key, args, node);
      if (n === 'console') return undefined;
      return unk(node);
    }

    newHost(name) { return { t: 'host', name, p: new Map() }; }

    domValue(o) {
      const dt = String(o.p.get('dataType') || o.p.get('datatype') || '').toLowerCase();
      const t = o.p.get('text');
      if (typeof t !== 'string' || dt !== 'bin.base64') fail();
      this.b.work(t.length);
      const bytes = b64decode(t);
      if (!bytes) fail();
      return { t: 'bytes', b: bytes };
    }

    // ADODB.Stream: what it holds (`_buf`) is followed through `Write` of
    // known bytes; a call that may change it otherwise leaves it unknown.
    streamCall(o, key, args, node) {
      const b0 = o.p.get('_buf');
      if (key === 'Open' || key === 'Close' || key === 'SaveToFile') return undefined;
      if ((b0 !== undefined && !(b0 instanceof Uint8Array)) || (key !== 'ReadText' && !(key === 'Write' && isT(args[0], 'bytes')))) {
        if (key === 'ReadText') fail();
        this.setProp(o, '_buf', unk(node));
        return unk(node);
      }
      const buf = b0 || new Uint8Array(0);
      if (key === 'Write') {
        // Each write copies what the stream holds: work, and the stream's
        // buffer grows where it is kept.
        if (buf.length + args[0].b.length > this.b.maxString) fail();
        this.b.work(buf.length + args[0].b.length);
        const nb = new Uint8Array(buf.length + args[0].b.length); nb.set(buf); nb.set(args[0].b, buf.length);
        this.setProp(o, '_buf', nb);
        return undefined;
      }
      if (key === 'ReadText') {
        const p0 = o.p.get('Position'), c0 = o.p.get('Charset');
        if ((p0 !== undefined && typeof p0 !== 'number') || (c0 !== undefined && typeof c0 !== 'string')) fail();
        const pos = Number(p0 || 0);
        const bytes = buf.subarray(pos);
        this.b.work(bytes.length);
        const cs = String(c0 || 'unicode').toLowerCase();
        if (/^(?:unicode|utf-16|utf-16le)$/.test(cs)) return new TextDecoder('utf-16le').decode(bytes.length & 1 ? bytes.subarray(0, bytes.length - 1) : bytes);
        if (cs === 'utf-8') return new TextDecoder('utf-8').decode(bytes);
        return latin1(bytes);
      }
      return unk(node);
    }

    // ── The global object ──

    installGlobals() {
      const g = this.global.vars;
      const nat = (name, fn, extra) => Object.assign({ t: 'native', name, fn, p: new Map() }, extra || {});
      const self = this;
      const String_ = nat('String', (t, a) => (a.length ? toStr(self.toPrim(a[0], 'string')) : ''), { ctor: (a) => (a.length ? toStr(self.toPrim(a[0], 'string')) : '') });
      String_.p.set('fromCharCode', nat('fromCharCode', (t, a, node) => {
        if (a.some(x => isUnk(x) || isT(x, 'part'))) return unk(node);
        if (a.length > self.b.maxString) fail();
        self.b.work(a.length);
        let s = '';
        for (let i = 0; i < a.length; i += 8192) s += String.fromCharCode.apply(null, a.slice(i, i + 8192).map(x => toNum(self.toPrim(x)) & 0xFFFF));
        return s;
      }));
      String_.p.set('fromCodePoint', nat('fromCodePoint', (t, a, node) => {
        if (a.some(x => isUnk(x) || isT(x, 'part'))) return unk(node);
        if (a.length > self.b.maxString) fail();
        self.b.work(a.length);
        let s = '';
        try { for (let i = 0; i < a.length; i += 8192) s += String.fromCodePoint.apply(null, a.slice(i, i + 8192).map(x => toNum(x))); } catch (_) { fail(); }
        if (s.length > self.b.maxString) fail();
        return s;
      }));
      g.set('String', String_);
      const Array_ = nat('Array', (t, a) => {
        if (a.length === 1 && typeof a[0] === 'number') {
          if (!(a[0] >= 0 && a[0] <= MAX_ARRAY && Number.isInteger(a[0]))) fail();
          return self.newArr(new Array(a[0]).fill(undefined));
        }
        return self.newArr(a.slice());
      });
      Array_.ctor = (a) => Array_.fn(null, a);
      Array_.p.set('isArray', nat('isArray', (t, a) => isT(a[0], 'arr')));
      // (A hole becomes undefined; a function given is called on each.)
      Array_.p.set('from', nat('from', (t, a, node) => {
        if (typeof a[0] === 'string' && a[0].length > MAX_ARRAY) fail();
        const src = typeof a[0] === 'string' ? Array.from(a[0]) : isT(a[0], 'arr') ? Array.from(a[0].a) : null;
        if (!src) fail();
        self.b.work(src.length);
        if (a.length < 2 || a[1] === undefined) return self.newArr(src);
        if (!(isT(a[1], 'fn') || isT(a[1], 'native'))) fail();
        const out = [];
        for (let i = 0; i < src.length; i++) out.push(self.call(a[1], a[2], [src[i], i], node));
        return self.newArr(out);
      }));
      g.set('Array', Array_);
      const Math_ = { t: 'obj', p: new Map() };
      // (Numbers known within bounds, `ivOf`: a function that never goes
      // down gives the bounds of its value at each end; `abs` and `pow`
      // their own; the others, a value not known.)
      const mathIv = (k, a, node) => {
        if (!a.length || !a.every(x => ivOf(x) && (!isUnk(x) || x.iv))) return unk(node);
        const x = ivOf(a[0]);
        switch (k) {
          case 'floor': case 'ceil': case 'round': case 'trunc': case 'sign': case 'sqrt': return ivUp(Math[k], x, node);
          case 'abs': return x[0] >= 0 ? ivUp(Math.abs, x, node) : x[1] <= 0 ? ivMake(-x[1], -x[0], node) : ivMake(0, Math.max(-x[0], x[1]), node);
          case 'min': case 'max': {
            self.b.work(a.length);
            let lo = k === 'min' ? Infinity : -Infinity, hi = lo;
            for (const v of a) { const y = ivOf(v); lo = Math[k](lo, y[0]); hi = Math[k](hi, y[1]); }
            return ivMake(lo, hi, node);
          }
          case 'pow': {
            // (A power an integer the script gave, as `x * x`: its sign by
            // the bounds; the engine's `pow` may be off in its last place.)
            const y = ivOf(a[1]);
            const n = y && y[0] === y[1] ? y[0] : NaN;
            if (!Number.isInteger(n) || Math.abs(n) > 64 || isUnk(a[1])) return unk(node);
            if (n === 0) return 1;
            if (n < 0 && x[0] <= 0 && x[1] >= 0) return unk(node);
            const p0 = Math.pow(x[0], n), p1 = Math.pow(x[1], n);
            let lo = Math.min(p0, p1), hi = Math.max(p0, p1);
            if (n % 2 === 0 && x[0] < 0 && x[1] > 0) lo = 0;
            // (A zero is exact: `pow(±0, n)`.)
            const wl = lo === 0 ? [lo, lo] : ivOf(approxNum(lo, undefined, node)), wh = hi === 0 ? [hi, hi] : ivOf(approxNum(hi, undefined, node));
            if (!wl || !wh) return unk(node);
            return ivMake(wl[0], wh[1], node);
          }
          default: return unk(node);
        }
      };
      // Each converts the arguments it takes (`MATH_ARITY`; `min` and
      // `max` all), in order, and no more: the others are evaluated, as
      // the engine does, and left. One not known leaves the conversion of
      // those after it maybe run (`convMaybe`: a `valueOf` there runs in
      // the engine).
      const taken = (k, a) => (MATH_ARITY[k] === undefined ? a : a.slice(0, MATH_ARITY[k]));
      const unkArgs = (a, node) => { for (const x of a) self.convMaybe(x); return unk(node); };
      for (const k of ['floor', 'ceil', 'round', 'abs', 'min', 'max', 'pow', 'sqrt', 'trunc', 'sign']) {
        Math_.p.set(k, nat(k, (t, all, node) => {
          const a = taken(k, all);
          if (a.some(isUnk)) { const r = mathIv(k, a, node); return isUnk(r) && !r.iv ? unkArgs(a, node) : r; }
          if (k === 'min' || k === 'max') {
            self.b.work(a.length);
            let r = k === 'min' ? Infinity : -Infinity;
            for (const x of a) r = Math[k](r, toNum(x));
            return r;
          }
          return Math[k](toNum(a[0]), toNum(a[1]));
        }));
      }
      // sin, cos, atan2 and log are approximated by each engine: the
      // results ECMAScript fixes are exact (NaN, the infinities, the zeros
      // it names, log(1)); any other, bounds (`approxNum`).
      const approx = (k, f) => Math_.p.set(k, nat(k, (t, all, node) => {
        const a = taken(k, all);
        if (a.some(isUnk)) return unkArgs(a, node);
        const x = toNum(self.toPrim(a[0], 'number'));
        return f(x, a.length > 1 ? toNum(self.toPrim(a[1], 'number')) : NaN, node);
      }));
      approx('sin', (x, _, node) => (x === 0 || !Number.isFinite(x) ? Math.sin(x) : approxNum(Math.sin(x), x, node)));
      approx('cos', (x, _, node) => (!Number.isFinite(x) ? NaN : x === 0 ? 1 : approxNum(Math.cos(x), x, node)));
      approx('log', (x, _, node) => (x !== x || x <= 0 || x === 1 || x === Infinity ? Math.log(x) : approxNum(Math.log(x), undefined, node)));
      approx('atan2', (y, x, node) => {
        if (y !== y || x !== x) return NaN;
        // (y a zero, x positive or +0; y finite, x +Infinity: a zero of
        // y's sign.)
        if ((y === 0 && (x > 0 || Object.is(x, 0))) || (Number.isFinite(y) && x === Infinity)) return y < 0 || Object.is(y, -0) ? -0 : 0;
        return approxNum(Math.atan2(y, x), undefined, node);
      });
      Math_.p.set('random', nat('random', (t, a, node) => unk(node)));
      // (The constants are the Number values ECMAScript names: exact.)
      for (const k of ['PI', 'E', 'LN10', 'LN2', 'LOG10E', 'LOG2E', 'SQRT1_2', 'SQRT2']) Math_.p.set(k, Math[k]);
      g.set('Math', Math_);
      const text = (v, hint) => { const x = toStr(self.toPrim(v, hint || 'string')); self.b.work(x.length); return x; };
      // (As the Math functions: the arguments each takes, no more.)
      g.set('parseInt', nat('parseInt', (t, all, node) => { const a = all.slice(0, 2); if (a.some(isUnk)) return unkArgs(a, node); return parseInt(text(a[0]), a[1] === undefined ? undefined : toNum(a[1])); }));
      g.set('parseFloat', nat('parseFloat', (t, all, node) => { if (isUnk(all[0])) return unk(node); return parseFloat(text(all[0])); }));
      g.set('isNaN', nat('isNaN', (t, a, node) => (isUnk(a[0]) ? (a[0].iv ? false : unk(node)) : isNaN(toNum(isPrim(a[0]) ? a[0] : self.toPrim(a[0], 'number'))))));
      g.set('isFinite', nat('isFinite', (t, a, node) => (isUnk(a[0]) ? (a[0].iv ? true : unk(node)) : isFinite(toNum(isPrim(a[0]) ? a[0] : self.toPrim(a[0], 'number'))))));
      g.set('Number', nat('Number', (t, a, node) => (isUnk(a[0]) ? unk(node) : !a.length ? 0 : toNum(isPrim(a[0]) ? a[0] : self.toPrim(a[0], 'number')))));
      g.set('Boolean', nat('Boolean', (t, a, node) => (isUnk(a[0]) ? unk(node) : !!truthy(a[0]))));
      // A function of one string; what it returns may be several times
      // longer (`escape`, `encodeURI`: up to nine characters for one).
      const strFn = (name, f) => nat(name, (t, all, node) => {
        const a = all.slice(0, 1);
        if (a.some(x => isUnk(x) || isT(x, 'part'))) return unk(node);
        const s = toStr(self.toPrim(a[0], 'string'));
        self.b.work(s.length * 2);
        let r;
        try { r = f(s); } catch (e) { if (e === FAIL) throw e; fail(); }
        if (r.length > self.b.maxString) fail();
        self.b.work(r.length);
        return r;
      });
      g.set('unescape', strFn('unescape', s => s.replace(/%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})/g, (m, u, h) => String.fromCharCode(parseInt(u || h, 16)))));
      g.set('escape', strFn('escape', s => escape(s)));
      g.set('decodeURIComponent', strFn('decodeURIComponent', s => decodeURIComponent(s)));
      g.set('decodeURI', strFn('decodeURI', s => decodeURI(s)));
      g.set('encodeURIComponent', strFn('encodeURIComponent', s => encodeURIComponent(s)));
      g.set('encodeURI', strFn('encodeURI', s => encodeURI(s)));
      g.set('atob', strFn('atob', s => { const b = b64decode(s); if (!b) throw new Error('b64'); return latin1(b); }));
      g.set('btoa', strFn('btoa', s => { if (/[^\x00-\xff]/.test(s)) throw new Error('latin1'); if (s.length / 3 * 4 > self.b.maxString) fail(); return b64encode(s); }));
      const Fn = nat('Function', (t, a, node) => self.makeFunctionFromStrings(a, node));
      Fn.ctor = (a, node) => self.makeFunctionFromStrings(a, node);
      g.set('Function', Fn);
      const timer = (name) => nat(name, (t, a, node) => {
        if (typeof a[0] === 'string') self.runLayer(node, a[0], name, self.global, true);
        else if (isT(a[0], 'fn') || isT(a[0], 'native')) self.call(a[0], undefined, a.slice(2), node);
        else self.unfollowedCall(a);
        return 1;
      });
      g.set('setTimeout', timer('setTimeout'));
      g.set('setInterval', timer('setInterval'));
      const Ax = nat('ActiveXObject', (t, a, node) => unk(node));
      Ax.ctor = (a, node) => (typeof a[0] === 'string' ? self.newHost('activexobject:' + a[0].toLowerCase()) : unk(node));
      g.set('ActiveXObject', Ax);
      g.set('GetObject', nat('GetObject', (t, a, node) => (typeof a[0] === 'string' ? self.newHost('getobject:' + a[0].toLowerCase()) : unk(node))));
      g.set('WScript', this.newHost('wscript'));
      g.set('document', this.newHost('document'));
      g.set('console', this.newHost('console'));
      const win = this.newHost('window');
      this.globalObj = win;
      g.set('window', win);
      g.set('self', win);
      g.set('globalThis', win);
      g.set('this', win);
      const RegExp_ = nat('RegExp', (t, all, node) => { const a = all.slice(0, 2); if (a.some(isUnk)) return unkArgs(a, node); return self.makeRegex(toStr(a[0]), a[1] === undefined ? '' : toStr(a[1])); });
      RegExp_.ctor = (a, node) => RegExp_.fn(null, a, node);
      g.set('RegExp', RegExp_);
      // (`Object(o)` is `o` itself; a primitive's wrapper is not modelled.)
      const objOf = (a, node) => (a[0] === null || a[0] === undefined ? { t: 'obj', p: new Map() } : a[0] && typeof a[0] === 'object' && a[0].t !== 'part' ? a[0] : unk(node));
      const Obj = nat('Object', (t, a, node) => objOf(a, node));
      Obj.ctor = (a, node) => objOf(a, node);
      Obj.p.set('keys', nat('keys', (t, a) => {
        if (isT(a[0], 'obj')) { if (hasMissing(a[0])) fail(); return self.newArr(ownKeys(a[0].p)); }
        if (isT(a[0], 'arr')) {
          // (Holes are not listed; the array's other names follow.)
          const keys = [];
          const xs = a[0].a;
          self.b.work(xs.length);
          for (let i = 0; i < xs.length; i++) if (i in xs) keys.push(String(i));
          if (a[0].p) for (const k of ownKeys(a[0].p)) keys.push(k);
          return self.newArr(keys);
        }
        fail();
        return null;
      }));
      g.set('Object', Obj);
    }

    // `Function(a, b, body)` / `new Function(body)`: the body is a layer;
    // the function runs it when called.
    makeFunctionFromStrings(a, node) {
      // (Not text: converted, and the code it makes may not read; the
      // call may throw.)
      if (a.some(x => typeof x !== 'string')) fail();
      const body = a.length ? a[a.length - 1] : '';
      let plen = 0;
      for (let i = 0; i < a.length - 1; i++) plen += a[i].length;
      if (plen > 4096) return unk(node);
      const params = a.slice(0, -1).join(',').split(',').map(x => x.trim()).filter(Boolean);
      const code = body;
      if (!Object.isExtensible(node)) node = this.engineNode;
      if (!node.layers) node.layers = [];
      this.b.work(code.length);
      let layer = node.layers.find(l => l.code === code);
      if (!layer) {
        if (this.layerDepth >= this.b.maxLayers) return unk(node);
        const prog = this.codeCache.get(code) || parseProgram(code, this.b);
        prog.src = code;
        if (this.codeCache.size < 64) this.codeCache.set(code, prog);
        layer = { kind: 'Function', code, built: true, prog, layers: [], text: null };
        if (!this.layerStack.length) layer.prog0 = this.currentProg;
        // The layer, and the function and the wrapper made below.
        this.b.hold(4 * OBJECT_BYTES + sizeOf(code));
        if (node.layers.length < 8) node.layers.push(layer);
        (this.layerStack.length ? this.layerStack[this.layerStack.length - 1].layers : this.rootLayers).push(layer);
      }
      // (A body that would leave its text: a SyntaxError, here.)
      const leaves = leavesText(layer.prog, true, this.b);
      if (leaves) throw new Thrown(unk(node));
      if (leaves === null) { this.unfollowedCall(null); this.mayThrow(); return unk(node); }
      const vm = this;
      const fnNode = { k: 'fn', params, body: { k: 'block', body: layer.prog.body }, name: 'anonymous', arrow: false, s: 0, e: 0 };
      const f = this.makeFn(fnNode, this.global);
      return {
        t: 'native', name: 'anonymous', p: new Map(), layerFn: true,
        fn(t, args, n) {
          vm.layerDepth++;
          vm.layerStack.push(layer);
          try { return vm.call(f, t, args, n); } finally { vm.layerStack.pop(); vm.layerDepth--; }
        },
      };
    }
  }

  // ── The host model ──────────────────────────────────────────────────────
  class ModelVm extends Vm {
    modelInit() {
      // What the script reaches outside itself and what it would need
      // (script-eval.js, `World`); the place a value not known came from
      // is on it (`o`, `tag`).
      this.world = ScriptEval.makeWorld(this.b);
      this.world.fs = this.filesFs();
      this.pending = [];          // requests sent asynchronously whose handler has not run (`sleep`)
      this.failO = null;          // where the operands of a failed operation came from (`binop`)
      this.failNum = false;       // and whether its value is a number (`failOp`)
      this.visiting = false;      // the visit pass runs (functions nothing called)
      this.selfBytes = null;      // the file's own bytes, for a read of itself (`WScript.ScriptFullName`)
      this.ids = new WeakMap();   // values not known, numbered (`idOf`)
      this.idn = 0;
      this.probing = false;       // a callback runs to see what it gives (`probe`)
      this.handling = false;      // a handler the host calls runs (`hostCalls`)
      this.callLog = null;        // the functions an arm thrown away called, with their counts before (`unCall`)
    }

    // ── Where a value not known came from ──
    // A value not known may carry `o`: the origins it was made from (a
    // request's answer, an environment variable, a file's path; see
    // script-eval.js, `World`). An operation whose result is not known
    // and whose operands carry some gives its result theirs, derived
    // (`tag(r, derive(…))`): a value read from the answer, decoded by
    // the script's own loop, still says it came from the answer.
    // Joining text keeps them as they are (`partial`); arms keep every
    // one any of them had (`join`).

    // The origins in `v`: a value not known, the pieces of a string known
    // in part, an array's items (the first ORIGIN_ITEMS), a host object's
    // value.
    oOf(v) {
      if (!v || typeof v !== 'object') return null;
      if (v.t === 'unk') return v.o || null;
      if (v.t === 'part') {
        let os = null;
        for (const x of v.p) if (typeof x !== 'string' && x.o) os = this.world.union(os, x.o);
        return os;
      }
      if (v.t === 'arr') {
        let os = null;
        const n = Math.min(v.a.length, ORIGIN_ITEMS);
        this.b.work(n);
        for (let i = 0; i < n; i++) { const x = v.a[i]; if (x && typeof x === 'object' && (x.t === 'unk' || x.t === 'part')) { const y = this.oOf(x); if (y) os = this.world.union(os, y); } }
        return os;
      }
      if (v.t === 'host' && v.p && v.p.has(H_VALUE)) return this.oOf(v.p.get(H_VALUE));
      return null;
    }

    // Origins of several values (a call's arguments and what it was
    // called on).
    oOfAll(list, more) {
      let os = more ? this.oOf(more) : null;
      const n = Math.min((list && list.length) || 0, ORIGIN_ITEMS);
      for (let i = 0; i < n; i++) { const y = this.oOf(list[i]); if (y) os = this.world.union(os, y); }
      return os;
    }

    // What a value carries into text made from it: its origins; a
    // number's or a boolean's (`numLike`, an array's items each so) only
    // as what the text depends on, whatever makes the text: its digits
    // are none of what it was computed from. Only text carries content,
    // and the character functions, which take a number as a character's
    // code (`oOf`, `withOrigins`).
    tOf(v) {
      if (numLike(v)) return isUnk(v) ? this.world.depend(v.o) : null;
      if (numsIn(v)) return this.world.depend(this.oOf(v));
      if (!isT(v, 'arr')) return this.oOf(v);
      let os = null;
      const n = Math.min(v.a.length, ORIGIN_ITEMS);
      this.b.work(n);
      for (let i = 0; i < n; i++) {
        const x = v.a[i];
        if (!x || typeof x !== 'object' || (x.t !== 'unk' && x.t !== 'part')) continue;
        const y = numLike(x) || numsIn(x) ? this.world.depend(x.o) : this.oOf(x);
        if (y) os = this.world.union(os, y);
      }
      return os;
    }

    // (Numbers only, `numsIn`, handed a function, a callback that may
    // make characters of them: what they came from.)
    tOfAll(list, more) {
      let os = more ? (numsIn(more) && list && list.some(x => isT(x, 'fn') || isT(x, 'native')) ? this.oOf(more) : this.tOf(more)) : null;
      const n = Math.min((list && list.length) || 0, ORIGIN_ITEMS);
      for (let i = 0; i < n; i++) { const y = this.tOf(list[i]); if (y) os = this.world.union(os, y); }
      return os;
    }

    // `u` (a value not known) with origins `os` too.
    tag(u, os) {
      if (!os || !os.length || !isUnk(u)) return u;
      const m = this.world.union(u.o, os);
      if (m === u.o) return u;
      // (An object whose state is not known is itself: it gains them.)
      if (u.was && !Object.isFrozen(u)) { u.o = m; return u; }
      return Object.assign({}, u, { o: m });
    }

    // The value of an operation on `os` that did not give one: computed
    // from them (`derived`), by what the evaluator does not follow
    // (`computed`: a function not known, an object whose shape is lost),
    // or only depending on them (`depends`: a length, a comparison, one
    // of a few fixed values); `num`: a number (put into text, it is its
    // digits, which only depend on it, `partial`).
    derived(node, os, num) { const u = this.tag(unk(node), this.world.derive(os)); if (num) u.num = true; return u; }

    computed(node, os) { return this.tag(unk(node), this.world.comp(os)); }

    depends(node, os, num) { const u = this.tag(unk(node), this.world.depend(os)); if (num) u.num = true; return u; }

    // An array, object, function, host object or regular expression about
    // to change in place: noted for the loop running now (`wroteObj`), and
    // for each arm running now that it was made before (`runArm` puts it
    // back as it was when the arm ends: an arm sees copy-on-write objects
    // as it sees copy-on-write scopes).
    touch(o) {
      if (!o || typeof o !== 'object') return;
      if (o.alias && !this.aliasing && !this.keyedArgs) this.aliasWrite(o, -1);
      if (this.writes) this.wroteObj(o);
      for (const j of this.retJs) {
        if ((o.born || 0) > j.start) continue;
        const r = j.objs.get(o);
        if (!r) j.objs.set(o, { was: this.snap(o), mids: null, g: j.gen, dirty: false });
        else if (r.g < j.gen) {
          // (First changed since a later place the call may have returned
          // at: what it held there is one more state, `mids`, a few at
          // most; past them it is not known, `dirty`.)
          if (!r.dirty) {
            const cur = { t: o.t, node: o.node, a: Array.isArray(o.a) ? o.a : null, p: o.p instanceof Map ? o.p : null, li: o.re ? (o.liUnk ? -1 : o.re.lastIndex) : 0 };
            if (!this.sameSnap(r.was, cur) && !(r.mids && r.mids.some(m => this.sameSnap(m, cur)))) {
              if (r.mids && r.mids.length >= 4) r.dirty = true; else (r.mids || (r.mids = [])).push(this.snap(o));
            }
          }
          r.g = j.gen;
        }
      }
      for (let j = this.journal; j && (o.born || 0) <= j.start; j = j.parent) {
        if (j.saved.has(o)) break;
        j.saved.set(o, this.snap(o));
      }
    }

    // What an object holds now, copied (`stateOf`), and counted on the
    // budget until the arm that keeps it ends (`charge`).
    stateOf(o) {
      return {
        t: o.t, node: o.node,
        a: Array.isArray(o.a) ? o.a.slice() : null,
        p: o.p instanceof Map ? ((m) => { m.mm = !!o.p.mm; m.ko = !!o.p.ko; return m; })(new Map(o.p)) : null,
        li: o.re ? (o.liUnk ? -1 : o.re.lastIndex) : 0,
        held: 0,
      };
    }

    // Put `s` (a `snap`) back into `o`, in place: whoever holds `o` or
    // its array sees it. (Paid for when `s` was taken.)
    unsnap(o, s) {
      o.t = s.t;
      o.node = s.node;
      if (s.a) { o.a.length = 0; o.a.length = s.a.length; for (let i = 0; i < s.a.length; i++) if (i in s.a) o.a[i] = s.a[i]; }
      if (s.p) { o.p.clear(); keysChanged(o.p); for (const [k, v] of s.p) o.p.set(k, v); o.p.mm = !!s.p.mm; o.p.ko = !!s.p.ko; }
      // (`-1`: not known, `liUnk`.)
      if (o.re) { o.liUnk = s.li < 0; o.re.lastIndex = s.li < 0 ? 0 : s.li; }
    }

    // An object whose state is not known: whoever holds it sees an
    // unknown value.
    lose(o) {
      // (A built-in or a host object stays itself: what it holds is not
      // known, `anyKey`. `String` lost would no longer be the constructor
      // whose prototype strings have.)
      // (A prototype: the names written to it are each marked as changed,
      // `loseBuiltins`; what they hold is not known.)
      if (o.t === 'host' && o.proto) { this.touch(o); for (const k of Array.from(o.p.keys())) o.p.set(k, unk(LOST)); return; }
      // (A host object of the model's, or the files it keeps: what it
      // holds is not known now. That is no call not followed: without the
      // model there is nothing of it to lose, and a loop cut short that
      // wrote it goes on as it would without the model, `loop`.)
      if (o.t === 'host' && (o.com || o === this.filesObj)) { this.touch(o); for (const k of Array.from(o.p.keys())) o.p.set(k, unk(LOST)); return; }
      if (o.t === 'native' || o.t === 'host') { this.anyKey(o); return; }
      // (What its items came from, it holds still: `tag`; numbers only,
      // `noteNums`.)
      const os = o.t === 'arr' ? this.oOf(o) : null;
      this.touch(o);
      if (os) { o.o = this.world.union(o.o, os); const n = Math.min(o.a.length, ORIGIN_ITEMS); for (let i = 0; i < n; i++) this.noteNums(o, o.a[i]); }
      if (o.t !== 'unk') o.was = o.t;
      o.t = 'unk';
      o.node = LOST;
    }

    endReturns(f, ok) {
      const j = f.rj;
      f.rj = null;
      const i = this.retJs.lastIndexOf(j);
      if (i >= 0) this.retJs.splice(i, 1);
      const free = (r) => { this.b.release(r.was.held); if (r.mids) for (const x of r.mids) this.b.release(x.held); };
      if (!ok) { for (const r of j.objs.values()) free(r); return; }
      for (const [vars, m] of j.vars) {
        for (const [k, r] of m) {
          const now = vars.has(k) ? vars.get(k) : ABSENT;
          if (!r.dirty && !r.mids.length && (r.old === ABSENT ? now === ABSENT : now !== ABSENT && this.same(r.old, now))) continue;
          this.put(vars, k, r.dirty || r.old === ABSENT || now === ABSENT ? unk(LOST) : this.join([r.old].concat(r.mids, [now])));
        }
      }
      for (const [o, r] of j.objs) {
        if (r.dirty) { this.lose(o); free(r); continue; }
        const now = this.stateOf(o);
        const all = [r.was].concat(r.mids || [], [now]);
        const merged = this.mergeStates(all);
        if (!merged || !this.sameSnap(merged, now)) { this.setState(o, merged); if (!merged) this.lostFrom(o, all); }
        free(r);
      }
    }

    // An expression evaluated again: is its value the same? Long strings
    // of the same length are compared as work. Numbers as `Object.is`:
    // 0 and -0 differ (`1 / x` tells them apart), NaN is NaN.
    same(a, v) {
      if (typeof a === 'string' && typeof v === 'string') {
        if (a.length !== v.length) return false;
        if (a.length > 256) this.b.work(a.length);
        return a === v;
      }
      // (`Object.is`, written out: this runs on every write an arm follows.)
      if (a === v) return a !== 0 || 1 / a === 1 / v;
      if (a !== a && v !== v) return true;
      return isUnk(a) && isUnk(v) && !!a.miss === !!v.miss && sameMay(a.may, v.may) && sameIv(a.iv, v.iv) && sameO(a.o, v.o);
    }

    // Values arms left (`vals`, not all the same): one of them each time,
    // when each is known (or is itself one of a few, `may`); else not
    // known. Loop passes (`loose`) keep only a property one of them may
    // not have made, or its one value: values that grow pass by pass
    // would not settle.
    join(vals, loose) {
      const out = [];
      let chars = 0;
      // (Past what can be listed: not known, and, when one of them may be
      // a property that is missing, said so, `miss`. Where any of them
      // came from, it came from: `tag`.)
      // (Numbers, each: a number, whose digits only depend on where it
      // came from, `failOp`.)
      const none = () => {
        const u = this.tag(vals.some(v => v === MISSING || maybeMissing(v)) ? { t: 'unk', node: LOST, miss: true } : unk(LOST), this.joinO(vals, loose));
        if (u.o && !Object.isFrozen(u) && vals.every(numLike)) u.num = true;
        return u;
      };
      for (const v of vals) {
        const m = mayVals(v);
        if (!m) return none();
        for (const x of m) {
          if (out.some(y => Object.is(x, y))) continue;
          if (typeof x === 'string') { chars += x.length; if (chars > MAY_CHARS) return none(); }
          out.push(x);
          if (out.length > MAY_MAX) return none();
        }
      }
      if (loose && out.filter(x => x !== MISSING).length > 1) return none();
      this.b.tick(out.length);
      if (out.length === 1 && out[0] !== MISSING) return out[0];
      return { t: 'unk', node: LOST, may: out };
    }

    // Where values arms left came from, together: itself only where
    // every arm left that same value; else, for a branch's arms, maybe
    // (the value is one of theirs); for a loop's passes (`loose`), what
    // the passes computed from it.
    joinO(vals, loose) {
      let os = null;
      for (const v of vals) { const x = this.oOf(v); if (x) os = this.world.union(os, x); }
      if (os && !vals.every(v => isUnk(v) && sameO(v.o, os))) os = loose ? this.world.derive(os) : this.world.maybe(os);
      return os;
    }

    getVar(name, scope, node) {
      const s = this.lookup(name, scope);
      if (s) return s.vars.get(name);
      if (name === 'undefined') return undefined;
      if (name === 'NaN') return NaN;
      if (name === 'Infinity') return Infinity;
      // (`eval` as a value, `(0, eval)(t)`, `this['eval'](t)`: an eval of
      // the global scope.)
      if (name === 'eval') return this.indirectEval || (this.indirectEval = this.makeIndirectEval());
      return unk(node);
    }

    makeIndirectEval() {
      return {
        t: 'native', name: 'eval', p: new Map(), layerFn: true,
        fn: (t, a, node) => {
          const code = a[0];
          if (isUnk(code) || isT(code, 'part') || (this.platform && this.platform.all)) { this.codeSink(node, code, 'eval'); this.unfollowedCall(a); return unk(node); }
          if (typeof code !== 'string') return code;
          const r = this.runLayer(node, code, 'eval', this.global, true);
          return r === undefined ? undefined : r;
        },
      };
    }

    // (The nesting count is not unwound by `finally` on the hot paths:
    // whoever catches an exception and goes on puts it back to what it was
    // on entry, `ev` first among them.)
    // A statement. Those that hold other statements count towards
    // MAX_NEST (an expression's count is `ev`'s).
    exec(st, scope) {
      this.b.tick(1);
      // (Where a failed operation's operands came from is that
      // operation's, read by the expression that failed: none is left
      // over from another statement.)
      this.failO = null;
      switch (st.k) {
        // (A callback run to see what it gives, `probe`.)
        case 'xprobe': st.out.v = this.call(st.f, undefined, st.args, st.node); return null;
        case 'expr': this.ev(st.x, scope); return null;
        case 'var':
          for (const d of st.decls) {
            const v = d.init ? this.ev(d.init, scope) : undefined;
            if (st.kind === 'var') { if (d.init) this.setVarDecl(d.name, v, scope); else this.declare(d.name, undefined, scope); }
            else this.put(scope.vars, d.name, v);
          }
          return null;
        case 'fdecl': return null;
        case 'return': return { ret: st.x ? this.ev(st.x, scope) : undefined };
        case 'break': return st.label ? { brk: true, label: st.label } : BRK;
        case 'continue': return st.label ? { cont: true, label: st.label } : CONT;
        default: {
          if (this.depth >= MAX_NEST) fail();
          this.depth++;
          const r = this.exec0(st, scope);
          this.depth--;
          return r;
        }
      }
    }

    execForIn(st, scope) {
      const o = this.ev(st.obj, scope);
      let keys = null;
      // The keys or items, as the loop starts: a copy, counted while the
      // loop runs (its items are already counted where they are).
      const n = isT(o, 'arr') ? o.a.length : typeof o === 'string' ? o.length : isT(o, 'obj') ? o.p.size : 0;
      this.b.work(n);
      const held = n * SLOT_BYTES;
      this.b.hold(held);
      try {
        if (st.k === 'forof') {
          if (isT(o, 'arr')) keys = o.a.slice();
          else if (typeof o === 'string') keys = Array.from(o);
        } else if (isT(o, 'arr')) {
          // (Holes are not listed; an array's other names follow its items.)
          keys = [];
          for (let i = 0; i < o.a.length; i++) if (i in o.a) keys.push(String(i));
          if (o.p) for (const k of ownKeys(o.p)) keys.push(k);
        }
        else if (isT(o, 'obj') && !o.builtin && !inheritsNames(o) && !hasMissing(o)) keys = ownKeys(o.p);
        else if (typeof o === 'string') keys = Array.from(o).map((_, i) => String(i));
        // (A prototype given a name lists it too; an iterator may have
        // been replaced.)
        if (this.platform && (this.platform.all || (st.k === 'forin' && this.protoNamed(protoKind(o))))) keys = null;
        if (!keys) return this.loopUnknown(st, scope);
        const inner = this.scope(scope, false);
        try {
          return this.loop(st, inner, () => {
            for (const k of keys) {
              this.b.tick(1);
              // (A name the body removed before it came to it is passed
              // over, as the engine does; the object no longer known, or
              // the name maybe there: the passes left run as arms.)
              if (st.k === 'forin' && typeof o === 'object') {
                if (isUnk(o) || maybeMissing(isT(o, 'arr') && isIndex(k) ? undefined : o.p && o.p.get(k))) return this.loopUnknown(st, inner) || null;
                if (isT(o, 'arr') && isIndex(k) ? !(+k in o.a) : !(o.p && o.p.has(k))) continue;
              }
              if (st.decl === 'var' || !st.decl) this.setVarDecl(st.name, k, scope); else this.put(inner.vars, st.name, k);
              const r = this.loopBody(st, inner);
              if (r === 'break') break;
              if (r) return r;
            }
            return null;
          });
        } finally { this.endScope(inner); }
      } finally { this.b.release(held); }
    }

    // A `try`. A `throw` the evaluation follows runs the `catch`. A place
    // in the block that may have thrown without the evaluation following
    // it (`mayThrow`) runs the `catch` as an arm, its parameter unknown,
    // on what the block may have left when it threw: what it wrote (seen
    // as a loop's writes are, `loop`) is unknown there. The same for a
    // `finally` with no `catch`. A `try` without a `catch` throws again
    // after its `finally`.
    execTry(st, scope) {
      let r = null;
      const d0 = this.depth;
      const t0 = this.thrown;
      let rethrow = null, caught = null, seen = null;
      const outer = this.writes;
      const w = { vars: new Map(), objs: new Set(), n: 0, over: false, start: this.serial, vals: { vars: new Map(), objs: new Map(), bulk: new Set(), lens: new Map() } };
      this.writes = w;
      try {
        r = this.exec(st.block, scope);
      } catch (e) {
        this.depth = d0;
        if (e instanceof BudgetError || isStackError(e)) throw e;
        if (!(e instanceof Thrown || e === FAIL)) throw e;
        caught = e;
        this.failO = null;
      } finally {
        this.writes = outer;
        if (outer) this.mergeWrites(w, outer);
      }
      const may = this.thrown !== t0;
      if (caught) {
        // Thrown here, or earlier where the evaluation did not follow it.
        if (may) { if (w.over) this.havoc(scope, false); else this.catchState(w); }
        if (st.handler) {
          const v = may ? unk(LOST) : caught instanceof Thrown ? caught.value : this.stamp({ t: 'obj', p: new Map([['message', 'error']]) });
          this.thrown = t0;
          r = this.execCatch(st, v, scope);
        } else rethrow = caught;
      } else if (may && st.handler) {
        this.thrown = t0;
        const c = this.branchUnknown([{ k: 'catch', st, w, fin: false }], true, scope);
        // The block's own way out may not have been taken: after a
        // `return` the function goes on (`mayReturn`); after a `break`,
        // what follows is an arm.
        if (r && 'ret' in r) { this.mayReturn(r.ret); r = null; }
        const k = (r ? kindOf(r) : 0) | (c ? c.kinds : 0);
        r = k ? { unknown: true, kinds: k } : null;
      } else if (may && st.fin) {
        // The `finally` runs on what the block left, or on what it may
        // have left when it threw; then the exception goes on, and what
        // follows the `try` does not run. Only a `catch` or a `finally`
        // around it sees what it wrote on that way out (through
        // `this.writes`): it runs as an arm thrown away (`excPath`), once
        // for a `finally` and every `finally` nested in it. One that may
        // leave by itself (a `return`, a `break`) ends the exception:
        // what follows sees it, as an arm (and the `finally`s nested in
        // it run once each, on what their blocks may have left).
        const exits = armExits(st.fin, false);
        if (this.excArm || (exits && this.finDepth)) {
          // (On such an arm already, or in a `finally` that is: the
          // block's writes are unknown, and the `finally` runs once, below.)
          if (w.over) this.havoc(scope, false); else this.catchState(w);
        } else if (exits) {
          this.excArm++;
          try { this.branchUnknown([{ k: 'catch', st, w, fin: true }], true, scope); } finally { this.excArm--; }
        } else if (this.writes && this.writes !== this.excSeen) { this.excPath(st, w, scope); seen = this.writes; }
      }
      if (st.fin) {
        // (A `finally` whose way out was followed: the `finally`s nested
        // in it were followed with it, for the same `catch` around.)
        const s0 = this.excSeen;
        if (seen) this.excSeen = seen;
        let f;
        this.finDepth++;
        try { f = this.exec(st.fin, scope); } finally { this.excSeen = s0; this.finDepth--; }
        if (f) return f;
      }
      if (rethrow) throw rethrow;
      return r;
    }

    // A branch whose condition is not known: each arm runs on copy-on-write
    // views of the scopes it can see and of the objects it changes; a
    // variable or an object the arms leave different becomes unknown. An
    // arm that breaks, continues, returns or throws makes what follows
    // unknown: the caller gets `{ unknown: true }`. In a `switch`
    // (`brkEnds`) a `break` without a label only ends the arm.
    //
    // `opts`: `loose` for a loop's passes (`join`); `pre[i]`, run as arm
    // `i` starts (`narrowing`); `vals`, filled with the value each arm of
    // an expression (`xarm`) gave.
    branchUnknown(arms, fallThrough, scope, brkEnds, opts) {
      const loose = !!(opts && opts.loose);
      // Branches inside branches past a few levels are not run: what
      // they assign is forgotten, when that is all they do
      // (`plainArm`). One that may do more (call a function, change an
      // object) still runs, up to SPEC_MAX levels; past that the
      // evaluation stops.
      if (this.specDepth >= 4) {
        // (Not run: said, `armsSkipped`.)
        this.armsSkipped++;
        if (arms.every(a => plainArm(a, this.b))) {
          let changed = false;
          for (const arm of arms) if (this.forget(arm, scope)) changed = true;
          if (this.forgetConversions(arms)) changed = true;
          this.mayThrow();
          this.lastChanged = changed;
          if (!arms.some(a => armExits(a, brkEnds))) return null;
          // (A `return` in one of them: `mayReturn`.)
          this.mayReturn();
          return { unknown: true, kinds: K_BRK | K_CONT | K_OTHER };
        }
        // Past SPEC_MAX: not run either; anything it can reach may have
        // changed (`havoc`).
        if (this.specDepth >= SPEC_MAX) {
          const changed = this.havoc(scope, true);
          this.mayThrow();
          this.mayReturn();
          this.lastChanged = changed;
          return { unknown: true, kinds: K_BRK | K_CONT | K_OTHER };
        }
      }
      let kinds = 0, changed = false;
      this.b.tick(arms.length);
      const views = [];
      try {
        arms.forEach((arm, i) => views.push(this.runArm(arm, scope, (x) => { if (x && !(brkEnds && x.brk && !x.label)) kinds |= kindOf(x); }, opts && opts.pre && opts.pre[i])));
        if (opts && opts.vals) for (const v of views) if (v.val !== NO_VAL) opts.vals.push(v.val);
        // The variables the arms set, in any scope: each arm's value, or
        // the one it found where an arm (or no arm) left it alone.
        const sets = new Map();
        for (const v of views) {
          for (const [vars, m] of v.vars) {
            let ks = sets.get(vars);
            if (!ks) { ks = new Set(); sets.set(vars, ks); }
            for (const k of m.keys()) ks.add(k);
          }
        }
        const sameVal = (a, b) => (a === ABSENT || b === ABSENT ? a === b : this.same(a, b));
        for (const [vars, ks] of sets) {
          this.b.tick(1 + ks.size);
          for (const k of ks) {
            const old = vars.has(k) ? vars.get(k) : ABSENT;
            const vals = views.map(v => { const m = v.vars.get(vars); return m && m.has(k) ? m.get(k) : old; });
            if (fallThrough) vals.push(opts && opts.fall && opts.fall.vars === vars && opts.fall.name === k ? opts.fall.v : old);
            const same = vals.every(x => sameVal(vals[0], x));
            if (same && vals[0] === ABSENT) continue;
            const nv = same ? vals[0] : vals.includes(ABSENT) ? unk(LOST) : this.join(vals, loose);
            if (old !== ABSENT && sameVal(old, nv)) continue;
            changed = true;
            this.put(vars, k, nv);
          }
        }
        // The objects the arms changed: each arm's state of each, or as it
        // was where an arm (or no arm) left it alone.
        const objs = new Set();
        for (const v of views) for (const o of v.objs.keys()) objs.add(o);
        for (const o of objs) {
          let was = null;
          const now = () => was || (was = this.snap(o));
          const states = views.map(v => v.objs.get(o) || now());
          if (fallThrough) states.push(now());
          const m = this.mergeStates(states, loose);
          if (!this.sameSnap(m || LOST_STATE, now())) {
            changed = true;
            this.setState(o, m);
            // (Lost: what any arm put in it, it may hold.)
            if (!m) this.lostFrom(o, states);
          }
          if (was) this.b.release(was.held);
        }
      } finally {
        // The arms' views die here; what they held is given back (what
        // was merged is counted again where it now lives).
        for (const v of views) {
          this.b.release(v.n * SLOT_BYTES);
          for (const x of v.objs.values()) this.b.release(x.held);
        }
      }
      this.lastChanged = changed;
      return kinds ? { unknown: true, kinds } : null;
    }

    // An object lost where states of it could not be merged: where what
    // they held came from, it holds (`oOf`).
    lostFrom(o, states) {
      if (!isUnk(o)) return;
      let os = null;
      for (const x of states) {
        if (!x) continue;
        if (x.a) { const n = Math.min(x.a.length, ORIGIN_ITEMS); this.b.work(n); for (let i = 0; i < n; i++) { const y = this.oOf(x.a[i]); if (y) { os = this.world.union(os, y); this.noteNums(o, x.a[i]); } } }
        if (x.p) { let n = 0; for (const v of x.p.values()) { if (++n > ORIGIN_ITEMS) break; const y = this.oOf(v); if (y) { os = this.world.union(os, y); this.noteNums(o, v); } } this.b.work(n); }
      }
      if (os) o.o = this.world.union(o.o, os);
      // (Every item every state held came from somewhere: what it holds
      // is computed from that, as followed, `pure`, until something else
      // is put in it, `intoLost`.)
      if (os && o.pure !== false) {
        let all = true, any = false;
        for (const x of states) {
          if (!x) continue;
          if (x.a) for (let i = 0; i < x.a.length && all; i++) { any = true; if (!this.oOf(x.a[i])) all = false; }
          if (x.p) for (const v of x.p.values()) { if (!all) break; any = true; if (!this.oOf(v)) all = false; }
        }
        o.pure = all && any;
      } else o.pure = false;
    }

    // Values put in an object whose shape is lost: where they came from,
    // it holds; one that came from nowhere known makes what it holds a
    // guess (`pure` no more).
    intoLost(o, vals) {
      o = o.of || o;
      for (const v of vals) {
        const y = this.oOf(v);
        if (y) { o.o = this.world.union(o.o, y); this.noteNums(o, v); } else o.pure = false;
      }
    }

    // A value that came from somewhere put in an object whose shape is
    // lost: while each such is a number or a boolean (`numLike`), what
    // it holds is numbers (`nums`), whose text only depends on where they
    // came from (`tOf`), as a number's does: its `join`, its `toString`,
    // an item read from it.
    noteNums(o, v) {
      if (!this.oOf(v)) return;
      if (!numLike(v)) o.nums = false;
      else if (o.nums === undefined) o.nums = true;
    }

    // An expression whose parts run on a value not known: `c ? a : b`
    // (`arms` two), `x && y`, `x || y`, `x ?? y`, `x ||= y` (one, that may
    // not run). Each part runs as an arm (`xarm`, made once per place);
    // its value is one of theirs (`join`), or not known.
    // (`cv`: the value of its condition.)
    exprArms(node, parts, fallThrough, scope, narrow, holder, cv) {
      const h = holder || node;
      const arms = h.xarms || (h.xarms = (this.b.hold(OBJECT_BYTES), parts.map(x => ({ k: 'xarm', x, s: x.s, e: x.e }))));
      const opts = Object.assign({ vals: [] }, narrow || {});
      if (narrow && fallThrough) opts.fall = null;
      this.branchUnknown(arms, fallThrough, scope, false, opts);
      opts.vals.forEach((x) => { if (isUnk(x) && !x.may) opts.plain = true; });
      // (Its value, where it is not one of the arms' alone: one of
      // theirs or, where none may run, the condition's own (`x || y`);
      // what decided which, `cv`, it depends on. A number where each it
      // may be is one, or holds nothing of where it came from (a test's
      // result): its digits only depend on that, `failOp`.)
      if (!opts.vals.length || opts.plain || fallThrough) {
        const all = fallThrough && cv !== undefined ? opts.vals.concat([cv]) : opts.vals;
        const u = this.tag(this.tag(unk(node), this.joinO(all)), this.world.depend(this.oOf(cv)));
        const bare = (v) => { const os = this.oOf(v); return !os || os.every(x => x.q === 'dep'); };
        if (u.o && !Object.isFrozen(u) && all.some(numLike) && all.every(v => numLike(v) || bare(v))) u.num = true;
        return u;
      }
      const v = opts.vals.every(x => this.same(x, opts.vals[0])) ? opts.vals[0] : this.join(opts.vals);
      return isUnk(v) ? unkAs(v, node) : v;
    }

    // ── Functions ──

    // A call. The host's stack running out inside it (a RangeError: deep
    // recursion of the script's functions through deep expressions)
    // makes its value unknown, as any value the evaluator cannot follow;
    // it is not an exception of the script's.
    call(fn, thisV, args, node) {
      if (isT(fn, 'native')) {
        // (Built-ins that may have been replaced: a bound function or a
        // function made of strings calls what it wraps.)
        if (this.platform && this.platform.all && !fn.bound && !fn.layerFn) { this.miss(node, 'changed:' + String(fn.name).slice(0, 32)); return unk(node); }
        const d0 = this.depth;
        if (d0 >= MAX_NEST) fail();
        this.depth = d0 + 1;
        // (A built-in's value not known is computed from its arguments:
        // `withOrigins`. Not one that runs code: a layer's function.)
        if (fn.layerFn || fn.bound) {
          try { return fn.fn.call(this, thisV, args, node); } catch (e) { this.depth = d0; if (isStackError(e)) return unk(node); throw e; } finally { this.depth = d0; }
        }
        try {
          const r = fn.fn.call(this, thisV, args, node);
          return isUnk(r) && !r.o ? this.withOrigins(r, thisV, args, fn.name) : r;
        } catch (e) { this.depth = d0; if (isStackError(e)) return unk(node); if (e === FAIL) this.failOrigins(thisV, args, fn.name); throw e; } finally { this.depth = d0; }
      }
      if (!isT(fn, 'fn')) return unk(node);
      if (this.callDepth >= MAX_CALL_DEPTH) fail();
      if (this.callLog) this.callLog.push(fn, fn.calls);
      fn.calls++;
      const scope = this.scope(fn.scope, true);
      const savedFrame = this.frame;
      const d0 = this.depth;
      let entered = false;
      try {
        fn.params.forEach((p, i) => {
          let v = args[i];
          if (v === undefined && fn.params.defaults && fn.params.defaults[p]) v = this.ev(fn.params.defaults[p], scope);
          this.put(scope.vars, p, v);
        });
        if (!fn.arrow) {
          // `arguments`, when the body reads it (or may, through eval).
          if (usesArguments(fn.node, this.b)) {
            // (Called by the engine with arguments not known: `arguments`
            // not known either, its length too, `maybeCalls`.)
            if (args.anyLen) this.put(scope.vars, 'arguments', unk(LOST));
            else {
              const av = this.newArr(args.slice());
              // (Its `callee` and `caller`, which an array has not.)
              av.argsObj = true;
              // (Not in strict code: `arguments[i]` and the i-th parameter
              // are one place, `aliasWrite`.)
              if (!isStrict(fn.node) && !fn.params.notSimple && fn.params.length && args.length) { av.alias = { vars: scope.vars, params: fn.params, n: Math.min(args.length, fn.params.length) }; scope.vars.argsArr = av; }
              this.put(scope.vars, 'arguments', av);
            }
          }
          scope.thisV = thisV;
        }
        this.hoist(fn.body.body, scope);
        this.callDepth++;
        entered = true;
        const frame = { maybeRet: false, born: scope.vars.born, rj: null };
        this.frame = frame;
        const r = this.execList(fn.body.body, scope);
        if (frame.rj) this.endReturns(frame, true);
        if ((r && r.unknown) || frame.maybeRet) {
          // (One of the values it may have returned, each known: `join`.)
          if (r && r.unknown) return unk(node);
          const fin = r && 'ret' in r ? r.ret : undefined;
          if (frame.retsLost) return unk(node);
          const vals = (frame.rets || []).concat([fin]);
          const v = vals.every(x => this.same(x, fin)) && !isUnk(fin) ? fin : this.join(vals);
          return isUnk(v) ? unkAs(v, node) : v;
        }
        const ret = r && 'ret' in r ? r.ret : undefined;
        // (Not known: written back as this call, not as a name inside it.)
        if (isUnk(ret)) return unkAs(ret, node);
        // A function returned out of the call keeps this scope.
        if (ret && typeof ret === 'object' && (ret.t === 'fn' || ret.t === 'native')) this.escape(ret, null);
        return ret;
      } catch (e) {
        this.depth = d0;
        // (A `throw` out of the call: what it wrote after it may have
        // returned is unknown; a stop: nothing is merged.)
        if (this.frame.rj && this.frame.born === scope.vars.born) this.endReturns(this.frame, e instanceof Thrown || e === FAIL);
        if (isStackError(e)) return unk(node);
        throw e;
      } finally {
        if (entered) this.callDepth--;
        if (this.frame.rj && this.frame.born === scope.vars.born) this.endReturns(this.frame, false);
        this.frame = savedFrame;
        this.endScope(scope);
      }
    }

    // ── Expressions ──

    // A call nests more of the evaluator's own frames than other
    // expressions: it counts twice towards MAX_NEST.
    ev(node, scope) {
      let v;
      const k = node.k;
      const d0 = this.depth;
      const w = (k === 'call' || k === 'new') ? 2 : 1;
      // A literal or a name: nothing below it, nothing to fail.
      if (k === 'lit') { this.b.tick(1); v = node.v; }
      else if (k === 'id') {
        this.b.tick(1);
        v = this.getVar(node.name, scope, node);
        // A value not known that came from nowhere in the text (a loop cut
        // short, arms that disagree) is known by this name from here on.
        if (isUnk(v) && !(v.node && v.node.e > v.node.s)) v = unkAs(v, node);
      }
      else if (d0 + w > MAX_NEST) v = unk(node);
      else {
        this.depth = d0 + w;
        try {
          v = this.ev0(node, scope);
        } catch (e) {
          this.depth = d0;
          if (!(e === FAIL)) throw e;
          this.mayThrow();
          // (An operation that failed on values not known: theirs.)
          v = this.failO ? this.tag(unk(node), this.failO) : unk(node);
          if (this.failO && this.failNum) v.num = true;
          this.failO = null;
        }
        this.depth = d0;
      }
      // The first value is remembered for the rewrite (and counted); a
      // string too long to be written back as a literal is not kept.
      if (node.vn === undefined) {
        node.vn = 1;
        if ((typeof v === 'string' && v.length > MAX_LITERAL) || (isT(v, 'part') && sizeOf(v) > 2 * MAX_LITERAL)) node.variant = true;
        else { node.val = v; if (v && (typeof v === 'object' || typeof v === 'string')) this.keepVal(v); }
      } else if (!node.variant) {
        // A name, or code read inside a loop, is never written back as a
        // literal (`replacement`): a name's later values are not compared
        // with its first, nor a long string's in a loop, which on every
        // pass of a decoder loop would cost the string's length each time.
        const a = node.val;
        if (k === 'id' || (this.loopDepth > 0 && ((typeof a === 'string' && a.length > 256) || (typeof v === 'string' && v.length > 256)))) node.variant = true;
        else {
          node.vn++;
          if ((typeof a === 'string' || a !== v || (a === 0 && 1 / a !== 1 / v)) && !this.same(a, v)) node.variant = true;
        }
      }
      // Code inside a loop is loop code, even when this run went round
      // once: it keeps its text.
      if (this.loopDepth > 0) node.inLoop = true;
      return v;
    }

    ev0(node, scope) {
      this.b.tick(1);
      switch (node.k) {
        case 'lit': return node.v;
        case 'tpl': {
          // (A part not known: the parts after it still run, and are
          // converted, as the engine does unless that part's conversion
          // throws.)
          let s = node.parts[0], lost = false;
          for (let i = 0; i < node.exprs.length; i++) {
            const h = !lost && this.tmp(s);
            const v = h ? this.evHolding(h, node.exprs[i], scope) : this.ev(node.exprs[i], scope);
            if (isUnk(v) || isT(v, 'part')) { if (!lost) { lost = true; this.mayThrow(); } continue; }
            if (lost) { this.convMaybe(v); continue; }
            const t = toStr(this.toPrim(v, 'string'));
            if (s.length + t.length + node.parts[i + 1].length > this.b.maxString) fail();
            s += t + node.parts[i + 1];
          }
          if (lost) fail();
          return s;
        }
        case 'relit': return this.makeRegex(node.body, node.flags);
        case 'id': return this.getVar(node.name, scope, node);
        case 'this': { for (let s = scope; s; s = s.parent) if (s.thisV !== undefined) return s.thisV; return this.globalObj; }
        case 'paren': return this.ev(node.x, scope);
        case 'seq': { let v; for (const x of node.items) v = this.ev(x, scope); return v; }
        case 'array': {
          // Counted item by item as it is built: what it holds is held
          // from the moment it is in it.
          const a = [];
          this.slots(8);
          const add = (x) => {
            if (a.length >= MAX_ARRAY) fail();
            a.push(x);
            this.slots(1);
            this.store(undefined, x);
          };
          for (const it of node.items) {
            // (An elision is a hole.)
            if (it === null) { if (a.length >= MAX_ARRAY) fail(); a.length++; this.slots(1); continue; }
            if (it.k === 'spread') {
              const v = this.ev(it.x, scope);
              if (isT(v, 'arr')) { this.b.work(v.a.length); for (const x of v.a) add(x); }
              else if (typeof v === 'string') { this.b.work(v.length); for (const x of v) add(x); }
              else fail();
              continue;
            }
            add(this.ev(it, scope));
          }
          return this.stamp({ t: 'arr', a });
        }
        case 'object': {
          const o = this.stamp({ t: 'obj', p: new Map() });
          let lost = false;
          for (const pr of node.props) {
            let k = pr.key.k === 'lit' ? String(pr.key.v) : this.ev(pr.key, scope);
            // (A computed name is made a name before the value runs.)
            if (!unkKey(k) && !isPrim(k)) { try { k = this.keyOf(k); } catch (e) { if (e !== FAIL) throw e; k = unk(node); } }
            const v = pr.value.k === 'fn' ? this.makeFn(pr.value, scope) : this.ev(pr.value, scope);
            // (A name not known: which property it is, is not known.)
            if (unkKey(k)) { lost = true; continue; }
            this.setProp(o, k, v, true);
          }
          return lost ? unk(node) : o;
        }
        case 'fn': {
          const f = this.makeFn(node, scope);
          if (node.name && !node.arrow) {
            const s2 = this.scope(scope, false, new Map([[node.name, f]]));
            f.scope = s2;
          }
          return f;
        }
        case 'un': return this.evUnary(node, scope);
        case 'update': return this.evUpdate(node, scope);
        case 'bin': {
          const a = this.ev(node.a, scope);
          const h = this.tmp(a);
          const b = h ? this.evHolding(h, node.b, scope) : this.ev(node.b, scope);
          return this.binop(node.op, a, b);
        }
        case 'nary': return this.evNary(node, scope);
        case 'cond': {
          const tv = this.ev(node.test, scope);
          const c = truthy(tv);
          if (c === null) return this.exprArms(node, [node.a, node.b], false, scope, this.narrowing(node.test, scope), undefined, tv);
          return c ? this.ev(node.a, scope) : this.ev(node.b, scope);
        }
        case 'assign': return this.evAssign(node, scope);
        case 'member': {
          if (node.computed) this.builtKey(node.prop);
          const o = this.ev(node.obj, scope);
          let k = node.prop.v;
          if (node.computed) { const h = this.tmp(o); k = h ? this.evHolding(h, node.prop, scope) : this.ev(node.prop, scope); if (ivZero(k)) k = 0; }
          return this.getProp(o, k, node);
        }
        case 'call': return this.evCall(node, scope);
        case 'new': return this.evNew(node, scope);
        default: return unk(node);
      }
    }

    evUnary(node, scope) {
      if (node.op === 'typeof') {
        // (`NaN` and `Infinity`: the global object's numbers.)
        if (node.x.k === 'id' && !this.lookup(node.x.name, scope) && node.x.name !== 'undefined') return node.x.name === 'eval' ? 'function' : node.x.name === 'NaN' || node.x.name === 'Infinity' ? 'number' : STD_GLOBALS.has(node.x.name) ? unk(node) : 'undefined';
        const v = this.ev(node.x, scope);
        // (`this` a string or a number: an object in sloppy code, itself
        // in strict code.)
        if (node.x.k === 'this' && v !== null && v !== undefined && isPrim(v)) return unk(node);
        if (isUnk(v) && v.may) {
          const ts = v.may.map(x => (x === MISSING ? 'undefined' : x === null ? 'object' : typeof x));
          if (ts.every(x => x === ts[0])) return ts[0];
        }
        // (A string known in part: a string. A value not known is not
        // known to be one, whatever the model holds of it, `str`: what it
        // holds of a value it does not know never decides a condition; nor
        // does a part made of such values only.)
        if (isUnk(v)) return v.iv ? 'number' : unk(node);
        if (isT(v, 'part')) return v.p.some(x => typeof x === 'string') ? 'string' : unk(node);
        if (v === null) return 'object';
        if (typeof v !== 'object') return typeof v;
        return (isT(v, 'fn') || isT(v, 'native')) ? 'function' : 'object';
      }
      if (node.op === 'delete') {
        if (node.x.k === 'member') {
          const o = this.ev(node.x.obj, scope);
          let k = node.x.computed ? this.ev(node.x.prop, scope) : node.x.prop.v;
          if (ivZero(k)) k = 0;
          if (unkKey(k)) { this.anyKey(o); return unk(node); }
          if (isUnk(o)) { if (!lostObj(o)) this.unfollowed++; this.convMaybe(k); return unk(node); }
          let key;
          try { key = this.keyOf(k); } catch (e) { if (e === FAIL) this.anyKey(o); throw e; }
          if (o === this.globalObj) { this.setVar(key, unk(node), this.global); return unk(node); }
          // (One the engine may refuse to delete: not followed.)
          if ((isT(o, 'obj') || isT(o, 'fn')) && o.fixed && o.fixed.has(key)) { this.unfollowed++; this.lose(o); return unk(node); }
          if (o && o.frozen) { this.mayThrow(); this.lose(o); return unk(node); }
          // (A built-in's member: whether it can be deleted is not
          // followed; it may be gone.)
          if (isT(o, 'native') || (isT(o, 'obj') && o.builtin)) { this.touch(o); if (o.p.has(key)) o.p.set(key, unk(LOST)); return unk(node); }
          if (isT(o, 'obj') || isT(o, 'fn') || isT(o, 'native') || isT(o, 'host')) {
            this.touch(o); o.p.delete(key); keysChanged(o.p);
            if (isT(o, 'host') && o.proto) this.loseBuiltins(key, o.proto);
          } else if (isT(o, 'arr')) {
            const idx = /^(?:0|[1-9]\d{0,7})$/.test(key);
            // (`delete arguments[i]` ends what the i-th parameter and item
            // share: for certain, or, in an arm, maybe.)
            if (idx && o.alias && +key < o.alias.n) {
              const cut = o.alias.cut || (o.alias.cut = new Map());
              cut.set(+key, this.journal || this.writes || this.retJs.length ? (cut.get(+key) === 'cut' ? 'cut' : 'maybe') : 'cut');
              this.keyedArgs = true;
              try { this.touch(o); } finally { this.keyedArgs = false; }
            } else this.touch(o);
            if (idx) { if (+key < o.a.length) delete o.a[+key]; } else if (o.p) { o.p.delete(key); keysChanged(o.p); }
          } else if (o === null || o === undefined) fail();
        }
        return true;
      }
      const v = this.ev(node.x, scope);
      if (node.op === 'void') return undefined;
      if (node.op === '!' && isUnk(v)) { const t = truthy(v); return t === null ? this.depends(node, v.o) : !t; }
      if (isUnk(v) && v.iv) {
        if (node.op === '-') return ivMake(-v.iv[1], -v.iv[0], node);
        if (node.op === '+') return unkAs(v, node);
        if (node.op === '~') { const i = ivInt(v.iv); return i === undefined ? unk(node) : ~i; }
      }
      if (isUnk(v)) return this.derived(node, v.o, node.op !== 'typeof');
      switch (node.op) {
        case '!': return !truthy(v);
        case '-': return -toNum(v);
        case '+': return toNum(v);
        case '~': return ~toNum(v);
        case 'await': return v;
        default: return unk(node);
      }
    }

    evUpdate(node, scope) {
      const old = this.ev(node.x, scope);
      if (isUnk(old) && old.iv) {
        const d = node.op === '++' ? 1 : -1;
        const nv = ivMake(old.iv[0] + d, old.iv[1] + d, node);
        this.assignTo(node.x, nv, scope);
        return node.prefix ? nv : old;
      }
      if (isUnk(old)) { const u = this.derived(node, old.o, true); this.assignTo(node.x, u, scope); return u; }
      // (A conversion that fails here: the target is still written.)
      let n;
      try { n = toNum(old); } catch (e) { if (e !== FAIL) throw e; this.mayThrow(); this.assignTo(node.x, unk(node), scope); return unk(node); }
      const nv = node.op === '++' ? n + 1 : n - 1;
      this.assignTo(node.x, nv, scope);
      return node.prefix ? nv : n;
    }

    evAssign(node, scope) {
      let v;
      if (node.op === '=') v = this.ev(node.x, scope);
      else if (node.op === '&&=' || node.op === '||=' || node.op === '??=') {
        const cur = this.ev(node.target, scope);
        const c = node.op === '??=' ? nullish(cur) : truthy(cur);
        if (c === null) {
          // (The right side runs or not, and the assignment with it: an arm.)
          const x = node.xas || (node.xas = (this.b.hold(OBJECT_BYTES), { k: 'assign', op: '=', target: node.target, x: node.x, s: node.s, e: node.e }));
          return this.exprArms(x, [x], true, scope, null, undefined, cur);
        } else if ((node.op === '&&=' && !c) || (node.op === '||=' && c) || (node.op === '??=' && !c)) return cur;
        else v = this.ev(node.x, scope);
      } else {
        const cur = this.ev(node.target, scope);
        const h = this.tmp(cur);
        const r = h ? this.evHolding(h, node.x, scope) : this.ev(node.x, scope);
        // (What it gives not known: the target is written all the same, a
        // value not known.)
        try { v = this.binop(node.op.slice(0, -1), cur, r); } catch (e) { if (e !== FAIL) throw e; this.mayThrow(); v = this.failO ? this.tag(unk(node), this.failO) : unk(node); if (this.failO && this.failNum) v.num = true; this.failO = null; }
      }
      this.assignTo(node.target, v, scope);
      return v;
    }

    assignTo(target, v, scope) {
      if (target.k === 'id') { this.setVar(target.name, v, scope); return; }
      if (target.k === 'member') {
        const h = this.tmp(v);
        let o, k;
        if (h) {
          try {
            o = this.ev(target.obj, scope);
            k = target.computed ? this.ev(target.prop, scope) : target.prop.v;
          } finally { this.untmp(h); }
        } else {
          o = this.ev(target.obj, scope);
          k = target.computed ? this.ev(target.prop, scope) : target.prop.v;
        }
        if (ivZero(k)) k = 0;
        if (lostObj(o)) this.intoLost(o, [v]);
        if (unkKey(k)) {
          if (lostObj(k)) this.convLost();
          // (An array or object written at a place not known: lost, it
          // holds what it held and `v`, `lostFrom`.)
          const st = (isT(o, 'arr') || isT(o, 'obj')) && !o.p ? { a: isT(o, 'arr') ? o.a.slice(0, ORIGIN_ITEMS) : null, p: isT(o, 'obj') ? o.p : null } : null;
          this.anyKey(o);
          if (st && lostObj(o)) { this.lostFrom(o, [st, { a: [v], p: null }]); o.holes = true; if (o.a === undefined && !(st.a && st.a.length) && !(st.p && st.p.size) && this.oOf(v)) o.pure = true; }
          return;
        }
        // (A write through a value not known: not followed.)
        if (isUnk(o)) { if (!lostObj(o)) this.unfollowed++; this.convMaybe(k); return; }
        this.setProp(o, k, v);
      }
    }

    // A property or an array item written. An object takes up to 4 096
    // properties (an object literal any number); what each holds is
    // counted (see `store`).
    setProp(o, k, v, literal) {
      // (`undefined.x = 1` throws.)
      if (o === null || o === undefined) fail();
      // The name, as the engine makes it (the script's own `toString`
      // first). A write that cannot be carried out leaves the object not
      // known (`anyKey`), as one to a name not known.
      let key;
      try { key = this.keyOf(k); } catch (e) { if (e === FAIL) this.anyKey(o); throw e; }
      k = key;
      // (A property not writable, an object no longer extensible: the
      // engine leaves it, or throws. An accessor: its setter runs, as an
      // arm. What the property holds then is not known, nor, where it is
      // not the object's own, whether it now is: these marks may come
      // from an arm, `fixed`.)
      if ((isT(o, 'obj') || isT(o, 'fn')) && (o.fixed || o.proto || o.noExt)) {
        const fx = this.fixedAt(o, key);
        if (fx && typeof fx === 'object') this.accessorRun(fx.set, o, [v], this.engineNode);
        // (One the object may not have, a merge's: whether it has it now
        // is not known either.)
        const own = o.p.has(key) && !maybeMissing(o.p.get(key));
        if (fx === 'data' || (fx && typeof fx === 'object') || (o.noExt && !own)) { this.mayThrow(); v = own ? unk(LOST) : { t: 'unk', node: LOST, miss: true }; }
      }
      // (A frozen array, written: not followed.)
      if (o && o.frozen) { this.mayThrow(); this.lose(o); return; }
      // The global object's properties are the global variables.
      if (o === this.globalObj) { this.put(this.global.vars, key, v); return; }
      // (`arguments[i]`: the write is followed to the parameter below.)
      this.keyedArgs = !!(o && o.alias && /^(?:0|[1-9]\d{0,7})$/.test(key));
      if (o && typeof o === 'object' && (this.writes || this.journal || this.retJs.length)) {
        const tv = this.writes && this.writes.vals;
        if (tv) {
          // (A `try` block's write, value by value: `wroteKey`.)
          const old = isT(o, 'arr') && /^(?:0|[1-9]\d{0,7})$/.test(key) ? (+key < o.a.length ? o.a[+key] : MISSING) : o.p instanceof Map ? (o.p.has(key) ? o.p.get(key) : MISSING) : MISSING;
          this.keyed = true;
          try { this.touch(o); } finally { this.keyed = false; }
          this.wroteKey(o, key, old, v);
        } else this.touch(o);
      }
      this.keyedArgs = false;
      if (isT(o, 'arr')) {
        if (key === 'length') {
          const n = toNum(v);
          if (n >= 0 && n <= MAX_ARRAY && Number.isInteger(n)) { this.b.work(Math.abs(n - o.a.length)); this.slots(n - o.a.length); o.a.length = n; }
          return;
        }
        if (/^(?:0|[1-9]\d{0,7})$/.test(key)) {
          const i = +key;
          if (i > MAX_ARRAY) fail();
          if (i >= o.a.length) { this.b.work(i - o.a.length); this.slots(i + 1 - o.a.length); }
          this.store(o.a[i], v);
          o.a[i] = v;
          if (o.alias && i < o.alias.n) this.aliasWrite(o, i, v);
          return;
        }
        // Any other name: a property of the array (a match's `index`).
        if (CONV_KEYS.has(key) && (isT(v, 'fn') || isT(v, 'native')) && this.convFns.size <= 16) this.convFns.add(v);
        if (!o.p) o.p = new Map();
        // (As an object's: up to 4 096 names; past them the array is not
        // known.)
        if (o.p.has(key) || o.p.size < 4096) { if (!o.p.has(key)) this.slots(4); this.store(o.p.get(key), v); o.p.set(key, v); markMissing(o.p, v); } else this.anyKey(o);
        return;
      }
      if (isT(o, 're')) {
        // (Set to a value not known, or to an object whose conversion
        // runs later: not known, `liUnk`, until it is set again or a
        // call sets it.)
        if (key === 'lastIndex') {
          this.touch(o);
          if (!isPrim(v) || isUnk(v)) o.liUnk = true;
          else { const n = toNum(v); o.liUnk = false; o.re.lastIndex = Number.isFinite(n) ? Math.max(0, Math.min(Math.trunc(n), 2 ** 31)) : 0; }
        }
        else this.anyKey(o);
        return;
      }
      if (CONV_KEYS.has(key) && (isT(v, 'fn') || isT(v, 'native')) && this.convFns.size <= 16) this.convFns.add(v);
      if (isT(o, 'obj') || isT(o, 'fn') || isT(o, 'native') || isT(o, 'host')) {
        // (Its prototype replaced: what it inherits is not followed.)
        if (key === '__proto__' && (isT(o, 'obj') || isT(o, 'fn'))) { this.lose(o); return; }
        // (A COM object's member: in any case, never the model's state.)
        if (isT(o, 'host') && o.com) key = comKey(key);
        // (A stream's Type, Charset and Position, as the object takes them.)
        if (isT(o, 'host') && o.com && this.hostKind(o) === 'stream') v = this.streamSet(o, key, v);
        const has = o.p.has(key);
        if (has || literal || o.p.size < 4096) {
          // A new property keeps its name too (`o[s + i] = 1` with `s` a
          // megabyte long).
          if (!has) { this.slots(4); if (key.length > 64) { this.b.work(key.length); this.b.hold(key.length * 2); } }
          this.store(o.p.get(key), v);
          o.p.set(key, v);
          markMissing(o.p, v);
        } else this.anyKey(o);
        if (isT(o, 'host')) this.hostSet(o, key, v);
      }
    }

    hostSet(o, key, v) {
      if (o.proto) this.loseBuiltins(key, o.proto);
      if (o.com && this.probing) fail();
      // (A file's or a folder's Name set: it is renamed, in its folder.)
      if (o.com && key === 'name' && (o.name === 'fso-file' || o.name === 'fso-folder')) this.renameHost(o, v);
    }

    renameHost(o, v) {
      const W = this.world;
      const opt = this.effOpt(null);
      if (o.name === 'fso-file') {
        const ps = this.hg(o, H_PATH);
        if (!ps || ps === GONE) return;
        const to = ScriptEval.renamed(ps.p, this.pieces(v));
        W.copy('File.Name', ps.p, to, opt, true);
        this.hs(o, H_PATH, { st: true, p: to });
        return;
      }
      const p = this.pieces(o.p.get(H_VALUE));
      W.copyTree('Folder.Name', p, ScriptEval.renamed(p, this.pieces(v)), opt, true, false);
      o.p.set(H_VALUE, unk(LOST));
    }

    // Does a destination name the folder something goes in (`C:\\u\\`)?
    intoFolder(p) { const l = p[p.length - 1]; return typeof l === 'string' && /[\\/]$/.test(l); }

    evNary(node, scope) {
      const op = node.op;
      if (op === '&&' || op === '||' || op === '??') {
        let v;
        for (let i = 0; i < node.items.length; i++) {
          v = this.ev(node.items[i], scope);
          if (i === node.items.length - 1) break;
          if (isUnk(v)) {
            const t = op === '??' ? nullish(v) : truthy(v);
            if (t === null) {
              // (What follows runs or not: an arm, made once per place.)
              const rests = node.rests || (node.rests = []);
              const rest = rests[i] || (rests[i] = (this.b.hold(OBJECT_BYTES), i + 2 === node.items.length ? node.items[i + 1] : { k: 'nary', op, items: node.items.slice(i + 1), s: node.items[i + 1].s, e: node.e }));
              const nw = op === '??' ? null : this.narrowing(node.items[i], scope);
              const pick = nw && { pre: [nw.pre[op === '&&' ? 0 : 1]] };
              return this.exprArms(node, [rest], true, scope, pick, rest, v);
            }
            if (op === '??' ? !t : (op === '&&' ? !t : t)) return v;
            continue;
          }
          if (op === '&&' && !truthy(v)) return v;
          if (op === '||' && truthy(v)) return v;
          if (op === '??' && v !== null && v !== undefined) return v;
        }
        return v;
      }
      let acc = this.ev(node.items[0], scope);
      for (let i = 1; i < node.items.length; i++) {
        const it = node.items[i];
        let b;
        const h = it.k === 'lit' ? 0 : this.tmp(acc);
        b = h ? this.evHolding(h, it, scope) : this.ev(it, scope);
        acc = this.binop(op, acc, b, node);
      }
      return acc;
    }

    // A conversion the engine may or may not make (what is on the other
    // side is not known: an object that `null` or a string, `==` that
    // compares objects without converting): the script's own
    // `valueOf` / `toString` / `join` it would call run as arms, each
    // once at most; a value whose conversion runs none of its code needs
    // nothing.
    convMaybe(v) {
      if (!v || typeof v !== 'object') return;
      // (An object no longer known: which of the script's conversions it
      // has is not known either.)
      if (lostObj(v)) { this.convLost(); return; }
      const fns = this.convOf(v);
      // (Not known: a call of a function not known, not followed, as
      // `toPrim` has it.)
      if (!fns) { this.unfollowed++; return; }
      for (const f of fns) {
        let g = f;
        while (g && g.t === 'native' && g.of) g = g.of;
        this.branchUnknown([{ k: 'xcall', f, o: v, args: [], node: this.engineNode }], true, (g && g.scope) || this.global);
      }
    }

    // The script's own conversions of `v` (an object of its, an array
    // given its own): the functions; null when one is not known.
    convOf(v) {
      const fns = [];
      if ((isT(v, 'obj') || isT(v, 'fn')) && customPrim(v)) {
        for (const n of ['Symbol.toPrimitive', 'valueOf', 'toString']) {
          const f = this.ownOrInherited(v, n);
          if (isUnk(f)) return null;
          if (isT(f, 'fn') || isT(f, 'native')) fns.push(f);
        }
      } else if (isT(v, 'arr') && ownPrim(v)) {
        for (const n of ['Symbol.toPrimitive', 'valueOf', 'toString', 'join']) {
          const f = v.p.get(n);
          if (isUnk(f)) return null;
          if (isT(f, 'fn') || isT(f, 'native')) fns.push(f);
        }
      }
      return fns;
    }

    // The engine's ToPrimitive. `hint` is the specification's: 'string'
    // where it wants text (String(), a template, a property name, the
    // string built-ins' arguments), 'number' where it wants a number;
    // none for `+` and `==`.
    toPrim(v, hint) {
      if (isPrim(v)) return v;
      // (`toString` / `valueOf` / `join` of a prototype changed.)
      if (this.platform) { const kd = protoKind(v); if (this.builtinChanged('toString', kd) || this.builtinChanged('valueOf', kd) || this.builtinChanged('join', kd) || this.builtinChanged('source', kd)) fail(); }
      // The script's own `valueOf` / `toString` (on the object or what it
      // inherits from `new`): called as the engine calls them, `valueOf`
      // first unless a string is wanted; one that gives an object is
      // passed over; past both, a TypeError.
      if ((isT(v, 'obj') || isT(v, 'fn')) && customPrim(v)) {
        if (this.ownOrInherited(v, 'Symbol.toPrimitive') !== undefined) fail();
        const order = hint === 'string' ? ['toString', 'valueOf'] : ['valueOf', 'toString'];
        for (const name of order) {
          const f = this.ownOrInherited(v, name);
          if (isUnk(f)) fail();
          if (f === undefined && name === 'toString') { if (v.builtin) fail(); return isT(v, 'obj') ? '[object Object]' : this.fnSource(v); }
          if (!(isT(f, 'fn') || isT(f, 'native'))) continue;
          const r = this.call(f, v, [], this.engineNode);
          if (isUnk(r) || isT(r, 'part')) fail();
          if (isPrim(r)) return r;
        }
        fail();
      }
      // An array's own methods: `valueOf` gives the array (passed over),
      // `toString` calls its `join`.
      if (isT(v, 'arr') && ownPrim(v)) {
        if (v.p.has('Symbol.toPrimitive')) fail();
        const own = (name) => { const f = v.p.get(name); if (isUnk(f)) fail(); return f; };
        for (const name of hint === 'string' ? ['toString', 'valueOf'] : ['valueOf', 'toString']) {
          let f = v.p.has(name) ? own(name) : undefined;
          if (f === undefined) {
            if (name === 'valueOf') continue;
            if (!v.p.has('join')) return joinArr(v, ',');
            f = own('join');
            if (!(isT(f, 'fn') || isT(f, 'native'))) return '[object Array]';
          } else if (!(isT(f, 'fn') || isT(f, 'native'))) continue;
          const r = this.call(f, v, [], this.engineNode);
          if (isUnk(r) || isT(r, 'part')) fail();
          if (isPrim(r)) return r;
        }
        fail();
      }
      if (isT(v, 'arr') || isT(v, 'obj') || isT(v, 're')) return toStr(v);
      if (isT(v, 'fn')) return this.fnSource(v);
      if (isT(v, 'native') && v.bound) return 'function () { [native code] }';
      fail();
      return null;
    }

    // Where the operands of `op` that gives no value came from (`failO`):
    // a comparison's result only depends on them; an arithmetic one is a
    // number computed from them (`failNum`), whose digits only depend on
    // them; `+` too where both are numbers (a string joined with `+`
    // carries them, `partial`; an operand of a type not known may be one).
    // (`+` that may give text: a number's digits in it only depend on
    // it, `tOf`.)
    failOp(op, a, b) {
      const num = numLike;
      const text = op === '+' && !(num(a) && num(b));
      const os = text ? this.world.union(this.tOf(a), this.tOf(b)) : this.world.union(this.oOf(a), this.oOf(b));
      if (TEST_OPS.has(op)) { this.failO = this.world.depend(os); this.failNum = false; } else { this.failO = this.world.derive(os); this.failNum = !text; }
    }

    binop(op, a, b) {
      // (A host object that stands for a value, a folder for its path:
      // that value.)
      if (isT(a, 'host') && a.p.has(H_VALUE)) a = a.p.get(H_VALUE);
      if (isT(b, 'host') && b.p.has(H_VALUE)) b = b.p.get(H_VALUE);
      if (isUnk(a) && a.iv || isUnk(b) && b.iv) {
        const r = this.ivBinop(op, a, b);
        if (r !== undefined) return r;
      }
      if (isUnk(a) || isUnk(b)) {
        // (The other side's conversion, maybe: `in` converts the name when
        // what it looks in is an object; `===` and `instanceof` convert
        // nothing.)
        if (op !== '===' && op !== '!==' && op !== 'instanceof') {
          if (op === 'in') { if (isUnk(b)) this.convMaybe(a); else if (lostObj(a)) this.convLost(); } else { this.convMaybe(isUnk(a) ? b : a); if (lostObj(a) || lostObj(b)) this.convLost(); }
        }
        // (A comparison true, or false, for every value each side may be.)
        if (CMP_OPS.has(op) && (a && a.may || b && b.may)) {
          const xs = mayVals(a), ys = mayVals(b);
          // (Only primitives: an object's conversion would run the
          // script's code once a pair.)
          if (xs && ys && xs.concat(ys).every(x => x === MISSING || isPrim(x))) {
            let r = null;
            for (const x of xs) for (const y of ys) {
              const v = this.binop(op, x === MISSING ? undefined : x, y === MISSING ? undefined : y);
              if (r === null) r = v; else if (r !== v) fail();
            }
            return r;
          }
        }
        // (A value not known that is a string, `str`, joins as one: its
        // pieces stay not known, and decide nothing, `evUnary`.)
        if (op === '+' && (typeof a === 'string' || typeof b === 'string' || isT(a, 'part') || isT(b, 'part') || (isUnk(a) && a.str) || (isUnk(b) && b.str))) return this.partial(a, b);
        // (Its value not known: computed from where they came from, or,
        // a comparison, only depending on them. The expression that
        // fails takes them, `ev`.)
        this.failOp(op, a, b);
        fail();
      }
      if (isT(a, 'part') || isT(b, 'part')) { if (op === '+') return this.partial(a, b); this.failOp(op, a, b); fail(); }
      // Comparing two long strings reads them.
      if (typeof a === 'string' && typeof b === 'string' && op !== '+' && a.length > 256 && b.length > 256) this.b.work(Math.min(a.length, b.length));
      switch (op) {
        case '+': {
          const x = this.toPrim(a), y = this.toPrim(b);
          if (typeof x === 'string' || typeof y === 'string') {
            const s = toStr(x), t = toStr(y);
            if (s.length + t.length > this.b.maxString) fail();
            return s + t;
          }
          return toNum(x) + toNum(y);
        }
        case '-': return toNum(this.toPrim(a)) - toNum(this.toPrim(b));
        case '*': return toNum(this.toPrim(a)) * toNum(this.toPrim(b));
        case '/': return toNum(this.toPrim(a)) / toNum(this.toPrim(b));
        case '%': return toNum(this.toPrim(a)) % toNum(this.toPrim(b));
        case '**': return Math.pow(toNum(this.toPrim(a)), toNum(this.toPrim(b)));
        case '<<': return toNum(this.toPrim(a)) << toNum(this.toPrim(b));
        case '>>': return toNum(this.toPrim(a)) >> toNum(this.toPrim(b));
        case '>>>': return toNum(this.toPrim(a)) >>> toNum(this.toPrim(b));
        case '&': return toNum(this.toPrim(a)) & toNum(this.toPrim(b));
        case '|': return toNum(this.toPrim(a)) | toNum(this.toPrim(b));
        case '^': return toNum(this.toPrim(a)) ^ toNum(this.toPrim(b));
        case '===': return a === b;
        case '!==': return a !== b;
        case '==': case '!=': {
          let r;
          if (isPrim(a) && isPrim(b)) r = (a == b);
          else if (!isPrim(a) && !isPrim(b)) r = a === b;
          // (An object and null or undefined: unequal, nothing converted.)
          else if (a === null || a === undefined || b === null || b === undefined) r = false;
          else r = (this.toPrim(a) == this.toPrim(b));
          return op === '==' ? r : !r;
        }
        case '<': case '>': case '<=': case '>=': {
          const x = this.toPrim(a), y = this.toPrim(b);
          if (typeof x === 'string' && typeof y === 'string') return op === '<' ? x < y : op === '>' ? x > y : op === '<=' ? x <= y : x >= y;
          const m = toNum(x), n = toNum(y);
          return op === '<' ? m < n : op === '>' ? m > n : op === '<=' ? m <= n : m >= n;
        }
        case 'in': {
          if (!(isT(b, 'obj') || isT(b, 'fn') || isT(b, 'arr'))) fail();
          const key = this.keyOf(a);
          if ((isT(b, 'obj') || isT(b, 'fn')) && maybeMissing(b.p.get(key))) fail();
          if (this.platform && this.builtinChanged(key, protoKind(b))) fail();
          // (What every object inherits, a function's own names, a
          // built-in object's members: not followed.)
          if ((isT(b, 'obj') || isT(b, 'fn')) && !b.p.has(key) && (INHERITED.has(key) || (isT(b, 'fn') && FN_OWN.has(key)) || (b.builtin && hadBy(b.builtin, key)))) fail();
          if (isT(b, 'obj') && !b.p.has(key) && inheritsNames(b)) fail();
          if (isT(b, 'obj') || isT(b, 'fn')) return b.p.has(key);
          // (An array: its items, not its holes; `length`; its own names.
          // What it inherits is not listed here.)
          if (key === 'length' || (b.p && b.p.has(key))) return true;
          if (/^(?:0|[1-9]\d{0,8})$/.test(key)) return +key in b.a;
          fail();
          return null;
        }
        case 'instanceof': fail(); return null;
        default: fail(); return null;
      }
    }

    partial(a, b) {
      const piece = (v) => {
        if (typeof v === 'string') return [v];
        if (isT(v, 'part')) return v.p;
        // (Where it came from stays with the piece: `tag`.)
        // (And which value it is, `u`: the same value written twice names
        // the same thing, `Vm.pieces`.)
        // (A number's digits only depend on where it came from.)
        if (isUnk(v)) return [v.o || v.el ? { node: v.node, o: numLike(v) || numsIn(v) ? this.world.depend(v.o) : v.o || null, el: v.el || null, u: v } : { node: v.node, u: v }];
        if (isPrim(v)) return [toStr(v)];
        fail();
        return null;
      };
      const out = piece(a).slice();
      for (const x of piece(b)) {
        if (typeof x === 'string' && typeof out[out.length - 1] === 'string') out[out.length - 1] += x;
        else out.push(x);
      }
      if (out.length > 64) fail();
      let len = 0;
      for (const x of out) if (typeof x === 'string') len += x.length;
      if (len > this.b.maxString) fail();
      return { t: 'part', p: out };
    }

    evCall(node, scope) {
      const callee = node.callee;
      if (callee.k === 'id' && (callee.name === 'eval' || callee.name === 'execScript') && !this.lookup(callee.name, scope)) {
        const args = this.argList(node.args, scope);
        const d0 = this.depth;
        try {
          const code = args[0];
          // (Code not known, or an `eval` that may have been replaced: not
          // followed.)
          if (isUnk(code) || isT(code, 'part') || (this.platform && this.platform.all)) { this.codeSink(node, code, callee.name); this.unfollowedCall(args); return unk(node); }
          if (typeof code !== 'string') return code;
          const r = this.runLayer(node, code, 'eval', scope, node.args[0] && node.args[0].k !== 'lit');
          return r === undefined ? undefined : r;
        } catch (e) {
          this.depth = d0;
          if (isStackError(e)) return unk(node);
          throw e;
        } finally { if (args.held) this.b.release(args.held); }
      }
      if (callee.k === 'member') {
        const o = this.ev(callee.obj, scope);
        const ho = this.tmp(o);
        if (!ho) return this.methodCall(node, callee, o, scope);
        try { return this.methodCall(node, callee, o, scope); } finally { this.untmp(ho); }
      }
      const f = this.ev(callee, scope);
      const args = this.argList(node.args, scope);
      // (A COM object called: its default member.)
      if (isT(f, 'host') && f.com) {
        const r = this.comInvoke(f, args, node);
        if (isUnk(r) && !this.modelled) this.miss(node);
        this.modelled = false;
        if (args.held) this.b.release(args.held);
        return r;
      }
      const known = isT(f, 'fn') || isT(f, 'native');
      if (!known) { this.miss(node); if (isUnk(f)) this.unfollowedCall(args); }
      // (A function not known: its value is computed from its arguments,
      // as far as anyone can say, `tag`.)
      const none = () => (isUnk(f) ? this.computed(node, this.tOfAll(args)) : unk(node));
      if (!args.held) return known ? this.call(f, undefined, args, node) : none();
      try {
        if (known) return this.call(f, undefined, args, node);
        return none();
      } finally { this.b.release(args.held); }
    }

    method(node, o, k, args, scope) {
      // `t[k]()` on an array or object whose key is not known: any of its
      // functions, each as an arm (a few at most; past them, anything it
      // can reach); an array's own methods may change it.
      if (!isUnk(o) && unkKey(k) && (isT(o, 'arr') || isT(o, 'obj'))) {
        this.miss(node);
        const fns = [];
        for (const v of isT(o, 'arr') ? o.a : o.p.values()) if (isT(v, 'fn') || isT(v, 'native')) { if (!fns.includes(v)) fns.push(v); }
        if (isT(o, 'arr') && o.p) for (const v of o.p.values()) if ((isT(v, 'fn') || isT(v, 'native')) && !fns.includes(v)) fns.push(v);
        if (isT(o, 'arr')) this.lose(o);
        if (fns.length > 8) this.havoc(scope, false);
        else if (fns.length) this.branchUnknown(fns.map(f => ({ k: 'xcall', f, o, args, node })), true, scope);
        this.unfollowedCall(args);
        return unk(node);
      }
      if (isUnk(o) || unkKey(k)) {
        this.miss(node);
        // (An array's own method on one whose items are not known changes
        // that array only, unless it is handed a function.)
        // (What an array's method puts in a lost array: `intoLost`. On one
        // that holds only what came from somewhere, `pure`, what it gives
        // is computed from that, as followed.)
        const lo = lostObj(o) && o.was === 'arr' && !unkKey(k) ? o.of || o : null;
        const km = lo ? toStr(k) : '';
        if (lo && MUTATING.has(km)) this.intoLost(lo, km === 'push' || km === 'unshift' ? args : km === 'splice' ? args.slice(2) : km === 'fill' ? args.slice(0, 1) : []);
        if (lo && lo.pure && ARRAY_METHODS.has(km) && !CALLS_BACK.has(km) && !args.some(x => isT(x, 'fn') || isT(x, 'native'))) return this.withOrigins(unk(node), Object.assign({}, o, { o: lo.o, arr: true }), args, km);
        if (lo && ARRAY_METHODS.has(km) && !args.some(x => isUnk(x) || isT(x, 'fn') || isT(x, 'native'))) return this.computed(node, this.tOfAll(args, o));
        // (A method of a built-in the model does not have: `Reflect.set`,
        // `JSON.parse` with a reviver.)
        // (Or a method reached from a built-in's name whose value is not
        // known here, `Object.assign`, `Array.prototype.push.apply`, after
        // code that could have changed anything: the built-in it most
        // likely still is may write what it is handed.)
        let base = node.callee && node.callee.obj;
        while (base && base.k === 'member') base = base.obj;
        if (base && base.k === 'id' && ((ES_GLOBALS.has(base.name) && !this.lookup(base.name, scope)) || MODEL_GLOBALS.has(base.name))) {
          const r = this.unmodelledBuiltin(args, node.callee.obj === base && !unkKey(k) ? base.name + '.' + toStr(k) : null);
          return r === undefined ? unk(node) : r;
        }
        // (The name, and the arguments a string's or an array's method
        // would convert: maybe.)
        if (!unkKey(k)) this.convMaybe(k);
        for (const x of args) this.convMaybe(x);
        this.unfollowedCall(args);
        // (A number's text, `toFixed` and the others: its digits only
        // depend on where the number came from, `failOp`.)
        // (`nt`: a number's text, which a callback may give, `probe`.)
        if (isUnk(o) && (o.num || o.iv) && !unkKey(k) && NUM_TEXT.has(toStr(k))) { const u = this.depends(node, this.oOfAll(args, o)); if (!Object.isFrozen(u)) u.nt = true; return u; }
        // (Computed from what it was called on and with: `tag`. A string's
        // method on a value not known that is a string, the answer to a
        // request, is one the evaluator knows: `withOrigins`.)
        // (A cut that is empty whatever the string: not known, as any
        // other, but it holds nothing of where the string came from,
        // `emptyCut`.)
        if (isUnk(o) && o.str && !lostObj(o) && !unkKey(k) && emptyCut(toStr(k), args)) return unk(node);
        if (isUnk(o) && !lostObj(o) && !unkKey(k) && ((STRING_METHODS.has(toStr(k)) && (o.str || o.num)) || (ARRAY_METHODS.has(toStr(k)) && o.arr && !MUTATING.has(toStr(k))) || (o.arr && (toStr(k) === 'reverse' || toStr(k) === 'sort')))) return this.withOrigins(unk(node), o, args, toStr(k));
        return this.computed(node, this.tOfAll(args, o));
      }
      const key = this.keyOf(k);
      // `document.write(html)`: a layer of the page.
      if (isT(o, 'host') && o.name === 'document' && (key === 'write' || key === 'writeln') && typeof args[0] === 'string') {
        let len = 0;
        for (const x of args) if (typeof x === 'string') len += x.length;
        if (len > this.b.maxString) return undefined;
        this.runLayer(node, args.map(x => (typeof x === 'string' ? x : '')).join(''), 'document.write', scope, true);
        return undefined;
      }
      if (isPrim(o) || isT(o, 'arr') || isT(o, 're')) {
        // (A method the script wrote on String.prototype or another: its
        // own function, called on this value.)
        if (this.platform && o !== null && o !== undefined && this.builtinChanged(key, protoKind(o)) && !(isT(o, 'arr') && o.p && o.p.has(key))) {
          const pf = this.protoValue(key, protoKind(o), node);
          if (isT(pf, 'fn') || isT(pf, 'native')) return this.call(pf, o, args, node);
          this.miss(node, 'changed:' + key.slice(0, 32));
          if (isUnk(pf)) this.unfollowedCall(args);
          return unk(node);
        }
        let r;
        try { r = this.primMethod(o, key, args, node); } catch (e) { if (e === FAIL) this.failOrigins(o, args, key); throw e; }
        return isUnk(r) && !r.o ? this.withOrigins(r, o, args, key) : r;
      }
      // (A string known in part: its methods give a value computed from
      // its pieces, `withOrigins`.)
      if (isT(o, 'part') && STRING_METHODS.has(key) && !(this.platform && this.builtinChanged(key, 'String'))) {
        if (emptyCut(key, args)) return unk(node);
        if (CALLS_BACK.has(key)) this.unfollowedCall(args);
        return this.withOrigins(unk(node), o, args, key);
      }
      // (A COM object's method: called, not read first, unless the script
      // put a function there.)
      const f = isT(o, 'host') && o.com && !o.p.has(comKey(key)) ? undefined : this.getProp(o, key, node);
      if (isT(f, 'fn') || isT(f, 'native')) return this.call(f, o, args, node);
      if (isT(o, 'host')) {
        // (A host's method handed the script's objects or functions may
        // change or call them.)
        if (args.some(x => isT(x, 'obj') || isT(x, 'arr') || isT(x, 'fn') || isT(x, 'native') || (isT(x, 'host') && x.proto))) this.unfollowedCall(args);
        const r = this.hostCall(o, key, args, node);
        // (Not one the model has: counted. One it has may answer with a
        // value not known, as the API would; and may throw, as every host
        // call may, but those that give what the model has whatever
        // happened outside the script, `COM_QUIET`, a stream written with
        // bytes and one read as text the model knows.)
        if (isUnk(r) && !this.modelled) this.miss(node, 'host:' + o.name.slice(0, 48) + '.' + key.slice(0, 32));
        else if (o.com) {
          const ck = this.hostKind(o) + '.' + String(key).toLowerCase();
          if (!(COM_QUIET.has(ck) || (ck === 'stream.write' && isT(args[0], 'bytes')) || (ck === 'stream.readtext' && typeof r === 'string'))) this.mayThrow();
        }
        this.modelled = false;
        return r;
      }
      this.miss(node);
      // (A built-in's method the model does not have: `Object.assign`,
      // `Object.defineProperty`, `unhad`.)
      // (One the model does not have on another built-in, `Math.cbrt`:
      // not known, and not followed.)
      const had = isUnk(f) && !f.unhad;
      if (had) this.unfollowedCall(args);
      else if ((f === undefined || isUnk(f)) && isT(o, 'native')) { const r = this.unmodelledBuiltin(args, MODEL_GLOBALS.has(o.name) ? o.name + '.' + key : null); if (r !== undefined) return r; }
      return had ? this.computed(node, this.tOfAll(args)) : unk(node);
    }

    // Code not known handed to what runs code (`eval`, `Function`, a
    // string timer): where it came from is run there.
    codeSink(node, code, api) {
      if (!this.oOf(code) || this.probing) return;
      this.world.run('eval', api, this.pieces(code), this.effOpt(node));
    }

    // A built-in's work on `o` and `args`: a value not known that it
    // gives (`withOrigins`), or a failure (`failOrigins`), is computed
    // from where they came from (`tag`).
    //
    // What the result holds of them, by the built-in (`name`): a test
    // (`isNaN`, `includes`) or a place in the string it searched
    // (`indexOf` on it) only depends on them; a number read from them
    // (`charCodeAt`, `parseInt`, `Math.floor`) is a number computed
    // from them; a number's digits (`n.toString()`) only depend on it.
    //
    // A number or a boolean it was given carries none of its content into
    // what it gives, unless that is a number (`NUM_FNS`, a number read
    // from a number) or a character whose code it is (`CHAR_FNS`): `tOf`.
    withOrigins(r, o, args, name) {
      const W = this.world;
      let os;
      if (DEP_FNS.has(name) || (isUnk(o) && o.num && (name === 'toString' || name === 'toFixed'))) os = W.depend(this.oOfAll(args, o));
      // (Joined as they are: what they hold, as text joined by `+`.)
      else if (name === 'join' || name === 'concat' || name === 'toString' || name === 'valueOf' || name === 'String') os = this.tOfAll(args, o);
      else if (SEARCH_FNS.has(name)) os = W.union(W.depend(this.oOf(o)), W.derive(this.oOfAll(args)));
      else os = W.derive(NUM_FNS.has(name) || CHAR_FNS.has(name) ? this.oOfAll(args, o) : this.tOfAll(args, o));
      if (!os) return r;
      const u = this.tag(r, os);
      const arrIn = isT(o, 'arr') || (isUnk(o) && o.arr);
      if (isUnk(u) && u !== r && (NUM_FNS.has(name) || SEARCH_FNS.has(name))) u.num = true;
      else if (isUnk(u) && u !== r && (name === 'split' || name === 'match' || name === 'exec' || (arrIn && (ARR_FNS.has(name) || name === 'sort')))) u.arr = true;
      else if (isUnk(u) && u !== r && STR_FNS.has(name)) u.str = true;
      // (Strings, each: what a string cut in pieces gives, and a cut or
      // another order of those, `probe`.)
      if (isUnk(u) && u !== r && u.arr && !Object.isFrozen(u) && (name === 'split' || name === 'match' || (isUnk(o) && o.strs === true && (name === 'slice' || name === 'filter' || name === 'reverse' || name === 'sort')))) u.strs = true;
      // (Numbers only: mapped by a built-in that gives a number, or by a
      // function of the script's own that does, `probe`; cut from numbers
      // only, or those sorted, whatever the comparator, `numsIn`.)
      if (isUnk(u) && u !== r && u.arr && !Object.isFrozen(u) && ((name === 'map' && isT(args[0], 'native') && NUM_FNS.has(args[0].name)) || (numsIn(o) && (name === 'slice' || name === 'filter' || name === 'reverse' || name === 'sort'))
        || (name === 'map' && isT(args[0], 'fn') && isUnk(o) && this.givesNumbers(args[0], [this.itemOf(o)])))) u.nums = true;
      // (Numbers folded by a function of the script's own that gives a
      // number each time: a number, whose digits only depend on them.)
      if (isUnk(u) && u !== r && !Object.isFrozen(u) && (name === 'reduce' || name === 'reduceRight') && isT(args[0], 'fn') && isUnk(o) && this.foldsNumbers(args[0], o, args)) u.num = true;
      return u;
    }

    // An item of an array not known, as a callback is handed it: a value
    // not known computed from what the array holds; a number where it
    // holds numbers only (`numsIn`), a string where it holds strings.
    itemOf(o) {
      const u = this.derived(LOST, this.oOf(o));
      if (Object.isFrozen(u)) return u;
      if (numsIn(o)) { u.num = true; u.nums = true; } else if (o.strs) u.str = true;
      return u;
    }

    // Does a value hold none of what it was made from: a number, numbers
    // only, or a number's text (`nt`)? Only text carries content (`tOf`).
    numOnly(v) { return v !== NO_VAL && (numLike(v) || numsIn(v) || (isUnk(v) && v.nt === true)); }

    // Does `f`, a function of the script's own handed to `map`, give a
    // number, numbers only or a number's text for `args`? Asked by running
    // it (`probe`), each time: what it gives may rest on what the script
    // holds then.
    givesNumbers(f, args) { return this.numOnly(this.probe(f, args)); }

    // `reduce` with `f`: a number each time, from the first value (the one
    // given, or an item) and from what it gave before.
    foldsNumbers(f, o, args) {
      const item = this.itemOf(o);
      const first = args.length > 1 ? args[1] : item;
      if (!this.numOnly(first)) return false;
      if (!this.givesNumbers(f, [first, item])) return false;
      const next = this.derived(LOST, this.oOf(o), true);
      return this.givesNumbers(f, [next, item]);
    }

    // What a function of the script's own gives for `args`, asked without
    // following it: run as an arm whose writes are thrown away (as a
    // handler the host calls is, `hostCalls`), within PROBE_STEPS, not
    // inside another, not past the arms' depth. Nothing it does is
    // listed: a host object it reaches ends it. NO_VAL when it gave
    // nothing that can be said.
    // (It leaves no trace: where the evaluation stands, PROBE_KEEP, is
    // put back, whatever way the callback ended, out of its steps too;
    // the functions it made and called are as before, `unCall`; nothing
    // it could not follow is counted, `miss`.)
    // (The memory count is not put back to what it was before: what the
    // callback's arm held is given back by the arm itself, out of its
    // steps too (`runArm`), and what is left counted is what any call
    // leaves, an array it made, as much when it ends as when it is
    // stopped. A count put back would also take off what the arms
    // around it hold of the objects it touched, which they give back
    // themselves when they end: counted twice off, the count would run
    // under what the evaluation holds.)
    probe(f, args) {
      if (this.probing || this.specDepth >= SPEC_MAX - 2 || this.callDepth >= MAX_CALL_DEPTH - 2) return NO_VAL;
      const fr = this.frame, mr = fr.maybeRet, ex = fr.exits;
      const was = PROBE_KEEP.map(k => this[k]);
      const layers = this.layerStack.length, rets = this.retJs.length, made = this.made.length;
      const log = this.callLog;
      const out = { v: NO_VAL };
      let short = true;
      this.probing = true;
      this.callLog = [];
      try {
        short = this.b.capped(PROBE_STEPS, () => {
          const v = this.runArm({ k: 'xprobe', f, args, node: f.node, out }, this.global, () => {});
          this.b.release(v.n * SLOT_BYTES);
          for (const x of v.objs.values()) this.b.release(x.held);
        });
      } finally {
        this.unCall(log);
        this.probing = false;
        PROBE_KEEP.forEach((k, i) => { this[k] = was[i]; });
        if (this.layerStack.length > layers) this.layerStack.length = layers;
        if (this.retJs.length > rets) this.retJs.length = rets;
        if (this.made.length > made) this.made.length = made;
        fr.maybeRet = mr; fr.exits = ex;
      }
      return short ? NO_VAL : out.v;
    }

    // (Not while a callback runs to see what it gives: `probe`.)
    miss(node, name) { if (this.probing) this.mayThrow(); else super.miss(node, name); }

    // The functions an arm thrown away called are not called: their
    // counts go back, so each is still visited at the end as a function
    // nothing called (`run1`).
    unCall(outer) {
      const log = this.callLog;
      for (let i = log.length - 2; i >= 0; i -= 2) log[i].calls = log[i + 1];
      this.callLog = outer;
    }

    failOrigins(o, args, name) {
      if (this.failO) return;
      const os = NUM_FNS.has(name) || CHAR_FNS.has(name) ? this.oOfAll(args, o) : this.tOfAll(args, o);
      if (os) this.failO = this.world.derive(os);
    }

    // Object.assign(target, …sources): each source's own names, in order,
    // written to the target (`setProp`). A source not known, or one that
    // is not a plain object: the target is lost.
    assignAll(o, srcs) {
      if (!(isT(o, 'obj') || isT(o, 'fn'))) return false;
      for (const x of srcs) {
        if (x === null || x === undefined || x === '') continue;
        if (!isT(x, 'obj') || hasMissing(x) || x.builtin) { this.lose(o); return true; }
        // (Read as the engine reads them: an accessor's getter runs.)
        for (const k of ownKeys(x.p)) this.setProp(o, k, x.fixed ? this.getProp(x, k, this.engineNode) : x.p.get(k));
      }
      return true;
    }

    getProp(o, k, node) {
      // (One of a few strings: a length they all have.)
      if (isUnk(o) && o.may && k === 'length' && o.may.every(x => typeof x === 'string' && x.length === o.may[0].length)) return o.may[0].length;
      // (Reading a property of a value not known may throw: it may be
      // null.)
      // (Its length only depends on it; what an object whose shape is
      // lost holds, the evaluator does not follow; the index a value not
      // known gives, only depends on it.)
      if (isUnk(o)) {
        this.mayThrow();
        this.convMaybe(k);
        // (Its length: a number that depends on it, its bounds not said:
        // what the model holds of a value it does not know never decides
        // a condition.)
        if (k === 'length') return this.depends(node, o.o, true);
        // (A match's place: a number that depends on it.)
        if (k === 'index' && o.arr && !lostObj(o)) return this.depends(node, o.o, true);
        const ko = unkKey(k) ? this.world.depend(this.oOf(k)) : null;
        const lo = lostObj(o) ? o.of || o : null;
        // (An item of one whose places are lost, read at a place known:
        // which of what it holds is there is not known, nor that any of
        // it is: nothing is said of where it came from.)
        if (lo && !unkKey(k)) return unk(node);
        // (An item of one written at a place not known may be another
        // item, or none: only maybe what it was given, `holes`.)
        // (One that holds numbers only: a number, `numsIn`.)
        const u = this.tag(lo ? (!lo.pure ? this.computed(node, lo.o) : lo.holes ? this.tag(unk(node), this.world.maybe(this.world.derive(lo.o))) : this.derived(node, lo.o)) : this.derived(node, o.o), ko);
        // (And what is read from it in turn: an array of arrays of numbers.)
        if (numsIn(o) && isUnk(u) && u.o && !Object.isFrozen(u)) { u.num = true; u.nums = true; }
        return u;
      }
      if (unkKey(k)) {
        if (lostObj(k)) this.convLost();
        // (Read at a place not known: from where that place came from,
        // one of the values there: it only depends on it. Read from a
        // short list of strings: one of them, or not, `el`, which a
        // request's address shows.)
        const u = this.depends(node, this.oOf(k));
        if (isT(o, 'arr') && o.a.length >= 2 && o.a.length <= 16) {
          let n = 0;
          for (const x of o.a) { if (typeof x !== 'string' || x.length > 256) { n = -1; break; } n += x.length; }
          if (n > 0 && n <= 2048) { this.b.work(n); u.el = o.a.slice(); }
        }
        return u;
      }
      const key = this.keyOf(k);
      // What a value inherits: its prototype, its constructor; a name a
      // prototype may have been given.
      if (key === '__proto__' || key === 'constructor') {
        const c = typeof o === 'string' ? 'String' : typeof o === 'number' ? 'Number' : typeof o === 'boolean' ? 'Boolean'
          : isT(o, 'arr') ? 'Array' : isT(o, 're') ? 'RegExp' : (isT(o, 'fn') || isT(o, 'native')) && !o.p.has(key) ? 'Function' : null;
        if (c) return key === '__proto__' ? this.protoOf(c) : this.builtins.get(c);
        if (isT(o, 'obj') && !o.p.has(key) && o.proto === undefined) return key === '__proto__' ? this.protoOf('Object') : this.builtins.get('Object');
        if (isT(o, 'obj') && !o.p.has(key) && key === '__proto__') return isT(o.proto, 'obj') ? o.proto : unk(node);
      }
      if (this.platform && key !== 'length' && !/^\d+$/.test(key) && this.builtinChanged(key, protoKind(o))) {
        if (typeof o === 'string' || typeof o === 'number' || typeof o === 'boolean'
          || ((isT(o, 'arr') || isT(o, 'obj') || isT(o, 'fn') || isT(o, 'native') || isT(o, 're')) && !(o.p && o.p.has(key)))) return this.protoValue(key, protoKind(o), node);
      }
      // (A member the model does not have, of a built-in value or of what
      // every value inherits, is not known: never `undefined`, which only
      // a member certainly absent from an object known whole reads as.)
      if (typeof o === 'string') {
        if (key === 'length') return o.length;
        if (/^\d+$/.test(key)) return o[+key];
        if (STRING_METHODS.has(key)) return { t: 'native', name: key, fn: (t, a, n) => this.primOn(t, o, key, a, n), p: new Map(), extra: sizeOf(o) };
        return hadBy('String', key) ? unhad(node) : undefined;
      }
      if (isT(o, 'arr')) {
        if (key === 'length') return o.a.length;
        if (/^\d+$/.test(key)) return o.a[+key];
        if (o.p && o.p.has(key)) return o.p.get(key);
        if (ARRAY_METHODS.has(key)) return { t: 'native', name: key, fn: (t, a, n) => this.primOn(t, o, key, a, n), p: new Map() };
        return hadBy('Array', key) || (o.argsObj && (key === 'callee' || key === 'caller')) ? unhad(node) : undefined;
      }
      if (typeof o === 'number') {
        if (key === 'toString' || key === 'toFixed') return { t: 'native', name: key, fn: (t, a, n) => this.primMethod(o, key, a, n), p: new Map() };
        return hadBy('Number', key) ? unhad(node) : undefined;
      }
      if (isT(o, 'fn') || isT(o, 'native')) {
        if (o.p.has(key)) { if (o.fixed && typeof o.fixed.get(key) === 'object') { this.accessorRun(o.fixed.get(key).get, o, [], this.engineNode); return unk(node); } return this.maybeRead(o, key, node); }
        if (key === 'prototype' && isT(o, 'native') && this.builtins.get(o.name) === o) return this.protoOf(o.name);
        if (key === 'prototype' && isT(o, 'fn') && !o.arrow) return this.fnProto(o);
        if (key === 'call') return { t: 'native', name: 'call', fn: (t, a, n) => this.call(o, a[0], a.slice(1), n), p: new Map(), of: o };
        if (key === 'apply') return { t: 'native', name: 'apply', fn: (t, a, n) => this.call(o, a[0], isT(a[1], 'arr') ? a[1].a : [], n), p: new Map(), of: o };
        if (key === 'bind') {
          return {
            t: 'native', name: 'bind', p: new Map(), of: o,
            fn: (t, a) => {
              let extra = 0;
              for (const x of a) { extra += sizeOf(x); if (x && typeof x === 'object' && (x.t === 'fn' || x.t === 'native')) this.escape(x, null); }
              return { t: 'native', name: 'bound', bound: true, fn: (t2, a2, n2) => this.call(o, a[0], a.slice(1).concat(a2), n2), p: new Map(), of: o, args: a, extra };
            },
          };
        }
        // (A built-in's own `length`, and a function's whose parameters
        // have defaults or a rest: not followed.)
        if (key === 'length') return isT(o, 'fn') && !o.params.notSimple ? o.params.length : unk(node);
        if (key === 'name') return isT(o, 'fn') || !o.bound ? o.name || '' : unk(node);
        if (key === 'toString') return { t: 'native', name: 'toString', fn: () => (isT(o, 'fn') ? this.fnSource(o) : this.toPrim(o, 'string')), p: new Map(), of: o };
        // (A built-in's statics, `arguments` and `caller`, what every
        // function inherits: not known. A name the script's own function
        // does not have: `undefined`.)
        if (isT(o, 'native') || FN_OWN.has(key) || INHERITED.has(key)) return unhad(node);
        return undefined;
      }
      if (isT(o, 'obj')) {
        if (o.p.has(key)) { if (o.fixed && typeof o.fixed.get(key) === 'object') { this.accessorRun(o.fixed.get(key).get, o, [], this.engineNode); return unk(node); } return this.maybeRead(o, key, node); }
        // Inherited from the prototype `new` gave it (and from that one's).
        if (o.proto !== undefined) {
          let q = o.proto;
          for (let i = 0; q !== undefined; i++, q = q.proto) {
            if (!isT(q, 'obj') || i > 64) return unk(node);
            // (One the prototype may not have: it, or what is further up.)
            if (q.p.has(key)) {
              if (q.fixed && typeof q.fixed.get(key) === 'object') { this.accessorRun(q.fixed.get(key).get, o, [], this.engineNode); return unk(node); }
              const v = q.p.get(key); if (maybeMissing(v)) return unk(node); return v;
            }
            if (key === 'constructor' && q.ctorOf) return q.ctorOf;
          }
          if (key === 'constructor') return this.builtins.get('Object');
        }
        if (key === 'hasOwnProperty') return { t: 'native', name: key, fn: (t, a) => { const k2 = toStr(a[0]); if (maybeMissing(o.p.get(k2))) fail(); return o.p.has(k2); }, p: new Map() };
        // (What every object inherits: there, but not followed here. A
        // built-in object's member the model does not have: not known.)
        if (INHERITED.has(key)) return unk(node);
        if (o.builtin && hadBy(o.builtin, key)) return unhad(node);
        return undefined;
      }
      if (isT(o, 'host')) {
        const ck = o.com ? comKey(key) : key;
        if (!o.p.has(ck)) return this.hostGet(o, ck, node);
        const v = o.p.get(ck);
        return maybeMissing(v) ? unk(node) : v;
      }
      if (isT(o, 're')) {
        if (key === 'source') return o.src;
        if (key === 'lastIndex') return o.liUnk ? unk(node) : o.re.lastIndex;
        if (key === 'flags') return o.flags.split('').sort().join('');
        // (A name of the table's own, not one every object inherits.)
        const flag = Object.prototype.hasOwnProperty.call(RE_FLAGS, key) ? RE_FLAGS[key] : undefined;
        if (flag) return o.flags.includes(flag);
        if (key === 'exec' || key === 'test') return { t: 'native', name: key, fn: (t, a, n) => this.primMethod(o, key, a, n), p: new Map() };
        return unk(node);
      }
      if (o === null || o === undefined) fail();
      // (A string known in part: its length depends on what is not known.)
      if (isT(o, 'part')) return key === 'length' ? this.depends(node, this.oOf(o), true) : /^\d+$/.test(key) ? this.derived(node, this.oOf(o)) : unk(node);
      return unk(node);
    }

    // ── Built-in methods of strings, arrays, numbers ──

    primMethod(o, key, a, node) {
      if (this.platform && this.builtinChanged(key, protoKind(o))) { this.miss(node, 'changed:' + key.slice(0, 32)); return unk(node); }
      // (`push` and `unshift` add what they are given, known or not: the
      // array keeps its shape, an item not known in it.)
      if (a.some(x => isUnk(x) || isT(x, 'part')) && !(isT(o, 'arr') && (key === 'push' || key === 'unshift'))) {
        // An array it would change is not known now; a function not known
        // it would call is a call not followed. The arguments it converts
        // may have been converted (a `valueOf` of the script's runs).
        // (What it was handed, it holds now: `tag`.)
        if (isT(o, 'arr') && MUTATING.has(key)) { const os = this.oOfAll(a); this.lose(o); if (os) this.tag(o, this.world.derive(os)); }
        if (CALLS_BACK.has(key)) this.unfollowedCall(a);
        for (const x of a) this.convMaybe(x);
        return unk(node);
      }
      let r;
      const d0 = this.depth;
      try { r = this.prim0(o, key, a, node); } catch (e) {
        this.depth = d0;
        // (An array method not followed may have changed the array.)
        if (e === FAIL && isT(o, 'arr') && !ARRAY_PURE.has(key)) this.lose(o);
        if (isStackError(e)) return unk(node);
        throw e;
      }
      // A method on a long string or array may have taken a while (the
      // engine flattens a string built by `+` the first time it is read):
      // the clock is read after it.
      let len = typeof o === 'string' ? o.length : isT(o, 'arr') ? o.a.length : 0;
      for (const x of a) if (typeof x === 'string' && x.length > len) len = x.length;
      if (len >= 4096) this.b.check();
      return r;
    }

    prim0(o, key, a, node) {
      const b = this.b;
      if (typeof o === 'number') {
        if (key === 'toString') { const r = a[0] === undefined ? 10 : toNum(a[0]); if (!(r >= 2 && r <= 36)) fail(); return o.toString(r); }
        if (key === 'toFixed') return o.toFixed(Math.max(0, Math.min(20, toNum(a[0]) || 0)));
        fail();
      }
      if (typeof o === 'string') {
        const L = o.length;
        const cut = (r) => { b.work(r.length); return own(r, L); };
        switch (key) {
          case 'charAt': return o.charAt(toNum(a[0]) || 0);
          case 'charCodeAt': return o.charCodeAt(a[0] === undefined ? 0 : toNum(a[0]));
          case 'codePointAt': { const v = o.codePointAt(toNum(a[0]) || 0); return v === undefined ? undefined : v; }
          case 'substr': return cut(o.substr(toNum(a[0]) || 0, a[1] === undefined ? undefined : toNum(a[1])));
          case 'substring': return cut(o.substring(toNum(a[0]) || 0, a[1] === undefined ? undefined : toNum(a[1])));
          case 'slice': return cut(o.slice(toNum(a[0]) || 0, a[1] === undefined ? undefined : toNum(a[1])));
          case 'indexOf': case 'includes': {
            const p = toStr(a[0]);
            const from = Math.max(0, Math.min(L, toNum(a[1]) || 0));
            const at = o.indexOf(p, from);
            b.work((at < 0 ? L : at) - from + p.length);
            return key === 'indexOf' ? at : at >= 0;
          }
          case 'lastIndexOf': { const p = toStr(a[0]); b.work(L + p.length); return ScriptEval.lastIndex(o, p, a[1] === undefined ? undefined : toNum(a[1])); }
          case 'startsWith': case 'endsWith': {
            // (Where it looks: the second argument, converted.)
            const p = toStr(a[0]);
            const at = a[1] === undefined ? undefined : toNum(a[1]);
            b.work(p.length);
            return key === 'startsWith' ? o.startsWith(p, at) : o.endsWith(p, at);
          }
          case 'toUpperCase': case 'toLocaleUpperCase': b.work(L); return o.toUpperCase();
          case 'toLowerCase': case 'toLocaleLowerCase': b.work(L); return o.toLowerCase();
          case 'trim': return cut(o.trim());
          case 'trimStart': case 'trimLeft': return cut(o.trimStart());
          case 'trimEnd': case 'trimRight': return cut(o.trimEnd());
          case 'toString': case 'valueOf': return o;
          case 'concat': { let s = o; for (const x of a) { const t = toStr(this.toPrim(x, 'string')); if (s.length + t.length > b.maxString) fail(); s += t; } return s; }
          case 'repeat': { const n = toNum(a[0]); if (!(n >= 0) || L * n > b.maxString) fail(); b.work(L * n); return o.repeat(n); }
          case 'padStart': case 'padEnd': {
            const n = toNum(a[0]);
            if (!(n >= 0) || n > b.maxString) fail();
            const f = a[1] === undefined ? ' ' : toStr(a[1]);
            b.work(n + f.length);
            return key === 'padStart' ? o.padStart(n, f) : o.padEnd(n, f);
          }
          case 'split': {
            b.work(L);
            const lim = a[1] === undefined ? undefined : toNum(a[1]) >>> 0;
            let parts;
            if (a[0] === undefined) parts = lim === 0 ? [] : [o];
            else if (isT(a[0], 're')) parts = this.reSplit(o, a[0], lim);
            else parts = o.split(toStr(a[0]), lim);
            if (parts.length > MAX_ARRAY) fail();
            return this.newArr(L > 1024 ? parts.map(x => (typeof x === 'string' ? own(x, L) : x)) : parts);
          }
          case 'replace': case 'replaceAll': return this.strReplace(o, a[0], a[1], key === 'replaceAll', node);
          case 'match': {
            if (!isT(a[0], 're')) fail();
            const re = a[0];
            // (A global expression's `lastIndex` ends at 0; a sticky one's
            // course is not followed.)
            if (re.re.sticky) fail();
            if (re.re.global) { this.touch(re); re.liUnk = false; }
            const m = this.regexCall(re, o, () => o.match(re.re));
            if (!m) return null;
            if (m.length > MAX_ARRAY) fail();
            const r = this.newArr(Array.from(m, x => (typeof x === 'string' ? own(x, L) : x)));
            // (One match: where, in what, and its named groups, none here.)
            if (!re.re.global) r.p = new Map([['index', m.index], ['input', o], ['groups', undefined]]);
            return r;
          }
          default: this.miss(node, 'String#' + key.slice(0, 32)); fail();
        }
      }
      if (isT(o, 'arr')) {
        const arr = o.a;
        // (A frozen array, changed: the engine throws, or leaves it.)
        if (o.frozen && MUTATING.has(key)) { this.lose(o); fail(); }
        if ((this.writes || this.journal || this.retJs.length) && MUTATING.has(key)) this.touch(o);
        // (`arguments` changed in bulk: the parameters it aliases.)
        if (o.alias && MUTATING.has(key)) this.aliasWrite(o, -1);
        switch (key) {
          case 'join': return joinArr(o, a[0] === undefined ? ',' : toStr(a[0]));
          case 'reverse': b.work(arr.length); arr.reverse(); return o;
          case 'sort': {
            // Without a comparator, the engine's: the items as strings, by
            // code unit, stable, `undefined` last. Items not known, or
            // objects (their `toString` may be the script's): not known.
            // A comparator: not run (how often and on what the engine
            // calls it is its own), the array not known after.
            if (a.length && a[0] !== undefined) { this.sortWith(o, a[0]); fail(); }
            // (Objects: their `toString`, which may be the script's, runs.)
            if (arr.some(x => (x !== null && typeof x === 'object'))) { this.lose(o); this.convLost(); fail(); }
            for (let i = 0; i < arr.length; i++) if (!(i in arr)) { this.lose(o); fail(); }
            b.work(arr.length * Math.max(1, Math.ceil(Math.log2(arr.length + 1))) * 4);
            const keyed = arr.map((x, i) => ({ x, k: x === undefined ? null : toStr(x), i }));
            keyed.sort((p, q) => (p.k === null ? (q.k === null ? p.i - q.i : 1) : q.k === null ? -1 : p.k < q.k ? -1 : p.k > q.k ? 1 : p.i - q.i));
            for (let i = 0; i < arr.length; i++) arr[i] = keyed[i].x;
            return o;
          }
          case 'push': for (const x of a) { if (arr.length >= MAX_ARRAY) fail(); this.slots(1); this.store(undefined, x); arr.push(x); } return arr.length;
          case 'pop': return arr.pop();
          case 'shift': b.work(arr.length >>> 4); return arr.shift();
          case 'unshift': {
            if (arr.length + a.length > MAX_ARRAY) fail();
            b.work(arr.length + a.length);
            this.slots(a.length);
            for (const x of a) this.store(undefined, x);
            const tail = arr.splice(0, arr.length);
            for (const x of a) arr.push(x);
            for (const x of tail) arr.push(x);
            return arr.length;
          }
          case 'slice': b.work(arr.length); return this.newArr(arr.slice(a[0] === undefined ? 0 : toNum(a[0]), a[1] === undefined ? undefined : toNum(a[1])));
          case 'splice': {
            b.work(arr.length + a.length);
            const ins = a.slice(2);
            if (ins.length > 4096 || arr.length + ins.length > MAX_ARRAY) fail();
            this.slots(ins.length);
            for (const x of ins) this.store(undefined, x);
            const rem = arr.splice.apply(arr, [toNum(a[0]) || 0, a[1] === undefined ? arr.length : toNum(a[1])].concat(ins));
            return this.newArr(rem);
          }
          case 'concat': {
            const out = arr.slice();
            for (const x of a) {
              if (isT(x, 'arr')) { if (out.length + x.a.length > MAX_ARRAY) fail(); for (const y of x.a) out.push(y); } else out.push(x);
              if (out.length > MAX_ARRAY) fail();
            }
            return this.newArr(out);
          }
          case 'indexOf': case 'includes': {
            // Each item compared; a long string the same length as the one
            // looked for is read to the end.
            let w = arr.length;
            const t = a[0];
            if (typeof t === 'string' && t.length > 256) for (const x of arr) if (typeof x === 'string' && x.length === t.length) w += t.length;
            b.work(w);
            // (Where it starts: the second argument, converted.)
            const from = a[1] === undefined ? undefined : toNum(a[1]);
            return key === 'indexOf' ? arr.indexOf(t, from) : arr.includes(t, from);
          }
          case 'toString': return joinArr(o, ',');
          case 'map': case 'forEach': case 'filter': case 'reduce': case 'some': case 'every': case 'find': {
            const f = a[0];
            if (!isT(f, 'fn') && !isT(f, 'native')) fail();
            // (`this` in the callback: the second argument, an object; a
            // primitive there is not followed.)
            const thisArg = key === 'reduce' ? undefined : a[1];
            if (thisArg !== undefined && !isT(thisArg, 'obj') && !isT(thisArg, 'arr') && !isT(thisArg, 'fn')) fail();
            // What `map` and `filter` collect is counted as it comes.
            // (As the engine: over the length it had at the start, holes
            // passed over except by `find`; `map` keeps them.)
            const out = [];
            const len = arr.length;
            let i = 0, acc, lostAnswer = false;
            if (key === 'reduce') {
              if (a.length > 1) acc = a[1];
              else { while (i < len && !(i in arr)) i++; if (i >= len) fail(); acc = arr[i++]; }
            }
            for (; i < len; i++) {
              b.tick(1);
              if (key !== 'find' && !(i in arr)) { if (key === 'map') { if (out.length >= MAX_ARRAY) fail(); this.slots(1); out.length++; } continue; }
              if (key === 'reduce') { acc = this.call(f, undefined, [acc, arr[i], i, o], node); continue; }
              const r = this.call(f, thisArg, [arr[i], i, o], node);
              const yes = key === 'map' || key === 'forEach' ? false : truthy(r);
              // A callback's answer not known: the result is not known.
              // `filter` calls it on every item still; `some`, `every` and
              // `find` may call it on the rest or not (`maybeCalls`).
              if (yes === null) {
                if (key === 'filter') { lostAnswer = true; continue; }
                if (i + 1 < len) this.maybeCalls([f], 3);
                return unk(node);
              }
              if (key === 'map' || (key === 'filter' && yes)) {
                const x = key === 'map' ? r : arr[i];
                if (out.length >= MAX_ARRAY) fail();
                this.slots(1);
                this.store(undefined, x);
                out.push(x);
              } else if (key === 'some' && yes) return true;
              else if (key === 'every' && !yes) return false;
              else if (key === 'find' && yes) return arr[i];
            }
            if (lostAnswer) return unk(node);
            if (key === 'map' || key === 'filter') { this.slots(8); return this.stamp({ t: 'arr', a: out }); }
            if (key === 'reduce') return acc;
            if (key === 'some') return false;
            if (key === 'every') return true;
            return undefined;
          }
          default: this.miss(node, 'Array#' + key.slice(0, 32)); fail();
        }
      }
      if (isT(o, 're')) {
        // A global or sticky expression starts where the last match ended
        // and moves `lastIndex` on (or back to 0), as the engine does.
        if (key === 'test' || key === 'exec') {
          const s = toStr(a[0]);
          const g = o.re.global || o.re.sticky;
          if (g) this.touch(o);
          // (Where it starts not known: what it finds, and where it ends.)
          if (g && o.liUnk) { this.regexWithin(o, s); return unk(node); }
          const m = this.regexCall(o, s, () => o.re.exec(s));
          if (key === 'test') return !!m;
          if (!m) return null;
          const r = this.newArr(Array.from(m, x => (typeof x === 'string' ? own(x, s.length) : x)));
          r.p = new Map([['index', m.index], ['input', s], ['groups', undefined]]);
          return r;
        }
        fail();
      }
      fail();
      return null;
    }

    // `replace` / `replaceAll`. With a regular expression the matches are
    // walked here (one global pass of the engine, its cost checked first),
    // and the text is built here, so it never grows past the longest
    // string: a replacement such as "$'$'" repeats the rest of the subject
    // for every match.
    strReplace(s, pat, rep, all, node) {
      const b = this.b;
      b.work(s.length);
      const fnRep = isT(rep, 'fn') || isT(rep, 'native');
      if (!isT(pat, 're')) {
        const p = toStr(pat);
        if (fnRep) {
          // A replacer function, on the first match.
          const at = s.indexOf(p);
          if (at < 0) return s;
          const r = toStr(this.toPrim(this.call(rep, undefined, [p, at, s], node), 'string'));
          if (s.length - p.length + r.length > b.maxString) fail();
          return s.slice(0, at) + r + s.slice(at + p.length);
        }
        const r = toStr(this.toPrim(rep, 'string'));
        if (!all) { const at = s.indexOf(p); if (at < 0) return s; if (s.length - p.length + r.length > b.maxString) fail(); return s.slice(0, at) + r + s.slice(at + p.length); }
        const parts = s.split(p);
        if (s.length + (parts.length - 1) * (r.length - p.length) > b.maxString) fail();
        b.work(s.length + (parts.length - 1) * r.length);
        return parts.join(r);
      }
      if (all && !pat.flags.includes('g')) fail();
      // A global expression's `lastIndex` ends at 0; a sticky one's course
      // is not followed.
      if (pat.re.sticky) fail();
      if (pat.re.global) { this.touch(pat); pat.re.lastIndex = 0; pat.liUnk = false; }
      const r = fnRep ? null : toStr(this.toPrim(rep, 'string'));
      const global = pat.flags.includes('g') || all;
      // A plain replacement that cannot outgrow the longest string: the
      // engine's own replace.
      if (!fnRep && r.indexOf('$') < 0 && s.length + (s.length + 1) * r.length <= b.maxString) {
        return this.regexCall(pat, s, () => s.replace(pat.re, r));
      }
      this.regexWithin(pat, s);
      const lr = safeRegex(pat.re.source, pat.re.flags.includes('g') ? pat.re.flags : pat.re.flags + 'g');
      if (!lr || !lr.ok) fail();
      const local = lr.regex;
      local.lastIndex = 0;
      let out = '', last = 0, n = 0, m;
      const add = (t) => { if (out.length + t.length > b.maxString) fail(); out += t; };
      while ((m = local.exec(s)) !== null) {
        b.tick(1 + (m[0].length >>> 6));
        add(s.slice(last, m.index));
        if (fnRep) add(toStr(this.toPrim(this.call(rep, undefined, Array.from(m).concat([m.index, s]), node), 'string')));
        else add(expandReplacement(r, m, s, b));
        last = m.index + m[0].length;
        if (m[0] === '') local.lastIndex++;
        if (!global || ++n > 1e6) break;
      }
      b.check();
      add(s.slice(last));
      return out;
    }

    // ── Host objects ──
    //
    // Windows Script Host's objects answer as their documentation has them
    // (COM: a member's name in any case, `comKey`). What a call reaches
    // outside the script is an effect, a value only the outside has is a
    // need (script-eval.js, `World`):
    //
    //   MSXML2.XMLHTTP, ServerXMLHTTP, WinHttp.WinHttpRequest
    //     open, setRequestHeader, send: a request (net); its answer
    //     (responseText, responseBody, a header) is a need once sent;
    //     readyState 4 after a synchronous send; send before open throws.
    //   ADODB.Stream
    //     Write / WriteText what it is given (known bytes, or where they
    //     came from), Read / ReadText it back, SaveToFile (write),
    //     LoadFromFile (read: what the script wrote there, the script's own
    //     file, else a need), CopyTo.
    //   WScript.Shell
    //     Run / Exec (exec), ExpandEnvironmentStrings (each %NAME% a need
    //     of its own), Environment, SpecialFolders, RegWrite / RegDelete
    //     (registry), RegRead (a need), CreateShortcut … Save (write).
    //   Scripting.FileSystemObject
    //     GetSpecialFolder, GetTempName (a random name), BuildPath, GetFile
    //     (its Path and ShortPath name that file), CreateTextFile /
    //     OpenTextFile and their streams (write, read), CopyFile, MoveFile,
    //     DeleteFile, CreateFolder (write).
    //   Shell.Application ShellExecute, GetObject("winmgmts:…")
    //     .Get("Win32_Process").Create (exec); GetObject("script:URL")
    //     (load: a request whose answer runs).
    //   WScript
    //     CreateObject, Sleep (no time passes), Quit (the evaluation goes
    //     on), Echo, ScriptFullName (the script's own path: read back, its
    //     own bytes).
    //
    // A member not listed gives a value not known, never undefined, and a
    // call to one is counted by name (`miss`).

    hostGet(o, key, node) {
      if (o.com) return this.comGet(o, key, node);
      // `Array.prototype.push`, `String.prototype.slice`: the method, on
      // whatever it is called on (`.call(b, …)`, `.apply(a, …)`).
      if ((o.name === 'prototype:Array' && (MUTATING.has(key) || ARRAY_PURE.has(key))) || (o.name === 'prototype:String' && STRING_METHODS.has(key))) {
        const empty = o.name === 'prototype:Array' ? { t: 'arr', a: [] } : '';
        return { t: 'native', name: key, fn: (t, a, n) => this.primOn(t === undefined || t === null ? o : t, empty, key, a, n), p: new Map() };
      }
      if (o.name === 'window' || o.name === 'global') return this.getVar(key, this.global, node);
      return unk(node);
    }

    // (`modelled`: the call is the model's, its value what the API gives;
    // one not modelled is counted, `method`.)
    hostCall(o, key, args, node) {
      const n = o.name;
      this.modelled = false;
      // (Not while a callback runs to see what it gives, `probe`.)
      if (o.com && this.probing) fail();
      if (o.com) return this.comCall(o, String(key).toLowerCase(), args, node);
      if (n === 'window' && key === 'ActiveXObject') {
        if (typeof args[0] === 'string') return this.newHost('activexobject:' + args[0].toLowerCase());
        return unk(node);
      }
      if (n === 'console') return undefined;
      return unk(node);
    }

    newHost(name) {
      const com = name === 'wscript' || /^(?:activexobject|getobject):|^(?:wsh|fso|wmi|dom)-/.test(name);
      return com ? { t: 'host', name, p: new Map(), com: true } : { t: 'host', name, p: new Map() };
    }

    // What kind of object a COM host is, by its ProgID (a version after
    // it, `WScript.Shell.1`, `MSXML2.XMLHTTP.6.0`, names the same) or its
    // maker.
    hostKind(o) {
      if (o.kind) return o.kind;
      const n = o.name;
      let k = n;
      if (/^(?:activexobject|getobject):/.test(n)) {
        let id = n.slice(n.indexOf(':') + 1);
        // (A version after it: `.1`, `.6.0`.)
        while (id.length <= 256) { const i = id.lastIndexOf('.'); if (i < 0 || i === id.length - 1 || !/^\d{1,4}$/.test(id.slice(i + 1))) break; id = id.slice(0, i); }
        if (/^(?:msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest)$/.test(id)) k = 'xhr';
        else if (id === 'adodb.stream') k = 'stream';
        else if (id === 'wscript.shell') k = 'shell';
        else if (id === 'scripting.filesystemobject') k = 'fso';
        else if (id === 'shell.application') k = 'shellapp';
        else if (/^(?:msxml2\.domdocument|microsoft\.xmldom)$/.test(id)) k = 'domdoc';
        else if (/^winmgmts:/.test(id)) k = 'wmi';
        else k = 'other';
      }
      o.kind = k;
      return k;
    }

    // The model's own state of a host object, kept in its properties
    // (arms put it back as they do a script's) under names a script's
    // cannot be. A state not known (`havoc`) reads as none of the model's.
    //
    // Each state is a value of its own (`{ st: true, … }`, never changed
    // in place): arms that leave different ones leave one of them
    // (`join`), which `hgAll` lists. A stream's bytes are counted where
    // they are kept.
    // (In a `try` block, value by value, as a script's property is:
    // where the block threw, the state is one of those it held,
    // `catchState`.)
    hs(o, k, v) {
      if (this.writes && this.writes.vals) {
        const old = o.p.has(k) ? o.p.get(k) : MISSING;
        this.keyed = true;
        try { this.touch(o); } finally { this.keyed = false; }
        this.wroteKey(o, k, old, v);
      } else this.touch(o);
      if (!o.p.has(k)) this.slots(4);
      const old = o.p.get(k);
      this.grow(old && old.st && old.b ? old.b : old, v && v.st && v.b ? v.b : v);
      o.p.set(k, v);
    }

    hg(o, k) { const v = o.p.get(k); return v && typeof v === 'object' && v.t === 'unk' ? GONE : v; }

    // Every state it may be in: one, or one an arm left each; GONE when
    // that is not known.
    hgAll(o, k) {
      const v = o.p.get(k);
      if (!(v && typeof v === 'object' && v.t === 'unk')) return [v];
      return v.may ? v.may.map(x => (x === MISSING ? undefined : x)) : GONE;
    }

    // The files the script writes, as `World.fs` keeps them (script-eval.js):
    // the states of one object of the model's, by each path's key, so a
    // branch that may not run writes a file that may be there, and two
    // that write one differently leave it one of the two (`hgAll`).
    filesFs() {
      const fo = { t: 'host', name: 'files', p: new Map() };
      this.filesObj = fo;
      return {
        get: (k) => { const all = this.hgAll(fo, k); return all === GONE ? null : all; },
        set: (k, v) => this.hs(fo, k, v),
        may: (k, l) => this.hs(fo, k, l.length > MAY_MAX ? unk(LOST) : { t: 'unk', node: LOST, may: l.map(x => (x === undefined ? MISSING : x)) }),
        keys: () => fo.p.keys(),
        size: () => fo.p.size,
      };
    }

    // Where an effect happens: its offset in the code it is in, the layer
    // (how many eval deep), and whether the evaluation reached it
    // ('reached', whatever conditions lie on the way) or found it in a
    // function nothing was seen to call (the visit pass, 'uncalled').
    effOpt(node) {
      return { at: node && typeof node.s === 'number' ? node.s : 0, layer: this.layerStack.length, when: this.visiting ? 'uncalled' : 'reached' };
    }

    // A value as the pieces `World` reads (script-eval.js): its known text,
    // and for each part not known where it came from (a number's: what it
    // only depends on).
    // (`whole`: strings as they are, for what a file holds; else each at
    // most 4 096 characters, what is said of it.)
    pieces(v, whole) {
      const W = whole ? Infinity : 4096;
      if (typeof v === 'string') { this.b.work(Math.min(v.length, W)); return [v.length > W ? v.slice(0, W) : v]; }
      if (v === undefined || v === null || typeof v === 'number' || typeof v === 'boolean') return [String(v)];
      if (isT(v, 'host') && v.p.has(H_VALUE)) return this.pieces(v.p.get(H_VALUE));
      if (isT(v, 'part')) {
        this.b.work(v.p.length);
        return v.p.map(x => (typeof x === 'string' ? (x.length > W ? x.slice(0, W) : x) : { o: x.o || null, el: x.el || null, id: this.idOf(x.u || x) }));
      }
      if (isUnk(v)) {
        return [{ o: v.num || numsIn(v) ? this.world.depend(v.o) : v.o || null, el: v.el || (v.may && v.may.length && v.may.every(x => typeof x === 'string' && x.length <= 256) ? v.may : null), id: this.idOf(v) }];
      }
      return [{ o: this.oOf(v), el: null }];
    }

    // Which value a value not known is: the same object is the same value
    // (one read twice from a variable), whatever it holds. A path built
    // on it twice names the same file (`World.key`).
    idOf(x) {
      if (!x || typeof x !== 'object') return 0;
      let i = this.ids.get(x);
      if (!i) { i = ++this.idn; this.ids.set(x, i); }
      return i;
    }

    // A known string, or null.
    strOf(v) { return typeof v === 'string' ? v : typeof v === 'number' ? String(v) : null; }

    // Is `p` (pieces) this script's own path, read as it was given
    // (`WScript.ScriptFullName`)?
    isSelf(p) {
      return p.length === 1 && typeof p[0] === 'object' && p[0].o && p[0].o.length === 1 && p[0].o[0].raw && p[0].o[0].kind === 'self';
    }

    // A value not known that came from `o` (origins), made where no
    // text stands for it (the rewrite leaves its expression as written);
    // `str`: the API gives a string.
    from(os, str) { const u = unk(LOST); if (os && os.length) u.o = os; if (str) u.str = true; return u; }

    // A result the model is not sure the object gives (a stream read past
    // its end, a charset it does not decode): not known, counted by name.
    unsure(o, what, node) {
      this.miss(node, 'host:' + o.name.slice(0, 48) + '.' + what.slice(0, 32));
      return unk(node);
    }

    comGet(o, key, node) {
      if (this.probing) fail();
      const W = this.world;
      switch (this.hostKind(o)) {
        case 'wscript':
          // (The script's own path and name: what they are is not known,
          // which file they name is.)
          if (key === 'scriptfullname') return this.from([W.ref('self', 'self', 'this script\'s own path')].filter(Boolean), true);
          if (key === 'scriptname') return this.from([W.ref('selfname', 'self', 'this script\'s name')].filter(Boolean), true);
          if (key === 'stdout' || key === 'stderr') return this.newHost('wsh-out');
          break;
        case 'xhr':
          if (/^response(?:text|body|stream|xml)$/.test(key)) return this.answer(o, node, key === 'responsetext');
          // (A request's state is not known, what the model holds of it
          // never deciding a condition: a call not followed may have
          // opened or sent it. Sent, it depends on the request alone.)
          if (key === 'readystate' && !this.isWinHttp(o)) {
            const n = this.hg(o, H_NEED);
            if (!n || n === GONE || !n.st) return unk(node);
            // (Asked while it may still be on its way: a loop that waits
            // for 4 ends when the answer is there, after which it is.)
            if (n.ready !== 'yes') this.hs(o, H_NEED, Object.assign({}, n, { ready: 'yes' }));
            return this.depends(node, n.ns.length ? n.ns.slice() : null, true);
          }
          // (The status of the answer: it depends on the request alone.)
          if (key === 'status' || key === 'statustext') {
            const a = this.answer(o, node, false);
            return isUnk(a) && a.o ? this.depends(node, a.o, key === 'status') : a;
          }
          break;
        case 'stream': {
          // (A property the script did not set: not known, what the model
          // holds of the object's state never deciding a condition.)
          if (/^(?:type|charset|position|size|eos|lineseparator)$/.test(key)) return unk(node);
          // (A method read without its parentheses is called: COM's
          // property get of a method, which JScript makes.)
          if (key === 'readtext' || key === 'read') { const r = this.streamCall(o, key, [], node); this.modelled = false; return r; }
          break;
        }
        case 'fso-file':
          if (key === 'path' || key === 'shortpath') { const p = this.hg(o, H_PATH); return p && p !== GONE ? this.fileRef(p.p) : unk(node); }
          break;
        case 'fso-folder':
          if (key === 'path' || key === 'shortpath') return o.p.get(H_VALUE);
          break;
        case 'fso-ts': {
          // (Read from a text the model holds, its own bytes or what the
          // script wrote: whether it is at its end, as ReadLine reads it.)
          const ts = this.hg(o, H_TS);
          if (key === 'atendofstream' && ts && ts !== GONE && typeof ts.text === 'string') return ts.pos >= ts.text.length;
          if (key === 'readall' || key === 'readline') { const r = this.tsCall(o, key, [], node); this.modelled = false; return r; }
          break;
        }
        case 'shell':
          if (key === 'environment') return this.newHost('wsh-env');
          if (key === 'specialfolders') return this.newHost('wsh-folders');
          break;
        case 'dom-element':
          if (key === 'nodetypedvalue') return this.domValue(o);
          break;
        default: break;
      }
      return unk(node);
    }

    comCall(o, key, args, node) {
      const W = this.world;
      this.modelled = true;
      switch (this.hostKind(o)) {
        case 'wscript':
          if (key === 'createobject') return typeof args[0] === 'string' ? this.newHost('activexobject:' + args[0].toLowerCase()) : unk(node);
          if (key === 'getobject') return this.getObject(args, node);
          if (key === 'sleep') { this.sleep(node); return undefined; }
          if (key === 'echo') return undefined;
          // (`Quit`: the script ends there, as the engine has it; the
          // evaluation goes on, what follows taken to run.)
          if (key === 'quit') return undefined;
          break;
        case 'xhr': return this.xhrCall(o, key, args, node);
        case 'stream': return this.streamCall(o, key, args, node);
        case 'shell': return this.shellCall(o, key, args, node);
        case 'fso': return this.fsoCall(o, key, args, node);
        case 'fso-file': {
          const ps = this.hg(o, H_PATH);
          if (!ps || ps === GONE) break;
          const p = ps.p;
          if (key === 'copy' || key === 'move') { W.copy(key === 'copy' ? 'File.Copy' : 'File.Move', p, this.destPath(p, this.pieces(args[0])), this.effOpt(node), key === 'move'); return undefined; }
          if (key === 'delete') { W.effect('write', 'File.Delete', [p], this.effOpt(node)); W.remove(p); return undefined; }
          if (key === 'openastextstream') { const m = comNum(args[0]); return this.textStream(p, m === 2 ? 'w' : m === 8 ? 'a' : m === undefined || m === 1 ? 'r' : null, node); }
          break;
        }
        case 'fso-folder': {
          // (A folder: every file under it, `World.copyTree`.)
          const p = this.pieces(o.p.get(H_VALUE));
          if (key === 'delete') { W.effect('write', 'Folder.Delete', [p], this.effOpt(node)); W.remove(p, true); return undefined; }
          if (key === 'copy' || key === 'move') {
            const to = this.pieces(args[0]);
            W.copyTree(key === 'copy' ? 'Folder.Copy' : 'Folder.Move', p, to, this.effOpt(node), key === 'move', this.intoFolder(to));
            if (key === 'move') o.p.set(H_VALUE, unk(LOST));
            return undefined;
          }
          break;
        }
        case 'fso-ts': return this.tsCall(o, key, args, node);
        case 'wsh-env': if (key === 'item') return this.envValue(args[0]); break;
        case 'wsh-folders': if (key === 'item') return this.folderValue(args[0]); break;
        case 'wsh-out': if (key === 'write' || key === 'writeline' || key === 'writeblanklines') return undefined; break;
        case 'wsh-exec': break;
        case 'wsh-shortcut':
          if (key === 'save') {
            const t = o.p.get('targetpath'), a = o.p.get('arguments');
            const line = this.pieces(t).concat(a === undefined ? [] : [' '].concat(this.pieces(a)));
            const ps = this.hg(o, H_PATH);
            W.effect('write', 'WScript.Shell.CreateShortcut.Save', [ps && ps !== GONE ? ps.p : [{ o: null }], line], this.effOpt(node));
            return undefined;
          }
          break;
        case 'shellapp':
          if (key === 'shellexecute') {
            // (The file it starts is one word, whatever it holds; what
            // follows, its arguments. Its verb, where one is given (not
            // left out, not empty), as written: `…` for one not known.
            // Its folder argument is not read: a file is its path text.)
            const line = ['"'].concat(this.pieces(args[0]), ['"'], args[1] === undefined ? [] : [' '].concat(this.pieces(args[1])));
            const opt = this.effOpt(node);
            const vb = args[3];
            if (vb !== undefined && vb !== '') opt.verb = typeof vb === 'string' ? vb : ScriptEval.UNKNOWN_TEXT;
            W.run('exec', 'Shell.Application.ShellExecute', line, opt);
            return undefined;
          }
          break;
        case 'wmi': if (key === 'get' && typeof args[0] === 'string' && /^win32_process$/i.test(args[0])) return this.newHost('wmi-process'); break;
        case 'wmi-process':
          if (key === 'create') { W.run('exec', 'Win32_Process.Create', this.pieces(args[0]), this.effOpt(node)); return unk(node); }
          break;
        case 'domdoc': if (key === 'createelement') return this.newHost('dom-element'); break;
        default: break;
      }
      this.modelled = false;
      return unk(node);
    }

    // A COM object called as a function: its default member (an
    // environment's `Item`: `sh.Environment('SYSTEM')('ComSpec')`).
    comInvoke(o, args, node) {
      if (this.probing) fail();
      this.modelled = true;
      const k = this.hostKind(o);
      if (k === 'wsh-env') return this.envValue(args[0]);
      if (k === 'wsh-folders') return this.folderValue(args[0]);
      this.modelled = false;
      return unk(node);
    }

    // `GetObject(name)`: a WMI or other moniker; `script:URL` fetches a
    // scriptlet and runs it.
    getObject(args, node) {
      if (this.probing) fail();
      const s = args[0];
      if (typeof s === 'string' && /^script:/i.test(s)) {
        const W = this.world;
        const url = s.slice(7);
        const n = W.need('net', 'GET ' + url.slice(0, 2048), { request: { method: 'GET', url: url.slice(0, 2048), headers: [], body: null } });
        const opt = this.effOpt(node);
        const ei = W.effect('load', 'GetObject', [[s]], opt);
        if (n) W.use(n, 'eval', ei, { as: 'code', api: 'GetObject', when: opt.when });
      }
      // (The object it gives, as any other moniker's.)
      if (typeof s === 'string') return this.newHost('getobject:' + s.toLowerCase());
      return unk(node);
    }

    // `WScript.Sleep`: the script waits; a request sent asynchronously
    // may have been answered (`answer`: maybe), and the handler it calls
    // as it goes on runs (`hostCalls`).
    sleep(node) {
      if (!this.pending.length) return;
      const list = this.pending;
      this.pending = [];
      for (const o of list) {
        const n = this.hg(o, H_NEED);
        if (n && n !== GONE && n.ready === 'no') this.hs(o, H_NEED, Object.assign({}, n, { ready: 'may' }));
        const h = o.p.get('onreadystatechange');
        if (!this.isWinHttp(o) && (isT(h, 'fn') || isT(h, 'native'))) this.hostCalls(h, node, []);
      }
    }

    // A handler the host calls (a request's `onreadystatechange`, a
    // page's `onload`): run as an arm whose writes are thrown away, as a
    // `finally` on an exception's way out is (`excPath`). What it does is
    // followed and listed, as reached; what it writes is not kept, nor
    // what it throws: the evaluation goes on as it does where the handler
    // is not called (a flag it sets, a string it empties, would steer what
    // follows). The files it saved, it saved: they are the model's, not
    // the script's values (a start of one after the wait names it). It
    // is still visited as a function nothing called, on what the script
    // left at its end (`run0`), as it is without the model.
    // (A handler that sends again would be called inside itself, at each
    // send again: it is followed once, not inside another.)
    hostCalls(h, node, args) {
      if (this.handling) return;
      const f = this.frame, mr = f.maybeRet, ex = f.exits, t0 = this.thrown;
      const fo = this.filesObj;
      const log = this.callLog;
      this.callLog = [];
      this.handling = true;
      try {
        const v = this.runArm({ k: 'xcall', f: h, o: undefined, args, node }, this.global, () => {});
        const files = v.objs.get(fo);
        this.b.release(v.n * SLOT_BYTES);
        for (const x of v.objs.values()) this.b.release(x.held);
        if (files && files.p) for (const [k, x] of files.p) if (fo.p.get(k) !== x) this.hs(fo, k, x);
      } finally { this.handling = false; f.maybeRet = mr; f.exits = ex; this.thrown = t0; this.unCall(log); }
    }

    // An environment variable's value (`%NAME%`), not known: a need.
    envValue(name) {
      if (typeof name !== 'string' || !name || name.length > 64) return unk(LOST);
      return this.from([this.world.env(name.toUpperCase())].filter(Boolean), true);
    }

    // A special folder's path (`SpecialFolders('Startup')`), not known.
    folderValue(name) {
      if (typeof name !== 'string' || !name || name.length > 64) return unk(LOST);
      return this.from([this.world.ref('folder', name.toLowerCase(), name + ' folder')].filter(Boolean), true);
    }

    // A file the script names, as `GetFile(p).Path` gives it: not known
    // as text, known as that file (`World.run` follows it).
    fileRef(p) {
      const k = this.world.key(p);
      if (k === null) return unk(LOST);
      const o = this.world.ref('ref', k, this.world.text(p, 'ref', true).text);
      if (!o) return unk(LOST);
      return this.from([o], true);
    }

    // `%NAME%` in a known string, each a need; the rest as written.
    // (A string not known: computed from it.)
    // (A string known in part: each known piece on its own, when none
    // holds a `%` its own `%NAME%` does not close; a piece not known may
    // hold one too: it stays not known, no longer the same value.)
    expand(v, node) {
      if (isT(v, 'part')) {
        const out = [];
        for (const x of v.p) {
          if (typeof x !== 'string') { out.push({ node: LOST, o: this.world.derive(x.o) }); continue; }
          if (x.replace(/%[^%\r\n]{1,64}%/g, '').includes('%')) return this.derived(node, this.oOf(v));
          const e = this.expand(x, node);
          if (isT(e, 'part')) out.push(...e.p); else if (typeof e === 'string') out.push(e); else return this.derived(node, this.oOf(v));
          if (out.length > 64) return this.derived(node, this.oOf(v));
        }
        return { t: 'part', p: out };
      }
      if (typeof v !== 'string') return this.derived(node, this.oOf(v));
      this.b.work(v.length);
      const re = /%([^%\r\n]{1,64})%/g;
      const out = [];
      let at = 0, m;
      while ((m = re.exec(v)) !== null) {
        if (m.index > at) out.push(v.slice(at, m.index));
        const e = this.world.env(m[1].toUpperCase());
        out.push(e ? { node: LOST, o: [e] } : { node: LOST });
        at = m.index + m[0].length;
        if (out.length > 60) return unk(node);
      }
      if (!out.length) return v;
      if (at < v.length) out.push(v.slice(at));
      return { t: 'part', p: out };
    }

    // A command line run. (`Run` expands the %NAME% in it first.)
    execEff(api, v, node) {
      let p = this.pieces(v);
      if (api === 'WScript.Shell.Run') {
        const out = [];
        for (const x of p) {
          const e = typeof x === 'string' && x.includes('%') ? this.expand(x, LOST) : x;
          if (isT(e, 'part')) { for (const y of e.p) out.push(typeof y === 'string' ? y : { o: y.o || null, el: null }); } else if (typeof e === 'string') out.push(e); else out.push(isUnk(e) ? { o: e.o || null, el: null } : e);
        }
        p = out;
      }
      this.world.run('exec', api, p, this.effOpt(node));
    }

    isWinHttp(o) { return o.name.includes('winhttp'); }

    xhrCall(o, key, args, node) {
      const W = this.world;
      const id = o.name.slice(o.name.indexOf(':') + 1);
      const name = id.startsWith('winhttp') ? 'WinHttp.WinHttpRequest' : id.startsWith('msxml2.serverxmlhttp') ? 'MSXML2.ServerXMLHTTP' : id.startsWith('microsoft') ? 'Microsoft.XMLHTTP' : 'MSXML2.XMLHTTP';
      if (key === 'open') {
        // (XMLHTTP opens asynchronous unless told; ServerXMLHTTP and
        // WinHttp synchronous.)
        const a = args.length > 2 ? comBool(args[2]) : !id.startsWith('winhttp') && !id.startsWith('msxml2.serverxmlhttp');
        this.hs(o, H_REQ, { st: true, method: this.pieces(args[0]), url: this.pieces(args[1]), async: a === null ? null : !!a, headers: [] });
        this.hs(o, H_NEED, null);
        return undefined;
      }
      // (Opened in a branch not known: each request it may be, `hgAll`.)
      const all = this.hgAll(o, H_REQ);
      const sts = all === GONE ? null : all.filter(x => x && x.st);
      const unopened = all !== GONE && sts.length < all.length;
      if (key === 'setrequestheader') {
        if (!sts) return undefined;
        // (Before `open`: the object throws; the evaluation goes on.)
        if (!sts.length) return undefined;
        if (sts.length === 1 && !unopened && sts[0].headers.length < 16) this.hs(o, H_REQ, Object.assign({}, sts[0], { headers: sts[0].headers.concat([[this.pieces(args[0]), this.pieces(args[1])]]) }));
        return undefined;
      }
      if (key === 'send') {
        if (!sts) { this.modelled = false; return unk(node); }
        // (Not opened, as far as the model has seen: what it sends is not
        // known, and the evaluation goes on.)
        if (!sts.length) { this.hs(o, H_NEED, unk(LOST)); return undefined; }
        const opt = this.effOpt(node);
        const body = args.length && args[0] !== undefined && args[0] !== null ? this.pieces(args[0]) : null;
        const ns = [];
        let async = false, unsure = false;
        for (const st of sts) {
          // (The method as the object sends it, upper case: what stands
          // for a part not known is written as it is.)
          const method = W.text(st.method.map(x => (typeof x === 'string' ? x.toUpperCase() : x)), 'need:net').text;
          const url = W.text(st.url, 'need:net').text;
          const headers = st.headers.map(([a, b]) => [W.text(a, 'need:net').text, W.text(b, 'need:net').text]);
          const n = W.need('net', method + ' ' + url, { request: { method, url, headers, body: body ? W.text(body, 'need:net').text : null } });
          if (n) ns.push(n);
          const ei = W.effect('net', name + '.send', [st.method, st.url].concat(body ? [body] : []), opt);
          // (A request built from an earlier answer: that answer is used
          // by it, the chain's next step.)
          for (const x of W.originsIn(body ? st.url.concat(body) : st.url) || []) W.use(x, 'net', ei, { api: name + '.send', when: opt.when });
          if (st.async === true) async = true; else if (st.async !== false) unsure = true;
        }
        // (Sent asynchronously, or maybe: its answer is not there when
        // `send` returns; a wait gives it, `readyState`, `sleep`.)
        const winhttp = this.isWinHttp(o);
        // (Whether it was sent asynchronously not known: it may be.)
        this.hs(o, H_NEED, { st: true, ns, ready: async ? 'no' : unsure ? 'may' : 'yes' });
        if (unsure) async = true;
        if (async && this.pending.length < 16 && !this.pending.includes(o)) this.pending.push(o);
        const h = o.p.get('onreadystatechange');
        if (winhttp || async || !(isT(h, 'fn') || isT(h, 'native'))) return undefined;
        // (XMLHTTP calls its `onreadystatechange` handler as the request
        // goes on: for one sent synchronously, with readyState 4 by the
        // end of `send`; for one sent asynchronously, while the script
        // waits (`sleep`) or, in a page, once its scripts have run.)
        this.hostCalls(h, node, []);
        return undefined;
      }
      if (key === 'getresponseheader' || key === 'getallresponseheaders') return this.answer(o, node, true);
      // (Aborted: no answer is there.)
      if (key === 'abort') { this.hs(o, H_NEED, null); return undefined; }
      if (key === 'waitforresponse') {
        const n = this.hg(o, H_NEED);
        if (n && n !== GONE && n.ready !== 'yes') this.hs(o, H_NEED, Object.assign({}, n, { ready: 'yes' }));
        return unk(node);
      }
      if (/^(?:setoption|settimeouts|setproxy|setcredentials|setautologonpolicy|setclientcertificate)$/.test(key)) return undefined;
      this.modelled = false;
      return unk(node);
    }

    // The answer of a request sent (each it may be): a value not known
    // that came from it; maybe, when it may not have come yet; none
    // before it was sent or while it is still on its way.
    answer(o, node, str) {
      const all = this.hgAll(o, H_NEED);
      if (all === GONE) return unk(node);
      let os = null;
      for (const x of all) {
        if (!x || !x.st || x.ready === 'no') continue;
        const mine = x.ns.slice();
        os = this.world.union(os, x.ready === 'may' || all.length > 1 ? this.world.maybe(mine) : mine);
      }
      return os ? this.from(os, str) : unk(node);
    }

    domValue(o) {
      const dt = String(o.p.get('datatype') || '').toLowerCase();
      const t = o.p.get('text');
      if (typeof t !== 'string' || dt !== 'bin.base64') fail();
      this.b.work(t.length);
      const bytes = b64decode(t);
      if (!bytes) fail();
      return { t: 'bytes', b: bytes };
    }

    // ADODB.Stream, as its documentation has it. What it holds (H_BUF):
    // `{ st, b }`, known bytes; `{ st, o }`, not known, with where it came
    // from; undefined when it is not open (Close discards what it held).
    // Its place (`position`, the script's property too): a number, END
    // (the end of what it holds, not known how far that is), or not
    // known. Write / WriteText write at the place, over what is there;
    // Read / ReadText read from it, `n` bytes or characters or all;
    // SetEOS ends it there. Type (2, text, unless set to 1, binary) is set
    // only at the start; Write and Read need binary, WriteText and
    // ReadText text; every call but Open needs it open, and Open needs it
    // closed. What the model is not sure the object gives is not known,
    // counted by name (`unsure`).
    bufOf(o) {
      const all = this.hgAll(o, H_BUF);
      if (all === GONE) return { st: true, o: null };
      if (all.length === 1) return all[0];
      let os = null;
      for (const x of all) if (x && x.o) os = this.world.union(os, x.o);
      return { st: true, o: os ? this.world.maybe(os) : null };
    }

    posOf(o) {
      const v = o.p.get('position');
      if (v === undefined) return 0;
      if (typeof v === 'number') return Number.isInteger(v) && v >= 0 ? v : null;
      if (isUnk(v) && v.end) return END;
      const n = comNum(v);
      return typeof n === 'number' && n >= 0 ? n : null;
    }

    setPos(o, p) { this.hs(o, 'position', typeof p === 'number' ? p : p === END ? { t: 'unk', node: LOST, end: true } : unk(LOST)); }

    typeOf(o) { const v = o.p.get('type'); if (v === undefined) return 2; const n = comNum(v); return n === 1 || n === 2 ? n : null; }

    // A property of a stream set by the script: the value it then holds.
    // (Type and Charset as set, wherever the stream stands: what the
    // model holds of its state never decides that the object throws.)
    streamSet(o, key, v) {
      if (key !== 'position') return v;
      const open = this.hgAll(o, H_OPEN);
      const isOpen = open !== GONE && open.every(x => x === true);
      if (!isOpen) return v;
      {
        const b = this.bufOf(o);
        const n = comNum(v);
        // (Past its end: not known what the object does.)
        if (typeof n !== 'number' || n < 0 || (b && b.b && n > b.b.length) || (b && !b.b && n !== 0)) return unk(LOST);
        return n;
      }
    }

    streamCall(o, key, args, node) {
      const W = this.world;
      const open = this.hgAll(o, H_OPEN);
      // (Whether the object throws, open twice, used when closed, handed
      // the other kind of data, is not decided from what the model holds
      // of its state: the call may throw, as every host call may
      // (`methodCall`), and the evaluation goes on.)
      if (key === 'open') {
        // (With a source: not followed.)
        this.hs(o, H_OPEN, true);
        this.hs(o, H_BUF, args.length && args[0] !== undefined && args[0] !== null ? { st: true, o: null } : { st: true, b: new Uint8Array(0) });
        this.setPos(o, 0);
        return undefined;
      }
      // (Not open, as far as the model has seen, never opened or closed:
      // the object throws, and the evaluation goes on as without the
      // model, the stream holding what it held, empty when it never held
      // anything, from where it stood. Closed, it keeps it: Open starts
      // it anew.)
      if (open !== GONE && !open.includes(true)) {
        this.hs(o, H_OPEN, true);
        const hb = this.hgAll(o, H_BUF);
        if (hb !== GONE && hb.every(x => x === undefined)) this.hs(o, H_BUF, { st: true, b: new Uint8Array(0) });
        if (!o.p.has('position')) this.setPos(o, 0);
      }
      if (key === 'close') { this.hs(o, H_OPEN, false); return undefined; }
      const buf = this.bufOf(o);
      const known = !!(buf && buf.b);
      const pos = this.posOf(o);
      const type = this.typeOf(o);
      // Bytes `b` written at the place, over what is there.
      const put = (b) => {
        const h = buf.b;
        const end = Math.max(h.length, pos + b.length);
        if (end > this.b.maxString) fail();
        const nb = new Uint8Array(end); nb.set(h); nb.set(b, pos);
        this.b.work(end);
        this.hs(o, H_BUF, { st: true, b: nb });
        this.setPos(o, pos + b.length);
      };
      // What is not known written at the place: at its start or its end,
      // the stream holds it (and what was before); elsewhere, maybe.
      const putUnknown = (os) => {
        const atEnd = pos === END || (known && pos === buf.b.length);
        const fresh = known && buf.b.length === 0 && pos === 0;
        const prev = known ? null : buf.o;
        this.hs(o, H_BUF, { st: true, o: W.union(prev, fresh || atEnd ? os : W.maybe(os)) });
        this.setPos(o, fresh || atEnd ? END : null);
      };
      switch (key) {
        case 'flush': case 'cancel': return undefined;
        case 'seteos': {
          if (pos === END) return undefined;
          // (Ended at a place not known: a part of what it held, as far
          // as that place, not known.)
          if (typeof pos !== 'number') { this.hs(o, H_BUF, { st: true, o: known ? null : W.maybe(W.derive(buf.o)) }); return undefined; }
          if (known) { if (pos < buf.b.length) { this.hs(o, H_BUF, { st: true, b: buf.b.slice(0, pos) }); this.b.work(pos); } return undefined; }
          // (Ended at its start: empty; further on, a part of it.)
          this.hs(o, H_BUF, pos === 0 ? { st: true, b: new Uint8Array(0) } : { st: true, o: W.derive(buf.o) });
          return undefined;
        }
        case 'write': {
          const d = args[0];
          // (A string is not the bytes `Write` takes: what it holds there
          // is not known.)
          if (typeof d === 'string') { putUnknown(null); return undefined; }
          if (known && typeof pos === 'number' && pos <= buf.b.length && isT(d, 'bytes')) { put(d.b); return undefined; }
          putUnknown(isT(d, 'bytes') ? null : this.oOf(d));
          return undefined;
        }
        case 'writetext': {
          const s = args[0];
          const cs = String(o.p.get('charset') || 'Unicode').toLowerCase();
          const line = comNum(args[1]) === 1;
          const sep = o.p.get('lineseparator');
          const eol = sep === undefined || comNum(sep) === -1 ? '\r\n' : comNum(sep) === 10 ? '\n' : comNum(sep) === 13 ? '\r' : null;
          if (known && typeof pos === 'number' && pos <= buf.b.length && typeof s === 'string' && (!line || eol !== null) && s.length <= this.b.maxString && /^(?:us-ascii|ascii|iso-8859-1|windows-1252|utf-8)$/.test(cs) && !/[^\x00-\x7f]/.test(s)) {
            const t = line ? s + eol : s;
            // (UTF-8 begins a stream it writes from the start with a mark.)
            const lead = cs === 'utf-8' && pos === 0 && !buf.b.length ? [0xEF, 0xBB, 0xBF] : [];
            const b = new Uint8Array(lead.length + t.length);
            b.set(lead);
            for (let i = 0; i < t.length; i++) b[lead.length + i] = t.charCodeAt(i);
            put(b);
            return undefined;
          }
          if (typeof s === 'string') this.unsure(o, 'WriteText(' + cs + ')', node);
          putUnknown(this.oOf(s));
          return undefined;
        }
        case 'read': case 'readtext': {
          const n = args.length ? comNum(args[0]) : -1;
          if (n === null || n < -2 || (n === -2 && key === 'read')) return this.unsure(o, key, node);
          if (!known) {
            // (All of it from its start: what it holds; less, or from
            // elsewhere: a part of it; at its end: nothing, as far as is
            // known.)
            if (pos === END) return this.unsure(o, key + ' at its end', node);
            const all = pos === 0 && n === -1;
            if (all) this.setPos(o, END); else this.setPos(o, null);
            return this.from(all ? buf.o : W.derive(buf.o), key === 'readtext');
          }
          if (typeof pos !== 'number') return this.unsure(o, key + ' at a place not known', node);
          const h = buf.b;
          if (key === 'read') {
            if (pos >= h.length) return this.unsure(o, 'Read at its end', node);
            const e = n === -1 ? h.length : Math.min(h.length, pos + n);
            this.b.work(e - pos);
            this.setPos(o, e);
            return { t: 'bytes', b: h.slice(pos, e) };
          }
          const c0 = o.p.get('charset');
          if (c0 !== undefined && typeof c0 !== 'string') return this.unsure(o, 'ReadText', node);
          const cs = String(c0 || 'unicode').toLowerCase();
          const uni = /^(?:unicode|utf-16|utf-16le)$/.test(cs);
          // (Past its end: no characters.)
          if (pos >= h.length) return '';
          let e;
          if (n === -1) e = h.length;
          else if (n === -2) {
            // (A line, up to its separator, which is not part of it.)
            if (uni || cs === 'utf-8' || o.p.get('lineseparator') !== undefined) return this.unsure(o, 'ReadText(-2)', node);
            let i = pos;
            while (i < h.length && !(h[i] === 13 && h[i + 1] === 10)) i++;
            this.b.work(i - pos);
            const t = latin1(h.subarray(pos, i));
            this.setPos(o, Math.min(h.length, i + 2));
            return t;
          } else if (uni) e = Math.min(h.length, pos + 2 * n);
          else if (cs === 'utf-8') { e = Math.min(h.length, pos + n); for (let i = pos; i < e; i++) if (h[i] > 0x7f) return this.unsure(o, 'ReadText(n) of UTF-8', node); }
          else e = Math.min(h.length, pos + n);
          const bytes = h.subarray(pos, e);
          this.b.work(bytes.length);
          this.setPos(o, e);
          if (uni) return new TextDecoder('utf-16le').decode(bytes.length & 1 ? bytes.subarray(0, bytes.length - 1) : bytes);
          if (cs === 'utf-8') return new TextDecoder('utf-8').decode(bytes);
          return latin1(bytes);
        }
        case 'savetofile': {
          const p = this.pieces(args[0]);
          // (Whether a file is there already, which it would not write
          // over without 2, adSaveCreateOverWrite, is not judged.)
          W.write('ADODB.Stream.SaveToFile', p, known ? { bytes: buf.b } : { o: buf.o }, this.effOpt(node));
          return undefined;
        }
        case 'loadfromfile': {
          const p = this.pieces(args[0]);
          W.effect('read', 'ADODB.Stream.LoadFromFile', [p], this.effOpt(node));
          const f = W.file(p);
          if (this.isSelf(p)) this.hs(o, H_BUF, this.selfBytes ? { st: true, b: this.selfBytes } : { st: true, o: null });
          else if (f && f.states.length === 1 && !f.may) { const s = f.states[0]; this.hs(o, H_BUF, s.bytes ? { st: true, b: s.bytes } : typeof s.text === 'string' && !/[^\x00-\x7f]/.test(s.text) && s.text.length <= this.b.maxString ? { st: true, b: this.asciiBytes(s.text) } : { st: true, o: s.o }); }
          else if (f && f.states.length) { let os = null; for (const s of f.states) os = W.union(os, s.o); this.hs(o, H_BUF, { st: true, o: os ? W.maybe(os) : null }); }
          else if (f) { const n = W.need('file', 'file ' + W.text(p, 'need:file', true).text); this.hs(o, H_BUF, { st: true, o: n ? [n] : null }); }
          else this.hs(o, H_BUF, { st: true, o: null });
          this.setPos(o, 0);
          return undefined;
        }
        case 'copyto': {
          const d = args[0];
          if (!(isT(d, 'host') && d.com && this.hostKind(d) === 'stream')) break;
          const n = args.length > 1 ? comNum(args[1]) : -1;
          // (From its end: nothing is copied.)
          if (pos === END || (known && typeof pos === 'number' && pos >= buf.b.length)) return undefined;
          const db = this.bufOf(d), dp = this.posOf(d);
          if (known && typeof pos === 'number' && n !== null && n >= -1 && db && db.b && typeof dp === 'number' && dp <= db.b.length && this.typeOf(d) === type) {
            const e = n === -1 ? buf.b.length : Math.min(buf.b.length, pos + (type === 2 && /^(?:unicode|utf-16|utf-16le)$/i.test(String(o.p.get('charset') || 'Unicode')) ? 2 * n : n));
            if (type === 2 && n !== -1 && /^utf-8$/i.test(String(o.p.get('charset')))) return this.unsure(o, 'CopyTo(n) of UTF-8', node);
            const from = buf.b.subarray(Math.min(pos, e), e);
            const end = Math.max(db.b.length, dp + from.length);
            if (end > this.b.maxString) fail();
            const nb = new Uint8Array(end); nb.set(db.b); nb.set(from, dp);
            this.b.work(end);
            this.hs(d, H_BUF, { st: true, b: nb });
            this.setPos(d, dp + from.length);
            this.setPos(o, e);
            return undefined;
          }
          const os = known ? null : n === -1 && pos === 0 ? buf.o : W.derive(buf.o);
          this.hs(d, H_BUF, { st: true, o: W.union(db && db.o ? db.o : null, db && db.b && db.b.length === 0 && dp === 0 ? os : W.maybe(os)) });
          this.setPos(d, null);
          this.setPos(o, null);
          return undefined;
        }
        case 'skipline': this.setPos(o, null); return undefined;
        default: break;
      }
      this.modelled = false;
      return unk(node);
    }

    asciiBytes(s) { const b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i); this.b.work(s.length); return b; }

    shellCall(o, key, args, node) {
      const W = this.world;
      switch (key) {
        case 'run':
          this.execEff('WScript.Shell.Run', args[0], node);
          // (It gives the command's exit code when told to wait for it.)
          return args.length > 2 && comBool(args[2]) !== false ? unk(node) : 0;
        case 'exec': this.execEff('WScript.Shell.Exec', args[0], node); return this.newHost('wsh-exec');
        case 'expandenvironmentstrings': return this.expand(args[0], node);
        case 'environment': return this.newHost('wsh-env');
        case 'specialfolders': return args.length ? this.folderValue(args[0]) : this.newHost('wsh-folders');
        case 'regwrite': {
          const opt = this.effOpt(node);
          const v = this.pieces(args[1]);
          const ei = W.effect('registry', 'WScript.Shell.RegWrite', [this.pieces(args[0]), v], opt);
          for (const x of W.originsIn(v) || []) W.use(x, 'registry', ei, { api: 'WScript.Shell.RegWrite', when: opt.when });
          return undefined;
        }
        case 'regdelete': W.effect('registry', 'WScript.Shell.RegDelete', [this.pieces(args[0])], this.effOpt(node)); return undefined;
        case 'regread': {
          const p = this.pieces(args[0]);
          const n = W.need('registry', 'registry ' + W.text(p, 'need:registry', true).text);
          // (A string, as a value a script reads is.)
          return this.from(n ? [n] : null, true);
        }
        case 'createshortcut': { const s = this.newHost('wsh-shortcut'); this.hs(s, H_PATH, { st: true, p: this.pieces(args[0]) }); return s; }
        case 'popup': return unk(node);
        case 'sendkeys': case 'appactivate': case 'logevent': return unk(node);
        default: break;
      }
      this.modelled = false;
      return unk(node);
    }

    // A folder object (`GetSpecialFolder`): its value is its path.
    folderHost(v) { const f = this.newHost('fso-folder'); f.p.set(H_VALUE, v); return f; }

    // Where a file copied or moved to `to` lands: in the folder `to`
    // names when it ends with `\`, under the name it had.
    destPath(from, to) {
      const l = to[to.length - 1];
      if (typeof l !== 'string' || !/[\\/]$/.test(l)) return to;
      const f = from[from.length - 1];
      if (typeof f !== 'string') return to.concat([{ o: null }]);
      return to.concat([f.slice(Math.max(f.lastIndexOf('\\'), f.lastIndexOf('/')) + 1)]);
    }

    fsoCall(o, key, args, node) {
      const W = this.world;
      switch (key) {
        case 'getspecialfolder': {
          const n = comNum(args[0]);
          // (The Temp folder is what %TMP% names.)
          const v = n === 2 ? this.envValue('TMP') : n === 0 ? this.folderValue('Windows') : n === 1 ? this.folderValue('System') : unk(node);
          return this.folderHost(v);
        }
        case 'gettempname': return this.from([W.fresh('random', 'a random name')].filter(Boolean), true);
        case 'buildpath': {
          const a = args[0] && isT(args[0], 'host') && args[0].p.has(H_VALUE) ? args[0].p.get(H_VALUE) : args[0];
          const b = args[1];
          // (A separator only where the first does not end with one; one
          // not known is taken not to.)
          const sep = typeof a === 'string' && /[\\/:]$/.test(a) ? '' : '\\';
          if (typeof a === 'string' && typeof b === 'string') return a + sep + b;
          try { return this.partial(this.partial(a, sep), b); } catch (e) { if (e !== FAIL) throw e; return this.derived(node, this.oOfAll(args)); }
        }
        case 'getfile': case 'getfolder': {
          if (key === 'getfolder') return this.folderHost(args[0]);
          const f = this.newHost('fso-file');
          this.hs(f, H_PATH, { st: true, p: this.pieces(args[0]) });
          return f;
        }
        case 'createtextfile': {
          // (Whether a file is there already, which it would not write
          // over unless told, is not judged.)
          return this.textStream(this.pieces(args[0]), 'w', node);
        }
        case 'opentextfile': {
          const m = comNum(args[1]);
          return this.textStream(this.pieces(args[0]), m === 2 ? 'w' : m === 8 ? 'a' : m === undefined || m === 1 ? 'r' : null, node);
        }
        case 'copyfile': case 'movefile': {
          const from = this.pieces(args[0]);
          W.copy(key === 'copyfile' ? 'Scripting.FileSystemObject.CopyFile' : 'Scripting.FileSystemObject.MoveFile', from, this.destPath(from, this.pieces(args[1])), this.effOpt(node), key === 'movefile');
          return undefined;
        }
        case 'deletefile': case 'deletefolder': {
          const p = this.pieces(args[0]);
          W.effect('write', 'Scripting.FileSystemObject.' + (key === 'deletefile' ? 'DeleteFile' : 'DeleteFolder'), [p], this.effOpt(node));
          // (A folder: every file under it.)
          W.remove(p, key === 'deletefolder');
          return undefined;
        }
        case 'copyfolder': case 'movefolder': {
          const to = this.pieces(args[1]);
          W.copyTree(key === 'copyfolder' ? 'Scripting.FileSystemObject.CopyFolder' : 'Scripting.FileSystemObject.MoveFolder', this.pieces(args[0]), to, this.effOpt(node), key === 'movefolder', this.intoFolder(to));
          return undefined;
        }
        case 'createfolder':
          W.effect('write', 'Scripting.FileSystemObject.CreateFolder', [this.pieces(args[0])], this.effOpt(node));
          return this.folderHost(args[0]);
        case 'fileexists': case 'folderexists': case 'driveexists': return unk(node);
        default: break;
      }
      this.modelled = false;
      return unk(node);
    }

    // A text stream of FileSystemObject on `p`: written (`w`; `a` after
    // what the file holds), then saved when closed; or read (`r`), from
    // what the script wrote there, its own file (its bytes, when they are
    // ASCII: what any code page reads alike), or a need. What is written
    // is kept as a list each write adds to (`tail`), joined when it is
    // closed: no write copies what was written before it.
    textStream(p, mode, node) {
      if (!mode) return unk(node);
      const W = this.world;
      const s = this.newHost('fso-ts');
      if (mode !== 'r') {
        const st = { st: true, path: p, mode, tail: null, n: 0, len: 0, o: null, done: false, lost: false };
        if (mode === 'a') {
          const f = W.file(p);
          if (!f || f.may || f.states.length > 1) { st.lost = true; if (f) for (const x of f.states) st.o = W.union(st.o, x.o); if (st.o) st.o = W.maybe(st.o); } else if (f.states.length) {
            const x = f.states[0];
            if (typeof x.text === 'string') { st.tail = { prev: null, s: x.text }; st.n = 1; st.len = x.text.length; } else { st.lost = true; st.o = x.o; }
          } else { const n = W.need('file', 'file ' + W.text(p, 'need:file', true).text); st.lost = true; st.o = n ? W.maybe([n]) : null; }
        }
        this.hs(s, H_TS, st);
        return s;
      }
      W.effect('read', 'Scripting.FileSystemObject.OpenTextFile', [p], this.effOpt(node));
      let text = null, os = null;
      const ascii = (b) => { for (let i = 0; i < b.length; i++) if (b[i] > 0x7f) return false; return true; };
      const f = W.file(p);
      if (this.isSelf(p)) {
        if (this.selfBytes && ascii(this.selfBytes)) text = latin1(this.selfBytes);
      } else if (f && f.states.length === 1 && !f.may) {
        const x = f.states[0];
        if (typeof x.text === 'string') text = x.text;
        else if (x.bytes && ascii(x.bytes)) text = latin1(x.bytes);
        else os = x.o;
      } else if (f && f.states.length) {
        for (const x of f.states) os = W.union(os, x.o);
        if (os) os = W.maybe(os);
      } else if (f) {
        const n = W.need('file', 'file ' + W.text(p, 'need:file', true).text);
        os = n ? [n] : null;
      }
      if (text !== null) { this.b.work(text.length); this.b.hold(text.length * 2); }
      this.hs(s, H_TS, { st: true, path: p, mode, text, o: os, pos: 0 });
      return s;
    }

    tsCall(o, key, args, node) {
      const W = this.world;
      const ts = this.hg(o, H_TS);
      if (!ts || ts === GONE) { this.modelled = false; return unk(node); }
      if (ts.mode !== 'r') {
        if (key === 'write' || key === 'writeline' || key === 'writeblanklines') {
          const add = key === 'writeblanklines' ? [typeof args[0] === 'number' && args[0] >= 0 && args[0] <= 4096 ? '\r\n'.repeat(args[0]) : { o: null }] : this.pieces(args[0], true).concat(key === 'writeline' ? ['\r\n'] : []);
          let len = ts.len;
          for (const x of add) if (typeof x === 'string') len += x.length;
          if (len > this.b.maxString) fail();
          this.b.work(len - ts.len);
          // (A text known in full is kept, each write one more piece of
          // the list; a long list is joined into one piece. Past what is
          // known, where it came from.)
          const lost = ts.lost || add.some(x => typeof x !== 'string');
          let tail = null, n = 0;
          if (!lost) {
            const s = add.join('');
            tail = { prev: ts.tail, s };
            n = ts.n + 1;
            if (n > 4096) { tail = { prev: null, s: this.joinTail(tail) }; n = 1; }
            this.b.tick(1);
          }
          this.hs(o, H_TS, Object.assign({}, ts, { tail, n, len, lost, o: W.union(ts.o, W.originsIn(add)) }));
          return undefined;
        }
        if (key === 'close') {
          if (!ts.done) {
            const text = ts.lost ? null : this.joinTail(ts.tail);
            W.write('Scripting.FileSystemObject.TextStream.Close', ts.path, text !== null ? { text } : { o: ts.o }, this.effOpt(node));
            this.hs(o, H_TS, Object.assign({}, ts, { done: true, tail: null }));
          }
          return undefined;
        }
        this.modelled = false;
        return unk(node);
      }
      // Read.
      if (key === 'close') return undefined;
      if (typeof ts.text !== 'string') {
        if (/^(?:readall|readline|read)$/.test(key)) return this.from(key === 'readall' ? ts.o : W.derive(ts.o), true);
        if (key === 'skipline' || key === 'skip') return undefined;
        this.modelled = false;
        return unk(node);
      }
      const t = ts.text;
      let pos = ts.pos, r;
      if (key === 'readall') { r = t.slice(pos); pos = t.length; }
      else if (key === 'readline' || key === 'skipline') {
        // (Past its end: not known; the evaluation goes on.)
        if (pos >= t.length) return unk(node);
        let e = t.indexOf('\n', pos);
        if (e < 0) e = t.length;
        r = t.slice(pos, e > pos && t[e - 1] === '\r' ? e - 1 : e);
        pos = Math.min(t.length, e + 1);
        if (key === 'skipline') r = undefined;
      } else if (key === 'read' || key === 'skip') {
        const n = toNum(args[0]);
        if (!(n >= 0) || !Number.isFinite(n)) { this.modelled = false; return unk(node); }
        r = t.slice(pos, pos + Math.trunc(n));
        pos = Math.min(t.length, pos + Math.trunc(n));
        if (key === 'skip') r = undefined;
      } else { this.modelled = false; return unk(node); }
      this.b.work((typeof r === 'string' ? r.length : 0) + (pos - ts.pos) / 64);
      this.hs(o, H_TS, Object.assign({}, ts, { pos }));
      return r;
    }

    // A text stream's pieces joined, in the order they were written.
    joinTail(t) {
      const parts = [];
      for (let x = t; x; x = x.prev) parts.push(x.s);
      this.b.work(parts.length);
      return parts.reverse().join('');
    }

    // ── The global object ──

    installGlobals() {
      this.modelInit();
      const g = this.global.vars;
      const nat = (name, fn, extra) => Object.assign({ t: 'native', name, fn, p: new Map() }, extra || {});
      const self = this;
      const String_ = nat('String', (t, a) => (a.length ? toStr(self.toPrim(a[0], 'string')) : ''), { ctor: (a) => (a.length ? toStr(self.toPrim(a[0], 'string')) : '') });
      String_.p.set('fromCharCode', nat('fromCharCode', (t, a, node) => {
        if (a.some(x => isUnk(x) || isT(x, 'part'))) return unk(node);
        if (a.length > self.b.maxString) fail();
        self.b.work(a.length);
        let s = '';
        for (let i = 0; i < a.length; i += 8192) s += String.fromCharCode.apply(null, a.slice(i, i + 8192).map(x => toNum(self.toPrim(x)) & 0xFFFF));
        return s;
      }));
      String_.p.set('fromCodePoint', nat('fromCodePoint', (t, a, node) => {
        if (a.some(x => isUnk(x) || isT(x, 'part'))) return unk(node);
        if (a.length > self.b.maxString) fail();
        self.b.work(a.length);
        let s = '';
        try { for (let i = 0; i < a.length; i += 8192) s += String.fromCodePoint.apply(null, a.slice(i, i + 8192).map(x => toNum(x))); } catch (_) { fail(); }
        if (s.length > self.b.maxString) fail();
        return s;
      }));
      g.set('String', String_);
      const Array_ = nat('Array', (t, a) => {
        if (a.length === 1 && typeof a[0] === 'number') {
          if (!(a[0] >= 0 && a[0] <= MAX_ARRAY && Number.isInteger(a[0]))) fail();
          return self.newArr(new Array(a[0]).fill(undefined));
        }
        return self.newArr(a.slice());
      });
      Array_.ctor = (a) => Array_.fn(null, a);
      Array_.p.set('isArray', nat('isArray', (t, a) => isT(a[0], 'arr')));
      // (A hole becomes undefined; a function given is called on each.)
      Array_.p.set('from', nat('from', (t, a, node) => {
        if (typeof a[0] === 'string' && a[0].length > MAX_ARRAY) fail();
        const src = typeof a[0] === 'string' ? Array.from(a[0]) : isT(a[0], 'arr') ? Array.from(a[0].a) : null;
        if (!src) fail();
        self.b.work(src.length);
        if (a.length < 2 || a[1] === undefined) return self.newArr(src);
        if (!(isT(a[1], 'fn') || isT(a[1], 'native'))) fail();
        const out = [];
        for (let i = 0; i < src.length; i++) out.push(self.call(a[1], a[2], [src[i], i], node));
        return self.newArr(out);
      }));
      g.set('Array', Array_);
      const Math_ = { t: 'obj', p: new Map(), builtin: 'Math' };
      // (Numbers known within bounds, `ivOf`: a function that never goes
      // down gives the bounds of its value at each end; `abs` and `pow`
      // their own; the others, a value not known.)
      const mathIv = (k, a, node) => {
        if (!a.length || !a.every(x => ivOf(x) && (!isUnk(x) || x.iv))) return unk(node);
        const x = ivOf(a[0]);
        switch (k) {
          case 'floor': case 'ceil': case 'round': case 'trunc': case 'sign': case 'sqrt': return ivUp(Math[k], x, node);
          case 'abs': return x[0] >= 0 ? ivUp(Math.abs, x, node) : x[1] <= 0 ? ivMake(-x[1], -x[0], node) : ivMake(0, Math.max(-x[0], x[1]), node);
          case 'min': case 'max': {
            self.b.work(a.length);
            let lo = k === 'min' ? Infinity : -Infinity, hi = lo;
            for (const v of a) { const y = ivOf(v); lo = Math[k](lo, y[0]); hi = Math[k](hi, y[1]); }
            return ivMake(lo, hi, node);
          }
          case 'pow': {
            // (A power an integer the script gave, as `x * x`: its sign by
            // the bounds; the engine's `pow` may be off in its last place.)
            const y = ivOf(a[1]);
            const n = y && y[0] === y[1] ? y[0] : NaN;
            if (!Number.isInteger(n) || Math.abs(n) > 64 || isUnk(a[1])) return unk(node);
            if (n === 0) return 1;
            if (n < 0 && x[0] <= 0 && x[1] >= 0) return unk(node);
            const p0 = Math.pow(x[0], n), p1 = Math.pow(x[1], n);
            let lo = Math.min(p0, p1), hi = Math.max(p0, p1);
            if (n % 2 === 0 && x[0] < 0 && x[1] > 0) lo = 0;
            // (A zero is exact: `pow(±0, n)`.)
            const wl = lo === 0 ? [lo, lo] : ivOf(approxNum(lo, undefined, node)), wh = hi === 0 ? [hi, hi] : ivOf(approxNum(hi, undefined, node));
            if (!wl || !wh) return unk(node);
            return ivMake(wl[0], wh[1], node);
          }
          default: return unk(node);
        }
      };
      // Each converts the arguments it takes (`MATH_ARITY`; `min` and
      // `max` all), in order, and no more: the others are evaluated, as
      // the engine does, and left. One not known leaves the conversion of
      // those after it maybe run (`convMaybe`: a `valueOf` there runs in
      // the engine).
      const taken = (k, a) => (MATH_ARITY[k] === undefined ? a : a.slice(0, MATH_ARITY[k]));
      const unkArgs = (a, node) => { for (const x of a) self.convMaybe(x); return unk(node); };
      for (const k of ['floor', 'ceil', 'round', 'abs', 'min', 'max', 'pow', 'sqrt', 'trunc', 'sign']) {
        Math_.p.set(k, nat(k, (t, all, node) => {
          const a = taken(k, all);
          if (a.some(isUnk)) { const r = mathIv(k, a, node); return isUnk(r) && !r.iv ? unkArgs(a, node) : r; }
          if (k === 'min' || k === 'max') {
            self.b.work(a.length);
            let r = k === 'min' ? Infinity : -Infinity;
            for (const x of a) r = Math[k](r, toNum(x));
            return r;
          }
          return Math[k](toNum(a[0]), toNum(a[1]));
        }));
      }
      // sin, cos, atan2 and log are approximated by each engine: the
      // results ECMAScript fixes are exact (NaN, the infinities, the zeros
      // it names, log(1)); any other, bounds (`approxNum`).
      const approx = (k, f) => Math_.p.set(k, nat(k, (t, all, node) => {
        const a = taken(k, all);
        if (a.some(isUnk)) return unkArgs(a, node);
        const x = toNum(self.toPrim(a[0], 'number'));
        return f(x, a.length > 1 ? toNum(self.toPrim(a[1], 'number')) : NaN, node);
      }));
      approx('sin', (x, _, node) => (x === 0 || !Number.isFinite(x) ? Math.sin(x) : approxNum(Math.sin(x), x, node)));
      approx('cos', (x, _, node) => (!Number.isFinite(x) ? NaN : x === 0 ? 1 : approxNum(Math.cos(x), x, node)));
      approx('log', (x, _, node) => (x !== x || x <= 0 || x === 1 || x === Infinity ? Math.log(x) : approxNum(Math.log(x), undefined, node)));
      approx('atan2', (y, x, node) => {
        if (y !== y || x !== x) return NaN;
        // (y a zero, x positive or +0; y finite, x +Infinity: a zero of
        // y's sign.)
        if ((y === 0 && (x > 0 || Object.is(x, 0))) || (Number.isFinite(y) && x === Infinity)) return y < 0 || Object.is(y, -0) ? -0 : 0;
        return approxNum(Math.atan2(y, x), undefined, node);
      });
      Math_.p.set('random', nat('random', (t, a, node) => unk(node)));
      // (The constants are the Number values ECMAScript names: exact.)
      for (const k of ['PI', 'E', 'LN10', 'LN2', 'LOG10E', 'LOG2E', 'SQRT1_2', 'SQRT2']) Math_.p.set(k, Math[k]);
      g.set('Math', Math_);
      const text = (v, hint) => { const x = toStr(self.toPrim(v, hint || 'string')); self.b.work(x.length); return x; };
      // (As the Math functions: the arguments each takes, no more.)
      g.set('parseInt', nat('parseInt', (t, all, node) => { const a = all.slice(0, 2); if (a.some(isUnk)) return unkArgs(a, node); return parseInt(text(a[0]), a[1] === undefined ? undefined : toNum(a[1])); }));
      g.set('parseFloat', nat('parseFloat', (t, all, node) => { if (isUnk(all[0])) return unk(node); return parseFloat(text(all[0])); }));
      g.set('isNaN', nat('isNaN', (t, a, node) => (isUnk(a[0]) ? (a[0].iv ? false : unk(node)) : isNaN(toNum(isPrim(a[0]) ? a[0] : self.toPrim(a[0], 'number'))))));
      g.set('isFinite', nat('isFinite', (t, a, node) => (isUnk(a[0]) ? (a[0].iv ? true : unk(node)) : isFinite(toNum(isPrim(a[0]) ? a[0] : self.toPrim(a[0], 'number'))))));
      g.set('Number', nat('Number', (t, a, node) => (isUnk(a[0]) ? unk(node) : !a.length ? 0 : toNum(isPrim(a[0]) ? a[0] : self.toPrim(a[0], 'number')))));
      g.set('Boolean', nat('Boolean', (t, a, node) => (isUnk(a[0]) ? unk(node) : !!truthy(a[0]))));
      // A function of one string; what it returns may be several times
      // longer (`escape`, `encodeURI`: up to nine characters for one).
      const strFn = (name, f) => nat(name, (t, all, node) => {
        const a = all.slice(0, 1);
        if (a.some(x => isUnk(x) || isT(x, 'part'))) return unk(node);
        const s = toStr(self.toPrim(a[0], 'string'));
        self.b.work(s.length * 2);
        let r;
        try { r = f(s); } catch (e) { if (e === FAIL) throw e; fail(); }
        if (r.length > self.b.maxString) fail();
        self.b.work(r.length);
        return r;
      });
      g.set('unescape', strFn('unescape', s => s.replace(/%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})/g, (m, u, h) => String.fromCharCode(parseInt(u || h, 16)))));
      g.set('escape', strFn('escape', s => escape(s)));
      g.set('decodeURIComponent', strFn('decodeURIComponent', s => decodeURIComponent(s)));
      g.set('decodeURI', strFn('decodeURI', s => decodeURI(s)));
      g.set('encodeURIComponent', strFn('encodeURIComponent', s => encodeURIComponent(s)));
      g.set('encodeURI', strFn('encodeURI', s => encodeURI(s)));
      g.set('atob', strFn('atob', s => { const b = b64decode(s); if (!b) throw new Error('b64'); return latin1(b); }));
      g.set('btoa', strFn('btoa', s => { if (/[^\x00-\xff]/.test(s)) throw new Error('latin1'); if (s.length / 3 * 4 > self.b.maxString) fail(); return b64encode(s); }));
      const Fn = nat('Function', (t, a, node) => self.makeFunctionFromStrings(a, node));
      Fn.ctor = (a, node) => self.makeFunctionFromStrings(a, node);
      g.set('Function', Fn);
      const timer = (name) => nat(name, (t, a, node) => {
        if (typeof a[0] === 'string') self.runLayer(node, a[0], name, self.global, true);
        else if (isT(a[0], 'fn') || isT(a[0], 'native')) self.call(a[0], undefined, a.slice(2), node);
        else { self.codeSink(node, a[0], name); self.unfollowedCall(a); }
        return 1;
      });
      g.set('setTimeout', timer('setTimeout'));
      g.set('setInterval', timer('setInterval'));
      const Ax = nat('ActiveXObject', (t, a, node) => unk(node));
      Ax.ctor = (a, node) => (typeof a[0] === 'string' ? self.newHost('activexobject:' + a[0].toLowerCase()) : unk(node));
      g.set('ActiveXObject', Ax);
      g.set('GetObject', nat('GetObject', (t, a, node) => self.getObject(a, node)));
      g.set('WScript', this.newHost('wscript'));
      g.set('document', this.newHost('document'));
      g.set('console', this.newHost('console'));
      const win = this.newHost('window');
      this.globalObj = win;
      g.set('window', win);
      g.set('self', win);
      g.set('globalThis', win);
      g.set('this', win);
      const RegExp_ = nat('RegExp', (t, all, node) => { const a = all.slice(0, 2); if (a.some(isUnk)) return unkArgs(a, node); return self.makeRegex(toStr(a[0]), a[1] === undefined ? '' : toStr(a[1])); });
      RegExp_.ctor = (a, node) => RegExp_.fn(null, a, node);
      g.set('RegExp', RegExp_);
      // (`Object(o)` is `o` itself; a primitive's wrapper is not modelled.)
      const objOf = (a, node) => (a[0] === null || a[0] === undefined ? { t: 'obj', p: new Map() } : a[0] && typeof a[0] === 'object' && a[0].t !== 'part' ? a[0] : unk(node));
      const Obj = nat('Object', (t, a, node) => objOf(a, node));
      Obj.ctor = (a, node) => objOf(a, node);
      Obj.p.set('keys', nat('keys', (t, a) => {
        // (A built-in object's own names are not enumerable: not followed.)
        if (isT(a[0], 'obj')) { if (hasMissing(a[0]) || a[0].builtin) fail(); return self.newArr(ownKeys(a[0].p)); }
        if (isT(a[0], 'arr')) {
          // (Holes are not listed; the array's other names follow.)
          const keys = [];
          const xs = a[0].a;
          self.b.work(xs.length);
          for (let i = 0; i < xs.length; i++) if (i in xs) keys.push(String(i));
          if (a[0].p) for (const k of ownKeys(a[0].p)) keys.push(k);
          return self.newArr(keys);
        }
        fail();
        return null;
      }));
      g.set('Object', Obj);
    }

    // `Function(a, b, body)` / `new Function(body)`: the body is a layer;
    // the function runs it when called.
    makeFunctionFromStrings(a, node) {
      // (Not text: converted, and the code it makes may not read; the
      // call may throw. Code not known that came from outside: run.)
      if (a.some(x => typeof x !== 'string')) { if (a.length) this.codeSink(node, a[a.length - 1], 'Function'); fail(); }
      const body = a.length ? a[a.length - 1] : '';
      let plen = 0;
      for (let i = 0; i < a.length - 1; i++) plen += a[i].length;
      if (plen > 4096) return unk(node);
      const params = a.slice(0, -1).join(',').split(',').map(x => x.trim()).filter(Boolean);
      const code = body;
      if (!Object.isExtensible(node)) node = this.engineNode;
      if (!node.layers) node.layers = [];
      this.b.work(code.length);
      let layer = node.layers.find(l => l.code === code);
      if (!layer) {
        if (this.layerDepth >= this.b.maxLayers) return unk(node);
        const prog = this.codeCache.get(code) || parseProgram(code, this.b);
        prog.src = code;
        if (this.codeCache.size < 64) this.codeCache.set(code, prog);
        layer = { kind: 'Function', code, built: true, prog, layers: [], text: null };
        if (!this.layerStack.length) layer.prog0 = this.currentProg;
        // The layer, and the function and the wrapper made below.
        this.b.hold(4 * OBJECT_BYTES + sizeOf(code));
        if (node.layers.length < 8) node.layers.push(layer);
        (this.layerStack.length ? this.layerStack[this.layerStack.length - 1].layers : this.rootLayers).push(layer);
      }
      // (A body that would leave its text: a SyntaxError, here.)
      const leaves = leavesText(layer.prog, true, this.b);
      if (leaves) throw new Thrown(unk(node));
      if (leaves === null) { this.unfollowedCall(null); this.mayThrow(); return unk(node); }
      const vm = this;
      const fnNode = { k: 'fn', params, body: { k: 'block', body: layer.prog.body }, name: 'anonymous', arrow: false, s: 0, e: 0 };
      const f = this.makeFn(fnNode, this.global);
      return {
        t: 'native', name: 'anonymous', p: new Map(), layerFn: true,
        fn(t, args, n) {
          vm.layerDepth++;
          vm.layerStack.push(layer);
          try { return vm.call(f, t, args, n); } finally { vm.layerStack.pop(); vm.layerDepth--; }
        },
      };
    }
  }

  const STRING_METHODS = new Set(['charAt', 'charCodeAt', 'codePointAt', 'substr', 'substring', 'slice', 'indexOf', 'lastIndexOf', 'includes', 'startsWith', 'endsWith',
    'toUpperCase', 'toLowerCase', 'toLocaleUpperCase', 'toLocaleLowerCase', 'trim', 'trimStart', 'trimEnd', 'trimLeft', 'trimRight', 'toString', 'valueOf', 'concat', 'repeat',
    'padStart', 'padEnd', 'split', 'replace', 'replaceAll', 'match']);
  // What a value inherits from: String.prototype, Array.prototype …
  // Is a function's code strict: a 'use strict' at the top of its body,
  // or of the text it was read from? Read once per function.
  function isStrict(fn) {
    if (fn.strict !== undefined) return fn.strict;
    const dir = (list) => { for (const st of list || []) { if (!st || st.k !== 'expr' || st.x.k !== 'lit' || typeof st.x.v !== 'string') return false; if (st.x.v === 'use strict') return true; } return false; };
    let strict = dir(fn.body && fn.body.body);
    if (!strict && typeof fn.src === 'string') {
      // (The text's first statement, past white space and comments.)
      const t = fn.src.slice(0, 4096);
      let i = 0;
      for (;;) {
        while (i < t.length && /\s/.test(t[i])) i++;
        if (t.startsWith('//', i)) { const e = t.indexOf('\n', i); if (e < 0) break; i = e + 1; continue; }
        if (t.startsWith('/*', i)) { const e = t.indexOf('*/', i + 2); if (e < 0) break; i = e + 2; continue; }
        break;
      }
      strict = t.startsWith("'use strict'", i) || t.startsWith('"use strict"', i);
    }
    fn.strict = strict;
    return strict;
  }

  // Does an object (or a function) have a `toString` / `valueOf` of the
  // script's own, there or on what it inherits from `new`?
  function customPrim(o) {
    let i = 0;
    for (let q = o; q !== undefined && q !== null; q = q.proto, i++) {
      if (!(isT(q, 'obj') || isT(q, 'fn')) || i > 64) return true;
      if (q.p.has('toString') || q.p.has('valueOf') || q.p.has('Symbol.toPrimitive')) return true;
      if (isT(q, 'fn')) break;
    }
    return false;
  }

  // An object's own names in the engine's order: integer indexes first,
  // ascending, then the others as they were made.
  // (Kept on the map until a name is added or removed: a `for…in` run
  // again and again on a big object reads it once. Removing a name drops
  // it, `keysChanged`.)
  function ownKeys(p) {
    const c = p.kc;
    if (c && c.n === p.size) return c.keys.slice();
    const idx = [], rest = [];
    let sorted = true, last = -1;
    for (const k of p.keys()) {
      if (isIndex(k)) { const n = +k; if (n < last) sorted = false; last = n; idx.push(k); } else rest.push(k);
    }
    if (!sorted) idx.sort((x, y) => x - y);
    const keys = idx.length ? (rest.length ? idx.concat(rest) : idx) : rest;
    p.kc = { n: p.size, keys };
    return keys.slice();
  }
  const keysChanged = (p) => { if (p) p.kc = null; };
  // An array index as the engine reads one: 0, or digits not starting
  // with 0, below 2^32 - 1.
  function isIndex(k) {
    const n = k.length;
    if (n === 0 || n > 10) return false;
    const c0 = k.charCodeAt(0);
    if (c0 < 48 || c0 > 57 || (c0 === 48 && n > 1)) return false;
    for (let i = 1; i < n; i++) { const c = k.charCodeAt(i); if (c < 48 || c > 57) return false; }
    return n < 10 || +k < 4294967295;
  }

  function protoKind(v) {
    if (typeof v === 'string') return 'String';
    if (typeof v === 'number') return 'Number';
    if (typeof v === 'boolean') return 'Boolean';
    if (isT(v, 'arr')) return 'Array';
    if (isT(v, 're')) return 'RegExp';
    if (isT(v, 'fn') || isT(v, 'native')) return 'Function';
    return 'Object';
  }

  // Does an object made by `new` inherit names from its prototypes (or
  // may it: one not known)?
  function inheritsNames(o) {
    let i = 0;
    for (let q = o.proto; q !== undefined; q = q.proto) { if (!isT(q, 'obj') || q.p.size || ++i > 64) return true; }
    return false;
  }

  // Built-ins whose prototype the script can reach (`String.prototype`).
  const BUILTIN_PROTOS = new Set(['String', 'Array', 'Object', 'Function', 'Number', 'Boolean', 'RegExp']);
  const RE_FLAGS = { global: 'g', ignoreCase: 'i', multiline: 'm', sticky: 'y', unicode: 'u', dotAll: 's' };
  const ARRAY_METHODS = new Set(['join', 'reverse', 'push', 'pop', 'shift', 'unshift', 'slice', 'splice', 'concat', 'indexOf', 'includes', 'toString', 'map', 'forEach', 'filter', 'reduce', 'some', 'every', 'find', 'sort']);

  // Bytes as text, one character a byte.
  function latin1(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
    return s;
  }

  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64decode(s) {
    const clean = String(s).replace(/[\s=]/g, '');
    if (/[^A-Za-z0-9+/\-_]/.test(clean) || clean.length % 4 === 1) return null;
    const out = new Uint8Array(Math.floor(clean.length * 3 / 4));
    let buf = 0, bits = 0, o = 0;
    for (let i = 0; i < clean.length; i++) {
      let c = clean[i];
      if (c === '-') c = '+'; else if (c === '_') c = '/';
      buf = (buf << 6) | B64.indexOf(c);
      bits += 6;
      if (bits >= 8) { bits -= 8; out[o++] = (buf >> bits) & 255; }
    }
    return out.subarray(0, o);
  }
  function b64encode(s) {
    let out = '';
    for (let i = 0; i < s.length; i += 3) {
      const a = s.charCodeAt(i), b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
      out += B64[a >> 2] + B64[((a & 3) << 4) | (b >> 4 || 0)] + (i + 1 < s.length ? B64[((b & 15) << 2) | (c >> 6 || 0)] : '=') + (i + 2 < s.length ? B64[c & 63] : '=');
    }
    return out;
  }

  // ── The rewrite ─────────────────────────────────────────────────────────

  function jsLiteral(s) {
    let out = "'";
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      const ch = s[i];
      if (ch === "'") out += "\\'";
      else if (ch === '\\') out += '\\\\';
      else if (c === 10) out += '\\n';
      else if (c === 13) out += '\\r';
      else if (c === 9) out += '\\t';
      else if (c < 32 || c === 127) out += '\\x' + c.toString(16).padStart(2, '0');
      else if (c === 0x2028 || c === 0x2029) out += '\\u' + c.toString(16);
      else out += ch;
    }
    return out + "'";
  }

  function childrenOf(n) {
    switch (n.k) {
      case 'paren': case 'un': case 'update': case 'spread': return [n.x];
      case 'seq': case 'nary': return n.items;
      case 'bin': return [n.a, n.b];
      case 'cond': return [n.test, n.a, n.b];
      case 'assign': return n.target.k === 'member' ? [n.target.obj].concat(n.target.computed ? [n.target.prop] : [], [n.x]) : [n.x];
      case 'member': return [n.obj].concat(n.computed ? [n.prop] : []);
      case 'call': return [n.callee].concat(n.args);
      case 'new': return [n.callee].concat(n.args);
      case 'array': return n.items.filter(Boolean);
      case 'object': { const out = []; for (const p of n.props) { if (p.key.k !== 'lit') out.push(p.key); out.push(p.value); } return out; }
      case 'tpl': return n.exprs;
      case 'fn': return [n.body];
      case 'prog': case 'block': return n.body;
      case 'rest': return n.list.slice(n.from);
      case 'cases': { const out = []; for (let i = n.from; i < n.sw.cases.length; i++) for (const st of n.sw.cases[i].body) out.push(st); return out; }
      case 'catch': return [n.fin ? n.st.fin : n.st.handler];
      case 'pass': {
        const l = n.st, out = n.tail ? [] : [l.body];
        if (l.k === 'for') { if (l.update) out.push(l.update); if (l.test) out.push(l.test); } else if (l.k === 'while' || l.k === 'dowhile') out.push(l.cond);
        return out;
      }
      case 'label': return [n.body];
      case 'expr': case 'xarm': return [n.x];
      case 'var': return n.decls.map(d => d.init).filter(Boolean);
      case 'fdecl': return [n.fn];
      case 'return': case 'throw': return n.x ? [n.x] : [];
      case 'if': return [n.cond, n.then].concat(n.alt ? [n.alt] : []);
      case 'for': return [].concat(n.init ? (n.init.k === 'var' ? [n.init] : [n.init.x]) : [], n.test ? [n.test] : [], n.update ? [n.update] : [], [n.body]);
      case 'while': case 'dowhile': return [n.cond, n.body];
      case 'with': return [n.obj, n.body];
      case 'forin': case 'forof': return [n.obj, n.body];
      case 'try': return [n.block].concat(n.handler ? [n.handler] : [], n.fin ? [n.fin] : []);
      case 'switch': { const out = [n.disc]; for (const c of n.cases) { if (c.test) out.push(c.test); for (const st of c.body) out.push(st); } return out; }
      default: return [];
    }
  }

  // A callee as a short name: `os.hostname`, `crypto.createHash().update`,
  // `x[…]`; obfuscator.io names as `_0x…`. Read once per node.
  const NOT_MODELED_MAX = 256;
  function callName(node) {
    if (node.callName !== undefined) return node.callName;
    if (!Object.isExtensible(node)) return '(engine)';
    const nm = (s) => (/^_0x[0-9a-f]+$/i.test(s) ? '_0x…' : s.length > 40 ? s.slice(0, 40) + '…' : s);
    const d = (n, depth) => {
      if (!n || depth > 5) return '…';
      switch (n.k) {
        case 'id': return nm(n.name);
        case 'this': return 'this';
        case 'paren': return d(n.x, depth + 1);
        case 'member': return d(n.obj, depth + 1) + (n.computed ? (n.prop.k === 'lit' && typeof n.prop.v === 'string' ? '.' + nm(n.prop.v) : '[…]') : '.' + nm(n.prop.v));
        case 'call': return d(n.callee, depth + 1) + '()';
        case 'new': return 'new ' + d(n.callee, depth + 1);
        case 'lit': return typeof n.v === 'string' ? '\'…\'' : String(n.v).slice(0, 12);
        default: return '(' + n.k + ')';
      }
    };
    const c = node.k === 'call' || node.k === 'new' ? node.callee : node;
    node.callName = (node.k === 'new' ? 'new ' : '') + d(c, 0).slice(0, 80);
    return node.callName;
  }

  // Does an arm (a statement) do nothing but assign names: no call, no
  // `new`, no change to an object, no `throw`, no function it declares?
  // Such an arm can be forgotten (`Vm.forget`) instead of run. Read once
  // per statement, at most 4 096 nodes; a larger one is not plain.
  // Names under which a script's function converts its object.
  const CONV_KEYS = new Set(['toString', 'valueOf', 'join', 'Symbol.toPrimitive']);
  // Does `st` convert a value the engine may hand to the script's own
  // toString / valueOf: a computed name, `in`, an operator other than
  // `===` / `!==`, a template, unary `+` / `-` / `~`, `++` / `--`, a
  // compound assignment? Read once per statement.
  function convSites(st, budget) {
    if (st.convs !== undefined) return st.convs;
    let found = false, n = 0;
    const walk = (x) => {
      if (found || !x || typeof x !== 'object') return;
      if (++n > 4096) { found = true; return; }
      switch (x.k) {
        case 'fn': return;
        case 'member': if (x.computed && x.prop.k !== 'lit') found = true; break;
        case 'bin': case 'nary': if (x.op !== '===' && x.op !== '!==' && x.op !== '&&' && x.op !== '||' && x.op !== '??' && x.op !== ',') found = true; break;
        case 'tpl': if (x.exprs.length) found = true; break;
        case 'un': if (x.op === '+' || x.op === '-' || x.op === '~') found = true; break;
        case 'update': found = true; break;
        case 'assign': if (x.op !== '=' && x.op !== '&&=' && x.op !== '||=' && x.op !== '??=') found = true; break;
        default: break;
      }
      for (const c of childrenOf(x)) walk(c);
      if (x.k === 'for' && x.init) walk(x.init);
    };
    walk(st);
    budget.tick(1 + (n >>> 4));
    st.convs = found;
    return found;
  }

  function plainArm(st, budget) {
    if (st.plain !== undefined) return st.plain;
    let ok = true, n = 0;
    const walk = (x) => {
      if (!ok || !x || typeof x !== 'object') return;
      if (++n > 4096) { ok = false; return; }
      switch (x.k) {
        case 'call': case 'new': case 'tagged': case 'throw': case 'fdecl': case 'delete': case 'catch': case 'dropped': case 'with': case 'xcall': ok = false; return;
        case 'fn': return;
        case 'assign': if (x.target.k !== 'id') { ok = false; return; } break;
        case 'update': if (x.x.k !== 'id') { ok = false; return; } break;
        case 'un': if (x.op === 'delete') { ok = false; return; } break;
        case 'forin': case 'forof': ok = false; return;
        default: break;
      }
      for (const c of childrenOf(x)) walk(c);
      if (x.k === 'for' && x.init) walk(x.init);
    };
    walk(st);
    budget.tick(1 + (n >>> 4));
    st.plain = ok;
    return ok;
  }

  // May an arm leave the statement list it is in: a `break`, `continue`
  // (not one of a loop or a `switch` inside it, when `brkEnds` a `break`
  // without a label), a `return`? Read the way `plainArm` read it.
  function armExits(st, brkEnds) {
    let out = false, n = 0;
    const walk = (x, inLoop, inSwitch) => {
      if (out || !x || typeof x !== 'object' || ++n > 4096) { if (n > 4096) out = true; return; }
      if (x.k === 'fn') return;
      if (x.k === 'return') { out = true; return; }
      if (x.k === 'break' && (x.label || (!inLoop && !inSwitch && !brkEnds))) { out = true; return; }
      if (x.k === 'continue' && (x.label || !inLoop)) { out = true; return; }
      const loop = LOOPS.has(x.k) || x.k === 'pass', sw = x.k === 'switch';
      for (const c of childrenOf(x)) walk(c, inLoop || loop, inSwitch || sw);
    };
    walk(st, false, false);
    return out;
  }

  // May a loop be left otherwise than at its own end or by a `throw`: a
  // `return` (K_RET), a `break` or `continue` to a label that is not its
  // own (`break outer`, K_OTHER)? 0 when not. Read once per loop.
  function leavesEarly(st) {
    if (st.leaves !== undefined) return st.leaves;
    let out = 0, n = 0;
    const own = st.labels || [];
    const walk = (x) => {
      if (!x || typeof x !== 'object') return;
      if (++n > 20000) { out |= K_RET | K_OTHER; return; }
      if (x.k === 'fn') return;
      if (x.k === 'return') out |= K_RET;
      if ((x.k === 'break' || x.k === 'continue') && x.label && !own.includes(x.label)) out |= K_OTHER;
      for (const c of childrenOf(x)) walk(c);
    };
    walk(st.body);
    st.leaves = out;
    return out;
  }

  // Is a loop's condition the same on every pass: none (`for (;;)`), or
  // made of literals and operators only (`while (!![])`, `while (1)`)?
  // Read once per loop.
  function fixedCond(st) {
    if (st.fixed !== undefined) return st.fixed;
    const c = st.k === 'for' ? st.test : (st.k === 'while' || st.k === 'dowhile') ? st.cond : undefined;
    if (c === undefined) { st.fixed = false; return false; }
    let ok = true, n = 0;
    const walk = (x) => {
      if (!ok || !x) return;
      if (++n > 64) { ok = false; return; }
      if (x.k === 'lit') return;
      if (x.k !== 'un' && x.k !== 'bin' && x.k !== 'nary' && x.k !== 'paren' && x.k !== 'array') { ok = false; return; }
      if (x.k === 'un' && (x.op === 'typeof' || x.op === 'delete' || x.op === 'await')) { ok = false; return; }
      for (const y of childrenOf(x)) walk(y);
    };
    walk(c);
    st.fixed = ok;
    return ok;
  }

  // Would code `eval` (`asBody` false) or `Function` (true) runs leave
  // its own text by a `break`, a `continue` or (eval) a `return`: one
  // outside a loop or `switch` of the text, or to a label it does not
  // have? Or does it name a label inside a statement of the same label?
  // The engine refuses such code before it runs any of it (a
  // SyntaxError): a label, a loop and a function around the `eval` are
  // not the text's. True, false, or null when it is not known: a
  // statement the parser dropped (a class, a destructuring default) holds
  // a `break`, `continue` or `return` that may be such a one (a `return`
  // in a class's method is not, `droppedExits`). Read once per program.
  function leavesText(prog, asBody, budget) {
    const key = asBody ? 'leavesBody' : 'leavesEval';
    if (prog[key] !== undefined) return prog[key];
    let out = false, n = 0;
    // (`c`: in a loop, in a switch, the labels around, those on loops, in
    // a function.)
    const walk = (x, c) => {
      if (out === true || !x || typeof x !== 'object') return;
      n++;
      switch (x.k) {
        case 'fn': {
          const f = { loop: false, sw: false, labels: [], loopLabels: [], fn: true };
          // (A parameter's default is the function's: `a = function () {
          // break; }`.)
          if (x.params && x.params.defaults) for (const d of Object.values(x.params.defaults)) walk(d, f);
          walk(x.body, f);
          return;
        }
        case 'fdecl': walk(x.fn, c); return;
        case 'break': if (x.label ? !c.labels.includes(x.label) : !(c.loop || c.sw)) out = true; return;
        case 'continue': if (x.label ? !c.loopLabels.includes(x.label) : !c.loop) out = true; return;
        case 'return': if (!c.fn) out = true; if (x.x) walk(x.x, c); return;
        // (Read on its tokens when it was dropped, `droppedExits`.)
        case 'dropped': if (x.exits) out = null; return;
        default: break;
      }
      let k = c;
      const own = x.k === 'label' ? [x.name] : LOOPS.has(x.k) ? (x.labels || []) : null;
      // (A label inside a statement of the same label.)
      if (own) for (let i = 0; i < own.length; i++) if (c.labels.includes(own[i]) || own.indexOf(own[i]) !== i) { out = true; return; }
      if (LOOPS.has(x.k)) k = { loop: true, sw: c.sw, labels: c.labels.concat(own), loopLabels: c.loopLabels.concat(own), fn: c.fn };
      else if (x.k === 'switch') k = { loop: c.loop, sw: true, labels: c.labels, loopLabels: c.loopLabels, fn: c.fn };
      else if (x.k === 'label') k = { loop: c.loop, sw: c.sw, labels: c.labels.concat(own), loopLabels: c.loopLabels, fn: c.fn };
      for (const y of childrenOf(x)) walk(y, k);
    };
    for (const st of prog.body) walk(st, { loop: false, sw: false, labels: [], loopLabels: [], fn: asBody });
    budget.work(n);
    prog[key] = out;
    return out;
  }

  // Does a function read `arguments` (itself, through an arrow function
  // inside, or perhaps through `eval`)? Read once per function.
  function usesArguments(fn, budget) {
    if (fn.usesArgs !== undefined) return fn.usesArgs;
    let found = false, n = 0;
    const walk = (x) => {
      if (found || !x || typeof x !== 'object') return;
      n++;
      if (x.k === 'id' && (x.name === 'arguments' || x.name === 'eval')) { found = true; return; }
      if (x.k === 'fn' && x !== fn && !x.arrow) return;
      if (x.k === 'fdecl') return;
      for (const c of childrenOf(x)) walk(c);
      if (x.k === 'for' && x.init && x.init.k === 'var') walk(x.init);
    };
    walk(fn.body);
    budget.work(n);
    fn.usesArgs = found;
    return found;
  }

  // What the rewrite writes and remembers, at most: the literals it
  // writes in place of expressions (beyond, expressions keep their
  // text), and the strings it hands on as resolved.
  const REWRITE_OUT = 1024 * 1024;
  const RESOLVED_MAX = 8192;
  // The longest command line a string known in part is read as.
  const LINE_MAX = 65536;
  // Known pieces a layer keeps (`notePieces`), at most.
  const LAYER_KNOWN = 256;
  const LAYER_KNOWN_CHARS = 64 * 1024;
  const RESOLVED_CHARS = 4 * 1024 * 1024;

  class Rewriter {
    constructor(budget, room) { this.b = budget; this.room = room; this.resolved = []; this.depth = 0; this.keys = 0; this.prog = null; this.layer = null; }

    // A literal for `v`, while the rewrite has room for it.
    lit(v) {
      if (this.room.out + v.length > REWRITE_OUT) return null;
      this.b.work(v.length);
      const t = jsLiteral(v);
      this.room.out += t.length;
      return t;
    }

    remember(r) {
      const len = typeof r === 'string' ? r.length : r.v.length + (r.line ? r.line.length : 0);
      if (this.resolved.length >= RESOLVED_MAX || this.room.noted + len > RESOLVED_CHARS) return;
      this.room.noted += len;
      this.resolved.push(r);
    }

    replacement(n, src) {
      // A string literal written in escapes (`'\x57\x53…'`) reads as text.
      if (n.k === 'lit' && n.str && !n.name) {
        const raw = src.slice(n.s, n.e);
        this.b.work(raw.length);
        if (!/\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F{]|[0-7])/.test(raw)) return null;
        const t = this.lit(n.v);
        if (t !== null) this.remember({ v: n.v, lits: [] });
        return t;
      }
      if (n.vn === undefined || n.variant) return null;
      if (n.k === 'lit' || n.k === 'id' || n.k === 'fn' || n.k === 'this' || n.k === 'array' || n.k === 'object' || n.k === 'spread' || n.k === 'seq') return null;
      if (n.k === 'paren' && (n.x.k === 'lit' || n.x.k === 'seq' || n.x.k === 'assign')) return null;
      if (n.k === 'assign' || n.k === 'update') return null;
      const v = n.val;
      // Code inside a loop keeps its text; a string it built with the same
      // value every time it ran (a command a polling loop builds once) is
      // still read for what it reveals.
      if (n.inLoop) {
        if (typeof v === 'string' && v.length <= MAX_LITERAL) { this.b.work(v.length); this.note(v, n, src); }
        return null;
      }
      if (typeof v === 'string') {
        if (v.length > MAX_LITERAL) return null;
        const t = this.lit(v);
        if (t !== null) this.note(v, n, src);
        return t;
      }
      if (isT(v, 'part')) {
        const parts = [];
        for (const x of v.p) {
          // A piece not known is written as the code it came from; one that
          // came from nowhere in the text (a loop cut short, arms that
          // disagree) leaves the expression as it was written.
          // So does one whose code is in another program's text (a layer
          // that `eval` ran, a function it defined): its offsets are not
          // this text's. What is known of it is still noted.
          if (typeof x !== 'string' && (!x.node || typeof x.node.s !== 'number' || x.node.e <= x.node.s || !this.owns(x.node))) { this.notePieces(v, n, src); return null; }
          let t = typeof x === 'string' ? this.lit(x) : this.text(x.node, src);
          if (t === null) { this.notePieces(v, n, src); return null; }
          if (typeof x !== 'string' && !PRIMARY.has(x.node.k)) t = '(' + t + ')';
          parts.push(t);
        }
        const text = parts.join(' + ');
        this.b.work(text.length + (n.e - n.s));
        if (text.replace(/\s+/g, '') === src.slice(n.s, n.e).replace(/\s+/g, '')) return null;
        this.notePieces(v, n, src);
        return '(' + text + ')';
      }
      return null;
    }

    // As vbs-obfuscation.js: an expression of literals and functions only
    // is new against its literals as written (escapes and all), one that
    // reads variables against the whole source.
    // (`piece`: a known piece of a string known in part, not a whole
    // string; the string's known start when it starts it, else true.)
    note(v, n, src, piece) {
      if (this.resolved.length >= RESOLVED_MAX) return;
      const lits = [];
      let pure = true, seen = 0;
      const walk = (x) => {
        if (!x || !pure || ++seen > 4096) { pure = false; return; }
        if (x.k === 'lit') { if (typeof x.v === 'string' && !x.name) lits.push(src.slice(x.s, x.e)); return; }
        if (x.k === 'tpl') for (const p of x.parts) lits.push(p);
        if (x.k === 'id' && !/^(?:String|unescape|atob|decodeURIComponent|decodeURI|parseInt|Math|undefined)$/.test(x.name)) { pure = false; return; }
        for (const c of childrenOf(x)) walk(c);
      };
      walk(n);
      this.b.work(seen * 8);
      this.remember(!piece ? (pure ? { v, lits } : v) : { v, lits: pure ? lits : null, piece: true, line: typeof piece === 'string' ? piece : null });
    }

    // The known pieces of a string known in part (`v`, the value of `n`),
    // each read for what it reveals (`note`). A piece is not a command
    // line: what is not known may be anything, a closing quote too. The
    // piece that starts the string is the start of one: its `line` is the
    // string up to the first unknown, nothing after it (text after an
    // unknown is not a command line), and an unknown always follows it.
    // The next evaluator reads it as a command line that runs on into
    // what is not known (script-eval.js, `_scriptEvalLaunches`): no
    // placeholder is written into it, so nothing computes on one.
    notePieces(v, n, src) {
      let line = null;
      if (typeof v.p[0] === 'string' && v.p[0].length >= 3) {
        line = '';
        for (const x of v.p) {
          if (typeof x !== 'string') break;
          line += x;
          if (line.length > LINE_MAX) { line = null; break; }
        }
        if (line !== null) this.b.work(line.length);
      }
      for (let i = 0; i < v.p.length; i++) {
        const x = v.p[i];
        if (typeof x === 'string' && x.length >= 3) this.note(x, n, src, i === 0 && line !== null ? line : true);
      }
      // (The layer being written keeps them too: its text may not show
      // them, and its finding reads them, script-eval.js.)
      const k = this.layer;
      if (k) {
        if (!k.known) k.known = [];
        for (const x of v.p) {
          if (typeof x !== 'string' || x.length < 3 || k.known.length >= LAYER_KNOWN || (k.knownLen || 0) + x.length > LAYER_KNOWN_CHARS) continue;
          k.known.push(x);
          k.knownLen = (k.knownLen || 0) + x.length;
        }
      }
    }

    // Is `node` in the program whose text is being written? Its nodes are
    // listed once, when a string known in part is first written in it.
    owns(node) {
      const p = this.prog;
      if (!p) return false;
      if (!p.nodes) {
        const set = new Set();
        const stack = [p];
        while (stack.length) {
          const x = stack.pop();
          if (!x || typeof x !== 'object' || set.has(x)) continue;
          set.add(x);
          if (!(set.size & 1023)) this.b.work(4096);
          for (const c of childrenOf(x)) stack.push(c);
        }
        p.nodes = set;
      }
      return p.nodes.has(node);
    }

    text(n, src) {
      if (!n || typeof n.s !== 'number') return '';
      if (n.k === 'prog' && n !== this.prog) {
        const was = this.prog;
        this.prog = n;
        try { return this.text(n, src); } finally { this.prog = was; }
      }
      if (++this.depth > 400) { this.depth--; return src.slice(n.s, n.e); }
      try {
        this.b.tick(1);
        const r = this.replacement(n, src);
        if (r !== null) return r;
        if (n.k === 'member') return this.memberText(n, src);
        if (n.k === 'assign' && n.target.k === 'member') {
          return this.memberText(n.target, src) + src.slice(n.target.e, n.x.s) + this.text(n.x, src);
        }
        // `eval(…);` as a statement: the code it runs, in its place.
        if (n.k === 'expr' && n.x.k === 'call' && n.x.layers && n.x.layers.length === 1 && /^(?:eval|setTimeout|setInterval|execScript)$/.test(n.x.layers[0].kind)) {
          const t = this.inline(n.x.layers[0]);
          if (t !== null) return t;
        }
        return this.splice(n, src, childrenOf(n));
      } finally { this.depth--; }
    }

    // `obj['href']`, `obj[_0x1a(0x3)]` with a known name read as `obj.href`.
    memberText(n, src) {
      const p = n.prop;
      if (n.computed && p.vn !== undefined && !p.variant && !p.inLoop
          && typeof p.val === 'string' && /^[A-Za-z_$][\w$]*$/.test(p.val) && p.val.length <= 64) {
        if (p.k !== 'lit' && !(p.k === 'paren' && p.x.k === 'lit')) {
          this.note(p.val, p, src);
          // A name looked up in a string table: `obj[_0x1a(0x3)]`.
          if (p.k === 'call' && p.callee.k === 'id' && p.args.length && p.args.every(a => a.k === 'lit' || (a.k === 'un' && a.x.k === 'lit'))) this.keys++;
        }
        return this.text(n.obj, src) + '.' + p.val;
      }
      return this.splice(n, src, childrenOf(n));
    }

    splice(n, src, kids) {
      const sorted = kids.filter(k => k && typeof k.s === 'number' && k.e > k.s).sort((a, b) => a.s - b.s);
      let out = '';
      let cur = n.s;
      for (const k of sorted) {
        if (k.s < cur || k.e > n.e) continue;
        out += src.slice(cur, k.s) + this.text(k, src);
        cur = k.e;
      }
      return out + src.slice(cur, n.e);
    }

    inline(layer) {
      if (!layer.prog) return null;
      const t = this.layerText(layer);
      if (this.room.out + t.length > REWRITE_OUT) return null;
      this.room.out += t.length;
      this.b.work(t.length);
      this.remember(layer.code);
      return '/* ' + layer.kind + ' runs this code (decoded by Loupe): */\n' + t.trimEnd() + '\n/* end of ' + layer.kind + ' */';
    }

    // A layer's code, rewritten while the run's rewrites have room (else
    // as it was run).
    layerText(layer) {
      if (layer.text !== null) return layer.text;
      layer.text = layer.code;
      if (layer.kind === 'document.write' || this.room.out + layer.code.length > REWRITE_OUT) return layer.text;
      const was = this.layer;
      this.layer = layer;
      let t;
      try { t = this.text(layer.prog, layer.prog.src); } finally { this.layer = was; }
      this.room.out += t.length;
      layer.text = t;
      return t;
    }
  }

  // ── Running a script ────────────────────────────────────────────────────

  // Layers a run reports, at most (depth first; the rest are left out).
  const MAX_LAYER_RECORDS = 64;

  // Run `sources` (one program each, read already when `parsed` holds
  // it) as one script: two evaluations, one after the other.
  //
  // The first (`run0`, `Vm`) gives the text, the layers, the resolved
  // strings, the stop and the counts. It holds none of the host model:
  // with `opts.model === false` its result is the run's, as it is.
  //
  // The second (`run1`, `ModelVm`) follows the same script with the
  // host's objects answering as their documentation has them (Windows
  // Script Host's, a page's `onload`). It gives what the script reaches
  // outside itself and what it would need (`effects`, `needs`,
  // `worldMore`), and a layer it ran that the first did not (a script
  // that reads its own text, an answer read back and decoded), added
  // after the first's (`added`: how many of the run's layers and
  // resolved strings are its own). It never takes anything from the
  // first's result:
  // it runs after the first is written back, on programs read again, on
  // a budget of its own drawn from the file's allowance for second
  // evaluations (script-eval.js, `startModel`: its own steps and time,
  // the memory the file's cap has left; `opts.quarter`: a quarter of
  // the allowance, for a script run on a quarter of the file's budget).
  // Nothing it spends is the file's: after it `budget` is as the first
  // evaluation left it, its deadline moved by the time the second took,
  // so what the file evaluates next has what it would have had.
  // `model` says how it went: `ran`, `skipped` (the first met nothing the
  // model has, `watch`), `stopped` (why it did not run or where it
  // ended), its own `counts`, and the memory it held at its end (`mem`).
  // `opts.model`: false, the first evaluation alone; true, the second
  // whatever the first met; 'only', the second alone, with every layer
  // it ran (what the model itself knows, for the tests that hold it).
  //
  // `opts.self`: the file's own bytes, what the script reads when it
  // reads itself (`WScript.ScriptFullName`), when it is the file.
  // `opts.page`: a page, which calls its `onload` handler.
  // (`parsed` is emptied: the first evaluation's programs are not kept
  // while the second runs.)
  function run(sources, budget, parsed, opts) {
    const o = opts || {};
    const savedBudget = RUN_BUDGET, savedModel = MODEL;
    RUN_BUDGET = budget;
    // (The switch is off for the first evaluation, wherever this is
    // called from.)
    MODEL = false;
    try {
      if (o.model === false) return run0(sources, budget, parsed, null);
      if (o.model === 'only') {
        MODEL = true;
        try {
          return run1(sources, budget, o, new Set(), sources.map(() => MAX_LAYER_RECORDS)).map((s, i) => ({
            text: sources[i], layers: s.added, resolved: [], stopped: s.stopped, computedKeys: 0, counts: s.counts, effects: s.effects, needs: s.needs, worldMore: s.worldMore,
            model: i === 0 ? { ran: true, skipped: false, stopped: s.stopped, counts: s.counts, mem: budget.mem } : null,
          }));
        } finally { MODEL = false; }
      }
      let met = null;
      const first = run0(sources, budget, parsed, (vm) => { met = watch(vm); });
      const model = { ran: false, skipped: false, stopped: null, counts: null, mem: 0, light: false };
      const more = (met && (met.strong || (o.page && pageHandler(met.vm)))) || evalRead(sources, first);
      const needed = o.model === true || !!more || !!(met && met.model);
      // (Run only for a member of `WScript` that prints, waits or ends
      // the script, `watch`: an early end of it is not worth a note on
      // its own, as a loop cut short is not, `_findJScriptObfuscationCandidates`.)
      model.light = needed && o.model !== true && !more;
      if (met) met.vm = null;
      if (parsed) parsed.length = 0;
      let second = null;
      const mb = needed ? budget.startModel(!!o.quarter) : null;
      if (!needed) model.skipped = true;
      else if (!mb) model.stopped = 'not run: the allowance of the file\'s second evaluations is spent';
      else {
        const have = new Set();
        const left = first.map((r) => {
          let n = 0;
          const cw = (list) => { for (const l of list) { n++; have.add(l.code); cw(l.layers); } };
          cw(r.layers);
          return MAX_LAYER_RECORDS - n;
        });
        RUN_BUDGET = mb;
        MODEL = true;
        try {
          second = run1(sources, mb, o, have, left);
          model.ran = true;
          model.mem = mb.mem;
        } catch (e) {
          if (e && e.name === 'AbortError') throw e;
          // (Out of budget while reading the programs again, or a fault
          // of the model's: the first evaluation's result stands.)
          model.stopped = e instanceof BudgetError ? 'not run: ' + e.reason : isStackError(e) ? 'not run: the script nests too deep' : 'failed: ' + String((e && e.message) || e).slice(0, 160);
        } finally {
          MODEL = false;
          RUN_BUDGET = budget;
          budget.endModel(mb);
        }
      }
      return first.map((r, i) => {
        const s = second && second[i];
        const out = Object.assign({}, r, { effects: s ? s.effects : [], needs: s ? s.needs : [], worldMore: s ? s.worldMore : { effects: 0, needs: 0, files: 0 }, model: i === 0 ? model : null });
        if (!s) return out;
        if (i === 0) { model.stopped = s.stopped || null; model.counts = s.counts; }
        if (s.added.length) {
          out.layers = r.layers.concat(s.added);
          const codes = [];
          const cw = (list) => { for (const l of list) { codes.push(l.code); cw(l.layers); } };
          cw(s.added);
          out.resolved = r.resolved.concat(codes);
          // (How many of each are the second's: the last ones.)
          out.added = { layers: s.added.length, resolved: codes.length };
        }
        return out;
      });
    } finally { RUN_BUDGET = savedBudget; MODEL = savedModel; }
  }

  // Does the first evaluation meet anything the second has more of? It
  // is watched, not changed: an object of a host made by the script (`new
  // ActiveXObject`, `GetObject`, `WScript.CreateObject`); any member of
  // the `WScript` object read or called, whatever its name and however
  // the object was reached (`WScript.createobject`, which the host takes
  // in any case and the first evaluation does not; `var w = WScript;
  // w[k]`); `eval` read from the global object (`this['eval']`). Where it
  // met none, and no text it ran reads `eval` as a value (`evalRead`),
  // the second evaluation does not run: a script that met nothing of a
  // host has nothing it could say, and costs the first's time only.
  // (`strong`: it met more than the members of `WScript` that print,
  // wait or end the script, WSH_PLAIN: a script that counts and prints
  // gets its second evaluation too, and is not one whose second
  // evaluation ending early is worth saying.)
  const WSH_PLAIN = new Set(['echo', 'sleep', 'quit', 'stdout', 'stderr']);
  function watch(vm) {
    const met = { model: false, strong: false, vm };
    const newHost = vm.newHost, hostGet = vm.hostGet;
    // (Once more than those is met there is nothing more to watch for:
    // the methods are the class's again. They are written back, never
    // deleted: a property deleted from the evaluation's object makes
    // every read of it slower for the rest of the run, and a first
    // evaluation slower than it is without the watcher stops at its
    // deadline where it would have ended.)
    const strong = () => { met.model = true; met.strong = true; vm.newHost = newHost; vm.hostGet = hostGet; };
    // (The member of `WScript` last seen to be a plain one: a loop that
    // prints is not asked again each time round.)
    let plain = null;
    vm.newHost = function (name) { strong(); return newHost.call(this, name); };
    vm.hostGet = function (o, key, node) {
      if (o.name === 'wscript') {
        if (key !== plain) {
          if (typeof key === 'string' && WSH_PLAIN.has(key.toLowerCase())) { met.model = true; plain = key; } else strong();
        }
      } else if (key === 'eval' && (o.name === 'window' || o.name === 'global')) strong();
      return hostGet.call(this, o, key, node);
    };
    return met;
  }
  // `eval` where it is not called: read as a value (`(0, eval)(t)`, `var
  // e = eval`), which only the second evaluation runs as code. In the
  // sources, or in a layer the first evaluation ran.
  const EVAL_READ = /\beval\b(?!\s{0,64}\()/;
  function evalRead(sources, results) {
    for (const s of sources) if (EVAL_READ.test(s)) return true;
    let found = false;
    const walk = (list) => { for (const l of list) { if (found) return; if (EVAL_READ.test(l.code)) found = true; else walk(l.layers); } };
    for (const r of results) walk(r.layers);
    return found;
  }
  // (A page's `onload` handler, which the model calls.)
  function pageHandler(vm) {
    const w = vm.globalObj;
    const h = w && w.p.has('onload') ? w.p.get('onload') : vm.global.vars.get('onload');
    return isT(h, 'fn') || isT(h, 'native');
  }

  // The first evaluation: `Vm`, which holds none of the host model. Its
  // result is the run's text, layers, resolved strings, stop and counts.
  // (`seen`: handed the evaluation before it runs, `watch`.)
  function run0(sources, budget, parsed, seen) {
    const vm = new Vm(budget);
    if (seen) seen(vm);
    const progs = [];
    let stopped = null;
    const savedVm = RUN_VM;
    RUN_VM = vm;
    try {
      sources.forEach((src, i) => {
        const prog = (parsed && parsed[i]) || parseProgram(src, budget);
        prog.src = src;
        progs.push(prog);
      });
      for (const prog of progs) {
        vm.currentProg = prog;
        vm.depth = 0;
        try { vm.runProgram(prog, vm.global); } catch (e) { vm.depth = 0; if (e instanceof Thrown || e === FAIL) continue; throw e; }
      }
      // One function never called, its arguments unknown. What it cannot
      // follow (`model`) ends that function's visit only.
      const visit = (f, node) => {
        try { vm.call(f, undefined, f.params.map(p => unk({ k: 'id', name: p, s: 0, e: 0 })), node); } catch (e) {
          vm.depth = 0;
          if (e instanceof BudgetError && budget.kind === 'model') { budget.spent = null; budget.kind = null; return; }
          if (e instanceof BudgetError || isStackError(e)) throw e;
        }
      };
      budget.capped(ScriptEval.VISIT_STEPS, () => {
        // Functions the script defined and never called: once, arguments
        // unknown, so constant strings inside them still resolve.
        for (const prog of progs) {
          vm.currentProg = prog;
          const fns = [];
          const walk = (list) => { for (const st of list || []) { if (st && st.k === 'fdecl') fns.push(st); } };
          walk(prog.body);
          for (const st of fns) {
            const f = vm.global.vars.get(st.name);
            if (!isT(f, 'fn') || f.calls > 0) continue;
            visit(f, st);
          }
        }
        // Callbacks handed to something unknown (`fetch(…).then(function…)`)
        // never ran: once each, arguments unknown.
        for (let i = 0; i < vm.made.length; i++) {
          const f = vm.made[i];
          if (f.calls > 0 || f.node.k !== 'fn') continue;
          visit(f, f.node);
        }
      });
    } catch (e) {
      if (e instanceof BudgetError) stopped = e.reason;
      else if (isStackError(e)) stopped = 'the script nests too deep';
      else if (!(e instanceof Thrown || e === FAIL)) throw e;
    } finally { RUN_VM = savedVm; }
    // A stop for what this run could not follow (`model`) is this run's:
    // the file's other scripts and evaluators go on.
    if (budget.kind === 'model') { budget.spent = null; budget.kind = null; }
    stopped = stopped || vm.stopped;
    const rb = budget.startRewrite();
    // What the rewrites of this run write and remember, together.
    const room = { out: 0, noted: 0 };
    try {
      return progs.map(prog => {
        const rw = new Rewriter(rb, room);
        let text;
        try { text = rw.text(prog, prog.src); } catch (e) { if (e instanceof BudgetError || isStackError(e)) text = prog.src; else throw e; }
        const layers = [];
        let records = 0;
        const conv = (l) => {
          let t;
          try { t = l.text !== null ? l.text : (l.prog ? rw.layerText(l) : l.code); } catch (e) { if (e instanceof BudgetError || isStackError(e)) t = l.code; else throw e; }
          return { kind: l.kind, code: l.code, built: l.built, text: t, known: l.known || null, layers: [] };
        };
        const walk = (list, into, depth) => {
          for (const l of list) {
            if (records >= MAX_LAYER_RECORDS || depth > 16) return;
            records++;
            const c = conv(l);
            into.push(c);
            walk(l.layers, c.layers, depth + 1);
          }
        };
        walk(vm.rootLayers.filter(l => l.prog0 === prog), layers, 0);
        const codes = [];
        const cw = (list) => { for (const l of list) { codes.push(l.code); cw(l.layers); } };
        cw(layers);
        // Property names the script computes (`window[_0x1a(0x3)]`): a string
        // table, read through code. Enough of them is obfuscation in itself.
        return { text, layers, resolved: rw.resolved.concat(codes), stopped, computedKeys: rw.keys, counts: vm.counts(prog) };
      });
    } finally { budget.endRewrite(rb); }
  }

  // The second evaluation: `ModelVm`, the host model, on programs read
  // again (what an evaluation notes on a program it runs is its own: the
  // first's rewrite is done, and nothing here reaches it). It gives what
  // the script reaches outside itself and would need (`World`), and the
  // layers it ran that the first did not (`have`: the codes of the
  // first's; `left`: how many more each program may report).
  function run1(sources, budget, opts, have, left) {
    const progs = [];
    // (A program that cannot be read again ends this evaluation: `run`.)
    for (const src of sources) { const prog = parseProgram(src, budget); prog.src = src; progs.push(prog); }
    const vm = new ModelVm(budget);
    if (opts.self instanceof Uint8Array && opts.self.length <= budget.maxString) vm.selfBytes = opts.self;
    let stopped = null;
    const savedVm = RUN_VM;
    RUN_VM = vm;
    try {
      for (const prog of progs) {
        vm.currentProg = prog;
        vm.depth = 0;
        try { vm.runProgram(prog, vm.global); } catch (e) { vm.depth = 0; if (e instanceof Thrown || e === FAIL) continue; throw e; }
      }
      // A page's `onload` handler, once its scripts have run, as the page
      // calls it (an HTA's `window.onload = main`); then the handlers of
      // requests sent asynchronously. Windows Script Host calls neither:
      // the script ends with its last statement.
      // (Each as a function nothing called is visited: its arguments not
      // known, within the steps of a visit, what it cannot follow ending
      // it alone; what it writes is not kept, `hostCalls`.)
      if (opts.page) {
        const w = vm.globalObj;
        const h = w && w.p.has('onload') ? w.p.get('onload') : vm.global.vars.get('onload');
        const hs = [];
        if (isT(h, 'fn') || isT(h, 'native')) hs.push([h, null]);
        for (const o of vm.pending) { const f = o.p.get('onreadystatechange'); if (!vm.isWinHttp(o) && (isT(f, 'fn') || isT(f, 'native'))) hs.push([f, o]); }
        vm.pending = [];
        budget.capped(ScriptEval.VISIT_STEPS, () => {
          for (const [f, o] of hs) {
            if (o) { const n = vm.hg(o, H_NEED); if (n && n !== GONE && n.ready !== 'yes') vm.hs(o, H_NEED, Object.assign({}, n, { ready: 'yes' })); }
            vm.currentProg = progs[0];
            vm.depth = 0;
            const args = isT(f, 'fn') ? f.params.map(p => unk({ k: 'id', name: p, s: 0, e: 0 })) : [];
            try { vm.hostCalls(f, vm.engineNode, args); } catch (e) {
              vm.depth = 0;
              vm.failO = null;
              if (e instanceof BudgetError && budget.kind === 'model') { budget.spent = null; budget.kind = null; continue; }
              if (!(e instanceof Thrown || e === FAIL)) throw e;
            }
          }
        });
      }
      // One function never called, its arguments unknown. What it cannot
      // follow (`model`) ends that function's visit only.
      const visit = (f, node) => {
        try { vm.call(f, undefined, f.params.map(p => unk({ k: 'id', name: p, s: 0, e: 0 })), node); } catch (e) {
          vm.depth = 0;
          vm.failO = null;
          if (e instanceof BudgetError && budget.kind === 'model') { budget.spent = null; budget.kind = null; return; }
          if (e instanceof BudgetError || isStackError(e)) throw e;
        }
      };
      vm.visiting = true;
      budget.capped(ScriptEval.VISIT_STEPS, () => {
        // Functions the script defined and never called: once, arguments
        // unknown, so constant strings inside them still resolve.
        for (const prog of progs) {
          vm.currentProg = prog;
          const fns = [];
          const walk = (list) => { for (const st of list || []) { if (st && st.k === 'fdecl') fns.push(st); } };
          walk(prog.body);
          for (const st of fns) {
            const f = vm.global.vars.get(st.name);
            if (!isT(f, 'fn') || f.calls > 0) continue;
            visit(f, st);
          }
        }
        // Callbacks handed to something unknown (`fetch(…).then(function…)`)
        // never ran: once each, arguments unknown.
        for (let i = 0; i < vm.made.length; i++) {
          const f = vm.made[i];
          if (f.calls > 0 || f.node.k !== 'fn') continue;
          visit(f, f.node);
        }
      });
    } catch (e) {
      if (e instanceof BudgetError) stopped = e.reason;
      else if (isStackError(e)) stopped = 'the script nests too deep';
      else if (!(e instanceof Thrown || e === FAIL)) throw e;
    } finally { RUN_VM = savedVm; vm.visiting = false; }
    // A stop for what this run could not follow (`model`) is this run's:
    // the file's other scripts and evaluators go on.
    if (budget.kind === 'model') { budget.spent = null; budget.kind = null; }
    stopped = stopped || vm.stopped;
    // The layers the first evaluation did not run, with what each runs in
    // turn; under one it did run, the same.
    const fresh = progs.map(() => []);
    const pick = (list, into, depth) => {
      for (const l of list) {
        if (depth > 16) return;
        if (have.has(l.code)) pick(l.layers, into, depth + 1); else { have.add(l.code); into.push(l); }
      }
    };
    progs.forEach((prog, pi) => pick(vm.rootLayers.filter(l => l.prog0 === prog), fresh[pi], 0));
    // What the run reached outside the script and what it would need
    // (script-eval.js, `World`): the run's, on its first program.
    const world = vm.world.result();
    const none = { effects: [], needs: [], more: { effects: 0, needs: 0, files: 0 } };
    const result = (prog, pi, added) => { const w = pi === 0 ? world : none; return { added, stopped, counts: vm.counts(prog), effects: w.effects, needs: w.needs, worldMore: w.more }; };
    // (No layer of its own: nothing to write back. One is written back
    // on what this evaluation left of its own budget, `startModel`.)
    if (!fresh.some(l => l.length)) return progs.map((prog, pi) => result(prog, pi, []));
    const rb = budget.startRewrite();
    // What the rewrites of this run write and remember, together.
    const room = { out: 0, noted: 0 };
    try {
      return progs.map((prog, pi) => {
        const rw = new Rewriter(rb, room);
        const added = [];
        let records = 0;
        const conv = (l) => {
          let t;
          try { t = l.text !== null ? l.text : (l.prog ? rw.layerText(l) : l.code); } catch (e) { if (e instanceof BudgetError || isStackError(e)) t = l.code; else throw e; }
          return { kind: l.kind, code: l.code, built: l.built, text: t, known: l.known || null, layers: [] };
        };
        const walk = (list, into, depth) => {
          for (const l of list) {
            if (records >= (left[pi] || 0) || depth > 16) return;
            records++;
            const c = conv(l);
            into.push(c);
            walk(l.layers, c.layers, depth + 1);
          }
        };
        walk(fresh[pi], added, 0);
        return result(prog, pi, added);
      });
    } finally { budget.endRewrite(rb); }
  }

  // ── Telling JavaScript from other text ──────────────────────────────────

  const JS_SIGNS = /\b(?:var|let|const)\s+[\w$]+\s*=|\((?<=\bfunction\b[\s\w$]*\()|;\s*$|\bnew\s+ActiveXObject\b|String\.fromCharCode|\.(?:split|join|reverse|replace|charCodeAt|substr|substring|slice)\s*\(|\beval\s*\(|\bWScript\.|\bdocument\.write\b|=>|\b(?:unescape|atob|require)\s*\(|['"]\s*\+\s*['"]|\b(?:window|document|navigator|location)\.[A-Za-z]|\\x[0-9a-fA-F]{2}\\x|\\u[0-9a-fA-F]{4}\\u/gm; /* safeRegex: builtin */
  const VBS_SIGNS = /^[ \t]*(?:dim|set\s+\w+\s*=|sub|end\s+(?:sub|function|if)|option\s+explicit|on\s+error|execute(?:global)?\s)\b|"\s*&\s*"|\bchrw?\$?\s*\(/gim; /* safeRegex: builtin */
  // (PowerShell's own shapes count against JavaScript: `$a='ht'+'tp'`
  // and `&('i'+'ex')` concatenate strings as JavaScript does, and an
  // obfuscated PowerShell script decoded from Base64 has no format tag.)
  const OTHER_SIGNS = /^[^\S\r\n\u2028\u2029]*(?:import\s+\w+|from\s+\w[\w.]*\s+import|def\s+\w+\s*\(|<\?php|#!\/)|\$\{?\w+\}?\s*=|\[Convert\]|-join\b|\bIEX\b|\$(?:env|script|global):\w|[&.]\s*\(\s*['"(]|\b(?:New-Object|Invoke-\w+|ForEach-Object|Where-Object|Set-Variable|Get-Variable|Start-Process)\b|\[(?:char|string|int|byte|scriptblock|text\.encoding)(?:\[\])?\]|-(?:split|replace|bxor|f)\s*['"(\[$]/gim; /* safeRegex: builtin */

  function count(re, s, cap) {
    re.lastIndex = 0;
    let n = 0;
    while (re.exec(s) && ++n < cap);
    return n;
  }

  // Does a program read as JavaScript? The share of its tokens in the
  // statements the parser kept, or dropped as JavaScript it does not read
  // yet (`Parser.jsOnly`): any for a file tagged JavaScript, nine in
  // ten for text the sniff left untagged, nineteen in twenty for text it
  // called another language (PowerShell's `$a = 'x' + 'y'` reads as
  // JavaScript too; a WSH dropper tagged bash or VBScript by its first
  // lines reads whole). A program of data alone (JSON, a table) has
  // nothing to evaluate.
  //
  // Reading whole is not enough for text not tagged JavaScript: Python's
  // `d = 'ev' * 2` and PowerShell's `$a = 'x' + 'y'` read as JavaScript
  // and mean something else in it. Such text runs only when it also
  // holds what only JavaScript writes (`jsOnly`). Text that shows what
  // only another language writes (`otherSigns`: C# or Java written with
  // `var`, TypeScript, Go, C) does not run, whatever its tag: the sniff
  // calls much C-family code JavaScript.
  const SCRIPT_TAGS = new Set(['ps1', 'bash', 'bat', 'vbs', 'vba', 'py', 'perl', 'php', 'ruby', 'lua', 'scpt']);
  function readsAsJs(prog, tag) {
    if (!prog || !prog.tokens) return false;
    const isData = (x) => !!x && (x.k === 'lit' || x.k === 'tpl' && !x.exprs.length
      || (x.k === 'un' && isData(x.x)) || x.k === 'array' || x.k === 'object' || (x.k === 'paren' && isData(x.x))
      || (x.k === 'seq' && x.items.every(isData)));
    if (!prog.body.some(st => !(st.k === 'expr' && isData(st.x)) && !(st.k === 'block' && !st.body.length))) return false;
    if (prog.other) return false;
    if (tag === 'js') return true;
    return keptShare(prog) >= (SCRIPT_TAGS.has(tag) ? 0.95 : 0.9) && jsOnly(prog);
  }

  // The share of a program's tokens in statements the parser kept (or
  // dropped as JavaScript it does not read yet).
  function keptShare(prog) {
    return prog && prog.tokens ? 1 - (prog.drops.toks - prog.drops.jsToks) / prog.tokens : 0;
  }

  // Does a program hold something only JavaScript writes: a `var`,
  // `let` or `const` declaration, a function (`function`, `=>`), `new`,
  // `this`, `typeof` / `instanceof` / `void` / `delete`, `===` / `!==`,
  // a regular expression literal, `do … while`, a `for (…; …; …)`, or a
  // name of the JavaScript hosts (WScript, ActiveXObject, document,
  // window)? Python, Ruby and PowerShell assignments and calls are not.
  // Read up to 50 000 nodes, once per program.
  const JS_HOSTS = new Set(['WScript', 'ActiveXObject', 'document', 'window', 'GetObject']);
  function jsOnly(prog) {
    if (prog.jsOnly !== undefined) return prog.jsOnly;
    let n = 0, found = false;
    const stack = prog.body.slice();
    while (stack.length && !found && ++n < 50000) {
      const x = stack.pop();
      if (!x || typeof x !== 'object') continue;
      switch (x.k) {
        case 'var': case 'fdecl': case 'fn': case 'new': case 'this': case 'relit': case 'dowhile': found = true; break;
        case 'for': if (x.test || x.update || (x.init && x.init.k === 'var')) found = true; break;
        case 'un': if (x.op === 'typeof' || x.op === 'void' || x.op === 'delete') found = true; break;
        case 'bin': if (x.op === '===' || x.op === '!==' || x.op === 'instanceof') found = true; break;
        case 'id': if (JS_HOSTS.has(x.name)) found = true; break;
        default: break;
      }
      if (!found) for (const c of childrenOf(x)) stack.push(c);
    }
    prog.jsOnly = found;
    return found;
  }

  function looksJs(text) {
    const head = text.length > 65536 ? text.slice(0, 65536) : text;
    const j = count(JS_SIGNS, head, 50);
    if (j < 2) return false;
    return j > count(VBS_SIGNS, head, 50) && j > count(OTHER_SIGNS, head, 50);
  }

  // Tokens of string building and running: text without any of them runs
  // on a quarter of the budget (`_findJScriptObfuscationCandidates`).
  const HINTS = /fromCharCode|\.reverse\s*\(|\.replace\s*\(|\.split\s*\(|\beval\b|\bFunction\s*\(|unescape|atob|decodeURI|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|ActiveXObject|WScript|setTimeout\s*\(\s*['"\w]|document\.write|charCodeAt|['"]\s*\+\s*['"]|\[\s*['"][^'"]*['"]\s*(?:,\s*['"][^'"]*['"]\s*){4,}\]/;

  return { run, lex, parseProgram, looksJs, readsAsJs, keptShare, jsOnly, jsLiteral, regexShape, regexCost, HINTS };
})();

Object.assign(EncodedContentDetector.prototype, {

  /**
   * JScript / JavaScript deobfuscation. One candidate per script (the
   * file, or each script block of an HTA / HTML / WSF page), resolved by
   * `JsEval`; `_processScriptEvalCandidate` (script-eval.js) decides
   * whether it is worth a finding.
   *
   * Whether text is JavaScript is the parser's answer, not the file's
   * tag or a list of tokens: text that is not a page is read, and runs
   * when it reads as JavaScript (`JsEval.readsAsJs`). Its size is its
   * code (`ScriptEval.codeSize`): a script with more than
   * SCRIPT_EVAL_MAX_SOURCE of code, or more than SCRIPT_EVAL_MAX_TEXT of
   * text, is skipped; one with more than LARGE runs on a quarter of the
   * budget when it has a dropper's shapes, and is skipped otherwise. A
   * skip or a stop that no finding shows is noted when the script has
   * those shapes (`_scriptEvalNote`).
   *
   * `context.keepAll` keeps every candidate, changed or not (the counts
   * script, scripts/misc/script_eval_counts.js).
   */
  _findJScriptObfuscationCandidates(text, context) {
    if (!text || text.length < 16) return [];
    if (this._scriptEvalNested) return [];
    const budget = this._scriptEvalBudget();
    const fmt = (context && context.formatTag) || '';
    const keepAll = !!(context && context.keepAll);
    let regions;
    let page = false;
    if (/<script\b/i.test(text) && (fmt === 'hta' || fmt === 'html' || fmt === 'wsf' || fmt === 'svg' || fmt === 'xml' || /^\s*</.test(text))) {
      page = true;
      regions = [];
      const re = /<script\b([^>]{0,512})>/gi;
      const lower = text.toLowerCase();
      let m;
      while ((m = re.exec(text)) !== null && regions.length < 64) {
        const attrs = m[1] || '';
        const start = m.index + m[0].length;
        const end = lower.indexOf('</script', start);
        const stop = end < 0 ? text.length : end;
        re.lastIndex = stop;
        if (/\bvbs(?:cript)?\b|\.encode\b|\bsrc\s*=/i.test(attrs)) continue;
        if (/\btype\s*=\s*["']?(?!text\/javascript|application\/javascript|module|text\/jscript|["'])/i.test(attrs)) continue;
        let s = start, e = stop;
        const lead = /^\s*(?:<!\[CDATA\[|<!-{2})/.exec(text.slice(s, e));
        if (lead) s += lead[0].length;
        const tail = /(?:\]\]>|-{2}!?>)\s*$/.exec(text.slice(s, e));
        if (tail) e -= tail[0].length;
        if (e - s >= 8) regions.push({ s, e });
      }
      if (!regions.length) return [];
    } else regions = [{ s: 0, e: text.length }];
    const srcs = regions.map(r => (page ? text.slice(r.s, r.e) : text));
    // Its size: code, not characters.
    if (text.length > budget.maxText) {
      if (ScriptEval.hides(text, 'js')) this._scriptEvalNote('js', 'skipped this script', Math.round(text.length / 1048576) + ' MiB of text, past the ' + Math.round(budget.maxText / 1048576) + ' MiB the evaluation reads');
      return [];
    }
    const size = { code: 0, literal: 0, longest: 0 };
    for (const src of srcs) {
      const z = ScriptEval.codeSize(src, 'js');
      size.code += z.code; size.literal += z.literal; size.longest = Math.max(size.longest, z.longest);
    }
    const hides = ScriptEval.hides(text, 'js');
    if (size.code > budget.maxSource) {
      if (hides) this._scriptEvalNote('js', 'skipped this script', Math.round(size.code / 1024) + ' KiB of code, past the ' + Math.round(budget.maxSource / 1024) + ' KiB the evaluation reads');
      return [];
    }
    // A large program runs only when it shows the shapes droppers and
    // packers have, and then on a quarter of the budget: a library or a
    // bundle is code to run for seconds and hides nothing. A program
    // without any of the tokens string building takes (`JsEval.HINTS`) runs
    // on a quarter too: plain code, which seldom hides anything, still gets
    // read (a beacon that glues its host and port, a decoder by
    // permutation). The quarter is this script's: what it leaves is the
    // file's again (`budget.quarter`).
    let quarter = false;
    if (size.code > ScriptEval.LARGE) {
      if (!ScriptEval.SHAPES.js.test(text)) {
        if (hides) this._scriptEvalNote('js', 'skipped this script', Math.round(size.code / 1024) + ' KiB of code, a library\'s size, without eval, Function or obfuscator names');
        return [];
      }
      quarter = true;
    } else if (!JsEval.HINTS.test(text)) quarter = true;
    // Text that the earlier gate let in runs whatever the parser says of
    // it (a short dropper under a line of prose or a batch header): its
    // tokens of string building, and either the JavaScript tag or more
    // of JavaScript's signs than of another language's (`looksJs`); in
    // text tagged another script language, the name of WSH's hosts.
    const SCRIPT_TAGS = EncodedContentDetector.SCRIPT_TAGS;
    const known = !page && text.length <= budget.maxSource && JsEval.HINTS.test(text)
      && (!(SCRIPT_TAGS.has(fmt) && fmt !== 'js') || this._aggressive || this._bruteforce || /\b(?:wscript|cscript)(?:\.exe)?\b|\bjavascript:/i.test(text))
      && (fmt === 'js' || JsEval.looksJs(text));
    const fb = this._finderBudget;
    // PowerShell reads as JavaScript as often as not (`$a = 'x' + 'y'`): in
    // text the sniff called PowerShell, JavaScript has to show more of its
    // own signs than PowerShell's (`JsEval.looksJs`).
    if ((fmt === 'ps1' || fmt === 'bat') && !page && !known && !JsEval.looksJs(text)) return [];
    const go = () => {
      // Read it. Text that is not a page runs when it reads as JavaScript.
      const progs = [];
      try {
        for (const src of srcs) progs.push(JsEval.parseProgram(src, budget));
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        if (e instanceof ScriptEval.BudgetError && hides) this._scriptEvalNote('js', 'could not read this script', e.reason);
        // Text too dense to read in the memory budget holds nothing once
        // the reading failed: the file's other evaluators still run. (The
        // reason stays on the budget, `unread`, for whoever measures.)
        if (e instanceof ScriptEval.BudgetError) budget.unread = e.reason;
        if (budget.kind === 'memory') { budget.spent = null; budget.kind = null; }
        return null;
      }
      // Text that shows another language's shapes (`otherSigns`) does not
      // run, whatever let it in: C# and Java written with `var` read as
      // JavaScript and mean something else in it.
      // TypeScript is named, not read (its types are not JavaScript).
      if (!page && progs[0].other) {
        // (Whenever it steps aside for TypeScript, whatever the script's
        // shapes or tag.)
        if (progs[0].typescript) this._scriptEvalNote('js', 'did not run on this script', 'it is TypeScript, not JavaScript');
        budget.release(progs[0].held);
        return null;
      }
      if (!page && !known && !JsEval.readsAsJs(progs[0], fmt)) {
        // A script with WSH's objects that does not read as JavaScript
        // (most of it does, and it does not read as VBScript or
        // PowerShell) is noted: it may be a dropper the parser could not
        // read.
        if (hides && (fmt === 'js' || !SCRIPT_TAGS.has(fmt)) && JsEval.keptShare(progs[0]) >= 0.7 && JsEval.jsOnly(progs[0])
            && !(typeof VbsEval !== 'undefined' && VbsEval.looksVbs(text)) && !(typeof PsEval !== 'undefined' && PsEval.looksPs(text))) {
          this._scriptEvalNote('js', 'did not run on this script', 'it does not read as JavaScript (' + Math.round(100 * JsEval.keptShare(progs[0])) + '% of its tokens read)');
        }
        budget.release(progs[0].held);
        return null;
      }
      // (The file's own bytes, for a script that reads itself: only
      // when this text is the file, read whole, not a page's block.)
      const self = !page && fb && fb.selfText === text && fb.selfBytes instanceof Uint8Array ? fb.selfBytes : null;
      // (A page calls its `onload` handler; Windows Script Host, a .wsf
      // too, never does.)
      return JsEval.run(srcs, budget, progs, { self, quarter, page: page && fmt !== 'wsf' && !/<(?:job|package)\b/i.test(text) });
    };
    let results;
    const away = budget.away;
    try {
      results = quarter ? budget.quarter(go) : go();
    } catch (e) {
      this._scriptEvalFault('js', e, hides);
      return [];
    } finally {
      // (The time the second evaluation took is its allowance's: not the
      // evaluators' budget's, `endModel`, and not the finders' clock's,
      // so the finders after this one start as they would have.)
      if (fb) fb.start += budget.away - away;
    }
    if (!results) return [];
    const out = [];
    results.forEach((r, i) => {
      const reg = regions[i];
      const raw = srcs[i];
      // The second evaluation (the host model's, `JsEval.run`) did not
      // run, or ended early, where the first went to its end: what the
      // script does was not followed to the end. Said as a stop is: when
      // the script has a dropper's shapes, or the evaluator failed.
      // (Not a script that met nothing of a host but what prints, waits
      // or ends it, `light`, and shows nothing that runs or fetches
      // (`sinks`): a script that counts and prints is quiet, as when
      // its loop is cut short.)
      const m = r.model;
      const told = hides && !(m && m.light && !ScriptEval.sinks(text, 'js'));
      if (m && m.stopped && !r.stopped && (told || /^failed: /.test(m.stopped))) this._scriptEvalNote('js', 'did not follow all this script does', m.stopped, true);
      // (A text left as written may still have known pieces of strings
      // known in part to read: `notePieces`.)
      // (Nor one with a dropper's shapes whose second evaluation did not
      // run or ended early: the report's Evaluation facts say so,
      // `_scriptEvalKeepBehaviour`.)
      // (`own`: a candidate kept for what the second evaluation gives
      // alone, which the first evaluation's result would not have kept:
      // nothing of it is handed to an evaluator or a decoder, and
      // reading it takes nothing from what the file evaluates next,
      // `_processScriptEvalCandidate`.)
      const mine = r.layers.length - (r.added ? r.added.layers : 0);
      const kept = !(r.text === raw && !mine && !r.stopped && !r.counts.loopsCut && !keepAll && !r.resolved.some(x => x && x.piece));
      if (!kept && !r.added && !r.effects.length && !r.needs.length && !(m && m.stopped && told)) return;
      out.push({
        own: !kept,
        type: 'script-eval', lang: 'js', technique: 'JScript deobfuscation',
        raw, offset: reg.s, length: reg.e - reg.s,
        deobfuscated: r.text, layers: r.layers, resolved: r.resolved, stopped: r.stopped,
        computedKeys: r.computedKeys, counts: r.counts, hides, sinks: ScriptEval.sinks(text, 'js'), pageSinks: ScriptEval.pageSinks(text),
        effects: r.effects, needs: r.needs, worldMore: r.worldMore, model: r.model, added: r.added || null,
      });
    });
    return out;
  },
});
