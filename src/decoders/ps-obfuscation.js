// ════════════════════════════════════════════════════════════════════════════
// ps-obfuscation.js — PowerShell deobfuscation: a bounded evaluator of the
// script's expressions.
//
// PowerShell droppers hide what they run with string building the
// language makes easy: the format operator (`"{1}{0}" -f 'EX','I'`),
// `-join` / `-split` / `-replace`, reversal by index (`$s[-1..-$n]`),
// `[char]` codes in every base (`[Convert]::ToInt16($_, 8)`), `-bxor`
// with a key, ticks and random case in names (`I`nv`oKe-ex`PreSsIoN`),
// the invocation operators (`&('i'+'ex')`, `.($ShellId[1]+…)`), Base64
// and compressed or encrypted stages (`DeflateStream`, `GZipStream`,
// `ConvertTo-SecureString -Key`, `Aes`), and `Invoke-Expression` /
// `[scriptblock]::Create` / `powershell -EncodedCommand` onions whose
// next layer is itself obfuscated, often behind `cmd /c`. The tools that
// write them (Invoke-Obfuscation, by name) combine all of these.
//
// This file reads the script into statements, pipelines and expressions
// (`Parser`) and runs them in a sandbox of its own (`Vm`): strings,
// numbers, characters, arrays, byte arrays, hashtables, script blocks and
// a fixed set of .NET types and cmdlets have meaning (the string methods,
// `[Convert]`, `[Text.Encoding]`, `[regex]`, `[char]`, `[Math]`, memory,
// deflate, gzip and reader streams, SecureString, AES, `StringBuilder`;
// `ForEach-Object`, `Where-Object`, `Set-Variable` / `Get-Variable` and
// the `variable:` / `env:` drives, `Set-Alias`, `New-Object`, …). Nothing
// is executed: the host's `eval` and `Function` are never used, files,
// the network, the registry and processes are unknown values, and what is
// done with them stays as the script wrote it with its arguments
// resolved. The code `Invoke-Expression` / a script block / `powershell
// -Command` would run is the next layer, read the same way; a `cmd /c`
// command line is read for the PowerShell it starts.
//
// What cannot be known (a file's contents, a download, `Get-Random`, a
// variable nobody set) stays as the script wrote it; nothing is guessed.
// The automatic variables and environment variables obfuscators index into
// (`$ShellId`, `$PSHome`, `$VerbosePreference`, `$env:ComSpec`,
// `$env:Public`, `Get-Variable '*mdr*'`) have the values Windows
// PowerShell 5.1 gives them on every installation.
//
// The output is the script with every string it resolved written as a
// literal (command names and member names as names), and each
// Invoke-Expression replaced by the code it runs, plus those layers (see
// script-eval.js). Bounds: PARSER_LIMITS.SCRIPT_EVAL_*, per file, shared
// with the VBScript and JScript evaluators. A regular expression the
// script supplies (`-replace`, `-split`, `-match`, `[regex]::`) is
// translated from .NET only where the translation is exact and runs only
// when the worst its shape can cost on its subject is small
// (`ScriptEval.regexShape`); anything else is unknown.
// ════════════════════════════════════════════════════════════════════════════

const PsEval = (() => {
  const BudgetError = ScriptEval.BudgetError;
  const { isStackError, SLOT_BYTES, OBJECT_BYTES, MAX_NEST } = ScriptEval;

  // ── Values ──────────────────────────────────────────────────────────────
  // null, booleans, numbers and strings are themselves. The rest:
  //   { t: 'char', c }                    a [char] (one object per code)
  //   { t: 'arr', a: [] }                 an object[] (or a typed array)
  //   { t: 'bytes', b: Uint8Array }       a byte[]
  //   { t: 'hash', m: Map }               a hashtable: lower-cased key →
  //                                       { k, v } (the key as written)
  //   { t: 'sb', body, src, s, e, code }  a script block
  //   { t: 'type', name }                 a type, by its lower-cased name
  //   { t: 'obj', cls, … }                a .NET object the evaluator knows
  //   { t: 'part', p: [] }                a string partly known
  //   { t: 'unk', node }                  not known
  const unk = (node) => ({ t: 'unk', node });
  // A method's value not known: written out, it may be no item or many
  // (`emit`).
  const unkOut = (node) => ({ t: 'unk', node, stream: true });
  const isT = (v, t) => !!v && typeof v === 'object' && v.t === t;
  const isUnk = (v) => isT(v, 'unk');

  // Control flow, not errors (thrown often, so they carry no stack trace).
  const FAIL = Object.freeze({ psFail: true });   // the value is unknown
  class ParseError { constructor(why, at) { this.why = why; this.at = at; } }
  class Thrown { constructor(v) { this.value = v; } }   // the script's `throw`
  const fail = () => { throw FAIL; };
  // An error PowerShell raises here, and ends the statement with (a .NET
  // method's exception, a conversion that cannot be made, an index past
  // an array's end): the model is sure of it. A `try` around it, in this
  // function or a caller, takes it (`execTry`); with none, the statement
  // ends and the script goes on (`exec`), unless $ErrorActionPreference
  // is Stop.
  class NetError { constructor(why) { this.why = why; } }
  const netError = (why) => { throw new NetError(why); };

  const MAX_DEPTH = 200;          // the parser's nesting
  const MAX_CALL_DEPTH = 64;      // functions and script blocks calling
  const MAX_LITERAL = 64 * 1024;  // the longest string the rewrite writes
  const MAX_ARRAY = 1 << 20;      // items in one array, range or split

  const CHARS = new Array(65536);
  function ch(c) {
    let v = CHARS[c];
    if (!v) v = CHARS[c] = Object.freeze({ t: 'char', c });
    return v;
  }

  // What a value keeps alive where it is stored (see script-eval.js): a
  // string two bytes a character, byte arrays their length, objects their
  // own. Arrays and hashtables are counted where they are made and as they
  // grow; a character is shared.
  function sizeOf(v) {
    // A string: its characters and the engine's header (a short string
    // in an array costs more than its characters).
    if (typeof v === 'string') return 24 + v.length * 2;
    if (!v || typeof v !== 'object') return 0;
    switch (v.t) {
      case 'bytes': return 64 + v.b.length;
      case 'part': { let n = 64; for (const x of v.p) if (typeof x === 'string') n += x.length * 2; return n; }
      case 'unk': return 32;
      case 'obj': return OBJECT_BYTES + (v.held || 0);
      case 'sb': return v.code ? OBJECT_BYTES : 64;
      default: return 0;
    }
  }

  // ── Characters ──────────────────────────────────────────────────────────

  const isSpaceCh = (c) => c === 32 || c === 9 || c === 11 || c === 12 || c === 0xA0 || c === 0x85
    || (c >= 0x2000 && c <= 0x200A) || c === 0x202F || c === 0x205F || c === 0x3000 || c === 0xFEFF;
  const isNl = (c) => c === 10 || c === 13;
  // PowerShell reads the en dash, em dash and horizontal bar as `-`, and
  // the typographic quotes as quotes.
  const isDash = (c) => c === 45 || c === 0x2013 || c === 0x2014 || c === 0x2015;
  const isSQ = (c) => c === 39 || c === 0x2018 || c === 0x2019 || c === 0x201A || c === 0x201B;
  const isDQ = (c) => c === 34 || c === 0x201C || c === 0x201D || c === 0x201E;
  const isDigit = (c) => c >= 48 && c <= 57;
  const isAlpha = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 0xC0 && c < 0x2000 && c !== 0xD7 && c !== 0xF7);
  const isVarCh = (c) => isAlpha(c) || isDigit(c) || c === 95;
  // Where a bare word (a command name or argument) ends.
  const endsWord = (c) => isSpaceCh(c) || isNl(c) || c === 59 || c === 124 || c === 38 || c === 40 || c === 41
    || c === 123 || c === 125 || c === 44 || c === 62 || c === 60;

  // ── Conversions (System.Management.Automation.LanguagePrimitives) ──────

  // A number as PowerShell writes it: integers as they are, the rest with
  // fifteen significant digits, an exponent from 1E+15 up.
  function numStr(n) {
    if (Number.isNaN(n)) return 'NaN';
    if (n === Infinity) return 'Infinity';
    if (n === -Infinity) return '-Infinity';
    if (Number.isInteger(n) && Math.abs(n) < 1e15) return String(n);
    const p = Number(n.toPrecision(15));
    const a = Math.abs(p);
    if (a !== 0 && (a >= 1e15 || a < 1e-5)) {
      const [m, e] = p.toExponential().split('e');
      const x = Number(e);
      return m.toUpperCase() + 'E' + (x < 0 ? '-' : '+') + String(Math.abs(x)).padStart(2, '0');
    }
    return String(p);
  }

  function isPrim(v) {
    return v === null || v === undefined || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' || isT(v, 'char');
  }

  // One item as text inside an array's text: a nested array is its type
  // name, as PowerShell writes it.
  function itemStr(v) {
    if (isT(v, 'arr') || isT(v, 'bytes')) return v.t === 'bytes' ? 'System.Byte[]' : 'System.Object[]';
    return scalarStr(v);
  }

  function scalarStr(v) {
    if (v === null || v === undefined) return '';
    if (typeof v === 'string') return v;
    if (typeof v === 'number') return numStr(v);
    if (typeof v === 'boolean') return v ? 'True' : 'False';
    switch (v.t) {
      case 'char': return String.fromCharCode(v.c);
      case 'hash': return 'System.Collections.Hashtable';
      case 'sb': return v.code;
      case 'type': return v.disp || v.name;
      case 'obj': if (typeof v.str === 'string') return v.str; fail(); return '';
      default: fail(); return '';
    }
  }

  // Bytes as text, one character a byte.
  function latin1(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
    return s;
  }

  // A number from text, as PowerShell converts it: white space around,
  // decimal, hexadecimal (`0x41`), an exponent, the kb..pb multipliers.
  // Null when the text is not a number.
  function parseNumText(s) {
    if (s.length > 4096) return null;
    const t = s.trim();
    if (t === '') return 0;
    if (t.length > 64) return null;
    let m = /^([+-]?)0x([0-9a-f]+)(kb|mb|gb|tb|pb)?$/i.exec(t);
    if (m) {
      let n = parseInt(m[2], 16);
      if (m[2].length === 8 && n > 0x7FFFFFFF) n -= 0x100000000;
      return (m[1] === '-' ? -n : n) * mult(m[3]);
    }
    m = /^([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?)(kb|mb|gb|tb|pb)?$/i.exec(t);
    if (m) return Number(m[1]) * mult(m[2]);
    return null;
  }
  function mult(sfx) {
    if (!sfx) return 1;
    return { kb: 1024, mb: 1048576, gb: 1073741824, tb: 1099511627776, pb: 1125899906842624 }[sfx.toLowerCase()];
  }

  function toNum(v) {
    if (v === null || v === undefined) return 0;
    if (typeof v === 'number') return v;
    if (typeof v === 'boolean') return v ? 1 : 0;
    if (typeof v === 'string') { const n = parseNumText(v); if (n === null) fail(); return n; }
    if (isT(v, 'char')) return v.c;
    if (isT(v, 'arr') && v.a.length === 1 && !isT(v.a[0], 'arr')) return toNum(v.a[0]);
    fail();
    return 0;
  }

  // Rounding to an integer as .NET converts a double: half to even.
  function roundEven(x) {
    const f = Math.floor(x);
    const d = x - f;
    if (d > 0.5) return f + 1;
    if (d < 0.5) return f;
    return f % 2 === 0 ? f : f + 1;
  }

  const INT_RANGES = {
    byte: [0, 255], sbyte: [-128, 127], int16: [-32768, 32767], short: [-32768, 32767], uint16: [0, 65535], ushort: [0, 65535],
    int32: [-2147483648, 2147483647], int: [-2147483648, 2147483647], uint32: [0, 4294967295], uint: [0, 4294967295],
    int64: [-9007199254740991, 9007199254740991], long: [-9007199254740991, 9007199254740991],
    uint64: [0, 9007199254740991], ulong: [0, 9007199254740991],
  };

  function toInt(v, kind) {
    let n;
    if (typeof v === 'string') { n = parseNumText(v); if (n === null) fail(); } else n = toNum(v);
    if (!Number.isFinite(n)) fail();
    n = roundEven(n);
    const r = INT_RANGES[kind || 'int'];
    if (r && (n < r[0] || n > r[1])) fail();
    return n;
  }

  // An integer for a bitwise operator (PowerShell widens to Int64).
  function toBitInt(v) {
    const n = (typeof v === 'number' && Number.isInteger(v)) ? v : toInt(v, 'long');
    if (!Number.isSafeInteger(n)) fail();
    return n;
  }

  // Truthiness (LanguagePrimitives.IsTrue). Null when it is not known.
  function truthy(v) {
    if (v === null || v === undefined) return false;
    if (typeof v === 'boolean') return v;
    if (typeof v === 'number') return v !== 0;
    if (typeof v === 'string') return v.length > 0;
    if (isT(v, 'char')) return v.c !== 0;
    if (isT(v, 'arr')) {
      if (v.a.length === 0) return false;
      if (v.a.length > 1) return true;
      const x = v.a[0];
      return isT(x, 'arr') ? true : truthy(x);
    }
    if (isT(v, 'bytes')) return v.b.length > 1 || (v.b.length === 1 && v.b[0] !== 0);
    if (isUnk(v) || isT(v, 'part')) return null;
    return true;
  }

  // The items a value sends down a pipeline or a `foreach` walks.
  function items(v) {
    if (isT(v, 'arr')) return v.a;
    if (isT(v, 'bytes')) { if (v.b.length > MAX_ARRAY) throw FAIL; return Array.from(v.b); }
    return null;
  }

  const lower = (s) => s.toLowerCase();

  // `s.split(/\s*,\s*/)` without the regex, which retries every start
  // of a long run of white space: the white space on each side of a comma
  // goes.
  function splitList(s) {
    const parts = s.split(',');
    const last = parts.length - 1;
    return parts.map((p, i) => {
      if (i > 0) p = p.trimStart();
      return i < last ? p.trimEnd() : p;
    });
  }

  // A string literal as the rewrite writes it: single-quoted, or
  // double-quoted with escapes when it holds control characters.
  function psLiteral(s) {
    let ctl = false;
    for (let i = 0; i < s.length && !ctl; i++) { const c = s.charCodeAt(i); if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 127) ctl = true; }
    if (!ctl) return "'" + s.replace(/['\u2018\u2019\u201A\u201B]/g, (q) => q + q) + "'";
    // Plain runs are copied whole, escapes added between them (see
    // ScriptEval.TextBuf).
    const out = new ScriptEval.TextBuf();
    out.add('"');
    let from = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      const x = s[i];
      let e = null;
      if (c === 0) e = '`0';
      else if (c === 10) e = '`n';
      else if (c === 13) e = '`r';
      else if (c === 9) e = '`t';
      else if (c < 32 || c === 127) e = '$([char]' + c + ')';
      else if (x === '`' || x === '$' || isDQ(c)) e = '`' + x;
      if (e === null) continue;
      out.add(s.slice(from, i));
      out.add(e);
      from = i + 1;
    }
    out.add(s.slice(from));
    out.add('"');
    return out.text();
  }

  // A name the rewrite can write bare (a command, a member, an argument).
  const BARE_COMMAND = /^[A-Za-z_][\w.\\:/-]*$/;
  const BARE_MEMBER = /^[A-Za-z_][\w]*$/;
  const BARE_ARG = /^[A-Za-z0-9_][\w.\\:/+=-]*$/;

  // ── Parser ──────────────────────────────────────────────────────────────
  //
  // PowerShell reads a line in one of two modes: expression mode (`$a + 1`,
  // `'x' -f $y`) and argument mode (`New-Object Net.WebClient`, where bare
  // words are strings). A pipeline element is a command when it starts
  // with a word, `&` or `.`, and an expression otherwise. The parser works
  // on the text directly, in both modes, and gives every node its span
  // (`s`, `e`) for the rewrite.
  //
  // Nodes (k):
  //   num str xstr (parts: string | node) var sub (`$(…)`) arrsub (`@(…)`)
  //   hash (items: [{ key, value }]) sb (params, body) paren (x)
  //   arr (items) un (op, x) post (op, x) bin (op, a, b, cs) cast (type, x)
  //   type (name) member (obj, name: node, stat) invoke (obj, name, args, stat)
  //   index (obj, x) assign (op, target, x) word (parts, raw) cmd (invoke,
  //   name, elems) param (name) pipe (items, chain) and the statements:
  //   if foreach for while do switch fn try trap flow (return / break /
  //   continue / throw / exit) params block opaque.
  //
  // A statement that does not read (a construct the evaluator does not
  // know, or text that is not PowerShell) becomes `opaque` up to the end
  // of the furthest line the parser reached, and reading goes on after it.

  const OP_NAMES = new Set(['and', 'or', 'xor', 'band', 'bor', 'bxor', 'eq', 'ne', 'gt', 'ge', 'lt', 'le', 'like', 'notlike',
    'match', 'notmatch', 'replace', 'contains', 'notcontains', 'in', 'notin', 'split', 'join', 'is', 'isnot', 'as', 'f',
    'shl', 'shr', 'not', 'bnot']);
  // Operators that take a case prefix (`-ceq`, `-ireplace`).
  const CASE_OPS = new Set(['eq', 'ne', 'gt', 'ge', 'lt', 'le', 'like', 'notlike', 'match', 'notmatch', 'replace', 'contains',
    'notcontains', 'in', 'notin', 'split']);
  const COMPARISON = new Set(['eq', 'ne', 'gt', 'ge', 'lt', 'le', 'like', 'notlike', 'match', 'notmatch', 'replace', 'contains',
    'notcontains', 'in', 'notin', 'split', 'join', 'is', 'isnot', 'as', 'shl', 'shr']);
  const KEYWORDS = new Set(['if', 'foreach', 'for', 'while', 'do', 'switch', 'function', 'filter', 'workflow', 'try', 'trap',
    'return', 'break', 'continue', 'throw', 'exit', 'param', 'class', 'enum', 'using', 'data', 'configuration']);
  // What a node of the tree costs: its object, the properties the
  // evaluation adds to it (`val`, `vn`), the pieces of text it holds
  // (about 128 bytes, measured), and as much again for what parsing it
  // leaves behind until the next collection. A megabyte of one-character
  // statements is half a million commands: counted at 128 the memory
  // budget stopped it at about 190 MB over an idle process, at 208 at
  // about 170 MB.
  const NODE_BYTES = 208;
  // Arguments one command may have.
  const MAX_ELEMS = 8192;
  const NUM_RE = /0[xX][0-9a-fA-F]+(?:[lLuU]|kb|mb|gb|tb|pb)?|0[bB][01]+|(?:\d+(?:\.(?!\.)\d*)?|\.\d+)(?:[eE][+-]?\d+)?(?:[dDlL]|[kmgtpKMGTP][bB])?/y; /* safeRegex: builtin */

  class Parser {
    constructor(src, budget) {
      this.src = src;
      this.n = src.length;
      this.i = 0;
      this.b = budget;
      this.depth = 0;
      this.far = 0;
      this.nlws = false;     // newlines are white space (inside parentheses)
      this.noComma = false;  // a comma ends the expression (a method's arguments)
    }

    err(why) { throw new ParseError(why, this.i); }
    peek(k) { return this.src.charCodeAt(this.i + (k || 0)); }

    node(k, s, props) {
      this.b.tick(1);
      let bytes = NODE_BYTES;
      // A list the node keeps (statements, arguments, items, pieces of a
      // string) was grown by `push`, which leaves room for 17 or more:
      // a copy holds only what it has (a one-item list costs 40 bytes
      // instead of 200), and is counted with the node.
      if (props) {
        for (const key in props) {
          const v = props[key];
          if (Array.isArray(v) && v.length) { props[key] = v.slice(); bytes += 16 + 8 * v.length; }
        }
      }
      this.b.hold(bytes);
      const n = props || {};
      n.k = k;
      n.s = s;
      n.e = this.i;
      if (this.i > this.far) this.far = this.i;
      return n;
    }

    enter() {
      if (++this.depth > MAX_DEPTH) { this.depth--; this.err('nesting'); }
    }
    leave() { this.depth--; }

    // White space, comments and line continuations; newlines too when
    // `nl` (or inside parentheses).
    ws(nl) {
      const s = this.src;
      const allowNl = nl || this.nlws;
      const i0 = this.i;
      for (;;) {
        const c = s.charCodeAt(this.i);
        if (isSpaceCh(c)) { this.i++; continue; }
        if (c === 96 && isNl(s.charCodeAt(this.i + 1))) { this.i += (s.charCodeAt(this.i + 1) === 13 && s.charCodeAt(this.i + 2) === 10) ? 3 : 2; continue; }
        if (allowNl && isNl(c)) { this.i++; continue; }
        if (c === 35) { const e = s.indexOf('\n', this.i); this.i = e < 0 ? this.n : (s.charCodeAt(e - 1) === 13 ? e - 1 : e); continue; }
        if (c === 60 && s.charCodeAt(this.i + 1) === 35) { const e = s.indexOf('#>', this.i + 2); this.i = e < 0 ? this.n : e + 2; continue; }
        break;
      }
      if (this.i - i0 > 64) this.b.work(this.i - i0);
      if (this.i > this.far) this.far = this.i;
    }

    // A keyword at i (lower-cased), when the word ends there.
    word() {
      const s = this.src;
      let j = this.i;
      while (j < this.n && j - this.i < 16 && isAlpha(s.charCodeAt(j))) j++;
      if (j === this.i) return '';
      const c = s.charCodeAt(j);
      if (j < this.n && (isVarCh(c) || isDash(c) || c === 46 || c === 92 || c === 58 || c === 96)) return '';
      return lower(s.slice(this.i, j));
    }

    expect(c) {
      if (this.peek() !== c) this.err('expected ' + String.fromCharCode(c));
      this.i++;
    }

    // ── Programs and statements ──

    program() {
      const body = this.statements(-1);
      return this.node('block', 0, { body });
    }

    // Statements up to `endCh` (a closing brace or parenthesis), or the end
    // of the text (-1).
    statements(endCh) {
      const list = [];
      const savedNl = this.nlws, savedComma = this.noComma;
      this.nlws = false;
      this.noComma = false;
      try {
        for (;;) {
          this.ws(true);
          while (this.peek() === 59) { this.i++; this.ws(true); }
          if (this.i >= this.n) { if (endCh !== -1) this.err('unclosed'); break; }
          const c = this.peek();
          if (c === endCh) break;
          if (endCh === -1 && (c === 125 || c === 41)) { this.i++; continue; }
          const start = this.i;
          const d0 = this.depth;
          try {
            list.push(this.statement());
          } catch (e) {
            if (!(e instanceof ParseError)) throw e;
            this.depth = d0;
            this.nlws = false;
            this.noComma = false;
            list.push(this.opaque(start));
          }
          this.ws(false);
          const t = this.peek();
          if (this.i < this.n && t !== 59 && !isNl(t) && t !== endCh) {
            // Something after a statement on the same line that is not a
            // separator: the rest of the line is not read.
            if (!(endCh === -1 && (t === 125 || t === 41))) list.push(this.opaque(this.i));
          }
        }
      } finally {
        this.nlws = savedNl;
        this.noComma = savedComma;
      }
      return list;
    }

    // What did not read: up to the end of the furthest line reached.
    opaque(start) {
      const s = this.src;
      const from = Math.max(start, Math.min(this.far, this.n));
      let e = s.indexOf('\n', from);
      if (e < 0) e = this.n;
      if (e <= start) e = Math.min(this.n, start + 1);
      this.b.work(e - start);
      this.i = e;
      this.opaques = (this.opaques || 0) + 1;
      if (e > this.far) this.far = e;
      return this.node('opaque', start);
    }

    statement() {
      const s = this.i;
      this.enter();
      try {
        if (this.peek() === 58 && isVarCh(this.peek(1))) {
          // A loop's label.
          this.i++;
          const ls = this.i;
          while (isVarCh(this.peek())) this.i++;
          const label = lower(this.src.slice(ls, this.i));
          this.ws(true);
          const st = this.statement();
          st.label = label;
          return st;
        }
        const w = this.word();
        if (w && KEYWORDS.has(w)) {
          const r = this.keyword(w, s);
          if (r) return r;
        }
        if ((w === 'begin' || w === 'process' || w === 'end' || w === 'dynamicparam') && this.braceAfter(w.length)) {
          this.i += w.length;
          this.ws(true);
          const body = this.block();
          return this.node('named', s, { name: w, body });
        }
        return this.pipeline();
      } finally { this.leave(); }
    }

    braceAfter(len) {
      let j = this.i + len;
      while (j < this.n && (isSpaceCh(this.src.charCodeAt(j)) || isNl(this.src.charCodeAt(j)))) j++;
      return this.src.charCodeAt(j) === 123;
    }

    block() {
      this.ws(true);
      const s = this.i;
      this.expect(123);
      const body = this.statements(125);
      this.expect(125);
      return this.node('block', s, { body });
    }

    // `( pipeline )` of an if / while / switch.
    condition() {
      this.ws(true);
      this.expect(40);
      const savedNl = this.nlws;
      this.nlws = true;
      let x;
      try {
        this.ws(true);
        x = this.pipeline();
        this.ws(true);
      } finally { this.nlws = savedNl; }
      this.expect(41);
      return x;
    }

    keyword(w, s) {
      const after = () => { this.i += w.length; };
      switch (w) {
        case 'if': {
          after();
          const arms = [];
          arms.push({ cond: this.condition(), body: this.block() });
          let alt = null;
          for (;;) {
            const save = this.i;
            this.ws(true);
            const k = this.word();
            if (k === 'elseif') { this.i += 6; arms.push({ cond: this.condition(), body: this.block() }); continue; }
            if (k === 'else') { this.i += 4; alt = this.block(); break; }
            this.i = save;
            break;
          }
          return this.node('if', s, { arms, alt });
        }
        case 'foreach': {
          // `foreach (` is the statement; `foreach {` the ForEach-Object alias.
          let j = this.i + 7;
          while (j < this.n && isSpaceCh(this.src.charCodeAt(j))) j++;
          const c = this.src.charCodeAt(j);
          if (c !== 40 && !isDash(c)) return null;
          after();
          this.ws(false);
          while (isDash(this.peek())) { this.i++; while (isAlpha(this.peek())) this.i++; this.ws(false); }
          this.ws(true);
          this.expect(40);
          this.ws(true);
          const v = this.variable();
          this.ws(true);
          if (this.word() !== 'in') this.err('foreach without in');
          this.i += 2;
          this.ws(true);
          const savedNl = this.nlws;
          this.nlws = true;
          let x;
          try { x = this.pipeline(); this.ws(true); } finally { this.nlws = savedNl; }
          this.expect(41);
          const body = this.block();
          return this.node('foreach', s, { v, x, body });
        }
        case 'for': {
          after();
          this.ws(true);
          this.expect(40);
          const savedNl = this.nlws;
          this.nlws = true;
          const part = (end) => {
            this.ws(true);
            if (this.peek() === end || (end === 59 && isNl(this.peek()))) return null;
            return this.pipeline();
          };
          let init, cond, step;
          try {
            init = part(59);
            this.ws(true);
            if (this.peek() === 59) this.i++;
            cond = part(59);
            this.ws(true);
            if (this.peek() === 59) this.i++;
            step = part(41);
            this.ws(true);
          } finally { this.nlws = savedNl; }
          this.expect(41);
          const body = this.block();
          return this.node('for', s, { init, cond, step, body });
        }
        case 'while': {
          after();
          const cond = this.condition();
          const body = this.block();
          return this.node('while', s, { cond, body });
        }
        case 'do': {
          after();
          const body = this.block();
          this.ws(true);
          const k = this.word();
          if (k !== 'while' && k !== 'until') this.err('do without while');
          this.i += k.length;
          const cond = this.condition();
          return this.node('do', s, { body, cond, until: k === 'until' });
        }
        case 'switch': {
          after();
          const opts = [];
          for (;;) {
            this.ws(true);
            if (!isDash(this.peek())) break;
            this.i++;
            const os = this.i;
            while (isAlpha(this.peek())) this.i++;
            opts.push(lower(this.src.slice(os, this.i)));
          }
          if (opts.some(o => 'file'.startsWith(o) && o.length >= 1 && o[0] === 'f')) this.err('switch -file');
          const x = this.condition();
          this.ws(true);
          this.expect(123);
          const clauses = [];
          let dflt = null;
          for (;;) {
            this.ws(true);
            while (this.peek() === 59) { this.i++; this.ws(true); }
            if (this.peek() === 125) break;
            if (this.i >= this.n) this.err('unclosed switch');
            if (this.word() === 'default' && this.braceAfter(7)) { this.i += 7; dflt = this.block(); continue; }
            const test = this.peek() === 123 ? this.scriptBlock() : this.argument();
            const body = this.block();
            clauses.push({ test, body });
          }
          this.expect(125);
          return this.node('switch', s, { opts, x, clauses, dflt });
        }
        case 'function': case 'filter': case 'workflow': {
          after();
          this.ws(false);
          const ns = this.i;
          while (this.i < this.n && !endsWord(this.peek()) && this.peek() !== 123) this.i++;
          if (this.i === ns) this.err('function without a name');
          let name = lower(this.src.slice(ns, this.i).replace(/`/g, ''));
          name = name.replace(/^(?:global|script|local|private):/, '');
          this.ws(true);
          let params = null;
          if (this.peek() === 40) params = this.paramList();
          this.ws(true);
          const body = this.scriptBlock();
          return this.node('fn', s, { name, params, body, filter: w === 'filter' });
        }
        case 'try': {
          after();
          const body = this.block();
          const catches = [];
          let fin = null;
          for (;;) {
            const save = this.i;
            this.ws(true);
            const k = this.word();
            if (k === 'catch') {
              this.i += 5;
              this.ws(true);
              while (this.peek() === 91) { this.typeName(); this.ws(true); if (this.peek() === 44) { this.i++; this.ws(true); } }
              catches.push(this.block());
              continue;
            }
            if (k === 'finally') { this.i += 7; fin = this.block(); break; }
            this.i = save;
            break;
          }
          return this.node('try', s, { body, catches, fin });
        }
        case 'trap': {
          after();
          this.ws(true);
          if (this.peek() === 91) this.typeName();
          const body = this.block();
          return this.node('trap', s, { body });
        }
        case 'return': case 'throw': case 'exit': {
          after();
          this.ws(false);
          const c = this.peek();
          const x = (this.i >= this.n || c === 59 || isNl(c) || c === 125 || c === 41) ? null : this.pipeline();
          return this.node('flow', s, { kw: w, x });
        }
        case 'break': case 'continue': {
          after();
          this.ws(false);
          let label = null;
          if (isAlpha(this.peek())) { const ls = this.i; while (isVarCh(this.peek())) this.i++; label = lower(this.src.slice(ls, this.i)); }
          return this.node('flow', s, { kw: w, label });
        }
        case 'param': {
          let j = this.i + 5;
          while (j < this.n && (isSpaceCh(this.src.charCodeAt(j)) || isNl(this.src.charCodeAt(j)))) j++;
          if (this.src.charCodeAt(j) !== 40) return null;
          after();
          this.ws(true);
          const params = this.paramList();
          return this.node('params', s, { params });
        }
        default:
          // class / enum / using / data / configuration: not read.
          this.err(w);
          return null;
      }
    }

    // `( [attr()] [type] $name = default, … )`: the names and defaults.
    paramList() {
      this.expect(40);
      const out = [];
      const savedNl = this.nlws;
      this.nlws = true;
      try {
        for (;;) {
          this.ws(true);
          if (this.peek() === 41) break;
          if (this.i >= this.n) this.err('unclosed param');
          while (this.peek() === 91) { this.typeName(); this.ws(true); }
          if (this.peek() !== 36) this.err('param without a variable');
          const v = this.variable();
          this.ws(true);
          let dflt = null;
          if (this.peek() === 61) { this.i++; this.ws(true); this.noComma = true; try { dflt = this.expr(); } finally { this.noComma = false; } this.ws(true); }
          out.push({ name: v.id, dflt });
          if (this.peek() === 44) { this.i++; continue; }
          this.ws(true);
          if (this.peek() !== 41) this.err('param list');
        }
      } finally { this.nlws = savedNl; }
      this.expect(41);
      return out;
    }

    // ── Pipelines ──

    pipeline() {
      const s = this.i;
      const first = this.element(true);
      if (first.k !== 'cmd') {
        this.ws(false);
        const op = this.assignOp();
        if (op) {
          if (!this.lvalue(first)) this.err('assignment to an expression');
          this.ws(true);
          const x = this.rhs();
          return this.node('assign', s, { op, target: first, x });
        }
      }
      const items = [first];
      for (;;) {
        this.ws(false);
        if (this.redirection()) continue;
        if (this.peek() === 124 && this.peek(1) !== 124) {
          this.i++;
          this.ws(true);
          items.push(this.command());
          continue;
        }
        break;
      }
      let pipe = this.node('pipe', s, { items });
      // `a && b`, `a || b` (PowerShell 7): the chain, run in order.
      this.ws(false);
      if ((this.peek() === 38 && this.peek(1) === 38) || (this.peek() === 124 && this.peek(1) === 124)) {
        const op = this.peek() === 38 ? '&&' : '||';
        this.i += 2;
        this.ws(true);
        const next = this.pipeline();
        pipe = this.node('chain', s, { a: pipe, op, b: next });
      }
      return pipe;
    }

    // The right side of an assignment: a statement (`$x = foreach …`,
    // `$x = if …`) or a pipeline.
    rhs() {
      const w = this.word();
      if (w === 'if' || w === 'switch' || w === 'for' || w === 'while' || w === 'do' || (w === 'foreach' && /^foreach\s*\(/i.test(this.src.slice(this.i, this.i + 32)))) {
        return this.statement();
      }
      return this.pipeline();
    }

    assignOp() {
      const c = this.peek(), d = this.peek(1);
      if (c === 61 && d !== 61) { this.i++; return '='; }
      if ((c === 43 || isDash(c) || c === 42 || c === 47 || c === 37) && d === 61) { this.i += 2; return (isDash(c) ? '-' : String.fromCharCode(c)) + '='; }
      if (c === 63 && d === 63 && this.peek(2) === 61) { this.i += 3; return '??='; }
      return null;
    }

    lvalue(n) {
      if (n.k === 'var' || n.k === 'index' || n.k === 'member') return true;
      if (n.k === 'cast') return this.lvalue(n.x);
      if (n.k === 'arr') return n.items.every(x => this.lvalue(x));
      if (n.k === 'paren') return false;
      return false;
    }

    // `> file`, `2>&1`, `*> $null`: read and dropped.
    redirection() {
      const c = this.peek();
      let j = this.i;
      if (c === 42 || (isDigit(c) && this.peek(1) === 62)) j++;
      if (this.src.charCodeAt(j) !== 62) return false;
      j++;
      if (this.src.charCodeAt(j) === 62) j++;
      if (this.src.charCodeAt(j) === 38 && isDigit(this.src.charCodeAt(j + 1))) { this.i = j + 2; return true; }
      this.i = j;
      this.ws(false);
      this.argument();
      return true;
    }

    // A pipeline element: a command, or (first in the pipeline) an
    // expression.
    element(first) {
      const c = this.peek(), d = this.peek(1);
      if (first) {
        if (c === 38 && d !== 38) return this.command();
        if (c === 46 && (isSpaceCh(d) || d === 40 || d === 36 || isSQ(d) || isDQ(d) || d === 123 || d === 38)) return this.command();
        if (this.startsExpr()) return this.expr();
      }
      return this.command();
    }

    // Does an expression start at i (rather than a command)?
    startsExpr() {
      const c = this.peek(), d = this.peek(1);
      if (c === 36 || c === 64 || isSQ(c) || isDQ(c) || c === 40 || c === 91 || c === 123 || c === 33 || c === 44) return true;
      if (c === 43) return true;
      if (isDash(c)) {
        if (isDigit(d) || d === 46 || d === 36 || d === 40 || d === 91 || isSQ(d) || isDQ(d) || isDash(d)) return true;
        const m = /^[a-z]+/i.exec(this.src.slice(this.i + 1, this.i + 12));
        return !!m && (m[0].toLowerCase() === 'not' || m[0].toLowerCase() === 'bnot' || m[0].toLowerCase() === 'join' || m[0].toLowerCase() === 'split');
      }
      if (isDigit(c) || (c === 46 && isDigit(d))) {
        NUM_RE.lastIndex = this.i;
        const m = NUM_RE.exec(this.src);
        if (!m) return false;
        const e = this.i + m[0].length;
        return e >= this.n || !(isVarCh(this.src.charCodeAt(e)) || this.src.charCodeAt(e) === 92 || this.src.charCodeAt(e) === 58);
      }
      return false;
    }

    command() {
      const s = this.i;
      this.enter();
      try {
        let invoke = null, name;
        const c = this.peek(), d = this.peek(1);
        if ((c === 38 && d !== 38) || (c === 46 && !(d === 92 || d === 47 || (d === 46 && (this.peek(2) === 92 || this.peek(2) === 47)) || isVarCh(d)))) {
          invoke = c === 38 ? '&' : '.';
          this.i++;
          this.ws(false);
          name = this.argument(true);
        } else {
          if (this.i >= this.n || endsWord(c) && c !== 60) this.err('expected a command');
          name = this.bareWord();
        }
        const elems = [];
        for (;;) {
          this.ws(false);
          const t = this.peek();
          if (this.i >= this.n || isNl(t) || t === 59 || t === 124 || t === 41 || t === 125) break;
          if (t === 38) { if (this.peek(1) === 38) break; this.i++; continue; }
          if (this.redirection()) continue;
          if (elems.length >= MAX_ELEMS) this.err('too many arguments');
          elems.push(this.cmdElement());
        }
        return this.node('cmd', s, { invoke, name, elems });
      } finally { this.leave(); }
    }

    cmdElement() {
      const s = this.i;
      const c = this.peek(), d = this.peek(1);
      if (isDash(c) && isDash(d) && this.peek(2) === 37) {
        // `--%`: the rest of the line as it is.
        let e = this.src.indexOf('\n', this.i);
        if (e < 0) e = this.n;
        this.i = e;
        return this.node('word', s, { parts: [this.src.slice(s + 3, e).trim()], raw: this.src.slice(s, e), verbatim: true });
      }
      if (isDash(c) && (isAlpha(d) || d === 95 || d === 63 || d === 96)) {
        this.i++;
        const ns = this.i;
        while (this.i < this.n && !endsWord(this.peek()) && this.peek() !== 58) this.i += this.peek() === 96 ? 2 : 1;
        const raw = this.src.slice(ns, this.i);
        const name = lower(raw.replace(/`(.)/g, '$1'));
        let arg = null;
        if (this.peek() === 58) { this.i++; arg = this.argList(); }
        return this.node('param', s, { name, raw, arg });
      }
      return this.argList();
    }

    // An argument, or several joined by commas (one array argument).
    argList() {
      const s = this.i;
      const first = this.argument();
      this.ws(false);
      if (this.peek() !== 44) return first;
      const list = [first];
      while (this.peek() === 44) {
        this.i++;
        this.ws(true);
        list.push(this.argument());
        this.ws(false);
      }
      return this.node('arr', s, { items: list, args: true });
    }

    // One argument in argument mode. `asName`: the name after `&` / `.`.
    argument(asName) {
      const s = this.i;
      const c = this.peek(), d = this.peek(1);
      let x = null;
      if (c === 36 || c === 40 || (c === 64 && (d === 40 || d === 123 || ((isSQ(d) || isDQ(d)) && this.hereStart())))) {
        x = this.postfix(this.primary());
      } else if (c === 123) {
        x = this.scriptBlock();
      } else if (c === 64 && isVarCh(d)) {
        this.i++;
        const v = this.variable(true);
        x = this.node('splat', s, { v });
      } else if (isSQ(c) || isDQ(c)) {
        x = this.stringLit();
      } else if ((isDigit(c) || (c === 46 && isDigit(d)) || (isDash(c) && (isDigit(d) || d === 46))) && !asName) {
        NUM_RE.lastIndex = isDash(c) ? this.i + 1 : this.i;
        const m = NUM_RE.exec(this.src);
        if (m) {
          const e = NUM_RE.lastIndex;
          const t = this.src.charCodeAt(e);
          if (e >= this.n || endsWord(t)) {
            this.i = e;
            const v = numLiteral(m[0]);
            if (v !== null) return this.node('num', s, { v: isDash(c) ? -v : v });
            this.i = s;
          }
        }
      }
      if (x) {
        // Text right after it is part of the same argument
        // (`$env:TEMP\a.exe`, `'a'b`).
        if (this.i < this.n && !endsWord(this.peek()) && !asName) return this.bareWord(x, s);
        return x;
      }
      return this.bareWord();
    }

    // A bare word: a command name or an argument, expandable (`$x`,
    // `$(…)`, escapes, quoted pieces). `head`: a node already read.
    bareWord(head, start) {
      const s = start === undefined ? this.i : start;
      const parts = head ? [head] : [];
      let lit = '';
      const src = this.src;
      let from = this.i;
      // Literal runs are cut from the text, not built a character at a
      // time.
      const flush = () => { lit += src.slice(from, this.i); if (lit) { parts.push(lit); lit = ''; } };
      const i0 = this.i;
      while (this.i < this.n) {
        const c = src.charCodeAt(this.i);
        if (endsWord(c)) break;
        if (c === 96) {
          const e = src.charCodeAt(this.i + 1);
          if (isNl(e)) break;
          lit += src.slice(from, this.i) + escapeChar(src[this.i + 1] || '');
          this.i += 2;
          from = this.i;
          continue;
        }
        if (c === 36 && (isVarCh(src.charCodeAt(this.i + 1)) || src.charCodeAt(this.i + 1) === 123 || src.charCodeAt(this.i + 1) === 40 || src.charCodeAt(this.i + 1) === 63 || src.charCodeAt(this.i + 1) === 36 || src.charCodeAt(this.i + 1) === 94)) {
          flush();
          if (src.charCodeAt(this.i + 1) === 40) { const ss = this.i; this.i += 2; const body = this.statements(41); this.expect(41); parts.push(this.node('sub', ss, { body })); } else parts.push(this.postfix(this.variable()));
          from = this.i;
          continue;
        }
        if (isSQ(c) || isDQ(c)) { flush(); parts.push(this.stringLit()); from = this.i; continue; }
        this.i++;
      }
      flush();
      if (this.i === s) this.err('expected a word');
      if (this.i - i0 > 64) this.b.work(this.i - i0);
      return this.node('word', s, { parts });
    }

    // ── Expressions ──

    expr() {
      this.enter();
      try { return this.logical(); } finally { this.leave(); }
    }

    // `-name` at i: an operator name (lower-cased, without its case
    // prefix) and its length, or null.
    dashOp() {
      if (!isDash(this.peek())) return null;
      let j = this.i + 1;
      while (j < this.n && j - this.i < 14 && isAlpha(this.src.charCodeAt(j))) j++;
      if (j === this.i + 1) return null;
      const c = this.src.charCodeAt(j);
      if (j < this.n && (isVarCh(c) || isDash(c))) return null;
      let name = lower(this.src.slice(this.i + 1, j));
      let cs = null;
      if (!OP_NAMES.has(name) && (name[0] === 'c' || name[0] === 'i') && CASE_OPS.has(name.slice(1))) { cs = name[0] === 'c'; name = name.slice(1); }
      if (!OP_NAMES.has(name)) return null;
      return { name, cs, len: j - this.i };
    }

    binLevel(next, test) {
      const s = this.i;
      let a = next();
      for (;;) {
        const save = this.i;
        this.ws(false);
        const op = this.dashOp();
        if (!op || !test(op.name)) { this.i = save; return a; }
        this.i += op.len;
        this.ws(true);
        const b = next();
        a = this.node('bin', s, { op: op.name, a, b, cs: op.cs });
      }
    }

    logical() { return this.binLevel(() => this.bitwise(), (o) => o === 'and' || o === 'or' || o === 'xor'); }
    bitwise() { return this.binLevel(() => this.comparison(), (o) => o === 'band' || o === 'bor' || o === 'bxor'); }
    comparison() { return this.binLevel(() => this.additive(), (o) => COMPARISON.has(o)); }

    additive() {
      const s = this.i;
      let a = this.multiplicative();
      for (;;) {
        const save = this.i;
        this.ws(false);
        const c = this.peek();
        if (!(c === 43 || isDash(c)) || this.peek(1) === 61 || (c === 43 && this.peek(1) === 43) || (isDash(c) && isDash(this.peek(1)))) { this.i = save; return a; }
        if (isDash(c) && this.dashOp()) { this.i = save; return a; }
        if (isDash(c) && isAlpha(this.peek(1))) { this.i = save; return a; }
        this.i++;
        this.ws(true);
        const b = this.multiplicative();
        a = this.node('bin', s, { op: c === 43 ? '+' : '-', a, b });
      }
    }

    multiplicative() {
      const s = this.i;
      let a = this.format();
      for (;;) {
        const save = this.i;
        this.ws(false);
        const c = this.peek();
        if (!(c === 42 || c === 47 || c === 37) || this.peek(1) === 61) { this.i = save; return a; }
        this.i++;
        this.ws(true);
        const b = this.format();
        a = this.node('bin', s, { op: String.fromCharCode(c), a, b });
      }
    }

    format() { return this.binLevel(() => this.range(), (o) => o === 'f'); }

    range() {
      const s = this.i;
      const a = this.arrayLit();
      const save = this.i;
      this.ws(false);
      if (this.peek() === 46 && this.peek(1) === 46) {
        this.i += 2;
        this.ws(true);
        const b = this.arrayLit();
        return this.node('bin', s, { op: '..', a, b });
      }
      this.i = save;
      return a;
    }

    arrayLit() {
      const s = this.i;
      const first = this.unary();
      if (this.noComma) return first;
      const save = this.i;
      this.ws(false);
      if (this.peek() !== 44) { this.i = save; return first; }
      const items = [first];
      while (this.peek() === 44) {
        this.i++;
        this.ws(true);
        items.push(this.unary());
        const sv = this.i;
        this.ws(false);
        if (this.peek() !== 44) { this.i = sv; break; }
      }
      return this.node('arr', s, { items });
    }

    unary() {
      const s = this.i;
      this.enter();
      try {
        const c = this.peek(), d = this.peek(1);
        if (c === 44) { this.i++; this.ws(true); return this.node('un', s, { op: ',', x: this.unary() }); }
        if (c === 33) { this.i++; this.ws(true); return this.node('un', s, { op: '!', x: this.unary() }); }
        if ((c === 43 && d === 43) || (isDash(c) && isDash(d))) {
          this.i += 2;
          this.ws(false);
          return this.node('un', s, { op: c === 43 ? '++' : '--', x: this.unary() });
        }
        if (isDash(c)) {
          const op = this.dashOp();
          if (op && (op.name === 'not' || op.name === 'bnot' || op.name === 'join' || op.name === 'split')) {
            this.i += op.len;
            this.ws(true);
            return this.node('un', s, { op: op.name, x: this.unary(), cs: op.cs });
          }
          if (!op) { this.i++; this.ws(false); return this.node('un', s, { op: '-', x: this.unary() }); }
        }
        if (c === 43) { this.i++; this.ws(false); return this.node('un', s, { op: '+', x: this.unary() }); }
        if (c === 91) {
          const t = this.typeLiteral();
          if (t.attr) { this.ws(true); return this.unary(); }
          const save = this.i;
          if (this.peek() === 58 && this.peek(1) === 58) return this.postfix(t);
          this.ws(false);
          if (this.castable()) return this.node('cast', s, { type: t.name, x: this.unary() });
          this.i = save;
          return this.postfix(t);
        }
        return this.postfix(this.primary());
      } finally { this.leave(); }
    }

    // After a type literal: does a value follow (a cast)?
    castable() {
      const c = this.peek(), d = this.peek(1);
      if (c === 36 || c === 40 || c === 91 || c === 64 || isSQ(c) || isDQ(c) || isDigit(c) || c === 123 || c === 33 || c === 44) return true;
      if (c === 46 && isDigit(d)) return true;
      if (c === 43 && d !== 61) return true;
      if (isDash(c)) {
        if (isDigit(d) || d === 36 || d === 40 || d === 91 || isSQ(d) || isDQ(d)) return true;
        const op = this.dashOp();
        return !!op && (op.name === 'not' || op.name === 'bnot' || op.name === 'join' || op.name === 'split');
      }
      return false;
    }

    // `[Name]`, `[Name.Space.Type]`, `[byte[]]`, `[Generic[T]]`; an
    // attribute (`[CmdletBinding()]`) is read and marked.
    typeLiteral() {
      const s = this.i;
      const name = this.typeName();
      if (name === null) return this.node('type', s, { name: '', attr: true });
      return this.node('type', s, { name });
    }

    typeName() {
      this.expect(91);
      const ns = this.i;
      let depth = 0;
      for (;;) {
        if (this.i >= this.n || this.i - ns > 512) this.err('type');
        const c = this.peek();
        if (c === 91) { depth++; this.i++; continue; }
        if (c === 93) { if (depth === 0) break; depth--; this.i++; continue; }
        if (c === 40) {
          // An attribute: `[Parameter(Mandatory = $true)]`.
          this.i++;
          const savedNl = this.nlws;
          this.nlws = true;
          try {
            this.ws(true);
            while (this.peek() !== 41) {
              if (this.i >= this.n) this.err('attribute');
              this.expr();
              this.ws(true);
              if (this.peek() === 61) { this.i++; this.ws(true); this.expr(); this.ws(true); }
              if (this.peek() === 44) { this.i++; this.ws(true); }
              else if (this.peek() !== 41) this.err('attribute');
            }
          } finally { this.nlws = savedNl; }
          this.i++;
          this.ws(true);
          this.expect(93);
          return null;
        }
        if (isNl(c)) this.err('type');
        this.i++;
      }
      const name = lower(this.src.slice(ns, this.i).replace(/\s+/g, ''));
      this.i++;
      return name;
    }

    // Member access, method calls, indexing, `++` / `--` after a value.
    postfix(x) {
      const s = x.s;
      for (;;) {
        const c = this.peek(), d = this.peek(1);
        if ((c === 46 && d !== 46) || (c === 58 && d === 58) || (c === 63 && d === 46)) {
          const stat = c === 58;
          const save = this.i;
          this.i += (stat || c === 63) ? 2 : 1;
          const name = this.memberName();
          if (!name) { this.i = save; return x; }
          if (this.peek() === 40) {
            const args = this.callArgs();
            x = this.node('invoke', s, { obj: x, name, args, stat });
          } else x = this.node('member', s, { obj: x, name, stat });
          continue;
        }
        if (c === 91 || (c === 63 && d === 91)) {
          this.i += c === 63 ? 2 : 1;
          const savedNl = this.nlws, savedComma = this.noComma;
          this.nlws = true;
          this.noComma = false;
          let ix;
          try { this.ws(true); ix = this.expr(); this.ws(true); } finally { this.nlws = savedNl; this.noComma = savedComma; }
          this.expect(93);
          x = this.node('index', s, { obj: x, x: ix });
          continue;
        }
        if ((c === 43 && d === 43) || (isDash(c) && isDash(d) && !isDash(this.peek(2)) && x.k !== 'num')) {
          this.i += 2;
          x = this.node('post', s, { op: c === 43 ? '++' : '--', x });
          continue;
        }
        return x;
      }
    }

    // A member's name: a word (ticks allowed), a string, a variable or a
    // parenthesised expression.
    memberName() {
      const s = this.i;
      const c = this.peek();
      if (isVarCh(c) || c === 96) {
        let raw = '';
        while (this.i < this.n) {
          const t = this.peek();
          if (t === 96 && this.i + 1 < this.n && !isNl(this.peek(1))) { raw += this.src[this.i + 1]; this.i += 2; continue; }
          if (!isVarCh(t)) break;
          raw += this.src[this.i];
          this.i++;
        }
        return this.node('mname', s, { v: raw });
      }
      if (isSQ(c) || isDQ(c)) return this.stringLit();
      if (c === 36 || c === 40) return this.primary();
      return null;
    }

    callArgs() {
      this.expect(40);
      const args = [];
      const savedNl = this.nlws, savedComma = this.noComma;
      this.nlws = true;
      this.noComma = true;
      try {
        this.ws(true);
        while (this.peek() !== 41) {
          if (this.i >= this.n) this.err('unclosed call');
          args.push(this.expr());
          this.ws(true);
          if (this.peek() === 44) { this.i++; this.ws(true); continue; }
          if (this.peek() !== 41) this.err('call arguments');
        }
      } finally { this.nlws = savedNl; this.noComma = savedComma; }
      this.i++;
      return args;
    }

    primary() {
      const s = this.i;
      const c = this.peek(), d = this.peek(1);
      if (c === 36) {
        if (d === 40) {
          this.i += 2;
          const body = this.statements(41);
          this.expect(41);
          return this.node('sub', s, { body });
        }
        return this.variable();
      }
      if (c === 64) {
        if (d === 40) {
          this.i += 2;
          const body = this.statements(41);
          this.expect(41);
          return this.node('arrsub', s, { body });
        }
        if (d === 123) return this.hashLit();
        if ((isSQ(d) || isDQ(d)) && this.hereStart()) return this.hereString();
        if (isVarCh(d)) { this.i++; const v = this.variable(true); return this.node('splat', s, { v }); }
        this.err('@');
      }
      if (isSQ(c) || isDQ(c)) return this.stringLit();
      if (c === 40) {
        this.i++;
        const savedNl = this.nlws, savedComma = this.noComma;
        this.nlws = true;
        this.noComma = false;
        let x;
        try {
          this.ws(true);
          if (this.peek() === 41) x = null;
          else {
            const w = this.word();
            x = (w && KEYWORDS.has(w) && w !== 'param') ? this.statement() : this.pipeline();
          }
          this.ws(true);
        } finally { this.nlws = savedNl; this.noComma = savedComma; }
        this.expect(41);
        return this.node('paren', s, { x });
      }
      if (c === 123) return this.scriptBlock();
      if (isDigit(c) || (c === 46 && isDigit(d))) {
        NUM_RE.lastIndex = this.i;
        const m = NUM_RE.exec(this.src);
        if (m) {
          const v = numLiteral(m[0]);
          if (v !== null) { this.i += m[0].length; return this.node('num', s, { v }); }
        }
      }
      this.err('expected a value');
      return null;
    }

    // `$name`, `$scope:name`, `${any name}`, `$$`, `$?`, `$^`, `$_`.
    variable(noDollar) {
      const s = noDollar ? this.i - 1 : this.i;
      if (!noDollar) this.expect(36);
      let raw;
      const c = this.peek();
      if (c === 123) {
        this.i++;
        raw = '';
        for (;;) {
          if (this.i >= this.n) this.err('unclosed ${');
          const t = this.peek();
          if (t === 125) break;
          if (t === 96 && this.i + 1 < this.n) { raw += this.src[this.i + 1]; this.i += 2; continue; }
          raw += this.src[this.i];
          this.i++;
          if (raw.length > 4096) this.err('long variable name');
        }
        this.i++;
      } else if (c === 36 || c === 63 || c === 94) {
        this.i++;
        raw = String.fromCharCode(c);
      } else {
        const ns = this.i;
        while (isVarCh(this.peek())) this.i++;
        if (this.peek() === 58 && this.peek(1) !== 58 && this.i > ns && isVarCh(this.peek(1))) {
          this.i++;
          while (isVarCh(this.peek()) || this.peek() === 63) this.i++;
        }
        if (this.i === ns) this.err('expected a variable');
        raw = this.src.slice(ns, this.i);
      }
      const name = lower(raw);
      const m = /^(global|script|local|private|using|env|variable|function|alias):(.*)$/s.exec(name);
      return this.node('var', s, { raw, scope: m ? m[1] : null, id: m ? m[2] : name });
    }

    hashLit() {
      const s = this.i;
      this.i += 2;
      const out = [];
      const savedNl = this.nlws, savedComma = this.noComma;
      this.nlws = false;
      this.noComma = false;
      try {
        for (;;) {
          this.ws(true);
          while (this.peek() === 59) { this.i++; this.ws(true); }
          if (this.peek() === 125) break;
          if (this.i >= this.n) this.err('unclosed @{');
          let key;
          const c = this.peek();
          if (isSQ(c) || isDQ(c) || c === 36 || c === 40 || isDigit(c)) key = this.unary();
          else {
            const ks = this.i;
            while (this.i < this.n && !endsWord(this.peek()) && this.peek() !== 61) this.i++;
            if (this.i === ks) this.err('hashtable key');
            key = this.node('str', ks, { v: this.src.slice(ks, this.i) });
          }
          this.ws(false);
          this.expect(61);
          this.ws(true);
          const value = this.statement();
          out.push({ key, value });
        }
      } finally { this.nlws = savedNl; this.noComma = savedComma; }
      this.expect(125);
      return this.node('hash', s, { items: out });
    }

    scriptBlock() {
      const s = this.i;
      this.expect(123);
      const savedNl = this.nlws, savedComma = this.noComma;
      this.nlws = false;
      this.noComma = false;
      let params = null, body;
      try {
        this.ws(true);
        // Attributes and `param(…)` first.
        const save = this.i;
        while (this.peek() === 91) { try { this.typeName(); this.ws(true); } catch (e) { if (!(e instanceof ParseError)) throw e; this.i = save; break; } }
        if (this.word() === 'param' && /^param\s*\(/i.test(this.src.slice(this.i, this.i + 32))) {
          this.i += 5;
          this.ws(true);
          params = this.paramList();
        } else this.i = save;
        body = this.statements(125);
      } finally { this.nlws = savedNl; this.noComma = savedComma; }
      this.expect(125);
      return this.node('sb', s, { params, body });
    }

    // ── Strings ──

    hereStart() {
      let j = this.i + 2;
      while (j < this.n && isSpaceCh(this.src.charCodeAt(j))) j++;
      return j >= this.n || isNl(this.src.charCodeAt(j));
    }

    stringLit() {
      const s = this.i;
      const c = this.peek();
      this.i++;
      const src = this.src;
      if (isSQ(c)) {
        let v = '';
        let from = this.i;
        for (;;) {
          // (A string that never closes read the rest of the text: that
          // is charged too, or a line of them each is a megabyte unclocked.)
          if (this.i >= this.n) { this.b.work(this.i - s); this.err('unclosed string'); }
          const t = src.charCodeAt(this.i);
          if (isSQ(t)) {
            v += src.slice(from, this.i);
            if (isSQ(src.charCodeAt(this.i + 1))) { v += src[this.i]; this.i += 2; from = this.i; continue; }
            this.i++;
            break;
          }
          this.i++;
        }
        this.b.work(this.i - s);
        return this.node('str', s, { v });
      }
      const parts = this.expandable((t) => isDQ(t), true);
      return this.node('xstr', s, { parts });
    }

    // The parts of an expandable string up to its end (`isEnd`), escapes
    // read, `$x` / `${x}` / `$(…)` as nodes. `dq`: a doubled quote is one.
    expandable(isEnd, dq) {
      const src = this.src;
      const parts = [];
      let lit = '';
      const i0 = this.i;
      let from = this.i;
      const cut = () => { lit += src.slice(from, this.i); };
      const flush = () => { cut(); if (lit) { parts.push(lit); lit = ''; } };
      for (;;) {
        if (this.i >= this.n) { this.b.work(this.i - i0); this.err('unclosed string'); }
        const t = src.charCodeAt(this.i);
        if (isEnd(t, this.i)) {
          if (dq && isDQ(src.charCodeAt(this.i + 1))) { cut(); lit += src[this.i]; this.i += 2; from = this.i; continue; }
          break;
        }
        if (t === 96 && this.i + 1 < this.n) { cut(); lit += escapeChar(src[this.i + 1]); this.i += 2; from = this.i; continue; }
        if (t === 36) {
          const d = src.charCodeAt(this.i + 1);
          if (d === 40) {
            flush();
            const ss = this.i;
            this.i += 2;
            const body = this.statements(41);
            this.expect(41);
            parts.push(this.node('sub', ss, { body }));
            from = this.i;
            continue;
          }
          if (isVarCh(d) || d === 123 || d === 63 || d === 94 || (d === 36)) {
            flush();
            parts.push(this.variable());
            from = this.i;
            continue;
          }
        }
        this.i++;
      }
      flush();
      this.i++;
      this.b.work(this.i - i0);
      return parts;
    }

    hereString() {
      const s = this.i;
      const q = this.peek(1);
      this.i += 2;
      while (isSpaceCh(this.peek())) this.i++;
      if (this.peek() === 13) this.i++;
      if (this.peek() === 10) this.i++;
      const src = this.src;
      // The end: a newline, then the quote and `@` at the start of a line.
      const atEnd = (t, j) => (t === 10 || t === 13) && (() => {
        let k = j + 1;
        if (t === 13 && src.charCodeAt(k) === 10) k++;
        return (isSQ(q) ? isSQ(src.charCodeAt(k)) : isDQ(src.charCodeAt(k))) && src.charCodeAt(k + 1) === 64;
      })();
      if (isSQ(q)) {
        const from = this.i;
        // No closing line after a point where a search found none: an
        // opener on every line would otherwise read the rest of the text
        // once a line.
        if (this.sqHereNone !== undefined && from >= this.sqHereNone) this.err('unclosed here-string');
        for (;;) {
          if (this.i >= this.n) { this.b.work(this.i - s); this.sqHereNone = from; this.err('unclosed here-string'); }
          if (atEnd(src.charCodeAt(this.i), this.i)) break;
          this.i++;
        }
        const v = src.slice(from, this.i);
        this.i += src.charCodeAt(this.i) === 13 && src.charCodeAt(this.i + 1) === 10 ? 4 : 3;
        this.b.work(this.i - s);
        return this.node('str', s, { v });
      }
      const parts = this.expandable(atEnd, false);
      this.i += src.charCodeAt(this.i - 1) === 13 && src.charCodeAt(this.i) === 10 ? 3 : 2;
      return this.node('xstr', s, { parts });
    }
  }

  // A backtick escape in an expandable string or a bare word (Windows
  // PowerShell 5.1: no `e, no `u{…}).
  function escapeChar(c) {
    switch (c) {
      case '0': return '\0';
      case 'a': return '\x07';
      case 'b': return '\b';
      case 'f': return '\f';
      case 'n': return '\n';
      case 'r': return '\r';
      case 't': return '\t';
      case 'v': return '\v';
      default: return c;
    }
  }

  function numLiteral(t) {
    if (t.length > 64) return null;
    let m = /^0x([0-9a-f]+)([lu]|kb|mb|gb|tb|pb)?$/i.exec(t);
    if (m) {
      if (m[1].length > 13) return null;
      let n = parseInt(m[1], 16);
      if (m[1].length === 8 && !m[2] && n > 0x7FFFFFFF) n -= 0x100000000;
      return n * mult(m[2] && m[2].length === 2 ? m[2] : '');
    }
    m = /^0b([01]+)$/i.exec(t);
    if (m) return m[1].length > 52 ? null : parseInt(m[1], 2);
    let body = t, sfx = '';
    const two = t.slice(-2).toLowerCase();
    if (/^[kmgtp]b$/.test(two)) { body = t.slice(0, -2); sfx = two; } else if (/[dl]$/i.test(t)) body = t.slice(0, -1);
    const n = Number(body);
    if (!Number.isFinite(n)) return null;
    return n * mult(sfx);
  }

  // A program, counted against the budget's memory (its tree). A program
  // that does not read at all is null.
  function parseProgram(src, budget) {
    const p = new Parser(src, budget);
    let prog;
    try {
      prog = p.program();
    } catch (e) {
      if (e instanceof ParseError || isStackError(e)) return null;
      throw e;
    }
    prog.src = src;
    prog.opaques = p.opaques || 0;
    return prog;
  }

  // ── What a Windows PowerShell 5.1 session has before the script runs ──

  // Environment variables with the same value on every installation (the
  // ones obfuscators index into). The rest (TEMP, USERNAME, …) are unknown.
  const ENV_DEFAULTS = {
    comspec: 'C:\\Windows\\system32\\cmd.exe', public: 'C:\\Users\\Public', windir: 'C:\\Windows', systemroot: 'C:\\Windows',
    programdata: 'C:\\ProgramData', allusersprofile: 'C:\\ProgramData', programfiles: 'C:\\Program Files',
    'programfiles(x86)': 'C:\\Program Files (x86)', programw6432: 'C:\\Program Files',
    commonprogramfiles: 'C:\\Program Files\\Common Files', 'commonprogramfiles(x86)': 'C:\\Program Files (x86)\\Common Files',
    commonprogramw6432: 'C:\\Program Files\\Common Files', systemdrive: 'C:', homedrive: 'C:', os: 'Windows_NT',
    pathext: '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC', processor_architecture: 'AMD64',
    driverdata: 'C:\\Windows\\System32\\Drivers\\DriverData',
  };

  // Automatic and preference variables, with their default values where
  // they are the same everywhere (UNKNOWN where they are not). Every name
  // is listed, so a wildcard (`Get-Variable '*mdr*'`) matches what it
  // matches in a real session.
  const UNKNOWN = Object.freeze({ t: 'unk', node: null });
  const AUTO_VARS = new Map(Object.entries({
    '$': UNKNOWN, '?': true, '^': UNKNOWN, args: UNKNOWN, confirmpreference: 'High', consolefilename: '',
    debugpreference: 'SilentlyContinue', error: UNKNOWN, erroractionpreference: 'Continue', errorview: 'NormalView',
    executioncontext: null, false: false, formatenumerationlimit: 4, home: UNKNOWN, host: UNKNOWN,
    informationpreference: 'SilentlyContinue', input: UNKNOWN, maximumaliascount: 4096, maximumdrivecount: 4096,
    maximumerrorcount: 256, maximumfunctioncount: 4096, maximumhistorycount: 4096, maximumvariablecount: 4096,
    myinvocation: UNKNOWN, nestedpromptlevel: 0, null: null, outputencoding: UNKNOWN, pid: UNKNOWN, profile: UNKNOWN,
    progresspreference: 'Continue', psboundparameters: UNKNOWN, pscommandpath: UNKNOWN, psculture: UNKNOWN,
    psdefaultparametervalues: UNKNOWN, psemailserver: null, pshome: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0',
    psscriptroot: UNKNOWN, pssessionapplicationname: 'wsman',
    pssessionconfigurationname: 'http://schemas.microsoft.com/powershell/Microsoft.PowerShell', pssessionoption: UNKNOWN,
    psuiculture: UNKNOWN, psversiontable: UNKNOWN, pwd: UNKNOWN, shellid: 'Microsoft.PowerShell', stacktrace: UNKNOWN,
    true: true, verbosepreference: 'SilentlyContinue', warningpreference: 'Continue', whatifpreference: false,
  }));
  // The names as Get-Variable writes them.
  const AUTO_NAMES = ['$', '?', '^', 'args', 'ConfirmPreference', 'ConsoleFileName', 'DebugPreference', 'Error',
    'ErrorActionPreference', 'ErrorView', 'ExecutionContext', 'false', 'FormatEnumerationLimit', 'HOME', 'Host',
    'InformationPreference', 'input', 'MaximumAliasCount', 'MaximumDriveCount', 'MaximumErrorCount', 'MaximumFunctionCount',
    'MaximumHistoryCount', 'MaximumVariableCount', 'MyInvocation', 'NestedPromptLevel', 'null', 'OutputEncoding', 'PID',
    'PROFILE', 'ProgressPreference', 'PSBoundParameters', 'PSCommandPath', 'PSCulture', 'PSDefaultParameterValues',
    'PSEmailServer', 'PSHOME', 'PSScriptRoot', 'PSSessionApplicationName', 'PSSessionConfigurationName', 'PSSessionOption',
    'PSUICulture', 'PSVersionTable', 'PWD', 'ShellId', 'StackTrace', 'true', 'VerbosePreference', 'WarningPreference',
    'WhatIfPreference'];
  // Read by name but not listed by Get-Variable at a script's top level.
  const EXTRA_VARS = new Map(Object.entries({ psedition: 'Desktop', ofs: ' ' }));

  // Aliases and the commands they stand for (Windows PowerShell 5.1).
  const ALIASES = new Map(Object.entries({
    '?': 'where-object', '%': 'foreach-object', foreach: 'foreach-object', where: 'where-object', iex: 'invoke-expression',
    icm: 'invoke-command', echo: 'write-output', write: 'write-output', sv: 'set-variable', set: 'set-variable',
    gv: 'get-variable', nv: 'new-variable', clv: 'clear-variable', rv: 'remove-variable', gci: 'get-childitem',
    ls: 'get-childitem', dir: 'get-childitem', gi: 'get-item', si: 'set-item', ni: 'new-item', sal: 'set-alias',
    nal: 'new-alias', gal: 'get-alias', iwr: 'invoke-webrequest', curl: 'invoke-webrequest', wget: 'invoke-webrequest',
    irm: 'invoke-restmethod', saps: 'start-process', start: 'start-process', select: 'select-object', sort: 'sort-object',
    gcm: 'get-command', gc: 'get-content', cat: 'get-content', type: 'get-content', sc: 'set-content', sleep: 'start-sleep',
    gu: 'get-unique', measure: 'measure-object', ipmo: 'import-module', ri: 'remove-item', rm: 'remove-item',
    del: 'remove-item', erase: 'remove-item', rd: 'remove-item', rmdir: 'remove-item', cp: 'copy-item', copy: 'copy-item',
    cpi: 'copy-item', mv: 'move-item', move: 'move-item', mi: 'move-item', ii: 'invoke-item', gwmi: 'get-wmiobject',
    iwmi: 'invoke-wmimethod', gp: 'get-itemproperty', sp: 'set-itemproperty', tee: 'tee-object', group: 'group-object',
    oh: 'out-host', ogv: 'out-gridview', kill: 'stop-process', spps: 'stop-process', ps: 'get-process', gps: 'get-process',
    cd: 'set-location', sl: 'set-location', chdir: 'set-location', pwd: 'get-location', gl: 'get-location', cls: 'clear-host',
    clear: 'clear-host', h: 'get-history', history: 'get-history', r: 'invoke-history', ihy: 'invoke-history',
    sajb: 'start-job', gjb: 'get-job', rcjb: 'receive-job', wjb: 'wait-job', ft: 'format-table', fl: 'format-list',
    fw: 'format-wide', gm: 'get-member', sls: 'select-string', rni: 'rename-item', ren: 'rename-item', diff: 'compare-object',
    compare: 'compare-object', epcsv: 'export-csv', ipcsv: 'import-csv', rvpa: 'resolve-path', cvpa: 'convert-path',
  }));

  // The cmdlets a name with wildcards (`Get-Command '*ke-E*on'`) is matched
  // against: Windows PowerShell 5.1's core modules. A wildcard that matches
  // one of them and nothing else is that command.
  const CMDLETS = ('Add-Content Add-History Add-Member Add-Type Clear-Content Clear-History Clear-Item Clear-ItemProperty Clear-Variable '
    + 'Compare-Object Convert-Path ConvertFrom-Csv ConvertFrom-Json ConvertFrom-SecureString ConvertFrom-StringData ConvertTo-Csv '
    + 'ConvertTo-Html ConvertTo-Json ConvertTo-SecureString ConvertTo-Xml Copy-Item Copy-ItemProperty Debug-Process Disable-PSBreakpoint '
    + 'Enable-PSBreakpoint Enter-PSSession Exit-PSSession Export-Alias Export-Clixml Export-Csv Export-FormatData Export-ModuleMember '
    + 'Export-PSSession ForEach-Object Format-Custom Format-Hex Format-List Format-Table Format-Wide Get-Alias Get-ChildItem '
    + 'Get-Clipboard Get-Command Get-Content Get-Credential Get-Culture Get-Date Get-Event Get-EventSubscriber Get-ExecutionPolicy '
    + 'Get-FileHash Get-FormatData Get-Help Get-History Get-Host Get-Item Get-ItemProperty Get-ItemPropertyValue Get-Job '
    + 'Get-Location Get-Member Get-Module Get-PfxCertificate Get-Process Get-PSBreakpoint Get-PSCallStack Get-PSDrive '
    + 'Get-PSProvider Get-PSSession Get-Random Get-Runspace Get-TimeZone Get-TraceSource Get-TypeData Get-UICulture Get-Unique '
    + 'Get-Variable Get-WmiObject Get-CimInstance Group-Object Import-Alias Import-Clixml Import-Csv Import-LocalizedData '
    + 'Import-Module Import-PSSession Invoke-Command Invoke-Expression Invoke-History Invoke-Item Invoke-RestMethod '
    + 'Invoke-WebRequest Invoke-WmiMethod Invoke-CimMethod Join-Path Measure-Command Measure-Object Move-Item Move-ItemProperty '
    + 'New-Alias New-Event New-Item New-ItemProperty New-Module New-ModuleManifest New-Object New-PSDrive New-PSSession '
    + 'New-PSSessionOption New-Service New-TimeSpan New-Variable Out-Default Out-File Out-GridView Out-Host Out-Null Out-Printer '
    + 'Out-String Pop-Location Push-Location Read-Host Receive-Job Register-EngineEvent Register-ObjectEvent Remove-Alias '
    + 'Remove-Event Remove-Item Remove-ItemProperty Remove-Job Remove-Module Remove-PSBreakpoint Remove-PSDrive '
    + 'Remove-PSSession Remove-Variable Remove-WmiObject Rename-Item Rename-ItemProperty Resolve-Path Restart-Computer '
    + 'Restart-Service Select-Object Select-String Select-Xml Send-MailMessage Set-Alias Set-Clipboard Set-Content Set-Date '
    + 'Set-ExecutionPolicy Set-Item Set-ItemProperty Set-Location Set-PSBreakpoint Set-PSDebug Set-Service Set-StrictMode '
    + 'Set-TraceSource Set-Variable Set-WmiInstance Sort-Object Split-Path Start-BitsTransfer Start-Job Start-Process '
    + 'Start-Service Start-Sleep Start-Transcript Stop-Computer Stop-Job Stop-Process Stop-Service Stop-Transcript '
    + 'Tee-Object Test-Connection Test-Path Trace-Command Unblock-File Unregister-Event Update-FormatData Update-Help '
    + 'Update-List Update-TypeData Wait-Event Wait-Job Wait-Process Where-Object Write-Debug Write-Error Write-EventLog '
    + 'Write-Host Write-Information Write-Output Write-Progress Write-Verbose Write-Warning').split(' ');

  // The text of a string method referred to without calling it
  // (`''.Insert`, `"".("insert")`): its overloads as Windows PowerShell 5.1
  // writes them. Obfuscators index into it.
  const METHOD_TEXT = new Map(Object.entries({
    insert: 'string Insert(int startIndex, string value)',
    chars: 'char Chars(int index) {get;}',
    normalize: 'string Normalize(), string Normalize(System.Text.NormalizationForm normalizationForm)',
    tolowerinvariant: 'string ToLowerInvariant()',
    toupperinvariant: 'string ToUpperInvariant()',
    getenumerator: 'System.CharEnumerator GetEnumerator(), System.Collections.Generic.IEnumerator[char] IEnumerable[char].GetEnumerator(), System.Collections.IEnumerator IEnumerable.GetEnumerator()',
    gethashcode: 'int GetHashCode()',
    gettype: 'type GetType()',
    gettypecode: 'System.TypeCode GetTypeCode(), System.TypeCode IConvertible.GetTypeCode()',
  }));

  // [Runtime.InteropServices.Marshal].GetMembers(), the first six, in the
  // order .NET Framework 4 lists them (Invoke-Obfuscation's SecureString
  // launcher indexes into them for the PtrToString* methods).
  const MARSHAL_MEMBERS = ['PtrToStringAnsi', 'PtrToStringAnsi', 'PtrToStringUni', 'PtrToStringAuto', 'PtrToStringUni', 'PtrToStringAuto'];

  // Common parameters that store a command's output, errors or input in a
  // variable (by unambiguous prefix).
  const OUT_VARIABLE_PARAMS = /^(?:outv(?:a(?:r(?:i(?:a(?:b(?:le?)?)?)?)?)?)?|ov|errorv(?:a(?:r(?:i(?:a(?:b(?:le?)?)?)?)?)?)?|ev|warningv(?:a(?:r(?:i(?:a(?:b(?:le?)?)?)?)?)?)?|wv|informationv(?:a(?:r(?:i(?:a(?:b(?:le?)?)?)?)?)?)?|iv|pipelinev(?:a(?:r(?:i(?:a(?:b(?:le?)?)?)?)?)?)?|pv)$/; /* safeRegex: builtin */

  // Static methods a script may take without calling (`[Marshal]::
  // ([Marshal].GetMembers()[2].Name).Invoke(…)`).
  const STATIC_METHODS = new Set(['runtime.interopservices.marshal::ptrtostringauto', 'runtime.interopservices.marshal::ptrtostringuni',
    'runtime.interopservices.marshal::ptrtostringansi', 'runtime.interopservices.marshal::ptrtostringbstr',
    'runtime.interopservices.marshal::securestringtobstr', 'runtime.interopservices.marshal::securestringtoglobalallocunicode',
    'runtime.interopservices.marshal::securestringtoglobalallocansi', 'convert::frombase64string', 'string::join', 'string::concat',
    'string::format', 'char::convertfromutf32', 'management.automation.scriptblock::create', 'text.encoding::getencoding']);

  // `[Type]` names, lower-cased, without `System.`: the canonical name.
  const TYPE_ALIASES = new Map(Object.entries({
    int: 'int32', long: 'int64', short: 'int16', ushort: 'uint16', uint: 'uint32', ulong: 'uint64', bool: 'boolean',
    float: 'single', hashtable: 'collections.hashtable', scriptblock: 'management.automation.scriptblock',
    regex: 'text.regularexpressions.regex', securestring: 'security.securestring', array: 'array', object: 'object',
    pscustomobject: 'management.automation.pscustomobject', psobject: 'management.automation.psobject',
    'management.automation.psobject': 'management.automation.psobject', xml: 'xml.xmldocument', wmiclass: 'management.managementclass',
    psvariable: 'management.automation.psvariable', type: 'type', void: 'void', ref: 'ref', datetime: 'datetime', guid: 'guid', uri: 'uri',
    sbyte: 'sbyte', byte: 'byte', char: 'char', string: 'string', double: 'double', decimal: 'decimal', single: 'single',
    'text.encoding': 'text.encoding', convert: 'convert', math: 'math', environment: 'environment',
  }));

  function normType(name) {
    let n = lower(name);
    if (n.startsWith('system.')) n = n.slice(7);
    return TYPE_ALIASES.get(n) || n;
  }

  const DISPLAY_TYPES = new Map(Object.entries({
    string: 'System.String', char: 'System.Char', int32: 'System.Int32', byte: 'System.Byte', 'text.encoding': 'System.Text.Encoding',
    convert: 'System.Convert', 'management.automation.scriptblock': 'System.Management.Automation.ScriptBlock',
  }));

  // ── Helpers ─────────────────────────────────────────────────────────────

  function scalarStrSafe(v) {
    try { return isT(v, 'arr') ? null : scalarStr(v); } catch (e) { if (e === FAIL) return null; throw e; }
  }

  // A PowerShell wildcard (`*`, `?`, `[a-z]`, a backtick escaping the
  // next character) against `s`. Greedy with one remembered star: each
  // star retried from the next character, which bounds a match to
  // |s| × |p| steps, charged.
  function wildMatch(s, p, icase, budget) {
    if (p.length > 4096) throw FAIL;
    if (icase) { s = s.toLowerCase(); p = p.toLowerCase(); }
    const toks = [];
    for (let i = 0; i < p.length; i++) {
      const c = p[i];
      if (c === '`' && i + 1 < p.length) { toks.push({ lit: p[++i] }); continue; }
      if (c === '*') { if (!toks.length || !toks[toks.length - 1].star) toks.push({ star: true }); continue; }
      if (c === '?') { toks.push({ any: true }); continue; }
      if (c === '[') {
        const e = p.indexOf(']', i + 1);
        if (e > i + 1 && e - i <= 64) { toks.push({ set: p.slice(i + 1, e) }); i = e; continue; }
      }
      toks.push({ lit: c });
    }
    const one = (t, ch) => {
      if (t.any) return true;
      if (t.lit !== undefined) return t.lit === ch;
      const set = t.set;
      for (let k = 0; k < set.length; k++) {
        if (set[k + 1] === '-' && k + 2 < set.length) { if (ch >= set[k] && ch <= set[k + 2]) return true; k += 2; continue; }
        if (set[k] === ch) return true;
      }
      return false;
    };
    if (budget) budget.work(Math.min(s.length * (toks.length + 1), 1 << 26) >>> 4);
    if (s.length * (toks.length + 1) > (1 << 26)) throw FAIL;
    let si = 0, ti = 0, starT = -1, starS = 0;
    while (si < s.length) {
      if (ti < toks.length && toks[ti].star) { starT = ti++; starS = si; continue; }
      if (ti < toks.length && one(toks[ti], s[si])) { si++; ti++; continue; }
      if (starT < 0) return false;
      ti = starT + 1;
      si = ++starS;
    }
    while (ti < toks.length && toks[ti].star) ti++;
    return ti === toks.length;
  }

  // Capturing groups in a (translated) pattern.
  function countGroups(src) {
    let n = 0, inClass = false;
    for (let i = 0; i < src.length; i++) {
      const c = src[i];
      if (c === '\\') { i++; continue; }
      if (inClass) { if (c === ']') inClass = false; continue; }
      if (c === '[') { inClass = true; continue; }
      if (c === '(' && src[i + 1] !== '?') n++;
    }
    return n;
  }

  // A .NET replacement pattern for one match: `$$`, `$&`, `$0`..`$99` (the
  // longest number that names a group), `${n}`, `` $` ``, `$'`, `$+`, `$_`.
  function expandNetReplacement(r, m, s, b, groups) {
    if (r.indexOf('$') < 0) return r;
    let out = '';
    for (let i = 0; i < r.length; i++) {
      const c = r[i];
      if (c !== '$' || i + 1 >= r.length) { out += c; continue; }
      const d = r[i + 1];
      let piece = null, skip = 1;
      if (d === '$') piece = '$';
      else if (d === '&') piece = m[0];
      else if (d === '`') piece = s.slice(0, m.index);
      else if (d === "'") piece = s.slice(m.index + m[0].length);
      else if (d === '_') piece = s;
      else if (d === '+') piece = groups ? (m[groups] || '') : m[0];
      else if (d === '{') {
        const w = r.slice(i + 2, i + 34).indexOf('}');
        const e = w < 0 ? -1 : i + 2 + w;
        const name = e > 0 ? r.slice(i + 2, e) : '';
        if (/^\d{1,2}$/.test(name) && +name <= groups) { piece = m[+name] || ''; skip = e - i; }
        else if (e > 0 && name && !/^\d+$/.test(name)) throw FAIL;   // a named group: not translated
      } else if (d >= '0' && d <= '9') {
        let k = i + 1, num = -1, len = 0;
        while (k < r.length && r[k] >= '0' && r[k] <= '9' && k - i <= 2) {
          const x = +r.slice(i + 1, k + 1);
          if (x <= groups) { num = x; len = k - i; }
          k++;
        }
        if (num >= 0) { piece = m[num] || ''; skip = len; }
      }
      if (piece === null) { out += c; continue; }
      if (out.length + piece.length > b.maxString) throw FAIL;
      out += piece;
      i += skip;
    }
    b.work(out.length);
    return out;
  }

  // ── Bytes and text ──

  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const B64_INDEX = (() => { const t = new Int16Array(128).fill(-1); for (let i = 0; i < 64; i++) t[B64.charCodeAt(i)] = i; return t; })();

  // [Convert]::FromBase64String: white space ignored, `=` padding at the
  // end only; anything else is a FormatException (unknown).
  function fromBase64(s) {
    let n = 0;
    const len = s.length;
    const out = new Uint8Array(Math.floor(len * 3 / 4) + 3);
    let buf = 0, bits = 0, o = 0, pad = 0;
    for (let i = 0; i < len; i++) {
      const c = s.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) continue;
      if (c === 61) { pad++; continue; }
      if (pad || c > 127) return null;
      const v = B64_INDEX[c];
      if (v < 0) return null;
      n++;
      buf = ((buf << 6) | v) & 0xFFFFFF;
      bits += 6;
      if (bits >= 8) { bits -= 8; out[o++] = (buf >> bits) & 255; }
    }
    if ((n + pad) % 4 !== 0 || pad > 2) return null;
    return out.subarray(0, o);
  }

  // Written a chunk of character codes at a time, not four characters
  // at a time (a string piece each: see ScriptEval.TextBuf).
  function toBase64(b) {
    const out = new ScriptEval.TextBuf();
    const codes = new Uint16Array(8192);
    let k = 0;
    const put = (c) => { codes[k++] = c; if (k === codes.length) { out.add(String.fromCharCode.apply(null, codes)); k = 0; } };
    for (let i = 0; i < b.length; i += 3) {
      const x = b[i], y = b[i + 1], z = b[i + 2];
      put(B64.charCodeAt(x >> 2));
      put(B64.charCodeAt(((x & 3) << 4) | ((y || 0) >> 4)));
      put(i + 1 < b.length ? B64.charCodeAt(((y & 15) << 2) | ((z || 0) >> 6)) : 61);
      put(i + 2 < b.length ? B64.charCodeAt(z & 63) : 61);
    }
    if (k) out.add(String.fromCharCode.apply(null, codes.subarray(0, k)));
    return out.text();
  }

  // Windows-1252 at 0x80..0x9F (the rest is Latin-1): Encoding.Default on
  // an English Windows.
  const CP1252 = [0x20AC, 0x81, 0x201A, 0x192, 0x201E, 0x2026, 0x2020, 0x2021, 0x2C6, 0x2030, 0x160, 0x2039, 0x152, 0x8D, 0x17D, 0x8F,
    0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x2DC, 0x2122, 0x161, 0x203A, 0x153, 0x9D, 0x17E, 0x178];

  // Bytes to text as a .NET Encoding's GetString does.
  function decodeBytes(b, enc) {
    switch (enc) {
      case 'utf8': return new TextDecoder('utf-8', { ignoreBOM: true }).decode(b);
      case 'ascii': { let s = ''; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, Array.from(b.subarray(i, i + 8192), x => (x < 128 ? x : 63))); return s; }
      case 'latin1': return latin1(b);
      case 'cp1252': { let s = ''; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, Array.from(b.subarray(i, i + 8192), x => (x >= 0x80 && x < 0xA0 ? CP1252[x - 0x80] : x))); return s; }
      case 'unicode': case 'bigendianunicode': {
        const be = enc === 'bigendianunicode';
        const n = b.length >> 1;
        const codes = new Uint16Array(n);
        for (let i = 0; i < n; i++) codes[i] = be ? (b[2 * i] << 8) | b[2 * i + 1] : b[2 * i] | (b[2 * i + 1] << 8);
        let s = '';
        for (let i = 0; i < n; i += 8192) s += String.fromCharCode.apply(null, codes.subarray(i, i + 8192));
        return (b.length & 1) ? s + '\uFFFD' : s;
      }
      case 'utf32': {
        // Code points a chunk at a time, not a string per character.
        let s = '';
        const cps = [];
        for (let i = 0; i + 3 < b.length; i += 4) {
          const cp = (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
          cps.push(cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF) ? cp : 0xFFFD);
          if (cps.length === 8192) { s += String.fromCodePoint.apply(null, cps); cps.length = 0; }
        }
        if (cps.length) s += String.fromCodePoint.apply(null, cps);
        return s;
      }
      default: throw FAIL;
    }
  }

  function encodeText(s, enc) {
    switch (enc) {
      case 'utf8': return new TextEncoder().encode(s);
      case 'ascii': { const out = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[i] = c < 128 ? c : 63; } return out; }
      case 'latin1': { const out = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[i] = c < 256 ? c : 63; } return out; }
      case 'cp1252': {
        const out = new Uint8Array(s.length);
        for (let i = 0; i < s.length; i++) {
          const c = s.charCodeAt(i);
          if (c < 0x80 || (c >= 0xA0 && c < 0x100)) out[i] = c;
          else { const k = CP1252.indexOf(c); out[i] = k >= 0 ? 0x80 + k : 63; }
        }
        return out;
      }
      case 'unicode': case 'bigendianunicode': {
        const out = new Uint8Array(s.length * 2);
        const be = enc === 'bigendianunicode';
        for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[2 * i + (be ? 1 : 0)] = c & 255; out[2 * i + (be ? 0 : 1)] = c >> 8; }
        return out;
      }
      default: throw FAIL;
    }
  }

  const ENCODINGS = new Map(Object.entries({
    utf8: ['utf8', 'System.Text.UTF8Encoding'], ascii: ['ascii', 'System.Text.ASCIIEncoding'], unicode: ['unicode', 'System.Text.UnicodeEncoding'],
    bigendianunicode: ['bigendianunicode', 'System.Text.UnicodeEncoding'], utf32: ['utf32', 'System.Text.UTF32Encoding'],
    default: ['cp1252', 'System.Text.SBCSCodePageEncoding'], latin1: ['latin1', 'System.Text.Latin1Encoding'],
  }));
  // Encoding.GetEncoding(name or code page).
  const CODE_PAGES = new Map(Object.entries({
    65001: 'utf8', 'utf-8': 'utf8', utf8: 'utf8', 20127: 'ascii', 'us-ascii': 'ascii', ascii: 'ascii', 1200: 'unicode', 'utf-16': 'unicode',
    'utf-16le': 'unicode', unicode: 'unicode', 1201: 'bigendianunicode', 'utf-16be': 'bigendianunicode', 12000: 'utf32', 'utf-32': 'utf32',
    28591: 'latin1', 'iso-8859-1': 'latin1', latin1: 'latin1', 1252: 'cp1252', 'windows-1252': 'cp1252',
  }));
  const encodingObj = (key) => { const e = ENCODINGS.get(key); return born({ t: 'obj', cls: 'encoding', enc: e[0], str: e[1] }); };

  // A stream reader's text: a byte-order mark picks the encoding and is
  // dropped (StreamReader's default), else the reader's encoding.
  function readerText(b, enc) {
    if (b[0] === 0xEF && b[1] === 0xBB && b[2] === 0xBF) return decodeBytes(b.subarray(3), 'utf8');
    if (b[0] === 0xFF && b[1] === 0xFE) return decodeBytes(b.subarray(2), 'unicode');
    if (b[0] === 0xFE && b[1] === 0xFF) return decodeBytes(b.subarray(2), 'bigendianunicode');
    return decodeBytes(b, enc || 'utf8');
  }

  // Deflate (raw) or gzip, at most `cap` bytes out: the input goes in
  // 1 KiB at a time, so a bomb stops within a megabyte of the cap. What
  // each piece of input produces is charged as it is produced: its work,
  // the memory it holds until the inflate ends, and as churn (a script
  // that inflates a bomb in a loop drops megabytes a pass); the clock is
  // read after every piece.
  //
  // Input that failed once (past the cap, or not a stream) fails again
  // without being inflated: a loop that inflates the same bomb on every
  // pass would otherwise make and drop megabytes a pass.
  function inflate(bytes, gzip, cap, budget) {
    if (typeof pako === 'undefined' || !pako.Inflate) throw FAIL;
    budget.work(bytes.length);
    let h1 = 0x811c9dc5, h2 = 7;
    for (let i = 0; i < bytes.length; i++) { h1 = Math.imul(h1 ^ bytes[i], 16777619); h2 = (Math.imul(h2, 31) + bytes[i]) | 0; }
    const key = (gzip ? 'g' : 'd') + bytes.length + ':' + (h1 >>> 0) + ':' + (h2 >>> 0) + ':' + cap;
    if (!budget.inflateFailed) budget.inflateFailed = new Set();
    if (budget.inflateFailed.has(key)) throw FAIL;
    try { return inflateOnce(bytes, gzip, cap, budget); } catch (e) {
      if (e === FAIL && budget.inflateFailed.size < 4096) budget.inflateFailed.add(key);
      throw e;
    }
  }

  function inflateOnce(bytes, gzip, cap, budget) {
    const inf = new pako.Inflate(gzip ? {} : { raw: true });
    const chunks = [];
    let n = 0, over = false;
    inf.onData = (c) => { n += c.length; if (n > cap) over = true; else chunks.push(c); };
    let ended = false;
    inf.onEnd = () => { ended = true; };
    const STEP = 1024;
    let held = 0;
    try {
      for (let i = 0; i < bytes.length && !ended && !over; i += STEP) {
        const before = n;
        inf.push(bytes.subarray(i, Math.min(i + STEP, bytes.length)), false);
        const made = n - before;
        budget.work(STEP * 4 + made);
        budget.churn(made);
        budget.hold(made);
        held += made;
        budget.check();
        if (inf.err) break;
      }
      if (over || inf.err) throw FAIL;
      const out = new Uint8Array(n);
      let o = 0;
      for (const c of chunks) { out.set(c, o); o += c.length; }
      return out;
    } finally {
      budget.release(held);
    }
  }

  // AES decryption with the script's key and IV (CBC unless the script
  // set ECB), PKCS#7 padding checked and removed as .NET does.
  function aesDecrypt(key, iv, data, mode, padding, budget) {
    if (typeof LoupeCipher === 'undefined') throw FAIL;
    if (!key || ![16, 24, 32].includes(key.length) || data.length % 16 || data.length > 4 * 1024 * 1024) throw FAIL;
    budget.work(data.length * 8);
    let out;
    if (mode === 'ecb') out = LoupeCipher.aesEcb(key, data, true, true);
    else if (mode !== 'cbc') throw FAIL;
    else {
      if (!iv || iv.length !== 16) throw FAIL;
      out = LoupeCipher.aesCbc(key, data, true, iv, true);
    }
    budget.check();
    if (!['pkcs7', 'ansix923', 'iso10126', 'zeros', 'none'].includes(padding)) throw FAIL;
    if (padding === 'pkcs7' || padding === 'ansix923' || padding === 'iso10126') {
      const p = out[out.length - 1];
      if (!out.length || p < 1 || p > 16) throw FAIL;
      if (padding === 'pkcs7') for (let i = out.length - p; i < out.length; i++) if (out[i] !== p) throw FAIL;
      out = out.subarray(0, out.length - p);
    }
    return out;
  }

  // ConvertTo-SecureString -Key: ConvertFrom-SecureString's output with a
  // key is a header, then Base64 of UTF-16 "2|<IV in Base64>|<hex of
  // AES-CBC ciphertext>"; the plain text is UTF-16.
  function secureStringPlain(s, keyBytes, budget) {
    const t = s.trim();
    // Base64, then UTF-16, then hexadecimal: the text read three times
    // over, charged before it is read.
    budget.work(t.length * 4);
    const head = '76492d1116743f0423413b16050a5345';
    if (!t.toLowerCase().startsWith(head)) throw FAIL;
    const inner = fromBase64(t.slice(head.length));
    if (!inner) throw FAIL;
    const parts = decodeBytes(inner, 'unicode').split('|');
    if (parts.length !== 3 || parts[0] !== '2') throw FAIL;
    const iv = fromBase64(parts[1]);
    if (!iv || !/^[0-9a-fA-F]*$/.test(parts[2]) || parts[2].length % 2) throw FAIL;
    const ct = new Uint8Array(parts[2].length / 2);
    budget.work(parts[2].length * 4);
    for (let i = 0; i < ct.length; i++) ct[i] = parseInt(parts[2].substr(2 * i, 2), 16);
    return decodeBytes(aesDecrypt(keyBytes, iv, ct, 'cbc', 'pkcs7', budget), 'unicode');
  }

  // A command name as written, reduced to what PowerShell looks up:
  // `C:\Windows\System32\cmd.exe` → `cmd`.
  function commandKey(name) {
    let n = lower(name.trim());
    const slash = Math.max(n.lastIndexOf('\\'), n.lastIndexOf('/'));
    if (slash >= 0) n = n.slice(slash + 1);
    return n.replace(/\.(?:exe|com|bat|cmd)$/, '');
  }

  // May a loop be left otherwise than at its own end or by a `throw`: a
  // `return` (K_RET), an `exit` (K_EXIT), a `break` or `continue` to a
  // label not its own (K_OTHER)? 0 when not. Read once per loop.
  function leavesEarly(st) {
    if (st.leaves !== undefined) return st.leaves;
    let out = 0, n = 0;
    const walk = (x) => {
      if (!x || typeof x !== 'object') return;
      if (++n > 20000) { out |= K_RET | K_OTHER; return; }
      if (Array.isArray(x)) { for (const y of x) walk(y); return; }
      if (x.k === 'sb' || x.k === 'fn') return;
      if (x.k === 'flow') {
        if (x.kw === 'return') out |= K_RET;
        if (x.kw === 'exit') out |= K_EXIT;
        if ((x.kw === 'break' || x.kw === 'continue') && x.label && x.label !== st.label) out |= K_OTHER;
      }
      for (const key in x) {
        if (key === 'val' || key === 'layers' || key === 'cache' || key === 'passArms') continue;
        const c = x[key];
        if (c && typeof c === 'object') walk(c);
      }
    };
    walk(st.body);
    st.leaves = out;
    return out;
  }

  // Does an arm only assign names (no command, no method call, no script
  // block, no write into an object)? Read once per arm, 4 096 nodes at
  // most.
  function plainPs(arm) {
    if (arm.plain !== undefined) return arm.plain;
    let ok = true, n = 0;
    const walk = (x) => {
      if (!ok || !x || typeof x !== 'object') return;
      if (++n > 4096) { ok = false; return; }
      if (Array.isArray(x)) { for (const y of x) walk(y); return; }
      if (x.k === 'cmd' || x.k === 'invoke' || x.k === 'sb' || x.k === 'fn' || x.k === 'catcharm') { ok = false; return; }
      if (x.k === 'assign') { const t = x.target && x.target.k === 'cast' ? x.target.x : x.target; if (!t || t.k !== 'var') { ok = false; return; } }
      if (x.k === 'post' || (x.k === 'un' && (x.op === '++' || x.op === '--'))) { if (!x.x || x.x.k !== 'var') { ok = false; return; } }
      for (const key in x) {
        if (key === 'val' || key === 'layers' || key === 'cache' || key === 'passArms' || key === 'armKinds' || key === 'plain') continue;
        const c = x[key];
        if (c && typeof c === 'object') walk(c);
      }
    };
    walk(arm);
    arm.plain = ok;
    return ok;
  }

  // Does a scope's statement list hold a `trap` (PowerShell takes it for
  // the whole scope, wherever it is written)? Read once per list.
  function hasTrap(list) {
    if (!Array.isArray(list)) return false;
    if (list.hasTrap !== undefined) return list.hasTrap;
    let t = false;
    const walk = (x, d) => {
      if (t || !x || typeof x !== 'object' || d > 64) return;
      if (Array.isArray(x)) { for (const y of x) walk(y, d + 1); return; }
      if (x.k === 'trap') { t = true; return; }
      if (x.k === 'sb' || x.k === 'fn' || x.k === 'pipe' || x.k === 'assign') return;
      for (const key of ['body', 'arms', 'alt', 'catches', 'fin', 'clauses', 'dflt']) if (x[key]) walk(x[key], d + 1);
    };
    walk(list, 0);
    list.hasTrap = t;
    return t;
  }

  // How an arm not run (`branchUnknown` past its depth) may leave the
  // list it is in, read from its text: a `break` / `continue`, a `return`
  // or `exit`, a `throw` or a label (`kindOf`). Read once per arm.
  // (A `catch` arm, and a call of one of the functions arms left, are
  // made each time they run: read on the code they run, which is the
  // script's, `armCode`.)
  const ARM_KINDS = new WeakMap();
  const armCode = (arm) => (arm.k === 'catcharm' && arm.body ? arm.body : arm.k === 'callfn' && arm.fn && arm.fn.body ? arm.fn.body : arm);
  function armKinds(arm0) {
    const arm = armCode(arm0);
    const had = ARM_KINDS.get(arm);
    if (had !== undefined) return had;
    let out = 0, n = 0;
    const walk = (x) => {
      if (!x || typeof x !== 'object') return;
      if (++n > 20000) { out = K_ALL; return; }
      if (Array.isArray(x)) { for (const y of x) walk(y); return; }
      if (x.k === 'sb' || x.k === 'fn') return;
      if (x.k === 'flow') {
        if (x.kw === 'return') out |= K_RET;
        else if (x.kw === 'exit') out |= K_EXIT;
        else if (x.kw === 'throw') out |= K_THROW;
        else if (x.label) out |= K_OTHER;
        else out |= x.kw === 'break' ? K_BRK : K_CONT;
      }
      for (const key in x) {
        if (key === 'val' || key === 'layers' || key === 'cache' || key === 'passArms' || key === 'armKinds') continue;
        const c = x[key];
        if (c && typeof c === 'object') walk(c);
      }
    };
    walk(arm);
    ARM_KINDS.set(arm, out);
    return out;
  }

  const FORGET_NAMES = new WeakMap(), FORGET_NAMES_C = new WeakMap();
  // A switch's passes as a loop on unknowns (`switchRest`), made once.
  const SWITCH_LOOPS = new WeakMap();

  // ── The evaluator ───────────────────────────────────────────────────────

  // What a statement, a pipeline or a command writes: its items in order,
  // and `unk` when an unknown number of unknown items was written too (a
  // command the evaluator does not know). `held`: the memory its items are
  // counted for.
  class Out {
    constructor() { this.a = []; this.unk = false; this.held = 0; }
  }

  // Scopes' variables and the arrays, hashtables and objects the model
  // makes, numbered as they are made (`born`): an arm puts back what it
  // changed in place only of what is older than it (`Vm.touch`), so what
  // an arm (a loop pass, a function call in one) makes and changes leaves
  // nothing to merge.
  let SERIAL = 0;
  const born = (o) => { o.born = ++SERIAL; return o; };

  // A copy-on-write view of a scope's variables, for a branch that may
  // not run (see `branchUnknown`).
  // A write to one is a write to the scope it views, for the loop
  // running now (`Vm.loop`).
  class ValueOverlay {
    constructor(base, vm) { this.base = base; this.own = new Map(); this.held = 0; this.vm = vm; this.born = vm ? ++SERIAL : 0; }
    get(k) { return this.own.has(k) ? this.own.get(k) : this.base.get(k); }
    has(k) { return this.own.has(k) || this.base.has(k); }
    set(k, v) { if (this.vm && this.vm.track) this.vm.trackVar(this, k); this.own.set(k, v); return this; }
    delete(k) { if (this.vm && this.vm.track) this.vm.trackVar(this, k); this.own.set(k, undefined); return true; }
    keys() { const ks = new Set(this.base.keys()); for (const k of this.own.keys()) ks.add(k); return ks.values(); }
  }

  // A scope's variables. Every write to them is seen by the loop running
  // now (`Vm.loop`), whoever makes it: an assignment, a function, a script
  // block, `iex`, Set-Variable. Numbered as they are made (`born`).
  class VarMap extends Map {
    constructor(vm) { super(); this.vm = vm || null; this.born = vm ? ++SERIAL : 0; }
    set(k, v) { if (this.vm && this.vm.track) this.vm.trackVar(this, k); return super.set(k, v); }
    delete(k) { if (this.vm && this.vm.track) this.vm.trackVar(this, k); return super.delete(k); }
  }

  // Control flow out of a statement list.
  const BREAK = Object.freeze({ brk: true });
  const EMPTY_BLOCK = { k: 'block', body: [] };
  // A function not known (too many an arm may have left: `branchUnknown`).
  const UNKNOWN_FN = Object.freeze({ name: '', unknownFn: true, calls: 0 });
  // An alias not known (`Vm.aliasOf`).
  const ALIAS_UNKNOWN = Object.freeze({ aliasUnknown: true });
  const CONTINUE = Object.freeze({ cont: true });

  // A scope: variables, functions, and the scope it was entered from
  // (PowerShell's scopes are dynamic: a function sees its caller's).
  const newScope = (parent, vm) => ({ vars: new VarMap(vm), fns: null, parent, root: !parent });

  // A loop is cut short only while this many steps are left (`loop`), and
  // leaves the rest of the script this many.
  const LOOP_MIN_STEPS = 20_000;
  const LOOP_RESERVE = 500_000;
  // A loop cut short follows at most this many of its writes, and makes
  // at most this many objects unknown (`Vm.loop`, `Vm.havoc`).
  const WRITES_MAX = 4096;
  const HAVOC_MAX = 200_000;
  const HAVOC_KINDS = new Set(['arr', 'hash', 'obj', 'bytes']);
  const HAVOC_NODE = Object.freeze({ k: 'var', id: '', s: 0, e: 0 });
  // Methods that do not change what they are called on (`callMethod`
  // notes the others for the arm running now, `touch`).
  const PURE_METHODS = new Set(['contains', 'containskey', 'containsvalue', 'indexof', 'lastindexof', 'item', 'tostring', 'getstring', 'getbytes', 'getchars', 'clone',
    'toarray', 'getvalue', 'equals', 'gethashcode', 'gettype', 'getbuffer', 'invoke', 'invokereturnasis', 'getnewclosure', 'foreach', 'where', 'getenumerator',
    'invokescript', 'newscriptblock', 'expandstring', 'getcommand', 'getcmdlet', 'getcommandname', 'get', 'createdecryptor', 'transformfinalblock', 'getnetworkcredential',
    'matches', 'match', 'ismatch', 'split']);
  // Passes of a loop on unknown values run as arms (`loopUnknown`), at most.
  const LOOP_PASSES = 16;
  // How an arm may leave the list it is in (`{ unknown: true, kinds }`):
  // a `break` or `continue` without a label, a `return`, an `exit`, a
  // `throw` (or an error that ends the statement in a `try`), another
  // way (a label, a way not known).
  const K_BRK = 1, K_CONT = 2, K_RET = 4, K_OTHER = 8, K_EXIT = 16, K_THROW = 32, K_ALL = 63, K_LEAVE = K_RET | K_OTHER | K_EXIT | K_THROW;
  const kindOf = (r) => (r.unknown ? (r.kinds || K_ALL) : r.label ? K_OTHER : r.brk ? K_BRK : r.cont ? K_CONT : r.ret ? K_RET : r.exit ? K_EXIT : r.thrown ? K_THROW : K_OTHER);

  class Vm {
    constructor(budget) {
      this.b = budget;
      this.depth = 0;               // the evaluator's own nesting (MAX_NEST)
      this.callDepth = 0;
      this.layerDepth = 0;
      this.layerStack = [];
      this.rootLayers = [];
      this.codeCache = new Map();
      this.regexCache = new Map();
      this.stopped = null;
      this.loopDepth = 0;
      this.specDepth = 0;
      this.loopsCut = 0;
      this.armsSkipped = 0;         // arms past the depth arms run to, not run (`branchUnknown`), and statements past MAX_NEST
      this.finDepth = 0;            // `try` statements with a `finally` running now
      this.freshDepth = 0;          // new sessions (`powershell -c`) running now
      this.track = null;            // what the loop running now writes (`loop`)
      this.thrown = 0;              // places that may have thrown (`mayThrow`)
      this.journal = null;          // the arm running now: the objects it changed in place (`touch`)
      this.tryDepth = 0;            // `try` blocks running now, in any function (`NetError`)
      this.traps = 0;               // scopes running now that hold a `trap` (`trapCheck`)
      this.global = newScope(null, this);
      this.env = new Map(Object.entries(ENV_DEFAULTS));
      this.envUnknown = new Set();  // environment variables set to something unknown
      this.aliasKeys = new Map();   // alias name → its key in a scope's `fns` (`setAlias`)
      this.resolved = [];           // names the evaluator resolved (de-ticked commands, members) for the novelty test
      this.assigned = new Set();    // variables the programs read so far set somewhere
      this.tainted = false;         // code the evaluator could not read ran (it may have set anything)
      this.voided = null;           // the node whose method returned nothing, last (`runPipe`)
      this.brkTargets = 0;          // loops and switches running now (`escapes`)
      this.unfollowed = 0;          // writes it could not follow (`opaque`, `assignTo`): a loop cut short stops on one
      this.resolvedChars = 0;
      this.currentProg = null;
    }

    // ── Memory (see script-eval.js) ──

    grow(old, v) {
      const d = sizeOf(v) - sizeOf(old);
      if (d > 0) { this.b.hold(d); return d; }
      return 0;
    }

    put(vars, k, v) {
      if (v && (typeof v === 'string' || typeof v === 'object')) {
        const d = this.grow(vars.get(k), v);
        if (d) vars.held = (vars.held || 0) + d;
        if (isT(v, 'arr')) this.own(v, vars, k);
      }
      vars.set(k, v);
    }

    // An array stored in a second place is shared: `+=` on it then copies
    // (as PowerShell does); one only a variable holds grows in place.
    own(arr, where, key) {
      if (arr.home === undefined) { arr.home = where; arr.key = key; } else if (arr.home !== where || arr.key !== key) arr.shared = true;
    }

    slots(n) { if (n > 0) this.b.hold(n * SLOT_BYTES); }

    // A new array of `a`: its slots and what they hold.
    newArr(a) {
      this.b.work(a.length);
      if (a.length > MAX_ARRAY) fail();
      this.slots(a.length + 8);
      let n = 0;
      for (let i = 0; i < a.length; i++) { const x = a[i]; if (x && (typeof x === 'string' || typeof x === 'object')) n += sizeOf(x); }
      if (n) this.b.hold(n);
      return born({ t: 'arr', a });
    }

    newBytes(b) {
      if (b.length > this.maxBytes()) fail();
      this.b.work(b.length >>> 2);
      this.b.hold(64 + b.length);
      return born({ t: 'bytes', b });
    }

    maxBytes() { return this.b.maxString * 4; }

    store(old, v) { this.grow(old, v); if (isT(v, 'arr')) v.shared = true; }

    tmp(v) {
      if (typeof v === 'string' ? v.length < 1024 : !(v && typeof v === 'object' && (v.t === 'part' || v.t === 'bytes'))) return 0;
      const n = sizeOf(v);
      if (n < 2048) return 0;
      this.b.hold(n);
      return n;
    }
    untmp(n) { if (n) this.b.release(n); }
    evHolding(h, node, scope) { try { return this.ev(node, scope); } finally { this.untmp(h); } }

    keepVal(v) { const n = sizeOf(v); if (n) this.b.hold(n); }

    same(a, v) {
      if (typeof a === 'string' && typeof v === 'string') {
        if (a.length !== v.length) return false;
        if (a.length > 256) this.b.work(a.length);
        return a === v;
      }
      if (a === v) return a !== 0 || 1 / a === 1 / v;
      return (a !== a && v !== v) || (isUnk(a) && isUnk(v));
    }

    emit(out, v) {
      if (!out || v === VOID) return;
      if (isUnk(v) && v.stream) { out.unk = true; return; }
      const it = items(v);
      if (it) {
        this.b.work(it.length);
        if (out.a.length + it.length > MAX_ARRAY) fail();
        const n = it.length * SLOT_BYTES;
        this.b.hold(n);
        out.held += n;
        for (let i = 0; i < it.length; i++) out.a.push(it[i]);
        return;
      }
      if (out.a.length >= MAX_ARRAY) fail();
      const n = SLOT_BYTES + sizeOf(v);
      this.b.hold(n);
      out.held += n;
      out.a.push(v);
    }

    // One item as it is (an array stays one array: Get-Variable -ValueOnly
    // writes the variable's own array).
    emitOne(out, v) {
      if (!out || v === VOID) return;
      if (out.a.length >= MAX_ARRAY) fail();
      const n = SLOT_BYTES + sizeOf(v);
      this.b.hold(n);
      out.held += n;
      out.a.push(v);
    }

    drop(out) { if (out && out.held) { this.b.release(out.held); out.held = 0; } }

    // What a pipeline's or a statement's output is as a value: nothing,
    // one item, or an array of them.
    collapse(out, node) {
      if (out.unk) { this.drop(out); return unk(node); }
      if (out.a.length === 0) { this.drop(out); return null; }
      if (out.a.length === 1) { this.drop(out); return out.a[0]; }
      // The items are already counted (`emit`); the array keeps them.
      out.held = 0;
      this.b.work(out.a.length);
      this.slots(8);
      return born({ t: 'arr', a: out.a });
    }

    // ── Objects an arm changes in place ──
    // An array, hashtable, byte array or .NET object about to change in
    // place: each arm running now (`runArm`) that it is older than notes
    // what it held, puts it back when the arm ends, and hands what it left
    // to the merge (`branchUnknown`), whoever made the change (the arm's
    // own statements, a function or a script block it called). Objects
    // are numbered as they are made where that is cheap (`stamp`); one
    // with no number is taken as older than any arm.

    touch(o) {
      if (!o || typeof o !== 'object' || Object.isFrozen(o)) return;
      // (For the loop or `try` running now: the objects it changed.)
      const w = this.track;
      if (w && !w.over && (o.born || 0) <= w.start && !w.objs.has(o)) { if (++w.n > WRITES_MAX) w.over = true; else w.objs.add(o); }
      if (!this.journal) return;
      for (let j = this.journal; j && (o.born || 0) <= j.start; j = j.parent) {
        if (j.saved.has(o)) break;
        j.saved.set(o, this.snapObj(o));
      }
    }

    // What an object holds now: its fields, and copies of its items, its
    // entries, its bytes (counted until the arm that keeps it ends).
    snapObj(o) {
      const s = { f: Object.assign({}, o), a: Array.isArray(o.a) ? o.a.slice() : null, m: o.m instanceof Map ? new Map(o.m) : null,
        b: o.b instanceof Uint8Array ? o.b.slice() : null, data: o.data instanceof Uint8Array ? o.data.slice() : null, held: 0 };
      const n = 1 + (s.a ? s.a.length : 0) + (s.m ? s.m.size : 0) + ((s.b ? s.b.length : 0) + (s.data ? s.data.length : 0)) / 16;
      this.b.work(n);
      s.held = OBJECT_BYTES + Math.ceil(n) * SLOT_BYTES;
      this.b.hold(s.held);
      return s;
    }

    // Put a state (`snapObj`) back into `o`, in place.
    unsnapObj(o, s) {
      const shared = o.shared;
      for (const k of Object.keys(o)) if (!(k in s.f)) delete o[k];
      Object.assign(o, s.f);
      // (An array a second place may hold now stays shared: `+=` copies it.)
      if (shared) o.shared = true;
      if (s.a) { const a = s.f.a; a.length = 0; for (let i = 0; i < s.a.length; i++) a.push(s.a[i]); }
      if (s.m) { const m = s.f.m; m.clear(); for (const [k, v] of s.m) m.set(k, v); }
      if (s.b) { if (s.f.b.length === s.b.length) s.f.b.set(s.b); else o.b = s.b.slice(); }
      if (s.data) { if (s.f.data.length === s.data.length) s.f.data.set(s.data); else o.data = s.data.slice(); }
    }

    // Two states of one object the same?
    sameObj(x, y) {
      if (x === y) return true;
      const kx = Object.keys(x.f), ky = Object.keys(y.f);
      if (kx.length !== ky.length) return false;
      for (const k of kx) {
        if (k === 'a' || k === 'm' || k === 'b' || k === 'data' || k === 'held') continue;
        if (!(k in y.f) || !this.same(x.f[k], y.f[k])) return false;
      }
      if (!x.a !== !y.a || !x.m !== !y.m || !x.b !== !y.b || !x.data !== !y.data) return false;
      if (x.a) { if (x.a.length !== y.a.length) return false; this.b.work(x.a.length); for (let i = 0; i < x.a.length; i++) if (!this.same(x.a[i], y.a[i])) return false; }
      if (x.m) {
        if (x.m.size !== y.m.size) return false;
        this.b.work(x.m.size);
        for (const [k, e] of x.m) { const f = y.m.get(k); if (!f || !this.same(e.k, f.k) || !this.same(e.v, f.v)) return false; }
      }
      for (const key of ['b', 'data']) {
        const p = x[key], q = y[key];
        if (!p) continue;
        if (p.length !== q.length) return false;
        this.b.work(p.length >>> 4);
        for (let i = 0; i < p.length; i++) if (p[i] !== q[i]) return false;
      }
      return true;
    }

    // States arms left of one object: the one they agree on; else, for an
    // array of the same length or a hashtable of the same keys, the
    // items or entries they agree on, the others not known; else null
    // (the object is not known).
    mergeObj(states) {
      const s0 = states[0];
      if (states.every(x => this.sameObj(s0, x))) return s0;
      const kind = s0.f.t;
      if ((kind !== 'arr' && kind !== 'hash') || states.some(x => x.f.t !== kind)) return null;
      for (const x of states) {
        for (const k of Object.keys(s0.f)) {
          if (k === 'a' || k === 'm' || k === 'held' || k === 'home' || k === 'key' || k === 'shared') continue;
          if (!this.same(s0.f[k], x.f[k])) return null;
        }
        if (Object.keys(x.f).length !== Object.keys(s0.f).length) return null;
      }
      const out = { f: Object.assign({}, s0.f), a: null, m: null, b: null, data: null, held: 0 };
      if (kind === 'arr') {
        if (states.some(x => x.a.length !== s0.a.length)) return null;
        this.b.work(s0.a.length * states.length);
        out.a = s0.a.map((v, i) => (states.every(x => this.same(x.a[i], v)) ? v : unk(HAVOC_NODE)));
        if (states.some(x => x.f.shared)) out.f.shared = true;
      } else {
        if (states.some(x => x.m.size !== s0.m.size)) return null;
        this.b.work(s0.m.size * states.length);
        out.m = new Map();
        for (const [k, e] of s0.m) {
          const es = states.map(x => x.m.get(k));
          if (es.some(f => !f || !this.same(f.k, e.k))) return null;
          out.m.set(k, es.every(f => this.same(f.v, e.v)) ? e : { k: e.k, v: unk(HAVOC_NODE) });
        }
      }
      return out;
    }

    // ── Variables ──

    scopeOf(scope, q) {
      if (q === 'global' || q === 'script') return this.global;
      return scope;
    }

    lookup(name, scope) {
      for (let s = scope; s; s = s.parent) if (s.vars.has(name)) return s;
      return null;
    }

    getVar(node, scope) {
      const q = node.scope, id = node.id;
      if (q === 'env') return this.getEnv(id, node);
      if (q === 'function' || q === 'alias') return unk(node);
      const start = (q === 'global' || q === 'script') ? this.global : scope;
      return this.readVar(id, start, node);
    }

    readVar(id, scope, node) {
      const s = this.lookup(id, scope);
      if (s) { const v = s.vars.get(id); return v === undefined ? unk(node) : v; }
      if (id === 'executioncontext') return born({ t: 'obj', cls: 'execctx', str: 'System.Management.Automation.EngineIntrinsics' });
      if (AUTO_VARS.has(id)) { const v = AUTO_VARS.get(id); return v === UNKNOWN ? unk(node) : v; }
      if (EXTRA_VARS.has(id)) return EXTRA_VARS.get(id);
      // A variable of the script's own that has not been set yet is $null
      // (`$J = ($J + …) % 256` on a loop's first pass) — unless code the
      // evaluator could not read ran first and may have set it. A name
      // the script never sets comes from outside it: unknown.
      if (this.assigned.has(id) && !this.tainted) return null;
      return unk(node);
    }

    // The variables a program sets anywhere (assignments, loop variables,
    // parameters, Set-Variable with a written name).
    noteAssigned(prog) {
      if (prog.assignedNoted) return;
      prog.assignedNoted = true;
      let n = 0;
      const walk = (x) => {
        if (!x || typeof x !== 'object' || ++n > 200000) return;
        if (Array.isArray(x)) { for (const y of x) walk(y); return; }
        if (x.k === 'assign' || x.k === 'post' || (x.k === 'un' && (x.op === '++' || x.op === '--'))) {
          const add = (t) => {
            if (!t) return;
            if (t.k === 'cast') return add(t.x);
            if (t.k === 'var' && t.scope !== 'env') this.addAssigned(t.id);
            if (t.k === 'arr') for (const y of t.items) add(y);
          };
          add(x.k === 'assign' ? x.target : x.x);
        }
        if (x.k === 'foreach' && x.v) this.addAssigned(x.v.id);
        if ((x.k === 'fn' || x.k === 'sb' || x.k === 'params') && x.params) for (const p of x.params) this.addAssigned(p.name);
        if (x.k === 'cmd') { const names = []; this.forgetCommand(x, names); for (const v of names) this.addAssigned(v.id); }
        for (const key in x) {
          if (key === 'val' || key === 'layers' || key === 'src') continue;
          const c = x[key];
          if (c && typeof c === 'object') walk(c);
        }
      };
      walk(prog);
      this.b.work(n);
    }

    addAssigned(id) { if (this.assigned.size < 65536) this.assigned.add(id); }

    getEnv(id, node) {
      if (this.envUnknown.has(id)) return unk(node);
      if (this.env.has(id)) return this.env.get(id);
      return unk(node);
    }

    setEnv(id, v) {
      if (this.track) this.track.env.add(id);
      if (isUnk(v) || isT(v, 'part')) { this.envUnknown.add(id); return; }
      const s = v === null ? '' : this.str(v);
      this.envUnknown.delete(id);
      if (this.env.size < 4096 || this.env.has(id)) {
        this.grow(this.env.get(id), s);
        this.env.set(id, s);
      }
    }

    // (`node`: the variable written, where code in a string set on the
    // `function:` drive is recorded as a layer.)
    setVar(id, v, scope, q, node) {
      if (q === 'env') { this.setEnv(id, v); return; }
      if (q === 'function') { this.setFunction(id, v, scope, true, node || null); return; }
      if (q === 'alias') { aliasSet.call(this, { scope }, id, v, false, undefined); return; }
      const s = this.scopeOf(scope, q);
      if (s.vars.size >= 65536 && !s.vars.has(id)) fail();
      if (!s.vars.has(id)) { this.slots(4); if (id.length > 64) { this.b.work(id.length); this.b.hold(id.length * 2); } }
      this.put(s.vars, id, v);
    }

    // ── Statements ──

    // A statement that may have left the list (an arm that breaks,
    // returns, exits or throws) does not end it: what follows runs where
    // it did not leave.
    //   - Where it may only have ended the script (an `exit`, a `throw` no
    //     `try` takes), what follows runs as it is: nothing runs after it
    //     where the script ended. (Not where a `finally` or a trap would
    //     see the script as it was there, nor in a new session, whose end
    //     its caller outlives.)
    //   - Otherwise it runs too, its writes followed (as a `try` block's,
    //     `track`); when the list ends, what it wrote is not known (it may
    //     not have run), as a `catch` sees a block that may have thrown
    //     (`forgetCatchArm`). However many such statements a list has,
    //     what follows runs once: a prologue of guards costs what it
    //     reads.
    execList(list, scope, out) {
      let w = null, outer = null, kinds = 0;
      try {
        for (let i = 0; i < list.length; i++) {
          const r = this.exec(list[i], scope, out);
          if (!r) continue;
          if (r.unknown && i + 1 < list.length) {
            const k = r.kinds || K_ALL;
            if (this.onlyEnds(k, scope)) continue;
            kinds |= k;
            if (out) out.unk = true;
            if (!w) {
              outer = this.track;
              w = { vars: new Map(), env: new Set(), fns: new Set(), objs: new Set(), n: 0, over: false, start: SERIAL };
              this.track = w;
            }
            continue;
          }
          return w ? { unknown: true, kinds: kinds | kindOf(r) } : r;
        }
        return w ? { unknown: true, kinds } : null;
      } finally {
        if (w) {
          this.track = outer;
          if (outer) this.mergeWrites(w, outer);
          this.forgetCatchArm({ w }, scope);
        }
      }
    }

    // May a statement that may have left (`kinds`) only have ended the
    // script (an `exit`, a `throw` no `try` takes), where nothing would
    // see the script as it was there (a `finally`, a trap, a new session
    // whose end its caller outlives)? (A `throw` out of a function whose
    // caller, or one of its callers, has $ErrorActionPreference
    // SilentlyContinue or Ignore, or one not known, does not end the
    // script: the caller goes on.)
    onlyEnds(kinds, scope) {
      if (kinds & ~(K_EXIT | K_THROW) || this.finDepth || this.freshDepth || this.traps) return false;
      return !(kinds & K_THROW) || (this.tryDepth === 0 && !this.anySilent(scope));
    }

    anySilent(scope) {
      for (let s = scope; s; s = s.parent) {
        if (!s.vars.has('erroractionpreference')) continue;
        const v = s.vars.get('erroractionpreference');
        if (typeof v === 'number' ? v === 0 || v === 4 : typeof v === 'string' ? /^\s*(?:silentlycontinue|ignore|0|4)\s*$/i.test(v) : true) return true;
      }
      return false;
    }

    // A statement that fails part way (a value it needed was not known)
    // leaves what it assigns unknown, and what it writes.
    exec(st, scope, out) {
      this.b.tick(1);
      const d0 = this.depth;
      try {
        switch (st.k) {
          case 'pipe': this.runPipe(st, scope, out); return null;
          case 'assign': this.evAssign(st, scope); return null;
          case 'opaque': this.opaque(); if (out) out.unk = true; return null;
          case 'fn': this.defineFn(st, scope); return null;
          case 'params': return null;
          case 'flow': return this.execFlow(st, scope, out);
          default:
            if (d0 >= MAX_NEST) { this.armsSkipped++; this.forget(st, scope); if (out) out.unk = true; return null; }
            this.depth = d0 + 1;
            return this.exec0(st, scope, out);
        }
      } catch (e) {
        if (e instanceof NetError) {
          this.depth = d0;
          this.trapCheck();
          // (In a `try`, here or in a caller: it takes it.)
          if (this.tryDepth > 0) throw e;
          const eap = this.eapStop(scope);
          if (eap === true) throw new Thrown(null);
          // (The statement ends; what it did before the error stays.
          // Whether the script goes on is not known: what follows runs as
          // though it did.)
          if (eap === null) this.mayThrow();
          return null;
        }
        if (e !== FAIL) throw e;
        this.depth = d0;
        this.forget(st, scope);
        this.mayThrow();
        if (out) out.unk = true;
        return null;
      } finally { this.depth = d0; }
    }

    // $ErrorActionPreference as it reads here: Stop (true), another value
    // (false), not known (null).
    eapStop(scope) {
      const s = this.lookup('erroractionpreference', scope);
      const v = s ? s.vars.get('erroractionpreference') : 'Continue';
      if (typeof v === 'number') return v === 1;
      if (typeof v === 'string') { const l = lower(v.trim()); return l === 'stop' || l === '1'; }
      return null;
    }

    // $ErrorActionPreference SilentlyContinue or Ignore here: true, another
    // value false, not known null.
    eapSilent(scope) {
      const s = this.lookup('erroractionpreference', scope);
      const v = s ? s.vars.get('erroractionpreference') : 'Continue';
      if (typeof v === 'number') return v === 0 || v === 4;
      if (typeof v === 'string') { const l = lower(v.trim()); return l === 'silentlycontinue' || l === 'ignore' || l === '0' || l === '4'; }
      return null;
    }

    // A `trap` in a scope running now takes any error, however far down,
    // and decides where the script goes on: not followed, so the
    // evaluation stops where one may run.
    trapCheck() { if (this.traps > 0) this.b.stop('model', 'an error here would run a trap handler, which is not followed'); }

    exec0(st, scope, out) {
      switch (st.k) {
        case 'chain': {
          this.runPipe(st.a, scope, out);
          if (st.b.k === 'chain' || st.b.k === 'pipe') return this.exec(st.b, scope, out);
          return null;
        }
        case 'block': return this.execList(st.body, scope, out);
        case 'named': return this.execList(st.body.body, scope, out);
        case 'if': return this.execIf(st, scope, out);
        case 'for': return this.loop(st, scope, out, () => this.execFor(st, scope, out));
        case 'foreach': return this.loop(st, scope, out, () => this.execForeach(st, scope, out));
        case 'while': case 'do': return this.loop(st, scope, out, () => this.execWhile(st, scope, out));
        case 'switch': this.brkTargets++; try { return this.execSwitch(st, scope, out); } finally { this.brkTargets--; }
        case 'try': return this.execTry(st, scope, out);
        case 'pass': return this.execPass(st.st, st.tail, scope, out);
        case 'swpass': return this.execSwitchPass(st.st, scope, out);
        case 'catcharm': return this.execCatchArm(st, scope, out);
        case 'callfn': this.callFn(st.fn, st.args, st.input, scope, out, st.node); return null;
        case 'trap': return null;
        default: return null;
      }
    }

    execFlow(st, scope, out) {
      switch (st.kw) {
        case 'return': if (st.x) this.runPipe(st.x, scope, out); return { ret: true };
        case 'exit': if (st.x) this.pipeValue(st.x, scope); return { exit: true };
        case 'throw': {
          const v = st.x ? this.pipeValue(st.x, scope) : null;
          // (Where no `try` takes it, $ErrorActionPreference SilentlyContinue
          // or Ignore lets the script go on past a `throw`, in pwsh 7 and
          // Windows PowerShell alike; one not known: it may.)
          if (this.tryDepth === 0) {
            const q = this.eapSilent(scope);
            if (q === true) { if (this.traps > 0) this.trapCheck(); return null; }
            if (q === null) { this.mayThrow(); return { unknown: true, kinds: K_THROW }; }
          }
          throw new Thrown(v);
        }
        case 'break': return st.label ? { brk: true, label: st.label } : BREAK;
        case 'continue': return st.label ? { cont: true, label: st.label } : CONTINUE;
        default: return null;
      }
    }

    execIf(st, scope, out) {
      for (let i = 0; i < st.arms.length; i++) {
        const c = truthy(this.pipeValue(st.arms[i].cond, scope));
        if (c === true) return this.exec(st.arms[i].body, scope, out);
        if (c === null) {
          // The rest of the chain is one of the arms (or none).
          const arms = st.arms.slice(i).map(a => a.body);
          if (st.alt) arms.push(st.alt);
          for (let j = i + 1; j < st.arms.length; j++) this.pipeValue(st.arms[j].cond, scope);
          return this.branchUnknown(arms, !st.alt, scope, out);
        }
      }
      return st.alt ? this.exec(st.alt, scope, out) : null;
    }

    // ── What a loop writes ──
    // While a loop runs (`loop`), every variable written in a scope made
    // before it started (`VarMap`, an arm's view of one), every
    // environment variable set and every function defined is noted:
    // the loop's writes as they happen, through functions, script blocks,
    // dot-sourcing, `iex` and Set-Variable alike. Past WRITES_MAX of them
    // (or an alias set, a new global scope) the loop cannot be cut short
    // safely.
    trackVar(map, k) {
      const w = this.track;
      if (w.over) return;
      while ((map.born || 0) > w.start) {
        if (!(map instanceof ValueOverlay)) return;
        map = map.base;
      }
      let names = w.vars.get(map);
      if (!names) { names = new Set(); w.vars.set(map, names); }
      if (names.has(k)) return;
      if (++w.n > WRITES_MAX) { w.over = true; return; }
      names.add(k);
    }

    // Code the evaluation could not read ran, or a command it does not
    // know was called by a name it could not read: it may have set
    // anything.
    opaque() { this.tainted = true; this.unfollowed++; this.mayThrow(); }

    // An array, hashtable or object whose state is not known now, for
    // whoever holds it (as `havoc` makes them).
    loseObj(o, any) {
      if (!o || typeof o !== 'object' || Object.isFrozen(o) || !(HAVOC_KINDS.has(o.t) || (any && o.t !== 'unk'))) return;
      this.touch(o);
      o.was = o.t; o.t = 'unk'; o.node = HAVOC_NODE;
    }

    // A write through `o` the evaluation does not follow: `o` not known
    // (it may be any object, a variable's PSVariable among them; an
    // array or hashtable already unknown takes it as it is).
    writeThrough(o) {
      if (isUnk(o) && o.was && o.was !== 'obj') return;
      this.unfollowed++;
    }

    // A loop's writes handed on to the loop around it.
    mergeWrites(w, into) {
      if (into.over) return;
      if (w.over) { into.over = true; return; }
      this.b.work(w.n + w.env.size + w.fns.size);
      for (const [m0, names] of w.vars) {
        let m = m0;
        while (m && (m.born || 0) > into.start) m = m instanceof ValueOverlay ? m.base : null;
        if (!m) continue;
        for (const k of names) {
          let set = into.vars.get(m);
          if (!set) { set = new Set(); into.vars.set(m, set); }
          if (set.has(k)) continue;
          if (++into.n > WRITES_MAX) { into.over = true; return; }
          set.add(k);
        }
      }
      for (const id of w.env) into.env.add(id);
      for (const fn of w.fns) { if (into.fns.size >= WRITES_MAX) { into.over = true; return; } into.fns.add(fn); }
      for (const o of w.objs) {
        if ((o.born || 0) > into.start || into.objs.has(o)) continue;
        if (++into.n > WRITES_MAX) { into.over = true; return; }
        into.objs.add(o);
      }
    }

    // Something may have thrown here that the evaluation does not follow
    // as a throw (a statement that failed part way, an arm that threw, a
    // loop cut short): a `try` around it runs its `catch` as an arm.
    mayThrow() { this.thrown++; if (this.traps > 0) this.trapCheck(); }

    // Run a loop (`run`) on the steps left but a reserve (LOOP_RESERVE, or
    // a quarter of what is left if less). A loop that needs more (a
    // stager's `for (;;) { Start-Sleep 60 }`, a loop waiting on something
    // the model does not have) is cut short, and the script goes on after
    // it with what the loop touched unknown: the variables, environment
    // variables and functions it wrote (`trackVar`), and every array,
    // hashtable and object the scopes it ran in can reach (what a method
    // call or an index changed in them is not followed one by one). What it
    // wrote to the output is unknown. How it ended is not known either: a
    // `catch` around it runs as an arm, a function it was in returns
    // something unknown, and one that holds a `break` / `continue` to a
    // label outside it leaves what follows unknown. Its writes too many to
    // follow, the evaluation stops.
    loop(st, scope, out, run) {
      this.brkTargets++;
      try { return this.loop0(st, scope, out, run); } finally { this.brkTargets--; }
    }

    loop0(st, scope, out, run) {
      const b = this.b;
      const left = b.maxSteps - b.steps;
      if (left < LOOP_MIN_STEPS) return run();
      const outer = this.track;
      const w = { vars: new Map(), env: new Set(), fns: new Set(), objs: new Set(), n: 0, over: false, start: SERIAL };
      const d0 = this.depth, ld0 = this.loopDepth, sd0 = this.specDepth, u0 = this.unfollowed;
      let r = null, cut = false;
      this.track = w;
      try {
        cut = b.capped(left - Math.min(LOOP_RESERVE, Math.floor(left / 4)), () => { r = run(); });
      } finally {
        this.track = outer;
        if (outer) this.mergeWrites(w, outer);
      }
      if (!cut) return r;
      this.depth = d0;
      this.loopDepth = ld0;
      this.specDepth = sd0;
      if (w.over) b.stop('model', 'a loop ran past the steps it was given, and what it changed is too much to follow');
      // (A write it could not follow, in the passes it ran or in those
      // that follow as arms: the evaluation ends, as it would have
      // without the cut.)
      const unfollowed = () => b.stop('model', 'a loop ran past the steps it was given, and it writes what the evaluation does not follow');
      if (this.unfollowed !== u0) unfollowed();
      this.loopsCut++;
      b.work(w.n);
      for (const [m, names] of w.vars) for (const k of names) m.set(k, unk({ k: 'var', id: k, s: 0, e: 0 }));
      for (const id of w.env) this.envUnknown.add(id);
      for (const fn of w.fns) fn.maybe = true;
      this.havoc(scope);
      this.mayThrow();
      if (out) out.unk = true;
      // What the rest of its passes would do, on those unknown values
      // (a write its last pass makes).
      const u = this.loopUnknown(st, scope, out, st.k === 'foreach' ? st.v : null, true);
      if (this.unfollowed !== u0) unfollowed();
      const k = leavesEarly(st);
      return u || (k ? { unknown: true, kinds: k } : null);
    }

    // Everything code running in `scope` may change, unknown: what the
    // variables reach (`havoc`), the variables (`forgetAll`), the
    // environment.
    // (True when something known before is not known now.)
    havocAll(scope) {
      let changed = this.havoc(scope);
      if (this.forgetAll(scope)) changed = true;
      for (const k of this.env.keys()) if (!this.envUnknown.has(k)) { this.envUnknown.add(k); changed = true; }
      return changed;
    }

    // The arrays, hashtables and objects a call not followed was handed
    // (its arguments, its pipeline input), and what they hold: not known.
    loseReach(args, input) {
      const stack = [];
      for (const a of args || []) if (a && a.v && typeof a.v === 'object') stack.push(a.v);
      if (input && input.a) for (const x of input.a) if (x && typeof x === 'object') stack.push(x);
      const seen = new Set();
      while (stack.length) {
        const v = stack.pop();
        if (!v || typeof v !== 'object' || seen.has(v) || Object.isFrozen(v)) continue;
        seen.add(v);
        if (seen.size > HAVOC_MAX) this.b.stop('model', 'a command not followed was handed more than can be followed');
        if (!HAVOC_KINDS.has(v.t)) continue;
        if (Array.isArray(v.a)) for (const x of v.a) stack.push(x);
        if (v.m instanceof Map) for (const e of v.m.values()) { if (e && typeof e === 'object') { stack.push(e.k); stack.push(e.v); } }
        this.loseObj(v, true);
      }
      this.b.tick(seen.size);
    }

    // Every array, hashtable, byte array and object the variables of
    // `scope` and the scopes around it reach, unknown in place: whoever
    // holds one sees an unknown value.
    havoc(scope) {
      const stack = [];
      for (let s = scope; s; s = s.parent) for (const k of s.vars.keys()) stack.push(s.vars.get(k));
      // (Each variable read through the arms' views: about a step.)
      this.b.tick(stack.length);
      const seen = new Set();
      const mark = [];
      while (stack.length) {
        const v = stack.pop();
        if (!v || typeof v !== 'object' || seen.has(v) || Object.isFrozen(v)) continue;
        seen.add(v);
        if (seen.size > HAVOC_MAX) this.b.stop('model', 'a loop ran past the steps it was given, and what it may have changed is too much to follow');
        if (!HAVOC_KINDS.has(v.t)) continue;
        mark.push(v);
        if (Array.isArray(v.a)) for (const x of v.a) stack.push(x);
        if (v.m instanceof Map) for (const e of v.m.values()) { if (e && typeof e === 'object') { stack.push(e.k); stack.push(e.v); } }
        for (const key in v) {
          if (key === 'a' || key === 'm' || key === 't') continue;
          const x = v[key];
          if (x && typeof x === 'object' && typeof x.t === 'string') stack.push(x);
          else if (Array.isArray(x)) for (const y of x) stack.push(y);
        }
      }
      this.b.work(seen.size);
      for (const o of mark) { this.touch(o); o.was = o.t; o.t = 'unk'; o.node = HAVOC_NODE; }
      return mark.length > 0;
    }

    // A loop body's result: null to go on, 'break' to stop, or what ends
    // the statement list around it.
    loopBody(st, scope, out) {
      this.loopDepth++;
      let r;
      try { r = this.exec(st.body, scope, out); } finally { this.loopDepth--; }
      if (!r) return null;
      // A way out not known: the passes run as arms; the loop ends, or
      // (a `return`, a label, `exit`, a `throw`) what follows it is not
      // known either.
      if (r.unknown) {
        const u = this.loopUnknown(st, scope, null, null, true);
        return (r.kinds & K_LEAVE) ? { unknown: true, kinds: r.kinds & K_LEAVE } : u || 'break';
      }
      if (r.brk && (!r.label || r.label === st.label)) return 'break';
      if (r.cont && (!r.label || r.label === st.label)) return null;
      return r;
    }

    execFor(st, scope, out) {
      if (st.init) this.runPipe(st.init, scope, null);
      for (;;) {
        this.b.tick(1);
        if (st.cond) {
          const c = truthy(this.pipeValue(st.cond, scope));
          if (c === null) return this.loopUnknown(st, scope, out);
          if (!c) break;
        }
        const r = this.loopBody(st, scope, out);
        if (r === 'break') break;
        if (r) return r;
        if (st.step) { this.loopDepth++; try { this.runPipe(st.step, scope, null); } finally { this.loopDepth--; } }
      }
      return null;
    }

    execWhile(st, scope, out) {
      for (let first = true; ; first = false) {
        this.b.tick(1);
        if (!(st.k === 'do' && first)) {
          let c = truthy(this.pipeValue(st.cond, scope));
          if (c === null) return this.loopUnknown(st, scope, out);
          if (st.until) c = !c;
          if (!c) break;
        }
        const r = this.loopBody(st, scope, out);
        if (r === 'break') break;
        if (r) return r;
      }
      return null;
    }

    execForeach(st, scope, out) {
      const v = this.pipeValue(st.x, scope);
      if (isUnk(v) || isT(v, 'part')) return this.loopUnknown(st, scope, out, st.v);
      let list = items(v);
      if (!list) list = v === null ? [] : [v];
      const n = list.length;
      // The items, as the loop starts: counted while it runs.
      const held = (isT(v, 'bytes') ? n : 0) * SLOT_BYTES;
      this.b.work(n);
      this.b.hold(held);
      try {
        for (let i = 0; i < n; i++) {
          this.b.tick(1);
          this.setVar(st.v.id, list[i], scope, st.v.scope, st.v);
          const r = this.loopBody(st, scope, out);
          if (r === 'break') break;
          if (r) return r;
        }
      } finally { this.b.release(held); }
      return null;
    }

    execSwitch(st, scope, out) {
      const v = this.pipeValue(st.x, scope);
      const regex = st.opts.some(o => o.length >= 2 && 'regex'.startsWith(o));
      const wild = st.opts.some(o => o.length >= 1 && 'wildcard'.startsWith(o));
      const cs = st.opts.some(o => o.length >= 1 && 'casesensitive'.startsWith(o));
      if (isUnk(v) || isT(v, 'part')) return this.switchRest(st, scope, out, null);
      let list = items(v);
      if (!list) list = [v];
      const saved = scope.vars.get('_');
      try {
        for (const x of list) {
          this.b.tick(1);
          this.put(scope.vars, '_', x);
          let hit = false;
          for (const c of st.clauses) {
            let m;
            if (c.test.k === 'sb') m = truthy(this.runBlockValue(c.test, scope));
            else {
              const t = this.ev(c.test, scope);
              if (isUnk(t)) m = null;
              else if (regex) m = this.matchOp(x, t, cs, true);
              else if (wild) m = this.likeOp(x, t, cs);
              else m = this.eqOp(x, t, cs);
            }
            if (m === null) return this.switchRest(st, scope, out, null);
            if (!m) continue;
            hit = true;
            const r = this.exec(c.body, scope, out);
            if (r) { if (r.unknown) { if (this.onlyEnds(r.kinds || K_ALL, scope)) continue; return this.switchRest(st, scope, out, r); } if (r.brk && !r.label) return null; if (r.cont && !r.label) break; return r; }
          }
          if (!hit && st.dflt) {
            const r = this.exec(st.dflt, scope, out);
            if (r) { if (r.unknown) { if (this.onlyEnds(r.kinds || K_ALL, scope)) continue; return this.switchRest(st, scope, out, r); } if (r.brk && !r.label) return null; if (r.cont && !r.label) continue; return r; }
          }
        }
      } finally { if (saved === undefined) scope.vars.delete('_'); else scope.vars.set('_', saved); }
      return null;
    }

    // A switch whose course is not known from here (the value, a test, or
    // how a clause ended: `r`): the rest of the value it was on and the
    // values after it, each a pass of a loop on unknowns (`loopUnknown`),
    // where every clause, then the default, may run (`execSwitchPass`).
    // A `break` or `continue` of its own ends a pass; any other way out is
    // the caller's.
    switchRest(st, scope, out, r) {
      let lp = SWITCH_LOOPS.get(st);
      if (!lp) { lp = { k: 'swloop', body: { k: 'swpass', st }, label: null }; SWITCH_LOOPS.set(st, lp); }
      const u = this.loopUnknown(lp, scope, out, null, false);
      const k = ((r ? kindOf(r) : 0) & K_LEAVE) | (u ? u.kinds : 0);
      return k ? { unknown: true, kinds: k } : null;
    }

    execSwitchPass(st, scope, out) {
      this.put(scope.vars, '_', unk(st.x));
      let kinds = 0;
      for (const c of st.clauses) {
        if (c.test.k === 'sb') this.runBlockValue(c.test, scope); else this.ev(c.test, scope);
        const r = this.branchUnknown([c.body], true, scope, out);
        if (r) kinds |= r.kinds;
      }
      if (st.dflt) { const r = this.branchUnknown([st.dflt], true, scope, out); if (r) kinds |= r.kinds; }
      kinds &= ~(K_BRK | K_CONT);
      return kinds ? { unknown: true, kinds } : null;
    }

    // A `try`. A `throw` the evaluation follows runs the catches as arms
    // (which one takes it is not followed). A place in the block that may
    // have thrown without the evaluation following it (`mayThrow`) runs
    // them as arms too, and the `finally` as one when there is no catch,
    // on what the block may have left when it threw: what it wrote is
    // unknown there (the variables, environment variables and functions
    // a loop's writes are, `loop`; and the objects its scopes reach).
    execTry(st, scope, out) {
      if (!st.fin) return this.execTry0(st, scope, out);
      this.finDepth++;
      try { return this.execTry0(st, scope, out); } finally { this.finDepth--; }
    }

    execTry0(st, scope, out) {
      let r = null;
      const d0 = this.depth;
      const t0 = this.thrown;
      const outer = this.track;
      const w = { vars: new Map(), env: new Set(), fns: new Set(), objs: new Set(), n: 0, over: false, start: SERIAL };
      let caught = false, err = null;
      this.track = w;
      this.tryDepth++;
      try {
        r = this.exec(st.body, scope, out);
      } catch (e) {
        this.depth = d0;
        if (!(e instanceof Thrown || e instanceof NetError)) throw e;
        caught = true;
        err = e;
      } finally {
        this.tryDepth--;
        this.track = outer;
        if (outer) this.mergeWrites(w, outer);
      }
      const may = this.thrown !== t0;
      if (caught || (may && st.catches.length)) {
        this.thrown = t0;
        if (st.catches.length) {
          // (`$_` in a catch is the error, not known; it is put back after.)
          const arms = st.catches.map(c => ({ k: 'catcharm', w: may ? w : null, body: c, err: true }));
          const c = this.branchUnknown(arms, !caught, scope, out);
          // The block's own way out may not have been taken.
          if (!caught && may && r) r = { unknown: true, kinds: kindOf(r) | (c ? c.kinds : 0) };
          else r = c;
        }
      } else if (may && st.fin) this.branchUnknown([{ k: 'catcharm', w, body: st.fin }], true, scope, out);
      // (No catch, an error taken, and an earlier place that may have
      // thrown: the block may have ended there.)
      if (caught && may && !st.catches.length) this.branchUnknown([{ k: 'catcharm', w, body: EMPTY_BLOCK }], true, scope, null);
      if (st.fin) { const f = this.exec(st.fin, scope, out); if (f) return f; }
      // (No catch: after the `finally`, the error goes on.)
      if (caught && !st.catches.length) throw err;
      return r;
    }

    // An arm of `execTry` where the block may have thrown (`w`: what it
    // wrote): those writes unknown, then `body` (a catch, the finally).
    execCatchArm(arm, scope, out) {
      this.forgetCatchArm(arm, scope);
      if (!arm.err) return this.exec(arm.body, scope, out);
      const had = scope.vars.has('_'), saved = scope.vars.get('_');
      this.put(scope.vars, '_', unk(HAVOC_NODE));
      try { return this.exec(arm.body, scope, out); } finally { if (had) scope.vars.set('_', saved); else scope.vars.delete('_'); }
    }

    forgetCatchArm(arm, scope) {
      const w = arm.w;
      if (!w) return;
      // (Writes too many to follow: everything the scopes see.)
      if (w.over) { this.havocAll(scope); return; }
      const views = new Map();
      for (let s = scope; s; s = s.parent) if (s.vars instanceof ValueOverlay) views.set(s.vars.base, s.vars);
      this.b.work(w.n);
      for (const [m, names] of w.vars) {
        const v = views.get(m) || m;
        for (const k of names) v.set(k, unk({ k: 'var', id: k, s: 0, e: 0 }));
      }
      for (const id of w.env) this.envUnknown.add(id);
      // (A function the block defined may not be yet, where it threw: it,
      // or the one before it, `alts`.)
      for (const fn of w.fns) {
        for (let s = scope; s; s = s.parent) {
          if (!s.fns || s.fns.get(fn.name) !== fn) continue;
          s.fns.set(fn.name, { name: fn.name, alts: [fn, fn.prev || null], calls: 0 });
          break;
        }
      }
      // (The objects the block changed in place: not known where it threw.)
      for (const o of w.objs) this.loseObj(o, true);
    }

    // A branch whose condition is not known: each arm runs on copy-on-write
    // views of the scopes it can see; a variable the arms leave different
    // becomes unknown. An arm that breaks, returns or throws makes what
    // follows unknown: the caller gets `{ unknown: true, kinds }` (how it
    // may be left, `kindOf`). What an arm writes makes the output unknown.
    // (`lastChanged`: whether a variable known before is unknown after.)
    branchUnknown(arms, fallThrough, scope, out) {
      if (out) out.unk = true;
      if (this.specDepth >= 4) {
        // (Not run: said, `armsSkipped`.)
        this.armsSkipped++;
        let changed = false;
        for (const arm of arms) {
          // (A catch where the block may have thrown: the block's writes
          // are unknown here, past the arm.)
          if (arm.k === 'catcharm') { this.forgetCatchArm(arm, scope, null); if (this.forget(arm.body, scope)) changed = true; if (!plainPs(arm.body) && this.havocAll(scope)) changed = true; }
          if (this.forget(arm, scope)) changed = true;
          // One that may do more than assign names (a command, a method
          // call, a write into an object): every variable, and what it
          // reaches.
          if (!plainPs(arm) && this.havocAll(scope)) changed = true;
        }
        this.lastChanged = changed;
        let kinds = 0;
        for (const arm of arms) kinds |= armKinds(arm);
        return kinds ? { unknown: true, kinds } : null;
      }
      const chain = [];
      for (let s = scope; s; s = s.parent) chain.push(s);
      let kinds = 0, changed = false;
      this.b.tick(chain.length * arms.length);
      const views = [];
      const envSaved = this.env;
      const envUnk = this.envUnknown.size;
      try {
        for (const arm of arms) views.push(this.runArm(arm, chain, scope, (x) => { if (x) kinds |= kindOf(x); }));
        chain.forEach((s, i) => {
          const keys = new Set();
          for (const v of views) for (const k of v[i].own.keys()) keys.add(k);
          this.b.tick(1 + keys.size);
          for (const k of keys) {
            const vals = views.map(v => v[i].get(k));
            const old = s.vars.get(k);
            if (fallThrough) vals.push(old);
            const same = vals.every(v => this.same(vals[0], v));
            const nv = same ? vals[0] : unk({ k: 'var', id: k, s: 0, e: 0 });
            if (!this.same(old, nv) || !s.vars.has(k)) changed = true;
            this.put(s.vars, k, nv);
          }
        });
        // The objects the arms changed in place: what each arm left, or
        // what it is now where an arm (or no arm) left it alone.
        const objs = new Set();
        for (const v of views) for (const o of v.objs.keys()) objs.add(o);
        for (const o of objs) {
          const now = this.snapObj(o);
          const states = views.map(v => v.objs.get(o) || now);
          if (fallThrough) states.push(now);
          const m = this.mergeObj(states);
          if (!m || !this.sameObj(m, now)) {
            changed = true;
            this.touch(o);
            if (m) this.unsnapObj(o, m); else this.loseObj(o, true);
          }
          this.b.release(now.held);
        }
        // The functions the arms defined: the one they agree on, or each
        // of theirs as one an arm may run (`alts`).
        chain.forEach((s, i) => {
          const names = new Set();
          for (const v of views) { const m = v.fns[i]; if (m && m !== s.fns) { this.b.work(m.size); for (const [k, f] of m) if (!s.fns || s.fns.get(k) !== f) names.add(k); } }
          if (!names.size) return;
          this.b.tick(names.size);
          for (const k of names) {
            const vals = views.map(v => (v.fns[i] && v.fns[i].get(k)) || null);
            if (fallThrough) vals.push((s.fns && s.fns.get(k)) || null);
            // (One per definition: the same text defined twice is the same
            // function. Past a few, one not known.)
            const alts = [];
            for (const f of vals) for (const g of (f && f.alts ? f.alts : [f])) if (!alts.some(x => x === g || (x && g && x.body === g.body && !x.maybe && !g.maybe && x.params === g.params))) alts.push(g);
            if (!s.fns) s.fns = new Map();
            const cur = s.fns.get(k);
            const nf = alts.length === 1 && alts[0] && !alts[0].unknownFn ? alts[0] : { name: k, alts: alts.length > 8 ? [UNKNOWN_FN] : alts, calls: 0 };
            if (cur && cur.alts && nf.alts && cur.alts.length === nf.alts.length && cur.alts.every((x, j) => x === nf.alts[j])) continue;
            changed = true;
            s.fns.set(k, nf);
          }
        });
      } finally {
        this.env = envSaved;
        for (const v of views) { for (const o of v) if (o.held) this.b.release(o.held); if (v.objs) for (const x of v.objs.values()) this.b.release(x.held); }
      }
      if (this.envUnknown.size !== envUnk) changed = true;
      this.lastChanged = changed;
      return kinds ? { unknown: true, kinds } : null;
    }

    runArm(arm, chain, scope, exited) {
      const d0 = this.depth;
      const ov = chain.map(s => new ValueOverlay(s.vars, this));
      const saved = chain.map(s => s.vars);
      chain.forEach((s, i) => { s.vars = ov[i]; });
      // The environment: what an arm sets is not known after it (the arm
      // runs on a copy; what differs after it is unknown).
      const env = this.env;
      this.b.work(env.size);
      this.env = new Map(env);
      this.specDepth++;
      const sink = new Out();
      const journal = { start: SERIAL, saved: new Map(), parent: this.journal };
      this.journal = journal;
      const objs = new Map();
      ov.objs = objs;
      // (The functions each scope has: the arm's own, put back after it.)
      const fnsSaved = chain.map(s => s.fns);
      chain.forEach(s => { if (s.fns) s.fns = new Map(s.fns); });
      try {
        const r = this.exec(arm, scope, sink);
        if (r) exited(r);
      } catch (e) {
        this.depth = d0;
        if (e instanceof BudgetError || isStackError(e)) { for (const o of ov) if (o.held) this.b.release(o.held); throw e; }
        if (!(e instanceof Thrown) && !(e instanceof NetError) && e !== FAIL) throw e;
        // A `throw` in an arm: a `try` around it may catch it.
        this.mayThrow();
        exited(e === FAIL ? { other: true } : { thrown: true });
      } finally {
        this.specDepth--;
        this.b.work(this.env.size);
        for (const [k, v] of this.env) if (env.get(k) !== v) this.envUnknown.add(k);
        for (const k of env.keys()) if (!this.env.has(k)) this.envUnknown.add(k);
        this.env = env;
        chain.forEach((s, i) => { s.vars = saved[i]; });
        ov.fns = chain.map(s => s.fns);
        chain.forEach((s, i) => { s.fns = fnsSaved[i]; });
        this.drop(sink);
        // (What the arm left in each object it changed, for the merge;
        // the object as it was before the arm.)
        this.journal = journal.parent;
        for (const [o, was] of journal.saved) {
          objs.set(o, this.snapObj(o));
          this.unsnapObj(o, was);
          this.b.release(was.held);
        }
      }
      return ov;
    }

    // The variables a statement assigns, made unknown where they live
    // (with `calls`, also those it calls a method of: `$list.Add(…)`).
    // True when a variable known before is unknown after. A statement
    // too large to read whole (20 000 nodes) leaves every variable the
    // scopes see unknown.
    forget(st, scope, calls) {
      // (What a statement assigns is read once per statement and kept,
      // `FORGET_NAMES`; the charge is the read's, each time.)
      const holder = armCode(st);
      const cache = calls ? FORGET_NAMES_C : FORGET_NAMES;
      const kept = cache.get(holder);
      let names, n;
      if (kept) { names = kept.names.slice(); n = kept.n; } else {
      names = [];
      n = 0;
      const walk = (x) => {
        if (!x || typeof x !== 'object' || n > 20000) return;
        if (++n > 20000) return;
        if (Array.isArray(x)) { for (const y of x) walk(y); return; }
        if (x.k === 'assign' || (x.k === 'post' || (x.k === 'un' && (x.op === '++' || x.op === '--')))) {
          const t = x.k === 'assign' ? x.target : x.x;
          const v = t && t.k === 'cast' ? t.x : t;
          if (v && v.k === 'var') names.push(v);
          else if (v && (v.k === 'index' || v.k === 'member') && v.obj.k === 'var') names.push(v.obj);
        }
        if (x.k === 'foreach') names.push(x.v);
        if (calls && x.k === 'invoke' && x.obj && x.obj.k === 'var') names.push(x.obj);
        if (x.k === 'cmd') this.forgetCommand(x, names);
        // (A function it defines: not known by that name.)
        if (x.k === 'fn') names.push({ k: 'fnname', id: x.name });
        if (x.k === 'sb' || x.k === 'fn') return;
        for (const key in x) {
          if (key === 'val' || key === 'layers' || key === 'cache' || key === 'passArms') continue;
          const c = x[key];
          if (c && typeof c === 'object') walk(c);
        }
      };
      walk(holder);
      cache.set(holder, { names: names.slice(), n });
      }
      this.b.tick(1 + (n >>> 4));
      if (n > 20000) {
        for (let s = scope; s; s = s.parent) {
          const ks = Array.from(s.vars.keys());
          this.b.work(ks.length);
          for (const k of ks) names.push({ k: 'var', id: k, scope: null, s: 0, e: 0 });
        }
        this.havoc(scope);
      }
      let changed = false;
      for (const v of names) {
        if (v.scope === 'env') { if (!this.envUnknown.has(v.id)) changed = true; this.envUnknown.add(v.id); continue; }
        // (A function or an alias it may set or remove, `function:` and
        // `alias:` too: not known in the scope it would be in, and those
        // above, which `-Scope` or Remove-Item may reach.)
        if (v.k === 'fnname' || v.scope === 'function') { if (this.forgetFn(v.id, scope)) changed = true; continue; }
        if (v.k === 'alname' || v.scope === 'alias') {
          if (v.id === null) { this.b.stop('model', 'an alias whose name is not known may have been set, which is not followed'); continue; }
          if (this.aliasOf(v.id, scope) !== ALIAS_UNKNOWN) changed = true;
          for (let s = scope; s; s = s.parent) this.setAlias(v.id, ALIAS_UNKNOWN, s);
          continue;
        }
        const s = this.lookup(v.id, (v.scope === 'global' || v.scope === 'script') ? this.global : scope);
        if (!s) continue;
        if (!isUnk(s.vars.get(v.id))) changed = true;
        this.put(s.vars, v.id, unk(v));
      }
      return changed;
    }

    // A function not known by name `id` where the scope sees it: one of
    // several, any of them not known (`UNKNOWN_FN`).
    forgetFn(id, scope) {
      const s = this.fnScope(id, scope);
      const had = s.fns && s.fns.get(id);
      if (had && had.alts && had.alts.length === 1 && had.alts[0] === UNKNOWN_FN) return false;
      if (!s.fns) s.fns = new Map();
      const fn = { name: id, alts: [UNKNOWN_FN], calls: 0 };
      s.fns.set(id, fn);
      this.trackFn(fn);
      return true;
    }

    // Set-Variable / New-Variable / Set-Item variable:… in code that did
    // not run: the variable they name, when it is written as a word. An
    // alias set or removed (Set-Alias, New-Alias, Remove-Alias, alias:…),
    // a function removed (function:…): that name.
    forgetCommand(x, names) {
      const nm = x.name && x.name.k === 'word' && x.name.parts.length === 1 && typeof x.name.parts[0] === 'string' ? lower(x.name.parts[0]) : '';
      const c = ALIASES.get(nm) || nm;
      if (c === 'set-alias' || c === 'new-alias' || c === 'remove-alias') {
        // (The name: after -Name, or the first word; one not written as a
        // word is not known.)
        let el = null;
        for (let i = 0; i < x.elems.length; i++) {
          const e = x.elems[i];
          if (e.k === 'param') { if ('name'.startsWith(e.name) && e.name) { el = e.arg || x.elems[i + 1] || null; break; } if (!e.arg) i++; continue; }
          el = e;
          break;
        }
        const w = !el ? null : el.k === 'str' ? el.v : (el.k === 'word' && el.parts.length === 1 && typeof el.parts[0] === 'string') ? el.parts[0] : null;
        names.push({ k: 'alname', id: w === null ? null : lower(w) });
        return;
      }
      if (c !== 'set-variable' && c !== 'new-variable' && c !== 'set-item' && c !== 'new-item' && c !== 'remove-item') return;
      for (const el of x.elems) {
        const w = el.k === 'str' ? el.v : (el.k === 'word' && el.parts.length === 1 && typeof el.parts[0] === 'string') ? el.parts[0] : null;
        if (!w) continue;
        const am = /^(alias|function):\\?(.+)$/i.exec(w);
        if (am) { names.push(lower(am[1]) === 'alias' ? { k: 'alname', id: hasWild(am[2]) ? null : lower(am[2]) } : { k: 'fnname', id: lower(am[2]) }); continue; }
        if (c === 'remove-item') continue;
        const id = lower(w).replace(/^variable:\\?/, '');
        names.push({ k: 'var', id, scope: null, s: 0, e: 0 });
      }
    }

    // A loop whose course is not known: its passes run as arms
    // (`execPass`: the body, the step, the condition; from the end of a
    // body, `mid`, the step and the condition too) until a pass changes
    // nothing the arms leave known; past LOOP_PASSES the evaluation stops.
    // `{ unknown: true }` when a pass may leave it otherwise than at its
    // end.
    loopUnknown(st, scope, out, v, mid) {
      this.loopDepth++;
      try {
        if (v) this.forget({ k: 'assign', target: v }, scope);
        if (!st.passArms) st.passArms = [{ k: 'pass', st, tail: false }, { k: 'pass', st, tail: true }];
        let res = null;
        for (let n = 0; ; n++) {
          const r = this.branchUnknown(mid ? st.passArms : [st.passArms[0]], true, scope, out);
          if (r && (r.kinds & K_LEAVE)) res = { unknown: true, kinds: (res ? res.kinds : 0) | (r.kinds & K_LEAVE) };
          if (!this.lastChanged) break;
          // (Past the depth arms run to, a pass is not run: what it may
          // change is already not known after one.)
          if (this.specDepth >= 4) break;
          // Not settled: every variable its scopes see, and what they
          // reach, is unknown.
          if (n >= LOOP_PASSES) { this.havocAll(scope); break; }
        }
        return res;
      } finally { this.loopDepth--; }
    }

    // One pass of loop `st` as an arm (`loopUnknown`).
    execPass(st, tail, scope, out) {
      if (!tail) {
        if (st.k === 'foreach') this.setVar(st.v.id, unk(st.v), scope, st.v.scope);
        const r = this.exec(st.body, scope, out);
        if (r) {
          const own = !r.label || r.label === st.label;
          if (r.brk && own) return null;
          if (!(r.cont && own)) return r;
        }
      }
      if (st.k === 'for') { if (st.step) this.runPipe(st.step, scope, null); if (st.cond) this.pipeValue(st.cond, scope); }
      else if ((st.k === 'while' || st.k === 'do') && st.cond) this.pipeValue(st.cond, scope);
      return null;
    }

    // (A function defined on a branch that may not run is there but not
    // known: a call to it is unknown.)
    defineFn(st, scope) {
      if (!scope.fns) scope.fns = new Map();
      if (scope.fns.size >= 4096 && !scope.fns.has(st.name)) return;
      this.slots(4);
      // (In an arm, the arm's own world has it: arms are merged, `fnsMerge`.)
      // (The same definition again, as a loop or an arm runs it: the same
      // function.)
      const had = scope.fns.get(st.name);
      const same = !had ? null : had.alts ? had.alts.find(f => f && f.body === st.body && !f.maybe) : had.body === st.body && !had.maybe ? had : null;
      if (same) { if (same !== had) scope.fns.set(st.name, same); this.trackFn(same); return; }
      const fn = { name: st.name, params: st.params, body: st.body, filter: st.filter, calls: 0, maybe: false, prev: had || this.lookupFn(st.name, scope.parent) || null };
      scope.fns.set(st.name, fn);
      this.trackFn(fn);
    }

    // A function set through the `function:` drive (`$function:f = {…}`,
    // Set-Item / New-Item function:f): a script block, or code in a
    // string, is its body; anything else, or a name not known (`null`),
    // leaves the functions it may be not known (`maybe`). New-Item on one
    // that exists, without -Force, changes nothing (and writes an error).
    setFunction(name, v, scope, force, node) {
      if (typeof name !== 'string' || hasWild(name)) {
        for (let s = scope; s; s = s.parent) if (s.fns) for (const fn of s.fns.values()) fn.maybe = true;
        this.unfollowed++;
        return;
      }
      const id = lower(name);
      if (!force && this.lookupFn(id, scope)) { this.mayThrow(); return; }
      let sb = v;
      // (Code in a string with no place to record it as a layer: a
      // function not known.)
      if (typeof v === 'string') sb = node ? this.scriptBlockFrom(v, node, 'function:') || null : null;
      if (!scope.fns) scope.fns = new Map();
      if (scope.fns.size >= 4096 && !scope.fns.has(id)) return;
      this.slots(4);
      const prev = scope.fns.get(id) || this.lookupFn(id, scope.parent) || null;
      const fn = isT(sb, 'sb')
        ? { name: id, params: sb.params || [], body: { body: sb.body, params: sb.params }, filter: false, calls: 0, maybe: false, prev, sb: sb.layer ? sb : null }
        : { name: id, params: [], body: { body: [], params: [] }, filter: false, calls: 0, alts: [null], prev };
      scope.fns.set(id, fn);
      this.trackFn(fn);
    }

    // A function defined, for the loop or `try` running now.
    trackFn(fn) {
      const w = this.track;
      if (!w || w.fns.has(fn)) return;
      if (w.fns.size < WRITES_MAX) w.fns.add(fn); else w.over = true;
    }

    lookupFn(name, scope) {
      for (let s = scope; s; s = s.parent) if (s.fns && s.fns.has(name)) return s.fns.get(name);
      return null;
    }

    // The scope whose function `name` the caller sees (its own if none).
    fnScope(name, scope) {
      for (let s = scope; s; s = s.parent) if (s.fns && s.fns.has(name)) return s;
      return scope;
    }

    // An alias, in scope `s`: a command's name (`target`), none there
    // (null: removed), or not known (ALIAS_UNKNOWN). Kept among the
    // scope's functions under a key of its own, so arms, loops and `try`
    // blocks put back and merge it as they do functions (`branchUnknown`,
    // `trackFn`, `forgetCatchArm`, `loop`).
    setAlias(id, target, s) {
      let key = this.aliasKeys.get(id);
      if (!key) {
        if (this.aliasKeys.size >= 4096) { this.b.stop('model', 'more aliases than the evaluation follows'); return; }
        key = Object.freeze({ alias: id });
        this.aliasKeys.set(id, key);
      }
      if (!s.fns) s.fns = new Map();
      this.slots(4);
      const prev = s.fns.get(key) || null;
      const e = target === ALIAS_UNKNOWN
        ? { name: key, isAlias: true, alts: [UNKNOWN_FN], calls: 0, prev }
        : { name: key, isAlias: true, alias: target, body: 'alias:' + (target === null ? '' : target), calls: 0, maybe: false, prev };
      s.fns.set(key, e);
      this.trackFn(e);
    }

    // What alias `n` stands for from `scope`: a name, null (none), or
    // ALIAS_UNKNOWN. (One arms, a loop cut short or a `try` left as one of
    // several: the one they all give, or not known.)
    aliasOf(n, scope) {
      const key = this.aliasKeys.get(n);
      if (key) {
        for (let s = scope; s; s = s.parent) {
          const e = s.fns && s.fns.get(key);
          if (!e) continue;
          if (!e.alts && !e.maybe) { if (e.alias === null) continue; return e.alias; }
          const cands = e.alts ? e.alts : [Object.assign({}, e, { maybe: false }), e.prev];
          let r;
          for (let i = 0; i < cands.length; i++) {
            const x = cands[i];
            const v = x === UNKNOWN_FN || (x && (x.alts || x.maybe)) ? ALIAS_UNKNOWN : !x || x.alias === null ? this.aliasOf(n, s.parent) : x.alias;
            if (i === 0) r = v; else if (v !== r) return ALIAS_UNKNOWN;
          }
          return r;
        }
      }
      return ALIASES.get(n) || null;
    }

    // ── Pipelines ──

    runPipe(pipe, scope, out) {
      if (pipe.k !== 'pipe') { this.exec(pipe, scope, out); return; }
      const list = pipe.items;
      if (list.length === 1 && list[0].k !== 'cmd') {
        this.voided = null;
        const v = this.ev(list[0], scope);
        // (`$i++`, `[void]…` and a method that returns nothing, as a
        // statement, write nothing.)
        const x = list[0];
        if (out && !(x.k === 'post' || (x.k === 'un' && (x.op === '++' || x.op === '--')) || (x.k === 'cast' && normType(x.type) === 'void') || (v === null && this.voided === x))) this.emit(out, v);
        return;
      }
      let input = null;
      let k = 0;
      if (list[0].k !== 'cmd') {
        const v = this.ev(list[0], scope);
        input = new Out();
        if (isUnk(v) || isT(v, 'part')) input.unk = true;
        else if (v === null) { input.a.push(null); }
        else this.emit(input, v);
        k = 1;
      }
      for (; k < list.length; k++) {
        const res = new Out();
        try { this.runCommand(list[k], scope, input, res); } finally { this.drop(input); }
        input = res;
      }
      if (out) {
        if (input.unk) out.unk = true;
        // The items move to `out`, already counted.
        for (const x of input.a) { if (out.a.length >= MAX_ARRAY) fail(); out.a.push(x); }
        out.held += input.held;
        input.held = 0;
      } else this.drop(input);
    }

    // A pipeline (or a statement) as a value: an expression's value as it
    // is; a command's output collapsed.
    pipeValue(p, scope) {
      if (!p) return null;
      if (p.k === 'pipe' && p.items.length === 1 && p.items[0].k !== 'cmd') return this.ev(p.items[0], scope);
      if (p.k === 'assign') { this.evAssign(p, scope); return this.assignedValue(p, scope); }
      const out = new Out();
      if (p.k === 'pipe' || p.k === 'chain') this.runPipe(p, scope, out);
      else {
        const r = this.exec(p, scope, out);
        if (r && r.unknown) out.unk = true;
      }
      return this.collapse(out, p);
    }

    assignedValue(p, scope) {
      const t = p.target.k === 'cast' ? p.target.x : p.target;
      if (t.k === 'var') return t.scope === 'env' ? this.getEnv(t.id, t) : this.readVar(t.id, (t.scope === 'global' || t.scope === 'script') ? this.global : scope, t);
      return unk(p);
    }

    // A script block's statements, run here (dot-sourced), as a value.
    runBlockValue(sb, scope) {
      const out = new Out();
      const r = this.execList(sb.body, scope, out);
      if (r && r.unknown) out.unk = true;
      return this.collapse(out, sb);
    }

    // ── Expressions ──

    ev(node, scope) {
      let v;
      const k = node.k;
      const d0 = this.depth;
      if (k === 'str' || k === 'num') { this.b.tick(1); return node.v; }
      if (d0 + 1 > MAX_NEST) v = unk(node);
      else {
        this.depth = d0 + 1;
        try {
          v = this.ev0(node, scope);
        } catch (e) {
          this.depth = d0;
          if (e !== FAIL) throw e;
          v = unk(node);
        }
        this.depth = d0;
        // (What made a value not known may have thrown: a `try` around it
        // runs its catch as an arm.)
        if (isUnk(v) && k !== 'var' && k !== 'paren' && k !== 'sb') this.mayThrow();
      }
      // A large string built here is counted as churn (see script-eval.js).
      if (typeof v === 'string' && v.length >= 65536 && k !== 'var' && k !== 'paren') this.b.churn(v.length * 2);
      // The first value is remembered for the rewrite; one that changes
      // when the node runs again is not written back.
      if (node.vn === undefined) {
        node.vn = 1;
        if ((typeof v === 'string' && v.length > MAX_LITERAL) || (isT(v, 'part') && sizeOf(v) > 2 * MAX_LITERAL)) node.variant = true;
        else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' || v === null || isT(v, 'char') || isT(v, 'part') || isUnk(v) || isT(v, 'sb')) {
          node.val = v;
          if (typeof v === 'string' || isT(v, 'part')) this.keepVal(v);
        } else node.val = UNKNOWN;
      } else if (!node.variant) {
        // Code read inside a loop is never written back as a literal
        // (`stable`), nor is a variable holding a long string: their later
        // values are not compared with their first, which for a long
        // string read on every pass of a decoder loop would cost the
        // string's length each time.
        if (this.loopDepth > 0 || (k === 'var' && typeof v === 'string' && v.length > 256)) node.variant = true;
        else {
          node.vn++;
          const a = node.val;
          if ((typeof a === 'string' || a !== v) && !this.same(a, v)) node.variant = true;
        }
      }
      if (this.loopDepth > 0) node.inLoop = true;
      // A method that returns nothing (`$list.RemoveAt(0)`): $null as a
      // value; as a statement it writes nothing (`runPipe`).
      if (v === VOID) { this.voided = node; return null; }
      return v;
    }

    ev0(node, scope) {
      this.b.tick(1);
      switch (node.k) {
        case 'xstr': return this.expand(node.parts, scope, node);
        case 'word': return this.wordValue(node, scope);
        case 'var': return this.getVar(node, scope);
        case 'mname': return node.v;
        case 'splat': return this.getVar(node.v, scope);
        case 'sub': {
          const out = new Out();
          const r = this.execList(node.body, scope, out);
          if (r && r.unknown) out.unk = true;
          return this.collapse(out, node);
        }
        case 'arrsub': {
          const out = new Out();
          // (`@(x)` of one expression is x, in the statement around it:
          // an error in it ends that statement, as pwsh has it.)
          const one = node.body.length === 1 && node.body[0].k === 'pipe' && node.body[0].items.length === 1 ? node.body[0].items[0] : null;
          if (one && one.k !== 'cmd' && one.k !== 'post' && !(one.k === 'un' && (one.op === '++' || one.op === '--')) && !(one.k === 'cast' && normType(one.type) === 'void')) {
            this.voided = null;
            const v = this.ev(one, scope);
            if (!(v === null && this.voided === one)) this.emit(out, v);
            if (out.unk) { this.drop(out); return unk(node); }
            out.held = 0;
            this.slots(8);
            return born({ t: 'arr', a: out.a });
          }
          const r = this.execList(node.body, scope, out);
          if (r && r.unknown) out.unk = true;
          if (out.unk) { this.drop(out); return unk(node); }
          out.held = 0;
          this.slots(8);
          return born({ t: 'arr', a: out.a });
        }
        case 'paren': return node.x ? this.pipeValue(node.x, scope) : null;
        case 'hash': return this.makeHash(node, scope);
        case 'sb': return { t: 'sb', body: node.body, params: node.params, code: this.sbText(node), node };
        case 'arr': {
          const a = [];
          this.slots(8);
          for (const it of node.items) {
            if (a.length >= MAX_ARRAY) fail();
            const v = this.ev(it, scope);
            a.push(v);
            this.slots(1);
            this.store(undefined, v);
          }
          return born({ t: 'arr', a });
        }
        case 'un': return this.evUnary(node, scope);
        case 'post': return this.evUpdate(node, scope, false);
        case 'bin': return this.evBinary(node, scope);
        case 'cast': {
          const v = this.cast(node.type, this.ev(node.x, scope), node);
          // `[ref]$x` handed to a method may be set by it.
          if (normType(node.type) === 'ref' && node.x.k === 'var') this.setVar(node.x.id, unk(node.x), scope, node.x.scope);
          return v;
        }
        case 'type': return { t: 'type', name: normType(node.name), disp: node.name };
        case 'member': return this.evMember(node, scope);
        case 'invoke': return this.evInvoke(node, scope);
        case 'index': return this.evIndex(node, scope);
        case 'assign': this.evAssign(node, scope); return this.assignedValue(node, scope);
        case 'pipe': case 'chain': return this.pipeValue(node, scope);
        case 'cmd': { const out = new Out(); this.runCommand(node, scope, null, out); return this.collapse(out, node); }
        case 'if': case 'foreach': case 'for': case 'while': case 'do': case 'switch': case 'try': return this.pipeValue(node, scope);
        default: return unk(node);
      }
    }

    // A script block's text: between its braces, as written.
    sbText(node) {
      const src = this.currentSrc(node);
      return src ? src.slice(node.s + 1, node.e - 1) : '';
    }

    currentSrc(node) {
      if (node.src) return node.src;
      const p = this.currentProg;
      return p ? p.src : '';
    }

    // An expandable string's parts, joined: a string, or a partly known
    // one when some part is not known.
    expand(parts, scope, node) {
      let s = '';
      let pieces = null;
      for (const p of parts) {
        let t;
        if (typeof p === 'string') t = p;
        else {
          const h = this.tmp(s);
          const v = h ? this.evHolding(h, p, scope) : this.ev(p, scope);
          if (isUnk(v) || isT(v, 'part')) {
            if (!pieces) pieces = [];
            if (s) pieces.push(s);
            s = '';
            if (isT(v, 'part')) { for (const x of v.p) pieces.push(x); } else pieces.push({ node: p });
            if (pieces.length > 64) fail();
            continue;
          }
          t = this.str(v);
        }
        if (s.length + t.length > this.b.maxString) fail();
        s += t;
      }
      if (!pieces) return s;
      if (s) pieces.push(s);
      return { t: 'part', p: pieces };
    }

    // A bare word's value: a single variable or expression as its value
    // (`New-Object $type`), a word of text and expansions as a string.
    wordValue(node, scope) {
      const parts = node.parts;
      if (parts.length === 1 && typeof parts[0] !== 'string') {
        const p = parts[0];
        return this.ev(p, scope);
      }
      return this.expand(parts, scope, node);
    }

    makeHash(node, scope) {
      const h = born({ t: 'hash', m: new Map() });
      this.slots(8);
      for (const it of node.items) {
        const k = this.ev(it.key, scope);
        const v = this.pipeValue(it.value, scope);
        if (isUnk(k) || isT(k, 'part')) continue;
        this.hashSet(h, k, v);
      }
      return h;
    }

    hashKey(k) {
      if (typeof k === 'string') return 's' + lower(k);
      if (typeof k === 'number') return 'n' + k;
      if (isT(k, 'char')) return 'c' + lower(String.fromCharCode(k.c));
      if (typeof k === 'boolean' || k === null) return 'o' + String(k);
      fail();
      return '';
    }

    hashSet(h, k, v) {
      const key = this.hashKey(k);
      this.touch(h);
      const old = h.m.get(key);
      if (!old) {
        if (h.m.size >= 65536) fail();
        this.slots(4);
        if (key.length > 64) { this.b.work(key.length); this.b.hold(key.length * 4); }
      }
      this.store(old ? old.v : undefined, v);
      h.m.set(key, { k, v });
    }

    hashGet(h, k) {
      if (typeof k === 'string' && k.length > 64) this.b.work(k.length);
      const e = h.m.get(this.hashKey(k));
      return e ? e.v : null;
    }

    // ── Assignment ──

    evAssign(node, scope) {
      const x = node.x;
      let v;
      if (node.op === '=') v = (x.k === 'pipe' || x.k === 'chain' || x.k === 'assign') ? this.pipeValue(x, scope) : this.pipeValue(x, scope);
      else {
        // (`$x += …` in a function or a script block, where `$x` is not
        // its own: PowerShell does not read the caller's `$x`, and what
        // it starts from is not followed here.)
        const t0 = node.target.k === 'cast' ? node.target.x : node.target;
        const nonLocal = t0.k === 'var' && !t0.scope && !scope.root && !scope.vars.has(t0.id);
        const cur = nonLocal ? unk(t0) : this.ev(node.target, scope);
        const h = this.tmp(cur);
        let r;
        try { r = this.pipeValue(x, scope); } finally { this.untmp(h); }
        if (node.op === '??=') v = cur === null ? r : cur;
        else if (node.op === '+=' && isT(cur, 'arr') && !cur.shared && !isUnk(r) && this.isPlainVar(node.target)) {
          // `$a += x` on an array only this variable holds: grown in
          // place (PowerShell copies; nothing else can see the difference).
          const it = items(r);
          const add = it || [r];
          if (cur.a.length + add.length > MAX_ARRAY) fail();
          this.b.work(add.length);
          this.slots(add.length);
          this.touch(cur);
          for (const y of add) { this.store(undefined, y); cur.a.push(y); }
          return;
        } else v = this.arith(node.op.slice(0, -1), cur, r, node);
      }
      this.assignTo(node.target, v, scope, node);
    }

    isPlainVar(t) { return t.k === 'var' && t.scope !== 'env'; }

    assignTo(t, v, scope, node) {
      if (t.k === 'cast') { v = isUnk(v) ? v : this.castOrUnknown(t.type, v, t); t = t.x; }
      if (t.k === 'var') {
        if (t.scope === 'variable') { this.setVar(t.id, v, scope, null); return; }
        if (isT(v, 'arr')) { const fresh = v.home === undefined; this.setVar(t.id, v, scope, t.scope, t); if (!fresh) v.shared = true; return; }
        this.setVar(t.id, v, scope, t.scope, t);
        return;
      }
      if (t.k === 'arr') {
        // `$a, $b = …`: one item each, the last takes the rest.
        const list = items(v);
        t.items.forEach((x, i) => {
          let y;
          if (isUnk(v)) y = unk(x);
          else if (!list) y = i === 0 ? v : null;
          else if (i < t.items.length - 1) y = i < list.length ? list[i] : null;
          else { const rest = list.slice(i); y = rest.length === 0 ? null : rest.length === 1 ? rest[0] : this.newArr(rest); }
          this.assignTo(x, y, scope, node);
        });
        return;
      }
      if (t.k === 'index') {
        const h = this.tmp(v);
        let o, ix;
        try { o = this.ev(t.obj, scope); ix = this.ev(t.x, scope); } finally { this.untmp(h); }
        if (isUnk(o)) { this.writeThrough(o); this.taint(t.obj, scope); return; }
        if (isUnk(ix)) { this.loseObj(o); this.taint(t.obj, scope); return; }
        this.setIndex(o, ix, v, t, scope);
        return;
      }
      if (t.k === 'member') {
        const h = this.tmp(v);
        let o, name;
        try { o = this.ev(t.obj, scope); name = this.memberNameOf(t.name, scope); } finally { this.untmp(h); }
        if (isUnk(o)) { this.writeThrough(o); this.taint(t.obj, scope); return; }
        if (name === null) { if (isT(o, 'obj') && o.cls === 'variable') this.unfollowed++; this.loseObj(o); this.taint(t.obj, scope); return; }
        this.setMember(o, name, v, t);
      }
    }

    taint(objNode, scope) {
      if (objNode.k === 'var') this.setVar(objNode.id, unk(objNode), scope, objNode.scope);
    }

    setIndex(o, ix, v, node, scope) {
      if (isT(o, 'hash')) { this.hashSet(o, ix, v); return; }
      this.touch(o);
      if (isT(o, 'arr') || isT(o, 'bytes')) {
        let i = toInt(ix);
        const n = isT(o, 'arr') ? o.a.length : o.b.length;
        if (i < 0) i += n;
        // (Past the end: PowerShell's error, the array as it was.)
        if (i < 0 || i >= n) netError('Index was outside the bounds of the array');
        if (isT(o, 'bytes')) {
          if (isUnk(v)) { this.taint(node.obj, scope); return; }
          o.b[i] = toInt(v, 'byte');
          return;
        }
        this.store(o.a[i], v);
        o.a[i] = v;
        return;
      }
      this.taint(node.obj, scope);
    }

    evUpdate(node, scope, prefix) {
      const x = node.x;
      const old = this.ev(x, scope);
      if (isUnk(old)) { this.assignTo(x, unk(node), scope, node); return unk(node); }
      const n = toNum(old);
      const nv = node.op === '++' ? n + 1 : n - 1;
      this.assignTo(x, nv, scope, node);
      return prefix ? nv : n;
    }

    // ── Operators ──

    evUnary(node, scope) {
      const op = node.op;
      if (op === '++' || op === '--') return this.evUpdate(node, scope, true);
      const v = this.ev(node.x, scope);
      if (op === ',') { if (isUnk(v)) return unk(node); this.slots(9); this.store(undefined, v); return born({ t: 'arr', a: [v] }); }
      if (isUnk(v) || isT(v, 'part')) return unk(node);
      switch (op) {
        case '!': case 'not': { const t = truthy(v); if (t === null) fail(); return !t; }
        case '-': { const n = toNum(v); return -n; }
        case '+': return toNum(v);
        case 'bnot': return ~toBitInt(v);
        case 'join': {
          const list = items(v);
          return list ? this.joinItems(list, '') : this.str(v);
        }
        case 'split': {
          // Unary -split: on runs of white space, the ends trimmed.
          const list = items(v) || [v];
          const out = [];
          for (const x of list) {
            const s = this.str(x).trim();
            this.b.work(s.length);
            if (s) for (const w of s.split(/\s+/)) { if (out.length >= MAX_ARRAY) fail(); out.push(w); }
          }
          return this.newArr(out);
        }
        default: fail(); return null;
      }
    }

    evBinary(node, scope) {
      const op = node.op;
      if (op === 'and' || op === 'or') {
        const a = truthy(this.ev(node.a, scope));
        if (a === false && op === 'and') return false;
        if (a === true && op === 'or') return true;
        const b = truthy(this.ev(node.b, scope));
        if (a === null || b === null) fail();
        return b;
      }
      const a = this.ev(node.a, scope);
      const h = this.tmp(a);
      const b = h ? this.evHolding(h, node.b, scope) : this.ev(node.b, scope);
      if (op === 'is' || op === 'isnot') {
        if (isUnk(a) || !isT(b, 'type')) fail();
        const r = this.isType(a, b.name);
        if (r === null) fail();
        return op === 'is' ? r : !r;
      }
      if (op === 'as') { if (isUnk(a) || !isT(b, 'type')) fail(); return this.castOrNull(b.name, a, node); }
      if (isUnk(a) || isUnk(b) || isT(a, 'part') || isT(b, 'part')) {
        if (op === '+' && (typeof a === 'string' || isT(a, 'part')) && (isPrim(b) || isUnk(b) || isT(b, 'part'))) return this.partial(a, b);
        fail();
      }
      switch (op) {
        case '+': case '-': case '*': case '/': case '%': return this.arith(op, a, b, node);
        case '..': return this.range(a, b);
        case 'f': return this.format(a, b);
        case 'join': {
          const sep = this.str(b);
          const list = items(a);
          return list ? this.joinItems(list, sep) : this.str(a);
        }
        case 'split': return this.splitOp(a, b, node.cs);
        case 'replace': return this.replaceOp(a, b, node.cs);
        case 'match': case 'notmatch': return this.filterOr(a, (x) => { const r = this.matchOp(x, b, node.cs, !items(a)); return r === null ? null : op === 'match' ? r : !r; });
        case 'like': case 'notlike': return this.filterOr(a, (x) => { const r = this.likeOp(x, b, node.cs); return r === null ? null : op === 'like' ? r : !r; });
        case 'eq': case 'ne': return this.filterOr(a, (x) => { const r = this.eqOp(x, b, node.cs); return r === null ? null : op === 'eq' ? r : !r; });
        case 'gt': case 'lt': case 'ge': case 'le': return this.filterOr(a, (x) => this.orderOp(op, x, b, node.cs));
        case 'contains': case 'notcontains': { const list = items(a) || [a]; this.b.work(list.length); const r = list.some(x => this.eqOp(x, b, node.cs)); return op === 'contains' ? r : !r; }
        case 'in': case 'notin': { const list = items(b) || [b]; this.b.work(list.length); const r = list.some(x => this.eqOp(a, x, node.cs)); return op === 'in' ? r : !r; }
        case 'band': return this.bit(a, b, (x, y) => x & y);
        case 'bor': return this.bit(a, b, (x, y) => x | y);
        case 'bxor': return this.bit(a, b, (x, y) => x ^ y);
        case 'shl': { const n = toBitInt(b) & 63; return this.bit(a, n, (x) => x << BigInt(n), true); }
        case 'shr': { const n = toBitInt(b) & 63; return this.bit(a, n, (x) => x >> BigInt(n), true); }
        case 'xor': { const x = truthy(a), y = truthy(b); if (x === null || y === null) fail(); return x !== y; }
        default: fail(); return null;
      }
    }

    // A bitwise operator on Int64 values (32-bit when they fit).
    bit(a, b, f, big) {
      const x = toBitInt(a), y = typeof b === 'number' && big ? b : toBitInt(b);
      if (!big && x >= -2147483648 && x <= 2147483647 && y >= -2147483648 && y <= 2147483647) return f(x, y);
      const r = big ? f(BigInt.asIntN(64, BigInt(x))) : f(BigInt.asIntN(64, BigInt(x)), BigInt.asIntN(64, BigInt(y)));
      const n = Number(BigInt.asIntN(64, r));
      if (!Number.isSafeInteger(n)) fail();
      return n;
    }

    // A comparison on an array is a filter: the items for which it holds.
    filterOr(a, f) {
      const list = items(a);
      if (!list) { const r = f(a); if (r === null) fail(); return r; }
      this.b.work(list.length);
      const out = [];
      for (const x of list) { const r = f(x); if (r === null) fail(); if (r) out.push(x); }
      return this.newArr(out);
    }

    partial(a, b) {
      const piece = (v) => {
        if (typeof v === 'string') return [v];
        if (isT(v, 'part')) return v.p;
        if (isUnk(v)) return [{ node: v.node }];
        return [this.str(v)];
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

    // `+ - * / %`, by the left operand's type.
    arith(op, a, b, node) {
      if (isUnk(a) || isUnk(b) || isT(a, 'part') || isT(b, 'part')) {
        if (op === '+' && (typeof a === 'string' || isT(a, 'part'))) return this.partial(a, b);
        fail();
      }
      if (op === '+') {
        if (a === null || a === undefined) {
          if (isT(b, 'arr')) return this.newArr(b.a.slice());
          return b;
        }
        if (typeof a === 'string' || isT(a, 'char')) {
          const s = this.str(a), t = this.str(b);
          if (s.length + t.length > this.b.maxString) fail();
          return s + t;
        }
        if (isT(a, 'arr') || isT(a, 'bytes')) {
          const left = items(a);
          const right = items(b) || [b];
          if (left.length + right.length > MAX_ARRAY) fail();
          return this.newArr(left.concat(right));
        }
        if (isT(a, 'hash')) {
          if (!isT(b, 'hash')) fail();
          const h = born({ t: 'hash', m: new Map() });
          this.slots(8);
          for (const e of a.m.values()) this.hashSet(h, e.k, e.v);
          for (const e of b.m.values()) { if (h.m.has(this.hashKey(e.k))) fail(); this.hashSet(h, e.k, e.v); }
          return h;
        }
        return this.numResult(toNum(a) + this.numOf(b));
      }
      if (op === '*') {
        if (typeof a === 'string') {
          const n = toInt(b);
          if (n < 0) fail();
          if (a.length * n > this.b.maxString) fail();
          this.b.work(a.length * n);
          return a.repeat(n);
        }
        if (isT(a, 'arr') || isT(a, 'bytes')) {
          const n = toInt(b);
          const list = items(a);
          if (n < 0 || list.length * n > MAX_ARRAY) fail();
          const out = [];
          for (let i = 0; i < n; i++) for (const x of list) out.push(x);
          return this.newArr(out);
        }
        if (isT(a, 'char')) fail();
        return this.numResult(toNum(a) * this.numOf(b));
      }
      if (isT(a, 'arr') || isT(a, 'hash') || isT(a, 'bytes')) fail();
      const x = toNum(a), y = this.numOf(b);
      if (op === '-') return this.numResult(x - y);
      if (op === '/') { if (y === 0) fail(); return this.numResult(x / y); }
      if (op === '%') { if (y === 0) fail(); return this.numResult(x % y); }
      fail();
      return null;
    }

    numOf(b) {
      if (isT(b, 'arr') || isT(b, 'hash') || isT(b, 'bytes') || isT(b, 'sb') || isT(b, 'obj')) fail();
      return toNum(b);
    }

    numResult(n) {
      if (Number.isNaN(n)) fail();
      return n;
    }

    // `a..b`: integers from a to b, either way.
    range(a, b) {
      const x = toInt(a, 'int'), y = toInt(b, 'int');
      const n = Math.abs(y - x) + 1;
      if (n > MAX_ARRAY) fail();
      this.b.work(n);
      const out = new Array(n);
      const d = y >= x ? 1 : -1;
      for (let i = 0; i < n; i++) out[i] = x + i * d;
      return this.newArr(out);
    }

    // Items joined with a separator (`-join`, `[string]::Join`).
    joinItems(list, sep) {
      let len = 0;
      this.b.work(list.length);
      // Characters (a [char[]] joined back): their codes, a chunk at a
      // time, rather than a string per character.
      if (!sep && list.length > 4096 && list.every(x => isT(x, 'char'))) {
        if (list.length > this.b.maxString) fail();
        let out = '';
        const codes = new Uint16Array(Math.min(8192, list.length));
        for (let i = 0; i < list.length; i += 8192) {
          const n = Math.min(8192, list.length - i);
          for (let j = 0; j < n; j++) codes[j] = list[i + j].c;
          out += String.fromCharCode.apply(null, n === codes.length ? codes : codes.subarray(0, n));
        }
        this.b.work(out.length);
        return out;
      }
      if (list.length > 65536) this.b.churn(list.length * 24);
      const parts = new Array(list.length);
      for (let i = 0; i < list.length; i++) {
        const x = list[i];
        if (isUnk(x) || isT(x, 'part')) fail();
        const t = itemStr(x);
        parts[i] = t;
        len += t.length + (i ? sep.length : 0);
        if (len > this.b.maxString) fail();
      }
      this.b.work(len);
      return parts.join(sep);
    }

    // A value as text, as PowerShell converts it: an array's items joined
    // with $OFS (a space unless the script set it).
    str(v) {
      if (isT(v, 'arr') || isT(v, 'bytes')) {
        const ofs = this.readVar('ofs', this.scopeNow || this.global, null);
        const sep = (ofs === null || isUnk(ofs)) ? ' ' : this.str(ofs);
        return this.joinItems(items(v), sep);
      }
      if (isUnk(v) || isT(v, 'part')) fail();
      return scalarStr(v);
    }

    // ── -f ──

    format(fmt, args) {
      const f = this.str(fmt);
      const list = items(args) || [args];
      // The text between the braces is copied a run at a time (see
      // ScriptEval.TextBuf).
      const out = new ScriptEval.TextBuf();
      const n = f.length;
      this.b.work(n);
      for (let i = 0; i < n; i++) {
        const c = f[i];
        if (c !== '{' && c !== '}') {
          let j = i + 1;
          while (j < n && f[j] !== '{' && f[j] !== '}') j++;
          out.add(f.slice(i, j));
          if (out.length > this.b.maxString) fail();
          i = j - 1;
          continue;
        }
        if (c === '{') {
          if (f[i + 1] === '{') { out.add('{'); i++; continue; }
          const e = f.indexOf('}', i);
          if (e < 0 || e - i > 64) fail();
          const m = /^\s*(\d+)\s*(?:,\s*(-?\d+)\s*)?(?::([^}]*))?$/.exec(f.slice(i + 1, e));
          if (!m) fail();
          const ix = +m[1];
          if (ix >= list.length) fail();
          let t = this.formatItem(list[ix], m[3]);
          if (m[2] !== undefined) {
            const w = +m[2];
            if (Math.abs(w) > this.b.maxString) fail();
            if (Math.abs(w) > t.length) t = w < 0 ? t.padEnd(-w) : t.padStart(w);
          }
          if (out.length + t.length > this.b.maxString) fail();
          out.add(t);
          i = e;
          continue;
        }
        if (f[i + 1] === '}') i++; else fail();
        out.add('}');
        if (out.length > this.b.maxString) fail();
      }
      return out.text();
    }

    formatItem(v, spec) {
      if (isUnk(v) || isT(v, 'part')) fail();
      if (spec === undefined || spec === '') return isT(v, 'arr') ? 'System.Object[]' : this.str(v);
      if (typeof v === 'number' || isT(v, 'char')) return this.numFormat(isT(v, 'char') ? v.c : v, spec);
      fail();
      return '';
    }

    // The numeric format strings scripts use on character codes: X / x
    // (hex), D (decimal), with a width.
    numFormat(n, spec) {
      const m = /^([xXdD])(\d{0,3})$/.exec(spec);
      if (!m || !Number.isInteger(n)) fail();
      const w = m[2] ? +m[2] : 0;
      if (m[1] === 'x' || m[1] === 'X') {
        if (n < 0) n = n >= -2147483648 ? n + 4294967296 : fail();
        const t = n.toString(16);
        return (m[1] === 'X' ? t.toUpperCase() : t).padStart(w, '0');
      }
      const t = String(Math.abs(n)).padStart(w, '0');
      return n < 0 ? '-' + t : t;
    }

    // ── Comparisons ──

    eqOp(a, b, cs) {
      if (isUnk(a) || isUnk(b) || isT(a, 'part') || isT(b, 'part')) return null;
      if (a === null || a === undefined) return b === null || b === undefined;
      if (b === null || b === undefined) return false;
      if (typeof a === 'string' || isT(a, 'char')) {
        if (isT(b, 'arr') || isT(b, 'hash')) return false;
        const s = this.str(a), t = scalarStrSafe(b);
        if (t === null) return false;
        if (s.length > 256 && t.length > 256) this.b.work(Math.min(s.length, t.length));
        return cs ? s === t : (s === t || (s.length === t.length && s.toLowerCase() === t.toLowerCase()));
      }
      if (typeof a === 'number') {
        if (typeof b === 'boolean') return a === (b ? 1 : 0);
        if (typeof b === 'number') return a === b;
        if (isT(b, 'char')) return a === b.c;
        if (typeof b === 'string') { const n = parseNumText(b); return n !== null && n === a; }
        return false;
      }
      if (typeof a === 'boolean') { const t = truthy(b); return t === null ? null : a === t; }
      return a === b;
    }

    orderOp(op, a, b, cs) {
      if (isUnk(a) || isUnk(b)) return null;
      let c;
      if (typeof a === 'string' || isT(a, 'char')) {
        const s = this.str(a), t = scalarStrSafe(b);
        if (t === null) return null;
        // Ordered as the culture orders them: exactly so only for
        // letters and digits (punctuation sorts differently).
        if (s.length + t.length > 256) this.b.work(s.length + t.length);
        if (!/^[A-Za-z0-9]*$/.test(s) || !/^[A-Za-z0-9]*$/.test(t)) return null;
        const x = cs ? s : s.toLowerCase(), y = cs ? t : t.toLowerCase();
        if (cs && x.toLowerCase() !== y.toLowerCase()) c = x.toLowerCase() < y.toLowerCase() ? -1 : 1;
        else if (cs) c = x === y ? 0 : null;
        else c = x === y ? 0 : x < y ? -1 : 1;
        if (c === null) return null;
      } else {
        if (b === null) b = 0;
        const x = toNum(a), y = toNum(b);
        c = x === y ? 0 : x < y ? -1 : 1;
      }
      return op === 'gt' ? c > 0 : op === 'lt' ? c < 0 : op === 'ge' ? c >= 0 : c <= 0;
    }

    // `-like`: `*`, `?`, `[a-z]`, and a backtick to escape.
    likeOp(a, b, cs) {
      if (isUnk(a) || isUnk(b)) return null;
      const s = this.str(a), p = this.str(b);
      return wildMatch(s, p, !cs, this.b);
    }

    isType(v, name) {
      switch (name) {
        case 'string': return typeof v === 'string';
        case 'char': return isT(v, 'char');
        case 'int32': return typeof v === 'number' && Number.isInteger(v) && v >= -2147483648 && v <= 2147483647;
        case 'double': return typeof v === 'number' && !Number.isInteger(v);
        case 'boolean': return typeof v === 'boolean';
        case 'array': case 'object[]': return isT(v, 'arr');
        case 'byte[]': return isT(v, 'bytes');
        case 'collections.hashtable': return isT(v, 'hash');
        case 'management.automation.scriptblock': return isT(v, 'sb');
        case 'object': return v !== null;
        default: return null;
      }
    }

    // ── Regular expressions ──
    //
    // The script's patterns are .NET's. One is translated to JavaScript
    // only where the two read it the same: `(?i)` at the start, classes,
    // escapes, quantifiers, `(?:…)`; `.` becomes `[^\n]` (.NET's dot takes
    // a carriage return, JavaScript's does not). The shorthand classes
    // (`\d`, `\w`, `\s`, `\b`) and case-blind matching agree on ASCII
    // text, so on other text the value is unknown; so is a `$` at the end
    // of a subject that ends with a newline (.NET's `$` also matches
    // before it). Named groups, back-references, look-around, inline
    // options other than a leading `(?i)`, and class subtraction are
    // refused. What is left is screened by `ScriptEval.regexShape` and
    // runs only when its worst case on the subject is small.
    regex(pat, cs) {
      const key = (cs ? 'c' : 'i') + pat;
      const cached = this.regexCache.get(key);
      if (cached) { if (cached === FAIL) fail(); return cached; }
      let r;
      try { r = this.translateRegex(pat, cs); } catch (e) { if (e === FAIL) { if (this.regexCache.size < 256) this.regexCache.set(key, FAIL); } throw e; }
      if (this.regexCache.size < 256) this.regexCache.set(key, r);
      return r;
    }

    translateRegex(pat, cs) {
      if (typeof safeRegex !== 'function') fail();
      let src = String(pat);
      if (src.length > 512) fail();
      this.b.work(src.length * 8);
      let icase = !cs;
      const lead = /^\(\?(-?)i\)/.exec(src);
      if (lead) { icase = lead[1] !== '-'; src = src.slice(lead[0].length); }
      let out = '';
      let ascii = icase;
      let dollar = false;
      let inClass = false;
      for (let i = 0; i < src.length; i++) {
        const c = src[i];
        if (c === '\\') {
          const d = src[i + 1];
          if (d === undefined) fail();
          if (/[AZzGQEkpPX1-9]/.test(d)) fail();
          if ('dwsbDWSB'.includes(d)) ascii = true;
          if (d === 'e') { out += '\\x1b'; i++; continue; }
          out += c + d;
          i++;
          continue;
        }
        if (inClass) {
          if (c === '-' && src[i + 1] === '[') fail();
          if (c === '[' && src[i + 1] === ':') fail();
          if (c === ']') inClass = false;
          out += c;
          continue;
        }
        if (c === '[') { inClass = true; out += c; if (src[i + 1] === '^') { out += '^'; i++; } if (src[i + 1] === ']') { out += '\\]'; i++; } continue; }
        if (c === '.') { out += '[^\\n]'; continue; }
        if (c === '$') { dollar = true; out += c; continue; }
        if (c === '(' && src[i + 1] === '?' && src[i + 2] !== ':') fail();
        out += c;
      }
      if (inClass) fail();
      const flags = 'g' + (icase ? 'i' : '');
      const shape = ScriptEval.regexShape(out, flags);
      if (!shape) fail();
      const r = safeRegex(out, flags);
      if (!r || !r.ok || r.warning) fail();
      // Capture groups, for `$1` in a replacement.
      return { re: r.regex, shape, ascii, dollar, src: out, groups: countGroups(out) };
    }

    // One call of the engine on `subject` with `r`, when its worst case
    // is within the budget; else the value is unknown. The clock is read
    // after it.
    regexCall(r, subject, fn) {
      if (subject.length > this.b.maxString) fail();
      if (r.ascii && /[^\x00-\x7f]/.test(subject)) fail();
      if (r.dollar && /\n$/.test(subject)) fail();
      if (ScriptEval.regexCost(r.shape, subject.length) > this.b.maxRegexCost) fail();
      this.b.work(subject.length * 2);
      const out = fn();
      this.b.check();
      return out;
    }

    // Every match of `r` in `s`, left to right (as .NET's Matches): an
    // empty match moves one character on.
    // Each match of `r` in `s`, left to right (as .NET's Matches), handed
    // to `fn` as it is found (an empty match moves one character on); at
    // most `limit`. Returns how many there were.
    eachMatch(r, s, limit, fn) {
      return this.regexCall(r, s, () => {
        const re = r.re;
        re.lastIndex = 0;
        let n = 0, m;
        while ((m = re.exec(s)) !== null) {
          if (++n > MAX_ARRAY) fail();
          if ((n & 1023) === 0) this.b.tick(1);
          fn(m);
          if (limit && n >= limit) break;
          if (m[0] === '') re.lastIndex++;
          if (re.lastIndex > s.length) break;
        }
        return n;
      });
    }

    matchOp(a, b, cs, setMatches) {
      if (isUnk(a) || isUnk(b) || isT(a, 'part') || isT(b, 'part')) return null;
      const s = this.str(a);
      const r = this.regex(this.str(b), cs);
      const m = this.regexCall(r, s, () => { r.re.lastIndex = 0; return r.re.exec(s); });
      if (setMatches && m) {
        // $Matches: the match and its groups.
        const h = born({ t: 'hash', m: new Map() });
        this.slots(8);
        for (let g = 0; g < m.length; g++) if (m[g] !== undefined) this.hashSet(h, g, m[g]);
        this.setVar('matches', h, this.scopeNow || this.global, null);
      }
      return !!m;
    }

    // `-split pattern[, max[, options]]`: .NET's Regex.Split (captures
    // included), or a plain separator with 'SimpleMatch'.
    splitOp(a, b, cs) {
      const opts = items(b);
      const pat = opts ? opts[0] : b;
      const max = opts && opts.length > 1 ? toInt(opts[1]) : 0;
      const flags = opts && opts.length > 2 ? splitList(lower(this.str(opts[2]))) : [];
      if (isT(pat, 'sb') || max < 0) fail();
      for (const f of flags) if (f && !/^(?:simplematch|regexmatch|ignorecase|cultureinvariant|none)$/.test(f)) fail();
      const simple = flags.includes('simplematch');
      const sens = cs && !flags.includes('ignorecase');
      const sep = this.str(pat);
      const list = items(a) || [a];
      const out = [];
      for (const x of list) {
        const s = this.str(x);
        let ps;
        if (simple) {
          ps = this.splitPlain(s, sep, sens);
          if (max > 0 && ps.length > max) ps = ps.slice(0, max - 1).concat([ps.slice(max - 1).join(sep)]);
        } else ps = this.splitRegex(s, sep, sens, max);
        if (out.length + ps.length > MAX_ARRAY) fail();
        for (const p of ps) out.push(p);
      }
      return this.newArr(out);
    }

    splitPlain(s, sep, cs) {
      if (!sep) return [s];
      this.b.work(s.length);
      if (cs) return s.split(sep);
      const low = s.toLowerCase(), ls = sep.toLowerCase();
      if (low.length !== s.length || ls.length !== sep.length) fail();
      const out = [];
      let from = 0, j;
      while ((j = low.indexOf(ls, from)) >= 0) { out.push(s.slice(from, j)); from = j + sep.length; if (out.length > MAX_ARRAY) fail(); }
      out.push(s.slice(from));
      return out;
    }

    splitRegex(s, pat, cs, max) {
      const r = this.regex(pat, cs);
      if (max === 1) return [s];
      const out = [];
      let prev = 0;
      let held = 0;
      try {
        this.eachMatch(r, s, max > 1 ? max - 1 : 0, (m) => {
          out.push(s.slice(prev, m.index));
          for (let g = 1; g < m.length; g++) if (m[g] !== undefined) out.push(m[g]);
          if (out.length > MAX_ARRAY) fail();
          prev = m.index + m[0].length;
          this.b.hold(SLOT_BYTES * 2);
          held += SLOT_BYTES * 2;
        });
      } finally { this.b.release(held); }
      out.push(s.slice(prev));
      this.b.work(out.length);
      return out;
    }

    // `-replace pattern[, replacement]`.
    replaceOp(a, b, cs) {
      const opts = items(b);
      const pat = opts ? opts[0] : b;
      const rep = opts && opts.length > 1 ? opts[1] : '';
      if (isT(rep, 'sb')) fail();
      const r = this.regex(this.str(pat), cs);
      const repl = this.str(rep);
      const list = items(a);
      if (list) { const out = []; for (const x of list) out.push(this.regexReplace(r, this.str(x), repl)); return this.newArr(out); }
      return this.regexReplace(r, this.str(a), repl);
    }

    regexReplace(r, s, repl) {
      const out = new ScriptEval.TextBuf();
      let prev = 0;
      const n = this.eachMatch(r, s, 0, (m) => {
        out.add(s.slice(prev, m.index));
        out.add(expandNetReplacement(repl, m, s, this.b, r.groups));
        prev = m.index + m[0].length;
        if (out.length > this.b.maxString) fail();
      });
      if (!n) return s;
      out.add(s.slice(prev));
      if (out.length > this.b.maxString) fail();
      this.b.work(out.length);
      return out.text();
    }

    // ── Conversions to a type ──

    cast(type, v, node) {
      if (isUnk(v)) return unk(node);
      if (isT(v, 'part')) { if (normType(type) === 'string') return v; return unk(node); }
      const r = this.castTo(normType(type), v);
      return r === undefined ? unk(node) : r;
    }

    castOrUnknown(type, v, node) { return this.cast(type, v, node); }

    // `-as`: null where the conversion fails.
    castOrNull(type, v, node) {
      if (isUnk(v) || isT(v, 'part')) return unk(node);
      try {
        const r = this.castTo(normType(type), v);
        return r === undefined ? unk(node) : r;
      } catch (e) { if (e === FAIL) return null; throw e; }
    }

    // The value converted, undefined for a type the evaluator does not
    // know; a conversion PowerShell refuses throws.
    castTo(t, v) {
      if (t.endsWith('[]')) return this.castArray(t.slice(0, -2), v);
      switch (t) {
        case 'string': return v === null ? '' : this.str(v);
        case 'char': {
          if (isT(v, 'char')) return v;
          if (typeof v === 'string') { if (v.length !== 1) netError('Cannot convert to System.Char'); return ch(v.charCodeAt(0)); }
          if (typeof v === 'number') { if (!Number.isInteger(v)) fail(); if (v < 0 || v > 65535) netError('Cannot convert to System.Char'); return ch(v); }
          if (isT(v, 'arr') && v.a.length === 1 && !isT(v.a[0], 'arr')) return this.castTo(t, v.a[0]);
          fail();
          return null;
        }
        case 'byte': case 'sbyte': case 'int16': case 'uint16': case 'int32': case 'uint32': case 'int64': case 'uint64':
          if (isT(v, 'arr') && v.a.length === 1 && !isT(v.a[0], 'arr')) return this.castTo(t, v.a[0]);
          if (isT(v, 'arr') || isT(v, 'hash') || isT(v, 'obj') || isT(v, 'sb')) fail();
          return toInt(v, t);
        case 'double': case 'single': case 'decimal':
          if (isT(v, 'arr') && v.a.length === 1 && !isT(v.a[0], 'arr')) return this.castTo(t, v.a[0]);
          if (isT(v, 'arr') || isT(v, 'hash') || isT(v, 'obj')) fail();
          return toNum(v);
        case 'boolean': { const b = truthy(v); if (b === null) fail(); return b; }
        case 'object': case 'ref': case 'management.automation.psobject': return v;
        case 'void': return null;
        case 'array': return isT(v, 'arr') ? v : this.newArr(items(v) || [v]);
        case 'collections.hashtable': if (isT(v, 'hash')) return v; fail(); return null;
        case 'ordered': case 'collections.specialized.ordereddictionary': {
          if (!isT(v, 'hash')) fail();
          const h = born({ t: 'hash', m: new Map(v.m), ordered: true });
          this.slots(8 + v.m.size * 4);
          return h;
        }
        case 'management.automation.pscustomobject': if (isT(v, 'hash')) return v; return undefined;
        case 'text.regularexpressions.regex': return born({ t: 'obj', cls: 'regex', pat: this.str(v), str: this.str(v) });
        case 'io.memorystream': {
          const b = this.bytesOf(v);
          return this.memStream(b);
        }
        case 'type': return typeof v === 'string' ? { t: 'type', name: normType(v), disp: v } : undefined;
        case 'io.compression.compressionmode': return this.enumValue(v, ['Decompress', 'Compress']);
        case 'security.cryptography.ciphermode': return this.enumValue(v, [null, 'CBC', 'ECB', 'OFB', 'CFB', 'CTS']);
        case 'security.cryptography.paddingmode': return this.enumValue(v, [null, 'None', 'PKCS7', 'Zeros', 'ANSIX923', 'ISO10126']);
        default: return undefined;
      }
    }

    enumValue(v, names) {
      if (typeof v === 'number') { const n = names[v]; if (!n) fail(); return n; }
      const s = lower(this.str(v));
      const n = names.find(x => x && x.toLowerCase() === s);
      if (!n) fail();
      return n;
    }

    castArray(et, v) {
      const list = items(v) || (v === null ? [] : typeof v === 'string' && et === 'char' ? null : [v]);
      if (et === 'char' && typeof v === 'string') {
        if (v.length > MAX_ARRAY) fail();
        this.b.work(v.length);
        const a = new Array(v.length);
        for (let i = 0; i < v.length; i++) a[i] = ch(v.charCodeAt(i));
        return this.newArr(a);
      }
      if (et === 'byte') {
        if (isT(v, 'bytes')) return v;
        if (list.length > this.maxBytes()) fail();
        const b = new Uint8Array(list.length);
        for (let i = 0; i < list.length; i++) { const x = list[i]; if (isUnk(x)) fail(); b[i] = typeof x === 'number' && x >= 0 && x <= 255 && Number.isInteger(x) ? x : toInt(x, 'byte'); }
        return this.newBytes(b);
      }
      const name = normType(et);
      this.b.work(list.length);
      const out = new Array(list.length);
      for (let i = 0; i < list.length; i++) {
        const x = list[i];
        if (isUnk(x)) fail();
        const y = this.castTo(name, x);
        if (y === undefined) return undefined;
        out[i] = y;
      }
      return this.newArr(out);
    }

    // Bytes from a byte[], an array of numbers or characters.
    bytesOf(v) {
      if (isT(v, 'bytes')) return v.b;
      const list = items(v);
      if (!list) { if (typeof v === 'number') return Uint8Array.of(toInt(v, 'byte')); fail(); }
      if (list.length > this.maxBytes()) fail();
      this.b.work(list.length);
      const b = new Uint8Array(list.length);
      for (let i = 0; i < list.length; i++) b[i] = toInt(list[i], 'byte');
      return b;
    }

    memStream(b) {
      const n = b ? b.length : 0;
      return born({ t: 'obj', cls: 'stream', kind: 'memory', data: b || new Uint8Array(0), len: n, pos: 0, str: 'System.IO.MemoryStream', held: n });
    }

    // ── Members ──

    memberNameOf(nameNode, scope) {
      if (nameNode.k === 'mname') return nameNode.v;
      const v = this.ev(nameNode, scope);
      if (isUnk(v) || isT(v, 'part')) return null;
      const s = this.str(v);
      // Remembered for the rewrite (`.('Do'+'wnload')` → `.Download`).
      return s;
    }

    evMember(node, scope) {
      if (node.stat) {
        const t = this.ev(node.obj, scope);
        const name = this.memberNameOf(node.name, scope);
        if (!isT(t, 'type') || name === null) return unk(node);
        const r = this.staticMember(t.name, lower(name), node);
        if (r === undefined && STATIC_METHODS.has(t.name + '::' + lower(name))) {
          // A static method taken without calling it, to be called with
          // `.Invoke(…)`.
          return born({ t: 'obj', cls: 'smethod', type: t.name, name: lower(name), str: name });
        }
        return r === undefined ? unk(node) : r;
      }
      const o = this.ev(node.obj, scope);
      const h = this.tmp(o);
      let name;
      try { name = this.memberNameOf(node.name, scope); } finally { this.untmp(h); }
      if (name === null || isUnk(o) || isT(o, 'part')) return unk(node);
      const r = this.getMember(o, name, node);
      return r === undefined ? unk(node) : r;
    }

    getMember(o, name, node) {
      const n = lower(name);
      // Every value has a Count and a Length (PowerShell 3): $null's are 0,
      // a scalar's 1.
      if (o === null || o === undefined) return n === 'count' || n === 'length' ? 0 : null;
      if (typeof o === 'string') {
        if (n === 'length') return o.length;
        if (n === 'count') return 1;
        if (STRING_METHODS.has(n)) return born({ t: 'obj', cls: 'method', target: o, name: n, str: METHOD_TEXT.get(n) });
        return null;
      }
      if (isT(o, 'arr')) {
        if (n === 'length' || n === 'count' || n === 'longlength') return o.a.length;
        if (n === 'rank') return 1;
        if (ARRAY_METHODS.has(n)) return born({ t: 'obj', cls: 'method', target: o, name: n });
        // Member enumeration: the member of each item.
        this.b.work(o.a.length);
        const out = [];
        for (const x of o.a) {
          if (isUnk(x) || isT(x, 'arr')) return undefined;
          const r = this.getMember(x, name, node);
          if (r === undefined) return undefined;
          if (r !== null) out.push(r);
        }
        return out.length === 1 ? out[0] : this.newArr(out);
      }
      if (isT(o, 'bytes')) {
        if (n === 'length' || n === 'count' || n === 'longlength') return o.b.length;
        return undefined;
      }
      if (isT(o, 'hash')) {
        const e = o.m.get('s' + n);
        if (e) return e.v;
        if (n === 'count') return o.m.size;
        // A Hashtable lists its keys in the order of their hash codes, not
        // of their insertion: known for one entry, or for [ordered].
        if ((n === 'keys' || n === 'values') && o.m.size > 1 && !o.ordered) return undefined;
        if (n === 'keys') return this.newArr(Array.from(o.m.values(), x => x.k));
        if (n === 'values') return this.newArr(Array.from(o.m.values(), x => x.v));
        return null;
      }
      if (typeof o === 'number' || typeof o === 'boolean' || isT(o, 'char')) return n === 'count' || n === 'length' ? 1 : null;
      if (isT(o, 'sb')) return undefined;
      if (isT(o, 'type')) {
        if (n === 'name') return (o.disp || o.name).split('.').pop();
        if (n === 'fullname') return DISPLAY_TYPES.get(o.name) || undefined;
        return undefined;
      }
      if (isT(o, 'obj')) return this.objMember(o, n, node);
      return undefined;
    }

    objMember(o, n) {
      switch (o.cls) {
        case 'execctx':
          if (n === 'invokecommand') return born({ t: 'obj', cls: 'invokecmd', str: 'System.Management.Automation.CommandInvocationIntrinsics' });
          if (n === 'sessionstate') return born({ t: 'obj', cls: 'sessionstate', str: 'System.Management.Automation.SessionState' });
          return undefined;
        case 'sessionstate':
          if (n === 'invokecommand') return born({ t: 'obj', cls: 'invokecmd', str: 'System.Management.Automation.CommandInvocationIntrinsics' });
          if (n === 'psvariable') return born({ t: 'obj', cls: 'psvariables', str: 'System.Management.Automation.PSVariableIntrinsics' });
          return undefined;
        case 'variable': if (n === 'name') return o.name; if (n === 'value') return o.value; return undefined;
        case 'entry': if (n === 'name' || n === 'key') return o.name; if (n === 'value') return o.value; return undefined;
        case 'command': if (n === 'name') return o.name; if (n === 'commandtype') return 'Cmdlet'; return undefined;
        case 'member': if (n === 'name') return o.name; return undefined;
        case 'method':
          if (n === 'name') return o.name;
          if (n === 'overloaddefinitions' && o.str) return o.str;
          return undefined;
        case 'match': case 'group':
          if (n === 'value') return o.value;
          if (n === 'index') return o.index;
          if (n === 'length') return o.value.length;
          if (n === 'success') return true;
          if (n === 'groups' && o.cls === 'match') return this.newArr(o.groups.map((g, i) => (born({ t: 'obj', cls: 'group', value: g === undefined ? '' : g, index: 0, name: String(i), str: g === undefined ? '' : g }))));
          if (n === 'name') return o.name;
          return undefined;
        case 'encoding':
          if (n === 'webname' || n === 'bodyname') return { utf8: 'utf-8', ascii: 'us-ascii', unicode: 'utf-16', bigendianunicode: 'utf-16BE', utf32: 'utf-32', latin1: 'iso-8859-1', cp1252: 'Windows-1252' }[o.enc];
          return undefined;
        case 'stream':
          if (n === 'length') return this.streamBytes(o).length;
          if (n === 'position') return o.pos;
          if (n === 'canread' || n === 'canseek') return true;
          return undefined;
        case 'stringbuilder': if (n === 'length') return o.s.length; return undefined;
        case 'aes': {
          if (n === 'key') return o.key ? born({ t: 'bytes', b: o.key }) : undefined;
          if (n === 'iv') return o.iv ? born({ t: 'bytes', b: o.iv }) : undefined;
          if (n === 'mode') return o.mode ? o.mode.toUpperCase() : undefined;
          if (n === 'padding') return { pkcs7: 'PKCS7', zeros: 'Zeros', none: 'None', ansix923: 'ANSIX923', iso10126: 'ISO10126' }[o.padding];
          if (n === 'blocksize') return 128;
          if (n === 'keysize') return o.key ? o.key.length * 8 : o.keySize === undefined ? 256 : o.keySize === null ? undefined : o.keySize;
          return undefined;
        }
        case 'securestring': if (n === 'length') return o.plain.length; return undefined;
        case 'netcred':
          if (n === 'password') return o.plain;
          if (n === 'username') return o.user;
          if (n === 'securepassword') return born({ t: 'obj', cls: 'securestring', plain: o.plain, str: 'System.Security.SecureString' });
          return undefined;
        case 'pscred': if (n === 'username') return o.user; if (n === 'password') return born({ t: 'obj', cls: 'securestring', plain: o.plain, str: 'System.Security.SecureString' }); return undefined;
        case 'regex': return undefined;
        default: return undefined;
      }
    }

    setMember(o, name, v, node) {
      const n = lower(name);
      if (isT(o, 'hash')) { this.hashSet(o, name, v); return; }
      this.touch(o);
      if (isT(o, 'obj')) {
        if (o.cls === 'aes') {
          // (A value not known: what it sets is not known. Setting the key
          // or block size makes a new key or IV, as .NET does.)
          if (n === 'key') { o.key = isUnk(v) ? null : this.bytesOf(v); return; }
          if (n === 'iv') { o.iv = isUnk(v) ? null : this.bytesOf(v); return; }
          if (n === 'mode') { o.mode = isUnk(v) ? null : lower(this.castTo('security.cryptography.ciphermode', v)); return; }
          if (n === 'padding') { o.padding = isUnk(v) ? null : lower(this.castTo('security.cryptography.paddingmode', v)); return; }
          if (n === 'keysize') { o.key = null; o.keySize = isUnk(v) ? null : toInt(v); this.mayThrow(); return; }
          if (n === 'blocksize') { o.iv = null; if (isUnk(v) || toInt(v) !== 128) { o.mode = null; this.mayThrow(); } return; }
          if (n === 'feedbacksize') { this.mayThrow(); return; }
          this.loseObj(o, true);
          return;
        }
        if (o.cls === 'stream' && n === 'position') { if (!isUnk(v)) o.pos = toInt(v); else this.loseObj(o, true); return; }
        if (o.cls === 'variable' && n === 'value') { this.setVar(o.id, v, o.scope || this.global, null); o.value = v; return; }
        // (`$sb.Length = $sb.Length - 1`: the trailing separator cut; a
        // longer length pads with NUL.)
        if (o.cls === 'stringbuilder' && (n === 'length' || n === 'capacity')) {
          if (isUnk(v)) { this.loseObj(o, true); return; }
          const len = toInt(v);
          if (n === 'capacity') { if (len < o.s.length) netError('StringBuilder.Capacity: less than the current length'); return; }
          if (len < 0) netError('StringBuilder.Length: less than zero');
          if (len > this.b.maxString) fail();
          const t = len <= o.s.length ? o.s.slice(0, len) : o.s + '\0'.repeat(len - o.s.length);
          this.grow(o.s, t);
          o.s = t;
          return;
        }
        // (Any other property written: the object is not followed after.)
        this.loseObj(o, true);
      }
    }

    // ── Indexing ──

    evIndex(node, scope) {
      const o = this.ev(node.obj, scope);
      const h = this.tmp(o);
      const ix = h ? this.evHolding(h, node.x, scope) : this.ev(node.x, scope);
      if (isUnk(o) || isUnk(ix) || isT(o, 'part') || isT(ix, 'part')) return unk(node);
      return this.index(o, ix);
    }

    index(o, ix) {
      if (o === null) netError('Cannot index into a null array');
      // Reading a long string built by `+` makes the engine flatten it:
      // the clock is read after.
      if (typeof o === 'string' && o.length >= 4096) { this.b.work(64); try { return this.index0(o, ix); } finally { this.b.check(); } }
      return this.index0(o, ix);
    }

    index0(o, ix) {
      if (isT(o, 'hash')) {
        const keys = items(ix);
        if (keys) return this.newArr(keys.map(k => this.hashGet(o, k)));
        return this.hashGet(o, ix);
      }
      const n = typeof o === 'string' ? o.length : isT(o, 'arr') ? o.a.length : isT(o, 'bytes') ? o.b.length : -1;
      const at = (i) => {
        if (typeof i !== 'number') i = toInt(i);
        if (!Number.isInteger(i)) i = roundEven(i);
        if (n < 0) return i === 0 || i === -1 ? o : null;
        if (i < 0) i += n;
        if (i < 0 || i >= n) return undefined;
        if (typeof o === 'string') return ch(o.charCodeAt(i));
        if (isT(o, 'arr')) return o.a[i];
        return o.b[i];
      };
      if (isT(o, 'obj') && o.cls === 'members') {
        const i = toInt(ix);
        if (!(i >= 0 && i < o.names.length)) fail();
        return born({ t: 'obj', cls: 'member', name: o.names[i], str: o.names[i] });
      }
      if (isT(o, 'obj') || isT(o, 'sb')) fail();
      const list = items(ix);
      if (list) {
        this.b.work(list.length);
        const out = [];
        for (const i of list) { const v = at(i); if (v !== undefined) out.push(v); }
        return this.newArr(out);
      }
      const v = at(ix);
      return v === undefined ? null : v;
    }

    // ── Method calls ──

    evInvoke(node, scope) {
      if (node.stat) {
        const t = this.ev(node.obj, scope);
        const name = this.memberNameOf(node.name, scope);
        const args = this.argValues(node.args, scope);
        if (!isT(t, 'type') || name === null) return unkOut(node);
        const r = this.callStatic(t.name, lower(name), args, node, scope);
        return r === undefined ? unkOut(node) : r;
      }
      const o = this.ev(node.obj, scope);
      const h = this.tmp(o);
      let name, args;
      try {
        name = this.memberNameOf(node.name, scope);
        args = this.argValues(node.args, scope);
      } finally { this.untmp(h); }
      if (name === null && (isT(o, 'arr') || isT(o, 'bytes') || isT(o, 'hash') || isT(o, 'obj'))) this.loseObj(o, true);
      if (name === null || isUnk(o) || isT(o, 'part')) return unkOut(node);
      if (o === null) netError('You cannot call a method on a null-valued expression');
      const n = lower(name);
      const r = this.callMethod(o, n, args, node, scope);
      // (A method not followed, which may change what it is called on.)
      if (r === undefined && (isT(o, 'arr') || isT(o, 'bytes') || isT(o, 'hash') || isT(o, 'obj')) && !PURE_METHODS.has(n)) {
        // (An ArrayList's that returns nothing: nothing written.)
        const v = isT(o, 'arr') && o.list && LIST_VOID.has(n);
        this.loseObj(o, true);
        if (v) return VOID;
      }
      return r === undefined ? unkOut(node) : r;
    }

    argValues(list, scope) {
      const out = [];
      for (const a of list) out.push(this.ev(a, scope));
      return out;
    }

    // `args` all known (else the call is unknown).
    known(args) { for (const a of args) if (isUnk(a) || isT(a, 'part')) return false; return true; }

    callMethod(o, n, args, node, scope) {
      // Methods every value has.
      if (n === 'tostring' && args.length === 0) {
        if (isT(o, 'arr')) return 'System.Object[]';
        if (isT(o, 'bytes')) return 'System.Byte[]';
        if (isT(o, 'obj') && o.cls === 'stringbuilder') return o.s;
        try { return this.str(o); } catch (e) { if (e === FAIL) return undefined; throw e; }
      }
      if (!this.known(args)) {
        // The code a script block or InvokeScript would run is still read.
        if (isT(o, 'obj') && o.cls === 'invokecmd') return undefined;
        // (A method that may change what it is called on, given what is
        // not known: what it holds is not known now.)
        if ((isT(o, 'arr') || isT(o, 'bytes') || isT(o, 'hash') || isT(o, 'obj')) && !PURE_METHODS.has(n)) this.loseObj(o, true);
        return undefined;
      }
      if (typeof o === 'string') {
        if (o.length < 4096) return this.stringMethod(o, n, args, node);
        try { return this.stringMethod(o, n, args, node); } finally { this.b.check(); }
      }
      if (typeof o === 'number') {
        if (n === 'tostring' && args.length === 1) return this.numFormat(o, this.str(args[0]));
        return undefined;
      }
      if (isT(o, 'char')) return undefined;
      // (A method that may change what it is called on.)
      if ((isT(o, 'arr') || isT(o, 'bytes') || isT(o, 'hash') || isT(o, 'obj')) && !PURE_METHODS.has(n)) this.touch(o);
      if (isT(o, 'arr') || isT(o, 'bytes')) return this.arrayMethod(o, n, args, node, scope);
      if (isT(o, 'hash')) {
        if (n === 'add' && args.length === 2) { if (o.m.has(this.hashKey(args[0]))) netError('Hashtable.Add: item has already been added'); this.hashSet(o, args[0], args[1]); return VOID; }
        if (n === 'containskey' && args.length === 1) return o.m.has(this.hashKey(args[0]));
        if (n === 'remove' && args.length === 1) { o.m.delete(this.hashKey(args[0])); return VOID; }
        if (n === 'item' && args.length === 1) return this.hashGet(o, args[0]);
        return undefined;
      }
      if (isT(o, 'sb')) {
        // (`.Invoke()` and `.InvokeReturnAsIs()` end the block at its first
        // error and throw it to the caller, as a `try` would.)
        if (n === 'invoke' || n === 'invokereturnasis') return this.invokeGuarded(o, args, scope, node);
        if (n === 'getnewclosure') return o;
        return undefined;
      }
      if (isT(o, 'obj')) return this.objMethod(o, n, args, node, scope);
      if (isT(o, 'type') && n === 'getmembers' && args.length === 0 && o.name === 'runtime.interopservices.marshal') {
        return born({ t: 'obj', cls: 'members', names: MARSHAL_MEMBERS, str: 'System.Reflection.MemberInfo[]' });
      }
      return undefined;
    }

    // ── Strings (.NET Framework 4, as Windows PowerShell 5.1 calls them) ──

    stringMethod(s, n, a, node) {
      const S = (v) => this.str(v);
      const I = (v) => toInt(v);
      const max = this.b.maxString;
      switch (n) {
        case 'tochararray': {
          const st = a.length ? I(a[0]) : 0, len = a.length > 1 ? I(a[1]) : s.length - st;
          if (a.length === 1) fail();
          if (st < 0 || len < 0 || st + len > s.length) netError('ToCharArray: argument out of range');
          return this.castArray('char', s.substr(st, len));
        }
        case 'chars': case 'get_chars': { const i = I(a[0]); if (i < 0 || i >= s.length) netError('Chars: index out of range'); return ch(s.charCodeAt(i)); }
        case 'substring': {
          if (a.length < 1 || a.length > 2) fail();
          const st = I(a[0]);
          const len = a.length > 1 ? I(a[1]) : s.length - st;
          if (st < 0 || len < 0 || st + len > s.length) netError('Substring: argument out of range');
          return s.substr(st, len);
        }
        case 'replace': {
          if (a.length !== 2) fail();
          const x = S(a[0]), y = a[1] === null ? '' : S(a[1]);
          if (!x) fail();
          let count = 0, from = 0, j;
          while ((j = s.indexOf(x, from)) >= 0) { count++; from = j + x.length; }
          this.b.work(s.length);
          if (s.length + count * (y.length - x.length) > max) fail();
          return s.split(x).join(y);
        }
        case 'split': return this.stringSplit(s, a);
        case 'toupper': case 'toupperinvariant': return caseMap(s, true, this.b);
        case 'tolower': case 'tolowerinvariant': return caseMap(s, false, this.b);
        case 'trim': case 'trimstart': case 'trimend': {
          let set = null;
          if (a.length) { set = new Set(); for (const x of a) { const t = isT(x, 'arr') ? x.a.map(S).join('') : S(x); for (const c of t) set.add(c); } }
          const isTrim = set ? (c) => set.has(c) : (c) => isWhite(c.charCodeAt(0));
          let st = 0, e = s.length;
          if (n !== 'trimend') while (st < e && isTrim(s[st])) st++;
          if (n !== 'trimstart') while (e > st && isTrim(s[e - 1])) e--;
          this.b.work(s.length - (e - st));
          return s.slice(st, e);
        }
        case 'padleft': case 'padright': {
          const w = I(a[0]);
          const c = a.length > 1 ? S(a[1]) : ' ';
          if (c.length !== 1) fail();
          if (w < 0) netError('PadLeft: totalWidth is negative');
          if (w > max) fail();
          this.b.work(w);
          return n === 'padleft' ? s.padStart(w, c) : s.padEnd(w, c);
        }
        case 'indexof': case 'lastindexof': {
          const x = S(a[0]);
          if (/[^\x00-\x7f]/.test(x) && !isT(a[0], 'char')) fail();
          // (A start or a count past the string: .NET throws.)
          if (a.length > 2 || (n === 'lastindexof' && a.length > 1)) fail();
          if (a.length > 1) { const st = I(a[1]); if (st < 0 || st > s.length) netError('IndexOf: startIndex out of range'); }
          this.b.work(s.length);
          if (n === 'indexof') return s.indexOf(x, a.length > 1 ? I(a[1]) : 0);
          return a.length > 1 ? ScriptEval.lastIndex(s, x, I(a[1])) : ScriptEval.lastIndex(s, x);
        }
        case 'contains': this.b.work(s.length); return s.includes(S(a[0]));
        case 'startswith': return s.startsWith(S(a[0]));
        case 'endswith': return s.endsWith(S(a[0]));
        case 'insert': {
          const i = I(a[0]), x = S(a[1]);
          if (i < 0 || i > s.length) netError('Insert: startIndex out of range');
          if (s.length + x.length > max) fail();
          return s.slice(0, i) + x + s.slice(i);
        }
        case 'remove': {
          const i = I(a[0]);
          const len = a.length > 1 ? I(a[1]) : s.length - i;
          if (i < 0 || len < 0 || i + len > s.length) netError('Remove: argument out of range');
          return s.slice(0, i) + s.slice(i + len);
        }
        case 'clone': return s;
        case 'normalize': this.b.work(s.length); if (/[^\x00-\x7f]/.test(s)) fail(); return s;
        case 'equals': return a.length === 1 && typeof a[0] === 'string' && a[0] === s;
        case 'getbytes': return undefined;
        default: return undefined;
      }
    }

    // String.Split as .NET Framework 4 binds PowerShell's arguments: a
    // string is a set of separator characters (`.Split('@-%_')`); an
    // array of strings with an options argument splits on those strings.
    stringSplit(s, a) {
      let seps = null, strs = null, count = MAX_ARRAY, removeEmpty = false;
      const S = (v) => this.str(v);
      if (a.length === 0 || a[0] === null) seps = null;
      else if (isT(a[0], 'arr') && a.length > 1 && a[0].a.some(x => typeof x === 'string' && x.length !== 1)) strs = a[0].a.map(S);
      else if (isT(a[0], 'arr')) seps = new Set(a[0].a.map(S).join(''));
      else seps = new Set(S(a[0]));
      for (let k = 1; k < a.length; k++) {
        const x = a[k];
        if (typeof x === 'number') count = x;
        else { const o = lower(S(x)); if (o === 'removeemptyentries' || o === '1') removeEmpty = true; else if (o !== 'none' && o !== '0') fail(); }
      }
      if (count < 0) fail();
      if (count === 0) return this.newArr([]);
      this.b.work(s.length);
      const out = [];
      let from = 0;
      const push = (piece) => { if (!(removeEmpty && piece === '')) out.push(piece); if (out.length > MAX_ARRAY) fail(); };
      if (strs) {
        const list = strs.filter(Boolean);
        if (s.length * list.length > (1 << 26)) fail();
        this.b.work(s.length * list.length);
        let i = 0;
        while (i < s.length && out.length < count - 1) {
          const hit = list.find(x => s.startsWith(x, i));
          if (hit) { push(s.slice(from, i)); i += hit.length; from = i; } else i++;
        }
      } else {
        const isSep = seps && seps.size ? (c) => seps.has(c) : (c) => isWhite(c.charCodeAt(0));
        for (let i = 0; i < s.length && out.length < count - 1; i++) if (isSep(s[i])) { push(s.slice(from, i)); from = i + 1; }
      }
      push(s.slice(from));
      return this.newArr(out);
    }

    arrayMethod(o, n, a, node, scope) {
      const list = items(o);
      switch (n) {
        case 'foreach': {
          if (!a.length) fail();
          const f = a[0];
          const out = new Out();
          for (const x of list) {
            this.b.tick(1);
            if (isT(f, 'sb')) this.runSbItem(f, x, scope, out);
            else {
              const m = this.str(f);
              const r = a.length > 1 ? this.callMethod(x, lower(m), a.slice(1), node, scope) : this.getMember(x, m, node);
              if (r === undefined) fail();
              this.emit(out, r);
            }
          }
          if (out.unk) { this.drop(out); fail(); }
          out.held = 0;
          return this.newArr(out.a);
        }
        case 'where': {
          if (!isT(a[0], 'sb')) fail();
          const out = [];
          for (const x of list) {
            this.b.tick(1);
            const sink = new Out();
            this.runSbItem(a[0], x, scope, sink);
            const v = this.collapse(sink, node);
            const t = truthy(v);
            if (t === null) fail();
            if (t) out.push(x);
          }
          return this.newArr(out);
        }
        case 'contains': this.b.work(list.length); return list.some(x => this.eqOp(x, a[0], false));
        case 'indexof': { this.b.work(list.length); for (let i = 0; i < list.length; i++) if (this.eqOp(list[i], a[0], true)) return i; return -1; }
        case 'clone': return isT(o, 'bytes') ? this.newBytes(o.b.slice()) : this.newArr(o.a.slice());
        case 'getvalue': return this.index(o, a[0]);
        case 'add': {
          if (!isT(o, 'arr') || !o.list) fail();
          if (o.a.length >= MAX_ARRAY) fail();
          this.slots(1);
          this.store(undefined, a[0]);
          o.a.push(a[0]);
          return o.generic ? VOID : o.a.length - 1;
        }
        case 'addrange': {
          if (!isT(o, 'arr') || !o.list) fail();
          const more = items(a[0]) || [a[0]];
          if (o.a.length + more.length > MAX_ARRAY) fail();
          this.b.work(more.length);
          this.slots(more.length);
          for (const x of more) { this.store(undefined, x); o.a.push(x); }
          return VOID;
        }
        case 'toarray': return isT(o, 'arr') ? this.newArr(o.a.slice()) : o;
        case 'reverse': if (isT(o, 'arr') && o.list) { this.b.work(o.a.length); o.a.reverse(); return VOID; } return undefined;
        case 'insert': {
          if (!isT(o, 'arr') || !o.list) fail();
          const i = toInt(a[0]);
          if (o.a.length >= MAX_ARRAY) fail();
          if (i < 0 || i > o.a.length) netError('Insert: index out of range');
          this.b.work(o.a.length);
          this.slots(1);
          o.a.splice(i, 0, a[1]);
          return VOID;
        }
        case 'removeat': if (isT(o, 'arr') && o.list) { const i = toInt(a[0]); if (i < 0 || i >= o.a.length) netError('RemoveAt: index out of range'); this.b.work(o.a.length); o.a.splice(i, 1); return VOID; } return undefined;
        case 'clear': if (isT(o, 'arr') && o.list) { o.a.length = 0; return VOID; } return undefined;
        default: return undefined;
      }
    }

    // ── .NET objects ──

    objMethod(o, n, a, node, scope) {
      const S = (v) => this.str(v);
      switch (o.cls) {
        case 'invokecmd':
          if (n === 'invokescript' && a.length >= 1) return this.layerValue(node, S(a[0]), 'InvokeScript', scope, !this.isLiteralArg(node, 0));
          if (n === 'newscriptblock' && a.length === 1) return this.scriptBlockFrom(S(a[0]), node, 'NewScriptBlock');
          if (n === 'expandstring' && a.length === 1) return this.expandString(S(a[0]), scope);
          if ((n === 'getcommand' || n === 'getcmdlet' || n === 'getcommandname') && a.length >= 1) {
            const r = this.findCommands(S(a[0]));
            if (!r || r.length !== 1) return undefined;
            return n === 'getcommandname' ? r[0] : born({ t: 'obj', cls: 'command', name: r[0], str: r[0] });
          }
          return undefined;
        case 'psvariables':
          if ((n === 'get' || n === 'getvalue') && a.length === 1) {
            const id = lower(S(a[0]));
            const v = this.readVar(id, scope, node);
            return n === 'getvalue' ? v : born({ t: 'obj', cls: 'variable', id, name: S(a[0]), value: v, str: 'System.Management.Automation.PSVariable' });
          }
          if (n === 'set' && a.length === 2) { this.setVar(lower(S(a[0])), a[1], scope, null); return VOID; }
          return undefined;
        case 'method':
          if (n === 'invoke') return this.callMethod(o.target, o.name, a, node, scope);
          return undefined;
        case 'smethod':
          if (n === 'invoke') return this.callStatic(o.type, o.name, a, node, scope);
          return undefined;
        case 'encoding': {
          if (n === 'getstring') {
            let b = this.bytesOf(a[0]);
            if (a.length === 3) { const i = toInt(a[1]), c = toInt(a[2]); if (i < 0 || c < 0 || i + c > b.length) fail(); b = b.subarray(i, i + c); }
            if (b.length > this.maxBytes()) fail();
            // Text past the longest string is not decoded at all.
            const per = o.enc === 'unicode' || o.enc === 'bigendianunicode' ? 2 : o.enc === 'utf32' ? 4 : 1;
            if (b.length / per > this.b.maxString * (per === 1 ? 4 : 1)) fail();
            this.b.work(b.length);
            const t = decodeBytes(b, o.enc);
            if (t.length > this.b.maxString) fail();
            return t;
          }
          if (n === 'getbytes') {
            const s = isT(a[0], 'arr') ? this.joinItems(a[0].a, '') : S(a[0]);
            this.b.work(s.length);
            return this.newBytes(encodeText(s, o.enc));
          }
          if (n === 'getchars') return this.castArray('char', decodeBytes(this.bytesOf(a[0]), o.enc));
          return undefined;
        }
        case 'stream': return this.streamMethod(o, n, a);
        case 'reader': {
          if (n === 'readtoend') {
            const b = this.streamRest(o.stream);
            // Bytes that cannot make a string short enough (a character
            // takes at most four) are not decoded; text decoded and then
            // found too long is dropped, and counted as churn (a longer
            // one returned is counted where it is used, as every large
            // result).
            if (b.length > this.b.maxString * 4) fail();
            this.b.work(b.length);
            const t = readerText(b, o.enc);
            if (t.length > this.b.maxString) { this.b.churn(t.length * 2); fail(); }
            return t;
          }
          if (n === 'close' || n === 'dispose') return VOID;
          return undefined;
        }
        case 'stringbuilder': {
          if (n === 'append' || n === 'appendline') {
            let t = a.length ? (isT(a[0], 'arr') && a[0].a.every(x => isT(x, 'char')) ? this.joinItems(a[0].a, '') : S(a[0])) : '';
            if (a.length === 2) { const c = toInt(a[1]); if (c < 0 || c > this.b.maxString) fail(); t = t.repeat(c); }
            if (n === 'appendline') t += '\r\n';
            if (o.s.length + t.length > this.b.maxString) fail();
            this.grow(o.s, o.s + t);
            o.s += t;
            return o;
          }
          if (n === 'insert') { const i = toInt(a[0]); const t = S(a[1]); if (i < 0 || i > o.s.length || o.s.length + t.length > this.b.maxString) fail(); o.s = o.s.slice(0, i) + t + o.s.slice(i); this.b.hold(t.length * 2); return o; }
          if (n === 'replace') { const r = this.stringMethod(o.s, 'replace', a, node); if (typeof r !== 'string') return undefined; this.grow(o.s, r); o.s = r; return o; }
          if (n === 'clear') { o.s = ''; return o; }
          if (n === 'remove') { const r = this.stringMethod(o.s, 'remove', a, node); o.s = r; return o; }
          return undefined;
        }
        case 'aes': {
          if (n === 'createdecryptor') {
            const key = a.length >= 1 ? this.bytesOf(a[0]) : o.key;
            const iv = a.length >= 2 ? this.bytesOf(a[1]) : o.iv;
            return born({ t: 'obj', cls: 'transform', key, iv, mode: o.mode, padding: o.padding, str: 'System.Security.Cryptography.ICryptoTransform' });
          }
          if (n === 'dispose' || n === 'clear') return VOID;
          return undefined;
        }
        case 'transform': {
          if (n === 'transformfinalblock' && a.length === 3) {
            const b = this.bytesOf(a[0]);
            const i = toInt(a[1]), c = toInt(a[2]);
            if (i < 0 || c < 0 || i + c > b.length) fail();
            return this.newBytes(aesDecrypt(o.key, o.iv, b.subarray(i, i + c), o.mode, o.padding, this.b));
          }
          if (n === 'dispose') return VOID;
          return undefined;
        }
        case 'pscred': if (n === 'getnetworkcredential') return born({ t: 'obj', cls: 'netcred', user: o.user, plain: o.plain, str: 'System.Net.NetworkCredential' }); return undefined;
        case 'regex': {
          const r = born({ t: 'obj', cls: 'regex', pat: o.pat });
          if (n === 'matches' || n === 'match' || n === 'replace' || n === 'split' || n === 'ismatch') return this.callStatic('text.regularexpressions.regex', n, [a[0], r.pat].concat(a.slice(1)), node, scope);
          return undefined;
        }
        case 'securestring': if (n === 'dispose' || n === 'makereadonly') return VOID; return undefined;
        default: return undefined;
      }
    }

    // The bytes a stream holds or produces (a deflate, gzip or crypto
    // stream: what it decodes the stream under it to, once).
    streamBytes(o) {
      if (o.kind === 'memory') return o.data.subarray(0, o.len);
      if (!o.out) {
        const src = this.streamRest(o.src);
        let b;
        if (o.kind === 'crypto') b = aesDecrypt(o.xf.key, o.xf.iv, src, o.xf.mode, o.xf.padding, this.b);
        else b = inflate(src, o.kind === 'gzip', this.maxBytes(), this.b);
        this.b.hold(b.length);
        o.held = b.length;
        o.out = b;
      }
      return o.out;
    }

    // What is left to read of a stream (and it is read).
    streamRest(o) {
      if (!isT(o, 'obj') || o.cls !== 'stream') fail();
      const b = this.streamBytes(o);
      const rest = b.subarray(Math.min(o.pos, b.length));
      this.touch(o);
      o.pos = b.length;
      return rest;
    }

    streamMethod(o, n, a) {
      switch (n) {
        case 'toarray': return this.newBytes(this.streamBytes(o).slice());
        case 'getbuffer': return this.newBytes(this.streamBytes(o).slice());
        case 'copyto': {
          const d = a[0];
          if (!isT(d, 'obj') || d.cls !== 'stream' || d.kind !== 'memory') fail();
          this.writeStream(d, this.streamRest(o));
          return VOID;
        }
        case 'read': {
          const buf = a[0];
          if (!isT(buf, 'bytes')) fail();
          const off = toInt(a[1]), cnt = toInt(a[2]);
          if (off < 0 || cnt < 0 || off + cnt > buf.b.length) fail();
          const b = this.streamBytes(o);
          const k = Math.max(0, Math.min(cnt, b.length - o.pos));
          this.touch(buf);
          buf.b.set(b.subarray(o.pos, o.pos + k), off);
          o.pos += k;
          this.b.work(k);
          return k;
        }
        case 'write': {
          if (o.kind !== 'memory') fail();
          const b = this.bytesOf(a[0]);
          const off = a.length > 1 ? toInt(a[1]) : 0, cnt = a.length > 2 ? toInt(a[2]) : b.length - off;
          if (off < 0 || cnt < 0 || off + cnt > b.length) fail();
          this.writeStream(o, b.subarray(off, off + cnt));
          return VOID;
        }
        case 'seek': o.pos = toInt(a[0]); return o.pos;
        case 'close': case 'dispose': case 'flush': return VOID;
        default: return undefined;
      }
    }

    writeStream(d, b) {
      this.touch(d);
      const need = d.pos + b.length;
      if (need > this.maxBytes()) fail();
      if (need > d.data.length) {
        const nb = new Uint8Array(Math.max(need, Math.min(this.maxBytes(), d.data.length * 2 + 64)));
        nb.set(d.data.subarray(0, d.len));
        this.b.hold(nb.length - d.data.length);
        d.held = nb.length;
        d.data = nb;
      }
      d.data.set(b, d.pos);
      d.pos += b.length;
      if (d.pos > d.len) d.len = d.pos;
      this.b.work(b.length);
    }

    // ── Types: static members, methods and constructors ──

    staticMember(t, n) {
      switch (t) {
        case 'text.encoding': {
          if (n === 'utf7') return undefined;
          return ENCODINGS.has(n) ? encodingObj(n) : undefined;
        }
        case 'string': if (n === 'empty') return ''; return undefined;
        case 'char': if (n === 'maxvalue') return ch(65535); if (n === 'minvalue') return ch(0); return undefined;
        case 'int32': if (n === 'maxvalue') return 2147483647; if (n === 'minvalue') return -2147483648; return undefined;
        case 'byte': if (n === 'maxvalue') return 255; if (n === 'minvalue') return 0; return undefined;
        case 'environment': if (n === 'newline') return '\r\n'; return undefined;
        case 'io.compression.compressionmode': if (n === 'decompress') return 'Decompress'; if (n === 'compress') return 'Compress'; return undefined;
        case 'security.cryptography.ciphermode': return ['cbc', 'ecb', 'ofb', 'cfb', 'cts'].includes(n) ? n.toUpperCase() : undefined;
        case 'security.cryptography.paddingmode': return { pkcs7: 'PKCS7', zeros: 'Zeros', none: 'None', ansix923: 'ANSIX923', iso10126: 'ISO10126' }[n];
        case 'text.regularexpressions.regexoptions': return n === 'righttoleft' ? 'RightToLeft' : n === 'ignorecase' ? 'IgnoreCase' : n === 'none' ? 'None' : undefined;
        case 'stringsplitoptions': return n === 'removeemptyentries' ? 'RemoveEmptyEntries' : n === 'none' ? 'None' : undefined;
        case 'management.automation.scriptblock': return undefined;
        default: return undefined;
      }
    }

    callStatic(t, n, a, node, scope) {
      if (n === 'new') return this.construct(t, a, node);
      if (!this.known(a)) {
        if (t === 'management.automation.scriptblock' || t === 'scriptblock') return undefined;
        return undefined;
      }
      const S = (v) => this.str(v);
      switch (t) {
        case 'string':
          if (n === 'join' && a.length >= 2) {
            const sep = S(a[0]);
            const list = a.length === 2 ? (items(a[1]) || [a[1]]) : a.slice(1);
            return this.joinItems(list, sep);
          }
          if (n === 'concat') {
            const list = a.length === 1 ? (items(a[0]) || [a[0]]) : a;
            return this.joinItems(list, '');
          }
          if (n === 'format' && a.length >= 1) return this.format(a[0], a.length === 2 ? a[1] : this.newArr(a.slice(1)));
          if (n === 'isnullorempty') return a[0] === null || S(a[0]) === '';
          if (n === 'copy') return S(a[0]);
          return undefined;
        case 'char':
          if (n === 'convertfromutf32') { const c = toInt(a[0]); if (c < 0 || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) fail(); return String.fromCodePoint(c); }
          if (n === 'tostring') return S(this.castTo('char', a[0]));
          return undefined;
        case 'convert': return this.convertMethod(n, a);
        case 'text.encoding':
          if (n === 'getencoding') {
            const k = CODE_PAGES.get(lower(S(a[0])));
            if (!k) return undefined;
            const name = { utf8: 'utf8', ascii: 'ascii', unicode: 'unicode', bigendianunicode: 'bigendianunicode', utf32: 'utf32', latin1: 'latin1', cp1252: 'default' }[k];
            return encodingObj(name);
          }
          return undefined;
        case 'management.automation.scriptblock':
          if (n === 'create' && a.length === 1) return this.scriptBlockFrom(S(a[0]), node, 'ScriptBlock.Create');
          return undefined;
        case 'text.regularexpressions.regex': return this.regexStatic(n, a, node);
        case 'array':
          if (n === 'reverse' && a.length === 1) {
            if (isT(a[0], 'arr')) { this.touch(a[0]); this.b.work(a[0].a.length); a[0].a.reverse(); return VOID; }
            if (isT(a[0], 'bytes')) { this.touch(a[0]); this.b.work(a[0].b.length); a[0].b.reverse(); return VOID; }
            fail();
          }
          if (n === 'indexof' && a.length === 2) return this.arrayMethod(a[0], 'indexof', [a[1]], node, scope);
          return undefined;
        case 'math': {
          const x = a.map(toNum);
          switch (n) {
            case 'floor': return Math.floor(x[0]);
            case 'ceiling': return Math.ceil(x[0]);
            case 'truncate': return Math.trunc(x[0]);
            case 'abs': return Math.abs(x[0]);
            case 'round': if (a.length === 1) return roundEven(x[0]); return undefined;
            case 'pow': return Math.pow(x[0], x[1]);
            case 'sqrt': return Math.sqrt(x[0]);
            case 'min': return Math.min(x[0], x[1]);
            case 'max': return Math.max(x[0], x[1]);
            default: return undefined;
          }
        }
        case 'int32': case 'int16': case 'int64': case 'byte': case 'uint16': case 'uint32': case 'uint64': case 'sbyte':
          if (n === 'parse') {
            const s = S(a[0]).trim();
            const style = a.length > 1 ? lower(S(a[1])) : '';
            let v;
            if (style === 'hexnumber' || style === 'allowhexspecifier' || style === '515' || style === '512') {
              if (!/^[0-9a-f]{1,13}$/i.test(s)) fail();
              v = parseInt(s, 16);
            } else {
              if (!/^[+-]?\d{1,16}$/.test(s)) fail();
              v = Number(s);
            }
            const r = INT_RANGES[t];
            if (r && (v < r[0] || v > r[1])) fail();
            return v;
          }
          return undefined;
        case 'runtime.interopservices.marshal': {
          const p = a[0];
          if (/^securestringto/.test(n)) {
            if (!isT(p, 'obj') || p.cls !== 'securestring') fail();
            return born({ t: 'obj', cls: 'pointer', plain: p.plain, str: 'System.IntPtr' });
          }
          if (/^ptrtostring/.test(n)) {
            if (!isT(p, 'obj') || p.cls !== 'pointer') return undefined;
            return p.plain;
          }
          if (/^zerofree|^freehglobal|^freebstr/.test(n)) return VOID;
          return undefined;
        }
        case 'environment':
          if (n === 'getenvironmentvariable' && a.length >= 1) return this.getEnv(lower(S(a[0])), node) === undefined ? null : this.getEnv(lower(S(a[0])), node);
          if (n === 'setenvironmentvariable' && a.length >= 2) { this.setEnv(lower(S(a[0])), a[1]); return VOID; }
          if (n === 'expandenvironmentvariables') return this.expandPercent(S(a[0]));
          return undefined;
        case 'bitconverter':
          if (n === 'tostring') { const b = this.bytesOf(a[0]); this.b.work(b.length * 3); if (b.length * 3 > this.b.maxString) fail(); return Array.from(b, x => x.toString(16).toUpperCase().padStart(2, '0')).join('-'); }
          return undefined;
        case 'security.cryptography.aes': case 'security.cryptography.symmetricalgorithm': case 'security.cryptography.rijndael':
          if (n === 'create') return this.construct('security.cryptography.aesmanaged', [], node);
          return undefined;
        case 'activator':
          if (n === 'createinstance' && a.length >= 1 && isT(a[0], 'type')) return this.construct(a[0].name, a.slice(1), node);
          return undefined;
        default: return undefined;
      }
    }

    convertMethod(n, a) {
      const S = (v) => this.str(v);
      switch (n) {
        case 'frombase64string': {
          const s = S(a[0]);
          if (s.length > this.maxBytes() * 2) fail();
          this.b.work(s.length);
          const b = fromBase64(s);
          if (!b) fail();
          return this.newBytes(b);
        }
        case 'tobase64string': {
          const b = this.bytesOf(a[0]);
          if (b.length * 4 / 3 > this.b.maxString) fail();
          this.b.work(b.length * 2);
          return toBase64(b);
        }
        case 'fromhexstring': {
          const s = S(a[0]);
          if (s.length % 2 || !/^[0-9a-f]*$/i.test(s) || s.length / 2 > this.maxBytes()) fail();
          const b = new Uint8Array(s.length / 2);
          for (let i = 0; i < b.length; i++) b[i] = parseInt(s.substr(2 * i, 2), 16);
          return this.newBytes(b);
        }
        case 'toint16': case 'toint32': case 'toint64': case 'tobyte': case 'tosbyte': case 'touint16': case 'touint32': case 'touint64': {
          const kind = n.slice(2);
          if (a.length === 2) {
            const base = toInt(a[1]);
            const s = S(a[0]).trim();
            const digits = { 2: /^[01]{1,64}$/, 8: /^[0-7]{1,22}$/, 10: /^[+-]?\d{1,19}$/, 16: /^(?:0x)?[0-9a-f]{1,16}$/i }[base];
            if (!digits || !digits.test(s)) fail();
            let v = base === 10 ? Number(s) : parseInt(s.replace(/^0x/i, ''), base);
            // Two's complement in the target's width for base 2 / 8 / 16.
            const bits = { int16: 16, uint16: 16, int32: 32, uint32: 32, byte: 8, sbyte: 8, int64: 64, uint64: 64 }[kind];
            if (base !== 10 && bits < 53) {
              if (v >= 2 ** bits) fail();
              if (kind[0] !== 'u' && kind !== 'byte' && v >= 2 ** (bits - 1)) v -= 2 ** bits;
            }
            if (!Number.isSafeInteger(v)) fail();
            const r = INT_RANGES[kind];
            if (r && (v < r[0] || v > r[1])) fail();
            return v;
          }
          return toInt(a[0], kind);
        }
        case 'tochar': {
          const v = a[0];
          if (typeof v === 'string') { if (v.length !== 1) fail(); return ch(v.charCodeAt(0)); }
          return this.castTo('char', toInt(v, 'uint16'));
        }
        case 'todouble': case 'tosingle': case 'todecimal': return toNum(a[0]);
        case 'toboolean': { const s = typeof a[0] === 'string' ? lower(a[0].trim()) : null; if (s === 'true') return true; if (s === 'false') return false; if (s !== null) fail(); return truthy(a[0]); }
        case 'tostring': {
          if (a.length === 2 && typeof a[0] === 'number') {
            const base = toInt(a[1]);
            if (![2, 8, 10, 16].includes(base)) fail();
            let v = toInt(a[0], 'long');
            if (v < 0) { if (base === 10) return String(v); if (v < -2147483648) fail(); v += 4294967296; }
            return v.toString(base);
          }
          if (a.length === 1) return S(a[0]);
          return undefined;
        }
        default: return undefined;
      }
    }

    regexStatic(n, a, node) {
      const S = (v) => this.str(v);
      if (n === 'escape' || n === 'unescape') this.b.work(S(a[0]).length * 2);
      if (n === 'escape') return S(a[0]).replace(/[\\*+?|{[()^$.#\s]/g, (c) => ({ '\n': '\\n', '\r': '\\r', '\t': '\\t', '\f': '\\f', ' ': '\\ ' }[c] || '\\' + c));
      if (n === 'unescape') return S(a[0]).replace(/\\(.)/g, (m, c) => ({ n: '\n', r: '\r', t: '\t', f: '\f' }[c] || c));
      const s = S(a[0]), pat = S(a[1]);
      const optIx = n === 'replace' ? 3 : 2;
      const opts = a.length > optIx ? splitList(lower(S(a[optIx]))) : [];
      let icase = false, rtl = false;
      for (const o of opts) {
        if (o === 'ignorecase' || o === '1') icase = true;
        else if (o === 'righttoleft' || o === '64') rtl = true;
        else if (o !== 'none' && o !== '0' && o !== 'cultureinvariant') fail();
      }
      const r = this.regex(pat, !icase);
      const asMatch = (m) => (born({ t: 'obj', cls: 'match', value: m[0], index: m.index, groups: Array.from(m), str: m[0] }));
      if (n === 'ismatch') return this.regexCall(r, s, () => { r.re.lastIndex = 0; return r.re.test(s); });
      if (n === 'matches' || n === 'match') {
        let ms = [];
        let held = 0;
        try {
          this.eachMatch(r, s, n === 'match' && !rtl ? 1 : 0, (m) => { ms.push(m); this.b.hold(OBJECT_BYTES); held += OBJECT_BYTES; });
        } catch (e) { this.b.release(held); throw e; }
        if (rtl) {
          // Right to left gives the same matches in reverse only for a
          // pattern that always matches exactly one character.
          if (!(r.shape.w === 1 && !r.shape.unb && r.shape.ways === 1) || ms.some(m => m[0].length !== 1)) fail();
          ms = ms.slice().reverse();
          if (n === 'match') ms = ms.slice(0, 1);
        }
        if (n === 'match') return ms.length ? asMatch(ms[0]) : born({ t: 'obj', cls: 'match', value: '', index: 0, groups: [''], str: '' });
        this.b.work(ms.length);
        this.slots(ms.length * 8);
        return this.newArr(ms.map(asMatch));
      }
      if (rtl) fail();
      if (n === 'replace') return this.regexReplace(r, s, S(a[2]));
      if (n === 'split') return this.newArr(this.splitRegex(s, pat, !icase, 0));
      return undefined;
    }

    // `New-Object T args` / `[T]::new(args)`.
    construct(t, a, node) {
      if (t.endsWith('[]')) {
        const n = toInt(a[0]);
        const et = normType(t.slice(0, -2));
        if (et === 'byte') { if (n < 0 || n > this.maxBytes()) fail(); return this.newBytes(new Uint8Array(n)); }
        if (n < 0 || n > MAX_ARRAY) fail();
        const fill = et === 'char' ? ch(0) : (et === 'int32' || et === 'int64' || et === 'int16') ? 0 : null;
        return this.newArr(new Array(n).fill(fill));
      }
      if (!this.known(a)) return undefined;
      switch (t) {
        case 'net.webclient': return born({ t: 'obj', cls: 'host', name: 'System.Net.WebClient' });
        case 'io.memorystream': {
          if (!a.length) return this.memStream(null);
          const b = this.bytesOf(a[0]);
          return this.memStream(b);
        }
        case 'io.compression.deflatestream': case 'io.compression.gzipstream': {
          const src = a[0];
          if (!isT(src, 'obj') || src.cls !== 'stream') fail();
          if (lower(this.str(a[1])) !== 'decompress' && a[1] !== 0) return undefined;
          // Streams over streams: a few deep at most (each is read by
          // reading the one under it).
          if ((src.depth || 0) >= 8) fail();
          return born({ t: 'obj', cls: 'stream', kind: t.endsWith('gzipstream') ? 'gzip' : 'deflate', src, depth: (src.depth || 0) + 1, pos: 0, str: t.endsWith('gzipstream') ? 'System.IO.Compression.GZipStream' : 'System.IO.Compression.DeflateStream' });
        }
        case 'security.cryptography.cryptostream': {
          const src = a[0], xf = a[1];
          if (!isT(src, 'obj') || src.cls !== 'stream' || !isT(xf, 'obj') || xf.cls !== 'transform') return undefined;
          if ((src.depth || 0) >= 8) fail();
          return born({ t: 'obj', cls: 'stream', kind: 'crypto', src, xf, depth: (src.depth || 0) + 1, pos: 0, str: 'System.Security.Cryptography.CryptoStream' });
        }
        case 'io.streamreader': {
          const src = a[0];
          if (!isT(src, 'obj') || src.cls !== 'stream') return undefined;
          let enc = null;
          if (a.length > 1 && isT(a[1], 'obj') && a[1].cls === 'encoding') enc = a[1].enc;
          else if (a.length > 1 && typeof a[1] !== 'boolean') return undefined;
          return born({ t: 'obj', cls: 'reader', stream: src, enc, str: 'System.IO.StreamReader' });
        }
        case 'text.stringbuilder': {
          const s = a.length && typeof a[0] === 'string' ? a[0] : '';
          return born({ t: 'obj', cls: 'stringbuilder', s, str: 'System.Text.StringBuilder' });
        }
        case 'security.cryptography.aesmanaged': case 'security.cryptography.aescryptoserviceprovider': case 'security.cryptography.rijndaelmanaged': case 'security.cryptography.aescng':
          return born({ t: 'obj', cls: 'aes', key: null, iv: null, mode: 'cbc', padding: 'pkcs7', str: 'System.Security.Cryptography.AesManaged' });
        case 'net.networkcredential': {
          const ss = a[1];
          if (a.length === 2 && isT(ss, 'obj') && ss.cls === 'securestring') return born({ t: 'obj', cls: 'netcred', user: this.str(a[0]), plain: ss.plain, str: 'System.Net.NetworkCredential' });
          if (a.length === 2 && typeof ss === 'string') return born({ t: 'obj', cls: 'netcred', user: this.str(a[0]), plain: ss, str: 'System.Net.NetworkCredential' });
          return undefined;
        }
        case 'management.automation.pscredential': {
          const ss = a[1];
          if (a.length === 2 && isT(ss, 'obj') && ss.cls === 'securestring') return born({ t: 'obj', cls: 'pscred', user: this.str(a[0]), plain: ss.plain, str: 'System.Management.Automation.PSCredential' });
          return undefined;
        }
        case 'string': {
          if (a.length === 2 && isT(a[0], 'char')) { const c = toInt(a[1]); if (c < 0 || c > this.b.maxString) fail(); this.b.work(c); return String.fromCharCode(a[0].c).repeat(c); }
          if (a.length >= 1 && isT(a[0], 'arr')) {
            const list = a.length === 3 ? a[0].a.slice(toInt(a[1]), toInt(a[1]) + toInt(a[2])) : a[0].a;
            return this.joinItems(list, '');
          }
          return undefined;
        }
        case 'text.utf8encoding': return encodingObj('utf8');
        case 'text.asciiencoding': return encodingObj('ascii');
        case 'text.unicodeencoding': return encodingObj(a.length && a[0] === true ? 'bigendianunicode' : 'unicode');
        case 'text.utf32encoding': return encodingObj('utf32');
        case 'collections.arraylist': case 'collections.generic.list[string]': case 'collections.generic.list[object]': case 'collections.generic.list[char]': case 'collections.generic.list[byte]': case 'collections.generic.list[int]': {
          const r = this.newArr([]);
          r.list = true;
          // (A List<T>'s Add returns nothing; an ArrayList's, the index.)
          if (t !== 'collections.arraylist') r.generic = true;
          return r;
        }
        case 'collections.hashtable': { this.slots(8); return born({ t: 'hash', m: new Map() }); }
        case 'text.regularexpressions.regex': return born({ t: 'obj', cls: 'regex', pat: this.str(a[0]), str: this.str(a[0]) });
        default: return undefined;
      }
    }

    // A script block made from a string: its code is a layer of the
    // script (read when it is made, run when it is called).
    scriptBlockFrom(code, node, kind) {
      const prog = this.parseLayer(code);
      // (Code part of which did not read: Create may throw.)
      if (!prog || prog.opaques) { this.mayThrow(); return undefined; }
      this.noteAssigned(prog);
      const layer = this.recordLayer(node, code, kind, true, prog);
      return { t: 'sb', body: prog.body, params: null, code, layer, prog, src: code };
    }

    isLiteralArg(node, i) {
      const a = node && node.args && node.args[i];
      return !!a && a.k === 'str';
    }

    // $ExecutionContext.InvokeCommand.ExpandString: the text as the inside
    // of a double-quoted string.
    expandString(s, scope) {
      if (s.length > this.b.maxString) fail();
      const p = new Parser(s + '"', this.b);
      let parts;
      try { parts = p.expandable((t, j) => j === s.length, false); } catch (e) { if (e instanceof ParseError) fail(); throw e; }
      const prog = { src: s };
      const saved = this.currentProg;
      this.currentProg = prog;
      try { return this.expand(parts, scope, null); } finally { this.currentProg = saved; }
    }

    // `%VAR%` with the variables the evaluator knows.
    expandPercent(s) {
      return s.replace(/%([^%\r\n]{1,64})%/g, (m, name) => {
        const v = this.getEnv(lower(name), null);
        if (isUnk(v)) fail();
        return v === null || v === undefined ? m : v;
      });
    }

    // ── Commands ──

    // A command's arguments: `{ param }` for `-Name`, `{ v, node }` for a
    // value (`colon`: written `-Name:value`). A splatted hashtable gives
    // named arguments, a splatted array positional ones.
    cmdArgs(elems, scope) {
      const out = [];
      for (const el of elems) {
        if (el.k === 'param') {
          if (el.arg) out.push({ param: el.name, v: this.ev(el.arg, scope), node: el.arg, colon: true, el });
          else out.push({ param: el.name, el });
          continue;
        }
        if (el.k === 'splat') {
          const v = this.getVar(el.v, scope);
          if (isT(v, 'hash')) { for (const e of v.m.values()) out.push({ param: lower(this.str(e.k)), v: e.v, colon: true }); continue; }
          const list = items(v);
          if (list) { for (const x of list) out.push({ v: x, node: el }); continue; }
          out.push({ v: unk(el), node: el });
          continue;
        }
        out.push({ v: this.ev(el, scope), node: el });
      }
      return out;
    }

    // Arguments bound to a cmdlet's parameters. `spec`: { params: names
    // that take a value, switches, pos: the positional order, rest: the
    // parameter that takes what is left }. A name matches by an
    // unambiguous prefix (`-WINdO` → WindowStyle).
    bind(args, spec) {
      const named = new Map();
      const pos = [];
      let unknownParam = false;
      const all = spec.params.concat(spec.switches || []);
      const match = (p) => {
        if (all.includes(p)) return p;
        if (spec.alias && spec.alias[p]) return spec.alias[p];
        const c = all.filter(x => x.startsWith(p));
        return c.length === 1 ? c[0] : null;
      };
      for (let i = 0; i < args.length; i++) {
        const x = args[i];
        if (x.param === undefined) { pos.push(x); continue; }
        const p = match(x.param);
        if (!p) { unknownParam = true; continue; }
        if ((spec.switches || []).includes(p)) { named.set(p, x.colon ? x : { v: true }); continue; }
        if (x.colon) { named.set(p, x); continue; }
        const nx = args[i + 1];
        if (nx && nx.param === undefined) { named.set(p, nx); i++; } else unknownParam = true;
      }
      const rest = [];
      for (const x of pos) {
        const p = (spec.pos || []).find(q => !named.has(q));
        if (p) named.set(p, x); else rest.push(x);
      }
      return { named, rest, unknownParam, get: (k) => (named.has(k) ? named.get(k).v : undefined), node: (k) => (named.has(k) ? named.get(k).node : null) };
    }

    // The command a name stands for, in PowerShell's order: an alias (the
    // script's or PowerShell's: `function ft` is not called by `ft`, which
    // is Format-Table), a function of the script's, a cmdlet, a program.
    resolveName(name, scope) {
      let n = lower(name);
      for (let hop = 0; ; hop++) {
        const a = this.aliasOf(n, scope);
        // (An alias arms, a loop or a `try` may have set or removed: what
        // the name runs is not known.)
        if (a === ALIAS_UNKNOWN) return { fn: UNKNOWN_FN };
        // (Aliases that come back to one already met: no command.)
        if (a && (a === lower(name) || hop >= 8)) return { key: '' };
        if (a && a !== n) { n = a; continue; }
        const fn = this.lookupFn(n, scope);
        if (fn) return { fn };
        break;
      }
      const key = ALIASES.get(n) || commandKey(n);
      if (CMDLET_IMPL.has(key) || NATIVE.has(key)) return { key };
      if (!key.includes('-') && CMDLET_IMPL.has('get-' + key)) return { key: 'get-' + key };
      return { key };
    }

    runCommand(node, scope, input, out) {
      this.b.tick(1);
      let name = null, target = null;
      const nv = this.ev(node.name, scope);
      if (isT(nv, 'sb')) target = nv;
      else if (isT(nv, 'obj') && nv.cls === 'command') name = nv.name;
      else if (typeof nv === 'string') name = nv;
      else if (isT(nv, 'char')) name = String.fromCharCode(nv.c);
      // The name, remembered for the rewrite.
      if (name !== null) this.noteName(node, name);
      const args = this.cmdArgs(node.elems, scope);
      // The common parameters that set a variable (-OutVariable, -ev, …):
      // what they set is not known.
      for (let i = 0; i < args.length; i++) {
        const p = args[i].param;
        if (p === undefined || !OUT_VARIABLE_PARAMS.test(p)) continue;
        const v = args[i].colon ? args[i].v : (args[i + 1] && args[i + 1].param === undefined ? args[i + 1].v : null);
        if (typeof v === 'string') this.setVar(lower(v.replace(/^\+/, '')), unk(node), scope, null);
        else this.opaque();
      }
      if (target) { this.invokeSb(target, args, input, scope, out, node, node.invoke === '.'); return; }
      // A name longer than any command's is not one.
      if (name !== null && name.length > 1024) { this.b.work(name.length); name = null; }
      // Code from outside the script dot-sourced into it (`. $x`,
      // `. .\lib.ps1`) or a module imported may set any variable.
      if (name === null) { out.unk = true; this.mayThrow(); this.loseReach(args, input); if (node.invoke === '.') this.opaque(); else this.unfollowed++; return; }
      const r = this.resolveName(name, scope);
      if (r.fn) { this.callFn(r.fn, args, input, scope, out, node); return; }
      const impl = CMDLET_IMPL.get(r.key) || NATIVE.get(r.key);
      if (!impl) {
        out.unk = true;
        this.mayThrow();
        // (A command not followed, handed the script's objects, may change
        // them: Add-Member, a script of its own. Not those that only read
        // or write out what they are given.)
        if (!READS_ONLY.has(r.key)) this.loseReach(args, input);
        if (node.invoke === '.' || /\.ps[md]?1$/i.test(name) || r.key === 'import-module') this.opaque();
        return;
      }
      impl.call(this, { node, scope, args, input, out, name: r.key });
      // (A cmdlet's errors that do not end it, not followed here: under
      // -ErrorAction Stop or $ErrorActionPreference Stop, or either not
      // known, one may have been raised.)
      if (this.cmdStop(args, scope) !== false) this.mayThrow();
    }

    // Does a cmdlet call raise its errors that do not end it (`-ErrorAction
    // Stop`, or $ErrorActionPreference Stop)? true, false, or null (not
    // known).
    cmdStop(args, scope) {
      for (let i = 0; i < args.length; i++) {
        const p = args[i].param;
        if (p === undefined || !EA_PARAM.test(p)) continue;
        const v = args[i].colon ? args[i].v : (args[i + 1] && args[i + 1].param === undefined ? args[i + 1].v : undefined);
        if (typeof v === 'number') return v === 1;
        if (typeof v === 'string') return /^\s*(?:stop|1)\s*$/i.test(v);
        return null;
      }
      return this.eapStop(scope);
    }

    noteName(node, name) {
      if (node.cname === undefined) {
        node.cname = name;
        if (this.resolvedChars < 65536) { this.resolvedChars += name.length; this.resolved.push(name); }
      } else if (node.cname !== name) node.cnameVariant = true;
      if (this.loopDepth > 0) node.inLoop = true;
    }

    // ── Functions and script blocks ──

    callFn(fn, args, input, scope, out, node) {
      // (A function not known: what it does is not followed.)
      if (fn === UNKNOWN_FN) { if (out) out.unk = true; this.mayThrow(); this.havocAll(scope); return; }
      fn.calls++;
      // (One of several functions, or none, arms left under the name: each
      // runs as an arm; none is a command not found, an error.)
      if (fn.alts) {
        if (out) out.unk = true;
        if (fn.alts.includes(null)) this.mayThrow();
        const arms = fn.alts.filter(Boolean).map(f => ({ k: 'callfn', fn: f, args, input, node }));
        if (arms.length) this.branchUnknown(arms, fn.alts.includes(null), scope, out);
        return;
      }
      if (fn.maybe) {
        // (A function a loop cut short may have defined: it, or the one
        // before it, ran.)
        if (out) out.unk = true;
        this.branchUnknown([{ k: 'callfn', fn: Object.assign({}, fn, { maybe: false }), args, input, node }].concat(fn.prev ? [{ k: 'callfn', fn: fn.prev, args, input, node }] : []), !fn.prev, scope, out);
        return;
      }
      const body = fn.body;
      const params = fn.params || body.params || [];
      this.invokeBody(body.body, params, args, input, scope, out, node, false, fn.filter, fn.sb || null);
    }

    invokeSb(sb, args, input, scope, out, node, dot) {
      this.invokeBody(sb.body, sb.params || [], args, input, scope, out, node, dot, false, sb);
    }

    // `$sb.Invoke(…)`: the block ends at its first error, which the
    // caller's statement then has (NetError). Where it may have thrown
    // without the evaluation following it, it may have ended there: what
    // it changed is not known on that way (`forgetCatchArm`), and its
    // value is not known.
    invokeGuarded(sb, args, scope, node) {
      const t0 = this.thrown, outer = this.track;
      const w = { vars: new Map(), env: new Set(), fns: new Set(), objs: new Set(), n: 0, over: false, start: SERIAL };
      let v, err = null;
      this.track = w;
      this.tryDepth++;
      try { v = this.callSbValue(sb, args, scope, node); } catch (e) {
        if (!(e instanceof NetError || e instanceof Thrown)) throw e;
        err = e;
      } finally {
        this.tryDepth--;
        this.track = outer;
        if (outer) this.mergeWrites(w, outer);
      }
      const may = this.thrown !== t0;
      // (It may have ended earlier, where the evaluation did not follow a
      // throw: on that way what it changed is not known.)
      if (may) this.branchUnknown([{ k: 'catcharm', w, body: EMPTY_BLOCK }], true, scope, null);
      if (err) throw err instanceof NetError ? err : new NetError('Invoke: the script block threw');
      return may ? unk(node) : v;
    }

    // A script block's value when called with `args` (`$sb.Invoke(…)`).
    callSbValue(sb, args, scope, node) {
      const out = new Out();
      this.invokeBody(sb.body, sb.params || [], args.map(v => ({ v })), null, scope, out, node, false, false, sb);
      return this.collapse(out, node);
    }

    // Run a body with its parameters bound: in a new scope (a function,
    // `& {…}`) or this one (`. {…}`). Pipeline input goes to a `process`
    // block, item by item, or to the body once as `$input`.
    invokeBody(stmts, params, args, input, scope, out, node, dot, filter, sb) {
      if (this.callDepth >= MAX_CALL_DEPTH || this.depth + 4 > MAX_NEST) { if (out) out.unk = true; return; }
      const inner = dot ? scope : newScope(scope, this);
      const d0 = this.depth;
      // A call nests more of the evaluator's own frames: it counts four.
      this.depth += 4;
      const savedProg = this.currentProg;
      if (sb && sb.prog) this.currentProg = sb.prog;
      if (sb && sb.layer) { this.layerDepth++; this.layerStack.push(sb.layer); }
      this.callDepth++;
      const trap = hasTrap(stmts);
      if (trap) this.traps++;
      try {
        // Parameters: by name, then by position; the rest are $args.
        const names = params.map(p => p.name);
        const bound = new Map();
        const rest = [];
        for (let i = 0; i < args.length; i++) {
          const x = args[i];
          if (x.param !== undefined) {
            const p = names.includes(x.param) ? x.param : (names.filter(n => n.startsWith(x.param)).length === 1 ? names.find(n => n.startsWith(x.param)) : null);
            if (!p) continue;
            if (x.colon) bound.set(p, x.v);
            else if (args[i + 1] && args[i + 1].param === undefined) { bound.set(p, args[i + 1].v); i++; } else bound.set(p, true);
            continue;
          }
          rest.push(x.v);
        }
        for (const p of params) {
          if (bound.has(p.name)) continue;
          if (rest.length) bound.set(p.name, rest.shift());
          else if (p.dflt) bound.set(p.name, this.ev(p.dflt, inner));
          else bound.set(p.name, null);
        }
        for (const [k, v] of bound) this.setVar(k, v, inner, null);
        if (!dot) this.setVar('args', this.newArr(rest), inner, null);
        // (-ErrorAction sets $ErrorActionPreference in an advanced
        // function, which is not told apart here: not known in it.)
        if (!dot && args.some(x => x.param !== undefined && EA_PARAM.test(x.param))) this.setVar('erroractionpreference', unk(node), inner, null);
        const named = {};
        for (const st of stmts) if (st.k === 'named') named[st.name] = st.body.body;
        const runAll = (s) => { const r = this.execList(s, inner, out); if (r && r.unknown && out) out.unk = true; this.escapes(r); return r; };
        if (named.begin || named.process || named.end) {
          if (named.begin) runAll(named.begin);
          if (named.process) {
            if (input && input.unk) this.branchUnknown([{ k: 'block', body: named.process }], true, inner, out);
            else if (input) { for (const x of input.a) { this.b.tick(1); this.put(inner.vars, '_', x); const r = runAll(named.process); if (r && r.exit) break; } }
            else runAll(named.process);
          }
          if (named.end) runAll(named.end);
          return;
        }
        if (filter && input) {
          if (input.unk) { this.branchUnknown([{ k: 'block', body: stmts }], true, inner, out); return; }
          for (const x of input.a) { this.b.tick(1); this.put(inner.vars, '_', x); runAll(stmts); }
          return;
        }
        if (input) this.put(inner.vars, 'input', input.unk ? unk(node) : this.newArr(input.a.slice()));
        runAll(stmts);
      } catch (e) {
        this.depth = d0;
        if (isStackError(e)) { if (out) out.unk = true; return; }
        // (A `throw` out of a function: what called it goes on, as
        // though the call failed; a `try` around the call may catch it.)
        if (e === FAIL || e instanceof Thrown) { this.mayThrow(); if (out) out.unk = true; return; }
        throw e;
      } finally {
        if (trap) this.traps--;
        this.callDepth--;
        this.depth = d0;
        this.currentProg = savedProg;
        if (sb && sb.layer) { this.layerStack.pop(); this.layerDepth--; }
        if (!dot) this.endScope(inner);
      }
    }

    // A `break` or `continue` that may leave a function or a script block
    // (ForEach-Object's too) goes on to the loop or switch around its
    // call, in its caller: not followed, the evaluation stops there. (With
    // none around it, it ends the script, as `exit` does.)
    escapes(r) {
      if (!r || !this.brkTargets) return;
      if (kindOf(r) & (K_BRK | K_CONT | K_OTHER)) this.b.stop('model', 'a break or continue leaves a function or script block for a loop around its call, which is not followed');
    }

    endScope(s) {
      const h = s.vars.held;
      if (h) { this.b.release(h); s.vars.held = 0; }
    }

    // A script block run for one pipeline item, here (ForEach-Object,
    // Where-Object, .ForEach()): `$_` is the item.
    runSbItem(sb, item, scope, out) {
      const saved = scope.vars.get('_');
      const had = scope.vars.has('_');
      const savedProg = this.currentProg;
      if (sb.prog) this.currentProg = sb.prog;
      if (sb.layer) { this.layerDepth++; this.layerStack.push(sb.layer); }
      try {
        this.put(scope.vars, '_', item);
        const r = this.execList(sb.body, scope, out);
        if (r && r.unknown && out) out.unk = true;
        this.escapes(r);
        return r;
      } finally {
        this.currentProg = savedProg;
        if (sb.layer) { this.layerStack.pop(); this.layerDepth--; }
        if (had) scope.vars.set('_', saved); else scope.vars.delete('_');
      }
    }

    // ── Layers ──

    parseLayer(code) {
      let prog = this.codeCache.get(code);
      if (prog) return prog;
      if (code.length > this.b.maxString) return null;
      this.b.work(code.length);
      prog = parseProgram(code, this.b);
      if (!prog) return null;
      if (this.codeCache.size < 64) this.codeCache.set(code, prog);
      return prog;
    }

    // The layer `code` is, under the layer running now; one per node and
    // code (a loop running the same code is one layer).
    recordLayer(node, code, kind, built, prog, lang) {
      // (A node the parser did not make, shared and frozen: its layers are
      // kept in one place of their own.)
      if (!Object.isExtensible(node)) node = this.sharedHome || (this.sharedHome = {});
      if (!node.layers) node.layers = [];
      const seen = node.layers.find(l => l.code.length === code.length && l.code === code);
      if (seen) return seen;
      const layer = { kind, code, built, prog, layers: [], text: null, lang: lang || 'ps' };
      if (node.layers.length < 8) {
        this.b.hold(OBJECT_BYTES + code.length * 2);
        node.layers.push(layer);
        const parent = this.layerStack.length ? this.layerStack[this.layerStack.length - 1].layers : this.rootLayers;
        if (!this.layerStack.length) layer.prog0 = this.currentProg;
        parent.push(layer);
      }
      return layer;
    }

    // Run `code` as a layer: in this scope (Invoke-Expression), or in a
    // new session (`fresh`: powershell.exe). Its output goes to `out`.
    // (`cut`: `code` runs on, past its end, into what is not known,
    // `runCommandLine`.)
    runLayer(node, code, kind, scope, built, out, fresh, cut) {
      this.b.work(code.length);
      if (this.layerDepth >= this.b.maxLayers) {
        if (!this.stopped) this.stopped = 'Invoke-Expression nesting deeper than ' + this.b.maxLayers;
        if (out) out.unk = true;
        return;
      }
      const prog = this.parseLayer(code);
      // (Code the parser could not read: PowerShell may not read it either,
      // and Invoke-Expression throws.)
      if (!prog) { if (out) out.unk = true; this.opaque(); this.mayThrow(); return; }
      this.noteAssigned(prog);
      const layer = this.recordLayer(node, code, kind, built, prog);
      // Code that runs into what is not known runs up to the statement
      // that does: that one, and any after the first the parser could not
      // read (a string or a block left open runs on to the end), are not
      // known and not run; a value in them is never computed on. The
      // output is not known.
      let body = prog.body, opaques = prog.opaques;
      if (cut) {
        layer.cut = true;
        let k = 0;
        while (k < body.length && body[k].k !== 'opaque') k++;
        // (The statement before runs on into it, or into what did not
        // read, unless a `;` or a line break ends it first, or a comment
        // holds the end.)
        if (k > 0) { const st = body[k - 1].s, to = k < body.length ? body[k].s : code.length; this.b.work(to - st); if (runsOn(code, st, to)) k--; }
        for (let j = k; j < body.length; j++) if (body[j].k === 'opaque') opaques--;
        body = body.slice(0, k);
        if (out) out.unk = true;
      }
      const savedProg = this.currentProg;
      const savedGlobal = this.global;
      this.layerDepth++;
      this.layerStack.push(layer);
      this.currentProg = prog;
      let sc = scope;
      if (fresh) { if (this.track) this.track.over = true; this.global = newScope(null, this); sc = this.global; this.freshDepth++; }
      const d0 = this.depth;
      const trap = hasTrap(body);
      if (trap) this.traps++;
      try {
        // (Code part of which did not read: PowerShell may refuse all of
        // it, and run none. It runs as an arm.)
        if (opaques > 0) { this.mayThrow(); if (out) out.unk = true; this.branchUnknown([{ k: 'block', body }], true, sc, out); return; }
        const r = this.execList(body, sc, out);
        if (r && r.unknown && out) out.unk = true;
      } catch (e) {
        this.depth = d0;
        if (isStackError(e) || e === FAIL || e instanceof Thrown) { if (out) out.unk = true; if (!isStackError(e)) this.mayThrow(); return; }
        throw e;
      } finally {
        if (trap) this.traps--;
        this.layerStack.pop();
        this.layerDepth--;
        this.currentProg = savedProg;
        if (fresh) { this.endScope(this.global); this.global = savedGlobal; this.freshDepth--; }
      }
    }

    // A layer's output as a value (InvokeScript).
    layerValue(node, code, kind, scope, built) {
      const out = new Out();
      this.runLayer(node, code, kind, scope, built, out, false);
      return this.collapse(out, node);
    }

    // powershell.exe's command line: its options, then the command
    // (`-Command`, the first word that is not an option, or Base64 of
    // UTF-16 after `-EncodedCommand`); `-` reads it from the input.
    // (`cut`: its last argument runs on into what is not known: an option
    // or Base64 there is not known; a command there is run up to it.)
    powershellArgs(args, node, scope, out, input, cut) {
      let i = 0;
      while (i < args.length) {
        const a = args[i];
        if (a === null) return false;
        if (cut && i === args.length - 1 && /^[-/]/.test(a)) return false;
        if (!/^[-/]/.test(a) || a === '-') break;
        const o = lower(a.slice(1));
        const opt = PS_OPTIONS.find(x => x.alias.includes(o)) || PS_OPTIONS.find(x => x.name.startsWith(o));
        if (!opt) return false;
        if (opt.name === 'encodedcommand') {
          if (cut && i + 1 >= args.length - 1) return false;
          const b = args[i + 1] === undefined || args[i + 1] === null ? null : fromBase64(args[i + 1]);
          if (!b) return false;
          this.b.work(b.length);
          this.runLayer(node, decodeBytes(b, 'unicode'), 'powershell -EncodedCommand', scope, true, out, true);
          return true;
        }
        if (opt.name === 'command' || opt.name === 'commandwithargs') { i++; break; }
        if (opt.name === 'file') return false;
        i += opt.value ? 2 : 1;
      }
      if (i >= args.length) return false;
      if (args.slice(i).some(x => x === null)) return false;
      let code = args.slice(i).join(' ');
      if (code === '-') {
        if (!input || input.unk) return false;
        code = input.a.map(x => this.str(x)).join('\n');
      }
      if (!code.trim()) return false;
      this.runLayer(node, code, 'powershell -Command', scope, true, out, true, cut);
      return true;
    }

    // Commands a name stands for: the name itself, or (with wildcards)
    // the one cmdlet, alias or function it matches; null when it matches
    // none or several.
    findCommands(pat) {
      if (!hasWild(pat)) return [pat];
      const p = lower(pat);
      const hits = new Set();
      for (const c of CMDLETS) if (wildMatch(lower(c), p, true, this.b)) hits.add(c);
      for (const a of ALIASES.keys()) if (wildMatch(a, p, true, this.b)) hits.add(a);
      for (const a of this.aliasKeys.keys()) if (wildMatch(a, p, true, this.b)) hits.add(a);
      for (let s = this.global; s; s = null) if (s.fns) for (const f of s.fns.keys()) if (typeof f === 'string' && wildMatch(f, p, true, this.b)) hits.add(f);
      return hits.size === 1 ? Array.from(hits) : null;
    }

    // Every variable the script can see, unknown (a name the evaluator
    // could not read was set).
    forgetAll(scope) {
      let changed = false;
      for (let s = scope; s; s = s.parent) {
        const keys = s.vars instanceof Map ? Array.from(s.vars.keys()) : Array.from(new Set([...s.vars.base.keys(), ...s.vars.own.keys()]));
        this.b.tick(keys.length);
        for (const k of keys) {
          if (isUnk(s.vars.get(k))) continue;
          changed = true;
          this.put(s.vars, k, unk({ k: 'var', id: k, s: 0, e: 0 }));
        }
      }
      this.tainted = true;
      return changed;
    }

    // A cmd.exe command line PowerShell starts (`cmd /c …`): read by the
    // cmd.exe reader (cmd-eval.js) for the PowerShell it starts.
    cmdLayer(text, node, scope) {
      if (typeof CmdEval === 'undefined') return;
      const layer = this.recordLayer(node, text, 'cmd /c', true, null, 'cmd');
      if (this.layerDepth >= this.b.maxLayers) return;
      this.layerDepth++;
      this.layerStack.push(layer);
      try {
        CmdEval.runInPs(this, text, node, scope);
      } finally {
        this.layerStack.pop();
        this.layerDepth--;
      }
    }
  }

  // Does the statement that starts at `from` in `code` run on past `to`:
  // is it left open there, in a string, a bracket or a block comment, or
  // not ended by a `;` or a line break (a backtick continues a line)? A
  // line comment that holds `to` outside brackets ends it.
  function runsOn(code, from, to) {
    let q = null, depth = 0, line = false, block = false, ended = false;
    for (let i = from; i < to; i++) {
      const c = code[i];
      if (line) { if (c === '\n' || c === '\r') { line = false; if (!depth) ended = true; } continue; }
      if (block) { if (c === '#' && code[i + 1] === '>') { block = false; i++; } continue; }
      if (q === "'") { if (c === "'" || c === '\u2018' || c === '\u2019') { if (code[i + 1] === c) i++; else q = null; } continue; }
      if (q === '"') { if (c === '`') { i++; continue; } if (c === '"' || c === '\u201C' || c === '\u201D') { if (code[i + 1] === c) i++; else q = null; } continue; }
      if (c === '`') { i++; ended = false; continue; }
      if (c === "'" || c === '\u2018' || c === '\u2019') { q = "'"; ended = false; continue; }
      if (c === '"' || c === '\u201C' || c === '\u201D') { q = '"'; ended = false; continue; }
      if (c === '<' && code[i + 1] === '#') { block = true; i++; continue; }
      if (c === '#' && (i === from || /[\s;(){}]/.test(code[i - 1]))) { line = true; continue; }
      if (c === '(' || c === '{' || c === '[') depth++;
      else if ((c === ')' || c === '}' || c === ']') && depth) depth--;
      if (!depth && (c === ';' || c === '\n' || c === '\r')) ended = true;
      else if (c !== ' ' && c !== '\t') ended = false;
    }
    if (q || block) return true;
    if (line) return depth > 0;
    return !ended;
  }

  // What a method that returns nothing returns (it writes nothing).
  const VOID = Object.freeze({ t: 'void' });

  const STRING_METHODS = new Set(['tochararray', 'chars', 'substring', 'replace', 'split', 'toupper', 'tolower', 'toupperinvariant',
    'tolowerinvariant', 'trim', 'trimstart', 'trimend', 'padleft', 'padright', 'indexof', 'lastindexof', 'contains', 'startswith',
    'endswith', 'insert', 'remove', 'clone', 'normalize', 'equals', 'tostring', 'getenumerator', 'gethashcode', 'gettype', 'gettypecode']);
  // An ArrayList's methods that return nothing, not followed.
  const LIST_VOID = new Set(['remove', 'sort', 'removerange', 'insertrange', 'setrange', 'trimtosize', 'reverse', 'copyto']);
  const ARRAY_METHODS = new Set(['foreach', 'where', 'contains', 'indexof', 'clone', 'getvalue', 'add', 'addrange', 'toarray', 'reverse',
    'insert', 'removeat', 'clear', 'tostring']);

  // Char.IsWhiteSpace.
  function isWhite(c) {
    return c === 32 || (c >= 9 && c <= 13) || c === 0x85 || c === 0xA0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200A)
      || c === 0x2028 || c === 0x2029 || c === 0x202F || c === 0x205F || c === 0x3000;
  }

  // ToUpper / ToLower one character at a time (.NET never changes a
  // string's length: 'ß' stays 'ß').
  function caseMap(s, upper, budget) {
    budget.work(s.length);
    const all = upper ? s.toUpperCase() : s.toLowerCase();
    if (all.length === s.length) return all;
    const out = new ScriptEval.TextBuf();
    for (const c of s) {
      const m = upper ? c.toUpperCase() : c.toLowerCase();
      out.add(m.length === c.length ? m : c);
    }
    return out.text();
  }

  // powershell.exe's options (Windows PowerShell 5.1): name, aliases,
  // and whether a value follows. A prefix of a name is the name;
  // `-e` and `-en…` are -EncodedCommand.
  const PS_OPTIONS = [
    { name: 'encodedcommand', alias: ['e', 'ec', 'en', 'enc', 'enco', 'encod', 'encode', 'encoded'], value: true },
    { name: 'command', alias: ['c'], value: true },
    { name: 'executionpolicy', alias: ['ep', 'ex', 'exe', 'exec'], value: true },
    { name: 'windowstyle', alias: ['w', 'win'], value: true },
    { name: 'noprofile', alias: ['nop'], value: false },
    { name: 'noninteractive', alias: ['noni', 'nonint'], value: false },
    { name: 'nologo', alias: ['nol'], value: false },
    { name: 'noexit', alias: ['noe'], value: false },
    { name: 'sta', alias: [], value: false },
    { name: 'mta', alias: [], value: false },
    { name: 'version', alias: ['v'], value: true },
    { name: 'inputformat', alias: ['inp', 'if'], value: true },
    { name: 'outputformat', alias: ['o', 'of'], value: true },
    { name: 'configurationname', alias: ['config'], value: true },
    { name: 'psconsolefile', alias: [], value: true },
    { name: 'encodedarguments', alias: ['ea', 'encodeda'], value: true },
    { name: 'workingdirectory', alias: ['wd'], value: true },
    { name: 'file', alias: ['f'], value: true },
    { name: 'commandwithargs', alias: ['cwa'], value: true },
    { name: 'login', alias: ['l'], value: false },
    { name: 'nonewwindow', alias: [], value: false },
  ];

  // The values of a command's arguments as strings (null for one that is
  // not known).
  function argStrings(vm, list) {
    return list.map((x) => {
      const v = x.v;
      if (x.param !== undefined) return '-' + x.param + (x.colon ? ':' + (isUnk(v) ? '' : vm.str(v)) : '');
      if (isUnk(v) || isT(v, 'part')) return null;
      if (isT(v, 'sb')) return v.code;
      const it = items(v);
      if (it) return it.map(y => vm.str(y)).join(',');
      return vm.str(v);
    });
  }

  // Variables matching a name with wildcards, in the scopes visible from
  // `scope` and PowerShell's own: [{ name, value }], sorted by name.
  function variablesMatching(vm, pat, scope) {
    const seen = new Map();
    for (let s = scope; s; s = s.parent) {
      const keys = s.vars instanceof Map ? Array.from(s.vars.keys()) : Array.from(new Set([...s.vars.base.keys(), ...s.vars.own.keys()]));
      for (const k of keys) if (!seen.has(k) && k !== '_' && wildMatch(k, pat, true, vm.b)) seen.set(k, { name: k, value: s.vars.get(k) });
    }
    for (const n of AUTO_NAMES) {
      const k = lower(n);
      if (!seen.has(k) && wildMatch(k, pat, true, vm.b)) seen.set(k, { name: n, value: vm.readVar(k, vm.global, null) });
    }
    return Array.from(seen.values()).sort((a, b) => (lower(a.name) < lower(b.name) ? -1 : 1));
  }

  const hasWild = (s) => /[*?[]/.test(s);

  // The cmdlets the evaluator runs. Each is called with the evaluator as
  // `this` and { node, scope, args, input, out }.
  const CMDLET_IMPL = new Map(Object.entries({
    'invoke-expression'(c) {
      const b = this.bind(c.args, { params: ['command'], pos: ['command'] });
      const codes = [];
      let built = true;
      if (b.named.has('command')) {
        const v = b.get('command');
        const n = b.node('command');
        built = !(n && n.k === 'str');
        codes.push(v);
      } else if (c.input) {
        if (c.input.unk) { c.out.unk = true; return; }
        for (const x of c.input.a) codes.push(x);
      }
      for (const v of codes) {
        if (isUnk(v) || isT(v, 'part') || v === null) { c.out.unk = true; this.opaque(); continue; }
        const code = isT(v, 'sb') ? v.code : this.str(v);
        this.runLayer(c.node, code, 'Invoke-Expression', c.scope, built, c.out, false);
      }
    },

    'foreach-object'(c) {
      const b = this.bind(c.args, { params: ['process', 'begin', 'end', 'membername', 'argumentlist', 'inputobject', 'remainingscripts'], pos: ['process'] });
      let input = c.input;
      if (b.named.has('inputobject')) { input = new Out(); const v = b.get('inputobject'); if (isUnk(v)) input.unk = true; else input.a.push(v); }
      const first = b.get('process');
      // `% Name`: a member of each item, or a method call.
      if (typeof first === 'string' || b.named.has('membername')) {
        const m = typeof first === 'string' ? first : this.str(b.get('membername'));
        const extra = b.rest.map(x => x.v).concat(b.named.has('argumentlist') ? (items(b.get('argumentlist')) || [b.get('argumentlist')]) : []);
        if (!input || input.unk) { c.out.unk = true; return; }
        for (const x of input.a) {
          this.b.tick(1);
          if (isUnk(x)) { c.out.unk = true; continue; }
          const r = extra.length || (STRING_METHODS.has(lower(m)) && typeof x === 'string' && lower(m) !== 'length') ? this.callMethod(x, lower(m), extra, c.node, c.scope) : this.getMember(x, m, c.node);
          if (r === undefined) c.out.unk = true; else this.emit(c.out, r);
        }
        return;
      }
      let blocks = [];
      if (b.named.has('process')) blocks = items(first) || [first];
      for (const x of b.rest) blocks.push(x.v);
      if (blocks.some(x => !isT(x, 'sb'))) { c.out.unk = true; return; }
      let begin = b.get('begin'), end = b.get('end');
      let process = blocks;
      if (begin === undefined && blocks.length > 1) {
        begin = blocks[0];
        process = blocks.slice(1);
        if (end === undefined && process.length > 1) { end = process[process.length - 1]; process = process.slice(0, -1); }
      }
      if (isT(begin, 'sb')) this.runSbItem(begin, null, c.scope, c.out);
      if (!input) {
        for (const p of process) this.runSbItem(p, null, c.scope, c.out);
      } else if (input.unk) {
        this.loopDepth++;
        try { this.branchUnknown(process.map(p => ({ k: 'block', body: p.body })), true, c.scope, c.out); } finally { this.loopDepth--; }
      } else {
        if (input.a.length > 1) this.loopDepth++;
        try {
          outer: for (const x of input.a) {
            for (const p of process) {
              this.b.tick(1);
              const r = this.runSbItem(p, x, c.scope, c.out);
              if (r && r.brk) break outer;
            }
          }
        } finally { if (input.a.length > 1) this.loopDepth--; }
      }
      if (isT(end, 'sb')) this.runSbItem(end, null, c.scope, c.out);
    },

    'where-object'(c) {
      const b = this.bind(c.args, { params: ['filterscript', 'inputobject', 'property', 'value'], pos: ['filterscript'] });
      const f = b.get('filterscript');
      if (!isT(f, 'sb') || !c.input || c.input.unk) { c.out.unk = true; return; }
      if (c.input.a.length > 1) this.loopDepth++;
      try {
        for (const x of c.input.a) {
          this.b.tick(1);
          const sink = new Out();
          this.runSbItem(f, x, c.scope, sink);
          const t = truthy(this.collapse(sink, c.node));
          if (t === null) { c.out.unk = true; continue; }
          if (t) this.emit(c.out, x);
        }
      } finally { if (c.input.a.length > 1) this.loopDepth--; }
    },

    'write-output'(c) {
      if (c.input) { if (c.input.unk) c.out.unk = true; for (const x of c.input.a) this.emit(c.out, x); }
      for (const x of c.args) if (x.param === undefined) this.emit(c.out, x.v);
    },

    'out-string'(c) {
      if (!c.input || c.input.unk) { c.out.unk = true; return; }
      const parts = [];
      for (const x of c.input.a) { if (!(typeof x === 'string' || typeof x === 'number' || isT(x, 'char'))) { c.out.unk = true; return; } parts.push(this.str(x)); }
      const s = this.joinItems(parts, '\r\n');
      this.emit(c.out, s + '\r\n');
    },

    'set-variable'(c) { setVariableCmd.call(this, c, false); },
    'new-variable'(c) { setVariableCmd.call(this, c, true); },

    'get-variable'(c) {
      const b = this.bind(c.args, { params: ['name', 'scope', 'include', 'exclude'], switches: ['valueonly'], pos: ['name'] });
      const nv = b.get('name');
      if (nv === undefined || isUnk(nv) || isT(nv, 'part')) { c.out.unk = true; return; }
      const names = (items(nv) || [nv]).map(x => this.str(x));
      for (const nm of names) {
        const list = hasWild(nm) ? variablesMatching(this, lower(nm), c.scope) : [{ name: nm, value: this.readVar(lower(nm), c.scope, c.node) }];
        for (const e of list) {
          if (b.get('valueonly')) this.emitOne(c.out, e.value === undefined ? unk(c.node) : e.value);
          else this.emit(c.out, born({ t: 'obj', cls: 'variable', id: lower(e.name), name: e.name, value: e.value === undefined ? unk(c.node) : e.value, str: 'System.Management.Automation.PSVariable' }));
        }
      }
    },

    'clear-variable'(c) {
      const b = this.bind(c.args, { params: ['name', 'scope'], pos: ['name'] });
      const nv = b.get('name');
      if (typeof nv === 'string' && !hasWild(nv)) this.setVar(lower(nv), null, c.scope, null);
    },

    'remove-variable'(c) {
      const b = this.bind(c.args, { params: ['name', 'scope'], pos: ['name'] });
      const nv = b.get('name');
      if (typeof nv === 'string' && !hasWild(nv)) this.setVar(lower(nv), unk(c.node), c.scope, null);
    },

    'get-item'(c) { itemCmd.call(this, c, 'get'); },
    'get-childitem'(c) { itemCmd.call(this, c, 'get'); },
    'get-content'(c) { itemCmd.call(this, c, 'content'); },
    'set-item'(c) { itemCmd.call(this, c, 'set'); },
    'new-item'(c) { itemCmd.call(this, c, 'set', true); },
    'set-content'(c) { itemCmd.call(this, c, 'set'); },

    'set-alias'(c) { aliasCmd.call(this, c, false); },
    'new-alias'(c) { aliasCmd.call(this, c, true); },
    'remove-alias'(c) {
      const b = this.bind(c.args, { params: ['name', 'scope'], switches: ['force'], pos: ['name'] });
      aliasRemove.call(this, c, b.get('name'), false, b.named.has('scope') ? b.get('scope') : undefined);
    },
    'remove-item'(c) {
      const b = this.bind(c.args, { params: ['path', 'literalpath', 'filter', 'include', 'exclude'], switches: ['force', 'recurse'], pos: ['path'] });
      let p = b.get('path');
      if (p === undefined) p = b.get('literalpath');
      const am = typeof p === 'string' && /^alias:\\?(.*)$/i.exec(p);
      if (am) { aliasRemove.call(this, c, am[1], false, undefined); return; }
      // (A function removed: the name, from the scope that has it, not
      // known. Anything else is outside the evaluation.)
      const fm = typeof p === 'string' && /^function:\\?(.*)$/i.exec(p);
      if (fm) {
        const id = lower(fm[1]), s = this.fnScope(id, c.scope);
        // (One in a scope above it too: that one is seen after.)
        const above = !hasWild(id) && this.lookupFn(id, s.parent);
        this.setFunction(hasWild(id) || above ? null : id, null, s, true, null);
      }
    },

    'get-command'(c) {
      const b = this.bind(c.args, { params: ['name', 'commandtype', 'module', 'noun', 'verb'], switches: ['all'], pos: ['name'] });
      const nv = b.get('name');
      if (typeof nv !== 'string' || b.unknownParam) { c.out.unk = true; return; }
      const found = this.findCommands(nv);
      if (!found) { c.out.unk = true; return; }
      for (const n of found) this.emit(c.out, born({ t: 'obj', cls: 'command', name: n, str: n }));
    },

    'new-object'(c) {
      const b = this.bind(c.args, { params: ['typename', 'argumentlist', 'comobject', 'property'], switches: ['strict'], pos: ['typename', 'argumentlist'] });
      if (b.named.has('comobject')) {
        const v = b.get('comobject');
        if (typeof v === 'string') this.emit(c.out, born({ t: 'obj', cls: 'host', name: v }));
        else c.out.unk = true;
        return;
      }
      const t = b.get('typename');
      if (typeof t !== 'string') { c.out.unk = true; return; }
      let a = b.get('argumentlist');
      a = a === undefined ? [] : (isT(a, 'arr') ? a.a : [a]);
      for (const x of b.rest) a.push(x.v);
      let r;
      try { r = this.construct(normType(t), a, c.node); } catch (e) { if (e !== FAIL) throw e; r = undefined; }
      // (The object as it is: New-Object does not enumerate what it
      // makes, an empty ArrayList included.)
      if (r === undefined) c.out.unk = true; else this.emitOne(c.out, r);
    },

    'convertto-securestring'(c) {
      const b = this.bind(c.args, { params: ['string', 'key', 'securekey'], switches: ['asplaintext', 'force'], pos: ['string', 'securekey'] });
      let s = b.get('string');
      if (s === undefined && c.input && !c.input.unk && c.input.a.length === 1) s = c.input.a[0];
      if (typeof s !== 'string') { c.out.unk = true; return; }
      if (b.get('asplaintext')) { this.emit(c.out, born({ t: 'obj', cls: 'securestring', plain: s, str: 'System.Security.SecureString' })); return; }
      const k = b.get('key');
      if (k === undefined || isUnk(k)) { c.out.unk = true; return; }
      let plain;
      try { plain = secureStringPlain(s, this.bytesOf(k), this.b); } catch (e) { if (e !== FAIL) throw e; c.out.unk = true; return; }
      this.emit(c.out, born({ t: 'obj', cls: 'securestring', plain, str: 'System.Security.SecureString' }));
    },

    'invoke-command'(c) {
      const b = this.bind(c.args, { params: ['scriptblock', 'argumentlist', 'computername', 'session', 'credential', 'filepath', 'inputobject'], switches: ['asjob', 'nonewscope'], pos: ['scriptblock', 'argumentlist'] });
      const sb = b.get('scriptblock');
      if (!isT(sb, 'sb') || b.named.has('filepath')) { c.out.unk = true; return; }
      const al = b.get('argumentlist');
      const args = al === undefined ? [] : (items(al) || [al]).map(v => ({ v }));
      this.invokeSb(sb, args, c.input, c.scope, c.out, c.node, !!b.get('nonewscope'));
      if (b.named.has('computername') || b.named.has('session') || b.get('asjob')) c.out.unk = true;
    },

    'start-job'(c) {
      const b = this.bind(c.args, { params: ['scriptblock', 'argumentlist', 'name', 'filepath', 'initializationscript'], pos: ['scriptblock'] });
      const sb = b.get('scriptblock');
      if (isT(sb, 'sb')) { const sink = new Out(); this.invokeSb(sb, [], null, this.global, sink, c.node, false); this.drop(sink); }
      c.out.unk = true;
    },

    'start-process'(c) {
      const b = this.bind(c.args, { params: ['filepath', 'argumentlist', 'windowstyle', 'workingdirectory', 'verb', 'redirectstandardoutput', 'redirectstandarderror', 'redirectstandardinput', 'credential'], switches: ['wait', 'nonewwindow', 'passthru', 'loaduserprofile', 'usenewenvironment'], pos: ['filepath', 'argumentlist'] });
      const f = b.get('filepath');
      if (typeof f !== 'string') { c.out.unk = true; return; }
      const key = commandKey(f);
      const al = b.get('argumentlist');
      const list = al === undefined ? [] : (items(al) || [al]);
      const strs = list.map(x => (isUnk(x) || isT(x, 'part') ? null : this.str(x)));
      if (key === 'powershell' || key === 'pwsh') {
        const sink = new Out();
        const argv = strs.some(x => x === null) ? null : splitArgv(strs.join(' '));
        if (argv) this.powershellArgs(argv, c.node, c.scope, sink, null);
        this.drop(sink);
      } else if (key === 'cmd') {
        if (!strs.some(x => x === null)) this.cmdLayer(strs.join(' '), c.node, c.scope);
      }
      if (b.get('passthru')) c.out.unk = true;
    },

    'select-object'(c) {
      const b = this.bind(c.args, { params: ['first', 'last', 'skip', 'index', 'expandproperty', 'property'], switches: ['unique'], pos: ['property'] });
      if (!c.input || c.input.unk || b.unknownParam || b.named.has('property')) { c.out.unk = true; return; }
      let list = c.input.a;
      if (b.named.has('skip')) list = list.slice(toInt(b.get('skip')));
      if (b.named.has('first')) list = list.slice(0, toInt(b.get('first')));
      if (b.named.has('last')) { const n = toInt(b.get('last')); list = n ? list.slice(-n) : []; }
      if (b.named.has('index')) { const ix = items(b.get('index')) || [b.get('index')]; list = ix.map(i => list[toInt(i)]).filter(x => x !== undefined); }
      if (b.named.has('expandproperty')) {
        const p = this.str(b.get('expandproperty'));
        const out = [];
        for (const x of list) { const r = this.getMember(x, p, c.node); if (r === undefined) { c.out.unk = true; return; } out.push(r); }
        list = out;
      }
      if (b.get('unique')) { const seen = []; list = list.filter(x => { if (seen.some(y => this.eqOp(x, y, true))) return false; seen.push(x); return true; }); }
      for (const x of list) this.emit(c.out, x);
    },

    // Commands that write nothing the script reads.
    'write-host'() {}, 'write-verbose'() {}, 'write-debug'() {}, 'write-warning'() {}, 'write-information'() {},
    'write-progress'() {}, 'out-null'() {}, 'out-host'() {}, 'out-default'() {}, 'start-sleep'() {}, 'set-strictmode'() {},
    'clear-host'() {}, 'out-file'() {}, 'add-content'() {}, 'set-executionpolicy'() {},
  }));

  function setVariableCmd(c, isNew) {
    const b = this.bind(c.args, { params: ['name', 'value', 'scope', 'option', 'description', 'visibility', 'include', 'exclude'], switches: ['passthru', 'force', 'whatif', 'confirm'], pos: ['name', 'value'] });
    const nv = b.get('name');
    let v = b.named.has('value') ? b.get('value') : undefined;
    if (v === undefined && c.input) v = c.input.unk ? unk(c.node) : (c.input.a.length === 1 ? c.input.a[0] : this.newArr(c.input.a.slice()));
    if (v === undefined) v = null;
    // (-Scope: Local and 0 are the caller's own, Global and Script the
    // script's; a number of scopes up, or one not known, is not followed:
    // the name is not known in any scope it may be.)
    const q = b.named.has('scope') ? b.get('scope') : 'local';
    const qs = typeof q === 'string' || typeof q === 'number' ? String(q) : null;
    const target = qs !== null && /^(?:global|script)$/i.test(qs) ? this.global : qs !== null && /^(?:local|0)$/i.test(qs) ? c.scope : null;
    if (nv === undefined || isUnk(nv) || isT(nv, 'part')) {
      // A name the evaluator cannot read: any variable may have changed.
      this.forgetAll(c.scope);
      return;
    }
    for (const x of (items(nv) || [nv])) {
      const id = lower(this.str(x));
      if (hasWild(id)) { this.forgetAll(c.scope); continue; }
      if (!target) { for (let s = c.scope; s; s = s.parent) this.setVar(id, unk(c.node), s, null); continue; }
      this.setVar(id, v, target, null);
    }
    if (b.get('passthru')) c.out.unk = true;
  }

  // `variable:` / `env:` paths for Get-Item, Get-ChildItem, Get-Content,
  // Set-Item, New-Item, Set-Content. Anything else is a file: unknown.
  function itemCmd(c, how, isNew) {
    const b = this.bind(c.args, { params: ['path', 'literalpath', 'value', 'name', 'itemtype', 'filter', 'include', 'exclude'], switches: ['force', 'recurse', 'name', 'passthru'], pos: ['path', 'value'] });
    let p = b.get('path');
    if (p === undefined) p = b.get('literalpath');
    // (A path not known, or a function or alias written through the
    // provider: not followed. A file is outside the evaluation.)
    if (typeof p !== 'string') { if (how !== 'set') c.out.unk = true; else { this.unfollowed++; this.setFunction(null, null, c.scope, true, c.node); } return; }
    const fm = /^function:\\?(.*)$/i.exec(p);
    if (fm && how === 'set') {
      let name = fm[1];
      if (b.named.has('name')) { const nm = b.get('name'); name = typeof nm === 'string' ? (name ? name + '\\' : '') + nm : null; }
      let v = b.named.has('value') ? b.get('value') : null;
      if (!b.named.has('value') && c.input) v = c.input.unk ? unk(c.node) : c.input.a[0];
      const force = b.get('force');
      this.setFunction(name || null, v, c.scope, !isNew || (force !== undefined && truthy(force) !== false), c.node);
      return;
    }
    const am = /^alias:\\?(.*)$/i.exec(p);
    if (am && how === 'set') {
      let name = am[1];
      if (b.named.has('name')) { const nm = b.get('name'); name = typeof nm === 'string' ? nm : null; }
      const v = b.named.has('value') ? b.get('value') : c.input ? (c.input.unk ? null : c.input.a[0]) : null;
      aliasSet.call(this, c, name, v, isNew && b.get('force') === undefined, undefined);
      return;
    }
    const m = /^(variable|env):\\?(.*)$/i.exec(p);
    if (!m) { if (how !== 'set') c.out.unk = true; return; }
    const drive = lower(m[1]);
    let rest = m[2];
    if (how === 'set') {
      if (b.named.has('name') && typeof b.get('name') === 'string') rest = (rest ? rest + '\\' : '') + b.get('name');
      let v = b.named.has('value') ? b.get('value') : null;
      if (!b.named.has('value') && c.input) v = c.input.unk ? unk(c.node) : c.input.a[0];
      if (hasWild(rest) || !rest) { this.forgetAll(c.scope); return; }
      if (drive === 'env') this.setEnv(lower(rest), v);
      else this.setVar(lower(rest), v, c.scope, null);
      return;
    }
    const pat = lower(rest || '*');
    let list;
    if (drive === 'env') {
      if (!hasWild(pat)) list = [{ name: rest, value: this.getEnv(pat, c.node) }];
      else {
        // Other environment variables (TEMP, USERNAME, …) exist and are
        // not known: a wildcard is known only when it cannot match one.
        list = null;
      }
    } else list = hasWild(pat) ? variablesMatching(this, pat, c.scope) : [{ name: rest, value: this.readVar(pat, c.scope, c.node) }];
    if (!list) { c.out.unk = true; return; }
    for (const e of list) {
      if (how === 'content') this.emit(c.out, e.value);
      else this.emit(c.out, drive === 'env'
        ? born({ t: 'obj', cls: 'entry', name: e.name, value: e.value, str: 'System.Collections.DictionaryEntry' })
        : born({ t: 'obj', cls: 'variable', id: lower(e.name), name: e.name, value: e.value, str: 'System.Management.Automation.PSVariable' }));
    }
  }

  // Set-Alias / New-Alias: in the caller's own scope (PowerShell's: a
  // function's alias is gone when it returns), or the one -Scope names;
  // a number of scopes up, or a scope not known, is not followed (the
  // name not known in any scope it may be). New-Alias on one there, or a
  // name PowerShell has (read-only in pwsh 7, not in 5.1): not known.
  function aliasCmd(c, isNew) {
    const b = this.bind(c.args, { params: ['name', 'value', 'scope', 'option', 'description'], switches: ['force', 'passthru'], pos: ['name', 'value'] });
    aliasSet.call(this, c, b.get('name'), b.get('value'), isNew && b.get('force') === undefined, b.named.has('scope') ? b.get('scope') : undefined);
  }

  function aliasSet(c, n, v, failIfThere, q) {
    if (typeof n !== 'string' || hasWild(n)) { this.b.stop('model', 'an alias whose name is not known was set, which is not followed'); return; }
    const id = lower(n);
    const target = typeof v === 'string' && !ALIASES.has(id) ? lower(v) : ALIAS_UNKNOWN;
    const qs = q === undefined ? 'local' : typeof q === 'string' || typeof q === 'number' ? lower(String(q)).trim() : null;
    const scopes = qs === 'local' || qs === '0' ? [c.scope] : qs === 'global' || qs === 'script' ? [this.global] : null;
    if (!scopes) { for (let s = c.scope; s; s = s.parent) this.setAlias(id, ALIAS_UNKNOWN, s); return; }
    const s = scopes[0];
    if (failIfThere) {
      const key = this.aliasKeys.get(id);
      const e = key && s.fns && s.fns.get(key);
      if (e && !(e.alias === null && !e.alts && !e.maybe)) { this.setAlias(id, ALIAS_UNKNOWN, s); return; }
    }
    this.setAlias(id, target, s);
  }

  // Remove-Item alias:x / Remove-Alias x: the one the caller sees (or the
  // one in -Scope's scope); one PowerShell has, or one not known, leaves
  // the name not known.
  function aliasRemove(c, n, own, q) {
    if (typeof n !== 'string' || hasWild(n)) { this.b.stop('model', 'an alias whose name is not known was removed, which is not followed'); return; }
    const id = lower(n);
    const unknownAll = () => { for (let s = c.scope; s; s = s.parent) this.setAlias(id, ALIAS_UNKNOWN, s); };
    let scopes;
    if (q !== undefined) {
      const qs = typeof q === 'string' || typeof q === 'number' ? lower(String(q)).trim() : null;
      if (qs === 'local' || qs === '0') scopes = [c.scope]; else if (qs === 'global' || qs === 'script') scopes = [this.global]; else { unknownAll(); return; }
    } else if (own) scopes = [c.scope];
    else { scopes = []; for (let s = c.scope; s; s = s.parent) scopes.push(s); }
    const key = this.aliasKeys.get(id);
    for (const s of scopes) {
      const e = key && s.fns && s.fns.get(key);
      if (!e || (e.alias === null && !e.alts && !e.maybe)) continue;
      if (e.alts || e.maybe) { unknownAll(); return; }
      this.setAlias(id, null, s);
      return;
    }
    if (ALIASES.has(id)) { unknownAll(); return; }
    // (None there: an error.)
    this.mayThrow();
  }

  // Programs: powershell.exe and cmd.exe start the next layer.
  // Cmdlets not followed that do not change the objects they are given.
  const READS_ONLY = new Set(['write-host', 'out-null', 'write-verbose', 'write-debug', 'write-warning', 'write-error', 'write-information', 'write-progress',
    'out-host', 'out-file', 'out-default', 'start-sleep', 'format-list', 'format-table', 'format-wide', 'format-custom', 'convertto-json', 'convertto-csv',
    'convertto-html', 'convertto-xml', 'export-csv', 'export-clixml', 'measure-object', 'sort-object', 'group-object', 'select-string', 'test-path', 'join-path',
    'split-path', 'resolve-path', 'get-date', 'get-random', 'compare-object', 'add-content', 'invoke-webrequest', 'invoke-restmethod', 'test-connection',
    'get-process', 'get-service', 'get-wmiobject', 'get-ciminstance', 'get-itemproperty', 'stop-process', 'remove-item', 'copy-item', 'move-item']);
  const NATIVE = new Map(Object.entries({
    powershell(c) {
      const argv = argStrings(this, c.args);
      if (argv.some(x => x === null) || !this.powershellArgs(argv, c.node, c.scope, c.out, c.input)) c.out.unk = true;
    },
    pwsh(c) { NATIVE.get('powershell').call(this, c); },
    cmd(c) {
      const argv = argStrings(this, c.args);
      if (argv.some(x => x === null)) { c.out.unk = true; return; }
      this.cmdLayer(argv.join(' '), c.node, c.scope);
      c.out.unk = true;
    },
  }));

  // CommandLineToArgvW: a command line split into arguments (quotes
  // group, `\"` is a quote, `""` inside quotes is a quote). (`cut`: the
  // line runs on into what is not known: after a blank at its end, that
  // is an argument of its own, the last, empty here.)
  function splitArgv(s, cut) {
    const out = [];
    let i = 0;
    const n = s.length;
    while (i < n || (cut && !out.length)) {
      while (i < n && (s[i] === ' ' || s[i] === '\t')) i++;
      if (i >= n) { if (cut) out.push(''); break; }
      let arg = '';
      let q = false;
      while (i < n && (q || (s[i] !== ' ' && s[i] !== '\t'))) {
        if (s[i] === '\\') {
          let k = i;
          while (k < n && s[k] === '\\') k++;
          if (s[k] === '"') { arg += '\\'.repeat((k - i) >> 1); if ((k - i) & 1) { arg += '"'; i = k + 1; } else i = k; continue; }
          arg += s.slice(i, k);
          i = k;
          continue;
        }
        if (s[i] === '"') {
          if (q && s[i + 1] === '"') { arg += '"'; i += 2; continue; }
          q = !q;
          i++;
          continue;
        }
        arg += s[i];
        i++;
      }
      out.push(arg);
      if (out.length > 4096) return null;
    }
    return out;
  }

  // ── The rewrite ─────────────────────────────────────────────────────────

  function childrenOf(n) {
    switch (n.k) {
      case 'block': return n.body;
      case 'pipe': return n.items;
      case 'chain': return [n.a, n.b];
      case 'assign': return [n.target, n.x];
      case 'cmd': return [n.name].concat(n.elems);
      case 'param': return n.arg ? [n.arg] : [];
      case 'word': case 'xstr': return n.parts.filter(p => typeof p !== 'string');
      case 'sub': case 'arrsub': return n.body;
      case 'paren': return n.x ? [n.x] : [];
      case 'hash': { const out = []; for (const it of n.items) out.push(it.key, it.value); return out; }
      case 'sb': return n.body;
      case 'arr': return n.items;
      case 'un': case 'post': case 'cast': return [n.x];
      case 'bin': return [n.a, n.b];
      case 'member': return [n.obj, n.name];
      case 'invoke': return [n.obj, n.name].concat(n.args);
      case 'index': return [n.obj, n.x];
      case 'splat': return [n.v];
      case 'if': { const out = []; for (const a of n.arms) out.push(a.cond, a.body); if (n.alt) out.push(n.alt); return out; }
      case 'for': return [n.init, n.cond, n.step, n.body].filter(Boolean);
      case 'foreach': return [n.v, n.x, n.body];
      case 'while': case 'do': return [n.cond, n.body];
      case 'switch': { const out = [n.x]; for (const c of n.clauses) out.push(c.test, c.body); if (n.dflt) out.push(n.dflt); return out; }
      case 'fn': return [n.body];
      case 'try': return [n.body].concat(n.catches, n.fin ? [n.fin] : []);
      case 'trap': case 'named': return [n.body];
      case 'flow': return n.x ? [n.x] : [];
      default: return [];
    }
  }

  // What the rewrite writes and remembers, at most (see jscript-obfuscation.js).
  const REWRITE_OUT = 1024 * 1024;
  const RESOLVED_MAX = 8192;
  const RESOLVED_CHARS = 4 * 1024 * 1024;

  // Variables whose value is the same on every Windows and that are not
  // folders (an expression of them and literals hides what literals alone
  // would; a path glued from a folder and a name is what scripts do).
  // -ErrorAction, as it may be shortened.
  const EA_PARAM = /^(?:ea|errora(?:c(?:t(?:i(?:on?)?)?)?)?)$/; /* safeRegex: builtin */
  const FIXED_VARS = new Set(['shellid', 'verbosepreference', 'debugpreference', 'erroractionpreference', 'warningpreference',
    'progresspreference', 'informationpreference', 'confirmpreference', 'maximumdrivecount', '_', 'psitem', 'true', 'false', 'null', 'ofs']);

  // A tick before a character it does not change: hiding a word.
  const HIDING_TICK = /`[^0abefnrtuv"'`$\r\n\s{}]/; /* safeRegex: builtin */

  // Commands whose output depends only on their input and arguments (and
  // the session's fixed variables).
  const PURE_COMMANDS = new Set(['foreach-object', 'where-object', 'get-variable', 'set-variable', 'set-item', 'get-item',
    'get-childitem', 'write-output', 'select-object', 'get-command', 'out-string', 'variable', 'item', 'childitem', 'command']);

  class Rewriter {
    constructor(budget, room) { this.b = budget; this.room = room; this.resolved = []; this.depth = 0; this.built = 0; }

    lit(v) {
      if (this.room.out + v.length > REWRITE_OUT) return null;
      this.b.work(v.length);
      const t = psLiteral(v);
      this.room.out += t.length;
      return t;
    }

    remember(r) {
      const len = typeof r === 'string' ? r.length : r.v.length;
      if (this.resolved.length >= RESOLVED_MAX || this.room.noted + len > RESOLVED_CHARS) return;
      this.room.noted += len;
      this.resolved.push(r);
    }

    stable(n) { return n.vn !== undefined && !n.variant && !n.inLoop; }

    replacement(n, src) {
      // A double-quoted string with ticks before ordinary letters
      // (`"V`AlUe"`, `"I`E`X"`) reads as text; one with `n`, `t`, `"`…
      // is ordinary and keeps its escapes.
      if (n.k === 'xstr' && n.parts.every(p => typeof p === 'string')) {
        const raw = src.slice(n.s, n.e);
        this.b.work(raw.length);
        if (!HIDING_TICK.test(raw)) return null;
        const v = n.parts.join('');
        const t = this.lit(v);
        // New against the string as written: a word the escapes hide
        // (`I`E`X`) is, one quoted with them is not.
        if (t !== null) this.remember({ v, lits: [raw] });
        return t;
      }
      if (!this.stable(n)) return null;
      switch (n.k) {
        case 'str': case 'num': case 'var': case 'sb': case 'arr': case 'hash': case 'assign': case 'splat': case 'mname':
        case 'cmd': case 'pipe': case 'word': case 'type': case 'arrsub': return null;
        case 'xstr': return null;
        case 'paren': if (n.x && n.x.k === 'pipe' && n.x.items.length === 1 && (n.x.items[0].k === 'str' || n.x.items[0].k === 'num')) return null; break;
        // `[IO.Compression.CompressionMode]::Decompress` reads better than
        // its value.
        case 'member': if (n.stat && n.obj.k === 'type' && n.name.k === 'mname' && !HIDING_TICK.test(src.slice(n.name.s, n.name.e))) return null; break;
        default: break;
      }
      const v = n.val;
      if (typeof v === 'string') {
        if (v.length > MAX_LITERAL) return null;
        const t = this.lit(v);
        if (t !== null) this.note(v, n, src);
        return t;
      }
      return null;
    }

    // An expression of literals and functions of them (and the variables
    // every Windows has the same) is new against its literals as written;
    // one that reads the script's variables against the whole source.
    note(v, n, src) {
      if (this.resolved.length >= RESOLVED_MAX) return;
      const lits = this.pureLits(n, src);
      this.remember(lits ? { v, lits } : v);
    }

    // The literals of an expression made of literals and functions of
    // them only, or null.
    pureLits(n, src) {
      const lits = [];
      let pure = true, seen = 0;
      const walk = (x) => {
        if (!x || !pure || ++seen > 4096) { pure = false; return; }
        if (x.k === 'str') { lits.push(src.slice(x.s, x.e)); return; }
        if (x.k === 'xstr') for (const p of x.parts) if (typeof p === 'string') lits.push(p);
        if (x.k === 'mname') { lits.push(x.v); return; }
        if (x.k === 'var' && !(FIXED_VARS.has(x.id) && x.scope === null)) { pure = false; return; }
        if (x.k === 'cmd' && !(x.name.k === 'word' && PURE_COMMANDS.has(ALIASES.get(lower(src.slice(x.name.s, x.name.e))) || lower(src.slice(x.name.s, x.name.e))))) { pure = false; return; }
        for (const c of childrenOf(x)) walk(c);
      };
      walk(n);
      this.b.work(seen * 8);
      return pure ? lits : null;
    }

    text(n, src) {
      if (!n || typeof n.s !== 'number') return '';
      if (++this.depth > 400) { this.depth--; return src.slice(n.s, n.e); }
      try {
        this.b.tick(1);
        const r = this.replacement(n, src);
        if (r !== null) return r;
        switch (n.k) {
          case 'pipe': { const t = this.inlinePipe(n, src); if (t !== null) return t; break; }
          case 'cmd': return this.cmdText(n, src);
          case 'member': case 'invoke': return this.memberText(n, src);
          case 'var': return this.varText(n, src);
          case 'param': if (n.raw.indexOf('`') >= 0) return src.slice(n.s, n.s + 1) + n.name + (n.arg ? ':' + this.text(n.arg, src) : ''); break;
          default: break;
        }
        return this.splice(n, src, childrenOf(n));
      } finally { this.depth--; }
    }

    // `${S`He`Llid}` → `$ShellId`.
    varText(n, src) {
      const raw = src.slice(n.s, n.e);
      if (raw.indexOf('`') < 0) return raw;
      return /^[A-Za-z_][\w:]*$/.test(n.raw) ? '$' + n.raw : '${' + n.raw.replace(/[{}`]/g, '`$&') + '}';
    }

    // A command whose name was built or written with ticks, by its name;
    // its arguments rewritten (a built word as a word).
    cmdText(n, src) {
      let head;
      const name = n.cname;
      const nameSrc = src.slice(n.name.s, n.name.e);
      const literalName = n.name.k === 'str' || (n.name.k === 'word' && n.name.parts.every(p => typeof p === 'string'));
      if (name !== undefined && !n.cnameVariant && ((n.invoke && !literalName) || (!n.invoke && nameSrc !== name)) && BARE_COMMAND.test(name) && this.room.out + name.length < REWRITE_OUT) {
        head = name;
        this.room.out += name.length;
        if (HIDING_TICK.test(nameSrc)) { this.remember(name); this.built++; }
        else if (n.invoke) {
          const lits = n.name.k === 'str' ? null : this.pureLits(n.name, src);
          this.remember(lits ? { v: name, lits } : name);
          if (lits) this.built++;
        }
      } else head = src.slice(n.s, n.name.s) + this.text(n.name, src);
      let out = head;
      let cur = n.name.e;
      for (const el of n.elems) {
        out += src.slice(cur, el.s);
        let t = null;
        // (A variable alone keeps its name, as everywhere.)
        const plainVar = el.k === 'var' || el.k === 'word' && el.parts.length === 1 && typeof el.parts[0] !== 'string' && el.parts[0].k === 'var';
        const plainString = el.k === 'xstr' && el.parts.every(p => typeof p === 'string') && !HIDING_TICK.test(src.slice(el.s, el.e));
        if (el.k !== 'param' && el.k !== 'str' && el.k !== 'num' && !plainVar && !plainString && this.stable(el) && typeof el.val === 'string' && BARE_ARG.test(el.val) && /^[A-Za-z_]/.test(el.val) && el.val.length <= 256) {
          const raw = src.slice(el.s, el.e);
          if (raw !== el.val) { t = el.val; this.note(el.val, el, src); }
        }
        out += t !== null ? t : this.text(el, src);
        cur = el.e;
      }
      return out + src.slice(cur, n.e);
    }

    // A member's name that was built (`.('Do'+'wnload')`, `."V`AlUe"`)
    // as a name; `.('Name').Invoke(args)` as `.Name(args)`.
    memberText(n, src) {
      // (A quoted name, `.'Name'` or `."Name"`, is left as it is, unless
      // ticks hide it or it names a method called through `.Invoke()`.)
      const nameOf = (x, quoted) => {
        if (x.k === 'mname') return HIDING_TICK.test(src.slice(x.s, x.e)) ? x.v : null;
        if (x.k === 'str') return quoted && BARE_MEMBER.test(x.v) ? x.v : null;
        if (x.k === 'xstr') {
          if (!x.parts.every(p => typeof p === 'string') || !(quoted || HIDING_TICK.test(src.slice(x.s, x.e)))) return null;
          const v = x.parts.join('');
          return BARE_MEMBER.test(v) ? v : null;
        }
        if (x.vn !== undefined && !x.variant && !x.inLoop) {
          const v = x.val;
          if (typeof v === 'string' && BARE_MEMBER.test(v) && v.length <= 128) return v;
        }
        return null;
      };
      const sep = n.stat ? '::' : '.';
      if (n.k === 'invoke' && !n.stat && n.name.k === 'mname' && lower(n.name.v) === 'invoke' && n.obj.k === 'member') {
        const inner = nameOf(n.obj.name, true);
        if (inner) {
          this.notePiece(inner, n.obj.name, src);
          return this.text(n.obj.obj, src) + (n.obj.stat ? '::' : '.') + inner + '(' + n.args.map(a => this.text(a, src)).join(', ') + ')';
        }
      }
      const nm = nameOf(n.name);
      if (nm === null) return this.splice(n, src, childrenOf(n));
      this.notePiece(nm, n.name, src);
      let out = this.text(n.obj, src) + sep + nm;
      if (n.k === 'invoke') out += src.slice(n.name.e, n.args.length ? n.args[0].s : n.e - 1) + this.spliceList(n.args, src, n.args.length ? n.args[n.args.length - 1].e : n.e - 1) + ')';
      return out;
    }

    // A member name read from text that is not the name as written:
    // ticks, escapes, or an expression of literals (obfuscation in itself).
    notePiece(v, x, src) {
      if (x.k === 'mname' || (x.k === 'xstr' && HIDING_TICK.test(src.slice(x.s, x.e)))) { this.remember(v); this.built++; return; }
      if (x.k === 'str' || x.k === 'xstr') return;
      const lits = this.pureLits(x, src);
      this.remember(lits ? { v, lits } : v);
      if (lits) this.built++;
    }

    spliceList(list, src, end) {
      let out = '';
      for (let i = 0; i < list.length; i++) {
        out += this.text(list[i], src);
        out += src.slice(list[i].e, i + 1 < list.length ? list[i + 1].s : end);
      }
      return out;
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

    // A statement that runs code (`iex …`, `… | iex`, `& ([scriptblock]
    // ::Create(…))`, `powershell -enc …`): the code, in its place.
    inlinePipe(n, src) {
      const layers = [];
      for (const it of n.items) {
        if (it.k !== 'cmd') continue;
        if (it.layers) for (const l of it.layers) layers.push(l);
        if (it.invoke) this.collectLayers(it.name, layers, 0);
      }
      if (layers.length !== 1 || !layers[0].prog || n.inLoop) return null;
      const l = layers[0];
      const t = this.layerText(l);
      if (this.room.out + t.length > REWRITE_OUT) return null;
      this.room.out += t.length;
      this.b.work(t.length);
      this.remember(l.code);
      return '# ' + l.kind + ' runs this code (decoded by Loupe):\n' + t.trimEnd() + '\n# end of ' + l.kind;
    }

    collectLayers(x, out, d) {
      if (!x || d > 8) return;
      if (x.layers) for (const l of x.layers) out.push(l);
      for (const c of childrenOf(x)) this.collectLayers(c, out, d + 1);
    }

    layerText(layer) {
      if (layer.text !== null) return layer.text;
      layer.text = layer.code;
      if (!layer.prog || layer.lang !== 'ps' || this.room.out + layer.code.length > REWRITE_OUT) return layer.text;
      const t = this.text(layer.prog, layer.prog.src);
      this.room.out += t.length;
      layer.text = t;
      return t;
    }
  }

  // ── Running a script ────────────────────────────────────────────────────

  const MAX_LAYER_RECORDS = 64;

  function run(sources, budget, opts) {
    const vm = new Vm(budget);
    if (opts && opts.env) for (const [k, v] of opts.env) vm.env.set(k, v);
    const progs = [];
    let stopped = null;
    try {
      for (const src of sources) {
        const prog = parseProgram(src, budget);
        progs.push(prog);
      }
      for (const prog of progs) if (prog) vm.noteAssigned(prog);
      for (const prog of progs) {
        if (!prog) continue;
        vm.currentProg = prog;
        vm.depth = 0;
        const trap = hasTrap(prog.body);
        if (trap) vm.traps++;
        try { vm.execList(prog.body, vm.global, null); } catch (e) { vm.depth = 0; if (e instanceof Thrown || e === FAIL || e instanceof NetError) continue; throw e; } finally { if (trap) vm.traps--; }
      }
      // Functions the script defined and never called: once, with unknown
      // arguments, so what is constant inside them still resolves.
      budget.capped(ScriptEval.VISIT_STEPS, () => {
        if (!vm.global.fns) return;
        for (const fn of vm.global.fns.values()) {
          if (fn.calls > 0 || fn.alts || !fn.body || fn.isAlias) continue;
          const params = fn.params || fn.body.params || [];
          const sink = new Out();
          try { vm.invokeBody(fn.body.body, params, params.map(() => ({ v: unk(null) })), null, vm.global, sink, fn.body, false, false, null); } catch (e) { vm.depth = 0; if (e instanceof BudgetError || isStackError(e)) throw e; }
          vm.drop(sink);
        }
      });
    } catch (e) {
      if (e instanceof BudgetError) stopped = e.reason;
      else if (isStackError(e)) stopped = 'the script nests too deep';
      else if (!(e instanceof Thrown || e === FAIL)) throw e;
    }
    // A stop for what this run could not follow (`model`) is this run's.
    if (budget.kind === 'model') { budget.spent = null; budget.kind = null; }
    stopped = stopped || vm.stopped;
    const rb = budget.startRewrite();
    const room = { out: 0, noted: 0 };
    try {
      return progs.map((prog, pi) => {
        if (!prog) return { text: sources[pi], layers: [], resolved: [], stopped };
        const rw = new Rewriter(rb, room);
        let text;
        try { text = rw.text(prog, prog.src); } catch (e) { if (e instanceof BudgetError || isStackError(e)) text = prog.src; else throw e; }
        const layers = convertLayers(rw, vm.rootLayers.filter(l => l.prog0 === prog));
        return { text, layers, resolved: rw.resolved.concat(vm.resolved, layerCodes(layers)), stopped, builtNames: rw.built, counts: { loopsCut: vm.loopsCut, armsSkipped: vm.armsSkipped } };
      });
    } finally { budget.endRewrite(rb); }
  }

  // The evaluator's layers as a candidate's: { kind, code, built, text,
  // lang, layers }, each layer's text rewritten; at most
  // MAX_LAYER_RECORDS. A layer the cmd.exe reader made is already in
  // that shape (`final`).
  function convertLayers(rw, list) {
    let records = 0;
    const conv = (l) => {
      if (l.final) return l;
      let t;
      try {
        if (l.text !== null) t = l.text;
        else if (l.cmdRecords && l.cmdRecords.length) t = l.cmdRecords.join('\n');
        else t = rw.layerText(l);
      } catch (e) { if (e instanceof BudgetError || isStackError(e)) t = l.code; else throw e; }
      // (A layer that runs into what is not known shows the mark at its
      // end, `marks`.)
      if (l.cut) return { kind: l.kind, code: l.code, built: l.built, text: t + ScriptEval.MARK, marks: [t.length], lang: l.lang, layers: [], final: true, cut: true };
      return { kind: l.kind, code: l.code, built: l.built, text: t, lang: l.lang, layers: [], final: true };
    };
    const walk = (src, into, depth) => {
      for (const l of src) {
        if (records >= MAX_LAYER_RECORDS || depth > 16) return;
        records++;
        const c = conv(l);
        into.push(c);
        if (!l.final) walk(l.layers, c.layers, depth + 1);
      }
    };
    const out = [];
    walk(list, out, 0);
    return out;
  }

  function layerCodes(layers) {
    const codes = [];
    const cw = (list, d) => { if (d > 16) return; for (const l of list) { codes.push(l.cut ? { v: l.code, marks: [l.code.length] } : l.code); cw(l.layers, d + 1); } };
    cw(layers, 0);
    return codes;
  }

  // powershell.exe started with `argv` (by a cmd.exe line), in an
  // environment cmd.exe set (`env`: lower-cased names), reading `stdin`
  // for `-`: its layers. (`cut`: the last argument runs on into what is
  // not known, `powershellArgs`.)
  function runCommandLine(argv, budget, env, stdin, cut) {
    const vm = new Vm(budget);
    if (env) for (const [k, v] of env) { if (typeof v === 'string') vm.env.set(k, v); else vm.envUnknown.add(k); }
    const node = { k: 'cmd', s: 0, e: 0 };
    const out = new Out();
    let input = null;
    if (typeof stdin === 'string') { input = new Out(); input.a.push(stdin); }
    try {
      vm.powershellArgs(argv, node, vm.global, out, input, !!cut);
    } catch (e) {
      if (!(e instanceof BudgetError || isStackError(e) || e === FAIL || e instanceof Thrown)) throw e;
      if (e instanceof BudgetError) vm.stopped = e.reason;
    }
    if (budget.kind === 'model') { budget.spent = null; budget.kind = null; }
    vm.drop(out);
    const rb = budget.startRewrite();
    try {
      const rw = new Rewriter(rb, { out: 0, noted: 0 });
      const layers = convertLayers(rw, vm.rootLayers);
      return { layers, resolved: rw.resolved.concat(vm.resolved, layerCodes(layers)), stopped: vm.stopped, builtNames: rw.built };
    } finally { budget.endRewrite(rb); }
  }

  // ── Telling PowerShell from other text ──────────────────────────────────

  const PS_SIGNS = /\$[A-Za-z_][\w]*\s*=|\$(?:env|script|global):\w|\$\{[^}\n]{1,64}\}|-(?:join|split|replace|bxor|creplace|isplit|csplit|f)\s*['"(\[$]|\[(?:char|string|convert|text\.encoding|scriptblock|regex|int|byte)(?:\[\])?\]|\b(?:iex|invoke-expression|new-object|foreach-object|set-variable|get-variable|frombase64string|tochararray)\b|\|\s*(?:%|\?|iex)\s*[{(]?|[A-Za-z]`[A-Za-z]|\b(?:Get|Set|New|Invoke|Start|Write|Out|ConvertTo|ConvertFrom)-[A-Z][a-z]+/gim; /* safeRegex: builtin */
  const OTHER_SIGNS = /\b(?:var|let|const)\s+[\w$]+\s*=|\bfunction\s*\(|;\s*$|^[^\S\r\n\u2028\u2029]*(?:dim|set\s+\w+\s*=|sub|end\s+(?:sub|function|if))\b|"\s*&\s*"|\bdef\s+\w+\(|<\?php|=>|^[^\S\r\n\u2028\u2029]*(?:import|from)\s+\w|\bchr\(/gim; /* safeRegex: builtin */

  function count(re, s, cap) {
    re.lastIndex = 0;
    let n = 0;
    while (re.exec(s) && ++n < cap);
    return n;
  }

  function looksPs(text) {
    const head = text.length > 65536 ? text.slice(0, 65536) : text;
    const p = count(PS_SIGNS, head, 50);
    if (p < 2) return false;
    return p > count(OTHER_SIGNS, head, 50);
  }

  return { run, runCommandLine, parseProgram, looksPs, psLiteral, splitArgv };
})();

Object.assign(EncodedContentDetector.prototype, {

  /**
   * PowerShell deobfuscation. One candidate per script, resolved by
   * `PsEval`; `_processScriptEvalCandidate` (script-eval.js) decides
   * whether it is worth a finding.
   */
  _findPowerShellObfuscationCandidates(text, context) {
    if (!text || text.length < 12) return [];
    if (this._scriptEvalNested) return [];
    const budget = this._scriptEvalBudget();
    if (text.length > budget.maxText) return [];
    const fmt = (context && context.formatTag) || '';
    if (fmt === 'bat') return [];
    // A command line that starts cmd.exe or PowerShell is cmd.exe's to
    // read (cmd-eval.js), with this evaluator for the PowerShell it starts.
    if (typeof CmdEval !== 'undefined' && CmdEval.LAUNCHER.test(text)) return [];
    if (fmt !== 'ps1' && fmt !== 'ps' && !PsEval.looksPs(text)) return [];
    // Its size is its code (`ScriptEval.codeSize`): one with more than
    // SCRIPT_EVAL_MAX_SOURCE of it is skipped; a large one runs only when
    // it shows a dropper's shapes (`ScriptEval.SHAPES.ps`: running a
    // string, `& ((-join …))`, an alias, `[char]` arithmetic), and then on
    // a quarter of the budget: a module is code to run for seconds and
    // hides nothing.
    const size = ScriptEval.codeSize(text, 'ps');
    const hides = ScriptEval.hides(text, 'ps');
    if (size.code > budget.maxSource) {
      if (hides) this._scriptEvalNote('ps', 'skipped this script', Math.round(size.code / 1024) + ' KiB of code, past the ' + Math.round(budget.maxSource / 1024) + ' KiB the evaluation reads');
      return [];
    }
    if (size.code > ScriptEval.LARGE) {
      if (!ScriptEval.SHAPES.ps.test(text)) {
        if (hides) this._scriptEvalNote('ps', 'skipped this script', Math.round(size.code / 1024) + ' KiB of code, a module\'s size');
        return [];
      }
      budget.shrink();
    }
    let results;
    try {
      results = PsEval.run([text], budget);
    } catch (e) {
      this._scriptEvalFault('ps', e, hides);
      return [];
    }
    const r = results[0];
    if (!r || (r.text === text && !r.layers.length && !r.stopped && !(r.counts && (r.counts.loopsCut || r.counts.armsSkipped)))) return [];
    return [{
      type: 'script-eval', lang: 'ps', technique: 'PowerShell deobfuscation',
      raw: text, offset: 0, length: text.length,
      deobfuscated: r.text, layers: r.layers, resolved: r.resolved, stopped: r.stopped,
      builtNames: r.builtNames, hides, sinks: hides, counts: r.counts,
    }];
  },
});
