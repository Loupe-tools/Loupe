// ════════════════════════════════════════════════════════════════════════════
// vbs-obfuscation.js — VBScript / VBA deobfuscation: a bounded evaluator of
// the script's string expressions.
//
// VBScript droppers (.vbs / .vbe / .wsf / .hta) and Office macros hide what
// they run in a handful of formulaic ways: `Chr()` / `ChrW(&H..)` runs with
// arithmetic inside, `&` and `+` glue, `StrReverse`, `Replace` of junk,
// `Mid` / `Left` / `Right` over a pool string, `Split` / `Join`, an `Array`
// of numbers and a loop that subtracts or XORs a key, a decoder `Function`
// over a hex string, strings folded through variables and `Const`, the
// MSXML `bin.base64` / `ADODB.Stream` idiom, and `Execute` / `ExecuteGlobal`
// / `Eval` onions whose decoded layer is itself an obfuscated script.
//
// This file reads the script into statements and expressions and runs
// them — never the script itself. Only a fixed set of string and number
// functions has meaning here (Chr, Asc, Mid, Replace, Split, Join, …, the
// MSXML / ADODB.Stream conversions); everything else (Shell, Run, file and
// network objects, Environ, MsgBox) is an unknown value that stays as the
// script wrote it. The script's own functions run on the values they are
// given, so a custom decoder with a key decodes. The code an Execute /
// Eval would run is parsed and run as the next layer, in the same scope.
//
// The result is the script with every string it resolved written as a
// literal and each Execute replaced by the code it runs, plus those layers
// on their own (see script-eval.js for the candidate and finding shape).
// A value that cannot be resolved is left as the expression that makes
// it — never guessed.
//
// Bounds: PARSER_LIMITS.SCRIPT_EVAL_* (constants.js), per file and shared
// by every layer: steps, time, memory (what the script's variables,
// arrays and objects hold; see script-eval.js), the longest string,
// Execute nesting, the call depth of the script's own functions, the
// evaluator's own nesting (MAX_NEST), and the size of the source. Long
// `&` / `+` chains are evaluated without recursion; parenthesis and call
// nesting deeper than 200 is not parsed.
// ════════════════════════════════════════════════════════════════════════════

const VbsEval = (() => {
  const BudgetError = ScriptEval.BudgetError;
  const { sizeOf, own, isStackError, SLOT_BYTES, OBJECT_BYTES, TOKEN_BYTES, TREE_BYTES, MAX_NEST } = ScriptEval;

  // ── Values ──────────────────────────────────────────────────────────────
  // string / number / boolean are themselves; the rest are tagged objects.
  const EMPTY = Object.freeze({ t: 'empty' });
  const NULLV = Object.freeze({ t: 'null' });
  const NOTHING = Object.freeze({ t: 'nothing' });
  const unk = (node) => ({ t: 'unk', node });
  const isObjOf = (v, t) => !!v && typeof v === 'object' && v.t === t;
  const isUnkish = (v) => !!v && typeof v === 'object' && (v.t === 'unk' || v.t === 'part');

  // Control flow, not errors: thrown for every value that cannot be
  // known, so they carry no stack trace.
  const FAIL = Object.freeze({ vbFail: true });     // a VB runtime error: the value is unknown
  class ParseError { constructor(why) { this.why = why; } }
  const fail = () => { throw FAIL; };

  const MAX_DEPTH = 200;                 // parser nesting
  const MAX_CALL_DEPTH = 48;             // the script's own functions
  const MAX_PIECES = 64;                 // parts of a partly known string
  const MAX_LITERAL = 64 * 1024;         // longest string written back as a literal

  // ── Lexer ───────────────────────────────────────────────────────────────
  // Tokens: { k, v, s, e }. k: 'str' | 'num' | 'id' | 'op' | 'nl' | 'date'.
  // A newline is { k: 'nl', v: '\n' }, a ':' separator { k: 'nl', v: ':' }.

  const isIdStart = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c >= 0xC0;
  const isIdChar = (c) => isIdStart(c) || (c >= 48 && c <= 57) || c === 95;
  const isDigit = (c) => c >= 48 && c <= 57;
  const isHex = (c) => isDigit(c) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);

  // The token list is counted against the budget's memory as it grows
  // (`toks.held`), given back by the caller when the parse is done.
  function lex(src, budget) {
    const toks = [];
    const n = src.length;
    let i = 0;
    let lineStart = true;
    toks.held = 0;
    budget.work(n);
    const push = (k, v, s, e) => {
      toks.push({ k, v, s, e });
      lineStart = (k === 'nl');
      if ((toks.length & 63) === 0) { budget.tick(64); budget.hold(64 * (TOKEN_BYTES + TREE_BYTES)); toks.held += 64 * TOKEN_BYTES; }
    };
    while (i < n) {
      const c = src.charCodeAt(i);
      if (c === 32 || c === 9 || c === 0xA0 || c === 0xFEFF || c === 0x0B || c === 0x0C) { i++; continue; }
      if (c === 10 || c === 13) {
        if (toks.length && !(toks[toks.length - 1].k === 'nl' && toks[toks.length - 1].v === '\n')) push('nl', '\n', i, i + 1);
        else lineStart = true;
        i++;
        continue;
      }
      // Line continuation: ` _` then the end of the line.
      if (c === 95 && (i === 0 || src.charCodeAt(i - 1) === 32 || src.charCodeAt(i - 1) === 9)) {
        let j = i + 1;
        while (j < n && (src.charCodeAt(j) === 32 || src.charCodeAt(j) === 9)) j++;
        if (j >= n || src.charCodeAt(j) === 10 || src.charCodeAt(j) === 13) {
          if (src.charCodeAt(j) === 13 && src.charCodeAt(j + 1) === 10) j++;
          i = j + 1;
          continue;
        }
      }
      if (c === 39) { // ' comment
        while (i < n && src.charCodeAt(i) !== 10 && src.charCodeAt(i) !== 13) i++;
        continue;
      }
      if (c === 34) { // "string"
        const s = i;
        let out = '';
        let j = i + 1;
        let seg = j;
        for (;;) {
          if (j >= n || src.charCodeAt(j) === 10 || src.charCodeAt(j) === 13) { out += src.slice(seg, j); break; }
          if (src.charCodeAt(j) === 34) {
            if (src.charCodeAt(j + 1) === 34) { out += src.slice(seg, j + 1); j += 2; seg = j; continue; }
            out += src.slice(seg, j); j++; break;
          }
          j++;
        }
        push('str', out, s, j);
        i = j;
        continue;
      }
      if (c === 38 && i + 2 <= n) { // &H.. / &O..
        const h = src.charCodeAt(i + 1) | 32;
        if ((h === 104 && isHex(src.charCodeAt(i + 2))) || (h === 111 && src.charCodeAt(i + 2) >= 48 && src.charCodeAt(i + 2) <= 55)) {
          const s = i;
          let j = i + 2;
          const hex = h === 104;
          while (j < n && (hex ? isHex(src.charCodeAt(j)) : (src.charCodeAt(j) >= 48 && src.charCodeAt(j) <= 55)) && j - s < 26) j++;
          const digits = src.slice(s + 2, j);
          let long = false;
          if (src.charCodeAt(j) === 38 || src.charCodeAt(j) === 37 || src.charCodeAt(j) === 94) { long = src.charCodeAt(j) === 38 || src.charCodeAt(j) === 94; j++; }
          let v = parseInt(digits, hex ? 16 : 8);
          if (!Number.isFinite(v)) v = 0;
          // &HFFFF is the Integer -1; &HFFFFFFFF the Long -1.
          if (!long && hex && digits.replace(/^0+/, '').length <= 4 && v > 0x7FFF) v -= 0x10000;
          else if (v > 0x7FFFFFFF && v <= 0xFFFFFFFF) v -= 0x100000000;
          push('num', v, s, j);
          i = j;
          continue;
        }
      }
      if (isDigit(c) || (c === 46 && isDigit(src.charCodeAt(i + 1)))) {
        const s = i;
        let j = i;
        while (j < n && isDigit(src.charCodeAt(j))) j++;
        if (src.charCodeAt(j) === 46 && isDigit(src.charCodeAt(j + 1))) { j++; while (j < n && isDigit(src.charCodeAt(j))) j++; }
        if ((src.charCodeAt(j) | 32) === 101 && (isDigit(src.charCodeAt(j + 1)) || ((src.charCodeAt(j + 1) === 43 || src.charCodeAt(j + 1) === 45) && isDigit(src.charCodeAt(j + 2))))) {
          j += 2;
          while (j < n && isDigit(src.charCodeAt(j))) j++;
        }
        const v = parseFloat(src.slice(s, j));
        const t = src.charCodeAt(j);
        if (t === 35 || t === 33 || t === 64 || t === 37 || t === 94) j++;
        else if (t === 38) {
          const u = src.charCodeAt(j + 1);
          if (!(isIdChar(u) || u === 34 || u === 40)) j++;
        }
        push('num', v, s, j);
        i = j;
        continue;
      }
      if (isIdStart(c)) {
        const s = i;
        let j = i + 1;
        while (j < n && isIdChar(src.charCodeAt(j))) j++;
        if (src.charCodeAt(j) === 36) j++; // Chr$ / Mid$
        const v = src.slice(s, j);
        const low = v.toLowerCase();
        if (low === 'rem' && lineStart) {
          while (j < n && src.charCodeAt(j) !== 10 && src.charCodeAt(j) !== 13) j++;
          i = j;
          continue;
        }
        push('id', v, s, j);
        i = j;
        continue;
      }
      if (c === 91) { // [bracketed name]
        const e = src.indexOf(']', i + 1);
        if (e > i && e - i < 256 && !/[\r\n]/.test(src.slice(i, e))) { push('id', src.slice(i + 1, e), i, e + 1); i = e + 1; continue; }
      }
      if (c === 35) { // #date#
        const e = src.indexOf('#', i + 1);
        if (e > i && e - i < 40 && /^[0-9/:\-\sAPMapm.,]+$/.test(src.slice(i + 1, e))) { push('date', src.slice(i, e + 1), i, e + 1); i = e + 1; continue; }
      }
      const two = src.slice(i, i + 2);
      if (two === '<>' || two === '<=' || two === '>=' || two === ':=' || two === '=<' || two === '=>') {
        push('op', two === '=<' ? '<=' : two === '=>' ? '>=' : two, i, i + 2);
        i += 2;
        continue;
      }
      if (c === 58) { push('nl', ':', i, i + 1); i++; continue; }
      push('op', src[i], i, i + 1);
      i++;
    }
    return toks;
  }

  // ── Parser ──────────────────────────────────────────────────────────────
  // Expressions: lit, name, paren, call, member, un, nary, named, new,
  // missing. Statements: assign, call, exec, dim, const, if, for, foreach,
  // do, while, select, with, exit, proc, nop. Every node keeps its source
  // span [s, e) so the rewrite can splice.

  const BIN_LEVELS = [
    ['imp'], ['eqv'], ['xor'], ['or'], ['and'],
  ];

  class Parser {
    constructor(src, toks, budget) {
      this.src = src; this.t = toks; this.p = 0; this.b = budget; this.depth = 0;
      this.procs = [];
      this.names = new Set();      // every name the program declares or assigns
    }
    peek(o) { return this.t[this.p + (o || 0)]; }
    low(o) { const x = this.t[this.p + (o || 0)]; return x && x.k === 'id' ? x.v.toLowerCase() : null; }
    isOp(v, o) { const x = this.t[this.p + (o || 0)]; return !!x && x.k === 'op' && x.v === v; }
    atEnd() { const x = this.t[this.p]; return !x || x.k === 'nl'; }
    atLineEnd() { const x = this.t[this.p]; return !x || (x.k === 'nl' && x.v === '\n'); }
    eat() { return this.t[this.p++]; }
    lastEnd() { const x = this.t[this.p - 1]; return x ? x.e : 0; }
    skipLine() { while (this.p < this.t.length && !(this.t[this.p].k === 'nl' && this.t[this.p].v === '\n')) this.p++; }
    skipStatement() { while (this.p < this.t.length && this.t[this.p].k !== 'nl') this.p++; }
    skipNl() { while (this.p < this.t.length && this.t[this.p].k === 'nl') this.p++; }
    enter() { if (++this.depth > MAX_DEPTH) throw new ParseError('depth'); }
    leave() { this.depth--; }
    expectId(word) { if (this.low() === word) { this.p++; return true; } return false; }

    // `end` words a block stops at: returns the word(s) or null.
    endWord() {
      const w = this.low();
      if (!w) return null;
      if (w === 'end') {
        const w2 = this.low(1);
        if (w2 && ['if', 'sub', 'function', 'property', 'select', 'with', 'class', 'type', 'enum'].includes(w2)) return 'end ' + w2;
        return null;
      }
      if (w === 'endif') return 'end if';
      if (w === 'next' || w === 'loop' || w === 'wend' || w === 'else' || w === 'elseif' || w === 'case') return w;
      return null;
    }

    program() {
      const body = this.block(() => false, 0);
      return { k: 'prog', s: 0, e: this.src.length, body, procs: this.procs, names: this.names };
    }

    // Statements until `stop(word)` says the block ends.
    block(stop, nest) {
      const out = [];
      for (;;) {
        this.skipNl();
        if (this.p >= this.t.length) break;
        const w = this.endWord();
        if (w && stop(w)) break;
        if (w) { // a stray end word: not this block's
          if (nest > 0 && /^end (sub|function|property|class)$/.test(w)) break;
          this.skipStatement();
          continue;
        }
        const before = this.p;
        let st = null;
        try {
          st = this.statement(nest);
        } catch (e) {
          if (e instanceof BudgetError) throw e;
          if (!(e instanceof ParseError)) throw e;
          this.p = before;
          this.skipLine();
          st = null;
        }
        if (st) out.push(st);
        if (this.p === before) this.p++; // always progress
        this.b.tick(1);
      }
      return out;
    }

    statement(nest) {
      if (nest > 64) throw new ParseError('nesting');
      const first = this.peek();
      const s = first.s;
      let w = this.low();
      if (!w) {
        if (first.k === 'op' && first.v === '.') return this.exprStatement(s); // With member
        this.skipStatement();
        return null;
      }
      // Modifiers before a declaration.
      while (['private', 'public', 'friend', 'global', 'static', 'default'].includes(w) && this.low(1)) {
        const nxt = this.low(1);
        if (['sub', 'function', 'property', 'const', 'declare', 'type', 'enum', 'class', 'static', 'default', 'withevents', 'dim'].includes(nxt) || w === 'static') { this.p++; w = this.low(); }
        else break;
      }
      // `Private x As String` / `Public a, b`: a declaration like Dim.
      if (['private', 'public', 'global', 'friend'].includes(w) && this.peek(1) && this.peek(1).k === 'id') {
        this.t[this.p] = Object.assign({}, this.t[this.p], { v: 'Dim' });
        w = 'dim';
      }
      switch (w) {
        case 'option': case 'attribute': case 'declare': case 'randomize': case 'goto': case 'resume':
        case 'stop': case 'erase': case 'implements': case 'deflng': case 'defint': case 'defstr': case 'defbool':
        case 'defvar': case 'defobj': case 'defdbl': case 'event': case 'raiseevent': case 'debug': case 'print':
        case 'open': case 'close': case 'get': case 'put': case 'line': case 'input': case 'write': case 'load': case 'unload':
        case 'beep': case 'kill': case 'mkdir': case 'rmdir': case 'chdir': case 'chdrive': case 'filecopy': case 'name': case 'reset':
        case 'lock': case 'unlock': case 'seek': case 'width': case 'appactivate': case 'sendkeys': case 'setattr': case 'end':
          this.skipStatement();
          return { k: 'nop', s, e: this.lastEnd() };
        case 'on':
          this.skipStatement();
          return { k: 'nop', s, e: this.lastEnd() };
        case 'dim': case 'redim':
          return this.dimStatement(s);
        case 'const':
          return this.constStatement(s);
        case 'sub': case 'function': case 'property':
          return this.procStatement(s, nest);
        case 'class': case 'type':
          return this.skipBlockStatement(s, 'end ' + w);
        case 'enum':
          return this.enumStatement(s);
        case 'if':
          return this.ifStatement(s, nest);
        case 'for':
          return this.forStatement(s, nest);
        case 'do':
          return this.doStatement(s, nest);
        case 'while':
          return this.whileStatement(s, nest);
        case 'select':
          return this.selectStatement(s, nest);
        case 'with':
          return this.withStatement(s, nest);
        case 'exit': {
          this.p++;
          const what = this.low() || '';
          this.skipStatement();
          return { k: 'exit', what, s, e: this.lastEnd() };
        }
        case 'call': {
          this.p++;
          const callee = this.postfix();
          this.skipStatement();
          return { k: 'cstmt', x: callee, args: null, s, e: callee.e };
        }
        case 'set': case 'let': {
          this.p++;
          const target = this.postfix();
          if (!this.isOp('=')) { this.skipStatement(); return null; }
          this.p++;
          const x = this.expr();
          this.noteAssign(target);
          return { k: 'assign', target, x, set: w === 'set', s, e: x.e };
        }
        case 'execute': case 'executeglobal': {
          if (this.isOp('=', 1)) break;
          this.p++;
          if (this.atEnd()) return { k: 'nop', s, e: this.lastEnd() };
          const x = this.expr();
          this.skipStatement();
          return { k: 'exec', global: w === 'executeglobal', x, s, e: x.e };
        }
        default:
          break;
      }
      return this.exprStatement(s);
    }

    noteAssign(target) {
      let t = target;
      while (t && t.k === 'call') t = t.callee;
      if (t && t.k === 'name') this.names.add(t.name.toLowerCase());
    }

    exprStatement(s) {
      const chain = this.postfix();
      if (this.isOp('=')) {
        this.p++;
        const x = this.expr();
        this.noteAssign(chain);
        this.skipStatement();
        return { k: 'assign', target: chain, x, set: false, s, e: x.e };
      }
      if (this.atEnd() || this.low() === 'else') return { k: 'cstmt', x: chain, args: null, s, e: chain.e };
      // `name arg, arg`: a call without parentheses.
      const args = this.argList(null);
      const e = args.length ? args[args.length - 1].e : chain.e;
      this.skipStatement();
      return { k: 'cstmt', x: chain, args, s, e };
    }

    argList(close) {
      const args = [];
      for (;;) {
        if (close && this.isOp(close)) break;
        if (!close && (this.atEnd() || this.low() === 'else')) break;
        if (this.isOp(',')) {
          const x = this.peek();
          args.push({ k: 'missing', s: x.s, e: x.s });
          this.p++;
          continue;
        }
        let a;
        const x = this.peek();
        if (x && x.k === 'id' && this.isOp(':=', 1)) {
          this.p += 2;
          const v = this.expr();
          a = { k: 'named', name: x.v, x: v, s: x.s, e: v.e };
        } else {
          const lw = this.low();
          if ((lw === 'byval' || lw === 'byref') && this.peek(1) && this.peek(1).k !== 'nl') this.p++;
          a = this.expr();
        }
        args.push(a);
        this.b.tick(1);
        if (this.isOp(',')) { this.p++; if ((close && this.isOp(close)) || (!close && this.atEnd())) args.push({ k: 'missing', s: this.lastEnd(), e: this.lastEnd() }); continue; }
        break;
      }
      if (args.length > 4096) throw new ParseError('args');
      return args;
    }

    dimStatement(s) {
      const redim = this.low() === 'redim';
      this.p++;
      let preserve = false;
      if (redim && this.low() === 'preserve') { this.p++; preserve = true; }
      const items = [];
      while (!this.atEnd()) {
        const id = this.eat();
        if (!id || id.k !== 'id') { this.skipStatement(); break; }
        if (id.v.toLowerCase() === 'withevents') continue;
        const item = { name: id.v, dims: null, s: id.s, e: id.e };
        this.names.add(id.v.toLowerCase());
        if (this.isOp('(')) {
          this.p++;
          const dims = [];
          while (!this.isOp(')') && !this.atEnd()) {
            const a = this.expr();
            if (this.low() === 'to') { this.p++; dims.push(this.expr()); } else dims.push(a);
            if (this.isOp(',')) this.p++; else break;
          }
          if (this.isOp(')')) this.p++;
          item.dims = dims;
          item.e = this.lastEnd();
        }
        if (this.low() === 'as') {
          this.p++;
          if (this.low() === 'new') this.p++;
          while (!this.atEnd() && !this.isOp(',')) this.p++;
        }
        items.push(item);
        if (this.isOp(',')) { this.p++; continue; }
        break;
      }
      this.skipStatement();
      return { k: 'dim', redim, preserve, items, s, e: this.lastEnd() };
    }

    constStatement(s) {
      this.p++;
      const items = [];
      while (!this.atEnd()) {
        const id = this.eat();
        if (!id || id.k !== 'id') { this.skipStatement(); break; }
        if (this.low() === 'as') { this.p += 2; }
        if (!this.isOp('=')) { this.skipStatement(); break; }
        this.p++;
        const x = this.expr();
        this.names.add(id.v.toLowerCase());
        items.push({ name: id.v, x });
        if (this.isOp(',')) { this.p++; continue; }
        break;
      }
      this.skipStatement();
      return { k: 'const', items, s, e: this.lastEnd() };
    }

    enumStatement(s) {
      this.p++;
      this.skipStatement();
      const items = [];
      let next = 0;
      for (;;) {
        this.skipNl();
        if (this.p >= this.t.length) break;
        if (this.low() === 'end') { this.skipStatement(); break; }
        const id = this.eat();
        if (!id || id.k !== 'id') { this.skipStatement(); continue; }
        let x = null;
        if (this.isOp('=')) { this.p++; x = this.expr(); }
        this.names.add(id.v.toLowerCase());
        items.push({ name: id.v, x, n: next++ });
        this.skipStatement();
      }
      return { k: 'enum', items, s, e: this.lastEnd() };
    }

    skipBlockStatement(s, endWord) {
      for (;;) {
        this.skipStatement();
        this.skipNl();
        if (this.p >= this.t.length) break;
        if (this.endWord() === endWord) { this.skipStatement(); break; }
        this.b.tick(1);
      }
      return { k: 'nop', s, e: this.lastEnd() };
    }

    procStatement(s, nest) {
      const kind = this.low();
      this.p++;
      if (kind === 'property' && ['get', 'let', 'set'].includes(this.low())) this.p++;
      const nameTok = this.eat();
      if (!nameTok || nameTok.k !== 'id') { this.skipStatement(); return null; }
      const params = [];
      if (this.isOp('(')) {
        this.p++;
        while (!this.isOp(')') && !this.atEnd()) {
          let byval = false, optional = false, paramArray = false;
          for (;;) {
            const lw = this.low();
            if (lw === 'byval') { byval = true; this.p++; } else if (lw === 'byref') { this.p++; } else if (lw === 'optional') { optional = true; this.p++; } else if (lw === 'paramarray') { paramArray = true; this.p++; } else break;
          }
          const id = this.eat();
          if (!id || id.k !== 'id') break;
          if (this.isOp('(') && this.isOp(')', 1)) this.p += 2;
          if (this.low() === 'as') { this.p++; while (!this.atEnd() && !this.isOp(',') && !this.isOp(')') && !this.isOp('=')) this.p++; }
          let def = null;
          if (this.isOp('=')) { this.p++; def = this.expr(); }
          params.push({ name: id.v, byval, optional, paramArray, def });
          this.names.add(id.v.toLowerCase());
          if (this.isOp(',')) this.p++; else break;
        }
        if (this.isOp(')')) this.p++;
      }
      this.skipStatement();
      const endWord = 'end ' + kind;
      const body = this.block(w => w === endWord, nest + 1);
      if (this.endWord() === endWord) this.skipStatement();
      const proc = { k: 'proc', kind, name: nameTok.v, lname: nameTok.v.toLowerCase(), params, body, s, e: this.lastEnd(), calls: 0 };
      this.names.add(proc.lname);
      this.procs.push(proc);
      return proc;
    }

    ifStatement(s, nest) {
      this.p++;
      const cond = this.expr();
      if (this.low() !== 'then') { this.skipStatement(); return null; }
      this.p++;
      if (!this.atLineEnd()) {
        // Single-line If: statements to the end of the line.
        const arms = [];
        const thenBody = this.lineStatements(nest);
        arms.push({ cond, body: thenBody });
        let elseBody = null;
        if (this.low() === 'else') { this.p++; elseBody = this.lineStatements(nest); }
        return { k: 'if', arms, elseBody, s, e: this.lastEnd() };
      }
      const arms = [];
      let curCond = cond;
      let elseBody = null;
      for (;;) {
        const body = this.block(w => w === 'elseif' || w === 'else' || w === 'end if', nest + 1);
        arms.push({ cond: curCond, body });
        const w = this.endWord();
        if (w === 'elseif') {
          this.p++;
          curCond = this.expr();
          if (this.low() === 'then') this.p++;
          continue;
        }
        if (w === 'else') {
          this.p++;
          elseBody = this.block(x => x === 'end if', nest + 1);
        }
        if (this.endWord() === 'end if') this.skipStatement();
        break;
      }
      return { k: 'if', arms, elseBody, s, e: this.lastEnd() };
    }

    lineStatements(nest) {
      const out = [];
      for (;;) {
        if (this.p >= this.t.length) break;
        const x = this.peek();
        if (x.k === 'nl' && x.v === '\n') break;
        if (x.k === 'nl') { this.p++; continue; }
        if (this.low() === 'else' || this.low() === 'end') break;
        const before = this.p;
        const st = this.statement(nest + 1);
        if (st) out.push(st);
        if (this.p === before) this.p++;
      }
      return out;
    }

    forStatement(s, nest) {
      this.p++;
      if (this.low() === 'each') {
        this.p++;
        const v = this.eat();
        if (!v || v.k !== 'id' || this.low() !== 'in') { this.skipStatement(); return null; }
        this.p++;
        const x = this.expr();
        this.names.add(v.v.toLowerCase());
        this.skipStatement();
        const body = this.block(w => w === 'next', nest + 1);
        if (this.endWord() === 'next') this.skipStatement();
        return { k: 'foreach', name: v.v, x, body, s, e: this.lastEnd() };
      }
      const v = this.eat();
      if (!v || v.k !== 'id' || !this.isOp('=')) { this.skipStatement(); return null; }
      this.p++;
      const from = this.expr();
      if (this.low() !== 'to') { this.skipStatement(); return null; }
      this.p++;
      const to = this.expr();
      let step = null;
      if (this.low() === 'step') { this.p++; step = this.expr(); }
      this.names.add(v.v.toLowerCase());
      this.skipStatement();
      const body = this.block(w => w === 'next', nest + 1);
      if (this.endWord() === 'next') this.skipStatement();
      return { k: 'for', name: v.v, from, to, step, body, s, e: this.lastEnd() };
    }

    doStatement(s, nest) {
      this.p++;
      let pre = null, post = null;
      if (this.low() === 'while' || this.low() === 'until') { const until = this.low() === 'until'; this.p++; pre = { until, x: this.expr() }; }
      this.skipStatement();
      const body = this.block(w => w === 'loop', nest + 1);
      if (this.endWord() === 'loop') {
        this.p++;
        if (this.low() === 'while' || this.low() === 'until') { const until = this.low() === 'until'; this.p++; post = { until, x: this.expr() }; }
        this.skipStatement();
      }
      return { k: 'do', pre, post, body, s, e: this.lastEnd() };
    }

    whileStatement(s, nest) {
      this.p++;
      const x = this.expr();
      this.skipStatement();
      const body = this.block(w => w === 'wend', nest + 1);
      if (this.endWord() === 'wend') this.skipStatement();
      return { k: 'do', pre: { until: false, x }, post: null, body, s, e: this.lastEnd() };
    }

    selectStatement(s, nest) {
      this.p++;
      if (this.low() === 'case') this.p++;
      const x = this.expr();
      this.skipStatement();
      const cases = [];
      let elseBody = null;
      for (;;) {
        this.skipNl();
        if (this.p >= this.t.length) break;
        const w = this.endWord();
        if (w === 'end select') { this.skipStatement(); break; }
        if (w !== 'case') { this.skipStatement(); continue; }
        this.p++;
        if (this.low() === 'else') {
          this.p++;
          elseBody = this.block(y => y === 'case' || y === 'end select', nest + 1);
          continue;
        }
        const tests = [];
        while (!this.atEnd()) {
          if (this.low() === 'is') { this.p++; const op = this.eat(); tests.push({ is: op ? op.v : '=', x: this.expr() }); }
          else { const a = this.expr(); if (this.low() === 'to') { this.p++; tests.push({ from: a, to: this.expr() }); } else tests.push({ x: a }); }
          if (this.isOp(',')) this.p++; else break;
        }
        const body = this.block(y => y === 'case' || y === 'end select', nest + 1);
        cases.push({ tests, body });
      }
      return { k: 'select', x, cases, elseBody, s, e: this.lastEnd() };
    }

    withStatement(s, nest) {
      this.p++;
      const x = this.expr();
      this.skipStatement();
      const body = this.block(w => w === 'end with', nest + 1);
      if (this.endWord() === 'end with') this.skipStatement();
      return { k: 'with', x, body, s, e: this.lastEnd() };
    }

    // ── Expressions ──

    expr() {
      this.enter();
      try { return this.binLevel(0); } finally { this.leave(); }
    }

    binLevel(level) {
      if (level >= BIN_LEVELS.length) return this.notExpr();
      const ops = BIN_LEVELS[level];
      const first = this.binLevel(level + 1);
      let items = null, opl = null;
      for (;;) {
        const w = this.low();
        if (!w || !ops.includes(w)) break;
        this.p++;
        if (!items) { items = [first]; opl = []; }
        opl.push(w);
        items.push(this.binLevel(level + 1));
      }
      return items ? { k: 'nary', ops: opl, items, s: first.s, e: items[items.length - 1].e } : first;
    }

    notExpr() {
      if (this.low() === 'not') {
        const t = this.eat();
        this.enter();
        try {
          const x = this.notExpr();
          return { k: 'un', op: 'not', x, s: t.s, e: x.e };
        } finally { this.leave(); }
      }
      return this.cmpExpr();
    }

    cmpExpr() {
      const first = this.catExpr();
      let items = null, opl = null;
      for (;;) {
        const x = this.peek();
        if (!x) break;
        let op = null;
        if (x.k === 'op' && ['=', '<>', '<', '>', '<=', '>='].includes(x.v)) op = x.v;
        else if (x.k === 'id' && (x.v.toLowerCase() === 'is' || x.v.toLowerCase() === 'like')) op = x.v.toLowerCase();
        if (!op) break;
        this.p++;
        if (!items) { items = [first]; opl = []; }
        opl.push(op);
        items.push(this.catExpr());
      }
      return items ? { k: 'nary', ops: opl, items, s: first.s, e: items[items.length - 1].e } : first;
    }

    naryOf(next, isOpTok) {
      const first = next();
      let items = null, opl = null;
      for (;;) {
        const op = isOpTok();
        if (!op) break;
        this.p++;
        if (!items) { items = [first]; opl = []; }
        opl.push(op);
        items.push(next());
        this.b.tick(1);
        if (items.length > 100000) throw new ParseError('chain');
      }
      return items ? { k: 'nary', ops: opl, items, s: first.s, e: items[items.length - 1].e } : first;
    }

    catExpr() { return this.naryOf(() => this.addExpr(), () => (this.isOp('&') ? '&' : null)); }
    addExpr() { return this.naryOf(() => this.modExpr(), () => (this.isOp('+') ? '+' : this.isOp('-') ? '-' : null)); }
    modExpr() { return this.naryOf(() => this.idivExpr(), () => (this.low() === 'mod' ? 'mod' : null)); }
    idivExpr() { return this.naryOf(() => this.mulExpr(), () => (this.isOp('\\') ? '\\' : null)); }
    mulExpr() { return this.naryOf(() => this.negExpr(), () => (this.isOp('*') ? '*' : this.isOp('/') ? '/' : null)); }

    negExpr() {
      if (this.isOp('-') || this.isOp('+')) {
        const t = this.eat();
        this.enter();
        try {
          const x = this.negExpr();
          return t.v === '-' ? { k: 'un', op: '-', x, s: t.s, e: x.e } : x;
        } finally { this.leave(); }
      }
      return this.powExpr();
    }

    powExpr() {
      let a = this.postfix();
      while (this.isOp('^')) {
        this.p++;
        let b;
        if (this.isOp('-')) { const t = this.eat(); const x = this.postfix(); b = { k: 'un', op: '-', x, s: t.s, e: x.e }; } else b = this.postfix();
        a = { k: 'nary', ops: ['^'], items: [a, b], s: a.s, e: b.e };
      }
      return a;
    }

    postfix() {
      this.enter();
      try {
        let x = this.primary();
        for (let links = 0; ; links++) {
          if (links > 1000) throw new ParseError('chain');
          if (this.isOp('(')) {
            this.p++;
            const args = this.argList(')');
            if (!this.isOp(')')) throw new ParseError('paren');
            this.p++;
            x = { k: 'call', callee: x, args, s: x.s, e: this.lastEnd() };
          } else if ((this.isOp('.') || this.isOp('!')) && this.peek(1) && this.peek(1).k === 'id' && this.peek(1).s === this.peek().e) {
            this.p++;
            const id = this.eat();
            x = { k: 'member', obj: x, name: id.v, s: x.s, e: id.e };
          } else break;
          this.b.tick(1);
        }
        return x;
      } finally { this.leave(); }
    }

    primary() {
      const x = this.peek();
      if (!x || x.k === 'nl') throw new ParseError('expr');
      if (x.k === 'str') { this.p++; return { k: 'lit', v: x.v, s: x.s, e: x.e, str: true }; }
      if (x.k === 'num') { this.p++; return { k: 'lit', v: x.v, s: x.s, e: x.e }; }
      if (x.k === 'date') { this.p++; return { k: 'unklit', s: x.s, e: x.e }; }
      if (x.k === 'op' && x.v === '(') {
        this.p++;
        const inner = this.expr();
        if (!this.isOp(')')) throw new ParseError('paren');
        this.p++;
        return { k: 'paren', x: inner, s: x.s, e: this.lastEnd() };
      }
      if (x.k === 'op' && x.v === '.') { // .Member inside With
        const id = this.peek(1);
        if (!id || id.k !== 'id') throw new ParseError('with');
        this.p += 2;
        return { k: 'member', obj: null, name: id.v, s: x.s, e: id.e };
      }
      if (x.k === 'id') {
        const w = x.v.toLowerCase();
        this.p++;
        if (w === 'true') return { k: 'lit', v: true, s: x.s, e: x.e };
        if (w === 'false') return { k: 'lit', v: false, s: x.s, e: x.e };
        if (w === 'empty') return { k: 'lit', v: EMPTY, s: x.s, e: x.e };
        if (w === 'null') return { k: 'lit', v: NULLV, s: x.s, e: x.e };
        if (w === 'nothing') return { k: 'lit', v: NOTHING, s: x.s, e: x.e };
        if (w === 'new') {
          const id = this.eat();
          if (!id || id.k !== 'id') throw new ParseError('new');
          let name = id.v, e = id.e;
          while (this.isOp('.') && this.peek(1) && this.peek(1).k === 'id') { this.p++; const t = this.eat(); name += '.' + t.v; e = t.e; }
          return { k: 'new', cls: name, s: x.s, e };
        }
        if (w === 'addressof' || w === 'typeof') {
          const inner = this.postfix();
          return { k: 'unklit', s: x.s, e: inner.e };
        }
        return { k: 'name', name: x.v, lname: w.replace(/\$$/, ''), s: x.s, e: x.e };
      }
      throw new ParseError('expr');
    }
  }

  // A program, counted against the budget's memory: its text (a layer's
  // code is a string the script built and the layer keeps), the token
  // list while it is read, then its tree.
  function parseProgram(src, budget) {
    budget.hold(src.length * 2);
    const toks = lex(src, budget);
    try {
      return new Parser(src, toks, budget).program();
    } finally {
      budget.release(toks.held);
      budget.hold((toks.length & 63) * TREE_BYTES);
    }
  }

  function parseExpression(src, budget) {
    budget.hold(src.length * 2);
    const toks = lex(src, budget);
    const p = new Parser(src, toks, budget);
    try {
      const x = p.expr();
      p.skipNl();
      if (p.p < toks.length) return null;
      return { k: 'prog', s: 0, e: src.length, body: [], procs: [], names: p.names, exprRoot: x };
    } catch (e) {
      if (e instanceof ParseError) return null;
      throw e;
    } finally {
      budget.release(toks.held);
      budget.hold((toks.length & 63) * TREE_BYTES);
    }
  }

  // ── Conversions ─────────────────────────────────────────────────────────

  function bankers(n) {
    const f = Math.floor(n);
    const d = n - f;
    if (d > 0.5) return f + 1;
    if (d < 0.5) return f;
    return (f % 2 === 0) ? f : f + 1;
  }

  function numToStr(n) {
    if (!Number.isFinite(n)) fail();
    if (Number.isInteger(n)) return String(n);
    let s = String(Math.round(n * 1e14) / 1e14);
    s = s.replace(/e\+?/, 'E+').replace('E+-', 'E-');
    return s;
  }

  // A string read as a number (`"12"`, `"&H1F"`, `" 1.5e3 "`), or null.
  // The patterns cannot backtrack (a digit run belongs to one part), and
  // a string longer than any number is not one.
  function parseVbNumber(s) {
    if (s.length > 400) return null;
    const t = String(s).trim();
    if (!t) return null;
    let m = /^&h([0-9a-f]{1,8})&?$/i.exec(t);
    if (m) { let v = parseInt(m[1], 16); if (m[1].length <= 4 && v > 0x7FFF && !/&$/.test(t)) v -= 0x10000; else if (v > 0x7FFFFFFF) v -= 0x100000000; return v; }
    m = /^&o([0-7]{1,11})&?$/i.exec(t);
    if (m) return parseInt(m[1], 8);
    if (/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(t)) return parseFloat(t);
    return null;
  }

  // ── The interpreter ─────────────────────────────────────────────────────

  const CONSTS = {
    vbcr: '\r', vblf: '\n', vbcrlf: '\r\n', vbnewline: '\r\n', vbtab: '\t', vbnullchar: '\0', vbnullstring: '',
    vbback: '\b', vbformfeed: '\f', vbverticaltab: '\v',
    vbbinarycompare: 0, vbtextcompare: 1, vbdatabasecompare: 2, vbunicode: 64, vbfromunicode: 128,
    vbuppercase: 1, vblowercase: 2, vbpropercase: 3,
    vbhide: 0, vbnormalfocus: 1, vbminimizedfocus: 2, vbmaximizedfocus: 3, vbnormalnofocus: 4, vbminimizednofocus: 6,
    vbmethod: 1, vbget: 2, vblet: 4, vbset: 8, vbtrue: -1, vbfalse: 0, vbusedefault: -2,
    vbobjecterror: -2147221504, vbokonly: 0, vbokcancel: 1, vbyesno: 4, vbinformation: 64, vbcritical: 16, vbexclamation: 48, vbquestion: 32,
    vbstring: 8, vbinteger: 2, vblong: 3, vbarray: 8192, vbbyte: 17,
    adtypebinary: 1, adtypetext: 2, adsavecreateoverwrite: 2, adsavecreatenotexist: 1,
  };

  // Names a script reads that are host objects, never values.
  const HOST_OBJECTS = new Set(['wscript', 'window', 'document', 'application', 'activedocument', 'activeworkbook',
    'thisdocument', 'thisworkbook', 'activesheet', 'err', 'navigator', 'location', 'me', 'debug', 'vba', 'interaction', 'strings', 'conversion']);

  // A copy-on-write view of a variable map for a branch that may not run:
  // reading a variable copies its cell in, writing touches only the copy.
  class CellOverlay {
    constructor(base) { this.base = base; this.own = new Map(); }
    get(k) {
      let c = this.own.get(k);
      if (c) return c;
      const b = this.base.get(k);
      if (!b) return undefined;
      c = { v: b.v, isConst: b.isConst, held: 0 };
      this.own.set(k, c);
      return c;
    }
    has(k) { return this.own.has(k) || this.base.has(k); }
    set(k, c) { this.own.set(k, c); return this; }
  }

  class Vm {
    constructor(budget) {
      this.b = budget;
      this.globals = new Map();
      this.procs = new Map();
      this.known = new Set();
      this.callDepth = 0;
      this.specDepth = 0;        // branches being followed on copies
      this.frame = { maybeRet: false };
      this.layerDepth = 0;
      this.layerStack = [];      // the layers being run, innermost last
      this.rootLayers = [];
      this.codeCache = new Map();
      this.stopped = null;
      this.objSeq = 0;
      this.depth = 0;            // the evaluator's own nesting (MAX_NEST)
    }

    // ── Memory (see script-eval.js) ──
    // A variable is a cell; what it holds is counted by its growth and
    // noted on the cell (`held`), given back when the procedure call or
    // the branch it belongs to ends. Array items and object properties
    // are counted by their growth too, and kept.

    grow(old, v) {
      const d = sizeOf(v) - sizeOf(old);
      if (d > 0) { this.b.hold(d); return d; }
      return 0;
    }

    newCell(v, isConst) {
      const held = this.grow(undefined, v);
      return isConst ? { v, isConst: true, held } : { v, held };
    }

    setCell(c, v) {
      if (v && (typeof v === 'string' || typeof v === 'object')) c.held = (c.held || 0) + this.grow(c.v, v);
      c.v = v;
    }

    // Cells that end (a call's variables, a branch's copies): what they
    // held is given back.
    release(cells) {
      let n = 0;
      for (const c of cells.values()) { n += c.held || 0; c.held = 0; }
      if (n) this.b.release(n);
    }

    slots(n) { if (n > 0) this.b.hold(n * SLOT_BYTES); }

    newArr(a) {
      this.b.work(a.length);
      this.slots(a.length + 8);
      let n = 0;
      for (const x of a) n += sizeOf(x);
      if (n) this.b.hold(n);
      return { t: 'arr', a };
    }

    // A value an expression holds while it evaluates the next part.
    tmp(v) {
      if (typeof v === 'string' ? v.length < 1024 : !(v && typeof v === 'object' && v.t === 'part')) return 0;
      const n = sizeOf(v);
      if (n < 2048) return 0;
      this.b.hold(n);
      return n;
    }
    untmp(n) { if (n) this.b.release(n); }

    same(a, v) {
      if (typeof a === 'string' && typeof v === 'string') {
        if (a.length !== v.length) return false;
        if (a.length > 256) this.b.work(a.length);
        return a === v;
      }
      return a === v || (isUnkish(a) && isUnkish(v));
    }

    // ── Programs and layers ──

    load(prog) {
      this.b.work(prog.procs.length + prog.names.size);
      for (const p of prog.procs) if (!this.procs.has(p.lname)) this.procs.set(p.lname, p);
      for (const n of prog.names) this.known.add(n);
    }

    runProgram(prog, scope) {
      this.load(prog);
      this.execBlock(prog.body, scope);
    }

    // Run every procedure the program never called, its parameters
    // unknown: the macro entry points first (Office runs those), then the
    // rest, so constant strings inside them resolve too.
    visitProcs(prog) {
      const AUTO = /^(?:auto_?open|autoexec|autonew|autoclose|auto_close|document_open|document_close|document_new|workbook_open|workbook_activate|workbook_beforeclose|main|.*_(?:click|change|layout|painting|initialize|load|navigatecomplete2?))$/i;
      this.b.work(prog.procs.length * 4);
      const order = prog.procs.slice().sort((a, b) => (AUTO.test(b.name) ? 1 : 0) - (AUTO.test(a.name) ? 1 : 0));
      for (const p of order) {
        if (p.calls > 0) continue;
        const args = p.params.map(q => unk({ k: 'name', name: q.name, s: 0, e: 0, param: true }));
        try { this.callProc(p, args, null, null); } catch (e) { if (e instanceof BudgetError) throw e; }
      }
    }

    // ── Scopes ──

    globalScope() { return { vars: this.globals, proc: null, fn: null, withObj: null, global: true }; }

    lookupCell(lname, scope) {
      if (scope && !scope.global) {
        const c = scope.vars.get(lname);
        if (c) return c;
      }
      return this.globals.get(lname) || null;
    }

    setVar(lname, v, scope) {
      if (scope && scope.fn && lname === scope.proc.lname) { this.setCell(scope.fn, v); return; }
      const c = this.lookupCell(lname, scope);
      if (c) { if (!c.isConst) this.setCell(c, v); return; }
      (scope && !scope.global ? scope.vars : this.globals).set(lname, this.newCell(v));
    }

    // ── Statements ──

    execBlock(stmts, scope) {
      for (const st of stmts) {
        const r = this.exec(st, scope);
        if (r) return r;
      }
      return null;
    }

    // A statement. Those that hold other statements count towards
    // MAX_NEST (an expression's count is `ev`'s, a call's `callProc`'s).
    exec(st, scope) {
      this.b.tick(1);
      switch (st.k) {
        case 'exec': case 'if': case 'for': case 'foreach': case 'do': case 'select': case 'with':
          if (this.depth >= MAX_NEST) fail();
          this.depth++;
          try { return this.exec0(st, scope); } finally { this.depth--; }
        default:
          return this.exec0(st, scope);
      }
    }

    exec0(st, scope) {
      switch (st.k) {
        case 'nop': case 'proc': return null;
        case 'exit': return { exit: st.what };
        case 'dim': return this.execDim(st, scope);
        case 'const':
          for (const it of st.items) {
            const v = this.ev(it.x, scope);
            const cells = scope.global ? this.globals : scope.vars;
            const old = cells.get(it.name.toLowerCase());
            if (old) this.b.release(old.held || 0);
            cells.set(it.name.toLowerCase(), this.newCell(v, true));
          }
          return null;
        case 'enum': {
          let next = 0;
          for (const it of st.items) {
            let v = next;
            if (it.x) { const x = this.ev(it.x, scope); v = typeof x === 'number' ? x : next; }
            this.globals.set(it.name.toLowerCase(), { v, isConst: true, held: 0 });
            next = (typeof v === 'number' ? v : next) + 1;
          }
          return null;
        }
        case 'assign': return this.execAssign(st, scope);
        case 'cstmt':
          // A call whose value cannot be followed (too deep) is skipped.
          try { this.execCall(st, scope); } catch (e) { if (e !== FAIL) throw e; }
          return null;
        case 'exec': {
          const v = this.ev(st.x, scope);
          if (typeof v === 'string') this.runLayer(st, v, st.global ? 'ExecuteGlobal' : 'Execute', st.global ? this.globalScope() : scope, st.x.k !== 'lit');
          return null;
        }
        case 'if': return this.execIf(st, scope);
        case 'for': return this.execFor(st, scope);
        case 'foreach': return this.execForEach(st, scope);
        case 'do': return this.execDo(st, scope);
        case 'select': return this.execSelect(st, scope);
        case 'with': {
          const o = this.ev(st.x, scope);
          const inner = Object.assign({}, scope, { withObj: o });
          const h = this.tmp(o);
          try {
            const r = this.execBlock(st.body, inner);
            return r && r.exit === 'with' ? null : r;
          } finally { this.untmp(h); }
        }
        default: return null;
      }
    }

    execDim(st, scope) {
      for (const it of st.items) {
        const lname = it.name.toLowerCase();
        let v = EMPTY;
        if (it.dims && it.dims.length) {
          const n = this.ev(it.dims[0], scope);
          if (typeof n === 'number' && n >= 0 && n < 1e6) {
            this.b.work(n);
            const old = st.preserve ? this.lookupCell(lname, scope) : null;
            const a = new Array(Math.floor(n) + 1).fill(EMPTY);
            if (old && isObjOf(old.v, 'arr')) for (let i = 0; i < a.length && i < old.v.a.length; i++) a[i] = old.v.a[i];
            v = this.newArr(a);
          } else if (it.dims.length) v = unk(it);
        } else if (it.dims) v = this.newArr([]);
        if (st.redim) { this.setVar(lname, v, scope); continue; }
        const cells = (scope.global ? this.globals : scope.vars);
        if (!cells.has(lname)) cells.set(lname, this.newCell(v));
      }
      return null;
    }

    execAssign(st, scope) {
      const v = this.ev(st.x, scope);
      const t = st.target;
      if (t.k === 'name') { this.setVar(t.lname, v, scope); return null; }
      const h = this.tmp(v);
      try { return this.assignTo(t, v, scope); } finally { this.untmp(h); }
    }

    assignTo(t, v, scope) {
      if (t.k === 'call' && t.callee.k === 'name') {
        const cell = this.lookupCell(t.callee.lname, scope);
        const args = t.args.map(a => (a.k === 'missing' ? EMPTY : this.ev(a, scope)));
        if (cell && isObjOf(cell.v, 'arr') && args.length === 1 && typeof args[0] === 'number') {
          const i = bankers(args[0]);
          if (i >= 0 && i < cell.v.a.length) { this.grow(cell.v.a[i], v); cell.v.a[i] = v; }
        } else if (cell && isObjOf(cell.v, 'arr')) {
          this.setCell(cell, unk(t));
        }
        return null;
      }
      if (t.k === 'member') {
        const o = t.obj ? this.ev(t.obj, scope) : scope.withObj;
        if (isObjOf(o, 'obj')) this.setProp(o, t.name.toLowerCase(), v);
        return null;
      }
      return null;
    }

    execCall(st, scope) {
      if (st.args === null) {
        // `Call f(a)`, `f(a)`, `f`, `obj.m(a)`, `obj.m`: the chain itself.
        const x = st.x;
        if (x.k === 'name') {
          const p = this.procs.get(x.lname);
          if (p) { this.callProc(p, [], [], scope); return; }
          const fn = x.lname;
          if (fn === 'execute' || fn === 'executeglobal') return;
        }
        this.ev(x, scope);
        return;
      }
      // `f a, b` / `obj.m a, b`.
      if (!st.callNode) st.callNode = { k: 'call', callee: st.x, args: st.args, s: st.x.s, e: st.e };
      this.ev(st.callNode, scope);
    }

    truth(v) {
      if (typeof v === 'boolean') return v;
      if (typeof v === 'number') return v !== 0;
      if (typeof v === 'string') { const n = parseVbNumber(v); if (n !== null) return n !== 0; const l = v.toLowerCase(); if (l === 'true') return true; if (l === 'false') return false; return null; }
      if (v === EMPTY) return false;
      return null;
    }

    execIf(st, scope) {
      for (let i = 0; i < st.arms.length; i++) {
        const arm = st.arms[i];
        const c = this.truth(this.ev(arm.cond, scope));
        if (c === true) return this.execBlock(arm.body, scope);
        if (c === null) return this.branchUnknown(st.arms.slice(i).map(a => a.body).concat(st.elseBody ? [st.elseBody] : []), !st.elseBody, scope);
      }
      if (st.elseBody) return this.execBlock(st.elseBody, scope);
      return null;
    }

    // A branch whose condition is not known: each arm runs on its own
    // copy-on-write view of the variables, and a variable the arms leave
    // different becomes unknown. An arm that leaves the loop or the
    // procedure (`Exit For`, `Exit Function`) makes what follows unknown:
    // the caller gets `{ unknown: true }`.
    branchUnknown(bodies, fallThrough, scope) {
      // Branches inside branches past a few levels are not followed: what
      // they assign is forgotten.
      if (this.specDepth >= 4) {
        for (const body of bodies) this.forget(body, scope);
        return { unknown: true };
      }
      const local = scope.global ? null : scope.vars;
      const runs = [];
      let exits = false;
      try {
        for (const body of bodies) {
          const g = new CellOverlay(this.globals);
          const l = local ? new CellOverlay(local) : null;
          runs.push({ g, l });
          this.b.tick(1);
          const savedG = this.globals;
          this.globals = g;
          const s2 = Object.assign({}, scope, { vars: l || g });
          let r = null;
          this.specDepth++;
          try { r = this.execBlock(body, s2); } finally { this.globals = savedG; this.specDepth--; }
          // `Exit Function` / `Exit Sub` in an arm: the procedure may have
          // ended here; the rest still runs (its result is unknown). `Exit
          // For` / `Exit Do`: the loop's course is unknown.
          if (r && (r.maybeRet || /^(?:function|sub|property)$/.test(r.exit || ''))) this.frame.maybeRet = true;
          else if (r) exits = true;
        }
        const merge = (orig, overlays) => {
          const keys = new Set();
          for (const o of overlays) for (const k of o.own.keys()) keys.add(k);
          this.b.tick(1 + keys.size);
          for (const k of keys) {
            const vals = overlays.map(o => { const c = o.own.get(k) || o.base.get(k); return c ? c.v : EMPTY; });
            if (fallThrough) { const c = orig.get(k); vals.push(c ? c.v : EMPTY); }
            const same = vals.every(v => this.same(vals[0], v));
            const c = orig.get(k);
            const v = same ? vals[0] : unk({ k: 'name', name: k, s: 0, e: 0 });
            if (c) { if (!c.isConst) this.setCell(c, v); } else orig.set(k, this.newCell(v));
          }
        };
        merge(this.globals, runs.map(r => r.g));
        if (local) merge(local, runs.map(r => r.l));
      } finally {
        // The arms' copies end here; what they held is given back (what
        // was merged is counted again where it now lives).
        for (const r of runs) { this.release(r.g.own); if (r.l) this.release(r.l.own); }
      }
      return exits ? { unknown: true } : null;
    }

    // A loop whose bounds or condition are not known: its body runs once on
    // copies (so constant strings inside still resolve) and what it assigns
    // becomes unknown.
    loopUnknown(st, scope) {
      this.branchUnknown([st.body], true, scope);
      this.forget(st.body, scope);
      if (st.name) { const c = this.lookupCell(st.name.toLowerCase(), scope); if (c && !c.isConst) this.setCell(c, unk({ k: 'name', name: st.name, s: 0, e: 0 })); }
      return null;
    }

    // The variables a block assigns, made unknown.
    forget(body, scope) {
      const names = new Set();
      let seen = 0;
      const walk = (list) => {
        for (const s of list || []) {
          seen++;
          if (s.k === 'assign') { let t = s.target; while (t && t.k === 'call') t = t.callee; if (t && t.k === 'name') names.add(t.lname); }
          if (s.k === 'for' || s.k === 'foreach') names.add(s.name.toLowerCase());
          if (s.body) walk(s.body);
          if (s.arms) for (const a of s.arms) walk(a.body);
          if (s.elseBody) walk(s.elseBody);
          if (s.cases) for (const c of s.cases) walk(c.body);
        }
      };
      walk(body);
      this.b.tick(1 + names.size + (seen >>> 4));
      for (const n of names) {
        const c = this.lookupCell(n, scope);
        if (c && !c.isConst) this.setCell(c, unk({ k: 'name', name: n, s: 0, e: 0 }));
      }
    }

    // A loop body's signal: leave the loop, pass a procedure exit on, or —
    // when a branch it could not decide might have left — stop and forget.
    loopSignal(r, st, scope, kind) {
      if (!r) return null;
      if (r.unknown) { this.loopUnknown(st, scope); return 'stop'; }
      if (r.exit === kind) return 'stop';
      return r;
    }

    execFor(st, scope) {
      const from = this.num(this.ev(st.from, scope));
      const to = this.num(this.ev(st.to, scope));
      const step = st.step ? this.num(this.ev(st.step, scope)) : 1;
      if (from === null || to === null || step === null || step === 0) return this.loopUnknown(st, scope);
      const lname = st.name.toLowerCase();
      this.setVar(lname, from, scope);
      for (;;) {
        this.b.tick(1);
        const cur = this.num(this.lookupCell(lname, scope) ? this.lookupCell(lname, scope).v : EMPTY);
        if (cur === null) return this.loopUnknown(st, scope);
        if (step > 0 ? cur > to : cur < to) break;
        const r = this.loopSignal(this.execBlock(st.body, scope), st, scope, 'for');
        if (r === 'stop') break;
        if (r) return r;
        const now = this.num(this.lookupCell(lname, scope).v);
        if (now === null) return this.loopUnknown(st, scope);
        this.setVar(lname, now + step, scope);
      }
      return null;
    }

    execForEach(st, scope) {
      const c = this.ev(st.x, scope);
      let items = null;
      // The items, as the loop starts: a copy, counted while it runs.
      const n = isObjOf(c, 'arr') ? c.a.length : isObjOf(c, 'bytes') ? c.b.length : 0;
      this.b.work(n);
      const held = n * SLOT_BYTES;
      this.b.hold(held);
      try {
        if (isObjOf(c, 'arr')) items = c.a.slice();
        else if (isObjOf(c, 'bytes')) items = Array.from(c.b);
        if (!items) return this.loopUnknown(st, scope);
        const lname = st.name.toLowerCase();
        for (const v of items) {
          this.b.tick(1);
          this.setVar(lname, v, scope);
          const r = this.loopSignal(this.execBlock(st.body, scope), st, scope, 'for');
          if (r === 'stop') break;
          if (r) return r;
        }
        return null;
      } finally { this.b.release(held); }
    }

    execDo(st, scope) {
      const test = (c) => {
        if (!c) return true;
        const v = this.truth(this.ev(c.x, scope));
        if (v === null) return null;
        return c.until ? !v : v;
      };
      for (let n = 0; ; n++) {
        this.b.tick(1);
        const pre = test(st.pre);
        if (pre === null) return this.loopUnknown(st, scope);
        if (!pre) break;
        const r = this.loopSignal(this.execBlock(st.body, scope), st, scope, 'do');
        if (r === 'stop') break;
        if (r) return r;
        const post = test(st.post);
        if (post === null) return this.loopUnknown(st, scope);
        if (!post) break;
        if (!st.pre && !st.post && n > 0 && !st.body.length) break;
      }
      return null;
    }

    execSelect(st, scope) {
      const v = this.ev(st.x, scope);
      if (isUnkish(v)) return this.branchUnknown(st.cases.map(c => c.body).concat(st.elseBody ? [st.elseBody] : []), !st.elseBody, scope);
      for (const c of st.cases) {
        for (const t of c.tests) {
          let hit = null;
          if (t.from) {
            const a = this.ev(t.from, scope), b = this.ev(t.to, scope);
            hit = this.compare('>=', v, a) && this.compare('<=', v, b);
          } else if (t.is) hit = this.compare(t.is, v, this.ev(t.x, scope));
          else hit = this.compare('=', v, this.ev(t.x, scope));
          if (hit === null) return this.branchUnknown(st.cases.map(x => x.body).concat(st.elseBody ? [st.elseBody] : []), !st.elseBody, scope);
          if (hit) return this.execBlock(c.body, scope);
        }
      }
      if (st.elseBody) return this.execBlock(st.elseBody, scope);
      return null;
    }

    // ── Layers: Execute / ExecuteGlobal / Eval ──

    runLayer(node, code, kind, scope, built) {
      const layer = { kind, code, built, prog: null, layers: [], text: null };
      const parent = this.layerStack.length ? this.layerStack[this.layerStack.length - 1].layers : this.rootLayers;
      if (!this.layerStack.length) layer.prog0 = this.currentProg;
      if (!node.layers) node.layers = [];
      this.b.work(code.length);
      const seen = node.layers.find(l => l.code === code);
      if (this.layerDepth >= this.b.maxLayers) {
        if (!this.stopped) this.stopped = 'Execute nesting deeper than ' + this.b.maxLayers;
        return;
      }
      let prog = this.codeCache.get(code);
      if (!prog) {
        prog = kind === 'Eval' ? parseExpression(code, this.b) : parseProgram(code, this.b);
        if (!prog) return;
        prog.src = code;
        if (this.codeCache.size < 64) this.codeCache.set(code, prog);
      }
      layer.prog = prog;
      if (!seen && node.layers.length < 8) { this.b.hold(OBJECT_BYTES + sizeOf(code)); node.layers.push(layer); parent.push(layer); }
      this.layerDepth++;
      this.layerStack.push(seen || layer);
      try {
        if (prog.exprRoot) {
          this.load(prog);
          return this.ev(prog.exprRoot, scope);
        }
        this.runProgram(prog, scope);
        this.visitProcs(prog);
      } finally {
        this.layerStack.pop();
        this.layerDepth--;
      }
      return undefined;
    }

    // ── Procedures ──

    // A call of the script's own procedure. Its variables end with it:
    // what they held is given back. The host's stack running out inside
    // it makes its value unknown.
    callProc(p, args, argNodes, callerScope) {
      if (this.callDepth >= MAX_CALL_DEPTH || this.depth >= MAX_NEST) fail();
      p.calls++;
      const vars = new Map();
      const scope = { vars, proc: p, fn: null, withObj: null, global: false };
      if (p.kind === 'function' || p.kind === 'property') { scope.fn = this.newCell(EMPTY); }
      this.callDepth++;
      this.depth++;
      const savedFrame = this.frame;
      const frame = { maybeRet: false };
      this.frame = frame;
      let r;
      try {
        try {
          p.params.forEach((q, i) => {
            let v = i < args.length ? args[i] : undefined;
            if (q.paramArray) v = this.newArr(args.slice(i));
            if (v === undefined || v === MISSING) v = q.def ? this.ev(q.def, this.globalScope()) : EMPTY;
            // An array passed ByVal is a copy; ByRef (the default), the
            // array itself.
            if (q.byval && isObjOf(v, 'arr')) v = this.newArr(v.a.slice());
            vars.set(q.name.toLowerCase(), this.newCell(v));
          });
          r = this.execBlock(p.body, scope);
        } catch (e) {
          if (!isStackError(e)) throw e;
          r = { unknown: true };
        } finally {
          this.callDepth--;
          this.depth--;
          this.frame = savedFrame;
        }
        if (((r && r.unknown) || frame.maybeRet) && scope.fn) this.setCell(scope.fn, unk({ k: 'name', name: p.name, s: 0, e: 0 }));
        // ByRef (the default): a plain variable passed in gets the
        // parameter's final value.
        if (argNodes && callerScope) {
          p.params.forEach((q, i) => {
            const n = argNodes[i];
            if (!q.byval && n && n.k === 'name') {
              const c = vars.get(q.name.toLowerCase());
              if (c) this.setVar(n.lname, c.v, callerScope);
            }
          });
        }
        return scope.fn ? scope.fn.v : EMPTY;
      } finally {
        this.release(vars);
        if (scope.fn) { this.b.release(scope.fn.held || 0); scope.fn.held = 0; }
      }
    }

    // ── Expressions ──

    // Evaluate, remembering the value for the rewrite: a node evaluated to
    // different values (inside a loop, a function called twice) is
    // `variant` and keeps its source text.
    ev(node, scope) {
      let v;
      // A literal: nothing below it, nothing to fail.
      if (node.k === 'lit') { this.b.tick(1); v = node.v; }
      else if (this.depth >= MAX_NEST) v = unk(node);
      else {
        this.depth++;
        try {
          v = this.ev0(node, scope);
        } catch (e) {
          if (!(e === FAIL)) throw e;
          v = unk(node);
        } finally { this.depth--; }
      }
      // The first value is remembered for the rewrite (and counted); a
      // string too long to be written back as a literal is not kept.
      if (node.vn === undefined) {
        node.vn = 1;
        if ((typeof v === 'string' && v.length > MAX_LITERAL) || (isObjOf(v, 'part') && sizeOf(v) > 2 * MAX_LITERAL)) node.variant = true;
        else { node.val = v; if (v && (typeof v === 'object' || typeof v === 'string')) { const n = sizeOf(v); if (n) this.b.hold(n); } }
      } else if (!node.variant) {
        // A name is never written back as a literal (`replacement`): its
        // later values are not compared with its first, which for a long
        // string read on every pass of a decoder loop would cost the
        // string's length each time.
        if (node.k === 'name') node.variant = true;
        else {
          node.vn++;
          const a = node.val;
          if ((typeof a === 'string' || a !== v) && !this.same(a, v)) node.variant = true;
        }
      }
      return v;
    }

    ev0(node, scope) {
      this.b.tick(1);
      switch (node.k) {
        case 'lit': return node.v;
        case 'unklit': return unk(node);
        case 'missing': return MISSING;
        case 'paren': return this.ev(node.x, scope);
        case 'named': return this.ev(node.x, scope);
        case 'name': return this.evName(node, scope);
        case 'un': {
          const x = this.ev(node.x, scope);
          if (isUnkish(x)) return unk(node);
          if (node.op === '-') { const n = this.num(x); if (n === null) fail(); return -n; }
          if (typeof x === 'boolean') return !x;
          const n = this.num(x); if (n === null) fail();
          return ~bankers(n);
        }
        case 'nary': return this.evNary(node, scope);
        case 'call': return this.evCall(node, scope);
        case 'member': return this.evMember(node, scope, null);
        case 'new': return this.newObj(node.cls.toLowerCase());
        default: return unk(node);
      }
    }

    evName(node, scope) {
      const n = node.lname;
      if (scope.fn && scope.proc && n === scope.proc.lname) return scope.fn.v;
      const c = this.lookupCell(n, scope);
      if (c) return c.v;
      const p = this.procs.get(n);
      if (p) return this.callProc(p, [], [], scope);
      if (Object.prototype.hasOwnProperty.call(CONSTS, n)) return CONSTS[n];
      if (HOST_OBJECTS.has(n)) return this.newObj(n);
      if (this.known.has(n)) return EMPTY;    // declared or assigned: Empty until set
      return unk(node);                       // something the script did not define
    }

    evNary(node, scope) {
      const ops = node.ops;
      const first = ops[0];
      if (first === '&' || first === '+' || first === '-') return this.evAdditive(node, scope);
      let acc = this.ev(node.items[0], scope);
      for (let i = 0; i < ops.length; i++) {
        const b = this.evHolding(acc, node.items[i + 1], scope);
        acc = this.binop(ops[i], acc, b, node);
      }
      return acc;
    }

    // Evaluate `item` while `held` (the left side so far) is held.
    evHolding(held, item, scope) {
      if (item.k === 'lit') return this.ev(item, scope);
      const h = this.tmp(held);
      try { return this.ev(item, scope); } finally { this.untmp(h); }
    }

    // `&` / `+` / `-` chains, left to right, without recursion: a script
    // of ten thousand `Chr() &` costs ten thousand steps, not a deep stack.
    evAdditive(node, scope) {
      let acc = this.ev(node.items[0], scope);
      for (let i = 0; i < node.ops.length; i++) {
        const op = node.ops[i];
        const item = node.items[i + 1];
        const b = this.evHolding(acc, item, scope);
        if (op === '&' || (op === '+' && (typeof acc === 'string' || isObjOf(acc, 'part')) && (typeof b === 'string' || isUnkish(b)))
            || (op === '+' && isUnkish(acc) && typeof b === 'string')) {
          acc = this.concat(acc, b, node.items[i], item);
        } else {
          acc = this.binop(op, acc, b, node);
        }
      }
      return acc;
    }

    concat(a, b, an, bn) {
      const piece = (v, n) => {
        if (typeof v === 'string') return [v];
        if (isObjOf(v, 'part')) return v.p;
        if (isObjOf(v, 'unk')) return [{ node: v.node || n }];
        if (v === EMPTY || v === NULLV) return [''];
        if (typeof v === 'number') return [numToStr(v)];
        if (typeof v === 'boolean') return [v ? 'True' : 'False'];
        fail();
        return null;
      };
      if (typeof a === 'string' && typeof b === 'string') {
        const len = a.length + b.length;
        if (len > this.b.maxString) fail();
        return a + b;
      }
      const pa = piece(a, an), pb = piece(b, bn);
      if (pa.length === 1 && pb.length === 1 && typeof pa[0] === 'string' && typeof pb[0] === 'string') {
        if (pa[0].length + pb[0].length > this.b.maxString) fail();
        return pa[0] + pb[0];
      }
      const out = pa.slice();
      for (const x of pb) {
        if (typeof x === 'string' && typeof out[out.length - 1] === 'string') out[out.length - 1] += x;
        else out.push(x);
      }
      if (out.length > MAX_PIECES) return unk(null);
      let len = 0;
      for (const x of out) if (typeof x === 'string') len += x.length;
      if (len > this.b.maxString) fail();
      return { t: 'part', p: out };
    }

    num(v) {
      if (typeof v === 'number') return v;
      if (typeof v === 'boolean') return v ? -1 : 0;
      if (v === EMPTY) return 0;
      if (typeof v === 'string') return parseVbNumber(v);
      return null;
    }

    str(v) {
      if (typeof v === 'string') return v;
      if (typeof v === 'number') return numToStr(v);
      if (typeof v === 'boolean') return v ? 'True' : 'False';
      if (v === EMPTY) return '';
      fail();
      return null;
    }

    binop(op, a, b) {
      if (isUnkish(a) || isUnkish(b)) fail();
      switch (op) {
        case '+': {
          if (typeof a === 'string' && typeof b === 'string') return this.concat(a, b);
          if ((a === EMPTY && typeof b === 'string') || (b === EMPTY && typeof a === 'string')) return this.str(a) + this.str(b);
          const x = this.num(a), y = this.num(b); if (x === null || y === null) fail(); return x + y;
        }
        case '-': { const x = this.num(a), y = this.num(b); if (x === null || y === null) fail(); return x - y; }
        case '*': { const x = this.num(a), y = this.num(b); if (x === null || y === null) fail(); return x * y; }
        case '/': { const x = this.num(a), y = this.num(b); if (x === null || y === null || y === 0) fail(); return x / y; }
        case '\\': { const x = this.num(a), y = this.num(b); if (x === null || y === null) fail(); const bx = bankers(x), by = bankers(y); if (by === 0) fail(); return Math.trunc(bx / by); }
        case 'mod': { const x = this.num(a), y = this.num(b); if (x === null || y === null) fail(); const bx = bankers(x), by = bankers(y); if (by === 0) fail(); return bx % by; }
        case '^': { const x = this.num(a), y = this.num(b); if (x === null || y === null) fail(); const r = Math.pow(x, y); if (!Number.isFinite(r)) fail(); return r; }
        case 'and': case 'or': case 'xor': case 'eqv': case 'imp': {
          if (typeof a === 'boolean' && typeof b === 'boolean') {
            if (op === 'and') return a && b;
            if (op === 'or') return a || b;
            if (op === 'xor') return a !== b;
            if (op === 'eqv') return a === b;
            return !a || b;
          }
          const x = this.num(a), y = this.num(b); if (x === null || y === null) fail();
          const bx = bankers(x) | 0, by = bankers(y) | 0;
          if (op === 'and') return bx & by;
          if (op === 'or') return bx | by;
          if (op === 'xor') return bx ^ by;
          if (op === 'eqv') return ~(bx ^ by);
          return (~bx) | by;
        }
        case 'is': if (a === NOTHING && b === NOTHING) return true; fail(); return null;
        case 'like': fail(); return null;
        default: {
          const r = this.compare(op, a, b);
          if (r === null) fail();
          return r;
        }
      }
    }

    compare(op, a, b) {
      if (isUnkish(a) || isUnkish(b)) return null;
      let x, y;
      if (typeof a === 'string' && typeof b === 'string') {
        x = a; y = b;
        if (a.length > 256 && b.length > 256) this.b.work(Math.min(a.length, b.length));
      } else {
        x = this.num(a); y = this.num(b);
        if (x === null || y === null) { if (a === NULLV || b === NULLV) return null; x = this.str(a); y = this.str(b); }
      }
      switch (op) {
        case '=': return x === y;
        case '<>': return x !== y;
        case '<': return x < y;
        case '>': return x > y;
        case '<=': return x <= y;
        case '>=': return x >= y;
        default: return null;
      }
    }

    // A call's arguments, evaluated; the long ones are counted while the
    // call holds them (`args.held`, given back by `evCall`).
    evArgs(node, scope) {
      const out = [];
      let held = 0;
      try {
        for (const a of node.args) {
          const v = a.k === 'missing' ? MISSING : this.ev(a, scope);
          out.push(v);
          held += this.tmp(v);
        }
      } catch (e) {
        this.b.release(held);
        throw e;
      }
      // Rare: only a call holding something long carries the count.
      if (held) out.held = held;
      return out;
    }

    // A call nests more of the evaluator's own frames than other
    // expressions: it counts twice towards MAX_NEST.
    evCall(node, scope) {
      if (this.depth >= MAX_NEST) fail();
      this.depth++;
      const held = [];
      try { return this.evCall0(node, scope, held); } finally { this.depth--; for (const a of held) if (a.held) this.b.release(a.held); }
    }

    // A built-in on its arguments. One that met a long string may have
    // taken a while (the engine flattens a string built by `&` the first
    // time it is read): the clock is read after it. The host's stack
    // running out inside one makes its value unknown.
    builtin(b, args, node, scope) {
      let r;
      try { r = b.fn.call(this, args, node, scope); } catch (e) { if (isStackError(e)) return unk(node); throw e; }
      for (const x of args) if (typeof x === 'string' && x.length >= 4096) { this.b.check(); break; }
      return r;
    }

    evCall0(node, scope, held) {
      const callee = node.callee;
      const evArgs = () => { const a = this.evArgs(node, scope); held.push(a); return a; };
      if (callee.k === 'name') {
        const n = callee.lname;
        if (n === 'execute' || n === 'executeglobal') {
          const v = node.args.length ? this.ev(node.args[0], scope) : EMPTY;
          if (typeof v === 'string') this.runLayer(node, v, n === 'executeglobal' ? 'ExecuteGlobal' : 'Execute', n === 'executeglobal' ? this.globalScope() : scope, node.args[0].k !== 'lit');
          return EMPTY;
        }
        if (n === 'eval') {
          const v = node.args.length ? this.ev(node.args[0], scope) : EMPTY;
          if (typeof v !== 'string') return unk(node);
          const r = this.runLayer(node, v, 'Eval', scope, node.args[0].k !== 'lit');
          return r === undefined ? unk(node) : r;
        }
        const c = this.lookupCell(n, scope);
        if (c && !(scope.fn && scope.proc && n === scope.proc.lname)) {
          const args = evArgs();
          return this.index(c.v, args);
        }
        const p = this.procs.get(n);
        if (p) {
          const args = evArgs();
          return this.callProc(p, args, node.args, scope);
        }
        const b = BUILTINS[n];
        const args = evArgs();
        if (b) return this.builtin(b, args, node, scope);
        if (scope.fn && scope.proc && n === scope.proc.lname) return this.index(scope.fn.v, args);
        return unk(node);
      }
      if (callee.k === 'member') {
        const args = evArgs();
        return this.evMember(callee, scope, args, node);
      }
      // `x(1)(2)` and the like.
      const base = this.ev(callee, scope);
      const h = this.tmp(base);
      try {
        const args = evArgs();
        return this.index(base, args);
      } finally { this.untmp(h); }
    }

    index(base, args) {
      if (isObjOf(base, 'arr')) {
        if (args.length !== 1) fail();
        const i = this.num(args[0]);
        if (i === null) fail();
        const k = bankers(i);
        if (k < 0 || k >= base.a.length) fail();
        return base.a[k];
      }
      if (isObjOf(base, 'obj') && args.length === 1) return this.callMethod(base, 'item', args);
      fail();
      return null;
    }

    // ── A few COM objects, as far as converting strings goes ──

    newObj(prog) {
      return { t: 'obj', prog: String(prog || '').toLowerCase(), props: new Map(), id: ++this.objSeq };
    }

    // A property written (up to 256 an object); what it holds is counted
    // by its growth.
    setProp(o, name, v) {
      const has = o.props.has(name);
      if (has || o.props.size < 256) {
        if (!has) this.slots(4);
        this.grow(o.props.get(name), v);
        o.props.set(name, v);
      }
      if (o.prog === 'dom-element' && (name === 'text' || name === 'datatype' || name === 'nodetypedvalue')) o.props.delete('_decoded');
      if (o.prog === 'adodb.stream' && name === 'position' && v === 0) o.props.set('_pos', 0);
    }

    evMember(node, scope, args, callNode) {
      const o = node.obj ? this.ev(node.obj, scope) : scope.withObj;
      const name = node.name.toLowerCase().replace(/\$$/, '');
      if (isObjOf(o, 'obj')) {
        if (args === null && o.props.has(name)) return o.props.get(name);
        return this.callMethod(o, name, args || [], callNode || node);
      }
      // `VBA.Chr(65)`, `Strings.StrReverse(…)`: the library's functions.
      if (node.obj && node.obj.k === 'name' && ['vba', 'strings', 'conversion', 'interaction'].includes(node.obj.lname)) {
        const b = BUILTINS[name];
        if (b) return this.builtin(b, args || [], callNode || node, scope);
      }
      return unk(callNode || node);
    }

    callMethod(o, name, args, node) {
      const p = o.prog;
      if (p === 'wscript' && name === 'createobject' && typeof args[0] === 'string') return this.newObj(args[0]);
      if ((p === 'vba' || p === 'strings' || p === 'conversion' || p === 'interaction') && BUILTINS[name]) return this.builtin(BUILTINS[name], args, node, null);
      if (/^(?:msxml2\.domdocument(?:\.\d\.0)?|microsoft\.xmldom|msxml\.domdocument)$/.test(p) && name === 'createelement') return this.newObj('dom-element');
      if (p === 'dom-element') {
        if (name === 'nodetypedvalue') return this.domValue(o);
        if (name === 'text') return o.props.has('text') ? o.props.get('text') : unk(node);
      }
      if (p === 'adodb.stream') return this.streamMethod(o, name, args, node);
      return unk(node);
    }

    // MSXML's typed text: `dataType = "bin.base64"` (or "bin.hex"), then
    // `nodeTypedValue` is the bytes.
    domValue(o) {
      const dt = String(o.props.get('datatype') || '').toLowerCase();
      const t = o.props.get('text');
      if (typeof t !== 'string') fail();
      this.b.work(t.length);
      if (dt === 'bin.base64') {
        const clean = t.replace(/[^A-Za-z0-9+/]/g, '');
        if (clean.length > this.b.maxString) fail();
        const out = new Uint8Array(Math.floor(clean.length * 3 / 4));
        let buf = 0, bits = 0, k = 0;
        const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
        for (let i = 0; i < clean.length; i++) {
          buf = (buf << 6) | A.indexOf(clean[i]);
          bits += 6;
          if (bits >= 8) { bits -= 8; out[k++] = (buf >> bits) & 255; }
        }
        return { t: 'bytes', b: out.subarray(0, k) };
      }
      if (dt === 'bin.hex') {
        const clean = t.replace(/[^0-9a-fA-F]/g, '');
        const b = new Uint8Array(clean.length >> 1);
        for (let i = 0; i < b.length; i++) b[i] = parseInt(clean.substr(i * 2, 2), 16);
        return { t: 'bytes', b };
      }
      fail();
      return null;
    }

    // ADODB.Stream as droppers use it to turn bytes into text: Type = 1,
    // Open, Write bytes, Position = 0, Type = 2, Charset, ReadText.
    streamMethod(o, name, args, node) {
      let buf = o.props.get('_buf') || [];
      if (name === 'open' || name === 'close' || name === 'flush' || name === 'settextpos') return EMPTY;
      // Each write copies what the stream holds: work, and the stream's
      // buffer grows where it is kept.
      if (name === 'write') {
        const v = args[0];
        if (!isObjOf(v, 'bytes')) { this.setProp(o, '_buf', null); return EMPTY; }
        if (!o.props.get('_buf') && o.props.has('_buf')) return EMPTY;
        if (buf.length + v.b.length > this.b.maxString) fail();
        this.b.work(buf.length + v.b.length);
        const nb = new Uint8Array(buf.length + v.b.length);
        nb.set(buf, 0); nb.set(v.b, buf.length);
        this.setProp(o, '_buf', nb);
        return EMPTY;
      }
      if (name === 'writetext') {
        if (typeof args[0] !== 'string') { this.setProp(o, '_buf', null); return EMPTY; }
        if (buf.length + args[0].length * 3 > this.b.maxString) fail();
        this.b.work(buf.length + args[0].length * 3);
        const enc = new TextEncoder().encode(args[0]);
        const nb = new Uint8Array(buf.length + enc.length);
        nb.set(buf, 0); nb.set(enc, buf.length);
        this.setProp(o, '_buf', nb);
        return EMPTY;
      }
      if (name === 'readtext' || name === 'read') {
        if (!o.props.get('_buf')) return unk(node);
        const pos = Number(o.props.get('_pos') || 0);
        const bytes = buf.subarray ? buf.subarray(pos) : Uint8Array.from(buf).subarray(pos);
        this.b.work(bytes.length);
        if (name === 'read') return { t: 'bytes', b: bytes.slice() };
        const cs = String(o.props.get('charset') || 'unicode').toLowerCase();
        let s;
        if (/^(?:unicode|utf-16|utf-16le)$/.test(cs)) s = new TextDecoder('utf-16le').decode(bytes.length & 1 ? bytes.subarray(0, bytes.length - 1) : bytes);
        else if (cs === 'utf-8') s = new TextDecoder('utf-8').decode(bytes);
        else { let t = ''; for (let i = 0; i < bytes.length; i++) t += String.fromCharCode(bytes[i]); s = t; }
        if (s.charCodeAt(0) === 0xFEFF) s = s.slice(1);
        return s;
      }
      return unk(node);
    }
  }

  const MISSING = Object.freeze({ t: 'missing' });

  // ── Built-in functions ──────────────────────────────────────────────────
  // Each takes the evaluated arguments; an unknown argument makes the
  // result unknown, a VB runtime error (a bad argument) too.

  function argsKnown(args) {
    for (const a of args) if (isUnkish(a)) return false;
    return true;
  }
  const opt = (a, d) => (a === undefined || a === MISSING ? d : a);

  // A piece of `s` as a built-in returns it (see ScriptEval.own): work in
  // its length, a copy when it would keep much more of `s` alive.
  const cut = (vm, s, piece) => { vm.b.work(piece.length); return own(piece, s.length); };

  // `s` without its leading and / or trailing spaces (VBScript's Trim
  // removes spaces only).
  function spaces(s, lead, trail) {
    let i = 0, j = s.length;
    if (lead) while (i < j && s.charCodeAt(i) === 32) i++;
    if (trail) while (j > i && s.charCodeAt(j - 1) === 32) j--;
    return (i === 0 && j === s.length) ? s : s.slice(i, j);
  }

  function strFn(fn) {
    return {
      fn(args, node) {
        if (!argsKnown(args)) return unk(node);
        return fn.call(this, args, node);
      },
    };
  }

  const BUILTINS = {
    chr: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); const k = bankers(n); if (k < 0 || k > 255) fail(); return String.fromCharCode(k); }),
    chrb: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); const k = bankers(n); if (k < 0 || k > 255) fail(); return String.fromCharCode(k); }),
    chrw: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); let k = bankers(n); if (k < 0) k += 65536; if (k < 0 || k > 65535) fail(); return String.fromCharCode(k); }),
    asc: strFn(function (a) { const s = this.str(a[0]); if (!s.length) fail(); return s.charCodeAt(0); }),
    ascb: strFn(function (a) { const s = this.str(a[0]); if (!s.length) fail(); return s.charCodeAt(0) & 255; }),
    ascw: strFn(function (a) { const s = this.str(a[0]); if (!s.length) fail(); return s.charCodeAt(0); }),
    len: strFn(function (a) { if (isObjOf(a[0], 'arr')) fail(); if (a[0] === NULLV) return NULLV; return this.str(a[0]).length; }),
    lenb: strFn(function (a) { if (isObjOf(a[0], 'bytes')) return a[0].b.length; return this.str(a[0]).length * 2; }),
    strreverse: strFn(function (a) { const s = this.str(a[0]); this.b.work(s.length); let r = ''; for (let i = s.length - 1; i >= 0; i--) r += s[i]; return r; }),
    lcase: strFn(function (a) { const s = this.str(a[0]); this.b.work(s.length); return s.toLowerCase(); }),
    ucase: strFn(function (a) { const s = this.str(a[0]); this.b.work(s.length); return s.toUpperCase(); }),
    trim: strFn(function (a) { const s = this.str(a[0]); this.b.work(s.length); return cut(this, s, spaces(s, true, true)); }),
    ltrim: strFn(function (a) { const s = this.str(a[0]); this.b.work(s.length); return cut(this, s, spaces(s, true, false)); }),
    rtrim: strFn(function (a) { const s = this.str(a[0]); this.b.work(s.length); return cut(this, s, spaces(s, false, true)); }),
    mid: strFn(function (a) {
      const s = this.str(a[0]);
      const st = this.num(a[1]); if (st === null) fail();
      const k = bankers(st); if (k < 1) fail();
      const ln = a.length > 2 && a[2] !== MISSING ? this.num(a[2]) : s.length;
      if (ln === null || ln < 0) fail();
      return cut(this, s, s.substr(k - 1, bankers(ln)));
    }),
    left: strFn(function (a) { const s = this.str(a[0]); const n = this.num(a[1]); if (n === null || n < 0) fail(); return cut(this, s, s.slice(0, bankers(n))); }),
    right: strFn(function (a) { const s = this.str(a[0]); const n = this.num(a[1]); if (n === null || n < 0) fail(); const k = bankers(n); return k ? cut(this, s, s.slice(-k)) : ''; }),
    replace: strFn(function (a) {
      const s = this.str(a[0]), find = this.str(a[1]), rep = this.str(a[2]);
      const start = bankers(this.num(opt(a[3], 1)) || 1);
      let count = this.num(opt(a[4], -1)); if (count === null) fail();
      const textCmp = this.num(opt(a[5], 0)) === 1;
      if (start < 1) fail();
      const src = start > 1 ? own(s.slice(start - 1), s.length) : s;
      this.b.work(src.length * (textCmp ? 2 : 1));
      if (!find) return src;
      const hay = textCmp ? src.toLowerCase() : src;
      const needle = textCmp ? find.toLowerCase() : find;
      let out = '', cur = 0, n = 0;
      for (;;) {
        if (count >= 0 && n >= count) break;
        const at = hay.indexOf(needle, cur);
        if (at < 0) break;
        if (out.length + (at - cur) + rep.length > this.b.maxString) fail();
        out += src.slice(cur, at) + rep;
        cur = at + find.length;
        n++;
        if ((n & 255) === 0) this.b.work(256 + rep.length * 256);
      }
      if (!n) return src;
      return out + src.slice(cur);
    }),
    instr: strFn(function (a) {
      let start = 1, s1, s2, cmp = 0;
      if (a.length >= 3 && typeof a[0] === 'number') { start = bankers(a[0]); s1 = this.str(a[1]); s2 = this.str(a[2]); cmp = this.num(opt(a[3], 0)); }
      else { s1 = this.str(a[0]); s2 = this.str(a[1]); }
      if (start < 1) fail();
      if (cmp === 1) { this.b.work(s1.length + s2.length); s1 = s1.toLowerCase(); s2 = s2.toLowerCase(); }
      const from = Math.min(start - 1, s1.length);
      const at = s1.indexOf(s2, from);
      this.b.work((at < 0 ? s1.length : at) - from + s2.length);
      return at + 1;
    }),
    instrrev: strFn(function (a) {
      const s1 = this.str(a[0]), s2 = this.str(a[1]);
      const start = bankers(this.num(opt(a[2], -1)));
      const from = start === -1 ? s1.length : start - 1;
      this.b.work(s1.length + s2.length);
      return ScriptEval.lastIndex(s1, s2, from) + 1;
    }),
    space: strFn(function (a) { const n = this.num(a[0]); if (n === null || n < 0 || n > this.b.maxString) fail(); this.b.work(n); return ' '.repeat(bankers(n)); }),
    string: strFn(function (a) {
      const n = this.num(a[0]); if (n === null || n < 0 || n > this.b.maxString) fail();
      let ch = a[1];
      if (typeof ch === 'number') ch = String.fromCharCode(bankers(ch) & 0xFFFF); else ch = this.str(ch).charAt(0);
      if (!ch) fail();
      this.b.work(n);
      return ch.repeat(bankers(n));
    }),
    split: strFn(function (a) {
      const s = this.str(a[0]);
      const d = a.length > 1 && a[1] !== MISSING ? this.str(a[1]) : ' ';
      const limit = bankers(this.num(opt(a[2], -1)));
      this.b.work(s.length);
      if (s === '') return this.newArr([]);
      let parts = d === '' ? [s] : s.split(d);
      if (parts.length > 1e6) fail();
      if (limit > 0 && parts.length > limit) parts = parts.slice(0, limit - 1).concat([parts.slice(limit - 1).join(d)]);
      return this.newArr(s.length > 1024 ? parts.map(x => own(x, s.length)) : parts);
    }),
    join: strFn(function (a) {
      if (!isObjOf(a[0], 'arr')) fail();
      const d = a.length > 1 && a[1] !== MISSING ? this.str(a[1]) : ' ';
      let len = 0;
      const parts = [];
      for (const x of a[0].a) {
        const s = this.str(x);
        len += s.length + d.length;
        if (len > this.b.maxString + d.length) fail();
        parts.push(s);
      }
      this.b.work(len + parts.length);
      return parts.join(d);
    }),
    filter: strFn(function (a) {
      if (!isObjOf(a[0], 'arr')) fail();
      const m = this.str(a[1]);
      const inc = opt(a[2], true);
      let w = a[0].a.length;
      for (const x of a[0].a) if (typeof x === 'string') w += x.length;
      this.b.work(w);
      return this.newArr(a[0].a.filter(x => (this.str(x).includes(m)) === !!this.truth(inc)));
    }),
    array: { fn(args) { if (args.length > 1e6) fail(); return this.newArr(args.map(x => (x === MISSING ? EMPTY : x))); } },
    ubound: { fn(args, node) { const v = args[0]; if (isObjOf(v, 'arr')) return v.a.length - 1; if (isObjOf(v, 'bytes')) return v.b.length - 1; return unk(node); } },
    lbound: { fn(args, node) { const v = args[0]; if (isObjOf(v, 'arr') || isObjOf(v, 'bytes')) return 0; return unk(node); } },
    isarray: { fn(args, node) { return isUnkish(args[0]) ? unk(node) : isObjOf(args[0], 'arr'); } },
    isempty: { fn(args, node) { return isUnkish(args[0]) ? unk(node) : args[0] === EMPTY; } },
    isnull: { fn(args, node) { return isUnkish(args[0]) ? unk(node) : args[0] === NULLV; } },
    isnumeric: strFn(function (a) { return typeof a[0] === 'number' || (typeof a[0] === 'string' && parseVbNumber(a[0]) !== null); }),
    cstr: strFn(function (a) { return this.str(a[0]); }),
    cint: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); const k = bankers(n); if (k < -32768 || k > 32767) fail(); return k; }),
    clng: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); const k = bankers(n); if (k < -2147483648 || k > 2147483647) fail(); return k; }),
    clnglng: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); return bankers(n); }),
    cbyte: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); const k = bankers(n); if (k < 0 || k > 255) fail(); return k; }),
    cdbl: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); return n; }),
    csng: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); return n; }),
    ccur: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); return Math.round(n * 10000) / 10000; }),
    cbool: strFn(function (a) { const t = this.truth(a[0]); if (t === null) fail(); return t; }),
    int: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); return Math.floor(n); }),
    fix: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); return Math.trunc(n); }),
    abs: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); return Math.abs(n); }),
    sgn: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); return Math.sign(n); }),
    sqr: strFn(function (a) { const n = this.num(a[0]); if (n === null || n < 0) fail(); return Math.sqrt(n); }),
    round: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); const d = bankers(this.num(opt(a[1], 0)) || 0); const f = Math.pow(10, d); return bankers(n * f) / f; }),
    hex: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); let k = bankers(n); if (k < 0) k = k >>> 0; return k.toString(16).toUpperCase(); }),
    oct: strFn(function (a) { const n = this.num(a[0]); if (n === null) fail(); let k = bankers(n); if (k < 0) k = k >>> 0; return k.toString(8); }),
    val: strFn(function (a) {
      const s = this.str(a[0]).replace(/[ \t\r\n]/g, '');
      let m = /^&h([0-9a-f]+)/i.exec(s);
      if (m) { let v = parseInt(m[1].slice(0, 8), 16); if (m[1].length <= 4 && v > 0x7FFF) v -= 0x10000; return v; }
      m = /^&o([0-7]+)/i.exec(s);
      if (m) return parseInt(m[1], 8);
      m = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?/i.exec(s);
      return m ? parseFloat(m[0]) : 0;
    }),
    strcomp: strFn(function (a) {
      let x = this.str(a[0]), y = this.str(a[1]);
      this.b.work(Math.min(x.length, y.length));
      if (this.num(opt(a[2], 0)) === 1) { this.b.work(x.length + y.length); x = x.toLowerCase(); y = y.toLowerCase(); }
      return x < y ? -1 : x > y ? 1 : 0;
    }),
    escape: strFn(function (a) {
      const s = this.str(a[0]); this.b.work(s.length * 4);
      if (s.length * 6 > this.b.maxString) fail();
      let out = '';
      for (const ch of s) {
        const c = ch.charCodeAt(0);
        if (/[A-Za-z0-9@*_+\-./]/.test(ch)) out += ch;
        else if (c < 256) out += '%' + c.toString(16).toUpperCase().padStart(2, '0');
        else out += '%u' + c.toString(16).toUpperCase().padStart(4, '0');
      }
      return out;
    }),
    unescape: strFn(function (a) {
      const s = this.str(a[0]); this.b.work(s.length);
      return s.replace(/%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})/g, (m, u, h) => String.fromCharCode(parseInt(u || h, 16)));
    }),
    strconv: strFn(function (a) {
      const mode = this.num(a[1]);
      if (mode === 64) { // vbUnicode: ANSI bytes to a string
        if (isObjOf(a[0], 'bytes')) { const b = a[0].b; this.b.work(b.length); let t = ''; for (let i = 0; i < b.length; i++) t += String.fromCharCode(b[i]); return t; }
        const s = this.str(a[0]);
        if (s.length * 2 > this.b.maxString) fail();
        this.b.work(s.length * 2);
        let t = ''; for (let i = 0; i < s.length; i++) t += String.fromCharCode(s.charCodeAt(i) & 255, s.charCodeAt(i) >> 8); return t;
      }
      if (mode === 128) { const s = this.str(a[0]); this.b.work(s.length); const b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 255; return { t: 'bytes', b }; }
      if (mode === 1) { const s = this.str(a[0]); this.b.work(s.length); return s.toUpperCase(); }
      if (mode === 2) { const s = this.str(a[0]); this.b.work(s.length); return s.toLowerCase(); }
      fail();
      return null;
    }),
    typename: strFn(function (a) { const v = a[0]; if (typeof v === 'string') return 'String'; if (typeof v === 'number') return Number.isInteger(v) ? 'Long' : 'Double'; if (typeof v === 'boolean') return 'Boolean'; if (v === EMPTY) return 'Empty'; if (v === NULLV) return 'Null'; if (isObjOf(v, 'arr')) return 'Variant()'; fail(); return null; }),
    createobject: { fn(args, node) { return typeof args[0] === 'string' ? this.newObj(args[0]) : unk(node); } },
    getobject: { fn(args, node) { return typeof args[0] === 'string' || typeof args[1] === 'string' ? this.newObj('getobject:' + (typeof args[0] === 'string' ? args[0] : args[1])) : unk(node); } },
    callbyname: { fn(args, node) { return isObjOf(args[0], 'obj') && typeof args[1] === 'string' ? this.callMethod(args[0], args[1].toLowerCase(), args.slice(3), node) : unk(node); } },
  };
  // VBA's typed variants: `Chr$`, `Mid$`, … and the B / W forms read as the same.
  for (const k of ['chr', 'chrw', 'chrb', 'mid', 'left', 'right', 'lcase', 'ucase', 'trim', 'ltrim', 'rtrim', 'space', 'string', 'hex', 'oct', 'cstr', 'strconv']) {
    BUILTINS[k + '$'] = BUILTINS[k];
  }
  BUILTINS.midb = BUILTINS.mid; BUILTINS.leftb = BUILTINS.left; BUILTINS.rightb = BUILTINS.right; BUILTINS.instrb = BUILTINS.instr;

  // ── The rewrite ─────────────────────────────────────────────────────────
  // The script's text with each resolved expression written as a literal
  // and each Execute replaced by the code it runs. An expression is
  // rewritten when it was evaluated, always to the same value, and is not
  // already a literal or a bare variable.

  function vbLiteral(s) {
    const parts = [];
    let run = '';
    const flush = () => { if (run) { parts.push('"' + run.replace(/"/g, '""') + '"'); run = ''; } };
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 13 && s.charCodeAt(i + 1) === 10) { flush(); parts.push('vbCrLf'); i++; continue; }
      if (c === 10) { flush(); parts.push('vbLf'); continue; }
      if (c === 13) { flush(); parts.push('vbCr'); continue; }
      if (c === 9) { flush(); parts.push('vbTab'); continue; }
      if (c < 32 || c === 127 || (c >= 0x2028 && c <= 0x2029)) { flush(); parts.push('Chr' + (c > 255 ? 'W' : '') + '(' + c + ')'); continue; }
      run += s[i];
    }
    flush();
    return parts.length ? parts.join(' & ') : '""';
  }

  function childrenOf(n) {
    switch (n.k) {
      case 'paren': case 'named': case 'un': return [n.x];
      case 'nary': return n.items;
      case 'call': return (n.callee.k === 'name' ? [] : [n.callee]).concat(n.args.filter(a => a.k !== 'missing'));
      case 'member': return n.obj ? [n.obj] : [];
      case 'assign': {
        const t = n.target;
        const kids = [];
        if (t.k === 'call') for (const a of t.args) if (a.k !== 'missing') kids.push(a);
        if (t.k === 'member' && t.obj) kids.push(t.obj);
        kids.push(n.x);
        return kids;
      }
      case 'cstmt': return (n.x.k === 'name' ? [] : [n.x]).concat(n.args ? n.args.filter(a => a.k !== 'missing') : []);
      case 'exec': return [n.x];
      case 'const': return n.items.map(i => i.x);
      case 'if': {
        const out = [];
        for (const a of n.arms) { out.push(a.cond); for (const st of a.body) out.push(st); }
        if (n.elseBody) for (const st of n.elseBody) out.push(st);
        return out;
      }
      case 'for': return n.body.slice();
      case 'foreach': return [n.x].concat(n.body);
      case 'do': return (n.pre ? [n.pre.x] : []).concat(n.body, n.post ? [n.post.x] : []);
      case 'select': {
        const out = [n.x];
        for (const c of n.cases) { for (const t of c.tests) { if (t.x) out.push(t.x); if (t.from) out.push(t.from, t.to); } for (const st of c.body) out.push(st); }
        if (n.elseBody) for (const st of n.elseBody) out.push(st);
        return out;
      }
      case 'with': return [n.x].concat(n.body);
      case 'proc': return n.body;
      case 'prog': return n.body;
      default: return [];
    }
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
  // Layers a run reports, at most (depth first; the rest are left out).
  const MAX_LAYER_RECORDS = 64;

  class Rewriter {
    constructor(vm, budget, room) { this.vm = vm; this.b = budget; this.room = room; this.resolved = []; this.depth = 0; this.prog = null; this.layer = null; }

    // A literal for `v`, while the rewrite has room for it.
    lit(v) {
      if (this.room.out + v.length > REWRITE_OUT) return null;
      this.b.work(v.length * 2);
      const t = vbLiteral(v);
      if (this.room.out + t.length > REWRITE_OUT) return null;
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
      if (n.vn === undefined || n.variant) return null;
      if (n.k === 'lit' || n.k === 'name' || n.k === 'missing' || n.k === 'unklit' || n.k === 'new') return null;
      if (n.k === 'paren' && n.x.k === 'lit') return null;
      const v = n.val;
      if (typeof v === 'string') {
        if (v.length > MAX_LITERAL) return null;
        const t = this.lit(v);
        if (t !== null) this.note(v, n);
        return t;
      }
      if (isObjOf(v, 'part')) {
        const parts = [];
        for (const x of v.p) {
          // A piece not known is written as the code it came from; one that
          // came from nowhere in the text (a procedure's argument when it
          // was visited, arms that disagree), or from another program's
          // text (code `Execute` ran), leaves the expression as it was
          // written.
          // What is known of it is still noted.
          if (typeof x !== 'string' && (!x.node || typeof x.node.s !== 'number' || x.node.e <= x.node.s || !this.owns(x.node))) { this.notePieces(v, n, src); return null; }
          const t = typeof x === 'string' ? this.lit(x) : this.text(x.node, src);
          if (t === null) { this.notePieces(v, n, src); return null; }
          parts.push(t);
        }
        const text = parts.join(' & ');
        const orig = src.slice(n.s, n.e);
        this.b.work(text.length + orig.length);
        if (text.replace(/\s+/g, '') === orig.replace(/\s+/g, '')) return null;
        this.notePieces(v, n, src);
        return text;
      }
      return null;
    }

    // A resolved string, and what it is new against: an expression made of
    // literals and functions only (no variables) is new against its own
    // literals (`"pow" & "ershell"`, `StrReverse("llehs…")`); one that
    // reads variables, against the whole source (a URL glued from a
    // constant host is not news).
    // (`piece`: a known piece of a string known in part, not a whole
    // string; the string's command line when it starts it, else true.)
    note(v, n, piece) {
      if (this.resolved.length >= RESOLVED_MAX) return;
      const lits = [];
      let pure = true;
      let seen = 0;
      const walk = (x) => {
        if (!x || !pure || ++seen > 4096) { pure = false; return; }
        if (x.k === 'lit') { if (typeof x.v === 'string') lits.push(x.v); return; }
        if (x.k === 'name') { if (!Object.prototype.hasOwnProperty.call(CONSTS, x.lname)) pure = false; return; }
        if (x.k === 'member') { pure = false; return; }
        for (const c of childrenOf(x)) walk(c);
      };
      walk(n);
      this.b.work(seen * 8);
      this.remember(!piece ? (pure ? { v, lits } : v) : { v, lits: pure ? lits : null, piece: true, line: typeof piece === 'string' ? piece : null });
    }

    // The known pieces of a string known in part (`v`, the value of `n`),
    // each read for what it reveals; the one that starts the string is the
    // start of a command line, what is not known a placeholder where it
    // stands. As jscript-obfuscation.js `notePieces`.
    notePieces(v, n, src) {
      let line = null;
      if (typeof v.p[0] === 'string' && v.p[0].length >= 3) {
        line = '';
        for (const x of v.p) {
          line += typeof x === 'string' ? x : '\u27E8unresolved\u27E9';
          if (line.length > LINE_MAX) { line = null; break; }
        }
        if (line !== null) this.b.work(line.length);
      }
      for (let i = 0; i < v.p.length; i++) {
        const x = v.p[i];
        if (typeof x === 'string' && x.length >= 3) this.note(x, n, i === 0 && line !== null ? line : true);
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
        const stack = [p, p.exprRoot];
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

    // `n` (or `root`, an Eval's expression) of program `p`.
    progText(p, n) {
      const was = this.prog;
      this.prog = p;
      try { return this.text(n, p.src); } finally { this.prog = was; }
    }

    text(n, src) {
      if (!n || typeof n.s !== 'number') return '';
      if (++this.depth > 400) { this.depth--; return src.slice(n.s, n.e); }
      try {
        this.b.tick(1);
        const r = this.replacement(n, src);
        if (r !== null) return r;
        if (n.k === 'exec' && n.layers && n.layers.length === 1) {
          const inline = this.inlineLayer(n.layers[0]);
          if (inline !== null) return inline;
        }
        return this.splice(n, src, childrenOf(n));
      } finally { this.depth--; }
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

    inlineLayer(layer) {
      if (layer.kind === 'Eval' || !layer.prog) return null;
      const t = this.layerText(layer);
      if (this.room.out + t.length > REWRITE_OUT) return null;
      this.room.out += t.length;
      this.b.work(t.length);
      this.remember(layer.code);
      const kw = layer.kind;
      return "' " + kw + ' runs this code (decoded by Loupe):\n' + t.trimEnd() + "\n' end of " + kw;
    }

    // A layer's code, rewritten while the run's rewrites have room (else
    // as it was run).
    layerText(layer) {
      if (layer.text !== null) return layer.text;
      layer.text = layer.code; // while it is being written (a layer that runs itself)
      if (this.room.out + layer.code.length > REWRITE_OUT) return layer.text;
      const p = layer.prog;
      const was = this.layer;
      this.layer = layer;
      let t;
      try { t = this.progText(p, p.exprRoot || p); } finally { this.layer = was; }
      this.room.out += t.length;
      layer.text = t;
      return t;
    }
  }

  // ── Running a script ────────────────────────────────────────────────────

  // Evaluate `sources` (one or more script texts sharing one global scope,
  // as the script blocks of a page do) and return, for each, its rewritten
  // text, its layers and the strings resolved.
  function run(sources, budget) {
    const vm = new Vm(budget);
    const progs = [];
    let stopped = null;
    try {
      for (const src of sources) {
        const prog = parseProgram(src, budget);
        prog.src = src;
        progs.push(prog);
        vm.load(prog);
      }
      for (const prog of progs) { vm.currentProg = prog; vm.runProgram(prog, vm.globalScope()); }
      budget.capped(ScriptEval.VISIT_STEPS, () => {
        for (const prog of progs) { vm.currentProg = prog; vm.visitProcs(prog); }
      });
    } catch (e) {
      if (e instanceof BudgetError) stopped = e.reason;
      else if (e === FAIL) stopped = null;
      else if (isStackError(e)) stopped = 'the script nests too deep';
      else throw e;
    }
    stopped = stopped || vm.stopped;
    // The rewrite reads what was resolved; it has a budget of its own (per
    // file) so a script that spent the evaluation budget still comes out.
    const rb = budget.startRewrite();
    // What the rewrites of this run write and remember, together.
    const room = { out: 0, noted: 0 };
    const out = [];
    const fallback = (e, text) => { if (e instanceof BudgetError || isStackError(e)) return text; throw e; };
    try {
      for (const prog of progs) {
        const rw = new Rewriter(vm, rb, room);
        let text;
        try { text = rw.progText(prog, prog); } catch (e) { text = fallback(e, prog.src); }
        const layers = [];
        let records = 0;
        const conv = (l) => {
          let t;
          try { t = l.text !== null ? l.text : rw.layerText(l); } catch (e) { t = fallback(e, l.code); }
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
        // A program's layers are the root layers its statements started.
        walk(vm.rootLayers.filter(l => l.prog0 === prog), layers, 0);
        out.push({ text, layers, resolved: rw.resolved.concat(collectCodes(layers)), stopped });
      }
    } finally { budget.endRewrite(rb); }
    return out;
  }

  function collectCodes(layers) {
    const out = [];
    const walk = (list) => { for (const l of list) { out.push(l.code); walk(l.layers); } };
    walk(layers);
    return out;
  }

  // ── Telling VBScript from other text ────────────────────────────────────

  // Signs of VBScript in untagged text (a decoded layer, a page without a
  // language): statement shapes, and the calls droppers are made of.
  const VBS_SIGNS = /^[ \t]*(?:(?:dim|sub|function|const|option\s+explicit|on\s+error|end\s+(?:sub|function|if)|private\s+(?:sub|function|const)|public\s+(?:sub|function|const)|attribute\s+vb_)\b|set\s+\w+\s*=)|\b(?:chrw?\$?\s*\(|createobject\s*\(|wscript\.|then\s*$)/gim; /* safeRegex: builtin */
  const VBS_STRONG = /^[ \t]*execute(?:global)?[ \t]+\S|\bstrreverse\s*\(|\bchrw?\$?\s*\(\s*(?:&h)?[0-9a-f]+\s*\)\s*&|"\s*&\s*(?:"|chrw?\$?\s*\(|vbcrlf\b)/gim; /* safeRegex: builtin */
  const JS_SIGNS = /\b(?:var|let|const)\s+[\w$]+\s*=|\((?<=\bfunction\b[\s\w$]*\()|[;{}]\s*$|===|!==|\bnew\s+ActiveXObject\b|String\.fromCharCode|\.split\(|=>/gm; /* safeRegex: builtin */

  function count(re, s, cap) {
    re.lastIndex = 0;
    let n = 0;
    while (re.exec(s) && ++n < cap);
    return n;
  }

  function looksVbs(text) {
    const head = text.length > 65536 ? text.slice(0, 65536) : text;
    const v = count(VBS_SIGNS, head, 50) + 2 * count(VBS_STRONG, head, 25);
    if (v < 2) return false;
    const j = count(JS_SIGNS, head, 50);
    return v > j;
  }

  return { run, lex, parseProgram, looksVbs, vbLiteral };
})();

Object.assign(EncodedContentDetector.prototype, {

  /**
   * VBScript / VBA deobfuscation. One candidate per script (the file, or
   * each VBScript block of an HTA / HTML / WSF page), resolved by
   * `VbsEval`; `_processScriptEvalCandidate` (script-eval.js) decides
   * whether it is worth a finding.
   */
  _findVbsObfuscationCandidates(text, context) {
    if (!text || text.length < 16) return [];
    if (this._scriptEvalNested) return [];
    const budget = this._scriptEvalBudget();
    if (text.length > budget.maxText) return [];
    const fmt = (context && context.formatTag) || '';
    // Something to resolve at all.
    if (!/\b(?:chrw?b?\$?\s*\(|strreverse|execute(?:global)?\b|eval\s*\(|replace\$?\s*\(|mid\$?\s*\(|split\s*\(|join\s*\(|array\s*\(|unescape|createobject|getobject|callbyname|nodetypedvalue|xor\b)|"\s*[&+]\s*"/i.test(text)) return [];
    let regions;
    if (/<script\b/i.test(text) && (fmt === 'hta' || fmt === 'html' || fmt === 'wsf' || fmt === 'svg' || fmt === 'xml' || fmt === 'plaintext' || fmt === 'au3' || !fmt || /^\s*</.test(text))) {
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
        if (!/\bvbs(?:cript)?\b/i.test(attrs) || /\.encode\b/i.test(attrs)) continue;
        let s = start, e = stop;
        const body = text.slice(s, e);
        // A CDATA wrapper or an HTML comment around the code.
        const lead = /^\s*(?:<!\[CDATA\[|<!-{2})/.exec(body);
        if (lead) s += lead[0].length;
        const tail = /(?:\]\]>|-{2}!?>)\s*$/.exec(text.slice(s, e));
        if (tail) e -= tail[0].length;
        if (e - s >= 8) regions.push({ s, e });
      }
      if (!regions.length) return [];
    } else {
      const tagged = fmt === 'vbs' || fmt === 'vba';
      if (!tagged && !VbsEval.looksVbs(text)) return [];
      regions = [{ s: 0, e: text.length }];
    }
    // Its size is its code (`ScriptEval.codeSize`): one with more than
    // SCRIPT_EVAL_MAX_SOURCE of it is skipped, and a large one (a game's
    // table script, an installer's library) gets a quarter of the budget.
    const size = ScriptEval.codeSize(text, 'vbs');
    const hides = ScriptEval.hides(text, 'vbs');
    if (size.code > budget.maxSource) {
      if (hides) this._scriptEvalNote('vbs', 'skipped this script', Math.round(size.code / 1024) + ' KiB of code, past the ' + Math.round(budget.maxSource / 1024) + ' KiB the evaluation reads');
      return [];
    }
    if (size.code > ScriptEval.LARGE) budget.shrink();
    let results;
    try {
      results = VbsEval.run(regions.map(r => text.slice(r.s, r.e)), budget);
    } catch (e) {
      this._scriptEvalFault('vbs', e, hides);
      return [];
    }
    const out = [];
    results.forEach((r, i) => {
      const reg = regions[i];
      const raw = text.slice(reg.s, reg.e);
      // (A text left as written may still have known pieces of strings
      // known in part to read: `notePieces`.)
      if (r.text === raw && !r.layers.length && !r.stopped && !r.resolved.some(x => x && x.piece)) return;
      out.push({
        type: 'script-eval', lang: 'vbs', technique: 'VBScript deobfuscation',
        raw, offset: reg.s, length: reg.e - reg.s,
        deobfuscated: r.text, layers: r.layers, resolved: r.resolved, stopped: r.stopped, hides, sinks: hides,
      });
    });
    return out;
  },
});
