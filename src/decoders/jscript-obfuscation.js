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
// A regular expression the script builds goes through `safeRegex`, its
// subject capped.
// ════════════════════════════════════════════════════════════════════════════

const JsEval = (() => {
  const BudgetError = ScriptEval.BudgetError;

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
  const isT = (v, t) => !!v && typeof v === 'object' && v.t === t;
  const isUnk = (v) => isT(v, 'unk');

  // Control flow, not errors: these are thrown often (every value that
  // cannot be known), so they carry no stack trace.
  const FAIL = Object.freeze({ jsFail: true });     // a runtime error: the value is unknown
  class ParseError { constructor(why) { this.why = why; } }
  class Thrown { constructor(v) { this.value = v; } }   // the script's own `throw`
  const fail = () => { throw FAIL; };

  const MAX_DEPTH = 200;
  const MAX_CALL_DEPTH = 64;
  const MAX_LITERAL = 64 * 1024;
  const MAX_ARRAY = 1 << 20;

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

  function lex(src, budget) {
    const toks = [];
    const n = src.length;
    let i = 0;
    let nl = false;
    const push = (k, v, s, e, extra) => { const t = { k, v, s, e, nl }; if (extra) Object.assign(t, extra); toks.push(t); nl = false; };
    const regexAllowed = () => {
      const t = toks[toks.length - 1];
      if (!t) return true;
      if (t.k === 'num' || t.k === 'str' || t.k === 'tpl' || t.k === 're') return false;
      if (t.k === 'id') return /^(?:return|typeof|instanceof|in|of|new|delete|void|throw|case|do|else|yield|await)$/.test(t.v);
      if (t.k === 'p') return !(t.v === ')' || t.v === ']' || t.v === '}' || t.v === '++' || t.v === '--');
      return true;
    };
    while (i < n) {
      if ((toks.length & 511) === 0) budget.tick(1);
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
            exprs.push({ s: j + 2, e: k - 1 });
            j = k; seg = j;
            continue;
          }
          j++;
        }
        if (!ok) cur += src.slice(seg, j);
        parts.push(cur);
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

  // ── Parser ──────────────────────────────────────────────────────────────

  const BINARY = {
    '??': 1, '||': 2, '&&': 3, '|': 4, '^': 5, '&': 6,
    '==': 7, '!=': 7, '===': 7, '!==': 7,
    '<': 8, '>': 8, '<=': 8, '>=': 8, 'instanceof': 8, 'in': 8,
    '<<': 9, '>>': 9, '>>>': 9, '+': 10, '-': 10, '*': 11, '/': 11, '%': 11, '**': 12,
  };
  const ASSIGN = new Set(['=', '+=', '-=', '*=', '/=', '%=', '**=', '<<=', '>>=', '>>>=', '&=', '|=', '^=', '&&=', '||=', '??=']);

  class Parser {
    constructor(src, toks, budget) { this.src = src; this.t = toks; this.p = 0; this.b = budget; this.depth = 0; this.noIn = false; }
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
      while (this.p < this.t.length && !stop()) {
        const before = this.p;
        try {
          const st = this.statement();
          if (st) out.push(st);
        } catch (e) {
          if (!(e instanceof ParseError)) throw e;
          // Recover: skip to the end of the statement.
          this.p = before;
          this.recover();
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
            if (this.peek() && this.peek().k === 'id' && !this.peek().nl) this.p++;
            this.semi();
            return { k: x.v, s, e: this.lastEnd() };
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
          case 'class': case 'import': case 'export': case 'with': case 'debugger':
            throw new ParseError('unsupported');
          default:
            if (this.isP(':', 1) && x.k === 'id') { this.p += 2; return this.statementOrEmpty(); } // label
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
      for (let i = at; i < this.t.length && i < at + 4096; i++) {
        const t = this.t[i];
        if (t.k !== 'p') continue;
        if (t.v === '(' || t.v === '[' || t.v === '{') depth++;
        else if (t.v === ')' || t.v === ']' || t.v === '}') { depth--; if (depth === 0) return i; }
      }
      return -1;
    }

    arrow(params, s, skip) {
      this.p += skip;
      this.expect('=>');
      if (this.isP('{')) {
        const body = this.block();
        return { k: 'fn', params, body, name: null, arrow: true, s, e: body.e };
      }
      const ex = this.assign();
      return { k: 'fn', params, body: { k: 'block', body: [{ k: 'return', x: ex, s: ex.s, e: ex.e }], s: ex.s, e: ex.e }, name: null, arrow: true, s, e: ex.e };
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
            x = { k: 'call', callee: x, args: [this.template(t)], s: x.s, e: t.e, tagged: true };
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
        const sub = this.src.slice(r.s, r.e);
        const toks = lex(sub, this.b).map(x => Object.assign({}, x, { s: x.s + r.s, e: x.e + r.s }));
        const p = new Parser(this.src, toks, this.b);
        p.depth = this.depth;
        exprs.push(p.expression());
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
        if (this.isP('...')) this.p++;
        const id = this.eat();
        if (!id || id.k !== 'id') throw new ParseError('params');
        let def = null;
        if (this.isP('=')) { this.p++; def = this.assign(); }
        params.push(id.v);
        if (def) (params.defaults || (params.defaults = {}))[id.v] = def;
        if (this.isP(',')) { this.p++; continue; }
        break;
      }
      this.expect(')');
      const body = this.block();
      return { k: 'fn', params, body, name, arrow: false, s: kw.s, e: body.e };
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
      return { k: 'fn', params, body, name: nameTok.v, arrow: false, s: nameTok.s, e: body.e };
    }
  }

  function parseProgram(src, budget) {
    const p = new Parser(src, lex(src, budget), budget);
    return p.program();
  }

  // ── Conversions ─────────────────────────────────────────────────────────

  function toStr(v) {
    if (typeof v === 'string') return v;
    if (typeof v === 'number') return String(v);
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (v === undefined) return 'undefined';
    if (v === null) return 'null';
    if (isT(v, 'arr')) return v.a.map(x => (x === undefined || x === null ? '' : toStr(x))).join(',');
    if (isT(v, 'obj')) return '[object Object]';
    if (isT(v, 're')) return '/' + v.src + '/' + v.flags;
    fail();
    return '';
  }

  function toNum(v) {
    if (typeof v === 'number') return v;
    if (typeof v === 'boolean') return v ? 1 : 0;
    if (typeof v === 'string') return Number(v);
    if (v === null) return 0;
    if (v === undefined) return NaN;
    if (isT(v, 'arr')) return Number(toStr(v));
    if (isT(v, 'obj')) return NaN;
    fail();
    return NaN;
  }

  function truthy(v) {
    if (isUnk(v)) return null;
    if (typeof v === 'object' && v !== null) return true;
    return !!v;
  }

  const isPrim = (v) => v === null || v === undefined || typeof v !== 'object';

  // ── The interpreter ─────────────────────────────────────────────────────

  // A copy-on-write view of a scope's variables for a branch that may not
  // run.
  class ValueOverlay {
    constructor(base) { this.base = base; this.own = new Map(); }
    get(k) { return this.own.has(k) ? this.own.get(k) : this.base.get(k); }
    has(k) { return this.own.has(k) || this.base.has(k); }
    set(k, v) { this.own.set(k, v); return this; }
    delete(k) { this.own.set(k, undefined); return true; }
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
      this.global = { vars: new Map(), parent: null, fnScope: true };
      this.installGlobals();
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
      (s || this.global).vars.set(name, v);
    }

    declare(name, v, scope) {
      let s = scope;
      while (!s.fnScope && s.parent) s = s.parent;
      if (!s.vars.has(name) || v !== undefined) s.vars.set(name, v);
    }

    hoist(stmts, scope) {
      for (const st of stmts) {
        if (!st) continue;
        if (st.k === 'fdecl') scope.vars.set(st.name, this.makeFn(st.fn, scope));
        else if (st.k === 'var' && st.kind === 'var') for (const d of st.decls) if (!this.lookupFn(scope).vars.has(d.name)) this.lookupFn(scope).vars.set(d.name, undefined);
      }
    }

    lookupFn(scope) { let s = scope; while (!s.fnScope && s.parent) s = s.parent; return s; }

    makeFn(node, scope) {
      const f = { t: 'fn', params: node.params, body: node.body, scope, name: node.name, p: new Map(), node, arrow: node.arrow, calls: 0 };
      if (this.made.length < 512 && !node.madeOnce) { node.madeOnce = true; this.made.push(f); }
      return f;
    }

    // ── Statements ──

    runProgram(prog, scope) {
      this.hoist(prog.body, scope);
      this.execList(prog.body, scope);
    }

    execList(list, scope) {
      for (const st of list) {
        const r = this.exec(st, scope);
        if (r) return r;
      }
      return null;
    }

    exec(st, scope) {
      this.b.tick(1);
      switch (st.k) {
        case 'expr': this.ev(st.x, scope); return null;
        case 'var':
          for (const d of st.decls) {
            const v = d.init ? this.ev(d.init, scope) : undefined;
            if (st.kind === 'var') { if (d.init) this.setVarDecl(d.name, v, scope); else this.declare(d.name, undefined, scope); }
            else scope.vars.set(d.name, v);
          }
          return null;
        case 'fdecl': return null;
        case 'return': return { ret: st.x ? this.ev(st.x, scope) : undefined };
        case 'block': {
          const inner = { vars: new Map(), parent: scope, fnScope: false };
          this.hoistBlock(st.body, inner);
          return this.execList(st.body, inner);
        }
        case 'if': {
          const c = truthy(this.ev(st.cond, scope));
          if (c === true) return this.exec(st.then, scope);
          if (c === false) return st.alt ? this.exec(st.alt, scope) : null;
          return this.branchUnknown([st.then].concat(st.alt ? [st.alt] : []), !st.alt, scope);
        }
        case 'for': return this.execFor(st, scope);
        case 'while': return this.execWhile(st, scope, false);
        case 'dowhile': return this.execWhile(st, scope, true);
        case 'forin': case 'forof': return this.execForIn(st, scope);
        case 'break': return { brk: true };
        case 'continue': return { cont: true };
        case 'throw': throw new Thrown(this.ev(st.x, scope));
        case 'try': return this.execTry(st, scope);
        case 'switch': return this.execSwitch(st, scope);
        default: return null;
      }
    }

    setVarDecl(name, v, scope) {
      const s = this.lookup(name, scope);
      if (s) s.vars.set(name, v); else this.lookupFn(scope).vars.set(name, v);
    }

    hoistBlock(stmts, scope) {
      for (const st of stmts) if (st && st.k === 'fdecl') scope.vars.set(st.name, this.makeFn(st.fn, scope));
    }

    loopBody(st, scope) {
      this.loopDepth++;
      let r;
      try { r = this.exec(st.body, scope); } finally { this.loopDepth--; }
      if (!r) return null;
      if (r.unknown) { this.loopUnknown(st, scope); return 'break'; }
      if (r.brk) return 'break';
      if (r.cont) return null;
      return r;
    }

    execFor(st, scope) {
      const inner = { vars: new Map(), parent: scope, fnScope: false };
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
      if (st.k === 'forof') {
        if (isT(o, 'arr')) keys = o.a.slice();
        else if (typeof o === 'string') keys = Array.from(o);
      } else if (isT(o, 'arr')) keys = o.a.map((_, i) => String(i));
      else if (isT(o, 'obj')) keys = Array.from(o.p.keys());
      else if (typeof o === 'string') keys = Array.from(o).map((_, i) => String(i));
      if (!keys) return this.loopUnknown(st, scope);
      const inner = { vars: new Map(), parent: scope, fnScope: false };
      for (const k of keys) {
        this.b.tick(1);
        if (st.decl === 'var' || !st.decl) this.setVarDecl(st.name, k, scope); else inner.vars.set(st.name, k);
        const r = this.loopBody(st, inner);
        if (r === 'break') break;
        if (r) return r;
      }
      return null;
    }

    execTry(st, scope) {
      let r = null;
      try {
        r = this.exec(st.block, scope);
      } catch (e) {
        if (e instanceof BudgetError || e instanceof RangeError) throw e;
        if (!(e instanceof Thrown || e === FAIL)) throw e;
        if (st.handler) {
          const inner = { vars: new Map(), parent: scope, fnScope: false };
          if (st.param) inner.vars.set(st.param, e instanceof Thrown ? e.value : { t: 'obj', p: new Map([['message', 'error']]) });
          r = this.exec(st.handler, inner);
        }
      }
      if (st.fin) { const f = this.exec(st.fin, scope); if (f) return f; }
      return r;
    }

    execSwitch(st, scope) {
      const d = this.ev(st.disc, scope);
      if (isUnk(d)) return this.branchUnknown(st.cases.map(c => ({ k: 'block', body: c.body })), true, scope);
      let hit = -1;
      for (let i = 0; i < st.cases.length; i++) {
        const c = st.cases[i];
        if (!c.test) continue;
        const v = this.ev(c.test, scope);
        if (isUnk(v)) return this.branchUnknown(st.cases.map(x => ({ k: 'block', body: x.body })), true, scope);
        if (v === d) { hit = i; break; }
      }
      if (hit < 0) hit = st.cases.findIndex(c => !c.test);
      if (hit < 0) return null;
      const inner = { vars: new Map(), parent: scope, fnScope: false };
      for (let i = hit; i < st.cases.length; i++) {
        const r = this.execList(st.cases[i].body, inner);
        if (r) { if (r.brk) return null; return r; }
      }
      return null;
    }

    // A branch whose condition is not known: each arm runs on copy-on-write
    // views of the scopes it can see; a variable the arms leave different
    // becomes unknown. An arm that breaks, continues, returns or throws
    // makes what follows unknown: the caller gets `{ unknown: true }`.
    branchUnknown(arms, fallThrough, scope) {
      // Branches inside branches past a few levels are not followed: what
      // they assign is forgotten.
      if (this.specDepth >= 4) {
        for (const arm of arms) this.forget(arm, scope);
        return { unknown: true };
      }
      const chain = [];
      for (let s = scope; s; s = s.parent) chain.push(s);
      let exits = false;
      const views = arms.map(arm => {
        const ov = chain.map(s => new ValueOverlay(s.vars));
        this.b.tick(1);
        const saved = chain.map(s => s.vars);
        chain.forEach((s, i) => { s.vars = ov[i]; });
        this.specDepth++;
        try {
          const r = this.exec(arm, scope);
          // A `return` in an arm: the function may have returned here; the
          // rest still runs (its result is unknown). A `break` / `continue`:
          // the loop's course is unknown.
          if (r && ('ret' in r || r.maybeRet)) this.frame.maybeRet = true;
          else if (r) exits = true;
        } catch (e) {
          if (e instanceof BudgetError || e instanceof RangeError) throw e;
          this.frame.maybeRet = true;
        } finally {
          this.specDepth--;
          chain.forEach((s, i) => { s.vars = saved[i]; });
        }
        return ov;
      });
      chain.forEach((s, i) => {
        const keys = new Set();
        for (const v of views) for (const k of v[i].own.keys()) keys.add(k);
        this.b.tick(1 + keys.size);
        for (const k of keys) {
          const vals = views.map(v => v[i].get(k));
          if (fallThrough) vals.push(s.vars.get(k));
          const same = vals.every(v => v === vals[0]);
          s.vars.set(k, same ? vals[0] : unk({ k: 'id', name: k, s: 0, e: 0 }));
        }
      });
      return exits ? { unknown: true } : null;
    }

    // The names a statement assigns, made unknown where they live.
    forget(st, scope) {
      const names = new Set();
      let n = 0;
      const walk = (x) => {
        if (!x || typeof x !== 'object' || ++n > 20000) return;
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
      for (const name of names) {
        const s = this.lookup(name, scope);
        if (s) s.vars.set(name, unk({ k: 'id', name, s: 0, e: 0 }));
      }
    }

    loopUnknown(st, scope) {
      this.loopDepth++;
      try { this.branchUnknown([st.body], true, scope); } finally { this.loopDepth--; }
      return null;
    }

    // ── Layers ──

    runLayer(node, code, kind, scope, built) {
      const layer = { kind, code, built, prog: null, layers: [], text: null };
      const parent = this.layerStack.length ? this.layerStack[this.layerStack.length - 1].layers : this.rootLayers;
      if (!this.layerStack.length) layer.prog0 = this.currentProg;
      if (!node.layers) node.layers = [];
      const seen = node.layers.find(l => l.code === code);
      if (this.layerDepth >= this.b.maxLayers) { if (!this.stopped) this.stopped = 'eval nesting deeper than ' + this.b.maxLayers; return undefined; }
      let prog = this.codeCache.get(code);
      if (!prog) {
        prog = parseProgram(code, this.b);
        prog.src = code;
        if (this.codeCache.size < 64) this.codeCache.set(code, prog);
      }
      layer.prog = prog;
      if (!seen && node.layers.length < 8) { node.layers.push(layer); parent.push(layer); }
      if (kind === 'document.write') return undefined;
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

    call(fn, thisV, args, node) {
      if (isT(fn, 'native')) return fn.fn.call(this, thisV, args, node);
      if (!isT(fn, 'fn')) return unk(node);
      if (this.callDepth >= MAX_CALL_DEPTH) fail();
      fn.calls++;
      const scope = { vars: new Map(), parent: fn.scope, fnScope: true };
      fn.params.forEach((p, i) => {
        let v = args[i];
        if (v === undefined && fn.params.defaults && fn.params.defaults[p]) v = this.ev(fn.params.defaults[p], scope);
        scope.vars.set(p, v);
      });
      if (!fn.arrow) {
        scope.vars.set('arguments', { t: 'arr', a: args.slice() });
        scope.thisV = thisV;
      }
      this.hoist(fn.body.body, scope);
      this.callDepth++;
      const savedFrame = this.frame;
      const frame = { maybeRet: false };
      this.frame = frame;
      try {
        const r = this.execList(fn.body.body, scope);
        if ((r && r.unknown) || frame.maybeRet) return unk(node);
        return r && 'ret' in r ? r.ret : undefined;
      } finally { this.callDepth--; this.frame = savedFrame; }
    }

    // ── Expressions ──

    ev(node, scope) {
      let v;
      try {
        v = this.ev0(node, scope);
      } catch (e) {
        if (!(e === FAIL)) throw e;
        v = unk(node);
      }
      if (node.vn === undefined) { node.vn = 1; node.val = v; }
      else if (!node.variant) {
        node.vn++;
        const a = node.val;
        if (!(a === v || (isUnk(a) && isUnk(v)))) node.variant = true;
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
          let s = node.parts[0];
          for (let i = 0; i < node.exprs.length; i++) {
            const v = this.ev(node.exprs[i], scope);
            if (isUnk(v) || !isPrim(v) && !isT(v, 'arr')) fail();
            s += toStr(v) + node.parts[i + 1];
            if (s.length > this.b.maxString) fail();
          }
          return s;
        }
        case 'relit': return this.makeRegex(node.body, node.flags);
        case 'id': return this.getVar(node.name, scope, node);
        case 'this': { for (let s = scope; s; s = s.parent) if (s.thisV !== undefined) return s.thisV; return this.globalObj; }
        case 'paren': return this.ev(node.x, scope);
        case 'seq': { let v; for (const x of node.items) v = this.ev(x, scope); return v; }
        case 'array': {
          const a = [];
          for (const it of node.items) {
            if (it === null) { a.push(undefined); continue; }
            if (it.k === 'spread') { const v = this.ev(it.x, scope); if (isT(v, 'arr')) a.push(...v.a); else if (typeof v === 'string') a.push(...Array.from(v)); else fail(); continue; }
            a.push(this.ev(it, scope));
          }
          return { t: 'arr', a };
        }
        case 'object': {
          const p = new Map();
          for (const pr of node.props) {
            const k = pr.key.k === 'lit' ? String(pr.key.v) : this.ev(pr.key, scope);
            if (isUnk(k)) continue;
            p.set(toStr(k), pr.value.k === 'fn' ? this.makeFn(pr.value, scope) : this.ev(pr.value, scope));
          }
          return { t: 'obj', p };
        }
        case 'fn': {
          const f = this.makeFn(node, scope);
          if (node.name && !node.arrow) {
            const s2 = { vars: new Map([[node.name, f]]), parent: scope, fnScope: false };
            f.scope = s2;
          }
          return f;
        }
        case 'un': return this.evUnary(node, scope);
        case 'update': return this.evUpdate(node, scope);
        case 'bin': {
          const a = this.ev(node.a, scope), b = this.ev(node.b, scope);
          return this.binop(node.op, a, b);
        }
        case 'nary': return this.evNary(node, scope);
        case 'cond': {
          const c = truthy(this.ev(node.test, scope));
          if (c === null) { this.ev(node.a, scope); this.ev(node.b, scope); return unk(node); }
          return c ? this.ev(node.a, scope) : this.ev(node.b, scope);
        }
        case 'assign': return this.evAssign(node, scope);
        case 'member': {
          const o = this.ev(node.obj, scope);
          const k = node.computed ? this.ev(node.prop, scope) : node.prop.v;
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
        if (isUnk(v)) return unk(node);
        if (v === null) return 'object';
        if (typeof v !== 'object') return typeof v;
        return (isT(v, 'fn') || isT(v, 'native')) ? 'function' : 'object';
      }
      if (node.op === 'delete') {
        if (node.x.k === 'member') { const o = this.ev(node.x.obj, scope); const k = node.x.computed ? this.ev(node.x.prop, scope) : node.x.prop.v; if ((isT(o, 'obj') || isT(o, 'fn')) && !isUnk(k)) o.p.delete(toStr(k)); }
        return true;
      }
      const v = this.ev(node.x, scope);
      if (node.op === 'void') return undefined;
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
      if (isUnk(old)) { this.assignTo(node.x, unk(node), scope); return unk(node); }
      const n = toNum(old);
      const nv = node.op === '++' ? n + 1 : n - 1;
      this.assignTo(node.x, nv, scope);
      return node.prefix ? nv : n;
    }

    evAssign(node, scope) {
      let v;
      if (node.op === '=') v = this.ev(node.x, scope);
      else if (node.op === '&&=' || node.op === '||=' || node.op === '??=') {
        const cur = this.ev(node.target, scope);
        const c = node.op === '??=' ? (cur === null || cur === undefined) : truthy(cur);
        if (c === null) v = unk(node);
        else if ((node.op === '&&=' && !c) || (node.op === '||=' && c) || (node.op === '??=' && !c)) return cur;
        else v = this.ev(node.x, scope);
      } else {
        const cur = this.ev(node.target, scope);
        const r = this.ev(node.x, scope);
        v = this.binop(node.op.slice(0, -1), cur, r);
      }
      this.assignTo(node.target, v, scope);
      return v;
    }

    assignTo(target, v, scope) {
      if (target.k === 'id') { this.setVar(target.name, v, scope); return; }
      if (target.k === 'member') {
        const o = this.ev(target.obj, scope);
        const k = target.computed ? this.ev(target.prop, scope) : target.prop.v;
        if (isUnk(k)) { if (isT(o, 'arr') || isT(o, 'obj')) { /* an unknown key: the container is unknown now */ this.taint(target.obj, scope); } return; }
        this.setProp(o, k, v);
      }
    }

    taint(objNode, scope) {
      if (objNode.k === 'id') this.setVar(objNode.name, unk(objNode), scope);
    }

    setProp(o, k, v) {
      if (isT(o, 'arr')) {
        const key = toStr(k);
        if (key === 'length') { const n = toNum(v); if (n >= 0 && n <= MAX_ARRAY && Number.isInteger(n)) { this.b.work(Math.abs(n - o.a.length)); o.a.length = n; } return; }
        if (/^(?:0|[1-9]\d{0,7})$/.test(key)) { const i = +key; if (i > MAX_ARRAY) fail(); if (i >= o.a.length) this.b.work(i - o.a.length); o.a[i] = v; return; }
        return;
      }
      if (isT(o, 'obj') || isT(o, 'fn') || isT(o, 'native') || isT(o, 'host')) {
        if (o.p.size < 4096) o.p.set(toStr(k), v);
        if (isT(o, 'host')) this.hostSet(o, toStr(k), v);
      }
    }

    evNary(node, scope) {
      const op = node.op;
      if (op === '&&' || op === '||' || op === '??') {
        let v;
        for (let i = 0; i < node.items.length; i++) {
          v = this.ev(node.items[i], scope);
          if (i === node.items.length - 1) break;
          if (isUnk(v)) { for (let j = i + 1; j < node.items.length; j++) this.ev(node.items[j], scope); return unk(node); }
          if (op === '&&' && !truthy(v)) return v;
          if (op === '||' && truthy(v)) return v;
          if (op === '??' && v !== null && v !== undefined) return v;
        }
        return v;
      }
      let acc = this.ev(node.items[0], scope);
      for (let i = 1; i < node.items.length; i++) {
        const b = this.ev(node.items[i], scope);
        acc = this.binop(op, acc, b, node);
      }
      return acc;
    }

    toPrim(v) {
      if (isPrim(v)) return v;
      if (isT(v, 'arr') || isT(v, 'obj') || isT(v, 're')) return toStr(v);
      if (isT(v, 'fn')) return this.fnSource(v);
      fail();
      return null;
    }

    fnSource(f) {
      const n = f.node;
      return n && this.srcOf ? this.srcOf(n) : 'function () { [native code] }';
    }

    binop(op, a, b) {
      if (isUnk(a) || isUnk(b)) {
        if (op === '+' && (typeof a === 'string' || typeof b === 'string' || isT(a, 'part') || isT(b, 'part'))) return this.partial(a, b);
        fail();
      }
      if (isT(a, 'part') || isT(b, 'part')) { if (op === '+') return this.partial(a, b); fail(); }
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
          else r = (this.toPrim(a) == this.toPrim(b));
          return op === '==' ? r : !r;
        }
        case '<': case '>': case '<=': case '>=': {
          const x = this.toPrim(a), y = this.toPrim(b);
          if (typeof x === 'string' && typeof y === 'string') return op === '<' ? x < y : op === '>' ? x > y : op === '<=' ? x <= y : x >= y;
          const m = toNum(x), n = toNum(y);
          return op === '<' ? m < n : op === '>' ? m > n : op === '<=' ? m <= n : m >= n;
        }
        case 'in': if (isT(b, 'obj') || isT(b, 'fn')) return b.p.has(toStr(a)); if (isT(b, 'arr')) return toStr(a) === 'length' || (Number(a) >= 0 && Number(a) < b.a.length); fail(); return null;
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
      return { t: 'part', p: out };
    }

    // A regular expression the script builds runs on the page's thread
    // against text the script controls, and a JavaScript regex cannot be
    // stopped once it runs. Only the plain shapes deobfuscation needs are
    // run: no quantified group, no back-reference or look-around, at most
    // one unbounded quantifier (and then on at most 16 KiB of text: one
    // `+` that fails backtracks over the whole subject from every start).
    makeRegex(body, flags) {
      if (typeof safeRegex !== 'function') fail();
      const src = String(body);
      const f = String(flags || '').replace(/[^gimsuy]/g, '');
      if (src.length > 512) fail();
      let unbounded = 0;
      for (let i = 0, inClass = false; i < src.length; i++) {
        const c = src[i];
        if (c === '\\') {
          const n = src[i + 1] || '';
          if (/[1-9k]/.test(n)) fail();
          i++;
          continue;
        }
        if (inClass) { if (c === ']') inClass = false; continue; }
        if (c === '[') { inClass = true; continue; }
        if (c === '(' && src[i + 1] === '?' && /[=!<]/.test(src[i + 2] || '')) fail();
        if (c === ')' && /[*+?{]/.test(src[i + 1] || '')) fail();
        if (c === '*' || c === '+') unbounded++;
        if (c === '{' && /^\{\d+,\}/.test(src.slice(i))) unbounded++;
      }
      if (unbounded > 1) fail();
      const r = safeRegex(src, f);
      if (!r || !r.ok || r.warning) fail();
      return { t: 're', re: r.regex, src, flags: f, maxSubject: unbounded ? 16 * 1024 : 256 * 1024 };
    }

    // ── Calls ──

    evCall(node, scope) {
      const callee = node.callee;
      const argv = () => {
        const out = [];
        for (const a of node.args) {
          if (a.k === 'spread') { const v = this.ev(a.x, scope); if (isT(v, 'arr')) out.push(...v.a); else fail(); }
          else out.push(this.ev(a, scope));
        }
        return out;
      };
      if (callee.k === 'id' && (callee.name === 'eval' || callee.name === 'execScript') && !this.lookup(callee.name, scope)) {
        const args = argv();
        const code = args[0];
        if (typeof code !== 'string') return isUnk(code) ? unk(node) : code;
        const r = this.runLayer(node, code, 'eval', scope, node.args[0] && node.args[0].k !== 'lit');
        return r === undefined ? undefined : r;
      }
      if (callee.k === 'member') {
        const o = this.ev(callee.obj, scope);
        const k = callee.computed ? this.ev(callee.prop, scope) : callee.prop.v;
        const args = argv();
        if (isUnk(o) || isUnk(k)) return unk(node);
        const key = toStr(k);
        // `document.write(html)`: a layer of the page.
        if (isT(o, 'host') && o.name === 'document' && (key === 'write' || key === 'writeln') && typeof args[0] === 'string') {
          this.runLayer(node, args.map(x => (typeof x === 'string' ? x : '')).join(''), 'document.write', scope, true);
          return undefined;
        }
        if (isPrim(o) || isT(o, 'arr') || isT(o, 're')) return this.primMethod(o, key, args, node);
        const f = this.getProp(o, key, node);
        if (isT(f, 'fn') || isT(f, 'native')) return this.call(f, o, args, node);
        if (isT(o, 'host')) return this.hostCall(o, key, args, node);
        return unk(node);
      }
      const f = this.ev(callee, scope);
      const args = argv();
      if (isT(f, 'fn') || isT(f, 'native')) return this.call(f, undefined, args, node);
      return unk(node);
    }

    evNew(node, scope) {
      const c = this.ev(node.callee, scope);
      const args = node.args.map(a => (a.k === 'spread' ? unk(a) : this.ev(a, scope)));
      if (isT(c, 'native') && c.ctor) return c.ctor.call(this, args, node);
      if (isT(c, 'fn')) {
        const o = { t: 'obj', p: new Map() };
        const r = this.call(c, o, args, node);
        return (isT(r, 'obj') || isT(r, 'arr')) ? r : o;
      }
      return unk(node);
    }

    getProp(o, k, node) {
      if (isUnk(o) || isUnk(k)) return unk(node);
      const key = toStr(k);
      if (typeof o === 'string') {
        if (key === 'length') return o.length;
        if (/^\d+$/.test(key)) return o[+key];
        if (STRING_METHODS.has(key)) return { t: 'native', name: key, fn: (t, a, n) => this.primMethod(o, key, a, n), p: new Map() };
        return undefined;
      }
      if (isT(o, 'arr')) {
        if (key === 'length') return o.a.length;
        if (/^\d+$/.test(key)) return o.a[+key];
        if (ARRAY_METHODS.has(key)) return { t: 'native', name: key, fn: (t, a, n) => this.primMethod(o, key, a, n), p: new Map() };
        return undefined;
      }
      if (typeof o === 'number') {
        if (key === 'toString' || key === 'toFixed') return { t: 'native', name: key, fn: (t, a, n) => this.primMethod(o, key, a, n), p: new Map() };
        return undefined;
      }
      if (isT(o, 'fn') || isT(o, 'native')) {
        if (o.p.has(key)) return o.p.get(key);
        if (key === 'call') return { t: 'native', name: 'call', fn: (t, a, n) => this.call(o, a[0], a.slice(1), n), p: new Map() };
        if (key === 'apply') return { t: 'native', name: 'apply', fn: (t, a, n) => this.call(o, a[0], isT(a[1], 'arr') ? a[1].a : [], n), p: new Map() };
        if (key === 'bind') return { t: 'native', name: 'bind', fn: (t, a) => ({ t: 'native', name: 'bound', fn: (t2, a2, n2) => this.call(o, a[0], a.slice(1).concat(a2), n2), p: new Map() }), p: new Map() };
        if (key === 'length') return isT(o, 'fn') ? o.params.length : 0;
        if (key === 'name') return o.name || '';
        if (key === 'toString') return { t: 'native', name: 'toString', fn: () => this.toPrim(o), p: new Map() };
        return undefined;
      }
      if (isT(o, 'obj')) {
        if (o.p.has(key)) return o.p.get(key);
        if (key === 'hasOwnProperty') return { t: 'native', name: key, fn: (t, a) => o.p.has(toStr(a[0])), p: new Map() };
        return undefined;
      }
      if (isT(o, 'host')) return o.p.has(key) ? o.p.get(key) : this.hostGet(o, key, node);
      if (isT(o, 're')) { if (key === 'source') return o.src; if (key === 'global') return o.flags.includes('g'); return undefined; }
      if (o === null || o === undefined) fail();
      return unk(node);
    }

    // ── Built-in methods of strings, arrays, numbers ──

    primMethod(o, key, a, node) {
      for (const x of a) if (isUnk(x) || isT(x, 'part')) return unk(node);
      const b = this.b;
      if (typeof o === 'number') {
        if (key === 'toString') { const r = a[0] === undefined ? 10 : toNum(a[0]); if (!(r >= 2 && r <= 36)) fail(); return o.toString(r); }
        if (key === 'toFixed') return o.toFixed(Math.max(0, Math.min(20, toNum(a[0]) || 0)));
        fail();
      }
      if (typeof o === 'string') {
        switch (key) {
          case 'charAt': return o.charAt(toNum(a[0]) || 0);
          case 'charCodeAt': return o.charCodeAt(a[0] === undefined ? 0 : toNum(a[0]));
          case 'codePointAt': { const v = o.codePointAt(toNum(a[0]) || 0); return v === undefined ? undefined : v; }
          case 'substr': b.work(o.length); return o.substr(toNum(a[0]) || 0, a[1] === undefined ? undefined : toNum(a[1]));
          case 'substring': b.work(o.length); return o.substring(toNum(a[0]) || 0, a[1] === undefined ? undefined : toNum(a[1]));
          case 'slice': b.work(o.length); return o.slice(toNum(a[0]) || 0, a[1] === undefined ? undefined : toNum(a[1]));
          case 'indexOf': return o.indexOf(toStr(a[0]), toNum(a[1]) || 0);
          case 'lastIndexOf': return a[1] === undefined ? o.lastIndexOf(toStr(a[0])) : o.lastIndexOf(toStr(a[0]), toNum(a[1]));
          case 'includes': return o.includes(toStr(a[0]));
          case 'startsWith': return o.startsWith(toStr(a[0]));
          case 'endsWith': return o.endsWith(toStr(a[0]));
          case 'toUpperCase': case 'toLocaleUpperCase': b.work(o.length); return o.toUpperCase();
          case 'toLowerCase': case 'toLocaleLowerCase': b.work(o.length); return o.toLowerCase();
          case 'trim': return o.trim();
          case 'trimStart': case 'trimLeft': return o.replace(/^\s+/, '');
          case 'trimEnd': case 'trimRight': return o.replace(/\s+$/, '');
          case 'toString': case 'valueOf': return o;
          case 'concat': { let s = o; for (const x of a) { s += toStr(this.toPrim(x)); if (s.length > b.maxString) fail(); } return s; }
          case 'repeat': { const n = toNum(a[0]); if (!(n >= 0) || o.length * n > b.maxString) fail(); b.work(o.length * n); return o.repeat(n); }
          case 'padStart': case 'padEnd': { const n = toNum(a[0]); if (!(n >= 0) || n > b.maxString) fail(); b.work(n); return key === 'padStart' ? o.padStart(n, a[1] === undefined ? ' ' : toStr(a[1])) : o.padEnd(n, a[1] === undefined ? ' ' : toStr(a[1])); }
          case 'split': {
            b.work(o.length);
            let parts;
            if (a[0] === undefined) parts = [o];
            else if (isT(a[0], 're')) parts = this.reSplit(o, a[0]);
            else parts = o.split(toStr(a[0]));
            if (a[1] !== undefined) parts = parts.slice(0, toNum(a[1]));
            if (parts.length > MAX_ARRAY) fail();
            return { t: 'arr', a: parts };
          }
          case 'replace': case 'replaceAll': return this.strReplace(o, a[0], a[1], key === 'replaceAll', node);
          case 'match': {
            if (!isT(a[0], 're')) fail();
            if (o.length > a[0].maxSubject) fail();
            b.work(o.length * 4);
            const subject = o;
            const m = subject.match(a[0].re);
            if (!m) return null;
            return { t: 'arr', a: Array.from(m) };
          }
          default: fail();
        }
      }
      if (isT(o, 'arr')) {
        const arr = o.a;
        switch (key) {
          case 'join': {
            const d = a[0] === undefined ? ',' : toStr(a[0]);
            let len = 0;
            const parts = arr.map(x => { if (isUnk(x) || isT(x, 'part')) fail(); const s = (x === undefined || x === null) ? '' : toStr(this.toPrim(x)); len += s.length + d.length; return s; });
            if (len > b.maxString) fail();
            b.work(len);
            return parts.join(d);
          }
          case 'reverse': b.work(arr.length); arr.reverse(); return o;
          case 'push': for (const x of a) { if (arr.length >= MAX_ARRAY) fail(); arr.push(x); } return arr.length;
          case 'pop': return arr.pop();
          case 'shift': b.work(arr.length >>> 4); return arr.shift();
          case 'unshift': if (arr.length + a.length > MAX_ARRAY) fail(); b.work(arr.length >>> 4); arr.unshift(...a); return arr.length;
          case 'slice': b.work(arr.length); return { t: 'arr', a: arr.slice(a[0] === undefined ? 0 : toNum(a[0]), a[1] === undefined ? undefined : toNum(a[1])) };
          case 'splice': { b.work(arr.length); const rem = arr.splice(toNum(a[0]) || 0, a[1] === undefined ? arr.length : toNum(a[1]), ...a.slice(2)); return { t: 'arr', a: rem }; }
          case 'concat': { const out = arr.slice(); for (const x of a) { if (isT(x, 'arr')) out.push(...x.a); else out.push(x); if (out.length > MAX_ARRAY) fail(); } b.work(out.length); return { t: 'arr', a: out }; }
          case 'indexOf': return arr.indexOf(a[0]);
          case 'includes': return arr.includes(a[0]);
          case 'toString': return this.primMethod(o, 'join', [], node);
          case 'map': case 'forEach': case 'filter': case 'reduce': case 'some': case 'every': case 'find': {
            const f = a[0];
            if (!isT(f, 'fn') && !isT(f, 'native')) fail();
            const out = [];
            let acc = key === 'reduce' ? (a.length > 1 ? a[1] : arr[0]) : undefined;
            for (let i = key === 'reduce' && a.length < 2 ? 1 : 0; i < arr.length; i++) {
              b.tick(1);
              if (key === 'reduce') { acc = this.call(f, undefined, [acc, arr[i], i, o], node); continue; }
              const r = this.call(f, undefined, [arr[i], i, o], node);
              if (key === 'map') out.push(r);
              else if (key === 'filter') { if (truthy(r)) out.push(arr[i]); }
              else if (key === 'some' && truthy(r)) return true;
              else if (key === 'every' && !truthy(r)) return false;
              else if (key === 'find' && truthy(r)) return arr[i];
            }
            if (key === 'map' || key === 'filter') return { t: 'arr', a: out };
            if (key === 'reduce') return acc;
            if (key === 'some') return false;
            if (key === 'every') return true;
            return undefined;
          }
          default: fail();
        }
      }
      if (isT(o, 're')) {
        if (key === 'test') { const s = toStr(a[0]); if (s.length > o.maxSubject) fail(); b.work(s.length * 4); o.re.lastIndex = 0; return o.re.test(s); }
        if (key === 'exec') { const s = toStr(a[0]); if (s.length > o.maxSubject) fail(); b.work(s.length * 4); const m = o.re.exec(s); return m ? { t: 'arr', a: Array.from(m) } : null; }
        fail();
      }
      fail();
      return null;
    }

    reSplit(s, r) {
      if (s.length > r.maxSubject) fail();
      this.b.work(s.length * 4);
      return s.split(r.re);
    }

    strReplace(s, pat, rep, all, node) {
      this.b.work(s.length);
      if (isT(rep, 'fn') || isT(rep, 'native')) {
        // A replacer function: run it per match, as the script would.
        if (!isT(pat, 're')) {
          const p = toStr(pat);
          const at = s.indexOf(p);
          if (at < 0) return s;
          const r = toStr(this.toPrim(this.call(rep, undefined, [p, at, s], node)));
          return s.slice(0, at) + r + s.slice(at + p.length);
        }
        if (s.length > pat.maxSubject) fail();
        let out = '', last = 0, n = 0;
        const re = pat.re;
        re.lastIndex = 0;
        const global = pat.flags.includes('g') || all;
        let m;
        const lr = safeRegex(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
        if (!lr || !lr.ok) fail();
        const local = lr.regex;
        while ((m = local.exec(s)) !== null) {
          this.b.tick(1);
          const r = toStr(this.toPrim(this.call(rep, undefined, Array.from(m).concat([m.index, s]), node)));
          out += s.slice(last, m.index) + r;
          if (out.length > this.b.maxString) fail();
          last = m.index + m[0].length;
          if (m[0] === '') local.lastIndex++;
          if (!global || ++n > 1e6) break;
        }
        return out + s.slice(last);
      }
      const r = toStr(this.toPrim(rep));
      let out;
      if (isT(pat, 're')) {
        if (s.length > pat.maxSubject) fail();
        this.b.work(s.length * 4);
        const re = all && !pat.flags.includes('g') ? null : pat.re;
        if (!re) fail();
        re.lastIndex = 0;
        out = s.replace(re, r);
      } else {
        const p = toStr(pat);
        out = all ? s.split(p).join(r) : s.replace(p, () => r);
      }
      if (out.length > this.b.maxString) fail();
      return out;
    }

    // ── Host objects ──

    hostGet(o, key, node) {
      if (o.name === 'activexobject:msxml2.domdocument' || o.name === 'dom-element') {
        if (key === 'nodeTypedValue' && o.name === 'dom-element') return this.domValue(o);
      }
      if (o.name === 'window' || o.name === 'global') return this.getVar(key, this.global, node);
      return unk(node);
    }

    hostSet() { /* properties are kept on `p` */ }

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

    streamCall(o, key, args, node) {
      let buf = o.p.get('_buf') || new Uint8Array(0);
      if (key === 'Open' || key === 'Close') return undefined;
      if (key === 'Write' && isT(args[0], 'bytes')) {
        const nb = new Uint8Array(buf.length + args[0].b.length); nb.set(buf); nb.set(args[0].b, buf.length);
        if (nb.length > this.b.maxString) fail();
        o.p.set('_buf', nb);
        return undefined;
      }
      if (key === 'ReadText') {
        const pos = Number(o.p.get('Position') || 0);
        const bytes = buf.subarray(pos);
        const cs = String(o.p.get('Charset') || 'unicode').toLowerCase();
        if (/^(?:unicode|utf-16|utf-16le)$/.test(cs)) return new TextDecoder('utf-16le').decode(bytes.length & 1 ? bytes.subarray(0, bytes.length - 1) : bytes);
        if (cs === 'utf-8') return new TextDecoder('utf-8').decode(bytes);
        let s = ''; for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return s;
      }
      return unk(node);
    }

    // ── The global object ──

    installGlobals() {
      const g = this.global.vars;
      const nat = (name, fn, extra) => Object.assign({ t: 'native', name, fn, p: new Map() }, extra || {});
      const self = this;
      const String_ = nat('String', (t, a) => (a.length ? toStr(self.toPrim(a[0])) : ''), { ctor: (a) => (a.length ? toStr(self.toPrim(a[0])) : '') });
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
        self.b.work(a.length);
        try { return String.fromCodePoint(...a.slice(0, 65536).map(x => toNum(x))); } catch (_) { fail(); return null; }
      }));
      g.set('String', String_);
      const Array_ = nat('Array', (t, a) => ({ t: 'arr', a: a.length === 1 && typeof a[0] === 'number' ? (a[0] <= MAX_ARRAY ? new Array(a[0]).fill(undefined) : fail()) : a.slice() }));
      Array_.ctor = (a) => Array_.fn(null, a);
      Array_.p.set('isArray', nat('isArray', (t, a) => isT(a[0], 'arr')));
      Array_.p.set('from', nat('from', (t, a) => { if (typeof a[0] === 'string') return { t: 'arr', a: Array.from(a[0]) }; if (isT(a[0], 'arr')) return { t: 'arr', a: a[0].a.slice() }; fail(); return null; }));
      g.set('Array', Array_);
      const Math_ = { t: 'obj', p: new Map() };
      for (const k of ['floor', 'ceil', 'round', 'abs', 'min', 'max', 'pow', 'sqrt', 'trunc', 'sign']) Math_.p.set(k, nat(k, (t, a, node) => { if (a.some(isUnk)) return unk(node); return Math[k](...a.map(x => toNum(x))); }));
      Math_.p.set('random', nat('random', (t, a, node) => unk(node)));
      Math_.p.set('PI', Math.PI);
      g.set('Math', Math_);
      g.set('parseInt', nat('parseInt', (t, a, node) => { if (a.some(isUnk)) return unk(node); return parseInt(toStr(self.toPrim(a[0])), a[1] === undefined ? undefined : toNum(a[1])); }));
      g.set('parseFloat', nat('parseFloat', (t, a, node) => { if (a.some(isUnk)) return unk(node); return parseFloat(toStr(self.toPrim(a[0]))); }));
      g.set('isNaN', nat('isNaN', (t, a, node) => (isUnk(a[0]) ? unk(node) : isNaN(toNum(a[0])))));
      g.set('Number', nat('Number', (t, a, node) => (isUnk(a[0]) ? unk(node) : toNum(self.toPrim(a[0])))));
      g.set('Boolean', nat('Boolean', (t, a, node) => (isUnk(a[0]) ? unk(node) : !!truthy(a[0]))));
      const strFn = (name, f) => nat(name, (t, a, node) => {
        if (a.some(x => isUnk(x) || isT(x, 'part'))) return unk(node);
        const s = toStr(self.toPrim(a[0]));
        self.b.work(s.length);
        try { return f(s); } catch (_) { fail(); return null; }
      });
      g.set('unescape', strFn('unescape', s => s.replace(/%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})/g, (m, u, h) => String.fromCharCode(parseInt(u || h, 16)))));
      g.set('escape', strFn('escape', s => escape(s)));
      g.set('decodeURIComponent', strFn('decodeURIComponent', s => decodeURIComponent(s)));
      g.set('decodeURI', strFn('decodeURI', s => decodeURI(s)));
      g.set('encodeURIComponent', strFn('encodeURIComponent', s => encodeURIComponent(s)));
      g.set('encodeURI', strFn('encodeURI', s => encodeURI(s)));
      g.set('atob', strFn('atob', s => { const b = b64decode(s); if (!b) throw new Error('b64'); let t = ''; for (let i = 0; i < b.length; i++) t += String.fromCharCode(b[i]); return t; }));
      g.set('btoa', strFn('btoa', s => { if (/[^\x00-\xff]/.test(s)) throw new Error('latin1'); return b64encode(s); }));
      const Fn = nat('Function', (t, a, node) => self.makeFunctionFromStrings(a, node));
      Fn.ctor = (a, node) => self.makeFunctionFromStrings(a, node);
      g.set('Function', Fn);
      const timer = (name) => nat(name, (t, a, node) => {
        if (typeof a[0] === 'string') self.runLayer(node, a[0], name, self.global, true);
        else if (isT(a[0], 'fn')) self.call(a[0], undefined, a.slice(2), node);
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
      const RegExp_ = nat('RegExp', (t, a, node) => { if (a.some(isUnk)) return unk(node); return self.makeRegex(toStr(a[0]), a[1] === undefined ? '' : toStr(a[1])); });
      RegExp_.ctor = (a, node) => RegExp_.fn(null, a, node);
      g.set('RegExp', RegExp_);
      const Obj = nat('Object', (t, a) => ({ t: 'obj', p: new Map() }));
      Obj.ctor = () => ({ t: 'obj', p: new Map() });
      Obj.p.set('keys', nat('keys', (t, a) => { if (isT(a[0], 'obj')) return { t: 'arr', a: Array.from(a[0].p.keys()) }; if (isT(a[0], 'arr')) return { t: 'arr', a: a[0].a.map((_, i) => String(i)) }; fail(); return null; }));
      g.set('Object', Obj);
    }

    // `Function(a, b, body)` / `new Function(body)`: the body is a layer;
    // the function runs it when called.
    makeFunctionFromStrings(a, node) {
      if (a.some(x => typeof x !== 'string')) return unk(node);
      const body = a.length ? a[a.length - 1] : '';
      const params = a.slice(0, -1).join(',').split(',').map(x => x.trim()).filter(Boolean);
      const code = body;
      if (!node.layers) node.layers = [];
      let layer = node.layers.find(l => l.code === code);
      if (!layer) {
        if (this.layerDepth >= this.b.maxLayers) return unk(node);
        const prog = this.codeCache.get(code) || parseProgram(code, this.b);
        prog.src = code;
        if (this.codeCache.size < 64) this.codeCache.set(code, prog);
        layer = { kind: 'Function', code, built: true, prog, layers: [], text: null };
        if (!this.layerStack.length) layer.prog0 = this.currentProg;
        if (node.layers.length < 8) node.layers.push(layer);
        (this.layerStack.length ? this.layerStack[this.layerStack.length - 1].layers : this.rootLayers).push(layer);
      }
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
  const ARRAY_METHODS = new Set(['join', 'reverse', 'push', 'pop', 'shift', 'unshift', 'slice', 'splice', 'concat', 'indexOf', 'includes', 'toString', 'map', 'forEach', 'filter', 'reduce', 'some', 'every', 'find']);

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
      case 'object': return [].concat(...n.props.map(p => (p.key.k === 'lit' ? [p.value] : [p.key, p.value])));
      case 'tpl': return n.exprs;
      case 'fn': return [n.body];
      case 'prog': case 'block': return n.body;
      case 'expr': return [n.x];
      case 'var': return n.decls.map(d => d.init).filter(Boolean);
      case 'fdecl': return [n.fn];
      case 'return': case 'throw': return n.x ? [n.x] : [];
      case 'if': return [n.cond, n.then].concat(n.alt ? [n.alt] : []);
      case 'for': return [].concat(n.init ? (n.init.k === 'var' ? [n.init] : [n.init.x]) : [], n.test ? [n.test] : [], n.update ? [n.update] : [], [n.body]);
      case 'while': case 'dowhile': return [n.cond, n.body];
      case 'forin': case 'forof': return [n.obj, n.body];
      case 'try': return [n.block].concat(n.handler ? [n.handler] : [], n.fin ? [n.fin] : []);
      case 'switch': return [n.disc].concat(...n.cases.map(c => (c.test ? [c.test] : []).concat(c.body)));
      default: return [];
    }
  }

  class Rewriter {
    constructor(budget) { this.b = budget; this.resolved = []; this.depth = 0; this.keys = 0; }

    replacement(n, src) {
      // A string literal written in escapes (`'\x57\x53…'`) reads as text.
      if (n.k === 'lit' && n.str && !n.name) {
        const raw = src.slice(n.s, n.e);
        if (!/\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F{]|[0-7])/.test(raw)) return null;
        this.resolved.push({ v: n.v, lits: [] });
        return jsLiteral(n.v);
      }
      if (n.vn === undefined || n.variant || n.inLoop) return null;
      if (n.k === 'lit' || n.k === 'id' || n.k === 'fn' || n.k === 'this' || n.k === 'array' || n.k === 'object' || n.k === 'spread' || n.k === 'seq') return null;
      if (n.k === 'paren' && (n.x.k === 'lit' || n.x.k === 'seq' || n.x.k === 'assign')) return null;
      if (n.k === 'assign' || n.k === 'update') return null;
      const v = n.val;
      if (typeof v === 'string') {
        if (v.length > MAX_LITERAL) return null;
        this.note(v, n, src);
        return jsLiteral(v);
      }
      if (isT(v, 'part')) {
        const text = v.p.map(x => (typeof x === 'string' ? jsLiteral(x) : this.text(x.node, src))).join(' + ');
        if (text.replace(/\s+/g, '') === src.slice(n.s, n.e).replace(/\s+/g, '')) return null;
        for (const x of v.p) if (typeof x === 'string' && x.length >= 3) this.note(x, n, src);
        return '(' + text + ')';
      }
      return null;
    }

    // As vbs-obfuscation.js: an expression of literals and functions only
    // is new against its literals as written (escapes and all), one that
    // reads variables against the whole source.
    note(v, n, src) {
      const lits = [];
      let pure = true, seen = 0;
      const walk = (x) => {
        if (!x || !pure || ++seen > 4096) { pure = false; return; }
        if (x.k === 'lit') { if (typeof x.v === 'string' && !x.name) lits.push(src.slice(x.s, x.e)); return; }
        if (x.k === 'tpl') lits.push(...x.parts);
        if (x.k === 'id' && !/^(?:String|unescape|atob|decodeURIComponent|decodeURI|parseInt|Math|undefined)$/.test(x.name)) { pure = false; return; }
        for (const c of childrenOf(x)) walk(c);
      };
      walk(n);
      this.resolved.push(pure ? { v, lits } : v);
    }

    text(n, src) {
      if (!n || typeof n.s !== 'number') return '';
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
      this.resolved.push(layer.code);
      return '/* ' + layer.kind + ' runs this code (decoded by Loupe): */\n' + t.replace(/\s+$/, '') + '\n/* end of ' + layer.kind + ' */';
    }

    layerText(layer) {
      if (layer.text !== null) return layer.text;
      layer.text = layer.code;
      if (layer.kind === 'document.write') { layer.text = layer.code; return layer.text; }
      const t = this.text(layer.prog, layer.prog.src);
      layer.text = t;
      return t;
    }
  }

  // ── Running a script ────────────────────────────────────────────────────

  function run(sources, budget) {
    const vm = new Vm(budget);
    const progs = [];
    let stopped = null;
    try {
      for (const src of sources) {
        const prog = parseProgram(src, budget);
        prog.src = src;
        progs.push(prog);
      }
      for (const prog of progs) {
        vm.currentProg = prog;
        vm.srcOf = (node) => prog.src.slice(node.s, node.e);
        try { vm.runProgram(prog, vm.global); } catch (e) { if (e instanceof Thrown || e === FAIL) continue; throw e; }
      }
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
            try { vm.call(f, undefined, f.params.map(p => unk({ k: 'id', name: p, s: 0, e: 0 })), st); } catch (e) { if (e instanceof BudgetError || e instanceof RangeError) throw e; }
          }
        }
        // Callbacks handed to something unknown (`fetch(…).then(function…)`)
        // never ran: once each, arguments unknown.
        for (let i = 0; i < vm.made.length; i++) {
          const f = vm.made[i];
          if (f.calls > 0 || f.node.k !== 'fn') continue;
          try { vm.call(f, undefined, f.params.map(p => unk({ k: 'id', name: p, s: 0, e: 0 })), f.node); } catch (e) { if (e instanceof BudgetError || e instanceof RangeError) throw e; }
        }
      });
    } catch (e) {
      if (e instanceof BudgetError) stopped = e.reason;
      else if (e instanceof RangeError) stopped = 'the script nests too deep';
      else if (!(e instanceof Thrown || e === FAIL)) throw e;
    }
    stopped = stopped || vm.stopped;
    const rb = ScriptEval.makeBudget({ maxSteps: 2_000_000, ms: 500 });
    return progs.map(prog => {
      const rw = new Rewriter(rb);
      let text;
      try { text = rw.text(prog, prog.src); } catch (e) { if (e instanceof BudgetError || e instanceof RangeError) text = prog.src; else throw e; }
      const layers = [];
      const conv = (l) => {
        let t;
        try { t = l.text !== null ? l.text : (l.prog ? rw.layerText(l) : l.code); } catch (e) { if (e instanceof BudgetError || e instanceof RangeError) t = l.code; else throw e; }
        return { kind: l.kind, code: l.code, built: l.built, text: t, layers: [] };
      };
      const walk = (list, into) => { for (const l of list) { const c = conv(l); into.push(c); walk(l.layers, c.layers); } };
      walk(vm.rootLayers.filter(l => l.prog0 === prog), layers);
      const codes = [];
      const cw = (list) => { for (const l of list) { codes.push(l.code); cw(l.layers); } };
      cw(layers);
      // Property names the script computes (`window[_0x1a(0x3)]`): a string
      // table, read through code. Enough of them is obfuscation in itself.
      return { text, layers, resolved: rw.resolved.concat(codes), stopped, computedKeys: rw.keys };
    });
  }

  // ── Telling JavaScript from other text ──────────────────────────────────

  const JS_SIGNS = /\b(?:var|let|const)\s+[\w$]+\s*=|\bfunction\s*[\w$]*\s*\(|;\s*$|\bnew\s+ActiveXObject\b|String\.fromCharCode|\.(?:split|join|reverse|replace|charCodeAt|substr|substring|slice)\s*\(|\beval\s*\(|\bWScript\.|\bdocument\.write\b|=>|\b(?:unescape|atob|require)\s*\(|['"]\s*\+\s*['"]|\b(?:window|document|navigator|location)\.[A-Za-z]|\\x[0-9a-fA-F]{2}\\x|\\u[0-9a-fA-F]{4}\\u/gm; /* safeRegex: builtin */
  const VBS_SIGNS = /^[ \t]*(?:dim|set\s+\w+\s*=|sub|end\s+(?:sub|function|if)|option\s+explicit|on\s+error|execute(?:global)?\s)\b|"\s*&\s*"|\bchrw?\$?\s*\(/gim; /* safeRegex: builtin */
  const OTHER_SIGNS = /^\s*(?:import\s+\w+|from\s+\w[\w.]*\s+import|def\s+\w+\s*\(|<\?php|#!\/)|\$\{?\w+\}?\s*=|\[Convert\]|-join\b|\bIEX\b/gim; /* safeRegex: builtin */

  function count(re, s, cap) {
    re.lastIndex = 0;
    let n = 0;
    while (re.exec(s) && ++n < cap);
    return n;
  }

  function looksJs(text) {
    const head = text.length > 65536 ? text.slice(0, 65536) : text;
    const j = count(JS_SIGNS, head, 50);
    if (j < 2) return false;
    return j > count(VBS_SIGNS, head, 50) && j > count(OTHER_SIGNS, head, 50);
  }

  return { run, lex, parseProgram, looksJs, jsLiteral };
})();

Object.assign(EncodedContentDetector.prototype, {

  /**
   * JScript / JavaScript deobfuscation. One candidate per script (the
   * file, or each script block of an HTA / HTML / WSF page), resolved by
   * `JsEval`; `_processScriptEvalCandidate` (script-eval.js) decides
   * whether it is worth a finding.
   */
  _findJScriptObfuscationCandidates(text, context) {
    if (!text || text.length < 16) return [];
    if (this._scriptEvalNested) return [];
    const budget = this._scriptEvalBudget();
    if (text.length > budget.maxSource) return [];
    const fmt = (context && context.formatTag) || '';
    if (!/fromCharCode|\.reverse\s*\(|\.replace\s*\(|\.split\s*\(|\beval\b|\bFunction\s*\(|unescape|atob|decodeURI|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|ActiveXObject|WScript|setTimeout\s*\(\s*['"\w]|document\.write|charCodeAt|['"]\s*\+\s*['"]|\[\s*['"][^'"]*['"]\s*(?:,\s*['"][^'"]*['"]\s*){4,}\]/.test(text)) return [];
    let regions;
    if (/<script\b/i.test(text) && (fmt === 'hta' || fmt === 'html' || fmt === 'wsf' || fmt === 'svg' || fmt === 'xml' || /^\s*</.test(text))) {
      regions = [];
      const re = /<script\b([^>]{0,512})>/gi;
      let m;
      while ((m = re.exec(text)) !== null && regions.length < 64) {
        const attrs = m[1] || '';
        const start = m.index + m[0].length;
        const end = text.toLowerCase().indexOf('</script', start);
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
    } else {
      const tagged = fmt === 'js';
      if (!tagged && !JsEval.looksJs(text)) return [];
      regions = [{ s: 0, e: text.length }];
    }
    // A large script runs only when it shows the shapes droppers and
    // packers have, and then on a quarter of the budget: a library or a
    // bundle is code to run for seconds and hides nothing.
    if (text.length > ScriptEval.LARGE) {
      if (!/\beval\s*\(|\bFunction\s*\(|\bActiveXObject\b|\bWScript\.|\bdocument\.write\s*\(|\bexecScript\b|\b_0x[0-9a-f]{4,}\b/.test(text)) return [];
      budget.shrink();
    }
    let results;
    try {
      results = JsEval.run(regions.map(r => text.slice(r.s, r.e)), budget);
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      return [];
    }
    const out = [];
    results.forEach((r, i) => {
      const reg = regions[i];
      const raw = text.slice(reg.s, reg.e);
      if (r.text === raw && !r.layers.length) return;
      out.push({
        type: 'script-eval', lang: 'js', technique: 'JScript deobfuscation',
        raw, offset: reg.s, length: reg.e - reg.s,
        deobfuscated: r.text, layers: r.layers, resolved: r.resolved, stopped: r.stopped,
        computedKeys: r.computedKeys,
      });
    });
    return out;
  },
});
