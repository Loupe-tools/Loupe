// ════════════════════════════════════════════════════════════════════════════
// script-eval.js — what the script evaluators share: the per-file budget,
// the test for "did evaluating this reveal anything", and the finding a
// deobfuscated script becomes.
//
// The evaluators (vbs-obfuscation.js for VBScript / VBA, jscript-
// obfuscation.js for JScript / JavaScript) run a script's *string
// expressions* — never the script: a fixed set of string functions, the
// script's own functions over values it builds, the code an Execute / eval
// would run read as another layer of the same script. Each returns a
// candidate:
//
//   { type: 'script-eval', lang: 'vbs' | 'js', technique, raw, offset,
//     length, deobfuscated,            // the script, every resolved string
//                                      // written as a literal, each
//                                      // Execute / eval replaced by the
//                                      // code it runs
//     layers: [{ kind, code, text, layers }],   // what Execute / eval ran
//     resolved: [string],              // the strings it built
//     stopped: null | reason }         // out of steps, time or depth
//
// `_processScriptEvalCandidate` turns a candidate into a finding only when
// evaluating revealed something the file does not say in plain text: an
// Execute / eval of a string the script built, or an indicator or a
// command / COM name that appears in what it built and nowhere in its
// source. Ordinary string building (`"Error: " & vbCrLf & msg`, a URL
// glued from a constant) reveals nothing new and is not reported.
//
// Bounds (PARSER_LIMITS.SCRIPT_EVAL_*) are per file: one budget object
// rides on the root scan's `_finderBudget` and every layer and every
// nested detector draws on it. It counts three things:
//
//   steps   — work: a statement, an expression, a token read, a pass of a
//             loop is one; work over data one per 64 characters or slots.
//             The clock is read whenever the count crosses a multiple of
//             1024 and after anything that may take long (a regular
//             expression), so no stretch between two readings is long.
//   time    — the wall clock, read as above.
//   memory  — an estimate, in bytes, of what the evaluation keeps alive:
//             the parsed program (tokens while it is read, then its
//             tree), strings held by variables, array slots, object
//             properties and the values the rewrite remembers (two bytes
//             a character), array slots and objects. A string the script
//             builds and drops is not counted: the engine reclaims it.
//             What a location holds is counted by its growth (a variable
//             that goes from 1 MB to 1 MB + 1 character costs one), and
//             what a function call or a branch held is given back when
//             it ends.
//
// Running out of any of them stops the evaluation where it is, with what
// it resolved so far, and the finding says which one ran out.
// ════════════════════════════════════════════════════════════════════════════

const ScriptEval = (() => {
  class BudgetError extends Error {
    constructor(reason) { super(reason); this.name = 'ScriptEvalBudget'; this.reason = reason; }
  }

  const L = (k, d) => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d;
  const now = () => ((typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now());

  // One budget per file. `tick(n)` charges n steps and throws a
  // BudgetError once the steps or the time are spent; `hold(bytes)` the
  // same for memory. The evaluator stops where it is and keeps what it
  // resolved.
  function makeBudget(overrides) {
    const o = overrides || {};
    const b = {
      steps: 0,
      maxSteps: o.maxSteps || L('SCRIPT_EVAL_STEPS', 5_000_000),
      ms: o.ms || L('SCRIPT_EVAL_MS', 2_000),
      deadline: 0,
      maxString: o.maxString || L('SCRIPT_EVAL_MAX_STRING', 1024 * 1024),
      maxLayers: o.maxLayers || L('SCRIPT_EVAL_MAX_LAYERS', 8),
      maxOutput: o.maxOutput || L('SCRIPT_EVAL_MAX_OUTPUT', 512 * 1024),
      maxSource: o.maxSource || L('SCRIPT_EVAL_MAX_SOURCE', 1024 * 1024),
      maxText: o.maxText || L('SCRIPT_EVAL_MAX_TEXT', 4 * 1024 * 1024),
      mem: 0,
      maxMem: o.maxMem || L('SCRIPT_EVAL_MAX_MEMORY', 80 * 1024 * 1024),
      // The cost a regular expression may have on one call (see
      // `regexShape` below).
      maxRegexCost: o.maxRegexCost || L('SCRIPT_EVAL_REGEX_COST', 40_000_000),
      spent: null,
      kind: null,
      rewrite: null,
      stop(kind, reason) {
        this.spent = reason;
        this.kind = kind;
        throw new BudgetError(reason);
      },
      // The clock is read whenever the count reaches the next multiple of
      // 1024 (`nextCheck`): a large charge never steps over the reading.
      nextCheck: 1024,
      tick(n) {
        this.steps += n || 1;
        if (this.spent) throw new BudgetError(this.spent);
        if (this.steps > this.maxSteps) this.stop('steps', 'step budget of ' + this.maxSteps.toLocaleString() + ' spent');
        if (this.steps >= this.nextCheck) {
          this.nextCheck = (this.steps | 1023) + 1;
          if (now() > this.deadline) this.stop('time', 'time budget spent');
        }
      },
      // Work proportional to a length (characters, slots): one step per 64.
      work(len) { this.tick(1 + (len >>> 6)); },
      // Read the clock now: after a call that may have taken long.
      check() {
        if (this.spent) throw new BudgetError(this.spent);
        if (now() > this.deadline) this.stop('time', 'time budget spent');
      },
      // Memory the evaluation keeps (an estimate in bytes), and memory it
      // gives back (a call or a branch that ended).
      hold(bytes) {
        if (this.spent) throw new BudgetError(this.spent);
        if (this.mem + bytes > this.maxMem) this.stop('memory', 'memory budget of ' + Math.round(this.maxMem / 1048576) + ' MiB spent');
        this.mem += bytes;
      },
      release(bytes) { this.mem -= bytes; },
      // Large strings built and dropped (the PowerShell and cmd.exe
      // evaluators count every result of 64 K characters or more). The
      // engine reclaims them, but a megabyte string lives in its own
      // space until a full collection: a loop that builds one per pass
      // could hold hundreds of megabytes of them at once. Past `maxChurn`
      // in a file the evaluation stops, as for memory.
      churned: 0,
      maxChurn: o.maxChurn || 192 * 1024 * 1024,
      churn(bytes) {
        this.churned += bytes;
        if (this.churned > this.maxChurn) this.stop('memory', 'large strings built and dropped past ' + Math.round(this.maxChurn / 1048576) + ' MiB');
      },
      // Run `fn` on at most `steps` more steps: the visit pass of the
      // evaluators (functions the script never called), which in a library
      // is most of the work and finds little. Running out of those steps
      // is not running out for the file; running out of time or memory is.
      // True when `fn` ran out of those steps.
      capped(steps, fn) {
        const saved = this.maxSteps;
        this.maxSteps = Math.min(saved, this.steps + steps);
        const capping = this.maxSteps !== saved;
        try { fn(); } catch (e) {
          if (!(e instanceof BudgetError) || !capping || this.kind !== 'steps' || this.steps > saved) throw e;
          this.spent = null;
          this.kind = null;
          return true;
        } finally {
          this.maxSteps = saved;
        }
        return false;
      },
      // A quarter of what is left, for a large script with little to
      // suggest it hides anything (a library, a game's table script).
      shrink() {
        this.maxSteps = Math.min(this.maxSteps, this.steps + Math.floor((this.maxSteps - this.steps) / 4));
        this.deadline = Math.min(this.deadline, now() + Math.max(0, this.deadline - now()) / 4);
      },
      // Run `fn` on a quarter of what is left (`shrink`), and give the
      // rest back after it: the file's other scripts and evaluators still
      // have it. Running out of the quarter is running out for `fn` only.
      // (Time spent meanwhile on an allowance that is not this budget's,
      // `endModel`, is not its time: the deadline given back has moved by
      // it too.)
      quarter(fn) {
        const maxSteps = this.maxSteps, deadline = this.deadline, away = this.away;
        this.shrink();
        try { return fn(); } finally {
          this.maxSteps = maxSteps;
          this.deadline = deadline + (this.away - away);
          if (this.spent && (this.kind === 'steps' || this.kind === 'time') && this.steps <= maxSteps && now() <= this.deadline) {
            this.spent = null;
            this.kind = null;
          }
        }
      },
      // The rewrite (writing the script back with what was resolved) has
      // a budget of its own, so a script that spent this one still comes
      // out; it is per file too, shared by every run's rewrite.
      startRewrite() {
        if (!this.rewrite) this.rewrite = { steps: REWRITE_STEPS, ms: REWRITE_MS };
        const r = this.rewrite;
        const rb = makeBudget({ maxSteps: Math.max(1, r.steps), ms: Math.max(1, r.ms), maxMem: this.maxMem, maxOutput: this.maxOutput });
        rb.t0 = now();
        return rb;
      },
      endRewrite(rb) {
        const r = this.rewrite;
        r.steps -= rb.steps;
        r.ms -= now() - rb.t0;
      },
      // The second evaluation of a JScript run (the host model's,
      // jscript-obfuscation.js `run`) has an allowance of its own as
      // well, per file, shared by every run's second evaluation: what it
      // spends is never this budget's, so whatever is evaluated next in
      // the file (another script, a command line this one starts) has
      // what it would have had without it.
      //
      // `startModel` gives the budget one second evaluation runs on, or
      // null when the allowance is spent: the steps and the time the
      // allowance has left (a quarter of them for a script that runs on
      // a quarter of this budget, `quarter`), and for memory what this
      // budget's cap has left now, so the two evaluations together never
      // hold more than the file's cap. Nothing of this budget changes:
      // its steps, its memory, its large strings, a stop, the rewrite's
      // allowance. The rewrite of the layers the second evaluation found
      // draws on what that evaluation left of its own budget.
      // `endModel` takes what it spent off the allowance, and moves this
      // budget's deadline by the time it took (`away`: that time in all,
      // for a caller that holds a clock or a deadline of its own).
      away: 0,
      model: null,
      startModel(quarter) {
        if (!this.model) this.model = { steps: MODEL_STEPS, ms: MODEL_MS };
        const m = this.model;
        if (m.steps < 1 || m.ms < 1) return null;
        const share = quarter ? 4 : 1;
        const mb = makeBudget({
          maxSteps: Math.max(1, Math.floor(m.steps / share)), ms: Math.max(1, m.ms / share),
          maxMem: Math.max(1, this.maxMem - this.mem), maxChurn: Math.max(1, this.maxChurn - this.churned),
          maxString: this.maxString, maxLayers: this.maxLayers, maxOutput: this.maxOutput, maxSource: this.maxSource, maxText: this.maxText, maxRegexCost: this.maxRegexCost,
        });
        mb.t0 = now();
        mb.startRewrite = function () {
          const rb = makeBudget({ maxSteps: Math.max(1, this.maxSteps - this.steps), ms: Math.max(1, this.deadline - now()), maxMem: Math.max(1, this.maxMem - this.mem), maxOutput: this.maxOutput });
          rb.t0 = now();
          return rb;
        };
        mb.endRewrite = function (rb) { this.steps += rb.steps; };
        return mb;
      },
      endModel(mb) {
        this.model.steps -= mb.steps;
        this.spentAway(Math.max(0, now() - mb.t0));
      },
      // Time that went to what only a second evaluation gives (its run,
      // reading what it found): the allowance's, not this budget's.
      spentAway(ms) {
        if (!this.model) this.model = { steps: MODEL_STEPS, ms: MODEL_MS };
        this.model.ms -= ms;
        this.deadline += ms;
        this.away += ms;
      },
    };
    b.deadline = now() + b.ms;
    return b;
  }

  // The rewrite's budget per file.
  const REWRITE_STEPS = 2_000_000;
  const REWRITE_MS = 400;
  // The budget per file of the second evaluations (the host model's).
  const MODEL_STEPS = 5_000_000;
  const MODEL_MS = 1_000;

  // What a value keeps alive where it is stored, in bytes: a string two
  // a character (the worst case: a string with a character past U+00FF is
  // two bytes a character), a partly known string its pieces, bytes their
  // length, an unknown value or a function wrapper a small object. Arrays
  // and objects are counted where they are made and as they grow.
  function sizeOf(v) {
    if (typeof v === 'string') return v.length * 2;
    if (!v || typeof v !== 'object') return 0;
    switch (v.t) {
      // Bytes (a stream's buffer).
      case undefined: return typeof v.byteLength === 'number' ? 64 + v.byteLength : 0;
      case 'part': { let n = 64; for (const x of v.p) if (typeof x === 'string') n += x.length * 2; return n; }
      case 'bytes': return 64 + v.b.length;
      case 'unk': return 32;
      // A function the evaluator makes for a method keeps what it was
      // taken from (`s.indexOf`, `f.bind(null, x)`).
      case 'native': return 128 + (v.extra || 0);
      case 'obj': case 'fn': case 'host': return OBJECT_BYTES;
      case 're': return 1024;
      default: return 0;
    }
  }

  // The host's stack running out (or a built-in refusing an argument):
  // V8 throws a RangeError, SpiderMonkey an InternalError; one made in
  // another realm (a test harness's sandbox) is not `instanceof` this
  // realm's.
  function isStackError(e) {
    return e instanceof RangeError || (!!e && typeof e === 'object' && (e.name === 'RangeError' || e.name === 'InternalError'));
  }

  // `s.lastIndexOf(p, from)`. The engine's own is a plain search, a
  // pattern's length times the text's in the worst case; a long pattern
  // is looked for in the reversed text instead.
  function lastIndex(s, p, from) {
    const n = s.length, m = p.length;
    let f = (from === undefined || Number.isNaN(from)) ? n : Math.max(0, Math.min(Math.trunc(from), n));
    if (m <= 16 || n <= 4096) return s.lastIndexOf(p, f);
    if (m > n) return -1;
    f = Math.min(f, n - m);
    const rev = (x) => x.split('').reverse().join('');
    const j = rev(s).indexOf(rev(p), n - f - m);
    return j < 0 ? -1 : n - j - m;
  }

  // A piece of a longer string. The engine keeps a long piece (13
  // characters or more) as a view of the string it was cut from, which
  // stays alive as long as the piece does: a short piece kept from a
  // megabyte keeps the megabyte. A piece that drops more than a few
  // characters is copied, so what is counted for it is what it holds.
  // (Dropping a few, `Mid(s, 3)` in a loop that eats a string from the
  // front, keeps the view: it holds little more than it is.)
  function own(piece, whole) {
    if (piece.length >= 13 && whole - piece.length > 8) return (piece + '\u0000').slice(0, -1);
    return piece;
  }

  // Text built a piece at a time (a replacement per match, a format
  // string's runs). `s += piece` keeps every piece as a node of its own
  // until the string is read, 32 bytes or more each, and a string a
  // script keeps may never be read: a megabyte built from a million
  // pieces holds 50 MB or more. Here the pieces gather in a short string
  // that is copied flat every 8 K characters or 256 pieces, and the whole
  // is joined flat at the end. `length` is the text's so far.
  class TextBuf {
    constructor() { this.done = []; this.cur = ''; this.k = 0; this.length = 0; }
    add(s) {
      if (!s) return;
      this.cur += s;
      this.length += s.length;
      if (++this.k >= 256 || this.cur.length >= 8192) this.cut();
    }
    cut() {
      if (!this.cur) return;
      this.done.push(this.cur.length >= 13 ? (this.cur + '\u0000').slice(0, -1) : this.cur);
      this.cur = '';
      this.k = 0;
    }
    text() {
      this.cut();
      const t = this.done.length === 1 ? this.done[0] : this.done.join('');
      this.done = [t];
      return t;
    }
  }

  // Bytes counted per token while a program is read: the token list
  // (given back when the parse ends) and the tree built from it (kept),
  // both counted as the tokens are read, since both are alive while the
  // parser runs. Measured: 67 to 75 bytes a token for the list, up to 72
  // for the tree.
  const TOKEN_BYTES = 80;
  const TREE_BYTES = 72;
  // An array slot (an array is counted eight more: the engine's object,
  // and the room a growing array keeps); an object, a function or a scope
  // a function keeps (the engine's object and its property map).
  const SLOT_BYTES = 16;
  const OBJECT_BYTES = 256;

  // The host stack: expressions inside calls inside expressions nest
  // the evaluator's own calls. Each expression, each call (twice) and
  // each statement that holds statements counts one; past MAX_NEST a
  // value is unknown. V8 with its default stack (about 1 MB, the page's
  // thread and Node's) runs out at 1 000 to 3 000 by the heaviest
  // nestings measured (a Select Case in Select Case inside recursion is
  // the worst): half of that. Should a smaller stack run out first, the
  // call it ran out in is unknown (`isStackError`).
  const MAX_NEST = 500;

  // ── Regular expressions a script supplies ──
  //
  // Shared by the evaluators (JScript's RegExp, PowerShell's -replace /
  // -split / -match / [regex]::, translated from .NET first).
  //
  // The engine backtracks: on a subject of n characters a call may try
  // every start position, and from each, every way the pattern can match
  // there. `regexShape` reads the pattern for what bounds that:
  //
  //   ways   — the ways one start can be matched, without the unbounded
  //            quantifier: the product over the pattern of its choice
  //            points (`{a,b}` gives b − a + 1, `?` two, a group or the
  //            pattern its alternatives, summed);
  //   width  — the most characters one way reads: the pattern's atoms,
  //            with fixed and bounded counts (`a{9999}` is 9 999);
  //   one unbounded quantifier at most (`*`, `+`, `{n,}`), on one
  //            character or class, which can take up to n characters and
  //            give each back.
  //
  // A quantified group, a back-reference and look-around are refused
  // (their cost has no such bound). `regexCost` is then the worst for a
  // subject of n characters:
  //
  //   starts × ways × (width + 1) × ((n + 1) / 4 when there is an
  //   unbounded quantifier that may have to give characters back)
  //
  // (giving a character back and trying the rest costs the engine about a
  // quarter of reading one with a counted repeat, `\S{900}`, measured)
  // where starts is n + 1, or one for a pattern anchored at `^` (without
  // the `m` flag) or sticky (one call at one place: not `split`). An unbounded quantifier that never gives
  // back is one at the end of the pattern (`/=+/`), or `\w+` followed by
  // `\b` (`/\b\w+\b/`, the packer's): once it has taken all it can,
  // the rest matches; it costs the run it reads, once (a global search
  // goes on after the match).
  // A `{` at `at`, read as V8 reads it: `{a}`, `{a,}` or `{a,b}` with no
  // space is a quantifier (any digit count; anywhere but after an atom it
  // is a syntax error), and anything else is the character `{`. Only the
  // forms read exactly here come back as `{ q: [a, b], end }`: a count of
  // more than seven digits, `{,b}`, `{}`, a space or a second comma
  // inside, would be read differently by one engine or the other (.NET's
  // translation passes braces through), so they come back as `BRACE_BAD`
  // and the pattern is refused. Otherwise null: the character `{`.
  const BRACE_BAD = { bad: true };
  function braceAt(src, at) {
    let j = at + 1;
    const n = src.length;
    while (j < n && /[\d\s,]/.test(src[j])) j++; /* safeRegex: builtin */
    if (src[j] !== '}') return null;
    const m = /^\{(\d{1,7})(,(\d{0,7}))?\}$/.exec(src.slice(at, j + 1)); /* safeRegex: builtin */
    if (!m) return BRACE_BAD;
    const a = +m[1], b = m[2] === undefined ? a : m[3] === '' ? Infinity : +m[3];
    if (b < a) return BRACE_BAD;
    return { q: [a, b], end: j + 1 };
  }

  function regexShape(src, flags) {
    const n = src.length;
    const unicode = flags.includes('u');
    const CAP = 1e18;
    let i = 0;
    // A quantifier `{…}` at i: [a, b], BRACE_BAD, or null (then `{` is a
    // character).
    const brace = () => {
      const r = braceAt(src, i);
      if (!r || r === BRACE_BAD) return r;
      i = r.end;
      return r.q;
    };
    const ONE = { kind: 'char', w: 1, ways: 1, unb: 0 };
    const atom = (depth) => {
      const c = src[i];
      if (c === '(') {
        i++;
        if (src[i] === '?') { if (src[i + 1] !== ':') return null; i += 2; }
        if (depth >= 16) return null;
        const g = alt(depth + 1);
        if (!g || src[i] !== ')') return null;
        i++;
        return { kind: 'group', w: g.w, ways: g.ways, unb: g.unb };
      }
      if (c === '[') {
        i++;
        while (i < n && src[i] !== ']') i += src[i] === '\\' ? 2 : 1;
        if (i >= n) return null;
        i++;
        return ONE;
      }
      if (c === '\\') {
        const d = src[i + 1];
        if (d === undefined) return null;
        if (/[1-9k]/.test(d)) return null;
        i += 2;
        if (d === 'b' || d === 'B') return { kind: 'assert', w: 0, ways: 1, unb: 0, ch: d };
        if (d === 'w') return { kind: 'class', w: 1, ways: 1, unb: 0, word: true };
        if (d === 'u' && src[i] === '{' && unicode) { const e = src.indexOf('}', i); if (e < 0) return null; i = e + 1; }
        // A Unicode property (`\p{L}`) is read character by character
        // through tables, many times slower than a class: refused.
        else if ((d === 'p' || d === 'P') && unicode) return null;
        return ONE;
      }
      if (c === '^' || c === '$') { i++; return { kind: 'assert', w: 0, ways: 1, unb: 0, ch: c }; }
      if (c === '*' || c === '+' || c === '?') return null;
      if (c === '{' && braceAt(src, i)) return null;
      i++;
      return ONE;
    };
    const seq = (depth) => {
      let ways = 1, w = 0, unb = 0;
      const terms = [];
      while (i < n && src[i] !== '|' && src[i] !== ')') {
        const a = atom(depth);
        if (!a) return null;
        let q = null;
        const c = src[i];
        if (c === '*') { q = [0, Infinity]; i++; } else if (c === '+') { q = [1, Infinity]; i++; } else if (c === '?') { q = [0, 1]; i++; } else if (c === '{') q = brace();
        if (q === BRACE_BAD) return null;
        let lazy = false;
        if (q) {
          if (src[i] === '?') { lazy = true; i++; }
          if (a.kind === 'group' || a.kind === 'assert' || q[1] < q[0]) return null;
          if (q[1] === Infinity) { unb++; w += q[0]; } else { ways = Math.min(CAP, ways * (q[1] - q[0] + 1)); w += q[1]; }
        } else {
          ways = Math.min(CAP, ways * a.ways);
          w += a.w;
          unb += a.unb;
        }
        terms.push({ a, q, lazy });
      }
      return { ways, w, unb, terms };
    };
    const alt = (depth) => {
      const alts = [];
      for (;;) {
        const sq = seq(depth);
        if (!sq) return null;
        alts.push(sq);
        if (src[i] !== '|') break;
        i++;
      }
      let ways = 0, w = 0, unb = 0;
      for (const sq of alts) { ways = Math.min(CAP, ways + sq.ways); w = Math.max(w, sq.w); unb += sq.unb; }
      return { ways, w, unb, alts };
    };
    const top = alt(0);
    if (!top || i !== n || top.unb > 1) return null;
    const caret = !flags.includes('m') && top.alts.every(sq => sq.terms.length && sq.terms[0].a.kind === 'assert' && sq.terms[0].a.ch === '^');
    const anchored = flags.includes('y') || caret;
    let tail = false;
    if (top.unb === 1 && top.alts.length === 1) {
      const terms = top.alts[0].terms;
      const k = terms.findIndex(t => t.q && t.q[1] === Infinity);
      if (k >= 0 && !terms[k].lazy) {
        const rest = terms.slice(k + 1);
        tail = rest.length === 0 || (rest.length === 1 && !rest[0].q && rest[0].a.kind === 'assert' && rest[0].a.ch === 'b' && terms[k].a.word === true);
      }
    }
    return { ways: top.ways, w: top.w, unb: top.unb, anchored, caret, tail };
  }

  // (`many`: a call that tries every start itself, whatever the flags:
  // `split` makes its own sticky copy and moves it along the subject;
  // only `^` keeps each try short.)
  function regexCost(sh, n, many) {
    const starts = (many ? sh.caret : sh.anchored) ? 1 : n + 1;
    const per = sh.ways * (sh.w + 1) * (sh.unb && !sh.tail ? (n + 1) / 4 : 1);
    return starts * per + (sh.unb ? n : 0);
  }

  // ── A pattern with more than one unbounded quantifier ──
  //
  // `regexShape` refuses it: how its quantifiers share the subject has no
  // small bound in general (`a*a*a*b` on n `a`s tries about n³ / 6
  // ways). On a given subject it may still be cheap: a check that a
  // function's own text is still one line (a word, spaces, parentheses, a
  // brace, a quoted string: seven unbounded quantifiers) tries a few
  // hundred. `regexTree` reads such a pattern (the same subset as
  // `regexShape`: no quantified group, back-reference, look-around or
  // `u` flag) and `regexWays` counts, on the subject, every step the
  // backtracking engine could take: from every start, every count of
  // every quantifier, every alternative, as if no match ever ended the
  // search. The engine takes no more (it stops at a match, and skips
  // starts a match covered), so a call runs only when that count is
  // under a cap. Where a character's test is not read exactly here (a
  // case-insensitive test on a character past ASCII, a class with an
  // octal escape), it is taken to match: more ways counted, never fewer.
  const RE_LINE = (c) => c === 10 || c === 13 || c === 0x2028 || c === 0x2029;
  const RE_W = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
  const RE_D = (c) => c >= 48 && c <= 57;
  const RE_S = (c) => c === 9 || c === 10 || c === 11 || c === 12 || c === 13 || c === 32 || c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
  const RE_ANY = () => true;
  const RE_TERMS = 256;

  function regexTree(src, flags) {
    if (flags.includes('u') || src.length > 512) return null;
    const ic = flags.includes('i'), dotAll = flags.includes('s'), multi = flags.includes('m');
    const n = src.length;
    let i = 0, terms = 0;
    const lower = (x) => (x >= 65 && x <= 90 ? x + 32 : x);
    // One character `k`; case-insensitive: its other case, and anything
    // past ASCII (not read here: taken to match).
    const one = (k) => (ic ? (c) => c === k || c > 127 || k > 127 || lower(c) === lower(k) : (c) => c === k);
    const hex = (at, len) => { const t = src.substr(at, len); return t.length === len && /^[0-9a-fA-F]+$/.test(t) ? parseInt(t, 16) : -1; };
    // An escape at `i` (past the backslash) that stands for one character
    // in a class or out of one: its code, or -1.
    const escChar = (inClass) => {
      const d = src[i];
      const simple = { n: 10, r: 13, t: 9, v: 11, f: 12 };
      if (d in simple) { i++; return simple[d]; }
      if (inClass && d === 'b') { i++; return 8; }
      if (d === '0' && !RE_D(src.charCodeAt(i + 1))) { i++; return 0; }
      if (d === 'x') { const h = hex(i + 1, 2); if (h >= 0) { i += 3; return h; } i++; return 120; }
      if (d === 'u') { const h = hex(i + 1, 4); if (h >= 0) { i += 5; return h; } i++; return 117; }
      if (d === 'c') {
        const x = src.charCodeAt(i + 1);
        if ((x >= 65 && x <= 90) || (x >= 97 && x <= 122)) { i += 2; return x % 32; }
        return -1;
      }
      if (RE_D(src.charCodeAt(i))) return -1;
      i++;
      return d.charCodeAt(0);
    };
    const klass = () => {
      // At `[`.
      i++;
      let neg = false;
      if (src[i] === '^') { neg = true; i++; }
      const items = [];
      let loose = false;
      const item = () => {
        if (src[i] === '\\') {
          const d = src[i + 1];
          if (d === undefined) return null;
          const k = { d: RE_D, w: RE_W, s: RE_S }[d.toLowerCase()];
          if (k && 'dwsDWS'.includes(d)) { i += 2; return { f: d === d.toLowerCase() ? k : (c) => !k(c) }; }
          i++;
          const c = escChar(true);
          if (c < 0) { loose = true; i++; return { c: -1 }; }
          return { c };
        }
        return { c: src.charCodeAt(i++) };
      };
      while (i < n && src[i] !== ']') {
        const a = item();
        if (!a) return null;
        if (src[i] === '-' && i + 1 < n && src[i + 1] !== ']') {
          i++;
          const b = item();
          if (!b) return null;
          if (a.f || b.f) { items.push(a, { c: 45 }, b); continue; }
          if (a.c < 0 || b.c < 0) { loose = true; continue; }
          if (a.c > b.c) return null;
          items.push({ lo: a.c, hi: b.c });
          continue;
        }
        items.push(a);
      }
      if (i >= n) return null;
      i++;
      if (loose) return RE_ANY;
      const has = (c) => {
        for (const x of items) {
          if (x.f ? x.f(c) : x.lo !== undefined ? c >= x.lo && c <= x.hi : c === x.c) return true;
        }
        return false;
      };
      const test = ic ? (c) => has(c) || (c >= 65 && c <= 90 && has(c + 32)) || (c >= 97 && c <= 122 && has(c - 32)) : has;
      return ic ? (c) => c > 127 || test(c) !== neg : (c) => test(c) !== neg;
    };
    const brace = () => {
      const r = braceAt(src, i);
      if (!r || r === BRACE_BAD) return r;
      i = r.end;
      return r.q;
    };
    const atom = (depth) => {
      const c = src[i];
      if (c === '(') {
        i++;
        if (src[i] === '?') { if (src[i + 1] !== ':') return null; i += 2; }
        if (depth >= 16) return null;
        const g = alt(depth + 1);
        if (!g || src[i] !== ')') return null;
        i++;
        return { k: 'grp', alts: g };
      }
      if (c === '[') { const f = klass(); return f ? { k: 'ch', f } : null; }
      if (c === '.') { i++; return { k: 'ch', f: dotAll ? RE_ANY : (x) => !RE_LINE(x) }; }
      if (c === '^') { i++; return { k: 'as', f: (s, p) => p === 0 || (multi && RE_LINE(s.charCodeAt(p - 1))) }; }
      if (c === '$') { i++; return { k: 'as', f: (s, p) => p === s.length || (multi && RE_LINE(s.charCodeAt(p))) }; }
      if (c === '\\') {
        const d = src[i + 1];
        if (d === undefined || /[1-9k]/.test(d)) return null;
        const k = { d: RE_D, w: RE_W, s: RE_S }[d.toLowerCase()];
        if (k && 'dwsDWS'.includes(d)) { i += 2; return { k: 'ch', f: d === d.toLowerCase() ? k : (x) => !k(x) }; }
        if (d === 'b' || d === 'B') {
          i += 2;
          const neg = d === 'B';
          return { k: 'as', f: (s, p) => ((p > 0 && RE_W(s.charCodeAt(p - 1))) !== (p < s.length && RE_W(s.charCodeAt(p)))) !== neg };
        }
        i++;
        const x = escChar(false);
        if (x < 0) return null;
        return { k: 'ch', f: one(x) };
      }
      if (c === '*' || c === '+' || c === '?' || c === ')' || c === '|') return null;
      if (c === '{' && braceAt(src, i)) return null;
      i++;
      return { k: 'ch', f: one(c.charCodeAt(0)) };
    };
    const seq = (depth) => {
      const out = [];
      while (i < n && src[i] !== '|' && src[i] !== ')') {
        const a = atom(depth);
        if (!a || ++terms > RE_TERMS) return null;
        let q = null;
        const c = src[i];
        if (c === '*') { q = [0, Infinity]; i++; } else if (c === '+') { q = [1, Infinity]; i++; } else if (c === '?') { q = [0, 1]; i++; } else if (c === '{') q = brace();
        if (q === BRACE_BAD) return null;
        if (q) {
          if (src[i] === '?') i++;
          if (a.k !== 'ch' || q[1] < q[0]) return null;
        }
        out.push({ a, q });
      }
      return out;
    };
    const alt = (depth) => {
      const out = [];
      for (;;) {
        const sq = seq(depth);
        if (!sq) return null;
        out.push(sq);
        if (src[i] !== '|') break;
        i++;
      }
      return out;
    };
    const top = alt(0);
    if (!top || i !== n) return null;
    return { alts: top };
  }

  // The steps the engine could take on `s` (see `regexTree`), or Infinity
  // past `cap`.
  function regexWays(tree, s, cap) {
    const n = s.length;
    let count = 0;
    const OVER = { over: true };
    const walk = (terms, ti, p, k) => {
      if (++count > cap) throw OVER;
      if (ti === terms.length) { if (k) k(p); return; }
      const { a, q } = terms[ti];
      if (a.k === 'as') { if (a.f(s, p)) walk(terms, ti + 1, p, k); return; }
      if (a.k === 'grp') { for (const sq of a.alts) walk(sq, 0, p, (p2) => walk(terms, ti + 1, p2, k)); return; }
      if (!q) { if (p < n && a.f(s.charCodeAt(p))) walk(terms, ti + 1, p + 1, k); return; }
      let run = 0;
      while (run < q[1] && p + run < n && a.f(s.charCodeAt(p + run))) run++;
      count += run;
      for (let c = q[0]; c <= run; c++) walk(terms, ti + 1, p + c, k);
    };
    try {
      for (let st = 0; st <= n; st++) for (const sq of tree.alts) walk(sq, 0, st, null);
    } catch (e) {
      // (Past the cap, or the host's stack: not counted, so not run.)
      return Infinity;
    }
    return count;
  }

  // Names of the things a dropper hides: shells and LOLBins, the COM
  // objects scripts download, write and run with, download cradles. One
  // that appears in what the script built and nowhere in its source is
  // what the obfuscation was for. The weak ones are also ordinary words
  // or feature tests (`curl` in a word list, a library probing for
  // `ActiveXObject`): they count in pairs, or beside a strong one or an
  // indicator.
  const KEYWORDS = /\b(?:powershell|pwsh|cmd\.exe|cmd\s+\/[ck]\b|wscript\.shell|shell\.application|wscript\.exe|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|wmic|winmgmts|win32_process|msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest|adodb\.stream|scripting\.filesystemobject|urldownloadtofile|downloadstring|downloadfile|invoke-expression|invoke-webrequest|frombase64string|new-object|start-process|iex|curl|wget|regwrite|shellexecute|activexobject|child_process)\b/gi; /* safeRegex: builtin */
  const WEAK = new Set(['iex', 'curl', 'wget', 'new-object', 'start-process', 'regwrite', 'activexobject', 'cscript', 'shellexecute']);

  function keywordsIn(s) {
    const out = new Set();
    if (!s) return out;
    KEYWORDS.lastIndex = 0;
    // Every match is read (a source with thousands of `New-Object` still
    // has its `PowerShell` counted); the scan is linear.
    let m, n = 0;
    while ((m = KEYWORDS.exec(s)) !== null && n++ < 1 << 20) out.add(m[0].toLowerCase().replace(/\s+/g, ' '));
    return out;
  }

  // The part of an indicator that names it: a URL's host, else the value.
  function iocCore(v) {
    const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#:\s]+)/i.exec(v) || /^\\\\([^\\/\s]+)/.exec(v);
    return (m ? m[1] : v).toLowerCase();
  }

  // What a text an evaluator handed on shows where what is not known
  // begins: a command line from the known start of a string known in
  // part runs on into it (jscript-obfuscation.js, `notePieces`). The
  // evaluators never read it: they are told where it stands (`marks`,
  // positions in a text), and it is written only into the text a finding
  // shows. A script that writes these characters itself writes text.
  const MARK = '\u27E8unresolved\u27E9';

  // Is `value`, an indicator read out of `text`, cut by what is not known:
  // does each place it is written in `text` run on into one of `marks`
  // (positions in `text` where Loupe put what is not known), with no
  // white space or quote between (`iwr http://dl.exa` + unknown)? Such a
  // value is not an indicator. Without marks nothing is cut: a bracket
  // the script wrote is text. (Nothing follows a mark in a text handed
  // on, so only what runs into one is asked about.)
  // (The text in lower case is kept for the next call: a text with many
  // indicators is asked about each.)
  // A URL whose host is closed in what is known (a `/`, `?` or `#` after
  // it) is that URL as far as it is known: what is not known can change
  // its path or its query, not where it points
  // (`iwr http://dl.example.invalid/a.php?id=` + unknown). It is kept; one
  // that runs into what is not known inside its host is not.
  const HOST_CLOSED = /^[a-z][a-z0-9+.-]{0,31}:\/\/[^/?#\s]{1,255}[/?#]/i;
  let cutText = null, cutLow = null;
  function cutAtPlaceholder(text, value, marks) {
    if (!value || !marks || !marks.length) return false;
    if (HOST_CLOSED.test(value)) return false;
    if (text !== cutText) { cutText = text; cutLow = text.toLowerCase(); }
    const t = cutLow, v = value.toLowerCase();
    let i = t.indexOf(v), found = false, n = 0;
    while (i >= 0 && n++ < 4096) {
      // (Where a letter or a digit follows, it is part of a longer one:
      // `http://dl.exa` in `http://dl.example.invalid`.)
      if (!/[a-z0-9]/.test(t[i + v.length] || '')) {
        found = true;
        if (!runsIntoMark(t, i + v.length, marks)) return false;
      }
      i = t.indexOf(v, i + 1);
    }
    return found;
  }
  // Does the word at `at` in `t` run on into a mark (64 characters at
  // most, none of them white space or a quote)?
  function runsIntoMark(t, at, marks) {
    for (const m of marks) {
      if (m < at || m - at > 64) continue;
      if (!/[\s"'`<>]/.test(t.slice(at, m))) return true;
    }
    return false;
  }
  // `text` with the word that runs into each of `marks` taken out (and
  // the mark itself, when written): its words are what is known of it,
  // read for what they say. A word cut short by what is not known is
  // not one (`iex` of `iex…plore`).
  function knownWords(text, marks) {
    if (!marks || !marks.length) return text;
    let out = '', from = 0;
    for (const m of marks.slice().sort((a, b) => a - b)) {
      if (m < from || m > text.length) continue;
      let j = m;
      while (j > from && j > m - 64 && !/[\s"'`<>]/.test(text[j - 1])) j--;
      out += text.slice(from, j);
      from = text.startsWith(MARK, m) ? m + MARK.length : m;
    }
    return out + text.slice(from);
  }

  // Mostly printable text (tab, line breaks and anything from space up,
  // bar DEL and the C1 controls).
  function isText(s) {
    const n = Math.min(s.length, 4096);
    if (!n) return false;
    let bad = 0;
    for (let i = 0; i < n; i++) {
      const c = s.charCodeAt(i);
      if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || (c >= 127 && c < 160) || c === 0xFFFD) bad++;
    }
    return bad <= n * 0.05;
  }

  // A test for "may `t` be in `src`" (lower-cased both) by its pieces of
  // eight characters: a piece of `t` that is nowhere in `src` says it is
  // not; all of them there says it may be. Null for a short source, where
  // a search is as cheap. Two megabytes of bits, made once per call.
  function gramFilter(src) {
    if (src.length < 65536) return null;
    const BITS = 1 << 24, MASK = BITS - 1;
    const set = new Uint8Array(BITS >>> 3);
    const hash = (x, i) => {
      let h = 7;
      for (let k = 0; k < 8; k++) h = ((h << 5) - h + x.charCodeAt(i + k)) | 0;
      h ^= h >>> 13;
      return (h >>> 0) & MASK;
    };
    for (let i = 0; i + 8 <= src.length; i++) { const x = hash(src, i); set[x >>> 3] |= 1 << (x & 7); }
    return (t) => {
      for (let i = 0; i + 8 <= t.length; i++) { const x = hash(t, i); if (!(set[x >>> 3] & (1 << (x & 7)))) return false; }
      return true;
    };
  }

  // Strong keywords, or two weak ones.
  function telling(kws) {
    let weak = 0;
    for (const k of kws) { if (!WEAK.has(k)) return true; weak++; }
    return weak >= 2;
  }

  // How much of a script is code: its characters outside string literals
  // and comments, a run of white space counted as one (`code`, about the
  // size of the script minified), and how much sits in
  // string literals (`literal`, the longest `longest`). A small decoder
  // over a large literal, or a dropper padded with comments or blank
  // lines, is not a large program; the size rules count code. The quotes
  // and comments are read simply (`lang`: 'js', 'ps' or 'vbs'; a regular
  // expression literal counts as code), which is enough for a size.
  function codeSize(text, lang) {
    if (lang === 'js') return jsCodeSize(text);
    const n = text.length;
    let code = 0, literal = 0, longest = 0, i = 0;
    const lit = (len) => { literal += len; if (len > longest) longest = len; };
    // To the end of the line.
    const eol = (from) => { const e = text.indexOf('\n', from); return e < 0 ? n : e; };
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c <= 32) { if (i > 0 && text.charCodeAt(i - 1) > 32) code++; i++; continue; }
      if (lang === 'ps') {
        if (c === 35) { i = eol(i); continue; }
        if (c === 60 && text.charCodeAt(i + 1) === 35) { const e = text.indexOf('#>', i + 2); i = e < 0 ? n : e + 2; continue; }
        if (c === 64 && (text.charCodeAt(i + 1) === 34 || text.charCodeAt(i + 1) === 39) && (text.charCodeAt(i + 2) === 10 || text.charCodeAt(i + 2) === 13)) {
          const q = text[i + 1];
          const e = text.indexOf('\n' + q + '@', i + 2);
          const end = e < 0 ? n : e + 3;
          lit(end - i);
          code++;
          i = end;
          continue;
        }
        if (c === 34 || c === 39) {
          let j = i + 1;
          while (j < n) {
            const d = text.charCodeAt(j);
            if (d === c) { if (text.charCodeAt(j + 1) === c) { j += 2; continue; } break; }
            if (d === 96 && c === 34) { j += 2; continue; }
            j++;
          }
          lit(j - i - 1);
          code++;
          i = j + 1;
          continue;
        }
      } else {
        if (c === 39) { i = eol(i); continue; }
        if (c === 34) {
          let j = i + 1;
          while (j < n) {
            const d = text.charCodeAt(j);
            if (d === 34) { if (text.charCodeAt(j + 1) === 34) { j += 2; continue; } break; }
            if (d === 10) break;
            j++;
          }
          lit(j - i - 1);
          code++;
          i = j + 1;
          continue;
        }
      }
      code++;
      i++;
    }
    return { code, literal, longest };
  }

  // JavaScript's, read as its lexer reads it: a `/` after a value is
  // division, elsewhere a regular expression (code) or a comment; a
  // template's `${…}` is code again, to its matching brace.
  const JS_REGEX_AFTER = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
  function jsCodeSize(text) {
    const n = text.length;
    let code = 0, literal = 0, longest = 0, i = 0;
    // What came last: a value (a `/` after it divides), or not.
    let value = false;
    // Open `${`: the brace depth each one started at.
    const tpl = [];
    let depth = 0;
    const lit = (len) => { literal += len; if (len > longest) longest = len; };
    // A template's text from `from` (after a backtick or a `}` that closed
    // its `${`): to its end, or into a `${`.
    const template = (from) => {
      let j = from;
      while (j < n) {
        const d = text.charCodeAt(j);
        if (d === 96) { lit(j - from); value = true; return j + 1; }
        if (d === 92) { j += 2; continue; }
        if (d === 36 && text.charCodeAt(j + 1) === 123) { lit(j - from); tpl.push(depth); depth++; value = false; return j + 2; }
        j++;
      }
      lit(n - from);
      return n;
    };
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c <= 32) { if (i > 0 && text.charCodeAt(i - 1) > 32) code++; i++; continue; }
      if (c === 47) {
        const d = text.charCodeAt(i + 1);
        if (d === 47) { const e = text.indexOf('\n', i); i = e < 0 ? n : e; continue; }
        if (d === 42) { const e = text.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; continue; }
        if (!value) {
          // A regular expression literal: code, to its closing slash.
          let j = i + 1, cls = false;
          while (j < n) {
            const e = text.charCodeAt(j);
            if (e === 10) break;
            if (e === 92) { j += 2; continue; }
            if (e === 91) cls = true;
            else if (e === 93) cls = false;
            else if (e === 47 && !cls) break;
            j++;
          }
          code += j + 1 - i;
          i = j + 1;
          value = true;
          continue;
        }
        code++; i++; value = false;
        continue;
      }
      if (c === 34 || c === 39) {
        let j = i + 1;
        while (j < n) {
          const d = text.charCodeAt(j);
          if (d === c || d === 10) break;
          if (d === 92) { j += 2; continue; }
          j++;
        }
        lit(j - i - 1);
        code++;
        i = j + 1;
        value = true;
        continue;
      }
      if (c === 96) { code++; i = template(i + 1); continue; }
      if (c === 123) { depth++; code++; i++; value = false; continue; }
      if (c === 125) {
        if (tpl.length && tpl[tpl.length - 1] === depth - 1) { tpl.pop(); depth--; code++; i = template(i + 1); continue; }
        depth = Math.max(0, depth - 1);
        code++; i++; value = true;
        continue;
      }
      if (c === 41 || c === 93) { code++; i++; value = true; continue; }
      // A word or a number: a value, unless it is a keyword after which an
      // expression starts.
      if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 36 || c === 95 || c >= 128) {
        let j = i + 1;
        while (j < n) {
          const d = text.charCodeAt(j);
          if ((d >= 48 && d <= 57) || (d >= 65 && d <= 90) || (d >= 97 && d <= 122) || d === 36 || d === 95 || d >= 128 || d === 46 && c >= 48 && c <= 57) j++;
          else break;
        }
        code += j - i;
        value = !(j - i <= 10 && JS_REGEX_AFTER.has(text.slice(i, j)));
        i = j;
        continue;
      }
      code++; i++; value = false;
    }
    return { code, literal, longest };
  }

  // The shapes of a script that may hide something: running a string,
  // the host objects droppers use, obfuscator names. A script over LARGE
  // runs only with one of them, and on a quarter of the budget.
  const SHAPES = {
    js: /\beval\s*\(|\bFunction\s*\(|\bActiveXObject\b|\bWScript\.|\bdocument\.write\s*\(|\bexecScript\b|\b_0x[0-9a-f]{4,}\b/,
    ps: /\b(?:iex|invoke-expression|frombase64string|scriptblock\]::create|invokescript|-bxor|-encodedcommand|set-alias|new-alias)\b|\[char\]\s*[\d$]|`[a-z]`[a-z]|&\s*\(\s*(?:\(\s*)?-join\b|&\s*\(\s*\$|\.\s*\(\s*\$/i,
    vbs: /\b(?:execute|executeglobal|eval)\b|\bchrw?\$?\s*\(\s*\d|\bcreateobject\b/i,
  };
  // A script stopped or skipped says so (`_scriptEvalNote`) when it shows
  // what libraries do not: Windows Script Host objects or obfuscator.io's
  // names (JavaScript; `eval`, `Function`, an XMLHTTP fallback, templates
  // compiled with `new Function` and long literals are all common in
  // libraries), running a built string or decoding Base64 (PowerShell),
  // Execute in a script that is VBScript (SQL has EXECUTE too). A library
  // stopped or skipped is quiet.
  const TELLS = {
    js: /\bWScript\.|\bADODB\.Stream\b|\bScripting\.FileSystemObject\b/i,
    ps: /\b(?:iex|invoke-expression|frombase64string|scriptblock\]::create|invokescript|-bxor|-encodedcommand)\b|\[char\]\s*[\d$]|&\s*\(\s*(?:\(\s*)?-join\b/i,
    vbs: /\bexecute(?:global)?\b/i,
  };
  const VBS_WORDS = /\b(?:dim|wscript|createobject|end\s+sub|end\s+function)\b/i;
  const OBFUSCATOR_NAME = /\b_0x[0-9a-f]{4,}\b/g; /* safeRegex: builtin */
  // What runs or fetches what a script built (JavaScript): the WSH
  // objects that run commands or fetch (XMLHTTP outside a page),
  // `.Run(` / `.Exec(`, Node's
  // `child_process` with one of its runners, or
  // obfuscator.io names (`sinks`); and in a page, `eval` or
  // `document.write` of a string glued from a literal and something else
  // (`pageSinks`; libraries' `new Function(code)` template compilers
  // are left out). A
  // stop is noted for either, a loop cut short only for the first: a
  // script that only prints, counts or reads files is not noted. (The
  // code is read case-sensitively, the ProgIDs are not.)
  const SINKS_JS_CODE = /\.(?:Run|Exec|ShellExecute)\s*\(/;
  const SINKS_NODE = /\brequire\s*\(\s*['"](?:node:)?child_process['"]\s*\)/;
  const SINKS_NODE_RUN = /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(/;
  const SINKS_JS_PROGID = /\bWScript\.Shell\b|\bShell\.Application\b|\bWinHttp\.WinHttpRequest\b|\bADODB\.Stream\b/i;
  // (XMLHTTP in a page is a library's fallback for old browsers, jQuery
  // 1.x's among them: a sink outside a page only.)
  const SINKS_XMLHTTP = /\b(?:MSXML2|Microsoft)\.(?:Server)?XMLHTTP\b/i;
  const PAGE_WORDS = /\b(?:document|window)\s*\./;
  const PAGE_SINKS = /\b(?:eval|execScript|document\.write(?:ln)?)\s*\(\s*(?:'[^'\n]{0,4096}'|"[^"\n]{0,4096}")\s*\+/;
  function pageSinks(text) {
    return PAGE_SINKS.test(text.length > 4194304 ? text.slice(0, 4194304) : text);
  }
  function sinks(text, lang) {
    if (lang !== 'js') return hides(text, lang);
    const t = text.length > 4194304 ? text.slice(0, 4194304) : text;
    if (SINKS_JS_CODE.test(t) || SINKS_JS_PROGID.test(t)) return true;
    if (SINKS_XMLHTTP.test(t) && !PAGE_WORDS.test(t)) return true;
    if (SINKS_NODE.test(t) && SINKS_NODE_RUN.test(t)) return true;
    OBFUSCATOR_NAME.lastIndex = 0;
    let n = 0;
    while (OBFUSCATOR_NAME.exec(t) && ++n < 5);
    return n >= 5;
  }

  function hides(text, lang) {
    const t = text.length > 4194304 ? text.slice(0, 4194304) : text;
    if ((TELLS[lang] || TELLS.js).test(t)) return lang !== 'vbs' || VBS_WORDS.test(t);
    if (lang !== 'js') return false;
    OBFUSCATOR_NAME.lastIndex = 0;
    let n = 0;
    while (OBFUSCATOR_NAME.exec(t) && ++n < 5);
    return n >= 5;
  }

  // ── What a script reaches outside itself, and what it would need ──
  //
  // An evaluator's model of its host (jscript-obfuscation.js: Windows
  // Script Host's objects) records, as the script runs, each call that
  // reaches outside the script (an effect) and each value only the
  // outside has (a need), in one `World` per run:
  //
  //   effects  [{ kind, api, args, at, layer, when }]
  //            kind: net | exec | write | read | registry | load | env;
  //            args: text as resolved, a part not known written `…` or
  //            by what it stands for (`%TEMP%`), its places in `marks`
  //            ([start, end] pairs); at: the call's offset in the code
  //            it is in, `layer` how many layers (`eval`) deep it is;
  //            when: 'reached' (the evaluation followed the script to
  //            it, whatever conditions lie on the way) or 'uncalled' (in
  //            a function nothing was seen to call, run once with its
  //            arguments not known).
  //            An effect a need reached says so (`from`: need ids); a
  //            file written says what it holds (`content`).
  //   needs    [{ id, kind, ask, usedBy: [{ sink, how, as, file, by,
  //            line, ext, verb, uncalled, effect }] }]
  //            kind: net (the answer to a request) | file (a file the
  //            script did not write) | env | registry; ask: what to get,
  //            written so a person can get it (`GET http://…`, `file
  //            C:\x`, `env TEMP`); usedBy: where its value went, as far
  //            as the run followed it (`exec`, `eval`, `write`, `net`,
  //            `registry`), `how` it got there (below), and for a command
  //            line `as` what (`World.run`: its program, a file it
  //            starts, a file whose path its line contains, or in its
  //            line). Past NEEDS_MAX of a kind, one need of that kind
  //            stands for the rest (`unlisted`, `count`).
  //
  // A value not known carries where it came from (`origins`, a few at
  // most): a need, an environment variable, a file the script names, a
  // random name. Each origin says how the value holds it (`q`):
  //
  //   raw   the value itself: moved, joined to other text, saved and
  //         read back;
  //   dec   computed from it by what the evaluator followed (a decoder
  //         loop, `replace`, `split`): "decoded by this script";
  //   comp  computed from it through what the evaluator could not follow
  //         (a function it does not know, an array whose shape it lost):
  //         "a value this script computes from …";
  //   dep   a value that only depends on it, not its content: its length,
  //         a comparison, a number read from it put into text, one of a
  //         few fixed values it chose. Never a statement.
  //
  // and whether the value is that one or may be another (`may`: one of
  // the values a branch left, an answer read before it was known to
  // have come), which only says which value a part not known is
  // (`label`, `idKey`). When such a value reaches a sink that runs it
  // (`statements`), the run says so: "the answer to `GET …` is decoded
  // by this script and run as code". A statement is made only where the
  // value was followed from the request to the sink, from the origins
  // that carry its content. It reports what the evaluation followed: it
  // does not grade how certain that flow is (the conditions on the way
  // are not judged, calls are taken to succeed).
  //
  // The files the script writes are kept by the evaluator as its
  // variables are (`fs`: a branch that may not run writes a file that
  // may be there; two that write it differently leave it one of the
  // two), by the path text the script wrote (`key`: nothing of how
  // Windows resolves a path). What they hold is known through the calls
  // the model follows (FileSystemObject, ADODB.Stream, the text
  // streams): a delete, a move, a rename or a write acts on them; one
  // at a path that cannot be told apart from a file's (a part not known)
  // may have acted on that file (`alikeKeys`). What a call the model
  // does not follow, or a program the script starts, does to them is
  // not judged.
  //
  // Everything here is the script's data. Each kind of thing kept has a
  // cap of its own (effects of a kind, needs of a kind, origins of a
  // kind, files, the text of each kind); what is past one is counted
  // (`more`) and, for needs and files, still stands for what it is (an
  // answer that is not listed, a file that is not listed), so a cap never
  // turns a followed flow into silence. Every record charges the budget's
  // steps; the text the files hold, its memory, at most FILE_TEXT in all.
  const EFFECT_KINDS = Object.freeze(['net', 'exec', 'write', 'read', 'registry', 'load', 'env']);
  const EFFECTS_MAX = 64;
  const NEEDS_MAX = 64;
  const FILES_MAX = 256;
  const ORIGINS_MAX = 8;
  const REFS_MAX = 1024;
  const ARG_CHARS = 2048;
  const ARGS_MAX = 4;
  // What the texts of one kind of record hold in all, per run; past it
  // each new text is cut to SHORT_CHARS.
  const TEXT_ROOM = 128 * 1024;
  const SHORT_CHARS = 64;
  const USED_MAX = 8;
  const STATEMENTS_MAX = 4;
  // A command line shown in a statement, at most.
  const LINE_CHARS = 160;
  // What the files a script writes hold in all (characters or bytes), per
  // run: past it, a file's content is not kept (only where it came from).
  const FILE_TEXT = 4 * 1024 * 1024;
  // Files past FILES_MAX that hold a value from outside: their paths are
  // kept, at most LOST_MAX of them and LOST_TEXT characters, so a start of
  // the same path text is still linked to them ("a file that is not
  // listed"); past those, not even that (`more.lostPaths`). Each keeps
  // which answers it holds, LOST_IDS of them at most; past those, it
  // holds "an answer that is not listed" (`World.unlisted`).
  const LOST_MAX = 4096;
  const LOST_TEXT = 256 * 1024;
  const LOST_IDS = 4;
  const LOST_PATH = 'a file that is not listed';
  const UNKNOWN_TEXT = '\u2026';
  // A path's key (`World.key`): known text with the characters U+0000 to
  // U+0003 written as U+0003 and a digit (`keyText`); a part not known as
  // a mark, U+0001, which value it is, U+0002 (`idKey`); in a command
  // line, a part that is no value known, U+0000 (`named`). No text the
  // script writes reads as a mark or as a part not known.
  const KEY_OPEN = '\u0001', KEY_CLOSE = '\u0002', KEY_NONE = '\u0000';
  const keyText = (s) => (/[\u0000-\u0003]/.test(s) ? s.replace(/[\u0000-\u0003]/g, (c) => '\u0003' + c.charCodeAt(0)) : s);
  // (A key with a mark in it: a file it may name is any of a few.)
  const vagueKey = (k) => k.includes(KEY_OPEN) || k.includes(KEY_CLOSE);
  const Q_RANK = Object.freeze({ dep: 0, comp: 1, dec: 2, raw: 3 });
  const rankOf = (x) => Q_RANK[x.q] * 2 + (x.may ? 0 : 1);

  // The program of a command line as the call that starts it takes it
  // (WScript.Shell's Run and Exec, ShellExecute, Win32_Process.Create):
  // its first word, quoted (up to the closing quote) or up to the first
  // blank; `prog`: its pieces, the quotes out; `rest`: the pieces after
  // it. Nothing else of the line is read: what the program does with the
  // rest of it is that program's (`World.run`).
  function progWord(pieces) {
    const prog = [], rest = [];
    let state = 0, quoted = false;
    for (const p of pieces || []) {
      if (state === 2) { rest.push(p); continue; }
      if (typeof p !== 'string') { state = 1; prog.push(p); continue; }
      let i = 0;
      if (state === 0) {
        while (i < p.length && (p.charCodeAt(i) === 32 || p.charCodeAt(i) === 9)) i++;
        if (i === p.length) continue;
        state = 1;
        if (p.charCodeAt(i) === 34) { quoted = true; i++; }
      }
      let j = i;
      while (j < p.length && (quoted ? p.charCodeAt(j) !== 34 : p.charCodeAt(j) !== 32 && p.charCodeAt(j) !== 9)) j++;
      if (j > i) prog.push(p.slice(i, j));
      if (j < p.length) { state = 2; if (j + 1 < p.length) rest.push(p.slice(j + 1)); }
    }
    return { prog, rest };
  }

  // The extensions of a file Windows runs, or hands to a script host or
  // an installer, when it is started as a program (`rating`).
  const RUN_EXT = new Set(['EXE', 'COM', 'SCR', 'PIF', 'CPL', 'BAT', 'CMD', 'VBS', 'VBE', 'JS', 'JSE', 'WSF', 'WSH', 'HTA', 'MSI', 'MSP', 'LNK',
    'APPLICATION', 'APPREF-MS', 'APPX', 'APPXBUNDLE', 'MSIX', 'MSIXBUNDLE']);
  // Does a path (pieces), as written, end with an extension of RUN_EXT?
  // A name not known at its end: not known to.
  function runsExt(pieces) {
    const l = pieces[pieces.length - 1];
    if (typeof l !== 'string') return false;
    const m = /\.([A-Za-z0-9-]{1,16})$/.exec(l.slice(-24));
    return !!m && RUN_EXT.has(m[1].toUpperCase());
  }

  // A name upper-cased as Windows compares names: each UTF-16 unit on
  // its own, where it has one upper-case form of one unit.
  function upcase(s) {
    if (!/[^\x00-\x7f]/.test(s)) return s.toUpperCase();
    let out = '';
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      const u = c.toUpperCase();
      out += u.length === 1 ? u : c;
    }
    return out;
  }

  // File text shown in a sentence: control characters escaped, cut.
  function shown(s, max) {
    // (Parts not known next to each other: one `…`.)
    let t = String(s).replace(/[\x00-\x1f\x7f]/g, (c) => '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0')).replace(/\u2026{2,}/g, UNKNOWN_TEXT);
    if (t.length > max) t = t.slice(0, max) + UNKNOWN_TEXT;
    return t;
  }

  // A folder's key without the separators at its end: what is under it
  // is that and a name, one separator between (`World.under`,
  // `copyTree`).
  function folderKey(k) {
    let e = k.length;
    while (e > 1 && k.charCodeAt(e - 1) === 92) e--;
    return k.slice(0, e);
  }

  // `*` and `?` in `pat` as Windows matches a name (no `\\` in either):
  // the last `*` is moved on, never more than the name's length for each.
  function globMatch(pat, name) {
    let p = 0, n = 0, star = -1, mark = 0;
    while (n < name.length) {
      if (p < pat.length && (pat[p] === '?' || pat[p] === name[n])) { p++; n++; } else if (p < pat.length && pat[p] === '*') { star = p++; mark = n; } else if (star >= 0) { p = star + 1; n = ++mark; } else return false;
    }
    while (p < pat.length && pat[p] === '*') p++;
    return p === pat.length;
  }

  // A file renamed to `name` (`ren`, `File.Name`): in its own folder.
  function renamed(from, name) {
    let i = from.length - 1;
    while (i >= 0 && !(typeof from[i] === 'string' && /[\\/]/.test(from[i]))) i--;
    if (i < 0) return name;
    const s = from[i];
    return from.slice(0, i).concat([s.slice(0, Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')) + 1)], name);
  }

  class World {
    constructor(budget) {
      this.b = budget;
      this.effects = [];
      this.effectKeys = new Map();
      this.needs = [];
      this.needKeys = new Map();
      this.refs = new Map();
      this.counts = new Map();
      this.extra = new Map();
      this.more = { effects: {}, needs: {}, refs: 0, files: 0, fileText: 0, uses: 0, origins: 0 };
      this.serial = 0;
      // (Keys of files kept that have a part not known: `alikeKeys`.)
      this.vague = new Set();
      this.room = new Map();
      this.fileText = 0;
      // The files written: by default a map; an evaluator that follows
      // branches gives one its arms keep (`fs`: get, set, keys).
      // (`get`: what may be there, `undefined` for nothing written, `null`
      // for a file deleted; null when that is not known. `may`: one of
      // several.)
      const m = new Map();
      this.fs = { get: (k) => (m.has(k) ? m.get(k) : [undefined]), set: (k, v) => { m.set(k, [v]); }, may: (k, l) => { m.set(k, l); }, keys: () => m.keys(), size: () => m.size };
      // Files past FILES_MAX that hold a value from outside: where it came
      // from, for a file that is not listed (`file`); how many paths of
      // theirs are kept, and their characters (LOST_MAX).
      this.lostN = 0;
      this.lostChars = 0;
    }

    // One more of a kind kept (`kind`), within `max`.
    room1(kind, max) {
      const n = this.counts.get(kind) || 0;
      if (n >= max) return false;
      this.counts.set(kind, n + 1);
      return true;
    }

    // An origin, made once per `id`: `{ id, kind, label, need, q: 'raw' }`,
    // its other forms (`variant`). Past REFS_MAX of its kind, none (a
    // value made then carries no origin, only which value it is, `idKey`).
    origin(id, kind, label, need) {
      let o = this.refs.get(id);
      if (o) return o;
      if (!need && !this.room1('ref:' + kind, REFS_MAX)) { this.more.refs++; return null; }
      this.b.tick(1);
      o = { id, kind, label: label || null, need: need || null, q: 'raw', raw: true, may: false, vs: null };
      o.base = o;
      this.refs.set(id, o);
      return o;
    }

    // `o` held as `q`, that value or maybe another (`may`): one object
    // per form, made once.
    variant(o, q, may) {
      const base = o.base;
      if (q === 'raw' && !may) return base;
      const k = q + (may ? '?' : '');
      const vs = base.vs || (base.vs = new Map());
      let v = vs.get(k);
      if (!v) { v = Object.create(base); v.q = q; v.raw = q === 'raw'; v.may = !!may; vs.set(k, v); }
      return v;
    }

    // Origins together (a value made of both), each once, the form that
    // holds the most of it winning; past ORIGINS_MAX, needs first.
    union(a, b) {
      if (!a || !a.length) return b && b.length ? b : null;
      if (!b || !b.length || a === b) return a;
      const out = a.slice();
      for (const x of b) {
        const i = out.findIndex(y => y.id === x.id);
        if (i < 0) out.push(x);
        else if (rankOf(x) > rankOf(out[i])) out[i] = x;
      }
      if (out.length <= ORIGINS_MAX) return out;
      // (Past the cap: the answers to requests first, which statements
      // are made of, then the other needs; counted.)
      const w = (x) => (x.need ? (x.need.kind === 'net' ? 2 : 1) : 0);
      out.sort((x, y) => w(y) - w(x));
      this.more.origins = (this.more.origins || 0) + 1;
      return out.slice(0, ORIGINS_MAX);
    }

    // The origins in a new form: `f(x)` gives each its `[q, may]`.
    remap(os, f) {
      if (!os || !os.length) return null;
      let out = null;
      for (let i = 0; i < os.length; i++) {
        const x = os[i];
        const [q, may] = f(x);
        const y = q === x.q && may === x.may ? x : this.variant(x, q, may);
        if (y !== x && !out) out = os.slice(0, i);
        if (out) out.push(y);
      }
      return out || os;
    }

    // Computed from them by what was followed.
    derive(os) { return this.remap(os, x => [x.q === 'raw' ? 'dec' : x.q, x.may]); }
    // Computed from them through what was not followed.
    comp(os) { return this.remap(os, x => [x.q === 'raw' || x.q === 'dec' ? 'comp' : x.q, x.may]); }
    // Only depending on them.
    depend(os) { return this.remap(os, x => ['dep', x.may]); }
    // One of the values arms left: that value or another.
    maybe(os) { return this.remap(os, x => [x.q, true]); }

    // A need, once per kind and ask; its origin (raw). Past NEEDS_MAX of
    // its kind, the one that stands for the rest of that kind (`unlisted`:
    // "an answer that is not listed"), counted.
    need(kind, ask, extra) {
      const k = kind + '\u0000' + ask;
      const id = this.needKeys.get(k);
      if (id) return this.refs.get(id) || null;
      if (!this.room1('need:' + kind, NEEDS_MAX)) return this.unlisted(kind);
      ask = this.text([ask], 'need:' + kind).text;
      const n = Object.assign({ id: 'n' + (this.needs.length + 1), kind, ask, usedBy: [] }, extra || {});
      const o = this.origin(n.id, 'need', ask, n);
      this.needs.push(n);
      this.needKeys.set(k, n.id);
      return o;
    }

    unlisted(kind) {
      this.more.needs[kind] = (this.more.needs[kind] || 0) + 1;
      const id = 'n+' + kind;
      let o = this.refs.get(id);
      if (!o) {
        this.b.tick(1);
        const n = { id, kind, ask: kind === 'net' ? 'an answer that is not listed' : kind + ' not listed', usedBy: [], unlisted: true, count: 0 };
        o = this.origin(id, 'need', kind === 'env' ? '%\u2026%' : n.ask, n);
        this.extra.set(id, n);
      }
      o.need.count++;
      return o;
    }

    // An environment variable (`%TEMP%`): a need of its own.
    env(name) {
      const nm = String(name).slice(0, 64);
      const n = this.need('env', 'env ' + nm);
      if (!n) return null;
      if (!n.need.unlisted && (!n.label || n.label.startsWith('env '))) n.label = '%' + nm + '%';
      return n;
    }

    // A value that names something without being known (a file's own
    // path, a random name): its identity, no need.
    ref(kind, key, label) {
      const o = this.origin(kind + ':' + key, kind, label);
      if (o && o.file === undefined) o.file = key;
      return o;
    }

    // A fresh identity each call (a random name).
    fresh(kind, label) { return this.origin(kind + ':' + (++this.serial), kind, label); }

    // ── Values as pieces ──
    // An evaluator hands a value over as pieces: strings, and for each
    // part not known `{ o: origins | null, el: [strings] | null, id }`
    // (`el`: the items of the list it was read from at an index not known;
    // `id`: which value it is).

    // The pieces as text: a part not known written by what it stands for
    // (a variable, a file's path, the items it is one of) or `…`; and
    // where each such part is (`marks`). `kind`: whose room it takes
    // (`TEXT_ROOM` a kind); `free`: not charged yet (a record that may
    // be one already kept).
    text(pieces, kind, free) {
      const left = this.room.has(kind) ? this.room.get(kind) : TEXT_ROOM;
      const max = left > 0 ? ARG_CHARS : SHORT_CHARS;
      let t = '';
      const marks = [];
      for (const p of pieces || []) {
        if (t.length >= max) break;
        if (typeof p === 'string') { t += p.length > max ? p.slice(0, max + 1) : p; continue; }
        const s = t.length;
        t += this.label(p);
        marks.push([s, Math.min(t.length, max)]);
      }
      if (t.length > max) t = t.slice(0, max) + UNKNOWN_TEXT;
      this.b.work(t.length);
      if (!free) this.room.set(kind, left - t.length);
      return { text: t, marks: marks.filter(m => m[0] < t.length) };
    }

    label(p) {
      const os = p.o || [];
      // (The value itself, not one computed from it nor one that may be
      // it, is written by its name.)
      const id = os.length === 1 && os[0].raw && !os[0].may ? os[0] : null;
      if (id && id.kind === 'need' && id.need && id.need.kind === 'env') return id.label;
      if (id && id.label && (id.kind === 'ref' || id.kind === 'self' || id.kind === 'folder' || id.kind === 'random')) return '[' + id.label + ']';
      if (p.el && p.el.length) return '[one of: ' + Array.from(new Set(p.el)).join(', ') + ']';
      if (id && id.kind === 'need' && id.need) return '[' + (id.need.unlisted ? id.need.ask : 'the answer to ' + id.need.ask) + ']';
      return UNKNOWN_TEXT;
    }

    // A key that names the same file: the path text the script wrote,
    // compared as Windows compares names (`upcase`) with `/` as `\`, a
    // part not known by its identity (a raw origin of its own, else which
    // value it is); null when a part has neither. Nothing else of how
    // Windows resolves a path is read (`.` and `..`, a name's trailing
    // dots and blanks, doubled separators, quotes, the current folder):
    // two different texts are two files.
    //
    // A part not known stands in the key as a mark (`idKey`) between
    // characters no known text holds there (`keyText`): text the script
    // wrote can never read as one.
    key(pieces) {
      let k = '';
      for (const p of pieces || []) {
        if (typeof p === 'string') { k += keyText(p); continue; }
        const id = this.idKey(p);
        if (id === null) return null;
        k += id;
      }
      this.b.work(k.length);
      if (k.length > 4 * ARG_CHARS) return null;
      return upcase(k).replace(/\//g, '\\');
    }

    // A part not known as a key: where it came from when that is one
    // thing (an environment variable), else which value it is (`id`, the
    // evaluator's: the same value read twice).
    idKey(p) {
      const os = p.o || [];
      if (os.length === 1 && os[0].raw && !os[0].may) return KEY_OPEN + keyText(String(os[0].id)) + KEY_CLOSE;
      return p.id ? KEY_OPEN + '#' + p.id + KEY_CLOSE : null;
    }

    // Origins anywhere in the pieces.
    originsIn(pieces) {
      let out = null;
      for (const p of pieces || []) if (p && typeof p === 'object' && p.o) out = this.union(out, p.o);
      return out;
    }

    // ── Records ──

    effect(kind, api, args, opt) {
      const o = opt || {};
      this.b.tick(1);
      const room = 'effect:' + kind;
      const texts = (args || []).slice(0, ARGS_MAX).map(a => this.text(a, room, true));
      const key = kind + '\u0000' + api + '\u0000' + texts.map(t => t.text).join('\u0001') + '\u0000' + (o.at || 0) + '\u0000' + (o.layer || 0);
      this.b.work(key.length);
      const old = this.effectKeys.get(key);
      if (old !== undefined) {
        // (Seen again outside a function nothing calls: reached.)
        const e = this.effects[old];
        if (o.when !== 'uncalled') e.when = 'reached';
        return old;
      }
      if (!this.room1('effect:' + kind, EFFECTS_MAX)) { this.more.effects[kind] = (this.more.effects[kind] || 0) + 1; return -1; }
      let used = 0;
      for (const t of texts) used += t.text.length;
      this.room.set(room, (this.room.has(room) ? this.room.get(room) : TEXT_ROOM) - used);
      const e = { kind, api, args: texts.map(t => t.text), marks: texts.map(t => t.marks), at: o.at || 0, layer: o.layer || 0, when: o.when === 'uncalled' ? 'uncalled' : 'reached' };
      if (o.content) e.content = o.content;
      this.effects.push(e);
      this.effectKeys.set(key, this.effects.length - 1);
      return this.effects.length - 1;
    }

    // The value of origin `x` reached `sink` (from effect `ei`): `info`
    // says as what (`as`: below, `run`), through which file (`file`), by
    // which program (`by`) and command line (`line`), whether the program
    // started ends in an extension of RUN_EXT (`ext`) and the verb it was
    // started with (`verb`), and whether in a function nothing was seen
    // to call (`when`: 'uncalled'). How certain the way there is, is not
    // said. The need it came from is used there; the effect says which
    // needs reached it.
    use(x, sink, ei, info) {
      const n = x && x.need;
      if (!n) return;
      const i = info || {};
      const e = ei >= 0 ? this.effects[ei] : null;
      if (e && (!e.from || (!e.from.includes(n.id) && e.from.length < USED_MAX))) (e.from || (e.from = [])).push(n.id);
      const u = { sink, how: x.q === 'raw' ? 'raw' : x.q === 'dec' ? 'decoded' : x.q === 'comp' ? 'computed' : 'depends', effect: ei };
      if (i.as) u.as = i.as;
      if (i.file) u.file = i.file;
      if (i.by) u.by = i.by;
      if (i.line) u.line = i.line;
      if (i.ext) u.ext = true;
      if (typeof i.verb === 'string') u.verb = i.verb;
      if (ei < 0 && i.api) u.api = i.api;
      if (i.when === 'uncalled') u.uncalled = true;
      const same = (a) => a.sink === u.sink && a.how === u.how && a.as === u.as && a.file === u.file && a.by === u.by && a.verb === u.verb && !!a.ext === !!u.ext && !!a.uncalled === !!u.uncalled;
      if (n.usedBy.some(same)) return;
      if (n.usedBy.length >= USED_MAX) {
        // (Full: a use that makes a statement takes the place of one that
        // does not.)
        const k = runs(u) ? n.usedBy.findIndex(a => !runs(a)) : -1;
        this.more.uses++;
        if (k < 0) return;
        n.usedBy.splice(k, 1);
      }
      n.usedBy.push(u);
    }

    // ── Files ──

    // What may be at `path` (pieces): `{ states, may }`, each state
    // `{ path, o, bytes, text }` the script wrote there; `may` when it may
    // also not be there or be another (branches, a path that cannot be
    // told apart). Null when that is not known.
    file(path) {
      const k = this.key(path);
      if (k === null) return null;
      const all = this.fs.get(k);
      if (!all) return null;
      return this.statesOf(all);
    }

    // `{ states, may }` of what a file kept may be (`file`). (One past
    // FILES_MAX: the answers it holds, `putKey`.)
    statesOf(all) {
      const states = all.filter(x => x && x.st);
      return { states, may: states.length !== all.length || states.length > 1 };
    }

    // A file the script writes (`content`: origins `o`, or known `bytes`
    // or `text`), by its path's key.
    write(api, path, content, opt) {
      const ei = this.effect('write', api, [path], opt);
      const t = this.text(path, 'effect:write', true).text;
      const c = content || {};
      const os = c.o || null;
      // (What it holds, said on the effect.)
      if (ei >= 0 && !this.effects[ei].content) this.effects[ei].content = this.describe(c);
      for (const x of os || []) this.use(x, 'write', ei, { file: t, api, when: opt && opt.when });
      this.put(path, { st: true, path: t, o: os, bytes: c.bytes || null, text: typeof c.text === 'string' ? c.text : null });
      return ei;
    }

    // A file's state set at `path`: its text and bytes charged once (at
    // most FILE_TEXT in all; past it they are not kept). Files that hold
    // a value from outside and files of the script's own text each have
    // FILES_MAX; past it, one that holds a value from outside is
    // remembered as a file that is not listed (`file`).
    put(path, st) {
      const k = this.key(path);
      if (k === null) return;
      this.putKey(k, st);
    }

    putKey(k, st) {
      if (st && (st.text !== null || st.bytes)) {
        const n = st.text !== null ? st.text.length * 2 : st.bytes.length;
        if (this.fileText + n > FILE_TEXT) { this.more.fileText++; st = Object.assign({}, st, { text: null, bytes: null }); } else { this.fileText += n; this.b.hold(n); }
      }
      const g = this.fs.get(k);
      if (g && g.every(x => x === undefined) && !this.room1(st && st.o ? 'file:out' : 'file:own', FILES_MAX)) {
        this.more.files++;
        if (st && st.o) {
          // (Its path kept, as a file that is not listed, and the answers
          // it holds: a few, or one that is not listed.)
          if (this.lostN < LOST_MAX && this.lostChars + k.length <= LOST_TEXT) {
            this.lostN++;
            this.lostChars += k.length;
            this.b.work(k.length);
            this.b.hold(k.length * 2 + 128);
            const os = st.o.length <= LOST_IDS ? st.o : [this.unlisted('net')].filter(Boolean);
            this.fs.set(k, Object.freeze({ st: true, lost: true, path: LOST_PATH, o: os.length ? os : null, bytes: null, text: null }));
            if (vagueKey(k)) this.vague.add(k);
          } else this.more.lostPaths = (this.more.lostPaths || 0) + 1;
        }
        return;
      }
      this.b.work(k.length);
      // (A file this may be, by a path that cannot be told apart from
      // its own, may now hold something else.)
      for (const fk of this.alikeKeys(k)) this.maybeSet(fk, { st: true, path: this.pathOf(fk), o: null, bytes: null, text: null });
      this.fs.set(k, st);
      if (vagueKey(k)) this.vague.add(k);
    }

    // The keys of files kept that `k` may name too, not itself: one of
    // the two has a part not known and their names are not two known
    // names that differ (a wildcard in `k`'s name matches as DeleteFile
    // reads it).
    alikeKeys(k) {
      const out = [];
      const all = vagueKey(k) ? Array.from(this.fs.keys()) : Array.from(this.vague);
      // (A step a file looked at.)
      this.b.tick(1 + all.length);
      const name = (x) => x.slice(x.lastIndexOf('\\') + 1);
      const nk = name(k);
      for (const fk of all) {
        if (fk === k) continue;
        const nf = name(fk);
        if (!vagueKey(nk) && !vagueKey(nf)) {
          if (/[*?]/.test(nk) ? nk.length <= 256 && nf.length <= 512 && !globMatch(nk, nf) : nk !== nf) continue;
        }
        const g = this.fs.get(fk);
        if (g && g.some(x => x && x.st)) out.push(fk);
      }
      return out;
    }

    // What a file kept is shown as: the path its last state was written
    // at.
    pathOf(fk) {
      const g = this.fs.get(fk);
      const s = g && g.find(x => x && x.st);
      return s ? s.path : fk;
    }

    // A file that may now be `st` (a state, or null for gone), or still
    // what it was.
    maybeSet(fk, st) {
      const g = this.fs.get(fk);
      if (!g) return;
      if (st === null ? g.includes(null) : g.includes(st)) return;
      this.fs.may(fk, g.concat([st]));
    }

    // A file deleted (`*` and `?` in its name as DeleteFile reads them),
    // or every file under a folder (`tree`, a wildcard in the folder's
    // name too); one whose path is not known, or cannot be told apart
    // from a file's, may be that file. `may`: it may have been deleted
    // (a command that may not have run yet).
    remove(path, tree, may) {
      const k = this.key(path);
      const gone = (fk, sure) => { if (sure && !may) this.fs.set(fk, null); else this.maybeSet(fk, null); };
      if (k === null) { const all = Array.from(this.fs.keys()); this.b.tick(1 + all.length); for (const fk of all) gone(fk, false); return; }
      if (tree) {
        for (const [fk] of this.under(k)) gone(fk, !vagueKey(k));
        if (vagueKey(k)) { const all = Array.from(this.fs.keys()); this.b.tick(1 + all.length); for (const fk of all) gone(fk, false); }
        return;
      }
      for (const fk of this.alikeKeys(k)) gone(fk, false);
      if (!/[*?]/.test(k)) { const g = this.fs.get(k); if (!g || !g.every(x => x === undefined)) gone(k, true); return; }
      // (A wildcard: the names it matches, in the folder it names; one too
      // long to match may be any.)
      const at = k.lastIndexOf('\\');
      const dir = k.slice(0, at + 1), pat = k.slice(at + 1);
      const all = Array.from(this.fs.keys());
      this.b.tick(1 + all.length);
      for (const fk of all) {
        if (!fk.startsWith(dir) || fk.slice(dir.length).includes('\\')) continue;
        const name = fk.slice(dir.length);
        if (name.length > 512 || pat.length > 256) { gone(fk, false); continue; }
        this.b.work(name.length * (1 + (pat.split('*').length - 1)) + pat.length);
        if (globMatch(pat, name)) gone(fk, true);
      }
    }

    // The files kept under folder `k` (a wildcard in its last name, as
    // FileSystemObject reads one): `[key, the folder's name, the rest]`.
    under(k) {
      const out = [];
      // (A folder written with a separator at its end: the files under
      // it are its path text and theirs, one separator between.)
      k = folderKey(k);
      const at = k.lastIndexOf('\\');
      const wild = /[*?]/.test(k.slice(at + 1));
      const dir = wild ? k.slice(0, at + 1) : k + '\\';
      const pat = k.slice(at + 1);
      for (const fk of Array.from(this.fs.keys())) {
        this.b.work(fk.length);
        if (!fk.startsWith(dir)) continue;
        if (!wild) { out.push([fk, pat, fk.slice(dir.length)]); continue; }
        const j = fk.indexOf('\\', dir.length);
        if (j < 0) continue;
        const name = fk.slice(dir.length, j);
        if (name.length > 512 || pat.length > 256) continue;
        this.b.work(name.length * (1 + (pat.split('*').length - 1)) + pat.length);
        if (globMatch(pat, name)) out.push([fk, name, fk.slice(j + 1)]);
      }
      return out;
    }

    // A folder copied or moved (`move`): each file under it, under the
    // new one (`into`: `to` is the folder it goes in, as when it ends
    // with `\`).
    copyTree(api, from, to, opt, move, into) {
      const kf = this.key(from), k0 = this.key(to);
      this.effect('write', api, [from, to], opt);
      if (kf === null || k0 === null) { this.remove(from, true, !move); return; }
      const kt = folderKey(k0);
      const wild = /[*?]/.test(kf.slice(kf.lastIndexOf('\\') + 1));
      let tt = this.text(to, 'effect:write', true).text;
      let e = tt.length;
      while (e > 0 && (tt[e - 1] === '\\' || tt[e - 1] === '/')) e--;
      tt = tt.slice(0, e);
      for (const [fk, name, rest] of this.under(kf)) {
        const g = this.fs.get(fk);
        const sts = g ? g.filter(x => x && x.st) : [];
        const tail = (wild || into ? name + '\\' : '') + rest;
        const nk = kt + '\\' + tail;
        // (Shown as the script wrote its names, where they are those.)
        const shownTail = this.tailText(sts.length ? sts[0].path : null, tail);
        if (sts.length === 1 && sts.length === g.length) this.putKey(nk, Object.assign({}, sts[0], { path: tt + '\\' + shownTail }));
        else if (sts.length) { let os = null; for (const s of sts) os = this.union(os, s.o); this.putKey(nk, { st: true, path: tt + '\\' + shownTail, o: os ? this.maybe(os) : null, bytes: null, text: null }); }
        if (move) this.fs.set(fk, null);
      }
    }

    // The last names of `path` (a file's text as written) that are the
    // names of key `tail`, as written; else `tail`.
    tailText(path, tail) {
      if (typeof path !== 'string') return tail;
      const ks = tail.split('\\');
      const ps = path.split(/[\\/]/);
      if (ps.length < ks.length) return tail;
      const end = ps.slice(ps.length - ks.length);
      this.b.work(path.length);
      return end.every((x, i) => upcase(x) === ks[i]) ? end.join('\\') : tail;
    }

    // A file copied (`move`: and the first one gone).
    copy(api, from, to, opt, move) {
      const f = this.file(from);
      let c;
      if (!f) c = { o: null };
      else if (f.states.length === 1 && !f.may) c = f.states[0];
      else { let os = null; for (const s of f.states) os = this.union(os, s.o); c = { o: os ? this.maybe(os) : null }; }
      const ei = this.effect('write', api, [from, to], opt);
      const t = this.text(to, 'effect:write', true).text;
      if (ei >= 0 && !this.effects[ei].content) this.effects[ei].content = this.describe(c);
      for (const x of c.o || []) this.use(x, 'write', ei, { file: t, api, when: opt && opt.when });
      if (move) this.remove(from, false);
      this.put(to, { st: true, path: t, o: c.o || null, bytes: c.bytes || null, text: typeof c.text === 'string' ? c.text : null });
      return ei;
    }

    // ── What runs ──

    // Code run (`eval`): every origin in it reaches it as code. A command
    // line started (`exec`) is read only as the call that starts it reads
    // it: its program is its first word (`progWord`). What is recorded is
    // what the script handed its own call:
    //
    //   program  the program word is a value from outside, whole: it is
    //            run as a command;
    //   file     the program word is the path text of a file the script
    //            saved (`key`): the script saved it there, then started
    //            that path (`ext`: the path as written ends in an
    //            extension of RUN_EXT; `verb`: ShellExecute's, given in
    //            `opt.verb`);
    //   named    the rest of the line contains the path text of a file
    //            the script saved;
    //   line     a value from outside is in the line, not as its whole
    //            program.
    //
    // What the program started does with its line (cmd.exe's `&&`, a
    // launcher's file argument, an interpreter's code), or with the files
    // kept, is that program's: not read, not judged.
    run(kind, api, pieces, opt) {
      const when = opt && opt.when;
      if (kind !== 'exec') {
        for (const x of this.originsIn(pieces) || []) this.use(x, 'eval', -1, { as: 'code', api, when });
        return -1;
      }
      const ei = this.effect('exec', api, [pieces], opt);
      const { prog, rest } = progWord(pieces);
      const lineText = this.text(pieces, 'effect:exec', true).text;
      const line = shown(lineText, LINE_CHARS);
      const by = shown(this.text(prog, 'effect:exec', true).text, 64);
      const verb = opt && typeof opt.verb === 'string' ? shown(opt.verb, 32) : undefined;
      const info = (as, more) => Object.assign({ as, api, when, by, line }, more || {});
      // The program word: a value from outside, whole; or one in it.
      // (`whole`: no text of the script's own in it, only what is not
      // known, one part or several.)
      const only = prog.filter(x => x !== '');
      const whole = only.length > 0 && only.every(x => typeof x === 'object');
      // (The program, where every part of it holds that value; else in
      // its line.)
      for (const x of this.originsIn(prog) || []) this.use(x, 'exec', ei, info(whole && only.every(p => p.o && p.o.some(y => y.id === x.id)) ? 'program' : 'line'));
      // The file it is: what the script saved at that path text; or the
      // one a value names (`GetFile(p).ShortPath`, a `ref`).
      let f = this.file(prog);
      if (whole && only.length === 1 && only[0].o && only[0].o.length === 1 && only[0].o[0].kind === 'ref' && only[0].o[0].raw) {
        const all = this.fs.get(only[0].o[0].file);
        if (all && all.some(x => x && x.st)) f = this.statesOf(all);
      }
      const progKey = f ? this.key(prog) : null;
      if (f) {
        const ext = runsExt(prog);
        for (const st of f.states) for (const x of st.o || []) this.use(x, 'exec', ei, info('file', { file: st.path, ext, verb }));
      }
      // The rest of the line: what it holds, and the files whose path
      // text it contains.
      for (const x of this.originsIn(rest) || []) this.use(x, 'exec', ei, info('line'));
      this.named(rest, progKey, (fk) => {
        const sf = this.statesOf(this.fs.get(fk));
        for (const st of sf.states) for (const x of st.o || []) this.use(x, 'exec', ei, info('named', { file: st.path }));
      });
      return ei;
    }

    // The files kept that hold a value from outside and whose path text
    // a command line's text (`pieces`) contains, each as a whole word
    // (not the end of a longer one, not the start of a longer name),
    // compared as `key` compares paths; `skip`, the program's own;
    // `f(key)` each. Each file looked at is a step, its key's length work.
    named(pieces, skip, f) {
      if (!pieces.length) return;
      let t = '';
      for (const p of pieces) {
        if (typeof p === 'string') t += keyText(p);
        // (A value that names a file, `GetFile(p).ShortPath`: that file.)
        else if (p.o && p.o.length === 1 && p.o[0].kind === 'ref' && p.o[0].raw && typeof p.o[0].file === 'string') t += p.o[0].file;
        else { const id = this.idKey(p); t += id === null ? KEY_NONE : id; }
        if (t.length > 4 * ARG_CHARS) break;
      }
      t = upcase(t).replace(/\//g, '\\');
      this.b.work(t.length);
      const before = (c) => c === undefined || /[\s"'=:,;(<>|&@^]/.test(c);
      const after = (c) => c === undefined || /[\s"',;)<>|&^]/.test(c);
      const keys = Array.from(this.fs.keys());
      this.b.tick(1 + keys.length);
      for (const fk of keys) {
        if (fk === skip || !fk) continue;
        const all = this.fs.get(fk);
        if (!all || !all.some(x => x && x.st && x.o && x.o.some(y => y.need))) continue;
        this.b.work(t.length + fk.length);
        for (let at = t.indexOf(fk); at >= 0; at = t.indexOf(fk, at + 1)) {
          if (before(t[at - 1]) && after(t[at + fk.length])) { f(fk); break; }
        }
      }
    }

    // What a file written holds, in words.
    describe(content) {
      const c = content || {};
      if (c.bytes) return c.bytes.length + ' bytes the script built';
      if (typeof c.text === 'string') return c.text.length + ' characters of text the script built';
      const best = (c.o || []).filter(x => x.need && x.q !== 'dep').sort((a, b) => rankOf(b) - rankOf(a))[0];
      if (best) {
        const n = best.need;
        const what = n.kind === 'net' ? (n.unlisted ? n.ask : 'the answer to ' + n.ask) : n.unlisted ? n.ask : 'what ' + n.ask + ' holds';
        return (best.q === 'raw' ? what : best.q === 'dec' ? 'decoded from ' + what : 'computed from ' + what);
      }
      return 'not known';
    }

    // What the run returns on its candidate.
    result() {
      const out = (n) => {
        const r = { id: n.id, kind: n.kind, ask: n.ask, usedBy: n.usedBy.slice() };
        if (n.request) r.request = n.request;
        if (n.unlisted) { r.unlisted = true; r.count = n.count; }
        return r;
      };
      const needs = this.needs.map(out);
      for (const n of this.extra.values()) needs.push(out(n));
      return { effects: this.effects.slice(), needs, more: JSON.parse(JSON.stringify(this.more)) };
    }
  }

  // Does a use make a statement: its content (not only something that
  // depends on it) run as code or as a command, saved to a file the
  // script then starts, or in a command line the script starts
  // (`World.run`)?
  function runs(u) {
    if (u.how === 'depends' || u.uncalled) return false;
    return u.sink === 'eval' || (u.sink === 'exec' && STATED.has(u.as));
  }
  const STATED = new Set(['program', 'file', 'named', 'line']);

  // The rating of a statement (`statements`), a rule on its form and
  // nothing else: high where the answer's content (as it came, or
  // decoded by what the evaluation followed) is run as code or as a
  // command, or is saved to a path the script then starts as the
  // program, when that path as written ends in an extension of RUN_EXT
  // and the verb, where one is given (ShellExecute's), is `open` or
  // `runas`; medium for every other (a command line that contains the
  // path or holds the answer, a start with another extension or verb, a
  // value computed through what was not followed).
  function rating(s) {
    if (s.how === 'computed') return 'medium';
    if (s.as === 'code' || s.as === 'program') return 'high';
    if (s.as === 'file' && s.ext && (s.verb === undefined || /^(?:open|runas)$/i.test(s.verb))) return 'high';
    return 'medium';
  }

  function makeWorld(budget) { return new World(budget); }

  // What a run's caps left out (`World.more`), in words; '' when nothing.
  function worldCut(more) {
    const m = more || {};
    const out = [];
    const kinds = { net: 'requests', exec: 'commands', write: 'file writes', read: 'file reads', registry: 'registry calls', load: 'loads', env: 'environment reads', file: 'files read', registry2: '' };
    for (const k of Object.keys(m.effects || {}).sort()) out.push(m.effects[k] + ' ' + (kinds[k] || k) + ' not listed');
    for (const k of Object.keys(m.needs || {}).sort()) out.push(m.needs[k] + ' ' + (k === 'net' ? 'answers' : k === 'env' ? 'environment variables' : k === 'file' ? 'files read' : 'registry values') + ' needed, not listed one by one');
    if (m.files) out.push(m.files + ' files written past the ' + FILES_MAX + ' followed');
    if (m.lostPaths) out.push(m.lostPaths + ' of them whose path was not kept either');
    if (m.fileText) out.push(m.fileText + ' files whose content was not kept (past ' + (FILE_TEXT >> 20) + ' MiB in all)');
    if (m.refs) out.push(m.refs + ' names not followed (random names, paths)');
    if (m.uses) out.push(m.uses + ' uses of values from outside not listed');
    if (m.origins) out.push(m.origins + ' values made from more than ' + ORIGINS_MAX + ' places, the rest not followed');
    if (m.statements) out.push(m.statements + ' download-and-run statements not listed');
    return out.join('; ');
  }

  // What a run's needs say: for each request whose answer reaches what
  // runs it or a program the script starts (`runs`), one sentence that
  // lists the script's own calls and what they were handed, as written:
  //
  //   "the answer to GET … is [decoded by this script and] run as code
  //    (eval)" / "… run as a command (WScript.Shell.Run)"
  //   "… is saved to P; the script then starts P (WScript.Shell.Run)",
  //    with ShellExecute's verb where one is given ("… starts P with
  //    the verb edit (…)")
  //   "… is saved to P; the script then starts cmd with a command line
  //    that contains that path: …"
  //   "the script starts mshta with a command line that holds the answer
  //    to GET …: …"
  //
  // "a value this script computes from" where it went through what was
  // not followed. A statement reports what the evaluation followed, in
  // one form whatever conditions lie on the way: it does not say how
  // certain that is (the finding says so once, `ASSUMED`). Not from a
  // function nothing was seen to call. At most STATEMENTS_MAX, high ones
  // first (`rating`). `{ need, text, how, sink, as, file, ext, verb,
  // rating }`.
  function statements(cand) {
    const out = [];
    const effects = (cand && cand.effects) || [];
    for (const n of (cand && cand.needs) || []) {
      if (n.kind !== 'net') continue;
      for (const u of n.usedBy || []) {
        if (!runs(u)) continue;
        const e = effects[u.effect];
        const api = e ? e.api : u.api || (u.sink === 'eval' ? 'eval' : 'a command');
        const of = n.unlisted ? n.ask : 'the answer to ' + n.ask;
        const subj = u.how === 'computed' ? 'a value this script computes from ' + of : of;
        const dec = u.how === 'decoded' ? 'decoded by this script and ' : '';
        const tail = ' (' + api + ')';
        const as = u.sink === 'eval' ? 'code' : u.as;
        const prog = String(u.by || UNKNOWN_TEXT), line = String(u.line || UNKNOWN_TEXT);
        // (The saved path shown as the line is, `shown`.)
        const file = shown(String(u.file || UNKNOWN_TEXT), LINE_CHARS);
        let text;
        if (as === 'file') text = subj + ' is ' + dec + 'saved to ' + file + '; the script then starts ' + prog + (u.verb !== undefined ? ' with the verb ' + (u.verb || '""') : '') + tail;
        else if (as === 'named') text = subj + ' is ' + dec + 'saved to ' + file + '; the script then starts ' + prog + ' with a command line that contains that path: ' + line + tail;
        else if (as === 'line') text = 'the script starts ' + prog + ' with a command line that holds ' + subj + (dec ? ', decoded by this script' : '') + ': ' + line + tail;
        else text = subj + ' is ' + dec + (as === 'code' ? 'run as code' : 'run as a command') + tail;
        if (out.some(s => s.text === text)) continue;
        const s = { need: n.id, text, how: u.how, sink: u.sink, as, file: u.file || null, ext: !!u.ext, verb: u.verb };
        s.rating = rating(s);
        out.push(s);
      }
    }
    // (High ones first. Past the cap, how many were left: `left`, said
    // with the list's cut, `worldCut`.)
    const rank = (s) => (s.rating === 'high' ? 0 : 1);
    out.sort((a, b) => rank(a) - rank(b));
    const kept = out.slice(0, STATEMENTS_MAX);
    kept.left = out.length - kept.length;
    return kept;
  }

  // What the finding says once of its statements, in Loupe's own words.
  const ASSUMED = 'what the evaluation followed in the script\'s own calls: conditions on the way are not judged, and calls are taken to succeed';

  // A script over this much code gets a quarter of the budget (see shrink).
  const LARGE = 64 * 1024;
  // Steps the visit pass may take.
  const VISIT_STEPS = 1_000_000;
  // What is read of a candidate after the evaluation: the resolved
  // strings, for what is new (their length twice and an eighth of the
  // source's each, in all); the new text handed to the other decoders;
  // the layers' text, per file.
  const NOVELTY_WORK = 64 * 1024 * 1024;
  const NOVEL_TEXT = 256 * 1024;
  const LAYER_TEXT = 2 * 1024 * 1024;

  return {
    BudgetError, makeBudget, sizeOf, own, lastIndex, TextBuf, isStackError, regexShape, regexCost, regexTree, regexWays, gramFilter, keywordsIn, iocCore, MARK, cutAtPlaceholder, knownWords, isText, telling, now, LARGE, VISIT_STEPS,
    codeSize, hides, sinks, pageSinks, SHAPES, makeWorld, statements, rating, ASSUMED, progWord, runs, worldCut, renamed, upcase, EFFECT_KINDS, UNKNOWN_TEXT,
    TOKEN_BYTES, TREE_BYTES, SLOT_BYTES, OBJECT_BYTES, MAX_NEST, NOVELTY_WORK, NOVEL_TEXT, LAYER_TEXT,
  };
})();

// Each evaluator's language: its name in findings, a file name extension
// for a layer, and how a line comment starts.
const SCRIPT_LANGS = {
  vbs: { name: 'VBScript', ext: '.vbs', comment: "'" },
  js: { name: 'JScript', ext: '.js', comment: '//' },
  ps: { name: 'PowerShell', ext: '.ps1', comment: '#' },
  cmd: { name: 'cmd.exe', ext: '.bat', comment: 'REM' },
};

Object.assign(EncodedContentDetector.prototype, {

  // The file's evaluator budget: one per root scan, shared by its layers
  // and by the detectors scanning what they decode.
  _scriptEvalBudget() {
    const fb = this._finderBudget;
    if (fb) {
      if (!fb.scriptEval) fb.scriptEval = ScriptEval.makeBudget();
      return fb.scriptEval;
    }
    if (!this._ownScriptEvalBudget) this._ownScriptEvalBudget = ScriptEval.makeBudget();
    return this._ownScriptEvalBudget;
  },

  // A stop or a skip the evaluation's findings do not show (it revealed
  // nothing, or it never ran), noted on the file's budget when the script
  // has the shapes of one that hides something (`ScriptEval.hides`): the
  // root scan hands each on as a stub (`_scriptEvalIncomplete`), which the
  // analysis reads as a part not read (`analysisIncomplete`, info: the
  // verdict does not move, the report says the file was not fully read).
  // A plain library stopped or skipped for its size is quiet.
  // (`second`: a note of a JScript run's second evaluation, which says
  // what only it would have given. At most two a file, and none of them
  // takes a place among the file's eight.)
  _scriptEvalNote(lang, what, why, second) {
    const eb = this._scriptEvalBudget();
    const notes = eb.notes || (eb.notes = []);
    const w = 'the ' + (SCRIPT_LANGS[lang] || SCRIPT_LANGS.js).name + ' evaluation ' + what;
    if (notes.some(n => n.what === w)) return;
    let mine = 0;
    for (const n of notes) if (n.second) mine++;
    if (second ? mine >= 2 : notes.length - mine >= 8) return;
    const note = { what: w, why: why || '' };
    if (second) note.second = true;
    notes.push(note);
  },

  // Run `fn`, which reads what only a second evaluation gives (what the
  // script does, the layers only it found): the time it takes is the
  // allowance's of the second evaluations, not the evaluators' budget's
  // nor the finders' clock's (ScriptEval `spentAway`).
  _scriptEvalAway(fn) {
    const t0 = ScriptEval.now();
    try { return fn(); } finally {
      const took = Math.max(0, ScriptEval.now() - t0);
      this._scriptEvalBudget().spentAway(took);
      if (this._finderBudget) this._finderBudget.start += took;
    }
  },

  // An exception out of an evaluator's run. An abort goes on up; the
  // budget's own error is a stop, said when the script hides something
  // (as any stop); anything else is a fault in the evaluator, and the
  // file says its script was not read whatever its shapes.
  _scriptEvalFault(lang, e, hides) {
    if (e && e.name === 'AbortError') throw e;
    if (e instanceof ScriptEval.BudgetError) {
      if (hides) this._scriptEvalNote(lang, 'stopped before the end', e.reason);
      return;
    }
    this._scriptEvalNote(lang, 'failed on this script', 'an error in the evaluator: ' + String((e && e.message) || e).slice(0, 160));
  },

  // The root scan's stubs for those notes.
  _scriptEvalIncomplete() {
    const fb = this._finderBudget;
    const notes = (fb && fb.scriptEval && fb.scriptEval.notes) || [];
    return notes.map(n => ({
      type: 'encoded-content',
      severity: 'info',
      encoding: 'script-eval-incomplete',
      offset: 0,
      length: 0,
      decodedSize: 0,
      decodedBytes: null,
      chain: ['script-eval-incomplete'],
      classification: { type: null, ext: null },
      entropy: 0,
      hint: n.what + (n.why ? ' (' + n.why + ')' : ''),
      iocs: [],
      innerFindings: [],
      autoDecoded: false,
      canLoad: false,
      snippet: '',
      _detectionOnly: true,
      _incomplete: { what: n.what, why: n.why },
    }));
  },

  // A candidate that stopped, or cut a loop short, and is not worth a
  // finding: noted when its script shows what libraries do not, or its
  // run did (member names glued from literal pieces, two or more).
  // A stop is noted for a script that shows a host's objects, runs or
  // fetches what it builds (`ScriptEval.sinks`, `pageSinks`) or hides its
  // names; a loop cut short only for `sinks` and hidden names (a WSH
  // script that counts and prints is not noted, nor a library that
  // compiles templates).
  _scriptEvalStopNote(cand) {
    const c = cand.counts || {};
    const strong = cand.sinks || (c.builtKeys || 0) >= 2;
    if (cand.stopped && (strong || cand.hides || cand.pageSinks)) this._scriptEvalNote(cand.lang, 'stopped before the end', cand.stopped + '; what it had built by then revealed nothing');
    else if (!cand.stopped && c.loopsCut && strong) this._scriptEvalNote(cand.lang, 'cut a loop short', 'a loop ran on past the steps it was given; what it builds is not known');
    else if (!cand.stopped && c.armsSkipped && (strong || cand.hides)) this._scriptEvalNote(cand.lang, 'did not follow every branch', 'branches nested past the depth it follows were not run; what they build is not known');
  },

  // What evaluating revealed that the source does not say: indicators
  // whose host / value is not in the source, keywords that are not.
  //
  // `cand.resolved` holds strings (new against the whole source) and
  // `{ v, lits }` entries (a string an expression of literals and functions
  // built: new against those literals).
  //
  // The strings are the script's: what is read of them is bounded (a
  // script can resolve thousands of long strings). Each one costs its
  // length and a search of the source; past NOVELTY_WORK characters of
  // that, the rest are not read.
  _scriptEvalNovelty(cand, sourceText) {
    const src = String(sourceText || '').toLowerCase();
    const srcKw = ScriptEval.keywordsIn(src);
    const texts = [];
    let textLen = 0;
    const keywords = new Set();
    const iocs = [];
    const seenIoc = new Set();
    const seen = new Set();
    let budget = 262144;
    let work = ScriptEval.NOVELTY_WORK;
    // Is `t` in the source? A search of the source each time, unless the
    // source's 8-character pieces show it is not (most of what a script
    // builds is not in its source).
    const grams = ScriptEval.gramFilter(src);
    const inSrc = (t) => {
      if (grams && t.length >= 8 && !grams(t)) { work -= t.length; return false; }
      work -= t.length + src.length / 8;
      return src.includes(t);
    };
    for (const r of (cand.resolved || [])) {
      const v = typeof r === 'string' ? r : (r && typeof r.v === 'string' ? r.v : '');
      if (!v || budget <= 0) continue;
      const lits = (typeof r === 'string') ? null : r.lits || null;
      // (A value that runs on into what is not known, `marks` where it
      // does: what is known of it is read, nothing cut by it.)
      const marks = (typeof r === 'string') ? null : r.marks || null;
      let litLen = 0;
      if (lits) for (const l of lits) litLen += l.length;
      work -= v.length * 2 + litLen;
      if (work < 0) break;
      // The same string resolved again from the same literals (a decoder
      // called in a loop) is read once.
      if (v.length + litLen <= 4096) { const key = (marks ? 'm' + marks.join(',') + '\u0000' : '') + (lits ? 'l' + v + '\u0000' + lits.join('\u0001') : 's' + v); if (seen.has(key)) continue; seen.add(key); }
      // Built binary data (a cabinet, an icon) holds any three letters
      // by chance: only text is read for words and indicators.
      if (!ScriptEval.isText(v)) continue;
      const low = v.toLowerCase();
      if (inSrc(low)) continue;
      const hay = !lits ? src : lits.join('\n').toLowerCase();
      const kwHere = !lits ? srcKw : ScriptEval.keywordsIn(hay);
      let novel = false;
      const said = marks ? ScriptEval.knownWords(v, marks) : v;
      for (const k of ScriptEval.keywordsIn(marks ? said.toLowerCase() : low)) if (!kwHere.has(k)) { keywords.add(k); novel = true; }
      let chunk = v.length > budget ? v.slice(0, budget) : v;
      budget -= chunk.length;
      // A string that is all Base64 (a short one is below the finders'
      // floor: a URL in a string table the script decodes with a call the
      // model does not have) is read for what it decodes to, when that is
      // text.
      // (Not one cut short by what is not known: what it decodes to is not
      // known.)
      const b64 = marks ? null : this._scriptEvalBase64Text(chunk);
      if (b64) {
        work -= chunk.length * 2;
        chunk = b64;
        for (const k of ScriptEval.keywordsIn(b64.toLowerCase())) if (!kwHere.has(k)) { keywords.add(k); novel = true; }
      }
      // Every indicator the extractor reads (a URL, an address, a path, an
      // e-mail) has one of these characters: a string without any is not
      // read for them.
      if (!/[.:/\\@]/.test(chunk)) { const t = b64 || said; if (novel || lits) { if (textLen + t.length <= ScriptEval.NOVEL_TEXT) { texts.push(t); textLen += t.length + 1; } } continue; }
      work -= chunk.length * 8 + 4096;
      for (const i of (this._extractIOCsFromDecoded(new TextEncoder().encode(chunk)) || [])) {
        if (!i || !i.url || hasUnresolvedSentinel(i.url) || ScriptEval.cutAtPlaceholder(chunk, i.url, marks)) continue;
        // A path glued from a folder variable and a name is what scripts
        // do; a path only counts when literals and functions alone hid it.
        if (!lits && i.type !== IOC.URL && i.type !== IOC.IP && i.type !== IOC.UNC_PATH && i.type !== IOC.EMAIL) continue;
        if (work < 0) break;
        const core = ScriptEval.iocCore(i.url);
        if ((lits ? hay.includes(core) : inSrc(core)) || inSrc(i.url.toLowerCase())) continue;
        novel = true;
        if (!seenIoc.has(i.type + '\u0000' + i.url)) { seenIoc.add(i.type + '\u0000' + i.url); iocs.push(i); }
      }
      // (What a Base64 string decodes to is what the other decoders read:
      // Base64 strings side by side would read as one wrapped block.)
      const t = b64 || said;
      if ((novel || lits) && textLen + t.length <= ScriptEval.NOVEL_TEXT) { texts.push(t); textLen += t.length + 1; }
    }
    return { keywords: Array.from(keywords), iocs, text: texts.join('\n') };
  },

  // `s` read as Base64 (either alphabet), 16 to 4096 characters, when it
  // decodes to printable text; else null.
  _scriptEvalBase64Text(s) {
    if (s.length < 16 || s.length > 4096 || !/^[A-Za-z0-9+/\-_]+={0,2}$/.test(s) || s.length % 4 === 1 || !/[0-9+/\-_=]/.test(s)) return null;
    const b = typeof this._decodeBase64 === 'function' ? this._decodeBase64(s) : null;
    if (!b || b.length < 8) return null;
    for (const x of b) if (x < 0x20 ? x !== 0x09 && x !== 0x0a && x !== 0x0d : x > 0x7e) return null;
    return String.fromCharCode.apply(null, b);
  },

  // The command lines a VBScript / JScript candidate built that start
  // PowerShell or cmd.exe, as findings of their own (cmd-eval.js reads
  // each; the PowerShell it starts is evaluated). At most four a file.
  async _scriptEvalLaunches(cand, sourceText) {
    if ((cand.lang !== 'vbs' && cand.lang !== 'js') || this._scriptEvalNested || typeof this._findEmbeddedCommandLines !== 'function') return [];
    const out = [];
    let seen = 0;
    for (const r of (cand.resolved || [])) {
      // (A known piece of a string known in part is not a command line:
      // what is not known may be anything, its closing quote too. The
      // piece that starts the string begins one: the string up to its
      // first unknown (`line`, `notePieces`), which the command line runs
      // on into. The evaluators are told so (`cut`) and see nothing of
      // it: a value that runs into it is not known, and nothing after it
      // is read.)
      if (r && r.piece && typeof r.line !== 'string') continue;
      const cut = !!(r && r.piece);
      const v = typeof r === 'string' ? r : (r && r.piece ? r.line : r && typeof r.v === 'string' ? r.v : '');
      if (!v || v.length > 65536 || ++seen > 4096) continue;
      if (!/\b(?:powershell|pwsh|cmd)(?:\.exe)?\b/i.test(v)) continue;
      for (const c of this._findEmbeddedCommandLines(v, cut)) {
        c.offset = cand.offset;
        c.length = cand.length;
        const prev = this._scriptEvalNested;
        this._scriptEvalNested = cand.lang;
        let f;
        try { f = await this._processScriptEvalCandidate(c, sourceText); } finally { this._scriptEvalNested = prev; }
        if (f) out.push(f);
        if (out.length >= 4) return out;
      }
    }
    return out;
  },

  // Severity of a deobfuscated payload's text, as `_processCommandObfuscation`
  // scores a resolved command.
  _scriptEvalSeverity(text, iocs, layered) {
    let severity = (typeof this._cmdDangerSeverity === 'function') ? this._cmdDangerSeverity(text) : 'medium';
    if (iocs.length && severity !== 'critical') severity = 'high';
    if (layered && severity === 'medium' && ScriptEval.keywordsIn(text).size) severity = 'high';
    return severity;
  },

  // A candidate kept for what the second evaluation of a JScript run
  // gives alone (`own`): the time its finding takes is the allowance's
  // of the second evaluations, as the time of everything only they give
  // (`_scriptEvalAway`, which the parts timed inside have used already).
  async _scriptEvalOwn(cand, sourceText) {
    const eb = this._scriptEvalBudget();
    const away = eb.away, t0 = ScriptEval.now();
    this._scriptEvalOwnRunning = true;
    try { return await this._processScriptEvalCandidate(cand, sourceText); } finally {
      this._scriptEvalOwnRunning = false;
      const took = ScriptEval.now() - t0 - (eb.away - away);
      if (took > 0) {
        eb.spentAway(took);
        if (this._finderBudget) this._finderBudget.start += took;
      }
    }
  },

  // One finding per evaluated script, its Execute / eval layers under it.
  async _processScriptEvalCandidate(cand, sourceText) {
    if (!cand || typeof cand.deobfuscated !== 'string') return null;
    if (cand.own && !this._scriptEvalOwnRunning) return this._scriptEvalOwn(cand, sourceText);
    // What only the second evaluation of a JScript run found (`added`:
    // the last of the candidate's layers and resolved strings, the
    // layers only it ran and their code) is read apart from the rest,
    // and for itself alone: each layer becomes a finding with what its
    // text says, and nothing in it is handed on to an evaluator or a
    // decoder. Whatever the file evaluates after this script has the
    // budgets it would have without the second evaluation: the
    // evaluators' (a command line in such a layer is not read by the
    // cmd.exe and PowerShell evaluators), the decoders', the finders'
    // clock (`_scriptEvalAway`) and the room the file's layers have
    // (`layerRoom`; these layers have a room of their own).
    // A candidate kept for the second evaluation's sake alone (`own`) is
    // all the second's: the strings the first resolved in it too, which
    // without the second no one would have read.
    const more = cand.own ? { layers: (cand.layers || []).length, resolved: (cand.resolved || []).length }
      : cand.added && (cand.added.layers > 0 || cand.added.resolved > 0) ? cand.added : null;
    const first = more ? Object.assign({}, cand, { layers: cand.layers.slice(0, cand.layers.length - more.layers), resolved: cand.resolved.slice(0, cand.resolved.length - more.resolved) }) : cand;
    const second = more ? { layers: cand.layers.slice(cand.layers.length - more.layers), resolved: cand.resolved.slice(cand.resolved.length - more.resolved) } : null;
    const nov = this._scriptEvalNovelty(first, sourceText);
    const built = (cand.layers || []).filter(l => l && l.built).length;
    // A script that reads its property names out of a string table
    // (`window[_0x1a(0x3)]`), or builds its command and member names out
    // of literals (`&("{1}{0}" -f 'm','Item')`, `."V`AlUe"`), is obfuscated
    // even when nothing it hides is dangerous: its readable text is kept,
    // at `info`, which no verdict counts.
    //
    // An Execute / eval of a string the script built is not news on its
    // own (game and installer scripts generate their event handlers that
    // way): its code is, when it says something the source does not.
    //
    // A command line a VBScript / JScript built that starts PowerShell or
    // cmd.exe (`Run "powershell -c …"`) is the next layer: read by the
    // cmd.exe reader and the PowerShell evaluator, its finding under this
    // one; what it reveals counts as this script's.
    const launched = await this._scriptEvalLaunches(first, sourceText);
    // What the script was followed doing with a request's answer: run it
    // (`statements`). Said whatever the script hides: a dropper written
    // in plain text says it too.
    // What it does is said whether or not the evaluation makes a finding
    // (`_scriptEvalBehaviour`): a script whose next stage is in plain
    // text still says what it runs.
    // (And what is new in the layers only the second evaluation found.)
    const { said, nov2 } = this._scriptEvalAway(() => {
      const st = ScriptEval.statements(cand);
      this._scriptEvalKeepBehaviour(cand, st);
      return { said: st, nov2: second ? this._scriptEvalNovelty(second, sourceText) : null };
    });
    // (`mains`: would there be a finding without the second evaluation?
    // Where there would be none, a stop is noted as it would be, and a
    // finding made for what the second gives is the second's alone: its
    // layers have the second's room, and nothing of it is handed to the
    // other decoders.)
    const revealed1 = nov.iocs.length > 0 || ScriptEval.telling(nov.keywords) || launched.some(f => f.severity !== 'info');
    const table1 = !revealed1 && !cand.own && ((cand.computedKeys || 0) >= 5 || (cand.builtNames || 0) >= 1 || launched.length > 0);
    const mains = !cand.own && (revealed1 || table1);
    const revealed = revealed1 || said.length > 0 || (!!nov2 && (nov2.iocs.length > 0 || ScriptEval.telling(nov.keywords.concat(nov2.keywords))));
    const tableOnly = !revealed && table1;
    if (!mains && !cand.own) this._scriptEvalStopNote(cand);
    if (!revealed && !tableOnly) return null;
    const eb0 = this._scriptEvalBudget();
    const t1 = ScriptEval.now(), away1 = eb0.away;
    const L = SCRIPT_LANGS[cand.lang] || SCRIPT_LANGS.js;
    const langName = L.name;
    const cls = { type: langName, ext: L.ext };
    const max = this._scriptEvalBudget().maxOutput;
    const clip = (s, m) => (s.length > m ? s.slice(0, m) + '\n' + L.comment + ' … [truncated]' : s);
    const text = clip(cand.deobfuscated, max);
    const bytesOf = (s) => new TextEncoder().encode(s);

    // The layers' text, together, at most LAYER_TEXT characters a file:
    // each layer is read for indicators and kept on its finding.
    const eb = this._scriptEvalBudget();
    if (eb.layerRoom === undefined) eb.layerRoom = ScriptEval.LAYER_TEXT;
    // (The layers only a second evaluation found have a room of their
    // own, as large, per file.)
    let room = eb;
    // A layer is named by the language that ran it (`cmd.exe powershell
    // -Command`, then `PowerShell Invoke-Expression` inside it).
    const layerFinding = (l, depth, by) => {
      const LL = (l.lang && SCRIPT_LANGS[l.lang]) || L;
      const runBy = by || L;
      const t = clip(l.text || l.code || '', Math.max(256, Math.min(max, room.layerRoom)));
      room.layerRoom -= t.length;
      const b = bytesOf(t);
      // (`marks`: where a layer that runs on into what is not known shows
      // it, `MARK`.)
      const marks = l.marks || null;
      const iocs = (this._extractIOCsFromDecoded(b) || []).filter(i => i && i.url && !hasUnresolvedSentinel(i.url) && !ScriptEval.cutAtPlaceholder(t, i.url, marks));
      // The known pieces of strings its text leaves as written (code from
      // outside the layer): what they say is the layer's, as in a text
      // that could be written. Each is read on its own, as a literal in
      // that text would be: nothing is read across what is not known.
      let said = marks ? ScriptEval.knownWords(t, marks) : t;
      if (l.known && l.known.length) {
        said = said + '\n' + l.known.join('\n');
        const have = new Set(iocs.map(i => i.type + '\u0000' + i.url));
        for (const k of l.known) {
          if (!/[.:/\\@]/.test(k)) continue;
          for (const i of (this._extractIOCsFromDecoded(bytesOf(k)) || [])) {
            if (!i || !i.url || hasUnresolvedSentinel(i.url) || have.has(i.type + '\u0000' + i.url)) continue;
            have.add(i.type + '\u0000' + i.url);
            iocs.push(i);
          }
        }
      }
      const kids = depth < 12 ? (l.layers || []).map(c => layerFinding(c, depth + 1, LL)).filter(Boolean) : [];
      // A layer is rated by what it says: nothing telling, `info`.
      let severity = (iocs.length || ScriptEval.telling(ScriptEval.keywordsIn(said))) ? this._scriptEvalSeverity(said, iocs, true) : 'info';
      severity = EncodedContentDetector._propagateInnerFindings(severity, iocs, kids);
      return {
        type: 'encoded-content',
        findingKind: 'technique',
        severity,
        encoding: runBy.name + ' ' + l.kind,
        technique: runBy.name + ' ' + l.kind,
        offset: cand.offset,
        length: cand.length,
        decodedSize: t.length,
        decodedBytes: b,
        chain: [runBy.name + ' ' + l.kind, LL.name],
        classification: { type: LL.name, ext: LL.ext },
        entropy: this._shannonEntropyBytes(b),
        iocs,
        innerFindings: kids,
        autoDecoded: true,
        canLoad: true,
        ext: LL.ext,
        snippet: (cand.raw || '').substring(0, 120),
        _deobfuscatedText: t,
        _scriptEval: cand.lang,
      };
    };
    const layers = mains ? (first.layers || []).map(l => layerFinding(l, 0)).filter(Boolean) : [];
    const layers1 = layers.length;
    const rest = mains ? (second ? second.layers : []) : (cand.layers || []);
    if (rest.length) {
      room = eb.secondRoom || (eb.secondRoom = { layerRoom: ScriptEval.LAYER_TEXT });
      for (const f of this._scriptEvalAway(() => rest.map(l => layerFinding(l, 0)).filter(Boolean))) layers.push(f);
      room = eb;
    }

    // What the script built may itself be encoded (a `powershell -enc`
    // command line, a Base64 blob it decodes later): the other decoders
    // read the strings that are not already in the file.
    let nested = [];
    if (mains && nov.text && nov.text.length >= 16 && !this._scriptEvalNested) {
      try {
        const det = new EncodedContentDetector({
          maxRecursionDepth: Math.max(1, this.maxRecursionDepth - 1),
          maxCandidatesPerType: this.maxCandidatesPerType,
          aggressive: this._aggressive,
          bruteforce: this._bruteforce,
          _finderBudget: this._finderBudget,
        });
        // The language whose new text this is: its own evaluator does not
        // read it again; another language's does (a macro's string that
        // starts PowerShell).
        det._scriptEvalNested = cand.lang || true;
        nested = await det.scan(nov.text, bytesOf(nov.text), { fileType: '' });
        nested = (nested || []).filter(f => f && f.encoding !== 'finder-budget' && !f._detectionOnly);
        for (const f of nested) this._prependChainRecursive(f, [langName + ' deobfuscation']);
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        nested = [];
      }
    }

    const bytes = bytesOf(text);
    const iocs = nov.iocs.slice();
    if (nov2) for (const i of nov2.iocs) if (!iocs.some(x => x.type === i.type && x.url === i.url)) iocs.push(i);
    let severity = tableOnly ? 'info' : this._scriptEvalSeverity(nov2 && nov2.text ? nov.text + '\n' + nov2.text : nov.text, iocs, built > 0);
    const inner = layers.concat(launched, nested);
    severity = EncodedContentDetector._propagateInnerFindings(severity, iocs, inner);
    // The download-and-run statement, a detection of its own, rated by
    // its form (`ScriptEval.rating`).
    for (const st of said) {
      const sev = st.rating;
      iocs.push({ type: IOC.PATTERN, url: 'Download and run: ' + st.text, severity: sev });
      const rank = { critical: 4, high: 3, medium: 2, low: 1, info: 1 };
      if ((rank[sev] || 0) > (rank[severity] || 0)) severity = sev;
    }
    const technique = langName + ' deobfuscation';
    // What the finding would be without the second evaluation, where
    // that gave it something (`_asFirst`: its rating and indicators;
    // null: there would be none): what a finding is compared with when
    // the text is read a second time (`scan`), so that reading keeps
    // what it would keep without the second evaluation.
    let asFirst;
    if (!mains) asFirst = null;
    else if (more || said.length) {
      asFirst = this._scriptEvalAway(() => {
        const i1 = nov.iocs.slice();
        const s1 = table1 ? 'info' : this._scriptEvalSeverity(nov.text, i1, (first.layers || []).some(l => l && l.built));
        return { encoding: technique, severity: EncodedContentDetector._propagateInnerFindings(s1, i1, layers.slice(0, layers1).concat(launched, nested)), iocs: i1 };
      });
    }
    // (The time a finding of the second's alone took to make: its
    // allowance's, `_scriptEvalAway`.)
    if (!mains) {
      const took = ScriptEval.now() - t1 - (eb0.away - away1);
      if (took > 0) { eb0.spentAway(took); if (this._finderBudget) this._finderBudget.start += took; }
    }
    const out = {
      type: 'encoded-content',
      findingKind: 'technique',
      severity,
      encoding: technique,
      technique,
      offset: cand.offset,
      length: cand.length,
      decodedSize: text.length,
      decodedBytes: bytes,
      chain: [technique, langName],
      classification: cls,
      entropy: this._shannonEntropyBytes(bytes),
      // (What a statement reports, said once: `ASSUMED`.)
      hint: said.length ? 'Download and run: ' + said[0].text + ' (' + ScriptEval.ASSUMED + ')'
        : cand.stopped ? 'Evaluation stopped early (' + cand.stopped + '): what was resolved before it is shown'
        : (cand.counts && cand.counts.loopsCut) ? 'A loop was cut short: what it builds is not shown'
          : (cand.counts && cand.counts.armsSkipped) ? 'Branches nested too deep were not followed: what they build is not shown' : undefined,
      iocs,
      innerFindings: inner,
      autoDecoded: true,
      canLoad: true,
      ext: cls.ext,
      snippet: (cand.raw || '').substring(0, 120),
      _deobfuscatedText: text,
      _obfuscatedText: cand.raw,
      _scriptEval: cand.lang,
    };
    if (asFirst !== undefined) out._asFirst = asFirst;
    return out;
  },

  // A run's behaviour, kept on the file's budget for the root scan to
  // hand on (`_scriptEvalBehaviourStubs`), when it says something: a call
  // on the script's way or in a branch (not only in functions nothing
  // calls, a library's), a value from outside that reached something
  // there (a registry value the decoder is keyed on), or a statement. At
  // most 8 a file.
  _scriptEvalKeepBehaviour(cand, said) {
    const effects = cand.effects || [];
    const used = (cand.needs || []).some(n => (n.usedBy || []).some(u => !u.uncalled));
    // (Or when the evaluation that would say it did not run or ended
    // early, `model`: what the script does was not followed to its end.
    // Said of a script with a dropper's shapes, or with something listed;
    // a plain library stopped for its size is quiet, as a stop is.)
    // (Nor one that met only what prints, waits or ends the script and
    // shows nothing that runs or fetches: `light`.)
    const short = !!(cand.model && cand.model.stopped) && !!((cand.hides && !(cand.model.light && !cand.sinks)) || effects.length || (cand.needs || []).length);
    if (!said.length && !used && !effects.some(e => e.when !== 'uncalled') && !short) return;
    // (Past a cap, the list is cut: said, as a part not read.)
    const cut = ScriptEval.worldCut(Object.assign({}, cand.worldMore, { statements: said.left || 0 }));
    if (cut) this._scriptEvalNote(cand.lang, 'listed only part of what the script does', cut, true);
    const eb = this._scriptEvalBudget();
    const list = eb.behaviours || (eb.behaviours = []);
    if (list.length < 8) list.push(this._scriptEvalBehaviour(cand, said));
  },

  // The root scan's stubs for them (`from`: those kept since), which the
  // analysis records on the file (`findings.scriptBehaviour`,
  // App._mergeEncodedFindingIocs) for the report (report-facts.js,
  // `scriptRun`).
  _scriptEvalBehaviourStubs(from) {
    const fb = this._finderBudget;
    const list = (fb && fb.scriptEval && fb.scriptEval.behaviours) || [];
    return list.slice(from || 0).map(b => ({
      type: 'encoded-content', severity: 'info', encoding: 'script-behaviour', offset: 0, length: 0, decodedSize: 0, decodedBytes: null,
      chain: ['script-behaviour'], classification: { type: null, ext: null }, entropy: 0, hint: '', iocs: [], innerFindings: [],
      autoDecoded: false, canLoad: false, snippet: '', _detectionOnly: true, _behaviour: b,
    }));
  },

  // What the report says of an evaluation (report-facts.js, `scriptRun`):
  // what the script reached outside itself, what it would need, what it
  // was followed doing with it, and how far the evaluation went. Plain
  // data, capped (`World`); null when there is nothing to say.
  // (JavaScript's are the second evaluation's, the host model's
  // (jscript-obfuscation.js, `run`): `cand.model` has how it went, where
  // it stopped or why it did not run, and its own counts.)
  _scriptEvalBehaviour(cand, said) {
    const m = cand.model || null;
    const c = (m && m.counts) || cand.counts || {};
    // (The calls a value from outside reached first, then the rest, each
    // in the script's order.)
    const all = cand.effects || [];
    const pick = all.map((e, i) => i).sort((a, b) => ((all[b].from ? 1 : 0) - (all[a].from ? 1 : 0)) || a - b).slice(0, 64).sort((a, b) => a - b);
    const effects = pick.map(i => all[i]);
    const needs = (cand.needs || []).filter(n => n.unlisted || (n.usedBy || []).length).concat((cand.needs || []).filter(n => !n.unlisted && !(n.usedBy || []).length)).slice(0, 32);
    const more = cand.worldMore || {};
    const sum = (m) => { let t = 0; for (const k in m || {}) t += m[k]; return t; };
    const evaluation = {
      stopped: (m ? m.stopped : cand.stopped) || null,
      dropped: c.dropped || 0,
      droppedWhy: (c.droppedWhy || []).slice(0, 8),
      notModeled: (c.notModeled || []).slice(0, 12),
      loopsCut: c.loopsCut || 0,
      armsSkipped: c.armsSkipped || 0,
      effectsLeft: sum(more.effects) + Math.max(0, all.length - effects.length),
      needsLeft: sum(more.needs) + Math.max(0, (cand.needs || []).length - needs.length),
      cut: ScriptEval.worldCut(Object.assign({}, more, { statements: said.left || 0 })),
    };
    return { lang: cand.lang, effects, needs, statements: said.map(x => x.text), evaluation };
  },
});
