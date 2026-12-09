// ════════════════════════════════════════════════════════════════════════════
// cmd-eval.js — cmd.exe deobfuscation: a bounded reader of what a batch
// file or a command line runs.
//
// cmd.exe reads a line in phases, and obfuscators (Invoke-DOSfuscation,
// droppers' launchers) build on each: percent expansion (`%VAR%`,
// `%VAR:~n,m%` substrings of variables every Windows has, `%VAR:a=b%`
// substitution), carets and quotes inside words (`c^e^r""tutil`),
// `set` chains, delayed expansion (`!VAR!`, `cmd /V:ON`), `for /f` and
// `for /l` loops that assemble a command a character at a time, `call`
// for a second expansion, and a command echoed into `| cmd` or into
// `cmd /c "…"` to be read again. This file follows those phases on the
// text — never running anything — and keeps the commands that would
// run, each written out with its variables expanded, its carets and
// empty quotes gone. A command that starts PowerShell
// (`powershell -enc …`, `powershell -c "…"`, `… | powershell -`) is the
// next layer and is read by the PowerShell evaluator (ps-obfuscation.js).
//
// What cannot be known (TEMP, the user's name, a file's contents,
// `%RANDOM%`, a command's output) stays as the script wrote it.
// Bounds: PARSER_LIMITS.SCRIPT_EVAL_*, per file, shared with the other
// evaluators (steps, time, memory, layers).
// ════════════════════════════════════════════════════════════════════════════

const CmdEval = (() => {
  const BudgetError = ScriptEval.BudgetError;

  // Variables every Windows has, with the values cmd.exe reports.
  const DEFAULT_ENV = {
    comspec: 'C:\\Windows\\system32\\cmd.exe', pathext: '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC',
    systemroot: 'C:\\Windows', windir: 'C:\\Windows', programfiles: 'C:\\Program Files',
    'programfiles(x86)': 'C:\\Program Files (x86)', programw6432: 'C:\\Program Files', programdata: 'C:\\ProgramData',
    allusersprofile: 'C:\\ProgramData', public: 'C:\\Users\\Public', os: 'Windows_NT', processor_architecture: 'AMD64',
    homedrive: 'C:', systemdrive: 'C:', commonprogramfiles: 'C:\\Program Files\\Common Files',
    'commonprogramfiles(x86)': 'C:\\Program Files (x86)\\Common Files', commonprogramw6432: 'C:\\Program Files\\Common Files',
    driverdata: 'C:\\Windows\\System32\\Drivers\\DriverData', cmdextversion: '2',
  };

  // A value that is there but not known (the user's TEMP, %RANDOM%, …).
  const UNKNOWN = Object.freeze({ unknown: true });

  // Variables known at one end: the user's profile folders. A substring
  // that falls inside the known part is known (`%TMP:~-2,1%` is `m`).
  const PARTIAL_ENV = {
    temp: { prefix: 'C:\\Users\\', suffix: '\\AppData\\Local\\Temp' },
    tmp: { prefix: 'C:\\Users\\', suffix: '\\AppData\\Local\\Temp' },
    localappdata: { prefix: 'C:\\Users\\', suffix: '\\AppData\\Local' },
    appdata: { prefix: 'C:\\Users\\', suffix: '\\AppData\\Roaming' },
    userprofile: { prefix: 'C:\\Users\\', suffix: '' },
    homepath: { prefix: '\\Users\\', suffix: '' },
  };

  // `%VAR:~s,l%` of a value known only at its ends, when the cut falls
  // inside them.
  function partialSubstring(pv, s, l) {
    if (s >= 0) {
      if (l === null || l < 0) return null;
      return s + l <= pv.prefix.length ? pv.prefix.slice(s, s + l) : null;
    }
    const k = -s;
    if (k > pv.suffix.length) return null;
    const tail = pv.suffix.slice(pv.suffix.length - k);
    if (l === null) return tail;
    if (l >= 0) return tail.slice(0, l);
    return -l <= tail.length ? tail.slice(0, tail.length + l) : '';
  }
  const FAIL = Object.freeze({ cmdFail: true });
  const fail = () => { throw FAIL; };

  const MAX_LINES = 1 << 16;
  const MAX_CALL = 32;
  const MAX_SETLOCAL = 32;
  const MAX_RECORDS = 4096;
  // Delimiters between a command's words.
  const isDelim = (c) => c === ' ' || c === '\t' || c === ',' || c === ';' || c === '=' || c === '\u00a0' || c === '\x0b' || c === '\x0c';

  class Ctx {
    constructor(env, delayed, batch) {
      this.env = env;           // Map: lower-cased name → value (or UNKNOWN)
      this.delayed = delayed;
      this.batch = batch;
      this.forVars = null;      // Map: letter → value, inside a for loop
      this.stack = [];          // setlocal
      this.wild = false;        // every variable unknown (`Runner.runCmd`)
    }
    child(delayed, budget) {
      if (budget) budget.work(this.env.size * 4);
      const c = new Ctx(new Map(this.env), delayed === undefined ? this.delayed : delayed, false);
      c.wild = this.wild;
      return c;
    }
  }

  class Runner {
    constructor(budget, opts) {
      this.b = budget;
      this.records = [];        // { text, depth, layer } the commands that run
      this.layers = [];         // [{ kind, code, text, lang, layers }]
      this.layerStack = [];
      this.callDepth = 0;
      this.ps = opts && opts.ps;    // a PowerShell evaluator to hand `powershell …` to
      this.stopped = null;
      this.resolved = [];
      this.chars = 0;
      this.built = 0;           // commands written in an obfuscated line
      this.lineObf = false;
      // The text runs on, past its end, into what is not known (a command
      // line from the known start of a string a script built in part,
      // script-eval.js `_scriptEvalLaunches`). A command that runs into it
      // (`cut` on its node) is not known: a variable it sets is not, nor
      // a PowerShell value it holds; what it shows ends where it does.
      this.cut = !!(opts && opts.cut);
      this.openLine = false;    // the line being parsed runs into it
    }

    // ── Phase 1: percent expansion ──

    lookup(ctx, name) {
      if (ctx.wild) return UNKNOWN;
      const k = name.toLowerCase();
      if (ctx.env.has(k)) return ctx.env.get(k);
      if (Object.prototype.hasOwnProperty.call(DEFAULT_ENV, k)) return DEFAULT_ENV[k];
      if (/^(?:random|time|date|cd|errorlevel|cmdcmdline|__cd__|__appdir__|highestnumanodenumber)$/.test(k)) return UNKNOWN;
      if (Object.prototype.hasOwnProperty.call(PARTIAL_ENV, k)) return PARTIAL_ENV[k];
      return null;
    }

    // `%VAR%`, `%VAR:~s,l%`, `%VAR:a=b%`: the value, UNKNOWN, or null for
    // a variable that is not defined.
    varValue(ctx, body) {
      const colon = body.indexOf(':');
      const name = colon < 0 ? body : body.slice(0, colon);
      if (!name) return null;
      let v = this.lookup(ctx, name);
      if (v === null || v === UNKNOWN) return v;
      if (typeof v !== 'string' && colon < 0) return UNKNOWN;
      if (colon < 0) return v;
      const op = body.slice(colon + 1);
      const m = /^~\s*([+-]?)(?:(?<=[+-])\s*)?(\d{1,9})\s*(?:,\s*([+-]?)(?:(?<=[+-])\s*)?(\d{1,9})\s*)?$/.exec(op);
      if (m && typeof v !== 'string') { const r = partialSubstring(v, Number(m[1] + m[2]), m[4] === undefined ? null : Number(m[3] + m[4])); return r === null ? UNKNOWN : r; }
      if (typeof v !== 'string') return UNKNOWN;
      if (m) return substring(v, Number(m[1] + m[2]), m[4] === undefined ? null : Number(m[3] + m[4]));
      const eq = op.indexOf('=');
      if (eq > 0) {
        let from = op.slice(0, eq);
        const to = op.slice(eq + 1);
        const star = from[0] === '*';
        if (star) from = from.slice(1);
        if (!from) return v;
        const low = v.toLowerCase(), f = from.toLowerCase();
        if (star) { const j = low.indexOf(f); return j < 0 ? v : to + v.slice(j + from.length); }
        let out = '', i = 0, j;
        while ((j = low.indexOf(f, i)) >= 0) { out += v.slice(i, j) + to; i = j + from.length; if (out.length > this.b.maxString) fail(); }
        return out + v.slice(i);
      }
      return null;
    }

    percent(text, ctx) {
      if (text.indexOf('%') < 0) return text;
      this.b.work(text.length);
      let out = '';
      let i = 0;
      const n = text.length;
      let nl = -2;
      while (i < n) {
        const j = text.indexOf('%', i);
        if (j < 0) { out += text.slice(i); break; }
        if (nl !== -1 && nl <= j) nl = text.indexOf('\n', j + 1);
        out += text.slice(i, j);
        const d = text[j + 1];
        if (ctx.batch && d === '%') { out += '%'; i = j + 2; continue; }
        if (ctx.batch && d !== undefined && /[0-9*]/.test(d)) { out += '%' + d; i = j + 2; continue; }
        if (d === '~') { out += '%'; i = j + 1; continue; }
        const k = text.indexOf('%', j + 1);
        if (k < 0 || (nl >= 0 && nl < k)) { out += ctx.batch ? '' : '%'; i = j + 1; continue; }
        const body = text.slice(j + 1, k);
        const v = body ? this.varValue(ctx, body) : null;
        if (typeof v === 'string') { out += v; i = k + 1; }
        else if (v === UNKNOWN) { out += '%' + body + '%'; i = k + 1; }
        else if (ctx.batch) {
          // A batch file drops a variable that is not defined; one the
          // environment may hold (TEMP) stays as it was written.
          out += body && /^[A-Za-z_][\w()]*$/.test(body.split(':')[0]) && body.indexOf(':') < 0 ? '%' + body + '%' : '';
          i = k + 1;
        } else { out += '%' + body; i = k; }
        if (out.length > this.b.maxString) fail();
      }
      if (out.length >= 65536) this.b.churn(out.length * 2);
      return out;
    }

    // ── Phase 5: delayed expansion (`!VAR!`) ──

    delayedExpand(text, ctx) {
      if (!ctx.delayed || text.indexOf('!') < 0) return text;
      this.b.work(text.length);
      let out = '';
      let i = 0;
      const n = text.length;
      while (i < n) {
        // The run up to the next caret or `!`, in one piece.
        let j = i;
        while (j < n) { const x = text.charCodeAt(j); if (x === 94 || x === 33) break; j++; }
        if (j > i) { out += text.slice(i, j); i = j; if (out.length > this.b.maxString) fail(); if (i >= n) break; }
        const c = text[i];
        if (c === '^') { if (i + 1 < n) out += text[i + 1]; i += 2; continue; }
        let k = text.indexOf('!', i + 1);
        if (k < 0) { i++; continue; }
        // `!VAR:str=repl!`: the string to replace runs to the `=` and may
        // hold a `!` (`!V:*V!=!` cuts off a leading "V!"). Looked for
        // within a short reach of the colon.
        const c0 = text.slice(i + 1, k).indexOf(':');
        const colon = c0 < 0 ? -1 : i + 1 + c0;
        if (colon > i && text[colon + 1] !== '~') {
          const w = text.slice(colon + 1, colon + 257);
          const e0 = w.indexOf('=');
          const eq = e0 < 0 ? -1 : colon + 1 + e0;
          if (eq > k && !/\n/.test(text.slice(colon, eq))) { const k2 = text.indexOf('!', eq + 1); if (k2 > 0) k = k2; }
        }
        const body = text.slice(i + 1, k);
        const v = body ? this.varValue(ctx, body) : null;
        if (typeof v === 'string') { out += v; i = k + 1; }
        else if (v === UNKNOWN) { out += '!' + body + '!'; i = k + 1; }
        // Not defined: a batch file drops it; the command line keeps it
        // as written (the obfuscators count on it: `!V!!X:~%i,1!` in a
        // loop starts with the five characters `!V!` and cuts them off).
        else { if (!ctx.batch) out += '!' + body + '!'; i = k + 1; }
        if (out.length > this.b.maxString) fail();
      }
      if (out.length >= 65536) this.b.churn(out.length * 2);
      return out;
    }

    // `%a` / `%~a` of the for loops around.
    forExpand(text, ctx) {
      if (!ctx.forVars || text.indexOf('%') < 0) return text;
      this.b.work(text.length);
      return text.replace(/%(~?)([^\s%,;=])/g, (m, t, c) => {
        if (!ctx.forVars.has(c)) return m;
        const v = ctx.forVars.get(c);
        return t ? v.replace(/^"|"$/g, '') : v;
      });
    }

    // ── Phase 2: a line into commands ──
    //
    // { k: 'seq', items: [{ op, pipe }] }, a pipe { k: 'pipe', cmds },
    // a command { k: 'cmd', text } (carets gone, quotes kept), a block
    // { k: 'block', seq }, and `if` / `for` whose body is the rest of the
    // line.

    // (`open`: `s` runs on into what is not known; the commands that
    // reach its end are marked `cut`.)
    parseLine(s, open) {
      this.b.work(s.length);
      const p = { s, i: 0, n: s.length };
      const was = this.openLine;
      this.openLine = !!open;
      try { return this.parseSeq(p, false); } finally { this.openLine = was; }
    }

    parseSeq(p, inBlock) {
      const items = [];
      let op = '&';
      for (;;) {
        this.skipDelims(p, true);
        if (p.i >= p.n) break;
        if (inBlock && p.s[p.i] === ')') break;
        const pipe = this.parsePipe(p, inBlock);
        if (pipe) items.push({ op, pipe });
        // However they are separated (`&`, `&&`, a line break inside a
        // block or after a caret): a logical line of a megabyte of
        // continued lines is hundreds of thousands of commands.
        if (items.length > MAX_LINES) fail();
        const c = p.s[p.i], d = p.s[p.i + 1];
        if (c === '&' && d === '&') { op = '&&'; p.i += 2; continue; }
        if (c === '|' && d === '|') { op = '||'; p.i += 2; continue; }
        if (c === '&') { op = '&'; p.i++; continue; }
        if (c === '\n') { op = '&'; p.i++; continue; }
        if (p.i >= p.n || (inBlock && c === ')')) break;
        p.i++;
        if (items.length > 4096) fail();
      }
      return { k: 'seq', items };
    }

    skipDelims(p, nl) {
      while (p.i < p.n && (isDelim(p.s[p.i]) || p.s[p.i] === '@' || (nl && p.s[p.i] === '\n'))) p.i++;
    }

    parsePipe(p, inBlock) {
      const cmds = [];
      for (;;) {
        const c = this.parseCmd(p, inBlock);
        if (c) cmds.push(c);
        if (cmds.length > MAX_LINES) fail();
        if (p.s[p.i] === '|' && p.s[p.i + 1] !== '|') { p.i++; continue; }
        break;
      }
      return cmds.length ? { k: 'pipe', cmds } : null;
    }

    parseCmd(p, inBlock) {
      this.skipDelims(p, false);
      this.b.tick(1);
      if (p.i >= p.n) return null;
      if (p.s[p.i] === '(') {
        p.i++;
        if (++this.nest > 64) fail();
        const seq = this.parseSeq(p, true);
        this.nest--;
        if (p.s[p.i] === ')') p.i++;
        this.skipRedirects(p);
        return { k: 'block', seq };
      }
      const start = p.i;
      // The first word, carets removed, decides `if` / `for` / `rem`.
      const w = this.peekWord(p);
      const lw = w.toLowerCase();
      if (lw === 'rem' || lw.startsWith('::')) { while (p.i < p.n && p.s[p.i] !== '\n') p.i++; return null; }
      if (lw === 'if' || lw === 'for') return this.parseControl(p, lw, inBlock);
      // The command's text is taken in runs between the characters that
      // change it (a caret, a redirection), not a character at a time: a
      // megabyte command would otherwise be a million string pieces.
      let text = '';
      let q = false;
      let from = p.i;
      const flush = (to) => { if (to > from) { text += p.s.slice(from, to); if (text.length > this.b.maxString) fail(); } };
      const isEcho = /^echo/.test(lw);
      while (p.i < p.n) {
        const c = p.s[p.i];
        if (c === '"') { q = !q; p.i++; continue; }
        if (q) { if (c === '\n') break; p.i++; continue; }
        if (c === '^') {
          flush(p.i);
          const d = p.s[p.i + 1];
          // The character after a caret is kept, a line break dropped.
          from = d === '\n' ? p.i + 2 : p.i + 1;
          p.i += 2;
          continue;
        }
        if (c === '&' || c === '|' || c === '\n') break;
        if (c === ')' && inBlock && !isEcho) break;
        if (c === '<' || c === '>' || ((c === '1' || c === '2') && p.s[p.i + 1] === '>' && (p.i === start || isDelim(p.s[p.i - 1])))) { flush(p.i); this.skipRedirect(p); from = p.i; continue; }
        p.i++;
      }
      flush(Math.min(p.i, p.n));
      return this.openLine && p.i >= p.n ? { k: 'cmd', text, cut: true } : { k: 'cmd', text };
    }

    peekWord(p) {
      let j = p.i, w = '';
      while (j < p.n && w.length < 16) {
        const c = p.s[j];
        if (c === '^') { j += 2; if (p.s[j - 1] !== undefined) w += p.s[j - 1]; continue; }
        if (isDelim(c) || c === '(' || c === '&' || c === '|' || c === '\n' || c === '"' || c === '/' || c === '<' || c === '>') break;
        w += c;
        j++;
      }
      return w;
    }

    skipRedirects(p) {
      for (;;) {
        this.skipDelims(p, false);
        const c = p.s[p.i];
        if (c === '<' || c === '>' || ((c === '1' || c === '2') && p.s[p.i + 1] === '>')) this.skipRedirect(p); else return;
      }
    }

    skipRedirect(p) {
      if (p.s[p.i] === '1' || p.s[p.i] === '2') p.i++;
      p.i++;
      if (p.s[p.i] === '>') p.i++;
      if (p.s[p.i] === '&') { p.i++; while (p.i < p.n && /\d/.test(p.s[p.i])) p.i++; return; }
      while (p.i < p.n && isDelim(p.s[p.i])) p.i++;
      let q = false;
      while (p.i < p.n) {
        const c = p.s[p.i];
        if (c === '"') q = !q;
        else if (!q && (isDelim(c) || c === '&' || c === '|' || c === '\n' || c === ')')) break;
        p.i++;
      }
    }

    // `if …` / `for …`: the head up to the body (carets removed, quotes
    // kept), then the body: a block, or the rest of the line.
    parseControl(p, kw, inBlock) {
      let head = '';
      let q = false;
      // The head ends at `do` (for) or after the condition (if): read
      // words until then.
      const words = [];
      let cur = '';
      const push = () => { if (cur) { words.push(cur); cur = ''; } };
      let bodyAt = -1;
      while (p.i < p.n) {
        const c = p.s[p.i];
        if (c === '"') { q = !q; cur += c; head += c; p.i++; continue; }
        if (q) { cur += c; head += c; p.i++; continue; }
        if (c === '^') { const d = p.s[p.i + 1]; if (d !== undefined && d !== '\n') { cur += d; head += d; } p.i += 2; continue; }
        if (c === '(' && kw === 'for' && words.length && /^in$/i.test(words[words.length - 1]) && !cur) {
          // The set: up to its closing parenthesis.
          let depth = 0, set = '';
          let qq = false;
          for (; p.i < p.n; p.i++) {
            const e = p.s[p.i];
            if (e === '"') qq = !qq;
            if (e === '^' && !qq) { p.i++; set += p.s[p.i] || ''; continue; }
            if (!qq && e === '(') { depth++; if (depth === 1) continue; }
            if (!qq && e === ')') { depth--; if (depth === 0) { p.i++; break; } }
            set += e;
          }
          words.push({ set });
          head += '(' + set + ')';
          continue;
        }
        if (isDelim(c) && !(kw === 'if' && c === '=')) { push(); head += ' '; p.i++; 
          if (kw === 'for' && words.length && typeof words[words.length - 1] === 'string' && /^do$/i.test(words[words.length - 1])) { bodyAt = p.i; break; }
          if (kw === 'if' && this.ifHeadDone(words)) { bodyAt = p.i; break; }
          continue; }
        if (c === '(' && kw === 'if') { if (cur) push(); if (this.ifHeadDone(words)) { bodyAt = p.i; break; } }
        if (c === '(' && kw === 'for' && /^do$/i.test(cur)) { push(); bodyAt = p.i; break; }
        if (c === '&' || c === '|' || c === '\n') break;
        cur += c;
        head += c;
        p.i++;
      }
      push();
      // (A head that runs into what is not known: its condition or set is
      // not known, and nothing runs.)
      if (bodyAt < 0) return this.openLine && p.i >= p.n ? { k: 'cmd', text: head, cut: true } : { k: 'cmd', text: head };
      this.skipDelims(p, false);
      let body;
      // The body is the rest of the line, a block first or not: `do (…)
      // & if …` runs the `if` on every pass, `if c (set a=1) & goto x`
      // jumps only when c holds. An if's block may be followed by `else`.
      if (p.s[p.i] === '(' && kw === 'if') {
        p.i++;
        if (++this.nest > 64) fail();
        const blk = this.parseSeq(p, true);
        this.nest--;
        if (p.s[p.i] === ')') p.i++;
        const save = p.i;
        this.skipDelims(p, false);
        if (/^else\b/i.test(p.s.slice(p.i, p.i + 5))) {
          p.i += 4;
          if (++this.nest > 64) fail();
          const alt = this.parseSeq(p, inBlock);
          this.nest--;
          return { k: kw, words, body: { k: 'seq', items: [{ op: '&', pipe: { k: 'pipe', cmds: [{ k: 'block', seq: blk }] } }] }, alt };
        }
        p.i = save;
        if (++this.nest > 64) fail();
        const more = this.parseSeq(p, inBlock);
        this.nest--;
        return { k: kw, words, body: { k: 'seq', items: [{ op: '&', pipe: { k: 'pipe', cmds: [{ k: 'block', seq: blk }] } }].concat(more.items) }, alt: null };
      }
      if (++this.nest > 64) fail();
      body = this.parseSeq(p, inBlock);
      this.nest--;
      return { k: kw, words, body, alt: null };
    }

    // Has an `if` head read its condition?
    ifHeadDone(words) {
      let i = 1;
      const w = (k) => (typeof words[k] === 'string' ? words[k].toLowerCase() : '');
      if (w(i) === '/i') i++;
      if (w(i) === 'not') i++;
      const a = w(i);
      if (a === 'defined' || a === 'exist' || a === 'errorlevel' || a === 'cmdextversion') return words.length >= i + 2;
      if (typeof words[i] === 'string' && words[i].includes('==')) return words[i].indexOf('==') < words[i].length - 2 || words.length >= i + 2;
      if (words.length >= i + 2 && typeof words[i + 1] === 'string' && /^(?:==|equ|neq|lss|leq|gtr|geq)$/i.test(words[i + 1])) return words.length >= i + 3;
      if (typeof words[i + 1] === 'string' && words[i + 1].startsWith('==')) return words[i + 1].length > 2 || words.length >= i + 3;
      return false;
    }

    // ── Running ──

    runText(text, ctx, depth) {
      // Logical lines: a caret at the end joins the next line; a
      // parenthesised block runs on until it closes.
      const lines = splitLines(text, this.b);
      if (lines.length > MAX_LINES) fail();
      const labels = new Map();
      const jumps = new Map();
      lines.forEach((l, i) => { const m = /^\s*:([^\s:+&|<>]+)/.exec(l); if (m && !labels.has(m[1].toLowerCase())) labels.set(m[1].toLowerCase(), i); });
      for (let li = 0; li < lines.length; li++) {
        this.b.tick(1);
        const line = lines[li];
        const open = this.cut && depth === 0 && li === lines.length - 1;
        // The file's labels and comments stay in the listing, in their
        // place (at its top level).
        if (/^\s*(?::|@?rem(?:[\s.:]|$))/i.test(line)) { if (depth === 0 && !this.layerStack.length) this.note(line.trim()); continue; }
        this.lineObf = depth > 0 ? this.lineObf : OBFUSCATED_LINE.test(line);
        const expanded = this.percent(line, ctx);
        let seq;
        this.nest = 0;
        // A line of more separators than a line may have commands is
        // not read (parseSeq would fail once it had built them all).
        if (separators(expanded) > MAX_LINES) continue;
        try { seq = this.parseLine(expanded, open); } catch (e) { if (e === FAIL) continue; throw e; }
        const r = this.runSeq(seq, ctx, depth, null);
        if (r && r.exit) return r;
        if (r && r.goto !== undefined) {
          if (r.goto === ':eof') return null;
          const at = labels.get(r.goto);
          if (at === undefined) return null;
          // A loop whose exit depends on what is not known (`shift`,
          // `%1`) runs on: a label jumped to this often is left.
          const n = (jumps.get(at) || 0) + 1;
          if (n > 1024) return null;
          jumps.set(at, n);
          li = at;
        }
      }
      return null;
    }

    runSeq(seq, ctx, depth, out) {
      for (const it of seq.items) {
        if (it.op === '||') continue;
        const r = this.runPipe(it.pipe, ctx, depth, out);
        if (r) return r;
      }
      return null;
    }

    runPipe(pipe, ctx, depth, out) {
      if (pipe.cmds.length === 1) return this.runCmd(pipe.cmds[0], ctx, depth, out, null);
      // Each side of a pipe runs in a cmd.exe of its own, which reads its
      // text again (percent expansion too); what one writes the next reads.
      let input = null;
      for (let k = 0; k < pipe.cmds.length; k++) {
        const last = k === pipe.cmds.length - 1;
        const sink = last ? out : [];
        const child = ctx.child(undefined, this.b);
        child.batch = false;
        const c = pipe.cmds[k];
        const again = c.k === 'cmd' ? { k: 'cmd', text: this.percent(c.text, child), cut: c.cut } : c;
        this.runCmd(again, child, depth, sink, input);
        input = last ? null : sink;
        // (What is not known may close a quote and run in this cmd.exe.)
        if (c.cut) ctx.wild = true;
      }
      return null;
    }

    runCmd(c, ctx, depth, out, input) {
      this.b.tick(1);
      if (c.k === 'block') return this.runSeq(c.seq, ctx, depth, out);
      if (c.k === 'if') return this.runIf(c, ctx, depth, out);
      if (c.k === 'for') return this.runFor(c, ctx, depth, out);
      if (!c.cut) return this.runCommand(c, ctx, depth, out, input, false);
      // A command that runs into what is not known may be any command
      // after its known start: once it has run (a loop runs it again), no
      // variable is known.
      try { return this.runCommand(c, ctx, depth, out, input, true); } finally { ctx.wild = true; }
    }

    runCommand(c, ctx, depth, out, input, cut) {
      let text = this.forExpand(c.text, ctx);
      text = this.delayedExpand(text, ctx);
      text = text.replace(/^[\s,;=@]+/, '');
      if (!text) return null;
      const m = /^("?)([^\s,;="/(]+)\1/.exec(text) || /^"([^"]*)"/.exec(text);
      const word = m ? (m[2] !== undefined ? m[2] : m[1]).replace(/"/g, '') : (/^[^\s,;=]*/.exec(text) || [''])[0];
      const name = commandKey(word);
      const rest = m ? text.slice(m[0].length) : text.slice(word.length);
      switch (name) {
        case 'set': return cut ? null : this.runSet(rest, ctx);
        case 'echo': case 'echo.': {
          const t = name === 'echo.' ? rest : rest.slice(1);
          if (name === 'echo' && /^\s*(?:on|off)\s*$/i.test(rest)) return null;
          // (What it writes for the next command to read is not known.)
          if (out && cut) return null;
          if (out) {
            for (const l of t.split('\n')) { out.push(l); if (out.length > MAX_LINES) fail(); }
            this.b.hold(t.length * 2 + 64);
            return null;
          }
          this.record(text, depth, false, cut);
          return null;
        }
        case 'call': {
          const t = rest.replace(/^[\s,;=]+/, '');
          if (!t || t[0] === ':') return null;
          if (++this.callDepth > MAX_CALL) { this.callDepth--; return null; }
          try {
            const again = this.percent(t, ctx);
            this.nest = 0;
            const seq = this.parseLine(again, cut);
            this.runSeq(seq, ctx, depth, out);
          } finally { this.callDepth--; }
          return null;
        }
        case 'cmd': return this.runCmdExe(text, rest, ctx, depth, out, input, cut);
        case 'powershell': case 'pwsh': this.record(text, depth, true, cut); this.runPowerShell(text, rest, ctx, input, cut); return null;
        case 'start': {
          let t = rest.replace(/^[\s,;=]+/, '');
          for (;;) {
            const o = /^(?:\/(?:b|min|max|wait|i|low|normal|high|realtime|abovenormal|belownormal|separate|shared)\b|"[^"]*")[\s,;=]*/i.exec(t);
            if (!o) break;
            t = t.slice(o[0].length);
          }
          if (!t) return null;
          return this.runCmd({ k: 'cmd', text: t, cut }, ctx, depth, out, input);
        }
        case 'setlocal': {
          // cmd.exe refuses a 33rd level ("Maximum setlocal recursion
          // level reached"). Each level is a copy of the variables,
          // charged as such and given back at `endlocal`.
          if (ctx.stack.length >= MAX_SETLOCAL) return null;
          const held = ctx.env.size * 64 + 64;
          this.b.work(ctx.env.size * 4);
          this.b.hold(held);
          ctx.stack.push({ env: new Map(ctx.env), delayed: ctx.delayed, held });
          if (/enabledelayedexpansion/i.test(rest)) ctx.delayed = true;
          if (/disabledelayedexpansion/i.test(rest)) ctx.delayed = false;
          return null;
        }
        case 'endlocal': { const s = ctx.stack.pop(); if (s) { ctx.env = s.env; ctx.delayed = s.delayed; this.b.release(s.held); } return null; }
        // (To a label not known: where it goes is not known.)
        case 'goto': { if (cut) return { exit: true }; const l = rest.replace(/^[\s,;=]+:?/, '').split(/[\s,;=]/)[0].toLowerCase(); return { goto: l === 'eof' ? ':eof' : l }; }
        case 'exit': return { exit: true };
        case 'rem': case 'title': case 'color': case 'cls': case 'pause': case 'chcp': case 'ver': case 'cd': case 'chdir': case 'pushd': case 'popd': case 'prompt':
          return null;
        default:
          this.record(text, depth, true, cut);
          return null;
      }
    }

    // A command that runs, as the deobfuscated text shows it: empty
    // quote pairs inside words gone (`ce""rtutil` → `certutil`, as the
    // program receives it). One that runs into what is not known (`cut`)
    // keeps its end as it is, where that begins.
    record(text, depth, external, cut) {
      if (this.records.length >= MAX_RECORDS) return;
      // A command whose name the file never writes (`c^ert^util`,
      // `%a:~3,4%…`), or written in a line built to hide it.
      if (external) {
        const w = commandKey((/^[\s,;=@]*([^\s,;=]{0,256})/.exec(text) || ['', ''])[1].replace(/"/g, ''));
        if (this.lineObf || (w.length >= 3 && /^[a-z][\w.-]*$/.test(w) && this.srcLower && !this.srcLower.includes(w))) this.built++;
      }
      const t = cut ? dropEmptyQuotes(text).replace(/^\s+/, '') : dropEmptyQuotes(text).trim();
      this.b.hold(t.length * 2 + 64);
      const layer = this.layerStack.length ? this.layerStack[this.layerStack.length - 1] : null;
      this.records.push(cut ? { text: t, depth, layer, cut: true } : { text: t, depth, layer });
      if (this.chars < 1 << 20) { this.chars += t.length; this.resolved.push(cut ? { v: t, marks: [t.length] } : t); }
    }

    // A line kept as it is (a comment, a label).
    note(text) {
      if (this.records.length >= MAX_RECORDS || !text) return;
      this.b.hold(text.length * 2 + 64);
      this.records.push({ text, depth: 0, layer: null, comment: true });
    }

    runSet(rest, ctx) {
      let t = rest.replace(/^[\s,;]+/, '');
      if (/^\/a\b/i.test(t)) { this.setArith(t.slice(2), ctx); return null; }
      if (/^\/p\b/i.test(t)) {
        const m = /^\/p(?=[^=]*=)\s*"?([^=]+)=/i.exec(t);
        if (m) ctx.env.set(m[1].trim().toLowerCase(), UNKNOWN);
        return null;
      }
      if (t[0] === '"') { const e = t.lastIndexOf('"'); t = e > 0 ? t.slice(1, e) : t.slice(1); }
      const eq = t.indexOf('=');
      if (eq <= 0) return null;
      const name = t.slice(0, eq).toLowerCase();
      const value = t.slice(eq + 1);
      if (value.length > this.b.maxString) fail();
      if (!ctx.env.has(name) && ctx.env.size >= 4096) fail();
      this.b.hold(value.length * 2 + name.length * 2 + 64);
      if (value === '') ctx.env.delete(name); else ctx.env.set(name, value);
      return null;
    }

    // `set /a` with integers, variables by name, + - * / % and
    // parentheses, `x=…`, `x+=…`, commas.
    setArith(expr, ctx) {
      this.b.work(expr.length);
      const t = expr.replace(/"/g, '');
      for (const part of t.split(',')) {
        const m = /^\s*([A-Za-z_][\w]*)\s*([-+*/%]?)=(.*)$/.exec(part);
        if (!m) continue;
        const name = m[1].toLowerCase();
        let v = this.arith(m[3], ctx);
        if (v === null) { ctx.env.set(name, UNKNOWN); continue; }
        if (m[2]) {
          const cur = this.arith(name, ctx);
          if (cur === null) { ctx.env.set(name, UNKNOWN); continue; }
          v = m[2] === '+' ? cur + v : m[2] === '-' ? cur - v : m[2] === '*' ? cur * v : (v === 0 ? null : m[2] === '/' ? Math.trunc(cur / v) : cur % v);
          if (v === null) { ctx.env.set(name, UNKNOWN); continue; }
        }
        ctx.env.set(name, String(v | 0));
      }
    }

    arith(s, ctx) {
      if (s.length > 1024) return null;
      const toks = s.match(/0x[0-9a-f]+|\d+|[A-Za-z_]\w*|[-+*/%()]/gi);
      if (!toks) return null;
      let i = 0;
      const prim = () => {
        const t = toks[i++];
        if (t === undefined) throw FAIL;
        if (t === '(') { const v = add(); if (toks[i++] !== ')') throw FAIL; return v; }
        if (t === '-') return -prim();
        if (t === '+') return prim();
        if (/^\d/.test(t)) return /^0x/i.test(t) ? parseInt(t, 16) : (/^0\d/.test(t) ? parseInt(t, 8) : parseInt(t, 10));
        const v = this.lookup(ctx, t);
        if (v === UNKNOWN) throw FAIL;
        if (v === null) return 0;
        const n = parseInt(v, 10);
        return Number.isNaN(n) ? 0 : n;
      };
      const mul = () => { let v = prim(); while (toks[i] === '*' || toks[i] === '/' || toks[i] === '%') { const o = toks[i++]; const w = prim(); if ((o === '/' || o === '%') && w === 0) throw FAIL; v = o === '*' ? Math.imul(v, w) : o === '/' ? Math.trunc(v / w) : v % w; } return v; };
      const add = () => { let v = mul(); while (toks[i] === '+' || toks[i] === '-') { const o = toks[i++]; const w = mul(); v = o === '+' ? (v + w) | 0 : (v - w) | 0; } return v; };
      try { const v = add(); return i === toks.length ? v : null; } catch (e) { if (e === FAIL) return null; throw e; }
    }

    runIf(c, ctx, depth, out) {
      const w = c.words.slice(1).map(x => (typeof x === 'string' ? this.delayedExpand(this.forExpand(x, ctx), ctx) : ''));
      let i = 0, icase = false, not = false;
      if (w[i] && w[i].toLowerCase() === '/i') { icase = true; i++; }
      if (w[i] && w[i].toLowerCase() === 'not') { not = true; i++; }
      let r = null;
      const a = (w[i] || '').toLowerCase();
      if (a === 'defined') { const v = this.lookup(ctx, w[i + 1] || ''); r = v === UNKNOWN ? null : v !== null; }
      else if (a === 'exist' || a === 'errorlevel') r = null;
      else {
        let x, y, op;
        if (w[i] && w[i].includes('==')) { const k = w[i].indexOf('=='); x = w[i].slice(0, k); y = w[i].slice(k + 2) || w[i + 1]; op = '=='; }
        else if (w[i + 1] && w[i + 1].startsWith('==')) { x = w[i]; y = w[i + 1].slice(2) || w[i + 2]; op = '=='; }
        else { x = w[i]; op = (w[i + 1] || '').toLowerCase(); y = w[i + 2]; }
        if (x === undefined || y === undefined || /[%!]/.test(x + y)) r = null;
        else {
          const cmp = (p, q) => {
            const np = /^[+-]?\d+$/.test(p) ? parseInt(p, 10) : null, nq = /^[+-]?\d+$/.test(q) ? parseInt(q, 10) : null;
            if (np !== null && nq !== null && op !== '==') return np === nq ? 0 : np < nq ? -1 : 1;
            const s = icase ? p.toLowerCase() : p, t = icase ? q.toLowerCase() : q;
            return s === t ? 0 : s < t ? -1 : 1;
          };
          const k = cmp(x, y);
          r = op === '==' || op === 'equ' ? k === 0 : op === 'neq' ? k !== 0 : op === 'lss' ? k < 0 : op === 'leq' ? k <= 0 : op === 'gtr' ? k > 0 : op === 'geq' ? k >= 0 : null;
        }
      }
      if (r === null) return null;
      if (not) r = !r;
      if (r) return this.runSeq(c.body, ctx, depth, out);
      if (c.alt) return this.runSeq(c.alt, ctx, depth, out);
      return null;
    }

    // `for %x in (set)`, `for /l %x in (start,step,end)`, `for /f ["opts"]
    // %x in ('command' | "string")`.
    runFor(c, ctx, depth, out) {
      const words = c.words;
      let i = 1;
      let mode = '';
      let opts = '';
      const s = (k) => (typeof words[k] === 'string' ? words[k] : '');
      if (/^\/[lfrd]$/i.test(s(i))) { mode = s(i).toLowerCase(); i++; }
      if (mode === '/f' && s(i).startsWith('"')) { opts = s(i).replace(/^"|"$/g, ''); i++; }
      if (mode === '/r' || mode === '/d') return null;
      const v = s(i);
      const m = /^%%?([^\s%,;=])$/.exec(v);
      if (!m) return null;
      const letter = m[1];
      const setWord = words.find(x => typeof x === 'object');
      if (!setWord) return null;
      let set = setWord.set;
      set = this.delayedExpand(this.forExpand(set, ctx), ctx);
      const vars = ctx.forVars ? new Map(ctx.forVars) : new Map();
      const saved = ctx.forVars;
      const runBody = (assign) => {
        this.b.tick(1);
        for (const [k, x] of assign) vars.set(k, x);
        ctx.forVars = vars;
        try { return this.runSeq(c.body, ctx, depth, out); } finally { ctx.forVars = saved; }
      };
      if (mode === '/l') {
        const nums = set.split(/[\s,;=]+/).filter(Boolean).map(x => parseInt(x, 10));
        if (nums.length !== 3 || nums.some(Number.isNaN) || nums[1] === 0) return null;
        const [a, step, b] = nums;
        for (let x = a; step > 0 ? x <= b : x >= b; x += step) { const r = runBody([[letter, String(x)]]); if (r && (r.exit || r.goto !== undefined)) return r; }
        return null;
      }
      if (mode === '/f') {
        const o = parseForOpts(opts);
        if (!o) return null;
        let lines;
        const t = set.trim();
        const cmdQ = o.usebackq ? '`' : "'";
        const strQ = o.usebackq ? "'" : '"';
        if (t[0] === cmdQ && t[t.length - 1] === cmdQ) {
          const sink = [];
          const child = ctx.child(undefined, this.b);
          child.batch = false;
          const inner = this.percent(t.slice(1, -1), child);
          this.nest = 0;
          this.runSeq(this.parseLine(inner), child, depth, sink);
          lines = sink;
        } else if (t[0] === strQ && t[t.length - 1] === strQ) lines = [t.slice(1, -1)];
        else return null;
        let skip = o.skip;
        for (const line of lines) {
          if (skip > 0) { skip--; continue; }
          if (!line || (o.eol && line[0] === o.eol)) continue;
          const assign = forTokens(line, o, letter);
          if (!assign) continue;
          const r = runBody(assign);
          if (r && (r.exit || r.goto !== undefined)) return r;
        }
        return null;
      }
      for (const item of set.split(/[\s,;=]+/).filter(Boolean)) {
        if (/[*?]/.test(item)) return null;
        const r = runBody([[letter, item]]);
        if (r && (r.exit || r.goto !== undefined)) return r;
      }
      return null;
    }

    // `cmd [/v:on] [/c|/k|/r] …`: a new cmd.exe on the rest of the line;
    // without /c it reads its input (`… | cmd`).
    runCmdExe(text, rest, ctx, depth, out, input, cut) {
      let t = rest;
      let delayed = ctx.delayed;
      let run = null;
      for (;;) {
        t = t.replace(/^[\s,;=]+/, '');
        const o = /^\/([a-z])(?::(\w*))?/i.exec(t);
        if (!o) break;
        const k = o[1].toLowerCase();
        t = t.slice(o[0].length);
        // `/V`, `/V:ON`, `/V:` and `/V:O` all turn it on; only OFF does not.
        if (k === 'v') delayed = !/^off$/i.test(o[2] || '');
        else if (k === 'c' || k === 'k' || k === 'r') { run = t; break; }
      }
      const child = ctx.child(delayed, this.b);
      child.batch = false;
      if (run === null) {
        // (Its options run into what is not known: `/c …` may follow.)
        if (!input || cut) { this.record(text, depth, false, cut); return null; }
        // Each line of the input is a command line.
        const code = input.join('\n');
        if (code.length > this.b.maxString) fail();
        this.layerRun('cmd', code, child, depth, out, () => {
          for (const l of input) {
            const line = this.percent(l, child);
            this.nest = 0;
            let seq;
            try { seq = this.parseLine(line); } catch (e) { if (e === FAIL) continue; throw e; }
            this.runSeq(seq, child, depth + 1, out);
          }
        });
        return null;
      }
      // `cmd /c "…"`: the outer quotes go (cmd's /S rule, near enough).
      let body = run.replace(/^[\s,;=]+/, '');
      if (body[0] === '"') { const e = body.lastIndexOf('"'); body = e > 0 ? body.slice(1, e) + body.slice(e + 1) : body.slice(1); }
      this.layerRun('cmd /c', body, child, depth, out, () => {
        const line = this.percent(body, child);
        this.nest = 0;
        let seq;
        try { seq = this.parseLine(line, cut); } catch (e) { if (e === FAIL) return; throw e; }
        this.runSeq(seq, child, depth + 1, out);
      });
      return null;
    }

    layerRun(kind, code, ctx, depth, out, fn) {
      if (this.layerStack.length >= this.b.maxLayers) { if (!this.stopped) this.stopped = 'cmd.exe nesting deeper than ' + this.b.maxLayers; return; }
      const parent = this.layerStack.length ? this.layerStack[this.layerStack.length - 1].layers : this.layers;
      const layer = { kind, code, lang: 'cmd', layers: [], records: [], text: null };
      if (parent.length < 16) { parent.push(layer); this.b.hold(code.length * 2 + 256); }
      this.layerStack.push(layer);
      try { fn(); } finally { this.layerStack.pop(); }
    }

    // `powershell …`: the command line split as the program splits it,
    // handed to the PowerShell evaluator.
    runPowerShell(text, rest, ctx, input, cut) {
      if (typeof PsEval === 'undefined') return;
      const argv = PsEval.splitArgv(rest, cut);
      if (!argv) return;
      const res = PsEval.runCommandLine(argv, this.b, ctx.env, input ? input.join('\n') : null, cut);
      if (!res || !res.layers.length) return;
      this.built += res.builtNames || 0;
      // The command that started it shows the code it runs.
      const rec = this.records[this.records.length - 1];
      if (rec && !rec.layers) rec.layers = res.layers;
      const parent = this.layerStack.length ? this.layerStack[this.layerStack.length - 1].layers : this.layers;
      for (const l of res.layers) if (parent.length < 16) parent.push(l);
      // (Strings, and the code that runs into what is not known with
      // where it does, `marks`.)
      for (const r of res.resolved) {
        const v = typeof r === 'string' ? r : r && r.marks && typeof r.v === 'string' ? r.v : null;
        if (v !== null && this.chars < 1 << 20) { this.chars += v.length; this.resolved.push(r); }
      }
    }
  }

  // Characters that may end a command (`&`, `|`, a line break), counted
  // up to a little past MAX_LINES.
  function separators(t) {
    let n = 0;
    for (let i = 0; i < t.length && n <= MAX_LINES; i++) { const c = t.charCodeAt(i); if (c === 38 || c === 124 || c === 10) n++; }
    return n;
  }

  // Empty quotes inside a word outside quotes (`ce""rtutil`) go, as the
  // program receives the word; `""` inside quotes is a quote and stays.
  function dropEmptyQuotes(t) {
    if (t.indexOf('""') < 0) return t;
    let out = '';
    let q = false;
    for (let i = 0; i < t.length; i++) {
      const c = t[i];
      if (c === '"' && !q && t[i + 1] === '"' && i > 0 && !/\s/.test(t[i - 1]) && i + 2 < t.length && !/\s/.test(t[i + 2])) { i++; continue; }
      if (c === '"') q = !q;
      out += c;
    }
    return out;
  }

  // `%VAR:~s,l%` as cmd.exe cuts it.
  function substring(v, s, l) {
    const n = v.length;
    let a = s < 0 ? Math.max(0, n + s) : Math.min(s, n);
    let e;
    if (l === null) e = n;
    else if (l < 0) e = Math.max(a, n + l);
    else e = Math.min(a + l, n);
    if (e < a) e = a;
    return v.slice(a, e);
  }

  function commandKey(w) {
    let n = w.toLowerCase();
    const k = Math.max(n.lastIndexOf('\\'), n.lastIndexOf('/'));
    if (k >= 0 && !(n === '/' || /^\/[a-z?]$/.test(n))) n = n.slice(k + 1);
    return n.replace(/\.(?:exe|com)$/, '');
  }

  // Lines, with a caret at the end joining the next one and a block's
  // lines kept together until it closes.
  //
  // A logical line is gathered as a list of its pieces and joined once:
  // cutting the caret off a growing string (`cur.slice(0, -1)`) copies
  // all of it each time, and a megabyte of `^` lines is one logical line.
  function splitLines(text, budget) {
    budget.work(text.length);
    const raw = text.replace(/\r\n?/g, '\n').split('\n');
    const out = [];
    let parts = [];
    let len = 0;
    let depth = 0;
    for (const l of raw) {
      if (len) { parts.push('\n'); len++; }
      const cont = l.charCodeAt(l.length - 1) === 94 && !/\^\^$/.test(l);
      const piece = cont ? l.slice(0, -1) : l;
      parts.push(piece);
      len += piece.length;
      if (cont) continue;
      depth += openParens(l);
      if (depth > 0 && depth < 64) continue;
      depth = 0;
      out.push(parts.join(''));
      parts = [];
      len = 0;
    }
    if (len) out.push(parts.join(''));
    return out;
  }

  // Parentheses a line leaves open (outside quotes, not escaped).
  function openParens(l) {
    let d = 0, q = false;
    if (/^\s*(?:rem\b|::)/i.test(l)) return 0;
    for (let i = 0; i < l.length; i++) {
      const c = l[i];
      if (c === '^') { i++; continue; }
      if (c === '"') q = !q;
      else if (!q && c === '(') d++;
      else if (!q && c === ')' && d > 0) d--;
    }
    return d;
  }

  function parseForOpts(s) {
    if (s.length > 512) return null;
    const o = { tokens: [1], star: false, delims: ' \t', skip: 0, eol: ';', usebackq: false };
    const m = /delims=([^"]*?)(?=(?<!\s)\s+(?:tokens|skip|eol|usebackq)\b|$)/i.exec(s);
    if (m) o.delims = m[1];
    const t = /tokens=([0-9,*-]+)/i.exec(s);
    if (t) {
      const list = [];
      for (const part of t[1].split(',')) {
        if (part === '*') { o.star = true; continue; }
        const r = /^(\d+)(?:-(\d+))?(\*)?$/.exec(part);
        if (!r) return null;
        const a = +r[1], b = r[2] ? +r[2] : a;
        for (let k = a; k <= b && list.length < 32; k++) list.push(k);
        if (r[3]) o.star = true;
      }
      o.tokens = list;
    }
    const k = /skip=(\d+)/i.exec(s);
    if (k) o.skip = +k[1];
    const e = /eol=(.)/i.exec(s);
    if (e) o.eol = e[1];
    if (/usebackq/i.test(s)) o.usebackq = true;
    return o;
  }

  function forTokens(line, o, letter) {
    const isD = (c) => o.delims.includes(c);
    const toks = [];
    let i = 0;
    const starts = [];
    while (i < line.length) {
      while (i < line.length && isD(line[i])) i++;
      if (i >= line.length) break;
      const s = i;
      while (i < line.length && !isD(line[i])) i++;
      toks.push(line.slice(s, i));
      starts.push(s);
    }
    const out = [];
    let code = letter.charCodeAt(0);
    for (const n of o.tokens) { out.push([String.fromCharCode(code++), toks[n - 1] || '']); }
    if (o.star) {
      const after = o.tokens.length ? o.tokens[o.tokens.length - 1] : 0;
      out.push([String.fromCharCode(code), after < starts.length ? line.slice(starts[after]) : '']);
    }
    if (!o.tokens.length && o.star) out[0][1] = line.replace(new RegExp('^[' + o.delims.replace(/[\\\]^-]/g, '\\$&') + ']+'), ''); /* safeRegex: builtin */
    return out;
  }

  // A line written to hide what it runs: carets or empty quotes inside a
  // command's name, a command made of variables run together (`call
  // %a%%b%…`), a
  // command's output run as a command (`for /f … do call %%a…`). (Batch
  // files cut and replace inside their own variables all the time; that
  // alone is not hiding anything.)
  const OBFUSCATED_LINE = /(?:^|[&|(])[\s,;=@]*(?:call[\s,;=]+)?[^\s,;=&|()]{0,64}?(?:[A-Za-z0-9]\^[A-Za-z0-9]|[A-Za-z]""[A-Za-z])|^[\s,;=@(]*(?:call[\s,;=]+)?%[A-Za-z_]\w{0,30}%%[A-Za-z_]\w{0,30}%|\bdo\s+(?:call\s+)?%%?[A-Za-z]\S/i; /* safeRegex: builtin */

  // Run a batch file (or command line): the commands that run, and the
  // PowerShell / cmd layers.
  function run(text, budget, opts) {
    const r = new Runner(budget, opts);
    budget.work(text.length);
    r.srcLower = text.toLowerCase();
    const ctx = new Ctx(new Map(), false, !(opts && opts.commandLine));
    let stopped = null;
    try {
      r.runText(text, ctx, 0);
    } catch (e) {
      if (e instanceof BudgetError) stopped = e.reason;
      else if (ScriptEval.isStackError(e)) stopped = 'the script nests too deep';
      else if (e !== FAIL) throw e;
    }
    return { records: r.records, layers: r.layers, stopped: stopped || r.stopped, resolved: r.resolved, builtNames: r.built };
  }

  // A cmd.exe command line PowerShell starts (`cmd /c …` in a script):
  // its PowerShell layers become layers of the script's evaluator.
  function runInPs(vm, text, node, scope) {
    const r = new Runner(vm.b, {});
    const ctx = new Ctx(new Map(vm.env), false, false);
    try { r.runText(text, ctx, 0); } catch (e) { if (e instanceof BudgetError) throw e; if (e !== FAIL && !ScriptEval.isStackError(e)) throw e; }
    const top = vm.layerStack[vm.layerStack.length - 1];
    if (top) {
      for (const l of convertCmdLayers(r.layers, r.records)) if (top.layers.length < 16) top.layers.push(l);
      top.cmdRecords = r.records.filter(x => !x.layer).map(x => x.text);
    }
  }

  // Does this text read as cmd.exe (a batch file, or a command line that
  // starts cmd or PowerShell)?
  const CMD_SIGNS = /^[^\S\r\n\u2028\u2029]*@?echo\s+(?:off|on)\b|^[^\S\r\n\u2028\u2029]*setlocal\b|%[A-Za-z_][\w()]*:~[\s+-]*\d|%[A-Za-z_]\w*%|![A-Za-z_]\w*!|^[^\S\r\n\u2028\u2029]*set\s+"?\w+=|\bcmd(?:\.exe)?["\s,;]+\/[ckrv]|^[^\S\r\n\u2028\u2029]*(?:call|goto)\s|\bfor\s+\/[fl]\b|\^[A-Za-z]\^/gim; /* safeRegex: builtin */
  const LAUNCHER = /^\s*["']?(?:[A-Za-z]:\\[^\r\n"]*\\)?(?:cmd|powershell|pwsh|conhost)(?:\.exe)?["']?(?=[\s,;/"^]|$)/i; /* safeRegex: builtin */

  function looksCmd(text) {
    const head = text.length > 65536 ? text.slice(0, 65536) : text;
    if (LAUNCHER.test(head)) return true;
    CMD_SIGNS.lastIndex = 0;
    let n = 0;
    while (CMD_SIGNS.exec(head) && ++n < 3);
    return n >= 2;
  }

  return { run, runInPs, looksCmd, LAUNCHER, substring };
})();

Object.assign(EncodedContentDetector.prototype, {

  /**
   * cmd.exe deobfuscation: the commands a batch file or a command line
   * runs, with everything cmd.exe would expand expanded; PowerShell it
   * starts as layers. `_processScriptEvalCandidate` (script-eval.js)
   * keeps it when it shows something the source does not.
   */
  _findCmdEvalCandidates(text, context) {
    if (!text || text.length < 8) return [];
    // An evaluator's new text is not read again by an evaluator (the
    // command lines a VBScript or JScript built are handed over in
    // script-eval.js, `_scriptEvalLaunches`).
    if (this._scriptEvalNested) return [];
    const budget = this._scriptEvalBudget();
    if (text.length > budget.maxSource) return [];
    const fmt = (context && context.formatTag) || '';
    const launcher = CmdEval.LAUNCHER.test(text);
    if (fmt !== 'bat' && fmt !== 'cmd' && !launcher && !CmdEval.looksCmd(text)) return this._findEmbeddedCommandLines(text);
    if (!/[%!^"]|\b(?:set|for|call|cmd|powershell|pwsh)\b/i.test(text)) return [];
    if (text.length > ScriptEval.LARGE) {
      if (!/%[^%\r\n]{1,64}:[~*\w]|![^!\r\n]{1,64}:|^(?=([^\r\n]*?\b(?:powershell|pwsh)\b))\1[^\r\n]*-e|\^.\^.\^/im.test(text)) return [];
      budget.shrink();
    }
    // One line is a command line (a process's, the Run dialog's):
    // cmd.exe keeps a variable that is not defined as it was written
    // there, where a batch file drops it. Obfuscators write for the
    // command line.
    const oneLine = !/[\r\n]/.test(text.trim());
    // A `for` whose variable has one percent (`for %p in (…)`) is a
    // command line's: a batch file writes `%%p`, and reads `%p in (%` as
    // a variable. Text that is not a batch file and has one, where a
    // command starts, is read as command lines (notes holding the command
    // a page pasted); one `%%p` loop makes it a batch file throughout
    // (`_cmdForLine`).
    const forLine = fmt !== 'bat' && fmt !== 'cmd' && this._cmdForLine(text);
    const c = this._cmdEvalCandidate(text, 0, text.length, oneLine || forLine || (launcher && fmt !== 'bat' && fmt !== 'cmd'));
    return c ? [c] : [];
  },

  // Is `text` (not a batch file by its format) command lines? Read one
  // way, as cmd.exe reads one or the other: a `for` with a `%%p` loop
  // variable anywhere makes it a batch file; else a `for %p in (` where a
  // command starts makes it command lines. Where a command starts: at the
  // start of a line, after `&`, `|`, `(` or `@`, after `do` or `else`, or
  // after cmd's `/c`, `/k`, `/r` (a quote between); never in a comment
  // (`rem`, `::`, to the end of its line) nor after another word (`echo
  // for %p in (`). cmd.exe says nothing of text that is both: a batch
  // file is what `main` read, so `%%` wins.
  _cmdForLine(text) {
    if (!/%[A-Za-z][ \t]{1,16}in[ \t]{0,16}\(/i.test(text)) return false;
    if (/\bfor[ \t][^\r\n%]{0,128}%%[A-Za-z][ \t]{1,16}in[ \t]{0,16}\(/i.test(text)) return false;
    const re = /\bfor[ \t][^\r\n%]{0,128}%[A-Za-z][ \t]{1,16}in[ \t]{0,16}\(/gi; /* safeRegex: builtin */
    let m, n = 0;
    while ((m = re.exec(text)) !== null && n++ < 4096) {
      const at = m.index;
      // The command this `for` is in: from the line's start or the last
      // `&` / `|` before it.
      let i = at, k = 0;
      while (i > 0 && k++ < 512 && text[i - 1] !== '\n' && text[i - 1] !== '\r' && text[i - 1] !== '&' && text[i - 1] !== '|') i--;
      if (k > 512) continue;
      if (/^[ \t@(]*(?:rem(?:[ \t]|$)|::)/i.test(text.slice(i, at + 4))) continue;
      // What stands right before it.
      let j = at;
      while (j > i && (text[j - 1] === ' ' || text[j - 1] === '\t')) j--;
      if (j > i && text[j - 1] === '"') { j--; while (j > i && (text[j - 1] === ' ' || text[j - 1] === '\t')) j--; }
      if (j === i || '(@'.includes(text[j - 1])) return true;
      let w = j;
      while (w > i && !/[ \t"(@]/.test(text[w - 1]) && j - w < 8) w--;
      if (/^(?:do|else|\/c|\/k|\/r)$/i.test(text.slice(w, j))) return true;
    }
    return false;
  },

  // Command lines that start PowerShell or cmd.exe inside other text (a
  // shortcut's arguments, a string a macro built, a log line): each read
  // as a command line, at most a few a file. (`cut`: the text runs on,
  // past its end, into what is not known; so does the command line that
  // reaches its end.)
  _findEmbeddedCommandLines(text, cut) {
    if (!/\b(?:powershell|pwsh|cmd)(?:\.exe)?\b/i.test(text)) return [];
    const out = [];
    const re = /(?:^|[\s"'=(>|&])((?:[A-Za-z]:\\[^\r\n"'|&<>]{0,200}\\)?(?:powershell|pwsh|cmd)(?:\.exe)?[ \t,;]+[-/][^\r\n]{3,})/gim; /* safeRegex: builtin */
    let m, n = 0;
    while ((m = re.exec(text)) !== null && n++ < 64 && out.length < 8) {
      const s = m.index + m[0].length - m[1].length;
      let line = m[1];
      const open = !!cut && s + line.length === text.length;
      if (line.length > 65536) line = line.slice(0, 65536);
      // The command line ends where its quotes close (a string in a
      // longer line of code).
      const c = this._cmdEvalCandidate(line, s, line.length, true, true, open && line.length === m[1].length);
      if (c) out.push(c);
      re.lastIndex = s + line.length;
    }
    return out;
  },

  // A candidate for `text` (at `offset` in the file): the commands it
  // runs, and the PowerShell it starts as layers. `layersOnly`: kept only
  // when it starts something. `cut`: `text` runs on into what is not
  // known (`_findEmbeddedCommandLines`); a command that reaches its end
  // shows `ScriptEval.MARK` there.
  _cmdEvalCandidate(text, offset, length, commandLine, layersOnly, cut) {
    const budget = this._scriptEvalBudget();
    let r;
    try {
      r = CmdEval.run(text, budget, { commandLine, ps: true, cut: !!cut });
    } catch (e) {
      this._scriptEvalFault('cmd', e, false);
      return null;
    }
    if (!r.records.length && !r.layers.length) return null;
    if (layersOnly && !r.layers.length) return null;
    // A batch file that hides nothing and only starts `powershell -enc`:
    // the Base64 decoder already shows that layer (and the PowerShell
    // evaluator reads it there).
    const src = text.toLowerCase().replace(/\s+/g, ' ');
    const plain = !r.builtNames && r.records.every(x => src.includes(x.text.toLowerCase().replace(/\s+/g, ' ')));
    if (plain && r.layers.length && startedPowerShell(r.layers).every(k => k === 'powershell -EncodedCommand')) return null;
    // What runs, in order, at every level; after a command that starts
    // PowerShell, the code it runs (rewritten), between REM lines.
    const lines = [];
    let room = budget.maxOutput;
    for (const x of r.records) {
      lines.push(x.cut ? x.text + ScriptEval.MARK : x.text);
      room -= x.text.length;
      for (const l of x.layers || []) {
        const t = String(l.text || l.code || '');
        if (t.length > room) break;
        room -= t.length;
        lines.push('REM ' + l.kind + ' runs this code (decoded by Loupe):', t.trimEnd(), 'REM end of ' + l.kind);
      }
      if (room <= 0) break;
    }
    const text2 = lines.join('\n');
    const layers = convertCmdLayers(r.layers, r.records);
    if (text2.replace(/\s+/g, ' ').trim() === text.replace(/\s+/g, ' ').trim() && !layers.length) return null;
    return {
      type: 'script-eval', lang: 'cmd', technique: 'cmd.exe deobfuscation',
      raw: text, offset, length,
      deobfuscated: text2 || text, layers, resolved: r.resolved, stopped: r.stopped,
      builtNames: r.builtNames,
    };
  },
});

// How the PowerShell the cmd.exe layers start was started (through any
// depth of cmd /c and | cmd).
function startedPowerShell(list, depth, out) {
  const acc = out || [];
  for (const l of list || []) {
    if (acc.length > 256 || (depth || 0) > 16) break;
    if (l.lang === 'cmd') startedPowerShell(l.layers, (depth || 0) + 1, acc);
    else acc.push(l.kind);
  }
  return acc;
}

// The cmd runner's layers as the evaluators' layers: a `cmd /c` layer's
// text is the commands it runs.
function convertCmdLayers(list, records) {
  const out = [];
  for (const l of list || []) {
    if (l.lang === 'cmd') {
      const own = records.filter(x => x.layer === l);
      const kids = convertCmdLayers(l.layers, records);
      if (!own.length && !kids.length) continue;
      // (A command that runs into what is not known shows the mark where
      // it does: `marks`, read by script-eval.js `cutAtPlaceholder`.)
      let text = '';
      const marks = [];
      for (const x of own) {
        if (text) text += '\n';
        text += x.text;
        if (x.cut) { marks.push(text.length); text += ScriptEval.MARK; }
      }
      const c = { kind: l.kind, code: l.code, built: true, text: text || l.code, lang: 'cmd', layers: kids, final: true };
      if (marks.length) c.marks = marks;
      out.push(c);
    } else out.push(l);
  }
  return out;
}
