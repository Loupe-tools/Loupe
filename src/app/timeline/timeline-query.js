'use strict';
// ════════════════════════════════════════════════════════════════════════════
// timeline-query.js — Timeline DSL query language: tokeniser, parser,
// compiler, serialiser, suggest-context resolver, syntax highlighter.
//
// Split out of the legacy app-timeline.js monolith. Pure
// module — no DOM, no class state. Reads the column resolver as a
// callback so the parser doesn't need a TimelineView reference. The
// output of `_tlCompileAst` is a predicate `(rowIdx) => boolean` plus
// the column index set the predicate touches.
//
// Loads AFTER timeline-helpers.js (uses `_tlEsc`, `_tlMaybeJson`, etc.)
// and BEFORE timeline-query-editor.js (consumed by the editor's
// suggest popover and undo-snapshot logic).
// ════════════════════════════════════════════════════════════════════════════

// ════════════════════════════════════════════════════════════════════════════
// Query language — tokeniser + recursive-descent parser + AST compiler
// ────────────────────────────────────────────────────────────────────────────
// Grammar (single-line, case-insensitive keywords):
//
//   expr    := or
//   or      := and ('OR' and)*
//   and     := not (('AND' | implicit) not)*        // implicit AND = whitespace
//   not     := 'NOT' not | '-' primary | primary
//   primary := '(' expr ')'
//            | predicate
//            | bareWord                              // any-column contains
//   predicate := field op value
//   field      := IDENT | '"…"' | '[…]'
//   op         := ':' | '=' | ':=' | '!=' | ':!' | '~' | '<' | '<=' | '>' | '>='
//   value      := IDENT | NUMBER | STRING | REGEX | '-' value-like
//
// Tokens produced by `_tlTokenize`:
//   { kind: 'WORD'|'STRING'|'REGEX'|'NUMBER'|'OP'|'LP'|'RP'|'KW'|'WS'|'ERR',
//     text: raw, value?: parsed, start: number, end: number }
//
// AST nodes (consumed by `_tlCompileAst`):
//   { k: 'and'|'or', children: [...] }
//   { k: 'not', child }
//   { k: 'pred', colIdx, op, val, re?, num? }
//   { k: 'any', needle }              // bareword / any-column contains
//   { k: 'empty' }                    // the empty query — matches everything
//
// Everything is CSP-safe — `RegExp` is used with user-authored source
// strings + whitelisted flags, no `eval`, no `new Function`.
// ════════════════════════════════════════════════════════════════════════════

// Reserved keywords (case-insensitive).
const _TL_QUERY_KEYWORDS = new Set(['AND', 'OR', 'NOT', 'IN']);

// Operator lookup — ordered so longest prefixes match first in the tokenizer.
// `,` is here so the bareword scanner breaks on it — used only as a list
// separator inside `field IN (a, b, c)`. Everywhere else a stray comma is a
// parse error (parser treats it as an unexpected token).
const _TL_QUERY_OPS = [
  '>=', '<=', '!=', ':=', ':!', ':', '=', '~', '<', '>', ',',
];

function _tlTokenize(src) {
  const tokens = [];
  const s = String(src == null ? '' : src);
  const n = s.length;
  let i = 0;
  while (i < n) {
    const c = s.charAt(i);
    // Whitespace — collapsed into one WS token so caret-context lookup can
    // distinguish "just typed a space" from "inside a token".
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') {
      const start = i;
      while (i < n) {
        const cc = s.charAt(i);
        if (cc !== ' ' && cc !== '\t' && cc !== '\r' && cc !== '\n') break;
        i++;
      }
      tokens.push({ kind: 'WS', text: s.slice(start, i), start, end: i });
      continue;
    }
    if (c === '(') { tokens.push({ kind: 'LP', text: '(', start: i, end: i + 1 }); i++; continue; }
    if (c === ')') { tokens.push({ kind: 'RP', text: ')', start: i, end: i + 1 }); i++; continue; }
    // Double-quoted string. Backslash escapes supported for `\"` and `\\`.
    if (c === '"') {
      const start = i; i++;
      let buf = '';
      let closed = false;
      while (i < n) {
        const ch = s.charAt(i);
        if (ch === '\\' && i + 1 < n) { buf += s.charAt(i + 1); i += 2; continue; }
        if (ch === '"') { i++; closed = true; break; }
        buf += ch; i++;
      }
      tokens.push({
        kind: closed ? 'STRING' : 'ERR',
        text: s.slice(start, i), value: buf, start, end: i,
        err: closed ? null : 'unterminated string',
      });
      continue;
    }
    // Bracket-quoted field name — `[Event ID]`.
    if (c === '[') {
      const start = i; i++;
      let buf = '';
      let closed = false;
      while (i < n) {
        const ch = s.charAt(i);
        if (ch === ']') { i++; closed = true; break; }
        buf += ch; i++;
      }
      tokens.push({
        kind: closed ? 'STRING' : 'ERR',
        text: s.slice(start, i), value: buf, start, end: i,
        bracketed: true,
        err: closed ? null : 'unterminated field name',
      });
      continue;
    }
    // Regex literal — `/pattern/flags`. Only recognised when a regex makes
    // sense here (after an op like `~`); otherwise a leading `/` is just a
    // word character. The parser checks this after the fact; for the
    // tokenizer we only emit REGEX when the preceding non-WS token is an
    // OP of kind `~` (or a colon-equivalent).
    if (c === '/') {
      // Look back through WS for the last non-WS token.
      let prev = null;
      for (let k = tokens.length - 1; k >= 0; k--) {
        if (tokens[k].kind !== 'WS') { prev = tokens[k]; break; }
      }
      const regexOk = prev && prev.kind === 'OP' && prev.text === '~';
      if (regexOk) {
        const start = i; i++;
        let pat = '';
        let closed = false;
        while (i < n) {
          const ch = s.charAt(i);
          if (ch === '\\' && i + 1 < n) { pat += ch + s.charAt(i + 1); i += 2; continue; }
          if (ch === '/') { i++; closed = true; break; }
          pat += ch; i++;
        }
        let flags = '';
        // Accept `imsu` only. The sticky `y` (and global `g`) flags make
        // `RegExp.prototype.test` stateful via `lastIndex`; in the
        // per-row predicate (`re.test(cell)`) a sticky pattern anchors at
        // position 0, silently turning a "contains" match into an
        // anchored one, so the matcher must stay positional-independent.
        while (i < n && /[imsu]/.test(s.charAt(i))) { flags += s.charAt(i); i++; }
        // A trailing identifier char after the accepted flags means the user
        // supplied an unsupported flag (`g`/`y`/typo). Consume the whole run
        // and emit an ERR so the parser fails the filter with a toast — rather
        // than letting the leftover char fall through to bareword tokenisation,
        // where implicit-AND would silently append a spurious any-column
        // `contains` filter.
        if (closed && i < n && /[a-zA-Z]/.test(s.charAt(i))) {
          while (i < n && /[a-zA-Z]/.test(s.charAt(i))) i++;
          tokens.push({
            kind: 'ERR',
            text: s.slice(start, i), value: { pattern: pat, flags }, start, end: i,
            err: 'unsupported regex flag(s); only i, m, s, u are allowed',
          });
          continue;
        }
        tokens.push({
          kind: closed ? 'REGEX' : 'ERR',
          text: s.slice(start, i), value: { pattern: pat, flags }, start, end: i,
          err: closed ? null : 'unterminated regex',
        });
        continue;
      }
    }
    // Operators.
    let opMatched = null;
    for (const op of _TL_QUERY_OPS) {
      if (s.startsWith(op, i)) { opMatched = op; break; }
    }
    if (opMatched) {
      tokens.push({ kind: 'OP', text: opMatched, start: i, end: i + opMatched.length });
      i += opMatched.length;
      continue;
    }
    // Bare word / number. Stop at whitespace, parens, quotes, or an op char.
    const start = i;
    let buf = '';
    while (i < n) {
      const ch = s.charAt(i);
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') break;
      if (ch === '(' || ch === ')' || ch === '"' || ch === '[' || ch === ']') break;
      // Break on an op — but only if we already have some buffered text.
      // This lets `col:foo` tokenize as WORD(col) OP(:) WORD(foo).
      if (buf.length) {
        let atOp = false;
        for (const op of _TL_QUERY_OPS) {
          if (s.startsWith(op, i)) { atOp = true; break; }
        }
        if (atOp) break;
      }
      buf += ch; i++;
    }
    if (!buf.length) {
      // Shouldn't happen, but avoid infinite loop.
      tokens.push({ kind: 'ERR', text: s.charAt(i), start: i, end: i + 1, err: 'unexpected character' });
      i++;
      continue;
    }
    const upper = buf.toUpperCase();
    if (_TL_QUERY_KEYWORDS.has(upper)) {
      tokens.push({ kind: 'KW', text: buf, value: upper, start, end: i });
    } else if (/^-?\d+(?:\.\d+)?$/.test(buf)) {
      tokens.push({ kind: 'NUMBER', text: buf, value: Number(buf), start, end: i });
    } else {
      tokens.push({ kind: 'WORD', text: buf, value: buf, start, end: i });
    }
  }
  return tokens;
}

// Parse a tokens array into an AST. Throws a `{msg, col}` shaped error
// object on syntax errors. Whitespace tokens are dropped before parsing.
function _tlParseQuery(tokens, columnsResolver) {
  const toks = tokens.filter(t => t.kind !== 'WS');
  let pos = 0;

  const peek = () => toks[pos];
  const eat = () => toks[pos++];
  const atEnd = () => pos >= toks.length;

  const err = (msg, tok) => {
    const col = tok ? tok.start : (toks.length ? toks[toks.length - 1].end : 0);
    const e = new Error(msg); e.col = col; e.userMsg = msg; throw e;
  };

  // Normalise op text → canonical predicate op.
  //   ':'  / (default)  → contains
  //   '='  / ':='       → eq
  //   '!=' / ':!'       → ne
  //   '~'               → regex
  //   '<' '<=' '>' '>=' → lt / le / gt / ge
  const canonOp = (t) => {
    switch (t) {
      case ':': return 'contains';
      case '=': case ':=': return 'eq';
      case '!=': case ':!': return 'ne';
      case '~': return 'regex';
      case '<': return 'lt';
      case '<=': return 'le';
      case '>': return 'gt';
      case '>=': return 'ge';
      default: return null;
    }
  };

  // Resolve a field name to a column index, or -1 for "any column"
  // sentinel, by `_tlColumnResolver`: the column exactly as written first;
  // a name in brackets or quotes is always a column; `*` / `any` and
  // `source` (a merged Timeline's `__source`) are aliases; then any case,
  // where a name that fits two columns is refused with both.
  const resolveField = (name, tok) => {
    const raw = String(name || '').trim();
    if (!raw) err('missing field name', tok);
    const quoted = !!(tok && tok.kind === 'STRING');
    if (!quoted && (raw === '*' || raw.toLowerCase() === 'any') && !columnsResolver) return -1;
    if (!columnsResolver) err('no columns available', tok);
    const cols = columnsResolver();
    const r = resolverOf(cols)(name, quoted);
    if (r.both) {
      err(`"${raw}" fits two columns, "${cols[r.both[0]]}" and "${cols[r.both[1]]}": write the one meant as it is written`, tok);
    }
    if (r.none) {
      if (raw.toLowerCase() === 'source' && !quoted) err('source: facet requires a merged Timeline', tok);
      err(`unknown column: ${raw}`, tok);
    }
    return r.idx;
  };
  // A column of exactly this name, as written (`is:` then filters it).
  const isColumn = (name) => !!columnsResolver && resolverOf(columnsResolver()).exact(name);
  // The columns indexed once a parse (`_tlColumnResolver`).
  let resolverCols = null;
  let resolver = null;
  const resolverOf = (cols) => {
    if (cols !== resolverCols || !resolver) { resolverCols = cols; resolver = _tlColumnResolver(cols); }
    return resolver;
  };

  // Parse a "value" — a single token that yields a scalar comparison value.
  const parseValue = () => {
    if (atEnd()) err('expected value', toks[toks.length - 1]);
    const t = eat();
    if (t.kind === 'STRING' || t.kind === 'WORD') return { text: t.value, num: Number(t.value), tok: t };
    if (t.kind === 'NUMBER') return { text: String(t.text), num: Number(t.value), tok: t };
    if (t.kind === 'REGEX') return { text: t.text, re: t.value, tok: t };
    if (t.kind === 'ERR') err(t.err || 'invalid token', t);
    err('expected value', t);
    return null; // unreachable
  };

  // Parse a `IN (v1, v2, …)` tail — caller has already consumed the field
  // token (`fieldTok`) and the `IN` keyword (plus the leading `NOT` when
  // `negated === true`). Produces an `{k:'in', colIdx, vals:[strings], neg}`
  // node. `vals` is deduplicated (case-sensitive) but preserves first-seen
  // order so the serializer round-trips the user's ordering.
  const parseInList = (fieldTok, negated) => {
    const fieldName = fieldTok.value != null ? fieldTok.value : fieldTok.text;
    const colIdx = resolveField(fieldName, fieldTok);
    if (colIdx === -1) err('IN requires a specific column (not *)', fieldTok);
    if (atEnd() || peek().kind !== 'LP') err('expected "(" after IN', peek() || fieldTok);
    eat(); // (
    const vals = [];
    const seen = new Set();
    // Empty list is not allowed.
    if (!atEnd() && peek().kind === 'RP') err('IN list cannot be empty', peek());
    while (!atEnd()) {
      const v = parseValue();
      const s = String(v.text == null ? '' : v.text);
      if (!seen.has(s)) { seen.add(s); vals.push(s); }
      if (atEnd()) err('expected ")" to close IN list', toks[toks.length - 1]);
      const t = peek();
      if (t.kind === 'RP') { eat(); break; }
      if (t.kind === 'OP' && t.text === ',') { eat(); continue; }
      err('expected "," or ")" in IN list', t);
    }
    if (!vals.length) err('IN list cannot be empty', fieldTok);
    return { k: 'in', colIdx, vals, neg: !!negated };
  };

  // Parse a primary expression.
  // `parenDepth` bounds parenthesised-group nesting: each `(` re-enters
  // `parseExpr → parseAnd → parseNot → parsePrimary`, so a pasted query
  // like `(((((…)))))` with thousands of parens would otherwise overflow
  // the JS call stack with an uncaught `RangeError`. Cap it and surface a
  // clean parse error instead.
  let parenDepth = 0;
  const MAX_PAREN_DEPTH = 256;
  const parsePrimary = () => {

    if (atEnd()) err('expected expression', toks[toks.length - 1] || { start: 0 });
    const t = peek();
    if (t.kind === 'LP') {
      eat();
      if (++parenDepth > MAX_PAREN_DEPTH) err('query nested too deeply', t);
      const inner = parseExpr();
      parenDepth--;
      if (atEnd() || peek().kind !== 'RP') err('expected ")"', peek() || t);
      eat();
      return inner;
    }
    // `-word` / `-"phrase"` sugar for NOT.
    if (t.kind === 'OP' && t.text === '<') {
      // Not a supported prefix operator — likely a typo. Fall through as
      // a bareword if the parser got here by accident.
    }
    if (t.kind === 'WORD' || t.kind === 'STRING' || t.kind === 'NUMBER' || t.kind === 'REGEX') {
      // Three shapes:
      //   (a) field OP value              — a predicate
      //   (b) field IN (v1, v2, …)        — set-membership  (NEW)
      //   (c) field NOT IN (v1, v2, …)    — negated set-membership
      //   (d) bareword                    — any-column contains needle
      // Look-ahead up to three non-WS tokens.
      const next = toks[pos + 1];
      const next2 = toks[pos + 2];
      // `field IN (...)`
      if (next && next.kind === 'KW' && next.value === 'IN') {
        const fieldTok = eat();
        eat(); // IN
        return parseInList(fieldTok, false);
      }
      // `field NOT IN (...)` — sugar for NOT (field IN (…)) but folded
      // into the `in` node so the serializer emits it back as a single
      // `NOT IN` clause (nicer in the query bar).
      if (next && next.kind === 'KW' && next.value === 'NOT'
        && next2 && next2.kind === 'KW' && next2.value === 'IN') {
        const fieldTok = eat();
        eat(); // NOT
        eat(); // IN
        return parseInList(fieldTok, true);
      }
      // `is:sus`, `is:detection`, `is=sus`, `is=detection` — virtual meta-field.
      // Intercept before `resolveField()` which would reject "is" as unknown.
      if (next && next.kind === 'OP' && (next.text === ':' || next.text === '=')
        && t.kind === 'WORD' && (t.value || t.text || '').toLowerCase() === 'is'
        && !isColumn(t.value || t.text || '')) {
        eat(); // consume 'is' field token
        eat(); // consume : or =
        const val = parseValue();
        const name = String(val.text || '').toLowerCase();
        if (name !== 'sus' && name !== 'detection') {
          err('is: accepts "sus" or "detection", got "' + (val.text || '') + '"', val.tok);
        }
        return { k: 'is', name };
      }
      if (next && next.kind === 'OP') {

        const op = canonOp(next.text);
        if (op) {
          const fieldTok = eat();
          eat(); // consume OP
          const fieldName = fieldTok.value != null ? fieldTok.value : fieldTok.text;
          const colIdx = resolveField(fieldName, fieldTok);
          const val = parseValue();
          if (op === 'regex') {
            if (val.re == null) {
              // Allow `col ~ "pattern"` as an alternative to `/pattern/`.
              const _src = val.text || '';
              if (_src.length > 1024) err('regex too long (>1024 chars)', val.tok);
              const safe = safeRegex(_src, 'i');
              if (!safe.ok) err('invalid or unsafe regex: ' + safe.error, val.tok);
              return { k: 'pred', colIdx, op, val: _src, re: safe.regex };
            }
            const _src = val.re.pattern || '';
            if (_src.length > 1024) err('regex too long (>1024 chars)', val.tok);
            const safe = safeRegex(_src, val.re.flags || '');
            if (!safe.ok) err('invalid or unsafe regex: ' + safe.error, val.tok);
            return { k: 'pred', colIdx, op, val: val.text, re: safe.regex };
          }
          if (op === 'lt' || op === 'le' || op === 'gt' || op === 'ge') {
            // A comparison that cannot be made is refused, not answered
            // with no rows: it takes one column, and a number or a time.
            if (colIdx === -1) err('< and > compare one column: name it', fieldTok);
            if (val.re != null || (!Number.isFinite(val.num) && !Number.isFinite(_tlQueryTimeMs(val.text)))) {
              err('< and > compare numbers or times: "' + String(val.text) + '" is neither (a time with ":" goes in quotes)', val.tok);
            }
            return { k: 'pred', colIdx, op, val: val.text, num: val.num };
          }
          // contains / eq / ne — ignore colIdx === -1 for eq/ne (any-column
          // equality is meaningless); fall through to contains semantics.
          if ((op === 'eq' || op === 'ne') && colIdx === -1) {
            return { k: 'any', needle: String(val.text || '') };
          }
          return { k: 'pred', colIdx, op, val: String(val.text == null ? '' : val.text) };
        }
      }
      // Bareword → any-column contains. Numbers get stringified.
      eat();
      const s = t.kind === 'NUMBER' ? String(t.text) : (t.value != null ? t.value : t.text);
      return { k: 'any', needle: String(s) };
    }
    if (t.kind === 'ERR') err(t.err || 'invalid token', t);
    err('unexpected token "' + t.text + '"', t);
    return null;
  };

  const parseNot = () => {
    const t = peek();
    if (!t) err('expected expression', toks[toks.length - 1] || { start: 0 });
    if (t.kind === 'KW' && t.value === 'NOT') { eat(); return { k: 'not', child: parseNot() }; }
    // Prefix `-` sugar: `-word` ≡ `NOT word`. Only when immediately followed
    // by a word / string / number with no space between (which the tokenizer
    // naturally produces since `-` inside a bareword is part of the word).
    // Here we only see `-` as its own token when it appears before a
    // quoted string or paren. Support that.
    if (t.kind === 'OP' && t.text === '-') {
      eat();
      return { k: 'not', child: parseNot() };
    }
    return parsePrimary();
  };

  const parseAnd = () => {
    let left = parseNot();
    while (!atEnd()) {
      const t = peek();
      if (t.kind === 'KW' && t.value === 'AND') {
        eat();
        const right = parseNot();
        if (left.k === 'and') left.children.push(right);
        else left = { k: 'and', children: [left, right] };
        continue;
      }
      // Implicit AND — any start-of-primary token glues.
      if (t.kind === 'WORD' || t.kind === 'STRING' || t.kind === 'NUMBER'
        || t.kind === 'REGEX' || t.kind === 'LP'
        || (t.kind === 'KW' && t.value === 'NOT')
        || (t.kind === 'OP' && t.text === '-')) {
        const right = parseNot();
        if (left.k === 'and') left.children.push(right);
        else left = { k: 'and', children: [left, right] };
        continue;
      }
      break;
    }
    return left;
  };

  const parseExpr = () => {
    let left = parseAnd();
    while (!atEnd()) {
      const t = peek();
      if (t.kind === 'KW' && t.value === 'OR') {
        eat();
        const right = parseAnd();
        if (left.k === 'or') left.children.push(right);
        else left = { k: 'or', children: [left, right] };
        continue;
      }
      break;
    }
    return left;
  };

  if (!toks.length) return { k: 'empty' };
  const ast = parseExpr();
  if (pos < toks.length) {
    const t = toks[pos];
    err('unexpected "' + t.text + '"', t);
  }
  return ast;
}

// Compile an AST into a predicate `(rowIdx) => boolean`, captured against
// `view` (a TimelineView). Returns `null` for `k: 'empty'` so callers can
// short-circuit.
function _tlCompileAst(ast, view) {
  if (!ast || ast.k === 'empty') return null;
  const cellAt = (di, ci) => view._cellAt(di, ci);
  // Per-row "any column contains <needle>" test. Scans cells one at a
  // time and stops at the first hit, lowercasing only the individual
  // cell being tested (the needle is pre-lowercased once at compile
  // time). The previous approach built `new Array(cols)`, `join('\n')`
  // and `.toLowerCase()`'d the whole joined string for EVERY row — for a
  // 1M-row × 30-col corpus that is millions of large transient string
  // allocations per filter pass. This early-outs and allocates nothing
  // beyond the single lowercased cell.
  const anyColContains = (di, needleLc) => {
    const total = view.columns.length;
    for (let c = 0; c < total; c++) {
      if (cellAt(di, c).toLowerCase().indexOf(needleLc) !== -1) return true;
    }
    return false;
  };
  const compile = (node) => {
    switch (node.k) {
      case 'and': {
        const kids = node.children.map(compile);
        return (di) => {
          for (let i = 0; i < kids.length; i++) if (!kids[i](di)) return false;
          return true;
        };
      }
      case 'or': {
        const kids = node.children.map(compile);
        return (di) => {
          for (let i = 0; i < kids.length; i++) if (kids[i](di)) return true;
          return false;
        };
      }
      case 'not': {
        const inner = compile(node.child);
        return (di) => !inner(di);
      }
      case 'any': {
        const needle = String(node.needle || '').toLowerCase();
        if (!needle) return () => true;
        return (di) => anyColContains(di, needle);
      }
      case 'is': {
        const name = node.name;
        if (name === 'sus') {
          return (di) => { const bm = view._susBitmap; return bm ? bm[di] === 1 : false; };
        }
        if (name === 'detection') {
          return (di) => { const bm = view._detectionBitmap; return bm ? bm[di] === 1 : false; };
        }
        return () => false;
      }
      case 'in': {
        const ci = node.colIdx;
        const vals = Array.isArray(node.vals) ? node.vals : [];
        const set = new Set(vals.map(v => String(v == null ? '' : v)));
        const neg = !!node.neg;
        return (di) => {
          const hit = set.has(cellAt(di, ci));
          return neg ? !hit : hit;
        };
      }
      case 'pred': {
        const ci = node.colIdx;
        const v = String(node.val == null ? '' : node.val);
        const lcNeedle = v.toLowerCase();
        const lcNeedleTrim = lcNeedle.trim();

        switch (node.op) {
          case 'contains':
            if (ci === -1) return (di) => anyColContains(di, lcNeedle);
            return (di) => cellAt(di, ci).toLowerCase().indexOf(lcNeedle) !== -1;
          case 'eq':
            // Case-insensitive + whitespace-trimmed equality. Click-pivots
            // (right-click Include / column-card click) emit `eq` clauses
            // built from the displayed cell text; a strict case-sensitive
            // `===` silently filtered to 0 rows whenever the canonical
            // cell text differed only by case or surrounding whitespace
            // from the pivoted value. `contains` is already
            // case-insensitive, so this also removes the surprising
            // asymmetry between the two operators.
            return (di) => cellAt(di, ci).trim().toLowerCase() === lcNeedleTrim;
          case 'ne':
            return (di) => cellAt(di, ci).trim().toLowerCase() !== lcNeedleTrim;
          case 'regex': {
            const re = node.re;
            return (di) => { re.lastIndex = 0; return re.test(cellAt(di, ci)); };
          }
          case 'lt': case 'le': case 'gt': case 'ge': {
            // On the time column the comparison is of times: the row's
            // time as the view read it (`_timeMs`, its numbers on a
            // numeric axis) against the value read as a time
            // (`_tlQueryTimeMs`), whatever form the cells have. On any
            // other column, a number against the cell as a number (else
            // as a time), and a time against the cell read as a time.
            const num = Number(node.num);
            const timeTarget = _tlQueryTimeMs(node.val);
            const onTime = () => view._timeMs && view._timeCol === ci && ci != null;
            if (onTime() && view._timeIsNumeric && !Number.isFinite(num)) {
              const e = new Error('the time column "' + String(view.columns[ci]) + '" holds numbers, not times: compare it with a number');
              e.userMsg = e.message; e.col = 0; throw e;
            }
            const cmp = node.op;
            return (di) => {
              let x;
              let target;
              if (onTime()) {
                x = view._timeMs[di];
                target = view._timeIsNumeric ? num : timeTarget;
              } else {
                const raw = cellAt(di, ci);
                if (raw === '') return false;
                if (Number.isFinite(num)) {
                  // Prefer numeric interpretation; if NaN, fall back to timestamp.
                  target = num;
                  x = Number(raw);
                  if (!Number.isFinite(x)) x = _tlParseTimestamp(raw);
                } else {
                  target = timeTarget;
                  x = _tlParseTimestamp(raw);
                }
              }
              if (!Number.isFinite(x) || !Number.isFinite(target)) return false;
              switch (cmp) {
                case 'lt': return x < target;
                case 'le': return x <= target;
                case 'gt': return x > target;
                case 'ge': return x >= target;
              }
              return false;
            };
          }
          default: return () => true;
        }
      }
      default: return () => true;
    }
  };
  return compile(ast);
}


// Columns by name: `_tlColumnResolver(cols)` gives `resolve(name, column)`,
// which answers `{ idx }` (-1: any column), `{ both: [i, j] }` when the name
// fits two columns that differ in case, or `{ none: true }`. The one way a
// name is resolved: a query's field (`_tlParseQuery`) and the names
// loupe_rows takes for columns, count_by and sort (src/node/analyse.js,
// with `column` true). In order:
//   1. the column whose name is exactly `name` (or `name` trimmed): the
//      first of equal names;
//   2. unless `column` (a name in brackets or quotes, or one that can only
//      be a column), the aliases: `*` and `any` (every column), `source`
//      (a merged Timeline's `__source`);
//   3. the column whose name matches in any case, trimmed; when two
//      columns that differ in case both match, neither: `both`.
// The columns are indexed once (by name, and by name trimmed in lower
// case), so each name costs a lookup, not a pass over the columns (a query
// of many fields, or a thousand names, over a table of twenty thousand
// columns). `resolve.exact(name)`: is a column called exactly that?
function _tlColumnResolver(cols) {
  const exact = new Map();
  const lower = new Map();
  let sourceIdx = -1;
  for (let i = 0; i < cols.length; i++) {
    const c = String(cols[i] == null ? '' : cols[i]);
    if (!exact.has(c)) exact.set(c, i);
    const lc = c.trim().toLowerCase();
    const e = lower.get(lc);
    if (!e) lower.set(lc, { idx: i, name: c, both: null });
    else if (!e.both && e.name !== c) e.both = [e.idx, i];
    if (sourceIdx < 0 && c.toLowerCase() === '__source') sourceIdx = i;
  }
  const resolve = (name, column) => {
    const raw = String(name == null ? '' : name);
    const t = raw.trim();
    if (exact.has(raw)) return { idx: exact.get(raw) };
    if (exact.has(t)) return { idx: exact.get(t) };
    const lc = t.toLowerCase();
    if (!column) {
      if (t === '*' || lc === 'any') return { idx: -1 };
      if (lc === 'source' && sourceIdx >= 0) return { idx: sourceIdx };
    }
    const e = lower.get(lc);
    if (!e) return { none: true };
    return e.both ? { both: e.both.slice() } : { idx: e.idx };
  };
  resolve.exact = (n) => exact.has(String(n));
  return resolve;
}

// A value a query compares with a time, in ms: a number is epoch
// milliseconds, or epoch seconds when it has ten digits (as a cell of ten
// digits is read); anything else is read as a time cell is
// (`_tlParseTimestamp`). NaN when it is no time.
function _tlQueryTimeMs(text) {
  const s = String(text == null ? '' : text).trim();
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return /^-?\d{10}$/.test(s) ? Number(s) * 1000 : Number(s);
  return _tlParseTimestamp(s);
}

// Compile an AST into a predicate while EXCLUDING any predicate that
// targets `excludeColIdx`. Used by `_indexIgnoringColumn` so the column
// menu's "Values" counts reflect only the OTHER constraints in the query.
// Returns `null` if the stripped AST is empty (everything matches).
function _tlCompileAstExcluding(ast, view, excludeColIdx) {
  if (!ast || ast.k === 'empty') return null;
  const strip = (n) => {
    if (!n) return null;
    if (n.k === 'pred') return n.colIdx === excludeColIdx ? null : n;
    if (n.k === 'in') return n.colIdx === excludeColIdx ? null : n;
    if (n.k === 'and' || n.k === 'or') {
      const kids = n.children.map(strip).filter(Boolean);
      if (!kids.length) return null;
      if (kids.length === 1) return kids[0];
      return { k: n.k, children: kids };
    }
    if (n.k === 'not') {
      const c = strip(n.child);
      return c ? { k: 'not', child: c } : null;
    }
    return n;
  };
  const stripped = strip(ast);
  return _tlCompileAst(stripped, view);
}

// Characters that force a field name / value to be quoted / bracketed when
// the query is serialized back to a string. Whitespace, DSL operators,
// the parenthesis + comma IN-list punctuation, and the quote / bracket
// characters themselves all fall in. Kept as a single shared regex so
// `_tlEscapeField` and `_tlEscapeValue` stay in lockstep with the
// tokenizer's break-characters.
const _TL_FIELD_NEEDS_BRACKETS = /[\s=!:~<>(),"[\]]/;
const _TL_VALUE_NEEDS_QUOTES = /[\s=!:~<>(),"[\]]/;
// Column names that clash with a reserved keyword (case-insensitive) also
// need bracketing so they're not mis-lexed as `AND` / `OR` / `NOT` / `IN`.

function _tlEscapeField(name) {
  const s = String(name == null ? '' : name);
  if (!s) return '""';
  const upper = s.toUpperCase();
  if (_TL_FIELD_NEEDS_BRACKETS.test(s) || _TL_QUERY_KEYWORDS.has(upper)) {
    return '[' + s + ']';
  }
  return s;
}

function _tlEscapeValue(v) {
  const s = String(v == null ? '' : v);
  if (s === '') return '""';
  const upper = s.toUpperCase();
  if (_TL_VALUE_NEEDS_QUOTES.test(s) || _TL_QUERY_KEYWORDS.has(upper)) {
    return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  }
  return s;
}

// Serialize an AST back to a string suitable for the query editor. Column
// indices are resolved against the caller-supplied `columns` array (the
// view's live columns, so extracted virtual columns round-trip too).
//
// The `prec` parameter controls when to wrap a sub-expression in parens:
//   0 = top-level (no wrap)
//   1 = under OR  (wrap ANDs? no — AND binds tighter than OR → no wrap)
//   2 = under AND (wrap ORs so `a OR b AND c` doesn't silently re-associate)
//   3 = under NOT (wrap anything non-atomic)
// `and` returns paren-wrapped when prec > 2 (i.e. underneath a NOT);
// `or` returns paren-wrapped when prec > 1 (i.e. under AND or NOT).
function _tlFormatQuery(ast, columns) {
  if (!ast || ast.k === 'empty') return '';
  return _tlSerialize(ast, columns || [], 0);
}

function _tlSerialize(node, cols, prec) {
  if (!node) return '';
  switch (node.k) {
    case 'empty': return '';
    case 'any': return _tlEscapeValue(node.needle);
    case 'pred': {
      const colName = node.colIdx === -1 ? 'any' : (cols[node.colIdx] || `col${node.colIdx + 1}`);
      const field = _tlEscapeField(colName);
      const opStr = {
        contains: ':', eq: '=', ne: '!=', regex: '~',
        lt: '<', le: '<=', gt: '>', ge: '>=',
      }[node.op] || ':';
      // Regex values serialize with `/pat/flags`; everything else goes
      // through `_tlEscapeValue`.
      let valStr;
      if (node.op === 'regex') {
        const re = node.re;
        if (re && re.source != null) {
          valStr = '/' + re.source + '/' + (re.flags || '');
        } else {
          valStr = _tlEscapeValue(node.val);
        }
      } else {
        valStr = _tlEscapeValue(node.val);
      }
      return `${field}${opStr}${valStr}`;
    }
    case 'in': {
      const colName = cols[node.colIdx] || `col${node.colIdx + 1}`;
      const field = _tlEscapeField(colName);
      const kw = node.neg ? 'NOT IN' : 'IN';
      const list = (node.vals || []).map(_tlEscapeValue).join(', ');
      return `${field} ${kw} (${list})`;
    }
    case 'is':
      return `is:${node.name}`;
    case 'not': {
      // Atomic children don't need wrapping; composite children do. Bump
      // precedence to 3 so ANDs/ORs inside the NOT get parens.
      const inner = _tlSerialize(node.child, cols, 3);
      const kid = node.child;
      const atomic = kid && (kid.k === 'pred' || kid.k === 'in' || kid.k === 'any' || kid.k === 'is' || kid.k === 'not');
      return 'NOT ' + (atomic ? inner : `(${inner})`);
    }
    case 'and': {
      const parts = node.children.map(c => _tlSerialize(c, cols, 2));
      const s = parts.join(' AND ');
      return prec > 2 ? `(${s})` : s;
    }
    case 'or': {
      const parts = node.children.map(c => _tlSerialize(c, cols, 1));
      const s = parts.join(' OR ');
      return prec > 1 ? `(${s})` : s;
    }
    default: return '';
  }
}


// Render a token array as syntax-highlighted HTML for the `<pre>` overlay.

// Pills wrap contiguous predicate tokens (`field op value`). Whitespace
// tokens are preserved verbatim so the overlay stays pixel-aligned with
// the underlying `<textarea>`.
function _tlFormatHighlightHtml(tokens) {
  const esc = _tlEsc;
  const n = tokens.length;
  const out = [];
  let i = 0;
  while (i < n) {
    const t = tokens[i];
    // Predicate detection — field (WORD|STRING) + non-WS OP + value.
    if (t.kind === 'WORD' || t.kind === 'STRING') {
      let j = i + 1;
      while (j < n && tokens[j].kind === 'WS') j++;
      const opTok = tokens[j];
      if (opTok && opTok.kind === 'OP' && _TL_QUERY_OPS.indexOf(opTok.text) !== -1) {
        let k = j + 1;
        while (k < n && tokens[k].kind === 'WS') k++;
        const valTok = tokens[k];
        if (valTok && (valTok.kind === 'WORD' || valTok.kind === 'STRING'
          || valTok.kind === 'NUMBER' || valTok.kind === 'REGEX')) {
          // Emit a pill enclosing field+op+value (with any interior WS inline).
          out.push('<span class="tl-pill">');
          for (let q = i; q <= k; q++) out.push(_tlFormatHighlightOne(tokens[q], esc));
          out.push('</span>');
          i = k + 1;
          continue;
        }
      }
    }
    out.push(_tlFormatHighlightOne(t, esc));
    i++;
  }
  return out.join('') || '&nbsp;';
}

function _tlFormatHighlightOne(t, esc) {
  if (t.kind === 'WS') return esc(t.text).replace(/ /g, '&nbsp;');
  const cls = {
    WORD: 'tl-tok-word',
    STRING: 'tl-tok-string',
    REGEX: 'tl-tok-regex',
    NUMBER: 'tl-tok-number',
    OP: 'tl-tok-op',
    LP: 'tl-tok-paren',
    RP: 'tl-tok-paren',
    KW: 'tl-tok-kw',
    ERR: 'tl-tok-err',
  }[t.kind] || 'tl-tok-word';
  return `<span class="tl-tok ${cls}" data-s="${t.start}" data-e="${t.end}">${esc(t.text)}</span>`;
}

// Compute a suggestion context for the caret position within `text`.
// Returns { kind: 'field'|'value'|'keyword'|'none', fieldName?, prefix, replaceStart, replaceEnd, tokenStart }.
//
// This is a pure function — it just describes what kind of completion
// would make sense at the caret. The editor decides WHEN to actually
// open the popover based on the user's last input (see
// `TimelineQueryEditor._shouldOpenFromInput`). Keeping the "what" and
// "when" separated is the single biggest simplification over the
// previous implementation, which tried to bake dismissal state into
// the context itself.
function _tlSuggestContext(text, caret) {
  // Caret-inside-quoted-literal → no completion makes sense.
  let inQuote = false;
  for (let i = 0; i < caret; i++) {
    const ch = text.charAt(i);
    if (ch === '\\' && inQuote) { i++; continue; }
    if (ch === '"') inQuote = !inQuote;
  }
  if (inQuote) {
    return { kind: 'none', prefix: '', replaceStart: caret, replaceEnd: caret, tokenStart: caret };
  }

  // Walk back/forward over the current bareword. The forward walk also
  // breaks on DSL operator characters so a caret at the *start* of a
  // `field:value` token doesn't get a token range that swallows the
  // colon — otherwise the editor's `_applySuggest` would replace
  // `field:` with the chosen field name and clobber the operator. The
  // back-walk intentionally does NOT break on operator chars: when the
  // caret sits *after* `field:`, the prefix-side operator detection
  // (the loop further down) reclassifies the context as `value`.
  let start = caret;
  while (start > 0) {
    const ch = text.charAt(start - 1);
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '(' || ch === ')' || ch === '"') break;
    start--;
  }
  let end = caret;
  while (end < text.length) {
    const ch = text.charAt(end);
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '(' || ch === ')' || ch === '"') break;
    if (ch === ':' || ch === '=' || ch === '!' || ch === '~' || ch === '<' || ch === '>' || ch === ',') break;
    end++;
  }
  const prefix = text.slice(start, caret);

  // Operator inside the current word — `col:` / `col=foo` → value context.
  for (const op of _TL_QUERY_OPS) {
    const idx = prefix.lastIndexOf(op);
    if (idx !== -1 && idx + op.length === prefix.length) {
      const fieldRaw = prefix.slice(0, idx).trim();
      return {
        kind: 'value', fieldName: fieldRaw.replace(/^["[]|["\]]$/g, ''),
        prefix: '', replaceStart: caret, replaceEnd: caret, tokenStart: start,
      };
    }
    const idx2 = prefix.indexOf(op);
    if (idx2 !== -1 && /^[^\s()]/.test(prefix.charAt(idx2 + op.length) || '')) {
      const fieldRaw = prefix.slice(0, idx2).trim();
      const valRaw = prefix.slice(idx2 + op.length);
      return {
        kind: 'value', fieldName: fieldRaw.replace(/^["[]|["\]]$/g, ''),
        prefix: valRaw, replaceStart: start + idx2 + op.length, replaceEnd: end,
        tokenStart: start,
      };
    }
  }

  // No operator — decide field vs keyword by what sits to the left.
  const before = text.slice(0, start).trimEnd();
  const lastChar = before.charAt(before.length - 1);
  const afterKeyword = /(?:^|\s)(AND|OR|NOT)$/i.test(before);
  if (before === '' || lastChar === '(' || afterKeyword) {
    return { kind: 'field', prefix, replaceStart: start, replaceEnd: end, tokenStart: start };
  }
  return { kind: 'keyword', prefix, replaceStart: start, replaceEnd: end, tokenStart: start };
}

