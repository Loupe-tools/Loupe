'use strict';
// Every regular expression in src/: the regex literals, the
// `new RegExp(...)` calls whose arguments are constants, the
// `new RegExp(...)` calls built at run time (listed by site, so a test can
// say how each is covered), and the regex strings of the bundled YARA
// rules (src/rules/*.yar, as YaraEngine compiles them).
//
// The JavaScript is read with the tokenizer the build trusts to tell a
// regex literal from a division (scripts/build/strip_comments.py, ported
// here), so a literal the build ships is a literal this inventory lists.
// Each literal it finds must compile with its flags (the test checks), which
// catches a division read as a regex.

const fs = require('node:fs');
const path = require('node:path');

const REPO = path.resolve(__dirname, '..', '..');

// Keywords and punctuation after which `/` starts a regex literal.
const REGEX_KEYWORDS = new Set(['return', 'throw', 'case', 'else', 'do', 'typeof', 'void', 'delete',
  'in', 'of', 'instanceof', 'yield', 'await']);
const REGEX_PUNCT = new Set('([{,;?:+-~!*%^&|=<>'.split(''));

const isDigit = (c) => c >= '0' && c <= '9';
const isIdStart = (c) => /[A-Za-z_$]/.test(c) || c.charCodeAt(0) > 127;
const isIdPart = (c) => /[A-Za-z0-9_$]/.test(c) || c.charCodeAt(0) > 127;

// Tokens of one JS source: { t: 'regex'|'string'|'template'|'ident'|'punct'|'number', v, pos }.
// Comments and white space are dropped; `pos` is the offset in `src`.
function tokenize(src) {
  const toks = [];
  const scan = (i, stopOnBrace) => {
    const n = src.length;
    let expectRe = true;
    let brace = 0;
    let pendingBrace = false;
    let braceNl = false;
    while (i < n) {
      const c = src[i];
      if (c === ' ' || c === '\t' || c === '\f' || c === '\v') { i++; continue; }
      if (c === '\r' || c === '\n') {
        if (pendingBrace) { braceNl = true; pendingBrace = false; }
        i++;
        continue;
      }
      if (c === '/' && i + 1 < n) {
        const nx = src[i + 1];
        if (nx === '/') { while (i < n && src[i] !== '\n') i++; continue; }
        if (nx === '*') {
          i += 2;
          while (i + 1 < n && !(src[i] === '*' && src[i + 1] === '/')) i++;
          i = Math.min(n, i + 2);
          continue;
        }
        if (expectRe || braceNl) {
          const start = i;
          i++;
          let inClass = false;
          let closed = false;
          while (i < n) {
            const d = src[i];
            if (d === '\\' && i + 1 < n) { i += 2; continue; }
            if (d === '\n') break;
            i++;
            if (d === '[') inClass = true;
            else if (d === ']' && inClass) inClass = false;
            else if (d === '/' && !inClass) { closed = true; break; }
          }
          const bodyEnd = i - 1;
          while (closed && i < n && /[A-Za-z_]/.test(src[i])) i++;
          toks.push({ t: 'regex', pos: start, source: src.slice(start + 1, bodyEnd), flags: closed ? src.slice(bodyEnd + 1, i) : '', closed });
          expectRe = false; braceNl = false; pendingBrace = false;
          continue;
        }
        if (nx === '=') { toks.push({ t: 'punct', v: '/=', pos: i }); i += 2; expectRe = true; braceNl = false; pendingBrace = false; continue; }
        toks.push({ t: 'punct', v: '/', pos: i });
        i++;
        expectRe = true; braceNl = false; pendingBrace = false;
        continue;
      }
      braceNl = false;
      pendingBrace = false;
      if (c === '"' || c === "'") {
        const start = i;
        i++;
        let val = '';
        let ok = false;
        while (i < n) {
          const d = src[i];
          if (d === '\\' && i + 1 < n) { val += src.slice(i, i + 2); i += 2; continue; }
          i++;
          if (d === c) { ok = true; break; }
          if (d === '\n') break;
          val += d;
        }
        toks.push({ t: 'string', pos: start, raw: src.slice(start, i), ok });
        expectRe = false;
        continue;
      }
      if (c === '`') {
        const start = i;
        i++;
        let subst = false;
        while (i < n) {
          const d = src[i];
          if (d === '\\' && i + 1 < n) { i += 2; continue; }
          if (d === '`') { i++; break; }
          if (d === '$' && src[i + 1] === '{') {
            subst = true;
            i = scan(i + 2, true);
            if (src[i] === '}') i++;
            continue;
          }
          i++;
        }
        toks.push({ t: 'template', pos: start, raw: src.slice(start, i), subst });
        expectRe = false;
        continue;
      }
      if (isDigit(c) || (c === '.' && isDigit(src[i + 1] || ''))) {
        const start = i;
        if (c === '0' && /[xXoObB]/.test(src[i + 1] || '')) { i += 2; while (i < n && /[A-Za-z0-9_]/.test(src[i])) i++; }
        else {
          while (i < n && (isDigit(src[i]) || '._eE'.includes(src[i]))) {
            if ((src[i] === 'e' || src[i] === 'E') && (src[i + 1] === '+' || src[i + 1] === '-')) { i += 2; continue; }
            i++;
          }
        }
        toks.push({ t: 'number', pos: start, v: src.slice(start, i) });
        expectRe = false;
        continue;
      }
      if (isIdStart(c)) {
        const start = i;
        i++;
        while (i < n && isIdPart(src[i])) i++;
        const w = src.slice(start, i);
        toks.push({ t: 'ident', v: w, pos: start });
        expectRe = REGEX_KEYWORDS.has(w);
        continue;
      }
      if (c === '}') {
        if (stopOnBrace && brace === 0) return i;
        toks.push({ t: 'punct', v: '}', pos: i });
        if (brace > 0) brace--;
        i++;
        expectRe = false;
        pendingBrace = brace === 0;
        braceNl = false;
        continue;
      }
      if (c === '{') { toks.push({ t: 'punct', v: '{', pos: i }); brace++; i++; expectRe = true; continue; }
      const two = src.slice(i, i + 2);
      if (two === '..' ) { toks.push({ t: 'punct', v: '...', pos: i }); i += 3; expectRe = true; continue; }
      if (two === '??') { toks.push({ t: 'punct', v: '??', pos: i }); i += 2; expectRe = true; continue; }
      if (two === '?.') { toks.push({ t: 'punct', v: '?.', pos: i }); i += 2; expectRe = false; continue; }
      if (two === '=>') { toks.push({ t: 'punct', v: '=>', pos: i }); i += 2; expectRe = true; continue; }
      if (two === '++' || two === '--') { toks.push({ t: 'punct', v: two, pos: i }); i += 2; continue; }
      if (two === '&&' || two === '||') { toks.push({ t: 'punct', v: two, pos: i }); i += 2; expectRe = true; continue; }
      toks.push({ t: 'punct', v: c, pos: i });
      i++;
      expectRe = REGEX_PUNCT.has(c);
    }
    return i;
  };
  scan(0, false);
  toks.sort((a, b) => a.pos - b.pos);
  return toks;
}

// The value of a JS string literal token (quotes and escapes resolved).
function stringValue(tok) {
  if (tok.t === 'string' && tok.ok) return JSON.parse(toJsonString(tok.raw.slice(1, -1)));
  if (tok.t === 'template' && !tok.subst) return JSON.parse(toJsonString(tok.raw.slice(1, -1)));
  return null;
}

// A JS string body as a JSON string literal: JS escapes JSON lacks are
// spelt out (`\x41`, `\'`, `\0`, `\v`, a line continuation).
function toJsonString(body) {
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === '\\') {
      const d = body[i + 1];
      i++;
      if (d === 'x') { out += '\\u00' + body.slice(i + 1, i + 3); i += 2; continue; }
      if (d === 'u' && body[i + 1] === '{') {
        const end = body.indexOf('}', i);
        const cp = parseInt(body.slice(i + 2, end), 16);
        out += JSON.stringify(String.fromCodePoint(cp)).slice(1, -1);
        i = end;
        continue;
      }
      if (d === '0' && !/[0-9]/.test(body[i + 1] || '')) { out += '\\u0000'; continue; }
      if (d === 'v') { out += '\\u000b'; continue; }
      if (d === '\n') continue;
      if ('"\\/bfnrtu'.includes(d)) { out += '\\' + d; continue; }
      out += JSON.stringify(d).slice(1, -1);
      continue;
    }
    if (c === '"') { out += '\\"'; continue; }
    out += JSON.stringify(c).slice(1, -1);
  }
  return '"' + out + '"';
}

function lineOf(src, pos) {
  let n = 1;
  for (let i = src.indexOf('\n'); i !== -1 && i < pos; i = src.indexOf('\n', i + 1)) n++;
  return n;
}

function jsFiles(dir) {
  const out = [];
  const walk = (d) => {
    for (const name of fs.readdirSync(d).sort()) {
      const full = path.join(d, name);
      if (fs.statSync(full).isDirectory()) walk(full);
      else if (name.endsWith('.js')) out.push(full);
    }
  };
  walk(dir);
  return out.sort();
}

// The regexes of one JS source text.
//   literals: [{ line, source, flags }]
//   ctors:    [{ line, source, flags }]        new RegExp('…' [, '…'])
//   dynamic:  [{ line, text }]                 any other new RegExp(...)
function regexesOf(src) {
  const toks = tokenize(src);
  const literals = [];
  const ctors = [];
  const dynamic = [];
  for (let k = 0; k < toks.length; k++) {
    const t = toks[k];
    if (t.t === 'regex') {
      literals.push({ line: lineOf(src, t.pos), source: t.source, flags: t.flags, closed: t.closed });
      continue;
    }
    if (t.t === 'ident' && t.v === 'RegExp' && toks[k - 1] && toks[k - 1].t === 'ident' && toks[k - 1].v === 'new'
        && toks[k + 1] && toks[k + 1].v === '(') {
      const a = toks[k + 2];
      const b = toks[k + 3];
      const line = lineOf(src, t.pos);
      const pat = a ? stringValue(a) : null;
      if (pat !== null && b && b.v === ')') { ctors.push({ line, source: pat, flags: '' }); continue; }
      if (pat !== null && b && b.v === ',' && toks[k + 4] && stringValue(toks[k + 4]) !== null && toks[k + 5] && toks[k + 5].v === ')') {
        ctors.push({ line, source: pat, flags: stringValue(toks[k + 4]) });
        continue;
      }
      const eol = src.indexOf('\n', t.pos);
      dynamic.push({ line, text: src.slice(src.lastIndexOf('\n', t.pos) + 1, eol === -1 ? undefined : eol).trim() });
    }
  }
  return { literals, ctors, dynamic };
}

// Every regex in src/**/*.js.
function jsInventory() {
  const regexes = [];
  const dynamic = [];
  for (const abs of jsFiles(path.join(REPO, 'src'))) {
    const rel = path.relative(REPO, abs).split(path.sep).join('/');
    const src = fs.readFileSync(abs, 'utf8');
    const r = regexesOf(src);
    for (const x of r.literals) regexes.push({ file: rel, line: x.line, source: x.source, flags: x.flags, kind: 'literal', closed: x.closed });
    for (const x of r.ctors) regexes.push({ file: rel, line: x.line, source: x.source, flags: x.flags, kind: 'ctor' });
    for (const x of r.dynamic) dynamic.push({ file: rel, line: x.line, text: x.text });
  }
  return { regexes, dynamic };
}

// The regex strings of the bundled YARA rules, as YaraEngine compiles them
// (`new RegExp(pattern, 'g' + (nocase ? 'i' : ''))`). `YaraEngine` is the
// class from src/yara-engine.js, loaded by the caller.
function yaraInventory(YaraEngine) {
  const out = [];
  const dir = path.join(REPO, 'src', 'rules');
  for (const name of fs.readdirSync(dir).filter((f) => f.endsWith('.yar')).sort()) {
    const text = fs.readFileSync(path.join(dir, name), 'utf8');
    const parsed = YaraEngine.parseRules(text);
    for (const rule of parsed.rules || []) {
      for (const s of rule.strings || []) {
        if (s.type !== 'regex') continue;
        out.push({ file: 'src/rules/' + name, rule: rule.name, id: s.id, source: s.pattern, flags: 'g' + (s.nocase ? 'i' : ''), kind: 'yara' });
      }
    }
  }
  return out;
}

module.exports = { tokenize, stringValue, regexesOf, jsInventory, yaraInventory, REPO };
