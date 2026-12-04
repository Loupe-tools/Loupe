'use strict';
// Long runs of one character, the hostile input of a regular expression
// that backtracks: a run of every ASCII character (and a few others),
// alone, in pairs with a letter, one per line, and after short prefixes
// typical of each language the decoders read, so the patterns that need
// a word before the run (`exec` before `\s*`, `[char]1` before `\s*`) get
// it. Used by tests/unit/hostile-runs.test.js (small sizes, growth) and
// scripts/misc/hostile_runs.js (a megabyte, time).
//
//   cases(n, { tags }) → [{ name, tag, text }]   (text built lazily: `make()`)

// The characters of a run.
function runChars() {
  const out = [];
  for (let c = 0; c < 128; c++) out.push(String.fromCharCode(c));
  out.push('\u00a0', '\u2028', '\u200b', '\u201c', '\ufeff', '\u00e9', '\ud800');
  return out;
}

const nameOf = (c) => {
  const k = c.charCodeAt(0);
  return k < 33 || k > 126 ? 'U+' + k.toString(16).padStart(4, '0') : c;
};

// What a file in each language starts with, short: a sign that turns the
// language's finders on, then the opening of the construct a finder
// reads, left open so the run is inside it.
const PREFIXES = {
  '': ['x\n', 'x ', '[char]1', 'exec', 'eval(', '\\x41', '%41', '&#65;', '\\u0041', '0x41,', 'a=', '"', "'", '(', '/*', '<!--', 'http://a', 'data:', ' -enc ', '#', '<<', '[', '{', '$', '`', '\\', '^', '@'],
  ps1: ["iex 'x' # -bxor [char]1\n", '$a = ', '[char]1', 'powershell -e ', "iex ([string]::join('', ", '-join ', "'a' -f ", '[ScriptBlock]::Create("', '$a = @"\n', '&('],
  bat: ['@echo off\r\nset a=', '%comspec:~0,1%', 'cmd /c ', 'set /a "a=', 'for /f "delims=', 'echo "', 'powershell -c "'],
  bash: ['#!/bin/bash\necho ', 'eval $(', 'base64 -d <<< ', 'echo -e "', 'bash -c "', "awk '", 'x=$(', 'cat <<EOF\n'],
  vbs: ['Execute(', 'Dim a\na = Chr(', 'CreateObject(', 'a = "', 'Eval(StrReverse("'],
  vba: ['Sub AutoOpen()\n', 'Shell(', 'a = Chr(', 'CallByName '],
  js: ['eval(', "var a = '", 'String.fromCharCode(', 'function a(){return a[', 'new Function(', 'atob("', 'a["b"]('],
  py: ['exec(', 'import base64\nexec(base64.b64decode(', 'pickle.loads(', "''.join(chr(", 'getattr(', 'bytes([', '__import__('],
  php: ['<?php eval(', "<?php $a = '", '<?php base64_decode(', '<?php preg_replace("/', '<?php $$', '<?php chr('],
  perl: ['eval ', 'pack("', 'my $a = "'],
  ruby: ['eval(', 'require "', 'def a\n'],
  lua: ['loadstring(', 'local a = "'],
  scpt: ['do shell script ', 'set a to ', 'repeat with a in b', '(ASCII character '],
};

const SHAPES = {
  run: (c, n) => c.repeat(n),
  pairs: (c, n) => ('a' + c).repeat(n >> 1),
  lines: (c, n) => (c + '\n').repeat(n >> 1),
};

// tags: the format tags to run ('' is untagged text, which turns every
// finder on). `chars` narrows the run characters (default all).
function cases(n, opts) {
  const o = opts || {};
  const tags = o.tags || [''];
  const chars = o.chars || runChars();
  const out = [];
  for (const tag of tags) {
    for (const c of chars) {
      for (const [shape, f] of Object.entries(SHAPES)) {
        out.push({ name: shape + ' of ' + nameOf(c), tag, make: () => f(c, n) });
      }
    }
    const prefixes = PREFIXES[tag] || PREFIXES[''];
    const after = o.afterChars || [' ', '\n', '\t', '\r\n', '\u0000', 'a', '0', '"', '\\', '.', ',', '(', '%', '+'];
    for (const p of prefixes) {
      for (const c of after) {
        out.push({ name: JSON.stringify(p) + ' then ' + nameOf(c), tag, make: () => p + c.repeat(Math.ceil(n / c.length)) });
      }
    }
  }
  return out;
}

const TAGS = ['', 'plaintext', 'ps1', 'bat', 'bash', 'vbs', 'vba', 'js', 'py', 'php', 'perl', 'ruby', 'lua', 'scpt'];

module.exports = { cases, runChars, PREFIXES, SHAPES, TAGS, nameOf };
