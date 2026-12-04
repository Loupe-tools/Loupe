'use strict';
// ════════════════════════════════════════════════════════════════════════════
// text-shape.js — is a text rows (a log or a table), or something else?
//
// `.csv`, `.tsv`, `.log`, `.jsonl` / `.ndjson`, `.cef` and `.leef` say
// nothing about the bytes, and the delimited parser turns any text into
// rows. Before a name like that sends a file to the Timeline (or to the
// CSV / JSON-lines analyser), the start of its text has to read as rows.
// One set of checks, used by:
//
//   • the Timeline router (`_timelineNameMisleads`, `_sniffTimelineContent`
//     in src/app/timeline/timeline-router.js): a named file whose text is
//     plainly something else is analysed instead, and an extensionless one
//     is not taken for a log;
//   • the registry (`csv` and `json` in src/renderer-registry.js): such a
//     file is not claimed by its name, so the page, the contents scan and
//     the Node build all detect it by what it holds.
//
// Pure: no DOM, no App, no globals beyond TextDecoder.
// ════════════════════════════════════════════════════════════════════════════

const TextShape = (() => {
  // How much of the start of a file the checks read.
  const HEAD_BYTES = 4096;
  // How many non-empty lines they look at.
  const HEAD_LINES = 20;

  // The first HEAD_BYTES as UTF-8 text, without a byte-order mark.
  function head(buffer) {
    if (!buffer || !buffer.byteLength) return '';
    const n = Math.min(buffer.byteLength, HEAD_BYTES);
    const bytes = ArrayBuffer.isView(buffer)
      ? new Uint8Array(buffer.buffer, buffer.byteOffset, n)
      : new Uint8Array(buffer, 0, n);
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    return text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
  }

  // The first non-empty lines of `text`.
  function lines(text) {
    return String(text || '').split(/\r\n|\r|\n/).filter(l => l.length > 0).slice(0, HEAD_LINES);
  }

  // What the first characters of a text say it is, whatever its lines
  // look like: markup, a script, a spreadsheet format of its own. ''
  // when they say nothing. `trimmed` starts at the first non-blank.
  //
  // A syslog line opens with `<PRI>` (a number in angle brackets), so a
  // leading `<` is markup only when no number follows it.
  function opener(trimmed) {
    const t = String(trimmed || '');
    if (t.startsWith('#!')) return 'script';             // shebang
    if (t.startsWith('<?')) return 'markup';             // PHP, an XML declaration
    if (t.charAt(0) === '<' && !/^<\d{1,3}>/.test(t)) return 'markup';   // HTML, XML, SVG
    if (/^@echo\s+off\b/i.test(t)) return 'script';      // a batch file
    if (t.startsWith('ID;')) return 'sheet';             // SYLK
    if (/^WEB\s*\r?\n/.test(t)) return 'sheet';          // Excel web query
    return '';
  }

  // Do the lines read as program source? At least a third of the lines
  // that are not comments open with a keyword or a closing bracket, start
  // a `//` comment, or end a statement or a block (JavaScript, C and the
  // like), or open as a PowerShell, VBScript, Python or AppleScript line
  // does. Comment lines (`#`, `'`, `--`, `REM`, `::`) are left out of the
  // count: a script's head is often mostly comments, and the `#` header
  // lines of a W3C or Zeek log are no evidence either way.
  function isSource(ls) {
    const CODE = /^\s*(?:(?:var|let|const|function|class|import|export|return|if|else|for|while|switch|case|try|catch|async|await|module\.exports|require\s*\(|'use strict'|"use strict")\b|[}\])]|\/[/*]|\*\/?|\(\s*(?:function\b|\(\s*\)\s*=>|async\b)|!function\b|(?:[\w$]+|"[^"]*"|'[^']*')\s*:\s*.+,\s*(?:\/\/.*)?$)|[{;]\s*$|=>\s*[{(]?\s*$/;
    const SCRIPT = /^\s*(?:\$[\w:]+(?:\.\w+|\[[^\]]*\])*\s*[-+*/]?=(?!=)|[&.]\s*\(|(?:function|filter|param)\s*[\w(]|\[[\w.]+\]::|(?:Get|Set|New|Remove|Add|Invoke|Start|Stop|Write|Read|Out|Import|Export|ConvertTo|ConvertFrom|Select|Where|ForEach|Test|Register|Copy|Move)-[A-Z]\w*\b(?!:)|(?:Dim|ReDim|Option\s+Explicit|On\s+Error\s+Resume|Execute(?:Global)?)\b|Set\s+\w+\s*=|Const\s+\w+\s*=|(?:(?:Private|Public)\s+)?(?:Sub|Function)\s+\w+\s*\(|End\s+(?:Sub|Function|If|With|Select)\b|WScript\.|import\s+[\w.]+(?:\s+as\s+\w+)?\s*$|from\s+[\w.]+\s+import\s|def\s+\w+\s*\(|if\s+__name__\s*==|set\s+\w+\s+to\b|do\s+shell\s+script\b|tell\s+application\b|end\s+tell\b)/;
    const COMMENT = /^\s*(?:#(?!!)|'|--|REM\b|::)/i;
    // A minified bundle: a long line of functions and statements.
    const PACKED = /function\s*\(|=>|\)\s*\{|;\s*(?:var|let|const|return|if|for)\b/g;
    const body = ls.filter(l => !COMMENT.test(l));
    if (!body.length) return false;
    let n = 0;
    for (const l of body) {
      const probe = l.length > 400 ? l.slice(0, 200) + l.slice(-200) : l;
      if (CODE.test(probe) || SCRIPT.test(probe)) n++;
      else if (l.length > 200 && (l.slice(0, 2000).match(PACKED) || []).length >= 3) n++;
    }
    return n * 3 >= body.length;
  }

  // The delimiter that makes a table of the lines: the one of `,` TAB `;`
  // `|` that gives the same number of columns (at least two) on at least
  // 80 % of them, the widest if several do; null if none does. A row
  // with one value and a trailing delimiter (`"in",`) is a list, not a
  // table: a consistent row has two cells with text.
  function delimiter(ls) {
    let best = { delim: null, cols: 0 };
    for (const d of [',', '\t', ';', '|']) {
      const rows = ls.map(l => l.split(d));
      const maxC = Math.max(...rows.map(r => r.length));
      if (maxC < 2) continue;
      const consistent = rows.filter(r => r.length === maxC && r.filter(c => c.trim()).length >= 2).length;
      if (consistent / ls.length >= 0.8 && maxC > best.cols) best = { delim: d, cols: maxC };
    }
    return best.delim;
  }

  // Do most lines open with a time stamp, as log lines do? ISO and
  // slashed dates, `DD/Mon/YYYY`, syslog's `Mon DD HH:MM:SS`, a day name,
  // epoch seconds or milliseconds, a bare time; bracketed or after a
  // syslog `<PRI>`.
  function timestamped(ls) {
    const TS = /^\s*(?:<\d{1,3}>\s*(?:\d\s*)?)?[[(]?(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.](?:\d{1,2}|[A-Za-z]{3})[-/.]\d{2,4}|(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2}\b|\d{10}(?:\d{3})?\b|\d{1,2}:\d{2}:\d{2})/i;
    let n = 0;
    for (const l of ls) if (TS.test(l)) n++;
    return n * 2 > ls.length;
  }

  // What a text a log or table name is on plainly is instead: 'markup',
  // 'script', 'sheet' or 'source'; '' when it may well be rows. Program
  // source counts only when its lines are neither a table nor time-stamped
  // (a `;`-terminated export or a log that dumps code stays rows); one
  // line of it is enough (a one-line PowerShell command).
  function notRows(text) {
    let t = String(text || '');
    if (t.charCodeAt(0) === 0xFEFF) t = t.slice(1);
    const trimmed = t.trimStart();
    if (!trimmed) return '';
    const o = opener(trimmed);
    if (o) return o;
    const ls = lines(trimmed);
    if (isSource(ls) && !(ls.length >= 2 && delimiter(ls)) && !timestamped(ls)) return 'source';
    return '';
  }

  return Object.freeze({ HEAD_BYTES, head, lines, opener, isSource, delimiter, timestamped, notRows });
})();
