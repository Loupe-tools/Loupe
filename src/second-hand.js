'use strict';
// ════════════════════════════════════════════════════════════════════════════
// second-hand.js — SecondHand: text that arrives wrapped in something that
// is not part of it (pure).
//
// An HTTP exchange saved as text (a proxy's or a browser's raw view of a
// request and its answer) starts with a request line and its header lines,
// maybe a request body, then the status line and header lines of the
// answer, then the body: the script the server sent. Read whole, the heads
// are seldom script, and an Accept header of any type (star, slash, star)
// opens a block comment that swallows the script after it. The script
// evaluators (`EncodedContentDetector.scan`) read the file's own text
// twice when it is such a text: as written, as any text, and once more,
// last, with the heads blanked (a decoded layer is read as written only). The
// blanked reading only adds: a head can be code too (a request line that
// is an expression, a header line that is a label), so nothing reads the
// blanked text alone, and the language sniff reads the text as written.
//
// Only a head at the start of the text is a head, and only an answer's
// head after a request: one request (its body at most REQUEST_BODY_MAX),
// then one answer. A line that looks like a status line further in is the
// script's own text.
// ════════════════════════════════════════════════════════════════════════════

const SecondHand = (() => {
  // (A saved request line may hold its query unencoded, spaces and all.)
  const REQUEST_LINE = /^(?:GET|POST|PUT|HEAD|OPTIONS|PATCH|DELETE|CONNECT|TRACE) [^\r\n]{1,8192} HTTP\/\d(?:\.\d)?$/;
  const STATUS_LINE = /^HTTP\/\d(?:\.\d)? \d{3}(?: [^\r\n]{0,256})?$/;
  // Header names as real exchanges write them (letters, digits, `-`, `_`):
  // not the rest of what HTTP allows in a name, so that a script's own
  // line (`$env:x = …`) is not a header.
  const HEADER_LINE = /^[0-9A-Za-z_-]{1,128}:[^\r\n]{0,16384}$/;
  const FOLDED_LINE = /^[ \t][^\r\n]{0,16384}$/;
  const HEAD_LINES_MAX = 256;
  const REQUEST_BODY_MAX = 65536;
  const LEAD_MAX = 64;

  // The line at `p`: [text without CR, index after its LF (or the end)].
  function lineAt(text, p) {
    let e = text.indexOf('\n', p);
    const next = e < 0 ? text.length : e + 1;
    if (e < 0) e = text.length;
    const lineEnd = e > p && text.charCodeAt(e - 1) === 13 ? e - 1 : e;
    // A line too long to be a start or header line is not read whole.
    return [text.slice(p, Math.min(lineEnd, p + 20000)), next, lineEnd - p];
  }

  // A head from `p` (a start line matching `startRe`, header lines, an
  // empty line): the index after its empty line, or -1.
  function headAt(text, p, startRe) {
    const [first, after, len] = lineAt(text, p);
    if (len > 20000 || !startRe.test(first)) return -1;
    let q = after, n = 0;
    while (q < text.length && n++ < HEAD_LINES_MAX) {
      const [line, next, l] = lineAt(text, q);
      if (!line.length) return next;
      if (l > 20000 || !(HEADER_LINE.test(line) || (n > 1 && FOLDED_LINE.test(line)))) return -1;
      q = next;
    }
    return -1;
  }

  // Blank lines from `p`: the index of the first line that is not blank.
  function skipBlank(text, p) {
    let q = p;
    for (;;) {
      const [line, next] = lineAt(text, q);
      if (q >= text.length || line.trim().length) return q;
      q = next;
    }
  }

  /**
   * The HTTP heads a text starts with. Returns null when it starts with
   * none, else { cut, body }: `cut` is where what is not the script ends
   * (after the answer's head, or the request's when there is no answer),
   * `body` the same index (kept apart for callers that read it as the
   * start of the content).
   */
  function http(text) {
    if (typeof text !== 'string' || text.length < 16) return null;
    let p = 0;
    if (text.charCodeAt(0) === 0xFEFF) p = 1;
    while (p < text.length && p < LEAD_MAX && /\s/.test(text[p])) p++;
    const c = text.charCodeAt(p);
    if (c !== 0x47 && c !== 0x50 && c !== 0x48 && c !== 0x4F && c !== 0x44 && c !== 0x43 && c !== 0x54) return null;
    let end = headAt(text, p, REQUEST_LINE);
    if (end >= 0) {
      // The request's body, then maybe the answer.
      let q = end, lines = 0;
      while (q < text.length && q - end <= REQUEST_BODY_MAX && lines++ < 4096) {
        const r = headAt(text, q, STATUS_LINE);
        if (r >= 0) return { cut: r, body: r };
        q = lineAt(text, q)[1];
      }
      return { cut: end, body: end };
    }
    end = headAt(text, p, STATUS_LINE);
    if (end >= 0) return { cut: end, body: skipBlank(text, end) };
    return null;
  }

  /**
   * The text with what precedes an HTTP capture's body blanked: every
   * character but line breaks turned into a space, so offsets into it are
   * offsets into the text. The same string when it has no head.
   */
  function blankHttp(text) {
    const h = http(text);
    if (!h) return text;
    return text.slice(0, h.cut).replace(/[^\r\n]/g, ' ') + text.slice(h.cut);
  }

  return Object.freeze({ http, blankHttp });
})();
