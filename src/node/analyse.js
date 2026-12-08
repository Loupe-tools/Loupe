'use strict';
// ════════════════════════════════════════════════════════════════════════════
// analyse.js — one file in, its report out, in the Node build's analysis
// thread (dist/loupe-mcp.js; src/node/main.js starts the thread).
//
// There is no second analyser here. `App._analyseFile`
// (src/app/app-inner-scan.js) is the page's own headless path, the one its
// contents scan runs for every file inside a container, a log or table the
// page opens as a Timeline included: registry detection, the format's
// analyser, YARA, the decoder pass, the indicator sweep, the contents scan
// over what the file holds, and `LoupeReport.build`. This file adds what
// only this environment knows: what it could not check (CAPS), written into
// the report's `unavailable`.
// ════════════════════════════════════════════════════════════════════════════

const LoupeNodeAnalysis = (() => {
  // What the page does that this build cannot, and the nodes of a report
  // it concerns. Keep in step with tests/unit/node-parity.test.js, which
  // lists the fixtures each one changes.
  const CAPS = Object.freeze([
    {
      id: 'qr',
      text: 'QR codes, except in PNG and TIFF images (not in JPEG, GIF, BMP, WebP, ICO, AVIF, PDF or OneNote pages).',
      when: (n) => n.kind === 'file' && !!n.format && (['pdf', 'onenote'].includes(n.format.id)
        || (n.format.id === 'image' && !['PNG', 'TIFF', 'TIF'].includes(imageKind(n)))),
    },
    {
      id: 'view',
      text: 'The scan the browser page makes of the text it renders from a non-text file (strings, displayed text).',
      when: (n, isRoot) => isRoot && n.kind === 'file' && !!n.format
        && (!InnerScan.TEXT_FORMATS.has(n.format.id || '') || n.format.id === 'json'),
    },
  ]);

  // The image format the analyser named (its `format` metadata), which is
  // read from the bytes.
  function imageKind(n) {
    for (const g of n.facts) {
      if (g.kind !== 'fields') continue;
      for (const f of g.fields) if (f.key === 'format' && typeof f.value === 'string') return f.value.toUpperCase();
    }
    return '';
  }

  function unavailable(root) {
    const out = [];
    for (const cap of CAPS) {
      const nodes = [];
      const stack = [[root, true]];
      while (stack.length) {
        const [n, isRoot] = stack.pop();
        if (cap.when(n, isRoot)) nodes.push(n.id);
        for (let i = n.children.length - 1; i >= 0; i--) stack.push([n.children[i], false]);
      }
      if (nodes.length) out.push({ id: cap.id, text: cap.text, nodes: nodes.slice(0, 50) });
    }
    return out;
  }

  let app = null;

  // `req`: { name, bytes (ArrayBuffer) }. Resolves `{ report }`.
  async function analyse(req) {
    if (!app) app = new App();
    const t0 = performance.now();
    const out = await app._analyseFile(String(req.name || 'file'), req.bytes, {
      version: typeof LOUPE_VERSION !== 'undefined' ? LOUPE_VERSION : null,
      unavailable,
    });
    // Stop what is still running, but keep the idle workers: the decoder
    // pass's thread and YARA's parsed rules serve the next file
    // (WorkerManager drops them after half a minute without work).
    if (typeof WorkerManager !== 'undefined' && WorkerManager.cancelInner) WorkerManager.cancelInner(true);
    out.ms = Math.round(performance.now() - t0);
    return out;
  }

  // Where `spec.pattern` occurs in `spec.texts` ([{ key, text }]): a
  // literal, or a regular expression through `safeRegex` (the page's guard
  // for user regexes). Runs here, in the analysis thread, so the server
  // can stop a pattern that runs away. At most `spec.limit` hits, after
  // the first `spec.skip`; `total` counts them all. A pattern with `^` or
  // `$` is matched within each line, where they are the line's ends and
  // nothing crosses a line break: with the `m` flag over the whole body,
  // `^\s*x` runs from every line start across all the blank lines after
  // it (a body of blank lines takes the whole time limit in one call).
  // Without them a pattern runs over the whole body and can cross lines.
  // Each hit kept carries its line (from 1), counted here in one pass over
  // its text, under the search's time limit, not on the server's thread.
  function search(spec) {
    const literal = !spec.regex;
    const src = literal ? String(spec.pattern).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : String(spec.pattern);
    const byLine = !literal && hasLineAnchor(src);
    const made = safeRegex(src, 'g' + (spec.caseSensitive ? '' : 'i'));
    if (!made.ok) return { error: made.error || 'invalid pattern', hits: [], total: 0 };
    const limit = Math.max(1, spec.limit | 0);
    const skip = Math.max(0, spec.skip | 0);
    const hits = [];
    let total = 0;
    let cut = false;
    // One budget for the whole search, not one per text: past it the
    // count stops early, well before the server's limit stops the thread.
    const deadline = Date.now() + 5000;
    for (const t of spec.texts) {
      const left = deadline - Date.now();
      if (left <= 0) { cut = true; break; }
      const r = byLine ? matchByLine(made.regex, t.text, deadline, 100000) : safeMatchAll(made.regex, t.text, left, 100000);
      if (r.timedOut || r.truncated) cut = true;
      let pos = 0;
      let line = 1;
      for (const m of r.matches) {
        if (!m[0].length) continue;
        total++;
        if (total > skip && hits.length < limit) {
          // Matches come in order of offset.
          for (; pos < m.index; pos++) if (t.text.charCodeAt(pos) === 10) line++;
          hits.push({ key: t.key, offset: m.index, length: m[0].length, line });
        }
      }
    }
    return { hits, total, cut, warning: made.warning || null, byLine };
  }

  // `^` or `$` outside a character class and not escaped.
  function hasLineAnchor(src) {
    let inClass = false;
    for (let i = 0; i < src.length; i++) {
      const c = src[i];
      if (c === '\\') { i++; continue; }
      if (inClass) { if (c === ']') inClass = false; continue; }
      if (c === '[') inClass = true;
      else if (c === '^' || c === '$') return true;
    }
    return false;
  }

  // `re` (global, no `m`) over each line of `str` on its own: lines end at
  // CR LF, LF, CR, U+2028 and U+2029 (the `m` flag's line ends). Matches
  // carry offsets in `str`. Same cap as safeMatchAll; stops at `deadline`
  // (a Date.now() time), looked at after every line and every match: a
  // pattern can take a millisecond or more on each line (`^a*a*a*b` on
  // lines of `a`), so a look every 256 lines let the search run on to the
  // server's limit. One slow line cannot be stopped: that limit is there
  // for it.
  function matchByLine(re, str, deadline, maxMatches) {
    const matches = [];
    let from = 0;
    const len = str.length;
    while (from <= len) {
      let end = from;
      while (end < len) {
        const c = str.charCodeAt(end);
        if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) break;
        end++;
      }
      const line = str.slice(from, end);
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(line)) !== null) {
        if (m.index === re.lastIndex) re.lastIndex++;
        if (m[0].length) {
          m.index += from;
          matches.push(m);
          if (matches.length >= maxMatches) return { matches, truncated: true, timedOut: false };
        }
        if (Date.now() > deadline) return { matches, truncated: false, timedOut: true };
      }
      if (Date.now() > deadline) return { matches, truncated: false, timedOut: true };
      if (end >= len) break;
      from = end + (str.charCodeAt(end) === 13 && str.charCodeAt(end + 1) === 10 ? 2 : 1);
    }
    return { matches, truncated: false, timedOut: false };
  }

  return Object.freeze({ analyse, search, CAPS: CAPS.map(c => ({ id: c.id, text: c.text })) });
})();
