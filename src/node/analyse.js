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
      text: 'QR codes are not looked for in JPEG, GIF, BMP, WebP, ICO or AVIF images, nor in PDF or OneNote pages: '
        + 'this build decodes PNG and TIFF images only and cannot draw a page.',
      when: (n) => n.kind === 'file' && !!n.format && (['pdf', 'onenote'].includes(n.format.id)
        || (n.format.id === 'image' && !['PNG', 'TIFF', 'TIF'].includes(imageKind(n)))),
    },
    {
      id: 'view',
      text: 'Loupe\'s page also reads the text of its rendered view of a file that is not plain text (a binary\'s '
        + 'strings, a document\'s displayed text, a JSON table): it lists the indicators and decoded payloads it finds '
        + 'there, and for some formats runs the YARA rules over it. There is no view here: the findings come from the '
        + 'format\'s analyser, the file\'s own text and bytes, and decoded payloads, as for a file inside a container '
        + 'in the page.',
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
  // can stop a pattern that runs away. At most `spec.limit` hits.
  function search(spec) {
    const literal = !spec.regex;
    const src = literal ? String(spec.pattern).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : String(spec.pattern);
    const made = safeRegex(src, 'g' + (spec.caseSensitive ? '' : 'i'));
    if (!made.ok) return { error: made.error || 'invalid pattern', hits: [], total: 0 };
    const limit = Math.max(1, spec.limit | 0);
    const hits = [];
    let total = 0;
    let cut = false;
    for (const t of spec.texts) {
      const r = safeMatchAll(made.regex, t.text, 5000, 100000);
      if (r.timedOut || r.truncated) cut = true;
      for (const m of r.matches) {
        if (!m[0].length) continue;
        total++;
        if (hits.length < limit) hits.push({ key: t.key, offset: m.index, length: m[0].length });
      }
    }
    return { hits, total, cut, warning: made.warning || null };
  }

  return Object.freeze({ analyse, search, CAPS: CAPS.map(c => ({ id: c.id, text: c.text })) });
})();
