'use strict';
// ════════════════════════════════════════════════════════════════════════════
// views.js — one piece of a report at a time, for the Node build's MCP tools.
//
// An assistant pulls a report piece by piece (src/node/tools.js): the first
// screen and the tree, one artifact's evidence, a slice of one body. Each
// piece is written with the Summary's own parts (`LoupeReportMarkdown.parts`,
// src/report-markdown.js): the same fencing, the same words, the same
// choice of what goes in first under a budget. Each takes a budget in
// characters and says what it left out and under which id.
//
// Pure, like the Summary. Runs in the server thread of dist/loupe-mcp.js.
// ════════════════════════════════════════════════════════════════════════════

const LoupeViews = (() => {
  const MD = LoupeReportMarkdown;
  const P = MD.parts;
  const { code, plain } = MD;
  const { num, plural, WHAT } = P;

  function budgetOf(o, dflt) {
    return o && o.budget === Infinity ? Infinity
      : (o && typeof o.budget === 'number' && o.budget > 0 ? Math.floor(o.budget) : dflt);
  }

  // The verdict, why, and the tree with every node's id (folded to fit).
  function overview(report, opts) {
    const budget = budgetOf(opts, 8000);
    const idx = P.indexOf(report, 'tools');
    const onPath = P.evidencePath(report, idx);
    const head = P.firstScreen(report, idx, {
      findingsAt: 'loupe_artifact with id ' + code('/') + ' lists them.',
      insideAt: 'loupe_artifact with their ids lists them.',
      indicatorsAt: 'loupe_indicators lists them.',
      moreAt: ': loupe_artifact lists each artifact\'s findings.',
      sha256Only: true,
    });
    const room = budget === Infinity ? Infinity : Math.max(600, budget - head.length);
    let tree = P.outlineText(report, idx, onPath, true, Infinity);
    let complete = true;
    if (tree.length > room) {
      tree = P.outlineText(report, idx, onPath, false, room);
      complete = false;
    }
    return { text: head + tree, complete };
  }

  // One node: its header, findings, indicators, facts and the head of its
  // bodies as the Summary writes them, its children one line each, and
  // what was left out. Null for an id the report does not have.
  function artifact(report, id, opts) {
    const budget = budgetOf(opts, 12000);
    const idx = P.indexOf(report, 'tools');
    const e = idx.byId.get(id);
    if (!e) return null;
    const n = e.node;
    const onPath = P.evidencePath(report, idx);
    const cls = onPath.has(n.id) ? 0 : P.flagged(n) ? 1 : 2;
    const ctx = { budget, nice: 'group', ipInfo: null, bodies: report.bodies || {} };
    const items = P.nodeItems(n, e, cls, ctx);
    // A child's text bodies by id, so a reader can go straight to them.
    const kids = n.children.map((c, i) => ({
      i, c, rank: (onPath.has(c.id) ? 10 : 0) + Math.max(P.flagged(c) ? 1 : 0, ['low', 'medium', 'high', 'critical'].indexOf(c.verdict ? c.verdict.tier : c.severity)),
      line: P.outlineLine(c, 0, idx) + (c.bodies.length ? ' — text: ' + c.bodies.map(b => code(b.id)).join(', ') : ''),
    }));
    const kidsText = kids.length ? '**Inside it** (' + plural(kids.length, 'artifact') + ')\n\n' : '';
    const header = P.nodeHeader(n, e, idx, true);
    for (const it of items) { it.order = 0; it.nodeHead = header.length + 2; }
    // Under a budget: the node's own findings first, then its flagged
    // children (worst first), then its facts and bodies, then the rest.
    const worst = kids.slice().sort((a, b) => (b.rank - a.rank) || (a.i - b.i));
    if (budget === Infinity) {
      for (const it of items) it.taken = it.rows ? it.rows.length : (it.kind === 'bodyGone' ? 0 : it.to - it.from);
    } else {
      let flaggedKids = 0;
      for (const k of worst) if (k.rank % 10 >= 1) flaggedKids += k.line.length + 1;
      const reserve = kids.length ? Math.min(flaggedKids + kidsText.length + 160, Math.floor(budget / 3)) : 0;
      const isFinding = (it) => it.kind === 'detections' || (it.kind === 'more' && it.of.kind === 'detections');
      const findings = items.filter(isFinding);
      const rest = items.filter(it => !isFinding(it));
      // Findings row by row, worst first, as many as fit (a list cut after
      // its first row is still worth its heading here).
      let left = Math.max(0, budget - header.length - 200);
      for (const it of findings.sort((a, b) => a.sub - b.sub)) {
        if (it.kind === 'more' && it.of.taken < it.of.rows.length) continue;
        let used = it.head ? it.head.length + 2 : 0;
        let k = 0;
        for (const r of it.rows) {
          if (used + r.length + 1 > left && (k || it.kind === 'more' || used + r.length + 1 > budget / 2)) break;
          used += r.length + 1;
          k++;
        }
        it.taken = k;
        left -= k ? used + 40 : 0;
      }
      P.select(rest, Math.max(0, left - reserve), 0);
    }
    const leftOut = [];
    const block = P.nodeBlock(e, items, idx, leftOut, true) || header;
    const out = [block];
    if (kids.length) {
      let used = 0;
      // Flagged children have their reserve; the rest only what is left.
      let flaggedRoom = 0;
      for (const k of worst) if (k.rank % 10 >= 1) flaggedRoom += k.line.length + 1;
      // Low children never before the node's own findings.
      const findingsCut = items.some(it => (it.kind === 'detections' || (it.kind === 'more' && it.of.kind === 'detections')) && it.taken < it.rows.length);
      const free = budget === Infinity ? Infinity : findingsCut ? 0 : budget - block.length - 300;
      const cap = Math.max(free, Math.min(flaggedRoom, Math.floor(budget / 3)));
      const take = new Set();
      for (const k of worst) {
        if (used + k.line.length + 1 > (k.rank % 10 >= 1 ? cap : free)) continue;
        used += k.line.length + 1;
        take.add(k.i);
      }
      const missed = kids.filter(k => !take.has(k.i));
      const missedFlagged = missed.filter(k => k.rank % 10 >= 1).length;
      out.push(kidsText + kids.filter(k => take.has(k.i)).map(k => k.line).join('\n') + (missed.length
        ? (take.size ? '\n' : '') + '- and ' + plural(missed.length, 'more artifact') + (missedFlagged ? ' (' + num(missedFlagged) + ' flagged)' : '')
          + ' under ' + code(n.id) + ', not listed for want of space: call again with a larger max_chars.'
        : ''));
    }
    const lost = leftOut.map(x => (x.body
      ? 'body ' + code(x.body.id) + (x.from ? ' from character ' + num(x.from) : '') + ' (' + plural(x.rest, 'char') + ')'
      : num(x.rest) + ' ' + (WHAT[x.it.kind] ? WHAT[x.it.kind][x.rest === 1 ? 0 : 1] : (x.rest === 1 ? 'row' : 'rows'))
        + (x.it.what ? ' of ' + x.it.what : '')));
    return { text: out.join('\n\n') + '\n', leftOut: lost, complete: !lost.length };
  }

  // What of `id` and what it holds a search or a read cannot cover, from
  // the report's own counts: bodies it cut (kept the first characters
  // of), bodies it did not keep, files with no text body; files inside it
  // does not hold (its `truncated.children`, a scan that stopped), files
  // whose detail it did not keep, and rows it cut (indicators, the
  // sweep's, facts, findings, long values shortened). Each list in report
  // order. `deep` false: the artifact and its own parts, not the files
  // inside it.
  function coverage(report, id, deep) {
    const idx = P.indexOf(report, 'tools');
    const e = idx.byId.get(id);
    const out = { cut: [], gone: [], none: [], notHeld: [], detail: [], dropped: [], rows: { indicators: [], sweep: [], facts: [], detections: [], strings: [] }, scan: [] };
    if (!e) return out;
    const walk = (n) => {
      if (deep === false && n !== e.node && n.kind === 'file') return;
      for (const b of n.bodies) {
        const text = report.bodies ? report.bodies[b.id] : undefined;
        if (typeof text !== 'string' || !text.length) out.gone.push({ id: b.id, length: b.length });
        else if (b.length > text.length) out.cut.push({ id: b.id, kept: text.length, length: b.length });
      }
      if (n.kind === 'file' && !n.bodies.length) out.none.push({ id: n.id, status: n.analysis ? n.analysis.status : null });
      const t = n.truncated;
      if (t) {
        if (t.children) out.notHeld.push({ id: n.id, n: t.children });
        if (t.detail) out.detail.push({ id: n.id });
        if (t.bodies) out.dropped.push({ id: n.id, n: t.bodies });
        for (const k of Object.keys(out.rows)) if (t[k]) out.rows[k].push({ id: n.id, n: t[k] });
      }
      if (n.scan && (n.scan.state !== 'done' || n.scan.limit)) {
        out.scan.push({ id: n.id, why: n.scan.limit ? 'its contents scan stopped at its ' + n.scan.limit + ' limit' : n.scan.state === 'skipped' ? 'its contents were not scanned' : 'its contents scan had not finished' });
      }
      n.children.forEach(walk);
    };
    walk(e.node);
    return out;
  }

  // `coverage` as one paragraph, or '' when everything is covered.
  // `what`: the verb phrase ("searched", "read"); `want`: which parts
  // were looked at ({ bodies, values, findings }; all when not given).
  function coverageText(cov, what, want) {
    const w = want || { bodies: true, values: true, findings: true };
    const parts = [];
    const few = (list, f) => list.slice(0, 4).map(f).join(', ') + (list.length > 4 ? ' and ' + num(list.length - 4) + ' more' : '');
    const sum = (list) => list.reduce((a, x) => a + x.n, 0);
    // What the report does not hold at all, whatever was looked at.
    if (cov.notHeld.length) {
      parts.push(plural(sum(cov.notHeld), 'file') + ' inside that the report does not hold (past its limits), so no text, name, '
        + 'indicator or finding of theirs is here: under ' + few(cov.notHeld, x => code(x.id) + ' (' + num(x.n) + ')'));
    }
    if (cov.scan.length) parts.push(few(cov.scan, x => code(x.id) + ': ' + x.why) + ', so files past it were not analysed');
    if (cov.detail.length) {
      parts.push(plural(cov.detail.length, 'file') + ' whose detail the report did not keep (only its verdict): ' + few(cov.detail, x => code(x.id)));
    }
    if (w.bodies) {
      if (cov.cut.length) {
        parts.push(plural(cov.cut.length, 'text body', 'text bodies') + ' the report cut, of which only the first part was '
          + what + ': ' + few(cov.cut, x => code(x.id) + ' (' + num(x.kept) + ' of ' + num(x.length) + ' characters)'));
      }
      if (cov.gone.length) {
        parts.push(plural(cov.gone.length, 'text body', 'text bodies') + ' the report did not keep: '
          + few(cov.gone, x => code(x.id) + ' (' + plural(x.length, 'character') + ')'));
      }
      if (cov.dropped.length) {
        parts.push(plural(sum(cov.dropped), 'more text body', 'more text bodies') + ' the report left out: in ' + few(cov.dropped, x => code(x.id) + ' (' + num(x.n) + ')'));
      }
      if (cov.none.length) {
        const skipped = cov.none.filter(x => x.status === 'skipped' || x.status === 'pending').length;
        parts.push(plural(cov.none.length, 'file') + ' whose text is not held here (no text body: a binary\'s strings, a '
          + 'document\'s displayed text, a large member\'s text)' + (skipped ? ', ' + num(skipped) + ' of them not analysed' : '')
          + ': ' + few(cov.none, x => code(x.id)));
      }
    }
    if (w.values) {
      const r = cov.rows;
      if (r.indicators.length) parts.push(plural(sum(r.indicators), 'indicator row') + ' the report cut: in ' + few(r.indicators, x => code(x.id) + ' (' + num(x.n) + ')'));
      if (r.sweep.length) parts.push(plural(sum(r.sweep), 'indicator') + ' found past the indicator sweep\'s cap, not kept: in ' + few(r.sweep, x => code(x.id) + ' (' + num(x.n) + ')'));
      if (r.facts.length) parts.push(plural(sum(r.facts), 'fact row') + ' the report cut: in ' + few(r.facts, x => code(x.id) + ' (' + num(x.n) + ')'));
      if (r.strings.length) parts.push(plural(sum(r.strings), 'long value') + ' the report shortened: in ' + few(r.strings, x => code(x.id) + ' (' + num(x.n) + ')'));
    }
    if (w.findings && cov.rows.detections.length) {
      parts.push(plural(sum(cov.rows.detections), 'finding') + ' the report cut: in ' + few(cov.rows.detections, x => code(x.id) + ' (' + num(x.n) + ')'));
    }
    return parts.length ? '**Not ' + what + ':** ' + parts.join('; ') + '.' : '';
  }

  // Characters `offset` … `offset + length` of a body, fenced, with where
  // they sit in it. Null for a body id the report does not have.
  function bodySlice(report, bodyId, offset, length) {
    const text = report && report.bodies ? report.bodies[bodyId] : undefined;
    const nodeId = String(bodyId).slice(0, String(bodyId).lastIndexOf('#'));
    const idx = P.indexOf(report, 'tools');
    const e = idx.byId.get(nodeId);
    const desc = e ? e.node.bodies.find(b => b.id === bodyId) : null;
    if (!desc) return null;
    if (typeof text !== 'string') {
      return { text: '**File data: ' + plain(desc.label) + '** ' + code(bodyId) + ', ' + plural(desc.length, 'character')
        + ': not kept in the report (over its size cap).\n', from: 0, to: 0, total: 0, more: false };
    }
    let from = Math.max(0, Math.min(text.length, Math.floor(offset) || 0));
    if (from > 0 && from < text.length && text.charCodeAt(from) >= 0xDC00 && text.charCodeAt(from) <= 0xDFFF) from--;
    let to = Math.min(text.length, from + Math.max(1, Math.floor(length) || 0));
    // Never between the halves of a pair: the slice ends before it, or,
    // when the pair is all it holds, takes it whole (one more character
    // than asked), so a read always advances.
    if (to < text.length && to > from && text.charCodeAt(to - 1) >= 0xD800 && text.charCodeAt(to - 1) <= 0xDBFF
      && text.charCodeAt(to) >= 0xDC00 && text.charCodeAt(to) <= 0xDFFF) to += (to - 1 > from ? -1 : 1);
    const slice = text.slice(from, to);
    const lineOf = (k) => { let c = 1; for (let i = 0; i < k; i++) if (text.charCodeAt(i) === 10) c++; return c; };
    const body = P.bodyText(slice.replace(/\r\n?/g, '\n'));
    const fence = P.fenceFor(body);
    const lang = /^[a-z0-9]{1,16}$/.test(desc.lang || '') ? desc.lang : 'text';
    let line = '**File data: ' + plain(desc.label) + '** ' + code(bodyId) + ', characters ' + num(from) + '–' + num(to)
      + ' of ' + num(text.length) + ' (lines ' + num(lineOf(from)) + '–' + num(lineOf(to)) + ')';
    if (desc.length > text.length) line += '; the file had ' + plural(desc.length, 'character') + ', the report kept the first ' + num(text.length);
    return {
      text: line + '\n\n' + fence + lang + '\n' + body + (body.endsWith('\n') ? '' : '\n') + fence + '\n',
      from, to, total: text.length, length: desc.length, more: to < text.length,
    };
  }

  return Object.freeze({ overview, artifact, bodySlice, coverage, coverageText });
})();
