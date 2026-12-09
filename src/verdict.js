'use strict';
// ════════════════════════════════════════════════════════════════════════════
// verdict.js — the file's risk tier and the evidence behind it.
//
// Evidence about a file arrives in stages: the renderer analyses it, then
// auto-YARA scans it, then encoded content is decoded (some of it lazily,
// when the analyst expands a row), and a manual YARA scan can replace the
// rule hits at any time. `Verdict.compute(findings)` reads everything that
// is on `findings` right now and returns the tier plus the rows that put
// it there. It is pure: same findings, same verdict.
//
//   findings.risk            the renderer's own tier. Renderers raise it
//                            with `escalateRisk()`; nothing after the
//                            renderer writes it.
//   externalRefs (IOC.YARA)  a rule hit lifts the tier to its severity.
//   encodedContent           a decoded payload lifts the tier to its
//                            severity.
//   inner.items              a file inside this one (an attachment, an
//                            archive member, a dropped file) lifts the
//                            tier to its own verdict. Filled in by the
//                            contents scan (`src/app/app-inner-scan.js`).
//   incomplete               a part Loupe could not read
//                            (`analysisIncomplete()`, constants.js), and a
//                            file inside that could not be read or whose
//                            analysis failed: a medium entry lifts the tier
//                            to medium. Every entry, info ones too, is on
//                            `verdict.incomplete`, so no surface says
//                            "nothing found" about a file Loupe could not
//                            read.
//
//   tier = the highest of the five.
//
// `App._updateVerdict()` stores the result on `findings.verdict` whenever
// evidence changes; every surface that names the tier (sidebar banner,
// binary verdict band, exports, test API) reads it through
// `Verdict.tierOf(findings)`. Because the verdict is recomputed rather
// than accumulated, removing evidence (a YARA rescan without a rule)
// lowers it again.
//
// Drivers
// -------
// `drivers` lists the evidence at or above the tier, most severe first
// (for a low file Loupe could not read all of, what it could not read):
//
//   { source: 'finding' | 'reason' | 'yara' | 'decoded' | 'inner' | 'incomplete',
//     severity, label, detail? }
//
// A renderer that raises the tier must leave a row that says why: an
// `externalRefs` detection, or a reason passed to `escalateRisk(f, tier,
// reason)`. When the renderer's tier is higher than any row it left,
// `rendererExplained` is false; if nothing else reaches the tier either,
// `explained` is false and `drivers` falls back to the renderer's most
// severe rows. The corpus walk (`tests/e2e-fixtures/corpus.spec.ts`) fails on a
// fixture whose renderer tier is unexplained.
// ════════════════════════════════════════════════════════════════════════════

const Verdict = (() => {
  const RANK = Object.freeze({ low: 1, medium: 2, high: 3, critical: 4 });
  const MAX_DRIVERS = 8;
  // Within one severity: what the renderer found, then rule hits, then
  // decoded payloads, then files inside.
  const SOURCE_ORDER = Object.freeze({ reason: 0, finding: 0, yara: 1, decoded: 2, inner: 3, incomplete: 4 });
  // A file inside that was not analysed: whether that leaves the
  // container's analysis incomplete, and how much it matters. Its bytes
  // would not come out or its analysis failed: what it holds is unknown
  // (medium). Its compression or encryption is one Loupe does not undo,
  // its analysis or its unpacking ran out of time, or it is past the
  // scan's size limit or a limit on what is read (files, bytes, time, the
  // archive budget): noted, not rated, so a container is never "nothing
  // found" over a file that was not read. Too deep, empty, or an
  // installer's payload: the scan's own choice, shown on the row only;
  // past the decode budget: the container says so on its own findings.
  const INNER_INCOMPLETE = Object.freeze({ unreadable: 'medium', error: 'medium', unsupported: 'info', encrypted: 'info', inencrypted: 'info', time: 'info', unpacktime: 'info', size: 'info', limit: 'info' });

  const rank = (sev) => RANK[sev] || 0;
  const tierName = (sev) => (RANK[sev] ? sev : 'low');
  const higher = (a, b) => (rank(b) > rank(a) ? b : a);

  function _yaraRows(findings) {
    const out = [];
    const yaraType = (typeof IOC !== 'undefined') ? IOC.YARA : 'YARA Match';
    for (const r of (findings.externalRefs || [])) {
      if (!r || r.type !== yaraType || !rank(r.severity)) continue;
      out.push({
        source: 'yara',
        severity: r.severity,
        label: r._yaraRuleName || r.ruleName || 'YARA rule',
        detail: r.description || '',
      });
    }
    return out;
  }

  function _decodedRows(findings) {
    const out = [];
    for (const ef of (findings.encodedContent || [])) {
      if (!ef || !rank(ef.severity)) continue;
      const chain = Array.isArray(ef.chain) && ef.chain.length ? ef.chain.join(' → ') : '';
      out.push({
        source: 'decoded',
        severity: ef.severity,
        label: 'Decoded content: ' + (chain || ef.encoding || 'encoded payload'),
        detail: ef.hint || '',
      });
    }
    return out;
  }

  // One row per file inside that has a verdict above low. The label is
  // the path and what was found: `invoice.zip › a.docm: Macro runs…`.
  function innerLabel(item) {
    const path = String((item && item.path) || '');
    const why = String((item && item.reason) || '');
    if (!why) return path;
    return path + (item.reasonIsInner ? ' › ' : ': ') + why;
  }

  function _innerRows(findings) {
    const out = [];
    const items = findings.inner && Array.isArray(findings.inner.items) ? findings.inner.items : [];
    for (const it of items) {
      if (!it || it.status !== 'done' || rank(it.tier) < RANK.medium) continue;
      out.push({ source: 'inner', severity: it.tier, label: innerLabel(it), detail: it.format || '' });
    }
    return out;
  }

  // What could not be read: the analyser's own entries, then the files
  // inside that were not analysed for a reason that leaves this one's
  // analysis incomplete (INNER_INCOMPLETE).
  function _incompleteRows(findings) {
    const out = [];
    for (const x of (Array.isArray(findings.incomplete) ? findings.incomplete : [])) {
      if (!x || !x.what) continue;
      out.push({
        source: 'incomplete', severity: x.severity === 'medium' ? 'medium' : 'info',
        label: 'Analysis incomplete: ' + x.what + (x.why ? ' (' + x.why + ')' : ''), detail: '',
      });
    }
    const items = findings.inner && Array.isArray(findings.inner.items) ? findings.inner.items : [];
    const by = { medium: [], info: [] };
    for (const it of items) {
      if (!it || it.status === 'done' || it.status === 'pending') continue;
      const sev = INNER_INCOMPLETE[it.why];
      if (sev) by[sev].push(it);
    }
    for (const sev of ['medium', 'info']) {
      const list = by[sev];
      if (!list.length) continue;
      const names = list.slice(0, 3).map(it => String(it.path || it.name || '')).join(', ')
        + (list.length > 3 ? ' and ' + (list.length - 3) + ' more' : '');
      const what = sev === 'medium'
        ? (list.length === 1 ? 'a file inside could not be read: ' : list.length + ' files inside could not be read: ')
        : (list.length === 1 ? 'a file inside was not analysed: ' : list.length + ' files inside were not analysed: ');
      out.push({ source: 'incomplete', severity: sev, label: 'Analysis incomplete: ' + what + names, detail: '' });
    }
    return out;
  }

  // Rows the renderer left: detections in `externalRefs`, indicators it
  // rated medium or above, and reason rows.
  // A native binary's build-hygiene reasons never count toward its tier
  // (`BinaryClass.evidenceGroup` returns '' for them), so they are not
  // offered as the reason for it either.
  function _rendererRows(findings) {
    const out = [];
    const yaraType = (typeof IOC !== 'undefined') ? IOC.YARA : 'YARA Match';
    for (const r of (findings.externalRefs || [])) {
      // `_inner` rows mirror `inner.items` for the sidebar and exports;
      // `_incomplete` rows are read from `findings.incomplete`.
      if (!r || r.type === yaraType || r._inner || r._incomplete || !rank(r.severity)) continue;
      const label = String(r.url || r.value || r.note || '').trim();
      if (!label) continue;
      out.push({ source: 'finding', severity: r.severity, label, detail: r.note || '' });
    }
    // An indicator the renderer rated above the default for its type
    // (the URL a QR code hides, an executable inside a JAR) is evidence
    // too; its note says what it is.
    for (const r of (findings.interestingStrings || [])) {
      if (!r || rank(r.severity) < RANK.medium) continue;
      const value = String(r.url || r.value || '').trim();
      if (!value) continue;
      out.push({
        source: 'finding',
        severity: r.severity,
        label: (r.note ? r.note + ': ' : (r.type ? r.type + ': ' : '')) + value,
        detail: r.note || '',
      });
    }
    // Macro facts every Office renderer records. `autoExec` is shared with
    // other formats (binaries store issue strings there), so only the VBA
    // shape `{ module, patterns }` counts.
    let autoRun = 0;
    for (const a of (Array.isArray(findings.autoExec) ? findings.autoExec : [])) {
      if (!a || typeof a !== 'object' || !a.module || !Array.isArray(a.patterns)) continue;
      autoRun++;
      out.push({
        source: 'finding',
        severity: 'high',
        label: 'Macro runs automatically (' + a.patterns.join(', ') + ') in ' + a.module,
      });
    }
    if (findings.hasMacros && !autoRun) {
      out.push({ source: 'finding', severity: 'medium', label: 'Contains macros' });
    }
    const hasGroups = typeof BinaryClass !== 'undefined' && BinaryClass.evidenceGroup;
    for (const r of (findings.riskReasons || [])) {
      if (!r || !r.label || !rank(r.severity)) continue;
      if (hasGroups && BinaryClass.evidenceGroup(r.category) === '') continue;
      out.push({ source: 'reason', severity: r.severity, label: String(r.label), detail: r.category || '' });
    }
    return out;
  }

  function _sortDrivers(rows) {
    return rows.slice().sort((a, b) =>
      (rank(b.severity) - rank(a.severity))
      || ((SOURCE_ORDER[a.source] || 0) - (SOURCE_ORDER[b.source] || 0)));
  }

  function _dedupe(rows) {
    const seen = new Set();
    const out = [];
    for (const r of rows) {
      const key = r.source + '|' + r.label;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(r);
    }
    return out;
  }

  /**
   * @param {object} findings
   * @returns {{ tier: 'low'|'medium'|'high'|'critical',
   *             rendererTier: string,
   *             drivers: Array<{source:string, severity:string, label:string, detail?:string}>,
   *             driverCount: number,
   *             explained: boolean,
   *             rendererExplained: boolean,
   *             incomplete: Array<{source:'incomplete', severity:string, label:string}> }}
   */
  // ── In two steps ──────────────────────────────────────────────────────
  //
  // `part(findings)` reads everything `compute` reads of a file's findings
  // except the files inside it (`inner.items`), and keeps of it exactly
  // what the verdict can still use once those files raise the tier:
  // `finish(part, items, extra)` then gives what `compute` gives over the
  // findings with those items, and with `extra` (incomplete entries,
  // `{ what, why, severity }`) added to its own. `compute(f)` is
  // `finish(part(f), f.inner.items)`, so the two are one computation.
  // The contents scan keeps a container's part while its files wait for
  // their turn (src/app/app-inner-scan.js), not its findings.
  //
  // Why the part is exact. The files inside can only raise the tier, so
  // the final tier is at least the part's own (`tier`), and a row below
  // it is never a driver. A driver is told apart by its source and label,
  // and the rows added later (`inner`, and `incomplete` ones) never share
  // a source with the file's own rows other than `incomplete`, which the
  // part keeps whole. So the file's own drivers at a tier are its own
  // rows sorted and told apart on their own, cut at that tier: a prefix of
  // one sorted list. Of a prefix, at most MAX_DRIVERS are shown, so the
  // part keeps the first MAX_DRIVERS of each list and how many it has at
  // each severity (`driverCount` counts them all). Each list keeps its
  // order in the merged one: the sort is stable.

  // Rows sorted and told apart as drivers are: the first MAX_DRIVERS, and
  // how many there are of each severity.
  function _reduce(rows) {
    const all = _dedupe(_sortDrivers(rows));
    const n = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const r of all) n[r.severity] = (n[r.severity] || 0) + 1;
    return { rows: all.slice(0, MAX_DRIVERS), n };
  }

  // How many of a reduced list's rows are at rank `need` or above.
  function _countAt(red, need) {
    let c = 0;
    for (const s of Object.keys(RANK)) if (RANK[s] >= need) c += (red && red.n && red.n[s]) || 0;
    return c;
  }

  function part(findings) {
    const f = findings || {};
    const rendererTier = tierName(f.risk);
    const other = _yaraRows(f).concat(_decodedRows(f));
    const incomplete = _incompleteRows({ incomplete: f.incomplete });
    let tier = rendererTier;
    for (const r of other) tier = higher(tier, r.severity);
    for (const r of incomplete) if (rank(r.severity) >= RANK.medium) tier = higher(tier, r.severity);

    // Did the renderer leave a row at its own tier? Independent of what
    // YARA or a decode added on top.
    const rows = rendererTier === 'low' ? [] : _rendererRows(f);
    const rendererExplained = rendererTier === 'low'
      || rows.some(r => rank(r.severity) >= rank(rendererTier));

    // The renderer's rows are drivers only when the final tier is its own,
    // which then is this part's tier too.
    const need = rank(tier);
    const ownTier = rendererTier !== 'low' && rank(rendererTier) === need;
    let fallback = null;
    if (ownTier && !rendererExplained && rows.length) {
      const top = rows.reduce((m, r) => Math.max(m, rank(r.severity)), 0);
      fallback = _reduce(rows.filter(r => rank(r.severity) === top));
    }
    return {
      rendererTier, tier, rendererExplained,
      renderer: ownTier ? _reduce(rows.filter(r => rank(r.severity) >= need)) : null,
      other: _reduce(other.filter(r => rank(r.severity) >= need)),
      fallback,
      incomplete,
    };
  }

  function finish(p, items, extra) {
    const withItems = { inner: { items: Array.isArray(items) ? items : [] } };
    const inner = _innerRows(withItems);
    const incomplete = p.incomplete.concat(
      Array.isArray(extra) && extra.length ? _incompleteRows({ incomplete: extra }) : [],
      _incompleteRows(withItems),
    );
    const missing = incomplete.filter(r => rank(r.severity) >= RANK.medium);
    const rendererTier = p.rendererTier;
    const rendererExplained = p.rendererExplained;

    let tier = p.tier;
    for (const r of inner) tier = higher(tier, r.severity);
    for (const r of missing) tier = higher(tier, r.severity);

    if (tier === 'low') {
      // Nothing above low, but not all of the file was read: what was not
      // read is why the verdict is no more than a guess.
      const gaps = incomplete.slice(0, MAX_DRIVERS);
      return { tier, rendererTier, drivers: gaps, driverCount: incomplete.length, explained: true, rendererExplained, incomplete };
    }

    const need = rank(tier);
    const atTier = (r) => rank(r.severity) >= need;
    const other = p.other.rows.filter(atTier);
    // Rows of the file's own past the first MAX_DRIVERS: counted, not kept.
    let unkept = _countAt(p.other, need) - other.length;
    let drivers = other.concat(inner.filter(atTier), missing.filter(atTier));
    let explained = drivers.length > 0;

    if (rank(rendererTier) === need) {
      const own = p.renderer ? p.renderer.rows.filter(atTier) : [];
      if (own.length) {
        drivers = own.concat(drivers);
        unkept += _countAt(p.renderer, need) - own.length;
        explained = true;
      } else if (!explained && p.fallback) {
        // The renderer reached this tier without a row at it. Show the
        // most severe rows it did leave.
        drivers = p.fallback.rows.slice();
        unkept = _countAt(p.fallback, 1) - drivers.length;
      }
    }

    drivers = _dedupe(_sortDrivers(drivers));
    return {
      tier,
      rendererTier,
      drivers: drivers.slice(0, MAX_DRIVERS),
      driverCount: drivers.length + unkept,
      explained,
      rendererExplained,
      incomplete,
    };
  }

  // Why the contents scan did not analyse a file: the limit it stopped at.
  function scanLimitWhy(limit) {
    const L = (typeof PARSER_LIMITS !== 'undefined') ? PARSER_LIMITS : {};
    if (limit === 'files') return 'the contents scan stops after ' + Number(L.INNER_MAX_FILES).toLocaleString('en-US') + ' files';
    if (limit === 'bytes') return 'the contents scan stops after ' + Math.round(L.INNER_MAX_BYTES / (1024 * 1024)) + ' MiB';
    return 'the contents scan stops after ' + Math.round(L.INNER_TIME_MS / 1000) + ' s';
  }

  // A scan that stopped at a limit leaves the file it scans not fully
  // read, wherever in the tree the limit fell. At the file's own level its
  // files past the limit say so (`limit` items); below it, in a container
  // inside, only that container's row does, so the limit itself is noted.
  // A container inside that the limit left with files unread says how
  // many on its own findings (`unreached`, src/app/app-inner-scan.js).
  function _scanLimit(f) {
    const inner = f.inner;
    if (!inner || !inner.limit || inner.unreached) return null;
    const items = Array.isArray(inner.items) ? inner.items : [];
    if (items.some(it => it && it.status === 'skipped' && it.why === 'limit')) return null;
    return [{ what: 'files further inside were not analysed', why: scanLimitWhy(inner.limit), severity: 'info' }];
  }

  function compute(findings) {
    const f = findings || {};
    return finish(part(f), f.inner && Array.isArray(f.inner.items) ? f.inner.items : [], _scanLimit(f));
  }

  const _PREFIX = Object.freeze({ critical: 'CRITICAL', high: 'HIGH RISK', medium: 'MEDIUM RISK' });
  const _SOURCE_LABEL = Object.freeze({ yara: 'YARA', decoded: 'Decoded', finding: 'Finding', reason: 'Finding', inner: 'Inside', incomplete: 'Not read' });

  function _clip(text, max) {
    const t = String(text || '').replace(/\s+/g, ' ').trim();
    return t.length > max ? t.slice(0, max - 1).trimEnd() + '…' : t;
  }

  /** A driver as a phrase: its label, with rule hits named as such. */
  function driverText(d) {
    return d.source === 'yara' ? 'YARA rule ' + d.label : d.label;
  }
  const _driverText = driverText;

  /**
   * One line naming the tier and what put it there, plus the full driver
   * list for a tooltip / report.
   * @returns {{ text: string, lines: string[] }}
   */
  function headline(verdict, findings) {
    const v = verdict || compute(findings);
    if (v.tier === 'low') {
      // Nothing found in what Loupe could read is not "no threats".
      const gaps = Array.isArray(v.incomplete) ? v.incomplete : [];
      if (gaps.length) {
        return {
          text: _clip(gaps[0].label, 100) + (gaps.length > 1 ? ' (+' + (gaps.length - 1) + ' more)' : ''),
          lines: gaps.map(d => d.severity + ' · ' + _SOURCE_LABEL.incomplete + ' · ' + _clip(d.label, 200)),
        };
      }
      return { text: 'No threats detected', lines: [] };
    }
    const prefix = _PREFIX[v.tier];
    const lines = v.drivers.map(d =>
      d.severity + ' · ' + _SOURCE_LABEL[d.source] + ' · ' + _clip(_driverText(d), 200));
    if (v.explained && v.drivers.length) {
      const more = v.driverCount > 1 ? ' (+' + (v.driverCount - 1) + ' more)' : '';
      return { text: prefix + ' — ' + _clip(_driverText(v.drivers[0]), 90) + more, lines };
    }
    // The renderer raised the tier without leaving a row at it.
    const what = v.tier === 'critical' ? 'Critical threats detected'
      : v.tier === 'high' ? 'Dangerous content detected'
        : 'Potential risks detected';
    return { text: prefix + ' — ' + what, lines };
  }

  /** The tier every surface shows: the stored verdict, else the renderer's. */
  function tierOf(findings) {
    if (!findings) return 'low';
    if (findings.verdict && RANK[findings.verdict.tier]) return findings.verdict.tier;
    return tierName(findings.risk);
  }

  /** Recompute and store `findings.verdict`. Returns it. */
  function update(findings) {
    if (!findings) return compute(null);
    findings.verdict = compute(findings);
    return findings.verdict;
  }

  return Object.freeze({ compute, part, finish, tierOf, update, headline, rank, driverText, innerLabel });
})();
