'use strict';
// verdict-part.test.js — the verdict in two steps (src/verdict.js):
// `Verdict.part(findings)` keeps what the verdict reads of a file's own
// findings, and `Verdict.finish(part, items, extra)` adds the files inside
// it and incomplete entries written later. The contents scan keeps a
// container's part while its files wait for their level, not its findings
// (src/app/app-inner-scan.js), so the two steps must give, field for
// field, what one computation over the whole findings gives: the tier,
// the drivers and their order, their count, `explained`, `incomplete`.
//
// The reference is the verdict as one computation (`oneStep`, below: the
// verdict before it was split, kept here verbatim), run on random findings
// and on the shapes that stress what the part cuts: many rows at one
// severity, duplicate labels across severities, a renderer tier without a
// row at it, files inside that raise the tier past the file's own rows.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['src/constants.js', 'src/renderer-helpers.js', 'src/binary-class.js', 'src/verdict.js'],
  { expose: ['Verdict', 'IOC', 'BinaryClass'] });
const { Verdict, IOC } = ctx;

const oneStep = ((IOC, BinaryClass) => {
  const RANK = Object.freeze({ low: 1, medium: 2, high: 3, critical: 4 });
  const MAX_DRIVERS = 8;
  const SOURCE_ORDER = Object.freeze({ reason: 0, finding: 0, yara: 1, decoded: 2, inner: 3, incomplete: 4 });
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

  function _rendererRows(findings) {
    const out = [];
    const yaraType = (typeof IOC !== 'undefined') ? IOC.YARA : 'YARA Match';
    for (const r of (findings.externalRefs || [])) {
      if (!r || r.type === yaraType || r._inner || r._incomplete || !rank(r.severity)) continue;
      const label = String(r.url || r.value || r.note || '').trim();
      if (!label) continue;
      out.push({ source: 'finding', severity: r.severity, label, detail: r.note || '' });
    }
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

  function compute(findings) {
    const f = findings || {};
    const rendererTier = tierName(f.risk);
    const yara = _yaraRows(f);
    const decoded = _decodedRows(f);
    const inner = _innerRows(f);
    const incomplete = _incompleteRows(f);
    const missing = incomplete.filter(r => rank(r.severity) >= RANK.medium);

    let tier = rendererTier;
    for (const r of yara) tier = higher(tier, r.severity);
    for (const r of decoded) tier = higher(tier, r.severity);
    for (const r of inner) tier = higher(tier, r.severity);
    for (const r of missing) tier = higher(tier, r.severity);

    const rows = rendererTier === 'low' ? [] : _rendererRows(f);
    const rendererExplained = rendererTier === 'low'
      || rows.some(r => rank(r.severity) >= rank(rendererTier));

    if (tier === 'low') {
      const gaps = incomplete.slice(0, MAX_DRIVERS);
      return { tier, rendererTier, drivers: gaps, driverCount: incomplete.length, explained: true, rendererExplained, incomplete };
    }

    const need = rank(tier);
    const atTier = (r) => rank(r.severity) >= need;
    let drivers = yara.filter(atTier).concat(decoded.filter(atTier), inner.filter(atTier), missing.filter(atTier));
    let explained = drivers.length > 0;

    if (rank(rendererTier) === need) {
      const own = rows.filter(atTier);
      if (own.length) {
        drivers = own.concat(drivers);
        explained = true;
      } else if (!explained && rows.length) {
        const top = rows.reduce((m, r) => Math.max(m, rank(r.severity)), 0);
        drivers = rows.filter(r => rank(r.severity) === top);
      }
    }

    drivers = _dedupe(_sortDrivers(drivers));
    return {
      tier,
      rendererTier,
      drivers: drivers.slice(0, MAX_DRIVERS),
      driverCount: drivers.length,
      explained,
      rendererExplained,
      incomplete,
    };
  }
  return compute;
})(ctx.IOC, ctx.BinaryClass);

// A small deterministic generator, so a failure names its seed.
function rng(seed) {
  let s = seed >>> 0 || 1;
  return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
}
const SEV = ['info', 'low', 'medium', 'high', 'critical', undefined, 'bogus'];
const TIERS = ['low', 'medium', 'high', 'critical'];

function randomFindings(r) {
  const pick = (a) => a[Math.floor(r() * a.length)];
  const n = (k) => Math.floor(r() * k);
  // Labels that come back, at several severities, and more of them than a
  // verdict names.
  const label = () => 'label ' + n(14);
  const f = { risk: pick(TIERS.concat(['', undefined])), externalRefs: [], interestingStrings: [] };
  // Now and then many rows, most at one severity: more drivers than a
  // verdict names.
  const many = r() < 0.25 ? 40 + n(60) : n(12);
  const hot = pick(TIERS);
  const sev = () => (many >= 40 && r() < 0.7 ? hot : pick(SEV));
  for (let i = 0; i < many; i++) {
    const k = n(6);
    if (k === 0) f.externalRefs.push({ type: IOC.YARA, url: 'x', severity: sev(), _yaraRuleName: r() < 0.8 ? 'Rule_' + n(5) : undefined, description: 'd' + n(3) });
    else if (k === 1) f.externalRefs.push({ type: IOC.PATTERN, url: r() < 0.9 ? label() : '', severity: sev(), note: r() < 0.5 ? 'note ' + n(3) : undefined });
    else if (k === 2) f.externalRefs.push({ type: IOC.URL, url: 'http://h' + n(4) + '.example/', severity: sev(), _inner: r() < 0.2 || undefined, _incomplete: r() < 0.1 || undefined });
    else if (k === 3) f.interestingStrings.push({ type: IOC.URL, url: 'http://s' + n(8) + '.example/', severity: sev(), note: r() < 0.5 ? 'n' : undefined });
    else if (k === 4) (f.riskReasons || (f.riskReasons = [])).push({ label: label(), severity: sev(), category: pick(['', 'network', 'signing', 'capability:injection', 'mitigations', 'packer']) });
    else (f.encodedContent || (f.encodedContent = [])).push({ severity: sev(), chain: r() < 0.5 ? ['Base64', 'gzip'] : [], encoding: r() < 0.5 ? 'Hex' : undefined, hint: 'h' + n(3) });
  }
  if (r() < 0.2) f.autoExec = [{ module: 'M' + n(3), patterns: ['AutoOpen'] }, 'a binary string', { module: 'N', patterns: ['Document_Open', 'AutoExec'] }].slice(0, 1 + n(3));
  if (r() < 0.2) f.hasMacros = true;
  if (r() < 0.4) {
    f.incomplete = [];
    for (let i = 0; i < 1 + n(4); i++) f.incomplete.push({ what: r() < 0.2 ? 'a file inside could not be read: a' + n(2) : 'part ' + n(5), why: r() < 0.5 ? '' : 'why ' + n(2), severity: pick(['medium', 'info']) });
  }
  return f;
}

function randomItems(r) {
  const n = (k) => Math.floor(r() * k);
  const out = [];
  for (let i = 0; i < n(9); i++) {
    const done = r() < 0.7;
    out.push(done
      ? { path: 'a' + n(3), status: 'done', tier: TIERS[n(4)], reason: r() < 0.7 ? 'why ' + n(3) : '', reasonIsInner: r() < 0.3, format: 'f' }
      : { path: 'a' + n(3), status: r() < 0.1 ? 'pending' : 'skipped', why: ['unreadable', 'error', 'size', 'limit', 'depth', 'time', 'encrypted'][n(7)] });
  }
  return out;
}

const same = (a, b, msg) => assert.equal(JSON.stringify(a), JSON.stringify(b), msg);

test('compute is the one-step verdict, on random findings with files inside', () => {
  for (let seed = 1; seed <= 4000; seed++) {
    const r = rng(seed);
    const f = randomFindings(r);
    f.inner = { items: randomItems(r) };
    same(Verdict.compute(f), oneStep(f), 'seed ' + seed);
  }
});

test('a part kept apart, finished with the files inside and later entries, is the one-step verdict', () => {
  for (let seed = 1; seed <= 4000; seed++) {
    const r = rng(seed);
    const own = randomFindings(r);
    const items = randomItems(r);
    const extra = r() < 0.5 ? [{ what: (1 + Math.floor(r() * 5)) + ' files inside were not analysed', why: 'the contents scan stops after 300 files', severity: 'info' }] : [];
    // The part, copied as the scan keeps it, then the files inside.
    const p = JSON.parse(JSON.stringify(Verdict.part(own)));
    const whole = Object.assign({}, own, { incomplete: (own.incomplete || []).concat(extra), inner: { items } });
    same(Verdict.finish(p, items, extra), oneStep(whole), 'seed ' + seed);
  }
});

test('many rows at the file\'s tier: the part keeps a few and the exact count', () => {
  // An e-mail with 1,200 links rated medium, and a file inside it raised
  // nothing: the verdict names 8 and counts 1,200, from a part of a few rows.
  const links = Array.from({ length: 1200 }, (_, i) => ({ type: IOC.URL, url: 'http://l' + i + '.example/', severity: 'medium', note: 'Link' }));
  const f = { risk: 'medium', externalRefs: [{ type: IOC.PATTERN, url: 'many links', severity: 'medium' }], interestingStrings: links };
  const items = [{ path: 'n.txt', status: 'done', tier: 'low', reason: '' }];
  const p = Verdict.part(f);
  assert.ok(JSON.stringify(p).length < 4096, 'part ' + JSON.stringify(p).length + ' bytes');
  const v = Verdict.finish(p, items, null);
  same(v, oneStep(Object.assign({}, f, { inner: { items } })));
  assert.equal(v.driverCount, 1201);
  // A file inside at high: the own rows are no longer drivers.
  const up = [{ path: 'x.vbs', status: 'done', tier: 'high', reason: 'runs', reasonIsInner: false, format: 'vbs' }];
  same(Verdict.finish(p, up, null), oneStep(Object.assign({}, f, { inner: { items: up } })));
  assert.equal(Verdict.finish(p, up, null).driverCount, 1);
});

test('the renderer\'s tier without a row at it: the most severe rows it left, counted', () => {
  const rows = Array.from({ length: 30 }, (_, i) => ({ type: IOC.PATTERN, url: 'row ' + (i % 20), severity: 'medium' }));
  const f = { risk: 'high', externalRefs: rows };
  for (const items of [[], [{ path: 'a', status: 'done', tier: 'medium', reason: 'm' }], [{ path: 'b', status: 'done', tier: 'high', reason: 'h' }]]) {
    same(Verdict.finish(Verdict.part(f), items, null), oneStep(Object.assign({}, f, { inner: { items } })));
  }
});

test('an incomplete entry of the file\'s own with the words of a file inside: told apart once, as in one step', () => {
  const f = { risk: 'low', incomplete: [{ what: 'a file inside could not be read: a.bin', why: '', severity: 'medium' }] };
  const items = [{ path: 'a.bin', status: 'skipped', why: 'unreadable' }];
  same(Verdict.finish(Verdict.part(f), items, null), oneStep(Object.assign({}, f, { inner: { items } })));
});
