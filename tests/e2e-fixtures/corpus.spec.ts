// ════════════════════════════════════════════════════════════════════════════
// corpus.spec.ts — every file under `examples/`, checked once.
//
// One walk over the corpus. For each fixture it:
//
//   1. opens it under its own name and compares the result with its
//      record in `expected.jsonl`: route (Timeline or analyser), format,
//      the exact verdict tier, the YARA rules that fire, the indicator
//      types and a lower bound on their number. A log or table opens as
//      a Timeline, whose verdict is the one the contents scan gives the
//      file it shows (src/app/app-timeline-verdict.js), with a report of
//      its own;
//   2. opens it again under a name with no extension, the way samples
//      usually arrive, and requires the same format, verdict, indicator
//      count and report sections (code must not decide by file name once
//      the bytes have said what the file is);
//   3. requires that nothing went wrong on the way: no uncaught page
//      error, no non-fatal report, no "parser failed" row;
//   4. checks the report (valid, stable, within its cap) and the Summary
//      written from it: within its budget, stable, the verdict on the
//      first screen, and the file's text only inside code spans and
//      fenced blocks (src/report-markdown.js).
//
// The walk is cut into SLICES tests so it spreads over the workers; each
// has a page of its own. A last test drops the whole corpus as one pile
// of files and requires the contents scan (`src/app/app-inner-scan.js`)
// to give each file the tier in its record.
//
// The tier is pinned exactly, not as a floor: a benign fixture that turns
// critical is as much a regression as a malicious one that turns low.
//
// Known gaps, each a list that may only shrink (an entry that no longer
// applies fails too):
//   verdict-unexplained.json  fixtures whose renderer raises its tier
//                             without a row that says why
//   NAME_ONLY (below)         formats with no content signature; mirrors
//                             tests/unit/format-by-content.test.js
//
// After a deliberate change to what a fixture shows, or a new fixture:
//
//     LOUPE_UPDATE=1 python scripts/run_tests_e2e.py tests/e2e-fixtures/corpus.spec.ts
//     python scripts/gen_expected.py
//     git diff tests/e2e-fixtures/expected.jsonl
//
// Read the diff: every changed line should follow from the change made.
// ════════════════════════════════════════════════════════════════════════════

import * as fs from 'fs';
import * as path from 'path';
import { test, expect, Page } from '@playwright/test';
import { REPO_ROOT, gotoBundle, dumpFindings, FindingsSnapshot, ResultSnapshot } from '../helpers/playwright-helpers';

const UPDATE = process.env.LOUPE_UPDATE === '1';
const SLICES = 6;
const HASH_NAME = '5f3c9a1e7b2d4c6f8a0b1c2d3e4f5a6b';
const FIXTURES_DIR = path.join(REPO_ROOT, 'tests', 'e2e-fixtures');
const UPDATE_DIR = path.join(REPO_ROOT, 'dist', 'corpus');

interface ExpectedRecord {
  path: string;
  timeline: boolean;
  /** The renderer that took it; null for a Timeline. */
  dispatchId: string | null;
  formatTag: string | null;
  /** Exact verdict tier shown; for a Timeline, its file's. */
  risk: string | null;
  /** Rows parsed, for a Timeline. */
  timelineRows?: number;
  iocTypeMustInclude: string[];
  iocCountAtLeast: number;
  /** Every YARA rule that fires on the fixture. */
  yaraRulesMustInclude: string[];
}

const NAME_ONLY = new Set([
  'examples/browser-extensions/benign-firefox.xpi',
  'examples/browser-extensions/ublock-example.xpi',
  'examples/json/array-of-objects-example.json',
  'examples/macos-system/example.webloc',
]);

// Fixtures whose report still differs, past the root's name, between the
// named and the hashed load (a renderer reads the extension). May only
// shrink.
const REPORT_NAME_DEPENDENT = new Set([
  'examples/office/xlm-macro.xlsm',       // `hasMacros` is set by extension
  'examples/windows-scripts/example.wsh', // the row names the extension
]);

// Too open-ended to pin: the YARA rows are pinned by rule name, and
// renderers add `Info` rows freely.
const UNPINNED_IOC_TYPES = new Set(['YARA Match', 'Info']);

function readJson<T>(name: string): T {
  return JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, name), 'utf-8')) as T;
}

function corpusOnDisk(): string[] {
  const out: string[] = [];
  const root = path.join(REPO_ROOT, 'examples');
  for (const cat of fs.readdirSync(root).sort()) {
    const dir = path.join(root, cat);
    if (!fs.statSync(dir).isDirectory()) continue;
    for (const f of fs.readdirSync(dir).sort()) {
      if (fs.statSync(path.join(dir, f)).isFile()) out.push(`examples/${cat}/${f}`);
    }
  }
  return out;
}

const RECORDS: ExpectedRecord[] = fs.readFileSync(path.join(FIXTURES_DIR, 'expected.jsonl'), 'utf-8')
  .split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
const BY_PATH = new Map(RECORDS.map(r => [r.path, r]));
// In update mode the corpus is whatever is on disk, so a new fixture
// gets a record.
const PATHS = UPDATE ? corpusOnDisk() : RECORDS.map(r => r.path);
const UNEXPLAINED = new Set(readJson<string[]>('verdict-unexplained.json'));

// Renderers no analyser fixture reaches, and why that is fine.
const NO_ANALYSER_FIXTURE = new Set([
  'folder',               // synthetic root for dropped files; folder-drag and inner-scan specs
  'csv', 'evtx', 'pcap',  // these open as Timelines (records with `timeline: true`); the contents scan reaches them
]);

// What the report (src/report-model.js) of one load looked like.
interface ReportCheck {
  /** Schema problems (`LoupeReportSchema.validate`). */
  problems: string[];
  /** Built twice from the same findings, byte for byte the same. */
  stable: boolean;
  /** The root node's severity (the verdict tier). */
  tier: string | null;
  size: number;
  cap: number;
  /** Members whose node disagrees with the scan's row: `path: row ≠ node`. */
  members: string[];
  /** The JSON with the root's name and name-derived labels blanked. */
  normalised: string;
}

// What the Summary (src/report-markdown.js) of one load looked like, at
// the default budget.
interface SummaryCheck {
  length: number;
  budget: number;
  /** Built twice, the same text. */
  stable: boolean;
  /** The first screen names the verdict the report has. */
  verdictFirst: boolean;
  /** Fences that do not close, headings / quotes / table rows Loupe did
   *  not write, and file text (names, indicator values) found outside a
   *  code span or fenced block. */
  fencing: string[];
}

interface View {
  findings: FindingsSnapshot;
  report: ReportCheck | null;
  summary: SummaryCheck | null;
  result: ResultSnapshot | null;
  /** Dispatch id, or 'timeline'. */
  format: string | null;
  sections: string[];
  nonFatal: string[];
  /** Text of an error box in the view, if the renderer drew one. */
  errorBox: string;
}

// Open one fixture under its own name and, when `alsoHashed`, again under
// a name with no extension. One round trip: the bytes cross once.
async function open(page: Page, rel: string, alsoHashed: boolean): Promise<{ named: View; hashed: View | null }> {
  const b64 = fs.readFileSync(path.join(REPO_ROOT, rel)).toString('base64');
  return page.evaluate(async ({ b64, name, hashName }) => {
    const bin = atob(b64);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    const api = (window as any).__loupeTest;
    const app = (window as any).app;
    // The report of what is shown: valid, stable, the verdict tier at the
    // root, within its cap, and every member's node agreeing with its row.
    const checkReport = () => {
      const r = api.dumpReport();
      if (!r) return null;
      const json = JSON.stringify(r);
      const nodes: any[] = [];
      const walk = (n: any) => { nodes.push(n); n.children.forEach(walk); };
      walk(r.root);
      const members: string[] = [];
      // A member past the report's node or row caps is cut and counted on
      // its parent (`truncated.children`), not dropped silently.
      let cut = nodes.reduce((n, x) => n + ((x.truncated && x.truncated.children) || 0), 0);
      for (const it of (app.findings.inner ? app.findings.inner.items : [])) {
        const node = nodes.find(n => n.kind === 'file' && n.path === it.path
          && (n.parent === '/' || /^\/@object:[^/]+$/.test(n.parent)));
        const row = it.status === 'done' ? it.tier : 'skipped';
        if (!node && row === 'skipped' && cut > 0) { cut--; continue; }
        const got = !node ? 'missing' : (node.analysis.status === 'analysed' || node.analysis.status === 'incomplete') ? node.severity : 'skipped';
        if (row !== got) members.push(`${it.path}: ${row} ≠ ${got}`);
      }
      const norm = JSON.parse(json);
      norm.root.name = null;
      norm.root.label = null;
      if (norm.root.format) norm.root.format.label = null;
      return {
        problems: (window as any).LoupeReportSchema.validate(r),
        stable: JSON.stringify(api.dumpReport()) === json,
        tier: r.root.severity,
        size: json.length,
        cap: r.limits.bytes,
        members,
        normalised: JSON.stringify(norm),
      };
    };
    // The Summary at the default budget: within it, stable, the verdict on
    // the first screen, and the file's text only where the convention
    // says it is.
    const checkSummary = () => {
      const MD = (window as any).LoupeReportMarkdown;
      const budget = app._getSummaryCharBudget();
      const md = String(app._buildAnalysisText(budget));
      const r = api.dumpReport();
      const tier = String(r.root.severity || 'low').toUpperCase();
      const problems: string[] = [];
      let fence: string | null = null;
      let cols = -1;
      for (const line of md.split('\n')) {
        if (fence) { if (line === fence) fence = null; continue; }
        const m = /^(`{3,})[a-z0-9]*$/.exec(line);
        if (m) { fence = m[1]; continue; }
        if (/^#/.test(line) && !/^(# Loupe report: |## (What is inside|Evidence|Left out)$|### )/.test(line)) problems.push('heading: ' + line.slice(0, 80));
        if (/^>/.test(line) && line !== MD.CONVENTION) problems.push('quote: ' + line.slice(0, 80));
        if (/^\s{0,3}(~{3,}|`{3,})/.test(line)) problems.push('fence-like line: ' + line.slice(0, 80));
        if (/^\|/.test(line)) {
          const n = line.replace(/\\\\/g, '').replace(/\\\|/g, '').split('|').length;
          if (cols < 0) cols = n; else if (n !== cols) problems.push('table row: ' + line.slice(0, 80));
        } else cols = -1;
      }
      if (fence) problems.push('a fence that does not close');
      // Names and indicator values of every node: never in Loupe's text.
      const needles = new Set<string>();
      const walk = (n: any) => {
        if (n.name && n.name.length >= 12) needles.add(n.name);
        for (const i of n.indicators) if (i.value && i.value.length >= 12 && i.value.length <= 300) needles.add(i.value);
        n.children.forEach(walk);
      };
      walk(r.root);
      const loupe = MD.segments(md).filter((x: any) => x.who === 'loupe').map((x: any) => x.text).join('');
      for (const v of needles) if (loupe.includes(v)) problems.push('outside a fence: ' + v.slice(0, 80));
      return {
        length: md.length,
        budget,
        stable: String(app._buildAnalysisText(budget)) === md,
        verdictFirst: md.slice(0, 4000).includes('**Verdict: ' + tier + '.**'),
        fencing: problems.slice(0, 5),
      };
    };
    const view = async (n: string) => {
      api.takeNonFatal();
      const findings = await api.loadBytes(n, u8);
      const result = api.dumpResult();
      const timeline = !!app._timelineCurrent;
      const report = app.findings && !timeline ? String(app._buildAnalysisText(Infinity)) : '';
      // A heading that names the shown file (its own section) differs
      // with the name by design; the others must not.
      const rootName = /^### .* · `\/`$|^# Loupe report: /;
      return {
        findings,
        report: checkReport(),
        summary: timeline ? null : checkSummary(),
        result,
        format: timeline ? 'timeline' : (app.currentResult ? app.currentResult.dispatchId : null),
        sections: (report.match(/^##+ .*$/gm) || []).filter(h => !rootName.test(h)).sort(),
        nonFatal: api.takeNonFatal(),
        errorBox: ((document.querySelector('#page-container .error-box') || {}).textContent || '').trim(),
      };
    };
    const named = await view(name);
    const hashed = hashName ? await view(hashName) : null;
    return { named, hashed };
  }, { b64, name: path.basename(rel), hashName: alsoHashed ? HASH_NAME : null }) as Promise<{ named: View; hashed: View | null }>;
}

// What went wrong while a fixture loaded, as short stable keys.
function errorKeys(view: View, pageErrors: string[]): string[] {
  const keys = new Set<string>();
  for (const m of pageErrors) keys.add('page: ' + m.split('\n')[0].slice(0, 120));
  for (const w of view.nonFatal) keys.add('non-fatal: ' + w);
  if (view.errorBox) keys.add('view: ' + view.errorBox.replace(/\s+/g, ' ').slice(0, 60));
  // Rows a renderer leaves when it gives up part-way: "PE parsing
  // partially failed: …", "CAB parse failed: …", and the "Analysis
  // incomplete" rows of a parser that threw or timed out (the file shown
  // as text) or stopped part-way through a binary.
  const failed = /pars(e|ing)\b.{0,24}\b(failed|error)|failed to parse|could not be parsed|^Parser "[^"]+" (failed|timed out)|^Analysis incomplete: .*(Loupe shows the file as text|could not be read in full)/i;
  for (const i of view.findings.iocs || []) {
    const v = String(i.value || '');
    if (/^Parser warning at /.test(v)) continue; // the non-fatal report above, as a row
    if (failed.test(v)) keys.add('row: ' + v.replace(/\s+/g, ' ').slice(0, 60));
  }
  return [...keys].sort();
}

function observed(rel: string, v: View): ExpectedRecord {
  const timeline = v.format === 'timeline';
  const rec: ExpectedRecord = {
    path: rel,
    timeline,
    dispatchId: timeline ? null : (v.result ? v.result.dispatchId : null),
    formatTag: v.result ? v.result.formatTag : null,
    risk: v.findings.risk,
    iocTypeMustInclude: timeline ? [] : v.findings.iocTypes.filter(t => !UNPINNED_IOC_TYPES.has(t)).sort(),
    iocCountAtLeast: timeline ? 0 : Math.floor(v.findings.iocCount / 2),
    yaraRulesMustInclude: timeline ? [] : [...new Set(v.findings.yaraHits.map(h => h.rule || '').filter(Boolean))].sort(),
  };
  if (timeline) rec.timelineRows = v.result ? (v.result.timelineRowCount || 0) : 0;
  return rec;
}

function check(rec: ExpectedRecord, named: View, hashed: View | null, errors: string[]): void {
  const p = rec.path;
  const got = observed(p, named);

  expect.soft(named.result, `${p}: nothing was shown`).not.toBeNull();
  expect.soft(got.timeline, `${p}: route (Timeline or analyser)`).toBe(rec.timeline);
  expect.soft(got.dispatchId, `${p}: renderer`).toBe(rec.dispatchId);
  expect.soft(got.formatTag, `${p}: format`).toBe(rec.formatTag);

  expect.soft(got.risk, `${p}: verdict tier`).toBe(rec.risk);
  if (rec.timeline) {
    expect.soft(got.timelineRows, `${p}: Timeline rows`).toBe(rec.timelineRows);
    // The file it shows was analysed, and is the one member.
    const inner = named.findings.inner;
    expect.soft(inner && inner.state, `${p}: the Timeline's file was not analysed`).toBe('done');
    expect.soft(inner ? inner.items.map(i => i.status) : [], `${p}: the Timeline's file`).toEqual(['done']);
  } else {
    const v = named.findings.verdict;
    if (v) {
      expect.soft(
        v.rendererExplained ? 'explained' : 'unexplained',
        `${p}: renderer tier '${v.rendererTier}' — every tier above low needs a detection row or an `
        + 'escalateRisk reason at that severity (verdict-unexplained.json lists the known gaps)',
      ).toBe(UNEXPLAINED.has(p) ? 'unexplained' : 'explained');
      expect.soft(named.findings.risk, `${p}: risk and verdict tier differ`).toBe(v.tier);
    }
    expect.soft(named.findings.iocCount, `${p}: indicator count`).toBeGreaterThanOrEqual(rec.iocCountAtLeast);
    expect.soft(
      rec.iocTypeMustInclude.filter(t => !named.findings.iocTypes.includes(t)),
      `${p}: indicator types that no longer appear`,
    ).toEqual([]);
    expect.soft(
      rec.yaraRulesMustInclude.filter(r => !got.yaraRulesMustInclude.includes(r)),
      `${p}: YARA rules that no longer fire`,
    ).toEqual([]);
    expect.soft(named.findings.yaraInProgress, `${p}: YARA still running at idle`).toBe(false);

    const sum = named.summary;
    expect.soft(sum, `${p}: no Summary`).not.toBeNull();
    if (sum) {
      expect.soft(sum.length, `${p}: Summary over its budget`).toBeLessThanOrEqual(sum.budget);
      expect.soft(sum.stable, `${p}: Summary differs between two builds`).toBe(true);
      expect.soft(sum.verdictFirst, `${p}: the Summary's first screen does not name the verdict`).toBe(true);
      expect.soft(sum.fencing, `${p}: the Summary's fencing`).toEqual([]);
    }
  }

  // The report of what is shown; a Timeline's has its file as a member.
  const rep = named.report;
  expect.soft(rep, `${p}: no report`).not.toBeNull();
  if (rep) {
    expect.soft(rep.problems, `${p}: report does not match the schema`).toEqual([]);
    expect.soft(rep.stable, `${p}: report differs between two builds`).toBe(true);
    expect.soft(rep.tier, `${p}: report root and verdict differ`).toBe(named.findings.risk);
    expect.soft(rep.size, `${p}: report over its cap`).toBeLessThanOrEqual(rep.cap);
    expect.soft(rep.members, `${p}: member nodes that disagree with the contents scan`).toEqual([]);
  }

  if (hashed) {
    const pick = (v: View) => ({ format: v.format, risk: v.findings.risk, iocCount: v.findings.iocCount, sections: v.sections });
    expect.soft(pick(hashed), `${p}: analysis depends on the file name`).toEqual(pick(named));
    if (named.report && hashed.report) {
      const same = hashed.report.normalised === named.report.normalised;
      if (REPORT_NAME_DEPENDENT.has(p)) {
        expect.soft(same, `${p}: no longer depends on the name: remove it from REPORT_NAME_DEPENDENT`).toBe(false);
      } else {
        expect.soft(same, `${p}: report depends on the file name`).toBe(true);
      }
    }
  }

  // A parser that throws half-way still shows something; this is what
  // notices.
  expect.soft(errors, `${p}: errors while loading`).toEqual([]);
}

test.describe('corpus', () => {
  for (let slice = 0; slice < SLICES; slice++) {
    const mine = PATHS.filter((_, i) => i % SLICES === slice);

    test(`slice ${slice + 1}/${SLICES}: ${mine.length} fixtures`, async ({ page }) => {
      test.setTimeout(5 * 60 * 1000);
      const pageErrors: string[] = [];
      page.on('pageerror', e => pageErrors.push(e.message));
      await gotoBundle(page);
      const written: ExpectedRecord[] = [];

      for (const rel of mine) {
        await test.step(rel, async () => {
          const rec = BY_PATH.get(rel);
          // A log or table is routed to the Timeline by its name, and a
          // NAME_ONLY format is known to need its extension.
          const alsoHashed = !UPDATE && !!rec && !rec.timeline && !NAME_ONLY.has(rel);
          pageErrors.length = 0;
          const { named, hashed } = await open(page, rel, alsoHashed);
          if (UPDATE) { written.push(observed(rel, named)); return; }
          check(rec!, named, hashed, errorKeys(named, pageErrors));
        });
      }

      if (UPDATE) {
        fs.mkdirSync(UPDATE_DIR, { recursive: true });
        fs.writeFileSync(path.join(UPDATE_DIR, `slice-${slice}.jsonl`),
          written.map(r => JSON.stringify(r)).join('\n') + '\n');
      }
    });
  }

  test('expected.jsonl has one record for each file under examples/', () => {
    test.skip(UPDATE, 'being regenerated');
    expect(RECORDS.map(r => r.path).sort()).toEqual(corpusOnDisk().sort());
    // The gap lists only name fixtures that exist.
    const known = new Set(RECORDS.map(r => r.path));
    for (const p of [...UNEXPLAINED, ...NAME_ONLY, ...REPORT_NAME_DEPENDENT]) {
      expect.soft(known.has(p), `${p}: listed as a known gap but not in the corpus`).toBe(true);
    }
  });

  // A format with a renderer and no example is a format nothing here
  // checks end to end (and `examples/` promises a sample of each).
  test('every renderer has a fixture that reaches it', () => {
    test.skip(UPDATE, 'being regenerated');
    const ids = [...fs.readFileSync(path.join(REPO_ROOT, 'scripts', 'dispatch-manifest.toml'), 'utf-8')
      .matchAll(/^id = "([^"]+)"/gm)].map(m => m[1]);
    expect(ids.length).toBeGreaterThan(50);
    const reached = new Set(RECORDS.map(r => r.dispatchId));
    expect(ids.filter(id => !reached.has(id) && !NO_ANALYSER_FIXTURE.has(id)),
      'renderers without a fixture: add one under examples/').toEqual([]);
    // And the excuses still hold.
    expect([...NO_ANALYSER_FIXTURE].filter(id => reached.has(id)),
      'now reached by a fixture: remove from NO_ANALYSER_FIXTURE').toEqual([]);
  });

  // The whole corpus dropped as one pile of files: the contents scan
  // analyses each without a view, logs and tables included, and must reach
  // the tier in its record (the one it shows when opened; a Timeline shows
  // the contents scan's own). A difference means the two paths have
  // drifted: fix the scan, or have the renderer expose what its view
  // scans as `findings._viewText`; do not list an exception.
  test('contents scan gives each fixture the tier it shows when opened', async ({ page }) => {
    test.skip(UPDATE, 'being regenerated');
    test.setTimeout(10 * 60 * 1000);
    await gotoBundle(page);
    // The pile and everything nested in it is one scan, well past the
    // file and time caps a single container gets (the two real browser
    // extensions hold 1,650 files); the other caps stay as shipped.
    await page.evaluate(() => {
      const S = (window as any).InnerScan;
      const real = S.limits;
      S.limits = () => Object.assign(real(), { files: 4000, ms: 600000 });
    });
    const files = RECORDS.map(rec => ({
      // Flattened to one level; the extension stays at the end.
      name: rec.path.replace(/\//g, '__'),
      b64: fs.readFileSync(path.join(REPO_ROOT, rec.path)).toString('base64'),
    }));
    await page.evaluate((files) => {
      const dt = new DataTransfer();
      for (const f of files) {
        const bin = atob(f.b64);
        const u8 = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
        dt.items.add(new File([u8], f.name, { lastModified: 1 }));
      }
      for (const t of ['dragenter', 'dragover', 'drop']) {
        window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
      }
    }, files);
    await page.waitForFunction(() => {
      const a = (window as any).app;
      return !!(a.findings && a.findings.inner && a.findings.inner.state === 'done');
    }, null, { timeout: 600000 });
    const inner = (await dumpFindings(page)).inner!;
    // The pile's report: within its cap, valid, and each fixture's node
    // with the tier on its row.
    const rep = await page.evaluate(() => {
      const r = (window as any).__loupeTest.dumpReport();
      const tiers: Record<string, string | null> = {};
      for (const c of r.root.children) tiers[c.path] = (c.analysis.status === 'analysed' || c.analysis.status === 'incomplete') ? c.severity : null;
      const app = (window as any).app;
      const budget = app._getSummaryCharBudget();
      const md = String(app._buildAnalysisText(budget));
      return {
        problems: (window as any).LoupeReportSchema.validate(r), size: JSON.stringify(r).length, cap: r.limits.bytes, tiers,
        summary: { length: md.length, budget, verdict: md.includes('**Verdict: ' + String(r.root.severity).toUpperCase() + '.**') },
      };
    });
    expect.soft(rep.problems, 'the pile\'s report matches the schema').toEqual([]);
    expect.soft(rep.size, 'the pile\'s report is within its cap').toBeLessThanOrEqual(rep.cap);
    expect.soft(rep.summary.length, 'the pile\'s Summary is within its budget').toBeLessThanOrEqual(rep.summary.budget);
    expect.soft(rep.summary.verdict, 'the pile\'s Summary names its verdict').toBe(true);

    expect(inner.limit, 'the corpus fits within the scan limits').toBe('');
    const scanned = new Map(inner.items.map(it => [it.path.replace(/__/g, '/'), it]));
    for (const rec of RECORDS) {
      const it = scanned.get(rec.path);
      expect.soft(it, `${rec.path}: missing from the contents scan`).toBeTruthy();
      if (!it) continue;
      expect.soft(it.status, `${rec.path}: not analysed (${it.why})`).toBe('done');
      expect.soft(it.tier, `${rec.path}: contents scan and opened view disagree`).toBe(rec.risk);
      expect.soft(rep.tiers[it.path], `${rec.path}: report node and contents scan disagree`).toBe(it.tier);
    }
  });

  // How much of the rule pack the corpus exercises. A rule with no
  // fixture is still parsed and reachable (tests/unit), but nothing here
  // would notice if it stopped matching.
  test('the corpus fires a reasonable share of the YARA rules', async ({ page }) => {
    test.skip(UPDATE, 'being regenerated');
    await gotoBundle(page);
    const defined = await page.evaluate(() => {
      const src = String((window as any).app._getAllYaraSource());
      return (src.match(/^\s*rule\s+\w+/gm) || []).length;
    });
    const fired = new Set(RECORDS.flatMap(r => r.yaraRulesMustInclude)).size;
    console.log(`[yara-coverage] defined=${defined} fired=${fired} unfired=${defined - fired}`);
    expect(fired / Math.max(1, defined)).toBeGreaterThan(0.30);
  });
});
