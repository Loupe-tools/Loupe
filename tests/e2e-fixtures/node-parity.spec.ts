// ════════════════════════════════════════════════════════════════════════════
// node-parity.spec.ts — the page's side of the Node build's parity test.
//
// For every fixture in expected.jsonl the page gives two reports: the one of
// the file opened in its view (`dumpReport`) and the one of the same bytes
// analysed without a view (`analyseHeadless`, App._analyseFile), which is
// what dist/loupe-mcp.js runs. A log or table opens as a Timeline, which
// has no report: its only one is the report without a view (the one the
// contents scan gives the same bytes). tests/fixtures/node-parity.jsonl records a
// digest of each (tests/helpers/node-parity.js); this spec fails when the
// page no longer gives what is recorded, and tests/unit/node-parity.test.js
// holds the Node build to the same records.
//
// After a change that changes reports (both sides change together):
//
//     LOUPE_UPDATE=1 python scripts/run_tests_e2e.py tests/e2e-fixtures/node-parity.spec.ts
//     git diff tests/fixtures/node-parity.jsonl
//
// LOUPE_DUMP=1 also writes the page's reports to dist/node-parity/page/ to
// diff against the ones the unit test writes to dist/node-parity/node/.
// ════════════════════════════════════════════════════════════════════════════

import * as fs from 'fs';
import * as path from 'path';
import { test, expect } from '@playwright/test';
import { REPO_ROOT, gotoBundle } from '../helpers/playwright-helpers';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const parity = require('../helpers/node-parity.js');
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { FIXED_NOW } = require('../helpers/fixed-clock.js');

const UPDATE = process.env.LOUPE_UPDATE === '1';
const DUMP = process.env.LOUPE_DUMP === '1';

interface Expected { path: string; timeline: boolean }
interface Record { path: string; timeline: boolean; tier: string; opened: string | null; headless: string }

const EXPECTED: Expected[] = fs.readFileSync(path.join(REPO_ROOT, 'tests', 'e2e-fixtures', 'expected.jsonl'), 'utf-8')
  .split('\n').filter(l => l.trim()).map(l => JSON.parse(l));

test('the page gives the reports node-parity.jsonl records', async ({ page }) => {
  test.setTimeout(10 * 60 * 1000);
  // Findings that depend on today's date (an expired certificate) are
  // recorded as of a fixed day; the Node test analyses at the same one.
  await page.clock.setFixedTime(new Date(FIXED_NOW));
  await gotoBundle(page);
  const got: Record[] = [];
  for (const rec of EXPECTED) {
    const b64 = fs.readFileSync(path.join(REPO_ROOT, rec.path)).toString('base64');
    const r = await page.evaluate(async ({ b64, name }) => {
      const bin = atob(b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      const api = (window as any).__loupeTest;
      const h = await api.analyseHeadless(name, u8);
      await api.loadBytes(name, u8);
      const timeline = !!(window as any).app._timelineCurrent;
      const opened = timeline ? null : api.dumpReport();
      return { timeline, opened: opened ? JSON.stringify(opened) : null, headless: JSON.stringify(h.report) };
    }, { b64, name: path.basename(rec.path) });
    const headless = JSON.parse(r.headless);
    got.push({
      path: rec.path, timeline: r.timeline, tier: headless.root.severity,
      opened: r.opened ? parity.digest(r.opened) : null, headless: parity.digest(headless),
    });
    if (DUMP) {
      const dir = path.join(REPO_ROOT, 'dist', 'node-parity', 'page');
      fs.mkdirSync(dir, { recursive: true });
      const flat = rec.path.replace(/\//g, '__');
      fs.writeFileSync(path.join(dir, flat + '.headless.json'), JSON.stringify(JSON.parse(parity.normalise(headless)), null, 1));
      if (r.opened) fs.writeFileSync(path.join(dir, flat + '.opened.json'), JSON.stringify(JSON.parse(parity.normalise(r.opened)), null, 1));
    }
  }
  if (UPDATE) {
    fs.writeFileSync(parity.BASELINE, got.map(x => JSON.stringify(x)).join('\n') + '\n');
    return;
  }
  const want: Record[] = parity.readBaseline();
  const byPath = new Map(want.map(w => [w.path, w]));
  const stale: string[] = [];
  for (const g of got) {
    const w = byPath.get(g.path);
    if (!w) { stale.push(g.path + ': not recorded'); continue; }
    for (const k of ['timeline', 'tier', 'opened', 'headless'] as const) {
      if ((w as any)[k] !== (g as any)[k]) stale.push(g.path + ': ' + k + ' ' + JSON.stringify((w as any)[k]) + ' → ' + JSON.stringify((g as any)[k]));
    }
  }
  for (const w of want) if (!got.some(g => g.path === w.path)) stale.push(w.path + ': recorded but not in expected.jsonl');
  expect(stale, 'node-parity.jsonl is out of date: re-run with LOUPE_UPDATE=1 (see the header)').toEqual([]);
});
