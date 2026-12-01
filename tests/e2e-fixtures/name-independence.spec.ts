// ════════════════════════════════════════════════════════════════════════════
// name-independence.spec.ts — a sample named by hash gets the same analysis.
//
// Every fixture is loaded twice: under its own name and under a name with
// no extension, the way samples usually arrive. The two loads must agree
// on the detected format, the verdict, the number of indicators and the
// sections of the Summary report. Anything that differs is code deciding
// by file name after the bytes have already said what the file is.
//
// NAME_ONLY: formats with no content signature (the format itself may
// differ; nothing else is compared). Mirrors
// tests/unit/format-by-content.test.js and may only shrink.
// ════════════════════════════════════════════════════════════════════════════

import * as fs from 'fs';
import * as path from 'path';
import { test, expect } from '@playwright/test';
import { REPO_ROOT, loadFixture, gotoBundle, useSharedBundlePage } from '../helpers/playwright-helpers';

const HASH_NAME = '5f3c9a1e7b2d4c6f8a0b1c2d3e4f5a6b';

const NAME_ONLY = new Set([
  'examples/browser-extensions/benign-firefox.xpi',
  'examples/browser-extensions/ublock-example.xpi',
  'examples/json/array-of-objects-example.json',
  'examples/macos-system/example.webloc',
]);

const RECORDS: Array<{ path: string; timeline: boolean }> = fs.readFileSync(
  path.join(REPO_ROOT, 'tests', 'e2e-fixtures', 'expected.jsonl'), 'utf-8')
  .split('\n').filter(l => l.trim()).map(l => JSON.parse(l))
  .filter(r => !r.timeline && !NAME_ONLY.has(r.path));

async function view(page: import('@playwright/test').Page, rel: string, name?: string) {
  const f = await loadFixture(page, rel, name);
  const extra = await page.evaluate(() => {
    const app = (window as any).app;
    const report = String(app._buildAnalysisText(Infinity));
    return {
      format: app.currentResult ? app.currentResult.dispatchId : null,
      timeline: !!app._timelineCurrent,
      sections: (report.match(/^##+ .*$/gm) || []).sort(),
    };
  });
  return { format: extra.timeline ? 'timeline' : extra.format, risk: f.risk, iocCount: f.iocCount, sections: extra.sections };
}

test.describe('name independence', () => {
  const ctx = useSharedBundlePage();

  test(`${RECORDS.length} fixtures analyse the same when named by hash`, async () => {
    test.setTimeout(10 * 60 * 1000);
    let n = 0;
    for (const rec of RECORDS) {
      // A fresh page now and then keeps a long shared session small.
      if (++n % 40 === 0) await gotoBundle(ctx.page);
      await test.step(rec.path, async () => {
        const named = await view(ctx.page, rec.path);
        const hashed = await view(ctx.page, rec.path, HASH_NAME);
        expect.soft(hashed, `${rec.path}: analysis depends on the file name`).toEqual(named);
      });
    }
  });
});
