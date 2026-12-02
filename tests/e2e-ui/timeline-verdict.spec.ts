// ════════════════════════════════════════════════════════════════════════════
// timeline-verdict.spec.ts — the files a Timeline shows are analysed.
//
// A Timeline is a view of rows with no findings of its own. The files it
// shows are analysed in the background by the contents scan, as a
// container's members are (src/app/app-timeline-verdict.js), and one rated
// medium or above puts a strip above the Timeline that names it, says
// why, and opens it in the analyser.
//
// Files are dropped with a synthesised DragEvent so the ingress is the
// real one (`_handleFiles`). That a Timeline fixture's shown verdict is
// the one its bytes get as a container's member is checked over all of
// `examples/` in tests/e2e-fixtures/corpus.spec.ts.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, dumpFindings, dumpReport, REPO_ROOT } from '../helpers/playwright-helpers';

// A weaponised CSV: a DDE formula that runs PowerShell when the sheet is
// opened in Excel (CWE-1236).
const DDE = { name: 'dde.csv', text: "name,amount\nalice,10\n=cmd|'/c powershell -enc aQBlAHgA'!A1,20\n" };
const LOG = 'examples/forensics/apache-access-example.log';
const BENIGN_CSV = 'examples/forensics/json-example.csv';

type Src = { name: string; text?: string; rel?: string };

const fileOf = (rel: string): Src => ({ name: path.basename(rel), rel });

function payload(files: Src[]) {
  return files.map(f => ({
    name: f.name,
    b64: f.rel ? fs.readFileSync(path.join(REPO_ROOT, f.rel)).toString('base64') : Buffer.from(f.text!).toString('base64'),
  }));
}

// Drop `files` on the page (or on the "Add to this Timeline" half with
// `merge`), then, unless `wait` is false, wait until everything settled.
async function drop(page: Page, files: Src[], opts: { merge?: boolean; wait?: boolean } = {}): Promise<void> {
  const wait = opts.wait !== false;
  await page.evaluate(async ({ files, merge, wait }) => {
    const list: File[] = files.map((f) => {
      const bin = atob(f.b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return new File([u8], f.name, { lastModified: 1 });
    });
    const app = (window as any).app;
    if (merge) {
      app._handleFiles(list, { merge: true });
    } else {
      const dt = new DataTransfer();
      for (const f of list) dt.items.add(f);
      for (const t of ['dragenter', 'dragover', 'drop']) {
        window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
      }
    }
    await new Promise(r => setTimeout(r, 0));
    if (wait) await (window as any).__loupeTest.waitForIdle();
  }, { files: payload(files), merge: !!opts.merge, wait });
  if (wait) await settle(page);
}

async function settle(page: Page): Promise<void> {
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._timelineLoadInFlight && !a._openInnerFileInFlight
      && document.getElementById('loading')!.classList.contains('hidden');
  });
  await page.evaluate(() => (window as any).__loupeTest.waitForIdle());
}

// Hold every analysis of the contents scan until `release()` runs in the
// page: the Timeline is then "mid-analysis" for as long as the test likes.
async function holdAnalysis(page: Page): Promise<void> {
  await page.evaluate(() => {
    const app = (window as any).app;
    const real = app._innerAnalyze;
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    (window as any).__release = release;
    app._innerAnalyze = async function (...args: unknown[]) {
      await gate;
      return real.apply(this, args);
    };
  });
}

const strip = (page: Page) => page.locator('#timeline-root .timeline-view > .tl-verdict');

test.describe('Timeline verdict', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('a weaponised CSV opens as a Timeline that says it is critical, and opens in the analyser', async ({ page }) => {
    await drop(page, [DDE]);
    expect(await page.evaluate(() => !!(window as any).app._timelineCurrent)).toBe(true);

    const f = await dumpFindings(page);
    expect(f.risk).toBe('critical');
    expect(f.inner!.state).toBe('done');
    expect(f.inner!.items).toEqual([expect.objectContaining({ path: 'dde.csv', status: 'done', tier: 'critical' })]);
    expect(f.verdict!.drivers[0].label).toMatch(/^dde\.csv: Weaponised formula-injection payload/);

    // One line, in the critical colours, above the Timeline.
    await expect(strip(page)).toHaveCount(1);
    await expect(strip(page)).toHaveClass(/risk-critical/);
    await expect(strip(page).locator('.tl-verdict-row')).toHaveCount(1);
    await expect(strip(page).locator('.tl-verdict-text')).toHaveText(/^CRITICAL — dde\.csv: Weaponised formula-injection payload/);

    // Its report: the Timeline, with the file as a member.
    const report = await dumpReport(page);
    expect(report!.root.format).toMatchObject({ id: 'timeline', label: 'Timeline' });
    expect(report!.root.severity).toBe('critical');
    expect(report!.root.children.map(c => [c.id, c.severity])).toEqual([['/dde.csv', 'critical']]);

    // Summarize names the file, its tier and why; file text in code spans.
    const md = await page.evaluate(() => {
      const app = (window as any).app;
      let copied = '';
      app._copyToClipboard = (t: string) => { copied = t; };
      app._timelineCurrent._summarizeAndCopy();
      return copied;
    });
    expect(md).toContain('## Source files analysed');
    expect(md).toContain('**Verdict of the files: CRITICAL.**');
    expect(md).toMatch(/\| `dde\.csv` \| [^|]+ \| \*\*CRITICAL\*\* \| `Weaponised formula-injection payload/);

    // "Open in analyser": the analyser view, with the finding in the sidebar.
    await strip(page).locator('.tl-verdict-open').click();
    await settle(page);
    const opened = await page.evaluate(() => {
      const app = (window as any).app;
      return {
        timeline: !!app._timelineCurrent,
        dispatchId: app.currentResult && app.currentResult.dispatchId,
        crumbs: Array.from(document.querySelectorAll('#breadcrumbs .crumb-label')).map(e => e.textContent),
      };
    });
    expect(opened).toEqual({ timeline: false, dispatchId: 'csv', crumbs: ['dde.csv', 'dde.csv'] });
    const a = await dumpFindings(page);
    expect(a.risk).toBe('critical');
    await expect(page.locator('#sb-risk-title')).toHaveText(/^CRITICAL — Weaponised formula-injection payload/);
    await expect(page.locator('#sb-body')).toContainText('Weaponised formula-injection payload');

    // Back: the same Timeline, the strip still there.
    await page.locator('#breadcrumbs button.crumb').first().click();
    await settle(page);
    expect(await page.evaluate(() => {
      const app = (window as any).app;
      return !!app._timelineCurrent && app.findings === app._timelineCurrent._verdictFindings;
    })).toBe(true);
    await expect(strip(page).locator('.tl-verdict-text')).toHaveText(/^CRITICAL — dde\.csv: /);
    expect((await dumpFindings(page)).risk).toBe('critical');
  });

  test('a file opened from the strip stays under its Timeline in the workspace', async ({ page }) => {
    await drop(page, [DDE]);
    await strip(page).locator('.tl-verdict-open').click();
    await settle(page);
    // Another file takes the screen, then the Timeline's tile comes back.
    await drop(page, [fileOf(BENIGN_CSV)]);
    const tiles = await page.evaluate(() => (window as any).app.workspace.entries.map((e: any) => [e.name, e.kind]));
    expect(tiles).toEqual([['dde.csv', 'timeline'], ['json-example.csv', 'timeline']]);
    await page.locator('#btn-ws').click();
    await page.locator('#ws-menu .ws-tile-open').first().click();
    await settle(page);
    // The analyser view it was left on, under its Timeline.
    expect(await page.evaluate(() => ({
      timeline: !!(window as any).app._timelineCurrent,
      crumbs: Array.from(document.querySelectorAll('#breadcrumbs .crumb-label')).map(e => e.textContent),
    }))).toEqual({ timeline: false, crumbs: ['dde.csv', 'dde.csv'] });
    await page.locator('#breadcrumbs button.crumb').first().click();
    await settle(page);
    expect(await page.evaluate(() => !!(window as any).app._timelineCurrent)).toBe(true);
    await expect(strip(page).locator('.tl-verdict-text')).toHaveText(/^CRITICAL — dde\.csv: /);
  });

  test('a benign CSV and a log show nothing new', async ({ page }) => {
    for (const rel of [BENIGN_CSV, LOG]) {
      await drop(page, [fileOf(rel)]);
      const f = await dumpFindings(page);
      expect(await page.evaluate(() => !!(window as any).app._timelineCurrent)).toBe(true);
      expect(f.risk).toBe('low');
      expect(f.inner!.state).toBe('done');
      expect(f.inner!.items.map(i => [i.path, i.status, i.tier])).toEqual([[path.basename(rel), 'done', 'low']]);
      expect(f.iocCount).toBe(0);
      await expect(strip(page)).toHaveCount(0);
    }
  });

  test('several files dropped at once: one merged Timeline whose strip names the CSV', async ({ page }) => {
    await drop(page, [DDE, fileOf(LOG)]);
    const shown = await page.evaluate(() => {
      const v = (window as any).app._timelineCurrent;
      return v && v._sources ? v._sources.map((s: any) => s.file.name) : null;
    });
    expect(shown && shown.slice().sort()).toEqual(['apache-access-example.log', 'dde.csv']);
    const f = await dumpFindings(page);
    expect(f.risk).toBe('critical');
    expect(Object.fromEntries(f.inner!.items.map(i => [i.path, i.tier])))
      .toEqual({ 'dde.csv': 'critical', 'apache-access-example.log': 'low' });
    await expect(strip(page).locator('.tl-verdict-row')).toHaveCount(1);
    await expect(strip(page).locator('.tl-verdict-row')).toHaveAttribute('data-inner-path', 'dde.csv');
    await expect(strip(page).locator('.tl-verdict-text')).toHaveText(/^CRITICAL — dde\.csv: Weaponised formula-injection payload/);
  });

  test('a file merged in later is analysed too', async ({ page }) => {
    await drop(page, [fileOf(LOG)]);
    await expect(strip(page)).toHaveCount(0);
    await drop(page, [DDE], { merge: true });
    const n = await page.evaluate(() => (window as any).app._timelineCurrent._sources.length);
    expect(n).toBe(2);
    const f = await dumpFindings(page);
    expect(f.risk).toBe('critical');
    expect(f.inner!.items.map(i => i.path).sort()).toEqual(['apache-access-example.log', 'dde.csv']);
    await expect(strip(page).locator('.tl-verdict-row')).toHaveAttribute('data-inner-path', 'dde.csv');

    // Taking the CSV out again takes its verdict with it.
    await page.evaluate(() => {
      const app = (window as any).app;
      const v = app._timelineCurrent;
      const keep = v._sources.filter((s: any) => s.file.name !== 'dde.csv');
      const gone = v._sources.find((s: any) => s.file.name === 'dde.csv');
      app._timelineRemountFromSources(keep, { removed: gone, quiet: true });
    });
    await settle(page);
    expect((await dumpFindings(page)).risk).toBe('low');
    await expect(strip(page)).toHaveCount(0);
  });

  test('replacing the Timeline mid-analysis leaves nothing behind', async ({ page }) => {
    await holdAnalysis(page);
    await drop(page, [DDE], { wait: false });
    await page.waitForFunction(() => !!(window as any).app._innerScan);
    const before = await page.evaluate(() => {
      const app = (window as any).app;
      (window as any).__old = app._timelineCurrent._verdictFindings;
      return app._timelineCurrent._verdictFindings.inner.items.length;
    });
    expect(before).toBe(0);

    // Another file takes the screen; the held analysis is then let go.
    await drop(page, [fileOf(BENIGN_CSV)], { wait: false });
    await page.waitForFunction(() => {
      const v = (window as any).app._timelineCurrent;
      return !!v && v.file && v.file.name === 'json-example.csv';
    });
    await page.evaluate(() => (window as any).__release());
    await settle(page);

    const after = await page.evaluate(() => {
      const app = (window as any).app;
      const old = (window as any).__old;
      return {
        oldItems: old.inner.items.length,
        shown: app.findings.inner.items.map((i: any) => i.path),
        risk: (window as any).__loupeTest.dumpFindings().risk,
        strips: document.querySelectorAll('.tl-verdict').length,
      };
    });
    expect(after).toEqual({ oldItems: 0, shown: ['json-example.csv'], risk: 'low', strips: 0 });
  });

  test('closing the Timeline mid-analysis stops it', async ({ page }) => {
    await holdAnalysis(page);
    await drop(page, [DDE], { wait: false });
    await page.waitForFunction(() => !!(window as any).app._innerScan);
    await page.evaluate(() => { (window as any).__old = (window as any).app._timelineCurrent._verdictFindings; });
    await page.locator('#btn-close').click();
    await page.evaluate(() => (window as any).__release());
    await page.waitForTimeout(300);
    const after = await page.evaluate(() => {
      const app = (window as any).app;
      return {
        scan: !!app._innerScan,
        job: !!app._timelineVerdictJob,
        timeline: !!app._timelineCurrent,
        oldItems: (window as any).__old.inner.items.length,
        strips: document.querySelectorAll('.tl-verdict').length,
      };
    });
    expect(after).toEqual({ scan: false, job: false, timeline: false, oldItems: 0, strips: 0 });

    // Shown again from the workspace, it is analysed and says so.
    await page.locator('#btn-ws').click();
    await page.locator('#ws-menu .ws-tile-open').first().click();
    await settle(page);
    expect((await dumpFindings(page)).risk).toBe('critical');
    await expect(strip(page).locator('.tl-verdict-text')).toHaveText(/^CRITICAL — dde\.csv: /);
  });
});
