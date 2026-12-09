// ════════════════════════════════════════════════════════════════════════════
// scan-order.spec.ts — the order of the contents scan, in the page.
//
// The scan's limits are over the whole tree (300 files), so the order
// decides what is analysed before they are spent. It goes level by level:
// a ZIP of 300 one-byte files listed before a script does not keep the
// scan from the script beside it; and within one archive scripts come
// first, so 400 text files listed before a script do not either. Each
// archive rates as the script does alone. The archives are built here
// (tests/helpers/zip-damage.js) around examples/windows-scripts/example.vbs.
//
// A file left while its scan runs (drilled into several levels down, or
// hidden behind other workspace views) and come back to ends with the
// result of an undisturbed scan: its stopped scan kept the copies that
// waited, or (room for stopped scans set to nothing) let them go and
// started again.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, dumpFindings, REPO_ROOT } from '../helpers/playwright-helpers';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { zip } = require(path.join(REPO_ROOT, 'tests/helpers/zip-damage.js'));

const VBS = fs.readFileSync(path.join(REPO_ROOT, 'examples/windows-scripts/example.vbs'));

async function drop(page: Page, files: Array<{ name: string; bytes: Buffer }>): Promise<void> {
  const list = files.map(f => ({ name: f.name, b64: f.bytes.toString('base64') }));
  await page.evaluate(async ({ list }) => {
    const dt = new DataTransfer();
    for (const f of list) {
      const bin = atob(f.b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      dt.items.add(new File([u8], f.name, { lastModified: 1 }));
    }
    for (const t of ['dragenter', 'dragover', 'drop']) {
      window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
    }
    await new Promise(r => setTimeout(r, 0));
    await (window as any).__loupeTest.waitForIdle();
  }, { list });
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._timelineLoadInFlight && !a._openInnerFileInFlight
      && document.getElementById('loading')!.classList.contains('hidden')
      && (!a.findings || !a.findings.inner || a.findings.inner.state === 'done');
  }, null, { timeout: 90_000 });
  await page.evaluate(() => (window as any).__loupeTest.waitForIdle());
}

const treeRow = (page: Page, name: string) =>
  page.locator(`#page-container li.arch-tree-file[data-arch-file-name="${name}"] > .arch-tree-row`);

test.describe('contents scan order', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('a nested archive of 300 files does not keep the scan from the script beside it', async ({ page }) => {
    test.setTimeout(150_000);
    await drop(page, [{ name: 'update.vbs', bytes: VBS }]);
    const alone = (await dumpFindings(page)).risk;
    expect(alone).toBe('critical');

    await gotoBundle(page);
    const ones = zip(Array.from({ length: 300 }, (_, i) => ['f' + i + '.txt', 'x', { store: true }]));
    await drop(page, [{ name: 'bundle.zip', bytes: zip([['a.zip', ones, { store: true }], ['b.vbs', VBS]]) }]);
    const f = await dumpFindings(page);
    expect(f.risk).toBe(alone);
    expect(f.inner!.items.map((it: any) => it.path)).toEqual(['a.zip', 'b.vbs']);
    await expect(treeRow(page, 'b.vbs').locator('.inner-chip-critical')).toContainText('CRITICAL');
    // The nested archive was read as far as the scan's 300 files went, and
    // its row says the rest was not: not "nothing found".
    const nested = treeRow(page, 'a.zip').locator('.inner-chip');
    await expect(nested).toHaveText('not fully read');
    await expect(nested).toHaveAttribute('title', /2 files inside were not analysed/);
  });

  test('a script listed after 400 text files is analysed first', async ({ page }) => {
    test.setTimeout(150_000);
    const files: any[] = Array.from({ length: 400 }, (_, i) => ['notes/n' + String(i).padStart(3, '0') + '.txt', 'line ' + i + '\n']);
    files.push(['run/update.vbs', VBS]);
    await drop(page, [{ name: 'many.zip', bytes: zip(files) }]);
    const f = await dumpFindings(page);
    expect(f.risk).toBe('critical');
    const items = f.inner!.items;
    // Rows keep the archive's order; the scan took the script first.
    expect(items[items.length - 1].path).toBe('run/update.vbs');
    expect(items[items.length - 1].status).toBe('done');
    expect(items.filter((it: any) => it.status === 'done').length).toBe(300);
    await expect(page.locator('#page-container .inner-status')).toContainText('Contents analysed: 300 files');
  });

  // L0 holds L1 holds L2 holds L3, each beside a ZIP of text that takes the
  // scan a while; the script is in L2, three levels down.
  const text = (i: number) => Buffer.from(Array.from({ length: 40000 }, (_, j) => 'line ' + i + ' ' + j + ' of the notes').join('\n'));
  const slow = (n = 4) => zip(Array.from({ length: n }, (_, i) => ['t' + i + '.txt', text(i)]));
  const nested = () => {
    const L3 = zip([['z.zip', slow()], ['end.txt', 'end\n']]);
    const L2 = zip([['z.zip', slow()], ['L3.zip', L3], ['p.vbs', VBS]]);
    const L1 = zip([['z.zip', slow()], ['L2.zip', L2]]);
    return zip([['z.zip', slow(12)], ['L1.zip', L1], ['note.txt', 'notes\n']]);
  };
  // The root's report node, and the verdicts on its rows and status line.
  const report = (page: Page) => page.evaluate(() => JSON.stringify({
    root: (window as any).__loupeTest.dumpReport().root,
    rows: Array.from(document.querySelectorAll('#page-container .inner-chip, #page-container .inner-status'), e => e.textContent),
  }));
  const done = (page: Page) => page.waitForFunction(() => {
    const a = (window as any).app;
    return document.getElementById('loading')!.classList.contains('hidden')
      && a.findings && a.findings.inner && a.findings.inner.state === 'done' && !a._innerScan;
  }, null, { timeout: 120_000 });
  // Drop a file and wait for it to show, not for its scan.
  async function open(page: Page, name: string, bytes: Buffer): Promise<void> {
    await page.evaluate(async ({ name, b64 }) => {
      const bin = atob(b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([u8], name, { lastModified: 1 }));
      for (const t of ['dragenter', 'dragover', 'drop']) {
        window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
      }
      await new Promise(r => setTimeout(r, 0));
      await (window as any).__loupeTest.waitForIdle();
    }, { name, b64: bytes.toString('base64') });
    await shown(page);
  }
  const shown = (page: Page) => page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._openInnerFileInFlight && document.getElementById('loading')!.classList.contains('hidden');
  }, null, { timeout: 60_000 });
  // The room for stopped scans; counts the scans started again.
  async function watch(page: Page, room: number | null): Promise<void> {
    await page.evaluate((room) => {
      const w = window as any;
      w.__again = 0;
      const again = w.app._innerScanAgain;
      w.app._innerScanAgain = function (f: any) { if (f && f.inner && f.inner._restart) w.__again++; return again.call(this, f); };
      if (room !== null) {
        const limits = w.InnerScan.limits;
        w.InnerScan.limits = () => Object.assign(limits(), { stoppedWait: room });
      }
    }, room);
  }
  // Until the shown file's scan has copies waiting for their level.
  const waiting = (page: Page) => page.waitForFunction(() => {
    const i = (window as any).app.findings.inner;
    return i && i.state !== 'done' && i._wait && i._wait.files > 0;
  }, null, { timeout: 60_000 });
  const kept = (page: Page) => page.evaluate(() => {
    const a = (window as any).app;
    return (a._innerStopped || []).reduce((n: number, e: any) => n + e.inner._wait.bytes, 0);
  });

  for (const room of [null, 0]) {
    const what = room === null ? 'its copies kept' : 'its copies let go, started again';
    test(`a file drilled into three levels down and come back to ends as undisturbed (${what})`, async ({ page }) => {
      test.setTimeout(300_000);
      const bytes = nested();
      await open(page, 'L0.zip', bytes);
      await done(page);
      const ref = await report(page);
      expect(JSON.parse(ref).root.severity).toBe('critical');

      await gotoBundle(page);
      await watch(page, room);
      await open(page, 'L0.zip', bytes);
      const running: boolean[] = [];
      for (const name of ['L1.zip', 'L2.zip', 'L3.zip']) {
        if (name === 'L1.zip') await waiting(page);
        running.push(await page.evaluate(() => (window as any).app.findings.inner.state !== 'done'));
        await page.locator(`#page-container [data-arch-open="${name}"]`).first().click();
        await page.waitForFunction((n) => (window as any).app._fileMeta && (window as any).app._fileMeta.name === n, name);
        await shown(page);
        expect(await kept(page)).toBeLessThanOrEqual(room === null ? 64 * 1024 * 1024 : 0);
      }
      // Left while its scan ran.
      expect(running[0]).toBe(true);
      await page.evaluate(() => (window as any).app._navJumpTo(0));
      await done(page);
      expect(await report(page)).toBe(ref);
      const again = await page.evaluate(() => (window as any).__again);
      if (room === null) expect(again).toBe(0);
      else expect(again).toBeGreaterThan(0);
    });
  }

  test('a file hidden behind other workspace views and shown again ends as undisturbed', async ({ page }) => {
    test.setTimeout(300_000);
    const bytes = nested();
    await open(page, 'L0.zip', bytes);
    await done(page);
    const ref = await report(page);

    await gotoBundle(page);
    await watch(page, 0);
    await open(page, 'L0.zip', bytes);
    await waiting(page);
    // Two more views: with the one shown at the switch, three hidden views
    // keep their pages (LoupeWorkspace.MAX_LIVE_VIEWS), L0's included.
    for (let i = 0; i < 2; i++) await open(page, 'w' + i + '.zip', zip([['z.zip', slow()], ['n.txt', 'n\n']]));
    expect(await kept(page)).toBe(0);
    const id = await page.evaluate(() => (window as any).app.workspace.entries.find((e: any) => e.name === 'L0.zip').id);
    await page.evaluate((id) => (window as any).app._switchWorkspaceEntry(id), id);
    await done(page);
    expect(await report(page)).toBe(ref);
    // Its own scan, started again, not the file analysed anew.
    expect(await page.evaluate(() => (window as any).__again)).toBeGreaterThan(0);
  });
});

