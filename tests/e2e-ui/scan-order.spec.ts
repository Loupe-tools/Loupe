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
});
