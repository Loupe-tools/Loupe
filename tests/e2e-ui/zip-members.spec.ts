// ════════════════════════════════════════════════════════════════════════════
// zip-members.spec.ts — every member of a ZIP is a row of its view and a
// file of the contents scan, whatever its compression ratio.
//
// The archive is built here (tests/helpers/zip-damage.js): a script padded
// until it compresses a few hundredfold, and a member whose header
// declares 1,000 bytes and inflates to 40 MiB of zeros. The script's row
// carries its verdict and the archive rates as the script does alone; the
// bomb's row says it was not analysed and why, the archive says its
// header does not match its data, and nothing says entries were skipped
// for their ratio.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, dumpFindings, REPO_ROOT } from '../helpers/playwright-helpers';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { forge } = require(path.join(REPO_ROOT, 'tests/helpers/zip-damage.js'));

const MiB = 1024 * 1024;
const SCRIPT = fs.readFileSync(path.join(REPO_ROOT, 'examples/windows-scripts/encoded-powershell.bat'));
const PADDED = Buffer.concat([SCRIPT, Buffer.alloc(400 * 1024, 0x20), Buffer.from('\r\n')]);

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
  }, null, { timeout: 60_000 });
  await page.evaluate(() => (window as any).__loupeTest.waitForIdle());
}

const treeRow = (page: Page, name: string) =>
  page.locator(`#page-container li.arch-tree-file[data-arch-file-name="${name}"] > .arch-tree-row`);

test.describe('ZIP members whatever their ratio', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('a padded script is a row, analysed, and the archive rates as it does alone; a bomb is a row that says why', async ({ page }) => {
    test.setTimeout(120_000);
    await drop(page, [{ name: 'run.bat', bytes: PADDED }]);
    const alone = (await dumpFindings(page)).risk;
    expect(['medium', 'high', 'critical']).toContain(alone);

    const zip = forge([
      { name: 'a.bin', data: Buffer.alloc(40 * MiB), cusize: 1000, lusize: 1000 },
      { name: 'run.bat', data: PADDED },
    ]);
    expect(zip.length).toBeLessThan(100 * 1024);
    await drop(page, [{ name: 'padded.zip', bytes: zip }]);

    const f = await dumpFindings(page);
    expect(f.risk).toBe(alone);
    const items = new Map(f.inner!.items.map(i => [i.path, i]));
    expect(items.get('run.bat')!.status).toBe('done');
    expect(items.get('run.bat')!.tier).toBe(alone);
    expect(items.get('a.bin')!.status).toBe('skipped');
    expect(items.get('a.bin')!.why).toBe('size');

    // Both are rows of the view; neither was dropped for its ratio.
    await expect(treeRow(page, 'run.bat').locator(`.inner-chip-${alone}`)).toBeVisible();
    await expect(treeRow(page, 'a.bin').locator('.inner-chip-none')).toHaveText('not analysed');
    await expect(page.locator('#page-container')).not.toContainText('compression ratio >');
    // The archive says its header does not match its data.
    expect(f.iocs.some(r => /unpacks to more than its header declares/.test(String(r.value)))).toBe(true);
  });
});
