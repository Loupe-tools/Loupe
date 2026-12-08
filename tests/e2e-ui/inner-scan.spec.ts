// ════════════════════════════════════════════════════════════════════════════
// inner-scan.spec.ts — the contents scan (src/app/app-inner-scan.js).
//
// A container's verdict includes what it holds: an email is as bad as its
// worst attachment, an archive as its worst member, a pile of dropped
// files as its worst file. Each file's verdict is shown on its row.
//
// Files are dropped with a synthesised DragEvent so the ingress is the
// real one (`_handleFiles`). That the scan's verdict for a file equals the
// verdict shown when the file is opened is checked over all of `examples/`
// in `tests/e2e-fixtures/corpus.spec.ts`.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, dumpFindings, REPO_ROOT } from '../helpers/playwright-helpers';

const NESTED = 'examples/email/invoice-zip-attachment.eml';
const DOCM = 'examples/office/macro-dropper.docm';
const PS1 = 'examples/windows-scripts/ps-obfuscation.ps1';
const PDF = 'examples/pdf/example.pdf';
const CSV = 'examples/forensics/json-example.csv';
const CRACKED = 'examples/archives/example.zip';

async function drop(page: Page, rels: string[], wait = true): Promise<void> {
  const files = rels.map(rel => ({
    name: path.basename(rel),
    b64: fs.readFileSync(path.join(REPO_ROOT, rel)).toString('base64'),
  }));
  await page.evaluate(async ({ files, wait }) => {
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
    await new Promise(r => setTimeout(r, 0));
    if (wait) await (window as any).__loupeTest.waitForIdle();
  }, { files, wait });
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

const banner = (page: Page) => page.locator('#sb-risk-title').innerText();
const treeRow = (page: Page, name: string) =>
  page.locator(`#page-container li.arch-tree-file[data-arch-file-name="${name}"] > .arch-tree-row`);

test.describe('contents scan', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('an email is as bad as the document inside its attached archive', async ({ page }) => {
    await drop(page, [NESTED]);
    const f = await dumpFindings(page);

    // Nothing in the message itself is above medium; the macro document
    // two levels down makes it critical, and the verdict says where.
    expect(f.risk).toBe('critical');
    expect(f.verdict!.rendererTier).not.toBe('critical');
    const top = f.verdict!.drivers[0];
    expect(top.source).toBe('inner');
    expect(top.label).toMatch(/^INV-2291\.zip › INV-2291\.docm: /);
    expect(await banner(page)).toMatch(/^CRITICAL — INV-2291\.zip › INV-2291\.docm: /);

    // The attachment row carries the verdict; the line above tallies it.
    const row = page.locator('#page-container tr[data-inner-path="INV-2291.zip"]');
    await expect(row.locator('.inner-chip-critical')).toContainText('CRITICAL');
    await expect(page.locator('#page-container .inner-status')).toContainText('Contents analysed: 1 file');
    await expect(page.locator('#page-container .inner-status')).toContainText('1 critical');

    // It is listed with the detections, so exports carry it.
    const mirrored = f.iocs.filter(i => i.note === 'A file inside this one');
    expect(mirrored.map(i => i.severity)).toEqual(['critical']);
    expect(mirrored[0].type).toBe('Pattern');
  });

  test('opening the attachment shows the same verdicts one level down, and Back keeps them', async ({ page }) => {
    await drop(page, [NESTED]);
    await page.locator('#page-container tr[data-inner-path="INV-2291.zip"] .zip-badge-open').first().click();
    await settle(page);

    const zip = await dumpFindings(page);
    expect(zip.risk).toBe('critical');
    expect(zip.inner!.state).toBe('done');
    expect(zip.inner!.items.map(i => [i.path, i.tier])).toEqual([
      ['INV-2291.docm', 'critical'], ['README.txt', 'low'],
    ]);
    await expect(treeRow(page, 'INV-2291.docm').locator('.inner-chip-critical')).toBeVisible();
    await expect(treeRow(page, 'README.txt').locator('.inner-chip-low')).toHaveText('nothing found');

    // Back to the email: its row and verdict are as they were.
    await page.evaluate(() => (window as any).app._navJumpTo(0));
    await settle(page);
    expect((await dumpFindings(page)).risk).toBe('critical');
    await expect(page.locator('#page-container tr[data-inner-path="INV-2291.zip"] .inner-chip-critical')).toBeVisible();
  });

  test('dropped files are triaged: a verdict per file, and the list is not "no threats"', async ({ page }) => {
    await drop(page, [PDF, DOCM, PS1, CSV]);
    const f = await dumpFindings(page);

    expect(f.risk).toBe('critical');
    expect(await banner(page)).not.toBe('No threats detected');
    const byPath = new Map(f.inner!.items.map(i => [i.path, i]));
    expect(byPath.get('macro-dropper.docm')!.tier).toBe('critical');
    expect(byPath.get('ps-obfuscation.ps1')!.tier).toBe('critical');
    expect(byPath.get('example.pdf')!.tier).toBe('low');
    // A log or table opens as a Timeline, and is analysed here like any
    // other file.
    expect(byPath.get('json-example.csv')).toMatchObject({ status: 'done', tier: 'low' });

    await expect(treeRow(page, 'macro-dropper.docm').locator('.inner-chip-critical')).toBeVisible();
    await expect(treeRow(page, 'example.pdf').locator('.inner-chip')).toHaveText('nothing found');
    await expect(treeRow(page, 'json-example.csv').locator('.inner-chip')).toHaveText('nothing found');
    const status = page.locator('#page-container .inner-status');
    await expect(status).toContainText('Contents analysed: 4 files');
    await expect(status).toContainText('2 critical');
    await expect(status).toContainText('2 nothing found');
    await expect(status).not.toContainText('not analysed');

    // Flat view: the Verdict column sorts the worst files to the top.
    await page.locator('#page-container [data-arch-view="flat"]').click();
    await page.locator('#page-container th[data-arch-sort="verdict"]').click();
    const order = await page.locator('#page-container tr.arch-flat-row').evaluateAll(
      rows => rows.map(r => (r as HTMLElement).dataset.archPath));
    expect(order.slice(0, 2).sort()).toEqual(['macro-dropper.docm', 'ps-obfuscation.ps1']);
    expect(order.slice(2).sort()).toEqual(['example.pdf', 'json-example.csv']);
  });

  test('payloads under log and table names are rated by what they hold', async ({ page }) => {
    // A DDE formula CSV, a shell dropper named `.log` and an HTML page
    // named `.csv`: none of them is left to the Timeline unanalysed.
    await drop(page, ['examples/archives/log-named-payloads.zip']);
    const f = await dumpFindings(page);
    expect(f.risk).toBe('critical');
    const items = Object.fromEntries(f.inner!.items.map(i => [i.path, [i.status, i.tier]]));
    expect(items).toEqual({
      'dde.csv': ['done', 'critical'], 'run.log': ['done', 'medium'], 'page.csv': ['done', 'high'],
    });
    expect(f.verdict!.drivers[0].source).toBe('inner');
    expect(f.verdict!.drivers[0].label).toMatch(/^dde\.csv: Weaponised formula-injection payload/);
    expect(await banner(page)).toMatch(/^CRITICAL — dde\.csv: /);
    const reasons = f.inner!.items.map(i => i.reason).join('\n');
    expect(reasons).toMatch(/Bash_Live_Fetch_Pipe_Shell|pipe-to-shell/);
    expect(reasons).toMatch(/Obfuscated JavaScript/);
    await expect(page.locator('#page-container .inner-status')).toContainText('Contents analysed: 3 files');
  });

  test('the scan keeps going while one of the files is open, and the list is complete on return', async ({ page }) => {
    // Slow each file down so the scan is still running when a row is opened.
    await page.evaluate(() => {
      const a = (window as any).app;
      const real = a._innerAnalyze;
      a._innerAnalyze = async function (...args: unknown[]) {
        await new Promise(r => setTimeout(r, 250));
        return real.apply(this, args);
      };
    });
    await drop(page, [PDF, DOCM, PS1, 'examples/windows-scripts/example.vbs', 'examples/windows-scripts/example.js'], false);
    await expect(page.locator('#page-container .inner-status-running')).toBeVisible();
    await treeRow(page, 'example.pdf').locator('[data-arch-open]').click();
    await page.waitForFunction(() => (window as any).app._fileMeta?.name === 'example.pdf');
    await settle(page);
    // The list is a parent frame now; its scan finished behind the PDF.
    const behind = await page.evaluate(() => {
      const a = (window as any).app;
      const frame = a._navStack.find((fr: any) => fr.findings && fr.findings.inner);
      return frame ? { state: frame.findings.inner.state, n: frame.findings.inner.items.length } : null;
    });
    expect(behind).toEqual({ state: 'done', n: 5 });

    // Back to the list.
    await page.evaluate(() => (window as any).app._navJumpTo(0));
    await settle(page);
    const f = await dumpFindings(page);
    expect(f.inner!.state).toBe('done');
    expect(f.inner!.items.length).toBe(5);
    expect(f.risk).toBe('critical');
    await expect(page.locator('#page-container .arch-pane-tree .inner-chip')).toHaveCount(5);
    await expect(page.locator('#page-container .inner-status')).toContainText('Contents analysed: 5 files');
  });

  test('an archive opened with a guessed password has its members analysed', async ({ page }) => {
    await drop(page, [CRACKED]);
    const f = await dumpFindings(page);
    expect(f.iocs.some(i => /password cracked/i.test(i.value))).toBe(true);
    expect(f.inner!.items.length).toBeGreaterThan(0);
    expect(f.inner!.items.every(i => i.status === 'done')).toBe(true);
  });

  test('past the file cap the rest are marked, and the status line says why', async ({ page }) => {
    await page.evaluate(() => {
      const S = (window as any).InnerScan;
      const real = S.limits;
      S.limits = () => Object.assign(real(), { files: 2 });
    });
    await drop(page, [PDF, DOCM, PS1, 'examples/windows-scripts/example.vbs']);
    const f = await dumpFindings(page);
    expect(f.inner!.limit).toBe('files');
    expect(f.inner!.items.filter(i => i.status === 'done').length).toBe(2);
    expect(f.inner!.items.filter(i => i.why === 'limit').length).toBe(2);
    await expect(page.locator('#page-container .inner-status')).toContainText('The scan stops after 2 files');
    await expect(page.locator('#page-container .arch-pane-tree .inner-chip-none')).toHaveCount(2);
  });

  // Containers other than archives and emails: the file they carry sets
  // their verdict, its row says so, and the verdict names it. Fixtures from
  // scripts/misc/generate_inner_scan_examples.py.
  const CARRIERS: Array<{ file: string; member: string; row: string; reason: RegExp }> = [
    { file: 'examples/pdf/attachment-dropper.pdf', member: 'invoice.vbs', row: 'tr[data-inner-path="invoice.vbs"]', reason: /VBScript/ },
    { file: 'examples/office/packaged-docm.rtf', member: 'invoice.docm', row: '[data-inner-path="invoice.docm"]', reason: /VBA macro/ },
    { file: 'examples/onenote/embedded-docm.one', member: 'invoice.docm', row: 'tr[data-inner-path="invoice.docm"]', reason: /VBA macro/ },
    { file: 'examples/windows-installers/custom-action.msi', member: 'Binary.Setup', row: '[data-inner-path="Binary.Setup"]', reason: /Batch script/ },
    { file: 'examples/java/bundled-script.jar', member: 'scripts/install.ps1', row: 'li.arch-tree-file[data-arch-file-name="install.ps1"] > .arch-tree-row', reason: /PowerShell/ },
    { file: 'examples/macos-system/postinstall.pkg', member: 'Scripts/postinstall', row: 'li.arch-tree-file[data-arch-file-name="postinstall"] > .arch-tree-row', reason: /reverse-shell/ },
  ];
  for (const c of CARRIERS) {
    test(`${path.basename(c.file)}: the file it carries sets its verdict and is named`, async ({ page }) => {
      await drop(page, [c.file]);
      const f = await dumpFindings(page);
      expect(f.risk).toBe('critical');
      const item = f.inner!.items.find(i => i.path === c.member)!;
      expect(item.tier).toBe('critical');
      expect(item.reason).toMatch(c.reason);
      // The verdict names the member (first, unless the container's own
      // rows are at the same tier).
      const inner = f.verdict!.drivers.filter(d => d.source === 'inner');
      expect(inner.map(d => d.label)).toContain(c.member + ': ' + item.reason);
      const row = page.locator('#page-container ' + c.row).first();
      await expect(row.locator('.inner-chip-critical')).toContainText('CRITICAL');
      await expect(page.locator('#page-container .inner-status')).toContainText('1 critical');
    });
  }

  test('a JAR lists what it bundles, not its classes', async ({ page }) => {
    await drop(page, ['examples/java/example.jar']);
    const f = await dumpFindings(page);
    expect(f.inner!.items.length).toBeGreaterThan(0);
    expect(f.inner!.items.some(i => /\.class$/.test(i.path))).toBe(false);
  });

  test('an installer\'s payload is listed as not analysed, and says why', async ({ page }) => {
    await drop(page, ['examples/windows-installers/custom-action.msi']);
    const f = await dumpFindings(page);
    const cab = f.inner!.items.find(i => i.path === 'product.cab')!;
    expect(cab.status).toBe('skipped');
    expect(cab.why).toBe('payload');
    const chip = page.locator('#page-container [data-inner-path="product.cab"] .inner-chip-none');
    await expect(chip).toHaveText('not analysed');
    await expect(chip).toHaveAttribute('title', /program this package installs/);
  });

  test('7z members come out of their solid block and are analysed', async ({ page }) => {
    await drop(page, ['examples/archives/nested-example.7z']);
    const f = await dumpFindings(page);
    expect(f.inner!.items.length).toBe(4);
    expect(f.inner!.items.every(i => i.status === 'done')).toBe(true);
    await expect(page.locator('#page-container .arch-pane-tree .inner-chip').first()).toHaveText('nothing found');
    await expect(page.locator('#page-container .inner-status')).toContainText('Contents analysed: 4 files');
  });

  test('an archive opened with a password the analyst types has its members analysed', async ({ page }) => {
    // No guess works, so the archive waits for a password.
    // @ts-ignore -- a class declared by the bundle, not a window property
    await page.evaluate(() => { ZipRenderer.PASSWORD_LIST = []; });
    await drop(page, [CRACKED]);
    let f = await dumpFindings(page);
    // Locked, its members are listed and not analysed (encrypted).
    expect(f.inner!.items.length).toBeGreaterThan(0);
    expect(f.inner!.items.every(i => i.status === 'skipped' && i.why === 'encrypted')).toBe(true);
    await page.locator('#page-container input[placeholder="Enter password…"]').fill('infected');
    await page.locator('#page-container button', { hasText: 'Try Password' }).click();
    // The locked listing was already "analysed" (not analysed, encrypted):
    // wait for the scan of the opened members.
    await expect.poll(async () => {
      const g = await dumpFindings(page);
      return !!g.inner && g.inner.state === 'done' && g.inner.items.every(i => i.status === 'done');
    }, { timeout: 20000 }).toBe(true);
    await expect(page.locator('#page-container .inner-status')).toContainText('Contents analysed');
    await page.evaluate(() => (window as any).__loupeTest.waitForIdle());
    f = await dumpFindings(page);
    expect(f.inner!.state).toBe('done');
    expect(f.inner!.items.length).toBeGreaterThan(0);
    expect(f.inner!.items.every(i => i.status === 'done')).toBe(true);
    await expect(page.locator('#page-container .arch-pane-tree .inner-chip').first()).toBeVisible();
  });

  test('a file analysed inside a container does not leak into the container', async ({ page }) => {
    // A PE computes its overlay hash late and reports it to the App; that
    // must reach only a PE that is on screen.
    await drop(page, ['examples/pe/overlay-pe-in-pe.exe', PDF]);
    await page.waitForTimeout(300);
    const f = await dumpFindings(page);
    expect(Object.keys(f.metadata)).not.toContain('Overlay SHA-256');
    expect(f.inner!.items.find(i => i.path === 'overlay-pe-in-pe.exe')!.tier).toBe('medium');
  });
});
