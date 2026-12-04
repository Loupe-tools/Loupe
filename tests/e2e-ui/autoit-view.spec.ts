// ════════════════════════════════════════════════════════════════════════════
// autoit-view.spec.ts — a compiled AutoIt script in its views.
//
// A program compiled by Aut2Exe shows an AutoIt card in the PE view (the
// generation, where the script sits, the compile option, the functions),
// the script as source text, and its files inside: the script
// (script.au3) and the files it carries, which the contents scan puts a
// verdict on; a click opens the script as AutoIt text, Back returns. A bare .a3x
// opens by its content, whatever it is called.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, dumpFindings, REPO_ROOT } from '../helpers/playwright-helpers';

const DROPPER = 'examples/pe/autoit-dropper.exe';
const A3X = 'examples/autoit/launcher.a3x';
const SHOTS = process.env.LOUPE_AUTOIT_SHOTS || '';

async function drop(page: Page, rel: string, name?: string): Promise<void> {
  const b64 = fs.readFileSync(path.join(REPO_ROOT, rel)).toString('base64');
  await page.evaluate(async ({ b64, name }) => {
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
  }, { b64, name: name || path.basename(rel) });
  await settle(page);
}

async function settle(page: Page): Promise<void> {
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._timelineLoadInFlight && !a._openInnerFileInFlight
      && document.getElementById('loading')!.classList.contains('hidden');
  });
  await page.evaluate(() => (window as any).__loupeTest.waitForIdle());
}

async function scanDone(page: Page): Promise<void> {
  await page.waitForFunction(() => {
    const f = (window as any).app.findings;
    return !!(f && f.inner && f.inner.state === 'done');
  });
}

const card = (page: Page, title: RegExp) => page.locator('#page-container details').filter({
  has: page.locator(':scope > summary', { hasText: title }),
});

test.describe('Compiled AutoIt script view', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('a compiled program: the AutoIt card, the script, its files scanned, the script opened', async ({ page }) => {
    await drop(page, DROPPER);
    const sum = card(page, /^⚙️ AutoIt compiled script · EA06 · 22 lines$/);
    await expect(sum).toHaveAttribute('open', '');
    await expect(sum).toContainText('resource RCDATA / SCRIPT');
    await expect(sum).toContainText('/AutoIt3ExecuteScript');
    await expect(sum).toContainText('_BEACON, _PERSIST');
    const script = card(page, /^⚙️ AutoIt script$/);
    await expect(script).toContainText('RegWrite("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"');

    await scanDone(page);
    const f = await dumpFindings(page);
    expect(f.metadata['AutoIt Script']).toMatch(/^AutoIt 3\.2\.6 or later .*, in resource RCDATA \/ SCRIPT$/);
    const paths = f.inner!.items.map(i => i.path);
    expect(paths).toEqual(['script.au3', 'payload/svc-helper.bat', 'payload/readme.txt']);
    expect(f.inner!.items[0].tier).toBe('high');
    // The script is analysed as AutoIt (its own script kind), not as text
    // the rules for other languages read.
    expect((f.inner!.items[0] as any).format).toBe('au3');

    const files = card(page, /^⚙️ Files inside \(3\)$/);
    await expect(files).toHaveAttribute('open', '');
    const row = files.locator('li.arch-tree-file[data-arch-file-name="script.au3"]');
    await expect(row.locator('> .arch-tree-row .inner-chip')).toBeVisible();
    if (SHOTS) {
      await sum.scrollIntoViewIfNeeded();
      await page.screenshot({ path: path.join(SHOTS, 'autoit-view.png'), fullPage: false });
    }
    await row.locator('[data-arch-open]').first().click();
    await page.waitForFunction(() => {
      const r = (window as any).app.currentResult;
      return !!(r && typeof r.rawText === 'string' && r.rawText.includes('Func _BEACON($SURL)'));
    });
    await settle(page);
    expect(await page.evaluate(() => (window as any).app.currentResult.formatTag)).toBe('au3');
    await page.evaluate(() => (window as any).app._navJumpTo(0));
    await settle(page);
    expect((await dumpFindings(page)).metadata['AutoIt Script']).toMatch(/^AutoIt 3\.2\.6/);
  });

  test('a bare .a3x opens by its content, whatever its name', async ({ page }) => {
    await drop(page, A3X, 'update.dat');
    const f = await dumpFindings(page);
    expect(f.metadata['Format']).toBe('Compiled AutoIt script (.a3x)');
    const sum = card(page, /^⚙️ AutoIt compiled script · EA06 · 4 lines$/);
    await expect(sum).toContainText('the whole file (a bare compiled script)');
    await expect(card(page, /^⚙️ AutoIt script$/)).toContainText('https://cdn.example.invalid/stage2.a3x');
    await scanDone(page);
    const g = await dumpFindings(page);
    expect(g.inner!.items.map(i => i.path)).toEqual(['script.au3']);
  });
});
