// ════════════════════════════════════════════════════════════════════════════
// dotnet-view.spec.ts — a .NET assembly in the PE view.
//
// The metadata cards show what the analyser read (identity, calls, string
// literals and the methods that load them, resources), and the files the
// assembly carries are listed as an archive's members are: the contents
// scan puts a verdict on each row, a click opens the file, Back returns.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, dumpFindings, REPO_ROOT } from '../helpers/playwright-helpers';

const LURE = 'examples/pe/dotnet-lure.exe';
const LOADER = 'examples/pe/dotnet-loader.exe';
const SHOTS = process.env.LOUPE_DOTNET_SHOTS || '';

async function drop(page: Page, rel: string): Promise<void> {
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
  }, { b64, name: path.basename(rel) });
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

const card = (page: Page, title: RegExp) => page.locator('#page-container details.pe-section').filter({
  has: page.locator(':scope > summary', { hasText: title }),
});

test.describe('.NET assembly view', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('shows the metadata: identity, calls, literals with the method that loads them', async ({ page }) => {
    await drop(page, LOADER);
    const asm = card(page, /^🔷 \.NET Assembly$/);
    await expect(asm).toHaveAttribute('open', '');
    await expect(asm).toContainText('InvoiceViewer.Program::Main');
    await expect(asm).toContainText('.NETFramework,Version=v4.8');
    await expect(asm).toContainText('Contoso Billing Ltd');

    const calls = card(page, /^🔷 \.NET Calls/);
    await calls.locator(':scope > summary').click();
    const row = calls.locator('tr', { hasText: 'System.Net.WebClient::DownloadData' });
    await expect(row).toContainText('InvoiceViewer.Program::Fetch');

    const strings = card(page, /^🔷 \.NET Strings \(11\)$/);
    const url = strings.locator('tr', { hasText: 'http://update.billing.example.invalid/stage/payload.bin' });
    await expect(url).toContainText('InvoiceViewer.Program::Fetch');

    // The literal's URL is an indicator that names the method.
    const f = await dumpFindings(page);
    const ioc = f.iocs.find(i => i.value === 'http://update.billing.example.invalid/stage/payload.bin');
    expect(ioc && ioc.note).toBe('string literal in InvoiceViewer.Program::Fetch');
    if (SHOTS) await page.screenshot({ path: path.join(SHOTS, 'dotnet-loader.png'), fullPage: false });
  });

  test('the files it carries are members: scanned, opened with a click, Back returns', async ({ page }) => {
    await drop(page, LURE);
    await scanDone(page);
    const f = await dumpFindings(page);
    const paths = f.inner!.items.map(i => i.path).sort();
    expect(paths).toEqual([
      'resources/PdfReader.MainForm.resources/banner',
      'resources/PdfReader.MainForm.resources/helper',
      'resources/PdfReader.MainForm.resources/logo',
      'resources/PdfReader.MainForm.resources/readme',
      'resources/costura.helper.dll.compressed/helper.dll',
    ]);

    const files = card(page, /^🔷 \.NET: files it carries \(5\)$/);
    await expect(files).toHaveAttribute('open', '');
    const helper = files.locator('li.arch-tree-file[data-arch-file-name="helper.dll"]');
    await expect(helper.locator('> .arch-tree-row .inner-chip')).toBeVisible();
    if (SHOTS) {
      await files.scrollIntoViewIfNeeded();
      await page.screenshot({ path: path.join(SHOTS, 'dotnet-view.png'), fullPage: false });
    }

    // Costura's member is the inflated library: a .NET assembly of its own.
    await helper.locator('[data-arch-open]').first().click();
    await page.waitForFunction(() => {
      const f = (window as any).app.findings;
      return !!(f && f.metadata && f.metadata['Assembly'] === 'helper 0.0.1.0');
    });
    await settle(page);
    const inner = await dumpFindings(page);
    expect(inner.metadata['Assembly']).toBe('helper 0.0.1.0');
    await expect(card(page, /^🔷 \.NET Strings/)).toContainText('http://gate.stage2.example.invalid/panel/gate.php');
    if (SHOTS) {
      await card(page, /^🔷 \.NET Assembly$/).scrollIntoViewIfNeeded();
      await page.screenshot({ path: path.join(SHOTS, 'dotnet-member.png'), fullPage: false });
    }

    await page.evaluate(() => (window as any).app._navJumpTo(0));
    await settle(page);
    expect((await dumpFindings(page)).metadata['Assembly']).toBe('dotnet-lure 11.0.23.0');
    await expect(card(page, /^🔷 \.NET: files it carries/)).toBeVisible();
  });
});
