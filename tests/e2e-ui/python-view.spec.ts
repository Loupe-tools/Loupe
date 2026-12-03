// ════════════════════════════════════════════════════════════════════════════
// python-view.spec.ts — a Python program packed into an executable, and a
// .pyc, in their views.
//
// The PyInstaller cards show what the archive holds (packer, Python version,
// entry scripts, the program's packages, the PYZ's modules by whose they
// are); its entry scripts, modules and bundled files are listed as an
// archive's members: the contents scan puts a verdict on each row, a click
// opens the file, Back returns. A .pyc opens by its content and lists its
// code objects with their names and constants.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, dumpFindings, REPO_ROOT } from '../helpers/playwright-helpers';

const LURE = 'examples/pe/pyinstaller-lure.exe';
const ENC = 'examples/elf/pyinstaller-encrypted';
const PYC = 'examples/python/stage-loader.pyc';
const SHOTS = process.env.LOUPE_PYTHON_SHOTS || '';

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

test.describe('Python-packed program view', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('PyInstaller: the archive card, the members scanned, an entry script opened as a .pyc', async ({ page }) => {
    await drop(page, LURE);
    const sum = card(page, /^🐍 PyInstaller 6\.x · Python 3\.14$/);
    await expect(sum).toHaveAttribute('open', '');
    await expect(sum).toContainText('invoice_viewer');
    await expect(sum).toContainText('pyi-contents-directory _internal');
    await expect(sum).toContainText('PYZ.pyz: 9 modules');

    await scanDone(page);
    const f = await dumpFindings(page);
    expect(f.metadata['Packer']).toBe('PyInstaller 6.x');
    expect(f.metadata['Python Version']).toBe('3.14');
    const paths = f.inner!.items.map(i => i.path);
    expect(paths[0]).toBe('invoice_viewer.pyc');
    expect(paths).toContain('PYZ.pyz/viewer/net.pyc');
    const net = f.inner!.items.find(i => i.path === 'PYZ.pyz/viewer/net.pyc')!;
    expect(net.tier).toBe('critical');

    const files = card(page, /^🐍 Files inside \(13\)$/);
    await expect(files).toHaveAttribute('open', '');
    const row = files.locator('li.arch-tree-file[data-arch-file-name="net.pyc"]');
    await expect(row.locator('> .arch-tree-row .inner-chip')).toBeVisible();
    if (SHOTS) {
      await sum.scrollIntoViewIfNeeded();
      await page.screenshot({ path: path.join(SHOTS, 'pyinstaller-view.png'), fullPage: false });
    }

    const entry = files.locator('li.arch-tree-file[data-arch-file-name="invoice_viewer.pyc"]');
    await entry.locator('[data-arch-open]').first().click();
    await page.waitForFunction(() => {
      const g = (window as any).app.findings;
      return !!(g && g.metadata && g.metadata['Source File'] === 'invoice_viewer.py');
    });
    await settle(page);
    const code = card(page, /^🐍 Code objects \(2\)$/);
    await expect(code).toContainText('def main()');
    await expect(code).toContainText('"Invoice #4471 - Viewer"');
    if (SHOTS) await page.screenshot({ path: path.join(SHOTS, 'pyinstaller-member.png'), fullPage: false });

    await page.evaluate(() => (window as any).app._navJumpTo(0));
    await settle(page);
    expect((await dumpFindings(page)).metadata['Packer']).toBe('PyInstaller 6.x');
  });

  test('an encrypted PYZ is decrypted with the key in the archive', async ({ page }) => {
    await drop(page, ENC);
    const sum = card(page, /^🐍 PyInstaller 5\.3–5\.13 · Python 3\.14$/);
    await expect(sum).toContainText('AES-CTR, decrypted');
    await expect(sum).toContainText('pyimod00_crypto_key');
    await scanDone(page);
    const f = await dumpFindings(page);
    const net = f.inner!.items.find(i => i.path === 'PYZ-00.pyz/viewer/net.pyc')!;
    expect(net.status).toBe('done');
  });

  test('a .pyc opens by its content, whatever its name', async ({ page }) => {
    await drop(page, PYC, 'invoice.dat');
    const f = await dumpFindings(page);
    expect(f.metadata['Format']).toBe('Python bytecode (.pyc)');
    expect(f.metadata['Python Version']).toBe('3.14 (magic 3627)');
    const code = card(page, /^🐍 Code objects \(3\)$/);
    await expect(code).toContainText('imports  marshal, zlib');
    await expect(code).toContainText('zlib + marshal code');
    expect(f.iocs.some(i => i.value === 'http://198.51.100.7/gate.php')).toBe(true);
    await scanDone(page);
    const g = await dumpFindings(page);
    expect(g.inner!.items.map(i => i.path)).toEqual(['code@0x79.pyc']);
    if (SHOTS) await page.screenshot({ path: path.join(SHOTS, 'pyc-view.png'), fullPage: false });
  });
});
