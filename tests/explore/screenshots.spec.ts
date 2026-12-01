// ════════════════════════════════════════════════════════════════════════════
// screenshots.spec.ts — regenerate the PNGs in screenshots/.
//
// Not a regression test. Self-skips unless LOUPE_SCREENSHOTS=1:
//
//     LOUPE_SCREENSHOTS=1 python3 scripts/run_tests_e2e.py tests/explore/screenshots.spec.ts
//
// Set LOUPE_SCREENSHOTS_DIR to write somewhere other than screenshots/
// (handy for before/after comparisons during UI work). The README logo is
// regenerated with: python3 scripts/build/ui_assets.py > screenshots/logo.svg
// ════════════════════════════════════════════════════════════════════════════

import { test, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, REPO_ROOT } from '../helpers/playwright-helpers';

const ENABLED = process.env.LOUPE_SCREENSHOTS === '1';
const OUT = process.env.LOUPE_SCREENSHOTS_DIR || path.join(REPO_ROOT, 'screenshots');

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
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._timelineLoadInFlight && document.getElementById('loading')!.classList.contains('hidden');
  });
  await page.waitForTimeout(600);
}

// Several files in one drop: opens the list, with a verdict per file.
async function dropMany(page: Page, rels: string[]): Promise<void> {
  const files = rels.map(rel => ({
    name: path.basename(rel),
    b64: fs.readFileSync(path.join(REPO_ROOT, rel)).toString('base64'),
  }));
  await page.evaluate((files) => {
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
  }, files);
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !!(a.findings && a.findings.inner && a.findings.inner.state === 'done');
  });
  await page.waitForTimeout(600);
}

async function theme(page: Page, id: string) {
  await page.evaluate((id) => (window as any).app._setTheme(id), id);
  await page.waitForTimeout(200);
}

// Fold a sidebar section so the ones below it are in frame.
async function fold(page: Page, section: string) {
  await page.evaluate((key) => {
    const d = document.querySelector(`details[data-sb-section="${key}"]`) as HTMLDetailsElement | null;
    if (d) d.open = false;
  }, section);
  await page.waitForTimeout(150);
}

async function shot(page: Page, name: string) {
  fs.mkdirSync(OUT, { recursive: true });
  await page.screenshot({ path: path.join(OUT, name) });
}

test.describe('screenshots', () => {
  test.skip(!ENABLED, 'set LOUPE_SCREENSHOTS=1 to regenerate screenshots/');

  test('hero', async ({ page }) => {
    await page.setViewportSize({ width: 1000, height: 550 });
    await gotoBundle(page);
    await theme(page, 'dark');
    await shot(page, 'hero.png');
  });

  test('analysis', async ({ page }) => {
    await page.setViewportSize({ width: 1200, height: 1000 });
    await gotoBundle(page);
    await theme(page, 'dark');
    await drop(page, 'examples/encoded-payloads/nested-b64-zlib-url.vbs');
    await page.evaluate(() => (window as any).app._toggleSidebar && !(window as any).app.sidebarOpen && (window as any).app._toggleSidebar());
    await page.waitForTimeout(300);
    await shot(page, 'analysis.png');
  });

  test('yara and settings', async ({ page }) => {
    await page.setViewportSize({ width: 1200, height: 900 });
    await gotoBundle(page);
    await theme(page, 'dark');
    await drop(page, 'examples/windows-scripts/ps-obfuscation.ps1');
    await page.evaluate(() => (window as any).app._openYaraDialog());
    await page.waitForTimeout(400);
    // The filter is focused on open and shows its suggestion list; blur
    // it so the shot shows the rule list.
    await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
    await page.waitForTimeout(200);
    await shot(page, 'yara.png');
    await page.keyboard.press('Escape');
    for (const [tab, file] of [['themes', 'themes.png'], ['help', 'help.png'], ['nicelists', 'nicelist.png'], ['settings', 'settings.png']]) {
      await page.evaluate((t) => (window as any).app._openSettingsDialog(t), tab);
      await page.waitForTimeout(300);
      await shot(page, file);
      await page.keyboard.press('Escape');
      await page.waitForTimeout(150);
    }
  });

  test('macro', async ({ page }) => {
    await page.setViewportSize({ width: 1400, height: 900 });
    await gotoBundle(page);
    await theme(page, 'dark');
    await drop(page, 'examples/office/macro-dropper.docm');
    await page.waitForTimeout(800);
    await fold(page, 'fileInfo');
    await shot(page, 'macro.png');
  });

  test('binary', async ({ page }) => {
    await page.setViewportSize({ width: 1400, height: 900 });
    await gotoBundle(page);
    await theme(page, 'dark');
    await drop(page, 'examples/pe/overlay-pe-in-pe.exe');
    await page.waitForTimeout(800);
    await shot(page, 'binary.png');
  });

  test('email', async ({ page }) => {
    await page.setViewportSize({ width: 1400, height: 900 });
    await gotoBundle(page);
    await theme(page, 'dark');
    await drop(page, 'examples/email/phishing-example.eml');
    await page.waitForTimeout(800);
    await fold(page, 'fileInfo');
    await shot(page, 'email.png');
  });

  test('triage', async ({ page }) => {
    await page.setViewportSize({ width: 1400, height: 900 });
    await gotoBundle(page);
    await theme(page, 'dark');
    await dropMany(page, [
      'examples/email/invoice-zip-attachment.eml',
      'examples/email/phishing-example.eml',
      'examples/office/example.xlsx',
      'examples/office/example.pptx',
      'examples/pdf/javascript-example.pdf',
      'examples/pe/example.exe',
      'examples/windows-scripts/ps-obfuscation.ps1',
      'examples/windows-scripts/example.lnk',
      'examples/images/example.png',
    ]);
    await fold(page, 'fileInfo');
    await shot(page, 'triage.png');
  });

  test('timeline', async ({ page }) => {
    await page.setViewportSize({ width: 1400, height: 900 });
    await gotoBundle(page);
    await theme(page, 'dark');
    await drop(page, 'examples/forensics/example-security.evtx');
    await page.waitForTimeout(1200);
    await shot(page, 'timeline.png');
  });
});
