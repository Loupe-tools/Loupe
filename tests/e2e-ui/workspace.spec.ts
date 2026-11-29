// ════════════════════════════════════════════════════════════════════════════
// workspace.spec.ts — the toolbar Workspace menu.
//
// Files are dropped with a synthesised DragEvent (same shape as a real
// OS drop, see drag-drop.spec.ts) so the ingress goes through
// `_handleFiles` → `_loadFile` → `_workspaceBeforeLoad`.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, REPO_ROOT } from '../helpers/playwright-helpers';

const EML = 'examples/email/phishing-example.eml';
const VBS = 'examples/windows-scripts/example.vbs';
const JS = 'examples/windows-scripts/example.js';
const CMD = 'examples/windows-scripts/example.cmd';
const PS1 = 'examples/windows-scripts/ps-obfuscation.ps1';
const CSV = 'examples/forensics/json-example.csv';
const LOG = 'examples/forensics/apache-access-example.log';

type Entry = { name: string; kind: string; live: boolean };
type State = { entries: Entry[]; active: string | null; closed: boolean; timeline: boolean; shown: string | null };

async function drop(page: Page, ...rels: string[]): Promise<void> {
  const files = rels.map(rel => ({
    name: path.basename(rel),
    b64: fs.readFileSync(path.join(REPO_ROOT, rel)).toString('base64'),
  }));
  await page.evaluate(async (files) => {
    const dt = new DataTransfer();
    for (const f of files) {
      const bin = atob(f.b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      // Fixed mtime so a second drop of the same fixture matches.
      dt.items.add(new File([u8], f.name, { lastModified: 1 }));
    }
    for (const t of ['dragenter', 'dragover', 'drop']) {
      window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
    }
    await new Promise(r => setTimeout(r, 0));
    await (window as any).__loupeTest.waitForIdle();
  }, files);
  await settle(page);
}

// Multi-file drops and switches chain several async loads; wait until
// nothing is in flight and the loading overlay is gone.
async function settle(page: Page): Promise<void> {
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._timelineLoadInFlight && !a._openInnerFileInFlight
      && document.getElementById('loading')!.classList.contains('hidden');
  });
  await page.evaluate(() => (window as any).__loupeTest.waitForIdle());
}

async function state(page: Page): Promise<State> {
  return page.evaluate(() => {
    const a = (window as any).app;
    const ws = a.workspace;
    const active = ws.entries.find((e: any) => e.id === ws.activeId);
    return {
      entries: ws.entries.map((e: any) => ({ name: e.name, kind: e.kind, live: !!(e.view && e.view.kind === 'analyser') })),
      active: active ? active.name : null,
      closed: a._workspaceViewClosed,
      timeline: document.body.classList.contains('has-timeline'),
      shown: a._fileMeta ? a._fileMeta.name : null,
    };
  });
}

async function openMenu(page: Page) {
  await page.click('#btn-ws');
  await expect(page.locator('#ws-menu')).toBeVisible();
}

async function pick(page: Page, name: string) {
  await openMenu(page);
  await page.locator('.ws-tile', { hasText: name }).locator('.ws-tile-open').click();
  await settle(page);
}

test.describe('workspace', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('drops add entries and the menu switches back with findings intact', async ({ page }) => {
    await expect(page.locator('#ws-switcher')).toBeHidden();
    await drop(page, EML);
    const iocCount = await page.evaluate(() => (window as any).app.findings.interestingStrings.length);
    expect(iocCount).toBeGreaterThan(0);
    await drop(page, VBS);

    let s = await state(page);
    expect(s.entries.map(e => e.name)).toEqual(['phishing-example.eml', 'example.vbs']);
    expect(s.active).toBe('example.vbs');
    expect(s.entries[0].live).toBe(true);

    await openMenu(page);
    await expect(page.locator('.ws-tile')).toHaveCount(2);
    await expect(page.locator('.ws-tile.is-active')).toContainText('example.vbs');
    await page.keyboard.press('Escape');
    await expect(page.locator('#ws-menu')).toBeHidden();

    await pick(page, 'phishing-example.eml');
    s = await state(page);
    expect(s.active).toBe('phishing-example.eml');
    expect(s.shown).toBe('phishing-example.eml');
    expect(await page.evaluate(() => (window as any).app.findings.interestingStrings.length)).toBe(iocCount);
  });

  test('dropping the same file again switches instead of duplicating', async ({ page }) => {
    await drop(page, EML);
    await drop(page, VBS);
    await drop(page, EML);
    const s = await state(page);
    expect(s.entries).toHaveLength(2);
    expect(s.active).toBe('phishing-example.eml');
  });

  test('close keeps the entry; remove and clear drop entries', async ({ page }) => {
    await drop(page, EML);
    await drop(page, VBS);
    await page.click('#btn-close');
    let s = await state(page);
    expect(s.closed).toBe(true);
    expect(s.entries).toHaveLength(2);
    await expect(page.locator('#drop-zone')).toBeVisible();

    await pick(page, 'example.vbs');
    expect((await state(page)).shown).toBe('example.vbs');
    // The restored view replaces the landing page; they never show together.
    await expect(page.locator('#drop-zone')).toBeHidden();
    await expect(page.locator('#page-container > *')).toHaveCount(1);

    await openMenu(page);
    await page.locator('.ws-tile', { hasText: 'example.vbs' }).locator('.ws-tile-remove').click();
    s = await state(page);
    expect(s.entries.map(e => e.name)).toEqual(['phishing-example.eml']);
    expect(s.closed).toBe(true);

    await page.locator('.ws-clear').click();
    expect((await state(page)).entries).toHaveLength(0);
    await expect(page.locator('#ws-switcher')).toBeHidden();
  });

  test('only the most recent hidden views keep a snapshot; older ones re-render', async ({ page }) => {
    for (const f of [EML, VBS, JS, CMD, PS1]) await drop(page, f);
    const s = await state(page);
    expect(s.entries).toHaveLength(5);
    expect(s.entries.filter(e => e.live).map(e => e.name))
      .toEqual(['example.vbs', 'example.js', 'example.cmd']);

    await pick(page, 'phishing-example.eml');
    expect((await state(page)).shown).toBe('phishing-example.eml');
    expect(await page.evaluate(() => (window as any).app.findings.interestingStrings.length)).toBeGreaterThan(0);
  });

  test('a multi-file drop is a list, not an entry; files opened from it join the workspace', async ({ page }) => {
    const shownName = () => page.evaluate(() => (window as any).app._fileMeta && (window as any).app._fileMeta.name);
    await drop(page, VBS, JS, CMD);
    await page.waitForFunction(() => {
      const m = (window as any).app._fileMeta;
      return m && m.name === 'Dropped files (3)';
    });
    await settle(page);
    expect((await state(page)).entries).toHaveLength(0);

    // Open a file the way an analyst does: double-click its row.
    await page.locator('#page-container .arch-tree-file', { hasText: 'example.js' }).dblclick();
    await settle(page);
    let s = await state(page);
    expect(s.entries.map(e => e.name)).toEqual(['example.js']);
    expect(s.shown).toBe('example.js');
    await expect(page.locator('#breadcrumbs')).toContainText('Dropped files (3)');

    // Back to the list through the breadcrumb: no workspace entry is shown.
    await page.locator('#breadcrumbs .crumb', { hasText: 'Dropped files (3)' }).click();
    await settle(page);
    expect(await shownName()).toBe('Dropped files (3)');
    expect((await state(page)).closed).toBe(true);

    // Opening the same file again shows its entry instead of adding another.
    await page.locator('#page-container .arch-tree-file', { hasText: 'example.js' }).dblclick();
    await settle(page);
    s = await state(page);
    expect(s.entries).toHaveLength(1);
    expect(s.shown).toBe('example.js');

    // Dropping the same files again does not add anything either.
    await drop(page, VBS, JS, CMD);
    await page.waitForFunction(() => (window as any).app._fileMeta?.name === 'Dropped files (3)');
    await settle(page);
    expect((await state(page)).entries.map(e => e.name)).toEqual(['example.js']);
  });

  test('a drilled-in view keeps its parent frames when another drop takes over', async ({ page }) => {
    await page.evaluate(async () => {
      const zip = new (window as any).JSZip();
      zip.file('note.txt', 'hello https://example.invalid/x');
      const u8 = await zip.generateAsync({ type: 'uint8array' });
      const dt = new DataTransfer();
      dt.items.add(new File([u8], 'outer.zip', { lastModified: 1 }));
      for (const t of ['dragenter', 'dragover', 'drop']) {
        window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
      }
      await new Promise(r => setTimeout(r, 0));
      await (window as any).__loupeTest.waitForIdle();
      const a = (window as any).app;
      a.openInnerFile(new File(['hello https://example.invalid/x'], 'note.txt', { lastModified: 2 }), a.currentResult.buffer, {});
    });
    await settle(page);
    expect(await page.evaluate(() => (window as any).app._navStack.length)).toBe(1);

    await drop(page, VBS, JS);
    await pick(page, 'outer.zip');
    expect(await page.evaluate(() => (window as any).app._navStack.length)).toBe(1);
    expect((await state(page)).shown).toBe('note.txt');
  });

  test('a CSV drilled out of an archive stays under the archive tile', async ({ page }) => {
    // Build a zip holding a CSV in the page (JSZip ships in the bundle),
    // drop it, then drill into the CSV the way the archive tree does.
    await page.evaluate(async (csv) => {
      const zip = new (window as any).JSZip();
      zip.file('inner.csv', csv);
      const u8 = await zip.generateAsync({ type: 'uint8array' });
      const dt = new DataTransfer();
      dt.items.add(new File([u8], 'bundle.zip', { lastModified: 1 }));
      for (const t of ['dragenter', 'dragover', 'drop']) {
        window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
      }
      await new Promise(r => setTimeout(r, 0));
      await (window as any).__loupeTest.waitForIdle();
      const a = (window as any).app;
      a.openInnerFile(new File([csv], 'inner.csv', { lastModified: 2 }), a.currentResult.buffer, {});
    }, fs.readFileSync(path.join(REPO_ROOT, CSV), 'utf8'));
    await settle(page);

    let s = await state(page);
    expect(s.timeline).toBe(true);
    expect(s.entries).toEqual([{ name: 'bundle.zip', kind: 'file', live: false }]);

    await drop(page, EML);
    await pick(page, 'bundle.zip');
    s = await state(page);
    expect(s.active).toBe('bundle.zip');
    expect(s.timeline).toBe(true);
    expect(s.entries.map(e => e.kind)).toEqual(['file', 'file']);
    expect(await page.evaluate(() => (window as any).app._navStack.length)).toBe(1);
    await expect(page.locator('#breadcrumbs')).toContainText('bundle.zip');
    await expect(page.locator('#breadcrumbs')).toContainText('inner.csv');

    // Back to the archive through the breadcrumb.
    await page.evaluate(() => (window as any).app._navJumpTo(0));
    await settle(page);
    s = await state(page);
    expect(s.timeline).toBe(false);
    expect(s.shown).toBe('bundle.zip');
  });

  test('a timeline round-trips through the menu, and a log dropped on it merges', async ({ page }) => {
    await drop(page, CSV);
    let s = await state(page);
    expect(s.timeline).toBe(true);
    expect(s.entries[0].kind).toBe('timeline');

    await drop(page, LOG);
    s = await state(page);
    expect(s.entries).toHaveLength(1);
    expect(await page.evaluate(() => (window as any).app._timelineCurrent._sources.length)).toBe(2);

    await drop(page, EML);
    s = await state(page);
    expect(s.timeline).toBe(false);
    expect(s.entries.map(e => e.kind)).toEqual(['timeline', 'file']);

    await pick(page, 'json-example.csv');
    s = await state(page);
    expect(s.timeline).toBe(true);
    expect(s.active).toBe('json-example.csv');
    await page.waitForFunction(() => {
      const v = (window as any).app._timelineCurrent;
      return v && v._sources && v._sources.length === 2;
    });
  });
});
