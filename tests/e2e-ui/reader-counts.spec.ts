// ════════════════════════════════════════════════════════════════════════════
// reader-counts.spec.ts — hostile files for the readers that count, in the
// page.
//
// The `.ppt` record walk, the binary plist reader, the e-mail MIME walk and
// the `.reg` reader run on the page's thread (the view as well as the
// analysis), where no timer can interrupt them: their own counts are the
// only bound. Each file here, built by tests/helpers/reader-counts-builders.js
// (inert, `.invalid` hosts), used to freeze the tab for seconds to forever
// or crash it. Each must load and finish its contents scan with no long
// pause of the page's thread (a 50 ms heartbeat's longest gap) and say what
// it did not read. The times are printed (LOUPE_READER_TIMES=1).
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as path from 'node:path';
import { gotoBundle, dumpFindings, REPO_ROOT } from '../helpers/playwright-helpers';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const B = require(path.join(REPO_ROOT, 'tests/helpers/reader-counts-builders.js'));
const LOG = !!process.env.LOUPE_READER_TIMES;
// The page's thread is never held this long (the goal is under 1 s; the
// margin is for a loaded machine). Before these counts: from 2 s to never.
const MAX_GAP_MS = 5_000;

async function settle(page: Page): Promise<void> {
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._timelineLoadInFlight && !a._openInnerFileInFlight
      && document.getElementById('loading')!.classList.contains('hidden');
  }, null, { timeout: 120_000 });
  await page.evaluate(() => (window as any).__loupeTest.waitForIdle());
}

// Drop the bytes, wait for the view and the contents scan; the time it
// took and the longest gap of a 50 ms heartbeat meanwhile.
async function load(page: Page, bytes: Uint8Array, name: string): Promise<{ ms: number, gap: number }> {
  const b64 = Buffer.from(bytes).toString('base64');
  await page.evaluate(() => {
    const w = window as any;
    w.__hb = { last: performance.now(), max: 0 };
    w.__hbTimer = setInterval(() => {
      const t = performance.now();
      if (t - w.__hb.last > w.__hb.max) w.__hb.max = t - w.__hb.last;
      w.__hb.last = t;
    }, 50);
  });
  const t0 = Date.now();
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
  }, { b64, name });
  await settle(page);
  await page.waitForFunction(() => {
    const f = (window as any).app.findings;
    return !!f && (!f.inner || f.inner.state === 'done');
  }, null, { timeout: 120_000 });
  const ms = Date.now() - t0;
  const gap = await page.evaluate(() => {
    const w = window as any;
    clearInterval(w.__hbTimer);
    return Math.round(w.__hb.max);
  });
  if (LOG) console.log(`[reader-counts] ${name}: ${(bytes.length / 1024).toFixed(0)} KB, ${ms} ms, longest gap ${gap} ms`);
  return { ms, gap };
}

const said = async (page: Page): Promise<string> => JSON.stringify((await dumpFindings(page)).iocs);

test.describe('Hostile files for the readers that count, in the page', () => {
  test.describe.configure({ timeout: 240_000 });
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('.reg with 100,000 keys: listed to 2,000, the rest counted, said', async ({ page }) => {
    const { gap } = await load(page, B.regKeys(100_000), 'settings.reg');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    expect(await said(page)).toContain('98,000 more keys not listed (the listing stops at 2,000)');
    await expect(page.locator('#page-container .plaintext-virtual')).toBeVisible();
    await expect(page.locator('#page-container .plaintext-info').first()).toContainText('100000 key(s)');
  });

  test('binary plist whose array claims 2^38 items: read to its bytes, damage said', async ({ page }) => {
    const { gap } = await load(page, B.bplistArrayLying(100), 'Info.plist');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    expect(await said(page)).toContain('the property list is damaged: part of it was not read');
  });

  test('binary plist of 30 arrays that each hold the next twice: listed within its budget, said', async ({ page }) => {
    const { gap } = await load(page, B.bplistSharedRefs(30), 'Info.plist');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    expect(await said(page)).toContain('the property list was read only in part');
    await expect(page.locator('#page-container .plist-tree')).toBeVisible();
  });

  test('binary plist of 999,999 strings in one array: read, the tree view draws 10,000 nodes', async ({ page }) => {
    const { gap } = await load(page, B.bplistArray(999_999), 'Big.plist');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    await expect(page.locator('#page-container .plist-tree')).toContainText('more not shown (the tree view shows 10,000 nodes)');
    expect(await page.locator('#page-container .plist-tree .plist-leaf').count()).toBeLessThanOrEqual(10_001);
  });

  test('a ZIP holding that plist: the member says it was read in part', async ({ page }) => {
    const { gap } = await load(page, B.zipStored([['Info.plist', B.bplistSharedRefs(30)]]), 'holder.zip');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    const f = await dumpFindings(page);
    expect(f.inner!.items.map((i: any) => i.path)).toEqual(['Info.plist']);
    expect(f.inner!.items[0].status).toBe('done');
  });

  test('e-mail with MIME parts nested 100,000 deep: the walk stops at its clock, or the stack, and says so', async ({ page }) => {
    const { gap } = await load(page, B.emlMimeDepth(100_000), 'message.eml');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    // Which comes first depends on the machine; the clock's row is tested
    // with a clock of the test's own (reader-counts.test.js).
    expect(await said(page)).toMatch(/the MIME walk ran out of time|the message could not be read in full/);
  });

  test('e-mail with 100,000 attachments: 2,000 listed, every one checked, said', async ({ page }) => {
    const { gap } = await load(page, B.emlAttachments(100_000), 'attachments.eml');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    expect(await said(page)).toContain('attachments that hold bytes are listed up to 2,000; 98,000 more were not listed or analysed');
  });

  test('e-mail with 2,000 attachments before a program: the program still rates it high', async ({ page }) => {
    const { gap } = await load(page, B.emlCapThenProgram(2_000, 'update.exe'), 'invoice.eml');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    const f = await dumpFindings(page);
    expect(f.verdict!.tier).toBe('high');
    expect(await said(page)).toContain('1 more was not listed or analysed, but each was checked');
  });

  test('e-mail with 2,000 attachments that hold no bytes before a program: it is listed and opened', async ({ page }) => {
    const { gap } = await load(page, B.emlEmptyThen(2_000, [B.emlAtt('update.exe', 'MZ')], true), 'empty.eml');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    const f = await dumpFindings(page);
    expect(f.verdict!.tier).toBe('high');
    expect(f.inner!.items.map((i: any) => i.path)).toEqual(['update.exe']);
  });

  test('binary plist with 30,000 DYLD_ variables: the card and the warnings stop at 1,000, said', async ({ page }) => {
    const { gap } = await load(page, B.bplistEnv(30_000, 'DYLD_X', true), 'com.example.agent.plist');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    const view = page.locator('#page-container');
    await expect(view).toContainText('29,001 more not shown (the card shows 1,000; the tree below has them)');
    await expect(view).toContainText('29,000 more DYLD environment variables (the list shows 1,000)');
    expect(await page.locator('#page-container .plist-persistence-card tr').count()).toBeLessThanOrEqual(1_010);
    expect(await page.locator('#page-container .zip-warning').count()).toBeLessThanOrEqual(1_010);
  });

  test('binary plist whose 3,000 keys name one 64 KiB data object: a key is its preview, the page does not stall', async ({ page }) => {
    const { gap } = await load(page, B.bplistDataKey(65536, 3000), 'prefs.plist');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    const key = page.locator('#page-container .plist-tree .plist-key').first();
    await expect(key).toHaveText('<data> ' + 'QUFB'.repeat(20) + '\u2026 (65536 bytes)');
  });

  test('.ppt whose embedded objects inflate to gigabytes: stopped at the cap, said', async ({ page }) => {
    const { gap } = await load(page, B.pptZlibBomb(5, 40, true), 'deck.ppt');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    expect(await said(page)).toContain('embedded objects of the presentation were not read');
  });

  test('.ppt with a record that runs past its stream: the view and the analysis say the text after it was not read', async ({ page }) => {
    const { gap } = await load(page, B.pptRecordPastStream(), 'cut.ppt');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    await expect(page.locator('#page-container')).toContainText('The text after it was not read.');
    expect(await said(page)).toContain('a record runs past the end of its PowerPoint Document stream');
  });

  test('.ppt whose record length read signed goes back: the slide text is shown', async ({ page }) => {
    const { gap } = await load(page, B.pptBackwardsRecord(), 'slides.ppt');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    await expect(page.locator('#page-container .ppt-slide-content')).toContainText('Slide text before the record');
  });

  test('.ppt of 200,000 one-character text records: 10,000 drawn, the rest counted', async ({ page }) => {
    const { gap } = await load(page, B.pptManyTexts(200_000), 'many.ppt');
    expect(gap).toBeLessThan(MAX_GAP_MS);
    await expect(page.locator('#page-container')).toContainText('190,000 more text blocks not shown (the view shows 10,000)');
    expect(await page.locator('#page-container .ppt-slide-content p').count()).toBe(10_000);
  });
});
