// ════════════════════════════════════════════════════════════════════════════
// exe-contents-view.spec.ts — what a program carries, as files inside it
// (src/exe-contents.js), in its view and through its callers.
//
// A PE with a program in its RCDATA shows a "Files inside" card whose row
// the contents scan puts a verdict on; a click opens the carried program,
// Back returns. The same PE inside a ZIP: the ZIP's contents scan reaches
// the carried program one level down, with the verdict the opened file
// gives it. The report names it under the program, as the Node build does
// (tests/unit/node-parity.test.js holds the two reports to each other).
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { gotoBundle, dumpFindings, dumpReport, reportProblems, REPO_ROOT, ReportNode } from '../helpers/playwright-helpers';

const DROPPER = 'examples/pe/rcdata-dropper.exe';

async function drop(page: Page, bytes: Buffer, name: string): Promise<void> {
  const b64 = bytes.toString('base64');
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

// A ZIP of stored members.
function zip(members: Array<[string, Buffer]>): Buffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let off = 0;
  for (const [n, data] of members) {
    const name = Buffer.from(n);
    const crc = zlib.crc32(data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4);
    lh.writeUInt32LE(crc >>> 0, 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(name.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6);
    ch.writeUInt32LE(crc >>> 0, 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(off, 42);
    parts.push(lh, name, data);
    central.push(ch, name);
    off += 30 + name.length + data.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(members.length, 8); end.writeUInt16LE(members.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat(parts.concat([cd, end]));
}

const find = (n: ReportNode, name: string): ReportNode | null => {
  if (n.name === name) return n;
  for (const c of n.children) { const x = find(c, name); if (x) return x; }
  return null;
};

test.describe('What a program carries', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('the Files inside card: the carried program with its verdict, opened and back', async ({ page }) => {
    await drop(page, fs.readFileSync(path.join(REPO_ROOT, DROPPER)), 'rcdata-dropper.exe');
    const files = card(page, /^📦 Files inside \(1\)$/);
    await expect(files).toHaveAttribute('open', '');
    await expect(files).toContainText('PE Executable');
    await scanDone(page);
    const f = await dumpFindings(page);
    expect(f.inner!.items.map(i => i.path)).toEqual(['[resource] RCDATA/1']);
    const opened = f.inner!.items[0].tier;
    const row = files.locator('li.arch-tree-file[data-arch-file-name="1"]');
    await expect(row.locator('> .arch-tree-row .inner-chip')).toBeVisible();
    const rep = await dumpReport(page);
    expect(await reportProblems(page, rep!)).toEqual([]);
    const node = find(rep!.root, '1');
    expect(node && node.format && node.format.id).toBe('pe');
    expect(rep!.root.facts.some(g => g.key === 'exe.contents')).toBe(true);

    await row.locator('[data-arch-open]').first().click();
    await page.waitForFunction(() => {
      const r = (window as any).app.currentResult;
      return !!(r && r.dispatchId === 'pe' && (window as any).app._navStack.length === 1);
    });
    await settle(page);
    expect(await page.evaluate(() => (window as any).app.findings.risk)).toBe(opened);
    await page.evaluate(() => (window as any).app._navJumpTo(0));
    await settle(page);
    await expect(card(page, /^📦 Files inside \(1\)$/)).toBeVisible();

    // In a ZIP: the scan reaches the carried program one level down, with
    // the same verdict.
    await drop(page, zip([['tools/rcdata-dropper.exe', fs.readFileSync(path.join(REPO_ROOT, DROPPER))]]), 'bundle.zip');
    await scanDone(page);
    const z = await dumpReport(page);
    const exe = find(z!.root, 'rcdata-dropper.exe');
    expect(exe).toBeTruthy();
    const inner = exe!.children.find(c => c.name === '1');
    expect(inner && inner.severity).toBe(opened);
    expect(exe!.severity).toBe(rep!.root.severity);
  });
});
