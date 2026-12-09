// ════════════════════════════════════════════════════════════════════════════
// viewer-toolbar.spec.ts — the viewer toolbar in a narrow pane.
//
// The toolbar (Summarize, Export, Scratchpad, the search box and its two
// buttons, the zoom control) is one row where the viewer pane has room for
// it. Where it has not (a 1280 px window with the sidebar open leaves the
// pane under 600 px), it wraps to a second row: no control is drawn over
// another, and none leaves the toolbar's box.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import { gotoBundle, loadFixture } from '../helpers/playwright-helpers';

type Box = { id: string; left: number; top: number; right: number; bottom: number };

/** The toolbar's box and the boxes of the controls a person clicks in it. */
async function boxes(page: Page): Promise<{ bar: Box; items: Box[] }> {
  return page.evaluate(() => {
    const box = (el: Element, id: string) => {
      const r = el.getBoundingClientRect();
      return { id, left: r.left, top: r.top, right: r.right, bottom: r.bottom };
    };
    const bar = document.getElementById('viewer-toolbar')!;
    const ids = ['btn-copy-analysis', 'btn-export', 'btn-scratchpad', 'doc-search', 'doc-search-prev', 'doc-search-next',
      'btn-zoom-out', 'zoom-level', 'btn-zoom-in'];
    return { bar: box(bar, 'viewer-toolbar'), items: ids.map(id => box(document.getElementById(id)!, id)) };
  });
}

const overlap = (a: Box, b: Box) => a.left < b.right - 0.5 && b.left < a.right - 0.5 && a.top < b.bottom - 0.5 && b.top < a.bottom - 0.5;

async function expectNoOverlap(page: Page): Promise<{ bar: Box; items: Box[] }> {
  const { bar, items } = await boxes(page);
  for (const it of items) {
    expect(it.right - it.left, `${it.id} has a width`).toBeGreaterThan(8);
    expect(it.left, `${it.id} starts inside the toolbar`).toBeGreaterThanOrEqual(bar.left - 0.5);
    expect(it.right, `${it.id} ends inside the toolbar`).toBeLessThanOrEqual(bar.right + 0.5);
  }
  for (let i = 0; i < items.length; i++) {
    for (let j = i + 1; j < items.length; j++) {
      expect(overlap(items[i], items[j]), `${items[i].id} and ${items[j].id} overlap`).toBe(false);
    }
  }
  return { bar, items };
}

test('in a narrow viewer pane no toolbar control is drawn over another', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await gotoBundle(page);
  await loadFixture(page, 'examples/windows-scripts/example.vbs');
  await expect(page.locator('#viewer-toolbar')).toBeVisible();
  await expectNoOverlap(page);

  // Narrower still, and with a match count beside the search box.
  await page.setViewportSize({ width: 1024, height: 700 });
  await page.locator('#doc-search').fill('Set');
  await expect(page.locator('#doc-search-count')).not.toBeEmpty();
  await expectNoOverlap(page);
});

test('a wide viewer pane keeps the toolbar on one row', async ({ page }) => {
  await page.setViewportSize({ width: 1900, height: 900 });
  await gotoBundle(page);
  await loadFixture(page, 'examples/windows-scripts/example.vbs');
  const { items } = await expectNoOverlap(page);
  const tops = items.map(b => Math.round((b.top + b.bottom) / 2));
  expect(Math.max(...tops) - Math.min(...tops), 'every control on one row').toBeLessThan(12);
});
