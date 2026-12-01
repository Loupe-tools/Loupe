// ════════════════════════════════════════════════════════════════════════════
// timeline-grid-reorder.spec.ts — dragging a column header reorders the
// Timeline grid.
//
// The grid keeps two index spaces: a column's REAL index (its position in
// the data, stamped on every cell as `data-col`, and what filters, the
// drawer and the right-click menu key on) and its DISPLAY position. A
// drag changes only the display order. These tests drive the real HTML5
// drag events on the header cells and check that:
//   • header and rows move together, and `data-col` still names the data;
//   • the order is saved per file and comes back when the file is reopened;
//   • a column added afterwards (Extract) lands at the end, not in the
//     middle of the user's order.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import { gotoBundle } from '../helpers/playwright-helpers';

// Plain words only: nothing here for the auto-extract or GeoIP passes to
// turn into extra columns behind the test's back.
const CSV = [
  'Timestamp,User,Action,Detail',
  '2026-01-05T10:00:00Z,alice,login,first',
  '2026-01-05T10:01:00Z,bob,logout,second',
  '2026-01-05T10:02:00Z,carol,login,third',
].join('\n') + '\n';

async function openCsv(page: Page): Promise<void> {
  // A fixed mtime: the saved order is keyed on name, size and mtime, so
  // reopening "the same file" must present the same three.
  await page.evaluate(async (csv) => {
    const file = new File([csv], 'reorder.csv', { lastModified: 1 });
    await (window as any).__loupeTest.loadFile(file);
  }, CSV);
  await page.waitForSelector('.tl-grid .grid-header-cell[data-col="3"]');
  await page.waitForSelector('.tl-grid .grid-row .grid-cell[data-col="3"]');
}

// Column names left to right, and the first data row in the same order.
async function shown(page: Page) {
  return page.locator('.tl-grid').first().evaluate((grid) => {
    const heads = Array.from(grid.querySelectorAll('.grid-header-cell[data-col]')) as HTMLElement[];
    const row = grid.querySelector('.grid-row');
    const cells = row ? Array.from(row.querySelectorAll('.grid-cell[data-col]')) as HTMLElement[] : [];
    const label = (h: HTMLElement) => (h.querySelector('.grid-header-label') || h).textContent!.trim();
    return {
      names: heads.map(label),
      headCols: heads.map(h => h.dataset.col),
      rowCols: cells.map(c => c.dataset.col),
      rowText: cells.map(c => c.textContent!.trim()),
    };
  });
}

// The header is rebuilt at once; the rows follow on the next frame. Wait
// until both show the same order, then return it.
async function settled(page: Page) {
  await expect.poll(async () => {
    const s = await shown(page);
    return s.rowCols.length > 0 && s.rowCols.join() === s.headCols.join();
  }).toBe(true);
  return shown(page);
}

// Drag the header of real column `from` onto the left or right half of
// the header of real column `to`.
async function dragHeader(page: Page, from: number, to: number, side: 'before' | 'after') {
  await page.locator('.tl-grid').first().evaluate((grid, { from, to, side }) => {
    const src = grid.querySelector(`.grid-header-cell[data-col="${from}"]`) as HTMLElement;
    const dst = grid.querySelector(`.grid-header-cell[data-col="${to}"]`) as HTMLElement;
    const r = dst.getBoundingClientRect();
    const x = side === 'before' ? r.left + 2 : r.right - 2;
    const y = r.top + r.height / 2;
    const dt = new DataTransfer();
    const fire = (el: HTMLElement, type: string) => el.dispatchEvent(
      new DragEvent(type, { bubbles: true, cancelable: true, dataTransfer: dt, clientX: x, clientY: y }));
    src.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }));
    fire(src, 'dragstart');
    fire(dst, 'dragover');
    fire(dst, 'drop');
    fire(src, 'dragend');
  }, { from, to, side });
}

test.describe('Timeline grid column reorder', () => {
  test.beforeEach(async ({ page }) => {
    await gotoBundle(page);
    await openCsv(page);
  });

  test('a header drag moves the column in the header and in every row', async ({ page }) => {
    const before = await settled(page);
    expect(before.names.slice(0, 4)).toEqual(['Timestamp', 'User', 'Action', 'Detail']);
    expect(before.headCols.slice(0, 4)).toEqual(['0', '1', '2', '3']);

    // Detail (3) to the left of User (1).
    await dragHeader(page, 3, 1, 'before');
    const after = await settled(page);
    expect(after.names.slice(0, 4)).toEqual(['Timestamp', 'Detail', 'User', 'Action']);
    // `data-col` is still the real index: the data did not move.
    expect(after.headCols.slice(0, 4)).toEqual(['0', '3', '1', '2']);
    expect(after.rowCols.slice(0, 4)).toEqual(['0', '3', '1', '2']);
    expect(after.rowText.slice(1, 4)).toEqual(['first', 'alice', 'login']);

    // Timestamp (0) to the right of Action (2): dropping on the right half.
    await dragHeader(page, 0, 2, 'after');
    expect((await settled(page)).names.slice(0, 4)).toEqual(['Detail', 'User', 'Action', 'Timestamp']);
  });

  test('dropping a column on itself, or a foreign drag, changes nothing', async ({ page }) => {
    await dragHeader(page, 2, 2, 'after');
    expect((await settled(page)).names.slice(0, 4)).toEqual(['Timestamp', 'User', 'Action', 'Detail']);
    // A drag that is not a column (a file, text) is not accepted.
    await page.locator('.tl-grid').first().evaluate((grid) => {
      const dst = grid.querySelector('.grid-header-cell[data-col="1"]') as HTMLElement;
      const dt = new DataTransfer();
      dt.setData('text/plain', '3');
      dst.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt }));
    });
    expect((await settled(page)).names.slice(0, 4)).toEqual(['Timestamp', 'User', 'Action', 'Detail']);
  });

  test('the order is saved for the file and restored when it is reopened', async ({ page }) => {
    await dragHeader(page, 3, 0, 'before');
    expect((await settled(page)).names.slice(0, 4)).toEqual(['Detail', 'Timestamp', 'User', 'Action']);

    // Saved by column name, per file.
    const saved = await page.evaluate(() => {
      const raw = localStorage.getItem('loupe_timeline_grid_col_order');
      return raw ? Object.values(JSON.parse(raw)) : [];
    });
    expect(saved).toEqual([['Detail', 'Timestamp', 'User', 'Action']]);

    await openCsv(page);
    const again = await settled(page);
    expect(again.names.slice(0, 4)).toEqual(['Detail', 'Timestamp', 'User', 'Action']);
    expect(again.rowText.slice(0, 2)).toEqual(['first', '2026-01-05T10:00:00Z']);
  });

  test('a column extracted after a reorder is added at the end', async ({ page }) => {
    await dragHeader(page, 3, 0, 'before');
    const added = await page.evaluate(() => {
      const view = (window as any).app._timelineCurrent;
      const n = view.store.rowCount;
      const values = new Array(n);
      for (let i = 0; i < n; i++) values[i] = 'len' + (i + 1);
      view._dataset.addExtractedCol({ name: 'Detail.len', kind: 'regex', sourceCol: 3, values });
      view._rebuildExtractedStateAndRender();
      return view.columns.slice();
    });
    expect(added).toContain('Detail.len');
    await expect(page.locator('.tl-grid .grid-header-cell[data-col="4"]').first()).toBeVisible();
    const after = await settled(page);
    expect(after.names.slice(0, 5)).toEqual(['Detail', 'Timestamp', 'User', 'Action', 'Detail.len']);
    expect(after.rowText[4]).toBe('len1');
  });
});
