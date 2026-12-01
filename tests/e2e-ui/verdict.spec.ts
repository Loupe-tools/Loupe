// ════════════════════════════════════════════════════════════════════════════
// verdict.spec.ts — one verdict, shown the same everywhere.
//
// The tier is recomputed from the evidence on `findings` whenever it
// changes (`App._updateVerdict` → `Verdict.compute`). These tests cover
// what that buys:
//   • the sidebar banner names what put the tier there;
//   • the binary verdict band, drawn before YARA runs, follows a YARA lift;
//   • dropping the evidence (a rescan without the rule) lowers the tier.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import { gotoBundle, loadFixture, dumpFindings } from '../helpers/playwright-helpers';

// Renderer says low; `PE_Download_Capability` (high) lifts it.
const DLL = 'examples/pe/signed-example.dll';

const banner = (page: Page) => page.locator('#sb-risk-title').innerText();
// The band label is upper-cased by CSS; compare the text content.
const bandTier = async (page: Page) =>
  ((await page.locator('#page-container .bin-triage-tier').textContent()) || '').trim();

test('a YARA lift reaches the banner, the band and the snapshot together', async ({ page }) => {
  await gotoBundle(page);
  const f = await loadFixture(page, DLL);

  expect(f.verdict).not.toBeNull();
  expect(f.verdict!.rendererTier).toBe('low');
  expect(f.verdict!.tier).toBe('high');
  expect(f.risk).toBe('high');
  expect(f.verdict!.drivers.map(d => d.source)).toContain('yara');
  expect(f.verdict!.drivers.every(d => d.severity === 'high' || d.severity === 'critical')).toBe(true);

  expect(await banner(page)).toMatch(/^HIGH RISK — YARA rule \w+/);
  await expect(page.locator('#sb-risk')).toHaveClass(/risk-high/);
  // The tooltip lists every driver.
  expect(await page.locator('#sb-risk').getAttribute('title')).toContain('YARA');

  // The band was drawn from the renderer's evidence alone; it must have
  // been redrawn with the verdict.
  expect(await bandTier(page)).toBe('High risk');
  await page.locator('#page-container .bin-triage-why-summary').click();
  await expect(page.locator('#page-container .bin-triage-why-tbl')).toContainText('YARA rule');
});

test('a rescan that no longer matches lowers the verdict again', async ({ page }) => {
  await gotoBundle(page);
  await loadFixture(page, DLL);
  expect(await bandTier(page)).toBe('High risk');

  // What a manual scan with no matching rule does.
  await page.evaluate(() => (window as any).app._updateSidebarWithYara([]));

  const f = await dumpFindings(page);
  expect(f.risk).toBe('low');
  expect(f.verdict!.drivers).toEqual([]);
  expect(await banner(page)).toBe('No threats detected');
  await expect(page.locator('#sb-risk')).toHaveClass(/risk-low/);
  expect(await bandTier(page)).not.toBe('High risk');
});

test('a document verdict names the finding behind it', async ({ page }) => {
  await gotoBundle(page);
  const f = await loadFixture(page, 'examples/office/example.docm');
  expect(f.verdict!.explained).toBe(true);
  const text = await banner(page);
  expect(text).not.toMatch(/Dangerous content detected|Critical threats detected|Potential risks detected/);
  expect(text).toMatch(/^(CRITICAL|HIGH RISK|MEDIUM RISK) — \S/);
});
