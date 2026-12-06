// ════════════════════════════════════════════════════════════════════════════
// binary-markup-names.spec.ts — names from a PE, ELF or Mach-O are text.
//
// The binary views show names the program carries in their tables:
// resource types and names, the .NET metadata version, section, symbol and
// library names. Each name here is HTML (tests/helpers/markup-binaries.js,
// `markup()`): written as markup it would make an element with an id
// `loupe-markup-<n>` and an <img> whose error handler sets
// `window.__loupeMarkupRan`. The page must show the characters, and no
// element or handler may come from them. Two of the files are fixtures
// (examples/pe/markup-*.exe, scripts/misc/generate_markup_name_examples.js);
// the others are built here.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { useSharedBundlePage, REPO_ROOT } from '../helpers/playwright-helpers';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const M = require(path.join(REPO_ROOT, 'tests/helpers/markup-binaries.js'));

async function open(page: Page, name: string, bytes: Uint8Array): Promise<void> {
  const b64 = Buffer.from(bytes).toString('base64');
  await page.evaluate(async ({ b64, name }) => {
    const w = window as any;
    delete w.__loupeMarkupRan;
    const bin = atob(b64);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    await w.__loupeTest.loadBytes(name, u8);
    // Every card open, as a reader would; then time for an <img> to fail.
    for (const d of Array.from(document.querySelectorAll('#page-container details'))) (d as HTMLDetailsElement).open = true;
    await new Promise(r => setTimeout(r, 400));
  }, { b64, name });
}

// No element and no handler from the names, anywhere in the page.
async function expectInert(page: Page): Promise<void> {
  const r = await page.evaluate(() => ({
    ids: Array.from(document.querySelectorAll('[id^="loupe-markup-"]')).map(e => e.id),
    handlers: document.querySelectorAll('[onerror]').length,
    ran: (window as any).__loupeMarkupRan,
  }));
  expect(r.ids).toEqual([]);
  expect(r.handlers).toBe(0);
  expect(r.ran).toBeUndefined();
}

// The table cells of the view (the binary view's own tables only).
async function cells(page: Page): Promise<string[]> {
  return page.evaluate(() => Array.from(document.querySelectorAll('#page-container .pe-view td, #page-container .elf-view td, #page-container .macho-view td'))
    .map(td => td.textContent || ''));
}

test.describe('binary views show names from the file as text', () => {
  const ctx = useSharedBundlePage();
  const errors: string[] = [];
  test.beforeAll(() => { ctx.page.on('pageerror', e => errors.push(e.message)); });
  test.beforeEach(() => { errors.length = 0; });
  test.afterEach(() => { expect(errors).toEqual([]); });

  test('PE resource type and resource names', async () => {
    const rel = 'examples/pe/markup-resource-names.exe';
    await open(ctx.page, path.basename(rel), fs.readFileSync(path.join(REPO_ROOT, rel)));
    await expectInert(ctx.page);
    const c = await cells(ctx.page);
    expect(c).toContain(M.markup(1, 'TYPE'));
    expect(c).toContain(M.markup(2, 'NAME'));
    expect(c).toContain(M.markup(3, 'RCDATA'));
  });

  test('.NET metadata version string', async () => {
    const rel = 'examples/pe/markup-dotnet-version.exe';
    await open(ctx.page, path.basename(rel), fs.readFileSync(path.join(REPO_ROOT, rel)));
    await expectInert(ctx.page);
    expect(await cells(ctx.page)).toContain('v4.0.30319' + M.markup(4, 'CLR'));
  });

  test('PE section name in the entry point badge and the section table', async () => {
    // Eight bytes of markup: an <s> element if written as HTML.
    await open(ctx.page, 'section-name.exe', M.pe({ textName: '<s>x</s>' }));
    await expectInert(ctx.page);
    expect(await ctx.page.locator('#page-container .pe-view s').count()).toBe(0);
    const ep = ctx.page.locator('#page-container .pe-view tr', { has: ctx.page.locator('td', { hasText: /^Entry Point$/ }) });
    await expect(ep.locator('.pe-ep-badge')).toHaveText('⚠ in <s>x</s> (not a code section)');
    expect(await cells(ctx.page)).toContain('<s>x</s>');
    // The entropy bar is still drawn.
    expect(await ctx.page.locator('#page-container .pe-view .pe-entropy-bar .pe-entropy-fill').count()).toBe(1);
  });

  test('ELF section, symbol and library names', async () => {
    const bytes = M.elf({
      sections: [M.markup(5, 'SECT')],
      symbols: [M.markup(6, 'SYM'), 'ptrace'],
      imports: [M.markup(7, 'IMP'), 'system'],
      needed: ['libc.so.6', M.markup(8, 'LIB')],
    });
    await open(ctx.page, 'markup.so', bytes);
    await expectInert(ctx.page);
    const c = await cells(ctx.page);
    expect(c).toContain(M.markup(5, 'SECT'));
    expect(c).toContain(M.markup(6, 'SYM'));
    expect(c).toContain(M.markup(7, 'IMP'));
    // A symbol the view flags keeps its marker.
    expect(await ctx.page.locator('#page-container .elf-view .elf-suspicious-sym', { hasText: 'system' }).count()).toBeGreaterThan(0);
  });

  test('Mach-O library and symbol names', async () => {
    const bytes = M.macho({
      dylibs: ['/usr/lib/libSystem.B.dylib', M.markup(9, 'LIB')],
      weakDylibs: [M.markup(10, 'WEAK')],
      symbols: ['_' + M.markup(11, 'SYM'), '_ptrace'],
      imports: ['_system'],
    });
    await open(ctx.page, 'markup-macho', bytes);
    await expectInert(ctx.page);
    const c = await cells(ctx.page);
    expect(c).toContain(M.markup(9, 'LIB'));
    expect(c).toContain('weak ' + M.markup(10, 'WEAK'));
    expect(c).toContain('_' + M.markup(11, 'SYM'));
    // The weak library keeps its badge.
    await expect(ctx.page.locator('#page-container .macho-view .macho-dylib-type.macho-dylib-weak')).toHaveText('weak');
  });
});
