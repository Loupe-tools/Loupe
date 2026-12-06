// ════════════════════════════════════════════════════════════════════════════
// csp-script-hash.spec.ts — `script-src` is the SHA-256 of the page's own
// script elements, with no 'unsafe-inline' (scripts/build/csp.py).
//
//   • In the page as the browser parsed it, every <script> element's text
//     (the text/plain lazy slots too) hashes to a source `script-src`
//     lists, and `script-src` lists nothing else.
//   • Markup written into the page (an inline handler, a `javascript:`
//     URL, a script element with other text, an `srcdoc` frame) does not
//     run: the browser reports a violation instead.
//   • The release bundle (`docs/index.html`, no test API) opened over
//     file:// opens a PDF, a workbook and a script file: the lazy slots
//     (pdf.js and its worker, SheetJS, highlight.js) compile under the
//     hashes, and workers start.
//
// `page.evaluate` is not subject to the page's CSP, but what it writes
// is: a handler compiled from markup, a script element it inserts.
// The release bundle is built by `python make.py build` (and by
// scripts/run_tests_e2e.py when it is older than src/).
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import type { Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, REPO_ROOT } from '../helpers/playwright-helpers';

const RELEASE_BUNDLE = path.join(REPO_ROOT, 'docs', 'index.html');

type Violation = { directive: string; sample: string; blocked: string };

/** Record every CSP violation the page reports, from the first script on. */
async function watchViolations(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const w = window as unknown as { __cspViolations: Violation[] };
    w.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      w.__cspViolations.push({ directive: e.effectiveDirective, sample: e.sample, blocked: e.blockedURI });
    });
  });
}

async function scriptViolations(page: Page): Promise<Violation[]> {
  return page.evaluate(() => (window as unknown as { __cspViolations: Violation[] }).__cspViolations
    .filter((v) => v.directive.startsWith('script-src')));
}

/** Hash each script element's text in the page, and read `script-src`. */
async function pageHashes(page: Page): Promise<{ scriptSrc: string[]; hashes: string[]; secure: boolean }> {
  return page.evaluate(async () => {
    const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    const csp = meta ? meta.getAttribute('content') || '' : '';
    const dir = csp.split(';').map((d) => d.trim()).find((d) => d.startsWith('script-src ')) || '';
    const scriptSrc = dir.split(/\s+/).slice(1);
    const hashes: string[] = [];
    if (!globalThis.crypto || !crypto.subtle) return { scriptSrc, hashes, secure: false };
    for (const s of Array.from(document.scripts)) {
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s.textContent || '')));
      let bin = '';
      for (let i = 0; i < digest.length; i++) bin += String.fromCharCode(digest[i]);
      hashes.push("'sha256-" + btoa(bin) + "'");
    }
    return { scriptSrc, hashes, secure: true };
  });
}

async function expectHashesMatch(page: Page): Promise<void> {
  const { scriptSrc, hashes, secure } = await pageHashes(page);
  expect(secure, 'crypto.subtle in the page').toBe(true);
  expect(scriptSrc.length).toBeGreaterThan(0);
  expect(scriptSrc).not.toContain("'unsafe-inline'");
  for (const s of scriptSrc) expect(s).toMatch(/^'sha256-[A-Za-z0-9+/]{43}='$/);
  expect(hashes.length).toBeGreaterThanOrEqual(16);
  // Every element is allowed, and every listed hash is an element's.
  expect([...new Set(hashes)].sort()).toEqual([...scriptSrc].sort());
}

/** Write markup that would run script into the page; return what ran. */
async function injectMarkup(page: Page): Promise<string[]> {
  await page.evaluate(() => {
    const w = window as unknown as { __cspPwn: string[] };
    w.__cspPwn = [];
    const host = document.createElement('div');
    host.id = 'csp-canary-host';
    host.innerHTML =
      '<img id="csp-canary-img" src="x" onerror="window.__cspPwn.push(\'img onerror\')">'
      + '<details id="csp-canary-details" open ontoggle="window.__cspPwn.push(\'details ontoggle\')"><summary>x</summary></details>'
      + '<a id="csp-canary-a" href="javascript:window.__cspPwn.push(\'javascript: url\')">x</a>'
      + '<iframe id="csp-canary-frame" srcdoc="<script>parent.__cspPwn.push(\'srcdoc\')</script>"></iframe>';
    document.body.appendChild(host);
    const s = document.createElement('script');
    s.textContent = 'window.__cspPwn.push("script element")';
    document.head.appendChild(s);
    (document.getElementById('csp-canary-a') as HTMLAnchorElement).click();
  });
  // The image error, the frame load and the click are asynchronous.
  await page.waitForTimeout(750);
  return page.evaluate(() => {
    const out = (window as unknown as { __cspPwn: string[] }).__cspPwn.slice();
    document.getElementById('csp-canary-host')?.remove();
    return out;
  });
}

async function expectMarkupDoesNotRun(page: Page): Promise<void> {
  const before = (await scriptViolations(page)).length;
  const ran = await injectMarkup(page);
  expect(ran).toEqual([]);
  // The elements exist; the browser refused their script.
  const after = await scriptViolations(page);
  const directives = after.slice(before).map((v) => v.directive);
  expect(directives).toContain('script-src-attr');   // the img handler
  expect(directives).toContain('script-src-elem');   // the inserted script element
}

test.describe('script-src by hash: test bundle', () => {
  test('every script element is listed, and nothing else', async ({ page }) => {
    await watchViolations(page);
    await gotoBundle(page);
    await expectHashesMatch(page);
    expect(await scriptViolations(page)).toEqual([]);
  });

  test('markup written through innerHTML does not run', async ({ page }) => {
    await watchViolations(page);
    await gotoBundle(page);
    await expectMarkupDoesNotRun(page);
  });
});

test.describe('script-src by hash: release bundle over file://', () => {
  test.describe.configure({ mode: 'serial' });

  test('opens a PDF, a workbook and a script file; lazy slots compile, workers start', async ({ page }) => {
    test.setTimeout(120_000);
    expect(fs.existsSync(RELEASE_BUNDLE), 'docs/index.html (python make.py build)').toBe(true);
    const errors: string[] = [];
    const refused: string[] = [];
    const workers: string[] = [];
    page.on('pageerror', (e) => errors.push(String(e)));
    page.on('console', (m) => {
      if (/Content Security Policy|Refused to/i.test(m.text())) refused.push(m.text().slice(0, 300));
    });
    page.on('worker', (w) => workers.push(w.url()));
    await watchViolations(page);
    await page.goto('file://' + RELEASE_BUNDLE);
    // The release bundle carries no test API.
    expect(await page.evaluate(() => typeof (window as unknown as { __loupeTest?: unknown }).__loupeTest)).toBe('undefined');
    await page.waitForFunction(() => !!(window as unknown as { app?: unknown }).app);

    // Hash the slots before any of them is emptied by LoupeLazy.
    await expectHashesMatch(page);

    const input = page.locator('input[type="file"]').first();
    const open = async (rel: string) => input.setInputFiles(path.join(REPO_ROOT, rel));
    const state = () => page.evaluate(() => {
      const g = globalThis as unknown as Record<string, unknown>;
      const slot = (id: string) => { const el = document.getElementById('loupe-lazy-' + id); return el ? el.textContent!.length : -1; };
      return {
        pdfjs: typeof g.pdfjsLib !== 'undefined', pdfWorker: typeof g.pdfjsWorker !== 'undefined',
        xlsx: typeof g.XLSX !== 'undefined', hljs: typeof g.hljs !== 'undefined',
        slots: { pdf: slot('pdf'), 'pdf-worker': slot('pdf-worker'), xlsx: slot('xlsx'), hljs: slot('hljs') },
        pdfPages: document.querySelectorAll('.page canvas').length,
        sheets: document.querySelectorAll('.sheet-content').length,
      };
    });

    await open('examples/windows-scripts/example.js');
    await expect.poll(async () => (await state()).hljs, { timeout: 60_000 }).toBe(true);

    await open('examples/pdf/example.pdf');
    await expect.poll(async () => { const s = await state(); return s.pdfjs && s.pdfWorker && s.pdfPages > 0; },
      { timeout: 60_000 }).toBe(true);

    await open('examples/office/example.xlsx');
    await expect.poll(async () => { const s = await state(); return s.xlsx && s.sheets > 0; },
      { timeout: 60_000 }).toBe(true);

    const s = await state();
    // Each slot was used: LoupeLazy empties it when it injects its text.
    expect(s.slots).toEqual({ pdf: 0, 'pdf-worker': 0, xlsx: 0, hljs: 0 });
    expect(workers.length, 'workers started').toBeGreaterThan(0);
    expect(await scriptViolations(page)).toEqual([]);
    expect(refused).toEqual([]);
    expect(errors).toEqual([]);

    // And markup written into the release page does not run either.
    await expectMarkupDoesNotRun(page);
  });
});
