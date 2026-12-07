// ════════════════════════════════════════════════════════════════════════════
// yara-sidebar.spec.ts — Regression for the collapsed Detections section
// during an in-flight YARA scan.
//
// The sidebar already renders a `.sb-yara-loading` row while `_yaraScanInProgress`
// is true, but pre-fix that row could sit inside a closed
// `details[data-sb-section="detections"]` when there were still zero detection
// rows. To the analyst this looked identical to "scan finished with no hits".
//
// This spec loads a clean plaintext file with auto-YARA disabled, stubs the
// manual-scan worker path so the scan stays pending, and asserts:
//   1. Detections expands while the scan is in flight.
//   2. The loading row is visible.
//   3. When the held scan resolves to zero matches, the section collapses again.
//
// We drive the manual scan directly through `app._yaraRunScan()` rather than
// opening the YARA dialog: the dialog widgets are irrelevant to this bug, while
// the sidebar rerender path is the production code we need to pin.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import { gotoBundle } from '../helpers/playwright-helpers';

declare const YaraEngine: {
  parseRules(src: string): { rules: unknown[]; errors: unknown[] };
  scan(buf: Uint8Array, rules: unknown[], opts?: unknown): unknown[];
};

test('Detections expands while YARA is pending and collapses again after zero matches', async ({ page }) => {
  await gotoBundle(page);

  // Seed a benign plaintext load with auto-YARA disabled so the starting
  // sidebar state is the "empty detections" case this regression targets.
  await page.evaluate(async () => {
    type AppShape = {
      _getAllYaraSource: () => string;
    };
    const w = window as unknown as {
      app: AppShape;
      __loupeTest: { loadBytes(name: string, bytes: string): Promise<unknown> };
    };
    const app = w.app;
    if (!app) throw new Error('window.app not ready');
    const originalGetAllYaraSource = app._getAllYaraSource;
    app._getAllYaraSource = () => '';
    try {
      await w.__loupeTest.loadBytes('clean.txt', 'just some harmless prose');
    } finally {
      app._getAllYaraSource = originalGetAllYaraSource;
    }
  });

  const detections = page.locator('details[data-sb-section="detections"]');
  const loading = detections.locator('.sb-yara-loading');
  await expect(detections).toHaveCount(1);
  await expect.poll(async () => (
    detections.evaluate(el => (el as HTMLDetailsElement).open)
  )).toBe(false);

  // Hold the worker result open so `_yaraScanInProgress` stays true long
  // enough for the test to inspect the live sidebar state deterministically.
  await page.evaluate(() => {
    type HeldResult = { results: unknown[]; scanErrors: unknown[] };
    type WorkerManagerShape = {
      workersAvailable?: () => boolean;
      runYara?: (buf: ArrayBuffer, source: string, opts?: unknown) => Promise<HeldResult>;
    };
    type AppShape = {
      _getAllYaraSource: () => string;
      _yaraRunScan: () => void;
    };
    type TestControls = {
      release(out: HeldResult): void;
      restore(): void;
    };
    const w = window as unknown as {
      app: AppShape;
      WorkerManager?: WorkerManagerShape;
      __yaraSidebarTest?: TestControls;
    };
    const app = w.app;
    if (!app || typeof app._yaraRunScan !== 'function') {
      throw new Error('app._yaraRunScan not available');
    }
    const wm = w.WorkerManager || (w.WorkerManager = {});
    const originalGetAllYaraSource = app._getAllYaraSource;
    const originalWorkersAvailable = wm.workersAvailable;
    const originalRunYara = wm.runYara;
    let resolvePending: ((out: HeldResult) => void) | null = null;

    w.__yaraSidebarTest = {
      release(out) {
        if (!resolvePending) throw new Error('No pending held YARA scan');
        const resolve = resolvePending;
        resolvePending = null;
        resolve(out);
      },
      restore() {
        app._getAllYaraSource = originalGetAllYaraSource;
        if (originalWorkersAvailable) wm.workersAvailable = originalWorkersAvailable;
        else delete wm.workersAvailable;
        if (originalRunYara) wm.runYara = originalRunYara;
        else delete wm.runYara;
      },
    };

    app._getAllYaraSource = () => [
      'rule Sidebar_Yara_No_Match',
      '{',
      '  condition:',
      '    false',
      '}',
    ].join('\n');
    wm.workersAvailable = () => true;
    wm.runYara = () => new Promise(resolve => {
      resolvePending = resolve;
    });

    app._yaraRunScan();
  });

  await expect.poll(async () => (
    detections.evaluate(el => (el as HTMLDetailsElement).open)
  )).toBe(true);
  await expect(loading).toBeVisible();

  await page.evaluate(async () => {
    type HeldResult = { results: unknown[]; scanErrors: unknown[] };
    type TestControls = {
      release(out: HeldResult): void;
      restore(): void;
    };
    const w = window as unknown as {
      __loupeTest: { waitForIdle(): Promise<void> };
      __yaraSidebarTest?: TestControls;
    };
    if (!w.__yaraSidebarTest) throw new Error('Held YARA scan controls missing');
    try {
      w.__yaraSidebarTest.release({ results: [], scanErrors: [] });
      await w.__loupeTest.waitForIdle();
    } finally {
      w.__yaraSidebarTest.restore();
      delete w.__yaraSidebarTest;
    }
  });

  await expect.poll(async () => (
    detections.evaluate(el => (el as HTMLDetailsElement).open)
  )).toBe(false);
  await expect(loading).toHaveCount(0);
});

// A match's place in the HTML source view: the HTML renderer scans the
// file's bytes followed by the rendered DOM text, and says how those bytes
// hold the text it shows (`currentResult.yaraText`). Read as Latin-1 (a
// byte that is not UTF-8), C3 83 is two characters; a file that ends in a
// lone CR keeps its last character although the appended section starts
// with an LF.
test('YARA places in an HTML source view: read as Latin-1, and ending in a lone CR', async ({ page }) => {
  await gotoBundle(page);
  const cases = [
    {
      name: 'latin1.html',
      bytes: [...Buffer.from('<p>caf'), 0xC3, 0x83, ...Buffer.from('X evil</p>\n'), 0xFF],
      rule: 'rule Places_Latin1 {\n  strings:\n    $a = "evil"\n  condition:\n    $a\n}',
      want: 'evil',
      latin1: true,
    },
    {
      name: 'lone-cr.html',
      bytes: [...Buffer.from('<p>a</p>\r')],
      rule: 'rule Places_Lone_Cr {\n  strings:\n    $a = { 3C 2F 70 3E 0D }\n  condition:\n    $a\n}',
      want: '</p>\n',
      latin1: false,
    },
    {
      // SVG scans its text encoded as UTF-8, then the URLs it found:
      // read as Latin-1 or not, the walk is UTF-8's.
      name: 'latin1-lone-cr.svg',
      bytes: [...Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><!-- '), 0xC3, 0x83, 0xFF,
        ...Buffer.from(' --><a href="https://example.invalid/x"><text>evil</text></a></svg>\r')],
      rule: 'rule Places_Svg {\n  strings:\n    $a = { 3C 2F 73 76 67 3E 0D }\n  condition:\n    $a\n}',
      want: '</svg>\n',
      latin1: false,
    },
  ];
  for (const c of cases) {
    const got = await page.evaluate(async ({ name, bytes, rule }) => {
      type Ref = { type: string; _yaraRuleName?: string; _yaraMatches?: { offset: number; length: number }[] };
      const w = window as unknown as {
        app: {
          currentResult: { yaraBuffer: ArrayBuffer | null; yaraText: unknown; formatTag: string };
          findings: { externalRefs: Ref[] };
          _updateSidebarWithYara(results: unknown[]): void;
        };
        __loupeTest: { loadBytes(n: string, b: Uint8Array): Promise<unknown>; waitForIdle(): Promise<void> };
      };
      await w.__loupeTest.loadBytes(name, Uint8Array.from(bytes));
      await w.__loupeTest.waitForIdle();
      const app = w.app;
      const cr = app.currentResult;
      const pc = document.getElementById('page-container');
      const text = (pc && pc.firstElementChild as unknown as { _rawText?: string })?._rawText || '';
      const { rules, errors } = YaraEngine.parseRules(rule);
      if (errors.length) throw new Error('rule: ' + JSON.stringify(errors));
      const results = YaraEngine.scan(new Uint8Array(cr.yaraBuffer as ArrayBuffer), rules, { context: { formatTag: cr.formatTag } });
      app._updateSidebarWithYara(results);
      const ref = app.findings.externalRefs.find(r => r._yaraRuleName && r._yaraRuleName.startsWith('Places_'));
      const places = (ref && ref._yaraMatches || []).map(m => text.slice(m.offset, m.offset + m.length));
      return { yaraText: cr.yaraText, scanned: (cr.yaraBuffer as ArrayBuffer).byteLength, places };
    }, c);
    expect(got.places, c.name).toEqual([c.want]);
    const t = got.yaraText as { end: number; latin1: boolean };
    expect(t.latin1, c.name).toBe(c.latin1);
    // The file's bytes, or its text as UTF-8, then an appended section.
    expect(t.end, c.name).toBeLessThan(got.scanned);
  }
});
