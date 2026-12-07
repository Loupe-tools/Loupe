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

import * as fs from 'fs';
import * as path from 'path';
import { test, expect, type Page } from '@playwright/test';
import { gotoBundle, REPO_ROOT } from '../helpers/playwright-helpers';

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

// Load `bytes`, scan them with `rule` (its name starts with `Marks_`),
// give the rows to the sidebar and click the row twice (the second paint
// follows a clear). Returns each place's text and, per click, the text
// each painted mark holds (a mark split over text nodes is joined).
async function placesAndMarks(page: Page, name: string, bytes: number[], rule: string) {
  return page.evaluate(async ({ name, bytes, rule }) => {
    type Ref = { type: string; _yaraRuleName?: string; _yaraMatches?: { offset: number; length: number }[]; _currentMatchIndex?: number };
    const w = window as unknown as {
      app: {
        currentResult: { yaraBuffer: ArrayBuffer | null; buffer: ArrayBuffer | null; yaraText: unknown; formatTag: string; dispatchId: string };
        findings: { externalRefs: Ref[] };
        _updateSidebarWithYara(results: unknown[]): void;
        _navigateToFinding(ref: Ref, row: HTMLElement): void;
        _clearMatchHighlight(): void;
      };
      __loupeTest: { loadBytes(n: string, b: Uint8Array): Promise<unknown>; waitForIdle(): Promise<void> };
    };
    await w.__loupeTest.loadBytes(name, Uint8Array.from(bytes));
    await w.__loupeTest.waitForIdle();
    const app = w.app;
    const cr = app.currentResult;
    const pc = document.getElementById('page-container') as HTMLElement;
    const text = (pc.firstElementChild as unknown as { _rawText?: string })._rawText || '';
    const { rules, errors } = YaraEngine.parseRules(rule);
    if (errors.length) throw new Error('rule: ' + JSON.stringify(errors));
    const scanned = (cr.yaraBuffer || cr.buffer) as ArrayBuffer;
    const results = YaraEngine.scan(new Uint8Array(scanned), rules, { context: { formatTag: cr.formatTag } });
    app._updateSidebarWithYara(results);
    const ref = app.findings.externalRefs.find(r => !!r._yaraRuleName && r._yaraRuleName.startsWith('Marks_'));
    const matches = (ref && ref._yaraMatches) || [];
    const places = matches.map(m => text.slice(m.offset, m.offset + m.length));
    const clicks: (string | null)[][] = [];
    for (let click = 0; ref && matches.length && click < 2; click++) {
      app._navigateToFinding(ref, document.createElement('tr'));
      let marks: Element[] = [];
      for (let i = 0; i < 40 && !marks.length; i++) {
        await new Promise(r => setTimeout(r, 25));
        marks = [...pc.querySelectorAll('mark.yara-highlight')];
      }
      const byIdx: Record<string, string> = {};
      for (const mk of marks) {
        const k = (mk as HTMLElement).dataset.yaraMatch || '';
        byIdx[k] = (byIdx[k] || '') + mk.textContent;
      }
      clicks.push(matches.map((_, i) => (i in byIdx ? byIdx[i] : null)));
      app._clearMatchHighlight();
    }
    return { dispatch: cr.dispatchId, yaraText: cr.yaraText, scanned: scanned.byteLength, text, places, clicks };
  }, { name, bytes, rule });
}

// The source views set their highlighted lines as markup, and the HTML
// parser drops U+0000: a mark placed by counting the characters of a line
// that holds one landed on other characters. A line that holds U+0000 is
// shown as plain text before marks go on it, so a mark holds what its
// place says, on the first paint and after a clear.
test('YARA marks hold their places\' text when the line holds U+0000', async ({ page }) => {
  await gotoBundle(page);
  const u16 = (s: string) => [0xFF, 0xFE, ...Buffer.from(s, 'utf16le')];
  const wide = (s: string) => '{ ' + [...Buffer.from(s, 'utf16le')].map(b => b.toString(16).padStart(2, '0')).join(' ') + ' }';
  const marks = 'rule Marks_Two {\n  strings:\n    $a = "MARK1"\n    $b = "MARK2"\n  condition:\n    any of them\n}';
  const cases = [
    {
      // UTF-16 read as Latin-1 (not valid UTF-8): a U+0000 after each
      // ASCII character, in the match and before it.
      name: 'utf16.html', dispatch: 'html',
      bytes: u16('<html>\r\n<body>\r\n<script>var u = "http://example.invalid/payload";</script>\r\n</body>\r\n</html>\r\n'),
      rule: 'rule Marks_Wide {\n  strings:\n    $a = ' + wide('example.invalid') + '\n  condition:\n    $a\n}',
      want: ['e\0x\0a\0m\0p\0l\0e\0.\0i\0n\0v\0a\0l\0i\0d\0'],
    },
    {
      name: 'nul.html', dispatch: 'html',
      bytes: [...Buffer.from('<p>\0\0MARK1\0MARK2</p>\r\n<b>MARK1</b>\r\n')],
      rule: marks, want: ['MARK1', 'MARK1', 'MARK2'],
    },
    {
      name: 'nul.svg', dispatch: 'svg',
      bytes: [...Buffer.from('<svg xmlns="http://www.w3.org/2000/svg">\r\n<text>a\0\0MARK1</text>\0MARK2\r\n</svg>\r\n')],
      rule: marks, want: ['MARK1', 'MARK2'],
    },
    {
      // Read as Latin-1, and U+0000 inside the match.
      name: 'nul-latin1.svg', dispatch: 'svg',
      bytes: [...Buffer.from('<svg xmlns="http://www.w3.org/2000/svg">\n<text>'), 0xFF, ...Buffer.from('\0M\0A\0R\0K</text>\n</svg>\n')],
      rule: 'rule Marks_Nul {\n  strings:\n    $a = { 4D 00 41 00 52 00 4B }\n  condition:\n    $a\n}',
      want: ['M\0A\0R\0K'],
    },
    {
      // The plain-text view builds its marked rows as nodes too.
      name: 'nul.txt', dispatch: 'plaintext',
      bytes: [...Buffer.from('hello world\nab\0\0MARK1 \0M\0A\0R\0K\nend\n')],
      rule: 'rule Marks_Txt {\n  strings:\n    $a = "MARK1"\n    $b = { 4D 00 41 00 52 00 4B }\n  condition:\n    any of them\n}',
      want: ['MARK1', 'M\0A\0R\0K'],
    },
  ];
  for (const c of cases) {
    const got = await placesAndMarks(page, c.name, c.bytes, c.rule);
    expect(got.dispatch, c.name).toBe(c.dispatch);
    expect([...got.places].sort(), c.name).toEqual([...c.want].sort());
    expect(got.clicks.length, c.name).toBe(2);
    for (const clickMarks of got.clicks) expect(clickMarks, c.name).toEqual(got.places);
  }
});

// The AppleScript and npm views scan their text followed by an appended
// section (the IOCs found, the lifecycle-hook bodies) and say where the
// text ends: a final lone CR is not paired with the section's first LF.
test('YARA places in the AppleScript and npm views: where the text ends', async ({ page }) => {
  await gotoBundle(page);
  const scpt = await placesAndMarks(page, 'lone-cr.applescript',
    [...Buffer.from('do shell script "curl http://example.invalid/a"\r')],
    'rule Marks_Cr {\n  strings:\n    $a = { 61 22 0D }\n  condition:\n    $a\n}');
  expect(scpt.dispatch).toBe('scpt');
  expect(scpt.places).toEqual(['a"\n']);
  expect(scpt.yaraText).toEqual({ end: 48, latin1: false });
  expect(scpt.scanned).toBeGreaterThan(48);
  expect(scpt.clicks[0][0]).toMatch(/^a"/);

  const tgz = [...fs.readFileSync(path.join(REPO_ROOT, 'examples/npm/malicious-postinstall.tgz'))];
  const npm = await placesAndMarks(page, 'malicious-postinstall.tgz', tgz,
    'rule Marks_Npm {\n  strings:\n    $a = "postinstall"\n  condition:\n    $a\n}');
  expect(npm.dispatch).toBe('npm');
  const t = npm.yaraText as { end: number; latin1: boolean };
  expect(t).toEqual({ end: Buffer.byteLength(npm.text, 'utf8'), latin1: false });
  expect(npm.scanned).toBeGreaterThan(t.end);
  expect(npm.places).toEqual(['postinstall']);
  expect(npm.clicks[0]).toEqual(['postinstall']);
});
