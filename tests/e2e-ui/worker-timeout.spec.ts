// ════════════════════════════════════════════════════════════════════════════
// worker-timeout.spec.ts — a worker job stopped at its deadline is reported,
// not run again on the main thread.
//
// `WorkerManager` terminates a job that outlives its deadline and rejects
// with `_watchdogTimeout`. The work is too slow for this file: running the
// same scan on the page's thread would freeze the tab on it. These tests
// stub the worker channels to reject the way a timeout does, and count the
// main-thread runs:
//   • the decoder pass: no main-thread `EncodedContentDetector.scan`, and
//     the analysis says the decoders did not finish (verdict, Summary,
//     report);
//   • a worker that failed (not a timeout) still falls back to this thread;
//   • YARA: the rules are not run here either, and the analysis says so.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import { gotoBundle, dumpReport, loadFixture } from '../helpers/playwright-helpers';

type Incomplete = { what: string; why: string; severity: string };
// Top-level classes of the bundle: global bindings, not window properties.
declare const EncodedContentDetector: { prototype: { scan: (...a: unknown[]) => unknown } };
declare const YaraEngine: { scan: (...a: unknown[]) => unknown };

// Replace `WorkerManager[method]` with one that rejects as a timeout (or
// as a worker error), and count the main-thread decoder / YARA runs.
async function stub(page: Page, method: 'runEncoded' | 'runYara', how: 'timeout' | 'error') {
  await page.evaluate(({ method, how }) => {
    const w = window as unknown as Record<string, any>;
    const wm = w.WorkerManager;
    const counts = { scan: 0, yara: 0 };
    w.__timeoutTest = counts;
    wm[method] = () => {
      const e = new Error(how === 'timeout' ? 'Worker job timed out' : 'worker failed') as Error & Record<string, unknown>;
      if (how === 'timeout') { e._watchdogTimeout = true; e._watchdogTimeoutMs = 60000; }
      return Promise.reject(e);
    };
    const scan = EncodedContentDetector.prototype.scan;
    EncodedContentDetector.prototype.scan = function (this: unknown, ...args: unknown[]) { counts.scan++; return scan.apply(this, args); };
    const yscan = YaraEngine.scan;
    YaraEngine.scan = function (this: unknown, ...args: unknown[]) { counts.yara++; return yscan.apply(this, args); };
  }, { method, how });
}

async function load(page: Page, name: string, text: string) {
  await page.evaluate(async ({ name, text }) => {
    const w = window as unknown as { __loupeTest: { loadBytes(n: string, b: string): Promise<unknown> } };
    await w.__loupeTest.loadBytes(name, text);
  }, { name, text });
  return page.evaluate(() => {
    const w = window as unknown as Record<string, any>;
    return {
      counts: w.__timeoutTest as { scan: number; yara: number },
      incomplete: (w.app.findings.incomplete || []) as Incomplete[],
      encoded: (w.app.findings.encodedContent || []).length as number,
    };
  });
}

const PS = "$s = 'aWV4ICdoZWxsbyc='; iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)))\n";

test('a decoder pass stopped at its deadline is reported, not run on the page', async ({ page }) => {
  await gotoBundle(page);
  await stub(page, 'runEncoded', 'timeout');
  const r = await load(page, 'slow.ps1', PS);

  expect(r.counts.scan).toBe(0);
  expect(r.encoded).toBe(0);
  const notes = r.incomplete.map(x => x.what);
  expect(notes.some(w => /decoders .* did not finish/.test(w))).toBe(true);
  expect(r.incomplete.find(x => /decoders/.test(x.what))!.why).toMatch(/60 s/);

  // The report and the verdict carry it.
  const report = await dumpReport(page);
  expect(JSON.stringify(report)).toContain('did not finish');
});

test('a decoder worker that failed still falls back to the page', async ({ page }) => {
  await gotoBundle(page);
  await stub(page, 'runEncoded', 'error');
  const r = await load(page, 'fails.ps1', PS);

  expect(r.counts.scan).toBeGreaterThan(0);
  expect(r.incomplete.some(x => /decoders/.test(x.what))).toBe(false);
});

test('a YARA scan stopped at its deadline is reported, not run on the page', async ({ page }) => {
  await gotoBundle(page);
  await stub(page, 'runYara', 'timeout');
  const r = await load(page, 'slow.txt', 'just some text, nothing in it\n');

  expect(r.counts.yara).toBe(0);
  await expect.poll(() => page.evaluate(() => {
    const w = window as unknown as Record<string, any>;
    return ((w.app.findings.incomplete || []) as Incomplete[]).map(x => x.what);
  })).toContain('the YARA rules did not finish');
});

test('a member\'s decoder pass stopped at its deadline is reported on the member', async ({ page }) => {
  await gotoBundle(page);
  // The contents scan's channel only (the fourth argument); the archive's
  // own pass runs.
  await page.evaluate(() => {
    const w = window as unknown as Record<string, any>;
    const wm = w.WorkerManager;
    const run = wm.runEncoded;
    const counts = { scan: 0, yara: 0, inner: 0 };
    w.__timeoutTest = counts;
    wm.runEncoded = (...a: unknown[]) => {
      if (a[3] !== true) return run.apply(wm, a);
      counts.inner++;
      const e = new Error('Worker job timed out') as Error & Record<string, unknown>;
      e._watchdogTimeout = true; e._watchdogTimeoutMs = 60000;
      return Promise.reject(e);
    };
    const scan = EncodedContentDetector.prototype.scan;
    EncodedContentDetector.prototype.scan = function (this: unknown, ...args: unknown[]) { counts.scan++; return scan.apply(this, args); };
  });
  const f = await loadFixture(page, 'examples/archives/log-named-payloads.zip');
  const counts = await page.evaluate(() => (window as unknown as Record<string, any>).__timeoutTest);
  expect(counts.inner).toBeGreaterThan(0);
  expect(counts.scan).toBe(0);
  // Each member says its decoders did not finish; what YARA and the
  // format's analyser found still rates it.
  const report = await dumpReport(page);
  const text = JSON.stringify(report);
  expect(text).toContain('the decoders (encoded and obfuscated content) did not finish');
  expect(f.inner!.items.length).toBe(3);
});
