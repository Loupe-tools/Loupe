// ════════════════════════════════════════════════════════════════════════════
// load-budgets.spec.ts — the archive and decode budgets are objects of each
// top-level load ("The load's budgets", src/app/app-core.js), in the page.
//
// A listing keeps the archive budget its reader took off the App for its
// members' reads. So whenever no load is pending the App must hold the
// budgets of what is shown: opening, switching, drilling in, Back, closing,
// a Timeline, the scratchpad, a load that fails and two loads that overlap
// each leave the App holding the shown file's (beneath any loan of the
// contents scan's). A second archive opened beside a first, however much it
// unpacks, leaves the first to end as it does undisturbed; so does one
// opened before the first's reader took its budget, the first loaded again
// when shown.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { gotoBundle, REPO_ROOT } from '../helpers/playwright-helpers';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { zip, forge } = require(path.join(REPO_ROOT, 'tests/helpers/zip-damage.js'));

const VBS = fs.readFileSync(path.join(REPO_ROOT, 'examples/windows-scripts/example.vbs'));

// `n` members that declare 1 MiB and inflate to 33 MiB of zeros: each read
// stops past the per-file cap and charges about 32 MiB to the archive
// budget its listing holds. Then the script, listed last as data: read
// only if the budget has room left.
const lying = (n: number, tag: string) => {
  const body = zlib.deflateRawSync(Buffer.alloc(33 << 20));
  const list: any[] = Array.from({ length: n }, (_, i) => ({ name: 'l' + i + '.bin', data: Buffer.alloc(0), body, lusize: 1 << 20, cusize: 1 << 20 }));
  list.push({ name: 'zz.dat', data: Buffer.concat([VBS, Buffer.from("\n' " + tag + '\n')]) });
  return forge(list) as Buffer;
};

async function drop(page: Page, files: Array<{ name: string; bytes: Buffer }>, opts?: { each?: boolean }): Promise<void> {
  await page.evaluate(async ({ list, each }) => {
    const mk = (f: any) => {
      const bin = atob(f.b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return new File([u8], f.name, { lastModified: 1 });
    };
    const app = (window as any).app;
    // `each`: one load per file, called in the same turn (the second
    // starts while the first is pending).
    if (each) { for (const f of list) app._handleFiles([mk(f)]); return; }
    const dt = new DataTransfer();
    for (const f of list) dt.items.add(mk(f));
    for (const t of ['dragenter', 'dragover', 'drop']) {
      window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
    }
  }, { list: files.map(f => ({ name: f.name, b64: f.bytes.toString('base64') })), each: !!(opts && opts.each) });
  await settled(page);
}
// No load pending, nothing loading.
const settled = (page: Page) => page.waitForFunction(() => {
  const w = window as any;
  const a = w.app;
  return !(w.InnerScan.PENDING.get(a) > 0) && !a._openInnerFileInFlight && !a._timelineLoadInFlight
    && document.getElementById('loading')!.classList.contains('hidden');
}, null, { timeout: 90_000, polling: 20 });
const done = async (page: Page) => {
  await settled(page);
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a.findings || !a.findings.inner || (a.findings.inner.state === 'done' && !a._innerScan);
  }, null, { timeout: 120_000 });
};
const report = (page: Page) => page.evaluate(() => JSON.stringify({
  root: (window as any).__loupeTest.dumpReport().root,
  rows: Array.from(document.querySelectorAll('#page-container .inner-chip, #page-container .inner-status'), e => e.textContent),
}));

// Tags every listing's entries with the archive budget its reader took
// (`InnerFiles.fromZip`). `__held()`: the archive budget the App holds
// beneath any loan of a contents scan's (each loan's record names what it
// stood in front of).
const watchListings = (page: Page) => page.evaluate(() => {
  const w = window as any;
  w.__held = () => {
    let b = w.app._archiveBudget;
    for (let i = 0; i < 64 && b && w.InnerScan.LOANS.has(b); i++) b = w.InnerScan.LOANS.get(b).shown.archive;
    return b;
  };
  const fromZip = w.InnerFiles.fromZip;
  w.InnerFiles.fromZip = function (z: any, skip: any, opts: any) {
    const b = w.app._archiveBudget;
    const out = fromZip.call(this, z, skip, opts);
    for (const e of out) Object.defineProperty(e, '_took', { value: b, configurable: true });
    return out;
  };
});
// The archive budget the listing of the shown file (the root of its nav
// stack) took, what the App holds beneath any loan, and every budget the
// workspace's kept views hold.
const state = (page: Page) => page.evaluate(() => {
  const w = window as any;
  const a = w.app;
  const root = ((a._navStack || [])[0] || {}).findings || a.findings;
  const took = root && (root._innerFiles || []).find((e: any) => e && e._took);
  w.__ids = w.__ids || new Map();
  const id = (b: any) => {
    if (!b) return null;
    if (!w.__ids.has(b)) w.__ids.set(b, 'b' + w.__ids.size);
    return w.__ids.get(b);
  };
  return {
    shown: (a._fileMeta || {}).name || null,
    listing: took ? id(w.InnerFiles.lender(took._took)) : null,
    held: id(w.__held()),
    lent: !!(a._archiveBudget && a._archiveBudget.lent),
    kept: a.workspace.entries.filter((e: any) => e.view && e.view.budgets).map((e: any) => e.name + ':' + id(e.view.budgets.archive)),
  };
});
const switchTo = async (page: Page, name: string) => {
  await page.evaluate((n) => {
    const a = (window as any).app;
    a._switchWorkspaceEntry(a.workspace.entries.find((e: any) => e.name === n).id);
  }, name);
  await settled(page);
};

test.describe('the load\'s budgets', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('the App holds the shown file\'s budgets through every move; a file opened beside another never shares its own', async ({ page }) => {
    test.setTimeout(180_000);
    await watchListings(page);
    const inner = zip([['t.txt', 'inner text\n']]);
    const A = zip([['inner.zip', inner], ['a.txt', 'a\n']]);
    const B = zip([['b.txt', 'b\n'], ['b2.txt', 'b2\n']]);
    await drop(page, [{ name: 'A.zip', bytes: A }]);
    const a = await state(page);
    expect(a.listing).not.toBeNull();
    expect(a.held).toBe(a.listing);

    await drop(page, [{ name: 'B.zip', bytes: B }]);
    const b = await state(page);
    expect(b.held).toBe(b.listing);
    expect(b.listing).not.toBe(a.listing);
    expect(b.kept).toContain('A.zip:' + a.listing);

    await switchTo(page, 'A.zip');
    expect((await state(page)).held).toBe(a.listing);
    // Drilled into: the nested listing shares A's.
    await page.locator('#page-container [data-arch-open="inner.zip"]').first().click();
    await page.waitForFunction(() => (window as any).app._fileMeta.name === 'inner.zip');
    await settled(page);
    const drilled = await page.evaluate(() => {
      const w = window as any;
      const t = (w.app.findings._innerFiles || []).find((e: any) => e._took);
      return t && w.InnerFiles.lender(t._took) === w.__held();
    });
    expect(drilled).toBe(true);
    expect((await state(page)).held).toBe(a.listing);
    await switchTo(page, 'B.zip');
    expect((await state(page)).held).toBe(b.listing);
    await switchTo(page, 'A.zip');
    expect(await page.evaluate(() => (window as any).app._navStack.length)).toBe(1);
    expect((await state(page)).held).toBe(a.listing);
    await page.evaluate(() => (window as any).app._navJumpTo(0));
    await settled(page);
    expect((await state(page)).held).toBe(a.listing);

    // Closed: no file's.
    await page.evaluate(() => (window as any).app._closeWorkspaceView());
    const closed = await state(page);
    expect([a.listing, b.listing]).not.toContain(closed.held);
    await switchTo(page, 'B.zip');
    expect((await state(page)).held).toBe(b.listing);

    // A Timeline and the scratchpad: budgets of their own, given back when
    // left and shown again.
    await drop(page, [{ name: 'log.csv', bytes: Buffer.from('a,b\n1,2\n3,4\n') }]);
    await page.waitForFunction(() => !!(window as any).app._timelineCurrent, null, { timeout: 30_000 });
    const tl = (await state(page)).held;
    expect([a.listing, b.listing]).not.toContain(tl);
    await switchTo(page, 'A.zip');
    expect((await state(page)).held).toBe(a.listing);
    // A Timeline kept live comes back with its budgets; one rebuilt from
    // its files is a top-level load, on new ones.
    const live = await page.evaluate(() => {
      const e = (window as any).app.workspace.entries.find((x: any) => x.name === 'log.csv');
      return !!(e.view && e.view.live);
    });
    await switchTo(page, 'log.csv');
    const tl2 = (await state(page)).held;
    if (live) expect(tl2).toBe(tl);
    expect([a.listing, b.listing]).not.toContain(tl2);
    await page.evaluate(() => (window as any).app._scratchOpen(null, null));
    const sp = (await state(page)).held;
    expect([a.listing, b.listing, tl, tl2]).not.toContain(sp);
    await switchTo(page, 'B.zip');
    expect((await state(page)).held).toBe(b.listing);
    await page.evaluate(() => {
      const ap = (window as any).app;
      ap._switchWorkspaceEntry(ap.workspace.entries.find((e: any) => e.kind === 'scratchpad').id);
    });
    await settled(page);
    expect((await state(page)).held).toBe(sp);

    // A load that fails: whatever it shows, never another file's.
    await page.evaluate(() => {
      class Bad extends File { arrayBuffer() { return Promise.reject(new Error('unreadable')); } }
      (window as any).app._handleFiles([new Bad(['x'], 'bad.bin')]);
    });
    await settled(page);
    expect([a.listing, b.listing]).not.toContain((await state(page)).held);
    await switchTo(page, 'A.zip');
    expect((await state(page)).held).toBe(a.listing);

    // Removed: what its view kept goes with it.
    await page.evaluate(() => {
      const ap = (window as any).app;
      ap._removeWorkspaceEntry(ap.workspace.entries.find((e: any) => e.name === 'B.zip').id);
    });
    const end = await state(page);
    expect(end.kept.some((k: string) => k.endsWith(':' + b.listing))).toBe(false);
    expect(end.held).toBe(a.listing);
  });

  test('a second archive that spends the whole budget, opened while the first is scanned: the first ends as undisturbed', async ({ page }) => {
    test.setTimeout(240_000);
    // The first: four members (about 128 MiB of its budget), then the
    // script; the second: nine (its whole budget).
    const first = lying(4, 'first');
    const second = lying(9, 'second');
    await drop(page, [{ name: 'F.zip', bytes: first }]);
    await done(page);
    const ref = await report(page);
    expect(JSON.parse(ref).root.severity).toBe('critical');

    await gotoBundle(page);
    await watchListings(page);
    // The first's scan holds before its first read until the second has
    // opened, so the second's load comes while the first is still to read
    // all it reads.
    await page.evaluate(() => {
      const w = window as any;
      const take = w.app._innerTake;
      w.app._innerTake = async function (...args: any[]) {
        while (w.__holdFirst) await new Promise(r => setTimeout(r, 20));
        return take.apply(this, args);
      };
      w.__holdFirst = true;
    });
    await drop(page, [{ name: 'F.zip', bytes: first }]);
    await drop(page, [{ name: 'S.zip', bytes: second }]);
    await page.evaluate(() => { (window as any).__holdFirst = false; });
    await done(page);
    const s = await state(page);
    // The second spent all its own budget.
    expect(await page.evaluate(() => (window as any).__held().bytesLeft)).toBe(0);
    await switchTo(page, 'F.zip');
    await done(page);
    expect.soft(await report(page)).toBe(ref);
    const f = await state(page);
    expect(f.listing).not.toBe(s.listing);
    expect(f.held).toBe(f.listing);
  });

  test('a file opened before the first file\'s reader took its budgets: the first, shown again, is loaded again and ends as undisturbed', async ({ page }) => {
    test.setTimeout(240_000);
    const first = lying(4, 'first');
    const second = lying(9, 'second');
    await drop(page, [{ name: 'F.zip', bytes: first }]);
    await done(page);
    const ref = await report(page);

    await gotoBundle(page);
    await watchListings(page);
    // The first's analysis takes the App's budgets only once the second's
    // load has started.
    await page.evaluate(() => {
      const w = window as any;
      const run = w.RenderRoute.run;
      w.__loads = 0;
      const load = w.app._loadFile;
      w.app._loadFile = function (...a: any[]) { w.__loads++; return load.apply(this, a); };
      w.RenderRoute.run = async function (file: any, ...rest: any[]) {
        if (file && file.name === 'F.zip' && !w.__heldOnce) {
          w.__heldOnce = true;
          while (w.__loads < 2) await new Promise(r => setTimeout(r, 5));
        }
        return run.call(this, file, ...rest);
      };
    });
    await drop(page, [{ name: 'F.zip', bytes: first }, { name: 'S.zip', bytes: second }], { each: true });
    await done(page);
    const s = await state(page);
    expect(s.shown).toBe('S.zip');
    // F's view, hidden while its load was pending, was not kept.
    expect.soft(await page.evaluate(() => !!(window as any).app.workspace.entries.find((e: any) => e.name === 'F.zip').view)).toBe(false);
    await switchTo(page, 'F.zip');
    await done(page);
    expect.soft(await report(page)).toBe(ref);
    const f = await state(page);
    expect(f.listing).not.toBe(s.listing);
    expect(f.held).toBe(f.listing);
  });
});
