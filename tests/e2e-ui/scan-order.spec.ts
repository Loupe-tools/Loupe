// ════════════════════════════════════════════════════════════════════════════
// scan-order.spec.ts — the order of the contents scan, in the page.
//
// The scan's limits are over the whole tree (300 files), so the order
// decides what is analysed before they are spent. It goes level by level:
// a ZIP of 300 one-byte files listed before a script does not keep the
// scan from the script beside it; and within one archive scripts come
// first, so 400 text files listed before a script do not either. Each
// archive rates as the script does alone. The archives are built here
// (tests/helpers/zip-damage.js) around examples/windows-scripts/example.vbs.
//
// A file left while its scan runs (drilled into several levels down, or
// hidden behind other workspace views) and come back to ends with the
// result of an undisturbed scan: its stopped scan kept the copies that
// waited, or (room for stopped scans set to nothing) let them go and
// started again. Started again, it leaves the load's archive budget where
// one undisturbed scan does.
//
// A file opened while the scan is inside one of its analyses (a JAR's,
// which hands the thread back as it goes) finds the scan's budgets lent
// to the page for it: it neither resets nor holds them. Each file ends as
// it does undisturbed, the scan's budgets and the opened file's load
// budget where they end then. So does a file opened a moment earlier,
// while the scan reads the file it then analyses (before it lends): the
// budgets its JAR's listing holds are its own, never a loan of the scan's.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, dumpFindings, REPO_ROOT } from '../helpers/playwright-helpers';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { zip, forge, entries } = require(path.join(REPO_ROOT, 'tests/helpers/zip-damage.js'));

const VBS = fs.readFileSync(path.join(REPO_ROOT, 'examples/windows-scripts/example.vbs'));

async function drop(page: Page, files: Array<{ name: string; bytes: Buffer }>): Promise<void> {
  const list = files.map(f => ({ name: f.name, b64: f.bytes.toString('base64') }));
  await page.evaluate(async ({ list }) => {
    const dt = new DataTransfer();
    for (const f of list) {
      const bin = atob(f.b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      dt.items.add(new File([u8], f.name, { lastModified: 1 }));
    }
    for (const t of ['dragenter', 'dragover', 'drop']) {
      window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
    }
    await new Promise(r => setTimeout(r, 0));
    await (window as any).__loupeTest.waitForIdle();
  }, { list });
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._timelineLoadInFlight && !a._openInnerFileInFlight
      && document.getElementById('loading')!.classList.contains('hidden')
      && (!a.findings || !a.findings.inner || a.findings.inner.state === 'done');
  }, null, { timeout: 90_000 });
  await page.evaluate(() => (window as any).__loupeTest.waitForIdle());
}

const treeRow = (page: Page, name: string) =>
  page.locator(`#page-container li.arch-tree-file[data-arch-file-name="${name}"] > .arch-tree-row`);

test.describe('contents scan order', () => {
  test.beforeEach(async ({ page }) => { await gotoBundle(page); });

  test('a nested archive of 300 files does not keep the scan from the script beside it', async ({ page }) => {
    test.setTimeout(150_000);
    await drop(page, [{ name: 'update.vbs', bytes: VBS }]);
    const alone = (await dumpFindings(page)).risk;
    expect(alone).toBe('critical');

    await gotoBundle(page);
    const ones = zip(Array.from({ length: 300 }, (_, i) => ['f' + i + '.txt', 'x', { store: true }]));
    await drop(page, [{ name: 'bundle.zip', bytes: zip([['a.zip', ones, { store: true }], ['b.vbs', VBS]]) }]);
    const f = await dumpFindings(page);
    expect(f.risk).toBe(alone);
    expect(f.inner!.items.map((it: any) => it.path)).toEqual(['a.zip', 'b.vbs']);
    await expect(treeRow(page, 'b.vbs').locator('.inner-chip-critical')).toContainText('CRITICAL');
    // The nested archive was read as far as the scan's 300 files went, and
    // its row says the rest was not: not "nothing found".
    const nested = treeRow(page, 'a.zip').locator('.inner-chip');
    await expect(nested).toHaveText('not fully read');
    await expect(nested).toHaveAttribute('title', /2 files inside were not analysed/);
  });

  test('a script listed after 400 text files is analysed first', async ({ page }) => {
    test.setTimeout(150_000);
    const files: any[] = Array.from({ length: 400 }, (_, i) => ['notes/n' + String(i).padStart(3, '0') + '.txt', 'line ' + i + '\n']);
    files.push(['run/update.vbs', VBS]);
    await drop(page, [{ name: 'many.zip', bytes: zip(files) }]);
    const f = await dumpFindings(page);
    expect(f.risk).toBe('critical');
    const items = f.inner!.items;
    // Rows keep the archive's order; the scan took the script first.
    expect(items[items.length - 1].path).toBe('run/update.vbs');
    expect(items[items.length - 1].status).toBe('done');
    expect(items.filter((it: any) => it.status === 'done').length).toBe(300);
    await expect(page.locator('#page-container .inner-status')).toContainText('Contents analysed: 300 files');
  });

  // L0 holds L1 holds L2 holds L3, each beside a ZIP of text that takes the
  // scan a while; the script is in L2, three levels down.
  const text = (i: number) => Buffer.from(Array.from({ length: 40000 }, (_, j) => 'line ' + i + ' ' + j + ' of the notes').join('\n'));
  const slow = (n = 4) => zip(Array.from({ length: n }, (_, i) => ['t' + i + '.txt', text(i)]));
  const nested = () => {
    const L3 = zip([['z.zip', slow()], ['end.txt', 'end\n']]);
    const L2 = zip([['z.zip', slow()], ['L3.zip', L3], ['p.vbs', VBS]]);
    const L1 = zip([['z.zip', slow()], ['L2.zip', L2]]);
    return zip([['z.zip', slow(12)], ['L1.zip', L1], ['note.txt', 'notes\n']]);
  };
  // The root's report node, and the verdicts on its rows and status line.
  const report = (page: Page) => page.evaluate(() => JSON.stringify({
    root: (window as any).__loupeTest.dumpReport().root,
    rows: Array.from(document.querySelectorAll('#page-container .inner-chip, #page-container .inner-status'), e => e.textContent),
  }));
  const done = (page: Page) => page.waitForFunction(() => {
    const a = (window as any).app;
    return document.getElementById('loading')!.classList.contains('hidden')
      && a.findings && a.findings.inner && a.findings.inner.state === 'done' && !a._innerScan;
  }, null, { timeout: 120_000 });
  // Drop a file and wait for it to show, not for its scan.
  async function open(page: Page, name: string, bytes: Buffer): Promise<void> {
    await page.evaluate(async ({ name, b64 }) => {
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
    }, { name, b64: bytes.toString('base64') });
    await shown(page);
  }
  const shown = (page: Page) => page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._openInnerFileInFlight && document.getElementById('loading')!.classList.contains('hidden');
  }, null, { timeout: 60_000 });
  // The room for stopped scans; counts the scans started again.
  async function watch(page: Page, room: number | null): Promise<void> {
    await page.evaluate((room) => {
      const w = window as any;
      w.__again = 0;
      const again = w.app._innerScanAgain;
      w.app._innerScanAgain = function (f: any) { if (f && f.inner && f.inner._restart) w.__again++; return again.call(this, f); };
      if (room !== null) {
        const limits = w.InnerScan.limits;
        w.InnerScan.limits = () => Object.assign(limits(), { stoppedWait: room });
      }
    }, room);
  }
  // Until the shown file's scan has copies waiting for their level.
  const waiting = (page: Page) => page.waitForFunction(() => {
    const i = (window as any).app.findings.inner;
    return i && i.state !== 'done' && i._wait && i._wait.files > 0;
  }, null, { timeout: 60_000 });
  const kept = (page: Page) => page.evaluate(() => {
    const a = (window as any).app;
    return (a._innerStopped || []).reduce((n: number, e: any) => n + e.inner._wait.bytes, 0);
  });

  for (const room of [null, 0]) {
    const what = room === null ? 'its copies kept' : 'its copies let go, started again';
    test(`a file drilled into three levels down and come back to ends as undisturbed (${what})`, async ({ page }) => {
      test.setTimeout(300_000);
      const bytes = nested();
      await open(page, 'L0.zip', bytes);
      await done(page);
      const ref = await report(page);
      expect(JSON.parse(ref).root.severity).toBe('critical');

      await gotoBundle(page);
      await watch(page, room);
      await open(page, 'L0.zip', bytes);
      const running: boolean[] = [];
      for (const name of ['L1.zip', 'L2.zip', 'L3.zip']) {
        if (name === 'L1.zip') await waiting(page);
        running.push(await page.evaluate(() => (window as any).app.findings.inner.state !== 'done'));
        await page.locator(`#page-container [data-arch-open="${name}"]`).first().click();
        await page.waitForFunction((n) => (window as any).app._fileMeta && (window as any).app._fileMeta.name === n, name);
        await shown(page);
        expect(await kept(page)).toBeLessThanOrEqual(room === null ? 64 * 1024 * 1024 : 0);
      }
      // Left while its scan ran.
      expect(running[0]).toBe(true);
      await page.evaluate(() => (window as any).app._navJumpTo(0));
      await done(page);
      expect(await report(page)).toBe(ref);
      const again = await page.evaluate(() => (window as any).__again);
      if (room === null) expect(again).toBe(0);
      else expect(again).toBeGreaterThan(0);
    });
  }

  // A ZIP whose files unpack to 93 MiB (zeros, mostly): a scan that starts
  // again reads them again, so the load's archive budget (256 MiB) holds
  // only an undisturbed scan's reads if each run thrown away gives back
  // what it charged. The script is named as data, so it is read last.
  const budgetZip = () => zip([
    ['A.zip', zip([['a0.txt', text(0)], ['a1.txt', text(1)]])],
    ['T.zip', zip([['t.txt', 'tiny\n']])],
    ...[0, 1, 2].map((i): [string, Buffer] => ['b' + i + '.bin', Buffer.alloc(30 << 20)]),
    ['zz.dat', Buffer.concat([VBS, Buffer.alloc(3 << 20, 0x20)])],
  ]);
  const budgets = (page: Page) => page.evaluate(() => {
    const a = (window as any).app;
    return { entries: a._archiveBudget.entries, bytes: a._archiveBudget.bytes };
  });

  test('a file left and come back to twice, its scan started again each time, ends as undisturbed and leaves the archive budget as one scan does', async ({ page }) => {
    test.setTimeout(300_000);
    const bytes = budgetZip();
    await open(page, 'R.zip', bytes);
    await done(page);
    const ref = await report(page);
    expect(JSON.parse(ref).root.severity).toBe('critical');
    const refBudget = await budgets(page);
    expect(refBudget.bytes).toBeGreaterThan(90 << 20);

    await gotoBundle(page);
    await watch(page, 0);
    // The scan holds once its own files are read and copies wait for the
    // next level (each run's), so it is left there.
    await page.evaluate(() => {
      const w = window as any;
      w.__hold = true;
      w.__held = 0;
      const gate = w.app._innerScanGate;
      w.app._innerScanGate = async function (scan: any) {
        const top = scan.inner || scan.findings.inner;
        const ready = () => top._wait && top._wait.files > 0
          && top.items.length >= (scan.findings._innerFiles || []).length;
        if (w.__hold && ready() && !scan.__held) { scan.__held = true; w.__held++; }
        while (w.__hold && scan.__held && !scan.stopped) await new Promise(r => setTimeout(r, 20));
        return gate.call(this, scan);
      };
    });
    await open(page, 'R.zip', bytes);
    for (let n = 1; n <= 2; n++) {
      await page.waitForFunction((n) => (window as any).__held >= n, n, { timeout: 120_000 });
      await page.locator('#page-container [data-arch-open="T.zip"]').first().click();
      await page.waitForFunction(() => (window as any).app._fileMeta && (window as any).app._fileMeta.name === 'T.zip');
      await shown(page);
      await page.evaluate(() => (window as any).app._navJumpTo(0));
      await shown(page);
    }
    await page.waitForFunction(() => (window as any).__held >= 3, null, { timeout: 120_000 });
    await page.evaluate(() => { (window as any).__hold = false; });
    await done(page);
    expect(await page.evaluate(() => (window as any).__again)).toBe(2);
    expect(await report(page)).toBe(ref);
    // What the two drill-downs into T.zip charged stays (a few bytes); the
    // runs thrown away charged nothing that was kept.
    const b = await budgets(page);
    expect(Math.abs(b.bytes - refBudget.bytes)).toBeLessThan(1 << 20);
  });

  // The first file: a JAR, then a ZIP holding the script, inside a ZIP. The
  // JAR is analysed at the second level, the script read at the third,
  // after it, through the scan's archive budget. The second: ZIP members
  // that declare 4 MiB and unpack to 33 (zeros): each read is refused past
  // the 32 MiB per-file cap and charges what it unpacked, so its load's
  // archive budget (256 MiB) is spent after eight of them.
  const JAR = fs.readFileSync(path.join(REPO_ROOT, 'examples/java/example.jar'));
  const jarZip = () => zip([
    ['A.zip', zip([['j0.jar', JAR, { store: true }], ['zy-notes.zip', zip([['zy.dat', Buffer.concat([VBS, Buffer.alloc(3 << 20, 0x20)])]])]])],
    ['n.txt', 'notes\n'],
  ]);
  const lyingZip = () => {
    const body = require('node:zlib').deflateRawSync(Buffer.alloc(33 << 20));
    return forge(Array.from({ length: 12 }, (_, i) => ({
      name: 'l' + String(i).padStart(2, '0') + '.bin', data: Buffer.alloc(0), body, lusize: 4 << 20, cusize: 4 << 20,
    })));
  };
  // The shown file's scan's own budgets; the budgets the last load took.
  const scanBudgets = (page: Page) => page.evaluate(() => {
    const b = (window as any).app.findings.inner._budgets;
    return { entries: b.archive.entries, bytes: b.archive.bytes, decoded: b.decode.used };
  });
  const loadBudgets = (page: Page) => page.evaluate(() => {
    const L = (window as any).__loadBudgets;
    return { entries: L.archive.entries, bytes: L.archive.bytes, decoded: L.decode.used };
  });
  // Records the budgets a load takes: what is on the App after its reset.
  const watchLoads = (page: Page) => page.evaluate(() => {
    const w = window as any;
    const reset = w.app._resetNavStack;
    w.app._resetNavStack = function (...a: any[]) {
      const r = reset.apply(this, a);
      w.__loadBudgets = { archive: this._archiveBudget, decode: this._decodeBudget };
      return r;
    };
  });

  test('a file opened while the scan is inside an analysis neither resets nor holds the scan\'s budgets: both files end as undisturbed', async ({ page }) => {
    test.setTimeout(300_000);
    const first = jarZip();
    const second = lyingZip();
    await watchLoads(page);
    await open(page, 'J.zip', first);
    await done(page);
    const ref1 = await report(page);
    expect(JSON.parse(ref1).root.severity).toBe('critical');
    const refScan = await scanBudgets(page);
    expect(refScan.bytes).toBeGreaterThan(3 << 20);

    await gotoBundle(page);
    await watchLoads(page);
    await open(page, 'B.zip', second);
    await done(page);
    const ref2 = await report(page);
    const refLoad = await loadBudgets(page);
    expect(refLoad.bytes).toBeGreaterThan(256 << 20);

    await gotoBundle(page);
    await watchLoads(page);
    // The JAR's analysis holds once it is done, still inside its call
    // (the scan's budgets lent to the page); the second file's scan holds
    // at its third file until the first's run has returned.
    await page.evaluate(() => {
      const w = window as any;
      w.__holdJar = true;
      const run = w.RenderRoute.run;
      w.RenderRoute.run = async function (file: any, ...rest: any[]) {
        const r = await run.call(this, file, ...rest);
        const ctx = rest[1];
        if (w.__holdJar && ctx && ctx._headless && /\.jar$/.test((file && file.name) || '')) {
          w.__holdJar = false;
          w.__lent = { archive: w.app._archiveBudget, decode: w.app._decodeBudget };
          await new Promise(res => { w.__release = res; });
        }
        return r;
      };
      const gate = w.app._innerScanGate;
      w.app._innerScanGate = async function (scan: any) {
        const top = scan.inner || scan.findings.inner;
        if (w.__release && w.__firstInner && top !== w.__firstInner && top.items.length >= 2) {
          const go = w.__release;
          w.__release = null;
          go();
          const left = w.InnerScan.RUNS.get(w.__firstInner);
          if (left) await left;
        }
        return gate.call(this, scan);
      };
    });
    await open(page, 'J.zip', first);
    await page.waitForFunction(() => !!(window as any).__lent, null, { timeout: 60_000 });
    await page.evaluate(() => { const w = window as any; w.__firstInner = w.app.findings.inner; });
    await open(page, 'B.zip', second);
    await done(page);
    expect(await page.evaluate(() => (window as any).__release === null)).toBe(true);
    // The second file read as it reads undisturbed, on budgets of its own.
    const unpacked = (r: string) => JSON.parse(r).root.detections.map((d: any) => d.text).filter((t: string) => /budget/.test(t));
    const got2 = await report(page);
    expect.soft(unpacked(got2)).toEqual(unpacked(ref2));
    expect.soft(got2).toBe(ref2);
    expect.soft(await loadBudgets(page)).toEqual(refLoad);
    expect.soft(await page.evaluate(() => {
      const w = window as any;
      return w.__loadBudgets.archive === w.__lent.archive || w.__loadBudgets.decode === w.__lent.decode;
    })).toBe(false);
    // The first, shown again: as undisturbed, its scan's budgets too.
    const id = await page.evaluate(() => (window as any).app.workspace.entries.find((e: any) => e.name === 'J.zip').id);
    await page.evaluate((id) => (window as any).app._switchWorkspaceEntry(id), id);
    await done(page);
    const got1 = await report(page);
    expect.soft(JSON.parse(got1).root.severity).toBe('critical');
    expect.soft(got1).toBe(ref1);
    const scan = await scanBudgets(page);
    expect.soft([scan.entries, scan.bytes]).toEqual([refScan.entries, refScan.bytes]);
    expect.soft(scan.decoded).toBeGreaterThanOrEqual(refScan.decoded);
  });

  // The first file: a stored JAR, then four ZIPs of 30 MiB of blanks each,
  // the last with the script in it (the scan's archive budget ends near
  // 120 MiB). The second, a JAR: example.jar's files and seven members that
  // declare 4 MiB and unpack to 33 (its scan's reads charge about 32 MiB
  // each to the archive budget its listing holds, taken at the end of its
  // analysis): 230 MiB, which the first file's scan budget has no room
  // for beside its own. Its load resets the page's one archive budget in
  // place, the one the first file's listing reads through; it leaves room
  // there for the first file's own files (about 2 MiB), so what the first
  // file ends with says what this change does, not what that sharing does.
  const readZip = () => {
    const blanks = (head: Buffer) => Buffer.concat([head, Buffer.alloc(30 << 20, 0x20)]);
    return zip([
      ['j.jar', JAR, { store: true }],
      ...[1, 2, 3].map((i): [string, Buffer] => ['z' + i + '-notes.zip', zip([['n.txt', blanks(Buffer.from('note\n'))]])]),
      ['z4-notes.zip', zip([['z.dat', blanks(VBS)]])],
    ]);
  };
  const lyingJar = () => {
    const body = require('node:zlib').deflateRawSync(Buffer.alloc(33 << 20));
    const own = entries(JAR).filter(([name]: [string, Buffer]) => !name.endsWith('/'))
      .map(([name, data]: [string, Buffer]) => ({ name, data }));
    return forge(own.concat(Array.from({ length: 7 }, (_, i) => ({
      name: 'l' + String(i).padStart(2, '0') + '.bin', data: Buffer.alloc(0), body, lusize: 4 << 20, cusize: 4 << 20,
    }))));
  };
  // The budgets on the App when the second file's listing was made (its
  // reader's, held by its scan's reads), and where they end.
  const watchListing = (page: Page) => page.evaluate(() => {
    const w = window as any;
    const fromZip = w.InnerFiles.fromZip;
    w.InnerFiles.fromZip = function (z: any, skip: any, opts: any) {
      if (!w.__listed && z && typeof z.file === 'function' && z.file('l00.bin')) {
        w.__listed = { archive: w.app._archiveBudget, decode: w.app._decodeBudget };
      }
      return fromZip.call(this, z, skip, opts);
    };
  });
  const listed = (page: Page) => page.evaluate(() => {
    const w = window as any;
    const L = w.__listed;
    return {
      entries: L.archive.entries, bytes: L.archive.bytes, decoded: L.decode.used,
      own: w.InnerFiles.lender(L.archive) === L.archive && w.InnerFiles.lender(L.decode) === L.decode,
    };
  });

  test('a file opened while the scan reads a file it then analyses (before it lends) holds budgets of its own: both files end as undisturbed', async ({ page }) => {
    test.setTimeout(300_000);
    const first = readZip();
    const second = lyingJar();
    await open(page, 'P.zip', first);
    await done(page);
    const ref1 = await report(page);
    expect(JSON.parse(ref1).root.severity).toBe('critical');
    const refScan = await scanBudgets(page);
    expect(refScan.bytes).toBeGreaterThan(90 << 20);

    await gotoBundle(page);
    await watchListing(page);
    await open(page, 'L.jar', second);
    await done(page);
    const ref2 = await report(page);
    const refListed = await listed(page);
    expect(refListed.own).toBe(true);
    expect(refListed.bytes).toBeGreaterThan(200 << 20);
    expect(refListed.bytes).toBeLessThan(250 << 20);

    await gotoBundle(page);
    await watchListing(page);
    // The second file is dropped while the first's scan reads j.jar from
    // its listing (after its gate): the read hands its bytes on once that
    // load has started (its loading screen up), and the scan goes on to
    // analyse them. The second file's readers take the App's budgets as its
    // analysis starts and at its end (its listing); j.jar's analysis, if
    // it is started, returns only once that listing is made.
    await page.evaluate(({ b64 }) => {
      const w = window as any;
      const run = w.RenderRoute.run;
      w.RenderRoute.run = async function (file: any, ...rest: any[]) {
        const r = await run.call(this, file, ...rest);
        const ctx = rest[1];
        if (w.__fired && ctx && ctx._headless && file && file.name === 'j.jar') {
          for (let i = 0; i < 3000 && !w.__listed; i++) await new Promise(res => setTimeout(res, 10));
        }
        return r;
      };
      const bin = atob(b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      const take = w.app._innerTake;
      w.app._innerTake = function (scan: any, entry: any, item: any, chain: any, ahead: any) {
        if (ahead || w.__fired || !entry || entry.path !== 'j.jar') return take.call(this, scan, entry, item, chain, ahead);
        w.__fired = true;
        w.__firstBudgets = { archive: scan.budget, decode: scan.decodeBudget };
        const e = Object.create(entry);
        e.read = async (how: any) => {
          const r = await entry.read(how);
          const dt = new DataTransfer();
          dt.items.add(new File([u8], 'L.jar', { lastModified: 1 }));
          for (const t of ['dragenter', 'dragover', 'drop']) {
            window.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt }));
          }
          const loading = document.getElementById('loading')!;
          for (let i = 0; i < 500 && loading.classList.contains('hidden'); i++) await new Promise(res => setTimeout(res, 0));
          w.__loadSeen = !loading.classList.contains('hidden');
          return r;
        };
        return take.call(this, scan, e, item, chain, ahead);
      };
    }, { b64: second.toString('base64') });
    await open(page, 'P.zip', first);
    await page.waitForFunction(() => (window as any).__listed && (window as any).app._fileMeta.name === 'L.jar', null, { timeout: 60_000 });
    await shown(page);
    await done(page);
    expect(await page.evaluate(() => (window as any).__loadSeen)).toBe(true);
    // What the second file's reader took: budgets of its own, never a loan
    // of the first file's scan's; it reads as it does undisturbed.
    const got = await listed(page);
    expect.soft(got.own).toBe(true);
    expect.soft(await page.evaluate(() => {
      const w = window as any;
      const lender = (b: any) => w.InnerFiles.lender(b);
      return lender(w.__listed.archive) === w.__firstBudgets.archive || lender(w.__listed.decode) === w.__firstBudgets.decode;
    })).toBe(false);
    expect.soft(got).toEqual(refListed);
    expect.soft(await report(page)).toBe(ref2);
    // The first, shown again: as undisturbed, its scan's budgets too.
    const id = await page.evaluate(() => (window as any).app.workspace.entries.find((e: any) => e.name === 'P.zip').id);
    await page.evaluate((id) => (window as any).app._switchWorkspaceEntry(id), id);
    await done(page);
    const got1 = await report(page);
    expect.soft(JSON.parse(got1).root.severity).toBe('critical');
    expect.soft(got1).toBe(ref1);
    const scan = await scanBudgets(page);
    expect.soft([scan.entries, scan.bytes]).toEqual([refScan.entries, refScan.bytes]);
    expect.soft(scan.decoded).toBeGreaterThanOrEqual(refScan.decoded);
  });

  test('a file hidden behind other workspace views and shown again ends as undisturbed', async ({ page }) => {
    test.setTimeout(300_000);
    const bytes = nested();
    await open(page, 'L0.zip', bytes);
    await done(page);
    const ref = await report(page);

    await gotoBundle(page);
    await watch(page, 0);
    await open(page, 'L0.zip', bytes);
    await waiting(page);
    // Two more views: with the one shown at the switch, three hidden views
    // keep their pages (LoupeWorkspace.MAX_LIVE_VIEWS), L0's included.
    for (let i = 0; i < 2; i++) await open(page, 'w' + i + '.zip', zip([['z.zip', slow()], ['n.txt', 'n\n']]));
    expect(await kept(page)).toBe(0);
    const id = await page.evaluate(() => (window as any).app.workspace.entries.find((e: any) => e.name === 'L0.zip').id);
    await page.evaluate((id) => (window as any).app._switchWorkspaceEntry(id), id);
    await done(page);
    expect(await report(page)).toBe(ref);
    // Its own scan, started again, not the file analysed anew.
    expect(await page.evaluate(() => (window as any).__again)).toBeGreaterThan(0);
  });
});

