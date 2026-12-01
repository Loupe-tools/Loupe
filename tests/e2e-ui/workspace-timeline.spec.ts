// ════════════════════════════════════════════════════════════════════════════
// workspace-timeline.spec.ts — Timelines in the workspace, and merging.
//
// Over a shown Timeline the drop overlay has two halves: "Add to this
// Timeline" merges, anywhere else opens a new workspace entry. A merged
// Timeline is one entry that owns every source file. These tests cover
// the cases where the two meet: merges that land after the Timeline was
// hidden, files that can't merge, duplicates, renames, split-out, and
// restoring a Timeline (kept view or rebuilt) when switching back.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { gotoBundle, REPO_ROOT } from '../helpers/playwright-helpers';

const CSV = 'examples/forensics/json-example.csv';
const LOG = 'examples/forensics/apache-access-example.log';
const CSV2 = 'tests/e2e-fixtures/timeline-merge-second.csv';
const CSV3 = 'tests/e2e-fixtures/timeline-merge-chrono-older.csv';
const SQL = 'examples/forensics/example.sqlite';
const EML = 'examples/email/phishing-example.eml';
const PCAP = 'examples/forensics/example-capture.pcap';
const EXE = 'examples/pe/example.exe';

type Dropped = { rel: string; name?: string };

// Dispatch a synthesised OS drop. `merge` drops on the overlay's
// "Add to this Timeline" half; otherwise the drop lands on the window.
async function dispatchDrop(page: Page, items: Dropped[], merge: boolean): Promise<void> {
  const files = items.map(it => ({
    name: it.name || path.basename(it.rel),
    b64: fs.readFileSync(path.join(REPO_ROOT, it.rel)).toString('base64'),
  }));
  await page.evaluate(({ files, merge }) => {
    const dt = new DataTransfer();
    for (const f of files) {
      const bin = atob(f.b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      // Fixed mtime so a second drop of the same fixture matches.
      dt.items.add(new File([u8], f.name, { lastModified: 1 }));
    }
    const ev = (t: string) => new DragEvent(t, { bubbles: true, cancelable: true, dataTransfer: dt });
    window.dispatchEvent(ev('dragenter'));
    const target = merge
      ? document.querySelector('#drag-overlay.drop-split [data-drop="merge"]')
      : null;
    if (merge && !target) throw new Error('drop overlay is not split');
    (target || window).dispatchEvent(ev('dragover'));
    (target || window).dispatchEvent(ev('drop'));
  }, { files, merge });
}

const asItems = (rels: (string | Dropped)[]) => rels.map(r => typeof r === 'string' ? { rel: r } : r);

async function drop(page: Page, ...rels: (string | Dropped)[]) {
  await dispatchDrop(page, asItems(rels), false);
  await settle(page);
}

async function dropMerge(page: Page, ...rels: (string | Dropped)[]) {
  await dispatchDrop(page, asItems(rels), true);
  await settle(page);
}

// Wait until no Timeline mount, merge, or inner load is in flight.
async function settle(page: Page): Promise<void> {
  await page.waitForTimeout(30);
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._timelineLoadInFlight && !a._openInnerFileInFlight && !a._timelineMounting
      && document.getElementById('loading')!.classList.contains('hidden');
  });
  await page.evaluate(async () => {
    const a = (window as any).app;
    if (a._timelineMergeChain) await a._timelineMergeChain;
    if (a.currentResult || a._timelineCurrent) await (window as any).__loupeTest.waitForIdle();
  });
  await page.waitForFunction(() => {
    const a = (window as any).app;
    return !a._timelineLoadInFlight && !a._timelineMounting
      && document.getElementById('loading')!.classList.contains('hidden');
  });
}

async function state(page: Page) {
  return page.evaluate(() => {
    const a = (window as any).app;
    const ws = a.workspace;
    const active = ws.entries.find((e: any) => e.id === ws.activeId);
    const v = a._timelineCurrent;
    return {
      entries: ws.entries.map((e: any) => ({
        name: e.name,
        kind: e.kind,
        files: e.sources ? e.sources.map((s: any) => s.file.name) : [e.file && e.file.name],
      })),
      active: active ? active.name : null,
      closed: a._workspaceViewClosed as boolean,
      timeline: document.body.classList.contains('has-timeline'),
      shown: a._fileMeta ? a._fileMeta.name as string : null,
      sources: v ? (v._sources
        ? v._sources.map((s: any) => s.file.name + (s.enabled === false ? ' (off)' : ''))
        : [v.file.name]) : null,
    };
  });
}

async function pick(page: Page, name: string) {
  await page.click('#btn-ws');
  await expect(page.locator('#ws-menu')).toBeVisible();
  await page.locator('.ws-tile', { hasText: name }).first().locator('.ws-tile-open').click();
  await settle(page);
}

// Wait for the shown Timeline's post-mount work so hiding it may keep
// the view instead of tearing it down.
async function timelineSettled(page: Page) {
  await page.waitForFunction(() => {
    const v = (window as any).app._timelineCurrent;
    return v && !v._postMountAutoExtractTimer && !v._autoExtractIdleHandle && !v._postMountGeoipTimer;
  });
}

test.describe('workspace timelines', () => {
  let pageErrors: string[];

  test.beforeEach(async ({ page }) => {
    pageErrors = [];
    page.on('pageerror', e => pageErrors.push(String(e && e.stack)));
    await gotoBundle(page);
  });

  test.afterEach(() => {
    expect(pageErrors).toEqual([]);
  });

  test('the merge half of the overlay merges; anywhere else opens a new entry', async ({ page }) => {
    await drop(page, CSV);
    let s = await state(page);
    expect(s.timeline).toBe(true);
    expect(s.entries).toEqual([{ name: 'json-example.csv', kind: 'timeline', files: ['json-example.csv'] }]);

    await dropMerge(page, LOG);
    s = await state(page);
    expect(s.entries).toHaveLength(1);
    expect(s.entries[0].files).toEqual(['json-example.csv', 'apache-access-example.log']);
    expect(s.sources).toEqual(['json-example.csv', 'apache-access-example.log']);

    await page.click('#btn-ws');
    await expect(page.locator('.ws-tile').first()).toContainText('Timeline · 2 files');
    await page.keyboard.press('Escape');

    // A plain drop of a log over a Timeline is a new entry.
    await drop(page, CSV2);
    s = await state(page);
    expect(s.entries.map(e => e.name)).toEqual(['json-example.csv', 'timeline-merge-second.csv']);
    expect(s.sources).toEqual(['timeline-merge-second.csv']);

    await pick(page, 'json-example.csv');
    s = await state(page);
    expect(s.active).toBe('json-example.csv');
    expect(s.sources).toEqual(['json-example.csv', 'apache-access-example.log']);
  });

  test('the overlay does not split when no Timeline is shown', async ({ page }) => {
    await drop(page, EML);
    await page.evaluate(() => {
      const dt = new DataTransfer();
      dt.items.add(new File(['x'], 'x.txt'));
      window.dispatchEvent(new DragEvent('dragenter', { bubbles: true, cancelable: true, dataTransfer: dt }));
    });
    await expect(page.locator('#drag-overlay')).not.toHaveClass(/drop-split/);
    await expect(page.locator('#drag-overlay [data-drop="merge"]')).toBeHidden();
  });

  test('the Open picker over a Timeline opens a new entry; "Add files" merges', async ({ page }) => {
    await drop(page, CSV);
    await page.setInputFiles('#file-input', path.join(REPO_ROOT, CSV2));
    await settle(page);
    let s = await state(page);
    expect(s.entries.map(e => e.name)).toEqual(['json-example.csv', 'timeline-merge-second.csv']);

    const chooser = page.waitForEvent('filechooser');
    await page.locator('.tl-add-source-btn').click();
    await (await chooser).setFiles(path.join(REPO_ROOT, LOG));
    await settle(page);
    s = await state(page);
    expect(s.entries).toHaveLength(2);
    expect(s.sources).toEqual(['timeline-merge-second.csv', 'apache-access-example.log']);
  });

  test('a file already in the Timeline is not merged twice', async ({ page }) => {
    await drop(page, CSV);
    await dropMerge(page, CSV);
    let s = await state(page);
    expect(s.sources).toEqual(['json-example.csv']);
    await dropMerge(page, CSV2);
    await dropMerge(page, CSV2);
    s = await state(page);
    expect(s.sources).toEqual(['json-example.csv', 'timeline-merge-second.csv']);
    expect(s.entries).toHaveLength(1);
  });

  test('a file that cannot merge gets its own entry and the Timeline stays', async ({ page }) => {
    await drop(page, CSV);
    await dropMerge(page, SQL, EML);
    let s = await state(page);
    expect(s.sources).toEqual(['json-example.csv']);
    expect(s.active).toBe('json-example.csv');
    expect(s.entries.map(e => e.name)).toEqual(['json-example.csv', 'example.sqlite', 'phishing-example.eml']);

    await pick(page, 'example.sqlite');
    s = await state(page);
    expect(s.timeline).toBe(false);
    expect(s.shown).toBe('example.sqlite');
  });

  test('an extensionless log merges on the merge half', async ({ page }) => {
    await drop(page, CSV);
    await dropMerge(page, { rel: CSV2, name: 'noext' });
    expect((await state(page)).sources).toEqual(['json-example.csv', 'noext']);
  });

  test('switching away mid-merge never paints the Timeline over another file', async ({ page }) => {
    await drop(page, EML);
    await drop(page, CSV);
    await dispatchDrop(page, [{ rel: LOG }], true);
    await page.evaluate(() => {
      const a = (window as any).app;
      a._switchWorkspaceEntry(a.workspace.entries[0].id);
    });
    await settle(page);
    let s = await state(page);
    expect(s.timeline).toBe(false);
    expect(s.shown).toBe('phishing-example.eml');
    expect(s.entries[1].files).toEqual(['json-example.csv', 'apache-access-example.log']);

    await pick(page, 'json-example.csv');
    s = await state(page);
    expect(s.sources).toEqual(['json-example.csv', 'apache-access-example.log']);
  });

  test('several logs dropped at once open one Timeline entry, even if hidden mid-load', async ({ page }) => {
    await drop(page, EML);
    await dispatchDrop(page, asItems([CSV, CSV2, CSV3, LOG]), false);
    await page.waitForFunction(() => !!(window as any).app._timelineCurrent);
    await page.evaluate(() => {
      const a = (window as any).app;
      a._switchWorkspaceEntry(a.workspace.entries[0].id);
    });
    await settle(page);
    let s = await state(page);
    expect(s.timeline).toBe(false);
    expect(s.shown).toBe('phishing-example.eml');
    const all = ['json-example.csv', 'timeline-merge-second.csv', 'timeline-merge-chrono-older.csv', 'apache-access-example.log'];
    expect(s.entries[1].files).toEqual(all);

    await pick(page, 'json-example.csv');
    s = await state(page);
    expect(s.sources).toEqual(all);

    // The same set again, in another order, shows that entry.
    await drop(page, EML);
    await drop(page, LOG, CSV3, CSV, CSV2);
    s = await state(page);
    expect(s.entries).toHaveLength(2);
    expect(s.active).toBe('json-example.csv');
    expect(s.sources).toEqual(all);
  });

  for (const kept of [true, false]) {
    test(`switched-off sources stay off after a round trip (${kept ? 'kept view' : 'rebuilt view'})`, async ({ page }) => {
      if (!kept) await page.evaluate('LoupeWorkspace.MAX_LIVE_TIMELINE_BYTES = 0');
      await drop(page, CSV);
      await dropMerge(page, CSV2, LOG);
      await timelineSettled(page);
      await page.evaluate(() => {
        const v = (window as any).app._timelineCurrent;
        v._toggleSource(v._sources[1].sourceId);
        (window as any).__beforeView = v;
      });
      await drop(page, EML);
      expect(await page.evaluate(() => {
        const e = (window as any).app.workspace.entries[0];
        return !!(e.view && e.view.live);
      })).toBe(kept);

      await pick(page, 'json-example.csv');
      const s = await state(page);
      expect(s.sources).toEqual(['json-example.csv', 'timeline-merge-second.csv (off)', 'apache-access-example.log']);
      expect(await page.evaluate(() => (window as any).app._timelineCurrent === (window as any).__beforeView)).toBe(kept);
      await expect(page.locator('.tl-source-chip')).toHaveCount(3);
      await expect(page.locator('.tl-source-chip-off')).toHaveCount(1);
    });
  }

  test('a kept view comes back with its query', async ({ page }) => {
    await drop(page, CSV);
    await dropMerge(page, CSV2);
    await timelineSettled(page);
    await page.evaluate(() => (window as any).app._timelineCurrent._applyQueryString('source:"timeline-merge-second.csv"'));
    await drop(page, EML);
    await pick(page, 'json-example.csv');
    expect(await page.evaluate(() => (window as any).app._timelineCurrent._queryStr))
      .toBe('source:"timeline-merge-second.csv"');
    await expect(page.locator('#timeline-root .timeline-view')).toBeVisible();
  });

  test('removing the first source renames the entry', async ({ page }) => {
    await drop(page, CSV);
    await dropMerge(page, CSV2);
    await page.locator('.tl-source-chip', { hasText: 'json-example.csv' }).locator('.tl-source-trash').click();
    await settle(page);
    let s = await state(page);
    expect(s.entries).toEqual([{ name: 'timeline-merge-second.csv', kind: 'timeline', files: ['timeline-merge-second.csv'] }]);
    expect(s.shown).toBe('timeline-merge-second.csv');

    // The removed file is no longer part of any entry.
    await drop(page, CSV);
    s = await state(page);
    expect(s.entries.map(e => e.name)).toEqual(['timeline-merge-second.csv', 'json-example.csv']);
  });

  test('dropping a merged file shows the Timeline that holds it', async ({ page }) => {
    await drop(page, CSV);
    await dropMerge(page, CSV2);
    await drop(page, EML);
    await drop(page, CSV2);
    const s = await state(page);
    expect(s.entries).toHaveLength(2);
    expect(s.active).toBe('json-example.csv');
    expect(s.sources).toEqual(['json-example.csv', 'timeline-merge-second.csv']);
  });

  test('a database that is not browser history leaves a multi-file drop as its own entry', async ({ page }) => {
    await drop(page, SQL, CSV);
    const s = await state(page);
    expect(s.sources).toEqual(['json-example.csv']);
    expect(s.entries.map(e => e.name)).toEqual(['json-example.csv', 'example.sqlite']);
    expect(s.active).toBe('json-example.csv');
  });

  test('a packet capture Timeline takes no merges', async ({ page }) => {
    await drop(page, PCAP);
    expect((await state(page)).timeline).toBe(true);
    await expect(page.locator('.tl-add-source-btn')).toBeHidden();
    await page.evaluate(() => {
      const dt = new DataTransfer();
      dt.items.add(new File(['x'], 'x.csv'));
      window.dispatchEvent(new DragEvent('dragenter', { bubbles: true, cancelable: true, dataTransfer: dt }));
    });
    await expect(page.locator('#drag-overlay')).not.toHaveClass(/drop-split/);
  });

  test('switching straight back while a merge is pending still merges it', async ({ page }) => {
    await drop(page, EML);
    await drop(page, CSV);
    await dispatchDrop(page, [{ rel: LOG }], true);
    await page.evaluate(() => {
      const a = (window as any).app;
      a._switchWorkspaceEntry(a.workspace.entries[0].id);
      a._switchWorkspaceEntry(a.workspace.entries[1].id);
    });
    await settle(page);
    const s = await state(page);
    expect(s.active).toBe('json-example.csv');
    expect(s.timeline).toBe(true);
    expect(s.sources).toEqual(['json-example.csv', 'apache-access-example.log']);
  });

  test('closing a Timeline while it mounts keeps every file for later', async ({ page }) => {
    await dispatchDrop(page, asItems([CSV, CSV2]), false);
    await page.evaluate(() => (window as any).app._closeWorkspaceView());
    await settle(page);
    let s = await state(page);
    expect(s.timeline).toBe(false);
    expect(s.closed).toBe(true);
    expect(s.entries[0].files).toEqual(['json-example.csv', 'timeline-merge-second.csv']);

    await pick(page, 'json-example.csv');
    s = await state(page);
    expect(s.sources).toEqual(['json-example.csv', 'timeline-merge-second.csv']);
  });

  // The delimited parser turns any bytes into rows, so a Timeline name on
  // a binary must not decide the route: the file would get a grid and no
  // analysis.
  for (const name of ['invoice.csv', 'export.tsv', 'access.log', 'csv']) {
    test(`an executable named ${name} is analysed, not shown as a Timeline`, async ({ page }) => {
      await drop(page, { rel: EXE, name });
      const s = await state(page);
      expect(s.timeline).toBe(false);
      expect(s.shown).toBe(name);
      expect(s.entries.map(e => e.kind)).toEqual(['file']);
      const r = await page.evaluate(() => {
        const a = (window as any).app;
        return { id: a.currentResult && a.currentResult.dispatchId, risk: a.findings && a.findings.risk };
      });
      expect(r.id).toBe('pe');
      expect(r.risk).toBeTruthy();
    });
  }

  test('a text format with its own magic is not a Timeline either', async ({ page }) => {
    await drop(page, { rel: 'examples/office/example.rtf', name: 'notes.csv' });
    const s = await state(page);
    expect(s.timeline).toBe(false);
    expect(await page.evaluate(() => (window as any).app.currentResult.dispatchId)).toBe('rtf');
  });

  test('an executable named like a log does not merge into a Timeline', async ({ page }) => {
    await drop(page, CSV);
    await dropMerge(page, { rel: EXE, name: 'more.csv' });
    const s = await state(page);
    expect(s.sources).toEqual(['json-example.csv']);
    expect(s.entries.map(e => e.name)).toEqual(['json-example.csv', 'more.csv']);
  });

  test('UTF-16 and control-delimited text still open as a Timeline', async ({ page }) => {
    const rows = ['time,user,action', '2024-01-01T00:00:00Z,alice,login', '2024-01-01T00:01:00Z,bob,logout'];
    const utf16 = Buffer.concat([Buffer.from([0xFF, 0xFE]), Buffer.from(rows.join('\r\n'), 'utf16le')]);
    await page.evaluate(async (b64) => {
      const bin = atob(b64); const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      await (window as any).__loupeTest.loadBytes('excel-unicode.csv', u8);
    }, utf16.toString('base64'));
    await settle(page);
    expect((await state(page)).timeline).toBe(true);
  });

  test('split-out moves a source to its own entry', async ({ page }) => {
    await drop(page, CSV);
    await dropMerge(page, CSV2, LOG);
    await page.locator('.tl-source-chip', { hasText: 'timeline-merge-second.csv' }).locator('.tl-source-split').click();
    await settle(page);
    let s = await state(page);
    expect(s.sources).toEqual(['json-example.csv', 'apache-access-example.log']);
    expect(s.active).toBe('json-example.csv');
    expect(s.entries.map(e => e.name)).toEqual(['json-example.csv', 'timeline-merge-second.csv']);

    await pick(page, 'timeline-merge-second.csv');
    s = await state(page);
    expect(s.sources).toEqual(['timeline-merge-second.csv']);
    expect(s.entries.find(e => e.name === 'json-example.csv')!.files)
      .toEqual(['json-example.csv', 'apache-access-example.log']);
  });
});
