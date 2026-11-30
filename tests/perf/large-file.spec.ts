// ════════════════════════════════════════════════════════════════════════════
// large-file.spec.ts — load any file(s) through the real file picker and
// report where the time goes. Opt-in (LOUPE_PERF=1 LOUPE_PERF_FILES=...).
//
//   python scripts/run_perf.py --mode file --files a.exe,b.dll [--runs 2]
//
// Per file and run it records wall-clock milestones from the moment the
// picker fires:
//
//   rendered       `currentResult` set and the loading overlay hidden
//                  (Timeline: first grid row painted)
//   sidebar        the sidebar's first full paint (`_sidebarPainted`)
//   yara           auto-YARA finished (`_yaraResults` set)
//   idle           no worker busy and nothing pending (Timeline: auto-
//                  extract / GeoIP / queued renders done), held for 300 ms
//
// plus the last job time of each worker channel (`WorkerManager.stats()`),
// CDP heap / task metrics at idle, and the top main-thread functions by
// self time from a CPU profile of the whole load. Workers are not in the
// profile; profile their code under Node (see tests/perf/README.md).
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { attachCdp, DIST_DIR, REPO_ROOT, summarise } from './perf-helpers';

const RUN = process.env.LOUPE_PERF === '1' && !!process.env.LOUPE_PERF_FILES;
const FILES = (process.env.LOUPE_PERF_FILES || '').split(',').map(s => s.trim()).filter(Boolean);
const RUNS = Math.max(1, Number(process.env.LOUPE_PERF_RUNS) || 1);
const TOP = Math.max(5, Number(process.env.LOUPE_PERF_TOP) || 25);
const REPORT = process.env.LOUPE_PERF_FILE_REPORT || path.join(DIST_DIR, 'perf-large-file.json');
const TIMEOUT_MS = Number(process.env.LOUPE_PERF_PHASE_TIMEOUT_MS) || 600_000;

type Milestones = { rendered: number; sidebar: number; yara: number; idle: number };
type ProfileRow = { fn: string; selfMs: number; pct: number };
type Sample = {
  file: string; sizeMb: number; run: number;
  milestones: Milestones;
  workers: Record<string, { ms: number; ok: boolean } | null>;
  heapMb: number; scriptMs: number; taskMs: number;
  yaraHits: number; iocs: number; risk: string | null;
  profile: ProfileRow[];
};

// CDP profile → self time per function (name + bundle line), descending.
function topSelf(profile: any, top: number): ProfileRow[] {
  const byId = new Map<number, any>();
  for (const n of profile.nodes) byId.set(n.id, n);
  const self = new Map<number, number>();
  const { samples, timeDeltas } = profile;
  for (let i = 0; i < samples.length; i++) {
    self.set(samples[i], (self.get(samples[i]) || 0) + (timeDeltas[i] || 0));
  }
  const total = timeDeltas.reduce((a: number, b: number) => a + b, 0) || 1;
  const agg = new Map<string, number>();
  for (const [id, us] of self) {
    const cf = byId.get(id).callFrame;
    const key = (cf.functionName || '(anonymous)') + (cf.lineNumber >= 0 && cf.url ? ':' + (cf.lineNumber + 1) : '');
    agg.set(key, (agg.get(key) || 0) + us);
  }
  return [...agg.entries()].sort((a, b) => b[1] - a[1]).slice(0, top)
    .map(([fn, us]) => ({ fn, selfMs: Math.round(us / 1000), pct: Math.round((us / total) * 1000) / 10 }));
}

test.describe('Large-file performance', () => {
  test.skip(!RUN, 'set LOUPE_PERF=1 LOUPE_PERF_FILES=a,b to run');
  test.setTimeout(60 * 60 * 1000);

  test('load → render → sidebar → YARA → idle', async ({ browser }) => {
    const samples: Sample[] = [];
    for (const rel of FILES) {
      const abs = path.isAbsolute(rel) ? rel : path.join(REPO_ROOT, rel);
      const sizeMb = fs.statSync(abs).size / (1024 * 1024);
      for (let run = 1; run <= RUNS; run++) {
        const context = await browser.newContext();
        const page = await context.newPage();
        try {
          await page.goto('');
          await page.evaluate(() => (window as any).__loupeTest.ready);
          const cdp = await attachCdp(context, page);
          const session = await context.newCDPSession(page);
          await session.send('Profiler.enable');
          await session.send('Profiler.setSamplingInterval', { interval: 500 });
          await session.send('Profiler.start');

          await page.evaluate(() => { (window as any).__perfT0 = performance.now(); });
          await page.locator('#file-input').setInputFiles(abs);

          // Milestones are stamped in-page so polling latency doesn't skew them.
          const ms: Milestones = await page.evaluate(async (timeoutMs) => {
            const a = (window as any).app;
            const t0 = (window as any).__perfT0;
            const out: any = { rendered: -1, sidebar: -1, yara: -1, idle: -1 };
            let quietSince = -1;
            const deadline = performance.now() + timeoutMs;
            while (performance.now() < deadline) {
              const now = performance.now();
              const loading = !document.getElementById('loading')!.classList.contains('hidden');
              // A Timeline has no sidebar or auto-YARA: it is "rendered" at
              // its first grid paint and busy while auto-extract runs.
              const tl = a._timelineCurrent;
              const tlPainted = !!(tl && document.querySelector('#timeline-root .grid-row'));
              if (out.rendered < 0 && ((a.currentResult && !loading) || tlPainted)) out.rendered = now - t0;
              if (out.sidebar < 0 && (a._sidebarPainted || tlPainted)) out.sidebar = now - t0;
              if (out.yara < 0 && ((a._yaraResults && !a._yaraScanInProgress) || tlPainted)) out.yara = now - t0;
              const st = (window as any).WorkerManager.stats();
              const tlBusy = !!(tl && (tl._autoExtractIdleHandle || tl._postMountAutoExtractTimer
                || tl._autoExtractApplying || tl._postMountGeoipTimer || (tl._pendingTasks && tl._pendingTasks.size)));
              const busy = tlBusy || !!a._timelineLoadInFlight || Object.values(st).some((c: any) => c.busy);
              const quiet = out.rendered >= 0 && out.sidebar >= 0 && out.yara >= 0 && !busy && !loading;
              if (quiet) {
                if (quietSince < 0) quietSince = now;
                if (now - quietSince >= 300) { out.idle = quietSince - t0; break; }
              } else quietSince = -1;
              await new Promise(r => setTimeout(r, 20));
            }
            for (const k of Object.keys(out)) out[k] = Math.round(out[k]);
            return out;
          }, TIMEOUT_MS);

          const { profile } = await session.send('Profiler.stop');
          const metrics = await cdp.snapshot();
          const info = await page.evaluate(() => {
            const a = (window as any).app;
            const st = (window as any).WorkerManager.stats();
            const workers: any = {};
            for (const [k, v] of Object.entries(st)) workers[k] = (v as any).last;
            return {
              workers,
              yaraHits: (a._yaraResults || []).length,
              iocs: a._timelineCurrent ? 0 : (a.findings && a.findings.interestingStrings ? a.findings.interestingStrings.length : 0),
              risk: a.findings ? a.findings.risk : null,
            };
          });
          const s: Sample = {
            file: path.basename(abs), sizeMb: Math.round(sizeMb * 10) / 10, run,
            milestones: ms, workers: info.workers,
            heapMb: Math.round(metrics.jsHeapUsedMb), scriptMs: Math.round(metrics.scriptDurationMs),
            taskMs: Math.round(metrics.taskDurationMs),
            yaraHits: info.yaraHits, iocs: info.iocs, risk: info.risk,
            profile: topSelf(profile, TOP),
          };
          samples.push(s);
          // eslint-disable-next-line no-console
          console.log(`[perf-file] ${s.file} run ${run}: ` + JSON.stringify({ ...s, profile: undefined }));
          expect(ms.idle, `${s.file} never went idle`).toBeGreaterThanOrEqual(0);
        } finally {
          await context.close();
        }
      }
    }

    fs.mkdirSync(path.dirname(REPORT), { recursive: true });
    fs.writeFileSync(REPORT, JSON.stringify({ schemaVersion: 1, createdAt: new Date().toISOString(), samples }, null, 2));

    const lines: string[] = ['', '## Large-file milestones (ms, median across runs)', '',
      '| File | MB | rendered | sidebar | YARA | idle | yara worker | encoded | iocExtract | heap MB |',
      '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|'];
    for (const file of [...new Set(samples.map(s => s.file))]) {
      const ss = samples.filter(s => s.file === file);
      const med = (f: (s: Sample) => number) => Math.round(summarise(ss.map(f)).median);
      const w = (k: string) => med(s => (s.workers[k] ? s.workers[k]!.ms : NaN));
      lines.push(`| ${file} | ${ss[0].sizeMb} | ${med(s => s.milestones.rendered)} | ${med(s => s.milestones.sidebar)} | ` +
        `${med(s => s.milestones.yara)} | ${med(s => s.milestones.idle)} | ${w('yara')} | ${w('encoded')} | ${w('iocExtract')} | ${med(s => s.heapMb)} |`);
    }
    for (const s of samples.filter(x => x.run === 1)) {
      lines.push('', `### ${s.file} — main-thread self time (run 1)`, '', '| ms | % | function |', '|---:|---:|---|');
      for (const r of s.profile) lines.push(`| ${r.selfMs} | ${r.pct} | \`${r.fn}\` |`);
    }
    // eslint-disable-next-line no-console
    console.log(lines.join('\n') + `\n\n[perf-file] report: ${REPORT}\n`);
  });
});
