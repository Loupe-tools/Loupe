#!/usr/bin/env node
'use strict';
// verdict_corpus_browser.js — measure the verdict over a corpus of files by
// opening each one in the test bundle, the way the app does.
//
// For formats whose analysis needs the browser (DOMParser, the YARA pass,
// decoded payloads): browser extensions, MSIX / App Installer, ClickOnce,
// X.509, and anything else. `binary_verdict_corpus.js` is the faster
// node-only route for PE / ELF / Mach-O.
//
// Usage:
//   python make.py test-build
//   node scripts/misc/verdict_corpus_browser.js <list.txt> [--out rows.jsonl]
//                                               [--show low|medium|high|critical]
//                                               [--max-mb 40]
//
// `list.txt` holds one file path per line. Prints, per renderer, the
// distribution of the renderer's tier and of the verdict (renderer + YARA
// + decoded payloads), then the rows behind every verdict at or above
// `--show`.

const fs = require('node:fs');
const path = require('node:path');

const REPO = path.resolve(__dirname, '..', '..');
const BUNDLE = path.join(REPO, 'docs', 'index.test.html');
const TIERS = ['low', 'medium', 'high', 'critical'];

async function main() {
  const args = process.argv.slice(2);
  const listPath = args.find(a => !a.startsWith('--'));
  const flag = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
  if (!listPath) {
    console.error('usage: verdict_corpus_browser.js <list.txt> [--out rows.jsonl] [--show <tier>] [--max-mb N]');
    process.exit(2);
  }
  if (!fs.existsSync(BUNDLE)) {
    console.error('docs/index.test.html is missing: run `python make.py test-build` first');
    process.exit(2);
  }
  const { chromium } = require(path.join(REPO, 'dist', 'test-deps', 'node_modules', 'playwright'));
  const maxBytes = Number(flag('--max-mb') || 40) * 1024 * 1024;
  const show = flag('--show');

  const browser = await chromium.launch();
  const page = await browser.newPage();
  await page.goto('file://' + BUNDLE);
  await page.waitForFunction(() => !!(window.__loupeTest && window.__loupeTest.ready));
  await page.evaluate(() => window.__loupeTest.ready);

  const rows = [];
  for (const f of fs.readFileSync(listPath, 'utf8').split('\n').filter(Boolean)) {
    let buf;
    try { buf = fs.readFileSync(f); } catch (e) { rows.push({ f, err: e.message }); continue; }
    if (buf.length > maxBytes) { rows.push({ f, err: 'skipped: larger than --max-mb' }); continue; }
    try {
      const r = await page.evaluate(async ({ b64, name }) => {
        const bin = atob(b64);
        const u8 = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
        // The contents scan of a package can run past the default wait.
        const snap = await window.__loupeTest.loadBytes(name, u8, { timeoutMs: 180000 });
        const app = window.app;
        return {
          format: app.currentResult && app.currentResult.dispatchId,
          renderer: snap.verdict ? snap.verdict.rendererTier : null,
          verdict: snap.risk,
          drivers: snap.verdict ? snap.verdict.drivers.map(d => `${d.severity} ${d.source}: ${d.label}`) : [],
          // The contents scan: how many files inside, which cap stopped
          // it, and every file inside rated above low.
          inner: snap.inner ? {
            total: snap.inner.total,
            limit: snap.inner.limit,
            notAnalysed: snap.inner.items.filter(it => it.status !== 'done').length,
            flagged: snap.inner.items.filter(it => it.status === 'done' && it.tier !== 'low')
              .map(it => `${it.tier} ${it.path} (${it.format}): ${it.reason}`),
          } : null,
        };
      }, { b64: buf.toString('base64'), name: path.basename(f) });
      rows.push(Object.assign({ f }, r));
    } catch (e) {
      rows.push({ f, err: String(e && e.message).slice(0, 200) });
    }
  }
  await browser.close();
  if (flag('--out')) fs.writeFileSync(flag('--out'), rows.map(r => JSON.stringify(r)).join('\n') + '\n');

  const byFormat = new Map();
  for (const r of rows.filter(x => !x.err)) {
    if (!byFormat.has(r.format)) byFormat.set(r.format, []);
    byFormat.get(r.format).push(r);
  }
  for (const [fmt, rs] of [...byFormat].sort()) {
    const dist = (k) => TIERS.map(t => `${t} ${rs.filter(r => r[k] === t).length}`).join(', ');
    console.log(`${fmt}  n=${rs.length}  renderer: ${dist('renderer')}  |  verdict: ${dist('verdict')}`);
    if (!show) continue;
    for (const r of rs.filter(x => TIERS.indexOf(x.verdict) >= TIERS.indexOf(show))) {
      console.log(`  [${r.verdict}] ${r.f}`);
      for (const d of r.drivers.slice(0, 4)) console.log(`      ${d.slice(0, 120)}`);
      if (r.inner && r.inner.flagged.length) {
        for (const d of r.inner.flagged.slice(0, 6)) console.log(`      inside: ${d.slice(0, 140)}`);
      }
    }
  }
  const errs = rows.filter(r => r.err);
  if (errs.length) console.log(`not measured: ${errs.length}`, errs.slice(0, 5));
}

main().catch(e => { console.error(e); process.exit(1); });
