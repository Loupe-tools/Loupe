'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-parity.test.js — dist/loupe-mcp.js gives the page's report.
//
// The page and the Node build run one analysis (App._analyseFile). For each
// fixture in tests/e2e-fixtures/expected.jsonl this test analyses the bytes
// with the built Node program and requires:
//
//   • the verdict tier is the one expected.jsonl pins (for a log or table
//     the page opens as a Timeline, the tier its bytes get without a view);
//   • the report equals the page's report of the same bytes without a view
//     (the digest node-parity.spec.ts recorded), except for NODE_GAPS;
//   • the report equals the page's report of the file opened in its view,
//     except for VIEW: fixtures whose page view adds what it finds in the
//     text it renders, which the page's contents scan does not see either,
//     and the Timeline files, whose view has no report;
//   • every difference is declared in the report's `unavailable`;
//   • no first screen (the Summary's, loupe_open's) says nothing was found
//     while the report holds a finding or an indicator above info, or
//     files it did not analyse (tests/helpers/first-screen.js).
//
// Both lists may only shrink: an entry that no longer differs fails too.
// On a mismatch the Node build's reports are written to
// dist/node-parity/node/ (see node-parity.spec.ts for the page's).
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { Worker } = require('node:worker_threads');
const parity = require('../helpers/node-parity.js');
const { nothingFoundProblems, treeProblems } = require('../helpers/first-screen.js');

// The baseline was recorded at a fixed "now" (tests/helpers/fixed-clock.js):
// a finding such as "certificate expired" depends on today's date. So the
// comparison runs in a second process started with that clock preloaded;
// the analysis thread inherits a process's start-up options, and nothing
// else may hand it any (the node-contract gate).
const FIXED_CLOCK = path.join(__dirname, '..', 'helpers', 'fixed-clock-preload.js');
const UNDER_FIXED_CLOCK = Date.__loupeFixed === true;

const BUNDLE = path.join(parity.REPO, 'dist', 'loupe-mcp.js');

// What this build cannot do that the page does, by fixture.
const NODE_GAPS = {
  'examples/pdf/qr-example.pdf': 'qr',     // no canvas: the PDF page is not rasterised for QR codes
};

// The page's view of these files adds indicators, decoded layers or YARA
// input from the text it renders (a binary's strings, a certificate's
// printed fields, a document's displayed text, a JSON table). Node, like
// the page's contents scan, has no view; the report says so (`view`).
const VIEW = [
  'examples/archives/example.gz',
  'examples/crypto/example-san.pem',
  'examples/crypto/google-chain.pem',
  'examples/crypto/private-example.key',
  'examples/elf/example',
  'examples/elf/overlay-zip-elf',
  'examples/email/example.msg',
  'examples/forensics/example.sqlite',
  'examples/json/array-of-objects-example.json',
  'examples/macos-scripts/example.applescript',
  'examples/macos-scripts/example.jxa',
  'examples/macos-scripts/example.scpt',
  'examples/macos-scripts/property-dropper.applescript',
  'examples/macos-system/example-binary.plist',
  'examples/macos-system/example.dylib',
  'examples/macos-system/example.plist',
  'examples/macos-system/overlay-random.dylib',
  'examples/npm/malicious-postinstall.tgz',
  'examples/npm/npm-example.tgz',
  'examples/office/example.doc',
  'examples/office/example.rtf',
  'examples/office/malicious-objects.rtf',
  'examples/office/ole-objects.doc',
  'examples/office/ole-objects.docx',
  'examples/office/ole-objects.ppt',
  'examples/office/packaged-docm.rtf',
  'examples/onenote/embedded-docm.one',
  'examples/pdf/example.pdf',
  'examples/pdf/javascript-example.pdf',
  'examples/pe/dotnet-loader.exe',
  'examples/pe/example.dll',
  'examples/pe/example.xll',
  'examples/pe/overlay-post-authenticode.exe',
  'examples/pe/signed-example.dll',
  'examples/pe/signed-example.exe',
  'examples/windows-installers/nsis-lzma-solid.exe',
  'examples/windows-scripts/example.lnk',
];

// `Date.now()` as a worker thread started from this process sees it.
function threadNow() {
  return new Promise((resolve, reject) => {
    const w = new Worker('require("node:worker_threads").parentPort.postMessage(Date.now())', { eval: true });
    w.once('message', resolve);
    w.once('error', reject);
  });
}

function readJsonl(p) {
  return fs.readFileSync(p, 'utf8').split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
}

test('the Node build analyses every fixture as the page does', { timeout: 15 * 60 * 1000 }, async () => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  if (!UNDER_FIXED_CLOCK) {
    const env = Object.assign({}, process.env);
    delete env.NODE_TEST_CONTEXT;   // the second process reports in plain text
    const r = spawnSync(process.execPath, ['--require', FIXED_CLOCK, __filename], { env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    const out = (r.stdout || '') + (r.stderr || '');
    const line = /^# node-parity: .*$/m.exec(out);
    if (line) process.stdout.write(line[0] + '\n');
    assert.equal(r.status, 0, out.slice(-6000));
    return;
  }
  // The analysis thread must be on the fixed clock too.
  assert.equal(await threadNow(), require('../helpers/fixed-clock.js').FIXED_NOW, 'the analysis thread is not on the fixed clock');
  const L = require(BUNDLE);
  const expected = readJsonl(path.join(parity.REPO, 'tests', 'e2e-fixtures', 'expected.jsonl'));
  const base = new Map(parity.readBaseline().map(r => [r.path, r]));
  assert.deepEqual(expected.map(r => r.path).filter(p => !base.has(p)), [],
    'fixtures not in tests/fixtures/node-parity.jsonl: LOUPE_UPDATE=1 python scripts/run_tests_e2e.py tests/e2e-fixtures/node-parity.spec.ts');

  const R = L.reportRealm();
  const roots = L.LoupeFiles.makeRoots([path.join(parity.REPO, 'examples')]);
  const an = L.LoupeAnalyser.create({ timeoutMs: 120000, memoryMb: 1024, cacheEntries: 1 });
  const problems = [];
  const dump = (rel, report) => {
    const dir = path.join(parity.REPO, 'dist', 'node-parity', 'node');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, rel.replace(/\//g, '__') + '.json'), JSON.stringify(JSON.parse(parity.normalise(report)), null, 1));
  };
  const view = new Set(VIEW);
  const t0 = performance.now();   // not `Date`: the clock is fixed
  try {
    for (const rec of expected) {
      const rel = rec.path;
      const b = base.get(rel);
      const { entry } = await an.open(L.LoupeFiles.locate(roots, path.join(parity.REPO, rel)), { roots });
      const r = entry.report;
      if (!r) { problems.push(rel + ': no report'); continue; }
      if (!!rec.timeline !== !!b.timeline) problems.push(rel + ': opens as a Timeline in expected.jsonl ' + rec.timeline + ', in the baseline ' + b.timeline);
      const gap = NODE_GAPS[rel];
      const declared = new Set(r.unavailable.map(u => u.id));
      if (r.root.severity !== rec.risk && !gap) problems.push(rel + ': tier ' + r.root.severity + ', expected ' + rec.risk);
      for (const text of [R.LoupeReportMarkdown.render(r, { reader: 'tools' }), R.LoupeReportMarkdown.render(r, { reader: 'page', budget: 4000 }), R.LoupeViews.overview(r).text]) {
        for (const p of nothingFoundProblems(r, text).concat(treeProblems(r, text))) problems.push(rel + ': ' + p);
      }
      const d = parity.digest(r);
      if (gap) {
        if (d === b.headless) problems.push(rel + ': matches the page now; remove it from NODE_GAPS');
        if (!declared.has(gap)) problems.push(rel + ': the report does not declare `' + gap + '` unavailable');
      } else if (d !== b.headless) {
        problems.push(rel + ': report differs from the page\'s (dist/node-parity/node/)');
        dump(rel, r);
      }
      const opened = d === b.opened;
      if (rec.timeline) {
        // The page shows a Timeline, which has no report to compare.
        if (view.has(rel)) problems.push(rel + ': opens as a Timeline; remove it from VIEW');
      } else if (view.has(rel)) {
        if (b.opened === b.headless) problems.push(rel + ': the page\'s view no longer adds anything; remove it from VIEW');
        if (!declared.has('view')) problems.push(rel + ': the report does not declare `view` unavailable');
      } else if (!opened && !gap) {
        problems.push(rel + ': differs from the page\'s opened report; a new view-only difference? (VIEW)');
      }
    }
  } finally {
    await an.close();
  }
  for (const p of VIEW) if (!expected.some(r => r.path === p)) problems.push(p + ': in VIEW but not a fixture');
  for (const p of Object.keys(NODE_GAPS)) if (!expected.some(r => r.path === p)) problems.push(p + ': in NODE_GAPS but not a fixture');
  process.stdout.write('# node-parity: ' + expected.length + ' fixtures in ' + ((performance.now() - t0) / 1000).toFixed(1) + ' s\n');
  assert.deepEqual(problems, []);
});
