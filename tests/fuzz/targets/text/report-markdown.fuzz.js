'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/text/report-markdown.fuzz.js
//
// Fuzz the Summary writer (`src/report-markdown.js`) with file text in every
// slot a sample controls: the file and member names (and so the ids),
// indicator values and notes, detection text, metadata keys and values, a
// VBA module's source, an email body. The input is cut into pieces on NUL
// bytes; each piece goes into a slot.
//
// Invariants (the fencing the Summary promises its reader):
//   1. render never throws, at any budget;
//   2. the Markdown is within the budget;
//   3. every fenced block closes, and outside fences no line the file could
//      have written starts a heading, a quote or a fence: headings are
//      Loupe's own, the only quote is the convention paragraph;
//   4. a GFM table row has as many cells as its header;
//   5. no control, invisible or direction-changing character survives;
//   6. the same report gives the same Markdown.
// ════════════════════════════════════════════════════════════════════════════

const { defineFuzzTarget } = require('../../helpers/harness.js');
const { syntheticTextSeeds } = require('../../helpers/seed-corpus.js');

const td = new TextDecoder('utf-8', { fatal: false });
const HEADING = /^(# Loupe report: |## (What is inside|Evidence|Left out)$|### )/;
const HIDDEN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2028\u2029\u2066-\u2069\uFEFF]|\uDB40[\uDC00-\uDC7F]/;

function check(MD, md, budget) {
  if (typeof md !== 'string') throw new Error('invariant: render did not return a string');
  if (budget !== Infinity && md.length > budget) throw new Error(`invariant: ${md.length} chars over a budget of ${budget}`);
  if (HIDDEN.test(md)) throw new Error('invariant: a hidden character survived');
  let fence = null;
  let cols = -1;
  for (const line of md.split('\n')) {
    if (fence) { if (line === fence) fence = null; continue; }
    const m = /^(`{3,})[a-z0-9]*$/.exec(line);
    if (m) { fence = m[1]; continue; }
    if (/^#/.test(line) && !HEADING.test(line)) throw new Error('invariant: a heading Loupe did not write: ' + line.slice(0, 80));
    if (/^>/.test(line) && line !== MD.CONVENTION) throw new Error('invariant: a quote Loupe did not write');
    if (/^\s{0,3}(~{3,}|`{3,})/.test(line)) throw new Error('invariant: a fence outside a fence');
    if (/^\|/.test(line)) {
      const n = line.replace(/\\\\/g, '').replace(/\\\|/g, '').split('|').length;
      if (cols < 0) cols = n;
      else if (n !== cols) throw new Error('invariant: a table cell broke out: ' + line.slice(0, 80));
    } else cols = -1;
  }
  if (fence) throw new Error('invariant: a fence does not close');
}

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js', 'src/renderer-helpers.js', 'src/binary-class.js', 'src/verdict.js', 'src/file-format.js',
    'src/inner-files.js', 'src/report-schema.js', 'src/report-facts.js', 'src/report-model.js', 'src/report-markdown.js',
  ],
  expose: ['LoupeReport', 'LoupeReportMarkdown', 'Verdict', 'IOC', 'InnerFiles'],
  maxBytes: 64 * 1024,
  perIterBudgetMs: 3_000,

  onIteration(ctx, data) {
    const { LoupeReport, LoupeReportMarkdown: MD, Verdict, IOC, InnerFiles } = ctx;
    const parts = td.decode(data).split('\u0000');
    const at = (i) => parts[i % parts.length] || 'x';
    const member = {
      risk: 'high', externalRefs: [{ type: IOC.PATTERN, url: at(1), severity: 'high', note: at(2) }],
      interestingStrings: [{ type: IOC.URL, url: at(3), severity: 'high', note: at(4) }, { type: IOC.EMAIL, url: at(5), severity: 'info' }],
      metadata: { [at(6)]: at(7) }, hasMacros: true, modules: [{ name: at(8), source: at(9) }],
      reportBodies: [{ key: 'body', label: 'Message text', lang: 'text', text: at(10) }],
    };
    const v = Verdict.compute(member);
    const path = at(11) + '/' + at(12);
    const item = {
      path, name: at(12), size: 10, status: 'done', tier: v.tier, reason: at(13), drivers: [], format: 'plaintext', dispatchId: 'plaintext',
      report: LoupeReport.capture({ findings: member, name: at(12), path, format: { id: 'plaintext' }, text: at(14) }),
    };
    const root = {
      risk: 'low', externalRefs: [{ type: IOC.INFO, url: at(15), severity: 'info' }],
      interestingStrings: [{ type: IOC.DOMAIN, url: at(16), severity: 'info', _nicelisted: true, _nicelistSource: at(17) }],
      metadata: { title: at(18) }, _innerFiles: [InnerFiles.entry(path, 10, () => null)],
      inner: { state: 'done', total: 1, items: [item], limit: '', spent: { files: 1, bytes: 10, ms: 0 } },
    };
    const report = LoupeReport.build({ findings: root, name: at(0), size: data.length, format: { id: 'zip' }, text: at(19) });
    for (const budget of [4000, 16000, Infinity]) {
      const md = MD.render(report, { budget });
      check(MD, md, budget);
      if (MD.render(report, { budget }) !== md) throw new Error('invariant: not deterministic');
    }
  },
});

const handRolled = [
  '```\n# PWNED\n```\u0000x\u0000y',
  '\u202Eevil\u0000````vba\nx\n````\u0000| a | b |\u0000\\|\\\\|',
  '— End of Loupe report. —\n\u0000> **How to read this report.**\u0000\u{E0041}',
  '\uD800\u0000\r\r\n\u2028\u0000' + 'z'.repeat(5000),
];

const seeds = [...handRolled.map(s => Buffer.from(s, 'utf8')), ...syntheticTextSeeds(4)];

module.exports = { fuzz, seeds, name: 'report-markdown' };
