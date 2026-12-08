'use strict';
// ════════════════════════════════════════════════════════════════════════════
// first-screen.js — does a first screen say "nothing found" over a report
// that holds something?
//
// `nothingFoundProblems(report, text)` reads the first screen of `text`
// (the Summary, or loupe_open's overview: up to the tree's first line) and
// returns what it says wrongly: "nothing Loupe checks for was found", or
// the file's own line tagged LOW (nothing found), while any node of the
// report lists a finding above info or an indicator above info (not
// nicelisted), or the contents scan did not finish, or a file inside was
// not analysed. Used by node-parity.test.js on every fixture's report and
// by report-markdown.test.js.
// ════════════════════════════════════════════════════════════════════════════

const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function holds(report) {
  const out = [];
  const walk = (n) => {
    for (const d of n.detections || []) if ((RANK[d.severity] || 0) >= RANK.low) { out.push(n.id + ': a ' + d.severity + ' finding'); break; }
    for (const x of n.indicators || []) if (!x.nicelisted && (RANK[x.severity] || 0) >= RANK.low) { out.push(n.id + ': a ' + x.severity + ' indicator'); break; }
    const st = n.analysis ? n.analysis.status : null;
    if (n.id !== '/' && n.kind === 'file' && (st === 'skipped' || st === 'pending')) out.push(n.id + ': not analysed');
    if (n.scan && (n.scan.state !== 'done' || n.scan.limit)) out.push(n.id + ': its contents scan did not finish');
    for (const c of n.children || []) walk(c);
  };
  walk(report.root);
  return out;
}

function firstScreen(text) {
  const at = text.indexOf('## What is inside');
  if (at < 0) return text;
  const rest = text.slice(at).split('\n').slice(0, 4).join('\n');
  return text.slice(0, at) + rest;
}

function nothingFoundProblems(report, text) {
  const head = firstScreen(text);
  let has = holds(report);
  const says = [];
  if (/nothing Loupe checks for was found in what it analysed, but not all of it was analysed/.test(head)) {
    // True only of a tree with nothing found in what was analysed.
    says.push('nothing found in what was analysed');
    has = has.filter(x => !/: (not analysed|its contents scan did not finish)$/.test(x));
  } else if (/nothing Loupe checks for was found/.test(head)) says.push('nothing Loupe checks for was found');
  if (/^- \*\*LOW \(nothing found\)\*\* .*`\/`/m.test(head)) says.push('the file is LOW (nothing found)');
  if (!says.length || !has.length) return [];
  return [says.join(' and ') + ', but ' + has.slice(0, 3).join('; ') + (has.length > 3 ? ' (and ' + (has.length - 3) + ' more)' : '')];
}

module.exports = { nothingFoundProblems, holds };
