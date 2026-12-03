'use strict';
// binary-invariants.js — invariants shared by the binary targets.
//
// `analyzeForSecurity` wraps its whole body in try / catch: a parse error
// becomes a `<format> parsing partially failed: <message>` row, or any
// analyser's "Analysis incomplete" entry (`findings.incomplete`,
// `analysisIncomplete()` in constants.js), and a `medium` verdict, so the
// analyst still gets a view. For a fuzzer that catch hides everything. Two
// checks see through it:
//
//   assertNoSwallowedBug  a mutated input may fail to parse ("Invalid PE
//                         signature"), but the message must not be the
//                         engine's wording for a programming error
//                         (`x is not defined`, `Cannot read properties
//                         of undefined`, `Invalid array length`, …).
//   parsedCleanly         true when the analyzer reached the end. Used on
//                         unmutated seeds: if a real fixture does not
//                         parse, the target is fuzzing the catch block.

const FAILED_RE = /parsing partially failed: /;
const BUG_RE = new RegExp([
  'is not defined',
  'is not a function',
  'is not iterable',
  'is not a constructor',
  'Cannot read propert',
  'Cannot set propert',
  'Cannot convert',
  'Cannot mix BigInt',
  'Invalid (typed )?array length',
  'Invalid string length',
  'Invalid array buffer length',
  'Maximum call stack',
  'Assignment to constant',
].join('|'));

function failureMessage(findings) {
  const first = findings && Array.isArray(findings.autoExec) ? findings.autoExec[0] : null;
  if (typeof first === 'string' && FAILED_RE.test(first)) return first;
  // Any analyser: the first lost part that carries an error message. A
  // file that ends before its structure does (`fileCutShort`, a seed the
  // harness capped) was read to its end.
  const lost = findings && Array.isArray(findings.incomplete) ? findings.incomplete.find(x => x && x.why && !/ is cut short: /.test(x.what)) : null;
  return lost ? 'analysis incomplete: ' + lost.what + ': ' + lost.why : null;
}

function parsedCleanly(findings) {
  return failureMessage(findings) === null;
}

function assertNoSwallowedBug(findings) {
  const msg = failureMessage(findings);
  if (msg && BUG_RE.test(msg)) {
    throw new Error('invariant: analyzer swallowed a programming error — ' + msg);
  }
}

module.exports = { assertNoSwallowedBug, parsedCleanly, failureMessage };
