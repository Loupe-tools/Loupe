'use strict';
// ════════════════════════════════════════════════════════════════════════════
// fixed-clock.js — "now" for the tests that compare whole reports.
//
// Some findings are true or false by today's date: a certificate has
// expired, a key is more than ten years old. A report recorded on one day
// would differ on the day a fixture's certificate runs out. The Node
// build's parity test and the page spec that records its baseline
// (tests/e2e-fixtures/node-parity.spec.ts, tests/unit/node-parity.test.js)
// both analyse at FIXED_NOW instead.
//
// `install()` replaces `Date` so that `new Date()` and `Date.now()` give
// FIXED_NOW; a date built from a value is unchanged. The Node test preloads
// fixed-clock-preload.js (`node --require`, which worker threads inherit)
// to call it in the analysis thread. The page spec passes FIXED_NOW to
// Playwright's clock.
// ════════════════════════════════════════════════════════════════════════════

const FIXED_NOW = Date.UTC(2026, 11, 1, 12, 0, 0);

function install() {
  const Real = Date;
  if (Real.__loupeFixed) return;
  class FixedDate extends Real {
    constructor(...args) {
      if (args.length === 0) super(FIXED_NOW);
      else super(...args);
    }
    static now() { return FIXED_NOW; }
  }
  FixedDate.__loupeFixed = true;
  globalThis.Date = FixedDate;
}

module.exports = { FIXED_NOW, install };
