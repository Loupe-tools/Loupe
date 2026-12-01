'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-parity.js — what the Node build's parity test compares.
//
// The page and dist/loupe-mcp.js run the same analysis (App._analyseFile,
// src/app/app-inner-scan.js). tests/e2e-fixtures/node-parity.spec.ts
// records, for every fixture in tests/e2e-fixtures/expected.jsonl, a digest
// of the page's reports in BASELINE; tests/unit/node-parity.test.js holds
// the Node build to it. A report is compared without the two fields that
// say which program made it: `tool.version` and `unavailable`.
// ════════════════════════════════════════════════════════════════════════════

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const REPO = path.resolve(__dirname, '..', '..');
const BASELINE = path.join(REPO, 'tests', 'fixtures', 'node-parity.jsonl');

function normalise(report) {
  const r = JSON.parse(typeof report === 'string' ? report : JSON.stringify(report));
  r.tool.version = null;
  r.unavailable = [];
  return JSON.stringify(r);
}

const digest = (report) => crypto.createHash('sha256').update(normalise(report)).digest('hex');

function readBaseline() {
  return fs.readFileSync(BASELINE, 'utf8').split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
}

module.exports = { REPO, BASELINE, normalise, digest, readBaseline };
