'use strict';
// ════════════════════════════════════════════════════════════════════════════
// timeline-utc.test.js — a time with no zone written is UTC, in the fast
// path as in the slow one, whatever the machine's zone.
//
// The Timeline reads every time as UTC. `Date.parse` reads a time with no
// zone in the machine's zone: the fast path's ISO branch and the slow
// path's last `Date.parse` fallback did, so a span moved with the zone and
// one answer could mix the two readings (EVTX cells, which lose their `Z`
// in the worker, read as local). Run in a zone of its own (America/New_York,
// five hours from UTC in January); a time with a zone written reads as
// written. Then the same through loupe_rows, in a child process in that
// zone.
// ════════════════════════════════════════════════════════════════════════════

process.env.TZ = 'America/New_York';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'src/constants.js',
  'src/app/timeline/timeline-parser-helpers.js',
  'src/app/timeline/timeline-helpers.js',
], { expose: ['_tlParseTimestamp', '_tlParseTimestampFast'] });
const { _tlParseTimestamp, _tlParseTimestampFast } = ctx;

const REPO = path.resolve(__dirname, '..', '..');
const T = Date.UTC(2024, 0, 1, 10, 0, 0);

test('the zone this test runs in is not UTC', () => {
  assert.equal(new Date(2024, 0, 1).getTimezoneOffset(), 300);
});

test('an ISO time with no zone is UTC in the fast path and the slow one', () => {
  for (const s of ['2024-01-01 10:00:00', '2024-01-01T10:00:00', '2024-01-01 10:00:00.000']) {
    assert.equal(_tlParseTimestamp(s), T, s);
    assert.equal(_tlParseTimestampFast(s, 'iso'), T, s);
  }
  // EVTX cells as the worker writes them (its `Z` taken off).
  assert.equal(_tlParseTimestampFast('2017-12-13 14:48:10.293', 'iso'), Date.UTC(2017, 11, 13, 14, 48, 10, 293));
});

test('a form only Date.parse reads, with no zone, is UTC', () => {
  for (const s of ['Jan 1 2024 10:00:00', 'January 1, 2024 10:00 AM', '2024/01/01 10:00:00', '1/1/2024 10:00:00', 'Mon Jan 01 2024 10:00:00', '2024-01-01T10:00']) {
    assert.equal(_tlParseTimestamp(s), T, s);
    assert.equal(_tlParseTimestampFast(s, 'generic'), T, s);
  }
  assert.equal(_tlParseTimestamp('12 Jan 2024'), Date.UTC(2024, 0, 12));
});

test('a time with a zone written reads as written', () => {
  assert.equal(_tlParseTimestamp('2024-01-01 10:00:00+02:00'), T - 2 * 3600000);
  assert.equal(_tlParseTimestamp('2024-01-01T10:00:00Z'), T);
  assert.equal(_tlParseTimestamp('Tue, 01 Jan 2024 10:00:00 +0200'), T - 2 * 3600000);
  assert.equal(_tlParseTimestamp('Mon Jan 01 2024 10:00:00 GMT+0200 (Central European Standard Time)'), T - 2 * 3600000);
  assert.equal(_tlParseTimestamp('Jan 1 2024 10:00:00 EST'), T + 5 * 3600000);
  assert.equal(_tlParseTimestamp('Jan 1 2024 10:00:00 PST'), T + 8 * 3600000);
  assert.equal(_tlParseTimestamp('Jan 1 2024 10:00:00 GMT'), T);
  assert.equal(_tlParseTimestamp('1/1/2024 10:00:00 AM UTC'), T);
  // A zone in parentheses is a comment to Date.parse: no zone.
  assert.equal(_tlParseTimestamp('Jan 1 2024 10:00:00 (UTC)'), T);
});

test('text too long to be a time is none, and costs a bounded look', () => {
  // (Date.parse takes this: a comment in parentheses is skipped.)
  const padded = 'Jan 1 2024 10:00:00' + ' '.repeat(200) + '(x)';
  assert.ok(Number.isFinite(Date.parse(padded)));
  assert.ok(Number.isNaN(_tlParseTimestamp(padded)));
  const long = '1:00' + ' '.repeat(1e6) + '+0';
  const t0 = Date.now();
  assert.ok(Number.isNaN(_tlParseTimestamp(long)));
  assert.ok(Date.now() - t0 < 1000);
});

test('loupe_rows reads an EVTX log and a table of times with no zone in UTC, whatever the server\'s zone', { timeout: 120000 }, () => {
  const bundle = path.join(REPO, 'dist', 'loupe-mcp.js');
  assert.ok(fs.existsSync(bundle), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  const script = `
    const L = require(${JSON.stringify(bundle)});
    (async () => {
      const an = L.LoupeAnalyser.create({ timeoutMs: 60000, log: () => {} });
      const tools = L.LoupeTools.create({ R: L.reportRealm(), analyser: an, roots: L.LoupeFiles.makeRoots([${JSON.stringify(path.join(REPO, 'examples'))}]), log: () => {} });
      const a = await tools.call('loupe_rows', { path: 'forensics/example-security.evtx', query: '[Event ID]=4624', limit: 1 });
      const b = await tools.call('loupe_rows', { path: 'office/example.csv', limit: 1 });
      process.stdout.write(JSON.stringify([a.text, b.text, new Date(2024, 0, 1).getTimezoneOffset()]));
      await an.close();
    })();`;
  const r = spawnSync(process.execPath, ['-e', script], { env: Object.assign({}, process.env, { TZ: 'America/New_York' }), encoding: 'utf8', timeout: 100000 });
  assert.equal(r.status, 0, r.stderr);
  const [evtx, , offset] = JSON.parse(r.stdout);
  assert.equal(offset, 300);
  assert.match(evtx, /25 of 126 rows match; by the time column `Timestamp`, from 2017-12-13T14:48:10\.293Z to 2017-12-13T15:12:26\.450Z\./);
});
