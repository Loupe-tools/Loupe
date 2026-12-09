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

test('the zone a cell names is found by the Timeline wherever it stands; a comment holds none', () => {
  // Date.parse ignores a zone word before the date, and a `(` it does not
  // see closed hides the rest of the text: both read in the machine's zone.
  assert.equal(_tlParseTimestamp('UTC 2024-01-01 10:00:00'), T);
  assert.equal(_tlParseTimestamp('[UTC] Jan 1 2024 10:00:00'), T);
  assert.equal(_tlParseTimestamp('EST Jan 1 2024 10:00:00'), T + 5 * 3600000);
  assert.equal(_tlParseTimestamp('GMT+0100 Jan 1 2024 10:00'), T - 3600000);
  assert.equal(_tlParseTimestamp('Jan 1 2024 EST 10:00'), T + 5 * 3600000);
  assert.equal(_tlParseTimestamp('Jan 1 2024 10:00:00 (local time'), T);
  assert.equal(_tlParseTimestamp('Mon Jan 01 2024 10:00:00 (Eastern'), T);
  assert.equal(_tlParseTimestamp('1/1/2024 10:00 (server'), T);
  assert.equal(_tlParseTimestamp('Jan 1 2024 10:00:00 ((a) b'), T);
  // An offset inside a comment is no zone, closed or not.
  assert.equal(_tlParseTimestamp('2024-01-01 10:00:00 (local time +0100'), T);
  assert.equal(_tlParseTimestamp('2024-01-01 10:00:00 ((nested) +0100) GMT'), T);
  // An ISO time followed by a zone word or an offset after a space.
  assert.equal(_tlParseTimestampFast('2024-01-01 10:00:00 EST', 'iso'), T + 5 * 3600000);
  assert.equal(_tlParseTimestampFast('2024-01-01T10:00:00 -0500', 'iso'), T + 5 * 3600000);
  // The last zone written counts, as in Date.parse.
  assert.equal(_tlParseTimestamp('Jan 1 2024 10:00:00 +0100 GMT'), T);
  assert.equal(_tlParseTimestamp('Jan 1 2024 10:00:00 EST+1'), T - 3600000);
  // A malformed offset is no time, as Date.parse has it.
  assert.ok(Number.isNaN(_tlParseTimestamp('Jan 1 2024 10:00:00 +12345')));
});

test('an offset or a zone after the date or the time reads as Date.parse reads it: after the year, after AM / PM, when the time comes first', () => {
  // git's default form, and its kin.
  assert.equal(_tlParseTimestamp('Mon Jan 1 10:00:00 2024 -0500'), T + 5 * 3600000);
  assert.equal(_tlParseTimestamp('Jan 1 10:00:00 2024 +0100'), T - 3600000);
  assert.equal(_tlParseTimestamp('10:00:00 01/01/2024 -0500'), T + 5 * 3600000);
  assert.equal(_tlParseTimestamp('10:00:00 Jan 1 2024 -0500'), T + 5 * 3600000);
  assert.equal(_tlParseTimestamp('1/1/2024 10:00:00 AM-05:00'), T + 5 * 3600000);
  // A comma between the time and its zone, which Date.parse refuses.
  assert.equal(_tlParseTimestamp('Jan 1 2024 10:00:00, -0500'), T + 5 * 3600000);
  assert.equal(_tlParseTimestamp('1/1/2024 10:00:00, EST'), T + 5 * 3600000);
  // A `-` after the date's numbers or its month is the date's, the time first.
  assert.equal(_tlParseTimestamp('10:00 01-01-2024'), T);
  assert.equal(_tlParseTimestamp('10:00 01-Jan-2024'), T);
  // Every form below names its zone where Date.parse reads it (whatever
  // the machine's zone), and the two agree on each one it reads.
  const dates = ['Jan 1 2024', 'Mon Jan 1', '1 Jan 2024', '01-Jan-2024', '1/1/2024', 'Monday, January 1, 2024', '2024/01/01'];
  const times = ['10:00', '10:00:00', '10:00:00.123', '2:30 PM', '2:30:00 am'];
  const zones = [' -0500', ' +0530', ' +01', '+0100', ' -05:00', '-05:00', ' GMT-0500', ' UTC', ' EST', ' Z', ' +0000 (UTC)', ' -0500 (EST)', ' UTC +0100', ' EST -0100'];
  let n = 0;
  for (const d of dates) for (const t of times) for (const z of zones) {
    for (const s of [d + ' ' + t + z, d + ' ' + t + ' 2024' + z, t + ' ' + d + z, d + ', ' + t + z]) {
      const want = Date.parse(s);
      if (!Number.isFinite(want)) continue;
      n++;
      assert.equal(_tlParseTimestamp(s), want, s);
    }
  }
  assert.ok(n > 1000, n);
});

test('the same text gives the same time under nine zones, daylight-saving edges included', { timeout: 120000 }, () => {
  const dates = ['Jan 1 2024', 'Mar 10 2024', 'Mar 31 2024', 'Apr 7 2024', 'Sep 29 2024', 'Oct 27 2024', 'Nov 3 2024', '3/10/2024', '2024/03/31', '2024-03-10', 'Mon, 10 Mar 2024'];
  const times = ['02:30:00', '01:30', '2:30 AM', '02:45:00.5', '10'];
  const zones = ['', ' UTC', ' EST', ' +0100', ' GMT-05:00', ' (x', ' (EST)', ' (local +0100', 'Z'];
  const strs = [];
  for (const d of dates) for (const t of times) for (const z of zones) strs.push(d + ' ' + t + z, z.trim() + ' ' + d + ' ' + t);
  const script = `
    const { loadModules } = require(${JSON.stringify(path.join(REPO, 'tests', 'helpers', 'load-bundle.js'))});
    const c = loadModules(['src/constants.js', 'src/app/timeline/timeline-parser-helpers.js', 'src/app/timeline/timeline-helpers.js'], { expose: ['_tlParseTimestamp', '_tlParseTimestampFast'] });
    const strs = JSON.parse(require('fs').readFileSync(0, 'utf8'));
    process.stdout.write(JSON.stringify(strs.map(s => [c._tlParseTimestamp(s), c._tlParseTimestampFast(s, 'iso')].map(v => Number.isFinite(v) ? v : null))));`;
  let first = null;
  for (const tz of ['UTC', 'America/New_York', 'America/St_Johns', 'Asia/Kolkata', 'Australia/Lord_Howe', 'Etc/GMT+12', 'Europe/London', 'Pacific/Chatham', 'Pacific/Kiritimati']) {
    const r = spawnSync(process.execPath, ['-e', script], { input: JSON.stringify(strs), env: Object.assign({}, process.env, { TZ: tz }), encoding: 'utf8', timeout: 60000 });
    assert.equal(r.status, 0, r.stderr);
    const got = JSON.parse(r.stdout);
    if (!first) { first = got; continue; }
    const differ = strs.filter((s, i) => JSON.stringify(got[i]) !== JSON.stringify(first[i]));
    assert.deepEqual(differ, [], tz);
  }
  // Most of them are times.
  assert.ok(first.filter(x => x[0] !== null).length > strs.length / 2);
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
