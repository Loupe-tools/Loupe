'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-mcp-rows.test.js — loupe_rows: the rows of a log or table, read by
// the Timeline's own parsers and queried in its language, in the Node
// build's analysis thread.
//
//   • every fixture the page opens as a Timeline gives the rows and columns
//     the Timeline gives, and a query the hits it gives;
//   • the kinds the Timeline's sniffers know are read as those kinds;
//   • what cannot be served is said, not answered empty: a database that
//     is not a browser history, a file that is not rows, `is:sus`, a query
//     that does not parse, an unknown column, a member of an archive;
//   • count_by, sort, row, columns and paging, and what each cut;
//   • the bounds a file or a model can push: a 66 MB table answers in
//     seconds and leaves no memory behind; a regular expression that runs
//     away is stopped at the job's limit and the next call is answered; a
//     wrapped CloudTrail file is refused before it is parsed when that
//     would take too much memory; a count over a column of unique values
//     keeps a bounded number of them.
//
// The memory bound of the parse is in node-memory-bound.test.js, the
// fencing of cells and names in node-mcp-fencing.test.js.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { BUNDLE, REPO } = require('../helpers/mcp-client.js');
const { genBigCsv } = require('../helpers/gen-big-csv.js');
const Z = require('../helpers/zip-damage.js');

const EX = path.join(REPO, 'examples');

let L;
let dir;
let analyser;
let tools;

test.before(() => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  L = require(BUNDLE);
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-rows-'));
  analyser = L.LoupeAnalyser.create({ timeoutMs: 120000, memoryMb: 1024, log: () => {} });
  tools = L.LoupeTools.create({ R: L.reportRealm(), analyser, roots: L.LoupeFiles.makeRoots([EX, dir]), log: () => {} });
});
test.after(async () => {
  if (analyser) await analyser.close();
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

const rows = async (args) => tools.call('loupe_rows', args);
const ok = async (args) => {
  const r = await rows(args);
  assert.equal(r.isError, false, JSON.stringify(args) + ': ' + r.text.slice(0, 600));
  return r.text;
};
const fail = async (args) => {
  const r = await rows(args);
  assert.equal(r.isError, true, JSON.stringify(args) + ': ' + r.text.slice(0, 600));
  return r.text;
};
const write = (name, text) => { fs.writeFileSync(path.join(dir, name), text); return path.join(dir, name); };

// The fixtures, with the columns, rows and query hits the Timeline gives
// them (measured with its parsers headless before this tool existed).
const FIXTURES = [
  ['forensics/example-security.evtx', 'a Windows event log (EVTX)', 7, 126, '4624', 25],
  ['forensics/example.evtx', 'a Windows event log (EVTX)', 7, 13, 'error', 0],
  ['forensics/example-capture.pcap', 'a packet capture', 9, 3, 'dns', 1],
  ['forensics/chromehistory-example.sqlite', 'a browser history (SQLite)', 11, 217, 'http', 184],
  ['forensics/json-example.csv', 'a CSV table', 8, 100, 'a', 100],
  ['forensics/apache-access-example.log', 'a web access log', 9, 2108, 'GET', 2108],
  ['office/example.csv', 'a CSV table', 6, 7, 'a', 7],
];

test('every fixture gives the Timeline\'s rows, columns and query hits', { timeout: 120000 }, async () => {
  for (const [p, kind, cols, n, query, hits] of FIXTURES) {
    const plural = (k, w) => k.toLocaleString('en-US') + ' ' + w + (k === 1 ? '' : 's');
    const shape = await ok({ path: p });
    assert.ok(shape.includes(': ' + kind), p + ': ' + shape.slice(0, 400));
    assert.ok(shape.includes(', ' + plural(n, 'row') + ', ' + plural(cols, 'column') + '.'), p + ': ' + shape.slice(0, 400));
    const q = await ok({ path: p, query });
    assert.ok(q.includes('**Query** `' + query + '`: ' + hits.toLocaleString('en-US') + ' of ' + plural(n, 'row') + ' match'), p + ': ' + q.slice(0, 600));
  }
});

test('the Timeline\'s other kinds are read as those kinds', { timeout: 120000 }, async () => {
  const kinds = [
    ['auth.log', '<34>Oct 11 22:14:15 host1 su: failed for alice on /dev/pts/8\n<34>Oct 11 22:15:15 host1 su: ok for bob\n<34>Oct 11 22:16:15 host2 sshd[22]: Accepted\n', 'a syslog (RFC 3164) log', 3],
    ['app.jsonl', '{"time":"2024-01-01T00:00:00Z","user":"alice","msg":"a"}\n{"time":"2024-01-01T00:01:00Z","user":"bob","msg":"b"}\n', 'a JSON lines log', 2],
    ['trail.json', JSON.stringify({ Records: [{ eventTime: '2024-01-01T00:00:00Z', eventName: 'ConsoleLogin', sourceIPAddress: '192.0.2.1' }, { eventTime: '2024-01-01T00:05:00Z', eventName: 'GetObject', sourceIPAddress: '192.0.2.2' }] }), 'an AWS CloudTrail log', 2],
    ['events.cef', 'CEF:0|Vendor|Product|1.0|100|Login|5|src=192.0.2.1 suser=alice\nCEF:0|Vendor|Product|1.0|101|Logout|3|src=192.0.2.2 suser=bob\n', 'a CEF log', 2],
    ['conn.log', '#separator \\x09\n#path\tconn\n#fields\tts\tuid\tid.orig_h\n#types\ttime\tstring\taddr\n1700000000.000000\tC1\t192.0.2.1\n1700000060.000000\tC2\t192.0.2.2\n', 'a Zeek log', 2],
    ['svc.log', 'time=2024-01-01T00:00:00Z level=info msg="started" user=alice\ntime=2024-01-01T00:01:00Z level=warn msg="slow" user=bob\n', 'a logfmt log', 2],
    ['u_ex.log', '#Software: Microsoft Internet Information Services 10.0\n#Fields: date time c-ip cs-method cs-uri-stem\n2024-01-01 00:00:00 192.0.2.1 GET /a\n2024-01-01 00:00:01 192.0.2.2 POST /b\n', 'a W3C extended log', 2],
    ['table.tsv', 'when\twho\n2024-01-01\talice\n2024-01-02\tbob\n', 'a TSV table', 2],
  ];
  for (const [name, text, kind, n] of kinds) {
    write(name, text);
    const t = await ok({ path: path.join(dir, name) });
    assert.ok(t.includes(': ' + kind), name + ': ' + t.slice(0, 500));
    assert.match(t, new RegExp(', ' + n + ' rows?, '), name); // safeRegex: builtin
  }
});

test('what cannot be served is said: not rows, no rows, is:sus, a bad query, a member, a folder', { timeout: 120000 }, async () => {
  let t = await fail({ path: 'forensics/example.sqlite' });
  assert.match(t, /reads no rows from `example\.sqlite`: it is a SQLite database that is not a browser history/);
  t = await fail({ path: 'windows-scripts/example.vbs' });
  assert.match(t, /does not read `example\.vbs` as rows/);
  // A table's name on a page of markup is not rows, as in the page.
  write('page.csv', '<html><body><script>alert(1)</script></body></html>\n');
  t = await fail({ path: path.join(dir, 'page.csv') });
  assert.match(t, /does not read `page\.csv` as rows/);
  for (const query of ['is:sus', 'is:detection', '4624 AND NOT is:sus', '(is=sus)']) {
    t = await fail({ path: 'forensics/example-security.evtx', query });
    assert.match(t, /is:sus and is:detection .* refused/, query);
  }
  t = await fail({ path: 'forensics/example-security.evtx', query: 'Nope:1' });
  assert.match(t, /did not parse: `unknown column: Nope`.*The columns are: `Timestamp`, `Event ID`/);
  t = await fail({ path: 'forensics/example-security.evtx', query: '(4624' });
  assert.match(t, /did not parse: .*\(at character \d+\)/);
  t = await fail({ path: 'forensics/example-security.evtx', count_by: 'EventID' });
  assert.match(t, /No column `EventID` \(in count_by\)\. The columns are: .*`Event ID`/);
  t = await fail({ path: 'forensics/example-security.evtx', columns: ['Level', 'x y'] });
  assert.match(t, /No column `x y` \(in columns\)/);
  t = await fail({ path: 'forensics/example-security.evtx', row: 3, query: '4624' });
  assert.match(t, /row gives one row whole .* takes no query/);
  t = await fail({ path: 'forensics/example-security.evtx', count_by: 'Level', sort: 'Level' });
  assert.match(t, /takes no sort/);
  t = await fail({ path: 'forensics/example-security.evtx', row: 126 });
  assert.match(t, /No row 126\. \*\*Rows\*\* of `example-security\.evtx`: a Windows event log \(EVTX\), 126 rows, 7 columns\. They are numbered from 0 to 125\./);
  assert.doesNotMatch(t, /Cut/);
  // A log inside an archive has no path of its own.
  fs.writeFileSync(path.join(dir, 'logs.zip'), Z.zip([['a.csv', Buffer.from('x,y\n1,2\n')]]));
  t = await fail({ path: path.join(dir, 'logs.zip', 'a.csv') });
  assert.match(t, /runs through a file.*inside an archive or an email cannot be queried here.*Unpack it/);
  t = await fail({ path: dir });
  assert.match(t, /is a folder, not a file/);
  t = await fail({ path: '/etc/passwd' });
  assert.match(t, /outside the folders/);
});

test('count_by, sort, row, columns and paging; what each cut is counted', { timeout: 120000 }, async () => {
  const ev = 'forensics/example-security.evtx';
  let t = await ok({ path: ev, count_by: 'event id', limit: 3 });
  assert.match(t, /\*\*Count\*\* by `Event ID` over all 126 rows: 19 different values, most frequent first, 3 from offset 0\./);
  assert.match(t, /\| Rows \| `Event ID` \|\n\|---\|---\|\n\| 34 \| `4735` \|\n\| 25 \| `4624` \|/);
  assert.match(t, /\*\*Left out:\*\* 16 more values: call again with offset 3/);
  t = await ok({ path: ev, count_by: 'Event ID', query: '[Event ID]=4624 OR [Event ID]=4672' });
  assert.match(t, /over 45 rows that match .*: 2 different values/);
  // Sorted by time, latest first; then the same rows as numbers.
  t = await ok({ path: ev, sort: '-Timestamp', limit: 2, columns: ['Timestamp', 'Event ID'] });
  assert.match(t, /\*\*Sorted\*\* by `Timestamp` as time, latest first/);
  assert.match(t, /\| # \| `Timestamp` \| `Event ID` \|\n\|---\|---\|---\|\n\| 125 \| `2017-12-13 15:12:27\.136` \|/);
  t = await ok({ path: ev, sort: 'Event ID', limit: 1, columns: ['event id'] });
  assert.match(t, /as numbers, smallest first/);
  assert.match(t, /\| \d+ \| `1100` \|/);
  t = await ok({ path: ev, sort: 'Level', limit: 1, offset: 125, columns: ['Level'] });
  assert.match(t, /as text, A to Z first/);
  assert.match(t, /1 of 126, from offset 125;/);
  // Past the last row: said, with no table.
  t = await ok({ path: ev, offset: 500 });
  assert.match(t, /Nothing at this offset\./);
  // A row whole, with what the event holds besides its columns.
  t = await ok({ path: ev, row: 1 });
  assert.match(t, /\*\*Rows\*\* of `example-security\.evtx`: a Windows event log \(EVTX\), 126 rows, 7 columns\.\n\n\*\*Row 1\*\*, whole:/);
  assert.match(t, /- `Event Data`: `SubjectUserSid=S-1-0-0 .* IpPort=-`\n/);
  assert.match(t, /The event holds besides:\n- recordId: `2`/);
  // A cell cut in the table says its length; the row gives it whole.
  t = await ok({ path: ev, query: '[Event ID]=4624', limit: 1 });
  assert.match(t, /`… \(479 chars\) \|/);
  assert.match(t, /1 cell cut to 200 characters \(their length is shown\): row with the # gives a row whole/);
  // Columns past the first 16 are named.
  write('wide.csv', Array.from({ length: 40 }, (_, i) => 'c' + i).join(',') + '\n' + Array.from({ length: 40 }, (_, i) => i).join(',') + '\n');
  t = await ok({ path: path.join(dir, 'wide.csv') });
  assert.match(t, /24 columns not shown: name the ones to show with columns/);
  t = await ok({ path: path.join(dir, 'wide.csv'), columns: ['C39', 'c0'] });
  assert.match(t, /\| # \| `c39` \| `c0` \|\n\|---\|---\|---\|\n\| 0 \| `39` \| `0` \|/);
});

test('loupe_open says a log or table has rows, beside its report', { timeout: 120000 }, async () => {
  const open = async (p) => (await tools.call('loupe_open', { path: p })).text;
  assert.match(await open('forensics/example-security.evtx'), /\*\*Rows:\*\* it is a Windows event log \(EVTX\): loupe_rows filters, counts and sorts its rows\./);
  assert.match(await open('forensics/apache-access-example.log'), /\*\*Rows:\*\* it is a web access log/);
  for (const p of ['forensics/example.sqlite', 'windows-scripts/example.vbs']) {
    const t = await open(p);
    assert.doesNotMatch(t, /loupe_rows/, p);
  }
  // Not in the report: it is the page's.
  const { entry } = await analyser.open(L.LoupeFiles.locate(L.LoupeFiles.makeRoots([EX]), path.join(EX, 'forensics/example-security.evtx')), { roots: L.LoupeFiles.makeRoots([EX]) });
  assert.deepEqual(entry.rows, { kind: 'evtx' });
  assert.ok(!JSON.stringify(entry.report).includes('loupe_rows'));
});

test('a count over a column of unique values holds a bounded number of them and says what it may miss', { timeout: 120000 }, async () => {
  const lines = ['id,kind'];
  for (let i = 0; i < 60000; i++) lines.push('v' + i + ',' + (i % 3));
  lines.push('x'.repeat(300) + ',9');
  write('unique.csv', lines.join('\n') + '\n');
  const t = await ok({ path: path.join(dir, 'unique.csv'), count_by: 'id', limit: 2 });
  assert.match(t, /more than 50,000 different values; every value that occurs more than once is listed/);
  assert.match(t, /a value that occurs once or fewer may be missing from the list \(Loupe holds 50,000 values at a time\)/);
  const k = await ok({ path: path.join(dir, 'unique.csv'), count_by: 'kind' });
  assert.match(k, /4 different values/);
});

test('a 66 MB table: its shape and a query in seconds, ten calls leave no memory behind', { timeout: 300000 }, async () => {
  const big = genBigCsv(path.join(dir, 'big.csv'));
  await ok({ path: 'office/example.csv' });  // the thread is up
  let t0 = Date.now();
  const shape = await ok({ path: big });
  const shapeMs = Date.now() - t0;
  assert.match(shape, /: a CSV table, 520,000 rows, 7 columns\./);
  assert.match(shape, /The time column `Timestamp` runs from 2025-01-01T00:00:00\.000Z to 2025-01-28T23:59:00\.000Z\./);
  // 0.7 s on the box this was written on; the margin is for a loaded runner.
  assert.ok(shapeMs < 10000, 'shape in ' + shapeMs + ' ms');
  t0 = Date.now();
  const q = await ok({ path: big, query: 'EventID=4688 AND Host:host12' });
  assert.match(q, /3,381 of 520,000 rows match/);
  assert.ok(Date.now() - t0 < 10000);
  const rss = [];
  for (let i = 0; i < 10; i++) {
    await ok(i % 2 ? { path: big, query: 'EventID=4688 AND Host:host12' } : { path: big });
    rss.push(process.memoryUsage.rss());
  }
  const grew = (rss[9] - rss[0]) / 1048576;
  assert.ok(grew < 200, 'ten calls left ' + Math.round(grew) + ' MB more than the first');
  fs.unlinkSync(big);
});

test('a regular expression that runs away is stopped at the job\'s limit, and the next call is answered', { timeout: 120000 }, async () => {
  write('runs.csv', 'x,y\n' + Array.from({ length: 20 }, (_, i) => 'a'.repeat(40) + '!,' + i).join('\n') + '\n');
  const an = L.LoupeAnalyser.create({ timeoutMs: 60000, rowsMs: 3000, log: () => {} });
  const tl = L.LoupeTools.create({ R: L.reportRealm(), analyser: an, roots: L.LoupeFiles.makeRoots([dir]), log: () => {} });
  try {
    const t0 = Date.now();
    const r = await tl.call('loupe_rows', { path: 'runs.csv', query: 'x~/(a+)+$/' });
    assert.equal(r.isError, true, r.text);
    assert.match(r.text, /took longer than 3 s, the parse and the query together, and was stopped\. The query was `x~\/\(a\+\)\+\$\/`/);
    assert.ok(Date.now() - t0 < 30000);
    const next = await tl.call('loupe_rows', { path: 'runs.csv', query: 'y=7' });
    assert.equal(next.isError, false, next.text);
    assert.match(next.text, /1 of 20 rows matches/);
  } finally {
    await an.close();
  }
});

test('a wrapped CloudTrail file is refused before it is parsed when that would take too much memory', { timeout: 120000 }, async () => {
  // 800,000 empty records: 2.3 MB of text, far more of memory once parsed.
  const n = 800000;
  const head = '{"Records":[{"eventTime":"2024-01-01T00:00:00Z","eventName":"x"}';
  fs.writeFileSync(path.join(dir, 'wrapped.json'), head + ',{}'.repeat(n) + ']}');
  const an = L.LoupeAnalyser.create({ timeoutMs: 60000, memoryMb: 128, log: () => {} });
  const tl = L.LoupeTools.create({ R: L.reportRealm(), analyser: an, roots: L.LoupeFiles.makeRoots([dir]), log: () => {} });
  try {
    const r = await tl.call('loupe_rows', { path: 'wrapped.json' });
    assert.equal(r.isError, true, r.text);
    assert.match(r.text, /in its wrapped form: one JSON document of 2\.3 MB with 800,003 objects and arrays and [\d,]+ members and elements.*past the 108\.8 MB this server gives it \(85% of --memory-mb\)/);
    // The same records a line each are read.
    fs.writeFileSync(path.join(dir, 'lines.jsonl'), '{"eventTime":"2024-01-01T00:00:00Z","eventName":"x"}\n' + '{}\n'.repeat(1000));
    const l = await tl.call('loupe_rows', { path: 'lines.jsonl' });
    assert.equal(l.isError, false, l.text);
    // loupe_open says it has rows exactly when loupe_rows reads them: not
    // at this memory bound, at the default one.
    const o = await tl.call('loupe_open', { path: 'wrapped.json' });
    assert.doesNotMatch(o.text, /\*\*Rows:\*\*/);
    const o2 = await tools.call('loupe_open', { path: path.join(dir, 'wrapped.json') });
    assert.match(o2.text, /\*\*Rows:\*\* it is an AWS CloudTrail log/);
  } finally {
    await an.close();
  }
});
