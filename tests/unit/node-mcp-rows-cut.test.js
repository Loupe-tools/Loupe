'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-mcp-rows-cut.test.js — loupe_rows says what it covers.
//
//   • each place a Timeline parser ends before the file does, or leaves a
//     record out, is on the answer's **Cut** line: a history table read in
//     part, EVTX chunks not walked and a chunk the file ends inside, a
//     PCAP record that cannot be read, lines that are no record, a record
//     whose key text passed the cap; a sound file has no Cut line;
//   • count_by lists every value that occurs often, whatever comes before
//     it, with exact counts, and says from which count down a value may be
//     missing;
//   • a name in query, columns, count_by and sort is resolved one way;
//   • < and > on the time column compare times, and a comparison that
//     cannot be made is refused;
//   • loupe_open says a file has rows exactly when loupe_rows reads them;
//   • an answer shows a row or a value that does not fit, cut;
//   • a timeout names a regular expression only when there is one; a
//     time column of no time says so.
//
// Each case is one the first hostile review of the tool found answered
// wrong or silently. The page's side of the same parsers: timeline-utc,
// timeline-query-correctness, timeline-jsonl and timeline-parser-stops.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { BUNDLE, REPO } = require('../helpers/mcp-client.js');
const { chromeHistory } = require('../helpers/sqlite-history.js');

const EX = path.join(REPO, 'examples');

let L;
let dir;
let analyser;
let tools;

test.before(() => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  L = require(BUNDLE);
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-rows-cut-'));
  analyser = L.LoupeAnalyser.create({ timeoutMs: 120000, memoryMb: 1024, log: () => {} });
  tools = L.LoupeTools.create({ R: L.reportRealm(), analyser, roots: L.LoupeFiles.makeRoots([EX, dir]), log: () => {} });
});
test.after(async () => {
  if (analyser) await analyser.close();
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

const call = (args) => tools.call('loupe_rows', args);
const ok = async (args) => {
  const r = await call(args);
  assert.equal(r.isError, false, JSON.stringify(args).slice(0, 200) + ': ' + r.text.slice(0, 800));
  return r.text;
};
const fail = async (args) => {
  const r = await call(args);
  assert.equal(r.isError, true, JSON.stringify(args).slice(0, 200) + ': ' + r.text.slice(0, 800));
  return r.text;
};
const write = (name, data) => { fs.writeFileSync(path.join(dir, name), data); return path.join(dir, name); };

test('a browser history of more than 50,000 visits says the table it read in part', { timeout: 120000 }, async () => {
  const p = write('History', chromeHistory({ urls: 100, visits: 60000 }));
  const t = await ok({ path: p, limit: 1 });
  assert.match(t, /a browser history \(SQLite\) .*, 50,000 rows, 11 columns\. \*\*Cut:\*\* the history's table `visits` holds about 60,000 rows and Loupe reads its first 50,000/);
  assert.match(t, /Only what was read is queried, counted and spanned here\./);
  // The same said on a sort and a count, whose answers cover those rows.
  assert.match(await ok({ path: p, sort: '-Timestamp', limit: 1 }), /\*\*Cut:\*\* the history's table `visits`/);
  assert.match(await ok({ path: p, count_by: 'Type' }), /\*\*Cut:\*\* the history's table `visits`/);
  // A history within the reader's 50,000: no Cut line.
  const small = write('History-small', chromeHistory({ urls: 100, visits: 3000 }));
  assert.doesNotMatch(await ok({ path: small, limit: 1 }), /\*\*Cut:\*\*/);
});

test('EVTX: a file cut at a chunk boundary, a few bytes into a chunk, or with a chunk whose signature is gone, says so', { timeout: 120000 }, async () => {
  const ev = fs.readFileSync(path.join(EX, 'forensics/example-security.evtx'));
  // A sound file: all its 126 events, nothing cut.
  assert.doesNotMatch(await ok({ path: 'forensics/example-security.evtx', limit: 1 }), /\*\*Cut:\*\*/);
  // The 16-bit field the reader once took its chunk count from (the
  // header's block size) says one: every chunk is read all the same.
  const one = Buffer.from(ev);
  one.writeUInt16LE(1, 0x28);
  let t = await ok({ path: write('count1.evtx', one), limit: 1 });
  assert.match(t, /, 126 rows, 7 columns\./);
  assert.doesNotMatch(t, /\*\*Cut:\*\*/);
  // Cut 60,000 bytes into its second chunk, and 4.
  t = await ok({ path: write('cut.evtx', ev.subarray(0, 4096 + 65536 + 60000)), limit: 1 });
  assert.match(t, /, 102 rows, 7 columns\. \*\*Cut:\*\* the file ends 60,000 bytes into chunk 2, whose events are not read\./);
  t = await ok({ path: write('cut4.evtx', ev.subarray(0, 4096 + 65536 + 4)), limit: 1 });
  assert.match(t, /, 102 rows, 7 columns\. \*\*Cut:\*\* the file ends 4 bytes into chunk 2, whose events are not read\./);
  // Cut exactly at the chunk boundary: the header counts two.
  t = await ok({ path: write('cutb.evtx', ev.subarray(0, 4096 + 65536)), limit: 1 });
  assert.match(t, /, 102 rows, 7 columns\. \*\*Cut:\*\* the header counts 1 more chunk of events than the file holds, whose events are not read\./);
  // The second chunk's signature zeroed, its records intact.
  const blank = Buffer.from(ev);
  blank.fill(0, 4096 + 65536, 4096 + 65536 + 8);
  t = await ok({ path: write('blanksig.evtx', blank), limit: 1 });
  assert.match(t, /, 102 rows, 7 columns\. \*\*Cut:\*\* 1 chunk the file holds does not read as a chunk of events \(no chunk signature\), and its events are not read\./);
  // A record's signature broken and the chunk header's numbers wrong too.
  let off = 4096 + 0x200;
  for (let i = 0; i < 49; i++) off += ev.readUInt32LE(off + 4);
  const rec = Buffer.from(ev);
  rec.writeUInt32LE(0, off);
  rec.writeUInt32LE(rec.readUInt32LE(4096 + 0x08), 4096 + 0x10);
  t = await ok({ path: write('recmagic.evtx', rec), limit: 1 });
  assert.match(t, /, 73 rows, 7 columns\. \*\*Cut:\*\* in 1 chunk the events stop before the chunk's end: [\d,]+ bytes of events are not read\./);
});

test('a browser history cut short says so, and does not answer as a history without visits unsaid', { timeout: 120000 }, async () => {
  const whole = chromeHistory({ urls: 2000, visits: 2000 });
  assert.doesNotMatch(await ok({ path: write('h2k', whole), limit: 1 }), /\*\*Cut:\*\*/);
  const t = await ok({ path: write('h2k-half', whole.subarray(0, whole.length / 2)), limit: 1 });
  assert.match(t, /\*\*Cut:\*\* [^\n]*the header counts 8 pages and the file holds 4: it is cut short/);
  assert.match(t, /missing or unreadable/);
  // A history whose schema is cut: not taken for a database that is no
  // history.
  const ex = fs.readFileSync(path.join(EX, 'forensics/chromehistory-example.sqlite'));
  const e = await fail({ path: write('schema-cut.sqlite', ex.subarray(0, 40000)) });
  assert.match(e, /it is a SQLite database whose schema does not read whole \(its header counts 54 pages and the file holds 9; it ends 3,136 bytes into a page; [^)]*\), so Loupe cannot tell whether it is a browser history/);
});

test('a history whose tree SQLite\'s integrity check would call out of order says rows may be missing or repeated; a malformed schema is damaged', { timeout: 120000 }, async () => {
  const P = 65536;
  const whole = chromeHistory({ urls: 50, visits: 6000 });
  const root = whole.length / P;
  const leaf = whole.readUInt32BE((root - 1) * P + whole.readUInt16BE((root - 1) * P + 12));
  const at = (leaf - 1) * P;
  // A leaf's cell count one more, its last pointer a copy of its first.
  const dup = Buffer.from(whole);
  const cnt = dup.readUInt16BE(at + 3);
  dup.writeUInt16BE(cnt + 1, at + 3);
  dup.writeUInt16BE(dup.readUInt16BE(at + 8), at + 8 + 2 * cnt);
  const t = await ok({ path: write('h-dup', dup), limit: 1 });
  assert.match(t, /6,001 rows[^\n]*\*\*Cut:\*\* 1 row is out of order in its table and 1 record on its pages overlaps another \(the database is damaged\), the first in table `visits`: rows there may be missing, misread or repeated\./);
  // A schema row SQLite refuses: damaged, not "no history".
  const bad = Buffer.from(whole);
  bad[bad.indexOf(Buffer.from('tablevisitsvisits', 'latin1')) + 4] = 0x66;
  const e = await fail({ path: write('h-schema', bad) });
  assert.match(e, /whose schema does not read whole \(records of its schema do not read\), so Loupe cannot tell whether it is a browser history/);
});

test('every answer that shows rows or states a count says the Cut, the single row and the error past the last one included', { timeout: 120000 }, async () => {
  const p = write('History-cut', chromeHistory({ urls: 100, visits: 60000 }));
  const cut = /\*\*Cut:\*\* the history's table `visits` holds about 60,000 rows and Loupe reads its first 50,000/;
  for (const args of [{ limit: 1 }, { query: 'Type=visit', limit: 1 }, { count_by: 'Type' }, { sort: '-Timestamp', limit: 1 },
    { offset: 60000 }, { row: 49999 }, { row: 0, columns: ['URL'] }]) {
    assert.match(await ok(Object.assign({ path: p }, args)), cut, JSON.stringify(args));
  }
  // Past the last row read: the count is what was read, and said to be.
  const e = await fail({ path: p, row: 50000 });
  assert.match(e, /No row 50,000\. \*\*Rows\*\* of `History-cut`: a browser history \(SQLite\) [^\n]*, 50,000 rows, 11 columns\. \*\*Cut:\*\* the history's table `visits`/);
  assert.match(e, /They are numbered from 0 to 49,999\./);
});

// A libpcap file of `n` small UDP packets; record `bad` (if any) claims
// 2 GB of data.
function pcap(n, bad) {
  const parts = [];
  const g = Buffer.alloc(24);
  g.writeUInt32LE(0xa1b2c3d4, 0); g.writeUInt16LE(2, 4); g.writeUInt16LE(4, 6); g.writeUInt32LE(65535, 16); g.writeUInt32LE(1, 20);
  parts.push(g);
  for (let i = 0; i < n; i++) {
    const udp = Buffer.alloc(16);
    udp.writeUInt16BE(40000 + (i % 1000), 0); udp.writeUInt16BE(9999, 2); udp.writeUInt16BE(16, 4);
    const ip = Buffer.alloc(20);
    ip[0] = 0x45; ip.writeUInt16BE(36, 2); ip[8] = 64; ip[9] = 17;
    ip.set([10, 0, 0, 1], 12); ip.set([10, 0, 0, 2], 16);
    const eth = Buffer.concat([Buffer.alloc(6), Buffer.from([0, 0x11, 0x22, 0x33, 0x44, 0x55]), Buffer.from([8, 0])]);
    const pk = Buffer.concat([eth, ip, udp]);
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1700000000 + i, 0);
    h.writeUInt32LE(i === bad ? 0x7fffffff : pk.length, 8);
    h.writeUInt32LE(pk.length, 12);
    parts.push(h, pk);
  }
  return Buffer.concat(parts);
}

test('PCAP: a record that cannot be read ends the walk, and the answer says where', { timeout: 120000 }, async () => {
  assert.doesNotMatch(await ok({ path: write('fine.pcap', pcap(20, -1)), limit: 1 }), /\*\*Cut:\*\*/);
  const t = await ok({ path: write('bad.pcap', pcap(1000, 500)), limit: 1 });
  assert.match(t, /a packet capture, 500 rows, 9 columns\. \*\*Cut:\*\* the record at byte 33,024 cannot be read \(its length runs past the file, does not match its end, or is past what Loupe reads in a packet\): the last 33,000 bytes are not read\./);
  // A file that ends inside a record's header.
  // A file that ends 10 bytes into its last record's header (records of 66 bytes).
  const whole = pcap(20, -1);
  const cut = await ok({ path: write('tail.pcap', whole.subarray(0, whole.length - 56)), limit: 1 });
  assert.match(cut, /19 rows, 9 columns\. \*\*Cut:\*\* the record at byte 1,278 cannot be read .*: the last 10 bytes are not read\./);
});

test('lines that are no record are counted: a JSON line that does not parse, a log line of no shape', { timeout: 120000 }, async () => {
  const lines = [];
  for (let i = 0; i < 100; i++) lines.push(JSON.stringify({ time: '2024-01-01T00:00:' + String(i % 60).padStart(2, '0') + 'Z', user: 'u' + i, act: 'login' }));
  lines.push('{"time":"2024-01-02T00:00:00Z","user":"hidden","act":"exfil","n":NaN}');
  const p = write('skip.jsonl', lines.join('\n') + '\n\n# a comment\n');
  const t = await ok({ path: p, query: 'act=exfil' });
  assert.match(t, /a JSON lines log, 100 rows, 4 columns\. \*\*Cut:\*\* 1 line that is no record of this kind is left out \(the first is line 101\)\./);
  assert.match(t, /\*\*Query\*\* `act=exfil`: 0 of 100 rows match\./);
  // An access log with a line of something else.
  const fixture = fs.readFileSync(path.join(EX, 'forensics/apache-access-example.log'), 'latin1').split('\n');
  assert.doesNotMatch(await ok({ path: 'forensics/apache-access-example.log', limit: 1 }), /\*\*Cut:\*\*/);
  fixture.splice(3, 0, 'this is not a log line', 'nor this');
  const a = await ok({ path: write('access.log', fixture.join('\n')), limit: 1 });
  assert.match(a, /\*\*Cut:\*\* 2 lines that are no record of this kind are left out \(the first is line 4\)\./);
});

test('a long key over many leaves is bounded and said, not spread into a key per leaf', { timeout: 120000 }, async () => {
  const key = 'k'.repeat(100000);
  const leaves = Array.from({ length: 1000 }, (_, i) => '"a' + i + '":1').join(',');
  const p = write('longkey.jsonl', '{"' + key + '":{' + leaves + '}}\n{"x":1}\n');
  const t0 = Date.now();
  const t = await ok({ path: p, limit: 1, max_chars: 4000 });
  // 5 s before (the key written once per leaf: 100 M characters); now the
  // object is one cell of JSON. The margin is for a loaded runner.
  assert.ok(Date.now() - t0 < 4000, (Date.now() - t0) + ' ms');
  assert.match(t, /a JSON lines log, 2 rows, 2 columns\. \*\*Cut:\*\* 1 record had more key text than Loupe spreads into columns: an object in it is one cell of JSON\./);
  const r = await ok({ path: p, row: 0, max_chars: 4000 });
  assert.match(r, /`\{"a0":1,"a1":1,/);
  // A record of a sound shape is spread into columns, and nothing is cut.
  const s = await ok({ path: write('nested.jsonl', '{"user":{"name":"a","id":{"n":1,"kind":"x"}},"t":"2024-01-01T00:00:00Z"}\n'), limit: 1 });
  assert.match(s, /1 row, 5 columns\./);
  assert.match(s, /`user\.id\.kind`/);
  assert.doesNotMatch(s, /\*\*Cut:\*\*/);
});

test('count_by lists the most frequent value whatever comes before it, with exact counts', { timeout: 120000 }, async () => {
  // 60,000 different values, then one of them 100,000 times.
  const lines = ['User,Host'];
  for (let i = 0; i < 60000; i++) lines.push('u' + String(i).padStart(6, '0') + ',h');
  for (let i = 0; i < 100000; i++) lines.push('admin,h');
  const p = write('countcap.csv', lines.join('\n') + '\n');
  const t = await ok({ path: p, count_by: 'User', limit: 2 });
  assert.match(t, /over all 160,000 rows: more than 50,000 different values; every value that occurs more than once is listed, with its exact count, most frequent first/);
  assert.match(t, /\| Rows \| `User` \|\n\|---\|---\|\n\| 100,000 \| `admin` \|/);
  assert.match(t, /a value that occurs once or fewer may be missing from the list \(Loupe holds 50,000 values at a time\)/);
  // Spread among 120,000 different values, a value of 2,000 is found and
  // counted exactly, as is one of 300; the bound says the rest.
  const mix = ['v'];
  for (let i = 0; i < 120000; i++) {
    mix.push('x' + i);
    if (i % 60 === 0) mix.push('hot');
    if (i % 400 === 0) mix.push('warm');
  }
  const m = await ok({ path: write('mix.csv', mix.join('\n') + '\n'), count_by: 'v', limit: 2 });
  assert.match(m, /\| 2,000 \| `hot` \|\n\| 300 \| `warm` \|/);
  const bound = Number(/every value that occurs more than ([\d,]+) times? is listed/.exec(m)[1].replace(/,/g, ''));
  assert.ok(bound < 300, 'bound ' + bound);
  // Within 50,000 different values: all of them, and no bound.
  const k = await ok({ path: write('few.csv', 'k\n' + Array.from({ length: 900 }, (_, i) => 'k' + (i % 7)).join('\n') + '\n'), count_by: 'k' });
  assert.match(k, /: 7 different values, most frequent first/);
  assert.doesNotMatch(k, /may be missing/);
});

test('a name is resolved one way in query, columns, count_by and sort', { timeout: 120000 }, async () => {
  const ev = write('names.csv', 'Level,Date and Time,Source,Event ID,any,is,note\nInformation,2024-01-01 10:00:00,Service Control Manager,7036,x,y,a\nError,2024-01-01 11:00:00,disk,7,z,y,x\n');
  // `Source` is the column, not the merged Timeline's alias.
  assert.match(await ok({ path: ev, query: 'Source:disk' }), /1 of 2 rows matches/);
  // A column named `any` is that column; `*` is every column.
  assert.match(await ok({ path: ev, query: 'any=x' }), /1 of 2 rows matches/);
  assert.match(await ok({ path: ev, query: '[any]=x' }), /1 of 2 rows matches/);
  assert.match(await ok({ path: ev, query: '*:x' }), /2 of 2 rows match/);
  // A column named `is` is that column.
  assert.match(await ok({ path: ev, query: 'is=y' }), /2 of 2 rows match/);
  // Two columns that differ in case: each as written; in another case, refused with both.
  const dup = write('dup.csv', 'user,User,USER\na,b,c\nb,a,c\n');
  let t = await ok({ path: dup, query: 'User=a', columns: ['User'] });
  assert.match(t, /1 of 2 rows matches/);
  assert.match(t, /\| # \| `User` \|\n\|---\|---\|\n\| 1 \| `a` \|/);
  assert.match(await ok({ path: dup, count_by: 'User' }), /\| 1 \| `a` \|\n\| 1 \| `b` \|/);
  assert.match(await ok({ path: dup, sort: '-user', columns: ['user'] }), /\| 1 \| `b` \|/);
  t = await fail({ path: dup, query: 'uSer=c' });
  assert.match(t, /`"uSer" fits two columns, "user" and "User": write the one meant as it is written`/);
  for (const args of [{ count_by: 'uSer' }, { sort: 'uSer' }, { columns: ['uSer'] }]) {
    t = await fail(Object.assign({ path: dup }, args));
    assert.match(t, /`uSer` \(in (count_by|sort|columns)\) fits two columns, `user` and `User`, which differ in case only/);
  }
  // In any case when one column fits; in brackets when it was written so.
  assert.match(await ok({ path: ev, count_by: 'event id' }), /\*\*Count\*\* by `Event ID`/);
  assert.match(await ok({ path: ev, count_by: '[Event ID]' }), /\*\*Count\*\* by `Event ID`/);
});

test('< and > on the time column compare times; a comparison that cannot be made is refused', { timeout: 120000 }, async () => {
  const p = write('epoch.csv', 'time,host\n' + Array.from({ length: 100 }, (_, i) => (1700000000 + i * 60) + ',h' + i).join('\n') + '\n');
  // 1700003000 is 2023-11-14T23:03:20Z: rows 51 to 99 are after it.
  for (const query of ['time > 1700003000000', 'time > 1700003000', 'time > "2023-11-14T23:03:20Z"', 'time > "2023-11-14 23:03:20"']) {
    assert.match(await ok({ path: p, query }), /: 49 of 100 rows match; by the time column `time`, from 2023-11-14T23:04:20\.000Z/, query);
  }
  let t = await fail({ path: p, query: 'time > soon' });
  assert.match(t, /`< and > compare numbers or times: "soon" is neither \(a time with ":" goes in quotes\)`/);
  t = await fail({ path: p, query: 'time > 2023-11-14T23:03:20Z' });
  assert.match(t, /is neither \(a time with ":" goes in quotes\)/);
  t = await fail({ path: p, query: '* > 5' });
  assert.match(t, /< and > compare one column: name it/);
  // A time column of numbers (an ordinal axis) compares numbers.
  const id = write('ids.csv', 'id,x\n' + Array.from({ length: 50 }, (_, i) => (i + 1) + ',v').join('\n') + '\n');
  assert.match(await ok({ path: id, query: 'id > 40' }), /: 10 of 50 rows match/);
  t = await fail({ path: id, query: 'id > "2024-01-01"' });
  assert.match(t, /the time column "id" holds numbers, not times: compare it with a number/);
  // Another column: a number with numbers, a time with times.
  const two = write('two.csv', 'when,seen,n\n2024-01-01 00:00:00,2024-03-01 00:00:00,5\n2024-01-02 00:00:00,2024-01-01 00:00:00,50\n');
  assert.match(await ok({ path: two, query: 'seen > "2024-02-01"' }), /1 of 2 rows matches/);
  assert.match(await ok({ path: two, query: 'n > 10' }), /1 of 2 rows matches/);
});

test('loupe_open says a file has rows exactly when loupe_rows reads them', { timeout: 120000 }, async () => {
  const recs = Array.from({ length: 50 }, (_, i) => JSON.stringify({ eventName: 'ConsoleLogin', eventTime: '2024-01-0' + (i % 9 + 1) + 'T00:00:00Z', sourceIPAddress: '10.0.0.' + i }));
  const whole = '{"Records":[' + recs.join(',') + ']}';
  const files = [
    write('ct-ok.json', whole),
    write('ct-cut.json', whole.slice(0, whole.length >> 1)),
    write('header.csv', 'a,b,c\n'),
    write('blank.csv', '\n\n\n'),
    write('notrows.csv', '<html><body>x</body></html>\n'),
    path.join(EX, 'forensics/example-security.evtx'),
    path.join(EX, 'forensics/example.sqlite'),
    path.join(EX, 'forensics/chromehistory-example.sqlite'),
    path.join(EX, 'windows-scripts/example.vbs'),
  ];
  const seen = [];
  for (const f of files) {
    const open = (await tools.call('loupe_open', { path: f })).text;
    const says = /\*\*Rows:\*\* it is /.test(open);
    const r = await call({ path: f, limit: 1 });
    assert.equal(says, !r.isError, path.basename(f) + ': loupe_open ' + (says ? 'says' : 'does not say') + ' rows; loupe_rows: ' + r.text.slice(0, 300));
    seen.push(path.basename(f) + ':' + says);
  }
  assert.deepEqual(seen.filter(s => s.endsWith('true')).map(s => s.split(':')[0]).sort(),
    ['blank.csv', 'chromehistory-example.sqlite', 'ct-ok.json', 'example-security.evtx', 'header.csv']);
  // A table of no row is read, and said so.
  assert.match(await ok({ path: files[2] }), /a CSV table, 0 rows, 3 columns\. Loupe read it as a CSV table and found no row in it\.\n\n\*\*Columns:\*\* `a`, `b`, `c`\./);
  assert.match(await fail({ path: files[1] }), /does not read `ct-cut\.json` as rows/);
});

test('a row or a value too long for the answer is shown cut, not left out', { timeout: 120000 }, async () => {
  const h = '\u200b'.repeat(200);
  const p = write('hidden.csv', Array.from({ length: 16 }, (_, i) => 'c' + i).join(',') + '\n'
    + Array.from({ length: 5 }, () => Array.from({ length: 16 }, () => h).join(',')).join('\n') + '\n');
  const t = await ok({ path: p });
  assert.match(t, /1 of 5, from offset 0, in file order/);
  assert.match(t, /\n\| 0 \| `/);
  assert.match(t, /16 cells cut to \d+ characters \(their length is shown\)/);
  assert.match(t, /4 more rows: call again with offset 1/);
  const c = await ok({ path: p, count_by: 'c3', max_chars: 2000 });
  assert.match(c, /\| 5 \| `/);
  assert.match(c, /the value is cut to fit max_chars/);
});

test('a timeout names a regular expression only when the query has one; a time column of no time says so', { timeout: 120000 }, async () => {
  write('many.csv', 'a,b\n' + Array.from({ length: 2000 }, (_, i) => 'x' + i + ',y').join('\n') + '\n');
  const an = L.LoupeAnalyser.create({ timeoutMs: 60000, rowsMs: 1, log: () => {} });
  const tl = L.LoupeTools.create({ R: L.reportRealm(), analyser: an, roots: L.LoupeFiles.makeRoots([dir]), log: () => {} });
  try {
    const r = await tl.call('loupe_rows', { path: 'many.csv', query: 'zq0 OR zq1 OR zq2' });
    assert.equal(r.isError, true, r.text);
    assert.match(r.text, /took longer than 0\.001 s, the parse and the query together, and was stopped\. The query was `zq0 OR zq1 OR zq2`: a query of many terms/);
    assert.doesNotMatch(r.text, /regular expression/);
  } finally {
    await an.close();
  }
  const t = await ok({ path: write('notime.jsonl', '{"user":"a","act":"x"}\n{"user":"b","act":"y"}\n') });
  assert.match(t, /The time column `user` holds no cell that reads as a time\./);
});

test('hostile: names over a wide table cost a lookup each; the CloudTrail reckoning reads nesting and strings in one pass', { timeout: 120000 }, async () => {
  // 20,000 columns, a thousand names in columns and a query of 100 fields or so.
  const cols = Array.from({ length: 20000 }, (_, i) => 'Col' + i);
  const p = write('wide20k.csv', cols.join(',') + '\n' + cols.map((_, i) => i).join(',') + '\n');
  const names = Array.from({ length: 1000 }, (_, i) => 'col' + (i * 19));
  const query = Array.from({ length: 150 }, (_, i) => 'COL' + (i * 61) + ':' + (i * 61)).join(' OR ').slice(0, 2000).replace(/ OR [^ ]*$/, '');
  let t0 = Date.now();
  const t = await ok({ path: p, columns: names, max_chars: 4000 });
  assert.match(t, /\| # \| `Col0` \| `Col19` \|/);
  const q = await ok({ path: p, query, limit: 1, max_chars: 4000 });
  assert.match(q, /1 of 1 row matches/);
  assert.ok(Date.now() - t0 < 10000, (Date.now() - t0) + ' ms');
  // Wrapped CloudTrail: brackets inside strings are not structure, deep
  // nesting is reckoned in one pass, and the server answers the next call.
  const deep = '{"Records":[{"eventTime":"2024-01-01T00:00:00Z","eventName":"[[[{{{\\"[[[","a":' + '['.repeat(200000) + ']'.repeat(200000) + '}]}';
  t0 = Date.now();
  const r = await call({ path: write('deep.json', deep) });
  assert.ok(Date.now() - t0 < 20000, (Date.now() - t0) + ' ms');
  assert.ok(r.text.length > 0);
  assert.match(await ok({ path: write('after.csv', 'a,b\n1,2\n') }), /1 row, 2 columns/);
});
