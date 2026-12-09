'use strict';
// ════════════════════════════════════════════════════════════════════════════
// timeline-parser-stops.test.js — the Timeline's binary parsers say where
// they stop, and read what they read as before.
//
// Each place a parser ends before the file does, or leaves a record out, is
// counted where it stops, for the Timeline worker to pass on (its `stops`,
// which loupe_rows puts on its Cut line): the SQLite reader's 50,000 rows a
// table (`db.cuts`), the EVTX walk's chunks and records (`this.stops`), the
// PCAP walk's record it cannot read and packet blocks it steps over
// (`stopAt`, `skipped`). A sound file has none, and its rows are unchanged.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');
const { chromeHistory } = require('../helpers/sqlite-history.js');

const REPO = path.resolve(__dirname, '..', '..');
const EX = path.join(REPO, 'examples', 'forensics');
const ctx = loadModules([
  'src/constants.js',
  'src/renderers/sqlite-renderer.js',
  'src/renderers/evtx-renderer.js',
  'src/renderers/pcap-renderer.js',
], { expose: ['SqliteRenderer', 'EvtxRenderer', 'PcapRenderer'] });
const { SqliteRenderer, EvtxRenderer, PcapRenderer } = ctx;
const json = (x) => JSON.stringify(x);

test('SQLite: a table past 50,000 rows is read to 50,000 and listed with what it holds besides', () => {
  const r = new SqliteRenderer();
  const db = r._parseDb(new Uint8Array(chromeHistory({ urls: 100, visits: 60000 })));
  assert.equal(db.browserType, 'chrome');
  assert.equal(db.historyEventRows.length, 50000);
  assert.equal(db.historyEventRows[0][0], '2022-06-18 04:26:41 UTC');
  assert.equal(db.historyEventRows[49999][0], '2022-06-18 18:20:00 UTC');
  assert.equal(json(db.cuts), json([{ table: 'visits', kept: 50000, more: 10000 }]));
  // Within the cap: nothing listed.
  const small = r._parseDb(new Uint8Array(chromeHistory({ urls: 100, visits: 3000 })));
  assert.equal(small.historyEventRows.length, 3000);
  assert.equal(json(small.cuts), '[]');
});

test('SQLite: which browser a history is, from its schema alone, is what the whole parse says', () => {
  for (const f of ['chromehistory-example.sqlite', 'example.sqlite']) {
    const b = new Uint8Array(fs.readFileSync(path.join(EX, f)));
    const r = new SqliteRenderer();
    assert.equal(r._browserOf(b), r._parseDb(b).browserType, f);
    assert.equal(json(r._parseDb(b).cuts), '[]', f);
  }
  assert.throws(() => new SqliteRenderer()._browserOf(new Uint8Array(100)), /Not a valid SQLite/);
});

test('EVTX: a sound log is read whole with no stop; both parses agree', async () => {
  for (const f of ['example-security.evtx', 'example.evtx']) {
    const b = new Uint8Array(fs.readFileSync(path.join(EX, f)));
    const a = new EvtxRenderer();
    const s = new EvtxRenderer();
    const ev = await a._parseAsync(b);
    assert.equal(ev.length, s._parse(b).length, f);
    assert.equal(json(a.stops), '[]', f);
    assert.equal(json(s.stops), '[]', f);
  }
});

test('EVTX: the parse accounts for the file at its end: chunks the header counts, the slot the file ends in, slots that do not read', async () => {
  const ev = fs.readFileSync(path.join(EX, 'example-security.evtx'));
  const stops = async (buf) => { const r = new EvtxRenderer(); const e = await r._parseAsync(new Uint8Array(buf)); return [e.length, json(r.stops)]; };
  // The header's block size (0x28, 4096 in every log) is not a count: the
  // walk takes every slot the file holds, so all 126 events are read.
  const one = Buffer.from(ev);
  one.writeUInt16LE(1, 0x28);
  assert.deepEqual(await stops(one), [126, '[]']);
  // A log not closed cleanly counts fewer chunks (0x2A) than it uses:
  // the chunks past the count are read.
  const lag = Buffer.from(ev);
  lag.writeUInt16LE(1, 0x2A);
  assert.deepEqual(await stops(lag), [126, '[]']);
  // Cut at the boundary of its second chunk: the header counts 2.
  assert.deepEqual(await stops(ev.subarray(0, 4096 + 65536)), [102, json([{ what: 'evtx-missing', n: 1 }])]);
  // Cut a few bytes into it, at any length.
  for (const k of [1, 4, 7, 8, 60000]) {
    assert.deepEqual(await stops(ev.subarray(0, 4096 + 65536 + k)), [102, json([{ what: 'evtx-cut-chunk', chunk: 2, bytes: k }])], 'cut ' + k);
  }
  // Cut inside the file header.
  assert.deepEqual(await stops(ev.subarray(0, 3000)), [0, json([{ what: 'evtx-header', bytes: 3000 }, { what: 'evtx-missing', n: 2 }])]);
  assert.deepEqual(await stops(ev.subarray(0, 20)), [0, json([{ what: 'evtx-header', bytes: 20 }])]);
  // A slot inside the header's count whose signature is gone, whatever its
  // first bytes are (zeroed included).
  for (const sig of ['XXXXXXXX', '\0\0\0\0\0\0\0\0']) {
    const bad = Buffer.from(ev);
    bad.write(sig, 4096 + 65536, 'latin1');
    assert.deepEqual(await stops(bad), [102, json([{ what: 'evtx-unreadable', n: 1 }])], json(sig));
  }
  // Past the count: a blank slot is unused; one with bytes in it, or a
  // record where the first one starts, is not.
  const past = Buffer.from(ev);
  past.writeUInt32LE(0x2a2a, 4096 + 5 * 65536 + 0x200);
  assert.deepEqual(await stops(past), [126, json([{ what: 'evtx-unreadable', n: 1 }])]);
  // The header's next record number past the last event read.
  const next = Buffer.from(ev);
  next.writeUInt32LE(200, 0x18);
  assert.deepEqual(await stops(next), [126, json([{ what: 'evtx-next', next: 200, last: 126 }])]);
});

test('EVTX: a record walk that stops before its chunk\'s end is said, whatever the chunk header\'s numbers claim', async () => {
  const ev = fs.readFileSync(path.join(EX, 'example-security.evtx'));
  const stops = async (buf) => { const r = new EvtxRenderer(); const e = await r._parseAsync(new Uint8Array(buf)); return [e.length, json(r.stops)]; };
  // The 10th record of the first chunk loses its signature: the walk of
  // that chunk ends there, short of the chunk's free-space offset.
  let off = 4096 + 0x200;
  for (let i = 0; i < 9; i++) off += ev.readUInt32LE(off + 4);
  const free = 4096 + ev.readUInt32LE(4096 + 0x30);
  const rec = Buffer.from(ev);
  rec.writeUInt32LE(0, off);
  assert.deepEqual(await stops(rec), [9 + 24, json([{ what: 'evtx-records', n: 93, bytes: free - off, chunks: 1 }])]);
  // The same with the chunk header's numbers saying one record, or their
  // high words unequal: the bytes are still said.
  const hdr1 = Buffer.from(rec);
  hdr1.writeUInt32LE(hdr1.readUInt32LE(4096 + 0x08), 4096 + 0x10);
  assert.deepEqual(await stops(hdr1), [33, json([{ what: 'evtx-records', n: 0, bytes: free - off, chunks: 1 }])]);
  const hi = Buffer.from(rec);
  hi.writeUInt32LE(7, 4096 + 0x14);
  assert.deepEqual(await stops(hi), [33, json([{ what: 'evtx-records', n: 0, bytes: free - off, chunks: 1 }])]);
  // A record whose size is one more: the next does not start where it
  // says, and the walk stops there.
  const size = Buffer.from(ev);
  size.writeUInt32LE(size.readUInt32LE(off + 4) + 1, off + 4);
  const [n, st] = await stops(size);
  assert.ok(n < 126 && /evtx-records/.test(st), n + ' ' + st);
});

test('EVTX: the chunk header\'s record numbers are held against the walk even when its free-space offset is sound', async () => {
  const ev = fs.readFileSync(path.join(EX, 'example-security.evtx'));
  const stops = async (buf) => { const r = new EvtxRenderer(); const e = await r._parseAsync(new Uint8Array(buf)); return [e.length, json(r.stops)]; };
  const recs = [];
  for (let o = 4096 + 0x200; ev.readUInt32LE(o) === 0x2a2a; o += ev.readUInt32LE(o + 4)) recs.push([o, ev.readUInt32LE(o + 4)]);
  assert.equal(recs.length, 102);
  // Record 50's size covers record 51 too: the walk steps over 51 and still
  // ends exactly at the free-space offset.
  const sw = Buffer.from(ev);
  sw.writeUInt32LE(recs[49][1] + recs[50][1], recs[49][0] + 4);
  assert.deepEqual(await stops(sw), [125, json([{ what: 'evtx-records', n: 1, bytes: 0, chunks: 1 }])]);
  // Twenty records swallowed by one.
  const sw20 = Buffer.from(ev);
  let tot = 0;
  for (let k = 29; k < 50; k++) tot += recs[k][1];
  sw20.writeUInt32LE(tot, recs[29][0] + 4);
  assert.deepEqual(await stops(sw20), [106, json([{ what: 'evtx-records', n: 20, bytes: 0, chunks: 1 }])]);
  // Record 50 broken and the free-space offset lowered to it, or to the
  // first record: the header's numbers still count the 53 not reached.
  for (const free of [recs[49][0] - 4096, 0x200]) {
    const br = Buffer.from(ev);
    br[recs[49][0]] = 0;
    br.writeUInt32LE(free, 4096 + 0x30);
    assert.deepEqual(await stops(br), [73, json([{ what: 'evtx-records', n: 53, bytes: 0, chunks: 1 }])], 'free ' + free);
  }
  // Both parses agree.
  const s = new EvtxRenderer();
  assert.equal(s._parse(new Uint8Array(sw)).length, 125);
  assert.equal(json(s.stops), json([{ what: 'evtx-records', n: 1, bytes: 0, chunks: 1 }]));
});

// libpcap of `n` packets of 50 bytes (records of 66); record `bad` claims 2 GB.
function pcap(n, bad) {
  const parts = [Buffer.alloc(24)];
  parts[0].writeUInt32LE(0xa1b2c3d4, 0); parts[0].writeUInt16LE(2, 4); parts[0].writeUInt16LE(4, 6);
  parts[0].writeUInt32LE(65535, 16); parts[0].writeUInt32LE(1, 20);
  for (let i = 0; i < n; i++) {
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1700000000 + i, 0);
    h.writeUInt32LE(i === bad ? 0x7fffffff : 50, 8);
    h.writeUInt32LE(50, 12);
    parts.push(h, Buffer.alloc(50));
  }
  return Buffer.concat(parts);
}

test('PCAP: where the walk stops before the end, and the packet blocks it steps over', () => {
  let p = PcapRenderer._parse(new Uint8Array(pcap(10, -1)));
  assert.equal(p.pkts.length, 10);
  assert.equal(p.stopAt, null);
  p = PcapRenderer._parse(new Uint8Array(pcap(10, 4)));
  assert.equal(p.pkts.length, 4);
  assert.equal(p.stopAt, 24 + 4 * 66);
  const whole = pcap(10, -1);
  p = PcapRenderer._parse(new Uint8Array(whole.subarray(0, whole.length - 60)));
  assert.equal(p.pkts.length, 9);
  assert.equal(p.stopAt, 24 + 9 * 66);
  // The fixture: read whole.
  p = PcapRenderer._parse(new Uint8Array(fs.readFileSync(path.join(EX, 'example-capture.pcap'))));
  assert.equal(p.stopAt, null);
  assert.equal(p.skipped, 0);
  // PCAPNG: SHB, IDB, an EPB whose data runs past its block, a good EPB.
  const block = (type, body) => {
    const len = 12 + body.length;
    const b = Buffer.alloc(len);
    b.writeUInt32LE(type, 0); b.writeUInt32LE(len, 4); body.copy(b, 8); b.writeUInt32LE(len, len - 4);
    return b;
  };
  const shb = Buffer.alloc(16); shb.writeUInt32LE(0x1a2b3c4d, 0); shb.writeUInt16LE(1, 4); shb.writeInt32LE(-1, 8); shb.writeInt32LE(-1, 12);
  const idb = Buffer.alloc(8); idb.writeUInt16LE(1, 0); idb.writeUInt32LE(65535, 4);
  const epb = (cap) => { const b = Buffer.alloc(20 + 52); b.writeUInt32LE(cap, 12); b.writeUInt32LE(50, 16); return b; };
  const ng = Buffer.concat([block(0x0a0d0d0a, shb), block(1, idb), block(6, epb(5000)), block(6, epb(50))]);
  p = PcapRenderer._parse(new Uint8Array(ng));
  assert.equal(p.pkts.length, 1);
  assert.equal(p.skipped, 1);
  assert.equal(p.stopAt, null);
});

// PCAPNG of the blocks given: SHB and IDB first.
function pcapng(blocks) {
  const block = ([type, body]) => {
    const len = 12 + body.length;
    const b = Buffer.alloc(len);
    b.writeUInt32LE(type, 0); b.writeUInt32LE(len, 4); body.copy(b, 8); b.writeUInt32LE(len, len - 4);
    return b;
  };
  const shb = Buffer.alloc(16); shb.writeUInt32LE(0x1a2b3c4d, 0); shb.writeUInt16LE(1, 4); shb.writeInt32LE(-1, 8); shb.writeInt32LE(-1, 12);
  const idb = Buffer.alloc(8); idb.writeUInt16LE(1, 0); idb.writeUInt32LE(65535, 4);
  return Buffer.concat([[0x0a0d0d0a, shb], [1, idb]].concat(blocks).map(block));
}
// An EPB (6) or an obsolete Packet Block (2) of 52 bytes of data at second `i`.
const pkt = (type, i) => {
  const b = Buffer.alloc(20 + 52);
  const ts = (1700000000 + i) * 1e6;
  b.writeUInt32LE(Math.floor(ts / 2 ** 32), 4); b.writeUInt32LE(ts % 2 ** 32, 8);
  b.writeUInt32LE(52, 12); b.writeUInt32LE(52, 16);
  return [type, b];
};

test('PCAPNG: the obsolete Packet Block is read as a packet; a block of an unknown kind is counted', () => {
  const blocks = [];
  for (let i = 0; i < 30; i++) blocks.push(pkt(i >= 10 && i < 20 ? 2 : 6, i));
  let p = PcapRenderer._parse(new Uint8Array(pcapng(blocks)));
  assert.equal(p.pkts.length, 30);
  assert.equal(p.stopAt, null);
  assert.equal(p.otherBlocks, 0);
  // Blocks that hold no packet, of the kinds a capture has: none counted.
  p = PcapRenderer._parse(new Uint8Array(pcapng([pkt(6, 0), [4, Buffer.alloc(4)], [5, Buffer.alloc(12)], [10, Buffer.alloc(8)], [0xbad, Buffer.alloc(8)], pkt(6, 1)])));
  assert.equal(p.pkts.length, 2);
  assert.equal(p.otherBlocks, 0);
  // A block of a type it does not know: counted.
  p = PcapRenderer._parse(new Uint8Array(pcapng([pkt(6, 0), [0x77, Buffer.alloc(64)], pkt(6, 1)])));
  assert.equal(p.pkts.length, 2);
  assert.equal(p.otherBlocks, 1);
});

test('PCAPNG and PCAP: a block whose two lengths differ, and a file that ends inside its header, stop the walk where they are', () => {
  const blocks = [];
  for (let i = 0; i < 5; i++) blocks.push(pkt(6, i));
  const ng = pcapng(blocks);
  // The third packet block's length one more (still a multiple of 4 after
  // the change of 4): its end no longer carries it.
  const at = 28 + 20 + 2 * 84;
  const bad = Buffer.from(ng);
  bad.writeUInt32LE(88, at + 4);
  let p = PcapRenderer._parse(new Uint8Array(bad));
  assert.equal(p.pkts.length, 2);
  assert.equal(p.stopAt, at);
  // A capture that ends inside its header: said from its first byte.
  p = PcapRenderer._parse(new Uint8Array(ng.subarray(0, 20)));
  assert.equal(p.stopAt, 0);
  p = PcapRenderer._parse(new Uint8Array(pcap(3, -1).subarray(0, 20)));
  assert.equal(p.stopAt, 0);
});

test('SQLite: a history cut short says the pages its header counts past the file, and the pages its trees point at that are not there', () => {
  const whole = chromeHistory({ urls: 2000, visits: 2000 });
  const r = new SqliteRenderer();
  const db = r._parseDb(new Uint8Array(whole));
  assert.equal(db.historyEventRows.length, 2000);
  assert.equal(json([db.lost.pages, db.lost.cells, db.lost.declared, db.lost.partial]), json([0, 0, 0, 0]));
  // Cut at a page's end, then inside a page.
  const pages = whole.length / 65536;
  const half = r._parseDb(new Uint8Array(whole.subarray(0, Math.floor(pages / 2) * 65536)));
  assert.equal(half.lost.declared, pages);
  assert.ok(half.lost.pages > 0, json(half.lost));
  const odd = r._parseDb(new Uint8Array(whole.subarray(0, Math.floor(pages / 2) * 65536 + 100)));
  assert.equal(odd.lost.partial, 100);
  // The sound fixtures: nothing lost.
  for (const f of ['chromehistory-example.sqlite', 'example.sqlite']) {
    const d = new SqliteRenderer()._parseDb(new Uint8Array(fs.readFileSync(path.join(EX, f))));
    assert.equal(json([d.lost.pages, d.lost.cells, d.lost.declared, d.lost.partial]), json([0, 0, 0, 0]), f);
  }
});

test('SQLite: what SQLite\'s integrity check says of the pages a walk reads is counted, and the rows read are still given', () => {
  const P = 65536;
  const whole = chromeHistory({ urls: 50, visits: 6000 });
  const pages = whole.length / P;
  const vRoot = pages;                      // the visits tree's interior page, last
  const uRoot = 2;                          // the urls table's one leaf
  const at = (pg) => (pg - 1) * P;
  const parse = (buf) => { const d = new SqliteRenderer()._parseDb(new Uint8Array(buf)); return [d.historyEventRows.length, d.lost]; };
  const lostOf = (l) => json([l.pages, l.cells, l.bytes, l.order, l.overlap]);
  // Sound: the root is an interior page over several leaves; nothing lost.
  assert.equal(whole[at(vRoot)], 5);
  const leaves = whole.readUInt16BE(at(vRoot) + 3) + 1;
  assert.ok(leaves >= 3, leaves);
  let [n, lost] = parse(whole);
  assert.equal(n, 6000);
  assert.equal(lostOf(lost), json([0, 0, 0, 0, 0]));
  const leaf1 = whole.readUInt32BE(at(vRoot) + whole.readUInt16BE(at(vRoot) + 12));
  // Two cell pointers of a leaf swapped: its rowids out of order.
  const swap = Buffer.from(whole);
  const a = swap.readUInt16BE(at(leaf1) + 8);
  swap.writeUInt16BE(swap.readUInt16BE(at(leaf1) + 10), at(leaf1) + 8);
  swap.writeUInt16BE(a, at(leaf1) + 10);
  [n, lost] = parse(swap);
  assert.equal(n, 6000);
  assert.equal(lostOf(lost), json([0, 0, 0, 1, 0]));
  // A cell count one too high: the pointer past the list (zero here) is
  // outside the page's cell area, counted and not read.
  const plus = Buffer.from(whole);
  plus.writeUInt16BE(plus.readUInt16BE(at(leaf1) + 3) + 1, at(leaf1) + 3);
  [n, lost] = parse(plus);
  assert.equal(n, 6000);
  assert.equal(lostOf(lost), json([0, 1, 0, 0, 0]));
  // ... or a duplicate of a cell before it: a rowid out of order and two
  // records on one place, the row read twice and said so.
  const dup = Buffer.from(plus);
  const cnt = whole.readUInt16BE(at(leaf1) + 3);
  dup.writeUInt16BE(dup.readUInt16BE(at(leaf1) + 8), at(leaf1) + 8 + 2 * cnt);
  [n, lost] = parse(dup);
  assert.equal(n, 6001);
  assert.equal(lostOf(lost), json([0, 0, 0, 1, 1]));
  // A pointer moved one byte into its cell: misread, and said.
  const moved = Buffer.from(whole);
  moved.writeUInt16BE(moved.readUInt16BE(at(leaf1) + 10) + 1, at(leaf1) + 10);
  [n, lost] = parse(moved);
  assert.ok(lost.cells + lost.bytes + lost.order + lost.overlap > 0, lostOf(lost));
  // One moved to a byte before the next cell: the two overlap.
  const over = Buffer.from(whole);
  over.writeUInt16BE(over.readUInt16BE(at(leaf1) + 8) - 1, at(leaf1) + 10);
  [n, lost] = parse(over);
  assert.ok(lost.overlap >= 1, lostOf(lost));
  // The visits tree's right child turned to the urls table's root: that
  // page is another tree's and is not read; the right child's rows are lost.
  const rc = Buffer.from(whole);
  const right = rc.readUInt32BE(at(vRoot) + 8);
  const inRight = whole.readUInt16BE(at(right) + 3);
  rc.writeUInt32BE(uRoot, at(vRoot) + 8);
  [n, lost] = parse(rc);
  assert.equal(n, 6000 - inRight);
  assert.equal(lostOf(lost), json([1, 0, 0, 0, 0]));
  // An interior key lowered below the keys under its child: out of order.
  const key = Buffer.from(whole);
  const c0 = at(vRoot) + key.readUInt16BE(at(vRoot) + 12);
  key[c0 + 4] = 1;                          // a one-byte varint: key 1
  [n, lost] = parse(key);
  assert.equal(n, 6000);
  assert.equal(lost.order, 1);
});

test('SQLite: a schema SQLite would refuse as malformed is damaged, never "not a history"', () => {
  const whole = chromeHistory({ urls: 20, visits: 20 });
  const r = new SqliteRenderer();
  assert.equal(r._browserOf(new Uint8Array(whole)), 'chrome');
  assert.equal(json([r.schemaLost.pages, r.schemaLost.cells, r.schemaLost.order]), json([0, 0, 0]));
  // The visits row's type, its root page past the file, its SQL: each a
  // row SQLite refuses; the reader no longer finds the history and says
  // why (`schemaLost`).
  const visitsRow = whole.indexOf(Buffer.from('tablevisitsvisits', 'latin1'));
  assert.ok(visitsRow > 0);
  const edits = {
    type: (b) => { b[visitsRow + 4] = 0x66; },                                  // 'tablf'
    root: (b) => { b.writeUInt32BE(0x7fffffff, visitsRow + 17 + 4); },          // page 2^31
    sql: (b) => { b.write('DROP', visitsRow + 17 + 8, 'latin1'); },
  };
  for (const [what, edit] of Object.entries(edits)) {
    const bad = Buffer.from(whole);
    edit(bad);
    const s = new SqliteRenderer();
    assert.equal(s._browserOf(new Uint8Array(bad)), null, what);
    assert.equal(s.schemaLost.cells, 1, what);
  }
  // The schema's cell pointers swapped: its rowids out of order.
  const sw = Buffer.from(whole);
  const p0 = sw.readUInt16BE(108);
  sw.writeUInt16BE(sw.readUInt16BE(110), 108);
  sw.writeUInt16BE(p0, 110);
  const s = new SqliteRenderer();
  assert.equal(s._browserOf(new Uint8Array(sw)), 'chrome');
  assert.equal(s.schemaLost.order, 1);
});
