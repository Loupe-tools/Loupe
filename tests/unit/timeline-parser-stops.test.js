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

test('EVTX: chunks past those walked, a chunk the file ends inside, a chunk of no signature, records not reached', async () => {
  const ev = fs.readFileSync(path.join(EX, 'example-security.evtx'));
  const stops = async (buf) => { const r = new EvtxRenderer(); const e = await r._parseAsync(new Uint8Array(buf)); return [e.length, json(r.stops)]; };
  const one = Buffer.from(ev);
  one.writeUInt16LE(1, 0x28);
  assert.deepEqual(await stops(one), [102, json([{ what: 'evtx-chunks', n: 1 }])]);
  assert.deepEqual(await stops(ev.subarray(0, 4096 + 65536 + 60000)), [102, json([{ what: 'evtx-cut-chunk', chunk: 2, bytes: 60000 }])]);
  const bad = Buffer.from(ev);
  bad.write('XXXXXXXX', 4096 + 65536, 'latin1');
  assert.deepEqual(await stops(bad), [102, json([{ what: 'evtx-unreadable', n: 1 }])]);
  // The 10th record of the first chunk loses its signature: the walk of
  // that chunk ends there, and the chunk's header counts 102.
  const r0 = new EvtxRenderer();
  const all = await r0._parseAsync(new Uint8Array(ev));
  let off = 4096 + 0x200;
  for (let i = 0; i < 9; i++) off += ev.readUInt32LE(off + 4);
  const rec = Buffer.from(ev);
  rec.writeUInt32LE(0, off);
  assert.equal(all.length, 126);
  assert.deepEqual(await stops(rec), [9 + 24, json([{ what: 'evtx-records', n: 93 }])]);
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
