'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-mcp-rows-sweep.test.js — a file cut short or patched never answers
// with fewer rows than it holds and no Cut line.
//
// Each Timeline parser accounts for its file when it ends: what it read
// against what the file's own structure declares and its length holds
// (EVTX chunks and record walks, SQLite pages, PCAP / PCAPNG bytes, lines
// of a log, records of a CSV). This is a reduced form of the sweep that
// measures it: a row file of each kind, cut at each structure boundary
// and a few bytes either side, and at a prime step through it; and
// patched, each signature zeroed and each count and offset field of its
// headers set to 0, 1, and one more and one less than it is. Each answer
// gives at least the rows the file holds, or says what it did not read,
// or refuses the file as no longer of its kind; none aborts, and none
// takes long.
//
// "Holds": for a binary format, the sound file's rows (a cut or patched
// file holds no more); for JSON lines, the lines of the cut text; for a
// CSV, its records less the header.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { BUNDLE, REPO } = require('../helpers/mcp-client.js');
const { chromeHistory } = require('../helpers/sqlite-history.js');

let L;
let dir;
let analyser;
let tools;
let seq = 0;

test.before(() => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  L = require(BUNDLE);
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-rows-sweep-'));
  analyser = L.LoupeAnalyser.create({ timeoutMs: 120000, memoryMb: 1024, log: () => {} });
  tools = L.LoupeTools.create({ R: L.reportRealm(), analyser, roots: L.LoupeFiles.makeRoots([dir]), log: () => {} });
});
test.after(async () => {
  if (analyser) await analyser.close();
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

// The answer to `{ path, limit: 1 }` for these bytes: { rows, cut, refused, ms }.
async function ask(name, buf) {
  const p = path.join(dir, 'v' + (seq++) + '-' + name);
  fs.writeFileSync(p, buf);
  const t0 = Date.now();
  const r = await tools.call('loupe_rows', { path: p, limit: 1 });
  const ms = Date.now() - t0;
  fs.unlinkSync(p);
  const m = /\*\*Rows\*\* of `[^`]*`: [^\n]*?, ([\d,]+) rows?, [\d,]+ columns?\./.exec(r.text);
  const said = /\*\*Cut:\*\* [^\n]*?([\d,]+) lines? that (?:is|are) no record/.exec(r.text);
  return {
    rows: m ? Number(m[1].replace(/,/g, '')) + (said ? Number(said[1].replace(/,/g, '')) : 0) : null,
    cut: /\*\*Cut:\*\*/.test(r.text),
    refused: r.isError && /does not read .* as rows|reads no rows from/.test(r.text),
    text: r.text.slice(0, 400),
    isError: r.isError,
    ms,
  };
}

// Cuts at each of `bounds` and `near` bytes either side, and at a prime
// step of about `steps` through the file.
function cutsOf(len, bounds, near, steps) {
  const out = new Set();
  for (const x of bounds) for (let d = -near; d <= near; d++) if (x + d > 0 && x + d < len) out.add(x + d);
  let step = Math.max(2, Math.ceil(len / steps));
  const prime = (k) => { for (let d = 2; d * d <= k; d++) if (k % d === 0) return false; return true; };
  while (!prime(step)) step++;
  for (let c = step; c < len; c += step) out.add(c);
  return [...out].sort((a, b) => a - b);
}

// The buffer with the `w`-byte field at `at` set to each of 0, 1, v + 1
// and v - 1 (and zeroed when it is a signature).
function* patches(buf, fields) {
  for (const f of fields) {
    const get = () => (f.w === 1 ? buf[f.at] : f.w === 2 ? (f.be ? buf.readUInt16BE(f.at) : buf.readUInt16LE(f.at)) : (f.be ? buf.readUInt32BE(f.at) : buf.readUInt32LE(f.at)));
    const v = get();
    const vals = new Set([0, 1, v + 1, v - 1].filter(x => x >= 0 && x < 2 ** (8 * f.w) && x !== v));
    for (const x of vals) {
      const c = Buffer.from(buf);
      if (f.w === 1) c[f.at] = x;
      else if (f.w === 2) (f.be ? c.writeUInt16BE(x, f.at) : c.writeUInt16LE(x, f.at));
      else (f.be ? c.writeUInt32BE(x, f.at) : c.writeUInt32LE(x, f.at));
      yield [f.name + '=' + x, c];
    }
    if (f.sig) { const c = Buffer.from(buf); c.fill(0, f.at, f.at + f.w); yield [f.name + ' zeroed', c]; }
  }
}

// Asks for each variant; returns the failures.
async function sweep(name, sound, variants, holds) {
  const s = await ask(name, sound);
  assert.equal(s.cut, false, name + ': the sound file says a Cut: ' + s.text);
  assert.ok(s.rows > 0, name + ': ' + s.text);
  const fails = [];
  let n = 0;
  for (const [id, buf] of variants) {
    n++;
    const a = await ask(name, buf);
    const want = holds ? holds(buf) : s.rows;
    if (a.ms > 10000) fails.push(id + ': ' + a.ms + ' ms');
    else if (a.rows === null && !a.refused) fails.push(id + ': ' + a.text);
    else if (a.rows !== null && a.rows < want && !a.cut) fails.push(id + ': ' + a.rows + ' rows of ' + want + ', no Cut');
  }
  return { fails, n };
}

test('EVTX cut and patched: never fewer events than it holds unsaid', { timeout: 600000 }, async () => {
  const ev = fs.readFileSync(path.join(REPO, 'examples/forensics/example-security.evtx')).subarray(0, 4096 + 2 * 65536);
  const bounds = [4096, 4096 + 65536, 4096 + 2 * 65536];
  const fields = [{ at: 0, w: 4, name: 'file sig', sig: true }, { at: 0x18, w: 4, name: 'next record' }, { at: 0x28, w: 2, name: 'block size' }, { at: 0x2A, w: 2, name: 'chunk count' }];
  for (const c of [4096, 4096 + 65536]) {
    fields.push({ at: c, w: 4, name: 'chunk sig', sig: true }, { at: c + 0x08, w: 4, name: 'first rec' }, { at: c + 0x10, w: 4, name: 'last rec' }, { at: c + 0x30, w: 4, name: 'free' });
    let off = c + 0x200;
    for (let i = 0; ev.readUInt32LE(off) === 0x2a2a; i++) {
      bounds.push(off);
      if (i % 25 === 3) fields.push({ at: off, w: 4, name: 'rec magic', sig: true }, { at: off + 4, w: 4, name: 'rec size' });
      off += ev.readUInt32LE(off + 4);
    }
  }
  const variants = cutsOf(ev.length, bounds, 2, 60).map(c => ['cut@' + c, ev.subarray(0, c)]).concat([...patches(ev, fields)]);
  const { fails, n } = await sweep('sweep.evtx', ev, variants);
  assert.ok(n > 300, String(n));
  assert.deepEqual(fails, []);
});

test('a browser history cut and patched: never fewer rows than it holds unsaid', { timeout: 600000 }, async () => {
  const h = chromeHistory({ urls: 300, visits: 2000 });
  const PAGE = 65536;
  const bounds = [];
  const fields = [{ at: 16, w: 2, name: 'page size', be: true }, { at: 28, w: 4, name: 'page count', be: true }];
  for (let p = 0; p * PAGE < h.length; p++) {
    bounds.push(p * PAGE);
    const hd = p * PAGE + (p ? 0 : 100);
    fields.push({ at: hd, w: 1, name: 'page' + (p + 1) + ' type' }, { at: hd + 3, w: 2, name: 'page' + (p + 1) + ' cells', be: true });
    if (h[hd] === 5) fields.push({ at: hd + 8, w: 4, name: 'page' + (p + 1) + ' right child', be: true });
  }
  const variants = cutsOf(h.length, bounds, 2, 40).map(c => ['cut@' + c, h.subarray(0, c)]).concat([...patches(h, fields)]);
  const { fails, n } = await sweep('History', h, variants);
  assert.ok(n > 80, String(n));
  assert.deepEqual(fails, []);
});

test('PCAP and PCAPNG cut and patched: never fewer packets than they hold unsaid', { timeout: 600000 }, async () => {
  const frame = (i) => {
    const udp = Buffer.alloc(16);
    udp.writeUInt16BE(40000 + i, 0); udp.writeUInt16BE(53, 2); udp.writeUInt16BE(16, 4);
    const ip = Buffer.alloc(20);
    ip[0] = 0x45; ip.writeUInt16BE(36, 2); ip[8] = 64; ip[9] = 17; ip.set([10, 0, 0, 1], 12); ip.set([10, 0, 0, 2], 16);
    return Buffer.concat([Buffer.alloc(12), Buffer.from([8, 0]), ip, udp]);
  };
  // libpcap: 40 packets.
  const g = Buffer.alloc(24);
  g.writeUInt32LE(0xa1b2c3d4, 0); g.writeUInt16LE(2, 4); g.writeUInt16LE(4, 6); g.writeUInt32LE(65535, 16); g.writeUInt32LE(1, 20);
  const parts = [g];
  const bounds = [24];
  const fields = [{ at: 0, w: 4, name: 'magic', sig: true }];
  let at = 24;
  for (let i = 0; i < 40; i++) {
    const f = frame(i);
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1700000000 + i, 0); h.writeUInt32LE(f.length, 8); h.writeUInt32LE(f.length, 12);
    parts.push(h, f);
    if (i % 8 === 1) fields.push({ at: at + 8, w: 4, name: 'incl' + i });
    at += 16 + f.length;
    bounds.push(at);
  }
  const cap = Buffer.concat(parts);
  // A capture cut at a record's end is a sound capture of fewer packets:
  // nothing in it says there were more. So a cut there holds what is
  // before it.
  const rec = 16 + frame(0).length;
  const heldPcap = (b) => Math.max(0, Math.floor((b.length - 24) / rec));
  let r = await sweep('s.pcap', cap, cutsOf(cap.length, bounds, 2, 60).map(c => ['cut@' + c, cap.subarray(0, c)]).concat([...patches(cap, fields)]),
    (b) => (b.length < cap.length ? heldPcap(b) : 40));
  assert.deepEqual(r.fails, []);
  // PCAPNG: SHB, IDB, then 30 packets as EPB, obsolete Packet Blocks and
  // Simple Packet Blocks, with a statistics block among them.
  const block = (type, body) => {
    const len = 12 + Math.ceil(body.length / 4) * 4;
    const b = Buffer.alloc(len);
    b.writeUInt32LE(type, 0); b.writeUInt32LE(len, 4); body.copy(b, 8); b.writeUInt32LE(len, len - 4);
    return b;
  };
  const shb = Buffer.alloc(16); shb.writeUInt32LE(0x1a2b3c4d, 0); shb.writeUInt16LE(1, 4); shb.writeInt32LE(-1, 8); shb.writeInt32LE(-1, 12);
  const idb = Buffer.alloc(8); idb.writeUInt16LE(1, 0); idb.writeUInt32LE(65535, 4);
  const blocks = [block(0x0a0d0d0a, shb), block(1, idb)];
  for (let i = 0; i < 30; i++) {
    const f = frame(i);
    if (i % 10 === 4) { const b = Buffer.alloc(4); b.writeUInt32LE(f.length, 0); blocks.push(block(3, Buffer.concat([b, f]))); continue; }
    const hd = Buffer.alloc(20);
    const ts = (1700000000 + i) * 1e6;
    hd.writeUInt32LE(Math.floor(ts / 2 ** 32), 4); hd.writeUInt32LE(ts % 2 ** 32, 8); hd.writeUInt32LE(f.length, 12); hd.writeUInt32LE(f.length, 16);
    blocks.push(block(i % 10 === 7 ? 2 : 6, Buffer.concat([hd, f])));
    if (i === 15) blocks.push(block(5, Buffer.alloc(12)));
  }
  const ng = Buffer.concat(blocks);
  const nbounds = [];
  const nfields = [];
  let p = 0;
  for (const b of blocks) {
    nbounds.push(p);
    nfields.push({ at: p + 4, w: 4, name: 'len@' + p });
    if (nfields.length % 5 === 1) nfields.push({ at: p, w: 4, name: 'type@' + p, sig: true });
    p += b.length;
  }
  // A capture cut at a block's end holds the packets before it.
  const heldNg = (b) => { let n = 0; let q = 0; for (const x of blocks) { q += x.length; if (q > b.length) break; const t = x.readUInt32LE(0); if (t === 6 || t === 2 || t === 3) n++; } return n; };
  r = await sweep('s.pcapng', ng, cutsOf(ng.length, nbounds, 2, 60).map(c => ['cut@' + c, ng.subarray(0, c)]).concat([...patches(ng, nfields)]),
    (b) => (b.length < ng.length ? heldNg(b) : 30));
  assert.deepEqual(r.fails, []);
});

test('JSON lines and CSV cut: every line or record is a row or said', { timeout: 600000 }, async () => {
  const lines = [];
  for (let i = 0; i < 120; i++) lines.push(JSON.stringify({ time: '2024-01-01T00:' + String(i % 60).padStart(2, '0') + ':00Z', user: 'u' + i, act: i % 7 ? 'read' : 'write' }));
  const jl = Buffer.from(lines.join('\n') + '\n');
  const nonBlank = (b) => b.toString('utf8').split('\n').filter(l => l.trim()).length;
  const starts = [];
  for (let i = 0; i < jl.length; i++) if (jl[i] === 10 && i % 7 === 0) starts.push(i + 1);
  let r = await sweep('s.jsonl', jl, cutsOf(jl.length, starts, 2, 80).map(c => ['cut@' + c, jl.subarray(0, c)]), nonBlank);
  assert.deepEqual(r.fails, []);
  const rows = ['time,user,act'];
  for (let i = 0; i < 120; i++) rows.push('2024-01-01 00:' + String(i % 60).padStart(2, '0') + ':00,u' + i + ',"a, ""b"" ' + i + '"');
  const csv = Buffer.from(rows.join('\n') + '\n');
  r = await sweep('s.csv', csv, cutsOf(csv.length, [14, 40, 400], 2, 80).map(c => ['cut@' + c, csv.subarray(0, c)]), (b) => Math.max(0, nonBlank(b) - 1));
  assert.deepEqual(r.fails, []);
});
