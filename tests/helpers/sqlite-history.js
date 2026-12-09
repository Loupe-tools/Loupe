'use strict';
// ════════════════════════════════════════════════════════════════════════════
// sqlite-history.js — a Chrome-shaped browser history (SQLite) of any size,
// written byte by byte: the `urls` and `visits` tables, each a table B-tree
// of leaf pages under one interior page when it needs more than one. Enough
// SQLite for Loupe's reader (src/renderers/sqlite-renderer.js): the file
// header, `sqlite_master` on page 1, leaf (13) and interior (5) table pages,
// records of NULL, 64-bit integers and UTF-8 text. 64 KB pages.
//
// Cells sit at each page's end, down from its content start, as SQLite
// writes them.
//
//   chromeHistory({ urls, visits }) → Buffer
//     url i (1..urls): https://host<i % 97>.example.test/p/<i>, "Title <i>"
//     visit i (1..visits): of url ((i - 1) % urls) + 1, at
//       13300000000000000 + i * 1000000 (Chrome's microseconds since 1601:
//       one a second from 2022-06-18 04:26:40 UTC)
// ════════════════════════════════════════════════════════════════════════════

const PAGE = 65536;

function varint(n) {
  if (n < 0x80) return [n];
  const groups = [];
  let v = n;
  while (v > 0) { groups.unshift(v % 128); v = Math.floor(v / 128); }
  if (groups.length > 8) throw new Error('varint too large for this builder');
  return groups.map((b, i) => (i < groups.length - 1 ? b | 0x80 : b));
}

// A record: values null, integers (stored as 8-byte) or strings.
function record(values) {
  const types = [];
  const body = [];
  for (const v of values) {
    if (v === null) { types.push(0); continue; }
    if (typeof v === 'number') {
      types.push(6);
      const b = Buffer.alloc(8);
      b.writeBigInt64BE(BigInt(v));
      body.push(...b);
      continue;
    }
    const s = Buffer.from(String(v), 'utf8');
    types.push(s.length * 2 + 13);
    body.push(...s);
  }
  const typeBytes = types.flatMap(varint);
  let hdrLen = typeBytes.length + 1;
  if (varint(hdrLen).length > 1) hdrLen = typeBytes.length + varint(typeBytes.length + 2).length;
  return [...varint(hdrLen), ...typeBytes, ...body];
}

// A table leaf cell: payload length, rowid, payload.
const leafCell = (rowid, values) => { const p = record(values); return [...varint(p.length), ...varint(rowid), ...p]; };

// Pages of one table B-tree, numbered from `first`: its leaves, then (when
// there is more than one) the interior page over them, which is the root.
function tablePages(first, cells) {
  const leaves = [];
  let cur = [];
  let used = 8;
  for (const c of cells) {
    if (used + c.bytes.length + 2 > PAGE - 16 && cur.length) { leaves.push(cur); cur = []; used = 8; }
    cur.push(c);
    used += c.bytes.length + 2;
  }
  if (cur.length || !leaves.length) leaves.push(cur);
  const pages = leaves.map((cs) => {
    const pg = Buffer.alloc(PAGE);
    pg[0] = 13;
    pg.writeUInt16BE(cs.length, 3);
    // Cells from the page's end down, as SQLite writes them: the content
    // area runs from the content start (offset 5) to the end exactly.
    let off = PAGE;
    cs.forEach((c, i) => {
      off -= c.bytes.length;
      pg.writeUInt16BE(off, 8 + i * 2);
      Buffer.from(c.bytes).copy(pg, off);
    });
    pg.writeUInt16BE(off % PAGE, 5);
    return { pg, maxRowid: cs.length ? cs[cs.length - 1].rowid : 0 };
  });
  if (pages.length === 1) return { pages: [pages[0].pg], root: first };
  const interior = Buffer.alloc(PAGE);
  interior[0] = 5;
  const n = pages.length - 1;
  interior.writeUInt16BE(n, 3);
  interior.writeUInt32BE(first + pages.length - 1, 8);
  let off = PAGE;
  for (let i = 0; i < n; i++) {
    const cell = Buffer.from([0, 0, 0, 0, ...varint(pages[i].maxRowid)]);
    cell.writeUInt32BE(first + i, 0);
    off -= cell.length;
    interior.writeUInt16BE(off, 12 + i * 2);
    cell.copy(interior, off);
  }
  interior.writeUInt16BE(off % PAGE, 5);
  return { pages: pages.map(p => p.pg).concat([interior]), root: first + pages.length };
}

function chromeHistory(opts) {
  const nUrls = opts.urls;
  const nVisits = opts.visits;
  const urls = [];
  for (let i = 1; i <= nUrls; i++) {
    urls.push({ rowid: i, bytes: leafCell(i, [null, 'https://host' + (i % 97) + '.example.test/p/' + i, 'Title ' + i, 1, 0, 13300000000000000 + i * 1000000, 0]) });
  }
  const visits = [];
  for (let i = 1; i <= nVisits; i++) {
    visits.push({ rowid: i, bytes: leafCell(i, [null, ((i - 1) % nUrls) + 1, 13300000000000000 + i * 1000000, 0, 805306368, 0, 0]) });
  }
  const u = tablePages(2, urls);
  const v = tablePages(2 + u.pages.length, visits);
  const master = [
    ['table', 'urls', 'urls', u.root, 'CREATE TABLE urls(id INTEGER PRIMARY KEY,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL)'],
    ['table', 'visits', 'visits', v.root, 'CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL)'],
  ];
  const p1 = Buffer.alloc(PAGE);
  p1.write('SQLite format 3\0', 0, 'latin1');
  p1.writeUInt16BE(1, 16);          // 65536
  p1[18] = 1; p1[19] = 1; p1[21] = 64; p1[22] = 32; p1[23] = 32;
  const total = 1 + u.pages.length + v.pages.length;
  p1.writeUInt32BE(total, 28);
  p1.writeUInt32BE(4, 44);
  p1.writeUInt32BE(1, 56);          // UTF-8
  p1.writeUInt32BE(3045000, 96);
  p1[100] = 13;
  p1.writeUInt16BE(master.length, 103);
  let off = PAGE;
  master.forEach((m, i) => {
    const c = Buffer.from(leafCell(i + 1, m));
    off -= c.length;
    p1.writeUInt16BE(off, 108 + i * 2);
    c.copy(p1, off);
  });
  p1.writeUInt16BE(off, 105);
  return Buffer.concat([p1].concat(u.pages, v.pages));
}

module.exports = { chromeHistory };
