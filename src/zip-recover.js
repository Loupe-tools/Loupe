'use strict';
// ════════════════════════════════════════════════════════════════════════════
// zip-recover.js — a ZIP as the programs that open it read it.
//
// Readers of one ZIP file do not agree on what it holds:
//
//   • most read the central directory found from the end of the file (Java's
//     ZipFile and `java -jar`, Windows Explorer, WinRAR, Python, JSZip),
//     shifting every offset when data sits before the archive (a
//     self-extractor stub, a launcher script, another file);
//   • streaming readers (Java's ZipInputStream, many unpackers) walk the
//     local file headers from the start and never see the central directory;
//   • 7-Zip opens the first archive of several written one after another;
//   • repair tools (Word's "recover the contents", WinRAR / 7-Zip repair,
//     `zip -FF`) rebuild a damaged archive from its local headers, keeping
//     what is left of an entry the file cuts short.
//
// `ZipRecover.read(bytes)` reads the file all these ways and says where they
// part: what Loupe analyses as the archive (`entries`, and `bytes`, a
// rebuilt archive when the file as it is cannot be read the usual way), the
// content some reader would show that the archive Loupe analyses does not
// hold (`views`: another archive, entries the central directory does not
// list, the copies a duplicated name hides), and the named findings
// (`issues`). Each issue is a thing ordinary ZIP writers do not produce.
//
// Bounded: one forward pass over the file for local headers (a header's
// data is skipped, never searched twice), at most `MAX_AGGREGATE_ENTRIES`
// entries, and a rebuilt archive is at most the size of the file plus its
// headers plus what is inflated of entries the file cuts short or whose
// stream breaks (`INNER_MAX_FILE_BYTES` in all). Checking every deflate
// stream (`forOwnInflater`) inflates at most
// `MAX_AGGREGATE_DECOMPRESSED_BYTES`, keeping none of it.
// Entries whose bytes overlap are never copied twice.
//
// Pure: no DOM, no App. Needs constants.js (PARSER_LIMITS, throwIfAborted)
// and, to keep the readable part of a cut-short deflated entry,
// decompressor.js (pako).
// ════════════════════════════════════════════════════════════════════════════

const ZipRecover = (() => {
  const SIG = Object.freeze({ LH: 0x04034b50, CD: 0x02014b50, EOCD: 0x06054b50, Z64: 0x06064b50, Z64LOC: 0x07064b50, DD: 0x08074b50 });
  // Methods a header may carry. JSZip (every ZIP-family analyser) unpacks
  // 0 (stored) and 8 (deflate); the rest are named when they cannot be read.
  const METHODS = Object.freeze({
    0: 'stored', 1: 'Shrink', 6: 'Implode', 8: 'deflate', 9: 'Deflate64', 12: 'bzip2', 14: 'LZMA',
    93: 'Zstandard', 95: 'XZ', 96: 'JPEG', 97: 'WavPack', 98: 'PPMd', 99: 'AES',
  });
  const READABLE = Object.freeze(new Set([0, 8]));
  const MAX_NAME = 4096;

  function limits() {
    const L = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS) || {};
    return {
      entries: L.MAX_AGGREGATE_ENTRIES || 50000,
      entryBytes: L.INNER_MAX_FILE_BYTES || 32 * 1024 * 1024,
      inflated: L.MAX_AGGREGATE_DECOMPRESSED_BYTES || 256 * 1024 * 1024,
      // Entries in the view of files JSZip reads as empty or as folders:
      // no more than the contents scan analyses of one container.
      hollowCount: L.INNER_MAX_FILES || 300,
    };
  }

  const poll = () => { if (typeof throwIfAborted === 'function') throwIfAborted(); };

  function reader(b) {
    const n = b.length;
    const u16 = (p) => (p + 2 <= n ? b[p] | (b[p + 1] << 8) : -1);
    const u32 = (p) => (p + 4 <= n ? (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0 : -1);
    const u64 = (p) => (p + 8 <= n ? u32(p) + u32(p + 4) * 0x100000000 : -1);
    return { n, u16, u32, u64 };
  }

  // The next `PK` signature `sig` at or after `from`, before `to`, or -1.
  function nextSig(b, sig, from, to) {
    const c = (sig >>> 16) & 0xFF, d = (sig >>> 24) & 0xFF;
    const end = Math.min(to, b.length) - 4;
    for (let i = b.indexOf(0x50, from); i >= 0 && i <= end; i = b.indexOf(0x50, i + 1)) {
      if (b[i + 1] === 0x4B && b[i + 2] === c && b[i + 3] === d) return i;
    }
    return -1;
  }

  // Every offset of `sig` in the file, in order (at most `cap`).
  function allSigs(b, sig, cap) {
    const out = [];
    for (let i = nextSig(b, sig, 0, b.length); i >= 0 && out.length < cap; i = nextSig(b, sig, i + 4, b.length)) out.push(i);
    return out;
  }

  // The Zip64 extended-information extra field (0x0001): the 64-bit values
  // of whichever 32-bit fields are saturated, in their fixed order.
  function zip64Extra(r, start, len, want) {
    const end = start + len;
    for (let p = start; p + 4 <= end;) {
      const id = r.u16(p), sz = r.u16(p + 2);
      if (id < 0 || sz < 0) break;
      if (id === 0x0001) {
        const out = {};
        let q = p + 4;
        for (const k of want) {
          if (q + 8 > p + 4 + sz) break;
          out[k] = r.u64(q);
          q += 8;
        }
        return out;
      }
      p += 4 + sz;
    }
    return null;
  }

  // The name JSZip (behind every ZIP-family analyser here) files an entry
  // under: `.` and empty parts dropped, `..` resolved. Two entries with one
  // such name are one file to JSZip, which keeps the last.
  function resolveName(name) {
    const parts = String(name).split('/');
    const out = [];
    for (let i = 0; i < parts.length; i++) {
      const s = parts[i];
      if (s === '.' || (s === '' && i !== 0 && i !== parts.length - 1)) continue;
      if (s === '..') out.pop(); else out.push(s);
    }
    return out.join('/');
  }

  // Does JSZip (behind every ZIP-family analyser) take this entry for an
  // empty file or a folder? It reads a size whose low 32 bits are zero as
  // empty (it keeps only those bits of a Zip64 size), and takes the DOS
  // directory attribute, or a name that ends in a slash (the local
  // header's: JSZip names an entry by it), for a folder. Either way it
  // drops the entry's data.
  function jszipHollow(b, x) {
    if (x.usize % 0x100000000 === 0 || (x.extAttr & 0x10)) return true;
    if (String(x.name).endsWith('/')) return true;
    const h = x.local;
    return !!(h && h.nameLen && b[h.nameOff + h.nameLen - 1] === 0x2F);
  }

  // How many bytes raw deflate data inflates to, counted up to `limit`
  // and no further: { n, over } (`over`: it gives more than `limit`). The
  // inflater is stopped the moment the count passes `limit`, so the cost is
  // at most `limit` and one buffer. Bytes that turn bad count up to where
  // they do, as `inflatePart` keeps them. Null without pako.
  const OVER = { over: true };
  function inflatedSize(bytes, limit) {
    // The empty stream zlib writes (a folder's, an empty file's).
    if (bytes.length === 2 && bytes[0] === 0x03 && bytes[1] === 0x00) return { n: 0, over: false };
    if (typeof pako === 'undefined' || !pako.Inflate) return null;
    const inf = new pako.Inflate({ raw: true, chunkSize: 16384 });
    let n = 0;
    inf.onData = (c) => { n += c.length; if (n > limit) throw OVER; };
    inf.onEnd = () => {};
    const STEP = 16384;
    try {
      for (let i = 0; i < bytes.length && !inf.ended; i += STEP) {
        inf.push(bytes.subarray(i, Math.min(i + STEP, bytes.length)), false);
      }
    } catch (e) {
      if (e === OVER) return { n, over: true };
      throw e;
    }
    // What was made but not yet handed over (the input ended or turned bad).
    const out = Math.max(n, (inf.strm && inf.strm.total_out) || 0);
    return { n: out, over: out > limit };
  }

  // The entries JSZip reads as empty files or folders that hold data
  // (`jszipHollow`): data other readers extract (unzip, for a size of 0 or
  // the folder attribute), which the analysers never see. They become one
  // view, which the contents scan reads as one file: so it holds what fits
  // in the per-file cap, and a count. Each entry's bytes are looked at once
  // (an entry that starts inside another's data is left to the `overlap`
  // finding); then the smallest first (by the bytes stored), so no large
  // entry can take the room of the others. What inflating them to measure
  // them costs is bounded too: twice the per-file cap in all, past which the
  // rest are not measured. Returns the entries taken and how many were left
  // out, and why: `covered` (inside another's data), `size` (past the
  // view's size), `count` (past the count).
  function hollowEntries(b, entries, L) {
    const take = [];
    const left = { covered: 0, size: 0, count: 0, names: [] };
    let reach = -1;
    const list = entries.filter(x => x.local && !x.cut && !(x.flags & 1) && READABLE.has(x.method) && x.csize > 0 && jszipHollow(b, x))
      .sort((a, c) => a.dataStart - c.dataStart);
    const candidates = [];
    for (const x of list) {
      if (x.dataStart < reach) { left.covered++; left.names.push(x.name); continue; }
      reach = x.dataEnd;
      candidates.push(x);
    }
    candidates.sort((a, c) => (a.dataEnd - a.dataStart) - (c.dataEnd - c.dataStart) || a.dataStart - c.dataStart);
    // The view's archive: a local header and a central record per entry
    // (with the name twice, and a few bytes for a name given back), and
    // the end record.
    let room = L.entryBytes - 22;
    let measure = L.entryBytes * 2;
    for (const x of candidates) {
      const bytes = b.subarray(x.dataStart, Math.min(b.length, x.dataEnd));
      const head = 30 + 46 + 2 * (x.nameLen || String(x.name).length) + 16;
      if (take.length >= L.hollowCount) { left.count++; left.names.push(x.name); continue; }
      let n = bytes.length;
      if (x.method === 8) {
        if (measure <= 0 || room - head <= 0) { left.size++; left.names.push(x.name); continue; }
        poll();
        const m = inflatedSize(bytes, Math.min(room - head, measure));
        if (m) {
          measure -= m.n;
          if (m.n === 0) continue;
          if (m.over) { left.size++; left.names.push(x.name); continue; }
          n = m.n;
        }
      }
      if (n + head > room) { left.size++; left.names.push(x.name); continue; }
      room -= n + head;
      take.push(x);
    }
    take.sort((a, c) => a.dataStart - c.dataStart);
    return { take, left };
  }

  // Where raw deflate data starting at `ds` ends, as a streaming reader
  // finds it (Java's ZipInputStream, 7-Zip and repair tools inflate until
  // the stream says it is done). `budget.left` bounds the bytes inflated
  // over one read (output is counted, not kept). Null when the stream
  // breaks, runs out, or the budget is spent.
  // { end, out } (out: the bytes it inflates to).
  function deflateEnd(b, ds, limit, budget) {
    if (typeof pako === 'undefined' || !pako.Inflate || !budget || budget.left <= 0) return null;
    const inf = new pako.Inflate({ raw: true, chunkSize: 65536 });
    let out = 0, status = null;
    inf.onData = (c) => { out += c.length; };
    inf.onEnd = (st) => { status = st; };
    const STEP = 65536;
    const to = Math.min(limit, b.length);
    for (let i = ds; i < to && !inf.ended && out <= budget.left; i += STEP) {
      poll();
      inf.push(b.subarray(i, Math.min(i + STEP, to)), false);
    }
    budget.left -= out;
    if (status !== 0 || !inf.strm) return null;
    return { end: ds + inf.strm.total_in, out: inf.strm.total_out };
  }

  // The data descriptor at `q` after an entry of `csize` bytes that
  // inflates to `usize` (-1: not known): its length, with or without its
  // signature, 32- or 64-bit sizes; 0 when none fits.
  function descriptorAt(r, q, csize, usize) {
    const fits32 = (p) => r.u32(p) === csize && (usize < 0 || r.u32(p + 4) === (usize % 0x100000000));
    const fits64 = (p) => r.u64(p) === csize && (usize < 0 || r.u64(p + 8) === usize);
    if (r.u32(q) === SIG.DD) {
      if (fits32(q + 8)) return 16;
      if (fits64(q + 8)) return 24;
      return 16;
    }
    if (fits32(q + 4)) return 12;
    if (fits64(q + 4)) return 20;
    return 0;
  }

  function nameOf(b, off, len) {
    try { return new TextDecoder('utf-8', { fatal: false }).decode(b.subarray(off, off + len)); } catch (_) { return ''; } // loupe-allow:silent-catch — a name that does not decode is shown empty
  }

  function sameBytes(b, a, c, len) {
    for (let i = 0; i < len; i++) if (b[a + i] !== b[c + i]) return false;
    return true;
  }

  // A local file header at `p`, if it looks like one an archiver wrote.
  function localAt(b, r, p) {
    if (r.u32(p) !== SIG.LH || p + 30 > r.n) return null;
    const ver = r.u16(p + 4), flags = r.u16(p + 6), method = r.u16(p + 8);
    const nl = r.u16(p + 26), xl = r.u16(p + 28);
    if (!nl || nl > MAX_NAME || (ver & 0xFF) > 100 || !(method in METHODS)) return null;
    if (p + 30 + nl > r.n) return null;
    for (let i = p + 30; i < p + 30 + nl; i++) if (b[i] === 0) return null;
    const h = {
      at: p, flags, method, time: r.u16(p + 10), date: r.u16(p + 12),
      crc: r.u32(p + 14), csize: r.u32(p + 18), usize: r.u32(p + 22),
      nameOff: p + 30, nameLen: nl, dataStart: p + 30 + nl + xl,
    };
    if (h.csize === 0xFFFFFFFF || h.usize === 0xFFFFFFFF) {
      const z = zip64Extra(r, p + 30 + nl, xl, ['usize', 'csize']);
      if (z) { if (z.usize >= 0) h.usize = z.usize; if (z.csize >= 0) h.csize = z.csize; }
    }
    return h;
  }

  // Where a local entry's data ends when no central directory says so:
  // its declared size when that lands on the next structure, else the next
  // signature, recognising a data descriptor before it. Searches no
  // further than `to`. { end, desc, crc?, csize?, usize?, truncated }
  function dataEnd(b, r, h, to, budget) {
    const limit = Math.min(to, r.n);
    const ds = h.dataStart;
    const atStructure = (q) => {
      if (q === limit || q === r.n) return true;
      const s = r.u32(q);
      return s === SIG.LH || s === SIG.CD || s === SIG.EOCD || s === SIG.Z64 || s === SIG.DD;
    };
    if (!(h.flags & 8) && h.csize !== 0xFFFFFFFF && ds + h.csize <= limit && atStructure(ds + h.csize)) {
      return { end: ds + h.csize, desc: 0, truncated: false };
    }
    if (h.flags & 8 && h.csize > 0 && ds + h.csize <= limit && r.u32(ds + h.csize) === SIG.DD) {
      return { end: ds + h.csize, desc: 16, truncated: false };
    }
    // Deflate whose size the header does not give: where the stream ends,
    // as the programs that read such entries find it. A signature search
    // would stop at `PK` bytes inside the stream (a forged header there
    // would cut the entry short and hide the rest of it).
    if (h.method === 8 && !(h.flags & 1)) {
      const s = deflateEnd(b, ds, limit, budget);
      if (s) {
        const csize = s.end - ds;
        const desc = (h.flags & 8) ? descriptorAt(r, s.end, csize, s.out) : 0;
        const d = { end: s.end, desc, csize, usize: s.out, truncated: false };
        if (desc === 16 || desc === 24) d.crc = r.u32(s.end + 4);
        else if (desc === 12 || desc === 20) d.crc = r.u32(s.end);
        return d;
      }
    }
    for (let i = ds < limit ? b.indexOf(0x50, ds) : -1; i >= 0 && i + 4 <= limit; i = b.indexOf(0x50, i + 1)) {
      if (b[i + 1] !== 0x4B) continue;
      const s2 = b[i + 2], s3 = b[i + 3];
      if (s2 === 7 && s3 === 8) {
        if (r.u32(i + 8) === i - ds) return { end: i, desc: 16, crc: r.u32(i + 4), csize: i - ds, usize: r.u32(i + 12), truncated: false };
        if (r.u64(i + 8) === i - ds) return { end: i, desc: 24, crc: r.u32(i + 4), csize: i - ds, usize: r.u64(i + 16), truncated: false };
        continue;
      }
      const isLh = s2 === 3 && s3 === 4, isCd = s2 === 1 && s3 === 2, isEnd = (s2 === 5 && s3 === 6) || (s2 === 6 && s3 === 6);
      if (!isLh && !isCd && !isEnd) continue;
      if (isLh && !localAt(b, r, i)) continue;
      if (isCd && (i + 46 > r.n || r.u16(i + 28) <= 0)) continue;
      // A descriptor without its signature: crc, csize, usize.
      if (i - 12 >= ds && r.u32(i - 8) === i - 12 - ds) return { end: i - 12, desc: 12, crc: r.u32(i - 12), csize: i - 12 - ds, usize: r.u32(i - 4), truncated: false };
      if (i - 20 >= ds && r.u64(i - 16) === i - 20 - ds) return { end: i - 20, desc: 20, crc: r.u32(i - 20), csize: i - 20 - ds, usize: r.u64(i - 8), truncated: false };
      return { end: i, desc: 0, truncated: false };
    }
    // Nothing follows: the entry runs to the end of what was searched. Past
    // its declared size there is more file than it needs; short of it, the
    // entry is cut.
    if (!(h.flags & 8) && h.csize !== 0xFFFFFFFF && ds + h.csize <= limit) return { end: ds + h.csize, desc: 0, truncated: false };
    return { end: limit, desc: 0, truncated: limit >= r.n };
  }

  // Local entries in [from, to), in file order. Forward only: after an
  // entry the walk resumes where its data ends.
  function scanLocal(b, r, from, to, cap, out, budget) {
    let p = from;
    let k = 0;
    const bud = budget || { left: limits().inflated };
    while (p < to && out.length < cap) {
      if ((++k & 0xFF) === 0) poll();
      const i = nextSig(b, SIG.LH, p, to);
      if (i < 0) break;
      const h = localAt(b, r, i);
      if (!h) { p = i + 4; continue; }
      const d = dataEnd(b, r, h, to, bud);
      const e = {
        name: nameOf(b, h.nameOff, h.nameLen), nameOff: h.nameOff, nameLen: h.nameLen,
        at: i, flags: h.flags, method: h.method, time: h.time, date: h.date,
        crc: d.crc !== undefined ? d.crc : h.crc,
        csize: d.end - Math.min(h.dataStart, d.end),
        usize: d.usize !== undefined ? d.usize : h.usize,
        dataStart: Math.min(h.dataStart, d.end), dataEnd: d.end, desc: d.desc, truncated: d.truncated,
        declared: h.csize, madeBy: 20, extAttr: 0, source: 'local',
      };
      if (d.truncated && !(h.flags & 8) && h.csize !== 0xFFFFFFFF && h.dataStart + h.csize <= r.n) e.truncated = false;
      out.push(e);
      p = Math.max(i + 4, d.end + d.desc);
    }
    return out;
  }

  // The end-of-central-directory record a reader from the end uses: the
  // last one in the file (JSZip searches the whole file; Java and 7-Zip
  // the last 64 KiB, where a well-formed one always is).
  function findEnd(b, r) {
    for (let i = b.lastIndexOf(0x50, r.n - 22); i >= 0; i = i > 0 ? b.lastIndexOf(0x50, i - 1) : -1) {
      if (r.u32(i) === SIG.EOCD) return i;
    }
    return -1;
  }

  // The central directory behind the record at `e`, as JSZip reads it.
  // { entries, shift, cdStart, cdEnd, end, comment, problems[] }
  function readCentral(b, r, e, cap) {
    const out = { eocd: e, entries: [], shift: 0, cdStart: -1, cdEnd: -1, end: e + 22, problems: [], zip64: false, declared: 0 };
    let count = r.u16(e + 10), cdSize = r.u32(e + 12), cdOff = r.u32(e + 16);
    const comment = r.u16(e + 20);
    out.end = e + 22 + comment;
    if (out.end > r.n) out.problems.push('the archive comment runs past the end of the file');
    let expected = cdOff + cdSize;
    // Zip64: fields saturated, or a Zip64 locator in front of the record
    // (Python writes one whenever it writes Zip64 entries).
    const saturated = count === 0xFFFF || cdSize === 0xFFFFFFFF || cdOff === 0xFFFFFFFF || r.u16(e + 4) === 0xFFFF || r.u16(e + 8) === 0xFFFF;
    if (saturated || (e >= 20 && r.u32(e - 20) === SIG.Z64LOC)) {
      out.zip64 = true;
      // JSZip looks for the Zip64 record only when a field is saturated.
      out.jszipMisreads = !saturated;
      let loc = r.u32(e - 20) === SIG.Z64LOC ? e - 20 : -1;
      if (loc < 0) { out.problems.push('the Zip64 end record is missing'); return out; }
      let rec = r.u64(loc + 8);
      if (r.u32(rec) !== SIG.Z64) {
        rec = -1;
        for (let i = b.lastIndexOf(0x50, loc - 1); i >= 0; i = i > 0 ? b.lastIndexOf(0x50, i - 1) : -1) {
          if (r.u32(i) === SIG.Z64) { rec = i; break; }
        }
      }
      if (rec < 0 || rec + 56 > r.n) { out.problems.push('the Zip64 end record is missing'); return out; }
      // The Zip64 end record as far as it is read (its fixed fields) and
      // its locator.
      out.z64 = [[rec, rec + 56], [loc, loc + 20]];
      count = r.u64(rec + 32); cdSize = r.u64(rec + 40); cdOff = r.u64(rec + 48);
      expected = cdOff + cdSize + 20 + 12 + r.u64(rec + 4);
    }
    out.declared = count;
    const extra = e - expected;
    if (extra < 0) {
      out.problems.push('the central directory claims ' + (-extra) + ' more bytes than the file has before its end record');
      return out;
    }
    // Data before the archive shifts every offset; JSZip and Java correct
    // for it the same way.
    out.shift = extra;
    let p = cdOff + out.shift;
    if (r.u32(p) !== SIG.CD && extra > 0 && r.u32(cdOff) === SIG.CD) { out.shift = 0; p = cdOff; }
    out.cdStart = p;
    out.cdEnd = records(b, r, p, count, cap, out.shift, out.entries);
    out.cdOff = cdOff;
    out.cdSize = cdSize;
    out.count = count;
    // What the 32-bit record says, when a Zip64 record was used instead
    // (Java and JSZip use the 32-bit one when the two disagree).
    if (out.zip64 && !saturated) out.plain = { cdOff: r.u32(e + 16), cdSize: r.u32(e + 12), count: r.u16(e + 10) };
    if (out.entries.length < Math.min(count, cap)) {
      out.problems.push(out.entries.length
        ? 'the central directory lists ' + count + ' files but only ' + out.entries.length + ' records can be read'
        : 'the central directory cannot be read');
    }
    return out;
  }

  // The central-directory records from `p`: at most `count` (and `cap`),
  // their local-header offsets moved by `shift`. Appends to `into`;
  // returns where the records end.
  function records(b, r, p, count, cap, shift, into) {
    for (let k = 0; k < count && into.length < cap; k++) {
      if ((k & 0xFF) === 0xFF) poll();
      if (r.u32(p) !== SIG.CD || p + 46 > r.n) break;
      const flags = r.u16(p + 8), method = r.u16(p + 10);
      const nl = r.u16(p + 28), xl = r.u16(p + 30), cl = r.u16(p + 32);
      if (p + 46 + nl > r.n) break;
      const ent = {
        name: nameOf(b, p + 46, nl), nameOff: p + 46, nameLen: nl,
        madeBy: r.u16(p + 4), flags, method, time: r.u16(p + 12), date: r.u16(p + 14),
        crc: r.u32(p + 16), csize: r.u32(p + 20), usize: r.u32(p + 24),
        extAttr: r.u32(p + 38), lho: r.u32(p + 42), source: 'cd', cdAt: p,
      };
      if (ent.usize === 0xFFFFFFFF || ent.csize === 0xFFFFFFFF || ent.lho === 0xFFFFFFFF) {
        const want = [];
        if (ent.usize === 0xFFFFFFFF) want.push('usize');
        if (ent.csize === 0xFFFFFFFF) want.push('csize');
        if (ent.lho === 0xFFFFFFFF) want.push('lho');
        const z = zip64Extra(r, p + 46 + nl, xl, want);
        if (z) for (const key of want) if (z[key] >= 0) ent[key] = z[key];
      }
      const u = unicodePath(b, r, p + 46 + nl, xl, p + 46, nl);
      if (u !== null) ent.unicodeName = u;
      ent.at = ent.lho + shift;
      into.push(ent);
      p += 46 + nl + xl + cl;
    }
    return p;
  }

  // The Info-ZIP Unicode Path extra field (0x7075): the name 7-Zip, WinRAR
  // and Info-ZIP's unzip extract the entry as, when its CRC matches the
  // header's name. Windows Explorer and Java use the header's name. Null
  // when there is none, or when it names the entry as its header does.
  function unicodePath(b, r, start, len, nameOff, nameLen) {
    const end = start + len;
    for (let p = start; p + 4 <= end;) {
      const id = r.u16(p), sz = r.u16(p + 2);
      if (id < 0 || sz < 0) break;
      if (id === 0x7075 && sz >= 5 && p + 4 + sz <= end && b[p + 4] === 1) {
        if (typeof Decompressor === 'undefined' || !Decompressor._crc32) return null;
        if (Decompressor._crc32(b.subarray(nameOff, nameOff + nameLen)) !== r.u32(p + 5)) return null;
        const u = nameOf(b, p + 9, sz - 5);
        return u && u !== nameOf(b, nameOff, nameLen) ? u : null;
      }
      p += 4 + sz;
    }
    return null;
  }

  // Tie each central-directory entry to its local header: where its data
  // is, and whether the two headers agree.
  function attachLocal(b, r, cd) {
    const missing = [];
    for (const ent of cd.entries) {
      const h = localAt(b, r, ent.at);
      if (!h) { ent.noLocal = true; missing.push(ent); continue; }
      ent.local = h;
      ent.dataStart = h.dataStart;
      ent.dataEnd = h.dataStart + ent.csize;
      ent.cut = ent.dataEnd > r.n;
      let desc = 0;
      if (ent.flags & 8) {
        const q = Math.min(ent.dataEnd, r.n);
        desc = r.u32(q) === SIG.DD ? (cd.zip64 || ent.csize > 0xFFFFFFFE ? 24 : 16) : 12;
      }
      ent.span = [ent.at, Math.min(r.n, ent.dataEnd + desc)];
    }
    return missing;
  }

  // ── Issues ──────────────────────────────────────────────────────────────

  function extOf(name) { const m = /\.([^./\\]*)$/.exec(String(name)); return m ? m[1].toLowerCase() : ''; }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : (many || one + 's')); }
  function quoteList(names, max) {
    const m = max || 3;
    const shown = names.slice(0, m).map(s => '`' + String(s).replace(/`/g, "'").slice(0, 120) + '`');
    return shown.join(', ') + (names.length > m ? ' and ' + (names.length - m) + ' more' : '');
  }

  // What became of the files of the view of data JSZip reads as empty or
  // as folders: the ones it holds, and the ones left out and why. Written
  // when the archive is read, before anything is analysed: it says what
  // the view holds; the contents scan's rows say what was analysed.
  function hollowSaid(h) {
    const n = h.take.length;
    const why = [];
    if (h.left.covered) why.push(h.left.covered + ' ' + (h.left.covered === 1 ? 'lies' : 'lie') + ' inside the data of another');
    if (h.left.size) why.push(h.left.size + ' would take the view past the ' + Math.round(limits().entryBytes / (1024 * 1024)) + ' MiB Loupe analyses of one file');
    if (h.left.count) why.push(h.left.count + ' ' + (h.left.count === 1 ? 'is' : 'are') + ' past the ' + limits().hollowCount + ' files the view holds');
    const out = n ? 'Loupe lists the data of ' + (n === 1 && !why.length ? 'it' : plural(n, 'file')) + ' among the files inside, as a view of ' + (n === 1 ? 'its' : 'their') + ' own' : 'Loupe lists the data of none of them';
    if (!why.length) return out;
    const nl = h.left.covered + h.left.size + h.left.count;
    return out + '; ' + plural(nl, 'file') + ' ' + (nl === 1 ? 'was' : 'were') + ' left out of it: ' + why.join(', ');
  }

  // What the bytes in front of an archive are.
  function prefixKind(b, len) {
    if (len >= 2 && b[0] === 0x4D && b[1] === 0x5A) return { kind: 'program', label: 'a Windows program (a self-extractor or launcher stub)' };
    if (len >= 4 && b[0] === 0x7F && b[1] === 0x45 && b[2] === 0x4C && b[3] === 0x46) return { kind: 'program', label: 'a Linux program' };
    if (len >= 4 && ((b[0] === 0xCF || b[0] === 0xCE) && b[1] === 0xFA && b[2] === 0xED && b[3] === 0xFE)) return { kind: 'program', label: 'a macOS program' };
    if (len >= 4 && b[0] === 0x43 && b[1] === 0x72 && b[2] === 0x32 && b[3] === 0x34) return { kind: 'crx', label: 'a browser-extension header' };
    if (len >= 2 && b[0] === 0x23 && b[1] === 0x21) return { kind: 'script', label: 'a script (`#!`)' };
    if (len >= 4 && b[0] === 0x50 && b[1] === 0x4B) return { kind: 'archive', label: 'another ZIP archive' };
    if (len >= 4 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4E && b[3] === 0x47) return { kind: 'polyglot', label: 'a PNG image' };
    if (len >= 3 && b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return { kind: 'polyglot', label: 'a JPEG image' };
    if (len >= 4 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38) return { kind: 'polyglot', label: 'a GIF image' };
    if (len >= 4 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) return { kind: 'polyglot', label: 'a PDF document' };
    if (len >= 4 && b[0] === 0xD0 && b[1] === 0xCF && b[2] === 0x11 && b[3] === 0xE0) return { kind: 'polyglot', label: 'an OLE document' };
    let zeros = true;
    for (let i = 0; i < len && zeros; i++) if (b[i] !== 0) zeros = false;
    if (zeros) return { kind: 'padding', label: 'zero bytes' };
    let text = true;
    for (let i = 0; i < Math.min(len, 4096) && text; i++) {
      const c = b[i];
      if (c < 0x09 || (c > 0x0D && c < 0x20)) text = false;
    }
    if (text) return { kind: 'script', label: 'text' };
    return { kind: 'data', label: 'data Loupe does not recognise' };
  }

  // ── Read ────────────────────────────────────────────────────────────────

  /**
   * Read `bytes` as a ZIP. Null when there is no archive in it.
   * `opts.atZero`: only an archive whose first bytes are a ZIP signature.
   * @returns {null | {
   *   start, prefix: {len, kind, label}|null, trailing,
   *   entries,            the archive Loupe analyses (file order)
   *   rebuilt,            true when `bytes` must be rebuilt to be read
   *   damaged: string[],  why the archive as it is cannot be read
   *   unsupported,        entries in a method Loupe does not unpack
   *   truncated,          entries the file cuts short
   *   views,              [{ key, label, entries }] content another reader shows
   *   issues,             [{ key, severity, text }]
   * }}
   */
  function read(bytes, opts) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const o = opts || {};
    const r = reader(b);
    const L = limits();
    if (r.n < 22) return null;
    const pk0 = b[0] === 0x50 && b[1] === 0x4B && (b[2] === 3 || b[2] === 5 || b[2] === 7);
    if (o.atZero && !pk0) return null;

    const res = {
      start: 0, prefix: null, trailing: 0, entries: [], rebuilt: false, damaged: [],
      unsupported: [], truncated: [], views: [], issues: [], zip64: false, sizeOk: true,
      // Bytes inflated to find where deflate streams end, over this read.
      budget: { left: L.inflated },
    };

    // The archive a reader from the end opens.
    const e = findEnd(b, r);
    let cd = e >= 0 ? readCentral(b, r, e, L.entries) : null;
    if (cd && !cd.entries.length && cd.declared === 0 && !pk0) cd = null;
    if (!cd && !pk0) return null;
    const missing = cd ? attachLocal(b, r, cd) : [];
    if (cd) res.zip64 = cd.zip64;

    // Is the central directory a reader can use? JSZip, behind every
    // ZIP-family analyser, refuses the whole archive over one bad record.
    if (!cd) res.damaged.push(pk0 && e < 0 ? 'there is no central directory (the end of the file is missing)' : 'there is no central directory');
    else {
      for (const p of cd.problems) res.damaged.push(p);
      if (missing.length) res.damaged.push(plural(missing.length, 'file') + ' listed in the central directory ' + (missing.length === 1 ? 'has' : 'have') + ' no local header where it says (' + quoteList(missing.map(x => x.name)) + ')');
      const cut = cd.entries.filter(x => x.cut);
      if (cut.length) res.damaged.push(plural(cut.length, 'file') + ' ' + (cut.length === 1 ? 'runs' : 'run') + ' past the end of the file (' + quoteList(cut.map(x => x.name)) + ')');
    }
    // A prefix-less file must start with a header for the central
    // directory to be the archive's; a non-ZIP file with an end record
    // near its end is an archive only if the directory reads cleanly.
    if (!pk0 && res.damaged.length) return null;
    if (!pk0 && cd && cd.entries.length === 0) return null;

    if (res.damaged.length) {
      // Repair: every local header, in file order (what Word, 7-Zip,
      // WinRAR and `zip -FF` rebuild from).
      res.rebuilt = true;
      scanLocal(b, r, 0, r.n, L.entries, res.entries, res.budget);
      if (!res.entries.length) {
        res.issues.push({ key: 'unreadable', severity: 'medium', text: 'Damaged archive: ' + res.damaged.join('; ') + '. No file in it could be read.' });
        return res;
      }
      // A name met again: the first copy is the archive's, the others a
      // view of their own (an unzip that overwrites keeps the last).
      const seen = new Set(), keep = [], again = [];
      for (const x of res.entries) {
        const key = resolveName(x.name);
        if (x.name.endsWith('/') || !seen.has(key)) { seen.add(key); keep.push(x); } else again.push(x);
      }
      if (again.length) {
        res.entries = keep;
        res.views.push({ key: 'shadowed', label: 'other copies of duplicated names', entries: again, kind: 'shadowed' });
        res.issues.push({ key: 'duplicate', severity: 'medium', text: 'The archive holds ' + plural(again.length, 'more file') + ' under a name it already used (' + quoteList(again.map(x => x.name)) + '): readers disagree on which copy they use. Loupe lists every copy among the files inside' });
      }
    } else {
      res.entries = cd.entries.slice().sort((a, c) => a.at - c.at);
    }

    // Where the archive starts, and what is before and after it.
    const first = res.entries.length ? res.entries[0].at : (cd ? cd.cdStart : 0);
    res.start = first;

    if (!res.rebuilt) {
      checkHeaders(b, r, res, cd);
      // A streaming reader reads a file that starts with an archive.
      const st = pk0 ? streamRead(b, r, cd, L, res.budget) : { only: [], other: [] };
      findHidden(b, r, res, cd, L, st.only);
      if (st.other.length) {
        res.views.push({ key: 'stream', label: 'files as streaming readers read them', entries: st.other, kind: 'shadowed' });
        res.issues.push({ key: 'stream', severity: 'medium', text: plural(st.other.length, 'file') + ' in the archive ' + (st.other.length === 1 ? 'reads' : 'read') + ' as different bytes to streaming readers (Java\'s ZipInputStream, many unpackers and mail gateways take an entry\'s size from its local header or its deflate stream) than to readers of the central directory (' + quoteList(st.other.map(x => x.name)) + '). Loupe lists both among the files inside' });
      }
      // Entries another directory lists that are not already read (an
      // archive before this one, found by its own end record, is).
      const have = new Set(res.entries.map(x => x.at + ':' + x.dataEnd));
      for (const v of res.views) for (const x of v.entries) have.add(x.at + ':' + x.dataEnd);
      const od = otherDirectories(b, r, cd, L).filter(x => !have.has(x.at + ':' + x.dataEnd));
      // Files JSZip reads as empty or as folders, whose data other readers
      // extract: a view of their own, rebuilt as the files they are.
      const hollow = hollowEntries(b, cd.entries, L);
      const all = hollow.take.length + hollow.left.covered + hollow.left.size + hollow.left.count;
      if (all) {
        if (hollow.take.length) res.views.push({ key: 'hollow', label: 'files ZIP libraries read as empty or as folders', entries: hollow.take, kind: 'shadowed' });
        res.issues.push({ key: 'hollow', severity: 'medium', text: plural(all, 'file') + ' in the archive ' + (all === 1 ? 'holds' : 'hold') + ' data that some ZIP readers do not extract: ' + (all === 1 ? 'its header makes' : 'their headers make') + ' them take ' + (all === 1 ? 'it' : 'them') + ' for an empty file or a folder (a size of 0, the folder attribute, or a name ending in a slash), while other readers extract the data (' + quoteList(hollow.take.map(x => x.name).concat(hollow.left.names)) + '). ' + hollowSaid(hollow) });
      }
      if (od.length) {
        res.views.push({ key: 'directory', label: 'files another central directory lists', entries: od, kind: 'shadowed' });
        res.issues.push({ key: 'directory', severity: 'medium', text: 'The file holds a second central directory that other readers use (Java and JSZip when the Zip64 end record disagrees with the plain one; Go and .NET, which trust the end record\'s offset): it lists ' + plural(od.length, 'file') + ' the first does not (' + quoteList(od.map(x => x.name)) + '). Loupe lists them among the files inside' });
      }
    }
    // The bytes the archive's readers read: each entry's header, data and
    // descriptor, the central directory's records as far as they were
    // read, a Zip64 end record and its locator, and the end record. Not
    // bytes between them, nor the archive's comment after the end
    // record: readers show it as text, they do not read what it holds.
    res.spans = res.entries.concat(...res.views.map(v => v.entries))
      .map(x => (x.span ? x.span : [x.at, x.dataEnd + (x.desc || 0)]))
      .filter(x => x[1] > x[0]);
    if (cd) {
      if (cd.cdStart >= 0 && cd.cdEnd > cd.cdStart) res.spans.push([cd.cdStart, Math.min(r.n, cd.cdEnd)]);
      for (const z of cd.z64 || []) res.spans.push([z[0], Math.min(r.n, z[1])]);
      res.spans.push([cd.eocd, Math.min(r.n, cd.eocd + 22)]);
    }
    // Before the archive (and before any other archive found in it).
    const lead = res.views.length ? Math.min(first, ...res.views.map(v => v.entries[0].at)) : first;
    if (lead > 0) {
      const pk = prefixKind(b, lead);
      res.prefix = { len: lead, kind: pk.kind, label: pk.label };
    }
    if (cd && !res.rebuilt && cd.end < r.n) {
      res.trailing = r.n - cd.end;
      // ZIP structures after the end record, or a whole file's worth of
      // bytes: something a reader may take for the archive, or another file.
      res.trailingSignals = res.trailing >= 1024
        || nextSig(b, SIG.LH, cd.end, r.n) >= 0 || nextSig(b, SIG.CD, cd.end, r.n) >= 0 || nextSig(b, SIG.EOCD, cd.end, r.n) >= 0;
      res.trailingAt = cd.end;
    }

    // Entries Loupe cannot unpack, and entries the file cuts short.
    for (const x of res.entries) {
      if (!READABLE.has(x.method) && !(x.flags & 1)) res.unsupported.push(x);
      if (x.truncated || x.cut) res.truncated.push(x);
    }
    // Read as it is, JSZip would refuse it: an entry in a method it does
    // not unpack, or a Zip64 record it does not look for.
    if ((res.unsupported.length || (cd && cd.jszipMisreads) || res.renamed) && !res.rebuilt) res.rebuilt = true;
    describe(res);
    return res;
  }

  // Local and central headers that disagree, names given twice, entries
  // that share bytes.
  function checkHeaders(b, r, res, cd) {
    const nameDiff = [], fieldDiff = [], localNamed = [];
    for (const x of cd.entries) {
      const h = x.local;
      if (!h) continue;
      if (h.nameLen !== x.nameLen || !sameBytes(b, h.nameOff, x.nameOff, x.nameLen)) {
        nameDiff.push(nameOf(b, h.nameOff, h.nameLen) + '` / `' + x.name);
        // The same bytes under the local header's name: what JSZip (it
        // takes the local name) and streaming readers file it under.
        localNamed.push(Object.assign({}, x, { name: nameOf(b, h.nameOff, h.nameLen), nameOff: h.nameOff, nameLen: h.nameLen }));
        continue;
      }
      const sizesKnown = !(h.flags & 8) && (h.csize || h.usize);
      if (h.method !== x.method || ((h.flags ^ x.flags) & 1)
          || (sizesKnown && (h.csize !== x.csize || h.usize !== x.usize))
          || (!(h.flags & 8) && h.crc && h.crc !== x.crc)) fieldDiff.push(x.name);
    }
    if (nameDiff.length) {
      // Readers of the central directory (Word, Explorer, 7-Zip, unzip)
      // use its names; JSZip takes the local ones. The archive is rebuilt
      // under the central names, and the local names are a view.
      res.renamed = true;
      res.views.push({ key: 'local-names', label: 'files under the names their local headers give', entries: localNamed, kind: 'shadowed' });
      res.issues.push({ key: 'name-mismatch', severity: 'medium', text: 'Archive headers disagree on ' + plural(nameDiff.length, 'file name') + ' (local / central: ' + quoteList(nameDiff) + '): streaming readers (Java\'s ZipInputStream, many unpackers) use the first name, readers of the central directory the second. Loupe lists the files under both names among the files inside' });
    }
    if (fieldDiff.length) {
      res.issues.push({ key: 'header-mismatch', severity: 'medium', text: 'Archive headers disagree on the size, method or encryption of ' + plural(fieldDiff.length, 'file') + ' (' + quoteList(fieldDiff) + '): readers that trust the local header read different bytes from those that trust the central directory' });
    }
    // A name the Unicode Path field replaces: 7-Zip, WinRAR and unzip
    // extract the file under a name Explorer and Java do not show. A
    // non-ASCII name carries one to say the same name in UTF-8; an ASCII
    // name needs none, and a different extension is a different file type.
    const renamed = cd.entries.filter(x => x.unicodeName && (/^[\x20-\x7e]*$/.test(x.name) || extOf(x.name) !== extOf(x.unicodeName)));
    if (renamed.length) {
      res.issues.push({ key: 'unicode-name', severity: 'medium', text: 'Archive entries carry a second name (the Unicode Path field) that 7-Zip, WinRAR and unzip extract them under, while Windows Explorer and Java use the first (' + quoteList(renamed.map(x => x.name + '` → `' + x.unicodeName)) + ')' });
    }
    // The same name twice (as JSZip files names: `./a` is `a`): readers
    // disagree on which copy they extract.
    const byName = new Map();
    for (const x of cd.entries) {
      const key = resolveName(x.name);
      if (!byName.has(key)) byName.set(key, []);
      byName.get(key).push(x);
    }
    const dupDiff = [], dupSame = [];
    const shadowed = [];
    for (const [name, list] of byName) {
      if (list.length < 2 || name.endsWith('/')) continue;
      const differ = list.some(x => x.crc !== list[0].crc || x.usize !== list[0].usize || x.method !== list[0].method || x.csize !== list[0].csize);
      (differ ? dupDiff : dupSame).push(name);
      // JSZip (and so every analyser here) keeps the last copy; the
      // others are analysed as a view of their own.
      if (differ) for (const x of list.slice(0, -1)) if (x.local && !x.cut) shadowed.push(x);
    }
    if (dupDiff.length) {
      res.issues.push({ key: 'duplicate', severity: 'medium', text: 'The archive holds different files under one name (' + quoteList(dupDiff) + '): readers disagree on which copy they use. Loupe lists every copy among the files inside' });
    } else if (dupSame.length) {
      res.issues.push({ key: 'duplicate-same', severity: 'info', text: 'The archive lists ' + plural(dupSame.length, 'file') + ' twice with the same content (' + quoteList(dupSame) + ')' });
    }
    if (shadowed.length) res.views.push({ key: 'shadowed', label: 'other copies of duplicated names', entries: shadowed.sort((a, c) => a.at - c.at), kind: 'shadowed' });
    // Entries whose bytes overlap (a zip bomb's trick, or a forged entry).
    const spans = cd.entries.filter(x => x.span).sort((a, c) => a.span[0] - c.span[0]);
    let overlaps = 0, reach = -1;
    for (const x of spans) {
      if (x.span[0] < reach) overlaps++;
      reach = Math.max(reach, x.span[1]);
    }
    if (overlaps) {
      res.issues.push({ key: 'overlap', severity: 'medium', text: plural(overlaps, 'file') + ' in the archive ' + (overlaps === 1 ? 'shares' : 'share') + ' bytes with another (overlapping entries: a decompression bomb\'s trick, or a file hidden inside another)' });
      res.overlapping = true;
    }
  }

  // The archive as a streaming reader reads it (Java's ZipInputStream,
  // and the unpackers and mail gateways that read a ZIP as it arrives):
  // header after header from the start of the file, each entry's end taken
  // from its local header (stored, or deflate with sizes) or from where
  // its deflate stream ends (a data descriptor follows), never from the
  // central directory. It stops at the first thing that is not a local
  // header, or at an entry it would refuse (encrypted, stored with a
  // descriptor, a method it does not know).
  // Returns { only: entries the central directory does not have,
  //           other: entries it has, read as different bytes }.
  function streamRead(b, r, cd, L, budget) {
    const byAt = new Map();
    for (const x of cd.entries) if (x.local) byAt.set(x.at, x);
    const only = [], other = [];
    // A central entry whose bytes hold what looks like another local
    // header: is that where a streaming reader goes next?
    const forged = (x) => {
      for (let i = nextSig(b, SIG.LH, x.dataStart + 1, x.dataEnd); i >= 0; i = nextSig(b, SIG.LH, i + 4, x.dataEnd)) {
        if (localAt(b, r, i)) return true;
      }
      return false;
    };
    let p = 0, k = 0;
    while (p < r.n && k < L.entries * 2) {
      if ((++k & 0xFF) === 0) poll();
      const h = localAt(b, r, p);
      if (!h || (h.flags & 1)) break;
      const c = byAt.get(p);
      let end, desc = 0, usize = h.usize, crc = h.crc;
      if (h.method === 0) {
        if (h.flags & 8) break;
        end = h.dataStart + h.csize;
      } else if (h.method === 8) {
        if (!(h.flags & 8)) end = h.dataStart + h.csize;
        else if (c && !c.cut && !forged(c)) { end = c.dataEnd; usize = c.usize; crc = c.crc; }
        else {
          const s = deflateEnd(b, h.dataStart, r.n, budget);
          if (!s) break;
          end = s.end; usize = s.out;
        }
        if (h.flags & 8) {
          desc = descriptorAt(r, end, end - h.dataStart, usize) || 12;
          if (!c || c.dataEnd !== end) crc = desc === 16 || desc === 24 ? r.u32(end + 4) : r.u32(end);
        }
      } else break;
      if (end > r.n || end < h.dataStart) break;
      const differs = !c || c.dataEnd !== end || c.method !== h.method || ((c.flags ^ h.flags) & 1)
        || c.nameLen !== h.nameLen || !sameBytes(b, c.nameOff, h.nameOff, h.nameLen);
      if (differs) {
        const e = {
          name: nameOf(b, h.nameOff, h.nameLen), nameOff: h.nameOff, nameLen: h.nameLen,
          at: p, flags: h.flags, method: h.method, time: h.time, date: h.date, crc, usize,
          csize: end - h.dataStart, dataStart: h.dataStart, dataEnd: end, truncated: false,
          madeBy: 20, extAttr: 0, source: 'stream',
        };
        // The same bytes under another name: the names differ, nothing
        // else does (`name-mismatch` says so).
        if (!c) only.push(e);
        else if (c.dataEnd !== end || c.method !== h.method || ((c.flags ^ h.flags) & 1)) other.push(e);
      }
      p = end + desc;
    }
    return { only, other };
  }

  // A central directory other readers find in this file: the 32-bit end
  // record's, when a Zip64 record was used (Java and JSZip use the 32-bit
  // one when they disagree), and the one at the offset the end record
  // gives, when the directory was found by its size (Go and .NET trust the
  // offset). Entries that are not in the directory Loupe read, tied to
  // their local headers.
  function otherDirectories(b, r, cd, L) {
    const found = [];
    const tried = new Set([cd.cdStart]);
    const known = new Set(cd.entries.map(x => x.at + '\u0000' + x.name + '\u0000' + x.csize + '\u0000' + x.method));
    const tryAt = (start, count, shift) => {
      if (start < 0 || tried.has(start) || r.u32(start) !== SIG.CD) return;
      tried.add(start);
      const list = [];
      records(b, r, start, count, L.entries, shift, list);
      const fresh = list.filter(x => !known.has(x.at + '\u0000' + x.name + '\u0000' + x.csize + '\u0000' + x.method));
      if (!fresh.length) return;
      attachLocal(b, r, { entries: fresh, zip64: false });
      for (const x of fresh) if (x.local && !x.cut) found.push(x);
    };
    if (cd.plain) {
      const p = cd.plain;
      const extra = cd.eocd - (p.cdOff + p.cdSize);
      if (extra >= 0) tryAt(p.cdOff + extra, p.count, extra);
      tryAt(p.cdOff, p.count, 0);
    }
    if (cd.shift > 0) tryAt(cd.cdOff, cd.count, 0);
    return found;
  }

  // Local headers the central directory does not list: entries hidden from
  // readers of the directory, or whole archives before this one.
  function findHidden(b, r, res, cd, L, also) {
    const spans = cd.entries.filter(x => x.span).map(x => x.span).sort((a, c) => a[0] - c[0]);
    // The regions no listed entry, central directory or end record covers.
    const covered = spans.slice();
    covered.push([cd.cdStart >= 0 ? Math.min(cd.cdStart, cd.eocd) : cd.eocd, Math.min(r.n, cd.end)]);
    covered.sort((a, c) => a[0] - c[0]);
    const firstAt = spans.length ? spans[0][0] : (cd.cdStart >= 0 ? cd.cdStart : cd.eocd);
    // Before the archive: searched only when it starts like an archive
    // itself (a program or image in front may hold ZIP bytes of its own).
    const gaps = [];
    let p = (b[0] === 0x50 && b[1] === 0x4B) ? 0 : firstAt;
    for (const s of covered) {
      if (s[0] > p) gaps.push([p, s[0]]);
      p = Math.max(p, s[1]);
    }
    if (p < r.n) gaps.push([p, r.n]);
    let hidden = [];
    for (const g of gaps) {
      if (g[1] - g[0] < 30) continue;
      scanLocal(b, r, g[0], g[1], L.entries, hidden, res.budget);
      if (hidden.length >= L.entries) break;
    }
    // What only a streaming reader reaches (inside the bytes the directory
    // gives another entry).
    if (also && also.length) {
      const at = new Set(hidden.map(x => x.at));
      hidden = hidden.concat(also.filter(x => !at.has(x.at))).sort((a, c) => a.at - c.at);
    }
    if (!hidden.length) return;
    // Split them into whole archives (closed by an end record of their own)
    // and loose entries.
    const ends = allSigs(b, SIG.EOCD, 4096).filter(x => x !== cd.eocd);
    const groups = [];
    let cur = null;
    for (const x of hidden) {
      const closed = cur && ends.some(q => q > cur.last && q < x.at);
      if (!cur || closed || (cur.before !== (x.at < firstAt))) {
        if (cur) cur.closed = closed || cur.closed;
        cur = { entries: [], last: -1, before: x.at < firstAt, closed: false };
        groups.push(cur);
      }
      cur.entries.push(x);
      cur.last = x.dataEnd;
    }
    for (const g of groups) if (!g.closed) g.closed = ends.some(q => q > g.last && q < (g.before ? firstAt : r.n));
    let archives = 0, loose = [];
    for (const g of groups) {
      if (g.before && g.closed) {
        archives++;
        res.views.push({ key: 'archive', label: 'the archive at byte ' + g.entries[0].at, entries: g.entries, kind: 'archive' });
      } else {
        loose = loose.concat(g.entries);
      }
    }
    if (archives) {
      const firstView = res.views.find(v => v.kind === 'archive');
      res.issues.push({
        key: 'concatenated', severity: 'medium',
        text: 'The file holds ' + (archives + 1) + ' ZIP archives one after another. Readers that use the last central directory (Java, Windows Explorer, WinRAR, Python) open the one at byte ' + firstAt + ' (' + plural(cd.entries.length, 'file') + '); 7-Zip opens the first, at byte ' + firstView.entries[0].at + ' (' + plural(firstView.entries.length, 'file') + '). Loupe lists the files of all of them among the files inside',
      });
    }
    if (loose.length) {
      res.views.push({ key: 'hidden', label: 'files the central directory does not list', entries: loose, kind: 'hidden' });
      res.issues.push({
        key: 'hidden', severity: 'medium',
        text: plural(loose.length, 'file') + ' in the archive ' + (loose.length === 1 ? 'has' : 'have') + ' a local header but no central-directory entry (' + quoteList(loose.map(x => x.name)) + '): readers of the central directory do not list ' + (loose.length === 1 ? 'it' : 'them') + ', streaming readers (Java\'s ZipInputStream, some unpackers) extract ' + (loose.length === 1 ? 'it' : 'them') + '. Loupe lists ' + (loose.length === 1 ? 'it' : 'them') + ' among the files inside',
      });
    }
  }

  // The findings for what `read` found, most important first.
  function describe(res) {
    const out = [];
    if (res.damaged.length && res.entries.length) {
      const cut = res.truncated.length ? ' ' + (res.truncated.length === 1 ? 'The last of them is cut short; Loupe reads what is there.' : plural(res.truncated.length, 'of them') + ' are cut short; Loupe reads what is there.') : '';
      out.push({
        key: 'damaged', severity: 'medium',
        text: 'Damaged archive: ' + res.damaged.join('; ') + '. Loupe read ' + plural(res.entries.length, 'file') + ' from ' + (res.entries.length === 1 ? 'its local header' : 'their local headers') + ', as repair tools do (Word\'s "recover the contents", 7-Zip, WinRAR, zip -FF).' + cut,
      });
    }
    if (res.prefix) {
      const p = res.prefix;
      // A self-extractor or launcher stub, and zero padding, are what
      // ordinary tools write; anything else in front is a polyglot.
      const sev = (p.kind === 'program' || p.kind === 'crx' || p.kind === 'padding') ? 'info'
        : p.kind === 'archive' ? null : 'medium';
      if (sev) {
        out.push({
          key: 'prefix', severity: sev,
          text: plural(p.len, 'byte') + ' of ' + p.label + ' come before the ZIP archive: ZIP readers open the file as the archive, ' + (p.kind === 'program' ? 'the program may unpack it' : 'other programs as what is in front'),
        });
      }
    }
    if (res.trailing) {
      // A few stray bytes (a newline a transfer added) change nothing a
      // reader sees.
      out.push({
        key: 'trailing', severity: res.trailingSignals ? 'medium' : 'info',
        text: plural(res.trailing, 'byte') + ' follow the end of the ZIP archive' + (res.trailingSignals
          ? ': readers that search for the archive\'s end record may find a different one, and another program may read them as a file of their own'
          : ''),
      });
    }
    res.issues = out.concat(res.issues);
  }

  // ── Rebuild ─────────────────────────────────────────────────────────────

  // A fresh, plain archive of `entries` (their data copied from `src`), as
  // every reader reads it the same way. An entry cut short keeps what can
  // be read of it, stored. Entries in a method Loupe cannot unpack are
  // left out (`opts.keepUnsupported` keeps them). Null when nothing fits.
  function build(src, entries, opts) {
    const o = opts || {};
    const L = limits();
    const b = src instanceof Uint8Array ? src : new Uint8Array(src);
    const parts = [];
    const cdRecs = [];
    let off = 0, inflated = 0, data = 0;
    const cap = b.length + 64 * 1024 * 1024;
    // In file order, so an entry that starts inside the one before it
    // (overlapping entries) is seen in one pass.
    let reach = -1;
    const ordered = entries.filter(x => x && !x.noLocal && x.dataStart != null).sort((a, c) => a.dataStart - c.dataStart);
    // The names written, as JSZip files them: a folder's name given back
    // to a file must not replace another file.
    const names = new Set(ordered.map(x => resolveName(x.name)));
    // The next number to try for a name given back (each tried once).
    const renamed = new Map();
    for (const x of ordered) {
      if (x.noLocal || x.dataStart == null) continue;
      if (!READABLE.has(x.method) && !(x.flags & 1) && !o.keepUnsupported) continue;
      // Never copy the same bytes twice (overlapping entries), nor read
      // them twice.
      if (x.dataStart < reach) continue;
      let bytes = b.subarray(x.dataStart, Math.min(b.length, x.dataEnd));
      let method = x.method, crc = x.crc, usize = x.usize;
      let flags = x.flags & ~8;
      let extAttr = x.extAttr || 0;
      let name = x.nameBytes || b.subarray(x.nameOff, x.nameOff + x.nameLen);
      const cut = x.truncated || x.cut || x.broken;
      // Data JSZip would read as an empty file or a folder (`jszipHollow`)
      // is written as what it inflates to, under a file's name.
      const hollow = READABLE.has(x.method) && !(x.flags & 1) && bytes.length > 0 && jszipHollow(b, x);
      let held = false;
      if ((cut || hollow) && x.method === 8 && !(x.flags & 1)) {
        // What is inflated here is held in memory: one member's worth in all.
        const room = L.entryBytes - inflated;
        const part = room > 0 ? inflatePart(bytes, room) : null;
        if (part) {
          inflated += part.length;
          bytes = part; method = 0; usize = part.length; held = true;
          crc = (typeof Decompressor !== 'undefined' && Decompressor._crc32) ? Decompressor._crc32(part) : 0;
        } else if (cut) continue;
      } else if ((cut || hollow) && x.method === 0) {
        usize = bytes.length; held = true;
        crc = (typeof Decompressor !== 'undefined' && Decompressor._crc32) ? Decompressor._crc32(bytes) : 0;
      }
      if (hollow && held) {
        extAttr &= ~0x10;
        const full = String(x.name);
        let e = full.length;
        while (e > 0 && full.charCodeAt(e - 1) === 0x2F) e--;
        const n = full.slice(0, e);
        if (n !== x.name) {
          const base = n || 'file';
          let to = base;
          let k = renamed.get(base) || 2;
          while (names.has(resolveName(to))) to = base + ' (' + (k++) + ')';
          renamed.set(base, k);
          names.add(resolveName(to));
          name = new TextEncoder().encode(to);
        }
      }
      if (x.flags & 1) flags = x.flags;
      if (bytes.length > 0xFFFFFFFE || usize > 0xFFFFFFFE) continue;
      reach = Math.max(reach, x.dataEnd);
      data += bytes.length;
      if (data > cap) break;
      const lh = new Uint8Array(30 + name.length);
      const lv = new DataView(lh.buffer);
      lv.setUint32(0, SIG.LH, true); lv.setUint16(4, 20, true); lv.setUint16(6, flags, true);
      lv.setUint16(8, method, true); lv.setUint16(10, x.time || 0, true); lv.setUint16(12, x.date || 0x21, true);
      lv.setUint32(14, crc >>> 0, true); lv.setUint32(18, bytes.length, true); lv.setUint32(22, usize >>> 0, true);
      lv.setUint16(26, name.length, true); lv.setUint16(28, 0, true);
      lh.set(name, 30);
      const c = new Uint8Array(46 + name.length);
      const cv = new DataView(c.buffer);
      cv.setUint32(0, SIG.CD, true); cv.setUint16(4, x.madeBy || 20, true); cv.setUint16(6, 20, true);
      cv.setUint16(8, flags, true); cv.setUint16(10, method, true); cv.setUint16(12, x.time || 0, true);
      cv.setUint16(14, x.date || 0x21, true); cv.setUint32(16, crc >>> 0, true); cv.setUint32(20, bytes.length, true);
      cv.setUint32(24, usize >>> 0, true); cv.setUint16(28, name.length, true);
      cv.setUint32(38, extAttr >>> 0, true); cv.setUint32(42, off, true);
      c.set(name, 46);
      parts.push(lh, bytes);
      cdRecs.push(c);
      off += lh.length + bytes.length;
      if (off > 0xFFFFFFF0 || cdRecs.length >= 0xFFFF) break;
    }
    if (!cdRecs.length) return null;
    let cdSize = 0;
    for (const c of cdRecs) cdSize += c.length;
    const end = new Uint8Array(22);
    const ev = new DataView(end.buffer);
    ev.setUint32(0, SIG.EOCD, true); ev.setUint16(8, cdRecs.length, true); ev.setUint16(10, cdRecs.length, true);
    ev.setUint32(12, cdSize, true); ev.setUint32(16, off, true);
    const out = new Uint8Array(off + cdSize + 22);
    let q = 0;
    for (const p of parts) { out.set(p, q); q += p.length; }
    for (const c of cdRecs) { out.set(c, q); q += c.length; }
    out.set(end, q);
    return out;
  }

  // What raw deflate data yields before it runs out or breaks, at most
  // `cap` bytes. pako hands over output a buffer at a time, so the last
  // part (made but not yet handed over when the input ends or turns bad)
  // is taken from its output buffer. The result carries `complete` (the
  // stream ended cleanly) and `capped` (it stopped at `cap`).
  function inflatePart(bytes, cap) {
    if (typeof pako === 'undefined' || !pako.Inflate) return null;
    const inf = new pako.Inflate({ raw: true, chunkSize: 16384 });
    const chunks = [];
    let got = 0;
    let status = null;
    inf.onData = (c) => { if (got < cap) chunks.push(c.slice()); got += c.length; };
    inf.onEnd = (st) => { status = st; };
    const STEP = 16384;
    for (let i = 0; i < bytes.length && !inf.ended && got < cap; i += STEP) {
      inf.push(bytes.subarray(i, Math.min(i + STEP, bytes.length)), false);
    }
    const s = inf.strm;
    const pending = s ? s.total_out - got : 0;
    if (pending > 0 && s.output && s.next_out >= pending) {
      chunks.push(s.output.slice(s.next_out - pending, s.next_out));
      got += pending;
    }
    const len = Math.min(got, cap);
    if (!len) return null;
    const out = new Uint8Array(len);
    let p = 0;
    for (const c of chunks) {
      if (p >= len) break;
      const take = Math.min(c.length, len - p);
      out.set(take === c.length ? c : c.subarray(0, take), p);
      p += take;
    }
    out.complete = status === 0 && got <= cap;
    out.capped = got >= cap;
    return out;
  }

  // Does raw deflate data end cleanly? Output is counted, not kept.
  // { ok, out } (out: bytes it inflates to, as far as it got).
  function deflateEnds(bytes, cap) {
    const inf = new pako.Inflate({ raw: true, chunkSize: 16384 });
    let out = 0, status = null;
    inf.onData = (c) => { out += c.length; };
    inf.onEnd = (st) => { status = st; };
    const STEP = 65536;
    for (let i = 0; i < bytes.length && !inf.ended && out <= cap; i += STEP) {
      inf.push(bytes.subarray(i, Math.min(i + STEP, bytes.length)), false);
    }
    return { ok: status === 0, out: inf.strm ? Math.max(out, inf.strm.total_out) : out };
  }

  /**
   * The archive for a reader that inflates with code of its own (SheetJS,
   * behind the spreadsheet analyser): its own inflater can loop forever on
   * a broken deflate stream (an invalid block type), where pako reports it.
   * Every deflated entry is checked with pako first; one that breaks or
   * ends early is replaced by what inflates of it, stored. Null when the
   * archive needs nothing; else `{ bytes, broken: [names], unchecked }`.
   * `unchecked` is true when the archive inflates to more than
   * `MAX_AGGREGATE_DECOMPRESSED_BYTES`, so not every entry was checked.
   */
  function forOwnInflater(bytes) {
    if (typeof pako === 'undefined' || !pako.Inflate) return null;
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const res = read(b, { atZero: true });
    if (!res || !res.entries.length) return null;
    const L = limits();
    let total = 0, unchecked = false;
    const broken = [];
    // A workbook of more parts than an archive may list is not read.
    const maxParts = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_ENTRIES) || 10000;
    if (res.entries.length > maxParts) return { bytes: null, broken, unchecked: true };
    for (const x of res.entries) {
      if (x.method !== 8 || (x.flags & 1) || x.dataStart == null) continue;
      if (total > L.inflated) { unchecked = true; break; }
      poll();
      const r = deflateEnds(b.subarray(x.dataStart, Math.min(b.length, x.dataEnd)), L.inflated - total);
      total += r.out;
      if (!r.ok && total <= L.inflated) { x.broken = true; broken.push(x.name); }
    }
    if (!broken.length && !unchecked) return null;
    if (!broken.length) return { bytes: null, broken, unchecked };
    const rebuilt = build(b, res.entries);
    return { bytes: rebuilt, broken, unchecked };
  }

  // Cheap gate: could `bytes` hold a ZIP a reader would open? A ZIP
  // signature at the start, or an end record in the last 64 KiB.
  function mayHold(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const n = b.length;
    if (n < 22) return false;
    if (b[0] === 0x50 && b[1] === 0x4B && (b[2] === 3 || b[2] === 5 || b[2] === 7)) return true;
    const stop = Math.max(0, n - 22 - 65535);
    for (let i = b.lastIndexOf(0x50, n - 22); i >= stop; i = i > 0 ? b.lastIndexOf(0x50, i - 1) : -1) {
      if (b[i + 1] === 0x4B && b[i + 2] === 5 && b[i + 3] === 6) return true;
    }
    return false;
  }

  // The entry names a reader sees, for detection: the central directory's
  // when it can be read, else the local headers'. Null when not a ZIP.
  function names(bytes) {
    const res = read(bytes, { atZero: true });
    if (!res || !res.entries.length) return null;
    return new Set(res.entries.map(x => x.name));
  }

  return Object.freeze({ read, build, mayHold, names, prefixKind, inflatePart, deflateEnd, forOwnInflater, METHODS, _scanLocal: scanLocal, _reader: reader });
})();

if (typeof window !== 'undefined') window.ZipRecover = ZipRecover;
