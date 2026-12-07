'use strict';
// ════════════════════════════════════════════════════════════════════════════
// sevenz-members.js — the files of a 7z archive, out of their folders.
//
//   SevenZMembers.list(bytes, parsed, ctx) → InnerFiles entries
//     bytes   the archive, from its signature. A 7z that sits inside a larger
//             buffer (after a program's stub) is handed in as a subarray:
//             every offset is from the signature.
//     parsed  SevenZRenderer's parse of it (`files`, each with `stream`, and
//             `layout`: the folders and streams _SevenZReader kept).
//     ctx     { findings, archiveBudget, decodeBudget, paths }: the
//             container's findings (stops met while reading are said on
//             it), the load's budgets (charged), and the path to list each
//             file under (unique, as the view shows it).
//
// Each member's `read()` decodes its folder with the codecs
// (src/codecs/sevenz-folder.js: Copy, LZMA, LZMA2, BZip2, Deflate, BCJ,
// BCJ2, ARM, ARMT, ARM64, PPC, SPARC, IA64, Delta) and resolves the bytes
// that came out, as 7-Zip writes them: a file whose bytes do not match its
// CRC is resolved all the same (7-Zip reports "CRC Failed" and writes it),
// and a file whose folder stops inside it resolves the part that came out;
// each is said on the container (medium). A member none of whose bytes
// came out throws `InnerFiles.stop(why, message)` (src/inner-files.js):
//
//   unsupported  a method Loupe does not have (PPMd, zstd, …: named), a
//                dictionary past the window, a folder past the coder caps
//   encrypted    7z AES
//   limit        the archive budget (bytes handed to the analysis) or the
//                decode budget is spent, or the read ran out of time
//   unreadable   the data is corrupt or cut short before the file
//
// The first two are known from the header and listed as skipped. Every
// stop is one "analysis incomplete" row on the container, per kind (per
// cause for `limit`: which budget, or time), naming the first file.
//
// Solid folders: members keep archive order, and the decoder of the folder
// last read is kept with its position, so reading a folder's members in
// order decodes it once. A member before that position (an out-of-order
// read) starts the folder again; one after it decodes through what lies
// between (a member skipped for its size, say). Bytes decoded only to get
// past them are work, not content: they are charged to the load's decode
// budget (DECODE_LOAD_BYTES; every stage charges its own output) and read
// under the clock; the load's archive budget (MAX_AGGREGATE_DECOMPRESSED_
// BYTES, `ArchiveBudget.decoded`) counts the bytes handed to the analysis.
// A read the decode budget cannot cover (what lies before it and the file)
// or the archive budget cannot cover (the file) is refused before decoding.
// A folder that stops, whatever stopped it (damage, a budget, time), is not
// decoded again in the load for the files past where it stopped: they say
// why without decoding (`fd.dead`); the next folder is read.
//
// Time: a read is cut into slices of SLICE bytes of output and hands the
// thread back every YIELD_MS. The codecs are opened with `yields`, so a
// stage that works without giving output (Deflate reading empty blocks, a
// coder gathering the input it holds) hands an empty array up after a
// step, and the read yields on that path too. The codecs read the clock
// every 256 KiB of work against the read's deadline (INNER_FILE_MS from
// its start, set before the folder opens, through `opts.signal`) and the
// decoder's (INNER_TIME_MS from when it was opened, `opts.deadline`); a
// stop names which.
//
// Memory: a member's bytes (grown as they come, so at most twice what
// came while growing and never past its declared size, which the caller
// caps), one slice, and the decoders kept between reads: the folder's
// coders (SEVENZ_MEMBER_*, SevenZFolder.check) per archive, dropped after
// the folder's last member or IDLE_MS without a read, and across every
// archive at most SEVENZ_LIVE_BYTES of them, measured (`Codecs.footprint`:
// the windows, tables and held inputs they really hold, at each yield and
// after each read), the oldest other than the one reading dropped first.
// Reads are one at a time across every archive, so a decoder is never
// dropped in the middle of one.
//
// Depends on: constants.js, src/codecs/, inner-files.js.
// ════════════════════════════════════════════════════════════════════════════

const SevenZMembers = (() => {
  const SLICE = 256 * 1024;
  const YIELD_MS = 30;
  // A kept decoder not read again for this long is dropped (its archive
  // closed, or its scan stopped): a later read starts its folder again.
  const IDLE_MS = 20000;
  // The limits read (PARSER_LIMITS; `SevenZMembers.limits` is replaced by
  // tests that lower them).
  const L = () => api.limits();

  // One read at a time, every archive together.
  let queue = Promise.resolve();
  function serial(fn) {
    const p = queue.then(fn, fn);
    queue = p.then(() => undefined, () => undefined);
    return p;
  }
  // Decoders kept between reads (Run objects), oldest first.
  const live = [];

  const yieldNow = () => new Promise((r) => { if (typeof setTimeout === 'function') setTimeout(r, 0); else r(); });

  const bytesText = (n) => (Number.isFinite(n) && n % 1024 === 0 && n >= 1024 ? Codecs.fmtSize(n) : `${Number(n).toLocaleString('en-US')} bytes`);

  function codecOpts(budget, signal, deadline) {
    const P = L();
    return {
      budget: budget || null, signal: signal || null, deadline: deadline || 0,
      maxWindow: P.DECODE_MAX_WINDOW,
      windowTotal: P.SEVENZ_MEMBER_WINDOWS,
      holdCap: P.SEVENZ_MEMBER_HOLD,
      maxCoders: P.SEVENZ_MEMBER_CODERS,
      yields: true,
    };
  }

  function spec(fd) {
    return {
      coders: fd.coders, bindPairs: fd.bindPairs, packed: fd.packed,
      unpackSizes: fd.unpackSizes.map((v) => (Number.isFinite(v) && v >= 0 ? v : -1)),
    };
  }

  const methodsOf = (fd) => fd.coders.map((k) => SevenZFolder.methodName(k.id));

  /** A folder's stop known before decoding: { why, message, method } or
   *  null. */
  function staticStop(fd, bytes) {
    const bad = SevenZFolder.check(spec(fd), codecOpts());
    const names = methodsOf(fd).join(' + ');
    if (bad) {
      if (bad.method === 'AES') return { why: 'encrypted', message: 'encrypted with 7z AES-256; no password', method: 'AES' };
      if (bad.code === 'unsupported') return { why: 'unsupported', message: bad.message, method: bad.method || names };
      if (bad.code === 'window' || bad.code === 'budget') return { why: 'unsupported', message: `${names}: ${bad.message}`, method: names };
      return { why: 'unreadable', message: `${names}: ${bad.message}` };
    }
    for (const [off, size] of fd.packs) {
      if (!(Number.isFinite(size) && off + size <= bytes.length)) return { why: 'unreadable', message: 'its packed data runs past the end of the file' };
    }
    return null;
  }

  // What each stop says on the container: one row per kind.
  const SAID = Object.freeze({
    unreadable: ['a file in the 7-Zip archive did not unpack: its data is damaged', 'medium'],
    cut: ['a file in the 7-Zip archive is cut short: its data is damaged or ends early; Loupe analysed the part that came out', 'medium'],
    crc: ['a file in the 7-Zip archive does not match its CRC: it is damaged, or was changed after the archive was written (7-Zip reports "CRC Failed" and extracts it)', 'medium'],
    unsupported: ['files in the 7-Zip archive are packed in a way Loupe does not unpack', 'info'],
    encrypted: ['files in the 7-Zip archive are encrypted', 'info'],
    limit: ['the 7-Zip archive was unpacked only in part', 'info'],
  });
  // What stopped a `limit`: its row names it.
  const CAUSE = Object.freeze({
    archive: 'the archive budget (bytes of files unpacked for analysis) was spent',
    decode: 'the decode budget (bytes decoded) was spent',
    time: 'a file took longer to unpack than Loupe allows',
    list: 'its file list took longer to read than Loupe allows',
  });

  /** A folder's decoder and where it is. */
  class Run {
    /** `readDeadline`: the deadline of the read that opens it, in force
     *  before the folder opens (a coder may gather its input on the first
     *  read). */
    constructor(arc, slot, readDeadline) {
      this.arc = arc;
      this.slot = slot;
      this.pos = 0;
      this.readDeadline = readDeadline || 0;
      const run = this;
      // The codecs poll `signal.aborted` with their clock: the read's own
      // deadline, which moves on with each read of a kept decoder.
      this.signal = { get aborted() { return run.readDeadline > 0 && Date.now() > run.readDeadline; } };
      const fd = arc.layout.folders[slot];
      const packs = fd.packs.map(([off, size]) => arc.bytes.subarray(off, off + size));
      this.stream = SevenZFolder.open(spec(fd), packs, codecOpts(arc.decodeBudget, this.signal, Date.now() + L().INNER_TIME_MS));
    }
    /** What its decoder holds, measured (not the archive's own bytes). */
    held() { return this.stream ? Codecs.footprint(this.stream, this.arc.bytes.buffer) : 0; }
    /** Dropped after IDLE_MS without a read. */
    idle() {
      this.busy();
      if (typeof setTimeout !== 'function') return;
      this._timer = setTimeout(() => this.drop(), IDLE_MS);
      if (this._timer && typeof this._timer.unref === 'function') this._timer.unref();
    }
    busy() {
      if (this._timer && typeof clearTimeout === 'function') clearTimeout(this._timer);
      this._timer = null;
    }
    drop() {
      this.busy();
      this.stream = null;
      const i = live.indexOf(this);
      if (i >= 0) live.splice(i, 1);
      if (this.arc.run === this) this.arc.run = null;
    }
  }

  /** While the kept decoders together hold more than SEVENZ_LIVE_BYTES,
   *  measured, the oldest other than `current` is dropped (a read of its
   *  folder starts it again). */
  function trim(current) {
    const cap = L().SEVENZ_LIVE_BYTES;
    const held = live.map((r) => r.held());
    let total = 0;
    for (const h of held) total += h;
    for (let i = 0; i < live.length && total > cap;) {
      if (live[i] === current) { i++; continue; }
      total -= held[i];
      held.splice(i, 1);
      live[i].drop();
    }
  }

  class Archive {
    constructor(bytes, parsed, ctx) {
      this.bytes = bytes;
      this.layout = parsed.layout || { folders: [], streams: [] };
      this.findings = ctx.findings || null;
      this.archiveBudget = ctx.archiveBudget || null;
      this.decodeBudget = ctx.decodeBudget || null;
      this.run = null;
      this.opened = new Set();     // folders whose decoder has been started
      this.restarts = 0;           // starts of a folder started before
      this.pulls = 0;              // reads of a folder's stream
      this.waits = 0;              // of them, reads that gave nothing yet
      this.yields = 0;             // times a read handed the thread back
    }

    /** Says a stop on the container, once per kind (per cause). */
    say(why, detail, cause) {
      const s = SAID[why];
      if (!s || !this.findings || typeof analysisIncomplete !== 'function') return;
      const what = why === 'limit' && CAUSE[cause] ? `${s[0]}: ${CAUSE[cause]}` : s[0];
      analysisIncomplete(this.findings, what, detail, s[1]);
    }

    fail(why, message, path, cause) {
      this.say(why, (path ? path + ': ' : '') + message, cause);
      return InnerFiles.stop(why, message);
    }

    /** Member `index` (a stream of the layout), at most `cap` bytes. */
    read(index, path, cap) {
      return serial(() => this._read(index, path, cap));
    }

    async _read(index, path, cap) {
      const P = L();
      const st = this.layout.streams[index];
      if (!st) throw this.fail('unreadable', 'its data is not described by the file list', path);
      const fd = this.layout.folders[st.folder];
      if (fd.stop) throw this.fail(fd.stop.why, fd.stop.message, path);
      // The folder stopped before this member's end: whatever stopped it,
      // it is not decoded again in this load.
      if (fd.dead && st.offset + st.size > fd.dead.pos) {
        throw this.fail(fd.dead.why, `its folder stopped at byte ${fd.dead.pos.toLocaleString('en-US')} of its output, before this file's end (${fd.dead.message})`, path, fd.dead.cause);
      }
      const limit = Number.isFinite(cap) && cap > 0 ? cap : P.INNER_MAX_FILE_BYTES;
      if (!(st.size <= limit)) throw InnerFiles.stop('size', `${st.size} bytes, over the ${Codecs.fmtSize(limit)} read here`);
      let run = this.run;
      if (!(run && run.slot === st.folder && run.stream && run.pos <= st.offset)) {
        if (run) run.drop();
        run = null;
      }
      const from = run ? run.pos : 0;
      // The archive budget counts what is handed to the analysis: this file.
      const agg = this.archiveBudget && typeof this.archiveBudget.decoded === 'function' ? this.archiveBudget : null;
      if (agg && agg.bytesLeft < st.size) {
        const capB = typeof ArchiveBudget !== 'undefined' && ArchiveBudget._byteCap ? ArchiveBudget._byteCap() : P.MAX_AGGREGATE_DECOMPRESSED_BYTES;
        const of = `the archive budget of ${bytesText(capB)} for files unpacked from the opened file`;
        throw this.fail('limit', agg.bytesLeft > 0 ? `${of} has ${bytesText(agg.bytesLeft)} left; this file is ${bytesText(st.size)}` : `${of} is spent`, path, 'archive');
      }
      // The decode budget counts what is decoded: what lies before it in
      // the folder (decoded only to get past it) and the file itself.
      const need = st.offset - from + st.size;
      const load = this.decodeBudget;
      if (load && load.remaining < need) {
        const left = load.reason || `the decode budget for the opened file has ${bytesText(load.remaining)} left`;
        throw this.fail('limit', `${left}; reaching and reading this file decodes ${bytesText(need)}`, path, 'decode');
      }
      if (st.size === 0) return new Uint8Array(0);
      // The read's deadline, set before the folder opens.
      const readDeadline = Date.now() + P.INNER_FILE_MS;
      if (!run) {
        if (this.opened.has(st.folder)) this.restarts++;
        this.opened.add(st.folder);
        run = new Run(this, st.folder, readDeadline);
        this.run = run;
        live.push(run);
      } else run.readDeadline = readDeadline;
      run.busy();
      let last = Date.now();
      const pull = (want) => {
        this.pulls++;
        const c = run.stream.read(Math.min(SLICE, want));
        if (c !== null) {
          run.pos += c.length;
          if (!c.length) this.waits++;
        }
        return c;
      };
      const pause = async () => {
        if (Date.now() - last >= YIELD_MS) {
          trim(run);
          this.yields++;
          await yieldNow();
          last = Date.now();
        }
      };
      const dropped = () => this.fail('limit', 'its folder\'s decoder was dropped while it was read', path);
      // Through what lies before it in the folder.
      while (run.pos < st.offset) {
        if (pull(st.offset - run.pos) === null) throw this._stopped(run, path, st, 0);
        await pause();
        if (!run.stream) throw dropped();
      }
      // Grown as bytes come, not allocated at the declared size: a size
      // the stream does not hold costs what it does hold.
      let out = new Uint8Array(Math.min(st.size, 1 << 20));
      let n = 0, crc = 0;   // the CRC as the bytes come, so no pass over them at the end
      while (n < st.size) {
        const c = pull(st.size - n);
        if (c === null) {
          const stop = this._stopped(run, path, st, n);
          if (n > 0) return out.subarray(0, n);
          throw stop;
        }
        if (c.length) {
          if (n + c.length > out.length) {
            const grown = new Uint8Array(Math.min(st.size, Math.max(n + c.length, 2 * out.length)));
            grown.set(out.subarray(0, n));
            out = grown;
          }
          out.set(c, n);
          n += c.length;
          if (agg) agg.decoded(c.length);
          if (st.crc !== null) crc = Codecs.crc32(c, 0, c.length, crc);
        }
        if (n < st.size) {
          await pause();
          if (!run.stream) throw dropped();
        }
      }
      run.readDeadline = 0;
      // The folder's last member read: its decoder is not needed again.
      if (index >= fd.firstStream + fd.numStreams - 1) run.drop();
      else {
        run.idle();
        trim(run);
      }
      if (st.crc !== null && crc !== st.crc) {
        this.say('crc', `${path}: Loupe analysed the bytes that unpacked`);
      }
      return out;
    }

    /** The stop of a folder's stream, met `n` bytes into the member at
     *  `st`. The decoder is dropped, and whatever stopped it, the folder is
     *  not decoded again for the files past this point (`fd.dead`). Says
     *  it on the container; returns the Error to throw when nothing of
     *  the member came out (with `n` > 0 the part that came out is
     *  analysed, and the row says it is cut). */
    _stopped(run, path, st, n) {
      const P = L();
      const err = run.stream ? run.stream.error : null;
      const at = run.pos;
      const fd = this.layout.folders[run.slot];
      const byRead = run.readDeadline > 0 && Date.now() > run.readDeadline;
      run.drop();
      let why = 'unreadable', message, cause = '';
      if (!err) {
        const end = st.offset + st.size;
        message = `its folder ends after ${at.toLocaleString('en-US')} bytes, short of the ${end.toLocaleString('en-US')} its files need`;
      } else {
        message = err.message;
        switch (err.code) {
          case 'budget': why = 'limit'; cause = 'decode'; break;
          case 'time':
            why = 'limit'; cause = 'time';
            message = byRead ? `out of time: ${Math.round(P.INNER_FILE_MS / 1000)} s for one file`
              : `out of time: its folder's decoder ran for ${Math.round(P.INNER_TIME_MS / 1000)} s`;
            break;
          case 'window': why = 'unsupported'; break;
          case 'unsupported': why = err.method === 'AES' ? 'encrypted' : 'unsupported'; break;
          default: break;
        }
      }
      if (!fd.dead || at < fd.dead.pos) fd.dead = { pos: at, why, message, cause };
      if (n > 0) {
        this.say(why === 'unreadable' ? 'cut' : why,
          `${path}: ${n.toLocaleString('en-US')} of its ${st.size.toLocaleString('en-US')} bytes came out and were analysed; the rest was not (${message})`, cause);
        return null;
      }
      return this.fail(why, message, path, cause);
    }
  }

  /** The members of `parsed` as InnerFiles entries, in archive order. */
  function list(bytes, parsed, ctx) {
    const c = ctx || {};
    const arc = new Archive(bytes, parsed, c);
    const layout = arc.layout;
    for (const fd of layout.folders) fd.stop = staticStop(fd, bytes);
    const out = [];
    const stops = new Map();          // why → { n, methods: Map(name → n), first }
    const note = (why, stop, path) => {
      let s = stops.get(why);
      if (!s) { s = { n: 0, methods: new Map(), first: path + ': ' + stop.message }; stops.set(why, s); }
      s.n++;
      if (stop.method) s.methods.set(stop.method, (s.methods.get(stop.method) || 0) + 1);
    };
    const files = parsed.files || [];
    const paths = c.paths || files.map((f) => f.path);
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      if (!f || f.isDir || f.isEmpty) continue;
      const path = paths[i];
      const st = f.stream !== undefined ? layout.streams[f.stream] : null;
      if (!st) {
        if (layout.stop && f.stream !== undefined) {
          // The walk of the file list's folders ran out of time first.
          out.push(InnerFiles.skipped(path, f.size, 'limit'));
          note('limit', { message: layout.stop }, path);
        } else {
          // The file list stopped before its data was described.
          out.push(InnerFiles.skipped(path, f.size, 'unreadable'));
          note('unreadable', { message: 'its data is not described by the file list' }, path);
        }
        continue;
      }
      const fd = layout.folders[st.folder];
      if (fd.stop) {
        out.push(InnerFiles.skipped(path, f.size, fd.stop.why));
        note(fd.stop.why, fd.stop, path);
        continue;
      }
      const index = f.stream;
      const e = InnerFiles.entry(path, f.size, () => arc.read(index, path));
      out.push(e);
    }
    for (const [why, s] of stops) {
      const each = `${s.n.toLocaleString('en-US')} file${s.n === 1 ? '' : 's'}`;
      if (why === 'unsupported' || why === 'encrypted') {
        const m = [...s.methods].map(([k, n]) => `${k} (${n.toLocaleString('en-US')})`).join(', ');
        arc.say(why, m ? `${m}` : each);
      } else arc.say(why, `${each}; ${s.first}`, why === 'limit' ? 'list' : '');
    }
    parsed.members = arc;
    return out;
  }

  const api = { list, SLICE, YIELD_MS, _live: live, limits: () => PARSER_LIMITS };
  return api;
})();

if (typeof window !== 'undefined') window.SevenZMembers = SevenZMembers;
