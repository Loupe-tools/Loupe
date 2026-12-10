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
//   budget       the decode budget is spent, or has less left than the
//                read would decode (as a cabinet's member says)
//   unpacktime   the read, or its folder's decoder, ran out of time (as a
//                cabinet's member says)
//   limit        the archive budget (bytes handed to the analysis) is
//                spent, or the file list took too long to walk
//   unreadable   the data is corrupt or cut short before the file
//
// The first two are known from the header and listed as skipped. Every
// stop is one "analysis incomplete" row on the container, per kind (per
// cause for a limit: which budget, or which clock), naming the first file.
// A member whose folder stopped inside it reads as far as the stop (the
// part the contents scan analysed, when the view opens it).
//
// Once a folder's last stream is reached (the read of its last file with
// bytes: the streams after it, if any, are empty), its coders must be
// done: one step past its declared size gives nothing, and each coder has
// read all of its packed stream (for Deflate: and inflated no more than
// its declared size). What is not is one medium row on the container
// (7-Zip reports a data error; nothing reads those bytes).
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
// A folder started again (its decoder dropped, or a file before its
// position read) is decoded again from its start and charged again; what
// that costs is counted on the decode budget (`again`), and a stop for the
// decode budget says how much of it went there.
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
// after each read; the one reading counts at least the windows and held
// inputs its folder declares, from the start of the read), the oldest
// dropped first. Never dropped for room: the one reading, and the
// decoders of the archives it is inside of (the containers whose members
// the contents scan is analysing, `InnerFiles.active`, at most
// INNER_MAX_DEPTH − 1 of them; the scan reads a nested archive's members
// one after the other in its turn, so it is at most one: a member of the
// opened file, whose archive's next member is read once that member's
// analysis is done); nor for idleness while one of their members is
// analysed. So at most INNER_MAX_DEPTH folders' decoders are held past
// SEVENZ_LIVE_BYTES, each within the SEVENZ_MEMBER_* caps. Reads are one
// at a time across every archive, so a decoder is never dropped in the
// middle of one.
//
// Depends on: constants.js, src/codecs/, inner-files.js.
// ════════════════════════════════════════════════════════════════════════════

const SevenZMembers = (() => {
  const SLICE = 256 * 1024;
  const YIELD_MS = 30;
  // A kept decoder not read again for this long is dropped (its archive
  // closed, or its scan stopped): a later read starts its folder again.
  // (`SevenZMembers.IDLE_MS`, lowered by tests.)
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

  /** The folder's last stream with bytes (its last stream when none has
   *  any): once a read reaches its end, the folder's output is all out
   *  (the streams after it are empty). Found once per folder. */
  function lastFull(layout, fd) {
    if (fd.lastFull === undefined) {
      let k = fd.firstStream + fd.numStreams - 1;
      while (k > fd.firstStream && !(layout.streams[k] && layout.streams[k].size > 0)) k--;
      fd.lastFull = k;
    }
    return fd.lastFull;
  }

  /** A folder's stop known before decoding: { why, message, method } or
   *  null. */
  function staticStop(fd, bytes) {
    const info = {};
    const bad = SevenZFolder.check(spec(fd), codecOpts(), info);
    // What its decoder will hold: its windows and the inputs it holds.
    fd.need = (info.windows || 0) + (info.held || 0);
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
    slack: ['a packed stream in the 7-Zip archive goes on past where its data ends: Loupe did not read those bytes (7-Zip reports an error)', 'medium'],
    // A branch filter or Delta reading a pack longer than its declared
    // size, and nothing else: 7-Zip extracts it and reports nothing.
    slackQuiet: ['a packed stream in the 7-Zip archive goes on past where its data ends: Loupe did not read those bytes (7-Zip does not report it)', 'medium'],
  });
  // The member's reason (InnerFiles.WHY) for a stop: a cabinet's words
  // for the decode budget and for time.
  const memberWhy = (why, cause) => (why !== 'limit' ? why : (cause === 'decode' || cause === 'need') ? 'budget' : cause === 'time' ? 'unpacktime' : 'limit');
  // What stopped a `limit`: its row names it. `decode`: the decode budget
  // is spent (a read ran out of it, or nothing was left); `need`: a read
  // refused before anything was decoded, because what it would decode is
  // more than the budget has left.
  const CAUSE = Object.freeze({
    archive: 'the archive budget (bytes of files unpacked for analysis) was spent',
    decode: 'the decode budget (bytes decoded) was spent',
    need: 'the decode budget (bytes decoded) has less left than reaching and reading a file would take',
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
      // Below this the folder is decoded a second time (a start again).
      this.redoTo = 0;
      this.readDeadline = readDeadline || 0;
      const run = this;
      // The codecs poll `signal.aborted` with their clock: the read's own
      // deadline, which moves on with each read of a kept decoder.
      this.signal = { get aborted() { return run.readDeadline > 0 && Date.now() > run.readDeadline; } };
      const fd = arc.layout.folders[slot];
      this.need = fd.need || 0;
      const packs = fd.packs.map(([off, size]) => arc.bytes.subarray(off, off + size));
      const o = codecOpts(arc.decodeLane || arc.decodeBudget, this.signal, Date.now() + L().INNER_TIME_MS);
      // What its coders read of each packed stream (`_atEnd`).
      this.uses = o.packUse = [];
      this.stream = SevenZFolder.open(spec(fd), packs, o);
    }
    /** What its decoder holds, measured (not the archive's own bytes). */
    held() { return this.stream ? Codecs.footprint(this.stream, this.arc.bytes.buffer) : 0; }
    /** Dropped after IDLE_MS without a read, unless one of its archive's
     *  members is being analysed (the scan comes back for the next). */
    idle() {
      this.busy();
      if (typeof setTimeout !== 'function') return;
      this._timer = setTimeout(() => {
        if (this.stream && InnerFiles.holding(this.arc, L().INNER_MAX_DEPTH)) this.idle();
        else this.drop();
      }, api.IDLE_MS);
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

  /** The archives a read made now is inside of: those of the innermost
   *  members the contents scan is analysing (INNER_MAX_DEPTH − 1). */
  const pinned = () => InnerFiles.owners(Math.max(0, L().INNER_MAX_DEPTH - 1));

  /** While the kept decoders together hold more than SEVENZ_LIVE_BYTES,
   *  measured (`current`, the one reading, at least what its folder
   *  declares), the oldest is dropped (a read of its folder starts it
   *  again), except `current` and the decoders of the archives it is
   *  inside of. Returns what they hold, all together. */
  function trim(current) {
    const P = L();
    const cap = P.SEVENZ_LIVE_BYTES;
    const keep = pinned();
    const held = live.map((r) => (r === current ? Math.max(r.held(), r.need) : r.held()));
    let total = 0;
    for (const h of held) total += h;
    for (let i = 0; i < live.length && total > cap;) {
      if (live[i] === current || keep.includes(live[i].arc)) { i++; continue; }
      total -= held[i];
      held.splice(i, 1);
      live[i].drop();
    }
    if (total > api.peak) api.peak = total;
    return total;
  }

  class Archive {
    constructor(bytes, parsed, ctx) {
      this.bytes = bytes;
      this.layout = parsed.layout || { folders: [], streams: [] };
      this.findings = ctx.findings || null;
      this.archiveBudget = ctx.archiveBudget || null;
      this.decodeBudget = ctx.decodeBudget || null;
      // What its reads charge goes through lanes of its own, so what each
      // read charged is known (`read`, InnerFiles.counted): reads are one
      // at a time, and only this archive's charge these.
      this.archiveLane = this.archiveBudget && typeof this.archiveBudget.lane === 'function' ? this.archiveBudget.lane() : null;
      this.decodeLane = this.decodeBudget && typeof this.decodeBudget.lane === 'function' ? this.decodeBudget.lane() : null;
      this.forgetFn = () => this.forget();
      this.run = null;
      this.opened = new Set();     // folders whose decoder has been started
      this.restarts = 0;           // starts of a folder started before
      this.again = 0;              // decode budget charged decoding a folder again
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
      return InnerFiles.stop(memberWhy(why, cause), message);
    }

    /** What a stop for the decode budget adds: how much of what it spent
     *  went to decoding folders a second time. */
    againText() {
      const load = this.decodeBudget;
      const n = load && load.again > 0 ? load.again : 0;
      return n ? `; ${bytesText(n)} of what it spent went to decoding again folders Loupe started over (a decoder it had dropped, or a file before its decoder's place)` : '';
    }

    /** Member `index` (a stream of the layout), at most `cap` bytes.
     *  `how`: the read's terms (InnerFiles: the account of what it
     *  charges). */
    read(index, path, cap, how) {
      return serial(() => InnerFiles.counted(how, [[this.archiveBudget, this.archiveLane], [this.decodeBudget, this.decodeLane]],
        () => this._read(index, path, cap), this.forgetFn));
    }

    /** What its reads left it is let go (its decoder, and where its
     *  folders were decoded to: a folder read again is not decoded
     *  "again"), between reads: what the reads it was kept for charged
     *  was given back (InnerFiles.account), and the files read again cost
     *  what they cost the first time. */
    forget() {
      return serial(() => {
        if (this.run) this.run.drop();
        this.opened.clear();
        for (const fd of this.layout.folders) if (fd) fd.reached = 0;
      });
    }

    async _read(index, path, cap) {
      const P = L();
      const st = this.layout.streams[index];
      if (!st) throw this.fail('unreadable', 'its data is not described by the file list', path);
      const fd = this.layout.folders[st.folder];
      if (fd.stop) throw this.fail(fd.stop.why, fd.stop.message, path);
      // The folder stopped before this member's end: whatever stopped it,
      // it is not decoded again in this load past that point. The member
      // whose part was handed out when it stopped is read as far as the
      // stop again: the part the contents scan analysed.
      let want = st.size;
      const dead = fd.dead && st.offset + st.size > fd.dead.pos ? fd.dead : null;
      if (dead) {
        if (dead.part !== st) {
          throw this.fail(dead.why, `its folder stopped at byte ${dead.pos.toLocaleString('en-US')} of its output, before this file's end (${dead.message})`, path, dead.cause);
        }
        want = dead.pos - st.offset;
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
      const agg0 = this.archiveLane || this.archiveBudget;
      const agg = agg0 && typeof agg0.decoded === 'function' ? agg0 : null;
      if (agg && agg.bytesLeft < want) {
        const capB = typeof ArchiveBudget !== 'undefined' && ArchiveBudget._byteCap ? ArchiveBudget._byteCap() : P.MAX_AGGREGATE_DECOMPRESSED_BYTES;
        const of = `the archive budget of ${bytesText(capB)} for files unpacked from the opened file`;
        throw this.fail('limit', agg.bytesLeft > 0 ? `${of} has ${bytesText(agg.bytesLeft)} left; this file is ${bytesText(want)}` : `${of} is spent`, path, 'archive');
      }
      // The decode budget counts what is decoded: what lies before it in
      // the folder (decoded only to get past it) and the file itself.
      const need = st.offset - from + want;
      const load = this.decodeBudget;
      if (load && load.remaining < need) {
        const left = load.reason || `the decode budget for the opened file has ${bytesText(load.remaining)} left`;
        // Spent already, or (refused before decoding) more than is left.
        throw this.fail('limit', `${left}; reaching and reading this file decodes ${bytesText(need)}${this.againText()}`, path, load.remaining > 0 ? 'need' : 'decode');
      }
      if (st.size === 0) return new Uint8Array(0);
      // The read's deadline, set before the folder opens.
      const readDeadline = Date.now() + P.INNER_FILE_MS;
      if (!run) {
        run = new Run(this, st.folder, readDeadline);
        if (this.opened.has(st.folder)) {
          this.restarts++;
          run.redoTo = fd.reached || 0;
        }
        this.opened.add(st.folder);
        this.run = run;
        live.push(run);
      } else run.readDeadline = readDeadline;
      run.busy();
      // Room for what it will hold, before it grows.
      trim(run);
      let last = Date.now();
      const pull = (n) => {
        this.pulls++;
        const p0 = run.pos, u0 = load ? load.used : 0;
        const c = run.stream.read(Math.min(SLICE, n));
        if (c !== null) {
          run.pos += c.length;
          if (!c.length) this.waits++;
          if (run.pos > (fd.reached || 0)) fd.reached = run.pos;
        }
        // Decoding the folder a second time: what it cost, up to where the
        // folder had been decoded before.
        if (load && p0 < run.redoTo) {
          const spent = load.used - u0;
          const span = run.pos - p0;
          const part = span > 0 ? Math.round(spent * Math.min(1, (run.redoTo - p0) / span)) : spent;
          if (part > 0) {
            this.again += part;
            load.again = (load.again || 0) + part;
            if (this.decodeLane) this.decodeLane.again += part;
          }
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
      let out = new Uint8Array(Math.min(want, 1 << 20));
      let n = 0, crc = 0;   // the CRC as the bytes come, so no pass over them at the end
      while (n < want) {
        const c = pull(want - n);
        if (c === null) {
          const stop = this._stopped(run, path, st, n);
          if (n > 0) return this._part(out, n);
          throw stop;
        }
        if (c.length) {
          if (n + c.length > out.length) {
            const grown = new Uint8Array(Math.min(want, Math.max(n + c.length, 2 * out.length)));
            grown.set(out.subarray(0, n));
            out = grown;
          }
          out.set(c, n);
          n += c.length;
          if (agg) agg.decoded(c.length);
          if (st.crc !== null) crc = Codecs.crc32(c, 0, c.length, crc);
        }
        if (n < want) {
          await pause();
          if (!run.stream) throw dropped();
        }
      }
      run.readDeadline = 0;
      if (dead) {
        // The part before the stop, as it came the first time.
        run.drop();
        this._sayCut(path, st, n, dead.why, dead.message, dead.cause);
        return this._part(out, n);
      }
      // The folder's last stream reached (this member, or empty ones after
      // it): what its coders left unread is said, and its decoder is not
      // needed again.
      if (index >= lastFull(this.layout, fd)) {
        this._atEnd(run, fd, path);
        run.drop();
      }
      else {
        run.idle();
        trim(run);
      }
      if (st.crc !== null && crc !== st.crc) {
        this.say('crc', `${path}: Loupe analysed the bytes that unpacked`);
      }
      return out;
    }

    /** Once a folder's last stream is reached (its declared size: the
     *  last stream ends there), each of its coders must be done, as 7-Zip
     *  requires: nothing more to give, and all of its packed bytes read.
     *  One step past that size is read (charged and timed as any other):
     *  data there, or a coder's stop at its own end check (an LZMA stream
     *  not at rest, an LZMA2 stream with no end byte, a coder over another
     *  that gives more than it declares), is said; then, of each packed
     *  stream, the bytes its coder did not read (SevenZFolder's `packUse`)
     *  and Deflate data past its declared size. One medium row (nothing
     *  reads those bytes). It says that 7-Zip reports an error, except
     *  when every reason is a filter (BCJ, ARM64, Delta, …) reading its
     *  packed stream directly, which 7-Zip reads to its declared size
     *  and accepts (7-Zip 26 `7z t`: "Everything is Ok"; Copy, LZMA,
     *  LZMA2, BZip2, Deflate, BCJ2 and PPMd each give an error). A stop
     *  for the budget or the clock in that step is said as such. */
    _atEnd(run, fd, path) {
      const s = run.stream;
      if (!s || !Array.isArray(run.uses)) return;
      const fmt = (n) => n.toLocaleString('en-US');
      // Whether 7-Zip reports an error for what is said: a coder other
      // than a filter over a pack.
      const filter = (u) => !!u && u.reads === 'size' && u.method !== 'Copy';
      let loud = false;
      const said = (what) => this.say(loud ? 'slack' : 'slackQuiet', `${path} is the last file with data in its folder; ${what}`);
      let c = null;
      for (let i = 0; i < 4; i++) {
        c = s.read(1);
        if (c === null || c.length) break;
      }
      // What the step past its declared size found.
      let past = null;
      if (c !== null) past = c.length ? 'its coders give data past its folder\'s declared size' : 'its coders do not say whether they end at its folder\'s declared size';
      else if (s.error) {
        const code = s.error.code;
        if (code === 'budget' || code === 'time') {
          this.say('limit', `${path}: whether its folder's data ends at its declared size was not checked (${s.error.message})`, code === 'time' ? 'time' : 'decode');
          return;
        }
        past = `its data does not end at its folder's declared size (${s.error.message})`;
        loud = true;
      }
      // Data past the size from a folder that is not all filters over
      // their packs: one of its other coders gave it.
      if (c !== null && !run.uses.every(filter)) loud = true;
      let left = 0, at = -1;
      const notes = [];
      run.uses.forEach((u, k) => {
        if (!u || !fd.packs[k]) return;
        const where = `the ${u.method} stream of its packed data at byte ${fmt(fd.packs[k][0])} of the archive (${fmt(u.size)} bytes)`;
        const d = u.done();
        // (A coder of a stream that stopped has not ended: said above.)
        if (d === null) { loud = true; if (!past) notes.push(`${where} does not end where its declared size does, so where its data ends is not known`); return; }
        if (d.over) { loud = true; notes.push(`${where} inflates to more than its declared size`); }
        if (d.left > 0) {
          if (!filter(u)) loud = true;
          left += d.left;
          if (at < 0) at = fd.packs[k][0] + u.size - d.left;
        }
      });
      if (past) notes.unshift(past);
      if (left > 0) notes.unshift(`${fmt(left)} byte${left === 1 ? '' : 's'} of its packed data, from byte ${fmt(at)} of the archive, follow where its data ends`);
      if (notes.length) said(notes.join('; '));
    }

    /** The first `n` bytes of `out`, in a buffer of their own. */
    _part(out, n) { return n === out.length ? out : out.slice(0, n); }

    /** Says that `n` bytes of the member at `st` came out before its
     *  folder stopped, and were analysed. */
    _sayCut(path, st, n, why, message, cause) {
      this.say(why === 'unreadable' ? 'cut' : why,
        `${path}: ${n.toLocaleString('en-US')} of its ${st.size.toLocaleString('en-US')} bytes came out and were analysed; the rest was not (${message})`, cause);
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
          case 'budget': why = 'limit'; cause = 'decode'; message += this.againText(); break;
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
      if (!fd.dead || at < fd.dead.pos) fd.dead = { pos: at, why, message, cause, part: n > 0 ? st : null };
      if (n > 0) {
        this._sayCut(path, st, n, why, message, cause);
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
      const e = InnerFiles.entry(path, f.size, (how) => arc.read(index, path, undefined, how));
      e.owner = arc;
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

  // `peak`: the most the decoders held together at a trim (for tests).
  const api = { list, SLICE, YIELD_MS, IDLE_MS, _live: live, peak: 0, limits: () => PARSER_LIMITS };
  return api;
})();

if (typeof window !== 'undefined') window.SevenZMembers = SevenZMembers;
