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
// BCJ2, ARM, ARMT, ARM64, PPC, SPARC, IA64, Delta) and resolves its bytes,
// checked against their CRC. It never resolves null: a member that does
// not come out throws `InnerFiles.stop(why, message)` (src/inner-files.js):
//
//   unsupported  a method Loupe does not have (PPMd, zstd, …: named), a
//                dictionary past the window, a folder past the coder caps
//   encrypted    7z AES
//   limit        the archive budget (bytes decoded) or the decode budget
//                is spent, or the read ran out of time
//   unreadable   the data is corrupt or cut short, or does not match its CRC
//
// The first two are known from the header and listed as skipped. Every
// stop is one "analysis incomplete" row on the container, per kind.
//
// Solid folders: members keep archive order, and the decoder of the folder
// last read is kept with its position, so reading a folder's members in
// order decodes it once. A member before that position (an out-of-order
// read) starts the folder again; one after it decodes through what lies
// between (a member skipped for its size, say). Both are charged: every
// byte decoded counts against the load's archive budget
// (MAX_AGGREGATE_DECOMPRESSED_BYTES, `ArchiveBudget.decoded`) and its decode
// budget (DECODE_LOAD_BYTES). A read whose bytes the archive budget cannot
// cover is refused before decoding.
//
// Time: a read is cut into slices of SLICE bytes of output and hands the
// thread back every YIELD_MS; the codecs read the clock every 256 KiB of
// work against the read's deadline (INNER_FILE_MS from its start, through
// `opts.signal`) and the decoder's (INNER_TIME_MS from when it was opened,
// `opts.deadline`).
//
// Memory: a member's bytes (grown as they come, so at most twice what
// came while growing and never past its declared size, which the caller
// caps), one slice, and the decoders kept between reads: the folder's
// coders (SEVENZ_MEMBER_*, SevenZFolder.check) per archive, dropped after
// the folder's last member or IDLE_MS without a read, and across every
// archive at most SEVENZ_LIVE_BYTES of them by estimate, the oldest
// dropped first. Reads are one at a time across every archive, so a
// decoder is never dropped in the middle of one.
//
// Depends on: constants.js, src/codecs/, inner-files.js.
// ════════════════════════════════════════════════════════════════════════════

const SevenZMembers = (() => {
  const SLICE = 256 * 1024;
  const YIELD_MS = 30;
  // A kept decoder not read again for this long is dropped (its archive
  // closed, or its scan stopped): a later read starts its folder again.
  const IDLE_MS = 20000;
  const MiB = 1024 * 1024;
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

  function codecOpts(budget, signal, deadline) {
    const P = L();
    return {
      budget: budget || null, signal: signal || null, deadline: deadline || 0,
      maxWindow: P.DECODE_MAX_WINDOW,
      windowTotal: P.SEVENZ_MEMBER_WINDOWS,
      holdCap: P.SEVENZ_MEMBER_HOLD,
      maxCoders: P.SEVENZ_MEMBER_CODERS,
    };
  }

  function spec(fd) {
    return {
      coders: fd.coders, bindPairs: fd.bindPairs, packed: fd.packed,
      unpackSizes: fd.unpackSizes.map((v) => (Number.isFinite(v) && v >= 0 ? v : -1)),
    };
  }

  const methodsOf = (fd) => fd.coders.map((k) => SevenZFolder.methodName(k.id));

  /** What decoding the folder would keep, by estimate: windows, what its
   *  coders hold (twice: pieces and their join), tables and buffers. */
  function costOf(fd, info) {
    let n = (info.windows || 0) + 2 * (info.held || 0) + SLICE;
    for (const k of fd.coders) {
      const m = SevenZFolder.methodName(k.id);
      if (m === 'LZMA') {
        const p = Lzma.parseProps(k.props);
        n += p ? 2 * (0x300 << (p.lc + p.lp)) + 4096 : 6 * MiB;
      } else if (m === 'LZMA2') n += 32 * 1024;
      else if (m === 'BZip2') n += 7 * MiB;
      else if (m === 'Deflate') n += 5 * MiB;
      else n += 64 * 1024;
    }
    return n;
  }

  /** A folder's stop known before decoding: { why, message, method } or
   *  null. Sets `fd.cost`. */
  function staticStop(fd, bytes) {
    const info = {};
    const bad = SevenZFolder.check(spec(fd), codecOpts(), info);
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
    fd.cost = costOf(fd, info);
    return null;
  }

  // What each stop says on the container: one row per kind.
  const SAID = Object.freeze({
    unreadable: ['a file in the 7-Zip archive did not unpack: its data is damaged', 'medium'],
    unsupported: ['files in the 7-Zip archive are packed in a way Loupe does not unpack', 'info'],
    encrypted: ['files in the 7-Zip archive are encrypted', 'info'],
    limit: ['the 7-Zip archive was unpacked only in part', 'info'],
  });

  /** A folder's decoder and where it is. */
  class Run {
    constructor(arc, slot) {
      this.arc = arc;
      this.slot = slot;
      this.pos = 0;
      this.cost = arc.layout.folders[slot].cost || 0;
      this.readDeadline = 0;
      const run = this;
      // The codecs poll `signal.aborted` with their clock: the read's own
      // deadline, which moves on with each read of a kept decoder.
      this.signal = { get aborted() { return run.readDeadline > 0 && Date.now() > run.readDeadline; } };
      const fd = arc.layout.folders[slot];
      const packs = fd.packs.map(([off, size]) => arc.bytes.subarray(off, off + size));
      this.stream = SevenZFolder.open(spec(fd), packs, codecOpts(arc.decodeBudget, this.signal, Date.now() + L().INNER_TIME_MS));
    }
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

  function keep(run) {
    live.push(run);
    let total = 0;
    for (const r of live) total += r.cost;
    // Oldest first; the one just opened stays whatever it costs.
    while (total > L().SEVENZ_LIVE_BYTES && live.length > 1) {
      const old = live[0];
      total -= old.cost;
      old.drop();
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
    }

    /** Says a stop on the container, once per kind. */
    say(why, detail) {
      const s = SAID[why];
      if (!s || !this.findings || typeof analysisIncomplete !== 'function') return;
      analysisIncomplete(this.findings, s[0], detail, s[1]);
    }

    fail(why, message, path) {
      this.say(why, (path ? path + ': ' : '') + message);
      return InnerFiles.stop(why, message);
    }

    /** Member `index` (a stream of the layout), at most `cap` bytes. */
    read(index, path, cap) {
      return serial(() => this._read(index, path, cap));
    }

    async _read(index, path, cap) {
      const st = this.layout.streams[index];
      if (!st) throw this.fail('unreadable', 'its data is not described by the file list', path);
      const fd = this.layout.folders[st.folder];
      if (fd.stop) throw this.fail(fd.stop.why, fd.stop.message, path);
      // The folder stopped before this member's end for a reason that
      // would stop it there again (damage, a match past the window): the
      // same reason, without decoding it again.
      if (fd.dead && st.offset + st.size > fd.dead.pos) throw this.fail(fd.dead.why, fd.dead.message, path);
      const limit = Number.isFinite(cap) && cap > 0 ? cap : L().INNER_MAX_FILE_BYTES;
      if (!(st.size <= limit)) throw InnerFiles.stop('size', `${st.size} bytes, over the ${Codecs.fmtSize(limit)} read here`);
      let run = this.run;
      if (!(run && run.slot === st.folder && run.stream && run.pos <= st.offset)) {
        if (run) run.drop();
        run = null;
      }
      const from = run ? run.pos : 0;
      // What this read decodes of the folder's output (the decompressors
      // under it charge their own output to the decode budget as well).
      const need = st.offset - from + st.size;
      const agg = this.archiveBudget;
      if (agg && typeof agg.decoded === 'function' && agg.bytesLeft < need) {
        throw this.fail('limit', `${agg.decodedReason || `the archive budget of ${Codecs.fmtSize(L().MAX_AGGREGATE_DECOMPRESSED_BYTES)} decoded for the opened file is spent`}: ${Codecs.fmtSize(agg.bytesLeft)} left, ${need.toLocaleString('en-US')} bytes needed`, path);
      }
      const load = this.decodeBudget;
      if (load && load.remaining < need) {
        throw this.fail('limit', `${load.reason || 'the decode budget of the opened file is spent'}: ${need.toLocaleString('en-US')} bytes needed`, path);
      }
      if (st.size === 0) return new Uint8Array(0);
      if (!run) {
        if (this.opened.has(st.folder)) this.restarts++;
        this.opened.add(st.folder);
        run = new Run(this, st.folder);
        this.run = run;
        keep(run);
      }
      run.busy();
      run.readDeadline = Date.now() + L().INNER_FILE_MS;
      let last = Date.now();
      const pull = (want) => {
        const c = run.stream.read(Math.min(SLICE, want));
        if (c === null) return null;
        run.pos += c.length;
        if (agg && typeof agg.decoded === 'function') agg.decoded(c.length);
        return c;
      };
      const pause = async () => {
        if (Date.now() - last >= YIELD_MS) { await yieldNow(); last = Date.now(); }
      };
      // Through what lies before it in the folder.
      while (run.pos < st.offset) {
        if (pull(st.offset - run.pos) === null) throw this._stopped(run, path, st);
        await pause();
        if (!run.stream) throw this.fail('limit', 'its folder\'s decoder was dropped while it was read', path);
      }
      // Grown as bytes come, not allocated at the declared size: a size
      // the stream does not hold costs what it does hold.
      let out = new Uint8Array(Math.min(st.size, 1 << 20));
      let n = 0, crc = 0;   // the CRC as the bytes come, so no pass over them at the end
      while (n < st.size) {
        const c = pull(st.size - n);
        if (c === null) throw this._stopped(run, path, st);
        if (n + c.length > out.length) {
          const grown = new Uint8Array(Math.min(st.size, Math.max(n + c.length, 2 * out.length)));
          grown.set(out.subarray(0, n));
          out = grown;
        }
        out.set(c, n);
        n += c.length;
        if (st.crc !== null) crc = Codecs.crc32(c, 0, c.length, crc);
        if (n < st.size) {
          await pause();
          if (!run.stream) throw this.fail('limit', 'its folder\'s decoder was dropped while it was read', path);
        }
      }
      run.readDeadline = 0;
      // The folder's last member read: its decoder is not needed again.
      if (index >= fd.firstStream + fd.numStreams - 1) run.drop();
      else run.idle();
      if (st.crc !== null && crc !== st.crc) {
        throw this.fail('unreadable', 'its bytes do not match their CRC', path);
      }
      return out;
    }

    /** The stop of a folder's stream as a member's reason; the decoder is
     *  dropped (a read after it starts the folder again). */
    _stopped(run, path, st) {
      const err = run.stream ? run.stream.error : null;
      const at = run.pos;
      const fd = this.layout.folders[run.slot];
      run.drop();
      // A stop the folder's bytes cause comes back at the same place:
      // the members past it are refused with it without decoding again.
      const dead = (why, message) => {
        if (!fd.dead || at < fd.dead.pos) fd.dead = { pos: at, why, message };
        return this.fail(why, message, path);
      };
      if (!err) {
        const end = st.offset + st.size;
        return dead('unreadable', `its folder ends after ${at.toLocaleString('en-US')} bytes, short of the ${end.toLocaleString('en-US')} its files need`);
      }
      switch (err.code) {
        case 'budget': return this.fail('limit', err.message, path);
        case 'time': return this.fail('limit', `out of time: ${Math.round(L().INNER_FILE_MS / 1000)} s for one file`, path);
        case 'window': return dead('unsupported', err.message);
        case 'unsupported': return dead(err.method === 'AES' ? 'encrypted' : 'unsupported', err.message);
        default: return dead('unreadable', err.message);
      }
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
        // The file list stopped before its data was described.
        out.push(InnerFiles.skipped(path, f.size, 'unreadable'));
        note('unreadable', { message: 'its data is not described by the file list' }, path);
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
      } else arc.say(why, `${each}; ${s.first}`);
    }
    parsed.members = arc;
    return out;
  }

  const api = { list, SLICE, YIELD_MS, _live: live, limits: () => PARSER_LIMITS };
  return api;
})();

if (typeof window !== 'undefined') window.SevenZMembers = SevenZMembers;
