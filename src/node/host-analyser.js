// ════════════════════════════════════════════════════════════════════════════
// host-analyser.js — the analysis thread, its bounds, and the report cache.
//
// Files are analysed in a worker thread (src/node/main.js starts this same
// program there), never on the thread that talks to the client, as the
// page analyses off its main thread. One thread, one file at a time; other
// requests wait in order, and tools that read a cached report answer at
// once.
//
// Bounds, the server's counterpart of the page's watchdog and worker
// isolation:
//   • time:   `timeoutMs` per file (default 120 s; the page gives a
//             renderer 30 s, and YARA, the decoder pass and the contents
//             scan run after it). Past it the thread is terminated, which
//             stops it mid-loop, and the request fails with a message.
//   • memory: the thread's heap is capped (`memoryMb`, Node's
//             `resourceLimits`). A file that needs more ends the thread
//             with an out-of-memory error instead of the process. The
//             heap cap does not cover typed arrays and buffers, which is
//             where a decoder that runs away puts its memory, so while a
//             job runs this thread also watches the process's resident
//             memory: once it has grown by more than `memoryMb` since the
//             job started, the analysis thread is terminated.
//   • crash:  anything that ends the thread fails that request only. The
//             next request starts a fresh thread. A thread that was
//             stopped can take a while to end (a large heap to free): its
//             end fails its own jobs only, never the next one's.
// A search (`searchMs`) and the rows of a log or table (`rowsMs`, the
// parse and the query together) have time limits of their own.
// Inside the thread PARSER_LIMITS still apply as in the page.
//
// Cache: reports by real path, at most `cacheEntries` and `cacheBytes`
// (least recently used goes first). Before a cached report is used, the
// file is looked at again; if its size, times or inode changed, it is
// analysed again and the answer says so. A file that has gone is answered
// from the cache, and the answer says that too.
// ════════════════════════════════════════════════════════════════════════════

const LoupeAnalyser = (() => {
  const wt = require('node:worker_threads');

  // `detail`: what the analysis itself said, which may quote the file.
  class AnalysisError extends Error {
    constructor(code, message, detail) { super(message); this.code = code; this.detail = detail || null; }
  }

  function create(cfg) {
    const c = Object.assign({
      timeoutMs: 120000, memoryMb: 1024, maxBytes: 64 * 1024 * 1024,
      cacheEntries: 16, cacheBytes: 256 * 1024 * 1024, searchMs: 15000, rowsMs: 30000,
      log: () => {}, verbose: false, recycleAfter: 200,
      // How often the memory watch looks, in ms. Memory can be taken at
      // hundreds of MB a second, so this is what the bound overshoots by.
      memoryPollMs: 25,
    }, cfg || {});
    const memoryBytes = c.memoryMb * 1024 * 1024;
    const rss = () => process.memoryUsage.rss();

    let worker = null;
    let ready = null;
    let jobs = 0;
    let nextId = 1;
    const pending = new Map();
    let chain = Promise.resolve();
    const cache = new Map(); // real → entry (Map order = recency)
    const inflight = new Map();
    let cacheBytes = 0;
    let closed = false;

    function spawn() {
      const w = new wt.Worker(__filename, {
        workerData: { loupe: 'analysis' },
        stdout: true,
        stderr: true,
        resourceLimits: { maxOldGenerationSizeMb: c.memoryMb, maxYoungGenerationSizeMb: 64, stackSizeMb: 8 },
      });
      // The thread's console never reaches stdout (the protocol's);
      // with --verbose it goes to stderr.
      w.stdout.on('data', d => { if (c.verbose) process.stderr.write(d); });
      w.stderr.on('data', d => { if (c.verbose) process.stderr.write(d); });
      worker = w;
      jobs = 0;
      ready = new Promise((resolve, reject) => {
        const onReady = (m) => { if (m && m.ready) { w.off('message', onReady); resolve(); } };
        w.on('message', onReady);
        w.once('error', reject);
      });
      ready.catch(() => {});
      w.on('message', (m) => {
        if (!m || m.ready || !pending.has(m.id) || pending.get(m.id).w !== w) return;
        const p = pending.get(m.id);
        pending.delete(m.id);
        if (m.ok) p.resolve(m.result);
        else p.reject(new AnalysisError('failed', 'Loupe could not analyse it.', firstLine(m.error)));
      });
      const fail = (err) => {
        if (worker === w) worker = null;
        const oom = err && err.code === 'ERR_WORKER_OUT_OF_MEMORY';
        // This thread's jobs only: a thread that was stopped may end
        // (a large heap takes a while to free) after the next job has
        // started on a fresh one.
        for (const [id, p] of Array.from(pending)) {
          if (p.w !== w) continue;
          pending.delete(id);
          p.reject(new AnalysisError(oom ? 'memory' : 'crash', oom
            ? 'The analysis needed more than ' + c.memoryMb + ' MB of memory and was stopped (--memory-mb).'
            : 'The analysis stopped unexpectedly.', oom ? null : firstLine(err && err.message)));
        }
      };
      w.on('error', (e) => { c.log('analysis thread error: ' + (e && e.message)); fail(e); });
      w.on('exit', (code) => { if (worker === w) worker = null; fail(new Error('exit ' + code)); });
      return w;
    }

    function firstLine(s) { return String(s || 'unknown error').split('\n')[0].slice(0, 300); }

    // Run one job in the thread, within `ms`. Jobs run one after another.
    function job(msg, transfer, ms) {
      const run = async () => {
        if (closed) throw new AnalysisError('closed', 'The server is shutting down.');
        if (!worker || jobs >= c.recycleAfter) {
          if (worker) { const old = worker; worker = null; await old.terminate(); }
          spawn();
        }
        const w = worker;
        try {
          await ready;
        } catch (e) {
          if (worker === w) worker = null;
          w.terminate();
          throw e && e.code === 'ERR_WORKER_OUT_OF_MEMORY'
            ? new AnalysisError('memory', 'The analysis thread did not fit in ' + c.memoryMb + ' MB of memory (--memory-mb).')
            : new AnalysisError('crash', 'The analysis thread did not start.', firstLine(e && e.message));
        }
        jobs++;
        const id = nextId++;
        return new Promise((resolve, reject) => {
          const stop = (err) => {
            if (!pending.has(id)) return;
            pending.delete(id);
            clearTimeout(timer);
            clearInterval(watch);
            if (worker === w) worker = null;
            w.terminate();
            reject(err);
          };
          const timer = setTimeout(() => stop(new AnalysisError('timeout', 'The analysis took longer than '
            + Math.round(ms / 1000) + ' s and was stopped (--timeout). The file may be built to make analysis slow.')), ms);
          // Resident memory the process has gained since this job began:
          // the thread's heap, and the typed arrays and buffers its heap
          // cap does not count.
          const before = rss();
          const watch = setInterval(() => {
            if (rss() - before > memoryBytes) {
              stop(new AnalysisError('memory', 'The analysis needed more than ' + c.memoryMb
                + ' MB of memory and was stopped (--memory-mb). The file may be built to exhaust memory.'));
            }
          }, c.memoryPollMs);
          pending.set(id, {
            w,
            resolve: (v) => { clearTimeout(timer); clearInterval(watch); resolve(v); },
            reject: (e) => { clearTimeout(timer); clearInterval(watch); reject(e); },
          });
          w.postMessage(Object.assign({ id }, msg), transfer || []);
        });
      };
      const p = chain.then(run, run);
      chain = p.then(() => {}, () => {});
      return p;
    }

    // The cached entry for a path as given, for a file that has gone (its
    // real path can no longer be resolved).
    function cachedByDisplay(abs) {
      for (const e of cache.values()) if (e.display === abs || (e.aliases && e.aliases.includes(abs))) return e;
      return null;
    }

    // The other paths a cached file was asked for by (a link to it, `..`
    // in the path), so one that has gone still finds its report.
    const ALIASES = 16;
    function alias(entry, display) {
      if (!display || display === entry.display) return;
      const a = entry.aliases || (entry.aliases = []);
      if (a.includes(display)) return;
      a.push(display);
      if (a.length > ALIASES) a.shift();
    }

    function touch(real, entry) {
      cache.delete(real);
      cache.set(real, entry);
    }

    function evict() {
      while (cache.size > c.cacheEntries || (cacheBytes > c.cacheBytes && cache.size > 1)) {
        const [k, e] = cache.entries().next().value;
        cache.delete(k);
        cacheBytes -= e.bytes;
      }
    }

    // The report of a located file (LoupeFiles.locate), from the cache when
    // the file has not changed. Resolves { entry, note } where note is
    // null, 'changed' or 'gone'; entry is { real, display, name, identity,
    // report, ms }.
    async function open(loc, opts) {
      const o = opts || {};
      const real = loc.real;
      const have = cache.get(real);
      const now = LoupeFiles.current(o.roots, real);
      if (have && !o.refresh) {
        if (now === have.identity) { touch(real, have); alias(have, loc.display); return { entry: have, note: null }; }
        if (now === null) { touch(real, have); alias(have, loc.display); return { entry: have, note: 'gone' }; }
      }
      if (inflight.has(real)) return inflight.get(real);
      const p = (async () => {
        const { bytes, identity } = LoupeFiles.read(loc, c.maxBytes);
        const name = require('node:path').basename(loc.display);
        const res = await job({ type: 'analyse', name, bytes, memoryMb: c.memoryMb }, [bytes], c.timeoutMs);
        const entry = {
          real, display: loc.display, name, identity,
          report: res.report || null, ms: res.ms || 0, rows: res.rows || null,
          bytes: res.report ? JSON.stringify(res.report).length : 256,
        };
        if (cache.has(real)) cacheBytes -= cache.get(real).bytes;
        cache.delete(real);
        cache.set(real, entry);
        cacheBytes += entry.bytes;
        evict();
        return { entry, note: have && !o.refresh ? 'changed' : null };
      })();
      inflight.set(real, p);
      try { return await p; } finally { inflight.delete(real); }
    }

    // A limit in seconds as an answer gives it (0.3, 15).
    const secs = (ms) => String(ms >= 100 ? Math.round(ms / 100) / 10 : ms / 1000);

    // A search over texts, in the analysis thread so a pattern that runs
    // away is stopped with it.
    function search(spec) {
      return job({ type: 'search', spec }, [], c.searchMs).catch((e) => {
        if (e && e.code === 'timeout') {
          throw new AnalysisError('timeout', 'The search took longer than ' + secs(c.searchMs)
            + ' s and was stopped. Try a plainer pattern.');
        }
        throw e;
      });
    }

    // The rows of a log or table (loupe_rows): the file read again and
    // parsed in the analysis thread, nothing kept. `spec` is the query
    // (src/node/analyse.js `rows`). Resolves { result, name, changed }:
    // `changed` when a report of the file is cached and the file is no
    // longer what was analysed. Past `rowsMs` (the parse and the query
    // together) the thread is ended, as for a search.
    async function rows(loc, spec) {
      const { bytes, identity, mtimeMs } = LoupeFiles.read(loc, c.maxBytes);
      const have = cache.get(loc.real);
      const name = require('node:path').basename(loc.display);
      try {
        const result = await job({ type: 'rows', name, bytes, lastModified: mtimeMs, timeoutMs: c.rowsMs, memoryMb: c.memoryMb, spec }, [bytes], c.rowsMs);
        return { result, name, changed: !!(have && have.identity !== identity) };
      } catch (e) {
        if (e && e.code === 'timeout') {
          throw new AnalysisError('timeout', 'Reading the rows took longer than ' + secs(c.rowsMs)
            + ' s, the parse and the query together, and was stopped.');
        }
        throw e;
      }
    }

    async function close() {
      closed = true;
      if (worker) { const w = worker; worker = null; await w.terminate(); }
    }

    return { open, search, rows, close, cachedByDisplay, config: c };
  }

  return Object.freeze({ create, AnalysisError });
})();
