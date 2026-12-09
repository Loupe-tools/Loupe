// ════════════════════════════════════════════════════════════════════════════
// main.js — entry of dist/loupe-mcp.js.
//
//   node loupe-mcp.js --root DIR [--root DIR …] [options]   MCP server (stdio)
//   node loupe-mcp.js analyse FILE [--markdown] [options]    one report to stdout
//
// The same file runs in two kinds of thread. The main thread is the server
// (or the command line): arguments, file access (src/node/host-files.js),
// the protocol (mcp.js) and the tools (tools.js), with the page's pure
// report readers (`__loupeReportRealm`). The analysis thread
// (host-analyser.js starts it with `workerData.loupe === 'analysis'`) loads
// the page's analysers (`__loupeAnalysisRealm`) and answers one file at a
// time.
//
// The program reads files and nothing else: no network (the analysis
// thread removes `fetch` and friends before any analyser loads), no child
// processes, no writes. scripts/build/gates/node_contract.py checks the
// built file for that.
//
// `require()`d by a test instead of run, it exports what the tests drive
// (`LOUPE_NODE`).
// ════════════════════════════════════════════════════════════════════════════

const LoupeMain = (() => {
  const wt = require('node:worker_threads');
  const path = require('node:path');

  const USAGE = [
    'Loupe ' + LOUPE_VERSION + ': offline static analysis of suspicious files, as an MCP server or one report.',
    '',
    'MCP server (JSON-RPC over stdio):',
    '  node loupe-mcp.js --root DIR [--root DIR ...] [options]',
    '    --root DIR          a folder whose files may be analysed (at least one; repeatable)',
    '    --max-file-mb N     largest file analysed (default 64)',
    '    --timeout S         seconds one analysis may take (default 120)',
    '    --memory-mb N       memory one analysis may use, in MB (default 1024)',
    '    --cache N           reports kept in memory (default 16)',
    '    --verbose           the analysis thread\'s console on stderr',
    '',
    'One report:',
    '  node loupe-mcp.js analyse FILE [--markdown [--budget N]] [--timeout S] [--memory-mb N]',
    '    prints the report as JSON (or the Summary as Markdown) on stdout.',
    '',
    'Nothing is sent anywhere and the file is never run.',
  ].join('\n');

  // ── The analysis thread ────────────────────────────────────────────────

  function analysisThread() {
    // No network from here on, whatever a library tries.
    for (const k of ['fetch', 'WebSocket', 'XMLHttpRequest', 'EventSource', 'Request', 'Response']) {
      try { globalThis[k] = undefined; } catch (_) { /* not writable: leave it */ }
    }
    // A page logs an error nobody caught and carries on; Node would end
    // the thread. Do as the page does.
    process.on('unhandledRejection', (e) => { console.warn('[loupe] unhandled rejection:', e && e.message); });
    process.on('uncaughtException', (e) => { console.warn('[loupe] uncaught exception:', e && e.message); });
    // The decoder pass runs in a thread of its own (src/node/realm.js),
    // bounded like this one.
    const limits = wt.resourceLimits;
    const threads = {
      encoded: () => new wt.Worker(__filename, {
        workerData: { loupe: 'worker', bundle: 'encoded' },
        resourceLimits: limits && limits.maxOldGenerationSizeMb ? limits : undefined,
      }),
    };
    const analysis = __loupeAnalysisRealm(__LOUPE_NODE_WORKERS, threads);
    wt.parentPort.on('message', async (m) => {
      try {
        let result;
        if (m.type === 'search') result = analysis.search(m.spec);
        else if (m.type === 'rows') result = await analysis.rows(m);
        else result = await analysis.analyse({ name: m.name, bytes: m.bytes, memoryMb: m.memoryMb });
        wt.parentPort.postMessage({ id: m.id, ok: true, result });
      } catch (e) {
        wt.parentPort.postMessage({ id: m.id, ok: false, error: String((e && e.message) || e) });
      }
    });
    wt.parentPort.postMessage({ ready: true });
  }

  // A worker bundle in a thread of its own (see `threads` above): the
  // bundle's code with a `self` that talks to the analysis thread.
  function workerThread(name) {
    for (const k of ['fetch', 'WebSocket', 'XMLHttpRequest', 'EventSource', 'Request', 'Response']) {
      try { globalThis[k] = undefined; } catch (_) { /* not writable: leave it */ }
    }
    const fail = (e) => wt.parentPort.postMessage({ __loupeWorkerError: (e && e.message) || String(e) });
    process.on('unhandledRejection', fail);
    process.on('uncaughtException', fail);
    // The thread's global object is the worker's `self`, as in a page's
    // worker: a vendored library's wrapper (pako, JSZip) defines its
    // global through `self` or `this`, and the decoders look for it there.
    const scope = globalThis;
    Object.assign(scope, {
      onmessage: null,
      postMessage(data, transfer) { wt.parentPort.postMessage(data, Array.isArray(transfer) ? transfer : []); },
      close() { process.exit(0); },
      addEventListener(type, fn) { if (type === 'message') scope.onmessage = fn; },
      removeEventListener() {},
    });
    __LOUPE_NODE_WORKERS[name].call(globalThis, scope);
    wt.parentPort.on('message', (data) => {
      try {
        const r = typeof scope.onmessage === 'function' ? scope.onmessage({ data }) : null;
        if (r && typeof r.then === 'function') r.then(null, fail);
      } catch (e) { fail(e); }
    });
  }

  // ── Arguments ──────────────────────────────────────────────────────────

  function parse(argv) {
    const o = { cmd: 'serve', roots: [], files: [], maxFileMb: 64, timeout: 120, memoryMb: 1024, cache: 16, verbose: false, markdown: false, budget: 64000 };
    const num = (name, v, min, max) => {
      const n = Number(v);
      if (!Number.isFinite(n) || n < min || n > max) throw new Error(name + ' must be a number from ' + min + ' to ' + max);
      return n;
    };
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i];
      const val = () => { if (i + 1 >= argv.length) throw new Error(a + ' needs a value'); return argv[++i]; };
      if (a === '--help' || a === '-h') o.cmd = 'help';
      else if (a === '--version') o.cmd = 'version';
      else if (a === '--root') o.roots.push(val());
      else if (a === '--max-file-mb') o.maxFileMb = num(a, val(), 1, 1024);
      else if (a === '--timeout') o.timeout = num(a, val(), 1, 3600);
      else if (a === '--memory-mb') o.memoryMb = num(a, val(), 128, 16384);
      else if (a === '--cache') o.cache = num(a, val(), 1, 1000);
      else if (a === '--budget') o.budget = num(a, val(), 1000, 10000000);
      else if (a === '--verbose') o.verbose = true;
      else if (a === '--markdown') o.markdown = true;
      else if (a === 'analyse' || a === 'analyze') o.cmd = 'analyse';
      else if (a === 'serve') o.cmd = 'serve';
      else if (a.startsWith('-')) throw new Error('unknown option ' + a);
      else o.files.push(a);
    }
    return o;
  }

  const log = (s) => process.stderr.write('[loupe-mcp] ' + s + '\n');

  function analyserFor(o) {
    return LoupeAnalyser.create({
      timeoutMs: o.timeout * 1000, memoryMb: o.memoryMb, maxBytes: o.maxFileMb * 1024 * 1024,
      cacheEntries: o.cache, verbose: o.verbose, log,
    });
  }

  function reportRealm() {
    return __loupeReportRealm({}, undefined);
  }

  function instructions(roots, o) {
    const R = reportRealm();
    return [
      'Loupe analyses suspicious files statically and offline: it parses them, runs its YARA rules and decoders, '
        + 'and looks inside archives, attachments and documents. It never runs a file and sends nothing anywhere. '
        + 'Use it to answer "is this malicious, what does it do, what should be blocked".',
      'Workflow: loupe_open with the file\'s path gives the verdict, the reasons and the tree of what the file holds, '
        + 'each artifact with an id. Follow the ids in the reasons with loupe_artifact; read macro, script and document '
        + 'text with loupe_read; take indicators for blocklists and searches from loupe_indicators; find a string with '
        + 'loupe_search. For a small file loupe_summary gives everything in one answer. For a log or table (EVTX, PCAP, CSV, '
        + 'browser history, text logs) loupe_rows filters, counts and sorts its rows. Every tool analyses the file '
        + 'it is given, so none needs loupe_open first; a file inside another is reached by its id, never by path. '
        + 'A verdict of LOW is not a statement that the file is safe: see Verdicts below.',
      'Files: only under ' + roots.map(r => r.abs).join(', ') + ', up to ' + o.maxFileMb + ' MB. Anything else is '
        + 'refused, whatever a file or a request asks.',
      R.LoupeReportMarkdown.CONVENTION.replace(/^> /, ''),
    ].join('\n\n');
  }

  async function serve(o) {
    if (!o.roots.length) {
      process.stderr.write('loupe-mcp: give at least one --root DIR: the folders whose files may be analysed.\n\n' + USAGE + '\n');
      process.exitCode = 2;
      return;
    }
    const roots = LoupeFiles.makeRoots(o.roots);
    // A rejection nothing handled is logged; the server stays up for the
    // requests that follow (each request answers its own errors: mcp.js).
    process.on('unhandledRejection', (e) => { log('unhandled rejection: ' + ((e && e.stack) || e)); });
    if (!LoupeFiles.bound()) {
      log('/proc/self/fd cannot be read here: files are checked by path, and a folder swapped for a link while a call runs '
        + 'is not excluded (on Linux under --permission, add --allow-fs-read=/proc/self/fd).');
    }
    const analyser = analyserFor(o);
    const tools = LoupeTools.create({ R: reportRealm(), analyser, roots, log });
    LoupeMcp.serve({
      tools,
      info: { name: 'loupe', title: 'Loupe', version: LOUPE_VERSION },
      instructions: instructions(roots, o),
      log,
      input: process.stdin,
      output: process.stdout,
      onClose: () => { analyser.close().then(() => process.exit(0)); },
    });
  }

  async function analyseCmd(o) {
    if (o.files.length !== 1) throw new Error('analyse takes one file');
    const file = path.resolve(o.files[0]);
    const roots = LoupeFiles.makeRoots([path.dirname(file)]);
    const loc = LoupeFiles.locate(roots, file);
    const analyser = analyserFor(o);
    try {
      const { entry } = await analyser.open(loc, { roots });
      const R = reportRealm();
      const text = o.markdown ? R.LoupeReportMarkdown.render(entry.report, { budget: o.budget, reader: 'cli' })
        : JSON.stringify(entry.report, null, 2) + '\n';
      await new Promise(res => process.stdout.write(text, res));
    } finally {
      await analyser.close();
    }
  }

  async function main(argv) {
    let o;
    try { o = parse(argv); } catch (e) {
      process.stderr.write('loupe-mcp: ' + e.message + '\n\n' + USAGE + '\n');
      process.exitCode = 2;
      return;
    }
    if (o.cmd === 'help') { process.stdout.write(USAGE + '\n'); return; }
    if (o.cmd === 'version') { process.stdout.write(LOUPE_VERSION + '\n'); return; }
    try {
      if (o.cmd === 'analyse') await analyseCmd(o);
      else await serve(o);
    } catch (e) {
      process.stderr.write('loupe-mcp: ' + ((e && e.message) || e) + '\n');
      process.exitCode = 1;
    }
  }

  if (!wt.isMainThread && wt.workerData && wt.workerData.loupe === 'analysis') {
    analysisThread();
  } else if (!wt.isMainThread && wt.workerData && wt.workerData.loupe === 'worker'
      && Object.prototype.hasOwnProperty.call(__LOUPE_NODE_WORKERS, wt.workerData.bundle)) {
    workerThread(wt.workerData.bundle);
  } else if (require.main === module) {
    main(process.argv.slice(2));
  } else {
    // Required by a test: hand over the parts, start nothing.
    module.exports = {
      VERSION: LOUPE_VERSION,
      parse, main, instructions,
      reportRealm,
      LoupeFiles, LoupeAnalyser, LoupeTools, LoupeMcp,
    };
  }
  return null;
})();
