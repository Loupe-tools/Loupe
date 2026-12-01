// ════════════════════════════════════════════════════════════════════════════
// main.js — entry of dist/loupe-mcp.js.
//
//   node loupe-mcp.js analyse FILE [--markdown] [options]    one report to stdout
//
// The same file runs in two kinds of thread. The main thread is the command
// line: arguments and file access (src/node/host-files.js), with the page's
// pure report readers (`__loupeReportRealm`). The analysis thread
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
    'Loupe ' + LOUPE_VERSION + ': offline static analysis of suspicious files.',
    '',
    '  node loupe-mcp.js analyse FILE [--markdown [--budget N]] [--timeout S] [--memory-mb N] [--max-file-mb N]',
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
    const analysis = __loupeAnalysisRealm(__LOUPE_NODE_WORKERS);
    wt.parentPort.on('message', async (m) => {
      try {
        let result;
        if (m.type === 'search') result = analysis.search(m.spec);
        else result = await analysis.analyse({ name: m.name, bytes: m.bytes });
        wt.parentPort.postMessage({ id: m.id, ok: true, result });
      } catch (e) {
        wt.parentPort.postMessage({ id: m.id, ok: false, error: String((e && e.message) || e) });
      }
    });
    wt.parentPort.postMessage({ ready: true });
  }

  // ── Arguments ──────────────────────────────────────────────────────────

  function parse(argv) {
    const o = { cmd: 'help', roots: [], files: [], maxFileMb: 64, timeout: 120, memoryMb: 1024, cache: 16, verbose: false, markdown: false, budget: 64000 };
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
      else if (a === '--max-file-mb') o.maxFileMb = num(a, val(), 1, 1024);
      else if (a === '--timeout') o.timeout = num(a, val(), 1, 3600);
      else if (a === '--memory-mb') o.memoryMb = num(a, val(), 128, 16384);
      else if (a === '--cache') o.cache = num(a, val(), 1, 1000);
      else if (a === '--budget') o.budget = num(a, val(), 1000, 10000000);
      else if (a === '--verbose') o.verbose = true;
      else if (a === '--markdown') o.markdown = true;
      else if (a === 'analyse' || a === 'analyze') o.cmd = 'analyse';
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

  async function analyseCmd(o) {
    if (o.files.length !== 1) throw new Error('analyse takes one file');
    const file = path.resolve(o.files[0]);
    const roots = LoupeFiles.makeRoots([path.dirname(file)]);
    const loc = LoupeFiles.locate(roots, file);
    const analyser = analyserFor(o);
    try {
      const { entry } = await analyser.open(loc, { roots });
      if (entry.timeline) {
        process.stderr.write('loupe-mcp: ' + entry.name + ' is a log / table (' + entry.timeline.kind + ') that Loupe\'s Timeline handles; '
          + 'this program does not analyse Timeline files.\n');
        process.exitCode = 3;
        return;
      }
      const R = reportRealm();
      const text = o.markdown ? R.LoupeReportMarkdown.render(entry.report, { budget: o.budget })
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
      await analyseCmd(o);
    } catch (e) {
      process.stderr.write('loupe-mcp: ' + ((e && e.message) || e) + '\n');
      process.exitCode = 1;
    }
  }

  if (!wt.isMainThread && wt.workerData && wt.workerData.loupe === 'analysis') {
    analysisThread();
  } else if (require.main === module) {
    main(process.argv.slice(2));
  } else {
    // Required by a test: hand over the parts, start nothing.
    module.exports = {
      VERSION: LOUPE_VERSION,
      parse, main,
      reportRealm,
      LoupeFiles, LoupeAnalyser,
    };
  }
  return null;
})();
