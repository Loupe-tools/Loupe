'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-mcp-contract.test.js — what dist/loupe-mcp.js may do, at run time.
//
// The build gate (scripts/build/gates/node_contract.py) reads the program;
// this test watches it run. A full session (handshake, every tool, archives,
// an email, a PDF, a binary) under a preload that records every module the
// program loads, in the server thread and in the analysis thread, and every
// socket it tries to open. Allowed: fs, path, worker_threads. Nothing else,
// in particular no child_process, net, http(s), dns or vm.
//
// And the build: the same sources give the same bytes.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { start, BUNDLE, REPO } = require('../helpers/mcp-client.js');

const ALLOWED = new Set(['fs', 'path', 'worker_threads']);

test('a session loads only fs, path and worker_threads, and opens no socket', { timeout: 180000 }, async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-contract-'));
  const hook = path.join(tmp, 'hook.js');
  fs.writeFileSync(hook, `
    const Module = require('module');
    const wt = require('worker_threads');
    const seen = new Set();
    const who = wt.isMainThread ? 'main' : 'thread';
    const note = (m) => { if (!seen.has(m)) { seen.add(m); process.stderr.write('LOUPE-MODULE ' + who + ' ' + m + '\\n'); } };
    const load = Module._load;
    Module._load = function (request, parent, isMain) {
      if (parent && /loupe-mcp\\.js$/.test(parent.filename || '')) note(String(request).replace(/^node:/, ''));
      return load.apply(this, arguments);
    };
    const net = load('net', null, false);
    const connect = net.Socket.prototype.connect;
    net.Socket.prototype.connect = function () { note('SOCKET-CONNECT'); return connect.apply(this, arguments); };
    note('started');
  `);
  const s = start(['--root', path.join(REPO, 'examples'), '--verbose'], { nodeArgs: ['--require', hook] });
  try {
    await s.init();
    for (const p of ['email/invoice-zip-attachment.eml', 'archives/nested-example.7z', 'pdf/javascript-example.pdf', 'pe/example.exe', 'office/example.xlsx']) {
      const o = await s.call('loupe_open', { path: p });
      assert.equal(o.isError, false, p);
      await s.call('loupe_artifact', { path: p, id: '/' });
      await s.call('loupe_indicators', { path: p });
      await s.call('loupe_search', { path: p, query: 'http', regex: true });
      await s.call('loupe_summary', { path: p });
    }
  } finally {
    await s.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  const seen = { main: new Set(), thread: new Set() };
  for (const m of s.stderr.matchAll(/^LOUPE-MODULE (main|thread) (\S+)$/gm)) seen[m[1]].add(m[2]);
  assert.ok(seen.main.has('started'), 'the server thread reported: ' + s.stderr.slice(-500));
  assert.ok(seen.thread.has('started'), 'the analysis thread reported');
  for (const who of ['main', 'thread']) {
    const extra = [...seen[who]].filter(m => m !== 'started' && !ALLOWED.has(m));
    assert.deepEqual(extra, [], who + ' loaded ' + [...seen[who]].join(', '));
  }
  assert.ok(seen.main.has('worker_threads') && seen.main.has('fs'), 'the hook saw the program\'s own requires');
});

test('the build is reproducible: the same sources give the same bytes', { timeout: 300000 }, () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-build-'));
  try {
    const build = (out) => execFileSync('python3', [path.join(REPO, 'scripts', 'build.py'), '--node'], {
      cwd: REPO, env: Object.assign({}, process.env, { LOUPE_SKIP_GATES: '1', LOUPE_NODE_OUT: out }), stdio: 'pipe',
    });
    build(path.join(tmp, 'a.js'));
    build(path.join(tmp, 'b.js'));
    const a = fs.readFileSync(path.join(tmp, 'a.js'));
    assert.ok(a.equals(fs.readFileSync(path.join(tmp, 'b.js'))), 'two builds differ');
    assert.ok(a.equals(fs.readFileSync(BUNDLE)), 'dist/loupe-mcp.js is stale: python3 scripts/build.py --node');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
