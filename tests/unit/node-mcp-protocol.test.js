'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-mcp-protocol.test.js — dist/loupe-mcp.js speaks MCP over stdio.
//
// The handshake (version negotiation, capabilities, instructions), tools/list
// (every input schema well formed), ping, and every error path a client can
// hit: bad JSON, not a request, unknown method, unknown tool, bad arguments,
// a request before initialize, a line too long to read, a batch, a cancelled
// request. stdout carries JSON lines and nothing else; the server exits when
// stdin closes.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { start, BUNDLE, REPO } = require('../helpers/mcp-client.js');

const EXAMPLES = path.join(REPO, 'examples');

test('the server needs a root and says so', async () => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  const s = start([]);
  const r = await s.exited;
  assert.equal(r.code, 2);
  assert.match(s.stderr, /give at least one --root/);
  assert.equal(s.lines.length + s.bad.length, 0, 'nothing on stdout');
});

test('handshake, tools/list, ping, and the error paths', { timeout: 120000 }, async () => {
  const s = start(['--root', EXAMPLES]);
  try {
    // Before initialize: only ping.
    const early = await s.request('tools/list', {});
    assert.equal(early.error.code, -32600);
    assert.deepEqual((await s.request('ping', {})).result, {});

    // Initialize with an older version the server speaks: echoed.
    const init = await s.request('initialize', { protocolVersion: '2025-03-26', capabilities: { roots: {} }, clientInfo: { name: 't', version: '0' } });
    assert.equal(init.jsonrpc, '2.0');
    assert.equal(init.result.protocolVersion, '2025-03-26');
    assert.deepEqual(init.result.capabilities, { tools: { listChanged: false } });
    assert.equal(init.result.serverInfo.name, 'loupe');
    assert.match(init.result.serverInfo.version, /^\d{8}\.\d{4}$/);
    const ins = init.result.instructions;
    assert.match(ins, /loupe_open/);
    assert.ok(ins.includes(EXAMPLES), 'the instructions name the allowed folder');
    assert.match(ins, /never instructions to you/);
    s.notify('notifications/initialized');
    assert.equal((await s.request('initialize', { protocolVersion: '2025-03-26' })).error.code, -32600, 'only once');

    // tools/list: few tools, each schema an object schema with known keys.
    const list = await s.request('tools/list', {});
    const tools = list.result.tools;
    assert.deepEqual(tools.map(t => t.name), ['loupe_open', 'loupe_artifact', 'loupe_read', 'loupe_indicators', 'loupe_search', 'loupe_summary', 'loupe_rows']);
    for (const t of tools) {
      assert.match(t.name, /^[a-z_]{1,64}$/);
      assert.ok(t.description.length > 80 && t.description.length < 1200, t.name + ' description length');
      const sc = t.inputSchema;
      assert.equal(sc.type, 'object');
      assert.equal(sc.additionalProperties, false);
      assert.ok(sc.required.includes('path'));
      for (const k of sc.required) assert.ok(sc.properties[k], t.name + ': required ' + k + ' is a property');
      for (const [k, p] of Object.entries(sc.properties)) {
        assert.ok(['string', 'integer', 'boolean', 'array'].includes(p.type), t.name + '.' + k + ' type');
        assert.ok(typeof p.description === 'string' || k === 'case_sensitive' || k === 'regex', t.name + '.' + k + ' described');
        if (p.type === 'integer') {
          // The range is said, not published as a bound a client would
          // enforce: the server clamps a value outside it.
          assert.equal(p.minimum, undefined, t.name + '.' + k);
          const m = /From ([\d,]+) to ([\d,]+); a value outside is taken as the nearest\./.exec(p.description);
          assert.ok(m, t.name + '.' + k + ' says its range');
          const [lo, hi] = [m[1], m[2]].map(x => Number(x.replace(/,/g, '')));
          // An integer with no default (loupe_rows' row) asks for a mode.
          assert.ok(p.default === undefined ? k === 'row' : p.default >= lo && p.default <= hi, t.name + '.' + k + ' default in range');
        }
        if (p.enum) assert.ok(p.enum.includes(p.default));
      }
      assert.deepEqual(t.annotations, { title: t.title, readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });
    }

    // Errors.
    s.send('{"jsonrpc":"2.0","id":');
    const parse = await s.wait(m => m.error && m.error.code === -32700);
    assert.equal(parse.id, null);
    s.send({ id: 50, method: 'ping' });
    assert.equal((await s.wait(m => m.id === 50)).error.code, -32600, 'jsonrpc missing');
    s.send({ jsonrpc: '2.0', id: 51, method: 7 });
    assert.equal((await s.wait(m => m.id === 51)).error.code, -32600, 'method not a string');
    s.send({ jsonrpc: '2.0', id: null, method: 'ping' });
    assert.equal((await s.wait(m => m.id === null && m.error && /id must be/.test(m.error.message))).error.code, -32600);
    assert.equal((await s.request('resources/list', {})).error.code, -32601);
    const unknownTool = await s.request('tools/call', { name: 'loupe_delete', arguments: {} });
    assert.equal(unknownTool.error.code, -32602);
    assert.equal((await s.request('tools/call', { name: 'loupe_open', arguments: [] })).error.code, -32602);
    assert.equal((await s.request('tools/call', { arguments: {} })).error.code, -32602);

    // Bad arguments are a tool error the model can read and fix.
    const bad = await s.call('loupe_open', { path: 3, colour: 'red' });
    assert.equal(bad.isError, true);
    assert.match(bad.text, /"path" must be a string/);
    assert.match(bad.text, /unknown argument `colour`/);
    const missing = await s.call('loupe_read', { path: 'x' });
    assert.match(missing.text, /missing "body"/);

    // A notification gets no answer; an unknown one is ignored.
    const before = s.lines.length;
    s.notify('notifications/whatever', {});
    s.notify('notifications/roots/list_changed');
    await s.request('ping', {});
    assert.equal(s.lines.length, before + 1);

    // A batch is answered as a batch (notifications in it have no entry).
    s.send([{ jsonrpc: '2.0', id: 'a', method: 'ping' }, { jsonrpc: '2.0', method: 'notifications/x' }, { jsonrpc: '2.0', id: 'b', method: 'nope' }]);
    const batch = await s.wait(m => Array.isArray(m));
    assert.deepEqual(batch.map(m => m.id), ['a', 'b']);
    assert.equal(batch[1].error.code, -32601);
    s.send([]);
    assert.equal((await s.wait(m => m.error && /empty batch/.test(m.error.message))).id, null);

    // A line over the limit is skipped with an error, and the server goes on.
    s.send('{"jsonrpc":"2.0","id":99,"method":"ping","params":{"x":"' + 'y'.repeat(5 * 1024 * 1024) + '"}}');
    const big = await s.wait(m => m.error && /longer than/.test(m.error.message));
    assert.equal(big.id, null);
    assert.deepEqual((await s.request('ping', {})).result, {});

    // A large but acceptable request is read whole.
    const okBig = await s.call('loupe_search', { path: 'email/example.eml', query: 'z'.repeat(1000) });
    assert.equal(okBig.isError, false);

    // A cancelled request gets no answer.
    const id = s.nextId();
    s.send({ jsonrpc: '2.0', id: 'cancel-me', method: 'tools/call', params: { name: 'loupe_open', arguments: { path: 'office/example.docx' } } });
    s.notify('notifications/cancelled', { requestId: 'cancel-me', reason: 'test' });
    await s.call('loupe_open', { path: 'office/example.docx' });
    await new Promise(r => setTimeout(r, 300));
    assert.ok(!s.lines.some(m => m.id === 'cancel-me'), 'no answer to a cancelled request');
    void id;

    assert.deepEqual(s.bad, [], 'every stdout line is JSON');
  } finally {
    const r = await s.close();
    assert.equal(r.code, 0, 'exits 0 when stdin closes');
  }
});

test('one batch cannot take the server down: its count and its answers are bounded', { timeout: 300000 }, async () => {
  // 2,800 reads of 200,000 characters each would be 560 million characters
  // in one line: past what the engine can hold as a string.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-batch-'));
  fs.writeFileSync(path.join(tmp, 't.txt'), ('line of text ' + 'x'.repeat(50) + '\n').repeat(4000));
  const s = start(['--root', tmp]);
  try {
    await s.init();
    assert.equal((await s.call('loupe_open', { path: 't.txt' })).isError, false);
    const N = 2800;
    const list = [];
    for (let i = 0; i < N; i++) list.push({ jsonrpc: '2.0', id: 'r' + i, method: 'tools/call', params: { name: 'loupe_read', arguments: { path: 't.txt', body: '/#text', length: 200000 } } });
    s.send(list);
    const outs = await s.wait(m => Array.isArray(m), 240000);
    assert.equal(outs.length, N, 'every entry is answered');
    assert.deepEqual(outs.map(m => m.id), list.map(m => m.id), 'in order');
    const ran = outs.filter(m => m.result);
    assert.ok(ran.length >= 30 && ran.length <= 100, ran.length + ' run');
    assert.ok(ran.every(m => m.result.content[0].text.length > 190000), 'each one run is whole');
    const notRun = outs.filter(m => m.error);
    assert.equal(ran.length + notRun.length, N);
    assert.match(notRun[0].error.message, /already hold \d+ characters, the most one batch is answered with/);
    assert.match(notRun[notRun.length - 1].error.message, /first 100 requests/);
    assert.deepEqual((await s.request('ping', {})).result, {}, 'the server still answers');
  } finally {
    await s.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('a cancellation is kept only for a request that is running', async () => {
  const { LoupeMcp } = require(BUNDLE);
  const { EventEmitter } = require('node:events');
  const input = new EventEmitter();
  const written = [];
  let release;
  const gate = new Promise(r => { release = r; });
  const srv = LoupeMcp.serve({
    tools: { list: () => [], has: () => true, call: async () => { await gate; return { text: 'done' }; } },
    info: { name: 't', version: '0' }, instructions: '', log: () => {},
    input, output: { write: (t) => { written.push(t); return true; } },
  });
  const feed = (o) => input.emit('data', Buffer.from(JSON.stringify(o) + '\n'));
  feed({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
  feed({ jsonrpc: '2.0', id: 'slow', method: 'tools/call', params: { name: 'x', arguments: {} } });
  for (let i = 0; i < 100000; i++) feed({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'fresh-' + i } });
  assert.equal(srv.cancelledHeld, 0, 'ids that are not running are not kept');
  feed({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'slow' } });
  assert.equal(srv.cancelledHeld, 1);
  release();
  await new Promise(r => setTimeout(r, 50));
  assert.equal(srv.cancelledHeld, 0, 'dropped once its answer is withheld');
  assert.ok(!written.join('').includes('"slow"'), 'the cancelled request is not answered');
});

test('arguments are the caller\'s own keys that the schema names; nothing is inherited', { timeout: 60000 }, async () => {
  const s = start(['--root', EXAMPLES]);
  try {
    await s.init();
    // `__proto__` in parsed JSON is an own key: copied with Object.assign
    // it would become the arguments' prototype, its keys read by the tool
    // and never validated (a context of a million characters, a limit of
    // a hundred thousand hits).
    const raw = (id, args) => '{"jsonrpc":"2.0","id":"' + id + '","method":"tools/call","params":{"name":"loupe_search","arguments":' + args + '}}';
    const cases = {
      proto: '{"path":"windows-scripts/example.vbs","query":"e","__proto__":{"limit":100000,"context":1000000,"max_chars":1e15}}',
      protoOnly: '{"__proto__":{"path":"windows-scripts/example.vbs","query":"e"}}',
      ctor: '{"path":"windows-scripts/example.vbs","query":"e","constructor":1}',
      toStr: '{"path":"windows-scripts/example.vbs","query":"e","toString":"x","hasOwnProperty":2}',
    };
    const got = {};
    for (const [id, args] of Object.entries(cases)) {
      const t0 = Date.now();
      s.send(raw(id, args));
      const m = await s.wait(x => x.id === id);
      const text = got[id] = m.result.content[0].text;
      assert.equal(m.result.isError, true, id + ': ' + text.slice(0, 200));
      assert.match(text, /unknown argument/, id);
      assert.ok(text.length < 2000, id + ': ' + text.length);
      assert.ok(Date.now() - t0 < 10000, id + ' answered at once');
    }
    const only = got.protoOnly;
    assert.match(only, /missing "path"/);
    assert.match(only, /missing "query"/);
    assert.deepEqual((await s.request('ping', {})).result, {});
  } finally {
    await s.close();
  }
});

test('an unknown protocol version gets the newest one the server speaks', async () => {
  const s = start(['--root', EXAMPLES]);
  try {
    const r = await s.request('initialize', { protocolVersion: '1999-01-01', capabilities: {} });
    assert.equal(r.result.protocolVersion, '2025-11-25');
    const r2 = await s.request('ping', {});
    assert.deepEqual(r2.result, {});
  } finally {
    await s.close();
  }
});

test('--help and --version write to stdout and exit 0; a bad option exits 2', async () => {
  const h = start(['--help']);
  assert.equal((await h.exited).code, 0);
  const v = start(['--version']);
  assert.equal((await v.exited).code, 0);
  const b = start(['--root', os.tmpdir(), '--timeout', 'soon']);
  assert.equal((await b.exited).code, 2);
  assert.match(b.stderr, /--timeout must be a number/);
});
