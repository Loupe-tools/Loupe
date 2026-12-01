'use strict';
// ════════════════════════════════════════════════════════════════════════════
// mcp-client.js — a small MCP client for the Node build's tests.
//
// Starts `node dist/loupe-mcp.js <args>` and speaks JSON-RPC to it over
// stdio, one message per line. Every line the server writes to stdout must
// be a JSON message (the transport's rule); `lines` keeps them in order.
// ════════════════════════════════════════════════════════════════════════════

const { spawn } = require('node:child_process');
const path = require('node:path');

const REPO = path.resolve(__dirname, '..', '..');
const BUNDLE = path.join(REPO, 'dist', 'loupe-mcp.js');

function start(args, opts) {
  const o = opts || {};
  const child = spawn(process.execPath, (o.nodeArgs || []).concat([BUNDLE], args), {
    stdio: ['pipe', 'pipe', 'pipe'], cwd: o.cwd || REPO, env: Object.assign({}, process.env, o.env || {}),
  });
  const lines = [];
  const bad = [];
  let stderr = '';
  let buf = '';
  const waiters = [];
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      let msg;
      try { msg = JSON.parse(line); } catch (_) { bad.push(line); continue; }
      lines.push(msg);
      for (const w of waiters.slice()) {
        if (w.match(msg)) { waiters.splice(waiters.indexOf(w), 1); w.resolve(msg); }
      }
    }
  });
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (d) => { stderr += d; });
  const exited = new Promise(res => child.on('exit', (code, signal) => res({ code, signal })));

  let nextId = 1;
  const wait = (match, ms) => new Promise((resolve, reject) => {
    const hit = lines.find(match);
    if (hit) { resolve(hit); return; }
    const w = { match, resolve };
    waiters.push(w);
    setTimeout(() => {
      const k = waiters.indexOf(w);
      if (k >= 0) { waiters.splice(k, 1); reject(new Error('no answer in ' + (ms || 60000) + ' ms; stderr: ' + stderr.slice(-2000))); }
    }, ms || 60000).unref();
  });
  const send = (obj) => child.stdin.write((typeof obj === 'string' ? obj : JSON.stringify(obj)) + '\n');
  async function request(method, params, ms) {
    const id = nextId++;
    send({ jsonrpc: '2.0', id, method, params });
    return wait(m => m.id === id, ms);
  }
  const notify = (method, params) => send({ jsonrpc: '2.0', method, params });
  async function init(version) {
    const r = await request('initialize', { protocolVersion: version || '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
    notify('notifications/initialized');
    return r;
  }
  async function call(name, args, ms) {
    const r = await request('tools/call', { name, arguments: args }, ms);
    if (r.error) throw new Error('protocol error: ' + JSON.stringify(r.error));
    return { text: r.result.content.map(c => c.text).join(''), isError: !!r.result.isError, raw: r };
  }
  async function close() {
    child.stdin.end();
    const t = setTimeout(() => child.kill('SIGKILL'), 20000);
    const r = await exited;
    clearTimeout(t);
    return r;
  }
  return { child, lines, bad, get stderr() { return stderr; }, send, wait, request, notify, init, call, close, exited, nextId: () => nextId };
}

module.exports = { start, BUNDLE, REPO };
