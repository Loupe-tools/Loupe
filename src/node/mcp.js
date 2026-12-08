// ════════════════════════════════════════════════════════════════════════════
// mcp.js — the Model Context Protocol over stdio, written out (no SDK).
//
// Transport: one JSON-RPC 2.0 message per line on stdin and stdout, UTF-8,
// no embedded newlines. stdout carries protocol messages only; anything
// else goes to stderr.
//
// What the server does:
//   initialize                 answers with the protocol version it shares
//                              with the client (the client's when it is one
//                              of VERSIONS, else the newest), `tools`
//                              capability, serverInfo and `instructions`.
//   notifications/initialized  noted.
//   ping                       {}.
//   tools/list                 the tools (src/node/tools.js), one page.
//   tools/call                 a tool's result: { content: [text], isError }.
//   notifications/cancelled    the request's answer is not sent.
// Anything else with an id is "method not found"; other notifications are
// ignored. A line that is not JSON gets a parse error, one that is not a
// request an invalid-request error (id null when it has none). A line
// longer than MAX_LINE is dropped unread with an error. A batch (array) is
// answered as a batch, its entries one after another: at most MAX_BATCH of
// them are run, and none once its answers hold MAX_BATCH_CHARS characters;
// each entry not run gets an error that says why. A batch's answer is
// written a message at a time, never built as one string.
//
// A request whose handling throws or rejects, or whose answer cannot be
// written, gets an internal error; the server carries on. A cancellation
// is kept only for a request that is running, so the set of them is never
// larger than the requests in flight.
// ════════════════════════════════════════════════════════════════════════════

const LoupeMcp = (() => {
  const VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
  const MAX_LINE = 4 * 1024 * 1024;
  const MAX_BATCH = 100;
  const MAX_BATCH_CHARS = 8 * 1024 * 1024;
  const E = { parse: -32700, request: -32600, method: -32601, params: -32602, internal: -32603 };

  // `env`: { tools, info: { name, title, version }, instructions, log,
  //          input (Readable), output (Writable), onClose }
  function serve(env) {
    let initialized = false;
    let version = null;
    const cancelled = new Set();
    const inFlight = new Set();
    const running = new Set();
    let closed = false;

    // One message as a line; one that cannot be written as JSON (a string
    // past the engine's limit) is an internal error for its id.
    const line = (msg) => {
      try {
        return JSON.stringify(msg);
      } catch (e) {
        env.log('cannot write an answer: ' + ((e && e.message) || e));
        return JSON.stringify(error(msg && validId(msg.id) ? msg.id : null, E.internal, 'Internal error: the answer could not be written'));
      }
    };
    const send = (msg) => { env.output.write(line(msg) + '\n'); };
    // A batch's answer: one line, written a message at a time, in one tick
    // so no other answer lands inside it.
    const sendBatch = (outs) => {
      env.output.write('[');
      outs.forEach((m, i) => env.output.write((i ? ',' : '') + line(m)));
      env.output.write(']\n');
    };
    const error = (id, code, message, data) => {
      const e = { code, message };
      if (data !== undefined) e.data = data;
      return { jsonrpc: '2.0', id: id === undefined ? null : id, error: e };
    };
    const result = (id, r) => ({ jsonrpc: '2.0', id, result: r });
    const validId = (id) => typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id));

    async function handle(msg) {
      if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return error(null, E.request, 'Invalid Request: not a JSON-RPC object');
      const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
      if (msg.jsonrpc !== '2.0') return error(hasId && validId(msg.id) ? msg.id : null, E.request, 'Invalid Request: jsonrpc must be "2.0"');
      // A response to a request of ours: there are none; ignore.
      if (msg.method === undefined && (msg.result !== undefined || msg.error !== undefined)) return null;
      if (typeof msg.method !== 'string') return error(hasId && validId(msg.id) ? msg.id : null, E.request, 'Invalid Request: method must be a string');
      if (hasId && !validId(msg.id)) return error(null, E.request, 'Invalid Request: id must be a string or a number');
      const params = msg.params === undefined ? {} : msg.params;
      if (params === null || typeof params !== 'object') {
        return hasId ? error(msg.id, E.params, 'Invalid params: params must be an object') : null;
      }

      if (!hasId) {
        if (msg.method === 'notifications/initialized') initialized = true;
        else if (msg.method === 'notifications/cancelled' && params && inFlight.has(params.requestId)) cancelled.add(params.requestId);
        return null;
      }
      const id = msg.id;
      switch (msg.method) {
        case 'initialize': {
          if (version) return error(id, E.request, 'Invalid Request: already initialized');
          if (typeof params.protocolVersion !== 'string') return error(id, E.params, 'Invalid params: protocolVersion must be a string');
          version = VERSIONS.includes(params.protocolVersion) ? params.protocolVersion : VERSIONS[0];
          return result(id, {
            protocolVersion: version,
            capabilities: { tools: { listChanged: false } },
            serverInfo: env.info,
            instructions: env.instructions,
          });
        }
        case 'ping':
          return result(id, {});
        default:
          break;
      }
      if (!version) return error(id, E.request, 'Invalid Request: the server is not initialized; send initialize first');
      switch (msg.method) {
        case 'tools/list':
          return result(id, { tools: env.tools.list() });
        case 'tools/call': {
          if (typeof params.name !== 'string') return error(id, E.params, 'Invalid params: name must be a string');
          if (!env.tools.has(params.name)) return error(id, E.params, 'Unknown tool: ' + params.name);
          if (params.arguments !== undefined && (params.arguments === null || typeof params.arguments !== 'object' || Array.isArray(params.arguments))) {
            return error(id, E.params, 'Invalid params: arguments must be an object');
          }
          const r = await env.tools.call(params.name, params.arguments || {});
          return result(id, { content: [{ type: 'text', text: r.text }], isError: !!r.isError });
        }
        default:
          return error(id, E.method, 'Method not found: ' + msg.method);
      }
    }

    const idOf = (msg) => (msg && typeof msg === 'object' && !Array.isArray(msg) && validId(msg.id) ? msg.id : null);

    async function one(msg) {
      let out;
      const id = idOf(msg);
      if (id !== null) inFlight.add(id);
      try {
        out = await handle(msg);
      } catch (e) {
        env.log('internal error: ' + ((e && e.stack) || e));
        out = error(id, E.internal, 'Internal error');
      } finally {
        if (id !== null) inFlight.delete(id);
      }
      if (out && out.id !== null && cancelled.has(out.id)) { cancelled.delete(out.id); return null; }
      return out;
    }

    // A batch's entries in turn, within its count and its answers' size.
    async function batch(list) {
      const outs = [];
      let chars = 0;
      for (let i = 0; i < list.length; i++) {
        const msg = list[i];
        const id = idOf(msg);
        let out;
        if (i >= MAX_BATCH) {
          out = id === null ? null : error(id, E.request, 'Not run: a batch is answered for its first ' + MAX_BATCH
            + ' requests; send the rest on their own lines or in another batch.');
        } else if (chars >= MAX_BATCH_CHARS) {
          out = id === null ? null : error(id, E.request, 'Not run: the answers before it in this batch already hold '
            + MAX_BATCH_CHARS + ' characters, the most one batch is answered with; send it again on its own line.');
        } else {
          out = await one(msg);
          if (out) chars += line(out).length;
        }
        if (out) outs.push(out);
      }
      return outs;
    }

    function onLine(text) {
      let parsed;
      try { parsed = JSON.parse(text); } catch (_) { send(error(null, E.parse, 'Parse error')); return; }
      const p = (async () => {
        if (Array.isArray(parsed)) {
          if (!parsed.length) { send(error(null, E.request, 'Invalid Request: empty batch')); return; }
          const outs = await batch(parsed);
          if (outs.length && !closed) sendBatch(outs);
          return;
        }
        const out = await one(parsed);
        if (out && !closed) send(out);
      })().catch((e) => {
        // Nothing above should throw; if it does, the request still gets
        // an answer and the server carries on.
        env.log('internal error: ' + ((e && e.stack) || e));
        if (!closed) {
          try { send(error(Array.isArray(parsed) ? null : idOf(parsed), E.internal, 'Internal error')); } catch (_) { /* output gone */ }
        }
      });
      running.add(p);
      p.finally(() => running.delete(p));
    }

    // Line framing over raw bytes; an overlong line is skipped to its end.
    let chunks = [];
    let size = 0;
    let skipping = false;
    env.input.on('data', (buf) => {
      let start = 0;
      for (;;) {
        const nl = buf.indexOf(10, start);
        if (nl < 0) {
          const rest = buf.subarray(start);
          if (!skipping) {
            size += rest.length;
            if (size > MAX_LINE) { skipping = true; chunks = []; size = 0; } else chunks.push(rest);
          }
          break;
        }
        if (skipping) {
          skipping = false;
          send(error(null, E.request, 'Invalid Request: message longer than ' + MAX_LINE + ' bytes'));
        } else {
          chunks.push(buf.subarray(start, nl));
          const line = Buffer.concat(chunks).toString('utf8').replace(/\r$/, '');
          if (line.trim()) onLine(line);
        }
        chunks = [];
        size = 0;
        start = nl + 1;
      }
    });
    env.input.on('end', async () => {
      if (chunks.length && !skipping) {
        const line = Buffer.concat(chunks).toString('utf8').replace(/\r$/, '');
        if (line.trim()) onLine(line);
      }
      await Promise.allSettled(Array.from(running));
      closed = true;
      if (env.onClose) env.onClose();
    });
    return { get initialized() { return initialized; }, get cancelledHeld() { return cancelled.size; } };
  }

  return Object.freeze({ serve, VERSIONS });
})();
