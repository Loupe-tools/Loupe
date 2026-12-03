'use strict';
// ════════════════════════════════════════════════════════════════════════════
// jar-behaviour.test.js — a Java archive is rated for what its code does,
// not for the APIs ordinary Java uses (src/renderers/java-class.js,
// java-behaviour.js, jar-renderer.js, the Java_* rules).
//
// The samples (tests/helpers/java-samples.js) are inert look-alikes of
// documented malware and the benign programs that differ from each in the
// one thing that makes it malicious; tests/helpers/java-evasions.js does the
// same things in the ways an author hides them (split across classes, no
// telling string, a library instead of the JDK, an archive built for tools
// to misread). Each is analysed by the Node build
// (dist/loupe-mcp.js: the JAR analyser, YARA and the verdict, as an analyst
// sees them). The reader and the rules are also tested on their own.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { loadModules, host } = require('../helpers/load-bundle.js');
const { classFile, jar } = require('../helpers/java-class-builder.js');
const { SAMPLES } = require('../helpers/java-samples.js');
const { EVASIONS } = require('../helpers/java-evasions.js');

const REPO = path.resolve(__dirname, '..', '..');
const BUNDLE = path.join(REPO, 'dist', 'loupe-mcp.js');
const ctx = loadModules(['src/constants.js', 'src/container-yara.js', 'src/renderers/java-class.js', 'src/renderers/java-behaviour.js',
  'src/renderers/jar-renderer.js'], { expose: ['JavaClass', 'JavaBehaviour', 'JarRenderer'] });
const { JavaClass, JavaBehaviour, JarRenderer } = ctx;

// ── Through the Node build ──────────────────────────────────────────────────
let L, an, tmp, roots;
test.before(() => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  L = require(BUNDLE);
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-jar-'));
  roots = L.LoupeFiles.makeRoots([tmp]);
  an = L.LoupeAnalyser.create({ timeoutMs: 60000, memoryMb: 512 });
});
test.after(async () => {
  if (an) await an.close();
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
});

let seq = 0;
async function analyse(bytes, name) {
  const file = path.join(tmp, `${++seq}-${name || 'case.jar'}`);
  fs.writeFileSync(file, bytes);
  const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots });
  const root = entry.report.root;
  const drivers = ((root.verdict && root.verdict.drivers) || []).map(d => `${d.severity} ${d.label} ${d.detail || ''}`);
  return { tier: root.severity, rendererTier: root.verdict && root.verdict.rendererTier, drivers, root };
}

for (const [name, s] of [...Object.entries(SAMPLES), ...Object.entries(EVASIONS)]) {
  test(`${name}${s.twinOf ? ` (benign twin of ${s.twinOf})` : ''}: ${s.expect}`, async () => {
    const r = await analyse(s.build(), s.file || name + '.jar');
    assert.equal(r.tier, s.expect, `${name}: ${r.drivers.join(' | ')}`);
    if (s.why) assert.ok(r.drivers.some(d => s.why.test(d)), `${name} says why: ${r.drivers.join(' | ')}`);
  });
}

test('the Java rules see the class the manifest starts too (it is read first)', async () => {
  const r = await analyse(SAMPLES['stealer-loader'].build());
  const rules = r.root.detections.map(d => d.rule).filter(Boolean);
  for (const rule of ['Java_Remote_ClassLoader', 'Java_Credential_Theft', 'Java_Command_Execution']) assert.ok(rules.includes(rule), rule + ': ' + rules);
});

const dropperClass = (strings, extra) => ({ name: 'com/example/Installer', methods: [{ name: 'main', desc: '([Ljava/lang/String;)V',
  strings, calls: [['java/net/URL', '<init>', '(Ljava/lang/String;)V', 'special'], ['java/net/URL', 'openStream', '()Ljava/io/InputStream;'],
    ['java/io/FileOutputStream', '<init>', '(Ljava/io/File;)V', 'special'], ['java/lang/Runtime', 'exec', '(Ljava/lang/String;)Ljava/lang/Process;'],
    ...(extra || [])] }] });

test('a bare digest does not make a download an update (HWID fingerprints hash too)', async () => {
  const hwid = jar([dropperClass(['http://203.0.113.7/a.exe', 'MD5', 'user.name'],
    [['java/security/MessageDigest', 'getInstance', '(Ljava/lang/String;)Ljava/security/MessageDigest;', 'static'], ['java/security/MessageDigest', 'digest', '([B)[B']])]);
  assert.equal((await analyse(hwid)).tier, 'high');
  // From a package repository it is a build tool fetching a library: unchecked medium, with a digest listed.
  const repo = jar([dropperClass(['https://repo1.maven.org/maven2/org/example/tool/1.0/tool-1.0.jar'])]);
  assert.equal((await analyse(repo)).tier, 'medium');
  const repoChecked = jar([dropperClass(['https://repo1.maven.org/maven2/org/example/tool/1.0/tool-1.0.jar', 'SHA-256'],
    [['java/security/MessageDigest', 'digest', '([B)[B']])]);
  assert.equal((await analyse(repoChecked)).tier, 'low');
});

test('the old vocabulary alone rates nothing: a library with every API, each in a class of its own', async () => {
  const classes = [];
  for (const [cap, specs] of Object.entries(JavaBehaviour.CALLS)) {
    const calls = specs.filter(c => c[0] !== '*').map(c => { const i = c.lastIndexOf('.'); return [c.slice(0, i), c.slice(i + 1), '()V']; });
    classes.push({ name: 'org/example/lib/' + cap[0].toUpperCase() + cap.slice(1), methods: [{ name: 'run', desc: '()V', access: 1, calls,
      strings: ['https://www.w3.org/2001/XMLSchema', '8.8.8.8', 'java.io.tmpdir', 'cmd.exe', '/bin/sh', '-----BEGIN RSA PRIVATE KEY-----'] }] });
  }
  const r = await analyse(jar(classes, { manifest: { 'Premain-Class': 'org.example.lib.Instrument' } }));
  assert.equal(r.tier, 'low', r.drivers.join(' | '));
  assert.ok(r.root.facts.some(g => g.key === 'jar.capabilities' && g.rows.length >= 10), 'capabilities listed');
});

test('a mod whose classes sit past the central-directory peek is still a JAR', async () => {
  const entries = [];
  for (let i = 0; i < 4200; i++) entries.push([`assets/coolmod/lang/x${i}.json`, '{}']);
  const r = await analyse(jar([...entries, ['com/example/svc/Updater.class', classFile(SAMPLES['reverse-shell'].classes[0])]]));
  assert.equal(r.root.format.id, 'jar');
  assert.equal(r.tier, 'critical');
});

// ── The class reader ────────────────────────────────────────────────────────
test('JavaClass.read: literals, calls, declared methods, strings built from arrays', () => {
  const p = JavaClass.read(classFile({ name: 'a/B', methods: [{ name: 'm', desc: '()V',
    strings: ['cmd.exe', 'caf\u00e9 \u4e2d'], arrays: ['198.51.100.23'], calls: [['java/lang/Runtime', 'exec', '(Ljava/lang/String;)Ljava/lang/Process;']] }] }));
  assert.equal(p.name, 'a/B');
  assert.deepEqual([...p.strings], ['cmd.exe', 'caf\u00e9 \u4e2d']);
  assert.ok(p.calls.includes('java/lang/Runtime.exec'));
  assert.ok(p.calls.includes('java/lang/String.<init>'));
  assert.deepEqual([...p.built], ['198.51.100.23']);
  assert.deepEqual(host(p.methods.map(m => m.name)), ['m']);
  assert.equal(p.partial, false);
});

test('JavaClass.read: truncated and hostile input reads as far as it goes', () => {
  const full = classFile({ name: 'a/B', methods: [{ name: 'm', strings: ['x'], calls: [['a/C', 'd', '()V']] }] });
  for (let n = 10; n < full.length; n += 7) {
    const p = JavaClass.read(new Uint8Array(full.subarray(0, n)));
    assert.ok(p && typeof p.partial === 'boolean');
  }
  assert.equal(JavaClass.read(new Uint8Array([0xCA, 0xFE, 0xBA, 0xBF, 0, 0, 0, 52, 0, 1])), null);
  // A constant pool that claims 65535 entries over a few bytes.
  const p = JavaClass.read(new Uint8Array([0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52, 0xFF, 0xFF, 1, 0, 1, 0x41]));
  assert.equal(p.partial, true);
  // Code with a switch: the walker steps over it and still finds the array.
  const code = [0x10, 1, 0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x11, 0, 4, 0xbc, 8, 0x59, 3, 0x10, 0x68, 0x54, 0x59, 4, 0x10, 0x74, 0x54, 0x59, 5, 0x10, 0x74, 0x54, 0x59, 6, 0x10, 0x70, 0x54, 0xb1];
  const out = { built: [], joined: [], decoders: {}, ldcStrings: 0 };
  JavaClass._scanCode(Uint8Array.from(code), 0, code.length, null, out);
  assert.deepEqual(host(out.built), ['http']);
});

test('JavaClass.read: strings built from characters, pieces, recipes and reversals; decoders and their shape', () => {
  const SB = 'java/lang/StringBuilder';
  const p = JavaClass.read(classFile({ name: 'a/B', methods: [
    { name: 'm', desc: '()V', code: (h) => {
      const sb = (...ops) => [0xbb, ...h.u16(h.cls(SB)), 0x59, ...ops, 0xb6, ...h.u16(h.mref(SB, 'toString', '()Ljava/lang/String;')), 0x57];
      const app = (t) => [0xb6, ...h.u16(h.mref(SB, 'append', t))];
      const bsm = h.mh(6, 'java/lang/invoke/StringConcatFactory', 'makeConcatWithConstants', '()V');
      return [
        ...sb(0xb7, ...h.u16(h.mref(SB, '<init>', '()V')), ...[...'cmd.exe'].flatMap(c => [0x10, c.charCodeAt(0), ...app('(C)Ljava/lang/StringBuilder;')])),
        ...sb(0xb7, ...h.u16(h.mref(SB, '<init>', '()V')), 0x13, ...h.u16(h.str('/bi')), ...app('(Ljava/lang/String;)Ljava/lang/StringBuilder;'),
          0x13, ...h.u16(h.str('n/sh')), ...app('(Ljava/lang/String;)Ljava/lang/StringBuilder;')),
        ...sb(0x13, ...h.u16(h.str('exe.llehsrewop')), 0xb7, ...h.u16(h.mref(SB, '<init>', '(Ljava/lang/String;)V')), 0xb6, ...h.u16(h.mref(SB, 'reverse', '()Ljava/lang/StringBuilder;'))),
        0x13, ...h.u16(h.str('wscr')), 0x13, ...h.u16(h.str('ipt.exe')), 0xb6, ...h.u16(h.mref('java/lang/String', 'concat', '(Ljava/lang/String;)Ljava/lang/String;')), 0x57,
        0x13, ...h.u16(h.str('203.0.')), 0xba, ...h.u16(h.indy('makeConcatWithConstants', '(Ljava/lang/String;)Ljava/lang/String;', bsm, [h.str('\u0001113.9')])), 0, 0, 0x57,
        ...['q~~z', 'x|r'].flatMap(t => [0x13, ...h.u16(h.str(t)), 0xb8, ...h.u16(h.mref('a/B', 'd', '(Ljava/lang/String;)Ljava/lang/String;'))]),
      ];
    } },
    { name: 'd', desc: '(Ljava/lang/String;)Ljava/lang/String;', access: 0x0008, calls: [['java/lang/String', 'toCharArray', '()[C']], code: () => [0x1b, 0x10, 7, 0x82, 0x92, 0x55] },
  ] }));
  for (const s of ['cmd.exe', 'powershell.exe']) assert.ok(p.built.includes(s), s + ' in ' + JSON.stringify(p.built));
  for (const s of ['/bin/sh', 'wscript.exe', '203.0.113.9']) assert.ok(p.joined.includes(s), s + ' in ' + JSON.stringify(p.joined));
  assert.deepEqual(host(p.decoders['a/B.d(Ljava/lang/String;)Ljava/lang/String;']), { n: 2, args: ['q~~z', 'x|r'] });
  assert.equal(p.methods.find(x => x.name === 'd').decodes, true);
  assert.equal(p.methods.find(x => x.name === 'm').decodes, undefined);
});

test('JarRenderer.repair: entries flagged encrypted and classes under directory names are read as the JVM reads them', async () => {
  const cls = classFile({ name: 'a/B', methods: [] });
  const z = jar([], { files: [['a/B.class/', cls], ['x.txt', 'x']], zip: { flags: (n) => (n === 'x.txt' ? 1 : 0) } });
  const fixed = JarRenderer.repair(new Uint8Array(z));
  assert.equal(fixed.tricks.length, 2, fixed.tricks.join(' | '));
  assert.match(fixed.tricks[0], /flagged encrypted/);
  assert.match(fixed.tricks[1], /directory name/);
  assert.equal(JarRenderer.repair(new Uint8Array(jar([{ name: 'a/B', methods: [] }]))), null, 'an ordinary JAR needs nothing');
  assert.equal(JarRenderer.className('BOOT-INF/classes/a/B.class'), 'a/B');
  assert.equal(JarRenderer.className('META-INF/versions/11/a/B.class'), 'a/B');
  assert.equal(JarRenderer.classPath('a/B.class' + JarRenderer.DIR_CLASS), 'a/B.class/');
});

test('the classes a launcher starts: manifest, Fabric / Quilt entrypoints, plugin.yml, service providers', () => {
  assert.deepEqual(host(JavaBehaviour.entryClasses({ 'Main-Class': 'a.Main', 'Agent-Class': 'a.Agent' }, {
    'fabric.mod.json': '{"entrypoints":{"main":["b.Mod"],"client":[{"value":"b.Client::init"}]},"mixins":["b.mixins.json"]}',
    'plugin.yml': "name: X\nmain: 'c.Plugin'\nversion: 1\n",
    'META-INF/services/java.sql.Driver': '# drivers\nd.Driver\n',
  }).sort()), ['a/Agent', 'a/Main', 'b/Client', 'b/Mod', 'c/Plugin', 'd/Driver']);
});

test('what a class calls is read before the rest when the archive is past its limits', async () => {
  const r = new JarRenderer();
  const files = { 'lib/A.class': classFile({ name: 'lib/A', methods: [] }), 'lib/B.class': classFile({ name: 'lib/B', methods: [] }),
    'app/Main.class': classFile({ name: 'app/Main', methods: [{ name: 'main', calls: [['z/Payload', 'run', '()V']] }] }),
    'z/Payload.class': classFile({ name: 'z/Payload', methods: [] }) };
  const zipLike = { file: (p) => (files[p] ? { _data: { compressedSize: 10 }, async: async () => new Uint8Array(files[p]) } : null) };
  const order = r._classOrder(Object.keys(files).map(p => ({ path: p, size: files[p].length })), { 'Main-Class': 'app.Main' }, []);
  const rc = await r._readClasses(zipLike, order);
  assert.deepEqual(host(rc.rows.map(x => x.name)), ['app/Main', 'z/Payload', 'lib/A', 'lib/B']);
});

test('classes that were not read are not cleared', () => {
  const res = JavaBehaviour.assess(new Map(), { unread: { read: 2, total: 5, why: 'stopped at the class limit' } });
  assert.deepEqual(host(res.rows.map(r => [r.id, r.severity])), [['not-analysed', 'medium']]);
});

test('the string rules stay linear on strings built to make them backtrack', () => {
  const strings = [];
  for (const w of ['wmic shadowcopy ', 'netsh firewall ', 'certutil ', 'schtasks ', 'Set-MpPreference ', 'curl ', 'osascript ', 'discord/'])
    for (let i = 0; i < 60; i++) strings.push(w.repeat(Math.floor(3990 / w.length)) + i);
  const t0 = Date.now();
  JavaBehaviour.assess(unitsOf({ name: 'a/Adv', methods: [{ name: 'm', strings, calls: [['java/lang/Runtime', 'exec', '()V']] }] }), {});
  assert.ok(Date.now() - t0 < 3000, `${Date.now() - t0} ms`);
});

// ── Units and rules ─────────────────────────────────────────────────────────
const unitsOf = (...specs) => {
  const units = new Map();
  for (const s of specs) JavaBehaviour.addClass(units, JavaClass.read(classFile(s)));
  return units;
};
const rows = (...specs) => JavaBehaviour.assess(unitsOf(...specs), {}).rows;

test('a class and its nested classes are one unit; separate classes are not', () => {
  assert.equal(JavaBehaviour.unitOf('a/b/Outer$1'), 'a/b/Outer');
  assert.equal(JavaBehaviour.unitOf('a/b/Outer$Inner$2'), 'a/b/Outer');
  assert.equal(JavaBehaviour.unitOf('a/$Proxy'), 'a/$Proxy');
  const sock = { name: 'a/Net', methods: [{ name: 'r', calls: [['java/net/Socket', '<init>', '(Ljava/lang/String;I)V'],
    ['java/net/Socket', 'getInputStream', '()Ljava/io/InputStream;']] }] };
  const proc = { name: 'a/Run', methods: [{ name: 'r', strings: ['/bin/sh'], calls: [['java/lang/ProcessBuilder', 'start', '()Ljava/lang/Process;'],
    ['java/lang/Process', 'getInputStream', '()Ljava/io/InputStream;']] }] };
  assert.deepEqual(host(rows(sock, proc)), [], 'a socket in one class and a shell in another');
  const nested = Object.assign({}, proc, { name: 'a/Net$Shell' });
  assert.equal(rows(sock, nested)[0].id, 'reverse-shell');
});

test('obfuscation: lookalike names and obfuscator markers count, Scala and Kotlin names do not', () => {
  const plain = (name) => ({ name, methods: [] });
  assert.deepEqual(host(JavaBehaviour.obfuscation(unitsOf(plain('scala/annotation/switch'), plain('scala/native'), plain('scala/package$'),
    ...Array.from({ length: 40 }, (_, i) => plain('scala/collection/C' + i))), {})), []);
  assert.deepEqual(host(JavaBehaviour.obfuscation(unitsOf(plain('clojure/core$assert'), plain('org/python/new$py')), {})), []);
  assert.match(JavaBehaviour.obfuscation(unitsOf(plain('IlIlIlIl')), {})[0], /lookalike/);
  assert.match(JavaBehaviour.obfuscation(unitsOf(plain('a/\u200bB')), {})[0], /invisible/);
  assert.match(JavaBehaviour.obfuscation(unitsOf({ name: 'x/Y', methods: [{ name: 'm', strings: ['ALLATORIxDEMO'] }] }), {})[0], /Allatori/);
  assert.deepEqual(host(JavaBehaviour.obfuscation(unitsOf({ name: 'x/Y', methods: [{ name: 'm', strings: ['JSONStringer', 'imballatori'] }] }), {})), []);
  // ProGuard-shrunk library code: short names in a deep package, no Main-Class.
  const shrunk = unitsOf(...'abcdefgh'.split('').map(c => plain('com/acme/sdk/internal/' + c)));
  assert.deepEqual(host(JavaBehaviour.obfuscation(shrunk, { mainClass: 'com.acme.Main' })), []);
  const tiny = unitsOf(...'abcdefgh'.split('').map(c => plain(c)));
  assert.match(JavaBehaviour.obfuscation(tiny, { mainClass: 'a' })[0], /one- or two-letter/);
});

test('remote hosts: reserved, private and placeholder hosts are not remote', () => {
  for (const h of ['localhost', '127.0.0.1', '10.1.2.3', '192.168.0.1', 'x.example', 'example.com', 'a.invalid', '${host}'])
    assert.equal(JavaBehaviour.isRemoteHost(h), false, h);
  for (const h of ['203.0.113.7', 'cdn.acme.dev', 'discord.com']) assert.equal(JavaBehaviour.isRemoteHost(h), true, h);
});

test('YARA lines: each class starts with U+001E, each item ends in U+001F', () => {
  const units = unitsOf({ name: 'a/B', methods: [{ name: 'm', strings: ['x\ty', 'bad\x1fsep'], calls: [['java/lang/Runtime', 'exec', '()V']] }] },
    { name: 'a/C', methods: [] });
  const first = '\x1e\na/B\x1f\njava/lang/Runtime.exec\x1f\na/B.m\x1f\nx\ty\x1f\nbad sep\x1f\n';
  assert.equal(JarRenderer.yaraLines(units, 1 << 20), first + '\x1e\na/C\x1f\n\x1e\n');
  // Past the budget a class is left out whole, never cut mid-way.
  assert.equal(JarRenderer.yaraLines(units, first.length + 3), first + '\x1e\n');
  assert.equal(JarRenderer.yaraLines(units, 5), '');
});

test('classes the manifest starts are read first, then small packages', () => {
  const r = new JarRenderer();
  const entries = ['lib/a/A.class', 'lib/a/B.class', 'lib/a/C.class', 'odd/X.class', 'app/Main.class', 'app/Main$1.class'].map(p => ({ path: p }));
  assert.deepEqual(host(r._classOrder(entries, { 'Main-Class': 'app.Main' }).map(e => e.path)),
    ['app/Main.class', 'app/Main$1.class', 'odd/X.class', 'lib/a/A.class', 'lib/a/B.class', 'lib/a/C.class']);
});
