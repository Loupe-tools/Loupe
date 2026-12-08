#!/usr/bin/env node
'use strict';
// deobf_depth.js — how deep Loupe's deobfuscation goes, per language and
// per technique.
//
//   node scripts/misc/deobf_depth.js                 # the table
//   node scripts/misc/deobf_depth.js --seeds 1       # one variant per payload (faster)
//   node scripts/misc/deobf_depth.js --lang vbs --misses
//   node scripts/misc/deobf_depth.js --json out.json # every sample's result
//   node scripts/misc/deobf_depth.js --compare before.json
//   node scripts/misc/deobf_depth.js --auto          # also the scratchpad's Auto
//   node scripts/misc/deobf_depth.js --write-floor   # record the counts as the floor
//                                                    # tests/unit/deobf-depth.test.js holds
//
// The corpus is tests/deobf-depth/: small inert payloads (payloads.js), the
// obfuscations applied to them (transforms.js, generated on the fly, each
// payload × technique × seed), and the checked-in outputs of real
// obfuscators (samples/). Each sample goes through what a dropped file
// goes through: detection and the script-language sniff
// (RendererRegistry), the decoder pass (EncodedContentDetector.scan), the
// lazy decodes and the reassembled script (EncodedReassembler).
//
// "Got back" means one decoded layer Loupe produced — a finding's
// decoded text, at any depth, or the reassembled script — holds every one
// of the payload's markers: each indicator and each piece of command
// text (payloads.js), compared case-insensitively with runs of white space
// read as one space. Not a byte-exact match: a layer that reads
// `CreateObject("WScript.Shell").Run "powershell -nop -w hidden …"` gets
// back a payload whose text was `Set sh = CreateObject(…)` on two lines.
// "Pieces" is weaker: every marker is in some layer or was left plain in
// the file. A sample whose file already shows every marker is "plain" and
// is left out of both counts.
//
// No build needed: the decoders are loaded from src/ (the file list is
// the encoded worker bundle's, read from scripts/build/js_sources.py).

const fs = require('node:fs');
const path = require('node:path');

const REPO = path.resolve(__dirname, '..', '..');
const CORPUS = path.join(REPO, 'tests', 'deobf-depth');
const { loadModules } = require(path.join(REPO, 'tests', 'helpers', 'load-bundle.js'));
const { PAYLOADS } = require(path.join(CORPUS, 'payloads.js'));
const { TRANSFORMS, generate } = require(path.join(CORPUS, 'transforms.js'));

// ── Loading the analyser's decoder pass ─────────────────────────────────

function detectorFiles() {
  const py = fs.readFileSync(path.join(REPO, 'scripts', 'build', 'js_sources.py'), 'utf8');
  const m = /_DETECTOR_FILES\s*=\s*\[([\s\S]*?)\n\]/.exec(py);
  if (!m) throw new Error('deobf_depth: _DETECTOR_FILES not found in js_sources.py');
  return Array.from(m[1].matchAll(/'(src\/[^']+\.js)'/g)).map(x => x[1]);
}

function loadLoupe(opts) {
  const files = [
    'src/constants.js',
    'src/util/url-normalize.js',
    'src/ioc-extract.js',
    'src/util/cipher.js',
    'vendor/pako.min.js',
    'src/decompressor.js',
    ...detectorFiles(),
    'src/encoded-reassembler.js',
    'src/file-format.js',
    'src/text-shape.js',
    'src/renderer-registry.js',
  ];
  if (opts && opts.auto) files.push('src/scratch-ops.js', 'src/scratch-recipe.js');
  return loadModules(files, {
    expose: ['EncodedContentDetector', 'EncodedReassembler', 'RendererRegistry', 'lfNormalize',
      'PARSER_LIMITS', 'ScratchOps', 'ScratchRecipe', 'extractInterestingStringsCore',
      'ScriptEval', 'JsEval', 'VbsEval', 'PsEval', 'CmdEval', 'SecondHand'],
  });
}

// ── One sample ──────────────────────────────────────────────────────────

const norm = (s) => String(s || '').toLowerCase().replace(/\s+/g, ' ');

function bytesToText(b) {
  if (!(b instanceof Uint8Array) || !b.length) return '';
  let z = 0;
  const n = Math.min(b.length, 64);
  for (let i = 1; i < n; i += 2) if (b[i] === 0) z++;
  if (z > n / 4) return Buffer.from(b.buffer, b.byteOffset, b.length - (b.length & 1)).toString('utf16le');
  return Buffer.from(b.buffer, b.byteOffset, b.length).toString('utf8');
}

// Every decoded layer's text, depth first.
function layersOf(findings, out, depth) {
  for (const f of findings || []) {
    if (!f || depth > 24) continue;
    const t = (typeof f._deobfuscatedText === 'string' && f._deobfuscatedText) ? f._deobfuscatedText : bytesToText(f.decodedBytes);
    if (t) out.push({ text: t, technique: f.encoding || '', depth });
    layersOf(f.innerFindings, out, depth + 1);
  }
  return out;
}

function markersOf(p) {
  return (p.iocs || []).concat(p.commands || []);
}

async function analyse(L, sample) {
  const bytes = new Uint8Array(Buffer.from(sample.text, 'latin1').length === sample.text.length && !/[^\x00-\xff]/.test(sample.text)
    ? Buffer.from(sample.text, 'latin1') : Buffer.from(sample.text, 'utf8'));
  const R = L.RendererRegistry;
  const name = 'sample.' + sample.ext;
  let formatTag = 'plaintext';
  try {
    const ctx = R.makeContext({ name }, bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length));
    const hit = R.detect(ctx);
    const id = hit && hit.id ? hit.id : 'plaintext';
    formatTag = id === 'plaintext' ? (R._sniffScriptKind(ctx) || 'plaintext') : id;
  } catch (_) { /* detection is best-effort here, as on the page */ }
  const text = L.lfNormalize(sample.text);
  const det = new L.EncodedContentDetector();
  const t0 = process.hrtime.bigint();
  const findings = await det.scan(text, bytes, { fileType: sample.ext, formatTag });
  await Promise.all(findings.filter(f => f && f.rawCandidate && !f.decodedBytes).map(f => det.lazyDecode(f)));
  const layers = layersOf(findings.filter(f => f && !f._detectionOnly), [], 0);
  try {
    const recon = L.EncodedReassembler.build(text, findings, { mode: 'auto' });
    if (recon && recon.text && Array.isArray(recon.spans) && recon.spans.length >= 2) {
      let rt = recon.text;
      for (const s of [recon.sentinelOpen, recon.sentinelClose]) if (s) rt = rt.split(s).join('');
      layers.push({ text: rt, technique: 'reassembled', depth: 0 });
    }
  } catch (_) { /* no reassembly */ }
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  return { formatTag, layers, ms, count: findings.length };
}

async function autoLayers(L, sample) {
  const O = L.ScratchOps, Rc = L.ScratchRecipe;
  let value = O.text(sample.text);
  const out = [];
  for (let round = 0; round < 6; round++) {
    const a = await Rc.auto(value);
    if (!a.steps.length) break;
    const r = Rc.create(value);
    for (const s of a.steps) Rc.addStep(r, s.op, s.params, null, { scope: s.scope || null });
    const res = await Rc.run(r);
    const last = res[res.length - 1];
    if (!last || last.status !== 'ok') break;
    const t = O.asText(last.value);
    if (t === O.asText(value)) break;
    out.push({ text: t, technique: 'auto', depth: round });
    value = last.value;
  }
  return out;
}

function score(sample, input, layers) {
  const markers = markersOf(sample.payload).map(norm);
  const inp = norm(input);
  const plain = markers.every(m => inp.includes(m));
  const ln = layers.map(l => norm(l.text));
  const whole = ln.some(t => markers.every(m => t.includes(m)));
  const pieces = markers.every(m => inp.includes(m) || ln.some(t => t.includes(m)));
  const missing = markers.filter(m => !ln.some(t => t.includes(m)) && !inp.includes(m));
  return { plain, whole, pieces, missing };
}

// ── The corpus ──────────────────────────────────────────────────────────

function corpus(opts) {
  const out = [];
  const seeds = opts.seeds;
  for (const p of PAYLOADS) {
    if (opts.lang && p.lang !== opts.lang) continue;
    for (const technique of Object.keys(TRANSFORMS[p.lang])) {
      if (opts.technique && technique !== opts.technique) continue;
      for (let seed = 0; seed < seeds; seed++) {
        const g = generate(p, technique, seed);
        out.push({ id: p.lang + '/' + technique + '/' + p.name + '#' + seed, lang: p.lang, technique, tool: null, payload: p, text: g.text, ext: g.ext });
      }
    }
  }
  const manPath = path.join(CORPUS, 'samples', 'manifest.json');
  if (fs.existsSync(manPath)) {
    const man = JSON.parse(fs.readFileSync(manPath, 'utf8'));
    for (const s of man.samples) {
      if (opts.lang && s.lang !== opts.lang) continue;
      const technique = s.tool + ':' + s.technique;
      if (opts.technique && technique !== opts.technique) continue;
      if (opts.seeds < 2 && s.variant > 0) continue;
      const p = PAYLOADS.find(x => x.lang === s.payloadLang && x.name === s.payload);
      if (!p) throw new Error('deobf_depth: unknown payload ' + s.payloadLang + '/' + s.payload + ' in samples/manifest.json');
      const text = fs.readFileSync(path.join(CORPUS, 'samples', s.file), 'latin1');
      out.push({ id: s.lang + '/' + technique + '/' + s.payload + '#' + (s.variant || 0), lang: s.lang, technique, tool: s.tool, payload: p, text: Buffer.from(text, 'latin1').toString('utf8'), ext: path.extname(s.file).slice(1) });
    }
  }
  return out;
}

// ── The floor ───────────────────────────────────────────────────────────
// tests/deobf-depth/floor.json: for each language / technique, how many
// samples were got back when it was last recorded. The unit test fails
// when a count drops below it.

const FLOOR = path.join(CORPUS, 'floor.json');

function floorText(results) {
  const rows = summarise(results).sort((a, b) => a.lang.localeCompare(b.lang) || a.technique.localeCompare(b.technique));
  return '{\n' + rows.map(g => '  ' + JSON.stringify(g.lang + ' / ' + g.technique) + ': [' + g.whole + ', ' + g.n + ']').join(',\n') + '\n}\n';
}

// ── Running and reporting ───────────────────────────────────────────────

async function run(opts) {
  const L = loadLoupe(opts);
  const samples = corpus(opts);
  const results = [];
  for (const s of samples) {
    const a = await analyse(L, s);
    const sc = score(s, s.text, a.layers);
    const r = { id: s.id, lang: s.lang, technique: s.technique, tool: s.tool, formatTag: a.formatTag, ms: Math.round(a.ms), findings: a.count, ...sc };
    if (opts.auto) {
      const al = await autoLayers(L, s);
      r.auto = score(s, s.text, al).whole;
    }
    if (opts.keepLayers) r.layers = a.layers;
    results.push(r);
  }
  return results;
}

function summarise(results) {
  const by = new Map();
  for (const r of results) {
    const k = r.lang + '\u0000' + r.technique;
    if (!by.has(k)) by.set(k, { lang: r.lang, technique: r.technique, n: 0, plain: 0, whole: 0, pieces: 0, auto: 0, ms: 0 });
    const g = by.get(k);
    g.ms += r.ms;
    if (r.plain) { g.plain++; continue; }
    g.n++;
    if (r.whole) g.whole++;
    if (r.pieces) g.pieces++;
    if (r.auto) g.auto++;
  }
  return Array.from(by.values());
}

function langTotals(rows) {
  const by = new Map();
  for (const g of rows) {
    if (!by.has(g.lang)) by.set(g.lang, { lang: g.lang, n: 0, whole: 0, pieces: 0, auto: 0, plain: 0, techniques: 0, full: 0 });
    const t = by.get(g.lang);
    t.n += g.n; t.whole += g.whole; t.pieces += g.pieces; t.auto += g.auto; t.plain += g.plain; t.techniques++;
    if (g.n && g.whole === g.n) t.full++;
  }
  return Array.from(by.values());
}

function print(results, opts, before) {
  const rows = summarise(results);
  const prev = before ? new Map(summarise(before).map(g => [g.lang + '\u0000' + g.technique, g])) : null;
  const prevLang = before ? new Map(langTotals(summarise(before)).map(t => [t.lang, t])) : null;
  const pad = (s, n) => String(s).padEnd(n);
  const lpad = (s, n) => String(s).padStart(n);
  const out = [];
  out.push('Deobfuscation depth: a sample is "got back" when one decoded layer holds every indicator and command of its payload.');
  out.push('');
  out.push(pad('language', 12) + lpad('got back', 14) + lpad('pieces', 10) + (opts.auto ? lpad('auto', 10) : '') + lpad('techniques fully', 18) + (prevLang ? lpad('before', 14) : ''));
  for (const t of langTotals(rows)) {
    const b = prevLang && prevLang.get(t.lang);
    out.push(pad(t.lang, 12) + lpad(t.whole + ' of ' + t.n, 14) + lpad(t.pieces, 10) + (opts.auto ? lpad(t.auto, 10) : '') + lpad(t.full + ' of ' + t.techniques, 18)
      + (prevLang ? lpad(b ? b.whole + ' of ' + b.n : '-', 14) : ''));
  }
  const all = rows.reduce((a, g) => ({ n: a.n + g.n, whole: a.whole + g.whole }), { n: 0, whole: 0 });
  out.push(pad('all', 12) + lpad(all.whole + ' of ' + all.n, 14));
  out.push('');
  out.push(pad('language / technique', 44) + lpad('got back', 12) + lpad('pieces', 8) + (opts.auto ? lpad('auto', 8) : '') + lpad('ms', 8) + (prev ? lpad('before', 12) : ''));
  for (const g of rows.sort((a, b) => a.lang.localeCompare(b.lang) || a.technique.localeCompare(b.technique))) {
    const b = prev && prev.get(g.lang + '\u0000' + g.technique);
    const plain = g.plain ? ' (+' + g.plain + ' plain)' : '';
    out.push(pad(g.lang + ' / ' + g.technique, 44) + lpad(g.whole + ' of ' + g.n, 12) + lpad(g.pieces, 8) + (opts.auto ? lpad(g.auto, 8) : '') + lpad(Math.round(g.ms / Math.max(1, g.n + g.plain)), 8)
      + (prev ? lpad(b ? b.whole + ' of ' + b.n : '-', 12) : '') + plain);
  }
  if (opts.misses) {
    out.push('');
    out.push('Missed (markers no layer holds):');
    for (const r of results) if (!r.plain && !r.whole) out.push('  ' + r.id + ' [' + r.formatTag + '] ' + (r.missing.length ? 'missing ' + JSON.stringify(r.missing) : 'pieces only'));
  }
  return out.join('\n');
}

function parseArgs(argv) {
  const o = { seeds: 2, lang: null, technique: null, json: null, compare: null, misses: false, auto: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--seeds') o.seeds = Math.max(1, parseInt(argv[++i], 10) || 1);
    else if (a === '--lang') o.lang = argv[++i];
    else if (a === '--technique') o.technique = argv[++i];
    else if (a === '--json') o.json = argv[++i];
    else if (a === '--compare') o.compare = argv[++i];
    else if (a === '--misses') o.misses = true;
    else if (a === '--auto') o.auto = true;
    else if (a === '--write-floor') o.writeFloor = true;
    else if (a === '--help' || a === '-h') { o.help = true; }
    else throw new Error('deobf_depth: unknown argument ' + a);
  }
  return o;
}

if (require.main === module) {
  (async () => {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) {
      console.log(fs.readFileSync(__filename, 'utf8').split('\n').slice(2, 12).map(l => l.replace(/^\/\/ ?/, '')).join('\n'));
      return;
    }
    const t0 = Date.now();
    const results = await run(opts);
    const before = opts.compare ? JSON.parse(fs.readFileSync(opts.compare, 'utf8')).results : null;
    console.log(print(results, opts, before));
    console.log('\n' + results.length + ' samples in ' + ((Date.now() - t0) / 1000).toFixed(1) + ' s');
    if (opts.json) fs.writeFileSync(opts.json, JSON.stringify({ seeds: opts.seeds, results }, null, 1));
    if (opts.writeFloor) {
      if (opts.lang || opts.technique || opts.seeds !== 2) throw new Error('deobf_depth: --write-floor records the whole corpus at the default seeds');
      fs.writeFileSync(FLOOR, floorText(results));
      console.log('Floor written to ' + path.relative(REPO, FLOOR));
    }
  })().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
}

module.exports = { run, summarise, langTotals, loadLoupe, analyse, score, corpus, FLOOR };
