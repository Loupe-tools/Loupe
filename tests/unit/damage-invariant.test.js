'use strict';
// damage-invariant.test.js — a damaged file never reads cleaner than the
// whole one unless Loupe says it could not read all of it.
//
// For every binary fixture in examples/ (text has no structure that says
// it was cut: a shorter script is another script), through the Node build
// (detection, the analysers, YARA, the contents scan and the verdict):
//
//   cut short   at 30 %, 70 % and 97 % of its length and one byte short,
//               the verdict is at least the whole file's, or the report
//               says the analysis is incomplete (a node with
//               `analysis.status: incomplete`) or names the damage (a ZIP
//               readers' finding at medium or above).
//   one bit     three single-bit flips at offsets drawn from a generator
//               seeded by the fixture's path: a file rated medium or above
//               never comes out "low" without saying so. (A flip may
//               change what the file says, a script's command or an
//               import's name, and a lower tier can be right; going
//               silently clean is not.)
//
// The whole file's tier is the Node build's own. Fixtures that take
// seconds to analyse get one cut and no flips, and their whole tier is the
// one tests/fixtures/node-parity.jsonl records (kept honest by
// node-parity.test.js), so the whole test stays near a minute.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const REPO = path.resolve(__dirname, '..', '..');
const BUNDLE = path.join(REPO, 'dist', 'loupe-mcp.js');
const PARITY = path.join(REPO, 'tests', 'fixtures', 'node-parity.jsonl');
const RANK = { low: 1, medium: 2, high: 3, critical: 4 };

const CUTS = [0.3, 0.7, 0.97];
const FLIPS = 3;
// Fixtures whose analysis takes seconds (a 9 MB extension, a 4 MB one).
const HEAVY_BYTES = 1024 * 1024;
// Fixtures where a cut cannot be told from a whole file, and why.
const NO_STRUCTURE = new Map([
  ['examples/macos-scripts/example.scpt', 'a synthetic stand-in for a compiled script (FasTX): nothing in it says where it ends'],
]);

function rng(seed) {
  let s = seed >>> 0 || 1;
  return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
}
function hash(str) {
  let h = 2166136261;
  for (const c of str) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
  return h;
}

function fixtures() {
  const tiers = new Map(fs.readFileSync(PARITY, 'utf8').split('\n').filter(Boolean)
    .map(JSON.parse).filter(r => !r.timeline).map(r => [r.path, r.tier]));
  const out = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) { walk(p); continue; }
      const rel = path.relative(REPO, p).split(path.sep).join('/');
      const fd = fs.openSync(p, 'r');
      const head = Buffer.alloc(8192);
      const n = fs.readSync(fd, head, 0, head.length, 0);
      fs.closeSync(fd);
      if (!head.subarray(0, n).includes(0)) continue;
      if (!tiers.has(rel)) continue;
      out.push({ rel, tier: tiers.get(rel) });
    }
  };
  walk(path.join(REPO, 'examples'));
  return out;
}

let L, an, tmp, roots;
test.before(() => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  L = require(BUNDLE);
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-damage-'));
  roots = L.LoupeFiles.makeRoots([tmp]);
  an = L.LoupeAnalyser.create({ timeoutMs: 60000, memoryMb: 768 });
});
test.after(async () => {
  if (an) await an.close();
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
});

let seq = 0;
async function analyse(bytes, name) {
  const file = path.join(tmp, `${++seq}-${name}`);
  fs.writeFileSync(file, bytes);
  try {
    const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots });
    if (entry.timeline) return { timeline: true };
    const root = entry.report.root;
    // Does the report say it could not read everything, or name damage?
    let said = false;
    const walk = (node) => {
      if (node.analysis && node.analysis.status === 'incomplete') said = true;
      for (const d of node.detections || []) {
        if (d.category === 'incomplete') said = true;
        if (d.note === 'how ZIP readers see this file' && RANK[d.severity] >= RANK.medium) said = true;
      }
      (node.children || []).forEach(walk);
    };
    walk(root);
    return {
      tier: root.severity, said,
      why: ((root.verdict && root.verdict.drivers) || []).slice(0, 3).map(d => `${d.severity} ${d.source}: ${d.label}`).join(' | '),
    };
  } finally {
    fs.rmSync(file, { force: true });
  }
}

test('every binary fixture, cut short or bit-flipped, keeps its verdict or says it could not read it all', async () => {
  const list = fixtures();
  assert.ok(list.length >= 80, `only ${list.length} binary fixtures found`);
  const bad = [];
  let cases = 0;
  for (const fx of list) {
    const rel = fx.rel;
    let tier = fx.tier;
    const src = fs.readFileSync(path.join(REPO, rel));
    const name = path.basename(rel);
    const heavy = src.length > HEAVY_BYTES;
    if (!heavy) {
      const w = await analyse(src, name);
      if (w.timeline) continue;
      tier = w.tier;
    }
    const cuts = heavy ? [0.7] : CUTS.concat([-1]);
    if (!NO_STRUCTURE.has(rel)) {
      for (const c of cuts) {
        const n = c < 0 ? src.length - 1 : Math.floor(src.length * c);
        if (n <= 0 || n >= src.length) continue;
        const r = await analyse(src.subarray(0, n), name);
        cases++;
        if (r.timeline) continue;
        if (RANK[r.tier] < RANK[tier] && !r.said) bad.push(`${rel} cut to ${n} of ${src.length} bytes: ${tier} → ${r.tier}, and nothing says it was not read in full (${r.why})`);
      }
    }
    if (heavy) continue;
    const R = rng(hash(rel));
    for (let k = 0; k < FLIPS; k++) {
      const at = Math.floor(R() * src.length);
      const bit = Math.floor(R() * 8);
      const b = Buffer.from(src);
      b[at] ^= 1 << bit;
      const r = await analyse(b, name);
      cases++;
      if (r.timeline) continue;
      if (RANK[tier] >= RANK.medium && r.tier === 'low' && !r.said) bad.push(`${rel} with bit ${bit} of byte ${at} flipped: ${tier} → low, and nothing says it is damaged`);
    }
  }
  assert.ok(cases >= 400, `only ${cases} cases ran`);
  assert.deepEqual(bad, []);
});
