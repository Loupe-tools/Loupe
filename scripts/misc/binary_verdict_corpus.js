#!/usr/bin/env node
'use strict';
// binary_verdict_corpus.js — measure the PE / ELF / Mach-O renderer risk tier
// over a corpus of files.
//
// The native-binary tier is derived from renderer-side evidence
// (`BinaryClass.tierFromEvidence`), so it can be measured without a browser:
// this loads the same `src/` modules the fuzz targets use and calls
// `analyzeForSecurity` on every listed file. YARA escalation is not included.
//
// Usage:
//   node scripts/misc/binary_verdict_corpus.js <list.txt> [--out rows.jsonl]
//                                              [--show high|medium|critical]
//
// `list.txt` holds one file path per line. Non-binaries are skipped.
// Prints the tier distribution per format and the reasons behind every
// medium-or-higher verdict, most frequent first.

const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../../tests/helpers/load-bundle.js');

const MODULES = [
  'src/constants.js',
  'src/hashes.js',
  'src/mitre.js',
  'src/trusted-cas.js',
  'src/binary-reader.js',
  'src/renderer-helpers.js',
  'src/binary-class.js',
  'src/capabilities.js',
  'src/binary-overlay.js',
  'src/binary-strings.js',
  'src/binary-exports.js',
  'src/renderers/x509-renderer.js',
  'src/util/bytes.js',
  'src/renderers/go-binary.js',
  'src/renderers/pe-renderer.js',
  'src/renderers/elf-renderer.js',
  'src/renderers/macho-renderer.js',
];
const TIERS = ['low', 'medium', 'high', 'critical'];

function formatOf(buf) {
  if (buf.length < 4) return null;
  if (buf[0] === 0x4D && buf[1] === 0x5A) return 'pe';
  if (buf[0] === 0x7F && buf[1] === 0x45 && buf[2] === 0x4C && buf[3] === 0x46) return 'elf';
  const m = buf.readUInt32BE(0);
  if (m === 0xFEEDFACE || m === 0xFEEDFACF || m === 0xCEFAEDFE || m === 0xCFFAEDFE
      || m === 0xCAFEBABE || m === 0xBEBAFECA) return 'macho';
  return null;
}

function main() {
  const args = process.argv.slice(2);
  const listPath = args.find(a => !a.startsWith('--'));
  if (!listPath) {
    console.error('usage: binary_verdict_corpus.js <list.txt> [--out rows.jsonl] [--show <tier>]');
    process.exit(2);
  }
  const flag = (name) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : null;
  };
  const outPath = flag('--out');
  const show = flag('--show');

  const ctx = loadModules(MODULES, {
    expose: ['PeRenderer', 'ElfRenderer', 'MachoRenderer'],
  });
  const classes = { pe: ctx.PeRenderer, elf: ctx.ElfRenderer, macho: ctx.MachoRenderer };

  const files = fs.readFileSync(listPath, 'utf8').split('\n').filter(Boolean);
  const rows = [];
  for (const f of files) {
    let buf;
    try { buf = fs.readFileSync(f); } catch (e) { rows.push({ f, err: String(e.message) }); continue; }
    const fmt = formatOf(buf);
    if (!fmt) continue;
    const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    let findings;
    try {
      findings = new classes[fmt]().analyzeForSecurity(ab, path.basename(f));
    } catch (e) {
      rows.push({ f, fmt, err: String(e && e.message) });
      continue;
    }
    rows.push({
      f, fmt,
      risk: findings.risk,
      score: findings.riskScore,
      reasons: (findings.riskReasons || []).map(r => ({
        label: r.label, severity: r.severity, category: r.category,
      })),
      cls: findings.metadata && findings.metadata['Binary Class'],
    });
  }
  if (outPath) fs.writeFileSync(outPath, rows.map(r => JSON.stringify(r)).join('\n') + '\n');

  for (const fmt of ['pe', 'elf', 'macho']) {
    const rs = rows.filter(r => r.fmt === fmt && !r.err);
    if (!rs.length) continue;
    const dist = TIERS.map(t => {
      const n = rs.filter(r => r.risk === t).length;
      return `${t} ${n} (${(100 * n / rs.length).toFixed(1)}%)`;
    });
    console.log(`${fmt}  n=${rs.length}  ${dist.join('  ')}`);
    const counts = new Map();
    for (const r of rs) {
      if (r.risk === 'low') continue;
      const seen = new Set();
      for (const x of r.reasons) {
        if (x.severity !== 'high' && x.severity !== 'critical' && x.severity !== 'medium') continue;
        const key = `${x.severity} ${x.category}: ${x.label.replace(/"[^"]*"|\d[\d,.]*/g, '…').slice(0, 70)}`;
        if (seen.has(key)) continue;
        seen.add(key);
        counts.set(key, (counts.get(key) || 0) + 1);
      }
    }
    const top = [...counts.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    for (const [k, n] of top.slice(0, 40)) console.log(`  ${String(n).padStart(4)}  ${k}`);
    if (show) {
      for (const r of rs.filter(x => x.risk === show)) {
        console.log(`  [${show}] ${r.f}  (${r.cls || ''})`);
        for (const x of r.reasons) {
          if (x.severity === 'low' || x.severity === 'info') continue;
          console.log(`      ${x.severity} ${x.category}: ${x.label.slice(0, 110)}`);
        }
      }
    }
  }
  const errs = rows.filter(r => r.err);
  if (errs.length) console.log(`errors: ${errs.length}`, errs.slice(0, 5));
}

main();
