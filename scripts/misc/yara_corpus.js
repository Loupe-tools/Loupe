#!/usr/bin/env node
'use strict';
// yara_corpus.js — run the bundled YARA rules over a corpus of files and
// report which rules fire, so a rule's false-positive rate on benign
// software can be measured before it ships.
//
// Usage:
//   node scripts/misc/yara_corpus.js <list.txt> [--min medium] [--rule Name]
//                                    [--tag pe] [--out hits.jsonl]
//
// `list.txt` holds one file path per line. PE / ELF / Mach-O files are
// tagged by magic; everything else is scanned with `--tag` (default
// `plaintext`). Rules at or above `--min` severity are listed, most
// severe first, with the files and strings behind each. `--rule` prints
// every hit of one rule instead.
//
// This scans the raw file once, as the top-level auto-scan does. It does
// not scan decoded layers or augmented buffers.

const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../../tests/helpers/load-bundle.js');

const SEVS = ['info', 'low', 'medium', 'high', 'critical'];
const RULES_DIR = path.join(__dirname, '..', '..', 'src', 'rules');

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
  const flag = (name) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : null;
  };
  const flagValues = new Set(['--min', '--rule', '--tag', '--out'].map(flag).filter(Boolean));
  const listPath = args.find(a => !a.startsWith('--') && !flagValues.has(a));
  if (!listPath) {
    console.error('usage: yara_corpus.js <list.txt> [--min <severity>] [--rule <name>] [--tag <formatTag>] [--out hits.jsonl]');
    process.exit(2);
  }
  const min = SEVS.indexOf(flag('--min') || 'medium');
  const onlyRule = flag('--rule');
  const defaultTag = flag('--tag') || 'plaintext';
  const outPath = flag('--out');

  const { YaraEngine } = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });
  const source = fs.readdirSync(RULES_DIR).filter(f => f.endsWith('.yar')).sort()
    .map(f => fs.readFileSync(path.join(RULES_DIR, f), 'utf8')).join('\n');
  const parsed = YaraEngine.parseRules(source);
  const rules = parsed.rules || parsed;

  const files = fs.readFileSync(listPath, 'utf8').split('\n').map(s => s.trim()).filter(Boolean);
  const byRule = new Map();
  const worst = { info: 0, low: 0, medium: 0, high: 0, critical: 0, none: 0 };
  const out = outPath ? fs.openSync(outPath, 'w') : null;
  let scanned = 0;
  const t0 = Date.now();

  for (const f of files) {
    let buf;
    try { buf = fs.readFileSync(f); } catch (_) { continue; }
    const formatTag = formatOf(buf) || defaultTag;
    const hits = YaraEngine.scan(new Uint8Array(buf.buffer, buf.byteOffset, buf.length), rules, { context: { formatTag } });
    scanned++;
    let top = -1;
    const row = { f, formatTag, rules: [] };
    for (const h of hits) {
      const sev = String((h.meta && h.meta.severity) || 'info').toLowerCase();
      const strings = (h.matches || []).map(m => `${m.id}=${JSON.stringify(String(m.value)).slice(0, 60)}×${(m.matches || []).length}`);
      top = Math.max(top, SEVS.indexOf(sev));
      row.rules.push({ rule: h.ruleName, sev, strings });
      let agg = byRule.get(h.ruleName);
      if (!agg) byRule.set(h.ruleName, agg = { sev, hits: [] });
      agg.hits.push({ f, strings });
    }
    worst[top < 0 ? 'none' : SEVS[top]]++;
    if (out) fs.writeSync(out, JSON.stringify(row) + '\n');
  }
  if (out) fs.closeSync(out);

  console.log(`${scanned} files, ${rules.length} rules, ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  console.log('worst YARA severity per file:', JSON.stringify(worst));

  if (onlyRule) {
    const agg = byRule.get(onlyRule);
    if (!agg) { console.log(`${onlyRule}: no hits`); return; }
    console.log(`${onlyRule} (${agg.sev}): ${agg.hits.length} file(s)`);
    for (const h of agg.hits) console.log(`  ${h.f}\n      ${h.strings.join('  ')}`);
    return;
  }
  const rows = [...byRule.entries()]
    .filter(([, a]) => SEVS.indexOf(a.sev) >= min)
    .sort((a, b) => SEVS.indexOf(b[1].sev) - SEVS.indexOf(a[1].sev) || b[1].hits.length - a[1].hits.length);
  for (const [name, a] of rows) {
    const pct = (100 * a.hits.length / scanned).toFixed(1);
    console.log(`${a.sev.padEnd(9)}${String(a.hits.length).padStart(5)}  ${pct.padStart(5)}%  ${name}`);
    for (const h of a.hits.slice(0, 3)) console.log(`      ${path.basename(h.f)}: ${h.strings.slice(0, 5).join('  ')}`);
  }
}

main();
