'use strict';
// yara-rules-reachable.test.js — every bundled rule can fire at all.
//
//  1. Each applies_to token resolves to a format tag Loupe produces (a
//     typo or a tag no renderer emits silently disables the rule).
//  2. With its magic bytes written and every string faked as matched (or,
//     failing that, the strings under `not` / `not N of (...)` removed),
//     the condition is true under a format tag the rule applies to.
//
// Conditions the faked data can't model (fixed offsets, header fields,
// byte-level loops) are listed in NOT_MODELLED; each has a fixture or
// unit test that exercises it for real.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const { YaraEngine: Y } = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });
const RULES_DIR = path.join(__dirname, '..', '..', 'src', 'rules');

const NOT_MODELLED = new Set([
  'ISO_IMG_Disk_Image',          // $iso at 32769 / 34817
  'ELF_Kernel_Module_Rootkit',   // uint16(16) == 1 (ET_REL)
  'DMG_UDIF_Disk_Image',         // $koly in the last 512 bytes
  'DMG_Contains_App_Launcher',
  'DMG_Contains_Hidden_App',
  'Office_OLE_Embedded_Object',  // not ($d at 0)
  'Embedded_PE_Header',          // MZ -> e_lfanew -> PE\0\0 loop
  'Embedded_ZIP_In_Non_Archive', // local-file-header field loop
  'PE_Embedded_PE',              // MZ -> e_lfanew -> PE\0\0 loop
  'MachO_Encrypted_Binary',      // LC_ENCRYPTION_INFO cryptid field
]);
const MAGIC_TAG = { 0x5A4D: 'pe', 0x464C457F: 'elf', 0xFEEDFACF: 'macho', 0xFEEDFACE: 'macho', 0xCAFEBABE: 'macho', 0xE011CFD0: 'doc', 0x04034B50: 'docx', 0x4B50: 'docx', 0x46445025: 'pdf', 0x74725C7B: 'rtf' };

function allRules() {
  const out = [];
  for (const f of fs.readdirSync(RULES_DIR).filter(n => n.endsWith('.yar')).sort()) {
    const parsed = Y.parseRules(fs.readFileSync(path.join(RULES_DIR, f), 'utf8'));
    for (const r of (parsed.rules || parsed)) out.push({ file: f, rule: r });
  }
  return out;
}

test('every applies_to token resolves to a format Loupe produces', () => {
  const bad = [];
  for (const { file, rule } of allRules()) {
    const ap = (rule.meta && rule.meta.applies_to) || '';
    for (const t of ap.split(/[\s,]+/).filter(Boolean)) {
      if (!Y._resolveAppliesToToken(t.replace(/^!/, '')).length) bad.push(`${file} ${rule.name}: "${t}"`);
    }
  }
  assert.deepEqual(bad, []);
});

test('every condition can be satisfied', () => {
  const bad = [];
  for (const { file, rule: r } of allRules()) {
    if (NOT_MODELLED.has(r.name)) continue;
    const ap = (r.meta && r.meta.applies_to) || '';
    const cond = r.condition;
    const bytes = new Uint8Array(8192);
    const dv = new DataView(bytes.buffer);
    let tag = null;
    const mg = cond.match(/uint(16|32)(be)?\(0\)\s*==\s*(0x[0-9a-f]+|\d+)/i);
    if (mg) {
      const v = Number(mg[3]);
      if (mg[1] === '16') dv.setUint16(0, v, !mg[2]); else dv.setUint32(0, v >>> 0, !mg[2]);
      tag = MAGIC_TAG[v] || null;
    }
    const pos = ap.split(/[\s,]+/).filter(t => t && !t.startsWith('!'));
    if (pos.length && (!tag || !Y._matchesAppliesTo(ap, tag))) {
      const cands = Y._resolveAppliesToToken(pos[0]);
      tag = cands.find(t => Y._matchesAppliesTo(ap, t)) || cands[0];
    }
    tag = tag || 'plaintext';
    if (ap && !Y._matchesAppliesTo(ap, tag)) { bad.push(`${file} ${r.name}: no tag satisfies applies_to`); continue; }
    const at0 = new Set((cond.match(/\$\w+\s+at\s+0\b/g) || []).map(s => s.split(/\s/)[0].toLowerCase()));
    for (const s of r.strings) if (at0.has(s.id.toLowerCase()) && s.type === 'text') bytes.set(Buffer.from(s.pattern, 'latin1').subarray(0, 64), 0);
    const fake = ids => {
      const sm = {};
      for (const s of r.strings) {
        sm[s.id] = ids.has(s.id) ? Array.from({ length: 60 }, (_, i) => ({ offset: at0.has(s.id.toLowerCase()) && i === 0 ? 0 : 1024 + i * 16, length: 4 })) : [];
      }
      return sm;
    };
    const ids = new Set(r.strings.map(s => s.id));
    let ok = Y._evalCondition(cond, fake(ids), r.strings, bytes, { formatTag: tag });
    if (!ok) {
      const negated = new Set((cond.match(/not\s+\$\w+/gi) || []).map(s => s.split(/\s+/)[1]));
      // `not any of ($tool*)` / `not 2 of ($tbl*, $x)`: drop the whole set.
      for (const m of cond.matchAll(/not\s+(?:any|all|\d+)\s+of\s+\(([^)]*)\)/gi)) {
        for (const ref of m[1].split(',').map(t => t.trim()).filter(Boolean)) {
          const prefix = ref.replace(/\*$/, '');
          for (const id of ids) if (ref.endsWith('*') ? id.startsWith(prefix) : id === ref) negated.add(id);
        }
      }
      ok = Y._evalCondition(cond, fake(new Set([...ids].filter(id => !negated.has(id)))), r.strings, bytes, { formatTag: tag });
    }
    if (!ok) bad.push(`${file} ${r.name}`);
  }
  assert.deepEqual(bad, []);
});
