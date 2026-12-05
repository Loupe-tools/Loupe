#!/usr/bin/env node
'use strict';
// deobf_depth_samples.js — regenerate tests/deobf-depth/samples/: the
// payloads of tests/deobf-depth/payloads.js run through real public
// obfuscators, for the deobfuscation-depth measure
// (scripts/misc/deobf_depth.js).
//
//   node scripts/misc/deobf_depth_samples.js --tools ~/tools/loupe/deobf
//
// The tools are not part of Loupe and are not needed to run the measure:
// their outputs are checked in. `--tools DIR` holds them, laid out as
//
//   DIR/pwsh/pwsh                       PowerShell 7 (Linux build)
//   DIR/Invoke-Obfuscation/             github.com/danielbohannon/Invoke-Obfuscation
//   DIR/Invoke-DOSfuscation/            github.com/danielbohannon/Invoke-DOSfuscation
//   DIR/Bashfuscator/                   github.com/Bashfuscator/Bashfuscator
//   DIR/macro_pack/                     github.com/sevagas/macro_pack (community)
//   DIR/venv/bin/python                 a Python with Bashfuscator's and
//                                       macro_pack's dependencies
//   DIR/node_modules/                   npm: javascript-obfuscator, jsfuck
//
// The tools are random: every run writes different samples. Only the
// inert payloads go in; nothing produced is run.

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync } = require('node:child_process');

const REPO = path.resolve(__dirname, '..', '..');
const OUT = path.join(REPO, 'tests', 'deobf-depth', 'samples');
const { PAYLOADS } = require(path.join(REPO, 'tests', 'deobf-depth', 'payloads.js'));

const VARIANTS = 2;

function arg(name) {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : null;
}

const TOOLS = path.resolve((arg('--tools') || path.join(os.homedir(), 'tools', 'loupe', 'deobf')).replace(/^~/, os.homedir()));
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'deobf-samples-'));
const samples = [];

function save(lang, tool, technique, payload, variant, text, ext) {
  const dir = path.join(OUT, lang);
  fs.mkdirSync(dir, { recursive: true });
  const file = lang + '/' + tool + '-' + technique + '-' + payload.name + '-' + variant + '.' + ext;
  fs.writeFileSync(path.join(OUT, file), text);
  samples.push({ file, lang, tool, technique, payloadLang: payload.lang, payload: payload.name, variant });
}

const ofLang = (lang) => PAYLOADS.filter(p => p.lang === lang);

// ── PowerShell: Invoke-Obfuscation ──────────────────────────────────────

function invokeObfuscation() {
  const io = path.join(TOOLS, 'Invoke-Obfuscation', 'Invoke-Obfuscation.psd1');
  const steps = {
    'token-string': '$s = Out-ObfuscatedTokenCommand -ScriptBlock $sb -TokenTypeToObfuscate String -ObfuscationLevel 2',
    'token-command': '$s = Out-ObfuscatedTokenCommand -ScriptBlock $sb -TokenTypeToObfuscate Command -ObfuscationLevel 3',
    'token-all': '$s = $sb.ToString(); foreach ($t in @(@("String",2),@("Member",3),@("CommandArgument",4),@("Command",3),@("Variable",1),@("Type",2))) { $s = Out-ObfuscatedTokenCommand -ScriptBlock ([ScriptBlock]::Create($s)) -TokenTypeToObfuscate $t[0] -ObfuscationLevel $t[1] }',
    'string-concat': '$s = Out-ObfuscatedStringCommand -ScriptBlock $sb 1',
    'string-reorder': '$s = Out-ObfuscatedStringCommand -ScriptBlock $sb 2',
    'string-reverse': '$s = Out-ObfuscatedStringCommand -ScriptBlock $sb 3',
    'encoding-ascii': '$s = Out-EncodedAsciiCommand -ScriptBlock $sb -PassThru',
    'encoding-hex': '$s = Out-EncodedHexCommand -ScriptBlock $sb -PassThru',
    'encoding-octal': '$s = Out-EncodedOctalCommand -ScriptBlock $sb -PassThru',
    'encoding-binary': '$s = Out-EncodedBinaryCommand -ScriptBlock $sb -PassThru',
    'encoding-securestring': '$s = Out-SecureStringCommand -ScriptBlock $sb -PassThru',
    'encoding-bxor': '$s = Out-EncodedBXORCommand -ScriptBlock $sb -PassThru',
    'encoding-specialchar': '$s = Out-EncodedSpecialCharOnlyCommand -ScriptBlock $sb -PassThru',
    'encoding-whitespace': '$s = Out-EncodedWhitespaceCommand -ScriptBlock $sb -PassThru',
    'compress': '$s = Out-CompressedCommand -ScriptBlock $sb -PassThru',
    'launcher-cmd': '$s = Out-PowerShellLauncher -ScriptBlock ([ScriptBlock]::Create((Out-EncodedAsciiCommand -ScriptBlock $sb -PassThru))) -LaunchType 2 -NoProfile -WindowStyle Hidden',
    'launcher-var': '$s = Out-PowerShellLauncher -ScriptBlock $sb -LaunchType 5 -NoProfile',
    'launcher-mshta': '$s = Out-PowerShellLauncher -ScriptBlock $sb -LaunchType 12 -NoProfile',
  };
  const lines = ['$ErrorActionPreference = "Stop"', 'Import-Module "' + io + '"', '$out = @()'];
  const jobs = [];
  for (const p of ofLang('ps')) {
    for (const [tech, step] of Object.entries(steps)) {
      for (let v = 0; v < VARIANTS; v++) {
        const i = jobs.length;
        jobs.push({ p, tech, v });
        lines.push('$sb = [ScriptBlock]::Create(' + "'" + p.text.replace(/'/g, "''") + "'" + ')');
        lines.push('try { ' + step + '; $out += [pscustomobject]@{ i = ' + i + '; s = [string]$s } } catch { $out += [pscustomobject]@{ i = ' + i + '; e = $_.ToString() } }');
      }
    }
  }
  lines.push('$out | ConvertTo-Json -Depth 3 | Set-Content -Encoding utf8 "' + path.join(TMP, 'io.json') + '"');
  fs.writeFileSync(path.join(TMP, 'io.ps1'), lines.join('\n'));
  execFileSync(path.join(TOOLS, 'pwsh', 'pwsh'), ['-NoProfile', '-NonInteractive', '-File', path.join(TMP, 'io.ps1')], { stdio: 'inherit', timeout: 1800 * 1000 });
  for (const r of JSON.parse(fs.readFileSync(path.join(TMP, 'io.json'), 'utf8').replace(/^\uFEFF/, ''))) {
    const j = jobs[r.i];
    if (r.e || !r.s) { console.warn('Invoke-Obfuscation ' + j.tech + ' ' + j.p.name + ': ' + (r.e || 'no output')); continue; }
    save('ps', 'invoke-obfuscation', j.tech, j.p, j.v, r.s.trim() + '\n', 'ps1');
  }
}

// ── cmd.exe: Invoke-DOSfuscation ────────────────────────────────────────

function invokeDosfuscation() {
  const mod = path.join(TOOLS, 'Invoke-DOSfuscation', 'Invoke-DOSfuscation.psd1');
  const steps = {
    concat: 'Out-DosConcatenatedCommand -Command $c -ObfuscationLevel 2',
    reversed: 'Out-DosReversedCommand -Command $c -ObfuscationLevel 2',
    forcode: 'Out-DosFORcodedCommand -Command $c -ObfuscationLevel 2',
    fincode: 'Out-DosFINcodedCommand -Command $c -ObfuscationLevel 2',
    'concat-1': 'Out-DosConcatenatedCommand -Command $c -ObfuscationLevel 1',
    'fincode-1': 'Out-DosFINcodedCommand -Command $c -ObfuscationLevel 1',
  };
  const lines = ['$ErrorActionPreference = "Stop"', 'Import-Module "' + mod + '"', '$out = @()'];
  const jobs = [];
  for (const p of ofLang('cmd')) {
    for (const [tech, step] of Object.entries(steps)) {
      for (let v = 0; v < VARIANTS; v++) {
        const i = jobs.length;
        jobs.push({ p, tech, v });
        lines.push("$c = '" + p.text.replace(/'/g, "''") + "'");
        lines.push('try { $s = ' + step + '; $out += [pscustomobject]@{ i = ' + i + '; s = [string]$s } } catch { $out += [pscustomobject]@{ i = ' + i + '; e = $_.ToString() } }');
      }
    }
  }
  lines.push('$out | ConvertTo-Json -Depth 3 | Set-Content -Encoding utf8 "' + path.join(TMP, 'dos.json') + '"');
  fs.writeFileSync(path.join(TMP, 'dos.ps1'), lines.join('\n'));
  execFileSync(path.join(TOOLS, 'pwsh', 'pwsh'), ['-NoProfile', '-NonInteractive', '-File', path.join(TMP, 'dos.ps1')], { stdio: 'inherit', timeout: 1800 * 1000 });
  for (const r of JSON.parse(fs.readFileSync(path.join(TMP, 'dos.json'), 'utf8').replace(/^\uFEFF/, ''))) {
    const j = jobs[r.i];
    if (r.e || !r.s) { console.warn('Invoke-DOSfuscation ' + j.tech + ' ' + j.p.name + ': ' + (r.e || 'no output')); continue; }
    save('cmd', 'invoke-dosfuscation', j.tech, j.p, j.v, r.s.trim() + '\n', 'bat');
  }
}

// ── Bash: Bashfuscator ──────────────────────────────────────────────────

function bashfuscator() {
  const dir = path.join(TOOLS, 'Bashfuscator');
  const py = path.join(TOOLS, 'venv', 'bin', 'python');
  const mutators = {
    reverse: 'command/reverse', 'case-swapper': 'command/case_swapper', forcode: 'token/forcode',
    'special-char-only': 'token/special_char_only', 'hex-hash': 'string/hex_hash', base64: 'encode/base64',
    'xor-non-null': 'encode/xor_non_null', gzip: 'compress/gzip', bzip2: 'compress/bzip2',
  };
  for (const p of ofLang('bash')) {
    for (const [tech, m] of Object.entries(mutators)) {
      // These two write tens of kilobytes for a line: one variant.
      const variants = /hex-hash|special-char-only/.test(tech) ? 1 : VARIANTS;
      for (let v = 0; v < variants; v++) {
        let s;
        try {
          s = execFileSync(py, ['-W', 'ignore', 'bashfuscator/bin/bashfuscator', '-q', '-c', p.text, '--choose-mutators', m], { cwd: dir, env: Object.assign({}, process.env, { PYTHONPATH: dir }), timeout: 120 * 1000 }).toString();
        } catch (e) { console.warn('Bashfuscator ' + tech + ' ' + p.name + ': ' + e.message.split('\n')[0]); continue; }
        save('bash', 'bashfuscator', tech, p, v, '#!/bin/bash\n' + s.trim() + '\n', 'sh');
      }
    }
  }
}

// ── VBA / VBScript: macro_pack ──────────────────────────────────────────

function macroPack() {
  const src = path.join(TOOLS, 'macro_pack', 'src');
  const py = path.join(TOOLS, 'venv', 'bin', 'python');
  const run = (input, output, start) => {
    // macro_pack writes the helper module (the string decoder) next to
    // the output, under a random name.
    const helpers = () => fs.readdirSync(TMP).filter(f => /\.vba$/.test(f) && f !== 'in.vba' && f !== 'out.vba');
    for (const f of helpers()) fs.unlinkSync(path.join(TMP, f));
    fs.rmSync(output, { force: true });
    fs.writeFileSync(path.join(TMP, 'in.vba'), input);
    execFileSync(py, ['-W', 'ignore', 'macro_pack.py', '-f', path.join(TMP, 'in.vba'), '-o', '-G', output, '-q'].concat(start ? ['--start-function=' + start] : []), { cwd: src, timeout: 120 * 1000, stdio: ['ignore', 'ignore', 'inherit'] });
    const extra = helpers().map(f => fs.readFileSync(path.join(TMP, f), 'utf8'));
    return { main: fs.readFileSync(output, 'utf8'), extra };
  };
  for (const p of ofLang('vba')) {
    for (let v = 0; v < VARIANTS; v++) {
      try {
        const r = run(p.text + '\n', path.join(TMP, 'out.vba'));
        const mods = [r.main].concat(r.extra.filter(x => x !== r.main));
        const text = mods.map((m, i) => 'Attribute VB_Name = "Module' + (i + 1) + '"\n' + m.trim() + '\n').join('\n');
        save('vba', 'macro_pack', 'obfuscate', p, v, text, 'bas');
      } catch (e) { console.warn('macro_pack vba ' + p.name + ': ' + e.message.split('\n')[0]); }
    }
  }
  // The VBScript output: the macro converted and obfuscated, run by a
  // call at the bottom.
  for (const p of ofLang('vbs')) {
    for (let v = 0; v < VARIANTS; v++) {
      try {
        const r = run('Sub Main()\n' + p.text + '\nEnd Sub\n', path.join(TMP, 'out.vbs'), 'Main');
        save('vbs', 'macro_pack', 'obfuscate', p, v, r.main, 'vbs');
      } catch (e) { console.warn('macro_pack vbs ' + p.name + ': ' + e.message.split('\n')[0]); }
    }
  }
}

// ── JavaScript / JScript: javascript-obfuscator, JSFuck ─────────────────

function jsTools() {
  const JO = require(path.join(TOOLS, 'node_modules', 'javascript-obfuscator'));
  const presets = {
    'default': { compact: true, stringArray: true },
    'string-array-base64': { compact: true, stringArray: true, stringArrayEncoding: ['base64'], stringArrayThreshold: 1, splitStrings: true, splitStringsChunkLength: 5 },
    'string-array-rc4': { compact: true, stringArray: true, stringArrayEncoding: ['rc4'], stringArrayThreshold: 1, stringArrayRotate: true, stringArrayShuffle: true },
    'control-flow': { compact: true, controlFlowFlattening: true, controlFlowFlatteningThreshold: 1, stringArray: true, stringArrayThreshold: 1, deadCodeInjection: true, deadCodeInjectionThreshold: 0.5 },
    'unicode-escape': { compact: true, stringArray: false, unicodeEscapeSequence: true, transformObjectKeys: true },
    // The medium preset: self-defending code that checks its own text with
    // regular expressions before the string table decodes.
    'self-defending': { optionsPreset: 'medium-obfuscation' },
  };
  for (const lang of ['js', 'jscript']) {
    for (const p of ofLang(lang)) {
      for (const [tech, o] of Object.entries(presets)) {
        for (let v = 0; v < VARIANTS; v++) {
          const out = JO.obfuscate(p.text, Object.assign({ seed: 1000 + v * 7 + p.name.length, target: 'browser' }, o)).getObfuscatedCode();
          save(lang, 'javascript-obfuscator', tech, p, v, out + '\n', 'js');
        }
      }
    }
  }
  const JSFuck = require(path.join(TOOLS, 'node_modules', 'jsfuck')).JSFuck;
  // JSFuck output is large (tens of kilobytes for a line); one sample.
  const short = ofLang('js').find(p => p.name === 'redirect');
  save('js', 'jsfuck', 'eval', short, 0, JSFuck.encode(short.text, true) + '\n', 'js');
}

// ── Main ────────────────────────────────────────────────────────────────

function main() {
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(OUT, { recursive: true });
  const which = (arg('--only') || 'ps,cmd,bash,vb,js').split(',');
  if (which.includes('ps')) invokeObfuscation();
  if (which.includes('cmd')) invokeDosfuscation();
  if (which.includes('bash')) bashfuscator();
  if (which.includes('vb')) macroPack();
  if (which.includes('js')) jsTools();
  samples.sort((a, b) => a.file.localeCompare(b.file));
  fs.writeFileSync(path.join(OUT, 'manifest.json'), '{"samples": [\n' + samples.map(x => JSON.stringify(x)).join(',\n') + '\n]}\n');
  fs.rmSync(TMP, { recursive: true, force: true });
  console.log(samples.length + ' samples written to ' + path.relative(REPO, OUT));
}

main();
