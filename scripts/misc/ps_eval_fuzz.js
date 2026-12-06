#!/usr/bin/env node
'use strict';
// ps_eval_fuzz.js — differential fuzzing of the PowerShell evaluator
// (PsEval, src/decoders/ps-obfuscation.js) against pwsh 7.
//
//   node scripts/misc/ps_eval_fuzz.js                  # seeds 1..400
//   node scripts/misc/ps_eval_fuzz.js 1000 1           # 1000 seeds from 1
//   node scripts/misc/ps_eval_fuzz.js 400 1 --vs /path/to/main   # and another tree, seed by seed
//   node scripts/misc/ps_eval_fuzz.js 400 1 --json out.json      # each seed's outcome
//   node scripts/misc/ps_eval_fuzz.js 1 18 --show      # one seed: the program, pwsh's line, the evaluator's
//   node scripts/misc/ps_eval_fuzz.js 400 1 --keep dir # write each wrong program there
//   PWSH=/path/to/pwsh REPO=/path/to/tree node scripts/misc/ps_eval_fuzz.js
//
// Each seed makes a small inert program: strings, hashtables, arrays, an
// ArrayList and a [pscustomobject] built and changed in place; .NET string
// methods given arguments that may be out of range, conversions that may
// fail, a duplicate Hashtable.Add, an index past an array's end; branches,
// `switch`, loops, functions, script blocks (called and dot-sourced),
// `try` / `catch` / `finally` and `throw`, on `$args.Count` (and a
// variable holding it), which the evaluator does not know; functions set
// through `$function:` with code in a string, loops over `$args` (not
// known) nested around a call that may throw, prologues of guards that
// `exit`, `return` or `continue`. It ends with a few `Write-Output`
// lines, one value each. pwsh runs it (each program in a runspace of its
// own, with no argument, then with one) and the `OUT:` lines it writes
// are the values; the evaluator runs it and writes the script back.
// Each final `Write-Output` that comes back as one literal is a value
// the evaluator claims to know: it must be pwsh's with no argument
// ("wrong" when not), and with one ("unsound" when only that differs:
// the value depends on what the evaluator does not know). A value it
// leaves unresolved is neither. The summary counts values (`values`,
// `resolved`) and programs (`total`, `progsResolved`).
//
// pwsh runs with -NoProfile -NonInteractive; the programs touch nothing
// outside themselves (no file, network, process or registry) and write
// with Write-Output only. Without pwsh the run says so and does nothing.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');

const PWSH = process.env.PWSH || path.join(os.homedir(), 'tools', 'loupe', 'deobf', 'pwsh', 'pwsh');
function havePwsh() { try { return fs.statSync(PWSH).isFile(); } catch (e) { return false; } }

let rnd;
function rng(seed) {
  let s = seed >>> 0 || 1;
  return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
}
const pick = (a) => a[Math.floor(rnd() * a.length)];
const U = () => pick(['$args.Count -eq 0', '$args.Count -gt 0', '$n -lt 1', '$n -ge 1', '($args.Count % 2) -eq 1', '$n', '-not $n', '$t2', '$t2 -eq \'one\'', '$null -eq $t3']);
const L = () => "'" + pick(['x', 'y', 'z', 'q', 'xy', 'p', '']) + "'";
let fnN = 0;

// What a statement does, by kind. All of it is inert.
function simple(d) {
  const i = Math.floor(rnd() * 5);
  const opts = [
    '$a += ' + L(), '$b = $a + ' + L(), '$h.k = ' + L(), "$h['k'] = " + L(), '$h.k += ' + L(), "$h.Remove('k')", "$h.Add('j', " + L() + ')',
    "$h['j'] = $a", '[void]$l.Add(' + L() + ')', '$l.Insert(0, ' + L() + ')', '$l.RemoveAt(0)', '$l.Reverse()', '[void]$l.Add($a)', '$l[0] = ' + L(),
    '$arr += ' + L(), '$arr[0] = ' + L(), '$arr[' + i + '] = ' + L(), '$o.k = ' + L(), '$o.k += $b',
    '$b = $a.Substring(' + i + ')', '$b = $a.Substring(1, ' + i + ')', '$b = $a.Insert(' + i + ", 'i')", '$b = $a.Remove(0, ' + i + ')',
    "$b = $a.PadLeft(" + (i + 2) + ", '.')", '$b = $a.ToUpper()', "$b = [string]$a.IndexOf('x')", "$b = [string]$a.IndexOf('y', " + i + ')',
    "$b = $a.Replace('x', 'Y')", "$b = $a -replace 'x', 'Y'", "$b = ($a -split 'x') -join '-'", '$b = [string]$a[' + (i - 2) + ']',
    "$b = '{0}-{1}' -f $a, $b", '$b = "[$a]"', '$c = [char](65 + $a.Length)', '$b = [string][char](' + pick(['66', '70000', '-1', "'q'", "'qq'"]) + ')',
    "$b = [string]$h.ContainsKey('k')", '$b = $h.k + $o.k', '$b = $z.Trim()', '$b = [string]($l.Count)', '$b = [string](10 / ' + pick(['2', '0', '$l.Count', '$arr.Count']) + ')',
    '$a = $a.Trim(' + L() + ')', '$b = $a * 2',
    // String building a dropper uses: -f, -join, -split, -replace with a
    // pattern, char codes and -bxor, Base64, encodings, iex of built code.
    "$b = (([char[]]$a) | ForEach-Object { [char]([int]$_ -bxor " + (1 + i) + ") }) -join ''", "$b = -join ($a.ToCharArray() | ForEach-Object { $_ })",
    "$b = ($a.ToCharArray() | Where-Object { $_ -ne 'q' }) -join ''", "$b = [string]::Join('+', @($a, $b))", "$b = $a -replace '[xy]+', '_'",
    "$b = $a -replace '^(.)', '$1$1'", "$b = @($a -split '') -join '.'", "$b = ($a -split 's', 2) -join ','", "$b = $a -creplace 'S', 'x'",
    "$b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($a))", "$b = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + pick(["'c3A='", "'@@@'", "'c3'", "'c3A'"]) + '))',
    "$b = [Text.Encoding]::ASCII.GetString([byte[]](115, " + (100 + i) + '))', "$b = iex \"'$a' + 'e'\"", "$b = Invoke-Expression " + pick(["'1+'", "'2+3'", "'$a.Length'"]),
    "$b = $a.Split('s')[0]", "$b = '{0}{1}' -f $a", "$b = ($l | ForEach-Object { $_ + 'm' }) -join ''", "$b = $l.ForEach({ $_ }) -join ''",
    "$b = [string]($a -match 'x')", "$b = [string]$a.Contains('q')", "$h[$a] = 'w'", "$b = [string]$h.Count", "$b = $h['missing']", '$b = $a.Length.ToString()',
    "$b = [string]([int]'" + pick(['12', 'x', '0x1f', ' 7 ']) + "' + 1)", "$b = [string]$arr[" + pick(['-1', '0', '9']) + ']',
    "$function:fz = { 'F' }; $b = fz", "Set-Item -Path function:fz -Value { 'G' }; $b = fz", "$b = & { param($p) $p + 'k' } $a",
    "$function:fs = 'return ''S'''; $b = fs", "${function:fs} = \"return '$a'\"; $b = fs", "if (" + U() + ") { $function:fs = 'return ''T''' }; $b = fs",
    "foreach ($q in $args) { foreach ($q2 in $args) { $a = fxt $a } }", "foreach ($q in $args) { foreach ($q2 in $args) { foreach ($q3 in $args) { $c2 = fxt $a } } }",
    "$b = pg", "$a = pr $a", "$sb2 = [Text.StringBuilder]::new($a); [void]$sb2.Append(','); $sb2.Length = $sb2.Length - 1; $b = $sb2.ToString()",
    "$t4 = { $script:a += 'I'; $null = 'abc'.Substring(" + pick(['1', '5']) + "); $script:a += 'J' }; $null = $t4.InvokeReturnAsIs()",
    // Aliases set in a function, a script block, an arm, removed; a
    // function of the same name; a void method's output; throw.
    "Set-Alias fa fb", "function sa { Set-Alias fa fb }; sa", "& { Set-Alias fa fb }", "function sg { Set-Alias fa fb -Scope Global }; sg",
    "Set-Alias fa fb; Remove-Item alias:fa", "$alias:fa = 'fb'", "if (" + U() + ") { Set-Alias fa fb }", "$b = fa", "$a += (fa)",
    "$b = [string]@($l.RemoveAt(0)).Count", "function fv { $l.Clear(); 'v' }; $b = [string](fv).Length",
    "if (" + U() + ") { throw 'u' }; $a += 'w'", "$a += 'p'; throw 't'; $a += 'q'",
    "function fe { [CmdletBinding()] param() if (" + U() + ") { throw 'x' }; $script:a += 'E' }; fe -ErrorAction " + pick(['SilentlyContinue', 'Stop', 'Ignore', 'Continue']),
  ];
  return pick(opts);
}

function stmt(d, inLoop, inFn) {
  const r = rnd();
  if (d > 3 || r < 0.40) return simple(d);
  if (r < 0.50) return 'if (' + U() + ') { ' + block(d + 1, inLoop, inFn) + ' } ' + (rnd() < 0.3 ? 'elseif (' + U() + ') { ' + block(d + 1, inLoop, inFn) + ' } ' : '') + 'else { ' + block(d + 1, inLoop, inFn) + ' }';
  if (r < 0.53) return 'if (' + U() + ') { ' + block(d + 1, inLoop, inFn) + ' }';
  if (r < 0.57 && inLoop) return 'if (' + U() + ') { ' + pick(['break', 'continue']) + ' }';
  if (r < 0.59 && inFn) return 'if (' + U() + ') { return $a }';
  if (r < 0.63) { const v = '$i' + d; return 'for (' + v + ' = 0; ' + v + ' -lt ' + (1 + Math.floor(rnd() * 3)) + '; ' + v + '++) { ' + block(d + 1, true, inFn) + ' }'; }
  if (r < 0.66) { const v = '$w' + d; return v + ' = 0; while (' + v + ' -lt ' + (1 + Math.floor(rnd() * 2)) + ') { ' + v + '++; ' + block(d + 1, true, inFn) + ' }'; }
  if (r < 0.69) return "foreach ($e" + d + " in @('p', 'q')) { $a += $e" + d + '; ' + block(d + 1, true, inFn) + ' }';
  if (r < 0.73) return 'switch (' + pick(['$args.Count', '$n', "'lit'", '1']) + ') { 0 { ' + block(d + 1, inLoop, inFn) + ' } 1 { ' + block(d + 1, inLoop, inFn) + " } 'lit' { " + block(d + 1, inLoop, inFn) + ' } default { ' + block(d + 1, inLoop, inFn) + ' } }';
  if (r < 0.80) return 'try { ' + block(d + 1, inLoop, inFn) + (rnd() < 0.4 ? '; if (' + U() + ") { throw 'e' }" : '') + " } catch { $a += 'c' }" + (rnd() < 0.3 ? ' finally { ' + block(d + 1, false, false) + ' }' : '');
  if (r < 0.83) return 'try { ' + block(d + 1, inLoop, inFn) + ' } finally { ' + block(d + 1, false, false) + ' }';
  if (r < 0.88 && !inFn) { const f = 'f' + (fnN++); return 'function ' + f + ' { ' + block(d + 1, false, true) + ' ; return $a }; $a = ' + f; }
  if (r < 0.92) return '$sb = { ' + block(d + 1, false, false) + ' }; ' + pick(['& $sb', '. $sb', '$null = $sb.Invoke()']);
  if (r < 0.95) return '$e = ' + pick(['$a', '$h.k', "'k'"]) + '; if ($e -eq ' + L() + ') { ' + block(d + 1, inLoop, inFn) + ' }';
  if (r < 0.96) return 'switch (@(' + pick(["'x', 'y'", '$a, $b', '1, $n']) + ')) { ' + pick(["'x'", '1', "'s'"]) + ' { ' + block(d + 1, inLoop, inFn) + ' } default { ' + block(d + 1, inLoop, inFn) + ' } }';
  // A switch over values with a guard in a case: what follows it.
  if (r < 0.965) return 'switch ' + pick(['', '-Regex ', '-Wildcard ']) + "(@('x', 'y', 'z')) { 'x' { $a += $_; if (" + U() + ') { ' + pick(['break', 'continue', 'exit', 'return', "throw 'w'"]) + " } } 'y' { $a += $_ } default { $a += 'd' + $_ } }";
  if (r < 0.97) return '$v = if (' + U() + ") { 'Y' } else { $a }; $a += $v";
  if (r < 0.98) return '$a = ' + pick(['$a', '$h.k']) + ' + $(if (' + U() + ") { 'T' } else { 'F' })";
  return simple(d);
}

function block(d, inLoop, inFn) {
  const n = 1 + Math.floor(rnd() * 3);
  const out = [];
  for (let i = 0; i < n; i++) out.push(stmt(d, inLoop, inFn));
  return out.join('; ');
}

function prog() {
  fnN = 0;
  const guards = Array.from({ length: Math.floor(rnd() * 5) }, (_, i) => 'if ($n -gt ' + (i + 3) + ') { ' + pick(['exit', 'return', "throw 'g'"]) + ' }\n').join('');
  const head = "$n = $args.Count; $t2 = if ($n) { 'one' } else { '' }; $t3 = if ($n) { $null } else { 'x' }; $a = 's'; $b = ''; $h = @{ k = 'v' }; $l = New-Object System.Collections.ArrayList; [void]$l.Add('h'); $arr = @('h', 'i'); $o = [pscustomobject]@{ k = 'v' }\n"
    + "function fxt { param($p) try { $p + [string]$p.Substring(" + pick(['1', '9']) + ") } catch { $p + 'c' } }\n"
    + "function pg { if ($n -gt 3) { return 'r3' }; if ($t2 -eq 'zz') { return 'zz' }; if (-not $n -and $n -ne 0) { return 'nn' }; 'pg' + $t2.Length }\n"
    + 'function pr { param($p) ' + Array.from({ length: 5 }, (_, i) => 'if ($n -gt ' + (i + 2) + ") { return $p + '" + i + "' }; ").join('') + "$p + 'R' }\n"
    + guards
    + "function fa { 'A' }; function fb { 'B' }\n"
    + (rnd() < 0.25 ? "$ErrorActionPreference = '" + pick(['Stop', 'SilentlyContinue', 'Continue', 'Ignore']) + "'\n" : '');
  return head + block(0, false, false) + '\n' + block(0, false, false) + '\n'
    + ['$a', '$b', '$h.k', '$h.j', "($l -join ',')", "($arr -join ',')", '$o.k'].map(e => "Write-Output ('OUT:' + " + e + ')\n').join('');
}

// A final statement written back as one literal: the value.
function unlit(s) {
  const t = s.trim();
  let m = /^Write-Output\s+'((?:[^']|'')*)'$/.exec(t);
  let v = m ? m[1].replace(/''/g, "'") : null;
  if (!m) { m = /^Write-Output\s+([^\s'"`$(){}@,;|&<>#]+)$/.exec(t); v = m ? m[1] : null; }
  return v !== null && v.startsWith('OUT:') ? v.slice(4) : null;
}

// pwsh on each program, no argument then one: its OUT: lines, joined by
// U+0001 ('!THROW' when the program ended on an error, '!NOOUT',
// '!TIMEOUT').
// (Each program runs in a runspace of its own, as a script: an error
// ends its statement and the script goes on; a `throw` not caught, or an
// error under $ErrorActionPreference = 'Stop', ends it.)
const DRIVER = `param([string]$In, [string]$Out)
$res = New-Object System.Collections.Generic.List[string]
foreach ($line in [IO.File]::ReadAllLines($In)) {
  $code = ($line | ConvertFrom-Json).code
  $r = @()
  foreach ($argc in 0, 1) {
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript($code)
    if ($argc -eq 1) { [void]$ps.AddArgument('a1') }
    $h = $ps.BeginInvoke()
    $v = $null
    if (-not $h.AsyncWaitHandle.WaitOne(10000)) { $ps.Stop(); $v = '!TIMEOUT' }
    else { try { $o = $ps.EndInvoke($h); $all = @(); foreach ($x in $o) { $s = [string]$x; if ($s.StartsWith('OUT:')) { $all += $s.Substring(4) } }; if ($all.Count -eq 0) { $v = '!NOOUT' } else { $v = ($all -join [char]1) } } catch { $v = '!THROW ' + $_.Exception.Message } }
    $ps.Dispose(); $rs.Dispose()
    $r += ,$v
  }
  $res.Add((ConvertTo-Json -Compress -InputObject @($r[0], $r[1])))
}
[IO.File]::WriteAllLines($Out, $res)
`;

function runPwsh(srcs) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'psfuzz-'));
  try {
    fs.writeFileSync(path.join(dir, 'drv.ps1'), DRIVER);
    fs.writeFileSync(path.join(dir, 'in.jsonl'), srcs.map(code => JSON.stringify({ code })).join('\n') + '\n');
    const p = cp.spawnSync(PWSH, ['-NoProfile', '-NonInteractive', '-File', path.join(dir, 'drv.ps1'), '-In', path.join(dir, 'in.jsonl'), '-Out', path.join(dir, 'out.jsonl')],
      { encoding: 'utf8', timeout: 60000 + srcs.length * 25000, maxBuffer: 64 * 1048576, env: Object.assign({}, process.env, { POWERSHELL_TELEMETRY_OPTOUT: '1', POWERSHELL_UPDATECHECK: 'Off' }) });
    if (p.status !== 0) throw new Error('pwsh failed: ' + (p.stderr || p.error || '').toString().slice(0, 400));
    return fs.readFileSync(path.join(dir, 'out.jsonl'), 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

// One tree's evaluator on `src`, each of its last `outs.length` lines
// against pwsh's values (`ks`, `vs`); or `k` 'throw'.
function judge(Lp, src, outs, outs1, log, seed) {
  const b = Lp.ScriptEval.makeBudget({ ms: 20000 });
  const t0 = Date.now();
  let r;
  try { r = Lp.PsEval.run([src], b)[0]; } catch (e) { log('THROW seed ' + seed + ' ' + (e && e.message)); return { k: 'throw' }; }
  const ms = Date.now() - t0;
  const lines = r.text.trim().split('\n').slice(-outs.length);
  const o = { ms, r, lines, vs: [], ks: [] };
  lines.forEach((line, i) => {
    const v = unlit(line);
    o.vs.push(v);
    o.ks.push(v === null ? 'unresolved' : v === outs[i] && outs1[i] !== outs[i] ? 'unsound' : v === outs[i] ? 'right' : 'wrong');
  });
  return o;
}

function fuzz(Lp, opts) {
  const o = opts || {};
  const START = o.start || 1, SEEDS = o.seeds || 400, KEEP = o.keep || null, SHOW = !!o.show, VS = o.vs || null;
  const log = o.log || (() => {});
  let wrong = 0, unsound = 0, resolved = 0, total = 0, slow = 0, skipped = 0, values = 0, progsResolved = 0;
  const other = { wrong: 0, unsound: 0, resolved: 0, progsResolved: 0, worse: 0, better: 0, gained: 0, lost: 0 };
  const bad = (x) => x === 'wrong' || x === 'unsound';
  const seeds = {};
  const BATCH = 500;
  for (let base = START; base < START + SEEDS; base += BATCH) {
    const n = Math.min(BATCH, START + SEEDS - base);
    const srcs = [];
    for (let seed = base; seed < base + n; seed++) { rnd = rng(seed * 7919 + 17); srcs.push(prog()); }
    const outs = runPwsh(srcs);
    for (let k = 0; k < n; k++) {
      const seed = base + k, src = srcs[k];
      const K = (src.match(/^Write-Output \('OUT:/gm) || []).length;
      const [out, out1] = outs[k] || ['!MISSING', '!MISSING'];
      const vals = String(out).split('\u0001'), vals1 = String(out1).split('\u0001');
      // (A program pwsh did not finish, or whose values it did not all
      // write: none to compare with.)
      if (/^!/.test(out) || /^!/.test(out1) || vals.length < K || vals1.length < K) { seeds[seed] = 'pwsh:' + String(out).slice(0, 40); skipped++; if (SHOW) log('--- seed ' + seed + ' (pwsh ' + out + ' / ' + out1 + ')\n' + src); continue; }
      const outsK = vals.slice(-K), outs1K = vals1.slice(-K);
      total++;
      values += K;
      const j = judge(Lp, src, outsK, outs1K, log, seed);
      if (j.k === 'throw') { seeds[seed] = 'throw'; continue; }
      if (j.ms > 3000) { slow++; log('SLOW seed ' + seed + ' ' + j.ms + ' ms'); }
      if (SHOW) log('--- seed ' + seed + '\n' + src + 'pwsh: ' + JSON.stringify(outsK) + ' / ' + JSON.stringify(outs1K) + '\neval: ' + JSON.stringify(j.vs) + (j.r.stopped ? '  (stopped: ' + j.r.stopped + ')' : ''));
      const m = VS ? judge(VS, src, outsK, outs1K, () => {}, seed) : null;
      seeds[seed] = j.ks.join(',') + (m && m.ks ? '/' + m.ks.join(',') : '');
      if (j.ks.some(x => x !== 'unresolved')) progsResolved++;
      if (m && m.ks && m.ks.some(x => x !== 'unresolved')) other.progsResolved++;
      j.ks.forEach((x, i) => {
        if (x !== 'unresolved') resolved++;
        if (x === 'unsound') { unsound++; log('UNSOUND seed ' + seed + ' OUT' + i + ' pwsh(0)=' + JSON.stringify(outsK[i]) + ' pwsh(1)=' + JSON.stringify(outs1K[i]) + ' eval=' + JSON.stringify(j.vs[i])); }
        if (x === 'wrong') {
          wrong++;
          if (KEEP) { fs.mkdirSync(KEEP, { recursive: true }); fs.writeFileSync(path.join(KEEP, 'wrong-' + seed + '.ps1'), src); }
          log('WRONG seed ' + seed + ' OUT' + i + ' pwsh=' + JSON.stringify(outsK[i]) + ' eval=' + JSON.stringify(j.vs[i]) + ' stopped=' + j.r.stopped);
        }
        if (m) {
          const mk = m.ks ? m.ks[i] : 'throw';
          if (mk !== 'unresolved' && mk !== 'throw') other.resolved++;
          if (mk === 'wrong') other.wrong++;
          if (mk === 'unsound') other.unsound++;
          if (bad(x) && !bad(mk)) { other.worse++; log('WORSE seed ' + seed + ' OUT' + i + ' (other tree: ' + mk + ')'); }
          if (!bad(x) && bad(mk)) other.better++;
          if (x === 'right' && mk === 'unresolved') other.gained++;
          if (x === 'unresolved' && mk === 'right') other.lost++;
        }
      });
    }
  }
  const summary = { start: START, seeds: SEEDS, total, skipped, progsResolved, values, resolved, wrong, unsound, slow };
  if (VS) summary.vs = other;
  return { summary, seeds };
}

module.exports = { fuzz, havePwsh, prog: (seed) => { rnd = rng(seed * 7919 + 17); return prog(); } };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : null; };
  const nums = argv.filter((a, i) => /^\d+$/.test(a) && !/^--(?:json|keep|vs)$/.test(argv[i - 1] || ''));
  if (!havePwsh()) { console.log('pwsh not found at ' + PWSH + ' (set PWSH): nothing run'); process.exit(0); }
  const REPO = process.env.REPO || path.resolve(__dirname, '..', '..');
  const { loadLoupe } = require(path.join(REPO, 'scripts', 'misc', 'deobf_depth.js'));
  const vsTree = flag('--vs');
  const vs = vsTree ? require(path.join(path.resolve(vsTree), 'scripts', 'misc', 'deobf_depth.js')).loadLoupe({}) : null;
  const res = fuzz(loadLoupe({}), {
    seeds: +(nums[0] || 400), start: +(nums[1] || 1), vs, keep: flag('--keep'), show: argv.includes('--show'), log: (l) => console.log(l),
  });
  console.log(JSON.stringify(res.summary));
  const out = flag('--json');
  if (out) fs.writeFileSync(out, JSON.stringify(res, null, 1));
  process.exitCode = res.summary.wrong || res.summary.unsound || (res.summary.vs && res.summary.vs.worse) ? 1 : 0;
}
