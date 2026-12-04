'use strict';
// hostile-scripts.js — PowerShell and cmd.exe written against the
// evaluators' bounds (src/decoders/ps-obfuscation.js, cmd-eval.js,
// script-eval.js): sizes, loops, recursion, layers, regular expressions,
// shared and self-referencing data, and text that is hard to read. Each
// must finish inside the per-file budget (PARSER_LIMITS.SCRIPT_EVAL_*)
// without holding much memory. Used by tests/unit/ps-eval.test.js (all in
// one process, loose assertions) and by scripts/misc/hostile_scripts.js
// (each case in a process of its own, with its time and peak memory).
//
// Every script is inert: nothing here names a real host.

const zlib = require('node:zlib');

const b64 = (b) => Buffer.from(b).toString('base64');
// Deflate (raw) of `n` zero bytes, as Base64.
const deflateZeros = (n) => b64(zlib.deflateRawSync(Buffer.alloc(n)));
const gzipZeros = (n) => b64(zlib.gzipSync(Buffer.alloc(n)));

const PS = {
  // ── Sizes ──
  'a range of a billion': () => '$a = 1..1000000000; iex "x"',
  'a string times a billion': () => "$s = 'a' * 1000000000; iex $s",
  'an array times a billion': () => '$a = @(1) * 1000000000; iex "x"',
  '-join of ten million': () => '$s = -join (1..10000000); iex $s',
  '-split into 400 000': () => "$s = 'a,' * 400000; $p = $s -split ','; $q = $s -split ','; $r = $s.Split(','); iex $p[0]",
  "[string]::new('a', 1e9)": () => "$s = [string]::new([char]'a', 1000000000); iex $s",
  'New-Object byte[] 1e9': () => '$b = New-Object byte[] 1000000000; $c = [byte[]]::new(1000000000); iex "x"',
  'PadLeft of a billion': () => "$s = 'a'.PadLeft(1000000000); iex $s",
  '-f with a billion alignment': () => "$s = '{0,1000000000}' -f 'a'; iex $s",
  'Replace that grows': () => "$s = 'a' * 1000; for ($i = 0; $i -lt 100; $i++) { $s = $s.Replace('a', 'aa') }; iex $s",
  'a loop that doubles a string': () => "$s = 'ab'; while ($true) { $s += $s }; iex $s",
  'a loop that doubles an array': () => '$a = @(1, 2); while ($true) { $a = $a + $a }; iex "x"',
  // ── Time ──
  'an endless loop': () => 'while ($true) { $x = [char]65 }',
  'an endless for': () => 'for (;;) { $i++ }',
  'an endless do': () => 'do { $y = "a" + "b" } until ($false)',
  'a pipeline of a million': () => '$n = 0; 1..1000000 | % { $n += $_ }; iex "x"',
  'XOR over four megabytes': () => '$b = New-Object byte[] 4000000; for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = $b[$i] -bxor 5 }; iex "x"',
  'a million characters through a pipeline': () => "$s = 'a' * 1000000; $o = [char[]]$s | % { [char]([int]$_ -bxor 1) }; iex (-join $o)",
  '+= on a shared array': () => '$a = @(); for ($i = 0; $i -lt 200000; $i++) { $b = $a; $a += $i }; iex "x"',
  'a string built by += and read': () => "$s = 'a' * 500000; for ($i = 0; $i -lt 100000; $i++) { $s += 'b'; $null = $s[0]; $null = $s.IndexOf('z') }; iex 'x'",
  // ── Recursion and layers ──
  'unbounded recursion': () => "function f($x) { f ($x + 'a') }; f ''",
  'recursion through a script block': () => '$sb = { & $sb }; & $sb',
  'a script block in an array of itself': () => '$sb = { $a | % { & $_ } }; $a = @($sb, $sb); & $sb',
  'an Invoke-Expression that runs itself': () => "$s = 'iex $s'; iex $s",
  'Invoke-Expression fanning out': () => "$s = 'iex $s;' * 10; iex $s",
  'ScriptBlock.Create of itself': () => "$c = '& ([scriptblock]::Create($c))'; & ([scriptblock]::Create($c))",
  'ExpandString of itself': () => "$s = '$($ExecutionContext.InvokeCommand.ExpandString($s))'; $ExecutionContext.InvokeCommand.ExpandString($s)",
  'powershell -c of itself': () => "$env:x = 'powershell -c $env:x'; powershell -c $env:x",
  'a deflate bomb in Base64': () => "IEX (New-Object IO.StreamReader(New-Object IO.Compression.DeflateStream([IO.MemoryStream][Convert]::FromBase64String('" + deflateZeros(200 * 1024 * 1024) + "'),[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()",
  'a gzip bomb in Base64': () => "IEX (New-Object IO.StreamReader(New-Object IO.Compression.GzipStream([IO.MemoryStream][Convert]::FromBase64String('" + gzipZeros(200 * 1024 * 1024) + "'),[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()",
  'a deflate bomb read in a loop': () => "$z = '" + deflateZeros(50 * 1024 * 1024) + "'; for ($i = 0; $i -lt 1000; $i++) { $d = New-Object IO.Compression.DeflateStream([IO.MemoryStream][Convert]::FromBase64String($z), [IO.Compression.CompressionMode]::Decompress); $m = New-Object IO.MemoryStream; $d.CopyTo($m); $a += ,$m.ToArray() }; iex 'x'",
  // ── Memory ──
  'megabyte hashtable keys': () => "$k = 'x' * 1000000; $h = @{}; for ($i = 0; $i -lt 100000; $i++) { $h[$k + $i] = 1 }; iex 'x'",
  'variables created by name in a loop': () => "$v = 'x' * 1000000; for ($i = 0; $i -lt 100000; $i++) { Set-Variable -Name ('v' + $i) -Value ($v + $i) }; iex 'x'",
  'one big array in many variables': () => '$a = 1..1000000; for ($i = 0; $i -lt 100000; $i++) { Set-Variable ("x" + $i) $a; New-Variable ("y" + $i) $a }; iex "x"',
  'an array inside itself': () => "$a = @(1, 2); $a[0] = $a; $s = [string]$a; $t = $a -join ','; $a | % { $_ } | Out-Null; $u = \"$a\"; iex 'x'",
  'arrays nested a hundred thousand deep': () => '$a = @(); for ($i = 0; $i -lt 100000; $i++) { $a = ,$a }; $s = "$a"; $t = $a.Foo; $u = [string]$a; $v = $a -eq 1; iex "x"',
  'fresh megabyte strings kept': () => "$s = 'a' * 1000000; $b = @(); for ($j = 0; $j -lt 100000; $j++) { $b += $s.ToUpper() }; iex 'x'",
  'a megabyte split into kept arrays': () => "$s = 'a' * 1000000; $b = @(); for ($j = 0; $j -lt 100000; $j++) { $b += ,($s -split '') }; iex 'x'",
  '[regex]::Matches of a million': () => "$m = [regex]::Matches('a' * 1000000, '.'); $n = [regex]::Matches('a' * 1000000, '.', 'RightToLeft'); iex 'x'",
  // ── Regular expressions ──
  'catastrophic -replace': () => "$s = 'a' * 40 + '!'; $t = $s -replace '(a+)+$', ''; $u = $s -split '(a|a)*b'; $v = $s -match '(a|aa)*b'; iex $t",
  '-replace a{0,300} three times on 200 KB': () => "$s = 'a' * 200000; $t = $s -replace 'a{0,300}a{0,300}a{0,300}b', 'x'; iex $t",
  '-match /a+b/ in a loop on 16 KB': () => "$s = 'a' * 16000; while ($true) { $null = $s -match 'a+b' }",
  '-split on an empty pattern of a megabyte': () => "$s = 'a' * 1000000; $p = $s -split ''; iex $p[1]",
  'switch -regex in a loop': () => "$s = 'a' * 10000; foreach ($i in 1..100000) { switch -regex ($s) { 'a+b' { $x = 1 } default { $y = 2 } } }; iex 'x'",
  '-like with a long pattern': () => "$s = 'a' * 100000; $r = $s -like ('*a' * 2000 + 'b'); $q = $s -like ('[a' * 100000); iex 'x'",
  'a replacement full of ${': () => "$s = 'a' * 1000; $t = $s -replace 'a', ('${' * 50000); iex $t",
  'Split on many strings': () => "$s = 'a' * 1000000; $seps = @(); for ($i = 0; $i -lt 100000; $i++) { $seps += 'ab' + $i }; $p = $s.Split([string[]]$seps, 'None'); iex 'x'",
  // ── Text that is hard to read ──
  'ten thousand nested parentheses': () => '$x = ' + '('.repeat(10000) + '1' + ')'.repeat(10000),
  'ten thousand nested subexpressions': () => '$x = ' + '$('.repeat(10000) + '1' + ')'.repeat(10000),
  'ten thousand nested script blocks': () => '$x = ' + '{'.repeat(10000) + '1' + '}'.repeat(10000) + '; & $x',
  'ten thousand nested strings': () => '$x = ' + '"$('.repeat(10000) + "'a'" + ')"'.repeat(10000),
  'a hundred thousand + of literals': () => '$x = ' + Array(100000).fill("'a'").join(' + ') + '; iex $x',
  'a megabyte of one keyword': () => 'iex '.repeat(250000),
  'a megabyte of backticks': () => '`'.repeat(1000000),
  'a megabyte of quotes': () => '"'.repeat(500000) + "'".repeat(500000),
  "a megabyte of +''+": () => "$x = 'a'" + "+''".repeat(330000),
  'a deep member chain': () => '$x = $a' + '.b'.repeat(200000),
  'a deep index chain': () => '$x = $a' + '[0]'.repeat(200000),
  'a megabyte of -join -split': () => "$x = 'a'" + ' -join -split'.repeat(80000),
  'a megabyte of statements': () => '$x=1;'.repeat(200000) + "iex 'x'",
  'a megabyte here-string': () => "$h = @'\n" + 'a'.repeat(1000000) + "\n'@\niex $h",
  'a megabyte of dollar braces': () => '${'.repeat(500000),
  'a megabyte of unclosed strings over lines': () => "x '\n".repeat(250000),
  'a megabyte number': () => '$x = ' + '1'.repeat(1000000),
  'a megabyte of typographic quotes and dashes': () => '\u2018\u2013\u201c'.repeat(330000),
  'a megabyte of format strings': () => "$x = '" + '{0}'.repeat(300000) + "' -f 'a'; iex $x",
  'a megabyte of [char] casts': () => '$x = ' + '[char]'.repeat(160000) + '65',
  // ── Paths that read a long string again and again ──
  'a megabyte command name in a loop': () => "$n = 'a' * 1000000; while ($true) { & $n; . $n }",
  'hashtable lookups by a megabyte key': () => "$k = 'K' * 1000000; $h = @{ a = 1 }; while ($true) { $x = $h[$k]; $y = $h.ContainsKey($k) }",
  '[regex]::Escape of a megabyte in a loop': () => "$s = '.' * 500000; while ($true) { $e = [regex]::Escape($s); $u = [regex]::Unescape($e) }",
  '[int] of a megabyte string in a loop': () => "$s = ' ' * 1000000; while ($true) { $x = $s -as [int]; $y = $s -lt 'b' }",
  'an unknown branch that starts cmd': () => "$u = Get-Random; foreach ($i in 1..2000) { if ($u) { cmd /c \"set a$i=1&& echo %a$i%\"; $env:x = $i } }",
  'streams over streams a hundred thousand deep': () => "$s = [IO.MemoryStream][Convert]::FromBase64String('" + b64(zlib.deflateRawSync(Buffer.from('x'))) + "'); for ($i = 0; $i -lt 100000; $i++) { $s = New-Object IO.Compression.DeflateStream($s, [IO.Compression.CompressionMode]::Decompress) }; iex (New-Object IO.StreamReader($s)).ReadToEnd()",
  // ── Large strings built and dropped (see `churn` in script-eval.js) ──
  'two-byte megabyte strings upper-cased in a loop': () => "$s = ([string][char]0x4e00) * 1000000; while ($true) { $t = $s + 'x'; $u = $t.ToUpper() }",
  'a [char[]] of a megabyte joined in a loop': () => "$s = ([string][char]0x4e00) * 1000000; while ($true) { $a = [char[]]$s; $t = $a -join ','; $u = \"$a\" }",
  'a million numbers joined in a loop': () => '$a = 1..1000000; while ($true) { $t = $a -join ","; $u = [string]$a; $v = "$a" }',
  'GetString of four megabytes in a loop': () => '$b = New-Object byte[] 4000000; while ($true) { $t = [Text.Encoding]::Unicode.GetString($b); $u = [Text.Encoding]::UTF8.GetString($b) }',
  'many functions defined in unknown branches': () => "$u = Get-Random; foreach ($i in 1..100000) { if ($u) { function f$i { 'x' } }; f1 }",
};

const CMD = {
  'a variable doubled in a goto loop': () => '@echo off\nset a=xy\n:l\nset a=%a%%a%\ngoto l\n',
  'for /l of a billion': () => '@echo off\nfor /l %%i in (1,1,1000000000) do set x=%%i\n',
  'a goto loop': () => ':a\ngoto a\n',
  'call of itself': () => '@echo off\n:x\ncall :x\ncall %0\n',
  'a megabyte of percent signs': () => '%'.repeat(1000000),
  'a megabyte of carets': () => '^'.repeat(1000000),
  'a megabyte of quotes (cmd)': () => '"'.repeat(1000000),
  'a megabyte of delayed expansions': () => 'setlocal enabledelayedexpansion\necho ' + '!a:'.repeat(250000),
  'a megabyte of percent colons': () => 'echo ' + '%a:~'.repeat(250000),
  'a hundred thousand nested parentheses': () => '('.repeat(100000) + 'echo x' + ')'.repeat(100000),
  'cmd /c nested a thousand deep': () => 'cmd /c "'.repeat(1000) + 'echo x',
  'echo into cmd that echoes itself': () => '@echo off\nset c=echo %%c%% ^| cmd\ncall echo %c% | cmd\n',
  'a megabyte variable cut in a loop': () => '@echo off\nsetlocal enabledelayedexpansion\nset a=' + 'x'.repeat(1000000) + '\nfor /l %%i in (1,1,1000000) do set b=!a:~%%i,1!\n',
  'for /f over a megabyte of output': () => "@echo off\nset a=" + 'x '.repeat(400000) + "\nfor /f \"tokens=*\" %%a in ('echo %a%') do echo %%a\n",
  'a megabyte of if': () => 'if ' + '1 '.repeat(330000) + '(echo x)',
  'a megabyte of echo with parentheses': () => '(echo ' + ')'.repeat(1000000),
  'a megabyte of set': () => '@echo off\n' + 'set a=b\n'.repeat(120000),
  'many variables a megabyte each': () => '@echo off\nset v=' + 'x'.repeat(1000000) + '\nfor /l %%i in (1,1,10000) do set v%%i=%v%\n',
  'pipes a thousand long': () => 'echo x' + ' | cmd'.repeat(1000),
  'a megabyte of COMSPEC substrings': () => 'echo ' + '%COMSPEC:~0,1%'.repeat(70000),
  'powershell started a thousand times': () => '@echo off\nfor /l %%i in (1,1,100000) do powershell -enc ' + Buffer.from("iex 'iex ''x'''", 'utf16le').toString('base64') + '\n',
  'a launcher whose PowerShell loops': () => 'cmd /c powershell -c "while ($true) { $x = 1 }"',
  'for /f with a megabyte of delims': () => '@echo off\nfor /f "delims=' + ' '.repeat(1000000) + 'tokens=1" %%a in ("x") do echo %%a\n',
  'set /a of a megabyte in a loop': () => '@echo off\nset e=' + '1+'.repeat(500000) + '1\nfor /l %%i in (1,1,1000000) do set /a x=%e%\n',
  'call of a megabyte line in a loop': () => '@echo off\nset e=' + 'x'.repeat(1000000) + '\nfor /l %%i in (1,1,1000000) do call echo %%e%%\n',
  'pipes in a loop with many variables': () => '@echo off\nfor /l %%i in (1,1,4000) do set v%%i=x\nfor /l %%i in (1,1,100000) do echo x | cmd\n',
};

module.exports = { PS, CMD };
