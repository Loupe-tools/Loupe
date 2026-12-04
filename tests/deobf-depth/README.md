# Deobfuscation depth

How far Loupe's decoders take an obfuscated script back to what it runs,
per language and per technique. One command:

```bash
node scripts/misc/deobf_depth.js            # the table (about a thousand samples, a few seconds)
node scripts/misc/deobf_depth.js --misses   # and which samples did not come back
node scripts/misc/deobf_depth.js --lang vbs --technique s-xor-func
node scripts/misc/deobf_depth.js --json before.json        # every sample's result
node scripts/misc/deobf_depth.js --compare before.json     # counts next to an earlier run
node scripts/misc/deobf_depth.js --auto     # also what the scratchpad's Auto reaches
```

No build is needed: the runner loads the decoders from `src/` (the encoded
worker bundle's file list in `scripts/build/js_sources.py`) and runs each
sample the way a dropped file goes: detection and the script-language
sniff, the decoder pass, the lazy decodes, the reassembled script.

## The corpus

- `payloads.js`: small inert scripts in each language Loupe has a decoder
  for (PowerShell, cmd.exe, Bash, JavaScript, JScript for WSH, VBScript,
  VBA, Python, PHP, AppleScript). Their hosts are `.invalid` names or
  documentation addresses; nothing is run. Each names the indicators and
  the command text that have to come back.
- `transforms.js`: the obfuscations, generated on each run from the
  payloads (payload × technique × seed, seeded, so a run is repeatable).
  `s-` techniques rewrite every string literal (character codes, reversal,
  Replace junk, a decoder function with a key, pieces in variables), `t-`
  techniques rewrite tokens (carets, quotes, backticks, `%VAR:~n,1%`),
  `w-` techniques wrap the whole script in a stage that decodes and runs it
  (Base64, compression, XOR, RC4, AES, SecureString, Execute / eval / IEX
  / InvokeScript, Script Encoder, a batch launcher, two layers).
- `samples/`: outputs of real obfuscators, checked in because the tools do
  not run here: Invoke-Obfuscation and Invoke-DOSfuscation (PowerShell 7),
  Bashfuscator, macro_pack, javascript-obfuscator and JSFuck.
  `scripts/misc/deobf_depth_samples.js --tools DIR` regenerates them; its
  header says how DIR is laid out.

## What "got back" means

A sample is got back when one decoded layer Loupe produced (a finding's
decoded text at any depth, or the reassembled script) holds every one of
its payload's markers, compared case-insensitively with runs of white space
read as one space. It is not a byte-exact match: the payload may come back
with its statements reordered or its strings folded, as long as the
indicators and the command text are there in one piece. "Pieces" counts the
weaker result where every marker is in some layer or was left in plain
sight. A sample whose file already shows every marker is "plain" and is not
counted.

## The floor

`floor.json` records the counts; `tests/unit/deobf-depth.test.js` fails
when one drops below it. After a decoder improves, record the new counts:

```bash
node scripts/misc/deobf_depth.js --write-floor
```
