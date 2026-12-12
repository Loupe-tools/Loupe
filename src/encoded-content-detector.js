// ════════════════════════════════════════════════════════════════════════════
// EncodedContentDetector — scans for encoded/compressed blobs, decodes them,
// extracts IOCs, classifies decoded payloads, and supports recursive decode.
//
// This file is the **class root**. Per-feature methods are mounted onto
// `EncodedContentDetector.prototype` via `Object.assign(...)` from the
// sibling files in `src/decoders/`:
//
//   safelinks.js          — static unwrapSafeLink (Proofpoint v1/v2/v3 + MS)
//   whitelist.js          — _isDataURI / _isPEM / _isCSSFontData / _isMIMEBody /
//                           _isHashLength / _isGUID / _isPowerShellEncodedCommand /
//                           _hasBase32Context
//   entropy.js            — _classify / _assessSeverity /
//                           _shannonEntropyString / _shannonEntropyBytes /
//                           _tryDecodeUTF8 / _isValidUTF8 / _tryDecodeUTF16LE
//   ioc-extract.js        — _extractIOCsFromDecoded
//   base64-hex.js         — Base64 / Hex / Base32 finders + decoders
//   zlib.js               — _findCompressedBlobCandidates /
//                           _processCompressedCandidate
//   encoding-finders.js   — URL-enc / HTML-ent / Unicode-esc / Char-Array /
//                           Octal / Script.Encode / space-hex / ROT13 /
//                           Split-Join finders
//   encoding-decoders.js  — _decodeCandidate switch + the above decoders
//   cmd-obfuscation.js    — _findCommandObfuscationCandidates /
//                           _processCommandObfuscation (CMD + PowerShell)
//   xor-bruteforce.js     — _tryXorBruteforce (single-byte XOR cipher
//                           recovery) + _hasXorContext (call-site gate)
//
// `scripts/build.py` concatenates these files in the JS_FILES order so the
// class declaration appears before any helper module attaches. The same
// ordered concatenation is reused for the off-thread bundle in
// `WorkerManager.runEncoded()` (see `_encoded_worker_bundle_src` in build.py).
// ════════════════════════════════════════════════════════════════════════════

// ── Shared FP-suppression constants ─────────────────────────────────────────
// `_EXEC_INTENT_RE` and `_RETAIN_CLASSIFICATIONS` drive both the per-finder
// plausibility gates and the centralized post-scan `_pruneFindings()` pass.
// Keeping them at module scope means the per-finder modules (attached via
// Object.assign onto `EncodedContentDetector.prototype`) can reference them
// directly without an extra `this.` indirection.
//
// `_EXEC_INTENT_RE` matches the execution-intent vocabulary that almost
// every real malicious decoded payload contains (LOLBin names, PowerShell
// cmdlets, http(s):// URLs). A finding without IOCs that ALSO doesn't match
// this regex is overwhelmingly noise — the canonical example is the bash
// help-text interleaved-separator FP class (47 findings, zero exec hits).
//
// Cross-shell vocabulary (bash / sh / python / php / ruby / perl) is
// included so payloads decoded by bash-obfuscation.js / python-obfuscation.js
// / php-obfuscation.js survive `_pruneFindings`.
//
// Script-shape vocabulary (`import X`, `from X import`, `require(`,
// `def foo`, `function foo`, `#include`, `using System`, `package`,
// `module`, `class`, `process.env`, `sys.argv`, `os.environ`, …) is
// included so a decoded source-code blob with no IOCs and no LOLBin
// keywords (e.g. a benign-looking Python / JS / Bash module that happens
// to be the deobfuscated final stage of a packer chain) survives the
// prune pass. Without these alternations, a Base64 → text payload that
// classifies as generic UTF-8 with no URL / IP / email and no
// PowerShell-flavoured cmdlet vocabulary would silently disappear from
// the sidebar even though the decode itself is meaningful.
//
// The pattern is a single safeRegex builtin — keep additions strictly
// literal alternations to avoid catastrophic-backtracking hazards.
const _EXEC_INTENT_RE = /\b(eval|exec|invoke|iex|powershell|pwsh|cmd\.exe|wscript|cscript|mshta|regsvr32|rundll32|certutil|bitsadmin|schtasks|wmic|finger|tftp|curl|wget|nltest|installutil|msbuild|downloadstring|downloadfile|frombase64string|new-object|start-process|shellexecute|invoke-expression|invoke-webrequest|set-executionpolicy|encodedcommand|fromcharcode|bash|zsh|ksh|dash|nc|ncat|netcat|socat|ssh|scp|rsync|telnet|chmod|chattr|crontab|systemctl|sudo|setuid|os\.system|os\.popen|os\.environ|sys\.argv|sys\.exit|asyncio\.run|subprocess|pty\.spawn|__import__|marshal\.loads|zlib\.decompress|codecs\.decode|base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|shell_exec|passthru|proc_open|preg_replace|create_function|file_get_contents|fsockopen|backtick|process\.env|process\.argv|require_once)\b|\bimport\s+\w|\bfrom\s+[\w.]+\s+import\b|\brequire\s*\(|\busing\s+(?:System|namespace)\b|\b(?:async\s+)?def\s+\w|\bfunction\s+\w|\bclass\s+\w|\bmodule\s+\w|\bpackage\s+\w|#include\s*[<"]|https?:\/\/|\/dev\/tcp\/|php:\/\/|(?:^|,)(?=([^,]*?data:))\2[^,]*;base64,/i; /* safeRegex: builtin */

// `_RETAIN_CLASSIFICATIONS` lists decoded-content classifications that are
// always worth surfacing even without an IOC or exec-keyword match (PE/ELF
// payloads, scripts, archives, encrypted/packed blobs in XOR contexts).
const _RETAIN_CLASSIFICATIONS = /pe executable|elf|mach-o|hta|powershell|vbscript|shell script|jscript|wsf|ole|pdf|rtf|java class|zip archive|rar archive|7-zip|gzip|zlib|deobfuscated command|encrypted\/packed/i;

// True when `text` is itself another encoding blob (base64 / hex /
// base32), not prose. Recursive scans of those blobs must drop the
// 64-char default floor — each onion layer shrinks by ~25%, so a
// 108-char outer blob becomes a 60-char inner blob that the default
// finder silently skips, and the whole chain is then pruned because
// the outer cleartext is "just more base64" with no IOC of its own.
function _nextLayerAggressive(text, already) {
  if (already) return true;
  if (!text || text.length < 16) return false;
  const compact = String(text).replace(/\s+/g, '');
  if (compact.length < 16 || compact.length / Math.max(1, String(text).trim().length) < 0.85) return false;
  if (/^[A-Za-z0-9+/=_-]+$/.test(compact)) return true;
  if (/^[A-Z2-7=]+$/.test(compact)) return true;
  if (/^[0-9a-fA-F]+$/.test(compact) && (compact.length % 2) === 0) return true;
  return false;
}

class EncodedContentDetector {

  constructor(opts = {}) {
    // Bruteforce mode (kitchen-sink) has the highest cap because the
    // analyst is staring at a 200-char selection — depth 6 still costs
    // peanuts on that scope.
    this.maxRecursionDepth   = opts.maxRecursionDepth   || (opts.bruteforce ? 6 : 4);
    this.maxCandidatesPerType = opts.maxCandidatesPerType || (opts.bruteforce ? 200 : 50);
    // Aggressive mode lowers finder thresholds for selection-driven
    // decode (the analyst has explicitly highlighted a region they
    // suspect is encoded — accept higher noise in exchange for catching
    // shorter chains: 2-escape `\xHH` runs, 2-fragment string-concat,
    // etc.). Threaded through to nested detectors via the recursion
    // constructor calls inside `_processCandidate`.
    this._aggressive = !!opts.aggressive;
    // Bruteforce mode (one rung above aggressive) — only reached via the
    // "Decode selection" chip, never auto-fired. On top of `aggressive`'s
    // lowered thresholds it ALSO:
    //   • bypasses every whitelist filter (PEM / data: / MIME / hash /
    //     GUID / base32-context) — analyst is looking at a small region
    //     and has explicitly opted in;
    //   • drops the exec-keyword plausibility gates on the synthetic
    //     finders (Reversed / String Concat / Spaced Tokens /
    //     Comment-Stripped / Interleaved Separator);
    //   • extends ROT13 to ROT-1…ROT-25 over every quoted literal;
    //   • runs single-byte XOR unconditionally + adds 2/3/4-byte
    //     repeating-key crib analysis;
    //   • raises the secondary-finder wall-clock budget;
    //   • runs the new `interleaved-separator.js` finder for the
    //     `$\x00W\x00C\x00=…` / `a.b.c.d…` / `&#0;…` family.
    // Implies aggressive — every aggressive-only knob also fires.
    this._bruteforce = !!opts.bruteforce;
    if (this._bruteforce) this._aggressive = true;
    // Shared cumulative finder-budget object across the recursion tree.
    // The parent scan() lazily creates this on first use; child detectors
    // spawned by `_processCandidate` inherit the SAME reference (not a
    // copy) so total secondary-finder wall-clock is bounded by
    // FINDER_BUDGET_MS regardless of recursion depth. Without this, a
    // 5-deep UTF-16LE-PowerShell chain would burn 5 × 2.5 s = 12.5 s of
    // regex backtracking on the same shape of input at every layer.
    // Shape: { start: number, ms: number, exhausted: boolean, reason: string|null }
    this._finderBudget = opts._finderBudget || null;
  }


  // ── Helper: pick the right text decoder for a byte buffer ────────────────
  //
  // Recursion sites need to feed the inner detector a string, but the
  // bytes may be either UTF-8 or UTF-16LE depending on the encoding
  // chain. The canonical PowerShell `[Convert]::FromBase64String("…")`
  // shape produces UTF-16LE text every other byte (`H\x00e\x00…`).
  // Probing the first 64 bytes for a strong "every-other byte is 0x00"
  // signal lets us pick the correct decoder on the first try, without
  // relying on `_tryDecodeUTF8` rejecting the bytes via its NUL-control
  // heuristic (which works for ASCII-in-UTF16LE but is fragile for
  // other shapes — e.g. UTF-16LE with BOM, partially-mangled buffers,
  // or 1-byte-padded UTF-16LE that fails the even-length gate).
  // Falls back to UTF-8 → UTF-16LE → null in order; returns null if
  // neither yields a sufficiently long string.
  _decodeAsLikelyText(bytes, minLen = 32) {
    if (!bytes || bytes.length < minLen) return null;
    let nulEven = 0, nulOdd = 0;
    const sample = Math.min(64, bytes.length);
    for (let i = 0; i < sample; i++) {
      if (bytes[i] === 0) (i & 1 ? nulOdd++ : nulEven++);
    }
    const looksUTF16LE = nulOdd > sample * 0.4 || nulEven > sample * 0.4;
    if (looksUTF16LE && typeof this._tryDecodeUTF16LE === 'function') {
      const u16 = this._tryDecodeUTF16LE(bytes);
      if (u16 && u16.length > minLen) return u16;
    }
    const u8 = this._tryDecodeUTF8(bytes);
    if (u8 && u8.length > minLen) return u8;
    if (!looksUTF16LE && typeof this._tryDecodeUTF16LE === 'function') {
      const u16 = this._tryDecodeUTF16LE(bytes);
      if (u16 && u16.length > minLen) return u16;
    }
    return null;
  }

  // The most the next inflate of the scan may produce: a stream at most
  // PARSER_LIMITS.ENCODED_INFLATE_MAX, and the file's streams together
  // ENCODED_INFLATE_TOTAL (shared by its layers through the finder
  // budget). Each inflated layer is read again as text and kept on its
  // finding, so a file of many small bombs is bounded as a whole. 0 once
  // the total is spent.
  _inflateCap() {
    const fb = this._finderBudget || this;
    const total = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.ENCODED_INFLATE_TOTAL) || 32 * 1024 * 1024;
    const max = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.ENCODED_INFLATE_MAX) || 16 * 1024 * 1024;
    const left = total - (fb.inflated || 0);
    if (left <= 0) { this._inflateRefused(); return 0; }
    return Math.min(max, left);
  }

  // After an inflate with `cap`: what it produced is spent; a stream not
  // read when the file's total, not the stream's own cap, was the bound
  // is said on the scan's budget stub.
  _inflateDone(cap, result) {
    const fb = this._finderBudget || this;
    const n = result && result.data ? result.data.length : 0;
    fb.inflated = (fb.inflated || 0) + n;
    const max = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.ENCODED_INFLATE_MAX) || 16 * 1024 * 1024;
    if (!n && cap && cap < max) this._inflateRefused();
  }

  _inflateRefused() {
    const fb = this._finderBudget;
    const total = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.ENCODED_INFLATE_TOTAL) || 32 * 1024 * 1024;
    if (fb && !fb.inflateRefused) fb.inflateRefused = 'Encoded-content scan: compressed layers past ' + Math.round(total / 1048576) + ' MiB in all were not inflated';
  }

  // ── Helper: recursively prepend a chain prefix to a finding subtree ──
  //
  // `_processCandidate` builds an `innerFindings` array via a child
  // detector and needs to stamp its own `[candidate.type]` (the parent's
  // pre-classifier chain) onto every descendant's `chain` so the deepest
  // finding's `chain` reflects the FULL ancestor lineage from root to
  // leaf.
  //
  // The prior implementation only mutated direct children (a flat for-of
  // over `innerFindings`), so a chain of N nested peels surfaced as a
  // 3-element string `[parent, self, classifier]` at every grandchild —
  // visually capping the deobfuscation card at "2 layers" no matter how
  // deep the unwrap. The bug was hidden until the recursion-unblock fix
  // landed because pre-fix recursion stalled at depth 2 anyway.
  //
  // Recursive walk is safe because `innerFindings` is a tree (each
  // finding object is owned by exactly one parent's array; the detector
  // never aliases a finding into multiple parents).
  _prependChainRecursive(f, parentChain) {
    if (!f) return;
    f.chain = [...parentChain, ...(f.chain || [])];
    f.depth = (f.depth || 0) + 1;
    if (Array.isArray(f.innerFindings)) {
      for (const ch of f.innerFindings) {
        this._prependChainRecursive(ch, parentChain);
      }
    }
  }

  // ── Helper: propagate severity & IOCs from inner findings ────────────────
  static _propagateInnerFindings(severity, iocs, innerFindings) {
    if (!innerFindings || innerFindings.length === 0) return severity;
    const sevRank = { critical: 4, high: 3, medium: 2, info: 1 };
    const seen = new Set(iocs.map(i => i.url));
    for (const inner of innerFindings) {
      if ((sevRank[inner.severity] || 0) > (sevRank[severity] || 0)) {
        severity = inner.severity;
      }
      if (inner.iocs) {
        for (const ioc of inner.iocs) {
          if (!seen.has(ioc.url)) {
            seen.add(ioc.url);
            iocs.push(ioc);
          }
        }
      }
    }
    return severity;
  }

  // Does a finding say nothing that one of `list` does not: the same
  // encoding, a severity at least as high, every indicator in it?
  static _sameOrLess(f, list) {
    const sevRank = { critical: 4, high: 3, medium: 2, info: 1 };
    const keys = (x) => (x.iocs || []).map(i => (i.type || '') + '\u0000' + (i.url || ''));
    const mine = keys(f);
    return list.some(g => g.encoding === f.encoding
      && (sevRank[g.severity] || 0) >= (sevRank[f.severity] || 0)
      && mine.every(k => keys(g).includes(k)));
  }

  // ── Magic byte signatures for decoded binary identification ──────────────
  // Format tags that name a script language (`RendererRegistry.
  // _sniffScriptKind`, plus the formats that are one language).
  static SCRIPT_TAGS = new Set(['ps1', 'bash', 'bat', 'vbs', 'vba', 'js', 'py', 'perl', 'php', 'ruby', 'lua', 'scpt']);

  static MAGIC_BYTES = [
    { magic: [0x4D, 0x5A],                     ext: '.exe',  type: 'PE Executable' },
    { magic: [0x50, 0x4B, 0x03, 0x04],         ext: '.zip',  type: 'ZIP Archive' },
    { magic: [0x25, 0x50, 0x44, 0x46],         ext: '.pdf',  type: 'PDF Document' },
    { magic: [0xD0, 0xCF, 0x11, 0xE0],         ext: '.ole',  type: 'OLE/CFB Document' },
    { magic: [0x1F, 0x8B],                     ext: '.gz',   type: 'Gzip Compressed' },
    { magic: [0x78, 0x9C],                     ext: '.zlib', type: 'Zlib Compressed (default)' },
    { magic: [0x78, 0xDA],                     ext: '.zlib', type: 'Zlib Compressed (best)' },
    { magic: [0x78, 0x01],                     ext: '.zlib', type: 'Zlib Compressed (no/low)' },
    { magic: [0x78, 0x5E],                     ext: '.zlib', type: 'Zlib Compressed (fast)' },
    { magic: [0x52, 0x61, 0x72, 0x21],         ext: '.rar',  type: 'RAR Archive' },
    { magic: [0x7F, 0x45, 0x4C, 0x46],         ext: '.elf',  type: 'ELF Binary' },
    { magic: [0x89, 0x50, 0x4E, 0x47],         ext: '.png',  type: 'PNG Image' },
    { magic: [0xFF, 0xD8, 0xFF],               ext: '.jpg',  type: 'JPEG Image' },
    { magic: [0xCA, 0xFE, 0xBA, 0xBE],         ext: '.class', type: 'Java Class' },
    { magic: [0xCF, 0xFA, 0xED, 0xFE],         ext: '.macho', type: 'Mach-O Binary' },
    { magic: [0x37, 0x7A, 0xBC, 0xAF],         ext: '.7z',  type: '7-Zip Archive' },
    { magic: [0xEF, 0xBB, 0xBF],               ext: '.txt',  type: 'UTF-8 BOM Text' },
  ];

  // ── Text-based signatures at the start of decoded content ────────────────
  static TEXT_SIGNATURES = [
    { pattern: /^<script/i,                         ext: '.html', type: 'HTML/Script' },
    { pattern: /^<HTA:APPLICATION/i,                ext: '.hta',  type: 'HTA Application' },
    { pattern: /^#!(\/usr\/bin|\/bin)\//,            ext: '.sh',   type: 'Shell Script' },
    { pattern: /^(Sub |Function |Dim |Private )/i,  ext: '.vbs',  type: 'VBScript' },
    // PowerShell anchor list — recognises the surfaces real-world PS
    // payloads actually start with after a Base64 → UTF-16LE unwrap:
    //   • $Var / function / param( — original keyword set;
    //   • IEX / Invoke-Expression / Invoke-Command (and the Verb-Noun
    //     cmdlet family using Microsoft's standard verbs from Get-Verb);
    //   • [scriptblock]::Create(...) and [System.*]::* / [Convert]::*
    //     style .NET calls used by the `[scriptblock]::Create(
    //     [System.Text.Encoding]::Unicode.GetString(
    //       [System.Convert]::FromBase64String("...")))` recursion shape.
    // Without this, layers 1..N of a recursive Unicode-base64 chain were
    // classified as generic 'UTF-16LE Text' (severity=info) and pruned.
    { pattern: /^\$[A-Za-z]|^function |^param\s*\(|^(?:I[Ee][Xx]|Invoke-|Get-|Set-|New-|Start-|Stop-|Add-|Out-|ConvertTo-|ConvertFrom-|Write-|Read-|Remove-|Test-|Select-|Where-|ForEach-|Import-|Export-|Enable-|Disable-|Register-|Unregister-)\b|^\[(?:scriptblock|System\.|Convert|Text\.Encoding|Reflection\.|Net\.|Diagnostics\.|IO\.)/i, ext: '.ps1', type: 'PowerShell' },
    { pattern: /^<\?xml\s/i,                        ext: '.xml',  type: 'XML Document' },
    { pattern: /^<!DOCTYPE\s|^<html/i,              ext: '.html', type: 'HTML Document' },
    { pattern: /^\{\\rtf/,                          ext: '.rtf',  type: 'RTF Document' },
  ];

  // ── Microsoft Script Encoder tables (decoders/encoding-decoders.js) ────
  // For an encoded character code (9, 32..127), the three plain characters
  // it stands for; which one applies is SCRIPT_ENCODER_PICK[position % 64].
  static SCRIPT_ENCODER_PICK = [0, 1, 2, 0, 1, 2, 1, 2, 2, 1, 2, 1, 0, 2, 1, 2, 0, 2, 1, 2, 0, 0, 1, 2, 2, 1, 0, 2, 1, 2, 2, 1,
    0, 0, 2, 1, 2, 1, 2, 0, 2, 0, 0, 1, 2, 0, 2, 1, 0, 2, 1, 2, 0, 0, 1, 2, 2, 0, 0, 1, 2, 0, 2, 1];
  static SCRIPT_ENCODER_TABLE = (() => {
    const rows = '9:576E7B 32:2E2D32 33:477530 34:7A5221 35:566029 36:42715B 37:6A5E38 38:2F4933 39:265C3D 40:496258 41:417D3A 42:342935 43:323665 44:5B2039 45:767C5C 46:727A56 47:437F73 48:386B66 49:39634E 50:703345 51:452B6B 52:686862 53:715159 54:4F6678 55:09765E 56:62317D 57:44644A 58:23546D 59:754371 61:7E3A60 63:5E7E53 65:774542 66:4A2C27 67:612A48 68:5D7472 69:222775 70:4B3731 71:6F4437 72:4E794D 73:3B5952 74:4C2F22 75:506F54 76:67266A 77:2A7247 78:7D6A64 79:74392D 80:547B20 81:2B3F7F 82:2D382E 83:2C774C 84:30675D 85:6E537E 86:6B476C 87:66346F 88:357879 89:255D74 90:213043 91:642326 92:4D5A76 93:525B25 94:636C24 95:3F482B 96:7B5528 97:787023 98:296941 99:282E34 100:734C09 101:59212A 102:332444 103:7F4E3F 104:6D5077 105:55093B 106:535655 107:7C7369 108:3A3561 109:5F6163 110:654B50 111:465867 112:583B51 113:315749 114:69224F 115:6C6D46 116:5A4D68 117:48257C 118:272836 119:5C4670 120:3D4A6E 121:24327A 122:79412F 123:373D5F 124:605F4B 125:514F5A 126:20422C 127:366557';
    const t = [];
    for (const r of rows.split(' ')) {
      const k = r.indexOf(':');
      const v = r.slice(k + 1);
      t[+r.slice(0, k)] = [parseInt(v.slice(0, 2), 16), parseInt(v.slice(2, 4), 16), parseInt(v.slice(4, 6), 16)];
    }
    return t;
  })();

  // ── High-confidence Base64 prefixes (known magic bytes when B64-encoded) ─
  static HIGH_CONFIDENCE_B64 = [
    { prefix: 'TVqQ', desc: 'PE executable (MZ)' },
    { prefix: 'TVpQ', desc: 'PE executable (MZ variant)' },
    { prefix: 'TVro', desc: 'PE executable (MZ variant)' },
    { prefix: 'H4sI', desc: 'Gzip compressed' },
    // A zlib header's two bytes are 16 bits; the third character of their
    // Base64 holds two bits of the first deflate byte, so each level is
    // four prefixes.
    ...['eJw', 'eJx', 'eJy', 'eJz'].map(prefix => ({ prefix, desc: 'Zlib compressed (default)' })),
    ...['eNo', 'eNp', 'eNq', 'eNr'].map(prefix => ({ prefix, desc: 'Zlib compressed (best)' })),
    ...['eAE', 'eAF', 'eAG', 'eAH'].map(prefix => ({ prefix, desc: 'Zlib compressed (no/low)' })),
    ...['eF4', 'eF5', 'eF6', 'eF7'].map(prefix => ({ prefix, desc: 'Zlib compressed (fast)' })),
    { prefix: 'UEsD', desc: 'ZIP archive (PK)' },
    { prefix: 'JVBE', desc: 'PDF document (%PDF)' },
    { prefix: '0M8R', desc: 'OLE/CFB document' },
    { prefix: 'UmFy', desc: 'RAR archive' },
    { prefix: 'N3q8', desc: '7-Zip archive' },
    { prefix: 'f0VM', desc: 'ELF binary' },
    // `http://` / `https://` both base64-encode to a string starting
    // with `aHR0c`. Short URL blobs (under the 64-char default floor)
    // are a common onion inner layer and a common one-liner payload;
    // the prefix is specific enough that the rescue pass can auto-decode
    // them without opening the floodgates on random identifiers.
    { prefix: 'aHR0c', desc: 'Base64-encoded http(s) URL' },
  ];

  // ════════════════════════════════════════════════════════════════════════
  // PUBLIC API
  // ════════════════════════════════════════════════════════════════════════

  /**
   * Scan content for encoded/compressed blobs.
   * @param {string}     textContent  Text representation of the file.
   * @param {Uint8Array} rawBytes     Raw file bytes.
   * @param {object}     context      { fileType, formatTag, existingIOCs, mimeAttachments }
   * @returns {Promise<Array>}  Array of finding objects.
   */
  async scan(textContent, rawBytes, context = {}) {
    const findings = [];

    // Stash the source text on `this` so `_processCandidate` can run the
    // XOR-context check (`_hasXorContext`) against the surrounding ±200
    // chars when a Char-Array / Base64 / Hex decode produces high-entropy
    // bytes. The synthetic XOR finding is emitted from inside
    // `_processCandidate`. See src/decoders/xor-bruteforce.js.
    this._scanText = (typeof textContent === 'string') ? textContent : '';

    // The budget shared by the whole recursion (see below): created here,
    // so that the primary finders' carrier probes (`_carrierEvidence`)
    // count on it too; its clock starts after them.
    const isRootScan = !this._finderBudget;
    if (isRootScan) this._finderBudget = { start: 0, ms: 0, exhausted: false, reason: null };
    // The file itself, for a script that reads its own text
    // (jscript-obfuscation.js, `WScript.ScriptFullName`): the root text
    // and its bytes; a decoded layer is not the file.
    if (isRootScan && typeof textContent === 'string' && rawBytes instanceof Uint8Array) {
      this._finderBudget.selfText = textContent;
      this._finderBudget.selfBytes = rawBytes;
    }

    // ── Primary finders: tight patterns, always run. ────────────────────

    // Base64 / Hex / Base32 / compressed-blob finders use anchored
    // patterns where match cost is dominated by decode-and-classify
    // (already capped via `maxCandidatesPerType`).
    const b64Candidates = this._findBase64Candidates(textContent, context);
    const hexCandidates = this._findHexCandidates(textContent, context);
    const b32Candidates = this._findBase32Candidates(textContent, context);

    // ── Secondary finders + cmd-obfuscation: regex-heavy, bounded. ──────
    // The secondary family (URL-enc, HTML entities, Unicode escapes, char
    // arrays, octal, Script.Encode, space-hex, ROT13, split-join) and the
    // CMD / PowerShell obfuscation finders historically had at least two
    // patterns with catastrophic-backtracking exposure on adversarial
    // inputs (rot13, backtick-escape). Bound them with an input-size gate
    // and a cumulative wall-clock budget so a hostile sample can never
    // hang the worker even if a future regex regresses.
    const finderMaxBytes  = (typeof PARSER_LIMITS !== 'undefined') ? PARSER_LIMITS.FINDER_MAX_INPUT_BYTES : (4 * 1024 * 1024);
    // Bruteforce mode (kitchen-sink decode of an analyst-selected region)
    // gets a much fatter wall-clock budget — selections are by definition
    // small, so the regex-cost we're guarding against is bounded by input
    // size, not by the budget.
    const finderBudgetMs  = this._bruteforce
      ? 8_000
      : ((typeof PARSER_LIMITS !== 'undefined') ? PARSER_LIMITS.FINDER_BUDGET_MS : 2_500);

    // Cumulative budget: parent detector lazily creates a shared object
    // on first scan(); child detectors spawned during recursion inherit
    // the SAME reference via constructor `opts._finderBudget` so the
    // 2.5 s wall-clock spans the entire recursion tree, not 2.5 s per
    // depth (which would let a 5-layer chain burn 12.5 s of regex
    // backtracking on the same shape of UTF-16LE PowerShell text).
    // `isRootScan` is true only for the outermost detector — used below
    // to gate the single-stub diagnostic emission so child detectors
    // don't duplicate the breadcrumb at every recursion depth.
    if (isRootScan) {
      this._finderBudget.start = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
      this._finderBudget.ms = finderBudgetMs;
    }
    const budget          = this._finderBudget;
    const oversize        = (typeof textContent === 'string') && textContent.length > finderMaxBytes;
    if (oversize && !budget.reason) {
      budget.reason = `Encoded-content secondary scan skipped: text size ${textContent.length.toLocaleString()} bytes exceeds finder cap of ${finderMaxBytes.toLocaleString()} bytes`;
    }

    const _runFinder = (fn, text) => {
      if (oversize || budget.exhausted) return [];
      const now = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
      if (now - budget.start > budget.ms) {
        budget.exhausted = true;
        if (!budget.reason) {
          budget.reason = `Encoded-content secondary scan truncated: cumulative finder budget of ${budget.ms} ms exhausted (partial coverage)`;
        }
        return [];
      }
      try {
        return fn.call(this, text === undefined ? textContent : text, context) || [];
      } catch (err) {
        // Treat any per-finder failure (regex backtracking abort, etc.)
        // as a "skip the rest" signal — we'd rather lose secondary
        // coverage than hang the worker.
        if (err && err.name === 'AbortError') throw err;
        budget.exhausted = true;
        if (!budget.reason) {
          budget.reason = `Encoded-content secondary scan aborted: ${(err && err.message) || 'finder error'}`;
        }
        return [];
      }
    };

    // Script-syntax finders read source code: variable assignments,
    // backticks, comment markers, concatenation operators. The text of a
    // native binary is a dump of unrelated strings where those shapes
    // line up by chance (`$1$2$3` format strings, a backtick near a `<?`),
    // so they are skipped for PE / ELF / Mach-O. Encoded and compressed
    // blobs are still found, and what they decode to is scanned with
    // every finder. A selection-driven decode runs everything.
    const fmt = context && context.formatTag;
    const skipScriptFinders = (fmt === 'pe' || fmt === 'elf' || fmt === 'macho' || fmt === 'filterlist')
      && !this._aggressive && !this._bruteforce;
    const _runScriptFinder = (fn, text) => (skipScriptFinders ? [] : _runFinder(fn, text));
    // A finder for one language's syntax (PowerShell variables, bash
    // quoting, Python aliases, PHP backticks, AppleScript) reads another
    // language's ordinary code as that obfuscation: a JavaScript template
    // literal is a PHP backtick, a `$'…'` in a JSON message is ANSI-C
    // quoting. When the host knows the file is a script in some language
    // (`formatTag` from `RendererRegistry._sniffScriptKind`), only that
    // language's finders run, unless the script starts the other
    // language's interpreter (a JScript dropper that runs PowerShell);
    // untagged text (`plaintext`) gets them all.
    const SCRIPT_TAGS = EncodedContentDetector.SCRIPT_TAGS;
    const _text = typeof textContent === 'string' ? textContent : '';
    const _runLangFinder = (fn, langs, launches, text) => {
      if (fmt && SCRIPT_TAGS.has(fmt) && !langs.includes(fmt) && !this._aggressive && !this._bruteforce
          && !(launches && launches.test(_text))) return [];
      return _runScriptFinder(fn, text);
    };
    // PHP runs only between its open tags, so untagged text (Markdown's
    // inline `code`, a source map's template literals) without one is not
    // read as PHP. A decoded payload is still scanned for it: the PHP
    // rules see it through the decoded-payload YARA pass.
    const phpText = fmt === 'php' || /<\?(?:php\b|=)/i.test(textContent || '');
    const _runPhpFinder = (fn) => ((phpText || this._aggressive || this._bruteforce) ? _runLangFinder(fn, ['php']) : []);

    const urlEncCandidates       = _runFinder(this._findUrlEncodedCandidates);
    const htmlEntCandidates      = _runFinder(this._findHtmlEntityCandidates);
    const unicodeEscCandidates   = _runFinder(this._findUnicodeEscapeCandidates);
    const charArrayCandidates    = _runFinder(this._findCharArrayCandidates);
    const octalCandidates        = _runFinder(this._findOctalEscapeCandidates);
    const scriptEncCandidates    = _runFinder(this._findScriptEncodedCandidates);
    const spaceHexCandidates     = _runFinder(this._findSpaceDelimitedHexCandidates);
    const rot13Candidates        = _runFinder(this._findRot13Candidates);
    const splitJoinCandidates    = _runScriptFinder(this._findSplitJoinCandidates);
    const jsHexEscCandidates     = _runFinder(this._findJsHexEscapeCandidates);
    const reverseCandidates      = _runFinder(this._findReverseStringCandidates);
    const concatCandidates       = _runScriptFinder(this._findStringConcatCandidates);
    const spacedTokenCandidates  = _runScriptFinder(this._findSpacedTokenCandidates);
    const commentObfCandidates   = _runScriptFinder(this._findCommentObfuscationCandidates);
    const cmdObfCandidates       = _runScriptFinder(this._findCommandObfuscationCandidates);
    const psVarResCandidates     = _runLangFinder(this._findPsVariableResolutionCandidates, ['ps1', 'bat', 'vbs', 'wsf', 'hta'], /\b(?:powershell|pwsh)(?:\.exe)?\b/i);
    // JS string-array obfuscation resolver (obfuscator.io shape).
    // Defensively guarded so a missing prototype method doesn't blow up
    // the bundle if the mixin order regresses.
    const jsStringArrayCandidates = (typeof this._findJsStringArrayCandidates === 'function')
      ? _runScriptFinder(this._findJsStringArrayCandidates)
      : [];
    // Bash / POSIX-shell obfuscation finder. Emits the same
    // `cmd-obfuscation` candidate shape as cmd-obfuscation.js and
    // ps-mini-evaluator.js so the `_processCommandObfuscation`
    // post-processor (severity scoring, IOC mirroring, ClickFix marks)
    // is reused unchanged. Defensively guarded against mixin-order
    // regressions.
    const bashObfCandidates       = (typeof this._findBashObfuscationCandidates === 'function')
      ? _runLangFinder(this._findBashObfuscationCandidates, ['bash'], /\b(?:ba|z)?sh\s+-c\b|\/bin\/(?:ba|z)?sh\b/)
      : [];
    // Python obfuscation finder. Emits the same `cmd-obfuscation`
    // candidate shape (six branches: P1 zlib+base64 carrier, P2 marshal
    // loads, P3 codecs.decode, P4 char-array reassembly, P5 builtin
    // string-concat, P6 subprocess/os.system/socket sinks). Defensively
    // guarded against mixin-order regressions.
    const pyObfCandidates         = (typeof this._findPythonObfuscationCandidates === 'function')
      ? _runLangFinder(this._findPythonObfuscationCandidates, ['py'], /\bpython[23w]?(?:\.exe)?\s+-c\b/i)
      : [];
    // PHP webshell / dropper finder. Emits the same `cmd-obfuscation`
    // candidate shape (six branches: PHP1 eval(decoder-onion), PHP2
    // variable-variables, PHP3 chr/pack reassembly, PHP4 preg_replace
    // /e modifier, PHP5 superglobal eval, PHP6 data:/php:// stream
    // wrapper include). Defensively guarded.
    const phpObfCandidates        = (typeof this._findPhpObfuscationCandidates === 'function')
      ? _runPhpFinder(this._findPhpObfuscationCandidates)
      : [];
    // AppleScript / JXA char-code reassembly finder. Emits the same
    // `cmd-obfuscation` candidate shape as the rest of the decoder
    // family (two branches: AS1 `&`-concatenation chain of
    // `(ASCII character N)` / `(character id N)` / `(string id {…})` /
    // "literal" operands; AS2 standalone `string id {…}` literal array).
    // Downstream `_processCommandObfuscation` handles severity and IOC
    // extraction; a reassembled `curl … https://C2` payload then flows
    // into bash-obfuscation.js on sidebar "Load for analysis".
    // Defensively guarded against mixin-order regressions.
    const appleScriptObfCandidates = (typeof this._findAppleScriptObfuscationCandidates === 'function')
      ? _runLangFinder(this._findAppleScriptObfuscationCandidates, ['scpt'], /\bosascript\b/)
      : [];
    // JS additional obfuscator shapes — packer.js (Dean Edwards),
    // aaencode/jjencode (Hasegawa pure-symbol encoders), and
    // Function-wrapper carriers (Function(atob('...'))(),
    // Function(unescape('...'))(), Function.constructor RCE).
    // Defensively guarded against mixin-order regressions.
    const jsPackerCandidates      = (typeof this._findJsPackerCandidates === 'function')
      ? _runScriptFinder(this._findJsPackerCandidates)
      : [];
    const jsAaJjCandidates        = (typeof this._findJsAaJjEncodeCandidates === 'function')
      ? _runScriptFinder(this._findJsAaJjEncodeCandidates)
      : [];
    const jsFnWrapperCandidates   = (typeof this._findJsFunctionWrapperCandidates === 'function')
      ? _runScriptFinder(this._findJsFunctionWrapperCandidates)
      : [];
    // VBScript / VBA evaluator (vbs-obfuscation.js): the script's string
    // expressions resolved, Execute / Eval layers followed. HTA / WSF /
    // HTML pages give it their VBScript blocks. Its candidates go through
    // `_processScriptEvalCandidate` (script-eval.js), which keeps one only
    // when it reveals something the source does not say.
    const VBS_LAUNCH = /\b(?:wscript|cscript|mshta)(?:\.exe)?\b|\bvbscript:/i;
    const vbsEvalCandidates = (typeof this._findVbsObfuscationCandidates === 'function')
      ? _runLangFinder(this._findVbsObfuscationCandidates, ['vbs', 'vba'], VBS_LAUNCH)
      : [];
    // JScript / JavaScript evaluator (jscript-obfuscation.js), the same
    // contract, whatever the sniff called the text: the evaluator reads it
    // and runs only when it reads as JavaScript (a WSH dropper is often
    // tagged plain text, bash or VBScript by its first lines).
    const jsEvalCandidates = (typeof this._findJScriptObfuscationCandidates === 'function')
      ? _runScriptFinder(this._findJScriptObfuscationCandidates)
      : [];
    // PowerShell evaluator (ps-obfuscation.js), the same contract.
    const psEvalCandidates = (typeof this._findPowerShellObfuscationCandidates === 'function')
      ? _runLangFinder(this._findPowerShellObfuscationCandidates, ['ps1'], /\b(?:powershell|pwsh)(?:\.exe)?\b/i)
      : [];
    // cmd.exe reader (cmd-eval.js), the same contract. A command line that
    // starts cmd.exe or PowerShell is cmd.exe's, whatever it is tagged.
    const cmdEvalCandidates = (typeof this._findCmdEvalCandidates === 'function')
      ? _runLangFinder(this._findCmdEvalCandidates, ['bat'], /^\s*["']?(?:[A-Za-z]:\\[^\r\n"]*\\)?(?:cmd|powershell|pwsh)(?:\.exe)?["']?(?=[\s,;/"^]|$)/i)
      : [];
    // Interleaved-separator finder (`$\x00W\x00C\x00=…`, `a.b.c.d…`,
    // `&#0;A&#0;B…`). Defensively guarded so a missing prototype method
    // doesn't blow up the bundle if the mixin order regresses.
    const interleavedCandidates  = (typeof this._findInterleavedSeparatorCandidates === 'function')
      ? _runFinder(this._findInterleavedSeparatorCandidates)
      : [];

    // Surface a single info-level finding so the analyst knows the
    // secondary scan ran in degraded mode. Without this, an oversize
    // input would silently miss URL-encoded / char-array / cmd-obfusc
    // matches with no breadcrumb in the sidebar. Only the outermost
    // (root) detector emits this stub — child detectors share the same
    // budget object and would otherwise duplicate the breadcrumb at
    // every recursion depth.
    const budgetStub = () => ({
      type: 'encoded-content',
      severity: 'info',
      encoding: 'finder-budget',
      offset: 0,
      length: 0,
      decodedSize: 0,
      decodedBytes: null,
      chain: ['finder-budget'],
      classification: { type: null, ext: null },
      entropy: 0,
      hint: budget.reason,
      iocs: [],
      innerFindings: [],
      autoDecoded: false,
      canLoad: false,
      snippet: '',
    });
    const budgetSaid = !!(isRootScan && budget.reason);
    if (budgetSaid) findings.push(budgetStub());


    // Find compressed-blob candidates in the raw bytes (zlib / gzip / etc.).
    const compressedCandidates = this._findCompressedBlobCandidates(rawBytes, context);

    // ── Cross-finder dedupe: Hex-inside-Base64 ───────────────────────────
    // The Base64 alphabet ([A-Za-z0-9+/-_]) is a strict superset of the
    // Hex alphabet ([0-9a-fA-F]) on the lowercase / decimal subset. Any
    // long contiguous Base64 run that happens to contain a window of
    // pure [0-9a-f] characters produces a shadow Hex candidate at an
    // overlapping offset. Both go on to recurse independently in
    // `_processCandidate`, producing two top-level findings against
    // the same byte range — and in bruteforce mode the shadow Hex
    // recursion contributes disproportionately to the innerFindings
    // tree (it interprets the base64 bytes as hex, gets garbled bytes,
    // and continues scanning).
    //
    // Drop a Hex candidate whose [offset, offset+length) is fully
    // contained inside a Base64 candidate's span ONLY when the
    // swallowing Base64 span actually contains at least one character
    // outside the hex subset [0-9a-fA-F]: uppercase G-Z, lowercase
    // g-z, or base64 punctuation (`+`, `/`, `=`, URL-safe `-`, `_`).
    // Any such character proves the bytes can only be read as base64,
    // so the shadow Hex finding is a coincidence of the alphabet
    // overlap and is safely dropped.
    //
    // When the swallowing Base64 span is itself pure [0-9a-fA-F]
    // (e.g. an outer hex blob in a Hex → Base64 → … onion: contiguous
    // hex characters are simultaneously valid base64), keep BOTH
    // candidates and let `_processCandidate` recurse. The Hex reading
    // is the more specific one (16-char vs 64-char alphabet) and is
    // typically what discovers the inner Base64 → script chain on
    // these fixtures — dropping it silently loses the entire
    // recursion subtree. A legitimate Base64 → Hex chain (mixed-
    // alphabet base64 that decodes to a hex string) is still
    // discovered via the recursive inner scan inside
    // `_processCandidate` on the kept Base64 candidate.
    const _hexFiltered = [];
    // Match any base64-alphabet character NOT in the hex subset
    // [0-9a-fA-F]: uppercase G-Z, lowercase g-z, base64 punctuation
    // (`+`, `/`, `=`, URL-safe `-` and `_`). If `b.raw` contains at
    // least one such character, the bytes can only be base64 and the
    // overlapping Hex finding is a coincidence of the alphabet overlap.
    // If `b.raw` is entirely [0-9a-fA-F], the two readings are
    // ambiguous; keep the Hex candidate so its recursion root survives
    // (a Hex → Base64 → … onion whose outer layer is contiguous hex
    // characters is also valid base64 by coincidence).
    const _NON_HEX_B64_CHAR = /[G-Zg-z+/=_-]/; /* safeRegex: builtin */
    for (const h of hexCandidates) {
      const hEnd = h.offset + h.length;
      const swallowed = b64Candidates.some(b => {
        if (!(h.offset >= b.offset && hEnd <= (b.offset + b.length))) return false;
        // A `0x` before the digits is hex's own prefix, not Base64
        // (AutoIt's `BinaryToString("0x4D5A…")`, an `eth_call` answer).
        const bRaw = (b.raw || '').replace(/^0[xX]/, '');
        return _NON_HEX_B64_CHAR.test(bRaw);
      });
      if (!swallowed) _hexFiltered.push(h);
    }

    // Decode and classify every candidate.
    for (const cand of b64Candidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of _hexFiltered) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of b32Candidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of urlEncCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of htmlEntCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of unicodeEscCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of charArrayCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of octalCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of scriptEncCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of spaceHexCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of rot13Candidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of splitJoinCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of jsHexEscCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of reverseCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of concatCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of spacedTokenCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of commentObfCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of interleavedCandidates) {
      const result = await this._processCandidate(cand, 0);
      if (result) findings.push(result);
    }
    for (const cand of cmdObfCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    for (const cand of psVarResCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    for (const cand of jsStringArrayCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    for (const cand of bashObfCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    for (const cand of pyObfCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    for (const cand of phpObfCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    for (const cand of appleScriptObfCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    for (const cand of jsPackerCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    for (const cand of jsAaJjCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    for (const cand of jsFnWrapperCandidates) {
      const result = await this._processCommandObfuscation(cand);
      if (result) findings.push(result);
    }
    // (`asFirst`: each as it would be without the second evaluation of
    // a JScript run, `_asFirst`, script-eval.js; what the second reading
    // below is compared with, so it keeps what it would keep without.)
    const asWritten = [], asFirst = [];
    const firstOf = (f) => (f._asFirst === undefined ? f : f._asFirst);
    for (const cand of vbsEvalCandidates.concat(jsEvalCandidates, psEvalCandidates, cmdEvalCandidates)) {
      const result = await this._processScriptEvalCandidate(cand, textContent);
      if (result) { findings.push(result); asWritten.push(result); if (firstOf(result)) asFirst.push(firstOf(result)); }
    }
    // The evaluators' stops and skips that no finding shows (script-eval.js).
    if (isRootScan && typeof this._scriptEvalIncomplete === 'function') {
      for (const stub of this._scriptEvalIncomplete()) findings.push(stub);
      for (const stub of this._scriptEvalBehaviourStubs()) findings.push(stub);
    }
    for (const cand of compressedCandidates) {
      const result = await this._processCompressedCandidate(cand, rawBytes);
      if (result) findings.push(result);
    }

    // The second reading of an HTTP exchange saved as text (`SecondHand`):
    // the JavaScript and VBScript evaluators once more on the text with its
    // HTTP heads blanked (same offsets), the reading in which an Accept
    // header of any type does not open a block comment that swallows the
    // script. It is made here only: for the root scan's text (the file's
    // own), once, after every finder, carrier, scan of what a carrier
    // decodes to and evaluator of the text as written. A decoded layer is
    // read as any text, never with a head cut, so this reading can neither
    // come before nor cost anything of the text as written: it takes what
    // is left of the file's budgets, and when nothing is left it is not
    // made and one row says so. What it adds is kept; it never replaces
    // the first reading (a head can be code: a request line that is an
    // expression, a header that is a label), and a finding that reading
    // already made (the same evaluator, at least as severe, every
    // indicator in it) is not made twice. Its own stops are said as the
    // first reading's are, and so is the finder clock when it stopped this
    // reading. The PowerShell and cmd.exe evaluators and the other finders
    // read the text as written only (those interpreters run a file line
    // by line past the lines that fail). Text past the finders' size cap
    // is read by neither evaluator reading, and the budget row says so.
    const cutText = (isRootScan && !oversize && typeof SecondHand !== 'undefined' && typeof textContent === 'string')
      ? SecondHand.blankHttp(textContent) : textContent;
    if (cutText !== textContent) {
      const t = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
      const eb = budget.scriptEval;
      const clockLeft = !budget.exhausted && t - budget.start <= budget.ms;
      const evalLeft = !eb || (!eb.spent && eb.steps < eb.maxSteps && t <= eb.deadline);
      if (!clockLeft || !evalLeft) {
        const why = !clockLeft
          ? (budget.reason || ('the finder budget of ' + budget.ms + ' ms was spent on the text as written'))
          : 'the script evaluators\' budget went to the text as written: ' + (eb.spent || (eb.steps >= eb.maxSteps ? 'step budget of ' + eb.maxSteps.toLocaleString() + ' spent' : 'time budget spent'));
        const stub = budgetStub();
        stub.encoding = 'script-eval-incomplete';
        stub.chain = ['script-eval-incomplete'];
        stub.hint = 'the text behind its HTTP head was not read a second time (' + why + ')';
        stub._detectionOnly = true;
        stub._incomplete = { what: 'the text behind its HTTP head was not read a second time', why };
        findings.push(stub);
      } else {
        const notesBefore = (eb && eb.notes) ? eb.notes.length : 0;
        const doneBefore = (eb && eb.behaviours) ? eb.behaviours.length : 0;
        const vbsCutCandidates = (typeof this._findVbsObfuscationCandidates === 'function')
          ? _runLangFinder(this._findVbsObfuscationCandidates, ['vbs', 'vba'], VBS_LAUNCH, cutText)
          : [];
        const jsCutCandidates = (typeof this._findJScriptObfuscationCandidates === 'function')
          ? _runScriptFinder(this._findJScriptObfuscationCandidates, cutText)
          : [];
        for (const cand of vbsCutCandidates.concat(jsCutCandidates)) {
          const result = await this._processScriptEvalCandidate(cand, cutText);
          if (!result) continue;
          // (Kept where it would be without the second evaluation, or
          // where it says more than a finding of the first reading.)
          const r1 = firstOf(result);
          if ((r1 && !EncodedContentDetector._sameOrLess(r1, asFirst)) || !EncodedContentDetector._sameOrLess(result, asWritten)) findings.push(result);
        }
        if (!budgetSaid && budget.reason) findings.push(budgetStub());
        if (typeof this._scriptEvalIncomplete === 'function') {
          for (const stub of this._scriptEvalIncomplete().slice(notesBefore)) findings.push(stub);
          for (const stub of this._scriptEvalBehaviourStubs(doneBefore)) findings.push(stub);
        }
      }
    }

    // The file's inflate total (`_inflateCap`), reached while
    // the candidates were decoded, is said the same way.
    if (isRootScan && budget.inflateRefused) {
      const stub = budgetStub();
      stub.hint = budget.inflateRefused;
      findings.push(stub);
    }
    // And the carrier probes (`_carrierProbe`, base64-hex.js): the runs
    // that start like a gzip or zlib stream and were not checked once the
    // file's probes were spent, any of which may be a carrier.
    if (isRootScan && budget.carrierUnprobed) {
      const stub = budgetStub();
      stub.hint = 'Encoded-content scan: ' + budget.carrierUnprobed.toLocaleString() + ' more run' + (budget.carrierUnprobed === 1 ? '' : 's')
        + ' that start like a gzip or zlib stream were not inflated to check them (the file\'s ' + (budget.carrierProbes || 0).toLocaleString()
        + ' checks were spent); a carrier among them may be missed';
      findings.push(stub);
    }

    // ── FP-suppression post-scan filter (strict-default mode) ───────────
    // In bruteforce / kitchen-sink mode the analyst has explicitly
    // selected a region they suspect is encoded — they want EVERY hit
    // including noisy ones, so the prune pass is skipped there. In all
    // other modes (default + aggressive), drop findings without IOCs,
    // recognized executable/script classifications, or exec-intent
    // keywords in their decoded text. See `_pruneFindings` for the full
    // retention predicate.
    if (!this._bruteforce) {
      return this._pruneFindings(findings);
    }

    return findings;
  }

  // ── FP-suppression post-scan filter ──────────────────────────────────────
  // Recursively walk the findings tree (top-level + every `innerFindings`
  // subtree) and drop any finding that doesn't satisfy at least one
  // retention rule:
  //   1. severity is `high` or `critical` (e.g. detected PE payload)
  //   2. has at least one extracted IOC (URL / IP / domain)
  //   3. classification matches `_RETAIN_CLASSIFICATIONS` (PE/ELF/script/
  //      archive/encrypted-packed)
  //   4. cmd-obfuscation finding whose deobfuscated text matches
  //      `SENSITIVE_CMD_KEYWORDS` (powershell, cmd, regsvr32, certutil…)
  //   5. decoded text matches `_EXEC_INTENT_RE` (LOLBin / cmdlet / URL
  //      vocabulary)
  //   6. has at least one surviving inner-finding child after recursive
  //      prune (so an intermediate carrier whose subtree contains a real
  //      hit is retained as the chain anchor)
  //
  // Children are pruned BEFORE the parent so rule 6 sees the post-prune
  // subtree. The `finder-budget` info stub is always retained — it's a
  // diagnostic breadcrumb, not a noise finding.
  _pruneFindings(findings) {
    if (!Array.isArray(findings) || findings.length === 0) return findings;
    const kept = [];
    for (const f of findings) {
      if (!f || typeof f !== 'object') continue;
      // Always retain the secondary-scan diagnostic stub, and the script
      // evaluators' notes of what they did not finish and of what a
      // script does.
      if (f.encoding === 'finder-budget' || f._incomplete || f._behaviour) {
        kept.push(f);
        continue;
      }
      // Prune children first.
      if (Array.isArray(f.innerFindings) && f.innerFindings.length > 0) {
        f.innerFindings = this._pruneFindings(f.innerFindings);
      }
      if (this._shouldRetainFinding(f)) {
        kept.push(f);
      }
    }
    return kept;
  }

  _shouldRetainFinding(f) {
    // Rule 1: high/critical severity always survives.
    if (f.severity === 'high' || f.severity === 'critical') return true;
    // Rule 2: any IOC.
    if (Array.isArray(f.iocs) && f.iocs.length > 0) return true;
    // Rule 3: recognized classification.
    const ctype = f.classification && f.classification.type;
    if (ctype && _RETAIN_CLASSIFICATIONS.test(ctype)) return true;
    // Rule 4: cmd-obfuscation with sensitive cmd keywords in deobfuscated text.
    if (f.encoding === 'cmd-obfuscation') {
      const deob = (f.deobfuscated || f.decodedText || '');
      // SENSITIVE_CMD_KEYWORDS lives in cmd-obfuscation.js as a module
      // const; use _EXEC_INTENT_RE here as a superset that always covers
      // it (powershell, cmd.exe, regsvr32, certutil, mshta, etc.).
      if (deob && _EXEC_INTENT_RE.test(deob)) return true;
    }
    // Rule 5: exec-intent keyword in any text representation of the
    // decoded payload. Try: explicit deobfuscated text, decoded UTF-8
    // bytes, decoded UTF-16LE bytes (the canonical PowerShell
    // `[Convert]::FromBase64String("…")` of a Unicode-encoded payload
    // shape — without this fallback, `Invoke-Command` / `IEX` /
    // `frombase64string` keywords in UTF-16LE bytes are silently
    // invisible and the finding gets pruned), and the chain string
    // (covers the "PowerShell" / "Mach-O" chain entries).
    //
    // Both UTF-8 and UTF-16LE are tried unconditionally (not as
    // mutually-exclusive `if`/`else if`) because some byte buffers
    // decode validly under both — e.g. UTF-8 ASCII text containing an
    // embedded UTF-16LE PowerShell snippet — and we want the keyword
    // search to scan every plausible textual representation.
    const texts = [];
    if (f.deobfuscated) texts.push(f.deobfuscated);
    if (f.decodedText) texts.push(f.decodedText);
    if (f.decodedBytes && typeof this._tryDecodeUTF8 === 'function') {
      const t8 = this._tryDecodeUTF8(f.decodedBytes);
      if (t8) texts.push(t8);
      if (typeof this._tryDecodeUTF16LE === 'function') {
        const t16 = this._tryDecodeUTF16LE(f.decodedBytes);
        if (t16) texts.push(t16);
      }
    }
    if (Array.isArray(f.chain)) texts.push(f.chain.join(' '));
    for (const t of texts) {
      if (t && _EXEC_INTENT_RE.test(t)) return true;
    }
    // Rule 6: surviving inner-finding child.
    if (Array.isArray(f.innerFindings) && f.innerFindings.length > 0) return true;
    return false;
  }

  // ════════════════════════════════════════════════════════════════════════
  // CORE: candidate processing + recursion driver
  // (Per-encoding finders / decoders / classifier / IOC extraction live in
  //  the `src/decoders/*.js` modules attached via Object.assign.)
  // ════════════════════════════════════════════════════════════════════════

  // Is a classification a gzip or zlib stream?
  static _isCompressedClass(c) {
    const t = ((c && c.type) || '').toLowerCase();
    return t.includes('gzip') || t.includes('zlib') || (!!c && (c.ext === '.gz' || c.ext === '.zlib'));
  }

  /**
   * The layer a gzip or zlib stream (`compressed`, classified as
   * `classification`) inflates to: a synthetic finding with what it holds
   * scanned in turn, or null. A stream cut short gives what it had up to
   * the cut, and says so; a stream inside the stream is inflated in turn,
   * as deep as the scan's recursion goes. Inflates draw on the file's
   * total (`_inflateCap`).
   *
   * `tail` ({ bytes }): bytes that may be the stream's last ones (the
   * short last line of wrapped hex, `_tailLine`). A stream that is not
   * whole without them is inflated again with them, and that reading is
   * used when it is whole (`tail.used` is then the longer stream). Only
   * the reading that is used is charged to the total and scanned: the
   * other one costs the time of its inflate, which is never more than
   * the one charged (one more input byte gives at most a few output
   * bytes more).
   */
  async _inflateLayer(compressed, classification, depth, tail) {
    const cap = this._inflateCap();
    let decompResult = cap ? await Decompressor.tryAll(compressed, 0, cap, true) : null;
    if (cap && tail && tail.bytes && tail.bytes.length && !(decompResult && decompResult.data && !decompResult.cut)) {
      const longer = new Uint8Array(compressed.length + tail.bytes.length);
      longer.set(compressed, 0);
      longer.set(tail.bytes, compressed.length);
      const whole = await Decompressor.tryAll(longer, 0, cap, false);
      if (whole && whole.data && whole.data.length && !whole.cut) {
        decompResult = whole;
        tail.used = longer;
      }
    }
    this._inflateDone(cap, decompResult);
    if (!(decompResult && decompResult.data && decompResult.data.length > 0)) return null;
    const decompData = decompResult.data;
    const innerClass = this._classify(decompData);
    const decompEntropy = this._shannonEntropyBytes(decompData);
    const decompIocs = this._extractIOCsFromDecoded(decompData);
    const decompSev = this._assessSeverity(innerClass, decompIocs, decompData);
    const decompExt = innerClass.ext || (this._isValidUTF8(decompData) ? '.txt' : '.bin');
    const decompChain = [decompResult.format || 'decompressed'];
    if (innerClass.type) decompChain.push(innerClass.type);
    else if (this._isValidUTF8(decompData)) decompChain.push('text');
    else decompChain.push('binary data');

    // Recursively scan decompressed content for further encoding layers.
    // `_decodeAsLikelyText` shape-detects UTF-16LE (every-other byte 0x00)
    // and prefers it over UTF-8 when the signal is strong, so a
    // Base64 → zlib chain whose decompressed bytes happen to be
    // UTF-16LE PowerShell text actually unwraps on the first try. A
    // compressed stream inside is inflated in turn. Bytes that only start
    // like one and give nothing (text can start with `x^`, `78 5E`, or
    // `x` and a two-byte UTF-8 lead such as `78 DA`) are scanned as text.
    let decompInner = [];
    let nested = null;
    if (depth < this.maxRecursionDepth && EncodedContentDetector._isCompressedClass(innerClass)) {
      nested = await this._inflateLayer(decompData, innerClass, depth + 1);
      if (nested) {
        this._prependChainRecursive(nested, decompChain);
        decompInner = [nested];
      }
    }
    if (!nested && depth < this.maxRecursionDepth && decompData.length > 32) {
      const decompText = this._decodeAsLikelyText(decompData, 32);
      if (decompText && decompText.length > 32) {
        const innerDet = new EncodedContentDetector({
          maxRecursionDepth: this.maxRecursionDepth,
          maxCandidatesPerType: this.maxCandidatesPerType,
          aggressive: _nextLayerAggressive(decompText, this._aggressive),
          bruteforce: this._bruteforce,
          _finderBudget: this._finderBudget,
        });
        decompInner = await innerDet.scan(decompText, decompData, { fileType: '' });
        // Recursive prepend so every descendant's chain reflects the
        // decompression layer, not just direct children.
        for (const f of decompInner) this._prependChainRecursive(f, decompChain);
      }
    }

    // What the layers inside found counts for this one (and so for
    // the carrier above it): a script in Base64 of gzip is as bad as
    // the script.
    const decompSevAll = EncodedContentDetector._propagateInnerFindings(decompSev, decompIocs, decompInner);
    const what = `${classification.type || 'compressed data'} (${decompData.length.toLocaleString()} bytes)`;
    return {
      type: 'encoded-content',
      severity: decompSevAll,
      encoding: decompResult.format || 'decompressed',
      offset: 0,
      length: decompData.length,
      decodedSize: decompData.length,
      decodedBytes: decompData,
      chain: decompChain,
      classification: innerClass,
      entropy: decompEntropy,
      hint: decompResult.cut
        ? `Decompressed from ${what}: the stream is cut short, this is what it holds up to the cut`
        : `Decompressed from ${what}`,
      iocs: decompIocs,
      innerFindings: decompInner,
      autoDecoded: true,
      canLoad: !!(innerClass.type || this._isValidUTF8(decompData)),
      ext: decompExt,
      snippet: '',
      ...(decompResult.cut ? { note: 'The compressed stream ends before its end: what it held up to there is shown', _cut: true } : {}),
    };
  }

  /**
   * Build a finding for a candidate that exceeded the recursion-depth limit.
   * Prevents a TypeError when maxRecursionDepth is breached.
   */
  _makeDepthExceededFinding(candidate, depth) {
    return {
      type: 'encoded-content',
      severity: 'info',
      encoding: candidate.type,
      offset: candidate.offset,
      length: candidate.length,
      decodedSize: 0,
      decodedBytes: null,
      chain: [candidate.type, 'depth-exceeded'],
      classification: { type: null, ext: null },
      entropy: 0,
      hint: `Recursion depth limit exceeded (depth ${depth})`,
      iocs: [],
      innerFindings: [],
      autoDecoded: false,
      canLoad: false,
      snippet: candidate.raw ? candidate.raw.substring(0, 120) : '',
    };
  }

  /**
   * Process a text-encoding candidate (Base64/Hex/Base32 + secondary family).
   * For high-confidence candidates, auto-decode. Others get lazy metadata.
   */
  async _processCandidate(candidate, depth) {
    if (depth > this.maxRecursionDepth) {
      return this._makeDepthExceededFinding(candidate, depth);
    }

    // Attempt decode
    let decoded;
    try {
      decoded = this._decodeCandidate(candidate);
    } catch (_) {
      return null; // Decode failed, not a valid encoded blob
    }

    if (!decoded || decoded.length === 0) return null;

    // Classify the decoded content
    const classification = this._classify(decoded);

    // Build decode chain
    const chain = [candidate.type];

    // If decoded content is compressed (gzip or zlib), try to decompress.
    // Instead of replacing decoded in-place (which loses the intermediate
    // compressed layer), keep decoded as the compressed bytes and store the
    // decompressed result as a synthetic inner finding.  This lets the sidebar
    // offer "Load for analysis" (one layer deep — the compressed blob) and,
    // via the layer-picker ▾ menu, the decompressed payload as a separate
    // pickable layer.
    let syntheticDecompFinding = null;
    if (EncodedContentDetector._isCompressedClass(classification)) {
      try {
        // Wrapped hex followed by a short line that may be its last byte
        // (`_tailLine`, base64-hex.js): a stream that is not whole without
        // the line is read with it, when that one is whole; one of the two
        // readings is charged and scanned (`_inflateLayer`).
        const tail = (candidate._tailLine && candidate.type === 'Hex') ? { bytes: this._decodeHex(candidate._tailLine) } : null;
        syntheticDecompFinding = await this._inflateLayer(decoded, classification, depth, tail);
        if (tail && tail.used) {
          decoded = tail.used;
          candidate.raw += candidate._tailLine;
          candidate.length = candidate._tailLength;
        }
      } catch (_) { /* decompression failed, continue with raw decoded */ } // loupe-allow:silent-catch — the raw decoded layer is kept
    }

    // If still high-entropy binary (>7.5), flag but don't recurse
    const finalEntropy = this._shannonEntropyBytes(decoded);
    if (finalEntropy > 7.5 && !classification.type) {
      // FP-suppression: a generic "Encrypted/Packed Data" emission on
      // every high-entropy decode produces overwhelming noise on benign
      // hex finds (random IDs, UUIDs, cert fingerprints, hashes) and on
      // any compressed/encrypted blob that happens to land inside a B64
      // run. Only emit when:
      //   • bruteforce (kitchen-sink) mode — analyst opted in to noise;
      //   • surrounding source has XOR context (`_hasXorContext`) — the
      //     payload is plausibly the input to an XOR cipher; OR
      //   • the candidate carrier is one of the known XOR-wrapper types
      //     (Char Array / Hex (PS byte array)) — the packer family that
      //     typically wraps a high-entropy XOR payload as a byte array.
      const xorWrapperCarriers = new Set(['Char Array', 'Hex (PS byte array)']);
      const isXorWrapper = xorWrapperCarriers.has(candidate.type);
      const scanText = this._scanText || '';
      const ctxXor = scanText && typeof this._hasXorContext === 'function'
        && this._hasXorContext(scanText, candidate.offset, candidate.raw);
      if (!this._bruteforce && !isXorWrapper && !ctxXor) {
        return null;
      }
      return {
        type: 'encoded-content',
        severity: 'medium',
        encoding: candidate.type,
        offset: candidate.offset,
        length: candidate.length,
        decodedSize: decoded.length,
        // Decoded bytes are always preserved on the finding. The prune
        // pass (`_pruneFindings` → `_shouldRetainFinding` → Rule 5)
        // scans every plausible text representation of the decoded
        // payload for exec-intent / script-shape vocabulary; gating
        // this field behind `autoDecoded` meant Rule 5 never got to
        // read the bytes for low-confidence Base64 / Hex candidates
        // (no high-conf prefix, no PowerShell context), so a decoded
        // benign-looking source-code blob with no IOCs and no LOLBin
        // keywords was silently dropped. The analyst-facing lazy
        // decode UX is gated separately via `autoDecoded` / `canLoad`
        // — keeping the bytes here adds at most O(decodedSize) per
        // finding to the postMessage payload, bounded by the per-type
        // candidate cap.
        decodedBytes: decoded,
        chain: [...chain, 'high-entropy binary'],
        classification: { type: 'Encrypted/Packed Data', ext: '.bin' },
        entropy: finalEntropy,
        hint: candidate.hint,
        iocs: [],
        note: 'High entropy suggests encryption or packing — manual analysis recommended',
        autoDecoded: candidate.autoDecoded,
        canLoad: false,
        snippet: candidate.raw ? candidate.raw.substring(0, 120) : '',
      };
    }

    // Extract IOCs from decoded content
    const iocs = this._extractIOCsFromDecoded(decoded);

    // Run YARA if available (will be done by caller)
    // Determine severity
    let severity = this._assessSeverity(classification, iocs, decoded);

    // ── Synthetic XOR-cleartext inner finding ────────────────────────────
    // If the decoded bytes look gibberish (high entropy, no classification,
    // not valid UTF-8 text) AND the surrounding source mentions an XOR
    // operator, brute-force a single-byte XOR key. A clear winner becomes a
    // synthetic inner finding labelled `XOR (key 0xNN)` so the analyst sees
    // the recovered cleartext + the discovered key. The XOR finder fires
    // only when:
    //   • we have a `_tryXorBruteforce` helper attached (defensive guard
    //     so the bundle still works if the prototype mixin order changes), and
    //   • the candidate is one of the carriers known to wrap XOR'd bytes
    //     (Char-Array, Base64, Hex, Hex-escape, PS byte array), and
    //   • the surrounding source matches the XOR-context regex within
    //     ±200 chars.
    // The bruteforce itself caps the work at 64 KiB with dual-window
    // sampling beyond that — see src/decoders/xor-bruteforce.js.
    let syntheticXorFinding = null;
    if (typeof this._tryXorBruteforce === 'function' && decoded && decoded.length >= 24) {
      const xorCarriers = new Set([
        'Char Array', 'Base64', 'Hex', 'Hex (escaped)', 'Hex (PS byte array)',
      ]);
      const cleartextLooksLikeText =
        !!classification.type ||
        (this._isValidUTF8(decoded) && /[A-Za-z]{4,}/.test(this._tryDecodeUTF8(decoded) || ''));
      // Only attempt XOR if the primary decode produced gibberish — text
      // that already classifies (script, document, etc.) is not the
      // post-XOR product.
      // In bruteforce mode (kitchen-sink decode-selection), bypass both the
      // carrier whitelist and the XOR-context regex — try XOR against every
      // candidate's decoded bytes regardless of surrounding source.
      const xorCarrierOK = this._bruteforce || xorCarriers.has(candidate.type);
      if (xorCarrierOK && !cleartextLooksLikeText) {
        const scanText = this._scanText || '';
        const ctxOK = this._bruteforce
          || (scanText && this._hasXorContext(scanText, candidate.offset, candidate.raw));
        if (ctxOK) {
          let xorResult = null;
          try {
            xorResult = this._tryXorBruteforce(decoded);
            // Bruteforce mode also tries multi-byte (L=2,3,4) keys.
            if (!xorResult && this._bruteforce
                && typeof this._tryXorBruteforceMulti === 'function') {
              xorResult = this._tryXorBruteforceMulti(decoded);
            }
          } catch (_) { xorResult = null; }
          if (xorResult && xorResult.bytes && xorResult.bytes.length > 0) {
            const xorBytes = xorResult.bytes;
            const xorKey   = xorResult.key;
            // Single-byte key is a Number; multi-byte key is already a
            // pre-formatted '0x<HEX...>' string (see _tryXorBruteforceMulti).
            const keyHex   = (typeof xorKey === 'number')
              ? '0x' + xorKey.toString(16).toUpperCase().padStart(2, '0')
              : String(xorKey);
            const xorClass = this._classify(xorBytes);
            const xorEntropy = this._shannonEntropyBytes(xorBytes);
            const xorIocs = this._extractIOCsFromDecoded(xorBytes);
            const xorSev = this._assessSeverity(xorClass, xorIocs, xorBytes);
            const xorExt = xorClass.ext || (this._isValidUTF8(xorBytes) ? '.txt' : '.bin');
            const xorChain = [`XOR (key ${keyHex})`];
            if (xorClass.type) xorChain.push(xorClass.type);
            else if (this._isValidUTF8(xorBytes)) xorChain.push('text');
            else xorChain.push('binary data');

            // Recursively scan the XOR cleartext for further layers
            // (e.g. the canonical block-14 case is Base64 → XOR → "iex
            // Write-Output Hello World" — the recursion picks up CMD-obf
            // / variable / IOC findings inside the cleartext).
            // `_decodeAsLikelyText` shape-detects UTF-16LE so an XOR-revealed
            // PowerShell payload encoded in UTF-16LE unwraps on the first
            // try (rather than relying on `_tryDecodeUTF8` rejecting the
            // bytes via its NUL-control heuristic).
            let xorInner = [];
            if (depth < this.maxRecursionDepth && xorBytes.length > 32) {
              const xorText = this._decodeAsLikelyText(xorBytes, 32);
              if (xorText && xorText.length > 32) {
                const innerDet = new EncodedContentDetector({
                  maxRecursionDepth: this.maxRecursionDepth,
                  maxCandidatesPerType: this.maxCandidatesPerType,
                  aggressive: _nextLayerAggressive(xorText, this._aggressive),
                  bruteforce: this._bruteforce,
                  _finderBudget: this._finderBudget,
                });
                xorInner = await innerDet.scan(xorText, xorBytes, { fileType: '' });
                // Recursive prepend so every descendant's chain reflects the
                // XOR layer, not just direct children.
                for (const f of xorInner) this._prependChainRecursive(f, xorChain);
              }
            }

            syntheticXorFinding = {
              type: 'encoded-content',
              severity: xorSev,
              encoding: `XOR (key ${keyHex})`,
              offset: candidate.offset,
              length: candidate.length,
              decodedSize: xorBytes.length,
              decodedBytes: xorBytes,
              chain: xorChain,
              classification: xorClass,
              entropy: xorEntropy,
              hint: `Single-byte XOR cipher (key ${keyHex}) — bruteforced cleartext`,
              iocs: xorIocs,
              innerFindings: xorInner,
              autoDecoded: true,
              canLoad: !!(xorClass.type || this._isValidUTF8(xorBytes)),
              ext: xorExt,
              snippet: '',
            };
          }
        }
      }
    }

    // Recursive scan: check if decoded content contains more encoding layers.
    // `_decodeAsLikelyText` shape-detects UTF-16LE (every-other-byte 0x00
    // signal in the first 64 bytes) and prefers it over UTF-8 when the
    // signal is strong, so canonical PowerShell recursion shapes —
    // `[Convert]::FromBase64String("…")` of a UTF-16LE-encoded payload,
    // used by the `[scriptblock]::Create([System.Text.Encoding]::
    // Unicode.GetString(...))` family — unwrap on the first try at every
    // depth. `_extractIOCsFromDecoded` does the same dual-decoder probe
    // for IOCs.
    let innerFindings = [];

    if (depth < this.maxRecursionDepth && decoded.length > 32) {
      const decodedText = this._decodeAsLikelyText(decoded, 32);
      if (decodedText && decodedText.length > 32) {
        const innerDetector = new EncodedContentDetector({
          maxRecursionDepth: this.maxRecursionDepth,
          maxCandidatesPerType: this.maxCandidatesPerType,
          // Encoding-shaped cleartext (another base64/hex blob) drops
          // the 64-char floor so a shrinking onion still unwraps.
          aggressive: _nextLayerAggressive(decodedText, this._aggressive),
          bruteforce: this._bruteforce,
          // Share the parent's cumulative finder budget so total
          // secondary-finder wall-clock across the recursion tree is
          // bounded by FINDER_BUDGET_MS, not depth × FINDER_BUDGET_MS.
          _finderBudget: this._finderBudget,
        });
        innerFindings = await innerDetector.scan(decodedText, decoded, { fileType: '' });
        // Recursively prepend the parent's chain onto the entire descendant
        // subtree so a layer N+2 finding's chain reflects all of layer N,
        // N+1, N+2 — not just N+1+self. Without the recursion, every
        // grandchild capped at a 3-element chain `[parent, self, classifier]`
        // and the sidebar's "N layers" badge under-counted the true depth.
        for (const f of innerFindings) this._prependChainRecursive(f, chain);
      }
    }

    // If we created a synthetic decompressed finding, prepend it to innerFindings
    // so it appears as the primary "deeper layer" in the sidebar's layer-picker
    // ▾ menu.
    if (syntheticDecompFinding) {
      innerFindings.unshift(syntheticDecompFinding);
    }

    // Same treatment for the synthetic XOR-cleartext finding.
    // Prepended AFTER the decompressed finding so a Base64 → zlib → XOR
    // chain still surfaces the decompressed layer first; the XOR layer
    // is the one the analyst picks from the layer-picker ▾ menu.
    if (syntheticXorFinding) {
      innerFindings.unshift(syntheticXorFinding);
    }

    // Propagate severity and IOCs from inner findings — if nested content is
    // more dangerous, the parent finding should reflect that; IOCs discovered
    // in deeper layers (e.g. a URL inside Hex → Base64 → text) surface here
    // so the analyst sees them without having to drill down manually.
    severity = EncodedContentDetector._propagateInnerFindings(severity, iocs, innerFindings);

    // Determine the file extension for the synthetic file
    const ext = classification.ext || (this._isValidUTF8(decoded) ? '.txt' : '.bin');

    // Determine chain description
    if (classification.type) chain.push(classification.type);
    else if (this._isValidUTF8(decoded)) chain.push('text');
    else chain.push('binary data');

    const finding = {
      type: 'encoded-content',
      severity,
      encoding: candidate.type,
      offset: candidate.offset,
      length: candidate.length,
      decodedSize: decoded.length,
      // Decoded bytes are always preserved on the finding (see the
      // matching comment in the high-entropy-binary branch above for
      // the full rationale). `rawCandidate` is still cleared on
      // auto-decoded findings so the sidebar's two-tier preview stack
      // doesn't show the same content twice.
      decodedBytes: decoded,
      rawCandidate: candidate.autoDecoded ? null : candidate.raw,
      chain,
      classification,
      entropy: finalEntropy,
      hint: candidate.hint,
      iocs,
      innerFindings,
      autoDecoded: candidate.autoDecoded,
      canLoad: !!(classification.type || this._isValidUTF8(decoded)),
      ext,
      snippet: candidate.raw ? candidate.raw.substring(0, 120) : '',
    };

    return finding;
  }

  /**
   * Lazily decode a candidate that wasn't auto-decoded.
   * Called when user clicks "Decode" button.
   */
  async lazyDecode(finding) {
    if (finding.decodedBytes) return finding; // Already decoded

    if (finding.needsDecompression && finding._rawBytes) {
      // Decompress from raw bytes
      const fmt = finding.compressionFormat === 'zlib' ? 'deflate' : finding.compressionFormat;
      const result = await Decompressor.tryDecompress(finding._rawBytes, finding.offset, fmt);
      if (result.success) {
        finding.decodedBytes = result.data;
        finding.decodedSize = result.data.length;
        finding.classification = this._classify(result.data);
        finding.entropy = this._shannonEntropyBytes(result.data);
        finding.iocs = this._extractIOCsFromDecoded(result.data);
        finding.canLoad = true;
        finding.chain.push(finding.classification.type || 'binary data');
        finding.severity = this._assessSeverity(finding.classification, finding.iocs, result.data);
        // Propagate severity and IOCs from existing inner findings
        finding.severity = EncodedContentDetector._propagateInnerFindings(finding.severity, finding.iocs, finding.innerFindings);
      }
      return finding;
    }

    if (finding.rawCandidate) {
      // Decode the text candidate
      const pseudoCandidate = {
        type: finding.encoding,
        raw: finding.rawCandidate,
        offset: finding.offset,
        length: finding.length,
        autoDecoded: true,
      };
      const decoded = this._decodeCandidate(pseudoCandidate);
      if (decoded && decoded.length > 0) {
        finding.decodedBytes = decoded;
        finding.decodedSize = decoded.length;
        finding.classification = this._classify(decoded);
        finding.entropy = this._shannonEntropyBytes(decoded);
        finding.iocs = this._extractIOCsFromDecoded(decoded);
        finding.canLoad = !!(finding.classification.type || this._isValidUTF8(decoded));
        const chain = [finding.encoding];
        if (finding.classification.type) chain.push(finding.classification.type);
        else if (this._isValidUTF8(decoded)) chain.push('text');
        else chain.push('binary data');
        finding.chain = chain;
        finding.severity = this._assessSeverity(finding.classification, finding.iocs, decoded);
        // Propagate severity and IOCs from existing inner findings
        finding.severity = EncodedContentDetector._propagateInnerFindings(finding.severity, finding.iocs, finding.innerFindings);
        finding.ext = finding.classification.ext || (this._isValidUTF8(decoded) ? '.txt' : '.bin');
        finding.autoDecoded = true;
        finding.rawCandidate = null;
      }
      return finding;
    }

    return finding;
  }
}
