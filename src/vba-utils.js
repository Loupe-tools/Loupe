'use strict';
// ════════════════════════════════════════════════════════════════════════════
// vba-utils.js — Office-renderer glue around VbaProject (src/vba-project.js):
// module list, auto-exec hooks, stomping IOC, and the YARA input.
// Used by: SecurityAnalyzer, DocBinaryRenderer, PptBinaryRenderer,
// XlsxRenderer, PptxRenderer, and the docx handler in app-load.js.
// ════════════════════════════════════════════════════════════════════════════

/**
 * Best-effort module list when the VBA project can't be read as MS-OVBA:
 * printable runs that look like VBA source.
 *
 * @param {Uint8Array} data
 * @returns {{ name: string, source: string }[]}
 */
function _parseVBATextFallback(data) {
  const txt = new TextDecoder('latin1').decode(data);
  const mods = [];
  const nameRe = /Attribute VB_Name = "([^"]+)"/g;
  let m;
  while ((m = nameRe.exec(txt)) !== null) mods.push({ name: m[1], source: '' });

  // Extract runs of printable ASCII that look like VBA source lines
  const chunks = (txt.match(/[ -~\r\n\t]{40,}/g) || [])
    .filter(c => /\b(Sub |Function |End Sub|End Function|Dim |Set |If |Then|For |MsgBox|Shell|CreateObject|WScript|AutoOpen|Workbook_Open|Document_Open|Auto_Open)\b/i.test(c));
  const src = chunks.join('\n').trim();

  if (mods.length === 0 && src) mods.push({ name: '(extracted)', source: src });
  else if (mods.length > 0 && src) mods[0].source = src;
  return mods;
}

/**
 * Read the VBA project in `input` and record it on Office findings `f`:
 * `f.modules` (name + decompressed source), `f.autoExec` (escalates to
 * high), and the stomping detection (IOC.PATTERN, escalates to critical).
 * One code path for .doc / .xls / .ppt and the OOXML vbaProject.bin.
 * Stomping (T1564.007): see `VbaProject._stompedModules`. A literal scan of
 * the raw bytes can't do this — on disk the source is compressed, so
 * `Attribute VB_` never appears literally even in a normal document.
 *
 * @param {object} f  Findings object (mutated).
 * @param {Uint8Array|OleCfbParser} input  vbaProject.bin bytes, a whole OLE
 *        document, or an already-parsed OleCfbParser.
 * @returns {object|null}  The VbaProject, or null if none was readable.
 */
function analyzeVba(f, input) {
  const project = (input && (input.length || input.streams) && typeof VbaProject !== 'undefined')
    ? VbaProject.analyze(input) : null;
  if (project) f.modules = project.modules.map(m => ({ name: m.name, source: m.source }));
  else if (input instanceof Uint8Array) f.modules = _parseVBATextFallback(input);
  for (const m of f.modules || []) {
    if (!m.source) continue;
    const pats = autoExecPatterns(m.source);
    if (pats.length) { f.autoExec.push({ module: m.name, patterns: pats }); escalateRisk(f, 'high'); }
  }
  if (project && project.stomped) {
    pushIOC(f, {
      type: IOC.PATTERN,
      value: 'VBA stomping detected — compiled p-code of ' + project.stompedModules.join(', ') +
        ' holds code its source no longer has (T1564.007)',
      severity: 'critical',
      note: 'Office may run the compiled p-code while the visible source is a decoy',
      bucket: 'externalRefs',
    });
    escalateRisk(f, 'critical');
  }
  return project;
}

/**
 * YARA input for an Office file with macros: the file's own bytes followed
 * by the decompressed VBA source. On disk the source is MS-OVBA-compressed
 * (and, in OOXML, deflated inside the zip), so without this the VBA rules
 * only ever see fragments. The raw bytes stay first so header checks and
 * offsets are unchanged. Returns null when there is no source to add.
 *
 * @param {ArrayBuffer|Uint8Array} raw  The file's bytes.
 * @param {{source: string}[]} modules
 * @returns {ArrayBuffer|null}
 */
function vbaYaraBuffer(raw, modules) {
  const text = (modules || []).map(m => m.source || '').filter(Boolean).join('\r\n');
  if (!text || !raw) return null;
  const head = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  const tail = new TextEncoder().encode('\r\n' + text);
  const out = new Uint8Array(head.length + tail.length);
  out.set(head, 0);
  out.set(tail, head.length);
  return out.buffer;
}

/**
 * Scan VBA source text for auto-execute hooks and dangerous API patterns.
 *
 * @param {string} src  Decoded VBA source text.
 * @returns {string[]}  Human-readable names of matched patterns.
 */
function autoExecPatterns(src) {
  const pats = [
    [/\bAutoOpen\b/i, 'AutoOpen (auto-execute)'],
    [/\bDocument_Open\b/i, 'Document_Open (auto-execute)'],
    [/\bAuto_Open\b/i, 'Auto_Open (auto-execute)'],
    [/\bWorkbook_Open\b/i, 'Workbook_Open (auto-execute)'],
    [/\bShell\s*\(/i, 'Shell()'],
    [/WScript\.Shell/i, 'WScript.Shell'],
    [/CreateObject\s*\(\s*["']WScript/i, 'CreateObject(WScript)'],
    [/CreateObject\s*\(\s*["']Scripting/i, 'CreateObject(Scripting)'],
    [/\bPowerShell\b/i, 'PowerShell'],
    [/cmd\.exe/i, 'cmd.exe'],
    [/cmd\s+\/c/i, 'cmd /c'],
    [/URLDownloadToFile/i, 'URLDownloadToFile'],
    [/XMLHTTP/i, 'XMLHTTP (network)'],
    [/WinHttpRequest/i, 'WinHttpRequest (network)'],
    [/\bRegWrite\b/i, 'RegWrite'],
    [/\bRegDelete\b/i, 'RegDelete'],
    [/\bKill\b/i, 'Kill (delete files)'],
    [/\bEnviron\b/i, 'Environ'],
    [/\bGetObject\b/i, 'GetObject'],
    [/\bCallByName\b/i, 'CallByName'],
  ];
  return pats.filter(([re]) => re.test(src)).map(([, name]) => name);
}
