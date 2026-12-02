// capabilities.js — Capability tagging for native binaries.
//
// Turns a wall of "140 suspicious APIs" into a short list of **named
// behaviours** with MITRE ATT&CK IDs. An analyst reading the sidebar
// gets "process injection + keylogging + persistence" instead of a
// 140-row API table they have to mentally cluster themselves. Think of
// this as a minimal, static, in-browser capa.
//
// Contract
// --------
//   Capabilities.detect({
//     format,     // 'pe' | 'elf' | 'macho' — rules for other platforms are
//                 // skipped. Omit to run every rule.
//     imports,    // list of imported symbol / API names (any case)
//     dylibs,     // lowercase basenames of linked libs / dylibs / DLLs
//     strings,    // array of ASCII + UTF-16LE strings extracted from the
//                 // binary (already collected by every renderer)
//   }) → [
//     { id, name, severity, category, mitre, evidence: [ ...matched tokens ],
//       description },
//     …
//   ]
//
// Rule shape
// ----------
//   need:   list of clauses; the rule fires only when EVERY clause holds.
//           A clause is `{ imports?: [...], strings?: [...], min?: N }` and
//           holds when at least `min` (default 1) of its tokens are present.
//   absent: optional clause; the rule does not fire if any of its tokens
//           is present.
//
// A rule describes a construct — the set of primitives a technique cannot
// do without — so each clause is one step of the technique and the tokens
// inside a clause are interchangeable ways to do that step. A rule that
// can only name one ubiquitous API is rated for what that API proves
// (usually `medium`: the binary can do it), not for the worst thing it
// could be used for.
//
// Import tokens are lowercase. On PE a token also matches its `A` / `W`
// variants (`createprocess` matches `CreateProcessW`). String tokens are
// case-insensitive substrings.
//
// `category` groups rules for risk weighting and for the tier
// (`BinaryClass.tierFromEvidence` counts distinct categories, so two rules
// that describe the same behaviour count once). `mitre` is the primary
// ATT&CK technique ID — the Summary table renders it verbatim.

const _CAPABILITIES = [
  // ── Process injection ────────────────────────────────────────────────
  {
    id: 'proc-injection-classic',
    name: 'Process Injection (CreateRemoteThread)',
    severity: 'high',
    category: 'injection',
    mitre: 'T1055.002',
    platform: ['pe'],
    description: 'Remote-thread injection: allocate memory in another process, write code into it, start a thread there.',
    need: [
      { imports: ['virtualallocex', 'ntallocatevirtualmemory'] },
      { imports: ['writeprocessmemory', 'ntwritevirtualmemory'] },
      { imports: ['createremotethread', 'createremotethreadex', 'ntcreatethreadex', 'rtlcreateuserthread'] },
    ],
  },
  {
    id: 'proc-hollowing',
    name: 'Process Hollowing',
    severity: 'high',
    category: 'injection',
    mitre: 'T1055.012',
    platform: ['pe'],
    description: 'Create a process, rewrite its memory, redirect its main thread and resume it.',
    need: [
      { imports: ['createprocess', 'createprocessinternalw', 'createprocessasuser', 'ntcreateuserprocess'] },
      { imports: ['writeprocessmemory', 'ntwritevirtualmemory', 'ntunmapviewofsection', 'zwunmapviewofsection'] },
      { imports: ['setthreadcontext', 'ntsetcontextthread', 'wow64setthreadcontext'] },
      { imports: ['resumethread', 'ntresumethread'] },
    ],
  },
  {
    id: 'proc-injection-apc',
    name: 'Process Injection (APC queue)',
    severity: 'high',
    category: 'injection',
    mitre: 'T1055.004',
    platform: ['pe'],
    description: 'Write code into another process and queue an APC so one of its threads runs it at the next alertable wait.',
    need: [
      { imports: ['queueuserapc', 'ntqueueapcthread'] },
      { imports: ['writeprocessmemory', 'ntwritevirtualmemory'] },
    ],
  },
  {
    id: 'proc-injection-reflective',
    name: 'Reflective DLL Injection (Manual Map)',
    severity: 'high',
    category: 'injection',
    mitre: 'T1055.001',
    platform: ['pe'],
    description: 'Carries a ReflectiveLoader routine: the DLL maps itself in memory without LoadLibrary, bypassing image-load callbacks.',
    need: [{ strings: ['reflectiveloader'] }],
  },
  {
    id: 'proc-inject-ptrace',
    name: 'Process Injection (ptrace)',
    severity: 'high',
    category: 'injection',
    mitre: 'T1055.008',
    platform: ['elf'],
    description: 'ptrace attach and poke: write instructions into another process (Linux). Debuggers do the same.',
    need: [
      { imports: ['ptrace'] },
      { strings: ['ptrace_attach', 'ptrace_pokedata', 'ptrace_poketext'] },
    ],
  },
  {
    id: 'proc-inject-mach',
    name: 'Process Injection (Mach task ports)',
    severity: 'high',
    category: 'injection',
    mitre: 'T1055',
    platform: ['macho'],
    description: 'task_for_pid plus a remote write or remote thread: the macOS process-injection primitive.',
    need: [
      { imports: ['task_for_pid'] },
      { imports: ['mach_vm_write', 'thread_create_running'] },
    ],
  },

  // ── Anti-debug / anti-analysis ───────────────────────────────────────
  // `IsDebuggerPresent` is in every MSVC CRT, and `OutputDebugString`,
  // `NtQueryInformationProcess` and `NtClose` are ordinary APIs, so none of
  // them is evidence on its own. The rule needs two primitives from the set
  // that has no other common use.
  {
    id: 'anti-debug-winapi',
    name: 'Anti-Debug (Windows)',
    severity: 'medium',
    category: 'anti-debug',
    mitre: 'T1622',
    platform: ['pe'],
    description: 'Several debugger checks together (IsDebuggerPresent, CheckRemoteDebuggerPresent, NtSetInformationThread(HideFromDebugger), RtlGetNtGlobalFlags, PEB BeingDebugged / NtGlobalFlag).',
    need: [{
      imports: ['isdebuggerpresent', 'checkremotedebuggerpresent', 'ntsetinformationthread', 'rtlgetntglobalflags'],
      strings: ['beingdebugged', 'ntglobalflag', 'processheap.flags', 'hidefromdebugger'],
      min: 2,
    }],
  },
  {
    id: 'anti-debug-ptrace',
    name: 'Anti-Debug (ptrace self)',
    severity: 'medium',
    category: 'anti-debug',
    mitre: 'T1622',
    platform: ['elf'],
    description: 'ptrace(PTRACE_TRACEME) — a process traces itself to block a debugger from attaching.',
    need: [{ imports: ['ptrace'] }, { strings: ['ptrace_traceme'] }],
  },
  {
    id: 'anti-debug-macos',
    name: 'Anti-Debug (macOS PT_DENY_ATTACH)',
    severity: 'medium',
    category: 'anti-debug',
    mitre: 'T1622',
    platform: ['macho'],
    description: 'ptrace(PT_DENY_ATTACH) — kernel-enforced debugger-attach block on macOS.',
    need: [{ imports: ['ptrace'] }, { strings: ['pt_deny_attach'] }],
  },

  // ── Keylogging / surveillance ────────────────────────────────────────
  // Imports cannot show which hook type is installed, and GUI toolkits use
  // message hooks plus key-state queries routinely, so this is `medium`.
  {
    id: 'keylog-hooks',
    name: 'Input Capture (Windows hook)',
    severity: 'medium',
    category: 'surveillance',
    mitre: 'T1056.001',
    platform: ['pe'],
    description: 'SetWindowsHookEx together with key-state polling — what a hook-based keylogger needs, and also what GUI frameworks use.',
    need: [
      { imports: ['setwindowshookex'] },
      { imports: ['getasynckeystate', 'getkeystate', 'getkeyboardstate'] },
    ],
  },
  {
    id: 'keylog-evtap',
    name: 'Keylogging (macOS event tap)',
    severity: 'high',
    category: 'surveillance',
    mitre: 'T1056.001',
    platform: ['macho'],
    description: 'CGEventTapCreate — the Cocoa-level primitive for observing every keystroke on macOS.',
    need: [{ imports: ['cgeventtapcreate'] }],
  },
  {
    id: 'screencap-gdi',
    name: 'Screen Capture (GDI)',
    severity: 'medium',
    category: 'surveillance',
    mitre: 'T1113',
    platform: ['pe'],
    description: 'Copy the desktop into a bitmap and read the pixels back (BitBlt from the desktop / window DC, then GetDIBits).',
    need: [
      { imports: ['bitblt', 'stretchblt'] },
      { imports: ['createcompatiblebitmap'] },
      { imports: ['getdibits'] },
      { imports: ['getdesktopwindow', 'getwindowdc'] },
    ],
  },
  {
    id: 'screencap-macos',
    name: 'Screen Capture (macOS)',
    severity: 'medium',
    category: 'surveillance',
    mitre: 'T1113',
    platform: ['macho'],
    description: 'CGDisplayCreateImage / CGWindowListCreateImage — macOS screenshot primitives requiring Screen Recording TCC permission.',
    need: [{ imports: ['cgdisplaycreateimage', 'cgwindowlistcreateimage'] }],
  },

  // ── Credential theft ─────────────────────────────────────────────────
  {
    id: 'creds-lsa',
    name: 'Credential Theft (LSA secrets)',
    severity: 'high',
    category: 'cred-theft',
    mitre: 'T1003.004',
    platform: ['pe'],
    description: 'LsaRetrievePrivateData — reads LSA secrets (service account passwords, auto-logon password, cached keys).',
    need: [{ imports: ['lsaretrieveprivatedata'] }],
  },
  {
    id: 'creds-lsass-dump',
    name: 'Credential Theft (LSASS memory dump)',
    severity: 'critical',
    category: 'cred-theft',
    mitre: 'T1003.001',
    platform: ['pe'],
    description: 'Names lsass.exe and can write a process minidump — the standard way to lift credentials out of LSASS memory.',
    need: [
      { strings: ['lsass.exe'] },
      { imports: ['minidumpwritedump'], strings: ['minidumpwritedump'] },
    ],
  },
  {
    id: 'creds-sam',
    name: 'Credential Theft (SAM/registry hives)',
    severity: 'critical',
    category: 'cred-theft',
    mitre: 'T1003.002',
    platform: ['pe'],
    description: 'References the registry locations that hold account hashes and LSA secrets, or the boot-key parts needed to decrypt them — hash-dumping tools.',
    need: [{
      strings: [
        'sam\\domains\\account',
        'security\\policy\\secrets',
        'policy\\poleklist',
        'system32\\config\\sam',
        'hklm\\sam',
        'control\\lsa\\jd',
        'control\\lsa\\skew1',
        'samiconnect',
        'samrqueryinformationuser',
      ],
      min: 2,
    }],
  },
  {
    id: 'creds-dpapi',
    name: 'Credential Access (DPAPI)',
    severity: 'medium',
    category: 'cred-theft',
    mitre: 'T1555',
    platform: ['pe'],
    description: 'CryptUnprotectData — decrypts DPAPI blobs. Applications use it for their own secrets; stealers use it on browser stores.',
    need: [{ imports: ['cryptunprotectdata'] }],
  },
  {
    id: 'creds-keychain',
    name: 'Credential Theft (Keychain files)',
    severity: 'high',
    category: 'cred-theft',
    mitre: 'T1555.001',
    platform: ['macho'],
    description: 'References the login Keychain database file directly rather than going through the Keychain API — stealers copy it for offline cracking. The system Keychains that hold root certificates do not count.',
    need: [{ strings: ['login.keychain'] }],
  },
  {
    id: 'creds-shadow',
    name: 'Credential Access (/etc/shadow)',
    severity: 'medium',
    category: 'cred-theft',
    mitre: 'T1003.008',
    platform: ['elf'],
    description: 'String reference to /etc/shadow. Login and account tools read it legitimately.',
    need: [{ strings: ['/etc/shadow'] }],
  },

  // ── Persistence ──────────────────────────────────────────────────────
  // One path or API name shows the binary can install itself, which
  // installers and updaters also do: all `medium`.
  {
    id: 'persist-run-key',
    name: 'Persistence (Run key)',
    severity: 'medium',
    category: 'persistence',
    mitre: 'T1547.001',
    platform: ['pe'],
    description: 'String references to HKCU/HKLM Run / RunOnce keys — autorun persistence.',
    need: [{
      strings: [
        'software\\microsoft\\windows\\currentversion\\run',
        'software\\microsoft\\windows\\currentversion\\runonce',
      ],
    }],
  },
  {
    id: 'persist-schtasks',
    name: 'Persistence (Scheduled Task)',
    severity: 'medium',
    category: 'persistence',
    mitre: 'T1053.005',
    platform: ['pe'],
    description: 'schtasks.exe invocation or Task Scheduler API use.',
    need: [{ strings: ['schtasks', 'taskscheduler.', 'itaskservice'] }],
  },
  {
    id: 'persist-service',
    name: 'Persistence (Service)',
    severity: 'medium',
    category: 'persistence',
    mitre: 'T1543.003',
    platform: ['pe'],
    description: 'CreateService — installs a Windows service.',
    need: [{ imports: ['createservice'] }],
  },
  {
    id: 'persist-launchd',
    name: 'Persistence (launchd)',
    severity: 'medium',
    category: 'persistence',
    mitre: 'T1543.001',
    platform: ['macho'],
    description: 'LaunchAgent / LaunchDaemon plist paths — macOS user-space and system persistence.',
    need: [{
      strings: [
        '~/library/launchagents',
        '/library/launchagents',
        '/library/launchdaemons',
      ],
    }],
  },
  {
    id: 'persist-cron',
    name: 'Persistence (cron)',
    severity: 'medium',
    category: 'persistence',
    mitre: 'T1053.003',
    platform: ['elf', 'macho'],
    description: 'crontab / /etc/cron.* references.',
    need: [{ strings: ['/etc/crontab', '/etc/cron.', 'crontab -'] }],
  },
  {
    id: 'persist-systemd',
    name: 'Persistence (systemd unit)',
    severity: 'medium',
    category: 'persistence',
    mitre: 'T1543.002',
    platform: ['elf'],
    description: 'systemd unit path references — install-as-service persistence.',
    need: [{
      strings: [
        '/etc/systemd/system/',
        '~/.config/systemd/user/',
      ],
    }],
  },
  {
    id: 'persist-ld-preload',
    name: 'Persistence (ld.so.preload)',
    severity: 'medium',
    category: 'persistence',
    mitre: 'T1574.006',
    platform: ['elf'],
    description: '/etc/ld.so.preload reference — a library listed there is loaded into every process.',
    need: [{ strings: ['/etc/ld.so.preload'] }],
  },

  // ── Network / C2 ─────────────────────────────────────────────────────
  // Talking to the network is what most software does: both are `low`.
  {
    id: 'network-winhttp',
    name: 'Network Client (WinHTTP/WinInet)',
    severity: 'low',
    category: 'networking',
    mitre: 'T1071.001',
    platform: ['pe'],
    description: 'WinHTTP / WinInet / URLDownloadToFile — HTTP(S) client surface. Single-call use (e.g. one InternetOpen for a benign update check) is unactionable, so we require either a request+send pair or a download-to-file primitive.',
    need: [{
      imports: [
        'internetopen', 'internetopenurl', 'httpopenrequest', 'httpsendrequest',
        'winhttpopen', 'winhttpopenrequest', 'winhttpsendrequest',
        'urldownloadtofile',
      ],
      min: 2,
    }],
  },
  {
    id: 'network-download-exec',
    name: 'Download and Execute',
    severity: 'medium',
    category: 'networking',
    mitre: 'T1105',
    platform: ['pe'],
    description: 'URLDownloadToFile with a way to start a program (WinExec / ShellExecute / CreateProcess) — a downloader can fetch and run a file. Updaters do the same, so on its own it is worth a look, not a verdict.',
    need: [
      { imports: ['urldownloadtofile', 'urldownloadtocachefile'] },
      { imports: ['winexec', 'shellexecute', 'shellexecuteex', 'createprocess'] },
    ],
  },
  {
    id: 'network-sockets',
    name: 'Network Client (raw sockets)',
    severity: 'low',
    category: 'networking',
    mitre: 'T1095',
    description: 'Raw sockets (WSAStartup/socket/connect) — custom protocol or non-HTTP C2.',
    need: [{ imports: ['wsastartup', 'socket', 'connect', 'send', 'recv'], min: 3 }],
  },

  // ── Defense evasion ──────────────────────────────────────────────────
  // A program that scans with AMSI initialises it; one that only names the
  // scan routine (or the `amsiInitFailed` field) is tampering with it.
  {
    id: 'evasion-amsi-bypass',
    name: 'AMSI Bypass',
    severity: 'high',
    category: 'evasion',
    mitre: 'T1562.001',
    platform: ['pe'],
    description: 'Names AMSI scan internals (AmsiScanBuffer / amsiInitFailed) without ever initialising AMSI — the shape of a patching loader, not of an AMSI client.',
    need: [{ strings: ['amsiscanbuffer', 'amsiinitfailed'] }],
    absent: { strings: ['amsiinitialize', 'amsiuninitialize'] },
  },
  // A provider that logs through ETW imports EtwEventWrite; a patcher
  // resolves it by name at run time and changes page protection.
  {
    id: 'evasion-etw-patch',
    name: 'ETW Patching',
    severity: 'high',
    category: 'evasion',
    mitre: 'T1562.006',
    platform: ['pe'],
    description: 'Resolves EtwEventWrite by name instead of importing it and can change memory protection — disables Event Tracing for Windows telemetry.',
    need: [
      { strings: ['etweventwrite'] },
      {
        imports: ['virtualprotect', 'virtualprotectex', 'ntprotectvirtualmemory', 'writeprocessmemory'],
        strings: ['virtualprotect', 'ntprotectvirtualmemory'],
      },
    ],
    absent: { imports: ['etweventwrite', 'etweventwritefull', 'etweventwritetransfer', 'etweventregister'] },
  },

  // ── Ransomware / destructive ─────────────────────────────────────────
  {
    id: 'ransomware-crypto',
    name: 'File Encryption Capability',
    severity: 'medium',
    category: 'ransomware',
    mitre: 'T1486',
    platform: ['pe'],
    description: 'Encrypts with a generated or imported key and walks a directory tree. Ransomware needs exactly this; so do backup and remote-administration tools.',
    need: [
      { imports: ['cryptencrypt', 'bcryptencrypt'] },
      { imports: ['cryptgenkey', 'cryptimportkey', 'cryptderivekey', 'bcryptgeneratesymmetrickey', 'bcryptimportkeypair'] },
      { imports: ['findfirstfile', 'findfirstfileex'] },
      { imports: ['findnextfile'] },
    ],
  },
  {
    id: 'shadow-copy-delete',
    name: 'Volume Shadow Copy Deletion',
    severity: 'critical',
    category: 'ransomware',
    mitre: 'T1490',
    platform: ['pe'],
    description: 'Command lines that delete shadow copies or backups, or disable boot recovery — ransomware recovery inhibition.',
    need: [{
      strings: [
        'vssadmin delete shadows',
        'wmic shadowcopy delete',
        'wbadmin delete catalog',
        'recoveryenabled no',
      ],
    }],
  },

  // ── Fileless execution ───────────────────────────────────────────────
  // memfd_create alone is ordinary (shared memory, JITs, sealed buffers);
  // the technique is creating one and then executing it.
  {
    id: 'fileless-memfd',
    name: 'Fileless Execution (memfd_create)',
    severity: 'high',
    category: 'execution',
    mitre: 'T1620',
    platform: ['elf'],
    description: 'memfd_create followed by exec of the descriptor — runs a binary from anonymous memory without touching disk (Linux).',
    need: [
      { imports: ['memfd_create'] },
      { imports: ['fexecve', 'execveat'], strings: ['/proc/self/fd/'] },
    ],
  },
];

/**
 * Run the capability library against (imports, strings) and return the
 * list of fired capabilities. Intended to be called ONCE per binary —
 * renderers pass the result to the sidebar as IOC.PATTERN rows and to
 * `findings.autoExec` as human-readable issues.
 *
 * @param {{format?:string, imports:string[], dylibs:string[], strings:string[]}} ctx
 * @returns {Array<{id,name,severity,category,mitre,evidence:string[],description}>}
 */
function detectCapabilities(ctx) {
  const format = (ctx && ctx.format) || '';
  const importSet = new Set();
  for (const s of (Array.isArray(ctx && ctx.imports) ? ctx.imports : [])) {
    if (s) importSet.add(String(s).toLowerCase());
  }
  // Concatenate strings once — a single `toLowerCase()` on the joined buffer
  // beats N calls for N capability×token pairs.
  const joinedStrings = (Array.isArray(ctx && ctx.strings) ? ctx.strings : [])
    .join('\n')
    .toLowerCase();
  // Win32 exports most string-taking APIs as an A / W pair.
  const suffixes = (format === 'elf' || format === 'macho') ? [''] : ['', 'a', 'w'];

  const clauseHits = (clause) => {
    const hits = [];
    for (const tok of (clause.imports || [])) {
      for (const suf of suffixes) {
        if (importSet.has(tok + suf)) { hits.push(tok); break; }
      }
    }
    if (joinedStrings) {
      for (const tok of (clause.strings || [])) {
        if (joinedStrings.indexOf(tok) >= 0 && hits.indexOf(tok) < 0) hits.push(tok);
      }
    }
    return hits;
  };

  const results = [];
  for (const cap of _CAPABILITIES) {
    if (format && cap.platform && cap.platform.indexOf(format) < 0) continue;
    const evidence = [];
    let fired = true;
    for (const clause of cap.need) {
      const hits = clauseHits(clause);
      if (hits.length < (clause.min || 1)) { fired = false; break; }
      for (const h of hits) evidence.push(h);
    }
    if (!fired) continue;
    if (cap.absent && clauseHits(cap.absent).length > 0) continue;
    results.push({
      id: cap.id,
      name: cap.name,
      severity: cap.severity,
      category: cap.category,
      mitre: cap.mitre,
      description: cap.description,
      evidence,
    });
  }
  return results;
}

// Expose as a namespace so the renderers can call `Capabilities.detect(...)`
// from app-scope. The build concatenates this file before the renderers, so
// the identifier is already in scope at parse time.
const Capabilities = Object.freeze({ detect: detectCapabilities });
