'use strict';
// capabilities.test.js — capa-lite capability tagger.
//
// `Capabilities.detect({format, imports, dylibs, strings})` walks the
// static rule list in `src/capabilities.js` and returns the named
// behaviours each binary's API + string corpus matches. The PE / ELF /
// Mach-O renderers feed the result into the IOC sidebar and into the
// evidence rows the risk tier is derived from.
//
// Two things are pinned here. Precision: a rule must not fire on the
// import profile of ordinary software (the CRT, a GUI toolkit, a login
// tool). Recall: there is no malware corpus, so the import / string
// profile of each well-known technique is written out and must fire.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

function fresh() {
  // capabilities.js is pure — no constants needed for `detect()` itself.
  return loadModules(['src/capabilities.js'], { expose: ['Capabilities'] });
}

function ids(caps) { return caps.map(c => c.id).sort(); }

test('detect: returns empty for empty inputs', () => {
  // `assert.deepEqual` checks prototype-identity across realms, and the
  // returned array is constructed in the vm context — so compare length
  // instead of relying on Array-identity.
  const ctx = fresh();
  assert.equal(ctx.Capabilities.detect({}).length, 0);
  assert.equal(ctx.Capabilities.detect({ imports: [], strings: [], dylibs: [] }).length, 0);
});

test('anti-debug-winapi: requires QUORUM ≥ 2 — single API alone never fires', () => {
  // Pre-2026-04 the rule had `any:true` and lit up on any single
  // anti-debug API, which produced FPs on every CRT-using binary.
  // Now it needs at least 2 imports / strings combined. Verify a
  // single-import sample stays quiet.
  const ctx = fresh();
  const caps = ctx.Capabilities.detect({
    imports: ['isdebuggerpresent'],   // ONE only
    strings: [],
  });
  assert.equal(caps.find(c => c.id === 'anti-debug-winapi'), undefined,
               'single anti-debug import must not fire the cluster');
});

test('anti-debug-winapi: fires when TWO imports co-occur', () => {
  const ctx = fresh();
  const caps = ctx.Capabilities.detect({
    imports: ['isdebuggerpresent', 'checkremotedebuggerpresent'],
    strings: [],
  });
  const c = caps.find(c => c.id === 'anti-debug-winapi');
  assert.ok(c, 'anti-debug cluster should fire on 2 cooperating imports');
  assert.equal(c.severity, 'medium');
  assert.equal(c.mitre, 'T1622');
});

test('anti-debug-winapi: fires when ONE import + ONE PEB-walk string co-occur', () => {
  // Tightened rule combines import and string hits into a single quorum
  // total — a `RtlGetNtGlobalFlags` import + a `BeingDebugged` string
  // reference is the classic PEB-walk pattern even without two distinct
  // anti-debug imports.
  const ctx = fresh();
  const caps = ctx.Capabilities.detect({
    imports: ['rtlgetntglobalflags'],
    strings: ['fs:[30h]+0x68 BeingDebugged'],
  });
  assert.ok(caps.find(c => c.id === 'anti-debug-winapi'),
            'import+string quorum should fire the anti-debug cluster');
});

test('precision: ordinary import profiles fire nothing above medium', () => {
  const ctx = fresh();
  const profiles = {
    // MSVC CRT + a JIT / loader.
    crt: {
      format: 'pe',
      imports: ['VirtualAlloc', 'VirtualProtect', 'CreateThread', 'IsDebuggerPresent',
                'OutputDebugStringW', 'GetTickCount', 'QueryPerformanceCounter', 'Sleep',
                'NtQueryInformationProcess', 'NtClose', 'LoadLibraryA', 'GetProcAddress'],
      strings: ['System', 'Security', 'SAM', 'Microsoft Visual C++ Runtime Library'],
    },
    // A double-buffered GUI application with keyboard shortcuts.
    gui: {
      format: 'pe',
      imports: ['BitBlt', 'GetDC', 'CreateCompatibleDC', 'CreateCompatibleBitmap',
                'GetKeyState', 'GetAsyncKeyState', 'CreateWindowExW'],
      strings: [],
    },
    // An account-rights tool: opens the LSA policy, enumerates sessions.
    lsaPolicy: {
      format: 'pe',
      imports: ['LsaOpenPolicy', 'LsaEnumerateLogonSessions', 'LsaGetLogonSessionData', 'LsaClose'],
      strings: [],
    },
    // An ETW provider and AMSI client.
    telemetry: {
      format: 'pe',
      imports: ['EtwEventWrite', 'EtwEventRegister', 'VirtualProtect'],
      strings: ['EtwEventWrite', 'amsi.dll', 'AmsiInitialize', 'AmsiScanBuffer', 'AmsiUninitialize'],
    },
    // A Linux daemon that uses shared memory and names LD_PRELOAD.
    daemon: {
      format: 'elf',
      imports: ['memfd_create', 'socket', 'connect', 'send', 'recv', 'execve', 'mmap', 'ptrace'],
      strings: ['LD_PRELOAD', 'unable to open /proc/self/status'],
    },
  };
  for (const [name, p] of Object.entries(profiles)) {
    const loud = ctx.Capabilities.detect(p).filter(c => c.severity === 'high' || c.severity === 'critical');
    assert.equal(loud.length, 0, `${name}: unexpected ${ids(loud).join(', ')}`);
  }
});

test('recall: the import / string profile of each known technique fires', () => {
  const ctx = fresh();
  const cases = [
    ['proc-injection-classic', 'high', {
      format: 'pe', imports: ['OpenProcess', 'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'],
    }],
    // Native-API variant of the same technique.
    ['proc-injection-classic', 'high', {
      format: 'pe', imports: ['NtAllocateVirtualMemory', 'NtWriteVirtualMemory', 'NtCreateThreadEx'],
    }],
    ['proc-hollowing', 'high', {
      format: 'pe', imports: ['CreateProcessW', 'NtUnmapViewOfSection', 'WriteProcessMemory',
                              'SetThreadContext', 'ResumeThread'],
    }],
    ['proc-injection-apc', 'high', {
      format: 'pe', imports: ['OpenThread', 'WriteProcessMemory', 'QueueUserAPC'],
    }],
    ['proc-injection-reflective', 'high', {
      format: 'pe', imports: [], strings: ['ReflectiveLoader'],
    }],
    ['creds-lsa', 'high', {
      format: 'pe', imports: ['LsaOpenPolicy', 'LsaRetrievePrivateData'],
    }],
    ['creds-lsass-dump', 'critical', {
      format: 'pe', imports: ['OpenProcess', 'MiniDumpWriteDump'], strings: ['lsass.exe'],
    }],
    ['creds-sam', 'critical', {
      format: 'pe', imports: ['RegOpenKeyExW'],
      strings: ['SAM\\SAM\\Domains\\Account\\Users', 'SYSTEM\\CurrentControlSet\\Control\\Lsa\\JD'],
    }],
    ['shadow-copy-delete', 'critical', {
      format: 'pe', imports: ['CreateProcessW'],
      strings: ['cmd.exe /c vssadmin delete shadows /all /quiet'],
    }],
    ['evasion-amsi-bypass', 'high', {
      format: 'pe', imports: ['GetProcAddress', 'VirtualProtect'], strings: ['amsi.dll', 'AmsiScanBuffer'],
    }],
    ['evasion-etw-patch', 'high', {
      format: 'pe', imports: ['GetProcAddress', 'VirtualProtect'], strings: ['ntdll.dll', 'EtwEventWrite'],
    }],
    ['fileless-memfd', 'high', {
      format: 'elf', imports: ['memfd_create', 'write', 'fexecve'],
    }],
    ['proc-inject-ptrace', 'high', {
      format: 'elf', imports: ['ptrace', 'waitpid'], strings: ['PTRACE_ATTACH failed', 'PTRACE_POKETEXT'],
    }],
    ['proc-inject-mach', 'high', {
      format: 'macho', imports: ['task_for_pid', 'mach_vm_allocate', 'mach_vm_write'],
    }],
    ['keylog-evtap', 'high', {
      format: 'macho', imports: ['CGEventTapCreate', 'CFRunLoopRun'],
    }],
  ];
  for (const [id, severity, profile] of cases) {
    const hit = ctx.Capabilities.detect(profile).find(c => c.id === id);
    assert.ok(hit, `${id} should fire`);
    assert.equal(hit.severity, severity, `${id} severity`);
  }
});

test('PE import tokens match the A / W variants; other formats match exactly', () => {
  const ctx = fresh();
  const pe = ctx.Capabilities.detect({
    format: 'pe', imports: ['SetWindowsHookExW', 'GetAsyncKeyState'],
  });
  assert.ok(pe.find(c => c.id === 'keylog-hooks'), 'SetWindowsHookExW satisfies setwindowshookex');
  const svc = ctx.Capabilities.detect({ format: 'pe', imports: ['CreateServiceA'] });
  assert.ok(svc.find(c => c.id === 'persist-service'));
  // `socket` + `connect` + a symbol that merely ends in `a` is not `send`.
  const elf = ctx.Capabilities.detect({ format: 'elf', imports: ['socket', 'connect', 'senda'] });
  assert.equal(elf.find(c => c.id === 'network-sockets'), undefined);
});

test('platform scoping: a rule only runs on the format it describes', () => {
  const ctx = fresh();
  const strings = ['/etc/shadow', 'Software\\Microsoft\\Windows\\CurrentVersion\\Run',
                   '/Library/LaunchDaemons/com.example.plist'];
  // Compared as strings: the result array belongs to the vm realm.
  assert.equal(ids(ctx.Capabilities.detect({ format: 'pe', strings })).join(), 'persist-run-key');
  assert.equal(ids(ctx.Capabilities.detect({ format: 'elf', strings })).join(), 'creds-shadow');
  assert.equal(ids(ctx.Capabilities.detect({ format: 'macho', strings })).join(), 'persist-launchd');
});

test('absent clause: an AMSI client or ETW provider is not a bypass', () => {
  const ctx = fresh();
  const client = ctx.Capabilities.detect({
    format: 'pe', imports: [], strings: ['AmsiInitialize', 'AmsiScanBuffer'],
  });
  assert.equal(client.find(c => c.id === 'evasion-amsi-bypass'), undefined);
  const provider = ctx.Capabilities.detect({
    format: 'pe', imports: ['EtwEventWrite', 'VirtualProtect'], strings: ['EtwEventWrite'],
  });
  assert.equal(provider.find(c => c.id === 'evasion-etw-patch'), undefined);
});

test('network-winhttp: requires QUORUM ≥ 2 — single API alone never fires', () => {
  // The pair we want is "open the request" + "send the request" (or any
  // two of the canonical WinHTTP / InternetOpen / URLDownloadToFile API
  // names). A single InternetOpenA alone is the classic "benign update
  // check" pattern that pre-quorum produced FPs on.
  const ctx = fresh();
  const single = ctx.Capabilities.detect({
    imports: ['winhttpopen'],
  });
  assert.equal(single.find(c => c.id === 'network-winhttp'), undefined);

  const two = ctx.Capabilities.detect({
    imports: ['winhttpopenrequest', 'winhttpsendrequest'],
  });
  assert.ok(two.find(c => c.id === 'network-winhttp'),
            'two WinHTTP APIs together should fire the cluster');
});

test('proc-injection-classic: AND semantics across all 3 imports', () => {
  // The classic CreateRemoteThread cluster has no `any`/`quorum` flag —
  // every listed import must be present. This guards against a relaxed
  // rule firing on a benign sample with just `VirtualAllocEx`.
  const ctx = fresh();
  const partial = ctx.Capabilities.detect({
    imports: ['virtualallocex', 'writeprocessmemory'],
  });
  assert.equal(partial.find(c => c.id === 'proc-injection-classic'), undefined);
  const full = ctx.Capabilities.detect({
    imports: ['virtualallocex', 'writeprocessmemory', 'createremotethread'],
  });
  const cap = full.find(c => c.id === 'proc-injection-classic');
  assert.ok(cap);
  assert.equal(cap.severity, 'high');
  // Spread cap.evidence into a host-realm array before comparing — see
  // the cross-realm note on the empty-inputs test.
  const ev = Array.from(cap.evidence).sort();
  assert.equal(ev.length, 3);
  assert.equal(ev[0], 'createremotethread');
  assert.equal(ev[1], 'virtualallocex');
  assert.equal(ev[2], 'writeprocessmemory');
});

test('detect: returns evidence tokens that actually matched', () => {
  const ctx = fresh();
  const caps = ctx.Capabilities.detect({
    imports: ['isdebuggerpresent', 'checkremotedebuggerpresent'],
  });
  const c = caps.find(c => c.id === 'anti-debug-winapi');
  assert.ok(c);
  for (const tok of c.evidence) {
    assert.ok(['isdebuggerpresent', 'checkremotedebuggerpresent'].includes(tok),
              `unexpected evidence token: ${tok}`);
  }
});

test('detect: never returns the same capability id twice for one call', () => {
  // Rules are written so `id` is unique within `_CAPABILITIES`; this
  // guards against a future refactor that accidentally creates a dupe.
  const ctx = fresh();
  const caps = ctx.Capabilities.detect({
    imports: ['isdebuggerpresent', 'checkremotedebuggerpresent',
              'virtualallocex', 'writeprocessmemory', 'createremotethread'],
  });
  const seen = new Set();
  for (const c of caps) {
    assert.ok(!seen.has(c.id), `duplicate capability id: ${c.id}`);
    seen.add(c.id);
  }
});

test('detect: every result has the documented public shape', () => {
  const ctx = fresh();
  const caps = ctx.Capabilities.detect({
    imports: ['virtualallocex', 'writeprocessmemory', 'createremotethread'],
  });
  assert.ok(caps.length > 0);
  for (const c of caps) {
    assert.equal(typeof c.id, 'string');
    assert.equal(typeof c.name, 'string');
    assert.equal(typeof c.severity, 'string');
    assert.equal(typeof c.mitre, 'string');
    assert.equal(typeof c.description, 'string');
    assert.ok(Array.isArray(c.evidence));
    // MITRE IDs are like `T1055.012` or `T1622`. No bare grouping strings.
    assert.match(c.mitre, /^T\d{4}(?:\.\d{3})?$/, `bad mitre id: ${c.mitre}`);
  }
});

// Sanity: ensure the rule list itself doesn't accidentally re-introduce
// a relaxed `any:true` on the anti-debug-winapi rule. This is the most
// likely regression pattern (a contributor reverts to the simpler form
// because a single test sample stops firing).
test('rule integrity: anti-debug-winapi keeps quorum semantics', () => {
  const ctx = fresh();
  // Run a single-import probe and assert it does NOT fire. If a future
  // refactor flips back to `any:true` this will catch it immediately.
  const caps = ctx.Capabilities.detect({ imports: ['outputdebugstringa'] });
  assert.equal(caps.find(c => c.id === 'anti-debug-winapi'), undefined,
               'anti-debug-winapi must require quorum ≥ 2 — never `any:true`');
});

// The renderers key risk weighting and the tier's evidence groups off
// `category`; a rule without one would fall into a catch-all group.
test('rule integrity: every fired capability carries a category', () => {
  const ctx = fresh();
  const fired = ctx.Capabilities.detect({
    imports: ['isdebuggerpresent', 'checkremotedebuggerpresent',
              'virtualallocex', 'writeprocessmemory', 'createremotethread',
              'winhttpopenrequest', 'winhttpsendrequest',
              'memfd_create', 'fexecve', 'task_for_pid', 'mach_vm_write',
              'createservice', 'cryptunprotectdata'],
    strings: ['/etc/shadow', '/etc/cron.d', 'vssadmin delete shadows'],
  });
  assert.ok(fired.length >= 8, `expected a broad hit set, got [${ids(fired).join(', ')}]`);
  for (const c of fired) {
    assert.match(c.category, /^[a-z-]+$/, `${c.id} has no category`);
  }
});

test('creds-keychain: the login Keychain file, not the system certificate stores', () => {
  const ctx = fresh();
  // libcurl / clamav: read root certificates from the system Keychains.
  const certs = ctx.Capabilities.detect({
    format: 'macho', imports: [], dylibs: [],
    strings: ['/System/Library/Keychains/SystemRootCertificates.keychain', '/Library/Keychains/System.keychain'],
  });
  assert.equal(certs.find(c => c.id === 'creds-keychain'), undefined);
  const stealer = ctx.Capabilities.detect({
    format: 'macho', imports: [], dylibs: [],
    strings: ['/Users/%s/Library/Keychains/login.keychain-db'],
  });
  assert.ok(stealer.find(c => c.id === 'creds-keychain'));
});

test('network clients are low: talking to the network is not evidence', () => {
  const ctx = fresh();
  const sock = ctx.Capabilities.detect({ format: 'macho', imports: ['socket', 'connect', 'send', 'recv'], dylibs: [], strings: [] });
  assert.equal(sock.find(c => c.id === 'network-sockets').severity, 'low');
  const http = ctx.Capabilities.detect({ format: 'pe', imports: ['WinHttpOpen', 'WinHttpSendRequest'], dylibs: [], strings: [] });
  assert.equal(http.find(c => c.id === 'network-winhttp').severity, 'low');
});

test('network-download-exec: URLDownloadToFile with a way to start a program, read from the imports', () => {
  const ctx = fresh();
  // The classic downloader: urlmon's URLDownloadToFile, then WinExec / ShellExecute.
  const dl = ctx.Capabilities.detect({ format: 'pe', imports: ['URLDownloadToFileA', 'WinExec', 'ExitProcess'] });
  const hit = dl.find(c => c.id === 'network-download-exec');
  assert.ok(hit, ids(dl).join(','));
  assert.equal(hit.severity, 'medium');
  // MFC names WinINet and CreateProcess in its strings and imports neither
  // (mfc140.dll): strings alone are not the construct.
  const mfc = ctx.Capabilities.detect({ format: 'pe', imports: ['GetProcAddress', 'LoadLibraryW'],
    strings: ['InternetConnectA', 'InternetOpenA', 'InternetReadFile', 'ShellExecuteA', 'URLDownloadToFileA'] });
  assert.ok(!ids(mfc).includes('network-download-exec'));
  // An HTTP client with no download-to-file is a network client (low).
  const http = ctx.Capabilities.detect({ format: 'pe', imports: ['WinHttpOpen', 'WinHttpSendRequest', 'CreateProcessW'] });
  assert.ok(!ids(http).includes('network-download-exec'));
  assert.equal(http.find(c => c.id === 'network-winhttp').severity, 'low');
});
