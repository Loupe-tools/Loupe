rule MachO_Atomic_Stealer_Keychain {
  meta:
    description = "Atomic Stealer / AMOS-style infostealer — names the login Keychain file together with three or more browser credential stores or wallet directories"
    severity    = "critical"
    category    = "malware"
    mitre       = "T1555.001"
    applies_to  = "macho"
  strings:
    $kc = "login.keychain" ascii
    $store1 = "Login Data" ascii
    $store2 = "Web Data" ascii
    $store3 = "key4.db" ascii
    $store4 = "logins.json" ascii
    $store5 = "cookies.sqlite" ascii
    $store6 = "Cookies.binarycookies" ascii
    $store7 = "Local Extension Settings" ascii
    $store8 = "/Exodus/" ascii
    $store9 = "/electrum/wallets" ascii nocase
    $store10 = "Application Support/Google/Chrome" ascii
    $store11 = "Application Support/Firefox/Profiles" ascii
    $store12 = "BraveSoftware/Brave-Browser" ascii
  condition:
    $kc and 3 of ($store*)
}

rule MachO_AMOS_Credential_Prompt {
  meta:
    description = "AMOS-style password harvesting — an osascript dialog with a hidden answer whose input is checked against the account with dscl authonly"
    severity    = "critical"
    category    = "malware"
    mitre       = "T1056.002"
    applies_to  = "macho"
  strings:
    $dialog = "display dialog" ascii
    $hidden = "hidden answer" ascii
    $check1 = "authonly" ascii
    $check2 = "-authonly" ascii
  condition:
    $dialog and $hidden and 1 of ($check*)
}

rule MachO_Osascript_Password_Prompt {
  meta:
    description = "Executable shows its own password prompt through osascript (display dialog with a hidden answer) instead of a system authorisation dialog"
    severity    = "high"
    category    = "credential-access"
    mitre       = "T1056.002"
    applies_to  = "macho"
  strings:
    $osa = "osascript" ascii
    $dialog = "display dialog" ascii
    $hidden = "hidden answer" ascii
  condition:
    $osa and $dialog and $hidden
}

rule MachO_Reverse_Shell {
  meta:
    description = "Reverse shell — a /dev/tcp target with host and port, a small binary that connects out and wires the socket to a shell without ever listening, or an embedded Python / Perl shell one-liner"
    severity    = "high"
    category    = "backdoor"
    mitre       = "T1059.004"
    applies_to  = "macho"
  strings:
    $sock = "_socket" ascii
    $conn = "_connect" ascii
    $dup = "_dup2" ascii
    $exec1 = "_execve" ascii
    $exec2 = "_execvp" ascii
    $exec3 = "_execl" ascii
    $sh1 = "/bin/sh" ascii
    $sh2 = "/bin/bash" ascii
    $sh3 = "/bin/zsh" ascii
    $srv1 = "_accept" ascii
    $srv2 = "_listen" ascii
    $devtcp = /\/dev\/(tcp|udp)\/[0-9A-Za-z.\-]{3,64}\/[0-9]{2,5}/
    $py1 = "import socket" ascii
    $py2 = "os.dup2(" ascii
    $perl1 = "IO::Socket" ascii
    $perl2 = /open\s*\(\s*STDIN\s*,\s*["']>&/
  condition:
    $devtcp or
    (filesize < 256KB and $sock and $conn and $dup and 1 of ($exec*) and 1 of ($sh*) and not $srv1 and not $srv2) or
    ($py1 and $py2) or
    ($perl1 and $perl2)
}

rule MachO_RAT_Surveillance {
  meta:
    description = "Remote access tool shape — a keyboard event tap, screen capture and a network socket in one binary"
    severity    = "high"
    category    = "malware"
    mitre       = "T1113"
    applies_to  = "macho"
  strings:
    $tap = "CGEventTapCreate" ascii
    $shot1 = "CGDisplayCreateImage" ascii
    $shot2 = "CGWindowListCreateImage" ascii
    $net1 = "_socket" ascii
    $net2 = "_connect" ascii
    $net3 = "NSURLSession" ascii
  condition:
    $tap and 1 of ($shot*) and 1 of ($net*)
}

rule MachO_Privilege_Escalation {
  meta:
    description = "Executable asks for root through AppleScript (do shell script … with administrator privileges) — a password prompt the program words itself"
    severity    = "medium"
    category    = "exploit"
    mitre       = "T1548.004"
    applies_to  = "macho"
  strings:
    $admin = "with administrator privileges" ascii
    $shell = "do shell script" ascii
  condition:
    $admin and $shell
}

rule MachO_Persistence_LaunchAgent {
  meta:
    description = "Executable carries a launchd job definition (RunAtLoad with ProgramArguments) and a LaunchAgents / LaunchDaemons path to install it to"
    severity    = "medium"
    category    = "persistence"
    mitre       = "T1543.001"
    applies_to  = "macho"
  strings:
    $dir1 = "/Library/LaunchAgents" ascii
    $dir2 = "/Library/LaunchDaemons" ascii
    $run = "RunAtLoad" ascii
    $args = "ProgramArguments" ascii
  condition:
    1 of ($dir*) and $run and $args
}

rule MachO_Persistence_LoginItem {
  meta:
    description = "Executable can register a login item (SMLoginItemSetEnabled / LSSharedFileList) — how applications start at login, and a persistence route"
    severity    = "low"
    category    = "persistence"
    mitre       = "T1547.015"
    applies_to  = "macho"
  strings:
    $li1 = "SMLoginItemSetEnabled" ascii
    $li2 = "LSSharedFileListInsertItemURL" ascii
    $li3 = "kLSSharedFileListSessionLoginItems" ascii
    $li4 = "com.apple.loginitems" ascii
  condition:
    1 of ($li*)
}

rule MachO_VM_Detection {
  meta:
    description = "Virtual machine check — reads the hypervisor flag, or the hardware model alongside VMware / VirtualBox / Parallels / QEMU names"
    severity    = "medium"
    category    = "evasion"
    mitre       = "T1497.001"
    applies_to  = "macho"
  strings:
    $vendor1 = "VMware" ascii
    $vendor2 = "VirtualBox" ascii
    $vendor3 = "Parallels" ascii
    $vendor4 = "QEMU" ascii
    $model = "hw.model" ascii
    $flag = "kern.hv_vmm_present" ascii
  condition:
    ($flag and 1 of ($vendor*)) or ($model and 3 of ($vendor*))
}

rule MachO_Packed_UPX {
  meta:
    description = "UPX packed Mach-O binary"
    severity    = "medium"
    category    = "packer"
    mitre       = "T1027.002"
    applies_to  = "macho"
  strings:
    $upx1 = "UPX!" ascii
    $upx2 = "$Info: This file is packed with the UPX" ascii
  condition:
    1 of ($upx*)
}

rule MachO_Encrypted_Binary {
  meta:
    description = "Encrypted Mach-O binary — LC_ENCRYPTION_INFO with a non-zero cryptid, so the code on disk is ciphertext"
    severity    = "medium"
    category    = "packer"
    mitre       = "T1027.002"
    applies_to  = "macho"
  strings:
    $enc32 = { 21 00 00 00 14 00 00 00 }
    $enc64 = { 2C 00 00 00 18 00 00 00 }
  condition:
    for any i in (1..#enc32) : ( @enc32[i] < 8192 and uint32(@enc32[i] + 16) != 0 ) or
    for any i in (1..#enc64) : ( @enc64[i] < 8192 and uint32(@enc64[i] + 16) != 0 )
}

rule MachO_Cryptominer {
  meta:
    description = "Cryptocurrency mining indicators in Mach-O binary"
    severity    = "high"
    category    = "cryptominer"
    mitre       = "T1496"
    applies_to  = "macho"
  strings:
    $s1 = "stratum+tcp://" ascii
    $s2 = "stratum+ssl://" ascii
    $s3 = "stratum+tls://" ascii
    $s4 = "xmrig" ascii nocase
    $s5 = "cryptonight" ascii nocase
    $s6 = "randomx" ascii nocase
    $s7 = "--donate-level" ascii
    $s8 = "mining.subscribe" ascii
    $s9 = "mining.authorize" ascii
  condition:
    2 of them
}

rule MachO_Dylib_Hijack {
  meta:
    description = "Executable names DYLD_INSERT_LIBRARIES — the variable that injects a library into another program at launch; launchers, debuggers and tools that scrub the environment name it too"
    severity    = "low"
    category    = "exploit"
    mitre       = "T1574.006"
    applies_to  = "macho"
  strings:
    $dyld = "DYLD_INSERT_LIBRARIES" ascii
  condition:
    $dyld
}

rule MachO_Camera_Microphone {
  meta:
    description = "Executable uses the camera or microphone capture APIs"
    severity    = "low"
    category    = "collection"
    mitre       = "T1123"
    applies_to  = "macho"
  strings:
    $cam1 = "AVCaptureSession" ascii
    $cam2 = "AVCaptureVideoDataOutput" ascii
    $cam3 = "AVCaptureAudioDataOutput" ascii
    $cam4 = "AVCaptureDeviceInput" ascii
  condition:
    2 of them
}

rule MachO_TCC_Database_Access {
  meta:
    description = "Executable names the TCC privacy database file — reading or editing it directly sidesteps the camera, microphone and disk-access consent prompts"
    severity    = "medium"
    category    = "evasion"
    mitre       = "T1548.006"
    applies_to  = "macho"
  strings:
    $db1 = "com.apple.TCC/TCC.db" ascii
    $db2 = "com.apple.TCC/tcc.db" ascii
  condition:
    any of them
}

rule MachO_Suspicious_Entitlements {
  meta:
    description = "Code signature carries two or more entitlements that relax the hardened runtime (library validation off, unsigned executable memory, JIT, debuggable) — usual for browsers, Electron apps and language runtimes"
    severity    = "low"
    category    = "evasion"
    mitre       = "T1553"
    applies_to  = "macho"
  strings:
    $ent1 = "com.apple.security.cs.disable-library-validation" ascii
    $ent2 = "com.apple.security.cs.allow-unsigned-executable-memory" ascii
    $ent3 = "com.apple.security.cs.disable-executable-page-protection" ascii
    $ent4 = "com.apple.security.get-task-allow" ascii
    $ent5 = "com.apple.security.cs.allow-jit" ascii
  condition:
    2 of them
}

rule MachO_Adware_Installer {
  meta:
    description = "Executable drives networksetup to change the system proxy or DNS servers — traffic redirection used by adware and proxy malware"
    severity    = "medium"
    category    = "adware"
    mitre       = "T1090"
    applies_to  = "macho"
  strings:
    $tool = "networksetup" ascii
    $set1 = "-setwebproxy" ascii nocase
    $set2 = "-setsecurewebproxy" ascii nocase
    $set3 = "-setautoproxyurl" ascii nocase
    $set4 = "-setsocksfirewallproxy" ascii nocase
    $set5 = "-setdnsservers" ascii nocase
  condition:
    $tool and 1 of ($set*)
}

rule MachO_Fileless_Execution {
  meta:
    description = "Fileless Mach-O execution — NSCreateObjectFileImageFromMemory with NSLinkModule loads code from memory without a file on disk"
    severity    = "high"
    category    = "exploit"
    mitre       = "T1620"
    applies_to  = "macho"
  strings:
    $fl1 = "NSCreateObjectFileImageFromMemory" ascii
    $fl2 = "NSLinkModule" ascii
  condition:
    $fl1 and $fl2
}
