rule ELF_UPX_Packed {
    meta:
        description = "UPX packed ELF binary"
        severity = "medium"
        category = "packer"
        mitre       = "T1027.002"
    strings:
        $upx0 = "UPX!" ascii
        $upx1 = "UPX0" ascii
        $upx2 = "UPX1" ascii
        $info = "$Info: This file is packed with the UPX" ascii
    condition:
        uint32(0) == 0x464C457F and any of them
}

rule ELF_Generic_Packer {
    meta:
        description = "Possible packed/encrypted ELF binary (modified section names)"
        severity = "medium"
        category = "packer"
        mitre       = "T1027.002"
    strings:
        $s1 = ".packed" ascii
        $s2 = ".crypted" ascii
        $s3 = ".obfusc" ascii
        $s4 = ".protect" ascii
        $s5 = "MPRESS" ascii
    condition:
        uint32(0) == 0x464C457F and any of them
}

rule ELF_Mirai_Strings {
    meta:
        description = "Mirai botnet variant indicators"
        severity = "critical"
        category = "malware"
        mitre       = "T1583.005"
    strings:
        $s1 = "/proc/self/exe" ascii
        $s2 = "/proc/net/tcp" ascii
        $s3 = "POST /cdn-cgi/" ascii
        $s4 = "/bin/busybox" ascii
        $telnet1 = "telnet" ascii
        $telnet2 = "telnetd" ascii
        $scan1 = "scanner_init" ascii
        $scan2 = "scanner_kill" ascii
        $kill1 = "killer_init" ascii
        $kill2 = "killer_kill" ascii
        $atk1 = "attack_init" ascii
        $atk2 = "attack_parse" ascii
        $cred1 = "admin" ascii
        $cred2 = "root" ascii
        $cred3 = "default" ascii
        $cred4 = "password" ascii
    condition:
        uint32(0) == 0x464C457F and
        (($scan1 and $scan2) or ($kill1 and $kill2) or ($atk1 and $atk2)) and
        2 of ($telnet*, $s*, $cred*)
}

rule ELF_Mirai_Config {
    meta:
        description = "Mirai botnet configuration/CNC patterns"
        severity = "critical"
        category = "malware"
        mitre       = "T1583.005"
    strings:
        $cnc1 = "CNC_ADDR" ascii
        $cnc2 = "cnc_addr" ascii
        $table_init = "table_init" ascii
        $table_lock = "table_lock_val" ascii
        $table_unlock = "table_unlock_val" ascii
        $arch1 = ".arc" ascii
        $arch2 = ".arm" ascii
        $arch3 = ".mips" ascii
        $arch4 = ".x86" ascii
        $arch5 = ".spc" ascii
        $arch6 = ".m68k" ascii
    condition:
        uint32(0) == 0x464C457F and
        (($table_lock and $table_unlock) or (($cnc1 or $cnc2) and 3 of ($arch*)))
}

rule ELF_Cryptominer_XMRig {
    meta:
        description = "XMRig cryptocurrency miner"
        severity = "high"
        category = "cryptominer"
        mitre       = "T1496"
    strings:
        $s1 = "xmrig" ascii nocase
        $s2 = "XMRig" ascii
        $s3 = "stratum+tcp://" ascii
        $s4 = "stratum+ssl://" ascii
        $s5 = "stratum+tls://" ascii
        $s6 = "pool.minexmr.com" ascii
        $s7 = "mine.xmrpool.net" ascii
        $s8 = "randomx" ascii nocase
        $s9 = "cryptonight" ascii nocase
        $s10 = "--coin=" ascii
        $s11 = "--donate-level" ascii
    condition:
        uint32(0) == 0x464C457F and 2 of them
}

rule ELF_Cryptominer_Generic {
    meta:
        description = "Generic cryptocurrency mining indicators"
        severity = "high"
        category = "cryptominer"
        mitre       = "T1496"
    strings:
        $pool1 = "mining.pool" ascii
        $pool2 = "pool.hashvault.pro" ascii
        $pool3 = "nanopool.org" ascii
        $pool4 = "minergate.com" ascii
        $pool5 = "supportxmr.com" ascii
        $proto1 = "stratum://" ascii
        $proto2 = "\"jsonrpc\"" ascii
        $proto3 = "mining.subscribe" ascii
        $proto4 = "mining.authorize" ascii
        $hash1 = "ethash" ascii nocase
        $hash2 = "equihash" ascii nocase
        $hash3 = "kawpow" ascii nocase
    condition:
        uint32(0) == 0x464C457F and 2 of them
}

rule ELF_ESXi_Ransomware {
    meta:
        description = "ESXi/VMware ransomware indicators"
        severity = "critical"
        category = "ransomware"
        mitre       = "T1486"
    strings:
        $esxi1 = "esxcli" ascii
        $esxi2 = "vim-cmd" ascii
        $esxi3 = "/vmfs/volumes" ascii
        $esxi4 = "esxcli vm process kill" ascii
        $vm1 = ".vmdk" ascii
        $vm2 = ".vmx" ascii
        $vm3 = ".vmxf" ascii
        $vm4 = ".vmsd" ascii
        $vm5 = ".vmsn" ascii
        $vm6 = ".vswp" ascii
        $vm7 = ".vmem" ascii
        $enc1 = "encrypt" ascii nocase
        $enc2 = "openssl" ascii
        $enc3 = "ransom" ascii nocase
        $enc4 = ".locked" ascii
        $enc5 = ".encrypted" ascii
        $note1 = "README" ascii
        $note2 = "RECOVER" ascii
        $note3 = "RESTORE" ascii
        $note4 = "bitcoin" ascii nocase
    condition:
        uint32(0) == 0x464C457F and
        1 of ($esxi*) and 2 of ($vm*) and (1 of ($enc*) or 1 of ($note*))
}

rule ELF_Reverse_Shell {
    meta:
        description = "Reverse shell — /dev/tcp target with host and port, a small binary wiring a socket to a shell, or an embedded Python / Perl shell one-liner"
        severity = "high"
        category = "backdoor"
        mitre       = "T1059.004"
    strings:
        $sh1 = "/bin/sh" ascii
        $sh2 = "/bin/bash" ascii
        $sh3 = "/bin/dash" ascii
        $devtcp = /\/dev\/(tcp|udp)\/[0-9A-Za-z.\-]{3,64}\/[0-9]{2,5}/
        $cmd1 = "dup2" ascii
        $cmd2 = "execve" ascii
        $cmd3 = "socket" ascii
        $cmd4 = "connect" ascii
        $py1 = "import socket" ascii
        $py2 = "os.dup2(" ascii
        $perl1 = "IO::Socket" ascii
        $perl2 = /open\s*\(\s*STDIN\s*,\s*["']>&/
    condition:
        uint32(0) == 0x464C457F and
        ($devtcp or
         (filesize < 256KB and $cmd1 and $cmd2 and $cmd3 and $cmd4 and 1 of ($sh*)) or
         ($py1 and $py2) or
         ($perl1 and $perl2))
}

rule ELF_LD_PRELOAD_Hijack {
    meta:
        description = "LD_PRELOAD library hijacking / userland rootkit"
        severity = "high"
        category = "rootkit"
        mitre       = "T1574.006"
    strings:
        $s1 = "LD_PRELOAD" ascii
        $s2 = "/etc/ld.so.preload" ascii
        $hook1 = "readdir" ascii
        $hook2 = "readdir64" ascii
        $hook3 = "fopen" ascii
        $hook4 = "fopen64" ascii
        $hook5 = "open" ascii
        $hook6 = "stat" ascii
        $hook7 = "lstat" ascii
        $hook8 = "accept" ascii
        $dlsym = "dlsym" ascii
        $rtld = "RTLD_NEXT" ascii
    condition:
        uint32(0) == 0x464C457F and
        1 of ($s*) and $dlsym and $rtld and 2 of ($hook*)
}

rule ELF_Proc_Hiding {
    meta:
        description = "Reads /proc and directory listings — normal for process tools, also what /proc-hiding rootkits do; weigh with other hits"
        severity = "low"
        category = "rootkit"
        mitre       = "T1564.001"
    strings:
        $proc1 = "/proc/self/maps" ascii
        $proc2 = "/proc/self/status" ascii
        $proc3 = "/proc/self/fd" ascii
        $proc4 = "/proc/%d" ascii
        $proc5 = "/proc/self/exe" ascii
        $hide1 = "readdir" ascii
        $hide2 = "getdents" ascii
        $hide3 = "getdents64" ascii
        $unlink1 = "unlink" ascii
        $unlink2 = "/proc/self/exe" ascii
    condition:
        uint32(0) == 0x464C457F and
        3 of ($proc*) and (1 of ($hide*) or ($unlink1 and $unlink2))
}

rule ELF_Ptrace_AntiDebug {
    meta:
        description = "Anti-debugging via ptrace"
        severity = "medium"
        category = "evasion"
        mitre       = "T1497.001"
    strings:
        $s1 = "PTRACE_TRACEME" ascii
        $s2 = "ptrace" ascii
        $s3 = "TracerPid" ascii
        $s4 = "/proc/self/status" ascii
    condition:
        uint32(0) == 0x464C457F and
        ($s1 or ($s2 and ($s3 or $s4)))
}

rule ELF_Self_Deletion {
    meta:
        description = "Self-deleting binary (anti-forensics)"
        severity = "medium"
        category = "evasion"
        mitre       = "T1070.004"
    strings:
        $s1 = "/proc/self/exe" ascii
        $s2 = "unlink" ascii
        $s3 = "unlinkat" ascii
        $s4 = "remove" ascii
        $s5 = "shred" ascii
        $argv0 = "argv[0]" ascii
    condition:
        uint32(0) == 0x464C457F and
        $s1 and 1 of ($s2, $s3, $s4, $s5)
}

rule ELF_Kernel_Module_Rootkit {
    meta:
        description = "Kernel module that reaches for the syscall table, or looks up kernel symbols and unlinks itself from the module list — LKM rootkit behaviour"
        severity = "critical"
        category = "rootkit"
        mitre       = "T1547.006"
    strings:
        $mod = "__this_module" ascii
        $hook1 = "sys_call_table" ascii
        $hook2 = "kallsyms_lookup_name" ascii
        $hide1 = "list_del" ascii
    condition:
        uint32(0) == 0x464C457F and uint16(16) == 1 and $mod and
        ($hook1 or ($hook2 and $hide1))
}

rule ELF_Credential_Access {
    meta:
        description = "Credential file access patterns"
        severity = "high"
        category = "credential_theft"
        mitre       = "T1552.001"
    strings:
        $s1 = "/etc/passwd" ascii
        $s2 = "/etc/shadow" ascii
        $s3 = "/etc/sudoers" ascii
        $s4 = ".ssh/id_rsa" ascii
        $s5 = ".ssh/authorized_keys" ascii
        $s6 = ".bash_history" ascii
        $s7 = ".gnupg" ascii
        $s8 = "/tmp/krb5cc_" ascii
        $s9 = "/.aws/credentials" ascii
        $s10 = "/.docker/config.json" ascii
    condition:
        uint32(0) == 0x464C457F and 3 of them
}

rule ELF_Persistence_Mechanism {
    meta:
        description = "Linux persistence mechanism indicators"
        severity = "high"
        category = "persistence"
        mitre       = "T1053.003"
    strings:
        $cron1 = "/etc/crontab" ascii
        $cron2 = "/var/spool/cron" ascii
        $cron3 = "crontab" ascii
        $svc1 = "/etc/systemd/system" ascii
        $svc2 = "/lib/systemd/system" ascii
        $svc3 = "systemctl enable" ascii
        $svc4 = "systemctl start" ascii
        $rc1 = "/etc/rc.local" ascii
        $rc2 = "/etc/init.d/" ascii
        $rc3 = "update-rc.d" ascii
        $prof1 = ".bashrc" ascii
        $prof2 = ".profile" ascii
        $prof3 = "/etc/profile.d/" ascii
        $auth1 = "authorized_keys" ascii
    condition:
        uint32(0) == 0x464C457F and 3 of them
}

rule ELF_Container_Escape {
    meta:
        description = "Container escape primitive — cgroup release_agent abuse, core_pattern overwrite, nsenter into PID 1, or the Docker socket"
        severity = "critical"
        category = "container_escape"
        mitre       = "T1611"
    strings:
        $ra = "release_agent" ascii
        $nor = "notify_on_release" ascii
        $core = "/proc/sys/kernel/core_pattern" ascii
        $env = "/.dockerenv" ascii
        $cg = "/proc/1/cgroup" ascii
        $ns = /nsenter\s+(-t|--target)\s+1\b/
        $sock = "/var/run/docker.sock" ascii
        $runtime = "containerd" ascii
    condition:
        uint32(0) == 0x464C457F and
        (($ra and $nor) or ($core and ($env or $cg)) or $ns or ($sock and ($env or $cg) and not $runtime))
}

rule ELF_Go_Binary {
    meta:
        description = "Go-compiled ELF binary (static, large, commonly abused by Linux malware families)"
        severity = "info"
        category = "info"
        mitre       = ""
    strings:
        $g1 = "Go build ID:" ascii
        $g2 = "go.buildinfo" ascii
        $g3 = "runtime.goexit" ascii
        $g4 = "runtime.main" ascii
        $g5 = "\xff Go buildinf:" ascii
        $g6 = "golang.org" ascii
    condition:
        uint32(0) == 0x464C457F and 2 of them
}

rule ELF_BPF_Rootkit {
    meta:
        description = "eBPF program that overrides syscall return values or writes user memory — the helpers eBPF rootkits use to tamper with the system"
        severity = "high"
        category = "rootkit"
        mitre       = "T1014"
    strings:
        $override = "bpf_override_return" ascii
        $write = "bpf_probe_write_user" ascii
    condition:
        uint32(0) == 0x464C457F and any of them
}
