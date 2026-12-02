rule PE_Shellcode_Loader_Pattern
{
    meta:
        description = "PE imports VirtualAlloc / VirtualProtect / RtlMoveMemory / LoadLibraryA — what shellcode loaders use, and also most C runtimes"
        severity    = "low"
        category    = "execution"
        mitre       = "T1055"

    strings:
        $alloc    = "VirtualAlloc" nocase
        $protect  = "VirtualProtect" nocase
        $move     = "RtlMoveMemory" nocase
        $load     = "LoadLibraryA" nocase

    condition:
        uint16(0) == 0x5A4D and 3 of ($alloc, $protect, $move, $load)
}

rule PE_Suspicious_Imports_Cluster
{
    meta:
        description = "PE names three or more process, memory or download APIs that droppers and injectors use — common in system tools; the PE view rates the import table itself"
        severity    = "low"
        category    = "execution"
        mitre       = "T1055"

    strings:
        $a    = "VirtualAllocEx" nocase
        $b    = "WriteProcessMemory" nocase
        $c    = "CreateRemoteThread" nocase
        $d    = "InternetConnectA" nocase
        $e    = "URLDownloadToFile" nocase
        $f    = "WinExec" nocase
        $g    = "CreateProcessA" nocase
        $h    = "NtUnmapViewOfSection" nocase
        $i    = "OpenProcess" nocase
        $j    = "NtWriteVirtualMemory" nocase
        $k    = "QueueUserAPC" nocase

    condition:
        uint16(0) == 0x5A4D and 3 of ($a, $b, $c, $d, $e, $f, $g, $h, $i, $j, $k)
}
