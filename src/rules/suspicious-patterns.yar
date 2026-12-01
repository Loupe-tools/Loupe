rule Embedded_PE_Header
{
    meta:
        description = "Windows executable hidden inside a document, image, script or other non-executable file — MZ header followed by a valid PE header"
        severity    = "critical"
        category    = "defense-evasion"
        mitre       = "T1027.009"
        applies_to  = "any, !is_native_binary, !is_archive, !msi, !msix, !jar"

    strings:
        $mz = { 4D 5A }

    condition:
        for any i in (1..#mz) : ( @mz[i] > 0 and uint32(@mz[i] + uint32(@mz[i] + 0x3C)) == 0x00004550 )
}

rule Suspicious_COM_Hijack_CLSID
{
    meta:
        description = "File references COM object CLSIDs commonly abused for hijacking persistence"
        severity    = "medium"
        category    = "persistence"
        mitre       = "T1546.015"
        applies_to  = "text_like, decoded-payload"

    strings:
        $clsid_mmcfx   = "{49CBB1C7-97D1-485A-9EC1-A26065633066}" nocase
        $inproc         = "InprocServer32" nocase
        $treatAs        = "TreatAs" nocase
        $clsid_generic  = /CLSID\\{[0-9A-Fa-f\-]{36}}/ nocase

    condition:
        ($inproc or $treatAs) and $clsid_generic
}

rule General_Hex_Encoded_Shellcode
{
    meta:
        description = "Long hex-escaped byte blob that contains x86 / x64 shellcode markers — msfvenom prologue, NOP sled, register zeroing, or PEB access"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "text_like, decoded-payload"
    strings:
        $hex_prefix = /\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){15,}/
        $hex_comma  = /0x[0-9a-fA-F]{2}(,\s*0x[0-9a-fA-F]{2}){15,}/
        $x_msf      = /\\x[fF][cC]\\x[eE]8|\\x[fF][cC]\\x48\\x83\\x[eE]4/
        $x_nop      = /(\\x90){8,}/
        $x_xor      = /\\x(31|33)\\x([cC]0|[dD]2|[dD][bB]|[cC]9|[fF]6|[fF][fF])/
        $x_peb      = /\\x64\\x(8[bB]|[aA]1)\\x[0-9a-fA-F]{2}\\x30|\\x65\\x48\\x8[bB]/
        $c_msf      = /0x[fF][cC],\s*0x[eE]8/
        $c_nop      = /(0x90,\s*){8,}/
        $c_xor      = /0x(31|33),\s*0x([cC]0|[dD]2|[dD][bB]|[cC]9|[fF]6|[fF][fF])/
        $c_peb      = /0x64,\s*0x(8[bB]|[aA]1),\s*0x[0-9a-fA-F]{2},\s*0x30|0x65,\s*0x48,\s*0x8[bB]/
    condition:
        ($hex_prefix and any of ($x_*)) or ($hex_comma and any of ($c_*))
}

rule Embedded_ZIP_In_Non_Archive
{
    meta:
        description = "ZIP archive inside a non-archive file — a local file header past the start of the file with a valid version, compression method and name"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027.009"
        applies_to  = "any"

    strings:
        $pk = { 50 4B 03 04 }

    condition:
        not ($pk at 0) and
        for any i in (1..#pk) : (
            uint16(@pk[i] + 4) < 64 and
            (uint16(@pk[i] + 8) == 0 or uint16(@pk[i] + 8) == 8 or uint16(@pk[i] + 8) == 9 or
             uint16(@pk[i] + 8) == 12 or uint16(@pk[i] + 8) == 14 or uint16(@pk[i] + 8) == 93 or
             uint16(@pk[i] + 8) == 95 or uint16(@pk[i] + 8) == 99) and
            uint16(@pk[i] + 26) > 0 and uint16(@pk[i] + 26) < 1024 and
            uint8(@pk[i] + 30) >= 0x20 and uint8(@pk[i] + 30) < 0x7F
        )
}

rule Embedded_Compressed_Stream
{
    meta:
        description = "Zlib or gzip compressed stream embedded in file"
        severity    = "info"
        category    = "file-type"
        mitre       = ""
        applies_to  = "any"

    strings:
        $zlib_default = { 78 9C }
        $zlib_best    = { 78 DA }
        $gzip_magic   = { 1F 8B 08 }

    condition:
        any of them
}

rule Crypto_Miner_Indicators
{
    meta:
        description = "File contains cryptocurrency mining indicators — pool addresses, miner tools"
        severity    = "high"
        category    = "impact"
        mitre       = "T1496"
        applies_to  = "text_like, decoded-payload"

    strings:
        $pool1  = "stratum+tcp://" nocase
        $pool2  = "stratum+ssl://" nocase
        $pool3  = "pool.minexmr.com" nocase
        $pool4  = "xmrpool.eu" nocase
        $pool5  = "nanopool.org" nocase
        $pool6  = "hashvault.pro" nocase
        $miner1 = "xmrig" nocase
        $miner2 = "cpuminer" nocase
        $miner3 = "cgminer" nocase
        $miner4 = "bfgminer" nocase
        $miner5 = "CoinHive" nocase
        $wallet = /[14][a-km-zA-HJ-NP-Z1-9]{25,34}/ ascii
        $monero = /4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}/ ascii

    condition:
        any of ($pool*) or any of ($miner*) or ($wallet and any of ($pool*, $miner*)) or ($monero and any of ($pool*, $miner*))
}

rule OLE10Native_Embedded_Executable
{
    meta:
        description = "OLE document contains OLE10Native stream with executable — drops file on activation"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "is_office, rtf"

    strings:
        $ole    = { D0 CF 11 E0 A1 B1 1A E1 }
        $native = "\x01Ole10Native" wide
        $exe    = ".exe" nocase
        $cmd    = ".cmd" nocase
        $bat    = ".bat" nocase
        $scr    = ".scr" nocase
        $pif    = ".pif" nocase
        $ps1    = ".ps1" nocase

    condition:
        $ole and $native and any of ($exe, $cmd, $bat, $scr, $pif, $ps1)
}
