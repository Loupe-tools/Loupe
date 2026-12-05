rule Double_Extension_Any_File
{
    meta:
        description = "File with double extension pattern in its content — masquerade attempt"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1036.007"
        applies_to  = "any"

    strings:
        $a = ".pdf.hta" nocase
        $b = ".doc.js" nocase
        $c = ".xls.vbs" nocase
        $d = ".jpg.js" nocase
        $e = ".png.bat" nocase
        $f = ".txt.cmd" nocase
        $g = ".pdf.wsf" nocase
        $h = ".doc.cmd" nocase
        $i = ".xls.hta" nocase
        $j = ".jpg.vbs" nocase
        $k = ".pdf.bat" nocase
        $l = ".doc.ps1" nocase

    condition:
        any of them
}

rule Right_To_Left_Override
{
    meta:
        description = "Right-to-Left Override before an executable extension — filename spoofing such as invoice[RLO]fdp.exe"
        severity    = "critical"
        category    = "defense-evasion"
        mitre       = "T1036.002"
        applies_to  = "any"

    strings:
        $utf8  = /\xE2\x80\xAE[^\x00-\x1F\/\\:*?"<>|]{1,80}\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|msi|ps1|jar|dll|cpl)\b/ nocase
        $utf16 = /\x2E\x20([\x20-\x7E]\x00){1,80}\.\x00(e\x00x\x00e|s\x00c\x00r|c\x00o\x00m|p\x00i\x00f|b\x00a\x00t|c\x00m\x00d|j\x00s\x00|v\x00b\x00s|h\x00t\x00a|l\x00n\x00k|m\x00s\x00i|p\x00s\x001|j\x00a\x00r|d\x00l\x00l|c\x00p\x00l)/ nocase

    condition:
        any of them
}

rule Standalone_Script_Shell_Execution
{
    meta:
        description = "Script creates a COM shell object and runs a command through it (WScript.Shell / Shell.Application / CreateObject with Run, Exec, Shell or ShellExecute)"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1059"
        applies_to  = "any, !is_native_binary, decoded-payload"

    strings:
        $wscript_shell = "WScript.Shell" ascii wide nocase
        $shell_app     = "Shell.Application" ascii wide nocase
        $create_object = /CreateObject\s*\(\s*["']/ nocase
        $active_x      = /new\s+ActiveXObject\s*\(\s*["']/ nocase
        $get_object    = /GetObject\s*\(\s*["'](winmgmts|new:|script:)/ nocase
        $shell_call    = /(^|[^\w.])Shell\s*[("]/ nocase
        $shell_execute = /\.ShellExecute\b/ nocase
        $run_call      = /\.Run\s*[("]/ nocase
        $exec_call     = /\.Exec\s*[("]/ nocase

    condition:
        any of ($wscript_shell, $shell_app, $create_object, $active_x, $get_object) and
        any of ($shell_call, $shell_execute, $run_call, $exec_call)
}

rule Standalone_COM_Objects
{
    meta:
        description = "Two or more COM object instantiation indicators co-located (standalone match)"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1559.001"
        applies_to  = "any, decoded-payload"

    strings:
        $fso    = "Scripting.FileSystemObject" ascii wide nocase
        $adodb  = "ADODB.Stream" ascii wide nocase
        $activex = "ActiveXObject" ascii wide nocase
        $clsid  = "clsid:" ascii wide nocase

    condition:
        2 of them
}

rule Standalone_Download_Network_Indicators
{
    meta:
        description = "Two or more different download primitives — .NET WebClient, PowerShell web cmdlets, BITS, ActiveX XMLHTTP / WinHttp, URLDownloadToFile, InternetExplorer automation"
        severity    = "medium"
        category    = "command-and-control"
        mitre       = "T1105"
        applies_to  = "any, !is_native_binary, decoded-payload"

    strings:
        $webclient  = "Net.WebClient" ascii wide nocase
        $dl_method  = /\.Download(String|File|Data)\s*\(/ nocase
        $ps_web     = /Invoke-(WebRequest|RestMethod)|\biwr\b|\birm\b/ nocase
        $bits       = /Start-BitsTransfer|bitsadmin(\.exe)?\s+\/transfer/ nocase
        $activex    = /(Microsoft|MSXML2)\.(Server)?XMLHTTP/ nocase
        $winhttp    = "WinHttp.WinHttpRequest" ascii wide nocase
        $urldl      = "URLDownloadToFile" ascii wide nocase
        $ie_app     = "InternetExplorer.Application" ascii wide nocase
        $stream     = "ADODB.Stream" ascii wide nocase

    condition:
        2 of them
}

rule Standalone_PowerShell_Indicators
{
    meta:
        description = "PowerShell launch line with two or more stager traits — encoded payload, -nop, -noni, hidden window, -ep bypass, iex, download cradle, base64 decoding"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1059.001"
        applies_to  = "any, !is_native_binary, decoded-payload"

    strings:
        $ps     = /\b(powershell|pwsh)(\.exe)?\b/ nocase
        $enc    = /\s[-\/]e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{20,}/ nocase
        $nop    = /\s[-\/]nop(rofile)?\b/ nocase
        $noni   = /\s[-\/]noni(nteractive)?\b/ nocase
        $hidden = /\s[-\/]w(indowstyle)?\s+(hidden|1)\b/ nocase
        $bypass = /\s[-\/](ep|exec|executionpolicy)\s+(bypass|unrestricted)\b/ nocase
        $iex    = /\b(iex|Invoke-Expression)\b/ nocase
        $cradle = /DownloadString|DownloadFile|DownloadData|Net\.WebClient|\biwr\b|Invoke-WebRequest/ nocase
        $b64    = "FromBase64String" ascii wide nocase

    condition:
        $ps and 2 of ($enc, $nop, $noni, $hidden, $bypass, $iex, $cradle, $b64)
}

rule Standalone_LOLBin_Indicators
{
    meta:
        description = "LOLBin (Living Off The Land Binary) reference — may indicate abuse"
        severity    = "info"
        category    = "defense-evasion"
        mitre       = "T1218"
        applies_to  = "any, !is_native_binary, decoded-payload"

    strings:
        $certutil   = "certutil" nocase fullword
        $bitsadmin  = "bitsadmin" nocase fullword
        $mshta      = "mshta" nocase fullword
        $regsvr32   = "regsvr32" nocase fullword
        $rundll32   = "rundll32" nocase fullword
        $cscript    = "cscript" nocase fullword
        $wscript    = "wscript" nocase fullword
        $msiexec    = "msiexec" nocase fullword
        $cmd_c      = /\bcmd\s*\/[ck]\b/ nocase
        $ps_enc     = /powershell(?<!powershell\s[^\n\r\u2028\u2029]*?powershell)(?:\s*[\n\r\u2028\u2029]|[^\S\n\r\u2028\u2029]).*-[Ee]nc/ nocase

    condition:
        any of them
}

rule Standalone_HTML_Suspicious_Elements
{
    meta:
        description = "Suspicious HTML element or attribute (standalone match)"
        severity    = "info"
        category    = "execution"
        mitre       = "T1059.007"
        applies_to  = "html, hta, svg, plaintext, decoded-payload"

    strings:
        $script_tag     = /<script[\s>]/ nocase
        $event_handler  = /\bon\w+\s*=/ nocase
        $iframe_tag     = /<iframe[\s>]/ nocase
        $object_tag     = /<object[\s>]/ nocase
        $embed_tag      = /<embed[\s>]/ nocase
        $form_tag       = /<form[\s>]/ nocase

    condition:
        2 of them
}

rule Standalone_HTML_Credential_Indicators
{
    meta:
        description = "HTML credential harvesting or redirect indicator"
        severity    = "medium"
        category    = "credential-access"
        mitre       = "T1056.003"
        applies_to  = "html, hta, svg, plaintext"

    strings:
        $password_input = /type\s*=\s*["']?password/ nocase
        $doc_cookie     = "document.cookie" nocase
        $form_submit    = /\.submit\s*\(/ nocase
        $meta_refresh   = /<meta[^<>]+refresh/ nocase
        $base_href      = /<base\s+href/ nocase

    condition:
        2 of them
}

rule Standalone_HTML_Code_Execution
{
    meta:
        description = "HTML/JavaScript code execution or obfuscation (2+ indicators)"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1059.007"
        applies_to  = "html, hta, svg, plaintext, decoded-payload"

    strings:
        $eval_call      = /eval\s*\(/ nocase
        $doc_write      = "document.write" nocase
        $atob_call      = /atob\s*\(/ nocase
        $unescape_call  = /unescape\s*\(/ nocase
        $fromcharcode   = "String.fromCharCode" nocase
        $js_uri         = /javascript\s*:/ nocase
        $data_html_uri  = /data\s*:\s*text\/html/ nocase
        $vbscript_uri   = /vbscript\s*:/ nocase

    condition:
        2 of them
}

rule Standalone_HTA_VBScript_Indicators
{
    meta:
        description = "HTA or VBScript execution indicator (standalone match)"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1059.005"
        applies_to  = "hta, vbs, html, plaintext, decoded-payload, !is_autoit"

    strings:
        $hta_tag        = /<HTA:APPLICATION[^<>]*>/ nocase
        $exec_global    = "ExecuteGlobal" nocase
        $exec_statement = "ExecuteStatement" nocase
        $execute_call   = /\bExecute\s*\(/ nocase
        $eval_vbs       = /\bEval\s*\(/ nocase
        $getref         = /\bGetRef\s*\(/ nocase
        $chr_obfusc     = /\bChr\s*\(\s*\d/ nocase
        $chrw_obfusc    = /\bChrW\s*\(\s*\d/ nocase
        $strreverse     = "StrReverse" nocase
        $msgbox         = "MsgBox" nocase
        $vbscript_lang  = /language\s*=\s*["']?vbscript/ nocase
        $jscript_lang   = /language\s*=\s*["']?jscript/ nocase

    condition:
        $hta_tag or $vbscript_lang or $jscript_lang or 2 of ($exec_global, $exec_statement, $execute_call, $eval_vbs, $getref, $chr_obfusc, $chrw_obfusc, $strreverse, $msgbox)
}

rule Standalone_WSF_Script_Indicators
{
    meta:
        description = "WSF/WSC XML container combined with script-host execution indicator"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1059"
        applies_to  = "wsf, plaintext, decoded-payload"

    strings:
        $wsf_job       = /<job\b/ nocase
        $wsf_script    = /<script\s[^<>]*language\s*=\s*["']?(VBScript|JScript|VBS|JS)\b/ nocase
        $wsf_package   = "<package" nocase
        $wsf_component = "<component" nocase

        $regwrite      = "RegWrite" nocase fullword
        $wbemdisp      = "wbemdisp.dll" nocase
        $wscript_shell = "WScript.Shell" ascii wide nocase
        $create_obj    = "CreateObject" ascii wide nocase
        $shell_app     = "Shell.Application" ascii wide nocase

    condition:
        any of ($wsf_job, $wsf_script, $wsf_package, $wsf_component)
        and any of ($regwrite, $wbemdisp, $wscript_shell, $create_obj, $shell_app)
}

rule Standalone_RTF_OLE_Keywords
{
    meta:
        description = "RTF OLE object control word with RTF context"
        severity    = "high"
        category    = "initial-access"
        mitre       = "T1204.002"
        applies_to  = "rtf"

    strings:
        $rtf        = "{\\rtf"
        $objdata    = "\\objdata"
        $objocx     = "\\objocx"
        $objemb     = "\\objemb"
        $objautlink = "\\objautlink"
        $objhtml    = "\\objhtml"
        $objlink    = "\\objlink"
        $objupdate  = "\\objupdate"
        $objclass   = "\\objclass"

    condition:
        $rtf at 0 and any of ($objdata, $objocx, $objemb, $objautlink, $objhtml, $objlink, $objupdate, $objclass)
}

rule Standalone_RTF_Exploit_Patterns
{
    meta:
        description = "RTF exploit vector or DDE field with RTF context"
        severity    = "high"
        category    = "initial-access"
        mitre       = "T1203"
        applies_to  = "rtf"

    strings:
        $rtf           = "{\\rtf"
        $equation_obj  = /\{\\object\b[^}]{0,4096}\\objclass\s+Equation/ nocase
        $equation3     = "Equation.3" nocase
        $eq3_clsid     = "0002CE02-0000-0000-C000-000000000046" nocase
        $datafield     = "\\datafield"
        $ddeauto_rtf   = "\\ddeauto"
        $ddeauto_field = /\\field\s*\{[^}]{0,4096}\\fldinst\s+[^}]{0,4096}DDEAUTO/ nocase
        $import_field  = /\\field\s*\{[^}]{0,4096}\\fldinst\s+[^}]{0,4096}IMPORT/ nocase
        $include_field = /\\field\s*\{[^}]{0,4096}\\fldinst\s+[^}]{0,4096}INCLUDETEXT/ nocase

    condition:
        $rtf at 0 and any of ($equation_obj, $equation3, $eq3_clsid, $datafield, $ddeauto_rtf, $ddeauto_field, $import_field, $include_field)
}

rule Standalone_RTF_Obfuscation
{
    meta:
        description = "RTF obfuscation technique with RTF context"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "rtf"

    strings:
        $rtf           = "{\\rtf"
        $obfusc_header = /\{\\rt[^f]/ nocase
        $bin_payload   = /\\bin\d{4,}/

    condition:
        $rtf at 0 and ($obfusc_header or $bin_payload)
}

rule Standalone_LNK_Argument_Patterns
{
    meta:
        description = "Suspicious command-line argument patterns (2+ indicators suggest malicious intent)"
        severity    = "high"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "lnk, decoded-payload"

    strings:
        $enc_flag     = /-e(nc(odedcommand)?)\b/ nocase
        $noprofile    = /-nop(rofile)?\b/ nocase
        $hidden_win   = /-w(indowstyle)?\s+hidden/ nocase
        $ep_bypass    = /-ep\s+bypass/ nocase
        $frombase64   = "FromBase64String" nocase fullword

    condition:
        2 of them
}

rule Encoded_Base64_PE_Header
{
    meta:
        description = "Base64-encoded PE executable (MZ header = TVqQAA… / the Delphi TVpQAAIAAAAEAA… / TVro); four letters of a signature or hash are not one"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "any, decoded-payload"

    strings:
        $b64_mz1 = /TVqQAA[A-Za-z0-9+\/]{38,}/ ascii
        $b64_mz2 = /TVpQAAIAAAAEAA[A-Za-z0-9+\/]{26,}/ ascii
        $b64_mz3 = /TVro[A-Za-z0-9+\/]{40,}/ ascii

    condition:
        any of them
}

rule Encoded_Base64_Gzip
{
    meta:
        description = "Base64-encoded gzip data (H4sI prefix)"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "any, decoded-payload"

    strings:
        $b64_gz = /H4sI[A-Za-z0-9+\/]{40,}/ ascii

    condition:
        $b64_gz
}

rule Encoded_Base64_OLE_Document
{
    meta:
        description = "Base64-encoded OLE/CFB compound document (0M8R prefix)"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "any, decoded-payload"

    strings:
        $b64_ole = /0M8R[A-Za-z0-9+\/]{40,}/ ascii

    condition:
        $b64_ole
}

rule Encoded_Base64_PDF
{
    meta:
        description = "Base64-encoded PDF document (JVBE prefix)"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "any, decoded-payload"

    strings:
        $b64_pdf = /JVBE[A-Za-z0-9+\/]{40,}/ ascii

    condition:
        $b64_pdf
}

rule Encoded_Base64_ZIP
{
    meta:
        description = "Base64-encoded ZIP archive (UEsD prefix)"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "any, !is_office_ooxml, !is_office_odf, decoded-payload"

    strings:
        $b64_zip = /UEsD[A-Za-z0-9+\/]{40,}/ ascii

    condition:
        $b64_zip
}

rule Hex_Encoded_PE_Header
{
    meta:
        description = "Hex-encoded PE executable header (4D5A9000)"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "any, decoded-payload"

    strings:
        $hex_mz_lower = "4d5a9000" ascii
        $hex_mz_upper = "4D5A9000" ascii

    condition:
        any of them
}

rule Hex_Shellcode_Pattern
{
    meta:
        description = "Hex-encoded byte array pattern commonly used for shellcode"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "any, decoded-payload"

    strings:
        $ps_bytes = /0x[0-9a-fA-F]{2}(,\s*0x[0-9a-fA-F]{2}){15,}/ ascii
        $escaped  = /(\\x[0-9a-fA-F]{2}){16,}/ ascii

    condition:
        any of them
}

rule Stacked_Encoding_Indicators
{
    meta:
        description = "Script decodes in layers: base64 or [Convert]:: with a decompression or memory stream, or with Invoke-Expression (a .NET library naming its own types is not one)"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1140"
        applies_to  = "any, !is_native_binary, decoded-payload"

    strings:
        $decompress   = "IO.Compression" nocase
        $memstream    = "IO.MemoryStream" nocase
        $deflate      = "DeflateStream" nocase
        $gzipstream   = "GZipStream" nocase
        $from_b64     = "FromBase64String" nocase
        $convert      = "[Convert]::" nocase
        $iex          = "Invoke-Expression" nocase fullword
        $iex_short    = /\bIEX\b/

    condition:
        3 of them and any of ($from_b64, $convert, $iex, $iex_short)
}

rule Unicode_Escape_Obfuscation
{
    meta:
        description = "File uses Unicode escape sequences to hide content combined with dynamic execution"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "any, !is_native_binary, !jar, decoded-payload"

    strings:
        $uesc = /(\\u[0-9a-fA-F]{4}){16,}/ ascii
        $eval = /eval\s*\(/ nocase
        $func = /Function\s*\(/ nocase
        $iex  = /[iI][eE][xX]\b/

    condition:
        $uesc and any of ($eval, $func, $iex)
}

rule Space_Delimited_Hex_Payload
{
    meta:
        description = "40+ bytes written as space, colon or dash separated hex on one line — a common way to carry an encoded payload (longer than any certificate fingerprint); a run of decimal digit pairs, such as a PDF number array, is not hex"
        severity = "medium"
        category = "obfuscation"
        mitre       = "T1027"
        applies_to  = "any, decoded-payload"

    strings:
        $hex_space = /(?=(?:[0-9]{2}[ \t]){0,39}(?:[a-fA-F][0-9a-fA-F]|[0-9][a-fA-F]))([0-9a-fA-F]{2}[ \t]){39,}[0-9a-fA-F]{2}/
        $hex_colon = /(?=(?:[0-9]{2}:){0,39}(?:[a-fA-F][0-9a-fA-F]|[0-9][a-fA-F]))([0-9a-fA-F]{2}:){39,}[0-9a-fA-F]{2}/
        $hex_dash = /(?=(?:[0-9]{2}-){0,39}(?:[a-fA-F][0-9a-fA-F]|[0-9][a-fA-F]))([0-9a-fA-F]{2}-){39,}[0-9a-fA-F]{2}/

    condition:
        any of them
}
