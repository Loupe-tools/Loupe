rule Office_Macro_Project_Present
{
    meta:
        description = "Office document contains VBA project streams or references"
        severity    = "info"
        category    = "execution"
        mitre       = "T1059.005"

    strings:
        $a = "_VBA_PROJECT_CUR" wide
        $b = "VBAProject" wide
        $c = "Attribute VB_"
        $d = "vbaProject.bin"
        $e = "vbaData.xml"

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and any of them
}

rule VBA_AutoExec_Trigger
{
    meta:
        description = "VBA macro defines an auto-run handler (AutoOpen, Document_Open, Workbook_Open, ...) that runs when the document opens or closes"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1204.002"

    strings:
        $vb = "Attribute VB_Name"
        $h = /(Sub|Function)[ \t]+(Auto_?(Open|Exec|New|Close|Exit)|Document_(Open|New|Close|BeforeClose|BeforeSave)|DocumentOpen|DocumentBeforeClose|Workbook_(Open|Activate|BeforeClose|Deactivate))[ \t]*\(/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and $h
}

rule VBA_Shell_Execution
{
    meta:
        description = "VBA macro starts a process (Shell, WScript.Shell Run/Exec, ShellExecute, WinExec, CreateProcess, cmd /c)"
        severity    = "high"
        category    = "execution"
        mitre       = "T1059.005"

    strings:
        $vb = "Attribute VB_Name"
        $x_shell = /(VBA\.|[^\w.])Shell([ \t]*[("]|[ \t]+[A-Za-z_]\w*[ \t]*[,\r\n])/ nocase
        $x_wsh   = "WScript.Shell" nocase
        $x_run   = /\.(Run|Exec)[ \t(]/ nocase
        $x_se    = "ShellExecute" nocase
        $x_we    = "WinExec" nocase
        $x_cp    = "CreateProcess" nocase
        $cmd     = /cmd(\.exe)?["']?[ \t]+\/[ck]\b/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and ($x_shell or ($x_wsh and $x_run) or $x_se or $x_we or $x_cp or $cmd)
}

rule VBA_Download_Capability
{
    meta:
        description = "VBA macro downloads a file to disk (URLDownloadToFile, or an HTTP request whose response is saved)"
        severity    = "critical"
        category    = "command-and-control"
        mitre       = "T1105"

    strings:
        $vb = "Attribute VB_Name"
        $udf   = "URLDownloadToFile" nocase
        $dlf   = /\.DownloadFile[ \t]*\(/ nocase
        $http1 = "XMLHTTP" nocase
        $http2 = "WinHttpRequest" nocase
        $http3 = "Net.WebClient" nocase
        $http4 = "InternetExplorer.Application" nocase
        $save1 = "SaveToFile" nocase
        $save2 = "responseBody" nocase
        $save3 = /Open[ \t]+\S+[ \t]+For[ \t]+Binary[ \t]+(Access[ \t]+)?(Lock[ \t]+\w+[ \t]+)?(Write|As)/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and ($udf or $dlf or (any of ($http*) and any of ($save*)))
}

rule VBA_Obfuscation_Techniques
{
    meta:
        description = "VBA macro hides strings — long Chr chains, or several of StrReverse, CallByName, base64 decoding"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"

    strings:
        $vb = "Attribute VB_Name"
        $chr = /\bChrW?\$?[ \t]*\([ \t]*[0-9&]/ nocase
        $rev = "StrReverse" nocase
        $cbn = "CallByName" nocase
        $b64 = /FromBase64String|bin\.base64|Base64Decode/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and (#chr >= 40 or 2 of ($rev, $cbn, $b64))
}

rule VBA_PowerShell_Invocation
{
    meta:
        description = "VBA macro starts PowerShell"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1059.001"

    strings:
        $vb = "Attribute VB_Name"
        $ps = "powershell" nocase
        $x_shell = /(VBA\.|[^\w.])Shell([ \t]*[("]|[ \t]+[A-Za-z_]\w*[ \t]*[,\r\n])/ nocase
        $x_wsh   = "WScript.Shell" nocase
        $x_run   = /\.(Run|Exec)[ \t(]/ nocase
        $x_se    = "ShellExecute" nocase
        $x_we    = "WinExec" nocase
        $x_cp    = "CreateProcess" nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and $ps and ($x_shell or ($x_wsh and $x_run) or $x_se or $x_we or $x_cp)
}

rule VBA_Environment_Enumeration
{
    meta:
        description = "VBA macro reads host or user details (Environ, WMI system classes) — sandbox checks or recon"
        severity    = "low"
        category    = "discovery"
        mitre       = "T1082"

    strings:
        $vb = "Attribute VB_Name"
        $a = "Environ(" nocase
        $b = "Application.UserName" nocase
        $c = "ComputerName" nocase
        $d = /GetObject[ \t]*\([ \t]*"winmgmts/ nocase
        $e = "Win32_Process" nocase
        $f = "Win32_ComputerSystem" nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and 2 of ($a, $b, $c, $d, $e, $f)
}

rule VBA_File_System_Write
{
    meta:
        description = "VBA macro writes a binary stream or an executable / script file to disk — likely payload drop"
        severity    = "high"
        category    = "execution"
        mitre       = "T1105"

    strings:
        $vb = "Attribute VB_Name"
        $ado   = "ADODB.Stream" nocase
        $save  = "SaveToFile" nocase
        $ctf   = /CreateTextFile|OpenTextFile|Open[ \t]+\S+[ \t]+For[ \t]+(Binary|Output)/ nocase
        $ext   = /\.(exe|dll|scr|com|pif|vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|lnk)["']/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and (($ado and $save) or ($ctf and $ext))
}

rule VBA_Registry_Manipulation
{
    meta:
        description = "VBA macro writes or deletes registry keys"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1112"

    strings:
        $vb = "Attribute VB_Name"
        $a = /\.Reg(Write|Delete)\b/ nocase
        $b = /reg(\.exe)?["']?[ \t]+(add|delete|import)[ \t]/ nocase
        $c = /\.(SetStringValue|SetDWORDValue|SetExpandedStringValue|DeleteKey|CreateKey)\b/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and any of ($a, $b, $c)
}

rule VBA_Scheduled_Task_Persistence
{
    meta:
        description = "VBA macro creates a scheduled task, Run key, or Startup-folder entry for persistence"
        severity    = "critical"
        category    = "persistence"
        mitre       = "T1053.005"

    strings:
        $vb = "Attribute VB_Name"
        $a = "schtasks" nocase
        $b = "Schedule.Service" nocase
        $c = /CurrentVersion\\Run/ nocase
        $d = /Programs\\Startup|SpecialFolders[ \t]*\([ \t]*"(All Users )?Startup"/ nocase
        $e = "Win32_ScheduledJob" nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and any of ($a, $b, $c, $d, $e)
}

rule VBA_ActiveX_Control
{
    meta:
        description = "VBA macro handles an ActiveX control event that fires without user action (InkPicture Painting, Frame/MultiPage Layout, WebBrowser navigation)"
        severity    = "high"
        category    = "execution"
        mitre       = "T1204.002"

    strings:
        $vb = "Attribute VB_Name"
        $a = /Sub[ \t]+\w+_(Painting|Layout|DocumentComplete|NavigateComplete2|BeforeNavigate2|OnConnecting|Resize)[ \t]*\(/ nocase
        $b = /Sub[ \t]+Ink(Edit|Picture)\w*_\w+/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and any of ($a, $b)
}

rule VBA_MSHTA_Invocation
{
    meta:
        description = "VBA macro references mshta — runs an HTA or inline script"
        severity    = "critical"
        category    = "defense-evasion"
        mitre       = "T1218.005"

    strings:
        $vb = "Attribute VB_Name"
        $a = /mshta(\.exe)?\b/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and $a
}

rule VBA_Certutil_Decode
{
    meta:
        description = "VBA macro uses certutil to decode or download a payload"
        severity    = "critical"
        category    = "defense-evasion"
        mitre       = "T1140"

    strings:
        $vb = "Attribute VB_Name"
        $a = "certutil" nocase
        $b = /[-\/](decode|decodehex|urlcache)\b/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and $a and $b
}

rule VBA_Sleep_Delay
{
    meta:
        description = "VBA macro waits or delays — can be sandbox evasion"
        severity    = "low"
        category    = "defense-evasion"
        mitre       = "T1497.003"

    strings:
        $vb = "Attribute VB_Name"
        $a = /Declare[^\r\n]{0,40}\bSleep\b[^\r\n]{0,40}kernel32/ nocase
        $b = "Application.Wait" nocase
        $c = "Application.OnTime" nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and any of ($a, $b, $c)
}

rule Office_DDE_AutoLink_OOXML
{
    meta:
        description = "OOXML document contains a DDEAUTO or =DDE() field instruction"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1559.002"

    strings:
        $ddeauto = "DDEAUTO" nocase
        $ddefml  = "=DDE(" nocase
        $instr   = "instrText"
        $fldchar = "fldChar"
        $word    = "word/"
        $xl      = "xl/"

    condition:
        uint32(0) == 0x04034B50
        and ($word or $xl)
        and ($instr or $fldchar)
        and ($ddeauto or $ddefml)
}

rule Office_DDE_AutoLink_Legacy
{
    meta:
        description = "Legacy DOC, XLS or RTF contains a DDEAUTO field instruction"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1559.002"

    strings:
        $ddeauto = "DDEAUTO" nocase
        $ddefml  = "=DDE(" nocase
        $fldinst = "\\fldinst" nocase
        $worddoc = "WordDocument" wide
        $workbk  = "Workbook" wide

    condition:
        (uint32(0) == 0x74725C7B and $fldinst and ($ddeauto or $ddefml))
        or
        (uint32(0) == 0xE011CFD0 and ($worddoc or $workbk) and ($ddeauto or $ddefml))
}

rule Office_OLE_Embedded_Object
{
    meta:
        description = "RTF document embeds an OLE object (\\object / \\objdata / \\objemb)"
        severity    = "high"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "rtf"

    strings:
        $a = "\\object" nocase
        $b = "\\objdata" nocase
        $c = "\\objemb" nocase
        $d = { D0 CF 11 E0 A1 B1 1A E1 }

    condition:
        not ($d at 0) and any of ($a, $b, $c)
}

rule Office_Remote_Template_Injection
{
    meta:
        description = "OOXML document loads its template, a frame or a sub-document from a remote location — template injection"
        severity    = "critical"
        category    = "defense-evasion"
        mitre       = "T1221"
        applies_to  = "is_office_ooxml, zip"

    strings:
        $rel1 = /<Relationship\b[^>]{0,600}relationships\/(attachedTemplate|frame|subDocument)"[^>]{0,600}Target\s*=\s*"\s*(https?:|\\\\|file:\/\/(?!localhost\/)[^\/"])/ nocase
        $rel2 = /<Relationship\b[^>]{0,600}Target\s*=\s*"\s*(https?:|\\\\|file:\/\/(?!localhost\/)[^\/"])[^>]{0,600}relationships\/(attachedTemplate|frame|subDocument)"/ nocase

    condition:
        uint32(0) == 0x04034B50 and any of them
}

rule Office_External_OLE_Link
{
    meta:
        description = "OOXML document links an OLE object from a remote location — CVE-2017-0199 style remote payload"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "is_office_ooxml, zip"

    strings:
        $rel1 = /<Relationship\b[^>]{0,600}relationships\/oleObject"[^>]{0,600}Target\s*=\s*"\s*(https?:|\\\\|file:\/\/(?!localhost\/)[^\/"])/ nocase
        $rel2 = /<Relationship\b[^>]{0,600}Target\s*=\s*"\s*(https?:|\\\\|file:\/\/(?!localhost\/)[^\/"])[^>]{0,600}relationships\/oleObject"/ nocase

    condition:
        uint32(0) == 0x04034B50 and any of them
}

rule Office_Follina_MSDT
{
    meta:
        description = "Office document references ms-msdt protocol handler — Follina CVE-2022-30190"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1203"

    strings:
        $a = "ms-msdt:" nocase
        $b = "ms-msdt:/" nocase
        $c = "PCWDiagnostic" nocase
        $d = "IT_BrowseForFile" nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and (any of ($a, $b) or ($c and $d))
}

rule Office_Equation_Editor_CLSID
{
    meta:
        description = "Office document embeds an Equation Editor object — the component Microsoft removed in 2018 after CVE-2017-11882 / CVE-2018-0802; open in Loupe, not Office"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1203"

    strings:
        $a = "0002CE02-0000-0000-C000-000000000046" nocase
        $b = { 02 CE 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $c = "Equation.3" nocase
        $d = "Equation Native" wide

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and any of them
}

rule Office_External_Relationship
{
    meta:
        description = "OOXML document pulls a part from a remote location (other than a hyperlink) — e.g. a remote image that phones home or leaks NTLM credentials"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1221"
        applies_to  = "is_office_ooxml, zip"

    strings:
        $rel1 = /<Relationship\b[^>]{0,600}relationships\/(?!hyperlink"|attachedTemplate"|oleObject"|frame"|subDocument")[A-Za-z]+"[^>]{0,600}Target\s*=\s*"\s*(https?:|\\\\|file:\/\/(?!localhost\/)[^\/"])/ nocase
        $rel2 = /<Relationship\b[^>]{0,600}Target\s*=\s*"\s*(https?:|\\\\|file:\/\/(?!localhost\/)[^\/"])[^>]{0,600}relationships\/(?!hyperlink"|attachedTemplate"|oleObject"|frame"|subDocument")[A-Za-z]+"/ nocase

    condition:
        uint32(0) == 0x04034B50 and any of them
}

rule Office_ActiveX_Embedded
{
    meta:
        description = "OOXML document contains ActiveX control — can auto-execute code"
        severity    = "high"
        category    = "execution"
        mitre       = "T1559.001"

    strings:
        $a = "activeX" nocase
        $b = "activeX1.xml" nocase
        $c = "activeX1.bin" nocase
        $d = "ocx" nocase

    condition:
        uint32(0) == 0x04034B50 and 2 of them
}

rule Office_XLM_4_Macro
{
    meta:
        description = "Excel workbook contains an Excel 4.0 (XLM) macro sheet — legacy macros that need no VBA project"
        severity    = "high"
        category    = "execution"
        mitre       = "T1059.005"

    strings:
        $a = "Excel 4.0 Macros" nocase
        $b = "xl/macrosheets" nocase
        $c = "EXEC(" nocase
        $d = "CALL(" nocase
        $e = "REGISTER(" nocase
        $f = "=ALERT(" nocase
        $g = "=HALT(" nocase
        $h = "Macro1" nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50)
        and 2 of them
}

rule Office_XLM_Macro_Execution
{
    meta:
        description = "Excel 4.0 macro sheet formula runs a program, calls a DLL or writes / downloads a file (EXEC, CALL, REGISTER, FWRITE, URLDownloadToFile)"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1059.005"
        applies_to  = "xlsx, zip"

    strings:
        $sheet = /macrosheet/ nocase
        $f     = /<f>[^<]{0,300}\b(EXEC|CALL|REGISTER|FWRITE|FWRITELN|URLDownloadToFile[AW]?)\s*\(/ nocase

    condition:
        uint32(0) == 0x04034B50 and $sheet and $f
}

rule Office_ExternalLink_Formula
{
    meta:
        description = "Spreadsheet formula fetches remote data (WEBSERVICE / IMPORTDATA)"
        severity    = "high"
        category    = "execution"
        mitre       = "T1559.002"

    strings:
        $a = /WEBSERVICE\s*\(/ nocase
        $b = /IMPORTDATA\s*\(/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50)
        and any of them
}

rule Office_Encrypted_Content
{
    meta:
        description = "Office document is encrypted — may bypass AV/gateway scanning"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027"

    strings:
        $a = "EncryptedPackage" wide
        $b = "StrongEncryptionDataSpace" wide
        $c = "EncryptionInfo" wide

    condition:
        uint32(0) == 0xE011CFD0 and any of them
}

rule AddIn_XLL_File
{
    meta:
        description = "Excel Add-In (XLL) file — executes native code when loaded, bypasses macro policy"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1137.006"
        applies_to  = "pe"

    strings:
        $mz = { 4D 5A }
        $a = "xlAutoOpen" nocase
        $b = "xlAutoClose" nocase
        $c = "xlAutoAdd" nocase

    condition:
        $mz at 0 and any of ($a, $b, $c)
}

rule PPAM_PPTM_AddIn
{
    meta:
        description = "Macro-enabled PowerPoint file or add-in (.pptm / .ppam) — PowerPoint macros get less scrutiny than Word or Excel ones"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1137.006"
        applies_to  = "pptx, zip"

    strings:
        $a = "ppt/vbaProject.bin"

    condition:
        uint32(0) == 0x04034B50 and $a
}

rule VBA_GetObject_WMI
{
    meta:
        description = "VBA macro uses WMI through GetObject winmgmts"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1047"

    strings:
        $vb = "Attribute VB_Name"
        $a = /GetObject[ \t]*\([ \t]*"winmgmts/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and $a
}

rule VBA_Shell_Application_Abuse
{
    meta:
        description = "VBA macro runs a program through Shell.Application ShellExecute"
        severity    = "high"
        category    = "execution"
        mitre       = "T1059.005"

    strings:
        $vb = "Attribute VB_Name"
        $a = "Shell.Application" nocase
        $b = /\.ShellExecute\b/ nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and $a and $b
}

rule VBA_DDE_Field_Injection
{
    meta:
        description = "VBA or document content uses DDE field codes for code execution"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1559.002"

    strings:
        $ddeauto = "DDEAUTO" nocase
        $ddelink = "DDE|" nocase
        $ddefml  = "=DDE(" nocase
        $c       = "cmd.exe" nocase
        $d       = "powershell" nocase
        $e       = "mshta" nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and any of ($ddeauto, $ddelink, $ddefml)
        and any of ($c, $d, $e)
}

rule VBA_NewObject_PowerShell
{
    meta:
        description = "VBA macro passes New-Object to PowerShell — .NET object creation from a macro"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1059.001"

    strings:
        $vb = "Attribute VB_Name"
        $ps = "powershell" nocase
        $no = "New-Object" nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and $ps and $no
}

rule VBA_WbemDisp_WMI
{
    meta:
        description = "VBA macro uses the WMI scripting library (SWbemLocator / WbemScripting)"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1047"

    strings:
        $vb = "Attribute VB_Name"
        $a = "wbemdisp.dll" nocase
        $b = "SWbemLocator" nocase
        $c = "WbemScripting" nocase

    condition:
        (uint32(0) == 0xE011CFD0 or uint16(0) == 0x4B50 or uint32(0) == 0x74725C7B)
        and $vb and any of ($a, $b, $c)
}

rule Excel_High_Risk_Formula_Function
{
    meta:
        description = "XLSX / XLSM contains a high-risk formula function (WEBSERVICE, IMPORTDATA, CALL, REGISTER, EXEC, RTD) — network exfil or arbitrary code execution via a cell formula"
        severity    = "high"
        category    = "execution"
        mitre       = "T1559"

    strings:
        $webservice = "WEBSERVICE(" nocase
        $importdata = "IMPORTDATA(" nocase
        $call       = "=CALL("     nocase
        $register   = "REGISTER("  nocase
        $exec       = "=EXEC("     nocase
        $rtd        = "=RTD("      nocase
        $xlsx_zip   = "xl/worksheets/" nocase

    condition:
        uint32(0) == 0x04034B50 and $xlsx_zip and any of ($webservice, $importdata, $call, $register, $exec, $rtd)
}
