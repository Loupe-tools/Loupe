rule PDF_JavaScript_Execution
{
    meta:
        description = "PDF contains JavaScript — forms use it for formatting and calculation; Loupe rates each script by what it calls and when it runs"
        severity    = "info"
        category    = "execution"
        mitre       = "T1059.007"
        applies_to  = "pdf"

    strings:
        $pdf = { 25 50 44 46 }
        $a = "/JavaScript"
        $b = "/JS "
        $c = "/JS("

    condition:
        $pdf at 0 and any of ($a, $b, $c)
}

rule PDF_JavaScript_Suspicious_API
{
    meta:
        description = "PDF JavaScript uses calls that exploits and droppers rely on — exportDataObject launch, util.printf with an overlong format, Collab, media.newPlayer, spell.customDictionaryOpen, getAnnots, %u heap spray, eval of decoded text"
        severity    = "high"
        category    = "execution"
        mitre       = "T1203"
        applies_to  = "pdf"

    strings:
        $pdf    = { 25 50 44 46 }
        $export = /exportDataObject\s*\\?\(\s*\{[^}]{0,300}nLaunch\s*:\s*[12]/
        $printf = /util\.printf\s*\\?\(\s*\\?["'][^"'\\]{0,20}%[-+ #0,]{0,4}[0-9]{3,}/
        $collab = /Collab\.(collectEmailInfo|getIcon)\s*\\?\(/
        $media  = /media\.newPlayer\s*\\?\(/
        $spell  = "spell.customDictionaryOpen"
        $annots = /\.getAnnots\s*\\?\(/
        $spray  = /(%u[0-9A-Fa-f]{4}){4}/
        $eval   = /\beval\s*\\?\(\s*(unescape|String\.fromCharCode|atob)\s*\\?\(/

    condition:
        $pdf at 0 and any of ($export, $printf, $collab, $media, $spell, $annots, $spray, $eval)
}

rule PDF_AutoOpen_Action
{
    meta:
        description = "PDF has an open trigger (document OpenAction, page-open or page-visible) and carries JavaScript, Launch, SubmitForm, ImportData or a remote GoTo — Loupe rates what the action does"
        severity    = "low"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "pdf"

    strings:
        $pdf    = { 25 50 44 46 }
        $open   = "/OpenAction"
        $aa     = /\/AA\s*<<[^>]{0,300}\/(O|PO|PV)\s*(\d+\s+\d+\s+R|<<)/
        $js     = /\/(JavaScript|JS)\b/
        $launch = "/Launch"
        $submit = "/SubmitForm"
        $import = "/ImportData"
        $goto   = /\/GoTo[RE]\b/

    condition:
        $pdf at 0 and ($open or $aa) and any of ($js, $launch, $submit, $import, $goto)
}

rule PDF_Launch_Action
{
    meta:
        description = "PDF has a /Launch action, which opens a file or runs a program — Loupe rates it by its target"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "pdf"

    strings:
        $pdf = { 25 50 44 46 }
        $a = /\/S\s*\/Launch\b/

    condition:
        $pdf at 0 and $a
}

rule PDF_Launch_Program
{
    meta:
        description = "PDF /Launch action runs a program or a script (cmd, PowerShell, an .exe, .bat, .vbs, .js …)"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "pdf"

    strings:
        $pdf    = { 25 50 44 46 }
        $before = /\/Launch\b[^>]{0,400}\((?:[^)\\]|\\.){0,200}(\.(exe|com|bat|cmd|scr|pif|ps1|vbs|vbe|jse?|wsf|hta|lnk|msi|cpl|jar)\b|\b(cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript)\b)/ nocase
        $after  = /\((?:[^)\\]|\\.){0,200}(\.(exe|com|bat|cmd|scr|pif|ps1|vbs|vbe|jse?|wsf|hta|lnk|msi|cpl|jar)\b|\b(cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript)\b)[^<]{0,400}\/S\s*\/Launch\b/ nocase

    condition:
        $pdf at 0 and ($before or $after)
}

rule PDF_Embedded_File_Attachment
{
    meta:
        description = "PDF contains embedded file attachments — each one is analysed on its own"
        severity    = "low"
        category    = "delivery"
        mitre       = "T1566.001"
        applies_to  = "pdf"

    strings:
        $pdf = { 25 50 44 46 }
        $a = "/EmbeddedFile"
        $b = "/Filespec"

    condition:
        $pdf at 0 and ($a or $b)
}

rule PDF_Obfuscated_Stream
{
    meta:
        description = "PDF stream passes through a chain of three or more filters, or the same filter twice — layered encoding that hides content from scanners (two, such as ASCII85 over LZW, is how older writers save)"
        severity    = "medium"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "pdf"

    strings:
        $pdf    = { 25 50 44 46 }
        $chain  = /\/Filter\s*\[\s*(\/[A-Za-z0-9#]+\s*){3,64}\]/
        $repeat = /\/Filter\s*\[[^\]]{0,80}\/(ASCIIHexDecode|ASCII85Decode|LZWDecode|RunLengthDecode|FlateDecode|AHx|A85|LZW|RL|Fl)\b[^\]]{0,80}\/\1\b/

    condition:
        $pdf at 0 and ($chain or $repeat)
}

rule PDF_SubmitForm_Action
{
    meta:
        description = "PDF uses /SubmitForm — a form that sends its fields somewhere; Loupe rates it by target and trigger"
        severity    = "low"
        category    = "exfiltration"
        mitre       = "T1048"
        applies_to  = "pdf"

    strings:
        $pdf = { 25 50 44 46 }
        $a = "/SubmitForm"

    condition:
        $pdf at 0 and $a
}

rule PDF_URI_Link
{
    meta:
        description = "PDF contains URI action — may redirect to phishing or malware site"
        severity    = "low"
        category    = "initial-access"
        mitre       = "T1566.002"
        applies_to  = "pdf"

    strings:
        $pdf = { 25 50 44 46 }
        $a = "/URI"
        $b = "/S /URI"

    condition:
        $pdf at 0 and ($a or $b)
}

rule PDF_GoToR_Remote_Link
{
    meta:
        description = "PDF jumps to a document on a remote server or file share (/GoToR to a URL or UNC path) — opening it can leak Windows credentials or chain to an exploit"
        severity    = "high"
        category    = "initial-access"
        mitre       = "T1566.002"
        applies_to  = "pdf"

    strings:
        $pdf    = { 25 50 44 46 }
        $remote = /\/GoToR\b[^>]{0,400}\((https?:|ftp:|smb:|\\\\)/

    condition:
        $pdf at 0 and $remote
}

rule PDF_XFA_Form
{
    meta:
        description = "PDF contains an XFA form — used by government and enterprise forms; its scripts are rated by what they call"
        severity    = "info"
        category    = "execution"
        mitre       = "T1203"
        applies_to  = "pdf"

    strings:
        $pdf = { 25 50 44 46 }
        $a = "/XFA"
        $b = "xdp:xdp" nocase
        $c = "xfa:data" nocase

    condition:
        $pdf at 0 and any of ($a, $b, $c)
}

rule PDF_Encrypted_Content
{
    meta:
        description = "PDF uses encryption — often only to restrict printing or copying; a password-protected PDF is flagged separately"
        severity    = "low"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "pdf"

    strings:
        $pdf = { 25 50 44 46 }
        $a = "/Encrypt"

    condition:
        $pdf at 0 and $a
}

rule PDF_Phishing_QR_Code_Indicators
{
    meta:
        description = "PDF contains images — Loupe decodes any QR codes in them separately (quishing)"
        severity    = "info"
        category    = "initial-access"
        mitre       = "T1566.002"
        applies_to  = "pdf"

    strings:
        $pdf = { 25 50 44 46 }
        $a = "/Image"
        $b = "/XObject"
        $c = "/Subtype /Image"

    condition:
        $pdf at 0 and ($a and $b and $c)
}

rule RTF_Embedded_Object
{
    meta:
        description = "RTF document contains embedded OLE object"
        severity    = "high"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "rtf"

    strings:
        $rtf = "{\\rtf"
        $a = "{\\object"
        $b = "\\objdata"
        $c = "\\objemb"

    condition:
        $rtf at 0 and any of ($a, $b, $c)
}

rule RTF_Equation_Editor_Exploit
{
    meta:
        description = "RTF references Equation Editor CLSID — CVE-2017-11882 / CVE-2018-0802"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1203"
        applies_to  = "rtf"

    strings:
        $rtf = "{\\rtf"
        $clsid = "0002ce02" nocase
        $clsid_hex = "02ce020000000000c000000000000046" nocase
        $clsid_bin = { 02 CE 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $eqn_stream = "Equation Native" wide

    condition:
        $rtf at 0 and any of ($clsid*, $eqn_stream)
}

rule RTF_Obfuscated_Header
{
    meta:
        description = "RTF with heavy obfuscation — absurdly long control words, or ASCII text written as hex escapes"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "rtf"

    strings:
        $rtf = "{\\rtf"
        $junk1 = /\{\\[a-z]{20,}/
        $junk2 = /(\\'[2-7][0-9a-fA-F]){4}/

    condition:
        $rtf at 0 and ($junk1 or $junk2)
}

rule RTF_Large_Hex_Blob
{
    meta:
        description = "RTF with very large hex-encoded data blob — likely embedded payload"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "rtf"

    strings:
        $rtf = "{\\rtf"
        $a = "\\objdata"
        $hex = /[0-9a-fA-F]{500,}/

    condition:
        $rtf at 0 and $a and $hex
}

rule RTF_Package_Object
{
    meta:
        description = "RTF contains packager shell object — drops files to disk"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "rtf"

    strings:
        $rtf = "{\\rtf"
        $a = "Package" nocase
        $b = "\\object"
        $c = "OLE2Link" nocase

    condition:
        $rtf at 0 and 2 of ($a, $b, $c)
}

rule OneNote_Embedded_Script
{
    meta:
        description = "OneNote file with embedded script or executable file references"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "onenote"

    strings:
        $magic = { E4 52 5C 7B 8C D8 A7 4D }
        $a = ".bat" wide
        $b = ".cmd" wide
        $c = ".hta" wide
        $d = ".vbs" wide
        $e = ".js" wide
        $f = ".ps1" wide
        $g = ".exe" wide
        $h = ".wsf" wide

    condition:
        $magic and any of ($a, $b, $c, $d, $e, $f, $g, $h)
}

rule OneNote_Any_Embedded_File
{
    meta:
        description = "OneNote file with any embedded file attachment — review for payloads"
        severity    = "high"
        category    = "delivery"
        mitre       = "T1566.001"
        applies_to  = "onenote"

    strings:
        $magic = { E4 52 5C 7B 8C D8 A7 4D }
        $a = { 00 00 00 00 E7 16 E3 BD }

    condition:
        $magic and $a
}

rule SVG_Redirect_Phish
{
    meta:
        description = "SVG that sends the viewer elsewhere — meta refresh, script location redirect, or a link to an external site — phishing lure disguised as an image"
        severity    = "medium"
        category    = "initial-access"
        mitre       = "T1566.002"
        applies_to  = "svg"

    strings:
        $svg     = "<svg" nocase
        $refresh = /http-equiv\s*=\s*["']?refresh/ nocase
        $loc     = /(window\.|document\.|top\.)?location(\.href)?\s*=\s*["'`a-z]|location\.(replace|assign)\s*\(/ nocase
        $a_ext   = /<a\b[^>]{0,300}href\s*=\s*["']\s*https?:\/\// nocase

    condition:
        $svg and any of ($refresh, $loc, $a_ext)
}

rule SVG_Base64_Embedded_Content
{
    meta:
        description = "SVG with large base64 data URI — may smuggle hidden content"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "svg"

    strings:
        $svg = "<svg" nocase
        $a = "data:text/html;base64" nocase
        $b = "data:application" nocase
        $c = "data:image/svg+xml;base64" nocase

    condition:
        $svg and any of ($a, $b, $c)
}

rule HTML_Smuggling
{
    meta:
        description = "HTML builds a file from decoded bytes in a Blob and triggers a download — HTML smuggling"
        severity    = "critical"
        category    = "defense-evasion"
        mitre       = "T1027.006"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $blob  = "new Blob" nocase
        $url   = "URL.createObjectURL" nocase
        $save  = "msSaveOrOpenBlob" nocase
        $dl1   = /download\s*=\s*["'][^"']{1,120}\.(zip|iso|img|vhdx?|exe|msi|js|hta|lnk|one|7z|rar|html?|docm|xlsm)["']/ nocase
        $dl2   = /\.download\s*=/ nocase
        $click = ".click()"
        $atob  = "atob("
        $u8    = "Uint8Array"

    condition:
        ($blob or $url) and ($atob or $u8) and ($save or (($dl1 or $dl2) and ($click or $url)))
}

rule HTML_Credential_Phish_Form
{
    meta:
        description = "HTML file with password input and brand impersonation or external form action"
        severity    = "high"
        category    = "credential-access"
        mitre       = "T1056.003"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $form = "<form" nocase
        $pwd1 = "type=\"password\"" nocase
        $pwd2 = "type='password'" nocase
        $act1 = "action=\"http" nocase
        $act2 = "action='http" nocase
        $brand1 = "Microsoft" nocase
        $brand2 = "Office 365" nocase
        $brand3 = "SharePoint" nocase
        $brand4 = "OneDrive" nocase
        $brand5 = "Adobe" nocase
        $brand6 = "DocuSign" nocase
        $brand7 = "Google" nocase

    condition:
        $form and ($pwd1 or $pwd2) and ($act1 or $act2 or $brand1 or $brand2 or $brand3 or $brand4 or $brand5 or $brand6 or $brand7)
}

rule HTML_Meta_Redirect_Phish
{
    meta:
        description = "HTML meta refresh that redirects to an external site — the shape of a phishing redirector attachment"
        severity    = "medium"
        category    = "initial-access"
        mitre       = "T1566.002"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $refresh = /<meta[^>]{0,200}http-equiv\s*=\s*["']?refresh["']?[^>]{0,200}url\s*=\s*(?:["']\s*)?https?:\/\// nocase
        $refresh2 = /<meta[^>]{0,200}url\s*=\s*(?:["']\s*)?https?:\/\/[^>]{0,300}http-equiv\s*=\s*["']?refresh/ nocase

    condition:
        any of them
}

rule HTML_JavaScript_Redirect
{
    meta:
        description = "HTML with JavaScript redirect — common phishing redirector technique"
        severity    = "high"
        category    = "initial-access"
        mitre       = "T1566.002"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $a = "window.location" nocase
        $b = "location.href" nocase
        $c = "location.replace" nocase
        $d = "document.location" nocase
        $e = "<script" nocase

    condition:
        $e and any of ($a, $b, $c, $d)
}

rule HTML_Obfuscated_Phish_Page
{
    meta:
        description = "HTML page with heavy obfuscation — typical of advanced phishing kits"
        severity    = "critical"
        category    = "credential-access"
        mitre       = "T1056.003"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $a = "atob(" nocase
        $b = "String.fromCharCode" nocase
        $c = "unescape(" nocase
        $d = "document.write(" nocase
        $e = "eval(" nocase
        $f = "type=\"password\"" nocase
        $g = "type='password'" nocase

    condition:
        ($f or $g) and 2 of ($a, $b, $c, $d, $e)
}

rule HTML_Invisible_Iframe
{
    meta:
        description = "HTML page with a hidden iframe (display:none, visibility:hidden, zero width or height on the iframe or on the element that wraps it) — clickjacking or silent redirect; display:none elsewhere on the page is not one"
        severity    = "high"
        category    = "initial-access"
        mitre       = "T1566.002"
        applies_to  = "is_html, svg, eml, msg"
    strings:
        $a = /<iframe\b[^>]{0,600}(display\s*:\s*none|visibility\s*:\s*hidden|\b(width|height)\s*=\s*["']?0+(px)?["'\s\/>]|\b(width|height)\s*:\s*0+(px)?\s*[;"'])/ nocase
        $b = /<(div|span|p|section)\b[^>]{0,300}(display\s*:\s*none|visibility\s*:\s*hidden)[^>]{0,300}>\s*<iframe\b/ nocase
    condition:
        $a or $b
}

rule HTML_Captcha_Phish_Gate
{
    meta:
        description = "HTML phishing page with fake CAPTCHA gate — delays analysis, builds trust"
        severity    = "high"
        category    = "initial-access"
        mitre       = "T1566.002"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $a = "captcha" nocase
        $b = "verify" nocase
        $c = "human" nocase
        $d = "type=\"password\"" nocase
        $e = "robot" nocase

    condition:
        3 of them
}

rule HTML_LocalStorage_Exfil
{
    meta:
        description = "HTML phishing page accesses localStorage or sessionStorage — credential caching"
        severity    = "medium"
        category    = "credential-access"
        mitre       = "T1056.003"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $a = "localStorage" nocase
        $b = "sessionStorage" nocase
        $c = "setItem" nocase
        $d = "getItem" nocase
        $e = "password" nocase

    condition:
        ($a or $b) and ($c or $d) and $e
}

rule HTML_Data_URI_Payload
{
    meta:
        description = "HTML file uses data URI to embed executable or script content"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $a = "data:text/html;base64" nocase
        $b = "data:application/x-javascript" nocase
        $c = "data:application/octet-stream" nocase
        $d = "data:text/javascript" nocase

    condition:
        any of them
}

rule HTML_WebSocket_Exfil
{
    meta:
        description = "HTML page opens WebSocket connection — potential credential exfiltration channel"
        severity    = "medium"
        category    = "exfiltration"
        mitre       = "T1048"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $a = "new WebSocket" nocase
        $b = "WebSocket(" nocase
        $c = "wss://" nocase
        $d = "password" nocase

    condition:
        ($a or $b or $c) and $d
}

rule IQY_Web_Query_File
{
    meta:
        description = "IQY web query file starting with WEB header — fetches remote data into Excel, abused for C2"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1559.002"
        applies_to  = "iqyslk"

    strings:
        $a = /^WEB\r?\n/
        $b = "http" nocase

    condition:
        $a and $b
}

rule SLK_Symbolic_Link_File
{
    meta:
        description = "SLK (Symbolic Link) spreadsheet file starting with ID;P header — legacy format that bypasses macro blocks"
        severity    = "high"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "iqyslk"

    strings:
        $a = "ID;P" nocase

    condition:
        $a at 0
}

rule PDF_AcroForm_With_JavaScript
{
    meta:
        description = "PDF form with JavaScript — usually field formatting and calculation scripts"
        severity    = "low"
        category    = "execution"
        mitre       = "T1059.007"
        applies_to  = "pdf"

    strings:
        $pdf   = { 25 50 44 46 }
        $acro  = "/AcroForm"
        $js1   = "/JavaScript"
        $js2   = "/JS"

    condition:
        $pdf at 0 and $acro and ($js1 or $js2)
}

rule PDF_RichMedia_Content
{
    meta:
        description = "PDF contains RichMedia (Flash/multimedia) — historically exploited attack surface"
        severity    = "medium"
        category    = "execution"
        mitre       = "T1203"
        applies_to  = "pdf"

    strings:
        $pdf   = { 25 50 44 46 }
        $a     = "/RichMedia"

    condition:
        $pdf at 0 and $a
}

rule PDF_Eval_Obfuscation
{
    meta:
        description = "PDF JavaScript calls eval alongside decoding functions (String.fromCharCode, unescape, atob) — how obfuscated exploit code unpacks itself"
        severity    = "high"
        category    = "execution"
        mitre       = "T1059.007"
        applies_to  = "pdf"

    strings:
        $pdf   = { 25 50 44 46 }
        $js    = "/JavaScript"
        $a     = /\beval\s*\\?\(/
        $b     = /String\.fromCharCode\s*\\?\(/
        $c     = /\bunescape\s*\\?\(/
        $d     = /\batob\s*\\?\(/

    condition:
        $pdf at 0 and $js and $a and any of ($b, $c, $d)
}

rule HTML_Entity_Obfuscated_Script
{
    meta:
        description = "HTML file uses numeric character entities to hide script content"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $entity_chain = /(&#x?[0-9a-fA-F]{2,4};){10,}/ ascii
        $script_tag = "<script" nocase
        $eval = "eval" nocase

    condition:
        $entity_chain and ($script_tag or $eval)
}

rule MHTML_Smuggling
{
    meta:
        description = "MHTML file with embedded active content — smuggles payloads through MIME wrapping"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027.006"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $mime    = "MIME-Version:" nocase
        $mhtml1  = "Content-Location:" nocase
        $mhtml2  = "Content-Type: multipart/related" nocase
        $mhtml3  = "Content-Type: message/rfc822" nocase
        $active1 = "<script" nocase
        $active2 = "ActiveXObject" nocase
        $active3 = "WScript.Shell" nocase
        $active4 = "<HTA:APPLICATION" nocase

    condition:
        $mime and any of ($mhtml*) and any of ($active*)
}

rule OneNote_Embedded_PE
{
    meta:
        description = "OneNote file with embedded MZ PE executable — payload delivery via notebook"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1204.002"
        applies_to  = "onenote"

    strings:
        $magic = { E4 52 5C 7B 8C D8 A7 4D }
        $mz    = { 4D 5A 90 00 }
        $pe    = "This program cannot be run in DOS mode"

    condition:
        $magic and ($mz or $pe)
}

rule HTML_Smuggling_Password_Hint
{
    meta:
        description = "HTML smuggling page includes password hint text — common malware delivery pattern"
        severity    = "critical"
        category    = "defense-evasion"
        mitre       = "T1027.006"
        applies_to  = "is_html, svg, eml, msg"

    strings:
        $blob   = "new Blob" nocase
        $b64    = "atob(" nocase
        $dl     = "download=" nocase
        $pw1    = "password" nocase
        $pw2    = "passcode" nocase
        $pw3    = "Password:" nocase
        $zip    = ".zip" nocase

    condition:
        ($blob or $b64) and $dl and any of ($pw*) and $zip
}

rule RTF_ObjUpdate_AutoExec
{
    meta:
        description = "RTF with \\objupdate auto-execution — highest-signal RTF dropper indicator"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1203"
        applies_to  = "rtf"

    strings:
        $rtf       = "{\\rtf"
        $object    = "\\object" nocase
        $objdata   = "\\objdata" nocase
        $objupdate = "\\objupdate" nocase

    condition:
        $rtf at 0 and $object and $objdata and $objupdate
}

rule RTF_ObjClass_Exploit
{
    meta:
        description = "RTF with high-risk OLE object class — maps to known exploit families or dropper techniques"
        severity    = "critical"
        category    = "execution"
        mitre       = "T1203"
        applies_to  = "rtf"

    strings:
        $rtf      = "{\\rtf"
        $objclass = "\\objclass" nocase
        $eq3      = "Equation.3" nocase
        $eq4      = "Equation.DSMT4" nocase
        $ole2link = "OLE2Link" nocase
        $package  = "\\objclass Package" nocase
        $html1    = "htmlfile" nocase
        $html2    = "MSForms.HTMLFile" nocase

    condition:
        $rtf at 0 and $objclass and ($eq3 or $eq4 or $ole2link or $package or $html1 or $html2)
}

rule OOXML_DDE_Field_Code
{
    meta:
        description = "Word field that runs DDE, or pulls text / a picture from a remote location — code execution or tracking without macros"
        severity    = "high"
        category    = "execution"
        mitre       = "T1559.002"
        applies_to  = "is_office_ooxml"

    strings:
        $dde_run    = /<w:instrText[^<>]*>\s*DDE(AUTO)?\b/ nocase
        $dde_simple = /w:instr\s*=\s*"\s*DDE(AUTO)?\b/ nocase
        $include    = /INCLUDE(PICTURE|TEXT)\s+(?:"\s*)?(https?:|\\\\|file:\/\/(?!localhost\/)[^\/"])/ nocase

    condition:
        any of them
}

rule RTF_Nested_Objects
{
    meta:
        description = "RTF with multiple nested OLE objects or nested RTF — parser-confusion evasion technique"
        severity    = "high"
        category    = "defense-evasion"
        mitre       = "T1027"
        applies_to  = "rtf"

    strings:
        $rtf    = "{\\rtf"
        $obj    = "{\\object" nocase
        $nested = "{\\rtf1" nocase

    condition:
        $rtf at 0 and (#obj > 2 or #nested > 1)
}
