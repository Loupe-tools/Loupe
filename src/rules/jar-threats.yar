rule Java_Deserialization_CommonsCollections {
    meta:
        description = "Serialized Java object stream carrying a deserialization gadget chain (ysoserial-style payload)"
        severity = "critical"
        category = "execution"
        mitre = "T1203"
        applies_to = "jar, plaintext"
    strings:
        $ser = { AC ED 00 05 }
        $cc1 = "InvokerTransformer" ascii
        $cc2 = "ChainedTransformer" ascii
        $cc3 = "InstantiateTransformer" ascii
        $g1 = "TemplatesImpl" ascii
        $g2 = "BeanComparator" ascii
        $g3 = "ConvertedClosure" ascii
        $g4 = "bsh/Interpreter" ascii
        $g5 = "WrapperConnectionPoolDataSource" ascii
        $g6 = "DiskFileItem" ascii
        $g7 = "NativeJavaObject" ascii
    condition:
        $ser and any of ($cc*, $g*)
}

rule Java_Deserialization_Gadgets {
    meta:
        description = "Builds a deserialization gadget chain (ysoserial CommonsCollections shape): one class constructs the transformer and the map or comparator that triggers it"
        severity = "high"
        category = "execution"
        mitre = "T1203"
        applies_to = "jar, plaintext"
    strings:
        $cp = /\x1e\n(?=[^\x1e]*\/(InvokerTransformer|InstantiateTransformer)\.<init>\x1f)(?=[^\x1e]*\/(ChainedTransformer\.<init>|LazyMap\.decorate|LazyMap\.lazyMap|TransformingComparator\.<init>|TiedMapEntry\.<init>)\x1f)/
        $src1 = /new\s+(InvokerTransformer|InstantiateTransformer)\s*\(/
        $src2 = /new\s+(ChainedTransformer|TransformingComparator|TiedMapEntry)\s*\(|LazyMap\.(decorate|lazyMap)\s*\(/
    condition:
        $cp or ($src1 and $src2)
}

rule Java_JNDI_Injection {
    meta:
        description = "JNDI injection / Log4Shell style attack patterns"
        severity = "medium"
        category = "initial-access"
        mitre = "T1190"
        applies_to = "jar, plaintext"
    strings:
        $jndi1 = "jndi:ldap://" ascii nocase
        $jndi2 = "jndi:rmi://" ascii nocase
        $jndi3 = "jndi:dns://" ascii nocase
        $jndi4 = "jndi:iiop://" ascii nocase
        $jndi5 = "jndi:corba://" ascii nocase
        $jndi6 = "${jndi:" ascii nocase
        $ctx1 = "InitialContext" ascii
        $ctx2 = "NamingManager" ascii
        $ctx3 = "javax/naming" ascii
    condition:
        any of ($jndi1, $jndi2, $jndi3, $jndi4, $jndi5, $jndi6) or
        (2 of ($ctx1, $ctx2, $ctx3) and any of ($jndi1, $jndi2, $jndi3, $jndi4, $jndi5, $jndi6))
}

rule Java_Remote_ClassLoader {
    meta:
        description = "Loads classes from a hard-coded remote URL, or defines classes from Base64-decoded or decrypted bytes, in one class"
        severity = "high"
        category = "execution"
        mitre = "T1105"
        applies_to = "jar, plaintext"
    strings:
        $cp_url = /\x1e\n(?=[^\x1e]*\njava\/net\/URLClassLoader\.(<init>|newInstance)\x1f)(?=[^\x1e]*\nhttps?:\/\/[^\x1f\s\/]{4,100}\/[^\x1f\s]{0,200}\.(jar|class)\x1f)/
        $cp_def = /\x1e\n(?=[^\x1e]*\.defineClass\x1f)(?=[^\x1e]*\n(java\/util\/Base64\$Decoder\.decode|javax\/crypto\/Cipher\.doFinal)\x1f)/
        $src_url = /new\s+URLClassLoader\s*\([\s\S]{0,2000}https?:\/\/[^\s"'<>]{4,200}\.(jar|class)\b|https?:\/\/[^\s"'<>]{4,200}\.(jar|class)\b[\s\S]{0,2000}new\s+URLClassLoader\s*\(/
        $src_def = /defineClass\s*\([\s\S]{0,1000}(getDecoder\(\)\.decode|\.doFinal)\s*\(|(getDecoder\(\)\.decode|\.doFinal)\s*\([\s\S]{0,1000}defineClass\s*\(/
    condition:
        any of them
}

rule Java_Command_Execution {
    meta:
        description = "Runs a shell (cmd /c, sh -c, PowerShell) through Runtime.exec or ProcessBuilder in one class: what build tools and launchers do, listed"
        severity = "low"
        category = "execution"
        mitre = "T1059"
        applies_to = "jar, plaintext"
    strings:
        $cp = /\x1e\n(?=[^\x1e]*\njava\/lang\/(Runtime\.exec|ProcessBuilder\.start)\x1f)(?=[^\x1e]*\n(cmd(\.exe)?( \/c)?|\/bin\/(ba)?sh( -c)?|powershell(\.exe)?( -[^\x1f\n]*)?)\x1f)/
        $src_exec = /getRuntime\(\)\s*\.exec\s*\(|new\s+ProcessBuilder\s*\(/
        $src_sh = /"(cmd(\.exe)?|\/bin\/(ba)?sh|powershell(\.exe)?)"|"(cmd(\.exe)?\s+\/c|\/bin\/(ba)?sh\s+-c|powershell(\.exe)?\s+-)/
    condition:
        $cp or ($src_exec and $src_sh)
}

rule Java_Reverse_Shell {
    meta:
        description = "Java reverse shell: one class opens a socket, runs a shell and reads and writes the streams of both"
        severity = "critical"
        category = "command-and-control"
        mitre = "T1059"
        applies_to = "jar, plaintext"
    strings:
        $cp = /\x1e\n(?=[^\x1e]*\njava\/net\/(Socket\.<init>|Socket\.connect|ServerSocket\.accept)\x1f)(?=[^\x1e]*\njava\/lang\/(Runtime\.exec|ProcessBuilder\.start)\x1f)(?=[^\x1e]*\njava\/lang\/Process\.get(Input|Output)Stream\x1f)(?=[^\x1e]*\njava\/net\/Socket\.get(Input|Output)Stream\x1f)(?=[^\x1e]*\n(cmd(\.exe)?|\/bin\/(ba)?sh|powershell(\.exe)?)\x1f)/
        $src_sock = /new\s+Socket\s*\(/
        $src_exec = /getRuntime\(\)\s*\.exec\s*\(|new\s+ProcessBuilder\s*\(/
        $src_io = /\.getInputStream\s*\(\)/
        $src_sh = /"(cmd(\.exe)?|\/bin\/(ba)?sh|powershell(\.exe)?)"/
    condition:
        $cp or all of ($src_*)
}

rule Java_Script_Engine {
    meta:
        description = "Uses a Java script engine (Nashorn / javax.script) to evaluate code: ordinary in templating and rule engines, listed"
        severity = "low"
        category = "execution"
        mitre = "T1059.007"
        applies_to = "jar, plaintext"
    strings:
        $se1 = "ScriptEngineManager" ascii
        $se2 = "getEngineByName" ascii
        $se3 = "javax/script" ascii
        $se4 = /jdk[.\/]nashorn\b/ ascii
        $eval = "eval" ascii
    condition:
        any of ($se1, $se2, $se3, $se4) and $eval
}

rule Java_Agent_Instrumentation {
    meta:
        description = "Java agent: a premain or agentmain entry point with bytecode instrumentation, how APM, coverage and mocking tools ship"
        severity = "info"
        category = "defense-evasion"
        mitre = "T1055"
        applies_to = "jar, plaintext"
    strings:
        $agent1 = "Premain-Class" ascii
        $agent2 = "Agent-Class" ascii
        $agent3 = "premain" ascii
        $agent4 = "agentmain" ascii
        $inst1 = "java/lang/instrument" ascii
        $inst2 = "Instrumentation" ascii
        $inst3 = "redefineClasses" ascii
        $inst4 = "retransformClasses" ascii
        $inst5 = "Can-Retransform-Classes" ascii
        $inst6 = "Can-Redefine-Classes" ascii
    condition:
        any of ($agent1, $agent2, $agent3, $agent4) and any of ($inst1, $inst2, $inst3, $inst4, $inst5, $inst6)
}

rule Java_Native_Library_Loading {
    meta:
        description = "Loads native code through JNI — normal for drivers and bindings, also how Java droppers run native payloads"
        severity = "low"
        category = "execution"
        mitre = "T1129"
        applies_to = "jar, plaintext"
    strings:
        $load1 = "System.loadLibrary" ascii
        $load2 = "System.load" ascii
        $load3 = "loadLibrary" ascii
        $jni2 = "JNI_OnLoad" ascii
        $jni3 = "Java_" ascii
    condition:
        any of ($load1, $load2, $load3) or ($jni2 and $jni3)
}

rule Java_Network_RAT {
    meta:
        description = "Remote access trojan pattern: one class captures the screen, keys, webcam or microphone and writes to a socket or an HTTP upload"
        severity = "high"
        category = "collection"
        mitre = "T1219"
        applies_to = "jar, plaintext"
    strings:
        $cp = /\x1e\n(?=[^\x1e]*\n(java\/awt\/Robot\.createScreenCapture|[\w\/]*jnativehook\/GlobalScreen\.addNativeKeyListener|com\/github\/sarxos\/webcam\/Webcam\.getImage|javax\/sound\/sampled\/AudioSystem\.getTargetDataLine)\x1f)(?=[^\x1e]*\n(java\/net\/Socket\.getOutputStream|java\/net\/(Http)?URLConnection\.getOutputStream|javax\/net\/ssl\/HttpsURLConnection\.getOutputStream|java\/net\/DatagramSocket\.send)\x1f)/
        $src_spy = /\.createScreenCapture\s*\(|addNativeKeyListener\s*\(|Webcam\.getDefault\s*\(|getTargetDataLine\s*\(/
        $src_net = /new\s+Socket\s*\(|\.getOutputStream\s*\(\)|import\s+java\.net\.(Server)?Socket\s*;/
    condition:
        $cp or ($src_spy and $src_net)
}

rule Java_Cryptominer {
    meta:
        description = "Cryptocurrency mining indicators in a Java archive's classes"
        severity = "high"
        category = "impact"
        mitre = "T1496"
        applies_to = "jar"
    strings:
        $pool1 = "stratum+tcp://" ascii nocase
        $pool2 = "stratum+ssl://" ascii nocase
        $pool3 = "pool.minergate" ascii nocase
        $pool4 = "xmrpool" ascii nocase
        $pool5 = "nanopool" ascii nocase
        $pool6 = "nicehash" ascii nocase
        $mine1 = "cryptonight" ascii nocase
        $mine2 = "hashrate" ascii nocase
        $mine3 = "mining" ascii nocase
        $mine4 = "monero" ascii nocase
        $wallet = /[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}/ ascii
    condition:
        any of ($pool1, $pool2, $pool3, $pool4, $pool5, $pool6) or
        (2 of ($mine1, $mine2, $mine3, $mine4) and $wallet)
}

rule Java_Obfuscation_Allatori {
    meta:
        description = "Allatori Java obfuscator signatures"
        severity = "medium"
        category = "obfuscation"
        mitre = "T1027"
        applies_to = "jar, plaintext"
    strings:
        $a1 = "Allatori" ascii nocase fullword
        $a2 = "ALLATORIxDEMO" ascii
        $a3 = "com/allatori" ascii nocase
    condition:
        any of them
}

rule Java_Obfuscation_ZKM {
    meta:
        description = "Zelix KlassMaster obfuscator signatures"
        severity = "medium"
        category = "obfuscation"
        mitre = "T1027"
        applies_to = "jar, plaintext"
    strings:
        $z1 = "ZKM" ascii
        $z2 = "zelix" ascii nocase fullword
        $z3 = "KlassMaster" ascii
    condition:
        any of ($z2, $z3)
}

rule Java_Security_Manager_Bypass {
    meta:
        description = "Replaces the Java security manager (setSecurityManager) — used by exploits to escape the sandbox"
        severity = "low"
        category = "privilege-escalation"
        mitre = "T1548"
        applies_to = "jar, plaintext"
    strings:
        $sm1 = "setSecurityManager" ascii
    condition:
        $sm1
}

rule Java_Credential_Theft {
    meta:
        description = "Names the files Java stealers read: browser password and cookie stores, Discord tokens, crypto wallets beside another store, Minecraft sessions"
        severity = "high"
        category = "credential-access"
        mitre = "T1555.003"
        applies_to = "jar, plaintext"
    strings:
        $b1 = "Login Data" ascii
        $b2 = "logins.json" ascii
        $b3 = "key4.db" ascii
        $b4 = "cookies.sqlite" ascii
        $b5 = "os_crypt" ascii
        $b6 = "encrypted_key" ascii
        $d1 = /discord[^\r\n]{0,40}Local Storage[\/\\]+leveldb/ nocase
        $d2 = /[\w-]{24}\.[\w-]{6}\.[\w-]{27}/
        $w1 = /wallet\.dat|Exodus[\/\\]exodus\.wallet|Electrum[\/\\]wallets/ nocase
        $m1 = /launcher_accounts\.json|\.minecraft[\/\\]session/ nocase
    condition:
        2 of ($b*) or $d1 or ($d2 and any of ($b*)) or ($w1 and any of ($b*, $d2, $m1)) or ($m1 and any of ($b*, $d1))
}

rule Java_File_Encryption_Ransomware {
    meta:
        description = "Encrypts files while walking directories and carries ransom-note wording or a locked-file extension"
        severity = "critical"
        category = "impact"
        mitre = "T1486"
        applies_to = "jar, plaintext"
    strings:
        $cipher = "javax/crypto/Cipher" ascii
        $walk1  = "listFiles" ascii
        $walk2  = "walkFileTree" ascii
        $walk3  = "java/nio/file/Files" ascii
        $note1  = /your (files|documents|data) (have been|are|were) encrypted/ nocase
        $note2  = /bitcoin|monero|BTC wallet/ nocase
        $note3  = /"\.(locked|crypt|encrypted|enc|crypted)"/
        $note4  = /ransom/ nocase
    condition:
        $cipher and any of ($walk*) and (($note1) or ($note3 and any of ($note2, $note4)) or ($note2 and $note4))
}

rule Java_Data_Exfiltration {
    meta:
        description = "Collects host details and POSTs them over HTTP — common in updaters and telemetry, also in stealers"
        severity = "low"
        category = "exfiltration"
        mitre = "T1041"
        applies_to = "jar, plaintext"
    strings:
        $collect1 = "user.home" ascii
        $collect2 = "user.name" ascii
        $collect3 = "os.name" ascii
        $collect4 = "getHostName" ascii
        $exfil1 = "HttpURLConnection" ascii
        $exfil2 = "setDoOutput" ascii
        $exfil3 = "POST" ascii
    condition:
        3 of ($collect*) and all of ($exfil*)
}
