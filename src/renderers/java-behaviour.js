'use strict';
// ════════════════════════════════════════════════════════════════════════════
// java-behaviour.js — what a Java archive's code does, judged per class.
//
// A large library calls every API somewhere: process execution, sockets,
// reflection, class definition, ciphers. That is what Java software is
// made of, so the APIs on their own are only listed (`capabilities`).
// What is rated is a combination malware needs and libraries do not have
// in one place: the calls and literal strings of one class and its nested
// classes (a "unit": `a/B`, `a/B$1`, `a/B$Inner`), read from the class
// files by `JavaClass.read` (src/renderers/java-class.js).
//
//   JavaBehaviour.unitOf(className)        → unit key (top-level class)
//   JavaBehaviour.addClass(units, parsed)  → merges a class into its unit
//   JavaBehaviour.facts(unit)              → { caps, str, … } for one unit
//   JavaBehaviour.assess(units, ctx)       → { rows, capabilities, … }
//
// A unit's code reaches the units it calls (a method, a constructor or a
// field of another class of the archive, its superclass, a class it loads
// by name): `assess` also judges each unit together with what it reaches
// in a few calls, so a dropper split into a downloader class and a runner
// class is the same dropper. Calls into a library are calls; the library
// is not followed, as it is not part of the archive.
//
// A row is { id, severity, label, unit, evidence, mitre }. Its severity is
// what the construct proves on its own; the archive's tier is the highest
// row (see `assess`).
// ════════════════════════════════════════════════════════════════════════════

const JavaBehaviour = (() => {
  // Methods by what they do. A call is `owner.name`; `*.name` matches any
  // owner (a ClassLoader subclass calling its inherited defineClass).
  const CALLS = {
    // Programs run through the JDK, the libraries that wrap it (Commons
    // Exec, zt-exec, NuProcess) and the JVM languages' own forms (Groovy's
    // `"cmd".execute()` compiled statically, Scala's `"cmd".!`).
    exec: ['java/lang/Runtime.exec', 'java/lang/ProcessBuilder.start', 'java/lang/ProcessBuilder.startPipeline',
      'org/apache/commons/exec/DefaultExecutor.execute', 'org/apache/commons/exec/Executor.execute',
      'org/zeroturnaround/exec/ProcessExecutor.execute', 'org/zeroturnaround/exec/ProcessExecutor.start',
      'org/zeroturnaround/exec/ProcessExecutor.executeNoTimeout', 'com/zaxxer/nuprocess/NuProcessBuilder.start',
      'com/zaxxer/nuprocess/NuProcessBuilder.run', 'org/codehaus/groovy/runtime/ProcessGroovyMethods.execute',
      'scala/sys/process/ProcessBuilder.$bang', 'scala/sys/process/ProcessBuilder.$bang$bang', 'scala/sys/process/ProcessBuilder.run',
      'scala/sys/process/ProcessBuilder.lazyLines', 'scala/sys/process/ProcessBuilder.lineStream'],
    // Opening a file with the program the desktop associates with it: on
    // Windows that runs an .exe.
    open: ['java/awt/Desktop.open'],
    procIO: ['java/lang/Process.getInputStream', 'java/lang/Process.getOutputStream', 'java/lang/Process.getErrorStream',
      'java/lang/ProcessBuilder.redirectErrorStream', 'java/lang/ProcessBuilder.redirectInput', 'java/lang/ProcessBuilder.redirectOutput',
      'java/lang/ProcessBuilder.inheritIO'],
    connect: ['java/net/Socket.<init>', 'java/net/Socket.connect', 'java/nio/channels/SocketChannel.open',
      'java/nio/channels/SocketChannel.connect', 'javax/net/ssl/SSLSocketFactory.createSocket', 'javax/net/SocketFactory.createSocket'],
    listen: ['java/net/ServerSocket.accept', 'java/nio/channels/ServerSocketChannel.accept'],
    sockIO: ['java/net/Socket.getInputStream', 'java/net/Socket.getOutputStream', 'javax/net/ssl/SSLSocket.getInputStream',
      'javax/net/ssl/SSLSocket.getOutputStream', 'java/nio/channels/SocketChannel.read', 'java/nio/channels/SocketChannel.write'],
    // Opening a URL is how code reads its own resources too
    // (`getResource(…).openStream()`); it counts as a download only with
    // an HTTP call or a remote URL in the unit (see `facts`).
    urlOpen: ['java/net/URL.openStream', 'java/net/URL.openConnection', 'java/net/URLConnection.getInputStream',
      'scala/io/Source$.fromURL', 'com/google/common/io/Resources.toByteArray', 'com/google/common/io/Resources.copy',
      'org/apache/commons/io/FileUtils.copyURLToFile'],
    http: ['java/net/HttpURLConnection.getInputStream', 'javax/net/ssl/HttpsURLConnection.getInputStream',
      'java/net/HttpURLConnection.getResponseCode', 'javax/net/ssl/HttpsURLConnection.getResponseCode',
      'java/net/HttpURLConnection.setRequestMethod', 'javax/net/ssl/HttpsURLConnection.setRequestMethod',
      'java/net/http/HttpClient.send', 'java/net/http/HttpClient.sendAsync',
      'org/apache/http/client/HttpClient.execute', 'org/apache/http/impl/client/CloseableHttpClient.execute',
      'org/apache/hc/client5/http/classic/HttpClient.execute', 'org/apache/hc/client5/http/impl/classic/CloseableHttpClient.execute',
      'okhttp3/Call.execute', 'okhttp3/OkHttpClient.newCall',
      'kotlin/io/TextStreamsKt.readBytes(URL)', 'kotlin/io/TextStreamsKt.readText(URL)', 'org/apache/commons/io/IOUtils.toByteArray(URL)',
      'org/apache/commons/io/IOUtils.toString(URL)', 'org/codehaus/groovy/runtime/ResourceGroovyMethods.getBytes(URL)',
      'org/codehaus/groovy/runtime/ResourceGroovyMethods.getText(URL)'],
    send: ['java/net/URLConnection.getOutputStream', 'java/net/HttpURLConnection.getOutputStream',
      'javax/net/ssl/HttpsURLConnection.getOutputStream', 'java/net/URLConnection.setDoOutput', 'java/net/HttpURLConnection.setDoOutput',
      'javax/net/ssl/HttpsURLConnection.setDoOutput', 'java/net/http/HttpRequest$BodyPublishers.ofString',
      'java/net/http/HttpRequest$BodyPublishers.ofByteArray', 'java/net/http/HttpRequest$BodyPublishers.ofFile',
      'java/net/http/HttpRequest$Builder.POST', 'java/net/DatagramSocket.send', 'java/net/Socket.getOutputStream'],
    write: ['java/io/FileOutputStream.<init>', 'java/nio/file/Files.write', 'java/nio/file/Files.writeString', 'java/nio/file/Files.copy',
      'java/nio/file/Files.newOutputStream', 'java/io/FileWriter.<init>', 'java/nio/channels/FileChannel.transferFrom',
      'java/nio/file/Files.newBufferedWriter', 'kotlin/io/FilesKt.writeBytes', 'kotlin/io/FilesKt.writeText',
      'org/apache/commons/io/FileUtils.writeByteArrayToFile', 'org/apache/commons/io/FileUtils.copyInputStreamToFile',
      'org/apache/commons/io/FileUtils.copyURLToFile', 'org/apache/commons/io/FileUtils.copyToFile', 'com/google/common/io/Files.write',
      'org/codehaus/groovy/runtime/ResourceGroovyMethods.setBytes'],
    read: ['java/io/FileInputStream.<init>', 'java/nio/file/Files.readAllBytes', 'java/nio/file/Files.readString',
      'java/nio/file/Files.readAllLines', 'java/nio/file/Files.newInputStream', 'java/nio/file/Files.lines',
      'java/nio/file/Files.newBufferedReader', 'java/io/FileReader.<init>', 'java/nio/file/Files.copy'],
    walk: ['java/io/File.listFiles', 'java/nio/file/Files.walk', 'java/nio/file/Files.walkFileTree', 'java/nio/file/Files.newDirectoryStream',
      'java/nio/file/Files.find'],
    remove: ['java/io/File.delete', 'java/nio/file/Files.delete', 'java/nio/file/Files.deleteIfExists'],
    define: ['*.defineClass', 'java/lang/invoke/MethodHandles$Lookup.defineHiddenClass', '*.defineAnonymousClass'],
    urlLoader: ['java/net/URLClassLoader.<init>', 'java/net/URLClassLoader.newInstance'],
    load: ['java/lang/Class.forName', 'java/lang/ClassLoader.loadClass', 'java/net/URLClassLoader.loadClass'],
    reflect: ['java/lang/Class.getMethod', 'java/lang/Class.getDeclaredMethod', 'java/lang/Class.getConstructor',
      'java/lang/Class.getDeclaredConstructor', 'java/lang/invoke/MethodHandles$Lookup.findStatic',
      'java/lang/invoke/MethodHandles$Lookup.findVirtual', 'java/lang/invoke/MethodHandles$Lookup.findConstructor'],
    invoke: ['java/lang/reflect/Method.invoke', 'java/lang/reflect/Constructor.newInstance', 'java/lang/Class.newInstance',
      'java/lang/invoke/MethodHandle.invoke', 'java/lang/invoke/MethodHandle.invokeExact', 'java/lang/invoke/MethodHandle.invokeWithArguments'],
    localUrl: ['java/io/File.toURI', 'java/io/File.toURL', 'java/nio/file/Path.toUri', 'java/security/CodeSource.getLocation',
      'java/lang/ClassLoader.getResource', 'java/lang/Class.getResource', 'java/lang/ClassLoader.getResources',
      'com/google/common/io/Resources.getResource'],
    newUrl: ['java/net/URL.<init>', 'java/net/URI.toURL'],
    decrypt: ['javax/crypto/Cipher.doFinal', 'javax/crypto/Cipher.update', 'javax/crypto/CipherInputStream.<init>'],
    b64: ['java/util/Base64$Decoder.decode', 'javax/xml/bind/DatatypeConverter.parseBase64Binary', 'sun/misc/BASE64Decoder.decodeBuffer',
      'org/apache/commons/codec/binary/Base64.decodeBase64'],
    resource: ['java/lang/Class.getResourceAsStream', 'java/lang/ClassLoader.getResourceAsStream', 'java/lang/ClassLoader.getSystemResourceAsStream'],
    native: ['java/lang/System.load', 'java/lang/System.loadLibrary', 'java/lang/Runtime.load', 'java/lang/Runtime.loadLibrary'],
    // Native functions called by name through JNA, no JNI library needed.
    jna: ['com/sun/jna/Native.load', 'com/sun/jna/Native.loadLibrary', 'com/sun/jna/NativeLibrary.getInstance', 'com/sun/jna/Function.getFunction'],
    attach: ['com/sun/tools/attach/VirtualMachine.attach'],
    loadAgent: ['com/sun/tools/attach/VirtualMachine.loadAgent', 'com/sun/tools/attach/VirtualMachine.loadAgentPath',
      'com/sun/tools/attach/VirtualMachine.loadAgentLibrary'],
    vmList: ['com/sun/tools/attach/VirtualMachine.list', 'com/sun/tools/attach/VirtualMachineDescriptor.displayName'],
    jndi: ['javax/naming/Context.lookup', 'javax/naming/InitialContext.lookup', 'javax/naming/directory/DirContext.lookup',
      'javax/naming/directory/InitialDirContext.lookup'],
    ldapServe: ['com/unboundid/ldap/listener/InMemoryDirectoryServer.<init>'],
    rmiServe: ['java/rmi/registry/LocateRegistry.createRegistry'],
    reference: ['javax/naming/Reference.<init>', 'com/sun/jndi/rmi/registry/ReferenceWrapper.<init>'],
    deser: ['java/io/ObjectInputStream.readObject'],
    serWrite: ['java/io/ObjectOutputStream.writeObject'],
    screen: ['java/awt/Robot.createScreenCapture', 'java/awt/Robot.createMultiResolutionScreenCapture'],
    keys: ['com/github/kwhat/jnativehook/GlobalScreen.addNativeKeyListener', 'org/jnativehook/GlobalScreen.addNativeKeyListener'],
    camera: ['com/github/sarxos/webcam/Webcam.getImage'],
    mic: ['javax/sound/sampled/AudioSystem.getTargetDataLine'],
    clipboard: ['java/awt/datatransfer/Clipboard.getContents', 'java/awt/datatransfer/Clipboard.getData'],
    // A download checked against what was expected: a digest compared in
    // constant time or computed over the download stream, a signature, a
    // signed JAR's signers. A bare digest is what HWID fingerprints use too.
    verify: ['java/security/MessageDigest.isEqual', 'java/security/DigestInputStream.<init>', 'java/security/Signature.verify',
      'java/util/jar/JarEntry.getCodeSigners', 'java/util/jar/JarEntry.getCertificates'],
    digest: ['java/security/MessageDigest.digest'],
    scriptEval: ['javax/script/ScriptEngine.eval', 'javax/script/Compilable.compile', 'groovy/lang/GroovyShell.evaluate',
      'groovy/lang/GroovyShell.parse', 'groovy/lang/GroovyClassLoader.parseClass', 'org/mozilla/javascript/Context.evaluateString',
      'bsh/Interpreter.eval', 'org/python/util/PythonInterpreter.exec'],
    setSM: ['java/lang/System.setSecurityManager'],
    instrument: ['java/lang/instrument/Instrumentation.redefineClasses', 'java/lang/instrument/Instrumentation.retransformClasses',
      'java/lang/instrument/Instrumentation.addTransformer'],
  };

  // Calls that mean something only with one argument type: `owner.name`
  // with a descriptor that starts so is also listed as `owner.name(TAG)`.
  const DESC_CALLS = {
    'kotlin/io/TextStreamsKt.readBytes': ['(Ljava/net/URL;', 'URL'], 'kotlin/io/TextStreamsKt.readText': ['(Ljava/net/URL;', 'URL'],
    'org/apache/commons/io/IOUtils.toByteArray': ['(Ljava/net/URL;', 'URL'], 'org/apache/commons/io/IOUtils.toString': ['(Ljava/net/URL;', 'URL'],
    'org/codehaus/groovy/runtime/ResourceGroovyMethods.getBytes': ['(Ljava/net/URL;', 'URL'],
    'org/codehaus/groovy/runtime/ResourceGroovyMethods.getText': ['(Ljava/net/URL;', 'URL'],
  };

  // Groovy compiled dynamically calls through call sites named by string
  // (`$createCallSiteArray`): the names its code calls, by capability.
  const GROOVY_SITES = {
    exec: ['execute'], procIO: ['getIn', 'getOut', 'getErr', 'consumeProcessOutput', 'waitForProcessOutput', 'getInputStream'],
    urlOpen: ['toURL', 'openStream', 'newInputStream', 'withInputStream'], write: ['setBytes', 'withOutputStream', 'newOutputStream', 'write', 'leftShift'],
    newUrl: ['toURL'],
  };

  // What each capability is called in the "uses" row.
  const CAP_NAMES = {
    exec: 'process execution', open: 'opening files with their default program', jna: 'native functions (JNA)', connect: 'outbound sockets', listen: 'listening sockets', fetch: 'downloads',
    send: 'HTTP uploads', define: 'class definition from bytes', urlLoader: 'URLClassLoader', native: 'native libraries (JNI)',
    attach: 'attach to other JVMs', instrument: 'bytecode instrumentation', jndi: 'JNDI lookups', deser: 'deserialization',
    scriptEval: 'script engines', decrypt: 'ciphers', screen: 'screen capture', keys: 'global key hooks', camera: 'webcam',
    mic: 'microphone', clipboard: 'clipboard', setSM: 'security manager replacement', invoke: 'reflection',
  };

  // Calls reached by reflection: the owner and the method name as literal
  // strings, with Class.forName / getMethod in the same unit.
  const REFLECT_TARGETS = [
    ['java/lang/Runtime', 'exec', 'exec'], ['java/lang/ProcessBuilder', 'start', 'exec'],
    ['java/net/URLClassLoader', null, 'urlLoader'], ['java/lang/ClassLoader', 'defineClass', 'define'],
    ['java/net/URL', 'openStream', 'urlOpen'], ['java/net/URL', 'openConnection', 'urlOpen'],
    ['java/lang/System', 'load', 'native'], ['java/lang/System', 'loadLibrary', 'native'],
    ['com/sun/tools/attach/VirtualMachine', 'attach', 'attach'], ['com/sun/tools/attach/VirtualMachine', 'loadAgent', 'loadAgent'],
    ['javax/naming/InitialContext', 'lookup', 'jndi'], ['java/awt/Robot', 'createScreenCapture', 'screen'],
  ];

  // Classes of the known deserialization gadget chains (ysoserial and
  // marshalsec): building a chain means constructing several of them.
  const GADGETS = [
    'org/apache/commons/collections/functors/InvokerTransformer', 'org/apache/commons/collections/functors/ChainedTransformer',
    'org/apache/commons/collections/functors/ConstantTransformer', 'org/apache/commons/collections/functors/InstantiateTransformer',
    'org/apache/commons/collections/map/LazyMap', 'org/apache/commons/collections/keyvalue/TiedMapEntry',
    'org/apache/commons/collections4/functors/InvokerTransformer', 'org/apache/commons/collections4/functors/ChainedTransformer',
    'org/apache/commons/collections4/functors/ConstantTransformer', 'org/apache/commons/collections4/functors/InstantiateTransformer',
    'org/apache/commons/collections4/comparators/TransformingComparator', 'org/apache/commons/collections4/map/LazyMap',
    'org/apache/commons/beanutils/BeanComparator', 'javax/management/BadAttributeValueExpException',
    'com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl', 'org/apache/xalan/xsltc/trax/TemplatesImpl',
    'com/sun/org/apache/xalan/internal/xsltc/trax/TransformerFactoryImpl', 'org/codehaus/groovy/runtime/ConvertedClosure',
    'org/codehaus/groovy/runtime/MethodClosure', 'com/mchange/v2/c3p0/impl/PoolBackedDataSourceBase',
    'org/springframework/beans/factory/support/AutowireUtils$ObjectFactoryDelegatingInvocationHandler',
    'com/sun/rowset/JdbcRowSetImpl', 'org/hibernate/property/access/spi/GetterMethodImpl', 'bsh/XThis',
    'org/mozilla/javascript/NativeJavaObject', 'org/python/core/PyFunction', 'clojure/core$comp$fn__4727',
    'com/sun/syndication/feed/impl/ObjectBean', 'com/rometools/rome/feed/impl/ObjectBean',
  ];

  // The library each gadget belongs to: the library's own code builds its
  // classes and is not a chain.
  const GADGET_ROOTS = ['org/apache/commons/collections4/', 'org/apache/commons/collections/', 'org/apache/commons/beanutils/',
    'javax/management/', 'com/sun/org/apache/xalan/', 'org/apache/xalan/', 'org/codehaus/groovy/', 'com/mchange/',
    'org/springframework/', 'com/sun/rowset/', 'org/hibernate/', 'bsh/', 'org/mozilla/javascript/', 'org/python/', 'clojure/',
    'com/sun/syndication/', 'com/rometools/'];

  // ── Literal strings ─────────────────────────────────────────────────────
  const SHELL_RE = /^(?:cmd(?:\.exe)?|command\.com|powershell(?:\.exe)?|pwsh(?:\.exe)?|\/(?:usr\/)?bin\/(?:ba|z|da|k|c|tc)?sh|(?:ba|z|da)?sh)(?:\s+(?:\/[ck]|-[ci]|-command|-c(?:ommand)?|-nop\w*|-e\w*|-w\w*)\b.*)?$/i;
  // Commands with no ordinary use in a program's own code: hidden or
  // encoded PowerShell, LOLBins that fetch or run code, tampering with
  // defences, deleting backups. Gaps are bounded (`.{0,200}`): they run on
  // every literal, and an unbounded `.*` between two words is quadratic on
  // a string that repeats them.
  const LOLBIN = [
    [/-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/]{20,}={0,2}/i, 'encoded PowerShell', true],
    [/-w(?:indowstyle)?\s+h(?:idden)?\b/i, 'hidden window'],
    [/\b(?:iex|invoke-expression)\b/i, 'Invoke-Expression'],
    [/downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|start-bitstransfer|net\.webclient/i, 'PowerShell download', true],
    [/\bcertutil(?:\.exe)?\b.{0,200}-(?:urlcache|decode|verifyctl)/i, 'certutil', true],
    [/\bbitsadmin(?:\.exe)?\b.{0,200}\/transfer/i, 'bitsadmin', true],
    [/\bmshta(?:\.exe)?\b/i, 'mshta'],
    [/\bregsvr32(?:\.exe)?\b.{0,200}\/i:/i, 'regsvr32 /i'],
    [/\brundll32(?:\.exe)?\b.{0,200}(?:javascript:|url\.dll|shell32\.dll)/i, 'rundll32'],
    [/\b(?:wscript|cscript)(?:\.exe)?\b/i, 'Windows Script Host'],
    [/\bschtasks(?:\.exe)?\b.{0,200}\/create/i, 'scheduled task'],
    [/\breg(?:\.exe)?\s+add\b.{0,200}\\(?:Run|RunOnce|Winlogon|Image File Execution Options)\b/i, 'Run key'],
    [/\bvssadmin(?:\.exe)?\b.{0,200}delete|\bwmic\b.{0,200}shadowcopy.{0,200}delete|\bwbadmin\b.{0,200}delete|\bbcdedit\b.{0,200}recoveryenabled/i, 'backup deletion'],
    [/Set-MpPreference\b.{0,200}-Disable|Add-MpPreference\b.{0,200}-Exclusion|\bnetsh\b.{0,200}(?:firewall|advfirewall).{0,200}\b(?:off|disable)/i, 'defence tampering'],
    [/\b(?:curl|wget)\b[^|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i, 'download piped to a shell', true],
    [/\bchmod\s+(?:\+x|[0-7]*7[0-7]{2})\s+\/(?:tmp|var\/tmp|dev\/shm)\//i, 'makes a temp file executable'],
    [/\battrib(?:\.exe)?\s+\+[hs]\b/i, 'hides a file'],
    [/\bosascript\b.{0,200}-e\b/i, 'osascript'],
    [/\blaunchctl\s+load\b/i, 'launchctl load'],
    [/\bcrontab\s+-(?:\s|$)|\|\s*crontab\b/i, 'crontab'],
  ];
  const PERSIST = [
    [/\\CurrentVersion\\(?:Run|RunOnce|RunServices)\b/i, 'Windows Run key'],
    [/\\Start Menu\\Programs\\Startup\b|\\Microsoft\\Windows\\Start Menu\\Programs\\Startup/i, 'Startup folder'],
    [/\\Winlogon\b/i, 'Winlogon key'],
    [/Library\/Launch(?:Agents|Daemons)\b/, 'launchd agent'],
    [/\.config\/autostart\b/, 'XDG autostart'],
    [/\/etc\/cron|\/var\/spool\/cron|\bcrontab\b/, 'cron'],
    [/\.config\/systemd\/user\b|\/etc\/systemd\/system\b/, 'systemd unit'],
    [/(?:^|\/)\.(?:bashrc|bash_profile|zshrc|profile)$/, 'shell profile'],
  ];
  // Credential stores, by kind. `strong` kinds are what stealers read and
  // other software has no reason to name; SSH keys and cloud credentials
  // are what SSH clients and cloud SDKs read, so they count only beside a
  // strong kind.
  const CREDS = [
    [/[\\/]Login Data\b|\blogins\.json\b|\bkey[34]\.db\b|\bsignons\.sqlite\b|[\\/]Web Data\b/i, 'browser passwords', true],
    [/[\\/]Network[\\/]Cookies\b|\bcookies\.sqlite\b|^Cookies$/i, 'browser cookies', true],
    [/\bLocal State\b|\bos_crypt\b|\bencrypted_key\b/i, 'browser master key', true],
    [/discord(?:canary|ptb|app)?[\\/].{0,200}Local Storage|Local Storage[\\/]leveldb/i, 'Discord tokens', true],
    [/^[\w-]{24}\.[\w-]{6}\.[\w-]{27}$|^mfa\.[\w-]{84}$|\(mfa\\\.\[|\[\\w-\]\{24\}\\\.\[\\w-\]\{6\}/, 'Discord token pattern', true],
    [/\bwallet\.dat\b|Exodus[\\/]exodus\.wallet|Electrum[\\/]wallets|Atomic[\\/]Local Storage|nkbihfbeogaeaoehlefnkodbefgpgknn|\bMetaMask\b/i, 'crypto wallets', true],
    [/launcher_accounts(?:_microsoft_store)?\.json|\.minecraft[\\/]session|\bessential[\\/]microsoft_accounts\.json|lunarclient[\\/]settings[\\/]game[\\/]accounts\.json|\.feather[\\/]accounts\.json/i, 'Minecraft accounts', true],
    [/[\\/]\.ssh[\\/]id_(?:rsa|dsa|ecdsa|ed25519)\b/i, 'SSH keys', false],
    [/[\\/]\.aws[\\/]credentials\b|[\\/]\.azure[\\/]|gcloud[\\/](?:credentials\.db|legacy_credentials)|[\\/]\.kube[\\/]config\b|[\\/]\.docker[\\/]config\.json\b/i, 'cloud credentials', false],
    [/[\\/]Telegram Desktop[\\/]tdata\b|\bFileZilla[\\/](?:recentservers|sitemanager)\.xml\b/i, 'app sessions', true],
  ];
  // Minecraft's session token, read through the game's own API: the
  // getter names in Mojang, Fabric (intermediary) and Forge (SRG) mappings.
  const MC_TOKEN_CALLS = ['net/minecraft/client/User.getAccessToken',
    'net/minecraft/client/util/Session.getAccessToken', 'net/minecraft/class_320.method_1674', 'net/minecraft/util/Session.func_148254_d',
    'net/minecraft/client/User.m_92547_', 'net/minecraft/util/Session.getToken'];
  // A webhook or bot API a stealer posts to, as the literal starts.
  const SINK_RE = /^https?:\/\/(?:[\w-]+\.)?(?:discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/|api\.telegram\.org\/bot|pastebin\.com\/api|hooks\.slack\.com\/services\/)/i;
  const RANSOM_RE = /\byour (?:files|documents|data|photos|computer)\b[^.]{0,60}\b(?:encrypted|locked)\b|\b(?:pay|send)\b[^.]{0,40}\b(?:bitcoin|btc|monero|xmr)\b|\bdecrypt(?:or|ion)? (?:key|tool|software)\b[^.]{0,60}\b(?:pay|purchase|buy)\b/i;
  const LOCKED_EXT_RE = /^\.(?:locked|crypt|crypted|encrypted|enc|crypto|lck|pay2?decrypt)$/i;
  const JNDI_STR_RE = /\$\{jndi:(?:ldaps?|rmi|dns|iiop|corba|nis|nds|http):/i;
  const JNDI_URL_RE = /^(?:ldaps?|rmi|iiop|corba):\/\/([^/:\s?#]+)/i;
  const URL_RE = /^(?:https?|ftp):\/\/(?=[^\s"'<>]*$)([^/:\s?#"'<>]+)[^\s"'<>]*$/i;
  const EXE_URL_RE = /\.(?:jar|exe|dll|scr|msi|ps1|bat|cmd|vbs|hta|sh|class|bin|so|dylib)(?:[?#].*)?$/i;
  const IP_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
  // Package repositories, where build tools and launchers fetch libraries.
  const REPO_HOST_RE = /^(?:repo1\.maven\.org|repo\.maven\.apache\.org|central\.sonatype\.com|plugins\.gradle\.org|services\.gradle\.org|downloads\.gradle(?:-dn)?\.org|maven\.google\.com|dl\.google\.com|repo\.spring\.io|maven\.fabricmc\.net|maven\.minecraftforge\.net|maven\.neoforged\.net|repo\.papermc\.io|libraries\.minecraft\.net|piston-(?:data|meta)\.mojang\.com)$/i;
  // Cryptocurrency miners: the pool protocol, the miner and its options,
  // the pools.
  const MINER_RE = /^stratum\+(?:tcp|ssl|tls):\/\/|\bxmrig(?:\.exe)?$|^--(?:donate-level|cpu-max-threads-hint|randomx-1gb-pages)\b|(?:^|[.\/@])(?:supportxmr|moneroocean|hashvault|c3pool|nanopool|minexmr|herominers|2miners|unmineable|nicehash|minergate|xmrpool)\.(?:com|net|org|pro|stream|io)\b|^(?:cryptonight|randomx|rx\/0)$/i;
  // What a remote-access trojan's server tells it to do: command names a
  // dispatcher compares what it reads against. `spy` ones have no other use
  // as a command.
  const RAT_COMMANDS = new Set(['screenshot', 'screen', 'keylog', 'keylogger', 'webcam', 'cam', 'mic', 'download', 'upload', 'shell', 'cmd',
    'exec', 'execute', 'run', 'passwords', 'password', 'cookies', 'tokens', 'uninstall', 'restart', 'shutdown', 'reboot', 'sysinfo', 'getinfo',
    'info', 'processes', 'kill', 'ddos', 'persist', 'update', 'clipboard', 'msgbox', 'openurl', 'visit', 'lock', 'stealer', 'grab', 'files', 'ls',
    'cd', 'pwd', 'delete', 'disconnect', 'reconnect', 'ping', 'proxy', 'socks', 'remote']);
  const RAT_SPY = new Set(['screenshot', 'keylog', 'keylogger', 'webcam', 'passwords', 'cookies', 'tokens', 'ddos', 'stealer', 'grab', 'clipboard', 'msgbox']);
  // Native functions that put code in memory and run it: allocate (or make
  // executable), then start a thread or queue a call there.
  const INJECT_ALLOC = new Set(['VirtualAlloc', 'VirtualAllocEx', 'NtAllocateVirtualMemory', 'VirtualProtect', 'VirtualProtectEx', 'NtProtectVirtualMemory']);
  const INJECT_RUN = new Set(['CreateThread', 'CreateRemoteThread', 'CreateRemoteThreadEx', 'NtCreateThreadEx', 'RtlCreateUserThread', 'QueueUserAPC',
    'NtQueueApcThread', 'EnumSystemLocalesA', 'EnumWindows', 'CreateFiber']);
  const NATIVE_EXEC = new Set(['WinExec', 'ShellExecuteA', 'ShellExecuteW', 'ShellExecute', 'ShellExecuteExA', 'ShellExecuteExW', 'CreateProcessA', 'CreateProcessW', 'system', 'execve', 'posix_spawn']);
  // Script text that reaches the Java runtime: Nashorn's `Java.type`,
  // Rhino's `importClass`, a class name that runs programs or loads code.
  const SCRIPT_EXEC_RE = /\bjava\.lang\.(?:Runtime|ProcessBuilder)\b|\bJava\.type\s*\(|\bimportClass\s*\(|\bgetRuntime\s*\(\s*\)\s*\.\s*exec\b|\bjava\.net\.URLClassLoader\b|\bnew\s+ProcessBuilder\b|\.execute\s*\(\s*\)/;

  // How far `assess` follows calls between the archive's classes, and how
  // many units one body of code may gather (see `assess`).
  const REACH_DEPTH = 3;
  const REACH_UNITS = 24;
  const HUB_IN = 8;
  const LOWER_ACROSS = new Set(['download-run', 'download-load', 'remote-classload', 'decrypt-define', 'surveillance']);

  const AGENT_TARGET_RE = /minecraft|lunar|badlion|feather|labymod|forge|fabric|launcher|burp|intellij|idea|eclipse/i;

  const LOCAL_HOST_RE = /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|[\w.-]*\.(?:local|localhost|example|invalid|test)|example\.(?:com|org|net))$/i;
  const isPrivateIp = (h) => /^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|255\.|224\.)/.test(h);
  // Hosts whose URLs name XML namespaces, parser features and schemas:
  // identifiers, never fetched.
  const NAMESPACE_HOST_RE = /^(?:www\.)?(?:w3\.org|xml\.org|xmlpull\.org|purl\.org|json-schema\.org|xml\.apache\.org|apache\.org|java\.sun\.com|xmlns\.jcp\.org|xmlns\.oracle\.com|schemas\.[\w.-]+|ns\.[\w.-]+|javax\.xml\.[\w.]+)$/i;
  const isRemoteHost = (h) => !!h && !LOCAL_HOST_RE.test(h) && !NAMESPACE_HOST_RE.test(h) && !(IP_RE.test(h) && isPrivateIp(h)) && /[.]/.test(h) && !/[{}$%<>]/.test(h);

  const JAVA_KEYWORDS = new Set(('abstract boolean break byte case catch char class const continue default do double else '
    + 'extends final finally float for goto if implements import instanceof int interface long native new private protected '
    + 'public return short static super switch synchronized this throw throws transient try void volatile while true false null').split(' '));

  // ── Units ───────────────────────────────────────────────────────────────
  function unitOf(name) {
    const s = String(name || '');
    const slash = s.lastIndexOf('/');
    const dollar = s.indexOf('$', slash + 1);
    return dollar > slash + 1 ? s.slice(0, dollar) : s;
  }

  function newUnit(key) {
    return { key, classes: [], calls: new Set(), fields: new Set(), strings: new Set(), built: new Set(), joined: new Set(), classRefs: new Set(),
      methods: new Set(), supers: new Set(), parents: new Map(), decoders: new Map(), ldcStrings: 0, xforms: new Set(), coCalls: [] };
  }

  function addClass(units, parsed, path) {
    const name = parsed.name || String(path || '').replace(/\.class$/i, '');
    const key = unitOf(name);
    let u = units.get(key);
    if (!u) { u = newUnit(key); units.set(key, u); }
    u.classes.push(name);
    for (const c of parsed.calls) u.calls.add(c);
    for (const [k, [prefix, tag]] of Object.entries(DESC_CALLS)) {
      const d = parsed.descs && parsed.descs[k];
      if (d && d.some(x => x.startsWith(prefix))) u.calls.add(`${k}(${tag})`);
    }
    for (const c of parsed.fields || []) u.fields.add(c);
    for (const s of parsed.strings) u.strings.add(s);
    for (const s of parsed.built) u.built.add(s);
    for (const s of parsed.joined || []) u.joined.add(s);
    for (const c of parsed.classes) u.classRefs.add(c);
    for (const m of parsed.methods) {
      u.methods.add(m.name);
      if (m.owners && u.coCalls.length < 2000) u.coCalls.push(m.owners);
      if (m.decodes && (m.access & 0x0008) && !/^(?:to(?:Lower|Upper)Case|capitali[sz]e|swapCase)/i.test(m.name)) u.xforms.add(name + '.' + m.name + m.desc);
    }
    if (parsed.superName && parsed.superName !== 'java/lang/Object') u.supers.add(parsed.superName);
    u.parents.set(name, [parsed.superName || '', ...(parsed.interfaces || [])]);
    for (const [k, d] of Object.entries(parsed.decoders || {})) {
      const e = u.decoders.get(k) || { n: 0, args: [] };
      e.n += d.n;
      for (const a of d.args) if (e.args.length < 8) e.args.push(a);
      u.decoders.set(k, e);
    }
    u.ldcStrings += parsed.ldcStrings || 0;
    return u;
  }

  // ── Facts for one unit ──────────────────────────────────────────────────
  function _hasCall(calls, spec) {
    if (spec[0] === '*') {
      const tail = spec.slice(1);
      for (const c of calls) if (c.endsWith(tail)) return c;
      return null;
    }
    return calls.has(spec) ? spec : null;
  }

  // Base64 literals a unit decodes, read back as text when they are text.
  function _decodedStrings(u) {
    const out = [];
    for (const s of u.strings) {
      if (s.length < 12 || s.length > 4096 || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) continue;
      let t = '';
      try { t = (typeof atob === 'function') ? atob(s) : ''; } catch (_) { continue; } // loupe-allow:silent-catch — not Base64
      if (t && /^[\x20-\x7e\t\r\n]{6,}$/.test(t)) out.push(t);
    }
    return out;
  }

  // Text that is not text: control characters, or characters past ASCII in
  // a string that has no letters of a script (what a cipher leaves).
  const _garbled = (s) => /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufff0-\uffff]/.test(s)
    || (/[^\x00-\x7f]/.test(s) && !/[a-z]{3}/i.test(s) && ([...s].filter(c => c.charCodeAt(0) > 0x7f).length / s.length) > 0.3);

  // String encryption: the unit passes most of its literal strings (or
  // most of the int pairs it pushes) straight to one decoding method, and
  // what it passes is not text. A translation lookup (`tr("Save")`) passes
  // words.
  // `xforms`: the archive's methods with a decryptor's shape (XOR over
  // characters, see JavaClass.read): what is passed to one is ciphertext
  // whatever it looks like.
  function _stringDecoder(u, xforms) {
    let best = null;
    for (const [k, d] of u.decoders) if (!best || d.n > best[1].n) best = [k, d];
    if (!best || best[1].n < 4) return null;
    const [key, d] = best;
    const intOnly = /\((?:II|III)\)/.test(key);
    if (intOnly) return d.n >= 8 && u.ldcStrings <= d.n / 2 ? { method: key, n: d.n, how: 'int keys' } : null;
    const garbled = d.args.filter(_garbled).length;
    if (!(xforms && xforms.has(key)) && garbled / Math.max(1, d.args.length) < 0.5) return null;
    if (d.n / Math.max(1, u.ldcStrings) < 0.5) return null;
    return { method: key, n: d.n, how: 'ciphertext' };
  }

  // A few strings (fewer than string encryption needs) passed to a
  // decoding method, all of them ciphertext: a hidden command or address.
  function _hiddenStrings(u, xforms) {
    for (const [key, d] of u.decoders) {
      if (!d.args.length || !d.args.some(a => a.length >= 4)) continue;
      if ((xforms && xforms.has(key)) || d.args.every(_garbled)) return { method: key, n: d.n };
    }
    return null;
  }

  // The library a call belongs to (`org/apache/commons/`, `kotlin/`): its
  // own classes calling it are the library, not a program using it.
  const _libRoot = (spec) => {
    const parts = spec.split('/');
    const n = /^(?:org|com|net|io|dev)$/.test(parts[0]) ? 3 : 1;
    return parts.length > n ? parts.slice(0, n).join('/') + '/' : null;
  };
  const _platform = (spec) => /^(?:java|javax|jdk|sun)\/|^com\/sun\/(?!jna\/)/.test(spec);

  function facts(u, xforms) {
    const caps = new Map();      // cap → first call that shows it
    for (const [cap, specs] of Object.entries(CALLS)) {
      for (const spec of specs) {
        if (spec[0] !== '*' && !_platform(spec)) { const r = _libRoot(spec); if (r && u.key.startsWith(r)) continue; }
        const hit = _hasCall(u.calls, spec);
        if (hit) { caps.set(cap, hit); break; }
      }
    }
    const strs = [...u.strings, ...u.built, ...u.joined];
    if (caps.has('b64')) for (const s of _decodedStrings(u)) strs.push(s);
    // Groovy's dynamic call sites name what they call.
    if (u.methods.has('$createCallSiteArray') || u.calls.has('org/codehaus/groovy/runtime/callsite/CallSiteArray.<init>')) {
      for (const [cap, names] of Object.entries(GROOVY_SITES)) {
        if (caps.has(cap)) continue;
        const hit = names.find(n => u.strings.has(n));
        if (hit) caps.set(cap, `Groovy call site ${hit}`);
      }
    }
    // Calls made by name through reflection.
    if (caps.has('reflect') || caps.has('load')) {
      const lit = new Set(strs.map(s => s.replace(/\./g, '/')));
      for (const [owner, name, cap] of REFLECT_TARGETS) {
        if (caps.has(cap)) continue;
        if (!(lit.has(owner) || u.classRefs.has(owner))) continue;
        if (name && !strs.includes(name)) continue;
        if (!lit.has(owner) && !caps.has('reflect')) continue;
        caps.set(cap, owner.replace(/\//g, '.') + (name ? '.' + name : '') + ' (by reflection)');
      }
    }
    const str = { shell: [], lolbin: [], persist: [], creds: new Map(), sinks: [], ransom: [], lockedExt: [], jndi: [],
      jndiUrls: [], urls: [], remoteUrls: [], exeUrls: [], ips: [], agentTargets: [], gadgetFields: [], miner: [], ratCmds: [],
      scriptExec: [], builtRemote: [], inject: { alloc: [], run: [], exec: [] }, encrypted: null, hidden: null };
    const ratSeen = new Set();
    for (const s of strs) {
      if (typeof s !== 'string' || !s) continue;
      if (s.length <= 300 && SHELL_RE.test(s.trim())) str.shell.push(s);
      if (s.length <= 4000) {
        for (const [re, what, fetches] of LOLBIN) if (re.test(s)) { str.lolbin.push({ s, what, fetches: !!fetches }); break; }
        for (const [re, what] of PERSIST) if (re.test(s)) { str.persist.push({ s, what }); break; }
        for (const [re, what, strong] of CREDS) {
          if (re.test(s)) { if (!str.creds.has(what)) str.creds.set(what, { strong, s }); break; }
        }
        if (SCRIPT_EXEC_RE.test(s) && /[\s;(]/.test(s)) str.scriptExec.push(s);
      }
      if (s.length <= 200) {
        if (MINER_RE.test(s)) str.miner.push(s);
        const w = s.trim().replace(/^[/!.]/, '').toLowerCase();
        if (RAT_COMMANDS.has(w) && !ratSeen.has(w)) { ratSeen.add(w); str.ratCmds.push(w); }
        if (INJECT_ALLOC.has(s)) str.inject.alloc.push(s);
        if (INJECT_RUN.has(s)) str.inject.run.push(s);
        if (NATIVE_EXEC.has(s)) str.inject.exec.push(s);
      }
      if (SINK_RE.test(s.trim())) str.sinks.push(s);
      if (s.length >= 30 && RANSOM_RE.test(s)) str.ransom.push(s);
      if (LOCKED_EXT_RE.test(s)) str.lockedExt.push(s);
      if (JNDI_STR_RE.test(s)) str.jndi.push(s);
      const jm = JNDI_URL_RE.exec(s);
      if (jm && isRemoteHost(jm[1])) str.jndiUrls.push(s);
      const um = URL_RE.exec(s);
      if (um) {
        str.urls.push(s);
        if (isRemoteHost(um[1])) {
          str.remoteUrls.push(s);
          if (EXE_URL_RE.test(s)) str.exeUrls.push(s);
        }
      }
      if (IP_RE.test(s) && !isPrivateIp(s) && s.split('.').every(x => +x < 256)) str.ips.push(s);
      if (s === '_bytecodes' || s === '_tfactory' || s === 'getOutputProperties') str.gadgetFields.push(s);
      if (s.length <= 80 && AGENT_TARGET_RE.test(s) && /^[\w.$/-]+$/.test(s)) str.agentTargets.push(s);
    }
    // Strings the code builds that name a remote host: a URL, an address,
    // or the scheme of one built piece by piece.
    for (const s of [...u.built, ...u.joined]) {
      const um = URL_RE.exec(s);
      if ((um && isRemoteHost(um[1])) || (IP_RE.test(s) && !isPrivateIp(s)) || /^(?:https?|ftp)(?::\/\/)?$/i.test(s)) str.builtRemote.push(s);
    }
    // Native functions named by the calls of a JNA interface the unit
    // declares or calls (`Kernel32.VirtualAlloc`).
    if (caps.has('jna') || caps.has('native')) {
      for (const c of u.calls) {
        const n = c.slice(c.lastIndexOf('.') + 1);
        if (INJECT_ALLOC.has(n)) str.inject.alloc.push(c);
        if (INJECT_RUN.has(n)) str.inject.run.push(c);
        if (NATIVE_EXEC.has(n)) str.inject.exec.push(c);
      }
    }
    str.encrypted = _stringDecoder(u, xforms);
    str.hidden = str.encrypted ? null : _hiddenStrings(u, xforms);
    // Credential reads through Minecraft's own session API.
    for (const c of MC_TOKEN_CALLS) if (u.calls.has(c)) { str.creds.set('Minecraft session token', { strong: true, s: c.replace(/\//g, '.') }); break; }
    // Gadget classes this unit constructs (and does not define itself).
    const gadgets = [];
    for (const g of GADGETS) {
      const root = GADGET_ROOTS.find(r => g.startsWith(r)) || g;
      if (u.key.startsWith(root)) continue;
      if (u.calls.has(g + '.<init>') || u.calls.has(g + '.getInstance') || u.calls.has(g + '.decorate') || u.calls.has(g + '.lazyMap')) gadgets.push(g);
    }
    // A launcher that talks to the process it starts over a local socket
    // (a test runner, a debugger) names the loopback address.
    const loopback = u.calls.has('java/net/InetAddress.getLoopbackAddress') || u.calls.has('java/net/InetAddress.getLocalHost')
      || [...u.strings].some(s => /^(?:localhost|127\.0\.0\.1|::1)$/.test(s));
    const f = { caps, str, gadgets, ldapAttrs: [...u.strings].some(s => /^(?:javaCodeBase|javaFactory|javaClassName|javaSerializedData)$/.test(s)),
      providerUrl: u.strings.has('java.naming.provider.url'), loopback, units: [u.key] };
    derive(f);
    return f;
  }

  // What follows from the facts: whether a URL that is opened is a download.
  // Opening a URL is how code reads its own resources too
  // (`getResource(…).openStream()`), so it is a download with an HTTP call,
  // a remote host in the strings, or a URL built from a string the code
  // computes (no literal URL, no local file or resource beside it).
  function derive(f) {
    const { caps, str } = f;
    caps.delete('fetch');
    if (caps.has('http')) caps.set('fetch', caps.get('http'));
    else if (caps.has('urlOpen')) {
      if (str.remoteUrls.length || str.ips.length || (str.builtRemote.length && caps.has('newUrl'))) caps.set('fetch', caps.get('urlOpen'));
    }
    // A URL the code computes (no literal URL, no local file's or
    // resource's URL beside it) is opened: a download only to the rule that
    // also sees the file written and run.
    caps.delete('fetchComputed');
    if (!caps.has('fetch') && caps.has('urlOpen') && caps.has('newUrl') && !str.urls.length && !caps.has('localUrl')) {
      caps.set('fetchComputed', caps.get('urlOpen') + ' (on a URL it computes)');
    }
    // A native function that runs a program, called through JNA.
    if (!caps.has('exec') && caps.has('jna') && str.inject.exec.length) caps.set('exec', 'JNA ' + str.inject.exec[0]);
  }

  // Facts of several units as one body of code (a unit and what it reaches).
  function mergeFacts(list) {
    const caps = new Map();
    const str = {};
    const gadgets = new Set();
    const units = [];
    for (const f of list) {
      for (const [k, v] of f.caps) if (!caps.has(k) && k !== 'open') caps.set(k, v);
      for (const [k, v] of Object.entries(f.str)) {
        if (k === 'creds') { const m = str.creds || (str.creds = new Map()); for (const [a, b] of v) if (!m.has(a)) m.set(a, b); } else if (k === 'inject') {
          const m = str.inject || (str.inject = { alloc: [], run: [], exec: [] });
          for (const x of ['alloc', 'run', 'exec']) for (const y of v[x].slice(0, 8)) m[x].push(y);
        } else if (k === 'encrypted' || k === 'hidden') { if (!str[k]) str[k] = v; } else {
          const a = str[k] || (str[k] = []);
          for (const y of v.slice(0, 32)) a.push(y);
        }
      }
      for (const g of f.gadgets) gadgets.add(g);
      units.push(...f.units);
    }
    // A download is what one unit does with a URL (see `derive`): a URL
    // named in one class and opened in an unrelated one is not.
    return { caps, str, gadgets: [...gadgets], ldapAttrs: list.some(x => x.ldapAttrs), providerUrl: list.some(x => x.providerUrl), units };
  }

  // ── Names that Java source cannot have ─────────────────────────────────
  function _oddName(simple) {
    if (!simple) return false;
    if (JAVA_KEYWORDS.has(simple)) return 'reserved word';
    // Characters outside Java identifiers: controls, spaces, format and
    // private-use characters, or lookalike runs (IlIlIl, O0O0).
    if (/[\u0000-\u001f\u007f-\u009f\u00a0\u2000-\u200f\u2028-\u202f\u205f-\u206f\ue000-\uf8ff\ufeff\s]/.test(simple)) return 'invisible or control characters';
    if (/^[Il1|]{6,}$|^[O0]{6,}$/.test(simple)) return 'lookalike characters';
    return false;
  }

  // Obfuscator markers in names, manifests and strings.
  const OBF_MARKERS = [
    [/ALLATORIxDEMO|\bAllatori\b|com\/allatori\//i, 'Allatori'],
    [/Zelix KlassMaster|\bZKM\d+\.\d+/i, 'Zelix KlassMaster'],
    [/\bBranchlock\b/i, 'Branchlock'],
    [/\bSkidfuscator\b|dev\/skidfuscator\//i, 'Skidfuscator'],
    [/\bParamorphism\b/i, 'Paramorphism'],
    [/Stringer Java Obfuscator|com\/licel\/stringer\//i, 'Stringer'],
    [/\bDashO\b(?:-Pro)?\s+(?:v|\d)|PreEmptive Solutions/i, 'DashO'],
    [/\b(?:Bozar|Caesium|SuperBlaze|qProtect|Scuti|Binscure|Radon Obfuscator|JNIC|Zelix)\b/, 'commercial or kit obfuscator'],
  ];

  // ── Assessment ──────────────────────────────────────────────────────────
  const show = (s) => { const t = String(s || ''); return t.length > 120 ? t.slice(0, 117) + '…' : t; };

  // The rows one body of code earns: a unit's facts, or the merged facts of
  // a unit and the units it reaches. `emit(id, severity, label, evidence,
  // mitre)`.
  //
  // Across units (`f.cross`), the pieces a construct hands to each other
  // must meet: `tog(a, b)` holds when one unit has both, or a unit has one
  // and calls a unit with the other, or one method calls a unit with each
  // (it hands what one returns to the other; see `assess`). Helpers a
  // common caller uses for unrelated things in different methods (an
  // update check, a log file, a backup command) do not make a dropper.
  function judge(f, emit) {
    const { caps, str, gadgets } = f;
    const has = (k) => caps.has(k);
    const call = (k) => caps.get(k);
    const tog = (a, b) => !f.together || f.together(a, b);

    // Reverse or bind shell: a socket, and a program whose streams the
    // same code reads and writes. With a shell named it is a shell; without
    // one (the name hidden, or the command read from the socket) the
    // wiring is the same remote shell.
    if ((has('connect') || has('listen')) && has('exec') && has('procIO') && has('sockIO') && tog('sockIO', 'procIO')) {
      const kind = has('connect') ? 'Reverse' : 'Bind';
      if (str.shell.length) {
        emit('reverse-shell', 'critical', kind + ' shell: opens a socket and runs a shell wired to it',
          [call('connect') || call('listen'), call('exec'), show(str.shell[0])], 'T1059');
      } else if (has('connect') && !f.cross && !f.loopback) {
        emit('remote-exec', 'high', 'Opens a socket, runs programs and reads and writes their streams (a remote shell, its command not in plain text)',
          [call('connect'), call('sockIO'), call('exec'), call('procIO')], 'T1059');
      }
    }
    // A remote-access trojan's dispatcher: command names a server sends,
    // a connection it reads them from, and what they do.
    if (str.ratCmds.length >= 5 && str.ratCmds.filter(w => RAT_SPY.has(w)).length >= 2 && (has('connect') || has('fetch') || has('listen'))
        && (has('exec') || has('screen') || has('keys') || has('camera') || has('mic') || has('clipboard')) && tog('ratCmds', ['connect', 'fetch', 'listen', 'sockIO'])) {
      emit('rat-commands', 'high', 'Takes remote commands (' + str.ratCmds.slice(0, 6).join(', ') + ') over a connection and runs programs or captures the screen',
        [call('connect') || call('fetch') || call('listen'), call('exec') || call('screen') || call('keys')], 'T1219');
    }

    // A program run by code that decodes its strings from ciphertext: the
    // command is what is hidden.
    if (has('exec') && (str.hidden || str.encrypted) && !f.cross) {
      const d = str.hidden || str.encrypted;
      emit('hidden-exec', 'high', 'Runs programs and decodes its strings from ciphertext first (the command is hidden)',
        [call('exec'), d.method.replace(/\(.*$/, '').replace(/\//g, '.') + ` (${d.n} ${d.n === 1 ? 'call' : 'calls'})`], 'T1027');
    }

    // Commands with no ordinary use, run by the code itself.
    if (has('exec') && str.lolbin.length && tog('exec', 'lolbin')) {
      const fetching = str.lolbin.find(l => l.fetches);
      if (fetching) emit('lolbin-download', 'critical', `Runs a command that downloads and runs code (${fetching.what})`, [call('exec'), show(fetching.s)], 'T1105');
      else emit('lolbin', 'high', `Runs ${str.lolbin[0].what}`, [call('exec'), show(str.lolbin[0].s)], 'T1218');
    }

    // Download and run: fetch, write to disk and run (or open) in one
    // place. A download from a package repository whose digest is checked
    // is how build tools and launchers fetch libraries: listed. From a
    // repository unchecked, or checked from anywhere else: medium. A check
    // is one call an attacker adds for free, so on its own it does not
    // clear a download. Otherwise high.
    const fromRepo = str.remoteUrls.length > 0 && str.remoteUrls.every(x => REPO_HOST_RE.test(URL_RE.exec(x)[1])) && !str.encrypted;
    const checked = has('verify') || has('digest');
    const dlSeverity = fromRepo && checked ? 'low' : (fromRepo || has('verify')) ? 'medium' : 'high';
    const dlNote = (has('verify') || (fromRepo && checked) ? ` (it checks ${has('verify') ? 'a digest or signature' : 'a digest'} of what it fetched)` : '')
      + (fromRepo ? ' from a package repository' : '');
    if ((has('fetch') || has('fetchComputed')) && has('write') && (has('exec') || has('open'))
        && (!f.chain || f.chain(['fetch', 'fetchComputed'], 'write', ['exec', 'open']))) {
      emit('download-run', dlSeverity, 'Downloads a file, writes it to disk and ' + (has('exec') ? 'runs a program' : 'opens it with its default program') + dlNote,
        [call('fetch') || call('fetchComputed'), call('write'), call('exec') || call('open'), checked ? call('verify') || call('digest') : '', show(str.remoteUrls[0] || '')], 'T1105');
    }

    // Code loaded from the network: a URLClassLoader on a URL the code
    // builds (not a local file's), then a class loaded and called by name.
    if (has('urlLoader') && (has('load') || has('reflect')) && (has('invoke') || has('reflect'))) {
      const remote = str.remoteUrls.length || str.ips.length || str.builtRemote.length;
      if (((has('newUrl') && !has('localUrl') && remote) || str.exeUrls.some(x => /\.(?:jar|class)\b/i.test(x))) && tog('urlLoader', 'newUrl')) {
        emit('remote-classload', 'high', 'Loads classes from a remote URL and runs them',
          [call('urlLoader'), call('load') || call('reflect'), show(str.exeUrls[0] || str.remoteUrls[0] || str.ips[0] || str.builtRemote[0] || '')], 'T1105');
      }
    }
    // Download and load: fetch, then define or load the bytes as code.
    // Across classes a class loader beside a download is what every
    // launcher and script runtime is; it counts there with an address only
    // malware has (see `assess`).
    const strongUrl = str.exeUrls.length || str.ips.length || str.builtRemote.length;
    if (has('fetch') && (has('define') || (has('urlLoader') && has('write'))) && (has('invoke') || has('reflect') || has('load')) && tog('fetch', ['define', 'urlLoader'])
        && (!f.cross || strongUrl)) {
      if (!has('localUrl') || has('define')) {
        emit('download-load', dlSeverity, 'Downloads code and loads it as classes' + dlNote,
          [call('fetch'), call('define') || call('urlLoader'), call('invoke') || call('load'), checked ? call('verify') || call('digest') : '', show(str.remoteUrls[0] || '')], 'T1105');
      }
    }
    // Classes defined from decrypted or Base64-decoded bytes: the stage
    // loader of crypters and RATs (Adwind, STRRAT).
    if (has('define') && (has('decrypt') || has('b64')) && tog('define', ['decrypt', 'b64'])) {
      emit('decrypt-define', 'high', `Defines classes from ${has('decrypt') ? 'decrypted' : 'Base64-decoded'} bytes`,
        [call('define'), call('decrypt') || call('b64'), call('resource')], 'T1027.009');
    } else if (has('decrypt') && has('resource') && (has('urlLoader') || has('define')) && has('write') && !f.cross) {
      emit('decrypt-define', 'high', 'Decrypts a bundled resource to disk and loads it as classes', [call('decrypt'), call('resource'), call('urlLoader')], 'T1027.009');
    }
    // Script engines given code that reaches the Java runtime, or code
    // they download.
    if (has('scriptEval') && (str.scriptExec.length || has('fetch')) && tog('scriptEval', ['scriptExec', 'fetch'])) {
      emit('script-exec', 'high', str.scriptExec.length ? 'Evaluates a script that runs programs or loads Java classes' : 'Evaluates a script it downloads',
        [call('scriptEval'), show(str.scriptExec[0] || str.remoteUrls[0] || call('fetch'))], 'T1059.007');
    }
    // Shellcode through JNA: memory allocated (or made executable) and a
    // thread started in it, by native function name.
    if ((has('jna') || has('native')) && str.inject.alloc.length && str.inject.run.length && tog(['jna', 'native'], 'inject')) {
      emit('native-inject', 'high', 'Allocates executable memory and starts a thread in it through native calls (a shellcode loader)',
        [call('jna') || call('native'), show(str.inject.alloc[0]), show(str.inject.run[0])], 'T1055');
    }
    // A cryptocurrency miner run or connected to.
    if (str.miner.length && (has('exec') || has('connect')) && tog('miner', ['exec', 'connect'])) {
      emit('miner', 'high', 'Runs or connects to a cryptocurrency miner', [call('exec') || call('connect'), show(str.miner[0])], 'T1496');
    }

    // Persistence written by the code.
    if (str.persist.length && (has('exec') || has('write')) && tog('persist', ['exec', 'write'])) {
      emit('persistence', 'high', `Sets up persistence (${str.persist[0].what})`, [call('exec') || call('write'), show(str.persist[0].s)], 'T1547');
    }

    // Surveillance with a network sink in the same code.
    const spy = ['screen', 'keys', 'camera', 'mic'].filter(has);
    if (spy.length && (has('send') || has('sockIO') || str.sinks.length) && tog(['screen', 'keys', 'camera', 'mic'], ['send', 'sockIO', 'sinks'])) {
      emit('surveillance', 'high', `Captures ${spy.map(k => CAP_NAMES[k]).join(', ')} and sends it over the network`,
        [...spy.map(call), call('send') || call('sockIO') || show(str.sinks[0])], 'T1113');
    }

    // Ransomware: encrypts while walking directories, with a note or a
    // locked-file extension.
    if (has('decrypt') && has('walk') && (has('write') || has('remove')) && (str.ransom.length || (str.lockedExt.length && !f.cross)) && tog('decrypt', 'walk')) {
      emit('ransomware', str.ransom.length ? 'critical' : 'high', 'Encrypts files while walking directories' + (str.ransom.length ? ' and carries a ransom note' : ' and renames them'),
        [call('decrypt'), call('walk'), show(str.ransom[0] || str.lockedExt[0])], 'T1486');
    }

    // JNDI: an injection string, or a lookup of a hard-coded remote host.
    if (str.jndi.length && !f.cross) {
      const sends = has('send') || has('connect') || has('fetch');
      emit('jndi-string', sends ? 'critical' : 'high', 'Carries a JNDI injection string (Log4Shell)' + (sends ? ' and sends requests' : ''), [show(str.jndi[0])], 'T1190');
    }
    // A lookup name is the URL itself (`ctx.lookup("ldap://host/obj")`);
    // a directory client's server URL is its provider URL, set as an
    // environment property and searched, not looked up.
    const lookupUrls = str.jndiUrls.filter(x => /^[a-z]+:\/\/[^/]+\/[^\s]/i.test(x));
    if (has('jndi') && lookupUrls.length && !f.providerUrl && tog('jndi', 'jndiUrls')) {
      emit('jndi-remote', 'high', 'Looks up a JNDI name on a hard-coded remote host', [call('jndi'), show(lookupUrls[0])], 'T1190');
    }
    // A JNDI exploit server: LDAP or RMI serving references to remote code.
    if (((has('ldapServe') && f.ldapAttrs) || (has('rmiServe') && has('reference'))) && !f.cross) {
      emit('jndi-server', 'high', 'Serves JNDI references to remote code (an LDAP or RMI exploit server)', [call('ldapServe') || call('rmiServe')], 'T1190');
    }

    // Deserialization gadget chains built by the code.
    if ((gadgets.length >= 2 || (gadgets.some(g => /TemplatesImpl$/.test(g)) && str.gadgetFields.length)
        || (str.gadgetFields.includes('_bytecodes') && has('serWrite'))) && !f.cross) {
      emit('gadget-chain', 'high', 'Builds a deserialization gadget chain' + (has('serWrite') ? ' and serializes it' : ''),
        [...gadgets.slice(0, 3).map(g => g.replace(/\//g, '.')), str.gadgetFields[0]], 'T1203');
    }

    // An agent injected into a named JVM.
    if (has('attach') && has('loadAgent') && has('vmList') && str.agentTargets.length && tog('attach', 'agentTargets')) {
      emit('agent-inject', 'high', 'Loads an agent into another running JVM it picks by name', [call('attach'), call('loadAgent'), show(str.agentTargets[0])], 'T1055');
    }

    // Stealer: credential stores and a network sink in the same code.
    // Minecraft's own session token on its own is what account managers
    // read, so it needs another store or a webhook.
    const strong = [...str.creds.entries()].filter(([, v]) => v.strong);
    const credsHit = strong.length && (str.creds.size >= 2 || strong.some(([k]) => k === 'Minecraft session token'));
    const tokenOnly = str.creds.size === 1 && str.creds.has('Minecraft session token');
    if (credsHit && (str.sinks.length || (!tokenOnly && (has('send') || (has('connect') && has('sockIO'))))) && tog('creds', ['sinks', 'send', 'sockIO'])) {
      const kinds = [...str.creds.keys()];
      emit('stealer', 'high', `Reads credential stores (${kinds.slice(0, 4).join(', ')}) and has a network sink`,
        [...kinds.slice(0, 3).map(k => show(str.creds.get(k).s)), show(str.sinks[0] || call('send') || call('sockIO'))], 'T1555');
    }
  }

  // The units each unit's code reaches in the archive: the classes it calls
  // or whose fields it uses, its superclass, and classes it names in a
  // string (`Class.forName("a.B")`). Edges to classes outside the archive
  // are dropped.
  function _edges(units) {
    const classUnit = new Map();
    for (const u of units.values()) for (const c of u.classes) classUnit.set(c, u.key);
    const unitFor = (cls) => classUnit.get(cls) || (units.has(unitOf(cls)) ? unitOf(cls) : null);
    const edges = new Map();
    for (const u of units.values()) {
      const out = new Set();
      const add = (cls) => { const k = unitFor(cls); if (k && k !== u.key) out.add(k); };
      for (const set of [u.calls, u.fields]) for (const c of set) add(c.slice(0, c.lastIndexOf('.')));
      for (const c of u.supers) add(c);
      for (const s of u.strings) if (s.length < 200 && /^[\w$]+(?:[./][\w$]+)+$/.test(s)) add(s.replace(/\./g, '/'));
      if (out.size) edges.set(u.key, [...out]);
    }
    // A call to an interface or superclass of the archive runs one of its
    // implementations: the parent reaches the classes that implement it.
    const dispatch = new Map();
    for (const u of units.values()) {
      for (const parents of u.parents.values()) for (const p of parents) {
        const k = p && unitFor(p);
        if (!k || k === u.key) continue;
        const list = edges.get(k) || [];
        if (!list.includes(u.key)) { list.push(u.key); edges.set(k, list); }
        const d = dispatch.get(k) || [];
        if (!d.includes(u.key)) { d.push(u.key); dispatch.set(k, d); }
      }
    }
    return { edges, unitFor, dispatch };
  }

  // Classes a launcher starts, from the manifest and the descriptors of the
  // mod and plugin loaders: Fabric / Quilt entrypoints, a Bukkit or
  // Bungee plugin's main, a service provider. `texts`: path → text.
  function entryClasses(attrs, texts) {
    const out = new Set();
    const add = (v) => { const s = String(v || '').trim(); if (/^[\w$.]+$/.test(s) && s.length < 300) out.add(s.replace(/\./g, '/')); };
    for (const k of ['Main-Class', 'Premain-Class', 'Agent-Class', 'Launcher-Agent-Class', 'Start-Class']) if (attrs && attrs[k]) add(attrs[k]);
    for (const [p, t] of Object.entries(texts || {})) {
      const text = String(t || '');
      if (/(?:^|\/)(?:fabric|quilt)\.mod\.json$/.test(p)) {
        // `entrypoints: { main: ["a.B", { "value": "a.C::init" }] }`, at the
        // top (Fabric) or under `quilt_loader`.
        let json = null;
        try { json = JSON.parse(text); } catch (_) { json = null; } // loupe-allow:silent-catch — not JSON, names no class
        const walk = (v, inEntry, depth) => {
          if (depth > 6 || v == null) return;
          if (typeof v === 'string') { if (inEntry) add(v.split('::')[0]); return; }
          if (Array.isArray(v)) { for (const x of v.slice(0, 200)) walk(x, inEntry, depth + 1); return; }
          if (typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(x, inEntry || k === 'entrypoints', depth + 1);
        };
        walk(json, false, 0);
      } else if (/(?:^|\/)(?:plugin|paper-plugin|bungee)\.yml$/.test(p)) {
        for (const m of text.matchAll(/^[^\S\r\n\u2028\u2029]*(?:main|bootstrapper|loader)\s*:\s*['"]?([\w$.]+)/gm)) add(m[1]);
      } else if (/^META-INF\/services\//.test(p)) {
        for (const line of text.split(/\r?\n/)) add(line.replace(/#.*/, ''));
      }
    }
    return [...out];
  }

  // `units`: Map from `addClass`. `ctx`: { manifest (attrs), mainClass,
  // classCount, entries (class names a launcher starts), tricks (archive
  // tricks the reader undid), unread ({ read, total, why }), and, to
  // measure other settings, reachDepth / reachUnits / hubIn }.
  function assess(units, ctx) {
    const c = ctx || {};
    const rows = [];
    const capUnits = new Map();
    const label = (keys) => {
      const [first, ...rest] = keys.map(k => k.replace(/\//g, '.'));
      return rest.length ? `${first} → ${rest.slice(0, 3).join(', ')}${rest.length > 3 ? ` (+${rest.length - 3})` : ''}` : first;
    };
    // A call on a class of the archive that extends a platform class
    // (`MyLoader.loadClass`, `MyLoader.<init>` of a URLClassLoader) is that
    // platform class's method too.
    const parentOf = new Map();
    for (const u of units.values()) for (const [cls, ps] of u.parents) parentOf.set(cls, ps[0]);
    for (const u of units.values()) {
      for (const callName of [...u.calls]) {
        const dot = callName.lastIndexOf('.');
        let owner = callName.slice(0, dot);
        for (let i = 0; i < 6 && parentOf.has(owner); i++) owner = parentOf.get(owner);
        if (owner !== callName.slice(0, dot) && owner && !parentOf.has(owner)) u.calls.add(owner + callName.slice(dot));
      }
    }
    const own = new Map();     // unit key → ids of the rows its own code earns
    const xforms = new Set();
    for (const u of units.values()) for (const x of u.xforms) xforms.add(x);
    for (const u of units.values()) {
      const f = facts(u, xforms);
      u._facts = f;
      for (const k of f.caps.keys()) {
        if (!CAP_NAMES[k]) continue;
        capUnits.set(k, (capUnits.get(k) || 0) + 1);
      }
      const ids = new Set();
      judge(f, (id, severity, lbl, evidence, mitre) => {
        ids.add(id);
        rows.push({ id, severity, label: lbl, unit: label([u.key]), evidence: (evidence || []).filter(Boolean).slice(0, 6), mitre: mitre || '' });
      });
      if (ids.size) own.set(u.key, ids);
    }

    // Each unit with what it reaches within REACH_DEPTH calls (at most
    // REACH_UNITS units): a row its units do not earn on their own is the
    // code split across classes. Entry classes go first so a row names
    // where the code starts.
    const depth = c.reachDepth != null ? c.reachDepth : REACH_DEPTH;
    const maxUnits = c.reachUnits != null ? c.reachUnits : REACH_UNITS;
    if (depth > 0) {
      const { edges, unitFor, dispatch } = _edges(units);
      // A unit many others call is shared code (a utility, a command-line
      // parser, an I/O helper): it is part of everything and of nothing in
      // particular, so it is not followed.
      const inDeg = new Map();
      for (const ts of edges.values()) for (const t of ts) inDeg.set(t, (inDeg.get(t) || 0) + 1);
      const hubIn = c.hubIn != null ? c.hubIn : HUB_IN;
      const entry = new Set((c.entries || []).map(unitOf));
      const roots = [...edges.keys()].sort((a, b) => (entry.has(b) ? 1 : 0) - (entry.has(a) ? 1 : 0));
      const seenIds = new Map();   // row id → the highest level it was emitted at
      const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
      for (const root of roots) {
        const reach = [root];
        const seen = new Set(reach);
        let frontier = [root];
        for (let d = 0; d < depth && frontier.length && reach.length <= maxUnits; d++) {
          const next = [];
          for (const k of frontier) for (const t of edges.get(k) || []) {
            if (seen.has(t) || reach.length > maxUnits || (inDeg.get(t) || 0) >= hubIn) continue;
            seen.add(t); reach.push(t); next.push(t);
          }
          frontier = next;
        }
        if (reach.length < 2) continue;
        const parts = reach.map(k => units.get(k)._facts);
        const merged = mergeFacts(parts);
        merged.cross = true;
        // Units whose code meets: a unit and one it calls, and units one
        // method calls together (it hands what one returns to the other:
        // `f = Net.fetch(u); Proc.run(f)`).
        const inReach = new Set(reach);
        const near = new Set(reach.map(k => k + '\n' + k));
        // A call to an interface meets the classes that implement it (a
        // few: a framework's base class many extend meets none of them).
        const link = (x, y) => {
          near.add(x + '\n' + y); near.add(y + '\n' + x);
          const impl = dispatch.get(y) || [];
          if (impl.length <= 4 && !impl.includes(x)) for (const z of impl) if (inReach.has(z)) { near.add(x + '\n' + z); near.add(z + '\n' + x); }
        };
        for (const k of reach) {
          for (const t of edges.get(k) || []) if (inReach.has(t)) link(k, t);
          for (const owners of units.get(k).coCalls) {
            const ks = [...new Set(owners.map(o => unitFor(o)).filter(x => x && inReach.has(x) && x !== k))];
            for (let i = 0; i < ks.length && i < 50; i++) for (let j = i + 1; j < ks.length && j < 50; j++) link(ks[i], ks[j]);
          }
        }
        const hasK = (k, key) => {
          if (Array.isArray(key)) return key.some(x => hasK(k, x));
          const p = units.get(k)._facts;
          const v = p.str[key];
          return p.caps.has(key) || (v != null && (Array.isArray(v) ? v.length > 0 : v instanceof Map ? v.size > 0
            : key === 'inject' ? v.alloc.length + v.run.length > 0 : !!v));
        };
        const holders = (key) => reach.filter(k => hasK(k, key));
        const meet = (xs, ys) => xs.some(x => ys.some(y => near.has(x + '\n' + y)));
        merged.together = (a, b) => meet(holders(a), holders(b));
        // Three pieces handed along: a and b meet, and c meets one of them.
        merged.chain = (a, b, c) => {
          const A = holders(a), B = holders(b), Cs = holders(c);
          return A.some(x => B.some(y => near.has(x + '\n' + y) && Cs.some(z => near.has(y + '\n' + z) || near.has(x + '\n' + z))));
        };
        judge(merged, (id, severity, lbl, evidence, mitre) => {
          if (reach.some(k => own.has(k) && own.get(k).has(id))) return;
          // The units whose code the row draws on: the root, and the
          // reached units that add a capability or a string it uses.
          const used = reach.filter((k, i) => i === 0 || evidence.some(e => e && [...units.get(k)._facts.caps.values()].includes(e))
            || evidence.some(e => e && Object.values(units.get(k)._facts.str).some(v => Array.isArray(v) && v.some(x => x === e || (x && x.s === e)))));
          // An API shape spread over classes is one level lower: the
          // classes call each other, but what passes between them is not
          // seen. A literal only malware has (an executable's URL, a
          // public address, a URL built piece by piece) keeps the level.
          const sev = LOWER_ACROSS.has(id) && !(merged.str.exeUrls.length || merged.str.ips.length || merged.str.builtRemote.length)
            ? ({ critical: 'high', high: 'medium', medium: 'low' })[severity] || severity : severity;
          if (seenIds.has(id) && seenIds.get(id) >= RANK[sev]) return;
          seenIds.set(id, RANK[sev]);
          rows.push({ id, severity: sev, label: lbl + ' (across classes that call each other)', unit: label(used.length > 1 ? used : reach),
            evidence: (evidence || []).filter(Boolean).slice(0, 6), mitre: mitre || '' });
        });
      }
    }

    // Obfuscation: names Java source cannot have, an obfuscator's marker,
    // strings hidden behind a decoding method, or archive entries made
    // for tools to misread. Hidden names and strings hide what the code
    // does from the rules above, so obfuscated code that also runs
    // programs, opens URLs or defines classes is rated for that.
    const obf = obfuscation(units, c);
    if (obf.length) {
      const risky = ['exec', 'urlLoader', 'define', 'attach', 'urlOpen', 'http', 'connect', 'native', 'jna', 'scriptEval'].filter(k => capUnits.has(k) || [...units.values()].some(u => u._facts.caps.has(k)));
      if (risky.length) {
        rows.push({ id: 'obfuscated-capable', severity: 'high', label: `Obfuscated code that uses ${risky.slice(0, 4).map(k => CAP_NAMES[k] || ({ urlOpen: 'URLs', http: 'HTTP' })[k]).join(', ')}`,
          unit: '', evidence: obf.slice(0, 3), mitre: 'T1027' });
      } else {
        rows.push({ id: 'obfuscation', severity: 'medium', label: 'Obfuscated: ' + obf[0], unit: '', evidence: obf.slice(1, 4), mitre: 'T1027' });
      }
    }

    // Classes that were not read: what they do is unknown, so the archive
    // is not cleared.
    if (c.unread && c.unread.total > c.unread.read) {
      rows.push({ id: 'not-analysed', severity: 'medium', label: `${c.unread.total - c.unread.read} of ${c.unread.total} classes were not analysed (${c.unread.why})`,
        unit: '', evidence: [], mitre: '' });
    }

    // Capabilities: listed, not rated.
    const caps = [];
    for (const [k, n] of [...capUnits.entries()].sort((a, b) => b[1] - a[1])) caps.push({ id: k, name: CAP_NAMES[k], classes: n });
    return { rows, capabilities: caps };
  }

  function obfuscation(units, ctx) {
    const out = [];
    let odd = 0, oddWhat = '', oddExample = '', kwNames = 0, kwExample = '';
    let short = 0, total = 0, shallow = 0;
    let encrypted = 0, encExample = null;
    const markers = new Set();
    const scanMarker = (s) => {
      for (const [re, name] of OBF_MARKERS) if (re.test(s)) markers.add(name);
    };
    for (const u of units.values()) {
      for (const cls of u.classes) {
        total++;
        const slash = cls.lastIndexOf('/');
        const parts = cls.slice(slash + 1).split('$');
        const simple = parts[parts.length - 1];
        const pkg = slash >= 0 ? cls.slice(0, slash) : '';
        // Compilers name nested classes freely (Clojure's `core$assert`,
        // byte-buddy's `Advice$boolean`); a reserved word counts only as a
        // top-level class or package name, odd characters anywhere.
        // Compiled Scala, Jython and Kotlin name classes `package$`,
        // `new$py`: a `$` marks a compiler's name.
        const kw = (x) => { const w = _oddName(x); return w === 'reserved word' ? false : w; };
        const why = (parts.length === 1 ? _oddName(parts[0]) : kw(parts[0])) || parts.slice(1).map(kw).find(Boolean)
          || (pkg && pkg.split('/').map(_oddName).find(Boolean));
        if (why === 'reserved word') { kwNames++; if (!kwExample) kwExample = cls; } else if (why) { odd++; if (!oddWhat) { oddWhat = why; oddExample = cls; } }
        if (/^[A-Za-z]{1,2}$/.test(simple)) short++;
        if (!pkg || pkg.split('/').every(p => p.length <= 2)) shallow++;
        if (cls.length < 200) scanMarker(cls);
      }
      for (const m of u.methods) {
        const why = _oddName(m) && m !== '<init>' && m !== '<clinit>' ? _oddName(m) : false;
        if (why && why !== 'reserved word') { odd++; if (!oddWhat) { oddWhat = why + ' in method names'; oddExample = u.key + '.' + m; } }
      }
      for (const s of u.strings) if (s.length < 200) scanMarker(s);
      const enc = u._facts ? u._facts.str.encrypted : _stringDecoder(u);
      if (enc) { encrypted++; if (!encExample) encExample = [u.key, enc]; }
    }
    for (const v of Object.values((ctx && ctx.manifest) || {})) scanMarker(String(v));
    if (markers.size) out.push(`${[...markers].join(', ')} marker`);
    // Invisible characters and lookalike runs come only from obfuscators.
    // A reserved word is a name Scala and other JVM languages may use
    // (`scala/annotation/switch`), so it counts when many classes have one.
    if (odd) out.push(`${odd} names Java source cannot have (${oddWhat}), e.g. ${JSON.stringify(oddExample.slice(0, 80))}`);
    if (kwNames >= 2 && kwNames / Math.max(1, total) >= 0.1) out.push(`${kwNames} of ${total} classes are named with Java reserved words, e.g. ${JSON.stringify(kwExample.slice(0, 80))}`);
    if (encrypted) {
      const [k, e] = encExample;
      out.push(`${encrypted} ${encrypted === 1 ? 'class passes' : 'classes pass'} ${e.how === 'int keys' ? 'int keys' : 'encrypted strings'} to a decoding method instead of plain strings, e.g. ${k.replace(/\//g, '.')} (${e.n} calls to ${e.method.replace(/\(.*$/, '').replace(/\//g, '.')})`);
    }
    for (const t of (ctx && ctx.tricks) || []) out.push(t);
    if (ctx && ctx.mainClass && total >= 6 && total <= 400 && short / total >= 0.6 && shallow / total >= 0.9) {
      out.push(`${short} of ${total} classes have one- or two-letter names in the default or one-letter packages, with a Main-Class`);
    }
    return out;
  }

  return { CALLS, CAP_NAMES, GADGETS, REACH_DEPTH, REACH_UNITS, unitOf, newUnit, addClass, facts, assess, obfuscation, entryClasses, isRemoteHost };
})();
