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
// A row is { id, severity, label, unit, evidence, mitre }. Its severity is
// what the construct proves on its own; the archive's tier is the highest
// row (see `assess`).
// ════════════════════════════════════════════════════════════════════════════

const JavaBehaviour = (() => {
  // Methods by what they do. A call is `owner.name`; `*.name` matches any
  // owner (a ClassLoader subclass calling its inherited defineClass).
  const CALLS = {
    exec: ['java/lang/Runtime.exec', 'java/lang/ProcessBuilder.start'],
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
    urlOpen: ['java/net/URL.openStream', 'java/net/URL.openConnection', 'java/net/URLConnection.getInputStream'],
    http: ['java/net/HttpURLConnection.getInputStream', 'javax/net/ssl/HttpsURLConnection.getInputStream',
      'java/net/HttpURLConnection.getResponseCode', 'javax/net/ssl/HttpsURLConnection.getResponseCode',
      'java/net/HttpURLConnection.setRequestMethod', 'javax/net/ssl/HttpsURLConnection.setRequestMethod',
      'java/net/http/HttpClient.send', 'java/net/http/HttpClient.sendAsync'],
    send: ['java/net/URLConnection.getOutputStream', 'java/net/HttpURLConnection.getOutputStream',
      'javax/net/ssl/HttpsURLConnection.getOutputStream', 'java/net/URLConnection.setDoOutput', 'java/net/HttpURLConnection.setDoOutput',
      'javax/net/ssl/HttpsURLConnection.setDoOutput', 'java/net/http/HttpRequest$BodyPublishers.ofString',
      'java/net/http/HttpRequest$BodyPublishers.ofByteArray', 'java/net/http/HttpRequest$BodyPublishers.ofFile',
      'java/net/http/HttpRequest$Builder.POST', 'java/net/DatagramSocket.send', 'java/net/Socket.getOutputStream'],
    write: ['java/io/FileOutputStream.<init>', 'java/nio/file/Files.write', 'java/nio/file/Files.writeString', 'java/nio/file/Files.copy',
      'java/nio/file/Files.newOutputStream', 'java/io/FileWriter.<init>', 'java/nio/channels/FileChannel.transferFrom',
      'java/nio/file/Files.newBufferedWriter'],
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
      'java/lang/ClassLoader.getResource', 'java/lang/Class.getResource', 'java/lang/ClassLoader.getResources'],
    newUrl: ['java/net/URL.<init>', 'java/net/URI.toURL'],
    decrypt: ['javax/crypto/Cipher.doFinal', 'javax/crypto/Cipher.update', 'javax/crypto/CipherInputStream.<init>'],
    b64: ['java/util/Base64$Decoder.decode', 'javax/xml/bind/DatatypeConverter.parseBase64Binary', 'sun/misc/BASE64Decoder.decodeBuffer',
      'org/apache/commons/codec/binary/Base64.decodeBase64'],
    resource: ['java/lang/Class.getResourceAsStream', 'java/lang/ClassLoader.getResourceAsStream', 'java/lang/ClassLoader.getSystemResourceAsStream'],
    native: ['java/lang/System.load', 'java/lang/System.loadLibrary', 'java/lang/Runtime.load', 'java/lang/Runtime.loadLibrary'],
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
    scriptEval: ['javax/script/ScriptEngine.eval'],
    setSM: ['java/lang/System.setSecurityManager'],
    instrument: ['java/lang/instrument/Instrumentation.redefineClasses', 'java/lang/instrument/Instrumentation.retransformClasses',
      'java/lang/instrument/Instrumentation.addTransformer'],
  };

  // What each capability is called in the "uses" row.
  const CAP_NAMES = {
    exec: 'process execution', connect: 'outbound sockets', listen: 'listening sockets', fetch: 'downloads',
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
  // defences, deleting backups.
  const LOLBIN = [
    [/-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/]{20,}={0,2}/i, 'encoded PowerShell', true],
    [/-w(?:indowstyle)?\s+h(?:idden)?\b/i, 'hidden window'],
    [/\b(?:iex|invoke-expression)\b/i, 'Invoke-Expression'],
    [/downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|start-bitstransfer|net\.webclient/i, 'PowerShell download', true],
    [/\bcertutil(?:\.exe)?\b.*-(?:urlcache|decode|verifyctl)/i, 'certutil', true],
    [/\bbitsadmin(?:\.exe)?\b.*\/transfer/i, 'bitsadmin', true],
    [/\bmshta(?:\.exe)?\b/i, 'mshta'],
    [/\bregsvr32(?:\.exe)?\b.*\/i:/i, 'regsvr32 /i'],
    [/\brundll32(?:\.exe)?\b.*(?:javascript:|url\.dll|shell32\.dll)/i, 'rundll32'],
    [/\b(?:wscript|cscript)(?:\.exe)?\b/i, 'Windows Script Host'],
    [/\bschtasks(?:\.exe)?\b.*\/create/i, 'scheduled task'],
    [/\breg(?:\.exe)?\s+add\b.*\\(?:Run|RunOnce|Winlogon|Image File Execution Options)\b/i, 'Run key'],
    [/\bvssadmin(?:\.exe)?\b.*delete|\bwmic\b.*shadowcopy.*delete|\bwbadmin\b.*delete|\bbcdedit\b.*recoveryenabled/i, 'backup deletion'],
    [/Set-MpPreference\b.*-Disable|Add-MpPreference\b.*-Exclusion|\bnetsh\b.*(?:firewall|advfirewall).*\b(?:off|disable)/i, 'defence tampering'],
    [/\b(?:curl|wget)\b[^|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i, 'download piped to a shell', true],
    [/\bchmod\s+(?:\+x|[0-7]*7[0-7]{2})\s+\/(?:tmp|var\/tmp|dev\/shm)\//i, 'makes a temp file executable'],
    [/\battrib(?:\.exe)?\s+\+[hs]\b/i, 'hides a file'],
    [/\bosascript\b.*-e\b/i, 'osascript'],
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
    [/discord(?:canary|ptb|app)?[\\/].*Local Storage|Local Storage[\\/]leveldb/i, 'Discord tokens', true],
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
  const URL_RE = /^(?:https?|ftp):\/\/([^/:\s?#"'<>]+)[^\s"'<>]*$/i;
  const EXE_URL_RE = /\.(?:jar|exe|dll|scr|msi|ps1|bat|cmd|vbs|hta|sh|class|bin|so|dylib)(?:[?#].*)?$/i;
  const IP_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
  // Package repositories, where build tools and launchers fetch libraries.
  const REPO_HOST_RE = /^(?:repo1\.maven\.org|repo\.maven\.apache\.org|central\.sonatype\.com|plugins\.gradle\.org|services\.gradle\.org|downloads\.gradle(?:-dn)?\.org|maven\.google\.com|dl\.google\.com|repo\.spring\.io|maven\.fabricmc\.net|maven\.minecraftforge\.net|maven\.neoforged\.net|repo\.papermc\.io|libraries\.minecraft\.net|piston-(?:data|meta)\.mojang\.com)$/i;
  const AGENT_TARGET_RE = /minecraft|lunar|badlion|feather|labymod|forge|fabric|launcher|burp|intellij|idea|eclipse/i;

  const LOCAL_HOST_RE = /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|[\w.-]*\.(?:local|localhost|example|invalid|test)|example\.(?:com|org|net))$/i;
  const isPrivateIp = (h) => /^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|255\.|224\.)/.test(h);
  const isRemoteHost = (h) => !!h && !LOCAL_HOST_RE.test(h) && !(IP_RE.test(h) && isPrivateIp(h)) && /[.]/.test(h) && !/[{}$%<>]/.test(h);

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
    return { key, classes: [], calls: new Set(), strings: new Set(), built: new Set(), classRefs: new Set(), methods: new Set() };
  }

  function addClass(units, parsed, path) {
    const name = parsed.name || String(path || '').replace(/\.class$/i, '');
    const key = unitOf(name);
    let u = units.get(key);
    if (!u) { u = newUnit(key); units.set(key, u); }
    u.classes.push(name);
    for (const c of parsed.calls) u.calls.add(c);
    for (const s of parsed.strings) u.strings.add(s);
    for (const s of parsed.built) u.built.add(s);
    for (const c of parsed.classes) u.classRefs.add(c);
    for (const m of parsed.methods) u.methods.add(m.name);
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

  function facts(u) {
    const caps = new Map();      // cap → first call that shows it
    for (const [cap, specs] of Object.entries(CALLS)) {
      for (const spec of specs) {
        const hit = _hasCall(u.calls, spec);
        if (hit) { caps.set(cap, hit); break; }
      }
    }
    const strs = [...u.strings, ...u.built];
    if (caps.has('b64')) for (const s of _decodedStrings(u)) strs.push(s);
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
      jndiUrls: [], urls: [], remoteUrls: [], exeUrls: [], ips: [], agentTargets: [], gadgetFields: [] };
    for (const s of strs) {
      if (typeof s !== 'string' || !s) continue;
      if (s.length <= 300 && SHELL_RE.test(s.trim())) str.shell.push(s);
      if (s.length <= 4000) {
        for (const [re, what, fetches] of LOLBIN) if (re.test(s)) { str.lolbin.push({ s, what, fetches: !!fetches }); break; }
        for (const [re, what] of PERSIST) if (re.test(s)) { str.persist.push({ s, what }); break; }
        for (const [re, what, strong] of CREDS) {
          if (re.test(s)) { if (!str.creds.has(what)) str.creds.set(what, { strong, s }); break; }
        }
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
      if (s.length <= 80 && AGENT_TARGET_RE.test(s)) str.agentTargets.push(s);
    }
    // A download: an HTTP call, or a URL opened in a unit that names a
    // remote host (a literal, or one it builds from an array).
    if (caps.has('http')) caps.set('fetch', caps.get('http'));
    else if (caps.has('urlOpen') && (str.remoteUrls.length || str.ips.length || (u.built.size && caps.has('newUrl')))) caps.set('fetch', caps.get('urlOpen'));
    // Credential reads through Minecraft's own session API.
    for (const c of MC_TOKEN_CALLS) if (u.calls.has(c)) { str.creds.set('Minecraft session token', { strong: true, s: c.replace(/\//g, '.') }); break; }
    // Gadget classes this unit constructs (and does not define itself).
    const gadgets = [];
    for (const g of GADGETS) {
      const root = GADGET_ROOTS.find(r => g.startsWith(r)) || g;
      if (u.key.startsWith(root)) continue;
      if (u.calls.has(g + '.<init>') || u.calls.has(g + '.getInstance') || u.calls.has(g + '.decorate') || u.calls.has(g + '.lazyMap')) gadgets.push(g);
    }
    return { caps, str, gadgets };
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
  // `units`: Map from `addClass`. `ctx`: { manifest attrs, classCount,
  // classesRead, mainClass }.
  function assess(units, ctx) {
    const c = ctx || {};
    const rows = [];
    const capUnits = new Map();
    const row = (id, severity, label, u, evidence, mitre) => {
      rows.push({ id, severity, label, unit: u ? u.key.replace(/\//g, '.') : '', evidence: (evidence || []).filter(Boolean).slice(0, 6), mitre: mitre || '' });
    };
    const show = (s) => (s.length > 120 ? s.slice(0, 117) + '…' : s);
    const sinkUnits = [];
    const credUnits = [];
    for (const u of units.values()) {
      const f = facts(u);
      u._facts = f;
      for (const k of f.caps.keys()) {
        if (!CAP_NAMES[k]) continue;
        capUnits.set(k, (capUnits.get(k) || 0) + 1);
      }
      if (f.caps.has('send') || f.str.sinks.length || (f.caps.has('connect') && f.caps.has('sockIO'))) sinkUnits.push(u);
    }

    for (const u of units.values()) {
      const { caps, str, gadgets } = u._facts;
      const has = (k) => caps.has(k);
      const call = (k) => caps.get(k);

      // Reverse or bind shell: a socket, and a shell whose streams the
      // same unit reads and writes.
      if ((has('connect') || has('listen')) && has('exec') && has('procIO') && has('sockIO') && str.shell.length) {
        row('reverse-shell', 'critical', (has('connect') ? 'Reverse' : 'Bind') + ' shell: opens a socket and runs a shell wired to it', u,
          [call('connect') || call('listen'), call('exec'), show(str.shell[0])], 'T1059');
      }

      // Commands with no ordinary use, run by the class itself.
      if (has('exec') && str.lolbin.length) {
        const fetching = str.lolbin.find(l => l.fetches);
        if (fetching) {
          row('lolbin-download', 'critical', `Runs a command that downloads and runs code (${fetching.what})`, u,
            [call('exec'), show(fetching.s)], 'T1105');
        } else {
          row('lolbin', 'high', `Runs ${str.lolbin[0].what}`, u, [call('exec'), show(str.lolbin[0].s)], 'T1218');
        }
      }

      // Download and run: fetch, write to disk and run in one place. An
      // updater checks what it fetched against a digest or a signature, or
      // fetches from a package repository and checks a digest: listed.
      // From a package repository unchecked: medium. Otherwise high.
      const fromRepo = str.remoteUrls.length > 0 && str.remoteUrls.every(x => REPO_HOST_RE.test(URL_RE.exec(x)[1]));
      const verified = has('verify') || (fromRepo && has('digest'));
      const dlSeverity = verified ? 'low' : fromRepo ? 'medium' : 'high';
      const dlNote = verified ? ` (it checks ${has('verify') ? 'a digest or signature' : 'a digest'} of what it fetched)` : fromRepo ? ' from a package repository' : '';
      if (has('fetch') && has('write') && has('exec')) {
        row('download-run', dlSeverity, 'Downloads a file, writes it to disk and runs a program' + dlNote, u,
          [call('fetch'), call('write'), call('exec'), verified ? call('verify') || call('digest') : '', show(str.remoteUrls[0] || '')], 'T1105');
      }

      // Code loaded from the network: a URLClassLoader on a URL the class
      // builds (not a local file's), then a class loaded and called by name.
      if (has('urlLoader') && (has('load') || has('reflect')) && (has('invoke') || has('reflect'))) {
        const remote = str.remoteUrls.length || str.ips.length || u.built.size;
        if ((has('newUrl') && !has('localUrl') && remote) || str.exeUrls.some(x => /\.(?:jar|class)\b/i.test(x))) {
          row('remote-classload', 'high', 'Loads classes from a remote URL and runs them', u,
            [call('urlLoader'), call('load') || call('reflect'), show(str.exeUrls[0] || str.remoteUrls[0] || str.ips[0] || [...u.built][0] || '')], 'T1105');
        }
      }
      // Download and load: fetch, then define or load the bytes as code.
      if (has('fetch') && (has('define') || (has('urlLoader') && has('write'))) && (has('invoke') || has('reflect') || has('load'))) {
        if (!has('localUrl') || has('define')) {
          row('download-load', dlSeverity, 'Downloads code and loads it as classes' + dlNote, u,
            [call('fetch'), call('define') || call('urlLoader'), call('invoke') || call('load'), verified ? call('verify') || call('digest') : '', show(str.remoteUrls[0] || '')], 'T1105');
        }
      }
      // Classes defined from decrypted or Base64-decoded bytes: the stage
      // loader of crypters and RATs (Adwind, STRRAT).
      if (has('define') && (has('decrypt') || has('b64'))) {
        row('decrypt-define', 'high', `Defines classes from ${has('decrypt') ? 'decrypted' : 'Base64-decoded'} bytes`, u,
          [call('define'), call('decrypt') || call('b64'), call('resource')], 'T1027.009');
      } else if (has('decrypt') && has('resource') && (has('urlLoader') || has('define')) && has('write')) {
        row('decrypt-define', 'high', 'Decrypts a bundled resource to disk and loads it as classes', u, [call('decrypt'), call('resource'), call('urlLoader')], 'T1027.009');
      }

      // Persistence written by the class.
      if (str.persist.length && (has('exec') || has('write'))) {
        row('persistence', 'high', `Sets up persistence (${str.persist[0].what})`, u, [call('exec') || call('write'), show(str.persist[0].s)], 'T1547');
      }

      // Credential stores.
      const strong = [...str.creds.entries()].filter(([, v]) => v.strong);
      if (strong.length && (str.creds.size >= 2 || strong.some(([k]) => k === 'Minecraft session token'))) credUnits.push(u);

      // Surveillance with a network sink in the same unit.
      const spy = ['screen', 'keys', 'camera', 'mic'].filter(has);
      if (spy.length && (has('send') || has('sockIO') || str.sinks.length)) {
        row('surveillance', 'high', `Captures ${spy.map(k => CAP_NAMES[k]).join(', ')} and sends it over the network`, u,
          [...spy.map(call), call('send') || call('sockIO') || show(str.sinks[0])], 'T1113');
      }

      // Ransomware: encrypts while walking directories, with a note or a
      // locked-file extension.
      if (has('decrypt') && has('walk') && (has('write') || has('remove')) && (str.ransom.length || str.lockedExt.length)) {
        row('ransomware', str.ransom.length ? 'critical' : 'high', 'Encrypts files while walking directories' + (str.ransom.length ? ' and carries a ransom note' : ' and renames them'), u,
          [call('decrypt'), call('walk'), show(str.ransom[0] || str.lockedExt[0])], 'T1486');
      }

      // JNDI: an injection string, or a lookup of a hard-coded remote host.
      if (str.jndi.length) {
        row('jndi-string', (has('send') || has('connect') || has('fetch')) ? 'critical' : 'high',
          'Carries a JNDI injection string (Log4Shell)' + ((has('send') || has('connect') || has('fetch')) ? ' and sends requests' : ''), u, [show(str.jndi[0])], 'T1190');
      }
      // A lookup name is the URL itself (`ctx.lookup("ldap://host/obj")`);
      // a directory client's server URL is its provider URL, set as an
      // environment property and searched, not looked up.
      const lookupUrls = str.jndiUrls.filter(x => /^[a-z]+:\/\/[^/]+\/[^\s]/i.test(x));
      if (has('jndi') && lookupUrls.length && !u.strings.has('java.naming.provider.url')) {
        row('jndi-remote', 'high', 'Looks up a JNDI name on a hard-coded remote host', u, [call('jndi'), show(lookupUrls[0])], 'T1190');
      }
      // A JNDI exploit server: LDAP or RMI serving references to remote code.
      if ((has('ldapServe') && [...u.strings].some(s => /^(?:javaCodeBase|javaFactory|javaClassName|javaSerializedData)$/.test(s)))
          || (has('rmiServe') && has('reference'))) {
        row('jndi-server', 'high', 'Serves JNDI references to remote code (an LDAP or RMI exploit server)', u, [call('ldapServe') || call('rmiServe')], 'T1190');
      }

      // Deserialization gadget chains built by the class.
      if (gadgets.length >= 2 || (gadgets.some(g => /TemplatesImpl$/.test(g)) && str.gadgetFields.length)
          || (str.gadgetFields.includes('_bytecodes') && has('serWrite'))) {
        row('gadget-chain', 'high', 'Builds a deserialization gadget chain' + (has('serWrite') ? ' and serializes it' : ''), u,
          [...gadgets.slice(0, 3).map(g => g.replace(/\//g, '.')), str.gadgetFields[0]], 'T1203');
      }

      // An agent injected into a named JVM.
      if (has('attach') && has('loadAgent') && has('vmList') && str.agentTargets.length) {
        row('agent-inject', 'high', 'Loads an agent into another running JVM it picks by name', u, [call('attach'), call('loadAgent'), show(str.agentTargets[0])], 'T1055');
      }
    }

    // Stealer: credential stores named in a unit, and a network sink: in
    // the same unit, a webhook or bot API anywhere, or anywhere in a small
    // archive (stealers often upload from a class of their own; a large
    // mod or client has some upload somewhere). Minecraft's own session
    // token on its own is what account managers read, so it needs the
    // sink beside it or a webhook.
    const webhookUnit = sinkUnits.find(x => x._facts.str.sinks.length);
    const small = units.size <= 50;
    for (const u of credUnits) {
      const kinds = [...u._facts.str.creds.keys()];
      const tokenOnly = kinds.length === 1 && kinds[0] === 'Minecraft session token';
      const sinkU = sinkUnits.includes(u) ? u : webhookUnit || (small && !tokenOnly ? sinkUnits[0] : null);
      if (!sinkU) continue;
      const sink = sinkU._facts.str.sinks[0] || sinkU._facts.caps.get('send') || sinkU._facts.caps.get('sockIO');
      row('stealer', 'high', `Reads credential stores (${kinds.slice(0, 4).join(', ')}) and has a network sink`, u,
        [...kinds.slice(0, 3).map(k => show(u._facts.str.creds.get(k).s)), show(String(sink || ''))], 'T1555');
      break;
    }

    // Obfuscation: names Java source cannot have, or an obfuscator's
    // marker. Hidden names and strings hide what the code does from the
    // rules above, so obfuscated code that also runs programs, opens URLs
    // or defines classes is rated for that.
    const obf = obfuscation(units, c);
    if (obf.length) {
      const risky = ['exec', 'urlLoader', 'define', 'attach', 'urlOpen', 'http', 'connect', 'native'].filter(k => capUnits.has(k) || [...units.values()].some(u => u._facts.caps.has(k)));
      if (risky.length) {
        row('obfuscated-capable', 'high', `Obfuscated code that uses ${risky.slice(0, 4).map(k => CAP_NAMES[k] || ({ urlOpen: 'URLs', http: 'HTTP' })[k]).join(', ')}`, null,
          obf.slice(0, 3), 'T1027');
      } else {
        row('obfuscation', 'medium', 'Obfuscated: ' + obf[0], null, obf.slice(1, 4), 'T1027');
      }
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
    }
    for (const v of Object.values((ctx && ctx.manifest) || {})) scanMarker(String(v));
    if (markers.size) out.push(`${[...markers].join(', ')} marker`);
    // Invisible characters and lookalike runs come only from obfuscators.
    // A reserved word is a name Scala and other JVM languages may use
    // (`scala/annotation/switch`), so it counts when many classes have one.
    if (odd) out.push(`${odd} names Java source cannot have (${oddWhat}), e.g. ${JSON.stringify(oddExample.slice(0, 80))}`);
    if (kwNames >= 2 && kwNames / Math.max(1, total) >= 0.1) out.push(`${kwNames} of ${total} classes are named with Java reserved words, e.g. ${JSON.stringify(kwExample.slice(0, 80))}`);
    if (ctx && ctx.mainClass && total >= 6 && total <= 400 && short / total >= 0.6 && shallow / total >= 0.9) {
      out.push(`${short} of ${total} classes have one- or two-letter names in the default or one-letter packages, with a Main-Class`);
    }
    return out;
  }

  return { CALLS, CAP_NAMES, GADGETS, unitOf, newUnit, addClass, facts, assess, obfuscation, isRemoteHost };
})();
