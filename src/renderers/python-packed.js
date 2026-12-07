'use strict';
// ════════════════════════════════════════════════════════════════════════════
// python-packed.js — Python programs packed into an executable: PyInstaller
// (in a PE, ELF or Mach-O host), py2exe (PE), and Nuitka (named only).
//
// PyInstaller appends a CArchive to its bootloader (the PE overlay, the ELF
// `pydata` section, the end of a Mach-O's __LINKEDIT). A cookie at its end
// ("MEI\x0c\x0b\x0a\x0b\x0e", the archive's length, where its table of
// contents is, the Python version and library) leads to the TOC: one entry
// per member, typed as an entry script ('s', a code object without a .pyc
// header), a module ('m' / 'M'), the PYZ ('z', the program's modules), a
// binary ('b'), data ('x'), a zip ('Z'), a runtime option ('o'), a splash
// screen ('l'), a symlink ('n') or a dependency on another archive ('d').
// The PYZ ("PYZ\0", the pyc magic, a marshalled TOC) holds one
// zlib-compressed code object per module; PyInstaller before 6 could
// encrypt them (`--key`: AES with the key in the `pyimod00_crypto_key`
// module, CFB-8 before 4.0, CTR from 4.0).
//
//   PythonPacked.analyse(bytes, host)  → model | null. host: { format:
//       'pe' | 'elf' | 'macho', pe } (the PE reader's parse, for py2exe's
//       resources and the Python DLL it names)
//   PythonPacked.innerFiles(model, bytes)  the members the contents scan
//       analyses (InnerFiles entries): entry scripts and modules as `.pyc`
//       files (header added), the files PyInstaller bundles. Standard
//       library modules are counted and listed in the model, not analysed.
//   PythonPacked.apply(findings, bytes, host)  analyse + the findings rows
//       (metadata, analysis-incomplete notes) + members; returns the model
//
// The model is plain data (no views into the file); member reads slice the
// file again. Modules are grouped by what they are: the program's own
// (packages its entry scripts import that are not the standard library or
// a well-known distribution), its dependencies, the standard library, and
// PyInstaller's runtime. The contents scan reaches them in that order:
// entry scripts, the files bundled beside them (the first 64, programs and
// scripts first), the program's modules, the rest of its files,
// PyInstaller's runtime, dependencies, the Python runtime last.
//
// Limits: PARSER_LIMITS.PYI_* and PY_* (constants.js, SECURITY.md). Pure:
// no DOM. Needs PyMarshal (python-marshal.js), InnerFiles, Decompressor,
// LoupeCipher (util/cipher.js), LoupeBytes (util/bytes.js).
// ════════════════════════════════════════════════════════════════════════════

const PythonPacked = (() => {
  const lim = (k, d) => ((typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d);
  const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
  const i32be = (b, o) => (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
  const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const utf8 = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });
  const fmt = (n) => Number(n || 0).toLocaleString('en-US');

  // Top-level module names of the standard library, Python 2.7 to 3.14
  // (`sys.stdlib_module_names` and the Python 2 names).
  const STDLIB = new Set(`
_abc abc _abcoll aifc _aix_support _android_support annotationlib antigravity anydbm _apple_support argparse
array _ast ast _ast_unparse asynchat _asyncio asyncio asyncore atexit audiodev audioop base64 BaseHTTPServer
bdb binascii binhex _bisect bisect _blake2 _bootlocale _bootsubprocess __builtin__ builtins _bz2 bz2 calendar
cgi CGIHTTPServer cgitb chunk cmath cmd code _codecs codecs _codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp
_codecs_kr _codecs_tw codeop _collections collections _collections_abc _colorize colorsys commands
_compat_pickle compileall compiler _compression compression concurrent configparser ConfigParser contextlib
_contextvars contextvars Cookie cookielib copy copy_reg copyreg cPickle cProfile _crypt crypt cStringIO _csv
csv _ctypes ctypes _curses curses _curses_panel dataclasses _datetime datetime dbhash _dbm dbm _decimal
decimal Dialog difflib dircache dis distutils doctest DocXMLRPCServer dumbdbm _dummy_thread dummy_thread
dummy_threading _elementtree email encodings ensurepip enum errno exceptions faulthandler fcntl filecmp
FileDialog fileinput FixTk fnmatch formatter fpformat fractions _frozen_importlib _frozen_importlib_external
ftplib _functools functools __future__ future_builtins gc _gdbm gdbm genericpath getopt getpass gettext glob
graphlib grp gzip _hashlib hashlib _heapq heapq _hmac hmac html htmlentitydefs htmllib HTMLParser http httplib
idlelib ihooks imaplib imghdr _imp imp importlib imputil inspect _interpchannels _interpqueues _interpreters
_io io _ios_support ipaddress itertools _json json keyword lib2to3 linecache _locale locale logging _lsprof
_LWPCookieJar _lzma lzma macpath macurl2path mailbox mailcap _markupbase marshal math _md5 md5 mhlib
mimetools mimetypes MimeWriter mimify mmap modulefinder _MozillaCookieJar _msi msilib msvcrt _multibytecodec
multifile _multiprocessing multiprocessing netrc new nis nntplib nt ntpath nturl2path numbers _opcode opcode
_opcode_metadata _operator operator optparse os ossaudiodev _osx_support _overlapped parser pathlib pdb
__phello__ _pickle pickle pickletools pipes pkgutil platform plistlib popen2 poplib posix posixfile posixpath
_posixshmem _posixsubprocess pprint profile pstats pty pwd _py_abc pyclbr py_compile _pydatetime _pydecimal
pydoc pydoc_data pyexpat _pyio _pylong _pyrepl _py_warnings _queue queue Queue quopri _random random re
readline _remote_debugging repr reprlib resource rfc822 rlcompleter robotparser runpy sched _scproxy
ScrolledText secrets select selectors sets sgmllib sha _sha1 _sha2 _sha256 _sha3 _sha512 shelve shlex shutil
_signal signal SimpleHTTPServer SimpleXMLRPCServer site _sitebuiltins smtpd smtplib sndhdr _socket socket
socketserver SocketServer spwd _sqlite3 sqlite3 _sre sre sre_compile sre_constants sre_parse _ssl ssl _stat
stat _statistics statistics statvfs _string string StringIO stringprep _strptime _struct struct subprocess
_suggestions sunau sunaudio symbol _symtable symtable sys _sysconfig sysconfig _sysconfigdata syslog tabnanny
tarfile telnetlib tempfile termios textwrap this _thread threading _threading_local time timeit Tix
tkColorChooser tkCommonDialog tkFileDialog tkFont _tkinter tkinter Tkinter tkMessageBox tkSimpleDialog toaiff
token _tokenize tokenize tomllib trace traceback _tracemalloc tracemalloc ttk tty turtle turtledemo _types
types _typing typing unicodedata unittest urllib urllib2 urlparse user UserDict UserList UserString uu _uuid
uuid venv _warnings warnings wave _weakref weakref _weakrefset webbrowser whichdb _winapi _winreg winreg
winsound _wmi wsgiref xdrlib xml xmlrpc xmlrpclib zipapp zipfile zipimport zlib _zoneinfo zoneinfo _zstd
`.trim().split(/\s+/));
  const isStdlib = (top) => STDLIB.has(top) || /^_sysconfigdata_/.test(top);

  // Distributions programs import straight from their entry script: grouped
  // with the dependencies, not with the program's own code.
  const KNOWN_DEPS = new Set(`
requests urllib3 certifi idna charset_normalizer chardet six setuptools pkg_resources _distutils_hack
cryptography Crypto Cryptodome nacl OpenSSL PIL numpy pandas scipy matplotlib cv2 yaml jinja2 markupsafe click
rich tqdm colorama termcolor psutil win32api win32con win32gui win32process win32crypt win32com pythoncom
pywintypes win32file win32event win32service win32serviceutil win32clipboard winreg_util pywin32_system32
websocket websockets aiohttp httpx h11 h2 anyio sniffio multidict yarl attr attrs typing_extensions
dateutil pytz tzdata simplejson ujson orjson lxml bs4 soupsieve html5lib PyQt4 PyQt5 PyQt6 PySide2 PySide6
wx gi kivy pygame pyautogui pynput keyboard mouse mss pyperclip discord telebot telegram dns sqlalchemy
pymysql psycopg2 paramiko pyasn1 rsa ecdsa bcrypt zmq grpc google protobuf boto3 botocore s3transfer
jmespath packaging pyparsing importlib_metadata importlib_resources zipp more_itertools jaraco platformdirs
appdirs filelock distro pkg_about mutagen brotli brotlicffi Cryptodomex secretstorage jeepney keyring
cffi _cffi_backend pycparser greenlet gevent eventlet tornado flask werkzeug itsdangerous socks sockshandler
`.trim().split(/\s+/));

  // PyInstaller's own bootstrap, importers and runtime hooks.
  const PYI_RUNTIME = /^(?:pyimod\d\d_|pyiboot\d\d_|pyi_rth_|_pyi_rth_|pyi_splash$|pyi_crypto_key$|_pyi_bootstrap$|pyi_(?:os_path|archive|importers|carchive)$|_pyinstaller_hooks_contrib$|PyInstaller$)/;

  // Files PyInstaller copies in with Python itself: the interpreter, the C
  // runtime, the system libraries Python links against, Tcl/Tk.
  const RUNTIME_FILE = [
    /^(?:lib)?python\d[\d.]*(?:[a-z]*)(?:\.dll|\.so(?:\.[\d.]+)?|\.dylib)$/i, /^Python3?$/, /^Python\.framework\//,
    /^(?:vcruntime|msvcp|msvcr|concrt|ucrtbase|api-ms-win-|mfc\d)/i,
    /^(?:lib)?(?:crypto|ssl)(?:-[\w-]+)?\.(?:dll|so[\d.]*|dylib)$/i, /^lib(?:crypto|ssl)\.so[\d.]*$/,
    /^(?:lib)?ffi(?:-\d+)?\.(?:dll|so[\d.]*|dylib)$/i, /^(?:lib)?sqlite3\.(?:dll|so[\d.]*|dylib)$/i,
    /^(?:tcl|tk)\d+t?\.dll$/i, /^lib(?:tcl|tk)\d[\d.]*\.(?:so|dylib)/, /^(?:_tcl_data|_tk_data|tcl\d*|tk\d*|tcl8)\//,
    /^lib(?:z|bz2|lzma|expat|mpdec|zstd|uuid|gcc_s|stdc\+\+|readline|ncursesw?|tinfo|panelw?|gdbm|nsl|crypt|util|m|dl|rt|pthread|c|b2|X11|xcb|Xau|Xdmcp|Xext|Xrender|Xft|fontconfig|freetype|png\d*|tirpc|intl)\b[^/]*\.(?:so[\d.]*|dylib)$/,
    /^zlib1\.dll$/i, /^base_library\.zip$/, /(?:^|\/)lib-dynload\//, /^Microsoft\.VC\d+\.\w+\.manifest$/i,
  ];

  const PROGRAM_FILES_FIRST = 64;
  // Entry scripts read while the file is analysed (for their imports),
  // and the bytes inflated for it. A real program has a handful; the table
  // of contents can name a hundred thousand, all pointing at one
  // compression bomb. The rest are still listed as files.
  const SCRIPTS_READ = 64;
  const SCRIPTS_READ_BYTES = 64 * 1024 * 1024;

  const TYPE_NAMES = Object.freeze({
    b: 'binary', d: 'dependency', z: 'PYZ', Z: 'zip', M: 'package', m: 'module', s: 'script', x: 'data',
    o: 'runtime option', l: 'splash', n: 'symlink',
  });
  const MAGIC = [0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E];

  const ascii = (b, s, e) => { let o = ''; for (let i = s; i < e; i++) o += String.fromCharCode(b[i]); return o; };
  const hex = (b, s, e) => Array.from(b.subarray(s, e), x => x.toString(16).padStart(2, '0')).join(' ');
  // A member path: forward slashes, no leading slash, no `..`, no controls.
  const cleanPath = (s) => String(s || '').replace(/\\/g, '/').replace(/[\u0000-\u001F]+/g, '_')
    .split('/').filter(p => p && p !== '.' && p !== '..').join('/').slice(0, 400) || '_';
  const topOf = (name) => String(name || '').split(/[./\\]/)[0];

  // ── Inflate ─────────────────────────────────────────────────────────────
  function inflateZlib(view, maxOut) {
    if (typeof Decompressor === 'undefined' || !Decompressor._hasPako) return null;
    if (Decompressor.embeddedHeaderLength(view, 0, 'zlib') !== 2) return null;
    let r;
    try { r = Decompressor._inflateRawStream(view, 2, view.length, maxOut); } catch (_) { return null; } // loupe-allow:silent-catch — data that will not inflate reads as unreadable (null)
    if (r.over || r.status !== 0 || !r.outLen) return null;
    const out = new Uint8Array(r.outLen);
    let p = 0;
    for (const c of r.chunks) { out.set(c, p); p += c.length; }
    return out;
  }
  const looksZlib = (b, o) => b.length >= o + 2 && (b[o] & 0x0F) === 8 && (b[o] >> 4) <= 7 && ((b[o] << 8) | b[o + 1]) % 31 === 0;

  // ── CArchive cookie ─────────────────────────────────────────────────────
  // The cookie at `i`, if its fields make sense: the archive it closes
  // starts inside the file, its TOC lies inside the archive, the Python
  // version is one.
  function cookieAt(b, i) {
    if (i < 0 || i + 24 > b.length) return null;
    const len = u32be(b, i + 8), toc = u32be(b, i + 12), tocLen = i32be(b, i + 16), pyver = i32be(b, i + 20);
    let size = 24, lib = null;
    if (i + 88 <= b.length) {
      let z = i + 24;
      while (z < i + 88 && b[z]) z++;
      const nm = ascii(b, i + 24, z);
      if (z < i + 88 && /^[\x20-\x7e]+$/.test(nm) && /python/i.test(nm)) { size = 88; lib = nm; }
    }
    const end = i + size;
    const start = end - len;
    if (len < size || start < 0) return null;
    if (tocLen < 0 || toc > len || toc + tocLen > len - size) return null;
    if (!(pyver >= 10 && pyver < 400)) return null;
    return { at: i, size, start, end, length: len, toc: start + toc, tocLen, pyver, lib, magic: 'standard' };
  }

  function lastMagic(b, from) {
    let k = Math.min(from, b.length - MAGIC.length);
    while (k >= 0) {
      k = b.lastIndexOf(MAGIC[0], k);
      if (k < 0) return -1;
      let ok = true;
      for (let j = 1; j < MAGIC.length; j++) if (b[k + j] !== MAGIC[j]) { ok = false; break; }
      if (ok) return k;
      k--;
    }
    return -1;
  }

  // The last cookie whose fields make sense (a bootloader can carry the
  // magic too; PyInstaller 3's does).
  function findCookie(b) {
    let i = b.length;
    for (let tries = 0; tries < 32; tries++) {
      i = lastMagic(b, i - 1);
      if (i < 0) return null;
      const c = cookieAt(b, i);
      if (c) return c;
    }
    return null;
  }

  // A cookie whose magic was changed (to keep extraction tools off it):
  // found by its library-name field ("python314.dll", "libpython3.11.so…",
  // "Python") and fields that make sense around it. Tried only when a
  // PyInstaller bootloader is there.
  function findModifiedCookie(b) {
    let k = b.length;
    for (let n = 0; n < 512; n++) {
      k = b.lastIndexOf(0x79, k - 1);                          // 'y' of "ython"
      if (k < 1) return null;
      if (b[k + 1] !== 0x74 || b[k + 2] !== 0x68 || b[k + 3] !== 0x6F || b[k + 4] !== 0x6E) continue;
      const p = k - 1;
      if (b[p] !== 0x70 && b[p] !== 0x50) continue;
      let f = p;
      while (f > 0 && p - f < 63 && b[f - 1] >= 0x20 && b[f - 1] < 0x7F) f--;
      for (const start of [f, f + 1, f + 2, f + 3]) {
        if (start > p) break;
        const c = cookieAt(b, start - 24);
        if (c && c.size === 88) {
          c.magic = 'modified';
          c.magicBytes = hex(b, c.at, c.at + 8);
          return c;
        }
      }
    }
    return null;
  }

  // ── CArchive TOC ────────────────────────────────────────────────────────
  // Past PYI_MAX_ENTRIES the table is still walked for the members that
  // hold code (scripts, modules, the PYZ, zips, runtime options), so dummy
  // entries in front cannot hide them; other members past the cap are
  // counted, not kept.
  function readToc(b, c, out) {
    const max = lim('PYI_MAX_ENTRIES', 100_000);
    const entries = [];
    let p = c.toc, dropped = 0, kept = 0;
    const end = c.toc + c.tocLen;
    while (p < end) {
      if (p + 18 > end) { out.problems.push('the table of contents ends inside an entry'); break; }
      const es = u32be(b, p);
      if (es < 18 || p + es > end) { out.problems.push('a table-of-contents entry claims ' + es + ' bytes, past the end of the table'); break; }
      const type = String.fromCharCode(b[p + 17]);
      if (entries.length >= max && (kept >= max || !'smMzZo'.includes(type))) { dropped++; p += es; continue; }
      if (entries.length >= max) kept++;
      const pos = u32be(b, p + 4), stored = u32be(b, p + 8), size = u32be(b, p + 12), cf = b[p + 16];
      let z = p + 18;
      while (z < p + es && b[z]) z++;
      const raw = utf8.decode(b.subarray(p + 18, z));
      const e = { name: raw, type, typeName: TYPE_NAMES[type] || 'unknown (' + JSON.stringify(type) + ')', offset: c.start + pos, stored, size, compressed: cf === 1, bad: null };
      if (type !== 'o' && type !== 'd' && type !== 'n' && (c.start + pos + stored > c.at || pos > c.length)) e.bad = 'its data lies outside the archive';
      entries.push(e);
      p += es;
    }
    if (dropped) out.limits.push('the archive lists more than ' + fmt(max) + ' members; ' + fmt(dropped) + ' more (not scripts, modules or the PYZ) were not read');
    return entries;
  }

  function entryData(b, e, maxOut) {
    if (e.bad) return null;
    const view = b.subarray(e.offset, e.offset + e.stored);
    if (!e.compressed) return view;
    return inflateZlib(view, maxOut);
  }

  // A module or script entry as a `.pyc`: modules kept their header before
  // PyInstaller 5.3; scripts never had one.
  function asPyc(data, version, magic) {
    if (!data || !data.length) return null;
    if (data.length >= 4 && data[2] === 0x0D && data[3] === 0x0A && typeof PyMarshal !== 'undefined' && PyMarshal.header(data, 0)) return data;
    const h = PyMarshal.pycHeader(version, magic);
    const out = new Uint8Array(h.length + data.length);
    out.set(h, 0); out.set(data, h.length);
    return out;
  }
  // The code inside a module or script entry, without any header.
  function bareCode(data) {
    if (data && data.length >= 8 && data[2] === 0x0D && data[3] === 0x0A) {
      const h = PyMarshal.header(data, 0);
      if (h) return { data: data.subarray(h.size), version: h.version, magic: h.magic };
    }
    return { data, version: null, magic: null };
  }

  // ── PYZ ─────────────────────────────────────────────────────────────────
  function readPyz(b, e, ver, out) {
    const pyz = { name: e.name, offset: e.offset, size: e.size, stored: e.stored, compressed: e.compressed, magic: null, version: null,
      modules: [], encrypted: false, cipher: null, key: null, keyFrom: null, problems: [] };
    const data = entryData(b, e, lim('PYI_MAX_PYZ_BYTES', 128 * 1024 * 1024));
    if (!data) { pyz.problems.push(e.bad || 'the PYZ would not inflate'); return pyz; }
    if (data.length < 12 || data[0] !== 0x50 || data[1] !== 0x59 || data[2] !== 0x5A || data[3] !== 0) {
      pyz.problems.push('the PYZ does not start with its magic ("PYZ\\0")');
      return pyz;
    }
    if (data[6] === 0x0D && data[7] === 0x0A) {
      pyz.magic = data[4] | (data[5] << 8);
      pyz.version = PyMarshal.versionOfMagic(pyz.magic);
    }
    const v = pyz.version || ver;
    const tocOff = i32be(data, 8);
    if (tocOff < 12 || tocOff >= data.length) { pyz.problems.push('the PYZ table of contents is out of range (' + tocOff + ')'); return pyz; }
    if (!PyMarshal.layoutOf(v)) { pyz.problems.push('the PYZ table of contents is marshalled by Python ' + v + ', which this reader does not know'); return pyz; }
    let toc;
    try {
      const r = PyMarshal.loads(data, v, tocOff, data.length, { maxObjects: lim('PYI_MAX_PYZ_MODULES', 100_000) * 8, span: true });
      toc = r.value;
      // Where its table of contents lies (what the program's listing
      // leaves to this reader, src/exe-contents.js).
      pyz.tocAt = tocOff;
      pyz.tocEnd = r.end;
    } catch (err) {
      if (!err || err.name !== 'MarshalError') throw err;
      (err.limit ? out.limits : pyz.problems).push('the PYZ table of contents: ' + err.message);
      return pyz;
    }
    const items = toc && toc.t === 'dict' ? toc.v : (toc && (toc.t === 'list' || toc.t === 'tuple')) ? toc.v.map(x => (x && x.v) || []) : null;
    if (!items) { pyz.problems.push('the PYZ table of contents is not a list or a dict'); return pyz; }
    const max = lim('PYI_MAX_PYZ_MODULES', 100_000);
    const asStr = (x) => (typeof x === 'string' ? x : (x instanceof PyMarshal.PyBytes ? utf8.decode(x.view) : null));
    let bad = 0;
    for (const it of items) {
      if (pyz.modules.length >= max) { out.limits.push('the PYZ lists more than ' + fmt(max) + ' modules; the rest were not read'); break; }
      const name = asStr(it[0]);
      const t = it[1] && Array.isArray(it[1].v) ? it[1].v : null;
      if (!name || !t || t.length < 3 || typeof t[0] !== 'number' || typeof t[1] !== 'number' || typeof t[2] !== 'number') { bad++; continue; }
      const [kind, off, len] = t;
      const m = { name, kind: kind === 1 ? 'package' : kind === 3 ? 'namespace' : kind === 2 ? 'data' : 'module', offset: off, length: len, bad: null };
      if (off < 0 || len < 0 || off + len > data.length) m.bad = 'its data lies outside the PYZ';
      pyz.modules.push(m);
    }
    if (bad) pyz.problems.push(bad + ' PYZ table-of-contents entries are not (name, (type, offset, length))');
    // Encrypted when the module data is not zlib (`--key`, PyInstaller < 6).
    const sample = pyz.modules.filter(m => !m.bad && m.length > 16 && m.kind !== 'namespace' && m.kind !== 'data').slice(0, 8);
    const plain = sample.filter(m => looksZlib(data, m.offset)).length;
    if (sample.length && plain === 0) pyz.encrypted = true;
    pyz._data = (data.buffer === b.buffer && data.byteOffset === b.byteOffset + e.offset) ? null : data;
    return pyz;
  }

  // The `--key` key: the string constant of `pyimod00_crypto_key`.
  function cryptoKey(b, entries, ver) {
    const e = entries.find(x => (x.type === 'm' || x.type === 'M' || x.type === 's') && /(?:^|_)crypto_key$/.test(x.name));
    if (!e) return null;
    const data = entryData(b, e, 1024 * 1024);
    if (!data) return null;
    const bc = bareCode(data);
    const model = PyMarshal.read(bc.data, { header: false, version: bc.version || ver });
    if (!model.ok) return null;
    const k = model.root.strings.find(s => typeof s === 'string' && s.length > 0 && s.length <= 256);
    if (!k) return null;
    // PyInstaller pads a short key with '0' on the left and cuts a long
    // one to the block size.
    const key = k.length > 16 ? k.slice(0, 16) : k.padStart(16, '0');
    return { key, from: e.name };
  }

  function decrypt(raw, key, cipher) {
    if (raw.length < 17 || typeof LoupeCipher === 'undefined') return null;
    const kb = new TextEncoder().encode(key);
    if (kb.length !== 16 && kb.length !== 24 && kb.length !== 32) return null;
    const iv = raw.subarray(0, 16), ct = raw.subarray(16);
    return cipher === 'AES-CTR' ? LoupeCipher.aesCtr(kb, ct, iv) : LoupeCipher.aesCfb(kb, ct, iv, true, 8);
  }

  // Which mode the key decrypts the PYZ with: tried on the head of a small
  // module (CTR first, then CFB-8), checked by the zlib stream it starts.
  function findCipher(pyzData, pyz, key) {
    const m = pyz.modules.filter(x => !x.bad && x.length > 32 && x.kind !== 'namespace').sort((a, c) => a.length - c.length)[0];
    if (!m) return null;
    const head = pyzData.subarray(m.offset, m.offset + Math.min(m.length, 16 + 2048));
    for (const cipher of ['AES-CTR', 'AES-CFB']) {
      const d = decrypt(head, key, cipher);
      if (d && looksZlib(d, 0) && (typeof Decompressor === 'undefined' || !Decompressor._hasPako || Decompressor.probeEmbedded(d, 0, 'zlib', 1024))) return cipher;
    }
    return null;
  }

  // ── Grouping ────────────────────────────────────────────────────────────
  function moduleGroup(name, program) {
    const top = topOf(name);
    if (PYI_RUNTIME.test(name) || PYI_RUNTIME.test(top)) return 'pyinstaller';
    if (isStdlib(top)) return 'stdlib';
    if (program.has(top)) return 'program';
    return 'dependency';
  }
  function fileGroup(name, program, tops) {
    const n = cleanPath(name);
    const base = n.split('/').pop();
    if (RUNTIME_FILE.some(rx => rx.test(n) || rx.test(base))) return 'runtime';
    // An extension module of the standard library (`_ssl.pyd`,
    // `lib-dynload/_ssl.cpython-311-x86_64-linux-gnu.so`).
    const ext = /^([A-Za-z_][\w.]*?)(?:\.(?:cpython-\d[^.]*|abi3|cp\d+-[^.]+|pypy[^.]*))?\.(?:pyd|so)$/.exec(base);
    if (ext && n.split('/').length <= 2 && isStdlib(ext[1].split('.')[0])) return 'runtime';
    if (/\.(?:dist|egg)-info\//.test(n)) return 'dependency';
    const top = n.includes('/') ? n.split('/')[0] : (ext ? ext[1].split('.')[0] : null);
    if (top) {
      if (program.has(top)) return 'program';
      if (tops.has(top) || isStdlib(top)) return isStdlib(top) ? 'runtime' : 'dependency';
    }
    return 'program';
  }

  // Which PyInstaller made it, from what changed between releases.
  function pyiVersion(c, entries, pyz, opts) {
    const names = new Set(entries.map(e => e.name));
    const ev = [];
    const has = (n) => names.has(n);
    const mods = entries.filter(e => e.type === 'm' || e.type === 'M');
    let v = null;
    if (c.size === 24) { v = '2.0'; ev.push('a 24-byte cookie without the Python library name'); }
    if (!v && (opts.some(o => /^pyi-contents-directory\b/.test(o)) || entries.some(e => e.type === 'n') || (pyz && pyz.name === 'PYZ.pyz')
      || (pyz && pyz.modules.some(m => m.kind === 'namespace')))) {
      v = '6.x';
      ev.push(opts.some(o => /^pyi-contents-directory\b/.test(o)) ? 'the pyi-contents-directory option (6.0+)' : pyz && pyz.name === 'PYZ.pyz' ? 'the PYZ is named PYZ.pyz (6.0+)' : 'entries only 6.x writes');
    }
    if (!v && has('pyimod01_archive')) {
      const bare = mods.some(e => e.name === 'pyimod01_archive' && e._bare);
      v = bare ? '5.3–5.13' : '5.0–5.2';
      ev.push('pyimod01_archive' + (bare ? ', modules stored without a .pyc header (5.3+)' : ''));
    }
    if (!v && has('pyimod03_importers')) {
      v = has('pyimod04_ctypes') ? '4.x' : '3.x';
      ev.push(has('pyimod04_ctypes') ? 'pyimod03_importers and pyimod04_ctypes' : 'pyimod03_importers without pyimod04_ctypes');
    }
    if (!v && (has('_pyi_bootstrap') || has('pyi_archive') || has('pyi_carchive'))) { v = '2.x'; ev.push('the 2.x bootstrap modules'); }
    if (pyz && /^out\d\d-PYZ\.pyz$/.test(pyz.name)) ev.push('the PYZ is named ' + pyz.name + ' (3.0–3.2 style)');
    return { version: v, evidence: ev };
  }

  function pyVersion(pyver) {
    return pyver >= 100 ? Math.floor(pyver / 100) + '.' + (pyver % 100) : Math.floor(pyver / 10) + '.' + (pyver % 10);
  }

  // ── PyInstaller ─────────────────────────────────────────────────────────
  function pyinstaller(b) {
    const boot = LoupeBytes.indexOf(b, '_MEIPASS') >= 0 || LoupeBytes.indexOf(b, 'pyi-runtime-tmpdir') >= 0;
    let c = findCookie(b);
    if (!c && boot) c = findModifiedCookie(b);
    if (!c && !boot) return null;
    const out = { packer: 'PyInstaller', version: null, versionEvidence: [], bootloader: boot, python: null, pythonFrom: null, pythonLibrary: null,
      archive: null, entries: [], counts: {}, options: [], scripts: [], pyz: null, program: [], groups: {}, problems: [], limits: [], notes: [] };
    if (!c) {
      out.problems.push('the PyInstaller bootloader is here but its archive is not: no cookie, standard or with its magic changed (the archive may have been removed or rewritten)');
      return out;
    }
    out.archive = { offset: c.start, size: c.length, cookieOffset: c.at, cookieSize: c.size, end: c.end, toc: c.toc, tocLen: c.tocLen, magic: c.magic, magicBytes: c.magicBytes || null, trailing: b.length - c.end };
    if (c.magic === 'modified') out.notes.push('the archive\'s cookie magic was changed (' + c.magicBytes + ' instead of 4d 45 49 0c 0b 0a 0b 0e), which keeps common extraction tools from finding it');
    out.python = pyVersion(c.pyver);
    out.pythonFrom = 'the archive cookie';
    out.pythonLibrary = c.lib;
    const entries = readToc(b, c, out);
    out.entries = entries;
    for (const e of entries) out.counts[e.type] = (out.counts[e.type] || 0) + 1;
    out.options = entries.filter(e => e.type === 'o').map(e => e.name);

    const z = entries.find(e => e.type === 'z');
    // Whether PyInstaller's own modules kept their .pyc header (before 5.3).
    // A real archive has four of them.
    let probed = 0;
    for (const e of entries) {
      if ((e.type !== 'm' && e.type !== 'M') || !/^pyimod0\d_/.test(e.name)) continue;
      if (++probed > 8) break;
      const d = entryData(b, e, 4 * 1024 * 1024);
      e._bare = !(d && d.length >= 4 && d[2] === 0x0D && d[3] === 0x0A);
    }
    if (z) {
      out.pyz = readPyz(b, z, out.python, out);
      if (out.pyz.version && out.pyz.version !== out.python) {
        out.notes.push('the archive cookie says Python ' + out.python + ', the PYZ header ' + out.pyz.version);
      }
      if (out.pyz.version) { out.python = out.pyz.version; out.pythonFrom = 'the PYZ header (magic ' + out.pyz.magic + ')'; }
    }

    // Entry scripts: PyInstaller's runtime hooks, then the program's own.
    let scriptsRead = 0, scriptBytes = 0, scriptsUnread = 0;
    for (const e of entries.filter(x => x.type === 's')) {
      const own = !PYI_RUNTIME.test(e.name);
      const s = { name: e.name, own, size: e.size, kind: 'code', imports: [], strings: 0, functions: 0, problems: [] };
      if (scriptsRead >= SCRIPTS_READ || scriptBytes >= SCRIPTS_READ_BYTES) { scriptsUnread++; out.scripts.push(s); continue; }
      scriptsRead++;
      const data = entryData(b, e, InnerFiles.maxBytes());
      if (!data) { s.problems.push(e.bad || 'its data would not inflate'); out.scripts.push(s); continue; }
      scriptBytes += data.length;
      const bc = bareCode(data);
      if (bc.data.length && bc.data[0] !== 0x63 && bc.data[0] !== 0xE3) {
        s.kind = 'source';
        out.scripts.push(s);
        continue;
      }
      if (own) {
        const m = PyMarshal.read(bc.data, { header: false, version: bc.version || out.python });
        if (m.ok) {
          s.imports = m.imports.slice(0, 200);
          s.strings = m.counts.strings;
          s.functions = m.functions.length;
          s.file = m.root.file;
        } else s.problems.push(...m.problems, ...m.limits);
      }
      out.scripts.push(s);
    }

    if (scriptsUnread) out.limits.push('the archive lists ' + fmt(out.scripts.length) + ' entry scripts; the imports of the first ' + fmt(scriptsRead) + ' were read (each is still listed as a file)');

    // The program's own packages: what its entry scripts import that is
    // not the standard library, PyInstaller or a well-known distribution.
    const program = new Set();
    for (const s of out.scripts) {
      if (!s.own) continue;
      for (const im of s.imports) {
        const top = topOf(im);
        if (top && !isStdlib(top) && !PYI_RUNTIME.test(top) && !KNOWN_DEPS.has(top)) program.add(top);
      }
    }
    out.program = Array.from(program);
    const pyz = out.pyz;
    const tops = new Set();
    if (pyz) {
      for (const m of pyz.modules) { m.group = moduleGroup(m.name, program); tops.add(topOf(m.name)); }
      const g = { program: 0, dependency: 0, stdlib: 0, pyinstaller: 0 };
      for (const m of pyz.modules) g[m.group]++;
      out.groups = g;
      if (pyz.encrypted) {
        const k = cryptoKey(b, entries, out.python);
        if (k) {
          pyz.key = k.key; pyz.keyFrom = k.from;
          const data = pyz._data || b.subarray(z.offset, z.offset + z.stored);
          pyz.cipher = findCipher(data, pyz, k.key);
          if (!pyz.cipher) pyz.problems.push('the key in ' + k.from + ' does not decrypt the modules with AES-CTR or AES-CFB');
        }
      }
    }
    for (const e of entries) {
      if (e.type === 'm' || e.type === 'M') e.group = moduleGroup(e.name, program);
      else if (e.type === 's') e.group = PYI_RUNTIME.test(e.name) ? 'pyinstaller' : 'entry';
      else if (e.type !== 'o' && e.type !== 'z' && e.type !== 'd') e.group = fileGroup(e.name, program, tops);
    }
    const v = pyiVersion(c, entries, pyz, out.options);
    out.version = v.version;
    out.versionEvidence = v.evidence;
    if (pyz && pyz.encrypted) out.notes.push('the PYZ is encrypted (PyInstaller --key)' + (pyz.cipher ? ', ' + pyz.cipher + ' with the key in ' + pyz.keyFrom : pyz.key ? '' : '; the key is not in the archive'));
    for (const e of entries) delete e._bare;
    return out;
  }

  // ── py2exe ──────────────────────────────────────────────────────────────
  // The PYTHONSCRIPT resource: a header (0x78563412, optimize, unbuffered,
  // the code's length, the path of the module zip), then marshalled code
  // objects (py2exe's boot code, then the script).
  function py2exe(b, pe) {
    const leaves = (pe && pe.resources && pe.resources.leaves) || [];
    const leaf = leaves.find(L => L && L.typeIsNamed && String(L.typeName || '').toUpperCase() === 'PYTHONSCRIPT');
    if (!leaf) return null;
    const out = { packer: 'py2exe', version: null, python: null, pythonFrom: null, pythonLibrary: null, script: null, scripts: [],
      zipPath: null, optimize: null, unbuffered: null, problems: [], limits: [], notes: [], entries: [], counts: {}, options: [], program: [], groups: {} };
    const o = leaf.fileOffset, end = leaf.fileOffset + leaf.size;
    // The Python DLL: a resource named after it, an import, or its name
    // in the file.
    const dllRx = /^(?:lib)?python(\d)(\d+)(?:_d)?\.dll$/i;
    let dll = null;
    for (const L of leaves) if (L && L.typeIsNamed && dllRx.test(String(L.typeName || ''))) { dll = String(L.typeName); break; }
    if (!dll) for (const imp of (pe.imports || [])) if (dllRx.test(String(imp.dllName || ''))) { dll = String(imp.dllName); break; }
    if (!dll) {
      for (const want of ['python', 'PYTHON']) {
        let k = -1;
        for (let n = 0; n < 64; n++) {
          k = LoupeBytes.indexOf(b, want, k + 1);
          if (k < 0) break;
          let e = k;
          while (e < b.length && e - k < 20 && b[e] > 0x20 && b[e] < 0x7F) e++;
          const s = ascii(b, k, e);
          if (dllRx.test(s)) { dll = s; break; }
        }
        if (dll) break;
      }
    }
    if (dll) {
      const m = dllRx.exec(dll);
      out.python = m[1] + '.' + m[2];
      out.pythonFrom = 'the Python DLL it loads';
      out.pythonLibrary = dll;
    }
    if (leaf.size < 17 || u32le(b, o) !== 0x78563412) { out.problems.push('the PYTHONSCRIPT resource does not start with py2exe\'s header'); return out; }
    out.optimize = u32le(b, o + 4);
    out.unbuffered = u32le(b, o + 8);
    const codeLen = u32le(b, o + 12);
    let p = o + 16;
    while (p < end && p - o < 16 + 1024 && b[p]) p++;
    out.zipPath = utf8.decode(b.subarray(o + 16, p));
    p++;
    if (p + codeLen > end || codeLen < 1) { out.problems.push('the code in PYTHONSCRIPT claims ' + codeLen + ' bytes, past the end of the resource'); return out; }
    out.script = { offset: p, size: codeLen };
    let ver = out.python;
    if (!ver || !PyMarshal.layoutOf(ver)) {
      // No DLL name: the layout that reads the code to its end.
      for (const layout of ['py311', 'py38', 'py30', 'py2']) {
        try {
          const v = PyMarshal.loads(b, layout, p, p + codeLen);
          if (v && Array.isArray(v.v)) { ver = layout; break; }
        } catch (e) { if (!e || e.name !== 'MarshalError') throw e; }
      }
    }
    if (!ver) { out.problems.push('the code in PYTHONSCRIPT does not read as marshalled code of any Python version Loupe knows'); return out; }
    const m = PyMarshal.read(b, { offset: p, end: p + codeLen, header: false, version: ver });
    if (!m.ok) { out.problems.push(...m.problems); out.limits.push(...m.limits); return out; }
    for (const c of m.root.children) {
      const name = String(c.file || c.name || '').replace(/^.*[\\/]/, '').replace(/\.py[cw]?$/i, '') || c.name;
      // py2exe's own boot code: boot_common and the snippets it names
      // `<bootstrap2>`, `<install zipextimporter>`, `<boot hacks>`.
      const own = !/^(?:boot_common|boot_ctypes_com_server|boot_service|boot_com_servers|zipextimporter|_memimporter)$/i.test(name) && !/^</.test(name);
      out.scripts.push({ name, own, kind: 'code', file: c.file, imports: c.imports.slice(0, 200), strings: c.strings.length, functions: 0, problems: [] });
    }
    out.codeLayout = m.layout;
    if (!out.python) { out.python = m.version; out.pythonFrom = 'the code\'s layout'; }
    if (!out.zipPath) out.notes.push('the modules are in a zip appended to the program (listed as "[ZIP archive at byte …]")');
    else out.notes.push('the modules are in ' + out.zipPath + ', a file beside the program, not in it');
    return out;
  }

  // ── Nuitka (named, not unpacked) ────────────────────────────────────────
  // A Nuitka onefile program carries its payload compressed with zstd
  // ("KAY" then frames), which Loupe does not decompress.
  function nuitka(b) {
    const onefile = LoupeBytes.indexOf(b, 'NUITKA_ONEFILE_PARENT') >= 0;
    const compiled = onefile || LoupeBytes.indexOf(b, '__nuitka_binary_dir') >= 0 || LoupeBytes.indexOf(b, 'Nuitka:') >= 0;
    if (!compiled) return null;
    const out = { packer: onefile ? 'Nuitka (onefile)' : 'Nuitka', version: null, python: null, problems: [], limits: [], notes: [], entries: [], counts: {}, options: [], scripts: [], program: [], groups: {} };
    if (onefile) {
      let k = -1, at = -1;
      for (let n = 0; n < 64; n++) {
        k = LoupeBytes.indexOf(b, 'KA', k + 1);
        if (k < 0) break;
        if ((b[k + 2] === 0x59 || b[k + 2] === 0x58) && (b[k + 2] === 0x58 || u32le(b, k + 3) === 0xFD2FB528)) { at = k; }
      }
      out.payload = at >= 0 ? { offset: at, compressed: b[at + 2] === 0x59, size: b.length - at } : null;
      out.notes.push(out.payload && out.payload.compressed
        ? 'the payload at byte ' + at + ' is compressed with zstd, which Loupe does not decompress: the program inside was not analysed'
        : 'the onefile payload was not unpacked: the program inside was not analysed');
    }
    return out;
  }

  // ── Entry points ────────────────────────────────────────────────────────
  function analyse(b, host) {
    if (!b || b.length < 64 || typeof PyMarshal === 'undefined') return null;
    const h = host || {};
    let m = pyinstaller(b);
    if (!m && h.format === 'pe') m = py2exe(b, h.pe);
    if (!m) m = nuitka(b);
    if (m) m.host = h.format || null;
    return m;
  }

  // The members the contents scan analyses, in the order it should reach
  // them. Standard-library modules are left out (counted in the model).
  function innerFiles(model, b, opts) {
    if (!model || typeof InnerFiles === 'undefined') return [];
    const max = (opts && opts.max) || lim('PYI_MAX_MEMBERS', 2_000);
    const maxOut = InnerFiles.maxBytes();
    const list = [];
    if (model.packer === 'py2exe') {
      if (model.script) {
        const s = model.script, ver = model.python, layout = model.codeLayout;
        list.push(InnerFiles.entry('PYTHONSCRIPT.pyc', s.size, () => {
          // The exact version when the DLL names it; otherwise one of the
          // layout the code was read with.
          const v = PyMarshal.layoutOf(ver) ? ver : { py2: '2.7', py30: '3.7', py38: '3.10', py311: '3.12' }[layout];
          const h = PyMarshal.pycHeader(v);
          const out = new Uint8Array(h.length + s.size);
          out.set(h, 0); out.set(b.subarray(s.offset, s.offset + s.size), h.length);
          return out;
        }));
        list[list.length - 1].kind = 'code';
      }
      return list;
    }
    if (model.packer !== 'PyInstaller' || !model.archive) return list;
    const ver = model.python, magic = model.pyz && model.pyz.magic;
    const buckets = { entry: [], programFiles: [], program: [], pyinstaller: [], dependency: [], dependencyFiles: [], runtime: [] };
    const scriptOf = new Map();
    for (const s of model.scripts) if (!scriptOf.has(s.name)) scriptOf.set(s.name, s);
    for (const e of model.entries) {
      if (e.type === 'o' || e.type === 'd' || e.type === 'n' || e.type === 'z') continue;
      const isCode = e.type === 's' || e.type === 'm' || e.type === 'M';
      let path = cleanPath(e.name);
      const sc = e.type === 's' ? scriptOf.get(e.name) || null : null;
      if (isCode) path = path.replace(/\./g, e.type === 's' ? '.' : '/') + (e.type === 'M' ? '/__init__' : '') + (sc && sc.kind === 'source' ? '.py' : '.pyc');
      let entry;
      if (e.bad) entry = InnerFiles.unreadable(path, e.size);
      else if (isCode && !(sc && sc.kind === 'source')) entry = InnerFiles.entry(path, e.size, () => asPyc(entryData(b, e, maxOut), ver, magic));
      else entry = InnerFiles.entry(path, e.size, () => entryData(b, e, maxOut));
      // What it is, for the order the contents scan reaches files in
      // (src/exe-contents.js): its type in the table, or, stored as it
      // is, its bytes in the file.
      if (isCode) entry.kind = 'code';
      else if (e.type === 'b') entry.kind = 'program';
      else if (e.type === 'Z') entry.kind = 'zip';
      else if (!e.bad && !e.compressed) entry.at = e.offset;
      const g = e.group;
      if (g === 'entry') buckets.entry.push(entry);
      else if (isCode) (buckets[g === 'stdlib' ? 'runtime' : g] || buckets.dependency).push(entry);
      else if (g === 'program') buckets.programFiles.push(entry);
      else if (g === 'dependency') buckets.dependencyFiles.push(entry);
      else buckets.runtime.push(entry);
    }
    const pyz = model.pyz;
    if (pyz && pyz.modules.length) {
      const z = model.entries.find(x => x.type === 'z');
      const base = cleanPath(pyz.name) + '/';
      const data = () => pyz._data || b.subarray(z.offset, z.offset + z.stored);
      for (const m of pyz.modules) {
        if (m.group === 'stdlib' || m.kind === 'namespace') continue;
        const isCode = m.kind !== 'data';
        const path = base + m.name.split('.').map(cleanPath).join('/') + (m.kind === 'package' ? '/__init__' : '') + (isCode ? '.pyc' : '');
        let entry;
        if (m.bad) entry = InnerFiles.unreadable(path, 0);
        else if (pyz.encrypted && !pyz.cipher) entry = InnerFiles.skipped(path, 0, 'encrypted');
        else {
          const off = m.offset, len = m.length;
          entry = InnerFiles.entry(path, 0, () => {
            let raw = data().subarray(off, off + len);
            if (pyz.encrypted) raw = decrypt(raw, pyz.key, pyz.cipher);
            const d = raw && inflateZlib(raw, maxOut);
            if (!d) return null;
            return isCode ? asPyc(d, ver, magic) : d;
          });
        }
        if (isCode) entry.kind = 'code';
        (buckets[m.group] || buckets.dependency).push(entry);
      }
    }
    // The files bundled beside the program come early (an extra program or
    // script is what a dropper bundles), programs and scripts first, but
    // only the first PROGRAM_FILES_FIRST of them: a flood of data files
    // must not keep the program's modules from the scan.
    const files = InnerFiles.codeFirst(buckets.programFiles);
    buckets.programFiles = files.slice(0, PROGRAM_FILES_FIRST);
    buckets.programFilesLate = files.slice(PROGRAM_FILES_FIRST);
    for (const k of ['entry', 'programFiles', 'program', 'programFilesLate', 'pyinstaller', 'dependency', 'dependencyFiles', 'runtime']) {
      for (const e of buckets[k]) list.push(e);
    }
    if (list.length > max) {
      model.limits.push(fmt(list.length) + ' files and modules; the first ' + fmt(max) + ' are listed for the contents scan');
      list.length = max;
    }
    const paths = InnerFiles.uniquePaths(list.map(e => e.path));
    list.forEach((e, i) => { e.path = paths[i]; });
    return list;
  }

  // Analyse, record what was found on `findings`, and list the members.
  function apply(findings, b, host) {
    const m = analyse(b, host);
    if (!m) return null;
    const md = findings.metadata || (findings.metadata = {});
    md['Packer'] = m.packer + (m.version ? ' ' + m.version : '');
    if (m.python) md['Python Version'] = m.python;
    const own = (m.scripts || []).filter(s => s.own).map(s => s.name);
    if (own.length) md['Python Entry Script' + (own.length > 1 ? 's' : '')] = own.join(', ');
    if (m.pyz) {
      const g = m.groups;
      md['Python Modules'] = fmt(m.pyz.modules.length) + ' (' + fmt(g.program) + ' the program\'s, ' + fmt(g.dependency) + ' dependencies, '
        + fmt(g.stdlib) + ' standard library, ' + fmt(g.pyinstaller) + ' PyInstaller)';
    }
    const members = innerFiles(m, b);
    for (const e of members) e.source = 'python';
    if (members.length) findings._innerFiles = (Array.isArray(findings._innerFiles) ? findings._innerFiles : []).concat(members);
    const what = m.packer === 'py2exe' ? 'the py2exe script resource' : m.packer.startsWith('Nuitka') ? 'the Nuitka program' : 'the PyInstaller archive';
    const probs = (m.problems || []).concat(m.pyz ? m.pyz.problems : []);
    if (probs.length) analysisIncomplete(findings, what + ' could not be read in full', probs.slice(0, 4).join('; '), 'medium');
    if (m.pyz && m.pyz.encrypted && !m.pyz.cipher) {
      analysisIncomplete(findings, 'the program\'s modules are encrypted', 'PyInstaller --key encrypted the PYZ' + (m.pyz.key ? ' and the key in ' + m.pyz.keyFrom + ' did not decrypt it' : ' and its key is not in the archive') + ': ' + fmt(m.pyz.modules.length) + ' modules were not read', 'medium');
    }
    if (m.packer === 'Nuitka (onefile)') analysisIncomplete(findings, 'the program inside the Nuitka onefile was not unpacked', m.notes.join('; '), 'medium');
    if (m.limits && m.limits.length) analysisIncomplete(findings, what + ' was read only in part', m.limits.join('; '), 'info');
    // Drop the PYZ copy (an inflated PYZ) from what stays on findings; the
    // members read through their own closures.
    findings.pythonInfo = m;
    return m;
  }

  // What stays on findings for the report and the view: the model without
  // the inflated PYZ copy.
  function plain(m) {
    if (!m) return m;
    if (m.pyz && m.pyz._data) Object.defineProperty(m.pyz, '_data', { value: m.pyz._data, enumerable: false, writable: true });
    return m;
  }

  return Object.freeze({ analyse: (b, h) => plain(analyse(b, h)), innerFiles, apply: (f, b, h) => plain(apply(f, b, h)), STDLIB, isStdlib, cookieAt, findCookie });
})();

if (typeof window !== 'undefined') window.PythonPacked = PythonPacked;
