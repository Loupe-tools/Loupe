'use strict';
// ════════════════════════════════════════════════════════════════════════════
// autoit-script.js — a compiled AutoIt script: the script and the files it
// carries, out of a program built by Aut2Exe or a bare `.a3x` file.
//
// Aut2Exe copies the AutoIt interpreter (a PE stub) and adds the script to
// it: as an RCDATA resource named SCRIPT (AutoIt 3.3.10 and later), or
// appended to the end of the file (earlier releases). A `.a3x` file is the
// same data alone. It is a header and a list of entries:
//
//   16 bytes   a3 48 4b be 98 6c 4a a9 99 4c 53 0a 86 d6 48 7d
//   "AU3!" and the generation: "EA06" (AutoIt 3.2.6 and later: Unicode
//              names, the script tokenised), "EA05" (3.2.0 to 3.2.5:
//              ANSI names, the script as source text), "EA04" (3.0 / 3.1)
//   16 bytes   key material (EA05 adds their sum to the data key)
//   entries    each: "FILE" (encrypted), the entry's name and a second path
//              (each a length XORed with a constant, then the characters,
//              encrypted with a key that depends on the length), a
//              compressed flag, the stored and the unpacked size, an Adler-32
//              of the stored data, two FILETIMEs (created, modified), and
//              the stored data (encrypted, then compressed if flagged)
//   "AU3!EA06" (or EA05) after the last entry
//
// The entry named ">>>AUTOIT SCRIPT<<<" (">AUTOIT SCRIPT<" before 3.2.6) is
// the script; ">>>AUTOIT NO CMDEXECUTE<<<" marks a script compiled to
// refuse /AutoIt3ExecuteScript and /AutoIt3ExecuteLine; every other entry
// is a file the script carries for FileInstall, named by the source path
// the script gave and the full path it had when the script was compiled.
//
// The encryption is an XOR with a keystream: EA06 uses a lagged additive
// generator (17 words, taps 0 and 10, rotations by 9 and 13, seeded by
// x = 1 - x * 0x53A9B4FB; each byte is the top byte of every second
// output), EA05 / EA04 the Mersenne Twister (each byte the low byte of the
// output shifted right by one). The compression is LZSS over a bit stream
// ("EA06" / "EA05" and the unpacked size, big-endian, then per item a flag
// bit, a literal byte or a 15-bit distance and a length coded in 2, 3, 5,
// 8 and then repeated 8-bit steps). An EA06 script is tokenised: a line
// count, then per line typed tokens (numbers; keywords, functions, macros,
// variables, strings and directives as UTF-16 text XORed with its length;
// operators) ending in 0x7F. Loupe turns the tokens back into source text:
// identifiers come back upper-cased (the compiler keeps no case), built-in
// functions, macros and keywords in their documented case; comments and
// formatting are not stored and do not come back.
//
// The text shown is the program's lines, one per line the script declares.
// A token is data, and the compiler writes only what source can say, so a
// token that source cannot say is written so that it cannot be read as
// code: a string holding line breaks or other control characters is
// written as the expression that has its value (`("a" & @CRLF & "b")`); a
// name, keyword, macro or directive that is not one (a line break in a
// name, `#cs` as a directive), and a number source cannot write (NaN, an
// infinity), between « and », its control characters as \u{…}; so is a
// token in an order source cannot write (a directive sharing its line, a
// property after a number, a number right after an operand). Those are
// anomalies, said as such. A string the text shows as an expression (or
// cuts: one string is written in at most AUTOIT_MAX_STRING_CHARS) has its
// value given beside the script as it is (`strings.txt`), for the decoders
// and YARA. Lines past the count the script declares are shown after it as
// comments.
//
// Every place a script can sit is accounted for: each resource named
// SCRIPT (the RCDATA one is the stub's), an interpreter's overlay, a whole
// `.a3x`. Every list of entries that reads is read; what no list covers is
// searched for entries without a header, and what stays unexplained is
// said. A decoy beside the script cannot hide it.
//
// The format as described here was worked out from public descriptions of
// it (write-ups of compiled AutoIt scripts and their extraction) and
// checked against real compiled programs and their published source.
//
//   AutoItScript.analyse(bytes, host)   → model | null. host: { format:
//       'pe' | 'a3x', pe (the PE reader's parse), overlayStart }
//   AutoItScript.innerFiles(model, bytes)  the first script (as
//       `script.au3`, source text) and its strings (`strings.txt`), then
//       further scripts (`script-2.au3` …) and the files carried, code
//       first (InnerFiles entries, `scriptKind: 'au3'` on the scripts).
//   AutoItScript.apply(findings, bytes, host)  analyse + findings rows +
//       members; returns the model (also `findings.autoitInfo`).
//   AutoItScript.isA3x(bytes)  a bare compiled script, by its header
//       (`a3xHeader` says where it starts and what was changed).
//
// The reader runs on the page's thread, where no timer can stop it: every
// loop is bounded by a cap or a budget of its own (PARSER_LIMITS.AUTOIT_*,
// constants.js, SECURITY.md), and what a cap stops is said. Pure: no DOM.
// Needs InnerFiles, LoupeBytes (util/bytes.js), analysisIncomplete and
// throwIfAborted (constants.js).
// ════════════════════════════════════════════════════════════════════════════

const AutoItScript = (() => {
  const lim = (k, d) => ((typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d);
  // Read once: a global looked up in a hot loop is slow where globals are
  // intercepted (a Node vm context, as in the tests).
  const imul = Math.imul;
  const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
  const ascii = (b, s, e) => { let o = ''; for (let i = s; i < e && i < b.length; i++) o += String.fromCharCode(b[i]); return o; };
  const hex = (b, s, e) => Array.from(b.subarray(Math.max(0, s), e), x => x.toString(16).padStart(2, '0')).join(' ');
  const fmt = (n) => Number(n || 0).toLocaleString('en-US');
  const poll = () => { if (typeof throwIfAborted === 'function') throwIfAborted(); };
  const printable = (s) => JSON.stringify(String(s).replace(/[^\x20-\x7e]/g, '.'));
  const utf16 = new TextDecoder('utf-16le', { fatal: false });
  const utf8 = new TextDecoder('utf-8', { fatal: true });
  const ansi = (() => {
    try { return new TextDecoder('windows-1252'); } catch (_) { return new TextDecoder('latin1'); } // loupe-allow:silent-catch — a runtime without the Windows code page decodes names as Latin-1
  })();
  const maxInner = () => ((typeof InnerFiles !== 'undefined' && InnerFiles.maxBytes) ? InnerFiles.maxBytes() : lim('INNER_MAX_FILE_BYTES', 32 * 1024 * 1024));

  const SIG = Object.freeze([0xA3, 0x48, 0x4B, 0xBE, 0x98, 0x6C, 0x4A, 0xA9, 0x99, 0x4C, 0x53, 0x0A, 0x86, 0xD6, 0x48, 0x7D]);
  const SIG_HEX = hex(Uint8Array.from(SIG), 0, 16);
  const sigAt = (b, o) => { if (o < 0 || o + 16 > b.length) return false; for (let i = 0; i < 16; i++) if (b[o + i] !== SIG[i]) return false; return true; };

  // ── Keystreams ──────────────────────────────────────────────────────────
  // EA06: a lagged additive generator; a byte is the top byte of every
  // second output. EA05 / EA04: the Mersenne Twister (MT19937); a byte is
  // the low byte of the tempered output shifted right by one. Both are
  // written out in the loop: this runs over megabytes.
  function decryptLame(b, start, len, seed, out) {
    if (len <= 0) return;
    const g = new Uint32Array(17);
    let s = seed >>> 0;
    for (let i = 0; i < 17; i++) { s = (1 - imul(s, 0x53A9B4FB)) >>> 0; g[i] = s; }
    let c0 = 0, c1 = 10;
    const step = () => {
      const a = g[c0], c = g[c1];
      const x = (((a << 9) | (a >>> 23)) + ((c << 13) | (c >>> 19))) >>> 0;
      g[c0] = x;
      c0 = c0 === 0 ? 16 : c0 - 1;
      c1 = c1 === 0 ? 16 : c1 - 1;
      return x;
    };
    for (let i = 0; i < 9; i++) step();
    for (let i = 0; i < len; i++) {
      // Two steps; the byte is the top byte of the second.
      let a = g[c0], c = g[c1];
      g[c0] = (((a << 9) | (a >>> 23)) + ((c << 13) | (c >>> 19))) >>> 0;
      c0 = c0 === 0 ? 16 : c0 - 1; c1 = c1 === 0 ? 16 : c1 - 1;
      a = g[c0]; c = g[c1];
      const x = (((a << 9) | (a >>> 23)) + ((c << 13) | (c >>> 19))) >>> 0;
      g[c0] = x;
      c0 = c0 === 0 ? 16 : c0 - 1; c1 = c1 === 0 ? 16 : c1 - 1;
      out[i] = b[start + i] ^ (x >>> 24);
      if ((i & 0xFFFFF) === 0xFFFFF) poll();
    }
  }
  // One state, reused: a 2.5 KB typed array per call is memory outside
  // the heap, and a name or path is decrypted twice per entry.
  const MT = new Uint32Array(624);
  function decryptMt(b, start, len, seed, out) {
    if (len <= 0) return;
    const s = MT;
    s[0] = seed >>> 0;
    for (let i = 1; i < 624; i++) { const p = s[i - 1] ^ (s[i - 1] >>> 30); s[i] = (imul(p, 0x6C078965) + i) >>> 0; }
    let idx = 624;
    for (let i = 0; i < len; i++) {
      if (idx >= 624) {
        let k = 0, y;
        for (; k < 227; k++) { y = (s[k] & 0x80000000) | (s[k + 1] & 0x7FFFFFFF); s[k] = s[k + 397] ^ (y >>> 1) ^ ((y & 1) ? 0x9908B0DF : 0); }
        for (; k < 623; k++) { y = (s[k] & 0x80000000) | (s[k + 1] & 0x7FFFFFFF); s[k] = s[k - 227] ^ (y >>> 1) ^ ((y & 1) ? 0x9908B0DF : 0); }
        y = (s[623] & 0x80000000) | (s[0] & 0x7FFFFFFF); s[623] = s[396] ^ (y >>> 1) ^ ((y & 1) ? 0x9908B0DF : 0);
        idx = 0;
      }
      let y = s[idx++];
      y ^= y >>> 11;
      y ^= (y << 7) & 0x9D2C5680;
      y ^= (y << 15) & 0xEFC60000;
      y ^= y >>> 18;
      out[i] = b[start + i] ^ ((y >>> 1) & 0xFF);
      if ((i & 0xFFFFF) === 0xFFFFF) poll();
    }
  }
  function decrypt(b, start, len, seed, cipher) {
    const n = Math.max(0, Math.min(len, b.length - start));
    const out = new Uint8Array(n);
    if (cipher === 'mt') decryptMt(b, start, n, seed, out); else decryptLame(b, start, n, seed, out);
    return out;
  }

  function adler32(d) {
    let a = 1, c = 0;
    for (let i = 0; i < d.length;) {
      const n = Math.min(d.length - i, 3800);
      for (const e = i + n; i < e; i++) { a += d[i]; c += a; }
      a %= 65521; c %= 65521;
    }
    return ((c << 16) | a) >>> 0;
  }

  // ── Generations ─────────────────────────────────────────────────────────
  // The XOR constants of each field and the seeds of each keystream.
  const GEN = Object.freeze({
    EA06: Object.freeze({ id: 'EA06', cipher: 'lame', wide: true, file: 0x18EE, nameLen: 0xADBC, name: 0xB33F, pathLen: 0xF820, path: 0xF479, size: 0x87BC, crc: 0xA685, data: 0x2477, keySum: false,
      label: 'AutoIt 3.2.6 or later (EA06: Unicode, tokenised script)' }),
    EA05: Object.freeze({ id: 'EA05', cipher: 'mt', wide: false, file: 0x16FA, nameLen: 0x29BC, name: 0xA25E, pathLen: 0x29AC, path: 0xF25E, size: 0x45AA, crc: 0xC3D2, data: 0x22AF, keySum: true,
      label: 'AutoIt 3.2.0 to 3.2.5 (EA05: ANSI, script as source text)' }),
  });
  const genOf = (sub) => (sub === 'EA06' ? GEN.EA06 : (sub === 'EA05' || sub === 'EA04') ? GEN.EA05 : null);
  // "FILE" as each generation writes it.
  const FILE_ENC = Object.freeze({
    EA06: decrypt(Uint8Array.from([0x46, 0x49, 0x4C, 0x45]), 0, 4, GEN.EA06.file, 'lame'),
    EA05: decrypt(Uint8Array.from([0x46, 0x49, 0x4C, 0x45]), 0, 4, GEN.EA05.file, 'mt'),
  });
  const isFileAt = (b, o, g) => {
    if (o < 0 || o + 4 > b.length) return false;
    const enc = FILE_ENC[g.id];
    return b[o] === enc[0] && b[o + 1] === enc[1] && b[o + 2] === enc[2] && b[o + 3] === enc[3];
  };

  const SCRIPT_NAMES = new Set(['>>>AUTOIT SCRIPT<<<', '>AUTOIT SCRIPT<', '>AUTOIT UNICODE SCRIPT<']);
  const NO_EXECUTE = '>>>AUTOIT NO CMDEXECUTE<<<';

  // ── Decompression ───────────────────────────────────────────────────────
  // Returns { data, magic, declared, produced, problem, limit }. The output
  // stops at `maxOut`; a stream that ends, or points back before its
  // start, is damaged. `count`: walk the stream without writing it (its
  // length and its damage, in time linear in the input).
  function decompress(src, maxOut, count) {
    const r = { data: null, magic: null, declared: 0, produced: 0, problem: null, limit: null };
    if (src.length < 8) { r.problem = 'the compressed data is shorter than its header'; return r; }
    r.magic = ascii(src, 0, 4);
    r.declared = u32be(src, 4);
    const literal = r.magic === 'EA06' ? 1 : (r.magic === 'EA05' || r.magic === 'EA04') ? 0 : -1;
    if (literal < 0) { r.problem = 'the data is compressed with a method Loupe does not know (header ' + printable(r.magic) + ')'; return r; }
    let n = r.declared;
    if (n > maxOut) { n = maxOut; r.limit = 'unpacks to ' + fmt(r.declared) + ' bytes; the first ' + fmt(maxOut) + ' were read'; }
    let p = 8, acc = 0, nb = 0, o = 0;
    // The output grows as it is written: a declared size is a claim, and
    // a few bytes of input claiming gigabytes must not allocate them.
    let out = count ? null : new Uint8Array(Math.min(n, Math.max(65536, src.length * 8)));
    const room = (k) => {
      if (o + k <= out.length) return;
      let size = out.length;
      while (size < o + k) size = Math.min(n, size * 2);
      const next = new Uint8Array(size);
      next.set(out.subarray(0, o));
      out = next;
    };
    const end = src.length;
    let eof = false;
    const bits = (k) => {
      while (nb < k) {
        if (p >= end) { eof = true; return 0; }
        acc = ((acc << 8) | src[p++]) >>> 0;
        nb += 8;
      }
      nb -= k;
      return (acc >>> nb) & ((1 << k) - 1);
    };
    let tick = 0;
    while (o < n) {
      if (++tick === 0x40000) { tick = 0; poll(); }
      const flag = bits(1);
      if (eof) break;
      if (flag === literal) {
        const v = bits(8);
        if (eof) break;
        if (!count) { room(1); out[o] = v; }
        o++;
        continue;
      }
      const dist = bits(15);
      let len = bits(2), add = 0;
      if (len === 3) {
        add = 3; len = bits(3);
        if (len === 7) {
          add = 10; len = bits(5);
          if (len === 31) {
            add = 41; len = bits(8);
            if (len === 255) {
              add = 296;
              for (;;) { len = bits(8); if (eof || len !== 255) break; add += 255; }
            }
          }
        }
      }
      if (eof) break;
      len += 3 + add;
      if (dist === 0 || dist > o) {
        r.problem = 'the compressed data points ' + dist + ' bytes back from byte ' + fmt(o) + ' of its output, before its start';
        r.produced = o;
        r.data = count ? null : out.subarray(0, o);
        return r;
      }
      const m = Math.min(len, n - o);
      if (count) { o += m; continue; }
      room(m);
      for (let i = 0; i < m; i++, o++) out[o] = out[o - dist];
    }
    if (o < n) r.problem = 'the compressed data ends after ' + fmt(o) + ' of the ' + fmt(r.declared) + ' bytes it unpacks to';
    r.produced = o;
    r.data = count ? null : out.subarray(0, o);
    return r;
  }

  // ── Detokenising (EA06) ─────────────────────────────────────────────────
  const KEYWORDS = 'And ByRef Case Const ContinueCase ContinueLoop Default Dim Do Else ElseIf EndFunc EndIf EndSelect EndSwitch EndWith Enum Exit ExitLoop False For Func Global If In Local Next Not Null Or ReDim Return Select Static Step Switch Then To True Until Volatile WEnd While With';
  const BUILTINS = `Abs ACos AdlibRegister AdlibUnRegister Asc AscW ASin Assign ATan AutoItSetOption AutoItWinGetTitle AutoItWinSetTitle Beep Binary BinaryLen BinaryMid BinaryToString BitAND BitNOT BitOR BitRotate BitShift BitXOR BlockInput Break Call CDTray Ceiling Chr ChrW ClipGet ClipPut ConsoleRead ConsoleWrite ConsoleWriteError ControlClick ControlCommand ControlDisable ControlEnable ControlFocus ControlGetFocus ControlGetHandle ControlGetPos ControlGetText ControlHide ControlListView ControlMove ControlSend ControlSetText ControlShow ControlTreeView Cos Dec DirCopy DirCreate DirGetSize DirMove DirRemove DllCall DllCallAddress DllCallbackFree DllCallbackGetPtr DllCallbackRegister DllClose DllOpen DllStructCreate DllStructGetData DllStructGetPtr DllStructGetSize DllStructSetData DriveGetDrive DriveGetFileSystem DriveGetLabel DriveGetSerial DriveGetType DriveMapAdd DriveMapDel DriveMapGet DriveSetLabel DriveSpaceFree DriveSpaceTotal DriveStatus EnvGet EnvSet EnvUpdate Eval Execute Exp FileChangeDir FileClose FileCopy FileCreateNTFSLink FileCreateShortcut FileDelete FileExists FileFindFirstFile FileFindNextFile FileFlush FileGetAttrib FileGetEncoding FileGetLongName FileGetPos FileGetShortcut FileGetShortName FileGetSize FileGetTime FileGetVersion FileInstall FileMove FileOpen FileOpenDialog FileRead FileReadLine FileReadToArray FileRecycle FileRecycleEmpty FileSaveDialog FileSelectFolder FileSetAttrib FileSetEnd FileSetPos FileSetTime FileWrite FileWriteLine Floor FtpSetProxy FuncName GUICreate GUICtrlCreateAvi GUICtrlCreateButton GUICtrlCreateCheckbox GUICtrlCreateCombo GUICtrlCreateContextMenu GUICtrlCreateDate GUICtrlCreateDummy GUICtrlCreateEdit GUICtrlCreateGraphic GUICtrlCreateGroup GUICtrlCreateIcon GUICtrlCreateInput GUICtrlCreateLabel GUICtrlCreateList GUICtrlCreateListView GUICtrlCreateListViewItem GUICtrlCreateMenu GUICtrlCreateMenuItem GUICtrlCreateMonthCal GUICtrlCreateObj GUICtrlCreatePic GUICtrlCreateProgress GUICtrlCreateRadio GUICtrlCreateSlider GUICtrlCreateTab GUICtrlCreateTabItem GUICtrlCreateTreeView GUICtrlCreateTreeViewItem GUICtrlCreateUpdown GUICtrlDelete GUICtrlGetHandle GUICtrlGetState GUICtrlRead GUICtrlRecvMsg GUICtrlRegisterListViewSort GUICtrlSendMsg GUICtrlSendToDummy GUICtrlSetBkColor GUICtrlSetColor GUICtrlSetCursor GUICtrlSetData GUICtrlSetDefBkColor GUICtrlSetDefColor GUICtrlSetFont GUICtrlSetGraphic GUICtrlSetImage GUICtrlSetLimit GUICtrlSetOnEvent GUICtrlSetPos GUICtrlSetResizing GUICtrlSetState GUICtrlSetStyle GUICtrlSetTip GUIDelete GUIGetCursorInfo GUIGetMsg GUIGetStyle GUIRegisterMsg GUISetAccelerators GUISetBkColor GUISetCoord GUISetCursor GUISetFont GUISetHelp GUISetIcon GUISetOnEvent GUISetState GUISetStyle GUIStartGroup GUISwitch Hex HotKeySet HttpSetProxy HttpSetUserAgent HWnd InetClose InetGet InetGetInfo InetGetSize InetRead IniDelete IniRead IniReadSection IniReadSectionNames IniRenameSection IniWrite IniWriteSection InputBox Int IsAdmin IsArray IsBinary IsBool IsDeclared IsDllStruct IsFloat IsFunc IsHWnd IsInt IsKeyword IsMap IsNumber IsObj IsPtr IsString Log MapAppend MapExists MapKeys MapRemove MemGetStats Mod MouseClick MouseClickDrag MouseDown MouseGetCursor MouseGetPos MouseMove MouseUp MouseWheel MsgBox Number ObjCreate ObjCreateInterface ObjEvent ObjGet ObjName OnAutoItExitRegister OnAutoItExitUnRegister Opt Ping PixelChecksum PixelGetColor PixelSearch ProcessClose ProcessExists ProcessGetStats ProcessList ProcessSetPriority ProcessWait ProcessWaitClose ProgressOff ProgressOn ProgressSet Ptr Random RegDelete RegEnumKey RegEnumVal RegRead RegWrite Round Run RunAs RunAsWait RunWait Send SendKeepActive SetError SetExtended ShellExecute ShellExecuteWait Shutdown Sin Sleep SoundPlay SoundSetWaveVolume SplashImageOn SplashOff SplashTextOn Sqrt SRandom StatusbarGetText StderrRead StdinWrite StdioClose StdoutRead String StringAddCR StringCompare StringFormat StringFromASCIIArray StringInStr StringIsAlNum StringIsAlpha StringIsASCII StringIsDigit StringIsFloat StringIsInt StringIsLower StringIsSpace StringIsUpper StringIsXDigit StringLeft StringLen StringLower StringMid StringRegExp StringRegExpReplace StringReplace StringReverse StringRight StringSplit StringStripCR StringStripWS StringToASCIIArray StringToBinary StringTrimLeft StringTrimRight StringUpper Tan TCPAccept TCPCloseSocket TCPConnect TCPListen TCPNameToIP TCPRecv TCPSend TCPShutdown TCPStartup TimerDiff TimerInit ToolTip TrayCreateItem TrayCreateMenu TrayGetMsg TrayItemDelete TrayItemGetHandle TrayItemGetState TrayItemGetText TrayItemSetOnEvent TrayItemSetState TrayItemSetText TraySetClick TraySetIcon TraySetOnEvent TraySetPauseIcon TraySetState TraySetToolTip TrayTip UBound UDPBind UDPCloseSocket UDPOpen UDPRecv UDPSend UDPShutdown UDPStartup VarGetType WinActivate WinActive WinClose WinExists WinFlash WinGetCaretPos WinGetClassList WinGetClientSize WinGetHandle WinGetPos WinGetProcess WinGetState WinGetText WinGetTitle WinKill WinList WinMenuSelectItem WinMinimizeAll WinMinimizeAllUndo WinMove WinSetOnTop WinSetState WinSetTitle WinSetTrans WinWait WinWaitActive WinWaitClose WinWaitNotActive`;
  const MACROS = 'AppDataCommonDir AppDataDir AutoItExe AutoItPID AutoItVersion AutoItX64 COM_EventObj CommonFilesDir Compiled ComputerName ComSpec CPUArch CR CRLF DesktopCommonDir DesktopDepth DesktopDir DesktopHeight DesktopRefresh DesktopWidth DocumentsCommonDir error exitCode exitMethod extended FavoritesCommonDir FavoritesDir GUI_CtrlHandle GUI_CtrlId GUI_DragFile GUI_DragId GUI_DropId GUI_WinHandle HomeDrive HomePath HomeShare HotKeyPressed HOUR IPAddress1 IPAddress2 IPAddress3 IPAddress4 KBLayout LF LocalAppDataDir LogonDNSDomain LogonDomain LogonServer MDAY MIN MON MSEC MUILang MyDocumentsDir NumParams OSArch OSBuild OSLang OSServicePack OSType OSVersion ProgramFilesDir ProgramsCommonDir ProgramsDir ScriptDir ScriptFullPath ScriptLineNumber ScriptName SEC StartMenuCommonDir StartMenuDir StartupCommonDir StartupDir SW_DISABLE SW_ENABLE SW_HIDE SW_LOCK SW_MAXIMIZE SW_MINIMIZE SW_RESTORE SW_SHOW SW_SHOWDEFAULT SW_SHOWMAXIMIZED SW_SHOWMINIMIZED SW_SHOWMINNOACTIVE SW_SHOWNA SW_SHOWNOACTIVATE SW_SHOWNORMAL SW_UNLOCK SystemDir TAB TempDir TRAY_ID TrayIconFlashing TrayIconVisible UserName UserProfileDir WDAY WindowsDir WorkingDir YDAY YEAR';
  const caseMap = (list) => { const m = new Map(); for (const w of list.trim().split(/\s+/)) m.set(w.toUpperCase(), w); return m; };
  const KW = caseMap(KEYWORDS), FN = caseMap(BUILTINS), MAC = caseMap(MACROS);

  // Operators, one shared token each (a token is never changed in place).
  const OPS = Object.freeze({
    0x40: ',', 0x41: '=', 0x42: '>', 0x43: '<', 0x44: '<>', 0x45: '>=', 0x46: '<=', 0x47: '(', 0x48: ')', 0x49: '+',
    0x4A: '-', 0x4B: '/', 0x4C: '*', 0x4D: '&', 0x4E: '[', 0x4F: ']', 0x50: '==', 0x51: '^', 0x52: '+=', 0x53: '-=',
    0x54: '/=', 0x55: '*=', 0x56: '&=', 0x57: '?', 0x58: ':',
  });
  const OP_TOK = (() => { const m = new Map(); for (const k of Object.keys(OPS)) m.set(+k, Object.freeze({ k: 'op', s: OPS[k] })); return m; })();
  const OPEN_BLOCK = new Set(['FUNC', 'WHILE', 'FOR', 'DO', 'WITH']);
  const CLOSE_BLOCK = new Set(['ENDFUNC', 'WEND', 'NEXT', 'UNTIL', 'ENDWITH', 'ENDIF']);
  // Keywords that are values: an operand before `+ -n`.
  const VALUE_KW = new Set(['TRUE', 'FALSE', 'DEFAULT', 'NULL']);

  // ── What source can say ─────────────────────────────────────────────────
  // A name in AutoIt source is letters, digits and underscores; a
  // directive is `#` and text on one line. UNSAFE: characters that end a
  // line, in AutoIt or in what reads the text (a regular expression's
  // `^` / `$` and `.` stop at U+2028 / U+2029; some readers split at VT,
  // FF, NEL and the separators U+001C-1E), NUL, characters that reorder
  // what is shown (bidi controls), and those that do not survive UTF-8
  // (a lone surrogate).
  // In a string only those are written as ChrW(n): other control
  // characters are data a literal holds as they are.
  const NAME_OK = /^[A-Za-z0-9_]+$/;
  // A function's name does not start with a digit (`123()` reads as a
  // number).
  const FUNC_OK = /^[A-Za-z_][A-Za-z0-9_]*$/;
  const UNSAFE = /[\x00\x0A-\x0D\x1C-\x1E\x85\u061C\u200E\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
  const UNSAFE_G = /[\x00\x0A-\x0D\x1C-\x1E\x85\u061C\u200E\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
  // A directive: `#` and printable text.
  const DIR_BAD = /[\x00-\x1F\x7F-\x9F\u061C\u200E\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF\uD800-\uDFFF]/;
  // A directive that opens or closes a comment block would hide the lines
  // between from a reader; the interpreter runs them.
  // Any directive that starts so is taken for one (`#cs-`, `#csX`).
  const COMMENT_DIR = /^#(?:cs|ce|comments?-?(?:start|end))/i;
  // A directive ending in ` _` reads as continued on the next line.
  const DIR_CONT = /[ \t]_$/;
  // `«…»`: not AutoIt. Inside, `\`, `«`, `»` and every unsafe character
  // as \u{…}, so the text has one reading and no line breaks.
  // A marked name shows its first MARK_MAX characters and its length.
  const MARK_G = /[\\«»\x00-\x1F\x7F-\x9F\u00AD\u061C\u200B-\u200F\u2060\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF\uD800-\uDFFF]/g;
  const MARK_MAX = 4096;
  const marked = (s) => '«' + s.slice(0, MARK_MAX).replace(MARK_G, c => '\\u{' + c.charCodeAt(0).toString(16).toUpperCase() + '}')
    + (s.length > MARK_MAX ? '… (' + fmt(s.length) + ' characters)' : '') + '»';

  const quoteStr = (s) => (s.includes('"') && !s.includes('\'') ? '\'' + s + '\'' : '"' + s.replace(/"/g, '""') + '"');
  // A string literal as source: as it is, or, when it holds characters a
  // literal cannot, the expression that has its value — the literal parts
  // joined by @CRLF / @CR / @LF / ChrW(n) — in parentheses. The expression
  // is built in pieces joined every few thousand (a string of millions of
  // control characters is not an array of millions of strings), and is
  // at most `max` characters: past them it ends in «…» and `cut` is set
  // (a literal too long, likewise: `("head" & «…»)`).
  // Returns { s, cut, escaped }.
  function strText(s, max) {
    const most = max || Infinity;
    const esc = UNSAFE.test(s);
    if (!esc && s.length + 2 <= most) {
      const q = quoteStr(s);
      if (q.length <= most) return { s: q, cut: false, escaped: false };
    }
    const done = [];
    let parts = [], len = 2, cut = false, last = 0, m, count = 0;
    const push = (x) => {
      parts.push(x);
      len += x.length + 3;
      count++;
      if (parts.length >= 4096) { done.push(parts.join(' & ')); parts = []; }
    };
    const add = (x) => { if (len + x.length + 3 > most - 6) { cut = true; return false; } push(x); return true; };
    // A literal piece: as much of its head as fits.
    const addLit = (x) => {
      if (len + x.length + 5 <= most - 6) return add(quoteStr(x));
      let take = Math.max(0, most - 6 - len - 5);
      while (take > 0) {
        const q = quoteStr(x.slice(0, take));
        if (len + q.length + 3 <= most - 6) { push(q); break; }
        take = take >> 1;
      }
      cut = true;
      return false;
    };
    UNSAFE_G.lastIndex = 0;
    let tick = 0;
    while (esc && (m = UNSAFE_G.exec(s)) !== null) {
      if (++tick === 0x10000) { tick = 0; poll(); }
      if (m.index > last && !addLit(s.slice(last, m.index))) break;
      const c = m[0].charCodeAt(0);
      let piece;
      if (c === 0x0D && s.charCodeAt(m.index + 1) === 0x0A) { piece = '@CRLF'; UNSAFE_G.lastIndex = m.index + 2; } else piece = c === 0x0D ? '@CR' : c === 0x0A ? '@LF' : 'ChrW(' + c + ')';
      if (!add(piece)) break;
      last = UNSAFE_G.lastIndex;
    }
    if (!cut && last < s.length) addLit(s.slice(last));
    if (cut) { parts.push('«…»'); count++; }
    if (parts.length) done.push(parts.join(' & '));
    const body = done.length === 1 ? done[0] : done.join(' & ');
    return { s: count === 1 ? body : '(' + body + ')', cut, escaped: esc };
  }
  // A double as source: what source cannot write is marked.
  function dblText(v) {
    if (Number.isNaN(v)) return { s: '«NaN»', bad: true };
    if (!Number.isFinite(v)) return { s: v > 0 ? '«+Infinity»' : '«-Infinity»', bad: true };
    if (Object.is(v, -0)) return { s: '-0.0', neg: true };
    let s = String(v);
    if (Number.isInteger(v) && !/e/i.test(s)) s += '.0';
    return { s, neg: v < 0 };
  }

  // Tokens as source text: `toks[0 .. upto)`, with `toks[upto]` and
  // `toks[upto + 1]` there to look ahead at. `st` carries the token before
  // and whether the line has text yet, so a long line is written in
  // pieces.
  function lineText(toks, upto, st) {
    const out = [];
    for (let i = 0; i < upto; i++) {
      const t = toks[i];
      const prev = st.prev;
      let s = t.s;
      // The compiler writes `x - 1` as `x + -1`, and `-1` alone as `+ -1`:
      // the sign goes back where the source had it — unless `^` follows,
      // which binds tighter than the sign (`x + (-2) ^ 2` is not
      // `x - 2 ^ 2`).
      if (t.k === 'op' && s === '+' && i + 1 < toks.length && toks[i + 1].k === 'num' && toks[i + 1].neg) {
        const pow = i + 2 < toks.length && toks[i + 2].k === 'op' && toks[i + 2].s === '^';
        const operand = prev && (prev.k === 'kw' ? VALUE_KW.has(prev.u) : (prev.k !== 'op' || prev.s === ')' || prev.s === ']'));
        if (!operand) continue;
        if (!pow) {
          const n = toks[i + 1];
          toks[i + 1] = { k: 'num', s: n.s.slice(1), neg: false };
          s = '-';
        }
      }
      // A negative number under `^`: in parentheses, so the sign is the
      // number's.
      if (t.k === 'num' && t.neg && i + 1 < toks.length && toks[i + 1].k === 'op' && toks[i + 1].s === '^') s = '(' + s + ')';
      let space = st.any;
      if (prev) {
        if (prev.k === 'op' && (prev.s === '(' || prev.s === '[')) space = false;
        if (t.k === 'op' && (s === ')' || s === ']' || s === ',')) space = false;
        if (t.k === 'op' && s === '(' && (prev.k === 'fn' || prev.k === 'ufn' || prev.k === 'prop' || prev.k === 'var')) space = false;
        if (t.k === 'op' && s === '[' && (prev.k === 'var' || prev.k === 'macro' || prev.k === 'prop' || (prev.k === 'op' && (prev.s === ']' || prev.s === ')')))) space = false;
        if (t.k === 'prop' && !t.bad) space = false;
      }
      // A marked property carries its dot inside the marks.
      if (t.k === 'prop' && !t.bad) s = '.' + s;
      out.push(space ? ' ' + s : s);
      st.prev = t;
      st.any = true;
    }
    // A flat string: thousands of `+=` pieces kept as a rope cost tens of
    // bytes each until something reads them.
    return out.join('');
  }

  const CU = new Uint16Array(8192);
  // The script's tokens as source text, and what it holds. `truncated`: the
  // data was cut at a cap, so a line cut short is a limit, not damage.
  // `opts.maxChars`: the text written, every character counted (the
  // indentation and the line breaks too).
  function detokenise(d, truncated, opts) {
    const res = {
      ok: false, text: '', lines: 0, declaredLines: 0, extraLines: 0, tokens: 0, functions: [], functionCount: 0, directives: [],
      calls: new Map(), anomalies: [], problems: [], limits: [], stringCount: 0,
    };
    // The values of the strings the text shows as expressions (line
    // breaks, control characters): given to the decoders and YARA as they
    // are, beside the text (`strings.txt`). At most `maxChars` characters.
    Object.defineProperty(res, 'strings', { value: [], enumerable: false, writable: true });
    if (d.length < 4) { res.problems.push('the tokenised script is shorter than its line count'); return res; }
    const maxListed = lim('AUTOIT_MAX_LISTED', 2_000);
    const maxChars = (opts && opts.maxChars) || maxInner();
    const maxLines = lim('AUTOIT_MAX_LINES', 4_000_000);
    const maxStr = lim('AUTOIT_MAX_STRING_CHARS', 1024 * 1024);
    let strLeft = maxChars, strCut = 0, strValuesCut = false;
    const declared = u32le(d, 0);
    res.declaredLines = declared;
    const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
    // The text: finished pieces, joined every few thousand (a line kept
    // as its own string costs more than its characters).
    const done = [];
    let chunk = [];
    let chars = 0, lines = 0, full = false;
    const put = (s) => {
      chunk.push(s);
      chars += s.length;
      if (chunk.length >= 4096) { done.push(chunk.join('')); chunk = []; }
      if (chars >= maxChars) full = true;
    };
    // Anomalies: tokens source cannot say, counted by kind.
    const odd = new Map();
    const anomaly = (kind, s) => {
      const a = odd.get(kind);
      if (a) a.n++; else odd.set(kind, { n: 1, sample: s.slice(0, 80) });
    };
    let p = 4, cur = [], depth = 0, tick = 0;
    const seenDir = new Set();
    // `cut`: the data ended inside a token (a script cut at a cap ends so).
    let bad = null, cut = false;
    // Past the lines the script declares: shown as comments.
    let extra = false;
    // The line being written: its first two tokens, where it is indented
    // to, and the state lineText carries.
    let line = null;
    const begin = () => {
      const first = cur[0] && cur[0].k === 'kw' ? cur[0].u : '';
      let at = depth;
      if (CLOSE_BLOCK.has(first)) { depth = Math.max(0, depth - 1); at = depth; } else if (first === 'ENDSWITCH' || first === 'ENDSELECT') { depth = Math.max(0, depth - 2); at = depth; } else if (first === 'ELSE' || first === 'ELSEIF' || first === 'CASE') at = Math.max(0, depth - 1);
      line = { first, second: cur[1] || null, st: { prev: null, any: false } };
      put((extra ? '; ' : '') + '\t'.repeat(Math.min(at, 32)));
    };
    const flush = () => {
      if (!line) begin();
      put(lineText(cur, cur.length - 2, line.st));
      cur = cur.slice(cur.length - 2);
    };
    const emit = () => {
      if (!cur.length && !line) { put(extra ? ';\n' : '\n'); lines++; return; }
      if (!line) begin();
      const endTok = cur.length ? cur[cur.length - 1] : null;
      // A name `_` ending a line reads as a line continuation.
      if (endTok && (endTok.k === 'ufn' || endTok.k === 'fn' || endTok.k === 'kw') && endTok.s === '_') {
        cur[cur.length - 1] = { k: endTok.k, s: marked('_'), u: '_' };
        anomaly('a name "_" that ends a line (it would read as a line continuation)', '_');
      }
      const last = endTok && endTok.k === 'kw' ? endTok.u : '';
      put(lineText(cur, cur.length, line.st) + '\n');
      lines++;
      const first = line.first;
      if (OPEN_BLOCK.has(first) || (first === 'IF' && last === 'THEN')) depth++;
      else if (first === 'SWITCH' || first === 'SELECT') depth += 2;
      if (!extra && first === 'FUNC' && line.second && line.second.k === 'ufn') {
        res.functionCount++;
        if (res.functions.length < maxListed) res.functions.push(line.second.s);
      }
      cur = [];
      line = null;
      lineToks = 0;
      lastTok = null;
    };
    const name = (k, s, u, ok) => { if (ok) return { k, s, u, raw: s }; anomaly(k === 'kw' ? 'keywords' : k === 'dir' ? 'directives' : 'names', s); return { k, s: marked(s), u, bad: true }; };
    // Tokens in an order source cannot write, which the text would show
    // as something else: a directive sharing its line with other tokens
    // (`#NoTrayIcon Run(...)` reads as one directive), a property after a
    // number or named by digits (`1` `.5` reads `1.5`), a number right
    // after an operand (`1` `-1` reads `1 - 1`). The token is marked.
    let lineToks = 0, lastTok = null;
    const seq = (t, sample) => { anomaly('token sequences', sample); return t; };
    const OPERAND = (t) => !!t && (t.k === 'num' || t.k === 'str' || t.k === 'var' || t.k === 'macro'
      || (t.k === 'op' && (t.s === ')' || t.s === ']')) || (t.k === 'kw' && VALUE_KW.has(t.u)));
    const push = (t) => {
      if (lineToks === 1 && cur.length === 1 && cur[0].k === 'dir' && !cur[0].bad) {
        cur[0] = seq({ k: 'dir', s: marked(cur[0].raw), u: cur[0].u, bad: true }, cur[0].raw + ' …');
      }
      if (t.k === 'dir' && lineToks > 0 && !t.bad) t = seq({ k: 'dir', s: marked(t.raw), u: t.u, bad: true }, '… ' + t.raw);
      else if (t.k === 'prop' && !t.bad && (/^[0-9]/.test(t.raw) || (lastTok && lastTok.k === 'num'))) t = seq({ k: 'prop', s: marked('.' + t.raw), u: t.u, bad: true }, (lastTok ? lastTok.s : '') + '.' + t.raw);
      else if (t.k === 'num' && OPERAND(lastTok)) t = seq({ k: 'num', s: marked(t.s), neg: false, bad: true }, lastTok.s + ' ' + t.s);
      cur.push(t);
      lineToks++;
      lastTok = t;
    };
    while (p < d.length && !full && lines < maxLines) {
      if (++tick === 0x10000) { tick = 0; poll(); }
      if (!extra && lines >= declared) {
        extra = true;
        put('; [Loupe] the script declares ' + fmt(declared) + ' line' + (declared === 1 ? '' : 's') + '; the data after them follows, as comments\n');
      }
      if (cur.length >= 4096) flush();
      const op = d[p++];
      res.tokens++;
      if (op === 0x7F) { emit(); if (extra) res.extraLines++; continue; }
      if (op === 0x05) {
        if (p + 4 > d.length) { bad = 'ends inside a number'; cut = true; break; }
        const v = dv.getInt32(p, true); p += 4;
        push({ k: 'num', s: String(v), neg: v < 0 });
      } else if (op === 0x10) {
        if (p + 8 > d.length) { bad = 'ends inside a number'; cut = true; break; }
        const v = dv.getBigInt64(p, true); p += 8;
        push({ k: 'num', s: v.toString(), neg: v < 0n });
      } else if (op === 0x20) {
        if (p + 8 > d.length) { bad = 'ends inside a number'; cut = true; break; }
        const n = dblText(dv.getFloat64(p, true)); p += 8;
        if (n.bad) anomaly('numbers', n.s);
        push({ k: 'num', s: n.s, neg: !!n.neg });
      } else if (op >= 0x30 && op <= 0x37) {
        if (p + 4 > d.length) { bad = 'ends inside a name'; cut = true; break; }
        const n = u32le(d, p); p += 4;
        if (n > (d.length - p) / 2) { bad = 'a name or string claims ' + fmt(n) + ' characters, more than the script has left'; cut = true; break; }
        const k = n & 0xFFFF;
        let s = '';
        if (n <= 32) {
          // Most names are short: no array for them.
          for (let i = 0; i < n; i++, p += 2) s += String.fromCharCode((d[p] | (d[p + 1] << 8)) ^ k);
        } else {
          // In pieces through one small buffer: no copy of the whole.
          for (let i = 0; i < n; i += 8192) {
            const len = Math.min(8192, n - i);
            for (let j = 0; j < len; j++, p += 2) CU[j] = (d[p] | (d[p + 1] << 8)) ^ k;
            s += String.fromCharCode.apply(null, CU.subarray(0, len));
          }
        }
        // Never more than the characters left to write.
        const room = maxChars > chars ? maxChars - chars : 0;
        if (op === 0x36) {
          // A string: written as a literal or as the expression of its
          // value, at most AUTOIT_MAX_STRING_CHARS characters. One the
          // text cannot show as it is (escaped, or cut) has its value
          // given beside the text (`strings.txt`), as it is.
          const most = Math.min(room, maxStr);
          const r = strText(s.length > most ? s.slice(0, most) : s, most);
          const cutHere = s.length > most || r.cut;
          if (r.escaped || cutHere) {
            res.stringCount++;
            if (strLeft > 0) {
              const v = s.length > strLeft ? s.slice(0, strLeft) : s;
              if (v.length < s.length) strValuesCut = true;
              res.strings.push(v);
              strLeft -= v.length + 2;
            } else strValuesCut = true;
          }
          if (cutHere) { if (most === room) full = true; else strCut++; }
          push({ k: 'str', s: r.s, u: '' });
          continue;
        }
        if (s.length > room) { s = s.slice(0, room); full = true; }
        const u = s.toUpperCase();
        if (op === 0x30) push(name('kw', KW.get(u) || s, u, KW.has(u)));
        else if (op === 0x31) {
          const fn = FN.get(u) || s;
          const t = name('fn', fn, u, FUNC_OK.test(s) && !KW.has(u));
          push(t);
          if (!extra && (res.calls.has(t.s) || res.calls.size < maxListed)) res.calls.set(t.s, (res.calls.get(t.s) || 0) + 1);
        } else if (op === 0x32) { const t = name('macro', MAC.get(u) || s, u, NAME_OK.test(s)); t.s = '@' + t.s; push(t); }
        else if (op === 0x33) { const t = name('var', s, u, NAME_OK.test(s)); t.s = '$' + t.s; push(t); }
        else if (op === 0x34) push(name('ufn', s, u, FUNC_OK.test(s) && !KW.has(u)));
        else if (op === 0x35) push(name('prop', s, u, NAME_OK.test(s)));
        else {
          const t = name('dir', s, u, s[0] === '#' && !DIR_BAD.test(s) && !COMMENT_DIR.test(s) && !DIR_CONT.test(s));
          push(t);
          const key = t.s.slice(0, 300);
          if (!extra && !seenDir.has(key) && res.directives.length < maxListed) { seenDir.add(key); res.directives.push(key); }
        }
      } else if (OP_TOK.has(op)) {
        push(OP_TOK.get(op));
      } else {
        bad = 'an unknown token 0x' + op.toString(16).padStart(2, '0') + ' at byte ' + fmt(p - 1);
        break;
      }
    }
    const badLine = lines + 1;
    if ((cur.length || line) && !full) { emit(); if (extra) res.extraLines++; }
    if (chunk.length) done.push(chunk.join(''));
    res.text = done.length === 1 ? done[0] : done.join('');
    // The last piece may pass the cap: the text ends at the last whole
    // line within it, or, a single line longer than the cap, at the cap.
    if (res.text.length > maxChars) {
      const k = res.text.lastIndexOf('\n', maxChars - 1);
      res.text = res.text.slice(0, k >= 0 ? k + 1 : maxChars);
    }
    res.lines = Math.min(lines, declared);
    const stopped = full || lines >= maxLines;
    if (full) res.limits.push('the script\'s text was written to ' + fmt(maxChars) + ' characters, ' + fmt(res.lines) + ' of its ' + fmt(declared) + ' lines');
    else if (lines >= maxLines && p < d.length) res.limits.push('the script\'s text was written to ' + fmt(maxLines) + ' lines, the most Loupe writes');
    if (bad) {
      if (truncated && cut) res.limits.push('the script was read to its cap, ' + fmt(res.lines) + ' of its ' + fmt(declared) + ' lines');
      else res.problems.push('the tokenised script could not be read past line ' + fmt(badLine) + ' of ' + fmt(declared) + ': ' + bad);
    } else if (lines < declared && !stopped) {
      if (truncated) res.limits.push('the script was read to its cap, ' + fmt(res.lines) + ' of its ' + fmt(declared) + ' lines');
      else res.problems.push('the tokenised script ends after ' + fmt(lines) + ' of the ' + fmt(declared) + ' lines it declares');
    }
    if (extra) res.problems.push('data follows the ' + fmt(declared) + ' line' + (declared === 1 ? '' : 's') + ' the script declares (' + fmt(res.extraLines) + ' more line' + (res.extraLines === 1 ? '' : 's') + ' of tokens, shown after them as comments)');
    if (strCut) res.limits.push(fmt(strCut) + ' string' + (strCut === 1 ? '' : 's') + ' longer than ' + fmt(maxStr) + ' characters as written: the text shows the head of each, ending in «…» (their values are in the strings beside the script)');
    if (strValuesCut) res.limits.push('the strings beside the script hold their first ' + fmt(maxChars) + ' characters');
    for (const [kind, a] of odd) res.anomalies.push(fmt(a.n) + ' ' + (kind.startsWith('a name') ? kind : kind + ' source cannot write') + ' (e.g. ' + JSON.stringify(a.sample) + '), shown between « »');
    res.ok = lines > 0 && !res.problems.length;
    return res;
  }

  // Source text (EA05 / EA04): UTF-16 or UTF-8 with a byte order mark,
  // else UTF-8, else the Windows code page.
  function sourceText(d) {
    if (d.length >= 2 && d[0] === 0xFF && d[1] === 0xFE) return utf16.decode(d.subarray(2));
    if (d.length >= 3 && d[0] === 0xEF && d[1] === 0xBB && d[2] === 0xBF) return new TextDecoder('utf-8').decode(d.subarray(3));
    try { return utf8.decode(d); } catch (_) { return ansi.decode(d); } // loupe-allow:silent-catch — text that is not UTF-8 is the Windows code page
  }

  // ── The stub and its layout ─────────────────────────────────────────────
  // The interpreter's registry key, as UTF-16: in every AutoIt v3
  // interpreter and compiled-script stub.
  const INTERP_KEY = (() => {
    const t = 'Software\\AutoIt v3\\AutoIt';
    const o = new Uint8Array(t.length * 2);
    for (let i = 0; i < t.length; i++) o[i * 2] = t.charCodeAt(i);
    return o;
  })();
  function stubOf(b, pe) {
    const compiledStub = LoupeBytes.indexOf(b, 'compiled AutoIt script') >= 0;
    const interp = compiledStub || LoupeBytes.indexOf(b, INTERP_KEY) >= 0;
    const s = { compiledStub, interpreter: interp, arch: null, upx: false, console: false, compiledScript: null };
    if (pe) {
      const m = pe.coff && pe.coff.machine;
      s.arch = m === 0x8664 ? 'x64' : m === 0x14C ? 'x86' : m === 0xAA64 ? 'ARM64' : null;
      s.upx = Array.isArray(pe.sections) && pe.sections.some(x => /^UPX\d$/.test(String(x && x.name || '')));
      const sub = pe.optional && pe.optional.subsystem;
      s.console = sub === 3;
      const vi = pe.versionInfo || {};
      if (typeof vi.CompiledScript === 'string') s.compiledScript = vi.CompiledScript.slice(0, 200);
    }
    return s;
  }

  const RES_TYPE = Object.freeze({ 3: 'ICON', 6: 'STRING', 10: 'RCDATA', 16: 'VERSION', 23: 'HTML', 24: 'MANIFEST' });
  // A stretch of a place this short (after its zero padding) holds no
  // script: smaller than an entry's fields.
  const SLACK = 48;

  // Where a stub reads its script: the resources named SCRIPT (of any
  // type; the RCDATA one first: it is the one the stub reads), and the
  // overlay (past the image; without the Authenticode signature at its
  // end). `known`: the PE was parsed.
  function layoutOf(b, h) {
    const L = { known: !!(h && h.pe), scriptLeaves: [], overlay: null };
    if (!L.known) return L;
    const pe = h.pe;
    for (const leaf of (pe.resources && pe.resources.leaves) || []) {
      if (!leaf || !/^SCRIPT$/i.test(String(leaf.nameStr || ''))) continue;
      const at = leaf.fileOffset >>> 0, size = leaf.size >>> 0;
      const rcdata = !leaf.typeIsNamed && leaf.typeId === 10;
      const type = leaf.typeIsNamed ? String(leaf.typeName) : (RES_TYPE[leaf.typeId] || 'type ' + leaf.typeId);
      if (size > 0 && at < b.length) L.scriptLeaves.push({ at, end: Math.min(b.length, at + size), size, rcdata, type: type.slice(0, 64) });
    }
    // Stable: RCDATA first, then directory order.
    L.scriptLeaves = L.scriptLeaves.map((x, i) => [x, i]).sort((x, y) => (y[0].rcdata - x[0].rcdata) || (x[1] - y[1])).map(x => x[0]);
    const os = h.overlayStart > 0 ? h.overlayStart : 0;
    if (os && os < b.length) {
      let end = b.length;
      const cert = Array.isArray(pe.dataDirectories) ? pe.dataDirectories[4] : null;
      // The signature the header points at, if it is one (a
      // WIN_CERTIFICATE: its length, revision 1 or 2, type 1 to 4): a
      // header pointing at other bytes does not take them out of the
      // place.
      if (cert && cert.rva >= os && cert.size > 0 && cert.rva + cert.size >= end - 8 && cert.rva + 8 <= end) {
        const len = u32le(b, cert.rva), rev = b[cert.rva + 4] | (b[cert.rva + 5] << 8), type = b[cert.rva + 6] | (b[cert.rva + 7] << 8);
        if (len >= 8 && len <= cert.size && (rev === 0x0100 || rev === 0x0200) && type >= 1 && type <= 4) end = cert.rva;
      }
      let z = end;
      while (z > os && b[z - 1] === 0) { z--; if ((z & 0xFFFFF) === 0) poll(); }
      if (z - os >= SLACK) L.overlay = { at: os, end, size: end - os };
    }
    return L;
  }

  // Where the data sits: a resource, the overlay, inside the image.
  function whereOf(at, size, host) {
    if (!host || host.format !== 'pe') return { kind: host && host.format === 'a3x' ? 'file' : 'data', offset: at, size, label: host && host.format === 'a3x' ? (at ? 'the file, after ' + fmt(at) + ' bytes that are not part of it' : 'the whole file (a bare compiled script)') : 'at byte ' + fmt(at) };
    const pe = host.pe || {};
    const leaves = (pe.resources && pe.resources.leaves) || [];
    for (const L of leaves) {
      if (L && at >= L.fileOffset && at < L.fileOffset + L.size) {
        const type = L.typeIsNamed ? String(L.typeName) : (RES_TYPE[L.typeId] || 'type ' + L.typeId);
        const name = L.nameStr ? String(L.nameStr) : (L.nameId !== undefined && L.nameId !== null ? '#' + L.nameId : '?');
        return { kind: 'resource', offset: at, size, resourceType: type, resourceName: name, label: 'resource ' + type + ' / ' + name };
      }
    }
    if (host.overlayStart && at >= host.overlayStart) return { kind: 'overlay', offset: at, size, label: 'the overlay (appended after the image)' };
    return { kind: 'image', offset: at, size, label: 'inside the program image, at byte ' + fmt(at) };
  }

  // ── Locating the script ─────────────────────────────────────────────────
  // A budget for the keystream spent on entries' names and paths: `bytes`
  // decrypted of `max`; `cut` once it ran out.
  const budget = (max) => ({ bytes: 0, max, cut: false });

  // Every "AU3!EA0x" whose first entry starts with the encrypted "FILE".
  // The places the stub reads come first (`rank`), then the rest by
  // offset. Each header costs a compare.
  function locate(b, rank) {
    const max = lim('AUTOIT_MAX_CANDIDATES', 64);
    const st = { found: [], total: 0 };
    const needle = [0x41, 0x55, 0x33, 0x21, 0x45, 0x41, 0x30];         // "AU3!EA0"
    let k = -1, n = 0;
    for (;;) {
      k = LoupeBytes.indexOf(b, needle, k + 1);
      if (k < 0) break;
      if ((++n & 0xFFF) === 0) poll();
      const sub = ascii(b, k + 4, k + 8);
      const g = genOf(sub);
      if (!g) continue;
      const first = k + 8 + 16;
      if (!isFileAt(b, first, g)) continue;
      let sig = 'missing';
      if (k >= 16) sig = sigAt(b, k - 16) ? 'standard' : 'changed';
      keep(st, max, rank, { header: sig === 'missing' ? k : k - 16, marker: k, first, g, subtype: sub, sig, sigBytes: k >= 16 ? hex(b, k - 16, k) : null, keyAt: k + 8 });
    }
    return st;
  }
  function keep(st, max, rank, c) {
    st.total++;
    c.rank = rank(c.header);
    st.found.push(c);
    if (st.found.length > max * 2) st.found = order(st.found).slice(0, max);
  }
  const order = (list) => list.sort((x, y) => (x.rank - y.rank) || (x.first - y.first));

  // The encrypted "FILE" of an entry that reads, alone, in `[from, to)`:
  // a header whose magic a modified compiler changed. The two generations'
  // markers are tried in the order they come in the file (`first`: the
  // generation tried first where both start at one byte), so a flood of
  // one generation's markers cannot keep the other's from being tried
  // before it. Each place costs the entry's fields; the places tried and
  // the keystream spent on names are capped (`probe`, shared by every
  // search of the file), and `probe.cut` says the cap ended the search.
  // `skip`: the entries already read (their markers are not tried again).
  function deepSearch(b, from, to, st, rank, probe, first, skip) {
    const max = lim('AUTOIT_MAX_CANDIDATES', 64);
    const ids = first === 'EA05' || first === 'EA04' ? ['EA05', 'EA06'] : ['EA06', 'EA05'];
    const end = Math.min(b.length, to + 3);
    const next = ids.map(id => LoupeBytes.indexOf(b, FILE_ENC[id], from, end));
    for (;;) {
      let j = -1;
      for (let x = 0; x < 2; x++) if (next[x] >= 0 && (j < 0 || next[x] < next[j])) j = x;
      if (j < 0) return;
      const i = next[j];
      next[j] = LoupeBytes.indexOf(b, FILE_ENC[ids[j]], i + 1, end);
      if (skip && skip.has(i)) continue;
      if (probe.tried >= probe.max) { probe.cut = true; return; }
      if ((++probe.tried & 0xFF) === 0) poll();
      const g = GEN[ids[j]];
      const e = readEntry(b, i, g, { why: '' }, probe.names);
      if (probe.names.cut) { probe.cut = true; return; }
      if (!e) continue;
      keep(st, max, rank, { header: Math.max(0, i - 40), marker: Math.max(0, i - 24), first: i, g, subtype: null, sig: 'changed', sigBytes: i >= 40 ? hex(b, i - 40, i - 24) : null, keyAt: Math.max(0, i - 16), magicChanged: true });
    }
  }

  // One entry at `p`: its fields, or null with `why`. Its lengths and
  // sizes are checked before anything is decrypted; the names and paths
  // decrypted are charged to `names` (a budget), when given.
  function readEntry(b, p, g, out, names) {
    const maxName = lim('AUTOIT_MAX_NAME_CHARS', 4_096);
    const w = g.wide ? 2 : 1;
    if (!isFileAt(b, p, g)) return null;
    const at = (q) => 'the entry at byte ' + fmt(p) + ' ends inside its ' + q;
    let q = p + 4;
    if (q + 4 > b.length) { out.why = at('name length'); return null; }
    const nl = (u32le(b, q) ^ g.nameLen) >>> 0; q += 4;
    if (nl > maxName) { out.why = 'the entry at byte ' + fmt(p) + ' claims a name of ' + fmt(nl) + ' characters'; return null; }
    const nameAt = q;
    q += nl * w;
    if (q > b.length) { out.why = at('name'); return null; }
    if (q + 4 > b.length) { out.why = at('path length'); return null; }
    const pl = (u32le(b, q) ^ g.pathLen) >>> 0; q += 4;
    if (pl > maxName) { out.why = 'the entry at byte ' + fmt(p) + ' claims a path of ' + fmt(pl) + ' characters'; return null; }
    const pathAt = q;
    q += pl * w;
    if (q > b.length) { out.why = at('path'); return null; }
    if (q + 1 + 12 + 16 > b.length) { out.why = at('sizes and times'); return null; }
    if (names) {
      const cost = (nl + pl) * w;
      if (names.bytes + cost > names.max) { names.cut = true; out.why = 'the names and paths of the entries read reached ' + fmt(names.max) + ' bytes, the most Loupe decrypts'; return null; }
      names.bytes += cost;
    }
    const e = { at: p, kind: 'file', name: '', path: '', compressed: false, stored: 0, size: 0, crc: 0, crcOk: null, created: null, modified: null, offset: 0, bad: null };
    const nm = decrypt(b, nameAt, nl * w, g.name + nl, g.cipher);
    e.name = g.wide ? utf16.decode(nm) : ansi.decode(nm);
    const pa = decrypt(b, pathAt, pl * w, g.path + pl, g.cipher);
    e.path = g.wide ? utf16.decode(pa) : ansi.decode(pa);
    const cf = b[q]; q += 1;
    e.compressed = cf === 1;
    e.stored = (u32le(b, q) ^ g.size) >>> 0;
    e.size = (u32le(b, q + 4) ^ g.size) >>> 0;
    e.crc = (u32le(b, q + 8) ^ g.crc) >>> 0;
    q += 12;
    e.created = filetime(u32le(b, q), u32le(b, q + 4));
    e.modified = filetime(u32le(b, q + 8), u32le(b, q + 12));
    q += 16;
    e.offset = q;
    if (q + e.stored > b.length) {
      e.bad = 'its data (' + fmt(e.stored) + ' bytes at byte ' + fmt(q) + ') runs past the end of the file';
      e.next = b.length;
    } else e.next = q + e.stored;
    if (SCRIPT_NAMES.has(e.name)) e.kind = 'script';
    else if (e.name === NO_EXECUTE) e.kind = 'option';
    else if (/^>.*<$/.test(e.name)) e.kind = 'marker';
    return e;
  }

  // A FILETIME (high, low) as an ISO date, or null.
  function filetime(hi, lo) {
    if (!hi && !lo) return null;
    const ms = (hi * 4294967296 + lo) / 10000 - 11644473600000;
    if (!Number.isFinite(ms) || ms < -11644473600000 || ms > 32503680000000) return null;
    return new Date(Math.round(ms)).toISOString().replace('.000Z', 'Z');
  }

  // The bytes of an entry: decrypted, unpacked if it is compressed, at
  // most `maxOut` of them. Only the stored bytes those need are decrypted
  // (a literal is 9 bits of the stream, so `maxOut` bytes need at most
  // 9/8 of them); `whole`: all of it was, so its Adler-32 can be checked.
  function entryData(b, e, g, keySum, maxOut) {
    if (e.bad) return { data: null, problem: e.bad };
    const need = e.compressed ? Math.ceil(maxOut * 9 / 8) + 16 : maxOut;
    const take = Math.min(e.stored, need);
    const raw = decrypt(b, e.offset, take, (g.data + keySum) >>> 0, g.cipher);
    const whole = take === e.stored;
    if (!e.compressed) return { data: raw, raw, whole, produced: e.stored, limit: e.stored > maxOut ? 'stored ' + fmt(e.stored) + ' bytes; the first ' + fmt(maxOut) + ' were read' : null };
    const r = decompress(raw, maxOut);
    // A stream cut where Loupe stopped decrypting is the cap, not damage.
    const capped = !whole && r.problem && /ends after/.test(r.problem);
    return { data: r.data, raw, whole, produced: r.produced, problem: capped ? null : r.problem, limit: r.limit || (capped ? 'the first ' + fmt(r.produced) + ' bytes were read' : null), magic: r.magic, declared: r.declared };
  }

  // A script entry read: its text (not enumerable: it is a member's
  // bytes, not part of the model's JSON) and what it holds.
  function readScript(b, e, g, keySum, maxOut, maxChars, item) {
    const r = entryData(b, e, g, keySum, maxOut);
    if (r.whole) item.crcOk = adler32(r.raw) === e.crc;
    const sc = { entry: -1, kind: g.id === 'EA06' ? 'tokenised' : 'source', bytes: r.data ? r.data.length : 0, lines: 0, tokens: 0, ok: false, problems: [], limits: [], anomalies: [], notes: [] };
    if (r.problem) sc.problems.push(r.problem);
    if (r.limit) sc.limits.push('the script ' + r.limit);
    if (!r.whole) sc.limits.push('its Adler-32 was not checked (its stored data is past what Loupe decrypts)');
    if (r.declared && e.compressed && r.declared !== e.size) sc.notes.push('the script\'s entry says ' + fmt(e.size) + ' bytes unpacked, its compressed data ' + fmt(r.declared));
    let text = '';
    const facts = { functions: [], functionCount: 0, directives: [], calls: [] };
    if (r.data && r.data.length) {
      if (sc.kind === 'tokenised') {
        const t = detokenise(r.data, !!r.limit || !!r.problem || !r.whole, { maxChars });
        sc.lines = t.lines; sc.declaredLines = t.declaredLines; sc.tokens = t.tokens;
        if (t.extraLines) sc.extraLines = t.extraLines;
        if (t.stringCount) {
          sc.stringCount = t.stringCount;
          Object.defineProperty(sc, 'stringValues', { value: t.strings, enumerable: false, writable: true });
        }
        sc.problems.push(...t.problems); sc.limits.push(...t.limits); sc.anomalies.push(...t.anomalies);
        facts.functions = t.functions; facts.functionCount = t.functionCount; facts.directives = t.directives;
        facts.calls = Array.from(t.calls).sort((x, y) => (y[1] - x[1]) || (x[0] < y[0] ? -1 : 1));
        text = t.text;
      } else {
        text = sourceText(r.data);
        if (text.length > maxChars) {
          const cutAt = text.lastIndexOf('\n', maxChars);
          text = text.slice(0, cutAt > 0 ? cutAt + 1 : maxChars);
          sc.limits.push('the script\'s text was read to ' + fmt(text.length) + ' characters');
        }
        // An interpreter that reads the source as a C string stops at its
        // first NUL; the text after it is shown but may never run.
        const nul = text.indexOf('\u0000');
        if (nul >= 0) sc.anomalies.push('the source text holds a NUL character at character ' + fmt(nul) + ' (an interpreter reading it as a C string stops there)');
        // Characters other readers take for a line break, AutoIt not: the
        // lines a reader sees may not be the interpreter's.
        const odd = /[\u000B\u000C\u0085\u2028\u2029]/.exec(text);
        if (odd) sc.notes.push('the source text holds U+' + odd[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, '0') + ' at character ' + fmt(odd.index) + ', which some readers take for a line break and AutoIt does not');
        let lines = 0, at = 0;
        const maxListed = lim('AUTOIT_MAX_LISTED', 2_000);
        const dirs = new Set();
        // One line at a time, by position: no array of lines.
        while (at <= text.length) {
          if ((lines & 0xFFFF) === 0xFFFF) poll();
          let nl = text.indexOf('\n', at);
          let cr = text.indexOf('\r', at);
          if (nl < 0) nl = text.length;
          if (cr < 0 || cr > nl) cr = nl;
          const end = cr;
          lines++;
          let i = at;
          while (text.charCodeAt(i) === 0x20 || text.charCodeAt(i) === 0x09) i++;
          if (i < end) {
            const rest = text.slice(i, Math.min(end, i + 400));
            if (rest[0] === '#' && /^#[A-Za-z]/.test(rest)) { if (dirs.size < maxListed) dirs.add(rest.trim().slice(0, 300)); } else {
              const fm = /^Func[ \t]+([A-Za-z_]\w*)/i.exec(rest);
              if (fm) { facts.functionCount++; if (facts.functions.length < maxListed) facts.functions.push(fm[1]); }
            }
          }
          if (end >= text.length) break;
          at = end + (text.charCodeAt(end) === 0x0D && text.charCodeAt(end + 1) === 0x0A ? 2 : 1);
        }
        sc.lines = lines;
        facts.directives = Array.from(dirs);
      }
      if (!text && !sc.problems.length && !sc.limits.length) sc.problems.push('the script holds no lines');
      sc.ok = !!text && !sc.problems.length;
      if (item.crcOk === false) sc.problems.unshift('its stored data does not match its Adler-32 (0x' + e.crc.toString(16).padStart(8, '0') + ')');
    }
    if (!(r.data && r.data.length) && !sc.problems.length) sc.problems.push('the script is empty');
    Object.defineProperty(sc, 'text', { value: text, enumerable: false, writable: true });
    sc.chars = text.length;
    return { sc, facts, spent: r.raw ? r.raw.length : 0, unpacked: r.data ? r.data.length : 0 };
  }

  // The UTF-8 length of `s`, counted only when it could pass `max`.
  function utf8Length(s, max) {
    if (s.length * 3 <= max) return -1;
    let n = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      n += c < 0x80 ? 1 : c < 0x800 ? 2 : (c >= 0xD800 && c <= 0xDBFF) ? (i++, 4) : 3;
    }
    return n;
  }

  // ── Analysis ────────────────────────────────────────────────────────────
  // Every place a script can sit is accounted for, byte by byte: each
  // resource named SCRIPT (the RCDATA one is the one the stub reads), an
  // interpreter's overlay (past the signature), the whole `.a3x`. The
  // script data with headers is read first; then each stretch of a place
  // that no list read covers is searched for entries without a header,
  // and what is found is read like any script data. A stretch that stays
  // unexplained is said (medium), with its size and where it is: a decoy
  // that reads cannot hide the bytes beside it. Every list that reads is
  // listed (its scripts and its carried files are members); more than one
  // script is itself said (medium): the interpreter runs one, and which
  // one cannot be told from the file.
  function analyse(b, host) {
    if (!b || b.length < 48) return null;
    const h = host || {};
    const isPe = h.format === 'pe', isA3x = h.format === 'a3x';
    const stub = isPe ? stubOf(b, h.pe) : null;
    const interp = !!(stub && stub.interpreter);
    const layout = isPe ? layoutOf(b, h) : null;
    const maxGroups = lim('AUTOIT_MAX_SCRIPT_DATA', 16);
    // The resources named SCRIPT accounted for: as many as lists are read.
    const allLeaves = layout ? layout.scriptLeaves : [];
    const leaves = allLeaves.slice(0, maxGroups);
    const places = [];
    leaves.forEach((L, i) => places.push({ kind: 'resource', at: L.at, end: L.end, size: L.size, primary: i === 0,
      label: (i === 0 ? 'the SCRIPT resource' : 'another resource named SCRIPT') + ' (' + L.type + ', ' + fmt(L.size) + ' bytes at byte ' + fmt(L.at) + ')' }));
    const ov = layout && layout.overlay ? { kind: 'overlay', at: layout.overlay.at, end: layout.overlay.end, size: layout.overlay.size, primary: !leaves.length,
      label: 'the overlay (' + fmt(layout.overlay.size) + ' bytes appended at byte ' + fmt(layout.overlay.at) + ')' } : null;
    // The overlay is the script's place in an interpreter (older builds
    // append the script there); in another program only once script data
    // was read in its SCRIPT resource or its overlay (below).
    if (ov && interp) places.push(ov);
    if (isA3x) places.push({ kind: 'file', at: 0, end: b.length, size: b.length, primary: true, label: 'the file' });
    const placeOf = (at) => places.find(P => at >= P.at && at < P.end) || null;
    const rank = (at) => { const P = placeOf(at); return P ? (P.primary ? 0 : 1) : (ov && at >= ov.at) ? 1 : 2; };

    const st = locate(b, rank);
    // The search for entries without their header shares one budget.
    const probe = { tried: 0, max: lim('AUTOIT_MAX_PROBES', 65_536), cut: false, names: budget(lim('AUTOIT_MAX_NAME_BYTES', 16 * 1024 * 1024)) };
    const hinted = isA3x ? (a3xHeader(b) || {}).gen : null;
    // In the whole file when nothing has a header and the stub's strings,
    // or a .a3x's header, say it is AutoIt.
    const all = !st.total && (interp || isA3x);
    if (all) deepSearch(b, 0, b.length, st, rank, probe, hinted);

    const maxEntries = lim('AUTOIT_MAX_ENTRIES', 10_000);
    const names = budget(lim('AUTOIT_MAX_NAME_BYTES', 16 * 1024 * 1024));
    // Each list of entries read: where it starts and ends (`from`, `to`,
    // its trailer included), its candidate, its entries.
    const groups = [];
    let entriesLeft = maxEntries, more = false, groupsCut = false;
    // The entries read, by where each starts: a marker there is not a new
    // list (a list inside another's data is).
    const starts = new Set();
    const readFrom = (list) => {
      for (const cand of order(list.slice()).slice(0, lim('AUTOIT_MAX_CANDIDATES', 64))) {
        if (starts.has(cand.first)) continue;
        if (groups.length >= maxGroups) { groupsCut = true; break; }
        if (entriesLeft <= 0) { more = more || isFileAt(b, cand.first, cand.g); break; }
        const s = { why: '' };
        const es = [];
        let p = cand.first;
        while (p < b.length) {
          if ((es.length & 0xFF) === 0xFF) poll();
          if (es.length >= entriesLeft) { more = isFileAt(b, p, cand.g); break; }
          const e = readEntry(b, p, cand.g, s, names);
          if (!e) break;
          es.push(e);
          p = e.next;
          if (e.bad) break;
        }
        if (es.length) {
          const trailer = ascii(b, p, p + 8);
          const tr = /^AU3!EA0\d$/.test(trailer) ? trailer : null;
          entriesLeft -= es.length;
          for (const e of es) starts.add(e.at);
          groups.push({ cand, entries: es, end: p, from: Math.min(cand.header, cand.first), to: p + (tr ? 8 : 0), why: s.why, trailer: tr });
        }
        if (names.cut) break;
      }
    };
    readFrom(st.found);
    // The overlay of a program whose SCRIPT resource or overlay held
    // script data: a place too.
    if (ov && !interp && groups.some(G => rank(G.from) < 2 || G.from >= ov.at)) places.push(ov);

    // The stretches of a place no list covers, without the zero padding at
    // either end, of SLACK bytes or more.
    const stretches = (P) => {
      const cov = groups.map(G => [Math.max(P.at, G.from), Math.min(P.end, G.to)]).filter(x => x[1] > x[0]).sort((x, y) => x[0] - y[0]);
      const out = [];
      let at = P.at;
      for (const [x, y] of cov) { if (x > at) out.push([at, x]); at = Math.max(at, y); }
      if (at < P.end) out.push([at, P.end]);
      const kept = [];
      for (let [x, y] of out) {
        while (x < y && b[x] === 0) { x++; if ((x & 0xFFFFF) === 0) poll(); }
        while (y > x && b[y - 1] === 0) { y--; if ((y & 0xFFFFF) === 0) poll(); }
        if (y - x >= SLACK) kept.push([x, y]);
      }
      return kept;
    };
    // Then each place whole (the whole file when it was searched so), for
    // entries without a header that are not the entries read: in the
    // stretches no list covers, and inside a list's data (a script hidden
    // in a decoy's carried file).
    if (!names.cut && !probe.cut) {
      const st2 = { found: [], total: 0 };
      const regions = all ? [[0, b.length]] : places.map(P => [P.at, P.end]);
      for (const [x, y] of regions) {
        if (probe.cut) break;
        deepSearch(b, x, y, st2, rank, probe, hinted || (groups[0] && groups[0].cand.g.id), starts);
      }
      if (st2.found.length) readFrom(st2.found);
    }
    for (const G of groups) G.rank = rank(G.from);
    groups.sort((x, y) => (x.rank - y.rank) || (x.from - y.from));

    const m = {
      format: null, generation: null, host: h.format || null, where: null, signature: null, signatureBytes: null, subtype: null,
      keyMaterial: null, stub, entries: [], script: null, scripts: [], files: 0, options: [], directives: [], functions: [], functionCount: 0,
      calls: [], compiledPaths: [], anomalies: [], problems: [], limits: [], notes: [],
    };
    const searchCut = probe.cut ? ' (the search for entries whose header was changed stopped after ' + fmt(probe.tried) + ' places, its cap)' : '';
    const primary = places.find(P => P.primary) || null;
    if (!groups.length) {
      const sigInPlace = primary && primary.kind === 'resource' && sigAt(b, primary.at);
      if (!interp && !sigInPlace && !isA3x) return null;
      const failed = order(st.found.slice())[0];
      if (isA3x) m.problems.push('the file starts as a compiled AutoIt script' + (hinted ? ' (' + hinted + ')' : '') + ', but no entry of it reads (written by a modified compiler with changed keys, or damaged)' + searchCut);
      else if (failed) m.problems.push('an AutoIt script header was found at byte ' + fmt(failed.header) + ' but its entries do not read' + searchCut);
      else if (stub && stub.compiledStub) m.problems.push('the program is an AutoIt compiled-script stub, but no compiled script was found in it in a form Loupe reads (removed, or written by a modified compiler with changed keys or magic)' + (primary ? '; ' + primary.label + ' does not read as one' : '') + searchCut);
      else if (primary) m.problems.push((interp ? 'the AutoIt v3 interpreter with ' : 'a program with ') + primary.label + (sigInPlace ? ', which starts with the compiled-AutoIt signature,' : '') + ' that does not read as a compiled script (written by a modified compiler with changed keys, or damaged)' + searchCut);
      else if (!layout || !layout.known) m.limits.push('the AutoIt v3 interpreter; whether a compiled script is inside could not be checked (the program\'s resources and overlay were not read)');
      else m.notes.push('the AutoIt v3 interpreter, with no compiled script inside (no SCRIPT resource, nothing appended): it runs the scripts it is given');
      m.interpreterOnly = !!(interp && !stub.compiledStub && !primary && layout && layout.known);
      return m;
    }
    if (more) m.limits.push('the script data lists more than ' + fmt(maxEntries) + ' entries; the ones after the first ' + fmt(maxEntries) + ' were not read');
    if (allLeaves.length > leaves.length) m.limits.push(fmt(allLeaves.length) + ' resources are named SCRIPT; the first ' + fmt(leaves.length) + ' were accounted for');
    if (groupsCut) m.limits.push('the file holds more than ' + fmt(maxGroups) + ' lists of compiled script data; the first ' + fmt(maxGroups) + ' were read');
    const G0 = groups[0];
    const c = G0.cand, g = c.g;
    m.format = c.subtype || g.id;
    m.subtype = c.subtype;
    m.generation = c.subtype === 'EA04' ? 'AutoIt 3.0 / 3.1 (EA04, read as EA05)' : g.label;
    m.signature = c.sig;
    m.signatureBytes = c.sigBytes;
    if (c.magicChanged) {
      m.notes.push('the header\'s magic was changed (' + (c.sigBytes || '?') + ' then ' + printable(ascii(b, c.marker, c.marker + 8)) + '); the entries were found by their own marker');
      m.signature = 'changed';
    } else if (c.sig === 'changed') m.notes.push('the 16-byte signature before "AU3!" was changed (' + c.sigBytes + ' instead of ' + SIG_HEX + ')');
    m.keyMaterial = hex(b, c.keyAt, Math.min(b.length, c.keyAt + 16));
    // Each list's keys: the generation, and (EA05) the sum of its key
    // material.
    const crypt = groups.map(G => {
      let keySum = 0;
      if (G.cand.g.keySum) for (const x of b.subarray(G.cand.keyAt, Math.min(b.length, G.cand.keyAt + 16))) keySum += x;
      return { g: G.cand.g, keySum };
    });
    Object.defineProperty(m, '_crypt', { value: crypt, enumerable: false });
    const whereOfGroup = (G) => {
      const w = whereOf(G.cand.header, G.to - G.cand.header, h);
      w.trailer = G.trailer;
      return w;
    };
    m.where = whereOfGroup(G0);
    const many = groups.length > 1;
    const tagG = (i, x) => (many ? 'script data ' + (i + 1) + ': ' : '') + x;
    groups.forEach((G, i) => { if (G.why) (names.cut ? m.limits : m.problems).push(tagG(i, G.why)); });
    if (!G0.trailer && !G0.why && !more && !G0.entries.some(e => e.bad)) m.notes.push('no "AU3!' + g.id + '" marker after the last entry');
    if (many) {
      m.groups = groups.map(G => { const w = whereOfGroup(G); return { format: G.cand.subtype || G.cand.g.id, where: w.label, offset: w.offset, size: w.size, entries: G.entries.length, headerChanged: !!G.cand.magicChanged }; });
      m.notes.push('the file holds ' + fmt(groups.length) + ' lists of compiled script data: ' + m.groups.slice(0, 4).map(x => x.format + ' at byte ' + fmt(x.offset) + ' (' + x.where + ', ' + fmt(x.entries) + ' entr' + (x.entries === 1 ? 'y' : 'ies') + ')').join('; ') + (groups.length > 4 ? '; …' : ''));
    }
    // The places: what no list read in them.
    const unread = [];
    for (const P of places) {
      const list = stretches(P);
      const bytes = list.reduce((a, x) => a + x[1] - x[0], 0);
      const held = groups.some(G => G.from < P.end && G.to > P.at);
      if (P.primary && isPe && !held) {
        unread.push(P.label + ', where the stub reads its script, ' + (bytes ? 'was not read as a compiled script (' + fmt(bytes) + ' bytes)' : 'holds no compiled script') + '; the script read is ' + m.where.label);
      } else if (bytes) {
        unread.push(fmt(bytes) + ' bytes of ' + P.label + (P.primary && isPe ? ', where the stub reads its script,' : '') + ' were not read as compiled script data (at byte ' + list.slice(0, 3).map(x => fmt(x[0])).join(', ') + (list.length > 3 ? ', …' : '') + '): a script there written by a modified compiler with changed keys, or other data');
      }
    }
    if (unread.length) m.problems.push(unread.join('; ') + searchCut);
    else if (probe.cut) m.limits.push(searchCut.slice(2, -1));
    if (isA3x && c.header > 0 && c.header < SLACK) m.notes.push('the file starts with ' + fmt(c.header) + ' bytes before the script\'s header');
    // Headers elsewhere whose entries do not read: noted.
    const stray = order(st.found.slice()).filter(x => !starts.has(x.first) && !placeOf(x.header));
    if (stray.length) m.limits.push(fmt(stray.length) + (st.total > st.found.length ? ' or more' : '') + ' other AutoIt script header' + (stray.length === 1 ? ' is' : 's are') + ' in the file (at byte ' + stray.slice(0, 3).map(x => fmt(x.header)).join(', ') + (stray.length > 3 ? ', …' : '') + ') whose entries do not read');

    // Each entry: checked against its Adler-32 while the budget lasts; the
    // scripts read whole (to their caps, which they share).
    const maxScript = lim('AUTOIT_MAX_SCRIPT_BYTES', 32 * 1024 * 1024);
    const checkBudget = lim('AUTOIT_MAX_CHECK_BYTES', 64 * 1024 * 1024);
    const maxOut = maxInner();
    let spent = 0, unchecked = 0, scriptLeft = maxScript, charsLeft = maxOut;
    const damaged = [], big = [], sizeLies = [];
    groups.forEach((G, gi) => {
      const { g: gg, keySum } = crypt[gi];
      for (const e of G.entries) {
        poll();
        const item = {
          kind: e.kind, name: e.name, path: e.path, compressed: e.compressed, stored: e.stored, size: e.size,
          crc: e.crc, crcOk: null, created: e.created, modified: e.modified, offset: e.offset, bad: e.bad,
        };
        if (many) item.group = gi;
        m.entries.push(item);
        if (e.kind === 'option') { if (e.name === NO_EXECUTE && !m.options.length) m.options.push('the script refuses /AutoIt3ExecuteScript and /AutoIt3ExecuteLine (#NoAutoIt3Execute)'); continue; }
        if (e.kind === 'script') { if (e.path) m.compiledPaths.push(e.path); } else if (e.kind === 'file') {
          m.files++;
          if (e.path) m.compiledPaths.push(e.path);
        }
        if (e.bad) { m.problems.push((e.kind === 'script' ? 'the script' : 'the carried file ' + e.name.slice(0, 200)) + ': ' + e.bad); continue; }
        if (e.kind === 'script') {
          const nth = m.scripts.length + 1;
          if (scriptLeft <= 0 || charsLeft <= 0) { m.problems.push('script entry ' + nth + ' was not read: the scripts before it used the reader\'s caps'); continue; }
          const r = readScript(b, e, gg, keySum, Math.min(scriptLeft, maxScript), charsLeft, item);
          scriptLeft -= r.unpacked; charsLeft -= r.sc.chars; spent += r.spent;
          r.sc.entry = m.entries.length - 1;
          m.scripts.push(r.sc);
          if (nth === 1) {
            m.script = r.sc;
            Object.assign(m, { functions: r.facts.functions, functionCount: r.facts.functionCount, directives: r.facts.directives, calls: r.facts.calls });
          }
          // The contents scan analyses a file up to INNER_MAX_FILE_BYTES:
          // text past it is said, and its head is what is analysed.
          const bytes = utf8Length(r.sc.text, maxOut);
          if (bytes > maxOut) r.sc.limits.push('the script\'s text is ' + fmt(bytes) + ' bytes as UTF-8; the first ' + fmt(maxOut) + ' (whole lines) are analysed as the file inside');
          continue;
        }
        // A carried file: its checksum, and, compressed, its stream walked
        // without writing it (its real length and its damage), while the
        // budget lasts.
        if (spent + e.stored > checkBudget) { unchecked++; continue; }
        spent += e.stored;
        const raw = decrypt(b, e.offset, e.stored, (gg.data + keySum) >>> 0, gg.cipher);
        item.crcOk = adler32(raw) === e.crc;
        let real = e.stored;
        if (e.compressed) {
          const r = decompress(raw, 0xFFFFFFFF, true);
          real = r.produced;
          if (r.problem) { item.damage = r.problem; damaged.push(item); }
          else if (r.declared !== e.size) sizeLies.push(item);
        } else if (e.stored !== e.size) sizeLies.push(item);
        item.unpacked = real;
        item.checked = true;
        if (real > maxOut) big.push(item);
      }
    });
    if (unchecked) m.limits.push(fmt(unchecked) + ' carried files were not checked against their Adler-32 (the check reads ' + fmt(checkBudget) + ' bytes at most); they are still listed and read when opened');
    const names3 = (list) => list.slice(0, 3).map(x => x.name.slice(0, 120)).join(', ') + (list.length > 3 ? ', …' : '');
    const badCrc = m.entries.filter(x => x.crcOk === false && x.kind !== 'script');
    if (badCrc.length) m.problems.push(fmt(badCrc.length) + ' carried file' + (badCrc.length === 1 ? '' : 's') + ' do not match their Adler-32 (' + names3(badCrc) + '): damaged or changed after compiling');
    if (damaged.length) m.problems.push(fmt(damaged.length) + ' carried file' + (damaged.length === 1 ? '' : 's') + ' do not unpack in full (' + names3(damaged) + ': ' + damaged[0].damage + '); what they give is analysed');
    if (big.length) m.limits.push(fmt(big.length) + ' carried file' + (big.length === 1 ? '' : 's') + ' unpack to more than ' + fmt(maxOut) + ' bytes (' + big.slice(0, 3).map(x => x.name.slice(0, 120) + ': ' + fmt(x.unpacked)).join(', ') + '), more than the contents scan reads: not analysed here');
    if (sizeLies.length) m.notes.push(fmt(sizeLies.length) + ' carried file' + (sizeLies.length === 1 ? '\'s entry gives' : 's\' entries give') + ' a size that is not its data\'s (' + sizeLies.slice(0, 3).map(x => x.name.slice(0, 120) + ': says ' + fmt(x.size) + ', is ' + fmt(x.unpacked)).join(', ') + ')');
    // More than one script: the compiler writes one, and the interpreter
    // runs one; which one cannot be told from the file.
    const scriptEntries = m.entries.filter(x => x.kind === 'script').length;
    if (scriptEntries > 1) m.scriptCount = scriptEntries;
    for (const sc of m.scripts) m.notes.push(...sc.notes);
    for (const sc of m.scripts) m.anomalies.push(...sc.anomalies.map(x => (m.scripts.length > 1 ? 'script entry ' + (m.scripts.indexOf(sc) + 1) + ': ' : '') + x));
    if (!m.script && !m.entries.some(e => e.kind === 'script')) m.problems.push('no script entry: the compiled data holds ' + fmt(m.entries.length) + ' entr' + (m.entries.length === 1 ? 'y' : 'ies') + ' but none is the script');
    return m;
  }

  // A carried file's path inside the program: its FileInstall source path,
  // relative, with forward slashes and no `..`.
  const cleanPath = (s) => String(s || '').replace(/\\/g, '/').replace(/^[A-Za-z]:/, '').replace(/[\u0000-\u001F]+/g, '_')
    .split('/').filter(x => x && x !== '.' && x !== '..').join('/').slice(0, 400) || 'file';
  // The scripts' names inside the program, and the strings beside each;
  // a carried file is never given one of them.
  const scriptPath = (i) => (i === 0 ? 'script.au3' : 'script-' + (i + 1) + '.au3');
  const stringsPath = (i) => (i === 0 ? 'strings.txt' : 'strings-' + (i + 1) + '.txt');
  const RESERVED = /^(?:script(?:-\d+)?\.au3|strings(?:-\d+)?\.txt)$/i;

  // Text as UTF-8, whole lines up to what the contents scan reads: written
  // into a buffer of at most that size (no copy of the whole).
  function textBytes(text, maxOut) {
    const out = new Uint8Array(Math.min(maxOut, text.length * 3));
    const r = new TextEncoder().encodeInto(text, out);
    if (r.read >= text.length) return out.subarray(0, r.written);
    let k = r.written;
    while (k > 0 && out[k - 1] !== 0x0A) k--;
    return out.subarray(0, k || r.written);
  }

  // The values of a script's strings as UTF-8, one per block with a blank
  // line between, each written in place into one buffer of at most what
  // the contents scan reads (whole lines when it is cut).
  function stringBytes(values, maxOut) {
    let need = 0;
    for (const v of values) need += v.length * 3 + 2;
    const out = new Uint8Array(Math.min(maxOut, need));
    const enc = new TextEncoder();
    let w = 0, cut = false;
    for (const v of values) {
      const r = enc.encodeInto(v, out.subarray(w));
      w += r.written;
      if (r.read < v.length || w + 2 > out.length) { cut = r.read < v.length; break; }
      out[w++] = 0x0A; out[w++] = 0x0A;
    }
    if (!cut) return out.subarray(0, w);
    let k = w;
    while (k > 0 && out[k - 1] !== 0x0A) k--;
    return out.subarray(0, k || w);
  }

  // The members, in the order the contents scan reaches them: the first
  // script (`script.au3`, AutoIt source, `scriptKind: 'au3'`) and the
  // values of its strings that the text shows as expressions
  // (`strings.txt`, plain text: the decoders and YARA read them as they
  // are); then everything else — further scripts and their strings, the
  // files the script carries — programs and scripts first. A carried
  // file is read up to one byte past what the contents scan reads, so one
  // that is larger is said to be.
  function innerFiles(model, b) {
    if (!model || typeof InnerFiles === 'undefined' || !model.entries.length) return [];
    const max = lim('AUTOIT_MAX_MEMBERS', 2_000);
    const crypt = model._crypt || (() => {
      const g = genOf(model.format) || GEN.EA06;
      const keySum = g.keySum ? (model.keyMaterial || '').split(' ').filter(Boolean).reduce((s, x) => s + parseInt(x, 16), 0) : 0;
      return [{ g, keySum }];
    })();
    const maxOut = InnerFiles.maxBytes();
    const head = [];
    const rest = [];
    const code = new Set();
    let nScripts = 0;
    const byEntry = new Map((model.scripts || []).map(sc => [sc.entry, sc]));
    model.entries.forEach((e, i) => {
      if (e.kind === 'option') return;
      const { g, keySum } = crypt[e.group || 0] || crypt[0];
      if (e.kind === 'script') {
        const n = nScripts++;
        const to = n === 0 ? head : rest;
        const sc = byEntry.get(i);
        let entry;
        if (sc && sc.text) {
          const text = sc.text;
          entry = InnerFiles.entry(scriptPath(n), 0, () => textBytes(text, maxOut));
        } else entry = InnerFiles.unreadable(scriptPath(n), e.size);
        entry.scriptKind = 'au3';
        code.add(entry);
        to.push(entry);
        const values = sc && sc.stringValues;
        if (values && values.length) {
          const st = InnerFiles.entry(stringsPath(n), 0, () => stringBytes(values, maxOut));
          st.kind = 'text';
          code.add(st);
          to.push(st);
        }
        return;
      }
      let path = cleanPath(e.name);
      if (RESERVED.test(path.replace(/^.*\//, '')) && !path.includes('/')) path = 'carried/' + path;
      if (e.bad) { rest.push(InnerFiles.unreadable(path, e.size)); return; }
      const size = e.checked ? e.unpacked : e.size;
      rest.push(InnerFiles.entry(path, size, () => {
        const r = entryData(b, e, g, keySum, maxOut + 1);
        // Damage checked when the file was analysed is said there: what
        // unpacks is analysed. Damage found only now: not read.
        if (r.problem && !(e.checked && r.data && r.data.length)) return null;
        return r.data;
      }));
    });
    const ordered = head.concat(InnerFiles.codeFirst ? InnerFiles.codeFirst(rest, x => code.has(x)) : rest);
    if (ordered.length > max) {
      model.limits.push(fmt(ordered.length) + ' files; the first ' + fmt(max) + ' are listed for the contents scan');
      ordered.length = max;
    }
    const unique = InnerFiles.uniquePaths(ordered.map(e => e.path));
    ordered.forEach((e, i) => { e.path = unique[i]; });
    return ordered;
  }

  // Analyse, record what was found on `findings`, and list the members.
  function apply(findings, b, host) {
    const m = analyse(b, host);
    if (!m) return null;
    const md = findings.metadata || (findings.metadata = {});
    if (m.format) {
      md['AutoIt Script'] = m.generation + ', in ' + m.where.label;
      if (m.script) md['AutoIt Script Lines'] = fmt(m.script.lines);
      if (m.files) md['AutoIt Carried Files'] = fmt(m.files);
    } else if (m.interpreterOnly) md['AutoIt'] = 'AutoIt v3 interpreter (no compiled script inside)';
    const members = innerFiles(m, b);
    for (const e of members) e.source = 'autoit';
    if (members.length) findings._innerFiles = (Array.isArray(findings._innerFiles) ? findings._innerFiles : []).concat(members);
    const scs = m.scripts.length ? m.scripts : (m.script ? [m.script] : []);
    const tag = (sc, x) => (scs.length > 1 ? 'script entry ' + (scs.indexOf(sc) + 1) + ': ' : '') + x;
    const probs = m.problems.concat(...scs.map(sc => sc.problems.map(x => tag(sc, x))));
    if (probs.length) analysisIncomplete(findings, 'the compiled AutoIt script could not be read in full', probs.slice(0, 4).join('; '), 'medium');
    const limits = m.limits.concat(...scs.map(sc => sc.limits.map(x => tag(sc, x))));
    if (limits.length) analysisIncomplete(findings, 'the compiled AutoIt script was read only in part', limits.join('; '), 'info');
    // More than one script: the compiler writes one, the interpreter runs
    // one, and which one cannot be told from the file. Each is analysed.
    if (m.scriptCount > 1) {
      const what = 'Compiled AutoIt data holds more than one script';
      pushIOC(findings, {
        type: IOC.PATTERN, value: what, severity: 'medium', bucket: 'externalRefs',
        note: fmt(m.scriptCount) + ' script entries' + (m.groups ? ' in ' + fmt(m.groups.length) + ' lists of script data' : '') + '; the interpreter runs one, and which one cannot be told from the file: each is analysed (script.au3, script-2.au3 …)',
        _noDomainSibling: true,
      });
      escalateRisk(findings, 'medium', what);
    }
    // What the compiler does not write: the script was made or changed by
    // something else.
    if (m.anomalies.length) {
      const what = 'Compiled AutoIt script holds what the compiler does not write';
      pushIOC(findings, {
        type: IOC.PATTERN, value: what, severity: 'medium', bucket: 'externalRefs',
        note: m.anomalies.slice(0, 4).join('; ').slice(0, 600), _noDomainSibling: true,
      });
      escalateRisk(findings, 'medium', what);
    }
    findings.autoitInfo = m;
    return m;
  }

  // A bare compiled script (`.a3x`): its header and a first entry that
  // starts with the encrypted "FILE", within the first bytes of the file —
  // the signature may be changed, or the magic (then the signature must be
  // there), or a few bytes put before it; or the 16-byte signature alone
  // (its entries written with other keys: the analysis says they do not
  // read). A program (MZ) is not one.
  // Returns { at, gen, sig, magic } or null (`gen` null: not known).
  function a3xHeader(b) {
    if (!b || b.length < 48) return null;
    if (b[0] === 0x4D && b[1] === 0x5A) return null;
    const last = Math.min(b.length - 44, 512);
    let sigOnly = -1;
    for (let at = -16; at <= last; at++) {
      const k = at + 16;
      if (b[k] === 0x41 && b[k + 1] === 0x55 && b[k + 2] === 0x33 && b[k + 3] === 0x21) {
        const g = genOf(ascii(b, k + 4, k + 8));
        if (g && isFileAt(b, k + 24, g)) return { at: Math.max(0, at), gen: ascii(b, k + 4, k + 8), sig: at < 0 ? 'missing' : sigAt(b, at) ? 'standard' : 'changed', magic: 'standard' };
      }
      if (at >= 0 && sigAt(b, at)) {
        for (const id of ['EA06', 'EA05']) if (isFileAt(b, at + 40, GEN[id])) return { at, gen: id, sig: 'standard', magic: 'changed' };
        if (sigOnly < 0) sigOnly = at;
      }
    }
    if (sigOnly >= 0) {
      const magic = ascii(b, sigOnly + 16, sigOnly + 24);
      const g = /^AU3!/.test(magic) ? genOf(magic.slice(4)) : null;
      return { at: sigOnly, gen: g ? magic.slice(4) : null, sig: 'standard', magic: g ? 'standard' : 'changed', entries: false };
    }
    return null;
  }
  const isA3x = (b) => !!a3xHeader(b);

  return Object.freeze({ analyse, innerFiles, apply, isA3x, a3xHeader, decompress, detokenise, decrypt, adler32, SIG, GEN, FILE_ENC, strText });
})();

if (typeof window !== 'undefined') window.AutoItScript = AutoItScript;
