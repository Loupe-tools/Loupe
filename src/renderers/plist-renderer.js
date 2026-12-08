'use strict';
// ════════════════════════════════════════════════════════════════════════════
// plist-renderer.js — macOS Property List (.plist) parser and security analyser
// Supports both XML plist and binary plist (bplist00) formats.
// Depends on: constants.js (IOC, escHtml, fmtBytes)
// ════════════════════════════════════════════════════════════════════════════

class PlistRenderer {

  // ── Suspicious pattern definitions ──────────────────────────────────────
  static SUSPICIOUS_PATTERNS = [
    // Shell execution in ProgramArguments / Program
    { re: /\/bin\/(?:ba)?sh\b/i, label: 'Shell Interpreter in Program', desc: 'ProgramArguments invokes a shell interpreter — common in persistence malware', mitre: 'T1059.004', sev: 'high' },
    { re: /\/usr\/bin\/(?:python[23]?|perl|ruby)\b/i, label: 'Scripting Language Interpreter', desc: 'ProgramArguments uses a scripting language interpreter', mitre: 'T1059', sev: 'medium' },
    { re: /\/usr\/bin\/osascript\b/i, label: 'osascript Execution', desc: 'ProgramArguments invokes osascript — can execute AppleScript/JXA payloads', mitre: 'T1059.002', sev: 'high' },
    { re: /\/usr\/bin\/(?:curl|wget)\b/i, label: 'Download Utility in Program', desc: 'ProgramArguments uses curl/wget — potential payload download', mitre: 'T1105', sev: 'high' },
    { re: /\/usr\/bin\/(?:nc|ncat|netcat)\b/i, label: 'Netcat in Program', desc: 'ProgramArguments uses netcat — potential reverse shell or data exfiltration', mitre: 'T1095', sev: 'critical' },
    { re: /(?:\/tmp\/|\/var\/tmp\/|\/Users\/Shared\/)/i, label: 'User-Writable Path Reference', desc: 'References to temporary or world-writable directories — common malware staging area', mitre: 'T1074.001', sev: 'medium' },
    { re: /(?:LaunchAgents|LaunchDaemons)\/\./i, label: 'Hidden LaunchAgent/Daemon Path', desc: 'Path references a dot-prefixed (hidden) file in LaunchAgents/LaunchDaemons', mitre: 'T1543.004', sev: 'high' },
    { re: /base64/i, label: 'Base64 Reference', desc: 'References to base64 encoding/decoding — potential obfuscation', mitre: 'T1140', sev: 'medium' },
    { re: /chmod\s+[+0-7]*x/i, label: 'chmod Executable', desc: 'Makes a file executable — potential payload staging', mitre: 'T1222.002', sev: 'medium' },
    { re: /(?:open\s+-a|\/Applications\/.{0,1024}\.app)/i, label: 'Application Launch', desc: 'Launches an application — could be used for execution or masquerading', mitre: 'T1204.002', sev: 'low' },
    { re: /(?:defaults\s+write|PlistBuddy)/i, label: 'Plist Modification Command', desc: 'Modifies property lists via command line — potential persistence or config manipulation', mitre: 'T1647', sev: 'medium' },
    { re: /(?:security\s+(?:add-trusted-cert|delete-certificate|authorizationdb))/i, label: 'Certificate/Auth Manipulation', desc: 'Manipulates system certificates or authorization database', mitre: 'T1553.004', sev: 'high' },
    { re: /(?:pkill|killall|kill\s+-9)/i, label: 'Process Termination', desc: 'Kills processes — could disable security tools', mitre: 'T1489', sev: 'medium' },
    { re: /(?:networksetup|scutil|ifconfig).{0,1024}(?:proxy|dns)/i, label: 'Network Configuration Change', desc: 'Modifies network settings — potential traffic interception', mitre: 'T1090', sev: 'high' },
  ];

  // ── Security-relevant plist keys ────────────────────────────────────────
  static PERSISTENCE_KEYS = new Set([
    'ProgramArguments', 'Program', 'RunAtLoad', 'KeepAlive', 'StartInterval',
    'StartCalendarInterval', 'WatchPaths', 'QueueDirectories', 'OnDemand',
    'LaunchOnlyOnce', 'AbandonProcessGroup', 'ThrottleInterval',
  ]);

  static IDENTITY_KEYS = new Set([
    'Label', 'BundleIdentifier', 'CFBundleIdentifier', 'CFBundleName',
    'CFBundleDisplayName', 'CFBundleExecutable',
  ]);

  static ENVIRONMENT_KEYS = new Set([
    'EnvironmentVariables', 'PATH', 'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH', 'DYLD_FRAMEWORK_PATH',
  ]);

  static URL_SCHEME_KEYS = new Set([
    'CFBundleURLTypes', 'CFBundleURLSchemes', 'CFBundleURLName',
  ]);

  static TCC_KEYS = new Set([
    'NSAppleEventsUsageDescription', 'NSCameraUsageDescription',
    'NSMicrophoneUsageDescription', 'NSScreenCaptureUsageDescription',
    'NSAccessibilityUsageDescription', 'NSSystemAdministrationUsageDescription',
    'kTCCServiceAccessibility', 'kTCCServiceScreenCapture',
    'kTCCServiceMicrophone', 'kTCCServiceCamera',
    'com.apple.security.automation.apple-events',
  ]);

  // ══════════════════════════════════════════════════════════════════════════
  //  Helpers
  // ══════════════════════════════════════════════════════════════════════════
  static _esc(s) { return typeof escHtml === 'function' ? escHtml(String(s)) : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  static _fmtBytes(n) { return typeof fmtBytes === 'function' ? fmtBytes(n) : n + ' bytes'; }

  // ══════════════════════════════════════════════════════════════════════════
  //  Format Detection
  // ══════════════════════════════════════════════════════════════════════════

  /** Detect whether buffer is XML plist, binary plist, or unknown */
  static detectFormat(bytes) {
    // Binary plist: starts with "bplist"
    if (bytes.length >= 8 &&
        bytes[0] === 0x62 && bytes[1] === 0x70 && bytes[2] === 0x6C &&
        bytes[3] === 0x69 && bytes[4] === 0x73 && bytes[5] === 0x74) {
      const ver = String.fromCharCode(bytes[6], bytes[7]);
      return { type: 'binary', version: ver };
    }
    // XML plist: check for <?xml or <!DOCTYPE plist or <plist
    const head = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, Math.min(512, bytes.length)));
    if (/<plist[\s>]/i.test(head) || /<!DOCTYPE\s+plist/i.test(head)) {
      return { type: 'xml', version: '' };
    }
    // Try UTF-16
    if (bytes.length >= 4 && ((bytes[0] === 0xFF && bytes[1] === 0xFE) || (bytes[0] === 0xFE && bytes[1] === 0xFF))) {
      const encoding = bytes[0] === 0xFF ? 'utf-16le' : 'utf-16be';
      const head16 = new TextDecoder(encoding, { fatal: false }).decode(bytes.subarray(0, Math.min(1024, bytes.length)));
      if (/<plist[\s>]/i.test(head16) || /<!DOCTYPE\s+plist/i.test(head16)) {
        return { type: 'xml', version: '', encoding };
      }
    }
    return { type: 'unknown', version: '' };
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  XML Plist Parser
  // ══════════════════════════════════════════════════════════════════════════

  /** Parse an XML plist from string, returns a JS value */
  _parseXmlPlist(text) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(text, 'application/xml');
    const err = doc.querySelector('parsererror');
    if (err) throw new Error('XML parse error: ' + err.textContent.substring(0, 200));
    const plistEl = doc.querySelector('plist');
    if (!plistEl) throw new Error('No <plist> root element found');
    // The first child element of <plist> is the root value
    for (const child of plistEl.children) {
      return this._parseXmlNode(child, 0);
    }
    return null;
  }

  /**
   * Recursively parse a plist XML node into a JS value with type info.
   * The `depth` argument is bounded by `PARSER_LIMITS.MAX_DEPTH` so a
   * deliberately nested plist (e.g. 10 000 levels of `<array>` inside
   * `<array>`) cannot blow the JS stack.
   */
  _parseXmlNode(node, depth) {
    depth = depth | 0;
    if (depth > PARSER_LIMITS.MAX_DEPTH) {
      return { _type: 'string', _value: '(depth limit reached)' };
    }
    const tag = node.tagName;
    switch (tag) {
      case 'dict': {
        const entries = [];
        const children = Array.from(node.children);
        for (let i = 0; i < children.length; i += 2) {
          if (children[i].tagName !== 'key') continue;
          const key = children[i].textContent;
          const val = i + 1 < children.length ? this._parseXmlNode(children[i + 1], depth + 1) : { _type: 'string', _value: '' };
          entries.push({ key, value: val });
        }
        return { _type: 'dict', _entries: entries };
      }
      case 'array': {
        const items = Array.from(node.children).map(c => this._parseXmlNode(c, depth + 1));
        return { _type: 'array', _items: items };
      }
      case 'string': return { _type: 'string', _value: node.textContent };
      case 'integer': return { _type: 'integer', _value: parseInt(node.textContent, 10) };
      case 'real': return { _type: 'real', _value: parseFloat(node.textContent) };
      case 'true': return { _type: 'boolean', _value: true };
      case 'false': return { _type: 'boolean', _value: false };
      case 'date': return { _type: 'date', _value: node.textContent };
      case 'data': return { _type: 'data', _value: node.textContent.trim() };
      default: return { _type: 'string', _value: node.textContent };
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  Binary Plist Parser (bplist00)
  // ══════════════════════════════════════════════════════════════════════════

  /**
   * Parse a binary plist (bplist00) into a JS value.
   *
   * Every count, offset and reference comes from the file, so each is
   * checked against the bytes that must hold what it describes before
   * anything is allocated: an object lies between the header and the
   * offset table, and a count that claims more items than the bytes left
   * there hold is read as far as the bytes go. An object is read once;
   * reading them all costs at most twice the file (`read`) when they do
   * not overlap; objects that overlap (indexes that name one place) are
   * read until the reading has cost PLIST_REPEAT_NODES more, and the
   * rest are not read. An object named again by reference is placed in
   * the tree again (the same JS object), and every placement is counted:
   * past PLIST_REPEAT_NODES nodes or PLIST_REPEAT_CHARS characters placed
   * again (about a second of the walkers' work, whatever the file's size,
   * so only input that costs them that much spends it), a repeat is
   * listed as a stub, so a few hundred bytes of arrays that each hold the
   * next one twice cannot spell out 2^30 nodes for the walkers below.
   * That stub remembers the object it stands for (`_of`, one stub per
   * object, not per reference, and not enumerable: no walker of the tree
   * follows it), so what the analyser looks up by name is read from the
   * object itself (_obj, _entries): the budgets bound what is written
   * out, never what the analysis sees. The characters are those
   * every node writes, whatever its type: a string's text, a number's
   * digits, a date, data's preview, and a dict's keys (a key that is not
   * a string is written as that value is, so data as its preview).
   * Nesting stops at `MAX_DEPTH`, repeats included. What was not read
   * goes on `notes` (`limits`: a cap, `damage`: structure that does not
   * read), each kind once, with a count. A stub is one shared node per
   * kind (PlistRenderer.STUB), never a string made per reference, and
   * holds no text of the file (`_collectStrings` skips it).
   */
  _parseBinaryPlist(bytes, notes) {
    notes = notes || { limits: [], damage: [] };
    if (bytes.length < 40) throw new Error('Binary plist too short');
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const len = bytes.length;
    const fmt = (n) => Number(n).toLocaleString('en-US');

    // ── Trailer (last 32 bytes) ────────────────────────────────────────
    // bytes 0-5: unused / sort version; 6: offset size; 7: ref size;
    // 8-15: object count; 16-23: top object; 24-31: offset table start.
    const trailerOff = len - 32;
    const offsetSize = bytes[trailerOff + 6];
    const objectRefSize = bytes[trailerOff + 7];
    const numObjects = this._readSizedInt(bytes, trailerOff + 8, 8);
    const topObject = this._readSizedInt(bytes, trailerOff + 16, 8);
    const offsetTableStart = this._readSizedInt(bytes, trailerOff + 24, 8);

    if (offsetSize < 1 || offsetSize > 8) throw new Error('Binary plist: invalid offset size');
    if (objectRefSize < 1 || objectRefSize > 8) throw new Error('Binary plist: invalid object ref size');
    if (offsetTableStart < 9 || offsetTableStart > trailerOff) {
      throw new Error('Binary plist: the offset table (at byte ' + fmt(offsetTableStart) + ') lies outside the file');
    }
    // Objects lie between the 8-byte header and the offset table.
    const dataEnd = offsetTableStart;
    const tableHolds = Math.floor((trailerOff - offsetTableStart) / offsetSize);
    let count = numObjects;
    if (count > tableHolds) {
      notes.damage.push('its trailer declares ' + fmt(numObjects) + ' objects, but its offset table holds ' + fmt(tableHolds));
      count = tableHolds;
    }
    if (count > 1000000) throw new Error('Binary plist: too many objects (' + count + ')');
    const offsetOf = (idx) => this._readSizedInt(bytes, offsetTableStart + idx * offsetSize, offsetSize);

    // ── Budgets ────────────────────────────────────────────────────────
    // `read`: work of reading each object once (1, plus its items, bytes
    // or characters). Objects that do not overlap cost at most twice the
    // file; past that they overlap, and the rest are not read.
    const st = {
      read: 0, readMax: 2 * len + 64 + PARSER_LIMITS.PLIST_REPEAT_NODES,
      repNodes: 0, repNodesMax: PARSER_LIMITS.PLIST_REPEAT_NODES,
      repChars: 0, repCharsMax: PARSER_LIMITS.PLIST_REPEAT_CHARS,
      repCut: 0, repCutBy: '', deep: 0, overlap: 0, lying: 0, lyingFirst: '', badOffset: 0, short: 0,
      badRef: 0, unknown: 0,
    };
    const MAX_DEPTH = PARSER_LIMITS.MAX_DEPTH;
    const STUB = PlistRenderer.STUB;
    // The stub of an object named again past the repeat budgets, one per
    // object (PlistRenderer._again).
    const againAt = new Map();
    const fits = (off, n) => off >= 8 && n >= 0 && off + n <= dataEnd;

    // A count: the marker's low nibble, or (0xF) an integer object after
    // it. `size` is the bytes one item takes; the count is cut to what the
    // bytes left before the offset table hold.
    const readCount = (off, lo, size, idx) => {
      let cnt = lo, dataOff = off + 1;
      if (lo === 0x0F) {
        const m = bytes[off + 1];
        if (off + 1 >= dataEnd || (m & 0xF0) !== 0x10 || (m & 0x0F) > 3) {
          st.short++;
          return { count: 0, dataOff: off + 2 };
        }
        const intLen = 1 << (m & 0x0F);
        cnt = fits(off + 2, intLen) ? this._readSizedInt(bytes, off + 2, intLen) : 0;
        dataOff = off + 2 + intLen;
      }
      const room = Math.max(0, dataEnd - dataOff);
      if (cnt * size > room) {
        const held = Math.floor(room / size);
        if (!st.lying) st.lyingFirst = 'object ' + fmt(idx) + ' declares ' + fmt(cnt) + ' items, the bytes before the offset table hold ' + fmt(held);
        st.lying++;
        cnt = held;
      }
      return { count: cnt, dataOff };
    };

    // An object read is kept by its index: its node, the nodes and
    // characters its tree holds when placed (`nAt`, `cAt`), its height
    // (`hAt`), whether it is being read (`busyAt`: a reference back to it
    // is a cycle) and whether it was read (`doneAt`). Indexes that name
    // the same place in the file are read once each, and that work counts
    // against `read` like objects that overlap. `place` returns the node
    // to put in a container and leaves its weights in `got`.
    const doneAt = new Uint8Array(count);
    const nodeAt = new Array(count);
    const nAt = new Float64Array(count), cAt = new Float64Array(count);
    const hAt = new Uint8Array(count), busyAt = new Uint8Array(count);
    const got = { n: 1, c: 0, h: 1 };
    const leaf = (node) => { got.n = 1; got.c = 0; got.h = 1; return node; };

    // The node to put in a container (or at the top) for object `idx`,
    // at nesting `depth`.
    const place = (idx, depth) => {
      if (!(idx < count)) {
        st.badRef++;
        return leaf(STUB.badRef);
      }
      const off = offsetOf(idx);
      if (!fits(off, 1)) {
        st.badOffset++;
        return leaf(STUB.badOffset);
      }
      if (doneAt[idx] || busyAt[idx]) {
        if (busyAt[idx]) return leaf(STUB.circular);
        if (depth + hAt[idx] > MAX_DEPTH + 1) {
          st.deep++;
          return leaf(STUB.deep);
        }
        if (st.repNodes + nAt[idx] > st.repNodesMax || st.repChars + cAt[idx] > st.repCharsMax) {
          if (!st.repCut) st.repCutBy = st.repNodes + nAt[idx] > st.repNodesMax ? 'nodes' : 'chars';
          st.repCut++;
          let again = againAt.get(idx);
          if (!again) againAt.set(idx, again = PlistRenderer._again(nodeAt[idx]));
          return leaf(again);
        }
        st.repNodes += nAt[idx];
        st.repChars += cAt[idx];
        got.n = nAt[idx]; got.c = cAt[idx]; got.h = hAt[idx];
        return nodeAt[idx];
      }
      if (depth > MAX_DEPTH) {
        st.deep++;
        return leaf(STUB.deep);
      }
      if (st.read >= st.readMax) {
        st.overlap++;
        return leaf(STUB.notRead);
      }
      busyAt[idx] = 1; nAt[idx] = 1; cAt[idx] = 0; hAt[idx] = 1;
      const node = readObject(idx, off, depth, idx);
      busyAt[idx] = 0; doneAt[idx] = 1;
      nodeAt[idx] = node;
      // A leaf is charged the text it writes (a container, its items'
      // and keys' as they were placed, above).
      if (node._type !== 'dict' && node._type !== 'array') cAt[idx] = PlistRenderer._leafText(node).length;
      got.n = nAt[idx]; got.c = cAt[idx]; got.h = hAt[idx];
      return node;
    };

    const readObject = (idx, off, depth, slot) => {
      const marker = bytes[off];
      const hi = (marker & 0xF0) >> 4;
      const lo = marker & 0x0F;
      st.read += 1;
      const cutShort = () => { st.short++; return STUB.cutShort; };
      const items = (cnt, dataOff, isDict) => {
        st.read += isDict ? 2 * cnt : cnt;
        if (st.read > st.readMax) { st.overlap++; return null; }
        return true;
      };

      switch (hi) {
        case 0x0: // null / bool / fill
          if (lo === 0x08) return { _type: 'boolean', _value: false };
          if (lo === 0x09) return { _type: 'boolean', _value: true };
          return { _type: 'null', _value: null };

        case 0x1: { // int
          const byteCount = 1 << lo;
          if (!fits(off + 1, byteCount)) return cutShort();
          return { _type: 'integer', _value: this._readSizedInt(bytes, off + 1, byteCount) };
        }

        case 0x2: { // real
          const byteCount = 1 << lo;
          if (!fits(off + 1, byteCount)) return cutShort();
          if (byteCount === 4) return { _type: 'real', _value: dv.getFloat32(off + 1) };
          if (byteCount === 8) return { _type: 'real', _value: dv.getFloat64(off + 1) };
          return { _type: 'real', _value: 0 };
        }

        case 0x3: { // date (always 8-byte float, seconds from 2001-01-01)
          if (!fits(off + 1, 8)) return cutShort();
          const ts = dv.getFloat64(off + 1);
          const date = new Date(Date.UTC(2001, 0, 1) + ts * 1000);
          return { _type: 'date', _value: isNaN(date.getTime()) ? '(invalid date)' : date.toISOString() };
        }

        case 0x4: { // data
          const { count: cnt, dataOff } = readCount(off, lo, 1, idx);
          if (!items(cnt)) return STUB.notRead;
          const b64 = this._bytesToBase64(bytes.subarray(dataOff, dataOff + cnt));
          return { _type: 'data', _value: b64, _byteLength: cnt };
        }

        case 0x5: { // ASCII string
          const { count: cnt, dataOff } = readCount(off, lo, 1, idx);
          if (!items(cnt)) return STUB.notRead;
          const str = PlistRenderer._latin1(bytes, dataOff, dataOff + cnt);
          return { _type: 'string', _value: str };
        }

        case 0x6: { // Unicode string (UTF-16BE)
          const { count: cnt, dataOff } = readCount(off, lo, 2, idx);
          if (!items(cnt)) return STUB.notRead;
          const parts = [];
          for (let i = 0; i < cnt; i += 8192) {
            const n = Math.min(8192, cnt - i);
            const units = new Array(n);
            for (let j = 0; j < n; j++) units[j] = dv.getUint16(dataOff + (i + j) * 2);
            parts.push(String.fromCharCode.apply(null, units));
          }
          const str = parts.join('');
          return { _type: 'string', _value: str };
        }

        case 0x8: { // UID
          const n = lo + 1;
          if (!fits(off + 1, n)) return cutShort();
          return { _type: 'uid', _value: this._readSizedInt(bytes, off + 1, n) };
        }

        case 0xA: // array
        case 0xC: { // set (treat like array)
          const { count: cnt, dataOff } = readCount(off, lo, objectRefSize, idx);
          if (!items(cnt)) return STUB.notRead;
          const list = [];
          for (let i = 0; i < cnt; i++) {
            const ref = this._readSizedInt(bytes, dataOff + i * objectRefSize, objectRefSize);
            list.push(place(ref, depth + 1));
            nAt[slot] += got.n; cAt[slot] += got.c;
            if (got.h + 1 > hAt[slot]) hAt[slot] = got.h + 1;
          }
          return { _type: 'array', _items: list };
        }

        case 0xD: { // dict
          const { count: cnt, dataOff } = readCount(off, lo, 2 * objectRefSize, idx);
          if (!items(cnt, dataOff, true)) return STUB.notRead;
          const entries = [];
          const valStart = dataOff + cnt * objectRefSize;
          for (let i = 0; i < cnt; i++) {
            const keyRef = this._readSizedInt(bytes, dataOff + i * objectRefSize, objectRefSize);
            const valRef = this._readSizedInt(bytes, valStart + i * objectRefSize, objectRefSize);
            const k = place(keyRef, depth + 1);
            // A key is written as its value would be: a string as it
            // is, data as its preview, a container as '(unknown)'. It
            // is charged what it writes (`got.c`, its object's charge).
            const keyStr = PlistRenderer._keyText(k);
            nAt[slot] += got.n; cAt[slot] += got.c;
            const v = place(valRef, depth + 1);
            // A key that is a stub is not text of the file (`_keyStub`);
            // one named again past the budgets keeps its object (`_keyOf`).
            entries.push(!k._stub ? { key: keyStr, value: v }
              : k._of ? { key: keyStr, value: v, _keyStub: true, _keyOf: k._of } : { key: keyStr, value: v, _keyStub: true });
            nAt[slot] += got.n; cAt[slot] += got.c;
            if (got.h + 1 > hAt[slot]) hAt[slot] = got.h + 1;
          }
          return { _type: 'dict', _entries: entries };
        }

        default:
          st.unknown++;
          return STUB.unknown;
      }
    };

    let root;
    if (topObject < count) root = place(topObject, 0);
    else {
      root = STUB.badRef;
      if (count === 0) { if (numObjects === 0) notes.damage.push('it holds no objects'); }
      else notes.damage.push('its top object is number ' + fmt(topObject) + ', past the ' + fmt(count) + ' objects of its offset table');
    }

    if (st.badRef) notes.damage.push(fmt(st.badRef) + (st.badRef === 1 ? ' reference names an object' : ' references name objects') + ' past the ' + fmt(count) + ' of its offset table');
    if (st.unknown) notes.damage.push(fmt(st.unknown) + (st.unknown === 1 ? ' object is' : ' objects are') + ' of no known type');
    if (st.lying) notes.damage.push(fmt(st.lying) + (st.lying === 1 ? ' object declares' : ' objects declare') + ' more items than the bytes hold, and ' + (st.lying === 1 ? 'was' : 'were') + ' read as far as the bytes go (' + st.lyingFirst + ')');
    if (st.badOffset) notes.damage.push(fmt(st.badOffset) + (st.badOffset === 1 ? ' reference names an object' : ' references name objects') + ' outside the bytes that hold objects');
    if (st.short) notes.damage.push(fmt(st.short) + (st.short === 1 ? ' object runs' : ' objects run') + ' past the bytes that hold objects');
    if (st.overlap) notes.damage.push('its objects overlap: reading them came to ' + fmt(st.readMax) + ' items (twice the file and ' + fmt(PARSER_LIMITS.PLIST_REPEAT_NODES) + ' more), and ' + fmt(st.overlap) + ' were not read');
    if (st.deep) notes.limits.push(fmt(st.deep) + (st.deep === 1 ? ' object nested' : ' objects nested') + ' deeper than ' + MAX_DEPTH + ' levels ' + (st.deep === 1 ? 'was' : 'were') + ' not read');
    if (st.repCut) {
      const cap = st.repCutBy === 'nodes'
        ? fmt(st.repNodesMax) + ' nodes'
        : fmt(st.repCharsMax) + ' characters of text';
      notes.limits.push('an object named again by reference is listed again each time, until the repeats add ' + cap + '; ' + fmt(st.repCut) + ' more ' + (st.repCut === 1 ? 'reference was' : 'references were') + ' not listed');
    }
    return root;
  }

  // Bytes as Latin-1 text, in pieces (a spread of a long run would pass
  // more arguments than the engine takes).
  static _latin1(bytes, start, end) {
    if (end - start <= 8192) return String.fromCharCode.apply(null, bytes.subarray(start, end));
    const parts = [];
    for (let i = start; i < end; i += 8192) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, Math.min(end, i + 8192))));
    }
    return parts.join('');
  }

  // An unsigned big-endian integer of 1 to 8 bytes, as Apple's reader and
  // Python's plistlib read object references and offsets of any of those
  // widths (3, 5, 6 and 7 too). Past 2^53 it is a Number close to it,
  // which is past any table or file. 0 for other widths, or past the end.
  _readSizedInt(bytes, off, size) {
    if (!(size >= 1 && size <= 8) || off + size > bytes.length) return 0;
    let v = 0;
    for (let i = 0; i < size; i++) v = v * 256 + bytes[off + i];
    return v;
  }

  /** Convert bytes to base64 */
  _bytesToBase64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    try { return btoa(bin); } catch { return '(binary data, ' + bytes.length + ' bytes)'; }
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  Plist → Text serialiser (for YARA scanning / raw text)
  // ══════════════════════════════════════════════════════════════════════════

  /**
   * The parsed plist as readable text (the binary plist's text view). It
   * counts what it writes and stops at `PLIST_TEXT_CHARS`, with a last
   * line that says so.
   */
  // The stubs the binary reader places where an object is not read: one
  // shared node per kind (a file with a million bad references holds a
  // million references to one node, not a million strings). `_stub`:
  // not text of the file, so not scanned.
  static STUB = Object.freeze({
    badRef: Object.freeze({ _type: 'string', _value: '(invalid ref)', _stub: true }),
    badOffset: Object.freeze({ _type: 'string', _value: '(invalid offset)', _stub: true }),
    circular: Object.freeze({ _type: 'string', _value: '(circular ref)', _stub: true }),
    deep: Object.freeze({ _type: 'string', _value: '(depth limit reached)', _stub: true }),
    again: Object.freeze({ _type: 'string', _value: '(named again: not listed)', _stub: true }),
    notRead: Object.freeze({ _type: 'string', _value: '(not read)', _stub: true }),
    cutShort: Object.freeze({ _type: 'string', _value: '(cut short)', _stub: true }),
    unknown: Object.freeze({ _type: 'string', _value: '(unknown type)', _stub: true }),
  });

  // The stub placed for `node` where the repeat budgets are spent: it
  // writes as STUB.again does, and keeps the object (`_of`) for what the
  // analyser looks up by name. `_of` is not enumerable, so nothing that
  // copies or walks the tree by its keys follows it.
  static _again(node) {
    const stub = { _type: 'string', _value: PlistRenderer.STUB.again._value, _stub: true };
    Object.defineProperty(stub, '_of', { value: node });
    return Object.freeze(stub);
  }

  // A dict's key as the tree writes it: a string as it is, data as its
  // preview, a container as '(unknown)'.
  static _keyText(k) {
    return k._type === 'dict' || k._type === 'array' ? '(unknown)' : PlistRenderer._leafText(k);
  }

  // The text a value that is not a container writes in the text view: a
  // string as it is, data as a preview of its Base64 (80 characters) and
  // its size. A dict's key that is not a string is written the same way.
  static _leafText(node) {
    if (!node) return '(null)';
    switch (node._type) {
      case 'data': {
        const v = String(node._value);
        return '<data> ' + v.substring(0, 80) + (v.length > 80 ? '…' : '') + (node._byteLength ? ' (' + node._byteLength + ' bytes)' : '');
      }
      case 'boolean': return node._value ? 'true' : 'false';
      case 'uid': return 'UID(' + node._value + ')';
      case 'null': return '(null)';
      case 'date':
      case 'integer':
      case 'real': return String(node._value);
      default: return String(node._value || '');
    }
  }

  _toText(node, indent) {
    const w = { lines: [], chars: 0, max: PARSER_LIMITS.PLIST_TEXT_CHARS, cut: false };
    this._writeText(node, indent || 0, null, w);
    if (w.cut) w.lines.push('… (the text stops here: at most ' + w.max.toLocaleString('en-US') + ' characters of a property list are written)');
    return w.lines.join('\n');
  }

  // Writes `node` as lines at `indent`. `head`, when given, starts the
  // first line in place of the indentation (a dict entry's "key = "), and
  // that line's own leading blanks are dropped.
  _writeText(node, indent, head, w) {
    if (w.cut) return;
    const pad = '  '.repeat(indent);
    const line = (s) => {
      if (w.cut) return false;
      if (w.chars + s.length + 1 > w.max) {
        const room = w.max - w.chars - 1;
        if (room > 0) w.lines.push(s.slice(0, room));
        w.chars = w.max;
        w.cut = true;
        return false;
      }
      w.lines.push(s);
      w.chars += s.length + 1;
      return true;
    };
    const first = (content) => line(head !== null ? head + String(content).trimStart() : pad + content);
    if (!node) { first('(null)'); return; }

    switch (node._type) {
      case 'dict': {
        if (!node._entries || node._entries.length === 0) { first('{}'); return; }
        if (!first('{')) return;
        for (const { key, value } of node._entries) {
          this._writeText(value, indent + 1, pad + '  ' + key + ' = ', w);
          if (w.cut) return;
        }
        line(pad + '}');
        return;
      }
      case 'array': {
        if (!node._items || node._items.length === 0) { first('[]'); return; }
        if (!first('[')) return;
        for (const item of node._items) {
          this._writeText(item, indent + 1, null, w);
          if (w.cut) return;
        }
        line(pad + ']');
        return;
      }
      default: first(PlistRenderer._leafText(node));
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  Classify plist purpose
  // ══════════════════════════════════════════════════════════════════════════

  /** Determine the purpose/type of a plist based on keys and filename */
  _classify(root, fileName) {
    if (!root || root._type !== 'dict') return { type: 'generic', label: 'Property List' };
    const keys = new Set(root._entries.map(e => PlistRenderer._entryKey(e)));
    const fn = (fileName || '').toLowerCase();

    // LaunchAgent / LaunchDaemon
    // sevCls drives the .sev-dot prefix at render time (info-line +
    // persistence card title). label stays plain text so it round-trips
    // cleanly through findings.metadata.classification (line 947) — that
    // metadata is exported to copy-as-markdown blobs and shouldn't carry
    // emoji that would clip in Firefox's Twemoji rendering.
    if (keys.has('Label') && (keys.has('ProgramArguments') || keys.has('Program'))) {
      if (fn.includes('launchdaemon') || fn.includes('launchdaemons')) {
        return { type: 'launchdaemon', label: 'LaunchDaemon (root-level persistence)', sevCls: 'high' };
      }
      return { type: 'launchagent', label: 'LaunchAgent (user-level persistence)', sevCls: 'medium' };
    }

    // Login Item
    if (keys.has('LSUIElement') || keys.has('LSBackgroundOnly') || fn.includes('loginitem')) {
      return { type: 'loginitem', label: 'Login Item Configuration', sevCls: 'medium' };
    }

    // App Info.plist
    if (keys.has('CFBundleIdentifier') && keys.has('CFBundleExecutable')) {
      if (keys.has('CFBundleURLTypes')) return { type: 'app-urlscheme', label: '📱 App Info.plist (with URL schemes)' };
      return { type: 'app-info', label: '📱 App Info.plist' };
    }

    // URL scheme handler
    if (keys.has('CFBundleURLTypes') || keys.has('CFBundleURLSchemes')) {
      return { type: 'urlscheme', label: '🔗 URL Scheme Handler' };
    }

    // Preferences
    if (fn.includes('preferences') || fn.includes('.pref')) {
      return { type: 'preferences', label: '⚙ Preferences Plist' };
    }

    // Entitlements
    if (keys.has('com.apple.security.app-sandbox') || keys.has('com.apple.security.automation.apple-events')) {
      return { type: 'entitlements', label: '🔐 Entitlements Plist' };
    }

    return { type: 'generic', label: '📋 Property List' };
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  Get value from parsed plist by key path
  // ══════════════════════════════════════════════════════════════════════════

  // ── What the analyser reads by name ────────────────────────────────
  // The analyser, and the view's warnings and card, read what they rate
  // by name (the launch keys, the environment, the program and its
  // arguments, the URL schemes) from the objects themselves: an object
  // named again past the repeat budgets is a stub that keeps it (`_of`,
  // see _parseBinaryPlist), and these read through it. Read that way, a
  // value can hold more than the file (an array that names one long
  // string a million times, a list of dicts that each name one large
  // dict), so a reading is bounded apart from the tree: `look`
  // (_look(key), PLIST_LOOKUP_UNITS) is charged 1 for each item or entry
  // read and a string's length for each one joined; past it the reading
  // stops and `look.cut` is set. Each key looked up has a bound of its
  // own (ProgramArguments, EnvironmentVariables, WatchPaths,
  // CFBundleURLTypes with the schemes read inside it), so one key that
  // names a large object many times cannot leave another unread; the
  // analyser and the view's warnings take the same keys, so they agree.
  // A lookup in the top dict is not charged: it reads the top dict's own
  // entries, and a fixed number of lookups are made.
  static _lookCutText(key) {
    return key + ' is read up to ' + PARSER_LIMITS.PLIST_LOOKUP_UNITS.toLocaleString('en-US')
      + ' items and characters, through objects named again; the rest was not read';
  }
  static _look(key) { return { key, left: PARSER_LIMITS.PLIST_LOOKUP_UNITS, cut: false }; }
  // A value written into the metadata is cut as the tree cuts a string
  // value, at 500 characters, and its length said: the sidebar lays the
  // metadata out in a table, and megabytes of unbroken text there hold
  // the page. What is rated is read from the objects, not from this.
  static _metaValue(v) {
    const s = String(v);
    return s.length > 500 ? s.substring(0, 500) + '… (' + s.length.toLocaleString('en-US') + ' characters)' : s;
  }
  static _spend(look, n) {
    if (!look) return true;
    if (look.left < n) { look.left = 0; look.cut = true; return false; }
    look.left -= n;
    return true;
  }
  // The object a node stands for: itself, or the one a stub keeps.
  static _obj(node) { return node && node._of ? node._of : node; }
  // An entry's key, read from its object when the tree holds a stub.
  static _entryKey(e) { return e._keyOf ? PlistRenderer._keyText(e._keyOf) : e.key; }
  // A dict's entries ({ key, value }: the key's text, the value's
  // object), at most `max`.
  static _entries(dict, look, max) {
    const out = [];
    dict = PlistRenderer._obj(dict);
    if (!dict || dict._type !== 'dict') return out;
    const n = Math.min(dict._entries.length, max === undefined ? Infinity : max);
    for (let i = 0; i < n; i++) {
      if (!PlistRenderer._spend(look, 1)) break;
      const e = dict._entries[i];
      out.push({ key: PlistRenderer._entryKey(e), value: PlistRenderer._obj(e.value) });
    }
    return out;
  }
  // An array's items, each the object it names.
  static _items(arr, look) {
    const out = [];
    arr = PlistRenderer._obj(arr);
    if (!arr || arr._type !== 'array') return out;
    for (const item of arr._items) {
      if (!PlistRenderer._spend(look, 1)) break;
      out.push(PlistRenderer._obj(item));
    }
    return out;
  }
  // An array's items' values (`_value`, '' for none) joined by `sep`.
  static _joined(arr, sep, look) {
    const parts = [];
    for (const item of PlistRenderer._items(arr, look)) {
      const t = String(item._value || '');
      if (!PlistRenderer._spend(look, t.length)) break;
      parts.push(t);
    }
    return parts.join(sep);
  }

  // The value of `key` in a dict, read from the objects (see above);
  // `look` charged for the entries read when given.
  _getValue(root, key, look) {
    root = PlistRenderer._obj(root);
    if (!root || root._type !== 'dict') return undefined;
    for (const entry of root._entries) {
      if (look && !PlistRenderer._spend(look, 1)) return undefined;
      if (PlistRenderer._entryKey(entry) === key) return PlistRenderer._obj(entry.value);
    }
    return undefined;
  }

  _getStringValue(root, key) {
    const v = this._getValue(root, key);
    if (!v) return '';
    if (v._type === 'string') return v._value;
    if (v._type === 'integer' || v._type === 'real') return String(v._value);
    if (v._type === 'boolean') return v._value ? 'true' : 'false';
    return '';
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  Collect all string values from plist (for scanning)
  // ══════════════════════════════════════════════════════════════════════════

  _collectStrings(node, out, depth) {
    if (!node) return;
    depth = depth | 0;
    if (depth > PARSER_LIMITS.MAX_DEPTH) return;
    if (node._type === 'string' && node._value && !node._stub) out.push(node._value);
    if (node._type === 'dict') {
      for (const e of (node._entries || [])) {
        if (!e._keyStub) out.push(e.key);
        this._collectStrings(e.value, out, depth + 1);
      }
    }
    if (node._type === 'array') {
      for (const item of (node._items || [])) this._collectStrings(item, out, depth + 1);
    }
  }

  /** Collect all keys from plist recursively */
  _collectKeys(node, out, depth) {
    if (!node) return;
    depth = depth | 0;
    if (depth > PARSER_LIMITS.MAX_DEPTH) return;
    if (node._type === 'dict') {
      for (const e of (node._entries || [])) {
        out.add(PlistRenderer._entryKey(e));
        this._collectKeys(e.value, out, depth + 1);
      }
    }
    if (node._type === 'array') {
      for (const item of (node._items || [])) this._collectKeys(item, out, depth + 1);
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  render(buffer, fileName)
  // ══════════════════════════════════════════════════════════════════════════

  render(buffer, fileName) {
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer || buffer);
    const format = PlistRenderer.detectFormat(bytes);
    const wrap = document.createElement('div');
    wrap.className = 'plist-view';

    // ── Parse ────────────────────────────────────────────────────────────
    let root = null;
    let xmlSource = '';
    let parseError = null;
    const notes = { limits: [], damage: [] };

    try {
      if (format.type === 'binary') {
        root = this._parseBinaryPlist(bytes, notes);
      } else if (format.type === 'xml') {
        const encoding = format.encoding || 'utf-8';
        xmlSource = new TextDecoder(encoding, { fatal: false }).decode(bytes);
        root = this._parseXmlPlist(xmlSource);
      } else {
        // Try XML anyway (best effort)
        xmlSource = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        root = this._parseXmlPlist(xmlSource);
        format.type = 'xml';
      }
    } catch (e) {
      parseError = e.message;
    }

    // Classify
    const classification = root ? this._classify(root, fileName) : { type: 'unknown', label: 'Unknown Plist' };

    // ── Banner ───────────────────────────────────────────────────────────
    const banner = document.createElement('div');
    banner.className = 'doc-extraction-banner';
    const isLaunchPersistence = classification.type === 'launchagent' || classification.type === 'launchdaemon';
    if (isLaunchPersistence) {
      banner.innerHTML = '<strong>⚠ macOS Persistence Plist</strong> — This property list configures a ' +
        (classification.type === 'launchdaemon' ? 'LaunchDaemon (runs as root)' : 'LaunchAgent (runs as current user)') +
        '. It defines programs that execute automatically on login or system boot, commonly abused for malware persistence.';
    } else {
      banner.innerHTML = '<strong>📋 macOS Property List (.plist)</strong> — Property lists store configuration data for macOS applications and system services. Plist files can define persistence mechanisms, URL handlers, entitlements, and other security-relevant settings.';
    }
    wrap.appendChild(banner);

    // ── Summary info ─────────────────────────────────────────────────────
    const infoDiv = document.createElement('div');
    infoDiv.className = 'plaintext-info';
    const formatLabel = format.type === 'binary' ? 'Binary plist (bplist' + format.version + ')' : 'XML plist';
    const keyCount = root && root._type === 'dict' ? root._entries.length : 0;
    const tailText = `  ·  ${keyCount} top-level key${keyCount !== 1 ? 's' : ''}  ·  ${PlistRenderer._fmtBytes(bytes.length)}`;
    if (classification.sevCls) {
      // Render: "<format>  ·  <dot> <label> <tail>" with the dot as a
      // .sev-dot DOM node (CSS-painted circle). Replaces an inline
      // emoji glyph (🔴 / 🟡) which Firefox clipped against the line-box.
      infoDiv.appendChild(document.createTextNode(`${formatLabel}  ·  `));
      const dot = document.createElement('span');
      dot.className = `sev-dot sev-dot-${classification.sevCls}`;
      dot.setAttribute('aria-hidden', 'true');
      infoDiv.appendChild(dot);
      infoDiv.appendChild(document.createTextNode(`${classification.label}${tailText}`));
    } else {
      infoDiv.textContent = `${formatLabel}  ·  ${classification.label}${tailText}`;
    }
    wrap.appendChild(infoDiv);

    // ── Parse error ──────────────────────────────────────────────────────
    if (parseError) {
      const errDiv = document.createElement('div');
      errDiv.className = 'zip-warnings';
      const w = document.createElement('div');
      w.className = 'zip-warning zip-warning-high';
      w.textContent = '⚠ Parse error: ' + parseError;
      errDiv.appendChild(w);
      wrap.appendChild(errDiv);
    }

    // ── Security warnings ────────────────────────────────────────────────
    if (root) {
      const warnings = this._generateWarnings(root, fileName);
      for (const d of notes.damage) warnings.push({ sev: 'medium', label: 'Damaged: ' + d });
      for (const l of notes.limits) warnings.push({ sev: 'info', label: 'Read only in part: ' + l });
      if (warnings.length > 0) {
        const warnDiv = document.createElement('div');
        warnDiv.className = 'zip-warnings';
        for (const w of warnings) {
          const d = document.createElement('div');
          d.className = 'zip-warning zip-warning-' + w.sev;
          d.textContent = '⚠ ' + w.label;
          warnDiv.appendChild(d);
        }
        wrap.appendChild(warnDiv);
      }
    }

    // ── Key Properties card (for LaunchAgent/Daemon) ─────────────────────
    if (root && isLaunchPersistence) {
      const card = document.createElement('div');
      card.className = 'plist-persistence-card';

      const cardTitle = document.createElement('div');
      cardTitle.className = 'plist-card-title';
      // Persistence cards prefix the title with a severity dot:
      //   launchdaemon → high (red)   — runs as root, max blast radius
      //   launchagent  → medium (amber) — user-scope persistence
      // Same .sev-dot kit as the sidebar / YARA popup; replaces emoji
      // (🔴 / 🟡) that Firefox rendered with a clipped glyph box.
      const titleDot = document.createElement('span');
      titleDot.className = `sev-dot sev-dot-${classification.type === 'launchdaemon' ? 'high' : 'medium'}`;
      titleDot.setAttribute('aria-hidden', 'true');
      cardTitle.appendChild(titleDot);
      cardTitle.appendChild(document.createTextNode(
        classification.type === 'launchdaemon' ? 'LaunchDaemon Properties' : 'LaunchAgent Properties'
      ));
      card.appendChild(cardTitle);

      const tbl = document.createElement('table');
      tbl.className = 'lnk-info-table';

      const addRow = (label, value, highlight) => {
        const tr = document.createElement('tr');
        const tdL = document.createElement('td'); tdL.className = 'lnk-lbl'; tdL.textContent = label;
        const tdV = document.createElement('td'); tdV.className = 'lnk-val';
        tdV.textContent = value;
        if (highlight) tdV.style.color = highlight;
        tr.appendChild(tdL); tr.appendChild(tdV);
        tbl.appendChild(tr);
      };

      // What the card reads by name, each key within a bound of its own.
      const looks = [];
      const look = (key) => { const l = PlistRenderer._look(key); looks.push(l); return l; };
      const label = this._getStringValue(root, 'Label');
      addRow('Label', label || '(not set)', label && label.startsWith('.') ? '#f44' : null);

      const program = this._getStringValue(root, 'Program');
      const progArgs = this._getValue(root, 'ProgramArguments');
      if (program) {
        addRow('Program', program, /\/tmp\/|\/var\/tmp\/|\/Users\/Shared\//.test(program) ? '#f44' : null);
      }
      if (progArgs && progArgs._type === 'array') {
        const argStrings = PlistRenderer._joined(progArgs, ' ', look('ProgramArguments'));
        addRow('ProgramArguments', argStrings, /\/bin\/(?:ba)?sh|curl|wget|osascript|python/.test(argStrings) ? 'var(--risk-high)' : null);
      }

      const runAtLoad = this._getValue(root, 'RunAtLoad');
      if (runAtLoad) addRow('RunAtLoad', runAtLoad._value ? '✅ true' : '❌ false', runAtLoad._value ? 'var(--risk-high)' : null);

      const keepAlive = this._getValue(root, 'KeepAlive');
      if (keepAlive) addRow('KeepAlive', keepAlive._type === 'boolean' ? (keepAlive._value ? '✅ true' : '❌ false') : '(complex)', keepAlive._value ? '#fa0' : null);

      const interval = this._getValue(root, 'StartInterval');
      if (interval) addRow('StartInterval', interval._value + ' seconds', interval._value && interval._value < 300 ? 'var(--risk-high)' : null);

      const watchPaths = this._getValue(root, 'WatchPaths');
      if (watchPaths && watchPaths._type === 'array') {
        addRow('WatchPaths', PlistRenderer._joined(watchPaths, ', ', look('WatchPaths')));
      }

      // The environment, up to ENV_LISTED rows; a row says how many more
      // there are (the tree view below lists them too).
      const envVars = this._getValue(root, 'EnvironmentVariables');
      if (envVars && envVars._type === 'dict') {
        const max = PlistRenderer.ENV_LISTED;
        const total = envVars._entries.length;
        for (const e of PlistRenderer._entries(envVars, look('EnvironmentVariables'), max)) {
          const isDyld = e.key.startsWith('DYLD_');
          addRow('Env: ' + PlistRenderer._cutKey(e.key), e.value._value || '', isDyld ? '#f44' : null);
        }
        if (total > max) {
          addRow('Env', `… ${(total - max).toLocaleString('en-US')} more not shown (the card shows ${max.toLocaleString('en-US')}; the tree below has them)`);
        }
      }
      for (const l of looks) if (l.cut) addRow('Read', PlistRenderer._lookCutText(l.key));

      card.appendChild(tbl);
      wrap.appendChild(card);
    }

    // ── Tree view ────────────────────────────────────────────────────────
    if (root) {
      const treeH = document.createElement('div');
      treeH.className = 'hta-section-hdr';
      treeH.textContent = '🌳 Property Tree';
      wrap.appendChild(treeH);

      const treeWrap = document.createElement('div');
      treeWrap.className = 'plist-tree';
      // The tree view shows at most MAX_TEXT_LINES_SMALL nodes; the rest
      // are counted on the row where it stops.
      treeWrap.appendChild(this._renderNode(root, null, 0, true, { left: RENDER_LIMITS.MAX_TEXT_LINES_SMALL }));
      wrap.appendChild(treeWrap);
    }

    // ── Raw source ───────────────────────────────────────────────────────
    if (format.type === 'xml' && xmlSource) {
      const srcH = document.createElement('div');
      srcH.className = 'hta-section-hdr';
      srcH.textContent = 'XML Source';
      wrap.appendChild(srcH);

      const lines = xmlSource.split('\n');
      const srcInfo = document.createElement('div');
      srcInfo.className = 'plaintext-info';
      srcInfo.textContent = lines.length + ' line' + (lines.length !== 1 ? 's' : '');
      wrap.appendChild(srcInfo);

      const scr = document.createElement('div');
      scr.className = 'plaintext-scroll';
      const table = document.createElement('table');
      table.className = 'plaintext-table';
      const maxLines = RENDER_LIMITS.MAX_TEXT_LINES_SMALL;
      let highlightedLines = null;
      if (typeof hljs !== 'undefined' && xmlSource.length <= 200000) {
        try {
          const result = hljs.highlight(xmlSource, { language: 'xml', ignoreIllegals: true });
          highlightedLines = result.value.split('\n');
        } catch (_) { /* fallback to plain textContent */ }
      }
      for (let i = 0; i < Math.min(lines.length, maxLines); i++) {
        const tr = document.createElement('tr');
        const tdN = document.createElement('td');
        tdN.className = 'plaintext-ln';
        tdN.textContent = i + 1;
        const tdC = document.createElement('td');
        tdC.className = 'plaintext-code';
        if (highlightedLines && highlightedLines[i] !== undefined) {
          tdC.innerHTML = highlightedLines[i] || '';
        } else {
          tdC.textContent = lines[i];
        }
        tr.appendChild(tdN);
        tr.appendChild(tdC);
        table.appendChild(tr);
      }
      if (lines.length > maxLines) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 2;
        td.style.cssText = 'text-align:center;color:#888;padding:8px;';
        td.textContent = `… ${lines.length - maxLines} more lines truncated …`;
        tr.appendChild(td);
        table.appendChild(tr);
      }
      scr.appendChild(table);
      wrap.appendChild(scr);
    }

    // Store raw text for YARA/IOC scanning.
    // Prefer the actual XML source when available so that match offsets returned
    // by YARA and the IOC extractor line up with the displayed XML source in the
    // plaintext-table. Falling back to the serialised tree would cause clicks
    // on findings to highlight the wrong line (e.g. a URL finding would land on
    // the first string leaf in the serialised tree rather than on the XML line
    // containing the URL). For binary plists there is no xmlSource and no
    // plaintext-table, so the tree serialisation is a harmless fallback.
    wrap._rawText = lfNormalize(xmlSource || (root ? this._toText(root) : ''));
    return wrap;
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  Tree view node renderer
  // ══════════════════════════════════════════════════════════════════════════

  // The view lists a launch agent's environment (the card's rows, the
  // warnings about DYLD_ variables) up to this many, with a line for the
  // rest: each is a row the page lays out, on top of the tree's 10,000.
  static ENV_LISTED = 1_000;

  // A key in the tree is cut as a string value is, at 500 characters.
  static _cutKey(k) { return k.length > 500 ? k.substring(0, 500) + '…' : k; }

  _renderNode(node, keyName, depth, open, budget) {
    if (budget) budget.left--;
    if (!node) {
      const sp = document.createElement('span');
      sp.textContent = '(null)';
      return sp;
    }

    const isContainer = node._type === 'dict' || node._type === 'array';
    const isSuspiciousKey = keyName && (
      PlistRenderer.PERSISTENCE_KEYS.has(keyName) ||
      PlistRenderer.ENVIRONMENT_KEYS.has(keyName) ||
      PlistRenderer.TCC_KEYS.has(keyName)
    );
    const isIdentityKey = keyName && PlistRenderer.IDENTITY_KEYS.has(keyName);

    if (isContainer) {
      const det = document.createElement('details');
      det.className = 'plist-node';
      if (open || depth < 1) det.open = true;

      const sum = document.createElement('summary');
      sum.className = 'plist-node-summary';
      if (depth > 0) sum.style.paddingLeft = (depth * 18) + 'px';

      if (keyName !== null) {
        const kSpan = document.createElement('span');
        kSpan.className = 'plist-key' + (isSuspiciousKey ? ' plist-key-suspicious' : '') + (isIdentityKey ? ' plist-key-identity' : '');
        kSpan.textContent = PlistRenderer._cutKey(keyName);
        sum.appendChild(kSpan);
        sum.appendChild(document.createTextNode(' '));
      }

      const badge = document.createElement('span');
      badge.className = 'plist-type-badge plist-type-' + node._type;
      const count = node._type === 'dict' ? node._entries.length : node._items.length;
      badge.textContent = node._type + ' (' + count + ')';
      sum.appendChild(badge);
      det.appendChild(sum);

      const content = document.createElement('div');
      content.className = 'plist-node-content';

      const kids = node._type === 'dict' ? node._entries : node._items;
      for (let idx = 0; idx < kids.length; idx++) {
        if (budget && budget.left <= 0) {
          const more = document.createElement('div');
          more.className = 'plist-leaf';
          more.style.paddingLeft = ((depth + 1) * 18) + 'px';
          more.textContent = '… ' + (kids.length - idx).toLocaleString('en-US') + ' more not shown (the tree view shows ' + RENDER_LIMITS.MAX_TEXT_LINES_SMALL.toLocaleString('en-US') + ' nodes)';
          content.appendChild(more);
          break;
        }
        if (node._type === 'dict') content.appendChild(this._renderNode(kids[idx].value, kids[idx].key, depth + 1, depth < 1, budget));
        else content.appendChild(this._renderNode(kids[idx], '[' + idx + ']', depth + 1, depth < 1, budget));
      }

      det.appendChild(content);
      return det;
    }

    // Leaf node
    const row = document.createElement('div');
    row.className = 'plist-leaf';
    if (depth > 0) row.style.paddingLeft = (depth * 18) + 'px';

    if (keyName !== null) {
      const kSpan = document.createElement('span');
      kSpan.className = 'plist-key' + (isSuspiciousKey ? ' plist-key-suspicious' : '') + (isIdentityKey ? ' plist-key-identity' : '');
      kSpan.textContent = PlistRenderer._cutKey(keyName);
      row.appendChild(kSpan);
      row.appendChild(document.createTextNode(' '));
    }

    const badge = document.createElement('span');
    badge.className = 'plist-type-badge plist-type-' + node._type;
    badge.textContent = node._type;
    row.appendChild(badge);
    row.appendChild(document.createTextNode(' '));

    const val = document.createElement('span');
    val.className = 'plist-value';
    if (node._type === 'boolean') {
      val.textContent = node._value ? 'true' : 'false';
      val.className += node._value ? ' plist-bool-true' : ' plist-bool-false';
    } else if (node._type === 'data') {
      const preview = String(node._value).substring(0, 80);
      val.textContent = preview + (node._value.length > 80 ? '…' : '');
      if (node._byteLength) val.textContent += ' (' + node._byteLength + ' bytes)';
      val.className += ' plist-value-data';
    } else if (node._type === 'date') {
      val.textContent = node._value;
      val.className += ' plist-value-date';
    } else if (node._type === 'integer' || node._type === 'real') {
      val.textContent = String(node._value);
      val.className += ' plist-value-number';
    } else if (node._type === 'uid') {
      val.textContent = 'UID(' + node._value + ')';
    } else if (node._type === 'null') {
      val.textContent = '(null)';
    } else {
      // string
      const sv = String(node._value);
      val.textContent = sv.length > 500 ? sv.substring(0, 500) + '…' : sv;
      // Highlight suspicious string values
      if (/\/bin\/(?:ba)?sh|curl|wget|osascript|python|perl|\/tmp\/|\/var\/tmp\//.test(sv)) {
        val.className += ' plist-value-suspicious';
      }
    }
    row.appendChild(val);
    return row;
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  Generate security warnings
  // ══════════════════════════════════════════════════════════════════════════

  _generateWarnings(root, fileName) {
    const warnings = [];
    if (!root || root._type !== 'dict') return warnings;
    const allStrings = [];
    this._collectStrings(root, allStrings);
    const allText = allStrings.join('\n');

    const looks = [];
    const look = (key) => { const l = PlistRenderer._look(key); looks.push(l); return l; };
    const label = this._getStringValue(root, 'Label');
    const runAtLoad = this._getValue(root, 'RunAtLoad');
    const progArgs = this._getValue(root, 'ProgramArguments');
    const program = this._getStringValue(root, 'Program');
    const keepAlive = this._getValue(root, 'KeepAlive');
    const interval = this._getValue(root, 'StartInterval');
    const envVars = this._getValue(root, 'EnvironmentVariables');

    // Hidden label (dot-prefixed)
    if (label && label.startsWith('.')) {
      warnings.push({ sev: 'high', label: 'Hidden LaunchAgent label: "' + label + '" — dot-prefix hides from casual inspection' });
    }

    // RunAtLoad + shell execution
    if (runAtLoad && runAtLoad._value === true) {
      const argText = progArgs && progArgs._type === 'array' ? PlistRenderer._joined(progArgs, ' ', look('ProgramArguments')) : '';
      const execTarget = program || argText;
      if (/\/bin\/(?:ba)?sh\b/.test(execTarget)) {
        warnings.push({ sev: 'critical', label: 'RunAtLoad with shell execution — launches shell on every login/boot' });
      } else if (/osascript/.test(execTarget)) {
        warnings.push({ sev: 'high', label: 'RunAtLoad with osascript — executes AppleScript/JXA on login' });
      } else if (/curl|wget/.test(execTarget)) {
        warnings.push({ sev: 'critical', label: 'RunAtLoad with download utility — fetches payload on every login/boot' });
      } else if (execTarget) {
        warnings.push({ sev: 'medium', label: 'RunAtLoad is enabled — program runs automatically on login/boot' });
      }
    }

    // KeepAlive + RunAtLoad (aggressive persistence)
    if (keepAlive && (keepAlive._value === true || keepAlive._type === 'dict') && runAtLoad && runAtLoad._value === true) {
      warnings.push({ sev: 'high', label: 'KeepAlive + RunAtLoad — aggressive persistence: restarts if killed' });
    }

    // Short StartInterval (potential C2 beacon)
    if (interval && interval._type === 'integer' && interval._value < 300) {
      warnings.push({ sev: 'medium', label: 'Short StartInterval (' + interval._value + 's) — may indicate C2 beacon interval' });
    }

    // Environment variable injection: a warning once for each key
    // however many entries name it, those for other DYLD_ keys up to
    // ENV_LISTED, then one that says how many more there are.
    if (envVars && envVars._type === 'dict') {
      const max = PlistRenderer.ENV_LISTED;
      const seen = new Set();
      let listed = 0, more = 0;
      for (const e of PlistRenderer._entries(envVars, look('EnvironmentVariables'))) {
        if (!e.key.startsWith('DYLD_') || seen.has(e.key)) continue;
        seen.add(e.key);
        if (e.key === 'DYLD_INSERT_LIBRARIES') {
          warnings.push({ sev: 'critical', label: 'DYLD_INSERT_LIBRARIES injection — loads malicious dylib into all processes' });
        } else if (listed++ < max) {
          warnings.push({ sev: 'high', label: 'DYLD environment variable: ' + PlistRenderer._cutKey(e.key) + ' — potential library hijacking' });
        } else more++;
      }
      if (more) warnings.push({ sev: 'high', label: `… ${more.toLocaleString('en-US')} more DYLD environment variables (the list shows ${max.toLocaleString('en-US')})` });
    }

    for (const l of looks) if (l.cut) warnings.push({ sev: 'medium', label: 'Read only in part: ' + PlistRenderer._lookCutText(l.key) });

    // Suspicious paths in any string values
    if (/\/tmp\/|\/var\/tmp\/|\/Users\/Shared\//.test(allText)) {
      warnings.push({ sev: 'medium', label: 'References to temporary/writable directories — common malware staging area' });
    }

    // Base64 encoded content
    const b64 = allText.match(/[A-Za-z0-9+/=]{60,}/g);
    if (b64 && b64.length) {
      warnings.push({ sev: 'medium', label: 'Large base64-encoded string(s) detected — potential obfuscated payload' });
    }

    return warnings;
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  analyzeForSecurity(buffer, fileName)
  // ══════════════════════════════════════════════════════════════════════════

  analyzeForSecurity(buffer, fileName) {
    const bytes = new Uint8Array(buffer instanceof ArrayBuffer ? buffer : buffer.buffer || buffer);
    const format = PlistRenderer.detectFormat(bytes);

    const findings = {
      risk: 'low',
      hasMacros: false,
      macroSize: 0,
      macroHash: '',
      autoExec: [],
      modules: [],
      externalRefs: [],
      metadata: {},
      signatureMatches: [],
      interestingStrings: [],
    };

    // ── Parse ────────────────────────────────────────────────────────────
    let root = null;
    const notes = { limits: [], damage: [] };
    try {
      if (format.type === 'binary') {
        root = this._parseBinaryPlist(bytes, notes);
        findings.metadata.format = 'Binary Property List (bplist' + format.version + ')';
      } else if (format.type === 'xml') {
        const encoding = format.encoding || 'utf-8';
        const text = new TextDecoder(encoding, { fatal: false }).decode(bytes);
        root = this._parseXmlPlist(text);
        findings.metadata.format = 'XML Property List';
      } else {
        // Try XML as fallback
        const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        root = this._parseXmlPlist(text);
        findings.metadata.format = 'XML Property List';
      }
    } catch (e) {
      findings.metadata.format = 'Property List (parse error)';
      findings.metadata.parseError = PlistRenderer._metaValue(e.message);
      // Its keys (a launch agent's program, its arguments) were not read.
      analysisIncomplete(findings, 'the property list could not be read', e.message, 'medium');
      return findings;
    }

    // Structure that did not read (medium) and caps reached (info).
    if (notes.damage.length) analysisIncomplete(findings, 'the property list is damaged: part of it was not read', notes.damage.join('; '), 'medium');
    if (notes.limits.length) analysisIncomplete(findings, 'the property list was read only in part', notes.limits.join('; '), 'info');

    if (!root) return findings;

    // ── Classification ───────────────────────────────────────────────────
    const classification = this._classify(root, fileName);
    const meta = PlistRenderer._metaValue;
    findings.metadata.classification = classification.label;
    findings.metadata.topLevelType = root._type;
    if (root._type === 'dict') findings.metadata.keyCount = String(root._entries.length);

    // ── Extract identity info ────────────────────────────────────────────
    // Each value from the file written into the metadata is cut
    // (_metaValue); the checks below read the values themselves.
    const label = this._getStringValue(root, 'Label');
    if (label) findings.metadata.label = meta(label);

    const bundleId = this._getStringValue(root, 'CFBundleIdentifier');
    if (bundleId) findings.metadata.bundleIdentifier = meta(bundleId);

    const bundleName = this._getStringValue(root, 'CFBundleName') || this._getStringValue(root, 'CFBundleDisplayName');
    if (bundleName) findings.metadata.bundleName = meta(bundleName);

    const bundleExec = this._getStringValue(root, 'CFBundleExecutable');
    if (bundleExec) findings.metadata.executable = meta(bundleExec);

    const program = this._getStringValue(root, 'Program');
    if (program) findings.metadata.program = meta(program);

    // What the analysis reads by name, each key within a bound of its own.
    const looks = [];
    const look = (key) => { const l = PlistRenderer._look(key); looks.push(l); return l; };
    const progArgs = this._getValue(root, 'ProgramArguments');
    let argText = '';
    if (progArgs && progArgs._type === 'array') {
      argText = PlistRenderer._joined(progArgs, ' ', look('ProgramArguments'));
      findings.metadata.programArguments = meta(argText);
    }

    // ── Collect all strings for scanning ─────────────────────────────────
    const allStrings = [];
    this._collectStrings(root, allStrings);
    const allText = allStrings.join('\n');

    // ── Pattern scanning ─────────────────────────────────────────────────
    const matchedLabels = new Set();
    let criticalCount = 0, highCount = 0, mediumCount = 0;

    // INVARIANT — synchronous-only loop. The `SUSPICIOUS_PATTERNS` table is
    // a shared static; we reset `p.re.lastIndex = 0` and iterate the
    // canonical instance instead of cloning via
    // `new RegExp(p.re.source, p.re.flags)` (saves ~10 KB allocation per
    // scan across the full pattern table). This is safe ONLY while the
    // loop body is fully synchronous — adding an `await` here would let a
    // second concurrent `analyzeForSecurity()` reset `lastIndex` mid-
    // iteration and corrupt our walk. If you ever make this async, restore
    // the per-scan clone for every `g`-flagged pattern.
    for (const p of PlistRenderer.SUSPICIOUS_PATTERNS) {
      p.re.lastIndex = 0;
      const re = p.re;
      const matches = [];
      let m;
      while ((m = re.exec(allText)) !== null) {
        matches.push(m[0]);
        if (matches.length >= 20) break;
      }
      if (matches.length > 0 && !matchedLabels.has(p.label)) {
        matchedLabels.add(p.label);
        findings.signatureMatches.push({
          label: p.label,
          description: p.desc,
          mitre: p.mitre,
          severity: p.sev,
          count: matches.length,
          sample: matches[0].substring(0, 120),
          highlight: matches[0],
        });
        if (p.sev === 'critical') criticalCount++;
        else if (p.sev === 'high') highCount++;
        else mediumCount++;
      }
    }

    // ── Persistence-specific checks ──────────────────────────────────────
    const isLaunch = classification.type === 'launchagent' || classification.type === 'launchdaemon';

    if (isLaunch) {
      // Hidden label
      if (label && label.startsWith('.') && !matchedLabels.has('Hidden LaunchAgent Label')) {
        findings.signatureMatches.push({
          label: 'Hidden LaunchAgent Label',
          description: 'Dot-prefixed Label "' + label + '" hides from casual directory listings (ls without -a)',
          mitre: 'T1564.001',
          severity: 'high',
          count: 1,
          sample: label,
          highlight: label,
        });
        highCount++;
      }

      // RunAtLoad + dangerous combo
      const runAtLoad = this._getValue(root, 'RunAtLoad');
      if (runAtLoad && runAtLoad._value === true) {
        const execTarget = program || argText;
        if (/\/bin\/(?:ba)?sh\b/.test(execTarget)) {
          if (!matchedLabels.has('RunAtLoad Shell Execution')) {
            findings.signatureMatches.push({
              label: 'RunAtLoad Shell Execution',
              description: 'RunAtLoad: true with shell interpreter — executes shell commands on every login/boot',
              mitre: 'T1543.004',
              severity: 'critical',
              count: 1,
              sample: execTarget.substring(0, 120),
              highlight: 'RunAtLoad',
            });
            criticalCount++;
          }
        }
      }

      // KeepAlive persistence
      const keepAlive = this._getValue(root, 'KeepAlive');
      if (keepAlive && (keepAlive._value === true || keepAlive._type === 'dict') && runAtLoad && runAtLoad._value === true) {
        findings.signatureMatches.push({
          label: 'Aggressive Persistence',
          description: 'KeepAlive + RunAtLoad combination — process restarts automatically if terminated',
          mitre: 'T1543.004',
          severity: 'high',
          count: 1,
          sample: 'KeepAlive=true, RunAtLoad=true',
          highlight: 'KeepAlive',
        });
        highCount++;
      }

      // Short StartInterval
      const interval = this._getValue(root, 'StartInterval');
      if (interval && interval._type === 'integer' && interval._value < 300) {
        findings.signatureMatches.push({
          label: 'Short Execution Interval',
          description: 'StartInterval of ' + interval._value + ' seconds — may indicate C2 beacon or polling behaviour',
          mitre: 'T1573',
          severity: 'medium',
          count: 1,
          sample: 'StartInterval=' + interval._value,
          highlight: 'StartInterval',
        });
        mediumCount++;
      }
    }

    // ── DYLD injection check ─────────────────────────────────────────────
    const envVars = this._getValue(root, 'EnvironmentVariables');
    // Once, however many entries name the key (the first is the sample).
    if (envVars && envVars._type === 'dict') {
      const named = PlistRenderer._entries(envVars, look('EnvironmentVariables')).filter(e => e.key === 'DYLD_INSERT_LIBRARIES');
      if (named.length) {
        const e = named[0];
        findings.signatureMatches.push({
          label: 'DYLD_INSERT_LIBRARIES Injection',
          description: 'Injects a dynamic library into all child processes — classic macOS code injection technique',
          mitre: 'T1574.006',
          severity: 'critical',
          count: named.length,
          sample: e.key + '=' + (e.value._value || '').substring(0, 100),
          highlight: 'DYLD_INSERT_LIBRARIES',
        });
        criticalCount++;
      }
    }

    // ── TCC / accessibility keys ─────────────────────────────────────────
    const allKeys = new Set();
    this._collectKeys(root, allKeys);
    for (const k of allKeys) {
      if (PlistRenderer.TCC_KEYS.has(k) && !matchedLabels.has('TCC: ' + k)) {
        matchedLabels.add('TCC: ' + k);
        findings.signatureMatches.push({
          label: 'TCC/Privacy Key: ' + k,
          description: 'References macOS Transparency, Consent, and Control (TCC) framework — may request or manipulate privacy permissions',
          mitre: 'T1548',
          severity: 'medium',
          count: 1,
          sample: k,
          highlight: k,
        });
        mediumCount++;
      }
    }

    // ── URL scheme detection ─────────────────────────────────────────────
    const urlTypes = this._getValue(root, 'CFBundleURLTypes');
    if (urlTypes && urlTypes._type === 'array') {
      const urlLook = look('CFBundleURLTypes');
      for (const item of PlistRenderer._items(urlTypes, urlLook)) {
        if (item._type === 'dict') {
          const schemes = this._getValue(item, 'CFBundleURLSchemes', urlLook);
          if (schemes && schemes._type === 'array') {
            const schemeNames = [];
            for (const s of PlistRenderer._items(schemes, urlLook)) {
              if (s._value && PlistRenderer._spend(urlLook, String(s._value).length)) schemeNames.push(s._value);
            }
            if (schemeNames.length) {
              findings.signatureMatches.push({
                label: 'URL Scheme Registration',
                description: 'Registers custom URL scheme handler(s): ' + schemeNames.join(', '),
                mitre: 'T1071',
                severity: 'low',
                count: schemeNames.length,
                sample: schemeNames.join(', '),
                highlight: schemeNames[0],
              });
            }
          }
        }
      }
    }

    // What was looked up by name and not read: it can be what rates the
    // file (a program's arguments, the environment).
    for (const l of looks) {
      if (l.cut) analysisIncomplete(findings, 'the value of ' + l.key + ' was read only in part', PlistRenderer._lookCutText(l.key), 'medium');
    }

    // ── Extract IOCs ─────────────────────────────────────────────────────
    // allText is a concatenation of all string leaves, so regex-index offsets
    // here are offsets into that synthesised string — NOT into the displayed
    // XML source. That's intentional: click-to-focus navigation uses
    // _highlightText (the raw matched text) to find a row in the plaintext
    // table rather than relying on a byte offset.
    let truncatedEmitted = false;
    const emitTruncation = (reason) => {
      if (truncatedEmitted) return;
      truncatedEmitted = true;
      pushIOC(findings, {
        type: IOC.INFO,
        value: `IOC extraction truncated — ${reason}. Additional indicators may be present in the plist.`,
        severity: 'info',
        bucket: 'externalRefs',
      });
    };

    // URLs — pushIOC will auto-emit IOC.DOMAIN / IOC.IP siblings via tldts
    // when the host resolves to a registrable domain or raw IP literal.
    const urlRe = /https?:\/\/[^\s"'<>\])}]{6,200}/gi;
    const seenUrls = new Set();
    let um;
    while ((um = urlRe.exec(allText)) !== null) {
      if (!seenUrls.has(um[0])) {
        seenUrls.add(um[0]);
        pushIOC(findings, {
          type: IOC.URL, value: um[0], severity: 'medium',
          highlightText: um[0],
          bucket: 'externalRefs',
        });
      }
      if (findings.externalRefs.length >= 100) { emitTruncation('URL cap (100) reached'); break; }
    }

    // IPs
    const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g;
    const seenIPs = new Set();
    while ((um = ipRe.exec(allText)) !== null) {
      // Version-string suppression — see `looksLikeIpVersionString`
      // (constants.js) for the threshold rationale. Port-bearing matches
      // bypass the filter via the explicit colon-prefix check below.
      const ipPart = um[0].split(':')[0];
      const hasPort = um[0].includes(':');
      if (!hasPort && looksLikeIpVersionString(ipPart)) continue;
      if (!seenIPs.has(um[0])) {
        seenIPs.add(um[0]);
        pushIOC(findings, {
          type: IOC.IP, value: um[0], severity: 'medium',
          highlightText: um[0],
          bucket: 'externalRefs',
        });
      }
      if (findings.externalRefs.length >= 150) { emitTruncation('IP cap reached'); break; }
    }

    // File paths
    const pathRe = /(?:\/(?:Users|tmp|var|etc|Library|Applications|System|bin|usr|opt|private)\/[^\s"'<>]{4,200})/g;
    const seenPaths = new Set();
    while ((um = pathRe.exec(allText)) !== null) {
      if (!seenPaths.has(um[0])) {
        seenPaths.add(um[0]);
        pushIOC(findings, {
          type: IOC.FILE_PATH, value: um[0], severity: 'info',
          highlightText: um[0],
          bucket: 'externalRefs',
        });
      }
      if (findings.externalRefs.length >= 200) { emitTruncation('file-path cap reached'); break; }
    }

    // Bare domains — emit as IOC.DOMAIN via `pushBareDomain`, which
    // validates each candidate against tldts's public-suffix list.
    // `IOC.HOSTNAME` is reserved for structured-source host references
    // (cert CN, EVTX machine, LNK tracker) where the value is not a
    // registrable domain — see CONTRIBUTING.md § IOC Taxonomy.
    //
    // The regex is deliberately loose (any multi-label dotted
    // identifier, 2–6 labels, each RFC 1035-valid). tldts does the
    // real filtering inside `pushBareDomain`: `isIcann === true`
    // accepts every public TLD (.pro, .lol, .app, .dev, .shop,
    // .online, …) without a hardcoded whitelist, and rejects noise
    // (`main.py`, `build.1.2.3`, `foo.xyzzy`).
    /* safeRegex: builtin */
    const domRe = /\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){1,5}\b/gi;
    const seenDomains = new Set();
    while ((um = domRe.exec(allText)) !== null) {
      const d = um[0].toLowerCase();
      if (seenDomains.has(d)) continue;
      seenDomains.add(d);
      pushBareDomain(findings, d, {
        severity: 'info',
        highlightText: um[0],
        bucket: 'externalRefs',
      });
      if (findings.externalRefs.length >= 250) { emitTruncation('domain cap reached'); break; }
    }

    // Mirror signatureMatches into externalRefs as IOC.PATTERN so the
    // Summary sidebar and Share view see every detection the viewer
    // surfaces (Detection → IOC parity).
    //
    // Each detection carries a `highlight` string naming the concrete XML
    // token that triggered it (e.g. a matched regex hit, or a key name like
    // "RunAtLoad" / "StartInterval" / "DYLD_INSERT_LIBRARIES"). Threading it
    // through as `highlightText` lets `_navigateToFinding` locate the line
    // in the XML Source pane and flash it — without this, clicking a Pattern
    // row in the sidebar silently no-ops because the mirrored "Label —
    // description" string never literally appears in the rendered source.
    for (const sm of findings.signatureMatches) {
      pushIOC(findings, {
        type: IOC.PATTERN,
        value: `${sm.label} — ${sm.description}`,
        severity: sm.severity || 'medium',
        highlightText: sm.highlight || undefined,
        bucket: 'externalRefs',
      });
    }

    // ── Risk assessment ──────────────────────────────────────────────────
    if (criticalCount >= 1) escalateRisk(findings, 'critical');
    else if (highCount >= 2 || (highCount >= 1 && mediumCount >= 2)) escalateRisk(findings, 'high');
    else if (highCount >= 1 || mediumCount >= 3) escalateRisk(findings, 'medium');
    else if (mediumCount >= 1 || findings.signatureMatches.length > 0) escalateRisk(findings, 'low');

    // Boost risk for LaunchDaemon (runs as root)
    if (classification.type === 'launchdaemon' && findings.risk === 'medium') {
      escalateRisk(findings, 'high');
    }

    // ── Augmented buffer for YARA scanning ───────────────────────────────
    // For XML plists, YARA must scan the *same* bytes that are shown in the
    // "XML Source" viewer (and stored on wrap._rawText). If we scanned a
    // synthesised string-dump instead, the byte offsets YARA reports would
    // not correspond to positions in the XML, and clicking a finding would
    // highlight the wrong line. For binary plists there is no displayed
    // source, so scanning the string-dump of the parsed tree is fine.
    let augBytes;
    if (format.type === 'xml') {
      const encoding = format.encoding || 'utf-8';
      const xml = new TextDecoder(encoding, { fatal: false }).decode(bytes);
      augBytes = new TextEncoder().encode(xml);
    } else {
      let augmented = allText;
      if (findings.externalRefs.length > 0) {
        augmented += '\n=== EXTRACTED PLIST IOCS ===\n';
        for (const ref of findings.externalRefs) {
          augmented += ref.url + '\n';
        }
      }
      augBytes = new TextEncoder().encode(augmented);
    }
    findings.augmentedBuffer = augBytes.buffer;

    return findings;
  }
}
