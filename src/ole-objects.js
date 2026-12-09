'use strict';
// ════════════════════════════════════════════════════════════════════════════
// ole-objects.js — embedded OLE objects in documents
//
// The same object shapes turn up in RTF (`\objdata`, OLE 1.0), Word / Excel
// 97-2003 (ObjectPool/_NNN and MBD* storages) and OOXML
// (compound files under an embeddings/ folder). Each is classified from its own
// data: the class from the OLE 1.0 header or \x01CompObj, the storage
// CLSID, and the streams inside it —
//
//   \x01Ole10Native   OLE Package: a file (name, source, drop path, bytes)
//   Equation Native   Equation Editor; an over-long MTEF font name is the
//                     CVE-2017-11882 / CVE-2018-0802 overflow
//   \x01Ole           monikers; a URL here is an OLE2Link (CVE-2017-0199)
//   WordDocument …    an embedded Office document
//
//   OleObjects.fromRtf(parsed)        → objects   (RtfRenderer.parseObjects)
//   OleObjects.fromCfb(cfb, label)    → objects   (storages inside a CFB)
//   OleObjects.fromZip(zip)           → Promise<objects>  (OOXML embeddings)
//   OleObjects.apply(findings, objs)  → Uint8Array[]  (pieces for YARA);
//                                       lists the payloads on
//                                       findings._innerFiles (contents scan)
//                                       and the objects, without their
//                                       bytes, on findings.oleObjects
//   OleObjects.renderSection(objs, wrap) → HTMLElement | null
//
// Each object: { index, source, className, kind, flags, declaredClass,
// size, data, clsid, streams, details[], verdicts[{sev,label}], iocs[],
// payloads[{name,data}] }. Payloads open via the `open-inner-file` event.
//
// Depends on: constants.js (IOC, pushIOC, escalateRisk), ole-cfb-parser.js
// ════════════════════════════════════════════════════════════════════════════
const OleObjects = {

  // OLE class names (lower case) with a known abuse history. Presence of
  // the common ones is medium: legacy documents use Equation Editor,
  // MathType, packages and links legitimately. The exploit shapes
  // (overflowing MTEF font, remote moniker, executable package, spoofed
  // class, obfuscated hex) are what raise an object to high / critical.
  RISKY_CLASSES: {
    'equation.3':        { family: 'Equation Editor (EQNEDT32, removed in 2018 after CVE-2017-11882 / CVE-2018-0802)', sev: 'medium' },
    'equation.2':        { family: 'Equation Editor (EQNEDT32, removed in 2018 after CVE-2017-11882 / CVE-2018-0802)', sev: 'medium' },
    'equation.dsmt4':    { family: 'MathType equation', sev: 'medium' },
    'ole2link':          { family: 'linked OLE object (OLE2Link) — loads its source when updated', sev: 'medium' },
    'package':           { family: 'OLE Package — carries a file that runs on double-click', sev: 'medium' },
    'htmlfile':          { family: 'HTML document via OLE (CVE-2017-0199 family)', sev: 'high' },
    'msforms.htmlfile':  { family: 'HTML document via OLE (MSForms)', sev: 'high' },
    'otkloadr.wrassembly.1': { family: 'otkloadr.WRAssembly — loads non-ASLR msvcr71.dll for exploit chains', sev: 'high' },
    'shockwaveflash.shockwaveflash': { family: 'Shockwave Flash object', sev: 'high' },
  },

  // Storage CLSIDs of an embedded compound file.
  RISKY_CLSIDS: {
    '0002CE02-0000-0000-C000-000000000046': { name: 'Microsoft Equation 3.0', family: 'Equation Editor (EQNEDT32, removed in 2018 after CVE-2017-11882 / CVE-2018-0802)', sev: 'medium' },
    '0002CE03-0000-0000-C000-000000000046': { name: 'MathType Equation', family: 'MathType equation', sev: 'medium' },
    '00000300-0000-0000-C000-000000000046': { name: 'StdOleLink', family: 'linked OLE object (OLE2Link) — loads its source when updated', sev: 'medium' },
    '0003000C-0000-0000-C000-000000000046': { name: 'OLE Package', family: 'OLE Package — carries a file that runs on double-click', sev: 'medium' },
    'F20DA720-C02F-11CE-927B-0800095AE340': { name: 'OLE Package', family: 'OLE Package — carries a file that runs on double-click', sev: 'medium' },
    '3050F4D8-98B5-11CF-BB82-00AA00BDCE0B': { name: 'HTML Application', family: 'HTA via OLE (CVE-2017-0199 family)', sev: 'critical' },
    '25336920-03F9-11CF-8FD0-00AA00686F13': { name: 'HTML Document', family: 'HTML document via OLE (CVE-2017-0199 family)', sev: 'high' },
    '06290BD3-48AA-11D2-8432-006008C3FBFC': { name: 'Script Moniker', family: 'Script moniker (CVE-2017-8570)', sev: 'critical' },
    'ECABB0C7-7F19-11D2-978E-0000F8757E2A': { name: 'SOAP Moniker', family: 'SOAP moniker (CVE-2017-8759)', sev: 'critical' },
    'D27CDB6E-AE6D-11CF-96B8-444553540000': { name: 'Shockwave Flash', family: 'Shockwave Flash object', sev: 'high' },
  },

  DANGEROUS_EXT: /\.(exe|dll|scr|com|pif|cpl|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|wsc|hta|lnk|inf|reg|sct|chm|jar|url|iso|img|vhdx?)$/i,
  CFB_MAGIC: [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
  MAX_OBJECTS: 64,
  MAX_EMBEDDING_BYTES: 32 * 1024 * 1024,
  // How long `fromZip` reads for (PARSER_LIMITS.PARTS_READ_MS).
  get READ_MS() {
    return (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.PARTS_READ_MS) || 2000;
  },
  SEV_RANK: { critical: 4, high: 3, medium: 2, low: 1, info: 0 },

  // ── Object records ────────────────────────────────────────────────────────

  _new(index, source) {
    return {
      index, source, className: '', kind: 'embedded', flags: [], declaredClass: '',
      size: 0, data: null, clsid: '', streams: [],
      details: [], verdicts: [], iocs: [], payloads: [],
    };
  },

  // One verdict per family: the class name, storage CLSID and stream
  // names often say the same thing three ways.
  _verdict(o, sev, label, family) {
    const key = family || label;
    const prev = o.verdicts.find(v => v.key === key);
    if (!prev) { o.verdicts.push({ sev, label, key }); return; }
    if ((OleObjects.SEV_RANK[sev] || 0) > (OleObjects.SEV_RANK[prev.sev] || 0)) prev.sev = sev;
  },

  _linkTarget(o, s) {
    s = (s || '').trim();
    if (!s) return false;
    if (/^(https?|ftp|file):\/\//i.test(s)) o.iocs.push({ type: IOC.URL, value: s, severity: 'high' });
    else if (/^\\\\[^\\]+\\/.test(s)) o.iocs.push({ type: IOC.UNC_PATH, value: s, severity: 'high' });
    else if (/^[a-z]:\\/i.test(s)) o.iocs.push({ type: IOC.FILE_PATH, value: s, severity: 'medium' });
    else return false;
    o.details.push('Link source: ' + s);
    return true;
  },

  _classify(o) {
    const clsLow = (o.className || '').toLowerCase();
    let info = OleObjects.RISKY_CLASSES[clsLow];
    if (!info && /^shockwaveflash\.shockwaveflash/.test(clsLow)) info = OleObjects.RISKY_CLASSES['shockwaveflash.shockwaveflash'];
    if (info) OleObjects._verdict(o, info.sev, `class ${o.className} — ${info.family}`, info.family);
    return info;
  },

  _finish(o) {
    if (!o.verdicts.length) OleObjects._verdict(o, 'info', `embedded ${o.className || 'OLE'} object`);
    return o;
  },

  // ── RTF \objdata (OLE 1.0) ─────────────────────────────────────────────────

  // `raw`: [{ offset, flags, declaredClass, bytes, obfuscation }]
  fromRtf(raw) {
    const out = [];
    raw.forEach((r, index) => {
      const o = OleObjects._new(index, `\\objdata #${index + 1}`);
      Object.assign(o, { flags: r.flags, declaredClass: r.declaredClass, size: r.bytes.length, data: r.bytes });
      const ole1 = OleObjects.parseOle1(r.bytes);
      let native = null;
      if (ole1) {
        o.className = ole1.className;
        if (ole1.linked) {
          o.kind = 'linked';
          OleObjects._linkTarget(o, ole1.topic);
          if (ole1.item) o.details.push('Link item: ' + ole1.item);
        } else {
          native = ole1.native;
          if (ole1.nativeTruncated) o.details.push(`Native data truncated (header says ${ole1.nativeDeclared} bytes)`);
        }
      } else if (r.bytes.length) {
        const at = OleObjects._indexOf(r.bytes, OleObjects.CFB_MAGIC);
        if (at >= 0) native = r.bytes.subarray(at);
        OleObjects._verdict(o, 'medium', 'malformed OLE 1.0 header' + (at >= 0 ? ` (compound file found at +${at})` : ''));
      }
      if (r.obfuscation.length) {
        OleObjects._verdict(o, 'high', `\\objdata hex obfuscated with ${r.obfuscation.join(', ')} — Word ignores them, scanners may not`);
      }
      if (r.flags.includes('objupdate')) o.details.push('\\objupdate — object refreshes when the document opens');
      OleObjects._classify(o);
      if (o.declaredClass && o.className && o.declaredClass.toLowerCase() !== o.className.toLowerCase()) {
        OleObjects._verdict(o, 'high', `\\objclass "${o.declaredClass}" disagrees with the object data ("${o.className}")`);
      }
      if (o.kind === 'linked' && r.flags.includes('objupdate')) {
        OleObjects._verdict(o, 'high', 'linked object fetched automatically on open (\\objupdate)');
      }
      const clsLow = o.className.toLowerCase();
      if (native && native.length) {
        if (OleObjects._startsWith(native, OleObjects.CFB_MAGIC)) {
          OleObjects._inspectCfbBytes(native, o);
        } else if (clsLow === 'package') {
          OleObjects._inspectPackage(OleObjects.parseOleNative(native, false), o);
        } else if (/^equation\./.test(clsLow)) {
          OleObjects._inspectEquation(native, o);
          o.payloads.push({ name: `object${index + 1}-equation.bin`, data: native });
        } else {
          o.payloads.push({ name: `object${index + 1}-${(clsLow.replace(/[^a-z0-9.]+/g, '') || 'native')}.bin`, data: native });
        }
      }
      out.push(OleObjects._finish(o));
    });
    return out;
  },

  // OLE 1.0 ObjectHeader + EmbeddedObject / LinkedObject (MS-OLEDS 2.2).
  parseOle1(b) {
    if (!b || b.length < 16) return null;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const version = dv.getUint32(0, true), formatId = dv.getUint32(4, true);
    if (formatId !== 1 && formatId !== 2) return null;
    let o = 8;
    const lpas = () => {
      if (o + 4 > b.length) throw new Error('short');
      const n = dv.getUint32(o, true); o += 4;
      if (n > 4096 || o + n > b.length) throw new Error('bad string');
      const s = OleObjects._latin1(b.subarray(o, o + n)).replace(/\0[\s\S]*$/, '');
      o += n; return s;
    };
    try {
      const r = { version, formatId, linked: formatId === 1 };
      r.className = lpas();
      if (!/^[\x20-\x7e]*$/.test(r.className)) return null;
      r.topic = lpas();
      r.item = lpas();
      if (r.linked) {
        r.network = lpas();
        if (o + 8 <= b.length) { o += 4; r.updateOption = dv.getUint32(o, true); o += 4; }
        r.native = new Uint8Array(0);
        return r;
      }
      if (o + 4 > b.length) return r;
      const declared = dv.getUint32(o, true); o += 4;
      r.nativeDeclared = declared;
      r.native = b.subarray(o, Math.min(b.length, o + declared));
      r.nativeTruncated = o + declared > b.length;
      return r;
    } catch (_) { return null; } // loupe-allow:silent-catch — malformed header; caller falls back to a CFB scan
  },

  // Ole10Native / Package native data (MS-OLEDS Packager format).
  parseOleNative(b, withSize) {
    if (!b || b.length < 8) return null;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    let o = (withSize ? 4 : 0) + 2;
    const z = () => {
      const s = o;
      while (o < b.length && b[o] !== 0 && o - s < 1024) o++;
      const str = OleObjects._latin1(b.subarray(s, o));
      o++; return str;
    };
    const r = { label: z(), srcPath: z(), tmpPath: '', data: null };
    if (o + 8 > b.length) return r;
    r.type = dv.getUint32(o, true); o += 4;
    const tlen = dv.getUint32(o, true); o += 4;
    if (tlen > 4096 || o + tlen > b.length) return r;
    r.tmpPath = OleObjects._latin1(b.subarray(o, o + tlen)).replace(/\0[\s\S]*$/, '');
    o += tlen;
    if (o + 4 > b.length) return r;
    const size = dv.getUint32(o, true); o += 4;
    r.declared = size;
    r.data = b.subarray(o, Math.min(b.length, o + size));
    return r;
  },

  // \x01CompObj (MS-OLEDS 2.3.8): user type, clipboard format, ProgID.
  parseCompObj(b) {
    if (!b || b.length < 32) return null;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    let o = 28;
    const lpas = () => {
      if (o + 4 > b.length) return '';
      const n = dv.getUint32(o, true); o += 4;
      if (n === 0 || n > 4096 || o + n > b.length) { if (n > 4096) o = b.length; return ''; }
      const s = OleObjects._latin1(b.subarray(o, o + n)).replace(/\0[\s\S]*$/, '');
      o += n; return s;
    };
    const userType = lpas();
    if (o + 4 <= b.length) {
      const m = dv.getUint32(o, true);
      if (m === 0xFFFFFFFF || m === 0xFFFFFFFE) o += 8;
      else lpas();
    }
    const progId = lpas();
    return { userType, progId: /^[\x20-\x7e]*$/.test(progId) ? progId : '' };
  },

  // ── Compound files ────────────────────────────────────────────────────────

  // Object storages in a document's own CFB: ObjectPool/_NNN (Word),
  // MBD* (Excel), and the root itself when it is an object (OOXML
  // oleObject*.bin).
  fromCfb(cfb, label) {
    const out = [];
    const prefixes = new Set();
    for (const name of cfb.streams.keys()) {
      const m = /^(objectpool\/_[^/]+|mbd[0-9a-f]+)\//.exec(name);
      if (m) prefixes.add(m[1]);
    }
    const rootIsObject = ['\x01ole10native', 'equation native', '\x01ole', '\x01compobj']
      .some(n => cfb.streams.has(n)) && !OleObjects._officeExt(cfb.streams);
    if (rootIsObject) prefixes.add('');
    for (const p of [...prefixes].sort()) {
      if (out.length >= OleObjects.MAX_OBJECTS) break;
      const streams = new Map();
      let size = 0;
      for (const [name, data] of cfb.streams) {
        if (p && !name.startsWith(p + '/')) continue;
        const rel = p ? name.slice(p.length + 1) : name;
        streams.set(rel, data); size += data.length;
      }
      const clsid = p ? (cfb.storageClsids && cfb.storageClsids.get(p)) || '' : cfb.rootClsid || '';
      const o = OleObjects._new(out.length, (label ? label + (p ? '/' : '') : '') + (p ? OleObjects._displayPath(p) : ''));
      o.size = size;
      // The storage's streams back to back: YARA input.
      if (size <= OleObjects.MAX_EMBEDDING_BYTES) {
        o.data = new Uint8Array(size);
        let at = 0;
        for (const d of streams.values()) { o.data.set(d, at); at += d.length; }
      }
      OleObjects._inspectStreams(streams, clsid, o);
      // A stored embedded document (.doc / .xls) inside a .doc: offer it.
      if (!o.payloads.length) {
        const ext = OleObjects._officeExt(streams);
        const main = ext && (streams.get('worddocument') || streams.get('workbook') || streams.get('book'));
        if (main) o.payloads.push({ name: `${OleObjects._safeName(o.source)}-${ext === 'doc' ? 'WordDocument' : 'Workbook'}.bin`, data: main });
      }
      out.push(OleObjects._finish(o));
    }
    return out;
  },

  // OOXML: every compound file in an embeddings/ folder, in two passes, so
  // that nothing a header declares or a refused read costs is taken from
  // the embeddings that are what they say:
  //   1. The embeddings whose header declares at most MAX_EMBEDDING_BYTES,
  //      in name order: each is read only up to its declared size, so one
  //      that unpacks to more is stopped there (`InnerFiles.readZipEntry`).
  //      An embedding that unpacks to its declared size is kept while the
  //      kept bytes fit in twice MAX_EMBEDDING_BYTES; the reads stop at
  //      MAX_OBJECTS objects found.
  //   2. Then those that declare more, and those of the first pass that
  //      did not unpack to their declared size, in name order: each is
  //      read up to MAX_EMBEDDING_BYTES of what really comes out, in what
  //      is left of the kept bytes.
  // The loop reads under a clock of its own: READ_MS from its start, or
  // `clock` ({ deadline, signal }, as `InnerFiles.readZipEntry` takes it),
  // looked at between reads and inside each. Once it has run out no more
  // embeddings are read.
  // The embeddings that were not read (for their size, because they would
  // not unpack, past MAX_OBJECTS, or past the clock) are named on the list
  // (`notRead`: [{ name, why: 'size' | 'unreadable' | 'limit' | 'time' }])
  // and `apply` says so.
  async fromZip(zip, clock) {
    const out = [];
    out.notRead = [];
    if (!zip || !zip.files) return out;
    const c = Object.assign({ deadline: Date.now() + OleObjects.READ_MS }, clock);
    const names = Object.keys(zip.files)
      .filter(n => !zip.files[n].dir && /(^|\/)embeddings\/[^/]+$/i.test(n))
      .sort();
    const cap = OleObjects.MAX_EMBEDDING_BYTES;
    const later = [];
    let total = 0;
    // Resolves [data, why]: why is '' when the bytes came out.
    const read = async (entry, max, info) => {
      try {
        const data = await InnerFiles.readZipEntry(entry, max, null, info, c);
        // Null: damaged or encrypted, there is nothing to read in it.
        return data ? [data, ''] : [null, 'unreadable'];
      } catch (e) { return [null, e && e.innerWhy === 'size' ? 'size' : e && e.innerWhy === 'unpacktime' ? 'time' : 'unreadable']; }
    };
    const keep = (data, name) => {
      total += data.length;
      for (const o of OleObjects.fromCfbBytes(data, name)) { o.index = out.length; out.push(o); }
    };
    // Why no more are read, or ''.
    const spent = () => (out.length >= OleObjects.MAX_OBJECTS ? 'limit' : InnerFiles.late(c) ? 'time' : '');
    for (const name of names) {
      const entry = zip.files[name];
      const declared = entry._data && typeof entry._data.uncompressedSize === 'number' ? entry._data.uncompressedSize : null;
      if (declared == null || declared > cap) { later.push(name); continue; }
      const stop = spent();
      if (stop) { out.notRead.push({ name, why: stop }); continue; }
      if (total + declared > cap * 2) { out.notRead.push({ name, why: 'size' }); continue; }
      const info = {};
      const [data, why] = await read(entry, Math.max(declared, 1), info);
      if (data && !info.differs) { keep(data, name); continue; }
      if ((why === 'unreadable' || why === 'time') && !(info.got > declared)) { out.notRead.push({ name, why }); continue; }
      later.push(name);
    }
    for (const name of later.sort()) {
      const room = Math.min(cap, cap * 2 - total);
      const stop = spent();
      if (stop) { out.notRead.push({ name, why: stop }); continue; }
      if (room <= 0) { out.notRead.push({ name, why: 'size' }); continue; }
      const [data, why] = await read(zip.files[name], room, {});
      if (data) { keep(data, name); continue; }
      out.notRead.push({ name, why });
    }
    // In name order, as the embeddings are.
    out.notRead.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    return out;
  },

  // One stand-alone object compound file (an OOXML embedding, a .ppt
  // ExOleObjStg). An embedded Office document becomes a single object
  // whose payload is the file itself.
  fromCfbBytes(data, name) {
    if (!OleObjects._startsWith(data, OleObjects.CFB_MAGIC)) return [];
    let cfb;
    try { cfb = new OleCfbParser(data).parse(); }
    catch (_) { return []; } // loupe-allow:silent-catch — not a readable compound file
    const objs = OleObjects.fromCfb(cfb, name);
    if (objs.length) return objs;
    const o = OleObjects._new(0, name);
    o.size = data.length;
    OleObjects._inspectStreams(cfb.streams, cfb.rootClsid || '', o);
    const base = OleObjects._safeName(name.split('/').pop().replace(/\.bin$/i, ''));
    o.payloads = [{ name: base + '.' + (OleObjects._officeExt(cfb.streams) || 'cfb'), data }];
    return [OleObjects._finish(o)];
  },

  // PowerPoint 97-2003 keeps each OLE object (and the VBA project) as an
  // ExOleObjStg record (type 0x1011) in the PowerPoint Document stream;
  // recInstance 1 means a u32 size followed by zlib data. Returns the
  // compound files, in stream order.
  //
  // Every step moves on by a record's 8-byte header at least, so the walk
  // ends within the stream's length / 8 steps. It keeps MAX_OBJECTS
  // compound files, as before, each of at most MAX_EMBEDDING_BYTES. A
  // compressed record is looked at by its first 8 bytes out
  // (Decompressor.inflateHead, in JS) before anything is inflated: one
  // that is not a compound file costs no more than that. One that is is
  // inflated as inflateSync inflates it (Decompressor.inflateCapped: a
  // stream followed by another reads as it does there), stopped past the
  // cap. The walk's work is bounded by its clock: `deadline` (a Date.now()
  // value; none when not given) is looked at before each record and for
  // each 64 KiB an inflate gives; past it the walk stops there.
  // What was not read goes on `read` when given: `over` (compound files
  // larger than the cap), `failed` (records whose first bytes are a
  // compound file's and whose inflate then fails), `notRead` (compound
  // files past MAX_OBJECTS), `stopped` ({ at, end }: the record where the
  // clock stopped the walk), `cut` ({ at, len, end }: a record that runs
  // past the stream, after which nothing is read).
  pptStorages(stream, read, deadline) {
    const out = [];
    const r = read || {};
    r.over = 0; r.failed = 0; r.notRead = 0; r.stopped = null; r.cut = null;
    if (!stream || stream.length < 8) return out;
    const dv = new DataView(stream.buffer, stream.byteOffset, stream.byteLength);
    const CAP = OleObjects.MAX_EMBEDDING_BYTES;
    const MAGIC = OleObjects.CFB_MAGIC;
    const inflater = typeof Decompressor !== 'undefined';
    const late = deadline > 0 ? () => Date.now() > deadline : null;
    let pos = 0;
    while (pos + 8 <= stream.length) {
      if (late && late()) { r.stopped = { at: pos, end: stream.length }; break; }
      const verInst = dv.getUint16(pos, true), type = dv.getUint16(pos + 2, true), len = dv.getUint32(pos + 4, true);
      if ((verInst & 0xF) === 0xF) { pos += 8; continue; } // container: walk its children
      const body = pos + 8, end = Math.min(stream.length, body + len);
      if (len > stream.length - body) r.cut = { at: pos, len, end: stream.length };
      if (type === 0x1011 && end > body) {
        let data = stream.subarray(body, end);
        // A compressed one is a u32 size, then a zlib stream.
        const compressed = (verInst >> 4) === 1;
        let head = data;
        if (compressed) head = inflater && data.length > 4 ? Decompressor.inflateHead(data, 4, 'zlib', MAGIC.length) : null;
        if (!head || !OleObjects._startsWith(head, MAGIC)) data = null;
        else if (out.length >= OleObjects.MAX_OBJECTS) { r.notRead++; data = null; }
        else if (compressed) {
          const z = Decompressor.inflateCapped(data, 4, 'zlib', CAP, late);
          if (z && z.stopped) { r.stopped = { at: pos, end: stream.length }; break; }
          data = z && z.data ? z.data : null;
          if (z && z.over) r.over++;
          else if (!data) r.failed++;
        } else if (data.length > CAP) { r.over++; data = null; }
        if (data && OleObjects._startsWith(data, MAGIC)) out.push({ offset: pos, data });
      }
      pos = body + len;
    }
    return out;
  },

  _inspectCfbBytes(native, o) {
    let cfb;
    try { cfb = new OleCfbParser(native).parse(); }
    catch (e) {
      o.details.push('Compound file did not parse: ' + (e && e.message || e));
      o.payloads.push({ name: `object${o.index + 1}.bin`, data: native });
      return;
    }
    OleObjects._inspectStreams(cfb.streams, cfb.rootClsid || '', o);
    const ext = OleObjects._officeExt(cfb.streams);
    o.payloads.push({ name: `object${o.index + 1}.${ext || 'cfb'}`, data: native });
  },

  // `streams`: Map of names relative to the object's storage.
  _inspectStreams(streams, clsid, o) {
    const names = [...streams.keys()];
    o.streams = names;
    o.clsid = clsid;
    const comp = OleObjects.parseCompObj(streams.get('\x01compobj'));
    if (comp && !o.className) o.className = comp.progId || comp.userType || '';
    if (comp && comp.userType) o.details.push('Type: ' + comp.userType);
    OleObjects._classify(o);
    const ci = OleObjects.RISKY_CLSIDS[clsid];
    if (ci && !o.className) o.className = ci.name;
    if (clsid) o.details.push('Storage CLSID: ' + clsid + (ci ? ` (${ci.name})` : ''));
    if (ci) OleObjects._verdict(o, ci.sev, `${ci.name} storage — ${ci.family}`, ci.family);
    o.details.push('Streams: ' + names.map(n => n.replace(/[\x00-\x1f]/g, '')).join(', '));

    const eqn = streams.get('equation native');
    if (eqn) {
      const fam = OleObjects.RISKY_CLASSES[/dsmt/i.test(o.className) ? 'equation.dsmt4' : 'equation.3'].family;
      OleObjects._verdict(o, 'medium', `Equation Native stream — ${fam}`, fam);
      OleObjects._inspectEquation(eqn, o);
    }
    const pkg = streams.get('\x01ole10native');
    if (pkg) OleObjects._inspectPackage(OleObjects.parseOleNative(pkg, true), o);
    const ole = streams.get('\x01ole');
    if (ole && ole.length > 20) {
      let url = false, unc = false;
      for (const s of OleObjects._strings(ole.subarray(20))) {
        if (!OleObjects._linkTarget(o, s)) continue;
        o.kind = 'linked';
        if (/^\\\\/.test(s)) unc = true; else if (!/^[a-z]:\\/i.test(s)) url = true;
      }
      if (url) OleObjects._verdict(o, 'critical', 'moniker fetches a remote resource when the object loads (CVE-2017-0199)');
      else if (unc) OleObjects._verdict(o, 'high', 'moniker points at a network share — loads remotely and can leak NTLM credentials');
    }
    const ext = OleObjects._officeExt(streams);
    if (ext) {
      o.details.push(`Embedded Office document (.${ext})`);
      if (names.some(n => /(^|\/)(vba|_vba_project_cur)(\/|$)/.test(n))) {
        OleObjects._verdict(o, 'medium', `embedded .${ext} carries a VBA project`);
      }
    }
  },

  _officeExt(streams) {
    if (streams.has('worddocument')) return 'doc';
    if (streams.has('workbook') || streams.has('book')) return 'xls';
    if (streams.has('powerpoint document')) return 'ppt';
    return '';
  },

  _inspectPackage(p, o) {
    if (!p) { o.details.push('Package data did not parse'); return; }
    const base = (s) => (s || '').split(/[\\/]/).pop();
    const name = base(p.label) || base(p.srcPath) || base(p.tmpPath) || `object${o.index + 1}.bin`;
    o.details.push(`Packaged file: ${p.label || '—'}` + (p.data ? ` (${p.data.length} bytes)` : ''));
    if (p.srcPath) o.details.push('Source path: ' + p.srcPath);
    if (p.tmpPath) o.details.push('Drops to: ' + p.tmpPath);
    for (const s of [p.srcPath, p.tmpPath]) {
      if (s && /^[a-z]:\\|^\\\\/i.test(s)) o.iocs.push({ type: /^\\\\/.test(s) ? IOC.UNC_PATH : IOC.FILE_PATH, value: s, severity: 'medium' });
    }
    if (!p.data || !p.data.length) return;
    const safe = OleObjects._safeName(name);
    o.payloads.push({ name: safe, data: p.data });
    const mz = p.data[0] === 0x4D && p.data[1] === 0x5A;
    if (mz || OleObjects.DANGEROUS_EXT.test(name)) {
      OleObjects._verdict(o, 'critical', `packaged file "${name}" is ${mz ? 'a Windows executable' : 'an executable / script type'} — runs on double-click`);
      o.iocs.push({ type: IOC.ATTACHMENT, value: name, severity: 'high' });
    }
  },

  // MTEF FONT record with an over-long name: the CVE-2017-11882 /
  // CVE-2018-0802 overflow. Real font names are a few dozen bytes at most.
  _inspectEquation(b, o) {
    if (!b || b.length < 36) return;
    const hdr = b[0] | (b[1] << 8);
    const start = hdr === 0x1C ? 28 : 0;
    const end = Math.min(b.length, start + 256);
    for (let i = start + 5; i + 3 < end; i++) {
      if (b[i] !== 0x08) continue;
      let j = i + 3;
      while (j < b.length && b[j] !== 0 && j - i < 1024) j++;
      if (j - (i + 3) > 40) {
        OleObjects._verdict(o, 'critical', `Equation Editor FONT record with a ${j - (i + 3)}-byte name — CVE-2017-11882 / CVE-2018-0802 overflow shape`);
        return;
      }
    }
  },

  // ── Findings ──────────────────────────────────────────────────────────────

  // Verdicts as Pattern IOCs, link / path / file IOCs, risk. Returns the
  // decoded bytes worth handing to YARA.
  apply(f, objects) {
    const pieces = [];
    // Embeddings `fromZip` did not read: what they hold is not known.
    const notRead = objects && Array.isArray(objects.notRead) ? objects.notRead : [];
    for (const why of ['size', 'unreadable', 'limit', 'time']) {
      const list = notRead.filter(x => x.why === why).map(x => x.name);
      if (!list.length || typeof analysisIncomplete !== 'function') continue;
      const names = list.slice(0, 3).join(', ') + (list.length > 3 ? ` and ${list.length - 3} more` : '');
      const n = list.length;
      analysisIncomplete(f, why === 'size'
        ? `${n === 1 ? 'an embedded object is' : n + ' embedded objects are'} larger than Loupe reads (${Math.round(OleObjects.MAX_EMBEDDING_BYTES / (1024 * 1024))} MiB each, ${Math.round(OleObjects.MAX_EMBEDDING_BYTES * 2 / (1024 * 1024))} MiB in all)`
        : why === 'limit'
          ? `${n === 1 ? 'an embedded object was' : n + ' embedded objects were'} not read: Loupe reads at most ${OleObjects.MAX_OBJECTS}`
          : why === 'time'
            ? `${n === 1 ? 'an embedded object was' : n + ' embedded objects were'} not read: reading them took longer than the ${OleObjects.READ_MS / 1000} s Loupe allows, and was stopped`
            : `${n === 1 ? 'an embedded object' : n + ' embedded objects'} could not be unpacked`, names,
      // Past a limit: noted, as a file past the contents scan's limits is.
      // Would not unpack: what it holds is unknown.
      why === 'unreadable' ? 'medium' : 'info');
    }
    if (!objects || !objects.length) return pieces;
    const tierOf = sev => (sev === 'critical' || sev === 'high' || sev === 'medium') ? sev : null;
    const seen = new Set();
    for (const o of objects) {
      for (const v of o.verdicts) {
        const label = `OLE object #${o.index + 1}: ${v.label}`;
        if (seen.has(label)) continue;
        seen.add(label);
        pushIOC(f, { type: IOC.PATTERN, value: label, severity: v.sev, bucket: 'externalRefs' });
        escalateRisk(f, tierOf(v.sev));
      }
      for (const ioc of o.iocs) pushIOC(f, Object.assign({ bucket: 'externalRefs' }, ioc));
    }
    if (!f.metadata || typeof f.metadata !== 'object') f.metadata = {};
    f.metadata.embeddedObjects = objects.map(o => `${o.className || 'OLE'} (${o.kind}, ${OleObjects._fmtBytes(o.size)})` +
      (o.payloads.length ? ' \u2192 ' + o.payloads.map(p => p.name).join(', ') : ''));
    const paths = OleObjects.payloadPaths(objects);
    // The objects without their bytes, for the report (src/report-model.js):
    // each is a node, and the files it carries (`payloads`, the paths they
    // are listed under below) sit beneath it.
    f.oleObjects = (Array.isArray(f.oleObjects) ? f.oleObjects : []).concat(objects.map((o, oi) => ({
      index: o.index, source: o.source, className: o.className, kind: o.kind,
      flags: (o.flags || []).slice(), declaredClass: o.declaredClass, size: o.size, clsid: o.clsid,
      details: o.details.slice(), verdicts: o.verdicts.map(v => ({ severity: v.sev, label: v.label })),
      iocs: o.iocs.map(i => ({ type: i.type, value: i.value, severity: i.severity })),
      payloads: paths[oi].slice(),
    })));
    // Each payload (a packaged file, an embedded document, an object's
    // native data) is a file inside this one, for the contents scan.
    if (typeof InnerFiles !== 'undefined') {
      const list = [];
      objects.forEach((o, oi) => o.payloads.forEach((p, pi) => {
        if (!p.data || !p.data.length) return;
        const e = InnerFiles.entry(paths[oi][pi], p.data.length, () => p.data);
        e.name = p.name;
        list.push(e);
      }));
      if (list.length) f._innerFiles = (Array.isArray(f._innerFiles) ? f._innerFiles : []).concat(list);
    }
    let total = 0;
    const budget = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_CONTAINER_TEXT) || 16 * 1024 * 1024;
    for (const o of objects) {
      for (const d of [o.data].concat(o.payloads.map(p => p.data))) {
        if (!d || !d.length || total + d.length > budget || pieces.includes(d)) continue;
        total += d.length; pieces.push(d);
      }
    }
    return pieces;
  },

  // A path per payload (`[object][payload]`), unique within the document:
  // the payload's name, numbered when two share one.
  payloadPaths(objects) {
    const names = [];
    for (const o of objects || []) for (const p of o.payloads) names.push(p.name);
    const flat = (typeof InnerFiles !== 'undefined') ? InnerFiles.uniquePaths(names) : names;
    let i = 0;
    return (objects || []).map(o => o.payloads.map(() => flat[i++]));
  },

  // ── View ──────────────────────────────────────────────────────────────────

  // A titled section with the object table, or null when there are none.
  renderSection(objects, wrap, title) {
    if (!objects || !objects.length) return null;
    const sec = document.createElement('div'); sec.className = 'rtf-ole-section ole-objects-section';
    const h = document.createElement('h3');
    h.textContent = title || `⚠ ${objects.length} Embedded Object${objects.length !== 1 ? 's' : ''}`;
    h.style.cssText = 'color:var(--risk-high);margin:0 0 8px 0';
    sec.appendChild(h);
    sec.appendChild(OleObjects.renderTable(objects, wrap));
    return sec;
  },

  renderTable(objects, wrap) {
    const tbl = document.createElement('table'); tbl.className = 'zip-table rtf-object-table';
    const thead = document.createElement('thead'); const hr = document.createElement('tr');
    for (const col of ['', 'Object', 'Class', 'Size', 'Details', '']) {
      const th = document.createElement('th'); th.textContent = col; hr.appendChild(th);
    }
    thead.appendChild(hr); tbl.appendChild(thead);
    const tbody = document.createElement('tbody');
    const rank = { critical: 0, high: 1, medium: 2 };
    const paths = OleObjects.payloadPaths(objects);
    objects.forEach((o, oi) => {
      const danger = o.verdicts.some(v => v.sev === 'critical' || v.sev === 'high');
      const tr = document.createElement('tr'); if (danger) tr.className = 'zip-row-danger';
      const tdIcon = document.createElement('td'); tdIcon.className = 'zip-icon';
      tdIcon.textContent = danger ? '⚠️' : '📎'; tr.appendChild(tdIcon);

      const tdName = document.createElement('td'); tdName.className = 'rtf-object-name';
      tdName.textContent = `#${o.index + 1} ${o.kind}`;
      const sub = (o.flags.length ? o.flags.map(w => '\\' + w).join(' ') : '') || (/^\\objdata/.test(o.source) ? '' : o.source);
      if (sub) {
        const fl = document.createElement('div'); fl.className = 'rtf-object-flags';
        fl.textContent = sub; tdName.appendChild(fl);
      }
      tr.appendChild(tdName);

      const tdClass = document.createElement('td'); tdClass.className = 'zip-date';
      tdClass.textContent = o.className || '—';
      if (o.declaredClass && o.declaredClass.toLowerCase() !== (o.className || '').toLowerCase()) {
        tdClass.textContent += `  (\\objclass says "${o.declaredClass}")`;
      }
      tr.appendChild(tdClass);

      const tdSize = document.createElement('td'); tdSize.className = 'zip-size';
      tdSize.textContent = OleObjects._fmtBytes(o.size); tr.appendChild(tdSize);

      const tdInfo = document.createElement('td'); tdInfo.className = 'rtf-object-details';
      for (const v of [...o.verdicts].sort((a, b) => (rank[a.sev] ?? 3) - (rank[b.sev] ?? 3))) {
        const d = document.createElement('div');
        d.className = `rtf-verdict rtf-verdict-${v.sev}`;
        d.textContent = v.label; tdInfo.appendChild(d);
      }
      for (const n of o.details) {
        const d = document.createElement('div'); d.textContent = n; tdInfo.appendChild(d);
      }
      tr.appendChild(tdInfo);

      const tdAct = document.createElement('td'); tdAct.className = 'rtf-object-actions';
      o.payloads.forEach((p, pi) => {
        const label = document.createElement('div'); label.className = 'rtf-payload-name';
        label.textContent = p.name; label.title = p.name;
        tdAct.appendChild(label);
        const open = document.createElement('button'); open.className = 'tb-btn';
        open.textContent = 'Open';
        open.title = `Analyse ${p.name} (${OleObjects._fmtBytes(p.data.length)})`;
        open.addEventListener('click', () => {
          const file = new File([p.data], p.name, { type: 'application/octet-stream' });
          wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
        });
        const dl = document.createElement('button'); dl.className = 'tb-btn';
        dl.textContent = '⬇'; dl.title = `Download ${p.name}`;
        dl.addEventListener('click', () => window.FileDownload.downloadBytes(p.data, p.name, 'application/octet-stream'));
        const row = document.createElement('div'); row.appendChild(open); row.appendChild(dl);
        // The contents scan puts the payload's verdict here.
        row.dataset.innerPath = paths[oi][pi];
        tdAct.appendChild(row);
      });
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    return tbl;
  },

  // ── Helpers ───────────────────────────────────────────────────────────────

  // Printable ASCII and UTF-16LE runs (6+ chars).
  _strings(b) {
    const out = [];
    let s = '';
    for (let i = 0; i < b.length; i++) {
      const c = b[i];
      if (c >= 0x20 && c < 0x7F) s += String.fromCharCode(c);
      else { if (s.length >= 6) out.push(s); s = ''; }
    }
    if (s.length >= 6) out.push(s);
    for (let p = 0; p < 2; p++) {
      s = '';
      for (let i = p; i + 1 < b.length; i += 2) {
        const c = b[i] | (b[i + 1] << 8);
        if (c >= 0x20 && c < 0x7F) s += String.fromCharCode(c);
        else { if (s.length >= 6) out.push(s); s = ''; }
      }
      if (s.length >= 6) out.push(s);
    }
    return [...new Set(out)].slice(0, 64);
  },

  _displayPath(p) {
    return p.replace(/^objectpool\//, 'ObjectPool/').replace(/^mbd/, 'MBD');
  },

  _safeName(s) {
    return String(s || 'object').replace(/[\x00-\x1f<>:"|?*\\/]/g, '_').slice(0, 128);
  },

  _startsWith(b, sig) {
    if (!b || b.length < sig.length) return false;
    for (let i = 0; i < sig.length; i++) if (b[i] !== sig[i]) return false;
    return true;
  },

  _indexOf(b, sig) {
    outer: for (let i = 0; i + sig.length <= b.length; i++) {
      for (let j = 0; j < sig.length; j++) if (b[i + j] !== sig[j]) continue outer;
      return i;
    }
    return -1;
  },

  _latin1(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i += 4096) s += String.fromCharCode.apply(null, u8.subarray(i, i + 4096));
    return s;
  },

  _fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  },
};
