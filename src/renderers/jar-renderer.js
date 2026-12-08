// jar-renderer.js — Java archives (JAR / WAR / EAR) and standalone class files.
//
// The analyser reads every class (within PARSER_LIMITS.JAR_*) with
// JavaClass.read and rates what the code does with JavaBehaviour.assess:
// a construct malware needs, in one class and its nested classes (a
// reverse shell, a download that is run, classes defined from decrypted
// bytes…). The APIs a class calls on their own are listed, not rated:
// every large library has them all. What the archive bundles besides its
// classes (native libraries, scripts, nested JARs) is analysed on its own
// by the contents scan. The view shows what the analyser found
// (`findings.jarInfo`, `findings._jarView`).

class JarRenderer {

  // ── Java class file version → Java SE mapping ───────────────────────────
  static JAVA_VERSIONS = {
    45: '1.1', 46: '1.2', 47: '1.3', 48: '1.4', 49: '5', 50: '6',
    51: '7', 52: '8', 53: '9', 54: '10', 55: '11', 56: '12',
    57: '13', 58: '14', 59: '15', 60: '16', 61: '17', 62: '18',
    63: '19', 64: '20', 65: '21', 66: '22', 67: '23', 68: '24',
    69: '25', 70: '26', 71: '27', 72: '28'
  };

  // ── Class access flags ──────────────────────────────────────────────────
  static ACCESS_FLAGS = {
    0x0001: 'PUBLIC', 0x0010: 'FINAL', 0x0020: 'SUPER', 0x0200: 'INTERFACE',
    0x0400: 'ABSTRACT', 0x1000: 'SYNTHETIC', 0x2000: 'ANNOTATION', 0x4000: 'ENUM',
    0x8000: 'MODULE'
  };

  // ── WAR / EAR config files ─────────────────────────────────────────────
  static CONFIG_FILES = [
    'META-INF/MANIFEST.MF', 'META-INF/maven/', 'META-INF/services/',
    'WEB-INF/web.xml', 'WEB-INF/classes/', 'WEB-INF/lib/',
    'META-INF/application.xml', 'META-INF/ejb-jar.xml',
    'META-INF/persistence.xml', 'META-INF/beans.xml',
    'log4j2.xml', 'log4j.xml', 'log4j.properties', 'logback.xml',
    'application.properties', 'application.yml', 'application.yaml',
    'META-INF/spring.factories', 'META-INF/spring/', 'spring.xml',
  ];

  // Manifest attributes that name a class the JVM starts.
  static ENTRY_ATTRS = ['Main-Class', 'Premain-Class', 'Agent-Class', 'Launcher-Agent-Class', 'Start-Class'];

  // Bundled files that hold native code or scripts: listed (the contents
  // scan analyses each), never rated for their extension.
  static NATIVE_RE = /\.(?:dll|so|dylib|jnilib|exe|sys)$/i;
  static SCRIPT_RE = /\.(?:sh|bat|cmd|ps1|vbs|js|py)$/i;


  // ═════════════════════════════════════════════════════════════════════════
  //  Static helpers
  // ═════════════════════════════════════════════════════════════════════════
  _esc(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  _fmtBytes(n) {
    if (n === 0) return '0 B';
    const k = 1024, s = ['B', 'KB', 'MB', 'GB'];
    const i = Math.min(Math.floor(Math.log(n) / Math.log(k)), s.length - 1);
    return parseFloat((n / Math.pow(k, i)).toFixed(1)) + ' ' + s[i];
  }

  // ═════════════════════════════════════════════════════════════════════════
  //  Java class file magic detection
  // ═════════════════════════════════════════════════════════════════════════
  static isJavaClass(bytes) {
    if (bytes.length < 10) return false;
    // CA FE BA BE magic
    if (bytes[0] !== 0xCA || bytes[1] !== 0xFE || bytes[2] !== 0xBA || bytes[3] !== 0xBE) return false;
    // Major version at bytes 6-7 (big-endian): Java 1.1=45 through Java 28=72.
    // A Mach-O fat binary shares the magic; its next word is a small arch count.
    const major = (bytes[6] << 8) | bytes[7];
    return major >= 45 && major <= 72;
  }


  // ═════════════════════════════════════════════════════════════════════════
  //  Parse MANIFEST.MF
  // ═════════════════════════════════════════════════════════════════════════
  _parseManifest(text) {
    const attrs = {};
    const sections = [];
    let currentSection = null;
    let lastKey = null;

    for (const raw of text.split(/\r?\n/)) {
      // Continuation line (starts with space)
      if (raw.startsWith(' ') && lastKey) {
        if (currentSection) currentSection[lastKey] += raw.substring(1);
        else if (attrs[lastKey]) attrs[lastKey] += raw.substring(1);
        continue;
      }
      // Empty line = new section
      if (raw.trim() === '') {
        if (currentSection && Object.keys(currentSection).length > 0) {
          sections.push(currentSection);
        }
        currentSection = {};
        lastKey = null;
        continue;
      }
      const colon = raw.indexOf(':');
      if (colon === -1) continue;
      const key = raw.substring(0, colon).trim();
      const value = raw.substring(colon + 1).trim();
      lastKey = key;
      if (!currentSection || Object.keys(currentSection).length === 0) {
        // Still in main section
        if (currentSection && Object.keys(currentSection).length === 0) currentSection = null;
        attrs[key] = value;
      } else {
        currentSection[key] = value;
      }
    }
    if (currentSection && Object.keys(currentSection).length > 0) {
      sections.push(currentSection);
    }
    return { attrs, sections };
  }


  _isZip(bytes) {
    return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4B && bytes[2] === 0x03 && bytes[3] === 0x04;
  }

  // ═════════════════════════════════════════════════════════════════════════
  //  Reading the archive as the JVM does
  // ═════════════════════════════════════════════════════════════════════════
  // The JVM reads a JAR by its central directory and ignores what tools
  // trip on: an entry flagged encrypted that is stored in the clear (JSZip
  // refuses the whole archive), a class stored under a directory name
  // (`a/B.class/`: `ZipFile.getEntry("a/B.class")` finds it, JSZip drops
  // its data). `repair(bytes)` returns a copy with those undone and what
  // it undid, or null when there is nothing to undo. A class renamed from
  // `a/B.class/` ends in DIR_CLASS (one byte, so no offset moves).
  static DIR_CLASS = '\u0001';

  static repair(bytes) {
    const b = bytes;
    const n = b.length;
    const rd16 = (p) => b[p] | (b[p + 1] << 8);
    const rd32 = (p) => (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
    let eocd = -1;
    for (let p = n - 22; p >= 0 && p >= n - 22 - 65535; p--) {
      if (b[p] === 0x50 && b[p + 1] === 0x4B && b[p + 2] === 0x05 && b[p + 3] === 0x06) { eocd = p; break; }
    }
    if (eocd < 0) return null;
    const count = rd16(eocd + 10), cdSize = rd32(eocd + 12), cdOff = rd32(eocd + 16);
    // Data before the archive shifts every offset (a launcher stub).
    const shift = eocd - cdSize - cdOff > 0 ? eocd - cdSize - cdOff : 0;
    let out = null;
    let encrypted = 0, dirClasses = 0;
    let p = cdOff + shift;
    for (let i = 0; i < count && p + 46 <= n && rd32(p) === 0x02014b50; i++) {
      const flags = rd16(p + 8), csize = rd32(p + 20), nameLen = rd16(p + 28), extra = rd16(p + 30), comment = rd16(p + 32);
      const local = rd32(p + 42) + shift;
      const okLocal = local + 30 <= n && rd32(local) === 0x04034b50;
      if (flags & 1) {
        out = out || new Uint8Array(b);
        out[p + 8] &= 0xFE;
        if (okLocal) out[local + 6] &= 0xFE;
        encrypted++;
      }
      const nameEnd = p + 46 + nameLen;
      // `….class/` with data: rename the trailing slash in both headers.
      if (csize > 0 && nameLen > 7 && nameEnd <= n && b[nameEnd - 1] === 0x2F && b[nameEnd - 2] === 0x73 && b[nameEnd - 3] === 0x73
          && b[nameEnd - 4] === 0x61 && b[nameEnd - 5] === 0x6C && b[nameEnd - 6] === 0x63 && b[nameEnd - 7] === 0x2E) {
        out = out || new Uint8Array(b);
        out[nameEnd - 1] = 1;
        if (okLocal) { const ln = rd16(local + 26); if (local + 30 + ln <= n && b[local + 30 + ln - 1] === 0x2F) out[local + 30 + ln - 1] = 1; }
        dirClasses++;
      }
      p = nameEnd + extra + comment;
    }
    if (!out) return null;
    const tricks = [];
    if (encrypted) tricks.push(`${encrypted} ${encrypted === 1 ? 'entry is' : 'entries are'} flagged encrypted but stored in the clear (the JVM ignores the flag; tools that honour it read nothing)`);
    if (dirClasses) tricks.push(`${dirClasses} ${dirClasses === 1 ? 'class is' : 'classes are'} stored under a directory name (\`….class/\`): the JVM loads ${dirClasses === 1 ? 'it' : 'them'}, tools list a folder`);
    return { bytes: out, tricks };
  }

  // The archive as JSZip reads it, repaired first when JSZip cannot read
  // it or would drop classes: { zip, tricks }. Throws what JSZip throws.
  static async loadZip(buffer) {
    const bytes = new Uint8Array(buffer);
    const fixed = JarRenderer.repair(bytes);
    if (fixed) {
      try { return { zip: await JSZip.loadAsync(fixed.bytes.buffer), tricks: fixed.tricks }; } catch (_) { /* read it as it is below */ } // loupe-allow:silent-catch — the unrepaired archive is read next and its error reported
    }
    return { zip: await JSZip.loadAsync(buffer), tricks: [] };
  }

  // A class entry's path as the JVM looks it up.
  static classPath(path) { return path.endsWith(JarRenderer.DIR_CLASS) ? path.slice(0, -1) + '/' : path; }
  static isClassEntry(path) { return /\.class(?:\u0001)?$/i.test(path); }

  // ═════════════════════════════════════════════════════════════════════════
  //  Security analysis
  // ═════════════════════════════════════════════════════════════════════════
  async analyzeForSecurity(buffer, fileName) {
    const f = {
      risk: 'low', hasMacros: false, macroCode: '', macroSize: 0, macroHash: '',
      autoExec: false, modules: [], externalRefs: [], metadata: {}, signatureMatches: [],
      interestingStrings: []
    };
    const bytes = new Uint8Array(buffer);
    // The bytes say what it is: a class file starts CAFEBABE, a JAR is a ZIP.
    if (JarRenderer.isJavaClass(bytes)) return this._analyzeClassFile(f, bytes, fileName);
    let loaded;
    try {
      loaded = await JarRenderer.loadZip(buffer);
    } catch (e) {
      // A JAR the JVM may still run (it reads less than JSZip demands) is
      // not cleared because Loupe could not read it.
      f.metadata['Format'] = 'Invalid JAR/ZIP';
      analysisIncomplete(f, 'the archive could not be read, so its code was not analysed', (e && e.message) || String(e), 'medium');
      return f;
    }
    return this._analyzeJar(f, loaded.zip, bytes, fileName, loaded.tricks);
  }

  // YARA input for the classes: per class and its nested classes, the
  // class name, the methods it calls (`java/lang/Runtime.exec`), the
  // methods it declares (`a/B.main`), then its literal strings. Each class
  // starts with a U+001E line and each item is a line ending in U+001F: a
  // rule finds a class at `\x1e\n`, an item as `\nITEM\x1f`, and keeps to
  // one class with `[^\x1e]`. Neither separator is whitespace, so a
  // pattern with `\s` does not run from one string into the next.
  static yaraLines(units, max) {
    const out = [];
    let total = 0;
    for (const u of units.values()) {
      const items = [u.key];
      for (const c of u.calls) items.push(c);
      for (const mth of u.methods) items.push(u.key + '.' + mth);
      for (const s of u.strings) items.push(s);
      for (const s of u.built) items.push(s);
      let block = '\x1e\n' + items.map(x => String(x).replace(/[\x1e\x1f]/g, ' ') + '\x1f\n').join('');
      if (block.length > 262144) block = block.slice(0, 262144) + '\x1f\n';
      if (total + block.length + 2 > max) break;
      out.push(block);
      total += block.length;
    }
    return out.length ? out.join('') + '\x1e\n' : '';
  }

  // The text the view shows and the page sweeps for indicators and
  // encoded payloads: every literal string the classes hold, one per line,
  // within the contents scan's text budget. The contents scan and the Node
  // build read the same text (`findings._viewText`).
  static viewText(units) {
    const max = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.INNER_TEXT_BYTES) || 2 * 1024 * 1024;
    const seen = new Set();
    const out = [];
    let total = 0;
    for (const u of units.values()) {
      for (const set of [u.strings, u.built]) {
        for (const s of set) {
          if (seen.has(s) || !s) continue;
          seen.add(s);
          if (total + s.length + 1 > max) return lfNormalize(out.join('\n'));
          out.push(s);
          total += s.length + 1;
        }
      }
    }
    return lfNormalize(out.join('\n'));
  }

  // A light row per class for the view's Classes tab.
  static _classRow(p, path, size) {
    const flags = [];
    for (const [bit, name] of Object.entries(JarRenderer.ACCESS_FLAGS)) if (p.access & parseInt(bit, 10)) flags.push(name);
    return {
      name: p.name || String(path || '').replace(/\.class$/i, ''), superName: p.superName || '', interfaces: p.interfaces.slice(0, 20),
      major: p.major, minor: p.minor, java: JarRenderer.JAVA_VERSIONS[p.major] || `class ${p.major}`, flags,
      methods: p.methods.length, cp: p.cpCount, size: size || 0, path: path || '',
    };
  }

  _analyzeClassFile(f, bytes, fileName) {
    f.metadata['Format'] = 'Java Class File';
    f.metadata['Size'] = this._fmtBytes(bytes.length);
    const p = JavaClass.read(bytes, { utf8: true });
    if (!p) return f;
    f.metadata['Java Version'] = `Java ${JarRenderer.JAVA_VERSIONS[p.major] || p.major} (class ${p.major}.${p.minor})`;
    f.metadata['Class'] = (p.name || '?').replace(/\//g, '.');
    f.metadata['Super Class'] = (p.superName || '?').replace(/\//g, '.');
    f.metadata['Methods'] = String(p.methods.length);
    f.metadata['Constant Pool'] = `${p.cpCount} entries`;
    const units = new Map();
    JavaBehaviour.addClass(units, p, fileName);
    // A class read only in part is not cleared by what was read.
    const result = JavaBehaviour.assess(units, p.partial ? { unread: { read: 0, total: 1, why: 'read only in part' } } : {});
    this._applyBehaviour(f, result, units);
    const aug = ContainerYara.buffer(bytes, [JarRenderer.yaraLines(units, ContainerYara.MAX_TOTAL)]);
    if (aug) f.augmentedBuffer = aug;
    const row = JarRenderer._classRow(p, fileName, bytes.length);
    f.jarInfo = {
      manifest: null, mainClass: null, classes: [row.name], classesRead: 1, classesTotal: 1,
      dependencies: this._dependencies(units), behaviour: result.rows, capabilities: result.capabilities,
      obfuscation: result.rows.filter(r => /^obfusc/.test(r.id)).map(r => r.label),
      resources: [], configFiles: [], nativeLibraries: [], nestedJars: [],
    };
    f._viewText = JarRenderer.viewText(units);
    f._jarView = { classTable: [row], strings: p.strings.slice(0, 2000), utf8: p.utf8 ? p.utf8.slice(0, 5000) : [], classRefs: p.classes.slice(0, 2000), partial: !!p.partial };
    return f;
  }

  // The order classes are read in when an archive has more than the
  // limits allow: the classes a launcher starts first (`entries`: the
  // manifest's, a mod's or plugin's, see JavaBehaviour.entryClasses), then
  // classes in small packages (code added to a library sits apart from
  // it), then the rest in archive order. `_readClasses` reads what a class
  // calls before going on down this list.
  _classOrder(classEntries, attrs, entries) {
    const named = new Set();
    for (const k of JarRenderer.ENTRY_ATTRS) {
      const v = attrs && attrs[k];
      if (v) named.add(String(v).trim().replace(/\./g, '/') + '.class');
    }
    for (const e of entries || []) named.add(e + '.class');
    const pkgOf = (p) => { const i = p.lastIndexOf('/'); return i < 0 ? '' : p.slice(0, i); };
    const pkgCount = new Map();
    for (const e of classEntries) { const k = pkgOf(e.path); pkgCount.set(k, (pkgCount.get(k) || 0) + 1); }
    const unitOf = (p) => JavaBehaviour.unitOf(JarRenderer.className(p));
    const namedUnits = new Set([...named].map(unitOf));
    return classEntries.map((e, i) => [e, i]).sort((a, b) => {
      const na = namedUnits.has(unitOf(a[0].path)) ? 0 : 1;
      const nb = namedUnits.has(unitOf(b[0].path)) ? 0 : 1;
      return na - nb || (pkgCount.get(pkgOf(a[0].path)) - pkgCount.get(pkgOf(b[0].path))) || a[1] - b[1];
    }).map(x => x[0]);
  }

  // The class name a path holds (`BOOT-INF/classes/a/B.class` → `a/B`).
  static className(path) {
    return String(path || '').replace(/\.class(?:\u0001)?$/i, '').replace(/^(?:BOOT-INF\/classes|WEB-INF\/classes|META-INF\/versions\/\d+)\//, '');
  }

  async _readClasses(zip, order) {
    const L = (typeof PARSER_LIMITS !== 'undefined') ? PARSER_LIMITS : {};
    const maxClasses = L.JAR_MAX_CLASSES || 30000;
    const maxBytes = L.JAR_MAX_CLASS_BYTES || 128 * 1024 * 1024;
    const maxMs = L.JAR_CLASS_TIME_MS || 12000;
    const t0 = Date.now();
    const units = new Map();
    const rows = [];
    let read = 0, bytes = 0, unreadable = 0, partial = 0, stopped = '';
    let highest = 0;
    // What a class calls is read next: the code a launcher runs is read
    // first, however many decoy classes come before it in the archive.
    const byName = new Map();
    for (const e of order) { const k = JarRenderer.className(e.path); if (!byName.has(k)) byName.set(k, []); byName.get(k).push(e); }
    const done = new Set();
    const next = [];
    let pos = 0;
    const follow = (p) => {
      if (next.length > 200000) return;
      const add = (cls) => { const list = byName.get(cls); if (list) for (const e of list) if (!done.has(e)) next.push(e); };
      for (const set of [p.calls, p.fields]) for (const c of set) add(c.slice(0, c.lastIndexOf('.')));
      for (const c of p.classes) add(c);
    };
    for (let i = 0; ; i++) {
      let e = null;
      while (next.length && !e) { const x = next.pop(); if (!done.has(x)) e = x; }
      while (!e && pos < order.length) { const x = order[pos++]; if (!done.has(x)) e = x; }
      if (!e) break;
      if ((i & 63) === 0) {
        throwIfAborted();
        if (Date.now() - t0 > maxMs) { stopped = 'time'; break; }
      }
      if (read >= maxClasses) { stopped = 'count'; break; }
      done.add(e);
      const entry = zip.file(e.path);
      if (!entry) { unreadable++; continue; }
      if (bytes + (e.size || 0) > maxBytes) { stopped = 'bytes'; break; }
      // A header can declare any size: an entry that could inflate past
      // what is left of the budget (deflate expands at most ~1,030 times)
      // is streamed and dropped once it passes it.
      const cap = Math.min(maxBytes - bytes, 32 * 1024 * 1024);
      const comp = entry._data ? (entry._data.compressedSize || 0) : 0;
      let u8 = null;
      if (comp * 1100 <= cap) {
        try { u8 = await entry.async('uint8array'); } catch (_) { u8 = null; } // loupe-allow:silent-catch — counted and reported as unreadable
      } else u8 = await InnerFiles.readZipEntry(entry, cap).catch(() => null); // over the cap: counted as unreadable
      if (!u8) { unreadable++; continue; }
      bytes += u8.length;
      const p = JavaClass.read(u8);
      if (!p) { unreadable++; continue; }
      if (p.partial) partial++;
      read++;
      if (p.major > highest) highest = p.major;
      JavaBehaviour.addClass(units, p, JarRenderer.className(e.path));
      if (rows.length < 1000) rows.push(JarRenderer._classRow(p, JarRenderer.classPath(e.path), u8.length));
      follow(p);
    }
    // The units in the list's order, not the order calls led to them: the
    // view's text and the YARA input take the first of them within their
    // budgets, as they did before calls were followed.
    const rank = new Map(order.map((e, i) => [JarRenderer.className(e.path), i]));
    const pos0 = (u) => Math.min(...u.classes.map(c => (rank.has(c) ? rank.get(c) : Infinity)));
    const sorted = new Map([...units.entries()].map(([k, u]) => [k, u, pos0(u)]).sort((a, b) => a[2] - b[2]).map(([k, u]) => [k, u]));
    return { units: sorted, rows, read, bytes, unreadable, partial, stopped, highest, ms: Date.now() - t0 };
  }

  _dependencies(units) {
    const pk = new Set();
    for (const u of units.values()) {
      for (const c of u.classRefs) {
        const i = c.lastIndexOf('/');
        if (i > 0) pk.add(c.slice(0, i).replace(/\//g, '.'));
        if (pk.size >= 5000) break;
      }
    }
    return [...pk].sort();
  }

  // Behaviour rows → findings. Each row is a detection in externalRefs at
  // its severity, and the renderer's tier is the highest of them.
  _applyBehaviour(f, result, units) {
    for (const r of result.rows) {
      // Classes that were not read: the analysis is incomplete (what they
      // do is unknown), not a finding about the archive.
      if (r.id === 'not-analysed') {
        analysisIncomplete(f, r.label, 'what they do is unknown', r.severity === 'medium' ? 'medium' : 'info');
        continue;
      }
      const where = r.unit ? ` (${r.unit})` : '';
      const ev = r.evidence.length ? ' — ' + r.evidence.join(' · ') : '';
      pushIOC(f, { type: IOC.PATTERN, value: r.label + where + ev, severity: r.severity, bucket: 'externalRefs' });
      if (r.severity === 'medium' || r.severity === 'high' || r.severity === 'critical') escalateRisk(f, r.severity);
    }
    if (result.capabilities.length) {
      const uses = result.capabilities.slice(0, 12).map(c => `${c.name} (${c.classes} ${c.classes === 1 ? 'class' : 'classes'})`).join(', ');
      pushIOC(f, { type: IOC.INFO, value: 'Uses: ' + uses, severity: 'info', bucket: 'externalRefs' });
    }
    // Remote URLs and public IPs in the code's literal strings: listed.
    const urls = new Set();
    const ips = new Set();
    for (const u of units.values()) {
      const fa = u._facts;
      if (!fa) continue;
      for (const s of fa.str.urls) if (urls.size < 500) urls.add(s);
      for (const s of fa.str.jndiUrls) if (urls.size < 500) urls.add(s);
      for (const s of fa.str.ips) if (ips.size < 200) ips.add(s);
    }
    for (const url of urls) pushIOC(f, { type: IOC.URL, value: url, severity: 'info' });
    for (const ip of ips) pushIOC(f, { type: IOC.IP, value: ip, severity: 'info' });
  }

  async _analyzeJar(f, zip, bytes, fileName, tricks) {
    const entries = [];
    const classEntries = [];
    let totalSize = 0;
    let manifestText = null;

    // Aggregate archive-expansion budget (H5).
    const aggBudget = (typeof window !== 'undefined' && window.app)
      ? window.app._archiveBudget
      : null;
    let aggExhausted = false;
    zip.forEach((path, entry) => {
      const sz = entry._data ? (entry._data.uncompressedSize || 0) : 0;
      if (aggBudget && !aggBudget.consume(1, 0)) { aggExhausted = true; return; }
      entries.push({ path: JarRenderer.classPath(path), dir: entry.dir, size: sz });
      if (!entry.dir) {
        totalSize += sz;
        if (JarRenderer.isClassEntry(path)) classEntries.push({ path, size: sz });
      }
    });
    if (aggExhausted && aggBudget && aggBudget.exhausted) {
      pushIOC(f, { type: IOC.INFO, value: aggBudget.reason, severity: 'info', bucket: 'externalRefs' });
    }

    const hasWebInf = entries.some(e => e.path.startsWith('WEB-INF/'));
    const hasMetaApp = entries.some(e => e.path === 'META-INF/application.xml');
    const detectedType = hasMetaApp ? 'EAR' : hasWebInf ? 'WAR' : 'JAR';
    f.metadata['Format'] = `Java ${detectedType}`;
    f.metadata['Size'] = this._fmtBytes(bytes.length);
    f.metadata['Entries'] = `${entries.length} (${classEntries.length} classes)`;
    f.metadata['Uncompressed Size'] = this._fmtBytes(totalSize);

    // Data before the archive (a launcher script or an executable stub).
    const firstLocal = bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4B ? 0 : -1;
    if (firstLocal < 0) f.metadata['Data before the archive'] = 'yes (a launcher stub or another format)';

    const manifestEntry = zip.file('META-INF/MANIFEST.MF') || zip.file('meta-inf/manifest.mf');
    if (manifestEntry) {
      try { manifestText = await InnerFiles.readZipText(manifestEntry, InnerFiles.textCap()); } catch (e) { f.metadata['MANIFEST.MF'] = 'unreadable: ' + ((e && e.message) || e); }
    }
    const manifest = manifestText ? this._parseManifest(manifestText) : null;
    const attrs = (manifest && manifest.attrs) || {};
    if (attrs['Main-Class']) f.metadata['Main-Class'] = attrs['Main-Class'];
    if (attrs['Class-Path']) f.metadata['Class-Path'] = attrs['Class-Path'];
    // A Java agent is how APM, coverage and mocking tools ship: listed.
    for (const k of ['Premain-Class', 'Agent-Class', 'Launcher-Agent-Class']) {
      if (attrs[k]) {
        f.metadata[k] = attrs[k];
        pushIOC(f, { type: IOC.PATTERN, value: `Java agent entry point (${k}): ${attrs[k]}`, severity: 'info', bucket: 'externalRefs' });
      }
    }

    // The classes a launcher starts: the manifest's, and the descriptors
    // of mod and plugin loaders and service providers. Each is read up to
    // 64 KiB of what really comes out, whatever its header declares, and
    // the reads stop once they have cost 1 MiB (`InnerFiles.workOf`: what
    // every read inflated, kept or not).
    const texts = {};
    let textBytes = 0;
    for (const e of entries) {
      if (e.dir || !/^(?:fabric\.mod\.json|quilt\.mod\.json|plugin\.yml|paper-plugin\.yml|bungee\.yml|META-INF\/services\/[^/]+)$/.test(e.path)) continue;
      if (textBytes > 1024 * 1024) break;
      const te = zip.file(e.path);
      if (!te) continue;
      const got = {};
      try { texts[e.path] = await InnerFiles.readZipText(te, 65536, got); } catch (_) { /* names no entry class */ } // loupe-allow:silent-catch — a descriptor that cannot be read names no entry class
      textBytes += InnerFiles.workOf(got);
    }
    const launched = JavaBehaviour.entryClasses(attrs, texts);

    // Classes: all of them, within PARSER_LIMITS.JAR_*.
    const order = this._classOrder(classEntries, attrs, launched);
    const rc = await this._readClasses(zip, order);
    if (rc.highest) f.metadata['Java Version'] = `Java ${JarRenderer.JAVA_VERSIONS[rc.highest] || rc.highest}+ (class ${rc.highest})`;
    let unread = null;
    if (rc.read < classEntries.length || rc.partial) {
      const why = [];
      if (rc.stopped) why.push('stopped at ' + { time: 'the time allowed', count: 'the class limit', bytes: 'the size limit' }[rc.stopped]);
      if (rc.unreadable) why.push(`${rc.unreadable} could not be read`);
      if (rc.partial) why.push(`${rc.partial} read only in part`);
      unread = { read: rc.read - rc.partial, total: classEntries.length, why: why.join('; ') };
    }

    const result = JavaBehaviour.assess(rc.units, { manifest: attrs, mainClass: attrs['Main-Class'] || null, classCount: classEntries.length,
      entries: launched, tricks: tricks || [], unread });
    this._applyBehaviour(f, result, rc.units);

    // YARA input: the archive's bytes, one line per class (see yaraLines),
    // then the text resources. Class files are deflated, so the Java rules
    // would otherwise see nothing of the code.
    const cpText = JarRenderer.yaraLines(rc.units, ContainerYara.MAX_TOTAL);
    const textParts = await ContainerYara.textParts(zip, ContainerYara.JAR_TEXT_PART);
    ContainerYara.noteUnread(f, textParts);
    const aug = ContainerYara.buffer(bytes, [cpText].concat(textParts));
    if (aug) f.augmentedBuffer = aug;

    // The files inside, for the contents scan. Classes are left out: they
    // are analysed above as one body of code.
    f._innerFiles = InnerFiles.fromZip(zip, p => JarRenderer.isClassEntry(p), { findings: f, label: 'the JAR' });

    const files = entries.filter(e => !e.dir);
    const nativeLibs = files.filter(e => JarRenderer.NATIVE_RE.test(e.path)).map(e => e.path);
    const scripts = files.filter(e => JarRenderer.SCRIPT_RE.test(e.path)).map(e => e.path);
    const nestedJars = files.filter(e => /\.(?:jar|war)$/i.test(e.path)).map(e => e.path);
    if (nativeLibs.length) f.metadata['Native libraries'] = String(nativeLibs.length);
    if (scripts.length) f.metadata['Scripts'] = String(scripts.length);
    if (nestedJars.length) f.metadata['Nested JARs'] = String(nestedJars.length);

    f.jarInfo = {
      manifest, mainClass: attrs['Main-Class'] || null, entryCount: entries.length,
      classes: classEntries.map(c => JarRenderer.classPath(c.path)), classesRead: rc.read, classesTotal: classEntries.length,
      dependencies: this._dependencies(rc.units), behaviour: result.rows, capabilities: result.capabilities,
      obfuscation: result.rows.filter(r => /^obfusc/.test(r.id)).map(r => r.label),
      resources: files.filter(e => !/\.class\/?$/i.test(e.path)).map(e => e.path),
      configFiles: files.filter(e => JarRenderer.CONFIG_FILES.some(p => e.path.includes(p))).map(e => e.path),
      nativeLibraries: nativeLibs, scripts, nestedJars,
    };
    // Literal strings for the view, a sample per class.
    const strings = [];
    for (const u of rc.units.values()) {
      for (const s of u.strings) { if (strings.length >= 2000) break; if (s.length >= 4 && s.length <= 500) strings.push({ value: s, unit: u.key }); }
      if (strings.length >= 2000) break;
    }
    f._viewText = JarRenderer.viewText(rc.units);
    f._jarView = { classTable: rc.rows, strings, classesRead: rc.read, classesTotal: classEntries.length, stopped: rc.stopped };
    return f;
  }


  // ═════════════════════════════════════════════════════════════════════════
  //  View: what the analyser found (`findings.jarInfo`, `findings._jarView`)
  // ═════════════════════════════════════════════════════════════════════════
  async render(buffer, fileName, findings) {
    const wrap = document.createElement('div');
    wrap.className = 'jar-view';
    const bytes = new Uint8Array(buffer);
    const f = (findings && findings.jarInfo) ? findings : await this.analyzeForSecurity(buffer, fileName);
    if (JarRenderer.isJavaClass(bytes)) return this._renderClassFile(wrap, bytes, fileName, f);
    try {
      const { zip } = await JarRenderer.loadZip(buffer);
      return await this._renderJarContents(wrap, zip, fileName, f);
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      wrap.innerHTML = `<div class="jar-banner jar-banner-error">
        <span class="jar-banner-icon">❌</span>
        <div><strong>Failed to parse JAR/ZIP structure</strong><br>
        <span style="opacity:0.7">${this._esc(e.message || String(e))}</span></div>
      </div>`;
      return wrap;
    }
  }

  // The findings pane: what the code does (rated rows), then what it uses.
  _buildFindingsHTML(info) {
    const rows = (info && info.behaviour) || [];
    const caps = (info && info.capabilities) || [];
    let html = '';
    if (rows.length) {
      html += '<div class="jar-suspicious-list">';
      const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      for (const r of rows.slice().sort((a, b) => (order[a.severity] ?? 5) - (order[b.severity] ?? 5))) {
        const level = r.severity === 'info' ? 'low' : r.severity;
        html += `<div class="jar-suspicious-item jar-sev-${level}">
          <span class="jar-sev-badge jar-sev-badge-${level}">${this._esc(r.severity.toUpperCase())}</span>
          <strong>${this._esc(r.label)}</strong>${r.unit ? ` — <code>${this._esc(r.unit)}</code>` : ''}
          ${r.mitre ? `<span class="jar-mitre">${this._esc(r.mitre)}</span>` : ''}
          ${r.evidence.length ? `<div class="jar-suspicious-value">${r.evidence.map(v => `<code>${this._esc(v)}</code>`).join(' · ')}</div>` : ''}
        </div>`;
      }
      html += '</div>';
    }
    if (caps.length) {
      html += '<h4 class="jar-findings-subhead">Uses (listed, not rated: ordinary Java software uses these)</h4><ul class="jar-obfuscation-list">';
      for (const c of caps) html += `<li>${this._esc(c.name)} — ${c.classes} ${c.classes === 1 ? 'class' : 'classes'}</li>`;
      html += '</ul>';
    }
    if (!html) html = '<div class="jar-findings-empty">✓ Nothing the code does was rated.</div>';
    const count = rows.filter(r => r.severity !== 'info').length;
    return { html, count };
  }

  _renderClassFile(wrap, bytes, fileName, f) {
    const info = f.jarInfo || {};
    const view = f._jarView || {};
    const row = (view.classTable || [])[0];
    if (!row) {
      wrap.innerHTML = `<div class="jar-banner jar-banner-error">
        <span class="jar-banner-icon">❌</span>
        <div><strong>Invalid Java class file</strong></div>
      </div>`;
      return wrap;
    }
    const simpleName = row.name.replace(/\//g, '.').replace(/(?<![^\n\r\u2028\u2029]).*\./, '');
    const bannerHTML = `<div class="jar-banner">
      <span class="jar-banner-icon">☕</span>
      <div>
        <strong>${this._esc(simpleName)}</strong>
        <span class="jar-badge jar-badge-java">Java ${this._esc(row.java)}</span>
        ${row.flags.map(x => `<span class="jar-badge">${x}</span>`).join(' ')}
        <br><span style="opacity:0.7">${this._esc(fileName || 'class file')} · ${this._fmtBytes(bytes.length)} · ${row.cp} constant pool entries</span>
      </div>
    </div>`;
    const fh = this._buildFindingsHTML(info);
    const headerGridHTML = `<div class="jar-header-grid">
      <section class="jar-pane jar-manifest-pane" aria-label="Class Information">
        <header class="jar-pane-header">📋 Class Information</header>
        <div class="jar-pane-body">${this._buildClassInfoHTML(row)}</div>
      </section>
      <section class="jar-pane jar-findings-pane" aria-label="Security Findings">
        <header class="jar-pane-header">⚠️ Security Findings${fh.count ? ` <span class="jar-pane-count">${fh.count}</span>` : ''}</header>
        <div class="jar-pane-body">${fh.html}</div>
      </section>
    </div>`;
    const tabs = [];
    const lits = (view.strings || []).map(s => ({ value: s }));
    tabs.push({ key: 'strings', label: '🔤 Strings', count: lits.length, html: this._buildStringConstantsHTML(lits) });
    if ((view.utf8 || []).length) {
      tabs.push({ key: 'pool', label: '🧩 Constant Pool (UTF-8)', count: view.utf8.length, html: this._buildStringConstantsHTML(view.utf8) });
    }
    if ((view.classRefs || []).length) {
      tabs.push({ key: 'refs', label: '🔗 Class References', count: view.classRefs.length, html: this._buildClassRefsHTML(view.classRefs) });
    }
    wrap.innerHTML = bannerHTML + headerGridHTML + this._buildTabsHTML(tabs);
    // The page sweeps what the analyser read, not the view's layout.
    wrap._rawText = lfNormalize(f._viewText || '\n');
    this._addSearchBar(wrap);
    this._wireTabs(wrap);
    return wrap;
  }

  async _renderJarContents(wrap, zip, fileName, f) {
    const info = f.jarInfo || {};
    const view = f._jarView || {};
    const entries = [];
    const configEntries = [];
    const resourceEntries = [];
    let totalSize = 0;
    let classCount = 0;
    const aggBudget = (typeof window !== 'undefined' && window.app) ? window.app._archiveBudget : null;
    zip.forEach((path, entry) => {
      const e = { path: path.replace(JarRenderer.DIR_CLASS, ''), dir: entry.dir, size: entry._data ? (entry._data.uncompressedSize || 0) : 0, date: entry.date, compressedSize: entry._data ? (entry._data.compressedSize || 0) : 0 };
      if (aggBudget && !aggBudget.consume(1, 0)) return;
      entries.push(e);
      if (entry.dir) return;
      totalSize += e.size;
      const lower = path.toLowerCase();
      if (JarRenderer.isClassEntry(path)) classCount++;
      else if (JarRenderer.CONFIG_FILES.some(c => lower.includes(c.toLowerCase()))) configEntries.push(e);
      else resourceEntries.push(e);
    });
    let webXmlContent = null;
    const webXmlEntry = zip.file('WEB-INF/web.xml');
    if (webXmlEntry) {
      try { webXmlContent = await InnerFiles.readZipText(webXmlEntry, InnerFiles.textCap()); } catch (e) { webXmlContent = `(web.xml could not be read: ${(e && e.message) || e})`; }
    }
    const manifest = info.manifest || null;
    const obfuscated = (info.obfuscation || []).length > 0;
    const javaRow = (view.classTable || []).reduce((a, r) => (r.major > (a ? a.major : 0) ? r : a), null);
    const detectedType = String(f.metadata && f.metadata.Format || 'Java JAR').replace(/^Java /, '');

    let bannerHTML = `<div class="jar-banner">
      <span class="jar-banner-icon">☕</span>
      <div>
        <strong>${this._esc(fileName || 'Java Archive')}</strong>
        <span class="jar-badge jar-badge-type">${this._esc(detectedType)}</span>`;
    if (javaRow) bannerHTML += ` <span class="jar-badge jar-badge-java">Java ${this._esc(javaRow.java)}</span>`;
    if (info.mainClass) bannerHTML += ` <span class="jar-badge jar-badge-main">Main: ${this._esc(info.mainClass)}</span>`;
    if (obfuscated) bannerHTML += ` <span class="jar-badge jar-badge-warn">⚠ Obfuscated</span>`;
    bannerHTML += `<br><span style="opacity:0.7">${classCount} classes · ${resourceEntries.length + configEntries.length} resources · ${entries.filter(e => e.dir).length} directories · ${this._fmtBytes(totalSize)} uncompressed</span>`;
    if (info.classesTotal != null && info.classesRead < info.classesTotal) {
      bannerHTML += `<br><span style="opacity:0.6; font-size:0.85em">⚡ Analysed ${info.classesRead} of ${info.classesTotal} class files</span>`;
    }
    bannerHTML += `</div></div>`;

    const manifestHTML = manifest ? this._buildManifestHTML(manifest) : `<div class="jar-findings-empty">No MANIFEST.MF found.</div>`;
    const fh = this._buildFindingsHTML(info);
    const headerGridHTML = `<div class="jar-header-grid">
      <section class="jar-pane jar-manifest-pane" aria-label="MANIFEST.MF">
        <header class="jar-pane-header">📄 MANIFEST.MF</header>
        <div class="jar-pane-body">${manifestHTML}</div>
      </section>
      <section class="jar-pane jar-findings-pane" aria-label="Security Findings">
        <header class="jar-pane-header">⚠️ Security Findings${fh.count ? ` <span class="jar-pane-count">${fh.count}</span>` : ''}</header>
        <div class="jar-pane-body">${fh.html}</div>
      </section>
    </div>`;

    const tabs = [];
    const table = view.classTable || [];
    if (table.length) {
      tabs.push({ key: 'classes', label: '☕ Classes', count: classCount, html: this._buildClassListHTML(table, classCount > table.length) });
    }
    const deps = info.dependencies || [];
    if (deps.length) tabs.push({ key: 'deps', label: '📦 Dependencies', count: deps.length, html: this._buildDependenciesHTML(deps) });
    const lits = view.strings || [];
    if (lits.length) tabs.push({ key: 'strings', label: '🔤 Strings', count: lits.length, html: this._buildStringConstantsHTML(lits) });
    if (configEntries.length || resourceEntries.length) {
      tabs.push({ key: 'resources', label: '🗂 Resources', count: configEntries.length + resourceEntries.length, html: this._buildResourcesHTML(configEntries, resourceEntries) });
    }
    if (webXmlContent) {
      let webXmlHTML;
      if (typeof hljs !== 'undefined' && webXmlContent.length <= 200000) {
        try {
          const result = hljs.highlight(webXmlContent, { language: 'xml', ignoreIllegals: true });
          webXmlHTML = `<pre class="jar-xml-source hljs">${result.value}</pre>`;
        } catch (_) {
          webXmlHTML = `<pre class="jar-xml-source">${this._esc(webXmlContent)}</pre>`;
        }
      } else {
        webXmlHTML = `<pre class="jar-xml-source">${this._esc(webXmlContent)}</pre>`;
      }
      tabs.push({ key: 'webxml', label: '🌐 web.xml', count: null, html: webXmlHTML });
    }
    wrap.innerHTML = bannerHTML + headerGridHTML + this._buildTabsHTML(tabs);

    // ── Archive Contents — shared ArchiveTree component ─────────────────
    const treeSection = document.createElement('section');
    treeSection.className = 'jar-pane jar-tree-pane';
    treeSection.setAttribute('aria-label', 'File tree');
    const treeHeader = document.createElement('header');
    treeHeader.className = 'jar-pane-header';
    treeHeader.innerHTML = `📁 Archive Contents <span class="jar-pane-count">${entries.filter(e => !e.dir).length}</span>`;
    treeSection.appendChild(treeHeader);
    const openEntry = async (path) => {
      const zipEntry = zip.file(path) || zip.file(path + JarRenderer.DIR_CLASS);
      if (!zipEntry) return;
      try {
        const ab = await InnerFiles.openZipEntry(zipEntry);
        const innerFile = new File([ab], path.split('/').pop());
        wrap.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: innerFile }));
      } catch (e) {
        ZipRenderer.openFailed(path.split('/').pop(), e);
      }
    };
    const archTree = ArchiveTree.render({
      entries: entries.map(e => ({ path: e.path, dir: !!e.dir, size: e.size || 0, compressed: e.compressedSize || 0, date: e.date || null })),
      showCompressed: true,
      showDate: true,
      onOpen: (entry) => openEntry(entry.path),
      expandAll: 'auto',
      verdicts: true,
    });
    treeSection.appendChild(archTree);
    wrap.appendChild(treeSection);
    wrap.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-jar-open]');
      if (!btn) return;
      e.preventDefault();
      e.stopPropagation();
      openEntry(btn.getAttribute('data-jar-open'));
    });
    wrap._rawText = lfNormalize(f._viewText || '\n');
    this._wireTabs(wrap);
    this._addSearchBar(wrap);
    return wrap;
  }

  // ═════════════════════════════════════════════════════════════════════════
  //  HTML building helpers
  // ═════════════════════════════════════════════════════════════════════════
  _buildClassInfoHTML(row) {
    return `<table class="jar-table">
      <tr><th>Class Name</th><td>${this._esc(row.name.replace(/\//g, '.'))}</td></tr>
      <tr><th>Super Class</th><td>${this._esc(row.superName.replace(/\//g, '.'))}</td></tr>
      ${row.interfaces.length ? `<tr><th>Interfaces</th><td>${row.interfaces.map(i => this._esc(i.replace(/\//g, '.'))).join(', ')}</td></tr>` : ''}
      <tr><th>Java Version</th><td>Java ${this._esc(row.java)} (class file ${row.major}.${row.minor})</td></tr>
      <tr><th>Access Flags</th><td>${row.flags.join(', ') || 'none'}</td></tr>
      <tr><th>Methods</th><td>${row.methods}</td></tr>
      <tr><th>Constant Pool</th><td>${row.cp} entries</td></tr>
    </table>`;
  }

  _buildClassListHTML(rows, truncated) {
    let html = `<table class="jar-table jar-class-table">
      <thead><tr><th>Class</th><th>Java</th><th>Super</th><th>Flags</th><th>Methods</th><th>CP</th><th>Size</th></tr></thead><tbody>`;
    for (const c of rows) {
      const name = c.name.replace(/\//g, '.');
      html += `<tr>
        <td title="${this._esc(name)}">${this._esc(name.length > 60 ? '...' + name.slice(-57) : name)}</td>
        <td>${this._esc(c.java)}</td>
        <td title="${this._esc(c.superName.replace(/\//g, '.'))}">${this._esc(c.superName.replace(/(?<![^\n\r\u2028\u2029]).*\//, ''))}</td>
        <td>${c.flags.join(', ')}</td>
        <td>${c.methods}</td>
        <td>${c.cp}</td>
        <td>${this._fmtBytes(c.size || 0)}</td>
      </tr>`;
    }
    html += '</tbody></table>';
    if (truncated) html += `<div class="jar-truncated">⚡ Showing the first ${rows.length} classes read</div>`;
    return html;
  }

  // Literal strings ({ value, unit? } or { index, value } for a pool).
  _buildStringConstantsHTML(strings) {
    let html = '<div class="jar-string-list">';
    for (const s of strings) {
      const v = s.value;
      if (typeof v !== 'string') continue;
      const isUrl = /^(https?|ldaps?|rmi|ftp):\/\//.test(v);
      const prefix = s.index !== undefined ? `<span class="jar-cp-index">#${s.index}</span> `
        : s.unit ? `<span class="jar-cp-index">${this._esc(s.unit.replace(/(?<![^\n\r\u2028\u2029]).*\//, ''))}</span> ` : '';
      html += `<div class="jar-string-entry${isUrl ? ' jar-string-url' : ''}">${prefix}<code>${this._esc(v.length > 200 ? v.substring(0, 200) + '…' : v)}</code></div>`;
    }
    html += '</div>';
    return html;
  }


  _buildManifestHTML(manifest) {
    // Highlight security-relevant keys
    const securityKeys = new Set(['Main-Class', 'Class-Path', 'Premain-Class', 'Agent-Class',
      'Boot-Class-Path', 'Can-Retransform-Classes', 'Can-Redefine-Classes', 'Permissions',
      'Codebase', 'Trusted-Library', 'Sealed']);

    let html = '<table class="jar-table jar-manifest-table">';
    for (const [key, value] of Object.entries(manifest.attrs)) {
      const cls = securityKeys.has(key) ? ' class="jar-manifest-security"' : '';
      html += `<tr${cls}><th>${this._esc(key)}</th><td>${this._esc(value)}</td></tr>`;
    }
    html += '</table>';

    if (manifest.sections.length > 0) {
      html += `<div class="jar-manifest-sections"><strong>Per-entry attributes:</strong> ${manifest.sections.length} section(s)</div>`;
    }
    return html;
  }


  _buildClassRefsHTML(classRefs) {
    const grouped = {};
    for (const ref of classRefs) {
      const dotted = ref.replace(/\//g, '.');
      const pkg = dotted.includes('.') ? dotted.replace(/\.[^.]+$/, '') : '(default)';
      if (!grouped[pkg]) grouped[pkg] = [];
      grouped[pkg].push(dotted);
    }
    let html = '<div class="jar-class-refs">';
    for (const [pkg, classes] of Object.entries(grouped).sort((a, b) => a[0].localeCompare(b[0]))) {
      html += `<div class="jar-ref-group"><strong>${this._esc(pkg)}</strong>`;
      for (const c of classes.sort()) {
        const simple = c.replace(/(?<![^\n\r\u2028\u2029]).*\./, '');
        html += `<span class="jar-ref-class">${this._esc(simple)}</span>`;
      }
      html += '</div>';
    }
    html += '</div>';
    return html;
  }


  _buildDependenciesHTML(imports) {
    // Categorize
    const categories = { 'java.': [], 'javax.': [], 'sun.': [], 'com.sun.': [], 'org.': [], 'com.': [], 'Other': [] };
    for (const imp of imports) {
      let placed = false;
      for (const prefix of ['java.', 'javax.', 'sun.', 'com.sun.']) {
        if (imp.startsWith(prefix)) { categories[prefix].push(imp); placed = true; break; }
      }
      if (!placed) {
        if (imp.startsWith('org.')) categories['org.'].push(imp);
        else if (imp.startsWith('com.')) categories['com.'].push(imp);
        else categories['Other'].push(imp);
      }
    }

    let html = '<div class="jar-deps">';
    const labels = { 'java.': '☕ Java Standard', 'javax.': '☕ Java Extensions', 'sun.': '⚙️ Sun Internal', 'com.sun.': '⚙️ Sun/Oracle', 'org.': '📦 Open Source (org.)', 'com.': '📦 Commercial/Other (com.)', 'Other': '📦 Other' };
    for (const [prefix, pkgs] of Object.entries(categories)) {
      if (pkgs.length === 0) continue;
      html += `<div class="jar-dep-group"><strong>${labels[prefix]}</strong> (${pkgs.length})`;
      html += '<div class="jar-dep-list">';
      for (const p of pkgs) html += `<span class="jar-dep-pkg">${this._esc(p)}</span>`;
      html += '</div></div>';
    }
    html += '</div>';
    return html;
  }

  _buildResourcesHTML(configEntries, resourceEntries) {
    let html = '';
    if (configEntries.length > 0) {
      html += '<h4 style="margin:6px 0">Configuration Files</h4><table class="jar-table"><thead><tr><th>Path</th><th>Size</th><th></th></tr></thead><tbody>';
      for (const e of configEntries) {
        html += `<tr><td>${this._esc(e.path)}</td><td>${this._fmtBytes(e.size)}</td><td><button class="jar-open-btn" data-jar-open="${this._esc(e.path)}">Open</button></td></tr>`;
      }
      html += '</tbody></table>';
    }
    if (resourceEntries.length > 0) {
      const displayEntries = resourceEntries.slice(0, 400);
      html += `<h4 style="margin:12px 0 6px">Other Resources (${resourceEntries.length})</h4><table class="jar-table"><thead><tr><th>Path</th><th>Size</th><th></th></tr></thead><tbody>`;
      for (const e of displayEntries) {
        html += `<tr><td>${this._esc(e.path)}</td><td>${this._fmtBytes(e.size)}</td><td><button class="jar-open-btn" data-jar-open="${this._esc(e.path)}">Open</button></td></tr>`;
      }
      html += '</tbody></table>';
      if (resourceEntries.length > 200) html += `<div class="jar-truncated">⚡ Showing first 200 of ${resourceEntries.length} resources</div>`;
    }
    return html;
  }

  // ═════════════════════════════════════════════════════════════════════════
  //  Tabs (bin-style)
  // ═════════════════════════════════════════════════════════════════════════
  _buildTabsHTML(tabs) {
    if (!tabs || tabs.length === 0) {
      return '<div class="jar-tabs jar-tabs-empty"><em>No tabbed content available for this archive.</em></div>';
    }
    let bar = '<div class="jar-tab-bar" role="tablist">';
    let panes = '<div class="jar-tab-panes">';
    tabs.forEach((t, i) => {
      const active = i === 0 ? ' active' : '';
      const countHTML = t.count != null ? ` <span class="jar-tab-count">${t.count}</span>` : '';
      bar += `<button type="button" class="jar-tab-btn${active}" role="tab" data-jar-tab="${t.key}" aria-selected="${i === 0}">${t.label}${countHTML}<span class="jar-tab-hits" hidden></span></button>`;
      panes += `<div class="jar-tab-pane${active}" role="tabpanel" data-jar-tab-pane="${t.key}"${i === 0 ? '' : ' hidden'}>${t.html}</div>`;
    });
    bar += '</div>';
    panes += '</div>';
    return `<div class="jar-tabs">${bar}${panes}</div>`;
  }

  _wireTabs(wrap) {
    const bar = wrap.querySelector('.jar-tab-bar');
    if (!bar) return;
    bar.addEventListener('click', (e) => {
      const btn = e.target.closest('.jar-tab-btn');
      if (!btn) return;
      const key = btn.getAttribute('data-jar-tab');
      // Buttons
      bar.querySelectorAll('.jar-tab-btn').forEach(b => {
        const on = b === btn;
        b.classList.toggle('active', on);
        b.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      // Panes
      wrap.querySelectorAll('.jar-tab-pane').forEach(p => {
        const on = p.getAttribute('data-jar-tab-pane') === key;
        p.classList.toggle('active', on);
        if (on) p.removeAttribute('hidden');
        else p.setAttribute('hidden', '');
      });
    });
  }

  // Note: the nested file-tree browser previously built here has been
  // replaced by the shared ArchiveTree component (src/renderers/archive-tree.js).
  // ArchiveTree owns its own search / sort / keyboard / expand-collapse so the
  // cross-tab search bar below only filters the tabbed panes (Classes /
  // Dependencies / Strings / Resources) — the tree is searched independently
  // via ArchiveTree's own search input.

  // ═════════════════════════════════════════════════════════════════════════
  //  Search bar — tab-aware
  // ═════════════════════════════════════════════════════════════════════════
  _addSearchBar(wrap) {
    const bar = document.createElement('div');
    bar.className = 'jar-search-bar';
    bar.innerHTML = `<input type="text" class="jar-search-input" placeholder="🔍 Search manifest, classes, strings, APIs…">
      <span class="jar-search-status" hidden></span>`;
    wrap.prepend(bar);

    const input = bar.querySelector('.jar-search-input');
    const status = bar.querySelector('.jar-search-status');
    let debounce = null;

    const rowSelectors = [
      '.jar-table tbody tr',
      '.jar-manifest-table tr',
      '.jar-string-entry',
      '.jar-suspicious-item',
      '.jar-ref-group',
      '.jar-dep-pkg',
      '.jar-obfuscation-list li',
    ].join(', ');

    const applyFilter = (q) => {
      // 1) Row-level filter across all panes (hidden tabs included — we'll switch to first hit below).
      let totalHits = 0;
      wrap.querySelectorAll(rowSelectors).forEach(el => {
        if (!q) { el.classList.remove('jar-hit', 'jar-no-hit'); return; }
        const match = el.textContent.toLowerCase().includes(q);
        el.classList.toggle('jar-hit', match);
        el.classList.toggle('jar-no-hit', !match);
        if (match) totalHits++;
      });

      // 2) Tab hit-count badges + auto-switch to first tab with hits.
      const tabBar = wrap.querySelector('.jar-tab-bar');
      const panes = wrap.querySelectorAll('.jar-tab-pane');
      let firstHitKey = null;
      panes.forEach(pane => {
        const key = pane.getAttribute('data-jar-tab-pane');
        const paneHits = q ? pane.querySelectorAll('.jar-hit').length : 0;
        const btn = tabBar && tabBar.querySelector(`.jar-tab-btn[data-jar-tab="${key}"]`);
        if (btn) {
          const hitsEl = btn.querySelector('.jar-tab-hits');
          if (hitsEl) {
            if (q && paneHits > 0) { hitsEl.textContent = ` ${paneHits}`; hitsEl.hidden = false; }
            else { hitsEl.textContent = ''; hitsEl.hidden = true; }
          }
          btn.classList.toggle('jar-tab-has-hits', q && paneHits > 0);
        }
        if (q && paneHits > 0 && !firstHitKey) firstHitKey = key;
      });
      if (firstHitKey && tabBar) {
        // Only switch if the current active tab has no hits.
        const activeBtn = tabBar.querySelector('.jar-tab-btn.active');
        const activeKey = activeBtn ? activeBtn.getAttribute('data-jar-tab') : null;
        const activePane = activeKey ? wrap.querySelector(`.jar-tab-pane[data-jar-tab-pane="${activeKey}"]`) : null;
        const activeHits = activePane ? activePane.querySelectorAll('.jar-hit').length : 0;
        if (activeHits === 0) {
          const targetBtn = tabBar.querySelector(`.jar-tab-btn[data-jar-tab="${firstHitKey}"]`);
          if (targetBtn) targetBtn.click();
        }
      }

      // Note: the Archive Contents tree is now owned by ArchiveTree, which
      // has its own search input inside the tree section. The cross-tab
      // search bar above intentionally ignores tree rows so the two
      // inputs don't fight over highlight state.

      // 3) Status line
      if (q) { status.hidden = false; status.textContent = totalHits === 0 ? 'No matches' : `${totalHits} match${totalHits === 1 ? '' : 'es'}`; }
      else { status.hidden = true; status.textContent = ''; }
    };

    input.addEventListener('input', () => {
      clearTimeout(debounce);
      debounce = setTimeout(() => applyFilter(input.value.toLowerCase().trim()), 200);
    });
  }


}
