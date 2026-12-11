'use strict';
// ════════════════════════════════════════════════════════════════════════════
// inner-files.js — the files a container holds, as a list anyone can read.
//
// A renderer whose format holds other files (an archive, an email with
// attachments, a dropped folder) lists them on its findings:
//
//   findings._innerFiles = [ InnerFiles.entry(path, size, read), … ]
//
//   path   the member's path inside the container, unique within it. For
//          an archive shown with ArchiveTree it is the tree row's path.
//   size   its size in bytes once extracted (0 when unknown).
//   read   () => bytes | null, or a Promise of them. Extracts the member.
//          Null means it cannot be read: its data is damaged. A read that
//          stops for another reason throws (or rejects with)
//          `InnerFiles.stop(why, message)`: an Error whose `innerWhy` is a
//          key of `InnerFiles.WHY` ('unsupported', 'encrypted', 'limit',
//          'unpacktime', 'budget', 'unreadable'), which the member's row
//          then says. That is the one way a read gives its reason.
//
// An entry may also carry `name`, the file name to analyse it under when
// that is not the last part of `path` (two attachments with one name),
// `skip`, a reason not to analyse it (`InnerFiles.skipped`), `overCap`, set
// when its header declares more than the per-file cap (the scan then tries
// it after the other members of its container, under a clock of its own,
// and passes `read` that clock, `fromZip`), `rank`, the order the scan reads it
// in among its container's members (`InnerFiles.rankCode`: code first; the
// list keeps its own order), and `owner`,
// the reader it comes out of: while the contents scan analyses a member,
// the member is on `InnerFiles.active`, so a reader can tell that its state
// is still needed (`InnerFiles.holding`).
//
// What a read charges. A reader whose `read` charges a budget of the load
// (the archive budget, `ArchiveBudget`; the decode budget, `CodecBudget`,
// and the clock its top keeps) counts what each read charged when the
// read is given `how.account` (`InnerFiles.account`; the contents scan
// passes one per run, src/app/app-inner-scan.js): `InnerFiles.counted`
// around the read, over a lane of its own (`budget.lane()`) or over the
// budget itself when the read is synchronous, so the count is that read's
// and nothing another read or load charged meanwhile. A run of the scan
// that is thrown away gives it back. `read(how)`: `how` may also carry the
// clock of a member marked `overCap`.
//
// List every member the view shows as a file, including the ones that
// cannot be read (`InnerFiles.unreadable`): their rows then say "not
// analysed" instead of showing nothing. A member the container's own
// analysis already reads as part of the whole (a JAR's classes, an MSI's
// tables) is left out.
//
// The contents scan (`src/app/app-inner-scan.js`) reads the list, analyses
// each member and shows its verdict next to it. The list is the only thing
// the scan knows about a container, so a format gets scanned by filling it
// in from `analyzeForSecurity`.
//
// No DOM. Depends on constants.js (PARSER_LIMITS).
// ════════════════════════════════════════════════════════════════════════════

const InnerFiles = {

  // Why a listed file was not analysed, as its row and its report node
  // say. `skipped(path, size, why)` takes one of these keys.
  WHY: Object.freeze({
    size: 'Too large to analyse here. Open it to analyse it.',
    unreadable: 'Could not be read: its data is damaged or would not unpack.',
    unsupported: 'In a form Loupe does not unpack: a compression method, or an attachment it does not extract.',
    encrypted: 'Encrypted: Loupe cannot read it without the password.',
    // A member stored in the clear in an archive whose other members are
    // encrypted: the archive is not unpacked at all.
    inencrypted: 'Not encrypted itself, but in an encrypted archive Loupe could not open: it unpacks no file of one.',
    empty: 'Empty file.',
    limit: 'Not reached: a limit on what Loupe reads here was spent first (the contents scan\'s, or what Loupe unpacks from the opened file; the container says which). Open it to analyse it.',
    depth: 'Nested too deep to analyse here, or the same bytes as a file it is inside. Open it to analyse it.',
    error: 'Analysis failed. Open it to see why.',
    time: 'Its analysis took longer than the contents scan allows for one file and was stopped. Open it to analyse it.',
    payload: 'The program this package installs: not analysed file by file here. Open it to analyse it.',
    // A container's read stopped before this file (InnerFiles.stop).
    unpacktime: 'Not unpacked: reading it out of its container took longer than Loupe allows, and was stopped.',
    // The decode budget ran out before it, or (refused before anything is
    // decoded) reaching and reading it would take more than is left.
    budget: 'Not unpacked: the decode budget (how much Loupe unpacks for one opened file and everything in it) ran out before it, or has less left than reaching and reading it would take.',
  }),

  entry(path, size, read) {
    return {
      path: String(path || ''),
      size: Number.isFinite(size) && size > 0 ? Math.floor(size) : 0,
      read: typeof read === 'function' ? read : () => null,
    };
  },

  // What a `read()` throws when the member does not come out for a reason
  // other than damage: `why` a key of `WHY`, `message` the detail.
  stop(why, message) {
    const e = new Error(String(message || why || 'not read'));
    e.innerWhy = InnerFiles.WHY[why] ? why : 'error';
    return e;
  },

  // The members the contents scan is analysing now, outermost first: one
  // is entered when its bytes have come out of the opened file's listing
  // and left when its own analysis, and the reading of its own files, is
  // done. The scan reads a container's files in its turn, before it is
  // left (src/app/app-inner-scan.js), so a read made meanwhile is of a
  // file inside these, and the next is of the member after it.
  active: [],

  enter(entry) {
    if (entry) InnerFiles.active.push(entry);
  },

  leave(entry) {
    const i = InnerFiles.active.lastIndexOf(entry);
    if (i >= 0) InnerFiles.active.splice(i, 1);
  },

  // The readers (`owner`) of the innermost `n` members being analysed: the
  // containers a read made now is inside of, nearest first.
  owners(n) {
    const a = InnerFiles.active;
    const out = [];
    for (let i = a.length - 1; i >= 0 && i >= a.length - n; i--) if (a[i] && a[i].owner) out.push(a[i].owner);
    return out;
  },

  // One of the innermost `n` members being analysed comes out of `owner`.
  holding(owner, n) {
    return !!owner && InnerFiles.owners(n).includes(owner);
  },

  // A member that is listed but cannot be extracted: its data is damaged.
  // One that is encrypted, or packed with a method Loupe does not unpack, is
  // `skipped(path, size, 'encrypted' | 'unsupported')`: the container's
  // analysis is then noted as incomplete without being rated for it.
  unreadable(path, size) {
    return InnerFiles.entry(path, size, () => null);
  },

  // A member listed but deliberately not analysed on its own; `why` is a
  // key of `InnerFiles.WHY` (`payload`: the program an installer installs).
  skipped(path, size, why) {
    const e = InnerFiles.entry(path, size, () => null);
    e.skip = String(why || '');
    return e;
  },

  // `name`, then `name (2)`, `name (3)` … for repeats: paths that are
  // unique within a container whose members share names. A number that
  // is already a name in the list, or already given, is passed over, so a
  // file named `a (2)` keeps its name and a repeat of `a` becomes `a (3)`.
  // Linear: each name passed over is passed over once.
  uniquePaths(names) {
    const list = (names || []).map((raw) => String(raw || 'file'));
    const taken = new Set(list);
    const used = new Set();
    const next = new Map();
    return list.map((name) => {
      if (!used.has(name)) { used.add(name); return name; }
      let n = next.get(name) || 2;
      let p = name + ' (' + n + ')';
      while (taken.has(p) || used.has(p)) p = name + ' (' + (++n) + ')';
      next.set(name, n + 1);
      used.add(p);
      return p;
    });
  },

  // The members of a JSZip archive, by the paths JSZip gives them (the
  // paths ArchiveTree shows). `skip(path)` leaves a member out. Every
  // other file is listed, whatever its compression ratio: a ratio is no
  // reason to leave a member unread, since any file can be padded until
  // it compresses a hundredfold. What bounds the work is the read
  // (`readZipEntry`: the per-file cap on what really comes out, and the
  // load's archive budget) and the contents scan's own limits. Nor is the
  // size a header declares the member's size: it is listed as not known
  // (0) until it is read, so no declared size skips it. The ratio only
  // orders members that are otherwise equal: those whose header declares
  // more than MAX_RATIO times their stored size come after the others of
  // their kind, so members that inflate to the scan's limits cannot keep
  // it from the rest. Last of all come the members whose header declares
  // more than the per-file cap (as an unsigned number: JSZip gives 2^31
  // and more as negative), code or not: each is tried after every member
  // that declares less, so what refusing one costs comes after the members
  // a reader that trusts the header reads. Such a member is marked
  // `overCap`: the contents scan reads it under the scan's clock for them
  // (`read(clock)`, INNER_OVER_CAP_MS), and skips it as too large once that
  // has run out, as a reader that trusts the header does. At most
  // MAX_ENTRIES are listed. `opts`:
  //   codeFirst  order the list with `InnerFiles.codeFirst` before the cut:
  //              code first whatever its ratio (a package).
  //   rankCode   keep the list in that order, and mark each member's
  //              `rank` (`InnerFiles.rankCode`): the contents scan reads
  //              code first, and a list cut at MAX_ENTRIES keeps code
  //              first (an archive whose members are read one by one).
  //   findings   the container's findings: a listing cut at MAX_ENTRIES,
  //              and a read that stops for a reason the member's row
  //              alone does not explain (the archive budget, a member
  //              larger or smaller than its header declares), are said
  //              there (`analysisIncomplete`), once per kind.
  //   label      the container in those words ('the ZIP archive').
  fromZip(zip, skip, opts) {
    if (!zip || typeof zip.forEach !== 'function') return [];
    const o = opts || {};
    // What members inflate to is charged to the load's archive budget
    // (decoded bytes), the one in force when the archive was listed.
    const agg = (typeof window !== 'undefined' && window.app) ? window.app._archiveBudget || null : null;
    const L = (typeof PARSER_LIMITS !== 'undefined') ? PARSER_LIMITS : {};
    const maxEntries = L.MAX_ENTRIES || 10000;
    const maxRatio = L.MAX_RATIO || 100;
    const say = InnerFiles._zipSay(o.findings, o.label);
    const light = [];
    const heavy = [];
    zip.forEach((path, entry) => {
      if (entry.dir) return;
      if (skip && skip(path)) return;
      const declared = InnerFiles.declared(entry);
      const stored = entry._data ? (entry._data.compressedSize || 0) : 0;
      // A path stands in for the entry until it is listed.
      (stored > 0 && declared / stored > maxRatio ? heavy : light).push({ path, declared, entry });
    });
    // `codeFirst` is a stable sort: within each kind, the light members
    // still come before the heavy ones.
    const both = light.concat(heavy);
    const ordered = o.codeFirst ? InnerFiles.codeFirst(both) : both;
    const cap = InnerFiles.maxBytes();
    let all = ordered.filter(x => !(x.declared > cap)).concat(ordered.filter(x => x.declared > cap));
    if (o.rankCode && all.length > maxEntries) {
      // The members listed are the first in scan order, listed in their own.
      const keep = new Set(all.map((x, i) => [InnerFiles._rank(x), i, x]).sort((p, q) => p[0] - q[0] || p[1] - q[1])
        .slice(0, maxEntries).map(t => t[2]));
      all = all.filter(x => keep.has(x)).concat(all.filter(x => !keep.has(x)));
    }
    const out = all.slice(0, maxEntries).map(({ path, declared, entry }) => {
      const e = InnerFiles.entry(path, 0, (how) => InnerFiles._zipMember(entry, path, declared, agg, say, how));
      if (declared > cap) e.overCap = true;
      return e;
    });
    if (o.rankCode) InnerFiles.rankCode(out);
    if (all.length > out.length) {
      say('listed', `${all.length.toLocaleString('en-US')} files; the first ${out.length.toLocaleString('en-US')} are listed`);
    }
    return out;
  },

  // What a ZIP container says on its findings (one row per kind, the
  // first member named): [what, severity]. A member that would not come
  // out at all is its row's business ('unreadable': the verdict counts it).
  ZIP_SAID: Object.freeze({
    listed: ['%s lists more files than Loupe reads', 'info'],
    budget: ['%s was unpacked only in part: the archive budget (bytes of files unpacked for analysis) was spent', 'info'],
    over: ['a file in %s unpacks to more than its header declares, past what Loupe reads of one file', 'medium'],
    differs: ['a file in %s does not unpack to the size its header declares: its data is damaged or cut short, or its header was changed; Loupe read what came out', 'medium'],
  }),

  _zipSay(findings, label) {
    const what = String(label || 'the ZIP archive');
    return (kind, why) => {
      const s = InnerFiles.ZIP_SAID[kind];
      if (!s || !findings || typeof analysisIncomplete !== 'function') return;
      analysisIncomplete(findings, s[0].replace('%s', what), why, s[1]);
    };
  },

  // The size a JSZip entry's header declares, as the unsigned number it
  // is: JSZip reads the 32-bit field as a signed one, so 2^31 and more
  // come out negative. 0 when it does not say.
  declared(entry) {
    const n = entry && entry._data ? entry._data.uncompressedSize : 0;
    return Number.isFinite(n) ? (n < 0 ? n + 4294967296 : n) : 0;
  },

  // One listed ZIP member, read for the contents scan. The bytes of a
  // member that comes out are charged to the archive budget (`agg`). What
  // a read that does not give the member inflated (past the per-file cap,
  // or damaged) is charged there too, as a reader that trusts the header
  // charges it, unless the header declares more than the cap: such a
  // member is read under the scan's `clock` ({ deadline }, as
  // `readZipEntry` takes it) and what a refused read of it inflated is
  // charged to no budget, so trying it takes nothing from the members and
  // readers that draw on one. `how`: the read's terms (the clock, the
  // account of what it charges).
  _zipMember(entry, path, declared, agg, say, how) {
    // Reads of a ZIP's members may run side by side: a lane for each.
    const lane = agg && how && how.account ? agg.lane() : null;
    return InnerFiles.counted(how, [[agg, lane]], () => InnerFiles._zipRead(entry, path, declared, lane || agg, say, how));
  },

  async _zipRead(entry, path, declared, agg, say, clock) {
    const info = {};
    const over = declared > InnerFiles.maxBytes();
    const refused = () => { if (!over && agg && info.got) agg.decoded(info.got); };
    let out;
    try {
      out = await InnerFiles.readZipEntry(entry, 0, agg, info, over ? clock : null);
    } catch (e) {
      if (e && e.innerWhy === 'size') refused();
      if (e && e.innerWhy === 'limit') say('budget', `${path} and any file after it were not unpacked`);
      // Past the cap: said here only when the header declared less than
      // came out (a member honestly larger has its row: too large).
      else if (e && e.innerWhy === 'size' && declared < (info.got || 0)) {
        say('over', `${path}: its header declares ${declared.toLocaleString('en-US')} bytes; Loupe stopped after ${Number(info.got || 0).toLocaleString('en-US')}`);
      }
      throw e;
    }
    if (!out) refused();
    if (out && info.differs) {
      say('differs', `${path}: its header declares ${declared.toLocaleString('en-US')} bytes; it unpacks to ${out.length.toLocaleString('en-US')}`);
    }
    return out;
  },

  // A package's members in the order the contents scan should reach them
  // when it cannot reach all (INNER_MAX_FILES): what runs first (scripts,
  // pages, binaries), then other text and data, then images, fonts and
  // media. Stable within each group. The order only decides what is
  // analysed before a limit; each file is still analysed by its bytes.
  // `isCode(entry)`: the container knows an entry is code whatever its
  // name says (a script it extracted). The listers that use it (browser
  // extensions, MSIX, npm, AutoIt, packed Python) list their members in
  // this order: it is their list, so it does not change.
  codeFirst(list, isCode) {
    const rank = (e) => {
      if (isCode && isCode(e)) return 0;
      const x = InnerFiles._ext(e.path);
      return InnerFiles.PACKAGE_CODE.test(x) ? 0 : InnerFiles.MEDIA.test(x) ? 2 : 1;
    };
    return (list || []).map((e, i) => [rank(e), i, e]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(t => t[2]);
  },

  // The order in which the contents scan reads the members of a container
  // whose members are stored apart, each read without decoding the ones
  // before it (a ZIP or JAR: each member from its own local header; a TAR
  // or ISO: a slice of the bytes), kept off the list: each entry gets its
  // group as `rank`, the scan reads them in that order, and the list, its
  // rows and the report keep the container's own order. What runs or
  // carries other files first (scripts, pages, programs and libraries,
  // Office documents, PDF, RTF, shortcuts, installers and packages,
  // archives and disk images, e-mails), then other text and data, then
  // images, fonts and media. The group comes from the name only: nothing
  // has been read yet. A container whose members are decoded from a
  // shared stream (a 7z folder, a cabinet's folders) keeps its order:
  // reading out of order would decode the stream again. Returns `list`.
  rankCode(list, isCode) {
    for (const e of (list || [])) if (e) e.rank = InnerFiles._rank(e, isCode);
    return list;
  },

  // `codeFirst`'s kinds, as the packages that use it have them.
  PACKAGE_CODE: /^(?:js|mjs|cjs|jsm|ts|html?|xhtml|xul|wasm|dll|exe|sys|node|so|dylib|ps1|psm1|bat|cmd|vbs|wsf|hta|sh|py|jar)$/,
  CODE: /^(?:js|mjs|cjs|jsm|jse|ts|vbs|vbe|vba|bas|wsf|wsh|wsc|sct|hta|ps1|psm1|psd1|ps1xml|bat|cmd|sh|bash|zsh|ksh|csh|command|py|pyw|pyc|pyo|pyz|php|pl|rb|lua|ahk|au3|a3x|applescript|scpt|class|jar|war|ear|html?|xhtml|xht|shtml|mht|mhtml|xul|wasm|exe|dll|sys|drv|ocx|cpl|scr|com|pif|efi|node|so|dylib|xll|msc|chm|reg|inf|doc|docm|docx|dot|dotm|dotx|xls|xlsm|xlsx|xlsb|xla|xlam|xlt|xltm|ppt|pptm|pptx|pps|ppsm|ppsx|pot|potm|ppam|sldm|odt|ods|odp|one|onepkg|pub|vsd|vsdm|vsdx|iqy|slk|rtf|pdf|lnk|url|scf|website|desktop|library-ms|searchconnector-ms|settingcontent-ms|application|appref-ms|msi|msp|msu|msix|msixbundle|appx|appxbundle|appinstaller|pkg|mpkg|dmg|deb|rpm|apk|ipa|xpi|crx|vsix|nupkg|whl|egg|snap|appimage|zip|7z|rar|cab|tar|gz|tgz|bz2|tbz2?|xz|txz|zst|lz|lzma|lz4|cpio|arj|lzh|lha|ace|iso|img|vhdx?|vmdk|wim|eml|msg)$/,
  MEDIA: /^(?:png|jpe?g|gif|webp|ico|bmp|avif|tiff?|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav|flac|m4a)$/,

  _ext(path) {
    const s = String(path || '').replace(/^.*[\\/]/, '');
    if (typeof FileFormat !== 'undefined' && FileFormat.ext) return FileFormat.ext(s);
    const m = /\.([A-Za-z0-9-]+)$/.exec(s);
    return m ? m[1].toLowerCase() : '';
  },

  // An entry's group for `rankCode`: 0 code and carriers, 1 other, 2 media.
  _rank(e, isCode) {
    if (isCode && isCode(e)) return 0;
    const x = InnerFiles._ext(e && e.path);
    return InnerFiles.CODE.test(x) ? 0 : InnerFiles.MEDIA.test(x) ? 2 : 1;
  },

  // ── What reads charged ──
  //
  // An account of what reads charged to the load's budgets: one per run of
  // the contents scan. Kept per budget, and per reset of it (`epoch`): what
  // was charged before a reset is not given back after it. `skip`: budgets
  // not counted (the scan's own, which it sets back itself). A loan of a
  // budget (`loan()`) is that budget, until it is cut.
  //   add(budget, d)    d: { entries, bytes, latch } (ArchiveBudget) or
  //                     { used, again, ms, units } (CodecBudget)
  //   mark()            what it holds now
  //   giveBack(since)   gives back what was added since `mark()` (all of it
  //                     without one) and holds that mark again
  //   touch(forget)     a reader that charged what it counts: given back
  //                     what reads of it charged (all, or since a mark it
  //                     was read after), the account calls `forget()`, and
  //                     the reader lets go of what those reads left it (a
  //                     decoder's place, a checkpoint, the last file it
  //                     decoded), so that a file read again is charged the
  //                     decoding its reading does: what it cost the first
  //                     time, or more for a reader read on since (a file
  //                     whose turn a stop cut short), never less
  //   counts(budget)    whether it counts what `budget` is charged
  //   of(budget)        what it holds for `budget` (for tests)
  account(skip) {
    const KEYS = ['entries', 'bytes', 'latch', 'used', 'again', 'ms', 'units'];
    const rows = new Map();
    // Each reader's `forget`, with when it was last touched.
    const forgets = new Map();
    let seq = 0;
    const no = new Set((skip || []).map(InnerFiles.lender).filter(Boolean));
    const copy = (r) => ({ epoch: r.epoch, d: Object.assign({}, r.d) });
    return {
      counts(budget) { const b = InnerFiles.lender(budget); return !!b && !no.has(b); },
      touch(forget) { if (typeof forget === 'function') forgets.set(forget, ++seq); },
      add(budget0, d) {
        const budget = InnerFiles.lender(budget0);
        if (!budget || !d || no.has(budget)) return;
        const ep = budget.epoch || 0;
        let r = rows.get(budget);
        if (!r || r.epoch !== ep) { r = { epoch: ep, d: {} }; rows.set(budget, r); }
        for (const k of KEYS) if (Number.isFinite(d[k]) && d[k] > 0) r.d[k] = (r.d[k] || 0) + d[k];
      },
      mark() {
        const m = new Map();
        for (const [b, r] of rows) m.set(b, copy(r));
        m.seq = seq;
        return m;
      },
      giveBack(since) {
        for (const [b, r] of [...rows]) {
          const s = since && since.get(b);
          const base = s && s.epoch === r.epoch ? s.d : {};
          const back = {};
          let any = false;
          for (const k of KEYS) {
            const v = (r.d[k] || 0) - (base[k] || 0);
            if (v > 0) { back[k] = v; any = true; }
          }
          if (any && (b.epoch || 0) === r.epoch && typeof b.giveBack === 'function') b.giveBack(back);
          if (s && s.epoch === r.epoch) rows.set(b, copy(s));
          else rows.delete(b);
        }
        const at = since && Number.isFinite(since.seq) ? since.seq : -1;
        const fs = [...forgets].filter(([, n]) => n > at).map(([f]) => f);
        for (const f of fs) forgets.delete(f);
        for (const f of fs) f();
      },
      of(budget0) {
        const budget = InnerFiles.lender(budget0);
        const r = rows.get(budget);
        return r && (budget.epoch || 0) === r.epoch ? Object.assign({}, r.d) : {};
      },
    };
  },

  // The budget `b` is: the one it stands for while it is a loan of it
  // (`ArchiveBudget.loan`, `CodecBudget.loan`), else itself.
  lender(b) {
    let x = b;
    for (let i = 0; x && x.lent && i < 8; i++) x = x.lent;
    return x || null;
  },

  // What `b` has been charged so far, as an account counts it.
  _tally(b) {
    if (!b) return null;
    if (typeof b.decoded === 'function') return { entries: b.entries || 0, bytes: b.bytes || 0, latch: b.latched || 0 };
    const c = b.clock || null;
    return { used: b.used || 0, again: b.again || 0, ms: c ? c.ms || 0 : 0, units: c ? c.units || 0 : 0 };
  },

  // `work()` (a read; its value or a Promise of it), adding to
  // `how.account` what it charged: for each [budget, via] of `pairs`, what
  // `via` (a lane of `budget` that nothing else charges meanwhile, or
  // `budget` itself when `work` is synchronous) was charged while it ran,
  // counted against `budget`. A budget reset meanwhile counts nothing:
  // what of it came before the reset is not known. `forget`: what the
  // account calls when it gives all it holds back (`touch`), for a reader
  // that keeps something of a read for the next; only a reader that
  // charges a budget the account counts is kept by it.
  counted(how, pairs, work, forget) {
    const acct = how && how.account;
    const on = acct ? (pairs || []).filter(p => p && p[0] && p[1]) : [];
    if (!on.length) return work();
    if (forget && acct.touch && on.some(([b]) => !acct.counts || acct.counts(b))) acct.touch(forget);
    const before = on.map(([b, via]) => [b.epoch || 0, InnerFiles._tally(via)]);
    const add = () => {
      on.forEach(([b, via], i) => {
        if ((b.epoch || 0) !== before[i][0]) return;
        const a = InnerFiles._tally(via), z = before[i][1], d = {};
        for (const k of Object.keys(a)) d[k] = a[k] - z[k];
        acct.add(b, d);
      });
    };
    let out;
    try { out = work(); } catch (e) { add(); throw e; }
    if (out && typeof out.then === 'function') {
      return out.then((v) => { add(); return v; }, (e) => { add(); throw e; });
    }
    add();
    return out;
  },

  // The largest member the contents scan will extract.
  maxBytes() {
    return (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.INNER_MAX_FILE_BYTES) || 32 * 1024 * 1024;
  },

  // Inflate one JSZip entry, giving up once the output passes `cap`
  // (default `maxBytes()`). A header can declare any size it likes, so
  // the declared size is not trusted: the stream is paused the moment
  // the real output passes the cap, and the read rejects with
  // `stop('size')`. Resolves null when the entry cannot be read (its
  // data is damaged, encrypted, or nothing came out). JSZip refuses, once
  // it has inflated it all, a member whose output is not the size its
  // header declares; what came out is resolved all the same (the bytes a
  // reader that does not check the size writes out), and `info.differs`
  // is set. `info.got`: the bytes inflated, including the little the
  // inflater still gives once the read has stopped (`_halt`). With an
  // ArchiveBudget, the bytes of a member that comes out are charged as
  // decoded bytes; past what is left of it the read rejects with
  // `stop('limit')` and the budget is spent. A read refused for the cap
  // is not charged there: the caller charges what it inflated (`info.got`)
  // where it belongs (`_zipMember`). `clock`: the caller's clock, as the
  // codec streams take one ({ deadline: a Date.now() value, signal:
  // { aborted } }, `InnerFiles.late`): the read stops as it stops at its
  // cap once the clock has run out, and rejects with `stop('unpacktime')`.
  // It is looked at before the read, with each piece of output, and every
  // TICK_MS while none comes (a run of empty deflate blocks gives none).
  readZipEntry(entry, cap, budget, info, clock) {
    const limit = cap || InnerFiles.maxBytes();
    const agg = budget && typeof budget.decoded === 'function' ? budget : null;
    const note = info && typeof info === 'object' ? info : {};
    note.got = 0;
    if (agg && agg.bytesLeft <= 0) return Promise.reject(InnerFiles.stop('limit', agg.decodedReason));
    if (InnerFiles.late(clock)) return Promise.reject(InnerFiles.stop('unpacktime', 'stopped: out of time'));
    return new Promise((resolve, reject) => {
      if (!entry || entry.dir || typeof entry.internalStream !== 'function') { resolve(null); return; }
      const chunks = [];
      let total = 0;
      let done = false;
      let stream;
      let timer = null;
      const finish = (val) => {
        if (done) return;
        done = true;
        if (timer !== null) clearTimeout(timer);
        // Charged once the member has come out whole: past what is left,
        // the budget is spent, as a read that ran out of it would leave it.
        if (val && agg && !agg.decoded(val.length)) {
          reject(InnerFiles.stop('limit', agg.decodedReason));
          return;
        }
        resolve(val);
      };
      const whole = () => {
        const out = new Uint8Array(total);
        let p = 0;
        for (const c of chunks) { out.set(c, p); p += c.length; }
        chunks.length = 0;
        return out;
      };
      // Stopped before its end: the stream is halted, what came is dropped.
      const cut = (err) => {
        InnerFiles._halt(stream);
        if (timer !== null) clearTimeout(timer);
        done = true;
        chunks.length = 0;
        reject(err);
      };
      const outOfTime = () => cut(InnerFiles.stop('unpacktime', 'stopped: out of time'));
      try { stream = entry.internalStream('uint8array'); }
      catch (_) { finish(null); return; }
      stream.on('data', (chunk) => {
        note.got += chunk.length;
        if (done) return;
        if (clock && InnerFiles.late(clock)) { outOfTime(); return; }
        total += chunk.length;
        if (total > limit) {
          cut(InnerFiles.stop('size', `it unpacks to more than the ${Math.round(limit / (1024 * 1024))} MiB Loupe reads of one file`));
          return;
        }
        chunks.push(chunk);
      });
      if (clock && typeof setTimeout === 'function') {
        const tick = () => {
          timer = null;
          if (done) return;
          if (InnerFiles.late(clock)) { outOfTime(); return; }
          timer = setTimeout(tick, InnerFiles.TICK_MS);
        };
        timer = setTimeout(tick, InnerFiles.TICK_MS);
      }
      stream.on('error', (err) => {
        if (done) return;
        // JSZip's check of the declared size, made after the last byte.
        if (total > 0 && err && /uncompressed data size mismatch/.test(String(err.message || ''))) {
          note.differs = true;
          finish(whole());
          return;
        }
        finish(null);
      });
      stream.on('end', () => {
        if (done) return;
        finish(whole());
      });
      try { stream.resume(); } catch (_) { finish(null); }
    });
  },

  // How often a read under a clock looks at it while no output comes.
  TICK_MS: 25,

  // True once a read's clock has run out: its `signal` aborted, or its
  // `deadline` (a Date.now() value) passed. No clock: never.
  late(clock) {
    if (!clock) return false;
    if (clock.signal && clock.signal.aborted) return true;
    return Number.isFinite(clock.deadline) && clock.deadline > 0 && Date.now() > clock.deadline;
  },

  // Stop a JSZip read now. A paused stream reads no more input, but JSZip
  // hands its inflater 16 KiB of input at a time and the inflater gives
  // all of it out before the pause is seen: up to 16 MiB when the data
  // is a run of one byte, whatever the read's cap. Told that its input is
  // spent, the inflater stops within one buffer of output (JSZip's pako
  // 1.0 `Inflate.push` loop ends when no input is left and the output
  // buffer is not full). Found by walking the stream's workers back to
  // the one that holds the inflater; a stream without one (stored data,
  // another JSZip) is only paused.
  _halt(stream) {
    try { stream.pause(); } catch (_) { /* already stopped */ }
    try {
      let w = stream && stream._worker;
      for (let k = 0; w && k < 16; k++, w = w.previous) {
        if (w._pako && w._pako.strm) { w._pako.strm.avail_in = 0; break; }
      }
    } catch (_) { /* no inflater to stop: the pause stands */ } // loupe-allow:silent-catch — best effort, the pause already stops the read
  },

  // A member an analyser reads as text (a manifest, a descriptor): its
  // bytes as UTF-8, as JSZip's `async('string')` decodes them (a byte
  // order mark kept), read by `readZipEntry` up to `cap`. Rejects with
  // `stop('size')` past the cap and with an Error when it will not come
  // out, so a reader's own `catch` says it was not read.
  async readZipText(entry, cap, info) {
    const out = await InnerFiles.readZipEntry(entry, cap, null, info);
    if (!out) throw new Error('its data is damaged or would not unpack');
    return new TextDecoder('utf-8', { ignoreBOM: true }).decode(out);
  },

  // The most an analyser reads of one member it reads whole as text
  // (MAX_CONTAINER_TEXT).
  textCap() {
    return (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_CONTAINER_TEXT) || 16 * 1024 * 1024;
  },

  // A member the analyst opens from an archive's view: its bytes, read as
  // `readZipEntry` reads them, up to MAX_UNCOMPRESSED (the most Loupe
  // unpacks to open one file) whatever its header declares. Rejects with
  // an Error that says why when it does not come out.
  async openZipEntry(entry) {
    const cap = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.MAX_UNCOMPRESSED) || 256 * 1024 * 1024;
    const out = await InnerFiles.readZipEntry(entry, cap);
    if (!out) throw new Error('its data is damaged or would not unpack');
    return out;
  },
};

if (typeof window !== 'undefined') window.InnerFiles = InnerFiles;
