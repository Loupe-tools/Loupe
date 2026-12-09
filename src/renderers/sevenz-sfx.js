'use strict';
// ════════════════════════════════════════════════════════════════════════════
// sevenz-sfx.js — a 7-Zip self-extractor, read as its stub reads it: the 7z
// archive after the stub, whose files become files inside the program, and
// the configuration block, which says what the stub shows and what it runs
// once it has unpacked (facts, and a text file inside the program, so the
// indicator sweep and the decoders read what it runs).
//
//   SevenZSfx.read(bytes, hit, ctx) → { info, config, members, incomplete,
//                                       claims, parsed }
//     bytes   the program
//     hit     ExeWrappers' `7z-sfx` hit (src/exe-wrappers.js): `payload`
//             (the archive the stub opens: the first whose start header
//             CRC holds from the file's first byte, inside the image too)
//             and `config` (where the block the stub reads is, found as
//             7-Zip's SFX setup finds it)
//     ctx     { findings, name }: the program's findings, on which the 7z
//             reader says what stopped it (SevenZRenderer.members; a file
//             whose read stops says so when it is read)
//   config   the block as a file inside it (InnerFiles entry), or null
//   members  the archive's files (InnerFiles entries), in archive order:
//            each `read()` decodes its folder (sevenz-members.js)
//   claims   [{ start, end, label }]: what was read, wherever it lies
//            (the stub reads the block and opens the archive inside the
//            image too): the block (and its line end), the archive's
//            start header, as much of its next header as the file list
//            was read from, what a compressed file list's coders read of
//            their packed streams, and of each folder a file is read from,
//            what its coders are known to read (Copy and a filter their
//            declared size; BCJ2 its inputs whole; LZMA, LZMA2, BZip2 and
//            Deflate their packed stream) or, for a folder Loupe does not
//            unpack, its packed streams (the wrapper says those files were
//            not unpacked). What a coder leaves of its packed stream, or
//            gives past its declared size, the 7z reader says once it has
//            read the folder to its end (sevenz-members.js). Never the
//            region a header gives: bytes no coder reads (a pack's slack,
//            a pack no file is read from, bytes around them) are left to
//            the program's listing, and `info.archive.unread` counts those
//            inside the archive, so the wrapper says it was unpacked in
//            part. The listing takes the claims out all together or not
//            at all (src/exe-contents.js, `sfxFits`; `info.apart` when
//            not).
//   parsed   SevenZRenderer's parse of the archive, for its own rows
//            (SevenZRenderer.assess), or null when it did not read
//
//   SevenZSfx.parseConfig(text) → { pairs: [{ key, value, at }], error }
//     The block's text (the bytes between the two markers) read as 7-Zip's
//     TextConfig reads it: `Key="value"` pairs separated by blanks, `;` to
//     the end of the line a comment, `\n` `\t` `\\` `\"` escapes, keys and
//     values UTF-8. Where 7-Zip stops ("Config failed": its stub then
//     extracts nothing), `error` says why and `pairs` holds those before.
//
// Bounds: the block is at most what the stub reads (about its first MiB);
// its walk is linear in it. At most CONFIG_PAIRS pairs are kept in the
// facts (each value cut at VALUE_CHARS characters; all of it is in the
// text file); the rest are counted. The archive's caps are its reader's
// (MAX_ENTRIES, the load's archive and decode budgets, the file list's own
// caps). The block is text from the file: it is never markup, it reaches
// the view through textContent and the report through its facts.
//
// Writes nothing to findings itself but what SevenZRenderer.members says
// on the findings it is given; src/exe-contents.js writes the rest.
// Depends on inner-files.js and, at call time, SevenZRenderer.
// ════════════════════════════════════════════════════════════════════════════

const SevenZSfx = (() => {
  const CONFIG_PAIRS = 500;
  const VALUE_CHARS = 2000;
  const fmt = (n) => Number(n).toLocaleString('en-US');
  // What 7-Zip's installer stub runs once it has unpacked (SfxSetup.cpp):
  // ExecuteFile with ExecuteParameters when ExecuteFile is set, else
  // RunProgram. It finds a key as TextConfig's FindTextConfigItem does:
  // the first pair whose name is that key, byte for byte (case counts),
  // and an empty value is no value.

  const strict = (typeof TextDecoder !== 'undefined') ? new TextDecoder('utf-8', { fatal: true }) : null;
  const loose = (typeof TextDecoder !== 'undefined') ? new TextDecoder('utf-8', { fatal: false }) : null;
  // UTF-8 as 7-Zip converts it: invalid bytes stop its reader. The text,
  // and whether it was valid.
  function utf8(b) {
    if (!strict) return { s: String.fromCharCode.apply(null, Array.from(b.subarray(0, 65536))), ok: true };
    try { return { s: strict.decode(b), ok: true }; } catch (_) { return { s: loose.decode(b), ok: false }; } // loupe-allow:silent-catch — invalid UTF-8 is a finding (ok: false), said by the caller
  }

  // 7-Zip's TextConfig grammar (CPP/Common/TextConfig.cpp), over bytes.
  function parseConfig(t) {
    const len = t.length;
    const at = (i) => (i < len ? t[i] : 0);
    const delim = (c) => c === 0x20 || c === 0x0A || c === 0x0D || c === 0 || c === 0x09;
    const pairs = [];
    let pos = 0;
    // Blanks, and `;` to the end of its line. False at the end of the text.
    const skip = () => {
      for (; pos < len; pos++) {
        const c = t[pos];
        if (delim(c)) continue;
        if (c !== 0x3B) return true;
        while (pos < len && t[pos] !== 0x0A) pos++;
        if (pos >= len) return false;
      }
      return false;
    };
    const fail = (why) => ({ pairs, error: why + ' (at byte ' + fmt(pos) + ' of its text)' });
    const scratch = new Uint8Array(len + 2);
    for (;;) {
      if (!skip()) break;
      const k0 = pos;
      let k1 = pos;
      while (!delim(at(k1)) && at(k1) !== 0x3D) k1++;
      if (k1 === k0) return fail('"=" where a name is due');
      const key = utf8(t.subarray(k0, k1));
      if (!key.ok) return fail('a name that is not valid UTF-8');
      pos = k1;
      if (!skip()) return fail('the text ends after the name ' + JSON.stringify(key.s.slice(0, 64)));
      if (t[pos] !== 0x3D) return fail('no "=" after the name ' + JSON.stringify(key.s.slice(0, 64)));
      pos++;
      if (!skip()) return fail('the text ends after "="');
      if (t[pos] !== 0x22) return fail('a value that does not start with a double quote');
      pos++;
      let n = 0;
      for (;;) {
        if (pos >= len) return fail('a value with no closing double quote');
        let c = t[pos++];
        if (c === 0x22) break;
        if (c === 0x5C) {
          c = at(pos++);
          if (c === 0x6E) scratch[n++] = 0x0A;
          else if (c === 0x74) scratch[n++] = 0x09;
          else if (c === 0x5C || c === 0x22) scratch[n++] = c;
          else { scratch[n++] = 0x5C; scratch[n++] = c; }
        } else scratch[n++] = c;
      }
      const value = utf8(scratch.subarray(0, n));
      if (!value.ok) return fail('a value that is not valid UTF-8');
      pairs.push({ key: key.s, value: value.s, at: k0 });
    }
    return { pairs, error: null };
  }

  // The block's facts: where it is, whether 7-Zip's stub would read it,
  // its pairs (CONFIG_PAIRS of them), and what it runs.
  function configInfo(bytes, c) {
    if (!c || c.state === 'none') return { state: 'none' };
    if (c.state !== 'config') return { state: c.state, offset: c.offset, why: c.why || null };
    const text = bytes.subarray(c.textStart, c.textEnd);
    const p = parseConfig(text);
    const cut = (s) => (s.length > VALUE_CHARS ? s.slice(0, VALUE_CHARS) + '…' : s);
    const pairs = p.pairs.slice(0, CONFIG_PAIRS).map(x => ({ key: cut(x.key), value: cut(x.value), at: c.textStart + x.at }));
    // A block 7-Zip does not parse stops its stub ("Config failed"): it
    // shows and runs nothing (the facts say why).
    const first = (k) => { if (p.error) return null; const x = p.pairs.find(y => y.key === k); return x && x.value ? cut(x.value) : null; };
    const runs = [];
    if (first('ExecuteFile')) {
      runs.push(['ExecuteFile', first('ExecuteFile')]);
      if (first('ExecuteParameters')) runs.push(['ExecuteParameters', first('ExecuteParameters')]);
    } else if (first('RunProgram')) runs.push(['RunProgram', first('RunProgram')]);
    return {
      state: 'config', offset: c.offset, size: c.end - c.offset, textBytes: text.length, open: !!c.open,
      parsed: !p.error, error: p.error, count: p.pairs.length, more: Math.max(0, p.pairs.length - CONFIG_PAIRS), pairs, runs,
      title: first('Title'), prompt: first('BeginPrompt'), installPath: first('InstallPath'), directory: first('Directory'),
    };
  }

  // The dictionary an LZMA or LZMA2 coder declares, or 0.
  function dictOf(name, props) {
    if (typeof Lzma === 'undefined' || !props) return 0;
    if (name === 'LZMA') { const pr = Lzma.parseProps(props); return pr ? pr.dictSize : 0; }
    if (name === 'LZMA2' && props.length >= 1) { const d = Lzma.lzma2DictSize(props[0]); return d > 0 ? d : 0; }
    return 0;
  }
  const mib = (n) => (n / (1024 * 1024)).toFixed(0) + ' MiB';

  // Bytes [a, b) of the file, inside it; null when empty.
  const span = (a, b, size) => {
    const s = Math.max(0, a), e = Math.min(size, b);
    return Number.isFinite(s) && Number.isFinite(e) && e > s ? [s, e] : null;
  };

  // Bytes of [s, e) that no claim covers.
  function unreadIn(claims, s, e) {
    const r = claims.map(c => [Math.max(s, c.start), Math.min(e, c.end)]).filter(x => x[1] > x[0]).sort((a, b) => a[0] - b[0]);
    let n = 0, at = s;
    for (const [a, b] of r) { if (a > at) n += a - at; if (b > at) at = b; }
    return n + Math.max(0, e - at);
  }

  // What the 7z reader reads of an archive whose first byte is at `p` in
  // the file (bytes before `end`), for a reader that claims it (this
  // self-extractor's, an NSIS installer's that reads it in place):
  // `claim(start, end, label)` for each part. The start header, as much of
  // its next header as the file list was read from, what a compressed file
  // list's coders read of their packed streams, and of the folders its
  // files are read from, what their coders read: Copy and a filter as many
  // bytes as they give, their declared size (the rest of the pack is no
  // coder's); BCJ2 each input whole (a byte left stops it); LZMA, LZMA2,
  // BZip2 and Deflate their packed stream, which they must read to its end
  // by their declared size: the 7z reader says what one left, or gave past
  // that size, once it has read the folder to its end (sevenz-members.js).
  // A folder Loupe does not unpack (encrypted, a method it lacks): its
  // packed streams, which the wrapper says were not unpacked. A coder that
  // does not say claims nothing. Never the region a header gives: bytes no
  // coder reads are left to the program's listing.
  // Returns { methods, ends, wide, widest, wideFiles }.
  function archiveReads(parsed, p, end, claim) {
    const one = (a, b, label) => { const r = span(a, b, end); if (r) claim(r[0], r[1], label); };
    one(p, p + 32, 'the 7z archive\'s headers');
    if (Number.isFinite(parsed.headerStart) && Number.isFinite(parsed.listRead)) one(p + parsed.headerStart, p + parsed.headerStart + parsed.listRead, 'the 7z archive\'s headers');
    for (const [o, n] of Array.isArray(parsed.listPacks) ? parsed.listPacks : []) if (Number.isFinite(o) && Number.isFinite(n)) one(p + o, p + o + n, 'the 7z archive\'s headers');
    const layout = parsed.layout || { folders: [] };
    // The folders a file with data is read from.
    const read = new Set();
    for (const f of parsed.files || []) {
      const st = f && !f.isDir && f.stream !== undefined && layout.streams ? layout.streams[f.stream] : null;
      if (st && st.size > 0) read.add(st.folder);
    }
    const methods = new Set();
    // A pack claimed whole for a coder whose end only decoding finds.
    let ends = false;
    // Folders whose LZMA dictionary, and output, are past the window Loupe
    // keeps (DECODE_MAX_WINDOW): a file past that point may not unpack (it
    // says so when it is read).
    const maxWindow = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.DECODE_MAX_WINDOW) || 128 * 1024 * 1024;
    let wide = 0, widest = 0, wideFiles = 0;
    (layout.folders || []).forEach((fd, fi) => {
      let over = 0;
      (fd.coders || []).forEach((k, i) => {
        const name = typeof SevenZFolder !== 'undefined' ? SevenZFolder.methodName(k.id) : null;
        if (name) methods.add(name);
        const d = dictOf(name, k.props);
        const outSize = Array.isArray(fd.unpackSizes) ? fd.unpackSizes[i] : 0;
        if (d > maxWindow && !(outSize <= maxWindow)) over = Math.max(over, d);
      });
      if (over) { wide++; widest = Math.max(widest, over); wideFiles += fd.numStreams || 0; }
      if (!read.has(fi)) return;
      const readers = typeof SevenZFolder !== 'undefined' ? SevenZFolder.packReaders(fd) : [];
      (fd.packs || []).forEach(([o, n], k) => {
        if (typeof o !== 'number' || typeof n !== 'number') return;
        if (fd.stop) { one(p + o, p + o + n, 'the 7z archive\'s packed streams Loupe does not unpack'); return; }
        const r = readers[k];
        const reads = r ? r.reads : null;
        const used = reads === 'size' ? (r.outSize >= 0 ? Math.min(n, r.outSize) : n) : reads === 'all' || reads === 'end' ? n : 0;
        if (reads === 'end' && used > 0) ends = true;
        one(p + o, p + o + used, 'the 7z archive\'s packed streams');
      });
    });
    return { methods, ends, wide, widest, wideFiles };
  }

  function read(bytes, hit, ctx) {
    const c = ctx || {};
    const out = { info: { archive: null, config: null }, config: null, members: [], incomplete: [], claims: [], parsed: null };
    const size = bytes.length;
    const claim = (r, label) => { if (r) out.claims.push({ start: r[0], end: r[1], label }); };

    // The configuration block, when the stub reads one: facts and a file.
    const cfg = hit && hit.config;
    out.info.config = configInfo(bytes, cfg);
    if (cfg && cfg.state === 'config') {
      let end = cfg.end;
      // Its line end, the writer's.
      if (bytes[end] === 0x0D) end++;
      if (bytes[end] === 0x0A) end++;
      const s = cfg.offset, e = end;
      const entry = InnerFiles.entry('[7z SFX configuration].txt', e - s, () => bytes.slice(s, e));
      entry.kind = 'text';
      entry.at = s;
      out.config = entry;
      claim(span(s, e, size), 'the self-extractor\'s configuration block');
    }

    // The archive, from its signature, with the 7z reader.
    const p = hit && hit.payload ? hit.payload.offset : -1;
    if (!(p >= 0 && p < size) || typeof SevenZRenderer === 'undefined') return out;
    let r;
    try {
      r = SevenZRenderer.members(bytes.subarray(p), '[7z archive].7z', c.findings || null);
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      out.incomplete.push({ what: 'the 7z archive of the self-extractor could not be read', why: (e && e.message) || 'unreadable', severity: 'medium' });
      return out;
    }
    const parsed = r.parsed;
    out.parsed = parsed;
    out.members = r.entries;
    // What it read (`archiveReads`): never the region a header gives.
    const rd = archiveReads(parsed, p, size, (s0, e0, label) => claim([s0, e0], label));
    const layout = parsed.layout || { folders: [] };
    const { methods, ends, wide, widest, wideFiles } = rd;
    const maxWindow = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.DECODE_MAX_WINDOW) || 128 * 1024 * 1024;
    const stops = {};
    for (const e of r.entries) if (e && e.skip) stops[e.skip] = (stops[e.skip] || 0) + 1;
    const files = (parsed.files || []).filter(f => f && !f.isDir).length;
    out.info.archive = {
      offset: p, size: hit.payload.size, version: parsed.version ? parsed.version.major + '.' + parsed.version.minor : null,
      files, listed: r.entries.length, declared: Number.isFinite(parsed.filesDeclared) ? parsed.filesDeclared : null,
      folders: (layout.folders || []).length, methods: Array.from(methods),
      encodedHeader: !!parsed.encodedHeader, encrypted: !!parsed.hasEncryption,
      damage: parsed.headerDamage || null, damageKind: parsed.headerDamageKind || null, stopped: !!parsed.headerStopped,
      capped: !!parsed.entriesCapped, stops,
      wide: wide ? { folders: wide, files: wideFiles, dictionary: widest, window: maxWindow } : null,
      unread: unreadIn(out.claims, p, p + hit.payload.size),
      ends,
    };
    return out;
  }

  // How the wrapper says what was unpacked: 'yes' or 'partly', and why,
  // as known when it is written (before the contents scan reads the
  // files). `rows`: the "analysis incomplete" rows the reading of the
  // archive has already said on the program; where one says what was not
  // read, it is never 'yes'.
  function unpacked(info, rows) {
    const a = info && info.archive;
    if (!a) return null;
    const left = [];
    if (a.stopped || (a.damage && a.damageKind !== 'warning')) left.push('its file list did not read in full (' + a.damage + ')');
    if (a.capped) left.push('it lists ' + fmt(a.declared) + ' files, of which ' + fmt(a.files) + ' are read');
    for (const [k, n] of Object.entries(a.stops || {})) left.push(fmt(n) + ' file' + (n === 1 ? '' : 's') + ' not unpacked (' + k + ')');
    if (a.unread > 0) left.push(fmt(a.unread) + ' byte' + (a.unread === 1 ? '' : 's') + ' inside its archive that no coder reads (in a packed stream past where its data ends, a packed stream no file is read from, or around them) are not unpacked: they are left to the program\'s listing');
    if (a.wide) left.push((a.wide.folders === 1 ? 'one of its folders (' + fmt(a.wide.files) + ' files) declares a ' : fmt(a.wide.folders) + ' of its folders (' + fmt(a.wide.files) + ' files) declare a ') + mib(a.wide.dictionary) + ' dictionary, past the ' + mib(a.wide.window) + ' window Loupe keeps: a file past that point in them does not unpack, and says so when it is read');
    const cfg = info.config || {};
    const said = cfg.state === 'config' ? '; its configuration block is a file inside it, and its facts' : cfg.state === 'refused' ? '; its configuration block is one 7-Zip\'s stub refuses (' + cfg.why + ')' : '';
    const files = a.listed === 0 ? 'no file of its archive was listed' : a.listed === 1 ? 'the one file of its archive is a file inside it' : 'the ' + fmt(a.listed) + ' files of its archive are files inside it';
    if (!left.length && Array.isArray(rows) && rows.length) left.push('its reader says: ' + rows.slice(0, 3).join('; ') + (rows.length > 3 ? '; and ' + fmt(rows.length - 3) + ' more' : ''));
    const base = 'read by the 7z self-extractor reader: ' + files + said;
    if (a.listed === 0 && left.length) return { unpacked: 'no', why: base + '; ' + left.join('; ') };
    if (left.length) return { unpacked: 'partly', why: base + '; ' + left.join('; ') };
    // What a 'yes' knows: whether a compressed stream ends where the
    // archive says is found when the contents scan reads it to its end.
    return { unpacked: 'yes', why: base + (a.ends ? '; a compressed stream that does not end where the archive says (bytes left in its packed stream, or data past its declared size) is said when the contents scan reads it to its end' : '') };
  }

  return Object.freeze({ read, parseConfig, unpacked, archiveReads, CONFIG_PAIRS, VALUE_CHARS });
})();

if (typeof window !== 'undefined') window.SevenZSfx = SevenZSfx;
