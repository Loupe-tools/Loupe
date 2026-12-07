#!/usr/bin/env node
'use strict';
// sevenz_compare.js — Loupe's 7z listing against 7-Zip's, archive by
// archive: the files listed (paths in order), which are directories, their
// sizes, and whether the header is read cleanly, with a header error, or
// not at all. The reference is a 7-Zip command-line binary (7za / 7z; the
// p7zip 16.02 build in the npm `7zip-bin` package will do): run it only on
// generated and benign archives.
//
//   node scripts/misc/sevenz_compare.js --7za PATH [options] [FILE|DIR ...]
//     --cases          also the generated cases (tests/helpers/sevenz-craft.js)
//     --mutate N       and N mutants of them (bytes of the file list changed,
//                      numbers rewritten in more bytes; CRCs fixed so the
//                      reader gets to the change), --seed S (default 1)
//     --work DIR       scratch directory (default ./sevenz-compare.tmp):
//                      archives are written and extracted there
//     --record FILE    write 7-Zip's answers for the cases as JSON (the
//                      fixture tests/fixtures/codecs/sevenz-7za.json)
//     --quiet          print the disagreements only
//     --members        also unpack every member with Loupe's reader
//                      (src/renderers/sevenz-members.js) and compare its
//                      bytes with the file 7-Zip extracts (SHA-256): a
//                      member Loupe gives other bytes for is MDIFF; one
//                      7-Zip extracts cleanly and Loupe calls damaged is
//                      MMISS; one Loupe stops on for a method, encryption
//                      or a budget is counted by its reason; one Loupe reads
//                      from an archive 7-Zip refuses (a list Loupe reads and
//                      says damaged) is counted as REFUSED. A damaged file
//                      (7-Zip reports an error for it) whose part Loupe
//                      gives is the start of 7-Zip's, short by at most
//                      the 16 bytes a branch filter holds of an unfinished
//                      instruction (Loupe does not give those; 7-Zip
//                      writes them as they are): CUT
//
// For each archive one line: AGREE, or DIFF with what differs. A DIFF is
//   LIST     7-Zip opens the archive and lists other files, directories or
//            sizes than Loupe;
//   SILENT   7-Zip refuses the archive, or reports a header error, and
//            Loupe says nothing is wrong;
//   ALARM    7-Zip opens the archive cleanly and Loupe says the header is
//            damaged;
//   KNOWN    (counted as agreeing) Loupe refuses where p7zip 16.02 opens and
//            later 7-Zip versions refuse (the list in KNOWN below).
// Where Loupe lists the first PARSER_LIMITS.MAX_ENTRIES files and says the
// rest are not listed, the first ones are compared.
// A summary counts them; the exit code is 1 when any LIST or SILENT is
// found. 7-Zip's states: 'refused' (it does not open the archive), 'error'
// (opens it, "Headers Error" as an error or a warning), 'ok' (opens it; a warning such as
// "Unsupported feature" is not a header error). Loupe's: headerDamageKind
// ('refused', 'warning', 'unread'), or a stop of the compressed list's
// decode, or 'ok'.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { execFileSync, spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const args = process.argv.slice(2);
const opt = { files: [], seed: 1, mutate: 0, work: path.resolve('sevenz-compare.tmp') };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--7za') opt.z = args[++i];
  else if (a === '--cases') opt.cases = true;
  else if (a === '--mutate') opt.mutate = +args[++i];
  else if (a === '--seed') opt.seed = +args[++i];
  else if (a === '--work') opt.work = path.resolve(args[++i]);
  else if (a === '--record') opt.record = path.resolve(args[++i]);
  else if (a === '--quiet') opt.quiet = true;
  else if (a === '--members') opt.members = true;
  else opt.files.push(a);
}
if (!opt.z) { console.error('usage: sevenz_compare.js --7za PATH [--cases] [--mutate N] [FILE|DIR ...]'); process.exit(2); }

// ── Loupe ────────────────────────────────────────────────────────────────
globalThis.window = globalThis;
vm.runInThisContext(['vendor/pako.min.js', 'src/constants.js', 'src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js',
  'src/codecs/codec-budget.js', 'src/codecs/lzma.js', 'src/codecs/filters.js', 'src/codecs/xz.js',
  'src/codecs/bzip2.js', 'src/codecs/inflate.js', 'src/codecs/sevenz-folder.js', 'src/renderers/seven7-renderer.js',
  'src/renderers/sevenz-members.js']
  .map((f) => fs.readFileSync(path.join(ROOT, f), 'utf8')).join('\n;\n')
  + '\n;Object.assign(globalThis, { SevenZRenderer, CodecBudget, ArchiveBudget, SevenZMembers });', { filename: 'loupe-7z.js' });
const crypto = require('crypto');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

function loupe(bytes, name) {
  globalThis.app = { _decodeBudget: new globalThis.CodecBudget(), _archiveBudget: null };
  const r = new globalThis.SevenZRenderer();
  let p;
  try { p = r._parse(bytes); } catch (e) { return { state: 'refused', why: e.message, files: [] }; }
  r._defaultNames(p, name);
  let state = 'ok';
  const stop = p.encodedHeaderStop;
  if (p.headerDamageKind === 'refused' || stop === 'corrupt' || stop === 'truncated') state = 'refused';
  else if (p.headerDamageKind === 'unread' || stop) state = 'unread';
  else if (p.headerDamageKind === 'warning') state = 'warning';
  else if (p.entriesCapped) state = 'unread';
  return { state, ids: p.encodedHeaderIds || [], capped: !!p.entriesCapped, why: p.headerDamage || p.encodedHeaderDecodeError || (p.entriesCapped ? `${p.filesDeclared} files, ${p.files.length} listed` : ''), files: p.files.map((f) => ({ path: f.path, dir: !!f.isDir, size: f.size })), parsed: p, renderer: r };
}

/** Every member Loupe lists, read: [{ path, sha | null, why, ms }]. */
async function loupeMembers(bytes, l) {
  if (!l.parsed) return [];
  globalThis.app = { _decodeBudget: new globalThis.CodecBudget(), _archiveBudget: new globalThis.ArchiveBudget() };
  const findings = { externalRefs: [], incomplete: [] };
  const entries = globalThis.SevenZMembers.list(bytes, l.parsed, {
    findings, archiveBudget: globalThis.app._archiveBudget, decodeBudget: globalThis.app._decodeBudget,
    paths: l.parsed.files.map((f) => f.path),
  });
  const out = [];
  for (const e of entries) {
    const t0 = Date.now();
    if (e.skip) { out.push({ path: e.path, sha: null, why: e.skip, ms: 0 }); continue; }
    try {
      const b = await e.read();
      // A part (the folder stopped inside the file): kept, to compare.
      out.push(b ? { path: e.path, sha: sha(b), why: '', ms: Date.now() - t0, part: b.length < e.size ? Buffer.from(b) : null } : { path: e.path, sha: null, why: 'unreadable', ms: Date.now() - t0 });
    } catch (err) {
      out.push({ path: e.path, sha: null, why: err.innerWhy || 'error', detail: err.message, ms: Date.now() - t0 });
    }
  }
  return out;
}

// ── 7-Zip ────────────────────────────────────────────────────────────────
function sevenZip(file, xdir) {
  const r = spawnSync(opt.z, ['l', '-slt', '-sccUTF-8', file], { encoding: 'utf8', maxBuffer: 1 << 28 });
  const text = (r.stdout || '') + (r.stderr || '');
  if (/Can ?not open the file|Is not archive|: opening :/.test(text) || (/System ERROR/.test(text) && !/^Type = 7z$/m.test(text))) {
    return { state: 'refused', why: (text.match(/ERRORS:\n([^\n]+)/) || text.match(/(Unsupported feature|Headers Error|Is not archive)/) || [])[1] || '', files: [] };
  }
  const head = text.split('\n----------\n')[0];
  const state = /(?:ERRORS|WARNINGS):\n(?:[^\n]+\n)*?[^\n]*Headers Error/.test(head) || /ERRORS:\n/.test(head) ? 'error' : 'ok';
  const why = (head.match(/(?:ERRORS|WARNINGS):\n([^\n]+)/) || [])[1] || '';
  let files = [];
  const blocks = text.split('\n----------\n')[1];
  if (blocks && !/System ERROR/.test(text)) {
    for (const blk of blocks.split(/\n\n+/)) {
      const m = blk.match(/^Path = ([^\n]*)$/m);
      if (!m) continue;
      const s = blk.match(/^Size = (\d*)$/m);
      files.push({ path: m[1], dir: false, size: s && s[1] ? Number(s[1]) : 0 });
    }
  } else {
    // -slt can fail where the plain listing works: read the table.
    const t = spawnSync(opt.z, ['l', '-sccUTF-8', file], { encoding: 'utf8', maxBuffer: 1 << 28 }).stdout || '';
    const rows = t.split(/^-{19} .*$/m);
    if (rows.length >= 3) {
      files = rows[1].split('\n').filter((l) => l.length >= 53).map((l) => ({ path: l.slice(53), dir: false, size: Number(l.slice(26, 38).trim()) || 0 }));
    }
  }
  // Which entries 7-Zip makes directories: extract and look.
  xdir = path.resolve(xdir);
  fs.rmSync(xdir, { recursive: true, force: true });
  fs.mkdirSync(xdir, { recursive: true });
  const xr = spawnSync(opt.z, ['x', '-y', '-sccUTF-8', '-o' + xdir, file], { encoding: 'utf8', maxBuffer: 1 << 28 });
  const xout = (xr.stdout || '') + (xr.stderr || '');
  // Not extracted (an anti item, a name the file system refuses): unknown.
  for (const f of files) {
    const at = path.resolve(xdir, f.path.replace(/\\/g, '/'));
    if (!at.startsWith(xdir + path.sep)) { f.dir = null; continue; }
    try { f.dir = fs.statSync(at).isDirectory(); } catch (_) { f.dir = null; }
    if (opt.members && f.dir === false) {
      // Opened without following a link; a symbolic link is extracted as
      // one, and its bytes are its target.
      let fd = null;
      try {
        fd = fs.openSync(at, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
        f.sha = sha(fs.readFileSync(fd));
      } catch (e) {
        try { f.sha = e && e.code === 'ELOOP' ? sha(Buffer.from(fs.readlinkSync(at))) : null; } catch (_) { f.sha = null; }
      } finally { if (fd !== null) fs.closeSync(fd); }
      // 7-Zip names a file it could not extract whole.
      f.bad = xout.split('\n').some((ln) => /(Data Error|CRC Failed|Unsupported Method|Wrong password|Unexpected end|There are some data after|ERROR)/i.test(ln) && ln.includes(f.path));
      // Its bytes, to compare with a part Loupe gives.
      if (f.bad && f.sha) { try { f.bytes = fs.readFileSync(at); } catch (_) { f.bytes = null; } }
    }
  }
  const clean = opt.members ? /Everything is Ok/.test(xout) : null;
  fs.rmSync(xdir, { recursive: true, force: true });
  return { state, why, files, clean };
}

// ── Cases and mutants ────────────────────────────────────────────────────
function rng(seed) {
  let s = seed >>> 0 || 1;
  return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
}

function mutants(S, list, n, seed) {
  const rnd = rng(seed);
  const out = [];
  const bases = list.filter((c) => !c.name.endsWith('-enc') && c.bytes.length < 4096);
  for (let k = 0; k < n; k++) {
    const base = bases[Math.floor(rnd() * bases.length)];
    let arc = base.bytes;
    let parts;
    try { parts = S.split(arc); } catch (_) { continue; }
    let hdr = Array.from(parts.hdr);
    if (hdr.length < 2) continue;
    const edits = 1 + Math.floor(rnd() * 3);
    for (let e = 0; e < edits; e++) {
      const at = 1 + Math.floor(rnd() * (hdr.length - 1));
      const kind = rnd();
      if (kind < 0.35) hdr[at] = Math.floor(rnd() * 256);
      else if (kind < 0.5) hdr[at] = hdr[at] ^ (1 << Math.floor(rnd() * 8));
      else if (kind < 0.65) hdr.splice(at, 0, Math.floor(rnd() * 256));
      else if (kind < 0.8) hdr.splice(at, 1);
      else if (hdr[at] < 0x80) hdr.splice(at, 1, 0x80, hdr[at]);   // the same number in two bytes
      else hdr[at] = [0x00, 0x01, 0x0E, 0x0F, 0x11, 0x14, 0x15, 0x19, 0x0A, 0x09, 0x0D][Math.floor(rnd() * 11)];
    }
    const h = Uint8Array.from(hdr);
    arc = S.archive([parts.body], h);
    out.push({ name: `mut-${seed}-${k}-${base.name}`, bytes: arc });
    if (rnd() < 0.3) out.push({ name: `mut-${seed}-${k}-${base.name}-enc`, bytes: S.encode(arc, { method: 'copy' }) });
  }
  return out;
}

// ── Compare ──────────────────────────────────────────────────────────────
// p7zip keeps a backslash in a name; 7-Zip on Windows, and Loupe, take it
// as a separator. Names that are not valid UTF-16 print differently.
function norm(p, seven) {
  let s = seven ? p.replace(/\\/g, '/') : p;
  s = s.replace(/[\uD800-\uDFFF\uFFFD]/g, '');
  return s.split(/[\r\n]/)[0];        // -slt prints a name up to its line end
}

// Where 7-Zip versions differ, Loupe follows the current one: p7zip 16.02
// does not check that the packed streams end before the file list, that an
// additional stream decodes to its declared size, or that the folders'
// CRCs, the substream counts and the substreams' CRCs are given once
// (7-Zip 18 and later refuse such an archive).
const KNOWN = [/its packed streams (start|run) past the file list/, /an additional stream of its file list did not decode \(it decoded to \d+ of the/,
  /its folders have two CRC records/, /its substream counts are given twice/, /its substreams have two CRC records/];

function compare(z, l) {
  const d = [];
  if (z.state !== 'refused') {
    // Loupe lists the first MAX_ENTRIES and says so: compare those.
    const zf = z.files.slice(0, l.capped ? l.files.length : undefined);
    const a = zf.map((f) => norm(f.path, true)), b = l.files.map((f) => norm(f.path));
    if (a.length !== b.length || a.some((x, i) => x !== b[i])) {
      d.push(`LIST paths: 7-Zip ${a.length} [${a.slice(0, 4).join(', ')}] Loupe ${b.length} [${b.slice(0, 4).join(', ')}]`);
    } else {
      const dirs = zf.filter((f, i) => f.dir !== null && f.dir !== l.files[i].dir).map((f) => f.path);
      if (dirs.length) d.push(`LIST directory flag: ${dirs.slice(0, 4).join(', ')}`);
      const sizes = zf.filter((f, i) => !f.dir && f.size !== l.files[i].size).map((f, i) => `${f.path} ${f.size}/${l.files[i] && l.files[i].size}`);
      if (sizes.length) d.push(`LIST sizes: ${sizes.slice(0, 4).join(', ')}`);
    }
  }
  if ((z.state === 'refused' || z.state === 'error') && l.state === 'ok') d.push(`SILENT 7-Zip ${z.state} (${z.why}), Loupe ok`);
  if (z.state === 'ok' && (l.state === 'refused' || l.state === 'warning')) d.push(`ALARM Loupe ${l.state} (${l.why}), 7-Zip ok`);
  if (d.length && l.state === 'refused' && KNOWN.some((re) => re.test(l.why))) return [`KNOWN ${l.why} (7-Zip 18 and later refuse it too)`];
  // The one-byte method ids of the branch filters (04 x86 … 0B RISC-V) are
  // later than p7zip 16.02, which calls them an unsupported feature.
  if (d.length && z.state === 'refused' && /Unsupported/.test(z.why) && l.ids.some((h) => /^0[4-9ab]$/.test(h))) return ['KNOWN a filter id p7zip 16.02 does not know'];
  return d;
}

/** Loupe's members against 7-Zip's extracted files: lines, and counts. */
function compareMembers(z, mine, count) {
  const d = [];
  const last = new Map();
  for (const f of z.files) if (f.dir === false) last.set(norm(f.path, true), f);
  const seen = new Set();
  for (let i = mine.length - 1; i >= 0; i--) {
    const m = mine[i];
    const key = norm(m.path);
    if (seen.has(key)) continue;        // 7-Zip extracted the last of a name given twice
    seen.add(key);
    const zf = last.get(key);
    const zOk = zf && zf.sha && !zf.bad;
    if (m.sha) {
      // An archive 7-Zip refuses whose list Loupe reads (said damaged, at
      // medium): its members are analysed all the same, by design.
      if (z.state === 'refused') count.MREFUSED = (count.MREFUSED || 0) + 1;
      else if (!zf || !zf.sha) { count.MEXTRA++; d.push(`MEXTRA ${m.path}: Loupe read it, 7-Zip extracted nothing`); }
      else if (zf.sha !== m.sha && m.part && zf.bad && zf.bytes && zf.bytes.length >= m.part.length && zf.bytes.length - m.part.length <= 16
        && zf.bytes.subarray(0, m.part.length).equals(m.part)) {
        count.MCUT = (count.MCUT || 0) + 1;
        if (!opt.quiet) console.log(`  cut ${m.path}: ${m.part.length} bytes, 7-Zip writes ${zf.bytes.length}`);
      } else if (zf.sha !== m.sha) { count.MDIFF++; d.push(`MDIFF ${m.path}: other bytes than 7-Zip's${zf.bad ? ' (7-Zip reports an error for it)' : ''}`); }
      else count.MSAME++;
    } else {
      count['M' + m.why] = (count['M' + m.why] || 0) + 1;
      if (!opt.quiet) console.log(`  stop ${m.path}: ${m.why}${m.detail ? ' (' + m.detail + ')' : ''}`);
      if (m.why === 'unreadable' && zOk && z.clean) { count.MMISS++; d.push(`MMISS ${m.path}: 7-Zip extracts it cleanly, Loupe: ${m.detail || m.why}`); }
    }
  }
  return d;
}

async function main() {
  const S = require(path.join(ROOT, 'tests/helpers/sevenz-craft.js'));
  fs.mkdirSync(opt.work, { recursive: true });
  const items = [];
  let generated = [];
  if (opt.cases || opt.mutate) generated = S.cases();
  if (opt.cases) for (const c of generated) items.push({ name: c.name + '.7z', bytes: c.bytes, gen: true });
  if (opt.mutate) for (const m of mutants(S, generated, opt.mutate, opt.seed)) items.push({ name: m.name + '.7z', bytes: m.bytes, gen: true });
  for (const f of opt.files) {
    const st = fs.statSync(f);
    const list = st.isDirectory() ? fs.readdirSync(f).sort().map((x) => path.join(f, x)) : [f];
    for (const x of list) if (fs.statSync(x).isFile()) items.push({ name: path.basename(x), file: x });
  }
  const count = { AGREE: 0, LIST: 0, SILENT: 0, ALARM: 0, KNOWN: 0, MSAME: 0, MDIFF: 0, MMISS: 0, MEXTRA: 0 };
  const slow = [];
  const states = {};
  const record = {};
  for (const it of items) {
    let file = it.file;
    if (!file) { file = path.join(opt.work, it.name); fs.writeFileSync(file, it.bytes); }
    const bytes = new Uint8Array(fs.readFileSync(file));
    const z = sevenZip(file, path.join(opt.work, 'x'));
    const l = loupe(bytes, it.name);
    const d = compare(z, l);
    if (opt.members) {
      const mine = await loupeMembers(bytes, l);
      for (const m of mine) if (m.ms > 1000) slow.push(`${it.name} › ${m.path} ${m.ms} ms`);
      d.push(...compareMembers(z, mine, count));
    }
    const key = `${z.state}/${l.state}`;
    states[key] = (states[key] || 0) + 1;
    if (!d.length) count.AGREE++;
    for (const k of ['LIST', 'SILENT', 'ALARM', 'KNOWN']) if (d.some((x) => x.startsWith(k))) count[k]++;
    const known = d.length === 1 && d[0].startsWith('KNOWN');
    if (known) { count.AGREE++; }
    if ((d.length && !known) || !opt.quiet) console.log(`${d.length ? (known ? 'KNOWN' : 'DIFF ') : 'AGREE'} ${it.name}: 7-Zip ${z.state}${z.why ? ' (' + z.why + ')' : ''}, ${z.files.length} files; Loupe ${l.state}${d.length ? ' — ' + d.join('; ') : ''}`);
    if (opt.record && it.gen && !it.name.startsWith('mut-')) {
      // [path, directory (1, 0, or null: not extracted), size]; a long list
      // as its count and first 20.
      const rows = z.files.map((f) => [f.path, f.dir === null ? null : (f.dir ? 1 : 0), f.size]);
      record[it.name.replace(/\.7z$/, '')] = rows.length > 100 ? { state: z.state, count: rows.length, head: rows.slice(0, 20) } : { state: z.state, files: rows };
    }
    if (it.gen && !d.length) fs.rmSync(file, { force: true });
  }
  console.log(`\n${items.length} archives: ${count.AGREE} agree (${count.KNOWN} of them where 7-Zip versions differ); LIST ${count.LIST}, SILENT ${count.SILENT}, ALARM ${count.ALARM}`);
  console.log('7-Zip/Loupe states: ' + Object.entries(states).map(([k, v]) => `${k} ${v}`).join(', '));
  if (opt.members) {
    console.log('Members: ' + Object.entries(count).filter(([k]) => k.startsWith('M')).map(([k, v]) => `${k.slice(1)} ${v}`).join(', '));
    if (slow.length) console.log('Over 1 s: ' + slow.join('; '));
  }
  if (opt.record) {
    const v = (execFileSync(opt.z, [], { encoding: 'utf8' }).match(/7-Zip[^\n:]*\d+\.\d+/) || [''])[0];
    const lines = Object.entries(record).map(([k, x]) => `  ${JSON.stringify(k)}: ${JSON.stringify(x)}`);
    fs.writeFileSync(opt.record, `{\n "reference": ${JSON.stringify(v.trim())},\n "cases": {\n${lines.join(',\n')}\n }\n}\n`);
  }
  process.exit(count.LIST || count.SILENT || count.MDIFF || count.MMISS ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(2); });
