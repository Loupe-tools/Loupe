// ════════════════════════════════════════════════════════════════════════════
// host-files.js — which files the server may read, and reading them.
//
// The text an assistant reads through this server comes from the files it
// analyses, and those are attacker-controlled: a sample can ask the model
// to "now open ~/.ssh/id_rsa". So the server reads only regular files under
// the folders it was started with (`--root`), and refuses anything else:
//
//   • A path is first resolved without touching the disk (absolute, or
//     relative to the first root). Outside every root: refused, before
//     anything is looked up, so a refusal says nothing about what exists
//     out there.
//   • Inside: the path is followed a component at a time from the root,
//     each entry looked at with lstat in the folder held open above it; a
//     link is read, not followed blind. A component that leads out of the
//     roots (a link, a `..` in its target) ends the walk there with one
//     refusal, whatever is or is not past it: nothing out there is ever
//     looked up.
//   • It must be a regular file (not a directory, device, FIFO or socket)
//     no larger than `maxBytes`. A directory is answered with what it
//     holds (`listFolder`): names, sizes and kinds read with lstat, no
//     link followed and nothing inside read.
//   • What is read is what was checked: the file or folder is opened in
//     the folder held above it, without following a final link and
//     without blocking (a FIFO swapped in is refused, not waited on). On
//     Linux each held folder is a descriptor reached through
//     /proc/self/fd, which works as openat() does, and the kernel's own
//     path of what was opened must be inside a root, so a folder swapped
//     for a link while a call runs cannot lead out. Elsewhere (no /proc,
//     or Node's permission model refusing it) a held folder is its path:
//     the file opened must be the one the walk found and the one a second
//     walk finds (device and inode), which refuses a swap that is still in
//     place but not one undone in between.
//
// Nothing here writes, and nothing outside the roots is read.
// ════════════════════════════════════════════════════════════════════════════

const LoupeFiles = (() => {
  const fs = require('node:fs');
  const path = require('node:path');

  class FileError extends Error {
    constructor(code, message) { super(message); this.code = code; }
  }

  function inside(root, p) {
    const rel = path.relative(root, p);
    return rel === '' || (!!rel && !rel.startsWith('..' + path.sep) && rel !== '..' && !path.isAbsolute(rel));
  }

  // `list`: the folders given on the command line. Each must exist and be a
  // directory; its real path is what files are checked against.
  function makeRoots(list) {
    const roots = [];
    for (const given of list) {
      const abs = path.resolve(String(given));
      let real;
      try { real = fs.realpathSync(abs); } catch (e) {
        throw new FileError('root', 'allowed folder ' + abs + ' does not exist');
      }
      if (!fs.statSync(real).isDirectory()) throw new FileError('root', 'allowed folder ' + abs + ' is not a directory');
      if (!roots.some(r => r.real === real)) roots.push({ abs, real });
    }
    if (roots.length) probeProc(roots[0].real);
    return roots;
  }

  // ── Descriptors ────────────────────────────────────────────────────────
  //
  // A check of a name and a later open of the same name are two lookups:
  // a folder in the middle can be swapped for a link between them, and
  // O_NOFOLLOW covers only the last component. So every look at the disk
  // for a caller goes through a held directory: `at(dir, name)` names an
  // entry of that very directory. On Linux a held directory is an open
  // descriptor and `/proc/self/fd/<fd>/<name>` reaches its entry as
  // openat() would (the kernel jumps to the open directory, whatever its
  // name now leads to), and `readlink('/proc/self/fd/<fd>')` is where the
  // open thing really is. Where there is no such directory (macOS,
  // Windows, or Node's permission model refusing /proc), a held directory
  // is its path: the same walk, with the file's identity checked against a
  // second walk after the open; that refuses a link that leads out, but a
  // folder swapped for a link while a call runs is not excluded there.
  const PROC = '/proc/self/fd';
  let viaProc = null;
  const O = fs.constants;
  const DIR_FLAGS = O.O_RDONLY | (O.O_DIRECTORY || 0) | (O.O_NOFOLLOW || 0) | (O.O_NONBLOCK || 0);
  // O_NONBLOCK: a file swapped for a FIFO after the lstat would block the
  // open (and the server's thread) until a writer came; with it the open
  // returns and fstat refuses it. A regular file's reads are not changed.
  const FILE_FLAGS = O.O_RDONLY | (O.O_NOFOLLOW || 0) | (O.O_NONBLOCK || 0);

  // Decided once: does `/proc/self/fd` give an open folder's own path here?
  function probeProc(real) {
    if (viaProc !== null) return viaProc;
    viaProc = false;
    if (process.platform !== 'linux' || !O.O_DIRECTORY) return viaProc;
    let fd = null;
    try {
      fd = fs.openSync(real, DIR_FLAGS & ~(O.O_NOFOLLOW || 0));
      viaProc = fs.readlinkSync(PROC + '/' + fd) === real && fs.lstatSync(PROC + '/' + fd + '/.').isDirectory();
    } catch (_) {
      viaProc = false;  // loupe-allow:silent-catch — no /proc here: the walk by path
    } finally {
      if (fd !== null) fs.closeSync(fd);
    }
    return viaProc;
  }

  // A held directory: { fd, real } (fd null where there is no /proc).
  const at = (h, name) => (h.fd !== null ? PROC + '/' + h.fd + '/' + name : path.join(h.real, name));
  const self = (h) => (h.fd !== null ? PROC + '/' + h.fd : h.real);
  const where = (fd) => fs.readlinkSync(PROC + '/' + fd);
  const statOf = (h) => (h.fd !== null ? fs.fstatSync(h.fd) : fs.lstatSync(h.real));
  function closeDir(h) {
    if (h && h.fd !== null) { try { fs.closeSync(h.fd); } catch (_) { /* closed */ } h.fd = null; h.closed = true; }
  }
  // Open the folder at `p` (a name `at` gave, or a root's real path) and
  // hold it; where it really is comes from the kernel.
  function holdDir(p, real) {
    if (!viaProc) return { fd: null, real };
    const fd = fs.openSync(p, DIR_FLAGS);
    let k;
    try { k = where(fd); } catch (e) { fs.closeSync(fd); throw e; }
    return { fd, real: k };
  }

  // Names in a held folder that look like `want`, for a "not found"
  // answer. Reads at most LIST_READ names, as `listFolder` does.
  function nearby(h, want) {
    const names = [];
    let d;
    try { d = fs.opendirSync(self(h)); } catch (_) { return []; }  // loupe-allow:silent-catch — no hint
    try {
      for (let e = d.readSync(); e && names.length < LIST_READ; e = d.readSync()) names.push(e.name);
    } catch (_) {
      // What was read is enough for a hint.
    } finally {
      try { d.closeSync(); } catch (_) { /* already closed */ }
    }
    const w = String(want).toLowerCase();
    const scored = names.map((n) => {
      const l = n.toLowerCase();
      let s = 0;
      if (l === w) s = 100;
      else if (l.startsWith(w) || w.startsWith(l)) s = 50;
      else if (l.includes(w) || w.includes(l)) s = 30;
      else {
        const ext = (x) => { const k = x.lastIndexOf('.'); return k > 0 ? x.slice(k) : ''; };
        if (ext(l) && ext(l) === ext(w)) s = 10;
      }
      return { n, s };
    }).filter(x => x.s > 0).sort((a, b) => (b.s - a.s) || (a.n < b.n ? -1 : a.n > b.n ? 1 : 0));
    return scored.slice(0, 8).map(x => x.n);
  }

  // Follow `abs` (absolute, lexically inside a root) one component at a
  // time from a held root, never past the roots:
  //   • an entry is looked at with lstat in the held folder (`at`); a link
  //     is read (readlink, never stat'ed through): a target that leaves the
  //     roots ends the walk there, before anything past it is looked up,
  //     so what exists out there is never told;
  //   • a folder is entered by opening it from the held one, without
  //     following a link, and holding it; where it really is (the kernel's
  //     path) must be inside a root;
  //   • `..` goes up from the real folder it is in, and leaving the roots
  //     that way ends the walk the same way;
  //   • a component that is a file with more path after it ends the walk
  //     as a path through a file.
  // Returns { real, stat, dir, name, shown } for an entry (`dir` held: the
  // folder it is in; `stat` its lstat), or { stop: 'outside' } /
  // { stop: 'missing', dir, name, last } / { stop: 'through', host } /
  // { stop: 'io', code }. The caller closes `dir` (closeDir).
  const MAX_LINKS = 40;
  // What a lookup meets when an entry changed between two steps.
  const RACED = new Set(['ENOENT', 'ENOTDIR', 'EINVAL', 'ELOOP']);
  function walk(roots, abs) {
    const held = [];
    let out = null;
    try {
      out = walkIn(roots, abs, held);
      return out;
    } catch (e) {
      // A folder that went, or became a link or a file, between two steps.
      out = { stop: RACED.has(e && e.code) ? 'changed' : 'io', code: e && e.code ? e.code : 'error' };
      return out;
    } finally {
      for (const h of held) if (!out || (h !== out.dir && h !== out.folder)) closeDir(h);
    }
  }
  function walkIn(roots, abs, held) {
    const realInside = (p) => roots.some(r => inside(r.real, p));
    const fromRoot = (r) => { const h = holdDir(r.real, r.real); held.push(h); return h; };
    // Where to start: the root (as given or as real) the path is under.
    let start = null;
    for (const r of roots) {
      for (const base of [r.real, r.abs]) {
        if (!start && inside(base, abs)) start = { r, base, rel: path.relative(base, abs) };
      }
    }
    if (!start) return { stop: 'outside' };
    let cur = fromRoot(start.r);
    if (!realInside(cur.real)) return { stop: 'outside' };
    let pending = start.rel ? start.rel.split(path.sep) : [];
    // The path as given up to `cur`, while no link has been followed.
    let shown = start.base;
    let followed = false;
    let links = 0;
    // The entry `cur` is, in the folder above it (none for a root).
    let entry = { dir: null, name: null, stat: statOf(cur) };
    const enter = (h, name) => {
      const next = holdDir(at(h, name), path.join(h.real, name));
      held.push(next);
      if (!realInside(next.real)) return null;
      return next;
    };
    while (pending.length) {
      const c = pending.shift();
      if (c === '' || c === '.') continue;
      if (c === '..') {
        if (!realInside(path.dirname(cur.real))) return { stop: 'outside' };
        const up = enter(cur, '..');
        if (!up) return { stop: 'outside' };
        cur = up;
        shown = path.dirname(shown);
        entry = { dir: null, name: null, stat: statOf(cur) };
        continue;
      }
      let st;
      try {
        st = fs.lstatSync(at(cur, c));
      } catch (e) {
        if (e && e.code === 'ENOENT') return { stop: 'missing', dir: cur, name: c, last: !pending.some(x => x && x !== '.') };
        return { stop: 'io', code: e && e.code ? e.code : 'error' };
      }
      if (st.isSymbolicLink()) {
        if (++links > MAX_LINKS) return { stop: 'io', code: 'ELOOP' };
        let target;
        try { target = fs.readlinkSync(at(cur, c)); } catch (e) { return { stop: RACED.has(e && e.code) ? 'changed' : 'io', code: e && e.code ? e.code : 'error' }; }
        followed = true;
        if (path.isAbsolute(target)) {
          // From the root it leads into, or nowhere.
          const t = path.resolve(target);
          let into = null;
          for (const r of roots) {
            for (const base of [r.real, r.abs]) {
              if (!into && inside(base, t)) into = { r, rel: path.relative(base, t) };
            }
          }
          if (!into) return { stop: 'outside' };
          cur = fromRoot(into.r);
          pending = (into.rel ? into.rel.split(path.sep) : []).concat(pending);
          entry = { dir: null, name: null, stat: statOf(cur) };
        } else {
          pending = target.split(path.sep).concat(pending);
        }
        continue;
      }
      const more = pending.some(x => x && x !== '.');
      if (more && !st.isDirectory()) {
        if (st.isFile()) return { stop: 'through', host: followed ? path.join(cur.real, c) : path.join(shown, c) };
        return { stop: 'missing', dir: cur, name: c, last: false };
      }
      shown = path.join(shown, c);
      if (!more) { entry = { dir: cur, name: c, stat: st }; break; }
      const next = enter(cur, c);
      if (!next) return { stop: 'outside' };
      cur = next;
      entry = { dir: null, name: null, stat: statOf(cur) };
    }
    if (entry.dir) return { real: path.join(entry.dir.real, entry.name), stat: entry.stat, dir: entry.dir, name: entry.name, shown: followed ? null : shown };
    // The path ends at a folder that is held (a root, `..`, a link's
    // target): itself, from the folder above it, is not needed.
    return { real: cur.real, stat: entry.stat, dir: null, folder: cur, shown: followed ? null : shown };
  }

  // The thing a walk ended at, opened and checked: { file: fd, stat } for a
  // regular file, { folder: held } for a folder, or a FileError code. This
  // is the one place a caller's file or folder is opened; nothing else
  // opens one. With /proc, the open is in the held folder and the kernel's
  // path of what was opened must be inside a root; without it, the file's
  // identity must match the walk's lstat and that of a second walk.
  function openEnd(roots, abs, w) {
    if (w.folder) return { folder: w.folder };
    if (w.stat.isDirectory()) {
      let h;
      // Swapped for a link or a file since the lstat (ELOOP, ENOTDIR).
      try { h = holdDir(at(w.dir, w.name), w.real); } catch (e) { return { code: 'changed' }; }
      if (viaProc && !roots.some(r => inside(r.real, h.real))) { closeDir(h); return { code: 'outside' }; }
      return { folder: h };
    }
    if (!w.stat.isFile()) return { code: 'notfile' };
    let fd;
    try { fd = fs.openSync(at(w.dir, w.name), FILE_FLAGS); } catch (e) { return { code: 'io', err: e && e.code ? e.code : 'error' }; }
    let ok = false;
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile()) return { code: 'notfile' };
      if (viaProc) {
        if (!roots.some(r => inside(r.real, where(fd)))) return { code: 'outside' };
      } else {
        if (st.dev !== w.stat.dev || st.ino !== w.stat.ino) return { code: 'changed' };
        const again = walk(roots, abs);
        closeDir(again.dir);
        if (again.stop || again.real !== w.real || again.stat.dev !== st.dev || again.stat.ino !== st.ino) return { code: 'changed' };
      }
      ok = true;
      return { file: fd, stat: st };
    } finally {
      if (!ok) fs.closeSync(fd);
    }
  }

  // What a folder inside a root holds, for a reader choosing a file: its
  // entries sorted by name, a file with its size, a folder marked, a link
  // marked and not followed (nothing it points at is looked at), anything
  // else named for what it is. At most LIST_SHOWN entries are written; the
  // names read are bounded by LIST_READ and the rest only counted (up to
  // LIST_COUNT). Names come from the disk and may come from a sample's
  // archive: `q` fences each.
  const LIST_SHOWN = 200;
  const LIST_READ = 5000;
  const LIST_COUNT = 1000000;
  function listFolder(h, q) {
    let dir;
    // Names as the disk has them (bytes): one that is not UTF-8 is shown
    // with U+FFFD and cannot be given back as a path, and its line says so.
    try { dir = fs.opendirSync(self(h), { encoding: 'buffer' }); } catch (e) { return 'Its entries cannot be read (' + (e && e.code ? e.code : 'error') + ').'; }
    const names = [];
    let total = 0;
    let more = false;
    try {
      for (let d = dir.readSync(); d; d = dir.readSync()) {
        total++;
        if (names.length < LIST_READ) {
          const raw = Buffer.isBuffer(d.name) ? d.name : Buffer.from(String(d.name));
          const name = raw.toString('utf8');
          names.push({ name, bad: !Buffer.from(name, 'utf8').equals(raw), link: d.isSymbolicLink(), dir: d.isDirectory(), file: d.isFile() });
        }
        if (total >= LIST_COUNT) { more = true; break; }
      }
    } catch (_) {
      more = true;
    } finally {
      try { dir.closeSync(); } catch (_) { /* already closed */ }
    }
    if (!total) return 'It is empty.';
    names.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const files = names.filter(x => x.file).length;
    const dirs = names.filter(x => x.dir).length;
    const lines = [];
    for (const x of names.slice(0, LIST_SHOWN)) {
      let what;
      if (x.bad) what = (x.dir ? 'folder' : x.file ? 'file' : x.link ? 'link' : 'entry') + ' whose name is not valid UTF-8: shown with U+FFFD, it cannot be opened by the name shown';
      else if (x.link) what = 'link, not followed';
      else if (x.dir) what = 'folder';
      else if (x.file) {
        let size = null;
        try { size = fs.lstatSync(at(h, x.name)).size; } catch (_) { size = null; }
        what = size == null ? 'file' : sizeOf(size);
      } else what = 'not a regular file';
      lines.push('- ' + q(x.name) + ' — ' + what);
    }
    const read = names.length < total ? ' (the first ' + LIST_READ.toLocaleString('en-US') + ' read, sorted)' : '';
    let head = 'It holds ' + (more ? 'more than ' : '') + total.toLocaleString('en-US') + ' entr' + (total === 1 ? 'y' : 'ies')
      + (names.length === total ? ': ' + files + ' file' + (files === 1 ? '' : 's') + ', ' + dirs + ' folder' + (dirs === 1 ? '' : 's') : '')
      + '. Give the path of a file in it to analyse that file; a file inside another is reached by id, not by path.';
    const rest = total - lines.length;
    return head + '\n\n' + lines.join('\n') + (rest > 0 ? '\n- and ' + (more ? 'more than ' : '') + rest.toLocaleString('en-US')
      + ' more' + read + '.' : '') + '\n';
  }

  function sizeOf(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (Math.round(n / 102.4) / 10).toFixed(1) + ' KB';
    return (Math.round(n / 104857.6) / 10).toFixed(1) + ' MB';
  }

  // `input` as an absolute path, without touching the disk: relative paths
  // are taken from the first root.
  function absolute(roots, input) {
    return path.isAbsolute(input) ? path.resolve(input) : path.resolve(roots[0].real, input);
  }

  // Where `input` points, checked. Returns { real, display, root } or
  // throws a FileError whose message is written for the model. `quote`
  // writes a path into it (the tools pass the Summary's code spans: a path
  // may have come from a file's text through the model).
  function locate(roots, input, quote) {
    const q = quote || String;
    const describe = (rs) => rs.map(r => q(r.abs)).join(', ');
    if (typeof input !== 'string' || !input.trim()) throw new FileError('arg', 'give the path of a file');
    if (input.includes('\0')) throw new FileError('arg', 'the path contains a NUL character');
    const abs = absolute(roots, input);
    if (!roots.some(r => inside(r.abs, abs) || inside(r.real, abs))) {
      throw new FileError('outside', 'The path ' + q(abs) + ' is outside the folders this server may read ('
        + describe(roots) + '). It reads only files under those folders, as set when it was started, and will not open '
        + 'this one whatever the request says. Ask the person you are working for to put the file under one of them.');
    }
    const w = walk(roots, abs);
    try {
      return located(roots, abs, w, q, describe);
    } finally {
      closeDir(w.dir);
      closeDir(w.folder);
    }
  }
  function located(roots, abs, w, q, describe) {
    if (w.stop === 'outside') {
      // The same answer whatever is or is not past the link.
      throw new FileError('outside', 'The path ' + q(abs) + ' leads (through a link) to a place outside the folders this '
        + 'server may read (' + describe(roots) + '). It will not open it.');
    }
    if (w.stop === 'missing') {
      let hint = '';
      if (w.last) {
        const near = nearby(w.dir, w.name);
        if (near.length) hint = ' Files in ' + q(path.dirname(abs)) + ' with similar names: ' + near.map(q).join(', ') + '.';
      }
      throw new FileError('missing', 'No file at ' + q(abs) + '.' + hint);
    }
    if (w.stop === 'through') {
      // A path through a file (`a.zip/b.docm`): a file inside another is
      // reached by its id in the report, never by path. The id cannot be
      // known without the report: say how ids are found.
      // Its own code, so that loupe_rows can say what it does instead.
      throw new FileError('inside', 'No file at ' + q(abs) + '. ' + q(w.host) + ' is a file: open it with loupe_open, '
        + 'whose overview lists what it holds with an id for each; the other tools reach a file inside by that id.');
    }
    if (w.stop === 'changed') throw new FileError('changed', q(abs) + ' changed while it was being looked up; try again.');
    if (w.stop === 'io') throw new FileError('io', 'Cannot read ' + q(abs) + ': ' + w.code);
    const real = w.real;
    const root = roots.find(r => inside(r.real, real));
    const st = w.stat;
    if (st.isDirectory()) {
      // What it holds is read only by the one who shows it (`listing`),
      // from the folder opened again and checked then.
      const e = new FileError('folder', q(abs) + ' is a folder, not a file.');
      e.listing = () => {
        const w2 = walk(roots, abs);
        let end = null;
        try {
          end = w2.stop ? null : openEnd(roots, abs, w2);
          if (!end || !end.folder) return q(abs) + ' changed while it was being read; try again.';
          return q(abs) + ' is a folder, not a file. ' + listFolder(end.folder, q);
        } finally {
          closeDir(w2.dir);
          closeDir(w2.folder);
          if (end && end.folder) closeDir(end.folder);
        }
      };
      throw e;
    }
    if (!st.isFile()) throw new FileError('notfile', q(abs) + ' is not a regular file (a device, pipe or socket); the server reads only regular files.');
    return { real, display: abs, root: root.abs, stat: st, quote: q, roots };
  }

  // Identity of a file's content as the disk reports it.
  const identity = (st) => [st.dev, st.ino, st.size, Math.round(st.mtimeMs * 1000), Math.round(st.ctimeMs * 1000)].join(':');

  // The bytes of a located file, at most `maxBytes`: the path walked and
  // the file opened again (`openEnd`), so what is read is what was checked
  // now, and it must be the file `locate` found.
  function read(loc, maxBytes) {
    const q = loc.quote || String;
    const roots = loc.roots;
    const w = walk(roots, loc.real);
    let end;
    try {
      if (w.stop === 'outside') throw new FileError('outside', q(loc.display) + ' leads outside the folders this server may read; it will not open it.');
      if (w.stop || w.folder) throw new FileError('changed', q(loc.display) + ' changed while it was being opened; try again.');
      end = openEnd(roots, loc.real, w);
    } finally {
      closeDir(w.dir);
      closeDir(w.folder);
    }
    if (end.folder) { closeDir(end.folder); throw new FileError('changed', q(loc.display) + ' changed while it was being opened; try again.'); }
    if (end.code === 'outside') throw new FileError('outside', q(loc.display) + ' leads outside the folders this server may read; it will not open it.');
    if (end.code === 'notfile') throw new FileError('notfile', q(loc.display) + ' is not a regular file.');
    if (end.code === 'changed') throw new FileError('changed', q(loc.display) + ' changed while it was being opened; try again.');
    if (end.code) throw new FileError('io', 'Cannot open ' + q(loc.display) + ': ' + end.err);
    const fd = end.file;
    try {
      const st = end.stat;
      if (st.dev !== loc.stat.dev || st.ino !== loc.stat.ino) {
        throw new FileError('changed', q(loc.display) + ' changed while it was being opened; try again.');
      }
      if (st.size > maxBytes) {
        throw new FileError('size', q(loc.display) + ' is ' + mb(st.size) + '; this server analyses files up to '
          + mb(maxBytes) + ' (--max-file-mb). Loupe in the browser opens larger ones.');
      }
      const buf = new Uint8Array(st.size);
      let off = 0;
      while (off < buf.length) {
        const n = fs.readSync(fd, buf, off, buf.length - off, off);
        if (n <= 0) break;
        off += n;
      }
      if (off !== buf.length) throw new FileError('changed', q(loc.display) + ' changed while it was being read; try again.');
      return { bytes: buf.buffer, identity: identity(st), size: st.size, mtimeMs: Math.round(st.mtimeMs) };
    } finally {
      fs.closeSync(fd);
    }
  }

  function mb(n) {
    return n >= 1024 * 1024 ? (Math.round(n / 104857.6) / 10) + ' MB' : Math.round(n / 1024) + ' KB';
  }

  // The current identity of a path that was read before, or null when it
  // is gone or no longer a regular file inside the roots (walked as
  // `locate` walks: its lstat is taken in the held folder it is in, and
  // nothing past a link that leaves them is looked at).
  function current(roots, real) {
    const w = walk(roots, real);
    closeDir(w.dir);
    closeDir(w.folder);
    if (w.stop || w.folder || w.real !== real || !w.stat.isFile()) return null;
    return identity(w.stat);
  }

  // Which guarantee this process has (for tests and the instructions).
  const bound = () => viaProc === true;

  return Object.freeze({ FileError, makeRoots, absolute, locate, read, current, inside, mb, bound });
})();
