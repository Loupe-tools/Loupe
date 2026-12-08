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
//     with lstat; a link is read, not followed blind. A component that
//     leads out of the roots (a link, a `..` in its target) ends the walk
//     there with one refusal, whatever is or is not past it: nothing out
//     there is ever looked up.
//   • It must be a regular file (not a directory, device, FIFO or socket)
//     no larger than `maxBytes`. A directory is answered with what it
//     holds (`listFolder`): names, sizes and kinds read with lstat, no
//     link followed and nothing inside read.
//   • It is opened without following a final symlink and without
//     blocking (a FIFO swapped in is refused, not waited on), and the
//     opened file must be the one that was checked (same device and
//     inode), so a file swapped between the check and the read is
//     refused too.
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
    return roots;
  }

  // Names in `dir` that look like `want`, for a "not found" answer. Only
  // ever called on a real directory inside a root; reads at most
  // LIST_READ names, as `listFolder` does.
  function nearby(dir, want) {
    const names = [];
    let d;
    try { d = fs.opendirSync(dir); } catch (_) { return []; }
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
  // time from the root's real path, with lstat, never past the roots:
  //   • a link is read (readlink, never stat'ed through): a target that
  //     leaves the roots ends the walk there, before anything past it is
  //     looked up, so what exists out there is never told;
  //   • `..` in a link's target goes up from the real folder it is in,
  //     and leaving the roots that way ends the walk the same way;
  //   • a component that is a file with more path after it ends the walk
  //     as a path through a file.
  // Returns { real, stat } (lstat of a path with no link in it), or
  // { stop: 'outside' } / { stop: 'missing', dir, name, last } /
  // { stop: 'through', host } / { stop: 'io', code }.
  const MAX_LINKS = 40;
  function walk(roots, abs) {
    try {
      return walkIn(roots, abs);
    } catch (e) {
      // A folder that went between two steps.
      return { stop: 'io', code: e && e.code ? e.code : 'error' };
    }
  }
  function walkIn(roots, abs) {
    const realInside = (p) => roots.some(r => inside(r.real, p));
    // Where to start: the root (as given or as real) the path is under.
    let start = null;
    for (const r of roots) {
      for (const base of [r.real, r.abs]) {
        if (!start && inside(base, abs)) start = { real: r.real, base, rel: path.relative(base, abs) };
      }
    }
    if (!start) return { stop: 'outside' };
    let cur = start.real;
    let pending = start.rel ? start.rel.split(path.sep) : [];
    // The path as given up to `cur`, while no link has been followed.
    let shown = start.base;
    let followed = false;
    let links = 0;
    let st = fs.lstatSync(cur);
    while (pending.length) {
      const c = pending.shift();
      if (c === '' || c === '.') continue;
      if (c === '..') {
        cur = path.dirname(cur);
        if (!realInside(cur)) return { stop: 'outside' };
        shown = path.dirname(shown);
        st = fs.lstatSync(cur);
        continue;
      }
      const next = path.join(cur, c);
      try {
        st = fs.lstatSync(next);
      } catch (e) {
        if (e && e.code === 'ENOENT') return { stop: 'missing', dir: cur, name: c, last: !pending.some(x => x && x !== '.') };
        return { stop: 'io', code: e && e.code ? e.code : 'error' };
      }
      if (st.isSymbolicLink()) {
        if (++links > MAX_LINKS) return { stop: 'io', code: 'ELOOP' };
        let target;
        try { target = fs.readlinkSync(next); } catch (e) { return { stop: 'io', code: e && e.code ? e.code : 'error' }; }
        followed = true;
        if (path.isAbsolute(target)) {
          // From the root it leads into, or nowhere.
          const t = path.resolve(target);
          let into = null;
          for (const r of roots) {
            for (const base of [r.real, r.abs]) {
              if (!into && inside(base, t)) into = { real: r.real, rel: path.relative(base, t) };
            }
          }
          if (!into) return { stop: 'outside' };
          cur = into.real;
          pending = (into.rel ? into.rel.split(path.sep) : []).concat(pending);
        } else {
          pending = target.split(path.sep).concat(pending);
        }
        st = fs.lstatSync(cur);
        continue;
      }
      const more = pending.some(x => x && x !== '.');
      if (more && !st.isDirectory()) {
        if (st.isFile()) return { stop: 'through', host: followed ? next : path.join(shown, c) };
        return { stop: 'missing', dir: cur, name: c, last: false };
      }
      cur = next;
      shown = path.join(shown, c);
    }
    return { real: cur, stat: st, shown: followed ? null : shown };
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
  function listFolder(real, q) {
    let dir;
    // Names as the disk has them (bytes): one that is not UTF-8 is shown
    // with U+FFFD and cannot be given back as a path, and its line says so.
    try { dir = fs.opendirSync(real, { encoding: 'buffer' }); } catch (e) { return 'Its entries cannot be read (' + (e && e.code ? e.code : 'error') + ').'; }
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
        try { size = fs.lstatSync(path.join(real, x.name)).size; } catch (_) { size = null; }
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
      throw new FileError('missing', 'No file at ' + q(abs) + '. ' + q(w.host) + ' is a file: open it with loupe_open, '
        + 'whose overview lists what it holds with an id for each; the other tools reach a file inside by that id.');
    }
    if (w.stop === 'io') throw new FileError('io', 'Cannot read ' + q(abs) + ': ' + w.code);
    const real = w.real;
    const root = roots.find(r => inside(r.real, real));
    const st = w.stat;
    if (st.isDirectory()) {
      // What it holds is read only by the one who shows it (`listing`).
      const e = new FileError('folder', q(abs) + ' is a folder, not a file.');
      e.listing = () => q(abs) + ' is a folder, not a file. ' + listFolder(real, q);
      throw e;
    }
    if (!st.isFile()) throw new FileError('notfile', q(abs) + ' is not a regular file (a device, pipe or socket); the server reads only regular files.');
    return { real, display: abs, root: root.abs, stat: st, quote: q };
  }

  // Identity of a file's content as the disk reports it.
  const identity = (st) => [st.dev, st.ino, st.size, Math.round(st.mtimeMs * 1000), Math.round(st.ctimeMs * 1000)].join(':');

  // The bytes of a located file, at most `maxBytes`.
  function read(loc, maxBytes) {
    const q = loc.quote || String;
    // O_NONBLOCK: a file swapped for a FIFO after `locate` would block
    // the open (and the server's thread) until a writer came; with it the
    // open returns and the check below refuses it. A regular file's reads
    // are not changed by it.
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
    let fd;
    try { fd = fs.openSync(loc.real, flags); } catch (e) {
      throw new FileError('io', 'Cannot open ' + q(loc.display) + ': ' + (e && e.code ? e.code : 'error'));
    }
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile()) throw new FileError('notfile', q(loc.display) + ' is not a regular file.');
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
      return { bytes: buf.buffer, identity: identity(st), size: st.size };
    } finally {
      fs.closeSync(fd);
    }
  }

  function mb(n) {
    return n >= 1024 * 1024 ? (Math.round(n / 104857.6) / 10) + ' MB' : Math.round(n / 1024) + ' KB';
  }

  // The current identity of a path that was read before, or null when it
  // is gone or no longer a regular file inside the roots (checked as
  // `locate` checks: nothing past a link that leaves them is looked at).
  function current(roots, real) {
    const w = walk(roots, real);
    if (w.stop || w.real !== real || !w.stat.isFile()) return null;
    return identity(w.stat);
  }

  return Object.freeze({ FileError, makeRoots, absolute, locate, read, current, inside, mb });
})();
