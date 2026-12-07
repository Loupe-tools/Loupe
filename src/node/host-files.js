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
//   • Inside: the real path (every symlink and `..` resolved) must still be
//     inside a root's real path. A link that leads out is refused.
//   • It must be a regular file (not a directory, device, FIFO or socket)
//     no larger than `maxBytes`. A directory is answered with what it
//     holds (`listFolder`): names, sizes and kinds read with lstat, no
//     link followed and nothing inside read.
//   • It is opened without following a final symlink, and the opened file
//     must be the one that was checked (same device and inode), so a file
//     swapped between the check and the read is refused too.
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
  // ever called on a directory inside a root.
  function nearby(dir, want) {
    let names;
    try { names = fs.readdirSync(dir); } catch (_) { return []; }
    const w = String(want).toLowerCase();
    const scored = names.map((n) => {
      const l = n.toLowerCase();
      let s = 0;
      if (l === w) s = 100;
      else if (l.startsWith(w) || w.startsWith(l)) s = 50;
      else if (l.includes(w) || w.includes(l)) s = 30;
      else {
        const ext = (x) => { const d = x.lastIndexOf('.'); return d > 0 ? x.slice(d) : ''; };
        if (ext(l) && ext(l) === ext(w)) s = 10;
      }
      return { n, s };
    }).filter(x => x.s > 0).sort((a, b) => (b.s - a.s) || (a.n < b.n ? -1 : a.n > b.n ? 1 : 0));
    return scored.slice(0, 8).map(x => x.n);
  }

  // The nearest folder-or-file above `abs` that exists, when it is a
  // regular file inside a root (its real path checked as `locate` checks).
  function fileAbove(roots, abs) {
    for (let p = path.dirname(abs); p && p !== path.dirname(p); p = path.dirname(p)) {
      if (!roots.some(r => inside(r.abs, p) || inside(r.real, p))) return null;
      let real;
      try { real = fs.realpathSync(p); } catch (_) { continue; }
      if (!roots.some(r => inside(r.real, real))) return null;
      try { return fs.statSync(real).isFile() ? p : null; } catch (_) { return null; }
    }
    return null;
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
    try { dir = fs.opendirSync(real); } catch (e) { return 'Its entries cannot be read (' + (e && e.code ? e.code : 'error') + ').'; }
    const names = [];
    let total = 0;
    let more = false;
    try {
      for (let d = dir.readSync(); d; d = dir.readSync()) {
        total++;
        if (names.length < LIST_READ) names.push({ name: d.name, link: d.isSymbolicLink(), dir: d.isDirectory(), file: d.isFile() });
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
      if (x.link) what = 'link, not followed';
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
    let real;
    try {
      real = fs.realpathSync(abs);
    } catch (e) {
      if (e && (e.code === 'ENOENT' || e.code === 'ENOTDIR')) {
        const dir = path.dirname(abs);
        let hint = '';
        let rdir = null;
        try { rdir = fs.realpathSync(dir); } catch (_) { rdir = null; }
        if (rdir && roots.some(r => inside(r.real, rdir))) {
          const near = nearby(rdir, path.basename(abs));
          if (near.length) hint = ' Files in ' + q(dir) + ' with similar names: ' + near.map(q).join(', ') + '.';
        }
        // A path through a file (`a.zip/b.docm`): a file inside another is
        // reached by its id in the report, never by path.
        const host = fileAbove(roots, abs);
        if (host) {
          hint = ' ' + q(host) + ' is a file: open it, then reach what it holds by id (the ids are in the overview, '
            + 'for example ' + q('/' + path.relative(host, abs).split(path.sep).map(encodeURIComponent).join('/')) + ').';
        }
        throw new FileError('missing', 'No file at ' + q(abs) + '.' + hint);
      }
      throw new FileError('io', 'Cannot read ' + q(abs) + ': ' + (e && e.code ? e.code : 'error'));
    }
    const root = roots.find(r => inside(r.real, real));
    if (!root) {
      throw new FileError('outside', 'The path ' + q(abs) + ' leads (through a link) to a place outside the folders this '
        + 'server may read (' + describe(roots) + '). It will not open it.');
    }
    const st = fs.statSync(real);
    if (st.isDirectory()) {
      const e = new FileError('folder', q(abs) + ' is a folder, not a file. ' + listFolder(real, q));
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
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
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
  // is gone or no longer a regular file inside the roots.
  function current(roots, real) {
    try {
      const st = fs.statSync(real);
      if (!st.isFile()) return null;
      const rp = fs.realpathSync(real);
      if (rp !== real || !roots.some(r => inside(r.real, rp))) return null;
      return identity(st);
    } catch (_) {
      return null;
    }
  }

  return Object.freeze({ FileError, makeRoots, absolute, locate, read, current, inside, mb });
})();
