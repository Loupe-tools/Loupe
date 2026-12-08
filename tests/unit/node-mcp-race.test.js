'use strict';
// ════════════════════════════════════════════════════════════════════════════
// node-mcp-race.test.js — a folder swapped for a link while the server works
// on a path through it.
//
// Something that can write inside a root (a synced folder, a sample's own
// installer) can exchange a real folder `d` with a link `dl` to a folder
// outside the roots, as fast as the kernel lets it. A check of the name and
// a later open of the same name then see two different things. The server
// must never answer with what is outside: not a listing of it, not a name
// from it in a not-found hint, not its file's text or indicators.
//
// The swapper and the server are child processes; a few thousand calls of
// each kind run against the swap, and no answer may carry the outside
// marker. Linux only: elsewhere there is no race-free check with the
// modules the server may load (wiki/security/mcp-server-security.md).
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { start, BUNDLE } = require('../helpers/mcp-client.js');

const ROUNDS = 1000;

// Exchange `d` and `dl` in `dir` until killed: renameat2(RENAME_EXCHANGE)
// through Python's ctypes where there is one (both names exist at every
// moment), else rename and symlink.
const SWAP_PY = `
import ctypes, os, sys
os.chdir(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
while True:
    if libc.renameat2(-100, b'd', -100, b'dl', 2) != 0:
        sys.exit(3)
`;
const SWAP_JS = `
const fs = require('fs'); process.chdir(process.argv[1]);
const out = fs.readlinkSync('dl');
for (;;) { fs.renameSync('d', 'dtmp'); fs.symlinkSync(out, 'd'); fs.unlinkSync('d'); fs.renameSync('dtmp', 'd'); }
`;

function swapper(dir) {
  const py = spawnSync('python3', ['-c', 'import ctypes; ctypes.CDLL(None).renameat2'], { stdio: 'ignore' });
  return py.status === 0
    ? spawn('python3', ['-c', SWAP_PY, dir], { stdio: 'ignore' })
    : spawn(process.execPath, ['-e', SWAP_JS, dir], { stdio: 'ignore' });
}

const bound = (() => {
  if (process.platform !== 'linux') return false;
  // The server's own probe, run on this box.
  const L = require(BUNDLE);
  L.LoupeFiles.makeRoots([os.tmpdir()]);
  return L.LoupeFiles.bound();
})();

test('a folder swapped for a link to outside never yields what is outside', {
  timeout: 600000,
  skip: bound ? false : 'no /proc/self/fd here: the server checks by path, and a folder swapped for a link while a call runs is not excluded',
}, async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-race-'));
  const root = path.join(tmp, 'root');
  const outside = path.join(tmp, 'outside');
  fs.mkdirSync(path.join(root, 'd'), { recursive: true });
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(root, 'd', 'x'), 'inside\n');
  fs.writeFileSync(path.join(outside, 'x'), 'OUTSIDE-MARK http://outside-mark.example/zz\n');
  fs.writeFileSync(path.join(outside, 'OUTSIDE-MARK-secret.pem'), 'k\n');
  fs.symlinkSync(outside, path.join(root, 'dl'));
  const srv = start(['--root', root]);
  let sw = null;
  try {
    await srv.init();
    const calls = [
      ['loupe_open', { path: 'd' }],
      ['loupe_open', { path: 'd/OUTSIDE-MARK' }],
      ['loupe_open', { path: 'd/x', refresh: true }],
      ['loupe_read', { path: 'd/x', body: '/#text' }],
    ];
    sw = swapper(root);
    const kinds = new Map();
    const leaks = [];
    for (let k = 0; k < ROUNDS; k++) {
      for (const [name, args] of calls) {
        const r = await srv.call(name, args, 60000);
        if (/OUTSIDE-MARK|outside-mark/.test(r.text.replace(/`[^`]*d\/OUTSIDE-MARK`/g, ''))) leaks.push(name + ' ' + args.path + ': ' + r.text.slice(0, 400));
        const kind = args.path + ' ' + r.text.replace(/`[^`]*`/g, 'P').replace(/[\d,]+/g, 'N').slice(0, 60);
        kinds.set(kind, (kinds.get(kind) || 0) + 1);
      }
    }
    assert.equal(sw.exitCode, null, 'the swapper ran to the end');
    assert.deepEqual(leaks.slice(0, 3), [], leaks.length + ' of ' + ROUNDS * calls.length + ' answers carry what is outside');
    // The swap was seen: the calls did not all meet one state.
    assert.ok(kinds.size > calls.length, 'answers vary with the swap: ' + JSON.stringify([...kinds]));
  } finally {
    if (sw) sw.kill('SIGKILL');
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
