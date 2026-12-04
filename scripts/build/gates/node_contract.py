"""dist/loupe-mcp.js may read files and run threads, and nothing else.

The Node build reads attacker-controlled files on an assistant's behalf.
This gate reads the built file and fails when it could reach for anything
past that:

  * In the server's own code (after the `@loupe-node:host` marker), every
    `require()` names a module on ALLOWED, and nothing writes to disk,
    opens a socket, fetches, spawns a process or loads code at run time.
  * Everything before it (the analysis realm, the worker bundles, the
    report readers: the page's code and the vendored libraries) runs with
    `require`, `module`, `process`, `global` and `Buffer` hidden by
    parameters that are never passed. pdf.js still names Node's `http`
    and `fs` modules for its Node code paths; with `require` hidden they
    cannot load, so the check here is that the hiding holds: each realm
    function declares them and the server calls it without them.

tests/unit/node-mcp-contract.test.js adds the run-time half: it records
every module the program loads during a full session.
"""
from __future__ import annotations

import os
import re

from build.gate_sources import REPO

HOST_MARKER = '/* @loupe-node:host */'
ALLOWED = {'node:fs', 'node:path', 'node:worker_threads'}
_HIDDEN = ('module', 'exports', 'define', 'require', 'global', 'process', 'Buffer')

_REQUIRE = re.compile(r'\brequire\s*\(\s*([^)]*)\)')
_FORBIDDEN_HOST = [
    (re.compile(r'([\'"])(?:node:)?(?:child_process|cluster|dgram|http2?|https|net|tls|dns|inspector|repl|vm|module|'
                r'wasi|v8|async_hooks|diagnostics_channel)\1'),
     'names a process, network or code-loading module'),
    (re.compile(r'\bimport\s*\('), 'dynamic import()'),
    (re.compile(r'\b(?:eval|Function)\s*\('), 'eval / Function'),
    (re.compile(r'\bprocess\s*\.\s*(?:binding|dlopen|_linkedBinding)\b'), 'process.binding / dlopen'),
    (re.compile(r'\b(?:fetch|WebSocket|XMLHttpRequest|EventSource)\s*\('), 'network API'),
    (re.compile(r'\b(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|mkdir|mkdirSync|'
                r'mkdtemp|rmdir|rmSync|unlink|unlinkSync|rename|renameSync|symlink|symlinkSync|chmod|chown|'
                r'copyFile|truncate|utimes|lchown|lutimes|cpSync)\s*\('), 'writes to the file system'),
    (re.compile(r'\bexecArgv\b'), 'passes flags to a thread'),
]


def _realm_params_ok(text: str, fn: str) -> list[str]:
    m = re.search(r'function ' + re.escape(fn) + r'\(([^)]*)\)', text)
    if not m:
        return [f'{fn}: not found']
    params = [p.strip() for p in m.group(1).split(',')]
    missing = [p for p in _HIDDEN if p not in params]
    return [f'{fn}: does not hide {", ".join(missing)}'] if missing else []


def check_node_contract(bundle_path: str | None = None) -> list[str]:
    path = bundle_path or os.path.join(REPO, 'dist', 'loupe-mcp.js')
    if not os.path.isfile(path):
        return [f'{path}: not found (run `python3 scripts/build.py --node`)']
    with open(path, encoding='utf-8') as fh:
        text = fh.read()
    out: list[str] = []
    if text.count(HOST_MARKER) != 1:
        return [f'{path}: expected one {HOST_MARKER} marker']
    head, host = text.split(HOST_MARKER)
    out += _realm_params_ok(head, '__loupeAnalysisRealm')
    out += _realm_params_ok(head, '__loupeReportRealm')
    m = re.search(r"const __LOUPE_NODE_WORKERS = \{\n  '[a-z-]+': function \(([^)]*)\)", head)
    if not m or any(p not in [x.strip() for x in m.group(1).split(',')] for p in _HIDDEN):
        out.append('worker bundles: the function does not hide the CommonJS / Node names')
    # The worker bundles, and the threads the decoder pass runs in (a
    # function the host builds); never a Node name in a hidden position.
    for call in re.finditer(r'__loupeAnalysisRealm\(([^)]*)\)', host):
        args = [a.strip() for a in call.group(1).split(',')]
        if len(args) > 2 or any(a in _HIDDEN or a in ('__filename', '__dirname') for a in args):
            out.append('host: calls __loupeAnalysisRealm with more than the worker bundles and threads')
    for call in re.finditer(r'__loupeReportRealm\(([^)]*)\)', host):
        if call.group(1).count(',') > 1:
            out.append('host: passes Node names to __loupeReportRealm')
    for m in _REQUIRE.finditer(host):
        arg = m.group(1).strip()
        mod = arg[1:-1] if len(arg) >= 2 and arg[0] == arg[-1] and arg[0] in '\'"' else None
        if mod not in ALLOWED:
            line = host.count('\n', 0, m.start()) + 1
            out.append(f'host line {line}: require({arg}) is not on the allow-list {sorted(ALLOWED)}')
    for rx, why in _FORBIDDEN_HOST:
        for m in rx.finditer(host):
            line = host.count('\n', 0, m.start()) + 1
            out.append(f'host line {line}: {why}: {m.group(0)!r}')
    return out
