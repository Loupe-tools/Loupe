#!/usr/bin/env python3
"""Lint src/ with ESLint: once for the whole tree, then once per worker bundle.

The first pass checks every file against one global set (every top-level
declaration in src/, the platform, the vendored libraries). It cannot tell
which files end up in which worker, so each worker bundle gets its own
pass: only that bundle's files, and only the names those files declare
plus what a worker provides. A helper that exists in the main bundle but
not in the worker is then an error at lint time instead of a
ReferenceError inside the worker (which the host answers by quietly
falling back to the main thread).

Usage:  python3 scripts/lint_js.py            # everything
        python3 scripts/lint_js.py timeline   # one worker bundle
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.js_sources import WORKER_BUNDLES, WORKER_UNCHECKED_NAMES  # noqa: E402

ESLINT = 'eslint@9.39.4'


def run(label: str, files: list[str], env_extra: dict[str, str]) -> int:
    npx = shutil.which('npx')
    if not npx:
        print('ERROR  `npx` not on PATH — install Node.js', file=sys.stderr)
        return 2
    env = dict(os.environ)
    env.update(env_extra)
    cmd = [npx, '--yes', ESLINT, '--config', 'eslint.config.mjs', '--max-warnings', '0', *files]
    print(f'── eslint: {label} ' + '─' * max(4, 56 - len(label)))
    rc = subprocess.run(cmd, cwd=BASE, env=env).returncode
    print(('OK    ' if rc == 0 else 'FAIL  ') + label)
    return rc


def main(argv: list[str]) -> int:
    only = argv[1:]
    unknown = [n for n in only if n not in WORKER_BUNDLES]
    if unknown:
        print(f'ERROR  unknown worker bundle(s): {", ".join(unknown)}', file=sys.stderr)
        return 2
    rc = 0
    if not only:
        rc |= run('src/ (all files, one global set)', ['src/**/*.js'], {})
    for name in (only or sorted(WORKER_BUNDLES)):
        files = [f for f in WORKER_BUNDLES[name] if f.startswith('src/')]
        spec = {
            'name': name,
            'files': files,
            'vendor': [f for f in WORKER_BUNDLES[name] if f.startswith('vendor/')],
            'unchecked': WORKER_UNCHECKED_NAMES.get(name, []),
        }
        rc |= run(f'worker bundle "{name}" ({len(files)} files)', files,
                  {'LOUPE_LINT_WORKER_BUNDLE': json.dumps(spec)})
    return 1 if rc else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
