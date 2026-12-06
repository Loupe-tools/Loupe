"""Built bundles must keep the licence notices of code taken into src/.

The build strips comments, so a notice written as a comment beside such code
is not in the built page or the Node bundle. Each notice is kept as a string
of double-quoted lines in its source file; this gate takes the notice from its
fenced block in VENDORED.md ("Code from other projects in `src/`") and checks
every one of its lines is in the bundle, as that string literal.
"""
from __future__ import annotations

import json
import os

from build.gate_sources import REPO

_SECTION = '## Code from other projects in `src/`'


def notice_lines(vendored_path: str | None = None) -> list[str]:
    """The non-blank lines of each fenced block in VENDORED.md's section."""
    path = vendored_path or os.path.join(REPO, 'VENDORED.md')
    with open(path, encoding='utf-8') as fh:
        text = fh.read()
    at = text.find(_SECTION)
    if at < 0:
        return []
    end = text.find('\n## ', at + len(_SECTION))
    section = text[at:end if end >= 0 else len(text)]
    lines: list[str] = []
    inside = False
    for line in section.split('\n'):
        if line.startswith('```'):
            inside = not inside
            continue
        if inside and line.strip():
            lines.append(line)
    return lines


def check_notices(bundle_path: str, vendored_path: str | None = None) -> list[str]:
    if not os.path.isfile(bundle_path):
        return [f'{bundle_path}: bundle not found (run build first)']
    lines = notice_lines(vendored_path)
    if not lines:
        return [f'VENDORED.md: no notice found under "{_SECTION}"']
    with open(bundle_path, encoding='utf-8') as fh:
        bundle = fh.read()
    missing = [line for line in lines if json.dumps(line, ensure_ascii=False) not in bundle]
    return [f'{bundle_path}: licence notice line missing: {line.strip()}' for line in missing]
