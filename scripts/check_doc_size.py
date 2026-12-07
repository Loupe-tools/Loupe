#!/usr/bin/env python3
"""CLI for the doc size gate (the caps are DOC_CAPS in build/gates/doc_size.py).

    python scripts/check_doc_size.py              # the docs of this checkout
    python scripts/check_doc_size.py --root DIR   # the same docs under DIR
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.gates.doc_size import (  # noqa: E402
    DOC_CAPS, WIKI_PENDING, advice, capped_files, measure, violations_by_cap,
)

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _cap(value: object) -> str:
    return 'no cap' if value is None else f'cap {value:,}'


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    root = _REPO
    if args[:1] == ['--root'] and len(args) == 2:
        root = args[1]
    elif args:
        print(__doc__, file=sys.stderr)
        return 2
    by_cap = violations_by_cap(root)
    violations = [v for _cap, found in by_cap for v in found]
    if not violations:
        for cap in DOC_CAPS:
            sizes = []
            for rel in capped_files(cap, root):
                with open(os.path.join(root, rel), 'rb') as fh:
                    sizes.append(measure(fh.read()))
            size = max((s for s, _w in sizes), default=0)
            widest = max((w for _s, w in sizes), default=0)
            if '*' in cap.path:
                # A pattern: one line for all the files it caps.
                waiting = sum(1 for rel in capped_files(cap, root, frozenset()) if rel in WIKI_PENDING)
                later = f' ({waiting} not rewritten yet, not checked)' if waiting else ''
                print(
                    f'OK    doc size: {cap.path} {len(sizes)} files{later}, largest {size:,} bytes '
                    f'({_cap(cap.max_bytes)}), largest block {widest} words ({_cap(cap.max_block_words)})'
                )
            else:
                print(
                    f'OK    doc size: {cap.path} {size:,} bytes ({_cap(cap.max_bytes)}), '
                    f'largest block {widest} words ({_cap(cap.max_block_words)})'
                )
        return 0
    print(f'FAIL  doc size violations: {len(violations)}', file=sys.stderr)
    for v in violations:
        print(f'  • {v}', file=sys.stderr)
    for cap, found in by_cap:
        # A doc that is too large gets the advice; one that is not there does not.
        if any(not v.endswith('but not found') for v in found):
            print(f'What to do — {advice(cap)}.', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
